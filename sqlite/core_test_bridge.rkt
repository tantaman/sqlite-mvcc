#lang bedrock

;; Unit-Test C-ABI Bridge for `tests/test_safe_{writes,sql,aggregate}.c`.
;;
;; Built as a separate `--external-runtime --whole-program` object
;; (`build/sqlite_core_test.o` + `build/sqlite_core_test.h`) and linked
;; ONLY into the three C unit-test binaries so production `sqlite_core.o`
;; and WASM bundles stay lean and fast to compile.

;; Native C-ABI Core Bridge for Lang-maker MVCC SQLite.
;;
;; Exports clean, opaque-handle C-ABI (`export-c`) entrypoints directly over all
;; verified Bedrock modules:
;;   - `sqlite/mvcc.rkt` + `sqlite/btree.rkt` (Lock-free epoch-protected CoW B+Tree + MVCC
;;     + unbounded SSI + stateful CommitBatch group commit)
;;   - `sqlite/key-codec.rkt` + `sqlite/kbtree.rkt` (Order-preserving composite key codec
;;     + byte-keyed CoW B+Tree for secondary indexes)
;;   - `sqlite/format.rkt` + `sqlite/cow-format.rkt` + `sqlite/cow-pager.rkt`
;;     (Z3-proven SQLite 3 binary record codec + 4 KiB CoW page store + `.shm` reader table)
;;   - `sqlite/value.rkt`  (SQLite dynamic value model, sort order, collations, affinities)
;;   - `sqlite/funcs.rkt`  (Bedrock `#lang db/func` scalar & aggregate functions)
;;   - `sqlite/rewrite.rkt` (Bedrock `#lang db/rewrite` algebraic & plan optimizer)
;;   - `sqlite/grammar.rkt` + `sqlite/vm.rkt` (Compile-time lexer/parser + masked & yielding VDBE)

(require bedrock/unsafe
         bedrock/std/vec
         bedrock/std/optional-box
         (only-in bedrock/std/bytes-sugar bytes-lit)
         (only-in bedrock/std/cstring CString cstring-null cstring-null? cstring-view cstring-copy cstring-clone)
         "common/bytes.rkt"
         "storage/storage-io.rkt"
         "common/sql-text.rkt"
         "common/crc32.rkt"
         "common/decimal.rkt"
         "common/aggregate.rkt"
         "runtime/aggregate-scan.rkt"
         "sql-core/sql-aggregate.rkt"
         "sql-core/sql-aggregate-scan.rkt"
         "sql-core/sql-aggregate-groups.rkt"
         "sql-core/sql-aggregate-plan.rkt"
         "sql-core/sql-aggregate-product.rkt"
         "sql-core/sql-aggregate-window.rkt"
         "sql-core/sql-aggregate-callbacks.rkt"
         "sql-core/sql-aggregate-expressions.rkt"
         "sql-core/sql-functions.rkt"
         "format/value.rkt"
         "format/format.rkt"
         (only-in "format/cow-format.rkt"
                  ReplayDelta cow-meta-decode cow-delta-replay
                  cow-frame-parse-header-verified
                  cow-bleaf-decode cow-binternal-decode
                  cow-kbleaf-decode cow-kbinternal-decode
                  cow-catalog-decode cow-freelist-decode)
         "storage/btree.rkt"
         "format/key-codec.rkt"
         "storage/kbtree.rkt"
         "storage/mvcc.rkt"
         "search/fts.rkt"
         "search/vec.rkt"
         "search/vec-ivf.rkt"
         "format/branch-format.rkt"
         "storage/branch.rkt"
         "format/repl-format.rkt"
         "sql-repl/sql-repl-codec.rkt"
         "sql-repl/sql-repl-decode.rkt"
         "sql-repl/sql-repl-engine.rkt"
         "sql-core/sql-enums.rkt"
         "sql-branch/sql-branch-merge.rkt"
         "sql-search/sql-search-engine.rkt"
         "sql-search/sql-search-sql.rkt"
         "sql-exec/sql-agg-exec.rkt"
         "sql-write/sql-dml-engine.rkt"
         "sql-exec/sql-cte-exec.rkt"
         "sql-exec/sql-select-exec.rkt"
         "sql-exec/sql-stmt-exec.rkt"
         "sql-core/sql-savepoints.rkt"
         
         "runtime/volcano-expr.rkt"
         "runtime/volcano.rkt"
         "sql-plan/sql-plan-pipeline.rkt"
         "sql-plan/sql-plan-graph.rkt"
         "sql-plan/sql-plan-join.rkt"
         "sql-plan/sql-plan-steps.rkt"
         "sql-plan/sql-plan-order.rkt"
         "sql-core/sql-plan-expr.rkt"
         "sql-plan/sql-plan-source.rkt"
         "sql-plan/sql-plan-predicate.rkt"
         "sql-plan/sql-plan-index.rkt"
         "sql-plan/sql-plan-probe.rkt"
         "sql-plan/sql-plan-or.rkt"
         "sql-plan/sql-plan-base.rkt"
         "sql-plan/sql-plan-scan.rkt"
         "sql-plan/sql-plan-ordered.rkt"
         "sql-exec/sql-read-scan.rkt"
         "sql-core/sql-plan-columns.rkt"
         "sql-core/sql-stream.rkt"
         "sql-core/sql-plan.rkt"
         "sql-plan/sql-plan-bind.rkt"
         "sql-plan/sql-volcano-plan.rkt"
         "sql-plan/sql-volcano-compile.rkt"
         "sql-exec/sql-exec-scans.rkt"
         "sql-core/sql-plan-meta.rkt"
         "runtime/funcs.rkt"
         "runtime/rewrite.rkt"
         "grammar/grammar.rkt"
         "grammar/sql-rename.rkt"
         "sql-exec/sql-point.rkt"
         "sql-core/sql-parameters.rkt"
         "sql-core/sql-builtin.rkt"
         "sql-core/sql-prepare.rkt"
         "sql-core/sql-eval.rkt"
         "sql-exec/sql-expr-eval.rkt"
         "sql-core/sql-tree.rkt"
         (only-in "grammar/sql-parser-ast.rkt" ExprFacts EXPR_COL)
         "sql-core/sql-collation.rkt"
         "sql-write/sql-alter.rkt"
         "sql-write/sql-reopen.rkt"
         "sql-write/sql-ddl.rkt"
         "sql-write/sql-ddl-engine.rkt"
         "sql-rows/sql-schema.rkt"
         "sql-core/sql-index.rkt"
         "sql-rows/sql-bind.rkt"
         "sql-core/sql-table.rkt"
         "sql-core/sql-catalog.rkt"
         "sql-core/sql-resolve.rkt"
         "sql-write/sql-backup.rkt"
         "sql-core/sql-stats.rkt"
         "sql-rows/sql-write-scan.rkt"
         "sql-rows/sql-write-ddl.rkt"
         "sql-write/sql-write-update.rkt"
         "sql-write/sql-write-insert.rkt"
         "sql-write/sql-write-select.rkt"
         "sql-write/sql-write-values.rkt"
         "sql-write/sql-write-candidate.rkt"
         "sql-write/sql-write-fk.rkt"
         "sql-exec/sql-integrity.rkt"
         "sql-exec/sql-integrity-packed.rkt"
         "sql-write/sql-write-trigger.rkt"
         "sql-write/sql-write-plan.rkt"
         "sql-rows/sql-write-index.rkt"
         "sql-rows/sql-write-target.rkt"
         "sql-write/sql-write-cascade.rkt"
         "sql-rows/sql-write-rows.rkt"
         "sql-rows/sql-write-check.rkt"
         "sql-rows/sql-write-batch.rkt"
         "sql-rows/sql-write-bulk.rkt"
         "sql-write/sql-write-int.rkt"
         "sql-rows/sql-write-record.rkt"
         "sql-core/sql-key-buffer.rkt"
         "sql-core/sql-range.rkt"
         "sql-core/sql-in.rkt"
         "sql-core/sql-queue.rkt"
         "sql-plan/sql-cte.rkt"
         "sql-plan/sql-cte-plan.rkt"
         "sql-exec/sql-exec-cache.rkt"
         "sql-exec/sql-exists.rkt"
         "sql-core/sql-join-scratch.rkt"
         "sql-core/sql-scope.rkt"
         "sql-core/sql-value-cache.rkt"
         "common/sql-cell.rkt"
         "sql-core/sql-results.rkt"
         "sql-core/sql-result-columns.rkt"
         "runtime/sql-rows.rkt"
         "sql-core/sql-order.rkt"
         "sql-core/sql-window.rkt"
         "sql-core/sql-compile.rkt"
         "sql-core/sql-buffer.rkt"
         "sql-core/sql-join.rkt"
         "sql-core/sql-hash-join.rkt"
         (only-in "grammar/sql-lexer-safe.rkt" TOK_AND sql-complete? sql-hex-val sql-lookup-keyword
                                       safe-tok-empty sql-safe-lex-next!)
         "grammar/sql-uri.rkt"
         "rt/sql-library.rkt"
         "sql-exec/sql-pragma.rkt"
         "sql-exec/sql-explain.rkt"
         "sql-core/sql-alter-rewrite.rkt"
         (only-in "sql-core/sql-rich-types.rkt"
                  RichEnumLookup RichEnumFindByName RichEnumGetInfo
                  rich-uuid-parse! rich-uuid-format! rich-uuid-v4! rich-uuid-v7!
                  rich-val-extract-uuid! rich-parse-bool! rich-type-name-is-rich?
                  rich-val-is-array? rich-array-read-count rich-array-pack!
                  rich-array-decode-one! rich-array-get-1based!
                  rich-array-compare rich-val-cmp-fast rich-array-hash-canonical
                  rich-val-format-text! rich-json-parse-array-raw!
                  rich-array-concat! rich-array-contains! rich-array-overlap!
                  rich-array-parse-json-text! rich-coerce-col-val!
                  rich-cast-pure! rich-cast! rich-eval-builtin!)
         "sql-branch/sql-branch-api.rkt"
         (only-in "sql-search/sql-vec-funcs.rkt"
                  VecCacheHit
                  vec-hits-sort-by-rowid!
                  vec-hits-sort-by-dist!
                  vec-hits-lookup-rowid
                  vec-eval-pure-func!)
         (only-in "sql-search/sql-fts-funcs.rkt"
                  fts-eval-pure-func!)
         (only-in "sql-branch/sql-branch-helpers.rkt"
                  BrJsonBuf BrOursIndex
                  br-rc-to-code br-rc-to-msg br-diff-kind-name br-tvf-estimated-ncols
                  br-json-new br-json-push-field! br-json-finish!
                  br-ours-new br-ours-add-item! br-ours-probe
                  br-ours-row-convergent? br-ours-classify-item!)
         "runtime/sql-sets.rkt"
         "sql-exec/sql-scan-exec.rkt"
         "sql-exec/sql-control-plane.rkt"
         "sql-core/sql-scalar.rkt"
         (only-in "grammar/sql-parser-ast.rkt"
                  SqlAstArena AstSpan AstExpr AstSelectItem AstOrderItem AstWindowSpec
                  AstFromItem AstRowSpan AstSelectCore AstCteDef AstSelectStmt AstUpsert
                  AstStmt AstColDef AstFkDef AstTableSchema AstIndexSchema
                  AstTriggerSchema AstViewSchema sql-ast-arena-new span-sql
                  ast-table-schema-empty)
         (only-in "grammar/sql-parser.rkt"
                  sql-parse-stmt! sql-parse-select! sql-parse-expr!)
         (only-in "grammar/sql-parser-ddl.rkt"
                  sql-parse-table-schema! sql-parse-index-schema!
                  sql-parse-trigger-schema! sql-parse-view-schema! compute-affinity-span)
         
         
         
         "runtime/vm.rkt"
         "runtime/os-runtime.rkt")

;; C unit tests (`tests/test_safe_*.c`) pass `int32_t *` interruption flags.
(define-fn (test-flag-interrupted? [ptr : (Ptr u8)]) -> bool #:inline always
  (unsafe (and (not (ptr-null? ptr)) (!= (ptr-atomic-load (ptr-cast i32 ptr)) 0))))

;; The callback may borrow this exact range only until it returns. The
;; storage owner stays pinned throughout. Reject a malformed span before
;; calling the consumer, including on cursor and early-exit paths.

;; The ABI holds one opaque owner per aggregate query. Group and column
;; numbers survive vector growth and every step borrows its inputs.
(export-c (mvcc_engine_agg_point [eng : (Ref DbEngine)] [tid : u32] [key : i64]
                                [out : (Mut Bytes)]) -> i32
  (sql-engine-point! eng tid key out))

(export-c (mvcc_tx_agg_point [tx : (Mut TxState)] [tid : u32] [key : i64]
                            [out : (Mut Bytes)]) -> i32
  (sql-tx-point! tx tid key out))

(export-c (mvcc_agg_filter_new) -> (Box SqlAggFilter)
  (box-new (sql-agg-filter-new)))

(export-c (mvcc_agg_filter_clear [f : (Mut SqlAggFilter)]) -> Unit
  (sql-agg-filter-clear! f))

(export-c (mvcc_agg_filter_free [f : (Box SqlAggFilter)]) -> Unit (void))

(export-c (mvcc_agg_filter_range [out : (Mut SqlAggFilter)] [column : i32] [affinity : u8]
                                 [negated : bool] [has-default : bool]
                                 [low-open : bool] [lt : i32] [li : i64] [lf : f64]
                                 [high-open : bool] [ht : i32] [hi : i64] [hf : f64]) -> bool
  (sql-agg-filter-range! out column affinity negated has-default low-open lt li lf high-open ht hi hf))

(export-c (mvcc_agg_filter_in [out : (Mut SqlAggFilter)] [column : i32] [affinity : u8]
                              [negated : bool] [has-default : bool] [s : (Ref SqlInSet)]) -> bool
  (var [members : SqlNumbers (sql-numbers-new)])
  (sql-in-numbers! s members)
  (sql-agg-filter-members! out column affinity negated has-default members))

(export-c (mvcc_agg_match [filter : (Ref SqlAggFilter)] [rowid : i64] [pk : i32]
                          [rec : (Ref (Slice u8 n))] [n : u64]) -> i32
  (let ([s (sql-aggs-begin 0)]) (sql-agg-match-record filter s rowid pk rec n)))

(export-c (mvcc_engine_column [eng : (Ref DbEngine)] [spec : (Ref SqlColumn)]
                              [rowid : i64] [out : (Mut SqlAggResult)]) -> i32
  (sql-engine-column! eng (deref spec) rowid out))

(export-c (mvcc_tx_column [tx : (Mut TxState)] [spec : (Ref SqlColumn)]
                          [rowid : i64] [out : (Mut SqlAggResult)]) -> i32
  (sql-tx-column! tx (deref spec) rowid out))

(export-c (mvcc_extrema_new [tid : u32] [cols : i32] [pk : i32] [full : bool]) -> (Box SqlExtrema)
  (box-new (sql-extrema-new tid cols pk full)))

(export-c (mvcc_extrema_free [s : (Box SqlExtrema)]) -> Unit (void))

(export-c (mvcc_extrema_table [s : (Mut SqlExtrema)] [count : bool] [empty : bool]
                              [last : bool] [lo : i64] [hi : i64]) -> Unit
  (sql-extrema-table! s count empty last lo hi))

(export-c (mvcc_extrema_index [s : (Mut SqlExtrema)] [a : u64] [info : (Ref SqlExtremeInfo)]
                              [desc : (Ref (Slice bool n))] [n : u64]
                              [lo : (Mut Bytes)] [hi : (Mut Bytes)]) -> i32
  (sql-extrema-index! s a (deref info) desc n lo hi))

(export-c (mvcc_extrema_info [s : (Ref SqlExtrema)] [a : u64] [out : (Mut SqlExtremeInfo)]) -> bool
  (sql-extrema-info! s a out))

(export-c (mvcc_extrema_snapshot [s : (Ref SqlExtrema)]) -> bool
  (sql-extrema-snapshot? s))

(export-c (mvcc_engine_extrema [eng : (Ref DbEngine)] [s : (Mut SqlExtrema)]) -> i32
  (sql-engine-extrema! eng s))

(export-c (mvcc_tx_extrema [tx : (Mut TxState)] [s : (Mut SqlExtrema)]) -> i32
  (sql-tx-extrema! tx s))

(export-c (mvcc_extrema_take [s : (Mut SqlExtrema)] [a : u64] [out : (Mut SqlAggResult)]) -> bool
  (sql-extrema-take! s a out))

(export-c (mvcc_skip_new [spec : (Ref SqlSkipSpec)]) -> (Box SqlSkip)
  (box-new (sql-skip-new (deref spec))))

(export-c (mvcc_skip_free [s : (Box SqlSkip)]) -> Unit (void))

(export-c (mvcc_skip_default [s : (Mut SqlSkip)] [tag : i32] [subtype : u8]
                             [i : i64] [f : f64] [data : (Ref (Slice u8 n))] [n : u64]) -> Unit
  (sql-skip-default! s tag subtype i f data n))

(export-c (mvcc_count_plan [out : (Mut SqlCountPlan)] [tid : u32] [pk : (Ref PkRange)]
                            [predicates : i32] [not-indexed : bool]) -> bool
  (sql-count-plan! out tid pk predicates not-indexed))

(export-c (mvcc_count_index [p : (Mut SqlCountPlan)] [iid : u32] [used : bool]
                             [covered : bool] [empty : bool] [forced : bool]
                             [estimate : i64] [total : i64]) -> bool
  (sql-count-index! p iid used covered empty forced estimate total))

(export-c (mvcc_engine_agg_count [eng : (Ref DbEngine)] [p : (Ref SqlCountPlan)]
                                  [lo : (Ref Bytes)] [hi : (Ref Bytes)]) -> i64
  (sql-engine-count eng p lo hi))

(export-c (mvcc_tx_agg_count [tx : (Mut TxState)] [p : (Ref SqlCountPlan)]
                              [lo : (Ref Bytes)] [hi : (Ref Bytes)]) -> i64
  (sql-tx-count tx p lo hi))

(export-c (mvcc_aggs_begin [hint : u64]) -> (Box SqlAggregates)
  (box-new (sql-aggs-begin hint)))

(export-c (mvcc_aggs_spec [s : (Mut SqlAggregates)] [id : u32] [coll : u8] [distinct : bool]) -> bool
  (sql-aggs-spec! s (SqlAggSpec id coll distinct)))

(export-c (mvcc_aggs_custom [s : (Ref SqlAggregates)] [col : u64]) -> bool
  (sql-aggs-custom? s col))

(export-c (mvcc_aggs_numeric [s : (Ref SqlAggregates)] [col : u64]) -> bool
  (sql-aggs-numeric? s col))

(export-c (mvcc_groups_new [hint : u64]) -> (Box SqlGroups)
  (box-new (sql-groups-new hint)))

(export-c (mvcc_groups_free [g : (Box SqlGroups)]) -> Unit (void))

(export-c (mvcc_groups_rule [g : (Mut SqlGroups)] [coll : u8]) -> Unit
  (sql-groups-rule! g coll))

(export-c (mvcc_groups_key [g : (Mut SqlGroups)] [tag : i32] [i : i64] [f : f64]
                            [data : (Ref (Slice u8 n))] [n : u64]) -> Unit
  (sql-groups-key! g tag i f data n))

(export-c (mvcc_groups_route [g : (Mut SqlGroups)] [s : (Mut SqlAggregates)] [row : u64]) -> u64
  (handle (sql-groups-route! g s row)
    [(SqlCollate a ao an b bo bn coll) (custom-collate a ao an b bo bn coll)]))

(export-c (mvcc_groups_order [g : (Mut SqlGroups)] [col : i32] [desc : bool] [nulls : i32]
                              [override : bool] [coll : u8]) -> bool
  (sql-groups-order! g col desc nulls override coll))

(export-c (mvcc_groups_finish [g : (Mut SqlGroups)] [s : (Mut SqlAggregates)]
                               [limit : i64] [offset : i64]) -> bool
  (handle (sql-groups-finish! g s limit offset)
    [(SqlCollate a ao an b bo bn coll) (custom-collate a ao an b bo bn coll)]
    [(SqlCheckInterrupt) #f]))

(export-c (mvcc_groups_at [g : (Ref SqlGroups)] [pos : u64] [emitted : u64]) -> u64
  (sql-groups-at g pos emitted))

(export-c (mvcc_range_agg_new [generation : u64] [table : i32] [slot : i32]
                               [cols : i32] [pk : i32] [specs : (Ref (Slice SqlAggSpec n))]
                               [direct : (Ref (Slice i32 n))] [n : u64]) -> (Box RangeAggPlan)
  (box-new (sql-range-agg-new generation table slot cols pk specs direct n)))

(export-c (mvcc_range_agg_free [p : (Box RangeAggPlan)]) -> Unit (void))

(export-c (mvcc_range_agg_slot [p : (Ref RangeAggPlan)] [generation : u64] [table : i32]
                                [indexes : i32] [width : u64]) -> i32
  (sql-range-agg-slot p generation table indexes width))

(export-c (mvcc_range_agg_match [p : (Ref RangeAggPlan)] [i : u64]
                                 [id : u32] [custom-length : bool]) -> bool
  (sql-range-agg-match? p i id custom-length))

(export-c (mvcc_range_agg_open [p : (Ref RangeAggPlan)]) -> (Box SqlAggregates)
  (box-new (sql-range-agg-open p)))

(export-c (mvcc_aggs_direct_safe [specs : (Ref (Slice SqlAggSpec n))]
                                  [direct : (Ref (Slice i32 n))] [n : u64] [cols : i32]) -> bool
  (sql-aggs-direct-safe? specs direct n cols))

(export-c (mvcc_engine_agg_keys [eng : (Ref DbEngine)] [iid : u32]
                                 [lo : (Ref Bytes)] [hi : (Ref Bytes)]
                                 [s : (Mut SqlAggregates)] [interrupt : (Ptr u8)]) -> i32
  (handle (sql-engine-keys! eng iid lo hi s)
    [(SqlAggInterrupt) (test-flag-interrupted? interrupt)]
    [(SqlCollate a ao an b bo bn coll) (custom-collate a ao an b bo bn coll)]))

(export-c (mvcc_tx_agg_keys [tx : (Mut TxState)] [iid : u32] [lo : (Ref Bytes)] [hi : (Ref Bytes)]
                             [s : (Mut SqlAggregates)] [interrupt : (Ptr u8)]) -> i32
  (handle (sql-tx-keys! tx iid lo hi s)
    [(SqlAggInterrupt) (test-flag-interrupted? interrupt)]
    [(SqlCollate a ao an b bo bn coll) (custom-collate a ao an b bo bn coll)]))

(export-c (mvcc_engine_agg_records [eng : (Ref DbEngine)] [tid : u32] [lo : i64] [hi : i64]
                                    [s : (Mut SqlAggregates)] [filter : (Ref SqlAggFilter)]
                                    [interrupt : (Ptr u8)]) -> i32
  (handle (sql-engine-records! eng tid lo hi s filter)
    [(SqlAggInterrupt) (test-flag-interrupted? interrupt)]
    [(SqlCollate a ao an b bo bn coll) (custom-collate a ao an b bo bn coll)]))

(export-c (mvcc_tx_agg_records [tx : (Mut TxState)] [tid : u32] [lo : i64] [hi : i64]
                                [s : (Mut SqlAggregates)] [filter : (Ref SqlAggFilter)]
                                [interrupt : (Ptr u8)]) -> i32
  (handle (sql-tx-records! tx tid lo hi s filter)
    [(SqlAggInterrupt) (test-flag-interrupted? interrupt)]
    [(SqlCollate a ao an b bo bn coll) (custom-collate a ao an b bo bn coll)]))

(export-c (mvcc_engine_agg_range [eng : (Ref DbEngine)] [iid : u32] [tid : u32]
                                  [lo : (Ref Bytes)] [hi : (Ref Bytes)]
                                  [s : (Mut SqlAggregates)] [interrupt : (Ptr u8)]) -> i32
  (handle (sql-engine-range! eng iid tid lo hi s)
    [(SqlAggInterrupt) (test-flag-interrupted? interrupt)]
    [(SqlCollate a ao an b bo bn coll) (custom-collate a ao an b bo bn coll)]))

(export-c (mvcc_tx_agg_range [tx : (Mut TxState)] [iid : u32] [tid : u32]
                              [lo : (Ref Bytes)] [hi : (Ref Bytes)]
                              [s : (Mut SqlAggregates)] [interrupt : (Ptr u8)]) -> i32
  (handle (sql-tx-range! tx iid tid lo hi s)
    [(SqlAggInterrupt) (test-flag-interrupted? interrupt)]
    [(SqlCollate a ao an b bo bn coll) (custom-collate a ao an b bo bn coll)]))

(export-c (mvcc_aggs_class [specs : (Ref (Slice SqlAggSpec n))] [n : u64]) -> i32
  (sql-aggs-class specs n))

(export-c (mvcc_prefix_column [specs : (Ref (Slice SqlAggSpec n))]
                              [direct : (Ref (Slice i32 n))] [n : u64]) -> i32
  (sql-prefix-column specs direct n))

(export-c (mvcc_loose_index [best : (Mut SqlSkipIndex)] [cand : (Ref SqlSkipIndex)]
                            [ordered : bool] [desc : bool]) -> Unit
  (sql-loose-index! best (deref cand) ordered desc))

(export-c (mvcc_skip_index [s : (Mut SqlSkip)] [cand : (Ref SqlSkipIndex)]
                           [lo : (Mut Bytes)] [hi : (Mut Bytes)]) -> Unit
  (sql-skip-index! s (deref cand) lo hi))

(export-c (mvcc_skip_best [s : (Ref SqlSkip)] [out : (Mut SqlSkipIndex)]) -> Unit
  (mut-set! out (field s best)))

(export-c (mvcc_skip_len [s : (Ref SqlSkip)]) -> u64
  (sql-skip-len s))

(export-c (mvcc_loose_item [p : (Mut SqlLooseProjection)] [column : bool] [id : u32]
                            [distinct : bool] [literal : bool]) -> bool
  (sql-loose-item! p column id distinct literal))

(export-c (mvcc_loose_column [p : (Ref SqlLooseProjection)] [ordinal : i64]) -> bool
  (sql-loose-column? p ordinal))

(export-c (mvcc_skip_literal [s : (Mut SqlSkip)] [col : u64] [tag : i32] [subtype : u8]
                              [i : i64] [f : f64] [data : (Ref (Slice u8 n))] [n : u64]) -> bool
  (sql-skip-literal! s col tag subtype i f data n))

(export-c (mvcc_skip_rows [s : (Mut SqlSkip)] [p : (Ref SqlLooseProjection)]
                           [reverse : bool] [out : (Mut SqlResultRows)]) -> bool
  (sql-skip-rows! s p reverse out))

(export-c (mvcc_skip_take [s : (Mut SqlSkip)] [row : u64] [reverse : bool]
                          [out : (Mut SqlAggResult)]) -> i64
  (sql-skip-take! s row reverse out))

(export-c (mvcc_engine_loose [eng : (Ref DbEngine)] [s : (Mut SqlSkip)]) -> i32
  (handle (sql-engine-skip! eng s #f)
    [(AggregatePrefix v count) (void)]))

(export-c (mvcc_tx_loose [tx : (Mut TxState)] [s : (Mut SqlSkip)]) -> i32
  (handle (sql-tx-skip! tx s #f)
    [(AggregatePrefix v count) (void)]))

(export-c (mvcc_aggs_new [specs : (Ref (Slice SqlAggSpec n))] [n : u64]) -> (Box SqlAggregates)
  (box-new (sql-aggs-new specs n)))

(export-c (mvcc_aggs_free [s : (Box SqlAggregates)]) -> Unit (void))

(export-c (mvcc_aggs_group [s : (Mut SqlAggregates)] [row : u64]) -> Unit
  (sql-aggs-add-group! s row))

(export-c (mvcc_aggs_representative [s : (Ref SqlAggregates)] [group : u64]) -> u64
  (sql-aggs-representative s group))

(export-c (mvcc_aggs_step [s : (Mut SqlAggregates)] [group : u64] [col : u64] [mult : i64]
                          [tag : i32] [subtype : u8] [i : i64] [f : f64]
                          [data : (Ref (Slice u8 n))] [n : u64]
                          [st : i32] [si : i64] [sf : f64]
                          [sep : (Ref (Slice u8 m))] [m : u64]) -> bool
  (handle (sql-aggs-step! s group col mult tag subtype i f data n st si sf sep m)
    [(SqlCollate a ao an b bo bn coll) (custom-collate a ao an b bo bn coll)]))

(export-c (mvcc_aggs_take [s : (Mut SqlAggregates)] [group : u64] [col : u64]
                          [out : (Mut SqlAggResult)]) -> bool
  (sql-aggs-take! s group col out))

;; The registry owns each native registration. A call copies just the
;; non-owning target into its own frame and leaves the destructor here.
(define-struct NativeTarget #:layout c
  [data : (Ptr u8)] [scalar : (Ptr u8)] [step : (Ptr u8)] [final : (Ptr u8)])

(define-struct NativeDefinition #:layout c #:drop release-native-definition
  [target : NativeTarget] [destroy : (Ptr u8)])

(define-fn (mvcc_function_release_cb [v : (Mut NativeDefinition)]) -> Unit
  (unsafe
    (let ([nil (null-ptr u8)]
          [d (replace-field! v destroy (null-ptr u8))]
          [p (field (field v target) data)])
      (set-field! (field v target) data nil)
      (unless (ptr-null? d)
        (var [raw : (Ptr u8) d])
        (let ([f (ptr-read (ptr-cast (CFn ((Ptr u8)) -> Unit) (mut-as-ptr raw)))])
          (cfn-call f p))))))

(define-fn (release-native-definition [v : (Mut NativeDefinition)]) -> Unit
  (mvcc_function_release_cb v))

(export-c (mvcc_function_edit [r : (Mut (SqlFunctions NativeDefinition))]
                              [name : (Ref (Slice u8 n))] [n : u64] [argc : i32] [flags : i32]
                              [incoming : (Mut NativeDefinition)]
                              [retired : (Mut NativeDefinition)]) -> i32
  (let* ([nil (unsafe (null-ptr u8))] [empty (NativeTarget nil nil nil nil)]
         [target (field incoming target)]
         [scalar (unsafe (not (ptr-null? (field target scalar))))]
         [step (unsafe (not (ptr-null? (field target step))))]
         [final (unsafe (not (ptr-null? (field target final))))])
    (sql-function-edit! r name n argc flags scalar step final
      (lambda ()
        (NativeDefinition (replace-field! incoming target empty) (replace-field! incoming destroy nil)))
      (lambda ([old : NativeDefinition]) (mut-set! retired old))
      (lambda () (NativeDefinition empty nil)))))

(export-c (mvcc_function_enter [r : (Mut (SqlFunctions NativeDefinition))]
                               [name : (Ref (Slice u8 n))] [n : u64] [argc : i32] [agg : bool]
                               [out : (Mut NativeTarget)]) -> bool
  (sql-function-enter! r name n argc agg
    (lambda ([v : (Ref NativeDefinition)]) (mut-set! out (field v target)))))

(export-c (mvcc_function_leave [r : (Mut (SqlFunctions NativeDefinition))]) -> Unit
  (sql-function-leave! r))

(export-c (mvcc_functions_close [r : (Mut (SqlFunctions NativeDefinition))]
                                [retired : (Mut (SqlFunctions NativeDefinition))]) -> Unit
  (sql-functions-close! r retired))

(export-c (mvcc_functions_drop [r : (Mut (SqlFunctions NativeDefinition))]) -> Unit
  (mut-set! r (sql-functions #:types (NativeDefinition))))

;; Native application data and its C destructor travel as a sealed pair.
;; Only this ABI adapter can construct or read the pair. Checked callback
;; state owns the pair through replacement, errors and group teardown.
(define-struct NativeAux #:layout c #:drop release-native-aux
  [data : (Ptr u8)] [destroy : (Ptr u8)])

(define-fn (mvcc_udf_release_cb [v : (Mut NativeAux)]) -> Unit
  (unsafe
    (let ([d (replace-field! v destroy (null-ptr u8))]
          [p (replace-field! v data (null-ptr u8))])
      (unless (ptr-null? d)
        (var [raw : (Ptr u8) d])
        (let ([f (ptr-read (ptr-cast (CFn ((Ptr u8)) -> Unit) (mut-as-ptr raw)))])
          (cfn-call f p))))))

(define-fn (release-native-aux [v : (Mut NativeAux)]) -> Unit (mvcc_udf_release_cb v))

(export-c (mvcc_user_reset [s : (Mut (SqlUserState NativeAux))]) -> Unit
  (sql-user-reset! s))

(export-c (mvcc_user_buffer [s : (Mut (SqlUserState NativeAux))] [n : i32]) -> Unit
  (sql-user-buffer! s n))

(export-c (mvcc_user_result [s : (Mut (SqlUserState NativeAux))] [tag : i32] [subtype : u8]
                            [i : i64] [f : f64] [data : (Ref (Slice u8 n))] [n : u64]) -> Unit
  (sql-user-result! s tag subtype i f data n))

(export-c (mvcc_user_zeros [s : (Mut (SqlUserState NativeAux))] [n : i32]) -> Unit
  (sql-user-zeros! s n))

(export-c (mvcc_user_subtype [s : (Mut (SqlUserState NativeAux))] [subtype : u32]) -> Unit
  (sql-user-subtype! s subtype))

(export-c (mvcc_user_take [s : (Mut (SqlUserState NativeAux))] [out : (Mut SqlResultCell)]) -> Unit
  (sql-user-take! s out))

;; A binding stores only the identity of a statement-owned expression.
;; C owns the execution frame and records its borrowed Expr there.
;; Only the original statement is used when walking the syntax tree.
(define-struct NativeExprBinding #:layout c [node : (Ptr u8)])

(define-struct NativeExprListPtr #:layout c [ptr : (Ptr NativeExprBinding)])

(define-fn (mvcc_binding_write_cb [slot : (Mut NativeExprBinding)] [expr : (Ref SqlExpr)]) -> Unit
  (set-field! slot node (unsafe (ptr-cast u8 (ref-as-ptr expr)))))

(define-fn (native-binding [e : (Ref SqlExpr)]) -> NativeExprBinding
  (let ([slot (NativeExprBinding (unsafe (null-ptr u8)))])
    (mvcc_binding_write_cb slot e)
    slot))

(define-fn (same-binding? [a : (Ref NativeExprBinding)] [b : (Ref NativeExprBinding)]) -> bool
  (= (field a node) (field b node)))

(export-c (mvcc_collect_aggregates [r : (Ref (SqlFunctions NativeDefinition))]
                                   [projs : (Ref (Slice SqlProjected width))] [width : u64]
                                   [core : (Ref SqlCore)] [terms : (Ref (Slice SqlTerm n))] [n : u64]
                                   [aggs : (Mut (Vec NativeExprBinding))]
                                   [windows : (Mut (Vec NativeExprBinding))]) -> bool
  (handle (sql-collect-aggregates! r projs width core terms n)
    [(RecordAggregate e) (begin (sql-bind-node! aggs (native-binding e) same-binding?) #t)]
    [(RecordWindow e) (sql-bind-node! windows (native-binding e) same-binding?)]))

(export-c (mvcc_collect_fixed [e : (Ref SqlExpr)] [slots : (Mut (Slice NativeExprBinding n))]
                              [n : u64] [count : (Mut i32)]) -> bool
  (handle (sql-collect-fixed! e)
    [(RecordAggregate child) (sql-bind-fixed! slots n count (native-binding child) same-binding?)]))

(export-c (mvcc_bindings_drop [xs : (Mut (Vec NativeExprBinding))]) -> Unit
  (mut-set! xs (vec-new #:types (NativeExprBinding))))

(export-c (mvcc_user_groups [s : (Ref SqlAggregates)]) -> (Box (SqlUserGroups NativeAux NativeTarget))
  (box-new (sql-user-groups #:types (NativeAux NativeTarget) s)))

(export-c (mvcc_user_groups_free [s : (Box (SqlUserGroups NativeAux NativeTarget))]
                                 [r : (Mut (SqlFunctions NativeDefinition))]) -> Unit
  (sql-user-finish! (box-unbox s) r))

(define-fn (mvcc_udf_call_cb [_ctx : (Ptr u8)] [_target : (Ref NativeTarget)]
                             [_state : (Mut (SqlUserState NativeAux))]) -> Unit
  (void))

(export-c (mvcc_user_call [s : (Mut (SqlUserGroups NativeAux NativeTarget))]
                          [group : u64] [index : u64] [ctx : (Ptr u8)]) -> bool
  (sql-user-visit! s group index
    (lambda ([f : (Ref NativeTarget)] [state : (Mut (SqlUserState NativeAux))])
      (mvcc_udf_call_cb ctx f state))))

(define-fn (mvcc_agg_finalize_cb [_env : (Ptr u8)] [_custom : (Ptr u8)] [_group : u64] [_idx : u64]
                                 [_user? : bool] [_v : (Mut SqlResultCell)]) -> Unit
  (void))

(export-c (mvcc_aggs_row [s : (Mut SqlAggregates)] [group : u64] [row : (Mut SqlResultRow)]
                          [env : (Ptr u8)] [custom : (Ptr u8)]) -> bool
  (handle (sql-aggs-row! s group row)
    [(SqlFinalize idx user? v) (mvcc_agg_finalize_cb env custom group idx user? v)]))

(export-c (mvcc_aggs_count_row [row : (Mut SqlResultRow)] [count : i64]) -> Unit
  (sql-aggs-count-row! row count))

(export-c (mvcc_aggs_count [s : (Ref SqlAggregates)]) -> i64
  (sql-aggs-count s))

(export-c (mvcc_aggs_reset [s : (Mut SqlAggregates)]) -> Unit
  (sql-aggs-reset! s))

(export-c (mvcc_aggs_direct [s : (Mut SqlAggregates)]
                             [direct : (Ref (Slice i32 n))] [n : u64] [cols : i32] [pk : i32]) -> bool
  (sql-aggs-bind-direct! s direct n cols pk))

(export-c (mvcc_aggs_default [s : (Mut SqlAggregates)] [column : i32]
                              [tag : i32] [subtype : u8] [i : i64] [f : f64]
                              [data : (Ref (Slice u8 n))] [n : u64]) -> Unit
  (sql-aggs-default! s column tag subtype i f data n))

(export-c (mvcc_aggs_record [s : (Mut SqlAggregates)] [rowid : i64]
                            [rec : (Ref (Slice u8 n))] [n : u64]) -> bool
  (handle (sql-aggs-record! s rowid rec n)
    [(SqlCollate a ao an b bo bn coll) (custom-collate a ao an b bo bn coll)]))

(export-c (mvcc_aggs_index [s : (Mut SqlAggregates)] [cols : (Ref (Slice i32 n))]
                           [affs : (Ref (Slice u8 n))] [desc : (Ref (Slice bool n))]
                           [n : u64]) -> bool
  (sql-aggs-bind-index! s cols affs desc n))

(export-c (mvcc_aggs_key [s : (Mut SqlAggregates)] [rowid : i64]
                         [key : (Ref (Slice u8 n))] [n : u64]) -> i32
  (handle (sql-aggs-key! s rowid key n)
    [(SqlCollate a ao an b bo bn coll) (custom-collate a ao an b bo bn coll)]))

(export-c (mvcc_aggs_reduction [s : (Ref SqlAggregates)]
                                [terms : (Ref (Slice SqlAggTerm n))] [n : u64]
                                [cols : i32]) -> (Box ScanAggregate)
  (box-new (sql-aggs-reduction s terms n cols)))

(export-c (mvcc_reduction_column [a : (Ref ScanAggregate)]) -> i32
  (field a column))

(export-c (mvcc_reduction_table [a : (Mut ScanAggregate)] [pk : i32] [has-default : bool]) -> bool
  (sql-reduction-table! a pk has-default))

(export-c (mvcc_reduction_index [a : (Mut ScanAggregate)] [cols : (Ref (Slice i32 n))]
                                [desc : (Ref (Slice bool n))] [n : u64]
                                [pk : i32] [lossless : u32] [affinity : u8]) -> Unit
  (sql-reduction-index! a cols desc n pk lossless affinity))

(export-c (mvcc_reduction_finish [s : (Mut SqlAggregates)] [scan : (Box ScanAggregate)]
                                 [rows : i64]) -> bool
  (let-view ([a (box-deref scan)])
    (sql-reduction-finish! s a rows)))

(export-c (mvcc_reduction_free [scan : (Box ScanAggregate)]) -> Unit (void))

(export-c (mvcc_product_new [table : (Ref SqlColumn)] [rows : u64]) -> (Box SqlProduct)
  (box-new (sql-product-new (deref table) rows)))

(export-c (mvcc_product_free [p : (Box SqlProduct)]) -> Unit (void))

(export-c (mvcc_product_bind [p : (Mut SqlProduct)] [s : (Mut SqlAggregates)] [right : i32]
                             [direct : (Ref (Slice i32 n))] [n : u64]) -> u64
  (sql-product-bind! p s right direct n))

(export-c (mvcc_product_value [p : (Mut SqlProduct)] [tag : i32] [subtype : u8]
                              [i : i64] [f : f64] [data : (Ref (Slice u8 n))] [n : u64]) -> Unit
  (sql-product-value! p tag subtype i f data n))

(export-c (mvcc_engine_agg_product [eng : (Ref DbEngine)] [p : (Mut SqlProduct)]
                                   [s : (Mut SqlAggregates)] [interrupt : (Ptr u8)]) -> i32
  (handle (sql-engine-product! eng p s)
    [(SqlAggInterrupt) (test-flag-interrupted? interrupt)]
    [(SqlCollate a ao an b bo bn coll) (custom-collate a ao an b bo bn coll)]))

(export-c (mvcc_tx_agg_product [tx : (Mut TxState)] [p : (Mut SqlProduct)]
                               [s : (Mut SqlAggregates)] [interrupt : (Ptr u8)]) -> i32
  (handle (sql-tx-product! tx p s)
    [(SqlAggInterrupt) (test-flag-interrupted? interrupt)]
    [(SqlCollate a ao an b bo bn coll) (custom-collate a ao an b bo bn coll)]))

(export-c (mvcc_aggs_format [s : (Mut SqlAggregates)]
                             [fmt : (Ref (Slice u8 n))] [n : u64] [repeat : u64]) -> bool
  (sql-aggs-bind-format! s fmt n repeat))

(export-c (mvcc_aggs_formats [s : (Mut SqlAggregates)] [x : f64]
                             [steps : u64] [interrupt : (Ptr u8)]) -> u64
  (handle (sql-aggs-formats! s x steps)
    [(SqlAggInterrupt) (test-flag-interrupted? interrupt)]))

;; ============================================================================
;; Internal Helpers (Bounds-Checked Fast Span & Slice Marshaling)
;; ============================================================================

(define-fn (copy-bytes-span-to-slice [src : (Ref Bytes)]
                                     [off : u64]
                                     [len : u64]
                                     [out : (Mut (Slice u8 cap))]
                                     [cap : u64]
                                     [out-len : (Mut u64)]) -> i32
  (mut-set! out-len len)
  (if (unlikely (> len cap))
      -2
      (begin
        (when (> len 0)
          (bytes-with-slice #:types (Unit)
            src
            (lambda ([bs : (Ref (Slice u8 slen))] [slen : u64])
              (when (and (<= off slen) (<= len (- slen off)))
                (slice-copy! out 0 bs off len)))))
        0)))

(define-fn (copy-bytes-to-slice [src : (Ref Bytes)]
                                [out : (Mut (Slice u8 cap))]
                                [cap : u64]
                                [out-len : (Mut u64)]) -> i32
  (copy-bytes-span-to-slice src 0 (bytes-len src) out cap out-len))

(define-struct BridgeVarintPos #:layout c
  [pos : u64])

;; ============================================================================
;; 1. MVCC Engine, Wait-Free Snapshots, Unbounded Tx & Group Commit C-ABI
;; ============================================================================

(export-c (mvcc_engine_new) -> (Box DbEngine)
  (box-new (db-engine-new)))

(export-c (mvcc_engine_create_table [eng : (Mut DbEngine)]
                                    [name : (Ref (Slice u8 nlen))]
                                    [nlen : u64]
                                    [schema : (Ref (Slice u8 slen))]
                                    [slen : u64]) -> i32
  (let ([nb (bytes-from-slice name nlen)]
        [sb (bytes-from-slice schema slen)])
    (db-engine-create-table eng nb sb)))

(export-c (mvcc_engine_drop_table [eng : (Mut DbEngine)]
                                  [name : (Ref (Slice u8 nlen))]
                                  [nlen : u64]) -> i32
  (let ([nb (bytes-from-slice name nlen)])
    (if (db-engine-drop-table eng nb) 1 0)))

(export-c (mvcc_tx_delete [tx : (Mut TxState)]
                          [table_id : u32]
                          [key : i64]) -> i32
  (handle
    (begin
      (tx-delete tx table_id key)
      0)
    [(Conflict) -1]))

;; O(1) transactional table truncation (clears table + dependent secondary indexes at commit).
;; Returns 0 on ok, -1 on Conflict (read-only) or TableNotFound.
(export-c (mvcc_tx_truncate_table [tx : (Mut TxState)]
                                  [table_id : u32]) -> i32
  (handle
    (handle
      (begin
        (tx-truncate-table! tx table_id)
        0)
      [(Conflict) -1])
    [(TableNotFound) -1]))

(export-c (mvcc_tx_trunc_count [tx : (Ref TxState)]) -> u64
  (tx-trunc-count tx))

(export-c (mvcc_tx_get_trunc_tid [tx : (Ref TxState)] [idx : u64]) -> i32
  (tx-get-trunc-table-id tx idx))

;; Fast row count of `table_id` visible inside `tx` (returns -1 on TableNotFound).
(export-c (mvcc_tx_table_count [tx : (Mut TxState)] [table_id : u32]) -> i64
  (handle
    (zext i64 (tx-table-count tx table_id))
    [(TableNotFound) -1]))

(export-c (mvcc_tx_idx_range_count [tx : (Mut TxState)]
                                   [index_id : u32]
                                   [lo : (Ref (Slice u8 lolen))]
                                   [lolen : u64]
                                   [hi : (Ref (Slice u8 hilen))]
                                   [hilen : u64]) -> i64
  (let ([lob (bytes-from-slice lo lolen)]
        [hib (bytes-from-slice hi hilen)])
    (tx-idx-range-count tx index_id lob hib)))

;; SSI-tracked O(log N + limit) DESCENDING offset-jumping primary-key range scan (-1 on TableNotFound).

;; SSI-tracked O(log N) primary-key range-edge lookup (1=found, 0=empty, -1=TableNotFound, -2=buf too small).
;; Largest live rowid of `table_id` in `tx` (SSI-tracked, like a whole-table range edge):
;; 1 found (`out_key` set), 0 table empty, -1 table not found.

(export-c (mvcc_tx_write_count [tx : (Ref TxState)]) -> u64
  (tx-write-count tx))

(export-c (mvcc_tx_idx_write_count [tx : (Ref TxState)]) -> u64
  (tx-idx-write-count tx))

(export-c (mvcc_tx_read_key_count [tx : (Ref TxState)]) -> u64
  (tx-read-key-count tx))

(export-c (mvcc_tx_read_range_count [tx : (Ref TxState)]) -> u64
  (tx-read-range-count tx))

;; Crash-Atomic Staged Transactional DDL inside `TxState` (0 disk writes until COMMIT)

(export-c (mvcc_drop_rules_new [width : u64]) -> (Box SqlDropRules)
  (box-new (sql-drop-rules-new width)))

(export-c (mvcc_drop_key [rules : (Mut SqlDropRules)] [cols : (Ref (Slice i32 n))]
                          [n : u64] [deferred : bool]) -> bool
  (sql-drop-key! rules cols n deferred))

(export-c (mvcc_drop_check [tx : (Mut TxState)] [tm : (Ref BvTableMeta)]
                            [rules : (Ref SqlDropRules)] [deferred : (Mut bool)] [flag : (Ptr u8)]) -> i32
  (handle (sql-drop-check! tx tm rules deferred)
    [(WriteInterrupted) (test-flag-interrupted? flag)]))

(export-c (mvcc_drop_rules_free [rules : (Box SqlDropRules)]) -> Unit
  (void))

(export-c (mvcc_populate_index [eng : (Ref DbEngine)] [tx : (Mut TxState)] [tm : (Ref BvTableMeta)]
                               [cols : (Ref (Slice SqlIndexColumn n))] [n : u64] [unique : bool]
                               [name : (Ref (Slice u8 nn))] [nn : u64]
                               [sql : (Ref (Slice u8 ns))] [ns : u64] [flag : (Ptr u8)]) -> i32
  (handle (sql-populate-index! eng tx tm cols n unique #f name nn sql ns)
    [(SqlCollate a ao an b bo bn coll) (custom-collate a ao an b bo bn coll)]
    [(WriteInterrupted) (test-flag-interrupted? flag)]))

(export-c (mvcc_tx_ddl_savepoint [tx : (Ref TxState)]) -> u64
  (tx-ddl-savepoint tx))

(export-c (mvcc_tx_find_index [tx : (Ref TxState)]
                              [name : (Ref (Slice u8 nlen))]
                              [nlen : u64]) -> i32
  (let ([nb (bytes-from-slice name nlen)])
    (tx-find-index tx nb)))

;; Secondary Index DDL, Wait-Free Epoch Reads & Transactional SSI C-ABI
(export-c (mvcc_engine_create_index [eng : (Mut DbEngine)]
                                    [table_id : u32]
                                    [name : (Ref (Slice u8 nlen))]
                                    [nlen : u64]) -> i32
  (let ([nb (bytes-from-slice name nlen)])
    (db-engine-create-index eng table_id nb)))

(export-c (mvcc_engine_create_index_with_sql [eng : (Mut DbEngine)]
                                             [table_id : u32]
                                             [name : (Ref (Slice u8 nlen))]
                                             [nlen : u64]
                                             [sql : (Ref (Slice u8 slen))]
                                             [slen : u64]) -> i32
  (let ([nb (bytes-from-slice name nlen)]
        [sb (bytes-from-slice sql slen)])
    (db-engine-create-index-with-sql eng table_id nb sb)))

;; The caller owns these immutable bounds for the duration of the scan.

(export-c (mvcc_engine_idx_count_fast [eng : (Ref DbEngine)]
                                      [index_id : u32]) -> i64
  (db-engine-idx-count-fast eng index_id))

;; The snapshot scan can abort at once. A transaction scan suppresses
;; subsequent evaluations and completes SSI range registration.

(export-c (mvcc_tx_agg_table [tx : (Mut TxState)] [table_id : u32]
                             [lo : i64] [hi : i64] [a : (Mut ScanAggregate)]
                             [interrupt : (Ptr u8)]) -> i64
  (let ([scratch (bytes-empty)])
    (handle
      (begin
        (handle
          (tx-scan-range-span tx table_id lo hi)
          [(EmitKvSpan k buf off len) (table-aggregate-row! a scratch k buf off len)])
        (field a rows))
      [(SqlAggInterrupt) (test-flag-interrupted? interrupt)]
      [(TableNotFound) -1])))

;; The connection owns this cache across prepare, execution and EXPLAIN.
(export-c (mvcc_stats_new) -> (Box SqlStats) (box-new (sql-stats-empty)))

(export-c (mvcc_stats_reset [s : (Mut SqlStats)]) -> Unit (mut-set! s (sql-stats-empty)))

(export-c (mvcc_stats_free [s : (Box SqlStats)]) -> Unit (void))

(export-c (mvcc_stats_table [s : (Mut SqlStats)] [eng : (Ref DbEngine)] [source : u64]
                            [gen : u64] [published : u64] [id : u32]) -> i64
  (sql-stats-table! s eng source gen published id))

(export-c (mvcc_stats_index [s : (Mut SqlStats)] [eng : (Ref DbEngine)] [source : u64]
                            [gen : u64] [published : u64] [id : u32] [desc : bool]
                            [out : (Mut IdxSampleStats)]) -> bool
  (let ([st (sql-stats-index! s eng source gen published id desc)])
    (mut-set! out st)
    (field st valid)))

(export-c (mvcc_stats_tx_index [s : (Mut SqlStats)] [tx : (Mut TxState)] [source : u64]
                               [gen : u64] [id : u32] [desc : bool]
                               [out : (Mut IdxSampleStats)]) -> bool
  (let ([st (sql-stats-tx-index! s tx source gen id desc)])
    (mut-set! out st)
    (field st valid)))

(export-c (mvcc_stats_estimate [st : (Ref IdxSampleStats)] [rows : i64]
                               [probes : i32] [equal : i32]) -> i64
  (sql-stats-estimate st rows probes equal))

(export-c (mvcc_stats_skip [st : (Ref IdxSampleStats)] [counted : bool] [best : i64]) -> bool
  (sql-stats-skip? st counted best))

(export-c (mvcc_stats_fanout [st : (Ref IdxSampleStats)]) -> f64
  (sql-stats-fanout st))

;; ============================================================================
;; Stateful MVCC Pull Cursors (Volcano O(1) Amortized Streaming)
;; ============================================================================

;; `mvcc_tx_idx_first_in_range` for a UNIQUE check (`lo` a key prefix, `hi` = `lo` + 9 x 0xFF).

(export-c (mvcc_tx_commit [eng : (Mut DbEngine)]
                          [tx : (Ref TxState)]
                          [out_new_ver : (Mut u64)]) -> i32
  (handle
    (let ([nv (db-engine-commit eng tx)])
      (mut-set! out_new_ver nv)
      0)
    [(Conflict) 1]))

;; Tier 3 deferred single-writer object commit (RAM only; 0 = ok, 1 = Conflict, -1 = DiskIO).

;; Stateful Group Commit (`CommitBatch`) C-ABI

;; Validate and apply one transaction into `batch`. Returns 0 on ok, 1 on Conflict,
;; 2 on page DiskIO error, 3 on page Corrupt error.

;; Publish coalesced in-memory batch (consumes Box CommitBatch; returns committed tx count).

;; Publish coalesced CoW batch durably (consumes Box CommitBatch; returns committed tx count >= 0 or -1 on DiskIO).

;; Publish coalesced CoW/object batch durably (consumes Box CommitBatch).
;; Returns committed tx count (>= 0), -1 on DiskIO, or -2 on CasConflict (HTTP 412).

;; Publish coalesced object batch in RAM only (Tier 3 deferred mode; consumes Box CommitBatch).
;; Returns committed tx count (>= 0) or -1 on DiskIO.

;; ============================================================================
;; 2. SQLite 3 Binary Record Codec (`sqlite/format.rkt`)
;; ============================================================================

(export-c (mvcc_write_view [tx : (Mut TxState)] [tid : u32] [view : (Ref SqlWriteView)]) -> i32
  (sql-put-view! tx tid view))

(export-c (mvcc_write_start [rec : (Mut SqlWriteRecord)] [n : u64]) -> i32
  (sql-write-start! rec n))

(export-c (mvcc_write_bind [rec : (Mut SqlWriteRecord)] [i : u64]
                           [src : (Ref (Slice u8 n))] [n : u64]) -> bool
  (sql-write-bind! rec i src n))

(export-c (mvcc_write_finish [tx : (Mut TxState)] [tid : u32] [id : i64]
                             [rec : (Mut SqlWriteRecord)]) -> i32
  (sql-write-finish! tx tid id rec))

(export-c (mvcc_rec_encode_cols [tags : (Ref (Slice i32 n))]
                                [ivals : (Ref (Slice i64 n))]
                                [fvals : (Ref (Slice f64 n))]
                                [blob_buf : (Ref (Slice u8 blen))]
                                [blen : u64]
                                [offs : (Ref (Slice u64 n))]
                                [lens : (Ref (Slice u64 n))]
                                [n : u64]
                                [out_buf : (Mut (Slice u8 cap))]
                                [cap : u64]
                                [out_len : (Mut u64)]) -> i32
  (sql-encode-columns! tags ivals fvals blob_buf blen offs lens n out_buf cap out_len))

;; Use the same codec but lend it the storage owned by tx-put. The bytes
;; entering the transaction never alias the caller's bindings or cursor.
(export-c (mvcc_tx_put_cols [tx : (Mut TxState)]
                            [table_id : u32]
                            [key : i64]
                            [tags : (Ref (Slice i32 n))]
                            [ivals : (Ref (Slice i64 n))]
                            [fvals : (Ref (Slice f64 n))]
                            [blob_buf : (Ref (Slice u8 blen))]
                            [blen : u64]
                            [offs : (Ref (Slice u64 n))]
                            [lens : (Ref (Slice u64 n))]
                            [n : u64]) -> i32
  (sql-put-columns! tx table_id key tags ivals fvals blob_buf blen offs lens n))

;; Zero-allocation, Z3 bounds-proven SQLite 3 binary record decoders operating
;; directly over `(Ref (Slice u8 n))` (ZERO `bytes-from-slice` malloc/free!).
(define-fn (bridge-rec-col-count-slice [buf : (Ref (Slice u8 n))] [n : u64]) -> u64
  #:effects (Corrupt)
  (let ([vp (BridgeVarintPos 0)])
    (let ([hdr-size (let-view #:mut ([pm (field vp pos)])
                      (decode-varint buf n pm))])
      (let ([pos0 (field vp pos)])
        (when (or (< hdr-size pos0) (> hdr-size n))
          (perform Corrupt))
        (loop ([pos : u64 pos0]
               [body-off : u64 hdr-size]
               [count : u64 0])
          #:invariant (and (<= pos hdr-size) (and (<= hdr-size n) (<= body-off n)))
          (if (< pos hdr-size)
              (begin
                (set-field! vp pos pos)
                (let ([st (let-view #:mut ([pm (field vp pos)])
                            (decode-varint buf n pm))])
                  (let ([p1 (field vp pos)])
                    (when (or (<= p1 pos) (> p1 hdr-size))
                      (perform Corrupt))
                    (if (= st 11)
                        (begin
                          (when (>= p1 hdr-size) (perform Corrupt))
                          (set-field! vp pos p1)
                          (let ([ext (let-view #:mut ([pm (field vp pos)])
                                       (decode-varint buf n pm))])
                            (let ([p2 (field vp pos)])
                              (when (or (<= p2 p1) (> p2 hdr-size))
                                (perform Corrupt))
                              (let ([blen (ext-serial-body-len ext)])
                                (when (> blen (- n body-off))
                                  (perform Corrupt))
                                (recur p2 (+ body-off blen) (+ count 1))))))
                        (let ([blen (serial-type-body-len st)])
                          (when (> blen (- n body-off))
                            (perform Corrupt))
                          (recur p1 (+ body-off blen) (+ count 1)))))))
              count))))))

(export-c (mvcc_rec_col_count [rec : (Ref (Slice u8 rlen))] [rlen : u64]) -> i64
  (handle
    (zext i64 (bridge-rec-col-count-slice rec rlen))
    [(Corrupt) -1]))

;; ============================================================================
;; 3. Composite Secondary Index Key Codec & CoW KBTree (`key-codec.rkt`, `kbtree.rkt`)
;; ============================================================================

(export-c (mvcc_key_encode_val [tag : i32]
                               [ival : i64]
                               [fval : f64]
                               [buf : (Ref (Slice u8 blen))]
                               [blen : u64]
                               [coll : u8]
                               [desc : i32]
                               [out_buf : (Mut (Slice u8 cap))]
                               [cap : u64]
                               [out_len : (Mut u64)]) -> i32
  (let ([size (key-write-value! tag ival fval buf blen coll (!= desc 0) out_buf cap)])
    (mut-set! out_len size)
    (cond [(= size 0) -1] [(> size cap) -2] [else 0])))

;; Encode `n` columns (0 <= n <= 16) in exact SQLite index sort order with per-column
;; collation & DESC flags, optionally appending an 8-byte ordered rowid suffix.
;; Returns 0 on ok, -2 if output exceeds `cap`, -1 if `n > 16`.
(export-c (mvcc_key_encode_cols [tags : (Ref (Slice i32 n))]
                                [ivals : (Ref (Slice i64 n))]
                                [fvals : (Ref (Slice f64 n))]
                                [blob_buf : (Ref (Slice u8 blen))]
                                [blen : u64]
                                [offs : (Ref (Slice u64 n))]
                                [lens : (Ref (Slice u64 n))]
                                [colls : (Ref (Slice u8 n))]
                                [descs : (Ref (Slice u8 n))]
                                [n : u64]
                                [append_rowid : i32]
                                [rowid : i64]
                                [out_buf : (Mut (Slice u8 cap))]
                                [cap : u64]
                                [out_len : (Mut u64)]) -> i32
  (if (> n 16)
      -1
      (let ([out (bytes-with-cap (+ (* n 16) 8))])
        (for-index ([i n])
          (let ([tg (slice-ref tags i)]
                [iv (slice-ref ivals i)]
                [fv (slice-ref fvals i)]
                [of (slice-ref offs i)]
                [ln (slice-ref lens i)]
                [cl (slice-ref colls i)]
                [ds (slice-ref descs i)])
            (let ([val
                   (cond
                     [(= tg 1) (SqlInt iv)]
                     [(= tg 2) (SqlReal fv)]
                     [(or (= tg 3) (= tg 4))
                      (let ([bs (if (and (<= of blen) (<= ln (- blen of)))
                                    (let-view ([sub (sub-slice blob_buf of ln)])
                                      (bytes-from-slice sub ln))
                                    (bytes-empty))])
                        (if (= tg 3) (SqlText bs) (SqlBlob bs)))]
                     [else (SqlNull)])])
              (key-encode-val! out val cl (!= ds 0)))))
        (when (!= append_rowid 0)
          (key-encode-rowid-suffix! out rowid))
        (copy-bytes-to-slice out out_buf cap out_len))))

;; ============================================================================
;; 5. SQLite Scalar & Aggregate Functions + Comparisons (`sqlite/funcs.rkt`, `value.rkt`)
;; ============================================================================

(export-c (mvcc_sql_fn_id [name : (Ref (Slice u8 nlen))] [nlen : u64]) -> u32
  (sql-fn-id-from-slice name nlen))

(export-c (mvcc_i64_f64_cmp [i : i64] [f : f64]) -> i32
  (sql-cmp-i64-f64 i f))

(export-c (mvcc_sql_val_hash [t : i32] [i : i64] [f : f64]
                             [s : (Ref (Slice u8 n))] [n : u64] [coll : u8]) -> u64
  (bv-hash-value t i f s n coll))

(export-c (mvcc_sql_like [str : (Ref (Slice u8 slen))] [slen : u64]
                         [pat : (Ref (Slice u8 plen))] [plen : u64]) -> i32
  (if (sql-like? str slen pat plen -1) 1 0))

(export-c (mvcc_sql_like_escape [str : (Ref (Slice u8 n))] [n : u64]
                                 [pat : (Ref (Slice u8 m))] [m : u64] [escape : i32]) -> i32
  (if (sql-like? str n pat m escape) 1 0))

(export-c (mvcc_sql_glob [str : (Ref (Slice u8 n))] [n : u64]
                         [pat : (Ref (Slice u8 m))] [m : u64]) -> i32
  (if (sql-glob-nul? str n pat m) 1 0))

(export-c (mvcc_sql_utf8_count [s : (Ref (Slice u8 n))] [n : u64]) -> i64
  (sext i64 (slice-utf8-count s n 0 n)))

(export-c (mvcc_sql_substr_span [s : (Ref (Slice u8 n))] [n : u64] [text : bool]
                                [start : i64] [len : i64] [has-len : bool]
                                [out-len : (Mut u64)]) -> u64
  (sql-substr-span! s n text start len has-len out-len))

(export-c (mvcc_sql_integer_op [op : i32] [a : i64] [b : i64] [out : (Mut i64)]) -> bool
  (sql-integer-op! op a b out))

;; Materialized queries use the same slice readers as the streaming VM.
;; Return plain offsets, never a pointer into the supplied record.
(export-c (mvcc_decode_record [rec : (Ref (Slice u8 n))] [n : u64] [rowid : i64]
                              [pk : i32] [mask : u64] [out : (Mut (Slice BvCell cols))]
                              [cols : u64] [info : (Mut RecordInfo)]) -> i32
  (when (> cols 64) (return -1))
  (let* ([scratch (bytes-empty)]
         [end (bv-decode-record! rec n rowid pk mask 0 #f scratch out cols info)])
    (if (<= end cols) (trunc i32 end) -1)))

(export-c (mvcc_decode_numeric [rec : (Ref (Slice u8 n))] [n : u64] [col : i32]
                               [ival : (Mut i64)] [fval : (Mut f64)]) -> i32
  (let* ([scratch (bytes-empty)]
         [v (bv-decode-table-column! rec n 0 (zext u64 col) scratch)])
    (cond
      [(= (field v tag) 0) -1]
      [(= (field v tag) 1) (mut-set! ival (field v ival)) 1]
      [(= (field v tag) 2) (mut-set! fval (field v fval)) 2]
      [else 0])))

(export-c (mvcc_idx_col_len [key : (Ref (Slice u8 n))] [n : u64] [pos : u64] [desc : bool]) -> u64
  (bv-idx-col-len-at key n pos desc))

;; A plain ascending key borrows the input. DESC or escaped bytes
;; are decoded into the caller's initially empty, owned scratch buffer.
(export-c (mvcc_idx_decode [key : (Ref (Slice u8 n))] [n : u64] [pos : u64]
                           [desc : bool] [aff : u8] [scratch : (Mut Bytes)]
                           [out : (Mut BvCell)]) -> u64
  (let ([result (bv-decode-idx-col-at! key n pos 0 desc aff #f scratch)])
    (if (field result ok)
        (begin (mut-set! out (field result cell)) (field result next))
        0)))

(export-c (mvcc_column_affinity [s : (Ref (Slice u8 n))] [n : u64]) -> u8
  (let ([slab (bytes-empty)])
    (compute-affinity-span s n slab (span-sql 0 n))))

(export-c (mvcc_numeric_affinity [t : i32] [i : i64] [f : f64]
                                 [s : (Ref (Slice u8 n))] [n : u64]
                                 [aff : u8] [out : (Mut BvCell)]) -> Unit
  (mut-set! out (bv-apply-numeric (BvCell t 0 0 0 (bv-num-of t i f) 0 n) aff s n)))

(export-c (mvcc_exact_pk [t : i32] [i : i64] [f : f64]
                         [s : (Ref (Slice u8 n))] [n : u64]
                         [aff : u8] [out : (Mut i64)]) -> i32
  (let* ([c (BvCell t 0 0 0 (bv-num-of t i f) 0 n)]
         [result (bv-value-to-exact-pk c aff s n)])
    (if (field result ok)
        (begin (mut-set! out (field result val)) 1)
        0)))

(export-c (mvcc_rowids_new) -> (Box SqlRowids)
  (box-new (sql-rowids-new)))

(export-c (mvcc_rowids_insert [s : (Mut SqlRowids)] [id : i64]) -> bool
  (sql-rowids-insert! s id))

(export-c (mvcc_rowids_free [s : (Box SqlRowids)]) -> Unit
  (void))

(export-c (mvcc_integrity_new [tx : (Ref TxState)] [tid : u32] [t : (Ref SqlTable)]
                              [indexes : (Ref SqlIndexes)] [registry : (Ref SqlCollations)]
                              [full : bool]) -> (Box SqlIntegrity)
  (box-new (sql-integrity-new tx tid t indexes registry full)))

(export-c (mvcc_integrity_status [s : (Ref SqlIntegrity)]) -> i32
  (field s status))

(export-c (mvcc_integrity_mask [s : (Ref SqlIntegrity)]) -> u64
  (field s mask))

(export-c (mvcc_integrity_issue [s : (Ref SqlIntegrity)] [i : u64] [out : (Mut SqlIntegrityIssue)]) -> bool
  (sql-integrity-issue! s i out))

(export-c (mvcc_integrity_packed [s : (Mut SqlIntegrity)] [tx : (Mut TxState)]
                                 [tm : (Ref BvTableMeta)] [flag : (Ptr u8)]) -> i32
  (handle (sql-integrity-packed! s tx tm)
    [(WriteInterrupted) (test-flag-interrupted? flag)]))

(export-c (mvcc_integrity_counts [s : (Mut SqlIntegrity)]) -> Unit
  (sql-integrity-counts! s))

(export-c (mvcc_integrity_free [s : (Box SqlIntegrity)]) -> Unit
  (void))

(export-c (mvcc_unique_keys_new) -> (Box SqlUniqueKeys)
  (box-new (sql-unique-keys-new)))

(export-c (mvcc_duplicate_key [set : (Mut SqlUniqueKeys)] [idx : u32]
                              [key : (Ref (Slice u8 n))] [n : u64]) -> bool
  (sql-duplicate-key! set idx key n))

(export-c (mvcc_unique_keys_free [s : (Box SqlUniqueKeys)]) -> Unit
  (void))

(export-c (mvcc_bulk_column [p : (Mut SqlBulkPlan)] [from : i32] [to : i32] [aff : u8]) -> bool
  (sql-bulk-column! p from to aff))

(export-c (mvcc_bulk_size [p : (Mut SqlBulkPlan)] [tx : (Mut TxState)]
                           [filtered? : bool]) -> u64
  (sql-bulk-size! p tx filtered?))

(export-c (mvcc_bulk_prepare [tx : (Mut TxState)] [s : (Mut SqlBulk)] [filtered? : bool]
                              [last-id : (Mut i64)] [flag : (Ptr u8)]) -> i32
  (handle
    (sql-bulk-prepare! tx s filtered? last-id)
    [(WriteInterrupted) (test-flag-interrupted? flag)]))

(export-c (mvcc_bulk_track [s : (Mut SqlBulk)] [id : i64]
                            [rec : (Ref (Slice u8 n))] [n : u64]) -> bool
  (sql-bulk-track! s id rec n))

(export-c (mvcc_bulk_clear [s : (Mut SqlBulk)]) -> Unit
  (sql-bulk-clear! s))

(export-c (mvcc_bulk_key [tags : (Mut (Slice u8 cap))] [values : (Mut (Slice i64 cap))]
                         [cap : u64] [k : i32] [v : i64] [add? : bool]) -> bool
  (sql-bulk-key! tags values cap k v add?))

(export-c (mvcc_file_uri [s : (Ref (Slice u8 n))] [n : u64]
                         [path : (Mut (Slice u8 cap))] [cap : u64] [flags : (Mut i32)]) -> i32
  (sql-file-uri! s n path cap flags))

(export-c (mvcc_join_bounds [lo : (Mut SqlIndexKey)] [hi : (Mut SqlIndexKey)]
                             [tag : i32] [i : i64] [f : f64] [data : (Ref (Slice u8 n))] [n : u64]
                             [left : u8] [right : u8] [coll : u8] [desc : bool]) -> bool
  (sql-join-bounds! lo hi tag i f data n left right coll desc))

(export-c (mvcc_pipeline [sources : (Ref (Slice SqlPipelineSource n))]
                          [order : (Ref (Slice SqlPipelineLookup n))] [n : u64]
                          [preds : (Mut (Slice SqlJoinPredicate np))] [np : u64]
                          [items : i32] [estimate : f64] [out : (Mut SqlPipeline)]) -> bool
  (sql-pipeline! sources order n preds np items estimate out))

(export-c (mvcc_pipeline_bind [plan : (Mut SqlPipeline)] [driver : bool] [slot : u64]
                               [src : i32] [col : i32] [left : u8] [right : u8]) -> bool
  (sql-pipeline-bind! plan driver slot src col left right))

(export-c (mvcc_pipeline_cache [plan : (Mut SqlPipeline)] [k : (Ref SqlPipelineCache)]) -> bool
  (sql-pipeline-cache! plan k))

(export-c (mvcc_pipeline_valid [plan : (Ref SqlPipeline)] [catalog : u64] [sequence : u64]
                              [sources : i32] [items : i32]) -> bool
  (sql-pipeline-valid? plan catalog sequence sources items))

(export-c (mvcc_pipeline_save [plan : (Ref SqlPipeline)]) -> (Box SqlPipeline)
  (box-new (deref plan)))

(export-c (mvcc_pipeline_free [plan : (Box SqlPipeline)]) -> Unit
  (void))

(export-c (mvcc_join_shape [inputs : (Ref (Slice SqlJoinInput n))] [n : u64]
                           [outer : bool] [ordered : bool] [distinct : bool] [topk : bool]
                           [out : (Mut SqlJoinShape)]) -> bool
  (sql-join-shape! inputs n outer ordered distinct topk out))

(export-c (mvcc_join_estimate [out : (Mut SqlJoinSource)] [rows : i64] [filters : i32]
                              [access : (Ref SqlJoinAccess)]) -> bool
  (sql-join-estimate! out rows filters access))

(export-c (mvcc_join_action [out : (Mut SqlJoinAction)] [source : (Ref SqlJoinSource)]
                            [terms : (Ref SqlJoinTerms)] [method : i32] [base : bool]
                            [fanout : f64] [actual : u64] [estimate : f64] [ordered : bool]) -> Unit
  (sql-join-action! out source terms method base fanout actual estimate ordered))

(export-c (mvcc_join_push [terms : (Mut (Slice SqlJoinPredicate np))] [np : u64]
                          [allowed : u64] [nullable : u64]
                          [counts : (Mut (Slice i32 nt))] [nt : u64]) -> Unit
  (sql-join-push! terms np allowed nullable counts nt))

(export-c (mvcc_join_step [terms : (Mut (Slice SqlJoinPredicate np))] [np : u64]
                          [joined : u64] [key-sources : u64] [candidate : i32] [preferred : i32]
                          [on : bool] [push-right : bool] [out : (Mut SqlJoinTerms)]) -> bool
  (sql-join-step! terms np joined key-sources candidate preferred on push-right out))

(export-c (mvcc_sql_order_joins [tables : (Ref (Slice SqlJoinSource nt))] [nt : u64]
                                [edges : (Mut (Slice SqlJoinEdge ne))] [ne : u64]
                                [terms : (Ref (Slice SqlJoinPredicate np))] [np : u64]
                                [out : (Mut (Slice SqlJoinStep nt))]) -> bool
  (sql-order-joins! tables nt edges ne terms np out))

(export-c (mvcc_join_lookup [s : (Mut SqlJoinLookup)] [column : i32]
                            [aff-l : u8] [coll-l : u8] [strength : i32]
                            [aff-r : u8] [coll-r : u8] [right-first : bool]) -> Unit
  (sql-join-lookup! s column aff-l coll-l strength aff-r coll-r right-first))

(export-c (mvcc_join_candidate [s : (Mut SqlJoinLookup)] [fanout : f64]
                               [width : i32] [coll : u8] [unique : bool]) -> bool
  (sql-join-candidate! s fanout width coll unique))

(export-c (mvcc_projection [nc : u64] [ni : u64] [has-rowid : bool]) -> (Box SqlProjection)
  (box-new (sql-projection nc ni has-rowid)))

(export-c (mvcc_projection_input [s : (Mut SqlProjection)]
                                 [table : (Ref (Slice u8 nt))] [nt : u64] [qualified : bool]
                                 [col : (Ref (Slice u8 nc))] [nc : u64] [named : bool]
                                 [hidden : bool]) -> Unit
  (sql-projection-input! s table nt qualified col nc named hidden))

(export-c (mvcc_projection_item [s : (Mut SqlProjection)] [star : bool]
                                [table : (Ref (Slice u8 nt))] [nt : u64] [qualified : bool]
                                [col : (Ref (Slice u8 nc))] [nc : u64] [named : bool]
                                [rowid : bool]) -> i32
  (sql-projection-item! s star table nt qualified col nc named rowid))

(export-c (mvcc_projection_slot [s : (Ref SqlProjection)] [i : u64]
                                [out : (Mut SqlProjectionSlot)]) -> bool
  (sql-projection-slot! s i out))

(export-c (mvcc_projection_free [s : (Box SqlProjection)]) -> Unit
  (void))

(export-c (mvcc_join_names) -> (Box SqlJoinNames)
  (box-new (sql-join-names)))

(export-c (mvcc_join_column [s : (Mut SqlJoinNames)] [right : bool]
                            [name : (Ref (Slice u8 n))] [n : u64] [named : bool]
                            [table : (Ref (Slice u8 m))] [m : u64] [qualified : bool]
                            [aff : u8] [coll : u8]) -> Unit
  (sql-join-column! s right name n named table m qualified aff coll))

(export-c (mvcc_join_using [s : (Mut SqlJoinNames)] [name : (Ref (Slice u8 n))] [n : u64]) -> Unit
  (sql-join-using! s name n))

(export-c (mvcc_join_layout [names : (Box SqlJoinNames)] [natural : bool] [bounded : bool]
                            [pk : i32] [out : (Mut SqlJoinLayout)]) -> Unit
  (let-view ([s (box-deref names)])
    (sql-join-layout! s natural bounded pk out)))

(export-c (mvcc_join_map [skip : u64] [left : i32] [out : (Mut (Slice i32 n))] [n : u64]) -> i32
  (sql-join-map! skip left out n))

(export-c (mvcc_restore_columns [order : (Ref (Slice i32 n))] [widths : (Ref (Slice i32 n))] [n : u64]
                                [out : (Mut (Slice i32 m))] [m : u64]) -> bool
  (sql-restore-columns! order widths n out m))

(export-c (mvcc_stream_joins [sources : (Ref (Slice SqlJoinSource nt))] [nt : u64]
                             [edges : (Ref (Slice SqlJoinEdge ne))] [ne : u64]
                             [base : (Ref (Slice SqlJoinStep nt))]
                             [driver : i32] [ordered : bool] [bounded : bool]
                             [offset : u64] [limit : u64] [out : (Mut (Slice SqlJoinStep nt))]) -> bool
  (sql-stream-joins! sources nt edges ne base driver ordered bounded offset limit out))

;; SQL formatting and plan buffers. An ABI-owned Bytes starts zeroed.
;; A caller either releases it here or transfers the allocation to SQLite.
(export-c (mvcc_buffer_free [out : (Mut Bytes)]) -> Unit
  (mut-set! out (bytes-empty)))

(export-c (mvcc_text_append [out : (Mut Bytes)] [s : (Ref (Slice u8 n))] [n : u64]) -> Unit
  (sql-append-text! out s n))

(export-c (mvcc_text_push [out : (Mut Bytes)] [c : u8]) -> Unit
  (bytes-push! out c)
  (sql-terminate! out))

(export-c (mvcc_text_value [out : (Mut Bytes)] [literal : bool] [tag : i32] [i : i64] [f : f64]
                           [s : (Ref (Slice u8 n))] [n : u64]) -> Unit
  (sql-append-value! out literal tag i f s n))

(export-c (mvcc_column_lossless [c : (Ref SqlIndexColumn)]) -> bool
  (sql-column-lossless? (deref c)))

(export-c (mvcc_index_coverage [cols : (Ref (Slice SqlIndexColumn n))] [n : u64]
                               [width : i32] [pk : i32]) -> u64
  (sql-index-coverage cols n width pk))

(export-c (mvcc_buckets_new [hint : u64]) -> (Box SqlBuckets)
  (box-new (sql-buckets-new hint)))

(export-c (mvcc_bucket_add [b : (Mut SqlBuckets)] [h : u64] [row : u64]) -> Unit
  (sql-bucket-add! b h row))

(export-c (mvcc_bucket_next [b : (Ref SqlBuckets)] [h : u64] [cursor : (Mut u64)]) -> i64
  (sql-bucket-next! b h cursor))

(export-c (mvcc_buckets_free [b : (Box SqlBuckets)]) -> Unit
  (void))

(export-c (mvcc_window_id [name : (Ref (Slice u8 n))] [n : u64] [star : bool]) -> u32
  (sql-window-id (bytes-from-slice name n) star))

(export-c (mvcc_window [spec : (Ref SqlWindowSpec)]
                       [rows : (Mut (Slice SqlWindowRow n))] [n : u64]) -> Unit
  (sql-window! spec rows n))

(define-fn (mvcc_custom_collate [a : (Ref (Slice u8 n))] [n : u64]
                                [b : (Ref (Slice u8 m))] [m : u64] [_coll : u8]) -> i32
  (let ([k (min n m)])
    (loop ([i : u64 0]) #:invariant (<= i k)
      (if (< i k)
          (let ([ca (slice-ref a i)] [cb (slice-ref b i)])
            (cond [(< ca cb) -1]
                  [(> ca cb) 1]
                  [else (recur (+! i 1))]))
          (cond [(< n m) -1]
                [(> n m) 1]
                [else 0])))))

(define-fn (custom-collate [a : (Ref Bytes)] [ao : u64] [an : u64]
                           [b : (Ref Bytes)] [bo : u64] [bn : u64] [coll : u8]) -> i32
  (bytes-with-slice #:types (i32) a
    (lambda ([xs : (Ref (Slice u8 n))] [n : u64])
      (bytes-with-slice #:types (i32) b
        (lambda ([ys : (Ref (Slice u8 m))] [m : u64])
          (if (and (<= ao n) (<= an (- n ao)) (<= bo m) (<= bn (- m bo)))
              (let-view ([xa (sub-slice xs ao an)] [yb (sub-slice ys bo bn)])
                (mvcc_custom_collate xa an yb bn coll))
              0))))))

;; Columns in a result own their names. Input labels are borrowed until
;; the corresponding checked copy returns, including plan-arena names.
(export-c (mvcc_columns_init [s : (Mut SqlResultColumns)] [n : u64]) -> Unit
  (sql-columns-init! s n))

(export-c (mvcc_columns_drop [s : (Mut SqlResultColumns)]) -> Unit
  (sql-columns-drop! s))

(export-c (mvcc_column_name [cols : (Mut (Slice SqlResultColumn n))] [n : u64]
                            [i : u64]
                            [name : (Ref (Slice u8 m))] [m : u64] [present : bool]) -> bool
  (sql-column-name! cols n i name m present))

(export-c (mvcc_columns_qualify [cols : (Mut (Slice SqlResultColumn n))] [n : u64]
                                [label : (Ref (Slice u8 len))] [len : u64] [view : bool]) -> Unit
  (sql-columns-qualify! cols n label len view))

(export-c (mvcc_columns_cte [dst : (Mut (Slice SqlResultColumn n))]
                            [src : (Ref (Slice SqlResultColumn n))] [n : u64]
                            [label : (Ref (Slice u8 len))] [len : u64]) -> Unit
  (sql-columns-cte! dst src n label len))

(export-c (mvcc_columns_clear [cols : (Mut (Slice SqlResultColumn n))] [n : u64]) -> Unit
  (sql-columns-clear! cols n))

(export-c (mvcc_stmt_meta_push [m : (Mut SqlStmtMeta)]
                               [name : (Ref (Slice u8 nl))] [nl : u64] [has-name : bool]
                               [decl : (Ref (Slice u8 dl))] [dl : u64] [has-decl : bool]
                               [dbn  : (Ref (Slice u8 bl))] [bl : u64] [has-db   : bool]
                               [tbl  : (Ref (Slice u8 tl))] [tl : u64] [has-tbl  : bool]
                               [orig : (Ref (Slice u8 ol))] [ol : u64] [has-orig : bool]) -> Unit
  (sql-stmt-meta-push! m name nl has-name decl dl has-decl dbn bl has-db tbl tl has-tbl orig ol has-orig))

(export-c (mvcc_stmt_meta_set_name [m : (Mut SqlStmtMeta)] [idx : u64]
                                   [name : (Ref (Slice u8 nl))] [nl : u64] [has-name : bool]) -> bool
  (sql-stmt-meta-set-name! m idx name nl has-name))

(export-c (mvcc_stmt_meta_drop [m : (Mut SqlStmtMeta)]) -> Unit
  (sql-stmt-meta-clear! m))

(export-c (mvcc_scan_collector_push [sc : (Mut SqlScanCollector)] [key : i64]
                                    [val : (Ref (Slice u8 vlen))] [vlen : u64]) -> Unit
  (let ([ev (if (unsafe (ptr-null? (slice-as-ptr val))) 0 vlen)])
    (let-view ([vs (sub-slice val 0 ev)])
      (sql-scan-collector-push! sc key vs ev))))

(export-c (mvcc_scan_collector_drop [sc : (Mut SqlScanCollector)]) -> Unit
  (sql-scan-collector-clear! sc))

(export-c (mvcc_column_set [cols : (Mut (Slice SqlResultColumn n))] [n : u64] [i : u64]
                           [table : (Ref (Slice u8 t))] [t : u64] [has-table : bool]
                           [name : (Ref (Slice u8 m))] [m : u64] [has-name : bool]
                           [affinity : u8] [collation : u8] [rowid : bool] [hidden : bool]) -> bool
  (sql-column-set! cols n i table t has-table name m has-name affinity collation rowid hidden))

(export-c (mvcc_columns_table [cols : (Mut (Slice SqlResultColumn n))] [n : u64] [start : u64]
                              [table : (Ref SqlTable)] [label : (Ref (Slice u8 len))] [len : u64]
                              [hidden : bool] [r : (Ref SqlCollations)]) -> bool
  (sql-columns-table! cols n start table label len hidden r))

(export-c (mvcc_columns_restore [schema : (Mut SqlResultColumns)] [rows : (Mut SqlResultRows)]
                                [order : (Ref (Slice i32 n))] [widths : (Ref (Slice i32 n))]
                                [n : u64]) -> bool
  (sql-columns-restore! schema rows order widths n))

(export-c (mvcc_columns_copy [dst : (Mut (Slice SqlResultColumn n))] [n : u64] [start : u64]
                             [src : (Ref (Slice SqlResultColumn m))] [m : u64] [skip : u64]) -> bool
  (sql-columns-copy! dst n start src m skip))

;; Only ordinary materialized rows enter this owner. The matching ABI
;; layouts are Row and Val in engine/types.brk.
(export-c (mvcc_results_reserve [s : (Mut SqlResultRows)] [n : u64]) -> Unit
  (sql-results-reserve! s n))

(export-c (mvcc_results_drop [s : (Mut SqlResultRows)]) -> Unit
  (sql-results-drop! s))

(export-c (mvcc_result_row_init [row : (Mut SqlResultRow)] [width : u64]) -> Unit
  (mut-set! row (sql-result-row-new width)))

(export-c (mvcc_result_row_drop [row : (Mut SqlResultRow)]) -> Unit
  (sql-result-row-drop! row))

(export-c (mvcc_results_push [s : (Mut SqlResultRows)] [row : (Mut SqlResultRow)]) -> Unit
  (sql-results-push! s row))

(export-c (mvcc_results_alloc_row [s : (Mut SqlResultRows)] [width : u64]
                                  [rowid : i64] [has-rowid : bool]) -> Unit
  (sql-results-alloc-row! s width rowid has-rowid))

(export-c (mvcc_results_pop [s : (Mut SqlResultRows)]) -> Unit
  (sql-results-pop! s))

(export-c (mvcc_results_push_empty [s : (Mut SqlResultRows)]) -> Unit
  (sql-results-push-empty! s))

(export-c (mvcc_results_push_clone [dst : (Mut SqlResultRows)] [src : (Ref SqlResultRows)]
                                   [slot : u64] [keep-id : bool]) -> bool
  (sql-results-push-clone! dst src slot keep-id))

(export-c (mvcc_results_clone_all [dst : (Mut SqlResultRows)] [src : (Ref SqlResultRows)]) -> Unit
  (sql-results-clone-all! dst src))

(export-c (mvcc_results_push_pair [dst : (Mut SqlResultRows)]
                                  [left : (Ref SqlResultRows)] [lr : u64]
                                  [right : (Ref SqlResultRows)] [rr : u64]
                                  [right-null : bool] [rnc : u64] [skip : u64]) -> bool
  (sql-results-push-pair! dst left lr right rr right-null rnc skip))

(export-c (mvcc_results_push_left_vals [dst : (Mut SqlResultRows)]
                                       [left : (Ref SqlResultRows)] [lr : u64]
                                       [rvals : (Ref (Slice SqlResultCell rnc))] [rnc : u64]) -> bool
  (sql-results-push-left-vals! dst left lr rvals rnc))

(export-c (mvcc_results_put [s : (Mut SqlResultRows)] [slot : u64]
                            [row : (Mut SqlResultRow)]) -> bool
  (sql-results-put! s slot row))

(export-c (mvcc_results_take [s : (Mut SqlResultRows)] [slot : u64]
                             [row : (Mut SqlResultRow)]) -> bool
  (sql-results-take! s slot row))

(export-c (mvcc_results_transfer [dst : (Mut SqlResultRows)] [to : u64]
                                 [src : (Mut SqlResultRows)] [from : u64]) -> bool
  (sql-results-transfer! dst to src from))

(export-c (mvcc_results_append [dst : (Mut SqlResultRows)] [src : (Mut SqlResultRows)]
                              [off : u64] [keep-id : bool]) -> bool
  (sql-results-append! dst src off keep-id))

(export-c (mvcc_results_recycle [s : (Mut SqlResultRows)] [row : (Mut SqlResultRow)]) -> bool
  (sql-results-recycle! s row))

(export-c (mvcc_results_swap [s : (Mut SqlResultRows)] [i : u64] [j : u64]) -> bool
  (sql-results-swap! s i j))

(export-c (mvcc_results_limit [s : (Mut SqlResultRows)] [off : u64] [keep : u64]) -> bool
  (sql-results-limit! s off keep))

(export-c (mvcc_results_distinct [s : (Mut SqlResultRows)]
                                 [cols : (Ref (Slice SqlResultColumn n))] [n : u64]
                                 [keep-last : bool]) -> bool
  (handle (sql-results-distinct! s cols n keep-last)
    [(SqlCollate a ao an b bo bn coll) (custom-collate a ao an b bo bn coll)]
    [(SqlCheckInterrupt) #f]))

(export-c (mvcc_results_ordered_distinct [s : (Mut SqlResultRows)]
                                         [cols : (Ref (Slice SqlResultColumn n))] [n : u64]
                                         [order : (Mut SqlOrder)]) -> bool
  (handle (sql-results-ordered-distinct! s cols n order)
    [(SqlCollate a ao an b bo bn coll) (custom-collate a ao an b bo bn coll)]
    [(SqlCheckInterrupt) #f]))

(export-c (mvcc_results_filter [dst : (Mut SqlResultRows)] [src : (Ref SqlResultRows)]
                               [cols : (Ref (Slice SqlResultColumn n))] [n : u64]
                               [keep-found : bool]) -> i32
  (handle (sql-results-filter! dst src cols n keep-found)
    [(SqlCollate a ao an b bo bn coll) (custom-collate a ao an b bo bn coll)]
    [(SqlCheckInterrupt) #f]))

(export-c (mvcc_results_sort [s : (Mut SqlResultRows)] [input : (Box SqlOrder)]) -> bool
  (let-view ([order (box-deref input)])
    (handle (sql-results-sort! s order)
      [(SqlCollate a ao an b bo bn coll) (custom-collate a ao an b bo bn coll)]
      [(SqlCheckInterrupt) #f])))

(export-c (mvcc_order_new [rows : u64] [cols : u64]) -> (Box SqlOrder)
  (box-new (sql-order-new rows cols)))

(export-c (mvcc_order_rule [s : (Mut SqlOrder)] [desc : bool] [nulls : i32] [coll : u8]) -> Unit
  (sql-order-rule! s desc nulls coll))

(export-c (mvcc_order_key [s : (Mut SqlOrder)] [tag : i32] [i : i64] [f : f64]
                          [data : (Ref (Slice u8 n))] [n : u64]) -> Unit
  (sql-order-key! s tag i f data n))

(export-c (mvcc_order_output [s : (Mut SqlOrder)] [ordinal : i64] [cols : i32]) -> i32
  (sql-order-output! s ordinal cols))

(export-c (mvcc_order_input [s : (Mut SqlOrder)] [key : u64] [col : i32] [cols : i32]) -> bool
  (sql-order-input! s key col cols))

(export-c (mvcc_order_column [s : (Ref SqlOrder)] [key : u64] [early : bool]) -> i32
  (sql-order-column s key early))

(export-c (mvcc_order_coll [s : (Ref SqlOrder)] [key : u64]) -> u8
  (sql-order-coll s key))

(export-c (mvcc_order_keep [s : (Mut SqlOrder)] [src : u64] [dst : u64]) -> bool
  (sql-order-keep! s src dst))

(export-c (mvcc_order_trim [s : (Mut SqlOrder)] [rows : u64]) -> bool
  (sql-order-trim! s rows))

(export-c (mvcc_order_row_width [s : (Ref SqlOrder)]) -> u64
  (sql-order-row-width s))

(export-c (mvcc_order_moves [input : (Box SqlOrder)] [n : u64]) -> (Box SqlOrderMoves)
  (let-view ([s (box-deref input)])
    (box-new (handle (sql-order-moves s n)
               [(SqlCollate a ao an b bo bn coll) (custom-collate a ao an b bo bn coll)]
               [(SqlCheckInterrupt) #f]))))

(export-c (mvcc_order_source [s : (Ref SqlOrderMoves)] [index : u64]) -> u64
  (sql-order-source s index))

(export-c (mvcc_order_next [s : (Mut SqlOrderMoves)] [out : (Mut SqlRowSwap)]) -> i32
  (sql-order-next! s out))

(export-c (mvcc_order_moves_free [s : (Box SqlOrderMoves)]) -> Unit (void))

(export-c (mvcc_order_finish [input : (Box SqlOrder)] [out : (Mut (Slice u64 n))] [n : u64]) -> bool
  (let-view ([s (box-deref input)])
    (handle (sql-order! s out n)
      [(SqlCollate a ao an b bo bn coll) (custom-collate a ao an b bo bn coll)]
      [(SqlCheckInterrupt) #f])))

(export-c (mvcc_window_order [input : (Box SqlOrder)] [ok : bool] [np : u64]
                             [rows : (Mut (Slice SqlWindowRow n))] [n : u64]) -> bool
  (let-view ([s (box-deref input)])
    (and ok (handle (sql-window-order! s np rows n)
              [(SqlCollate a ao an b bo bn coll) (custom-collate a ao an b bo bn coll)]
              [(SqlCheckInterrupt) #f]))))

(export-c (mvcc_win_new [aggs : u64] [wins : u64]) -> (Box SqlWindows)
  (box-new (sql-windows-new aggs wins)))

(export-c (mvcc_win_free [s : (Box SqlWindows)]) -> Unit (void))

(export-c (mvcc_win_group [s : (Mut SqlWindows)] [rep : u64] [row : (Mut SqlResultRow)]) -> bool
  (sql-windows-group! s rep row))

(export-c (mvcc_win_argument [s : (Mut SqlWindows)] [tag : i32] [subtype : u8] [i : i64] [f : f64]
                             [data : (Ref (Slice u8 n))] [n : u64]) -> bool
  (sql-windows-argument! s tag subtype i f data n))

(export-c (mvcc_win_order [s : (Mut SqlWindows)] [input : (Box SqlOrder)]
                          [ok : bool] [np : u64]) -> bool
  (let-view ([order (box-deref input)])
    (and ok (handle (sql-windows-order! s order np)
              [(SqlCollate a ao an b bo bn coll) (custom-collate a ao an b bo bn coll)]
              [(SqlCheckInterrupt) #f]))))

(export-c (mvcc_win_sequence [s : (Mut SqlWindows)] [n : u64]) -> bool
  (sql-windows-sequence! s n))

(export-c (mvcc_win_len [s : (Ref SqlWindows)]) -> u64 (sql-windows-len s))

(export-c (mvcc_win_joined [s : (Ref SqlWindows)] [row : u64]) -> u64
  (sql-windows-joined s row))

(export-c (mvcc_win_bind [s : (Mut SqlWindows)] [col : u64] [func : u32] [argc : i32]
                         [mode : i32] [start : i32] [end : i32] [coll : u8] [distinct : bool]) -> i32
  (sql-windows-bind! s col func argc mode start end coll distinct))

(export-c (mvcc_win_offset [s : (Mut SqlWindows)] [first : bool] [tag : i32] [i : i64] [f : f64]
                           [data : (Ref (Slice u8 n))] [n : u64]) -> bool
  (sql-windows-offset! s first tag i f data n))

(export-c (mvcc_win_next [s : (Mut SqlWindows)] [input : (Mut SqlWindowInput)]) -> i32
  (handle (sql-windows-next! s input)
    [(SqlCollate a ao an b bo bn coll) (custom-collate a ao an b bo bn coll)]))

(export-c (mvcc_win_exchange [s : (Mut SqlWindows)] [row : u64] [input : (Mut SqlResultRow)]) -> bool
  (sql-windows-exchange! s row input))

(export-c (mvcc_win_project [s : (Mut SqlWindows)] [row : u64]
                            [input : (Mut SqlResultRow)] [out : (Mut SqlResultRow)]) -> bool
  (sql-windows-project! s row input out))

(export-c (mvcc_cte_plan [def : (Ref SqlCte)] [out : (Mut SqlCtePlan)]) -> bool
  (sql-cte-plan! def out))

(export-c (mvcc_cte_step [r : (Ref (SqlFunctions NativeDefinition))]
                         [q : (Ref SqlSelect)] [plan : (Mut SqlCtePlan)]) -> Unit
  (sql-cte-step! r q plan))

(export-c (mvcc_cte_lazy [r : (Ref (SqlFunctions NativeDefinition))] [q : (Ref SqlSelect)]) -> bool
  (sql-cte-lazy? r q))

(export-c (mvcc_cte_budget [lim : i64] [off : i64]) -> i64 (sql-cte-budget lim off))

(export-c (mvcc_cte_retry [budget : i64] [lim : i64] [n : u64] [incomplete : bool]) -> i64
  (sql-cte-retry budget lim n incomplete))

(export-c (mvcc_select_zero_limit [q : (Mut SqlSelect)]) -> Unit
  (sql-select-zero-limit! q))

(export-c (mvcc_primary_order [table : (Ref SqlTable)] [src : (Ref SqlFrom)]
                              [out : (Mut (BoxedSlice SqlTerm))]) -> bool
  (sql-primary-order! table src out))

(export-c (mvcc_primary_order_drop [out : (Mut (BoxedSlice SqlTerm))]) -> Unit
  (mut-set! out (vec-into-boxed-slice (vec-new #:types (SqlTerm)))))

;; ResultSet layout for stable, scoped CTE references. The active entry
;; is the evaluator's output slot. After publication it borrows the
;; checked columns and rows retained by that entry.
(define-struct NativeCteView #:layout c
  [cols : (Ptr SqlResultColumn)] [ncols : i32] [rows : (Ptr SqlResultRow)]
  [nrows : u64] [cap-rows : u64] [borrowed-rows : bool])

(export-c (mvcc_cte_scope [defs : (Ref (Slice SqlCte n))] [n : u64]) -> (Box (SqlCteScope NativeCteView))
  (box-new (sql-cte-scope #:types (NativeCteView) defs n
    (lambda () (NativeCteView (unsafe (null-ptr SqlResultColumn)) 0
                              (unsafe (null-ptr SqlResultRow)) 0 0 #f)))))

(export-c (mvcc_cte_begin [s : (Mut (SqlCteScope NativeCteView))] [recursive : bool]) -> (Ptr NativeCteView)
  (sql-cte-begin! s recursive
    (lambda ([v : (Mut NativeCteView)]) (unsafe (mut-as-ptr v)))
    (lambda () (unsafe (null-ptr NativeCteView)))))

(export-c (mvcc_cte_lookup [s : (Ref (SqlCteScope NativeCteView))]
                           [name : (Ref (Slice u8 n))] [n : u64]) -> (Ptr NativeCteView)
  (sql-cte-lookup s name n
    (lambda ([v : (Ref NativeCteView)]) (unsafe (ref-as-ptr v)))
    (lambda () (unsafe (null-ptr NativeCteView)))))

(export-c (mvcc_cte_publish [s : (Mut (SqlCteScope NativeCteView))]
                            [cols : (Mut SqlResultColumns)] [rows : (Mut SqlResultRows)]) -> bool
  (sql-cte-publish! s cols rows
    (lambda ([c : (Ref SqlResultColumns)] [r : (Ref SqlResultRows)])
      (with-view ([columns c -> values] [values r -> rows])
        (let-view ([(xs n) (boxed-slice-view columns)] [(ys m) (vec-slice values)])
          (NativeCteView (unsafe (slice-as-ptr xs)) (trunc i32 n)
                         (unsafe (slice-as-ptr ys)) m 0 #t))))))

(export-c (mvcc_cte_rename [def : (Ref SqlCte)] [cols : (Mut (Slice SqlResultColumn n))] [n : u64])
  -> bool
  (sql-cte-rename! def cols n))

(export-c (mvcc_cte_columns [def : (Ref SqlCte)] [dst : (Mut (Slice SqlResultColumn n))]
                            [src : (Ref (Slice SqlResultColumn n))] [n : u64]) -> bool
  (sql-cte-columns! def dst src n))

(export-c (mvcc_cte_scope_free [s : (Box (SqlCteScope NativeCteView))]) -> Unit (void))

;; Borrowed engine/types.brk Val. Recursive projections lend these only
;; for the expression callback. A stream lends them until its next step.
(define-struct Val #:layout c
  [type : i32] [borrowed : bool] [subtype : u8] [not-nul-terminated : bool]
  [num : ValNum #:inline] [s : (Ptr u8)] [len : u64])

(define-fn (borrow-result-cell [v : (Ref SqlResultCell)]) -> Val
  (let-view ([(data n) (sql-cell-bytes v)])
    (Val (field v tag) (or (= (field v tag) 3) (= (field v tag) 4))
         (field v subtype) (field v raw) (field v num) (unsafe (slice-as-ptr data)) n)))

;; These descriptors borrow their values from the active input. Only
;; the conversion buffer belongs to the handle. sqlite3_value_dup has
;; the same layout but uses a checked owning cell.
(define-struct NativeValue #:layout c
  [value : Val] [text : SqlValueText] [owned : bool])

(define-fn (empty-native-value) -> NativeValue
  (NativeValue (Val 5 #f 0 #f (ValNum #:i 0) (unsafe (null-ptr u8)) 0) (sql-empty-text) #f))

(define-fn (borrow-native-value [cell : (Ref SqlResultCell)]) -> NativeValue
  (NativeValue (borrow-result-cell cell) (sql-empty-text) #f))

(export-c (mvcc_column_cache_clear [s : (Mut (SqlColumnCache NativeValue))]) -> Unit
  (sql-cache-clear! s empty-native-value))

(export-c (mvcc_column_cache_drop [s : (Mut (SqlColumnCache NativeValue))]) -> Unit
  (sql-cache-drop! s))

(export-c (mvcc_column_cache_value [s : (Mut (SqlColumnCache NativeValue))]
                                   [width : u64] [index : u64] [v : (Ref SqlResultCell)]) -> (Ptr NativeValue)
  (sql-cache-value! s width index v empty-native-value borrow-native-value
    (lambda ([slot : (Mut NativeValue)]) (unsafe (mut-as-ptr slot)))
    (lambda () (unsafe (null-ptr NativeValue)))))

(export-c (mvcc_column_cache_text [s : (Mut (SqlColumnCache NativeValue))]
                                  [width : u64] [index : u64] [v : (Ref SqlResultCell)]
                                  [length : (Mut u64)]) -> (Ptr u8)
  (mut-set! length 0)
  (sql-cache-text! s width index v
    (lambda ([data : (Ref (Slice u8 n))] [n : u64])
      (mut-set! length n)
      (unsafe (slice-as-ptr data)))
    (lambda () (unsafe (null-ptr u8)))))

(export-c (mvcc_cte_pair_init [out : (Mut (BoxedSlice Val))] [n : u64]) -> Unit
  (mut-set! out (sql-cte-pair #:types (Val) n (lambda () (Val 5 #f 0 #f (ValNum #:i 0) (unsafe (null-ptr u8)) 0)))))

(export-c (mvcc_cte_pair_drop [out : (Mut (BoxedSlice Val))]) -> Unit
  (mut-set! out (vec-into-boxed-slice (vec-new #:types (Val)))))

(export-c (mvcc_cte_borrow [dst : (Mut (Slice Val n))] [n : u64]
                           [off : u64] [src : (Ref SqlResultRow)]) -> bool
  (sql-cte-borrow! dst n off src borrow-result-cell))

(define-fn (mvcc_cte_collation_cb [_scope : (Ptr u8)] [_expr : (Mut SqlExpr)]) -> u8
  0)

(define-fn (mvcc_cte_priority_cb [_env : (Ptr u8)] [_scope : (Ptr u8)]
                                 [_expr : (Mut SqlExpr)] [_row : (Ref SqlResultRow)]
                                 [_first : bool] [_out : (Mut SqlResultCell)]) -> bool
  #f)

(export-c (mvcc_cte_enqueue [s : (Mut SqlRecursion)] [rows : (Mut SqlResultRows)]
                            [terms : (Mut (Slice SqlTerm n))] [n : u64]
                            [cols : (Ref (Slice SqlResultColumn width))] [width : u64]
                            [seed : bool] [env : (Ptr u8)] [scope : (Ptr u8)]) -> i32
  (handle (sql-recursion-enqueue! s rows terms n cols width seed)
    [(CteCollation expr) (mvcc_cte_collation_cb scope expr)]
    [(CtePriority expr row first out) (mvcc_cte_priority_cb env scope expr row first out)]
    [(SqlCollate a ao an b bo bn coll) (custom-collate a ao an b bo bn coll)]))

(export-c (mvcc_recursion_new [cols : (Ref (Slice SqlResultColumn n))] [n : u64]
                              [hint : u64] [distinct : bool] [base : u64]
                              [limit : i64] [offset : i64] [budget : i64]) -> (Box SqlRecursion)
  (box-new (sql-recursion-new cols n hint distinct base limit offset budget)))

(export-c (mvcc_recursion_rule [s : (Mut SqlRecursion)] [desc : bool] [nulls : i32]
                               [coll : u8]) -> Unit
  (sql-recursion-rule! s desc nulls coll))

(export-c (mvcc_recursion_key [s : (Mut SqlRecursion)] [tag : i32] [i : i64] [f : f64]
                              [data : (Ref (Slice u8 n))] [n : u64]) -> Unit
  (sql-recursion-key! s tag i f data n))

(export-c (mvcc_recursion_accept [s : (Mut SqlRecursion)] [row : (Ref SqlResultRow)]) -> i32
  (handle (sql-recursion-accept! s row)
    [(SqlCollate a ao an b bo bn coll) (custom-collate a ao an b bo bn coll)]))

(export-c (mvcc_recursion_push [s : (Mut SqlRecursion)] [row : (Mut SqlResultRow)]) -> bool
  (handle (sql-recursion-push! s row)
    [(SqlCollate a ao an b bo bn coll) (custom-collate a ao an b bo bn coll)]))

(export-c (mvcc_recursion_fifo [s : (Mut SqlRecursion)] [out : (Mut SqlResultRows)]) -> bool
  (sql-recursion-fifo! s out))

(export-c (mvcc_recursion_len [s : (Ref SqlRecursion)]) -> u64 (sql-recursion-len s))

(export-c (mvcc_recursion_bytes [s : (Ref SqlRecursion)]) -> u64 (sql-recursion-bytes s))

(export-c (mvcc_recursion_next [s : (Mut SqlRecursion)] [work : (Mut SqlResultRows)]
                               [batch : bool]) -> i32
  (handle (sql-recursion-next! s work batch)
    [(SqlCollate a ao an b bo bn coll) (custom-collate a ao an b bo bn coll)]))

(export-c (mvcc_recursion_finish [s : (Mut SqlRecursion)] [work : (Mut SqlResultRows)]
                                 [out : (Mut SqlResultRows)]) -> bool
  (sql-recursion-finish! s work out))

(export-c (mvcc_recursion_free [s : (Box SqlRecursion)]) -> Unit (void))

(export-c (mvcc_queue_new) -> (Box SqlQueue)
  (box-new (sql-queue-new)))

(export-c (mvcc_queue_rule [q : (Mut SqlQueue)] [desc : bool] [nulls : i32] [coll : u8]) -> Unit
  (sql-queue-rule! q desc nulls coll))

(export-c (mvcc_queue_key [q : (Mut SqlQueue)] [tag : i32] [i : i64] [f : f64]
                          [data : (Ref (Slice u8 n))] [n : u64]) -> Unit
  (sql-queue-key! q tag i f data n))

(export-c (mvcc_queue_len [q : (Ref SqlQueue)]) -> u64
  (sql-queue-len q))

(export-c (mvcc_queue_push [q : (Mut SqlQueue)]) -> i64
  (handle (sql-queue-push! q)
    [(SqlCollate a ao an b bo bn coll) (custom-collate a ao an b bo bn coll)]))

(export-c (mvcc_queue_pop [q : (Mut SqlQueue)]) -> i64
  (handle (sql-queue-pop! q)
    [(SqlCollate a ao an b bo bn coll) (custom-collate a ao an b bo bn coll)]))

(export-c (mvcc_queue_free [q : (Box SqlQueue)]) -> Unit (void))

(export-c (mvcc_hash_join_new [plans : (Ref (Slice EquiKeyPlan n))] [n : u64]
                              [build-left : bool] [hint : u64]) -> (Box SqlHashJoin)
  (box-new (sql-hash-join-new plans n build-left hint)))

(export-c (mvcc_hash_begin [s : (Mut SqlHashJoin)] [build : bool]) -> Unit
  (sql-hash-begin! s build))

(export-c (mvcc_hash_key [s : (Mut SqlHashJoin)] [tag : i32] [i : i64] [f : f64]
                         [data : (Ref (Slice u8 n))] [n : u64]) -> bool
  (sql-hash-key! s tag i f data n))

(export-c (mvcc_hash_store [s : (Mut SqlHashJoin)] [row : u64]) -> bool
  (sql-hash-store! s row))

(export-c (mvcc_hash_next [s : (Mut SqlHashJoin)]) -> i64
  (handle (sql-hash-next! s)
    [(SqlCollate a ao an b bo bn coll) (custom-collate a ao an b bo bn coll)]))

(export-c (mvcc_hash_free [s : (Box SqlHashJoin)]) -> Unit (void))

(export-c (mvcc_rowset_new [colls : (Ref (Slice u8 cols))] [cols : u64] [hint : u64]) -> (Box SqlRowSet)
  (box-new (sql-rowset-new colls cols hint)))

(export-c (mvcc_rowset_key [s : (Mut SqlRowSet)] [tag : i32] [i : i64] [f : f64]
                           [data : (Ref (Slice u8 n))] [n : u64]) -> Unit
  (sql-rowset-key! s tag i f data n))

(export-c (mvcc_rowset_finish [s : (Mut SqlRowSet)] [insert : bool]) -> i64
  (handle (sql-rowset-finish! s insert)
    [(SqlCollate a ao an b bo bn coll) (custom-collate a ao an b bo bn coll)]))

(export-c (mvcc_rowset_order [set : (Ref SqlRowSet)] [input : (Box SqlOrder)]
                             [indices : (Ref (Slice i32 cols))] [cols : u64]
                             [out : (Mut (Slice u64 n))] [n : u64]) -> bool
  (let-view ([s (box-deref input)])
    (with-view ([values set -> values] [rules set -> rules])
      (and (= n (field set count))
           (handle (sql-order-project! s values (vec-len rules) indices cols out n)
             [(SqlCollate a ao an b bo bn coll) (custom-collate a ao an b bo bn coll)]
             [(SqlCheckInterrupt) #f])))))

(export-c (mvcc_rowset_free [s : (Box SqlRowSet)]) -> Unit (void))

(export-c (mvcc_compare_affinity [own : u8] [other : u8]) -> u8
  (bv-comparison-affinity own other))

(export-c (mvcc_in_new [left : u8] [right : u8] [coll : u8] [hint : u64]) -> (Box SqlInSet)
  (box-new (sql-in-new left right coll hint)))

(export-c (mvcc_in_add [s : (Mut SqlInSet)] [tag : i32] [i : i64] [f : f64]
                       [data : (Ref (Slice u8 n))] [n : u64]) -> Unit
  (handle (sql-in-add! s tag i f data n)
    [(SqlCollate a ao an b bo bn coll) (custom-collate a ao an b bo bn coll)]))

(export-c (mvcc_in_test [s : (Mut SqlInSet)] [negated : bool] [tag : i32] [i : i64] [f : f64]
                        [data : (Ref (Slice u8 n))] [n : u64]) -> i32
  (handle (sql-in-test! s negated tag i f data n)
    [(SqlCollate a ao an b bo bn coll) (custom-collate a ao an b bo bn coll)]))

(export-c (mvcc_in_count [s : (Ref SqlInSet)]) -> u64
  (sql-in-count s))

(export-c (mvcc_probes_new [pk : bool] [coll : u8] [desc : bool] [hint : u64]) -> (Box SqlProbes)
  (box-new (sql-probes-new pk coll desc hint)))

(export-c (mvcc_probes_add [p : (Mut SqlProbes)] [tag : i32] [i : i64] [f : f64]
                           [data : (Ref (Slice u8 n))] [n : u64]) -> Unit
  (sql-probes-add! p tag i f data n 0))

(export-c (mvcc_probes_import [p : (Mut SqlProbes)] [s : (Ref SqlInSet)] [aff : u8]) -> Unit
  (sql-probes-import! p s aff))

(export-c (mvcc_probes_finish [p : (Mut SqlProbes)]) -> i32
  (handle (sql-probes-finish! p)
    [(SqlCollate a ao an b bo bn coll) (custom-collate a ao an b bo bn coll)]))

(export-c (mvcc_probe_rowid [p : (Ref SqlProbes)] [pos : u64] [out : (Mut i64)]) -> bool
  (sql-probe-rowid p pos out))

(export-c (mvcc_probe_bounds [p : (Ref SqlProbes)] [pos : u64] [out : (Mut Bytes)]) -> u64
  (sql-probe-bounds! p pos out))

(export-c (mvcc_probes_free [p : (Box SqlProbes)]) -> Unit (void))

(export-c (mvcc_in_free [s : (Box SqlInSet)]) -> Unit (void))

;; Per-execution checked caches (hoisted subqueries & scalar prefix hash index).
(define-fn (null-native-binding) -> NativeExprBinding
  (NativeExprBinding (unsafe (null-ptr u8))))

(define-fn (clone-native-binding [b : (Ref NativeExprBinding)]) -> NativeExprBinding
  (NativeExprBinding (field b node)))

(define-fn (null-native-list-ptr) -> NativeExprListPtr
  (NativeExprListPtr (unsafe (null-ptr NativeExprBinding))))

(export-c (mvcc_exec_cache_new) -> (Box (SqlExecCache NativeExprBinding))
  (box-new (sql-exec-cache-new #:types (NativeExprBinding))))

(export-c (mvcc_exec_cache_free [c : (Box (SqlExecCache NativeExprBinding))]) -> Unit (void))

(export-c (mvcc_cache_scalar_has [c : (Ref (SqlExecCache NativeExprBinding))] [key : u64]) -> bool
  (sql-hoist-scalar-has? c key))

(export-c (mvcc_cache_scalar_borrow [c : (Ref (SqlExecCache NativeExprBinding))] [key : u64]
                                    [out : (Mut Val)]) -> bool
  (handle
    (let-view ([v (sql-hoist-scalar-at c key)])
      (mut-set! out (borrow-result-cell v))
      #t)
    [(CacheMiss) #f]))

(export-c (mvcc_cache_scalar_put [c : (Mut (SqlExecCache NativeExprBinding))] [key : u64]
                                 [v : (Ref SqlResultCell)]) -> Unit
  (sql-hoist-scalar-put! c key (sql-cell-clone v)))

(export-c (mvcc_cache_in_has [c : (Ref (SqlExecCache NativeExprBinding))] [key : u64]) -> bool
  (sql-hoist-in-has? c key))

(export-c (mvcc_cache_in_from_rows [c : (Mut (SqlExecCache NativeExprBinding))] [key : u64]
                                   [aff : u8] [coll : u8] [coll-str : i32]
                                   [aff-b : u8] [eff-coll : u8]
                                   [rows : (Ref SqlResultRows)]) -> Unit
  (handle (sql-hoist-in-from-rows! c key aff coll coll-str aff-b eff-coll rows)
    [(SqlCollate a ao an b bo bn cl) (custom-collate a ao an b bo bn cl)]))

(export-c (mvcc_cache_in_test [c : (Mut (SqlExecCache NativeExprBinding))] [key : u64]
                              [aff : u8] [coll : u8] [coll-str : i32]
                              [negated : bool] [v : (Ref SqlResultCell)]
                              [out : (Mut i32)]) -> bool
  (handle (sql-hoist-in-test! c key aff coll coll-str negated v out)
    [(SqlCollate a ao an b bo bn cl) (custom-collate a ao an b bo bn cl)]))

(export-c (mvcc_cache_in_probe_info [c : (Ref (SqlExecCache NativeExprBinding))] [key : u64]
                                    [facts : (Mut SqlProbeFacts)]) -> u64
  (sql-hoist-in-probe-info c key facts))

(export-c (mvcc_cache_in_probe_import [c : (Ref (SqlExecCache NativeExprBinding))] [key : u64]
                                      [probes : (Mut SqlProbes)] [aff : u8]) -> bool
  (sql-hoist-in-probe-import! c key probes aff))

(export-c (mvcc_cache_exists_find [c : (Ref (SqlExecCache NativeExprBinding))] [key : u64]) -> i32
  (sql-hoist-exists-find c key))

(export-c (mvcc_cache_exists_put [c : (Mut (SqlExecCache NativeExprBinding))] [key : u64] [exists? : bool]) -> Unit
  (sql-hoist-exists-put! c key exists?))

(export-c (mvcc_cache_exists_plan_find [c : (Ref (SqlExecCache NativeExprBinding))]
                                       [expr-key : u64]
                                       [outer-sig : u64]) -> (Ptr SqlExistsPlan)
  (let ([idx (sql-exists-plan-find-idx c expr-key outer-sig)])
    (if (< idx 0)
        (unsafe (null-ptr SqlExistsPlan))
        (unsafe
          (use-view [plans c -> exists-plans])
          (use-view [(xs n) (vec-slice plans)])
          (let ([ui (zext u64 idx)])
            (if (< ui n)
                (begin
                  (use-view [sh (slice-at xs ui)])
                  (use-view [p (shared-deref sh)])
                  (ref-as-ptr p))
                (null-ptr SqlExistsPlan)))))))

(export-c (mvcc_cache_exists_plan_push_cte [c : (Mut (SqlExecCache NativeExprBinding))]
                                           [expr-key : u64] [outer-sig : u64]
                                           [scope-id : u64]
                                           [src : (Ptr SqlResultColumn)] [n : u64]
                                           [label : (Ptr u8)] [len : u64]) -> (Ptr SqlExistsPlan)
  (var [np : SqlExistsPlan (empty-exists-plan expr-key outer-sig)])
  (set-field! np scope-id scope-id)
  (when (and (> n 0) (not (unsafe (ptr-null? src))))
    (let ([emp-c (vec-new #:types (SqlResultColumn))]
          [emp-b (vec-new #:types (u8))])
      (let-view ([(cs cn) (raw-or-empty-slice #:types (SqlResultColumn) src n emp-c)]
                 [(ls ln) (raw-or-empty-slice #:types (u8) label len emp-b)])
        (ignore (sql-exists-plan-set-cte-cols! np cs cn ls ln)))))
  (sql-exists-plan-put! c (share np))
  (unsafe
    (use-view [plans c -> exists-plans])
    (use-view [(xs n2) (vec-slice plans)])
    (if (> n2 0)
        (begin
          (use-view [sh (slice-at xs (- n2 1))])
          (use-view [p (shared-deref sh)])
          (ref-as-ptr p))
        (null-ptr SqlExistsPlan))))

(export-c (mvcc_cache_scalar_index_ready [c : (Mut (SqlExecCache NativeExprBinding))]
                                         [pred-key : u64] [tm-key : u64] [key-expr : u64]
                                         [norm-l : u8] [coll : u8]) -> bool
  (sql-scalar-index-ready! c pred-key tm-key key-expr norm-l coll))

(export-c (mvcc_cache_scalar_index_probe [c : (Mut (SqlExecCache NativeExprBinding))]
                                         [v : (Ref SqlResultCell)] [norm-r : u8]
                                         [out-rowid : (Mut i64)] [out-lo : (Mut i64)]) -> i32
  (sql-scalar-index-probe! c v norm-r out-rowid out-lo))

(export-c (mvcc_cache_scalar_index_visit [c : (Mut (SqlExecCache NativeExprBinding))]
                                         [rowid : i64] [v : (Ref SqlResultCell)]) -> i32
  (sql-scalar-index-visit! c rowid v))

(export-c (mvcc_cache_scalar_index_done [c : (Mut (SqlExecCache NativeExprBinding))]) -> Unit
  (sql-scalar-index-mark-done! c))

;; Checked join/select scratch owners (`sqlite/sql-join-scratch.rkt`).
(export-c (mvcc_expr_vec_push [v : (Mut (SqlExprVec NativeExprBinding))] [e : (Ptr u8)]) -> Unit
  (sql-expr-vec-push! v (NativeExprBinding e)))

(export-c (mvcc_expr_vec_resize [v : (Mut (SqlExprVec NativeExprBinding))] [n : u64]) -> Unit
  (sql-expr-vec-resize! v n null-native-binding))

(export-c (mvcc_ptr_vec_ensure [v : (Mut (SqlExprVec NativeExprBinding))] [min-len : u64]) -> Unit
  (sql-expr-vec-ensure! v min-len null-native-binding))

(export-c (mvcc_expr_vec_drop [v : (Mut (SqlExprVec NativeExprBinding))]) -> Unit
  (sql-expr-vec-clear! v))

(export-c (mvcc_join_facts_resize [v : (Mut SqlJoinFactsVec)] [n : u64]) -> Unit
  (sql-join-facts-resize! v n))

(export-c (mvcc_join_facts_drop [v : (Mut SqlJoinFactsVec)]) -> Unit
  (sql-join-facts-clear! v))

(export-c (mvcc_join_pushes_bind [facts : (Mut (Slice SqlJoinPredicate n))]
                                 [all : (Ref (Slice NativeExprBinding n))] [n : u64]
                                 [nf : u64] [allowed : u64] [nullable : u64]
                                 [p : (Mut (SqlJoinPushes NativeExprBinding NativeExprListPtr))]
                                 [rem : (Mut (SqlExprVec NativeExprBinding))]
                                 [collect-rem : bool]) -> u64
  (let* ([eff-n (if (or (= n 0)
                        (unsafe (ptr-null? (slice-as-ptr facts)))
                        (unsafe (ptr-null? (slice-as-ptr all))))
                    0 n)]
         [n-rem (begin
                  (use-view #:mut [fsub (sub-slice facts 0 eff-n)])
                  (use-view [asub (sub-slice all 0 eff-n)])
                  (sql-join-pushes-bind! fsub asub eff-n nf allowed nullable p rem collect-rem
                                         clone-native-binding null-native-binding null-native-list-ptr))])
    (use-view [(es en) (vec-slice (field p exprs))]
              [(os on) (vec-slice (field p offsets))]
              [(cs cn) (vec-slice (field p counts))])
    (use-view #:mut [(ps pn) (vec-mut-slice (field p ptrs))])
    (let ([m (min (min on cn) pn)])
      (for-index ([i m])
        (let ([off (slice-ref os i)]
              [ci  (slice-ref cs i)])
          (if (and (> ci 0) (<= off en) (<= (zext u64 ci) (- en off)))
              (begin
                (use-view [sub (sub-slice es off (zext u64 ci))])
                (slice-set! ps i (NativeExprListPtr (unsafe (slice-as-ptr sub)))))
              (slice-set! ps i (NativeExprListPtr (unsafe (null-ptr NativeExprBinding))))))))
    n-rem))

(export-c (mvcc_join_pushes_drop [p : (Mut (SqlJoinPushes NativeExprBinding NativeExprListPtr))]) -> Unit
  (sql-join-pushes-clear! p))

(export-c (mvcc_scratch_u64_zero [s : (Mut SqlScratchU64)] [n-bytes : u64]) -> Unit
  (sql-scratch-u64-zero! s n-bytes))

(export-c (mvcc_scratch_u64_grow [s : (Mut SqlScratchU64)] [n-bytes : u64]) -> Unit
  (sql-scratch-u64-grow! s n-bytes))

(export-c (mvcc_scratch_u64_drop [s : (Mut SqlScratchU64)]) -> Unit
  (sql-scratch-u64-clear! s))

;; Checked owned CString helpers (`CString` = `{ uint8_t *ptr }`).
(export-c (mvcc_cstring_copy [s : (Ref (Slice u8 n))] [n : u64] [out : (Mut CString)]) -> Unit
  (if (unsafe (ptr-null? (slice-as-ptr s)))
      (mut-set! out (cstring-null))
      (mut-set! out (sql-cstring-copy s n))))

(export-c (mvcc_cstring_lower [s : (Ref (Slice u8 n))] [n : u64] [out : (Mut CString)]) -> Unit
  (if (unsafe (ptr-null? (slice-as-ptr s)))
      (mut-set! out (cstring-null))
      (mut-set! out (sql-cstring-lower s n))))

(export-c (mvcc_cstring_join2 [a : (Ref (Slice u8 an))] [an : u64]
                              [b : (Ref (Slice u8 bn))] [bn : u64]
                              [sep : u8] [out : (Mut CString)]) -> Unit
  (let ([ea (if (or (= an 0) (unsafe (ptr-null? (slice-as-ptr a)))) 0 an)]
        [eb (if (or (= bn 0) (unsafe (ptr-null? (slice-as-ptr b)))) 0 bn)])
    (use-view [sa (sub-slice a 0 ea)]
              [sb (sub-slice b 0 eb)])
    (mut-set! out (sql-cstring-join2 sa ea sb eb sep))))

(export-c (mvcc_cstring_drop [s : (Mut CString)]) -> Unit
  (mut-set! s (cstring-null)))

(export-c (mvcc_scope_find_col [cols : (Ref (Slice SqlResultColumn n))] [n : u64]
                               [has-rowid : bool]
                               [tbl : (Ref CString)] [col : (Ref CString)]
                               [out : (Mut SqlScopeHit)]) -> i32
  (let ([hit (sql-scope-find-col cols n has-rowid tbl col)])
    (mut-set! out hit)
    (field hit status)))

(export-c (mvcc_cmp_cells_affinity [a : (Ref SqlResultCell)] [aff-a : u8]
                                   [b : (Ref SqlResultCell)] [aff-b : u8]
                                   [coll : u8]) -> i32
  (handle (sql-cmp-cells-affinity a aff-a b aff-b coll)
    [(SqlCollateSlices xa na xb nb cl) (mvcc_custom_collate xa na xb nb cl)]))

(export-c (mvcc_index_better [best : (Ref SqlIndexCost)] [v : (Ref SqlIndexCost)]
                             [total : i64] [wide : bool] [forced : bool]) -> bool
  (sql-index-better? best v total wide forced))

(export-c (mvcc_probe_better [best : (Ref SqlProbeCost)] [v : (Ref SqlProbeCost)]
                             [total : i64] [forced : bool]) -> bool
  (sql-probe-better? best v total forced))

(export-c (mvcc_prefer_secondary [pk : (Ref PkRange)] [rows : i64] [forced : bool]) -> bool
  (sql-prefer-secondary? pk rows forced))

(export-c (mvcc_or_add [cost : (Mut SqlOrCost)] [pk : (Ref PkRange)] [total : i64]
                       [idx : i64] [covered : bool] [in-est : i64] [in-pk : bool]
                       [keys : i32] [terms : i32]) -> i32
  (sql-or-add! cost pk total idx covered in-est in-pk keys terms))

(export-c (mvcc_or_better [cost : (Ref SqlOrCost)] [rows : i64] [best : i64]) -> bool
  (sql-or-better? cost rows best))

(export-c (mvcc_pk_begin [r : (Mut PkRange)] [valid : bool]) -> Unit
  (mut-set! r (sql-pk-new valid)))

(export-c (mvcc_pk_bound [r : (Mut PkRange)] [op : i32] [reverse : bool] [key : i64] [hi : i64]) -> bool
  (sql-pk-bound! r op reverse key hi))

(export-c (mvcc_pk_finish [r : (Mut PkRange)] [total : i64]) -> bool
  (sql-pk-finish! r total))

(export-c (mvcc_scan_term [k : (Mut SqlScanKinds)] [kind : i32] [op : i32] [negated : bool]) -> Unit
  (sql-scan-term! k kind op negated))

(export-c (mvcc_scan_mode [pk : (Ref PkRange)] [empty : bool] [forced : bool]
                          [idx : i64] [covering : bool] [in-est : i64] [in-pk : bool]
                          [keys : i32] [or-est : i64] [branches : i32]) -> i32
  (sql-scan-mode pk empty forced idx covering in-est in-pk keys or-est branches))

(export-c (mvcc_scan_coverage [covered : (Mut (Slice bool n))] [n : u64] [mode : i32]
                              [index-all : bool] [in-term : i32] [or-term : i32] [or-all : bool]) -> Unit
  (sql-scan-coverage! covered n mode index-all in-term or-term or-all))

(export-c (mvcc_bounds_new) -> (Box SqlBounds)
  (box-new (sql-bounds-new)))

(export-c (mvcc_bounds_add [s : (Mut SqlBounds)] [op : i32] [reverse : bool]
                           [pred : i32] [coll : u8] [tag : i32] [i : i64] [f : f64]
                           [data : (Ref (Slice u8 n))] [n : u64]) -> bool
  (sql-bounds-add! s op reverse pred coll tag i f data n))

(export-c (mvcc_bounds_column [s : (Mut SqlBounds)] [coll : u8] [desc : bool]) -> bool
  (sql-bounds-column! s coll desc))

(export-c (mvcc_bounds_finish [input : (Box SqlBounds)] [preds : i32] [cols : i32]
                              [unique : bool] [target : i32] [max? : bool]
                              [lo : (Mut Bytes)] [hi : (Mut Bytes)] [info : (Mut SqlRangeInfo)]) -> bool
  (let-view ([s (box-deref input)])
    (sql-bounds-finish! s preds cols unique #f #f target max? lo hi info)))

(export-c (mvcc_index_key_release [s : (Mut SqlIndexKey)]) -> Unit
  (index-key-release! s))

(export-c (mvcc_index_key_truncate [s : (Mut SqlIndexKey)] [n : u64]) -> Unit
  (index-key-truncate! s n))

(export-c (mvcc_index_key_value [s : (Mut SqlIndexKey)] [tag : i32] [i : i64] [f : f64]
                                [data : (Ref (Slice u8 n))] [n : u64] [coll : u8] [desc : bool]) -> bool
  (index-key-value! s tag i f data n coll desc))

(export-c (mvcc_index_key_rowid [s : (Mut SqlIndexKey)] [id : i64]) -> bool
  (index-key-rowid! s id))

(export-c (mvcc_index_key_ff9 [s : (Mut SqlIndexKey)]) -> bool
  (index-key-ff9! s))

(export-c (mvcc_index_key_push [s : (Mut SqlIndexKey)] [v : u8]) -> bool
  (index-key-push! s v))

(export-c (mvcc_index_key_append [s : (Mut SqlIndexKey)] [src : (Ref SqlIndexKey)] [len : u64]) -> bool
  (index-key-append-prefix! s src len))

(export-c (mvcc_index_key_copy [s : (Mut SqlIndexKey)] [src : (Ref Bytes)]) -> bool
  (index-key-copy-span! s src 0 (bytes-len src)))

(export-c (mvcc_index_key_compare [a : (Ref SqlIndexKey)] [b : (Ref SqlIndexKey)]) -> i32
  (index-key-compare a b))

(export-c (mvcc_write_targets [t : (Mut SqlWriteTargets)]
                              [meta : (Ref (Slice SqlTargetMeta width))] [width : u64]
                              [pk : i32] [strict : bool]
                              [ids : (Ref (Slice i32 n))] [n : u64] [implicit : bool]) -> i32
  (sql-write-targets! t meta width pk strict ids n implicit))

(export-c (mvcc_write_project [t : (Ref SqlWriteTargets)]
                              [items : (Ref (Slice i32 n))] [n : u64]
                              [src : u64] [pk : i32]
                              [out : (Mut (Slice i32 dst))] [dst : u64]) -> i32
  (sql-write-project! t items n src pk out dst))

(export-c (mvcc_indexes_new [n : u64]) -> (Box SqlWriteIndexes)
  (box-new (sql-indexes-new n)))

(export-c (mvcc_indexes_bind [plan : (Mut SqlWriteIndexes)] [id : u32]
                             [cols : (Ref (Slice i32 n))] [colls : (Ref (Slice u8 n))]
                             [desc : (Ref (Slice bool n))] [n : u64]
                             [unique : bool] [selected : bool]) -> bool
  (sql-indexes-bind! plan id cols colls desc n unique selected))

(export-c (mvcc_indexes_targets [plan : (Mut SqlWriteIndexes)] [t : (Mut SqlWriteTargets)]) -> bool
  (sql-indexes-targets! plan t))

(export-c (mvcc_indexes_table [plan : (Mut SqlWriteIndexes)] [tm : (Box BvTableMeta)]) -> bool
  (sql-indexes-table! plan (box-unbox tm)))

(export-c (mvcc_indexes_replace [plan : (Mut SqlWriteIndexes)] [tx : (Mut TxState)]
                                [rid : i64] [primary : bool] [reuse : bool] [out : (Mut i64)] [flag : (Ptr u8)]) -> i32
  (handle (sql-indexes-replace! plan tx rid primary reuse out)
    [(WriteInterrupted) (test-flag-interrupted? flag)]
    [(SqlCollate a ao an b bo bn coll) (custom-collate a ao an b bo bn coll)]))

(export-c (mvcc_delete_table [plan : (Mut SqlWriteIndexes)] [tx : (Mut TxState)]
                              [lo : i64] [hi : i64] [point : bool] [flag : (Ptr u8)]) -> i64
  (handle (sql-delete-table! plan tx lo hi point)
    [(WriteInterrupted) (test-flag-interrupted? flag)]))

(export-c (mvcc_delete_index [plan : (Mut SqlWriteIndexes)] [tx : (Mut TxState)]
                              [slot : u64] [point : bool] [tag : i32]
                              [ai : i64] [a : (Ref (Slice u8 n))] [n : u64]
                              [bi : i64] [b : (Ref (Slice u8 m))] [m : u64] [flag : (Ptr u8)]) -> i64
  (handle (sql-delete-index! plan tx slot point tag ai a n bi b m)
    [(WriteInterrupted) (test-flag-interrupted? flag)]))

(export-c (mvcc_indexes_mask [plan : (Ref SqlWriteIndexes)]) -> u64
  (sql-indexes-mask plan))

(export-c (mvcc_indexes_view [plan : (Mut SqlWriteIndexes)] [view : (Ref SqlWriteView)]
                             [before : bool] [force : bool]) -> bool
  (sql-indexes-view! plan view before force))

(export-c (mvcc_indexes_previous [plan : (Mut SqlWriteIndexes)] [row : (Ref SqlResultRow)]
                                 [force : bool]) -> bool
  (sql-indexes-previous! plan row force))

(export-c (mvcc_update_remove [plan : (Mut SqlWriteIndexes)] [tx : (Mut TxState)] [tid : u32]
                              [rows : (Ref (Slice SqlResultRow n))] [n : u64] [changes_pk : bool]) -> i32
  (sql-update-remove! plan tx tid rows n changes_pk))

(export-c (mvcc_indexes_start [plan : (Mut SqlWriteIndexes)] [before : bool]
                              [id : i64] [force : bool]) -> i32
  (sql-indexes-start! plan before id force))

(export-c (mvcc_indexes_value [plan : (Mut SqlWriteIndexes)] [tag : i32] [i : i64] [f : f64]
                              [data : (Ref (Slice u8 n))] [n : u64]) -> i32
  (sql-indexes-value! plan tag i f data n))

(export-c (mvcc_indexes_changes [plan : (Mut SqlWriteIndexes)]) -> bool
  (sql-indexes-changes! plan))

(export-c (mvcc_indexes_next [plan : (Mut SqlWriteIndexes)] [tx : (Mut TxState)]
                             [from : u64] [id : (Mut i64)] [flag : (Ptr u8)]) -> i32
  (handle (sql-indexes-next! plan tx from id)
    [(WriteInterrupted) (test-flag-interrupted? flag)]
    [(SqlCollate a ao an b bo bn coll) (custom-collate a ao an b bo bn coll)]))

(export-c (mvcc_indexes_conflicts [plan : (Mut SqlWriteIndexes)] [tx : (Mut TxState)]
                                  [hits : (Mut SqlWriteConflicts)] [flag : (Ptr u8)]) -> i32
  (handle (sql-indexes-conflicts! plan tx hits)
    [(WriteInterrupted) (test-flag-interrupted? flag)]
    [(SqlCollate a ao an b bo bn coll) (custom-collate a ao an b bo bn coll)]))

(export-c (mvcc_indexes_delete_hit [plan : (Ref SqlWriteIndexes)] [tx : (Mut TxState)]
                                   [id : i64]) -> bool
  (sql-indexes-delete-hit! plan tx id))

(export-c (mvcc_indexes_apply [plan : (Mut SqlWriteIndexes)] [tx : (Mut TxState)]
                              [erase : bool]) -> i32
  (sql-indexes-apply! plan tx erase))

(export-c (mvcc_indexes_free [plan : (Box SqlWriteIndexes)]) -> Unit
  (void))

(export-c (mvcc_write_rows_new [width : u64] [count : u64]) -> (Box SqlWriteRows)
  (box-new (sql-write-rows-new width count)))

(export-c (mvcc_write_rows_value [rows : (Mut SqlWriteRows)] [tag : i32] [subtype : u8]
                                 [i : i64] [f : f64] [data : (Ref (Slice u8 n))] [n : u64]) -> bool
  (sql-write-rows-value! rows tag subtype i f data n))

(export-c (mvcc_write_rows_end [rows : (Mut SqlWriteRows)] [id : i64]) -> bool
  (sql-write-rows-end! rows id))

(export-c (mvcc_write_rows_seal [rows : (Mut SqlWriteRows)] [view : (Mut SqlWriteView)]) -> bool
  (sql-write-rows-seal! rows view))

(export-c (mvcc_write_rows_get [rows : (Ref SqlWriteRows)] [r : u64]
                               [view : (Mut SqlWriteView)]) -> bool
  (sql-write-rows-get! rows r view))

(export-c (mvcc_write_rows_free [rows : (Box SqlWriteRows)] [view : (Mut SqlWriteView)]) -> Unit
  (sql-write-view-clear! view))

(export-c (mvcc_write_table_new [tid : u32] [pk : i32]) -> (Box BvTableMeta)
  (box-new (sql-write-table-new tid pk)))

(export-c (mvcc_write_table_column [tm : (Mut BvTableMeta)] [aff : u8] [coll : u8]
                                   [tag : i32] [i : i64] [f : f64]
                                   [data : (Ref (Slice u8 n))] [n : u64]) -> bool
  (sql-plan-add-column! tm aff coll tag i f data n))

(export-c (mvcc_write_table_free [tm : (Box BvTableMeta)]) -> Unit
  (void))

(export-c (mvcc_parent_primary [tx : (Mut TxState)] [tid : u32]
                               [tag : i32] [i : i64] [f : f64]
                               [data : (Ref (Slice u8 n))] [n : u64]) -> bool
  (sql-parent-primary! tx tid tag i f data n))

(export-c (mvcc_parent_new) -> (Box SqlParentKey)
  (box-new (sql-parent-new)))

(export-c (mvcc_parent_value [key : (Mut SqlParentKey)] [target : (Ref SqlFkTarget)]
                             [tag : i32] [i : i64] [f : f64]
                             [data : (Ref (Slice u8 n))] [n : u64]) -> bool
  (sql-parent-value! key target tag i f data n))

(export-c (mvcc_parent_exists [tx : (Mut TxState)] [tm : (Ref BvTableMeta)]
                              [key : (Ref SqlParentKey)] [flag : (Ptr u8)]) -> i32
  (handle
    (sql-parent-exists! tx tm key)
    [(WriteInterrupted) (test-flag-interrupted? flag)]
    [(SqlCollate x xo xn y yo yn coll) (custom-collate x xo xn y yo yn coll)]))

(export-c (mvcc_parent_free [key : (Box SqlParentKey)]) -> Unit
  (void))

(export-c (mvcc_cascade_new [aff : (Ref (Slice u8 n))] [coll : (Ref (Slice u8 n))]
                            [n : u64] [parents : u64]) -> (Box SqlCascade)
  (box-new (sql-cascade-new aff coll n parents)))

(export-c (mvcc_cascade_parent [s : (Mut SqlCascade)]
                               [ta : i32] [ia : i64] [fa : f64]
                               [a : (Ref (Slice u8 n))] [n : u64]
                               [tb : i32] [ib : i64] [fb : f64]
                               [b : (Ref (Slice u8 m))] [m : u64]) -> bool
  (handle (sql-cascade-parent! s ta ia fa a n tb ib fb b m)
    [(SqlCollate x xo xn y yo yn coll) (custom-collate x xo xn y yo yn coll)]))

(export-c (mvcc_cascade_views [s : (Mut SqlCascade)] [target : (Ref SqlFkTarget)]
                              [old : (Ref SqlWriteView)] [next : (Ref (Slice SqlWriteView n))] [n : u64]) -> bool
  (handle
    (and (<= n 1)
         (let-view ([v (cascade-replacement next n)])
           (and (or (= n 0) (> (field v width) 0)) (sql-cascade-views! s target old v))))
    [(SqlCollate x xo xn y yo yn coll) (custom-collate x xo xn y yo yn coll)]))

(export-c (mvcc_cascade_recheck [s : (Ref SqlCascade)] [index : u64] [tx : (Mut TxState)]
                                [table : (Ref SqlTable)] [tid : u32] [target : (Ref SqlFkTarget)]
                                [flag : (Ptr u8)]) -> i32
  (handle
    (sql-cascade-recheck! s index tx table tid target)
    [(WriteInterrupted) (test-flag-interrupted? flag)]
    [(SqlCollate x xo xn y yo yn coll) (custom-collate x xo xn y yo yn coll)]))

(export-c (mvcc_cascade_count [s : (Ref SqlCascade)]) -> i64
  (sql-cascade-count s))

(export-c (mvcc_write_walk [tx : (Mut TxState)] [table : (Box BvTableMeta)]
                           [mask : u64]) -> (Box SqlWriteWalk)
  (box-new (sql-write-walk! tx (box-unbox table) mask)))

(export-c (mvcc_write_walk_next [s : (Mut SqlWriteWalk)] [view : (Mut SqlWriteView)]) -> i32
  (sql-write-walk-next! s view))

(export-c (mvcc_write_walk_free [s : (Box SqlWriteWalk)] [view : (Mut SqlWriteView)]) -> Unit
  (sql-write-view-clear! view))

(export-c (mvcc_cascade_scan [s : (Mut SqlCascade)] [tx : (Mut TxState)]
                             [table : (Ref BvTableMeta)] [cols : (Ref (Slice i32 n))] [n : u64]
                             [rows : (Mut SqlWriteRows)] [flag : (Ptr u8)]) -> i64
  (handle
    (sql-cascade-scan! s tx table cols n rows)
    [(WriteInterrupted) (test-flag-interrupted? flag)]
    [(SqlCollate x xo xn y yo yn coll) (custom-collate x xo xn y yo yn coll)]))

(export-c (mvcc_cascade_still [s : (Mut SqlCascade)] [tx : (Mut TxState)]
                              [table : (Ref BvTableMeta)] [cols : (Ref (Slice i32 n))] [n : u64]
                              [id : i64] [parent : u64]) -> bool
  (handle (sql-cascade-still! s tx table cols n id parent)
    [(SqlCollate x xo xn y yo yn coll) (custom-collate x xo xn y yo yn coll)]))

(export-c (mvcc_cascade_match [s : (Ref SqlCascade)] [index : u64]) -> i64
  (sql-cascade-match s index))

(export-c (mvcc_cascade_free [s : (Box SqlCascade)]) -> Unit
  (void))

(export-c (mvcc_write_check [cols : (Ref (Slice SqlWriteColumn n))] [n : u64]
                            [strict : bool] [plain : bool] [check_null : bool]
                            [mode : i32] [col : (Mut u64)]) -> i32
  (sql-write-check! cols n strict plain check_null mode col))

(export-c (mvcc_write_unchanged [tag : i32] [f : f64] [aff : u8] [required : bool] [mode : i32]) -> bool
  (sql-write-unchanged? tag f aff required mode))

(export-c (mvcc_write_equal [at : i32] [ai : i64] [af : f64]
                            [a : (Ref (Slice u8 n))] [n : u64]
                            [bt : i32] [bi : i64] [bf : f64]
                            [b : (Ref (Slice u8 m))] [m : u64]) -> bool
  (sql-write-equal? at ai af a n bt bi bf b m))

(export-c (mvcc_write_cols_equal [a : (Ref (Slice i32 n))]
                                 [b : (Ref (Slice i32 n))] [n : u64]) -> bool
  (sql-write-cols-equal? a b n))

(export-c (mvcc_conflicts_new) -> (Box SqlWriteConflicts)
  (box-new (sql-conflicts-new)))

(export-c (mvcc_conflicts_count [hits : (Ref SqlWriteConflicts)]) -> u64
  (sql-conflicts-count hits))

(export-c (mvcc_conflicts_free [hits : (Box SqlWriteConflicts)]) -> Unit
  (void))

(export-c (mvcc_conflict_index [hits : (Mut SqlWriteConflicts)] [id : i64]
                               [cols : (Ref (Slice i32 n))] [n : u64]) -> bool
  (sql-conflict-index! hits id cols n))

(export-c (mvcc_conflict_next [hits : (Ref SqlWriteConflicts)]
                              [cols : (Ref (Slice i32 n))] [n : u64]
                              [cursor : (Mut u64)] [id : (Mut i64)]) -> bool
  (sql-conflict-next! hits cols n cursor id))

(export-c (mvcc_write_reader [table : (Box BvTableMeta)]) -> (Box SqlWriteReader)
  (box-new (sql-write-reader (box-unbox table))))

(export-c (mvcc_write_fetch [r : (Mut SqlWriteReader)] [tx : (Mut TxState)] [id : i64]
                            [view : (Mut SqlWriteView)]) -> i32
  (sql-write-fetch! r tx id view))

(export-c (mvcc_write_reader_free [r : (Box SqlWriteReader)] [view : (Mut SqlWriteView)]) -> Unit
  (sql-write-view-clear! view))

(export-c (mvcc_write_present [tx : (Mut TxState)] [tid : u32] [id : i64]) -> i32
  (sql-write-present tx tid id))

(export-c (mvcc_ddl_batch_save [tx : (Ref TxState)] [old-id : i32] [new-id : i32]) -> (Box SqlWriteBatch)
  (box-new (sql-batch-save tx old-id new-id)))

(export-c (mvcc_ddl_batch_free [batch : (Box SqlWriteBatch)]) -> Unit
  (void))

(export-c (mvcc_ddl_batch_tables [batch : (Ref SqlWriteBatch)]) -> u64
  (sql-batch-tables batch))

(export-c (mvcc_ddl_batch_rows [batch : (Ref SqlWriteBatch)]) -> u64
  (sql-batch-rows batch))

(export-c (mvcc_ddl_batch_tid [batch : (Ref SqlWriteBatch)] [slot : u64]) -> i32
  (sql-batch-tid batch slot))

(export-c (mvcc_ddl_batch_bind [batch : (Mut SqlWriteBatch)] [slot : u64] [tid : u32]
                            [cols : u32] [pk : i32]) -> bool
  (sql-batch-bind! batch slot tid cols pk))

(export-c (mvcc_ddl_batch_default [batch : (Mut SqlWriteBatch)] [slot : u64] [col : u64]
                               [tag : i32] [i : i64] [f : f64]
                               [data : (Ref (Slice u8 n))] [n : u64]) -> bool
  (sql-batch-default! batch slot col tag i f data n))

(export-c (mvcc_ddl_batch_index [batch : (Mut SqlWriteBatch)] [slot : u64] [id : u32]
                             [cols : (Ref (Slice i32 n))] [colls : (Ref (Slice u8 n))]
                             [desc : (Ref (Slice bool n))] [n : u64]) -> bool
  (sql-batch-index! batch slot id cols colls desc n))

(export-c (mvcc_ddl_batch_replay [batch : (Mut SqlWriteBatch)] [eng : (Ref DbEngine)]
                              [tx : (Mut TxState)]) -> i32
  (sql-batch-replay! batch eng tx))

(export-c (mvcc_write_op [p : (Mut SqlWriteExpr)] [op : i32]
                          [source : i32] [value : i64]) -> bool
  (sql-write-op! p op source value))

(export-c (mvcc_write_test [p : (Ref SqlWriteExpr)]
                            [rec : (Ref (Slice u8 n))] [n : u64]
                            [rowid : i64] [pk : i32] [cols : u64]) -> i32
  (sql-write-test p rec n rowid pk cols))

(export-c (mvcc_insert_values [table : (Ref SqlTable)] [targets : (Ref SqlWriteTargets)]
                               [plan : (Box SqlWriteIndexes)] [mode : i32] [sequence : i32]
                               [primary-index : bool]) -> (Box SqlInsertValues)
  (box-new (sql-values-new table targets (box-unbox plan) mode sequence primary-index)))

(export-c (mvcc_insert_start [s : (Mut SqlInsertValues)]) -> bool
  (sql-values-start! s))

(export-c (mvcc_insert_input [s : (Mut SqlInsertValues)] [tag : i32] [i : i64] [f : f64]
                              [data : (Ref (Slice u8 n))] [n : u64]) -> bool
  (sql-values-input! s tag i f data n))

(export-c (mvcc_insert_run [s : (Mut SqlInsertValues)] [eng : (Ref DbEngine)] [tx : (Mut TxState)]
                            [result : (Mut SqlInsertResult)] [flag : (Ptr u8)]) -> i32
  (handle (sql-values-run! s eng tx result)
    [(WriteInterrupted) (test-flag-interrupted? flag)]
    [(SqlCollate a ao an b bo bn coll) (custom-collate a ao an b bo bn coll)]))

(export-c (mvcc_insert_values_free [s : (Box SqlInsertValues)]) -> Unit
  (void))

(export-c (mvcc_insert_select [tx : (Mut TxState)] [table : (Ref SqlTable)]
                               [src : (Box BvTableMeta)] [plan : (Box SqlWriteIndexes)]
                               [targets : (Ref SqlWriteTargets)] [spec : (Ref SqlInsertSpec)]
                               [flag : (Ptr u8)]) -> (Box SqlInsertSelect)
  (box-new
    (handle (sql-insert-select! tx table (box-unbox src) (box-unbox plan) targets spec)
      [(WriteInterrupted) (test-flag-interrupted? flag)])))

(export-c (mvcc_insert_select_next [s : (Mut SqlInsertSelect)] [eng : (Ref DbEngine)]
                                    [tx : (Mut TxState)] [view : (Mut SqlWriteView)]
                                    [accepted : bool] [flag : (Ptr u8)]) -> i32
  (handle (sql-insert-select-next! s eng tx view accepted)
    [(SqlCollate a ao an b bo bn coll) (custom-collate a ao an b bo bn coll)]
    [(WriteInterrupted) (test-flag-interrupted? flag)]))

(export-c (mvcc_insert_select_free [s : (Box SqlInsertSelect)] [view : (Mut SqlWriteView)]
                                    [result : (Mut SqlInsertResult)]) -> Unit
  (let ([state (box-unbox s)])
    (sql-write-view-clear! view)
    (mut-set! result (sql-insert-select-result state))))

(export-c (mvcc_update_table [plan : (Ref SqlWriteIndexes)] [tx : (Mut TxState)]
                              [lo : i64] [hi : i64] [point : bool]) -> (Box SqlUpdate)
  (box-new (sql-update-table! plan tx lo hi point)))

(export-c (mvcc_update_next [s : (Mut SqlUpdate)] [plan : (Ref SqlWriteIndexes)] [tx : (Mut TxState)]
                             [targets : (Ref SqlWriteTargets)] [expr : (Ref SqlWriteExpr)] [integer : bool]
                             [view : (Mut SqlWriteView)] [column : (Mut u64)] [tag : (Mut i32)]
                             [flag : (Ptr u8)]) -> i32
  (handle (sql-update-next! s plan tx targets expr integer view column tag)
    [(WriteInterrupted) (test-flag-interrupted? flag)]))

(export-c (mvcc_update_value [s : (Mut SqlUpdate)] [plan : (Ref SqlWriteIndexes)]
                              [targets : (Ref SqlWriteTargets)] [tag : i32] [i : i64] [f : f64]
                              [data : (Ref (Slice u8 n))] [n : u64]) -> bool
  (sql-update-value! s plan targets tag i f data n))

(export-c (mvcc_update_free [s : (Box SqlUpdate)] [view : (Mut SqlWriteView)]) -> i64
  (let ([state (box-unbox s)])
    (sql-write-view-clear! view)
    (sql-update-changes state)))

;; View and trigger definitions. A parsed box is either discarded on
;; error or transferred into one unpublished list. Pointers returned by
;; mvcc_definition_at borrow the object for the lifetime of the snapshot.
(export-c (mvcc_parse_definition [sql : (Ref (Slice u8 n))] [n : u64] [view : bool]
                                 [err : (Mut (Slice u8 cap))] [cap : u64]) -> (Box SqlDefinition)
  (box-new (sql-parse-definition sql n view err cap)))

(export-c (mvcc_definition_free [x : (Box SqlDefinition)]) -> Unit (void))

(export-c (mvcc_definitions_new) -> (Box SqlDefinitions) (box-new (sql-definitions-new)))

(export-c (mvcc_definitions_free [d : (Box SqlDefinitions)]) -> Unit (void))

(export-c (mvcc_definitions_copy [dst : (Mut SqlDefinitions)] [src : (Ref SqlDefinitions)]) -> Unit
  (sql-definitions-copy! dst src))

(export-c (mvcc_definitions_count [d : (Ref SqlDefinitions)]) -> i32
  (sql-definitions-count d))

(export-c (mvcc_definition_at [d : (Ref SqlDefinitions)] [i : i32]) -> (Ptr SqlDefinition)
  (unsafe
    (sql-definition-at d i
      (lambda ([x : (Ref SqlDefinition)]) (ref-as-ptr x)) (null-ptr SqlDefinition))))

(export-c (mvcc_definition_find [d : (Ref SqlDefinitions)] [name : (Ref (Slice u8 n))] [n : u64])
  -> i32
  (sql-definition-find d name n))

(export-c (mvcc_definition_put [d : (Mut SqlDefinitions)] [x : (Box SqlDefinition)]) -> Unit
  (sql-definition-put! d (box-unbox x)))

(export-c (mvcc_definition_drop [d : (Mut SqlDefinitions)] [name : (Ref (Slice u8 n))] [n : u64]
                                [by-table : bool]) -> i32
  (sql-definition-drop! d name n by-table))

(export-c (mvcc_table_schema [a : (Ref SqlAstArena)] [sql : (Ref (Slice u8 n))] [n : u64])
  -> (Box SqlTable)
  (box-new (sql-table a sql n)))

(export-c (mvcc_table_schema_free [t : (Box SqlTable)]) -> Unit (void))

(export-c (mvcc_table_column [t : (Ref SqlTable)] [s : (Ref (Slice u8 n))] [n : u64]) -> i32
  (sql-table-column t s n))

(export-c (mvcc_write_bind_table [out : (Mut BvTableMeta)] [t : (Ref SqlTable)]) -> bool
  (sql-bind-fields! out t))

(export-c (mvcc_bind_targets [out : (Mut SqlWriteTargets)] [t : (Ref SqlTable)]
                             [ids : (Ref (Slice i32 n))] [n : u64] [implicit : bool]) -> i32
  (sql-bind-targets! out t ids n implicit))

(export-c (mvcc_bind_names [out : (Mut SqlWriteTargets)] [t : (Ref SqlTable)]
                           [names : (Ref (Slice CString n))] [n : u64] [insert : bool]
                           [rejected : (Mut i32)]) -> i32
  (sql-bind-names! out t names n insert rejected))

(export-c (mvcc_upsert_next [hits : (Ref SqlWriteConflicts)] [t : (Ref SqlTable)]
                            [clauses : (Ref (Slice SqlUpsert count))] [count : u64]
                            [which : (Mut u64)] [cursor : (Mut u64)] [id : (Mut i64)]) -> bool
  (sql-upsert-next! hits t clauses count which cursor id))

;; Each pending definition is consumed once, by put or free. An index
;; borrowed from the catalog lives until that schema snapshot is released.
(export-c (mvcc_schema_index_parse [sql : (Ref (Slice u8 n))] [n : u64]
                                    [err : (Mut (Slice u8 cap))] [cap : u64]) -> (Box SqlIndex)
  (box-new (sql-index-parse sql n err cap)))

(export-c (mvcc_schema_index_bind [x : (Mut SqlIndex)] [t : (Ref SqlTable)]
                                   [err : (Mut (Slice u8 cap))] [cap : u64]) -> i32
  (if (sql-index-bind! x t err cap) 0 1))

(export-c (mvcc_schema_index_free [x : (Box SqlIndex)]) -> Unit (void))

(export-c (mvcc_schema_populate [eng : (Ref DbEngine)] [tx : (Mut TxState)] [tid : u32]
                                [t : (Ref SqlTable)] [im : (Mut SqlIndex)]
                                [registry : (Ref SqlCollations)] [flag : (Ptr u8)]) -> i32
  (handle (sql-schema-populate! eng tx tid t im registry)
    [(SqlCollate a ao an b bo bn coll) (custom-collate a ao an b bo bn coll)]
    [(WriteInterrupted) (test-flag-interrupted? flag)]))

(export-c (mvcc_table_indexes [d : (Ref SqlIndexes)] [t : (Ref SqlTable)]) -> (Box SqlIndexes)
  (box-new (sql-table-indexes d t)))

(export-c (mvcc_schema_indexes_new) -> (Box SqlIndexes) (box-new (sql-schema-indexes-new)))

(export-c (mvcc_schema_indexes_free [d : (Box SqlIndexes)]) -> Unit (void))

(export-c (mvcc_schema_indexes_copy [dst : (Mut SqlIndexes)] [src : (Ref SqlIndexes)]) -> Unit
  (sql-schema-indexes-copy! dst src))

(export-c (mvcc_schema_index_count [d : (Ref SqlIndexes)]) -> i32 (sql-schema-indexes-count d))

(export-c (mvcc_schema_index_at [d : (Ref SqlIndexes)] [i : i32]) -> (Ptr SqlIndex)
  (unsafe
    (sql-index-at d i (lambda ([x : (Ref SqlIndex)]) (ref-as-ptr x)) (null-ptr SqlIndex))))

(export-c (mvcc_schema_index_find [d : (Ref SqlIndexes)] [name : (Ref (Slice u8 n))] [n : u64]) -> i32
  (sql-index-find d name n))

(export-c (mvcc_schema_index_put [d : (Mut SqlIndexes)] [x : (Box SqlIndex)]) -> Unit
  (sql-index-put! d (box-unbox x)))

(export-c (mvcc_schema_index_drop [d : (Mut SqlIndexes)] [name : (Ref (Slice u8 n))] [n : u64]
                                   [by-table : bool]) -> i32
  (sql-index-drop! d name n by-table))

(export-c (mvcc_schema_index_rename [d : (Mut SqlIndexes)] [t : (Ref SqlTable)] [col : i32]) -> Unit
  (sql-index-rename! d t col))

(export-c (mvcc_autoindexes [d : (Mut SqlIndexes)] [t : (Ref SqlTable)] [eng : (Ref DbEngine)]
                             [id : u32]) -> Unit
  (ignore
    (handle (sql-index-autos! d t #f)
      [(AutoIndex name legacy pk) (db-engine-create-index eng id name)]
      [(LegacyChoice old next) #f])))

(export-c (mvcc_autoindexes_reopen [d : (Mut SqlIndexes)] [t : (Ref SqlTable)]
                                    [eng : (Ref DbEngine)] [tid : u32]) -> Unit
  (let ([reader (sql-reopen eng)]) (sql-reopen-autos! reader eng tid t d)))

(export-c (mvcc_reopen [eng : (Ref DbEngine)]) -> (Box SqlReopen)
  (box-new (sql-reopen eng)))

(export-c (mvcc_reopen_table [r : (Mut SqlReopen)] [triggers : (Mut SqlDefinitions)]
                             [views : (Mut SqlDefinitions)] [out : (Mut Bytes)]) -> i32
  (sql-reopen-table! r triggers views out))

(export-c (mvcc_reopen_autos [r : (Ref SqlReopen)] [eng : (Ref DbEngine)] [tid : u32]
                             [t : (Ref SqlTable)] [d : (Mut SqlIndexes)]) -> Unit
  (sql-reopen-autos! r eng tid t d))

(export-c (mvcc_reopen_index [r : (Mut SqlReopen)] [tid : (Mut i32)]) -> (Box SqlIndex)
  (box-new (sql-reopen-index! r tid)))

(export-c (mvcc_reopen_free [r : (Box SqlReopen)]) -> Unit (void))

(export-c (mvcc_schema_has_index [d : (Ref SqlIndexes)] [t : (Ref SqlTable)]
                                  [name : (Ref (Slice u8 n))] [n : u64]) -> bool
  (sql-index-on-table? d t name n))

(export-c (mvcc_unique_columns [im : (Ref SqlIndex)] [t : (Ref SqlTable)]
                               [out : (Mut (Slice u8 cap))] [cap : u64]) -> Unit
  (sql-unique-columns! im t out cap))

(export-c (mvcc_collations_clear [r : (Mut SqlCollations)]) -> Unit
  (mut-set! r (sql-collations)))

(export-c (mvcc_register_collation [r : (Mut SqlCollations)] [s : (Ref (Slice u8 n))]
                                   [n : u64] [enable : bool]) -> i32
  (sql-register-collation! r s n enable))

(export-c (mvcc_find_collation [r : (Ref SqlCollations)] [s : (Ref (Slice u8 n))] [n : u64]) -> u8
  (sql-find-collation r s n))

;; The ABI lends the address of a nullable owning root. No arena references escape.
(export-c (mvcc_clear_expression [out : (Mut (OptionalBox SqlExpr))]) -> Unit
  (mut-set! out (box-empty #:types (SqlExpr))))

(export-c (mvcc_value_copy [tag : i32] [subtype : u8] [s : (Ref (Slice u8 n))] [n : u64]
                           [out : (Mut SqlResultCell)]) -> Unit
  (mut-set! out (sql-result-copy tag subtype s n)))

(export-c (mvcc_value_clear [v : (Mut SqlResultCell)]) -> Unit
  (mut-set! v (sql-null-cell)))

(export-c (mvcc_eval_builtin [id : u32] [name : (Ref CString)]
                             [args : (Ref (Slice SqlResultCell n))] [n : u64]
                             [coll : u8] [limit : u64] [out : (Mut SqlResultCell)]) -> i32
  (handle (sql-builtin! id name args n coll limit out)
    [(ScalarCompare a b c)
     (let-view ([(x nx) (sql-cell-bytes a)] [(y ny) (sql-cell-bytes b)])
       (mvcc_custom_collate x nx y ny c))]))

;; The builder owns all pending input. Finish and discard both consume it.
(export-c (mvcc_plan_new) -> (Box SqlPlan)
  (box-new (sql-plan-new)))

(export-c (mvcc_plan_discard [p : (Box SqlPlan)]) -> Unit
  (void))

(export-c (mvcc_plan_term [p : (Mut SqlPlan)] [t : (Ref SqlExprTerm)]) -> bool
  (with-view #:mut ([c p -> compiler]) (sql-term! c (deref t))))

(export-c (mvcc_plan_literal [p : (Mut SqlPlan)] [tag : i32] [i : i64] [f : f64]
                             [data : (Ref (Slice u8 n))] [n : u64]) -> bool
  (with-view #:mut ([c p -> compiler]) (sql-literal! c tag i f data n)))

(export-c (mvcc_plan_expr [p : (Mut SqlPlan)] [group : u8]) -> bool
  (sql-plan-expr! p group))

(export-c (mvcc_plan_order_col [p : (Mut SqlPlan)] [i : i32] [cols : (Ref (Slice i32 n))] [n : u64]) -> bool
  (sql-plan-order-col! p i cols n))

(export-c (mvcc_plan_table [p : (Mut SqlPlan)] [id : i32] [pk : i32]) -> bool
  (sql-plan-table! p id pk))

(export-c (mvcc_plan_column [p : (Mut SqlPlan)] [aff : u8] [coll : u8] [tag : i32] [i : i64]
                            [f : f64] [data : (Ref (Slice u8 n))] [n : u64]) -> bool
  (with-view #:mut ([tm p -> table]) (sql-plan-add-column! tm aff coll tag i f data n)))

(export-c (mvcc_plan_index [p : (Mut SqlPlan)] [id : i32] [unique : bool]
                           [cols : (Ref (Slice SqlIndexColumn n))] [n : u64]) -> bool
  (sql-plan-index! p id unique cols n))

(export-c (mvcc_plan_empty [p : (Mut SqlPlan)] [width : i32]) -> bool
  (sql-plan-empty! p width))

(export-c (mvcc_plan_scan [p : (Mut SqlPlan)] [lo : i64] [hi : i64] [skip : u64] [desc : bool]
                          [mask : u64]) -> bool
  (sql-plan-scan! p lo hi skip desc mask))

(export-c (mvcc_plan_seek [p : (Mut SqlPlan)] [lo : (Ref (Slice u8 nl))] [nl : u64]
                          [hi : (Ref (Slice u8 nh))] [nh : u64] [skip : u64] [desc : bool]
                          [cover : bool] [mask : u64]) -> bool
  (sql-plan-seek! p lo nl hi nh skip desc cover mask))

(export-c (mvcc_plan_probes [p : (Mut SqlPlan)] [probes : (Ref SqlProbes)] [or-scan : bool]
                            [mask : u64]) -> bool
  (sql-plan-probes! p probes or-scan mask))

(export-c (mvcc_plan_value [p : (Mut SqlPlan)] [tag : i32] [i : i64] [f : f64]
                           [data : (Ref (Slice u8 n))] [n : u64]) -> bool
  (sql-plan-value! p tag i f data n))

(export-c (mvcc_plan_values [p : (Mut SqlPlan)] [width : i32] [rows : u64]) -> bool
  (sql-plan-values! p width rows))

(export-c (mvcc_plan_filter [p : (Mut SqlPlan)]) -> bool
  (sql-plan-filter! p))

(export-c (mvcc_plan_remap [p : (Mut SqlPlan)] [cols : (Ref (Slice i32 n))] [n : u64]
                           [preserve : bool]) -> bool
  (sql-plan-remap! p cols n preserve))

(export-c (mvcc_plan_union [p : (Mut SqlPlan)] [width : i32] [count : u64] [or-scan : bool]) -> bool
  (sql-plan-union! p width count or-scan))

(export-c (mvcc_plan_order [p : (Mut SqlPlan)] [desc : bool] [nulls : i32] [coll : u8]) -> bool
  (sql-plan-order! p desc nulls coll))

(export-c (mvcc_index_direction [ids : (Ref (Slice i32 n))] [dirs : (Ref (Slice bool n))]
                                [colls : (Ref (Slice u8 n))] [n : u64]
                                [cols : (Ref (Slice i32 m))] [desc : (Ref (Slice bool m))]
                                [wanted : (Ref (Slice u8 m))] [m : u64]
                                [equal : i32] [any-prefix : bool]) -> i32
  (sql-index-direction ids dirs colls n cols desc wanted m equal any-prefix))

(export-c (mvcc_order_full [best : (Mut SqlIndexOrder)] [width : i32] [covering : bool]
                           [unique : bool] [reverse : bool] [prefer-unique : bool]) -> bool
  (sql-order-full! best width covering unique reverse prefer-unique))

(export-c (mvcc_order_range [best : (Mut SqlIndexOrder)] [width : i32] [rows : i64]
                            [covering : bool] [empty : bool] [reverse : bool]
                            [guard : bool] [baseline : i64]) -> bool
  (sql-order-range! best width rows covering empty reverse guard baseline))

(export-c (mvcc_order_prefer_table [rows : i64] [estimate : i64] [covering : bool]
                                   [offset : u64] [limit : u64]) -> bool
  (sql-order-prefer-table? rows estimate covering offset limit))

(export-c (mvcc_order_selective [estimate : i64] [rows : i64]) -> bool
  (sql-order-selective? estimate rows))

(export-c (mvcc_plan_route [facts : (Ref SqlPlanFacts)] [out : (Mut SqlPlanRoute)]) -> bool
  (sql-plan-route! facts out))

(export-c (mvcc_plan_limits [lim : i64] [off : i64] [out : (Mut SqlPlanLimits)]) -> bool
  (sql-plan-limits! lim off out))

(export-c (mvcc_stream_error [step : i32] [page : i32]) -> i32
  (sql-stream-error step page))

(export-c (mvcc_plan_output [p : (Mut SqlPlan)] [cols : (Ref (Slice i32 n))] [n : u64]
                            [colls : (Ref (Slice u8 m))] [m : u64] [distinct : bool]
                            [preserve : bool] [keys-on-child : bool]
                            [limit : u64] [offset : u64]) -> bool
  (sql-plan-output! p cols n colls m distinct preserve keys-on-child limit offset))

(export-c (mvcc_plan_finish [input : (Box SqlPlan)] [width : i32] [ok : (Mut bool)]) -> (Box (SqlStream Val))
  (let-view #:mut ([p (box-deref input)])
    (box-new (sql-stream-new #:types (Val) (sql-plan-finish! p width ok)))))

(define-view (raw-or-empty-slice #:forall (T) [p : (Ptr T)] [n : u64] [empty : (Ref (Vec T))])
  -> ([xs : (Ref (Slice T m))] [m : u64])
  (if (or (= n 0) (unsafe (ptr-null? p)))
      (let-view ([(es en) (vec-slice empty)])
        (yield es en))
      (unsafe
        (let ([s (slice-from-raw-parts p n)])
          (yield s n)))))

(export-c (mvcc_stream_range [s : (Mut (SqlStream Val))] [tx : (Ref TxState)]
                             [lo : i32] [hi : i32] [n : i32]) -> bool
  (sql-stream-can-rebind! s tx lo hi n))

(export-c (mvcc_stream_rebind [s : (Mut (SqlStream Val))] [tx : (Mut TxState)]
                              [lt : i32] [li : i64] [lf : f64] [ls : (Ref (Slice u8 nl))] [nl : u64]
                              [ht : i32] [hi : i64] [hf : f64] [hs : (Ref (Slice u8 nh))] [nh : u64]) -> i32
  (sql-stream-rebind! s tx lt li lf ls nl ht hi hf hs nh))

(export-c (mvcc_bv_plan_free [s : (Box (SqlStream Val))]) -> Unit
  (void))

;; ============================================================================
;; SQL identifiers and DDL editing
;; ============================================================================

(export-c (mvcc_sql_rename [sql : (Ref (Slice u8 n))] [n : u64] [mode : i32] [same : bool]
                           [table : (Ref (Slice u8 tn))] [tn : u64]
                           [old : (Ref (Slice u8 on))] [on : u64]
                           [name : (Ref (Slice u8 nn))] [nn : u64] [out : (Mut Bytes)]) -> bool
  (sql-rename! sql n mode same table tn old on name nn out))

;; ============================================================================
;; Safe Z3-Verified SQL Parser & DDL Schema Parser Exports
;; (`sqlite/sql-parser-ast.rkt`, `sqlite/sql-parser.rkt`, `sqlite/sql-parser-ddl.rkt`)
;; ============================================================================

(define-struct AstView #:layout c
  [sql            : (Ptr u8)]
  [sql-len        : u64]
  [slab           : (Ptr u8)]
  [slab-len       : u64]
  [errmsg         : (Ptr u8)]
  [errmsg-len     : u64]
  [err            : i32]
  [err-offset     : i32]
  [root-idx       : i32]
  [eof            : i32]
  [stmt-start-off : u64]
  [stmt-end-off   : u64]
  [next-off       : u64]
  [param-names    : (Ptr AstSpan)]
  [n-params       : u64]
  [expr-pool      : (Ptr i32)]
  [n-expr-pool    : u64]
  [span-pool      : (Ptr AstSpan)]
  [n-span-pool    : u64]
  [row-spans      : (Ptr AstRowSpan)]
  [n-row-spans    : u64]
  [exprs          : (Ptr AstExpr)]
  [n-exprs        : u64]
  [sel-items      : (Ptr AstSelectItem)]
  [n-sel-items    : u64]
  [order-items    : (Ptr AstOrderItem)]
  [n-order-items  : u64]
  [windows        : (Ptr AstWindowSpec)]
  [n-windows      : u64]
  [from-items     : (Ptr AstFromItem)]
  [n-from-items   : u64]
  [select-cores   : (Ptr AstSelectCore)]
  [n-select-cores : u64]
  [ctes           : (Ptr AstCteDef)]
  [n-ctes         : u64]
  [selects        : (Ptr AstSelectStmt)]
  [n-selects      : u64]
  [upserts        : (Ptr AstUpsert)]
  [n-upserts      : u64]
  [stmts          : (Ptr AstStmt)]
  [n-stmts        : u64]
  [col-defs       : (Ptr AstColDef)]
  [n-col-defs     : u64]
  [fk-defs        : (Ptr AstFkDef)]
  [n-fk-defs      : u64]
  [tbl-schema     : (Ptr AstTableSchema)]
  [idx-schema     : (Ptr AstIndexSchema)]
  [trig-schema    : (Ptr AstTriggerSchema)]
  [view-schema    : (Ptr AstViewSchema)])

;; The returned C view borrows the input and arena until materialization
;; finishes. This is the only point where parsing exposes their addresses.
(define-fn (fill-ast-view! [a : (Mut SqlAstArena)] [sql : (Ref (Slice u8 slen))] [slen : u64]
                           [root : i32] [eof : i32]
                           [s0 : u64] [e0 : u64] [next-off : u64]
                           [out : (Mut AstView)]) -> i32
  (let ([err (field a err)])
    (var [em-len : u64 0])
    (when (!= err 0)
      (with-view #:mut ([em (field a errmsg)])
        (set! em-len (bytes-len em))
        (bytes-push! em 0)))
    (set-field! out sql-len slen)
    (set-field! out err err)
    (set-field! out err-offset (field a err-offset))
    (set-field! out root-idx root)
    (set-field! out eof eof)
    (set-field! out stmt-start-off s0)
    (set-field! out stmt-end-off e0)
    (set-field! out next-off next-off)
    (unsafe
      (set-field! out sql (slice-as-ptr sql))
      (with-view ([b a -> slab data])
        (let-view ([(s n) (vec-slice b)])
          (set-field! out slab (slice-as-ptr s))
          (set-field! out slab-len n)))
      (with-view ([b a -> errmsg data])
        (let-view ([(s _n) (vec-slice b)])
          (set-field! out errmsg (if (!= err 0) (slice-as-ptr s) (null-ptr u8)))
          (set-field! out errmsg-len em-len)))
      (with-view ([v (field a param-names)])  (let-view ([(s n) (vec-slice v)]) (set-field! out param-names  (slice-as-ptr s)) (set-field! out n-params       n)))
      (with-view ([v (field a expr-pool)])    (let-view ([(s n) (vec-slice v)]) (set-field! out expr-pool    (slice-as-ptr s)) (set-field! out n-expr-pool    n)))
      (with-view ([v (field a span-pool)])    (let-view ([(s n) (vec-slice v)]) (set-field! out span-pool    (slice-as-ptr s)) (set-field! out n-span-pool    n)))
      (with-view ([v (field a row-spans)])    (let-view ([(s n) (vec-slice v)]) (set-field! out row-spans    (slice-as-ptr s)) (set-field! out n-row-spans    n)))
      (with-view ([v (field a exprs)])        (let-view ([(s n) (vec-slice v)]) (set-field! out exprs        (slice-as-ptr s)) (set-field! out n-exprs        n)))
      (with-view ([v (field a sel-items)])    (let-view ([(s n) (vec-slice v)]) (set-field! out sel-items    (slice-as-ptr s)) (set-field! out n-sel-items    n)))
      (with-view ([v (field a order-items)])  (let-view ([(s n) (vec-slice v)]) (set-field! out order-items  (slice-as-ptr s)) (set-field! out n-order-items  n)))
      (with-view ([v (field a windows)])      (let-view ([(s n) (vec-slice v)]) (set-field! out windows      (slice-as-ptr s)) (set-field! out n-windows      n)))
      (with-view ([v (field a from-items)])   (let-view ([(s n) (vec-slice v)]) (set-field! out from-items   (slice-as-ptr s)) (set-field! out n-from-items   n)))
      (with-view ([v (field a select-cores)]) (let-view ([(s n) (vec-slice v)]) (set-field! out select-cores (slice-as-ptr s)) (set-field! out n-select-cores n)))
      (with-view ([v (field a ctes)])         (let-view ([(s n) (vec-slice v)]) (set-field! out ctes         (slice-as-ptr s)) (set-field! out n-ctes         n)))
      (with-view ([v (field a selects)])      (let-view ([(s n) (vec-slice v)]) (set-field! out selects      (slice-as-ptr s)) (set-field! out n-selects      n)))
      (with-view ([v (field a upserts)])      (let-view ([(s n) (vec-slice v)]) (set-field! out upserts      (slice-as-ptr s)) (set-field! out n-upserts      n)))
      (with-view ([v (field a stmts)])        (let-view ([(s n) (vec-slice v)]) (set-field! out stmts        (slice-as-ptr s)) (set-field! out n-stmts        n)))
      (with-view ([v (field a col-defs)])     (let-view ([(s n) (vec-slice v)]) (set-field! out col-defs     (slice-as-ptr s)) (set-field! out n-col-defs     n)))
      (with-view ([v (field a fk-defs)])      (let-view ([(s n) (vec-slice v)]) (set-field! out fk-defs      (slice-as-ptr s)) (set-field! out n-fk-defs      n)))
      (with-view #:mut ([t (field a tbl-schema)])  (set-field! out tbl-schema  (mut-as-ptr t)))
      (with-view #:mut ([t (field a idx-schema)])  (set-field! out idx-schema  (mut-as-ptr t)))
      (with-view #:mut ([t (field a trig-schema)]) (set-field! out trig-schema (mut-as-ptr t)))
      (with-view #:mut ([t (field a view-schema)]) (set-field! out view-schema (mut-as-ptr t))))
    err))

(export-c (bedrock_sql_arena_new) -> (Box SqlAstArena)
  (box-new (sql-ast-arena-new)))

(export-c (bedrock_sql_arena_free [a : (Box SqlAstArena)]) -> Unit
  (void))

(export-c (bedrock_sql_parse_stmt [a : (Mut SqlAstArena)]
                                  [sql : (Ref (Slice u8 len))] [len : u64] [start_off : u64]
                                  [out_view : (Mut AstView)]) -> i32
  (var [eof : i32 0])
  (var [s0 : u64 0])
  (var [e0 : u64 0])
  (var [nxt : u64 0])
  (let ([root (sql-parse-stmt! sql len (if (= len 0) 0 start_off) a eof s0 e0 nxt)])
    (fill-ast-view! a sql len root eof s0 e0 nxt out_view)))

(export-c (bedrock_sql_parse_select [a : (Mut SqlAstArena)]
                                    [sql : (Ref (Slice u8 len))] [len : u64]
                                    [out_view : (Mut AstView)]) -> i32
  (let ([root (sql-parse-select! sql len a)])
    (fill-ast-view! a sql len root 0 0 len len out_view)))

(export-c (bedrock_sql_parse_expr [a : (Mut SqlAstArena)]
                                  [sql : (Ref (Slice u8 len))] [len : u64]
                                  [out_view : (Mut AstView)]) -> i32
  (let ([root (sql-parse-expr! sql len a)])
    (fill-ast-view! a sql len root 0 0 len len out_view)))

(export-c (bedrock_sql_parse_table_schema [a : (Mut SqlAstArena)]
                                          [sql : (Ref (Slice u8 len))] [len : u64]
                                          [out_view : (Mut AstView)]) -> i32
  (ignore (sql-parse-table-schema! sql len a))
  (fill-ast-view! a sql len 0 0 0 len len out_view))

(export-c (bedrock_sql_parse_index_schema [a : (Mut SqlAstArena)]
                                          [sql : (Ref (Slice u8 len))] [len : u64]
                                          [out_view : (Mut AstView)]) -> i32
  (ignore (sql-parse-index-schema! sql len a))
  (fill-ast-view! a sql len 0 0 0 len len out_view))

(export-c (bedrock_sql_parse_trigger_schema [a : (Mut SqlAstArena)]
                                            [sql : (Ref (Slice u8 len))] [len : u64]
                                            [out_view : (Mut AstView)]) -> i32
  (ignore (sql-parse-trigger-schema! sql len a))
  (fill-ast-view! a sql len 0 0 0 len len out_view))

(export-c (bedrock_sql_parse_view_schema [a : (Mut SqlAstArena)]
                                         [sql : (Ref (Slice u8 len))] [len : u64]
                                         [out_view : (Mut AstView)]) -> i32
  (ignore (sql-parse-view-schema! sql len a))
  (fill-ast-view! a sql len 0 0 0 len len out_view))

;; Checked replication codec, record encoder/decoder, schema cache, DDL & row parsers.
(export-c (mvcc_repl_same_storage_val [a : (Ref SqlResultCell)] [b : (Ref SqlResultCell)]) -> bool
  (repl-same-storage-cell? a b))

(export-c (mvcc_repl_fnv1a_63 [s : (Ref (Slice u8 n))] [n : u64]) -> i64
  (if (or (= n 0) (unsafe (ptr-null? (slice-as-ptr s))))
      1
      (repl-fnv1a-63 s n)))

(export-c (mvcc_repl_log_key [lsn : u64] [chunk : u64]) -> i64
  (repl-log-key lsn chunk))

(export-c (mvcc_repl_log_key_lsn [k : i64]) -> u64
  (repl-log-key-lsn k))

(export-c (mvcc_repl_log_key_chunk [k : i64]) -> u64
  (repl-log-key-chunk k))

(export-c (mvcc_repl_append_begin [out : (Mut Bytes)] [lsn : u64]
                                  [origin : u64] [flags : u32]) -> Unit
  (repl-append-begin! out lsn origin flags))

(export-c (mvcc_repl_append_commit [out : (Mut Bytes)] [lsn : u64]) -> Unit
  (repl-append-commit! out lsn))

(export-c (mvcc_repl_append_row [out : (Mut Bytes)] [op : u8] [tid : u32] [ep : u64] [rowid : i64]
                                [old_pk : (Ref (Slice u8 pk_len))] [pk_len : u64]
                                [aft : (Ref (Slice u8 aft_len))] [aft_len : u64]) -> Unit
  (let ([eff-pk  (if (unsafe (ptr-null? (slice-as-ptr old_pk))) 0 pk_len)]
        [eff-aft (if (unsafe (ptr-null? (slice-as-ptr aft))) 0 aft_len)])
    (let-view ([ps (sub-slice old_pk 0 eff-pk)]
               [as (sub-slice aft 0 eff-aft)])
      (repl-append-row-slices! out op tid ep rowid ps eff-pk as eff-aft))))

(export-c (mvcc_repl_collect_epochs [buf : (Ref (Slice u8 len))] [len : u64]
                                    [out : (Mut (Vec u64))]) -> i32
  (let ([eps (vec-new #:types (u64))])
    (if (or (= len 0) (unsafe (ptr-null? (slice-as-ptr buf))))
        (begin (mut-set! out eps) 0)
        (handle
          (begin
            (repl-collect-epochs-slice! buf len eps)
            (mut-set! out eps)
            0)
          [(ReplCorrupt) -1]))))

(export-c (mvcc_repl_u64_vec_drop [v : (Mut (Vec u64))]) -> Unit
  (mut-set! v (vec-new #:types (u64))))

(export-c (mvcc_repl_slot_encode [confirmed : u64] [snapshot : u64] [flags : u32]
                                 [name : (Ref (Slice u8 nlen))] [nlen : u64]
                                 [out : (Mut Bytes)]) -> Unit
  (let ([eff-n (if (unsafe (ptr-null? (slice-as-ptr name))) 0 nlen)])
    (let-view ([ns (sub-slice name 0 eff-n)])
      (repl-slot-encode-slice confirmed snapshot flags ns eff-n out))))

(export-c (mvcc_repl_slot_decode [buf : (Ref (Slice u8 len))] [len : u64]
                                 [out_confirmed : (Mut u64)] [out_snapshot : (Mut u64)]
                                 [out_flags : (Mut u32)] [out_name_off : (Mut u64)]
                                 [out_name_len : (Mut u64)]) -> bool
  (if (unsafe (ptr-null? (slice-as-ptr buf)))
      #f
      (repl-slot-decode-slice buf len out_confirmed out_snapshot out_flags out_name_off out_name_len)))

(export-c (mvcc_repl_encode_cells_record [cells : (Ref (Slice SqlResultCell n))] [n : u64]
                                         [out : (Mut Bytes)]) -> Unit
  (when (and (> n 0) (not (unsafe (ptr-null? (slice-as-ptr cells)))))
    (repl-encode-cells-record! cells n out)))

(export-c (mvcc_repl_validate_raw_record [rec : (Ref (Slice u8 rlen))] [rlen : u64]) -> bool
  (if (or (= rlen 0) (unsafe (ptr-null? (slice-as-ptr rec))))
      #t
      (repl-validate-raw-record rec rlen)))

(export-c (mvcc_repl_cache_new) -> (Box SqlReplSchemaCache)
  (box-new (repl-schema-cache-new)))

(export-c (mvcc_repl_cache_free [cache : (Box SqlReplSchemaCache)]) -> Unit
  (ignore cache))

(export-c (mvcc_repl_cache_parse_put [cache : (Mut SqlReplSchemaCache)]
                                     [buf : (Ref (Slice u8 len))] [len : u64]) -> bool
  (if (unsafe (ptr-null? (slice-as-ptr buf)))
      #f
      (repl-schema-cache-parse-put! cache buf len)))

(export-c (mvcc_repl_parse_ddl [b : (Ref (Slice u8 rlen))] [rlen : u64]
                               [cache : (Mut SqlReplSchemaCache)]
                               [out : (Mut SqlReplDdlEvent)]) -> bool
  (if (unsafe (ptr-null? (slice-as-ptr b)))
      #f
      (handle
        (begin
          (mut-set! out (repl-parse-ddl-event! b rlen cache))
          #t)
        [(ReplCorrupt)
         (mut-set! out (repl-empty-ddl-event))
         #f])))

(export-c (mvcc_repl_ddl_drop [ev : (Mut SqlReplDdlEvent)]) -> Unit
  (mut-set! ev (repl-empty-ddl-event)))

(export-c (mvcc_repl_parse_row_frame [b : (Ref (Slice u8 rlen))] [rlen : u64]
                                     [out : (Mut SqlReplRowFrame)]) -> bool
  (if (unsafe (ptr-null? (slice-as-ptr b)))
      #f
      (handle
        (begin
          (mut-set! out (repl-parse-row-frame b rlen))
          #t)
        [(ReplCorrupt) #f])))

(export-c (mvcc_repl_decode_row_event [b : (Ref (Slice u8 rlen))] [rlen : u64]
                                      [frame : (Ref SqlReplRowFrame)]
                                      [cache : (Ref SqlReplSchemaCache)]
                                      [out : (Mut SqlReplDecodedRow)]) -> bool
  (if (unsafe (ptr-null? (slice-as-ptr b)))
      #f
      (handle
        (begin
          (mut-set! out (repl-decode-row-event b rlen frame cache))
          #t)
        [(ReplCorrupt)
         (mut-set! out (repl-empty-decoded-row))
         #f])))

(export-c (mvcc_repl_decoded_row_drop [row : (Mut SqlReplDecodedRow)]) -> Unit
  (mut-set! row (repl-empty-decoded-row)))

(export-c (mvcc_repl_extract_last_col_def [s : (Ref (Slice u8 n))] [n : u64]
                                          [out : (Mut CString)]) -> bool
  (if (or (= n 0) (unsafe (ptr-null? (slice-as-ptr s))))
      (begin (mut-set! out (cstring-null)) #f)
      (let ([res (repl-extract-last-col-def s n)])
        (let ([ok (not (cstring-null? res))])
          (mut-set! out res)
          ok))))

(export-c (mvcc_repl_cstring_drop [s : (Mut CString)]) -> Unit
  (mut-set! s (cstring-null)))

(export-c (mvcc_repl_scan_init [sl : (Mut SqlReplScanList)] [limit : u64] [max_bytes : u64]) -> Unit
  (mut-set! sl (repl-scan-list-new limit max_bytes)))

(export-c (mvcc_repl_scan_push [sl : (Mut SqlReplScanList)] [key : i64]
                               [val : (Ref (Slice u8 vlen))] [vlen : u64]) -> bool
  (let ([ev (if (unsafe (ptr-null? (slice-as-ptr val))) 0 vlen)])
    (let-view ([vs (sub-slice val 0 ev)])
      (repl-scan-list-push! sl key vs ev))))

(export-c (mvcc_repl_scan_drop [sl : (Mut SqlReplScanList)]) -> Unit
  (mut-set! sl (repl-scan-list-new 0 0)))

(export-c (mvcc_tx_idx_read_range_count [tx : (Ref TxState)]) -> u64
  (field tx idx-read-range-count))

(export-c (mvcc_stream_ncols [s : (Ref (SqlStream Val))]) -> u32
  (field (field s plan) ncols))

(export-c (mvcc_stream_rebinds [s : (Ref (SqlStream Val))]) -> u64
  (field (field (field s plan) ctx) rebinds))

(export-c (mvcc_test_owned_value_dummy [v : (Ref SqlOwnedValue)]) -> bool
  (field v owned))

