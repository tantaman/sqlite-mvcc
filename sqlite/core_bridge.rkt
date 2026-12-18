#lang bedrock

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
         "bytes.rkt"
         "storage-io.rkt"
         "sql-text.rkt"
         "crc32.rkt"
         "decimal.rkt"
         "decimal-api.rkt"
         "ext-abi.rkt"
         "ext-api.rkt"
         "ext-exports.rkt"
         "aggregate.rkt"
         "aggregate-scan.rkt"
         "sql-aggregate.rkt"
         "sql-aggregate-scan.rkt"
         "sql-aggregate-groups.rkt"
         "sql-aggregate-plan.rkt"
         "sql-aggregate-product.rkt"
         "sql-aggregate-window.rkt"
         "sql-aggregate-callbacks.rkt"
         "sql-aggregate-expressions.rkt"
         "sql-functions.rkt"
         "value.rkt"
         "format.rkt"
         (only-in "cow-format.rkt"
                  ReplayDelta cow-meta-decode cow-delta-replay
                  cow-frame-parse-header-verified
                  cow-bleaf-decode cow-binternal-decode
                  cow-kbleaf-decode cow-kbinternal-decode
                  cow-catalog-decode cow-freelist-decode)
         "btree.rkt"
         "key-codec.rkt"
         "kbtree.rkt"
         "mvcc.rkt"
         "fts.rkt"
         "vec.rkt"
         "vec-ivf.rkt"
         "branch-format.rkt"
         "branch.rkt"
         "repl-format.rkt"
         "sql-repl-codec.rkt"
         "sql-repl-decode.rkt"
         "sql-repl-engine.rkt"
         "sql-enums.rkt"
         "sql-branch-merge.rkt"
         "sql-search-engine.rkt"
         "sql-search-sql.rkt"
         "sql-agg-exec.rkt"
         "sql-dml-engine.rkt"
         "sql-cte-exec.rkt"
         "sql-select-exec.rkt"
         "sql-stmt-exec.rkt"
         "sql-savepoints.rkt"
         "sql-worker.rkt"
         "volcano-expr.rkt"
         "volcano.rkt"
         "sql-plan-pipeline.rkt"
         "sql-plan-graph.rkt"
         "sql-plan-join.rkt"
         "sql-plan-steps.rkt"
         "sql-plan-select.rkt"
         "sql-plan-order.rkt"
         "sql-plan-expr.rkt"
         "sql-plan-source.rkt"
         "sql-plan-predicate.rkt"
         "sql-plan-terms.rkt"
         "sql-plan-index.rkt"
         "sql-plan-probe.rkt"
         "sql-plan-or.rkt"
         "sql-plan-base.rkt"
         "sql-plan-scan.rkt"
         "sql-plan-ordered.rkt"
         "sql-read-scan.rkt"
         "sql-plan-columns.rkt"
         "sql-stream.rkt"
         "sql-plan.rkt"
         "sql-plan-bind.rkt"
         "sql-volcano-plan.rkt"
         "sql-volcano-compile.rkt"
         "sql-exec-scans.rkt"
         "sql-plan-meta.rkt"
         "funcs.rkt"
         "rewrite.rkt"
         "grammar.rkt"
         "sql-rename.rkt"
         "sql-point.rkt"
         "sql-parameters.rkt"
         "sql-builtin.rkt"
         "sql-prepare.rkt"
         "sql-eval.rkt"
         "sql-expr-eval.rkt"
         "sql-tree.rkt"
         (only-in "sql-parser-ast.rkt" ExprFacts EXPR_COL)
         "sql-collation.rkt"
         "sql-alter.rkt"
         "sql-reopen.rkt"
         "sql-ddl.rkt"
         "sql-ddl-engine.rkt"
         "sql-schema.rkt"
         "sql-index.rkt"
         "sql-bind.rkt"
         "sql-table.rkt"
         "sql-catalog.rkt"
         "sql-resolve.rkt"
         "sql-backup.rkt"
         "sql-stats.rkt"
         "sql-write-scan.rkt"
         "sql-write-ddl.rkt"
         "sql-write-update.rkt"
         "sql-write-insert.rkt"
         "sql-write-select.rkt"
         "sql-write-values.rkt"
         "sql-write-candidate.rkt"
         "sql-write-unique.rkt"
         "sql-write-fk.rkt"
         "sql-integrity.rkt"
         "sql-integrity-packed.rkt"
         "sql-write-trigger.rkt"
         "sql-write-plan.rkt"
         "sql-write-returning.rkt"
         "sql-write-index.rkt"
         "sql-write-target.rkt"
         "sql-write-cascade.rkt"
         "sql-write-rows.rkt"
         "sql-write-check.rkt"
         "sql-write-batch.rkt"
         "sql-write-rowid.rkt"
         "sql-write-bulk.rkt"
         "sql-write-int.rkt"
         "sql-write-record.rkt"
         "sql-key-buffer.rkt"
         "sql-range.rkt"
         "sql-in.rkt"
         "sql-queue.rkt"
         "sql-cte.rkt"
         "sql-cte-plan.rkt"
         "sql-exec-cache.rkt"
         "sql-exists.rkt"
         "sql-join-scratch.rkt"
         "sql-scope.rkt"
         "sql-value-cache.rkt"
         "sql-cell.rkt"
         "sql-results.rkt"
         "sql-result-columns.rkt"
         "sql-rows.rkt"
         "sql-order.rkt"
         "sql-window.rkt"
         "sql-compile.rkt"
         "sql-buffer.rkt"
         "sql-join.rkt"
         "sql-hash-join.rkt"
         (only-in "sql-lexer-safe.rkt" TOK_AND sql-complete? sql-hex-val sql-lookup-keyword
                                       safe-tok-empty sql-safe-lex-next!)
         "sql-uri.rkt"
         "sql-library.rkt"
         "sql-pragma.rkt"
         "sql-explain.rkt"
         "sql-alter-rewrite.rkt"
         (only-in "sql-rich-types.rkt"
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
         "sql-branch-api.rkt"
         (only-in "sql-vec-funcs.rkt"
                  VecCacheHit
                  vec-hits-sort-by-rowid!
                  vec-hits-sort-by-dist!
                  vec-hits-lookup-rowid
                  vec-eval-pure-func!)
         (only-in "sql-fts-funcs.rkt"
                  fts-eval-pure-func!)
         (only-in "sql-branch-helpers.rkt"
                  BrJsonBuf BrOursIndex
                  br-rc-to-code br-rc-to-msg br-diff-kind-name br-tvf-estimated-ncols
                  br-json-new br-json-push-field! br-json-finish!
                  br-ours-new br-ours-add-item! br-ours-probe
                  br-ours-row-convergent? br-ours-classify-item!)
         "sql-sets.rkt"
         "sql-scan-exec.rkt"
         "sql-control-plane.rkt"
         "sql-scalar.rkt"
         (only-in "sql-parser-ast.rkt"
                  SqlAstArena AstSpan AstExpr AstSelectItem AstOrderItem AstWindowSpec
                  AstFromItem AstRowSpan AstSelectCore AstCteDef AstSelectStmt AstUpsert
                  AstStmt AstColDef AstFkDef AstTableSchema AstIndexSchema
                  AstTriggerSchema AstViewSchema sql-ast-arena-new span-sql
                  ast-table-schema-empty)
         (only-in "sql-parser.rkt"
                  sql-parse-stmt! sql-parse-select! sql-parse-expr!)
         (only-in "sql-parser-ddl.rkt"
                  sql-parse-table-schema! sql-parse-index-schema!
                  sql-parse-trigger-schema! sql-parse-view-schema! compute-affinity-span)
         "s3-crypto.rkt"
         "s3-http.rkt"
         "s3-cache.rkt"
         "vm.rkt"
         "os-runtime.rkt")

(decimal-exports)
(ext-exports)

;; Parsed expressions already have a checked extension ID. Only the
;; public sql_ext.h functions use opaque C handles for these IDs.
(export-c (mvcc_eval_extension [id : i32] [args : (Ref (Slice SqlResultCell n))] [n : u64]
                               [out : (Mut SqlResultCell)] [err : (Mut (Slice u8 cap))] [cap : u64]) -> i32
  (ext-native-run! id args n out err cap))

(export-c (mvcc_eval_printf_numeric [id : i32] [fmt : (Ref (Slice u8 n))] [n : u64]
                                    [input : f64] [out : (Mut SqlResultCell)]) -> i32
  (ext-numeric! id fmt n input out))

;; Retain the C frame-checksum entry point for independent format tests.
(export-c (sqlite_crc32_fast [buf : (Ref (Slice u8 len))] [len : u64]) -> u32
  (if (unsafe (ptr-null? (slice-as-ptr buf))) 0 (crc32-slice buf len)))

;; The SQL engine consumes the pinned B+Tree rows directly.
(import-c (mvcc_scan_emit_cb [ctx : (Ptr u8)]
                             [key : i64]
                             [val_ptr : (Ref (Slice u8 val_len))]
                             [val_len : u64]) -> Unit)

;; Same callback, but returns non-zero when the C consumer wants the scan to stop early
;; (e.g. a scalar subquery that only needs its first row).
(import-c (mvcc_scan_emit_cb_stop [ctx : (Ptr u8)]
                                  [key : i64]
                                  [val_ptr : (Ref (Slice u8 val_len))]
                                  [val_len : u64]) -> i32)

;; Raised by an emit handler on early stop. Only use it for untracked engine
;; scans or scans that already registered the entire SSI predicate.
(define-effect ScanStop #:abort)
(define-effect InvalidScanSpan #:abort)

;; The callback may borrow this exact range only until it returns. The
;; storage owner stays pinned throughout. Reject a malformed span before
;; calling the consumer, including on cursor and early-exit paths.
(define-fn (emit-scan-span [ctx : (Ptr u8)] [key : i64] [buf : (Ref Bytes)]
                           [off : u64] [len : u64] [stoppable : bool]) -> bool
  #:inline always
  #:effects (InvalidScanSpan)
  (let ([rc (bytes-with-slice #:types (i32) buf
              (lambda ([src : (Ref (Slice u8 n))] [n : u64])
                (if (and (<= off n) (<= len (- n off)))
                    (let-view ([row (sub-slice src off len)])
                      (if stoppable
                          (if (= (mvcc_scan_emit_cb_stop ctx key row len) 0) 0 1)
                          (begin (mvcc_scan_emit_cb ctx key row len) 0)))
                    -1)))])
    (when (< rc 0) (perform InvalidScanSpan))
    (!= rc 0)))

;; The ABI holds one opaque owner per aggregate query. Group and column
;; numbers survive vector growth and every step borrows its inputs.
(export-c (mvcc_engine_agg_point [eng : (Ref DbEngine)] [tid : u32] [key : i64]
                                [out : (Mut Bytes)]) -> i32
  (sql-engine-point! eng tid key out))

(export-c (mvcc_tx_agg_point [tx : (Mut TxState)] [tid : u32] [key : i64]
                            [out : (Mut Bytes)]) -> i32
  (sql-tx-point! tx tid key out))

(export-c (mvcc_agg_filter [out : (Mut SqlAggFilter)] [column : i32] [affinity : u8]
                           [lt : i32] [li : i64] [lf : f64] [ht : i32] [hi : i64] [hf : f64]) -> Unit
  (sql-agg-filter! out column affinity lt li lf ht hi hf))

(export-c (mvcc_agg_match [filter : (Ref SqlAggFilter)] [rowid : i64] [pk : i32]
                          [rec : (Ref (Slice u8 n))] [n : u64]) -> i32
  (sql-agg-match filter rowid pk rec n))

(export-c (mvcc_engine_column [eng : (Ref DbEngine)] [spec : (Ref SqlColumn)]
                              [rowid : i64] [out : (Mut SqlAggResult)]) -> i32
  (sql-engine-column! eng (deref spec) rowid out))

(export-c (mvcc_tx_column [tx : (Mut TxState)] [spec : (Ref SqlColumn)]
                          [rowid : i64] [out : (Mut SqlAggResult)]) -> i32
  (sql-tx-column! tx (deref spec) rowid out))

(export-c (mvcc_engine_kcolumn [eng : (Ref DbEngine)] [spec : (Ref SqlColumn)] [cid : u32]
                               [pk : (Ref (Slice u8 n))] [n : u64]
                               [out : (Mut SqlAggResult)]) -> i32
  (sql-engine-kcolumn! eng (deref spec) cid pk n out))

(export-c (mvcc_tx_kcolumn [tx : (Mut TxState)] [spec : (Ref SqlColumn)] [cid : u32]
                           [pk : (Ref (Slice u8 n))] [n : u64]
                           [out : (Mut SqlAggResult)]) -> i32
  (sql-tx-kcolumn! tx (deref spec) cid pk n out))

(export-c (mvcc_extrema_new [tid : u32] [cols : i32] [pk : i32] [full : bool]) -> (Box SqlExtrema)
  (box-new (sql-extrema-new tid cols pk full)))

(export-c (mvcc_extrema_free [s : (Box SqlExtrema)]) -> Unit (void))

(export-c (mvcc_extrema_table [s : (Mut SqlExtrema)] [count : bool] [empty : bool]
                              [last : bool] [lo : i64] [hi : i64]) -> Unit
  (sql-extrema-table! s count empty last lo hi))

(export-c (mvcc_extrema_count [s : (Mut SqlExtrema)] [iid : u32]
                              [lo : (Ref (Slice u8 n))] [n : u64]
                              [hi : (Ref (Slice u8 m))] [m : u64]) -> Unit
  (sql-extrema-count! s iid lo n hi m))

(export-c (mvcc_extrema_index [s : (Mut SqlExtrema)] [a : u64] [info : (Ref SqlExtremeInfo)]
                              [desc : (Ref (Slice bool n))] [n : u64]
                              [lo : (Mut Bytes)] [hi : (Mut Bytes)]) -> i32
  (sql-extrema-index! s a (deref info) desc n lo hi))

(export-c (mvcc_extrema_default [s : (Mut SqlExtrema)] [a : u64] [tag : i32] [subtype : u8]
                                [i : i64] [f : f64] [data : (Ref (Slice u8 n))] [n : u64]) -> Unit
  (sql-extrema-default! s a tag subtype i f data n))

(export-c (mvcc_extrema_info [s : (Ref SqlExtrema)] [a : u64] [out : (Mut SqlExtremeInfo)]) -> bool
  (sql-extrema-info! s a out))

(export-c (mvcc_extrema_snapshot [s : (Ref SqlExtrema)]) -> bool
  (sql-extrema-snapshot? s))

(export-c (mvcc_engine_extrema [eng : (Ref DbEngine)] [s : (Mut SqlExtrema)]) -> i32
  (sql-engine-extrema! eng s))

(export-c (mvcc_tx_extrema [tx : (Mut TxState)] [s : (Mut SqlExtrema)]) -> i32
  (sql-tx-extrema! tx s))

(export-c (mvcc_extrema_row [s : (Mut SqlExtrema)] [row : (Mut SqlResultRow)]) -> bool
  (sql-extrema-row! s row))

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
    [(SqlCollate a ao an b bo bn coll) (custom-collate a ao an b bo bn coll)]))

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

(define-fn (range-agg-prepare-bound! [p : (Mut RangeAggPlan)] [t : (Ref SqlTable)]) -> Unit
  (when (sql-range-agg-prepare! p)
    (with-view #:mut ([accs p -> accs])
      (sql-bind-aggregate! accs t))))

(export-c (mvcc_range_agg_run_tx [p : (Mut RangeAggPlan)] [tx : (Mut TxState)] [t : (Ref SqlTable)]
                                 [iid : u32] [tid : u32] [lo : (Ref Bytes)] [hi : (Ref Bytes)]
                                 [row : (Mut SqlResultRow)] [env : (Ptr u8)] [interrupt : (Ptr u8)]) -> i32
  (range-agg-prepare-bound! p t)
  (with-view #:mut ([accs p -> accs])
    (let ([rc (handle (sql-tx-range! tx iid tid lo hi accs)
                [(SqlAggInterrupt) (sqlite-interrupted? interrupt)]
                [(SqlCollate xa xo xn xb yo yn coll) (custom-collate xa xo xn xb yo yn coll)])])
      (if (and (= rc 0)
               (not (handle (sql-aggs-row! accs 0 row)
                      [(SqlFinalize idx user? v) (mvcc_agg_finalize_cb env (unsafe (null-ptr u8)) 0 idx user? v)])))
          -1
          rc))))

(export-c (mvcc_range_agg_run_engine [p : (Mut RangeAggPlan)] [eng : (Ref DbEngine)] [t : (Ref SqlTable)]
                                     [iid : u32] [tid : u32] [lo : (Ref Bytes)] [hi : (Ref Bytes)]
                                     [row : (Mut SqlResultRow)] [env : (Ptr u8)] [interrupt : (Ptr u8)]) -> i32
  (range-agg-prepare-bound! p t)
  (with-view #:mut ([accs p -> accs])
    (let ([rc (handle (sql-engine-range! eng iid tid lo hi accs)
                [(SqlAggInterrupt) (sqlite-interrupted? interrupt)]
                [(SqlCollate xa xo xn xb yo yn coll) (custom-collate xa xo xn xb yo yn coll)])])
      (if (and (= rc 0)
               (not (handle (sql-aggs-row! accs 0 row)
                      [(SqlFinalize idx user? v) (mvcc_agg_finalize_cb env (unsafe (null-ptr u8)) 0 idx user? v)])))
          -1
          rc))))

(export-c (mvcc_range_agg_vals_tx [p : (Mut RangeAggPlan)] [tx : (Mut TxState)] [t : (Ref SqlTable)]
                                  [iid : u32] [tid : u32]
                                  [a : (Ref SqlResultCell)] [b : (Ref SqlResultCell)]
                                  [coll : u8] [desc : bool]
                                  [row : (Mut SqlResultRow)] [env : (Ptr u8)] [interrupt : (Ptr u8)]) -> i32
  (range-agg-prepare-bound! p t)
  (with-view #:mut ([accs p -> accs] [lo p -> lo] [hi p -> hi])
    (let* ([valid (let-view ([(ax an) (sql-cell-bytes a)] [(bx bn) (sql-cell-bytes b)])
                    (sql-index-bounds! lo hi (field a tag) (field a i) (field a f) ax an
                                             (field b tag) (field b i) (field b f) bx bn coll desc))]
           [rc : i32
            (if valid
                (handle (sql-tx-range! tx iid tid lo hi accs)
                  [(SqlAggInterrupt) (sqlite-interrupted? interrupt)]
                  [(SqlCollate xa xo xn xb yo yn c) (custom-collate xa xo xn xb yo yn c)])
                0)])
      (if (and (= rc 0)
               (not (handle (sql-aggs-row! accs 0 row)
                      [(SqlFinalize idx user? v) (mvcc_agg_finalize_cb env (unsafe (null-ptr u8)) 0 idx user? v)])))
          -1
          rc))))

(export-c (mvcc_range_agg_vals_engine [p : (Mut RangeAggPlan)] [eng : (Ref DbEngine)] [t : (Ref SqlTable)]
                                      [iid : u32] [tid : u32]
                                      [a : (Ref SqlResultCell)] [b : (Ref SqlResultCell)]
                                      [coll : u8] [desc : bool]
                                      [row : (Mut SqlResultRow)] [env : (Ptr u8)] [interrupt : (Ptr u8)]) -> i32
  (range-agg-prepare-bound! p t)
  (with-view #:mut ([accs p -> accs] [lo p -> lo] [hi p -> hi])
    (let* ([valid (let-view ([(ax an) (sql-cell-bytes a)] [(bx bn) (sql-cell-bytes b)])
                    (sql-index-bounds! lo hi (field a tag) (field a i) (field a f) ax an
                                             (field b tag) (field b i) (field b f) bx bn coll desc))]
           [rc : i32
            (if valid
                (handle (sql-engine-range! eng iid tid lo hi accs)
                  [(SqlAggInterrupt) (sqlite-interrupted? interrupt)]
                  [(SqlCollate xa xo xn xb yo yn c) (custom-collate xa xo xn xb yo yn c)])
                0)])
      (if (and (= rc 0)
               (not (handle (sql-aggs-row! accs 0 row)
                      [(SqlFinalize idx user? v) (mvcc_agg_finalize_cb env (unsafe (null-ptr u8)) 0 idx user? v)])))
          -1
          rc))))

(export-c (mvcc_range_agg_pk_tx [p : (Mut RangeAggPlan)] [tx : (Mut TxState)] [t : (Ref SqlTable)]
                                [tid : u32] [lo : i64] [hi : i64]
                                [row : (Mut SqlResultRow)] [env : (Ptr u8)] [interrupt : (Ptr u8)]) -> i32
  (range-agg-prepare-bound! p t)
  (with-view #:mut ([accs p -> accs])
    (let* ([empty-filter (SqlAggFilter -1 0 0 0 0.0 0.0)]
           [rc : i32
            (if (<= lo hi)
                (handle (sql-tx-records! tx tid lo hi accs empty-filter)
                  [(SqlAggInterrupt) (sqlite-interrupted? interrupt)]
                  [(SqlCollate xa xo xn xb yo yn c) (custom-collate xa xo xn xb yo yn c)])
                0)])
      (if (and (= rc 0)
               (not (handle (sql-aggs-row! accs 0 row)
                      [(SqlFinalize idx user? v) (mvcc_agg_finalize_cb env (unsafe (null-ptr u8)) 0 idx user? v)])))
          -1
          rc))))

(export-c (mvcc_range_agg_pk_engine [p : (Mut RangeAggPlan)] [eng : (Ref DbEngine)] [t : (Ref SqlTable)]
                                    [tid : u32] [lo : i64] [hi : i64]
                                    [row : (Mut SqlResultRow)] [env : (Ptr u8)] [interrupt : (Ptr u8)]) -> i32
  (range-agg-prepare-bound! p t)
  (with-view #:mut ([accs p -> accs])
    (let* ([empty-filter (SqlAggFilter -1 0 0 0 0.0 0.0)]
           [rc : i32
            (if (<= lo hi)
                (handle (sql-engine-records! eng tid lo hi accs empty-filter)
                  [(SqlAggInterrupt) (sqlite-interrupted? interrupt)]
                  [(SqlCollate xa xo xn xb yo yn c) (custom-collate xa xo xn xb yo yn c)])
                0)])
      (if (and (= rc 0)
               (not (handle (sql-aggs-row! accs 0 row)
                      [(SqlFinalize idx user? v) (mvcc_agg_finalize_cb env (unsafe (null-ptr u8)) 0 idx user? v)])))
          -1
          rc))))

(export-c (mvcc_aggs_direct_safe [specs : (Ref (Slice SqlAggSpec n))]
                                  [direct : (Ref (Slice i32 n))] [n : u64] [cols : i32]) -> bool
  (sql-aggs-direct-safe? specs direct n cols))

(export-c (mvcc_engine_agg_keys [eng : (Ref DbEngine)] [iid : u32]
                                 [lo : (Ref Bytes)] [hi : (Ref Bytes)]
                                 [s : (Mut SqlAggregates)] [interrupt : (Ptr u8)]) -> i32
  (handle (sql-engine-keys! eng iid lo hi s)
    [(SqlAggInterrupt) (sqlite-interrupted? interrupt)]
    [(SqlCollate a ao an b bo bn coll) (custom-collate a ao an b bo bn coll)]))

(export-c (mvcc_tx_agg_keys [tx : (Mut TxState)] [iid : u32] [lo : (Ref Bytes)] [hi : (Ref Bytes)]
                             [s : (Mut SqlAggregates)] [interrupt : (Ptr u8)]) -> i32
  (handle (sql-tx-keys! tx iid lo hi s)
    [(SqlAggInterrupt) (sqlite-interrupted? interrupt)]
    [(SqlCollate a ao an b bo bn coll) (custom-collate a ao an b bo bn coll)]))

(export-c (mvcc_engine_agg_records [eng : (Ref DbEngine)] [tid : u32] [lo : i64] [hi : i64]
                                    [s : (Mut SqlAggregates)] [filter : (Ref SqlAggFilter)]
                                    [interrupt : (Ptr u8)]) -> i32
  (handle (sql-engine-records! eng tid lo hi s filter)
    [(SqlAggInterrupt) (sqlite-interrupted? interrupt)]
    [(SqlCollate a ao an b bo bn coll) (custom-collate a ao an b bo bn coll)]))

(export-c (mvcc_tx_agg_records [tx : (Mut TxState)] [tid : u32] [lo : i64] [hi : i64]
                                [s : (Mut SqlAggregates)] [filter : (Ref SqlAggFilter)]
                                [interrupt : (Ptr u8)]) -> i32
  (handle (sql-tx-records! tx tid lo hi s filter)
    [(SqlAggInterrupt) (sqlite-interrupted? interrupt)]
    [(SqlCollate a ao an b bo bn coll) (custom-collate a ao an b bo bn coll)]))

(export-c (mvcc_engine_agg_range [eng : (Ref DbEngine)] [iid : u32] [tid : u32]
                                  [lo : (Ref Bytes)] [hi : (Ref Bytes)]
                                  [s : (Mut SqlAggregates)] [interrupt : (Ptr u8)]) -> i32
  (handle (sql-engine-range! eng iid tid lo hi s)
    [(SqlAggInterrupt) (sqlite-interrupted? interrupt)]
    [(SqlCollate a ao an b bo bn coll) (custom-collate a ao an b bo bn coll)]))

(export-c (mvcc_tx_agg_range [tx : (Mut TxState)] [iid : u32] [tid : u32]
                              [lo : (Ref Bytes)] [hi : (Ref Bytes)]
                              [s : (Mut SqlAggregates)] [interrupt : (Ptr u8)]) -> i32
  (handle (sql-tx-range! tx iid tid lo hi s)
    [(SqlAggInterrupt) (sqlite-interrupted? interrupt)]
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

(define-fn (sum-prefix! [accs : (Mut SqlAggregates)] [v : (Ref SqlAggResult)] [count : i64]) -> Unit
  (handle (sql-aggs-weighted! accs v count)
    [(SqlCollate a ao an b bo bn coll) (custom-collate a ao an b bo bn coll)]))

(export-c (mvcc_engine_counted [eng : (Ref DbEngine)] [s : (Mut SqlSkip)]
                              [accs : (Mut SqlAggregates)]) -> i32
  (handle (sql-engine-skip! eng s #t)
    [(AggregatePrefix v count) (sum-prefix! accs v count)]))

(export-c (mvcc_tx_counted [tx : (Mut TxState)] [s : (Mut SqlSkip)]
                          [accs : (Mut SqlAggregates)]) -> i32
  (handle (sql-tx-skip! tx s #t)
    [(AggregatePrefix v count) (sum-prefix! accs v count)]))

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
(import-c (mvcc_function_release_cb [v : (Mut NativeDefinition)]) -> Unit)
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

(export-c (mvcc_function_has [r : (Ref (SqlFunctions NativeDefinition))]
                             [name : (Ref (Slice u8 n))] [n : u64] [argc : i32] [agg : bool]) -> bool
  (sql-function? r name n argc agg))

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
(import-c (mvcc_udf_release_cb [v : (Mut NativeAux)]) -> Unit)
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

(export-c (mvcc_user_aux_set [s : (Mut (SqlUserState NativeAux))] [index : i32]
                             [v : (Mut NativeAux)]) -> Unit
  (let ([nil (unsafe (null-ptr u8))])
    (sql-user-aux-set! s index (NativeAux (replace-field! v data nil) (replace-field! v destroy nil)))))

(export-c (mvcc_user_aux_get [s : (Ref (SqlUserState NativeAux))] [index : i32]) -> (Ptr u8)
  (sql-user-aux-get s index (lambda ([v : (Ref NativeAux)]) (field v data)) (unsafe (null-ptr u8))))

(export-c (mvcc_aggregate_id [r : (Ref (SqlFunctions NativeDefinition))] [e : (Ref SqlExpr)]) -> u32
  (sql-aggregate-id r e))

(export-c (mvcc_has_aggregate [r : (Ref (SqlFunctions NativeDefinition))] [e : (Ref SqlExpr)]) -> bool
  (sql-has-aggregate? r e))

(export-c (mvcc_custom_aggregates [r : (Ref (SqlFunctions NativeDefinition))] [core : (Ref SqlCore)]
                                  [terms : (Ref (Slice SqlTerm n))] [n : u64]) -> bool
  (sql-custom-aggregates? r core terms n))

(export-c (mvcc_bare_aggregate_column [e : (Ref SqlExpr)] [tm : (Ref SqlTable)]
                                      [label : (Ref CString)]) -> bool
  (sql-bare-aggregate-column? e tm label))

;; A binding stores only the identity of a statement-owned expression.
;; C owns the execution frame and records its borrowed Expr there.
;; Only the original statement is used when walking the syntax tree.
(define-struct NativeExprBinding #:layout c [node : (Ptr u8)])
(define-struct NativeExprListPtr #:layout c [ptr : (Ptr NativeExprBinding)])
(import-c (mvcc_binding_write_cb [slot : (Mut NativeExprBinding)] [expr : (Ref SqlExpr)]) -> Unit)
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

(export-c (mvcc_user_bind [s : (Mut (SqlUserGroups NativeAux NativeTarget))]
                          [r : (Mut (SqlFunctions NativeDefinition))]
                          [col : u64] [e : (Ref SqlExpr)]) -> bool
  (sql-user-bind! s r col e (lambda ([f : (Ref NativeDefinition)]) (field f target))))

(export-c (mvcc_user_groups_free [s : (Box (SqlUserGroups NativeAux NativeTarget))]
                                 [r : (Mut (SqlFunctions NativeDefinition))]) -> Unit
  (sql-user-finish! (box-unbox s) r))

(import-c (mvcc_udf_call_cb [ctx : (Ptr u8)] [target : (Ref NativeTarget)]
                             [state : (Mut (SqlUserState NativeAux))]) -> Unit)
(export-c (mvcc_user_call [s : (Mut (SqlUserGroups NativeAux NativeTarget))]
                          [group : u64] [index : u64] [ctx : (Ptr u8)]) -> bool
  (sql-user-visit! s group index
    (lambda ([f : (Ref NativeTarget)] [state : (Mut (SqlUserState NativeAux))])
      (mvcc_udf_call_cb ctx f state))))

(import-c (mvcc_agg_finalize_cb [env : (Ptr u8)] [custom : (Ptr u8)] [group : u64] [idx : u64]
                                [user? : bool] [v : (Mut SqlResultCell)]) -> Unit)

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
    [(SqlAggInterrupt) (sqlite-interrupted? interrupt)]
    [(SqlCollate a ao an b bo bn coll) (custom-collate a ao an b bo bn coll)]))

(export-c (mvcc_tx_agg_product [tx : (Mut TxState)] [p : (Mut SqlProduct)]
                               [s : (Mut SqlAggregates)] [interrupt : (Ptr u8)]) -> i32
  (handle (sql-tx-product! tx p s)
    [(SqlAggInterrupt) (sqlite-interrupted? interrupt)]
    [(SqlCollate a ao an b bo bn coll) (custom-collate a ao an b bo bn coll)]))

(export-c (mvcc_aggs_format [s : (Mut SqlAggregates)]
                             [fmt : (Ref (Slice u8 n))] [n : u64] [repeat : u64]) -> bool
  (sql-aggs-bind-format! s fmt n repeat))

(export-c (mvcc_aggs_formats [s : (Mut SqlAggregates)] [x : f64]
                             [steps : u64] [interrupt : (Ptr u8)]) -> u64
  (handle (sql-aggs-formats! s x steps)
    [(SqlAggInterrupt) (sqlite-interrupted? interrupt)]))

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

(define-fn (sqlval-from-slice [tag : i32]
                              [ival : i64]
                              [fval : f64]
                              [buf : (Ref (Slice u8 blen))]
                              [blen : u64]) -> SqlVal
  (cond
    [(= tag 1) (SqlInt ival)]
    [(= tag 2) (SqlReal fval)]
    [(= tag 3) (SqlText (bytes-from-slice buf blen))]
    [(= tag 4) (SqlBlob (bytes-from-slice buf blen))]
    [else      (SqlNull)]))

(define-fn (sqlval-write-out [v : (Ref SqlVal)]
                             [out-tag : (Mut i32)]
                             [out-ival : (Mut i64)]
                             [out-fval : (Mut f64)]
                             [out-buf : (Mut (Slice u8 cap))]
                             [cap : u64]
                             [out-len : (Mut u64)]) -> i32
  (match v
    [(SqlNull)
     (mut-set! out-tag 5)
     (mut-set! out-ival 0)
     (mut-set! out-fval 0.0)
     (mut-set! out-len 0)
     0]
    [(SqlInt x)
     (mut-set! out-tag 1)
     (mut-set! out-ival (deref x))
     (mut-set! out-fval 0.0)
     (mut-set! out-len 0)
     0]
    [(SqlReal r)
     (mut-set! out-tag 2)
     (mut-set! out-ival 0)
     (mut-set! out-fval (deref r))
     (mut-set! out-len 0)
     0]
    [(SqlText s)
     (mut-set! out-tag 3)
     (mut-set! out-ival 0)
     (mut-set! out-fval 0.0)
     (copy-bytes-to-slice s out-buf cap out-len)]
    [(SqlBlob b)
     (mut-set! out-tag 4)
     (mut-set! out-ival 0)
     (mut-set! out-fval 0.0)
     (copy-bytes-to-slice b out-buf cap out-len)]))

(define-struct YieldOut #:layout c
  [val : i64])

(define-struct SpanCopyRes #:layout c
  [rc : i32])

(define-struct BridgeVarintPos #:layout c
  [pos : u64])

(define-struct BridgeColLocator #:layout c
  [valid       : bool]
  [serial-type : u64]
  [ext-code    : u64]
  [body-offset : u64])

;; ============================================================================
;; 1. MVCC Engine, Wait-Free Snapshots, Unbounded Tx & Group Commit C-ABI
;; ============================================================================

(export-c (mvcc_engine_new) -> (Box DbEngine)
  (box-new (db-engine-new)))

;; Open or create a Path B multi-process shared on-disk CoW DbEngine.
;; Sets *out_err to: 0 = ok, -1 = DiskIO, -2 = Corrupt, -3 = SqliteFormat.
;; On error, returns an empty :memory: DbEngine dummy (caller must call mvcc_engine_free).
(export-c (mvcc_engine_open_cow [path : (Ref (Slice u8 plen))]
                                [plen : u64]
                                [cache_sets : u64]
                                [out_err : (Mut i32)]) -> (Box DbEngine)
  (let ([pb (bytes-from-slice path plen)])
    (handle
      (let ([eng (db-engine-open-cow pb cache_sets)])
        (mut-set! out_err 0)
        (box-new eng))
      [(DiskIO)
       (mut-set! out_err -1)
       (box-new (db-engine-new))]
      [(Corrupt)
       (mut-set! out_err -2)
       (box-new (db-engine-new))]
      [(SqliteFormat)
       (mut-set! out_err -3)
       (box-new (db-engine-new))])))

(export-c (mvcc_engine_open_cow_ex [path : (Ref (Slice u8 plen))]
                                   [plen : u64]
                                   [cache_sets : u64]
                                   [read_only : i32]
                                   [out_err : (Mut i32)]) -> (Box DbEngine)
  (let ([pb (bytes-from-slice path plen)])
    (handle
      (let ([eng (db-engine-open-cow-ex pb cache_sets (!= read_only 0))])
        (mut-set! out_err 0)
        (box-new eng))
      [(DiskIO)
       (mut-set! out_err -1)
       (box-new (db-engine-new))]
      [(Corrupt)
       (mut-set! out_err -2)
       (box-new (db-engine-new))]
      [(SqliteFormat)
       (mut-set! out_err -3)
       (box-new (db-engine-new))])))

(export-c (mvcc_engine_is_cow [eng : (Ref DbEngine)]) -> i32
  (if (db-engine-is-cow? eng) 1 0))

;; Open or initialize an object-storage CoW DbEngine from an `s3://...` or `mem://...` URI.
;; Sets *out_err to: 0 = ok, -1 = DiskIO, -2 = Corrupt.
(export-c (mvcc_engine_open_object_uri [uri : (Ref (Slice u8 ulen))]
                                       [ulen : u64]
                                       [cache_sets : u64]
                                       [out_err : (Mut i32)]) -> (Box DbEngine)
  (let ([ub (bytes-from-slice uri ulen)])
    (handle
      (let ([eng (db-engine-open-object-uri ub cache_sets)])
        (mut-set! out_err 0)
        (box-new eng))
      [(DiskIO)
       (mut-set! out_err -1)
       (box-new (db-engine-new))]
      [(Corrupt)
       (mut-set! out_err -2)
       (box-new (db-engine-new))])))

;; Open or initialize an object-storage CoW DbEngine from a pre-opened `sqlite_obj_*` handle.
;; Takes ownership of `obj_handle` (closing it on error or engine free).
(export-c (mvcc_engine_open_object_handle [obj_handle : i64]
                                          [cache_sets : u64]
                                          [out_err : (Mut i32)]) -> (Box DbEngine)
  (handle
    (let ([eng (db-engine-open-object-handle obj_handle cache_sets)])
      (mut-set! out_err 0)
      (box-new eng))
    [(DiskIO)
     (mut-set! out_err -1)
     (box-new (db-engine-new))]
    [(Corrupt)
     (mut-set! out_err -2)
     (box-new (db-engine-new))]))

(export-c (mvcc_engine_is_object [eng : (Ref DbEngine)]) -> i32
  (if (db-engine-is-object? eng) 1 0))

(export-c (mvcc_engine_is_cow_readonly [eng : (Ref DbEngine)]) -> i32
  (if (db-engine-cow-read-only? eng) 1 0))

(export-c (mvcc_engine_sync_remote [eng : (Ref DbEngine)]) -> i32
  (if (db-engine-sync-remote! eng) 1 0))

(export-c (mvcc_engine_sync_remote_ex [eng : (Ref DbEngine)]) -> i32
  (db-engine-sync-remote-ex! eng))

(export-c (mvcc_engine_etag_matches [eng : (Ref DbEngine)]
                                    [etag : (Ref (Slice u8 elen))]
                                    [elen : u64]) -> i32
  (if (or (= elen 0) (unsafe (ptr-null? (slice-as-ptr etag))))
      0
      (let ([eb (bytes-from-slice etag elen)])
        (if (db-engine-etag-matches? eng eb) 1 0))))

(export-c (mvcc_engine_head_snapshot [eng : (Ref DbEngine)]
                                     [out_txid : (Mut u64)]
                                     [out_etag : (Mut (Slice u8 ecap))]
                                     [ecap : u64]
                                     [out_etag_len : (Mut u64)]
                                     [out_head : (Mut (Slice u8 hcap))]
                                     [hcap : u64]
                                     [out_head_len : (Mut u64)]) -> i32
  (let* ([want-head? (and (>= hcap 4096) (not (unsafe (ptr-null? (slice-as-ptr out_head)))))]
         [exp        (db-engine-head-export eng want-head?)])
    (if (not (field exp valid))
        (begin
          (mut-set! out_txid 0)
          (mut-set! out_etag_len 0)
          (mut-set! out_head_len 0)
          0)
        (begin
          (mut-set! out_txid (field exp txid))
          (let-view ([et (field exp etag)])
            (let ([elen (bytes-len et)])
              (mut-set! out_etag_len elen)
              (when (and (> ecap 0) (not (unsafe (ptr-null? (slice-as-ptr out_etag)))))
                (let ([copy-n (if (< elen ecap) elen ecap)])
                  (when (> copy-n 0)
                    (bytes-with-slice #:types (Unit) et
                      (lambda ([es : (Ref (Slice u8 en))] [en : u64])
                        (when (and (<= copy-n ecap) (<= copy-n en))
                          (slice-copy! out_etag 0 es 0 copy-n)))))))))
          (if want-head?
              (let-view ([hb (field exp head-bytes)])
                (let ([hlen (bytes-len hb)])
                  (mut-set! out_head_len hlen)
                  (when (and (> hlen 0) (<= hlen hcap))
                    (bytes-with-slice #:types (Unit) hb
                      (lambda ([hs : (Ref (Slice u8 hn))] [hn : u64])
                        (when (and (<= hlen hcap) (<= hlen hn))
                          (slice-copy! out_head 0 hs 0 hlen)))))))
              (mut-set! out_head_len 0))
          1))))

(export-c (mvcc_engine_set_head_etag [eng : (Ref DbEngine)]
                                     [etag : (Ref (Slice u8 elen))]
                                     [elen : u64]) -> i32
  (let ([eb (if (or (= elen 0) (unsafe (ptr-null? (slice-as-ptr etag))))
                (bytes-empty)
                (bytes-from-slice etag elen))])
    (if (db-engine-set-head-etag! eng eb) 1 0)))

(export-c (mvcc_engine_apply_remote_head [eng : (Ref DbEngine)]
                                         [head : (Ref (Slice u8 hlen))]
                                         [hlen : u64]
                                         [etag : (Ref (Slice u8 elen))]
                                         [elen : u64]) -> i32
  (if (or (!= hlen 4096) (unsafe (ptr-null? (slice-as-ptr head))))
      -2
      (let ([hb (bytes-from-slice head hlen)]
            [eb (if (or (= elen 0) (unsafe (ptr-null? (slice-as-ptr etag))))
                    (bytes-empty)
                    (bytes-from-slice etag elen))])
        (db-engine-apply-remote-head! eng hb eb))))

(export-c (mvcc_engine_gc_objects [eng : (Ref DbEngine)]
                                  [compact : i32]
                                  [min_keep_txid : u64]
                                  [extra_active_snaps : u64]) -> i64
  (db-engine-gc-objects-ex! eng (!= compact 0) min_keep_txid extra_active_snaps))

(export-c (mvcc_engine_commit_seq [eng : (Ref DbEngine)]) -> u64
  (db-engine-commit-seq eng))

(export-c (mvcc_engine_cow_flushed_txid [eng : (Ref DbEngine)]) -> u64
  (db-engine-cow-flushed-txid eng))

(export-c (mvcc_engine_flush_object_stage [eng : (Ref DbEngine)]
                                          [out_status : (Mut i32)]
                                          [out_snap_ver : (Mut u64)]) -> (Box ObjFlushStaged)
  (let ([st (db-engine-flush-object-stage! eng)])
    (mut-set! out_status (field st status))
    (mut-set! out_snap_ver (field st snap-ver))
    (box-new st)))

(export-c (mvcc_engine_flush_object_install [eng : (Ref DbEngine)]
                                            [staged : (Box ObjFlushStaged)]) -> Unit
  (let-view ([st (box-deref staged)])
    (db-engine-flush-object-install! eng st)))

(export-c (mvcc_engine_flush_object_drop [staged : (Box ObjFlushStaged)]) -> Unit
  (void))

(export-c (mvcc_engine_flush_object_dirty [eng : (Ref DbEngine)]) -> i32
  (db-engine-flush-object-dirty! eng))

(export-c (mvcc_engine_obj_stats [eng : (Ref DbEngine)]
                                 [out_gets : (Mut u64)]
                                 [out_puts : (Mut u64)]
                                 [out_cas_puts : (Mut u64)]
                                 [out_cas_conflicts : (Mut u64)]
                                 [out_deletes : (Mut u64)]
                                 [out_disk_hits : (Mut u64)]
                                 [out_ring_hits : (Mut u64)]
                                 [out_coalesced : (Mut u64)]
                                 [out_prefetches : (Mut u64)]
                                 [out_bytes_read : (Mut u64)]
                                 [out_bytes_written : (Mut u64)]
                                 [out_peak_in_flight : (Mut u64)]) -> i32
  (let ([st (db-engine-cow-obj-stats eng)])
    (mut-set! out_gets (field st gets))
    (mut-set! out_puts (field st puts))
    (mut-set! out_cas_puts (field st cas-puts))
    (mut-set! out_cas_conflicts (field st cas-conflicts))
    (mut-set! out_deletes (field st deletes))
    (mut-set! out_disk_hits (field st disk-hits))
    (mut-set! out_ring_hits (field st ring-hits))
    (mut-set! out_coalesced (field st coalesced))
    (mut-set! out_prefetches (field st prefetches))
    (mut-set! out_bytes_read (field st bytes-read))
    (mut-set! out_bytes_written (field st bytes-written))
    (mut-set! out_peak_in_flight (field st peak-in-flight))
    (if (field st valid) 1 0)))

(export-c (mvcc_engine_sync_cow [eng : (Ref DbEngine)]) -> i32
  (if (db-engine-sync-cow! eng) 1 0))

;; 0, or -1 on an I/O error.
(export-c (mvcc_engine_checkpoint_cow [eng : (Ref DbEngine)]) -> i32
  (if (db-engine-checkpoint-cow! eng) 0 -1))

(export-c (mvcc_engine_cow_stats [eng : (Ref DbEngine)]
                                 [out_hits : (Mut u64)]
                                 [out_misses : (Mut u64)]
                                 [out_evictions : (Mut u64)]
                                 [out_resident : (Mut u64)]
                                 [out_cap : (Mut u64)]
                                 [out_written : (Mut u64)]
                                 [out_recycled : (Mut u64)]
                                 [out_fsyncs : (Mut u64)]) -> i32
  (let ([st (db-engine-cow-stats eng)])
    (mut-set! out_hits (field st hits))
    (mut-set! out_misses (field st misses))
    (mut-set! out_evictions (field st evictions))
    (mut-set! out_resident (field st resident))
    (mut-set! out_cap (field st capacity))
    (mut-set! out_written (field st pages-written))
    (mut-set! out_recycled (field st pages-recycled))
    (mut-set! out_fsyncs (field st fsyncs))
    (if (field st valid) 1 0)))

(export-c (mvcc_engine_cow_evict_all [eng : (Ref DbEngine)]) -> u64
  (db-engine-cow-evict-all! eng))

(export-c (mvcc_engine_set_cache_sets [eng : (Ref DbEngine)] [num_sets : u64]) -> u64
  (db-engine-set-cache-sets! eng num_sets))

(export-c (mvcc_engine_vacuum [eng : (Ref DbEngine)]) -> i32
  (db-engine-vacuum! eng))

(export-c (mvcc_engine_set_sync_mode [eng : (Ref DbEngine)] [mode : i32]) -> Unit
  (let ([m : u64 (cond
                   [(< mode 0) 0]
                   [(> mode 3) 3]
                   [else (zext u64 mode)])])
    (db-engine-set-sync-mode! eng m)))

(export-c (mvcc_engine_get_sync_mode [eng : (Ref DbEngine)]) -> i32
  (trunc i32 (db-engine-get-sync-mode eng)))

(export-c (mvcc_io_inject_fail_after [n : i64]) -> Unit
  (sqlite_io_inject_fail_after n))

;; Thread-local CoW page error latch (0 = OK, 1 = Corrupt, 2 = DiskIO).
(export-c (mvcc_io_clear_page_err) -> Unit
  (sqlite_io_set_page_err 0))

(export-c (mvcc_io_take_page_err) -> i32
  (sqlite_io_take_page_err))

(export-c (mvcc_engine_schema_epoch [eng : (Ref DbEngine)]) -> u64
  (db-engine-schema-epoch eng))

(export-c (mvcc_engine_free [eng : (Box DbEngine)]) -> Unit
  (void))

;; Wait-free atomic rowid allocator (takes Ref DbEngine -> safe across threads with zero locks!)
(export-c (mvcc_engine_alloc_rowid [eng : (Ref DbEngine)]) -> i64
  (db-engine-alloc-rowid eng))

(export-c (mvcc_engine_get_next_rowid [eng : (Ref DbEngine)]) -> u64
  (db-engine-get-next-rowid eng))

(export-c (mvcc_engine_sync_rowid [eng : (Ref DbEngine)] [min_next : u64]) -> Unit
  (db-engine-sync-rowid! eng min_next))

(export-c (mvcc_engine_create_table [eng : (Mut DbEngine)]
                                    [name : (Ref (Slice u8 nlen))]
                                    [nlen : u64]
                                    [schema : (Ref (Slice u8 slen))]
                                    [slen : u64]) -> i32
  (let ([nb (bytes-from-slice name nlen)]
        [sb (bytes-from-slice schema slen)])
    (db-engine-create-table eng nb sb)))

(export-c (mvcc_engine_create_table_at [eng : (Mut DbEngine)]
                                       [table_id : u32]
                                       [name : (Ref (Slice u8 nlen))]
                                       [nlen : u64]
                                       [schema : (Ref (Slice u8 slen))]
                                       [slen : u64]) -> i32
  (let ([nb (bytes-from-slice name nlen)]
        [sb (bytes-from-slice schema slen)])
    (db-engine-create-table-at! eng table_id nb sb)))

(export-c (mvcc_engine_drop_table [eng : (Mut DbEngine)]
                                  [name : (Ref (Slice u8 nlen))]
                                  [nlen : u64]) -> i32
  (let ([nb (bytes-from-slice name nlen)])
    (if (db-engine-drop-table eng nb) 1 0)))

(export-c (mvcc_engine_find_table [eng : (Ref DbEngine)]
                                  [name : (Ref (Slice u8 nlen))]
                                  [nlen : u64]) -> i32
  (let ([nb (bytes-from-slice name nlen)])
    (db-engine-find-table eng nb)))

(export-c (mvcc_engine_table_count [eng : (Ref DbEngine)]) -> i32
  (zext i32 (db-engine-table-count eng)))

(export-c (mvcc_engine_table_slot_bound [eng : (Ref DbEngine)]) -> i32
  (zext i32 (db-engine-table-slot-bound eng)))

(export-c (mvcc_engine_table_epoch [eng : (Ref DbEngine)]
                                   [table_id : u32]) -> u64
  (db-engine-table-epoch eng table_id))

(export-c (mvcc_engine_table_info [eng : (Ref DbEngine)]
                                  [slot : i32]
                                  [out_name : (Mut (Slice u8 ncap))]
                                  [ncap : u64]
                                  [out_nlen : (Mut u64)]
                                  [out_schema : (Mut (Slice u8 scap))]
                                  [scap : u64]
                                  [out_slen : (Mut u64)]) -> i32
  (if (< slot 0)
      0
      (let ([tid (trunc u32 (zext u64 slot))])
        (match (db-engine-get-table-name eng tid)
          [(NoBytes) 0]
          [(SomeBytes nm)
           (match (db-engine-get-table-schema eng tid)
             [(NoBytes) 0]
             [(SomeBytes sc)
              (let ([rc1 (copy-bytes-to-slice nm out_name ncap out_nlen)]
                    [rc2 (copy-bytes-to-slice sc out_schema scap out_slen)])
                (if (or (< rc1 0) (< rc2 0)) -2 1))])]))))

(export-c (mvcc_engine_update_schema [eng : (Mut DbEngine)]
                                     [table_id : u32]
                                     [schema : (Ref (Slice u8 slen))]
                                     [slen : u64]) -> i32
  (let ([new-sb (bytes-from-slice schema slen)])
    (if (db-engine-update-schema eng table_id new-sb) 0 -1)))

(export-c (mvcc_engine_stats [eng : (Ref DbEngine)]
                             [out_commits : (Mut u64)]
                             [out_conflicts : (Mut u64)]
                             [out_commit_seq : (Mut u64)]) -> Unit
  (mut-set! out_commits (db-engine-total-commits eng))
  (mut-set! out_conflicts (db-engine-total-conflicts eng))
  (mut-set! out_commit_seq (db-engine-commit-seq eng)))

(export-c (mvcc_engine_full_stats [eng : (Ref DbEngine)]
                                  [out_commits : (Mut u64)]
                                  [out_group_commits : (Mut u64)]
                                  [out_conflicts : (Mut u64)]
                                  [out_commit_seq : (Mut u64)]
                                  [out_active_snaps : (Mut u64)]
                                  [out_max_lag : (Mut u64)]) -> Unit
  (mut-set! out_commits (db-engine-total-commits eng))
  (mut-set! out_group_commits (db-engine-total-group-commits eng))
  (mut-set! out_conflicts (db-engine-total-conflicts eng))
  (mut-set! out_commit_seq (db-engine-commit-seq eng))
  (mut-set! out_active_snaps (db-engine-active-snapshots eng))
  (mut-set! out_max_lag (db-engine-get-max-snapshot-lag eng)))

(export-c (mvcc_engine_set_max_snapshot_lag [eng : (Ref DbEngine)] [max_lag : u64]) -> Unit
  (db-engine-set-max-snapshot-lag! eng max_lag))

(export-c (mvcc_engine_get_max_snapshot_lag [eng : (Ref DbEngine)]) -> u64
  (db-engine-get-max-snapshot-lag eng))

(export-c (mvcc_engine_inc_active_snapshots [eng : (Ref DbEngine)]) -> u64
  (db-engine-inc-active-snapshots! eng))

(export-c (mvcc_engine_dec_active_snapshots [eng : (Ref DbEngine)]) -> u64
  (db-engine-dec-active-snapshots! eng))

(export-c (mvcc_engine_reset_stats [eng : (Mut DbEngine)]) -> Unit
  (db-engine-reset-stats! eng))

;; Zero-write, zero-retain, zero-shared-clone, zero-malloc epoch-scoped point lookup!
;; Returns: 1 = found, 0 = not found, -1 = TableNotFound, -2 = buffer too small (required len in out_len).
(export-c (mvcc_engine_get_fast [eng : (Ref DbEngine)]
                                [table_id : u32]
                                [key : i64]
                                [out_buf : (Mut (Slice u8 cap))]
                                [cap : u64]
                                [out_len : (Mut u64)]) -> i32
  (let ([copy-res (SpanCopyRes 0)])
    (handle
      (let ([found
             (handle
               (db-engine-get-span-fast eng table_id key)
               [(EmitValSpan buf off len)
                (set-field! copy-res rc
                            (copy-bytes-span-to-slice buf off len out_buf cap out_len))])])
        (if found
            (let ([rc (field copy-res rc)])
              (if (< rc 0) rc 1))
            (begin
              (mut-set! out_len 0)
              0)))
      [(TableNotFound)
       (mut-set! out_len 0)
       -1])))

(define-fn (bridge-engine-get-bytes [eng : (Ref DbEngine)]
                                    [table_id : u32]
                                    [key : i64]
                                    [out : (Mut Bytes)]) -> i32
  (bytes-clear! out)
  (handle
    (let ([found
           (handle
             (db-engine-get-span-fast eng table_id key)
             [(EmitValSpan buf off len)
              (use-view [(s n) (bytes-slice buf)])
              (when (and (> len 0) (<= off n) (<= len (- n off)))
                (use-view [sub (sub-slice s off len)])
                (bytes-append-slice! out sub len))])])
      (if found 1 0))
    [(TableNotFound) -1]))

(export-c (mvcc_engine_get_bytes [eng : (Ref DbEngine)]
                                 [table_id : u32]
                                 [key : i64]
                                 [out : (Mut Bytes)]) -> i32
  (bridge-engine-get-bytes eng table_id key out))

(define-struct PointOut #:layout c
  [values_ptr : (Ptr Val)] [rowid : i64] [hit : bool])

(define-fn (bridge-null-val) -> Val #:inline always
  (Val 5 #f 0 #f (ValNum #:i 0) (unsafe (null-ptr u8)) 0))

(define-fn (bridge-publish-val! [dst : (Mut Val)] [tag : i32] [subtype : u8]
                                [i : i64] [f : f64]
                                [s : (Ref (Slice u8 n))] [n : u64]
                                [empty : (Ptr u8)]) -> Unit
  #:inline always
  (let ([bytes? (or (= tag 3) (= tag 4))])
    (mut-set! dst
      (Val tag bytes? subtype #f (val-num-of tag i f)
           (cond [(and bytes? (> n 0)) (unsafe (slice-as-ptr s))]
                 [bytes? empty]
                 [else (unsafe (null-ptr u8))])
           (if bytes? n 0)))))

;; The statement retains the catalog supplying tm for the lifetime of
;; the checked plan. Row bytes are copied into the plan's reusable slab.
(export-c (mvcc_point_candidate [q : (Ref SqlSelect)]) -> bool (sql-point-candidate? q))

(export-c (mvcc_point_plan [out : (Mut (OptionalBox (SqlPoint Val)))] [c : (Ref SqlCore)]
                           [tm : (Ref SqlTable)] [tid : u32] [indexes : (Ref SqlIndexes)]
                           [count : u64] [cols : (Mut SqlResultColumns)]) -> bool
  (sql-point-plan! #:types (Val) out c tm tid indexes count cols (lambda () (bridge-null-val))))

(export-c (mvcc_point_engine [p : (Mut (SqlPoint Val))] [eng : (Ref DbEngine)] [tm : (Ref SqlTable)]
                             [args : (Ref (Slice SqlResultCell n))] [n : u64]
                             [empty : (Ptr u8)] [out : (Mut PointOut)]) -> i32
  (var [hit : bool #f] [rowid : i64 0])
  (let ([rc (sql-point-engine! #:types (Val) p eng tm args n hit rowid
              (lambda ([dst : (Mut Val)] [tag : i32] [subtype : u8] [i : i64] [f : f64]
                       [s : (Ref (Slice u8 k))] [k : u64])
                (bridge-publish-val! dst tag subtype i f s k empty)))])
    (set-field! out hit hit)
    (set-field! out rowid rowid)
    (if hit
        (with-view ([vs p -> values])
          (let-view ([(cells _m) (boxed-slice-view vs)])
            (set-field! out values_ptr (unsafe (slice-as-ptr cells)))))
        (set-field! out values_ptr (unsafe (null-ptr Val))))
    rc))

(export-c (mvcc_point_tx [p : (Mut (SqlPoint Val))] [tx : (Mut TxState)] [tm : (Ref SqlTable)]
                         [args : (Ref (Slice SqlResultCell n))] [n : u64]
                         [empty : (Ptr u8)] [out : (Mut PointOut)]) -> i32
  (var [hit : bool #f] [rowid : i64 0])
  (let ([rc (sql-point-tx! #:types (Val) p tx tm args n hit rowid
              (lambda ([dst : (Mut Val)] [tag : i32] [subtype : u8] [i : i64] [f : f64]
                       [s : (Ref (Slice u8 k))] [k : u64])
                (bridge-publish-val! dst tag subtype i f s k empty)))])
    (set-field! out hit hit)
    (set-field! out rowid rowid)
    (if hit
        (with-view ([vs p -> values])
          (let-view ([(cells _m) (boxed-slice-view vs)])
            (set-field! out values_ptr (unsafe (slice-as-ptr cells)))))
        (set-field! out values_ptr (unsafe (null-ptr Val))))
    rc))

(export-c (mvcc_point_drop [p : (Mut (OptionalBox (SqlPoint Val)))]) -> Unit
  (mut-set! p (box-empty #:types ((SqlPoint Val)))))

;; Lock-free range scan of one root snapshot (one root retain; the epoch covers only the
;; root load). Returns: 0 = ok, -1 = TableNotFound.
(export-c (mvcc_engine_scan_range_fast [eng : (Ref DbEngine)]
                                       [table_id : u32]
                                       [lo : i64]
                                       [hi : i64]
                                       [cb_ctx : (Ptr u8)]) -> i32
  (handle
    (begin
      (handle
        (db-engine-scan-range-span-fast eng table_id lo hi)
        [(EmitKvSpan k buf off len)
         (when (emit-scan-span cb_ctx k buf off len #t) (perform ScanStop))])
      0)
    [(InvalidScanSpan) -1]
    [(TableNotFound) -1]
    [(ScanStop) 0]))

;; Counted-tree Wait-Free Epoch Fast Reads (O(1) / O(log N) / O(log N + limit))
(export-c (mvcc_engine_table_count_fast [eng : (Ref DbEngine)]
                                        [table_id : u32]) -> i64
  (db-engine-table-count-fast eng table_id))

(export-c (mvcc_engine_table_range_count_fast [eng : (Ref DbEngine)]
                                              [table_id : u32]
                                              [lo : i64]
                                              [hi : i64]) -> i64
  (db-engine-table-range-count-fast eng table_id lo hi))

(export-c (mvcc_engine_table_nth_fast [eng : (Ref DbEngine)]
                                      [table_id : u32]
                                      [k : u64]
                                      [out_key : (Mut i64)]
                                      [out_buf : (Mut (Slice u8 cap))]
                                      [cap : u64]
                                      [out_len : (Mut u64)]) -> i32
  (let ([copy-res (SpanCopyRes 0)])
    (handle
      (let ([found
             (handle
               (db-engine-table-nth-span-fast eng table_id k)
               [(EmitKvSpan key buf off len)
                (mut-set! out_key key)
                (set-field! copy-res rc
                            (copy-bytes-span-to-slice buf off len out_buf cap out_len))])])
        (if found
            (let ([rc (field copy-res rc)])
              (if (< rc 0) rc 1))
            (begin
              (mut-set! out_key 0)
              (mut-set! out_len 0)
              0)))
      [(TableNotFound)
       (mut-set! out_key 0)
       (mut-set! out_len 0)
       -1])))

(export-c (mvcc_engine_table_scan_range_offset_desc_fast [eng : (Ref DbEngine)]
                                                         [table_id : u32]
                                                         [lo : i64]
                                                         [hi : i64]
                                                         [offset : u64]
                                                         [limit : u64]
                                                         [cb_ctx : (Ptr u8)]) -> i64
  (handle
    (let ([cnt
           (handle
             (db-engine-table-scan-range-offset-desc-span-fast eng table_id lo hi offset limit)
             [(EmitKvSpan k buf off len)
              (ignore (emit-scan-span cb_ctx k buf off len #f))])])
      (zext i64 cnt))
    [(InvalidScanSpan) -1]
    [(TableNotFound) -1]))

;; O(log N) range-edge lookup on primary table (want_last=0 -> MIN, want_last!=0 -> MAX).
;; Returns: 1 = found, 0 = empty, -1 = TableNotFound, -2 = buffer too small (required len in out_len).
(export-c (mvcc_engine_table_range_edge_fast [eng : (Ref DbEngine)]
                                             [table_id : u32]
                                             [lo : i64]
                                             [hi : i64]
                                             [want_last : i32]
                                             [out_key : (Mut i64)]
                                             [out_buf : (Mut (Slice u8 cap))]
                                             [cap : u64]
                                             [out_len : (Mut u64)]) -> i32
  (let ([copy-res (SpanCopyRes 0)])
    (handle
      (let ([found
             (handle
               (db-engine-table-range-edge-span-fast eng table_id lo hi (!= want_last 0))
               [(EmitKvSpan key buf off len)
                (mut-set! out_key key)
                (set-field! copy-res rc
                            (copy-bytes-span-to-slice buf off len out_buf cap out_len))])])
        (if found
            (let ([rc (field copy-res rc)])
              (if (< rc 0) rc 1))
            (begin
              (mut-set! out_key 0)
              (mut-set! out_len 0)
              0)))
      [(TableNotFound)
       (mut-set! out_key 0)
       (mut-set! out_len 0)
       -1])))

;; Wait-free transaction begin! Takes `(Ref DbEngine)` -> safe concurrently with zero locks.
;; Callers MUST check `mvcc_tx_pin_ok(tx) != 0` on CoW engines before using `tx`.
(export-c (mvcc_tx_begin [eng : (Ref DbEngine)] [read_only : i32]) -> (Box TxState)
  (box-new (tx-begin eng (!= read_only 0))))

(export-c (mvcc_tx_pin_ok [tx : (Ref TxState)]) -> i32
  (if (tx-shm-pin-ok? tx) 1 0))

(export-c (mvcc_tx_free [tx : (Box TxState)]) -> Unit
  (void))

(export-c (mvcc_tx_is_stale [eng : (Ref DbEngine)] [tx : (Ref TxState)]) -> i32
  (if (tx-is-stale? eng tx) 1 0))

(define-fn (bridge-get-source [tx : (Mut TxState)]
                              [table_id : u32]
                              [key : i64]
                              [out_buf : (Mut (Slice u8 cap))]
                              [cap : u64]
                              [out_len : (Mut u64)]) -> i32
  (let ([copy-res (SpanCopyRes 0)])
    (handle
      (let ([source
             (handle
               (tx-get-span-source tx table_id key)
               [(EmitValSpan buf off len)
                (set-field! copy-res rc
                            (copy-bytes-span-to-slice buf off len out_buf cap out_len))])])
        (if (> source 0)
            (let ([rc (field copy-res rc)])
              (if (< rc 0) rc source))
            (begin
              (mut-set! out_len 0)
              0)))
      [(TableNotFound)
       (mut-set! out_len 0)
       -1])))

(export-c (mvcc_tx_get [tx : (Mut TxState)]
                       [table_id : u32]
                       [key : i64]
                       [out_buf : (Mut (Slice u8 cap))]
                       [cap : u64]
                       [out_len : (Mut u64)]) -> i32
  (let ([rc (bridge-get-source tx table_id key out_buf cap out_len)])
    (if (= rc 2) 1 rc)))

(define-fn (bridge-tx-get-bytes [tx : (Mut TxState)]
                                [table_id : u32]
                                [key : i64]
                                [out : (Mut Bytes)]) -> i32
  (bytes-clear! out)
  (handle
    (let ([source
           (handle
             (tx-get-span-source tx table_id key)
             [(EmitValSpan buf off len)
              (use-view [(s n) (bytes-slice buf)])
              (when (and (> len 0) (<= off n) (<= len (- n off)))
                (use-view [sub (sub-slice s off len)])
                (bytes-append-slice! out sub len))])])
      (if (> source 0) 1 0))
    [(TableNotFound) -1]))

(export-c (mvcc_tx_get_bytes [tx : (Mut TxState)]
                             [table_id : u32]
                             [key : i64]
                             [out : (Mut Bytes)]) -> i32
  (bridge-tx-get-bytes tx table_id key out))

;; As mvcc_tx_get, but return 2 for a row already in this transaction's log.
(export-c (mvcc_tx_get_for_update [tx : (Mut TxState)]
                                  [table_id : u32]
                                  [key : i64]
                                  [out_buf : (Mut (Slice u8 cap))]
                                  [cap : u64]
                                  [out_len : (Mut u64)]) -> i32
  (bridge-get-source tx table_id key out_buf cap out_len))

(export-c (mvcc_tx_put [tx : (Mut TxState)]
                       [table_id : u32]
                       [key : i64]
                       [val : (Ref (Slice u8 vlen))]
                       [vlen : u64]) -> i32
  (handle
    (begin
      (tx-put tx table_id key (bytes-from-slice val vlen))
      0)
    [(Conflict) -1]))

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

;; Untracked planner estimators (NEVER record SSI read-ranges; -1 on TableNotFound): upper
;; bounds that never bring the tx's overlay up to date (see `tx-table-count-plan`).
(export-c (mvcc_tx_table_count_loose [tx : (Mut TxState)] [table_id : u32]) -> i64
  (tx-table-count-plan tx table_id))

(export-c (mvcc_tx_table_range_count_est [tx : (Mut TxState)]
                                         [table_id : u32]
                                         [lo : i64]
                                         [hi : i64]) -> i64
  (tx-table-range-count-plan tx table_id lo hi))

(export-c (mvcc_tx_idx_range_count_est [tx : (Mut TxState)]
                                       [index_id : u32]
                                       [lo : (Ref (Slice u8 lolen))]
                                       [lolen : u64]
                                       [hi : (Ref (Slice u8 hilen))]
                                       [hilen : u64]) -> i64
  (let ([lob (bytes-from-slice lo lolen)]
        [hib (bytes-from-slice hi hilen)])
    (tx-idx-range-count-plan tx index_id lob hib)))

;; SSI-tracked O(1) & O(log N) exact counters (-1 on TableNotFound).
(export-c (mvcc_tx_table_count_tracked [tx : (Mut TxState)] [table_id : u32]) -> i64
  (tx-table-count-tracked tx table_id))

(export-c (mvcc_tx_table_range_count [tx : (Mut TxState)]
                                     [table_id : u32]
                                     [lo : i64]
                                     [hi : i64]) -> i64
  (tx-table-range-count tx table_id lo hi))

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
(export-c (mvcc_tx_table_scan_range_offset_desc [tx : (Mut TxState)]
                                                [table_id : u32]
                                                [lo : i64]
                                                [hi : i64]
                                                [offset : u64]
                                                [limit : u64]
                                                [cb_ctx : (Ptr u8)]) -> i64
  (handle
    (let ([cnt
           (handle
             (tx-table-scan-range-offset-desc-span tx table_id lo hi offset limit)
             [(EmitKvSpan k buf off len)
              (ignore (emit-scan-span cb_ctx k buf off len #f))])])
      (zext i64 cnt))
    [(InvalidScanSpan) -1]
    [(TableNotFound) -1]))

;; SSI-tracked O(log N) primary-key range-edge lookup (1=found, 0=empty, -1=TableNotFound, -2=buf too small).
;; Largest live rowid of `table_id` in `tx` (SSI-tracked, like a whole-table range edge):
;; 1 found (`out_key` set), 0 table empty, -1 table not found.
(export-c (mvcc_tx_table_max_rowid [tx : (Mut TxState)]
                                   [table_id : u32]
                                   [out_key : (Mut i64)]) -> i32
  (handle
    (let ([r (tx-table-max-key tx table_id)])
      (if (field r has)
          (begin (mut-set! out_key (field r key)) 1)
          0))
    [(TableNotFound) -1]))

(export-c (mvcc_tx_table_range_edge [tx : (Mut TxState)]
                                    [table_id : u32]
                                    [lo : i64]
                                    [hi : i64]
                                    [want_last : i32]
                                    [out_key : (Mut i64)]
                                    [out_buf : (Mut (Slice u8 cap))]
                                    [cap : u64]
                                    [out_len : (Mut u64)]) -> i32
  (let ([copy-res (SpanCopyRes 0)])
    (handle
      (let ([found
             (handle
               (tx-table-range-edge-span tx table_id lo hi (!= want_last 0))
               [(EmitKvSpan key buf off len)
                (mut-set! out_key key)
                (set-field! copy-res rc
                            (copy-bytes-span-to-slice buf off len out_buf cap out_len))])])
        (if found
            (let ([rc (field copy-res rc)])
              (if (< rc 0) rc 1))
            (begin
              (mut-set! out_key 0)
              (mut-set! out_len 0)
              0)))
      [(TableNotFound)
       (mut-set! out_key 0)
       (mut-set! out_len 0)
       -1])))

(export-c (mvcc_tx_write_count [tx : (Ref TxState)]) -> u64
  (tx-write-count tx))

(export-c (mvcc_tx_idx_write_count [tx : (Ref TxState)]) -> u64
  (tx-idx-write-count tx))

(export-c (mvcc_tx_read_key_count [tx : (Ref TxState)]) -> u64
  (tx-read-key-count tx))

(export-c (mvcc_tx_read_range_count [tx : (Ref TxState)]) -> u64
  (tx-read-range-count tx))

(export-c (mvcc_tx_snap_ver [tx : (Ref TxState)]) -> u64
  (field tx snap-ver))

(export-c (mvcc_tx_is_read_only [tx : (Ref TxState)]) -> i32
  (if (field tx read-only) 1 0))

(export-c (mvcc_tx_clear_writes [tx : (Mut TxState)]) -> Unit
  (tx-clear-writes! tx))

(export-c (mvcc_tx_rollback_to [tx : (Mut TxState)]
                               [data_mark : u64]
                               [idx_mark : u64]) -> Unit
  (tx-rollback-to! tx data_mark idx_mark))

(export-c (mvcc_tx_rollback_to_full [tx : (Mut TxState)]
                                    [data_mark : u64]
                                    [idx_mark : u64]
                                    [trunc_mark : u64]) -> Unit
  (tx-rollback-to-with-trunc! tx data_mark idx_mark trunc_mark))

;; Crash-Atomic Staged Transactional DDL inside `TxState` (0 disk writes until COMMIT)
(export-c (mvcc_tx_stage_create_table [eng : (Ref DbEngine)]
                                      [tx : (Mut TxState)]
                                      [name : (Ref (Slice u8 nlen))]
                                      [nlen : u64]
                                      [schema : (Ref (Slice u8 slen))]
                                      [slen : u64]) -> i32
  (let ([nb (bytes-from-slice name nlen)]
        [sb (bytes-from-slice schema slen)])
    (tx-stage-create-table! eng tx nb sb)))

(export-c (mvcc_tx_stage_drop_table [tx : (Mut TxState)]
                                    [name : (Ref (Slice u8 nlen))]
                                    [nlen : u64]) -> i32
  (let ([nb (bytes-from-slice name nlen)])
    (if (tx-stage-drop-table! tx nb) 1 0)))

(export-c (mvcc_tx_stage_update_schema [tx : (Mut TxState)]
                                       [table_id : u32]
                                       [schema : (Ref (Slice u8 slen))]
                                       [slen : u64]) -> i32
  (let ([sb (bytes-from-slice schema slen)])
    (if (tx-stage-update-schema! tx table_id sb) 1 0)))

(export-c (mvcc_tx_stage_create_index [eng : (Ref DbEngine)]
                                      [tx : (Mut TxState)]
                                      [table_id : u32]
                                      [name : (Ref (Slice u8 nlen))]
                                      [nlen : u64]
                                      [sql : (Ref (Slice u8 slen))]
                                      [slen : u64]) -> i32
  (let ([nb (bytes-from-slice name nlen)]
        [sb (bytes-from-slice sql slen)])
    (tx-stage-create-index! eng tx table_id nb sb)))

(export-c (mvcc_tx_stage_create_index_flags [eng : (Ref DbEngine)]
                                            [tx : (Mut TxState)]
                                            [table_id : u32]
                                            [flags : u8]
                                            [name : (Ref (Slice u8 nlen))]
                                            [nlen : u64]
                                            [sql : (Ref (Slice u8 slen))]
                                            [slen : u64]) -> i32
  (let ([nb (bytes-from-slice name nlen)]
        [sb (bytes-from-slice sql slen)])
    (tx-stage-create-index-flags! eng tx table_id flags nb sb)))

(export-c (mvcc_tx_stage_create_clustered_index [eng : (Ref DbEngine)]
                                                [tx : (Mut TxState)]
                                                [table_id : u32]
                                                [name : (Ref (Slice u8 nlen))]
                                                [nlen : u64]
                                                [sql : (Ref (Slice u8 slen))]
                                                [slen : u64]) -> i32
  (let ([nb (bytes-from-slice name nlen)]
        [sb (bytes-from-slice sql slen)])
    (tx-stage-create-clustered-index! eng tx table_id nb sb)))

(export-c (mvcc_index_build_new [cap : u64]) -> (Box IndexBuild)
  (box-new (index-build-new cap)))

(export-c (mvcc_index_build_free [build : (Box IndexBuild)]) -> Unit
  (void))

(export-c (mvcc_tx_stage_built_index [eng : (Ref DbEngine)]
                                     [tx : (Mut TxState)]
                                     [table_id : u32]
                                     [name : (Ref (Slice u8 nlen))]
                                     [nlen : u64]
                                     [sql : (Ref (Slice u8 slen))]
                                     [slen : u64]
                                     [build : (Mut IndexBuild)]) -> i32
  (let ([nb (bytes-from-slice name nlen)]
        [sb (bytes-from-slice sql slen)])
    (tx-stage-built-index! eng tx table_id nb sb build)))

(export-c (mvcc_tx_stage_built_index_flags [eng : (Ref DbEngine)]
                                           [tx : (Mut TxState)]
                                           [table_id : u32]
                                           [flags : u8]
                                           [name : (Ref (Slice u8 nlen))]
                                           [nlen : u64]
                                           [sql : (Ref (Slice u8 slen))]
                                           [slen : u64]
                                           [build : (Mut IndexBuild)]) -> i32
  (let ([nb (bytes-from-slice name nlen)]
        [sb (bytes-from-slice sql slen)])
    (tx-stage-built-index-flags! eng tx table_id flags nb sb build)))

(export-c (mvcc_drop_rules_new [width : u64]) -> (Box SqlDropRules)
  (box-new (sql-drop-rules-new width)))

(export-c (mvcc_drop_key [rules : (Mut SqlDropRules)] [cols : (Ref (Slice i32 n))]
                          [n : u64] [deferred : bool]) -> bool
  (sql-drop-key! rules cols n deferred))

(export-c (mvcc_drop_check [tx : (Mut TxState)] [tm : (Ref BvTableMeta)]
                            [rules : (Ref SqlDropRules)] [deferred : (Mut bool)] [flag : (Ptr u8)]) -> i32
  (handle (sql-drop-check! tx tm rules deferred)
    [(WriteInterrupted) (sqlite-interrupted? flag)]))

(export-c (mvcc_drop_rules_free [rules : (Box SqlDropRules)]) -> Unit
  (void))

(export-c (mvcc_populate_index [eng : (Ref DbEngine)] [tx : (Mut TxState)] [tm : (Ref BvTableMeta)]
                               [cols : (Ref (Slice SqlIndexColumn n))] [n : u64] [unique : bool]
                               [name : (Ref (Slice u8 nn))] [nn : u64]
                               [sql : (Ref (Slice u8 ns))] [ns : u64] [flag : (Ptr u8)]) -> i32
  (handle (sql-populate-index! eng tx tm cols n unique #f name nn sql ns)
    [(SqlCollate a ao an b bo bn coll) (custom-collate a ao an b bo bn coll)]
    [(WriteInterrupted) (sqlite-interrupted? flag)]))

(export-c (mvcc_tx_stage_drop_index [tx : (Mut TxState)]
                                    [name : (Ref (Slice u8 nlen))]
                                    [nlen : u64]) -> i32
  (let ([nb (bytes-from-slice name nlen)])
    (if (tx-stage-drop-index! tx nb) 1 0)))

(export-c (mvcc_tx_ddl_savepoint [tx : (Ref TxState)]) -> u64
  (tx-ddl-savepoint tx))

(export-c (mvcc_tx_record_schema_read [tx : (Mut TxState)]) -> Unit
  (tx-record-schema-read! tx))

(export-c (mvcc_tx_ddl_rollback_to [eng : (Ref DbEngine)]
                                   [tx : (Mut TxState)]
                                   [saved_len : u64]) -> Unit
  (tx-ddl-rollback-to! eng tx saved_len))

(export-c (mvcc_tx_find_table [tx : (Ref TxState)]
                              [name : (Ref (Slice u8 nlen))]
                              [nlen : u64]) -> i32
  (let ([nb (bytes-from-slice name nlen)])
    (tx-find-table tx nb)))

(export-c (mvcc_tx_find_index [tx : (Ref TxState)]
                              [name : (Ref (Slice u8 nlen))]
                              [nlen : u64]) -> i32
  (let ([nb (bytes-from-slice name nlen)])
    (tx-find-index tx nb)))

(export-c (mvcc_tx_index_flags [tx : (Ref TxState)] [index_id : u32]) -> u8
  (tx-index-flags tx index_id))

(export-c (mvcc_tx_table_clustered_idx [tx : (Ref TxState)] [table_id : u32]) -> i32
  (tx-table-clustered-idx tx table_id))

(export-c (mvcc_engine_index_flags [eng : (Ref DbEngine)] [index_id : u32]) -> u8
  (db-engine-index-flags eng index_id))

(export-c (mvcc_engine_table_clustered_idx [eng : (Ref DbEngine)] [table_id : u32]) -> i32
  (db-engine-table-clustered-idx eng table_id))

(export-c (mvcc_tx_get_write [tx : (Ref TxState)]
                             [idx : u64]
                             [out_tid : (Mut u32)]
                             [out_is_del : (Mut i32)]
                             [out_key : (Mut i64)]
                             [out_buf : (Mut (Slice u8 cap))]
                             [cap : u64]
                             [out_len : (Mut u64)]) -> i32
  (match (tx-get-write-at tx idx)
    [(NoWriteEntry) 0]
    [(SomeWriteEntry e)
     (if (not (field e active))
         0
         (begin
           (mut-set! out_tid (field e table-id))
           (mut-set! out_is_del (if (field e is-delete) 1 0))
           (mut-set! out_key (field e key))
           (let ([rc (let-view ([v (field e val)])
                       (copy-bytes-to-slice v out_buf cap out_len))])
             (if (< rc 0) rc 1))))]))

(export-c (mvcc_tx_scan_range [tx : (Mut TxState)]
                              [table_id : u32]
                              [lo : i64]
                              [hi : i64]
                              [cb_ctx : (Ptr u8)]) -> i32
  (handle
    (begin
      (handle
        (tx-scan-range-span tx table_id lo hi)
        [(EmitKvSpan k buf off len)
         (ignore (emit-scan-span cb_ctx k buf off len #f))])
      0)
    [(InvalidScanSpan) -1]
    [(TableNotFound) -1]))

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

(export-c (mvcc_engine_index_count [eng : (Ref DbEngine)]) -> i32
  (zext i32 (db-engine-index-count eng)))

(export-c (mvcc_engine_index_slot_bound [eng : (Ref DbEngine)]) -> i32
  (zext i32 (db-engine-index-slot-bound eng)))

(export-c (mvcc_engine_index_info [eng : (Ref DbEngine)]
                                  [slot : i32]
                                  [out_tid : (Mut u32)]
                                  [out_name : (Mut (Slice u8 ncap))]
                                  [ncap : u64]
                                  [out_nlen : (Mut u64)]
                                  [out_sql : (Mut (Slice u8 scap))]
                                  [scap : u64]
                                  [out_slen : (Mut u64)]) -> i32
  (if (< slot 0)
      0
      (let* ([iid (trunc u32 (zext u64 slot))]
             [tid (db-engine-get-index-table-id eng iid)])
        (if (< tid 0)
            0
            (match (db-engine-get-index-name eng iid)
              [(NoBytes) 0]
              [(SomeBytes nm)
               (match (db-engine-get-index-sql eng iid)
                 [(NoBytes) 0]
                 [(SomeBytes sq)
                  (mut-set! out_tid (trunc u32 (zext u64 tid)))
                  (let ([rc1 (copy-bytes-to-slice nm out_name ncap out_nlen)]
                        [rc2 (copy-bytes-to-slice sq out_sql scap out_slen)])
                    (if (or (< rc1 0) (< rc2 0)) -2 1))])])))))

(export-c (mvcc_engine_drop_index [eng : (Mut DbEngine)]
                                  [name : (Ref (Slice u8 nlen))]
                                  [nlen : u64]) -> i32
  (let ([nb (bytes-from-slice name nlen)])
    (if (db-engine-drop-index eng nb) 1 0)))

(export-c (mvcc_engine_find_index [eng : (Ref DbEngine)]
                                  [name : (Ref (Slice u8 nlen))]
                                  [nlen : u64]) -> i32
  (let ([nb (bytes-from-slice name nlen)])
    (db-engine-find-index eng nb)))

(export-c (mvcc_engine_index_clear [eng : (Mut DbEngine)]
                                   [index_id : u32]) -> i32
  (if (db-engine-index-clear! eng index_id) 0 -1))

;; The caller owns these immutable bounds for the duration of the scan.
(export-c (mvcc_engine_idx_scan_rows_ref [eng : (Ref DbEngine)]
                                         [index_id : u32]
                                         [table_id : u32]
                                         [lo : (Ref Bytes)] [hi : (Ref Bytes)]
                                         [cb_ctx : (Ptr u8)]) -> i32
  (handle
    (begin
      (handle
        (db-engine-idx-scan-rows-span-fast eng index_id table_id lo hi)
        [(EmitKvSpan k buf off len)
         (when (emit-scan-span cb_ctx k buf off len #t) (perform ScanStop))])
      0)
    [(InvalidScanSpan) -1]
    [(TableNotFound) -1]
    [(ScanStop) 0]))

(export-c (mvcc_engine_idx_first_in_range_fast [eng : (Ref DbEngine)]
                                               [index_id : u32]
                                               [lo : (Ref (Slice u8 lolen))]
                                               [lolen : u64]
                                               [hi : (Ref (Slice u8 hilen))]
                                               [hilen : u64]
                                               [out_rowid : (Mut i64)]) -> i32
  (let ([lob (bytes-from-slice lo lolen)]
        [hib (bytes-from-slice hi hilen)])
    (handle
      (match (db-engine-idx-first-in-range-fast eng index_id lob hib)
        [(KNoEntry) 0]
        [(KSomeEntry rid _k)
         (mut-set! out_rowid rid)
         1])
      [(TableNotFound) -1])))

(export-c (mvcc_engine_idx_count_fast [eng : (Ref DbEngine)]
                                      [index_id : u32]) -> i64
  (db-engine-idx-count-fast eng index_id))

;; Structure check of a committed table / index tree (`PRAGMA integrity_check`):
;; 1 valid, 0 invalid, -1 not found.
(export-c (mvcc_engine_table_verify [eng : (Ref DbEngine)] [table_id : u32]) -> i32
  (db-engine-table-verify eng table_id))

(export-c (mvcc_engine_idx_verify [eng : (Ref DbEngine)] [index_id : u32]) -> i32
  (db-engine-idx-verify eng index_id))

(export-c (mvcc_tx_snapshot_table_verify [tx : (Ref TxState)] [table_id : u32]) -> i64
  (tx-snapshot-table-verify tx table_id))

(export-c (mvcc_tx_snapshot_idx_verify [tx : (Ref TxState)] [index_id : u32]) -> i64
  (tx-snapshot-idx-verify tx index_id))

(export-c (mvcc_engine_idx_range_count_fast [eng : (Ref DbEngine)]
                                            [index_id : u32]
                                            [lo : (Ref (Slice u8 lolen))]
                                            [lolen : u64]
                                            [hi : (Ref (Slice u8 hilen))]
                                            [hilen : u64]) -> i64
  (let ([lob (bytes-from-slice lo lolen)]
        [hib (bytes-from-slice hi hilen)])
    (db-engine-idx-range-count-fast eng index_id lob hib)))

(export-c (mvcc_engine_idx_scan_rows_offset_desc_fast [eng : (Ref DbEngine)]
                                                      [index_id : u32]
                                                      [table_id : u32]
                                                      [lo : (Ref (Slice u8 lolen))]
                                                      [lolen : u64]
                                                      [hi : (Ref (Slice u8 hilen))]
                                                      [hilen : u64]
                                                      [offset : u64]
                                                      [limit : u64]
                                                      [cb_ctx : (Ptr u8)]) -> i64
  (let ([lob (bytes-from-slice lo lolen)]
        [hib (bytes-from-slice hi hilen)])
    (handle
      (let ([cnt
             (handle
               (db-engine-idx-scan-rows-offset-desc-span-fast eng index_id table_id lob hib offset limit)
               [(EmitKvSpan k buf off len)
                (ignore (emit-scan-span cb_ctx k buf off len #f))])])
        (zext i64 cnt))
      [(InvalidScanSpan) -1]
      [(TableNotFound) -1])))

;; The snapshot scan can abort at once. A transaction scan suppresses
;; subsequent evaluations and completes SSI range registration.
(export-c (mvcc_engine_agg_table [eng : (Ref DbEngine)] [table_id : u32]
                                 [lo : i64] [hi : i64] [a : (Mut ScanAggregate)]
                                 [interrupt : (Ptr u8)]) -> i64
  (let ([scratch (bytes-empty)])
    (handle
      (begin
        (handle
          (db-engine-scan-range-span-fast eng table_id lo hi)
          [(EmitKvSpan k buf off len)
           (table-aggregate-row! a scratch k buf off len)
           (when (< (field a rows) 0) (perform ScanStop))])
        (field a rows))
      [(SqlAggInterrupt) (sqlite-interrupted? interrupt)]
      [(TableNotFound) -1]
      [(ScanStop) (field a rows)])))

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
      [(SqlAggInterrupt) (sqlite-interrupted? interrupt)]
      [(TableNotFound) -1])))

(export-c (mvcc_engine_idx_edge [eng : (Ref DbEngine)] [index-id : u32]
                          [lo : (Ref (Slice u8 lolen))] [lolen : u64]
                          [hi : (Ref (Slice u8 hilen))] [hilen : u64] [last : bool]
                          [row : (Mut i64)] [key : (Mut SqlIndexKey)]) -> i32
  (index-key-truncate! key 0)
  (mut-set! row 0)
  (let ([lob (bytes-from-slice lo lolen)] [hib (bytes-from-slice hi hilen)]
        [result (SpanCopyRes -1)])
    (handle
      (if (handle (db-engine-idx-range-edge-span-fast eng index-id lob hib last)
            [(KEmitKeySpan data off len id)
             (when (index-key-copy-span! key data off len)
               (mut-set! row id)
               (set-field! result rc 1))])
          (field result rc) 0)
      [(TableNotFound) -1])))

;; The connection owns this cache across prepare, execution and EXPLAIN.
(export-c (mvcc_stats_new) -> (Box SqlStats) (box-new (sql-stats-empty)))
(export-c (mvcc_stats_reset [s : (Mut SqlStats)]) -> Unit (mut-set! s (sql-stats-empty)))
(export-c (mvcc_stats_free [s : (Box SqlStats)]) -> Unit (void))

(export-c (mvcc_stats_table [s : (Mut SqlStats)] [eng : (Ref DbEngine)] [source : u64]
                            [gen : u64] [published : u64] [id : u32]) -> i64
  (sql-stats-table! s eng source gen published id))

(export-c (mvcc_stats_clustered_table [s : (Mut SqlStats)] [eng : (Ref DbEngine)] [source : u64]
                                      [gen : u64] [published : u64] [cid : u32]) -> i64
  (sql-stats-clustered-table! s eng source gen published cid))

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

(export-c (mvcc_tx_idx_put [tx : (Mut TxState)]
                           [index_id : u32]
                           [key : (Ref (Slice u8 klen))]
                           [klen : u64]
                           [rowid : i64]) -> i32
  (handle
    (begin
      (tx-idx-put tx index_id (bytes-from-slice key klen) rowid)
      0)
    [(Conflict) -1]))

(export-c (mvcc_tx_idx_delete [tx : (Mut TxState)]
                              [index_id : u32]
                              [key : (Ref (Slice u8 klen))]
                              [klen : u64]) -> i32
  (handle
    (begin
      (tx-idx-delete tx index_id (bytes-from-slice key klen))
      0)
    [(Conflict) -1]))

(export-c (mvcc_tx_idx_put_val [tx : (Mut TxState)]
                               [index_id : u32]
                               [key : (Ref (Slice u8 klen))]
                               [klen : u64]
                               [val : (Ref (Slice u8 vlen))]
                               [vlen : u64]) -> i32
  (handle
    (begin
      (tx-idx-put-val tx index_id (bytes-from-slice key klen) 0 (bytes-from-slice val vlen))
      0)
    [(Conflict) -1]))

(export-c (mvcc_tx_idx_put_val_repl [tx : (Mut TxState)]
                                    [table_id : u32]
                                    [index_id : u32]
                                    [key : (Ref (Slice u8 klen))]
                                    [klen : u64]
                                    [val : (Ref (Slice u8 vlen))]
                                    [vlen : u64]
                                    [repl_op : u8]
                                    [old_pk : (Ref (Slice u8 olen))]
                                    [olen : u64]) -> i32
  (handle
    (let ([opk (bytes-from-slice old_pk olen)])
      (tx-idx-put-val-repl! tx table_id index_id
                            (bytes-from-slice key klen)
                            (bytes-from-slice val vlen)
                            repl_op opk)
      0)
    [(Conflict) -1]))

(export-c (mvcc_tx_idx_delete_repl [tx : (Mut TxState)]
                                   [table_id : u32]
                                   [index_id : u32]
                                   [key : (Ref (Slice u8 klen))]
                                   [klen : u64]
                                   [old_pk : (Ref (Slice u8 olen))]
                                   [olen : u64]) -> i32
  (handle
    (let ([opk (bytes-from-slice old_pk olen)])
      (tx-idx-delete-repl! tx table_id index_id (bytes-from-slice key klen) opk)
      0)
    [(Conflict) -1]))

(export-c (mvcc_tx_idx_tag_last_write [tx : (Mut TxState)]
                                      [table_id : u32]
                                      [repl_op : u8]
                                      [old_pk : (Ref (Slice u8 olen))]
                                      [olen : u64]) -> Unit
  (let ([opk (bytes-from-slice old_pk olen)])
    (tx-idx-tag-last-write! tx table_id repl_op opk)))

(export-c (mvcc_tx_idx_tag_pk_move [tx : (Mut TxState)]
                                   [table_id : u32]
                                   [old_pk : (Ref (Slice u8 olen))]
                                   [olen : u64]) -> Unit
  (let ([opk (bytes-from-slice old_pk olen)])
    (tx-idx-tag-pk-move! tx table_id opk)))

(export-c (mvcc_tx_idx_count [tx : (Mut TxState)] [index_id : u32]) -> i64
  (tx-idx-count-est tx index_id))

(export-c (mvcc_tx_idx_count_tracked [tx : (Mut TxState)] [index_id : u32]) -> i64
  (tx-idx-count-tracked tx index_id))

(export-c (mvcc_tx_idx_count_plan [tx : (Mut TxState)] [index_id : u32]) -> i64
  (tx-idx-count-plan tx index_id))

(export-c (mvcc_tx_idx_get_bytes [tx : (Mut TxState)]
                                 [index_id : u32]
                                 [key : (Ref (Slice u8 klen))]
                                 [klen : u64]
                                 [out : (Mut Bytes)]) -> i32
  (bytes-clear! out)
  (let ([kb (bytes-from-slice key klen)])
    (handle
      (let ([found
             (handle
               (tx-idx-get-span tx index_id kb)
               [(KEmitValSpan buf off len)
                (use-view [(s n) (bytes-slice buf)])
                (when (and (> len 0) (<= off n) (<= len (- n off)))
                  (use-view [sub (sub-slice s off len)])
                  (bytes-append-slice! out sub len))])])
        (if found 1 0))
      [(TableNotFound) -1])))

(export-c (mvcc_tx_idx_has_key [tx : (Mut TxState)]
                               [index_id : u32]
                               [key : (Ref (Slice u8 klen))]
                               [klen : u64]) -> i32
  (let ([kb (bytes-from-slice key klen)])
    (handle
      (if (tx-idx-has-key? tx index_id kb) 1 0)
      [(TableNotFound) -1])))

(export-c (mvcc_engine_idx_get_bytes_fast [eng : (Ref DbEngine)]
                                          [index_id : u32]
                                          [key : (Ref (Slice u8 klen))]
                                          [klen : u64]
                                          [out : (Mut Bytes)]) -> i32
  (bytes-clear! out)
  (let ([kb (bytes-from-slice key klen)])
    (handle
      (let ([found
             (handle
               (db-engine-idx-get-span-fast eng index_id kb)
               [(KEmitValSpan buf off len)
                (use-view [(s n) (bytes-slice buf)])
                (when (and (> len 0) (<= off n) (<= len (- n off)))
                  (use-view [sub (sub-slice s off len)])
                  (bytes-append-slice! out sub len))])])
        (if found 1 0))
      [(TableNotFound) -1])))

(export-c (mvcc_tx_idx_scan_all_vals [tx : (Mut TxState)]
                                     [index_id : u32]
                                     [cb_ctx : (Ptr u8)]) -> i32
  (handle
    (begin
      (handle
        (tx-idx-scan-all-kv-span tx index_id)
        [(KEmitKvSpan _kb _ko _kl vb vo vl)
         (when (emit-scan-span cb_ctx 0 vb vo vl #t)
           (perform ScanStop))])
      0)
    [(ScanStop) 0]
    [(InvalidScanSpan) -1]
    [(TableNotFound) -1]))

(export-c (mvcc_engine_idx_scan_all_vals_fast [eng : (Ref DbEngine)]
                                              [index_id : u32]
                                              [cb_ctx : (Ptr u8)]) -> i32
  (handle
    (begin
      (handle
        (db-engine-idx-scan-all-kv-span-fast eng index_id)
        [(KEmitKvSpan _kb _ko _kl vb vo vl)
         (when (emit-scan-span cb_ctx 0 vb vo vl #t)
           (perform ScanStop))])
      0)
    [(ScanStop) 0]
    [(InvalidScanSpan) -1]
    [(TableNotFound) -1]))

(export-c (mvcc_tx_idx_scan_kv_vals [tx : (Mut TxState)]
                                    [index_id : u32]
                                    [lo : (Ref Bytes)]
                                    [hi : (Ref Bytes)]
                                    [cb_ctx : (Ptr u8)]) -> i32
  (handle
    (begin
      (handle
        (tx-idx-scan-kv-span tx index_id lo hi)
        [(KEmitKvSpan _kb _ko _kl vb vo vl)
         (when (emit-scan-span cb_ctx 0 vb vo vl #t)
           (perform ScanStop))])
      0)
    [(ScanStop) 0]
    [(InvalidScanSpan) -1]
    [(TableNotFound) -1]))

(export-c (mvcc_engine_idx_scan_kv_vals_fast [eng : (Ref DbEngine)]
                                             [index_id : u32]
                                             [lo : (Ref Bytes)]
                                             [hi : (Ref Bytes)]
                                             [cb_ctx : (Ptr u8)]) -> i32
  (handle
    (begin
      (handle
        (db-engine-idx-scan-kv-span-fast eng index_id lo hi)
        [(KEmitKvSpan _kb _ko _kl vb vo vl)
         (when (emit-scan-span cb_ctx 0 vb vo vl #t)
           (perform ScanStop))])
      0)
    [(ScanStop) 0]
    [(InvalidScanSpan) -1]
    [(TableNotFound) -1]))

(export-c (mvcc_tx_idx_scan_clustered_rows_ref [tx : (Mut TxState)]
                                               [index_id : u32]
                                               [clustered_idx_id : u32]
                                               [lo : (Ref Bytes)]
                                               [hi : (Ref Bytes)]
                                               [cb_ctx : (Ptr u8)]) -> i32
  (handle
    (begin
      (handle
        (tx-idx-scan-clustered-rows-span tx index_id clustered_idx_id lo hi)
        [(KEmitKvSpan _kb _ko _kl vb vo vl)
         (when (emit-scan-span cb_ctx 0 vb vo vl #t)
           (perform ScanStop))])
      0)
    [(ScanStop) 0]
    [(InvalidScanSpan) -1]
    [(TableNotFound) -1]))

(export-c (mvcc_engine_idx_scan_clustered_rows_ref [eng : (Ref DbEngine)]
                                                   [index_id : u32]
                                                   [clustered_idx_id : u32]
                                                   [lo : (Ref Bytes)]
                                                   [hi : (Ref Bytes)]
                                                   [cb_ctx : (Ptr u8)]) -> i32
  (handle
    (begin
      (handle
        (db-engine-idx-scan-clustered-rows-span-fast eng index_id clustered_idx_id lo hi)
        [(KEmitKvSpan _kb _ko _kl vb vo vl)
         (when (emit-scan-span cb_ctx 0 vb vo vl #t)
           (perform ScanStop))])
      0)
    [(ScanStop) 0]
    [(InvalidScanSpan) -1]
    [(TableNotFound) -1]))

(export-c (mvcc_tx_idx_scan_kv_offset [tx : (Mut TxState)]
                                      [index_id : u32]
                                      [lo : (Ref Bytes)]
                                      [hi : (Ref Bytes)]
                                      [offset : u64]
                                      [limit : u64]
                                      [desc : i32]
                                      [cb_ctx : (Ptr u8)]) -> i64
  (handle
    (let ([cnt
           (handle
             (if (!= desc 0)
                 (tx-idx-scan-kv-offset-desc-span tx index_id lo hi offset limit)
                 (tx-idx-scan-kv-offset-span tx index_id lo hi offset limit))
             [(KEmitKvSpan _kb _ko _kl vb vo vl)
              (ignore (emit-scan-span cb_ctx 0 vb vo vl #f))])])
      (zext i64 cnt))
    [(InvalidScanSpan) -1]
    [(TableNotFound) -1]))

(export-c (mvcc_engine_idx_scan_kv_offset_fast [eng : (Ref DbEngine)]
                                               [index_id : u32]
                                               [lo : (Ref Bytes)]
                                               [hi : (Ref Bytes)]
                                               [offset : u64]
                                               [limit : u64]
                                               [desc : i32]
                                               [cb_ctx : (Ptr u8)]) -> i64
  (handle
    (let ([cnt
           (handle
             (if (!= desc 0)
                 (db-engine-idx-scan-kv-offset-desc-span-fast eng index_id lo hi offset limit)
                 (db-engine-idx-scan-kv-offset-span-fast eng index_id lo hi offset limit))
             [(KEmitKvSpan _kb _ko _kl vb vo vl)
              (ignore (emit-scan-span cb_ctx 0 vb vo vl #f))])])
      (zext i64 cnt))
    [(InvalidScanSpan) -1]
    [(TableNotFound) -1]))

(export-c (mvcc_tx_idx_scan_all_kv_offset [tx : (Mut TxState)]
                                          [index_id : u32]
                                          [offset : u64]
                                          [limit : u64]
                                          [desc : i32]
                                          [cb_ctx : (Ptr u8)]) -> i64
  (handle
    (let ([cnt
           (handle
             (if (!= desc 0)
                 (tx-idx-scan-all-kv-offset-desc-span tx index_id offset limit)
                 (tx-idx-scan-all-kv-offset-span tx index_id offset limit))
             [(KEmitKvSpan _kb _ko _kl vb vo vl)
              (ignore (emit-scan-span cb_ctx 0 vb vo vl #f))])])
      (zext i64 cnt))
    [(InvalidScanSpan) -1]
    [(TableNotFound) -1]))

(export-c (mvcc_engine_idx_scan_all_kv_offset_fast [eng : (Ref DbEngine)]
                                                   [index_id : u32]
                                                   [offset : u64]
                                                   [limit : u64]
                                                   [desc : i32]
                                                   [cb_ctx : (Ptr u8)]) -> i64
  (handle
    (let ([cnt
           (handle
             (if (!= desc 0)
                 (db-engine-idx-scan-all-kv-offset-desc-span-fast eng index_id offset limit)
                 (db-engine-idx-scan-all-kv-offset-span-fast eng index_id offset limit))
             [(KEmitKvSpan _kb _ko _kl vb vo vl)
              (ignore (emit-scan-span cb_ctx 0 vb vo vl #f))])])
      (zext i64 cnt))
    [(InvalidScanSpan) -1]
    [(TableNotFound) -1]))

(export-c (mvcc_tx_idx_scan_clustered_rows_offset [tx : (Mut TxState)]
                                                  [index_id : u32]
                                                  [clustered_idx_id : u32]
                                                  [lo : (Ref Bytes)]
                                                  [hi : (Ref Bytes)]
                                                  [offset : u64]
                                                  [limit : u64]
                                                  [desc : i32]
                                                  [cb_ctx : (Ptr u8)]) -> i64
  (handle
    (let ([cnt
           (handle
             (if (!= desc 0)
                 (tx-idx-scan-clustered-rows-offset-desc-span tx index_id clustered_idx_id lo hi offset limit)
                 (tx-idx-scan-clustered-rows-offset-span tx index_id clustered_idx_id lo hi offset limit))
             [(KEmitKvSpan _kb _ko _kl vb vo vl)
              (ignore (emit-scan-span cb_ctx 0 vb vo vl #f))])])
      (zext i64 cnt))
    [(InvalidScanSpan) -1]
    [(TableNotFound) -1]))

(export-c (mvcc_engine_idx_scan_clustered_rows_offset_fast [eng : (Ref DbEngine)]
                                                           [index_id : u32]
                                                           [clustered_idx_id : u32]
                                                           [lo : (Ref Bytes)]
                                                           [hi : (Ref Bytes)]
                                                           [offset : u64]
                                                           [limit : u64]
                                                           [desc : i32]
                                                           [cb_ctx : (Ptr u8)]) -> i64
  (handle
    (let ([cnt
           (handle
             (if (!= desc 0)
                 (db-engine-idx-scan-clustered-rows-offset-desc-span-fast eng index_id clustered_idx_id lo hi offset limit)
                 (db-engine-idx-scan-clustered-rows-offset-span-fast eng index_id clustered_idx_id lo hi offset limit))
             [(KEmitKvSpan _kb _ko _kl vb vo vl)
              (ignore (emit-scan-span cb_ctx 0 vb vo vl #f))])])
      (zext i64 cnt))
    [(InvalidScanSpan) -1]
    [(TableNotFound) -1]))

(export-c (mvcc_tx_idx_scan_range [tx : (Mut TxState)]
                                  [index_id : u32]
                                  [lo : (Ref (Slice u8 lolen))]
                                  [lolen : u64]
                                  [hi : (Ref (Slice u8 hilen))]
                                  [hilen : u64]
                                  [cb_ctx : (Ptr u8)]) -> i32
  (let ([lob (bytes-from-slice lo lolen)]
        [hib (bytes-from-slice hi hilen)])
    (handle
      (begin
        (handle
          (tx-idx-scan-range-span tx index_id lob hib)
          [(KEmitKeySpan kbuf koff klen rowid)
           (ignore (emit-scan-span cb_ctx rowid kbuf koff klen #f))])
        0)
      [(InvalidScanSpan) -1]
      [(TableNotFound) -1])))

(export-c (mvcc_tx_idx_scan_rows_ref [tx : (Mut TxState)]
                                     [index_id : u32]
                                     [table_id : u32]
                                     [lo : (Ref Bytes)] [hi : (Ref Bytes)]
                                     [clustered : i32]
                                     [cb_ctx : (Ptr u8)]) -> i32
  (handle
    (begin
      (handle
        (tx-idx-scan-rows-span tx index_id table_id lo hi (!= clustered 0))
        [(EmitKvSpan k buf off len)
         (ignore (emit-scan-span cb_ctx k buf off len #f))])
      0)
    [(InvalidScanSpan) -1]
    [(TableNotFound) -1]))

(export-c (mvcc_tx_idx_scan_rows_offset_desc [tx : (Mut TxState)]
                                             [index_id : u32]
                                             [table_id : u32]
                                             [lo : (Ref (Slice u8 lolen))]
                                             [lolen : u64]
                                             [hi : (Ref (Slice u8 hilen))]
                                             [hilen : u64]
                                             [offset : u64]
                                             [limit : u64]
                                             [cb_ctx : (Ptr u8)]) -> i64
  (let ([lob (bytes-from-slice lo lolen)]
        [hib (bytes-from-slice hi hilen)])
    (handle
      (let ([cnt
             (handle
               (tx-idx-scan-rows-offset-desc-span tx index_id table_id lob hib offset limit)
               [(EmitKvSpan k buf off len)
                (ignore (emit-scan-span cb_ctx k buf off len #f))])])
        (zext i64 cnt))
      [(InvalidScanSpan) -1]
      [(TableNotFound) -1])))

;; ============================================================================
;; Stateful MVCC Pull Cursors (Volcano O(1) Amortized Streaming)
;; ============================================================================

(export-c (mvcc_tx_table_cursor_open [tx : (Mut TxState)]
                                     [table_id : u32]
                                     [lo : i64]
                                     [hi : i64]
                                     [skip_offset : u64]
                                     [desc : i32]
                                     [out_err : (Mut i32)]) -> (Box TxTableCursor)
  (handle
    (let ([cur (tx-table-cursor-open tx table_id lo hi skip_offset (!= desc 0))])
      (mut-set! out_err 0)
      (box-new cur))
    [(TableNotFound)
     (mut-set! out_err -1)
     (box-new (tx-table-cursor-empty))]))

(export-c (mvcc_tx_table_cursor_reseek [cur : (Mut TxTableCursor)]
                                       [tx : (Mut TxState)]
                                       [table_id : u32]
                                       [lo : i64]
                                       [hi : i64]
                                       [skip_offset : u64]
                                       [desc : i32]) -> i32
  (tx-table-cursor-reseek! cur tx table_id lo hi skip_offset (!= desc 0))
  0)

(export-c (mvcc_tx_table_cursor_next [cur : (Mut TxTableCursor)]
                                     [max_rows : u64]
                                     [cb_ctx : (Ptr u8)]) -> i64
  (handle
    (let ([cnt
           (handle
             (tx-table-cursor-next-batch! cur max_rows)
             [(EmitKvSpan k buf off len)
              (ignore (emit-scan-span cb_ctx k buf off len #f))])])

      (zext i64 cnt))
    [(InvalidScanSpan) -1]))

(export-c (mvcc_tx_table_cursor_valid [cur : (Ref TxTableCursor)]) -> i32
  (if (tx-table-cursor-valid? cur) 1 0))

(export-c (mvcc_tx_table_cursor_free [cur : (Box TxTableCursor)]) -> Unit
  (void))

(export-c (mvcc_tx_idx_cursor_open [tx : (Mut TxState)]
                                   [index_id : u32]
                                   [table_id : u32]
                                   [lo : (Ref Bytes)]
                                   [hi : (Ref Bytes)]
                                   [skip_offset : u64]
                                   [desc : i32]
                                   [out_err : (Mut i32)]) -> (Box TxIndexCursor)
  (handle
    (let ([cur (tx-index-cursor-open tx index_id table_id lo hi skip_offset (!= desc 0))])
      (mut-set! out_err 0)
      (box-new cur))
    [(TableNotFound)
     (mut-set! out_err -1)
     (box-new (tx-index-cursor-empty))]))

(export-c (mvcc_tx_idx_cursor_open_dml [tx : (Mut TxState)]
                                       [index_id : u32]
                                       [lo : (Ref Bytes)]
                                       [hi : (Ref Bytes)]
                                       [out_err : (Mut i32)]) -> (Box TxIndexCursor)
  (handle
    (let ([cur (tx-index-cursor-open-dml tx index_id lo hi)])
      (mut-set! out_err 0)
      (box-new cur))
    [(TableNotFound)
     (mut-set! out_err -1)
     (box-new (tx-index-cursor-empty))]))

(export-c (mvcc_tx_idx_cursor_next_rowids [cur : (Mut TxIndexCursor)]
                                          [tx : (Ref TxState)]
                                          [out_rowids : (Mut (Slice i64 cap))]
                                          [cap : u64]) -> u64
  (tx-index-cursor-next-rowids! cur tx out_rowids cap))

(export-c (mvcc_tx_idx_cursor_reseek [cur : (Mut TxIndexCursor)]
                                     [tx : (Mut TxState)]
                                     [index_id : u32]
                                     [lo : (Ref (Slice u8 lolen))]
                                     [lolen : u64]
                                     [hi : (Ref (Slice u8 hilen))]
                                     [hilen : u64]
                                     [skip_offset : u64]
                                     [desc : i32]) -> i32
  (let ([lob (bytes-from-slice lo lolen)]
        [hib (bytes-from-slice hi hilen)])
    (tx-index-cursor-reseek! cur tx index_id lob hib skip_offset (!= desc 0))
    0))

(export-c (mvcc_tx_idx_cursor_next_keys [cur : (Mut TxIndexCursor)]
                                        [max_rows : u64]
                                        [cb_ctx : (Ptr u8)]) -> i64
  (handle
    (let ([cnt
           (handle
             (tx-index-cursor-next-keys! cur max_rows)
             [(KEmitKeySpan kbuf koff klen rowid)
              (ignore (emit-scan-span cb_ctx rowid kbuf koff klen #f))])])

      (zext i64 cnt))
    [(InvalidScanSpan) -1]))

(export-c (mvcc_tx_idx_cursor_next_rows [cur : (Mut TxIndexCursor)]
                                        [tx : (Mut TxState)]
                                        [max_rows : u64]
                                        [cb_ctx : (Ptr u8)]) -> i64
  (handle
    (let ([cnt
           (handle
             (tx-index-cursor-next-rows! cur tx max_rows)
             [(EmitKvSpan k buf off len)
              (ignore (emit-scan-span cb_ctx k buf off len #f))])])
      (zext i64 cnt))
    [(InvalidScanSpan) -1]
    [(TableNotFound) -1]))

(export-c (mvcc_tx_idx_cursor_valid [cur : (Ref TxIndexCursor)]) -> i32
  (if (tx-index-cursor-valid? cur) 1 0))

(export-c (mvcc_tx_idx_cursor_free [cur : (Box TxIndexCursor)]) -> Unit
  (void))

(export-c (mvcc_tx_idx_cursor_open_all [tx : (Mut TxState)]
                                       [index_id : u32]
                                       [skip_offset : u64]
                                       [desc : i32]
                                       [out_err : (Mut i32)]) -> (Box TxIndexCursor)
  (handle
    (let ([cur (tx-index-cursor-open-all tx index_id skip_offset (!= desc 0))])
      (mut-set! out_err 0)
      (box-new cur))
    [(TableNotFound)
     (mut-set! out_err -1)
     (box-new (tx-index-cursor-empty))]))

(export-c (mvcc_tx_idx_cursor_next_vals [cur : (Mut TxIndexCursor)]
                                        [max_rows : u64]
                                        [cb_ctx : (Ptr u8)]) -> i64
  (handle
    (let ([cnt
           (handle
             (tx-index-cursor-next-kv! cur max_rows)
             [(KEmitKvSpan _kb _ko _kl vb vo vl)
              (ignore (emit-scan-span cb_ctx 0 vb vo vl #f))])])
      (zext i64 cnt))
    [(InvalidScanSpan) -1]))

(export-c (mvcc_tx_idx_edge [tx : (Mut TxState)] [index-id : u32]
                          [lo : (Ref (Slice u8 lolen))] [lolen : u64]
                          [hi : (Ref (Slice u8 hilen))] [hilen : u64] [last : bool]
                          [row : (Mut i64)] [key : (Mut SqlIndexKey)]) -> i32
  (index-key-truncate! key 0)
  (mut-set! row 0)
  (let ([lob (bytes-from-slice lo lolen)] [hib (bytes-from-slice hi hilen)]
        [result (SpanCopyRes -1)])
    (handle
      (if (handle (tx-idx-range-edge-span tx index-id lob hib last)
            [(KEmitKeySpan data off len id)
             (when (index-key-copy-span! key data off len)
               (mut-set! row id)
               (set-field! result rc 1))])
          (field result rc) 0)
      [(TableNotFound) -1])))

(export-c (mvcc_tx_idx_first_in_range [tx : (Mut TxState)]
                                      [index_id : u32]
                                      [lo : (Ref (Slice u8 lolen))]
                                      [lolen : u64]
                                      [hi : (Ref (Slice u8 hilen))]
                                      [hilen : u64]
                                      [out_rowid : (Mut i64)]) -> i32
  (let ([lob (bytes-from-slice lo lolen)]
        [hib (bytes-from-slice hi hilen)])
    (handle
      (match (tx-idx-first-in-range tx index_id lob hib)
        [(KNoEntry) 0]
        [(KSomeEntry rid _k)
         (mut-set! out_rowid rid)
         1])
      [(TableNotFound) -1])))

;; `mvcc_tx_idx_first_in_range` for a UNIQUE check (`lo` a key prefix, `hi` = `lo` + 9 x 0xFF).
(export-c (mvcc_tx_idx_unique_probe [tx : (Mut TxState)]
                                    [index_id : u32]
                                    [lo : (Ref Bytes)]
                                    [hi : (Ref Bytes)]
                                    [out_rowid : (Mut i64)]) -> i32
  (handle
    (match (tx-idx-unique-probe tx index_id lo hi)
      [(KNoEntry) 0]
      [(KSomeEntry rid _k)
       (mut-set! out_rowid rid)
       1])
    [(TableNotFound) -1]))

(export-c (mvcc_tx_commit [eng : (Mut DbEngine)]
                          [tx : (Ref TxState)]
                          [out_new_ver : (Mut u64)]) -> i32
  (handle
    (let ([nv (db-engine-commit eng tx)])
      (mut-set! out_new_ver nv)
      0)
    [(Conflict) 1]))

;; Durable Path B CoW single-transaction commit (0 = ok, 1 = SSI Conflict, -1 = DiskIO).
(export-c (mvcc_engine_commit_cow [eng : (Ref DbEngine)]
                                  [tx : (Ref TxState)]
                                  [out_new_ver : (Mut u64)]) -> i32
  (handle
    (let ([nv (db-engine-commit-cow eng tx)])
      (mut-set! out_new_ver nv)
      0)
    [(Conflict) 1]
    [(DiskIO)  -1]))

;; Tier 3 deferred single-writer object commit (RAM only; 0 = ok, 1 = Conflict, -1 = DiskIO).
(export-c (mvcc_engine_commit_object_deferred [eng : (Ref DbEngine)]
                                              [tx : (Ref TxState)]
                                              [out_new_ver : (Mut u64)]) -> i32
  (handle
    (let ([nv (db-engine-commit-object-deferred eng tx)])
      (mut-set! out_new_ver nv)
      0)
    [(Conflict) 1]
    [(DiskIO)  -1]))

;; Stateful Group Commit (`CommitBatch`) C-ABI
(export-c (mvcc_batch_begin_mem [eng : (Mut DbEngine)]) -> (Box CommitBatch)
  (box-new (db-batch-begin-mem eng)))

(export-c (mvcc_batch_begin_cow [eng : (Ref DbEngine)]) -> (Box CommitBatch)
  (box-new (db-batch-begin-cow eng)))

(export-c (mvcc_batch_begin_object_deferred [eng : (Ref DbEngine)]) -> (Box CommitBatch)
  (box-new (db-batch-begin-object-deferred eng)))

(export-c (mvcc_batch_free [batch : (Box CommitBatch)]) -> Unit
  (void))

;; Validate and apply one transaction into `batch`. Returns 0 on ok, 1 on Conflict,
;; 2 on page DiskIO error, 3 on page Corrupt error.
(export-c (mvcc_batch_try_apply [eng : (Ref DbEngine)]
                                [batch : (Mut CommitBatch)]
                                [tx : (Ref TxState)]) -> i32
  (db-batch-try-apply-status! eng batch tx))

;; Publish coalesced in-memory batch (consumes Box CommitBatch; returns committed tx count).
(export-c (mvcc_batch_publish [eng : (Mut DbEngine)]
                              [batch : (Box CommitBatch)]
                              [out_new_ver : (Mut u64)]) -> u64
  (let* ([b   (box-unbox batch)]
         [cnt (field b applied-count)]
         [nv  (db-batch-publish! eng b)])
    (mut-set! out_new_ver nv)
    cnt))

;; Publish coalesced CoW batch durably (consumes Box CommitBatch; returns committed tx count >= 0 or -1 on DiskIO).
(export-c (mvcc_batch_publish_cow [eng : (Ref DbEngine)]
                                  [batch : (Box CommitBatch)]
                                  [out_new_ver : (Mut u64)]) -> i64
  (let-view #:mut ([b (box-deref batch)])
    (let ([cnt (field b applied-count)])
      (handle
        (let ([nv (db-batch-publish-cow-mut! eng b)])
          (mut-set! out_new_ver nv)
          (zext i64 cnt))
        [(DiskIO) -1]))))

;; Publish coalesced CoW/object batch durably (consumes Box CommitBatch).
;; Returns committed tx count (>= 0), -1 on DiskIO, or -2 on CasConflict (HTTP 412).
(export-c (mvcc_batch_publish_cow_ex [eng : (Ref DbEngine)]
                                     [batch : (Box CommitBatch)]
                                     [out_new_ver : (Mut u64)]) -> i64
  (let-view #:mut ([b (box-deref batch)])
    (let ([cnt (field b applied-count)])
      (handle
        (let ([nv (db-batch-publish-cow-cas-mut! eng b)])
          (mut-set! out_new_ver nv)
          (zext i64 cnt))
        [(CasConflict) -2]
        [(DiskIO)      -1]))))

;; Publish coalesced object batch in RAM only (Tier 3 deferred mode; consumes Box CommitBatch).
;; Returns committed tx count (>= 0) or -1 on DiskIO.
(export-c (mvcc_batch_publish_deferred [eng : (Ref DbEngine)]
                                       [batch : (Box CommitBatch)]
                                       [out_new_ver : (Mut u64)]) -> i64
  (let-view #:mut ([b (box-deref batch)])
    (let ([cnt (field b applied-count)])
      (handle
        (let ([nv (db-batch-publish-deferred-mut! eng b)])
          (mut-set! out_new_ver nv)
          (zext i64 cnt))
        [(DiskIO) -1]))))

;; ============================================================================
;; 2. SQLite 3 Binary Record Codec (`sqlite/format.rkt`)
;; ============================================================================

(export-c (mvcc_write_view [tx : (Mut TxState)] [tid : u32] [view : (Ref SqlWriteView)]) -> i32
  (sql-put-view! tx tid view))

(export-c (mvcc_write_view_clustered [tx : (Mut TxState)] [cid : u32] [view : (Ref SqlWriteView)]) -> i32
  (sql-put-kview! tx cid view))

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

(export-c (mvcc_tx_put_reals [tx : (Mut TxState)]
                             [table_id : u32]
                             [key : i64]
                             [values : (Ref (Slice f64 n))]
                             [n : u64]) -> i32
  (sql-put-reals! tx table_id key values n))

(export-c (mvcc_tx_put_int_field [tx : (Mut TxState)]
                                 [table_id : u32]
                                 [key : i64]
                                 [old : (Ref (Slice u8 n))]
                                 [n : u64]
                                 [type_pos : u64]
                                 [body_pos : u64]
                                 [prior : u64]
                                 [value : i64]) -> i32
  (write-int-field! tx table_id key old n type_pos body_pos prior value))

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

(export-c (mvcc_tx_put_kcols [tx : (Mut TxState)]
                             [cid : u32]
                             [pk : (Ref (Slice u8 npk))]
                             [npk : u64]
                             [tags : (Ref (Slice i32 n))]
                             [ivals : (Ref (Slice i64 n))]
                             [fvals : (Ref (Slice f64 n))]
                             [blob_buf : (Ref (Slice u8 blen))]
                             [blen : u64]
                             [offs : (Ref (Slice u64 n))]
                             [lens : (Ref (Slice u64 n))]
                             [n : u64]) -> i32
  (sql-put-kcolumns! tx cid pk npk tags ivals fvals blob_buf blen offs lens n))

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

(define-fn (bridge-rec-decode-serial-out [buf : (Ref (Slice u8 n))]
                                         [n : u64]
                                         [off : u64]
                                         [st : u64]
                                         [ext : u64]
                                         [out-tag : (Mut i32)]
                                         [out-ival : (Mut i64)]
                                         [out-fval : (Mut f64)]
                                         [out-buf : (Mut (Slice u8 cap))]
                                         [cap : u64]
                                         [out-len : (Mut u64)]) -> i32
  #:requires (<= off n)
  #:effects (Corrupt)
  (cond
    [(= st 0)
     (mut-set! out-tag 5)
     (mut-set! out-ival 0)
     (mut-set! out-fval 0.0)
     (mut-set! out-len 0)
     0]
    [(= st 10)
     (mut-set! out-tag 1)
     (mut-set! out-ival 0)
     (mut-set! out-fval 0.0)
     (mut-set! out-len 0)
     0]
    [(= st 11)
     (cond
       [(= ext 0)
        (mut-set! out-tag 1)
        (mut-set! out-ival 1)
        (mut-set! out-fval 0.0)
        (mut-set! out-len 0)
        0]
       [(= ext 1)
        (unless (<= 16 (- n off)) (perform Corrupt))
        (mut-set! out-tag 4)
        (mut-set! out-ival 0)
        (mut-set! out-fval 0.0)
        (mut-set! out-len 16)
        (if (> 16 cap)
            -2
            (begin (slice-copy! out-buf 0 buf off 16) 0))]
       [(>= ext 8)
        (let ([ekind (bitand (- ext 8) 3)]
              [elen  (shr (- ext 8) 2)])
          (unless (<= elen (- n off)) (perform Corrupt))
          (cond
            [(= ekind 3)
             (if (< elen 8)
                 (perform Corrupt)
                 (let ([llen (- elen 8)])
                   (mut-set! out-tag 3)
                   (mut-set! out-ival (load-be i64 buf off))
                   (mut-set! out-fval 0.0)
                   (mut-set! out-len llen)
                   (if (> llen cap)
                       -2
                       (begin (when (> llen 0) (slice-copy! out-buf 0 buf (+ off 8) llen)) 0))))]
            [else
             (mut-set! out-tag (if (= ekind 0) 3 4))
             (mut-set! out-ival 0)
             (mut-set! out-fval 0.0)
             (mut-set! out-len elen)
             (if (> elen cap)
                 -2
                 (begin (when (> elen 0) (slice-copy! out-buf 0 buf off elen)) 0))]))]
       [else (perform Corrupt)])]
    [(= st 8)
     (mut-set! out-tag 1)
     (mut-set! out-ival 0)
     (mut-set! out-fval 0.0)
     (mut-set! out-len 0)
     0]
    [(= st 9)
     (mut-set! out-tag 1)
     (mut-set! out-ival 1)
     (mut-set! out-fval 0.0)
     (mut-set! out-len 0)
     0]
    [(= st 1)
     (unless (<= 1 (- n off)) (perform Corrupt))
     (mut-set! out-tag 1)
     (mut-set! out-ival (sext i64 (load-be i8 buf off)))
     (mut-set! out-fval 0.0)
     (mut-set! out-len 0)
     0]
    [(= st 2)
     (unless (<= 2 (- n off)) (perform Corrupt))
     (mut-set! out-tag 1)
     (mut-set! out-ival (sext i64 (load-be i16 buf off)))
     (mut-set! out-fval 0.0)
     (mut-set! out-len 0)
     0]
    [(= st 3)
     (unless (<= 3 (- n off)) (perform Corrupt))
     (let* ([b0 (zext u64 (slice-ref buf off))]
            [b1 (zext u64 (slice-ref buf (+ off 1)))]
            [b2 (zext u64 (slice-ref buf (+ off 2)))]
            [raw (bitor (shl b0 16) (bitor (shl b1 8) b2))]
            [signed (shr (shl (zext i64 raw) 40) 40)])
       (mut-set! out-tag 1)
       (mut-set! out-ival signed)
       (mut-set! out-fval 0.0)
       (mut-set! out-len 0)
       0)]
    [(= st 4)
     (unless (<= 4 (- n off)) (perform Corrupt))
     (mut-set! out-tag 1)
     (mut-set! out-ival (sext i64 (load-be i32 buf off)))
     (mut-set! out-fval 0.0)
     (mut-set! out-len 0)
     0]
    [(= st 5)
     (unless (<= 6 (- n off)) (perform Corrupt))
     (let* ([hi (zext u64 (load-be u32 buf off))]
            [lo (zext u64 (load-be u16 buf (+ off 4)))]
            [raw (bitor (shl hi 16) lo)]
            [signed (shr (shl (zext i64 raw) 16) 16)])
       (mut-set! out-tag 1)
       (mut-set! out-ival signed)
       (mut-set! out-fval 0.0)
       (mut-set! out-len 0)
       0)]
    [(= st 6)
     (unless (<= 8 (- n off)) (perform Corrupt))
     (mut-set! out-tag 1)
     (mut-set! out-ival (load-be i64 buf off))
     (mut-set! out-fval 0.0)
     (mut-set! out-len 0)
     0]
    [(= st 7)
     (unless (<= 8 (- n off)) (perform Corrupt))
     (mut-set! out-tag 2)
     (mut-set! out-ival 0)
     (mut-set! out-fval (bits->f64 (load-be u64 buf off)))
     (mut-set! out-len 0)
     0]
    [(>= st 12)
     (let ([blen (shr (- st 12) 1)])
       (unless (<= blen (- n off)) (perform Corrupt))
       (mut-set! out-tag (if (= (bitand st 1) 0) 4 3))
       (mut-set! out-ival 0)
       (mut-set! out-fval 0.0)
       (mut-set! out-len blen)
       (if (unlikely (> blen cap))
           -2
           (begin
             (when (> blen 0)
               (slice-copy! out-buf 0 buf off blen))
             0)))]
    [else
     (perform Corrupt)]))

(define-fn (bridge-rec-decode-col-slice [buf : (Ref (Slice u8 n))]
                                        [n : u64]
                                        [col-idx : u64]
                                        [out-tag : (Mut i32)]
                                        [out-ival : (Mut i64)]
                                        [out-fval : (Mut f64)]
                                        [out-buf : (Mut (Slice u8 cap))]
                                        [cap : u64]
                                        [out-len : (Mut u64)]) -> i32
  #:effects (Corrupt)
  (let ([vp (BridgeVarintPos 0)])
    (let ([hdr-size (let-view #:mut ([pm (field vp pos)])
                      (decode-varint buf n pm))])
      (let ([pos0 (field vp pos)])
        (when (or (< hdr-size pos0) (> hdr-size n))
          (perform Corrupt))
        (let ([found (BridgeColLocator #f 0 0 0)])
          (loop ([pos : u64 pos0]
                 [body-off : u64 hdr-size]
                 [idx : u64 0])
            #:invariant (and (<= pos hdr-size) (and (<= hdr-size n) (<= body-off n)))
            (when (< pos hdr-size)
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
                              (when (= idx col-idx)
                                (set-field! found valid #t)
                                (set-field! found serial-type st)
                                (set-field! found ext-code ext)
                                (set-field! found body-offset body-off))
                              (recur p2 (+ body-off blen) (+ idx 1))))))
                      (let ([blen (serial-type-body-len st)])
                        (when (> blen (- n body-off))
                          (perform Corrupt))
                        (when (= idx col-idx)
                          (set-field! found valid #t)
                          (set-field! found serial-type st)
                          (set-field! found ext-code 0)
                          (set-field! found body-offset body-off))
                        (recur p1 (+ body-off blen) (+ idx 1))))))))
          (if (field found valid)
              (let ([t-off (field found body-offset)]
                    [t-st  (field found serial-type)]
                    [t-ext (field found ext-code)])
                (when (> t-off n)
                  (perform Corrupt))
                (bridge-rec-decode-serial-out buf n t-off t-st t-ext
                                              out-tag out-ival out-fval
                                              out-buf cap out-len))
              (begin
                (mut-set! out-tag 5)
                (mut-set! out-ival 0)
                (mut-set! out-fval 0.0)
                (mut-set! out-len 0)
                0)))))))

(export-c (mvcc_contains_nocase [s : (Ref (Slice u8 n))] [n : u64]
                                  [pat : (Ref (Slice u8 m))] [m : u64]) -> i32
  (if (slice-contains-nocase s n pat m) 1 0))

(export-c (mvcc_rec_col_count [rec : (Ref (Slice u8 rlen))] [rlen : u64]) -> i64
  (handle
    (zext i64 (bridge-rec-col-count-slice rec rlen))
    [(Corrupt) -1]))

(export-c (mvcc_rec_decode_col [rec : (Ref (Slice u8 rlen))]
                               [rlen : u64]
                               [col_idx : u64]
                               [out_tag : (Mut i32)]
                               [out_ival : (Mut i64)]
                               [out_fval : (Mut f64)]
                               [out_buf : (Mut (Slice u8 cap))]
                               [cap : u64]
                               [out_len : (Mut u64)]) -> i32
  (handle
    (bridge-rec-decode-col-slice rec rlen col_idx
                                 out_tag out_ival out_fval
                                 out_buf cap out_len)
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

(export-c (mvcc_key_write_rowid [out : (Mut (Slice u8 cap))] [cap : u64] [rowid : i64]) -> Unit
  (key-write-rowid! out cap rowid))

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

(define-struct KIndex #:layout c
  [root : (Shared KBNode)])

(export-c (mvcc_kbtree_new) -> (Box KIndex)
  (box-new (KIndex (kbtree-empty))))

(export-c (mvcc_kbtree_free [idx : (Box KIndex)]) -> Unit
  (void))

(export-c (mvcc_kbtree_put [idx : (Mut KIndex)]
                           [key : (Ref (Slice u8 klen))]
                           [klen : u64]
                           [rowid : i64]
                           [val : (Ref (Slice u8 vlen))]
                           [vlen : u64]
                           [ver : u64]) -> Unit
  (let* ([kb (bytes-from-slice key klen)]
         [vb (bytes-from-slice val vlen)]
         [nr (let-view ([r (field idx root)])
               (kbtree-put r kb rowid vb ver))])
    (set-field! idx root nr)))

(export-c (mvcc_kbtree_delete [idx : (Mut KIndex)]
                              [key : (Ref (Slice u8 klen))]
                              [klen : u64]
                              [ver : u64]) -> Unit
  (let* ([kb (bytes-from-slice key klen)]
         [nr (let-view ([r (field idx root)])
               (kbtree-delete r kb ver))])
    (set-field! idx root nr)))

(export-c (mvcc_kbtree_get [idx : (Ref KIndex)]
                           [key : (Ref (Slice u8 klen))]
                           [klen : u64]
                           [out_rowid : (Mut i64)]) -> i32
  (let ([kb (bytes-from-slice key klen)])
    (let-view ([r (field idx root)])
      (match (kbtree-get-untracked r kb)
        [(KNoEntry) 0]
        [(KSomeEntry rid _val)
         (mut-set! out_rowid rid)
         1]))))

(export-c (mvcc_kbtree_prefix_stats [idx : (Ref KIndex)]
                                    [out_root_plen : (Mut u64)]
                                    [out_max_leaf_plen : (Mut u64)]) -> Unit
  (let-view ([r (field idx root)])
    (mut-set! out_root_plen (kbtree-root-prefix-len r))
    (mut-set! out_max_leaf_plen (kbtree-max-leaf-prefix-len r))))

;; ============================================================================
;; 5. SQLite Scalar & Aggregate Functions + Comparisons (`sqlite/funcs.rkt`, `value.rkt`)
;; ============================================================================

(export-c (mvcc_sql_fn_id [name : (Ref (Slice u8 nlen))] [nlen : u64]) -> u32
  (sql-fn-id-from-slice name nlen))

(export-c (mvcc_sql_agg_id [name : (Ref (Slice u8 nlen))] [nlen : u64]) -> u32
  (sql-agg-id-from-slice name nlen))

(export-c (mvcc_call_sql_fn_0 [fn_id : u32]
                              [out_tag : (Mut i32)]
                              [out_ival : (Mut i64)]
                              [out_fval : (Mut f64)]
                              [out_buf : (Mut (Slice u8 cap))]
                              [cap : u64]
                              [out_len : (Mut u64)]) -> i32
  (let ([res (call-sql-fn-0-os fn_id)])
    (sqlval-write-out res out_tag out_ival out_fval out_buf cap out_len)))

(export-c (mvcc_call_sql_fn_1 [fn_id : u32]
                              [t0 : i32] [i0 : i64] [f0 : f64]
                              [b0 : (Ref (Slice u8 l0))] [l0 : u64]
                              [out_tag : (Mut i32)]
                              [out_ival : (Mut i64)]
                              [out_fval : (Mut f64)]
                              [out_buf : (Mut (Slice u8 cap))]
                              [cap : u64]
                              [out_len : (Mut u64)]) -> i32
  (let* ([a0 (sqlval-from-slice t0 i0 f0 b0 l0)]
         [res (call-sql-fn-1-os fn_id a0)])
    (sqlval-write-out res out_tag out_ival out_fval out_buf cap out_len)))

(export-c (mvcc_call_sql_fn_2 [fn_id : u32]
                              [t0 : i32] [i0 : i64] [f0 : f64]
                              [b0 : (Ref (Slice u8 l0))] [l0 : u64]
                              [t1 : i32] [i1 : i64] [f1 : f64]
                              [b1 : (Ref (Slice u8 l1))] [l1 : u64]
                              [out_tag : (Mut i32)]
                              [out_ival : (Mut i64)]
                              [out_fval : (Mut f64)]
                              [out_buf : (Mut (Slice u8 cap))]
                              [cap : u64]
                              [out_len : (Mut u64)]) -> i32
  (let* ([a0 (sqlval-from-slice t0 i0 f0 b0 l0)]
         [a1 (sqlval-from-slice t1 i1 f1 b1 l1)]
         [res (call-sql-fn-2-os fn_id a0 a1)])
    (sqlval-write-out res out_tag out_ival out_fval out_buf cap out_len)))

(export-c (mvcc_call_sql_fn_3 [fn_id : u32]
                              [t0 : i32] [i0 : i64] [f0 : f64]
                              [b0 : (Ref (Slice u8 l0))] [l0 : u64]
                              [t1 : i32] [i1 : i64] [f1 : f64]
                              [b1 : (Ref (Slice u8 l1))] [l1 : u64]
                              [t2 : i32] [i2 : i64] [f2 : f64]
                              [b2 : (Ref (Slice u8 l2))] [l2 : u64]
                              [out_tag : (Mut i32)]
                              [out_ival : (Mut i64)]
                              [out_fval : (Mut f64)]
                              [out_buf : (Mut (Slice u8 cap))]
                              [cap : u64]
                              [out_len : (Mut u64)]) -> i32
  (let* ([a0 (sqlval-from-slice t0 i0 f0 b0 l0)]
         [a1 (sqlval-from-slice t1 i1 f1 b1 l1)]
         [a2 (sqlval-from-slice t2 i2 f2 b2 l2)]
         [res (call-sql-fn-3-os fn_id a0 a1 a2)])
    (sqlval-write-out res out_tag out_ival out_fval out_buf cap out_len)))

(export-c (mvcc_sql_val_cmp [ta : i32] [ia : i64] [fa : f64]
                            [ba : (Ref (Slice u8 la))] [la : u64]
                            [tb : i32] [ib : i64] [fb : f64]
                            [bb : (Ref (Slice u8 lb))] [lb : u64]
                            [coll : u8]) -> i32
  (sql-cmp-fields ta ia fa ba la tb ib fb bb lb coll))

(export-c (mvcc_i64_f64_cmp [i : i64] [f : f64]) -> i32
  (sql-cmp-i64-f64 i f))

(export-c (mvcc_hash_mix64 [x : u64]) -> u64
  (bv-hash-mix-step x))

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

(export-c (mvcc_sql_stricmp [a : (Ref (Slice u8 an))] [an : u64]
                            [b : (Ref (Slice u8 bn))] [bn : u64]) -> i32
  (sql-stricmp a an b bn))

(export-c (mvcc_sql_utf8_count [s : (Ref (Slice u8 n))] [n : u64]) -> i64
  (sext i64 (slice-utf8-count s n 0 n)))

(export-c (mvcc_sql_substr_span [s : (Ref (Slice u8 n))] [n : u64] [text : bool]
                                [start : i64] [len : i64] [has-len : bool]
                                [out-len : (Mut u64)]) -> u64
  (sql-substr-span! s n text start len has-len out-len))

(export-c (mvcc_sql_integer_op [op : i32] [a : i64] [b : i64] [out : (Mut i64)]) -> bool
  (sql-integer-op! op a b out))

(export-c (mvcc_sql_val_apply_affinity [t0 : i32] [i0 : i64] [f0 : f64]
                                       [b0 : (Ref (Slice u8 l0))] [l0 : u64]
                                       [aff : u8]
                                       [out_tag : (Mut i32)]
                                       [out_ival : (Mut i64)]
                                       [out_fval : (Mut f64)]
                                       [out_buf : (Mut (Slice u8 cap))]
                                       [cap : u64]
                                       [out_len : (Mut u64)]) -> i32
  (let* ([v0 (sqlval-from-slice t0 i0 f0 b0 l0)]
         [res (sql-val-apply-affinity v0 aff)])
    (sqlval-write-out res out_tag out_ival out_fval out_buf cap out_len)))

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

(export-c (mvcc_idx_exact_int [key : (Ref (Slice u8 n))] [n : u64] [out : (Mut i64)]) -> bool
  (when (or (!= n 18) (!= (slice-ref key 0) #x10) (!= (slice-ref key 9) #x80))
    (return #f))
  (let ([d (bv-idx-real key n 1 #f)])
    (when (and (f>= d -9007199254740992.0) (f<= d 9007199254740992.0))
      (let ([i (f64->i64 d)])
        (when (f= (i64->f64 i) d)
          (mut-set! out i)
          (return #t))))
    #f))

(export-c (mvcc_column_affinity [s : (Ref (Slice u8 n))] [n : u64]) -> u8
  (let ([slab (bytes-empty)])
    (compute-affinity-span s n slab (span-sql 0 n))))

(export-c (mvcc_affinity_needed [t : i32] [aff : u8]) -> i32
  (if (bv-tag-needs-conv? t aff) 1 0))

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
    [(WriteInterrupted) (sqlite-interrupted? flag)]))

(export-c (mvcc_integrity_record [s : (Mut SqlIntegrity)] [view : (Ref SqlWriteView)]) -> bool
  (sql-integrity-record! s view))

(export-c (mvcc_integrity_probe [s : (Mut SqlIntegrity)] [tx : (Mut TxState)]
                                [view : (Ref SqlWriteView)]) -> bool
  (handle (sql-integrity-probe! s tx view)
    [(SqlCollate a ao an b bo bn coll) (custom-collate a ao an b bo bn coll)]))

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
    [(WriteInterrupted) (sqlite-interrupted? flag)]))

(export-c (mvcc_bulk_track [s : (Mut SqlBulk)] [id : i64]
                            [rec : (Ref (Slice u8 n))] [n : u64]) -> bool
  (sql-bulk-track! s id rec n))

(export-c (mvcc_bulk_clear [s : (Mut SqlBulk)]) -> Unit
  (sql-bulk-clear! s))

(export-c (mvcc_bulk_key [tags : (Mut (Slice u8 cap))] [values : (Mut (Slice i64 cap))]
                         [cap : u64] [k : i32] [v : i64] [add? : bool]) -> bool
  (sql-bulk-key! tags values cap k v add?))

(export-c (mvcc_sql_complete [s : (Ref (Slice u8 n))] [n : u64]) -> i32
  (if (sql-complete? s n) 1 0))

(export-c (mvcc_file_uri [s : (Ref (Slice u8 n))] [n : u64]
                         [path : (Mut (Slice u8 cap))] [cap : u64] [flags : (Mut i32)]) -> i32
  (sql-file-uri! s n path cap flags))

(export-c (mvcc_join_bounds [lo : (Mut SqlIndexKey)] [hi : (Mut SqlIndexKey)]
                             [tag : i32] [i : i64] [f : f64] [data : (Ref (Slice u8 n))] [n : u64]
                             [left : u8] [right : u8] [coll : u8] [desc : bool]) -> bool
  (sql-join-bounds! lo hi tag i f data n left right coll desc))

(export-c (mvcc_pipeline_clean [tx : (Ref TxState)]) -> bool
  (and (field tx read-only) (sql-stream-clean? tx)))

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

;; Bind a directed edge against the current AST and catalog. The context
;; and the scratch lookup are borrowed only for this call.
(import-c (mvcc_join_key [ctx : (Ptr u8)] [predicate : i32] [dst : i32] [swapped : bool]
                         [out : (Mut SqlJoinKey)]) -> Unit)

(export-c (mvcc_join_cost [ctx : (Ptr u8)]
                          [sources : (Ref (Slice SqlJoinSource nt))] [nt : u64]
                          [terms : (Ref (Slice SqlJoinPredicate np))] [np : u64]
                          [out : (Mut (Slice SqlJoinPlanStep nt))]) -> bool
  (let ([g (sql-join-graph)])
    (handle (sql-join-solve! g #f sources nt terms np out)
      [(JoinKey predicate dst swapped key) (mvcc_join_key ctx predicate dst swapped key)])))

(export-c (mvcc_join_shape [inputs : (Ref (Slice SqlJoinInput n))] [n : u64]
                           [outer : bool] [ordered : bool] [distinct : bool] [topk : bool]
                           [out : (Mut SqlJoinShape)]) -> bool
  (sql-join-shape! inputs n outer ordered distinct topk out))

(define-fn (bridge-opt-expr-ptr [ob : (Ref (OptionalBox SqlExpr))]) -> (Ptr u8)
  (let-view ([(xs n) (optional-box-view ob)])
    (if (> n 0)
        (let-view ([e (slice-at xs 0)])
          (unsafe (ptr-cast u8 (ref-as-ptr e))))
        (unsafe (null-ptr u8)))))

(define-fn (bridge-gather-terms [terms : (Ref (Slice (OptionalBox SqlExpr) nt))] [nt : u64]
                                [ids : (Ref (Slice i32 k))] [k : u64]) -> (Vec NativeExprBinding)
  (var [v : (Vec NativeExprBinding) (vec-with-cap #:types (NativeExprBinding) k)])
  (for-index ([i k])
    (let ([id (slice-ref ids i)])
      (if (and (>= id 0) (< (zext u64 id) nt))
          (let-view ([t (slice-at terms (zext u64 id))])
            (vec-push! v (NativeExprBinding (bridge-opt-expr-ptr t))))
          (vec-push! v (NativeExprBinding (unsafe (null-ptr u8)))))))
  v)

(define-fn (bridge-gather-equi [op : (Ref SqlJoinOperator)]
                               [terms : (Ref (Slice (OptionalBox SqlExpr) nt))] [nt : u64]
                               [lkeys : (Ptr SqlExpr)] [rkeys : (Ptr SqlExpr)]
                               [out-el : (Mut (Vec NativeExprBinding))]
                               [out-er : (Mut (Vec NativeExprBinding))]) -> u64
  (let* ([ts (field op terms)]
         [cnt (field ts count)]
         [ne (if (> cnt 0) (min (zext u64 cnt) 16) 0)])
    (for-index ([k ne])
      (let ([kid (array-ref (field ts keys) k)])
        (if (field op merged)
            (begin
              (let ([lp (if (and (>= kid 0) (not (unsafe (ptr-null? lkeys))))
                            (unsafe (ptr-cast u8 (ptr-add lkeys (zext u64 kid))))
                            (unsafe (null-ptr u8)))]
                    [rp (if (and (>= kid 0) (not (unsafe (ptr-null? rkeys))))
                            (unsafe (ptr-cast u8 (ptr-add rkeys (zext u64 kid))))
                            (unsafe (null-ptr u8)))])
                (vec-push! out-el (NativeExprBinding lp))
                (vec-push! out-er (NativeExprBinding rp))))
            (if (and (>= kid 0) (< (zext u64 kid) nt))
                (let-view ([pb (slice-at terms (zext u64 kid))])
                  (let-view ([(ps pn) (optional-box-view pb)])
                    (if (> pn 0)
                        (let-view ([p (slice-at ps 0)])
                          (let ([sw (array-ref (field ts swapped) k)]
                                [ap (with-view ([ea p -> a]) (bridge-opt-expr-ptr ea))]
                                [bp (with-view ([eb p -> b]) (bridge-opt-expr-ptr eb))])
                            (vec-push! out-el (NativeExprBinding (if sw bp ap)))
                            (vec-push! out-er (NativeExprBinding (if sw ap bp)))))
                        (begin
                          (vec-push! out-el (NativeExprBinding (unsafe (null-ptr u8))))
                          (vec-push! out-er (NativeExprBinding (unsafe (null-ptr u8))))))))
                (begin
                  (vec-push! out-el (NativeExprBinding (unsafe (null-ptr u8))))
                  (vec-push! out-er (NativeExprBinding (unsafe (null-ptr u8)))))))))
    ne))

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

(export-c (mvcc_text_reserve [out : (Mut Bytes)] [n : u64]) -> Unit
  (bytes-reserve! out n)
  (sql-terminate! out))

(export-c (mvcc_text_append [out : (Mut Bytes)] [s : (Ref (Slice u8 n))] [n : u64]) -> Unit
  (sql-append-text! out s n))

(export-c (mvcc_text_push [out : (Mut Bytes)] [c : u8]) -> Unit
  (bytes-push! out c)
  (sql-terminate! out))

(export-c (mvcc_text_escape [out : (Mut Bytes)] [s : (Ref (Slice u8 n))] [n : u64]
                            [q : u8] [wrap : bool]) -> Unit
  (sql-append-escaped! out s n q wrap))

(export-c (mvcc_text_value [out : (Mut Bytes)] [literal : bool] [tag : i32] [i : i64] [f : f64]
                           [s : (Ref (Slice u8 n))] [n : u64]) -> Unit
  (sql-append-value! out literal tag i f s n))

;; Prepared statements keep the same allocation across resets and clears.
;; Replacing the owner with zero slots also releases it at finalize.
(export-c (mvcc_parameters_init [p : (Mut (SqlParameters Val))] [slots : u64]) -> Unit
  (mut-set! p (sql-parameters #:types (Val) slots (lambda () (bridge-null-val)))))

(export-c (mvcc_parameters_clear [p : (Mut (SqlParameters Val))]) -> Unit
  (sql-parameters-clear! #:types (Val) p (lambda () (bridge-null-val))))

(export-c (mvcc_parameter_set [p : (Mut (SqlParameters Val))] [idx : i32]
                              [v : (Ref SqlResultCell)] [empty : (Ptr u8)]) -> bool
  (sql-parameter-set! #:types (Val) p idx v
    (lambda ([dst : (Mut Val)] [tag : i32] [subtype : u8] [i : i64] [f : f64]
             [s : (Ref (Slice u8 k))] [k : u64])
      (bridge-publish-val! dst tag subtype i f s k empty))))

(export-c (mvcc_parameter_zeros [p : (Mut (SqlParameters Val))] [idx : i32] [n : u64]
                                [empty : (Ptr u8)]) -> bool
  (sql-parameter-zeros! #:types (Val) p idx n
    (lambda ([dst : (Mut Val)] [tag : i32] [subtype : u8] [i : i64] [f : f64]
             [s : (Ref (Slice u8 k))] [k : u64])
      (bridge-publish-val! dst tag subtype i f s k empty))))

(export-c (mvcc_expanded_sql [sql : (Ref (Slice u8 n))] [n : u64]
                             [args : (Ref (Slice SqlResultCell count))] [count : u64]
                             [limit : u64] [out : (Mut Bytes)]) -> bool
  (sql-expand! sql n args count limit out))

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

;; Custom collations belong to the active SQL connection. Lend only the
;; checked text spans, with both backing buffers live through the call.
(import-c (mvcc_custom_collate [a : (Ref (Slice u8 n))] [n : u64]
                                [b : (Ref (Slice u8 m))] [m : u64] [coll : u8]) -> i32)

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
    [(SqlCollate a ao an b bo bn coll) (custom-collate a ao an b bo bn coll)]))

(export-c (mvcc_results_ordered_distinct [s : (Mut SqlResultRows)]
                                         [cols : (Ref (Slice SqlResultColumn n))] [n : u64]
                                         [order : (Mut SqlOrder)]) -> bool
  (handle (sql-results-ordered-distinct! s cols n order)
    [(SqlCollate a ao an b bo bn coll) (custom-collate a ao an b bo bn coll)]))

(export-c (mvcc_results_filter [dst : (Mut SqlResultRows)] [src : (Ref SqlResultRows)]
                               [cols : (Ref (Slice SqlResultColumn n))] [n : u64]
                               [keep-found : bool]) -> i32
  (handle (sql-results-filter! dst src cols n keep-found)
    [(SqlCollate a ao an b bo bn coll) (custom-collate a ao an b bo bn coll)]))

(export-c (mvcc_results_sort [s : (Mut SqlResultRows)] [input : (Box SqlOrder)]) -> bool
  (let-view ([order (box-deref input)])
    (handle (sql-results-sort! s order)
      [(SqlCollate a ao an b bo bn coll) (custom-collate a ao an b bo bn coll)])))

(export-c (mvcc_order_new [rows : u64] [cols : u64]) -> (Box SqlOrder)
  (box-new (sql-order-new rows cols)))

(export-c (mvcc_order_rule [s : (Mut SqlOrder)] [desc : bool] [nulls : i32] [coll : u8]) -> Unit
  (sql-order-rule! s desc nulls coll))

(export-c (mvcc_order_key [s : (Mut SqlOrder)] [tag : i32] [i : i64] [f : f64]
                          [data : (Ref (Slice u8 n))] [n : u64]) -> Unit
  (sql-order-key! s tag i f data n))

(export-c (mvcc_order_key_sub [s : (Mut SqlOrder)] [tag : i32] [subtype : u8]
                              [i : i64] [f : f64]
                              [data : (Ref (Slice u8 n))] [n : u64]) -> Unit
  (sql-order-key-sub! s tag subtype i f data n))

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

(export-c (mvcc_order_free [s : (Box SqlOrder)]) -> Unit (void))

(export-c (mvcc_order_moves [input : (Box SqlOrder)] [n : u64]) -> (Box SqlOrderMoves)
  (let-view ([s (box-deref input)])
    (box-new (handle (sql-order-moves s n)
               [(SqlCollate a ao an b bo bn coll) (custom-collate a ao an b bo bn coll)]))))

(export-c (mvcc_order_source [s : (Ref SqlOrderMoves)] [index : u64]) -> u64
  (sql-order-source s index))

(export-c (mvcc_order_next [s : (Mut SqlOrderMoves)] [out : (Mut SqlRowSwap)]) -> i32
  (sql-order-next! s out))

(export-c (mvcc_order_moves_free [s : (Box SqlOrderMoves)]) -> Unit (void))

(export-c (mvcc_order_finish [input : (Box SqlOrder)] [out : (Mut (Slice u64 n))] [n : u64]) -> bool
  (let-view ([s (box-deref input)])
    (handle (sql-order! s out n)
      [(SqlCollate a ao an b bo bn coll) (custom-collate a ao an b bo bn coll)])))

(export-c (mvcc_window_order [input : (Box SqlOrder)] [ok : bool] [np : u64]
                             [rows : (Mut (Slice SqlWindowRow n))] [n : u64]) -> bool
  (let-view ([s (box-deref input)])
    (and ok (handle (sql-window-order! s np rows n)
              [(SqlCollate a ao an b bo bn coll) (custom-collate a ao an b bo bn coll)]))))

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
              [(SqlCollate a ao an b bo bn coll) (custom-collate a ao an b bo bn coll)]))))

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

(export-c (mvcc_cte_input [src : (Ref SqlFrom)]) -> bool (sql-cte-input? src #f))

(export-c (mvcc_cte_lazy [r : (Ref (SqlFunctions NativeDefinition))] [q : (Ref SqlSelect)]) -> bool
  (sql-cte-lazy? r q))

(export-c (mvcc_cte_budget [lim : i64] [off : i64]) -> i64 (sql-cte-budget lim off))
(export-c (mvcc_cte_retry [budget : i64] [lim : i64] [n : u64] [incomplete : bool]) -> i64
  (sql-cte-retry budget lim n incomplete))

(export-c (mvcc_select_zero_limit [q : (Mut SqlSelect)]) -> Unit
  (sql-select-zero-limit! q))

(export-c (mvcc_primary_scan [r : (Ref (SqlFunctions NativeDefinition))] [q : (Ref SqlSelect)]) -> bool
  (sql-primary-scan? r q))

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

(export-c (mvcc_value_dup [v : (Ref SqlResultCell)]) -> (Box SqlOwnedValue)
  (box-new (sql-duplicate-value v)))

(export-c (mvcc_value_drop [v : (Box SqlOwnedValue)]) -> Unit (void))

(export-c (mvcc_value_format [v : (Ref SqlResultCell)] [text : (Mut SqlValueText)]) -> Unit
  (mut-set! text (sql-format-value v)))

(export-c (mvcc_value_text_copy [src : (Ref (Slice u8 n))] [n : u64]
                                [text : (Mut SqlValueText)]) -> Unit
  (let ([eff (if (unsafe (ptr-null? (slice-as-ptr src))) 0 n)])
    (let-view ([sub (sub-slice src 0 eff)])
      (mut-set! text (sql-copy-text sub eff)))))

(export-c (mvcc_value_text_drop [text : (Mut SqlValueText)]) -> Unit
  (mut-set! text (sql-empty-text)))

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

(export-c (mvcc_column_cache_peek_text [s : (Ref (SqlColumnCache NativeValue))]
                                       [index : u64] [length : (Mut u64)]) -> (Ptr u8)
  (mut-set! length 0)
  (sql-cache-peek-text s index
    (lambda ([data : (Ref (Slice u8 n))] [n : u64])
      (mut-set! length n)
      (unsafe (slice-as-ptr data)))
    (lambda () (unsafe (null-ptr u8)))))

(export-c (mvcc_column_cache_store_text [s : (Mut (SqlColumnCache NativeValue))]
                                        [width : u64] [index : u64]
                                        [src : (Ref (Slice u8 sn))] [sn : u64]
                                        [length : (Mut u64)]) -> (Ptr u8)
  (mut-set! length 0)
  (let ([eff (if (unsafe (ptr-null? (slice-as-ptr src))) 0 sn)])
    (let-view ([sub (sub-slice src 0 eff)])
      (sql-cache-store-text! s width index sub eff
        (lambda ([data : (Ref (Slice u8 n))] [n : u64])
          (mut-set! length n)
          (unsafe (slice-as-ptr data)))
        (lambda () (unsafe (null-ptr u8)))))))

(export-c (mvcc_cte_pair_init [out : (Mut (BoxedSlice Val))] [n : u64]) -> Unit
  (mut-set! out (sql-cte-pair #:types (Val) n (lambda () (Val 5 #f 0 #f (ValNum #:i 0) (unsafe (null-ptr u8)) 0)))))

(export-c (mvcc_cte_pair_drop [out : (Mut (BoxedSlice Val))]) -> Unit
  (mut-set! out (vec-into-boxed-slice (vec-new #:types (Val)))))

(export-c (mvcc_cte_borrow [dst : (Mut (Slice Val n))] [n : u64]
                           [off : u64] [src : (Ref SqlResultRow)]) -> bool
  (sql-cte-borrow! dst n off src borrow-result-cell))

(import-c (mvcc_cte_project_cb [env : (Ptr u8)] [core : (Ptr u8)] [p : (Ptr u8)]
                               [row : (Ref SqlResultRow)] [pair : (Ref (Slice Val cap))]
                               [cap : u64] [checks : u64] [out : (Mut SqlResultRow)]) -> i32)

(export-c (mvcc_cte_project [s : (Mut SqlRecursion)] [rows : (Mut SqlResultRows)]
                            [input : (Ref (Slice SqlResultRow len))] [len : u64]
                            [cross : (Ref (Slice SqlResultRow n))] [n : u64]
                            [pair : (Mut (Slice Val cap))] [cap : u64] [fifo : bool] [limit : u64]
                            [env : (Ptr u8)] [core : (Ptr u8)] [p : (Ptr u8)]) -> i32
  (handle (sql-recursion-project! s rows input len cross n pair cap fifo limit borrow-result-cell
            (lambda ([row : (Ref SqlResultRow)] [merged : (Ref (Slice Val m))] [m : u64]
                     [checks : u64] [out : (Mut SqlResultRow)])
              (mvcc_cte_project_cb env core p row merged m checks out)))
    [(SqlCollate a ao an b bo bn coll) (custom-collate a ao an b bo bn coll)]))

(import-c (mvcc_cte_collation_cb [scope : (Ptr u8)] [expr : (Mut SqlExpr)]) -> u8)
(import-c (mvcc_cte_priority_cb [env : (Ptr u8)] [scope : (Ptr u8)]
                                [expr : (Mut SqlExpr)] [row : (Ref SqlResultRow)]
                                [first : bool] [out : (Mut SqlResultCell)]) -> bool)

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

(export-c (mvcc_hash_join_pairs [pairs : (Ref (Slice SqlJoinPair n))] [n : u64]
                                [hint : u64]) -> (Box SqlHashJoin)
  (box-new (sql-hash-join-pairs pairs n hint)))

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
             [(SqlCollate a ao an b bo bn coll) (custom-collate a ao an b bo bn coll)])))))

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

;; Checked scope column resolution, affinity, collation, and zero-alloc cell comparison.
(import-c (mvcc_scope_bind_col [scope : (Ptr u8)] [e : (Ref SqlExpr)]
                               [out-aff : (Mut u8)] [out-coll : (Mut u8)]) -> bool)

(export-c (mvcc_scope_find_col [cols : (Ref (Slice SqlResultColumn n))] [n : u64]
                               [has-rowid : bool]
                               [tbl : (Ref CString)] [col : (Ref CString)]
                               [out : (Mut SqlScopeHit)]) -> i32
  (let ([hit (sql-scope-find-col cols n has-rowid tbl col)])
    (mut-set! out hit)
    (field hit status)))

(export-c (mvcc_core_needs_join_rowids [c : (Ref SqlCore)]
                                       [order-by : (Ref (Slice SqlTerm n))] [n : u64]) -> bool
  (sql-core-needs-join-rowids? c order-by n))

(export-c (mvcc_expr_affinity [e : (Ref SqlExpr)] [scope : (Ptr u8)]) -> u8
  (let ([has-sc (not (unsafe (ptr-null? scope)))])
    (handle (sql-expr-affinity e has-sc)
      [(ScopeColBind child aff coll) (mvcc_scope_bind_col scope child aff coll)])))

(export-c (mvcc_expr_collation [r : (Ref SqlCollations)] [e : (Ref SqlExpr)]
                               [scope : (Ptr u8)] [out-str : (Mut i32)]) -> u8
  (let ([has-sc (not (unsafe (ptr-null? scope)))])
    (handle (sql-expr-collation-strength r e has-sc out-str)
      [(ScopeColBind child aff coll) (mvcc_scope_bind_col scope child aff coll)])))

(export-c (mvcc_scalar_collation [r : (Ref SqlCollations)] [e : (Ref SqlExpr)]
                                 [scope : (Ptr u8)]) -> u8
  (let ([has-sc (not (unsafe (ptr-null? scope)))])
    (handle (sql-scalar-collation r e has-sc)
      [(ScopeColBind child aff coll) (mvcc_scope_bind_col scope child aff coll)])))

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

(import-c (mvcc_plan_hoisted [env : (Ptr u8)] [e : (Ref SqlExpr)]) -> bool)
(import-c (mvcc_plan_outer [scope : (Ptr u8)] [e : (Ref SqlExpr)]) -> bool)

(export-c (mvcc_scan_constant [env : (Ptr u8)] [scope : (Ptr u8)] [tm : (Ref SqlTable)]
                              [label : (Ref CString)] [e : (Ref SqlExpr)]) -> bool
  (handle (sql-scan-constant? tm label e)
    [(PlanHoisted child) (mvcc_plan_hoisted env child)]
    [(PlanOuter child) (mvcc_plan_outer scope child)]))

(export-c (mvcc_unhoisted [env : (Ptr u8)] [e : (Ref SqlExpr)]) -> bool
  (handle (sql-unhoisted? e)
    [(PlanHoisted child) (mvcc_plan_hoisted env child)]))

(export-c (mvcc_expression_mask [env : (Ptr u8)] [tm : (Ref SqlTable)] [label : (Ref CString)]
                                [e : (Ref SqlExpr)] [mask : (Mut u64)]) -> bool
  (handle (sql-expression-mask! tm label e mask)
    [(PlanHoisted child) (mvcc_plan_hoisted env child)]))

(import-c (mvcc_plan_visible [scope : (Ptr u8)] [e : (Ref SqlExpr)]) -> bool)
(import-c (mvcc_plan_outer_type [scope : (Ptr u8)] [e : (Ref SqlExpr)] [out : (Mut SqlOperand)]) -> Unit)

(export-c (mvcc_source_owner [sources : (Ref (Slice SqlPlanSource n))] [n : u64]
                             [e : (Ref SqlExpr)]) -> i32
  (sql-source-owner sources n e))

(export-c (mvcc_source_local [sources : (Ref (Slice SqlPlanSource n))]
                             [masters : (Ref (Slice bool n))] [n : u64] [e : (Ref SqlExpr)]) -> bool
  (sql-source-local? sources masters n e))

(export-c (mvcc_source_mask [env : (Ptr u8)] [sources : (Ref (Slice SqlPlanSource n))] [n : u64]
                            [e : (Ref SqlExpr)] [masks : (Mut (Slice u64 n))]) -> bool
  (handle (sql-source-mask! sources n e masks)
    [(PlanHoisted child) (mvcc_plan_hoisted env child)]))

(export-c (mvcc_source_predicates [env : (Ptr u8)] [scope : (Ptr u8)]
                                  [sources : (Ref (Slice SqlPlanSource n))] [n : u64]
                                  [terms : (Ref (Slice (OptionalBox SqlExpr) m))] [m : u64]
                                  [merged : bool] [out : (Mut (Slice SqlJoinPredicate m))]) -> Unit
  (handle (sql-source-predicates! sources n terms m merged out)
    [(PlanHoisted child) (mvcc_plan_hoisted env child)]
    [(PlanOuter child) (mvcc_plan_visible scope child)]))

(export-c (mvcc_source_pipeline [plan : (Mut SqlPipeline)] [sources : (Ref (Slice SqlPlanSource n))]
                                [n : u64] [driver : bool] [slot : u64] [expr : (Ref (OptionalBox SqlExpr))]
                                [left : u8] [right : u8]) -> bool
  (sql-source-pipeline! plan sources n driver slot expr left right))

(export-c (mvcc_source_lookup [scope : (Ptr u8)] [r : (Ref SqlCollations)]
                              [sources : (Ref (Slice SqlPlanSource n))] [n : u64]
                              [tm : (Ref SqlTable)] [label : (Ref CString)]
                              [left : (Ref SqlExpr)] [right : (Ref SqlExpr)] [right-first : bool]
                              [out : (Mut SqlJoinLookup)]) -> bool
  (handle (sql-source-lookup! r sources n tm label left right right-first out)
    [(SourceOuterType child operand) (mvcc_plan_outer_type scope child operand)]))

(export-c (mvcc_projected_order [order : (Ref (Slice SqlTerm n))] [n : u64]
                                [projs : (Ref (Slice SqlProjected width))] [width : u64]) -> bool
  (sql-projected-order? order n projs width))

(import-c (mvcc_index_hoisted [ctx : (Ptr u8)] [e : (Ref SqlExpr)]) -> bool)
(import-c (mvcc_index_outer [ctx : (Ptr u8)] [e : (Ref SqlExpr)] [out : (Mut SqlOperand)]) -> Unit)
(import-c (mvcc_bound_value [ctx : (Ptr u8)] [e : (Ref SqlExpr)]
                            [aff : u8] [slab : (Mut Bytes)] [out : (Mut BvCell)]) -> i32)
(import-c (mvcc_primary_integer [ctx : (Ptr u8)] [e : (Ref SqlExpr)] [out : (Mut i64)]) -> bool)
(import-c (mvcc_primary_rows [ctx : (Ptr u8)] [lo : i64] [hi : i64]) -> i64)
(import-c (mvcc_table_rows [ctx : (Ptr u8)]) -> i64)

(export-c (mvcc_primary_column [tm : (Ref SqlTable)] [label : (Ref CString)] [e : (Ref SqlExpr)]) -> bool
  (sql-primary-column? tm label e))

(export-c (mvcc_inner_column [tm : (Ref SqlTable)] [label : (Ref CString)] [e : (Ref SqlExpr)]) -> i32
  (if (sql-column? e) (sql-column-index tm label e) -1))

(export-c (mvcc_integer_bound [ctx : (Ptr u8)] [p : (Ref SqlPredicates)] [tm : (Ref SqlTable)]
                              [e : (Ref SqlExpr)] [out : (Mut i64)]) -> bool
  (handle (sql-integer-bound! p tm e out)
    [(PrimaryInteger expr value) (mvcc_primary_integer ctx expr value)]))

(export-c (mvcc_constant_affinity [ctx : (Ptr u8)] [p : (Ref SqlPredicates)] [tm : (Ref SqlTable)]
                                  [e : (Ref SqlExpr)] [col : i32] [coll : u8] [lhs : bool]) -> i32
  (let ([key (SqlBoundColumn col coll lhs #f 0)])
    (handle (sql-constant-affinity p tm e key)
      [(PlanHoisted child) (mvcc_index_hoisted ctx child)]
      [(SourceOuterType child operand) (mvcc_index_outer ctx child operand)])))

(export-c (mvcc_bound_cell [v : (Ref SqlResultCell)] [aff : u8] [slab : (Mut Bytes)]
                           [out : (Mut BvCell)]) -> i32
  (sql-bound-cell! v aff slab out))

(export-c (mvcc_index_primary [ctx : (Ptr u8)] [p : (Ref SqlPredicates)] [tm : (Ref SqlTable)]
                              [preds : i32] [rows : i64] [check : bool]
                              [out : (Mut PkRange)] [covered : (Mut (Slice bool n))] [n : u64]) -> Unit
  (handle (sql-index-primary! p tm (box-empty #:types (SqlExpr)) preds rows check out covered n)
    [(PredicateId pred) pred]
    [(PrimaryInteger expr value) (mvcc_primary_integer ctx expr value)]
    [(PrimaryRows lo hi) (mvcc_primary_rows ctx lo hi)]
    [(TableRows) (mvcc_table_rows ctx)]))

(export-c (mvcc_bound_affinity [idx : u8] [lhs : bool] [explicit : bool] [coll : u8]
                               [declared : u8] [other : u8] [strength : i32]
                               [aff : u8] [rhs : u8]) -> i32
  (sql-bound-affinity idx lhs explicit coll declared other strength aff rhs))

(export-c (mvcc_bound_copy [slab : (Mut Bytes)] [tag : i32] [i : i64] [f : f64]
                           [data : (Ref (Slice u8 n))] [n : u64] [out : (Mut BvCell)]) -> Unit
  (mut-set! out (sql-copy-cell! slab tag i f data n)))

(export-c (mvcc_index_interval [ctx : (Ptr u8)] [p : (Ref SqlPredicates)] [tm : (Ref SqlTable)]
                               [im : (Ref SqlIndex)] [preds : i32]
                               [skip : bool] [target : i32] [want-max : bool]
                               [lo : (Mut Bytes)] [hi : (Mut Bytes)] [info : (Mut SqlRangeInfo)]) -> i32
  (handle (sql-index-interval! p tm (box-empty #:types (SqlExpr)) im preds skip target want-max lo hi info)
    [(PredicateId pred) pred]
    [(PlanHoisted child) (mvcc_index_hoisted ctx child)]
    [(SourceOuterType child operand) (mvcc_index_outer ctx child operand)]
    [(BoundValue child aff slab cell) (mvcc_bound_value ctx child aff slab cell)]))

(import-c (mvcc_index_sample [ctx : (Ptr u8)] [im : (Ref SqlIndex)] [out : (Mut IdxSampleStats)]) -> bool)
(import-c (mvcc_index_rows [ctx : (Ptr u8)] [id : i32] [lo : (Ref Bytes)] [hi : (Ref Bytes)]) -> i64)

(export-c (mvcc_index_choice [ctx : (Ptr u8)] [p : (Ref SqlPredicates)]
                             [indexes : (Ref SqlIndexes)] [tm : (Ref SqlTable)]
                             [q : (Ref SqlIndexSearch)] [name : (Ref (Slice u8 n))] [n : u64]
                             [out : (Mut SqlIndexChoice)] [low : (Mut SqlIndexKey)]
                             [high : (Mut SqlIndexKey)]) -> bool
  (handle (sql-index-choice! p indexes tm (box-empty #:types (SqlExpr)) q name n out low high)
    [(PredicateId pred) pred]
    [(PlanHoisted child) (mvcc_index_hoisted ctx child)]
    [(SourceOuterType child operand) (mvcc_index_outer ctx child operand)]
    [(BoundValue child aff slab cell) (mvcc_bound_value ctx child aff slab cell)]
    [(ReadIndexSample im stats) (mvcc_index_sample ctx im stats)]
    [(IndexRows id lo hi) (mvcc_index_rows ctx id lo hi)]))

(import-c (mvcc_probe_info [ctx : (Ptr u8)] [e : (Ref SqlExpr)] [facts : (Mut SqlProbeFacts)]) -> u64)
(import-c (mvcc_probe_import [ctx : (Ptr u8)] [e : (Ref SqlExpr)]
                             [probes : (Mut SqlProbes)] [aff : u8]) -> bool)

(export-c (mvcc_probe_move [dst : (Mut InListPlan)] [src : (Mut InListPlan)]) -> Unit
  (sql-probe-move! dst src))

(export-c (mvcc_probe_drop [plan : (Mut InListPlan)]) -> Unit
  (mut-set! plan (sql-probe-plan 0)))

(export-c (mvcc_probe_compile [plan : (Mut SqlPlan)] [tm : (Ref SqlTable)] [indexes : (Ref SqlIndexes)]
                              [choice : (Ref InListPlan)] [branch : bool] [mask : u64]) -> bool
  (sql-compile-probes! plan tm indexes choice branch mask))

(import-c (mvcc_read_continue [env : (Ptr u8)]) -> bool)

(import-c (mvcc_base_emit [ctx : (Ptr u8)] [target : (Ptr u8)] [path : (Mut SqlBasePlan)]
                          [ids : (Ref (Slice i32 n))] [n : u64]) -> Unit)

(export-c (mvcc_base_plan [ctx : (Ptr u8)] [target : (Ptr u8)] [p : (Ref SqlPredicates)]
                          [tm : (Ref SqlTable)] [indexes : (Ref SqlIndexes)] [req : (Ref SqlBaseRequest)]
                          [name : (Ref (Slice u8 n))] [n : u64]) -> bool
  (handle (sql-base! p tm indexes req name n)
    [(BaseEmit path ids count) (mvcc_base_emit ctx target path ids count)]
    [(PlanHoisted child) (mvcc_index_hoisted ctx child)]
    [(SourceOuterType child operand) (mvcc_index_outer ctx child operand)]
    [(BoundValue child aff slab cell) (mvcc_bound_value ctx child aff slab cell)]
    [(PrimaryInteger expr value) (mvcc_primary_integer ctx expr value)]
    [(PrimaryRows lo hi) (mvcc_primary_rows ctx lo hi)]
    [(ProbeInfo child facts) (mvcc_probe_info ctx child facts)]
    [(ProbeImport child probes aff) (mvcc_probe_import ctx child probes aff)]
    [(ReadIndexSample im stats) (mvcc_index_sample ctx im stats)]
    [(IndexRows id lo hi) (mvcc_index_rows ctx id lo hi)]
    [(TableRows) (mvcc_table_rows ctx)]
    [(SqlCollate a ao an b bo bn coll) (custom-collate a ao an b bo bn coll)]))

(export-c (mvcc_or_move [dst : (Mut OrUnionPlan)] [src : (Mut OrUnionPlan)]) -> Unit
  (sql-or-move! dst src))

(export-c (mvcc_or_drop [plan : (Mut OrUnionPlan)]) -> Unit
  (mut-set! plan (sql-or-plan 0)))

(export-c (mvcc_or_info [plan : (Ref OrUnionPlan)] [i : u64] [info : (Mut SqlOrInfo)]) -> bool
  (sql-or-info! plan i info))

(export-c (mvcc_or_compile [plan : (Mut SqlPlan)] [tm : (Ref SqlTable)] [indexes : (Ref SqlIndexes)]
                           [id : i32] [choice : (Ref OrUnionPlan)] [width : i32] [mask : u64]) -> bool
  (sql-compile-or! plan tm indexes id choice width mask))

(export-c (mvcc_track_base [tx : (Mut TxState)] [plan : (Ref SqlBasePlan)]) -> Unit
  (sql-track-base! tx plan))

(export-c (mvcc_base_count [eng : (Ref DbEngine)] [plan : (Ref SqlBasePlan)]) -> i64
  (sql-base-count eng plan))

(export-c (mvcc_base_count_tx [tx : (Mut TxState)] [plan : (Ref SqlBasePlan)]) -> i64
  (sql-base-count-tx! tx plan))

(export-c (mvcc_index_join [ctx : (Ptr u8)] [indexes : (Ref SqlIndexes)] [tm : (Ref SqlTable)]
                           [forced : bool] [name : (Ref (Slice u8 n))] [n : u64]
                           [cost : bool] [choice : (Mut SqlJoinLookup)]) -> i32
  (handle (sql-index-join! indexes tm forced name n cost choice)
    [(ReadIndexSample im stats) (mvcc_index_sample ctx im stats)]))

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

(export-c (mvcc_bounds_free [s : (Box SqlBounds)]) -> Unit (void))

(export-c (mvcc_index_key_release [s : (Mut SqlIndexKey)]) -> Unit
  (index-key-release! s))

(export-c (mvcc_index_key_truncate [s : (Mut SqlIndexKey)] [n : u64]) -> Unit
  (index-key-truncate! s n))

(export-c (mvcc_index_key_value [s : (Mut SqlIndexKey)] [tag : i32] [i : i64] [f : f64]
                                [data : (Ref (Slice u8 n))] [n : u64] [coll : u8] [desc : bool]) -> bool
  (index-key-value! s tag i f data n coll desc))

(export-c (mvcc_index_key_enum [s : (Mut SqlIndexKey)] [v : i64] [desc : bool]) -> bool
  (index-key-enum! s v desc))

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

(export-c (mvcc_indexes_bind_schema [plan : (Mut SqlWriteIndexes)] [schema : (Ref SqlIndexes)]) -> bool
  (sql-indexes-bind-schema! plan schema))

(export-c (mvcc_indexes_collations [plan : (Mut SqlWriteIndexes)] [t : (Ref SqlTable)]
                                   [registry : (Ref SqlCollations)] [all : bool]) -> i32
  (sql-indexes-collations! plan t registry all))

(export-c (mvcc_indexes_targets [plan : (Mut SqlWriteIndexes)] [t : (Mut SqlWriteTargets)]) -> bool
  (sql-indexes-targets! plan t))

(export-c (mvcc_indexes_lookup_slot [schema : (Ref SqlIndexes)] [col : i32] [coll : u8]) -> i32
  (sql-indexes-lookup-slot schema col coll))

(export-c (mvcc_indexes_table [plan : (Mut SqlWriteIndexes)] [tm : (Box BvTableMeta)]) -> bool
  (sql-indexes-table! plan (box-unbox tm)))

(export-c (mvcc_indexes_replace [plan : (Mut SqlWriteIndexes)] [tx : (Mut TxState)]
                                [rid : i64] [primary : bool] [reuse : bool] [out : (Mut i64)] [flag : (Ptr u8)]) -> i32
  (handle (sql-indexes-replace! plan tx rid primary reuse out)
    [(WriteInterrupted) (sqlite-interrupted? flag)]
    [(SqlCollate a ao an b bo bn coll) (custom-collate a ao an b bo bn coll)]))

(export-c (mvcc_delete_table [plan : (Mut SqlWriteIndexes)] [tx : (Mut TxState)]
                              [lo : i64] [hi : i64] [point : bool] [flag : (Ptr u8)]) -> i64
  (handle (sql-delete-table! plan tx lo hi point)
    [(WriteInterrupted) (sqlite-interrupted? flag)]))

(export-c (mvcc_delete_index [plan : (Mut SqlWriteIndexes)] [tx : (Mut TxState)]
                              [slot : u64] [point : bool] [tag : i32]
                              [ai : i64] [a : (Ref (Slice u8 n))] [n : u64]
                              [bi : i64] [b : (Ref (Slice u8 m))] [m : u64] [flag : (Ptr u8)]) -> i64
  (handle (sql-delete-index! plan tx slot point tag ai a n bi b m)
    [(WriteInterrupted) (sqlite-interrupted? flag)]))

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
    [(WriteInterrupted) (sqlite-interrupted? flag)]
    [(SqlCollate a ao an b bo bn coll) (custom-collate a ao an b bo bn coll)]))

(export-c (mvcc_indexes_next_pk [plan : (Mut SqlWriteIndexes)] [tx : (Mut TxState)]
                                [from : u64] [id : (Mut i64)] [out_pk : (Mut Bytes)] [flag : (Ptr u8)]) -> i32
  (handle (sql-indexes-next-pk! plan tx from id out_pk)
    [(WriteInterrupted) (sqlite-interrupted? flag)]
    [(SqlCollate a ao an b bo bn coll) (custom-collate a ao an b bo bn coll)]))

(export-c (mvcc_encode_result_pk [t : (Ref SqlTable)] [row : (Ref SqlResultRow)] [out : (Mut Bytes)]) -> bool
  (sql-encode-result-pk! t row out))

(export-c (mvcc_encode_cols_pk [t : (Ref SqlTable)]
                               [tags : (Ref (Slice i32 n))] [ivals : (Ref (Slice i64 n))]
                               [fvals : (Ref (Slice f64 n))] [blob : (Ref (Slice u8 blen))]
                               [blen : u64] [offs : (Ref (Slice u64 n))]
                               [lens : (Ref (Slice u64 n))] [n : u64]
                               [out : (Mut Bytes)]) -> bool
  (sql-encode-cols-pk! t tags ivals fvals blob blen offs lens n out))

(export-c (mvcc_table_pk_mask [t : (Ref SqlTable)]) -> u64
  (with-view ([layout t -> layout])
    (if (!= (field layout without-rowid) 0)
        (let ([npk (min (zext u64 (field layout n-pk-cols)) 16)])
          (var [mask : u64 0])
          (for-index ([k npk])
            (let ([ci (array-ref (field layout pk-cols) k)])
              (when (and (>= ci 0) (< ci 64))
                (set! mask (bitor mask (shl (zext u64 1) (zext u64 ci)))))))
          mask)
        (let ([pk (field layout int-pk-col)])
          (if (and (>= pk 0) (< pk 64)) (shl (zext u64 1) (zext u64 pk)) 0)))))

(export-c (mvcc_indexes_conflicts [plan : (Mut SqlWriteIndexes)] [tx : (Mut TxState)]
                                  [hits : (Mut SqlWriteConflicts)] [flag : (Ptr u8)]) -> i32
  (handle (sql-indexes-conflicts! plan tx hits)
    [(WriteInterrupted) (sqlite-interrupted? flag)]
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

(export-c (mvcc_fk_target [out : (Mut SqlFkTarget)] [indexes : (Ref SqlIndexes)]
                          [t : (Ref SqlTable)] [fk : (Ref SqlForeignKey)]
                          [child-width : u64] [registry : (Ref SqlCollations)]) -> i32
  (sql-fk-target! out indexes t fk child-width registry))

(export-c (mvcc_fk_references [child : (Ref SqlTable)] [parent : (Ref SqlTable)]) -> bool
  (sql-fk-references? child parent))

(export-c (mvcc_fk_bind_parent [meta : (Mut BvTableMeta)] [table : (Ref SqlTable)]
                               [tid : u32] [target : (Ref SqlFkTarget)] [needed : bool]) -> bool
  (sql-fk-bind-parent! meta table tid target needed))

(import-c (mvcc_fk_lookup [env : (Ptr u8)] [child : (Ptr u8)] [fk : (Ref SqlForeignKey)]
                          [target : (Mut SqlFkTarget)] [parent : (Mut BvTableMeta)] [needed : bool]) -> i32)

(export-c (mvcc_fk_check [tx : (Mut TxState)] [t : (Ref SqlTable)] [tid : u32]
                         [view : (Ref SqlWriteView)] [refresh : bool] [allow : bool]
                         [defer_all : bool] [deferred : (Mut bool)] [env : (Ptr u8)]
                         [child : (Ptr u8)] [flag : (Ptr u8)]) -> i32
  (handle
    (sql-fk-check! tx t tid view refresh allow defer_all deferred)
    [(FkParent fk target parent needed) (mvcc_fk_lookup env child fk target parent needed)]
    [(WriteInterrupted) (sqlite-interrupted? flag)]
    [(SqlCollate x xo xn y yo yn coll) (custom-collate x xo xn y yo yn coll)]))

(export-c (mvcc_fk_proposals [tx : (Mut TxState)] [t : (Ref SqlTable)] [tid : u32]
                             [rows : (Ref SqlWriteRows)] [view : (Mut SqlWriteView)]
                             [allow : bool] [defer_all : bool] [deferred : (Mut bool)]
                             [env : (Ptr u8)] [child : (Ptr u8)] [flag : (Ptr u8)]) -> i32
  (handle
    (sql-fk-proposals! tx t tid rows view allow defer_all deferred)
    [(FkParent fk target parent needed) (mvcc_fk_lookup env child fk target parent needed)]
    [(WriteInterrupted) (sqlite-interrupted? flag)]
    [(SqlCollate x xo xn y yo yn coll) (custom-collate x xo xn y yo yn coll)]))

(export-c (mvcc_fk_verify [tx : (Mut TxState)] [t : (Ref SqlTable)] [walk : (Mut SqlWriteWalk)]
                          [view : (Mut SqlWriteView)] [finished : (Mut bool)] [env : (Ptr u8)]
                          [child : (Ptr u8)] [flag : (Ptr u8)]) -> i32
  (handle
    (sql-fk-verify! tx t walk view finished)
    [(FkParent fk target parent needed) (mvcc_fk_lookup env child fk target parent needed)]
    [(WriteInterrupted) (sqlite-interrupted? flag)]
    [(SqlCollate x xo xn y yo yn coll) (custom-collate x xo xn y yo yn coll)]))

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
    [(WriteInterrupted) (sqlite-interrupted? flag)]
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

(export-c (mvcc_cascade_result [s : (Mut SqlCascade)] [target : (Ref SqlFkTarget)]
                               [old : (Ref SqlResultRow)] [next : (Ref (Slice SqlWriteView n))] [n : u64]) -> bool
  (handle
    (and (<= n 1)
         (let-view ([v (cascade-replacement next n)])
           (and (or (= n 0) (> (field v width) 0)) (sql-cascade-result! s target old v))))
    [(SqlCollate x xo xn y yo yn coll) (custom-collate x xo xn y yo yn coll)]))

(export-c (mvcc_cascade_batch [s : (Mut SqlCascade)] [target : (Ref SqlFkTarget)]
                              [old : (Ref (Slice SqlResultRow n))] [n : u64]
                              [rows : (Ref SqlWriteRows)] [view : (Mut SqlWriteView)]) -> bool
  (handle
    (sql-cascade-batch! s target old n rows view)
    [(SqlCollate x xo xn y yo yn coll) (custom-collate x xo xn y yo yn coll)]))

(export-c (mvcc_cascade_values [candidate : (Mut SqlCandidate)] [out : (Mut SqlWriteView)]
                               [target : (Ref SqlFkTarget)] [next : (Ref SqlWriteView)]) -> bool
  (sql-cascade-values! candidate out target next))

(export-c (mvcc_cascade_recheck [s : (Ref SqlCascade)] [index : u64] [tx : (Mut TxState)]
                                [table : (Ref SqlTable)] [tid : u32] [target : (Ref SqlFkTarget)]
                                [flag : (Ptr u8)]) -> i32
  (handle
    (sql-cascade-recheck! s index tx table tid target)
    [(WriteInterrupted) (sqlite-interrupted? flag)]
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
    [(WriteInterrupted) (sqlite-interrupted? flag)]
    [(SqlCollate x xo xn y yo yn coll) (custom-collate x xo xn y yo yn coll)]))

(export-c (mvcc_cascade_still [s : (Mut SqlCascade)] [tx : (Mut TxState)]
                              [table : (Ref BvTableMeta)] [cols : (Ref (Slice i32 n))] [n : u64]
                              [id : i64] [parent : u64]) -> bool
  (handle (sql-cascade-still! s tx table cols n id parent)
    [(SqlCollate x xo xn y yo yn coll) (custom-collate x xo xn y yo yn coll)]))

(export-c (mvcc_cascade_still_pk [s : (Mut SqlCascade)] [tx : (Mut TxState)]
                                 [table : (Ref BvTableMeta)] [cols : (Ref (Slice i32 n))] [n : u64]
                                 [pk : (Ref Bytes)] [parent : u64]) -> bool
  (handle (sql-cascade-still-pk! s tx table cols n pk parent)
    [(SqlCollate x xo xn y yo yn coll) (custom-collate x xo xn y yo yn coll)]))

(export-c (mvcc_cascade_match [s : (Ref SqlCascade)] [index : u64]) -> i64
  (sql-cascade-match s index))

(export-c (mvcc_cascade_free [s : (Box SqlCascade)]) -> Unit
  (void))

(export-c (mvcc_write_accepts [st : u8] [tag : i32]) -> bool
  (sql-write-accepts? st tag))

(import-c (mvcc_check_scalar [env : (Ptr u8)] [scope : (Ptr u8)]
                             [expr : (Ref SqlExpr)] [out : (Mut SqlResultCell)]) -> i32)
(import-c (mvcc_write_expression [env : (Ptr u8)] [scope : (Ptr u8)]
                                 [expr : (Mut SqlExpr)] [out : (Mut SqlResultCell)]) -> i32)

(export-c (mvcc_table_checks [table : (Ref SqlTable)] [mode : i32]
                             [env : (Ptr u8)] [scope : (Ptr u8)]) -> i32
  (handle
    (sql-table-checks! table mode)
    [(CheckScalar expr out) (mvcc_check_scalar env scope expr out)]
    [(WriteExpression expr out) (mvcc_write_expression env scope expr out)]
    [(CheckViolation error) #f]))

(import-c (mvcc_ic_eval_checks [env : (Ptr u8)] [tm : (Ptr u8)] [cols : (Ptr u8)]
                               [view : (Ref SqlWriteView)] [errs : (Mut SqlIcErrors)]) -> Unit)
(import-c (mvcc_ic_check_interrupt [env : (Ptr u8)]) -> bool)

(export-c (mvcc_integrity_eval_checks [table : (Ref SqlTable)] [env : (Ptr u8)] [scope : (Ptr u8)]
                                      [errs : (Mut SqlIcErrors)]) -> bool
  (var [had-err : bool #f])
  (ignore (handle
    (sql-table-checks! table 0)
    [(CheckScalar expr out) (mvcc_check_scalar env scope expr out)]
    [(WriteExpression expr out) (mvcc_write_expression env scope expr out)]
    [(CheckViolation error)
     (when error (set! had-err #t))
     (with-view #:mut ([ev errs -> items]) (vec-push! ev error))
     #t]))
  had-err)

(export-c (mvcc_write_view_check [table : (Ref SqlTable)] [view : (Ref SqlWriteView)]
                                 [mode : i32] [col : (Mut u64)]) -> i32
  (sql-write-view-check! table view mode col))

(export-c (mvcc_write_check [cols : (Ref (Slice SqlWriteColumn n))] [n : u64]
                            [strict : bool] [plain : bool] [check_null : bool]
                            [mode : i32] [col : (Mut u64)]) -> i32
  (sql-write-check! cols n strict plain check_null mode col))

(export-c (mvcc_write_unchanged [tag : i32] [aff : u8] [required : bool] [mode : i32]) -> bool
  (sql-write-unchanged? tag aff required mode))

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

(export-c (mvcc_conflict_primary [hits : (Mut SqlWriteConflicts)] [tx : (Mut TxState)]
                                 [tid : u32] [id : i64] [pk : i32]) -> bool
  (sql-conflict-primary! hits tx tid id pk))

(export-c (mvcc_conflict_clustered_pk [hits : (Mut SqlWriteConflicts)] [tx : (Mut TxState)]
                                      [cid : u32] [pk : (Ref Bytes)] [t : (Ref SqlTable)]) -> bool
  (with-view ([layout t -> layout])
    (let ([npk (min (zext u64 (field layout n-pk-cols)) 16)])
      (and (> npk 0)
           (let-view ([all (array-slice (field layout pk-cols))]
                      [cols (sub-slice all 0 npk)])
             (sql-conflict-clustered-pk! hits tx cid pk cols npk))))))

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

(export-c (mvcc_write_fetch_pk [r : (Mut SqlWriteReader)] [tx : (Mut TxState)] [pk : (Ref Bytes)]
                               [view : (Mut SqlWriteView)]) -> i32
  (sql-write-fetch-pk! r tx pk view))

(export-c (mvcc_write_reader_free [r : (Box SqlWriteReader)] [view : (Mut SqlWriteView)]) -> Unit
  (sql-write-view-clear! view))

(export-c (mvcc_write_present [tx : (Mut TxState)] [tid : u32] [id : i64]) -> i32
  (sql-write-present tx tid id))

(export-c (mvcc_write_present_pk [tx : (Mut TxState)] [cid : u32] [pk : (Ref Bytes)]) -> i32
  (sql-write-present-pk tx cid pk))

;; Backup session & callbacks (`sqlite/sql-backup.rkt`).
(import-c (mvcc_bk_ddl [dest-db : u64] [dest-sdb : u64] [dest-adb : u64]
                       [sql : (Ref (Slice u8 n))] [n : u64] [seq? : bool]) -> i32)
(import-c (mvcc_bk_begin_dest [dest-db : u64] [dest-adb : u64] [plan : (Mut SqlBackup)]
                              [err : (Ptr u8)] [ecap : u64]) -> i32)
(import-c (mvcc_bk_copy_targets [dest-db : u64] [dest-sdb : u64] [dest-adb : u64]
                                [out-eng : (Mut (Ptr DbEngine))] [out-tx : (Mut (Ptr TxState))]
                                [out-cat : (Mut u64)] [err : (Ptr u8)] [ecap : u64]) -> i32)
(import-c (mvcc_bk_take_page_err [err : (Ptr u8)] [ecap : u64]) -> i32)
(import-c (mvcc_bk_dest_errmsg [dest-db : u64] [err : (Ptr u8)] [ecap : u64]) -> Unit)
(import-c (mvcc_bk_commit_dest [dest-db : u64] [dest-sdb : u64] [dest-adb : u64]
                               [src-sdb : u64] [src-user-ver : i32]) -> i32)
(import-c (mvcc_bk_finish [dest-db : u64] [dest-tx-active : bool]
                          [src-sdb : u64] [src-tx : u64] [src-stripe : u8] [src-cat : u64]
                          [rc : i32] [err : (Ptr u8)] [elen : u64]) -> Unit)
(import-c (mvcc_backup_bind [source : (Ptr u8)] [dest : (Ptr u8)] [tid : u32]
                             [batch : (Mut SqlWriteBatch)]) -> i32)

(define-fn (bk-copy-cstr-to-bytes! [buf : (Ref (Slice u8 cap))] [cap : u64] [out : (Mut Bytes)]) -> Unit
  (let ([len (loop ([i : u64 0]) #:invariant (<= i cap)
               (if (and (< i cap) (!= (slice-ref buf i) 0)) (recur (+! i 1)) i))])
    (bytes-clear! out)
    (when (and (> len 0) (<= len cap))
      (let-view ([sub (sub-slice buf 0 len)])
        (bytes-append-slice! out sub len)))))

(export-c (mvcc_backup_table [p : (Mut SqlBackup)] [tx : (Mut TxState)] [tid : u32]
                              [sql : (Ref (Slice u8 n))] [n : u64] [sequence? : bool]) -> bool
  (sql-backup-table! p tx tid sql n sequence?))

(export-c (mvcc_backup_add_indexes [p : (Mut SqlBackup)] [indexes : (Ref SqlIndexes)]) -> Unit
  (sql-backup-add-indexes! p indexes))

(export-c (mvcc_backup_add_defs [p : (Mut SqlBackup)] [defs : (Ref SqlDefinitions)]) -> Unit
  (sql-backup-add-defs! p defs))

(export-c (mvcc_backup_drop_views [p : (Mut SqlBackup)] [views : (Ref SqlDefinitions)]) -> Unit
  (sql-backup-drop-views! p views))

(export-c (mvcc_backup_add_enums [p : (Mut SqlBackup)] [enums : (Ref SqlEnums)]) -> Unit
  (sql-backup-add-enums! p enums))

(export-c (mvcc_backup_drop_enums [p : (Mut SqlBackup)] [enums : (Ref SqlEnums)]) -> Unit
  (sql-backup-drop-enums! p enums))

(export-c (mvcc_backup_drop [p : (Mut SqlBackup)] [s : (Ref (Slice u8 n))] [n : u64]
                             [kind : i32]) -> Unit
  (sql-backup-drop! p s n kind))

(export-c (mvcc_backup_session_new [dest_db : u64] [dest_sdb : u64] [dest_adb : u64]
                                   [src_sdb : u64] [src_tx : u64] [src_cat : u64]
                                   [src_stripe : u8] [src_user_ver : i32]) -> (Box SqlBackupSession)
  (box-new (sql-backup-session-new dest_db dest_sdb dest_adb
                                   src_sdb src_tx src_cat src_stripe src_user_ver)))

(export-c (mvcc_backup_session_plan [s : (Mut SqlBackupSession)]) -> (Ptr SqlBackup)
  (with-view #:mut ([pl s -> plan]) (unsafe (mut-as-ptr pl))))

(export-c (mvcc_backup_session_set_err [s : (Mut SqlBackupSession)] [rc : i32]) -> Unit
  (set-field! s last-err rc))

(export-c (mvcc_backup_session_remaining [s : (Ref SqlBackupSession)]) -> i32
  (sql-backup-session-remaining s))

(export-c (mvcc_backup_session_pagecount [s : (Ref SqlBackupSession)]) -> i32
  (sql-backup-session-pagecount s))

(export-c (mvcc_backup_session_step [s : (Mut SqlBackupSession)] [nPage : i32]) -> i32
  (let ([ddb (field s dest-db)] [dsdb (field s dest-sdb)] [dadb (field s dest-adb)]
        [ssdb (field s src-sdb)] [stx (field s src-tx)] [scat (field s src-cat)]
        [suver (field s src-user-ver)])
    (handle
      (sql-backup-session-step! s nPage)
      [(BackupDdl stmt seq?)
       (let-view ([(sql n) (bytes-slice stmt)]) (mvcc_bk_ddl ddb dsdb dadb sql n seq?))]
      [(BackupBeginDest pl eb)
       (var [ebuf : (Array u8 256) (array-repeat (trunc u8 0) 256)])
       (let ([rc (let-view #:mut ([es (array-slice ebuf)])
                   (mvcc_bk_begin_dest ddb dadb pl (unsafe (slice-as-ptr es)) 256))])
         (when (!= rc 0)
           (let-view ([es (array-slice ebuf)]) (bk-copy-cstr-to-bytes! es 256 eb)))
         rc)]
      [(BackupCopyRows pl budget eb)
       (var [ebuf : (Array u8 256) (array-repeat (trunc u8 0) 256)])
       (var [deng-p : (Ptr DbEngine) (unsafe (null-ptr DbEngine))])
       (var [dtx-p  : (Ptr TxState)  (unsafe (null-ptr TxState))])
       (var [dcat-u : u64 0])
       (let ([trc (let-view #:mut ([es (array-slice ebuf)])
                    (mvcc_bk_copy_targets ddb dsdb dadb deng-p dtx-p dcat-u
                                          (unsafe (slice-as-ptr es)) 256))])
         (if (!= trc 0)
             (begin
               (let-view ([es (array-slice ebuf)]) (bk-copy-cstr-to-bytes! es 256 eb))
               trc)
             (unsafe
               (let ([stx-p (int-to-ptr TxState stx)]
                     [scat-p (int-to-ptr u8 scat)]
                     [dcat-p (int-to-ptr u8 dcat-u)])
                 (if (or (ptr-null? stx-p) (ptr-null? deng-p) (ptr-null? dtx-p))
                     1
                     (let ([stx-sl (slice-from-raw-parts stx-p 1)]
                           [dtx-sl (slice-from-raw-parts dtx-p 1)]
                           [deng-sl (slice-from-raw-parts deng-p 1)])
                       (let ([rc (let-view #:mut ([stx-r (slice-at stx-sl 0)]
                                                  [dtx-r (slice-at dtx-sl 0)])
                                   (let-view ([deng-r (slice-at deng-sl 0)])
                                     (sql-backup-copy! pl stx-r deng-r dtx-r budget
                                       (lambda ([tid : u32] [batch : (Mut SqlWriteBatch)])
                                         (mvcc_backup_bind scat-p dcat-p tid batch)))))])
                         (let ([prc (let-view #:mut ([es (array-slice ebuf)])
                                      (mvcc_bk_take_page_err (unsafe (slice-as-ptr es)) 256))])
                           (cond
                             [(!= prc 0)
                              (let-view ([es (array-slice ebuf)]) (bk-copy-cstr-to-bytes! es 256 eb))
                              prc]
                             [(!= rc 0) rc]
                             [else 0])))))))))]
      [(BackupDestErrmsg eb)
       (var [ebuf : (Array u8 256) (array-repeat (trunc u8 0) 256)])
       (let-view #:mut ([es (array-slice ebuf)])
         (mvcc_bk_dest_errmsg ddb (unsafe (slice-as-ptr es)) 256))
       (let-view ([es (array-slice ebuf)]) (bk-copy-cstr-to-bytes! es 256 eb))]
      [(BackupCommitDest)
       (mvcc_bk_commit_dest ddb dsdb dadb ssdb suver)])))

(export-c (mvcc_backup_session_finish [s : (Box SqlBackupSession)]) -> i32
  (let-view ([sr (box-deref s)])
    (let ([rc (field sr last-err)])
      (with-view ([eb sr -> errmsg])
        (let-view ([(es el) (bytes-slice eb)])
          (mvcc_bk_finish (field sr dest-db) (field sr dest-tx-active)
                          (field sr src-sdb) (field sr src-tx) (field sr src-stripe) (field sr src-cat)
                          rc (if (> el 0) (unsafe (slice-as-ptr es)) (unsafe (null-ptr u8))) el)))
      rc)))

(export-c (mvcc_ddl_batch_save [tx : (Ref TxState)] [old-id : i32] [new-id : i32]) -> (Box SqlWriteBatch)
  (box-new (sql-batch-save tx old-id new-id)))

(export-c (mvcc_ddl_batch_visible [tx : (Mut TxState)] [tid : u32]) -> (Box SqlWriteBatch)
  (box-new (sql-batch-visible tx tid)))

(export-c (mvcc_ddl_batch_committed [eng : (Ref DbEngine)] [tid : u32]) -> (Box SqlWriteBatch)
  (box-new (sql-batch-committed eng tid)))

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

(export-c (mvcc_sequence_drop [tx : (Mut TxState)] [tid : i32]
                               [name : (Ref (Slice u8 n))] [n : u64]) -> bool
  (sql-sequence-drop! tx tid name n))

(export-c (mvcc_sequence_rename [tx : (Mut TxState)] [tid : i32]
                                 [old : (Ref (Slice u8 no))] [no : u64]
                                 [name : (Ref (Slice u8 n))] [n : u64]) -> i32
  (sql-sequence-rename! tx tid old no name n))

(export-c (mvcc_generated_rowid [eng : (Ref DbEngine)] [tx : (Mut TxState)] [tid : u32]
                                 [ordinal : u64] [out : (Mut i64)]) -> i32
  (sql-generated-rowid! eng tx tid ordinal out))

(export-c (mvcc_insert_rowid [eng : (Ref DbEngine)] [tx : (Mut TxState)] [tid : u32]
                              [ordinal : u64] [auto? : bool] [seq-tid : i32]
                              [name : (Ref (Slice u8 nn))] [nn : u64]
                              [tag : i32] [i : i64] [f : f64]
                              [data : (Ref (Slice u8 n))] [n : u64]
                              [out : (Mut i64)]) -> i32
  (sql-insert-rowid! eng tx tid ordinal auto? seq-tid name nn tag i f data n out))

(export-c (mvcc_modify_bind [r : (Mut SqlWriteRange)] [p : (Mut SqlWriteExpr)]
                            [targets : (Mut SqlWriteTargets)] [tm : (Ref SqlTable)]
                            [indexes : (Ref SqlIndexes)] [label : (Ref CString)]
                            [st : (Ref SqlStatement)] [nparams : u64]) -> bool
  (sql-modify-bind! r p targets tm indexes label st nparams))

(export-c (mvcc_modify_ready [r : (Ref SqlWriteRange)] [st : (Ref SqlStatement)]
                             [params : (Ref (Slice SqlResultCell n))] [n : u64]) -> bool
  (sql-modify-ready? r st params n))

(export-c (mvcc_write_refresh [p : (Mut SqlWriteExpr)]
                              [params : (Ref (Slice SqlResultCell n))] [n : u64]) -> bool
  (sql-write-refresh! p params n))

(export-c (mvcc_modify_delete [r : (Ref SqlWriteRange)] [plan : (Mut SqlWriteIndexes)]
                              [tx : (Mut TxState)] [st : (Ref SqlStatement)]
                              [params : (Ref (Slice SqlResultCell n))] [n : u64]
                              [flag : (Ptr u8)]) -> i64
  (handle (sql-modify-delete! r plan tx st params n)
    [(WriteInterrupted) (sqlite-interrupted? flag)]))

(export-c (mvcc_modify_update [r : (Ref SqlWriteRange)] [plan : (Ref SqlWriteIndexes)]
                              [tx : (Mut TxState)] [st : (Ref SqlStatement)]
                              [params : (Ref (Slice SqlResultCell n))] [n : u64]) -> (Box SqlUpdate)
  (box-new (sql-modify-update! r plan tx st params n)))

(export-c (mvcc_modify_update_exec [s : (Mut SqlUpdate)] [r : (Ref SqlWriteRange)]
                                   [plan : (Mut SqlWriteIndexes)] [tx : (Mut TxState)]
                                   [targets : (Ref SqlWriteTargets)] [expr : (Mut SqlWriteExpr)]
                                   [st : (Ref SqlStatement)]
                                   [params : (Ref (Slice SqlResultCell n))] [n : u64]
                                   [view : (Mut SqlWriteView)] [column : (Mut u64)] [tag : (Mut i32)]
                                   [out_integer : (Mut bool)] [out_changes : (Mut i64)]
                                   [flag : (Ptr u8)]) -> i32
  (handle (sql-modify-update-exec! s r plan tx targets expr st params n view
                                   column tag out_integer out_changes)
    [(WriteInterrupted) (sqlite-interrupted? flag)]))

(export-c (mvcc_write_op [p : (Mut SqlWriteExpr)] [op : i32]
                          [source : i32] [value : i64]) -> bool
  (sql-write-op! p op source value))

(export-c (mvcc_write_test [p : (Ref SqlWriteExpr)]
                            [rec : (Ref (Slice u8 n))] [n : u64]
                            [rowid : i64] [pk : i32] [cols : u64]) -> i32
  (sql-write-test p rec n rowid pk cols))

(export-c (mvcc_candidate_new [table : (Ref SqlTable)] [targets : (Ref SqlWriteTargets)]
                               [tid : u32] [mode : i32] [sequence : i32]) -> (Box SqlCandidate)
  (box-new (sql-candidate-new table targets tid mode sequence)))

(export-c (mvcc_candidate_start [s : (Mut SqlCandidate)] [view : (Mut SqlWriteView)]
                                 [ordinal : u64] [defaults-only : bool]) -> bool
  (sql-candidate-start! s view ordinal defaults-only))

(export-c (mvcc_candidate_update [s : (Mut SqlCandidate)] [view : (Mut SqlWriteView)]
                                  [old : (Ref SqlResultRow)] [batch : bool]) -> bool
  (sql-candidate-update! s view old batch))

(export-c (mvcc_candidate_child [s : (Mut SqlCandidate)] [view : (Mut SqlWriteView)]
                                [old : (Ref SqlWriteView)] [action : i32]) -> bool
  (sql-candidate-child! s view old action))

(export-c (mvcc_candidate_backfill [s : (Mut SqlCandidate)] [view : (Mut SqlWriteView)]
                                   [old : (Ref SqlWriteView)]) -> bool
  (sql-candidate-backfill! s view old))

(export-c (mvcc_candidate_upsert [s : (Mut SqlCandidate)] [view : (Mut SqlWriteView)]
                                  [targets : (Ref SqlWriteTargets)] [old : (Ref SqlWriteView)]) -> bool
  (sql-candidate-upsert! s view targets old))

(export-c (mvcc_candidate_upsert_id [s : (Mut SqlCandidate)] [eng : (Ref DbEngine)]
                                     [view : (Mut SqlWriteView)]) -> bool
  (sql-candidate-upsert-id! s eng view))

(export-c (mvcc_candidate_save [rows : (Mut SqlWriteRows)] [view : (Ref SqlWriteView)]) -> bool
  (sql-candidate-save! rows view))

(export-c (mvcc_candidate_next [s : (Mut SqlCandidate)] [eng : (Ref DbEngine)] [tx : (Mut TxState)]
                                [view : (Mut SqlWriteView)] [result : (Mut SqlInsertResult)]
                                [allocated : (Mut bool)]) -> i32
  (sql-candidate-next! s eng tx view result allocated))

(export-c (mvcc_candidate_value [s : (Mut SqlCandidate)] [view : (Mut SqlWriteView)]
                                 [tag : i32] [subtype : u8] [i : i64] [f : f64]
                                 [data : (Ref (Slice u8 n))] [n : u64]) -> bool
  (sql-candidate-value! s view tag subtype i f data n))

(export-c (mvcc_stage_values [rows : (Mut SqlWriteRows)] [view : (Mut SqlWriteView)]
                             [values : (Mut (Slice (BoxedSlice (OptionalBox SqlExpr)) count))]
                             [count : u64] [actual : (Mut u64)] [env : (Ptr u8)] [scope : (Ptr u8)]) -> i32
  (handle (sql-stage-values! rows view values count actual)
    [(WriteExpression expr out) (mvcc_write_expression env scope expr out)]))

(export-c (mvcc_candidate_assign [s : (Mut SqlCandidate)]
                                 [exprs : (Mut (Slice (OptionalBox SqlExpr) count))]
                                 [count : u64] [env : (Ptr u8)] [scope : (Ptr u8)]) -> i32
  (handle (sql-candidate-assign! s exprs count)
    [(WriteExpression expr out) (mvcc_write_expression env scope expr out)]))

(export-c (mvcc_candidate_staged [s : (Mut SqlCandidate)] [rows : (Ref SqlWriteRows)]
                                  [view : (Mut SqlWriteView)] [r : u64]) -> bool
  (sql-candidate-staged! s rows view r))

(export-c (mvcc_candidate_result [s : (Mut SqlCandidate)] [row : (Ref SqlResultRow)]) -> bool
  (sql-candidate-result! s row))

(export-c (mvcc_candidate_free [s : (Box SqlCandidate)] [view : (Mut SqlWriteView)]) -> Unit
  (sql-write-view-clear! view))

(export-c (mvcc_insert_values [table : (Ref SqlTable)] [targets : (Ref SqlWriteTargets)]
                               [plan : (Box SqlWriteIndexes)] [mode : i32] [sequence : i32]
                               [primary-index : bool]) -> (Box SqlInsertValues)
  (box-new (sql-values-new table targets (box-unbox plan) mode sequence primary-index)))

(export-c (mvcc_insert_bind [targets : (Mut SqlWriteTargets)] [table : (Ref SqlTable)]
                            [st : (Ref SqlStatement)]
                            [params : (Ref (Slice SqlResultCell n))] [n : u64]) -> bool
  (sql-values-bind! targets table st params n))

(export-c (mvcc_insert_load [s : (Mut SqlInsertValues)] [st : (Ref SqlStatement)]
                            [params : (Ref (Slice SqlResultCell n))] [n : u64]) -> bool
  (sql-values-load! s st params n))

(export-c (mvcc_insert_start [s : (Mut SqlInsertValues)]) -> bool
  (sql-values-start! s))

(export-c (mvcc_insert_input [s : (Mut SqlInsertValues)] [tag : i32] [i : i64] [f : f64]
                              [data : (Ref (Slice u8 n))] [n : u64]) -> bool
  (sql-values-input! s tag i f data n))

(export-c (mvcc_insert_run [s : (Mut SqlInsertValues)] [eng : (Ref DbEngine)] [tx : (Mut TxState)]
                            [result : (Mut SqlInsertResult)] [flag : (Ptr u8)]) -> i32
  (handle (sql-values-run! s eng tx result)
    [(WriteInterrupted) (sqlite-interrupted? flag)]
    [(SqlCollate a ao an b bo bn coll) (custom-collate a ao an b bo bn coll)]))

(export-c (mvcc_insert_exec [s : (Mut SqlInsertValues)] [st : (Ref SqlStatement)]
                            [params : (Ref (Slice SqlResultCell n))] [n : u64]
                            [eng : (Ref DbEngine)] [tx : (Mut TxState)]
                            [result : (Mut SqlInsertResult)] [flag : (Ptr u8)]) -> i32
  (handle (sql-values-exec! s st params n eng tx result)
    [(WriteInterrupted) (sqlite-interrupted? flag)]
    [(SqlCollate a ao an b bo bn coll) (custom-collate a ao an b bo bn coll)]))

(export-c (mvcc_insert_values_free [s : (Box SqlInsertValues)]) -> Unit
  (void))

(export-c (mvcc_insert_source [st : (Ref SqlStatement)]) -> bool
  (sql-insert-source? st))

(export-c (mvcc_insert_projection [spec : (Mut SqlInsertSpec)] [targets : (Ref SqlWriteTargets)]
                                  [tm : (Ref SqlTable)] [label : (Ref CString)] [core : (Ref SqlCore)]
                                  [params : (Ref (Slice SqlResultCell n))] [n : u64]) -> bool
  (sql-insert-projection! spec targets tm label core params n))

(export-c (mvcc_insert_select [tx : (Mut TxState)] [table : (Ref SqlTable)]
                               [src : (Box BvTableMeta)] [plan : (Box SqlWriteIndexes)]
                               [targets : (Ref SqlWriteTargets)] [spec : (Ref SqlInsertSpec)]
                               [flag : (Ptr u8)]) -> (Box SqlInsertSelect)
  (box-new
    (handle (sql-insert-select! tx table (box-unbox src) (box-unbox plan) targets spec)
      [(WriteInterrupted) (sqlite-interrupted? flag)])))

(export-c (mvcc_insert_select_next [s : (Mut SqlInsertSelect)] [eng : (Ref DbEngine)]
                                    [tx : (Mut TxState)] [view : (Mut SqlWriteView)]
                                    [accepted : bool] [flag : (Ptr u8)]) -> i32
  (handle (sql-insert-select-next! s eng tx view accepted)
    [(SqlCollate a ao an b bo bn coll) (custom-collate a ao an b bo bn coll)]
    [(WriteInterrupted) (sqlite-interrupted? flag)]))

(export-c (mvcc_insert_select_free [s : (Box SqlInsertSelect)] [view : (Mut SqlWriteView)]
                                    [result : (Mut SqlInsertResult)]) -> Unit
  (let ([state (box-unbox s)])
    (sql-write-view-clear! view)
    (mut-set! result (sql-insert-select-result state))))

(export-c (mvcc_update_new [plan : (Ref SqlWriteIndexes)]) -> (Box SqlUpdate)
  (box-new (sql-update-new plan)))

(export-c (mvcc_update_drop [s : (Box SqlUpdate)]) -> Unit
  (void))

(export-c (mvcc_update_done [s : (Mut SqlUpdate)] [view : (Mut SqlWriteView)]) -> i64
  (sql-update-release! s)
  (sql-write-view-clear! view)
  (sql-update-changes s))

(export-c (mvcc_update_table [plan : (Ref SqlWriteIndexes)] [tx : (Mut TxState)]
                              [lo : i64] [hi : i64] [point : bool]) -> (Box SqlUpdate)
  (box-new (sql-update-table! plan tx lo hi point)))

(export-c (mvcc_update_index [plan : (Ref SqlWriteIndexes)] [tx : (Mut TxState)]
                              [slot : u64] [point : bool] [tag : i32]
                              [ai : i64] [a : (Ref (Slice u8 n))] [n : u64]
                              [bi : i64] [b : (Ref (Slice u8 m))] [m : u64]) -> (Box SqlUpdate)
  (box-new (sql-update-index! plan tx slot point tag ai a n bi b m)))

(export-c (mvcc_update_next [s : (Mut SqlUpdate)] [plan : (Ref SqlWriteIndexes)] [tx : (Mut TxState)]
                             [targets : (Ref SqlWriteTargets)] [expr : (Ref SqlWriteExpr)] [integer : bool]
                             [view : (Mut SqlWriteView)] [column : (Mut u64)] [tag : (Mut i32)]
                             [flag : (Ptr u8)]) -> i32
  (handle (sql-update-next! s plan tx targets expr integer view column tag)
    [(WriteInterrupted) (sqlite-interrupted? flag)]))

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
(export-c (mvcc_definition_create [e : (Ref DbEngine)] [x : (Ref SqlDefinition)]) -> i32
  (with-view ([slot x -> slot] [source x -> sql])
    (let ([schema (schema-contents source)]) (db-engine-create-table e slot schema))))
(export-c (mvcc_definition_delete [e : (Ref DbEngine)] [x : (Ref SqlDefinition)]) -> i32
  (with-view ([slot x -> slot]) (if (db-engine-drop-table e slot) 1 0)))
(export-c (mvcc_definition_stage_create [e : (Ref DbEngine)] [tx : (Mut TxState)]
                                        [x : (Ref SqlDefinition)]) -> i32
  (with-view ([slot x -> slot] [source x -> sql])
    (let ([schema (schema-contents source)]) (tx-stage-create-table! e tx slot schema))))
(export-c (mvcc_definition_stage_delete [tx : (Mut TxState)] [x : (Ref SqlDefinition)]) -> i32
  (with-view ([slot x -> slot]) (if (tx-stage-drop-table! tx slot) 1 0)))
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

(export-c (mvcc_table_has_trigger [t : (Ref SqlTable)] [d : (Ref SqlDefinitions)] [ev : i32]) -> bool
  (sql-table-has-trigger? t d ev))
(export-c (mvcc_table_triggers [out : (Mut SqlDefinitions)] [t : (Ref SqlTable)]
                               [d : (Ref SqlDefinitions)] [timing : i32] [ev : i32]
                               [mask : u64]) -> Unit
  (sql-table-triggers! out t d timing ev mask))

(import-c (mvcc_trigger_when [env : (Ptr u8)] [scope : (Ptr u8)]
                             [expr : (Mut SqlExpr)] [pass : (Mut bool)]) -> i32)
(import-c (mvcc_trigger_statement [env : (Ptr u8)] [scope : (Ptr u8)]
                                  [stmt : (Mut SqlStatement)]) -> i32)
(import-c (mvcc_trigger_syntax [env : (Ptr u8)] [tr : (Ref SqlDefinition)] [condition : bool]
                               [message : (Ref (Slice u8 n))] [n : u64]) -> i32)

(export-c (mvcc_run_triggers [matched : (Box SqlDefinitions)] [env : (Ptr u8)] [scope : (Ptr u8)]) -> i32
  (let-view ([defs (box-deref matched)])
    (handle
      (sql-run-triggers! defs)
      [(TriggerWhen expr pass) (mvcc_trigger_when env scope expr pass)]
      [(TriggerStatement stmt) (mvcc_trigger_statement env scope stmt)]
      [(TriggerSyntax tr condition message n) (mvcc_trigger_syntax env tr condition message n)])))

(export-c (mvcc_plan_bind [p : (Mut SqlPlan)] [id : i32] [t : (Ref SqlTable)]) -> bool
  (sql-compile-source! p id t))

(export-c (mvcc_plan_bind_clustered [p : (Mut SqlPlan)] [cid : i32]) -> Unit
  (sql-plan-clustered! p cid))

(export-c (mvcc_write_bind_table [out : (Mut BvTableMeta)] [t : (Ref SqlTable)]) -> bool
  (sql-bind-fields! out t))

(export-c (mvcc_write_bind_clustered [out : (Mut BvTableMeta)] [cid : i32]) -> Unit
  (sql-bind-clustered! out cid))

(export-c (mvcc_aggregate_bind [out : (Mut SqlAggregates)] [t : (Ref SqlTable)]) -> Unit
  (sql-bind-aggregate! out t))

(export-c (mvcc_batch_defaults [out : (Mut SqlWriteBatch)] [slot : u64] [t : (Ref SqlTable)]) -> bool
  (sql-bind-batch! out slot t))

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

(export-c (mvcc_upsert_next_pk [hits : (Ref SqlWriteConflicts)] [t : (Ref SqlTable)]
                               [clauses : (Ref (Slice SqlUpsert count))] [count : u64]
                               [which : (Mut u64)] [cursor : (Mut u64)]
                               [id : (Mut i64)] [out_pk : (Mut Bytes)]) -> bool
  (sql-upsert-next-pk! hits t clauses count which cursor id out_pk))

;; Each pending definition is consumed once, by put or free. An index
;; borrowed from the catalog lives until that schema snapshot is released.
(export-c (mvcc_schema_index_parse [sql : (Ref (Slice u8 n))] [n : u64]
                                    [err : (Mut (Slice u8 cap))] [cap : u64]) -> (Box SqlIndex)
  (box-new (sql-index-parse sql n err cap)))
(export-c (mvcc_schema_index_bind [x : (Mut SqlIndex)] [t : (Ref SqlTable)]
                                   [err : (Mut (Slice u8 cap))] [cap : u64]) -> i32
  (if (sql-index-bind! x t err cap) 0 1))
(export-c (mvcc_schema_index_free [x : (Box SqlIndex)]) -> Unit (void))
(export-c (mvcc_add_source [t : (Ref SqlTable)] [column : (Ref (Slice u8 n))] [n : u64]
                           [out : (Mut Bytes)]) -> bool
  (sql-add-source! t column n out))
(export-c (mvcc_add_check [tx : (Mut TxState)] [tid : u32] [old : (Ref SqlTable)]
                          [t : (Ref SqlTable)] [err : (Mut Bytes)]) -> i32
  (sql-add-check! tx tid old t err))

(export-c (mvcc_alter_dependencies [eng : (Ref DbEngine)] [tx : (Mut TxState)]
                                   [old : (Ref SqlTable)] [t : (Ref SqlTable)] [tid : u32] [ci : i32]
                                   [from-indexes : (Ref SqlIndexes)] [from-triggers : (Ref SqlDefinitions)]
                                   [indexes : (Mut SqlIndexes)] [triggers : (Mut SqlDefinitions)]
                                   [registry : (Ref SqlCollations)]
                                   [err : (Mut (Slice u8 cap))] [cap : u64] [flag : (Ptr u8)]) -> i32
  (handle (sql-alter-dependencies! eng tx old t tid ci from-indexes from-triggers indexes triggers registry err cap)
    [(SqlCollate a ao an b bo bn coll) (custom-collate a ao an b bo bn coll)]
    [(WriteInterrupted) (sqlite-interrupted? flag)]))

(export-c (mvcc_ddl_create [eng : (Ref DbEngine)] [tx : (Mut TxState)]
                           [t : (Ref SqlTable)] [indexes : (Mut SqlIndexes)]) -> i32
  (sql-ddl-create! eng tx t indexes))
(export-c (mvcc_ddl_update [tx : (Mut TxState)] [tid : u32] [t : (Ref SqlTable)]) -> bool
  (sql-ddl-update! tx tid t))
(export-c (mvcc_ddl_drop [tx : (Mut TxState)] [t : (Ref SqlTable)]
                         [indexes : (Mut SqlIndexes)] [triggers : (Mut SqlDefinitions)]
                         [sequence : i32]) -> bool
  (sql-ddl-drop! tx t indexes triggers sequence))
(export-c (mvcc_ddl_drop_index [tx : (Mut TxState)] [d : (Mut SqlIndexes)] [im : (Ref SqlIndex)]) -> bool
  (sql-ddl-drop-index! tx d im))
(export-c (mvcc_ddl_drop_table_indexes [tx : (Mut TxState)] [t : (Ref SqlTable)]
                                       [indexes : (Mut SqlIndexes)]) -> bool
  (sql-ddl-drop-table-indexes! tx t indexes))
(export-c (mvcc_ddl_rebuild_autoindexes [eng : (Ref DbEngine)] [tx : (Mut TxState)] [tid : u32]
                                        [t : (Ref SqlTable)] [indexes : (Mut SqlIndexes)]
                                        [registry : (Ref SqlCollations)] [flag : (Ptr u8)]) -> i32
  (handle (sql-ddl-rebuild-autoindexes! eng tx tid t indexes registry)
    [(SqlCollate a ao an b bo bn coll) (custom-collate a ao an b bo bn coll)]
    [(WriteInterrupted) (sqlite-interrupted? flag)]))
(export-c (mvcc_ddl_put_definition [eng : (Ref DbEngine)] [tx : (Mut TxState)]
                                   [d : (Mut SqlDefinitions)] [x : (Box SqlDefinition)]) -> i32
  (sql-ddl-put-definition! eng tx d (box-unbox x)))
(export-c (mvcc_ddl_drop_definition [tx : (Mut TxState)] [d : (Mut SqlDefinitions)]
                                    [x : (Ref SqlDefinition)]) -> bool
  (sql-ddl-drop-definition! tx d x))

(export-c (mvcc_schema_lossless [t : (Ref SqlTable)] [im : (Ref SqlIndex)] [k : i32]) -> bool
  (sql-schema-lossless? t im k))
(export-c (mvcc_schema_covers [t : (Ref SqlTable)] [im : (Ref SqlIndex)] [mask : u64]) -> bool
  (sql-schema-covers? t im mask))
(export-c (mvcc_schema_plan [p : (Mut SqlPlan)] [t : (Ref SqlTable)] [im : (Ref SqlIndex)]) -> bool
  (sql-schema-plan! p t im))
(export-c (mvcc_schema_populate [eng : (Ref DbEngine)] [tx : (Mut TxState)] [tid : u32]
                                [t : (Ref SqlTable)] [im : (Mut SqlIndex)]
                                [registry : (Ref SqlCollations)] [flag : (Ptr u8)]) -> i32
  (handle (sql-schema-populate! eng tx tid t im registry)
    [(SqlCollate a ao an b bo bn coll) (custom-collate a ao an b bo bn coll)]
    [(WriteInterrupted) (sqlite-interrupted? flag)]))
(export-c (mvcc_schema_check_drop [tx : (Mut TxState)] [tid : u32]
                                  [child : (Ref SqlTable)] [parent : (Ref SqlTable)]
                                  [explicit-tx : bool] [defer-all : bool]
                                  [deferred : (Mut bool)] [flag : (Ptr u8)]) -> i32
  (handle (sql-schema-check-drop! tx tid child parent explicit-tx defer-all deferred)
    [(WriteInterrupted) (sqlite-interrupted? flag)]))
(export-c (mvcc_schema_bind_batch [rows : (Mut SqlWriteBatch)] [tid : u32]
                                  [t : (Ref SqlTable)] [indexes : (Ref SqlIndexes)]) -> bool
  (sql-schema-bind-batch! rows tid t indexes))
(export-c (mvcc_schema_copy [eng : (Ref DbEngine)] [tx : (Mut TxState)] [old : u32] [tid : u32]
                            [t : (Ref SqlTable)] [indexes : (Ref SqlIndexes)]) -> i32
  (sql-schema-copy! eng tx old tid t indexes))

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
(export-c (mvcc_table_clustered_idx [d : (Ref SqlIndexes)] [t : (Ref SqlTable)]) -> i32
  (sql-table-clustered-idx d t))
(export-c (mvcc_unique_pk_columns [t : (Ref SqlTable)] [dst : (Mut (Slice u8 cap))] [cap : u64]) -> Unit
  (sql-unique-pk-columns! t dst cap))
(export-c (mvcc_autoindexes [d : (Mut SqlIndexes)] [t : (Ref SqlTable)] [eng : (Ref DbEngine)]
                             [id : u32]) -> Unit
  (ignore
    (handle (sql-index-autos! d t #f)
      [(AutoIndex name legacy pk) (db-engine-create-index eng id name)]
      [(LegacyChoice old next) #f])))
(export-c (mvcc_autoindexes_stage [d : (Mut SqlIndexes)] [t : (Ref SqlTable)] [eng : (Ref DbEngine)]
                                   [tx : (Mut TxState)] [id : u32]) -> Unit
  (ignore
    (let ([empty (bytes-empty)]
          [without (!= (field (field t layout) without-rowid) 0)])
      (handle (sql-index-autos! d t #f)
        [(AutoIndex name legacy pk)
         (cond
           [(and without pk) (tx-stage-create-clustered-index! eng tx id name empty)]
           [without (tx-stage-create-index-flags! eng tx id (COW_IDX_FLAG_WITHOUT_ROWID_SEC) name empty)]
           [else (tx-stage-create-index! eng tx id name empty)])]
        [(LegacyChoice old next) #f]))))
(export-c (mvcc_autoindexes_reopen [d : (Mut SqlIndexes)] [t : (Ref SqlTable)]
                                    [eng : (Ref DbEngine)] [tid : u32]) -> Unit
  (let ([reader (sql-reopen eng)]) (sql-reopen-autos! reader eng tid t d)))

(export-c (mvcc_reopen [eng : (Ref DbEngine)]) -> (Box SqlReopen)
  (box-new (sql-reopen eng)))
(export-c (mvcc_reopen_enum [r : (Mut SqlReopen)] [out : (Mut Bytes)]) -> bool
  (sql-reopen-enum! r out))

(export-c (mvcc_reopen_enums [r : (Mut SqlReopen)] [enums : (Mut SqlEnums)]) -> Unit
  (sql-reopen-enums! r enums))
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

(export-c (mvcc_column_collation [r : (Ref SqlCollations)] [t : (Ref SqlTable)] [ci : i32]) -> u8
  (sql-column-collation r t ci))

(export-c (mvcc_missing_collation [r : (Ref SqlCollations)] [t : (Ref SqlTable)] [start : i32]) -> i32
  (sql-missing-collation r t start))

;; The ABI lends the address of a nullable owning root. No arena references escape.
(export-c (mvcc_clear_expression [out : (Mut (OptionalBox SqlExpr))]) -> Unit
  (mut-set! out (box-empty #:types (SqlExpr))))

(export-c (mvcc_prepare_select [a : (Mut SqlAstArena)] [sql : (Ref (Slice u8 n))] [n : u64]
                                  [err : (Mut (Slice u8 cap))] [cap : u64]
                                  [out : (Mut (OptionalBox SqlSelect))]) -> Unit
  (mut-set! out (sql-prepare-select! a sql n err cap)))

(export-c (mvcc_clear_select [out : (Mut (OptionalBox SqlSelect))]) -> Unit
  (mut-set! out (box-empty #:types (SqlSelect))))

(export-c (mvcc_prepare_table [sql : (Ref (Slice u8 n))] [n : u64]
                              [err : (Mut (Slice u8 cap))] [cap : u64]
                              [out : (Mut (OptionalBox SqlTable))]) -> Unit
  (mut-set! out (sql-prepare-table! sql n err cap)))

(export-c (mvcc_clear_statement [out : (Mut (OptionalBox SqlStatement))]) -> Unit
  (mut-set! out (box-empty #:types (SqlStatement))))


;; The input cells may borrow storage from a pinned page or a statement.
;; Each output slot starts as SQL NULL and receives an owned result.
(export-c (mvcc_value_int [v : (Ref SqlResultCell)]) -> i64 (sql-cell-integer v))
(export-c (mvcc_value_real [v : (Ref SqlResultCell)]) -> f64 (sql-cell-real v))
(export-c (mvcc_value_truth [v : (Ref SqlResultCell)]) -> i32 (if (sql-truthy? v) 1 0))

(export-c (mvcc_eval_unary [op : i32] [v : (Ref SqlResultCell)] [out : (Mut SqlResultCell)]) -> Unit
  (mut-set! out (sql-unary op v)))

(export-c (mvcc_eval_cast [aff : u8] [v : (Ref SqlResultCell)] [out : (Mut SqlResultCell)]) -> Unit
  (mut-set! out (sql-cast aff v)))

(export-c (mvcc_value_copy [tag : i32] [subtype : u8] [s : (Ref (Slice u8 n))] [n : u64]
                           [out : (Mut SqlResultCell)]) -> Unit
  (mut-set! out (sql-result-copy tag subtype s n)))

(export-c (mvcc_value_clear [v : (Mut SqlResultCell)]) -> Unit
  (mut-set! v (sql-null-cell)))

(export-c (mvcc_value_length [v : (Ref SqlResultCell)]) -> i64 (sql-cell-length v))

(export-c (mvcc_eval_concat [a : (Ref SqlResultCell)] [b : (Ref SqlResultCell)]
                            [limit : u64] [out : (Mut SqlResultCell)]) -> bool
  (sql-concat! a b limit out))

(export-c (mvcc_eval_match [s : (Ref SqlResultCell)] [p : (Ref SqlResultCell)]
                           [esc : (Ref SqlResultCell)] [has-escape : bool]
                           [glob : bool] [negated : bool]) -> i32
  (sql-match s p esc has-escape glob negated))

(export-c (mvcc_eval_logical [disjunction : bool] [last : bool] [left-null : bool]
                             [v : (Ref SqlResultCell)]) -> i32
  (sql-logical disjunction last left-null v))

(export-c (mvcc_eval_arithmetic [op : i32] [a : (Ref SqlResultCell)] [b : (Ref SqlResultCell)]
                                [out : (Mut SqlResultCell)]) -> Unit
  (mut-set! out (sql-arithmetic op a b)))

(export-c (mvcc_eval_builtin [id : u32] [name : (Ref CString)]
                             [args : (Ref (Slice SqlResultCell n))] [n : u64]
                             [coll : u8] [limit : u64] [out : (Mut SqlResultCell)]) -> i32
  (handle (sql-builtin! id name args n coll limit out)
    [(ScalarCompare a b c)
     (let-view ([(x nx) (sql-cell-bytes a)] [(y ny) (sql-cell-bytes b)])
       (mvcc_custom_collate x nx y ny c))]))

(export-c (mvcc_eval_round [x : (Ref SqlResultCell)] [digits : (Ref SqlResultCell)]
                           [has : bool] [out : (Mut SqlResultCell)]) -> Unit
  (mut-set! out (sql-rounded x digits has)))

;; Compiled Bedrock Aggregates (`sqlite/funcs.rkt`)
(define-union AggBox
  (ABCount       [st : agg-count-state])
  (ABCountStar   [st : agg-count-star-state])
  (ABSum         [st : agg-sum-state])
  (ABTotal       [st : agg-total-state])
  (ABAvg         [st : agg-avg-state])
  (ABMin         [st : agg-min-state])
  (ABMax         [st : agg-max-state])
  (ABGroupConcat [st : agg-group-concat-state]))

(export-c (mvcc_agg_new [agg_id : u32]) -> (Box AggBox)
  (box-new
    (cond
      [(= agg_id 1) (ABCount (agg-count-init))]
      [(= agg_id 2) (ABCountStar (agg-count-star-init))]
      [(= agg_id 3) (ABSum (agg-sum-init))]
      [(= agg_id 4) (ABTotal (agg-total-init))]
      [(= agg_id 5) (ABAvg (agg-avg-init))]
      [(= agg_id 6) (ABMin (agg-min-init))]
      [(= agg_id 7) (ABMax (agg-max-init))]
      [else         (ABGroupConcat (agg-group-concat-init))])))

(export-c (mvcc_agg_free [agg : (Box AggBox)]) -> Unit
  (void))

(export-c (mvcc_agg_step [agg : (Mut AggBox)]
                         [has_arg2 : i32]
                         [t0 : i32] [i0 : i64] [f0 : f64]
                         [b0 : (Ref (Slice u8 l0))] [l0 : u64]
                         [t1 : i32] [i1 : i64] [f1 : f64]
                         [b1 : (Ref (Slice u8 l1))] [l1 : u64]) -> Unit
  (let ([v0 (sqlval-from-slice t0 i0 f0 b0 l0)]
        [v1 (sqlval-from-slice t1 i1 f1 b1 l1)])
    (match agg
      [(ABCount st)       (agg-count-step st v0)]
      [(ABCountStar st)   (agg-count-star-step st)]
      [(ABSum st)         (agg-sum-step st v0)]
      [(ABTotal st)       (agg-total-step st v0)]
      [(ABAvg st)         (agg-avg-step st v0)]
      [(ABMin st)         (agg-min-step st v0)]
      [(ABMax st)         (agg-max-step st v0)]
      [(ABGroupConcat st)
       (if (!= has_arg2 0)
           (agg-group-concat-step st v0 v1)
           (agg-group-concat-default-step st v0))])))

(export-c (mvcc_agg_final [agg : (Ref AggBox)]
                          [out_tag : (Mut i32)]
                          [out_ival : (Mut i64)]
                          [out_fval : (Mut f64)]
                          [out_buf : (Mut (Slice u8 cap))]
                          [cap : u64]
                          [out_len : (Mut u64)]) -> i32
  (let ([res
         (match agg
           [(ABCount st)       (agg-count-final st)]
           [(ABCountStar st)   (agg-count-star-final st)]
           [(ABSum st)         (agg-sum-final st)]
           [(ABTotal st)       (agg-total-final st)]
           [(ABAvg st)         (agg-avg-final st)]
           [(ABMin st)         (agg-min-final st)]
           [(ABMax st)         (agg-max-final st)]
           [(ABGroupConcat st) (agg-group-concat-final st)])])
    (sqlval-write-out res out_tag out_ival out_fval out_buf cap out_len)))

;; ============================================================================
;; 6. Algebraic Query Plan Rewriter (`sqlite/rewrite.rkt`)
;; ============================================================================

;; Decides whether a filter predicate referencing `pred_tbl` can be pushed down
;; below an inner join of `(t1, t2)` by running Bedrock's `optimize-plan-fixpoint`.
;; Returns: 1 = push to left (t1), 2 = push to right (t2), 0 = keep above join.
(export-c (mvcc_rewrite_check_pushdown [t1 : u32] [t2 : u32] [pred_tbl : u32]) -> i32
  (let* ([plan (RPFilter (CPJoin (SNScan t1) (SNScan t2) (APTrue))
                         (PPAtom (APColEqConst pred_tbl 0 1)))]
         [opt  (optimize-plan-fixpoint plan)])
    (match opt
      [(RPCore core)
       (match core
         [(CPJoin left right _)
          (let ([l-pushed (match left  [(SNFilter _ _) #t] [_ #f])]
                [r-pushed (match right [(SNFilter _ _) #t] [_ #f])])
            (cond
              [l-pushed 1]
              [r-pushed 2]
              [else     0]))]
         [_ 0])]
      [_ 0])))

;; Collapses nested LIMITs via Bedrock's `optimize-plan-fixpoint`.
;; Returns: 0 if empty (limit 0), 1 with collapsed limit in `*out_lim`.
(export-c (mvcc_rewrite_collapse_limit [inner_lim : u64]
                                       [outer_lim : u64]
                                       [out_lim : (Mut u64)]) -> i32
  (let ([opt (optimize-plan-fixpoint (RPLimit2 (CPScan 0) inner_lim outer_lim))])
    (match opt
      [(RPEmpty)
       (mut-set! out_lim 0)
       0]
      [(RPLimit _ lim)
       (mut-set! out_lim lim)
       1]
      [_
       (mut-set! out_lim outer_lim)
       1])))

;; ============================================================================
;; 7. Compile-Time Grammar (`sqlite/grammar.rkt`) & Masked / Yielding VDBE (`sqlite/vm.rkt`)
;; ============================================================================

;; Lexes a SQL byte slice using Bedrock's compile-time keyword trie + lexer (`#lang db/grammar`).
(export-c (mvcc_grammar_lex_count [src : (Ref (Slice u8 n))] [n : u64]) -> u64
  (sql-lex-count src n))

;; Parses & evaluates a constant SQL expression inside a per-statement arena (`with-arena`).
;; Returns 0 on success (result in `*out_val`), -1 on `ParseErr`.
(export-c (mvcc_grammar_eval_const [src : (Ref (Slice u8 n))]
                                   [n : u64]
                                   [out_val : (Mut i64)]) -> i32
  (handle
    (let ([v (sql-parse-and-eval-const src n)])
      (mut-set! out_val v)
      0)
    [(ParseErr) -1]))

;; Runs a verified 64-register Z3-masked VDBE arithmetic sum-1..n loop (`#lang db/vm`).
(export-c (mvcc_vdbe_sum_1_to_n [n : u64]) -> i64
  (if (= n 0)
      0
      (let ([prog (array-make
                    (vdbe-inst-int 0 0)              ; r0 = acc = 0
                    (vdbe-inst-int 1 1)              ; r1 = i = 1
                    (vdbe-inst-int 2 1)              ; r2 = 1
                    (vdbe-inst-int 3 (+ (zext i64 n) 1)) ; r3 = n+1
                    (SqlVdbe-Inst OP_ADD 0 0 1)      ; 4: acc += i
                    (SqlVdbe-Inst OP_ADD 1 1 2)      ; 5: i += 1
                    (SqlVdbe-Inst OP_LT  4 1 3)      ; 6: r4 = (i < n+1)
                    (SqlVdbe-Inst OP_IF  4 4 0)      ; 7: if r4 goto 4
                    (SqlVdbe-Inst OP_HALT 0 0 0))])  ; 8: halt r0
        (let-view ([ps (array-slice prog)])
          (handle
            (let ([res (vdbe-exec-verified-os ps 9)])
              (vdbe-to-i64 res))
            [(VmErr) -1])))))

;; Runs Bedrock's cooperative yielding `SqlYieldVdbe` (`#:effects (Suspend)` with
;; `#:yield-interval 16`), invoking `bedrock_suspend_yield()` (and any thread-local
;; yield hook installed via `bedrock_set_yield_hook`) every 16 VM opcodes!
(define-fn (vdbe-yield-sum-1-to-n [n : u64]) -> i64
  (if (= n 0)
      0
      (let ([prog (array-make
                    (yvdbe-inst-int 0 0)                  ; 0: r0 = acc = 0
                    (yvdbe-inst-int 1 1)                  ; 1: r1 = i = 1
                    (yvdbe-inst-int 2 1)                  ; 2: r2 = 1
                    (yvdbe-inst-int 3 (+ (zext i64 n) 1)) ; 3: r3 = n+1
                    (SqlYieldVdbe-Inst YOP_ADD 0 0 1)     ; 4: acc += i
                    (SqlYieldVdbe-Inst YOP_ADD 1 1 2)     ; 5: i += 1
                    (SqlYieldVdbe-Inst YOP_LT  4 1 3)     ; 6: r4 = (i < n+1)
                    (SqlYieldVdbe-Inst YOP_IF  4 4 0)     ; 7: if r4 goto 4
                    (SqlYieldVdbe-Inst YOP_HALT 0 0 0))]  ; 8: halt r0
            [out  (YieldOut -1)])
        (let-view ([ps (array-slice prog)])
          (handle
            (handle
              (let ([_ok (verify-SqlYieldVdbe ps 9)])
                (let ([res (handle
                             (run-SqlYieldVdbe ps 9)
                             [(Track _k) (void)])])
                  (set-field! out val (vdbe-to-i64 res))))
              [(VmErr) (set-field! out val -1)])
            [(Suspend) (void)]))
        (field out val))))

(export-c (mvcc_vdbe_yield_sum_1_to_n [n : u64]) -> i64
  (vdbe-yield-sum-1-to-n n))

;; ============================================================================
;; 8. Bedrock Native Volcano Pull-Based Streaming Engine (`sqlite/volcano.rkt`)
;; ============================================================================

(define-struct BvStepOut #:layout c
  [err_code       : i32]
  [fullscan_steps : u64]
  [sort_count     : u64]
  [live_buf_rows  : u64]
  [peak_buf_rows  : u64]
  [rowid          : i64]
  [has_rowid      : i32]
  [values_ptr     : (Ptr Val)])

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

(export-c (mvcc_plan_resolve [p : (Mut SqlPlan)] [depth : i32] [col : i32] [split : i32]
                             [agg : bool] [cols : (Ref (Slice i32 n))] [n : u64]) -> bool
  (sql-plan-resolve! p depth col split agg cols n))

(export-c (mvcc_plan_expr [p : (Mut SqlPlan)] [group : u8]) -> bool
  (sql-plan-expr! p group))

(export-c (mvcc_plan_order_col [p : (Mut SqlPlan)] [i : i32] [cols : (Ref (Slice i32 n))] [n : u64]) -> bool
  (sql-plan-order-col! p i cols n))

(export-c (mvcc_plan_retry [p : (Mut SqlPlan)]) -> Unit
  (sql-plan-retry! p))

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

(export-c (mvcc_plan_point [p : (Mut SqlPlan)] [pk : i64] [mask : u64]) -> bool
  (sql-plan-point! p pk mask))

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

(export-c (mvcc_plan_loose [p : (Mut SqlPlan)] [col : i32] [aff : u8] [desc : bool]
                           [lossless : bool]) -> bool
  (sql-plan-loose! p col aff desc lossless))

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

(export-c (mvcc_scan_order [sources : (Ref (Slice SqlPlanSource m))] [m : u64]
                           [tm : (Ref SqlTable)] [label : (Ref CString)]
                           [r : (Ref SqlCollations)] [projs : (Ref (Slice SqlProjected width))] [width : u64]
                           [order : (Ref (Slice SqlTerm n))] [n : u64] [direct : bool]
                           [previous : i32] [out : (Mut SqlScanOrder)]) -> bool
  (handle (sql-scan-order! tm label r projs width order n direct previous out)
    [(ScanShadow source e) (sql-source-shadows? sources m source e)]))

(export-c (mvcc_scan_join [ctx : (Ptr u8)] [p : (Ref SqlPredicates)]
                          [indexes : (Ref SqlIndexes)] [tm : (Ref SqlTable)]
                          [order : (Ref SqlScanOrder)] [preds : i32] [disabled : bool] [forced : bool]
                          [name : (Ref (Slice u8 n))] [n : u64]) -> i32
  (handle (sql-scan-join p indexes tm order preds disabled forced name n)
    [(PredicateId pred) pred]
    [(PlanHoisted child) (mvcc_index_hoisted ctx child)]
    [(SourceOuterType child operand) (mvcc_index_outer ctx child operand)]
    [(BoundValue child aff slab cell) (mvcc_bound_value ctx child aff slab cell)]))

(export-c (mvcc_ordered_candidate [c : (Ref SqlCore)] [order : i32]
                                  [limit : (Ref (OptionalBox SqlExpr))]
                                  [offset : (Ref (OptionalBox SqlExpr))]) -> bool
  (sql-ordered-candidate? c order limit offset))

(export-c (mvcc_projection_mask [env : (Ptr u8)] [tm : (Ref SqlTable)] [label : (Ref CString)]
                                [projs : (Ref (Slice SqlProjected n))] [n : u64]) -> u64
  (handle (sql-projection-mask tm label projs n)
    [(PlanHoisted child) (mvcc_plan_hoisted env child)]))

(import-c (mvcc_ordered_limits [ctx : (Ptr u8)] [target : (Ptr u8)]
                               [limit : (Mut i64)] [offset : (Mut i64)]) -> bool)
(import-c (mvcc_ordered_emit [ctx : (Ptr u8)] [target : (Ptr u8)] [path : (Ref SqlOrderedPlan)]
                             [low : (Ref SqlIndexKey)] [high : (Ref SqlIndexKey)]
                             [ids : (Ref (Slice i32 n))] [n : u64]) -> i32)

(export-c (mvcc_ordered [ctx : (Ptr u8)] [target : (Ptr u8)] [p : (Ref SqlPredicates)]
                       [tm : (Ref SqlTable)] [indexes : (Ref SqlIndexes)] [order : (Ref SqlScanOrder)]
                       [req : (Ref SqlOrderRequest)] [name : (Ref (Slice u8 n))] [n : u64]) -> i32
  (handle (sql-ordered! p tm indexes order req name n)
    [(PlanHoisted child) (mvcc_index_hoisted ctx child)]
    [(SourceOuterType child operand) (mvcc_index_outer ctx child operand)]
    [(BoundValue child aff slab cell) (mvcc_bound_value ctx child aff slab cell)]
    [(PrimaryInteger expr value) (mvcc_primary_integer ctx expr value)]
    [(PrimaryRows lo hi) (mvcc_primary_rows ctx lo hi)]
    [(TableRows) (mvcc_table_rows ctx)]
    [(ReadIndexSample im stats) (mvcc_index_sample ctx im stats)]
    [(IndexRows id lo hi) (mvcc_index_rows ctx id lo hi)]
    [(OrderedLimits limit offset) (mvcc_ordered_limits ctx target limit offset)]
    [(OrderedEmit path low high ids count) (mvcc_ordered_emit ctx target path low high ids count)]))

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

;; ============================================================================
;; Volcano Planner, Bound Projection & Stream Compiler (`sql-volcano-compile.rkt`)
;; ============================================================================

(export-c (mvcc_vp_select_route [udfs : (Ref (SqlFunctions NativeDefinition))]
                                [cores_p : (Ptr SqlCore)] [ncores : u64] [c : (Ref SqlCore)]
                                [order_p : (Ptr SqlTerm)] [on : u64]
                                [limited : bool] [offset : bool] [compound : bool]
                                [out : (Mut SqlPlanRoute)]) -> bool
  (let ([emp-t (vec-new #:types (SqlTerm))]
        [emp-c (vec-new #:types (SqlCore))])
    (let-view ([(os oln) (raw-or-empty-slice #:types (SqlTerm) order_p on emp-t)]
               [(cxs cn) (raw-or-empty-slice #:types (SqlCore) cores_p ncores emp-c)])
      (sql-volcano-select-route! udfs cxs cn c os oln limited offset compound out))))

(export-c (mvcc_vp_point_probe [c : (Ref SqlCore)] [tm : (Ref SqlTable)]) -> bool
  (sql-volcano-point-probe? c tm))

(export-c (mvcc_vp_emit_base [plan : (Mut SqlPlan)] [env : (Ref SqlBindEnv)]
                             [tm : (Ref SqlTable)] [tid : i32] [has_rich : bool]
                             [label_p : (Ptr u8)] [ll : u64]
                             [indexes_p : (Ptr SqlIndexes)] [im_p : (Ptr SqlIndex)]
                             [path : (Ref SqlBasePlan)]
                             [terms_p : (Ptr (OptionalBox SqlExpr))] [nt : u64]
                             [ids_p : (Ptr i32)] [nid : u64]
                             [out_is_range : (Mut bool)]) -> bool
  (let ([emp-u (vec-new #:types (u8))]
        [emp-e (vec-new #:types ((OptionalBox SqlExpr)))]
        [emp-i (vec-new #:types (i32))]
        [emp-p (vec-new #:types (SqlResultCell))]
        [def-ix (sql-schema-indexes-new)]
        [def-im (sql-index-empty)]
        [def-c (sql-collations)]
        [def-e (sql-enums-new)]
        [udfs (field env udfs)]
        [has-ix (not (unsafe (ptr-null? indexes_p)))]
        [has-im (not (unsafe (ptr-null? im_p)))]
        [has-enums (not (unsafe (ptr-null? (field env enums))))])
    (let-view ([(lbl ln) (raw-or-empty-slice #:types (u8) label_p ll emp-u)]
               [ixs (raw-or-default-ref #:types (SqlIndexes) indexes_p def-ix)]
               [im (raw-or-default-ref #:types (SqlIndex) im_p def-im)]
               [(ts m-t) (raw-or-empty-slice #:types ((OptionalBox SqlExpr)) terms_p nt emp-e)]
               [(is m-i) (raw-or-empty-slice #:types (i32) ids_p nid emp-i)]
               [(pars m-par) (raw-or-empty-slice #:types (SqlResultCell) (field env params) (field env nparams) emp-p)]
               [colls (raw-or-default-ref #:types (SqlCollations) (field env colls) def-c)]
               [enums (raw-or-default-ref #:types (SqlEnums) (field env enums) def-e)])
      (handle
        (sql-volcano-emit-base-node! plan tm tid has_rich lbl ln ixs has-ix im has-im path
                                     ts m-t is m-i pars m-par colls enums has-enums out_is_range)
        [(PlanHasUdf name n argc) (bind-env-has-udf udfs name n argc)]))))

(export-c (mvcc_vp_emit_ordered [plan : (Mut SqlPlan)] [env : (Ref SqlBindEnv)]
                                [tm : (Ref SqlTable)] [tid : i32] [has_rich : bool]
                                [label_p : (Ptr u8)] [ll : u64]
                                [clustered_idx : i32]
                                [im_p : (Ptr SqlIndex)]
                                [path : (Ref SqlOrderedPlan)]
                                [low : (Ref SqlIndexKey)] [high : (Ref SqlIndexKey)]
                                [terms_p : (Ptr (OptionalBox SqlExpr))] [nt : u64]
                                [ids_p : (Ptr i32)] [nid : u64]
                                [has_proj : bool]
                                [projs_p : (Ptr SqlProjected)] [npr : u64]
                                [direct_p : (Ptr i32)] [ndir : u64]) -> bool
  (let ([emp-u (vec-new #:types (u8))]
        [emp-e (vec-new #:types ((OptionalBox SqlExpr)))]
        [emp-i (vec-new #:types (i32))]
        [emp-pr (vec-new #:types (SqlProjected))]
        [emp-p (vec-new #:types (SqlResultCell))]
        [def-im (sql-index-empty)]
        [def-c (sql-collations)]
        [def-e (sql-enums-new)]
        [udfs (field env udfs)]
        [has-im (not (unsafe (ptr-null? im_p)))]
        [has-enums (not (unsafe (ptr-null? (field env enums))))])
    (let-view ([(lbl ln) (raw-or-empty-slice #:types (u8) label_p ll emp-u)]
               [im (raw-or-default-ref #:types (SqlIndex) im_p def-im)]
               [(ts m-t) (raw-or-empty-slice #:types ((OptionalBox SqlExpr)) terms_p nt emp-e)]
               [(is m-i) (raw-or-empty-slice #:types (i32) ids_p nid emp-i)]
               [(prs m-pr) (raw-or-empty-slice #:types (SqlProjected) projs_p npr emp-pr)]
               [(dirs m-d) (raw-or-empty-slice #:types (i32) direct_p ndir emp-i)]
               [(pars m-par) (raw-or-empty-slice #:types (SqlResultCell) (field env params) (field env nparams) emp-p)]
               [colls (raw-or-default-ref #:types (SqlCollations) (field env colls) def-c)]
               [enums (raw-or-default-ref #:types (SqlEnums) (field env enums) def-e)])
      (handle
        (sql-volcano-emit-ordered-node! plan tm tid has_rich clustered_idx lbl ln im has-im path low high
                                        ts m-t is m-i has_proj prs m-pr dirs m-d
                                        pars m-par colls enums has-enums)
        [(PlanHasUdf name n argc) (bind-env-has-udf udfs name n argc)]))))

;; Checked projection owner (layout-identical `RawProjCol` <-> `ProjCol` / `SqlProjected`)
(define-struct RawProjCol #:layout c
  [expr : (Ptr SqlExpr)]
  [name : (Ptr u8)]
  [affinity : u8]
  [collation : u8])

(define-struct SqlBoundProj #:layout c
  [cols : (Vec RawProjCol)]
  [stars : (Vec SqlExpr)]
  [direct : (Vec i32)]
  [fallback : CString])

(define-struct RawPlanSource #:layout c
  [cols : (Ptr SqlResultColumn)]
  [width : u64]
  [schema : (Ptr SqlTable)]
  [alias : (Ptr u8)])

(define-fn (bridge-cstr-ptr [c : (Ref CString)]) -> (Ptr u8)
  (if (cstring-null? c)
      (unsafe (null-ptr u8))
      (let-view ([(s _n) (cstring-view c)]) (unsafe (slice-as-ptr s)))))

(define-fn (bridge-make-col-expr [tbl : CString] [col : CString]) -> SqlExpr
  (SqlExpr
    (vec-into-boxed-slice (vec-new #:types ((OptionalBox SqlExpr))))
    (vec-into-boxed-slice (vec-new #:types ((OptionalBox SqlExpr))))
    (vec-into-boxed-slice (vec-new #:types ((OptionalBox SqlExpr))))
    EXPR_COL #f (sql-null-cell) 0 tbl col 0 #f #f #f 0 0
    (box-empty #:types (SqlExpr)) (box-empty #:types (SqlExpr)) (box-empty #:types (SqlExpr))
    (box-empty #:types (SqlSelect)) (box-empty #:types (SqlWindow))
    (cstring-null) (ExprFacts 0 #f #f #f 0 0 0) 0 0 0 0 0 0 0 0 (sql-null-cell)))

(define-fn (bridge-empty-cols) -> SqlResultColumns #:inline always
  (SqlResultColumns (vec-into-boxed-slice (vec-new #:types (SqlResultColumn)))))

(define-fn (bridge-empty-rows) -> SqlResultRows #:inline always
  (SqlResultRows (vec-new #:types (SqlResultRow))))

(define-fn (bridge-bind-projection! [env : (Ptr u8)] [outer : (Ptr u8)]
                                    [sc_cols : (Ptr SqlResultColumn)] [nsc : u64] [has_rowid : bool]
                                    [items_p : (Ptr SqlItem)] [ni : u64]
                                    [require_expr : bool] [direct : bool] [diagnose : bool]
                                    [out_cols : (Mut (Ptr SqlProjected))] [out_n : (Mut i32)]
                                    [out_dir : (Mut (Ptr i32))]
                                    [out_handle : (Mut (OptionalBox SqlBoundProj))]) -> i32
  (let ([emp-c (vec-new #:types (SqlResultColumn))]
        [emp-i (vec-new #:types (SqlItem))])
    (var [n : i32 (trunc i32 ni)])
    (var [explicit : i32 0])
    (var [has-m : bool #f])
    (var [bad-item : i32 -1])
    (var [m : SqlProjection (sql-projection 0 0 #f)])
    (let-view ([(cs cn) (raw-or-empty-slice #:types (SqlResultColumn) sc_cols nsc emp-c)]
               [(is in) (raw-or-empty-slice #:types (SqlItem) items_p ni emp-i)])
      (let ([prc (sql-volcano-projection-plan! cs cn has_rowid is in require_expr direct
                                               n explicit has-m bad-item m)])
        (when (= prc 0) (return 0))
        (when (< prc 0)
          (unless diagnose (return 0))
          (if (= prc -1)
              (begin
                (var [msg : Bytes (bytes-lit "no such table: ")])
                (let ([bi-raw bad-item])
                  (when (>= bi-raw 0)
                    (let ([bi-u (zext u64 bi-raw)])
                      (when (< bi-u in)
                        (let-view ([bi (slice-at is bi-u)])
                          (with-view ([st bi -> star-tbl])
                            (unless (cstring-null? st)
                              (let-view ([(ss sn) (cstring-view st)]) (bytes-append-slice! msg ss sn)))))))))
                (let-view ([(ms mn) (bytes-slice msg)]) (mvcc_sel_cb_set_error env 1 (ddl-slice-ptr ms mn) mn)))
              (let ([msg (bytes-lit "too many columns in result set")])
                (let-view ([(ms mn) (bytes-slice msg)]) (mvcc_sel_cb_set_error env 18 (ddl-slice-ptr ms mn) mn))))
          (return -1))
        (let* ([nu (if (> n 0) (zext u64 n) 0)]
               [n-stars (if (> n explicit) (zext u64 (- n explicit)) 0)])
          (var [slots : (Vec SqlProjectionSlot) (vec-with-cap #:types (SqlProjectionSlot) nu)])
          (var [stars : (Vec SqlExpr) (vec-with-cap #:types (SqlExpr) n-stars)])
          (var [dir-v : (Vec i32) (vec-with-cap #:types (i32) (if direct nu 0))])
          (for-index ([i nu])
            (var [slot : SqlProjectionSlot (SqlProjectionSlot (trunc i32 i) -1 -1)])
            (when (and has-m (not (sql-projection-slot! m i slot)))
              (let ([msg (bytes-lit "invalid projection slot")])
                (let-view ([(ms mn) (bytes-slice msg)]) (mvcc_sel_cb_set_error env 11 (ddl-slice-ptr ms mn) mn)))
              (return -1))
            (vec-push! slots slot)
            (when direct (vec-push! dir-v (field slot direct)))
            (when (>= (field slot source) 0)
              (let ([si (zext u64 (field slot source))])
                (if (< si cn)
                    (let-view ([src (slice-at cs si)])
                      (with-view ([st src -> table] [sn src -> name])
                        (let ([tbl-c (cstring-clone st)]
                              [col-c (if (cstring-null? sn)
                                         (let ([eb (bytes-lit "")])
                                           (let-view ([(es en) (bytes-slice eb)]) (cstring-copy es en)))
                                         (cstring-clone sn))])
                          (vec-push! stars (bridge-make-col-expr tbl-c col-c)))))
                    (vec-push! stars (bridge-make-col-expr (cstring-null) (cstring-null)))))))
          (let ([fb (let ([cb (bytes-lit "column")]) (let-view ([(bs bn) (bytes-slice cb)]) (cstring-copy bs bn)))])
            (var [cols : (Vec RawProjCol) (vec-with-cap #:types (RawProjCol) nu)])
            (var [star-i : u64 0])
            (let-view ([(sls sln) (vec-slice slots)] [(sts stn) (vec-slice stars)])
              (for-index ([i sln])
                (let ([slot (slice-ref sls i)])
                  (if (>= (field slot source) 0)
                      (let ([si (zext u64 (field slot source))]
                            [st-idx star-i])
                        (if (and (< si cn) (< st-idx stn))
                            (let-view ([src (slice-at cs si)] [ce (slice-at sts st-idx)])
                              (let ([cep (unsafe (ref-as-ptr ce))]
                                    [nmp (with-view ([cc ce -> col]) (bridge-cstr-ptr cc))])
                                (vec-push! cols (RawProjCol cep nmp (field src affinity) (field src collation)))))
                            (vec-push! cols (RawProjCol (unsafe (null-ptr SqlExpr)) (bridge-cstr-ptr fb) 0 0)))
                        (set! star-i (+ star-i 1)))
                      (let ([ii (if (>= (field slot item) 0) (zext u64 (field slot item)) in)])
                        (if (< ii in)
                            (let-view ([it (slice-at is ii)])
                              (with-view ([ex it -> expr] [al it -> alias])
                                (let-view ([(es en) (optional-box-view ex)])
                                  (let* ([ep (if (> en 0) (unsafe (slice-as-ptr es)) (unsafe (null-ptr SqlExpr)))]
                                         [nmp (cond
                                                [(not (cstring-null? al)) (bridge-cstr-ptr al)]
                                                [(and (> en 0)
                                                      (let-view ([e0 (slice-at es 0)])
                                                        (and (= (field e0 kind) EXPR_COL)
                                                             (with-view ([ec e0 -> col]) (not (cstring-null? ec))))))
                                                 (let-view ([e0 (slice-at es 0)]) (with-view ([ec e0 -> col]) (bridge-cstr-ptr ec)))]
                                                [(and (> en 0)
                                                      (let-view ([e0 (slice-at es 0)])
                                                        (with-view ([rs e0 -> raw-sql]) (not (cstring-null? rs)))))
                                                 (let-view ([e0 (slice-at es 0)]) (with-view ([rs e0 -> raw-sql]) (bridge-cstr-ptr rs)))]
                                                [else (bridge-cstr-ptr fb)])])
                                    (var [aff : u8 0])
                                    (var [coll : u8 0])
                                    (when (> en 0)
                                      (let-view ([e0 (slice-at es 0)])
                                        (mvcc_sel_expr_meta outer
                                          #t (if (> cn 0) (unsafe (slice-as-ptr cs)) (unsafe (null-ptr SqlResultColumn)))
                                          (trunc i32 cn) has_rowid
                                          #f (unsafe (null-ptr SqlResultColumn)) 0 #f
                                          e0 aff coll)))
                                    (vec-push! cols (RawProjCol ep nmp aff coll))))))
                            (vec-push! cols (RawProjCol (unsafe (null-ptr SqlExpr)) (bridge-cstr-ptr fb) 0 0))))))))
            (let ([cp (let-view ([(xs xn) (vec-slice cols)])
                        (if (> xn 0) (unsafe (ptr-cast SqlProjected (slice-as-ptr xs))) (unsafe (null-ptr SqlProjected))))]
                  [dp (let-view ([(xs xn) (vec-slice dir-v)])
                        (if (and direct (> xn 0)) (unsafe (slice-as-ptr xs)) (unsafe (null-ptr i32))))])
              (mut-set! out_cols cp)
              (mut-set! out_n n)
              (mut-set! out_dir dp)
              (mut-set! out_handle (box-present (SqlBoundProj cols stars dir-v fb)))
              1)))))))

(export-c (mvcc_vp_bind_projection [env : (Ptr u8)] [outer : (Ptr u8)]
                                   [sc_cols : (Ptr SqlResultColumn)] [nsc : u64] [has_rowid : bool]
                                   [items_p : (Ptr SqlItem)] [ni : u64]
                                   [require_expr : bool] [direct : bool] [diagnose : bool]
                                   [out_cols : (Mut (Ptr SqlProjected))] [out_n : (Mut i32)]
                                   [out_dir : (Mut (Ptr i32))]
                                   [out_handle : (Mut (OptionalBox SqlBoundProj))]) -> i32
  (bridge-bind-projection! env outer sc_cols nsc has_rowid items_p ni require_expr direct diagnose
                           out_cols out_n out_dir out_handle))

(export-c (mvcc_vp_bound_proj_free [h : (Mut (OptionalBox SqlBoundProj))]) -> Unit
  (mut-set! h (box-empty #:types (SqlBoundProj))))

;; Thin callbacks from `sqlite/engine/scans.brk` for `mvcc_vp_compile_stream`
(import-c (mvcc_vp_cb_check_page_err [env : (Ptr u8)]) -> bool)
(import-c (mvcc_vp_cb_clear_err [env : (Ptr u8)]) -> Unit)
(import-c (mvcc_vp_cb_resolve_table [env : (Ptr u8)] [fi : (Ref SqlFrom)]
                                    [check_idx : bool] [allow_sc : bool]
                                    [out_tok : (Mut u64)] [out_tbl : (Mut (Ptr SqlTable))]
                                    [out_tid : (Mut i32)] [out_rich : (Mut bool)]
                                    [out_wor : (Mut bool)] [out_nc : (Mut i32)]) -> bool)
(import-c (mvcc_vp_cb_try_loose_skip [env : (Ptr u8)] [c : (Ref SqlCore)]
                                     [ord : (Ptr SqlTerm)] [on : i32]
                                     [limits : (Ref SqlPlanLimits)] [probe_only : bool]
                                     [out_tbl : (Mut (Ptr SqlTable))] [out_tid : (Mut i32)]
                                     [out_rich : (Mut bool)] [out_im : (Mut (Ptr SqlIndex))]
                                     [out_ci : (Mut i32)]) -> i32)
(import-c (mvcc_vp_cb_try_ordered_offset [env : (Ptr u8)] [plan : (Mut SqlPlan)]
                                         [c : (Ref SqlCore)] [ord : (Ptr SqlTerm)] [on : i32]
                                         [lim : (Ptr SqlExpr)] [off : (Ptr SqlExpr)]
                                         [limits : (Ref SqlPlanLimits)] [out_decl : (Mut bool)]) -> i32)
(import-c (mvcc_vp_cb_open_ordered [env : (Ptr u8)] [plan : (Mut SqlPlan)]
                                   [tm_tok : u64] [fi : (Ref SqlFrom)]
                                   [terms : (Ptr (OptionalBox SqlExpr))] [nt : i32]
                                   [keys : (Ref SqlScanOrder)] [col_mask : u64]
                                   [has_lim : bool] [offset : u64] [allow_skip : bool]
                                   [out_skip : (Mut bool)] [out_decl : (Mut bool)]) -> i32)
(import-c (mvcc_vp_cb_open_base [env : (Ptr u8)] [plan : (Mut SqlPlan)]
                                [tm_tok : u64] [fi : (Ref SqlFrom)]
                                [terms : (Ptr (OptionalBox SqlExpr))] [nt : i32]
                                [mask : u64] [try_off : u64]
                                [out_skip : (Mut bool)] [out_decl : (Mut bool)]
                                [out_rng : (Mut u64)]) -> i32)
(import-c (mvcc_vp_cb_exec_subq [env : (Ptr u8)] [subq : (Ptr SqlSelect)]
                                [core : (Ptr SqlCore)] [alias : (Ptr u8)]
                                [out_cols : (Mut SqlResultColumns)]
                                [out_rows : (Mut SqlResultRows)]) -> i32)
(import-c (mvcc_vp_cb_estimate_join_input [env : (Ptr u8)] [fi : (Ref SqlFrom)] [tm_tok : u64]
                                          [rcols : (Ptr SqlResultColumns)] [rrows : (Ptr SqlResultRows)]
                                          [terms : (Ptr (OptionalBox SqlExpr))] [nt : i32]
                                          [out : (Mut SqlJoinSource)]) -> i32)
(import-c (mvcc_vp_cb_est_table_rows [env : (Ptr u8)] [tm_tok : u64]) -> i64)
(import-c (mvcc_vp_cb_compound_width [env : (Ptr u8)] [s : (Ref SqlSelect)]
                                     [branch : u64] [src : u64]) -> i32)
(import-c (mvcc_vp_cb_join_scan_order [env : (Ptr u8)] [fi : (Ref SqlFrom)] [tm_tok : u64]
                                      [terms : (Ptr (OptionalBox SqlExpr))] [nt : i32]
                                      [keys : (Ref SqlScanOrder)]) -> i32)
(import-c (mvcc_vp_cb_join_find_index [env : (Ptr u8)] [fi : (Ref SqlFrom)] [tm_tok : u64]
                                      [sinfo : (Ptr RawPlanSource)] [nf : i32]
                                      [el : (Ref SqlExpr)] [er : (Ref SqlExpr)]
                                      [right_first : bool] [cost : bool]
                                      [out : (Mut SqlJoinLookup)]) -> i32)

(define-fn (bridge-vc-lookup-tbl [toks : (Ref (Vec u64))] [ptrs : (Ref (Vec (Ptr SqlTable)))]
                                 [tok : u64]) -> (Ptr SqlTable)
  (let-view ([(ts tn) (vec-slice toks)] [(ps pn) (vec-slice ptrs)])
    (let ([lim (min tn pn)])
      (for-index ([i lim])
        (when (= (slice-ref ts i) tok) (return (slice-ref ps i))))))
  (unsafe (null-ptr SqlTable)))

(define-fn (bridge-vc-tbl-label [tbl : (Ref SqlTable)] [fi : (Ref SqlFrom)]) -> CString
  (with-view ([al fi -> alias])
    (if (not (cstring-null? al))
        (cstring-clone al)
        (with-view ([nm tbl -> name])
          (let-view ([(bs bcap) (bytes-slice nm)])
            (var [blen : u64 0])
            (loop ([i : u64 0]) #:invariant (<= i bcap)
              (when (and (< i bcap) (!= (slice-ref bs i) 0))
                (set! blen (+ i 1))
                (recur (+! i 1))))
            (let ([take (min blen bcap)])
              (let-view ([sub (sub-slice bs 0 take)]) (cstring-copy sub take))))))))

(define-fn (bridge-vc-proj-view [projs : (Ref (Vec (OptionalBox SqlBoundProj)))] [tok : u64]
                                [out_cols : (Mut (Ptr SqlProjected))] [out_n : (Mut u64)]
                                [out_dir : (Mut (Ptr i32))] [out_nd : (Mut u64)]) -> Unit
  (mut-set! out_cols (unsafe (null-ptr SqlProjected)))
  (mut-set! out_n 0)
  (mut-set! out_dir (unsafe (null-ptr i32)))
  (mut-set! out_nd 0)
  (when (> tok 0)
    (let ([idx (- tok 1)])
      (let-view ([(ps pn) (vec-slice projs)])
        (when (< idx pn)
          (let-view ([pb (slice-at ps idx)])
            (let-view ([(bs bn) (optional-box-view pb)])
              (when (> bn 0)
                (let-view ([bp (slice-at bs 0)])
                  (with-view ([cv bp -> cols] [dv bp -> direct])
                    (let-view ([(cs cn) (vec-slice cv)] [(ds dn) (vec-slice dv)])
                      (when (> cn 0) (mut-set! out_cols (unsafe (ptr-cast SqlProjected (slice-as-ptr cs)))))
                      (mut-set! out_n cn)
                      (when (> dn 0) (mut-set! out_dir (unsafe (slice-as-ptr ds))))
                      (mut-set! out_nd dn))))))))))))

(define-fn (bridge-vc-join-child! [env : (Ptr u8)] [plan : (Mut SqlPlan)]
                                  [c : (Ref SqlCore)] [src : i32]
                                  [terms : (Ref (Slice (OptionalBox SqlExpr) nt))] [nt : u64]
                                  [ids : (Ref (Slice i32 np))] [np : u64]
                                  [j-tmtoks : (Ref (Slice u64 nf))]
                                  [j-masks : (Ref (Slice u64 nf))]
                                  [j-sources : (Mut (Slice RawPlanSource nf))] [nf : u64]
                                  [j-subq-cols : (Ref (Vec SqlResultColumns))]
                                  [j-subq-rows : (Mut (Vec SqlResultRows))]
                                  [out-decl : (Mut bool)] [out-rng : (Mut u64)]) -> i32
  (let ([si (if (>= src 0) (zext u64 src) nf)])
    (when (>= si nf) (return 0))
    (let ([tm-tok (slice-ref j-tmtoks si)])
      (if (= tm-tok 0)
          (begin
            (var [ok : bool #f])
            (let-view ([(cs cn) (vec-slice j-subq-cols)])
              (let-view #:mut ([(rs rn) (vec-mut-slice j-subq-rows)])
                (when (and (< si cn) (< si rn))
                  (let-view ([sc (slice-at cs si)])
                    (let-view #:mut ([sr (slice-at rs si)])
                      (with-view ([cv sc -> values])
                        (let-view ([(cds cdn) (boxed-slice-view cv)])
                          (set! ok (sql-plan-values-rows! plan sr cds cdn #f)))))))))
            (let ([cur (slice-ref j-sources si)])
              (slice-set! j-sources si
                (RawPlanSource (unsafe (null-ptr SqlResultColumn)) 0 (field cur schema) (field cur alias))))
            (if ok 1 0))
          (with-view ([fr c -> from])
            (let-view ([(fs fn) (boxed-slice-view fr)])
              (if (< si fn)
                  (let-view ([fi (slice-at fs si)])
                    (let ([gv (bridge-gather-terms terms nt ids np)])
                      (var [usk : bool #f])
                      (var [decl : bool #f])
                      (var [rng : u64 0])
                      (let ([brc (let-view ([(gvs gvn) (vec-slice gv)])
                                   (mvcc_vp_cb_open_base env plan tm-tok fi
                                     (if (> gvn 0) (unsafe (ptr-cast (OptionalBox SqlExpr) (slice-as-ptr gvs)))
                                                   (unsafe (null-ptr (OptionalBox SqlExpr))))
                                     (trunc i32 gvn) (slice-ref j-masks si) 0 usk decl rng))])
                        (when (!= rng 0) (mut-set! out-rng rng))
                        (when decl (mut-set! out-decl #t))
                        (cond [(!= brc 0) -1] [decl 0] [else 1]))))
                  0)))))))

(define-fn (bridge-vc-join-run-stream! [env : (Ptr u8)] [plan : (Mut SqlPlan)]
                                       [bind-env : (Ref SqlBindEnv)] [indexes : (Ref SqlIndexes)]
                                       [c : (Ref SqlCore)]
                                       [shape : (Ref SqlJoinShape)]
                                       [inputs : (Ref (Slice SqlJoinInput nf))] [nf : u64]
                                       [np : u64] [total-n : u64]
                                       [ords : (Ref (Slice SqlTerm on))] [on : u64]
                                       [limits : (Ref SqlPlanLimits)]
                                       [terms-v : (Ref (Vec NativeExprBinding))]
                                       [j-tmtoks : (Ref (Slice u64 nf))]
                                       [j-tbls : (Ref (Slice (Ptr SqlTable) nf))]
                                       [j-tids : (Ref (Slice i32 nf))]
                                       [j-masks : (Ref (Slice u64 nf))]
                                       [j-sources : (Mut (Slice RawPlanSource nf))]
                                       [j-subq-cols : (Ref (Vec SqlResultColumns))]
                                       [j-subq-rows : (Mut (Vec SqlResultRows))]
                                       [out-decl : (Mut bool)] [out-rng : (Mut u64)]) -> i32
  (let ([emp-e (vec-new #:types ((OptionalBox SqlExpr)))]
        [emp-pr (vec-new #:types (SqlProjected))]
        [emp-p (vec-new #:types (SqlResultCell))]
        [def-c (sql-collations)]
        [def-e (sql-enums-new)]
        [udfs (field bind-env udfs)]
        [has-enums (not (unsafe (ptr-null? (field bind-env enums))))])
    (var [j-proj-cols : SqlResultColumns (bridge-empty-cols)])
    (var [j-proj : (OptionalBox SqlBoundProj) (box-empty #:types (SqlBoundProj))])
    (var [j-proj-p : (Ptr SqlProjected) (unsafe (null-ptr SqlProjected))])
    (var [j-proj-n : i32 0])
    (var [j-merge-cols : SqlResultColumns (bridge-empty-cols)])
    (var [j-lkeys : (Vec SqlExpr) (vec-new #:types (SqlExpr))])
    (var [j-rkeys : (Vec SqlExpr) (vec-new #:types (SqlExpr))])
    (var [j-lcols : (Array i32 16) (array-repeat (trunc i32 0) 16)])
    (var [j-keys : SqlScanOrder (SqlScanOrder (array-repeat 0 16) (array-repeat #f 16) (array-repeat (trunc u8 0) 16) 0 #f)])
    (let ([tp (let-view ([(tvs tvn) (vec-slice terms-v)])
                (if (> tvn 0) (unsafe (ptr-cast (OptionalBox SqlExpr) (slice-as-ptr tvs)))
                              (unsafe (null-ptr (OptionalBox SqlExpr)))))])
      (let-view ([(ts m-t) (raw-or-empty-slice #:types ((OptionalBox SqlExpr)) tp total-n emp-e)]
                 [(pars m-par) (raw-or-empty-slice #:types (SqlResultCell) (field bind-env params) (field bind-env nparams) emp-p)]
                 [colls (raw-or-default-ref #:types (SqlCollations) (field bind-env colls) def-c)]
                 [enums (raw-or-default-ref #:types (SqlEnums) (field bind-env enums) def-e)])
        (handle (sql-join-stream! shape limits inputs nf np total-n)
          [(JoinKey predicate dst swapped key)
           (let ([di (if (>= dst 0) (zext u64 dst) nf)]
                 [pi (if (>= predicate 0) (zext u64 predicate) m-t)])
             (when (and (< di nf) (< pi m-t))
               (let ([tm-tok (slice-ref j-tmtoks di)]
                     [tbl-p (slice-ref j-tbls di)])
                 (when (and (!= tm-tok 0) (not (unsafe (ptr-null? tbl-p))))
                   (with-view ([fr c -> from])
                     (let-view ([(fs fn) (boxed-slice-view fr)])
                       (when (< di fn)
                         (let-view ([fi (slice-at fs di)] [pb (slice-at ts pi)])
                           (let-view ([(ps pn) (optional-box-view pb)])
                             (when (> pn 0)
                               (let-view ([p (slice-at ps 0)])
                                 (with-view ([ea p -> a] [eb p -> b])
                                   (let-view ([(as an) (optional-box-view ea)] [(bs bn) (optional-box-view eb)])
                                     (when (and (> an 0) (> bn 0))
                                       (let-view ([a0 (slice-at as 0)] [b0 (slice-at bs 0)])
                                         (unsafe
                                           (let ([ts2 (slice-from-raw-parts tbl-p 1)])
                                             (let-view ([tm (slice-at ts2 0)])
                                               (let ([lbl (bridge-vc-tbl-label tm fi)])
                                                 (if (if swapped (sql-primary-column? tm lbl a0) (sql-primary-column? tm lbl b0))
                                                     (set-field! key pk #t)
                                                     (with-view #:mut ([lk key -> lookup])
                                                       (set-field! key slot
                                                         (if swapped
                                                             (mvcc_vp_cb_join_find_index env fi tm-tok
                                                               (slice-as-ptr j-sources) (trunc i32 nf)
                                                               b0 a0 #t #t lk)
                                                             (mvcc_vp_cb_join_find_index env fi tm-tok
                                                               (slice-as-ptr j-sources) (trunc i32 nf)
                                                               a0 b0 #f #t lk))))))))))))))))))))))))]
          [(JoinProjection merged)
           (set! j-proj (box-empty #:types (SqlBoundProj)))
           (set! j-proj-p (unsafe (null-ptr SqlProjected)))
           (set! j-proj-n 0)
           (sql-columns-drop! j-proj-cols)
           (var [nc : i32 0])
           (let ([ok (unsafe
                       (let ([srcs (slice-from-raw-parts (ptr-cast SqlPlanSource (slice-as-ptr j-sources)) nf)])
                         (sql-volcano-build-canonical-join-cols! c srcs nf merged colls j-proj-cols nc)))])
             (if (not ok)
                 0
                 (begin
                   (var [dummy-dir : (Ptr i32) (unsafe (null-ptr i32))])
                   (let ([brc (with-view ([cv j-proj-cols -> values] [its c -> items])
                                (let-view ([(cds cdn) (boxed-slice-view cv)] [(is in) (boxed-slice-view its)])
                                  (bridge-bind-projection! env (unsafe (null-ptr u8))
                                    (if (> cdn 0) (unsafe (slice-as-ptr cds)) (unsafe (null-ptr SqlResultColumn))) cdn #f
                                    (if (> in 0) (unsafe (slice-as-ptr is)) (unsafe (null-ptr SqlItem))) in
                                    #t #f #t j-proj-p j-proj-n dummy-dir j-proj)))])
                     (cond [(<= brc 0) brc] [(<= j-proj-n 0) (set! j-proj (box-empty #:types (SqlBoundProj))) 0] [else 1])))))]
          [(JoinOrder src ids n)
           (let ([si (if (>= src 0) (zext u64 src) nf)])
             (if (>= si nf)
                 0
                 (let ([tm-tok (slice-ref j-tmtoks si)]
                       [tbl-p (slice-ref j-tbls si)])
                   (if (or (= tm-tok 0) (unsafe (ptr-null? tbl-p)) (<= j-proj-n 0) (unsafe (ptr-null? j-proj-p)))
                       0
                       (with-view ([fr c -> from])
                         (let-view ([(fs fn) (boxed-slice-view fr)])
                           (if (< si fn)
                               (let-view ([fi (slice-at fs si)])
                                 (let ([ord-ok
                                        (let-view ([(prs m-pr) (raw-or-empty-slice #:types (SqlProjected) j-proj-p (zext u64 j-proj-n) emp-pr)])
                                          (unsafe
                                            (let ([ts2 (slice-from-raw-parts tbl-p 1)]
                                                  [srcs (slice-from-raw-parts (ptr-cast SqlPlanSource (slice-as-ptr j-sources)) nf)])
                                              (let-view ([tm (slice-at ts2 0)])
                                                (let ([lbl (bridge-vc-tbl-label tm fi)])
                                                  (handle (sql-scan-order! tm lbl colls prs m-pr ords on #f src j-keys)
                                                    [(ScanShadow s0 e0) (sql-source-shadows? srcs nf s0 e0)]))))))])
                                   (if (not ord-ok)
                                       0
                                       (let ([gv (bridge-gather-terms ts m-t ids n)])
                                         (let-view ([(gvs gvn) (vec-slice gv)])
                                           (mvcc_vp_cb_join_scan_order env fi tm-tok
                                             (if (> gvn 0) (unsafe (ptr-cast (OptionalBox SqlExpr) (slice-as-ptr gvs)))
                                                           (unsafe (null-ptr (OptionalBox SqlExpr))))
                                             (trunc i32 gvn) j-keys))))))
                               0)))))))]
          [(JoinScan src ordered ids n)
           (if (not ordered)
               (bridge-vc-join-child! env plan c src ts m-t ids n j-tmtoks j-masks j-sources nf
                                      j-subq-cols j-subq-rows out-decl out-rng)
               (let ([si (if (>= src 0) (zext u64 src) nf)])
                 (if (>= si nf)
                     0
                     (let ([tm-tok (slice-ref j-tmtoks si)]
                           [cp (sql-plan-checkpoint plan)]
                           [saved-r (deref out-rng)])
                       (with-view ([fr c -> from])
                         (let-view ([(fs fn) (boxed-slice-view fr)])
                           (if (< si fn)
                               (let-view ([fi (slice-at fs si)])
                                 (let ([gv (bridge-gather-terms ts m-t ids n)])
                                   (var [usk : bool #f])
                                   (var [decl : bool #f])
                                   (let ([rc (let-view ([(gvs gvn) (vec-slice gv)])
                                               (mvcc_vp_cb_open_ordered env plan tm-tok fi
                                                 (if (> gvn 0) (unsafe (ptr-cast (OptionalBox SqlExpr) (slice-as-ptr gvs)))
                                                               (unsafe (null-ptr (OptionalBox SqlExpr))))
                                                 (trunc i32 gvn) j-keys (slice-ref j-masks si)
                                                 (field limits active) (field limits offset) #f usk decl))])
                                     (cond
                                       [(< rc 0) -1]
                                       [decl (sql-plan-rollback! plan cp) (mut-set! out-rng saved-r) 0]
                                       [else rc]))))
                               0)))))))]
          [(JoinProjected)
           (if (or (= on 0) (<= j-proj-n 0) (unsafe (ptr-null? j-proj-p)))
               (= on 0)
               (let-view ([(prs m-pr) (raw-or-empty-slice #:types (SqlProjected) j-proj-p (zext u64 j-proj-n) emp-pr)])
                 (sql-projected-order? ords on prs m-pr)))]
          [(JoinFacts first scope facts n)
           (when (and (> n 0) (<= first m-t) (<= n (- m-t first)))
             (let ([sn (min scope nf)])
               (let-view ([tsub (sub-slice ts first n)])
                 (unsafe
                   (let ([srcs (slice-from-raw-parts (ptr-cast SqlPlanSource (slice-as-ptr j-sources)) sn)])
                     (handle (sql-source-predicates! srcs sn tsub n #f facts)
                       [(PlanHoisted ch) (mvcc_plan_hoisted env ch)]
                       [(PlanOuter ch) (mvcc_plan_visible (null-ptr u8) ch)]))))))]
          [(JoinEstimate src ids n out)
           (let ([si (if (>= src 0) (zext u64 src) nf)])
             (if (>= si nf)
                 0
                 (let ([tm-tok (slice-ref j-tmtoks si)]
                       [gv (bridge-gather-terms ts m-t ids n)])
                   (with-view ([fr c -> from])
                     (let-view ([(fs fn) (boxed-slice-view fr)])
                       (if (< si fn)
                           (let-view ([fi (slice-at fs si)] [(gvs gvn) (vec-slice gv)])
                             (let ([gp (if (> gvn 0) (unsafe (ptr-cast (OptionalBox SqlExpr) (slice-as-ptr gvs)))
                                                     (unsafe (null-ptr (OptionalBox SqlExpr))))])
                               (if (!= tm-tok 0)
                                   (mvcc_vp_cb_estimate_join_input env fi tm-tok
                                     (unsafe (null-ptr SqlResultColumns)) (unsafe (null-ptr SqlResultRows))
                                     gp (trunc i32 gvn) out)
                                   (let-view ([(cs cn) (vec-slice j-subq-cols)] [(rs rn) (vec-slice j-subq-rows)])
                                     (if (and (< si cn) (< si rn))
                                         (let-view ([sc (slice-at cs si)] [sr (slice-at rs si)])
                                           (mvcc_vp_cb_estimate_join_input env fi 0
                                             (unsafe (ref-as-ptr sc)) (unsafe (ref-as-ptr sr))
                                             gp (trunc i32 gvn) out))
                                         0)))))
                           0))))))]
          [(JoinMerge src out)
           (let ([si (if (>= src 0) (zext u64 src) nf)])
             (when (< si nf)
               (let ([tbl-p (slice-ref j-tbls si)])
                 (when (not (unsafe (ptr-null? tbl-p)))
                   (with-view ([fr c -> from])
                     (let-view ([(fs fn) (boxed-slice-view fr)])
                       (when (< si fn)
                         (let-view ([fi (slice-at fs si)])
                           (sql-columns-drop! j-merge-cols)
                           (let-view ([(pcs pcn) (sql-plan-node-cols plan 0)])
                             (sql-columns-init! j-merge-cols pcn)
                             (with-view #:mut ([ov j-merge-cols -> values])
                               (let-view #:mut ([(ds dn) (boxed-slice-mut-view ov)])
                                 (ignore (sql-columns-copy! ds dn 0 pcs pcn 0)))))
                           (var [rcols : SqlResultColumns (bridge-empty-cols)])
                           (var [pk-col : i32 -1])
                           (unsafe
                             (let ([ts2 (slice-from-raw-parts tbl-p 1)])
                               (let-view ([tm (slice-at ts2 0)])
                                 (with-view ([al fi -> alias] [ib fi -> indexed-by])
                                   (sql-vc-build-table-cols! tm al colls rcols)
                                   (when (cstring-null? ib) (set! pk-col (field (field tm layout) int-pk-col)))))))
                           (with-view ([lv j-merge-cols -> values] [rv rcols -> values] [uc fi -> using-cols])
                             (let-view ([(ls ln) (boxed-slice-view lv)] [(rs rn) (boxed-slice-view rv)]
                                        [(us un) (boxed-slice-view uc)])
                               (sql-se-join-match-cols! ls ln rs rn (field fi natural) us un #f #f pk-col out)))
                           (when (and (field out fast) (> (field out count) 0) (<= (field out count) 16))
                             (vec-clear! j-lkeys)
                             (vec-clear! j-rkeys)
                             (let ([cnt (min (zext u64 (field out count)) 16)])
                               (for-index ([k cnt])
                                 (let* ([pr (array-ref (field out pairs) k)]
                                        [lc (field pr left)]
                                        [rc (field pr right)])
                                   (array-set! j-lcols k lc)
                                   (with-view ([lv j-merge-cols -> values])
                                     (let-view ([(ls ln) (boxed-slice-view lv)])
                                       (let ([lcu (if (>= lc 0) (zext u64 lc) ln)])
                                         (if (< lcu ln)
                                             (let-view ([lcol (slice-at ls lcu)])
                                               (with-view ([lt lcol -> table] [lnm lcol -> name])
                                                 (vec-push! j-lkeys (bridge-make-col-expr (cstring-clone lt) (cstring-clone lnm)))))
                                             (vec-push! j-lkeys (bridge-make-col-expr (cstring-null) (cstring-null)))))))
                                   (with-view ([rv rcols -> values])
                                     (let-view ([(rs rn) (boxed-slice-view rv)])
                                       (let ([rcu (if (>= rc 0) (zext u64 rc) rn)])
                                         (if (< rcu rn)
                                             (let-view ([rcol (slice-at rs rcu)])
                                               (with-view ([rt rcol -> table] [rnm rcol -> name])
                                                 (vec-push! j-rkeys (bridge-make-col-expr (cstring-clone rt) (cstring-clone rnm)))))
                                             (vec-push! j-rkeys (bridge-make-col-expr (cstring-null) (cstring-null)))))))))))))))))))]
          [(JoinPrimary src key swapped)
           (let ([si (if (>= src 0) (zext u64 src) nf)]
                 [ki (if (>= key 0) (zext u64 key) m-t)])
             (if (and (< si nf) (< ki m-t))
                 (let ([tbl-p (slice-ref j-tbls si)])
                   (if (unsafe (ptr-null? tbl-p))
                       #f
                       (with-view ([fr c -> from])
                         (let-view ([(fs fn) (boxed-slice-view fr)])
                           (if (< si fn)
                               (let-view ([fi (slice-at fs si)] [pb (slice-at ts ki)])
                                 (let-view ([(ps pn) (optional-box-view pb)])
                                   (if (> pn 0)
                                       (let-view ([p (slice-at ps 0)])
                                         (unsafe
                                           (let ([ts2 (slice-from-raw-parts tbl-p 1)])
                                             (let-view ([tm (slice-at ts2 0)])
                                               (let ([lbl (bridge-vc-tbl-label tm fi)])
                                                 (if swapped
                                                     (with-view ([ea p -> a])
                                                       (let-view ([(as an) (optional-box-view ea)])
                                                         (and (> an 0) (let-view ([a0 (slice-at as 0)]) (sql-primary-column? tm lbl a0)))))
                                                     (with-view ([eb p -> b])
                                                       (let-view ([(bs bn) (optional-box-view eb)])
                                                         (and (> bn 0) (let-view ([b0 (slice-at bs 0)]) (sql-primary-column? tm lbl b0)))))))))))
                                       #f)))
                               #f)))))
                 #f))]
          [(JoinIndex src key swap merged lookup)
           (let ([si (if (>= src 0) (zext u64 src) nf)])
             (if (>= si nf)
                 -1
                 (let ([tm-tok (slice-ref j-tmtoks si)])
                   (with-view ([fr c -> from])
                     (let-view ([(fs fn) (boxed-slice-view fr)])
                       (if (or (= tm-tok 0) (>= si fn))
                           -1
                           (let-view ([fi (slice-at fs si)])
                             (if (not merged)
                                 (let ([ki (if (>= key 0) (zext u64 key) m-t)])
                                   (if (< ki m-t)
                                       (let-view ([pb (slice-at ts ki)])
                                         (let-view ([(ps pn) (optional-box-view pb)])
                                           (if (> pn 0)
                                               (let-view ([p (slice-at ps 0)])
                                                 (with-view ([ea p -> a] [eb p -> b])
                                                   (let-view ([(as an) (optional-box-view ea)] [(bs bn) (optional-box-view eb)])
                                                     (if (and (> an 0) (> bn 0))
                                                         (let-view ([a0 (slice-at as 0)] [b0 (slice-at bs 0)])
                                                           (if swap
                                                               (mvcc_vp_cb_join_find_index env fi tm-tok
                                                                 (unsafe (slice-as-ptr j-sources)) (+ src 1)
                                                                 b0 a0 #t #f lookup)
                                                               (mvcc_vp_cb_join_find_index env fi tm-tok
                                                                 (unsafe (slice-as-ptr j-sources)) (+ src 1)
                                                                 a0 b0 #f #f lookup)))
                                                         -1))))
                                               -1)))
                                       -1))
                                 (let ([ki (if (>= key 0) (zext u64 key) 16)])
                                   (let-view ([(lks lkn) (vec-slice j-lkeys)] [(rks rkn) (vec-slice j-rkeys)])
                                     (if (and (< ki lkn) (< ki rkn) (< ki 16))
                                         (let-view ([el (slice-at lks ki)] [er (slice-at rks ki)])
                                           (let ([lc (array-ref j-lcols ki)])
                                             (var [ok-base : bool #f])
                                             (with-view ([lv j-merge-cols -> values])
                                               (let-view ([(ls ln) (boxed-slice-view lv)])
                                                 (let ([lcu (if (>= lc 0) (zext u64 lc) ln)])
                                                   (when (< lcu ln)
                                                     (let-view ([lcol (slice-at ls lcu)])
                                                       (let ([owner
                                                              (if (with-view ([et el -> tbl]) (cstring-null? et))
                                                                  -1
                                                                  (unsafe
                                                                    (let ([srcs (slice-from-raw-parts (ptr-cast SqlPlanSource (slice-as-ptr j-sources)) si)])
                                                                      (sql-source-owner srcs si el))))])
                                                         (when (and (>= owner 0) (< (zext u64 owner) nf))
                                                           (let ([ltp (slice-ref j-tbls (zext u64 owner))])
                                                             (unless (unsafe (ptr-null? ltp))
                                                               (unsafe
                                                                 (let ([lts (slice-from-raw-parts ltp 1)])
                                                                   (let-view ([ltm (slice-at lts 0)])
                                                                     (let ([ci (with-view ([ec el -> col])
                                                                                 (if (cstring-null? ec) -1
                                                                                     (let-view ([(ecs ecn) (cstring-view ec)])
                                                                                       (sql-table-column ltm ecs ecn))))])
                                                                       (when (>= ci 0)
                                                                         (let ([laff (with-view ([tcs ltm -> cols])
                                                                                       (vec-with-ref tcs (zext u64 ci) (lambda (f) (field f affinity)) 0))]
                                                                               [lcoll (sql-column-collation colls ltm ci)])
                                                                           (when (and (= laff (field lcol affinity))
                                                                                      (= lcoll (field lcol collation)))
                                                                             (set! ok-base #t)))))))))))))))))
                                             (if ok-base
                                                 (mvcc_vp_cb_join_find_index env fi tm-tok
                                                   (unsafe (slice-as-ptr j-sources)) src el er #f #f lookup)
                                                 -1)))
                                         -1)))))))))))]
          [(JoinRows src)
           (let ([si (if (>= src 0) (zext u64 src) nf)])
             (if (< si nf) (mvcc_vp_cb_est_table_rows env (slice-ref j-tmtoks si)) 0))]
          [(JoinCombine op push n residual nr)
           (let ([rc (unsafe
                       (let ([srcs (slice-from-raw-parts (ptr-cast SqlPlanSource (slice-as-ptr j-sources)) nf)])
                         (handle
                           (sql-volcano-join-combine! plan c srcs nf j-tids j-masks indexes op push n residual nr)
                           [(VJoinChild p2 src ps2 np2)
                            (bridge-vc-join-child! env p2 c src ts m-t ps2 np2 j-tmtoks j-masks j-sources nf
                                                   j-subq-cols j-subq-rows out-decl out-rng)]
                           [(VJoinUsingErr s2 n2)
                            (var [msg : Bytes (bytes-lit "cannot join using column ")])
                            (bytes-append-slice! msg s2 n2)
                            (let-view ([(ms mn) (bytes-slice msg)]) (mvcc_sel_cb_set_error env 1 (ddl-slice-ptr ms mn) mn))]
                           [(VJoinBindLookup p2 op2 tid tm cid lbl ll im has-im mask ps2 np2 rs2 nr2)
                            (var [el-v : (Vec NativeExprBinding) (vec-with-cap #:types (NativeExprBinding) 16)])
                            (var [er-v : (Vec NativeExprBinding) (vec-with-cap #:types (NativeExprBinding) 16)])
                            (let ([lkp (let-view ([(xs xn) (vec-slice j-lkeys)]) (if (> xn 0) (slice-as-ptr xs) (null-ptr SqlExpr)))]
                                  [rkp (let-view ([(xs xn) (vec-slice j-rkeys)]) (if (> xn 0) (slice-as-ptr xs) (null-ptr SqlExpr)))])
                              (let ([ne (min (bridge-gather-equi op2 ts m-t lkp rkp el-v er-v) 16)]
                                    [pv (bridge-gather-terms ts m-t ps2 np2)]
                                    [rv (bridge-gather-terms ts m-t rs2 nr2)])
                                (let-view ([(els eln) (vec-slice el-v)] [(ers ern) (vec-slice er-v)]
                                           [(pvs pvn) (vec-slice pv)] [(rvs rvn) (vec-slice rv)]
                                           [sws (array-slice (field (field op2 terms) swapped))])
                                  (let ([el-p (if (> eln 0) (ptr-cast (OptionalBox SqlExpr) (slice-as-ptr els)) (null-ptr (OptionalBox SqlExpr)))]
                                        [er-p (if (> ern 0) (ptr-cast (OptionalBox SqlExpr) (slice-as-ptr ers)) (null-ptr (OptionalBox SqlExpr)))]
                                        [pv-p (if (> pvn 0) (ptr-cast (OptionalBox SqlExpr) (slice-as-ptr pvs)) (null-ptr (OptionalBox SqlExpr)))]
                                        [rv-p (if (> rvn 0) (ptr-cast (OptionalBox SqlExpr) (slice-as-ptr rvs)) (null-ptr (OptionalBox SqlExpr)))])
                                    (let-view ([(pis mpi) (raw-or-empty-slice #:types ((OptionalBox SqlExpr)) pv-p pvn emp-e)]
                                               [(els2 mel) (raw-or-empty-slice #:types ((OptionalBox SqlExpr)) el-p ne emp-e)]
                                               [(ers2 mer) (raw-or-empty-slice #:types ((OptionalBox SqlExpr)) er-p ne emp-e)]
                                               [(res2 mre) (raw-or-empty-slice #:types ((OptionalBox SqlExpr)) rv-p rvn emp-e)]
                                               [sw-sub (sub-slice sws 0 ne)])
                                      (if (and (= mel ne) (= mer ne))
                                          (handle
                                            (sql-plan-bind-lookup! p2 (trunc u8 (field op2 kind))
                                              (= (field op2 method) PK_LOOKUP) tid tm cid lbl ll im has-im
                                              (field op2 column) mask pis mpi els2 ers2 sw-sub ne
                                              (field (field op2 terms) driver) res2 mre pars m-par colls enums has-enums)
                                            [(PlanHasUdf name n2 argc) (bind-env-has-udf udfs name n2 argc)])
                                          #f))))))]
                           [(VJoinBindHash p2 op2 rs2 nr2)
                            (var [el-v : (Vec NativeExprBinding) (vec-with-cap #:types (NativeExprBinding) 16)])
                            (var [er-v : (Vec NativeExprBinding) (vec-with-cap #:types (NativeExprBinding) 16)])
                            (let ([lkp (let-view ([(xs xn) (vec-slice j-lkeys)]) (if (> xn 0) (slice-as-ptr xs) (null-ptr SqlExpr)))]
                                  [rkp (let-view ([(xs xn) (vec-slice j-rkeys)]) (if (> xn 0) (slice-as-ptr xs) (null-ptr SqlExpr)))])
                              (let ([ne (min (bridge-gather-equi op2 ts m-t lkp rkp el-v er-v) 16)]
                                    [rv (bridge-gather-terms ts m-t rs2 nr2)])
                                (let-view ([(els eln) (vec-slice el-v)] [(ers ern) (vec-slice er-v)]
                                           [(rvs rvn) (vec-slice rv)]
                                           [sws (array-slice (field (field op2 terms) swapped))])
                                  (let ([el-p (if (> eln 0) (ptr-cast (OptionalBox SqlExpr) (slice-as-ptr els)) (null-ptr (OptionalBox SqlExpr)))]
                                        [er-p (if (> ern 0) (ptr-cast (OptionalBox SqlExpr) (slice-as-ptr ers)) (null-ptr (OptionalBox SqlExpr)))]
                                        [rv-p (if (> rvn 0) (ptr-cast (OptionalBox SqlExpr) (slice-as-ptr rvs)) (null-ptr (OptionalBox SqlExpr)))])
                                    (let-view ([(els2 mel) (raw-or-empty-slice #:types ((OptionalBox SqlExpr)) el-p ne emp-e)]
                                               [(ers2 mer) (raw-or-empty-slice #:types ((OptionalBox SqlExpr)) er-p ne emp-e)]
                                               [(res2 mre) (raw-or-empty-slice #:types ((OptionalBox SqlExpr)) rv-p rvn emp-e)]
                                               [sw-sub (sub-slice sws 0 ne)])
                                      (if (and (= mel ne) (= mer ne))
                                          (handle
                                            (sql-plan-bind-hash! p2 (field op2 kind) (field op2 build-right)
                                              els2 ers2 sw-sub ne res2 mre pars m-par colls enums has-enums)
                                            [(PlanHasUdf name n2 argc) (bind-env-has-udf udfs name n2 argc)])
                                          #f))))))]
                           [(VJoinBindNested p2 op2 pairs np2 rs2 nr2)
                            (let ([rv (bridge-gather-terms ts m-t rs2 nr2)]
                                  [si (zext u64 (field op2 source))]
                                  [empty-ob (box-empty #:types (SqlExpr))])
                              (let-view ([(rvs rvn) (vec-slice rv)])
                                (let ([rv-p (if (> rvn 0) (ptr-cast (OptionalBox SqlExpr) (slice-as-ptr rvs)) (null-ptr (OptionalBox SqlExpr)))])
                                  (let-view ([(res2 mre) (raw-or-empty-slice #:types ((OptionalBox SqlExpr)) rv-p rvn emp-e)])
                                    (with-view ([fr c -> from])
                                      (let-view ([(fs fn) (boxed-slice-view fr)])
                                        (if (and (field op2 original) (< si fn))
                                            (let-view ([fi (slice-at fs si)])
                                              (with-view ([oe fi -> on-expr])
                                                (handle
                                                  (sql-plan-bind-nested! p2 (trunc u8 (field op2 kind))
                                                    pairs np2 oe res2 mre pars m-par colls enums has-enums)
                                                  [(PlanHasUdf name n2 argc) (bind-env-has-udf udfs name n2 argc)])))
                                            (handle
                                              (sql-plan-bind-nested! p2 (trunc u8 (field op2 kind))
                                                pairs np2 empty-ob res2 mre pars m-par colls enums has-enums)
                                              [(PlanHasUdf name n2 argc) (bind-env-has-udf udfs name n2 argc)]))))))))])))])
             (when (= rc -2) (mut-set! out-decl #t))
             rc)]
          [(JoinRemap columns n)
           (unless (deref out-decl)
             (unless (sql-volcano-join-remap! plan columns n)
               (mut-set! out-decl #t)))]
          [(JoinFilter ids n)
           (unless (deref out-decl)
             (when (> n 0)
               (let ([fv (bridge-gather-terms ts m-t ids n)]
                     [emp-i (vec-new #:types (i32))])
                 (let-view ([(fvs fvn) (vec-slice fv)] [(eis ein) (vec-slice emp-i)])
                   (let ([fv-p (if (> fvn 0) (unsafe (ptr-cast (OptionalBox SqlExpr) (slice-as-ptr fvs)))
                                             (unsafe (null-ptr (OptionalBox SqlExpr))))])
                     (let-view ([(fs2 mf) (raw-or-empty-slice #:types ((OptionalBox SqlExpr)) fv-p fvn emp-e)])
                       (unless (handle
                                 (sql-plan-bind-filter! plan fs2 mf eis ein #f pars m-par colls enums has-enums)
                                 [(PlanHasUdf name n2 argc) (bind-env-has-udf udfs name n2 argc)])
                         (mut-set! out-decl #t))))))))])))))

(define-fn (bridge-vc-group-finish! [plan : (Mut SqlPlan)]
                                    [udfs : (Ref (SqlFunctions NativeDefinition))]
                                    [bind-env : (Ref SqlBindEnv)]
                                    [c : (Ref SqlCore)]
                                    [ords : (Ref (Slice SqlTerm on))] [on : u64]
                                    [limits : (Ref SqlPlanLimits)]
                                    [prs : (Ref (Slice SqlProjected m-pr))] [m-pr : u64]
                                    [positions : (Ref (Slice i64 ng))] [ng : u64]) -> i32
  (let ([emp-e (vec-new #:types ((OptionalBox SqlExpr)))]
        [emp-i (vec-new #:types (i32))]
        [emp-pr (vec-new #:types (SqlProjected))]
        [emp-p (vec-new #:types (SqlResultCell))]
        [def-c (sql-collations)]
        [def-e (sql-enums-new)]
        [udf-p (field bind-env udfs)]
        [has-enums (not (unsafe (ptr-null? (field bind-env enums))))])
    (when (or (= m-pr 0) (> ng 64)) (return 0))
    (var [agg-slots : (Array NativeExprBinding 64) (array-repeat (NativeExprBinding (unsafe (null-ptr u8))) 64)])
    (var [agg-cnt : i32 0])
    (var [collect-ok : bool #t])
    (for-index ([i m-pr])
      (when collect-ok
        (let-view ([pr (slice-at prs i)])
          (with-view ([ex pr -> expr])
            (let-view ([(es en) (optional-box-view ex)])
              (when (> en 0)
                (let-view ([e0 (slice-at es 0)])
                  (let-view #:mut ([as (array-slice agg-slots)])
                    (unless (handle (sql-collect-fixed! e0)
                              [(RecordAggregate ch) (sql-bind-fixed! as 64 agg-cnt (native-binding ch) same-binding?)])
                      (set! collect-ok #f))))))))))
    (when collect-ok
      (with-view ([hx c -> having-expr])
        (let-view ([(es en) (optional-box-view hx)])
          (when (> en 0)
            (let-view ([e0 (slice-at es 0)])
              (let-view #:mut ([as (array-slice agg-slots)])
                (unless (handle (sql-collect-fixed! e0)
                          [(RecordAggregate ch) (sql-bind-fixed! as 64 agg-cnt (native-binding ch) same-binding?)])
                  (set! collect-ok #f))))))))
    (unless collect-ok (return 0))
    (let ([na (if (> agg-cnt 0) (min (zext u64 agg-cnt) 64) 0)])
      (var [grp-slots : (Array i32 64) (array-repeat (trunc i32 -1) 64)])
      (var [kinds : (Array u8 64) (array-repeat (trunc u8 0) 64)])
      (var [acoll : (Array u8 64) (array-repeat (trunc u8 0) 64)])
      (var [gcoll : (Array u8 64) (array-repeat (trunc u8 0) 64)])
      (let ([agg-p (let-view ([as (array-slice agg-slots)])
                     (if (> na 0) (unsafe (ptr-cast (OptionalBox SqlExpr) (slice-as-ptr as)))
                                  (unsafe (null-ptr (OptionalBox SqlExpr)))))])
        (let-view ([(ans m-an) (raw-or-empty-slice #:types ((OptionalBox SqlExpr)) agg-p na emp-e)]
                   [(pars m-par) (raw-or-empty-slice #:types (SqlResultCell) (field bind-env params) (field bind-env nparams) emp-p)]
                   [colls (raw-or-default-ref #:types (SqlCollations) (field bind-env colls) def-c)]
                   [enums (raw-or-default-ref #:types (SqlEnums) (field bind-env enums) def-e)])
          (let ([rc2 (let-view #:mut ([gs (array-slice grp-slots)]
                                      [ks (array-slice kinds)]
                                      [cs (array-slice acoll)]
                                      [gcs (array-slice gcoll)])
                       (let-view #:mut ([gsub (sub-slice gs 0 ng)])
                         (handle
                           (sql-volcano-group-finish! plan udfs c ords on limits prs m-pr
                             positions ng ans m-an gsub pars m-par colls enums has-enums ks cs gcs)
                           [(PlanHasUdf name n argc) (bind-env-has-udf udf-p name n argc)])))])
            (when (<= rc2 0) (return rc2))
            (var [grp-ptrs : (Array NativeExprBinding 64) (array-repeat (NativeExprBinding (unsafe (null-ptr u8))) 64)])
            (for-index ([g ng])
              (let* ([sl (array-ref grp-slots g)]
                     [slu (if (>= sl 0) (zext u64 sl) m-pr)])
                (if (< slu m-pr)
                    (let-view ([pr (slice-at prs slu)])
                      (array-set! grp-ptrs g (NativeExprBinding (with-view ([ex pr -> expr]) (bridge-opt-expr-ptr ex)))))
                    (with-view ([gb c -> group-by])
                      (let-view ([(gbs gbn) (boxed-slice-view gb)])
                        (when (< g gbn)
                          (let-view ([gbi (slice-at gbs g)]) (array-set! grp-ptrs g (NativeExprBinding (bridge-opt-expr-ptr gbi))))))))))
            (let ([gp (let-view ([gps (array-slice grp-ptrs)])
                        (if (> ng 0) (unsafe (ptr-cast (OptionalBox SqlExpr) (slice-as-ptr gps)))
                                     (unsafe (null-ptr (OptionalBox SqlExpr)))))])
              (let-view ([(ges m-ge) (raw-or-empty-slice #:types ((OptionalBox SqlExpr)) gp ng emp-e)]
                         [ks-all (array-slice kinds)] [ac-all (array-slice acoll)] [gc-all (array-slice gcoll)]
                         [(eis ein) (vec-slice emp-i)] [(eps epn) (vec-slice emp-pr)])
                (when (or (> m-an 64) (> m-ge 64)) (return 0))
                (let-view ([ks-sub (sub-slice ks-all 0 m-an)]
                           [ac-sub (sub-slice ac-all 0 m-an)]
                           [gc-sub (sub-slice gc-all 0 m-ge)])
                  (let ([ok (with-view ([hx c -> having-expr])
                              (handle
                                (and (sql-plan-bind-agg! plan ges gc-sub m-ge ans ks-sub ac-sub m-an
                                                         hx prs m-pr pars m-par colls enums has-enums)
                                     (sql-plan-bind-output! plan eps epn eis ein (field c distinct)
                                                            ords on (field limits limit) (field limits offset)
                                                            pars m-par colls enums has-enums))
                                [(PlanHasUdf name n argc) (bind-env-has-udf udf-p name n argc)]))])
                    (if ok 1 0)))))))))))

(export-c (mvcc_vp_compile_stream [env : (Ptr u8)] [bind_env : (Ref SqlBindEnv)]
                                  [udfs : (Ref (SqlFunctions NativeDefinition))]
                                  [indexes_p : (Ptr SqlIndexes)]
                                  [s : (Ref SqlSelect)] [route : (Ref SqlPlanRoute)]
                                  [single_db_bound : bool] [allow_hoist : bool]
                                  [can_note : bool] [tx_p : (Ptr TxState)] [n_params : i32]
                                  [out_cols : (Mut SqlResultColumns)]
                                  [out_stream : (Mut (OptionalBox (SqlStream Val)))]
                                  [out_lo : (Mut i32)] [out_hi : (Mut i32)]
                                  [out_noted : (Mut bool)]) -> i32
  (mut-set! out_noted #f)
  (let ([emp-p (vec-new #:types (SqlResultCell))]
        [emp-pr (vec-new #:types (SqlProjected))]
        [emp-i (vec-new #:types (i32))]
        [def-e (bridge-dummy-expr)]
        [def-c (sql-collations)]
        [def-en (sql-enums-new)]
        [def-ix (sql-schema-indexes-new)]
        [udf-p (field bind_env udfs)]
        [has-enums (not (unsafe (ptr-null? (field bind_env enums))))]
        [nil-u8 (unsafe (null-ptr u8))]
        [nil-oe (unsafe (null-ptr (OptionalBox SqlExpr)))])
    (var [plan : SqlPlan (sql-plan-new)])
    (var [projs : (Vec (OptionalBox SqlBoundProj)) (vec-new #:types ((OptionalBox SqlBoundProj)))])
    (var [terms : (Vec NativeExprBinding) (vec-new #:types (NativeExprBinding))])
    (var [tbl-toks : (Vec u64) (vec-new #:types (u64))])
    (var [tbl-ptrs : (Vec (Ptr SqlTable)) (vec-new #:types ((Ptr SqlTable)))])
    (var [j-tmtoks : (Array u64 64) (array-repeat (zext u64 0) 64)])
    (var [j-tbls : (Array (Ptr SqlTable) 64) (array-repeat (unsafe (null-ptr SqlTable)) 64)])
    (var [j-tids : (Array i32 64) (array-repeat (trunc i32 0) 64)])
    (var [j-masks : (Array u64 64) (array-repeat (zext u64 0) 64)])
    (var [j-sources : (Array RawPlanSource 64)
          (array-repeat (RawPlanSource (unsafe (null-ptr SqlResultColumn)) 0 (unsafe (null-ptr SqlTable)) (unsafe (null-ptr u8))) 64)])
    (var [j-subq-cols : (Vec SqlResultColumns) (vec-new #:types (SqlResultColumns))])
    (var [j-subq-rows : (Vec SqlResultRows) (vec-new #:types (SqlResultRows))])
    (var [range-tok : u64 0])
    (let-view ([(pars m-par) (raw-or-empty-slice #:types (SqlResultCell) (field bind_env params) (field bind_env nparams) emp-p)]
               [colls (raw-or-default-ref #:types (SqlCollations) (field bind_env colls) def-c)]
               [enums (raw-or-default-ref #:types (SqlEnums) (field bind_env enums) def-en)]
               [indexes (raw-or-default-ref #:types (SqlIndexes) indexes_p def-ix)])
      (let ([rc
             (handle
               (sql-vc-compile-stream! udfs plan s route def-e pars m-par colls enums has-enums
                                       single_db_bound allow_hoist range-tok)
               [(PlanHasUdf name n argc) (bind-env-has-udf udf-p name n argc)]
               [(VCompoundSrcWidth br src) (mvcc_vp_cb_compound_width env s br src)]
               [(VcSetError code msg n) (mvcc_sel_cb_set_error env code (ddl-slice-ptr msg n) n)]
               [(VcCheckPageErr) (mvcc_vp_cb_check_page_err env)]
               [(VcClearErr) (mvcc_vp_cb_clear_err env)]
               [(VcGetErr) (mvcc_sel_cb_get_err env)]
               [(VcEvalOuterExpr e ov)
                (mvcc_sel_eval_expr env nil-u8 nil-oe 0 (unsafe (null-ptr SqlResultRow))
                  nil-oe (unsafe (null-ptr SqlResultRow))
                  #f (unsafe (null-ptr SqlResultColumn)) 0 (unsafe (null-ptr SqlResultCell)) 0 #f 0
                  #f (unsafe (null-ptr SqlResultColumn)) 0 (unsafe (null-ptr SqlResultCell)) 0 #f 0
                  e #f ov)]
               [(VcResolveTable fi ci as otok otid orich owor onc)
                (var [tp : (Ptr SqlTable) (unsafe (null-ptr SqlTable))])
                (let ([ok (mvcc_vp_cb_resolve_table env fi ci as otok tp otid orich owor onc)])
                  (when ok
                    (vec-push! tbl-toks (deref otok))
                    (vec-push! tbl-ptrs tp))
                  ok)]
               [(VcBuildTableCols tok fi oc)
                (let ([tp (bridge-vc-lookup-tbl tbl-toks tbl-ptrs tok)])
                  (unless (unsafe (ptr-null? tp))
                    (unsafe
                      (let ([ts2 (slice-from-raw-parts tp 1)])
                        (let-view ([tm (slice-at ts2 0)])
                          (with-view ([al fi -> alias])
                            (sql-vc-build-table-cols! tm al colls oc)))))))]
               [(VcBindProj c cols hr dir otok on)
                (var [bp : (OptionalBox SqlBoundProj) (box-empty #:types (SqlBoundProj))])
                (var [cp : (Ptr SqlProjected) (unsafe (null-ptr SqlProjected))])
                (var [dp : (Ptr i32) (unsafe (null-ptr i32))])
                (var [pn : i32 0])
                (let ([brc (with-view ([cv cols -> values] [its c -> items])
                             (let-view ([(cds cdn) (boxed-slice-view cv)] [(is in) (boxed-slice-view its)])
                               (bridge-bind-projection! env nil-u8
                                 (if (> cdn 0) (unsafe (slice-as-ptr cds)) (unsafe (null-ptr SqlResultColumn))) cdn hr
                                 (if (> in 0) (unsafe (slice-as-ptr is)) (unsafe (null-ptr SqlItem))) in
                                 #t dir #t cp pn dp bp)))])
                  (cond
                    [(<= brc 0) brc]
                    [(<= pn 0) 0]
                    [else
                     (let ([slot (+ (vec-len projs) 1)])
                       (vec-push! projs bp)
                       (mut-set! otok slot)
                       (mut-set! on pn)
                       1)]))]
               [(VcFreeProj tok)
                (when (> tok 0)
                  (let ([idx (- tok 1)])
                    (let-view #:mut ([(ps pn) (vec-mut-slice projs)])
                      (when (< idx pn) (slice-set! ps idx (box-empty #:types (SqlBoundProj)))))))]
               [(VcProjMask tok fi ptok)
                (let ([tp (bridge-vc-lookup-tbl tbl-toks tbl-ptrs tok)])
                  (var [pp : (Ptr SqlProjected) (unsafe (null-ptr SqlProjected))])
                  (var [pn : u64 0])
                  (var [dp : (Ptr i32) (unsafe (null-ptr i32))])
                  (var [dn : u64 0])
                  (bridge-vc-proj-view projs ptok pp pn dp dn)
                  (cond
                    [(= pn 0) 0]
                    [(or (unsafe (ptr-null? tp)) (unsafe (ptr-null? pp))) #xffffffffffffffff]
                    [else
                     (let-view ([(prs m-pr) (raw-or-empty-slice #:types (SqlProjected) pp pn emp-pr)])
                       (unsafe
                         (let ([ts2 (slice-from-raw-parts tp 1)])
                           (let-view ([tm (slice-at ts2 0)])
                             (let ([lbl (bridge-vc-tbl-label tm fi)])
                               (handle (sql-projection-mask tm lbl prs m-pr)
                                 [(PlanHoisted ch) (mvcc_plan_hoisted env ch)]))))))]))]
               [(VcExprMask tok fi e mask)
                (let ([tp (bridge-vc-lookup-tbl tbl-toks tbl-ptrs tok)])
                  (if (unsafe (ptr-null? tp))
                      #f
                      (unsafe
                        (let ([ts2 (slice-from-raw-parts tp 1)])
                          (let-view ([tm (slice-at ts2 0)])
                            (let ([lbl (bridge-vc-tbl-label tm fi)])
                              (handle (sql-expression-mask! tm lbl e mask)
                                [(PlanHoisted ch) (mvcc_plan_hoisted env ch)])))))))]
               [(VcProjOrderOk ord on ptok)
                (if (= on 0)
                    #t
                    (begin
                      (var [pp : (Ptr SqlProjected) (unsafe (null-ptr SqlProjected))])
                      (var [pn : u64 0])
                      (var [dp : (Ptr i32) (unsafe (null-ptr i32))])
                      (var [dn : u64 0])
                      (bridge-vc-proj-view projs ptok pp pn dp dn)
                      (if (or (= pn 0) (unsafe (ptr-null? pp)))
                          #f
                          (let-view ([(prs m-pr) (raw-or-empty-slice #:types (SqlProjected) pp pn emp-pr)])
                            (sql-projected-order? ord on prs m-pr)))))]
               [(VcBindOutput p2 ptok dist ord on lim off)
                (var [pp : (Ptr SqlProjected) (unsafe (null-ptr SqlProjected))])
                (var [pn : u64 0])
                (var [dp : (Ptr i32) (unsafe (null-ptr i32))])
                (var [dn : u64 0])
                (bridge-vc-proj-view projs ptok pp pn dp dn)
                (let-view ([(prs m-pr) (raw-or-empty-slice #:types (SqlProjected) pp pn emp-pr)]
                           [(drs m-dr) (raw-or-empty-slice #:types (i32) dp dn emp-i)])
                  (handle
                    (sql-plan-bind-output! p2 prs m-pr drs m-dr dist ord on lim off pars m-par colls enums has-enums)
                    [(PlanHasUdf name n argc) (bind-env-has-udf udf-p name n argc)]))]
               [(VcPreHoist e cols hr) (bridge-pre-hoist-where-cols! env nil-u8 e cols hr)]
               [(VcTryLooseSkip p2 c ord on lims)
                (var [tp : (Ptr SqlTable) (unsafe (null-ptr SqlTable))])
                (var [tid : i32 0])
                (var [rich : bool #f])
                (var [imp : (Ptr SqlIndex) (unsafe (null-ptr SqlIndex))])
                (var [ci : i32 0])
                (let ([r (mvcc_vp_cb_try_loose_skip env c
                           (if (> on 0) (unsafe (slice-as-ptr ord)) (unsafe (null-ptr SqlTerm)))
                           (trunc i32 on) lims #f tp tid rich imp ci)])
                  (if (!= r 2)
                      r
                      (if (or (unsafe (ptr-null? tp)) (unsafe (ptr-null? imp)))
                          1
                          (let ([ok (unsafe
                                      (let ([ts2 (slice-from-raw-parts tp 1)] [ims (slice-from-raw-parts imp 1)])
                                        (let-view ([tm (slice-at ts2 0)] [im (slice-at ims 0)])
                                          (let ([cid (if (!= (field (field tm layout) without-rowid) 0)
                                                         (sql-table-clustered-idx indexes tm)
                                                         -1)])
                                            (handle
                                              (sql-volcano-emit-loose-skip! p2 tm tid rich cid im ci c lims pars m-par colls enums has-enums)
                                              [(PlanHasUdf name n argc) (bind-env-has-udf udf-p name n argc)])))))])
                            (if ok 2 1)))))]
               [(VcTryOrderedOffset p2 c ord on hl le ho oe lims odecl)
                (mvcc_vp_cb_try_ordered_offset env p2 c
                  (if (> on 0) (unsafe (slice-as-ptr ord)) (unsafe (null-ptr SqlTerm))) (trunc i32 on)
                  (if hl (unsafe (ref-as-ptr le)) (unsafe (null-ptr SqlExpr)))
                  (if ho (unsafe (ref-as-ptr oe)) (unsafe (null-ptr SqlExpr)))
                  lims odecl)]
               [(VcTermReset) (vec-clear! terms)]
               [(VcTermPush e) (vec-push! terms (native-binding e)) (vec-len terms)]
               [(VcTrySingleOrderScan p2 tok fi ptok ord on cmask hlim off askip ousk odecl)
                (mut-set! ousk #f)
                (let ([tp (bridge-vc-lookup-tbl tbl-toks tbl-ptrs tok)])
                  (var [pp : (Ptr SqlProjected) (unsafe (null-ptr SqlProjected))])
                  (var [pn : u64 0])
                  (var [dp : (Ptr i32) (unsafe (null-ptr i32))])
                  (var [dn : u64 0])
                  (bridge-vc-proj-view projs ptok pp pn dp dn)
                  (if (or (unsafe (ptr-null? tp)) (= pn 0) (unsafe (ptr-null? pp)) (= on 0) (> on 16))
                      0
                      (begin
                        (var [keys : SqlScanOrder (SqlScanOrder (array-repeat 0 16) (array-repeat #f 16) (array-repeat (trunc u8 0) 16) 0 #f)])
                        (let ([bok (let-view ([(prs m-pr) (raw-or-empty-slice #:types (SqlProjected) pp pn emp-pr)])
                                     (unsafe
                                       (let ([ts2 (slice-from-raw-parts tp 1)])
                                         (let-view ([tm (slice-at ts2 0)])
                                           (let ([lbl (bridge-vc-tbl-label tm fi)])
                                             (handle (sql-scan-order! tm lbl colls prs m-pr ord on #f -1 keys)
                                               [(ScanShadow _s _e) #f]))))))])
                          (if (not bok)
                              0
                              (let-view ([(tvs tvn) (vec-slice terms)])
                                (mvcc_vp_cb_open_ordered env p2 tok fi
                                  (if (> tvn 0) (unsafe (ptr-cast (OptionalBox SqlExpr) (slice-as-ptr tvs)))
                                                (unsafe (null-ptr (OptionalBox SqlExpr))))
                                  (trunc i32 tvn) keys cmask hlim off askip ousk odecl)))))))]
               [(VcOpenBaseScan p2 tok fi nt bmask toff ousk odecl orng)
                (let-view ([(tvs tvn) (vec-slice terms)])
                  (let ([take (min nt tvn)])
                    (mvcc_vp_cb_open_base env p2 tok fi
                      (if (> take 0) (unsafe (ptr-cast (OptionalBox SqlExpr) (slice-as-ptr tvs)))
                                     (unsafe (null-ptr (OptionalBox SqlExpr))))
                      (trunc i32 take) bmask toff ousk odecl orng)))]
               [(VcExecSubq subq hal al oc orw)
                (mvcc_vp_cb_exec_subq env (unsafe (ref-as-ptr subq)) (unsafe (null-ptr SqlCore))
                  (if hal (bridge-cstr-ptr al) nil-u8) oc orw)]
               [(VcMaterializeCore p2 core)
                (var [mc : SqlResultColumns (bridge-empty-cols)])
                (var [mr : SqlResultRows (bridge-empty-rows)])
                (let ([erc (mvcc_vp_cb_exec_subq env (unsafe (null-ptr SqlSelect)) (unsafe (ref-as-ptr core)) nil-u8 mc mr)])
                  (if (!= erc 0)
                      -1
                      (let ([ok (with-view ([cv mc -> values])
                                  (let-view ([(cds cdn) (boxed-slice-view cv)])
                                    (sql-plan-values-rows! p2 mr cds cdn #f)))])
                        (if ok 1 0))))]
               [(VcJoinReset nf)
                (vec-clear! j-subq-cols)
                (vec-clear! j-subq-rows)
                (for-index ([i (min nf 64)])
                  (array-set! j-tmtoks i 0)
                  (array-set! j-tbls i (unsafe (null-ptr SqlTable)))
                  (array-set! j-tids i 0)
                  (array-set! j-masks i 0)
                  (array-set! j-sources i (RawPlanSource (unsafe (null-ptr SqlResultColumn)) 0 (unsafe (null-ptr SqlTable)) nil-u8))
                  (vec-push! j-subq-cols (bridge-empty-cols))
                  (vec-push! j-subq-rows (bridge-empty-rows)))]
               [(VcJoinSetBase i tok tid fi)
                (when (< i 64)
                  (let ([tp (bridge-vc-lookup-tbl tbl-toks tbl-ptrs tok)])
                    (array-set! j-tmtoks i tok)
                    (array-set! j-tbls i tp)
                    (array-set! j-tids i tid)
                    (let ([al-p (with-view ([al fi -> alias])
                                  (if (not (cstring-null? al))
                                      (bridge-cstr-ptr al)
                                      (if (unsafe (ptr-null? tp)) nil-u8
                                          (unsafe (let ([ts2 (slice-from-raw-parts tp 1)])
                                                    (let-view ([tm (slice-at ts2 0)])
                                                      (with-view ([nm tm -> name])
                                                        (let-view ([(bs bn) (bytes-slice nm)])
                                                          (if (> bn 0) (slice-as-ptr bs) (null-ptr u8))))))))))])
                      (array-set! j-sources i (RawPlanSource (unsafe (null-ptr SqlResultColumn)) 0 tp al-p)))))]
               [(VcJoinSetSubq i fi sc sr)
                (when (< i 64)
                  (let-view #:mut ([(cs cn) (vec-mut-slice j-subq-cols)] [(rs rn) (vec-mut-slice j-subq-rows)])
                    (when (and (< i cn) (< i rn))
                      (let ([sc-moved (replace-field! sc values (vec-into-boxed-slice (vec-new #:types (SqlResultColumn))))]
                            [sr-moved (replace-field! sr rows (vec-new #:types (SqlResultRow)))])
                        (slice-set! cs i (SqlResultColumns sc-moved))
                        (slice-set! rs i (SqlResultRows sr-moved)))))
                  (let-view ([(cs cn) (vec-slice j-subq-cols)])
                    (when (< i cn)
                      (let-view ([sc2 (slice-at cs i)])
                        (with-view ([cv sc2 -> values] [al fi -> alias])
                          (let-view ([(cds cdn) (boxed-slice-view cv)])
                            (array-set! j-sources i
                              (RawPlanSource (if (> cdn 0) (unsafe (slice-as-ptr cds)) (unsafe (null-ptr SqlResultColumn)))
                                             cdn (unsafe (null-ptr SqlTable)) (bridge-cstr-ptr al)))))))))]
               [(VcJoinBuildCols c nf merged oc onc)
                (let ([nf2 (min nf 64)])
                  (let-view ([js (array-slice j-sources)])
                    (unsafe
                      (let ([srcs (slice-from-raw-parts (ptr-cast SqlPlanSource (slice-as-ptr js)) nf2)])
                        (sql-volcano-build-canonical-join-cols! c srcs nf2 merged colls oc onc)))))]
               [(VcJoinMasks c ord on nf merged)
                (let ([nf2 (min nf 64)])
                  (for-index ([i nf2]) (array-set! j-masks i 0))
                  (var [all : bool merged])
                  (let-view ([js (array-slice j-sources)])
                    (let-view #:mut ([ms-all (array-slice j-masks)])
                      (let-view #:mut ([ms (sub-slice ms-all 0 nf2)])
                        (unsafe
                          (let ([srcs (slice-from-raw-parts (ptr-cast SqlPlanSource (slice-as-ptr js)) nf2)])
                            (with-view ([its c -> items])
                              (let-view ([(ixs ni) (boxed-slice-view its)])
                                (for-index ([i ni])
                                  (when (not all)
                                    (let-view ([it (slice-at ixs i)])
                                      (if (field it is-star)
                                          (set! all #t)
                                          (with-view ([ex it -> expr])
                                            (let-view ([(es en) (optional-box-view ex)])
                                              (when (> en 0)
                                                (let-view ([e0 (slice-at es 0)])
                                                  (unless (handle (sql-source-mask! srcs nf2 e0 ms)
                                                            [(PlanHoisted ch) (mvcc_plan_hoisted env ch)])
                                                    (set! all #t))))))))))))
                            (when (not all)
                              (with-view ([we c -> where-expr])
                                (let-view ([(es en) (optional-box-view we)])
                                  (when (> en 0)
                                    (let-view ([e0 (slice-at es 0)])
                                      (unless (handle (sql-source-mask! srcs nf2 e0 ms)
                                                [(PlanHoisted ch) (mvcc_plan_hoisted env ch)])
                                        (set! all #t)))))))
                            (with-view ([fr c -> from])
                              (let-view ([(fs fn) (boxed-slice-view fr)])
                                (for-index ([i fn])
                                  (when (and (> i 0) (not all))
                                    (let-view ([fi (slice-at fs i)])
                                      (with-view ([oe fi -> on-expr])
                                        (let-view ([(es en) (optional-box-view oe)])
                                          (when (> en 0)
                                            (let-view ([e0 (slice-at es 0)])
                                              (unless (handle (sql-source-mask! srcs nf2 e0 ms)
                                                        [(PlanHoisted ch) (mvcc_plan_hoisted env ch)])
                                                (set! all #t)))))))))))
                            (for-index ([i on])
                              (when (not all)
                                (let-view ([oi (slice-at ord i)])
                                  (with-view ([ex oi -> expr])
                                    (let-view ([(es en) (optional-box-view ex)])
                                      (when (> en 0)
                                        (let-view ([e0 (slice-at es 0)])
                                          (unless (handle (sql-source-mask! srcs nf2 e0 ms)
                                                    [(PlanHoisted ch) (mvcc_plan_hoisted env ch)])
                                            (set! all #t))))))))))))))
                  (when all (for-index ([i nf2]) (array-set! j-masks i #xffffffffffffffff))))]
               [(VcJoinRunStream p2 c shape inputs nf np tn ord on lims odecl orng)
                (let ([nf2 (min nf 64)])
                  (let-view ([tma (array-slice j-tmtoks)] [tba (array-slice j-tbls)]
                             [tia (array-slice j-tids)] [mka (array-slice j-masks)])
                    (let-view ([tms (sub-slice tma 0 nf2)] [tbs (sub-slice tba 0 nf2)]
                               [tis (sub-slice tia 0 nf2)] [mks (sub-slice mka 0 nf2)]
                               [ins (sub-slice inputs 0 nf2)])
                      (let-view #:mut ([jsa (array-slice j-sources)])
                        (let-view #:mut ([jss (sub-slice jsa 0 nf2)])
                          (bridge-vc-join-run-stream! env p2 bind_env indexes c shape ins nf2 np tn ord on lims
                            terms tms tbs tis mks jss j-subq-cols j-subq-rows odecl orng))))))]
               [(VcJoinEmpty p2 c nf oc onc)
                (let ([nf2 (min nf 64)])
                  (let-view ([js (array-slice j-sources)])
                    (unsafe
                      (let ([srcs (slice-from-raw-parts (ptr-cast SqlPlanSource (slice-as-ptr js)) nf2)])
                        (sql-volcano-empty-join! p2 c srcs nf2 colls oc onc)))))]
               [(VcProjectJoin p2 c ord on lim off)
                (var [bp : (OptionalBox SqlBoundProj) (box-empty #:types (SqlBoundProj))])
                (var [pp : (Ptr SqlProjected) (unsafe (null-ptr SqlProjected))])
                (var [pn : i32 0])
                (var [dp : (Ptr i32) (unsafe (null-ptr i32))])
                (let ([brc (let-view ([(cds cdn) (sql-plan-node-cols p2 0)])
                             (with-view ([its c -> items])
                               (let-view ([(is in) (boxed-slice-view its)])
                                 (bridge-bind-projection! env nil-u8
                                   (if (> cdn 0) (unsafe (slice-as-ptr cds)) (unsafe (null-ptr SqlResultColumn))) cdn #f
                                   (if (> in 0) (unsafe (slice-as-ptr is)) (unsafe (null-ptr SqlItem))) in
                                   #t #t #t pp pn dp bp))))])
                  (cond
                    [(<= brc 0) brc]
                    [(<= pn 0) 0]
                    [else
                     (let ([nu (zext u64 pn)])
                       (let-view ([(prs m-pr) (raw-or-empty-slice #:types (SqlProjected) pp nu emp-pr)]
                                  [(drs m-dr) (raw-or-empty-slice #:types (i32) dp nu emp-i)])
                         (let ([ok (handle
                                     (sql-plan-bind-output! p2 prs m-pr drs m-dr (field c distinct) ord on lim off pars m-par colls enums has-enums)
                                     [(PlanHasUdf name n argc) (bind-env-has-udf udf-p name n argc)])])
                           (if ok 1 0))))]))]
               [(VcJoinCleanup)
                (vec-clear! j-subq-cols)
                (vec-clear! j-subq-rows)]
               [(VcGroupLoose c ord on)
                (var [tp : (Ptr SqlTable) (unsafe (null-ptr SqlTable))])
                (var [tid : i32 0]) (var [rich : bool #f])
                (var [imp : (Ptr SqlIndex) (unsafe (null-ptr SqlIndex))]) (var [ci : i32 0])
                (let ([unlim (SqlPlanLimits #xffffffffffffffff 0 #f #f)])
                  (!= (mvcc_vp_cb_try_loose_skip env c
                        (if (> on 0) (unsafe (slice-as-ptr ord)) (unsafe (null-ptr SqlTerm)))
                        (trunc i32 on) unlim #t tp tid rich imp ci)
                      0))]
               [(VcGroupFinish p2 c ord on lims ptok pos ng)
                (var [pp : (Ptr SqlProjected) (unsafe (null-ptr SqlProjected))])
                (var [pn : u64 0])
                (var [dp : (Ptr i32) (unsafe (null-ptr i32))])
                (var [dn : u64 0])
                (bridge-vc-proj-view projs ptok pp pn dp dn)
                (if (or (= pn 0) (unsafe (ptr-null? pp)))
                    0
                    (let-view ([(prs m-pr) (raw-or-empty-slice #:types (SqlProjected) pp pn emp-pr)])
                      (bridge-vc-group-finish! p2 udfs bind_env c ord on lims prs m-pr pos ng)))])])
        (when (<= rc 0) (return rc))
        (let ([width (sql-plan-node-width plan 0)])
          (var [cols : SqlResultColumns (bridge-empty-cols)])
          (when (or (< width 0) (not (sql-plan-take-top-schema! plan cols)))
            (return 0))
          (var [ok : bool #f])
          (var [st : (SqlStream Val) (sql-stream-new #:types (Val) (sql-plan-finish! plan width ok))])
          (unless ok (return 0))
          (when (and can_note (!= range-tok 0) (not (unsafe (ptr-null? tx_p))))
            (unsafe
              (let ([txs (slice-from-raw-parts tx_p 1)]
                    [res (slice-from-raw-parts (int-to-ptr SqlExpr range-tok) 1)])
                (let-view ([tx (slice-at txs 0)] [re (slice-at res 0)])
                  (when (sql-volcano-note-range! st tx s re n_params out_lo out_hi)
                    (mut-set! out_noted #t))))))
          (mut-set! out_cols cols)
          (mut-set! out_stream (box-present st))
          1)))))

(export-c (mvcc_stream_error [step : i32] [page : i32]) -> i32
  (sql-stream-error step page))

(export-c (mvcc_plan_output [p : (Mut SqlPlan)] [cols : (Ref (Slice i32 n))] [n : u64]
                            [colls : (Ref (Slice u8 m))] [m : u64] [distinct : bool]
                            [preserve : bool] [keys-on-child : bool]
                            [limit : u64] [offset : u64]) -> bool
  (sql-plan-output! p cols n colls m distinct preserve keys-on-child limit offset))

(export-c (mvcc_plan_nested [p : (Mut SqlPlan)] [kind : u8] [pairs : (Ref (Slice SqlJoinPair n))]
                            [n : u64]) -> bool
  (sql-plan-nested! p kind pairs n))

(export-c (mvcc_plan_lookup [p : (Mut SqlPlan)] [kind : u8] [pk : bool] [ci : i32] [mask : u64]
                            [aff-l : u8] [aff-r : u8]) -> bool
  (sql-plan-lookup! p kind pk ci mask aff-l aff-r))

(export-c (mvcc_plan_hash [p : (Mut SqlPlan)] [kind : u8] [build-right : bool]
                          [rules : (Ref (Slice SqlHashRule n))] [n : u64]) -> bool
  (sql-plan-hash! p kind build-right rules n))

(export-c (mvcc_plan_aggregate [p : (Mut SqlPlan)] [group : (Ref (Slice u8 ng))] [ng : u64]
                               [kinds : (Ref (Slice u8 na))] [colls : (Ref (Slice u8 na))]
                               [na : u64]) -> bool
  (sql-plan-aggregate! p group ng kinds colls na))

(export-c (mvcc_plan_finish [input : (Box SqlPlan)] [width : i32] [ok : (Mut bool)]) -> (Box (SqlStream Val))
  (let-view #:mut ([p (box-deref input)])
    (box-new (sql-stream-new #:types (Val) (sql-plan-finish! p width ok)))))

;; ============================================================================
;; Direct Streaming Plan Schema & Expression Binders (`sql-plan-bind.rkt`)
;; ============================================================================

(define-struct SqlBindEnv #:layout c
  [udfs : (Ptr (SqlFunctions NativeDefinition))]
  [colls : (Ptr SqlCollations)]
  [enums : (Ptr SqlEnums)]
  [params : (Ptr SqlResultCell)]
  [nparams : u64])

(define-view (raw-or-empty-slice #:forall (T) [p : (Ptr T)] [n : u64] [empty : (Ref (Vec T))])
  -> ([xs : (Ref (Slice T m))] [m : u64])
  (if (or (= n 0) (unsafe (ptr-null? p)))
      (let-view ([(es en) (vec-slice empty)])
        (yield es en))
      (unsafe
        (let ([s (slice-from-raw-parts p n)])
          (yield s n)))))

(define-view (raw-or-default-ref #:forall (T) [p : (Ptr T)] [def : (Ref T)]) -> ([x : (Ref T)])
  (if (unsafe (ptr-null? p))
      (yield def)
      (unsafe
        (let ([s (slice-from-raw-parts p 1)])
          (let-view ([v (slice-at s 0)])
            (yield v))))))

(define-fn (bind-env-has-udf [udfs : (Ptr (SqlFunctions NativeDefinition))]
                             [name : (Ref (Slice u8 n))] [n : u64] [argc : i32]) -> bool
  (if (unsafe (ptr-null? udfs))
      #f
      (unsafe
        (let ([s (slice-from-raw-parts udfs 1)])
          (let-view ([r (slice-at s 0)])
            (sql-function? r name n argc #f))))))

(export-c (mvcc_plan_checkpoint [p : (Ref SqlPlan)]) -> u64
  (sql-plan-checkpoint p))

(export-c (mvcc_plan_rollback [p : (Mut SqlPlan)] [cp : u64]) -> Unit
  (sql-plan-rollback! p cp))

(export-c (mvcc_plan_top_width [p : (Ref SqlPlan)] [back : u64]) -> i32
  (sql-plan-node-width p back))

(export-c (mvcc_plan_top_cols [p : (Ref SqlPlan)] [back : u64]
                              [out_ncols : (Mut i32)] [out_has_rowid : (Mut bool)]) -> (Ptr SqlResultColumn)
  (mut-set! out_has_rowid (sql-plan-node-preserves-rowid? p back))
  (let-view ([(cs cn) (sql-plan-node-cols p back)])
    (mut-set! out_ncols (trunc i32 cn))
    (if (> cn 0) (unsafe (slice-as-ptr cs)) (unsafe (null-ptr SqlResultColumn)))))

(export-c (mvcc_plan_copy_top_cols [p : (Ref SqlPlan)] [back : u64]
                                   [out : (Mut SqlResultColumns)]
                                   [out_has_rowid : (Mut bool)]) -> i32
  (mut-set! out_has_rowid (sql-plan-node-preserves-rowid? p back))
  (let-view ([(cs cn) (sql-plan-node-cols p back)])
    (sql-columns-init! out cn)
    (with-view #:mut ([ov out -> values])
      (let-view #:mut ([(ds dn) (boxed-slice-mut-view ov)])
        (ignore (sql-columns-copy! ds dn 0 cs cn 0))))
    (trunc i32 cn)))

(export-c (mvcc_plan_take_cols [p : (Mut SqlPlan)] [out : (Mut SqlResultColumns)]) -> bool
  (sql-plan-take-top-schema! p out))

(export-c (mvcc_plan_set_table_cols [p : (Mut SqlPlan)] [tm : (Ref SqlTable)]
                                    [label : (Ref (Slice u8 len))] [len : u64]
                                    [r : (Ptr SqlCollations)] [preserves_rowid : bool]) -> bool
  (let ([def-colls (sql-collations)])
    (let-view ([colls (raw-or-default-ref #:types (SqlCollations) r def-colls)])
      (sql-plan-set-top-table-schema! p tm label len colls preserves_rowid))))

(export-c (mvcc_plan_set_single_col [p : (Mut SqlPlan)]
                                    [name : (Ref (Slice u8 n))] [n : u64]
                                    [aff : u8] [coll : u8] [preserves_rowid : bool]) -> Unit
  (sql-plan-set-top-single-col-schema! p name n aff coll preserves_rowid))

(export-c (mvcc_plan_set_cols_copy [p : (Mut SqlPlan)]
                                   [src : (Ptr SqlResultColumn)] [n : u64]
                                   [preserves_rowid : bool]) -> Unit
  (let ([emp (vec-new #:types (SqlResultColumn))])
    (let-view ([(xs m) (raw-or-empty-slice #:types (SqlResultColumn) src n emp)])
      (sql-plan-set-top-cols-copy! p xs m preserves_rowid))))

(export-c (mvcc_plan_values_rows [p : (Mut SqlPlan)] [rows : (Ref SqlResultRows)]
                                 [cols : (Ptr SqlResultColumn)] [nc : u64]
                                 [preserves_rowid : bool]) -> bool
  (let ([emp (vec-new #:types (SqlResultColumn))])
    (let-view ([(xs m) (raw-or-empty-slice #:types (SqlResultColumn) cols nc emp)])
      (if (!= m nc) #f (sql-plan-values-rows! p rows xs m preserves_rowid)))))

(export-c (mvcc_plan_bind_filter [p : (Mut SqlPlan)] [env : (Ref SqlBindEnv)]
                                 [all_preds : (Ptr (OptionalBox SqlExpr))] [np : u64]
                                 [ids : (Ptr i32)] [nid : u64] [use_ids : bool]) -> bool
  (let ([emp-e (vec-new #:types ((OptionalBox SqlExpr)))]
        [emp-i (vec-new #:types (i32))]
        [emp-p (vec-new #:types (SqlResultCell))]
        [def-c (sql-collations)]
        [def-e (sql-enums-new)]
        [udfs (field env udfs)]
        [has-enums (not (unsafe (ptr-null? (field env enums))))])
    (let-view ([(ps m-p) (raw-or-empty-slice #:types ((OptionalBox SqlExpr)) all_preds np emp-e)]
               [(is m-i) (raw-or-empty-slice #:types (i32) ids nid emp-i)]
               [(pars m-par) (raw-or-empty-slice #:types (SqlResultCell) (field env params) (field env nparams) emp-p)]
               [colls (raw-or-default-ref #:types (SqlCollations) (field env colls) def-c)]
               [enums (raw-or-default-ref #:types (SqlEnums) (field env enums) def-e)])
      (if (or (!= m-p np) (and use_ids (!= m-i nid)))
          #f
          (handle
            (sql-plan-bind-filter! p ps m-p is m-i use_ids pars m-par colls enums has-enums)
            [(PlanHasUdf name n argc) (bind-env-has-udf udfs name n argc)])))))

(export-c (mvcc_plan_bind_output [p : (Mut SqlPlan)] [env : (Ref SqlBindEnv)]
                                 [projs : (Ptr SqlProjected)] [npr : u64]
                                 [direct : (Ptr i32)] [ndir : u64]
                                 [distinct : bool]
                                 [orders : (Ptr SqlTerm)] [no : u64]
                                 [limit : u64] [offset : u64]) -> bool
  (let ([emp-pr (vec-new #:types (SqlProjected))]
        [emp-i (vec-new #:types (i32))]
        [emp-o (vec-new #:types (SqlTerm))]
        [emp-p (vec-new #:types (SqlResultCell))]
        [def-c (sql-collations)]
        [def-e (sql-enums-new)]
        [udfs (field env udfs)]
        [has-enums (not (unsafe (ptr-null? (field env enums))))])
    (let-view ([(prs m-pr) (raw-or-empty-slice #:types (SqlProjected) projs npr emp-pr)]
               [(dirs m-d) (raw-or-empty-slice #:types (i32) direct ndir emp-i)]
               [(ords m-o) (raw-or-empty-slice #:types (SqlTerm) orders no emp-o)]
               [(pars m-par) (raw-or-empty-slice #:types (SqlResultCell) (field env params) (field env nparams) emp-p)]
               [colls (raw-or-default-ref #:types (SqlCollations) (field env colls) def-c)]
               [enums (raw-or-default-ref #:types (SqlEnums) (field env enums) def-e)])
      (if (or (!= m-pr npr) (!= m-d ndir) (!= m-o no))
          #f
          (handle
            (sql-plan-bind-output! p prs m-pr dirs m-d distinct ords m-o limit offset pars m-par colls enums has-enums)
            [(PlanHasUdf name n argc) (bind-env-has-udf udfs name n argc)])))))

(export-c (mvcc_plan_bind_nested [p : (Mut SqlPlan)] [env : (Ref SqlBindEnv)]
                                 [join_kind : u8]
                                 [pairs : (Ptr SqlJoinPair)] [npairs : u64]
                                 [on_expr : (Ref (OptionalBox SqlExpr))]
                                 [step_res : (Ptr (OptionalBox SqlExpr))] [nr : u64]) -> bool
  (let ([emp-pa (vec-new #:types (SqlJoinPair))]
        [emp-e (vec-new #:types ((OptionalBox SqlExpr)))]
        [emp-p (vec-new #:types (SqlResultCell))]
        [def-c (sql-collations)]
        [def-e (sql-enums-new)]
        [udfs (field env udfs)]
        [has-enums (not (unsafe (ptr-null? (field env enums))))])
    (let-view ([(pas m-pa) (raw-or-empty-slice #:types (SqlJoinPair) pairs npairs emp-pa)]
               [(res m-r) (raw-or-empty-slice #:types ((OptionalBox SqlExpr)) step_res nr emp-e)]
               [(pars m-par) (raw-or-empty-slice #:types (SqlResultCell) (field env params) (field env nparams) emp-p)]
               [colls (raw-or-default-ref #:types (SqlCollations) (field env colls) def-c)]
               [enums (raw-or-default-ref #:types (SqlEnums) (field env enums) def-e)])
      (if (or (!= m-pa npairs) (!= m-r nr))
          #f
          (handle
            (sql-plan-bind-nested! p join_kind pas m-pa on_expr res m-r pars m-par colls enums has-enums)
            [(PlanHasUdf name n argc) (bind-env-has-udf udfs name n argc)])))))

(export-c (mvcc_plan_bind_lookup [p : (Mut SqlPlan)] [env : (Ref SqlBindEnv)]
                                 [join_kind : u8] [is_pk : bool]
                                 [table_id : i32] [tm : (Ref SqlTable)]
                                 [alias : (Ref (Slice u8 al))] [al : u64]
                                 [im_ptr : (Ptr SqlIndex)]
                                 [drv_r_ci : i32] [col_mask : u64]
                                 [pushed_inner : (Ptr (OptionalBox SqlExpr))] [npi : u64]
                                 [equi_l : (Ptr (OptionalBox SqlExpr))]
                                 [equi_r : (Ptr (OptionalBox SqlExpr))]
                                 [equi_swapped : (Ptr bool)] [ne : u64]
                                 [drv_ei : i32]
                                 [step_res : (Ptr (OptionalBox SqlExpr))] [nr : u64]) -> bool
  (let ([emp-e (vec-new #:types ((OptionalBox SqlExpr)))]
        [emp-b (vec-new #:types (bool))]
        [emp-p (vec-new #:types (SqlResultCell))]
        [def-im (sql-index-empty)]
        [def-c (sql-collations)]
        [def-e (sql-enums-new)]
        [udfs (field env udfs)]
        [has-im (not (unsafe (ptr-null? im_ptr)))]
        [has-enums (not (unsafe (ptr-null? (field env enums))))])
    (let-view ([im (raw-or-default-ref #:types (SqlIndex) im_ptr def-im)]
               [(pis m-pi) (raw-or-empty-slice #:types ((OptionalBox SqlExpr)) pushed_inner npi emp-e)]
               [(els m-el) (raw-or-empty-slice #:types ((OptionalBox SqlExpr)) equi_l ne emp-e)]
               [(ers m-er) (raw-or-empty-slice #:types ((OptionalBox SqlExpr)) equi_r ne emp-e)]
               [(sws m-sw) (raw-or-empty-slice #:types (bool) equi_swapped ne emp-b)]
               [(res m-r) (raw-or-empty-slice #:types ((OptionalBox SqlExpr)) step_res nr emp-e)]
               [(pars m-par) (raw-or-empty-slice #:types (SqlResultCell) (field env params) (field env nparams) emp-p)]
               [colls (raw-or-default-ref #:types (SqlCollations) (field env colls) def-c)]
               [enums (raw-or-default-ref #:types (SqlEnums) (field env enums) def-e)])
      (if (or (!= m-pi npi) (!= m-el ne) (!= m-er ne) (!= m-sw ne) (!= m-r nr))
          #f
          (handle
            (sql-plan-bind-lookup! p join_kind is_pk table_id tm -1 alias al im has-im drv_r_ci col_mask
                                   pis m-pi els ers sws m-el drv_ei res m-r pars m-par colls enums has-enums)
            [(PlanHasUdf name n argc) (bind-env-has-udf udfs name n argc)])))))

(export-c (mvcc_plan_bind_hash [p : (Mut SqlPlan)] [env : (Ref SqlBindEnv)]
                               [join_kind : i32] [build_right : bool]
                               [equi_l : (Ptr (OptionalBox SqlExpr))]
                               [equi_r : (Ptr (OptionalBox SqlExpr))]
                               [equi_swapped : (Ptr bool)] [ne : u64]
                               [step_res : (Ptr (OptionalBox SqlExpr))] [nr : u64]) -> bool
  (let ([emp-e (vec-new #:types ((OptionalBox SqlExpr)))]
        [emp-b (vec-new #:types (bool))]
        [emp-p (vec-new #:types (SqlResultCell))]
        [def-c (sql-collations)]
        [def-e (sql-enums-new)]
        [udfs (field env udfs)]
        [has-enums (not (unsafe (ptr-null? (field env enums))))])
    (let-view ([(els m-el) (raw-or-empty-slice #:types ((OptionalBox SqlExpr)) equi_l ne emp-e)]
               [(ers m-er) (raw-or-empty-slice #:types ((OptionalBox SqlExpr)) equi_r ne emp-e)]
               [(sws m-sw) (raw-or-empty-slice #:types (bool) equi_swapped ne emp-b)]
               [(res m-r) (raw-or-empty-slice #:types ((OptionalBox SqlExpr)) step_res nr emp-e)]
               [(pars m-par) (raw-or-empty-slice #:types (SqlResultCell) (field env params) (field env nparams) emp-p)]
               [colls (raw-or-default-ref #:types (SqlCollations) (field env colls) def-c)]
               [enums (raw-or-default-ref #:types (SqlEnums) (field env enums) def-e)])
      (if (or (!= m-el ne) (!= m-er ne) (!= m-sw ne) (!= m-r nr))
          #f
          (handle
            (sql-plan-bind-hash! p join_kind build_right els ers sws m-el res m-r pars m-par colls enums has-enums)
            [(PlanHasUdf name n argc) (bind-env-has-udf udfs name n argc)])))))

(export-c (mvcc_plan_bind_agg [p : (Mut SqlPlan)] [env : (Ref SqlBindEnv)]
                              [grp_exprs : (Ptr (OptionalBox SqlExpr))]
                              [grp_colls : (Ptr u8)] [ng : u64]
                              [agg_nodes : (Ptr (OptionalBox SqlExpr))]
                              [agg_kinds : (Ptr u8)]
                              [agg_colls : (Ptr u8)] [na : u64]
                              [having_expr : (Ref (OptionalBox SqlExpr))]
                              [projs : (Ptr SqlProjected)] [npr : u64]) -> bool
  (let ([emp-e (vec-new #:types ((OptionalBox SqlExpr)))]
        [emp-u (vec-new #:types (u8))]
        [emp-pr (vec-new #:types (SqlProjected))]
        [emp-p (vec-new #:types (SqlResultCell))]
        [def-c (sql-collations)]
        [def-e (sql-enums-new)]
        [udfs (field env udfs)]
        [has-enums (not (unsafe (ptr-null? (field env enums))))])
    (let-view ([(ges m-ge) (raw-or-empty-slice #:types ((OptionalBox SqlExpr)) grp_exprs ng emp-e)]
               [(gcs m-gc) (raw-or-empty-slice #:types (u8) grp_colls ng emp-u)]
               [(ans m-an) (raw-or-empty-slice #:types ((OptionalBox SqlExpr)) agg_nodes na emp-e)]
               [(aks m-ak) (raw-or-empty-slice #:types (u8) agg_kinds na emp-u)]
               [(acs m-ac) (raw-or-empty-slice #:types (u8) agg_colls na emp-u)]
               [(prs m-pr) (raw-or-empty-slice #:types (SqlProjected) projs npr emp-pr)]
               [(pars m-par) (raw-or-empty-slice #:types (SqlResultCell) (field env params) (field env nparams) emp-p)]
               [colls (raw-or-default-ref #:types (SqlCollations) (field env colls) def-c)]
               [enums (raw-or-default-ref #:types (SqlEnums) (field env enums) def-e)])
      (if (or (!= m-ge ng) (!= m-gc ng) (!= m-an na) (!= m-ak na) (!= m-ac na) (!= m-pr npr))
          #f
          (handle
            (sql-plan-bind-agg! p ges gcs m-ge ans aks acs m-an having_expr prs m-pr pars m-par colls enums has-enums)
            [(PlanHasUdf name n argc) (bind-env-has-udf udfs name n argc)])))))

(export-c (mvcc_stream_range [s : (Mut (SqlStream Val))] [tx : (Ref TxState)]
                             [lo : i32] [hi : i32] [n : i32]) -> bool
  (sql-stream-can-rebind! s tx lo hi n))

(export-c (mvcc_stream_rebind [s : (Mut (SqlStream Val))] [tx : (Mut TxState)]
                              [lt : i32] [li : i64] [lf : f64] [ls : (Ref (Slice u8 nl))] [nl : u64]
                              [ht : i32] [hi : i64] [hf : f64] [hs : (Ref (Slice u8 nh))] [nh : u64]) -> i32
  (sql-stream-rebind! s tx lt li lf ls nl ht hi hf hs nh))

;; A row points either into a buffer owned by the plan or into a pinned
;; leaf. The checked stream has validated each span before lending it.
(export-c (mvcc_bv_plan_step [s : (Mut (SqlStream Val))]
                             [tx : (Mut TxState)]
                             [interrupt_ptr : (Ptr u8)]
                             [scan_budget : u64]
                             [has_budget : i32]
                             [memo_ok : i32]
                             [empty : (Ptr u8)]
                             [out : (Mut BvStepOut)]) -> i32
  (let* ([memo (and (!= memo_ok 0) (sql-stream-clean? tx))]
         [meta (with-view #:mut ([plan s -> plan])
                 (bv-plan-step! plan tx interrupt_ptr scan_budget (!= has_budget 0) memo))])
    (set-field! out err_code (field meta err-code))
    (set-field! out fullscan_steps (field meta fullscan-steps))
    (set-field! out sort_count (field meta sort-count))
    (set-field! out live_buf_rows (field meta live-buf-rows))
    (set-field! out peak_buf_rows (field meta peak-buf-rows))
    (set-field! out rowid (field meta rowid))
    (set-field! out has_rowid (if (field meta has-rowid) 1 0))
    (when (!= (field meta rc) 0) (return (field meta rc)))
    (let ([err (sql-stream-publish! s
                 (lambda ([c : BvCell] [part : (Ref (Slice u8 k))] [k : u64] [raw : bool])
                   (let ([tag (field c tag)])
                     (Val tag #t 0 raw (val-num-of tag (field c ival) (field c fval))
                          (cond [(> k 0) (unsafe (slice-as-ptr part))]
                                [(or (= tag 3) (= tag 4)) empty]
                                [else (unsafe (null-ptr u8))])
                          k))))])
      (when (!= err 0)
        (set-field! out err_code err)
        (return -1)))
    (with-view ([v s -> values])
      (let-view ([(cells n) (vec-slice v)])
        (set-field! out values_ptr (unsafe (slice-as-ptr cells)))))
    0))

(export-c (mvcc_stream_text [s : (Mut (SqlStream Val))] [col : u64]) -> bool
  (sql-stream-terminate! s col
    (lambda ([v : (Mut Val)] [part : (Ref (Slice u8 n))] [n : u64])
      (set-field! v s (unsafe (slice-as-ptr part)))
      (set-field! v not-nul-terminated #f))))

(export-c (mvcc_stream_hold [s : (Mut (SqlStream Val))]) -> (Box SqlHeldRow)
  (box-new (sql-stream-hold! s)))

(export-c (mvcc_stream_release [row : (Box SqlHeldRow)]) -> Unit
  (void))

(export-c (mvcc_bv_plan_free [s : (Box (SqlStream Val))]) -> Unit
  (void))

;; ============================================================================
;; SQL identifiers and DDL editing
;; ============================================================================

(export-c (mvcc_hex_val [c : u8]) -> i32
  (sql-hex-val c))

(export-c (mvcc_lookup_keyword [s : (Ref (Slice u8 n))] [n : u64]) -> i32
  (sql-lookup-keyword s n))

(export-c (mvcc_sql_rename [sql : (Ref (Slice u8 n))] [n : u64] [mode : i32] [same : bool]
                           [table : (Ref (Slice u8 tn))] [tn : u64]
                           [old : (Ref (Slice u8 on))] [on : u64]
                           [name : (Ref (Slice u8 nn))] [nn : u64] [out : (Mut Bytes)]) -> bool
  (sql-rename! sql n mode same table tn old on name nn out))

;; ============================================================================
;; Safe Z3-Verified S3 Crypto, SigV4, HTTP/1.1 & URI Exports
;; (`sqlite/s3-crypto.rkt`, `sqlite/s3-http.rkt`)
;; ============================================================================

(define-fn (copy-bytes-cstr-trunc! [src : (Ref Bytes)]
                                   [dst : (Mut (Slice u8 cap))] [cap : u64]) -> u64
  (when (= cap 0) (return 0))
  (bytes-with-slice src
    (lambda ([s : (Ref (Slice u8 slen))] [slen : u64])
      (let* ([max-copy (- cap 1)]
             [n (if (< slen max-copy) slen max-copy)])
        (loop ([i : u64 0]) #:invariant (<= i n)
          (when (< i n)
            (slice-set! dst i (slice-ref s i))
            (recur (+ i 1))))
        (slice-set! dst n 0)
        n))))

(export-c (bedrock_s3_canonical_uri
            [base_path  : (Ref (Slice u8 bplen))] [bplen : u64]
            [bucket     : (Ref (Slice u8 bklen))] [bklen : u64]
            [path_style : i32]
            [key        : (Ref (Slice u8 klen))]  [klen  : u64]
            [out        : (Mut (Slice u8 ocap))]  [ocap  : u64]
            [out_len    : (Mut u64)]) -> i32
  (let* ([u (s3-build-canonical-uri-bytes base_path bplen bucket bklen (!= path_style 0) key klen)]
         [n (bytes-len u)])
    (if (or (= ocap 0) (> n (- ocap 1)))
        (begin
          (mut-set! out_len n)
          -1)
        (let ([written (copy-bytes-cstr-trunc! u out ocap)])
          (mut-set! out_len written)
          0))))

(export-c (bedrock_s3_sigv4_sign
            [method          : (Ref (Slice u8 mlen))]   [mlen   : u64]
            [canonical_uri   : (Ref (Slice u8 ulen))]   [ulen   : u64]
            [canonical_query : (Ref (Slice u8 qlen))]   [qlen   : u64]
            [host_hdr        : (Ref (Slice u8 hlen))]   [hlen   : u64]
            [region          : (Ref (Slice u8 rlen))]   [rlen   : u64]
            [access_key      : (Ref (Slice u8 aklen))]  [aklen  : u64]
            [secret_key      : (Ref (Slice u8 sklen))]  [sklen  : u64]
            [session_token   : (Ref (Slice u8 stlen))]  [stlen  : u64]
            [range_hdr       : (Ref (Slice u8 rglen))]  [rglen  : u64]
            [if_match        : (Ref (Slice u8 imlen))]  [imlen  : u64]
            [if_none_match   : (Ref (Slice u8 inmlen))] [inmlen : u64]
            [body            : (Ref (Slice u8 blen))]   [blen   : u64]
            [amz_date        : (Ref (Slice u8 dlen))]   [dlen   : u64]
            [out_payload_hex : (Mut (Slice u8 phcap))]  [phcap  : u64]
            [out_auth        : (Mut (Slice u8 acap))]   [acap   : u64]) -> i32
  (s3-sigv4-sign-into!
    method mlen canonical_uri ulen canonical_query qlen host_hdr hlen
    region rlen access_key aklen secret_key sklen session_token stlen
    range_hdr rglen if_match imlen if_none_match inmlen body blen
    amz_date dlen out_payload_hex phcap out_auth acap))

(export-c (bedrock_s3_http_resp_new) -> (Box S3HttpRespParser)
  (box-new (s3-http-resp-new)))

(export-c (bedrock_s3_http_resp_free [p : (Box S3HttpRespParser)]) -> Unit
  (void))

(export-c (bedrock_s3_http_resp_reset [p : (Mut S3HttpRespParser)]) -> Unit
  (s3-http-resp-reset! p))

(export-c (bedrock_s3_http_resp_feed [p : (Mut S3HttpRespParser)]
                                     [data : (Ref (Slice u8 len))] [len : u64]) -> i32
  (s3-http-resp-feed! p data len))

(export-c (bedrock_s3_http_resp_status [p : (Ref S3HttpRespParser)]) -> i64
  (s3-http-resp-status p))

(export-c (bedrock_s3_http_resp_conn_close [p : (Ref S3HttpRespParser)]) -> i32
  (s3-http-resp-conn-close p))

(export-c (bedrock_s3_http_resp_body_len [p : (Ref S3HttpRespParser)]) -> u64
  (s3-http-resp-body-len p))

(export-c (bedrock_s3_http_resp_copy_body [p : (Ref S3HttpRespParser)]
                                          [dst : (Mut (Slice u8 cap))] [cap : u64]) -> u64
  (s3-http-resp-copy-body p dst cap))

(export-c (bedrock_s3_http_resp_etag_len [p : (Ref S3HttpRespParser)]) -> u64
  (s3-http-resp-etag-len p))

(export-c (bedrock_s3_http_resp_copy_etag [p : (Ref S3HttpRespParser)]
                                          [dst : (Mut (Slice u8 cap))] [cap : u64]) -> u64
  (s3-http-resp-copy-etag p dst cap))

(export-c (bedrock_s3_http_resp_is_pristine [p : (Ref S3HttpRespParser)]) -> i32
  (s3-http-resp-is-pristine p))

(export-c (bedrock_s3_http_resp_eof_complete [p : (Ref S3HttpRespParser)]) -> i32
  (s3-http-resp-eof-complete p))

(export-c (bedrock_s3_http_resp_retry_after_ms [p : (Ref S3HttpRespParser)]) -> u64
  (s3-http-resp-retry-after-ms p))

(export-c (bedrock_s3_parse_endpoint_url
            [url           : (Ref (Slice u8 len))]    [len      : u64]
            [out_is_https  : (Mut i32)]
            [out_host      : (Mut (Slice u8 hcap))]   [hcap     : u64]
            [out_port      : (Mut i32)]
            [out_base_path : (Mut (Slice u8 bpcap))]  [bpcap    : u64]) -> i32
  (let ([ep (s3-parse-endpoint-url url len)])
    (if (= (field ep ok) 0)
        -1
        (let ([hlen (with-view ([hb (field ep host)]) (bytes-len hb))]
              [blen (with-view ([bb (field ep base-path)]) (bytes-len bb))])
          (if (or (= hcap 0) (>= hlen hcap) (= bpcap 0) (>= blen bpcap))
              -1
              (begin
                (mut-set! out_is_https (field ep is-https))
                (mut-set! out_port (field ep port))
                (with-view ([hb (field ep host)])
                  (copy-bytes-cstr-trunc! hb out_host hcap))
                (with-view ([bb (field ep base-path)])
                  (copy-bytes-cstr-trunc! bb out_base_path bpcap))
                0))))))

(export-c (bedrock_s3_parse_uri_sync_policy
            [uri              : (Ref (Slice u8 len))] [len : u64]
            [out_sync_ms      : (Mut u32)]
            [out_max_stale_ms : (Mut u32)]) -> Unit
  (let ([sp (s3-parse-uri-sync-policy uri len)])
    (mut-set! out_sync_ms (field sp sync-ms))
    (mut-set! out_max_stale_ms (field sp max-stale-ms))))

(export-c (bedrock_s3_parse_uri_commit_policy
            [uri                   : (Ref (Slice u8 len))] [len : u64]
            [out_linger_ms         : (Mut u32)]
            [out_flush_ms          : (Mut u32)]
            [out_flush_max_commits : (Mut u32)]) -> Unit
  (let ([cp (s3-parse-uri-commit-policy uri len)])
    (mut-set! out_linger_ms (field cp linger-ms))
    (mut-set! out_flush_ms (field cp flush-ms))
    (mut-set! out_flush_max_commits (field cp flush-max-commits))))

(export-c (bedrock_s3_uri_parse [uri : (Ref (Slice u8 len))] [len : u64]) -> (Box S3UriParsed)
  (box-new (s3-parse-open-uri uri len)))

(export-c (bedrock_s3_uri_free [u : (Box S3UriParsed)]) -> Unit
  (void))

(export-c (bedrock_s3_uri_ok [u : (Ref S3UriParsed)]) -> i32
  (field u ok))

(export-c (bedrock_s3_uri_is_mem [u : (Ref S3UriParsed)]) -> i32
  (field u is-mem))

(export-c (bedrock_s3_uri_copy_field [u : (Ref S3UriParsed)] [field_id : i32]
                                     [dst : (Mut (Slice u8 cap))] [cap : u64]) -> u64
  (cond
    [(= field_id 0) (with-view ([b (field u bucket)])        (copy-bytes-cstr-trunc! b dst cap))]
    [(= field_id 1) (with-view ([b (field u prefix)])        (copy-bytes-cstr-trunc! b dst cap))]
    [(= field_id 2) (with-view ([b (field u endpoint)])      (copy-bytes-cstr-trunc! b dst cap))]
    [(= field_id 3) (with-view ([b (field u region)])        (copy-bytes-cstr-trunc! b dst cap))]
    [(= field_id 4) (with-view ([b (field u access-key)])    (copy-bytes-cstr-trunc! b dst cap))]
    [(= field_id 5) (with-view ([b (field u secret-key)])    (copy-bytes-cstr-trunc! b dst cap))]
    [(= field_id 6) (with-view ([b (field u session-token)]) (copy-bytes-cstr-trunc! b dst cap))]
    [(= field_id 7) (with-view ([b (field u cache-dir)])     (copy-bytes-cstr-trunc! b dst cap))]
    [(= field_id 8) (with-view ([b (field u branch)])        (copy-bytes-cstr-trunc! b dst cap))]
    [(= field_id 9) (with-view ([b (field u snapshot)])      (copy-bytes-cstr-trunc! b dst cap))]
    [else
     (when (> cap 0) (slice-set! dst 0 0))
     0]))

(export-c (bedrock_s3_uri_numbers [u : (Ref S3UriParsed)]
                                  [out_cache_mb    : (Mut u64)]
                                  [out_chunk_pages : (Mut u64)]
                                  [out_ps_set      : (Mut i32)]
                                  [out_ps          : (Mut i32)]
                                  [out_has_lat     : (Mut i32)]
                                  [out_lat_us      : (Mut u64)]) -> Unit
  (mut-set! out_cache_mb (field u cache-mb))
  (mut-set! out_chunk_pages (field u chunk-pages))
  (mut-set! out_ps_set (field u path-style-set))
  (mut-set! out_ps (field u path-style))
  (mut-set! out_has_lat (field u has-latency))
  (mut-set! out_lat_us (field u latency-us)))

;; ============================================================================
;; Safe Z3-Verified S3 Cache, Single-Flight, Disk-Index & Readahead Exports
;; (`sqlite/s3-cache.rkt`)
;; ============================================================================

(export-c (bedrock_s3_cache_new [chunk_pages : u64] [disk_budget_bytes : u64]) -> (Box S3StoreCache)
  (box-new (s3-cache-new chunk_pages disk_budget_bytes)))

(export-c (bedrock_s3_cache_free [c : (Box S3StoreCache)]) -> Unit
  (void))

;; ============================================================================
;; Object-Storage Persistent Branching, Snapshots, Diff & Sweep Exports
;; (`sqlite/branch-format.rkt` & `sqlite/branch.rkt`)
;; ============================================================================

(define-fn (slice-to-opt-bytes [s : (Ref (Slice u8 n))] [n : u64]) -> Bytes
  (if (or (= n 0) (unsafe (ptr-null? (slice-as-ptr s))))
      (bytes-empty)
      (bytes-from-slice s n)))

(define-fn (copy-bytes-raw-trunc! [src : (Ref Bytes)] [dst : (Mut (Slice u8 cap))] [cap : u64]) -> u64
  (let ([slen (bytes-len src)])
    (if (or (= slen 0) (= cap 0) (unsafe (ptr-null? (slice-as-ptr dst))))
        0
        (let ([n (if (< slen cap) slen cap)])
          (bytes-with-slice #:types (Unit) src
            (lambda ([ss : (Ref (Slice u8 sn))] [sn : u64])
              (when (and (<= n cap) (<= n sn))
                (slice-copy! dst 0 ss 0 n))))
          n))))

(export-c (mvcc_branch_create [eng : (Ref DbEngine)]
                              [new_name : (Ref (Slice u8 nlen))] [nlen : u64]
                              [src_kind : i32]
                              [src_name : (Ref (Slice u8 slen))] [slen : u64]) -> i32
  (let ([nb (slice-to-opt-bytes new_name nlen)]
        [sb (slice-to-opt-bytes src_name slen)])
    (db-engine-branch-create! eng nb src_kind sb)))

(export-c (mvcc_branch_create_ex [eng : (Ref DbEngine)]
                                 [new_name : (Ref (Slice u8 nlen))] [nlen : u64]
                                 [src_kind : i32]
                                 [src_name : (Ref (Slice u8 slen))] [slen : u64]
                                 [expires_at_ms : u64]) -> i32
  (let ([nb (slice-to-opt-bytes new_name nlen)]
        [sb (slice-to-opt-bytes src_name slen)])
    (db-engine-branch-create-ex! eng nb src_kind sb expires_at_ms)))

(export-c (mvcc_branch_switch [eng : (Ref DbEngine)]
                              [name : (Ref (Slice u8 nlen))] [nlen : u64]) -> i32
  (let ([nb (slice-to-opt-bytes name nlen)])
    (db-engine-branch-switch! eng nb)))

(export-c (mvcc_branch_current [eng : (Ref DbEngine)]
                               [out_name : (Mut (Slice u8 ncap))] [ncap : u64]) -> u64
  (let ([cur (db-engine-branch-current eng)])
    (copy-bytes-cstr-trunc! cur out_name ncap)))

(export-c (mvcc_branch_update_base [eng : (Ref DbEngine)]
                                   [src_branch : (Ref (Slice u8 slen))] [slen : u64]
                                   [target_branch : (Ref (Slice u8 tlen))] [tlen : u64]) -> i32
  (let ([sb (slice-to-opt-bytes src_branch slen)]
        [tb (slice-to-opt-bytes target_branch tlen)])
    (db-engine-branch-update-base! eng sb tb)))

(export-c (mvcc_branch_delete [eng : (Ref DbEngine)]
                              [name : (Ref (Slice u8 nlen))] [nlen : u64]) -> i32
  (let ([nb (slice-to-opt-bytes name nlen)])
    (db-engine-branch-delete! eng nb)))

(export-c (mvcc_branch_reset [eng : (Ref DbEngine)]
                             [target : (Ref (Slice u8 tlen))] [tlen : u64]
                             [src_kind : i32]
                             [src_name : (Ref (Slice u8 slen))] [slen : u64]) -> i32
  (let ([tb (slice-to-opt-bytes target tlen)]
        [sb (slice-to-opt-bytes src_name slen)])
    (db-engine-branch-reset! eng tb src_kind sb)))

(export-c (mvcc_branch_promote [eng : (Ref DbEngine)]
                               [src : (Ref (Slice u8 slen))] [slen : u64]
                               [target : (Ref (Slice u8 tlen))] [tlen : u64]
                               [force : i32]) -> i32
  (let ([sb (slice-to-opt-bytes src slen)]
        [tb (slice-to-opt-bytes target tlen)])
    (db-engine-branch-promote! eng sb tb (!= force 0))))

(export-c (mvcc_snapshot_create [eng : (Ref DbEngine)]
                                [snap_name : (Ref (Slice u8 nlen))] [nlen : u64]
                                [src_branch : (Ref (Slice u8 slen))] [slen : u64]) -> i32
  (let ([nb (slice-to-opt-bytes snap_name nlen)]
        [sb (slice-to-opt-bytes src_branch slen)])
    (db-engine-snapshot-create! eng nb sb)))

(export-c (mvcc_snapshot_delete [eng : (Ref DbEngine)]
                                [name : (Ref (Slice u8 nlen))] [nlen : u64]) -> i32
  (let ([nb (slice-to-opt-bytes name nlen)])
    (db-engine-snapshot-delete! eng nb)))

(export-c (mvcc_registry_load [eng : (Ref DbEngine)] [out_rc : (Mut i32)]) -> (Box BranchRegistry)
  (box-new (db-engine-load-registry-copy eng out_rc)))

(export-c (mvcc_registry_free [reg : (Box BranchRegistry)]) -> Unit
  (void))

(export-c (mvcc_registry_branch_count [reg : (Ref BranchRegistry)]) -> u64
  (with-view ([bs reg -> branches]) (vec-len bs)))

(export-c (mvcc_registry_branch_get [reg : (Ref BranchRegistry)] [idx : u64]
                                    [out_name : (Mut (Slice u8 ncap))] [ncap : u64]
                                    [out_parent : (Mut (Slice u8 pcap))] [pcap : u64]
                                    [out_pis : (Mut i32)]
                                    [out_fork_txid : (Mut u64)]
                                    [out_created_ms : (Mut u64)]) -> i32
  (with-view ([bs reg -> branches])
    (vec-with-slice #:types (BranchEntry i32) bs
      (lambda ([s : (Ref (Slice BranchEntry n))] [n : u64])
        (if (>= idx n)
            0
            (let-view ([e (slice-at s idx)])
              (with-view ([nm e -> name] [pn e -> parent-name])
                (let ([_a (copy-bytes-cstr-trunc! nm out_name ncap)]
                      [_b (copy-bytes-cstr-trunc! pn out_parent pcap)])
                  (mut-set! out_pis (zext i32 (field e parent-is-snap)))
                  (mut-set! out_fork_txid (field e fork-txid))
                  (mut-set! out_created_ms (field e created-at-ms))
                  1))))))))

(export-c (mvcc_registry_branch_get_ex [reg : (Ref BranchRegistry)] [idx : u64]
                                       [out_name : (Mut (Slice u8 ncap))] [ncap : u64]
                                       [out_parent : (Mut (Slice u8 pcap))] [pcap : u64]
                                       [out_pis : (Mut i32)]
                                       [out_fork_txid : (Mut u64)]
                                       [out_created_ms : (Mut u64)]
                                       [out_expires_ms : (Mut u64)]) -> i32
  (with-view ([bs reg -> branches])
    (vec-with-slice #:types (BranchEntry i32) bs
      (lambda ([s : (Ref (Slice BranchEntry n))] [n : u64])
        (if (>= idx n)
            0
            (let-view ([e (slice-at s idx)])
              (with-view ([nm e -> name] [pn e -> parent-name])
                (let ([_a (copy-bytes-cstr-trunc! nm out_name ncap)]
                      [_b (copy-bytes-cstr-trunc! pn out_parent pcap)])
                  (mut-set! out_pis (zext i32 (field e parent-is-snap)))
                  (mut-set! out_fork_txid (field e fork-txid))
                  (mut-set! out_created_ms (field e created-at-ms))
                  (mut-set! out_expires_ms (field e expires-at-ms))
                  1))))))))

(export-c (mvcc_registry_snap_count [reg : (Ref BranchRegistry)]) -> u64
  (with-view ([ss reg -> snapshots]) (vec-len ss)))

(export-c (mvcc_registry_snap_get [reg : (Ref BranchRegistry)] [idx : u64]
                                  [out_name : (Mut (Slice u8 ncap))] [ncap : u64]
                                  [out_src : (Mut (Slice u8 scap))] [scap : u64]
                                  [out_txid : (Mut u64)]
                                  [out_created_ms : (Mut u64)]) -> i32
  (with-view ([ss reg -> snapshots])
    (vec-with-slice #:types (SnapshotEntry i32) ss
      (lambda ([s : (Ref (Slice SnapshotEntry n))] [n : u64])
        (if (>= idx n)
            0
            (let-view ([e (slice-at s idx)])
              (with-view ([nm e -> name] [sb e -> source-branch])
                (let ([_a (copy-bytes-cstr-trunc! nm out_name ncap)]
                      [_b (copy-bytes-cstr-trunc! sb out_src scap)])
                  (mut-set! out_txid (field e txid))
                  (mut-set! out_created_ms (field e created-at-ms))
                  1))))))))

(export-c (mvcc_sweep_objects [eng : (Ref DbEngine)]
                              [grace_override : i64]
                              [out_b_scan : (Mut u64)]
                              [out_s_scan : (Mut u64)]
                              [out_live : (Mut u64)]
                              [out_segs_del : (Mut u64)]
                              [out_heads_del : (Mut u64)]
                              [out_kept_grace : (Mut u64)]
                              [out_drop_live : (Mut u64)]) -> i32
  (let ([st (db-engine-sweep-objects! eng grace_override)])
    (mut-set! out_b_scan (field st branches-scanned))
    (mut-set! out_s_scan (field st snapshots-scanned))
    (mut-set! out_live (field st live-segs))
    (mut-set! out_segs_del (field st segs-deleted))
    (mut-set! out_heads_del (field st heads-deleted))
    (mut-set! out_kept_grace (field st segs-kept-grace))
    (mut-set! out_drop_live (field st segs-dropped-live))
    (field st rc)))

(export-c (mvcc_diff_run [eng : (Ref DbEngine)]
                         [a_kind : i32] [a_name : (Ref (Slice u8 alen))] [alen : u64]
                         [b_kind : i32] [b_name : (Ref (Slice u8 blen))] [blen : u64]
                         [include_add_drop_rows : i32]) -> (Box DiffResult)
  (let ([ab (slice-to-opt-bytes a_name alen)]
        [bb (slice-to-opt-bytes b_name blen)])
    (box-new (db-engine-diff-refs eng a_kind ab b_kind bb (!= include_add_drop_rows 0)))))

(export-c (mvcc_diff_free [res : (Box DiffResult)]) -> Unit
  (void))

(export-c (mvcc_diff_rc [res : (Ref DiffResult)]) -> i32
  (field res rc))

(export-c (mvcc_diff_stats [res : (Ref DiffResult)]
                           [out_count : (Mut u64)]
                           [out_pruned : (Mut u64)]
                           [out_loaded : (Mut u64)]) -> Unit
  (mut-set! out_count (with-view ([es res -> entries]) (vec-len es)))
  (mut-set! out_pruned (field res subtrees-pruned))
  (mut-set! out_loaded (field res pages-loaded)))

(export-c (mvcc_diff_entry_meta [res : (Ref DiffResult)] [idx : u64]
                                [out_kind : (Mut i32)]
                                [out_tid : (Mut u32)]
                                [out_rowid : (Mut i64)]
                                [out_name : (Mut (Slice u8 ncap))] [ncap : u64]
                                [out_old_len : (Mut u64)]
                                [out_new_len : (Mut u64)]) -> i32
  (with-view ([es res -> entries])
    (vec-with-slice #:types (DiffEntry i32) es
      (lambda ([s : (Ref (Slice DiffEntry n))] [n : u64])
        (if (>= idx n)
            0
            (let-view ([e (slice-at s idx)])
              (with-view ([nm e -> name] [ob e -> old-bytes] [nb e -> new-bytes])
                (let ([_a (copy-bytes-cstr-trunc! nm out_name ncap)])
                  (mut-set! out_kind (field e kind))
                  (mut-set! out_tid (field e table-id))
                  (mut-set! out_rowid (field e rowid))
                  (mut-set! out_old_len (bytes-len ob))
                  (mut-set! out_new_len (bytes-len nb))
                  1))))))))

(export-c (mvcc_diff_entry_copy_bytes [res : (Ref DiffResult)] [idx : u64]
                                      [is_new : i32]
                                      [dst : (Mut (Slice u8 cap))] [cap : u64]) -> u64
  (with-view ([es res -> entries])
    (vec-with-slice #:types (DiffEntry u64) es
      (lambda ([s : (Ref (Slice DiffEntry n))] [n : u64])
        (if (>= idx n)
            0
            (let-view ([e (slice-at s idx)])
              (if (!= is_new 0)
                  (with-view ([nb e -> new-bytes]) (copy-bytes-raw-trunc! nb dst cap))
                  (with-view ([ob e -> old-bytes]) (copy-bytes-raw-trunc! ob dst cap)))))))))

(export-c (mvcc_diff_entry_pk_len [res : (Ref DiffResult)] [idx : u64]) -> u64
  (with-view ([es res -> entries])
    (vec-with-slice #:types (DiffEntry u64) es
      (lambda ([s : (Ref (Slice DiffEntry n))] [n : u64])
        (if (>= idx n)
            0
            (let-view ([e (slice-at s idx)])
              (with-view ([pk e -> pk-bytes]) (bytes-len pk))))))))

(export-c (mvcc_diff_entry_copy_pk [res : (Ref DiffResult)] [idx : u64]
                                   [dst : (Mut (Slice u8 cap))] [cap : u64]) -> u64
  (with-view ([es res -> entries])
    (vec-with-slice #:types (DiffEntry u64) es
      (lambda ([s : (Ref (Slice DiffEntry n))] [n : u64])
        (if (>= idx n)
            0
            (let-view ([e (slice-at s idx)])
              (with-view ([pk e -> pk-bytes]) (copy-bytes-raw-trunc! pk dst cap))))))))

(export-c (mvcc_diff_branch_from_base [eng : (Ref DbEngine)]
                                      [src_branch : (Ref (Slice u8 slen))] [slen : u64]
                                      [include_add_drop_rows : i32]) -> (Box DiffResult)
  (let ([sb (slice-to-opt-bytes src_branch slen)])
    (box-new (db-engine-diff-branch-from-base eng sb (!= include_add_drop_rows 0)))))

(export-c (mvcc_diff_target_from_branch_base [eng : (Ref DbEngine)]
                                             [src_branch : (Ref (Slice u8 slen))] [slen : u64]
                                             [target_branch : (Ref (Slice u8 tlen))] [tlen : u64]
                                             [include_add_drop_rows : i32]) -> (Box DiffResult)
  (let ([sb (slice-to-opt-bytes src_branch slen)]
        [tb (slice-to-opt-bytes target_branch tlen)])
    (box-new (db-engine-diff-target-from-branch-base eng sb tb (!= include_add_drop_rows 0)))))

(export-c (mvcc_ref_view_open [eng : (Ref DbEngine)]
                              [ref_kind : i32]
                              [ref_name : (Ref (Slice u8 nlen))] [nlen : u64]) -> (Box RefView)
  (let ([nb (slice-to-opt-bytes ref_name nlen)])
    (box-new (db-engine-open-ref-view eng ref_kind nb))))

(export-c (mvcc_ref_view_free [rv : (Box RefView)]) -> Unit
  (void))

(export-c (mvcc_ref_view_rc [rv : (Ref RefView)]) -> i32
  (field rv rc))

(export-c (mvcc_ref_view_table_count [rv : (Ref RefView)]) -> u64
  (with-view ([ts rv -> tables]) (vec-len ts)))

(export-c (mvcc_ref_view_table_meta [rv : (Ref RefView)] [idx : u64]
                                    [out_tid : (Mut u32)]
                                    [out_name : (Mut (Slice u8 ncap))] [ncap : u64]
                                    [out_schema : (Mut (Slice u8 scap))] [scap : u64]
                                    [out_schema_len : (Mut u64)]) -> i32
  (with-view ([ts rv -> tables])
    (vec-with-slice #:types (DiffTableMeta i32) ts
      (lambda ([s : (Ref (Slice DiffTableMeta n))] [n : u64])
        (if (>= idx n)
            0
            (let-view ([e (slice-at s idx)])
              (with-view ([nm e -> name] [sc e -> schema])
                (let ([_a (copy-bytes-cstr-trunc! nm out_name ncap)]
                      [_b (copy-bytes-raw-trunc! sc out_schema scap)])
                  (mut-set! out_tid (field e tid))
                  (mut-set! out_schema_len (bytes-len sc))
                  1))))))))

(export-c (mvcc_ref_view_scan_table [rv : (Ref RefView)] [table_idx : u64]
                                    [cb_ctx : (Ptr u8)]) -> i32
  (handle
    (ref-view-scan-table! rv table_idx)
    [(RefEmitRow rowid val)
     (let-view ([(vs vn) (bytes-slice val)])
       (mvcc_scan_emit_cb cb_ctx rowid vs vn))]))

(export-c (bedrock_s3_cache_ring_contains [c : (Ref S3StoreCache)]
                                          [seg_id : u64] [chunk_idx : u64]) -> i32
  (if (s3-cache-ring-contains? c seg_id chunk_idx) 1 0))

(export-c (bedrock_s3_cache_ring_get_page [c : (Mut S3StoreCache)]
                                          [seg_id : u64] [chunk_idx : u64]
                                          [chunk_start_page : u64] [page_idx : u64]
                                          [out_buf : (Mut (Slice u8 ocap))] [ocap : u64]) -> i64
  (s3-cache-ring-get-page! c seg_id chunk_idx chunk_start_page page_idx out_buf ocap))

(export-c (bedrock_s3_cache_ring_put [c : (Mut S3StoreCache)]
                                     [seg_id : u64] [chunk_idx : u64]
                                     [data : (Ref (Slice u8 dlen))] [dlen : u64]) -> Unit
  (s3-cache-ring-put! c seg_id chunk_idx data dlen))

(export-c (bedrock_s3_cache_ring_evict_seg [c : (Mut S3StoreCache)] [seg_id : u64]) -> Unit
  (s3-cache-ring-evict-seg! c seg_id))

(export-c (bedrock_s3_cache_sf_find [c : (Ref S3StoreCache)]
                                    [seg_id : u64] [chunk_idx : u64]) -> u64
  (s3-cache-sf-find c seg_id chunk_idx))

(export-c (bedrock_s3_cache_sf_insert [c : (Mut S3StoreCache)]
                                      [seg_id : u64] [chunk_idx : u64]
                                      [req_tag : u64]) -> Unit
  (s3-cache-sf-insert! c seg_id chunk_idx req_tag))

(export-c (bedrock_s3_cache_sf_remove_if [c : (Mut S3StoreCache)]
                                         [seg_id : u64] [chunk_idx : u64]
                                         [expected_tag : u64]) -> Unit
  (s3-cache-sf-remove-if! c seg_id chunk_idx expected_tag))

(export-c (bedrock_s3_cache_disk_touch [c : (Mut S3StoreCache)]
                                       [fname : (Ref (Slice u8 flen))] [flen : u64]) -> Unit
  (s3-cache-disk-touch! c fname flen))

(export-c (bedrock_s3_cache_disk_record_and_evict [c : (Mut S3StoreCache)]
                                                  [fname : (Ref (Slice u8 flen))] [flen : u64]
                                                  [size : u64]) -> u64
  (s3-cache-disk-record-and-evict! c fname flen size))

(export-c (bedrock_s3_cache_disk_pop_evicted [c : (Mut S3StoreCache)]
                                             [dst : (Mut (Slice u8 cap))] [cap : u64]) -> u64
  (s3-cache-disk-pop-evicted! c dst cap))

(export-c (bedrock_s3_cache_ra_note_eof [c : (Mut S3StoreCache)]
                                        [seg_id : u64] [max_chunk : u64]) -> Unit
  (s3-cache-ra-note-eof! c seg_id max_chunk))

(export-c (bedrock_s3_cache_ra_plan [c : (Mut S3StoreCache)]
                                    [seg_id : u64] [chunk_idx : u64]
                                    [in_flight_ops : u64]
                                    [out_chunks : (Mut (Slice u64 cap))] [cap : u64]) -> u64
  (s3-cache-ra-plan! c seg_id chunk_idx in_flight_ops out_chunks cap))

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
        (set-field! out slab (field b ptr))
        (set-field! out slab-len (field b len)))
      (with-view ([b a -> errmsg data])
        (set-field! out errmsg (if (!= err 0) (field b ptr) (null-ptr u8)))
        (set-field! out errmsg-len em-len))
      (with-view ([v (field a param-names)])  (set-field! out param-names  (field v ptr)) (set-field! out n-params       (field v len)))
      (with-view ([v (field a expr-pool)])    (set-field! out expr-pool    (field v ptr)) (set-field! out n-expr-pool    (field v len)))
      (with-view ([v (field a span-pool)])    (set-field! out span-pool    (field v ptr)) (set-field! out n-span-pool    (field v len)))
      (with-view ([v (field a row-spans)])    (set-field! out row-spans    (field v ptr)) (set-field! out n-row-spans    (field v len)))
      (with-view ([v (field a exprs)])        (set-field! out exprs        (field v ptr)) (set-field! out n-exprs        (field v len)))
      (with-view ([v (field a sel-items)])    (set-field! out sel-items    (field v ptr)) (set-field! out n-sel-items    (field v len)))
      (with-view ([v (field a order-items)])  (set-field! out order-items  (field v ptr)) (set-field! out n-order-items  (field v len)))
      (with-view ([v (field a windows)])      (set-field! out windows      (field v ptr)) (set-field! out n-windows      (field v len)))
      (with-view ([v (field a from-items)])   (set-field! out from-items   (field v ptr)) (set-field! out n-from-items   (field v len)))
      (with-view ([v (field a select-cores)]) (set-field! out select-cores (field v ptr)) (set-field! out n-select-cores (field v len)))
      (with-view ([v (field a ctes)])         (set-field! out ctes         (field v ptr)) (set-field! out n-ctes         (field v len)))
      (with-view ([v (field a selects)])      (set-field! out selects      (field v ptr)) (set-field! out n-selects      (field v len)))
      (with-view ([v (field a upserts)])      (set-field! out upserts      (field v ptr)) (set-field! out n-upserts      (field v len)))
      (with-view ([v (field a stmts)])        (set-field! out stmts        (field v ptr)) (set-field! out n-stmts        (field v len)))
      (with-view ([v (field a col-defs)])     (set-field! out col-defs     (field v ptr)) (set-field! out n-col-defs     (field v len)))
      (with-view ([v (field a fk-defs)])      (set-field! out fk-defs      (field v ptr)) (set-field! out n-fk-defs      (field v len)))
      (with-view #:mut ([t (field a tbl-schema)])  (set-field! out tbl-schema  (mut-as-ptr t)))
      (with-view #:mut ([t (field a idx-schema)])  (set-field! out idx-schema  (mut-as-ptr t)))
      (with-view #:mut ([t (field a trig-schema)]) (set-field! out trig-schema (mut-as-ptr t)))
      (with-view #:mut ([t (field a view-schema)]) (set-field! out view-schema (mut-as-ptr t))))
    err))

(export-c (bedrock_sql_arena_new) -> (Box SqlAstArena)
  (box-new (sql-ast-arena-new)))

(export-c (bedrock_sql_arena_free [a : (Box SqlAstArena)]) -> Unit
  (void))

;; A missing schema is an empty slice. Every present identifier includes
;; its C terminator and is borrowed only during this catalog lookup.
(import-c (mvcc_implicit_rowid_missing [db : (Ptr u8)] [s : (Ref (Slice u8 ns))] [ns : u64]
                                        [t : (Ref (Slice u8 nt))] [nt : u64]
                                        [c : (Ref (Slice u8 nc))] [nc : u64]) -> bool)

(import-c (mvcc_authorizer_call [db : (Ptr u8)] [action : i32] [a : (Ref CString)]
                                [b : (Ref CString)] [schema : (Ref CString)]) -> i32)
(import-c (mvcc_temp_view [db : (Ptr u8)] [name : (Ref CString)]) -> bool)

(export-c (mvcc_authorize [db : (Ptr u8)] [stmt : (Ref SqlPrepared)]
                          [name : (Ref (Slice u8 n))] [n : u64]) -> i32
  (handle (sql-authorize stmt name n)
    [(SqlAuthorize action a b schema) (mvcc_authorizer_call db action a b schema)]
    [(SqlTempView table) (mvcc_temp_view db table)]))

(export-c (mvcc_parameter_index [s : (Ref SqlStatement)] [key : (Ref (Slice u8 n))] [n : u64]) -> i32
  (sql-parameter-index s key n))

(export-c (mvcc_clear_literals [p : (Mut (OptionalBox SqlLiterals))]) -> Unit
  (mut-set! p (box-empty #:types (SqlLiterals))))

(export-c (mvcc_literal_offset [row : (Ref SqlLiterals)] [idx : u64]) -> u64
  (sql-literal-offset row idx))

(export-c (mvcc_prepare_statement [a : (Mut SqlAstArena)] [sql : (Ref (Slice u8 n))] [n : u64]
                                  [off : u64] [public : bool] [db : (Ptr u8)]
                                  [err : (Mut (Slice u8 cap))] [cap : u64]
                                  [out : (Mut SqlPrepared)]) -> Unit
  (handle
    (sql-prepare! a sql n off public out err cap)
    [(NoImplicitRowid schema table col)
     (let-view ([(s ns) (bytes-slice schema)] [(t nt) (bytes-slice table)] [(c nc) (bytes-slice col)])
       (mvcc_implicit_rowid_missing db s ns t nt c nc))]))

(export-c (bedrock_sql_parse_stmt [a : (Mut SqlAstArena)]
                                  [sql : (Ref (Slice u8 len))] [len : u64] [start_off : u64]
                                  [out_view : (Mut AstView)]) -> i32
  (var [eof : i32 0])
  (var [s0 : u64 0])
  (var [e0 : u64 0])
  (var [nxt : u64 0])
  (let ([root (sql-parse-stmt! sql len (if (= len 0) 0 start_off) a eof s0 e0 nxt)])
    (fill-ast-view! a sql len root eof s0 e0 nxt out_view)))

(export-c (mvcc_view_source [a : (Mut SqlAstArena)]
                             [sql : (Ref (Slice u8 n))] [n : u64]
                             [schema : (Ref (Slice u8 m))] [m : u64] [bad : (Mut Bytes)]) -> bool
  (let ([root (sql-parse-select! sql n a)])
    (sql-view-source! a sql n root schema m bad)))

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

;; ============================================================================
;; Binary Format Decoder Fuzzing Export (`tests/fuzz_libfuzzer.c`)
;; ============================================================================
;; Exercises every 0-unsafe binary decoder (`LMCM`, `LMCP`, B/KB-Tree nodes,
;; catalog, freelist, `LMRG` branch registry, and SQLite 3 binary records) on
;; arbitrary mutated byte slices. Returns 0 on valid decode, -1 on `Corrupt`.
(export-c (bedrock_fuzz_decode_binary [kind : i32]
                                      [data : (Ref (Slice u8 len))]
                                      [len : u64]) -> i32
  (let ([b (bytes-from-slice data len)])
    (handle
      (cond
        [(= kind 0)
         (let ([hdr (cow-meta-decode b)])
           (handle
             (cow-delta-replay hdr)
             [(ReplayDelta _is-idx _is-del _id _key _data _val _ver) (void)]))
         0]
        [(= kind 1)
         (let ([_fh (cow-frame-parse-header-verified b)]) 0)]
        [(= kind 2)
         (let ([_bl (cow-bleaf-decode b)]) 0)]
        [(= kind 3)
         (let ([_bi (cow-binternal-decode b)]) 0)]
        [(= kind 4)
         (let ([_kl (cow-kbleaf-decode b)]) 0)]
        [(= kind 5)
         (let ([_ki (cow-kbinternal-decode b)]) 0)]
        [(= kind 6)
         (let ([_cat (cow-catalog-decode b)]) 0)]
        [(= kind 7)
         (let ([_fl (cow-freelist-decode b)]) 0)]
        [(= kind 8)
         (let* ([reg (branch-registry-decode b)]
                [_re (branch-registry-encode reg)])
           0)]
        [(= kind 9)
         (for-index ([ci 8])
           (let ([_v (record-decode-col b ci)]) (void)))
         0]
        [(= kind 10)
         (handle
           (let ([_h (repl-batch-verify data len)]) 0)
           [(ReplCorrupt) -1])]
        [(= kind 11)
         (handle
           (let ([_h (repl-parse-tx-chunk b)]) 0)
           [(ReplCorrupt) -1])]
        [(= kind 12)
         (handle
           (let* ([sl (repl-slot-decode b)]
                  [_re (let-view ([nm (field sl name)])
                         (repl-slot-encode (field sl confirmed-lsn) (field sl snapshot-lsn)
                                           (field sl flags) nm))])
             0)
           [(ReplCorrupt) -1])]
        [(= kind 13)
         (handle
           (let* ([pr (repl-progress-decode b)]
                  [_re (let-view ([sid (field pr source-db-id)])
                         (repl-progress-encode sid (field pr applied-lsn)
                                               (field pr last-origin)))])
             0)
           [(ReplCorrupt) -1])]
        [else -1])
      [(Corrupt) -1])))

;; ============================================================================
;; 9. Logical Replication Bridge Exports (Storage-Agnostic Capture & Verification)
;; ============================================================================

(export-c (mvcc_engine_repl_active [eng : (Ref DbEngine)]) -> i32
  (if (db-engine-repl-active? eng) 1 0))

(export-c (mvcc_engine_durable_lsn [eng : (Ref DbEngine)] [strict_sync : i32]) -> u64
  (db-engine-durable-lsn eng (!= strict_sync 0)))

(export-c (mvcc_tx_set_repl_suppress [tx : (Mut TxState)] [suppress : i32]) -> i32
  (if (tx-set-repl-suppress! tx (!= suppress 0)) 1 0))

(export-c (mvcc_tx_set_repl_origin [tx : (Mut TxState)] [origin : u64]) -> Unit
  (tx-set-repl-origin! tx origin))

(export-c (mvcc_tx_table_epoch [tx : (Ref TxState)] [tid : u32]) -> u64
  (let-view ([sn (field tx snapshot)])
    (db-root-table-epoch sn tid)))

(export-c (mvcc_tx_tag_last_write [tx : (Mut TxState)]
                                  [repl_op : u8]
                                  [old_pk : (Ref (Slice u8 pk_len))]
                                  [pk_len : u64]) -> Unit
  (let ([pk (if (or (= pk_len 0) (unsafe (ptr-null? (slice-as-ptr old_pk))))
                (bytes-empty)
                (bytes-from-slice old_pk pk_len))])
    (tx-tag-last-write! tx repl_op pk)))

(export-c (mvcc_tx_put_repl [tx : (Mut TxState)]
                            [table_id : u32]
                            [key : i64]
                            [val : (Ref (Slice u8 vlen))]
                            [vlen : u64]
                            [repl_op : u8]
                            [old_pk : (Ref (Slice u8 pk_len))]
                            [pk_len : u64]) -> i32
  (let ([vb (if (or (= vlen 0) (unsafe (ptr-null? (slice-as-ptr val))))
                (bytes-empty)
                (bytes-from-slice val vlen))]
        [pk (if (or (= pk_len 0) (unsafe (ptr-null? (slice-as-ptr old_pk))))
                (bytes-empty)
                (bytes-from-slice old_pk pk_len))])
    (handle
      (begin (tx-put-repl tx table_id key vb repl_op pk) 0)
      [(Conflict) -1])))

(export-c (mvcc_tx_delete_repl [tx : (Mut TxState)]
                               [table_id : u32]
                               [key : i64]
                               [old_pk : (Ref (Slice u8 pk_len))]
                               [pk_len : u64]) -> i32
  (let ([pk (if (or (= pk_len 0) (unsafe (ptr-null? (slice-as-ptr old_pk))))
                (bytes-empty)
                (bytes-from-slice old_pk pk_len))])
    (handle
      (begin (tx-delete-repl tx table_id key pk) 0)
      [(Conflict) -1])))

(export-c (mvcc_tx_stage_repl_ddl [tx : (Mut TxState)]
                                  [ddl_kind : u8]
                                  [table_id : u32]
                                  [old_table_id : u32]
                                  [schema : (Ref (Slice u8 slen))]
                                  [slen : u64]
                                  [event : (Ref (Slice u8 elen))]
                                  [elen : u64]) -> u64
  (let ([sb (if (or (= slen 0) (unsafe (ptr-null? (slice-as-ptr schema))))
                (bytes-empty)
                (bytes-from-slice schema slen))]
        [eb (if (or (= elen 0) (unsafe (ptr-null? (slice-as-ptr event))))
                (bytes-empty)
                (bytes-from-slice event elen))])
    (tx-stage-repl-ddl! tx ddl_kind table_id old_table_id sb eb)))

(export-c (mvcc_random_u64) -> u64
  (let ([v (sql-random-os)])
    (match v
      [(SqlInt x) (zext u64 x)]
      [else 0])))

(export-c (mvcc_repl_batch_verify [buf : (Ref (Slice u8 len))]
                                  [len : u64]
                                  [out_ver : (Mut u16)]
                                  [out_flags : (Mut u16)]
                                  [out_db_hi : (Mut u64)]
                                  [out_db_lo : (Mut u64)]
                                  [out_first_lsn : (Mut u64)]
                                  [out_last_lsn : (Mut u64)]
                                  [out_body_off : (Mut u64)]
                                  [out_body_len : (Mut u64)]) -> i32
  (if (unsafe (ptr-null? (slice-as-ptr buf)))
      -1
      (handle
        (let ([h (repl-batch-verify buf len)])
          (mut-set! out_ver (field h version))
          (mut-set! out_flags (field h flags))
          (mut-set! out_db_hi (field h db-id-hi))
          (mut-set! out_db_lo (field h db-id-lo))
          (mut-set! out_first_lsn (field h first-lsn))
          (mut-set! out_last_lsn (field h last-lsn))
          (mut-set! out_body_off (field h body-off))
          (mut-set! out_body_len (field h body-len))
          0)
        [(ReplCorrupt) -1])))

(export-c (mvcc_repl_chunk_parse [buf : (Ref (Slice u8 len))]
                                 [len : u64]
                                 [out_total : (Mut u16)]
                                 [out_idx : (Mut u16)]
                                 [out_poff : (Mut u64)]
                                 [out_plen : (Mut u64)]) -> i32
  (if (unsafe (ptr-null? (slice-as-ptr buf)))
      -1
      (let ([ch (bytes-from-slice buf len)])
        (handle
          (let ([h (repl-parse-tx-chunk ch)])
            (mut-set! out_total (field h total-chunks))
            (mut-set! out_idx (field h chunk-idx))
            (mut-set! out_poff (field h payload-off))
            (mut-set! out_plen (field h payload-len))
            0)
          [(ReplCorrupt) -1]))))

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

(export-c (mvcc_repl_append_rec [out : (Mut Bytes)] [rec_type : u8]
                                [body : (Ref (Slice u8 blen))] [blen : u64]) -> Unit
  (if (or (= blen 0) (unsafe (ptr-null? (slice-as-ptr body))))
      (let ([empty (array-repeat (trunc u8 0) 1)])
        (let-view ([es (array-slice empty)])
          (let-view ([sub (sub-slice es 0 0)])
            (repl-append-rec-slice! out rec_type sub 0))))
      (repl-append-rec-slice! out rec_type body blen)))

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

(export-c (mvcc_repl_batch_wrap [db_id : (Ref (Slice u8 id_len))] [id_len : u64]
                                [flags : u16] [first_lsn : u64] [last_lsn : u64]
                                [body : (Ref (Slice u8 blen))] [blen : u64]
                                [out : (Mut Bytes)]) -> Unit
  (let ([eff-id   (if (unsafe (ptr-null? (slice-as-ptr db_id))) 0 id_len)]
        [eff-blen (if (unsafe (ptr-null? (slice-as-ptr body))) 0 blen)])
    (let-view ([ids (sub-slice db_id 0 eff-id)]
               [bs  (sub-slice body 0 eff-blen)])
      (mut-set! out (repl-batch-wrap-slice ids eff-id flags first_lsn last_lsn bs eff-blen)))))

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

(export-c (mvcc_repl_progress_encode [src_id : (Ref (Slice u8 id_len))] [id_len : u64]
                                     [lsn : u64] [origin : u64]
                                     [out : (Mut Bytes)]) -> Unit
  (let ([eff-id (if (unsafe (ptr-null? (slice-as-ptr src_id))) 0 id_len)])
    (let-view ([ids (sub-slice src_id 0 eff-id)])
      (repl-progress-encode-slice ids eff-id lsn origin out))))

(export-c (mvcc_repl_encode_cells_record [cells : (Ref (Slice SqlResultCell n))] [n : u64]
                                         [out : (Mut Bytes)]) -> Unit
  (when (and (> n 0) (not (unsafe (ptr-null? (slice-as-ptr cells)))))
    (repl-encode-cells-record! cells n out)))

(export-c (mvcc_repl_validate_raw_record [rec : (Ref (Slice u8 rlen))] [rlen : u64]) -> bool
  (if (or (= rlen 0) (unsafe (ptr-null? (slice-as-ptr rec))))
      #t
      (repl-validate-raw-record rec rlen)))

(export-c (mvcc_repl_encode_table_schema [tbl : (Ref SqlTable)] [tid : u32] [ep : u64]
                                         [out : (Mut Bytes)]) -> Unit
  (repl-encode-table-schema! tbl tid ep out))

(export-c (mvcc_repl_encode_ddl_create_table [tbl : (Ref SqlTable)] [tid : u32] [ep : u64]
                                             [out_schema : (Mut Bytes)] [out_ev : (Mut Bytes)]) -> Unit
  (repl-encode-ddl-create-table! tbl tid ep out_schema out_ev))

(export-c (mvcc_repl_encode_ddl_drop_table [tid : u32] [name : (Ref (Slice u8 n))] [n : u64]
                                           [out_ev : (Mut Bytes)]) -> Unit
  (let ([eff-n (if (unsafe (ptr-null? (slice-as-ptr name))) 0 n)])
    (let-view ([ns (sub-slice name 0 eff-n)])
      (repl-encode-ddl-drop-table! tid ns eff-n out_ev))))

(export-c (mvcc_repl_encode_ddl_add_col [tbl : (Ref SqlTable)] [tid : u32] [col_idx : u16]
                                        [out_schema : (Mut Bytes)] [out_ev : (Mut Bytes)]) -> Unit
  (repl-encode-ddl-add-col! tbl tid col_idx out_schema out_ev))

(export-c (mvcc_repl_encode_ddl_rename_col [tbl : (Ref SqlTable)] [tid : u32] [col_idx : u16]
                                           [old_col : (Ref (Slice u8 on))] [on : u64]
                                           [new_col : (Ref (Slice u8 nn))] [nn : u64]
                                           [out_schema : (Mut Bytes)] [out_ev : (Mut Bytes)]) -> Unit
  (let ([eon (if (unsafe (ptr-null? (slice-as-ptr old_col))) 0 on)]
        [enn (if (unsafe (ptr-null? (slice-as-ptr new_col))) 0 nn)])
    (let-view ([os (sub-slice old_col 0 eon)]
               [ns (sub-slice new_col 0 enn)])
      (repl-encode-ddl-rename-col! tbl tid col_idx os eon ns enn out_schema out_ev))))

(export-c (mvcc_repl_encode_ddl_rename_table [old_tid : u32] [new_tid : u32]
                                             [old_name : (Ref (Slice u8 on))] [on : u64]
                                             [tbl : (Ref SqlTable)]
                                             [out_schema : (Mut Bytes)] [out_ev : (Mut Bytes)]) -> Unit
  (let ([eon (if (unsafe (ptr-null? (slice-as-ptr old_name))) 0 on)])
    (let-view ([os (sub-slice old_name 0 eon)])
      (repl-encode-ddl-rename-table! old_tid new_tid os eon tbl out_schema out_ev))))

(export-c (mvcc_repl_encode_ddl_create_index [tid : u32] [ep : u64]
                                             [im : (Ref SqlIndex)] [out_ev : (Mut Bytes)]) -> Unit
  (repl-encode-ddl-create-index! tid ep im out_ev))

(export-c (mvcc_repl_encode_ddl_drop_index [idx_name : (Ref (Slice u8 in))] [in : u64]
                                           [tbl_name : (Ref (Slice u8 tn))] [tn : u64]
                                           [out_ev : (Mut Bytes)]) -> Unit
  (let ([ein (if (unsafe (ptr-null? (slice-as-ptr idx_name))) 0 in)]
        [etn (if (unsafe (ptr-null? (slice-as-ptr tbl_name))) 0 tn)])
    (let-view ([is (sub-slice idx_name 0 ein)]
               [ts (sub-slice tbl_name 0 etn)])
      (repl-encode-ddl-drop-index! is ein ts etn out_ev))))

(export-c (mvcc_repl_encode_ddl_create_view [vm : (Ref SqlDefinition)] [out_ev : (Mut Bytes)]) -> Unit
  (repl-encode-ddl-create-view! vm out_ev))

(export-c (mvcc_repl_encode_ddl_drop_view [view_name : (Ref (Slice u8 vn))] [vn : u64]
                                          [out_ev : (Mut Bytes)]) -> Unit
  (let ([evn (if (unsafe (ptr-null? (slice-as-ptr view_name))) 0 vn)])
    (let-view ([vs (sub-slice view_name 0 evn)])
      (repl-encode-ddl-drop-view! vs evn out_ev))))

(export-c (mvcc_repl_encode_ddl_create_trigger [tr : (Ref SqlDefinition)] [out_ev : (Mut Bytes)]) -> Unit
  (repl-encode-ddl-create-trigger! tr out_ev))

(export-c (mvcc_repl_encode_ddl_drop_trigger [trig_name : (Ref (Slice u8 tn))] [tn : u64]
                                             [tbl_name : (Ref (Slice u8 bn))] [bn : u64]
                                             [out_ev : (Mut Bytes)]) -> Unit
  (let ([etn (if (unsafe (ptr-null? (slice-as-ptr trig_name))) 0 tn)]
        [ebn (if (unsafe (ptr-null? (slice-as-ptr tbl_name))) 0 bn)])
    (let-view ([ts (sub-slice trig_name 0 etn)]
               [bs (sub-slice tbl_name 0 ebn)])
      (repl-encode-ddl-drop-trigger! ts etn bs ebn out_ev))))

(export-c (mvcc_repl_encode_ddl_alter_table [tbl : (Ref SqlTable)] [tid : u32]
                                            [alter_sql : (Ref (Slice u8 sn))] [sn : u64]
                                            [out_schema : (Mut Bytes)] [out_ev : (Mut Bytes)]) -> Unit
  (let ([esn (if (unsafe (ptr-null? (slice-as-ptr alter_sql))) 0 sn)])
    (let-view ([ss (sub-slice alter_sql 0 esn)])
      (repl-encode-ddl-alter-table! tbl tid ss esn out_schema out_ev))))

(export-c (mvcc_repl_encode_ddl_type [kind : u8]
                                     [type_name : (Ref (Slice u8 tn))] [tn : u64]
                                     [sql : (Ref (Slice u8 sn))] [sn : u64]
                                     [out_ev : (Mut Bytes)]) -> Unit
  (let ([etn (if (unsafe (ptr-null? (slice-as-ptr type_name))) 0 tn)]
        [esn (if (unsafe (ptr-null? (slice-as-ptr sql))) 0 sn)])
    (let-view ([ts (sub-slice type_name 0 etn)]
               [ss (sub-slice sql 0 esn)])
      (repl-encode-ddl-type! kind ts etn ss esn out_ev))))

(export-c (mvcc_repl_cache_new) -> (Box SqlReplSchemaCache)
  (box-new (repl-schema-cache-new)))

(export-c (mvcc_repl_cache_free [cache : (Box SqlReplSchemaCache)]) -> Unit
  (ignore cache))

(export-c (mvcc_repl_cache_parse_put [cache : (Mut SqlReplSchemaCache)]
                                     [buf : (Ref (Slice u8 len))] [len : u64]) -> bool
  (if (unsafe (ptr-null? (slice-as-ptr buf)))
      #f
      (repl-schema-cache-parse-put! cache buf len)))

(export-c (mvcc_repl_cache_find [cache : (Ref SqlReplSchemaCache)] [epoch : u64]) -> (Ptr SqlReplSchema)
  (let ([idx (repl-schema-cache-find-idx cache epoch)])
    (if (< idx 0)
        (unsafe (null-ptr SqlReplSchema))
        (unsafe
          (use-view [items cache -> items])
          (use-view [(xs n) (vec-slice items)])
          (let ([ui (zext u64 idx)])
            (if (< ui n)
                (begin
                  (use-view [bx (slice-at xs ui)])
                  (use-view [s (box-deref bx)])
                  (ref-as-ptr s))
                (null-ptr SqlReplSchema)))))))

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

(export-c (mvcc_repl_batch_make [src : (Mut Bytes)] [first_lsn : u64] [last_lsn : u64]
                                [flags : u16] [has_more : i32]) -> (Box SqlReplBatch)
  (box-new (repl-batch-take-bytes! src first_lsn last_lsn flags has_more)))

(export-c (mvcc_repl_batch_free [b : (Box SqlReplBatch)]) -> Unit
  (ignore b))

;; Checked table enum binding mutators (called pre-publication on uniquely owned SqlTable).
(export-c (mvcc_table_set_col_enum [t : (Mut SqlTable)] [ci : u64]
                                   [rich : u8] [elem_rich : u8] [strict : u8] [aff : u8]
                                   [type_id : u32] [ename : (Ref (Slice u8 elen))] [elen : u64]) -> Unit
  (let ([eff (if (unsafe (ptr-null? (slice-as-ptr ename))) 0 elen)])
    (let-view ([es (sub-slice ename 0 eff)])
      (sql-table-set-col-enum! t ci rich elem_rich strict aff type_id es eff))))

(export-c (mvcc_table_set_col_default [t : (Mut SqlTable)] [ci : u64]
                                      [val : (Ref SqlResultCell)]) -> Unit
  (sql-table-set-col-default! t ci val))

;; Zero-copy JSON / JSONB helpers writing directly into owned SqlResultCell (`Val`).
(export-c (mvcc_json_valid [s : (Ref (Slice u8 n))] [n : u64]) -> i32
  (if (or (= n 0) (unsafe (ptr-null? (slice-as-ptr s))))
      0
      (ext-json-valid? s n)))

(export-c (mvcc_jsonb_valid [s : (Ref (Slice u8 n))] [n : u64]) -> i32
  (if (or (= n 0) (unsafe (ptr-null? (slice-as-ptr s))))
      0
      (ext-jsonb-valid? s n)))

(export-c (mvcc_json_to_jsonb [s : (Ref (Slice u8 n))] [n : u64]
                              [out : (Mut SqlResultCell)]) -> i32
  (if (or (= n 0) (unsafe (ptr-null? (slice-as-ptr s))))
      -1
      (ext-json-to-jsonb! s n out)))

(export-c (mvcc_jsonb_to_text [s : (Ref (Slice u8 n))] [n : u64]
                              [out : (Mut SqlResultCell)]) -> i32
  (if (or (= n 0) (unsafe (ptr-null? (slice-as-ptr s))))
      -1
      (ext-jsonb-to-text! s n out)))

(export-c (mvcc_lex_next_safe [s : (Ref (Slice u8 n))] [n : u64] [pos : (Mut u64)]
                              [out_kind : (Mut i32)] [out_start : (Mut u64)] [out_len : (Mut u64)]
                              [out_text : (Mut Bytes)]) -> Unit
  (bytes-clear! out_text)
  (let ([slab (bytes-empty)]
        [tok  (safe-tok-empty)])
    (let ([eff (if (unsafe (ptr-null? (slice-as-ptr s))) 0 n)])
      (let-view ([ss (sub-slice s 0 eff)])
        (sql-safe-lex-next! ss eff pos slab tok)
        (mut-set! out_kind (field tok kind))
        (mut-set! out_start (field tok start-off))
        (mut-set! out_len (field tok len))
        (let ([toff (field tok text-off)] [tlen (field tok text-len)])
          (if (= (field tok in-slab) 1)
              (let-view ([(sb sl) (bytes-slice slab)])
                (when (and (<= toff sl) (<= tlen (- sl toff)))
                  (let-view ([sub (sub-slice sb toff tlen)])
                    (bytes-append-slice! out_text sub tlen))))
              (when (and (<= toff eff) (<= tlen (- eff toff)))
                (let-view ([sub (sub-slice ss toff tlen)])
                  (bytes-append-slice! out_text sub tlen)))))))
    (bytes-push! out_text 0)))

;; ============================================================================
;; Full-Text Search (FTS / BM25) C-ABI Entry Points
;; ============================================================================

(define-struct FtsSearchHandle #:layout c
  [query  : FtsQuery]
  [result : FtsSearchResult])

(define-fn (fts-unpack-col-names [packed : (Ref (Slice u8 clen))] [clen : u64]) -> (Vec Bytes)
  (let ([out (vec-new #:types (Bytes))])
    (when (or (= clen 0) (unsafe (ptr-null? (slice-as-ptr packed))))
      (return out))
    (loop ([start : u64 0]) #:invariant (<= start clen)
      (when (< start clen)
        (let ([end (min (loop ([i : u64 start]) #:invariant (<= i clen)
                          (if (and (< i clen) (!= (slice-ref packed i) 0))
                              (recur (+! i 1))
                              i))
                        clen)])
          (when (> end start)
            (let ([n (- end start)])
              (let-view ([sub (sub-slice packed start n)])
                (vec-push! out (bytes-from-slice sub n)))))
          (if (< end clen)
              (recur (+! end 1))
              (void)))))
    out))

(define-fn (fts-build-opts [stemmer : u8] [k1 : f64] [b : f64]
                           [n_weights : u8] [weights : (Ref (Slice f64 wlen))] [wlen : u64]
                           [limit : u64]) -> FtsSearchOpts
  (var [opts : FtsSearchOpts (fts-search-opts-default stemmer limit)])
  (when (f> k1 0.0) (set-field! opts k1 k1))
  (when (and (f>= b 0.0) (f<= b 1.0)) (set-field! opts b b))
  (when (and (> n_weights 0) (not (unsafe (ptr-null? (slice-as-ptr weights)))))
    (let ([nw (min (min (zext u64 n_weights) wlen) 16)])
      (set-field! opts n-weights (trunc u8 nw))
      (with-view #:mut ([ws (field opts weights)])
        (loop ([i : u64 0]) #:invariant (<= i nw)
          (when (< i nw)
            (array-set! ws i (slice-ref weights i))
            (recur (+! i 1)))))))
  opts)

(export-c (mvcc_fts_doc_new [stemmer : u8]) -> (Box FtsDocBuilder)
  (box-new (fts-doc-builder-new stemmer)))

(export-c (mvcc_fts_doc_add_col [b : (Mut FtsDocBuilder)] [col_idx : u8]
                                [s : (Ref (Slice u8 n))] [n : u64]) -> Unit
  (when (and (> n 0) (not (unsafe (ptr-null? (slice-as-ptr s)))))
    (fts-doc-builder-add-col! b col_idx s n)))

(export-c (mvcc_fts_doc_tx_insert [tx : (Mut TxState)] [index_id : u32]
                                  [rowid : i64] [b : (Box FtsDocBuilder)]) -> i32
  (let ([doc (fts-doc-builder-finish (box-unbox b))])
    (handle
      (begin (fts-tx-insert-doc! tx index_id rowid doc) 0)
      [(Conflict) -1])))

(export-c (mvcc_fts_doc_tx_delete [tx : (Mut TxState)] [index_id : u32]
                                  [rowid : i64] [b : (Box FtsDocBuilder)]) -> i32
  (let ([doc (fts-doc-builder-finish (box-unbox b))])
    (handle
      (begin (fts-tx-delete-doc! tx index_id rowid doc) 0)
      [(Conflict) -1])))

(export-c (mvcc_fts_doc_build_add [build : (Mut IndexBuild)] [rowid : i64]
                                  [b : (Box FtsDocBuilder)]) -> i32
  (let ([doc (fts-doc-builder-finish (box-unbox b))])
    (if (fts-build-add-doc! build rowid doc) 0 -1)))

(export-c (mvcc_fts_doc_free [b : (Box FtsDocBuilder)]) -> Unit
  (void))

(export-c (mvcc_fts_search_tx [tx : (Mut TxState)] [index_id : u32]
                              [query : (Ref (Slice u8 qlen))] [qlen : u64]
                              [cols_packed : (Ref (Slice u8 clen))] [clen : u64]
                              [stemmer : u8] [k1 : f64] [b : f64]
                              [n_weights : u8] [weights : (Ref (Slice f64 wlen))] [wlen : u64]
                              [limit : u64]) -> (Box FtsSearchHandle)
  (let* ([cols (fts-unpack-col-names cols_packed clen)]
         [opts (fts-build-opts stemmer k1 b n_weights weights wlen limit)]
         [q    (if (or (= qlen 0) (unsafe (ptr-null? (slice-as-ptr query))))
                   (FtsQuery (vec-new #:types (FtsQNode)) (vec-new #:types (Bytes)) -1 #f)
                   (fts-parse-query query qlen cols stemmer))]
         [res  (fts-search-tx tx index_id q opts)])
    (box-new (FtsSearchHandle q res))))

(export-c (mvcc_fts_search_engine [eng : (Ref DbEngine)] [index_id : u32]
                                  [query : (Ref (Slice u8 qlen))] [qlen : u64]
                                  [cols_packed : (Ref (Slice u8 clen))] [clen : u64]
                                  [stemmer : u8] [k1 : f64] [b : f64]
                                  [n_weights : u8] [weights : (Ref (Slice f64 wlen))] [wlen : u64]
                                  [limit : u64]) -> (Box FtsSearchHandle)
  (let* ([cols (fts-unpack-col-names cols_packed clen)]
         [opts (fts-build-opts stemmer k1 b n_weights weights wlen limit)]
         [q    (if (or (= qlen 0) (unsafe (ptr-null? (slice-as-ptr query))))
                   (FtsQuery (vec-new #:types (FtsQNode)) (vec-new #:types (Bytes)) -1 #f)
                   (fts-parse-query query qlen cols stemmer))]
         [res  (fts-search-engine eng index_id q opts)])
    (box-new (FtsSearchHandle q res))))

(export-c (mvcc_fts_handle_hit_count [h : (Ref FtsSearchHandle)]) -> u64
  (with-view ([hs h -> result hits]) (vec-len hs)))

(export-c (mvcc_fts_handle_hit_rowid [h : (Ref FtsSearchHandle)] [idx : u64]) -> i64
  (with-view ([hs h -> result hits])
    (vec-with-ref #:types (FtsHit i64) hs idx
      (lambda ([x : (Ref FtsHit)]) (field x rowid))
      0)))

(export-c (mvcc_fts_handle_hit_score [h : (Ref FtsSearchHandle)] [idx : u64]) -> f64
  (with-view ([hs h -> result hits])
    (vec-with-ref #:types (FtsHit f64) hs idx
      (lambda ([x : (Ref FtsHit)]) (field x score))
      0.0)))

(export-c (mvcc_fts_handle_blocks_scanned [h : (Ref FtsSearchHandle)]) -> u64
  (with-view ([r h -> result]) (field r blocks-scanned)))

(export-c (mvcc_fts_handle_blocks_skipped [h : (Ref FtsSearchHandle)]) -> u64
  (with-view ([r h -> result]) (field r blocks-skipped)))

(export-c (mvcc_fts_optimize_tx [tx : (Mut TxState)] [index_id : u32]) -> i64
  (handle
    (zext i64 (fts-optimize-wand-tx! tx index_id))
    [(Conflict) -1]))

(export-c (mvcc_fts_stats_tx [tx : (Mut TxState)] [index_id : u32]
                             [out_docs : (Mut u64)] [out_blks : (Mut u64)]
                             [out_dirty : (Mut u64)]) -> Unit
  (let ([st (fts-stats-tx tx index_id)])
    (mut-set! out_docs  (field st n-docs))
    (mut-set! out_blks  (field st n-wand-blks))
    (mut-set! out_dirty (field st n-dirty))))

(export-c (mvcc_fts_stats_engine [eng : (Ref DbEngine)] [index_id : u32]
                                 [out_docs : (Mut u64)] [out_blks : (Mut u64)]
                                 [out_dirty : (Mut u64)]) -> Unit
  (let ([st (fts-stats-engine eng index_id)])
    (mut-set! out_docs  (field st n-docs))
    (mut-set! out_blks  (field st n-wand-blks))
    (mut-set! out_dirty (field st n-dirty))))

(export-c (mvcc_fts_handle_phrase_count [h : (Ref FtsSearchHandle)]) -> u64
  (with-view ([ps h -> result phrases]) (vec-len ps)))

(export-c (mvcc_fts_handle_phrase_col_filter [h : (Ref FtsSearchHandle)] [pi : u64]) -> i32
  (with-view ([ps h -> result phrases])
    (vec-with-ref #:types (FtsPhraseCheck i32) ps pi
      (lambda ([x : (Ref FtsPhraseCheck)]) (field x col-filter))
      -1)))

(export-c (mvcc_fts_handle_verify_phrase [h : (Ref FtsSearchHandle)] [pi : u64]
                                         [text : (Ref (Slice u8 n))] [n : u64]
                                         [stemmer : u8]) -> i32
  (when (or (= n 0) (unsafe (ptr-null? (slice-as-ptr text)))) (return 0))
  (var [ps : u64 0])
  (var [pl : u64 0])
  (var [found : bool #f])
  (with-view ([phs h -> result phrases])
    (vec-with-ref #:types (FtsPhraseCheck Unit) phs pi
      (lambda ([pc : (Ref FtsPhraseCheck)])
        (set! ps (field pc start))
        (set! pl (field pc len))
        (set! found #t))
      (void)))
  (if (not found)
      0
      (with-view ([pts h -> query phrase-terms])
        (if (fts-text-matches-phrase? text n pts ps pl stemmer) 1 0))))

(export-c (mvcc_fts_handle_free [h : (Box FtsSearchHandle)]) -> Unit
  (void))

(export-c (mvcc_fts_tokens [text : (Ref (Slice u8 n))] [n : u64] [stemmer : u8]
                           [out : (Mut (Slice u8 cap))] [cap : u64]
                           [out_len : (Mut u64)]) -> i32
  (let ([res (if (or (= n 0) (unsafe (ptr-null? (slice-as-ptr text))))
                 (bytes-empty)
                 (fts-tokens-string text n stemmer))])
    (copy-bytes-to-slice res out cap out_len)))

(export-c (mvcc_fts_highlight [text : (Ref (Slice u8 n))] [n : u64]
                              [query : (Ref (Slice u8 qn))] [qn : u64]
                              [stemmer : u8]
                              [open_tag : (Ref (Slice u8 olen))] [olen : u64]
                              [close_tag : (Ref (Slice u8 clen))] [clen : u64]
                              [out : (Mut (Slice u8 cap))] [cap : u64]
                              [out_len : (Mut u64)]) -> i32
  (let ([ob (if (or (= olen 0) (unsafe (ptr-null? (slice-as-ptr open_tag))))
                (bytes-empty)
                (bytes-from-slice open_tag olen))]
        [cb (if (or (= clen 0) (unsafe (ptr-null? (slice-as-ptr close_tag))))
                (bytes-empty)
                (bytes-from-slice close_tag clen))])
    (let ([res (if (or (= n 0) (unsafe (ptr-null? (slice-as-ptr text))))
                   (bytes-empty)
                   (if (or (= qn 0) (unsafe (ptr-null? (slice-as-ptr query))))
                       (bytes-from-slice text n)
                       (fts-highlight text n query qn stemmer ob cb)))])
      (copy-bytes-to-slice res out cap out_len))))

(export-c (mvcc_fts_snippet [text : (Ref (Slice u8 n))] [n : u64]
                            [query : (Ref (Slice u8 qn))] [qn : u64]
                            [stemmer : u8]
                            [open_tag : (Ref (Slice u8 olen))] [olen : u64]
                            [close_tag : (Ref (Slice u8 clen))] [clen : u64]
                            [ellipsis : (Ref (Slice u8 elen))] [elen : u64]
                            [max_toks : u64]
                            [out : (Mut (Slice u8 cap))] [cap : u64]
                            [out_len : (Mut u64)]) -> i32
  (let ([ob (if (or (= olen 0) (unsafe (ptr-null? (slice-as-ptr open_tag))))
                (bytes-empty)
                (bytes-from-slice open_tag olen))]
        [cb (if (or (= clen 0) (unsafe (ptr-null? (slice-as-ptr close_tag))))
                (bytes-empty)
                (bytes-from-slice close_tag clen))]
        [eb (if (or (= elen 0) (unsafe (ptr-null? (slice-as-ptr ellipsis))))
                (bytes-empty)
                (bytes-from-slice ellipsis elen))])
    (let ([res (if (or (= n 0) (unsafe (ptr-null? (slice-as-ptr text))))
                   (bytes-empty)
                   (if (or (= qn 0) (unsafe (ptr-null? (slice-as-ptr query))))
                       (bytes-from-slice text n)
                       (fts-snippet text n query qn stemmer ob cb eb max_toks)))])
      (copy-bytes-to-slice res out cap out_len))))

;; ============================================================================
;; Native CoW Vector Search (`sqlite/vec.rkt`) C-ABI Exports
;; ============================================================================

(define-struct VecSearchHandle #:layout c
  [result : VecResult])

(export-c (mvcc_vec_tx_insert_flat [tx : (Mut TxState)] [index_id : u32]
                                   [rowid : i64]
                                   [raw : (Ref (Slice u8 n))] [n : u64]
                                   [dims : u32] [quant : u8]) -> i32
  (if (or (= n 0) (unsafe (ptr-null? (slice-as-ptr raw))))
      -2
      (let ([b (bytes-from-slice raw n)])
        (handle
          (if (vec-tx-insert-flat! tx index_id rowid b dims quant) 0 -2)
          [(Conflict) -1]))))

(export-c (mvcc_vec_tx_delete_flat [tx : (Mut TxState)] [index_id : u32]
                                   [rowid : i64]) -> i32
  (handle
    (begin (vec-tx-delete-flat! tx index_id rowid) 0)
    [(Conflict) -1]))

(export-c (mvcc_vec_search_flat_tx [tx : (Mut TxState)] [index_id : u32]
                                   [query : (Ref (Slice u8 qlen))] [qlen : u64]
                                   [dims : u32] [metric : u8] [quant : u8]
                                   [k : u64]) -> (Box VecSearchHandle)
  (let ([res (if (or (= qlen 0) (unsafe (ptr-null? (slice-as-ptr query))))
                 (VecResult (vec-new #:types (VecHit)))
                 (let ([qb (bytes-from-slice query qlen)])
                   (handle
                     (vec-search-flat-tx tx index_id qb dims metric quant k)
                     [(TableNotFound) (VecResult (vec-new #:types (VecHit)))])))])
    (box-new (VecSearchHandle res))))

(export-c (mvcc_vec_search_flat_engine [eng : (Ref DbEngine)] [index_id : u32]
                                       [query : (Ref (Slice u8 qlen))] [qlen : u64]
                                       [dims : u32] [metric : u8] [quant : u8]
                                       [k : u64]) -> (Box VecSearchHandle)
  (let ([res (if (or (= qlen 0) (unsafe (ptr-null? (slice-as-ptr query))))
                 (VecResult (vec-new #:types (VecHit)))
                 (let ([qb (bytes-from-slice query qlen)])
                   (handle
                     (vec-search-flat-engine eng index_id qb dims metric quant k)
                     [(TableNotFound) (VecResult (vec-new #:types (VecHit)))])))])
    (box-new (VecSearchHandle res))))

(export-c (mvcc_vec_handle_hit_count [h : (Ref VecSearchHandle)]) -> u64
  (with-view ([hs h -> result hits]) (vec-len hs)))

(export-c (mvcc_vec_handle_hit_rowid [h : (Ref VecSearchHandle)] [idx : u64]) -> i64
  (with-view ([hs h -> result hits])
    (vec-with-ref #:types (VecHit i64) hs idx
      (lambda ([x : (Ref VecHit)]) (field x rowid))
      0)))

(export-c (mvcc_vec_handle_hit_dist [h : (Ref VecSearchHandle)] [idx : u64]) -> f64
  (with-view ([hs h -> result hits])
    (vec-with-ref #:types (VecHit f64) hs idx
      (lambda ([x : (Ref VecHit)]) (field x dist))
      0.0)))

(export-c (mvcc_vec_handle_free [h : (Box VecSearchHandle)]) -> Unit
  (void))

(export-c (mvcc_vec_parse_json [s : (Ref (Slice u8 n))] [n : u64]
                               [out : (Mut (Slice u8 cap))] [cap : u64]
                               [out_len : (Mut u64)]) -> i32
  (if (or (= n 0) (unsafe (ptr-null? (slice-as-ptr s))))
      (begin (mut-set! out_len 0) -3)
      (let ([pr (vec-parse-json s n)])
        (if (not (field pr ok))
            (begin (mut-set! out_len 0) -3)
            (let-view ([b (field pr blob)])
              (copy-bytes-to-slice b out cap out_len))))))

(export-c (mvcc_vec_format_json [blob : (Ref (Slice u8 n))] [n : u64]
                                [out : (Mut (Slice u8 cap))] [cap : u64]
                                [out_len : (Mut u64)]) -> i32
  (if (or (= n 0) (!= (bitand n 3) 0) (unsafe (ptr-null? (slice-as-ptr blob))))
      (begin (mut-set! out_len 0) -3)
      (let ([res (vec-format-json blob n)])
        (copy-bytes-to-slice res out cap out_len))))

(export-c (mvcc_vec_dims [n : u64]) -> i64
  (vec-f32-dims n))

(export-c (mvcc_vec_norm [blob : (Ref (Slice u8 n))] [n : u64]) -> f64
  (if (or (= n 0) (unsafe (ptr-null? (slice-as-ptr blob))))
      0.0
      (vec-f32-norm blob n)))

(export-c (mvcc_vec_normalize [blob : (Ref (Slice u8 n))] [n : u64]
                              [out : (Mut (Slice u8 cap))] [cap : u64]
                              [out_len : (Mut u64)]) -> i32
  (if (or (= n 0) (!= (bitand n 3) 0) (unsafe (ptr-null? (slice-as-ptr blob))))
      (begin (mut-set! out_len 0) -3)
      (let ([res (vec-f32-normalize blob n)])
        (copy-bytes-to-slice res out cap out_len))))

(export-c (mvcc_vec_dot [a : (Ref (Slice u8 na))] [na : u64]
                        [b : (Ref (Slice u8 nb))] [nb : u64]) -> f64
  (if (or (= na 0) (= nb 0)
          (unsafe (ptr-null? (slice-as-ptr a)))
          (unsafe (ptr-null? (slice-as-ptr b))))
      0.0
      (vec-f32-dot a na b nb)))

(export-c (mvcc_vec_distance [a : (Ref (Slice u8 na))] [na : u64]
                             [b : (Ref (Slice u8 nb))] [nb : u64]
                             [metric : u8]) -> f64
  (if (or (= na 0) (= nb 0)
          (unsafe (ptr-null? (slice-as-ptr a)))
          (unsafe (ptr-null? (slice-as-ptr b))))
      0.0
      (vec-f32-dist a na b nb metric)))

(export-c (mvcc_vec_encode_quant [blob : (Ref (Slice u8 n))] [n : u64]
                                 [quant : u8]
                                 [out : (Mut (Slice u8 cap))] [cap : u64]
                                 [out_len : (Mut u64)]) -> i32
  (if (or (= n 0) (!= (bitand n 3) 0) (unsafe (ptr-null? (slice-as-ptr blob))))
      (begin (mut-set! out_len 0) -3)
      (let ([res (cond
                   [(= quant VEC_QUANT_F16) (vec-f16-encode blob n)]
                   [(= quant VEC_QUANT_SQ8) (vec-sq8-encode blob n)]
                   [(= quant VEC_QUANT_BIT) (vec-bit-encode blob n)]
                   [else                    (bytes-from-slice blob n)])])
        (copy-bytes-to-slice res out cap out_len))))

(export-c (mvcc_vec_decode_quant [blob : (Ref (Slice u8 n))] [n : u64]
                                 [quant : u8]
                                 [out : (Mut (Slice u8 cap))] [cap : u64]
                                 [out_len : (Mut u64)]) -> i32
  (if (or (= n 0) (unsafe (ptr-null? (slice-as-ptr blob))))
      (begin (mut-set! out_len 0) -3)
      (let ([res (cond
                   [(= quant VEC_QUANT_F16) (vec-f16-decode blob n)]
                   [(= quant VEC_QUANT_SQ8) (vec-sq8-decode blob n)]
                   [(= quant VEC_QUANT_F32) (bytes-from-slice blob n)]
                   [else                    (bytes-empty)])])
        (if (= (bytes-len res) 0)
            (begin (mut-set! out_len 0) -3)
            (copy-bytes-to-slice res out cap out_len)))))

(export-c (mvcc_vec_distance_quant [a : (Ref (Slice u8 na))] [na : u64]
                                   [b : (Ref (Slice u8 nb))] [nb : u64]
                                   [metric : u8] [quant : u8]) -> f64
  (if (or (= na 0) (= nb 0)
          (unsafe (ptr-null? (slice-as-ptr a)))
          (unsafe (ptr-null? (slice-as-ptr b))))
      0.0
      (cond
        [(= quant VEC_QUANT_F16) (vec-f16-dist a na b nb metric)]
        [(= quant VEC_QUANT_SQ8) (vec-sq8-dist a na b nb metric)]
        [(= quant VEC_QUANT_BIT) (vec-bit-dist a na b nb metric)]
        [else                    (vec-f32-dist a na b nb metric)])))

;; ============================================================================
;; CoW IVF-SQ8 / IVF-RaBitQ Vector Search (`sqlite/vec-ivf.rkt`) C-ABI Exports
;; ============================================================================

(export-c (mvcc_vec_ivf_builder_new [dims : u32] [req_lists : u32]
                                    [metric : u8] [quant : u8]) -> (Box IvfBuilder)
  (box-new (ivf-builder-new dims req_lists metric quant)))

(export-c (mvcc_vec_ivf_builder_add [b : (Mut IvfBuilder)] [rowid : i64]
                                    [raw : (Ref (Slice u8 n))] [n : u64]) -> i32
  (if (or (= n 0) (unsafe (ptr-null? (slice-as-ptr raw))))
      -2
      (let ([bs (bytes-from-slice raw n)])
        (if (ivf-builder-add! b rowid bs) 0 -2))))

(export-c (mvcc_vec_ivf_builder_finish_tx [tx : (Mut TxState)] [index_id : u32]
                                          [b : (Box IvfBuilder)]) -> i32
  (let ([ub (box-unbox b)])
    (handle
      (begin (ivf-builder-finish-tx! tx index_id ub) 0)
      [(Conflict) -1])))

(export-c (mvcc_vec_ivf_builder_free [b : (Box IvfBuilder)]) -> Unit
  (void))

(export-c (mvcc_vec_tx_insert_ivf [tx : (Mut TxState)] [index_id : u32]
                                  [rowid : i64]
                                  [raw : (Ref (Slice u8 n))] [n : u64]
                                  [dims : u32] [quant : u8]) -> i32
  (if (or (= n 0) (unsafe (ptr-null? (slice-as-ptr raw))))
      -2
      (let ([bs (bytes-from-slice raw n)])
        (handle
          (if (vec-ivf-tx-insert! tx index_id rowid bs dims quant) 0 -2)
          [(Conflict) -1]))))

(export-c (mvcc_vec_tx_delete_ivf [tx : (Mut TxState)] [index_id : u32]
                                  [rowid : i64]) -> i32
  (handle
    (begin (vec-ivf-tx-delete! tx index_id rowid) 0)
    [(Conflict) -1]))

(export-c (mvcc_vec_search_ivf_tx [tx : (Mut TxState)] [index_id : u32]
                                  [query : (Ref (Slice u8 qlen))] [qlen : u64]
                                  [dims : u32] [metric : u8] [quant : u8]
                                  [k : u64] [nprobe : u32]) -> (Box VecSearchHandle)
  (let ([res (if (or (= qlen 0) (unsafe (ptr-null? (slice-as-ptr query))))
                 (VecResult (vec-new #:types (VecHit)))
                 (let ([qb (bytes-from-slice query qlen)])
                   (handle
                     (vec-search-ivf-tx tx index_id qb dims metric quant k nprobe)
                     [(TableNotFound) (VecResult (vec-new #:types (VecHit)))])))])
    (box-new (VecSearchHandle res))))

(export-c (mvcc_vec_search_ivf_engine [eng : (Ref DbEngine)] [index_id : u32]
                                      [query : (Ref (Slice u8 qlen))] [qlen : u64]
                                      [dims : u32] [metric : u8] [quant : u8]
                                      [k : u64] [nprobe : u32]) -> (Box VecSearchHandle)
  (let ([res (if (or (= qlen 0) (unsafe (ptr-null? (slice-as-ptr query))))
                 (VecResult (vec-new #:types (VecHit)))
                 (let ([qb (bytes-from-slice query qlen)])
                   (handle
                     (vec-search-ivf-engine eng index_id qb dims metric quant k nprobe)
                     [(TableNotFound) (VecResult (vec-new #:types (VecHit)))])))])
    (box-new (VecSearchHandle res))))

(export-c (mvcc_vec_ivf_stats_tx [tx : (Mut TxState)] [index_id : u32]
                                 [out_centroids : (Mut u32)]
                                 [out_clustered : (Mut u64)]
                                 [out_delta : (Mut u64)]) -> Unit
  (let ([st (vec-ivf-stats-tx tx index_id)])
    (mut-set! out_centroids (field st n-centroids))
    (mut-set! out_clustered (field st n-clustered))
    (mut-set! out_delta (field st n-delta))))

(export-c (mvcc_vec_ivf_stats_engine [eng : (Ref DbEngine)] [index_id : u32]
                                     [out_centroids : (Mut u32)]
                                     [out_clustered : (Mut u64)]
                                     [out_delta : (Mut u64)]) -> Unit
  (let ([st (vec-ivf-stats-engine eng index_id)])
    (mut-set! out_centroids (field st n-centroids))
    (mut-set! out_clustered (field st n-clustered))
    (mut-set! out_delta (field st n-delta))))

(export-c (mvcc_engine_prefetch_rowids [eng : (Ref DbEngine)] [table_id : u32]
                                       [rids : (Ref (Slice i64 n))] [n : u64]) -> Unit
  (when (and (> n 0) (not (unsafe (ptr-null? (slice-as-ptr rids)))))
    (let ([v (vec-with-cap #:types (i64) n)])
      (loop ([i : u64 0]) #:invariant (<= i n)
        (when (< i n)
          (vec-push! v (slice-ref rids i))
          (recur (+ i 1))))
      (db-engine-prefetch-rowids! eng table_id v))))

(export-c (mvcc_tx_prefetch_rowids [tx : (Ref TxState)] [table_id : u32]
                                   [rids : (Ref (Slice i64 n))] [n : u64]) -> Unit
  (when (and (> n 0) (not (unsafe (ptr-null? (slice-as-ptr rids)))))
    (let ([v (vec-with-cap #:types (i64) n)])
      (loop ([i : u64 0]) #:invariant (<= i n)
        (when (< i n)
          (vec-push! v (slice-ref rids i))
          (recur (+ i 1))))
      (tx-prefetch-rowids! tx table_id v))))

;; ============================================================================
;; Library Configuration, Metadata, Strings & Formatting (sql-library.rkt)
;; ============================================================================

(export-c (sqlite3_shutdown) -> i32
  (sql-lib-shutdown))

(export-c (mvcc_v_sqlite3_config [op : i32] [ap : (Ptr u8)]) -> i32
  (sql-lib-config op ap))

(export-c (sqlite3_libversion_number) -> i32
  (sql-lib-version-number))

(export-c (sqlite3_threadsafe) -> i32
  (sql-lib-threadsafe))

(export-c (sqlite3_sleep [ms : i32]) -> i32
  (sql-lib-sleep ms))

(export-c (sqlite3_enable_shared_cache [enable : i32]) -> i32
  (sql-lib-enable-shared-cache enable))

(export-c (mvcc_lib_version) -> (Ptr u8)
  (sql-lib-version))

(export-c (mvcc_lib_sourceid) -> (Ptr u8)
  (sql-lib-sourceid))

(export-c (mvcc_lib_compileoption_get [n : i32]) -> (Ptr u8)
  (sql-lib-compileoption-get n))

(export-c (mvcc_lib_compileoption_used [zOptName : (Ptr u8)]) -> i32
  (sql-lib-compileoption-used zOptName))

(export-c (mvcc_lib_stricmp [a : (Ptr u8)] [b : (Ptr u8)]) -> i32
  (sql-lib-stricmp a b))

(export-c (mvcc_lib_strnicmp [a : (Ptr u8)] [b : (Ptr u8)] [n : i32]) -> i32
  (sql-lib-strnicmp a b n))

(export-c (mvcc_lib_complete [sql : (Ptr u8)]) -> i32
  (sql-lib-complete sql))

(export-c (mvcc_v_sqlite3_vmprintf [zFmt : (Ptr u8)] [ap : (Ptr u8)]) -> (Ptr u8)
  (sql-lib-vmprintf zFmt ap))

(export-c (mvcc_v_sqlite3_vsnprintf [n : i32] [zBuf : (Ptr u8)] [zFmt : (Ptr u8)]
                                    [ap : (Ptr u8)] [backup : (Ptr u8)]) -> (Ptr u8)
  (sql-lib-vsnprintf n zBuf zFmt ap backup))

(export-c (mvcc_lib_uri_enabled) -> i32
  (sql-lib-uri-enabled))

(export-c (mvcc_lib_shared_cache_enabled) -> i32
  (sql-lib-shared-cache-enabled))

;; ============================================================================
;; First-Class Rich Types: BOOLEAN, UUID, JSON/JSONB, ARRAY (sql-rich-types.rkt)
;; ============================================================================

(export-c (mvcc_rich_uuid_parse [s : (Ref (Slice u8 len))] [len : u64]
                                [out16 : (Mut (Slice u8 cap))] [cap : u64]) -> i32
  (if (or (= len 0) (< cap 16)
          (unsafe (ptr-null? (slice-as-ptr s)))
          (unsafe (ptr-null? (slice-as-ptr out16))))
      0
      (if (rich-uuid-parse! s len out16 cap) 1 0)))

(export-c (mvcc_rich_uuid_format [raw16 : (Ref (Slice u8 rlen))] [rlen : u64]
                                 [out37 : (Mut (Slice u8 cap))] [cap : u64]) -> Unit
  (when (and (>= rlen 16) (>= cap 36)
             (not (unsafe (ptr-null? (slice-as-ptr raw16))))
             (not (unsafe (ptr-null? (slice-as-ptr out37)))))
    (rich-uuid-format! raw16 rlen out37 cap)))

(export-c (mvcc_rich_uuid_v4 [out16 : (Mut (Slice u8 cap))] [cap : u64]) -> Unit
  (when (and (>= cap 16) (not (unsafe (ptr-null? (slice-as-ptr out16)))))
    (rich-uuid-v4! out16 cap)))

(export-c (mvcc_rich_uuid_v7 [out16 : (Mut (Slice u8 cap))] [cap : u64]) -> Unit
  (when (and (>= cap 16) (not (unsafe (ptr-null? (slice-as-ptr out16)))))
    (rich-uuid-v7! out16 cap)))

(export-c (mvcc_rich_val_extract_uuid [v : (Ref SqlResultCell)]
                                      [out16 : (Mut (Slice u8 cap))] [cap : u64]) -> i32
  (if (or (< cap 16) (unsafe (ptr-null? (slice-as-ptr out16))))
      0
      (if (rich-val-extract-uuid! v out16 cap) 1 0)))

(export-c (mvcc_rich_parse_bool [s : (Ref (Slice u8 len))] [len : u64]
                                [out : (Mut bool)]) -> i32
  (if (or (= len 0) (unsafe (ptr-null? (slice-as-ptr s))))
      0
      (if (rich-parse-bool! s len out) 1 0)))

(export-c (mvcc_rich_type_name_is_rich [s : (Ref (Slice u8 n))] [n : u64]) -> i32
  (if (or (= n 0) (unsafe (ptr-null? (slice-as-ptr s))))
      0
      (if (rich-type-name-is-rich? s n) 1 0)))

(export-c (mvcc_rich_val_is_array [v : (Ref SqlResultCell)]) -> i32
  (if (rich-val-is-array? v) 1 0))

(export-c (mvcc_rich_array_read_count [v : (Ref SqlResultCell)]) -> i64
  (rich-array-read-count v))

(export-c (mvcc_rich_array_pack [elem_kind : u8]
                                [vals : (Ref (Slice SqlResultCell n))] [n : u64]
                                [out : (Mut SqlResultCell)]) -> Unit
  (if (or (= n 0) (unsafe (ptr-null? (slice-as-ptr vals))))
      (let ([nil : (Array SqlResultCell 1) (array-make (sql-null-cell))])
        (let-view ([all (array-slice nil)] [empty (sub-slice all 0 0)])
          (rich-array-pack! elem_kind empty 0 out)))
      (rich-array-pack! elem_kind vals n out)))

(export-c (mvcc_rich_array_decode_one [buf : (Ref (Slice u8 blen))] [blen : u64]
                                      [pos_io : (Mut u64)] [out : (Mut SqlResultCell)]) -> i32
  (if (or (= blen 0) (unsafe (ptr-null? (slice-as-ptr buf))))
      0
      (if (rich-array-decode-one! buf blen pos_io out) 1 0)))

(export-c (mvcc_rich_array_get_1based [v : (Ref SqlResultCell)] [idx1 : i64]
                                      [out : (Mut SqlResultCell)]) -> i32
  (if (rich-array-get-1based! v idx1 out) 1 0))

(export-c (mvcc_rich_array_compare [a : (Ref SqlResultCell)] [b : (Ref SqlResultCell)]
                                   [coll : u8]) -> i32
  (handle
    (rich-array-compare a b coll)
    [(SqlCollateSlices xa na xb nb cl) (mvcc_custom_collate xa na xb nb cl)]))

(export-c (mvcc_rich_val_cmp_fast [a : (Ref SqlResultCell)] [b : (Ref SqlResultCell)]
                                  [coll : u8]) -> i32
  (handle
    (rich-val-cmp-fast a b coll)
    [(SqlCollateSlices xa na xb nb cl) (mvcc_custom_collate xa na xb nb cl)]))

(export-c (mvcc_rich_array_hash_canonical [v : (Ref SqlResultCell)] [coll : u8]) -> u64
  (rich-array-hash-canonical v coll))

(export-c (mvcc_rich_val_format_text [v : (Ref SqlResultCell)]
                                     [out : (Mut SqlResultCell)]) -> i32
  (if (rich-val-format-text! v out) 1 0))

(export-c (mvcc_rich_json_parse_array_raw [s : (Ref (Slice u8 len))] [len : u64]
                                          [out : (Mut SqlResultCell)]
                                          [err : (Mut (Slice u8 ecap))] [ecap : u64]) -> i32
  (let ([dummy-s : (Array u8 1) (array-make 0)]
        [dummy-e : (Array u8 1) (array-make 0)]
        [seff (if (unsafe (ptr-null? (slice-as-ptr s))) 0 len)]
        [eeff (if (unsafe (ptr-null? (slice-as-ptr err))) 0 ecap)])
    (if (= seff 0)
        (let-view ([ds (array-slice dummy-s)] [es (sub-slice ds 0 0)])
          (if (= eeff 0)
              (let-view #:mut ([de (array-slice dummy-e)] [ee (sub-slice de 0 0)])
                (rich-json-parse-array-raw! es 0 out ee 0))
              (rich-json-parse-array-raw! es 0 out err eeff)))
        (if (= eeff 0)
            (let-view #:mut ([de (array-slice dummy-e)] [ee (sub-slice de 0 0)])
              (rich-json-parse-array-raw! s seff out ee 0))
            (rich-json-parse-array-raw! s seff out err eeff)))))

(export-c (mvcc_rich_array_concat [a : (Ref SqlResultCell)] [b : (Ref SqlResultCell)]
                                  [out : (Mut SqlResultCell)]
                                  [err : (Mut (Slice u8 ecap))] [ecap : u64]) -> i32
  (if (or (= ecap 0) (unsafe (ptr-null? (slice-as-ptr err))))
      (let ([de : (Array u8 1) (array-make 0)])
        (let-view #:mut ([da (array-slice de)] [ee (sub-slice da 0 0)])
          (rich-array-concat! a b out ee 0)))
      (rich-array-concat! a b out err ecap)))

(export-c (mvcc_rich_array_contains [enums : (Ref SqlEnums)]
                                    [a : (Ref SqlResultCell)] [b : (Ref SqlResultCell)]
                                    [out : (Mut SqlResultCell)]
                                    [err : (Mut (Slice u8 ecap))] [ecap : u64]) -> i32
  (handle
    (if (or (= ecap 0) (unsafe (ptr-null? (slice-as-ptr err))))
        (let ([de : (Array u8 1) (array-make 0)])
          (let-view #:mut ([da (array-slice de)] [ee (sub-slice da 0 0)])
            (rich-array-contains! a b out ee 0)))
        (rich-array-contains! a b out err ecap))
    [(SqlCollateSlices xa na xb nb cl) (mvcc_custom_collate xa na xb nb cl)]
    [(RichEnumLookup tid lbl ln) (sql-enums-rich-lookup enums tid lbl ln)]))

(export-c (mvcc_rich_array_overlap [enums : (Ref SqlEnums)]
                                   [a : (Ref SqlResultCell)] [b : (Ref SqlResultCell)]
                                   [out : (Mut SqlResultCell)]
                                   [err : (Mut (Slice u8 ecap))] [ecap : u64]) -> i32
  (handle
    (if (or (= ecap 0) (unsafe (ptr-null? (slice-as-ptr err))))
        (let ([de : (Array u8 1) (array-make 0)])
          (let-view #:mut ([da (array-slice de)] [ee (sub-slice da 0 0)])
            (rich-array-overlap! a b out ee 0)))
        (rich-array-overlap! a b out err ecap))
    [(SqlCollateSlices xa na xb nb cl) (mvcc_custom_collate xa na xb nb cl)]
    [(RichEnumLookup tid lbl ln) (sql-enums-rich-lookup enums tid lbl ln)]))

(export-c (mvcc_rich_cast_pure [tname : (Ref (Slice u8 tlen))] [tlen : u64]
                               [a : (Ref SqlResultCell)] [out : (Mut SqlResultCell)]
                               [err : (Mut (Slice u8 ecap))] [ecap : u64]) -> i32
  (if (or (= tlen 0) (unsafe (ptr-null? (slice-as-ptr tname))))
      0
      (if (or (= ecap 0) (unsafe (ptr-null? (slice-as-ptr err))))
          (let ([de : (Array u8 1) (array-make 0)])
            (let-view #:mut ([da (array-slice de)] [ee (sub-slice da 0 0)])
              (rich-cast-pure! tname tlen a out ee 0)))
          (rich-cast-pure! tname tlen a out err ecap))))

(export-c (mvcc_rich_eval_builtin [enums : (Ref SqlEnums)]
                                  [fn_name : (Ref (Slice u8 fn_len))] [fn_len : u64]
                                  [args : (Ref (Slice SqlResultCell argc))] [argc : u64]
                                  [out : (Mut SqlResultCell)]
                                  [err : (Mut (Slice u8 ecap))] [ecap : u64]) -> i32
  (if (or (= fn_len 0) (unsafe (ptr-null? (slice-as-ptr fn_name))))
      0
      (let ([nil-a : (Array SqlResultCell 1) (array-make (sql-null-cell))]
            [nil-e : (Array u8 1) (array-make 0)]
            [aeff (if (unsafe (ptr-null? (slice-as-ptr args))) 0 argc)]
            [eeff (if (unsafe (ptr-null? (slice-as-ptr err))) 0 ecap)])
        (handle
          (if (= aeff 0)
              (let-view ([aa (array-slice nil-a)] [ea (sub-slice aa 0 0)])
                (if (= eeff 0)
                    (let-view #:mut ([da (array-slice nil-e)] [ee (sub-slice da 0 0)])
                      (rich-eval-builtin! fn_name fn_len ea 0 out ee 0))
                    (rich-eval-builtin! fn_name fn_len ea 0 out err eeff)))
              (if (= eeff 0)
                  (let-view #:mut ([da (array-slice nil-e)] [ee (sub-slice da 0 0)])
                    (rich-eval-builtin! fn_name fn_len args aeff out ee 0))
                  (rich-eval-builtin! fn_name fn_len args aeff out err eeff)))
          [(SqlCollateSlices xa na xb nb cl) (mvcc_custom_collate xa na xb nb cl)]
          [(RichEnumLookup tid lbl ln) (sql-enums-rich-lookup enums tid lbl ln)]
          [(RichEnumFindByName nm nl) (sql-enums-rich-find-by-name enums nm nl)]
          [(RichEnumGetInfo tid idx ob) (sql-enums-rich-get-info enums tid idx ob)]))))

(export-c (mvcc_rich_array_parse_json_text [enums : (Ref SqlEnums)] [elem_kind : u8] [enum_tid : u32]
                                           [s : (Ref (Slice u8 slen))] [slen : u64]
                                           [out : (Mut SqlResultCell)]
                                           [err : (Mut (Slice u8 ecap))] [ecap : u64]) -> i32
  (let ([dummy-s : (Array u8 1) (array-make 0)]
        [dummy-e : (Array u8 1) (array-make 0)]
        [seff (if (unsafe (ptr-null? (slice-as-ptr s))) 0 slen)]
        [eeff (if (unsafe (ptr-null? (slice-as-ptr err))) 0 ecap)])
    (handle
      (if (= seff 0)
          (let-view ([ds (array-slice dummy-s)] [es (sub-slice ds 0 0)])
            (if (= eeff 0)
                (let-view #:mut ([de (array-slice dummy-e)] [ee (sub-slice de 0 0)])
                  (rich-array-parse-json-text! elem_kind enum_tid es 0 out ee 0))
                (rich-array-parse-json-text! elem_kind enum_tid es 0 out err eeff)))
          (if (= eeff 0)
              (let-view #:mut ([de (array-slice dummy-e)] [ee (sub-slice de 0 0)])
                (rich-array-parse-json-text! elem_kind enum_tid s seff out ee 0))
              (rich-array-parse-json-text! elem_kind enum_tid s seff out err eeff)))
      [(RichEnumLookup tid lbl ln) (sql-enums-rich-lookup enums tid lbl ln)]
      [(RichEnumFindByName nm nl) (sql-enums-rich-find-by-name enums nm nl)]
      [(RichEnumGetInfo tid idx ob) (sql-enums-rich-get-info enums tid idx ob)])))

(export-c (mvcc_rich_coerce_col_val [enums : (Ref SqlEnums)] [rt : u8] [elem_rt : u8] [enum_tid : u32]
                                    [cname : (Ref (Slice u8 clen))] [clen : u64]
                                    [ename : (Ref (Slice u8 elen))] [elen : u64]
                                    [v : (Ref SqlResultCell)] [out : (Mut SqlResultCell)]
                                    [err : (Mut (Slice u8 ecap))] [ecap : u64]) -> i32
  (let ([dummy-e : (Array u8 1) (array-make 0)]
        [eeff (if (unsafe (ptr-null? (slice-as-ptr err))) 0 ecap)])
    (handle
      (if (= eeff 0)
          (let-view #:mut ([de (array-slice dummy-e)] [ee (sub-slice de 0 0)])
            (rich-coerce-col-val! rt elem_rt enum_tid cname clen ename elen v out ee 0))
          (rich-coerce-col-val! rt elem_rt enum_tid cname clen ename elen v out err eeff))
      [(RichEnumLookup tid lbl ln) (sql-enums-rich-lookup enums tid lbl ln)]
      [(RichEnumFindByName nm nl) (sql-enums-rich-find-by-name enums nm nl)]
      [(RichEnumGetInfo tid idx ob) (sql-enums-rich-get-info enums tid idx ob)])))

(export-c (mvcc_rich_cast [enums : (Ref SqlEnums)]
                          [tname : (Ref (Slice u8 tlen))] [tlen : u64]
                          [a : (Ref SqlResultCell)] [out : (Mut SqlResultCell)]
                          [err : (Mut (Slice u8 ecap))] [ecap : u64]) -> i32
  (if (or (= tlen 0) (unsafe (ptr-null? (slice-as-ptr tname))))
      0
      (let ([dummy-e : (Array u8 1) (array-make 0)]
            [eeff (if (unsafe (ptr-null? (slice-as-ptr err))) 0 ecap)])
        (handle
          (if (= eeff 0)
              (let-view #:mut ([de (array-slice dummy-e)] [ee (sub-slice de 0 0)])
                (rich-cast! tname tlen a out ee 0))
              (rich-cast! tname tlen a out err eeff))
          [(RichEnumLookup tid lbl ln) (sql-enums-rich-lookup enums tid lbl ln)]
          [(RichEnumFindByName nm nl) (sql-enums-rich-find-by-name enums nm nl)]
          [(RichEnumGetInfo tid idx ob) (sql-enums-rich-get-info enums tid idx ob)]))))

;; ============================================================================
;; Pure Vector Scalar Functions & Cache-Hit Sort/Lookup (sql-vec-funcs.rkt)
;; ============================================================================

(export-c (mvcc_vec_hits_sort_by_rowid [arr : (Mut (Slice VecCacheHit n))] [n : u64]) -> Unit
  (when (and (> n 1) (not (unsafe (ptr-null? (slice-as-ptr arr)))))
    (vec-hits-sort-by-rowid! arr n)))

(export-c (mvcc_vec_hits_sort_by_dist [arr : (Mut (Slice VecCacheHit n))] [n : u64]) -> Unit
  (when (and (> n 1) (not (unsafe (ptr-null? (slice-as-ptr arr)))))
    (vec-hits-sort-by-dist! arr n)))

(export-c (mvcc_vec_hits_lookup_rowid [arr : (Ref (Slice VecCacheHit n))] [n : u64]
                                      [rowid : i64]) -> i64
  (if (or (= n 0) (unsafe (ptr-null? (slice-as-ptr arr))))
      -1
      (vec-hits-lookup-rowid arr n rowid)))

(export-c (mvcc_vec_eval_pure_func [fn_name : (Ref (Slice u8 fn_len))] [fn_len : u64]
                                   [args : (Ref (Slice SqlResultCell argc))] [argc : u64]
                                   [out : (Mut SqlResultCell)]
                                   [err : (Mut (Slice u8 ecap))] [ecap : u64]) -> i32
  (if (or (= fn_len 0) (unsafe (ptr-null? (slice-as-ptr fn_name))))
      0
      (let ([nil-a : (Array SqlResultCell 1) (array-make (sql-null-cell))]
            [nil-e : (Array u8 1) (array-make 0)]
            [aeff (if (unsafe (ptr-null? (slice-as-ptr args))) 0 argc)]
            [eeff (if (unsafe (ptr-null? (slice-as-ptr err))) 0 ecap)])
        (if (= aeff 0)
            (let-view ([aa (array-slice nil-a)] [ea (sub-slice aa 0 0)])
              (if (= eeff 0)
                  (let-view #:mut ([da (array-slice nil-e)] [ee (sub-slice da 0 0)])
                    (vec-eval-pure-func! fn_name fn_len ea 0 out ee 0))
                  (vec-eval-pure-func! fn_name fn_len ea 0 out err eeff)))
            (if (= eeff 0)
                (let-view #:mut ([da (array-slice nil-e)] [ee (sub-slice da 0 0)])
                  (vec-eval-pure-func! fn_name fn_len args aeff out ee 0))
                (vec-eval-pure-func! fn_name fn_len args aeff out err eeff))))))

;; ============================================================================
;; Pure FTS & Hybrid Scalar Functions (sql-fts-funcs.rkt)
;; ============================================================================

(export-c (mvcc_fts_eval_pure_func [fn_name : (Ref (Slice u8 fn_len))] [fn_len : u64]
                                   [args : (Ref (Slice SqlResultCell argc))] [argc : u64]
                                   [out : (Mut SqlResultCell)]
                                   [err : (Mut (Slice u8 ecap))] [ecap : u64]) -> i32
  (if (or (= fn_len 0) (unsafe (ptr-null? (slice-as-ptr fn_name))))
      0
      (let ([nil-a : (Array SqlResultCell 1) (array-make (sql-null-cell))]
            [nil-e : (Array u8 1) (array-make 0)]
            [aeff (if (unsafe (ptr-null? (slice-as-ptr args))) 0 argc)]
            [eeff (if (unsafe (ptr-null? (slice-as-ptr err))) 0 ecap)])
        (if (= aeff 0)
            (let-view ([aa (array-slice nil-a)] [ea (sub-slice aa 0 0)])
              (if (= eeff 0)
                  (let-view #:mut ([da (array-slice nil-e)] [ee (sub-slice da 0 0)])
                    (fts-eval-pure-func! fn_name fn_len ea 0 out ee 0))
                  (fts-eval-pure-func! fn_name fn_len ea 0 out err eeff)))
            (if (= eeff 0)
                (let-view #:mut ([da (array-slice nil-e)] [ee (sub-slice da 0 0)])
                  (fts-eval-pure-func! fn_name fn_len args aeff out ee 0))
                (fts-eval-pure-func! fn_name fn_len args aeff out err eeff))))))

;; ============================================================================
;; Branch Diff JSON, 3-Way Merge Index & Conflict Classification (sql-branch-helpers.rkt)
;; ============================================================================

(export-c (mvcc_br_rc_to_code [rc : i32]) -> i32
  (br-rc-to-code rc))

(export-c (mvcc_br_rc_to_msg [rc : i32]) -> (Ptr u8)
  (br-rc-to-msg rc))

(export-c (mvcc_br_diff_kind_name [kind : i32]) -> (Ptr u8)
  (br-diff-kind-name kind))

(export-c (mvcc_br_tvf_estimated_ncols [name : (Ref (Slice u8 n))] [n : u64]) -> i32
  (if (or (= n 0) (unsafe (ptr-null? (slice-as-ptr name))))
      0
      (br-tvf-estimated-ncols name n)))

(export-c (mvcc_br_json_new) -> (Box BrJsonBuf)
  (box-new (br-json-new)))

(export-c (mvcc_br_json_push_field [jb : (Mut BrJsonBuf)]
                                   [col_name : (Ref (Slice u8 cn))] [cn : u64]
                                   [v : (Ref SqlResultCell)] [first_col : i32]) -> Unit
  (let ([ceff (if (unsafe (ptr-null? (slice-as-ptr col_name))) 0 cn)])
    (if (= ceff 0)
        (let ([d : (Array u8 1) (array-make 0)])
          (let-view ([da (array-slice d)] [es (sub-slice da 0 0)])
            (br-json-push-field! jb es 0 v (!= first_col 0))))
        (br-json-push-field! jb col_name ceff v (!= first_col 0)))))

(export-c (mvcc_br_json_finish [jb : (Box BrJsonBuf)] [out : (Mut SqlResultCell)]) -> Unit
  (let ([unboxed (box-unbox jb)])
    (br-json-finish! unboxed out)))

(export-c (mvcc_br_ours_new [n_ours : u64]) -> (Box BrOursIndex)
  (box-new (br-ours-new n_ours)))

(export-c (mvcc_br_ours_add_item [ht : (Mut BrOursIndex)]
                                 [kind : i32] [rowid : i64]
                                 [name : (Ref (Slice u8 nlen))] [nlen : u64]
                                 [new_buf : (Ref (Slice u8 new_len))] [new_len : u64]
                                 [ext_idx : u64]) -> Unit
  (let ([d : (Array u8 1) (array-make 0)]
        [neff (if (unsafe (ptr-null? (slice-as-ptr name))) 0 nlen)]
        [veff (if (unsafe (ptr-null? (slice-as-ptr new_buf))) 0 new_len)])
    (let-view ([da (array-slice d)] [es (sub-slice da 0 0)])
      (if (= neff 0)
          (if (= veff 0)
              (br-ours-add-item! ht kind rowid es 0 es 0 es 0 ext_idx)
              (br-ours-add-item! ht kind rowid es 0 new_buf veff es 0 ext_idx))
          (if (= veff 0)
              (br-ours-add-item! ht kind rowid name neff es 0 es 0 ext_idx)
              (br-ours-add-item! ht kind rowid name neff new_buf veff es 0 ext_idx))))))

(export-c (mvcc_br_ours_probe [ht : (Ref BrOursIndex)]
                              [name : (Ref (Slice u8 nlen))] [nlen : u64]
                              [rowid : i64] [is_ddl : i32]) -> i64
  (let ([d : (Array u8 1) (array-make 0)])
    (let-view ([da (array-slice d)] [es (sub-slice da 0 0)])
      (if (or (= nlen 0) (unsafe (ptr-null? (slice-as-ptr name))))
          (br-ours-probe ht es 0 rowid es 0 (!= is_ddl 0))
          (br-ours-probe ht name nlen rowid es 0 (!= is_ddl 0))))))

(export-c (mvcc_br_ours_free [ht : (Box BrOursIndex)]) -> Unit
  (void))

(export-c (mvcc_br_ours_row_convergent [okind : i32] [obuf : (Ref (Slice u8 olen))] [olen : u64]
                                       [tkind : i32] [tbuf : (Ref (Slice u8 tlen))] [tlen : u64]) -> i32
  (let ([d : (Array u8 1) (array-make 0)]
        [oeff (if (unsafe (ptr-null? (slice-as-ptr obuf))) 0 olen)]
        [teff (if (unsafe (ptr-null? (slice-as-ptr tbuf))) 0 tlen)])
    (let ([ok (if (= oeff 0)
                  (let-view ([da (array-slice d)] [es (sub-slice da 0 0)])
                    (if (= teff 0)
                        (br-ours-row-convergent? okind es 0 tkind es 0)
                        (br-ours-row-convergent? okind es 0 tkind tbuf teff)))
                  (if (= teff 0)
                      (let-view ([da (array-slice d)] [es (sub-slice da 0 0)])
                        (br-ours-row-convergent? okind obuf oeff tkind es 0))
                      (br-ours-row-convergent? okind obuf oeff tkind tbuf teff)))])
      (if ok 1 0))))

(export-c (mvcc_br_ours_classify_item [ht : (Ref BrOursIndex)]
                                      [tkind : i32] [trowid : i64]
                                      [tname : (Ref (Slice u8 tnlen))] [tnlen : u64]
                                      [tnew : (Ref (Slice u8 tnew_len))] [tnew_len : u64]
                                      [policy : i32]
                                      [src : (Ref (Slice u8 slen))] [slen : u64]
                                      [tgt : (Ref (Slice u8 dlen))] [dlen : u64]
                                      [out_action : (Mut i32)] [out_conflict : (Mut bool)]
                                      [err : (Mut (Slice u8 ecap))] [ecap : u64]) -> i32
  (let ([nb (if (or (= tnlen 0) (unsafe (ptr-null? (slice-as-ptr tname))))
                (bytes-empty) (bytes-from-slice tname tnlen))]
        [vb (if (or (= tnew_len 0) (unsafe (ptr-null? (slice-as-ptr tnew))))
                (bytes-empty) (bytes-from-slice tnew tnew_len))]
        [sb (if (or (= slen 0) (unsafe (ptr-null? (slice-as-ptr src))))
                (bytes-empty) (bytes-from-slice src slen))]
        [db (if (or (= dlen 0) (unsafe (ptr-null? (slice-as-ptr tgt))))
                (bytes-empty) (bytes-from-slice tgt dlen))]
        [nil-e : (Array u8 1) (array-make 0)]
        [eeff (if (unsafe (ptr-null? (slice-as-ptr err))) 0 ecap)])
    (let-view ([(ns nn) (bytes-slice nb)]
               [(vs vn) (bytes-slice vb)]
               [(ss sn) (bytes-slice sb)]
               [(ds dn) (bytes-slice db)])
      (let-view ([epk (sub-slice ns 0 0)])
        (if (= eeff 0)
            (let-view #:mut ([de (array-slice nil-e)] [ee (sub-slice de 0 0)])
              (br-ours-classify-item! ht tkind trowid ns nn vs vn epk 0 policy ss sn ds dn
                                      out_action out_conflict ee 0))
            (br-ours-classify-item! ht tkind trowid ns nn vs vn epk 0 policy ss sn ds dn
                                    out_action out_conflict err eeff))))))

;; ============================================================================
;; Extended ALTER TABLE SQL Rewriters & Enum Helpers (`sqlite/sql-alter-rewrite.rkt`)
;; ============================================================================

(export-c (mvcc_alter_rewrite_drop_col [sql : (Ref (Slice u8 slen))] [slen : u64]
                                       [col : (Ref (Slice u8 clen))] [clen : u64]
                                       [out : (Mut Bytes)]) -> bool
  (sql-alter-rewrite-drop-col! sql slen col clen out))

(export-c (mvcc_alter_rewrite_col [sql : (Ref (Slice u8 slen))] [slen : u64]
                                  [col : (Ref (Slice u8 clen))] [clen : u64]
                                  [subkind : i32]
                                  [payload : (Ref (Slice u8 plen))] [plen : u64]
                                  [has_payload : bool] [wrap_default_parens : bool]
                                  [out : (Mut Bytes)]) -> bool
  (sql-alter-rewrite-col! sql slen col clen subkind payload plen has_payload wrap_default_parens out))

(export-c (mvcc_alter_rewrite_add_constraint [sql : (Ref (Slice u8 slen))] [slen : u64]
                                             [con : (Ref (Slice u8 clen))] [clen : u64]
                                             [has_con : bool]
                                             [out : (Mut Bytes)]) -> bool
  (sql-alter-rewrite-add-constraint! sql slen con clen has_con out))

(export-c (mvcc_alter_rewrite_drop_constraint [sql : (Ref (Slice u8 slen))] [slen : u64]
                                              [cname : (Ref (Slice u8 clen))] [clen : u64]
                                              [has_cname : bool] [is_drop_pk : bool]
                                              [out : (Mut Bytes)]) -> bool
  (sql-alter-rewrite-drop-constraint! sql slen cname clen has_cname is_drop_pk out))

(export-c (mvcc_alter_rewrite_table_opt [sql : (Ref (Slice u8 slen))] [slen : u64]
                                        [set_strict : bool] [has_without_rowid : bool]
                                        [out : (Mut Bytes)]) -> bool
  (sql-alter-rewrite-table-opt! sql slen set_strict has_without_rowid out))

(export-c (mvcc_sql_contains_ident [sql : (Ref (Slice u8 slen))] [slen : u64]
                                   [ident : (Ref (Slice u8 ilen))] [ilen : u64]) -> bool
  (sql-contains-ident? sql slen ident ilen))

(export-c (mvcc_enum_type_id_hash [s : (Ref (Slice u8 n))] [n : u64]) -> u32
  (sql-enum-type-id-hash s n))

(export-c (mvcc_enum_append_quoted [out : (Mut Bytes)] [s : (Ref (Slice u8 n))] [n : u64]) -> Unit
  (sql-enum-append-quoted! out s n))

;; ============================================================================
;; Error Strings, DbConfig Bits & PRAGMA Helpers (`sql-library.rkt`, `sql-pragma.rkt`)
;; ============================================================================

(export-c (mvcc_lib_errstr [rc : i32]) -> (Ptr u8)
  (sql-lib-errstr rc))

(export-c (mvcc_lib_open_err_msg [rc : i32]) -> (Ptr u8)
  (sql-lib-open-err-msg rc))

(export-c (mvcc_lib_dbcfg_bit [op : i32]) -> u32
  (sql-lib-dbcfg-bit op))

(export-c (mvcc_lib_fk_action_str [a : i32]) -> (Ptr u8)
  (sql-lib-fk-action-str a))

(export-c (mvcc_lib_exec [db : (Ptr u8)] [sql : (Ptr u8)]
                         [cb : (CFn ((Ptr u8) i32 (Ptr (Ptr u8)) (Ptr (Ptr u8))) -> i32)]
                         [arg : (Ptr u8)] [errmsg : (Ptr (Ptr u8))]) -> i32
  (sql-lib-exec db sql cb arg errmsg))

(export-c (mvcc_stmt_init_fixed_meta [kind : i32]
                                     [pname : (Ref (Slice u8 pn))] [pn : u64]
                                     [has_pname : bool] [has_arg : bool]
                                     [meta : (Mut SqlStmtMeta)]) -> Unit
  (sql-stmt-init-fixed-meta! kind pname pn has_pname has_arg meta))

(export-c (mvcc_pragma_set_cols [shape : i32] [cols : (Mut SqlResultColumns)]) -> Unit
  (sql-pragma-set-cols! shape cols))

(export-c (mvcc_pragma_parse_bool [s : (Ref (Slice u8 n))] [n : u64]) -> i32
  (sql-pragma-parse-bool s n))

(export-c (mvcc_pragma_parse_sync [s : (Ref (Slice u8 n))] [n : u64]) -> i32
  (sql-pragma-parse-sync s n))

(export-c (mvcc_pragma_parse_cache_sets [s : (Ref (Slice u8 n))] [n : u64]) -> u64
  (sql-pragma-parse-cache-sets s n))

(export-c (mvcc_pragma_parse_sync_ms [s : (Ref (Slice u8 n))] [n : u64]) -> u32
  (sql-pragma-parse-sync-ms s n))

(export-c (mvcc_pragma_parse_max_stale [s : (Ref (Slice u8 n))] [n : u64]) -> u32
  (sql-pragma-parse-max-stale s n))

(export-c (mvcc_pragma_find_index_slot [indexes : (Ref SqlIndexes)]
                                       [name : (Ref (Slice u8 n))] [n : u64]
                                       [kind_mask : u32] [need_engine_id : bool]) -> i32
  (sql-pragma-find-index-slot indexes name n kind_mask need_engine_id))

(export-c (mvcc_pragma_emit_table_info [tbl : (Ref SqlTable)] [is_xinfo : bool]
                                       [rows : (Mut SqlResultRows)]) -> Unit
  (sql-pragma-emit-table-info! tbl is_xinfo rows))

(export-c (mvcc_pragma_emit_view_info [vcols : (Ref SqlResultColumns)] [is_xinfo : bool]
                                      [rows : (Mut SqlResultRows)]) -> Unit
  (sql-pragma-emit-view-info! vcols is_xinfo rows))

(export-c (mvcc_pragma_push_db_entry [rows : (Mut SqlResultRows)] [seq : i64]
                                     [name : (Ref (Slice u8 nl))] [nl : u64]
                                     [file : (Ref (Slice u8 fl))] [fl : u64]) -> Unit
  (sql-pragma-push-db-entry! rows seq name nl file fl))

(export-c (mvcc_pragma_exec_search_info_tx [is_vec : bool] [indexes : (Ref SqlIndexes)]
                                           [name : (Ref (Slice u8 n))] [n : u64]
                                           [tx : (Mut TxState)]
                                           [cols : (Mut SqlResultColumns)]
                                           [rows : (Mut SqlResultRows)]) -> Unit
  (sql-pragma-exec-search-info-tx! is_vec indexes name n tx cols rows))

(export-c (mvcc_pragma_exec_search_info_eng [is_vec : bool] [indexes : (Ref SqlIndexes)]
                                            [name : (Ref (Slice u8 n))] [n : u64]
                                            [eng : (Ref DbEngine)]
                                            [cols : (Mut SqlResultColumns)]
                                            [rows : (Mut SqlResultRows)]) -> Unit
  (sql-pragma-exec-search-info-eng! is_vec indexes name n eng cols rows))

(import-c mvcc_pragma_cb_set_error ((Ptr u8) i32 (Ptr u8) u64) -> Unit)
(import-c mvcc_pragma_cb_db_int_op ((Ptr u8) (Ptr u8) i32 bool i64 (Mut i64) (Mut i64)) -> i32)
(import-c mvcc_pragma_cb_db_list ((Ptr u8) i32 (Mut i64) (Mut Bytes) (Mut Bytes)) -> bool)
(import-c mvcc_pragma_cb_table_info ((Ptr u8) (Ptr u8) (Ptr u8) (Mut (Ptr SqlTable))
                                     (Mut SqlResultColumns) (Mut bool)) -> i32)
(import-c mvcc_pragma_cb_index_list ((Ptr u8) (Ptr u8) (Ptr u8)
                                     (Mut (Ptr SqlTable)) (Mut (Ptr SqlIndexes))) -> bool)
(import-c mvcc_pragma_cb_fk_list ((Ptr u8) (Ptr u8) (Ptr u8)
                                  (Mut (Ptr SqlTable)) (Mut (Ptr u8))) -> bool)
(import-c mvcc_pragma_cb_find_parent_tbl ((Ptr u8) (Ptr u8)) -> (Ptr SqlTable))
(import-c mvcc_pragma_cb_search_info ((Ptr u8) (Ptr u8) (Mut (Ptr SqlIndexes))
                                      (Mut (Ptr TxState)) (Mut (Ptr DbEngine))) -> bool)
(import-c mvcc_pragma_cb_special ((Ptr u8) (Ptr u8) i32
                                  (Mut SqlResultColumns) (Mut SqlResultRows)) -> i32)

(export-c (mvcc_pragma_exec_all [db : (Ptr u8)] [st : (Ptr u8)]
                                [pname_p : (Ptr u8)] [pn : u64]
                                [parg_p : (Ptr u8)] [an : u64] [has_arg : bool]
                                [schema_p : (Ptr u8)] [sn : u64]
                                [main_eng : (Ref DbEngine)] [main_is_cow : bool] [is_readonly : bool]
                                [target_eng : (Ref DbEngine)] [has_target : bool] [target_is_cow : bool]
                                [cols : (Mut SqlResultColumns)]
                                [rows : (Mut SqlResultRows)]) -> i32
  (let ([emp-u8 (vec-new #:types (u8))])
    (let-view ([(pns pnn) (raw-or-empty-slice #:types (u8) pname_p pn emp-u8)]
               [(pas pan) (raw-or-empty-slice #:types (u8) parg_p an emp-u8)]
               [(scs scn) (raw-or-empty-slice #:types (u8) schema_p sn emp-u8)])
      (handle
        (sql-pragma-exec-all! pns pnn pas pan has_arg scs scn
                              #t main_eng main_is_cow is_readonly
                              target_eng has_target target_is_cow cols rows)
        [(PragmaSetErr code msg mlen)
         (mvcc_pragma_cb_set_error db code (ddl-slice-ptr msg mlen) mlen)]
        [(PragmaDbIntOp op is-set val oa ob)
         (mvcc_pragma_cb_db_int_op db schema_p op is-set val oa ob)]
        [(PragmaDbList idx oseq onm ofl)
         (mvcc_pragma_cb_db_list db idx oseq onm ofl)]
        [(PragmaTableInfo is-x rws)
         (var [tm-p : (Ptr SqlTable) (unsafe (null-ptr SqlTable))])
         (var [vcols : SqlResultColumns (SqlResultColumns (vec-into-boxed-slice (vec-new #:types (SqlResultColumn))))])
         (var [is-v : bool #f])
         (let ([rc (mvcc_pragma_cb_table_info db schema_p parg_p tm-p vcols is-v)])
           (when (= rc 0)
             (if is-v
                 (sql-pragma-emit-view-info! vcols is-x rws)
                 (unless (unsafe (ptr-null? tm-p))
                   (unsafe
                     (let ([ts (slice-from-raw-parts tm-p 1)])
                       (let-view ([tm (slice-at ts 0)])
                         (sql-pragma-emit-table-info! tm is-x rws)))))))
           rc)]
        [(PragmaIndexList rws)
         (var [tm-p : (Ptr SqlTable) (unsafe (null-ptr SqlTable))])
         (var [ix-p : (Ptr SqlIndexes) (unsafe (null-ptr SqlIndexes))])
         (when (and (mvcc_pragma_cb_index_list db schema_p parg_p tm-p ix-p)
                    (not (unsafe (ptr-null? tm-p)))
                    (not (unsafe (ptr-null? ix-p))))
           (unsafe
             (let ([ts (slice-from-raw-parts tm-p 1)] [is (slice-from-raw-parts ix-p 1)])
               (let-view ([tm (slice-at ts 0)] [ix (slice-at is 0)])
                 (sql-pragma-emit-index-list! tm ix rws)))))]
        [(PragmaFkList rws)
         (var [tm-p : (Ptr SqlTable) (unsafe (null-ptr SqlTable))])
         (var [cat-p : (Ptr u8) (unsafe (null-ptr u8))])
         (when (and (mvcc_pragma_cb_fk_list db schema_p parg_p tm-p cat-p)
                    (not (unsafe (ptr-null? tm-p))))
           (unsafe
             (let ([ts (slice-from-raw-parts tm-p 1)])
               (let-view ([tm (slice-at ts 0)])
                 (var [ridx : i32 0])
                 (let ([nfks (field (field tm layout) n-fks)])
                   (when (> nfks 0)
                     (with-view ([fks tm -> fks])
                       (let-view ([(fs fn) (vec-slice fks)])
                         (let ([lim (min (zext u64 nfks) fn)])
                           (for-index ([fi lim])
                             (let-view ([fk (slice-at fs fi)])
                               (let ([ptm-p : (Ptr SqlTable)
                                       (if (ptr-null? cat-p)
                                           (null-ptr SqlTable)
                                           (with-view ([pt fk -> parent-table])
                                             (let-view ([(ps pn2) (bytes-slice pt)])
                                               (mvcc_pragma_cb_find_parent_tbl cat-p (ddl-slice-ptr ps pn2)))))])
                                 (if (ptr-null? ptm-p)
                                     (sql-pragma-emit-fk-one! tm (trunc i32 fi) tm #f ridx rws)
                                     (let ([ps2 (slice-from-raw-parts ptm-p 1)])
                                       (let-view ([ptm (slice-at ps2 0)])
                                         (sql-pragma-emit-fk-one! tm (trunc i32 fi) ptm #t ridx rws))))))))))))))))]
        [(PragmaSearchInfo is-v cls rws)
         (var [ix-p : (Ptr SqlIndexes) (unsafe (null-ptr SqlIndexes))])
         (var [tx-p : (Ptr TxState) (unsafe (null-ptr TxState))])
         (var [eg-p : (Ptr DbEngine) (unsafe (null-ptr DbEngine))])
         (if (and (mvcc_pragma_cb_search_info db schema_p ix-p tx-p eg-p)
                  (not (unsafe (ptr-null? ix-p))))
             (unsafe
               (let ([is (slice-from-raw-parts ix-p 1)])
                 (let-view ([ix (slice-at is 0)])
                   (cond
                     [(not (ptr-null? tx-p))
                      (let ([ts (slice-from-raw-parts tx-p 1)])
                        (let-view #:mut ([tx (slice-at ts 0)])
                          (sql-pragma-exec-search-info-tx! is-v ix pas pan tx cls rws)))]
                     [(not (ptr-null? eg-p))
                      (let ([es (slice-from-raw-parts eg-p 1)])
                        (let-view ([eg (slice-at es 0)])
                          (sql-pragma-exec-search-info-eng! is-v ix pas pan eg cls rws)))]
                     [else (sql-pragma-set-cols! (if is-v PRAGMA_SHAPE_VEC_INFO PRAGMA_SHAPE_FTS_INFO) cls)]))))
             (sql-pragma-set-cols! (if is-v PRAGMA_SHAPE_VEC_INFO PRAGMA_SHAPE_FTS_INFO) cls))]
        [(PragmaSpecial kind cls rws)
         (mvcc_pragma_cb_special db st kind cls rws)]))))

(export-c (mvcc_pragma_exec_engine [pname : (Ref (Slice u8 pn))] [pn : u64]
                                   [parg : (Ref (Slice u8 an))] [an : u64] [has_arg : bool]
                                   [main_eng : (Ref DbEngine)] [main_is_cow : bool] [is_readonly : bool]
                                   [target_eng : (Ref DbEngine)] [has_target : bool] [target_is_cow : bool]
                                   [cols : (Mut SqlResultColumns)]
                                   [rows : (Mut SqlResultRows)]) -> i32
  (sql-pragma-exec-engine! pname pn parg an has_arg
                           main_eng main_is_cow is_readonly
                           target_eng has_target target_is_cow cols rows))

(export-c (mvcc_pragma_emit_index_list [tbl : (Ref SqlTable)] [indexes : (Ref SqlIndexes)]
                                       [rows : (Mut SqlResultRows)]) -> Unit
  (sql-pragma-emit-index-list! tbl indexes rows))

(export-c (mvcc_pragma_emit_fk_one [tm : (Ref SqlTable)] [fi : i32]
                                   [ptm : (Ref SqlTable)] [has_ptm : bool]
                                   [ridx : (Mut i32)] [rows : (Mut SqlResultRows)]) -> Unit
  (sql-pragma-emit-fk-one! tm fi ptm has_ptm ridx rows))

(export-c (mvcc_pragma_emit_fts_info [im : (Ref SqlIndex)]
                                     [ndocs : u64] [nblks : u64] [ndirty : u64]
                                     [rows : (Mut SqlResultRows)]) -> Unit
  (sql-pragma-emit-fts-info! im ndocs nblks ndirty rows))

(export-c (mvcc_pragma_emit_vec_info [im : (Ref SqlIndex)]
                                     [ncent : u32] [nclus : u64] [ndelt : u64]
                                     [rows : (Mut SqlResultRows)]) -> Unit
  (sql-pragma-emit-vec-info! im ncent nclus ndelt rows))

(export-c (mvcc_pragma_push_ints_2 [rows : (Mut SqlResultRows)] [a : i64] [b : i64]) -> Unit
  (sql-pragma-push-ints-2! rows a b))

(export-c (mvcc_pragma_push_ints_3 [rows : (Mut SqlResultRows)] [a : i64] [b : i64] [c : i64]) -> Unit
  (sql-pragma-push-ints-3! rows a b c))

(export-c (mvcc_pragma_push_ints_5 [rows : (Mut SqlResultRows)]
                                   [a : i64] [b : i64] [c : i64] [d : i64] [e : i64]
                                   [rid : i64]) -> Unit
  (sql-pragma-push-ints-5! rows a b c d e rid))

(export-c (mvcc_pragma_push_ints_8 [rows : (Mut SqlResultRows)]
                                   [a : i64] [b : i64] [c : i64] [d : i64]
                                   [e : i64] [f : i64] [g : i64] [h : i64]) -> Unit
  (sql-pragma-push-ints-8! rows a b c d e f g h))

;; ============================================================================
;; Offline Replication Decoder, Chunk Reassembler & Batch Accessors
;; (`sqlite/sql-repl-decode.rkt` — dogfoods nullable `(CFn ...)`)
;; ============================================================================

(export-c (mvcc_repl_decode [data : (Ptr u8)] [len : u64]
                            [cbs : (Ptr u8)] [user_data : (Ptr u8)]) -> i32
  (sql-repl-decode data len cbs user_data))

(export-c (mvcc_repl_ddl_fill_abi [src : (Ref SqlReplDdlEvent)]
                                  [cache : (Ref SqlReplSchemaCache)]
                                  [sch_buf : (Mut ReplAbiTableSchema)]
                                  [out : (Mut ReplAbiDdlEvent)]) -> Unit
  (sql-repl-ddl-fill-abi! src cache sch_buf out))

(export-c (mvcc_repl_reassembler_init [c : (Mut SqlReplChunkReassembler)]
                                      [max_bytes : u64]) -> Unit
  (sql-repl-reassembler-init! c max_bytes))

(export-c (mvcc_repl_reassembler_drop [c : (Mut SqlReplChunkReassembler)]) -> Unit
  (sql-repl-reassembler-drop! c))

(export-c (mvcc_repl_read_on_chunk [c : (Mut SqlReplChunkReassembler)]
                                   [txs_body : (Mut Bytes)]
                                   [key : i64]
                                   [val : (Ref (Slice u8 vlen))] [vlen : u64]) -> bool
  (sql-repl-read-on-chunk! c txs_body key val vlen))

(export-c (mvcc_repl_find_slot [sl : (Ref SqlReplScanList)]
                               [name : (Ref (Slice u8 nlen))] [nlen : u64]
                               [out_key : (Mut i64)]
                               [out_confirmed : (Mut u64)]
                               [out_snapshot : (Mut u64)]
                               [out_flags : (Mut u32)]) -> bool
  (sql-repl-find-slot sl name nlen out_key out_confirmed out_snapshot out_flags))

(export-c (mvcc_repl_find_progress [sl : (Ref SqlReplScanList)]
                                   [src_id : (Ref (Slice u8 id_len))] [id_len : u64]
                                   [out_key : (Mut i64)]
                                   [out_lsn : (Mut u64)]) -> bool
  (sql-repl-find-progress sl src_id id_len out_key out_lsn))

(export-c (mvcc_repl_scan_min_confirmed [sl : (Ref SqlReplScanList)]
                                        [fallback : u64]) -> u64
  (sql-repl-scan-min-confirmed sl fallback))

(export-c (mvcc_repl_batch_data [b : (Ref SqlReplBatch)] [out_len : (Mut u64)]) -> (Ptr u8)
  (with-view ([d b -> data])
    (let-view ([(s n) (bytes-slice d)])
      (mut-set! out_len n)
      (unsafe (slice-as-ptr s)))))

(export-c (mvcc_repl_batch_first_lsn [b : (Ref SqlReplBatch)]) -> u64
  (field b first-lsn))

(export-c (mvcc_repl_batch_last_lsn [b : (Ref SqlReplBatch)]) -> u64
  (field b last-lsn))

(export-c (mvcc_repl_batch_flags [b : (Ref SqlReplBatch)]) -> u16
  (field b flags))

(export-c (mvcc_repl_batch_has_more [b : (Ref SqlReplBatch)]) -> i32
  (field b has-more))

;; ============================================================================
;; EXPLAIN Plan Formatters & Integrity Issue Formatter (`sqlite/sql-explain.rkt`)
;; ============================================================================

(export-c (mvcc_explain_base_scan [rows : (Mut SqlResultRows)] [id : (Mut i32)] [parent : i32]
                                  [tm : (Ref SqlTable)] [indexes : (Ref SqlIndexes)]
                                  [scan : (Ref SqlBasePlan)]) -> bool
  (sql-explain-base-scan! rows id parent tm indexes scan))

(export-c (mvcc_explain_ordered_scan [rows : (Mut SqlResultRows)] [id : i32]
                                     [tm : (Ref SqlTable)] [indexes : (Ref SqlIndexes)]
                                     [path : (Ref SqlOrderedPlan)] [jump : bool]) -> Unit
  (sql-explain-ordered-scan! rows id tm indexes path jump))

(export-c (mvcc_integrity_check_table
            [tx : (Mut TxState)] [tid : u32] [tm : (Ref SqlTable)]
            [all_idxs : (Ref SqlIndexes)] [collations : (Ref SqlCollations)]
            [full : bool] [has_progress : bool] [flag : (Ptr u8)]
            [env : (Ptr u8)] [tm_raw : (Ptr u8)] [cols_raw : (Ptr u8)]
            [rows : (Mut SqlResultRows)] [n_errors : (Mut i32)] [max_errors : i32]
            [db_label : (Ref (Slice u8 dl))] [dl : u64] [has_label : bool]
            [label_done : (Mut bool)]) -> i32
  (handle
    (sql-integrity-check-table! tx tid tm all_idxs collations full has_progress
                                rows n_errors max_errors db_label dl has_label label_done)
    [(SqlCollate a ao an b bo bn coll) (custom-collate a ao an b bo bn coll)]
    [(WriteInterrupted) (if has_progress (mvcc_ic_check_interrupt env) (sqlite-interrupted? flag))]
    [(IcCheckRow view errs) (mvcc_ic_eval_checks env tm_raw cols_raw view errs)]))

(import-c (mvcc_ic_cb_resolve [db : (Ptr u8)] [schema : (Ptr u8)] [tbl : (Ptr u8)]) -> i32)
(import-c (mvcc_ic_cb_open_db [db : (Ptr u8)] [mode : i32] [schema : (Ptr u8)] [slot : i32]
                              [out_sdb : (Mut (Ptr u8))] [out_tx : (Mut (Ptr u8))]
                              [out_cat : (Mut (Ptr u8))] [out_stripe : (Mut u8)]
                              [out_cap : (Mut i32)] [out_lbl : (Mut (Ptr u8))]
                              [out_rc : (Mut i32)]) -> i32)
(import-c (mvcc_ic_cb_table_run [db : (Ptr u8)] [tx : (Ptr u8)] [cat : (Ptr u8)]
                                [t : i32] [only_tbl : (Ptr u8)] [full : bool]
                                [rows : (Mut SqlResultRows)] [n_errors : (Mut i32)] [max_errors : i32]
                                [lbl : (Ptr u8)] [lbl_len : u64] [has_lbl : bool]
                                [label_done : (Mut bool)]) -> i32)
(import-c (mvcc_ic_cb_close_db [sdb : (Ptr u8)] [tx : (Ptr u8)] [cat : (Ptr u8)] [stripe : u8]) -> Unit)

(export-c (mvcc_integrity_exec [db : (Ptr u8)] [st : (Ref SqlStatement)] [full : bool] [n_slots : i32]
                               [out_cols : (Mut SqlResultColumns)]
                               [out_rows : (Mut SqlResultRows)]) -> i32
  (handle
    (sql-integrity-exec! st full n_slots out_cols out_rows)
    [(IcSetDbError code msg n) (mvcc_ddl_cb_set_error db code (ddl-slice-ptr msg n) n)]
    [(IcResolveTable has-sc sc tbl)
     (mvcc_ic_cb_resolve db (if has-sc (cstr-raw-ptr sc) (unsafe (null-ptr u8))) (cstr-raw-ptr tbl))]
    [(IcCheckOneDb mode sc slot has-only only-tbl is-full rows nerrs max-errs out-rc)
     (var [sdb : (Ptr u8) (unsafe (null-ptr u8))])
     (var [tx : (Ptr u8) (unsafe (null-ptr u8))])
     (var [cat : (Ptr u8) (unsafe (null-ptr u8))])
     (var [stripe : u8 0])
     (var [cap : i32 0])
     (var [lbl-p : (Ptr u8) (unsafe (null-ptr u8))])
     (let ([op-r (mvcc_ic_cb_open_db db mode (if (= mode 0) (cstr-raw-ptr sc) (unsafe (null-ptr u8)))
                                    slot sdb tx cat stripe cap lbl-p out-rc)])
       (if (<= op-r 0)
           op-r
           (begin
             (var [lbl-b : Bytes (bytes-empty)])
             (let ([has-lbl (not (unsafe (ptr-null? lbl-p)))])
               (when has-lbl (copy-cstr-ptr-to-bytes! lbl-p lbl-b))
               (var [lbl-done : bool #f])
               (let ([only-p (if has-only (cstr-raw-ptr only-tbl) (unsafe (null-ptr u8)))]
                     [capu (if (> cap 0) (zext u64 cap) 0)])
                 (let-view ([(ls ln) (bytes-slice lbl-b)])
                   (let ([lptr (if (> ln 0) (unsafe (slice-as-ptr ls)) (unsafe (null-ptr u8)))])
                     (for-index ([ti capu])
                       (when (and (= out-rc 0) (< nerrs max-errs))
                         (let ([trc (mvcc_ic_cb_table_run db tx cat (trunc i32 ti) only-p is-full
                                                          rows nerrs max-errs lptr ln has-lbl lbl-done)])
                           (when (!= trc 0) (mut-set! out-rc trc)))))))))
             (mvcc_ic_cb_close_db sdb tx cat stripe)
             1)))]))

;; ============================================================================
;; Branch / Snapshot / Diff / Sweep C-ABI Dispatchers (`sqlite/sql-branch-api.rkt`)
;; ============================================================================

(export-c (mvcc_br_rc_to_db_rc [rc : i32]) -> i32
  (br-rc-to-db-rc rc))

(export-c (mvcc_br_engine_branch_list [eng : (Ref DbEngine)]
                                      [cb : (CFn ((Ptr u8) (Ptr BrAbiBranchInfo)) -> i32)]
                                      [user_data : (Ptr u8)]) -> i32
  (br-engine-branch-list! eng cb user_data))

(export-c (mvcc_br_engine_snapshot_list [eng : (Ref DbEngine)]
                                        [cb : (CFn ((Ptr u8) (Ptr BrAbiSnapshotInfo)) -> i32)]
                                        [user_data : (Ptr u8)]) -> i32
  (br-engine-snapshot-list! eng cb user_data))

(export-c (mvcc_br_engine_diff [eng : (Ref DbEngine)]
                               [a_kind : i32] [a_name : (Ref (Slice u8 alen))] [alen : u64]
                               [b_kind : i32] [b_name : (Ref (Slice u8 blen))] [blen : u64]
                               [flags : i32]
                               [cb : (CFn ((Ptr u8) (Ptr BrAbiDiffEntry)) -> i32)]
                               [user_data : (Ptr u8)]
                               [out_stats : (Ptr u8)]) -> i32
  (br-engine-diff! eng a_kind a_name alen b_kind b_name blen flags cb user_data out_stats))

(export-c (mvcc_br_engine_sweep [eng : (Ref DbEngine)]
                                [grace_ttl_ms : i64]
                                [out_stats : (Ptr u8)]) -> i32
  (br-engine-sweep! eng grace_ttl_ms out_stats))

(export-c (mvcc_br_engine_sweep_deleted [eng : (Ref DbEngine)]
                                        [grace_ttl_ms : i64]
                                        [out_deleted : (Mut u64)]) -> i32
  (let ([st (db-engine-sweep-objects! eng grace_ttl_ms)])
    (mut-set! out_deleted (field st segs-deleted))
    (if (= (field st rc) 0) 0 1)))

(export-c (mvcc_br_engine_stats [eng : (Ref DbEngine)] [is_cow : bool]
                                [extra_snaps : u64] [cow_ckpts : u64] [cow_base : u64]
                                [out_stats : (Ptr u8)]) -> i32
  (br-engine-stats! eng is_cow extra_snaps cow_ckpts cow_base out_stats))

(export-c (mvcc_br_engine_obj_stats [eng : (Ref DbEngine)] [out_stats : (Ptr u8)]) -> i32
  (br-engine-obj-stats! eng out_stats))

(export-c (mvcc_br_engine_head_snapshot [eng : (Ref DbEngine)]
                                        [out_txid : (Ptr u64)]
                                        [out_etag : (Ptr u8)] [ecap : u64]
                                        [out_elen : (Ptr u64)]
                                        [out_head : (Ptr u8)] [hcap : u64]
                                        [out_hlen : (Ptr u64)]) -> i32
  (br-engine-head-snapshot-cstr! eng out_txid out_etag ecap out_elen out_head hcap out_hlen))

(export-c (mvcc_br_pragma_emit_branches [eng : (Ref DbEngine)]
                                        [rows : (Mut SqlResultRows)]) -> i32
  (br-pragma-emit-branches! eng rows))

(export-c (mvcc_br_pragma_emit_snapshots [eng : (Ref DbEngine)]
                                         [rows : (Mut SqlResultRows)]) -> i32
  (br-pragma-emit-snapshots! eng rows))

(export-c (mvcc_br_tvf_emit_branches [eng : (Ref DbEngine)]
                                     [add_hidden_rowid : bool]
                                     [rows : (Mut SqlResultRows)]) -> Unit
  (br-tvf-emit-branches! eng add_hidden_rowid rows))

(export-c (mvcc_br_tvf_emit_snapshots [eng : (Ref DbEngine)]
                                      [add_hidden_rowid : bool]
                                      [rows : (Mut SqlResultRows)]) -> Unit
  (br-tvf-emit-snapshots! eng add_hidden_rowid rows))

;; ============================================================================
;; Logical Replication Engine (`sqlite/sql-repl-engine.rkt`)
;; ============================================================================

(export-c (mvcc_repl_eng_tag_update [tx : (Mut TxState)] [tm : (Ref SqlTable)] [tid : u32]
                                    [old_row : (Ref (Slice SqlResultCell nc))]
                                    [new_row : (Ref (Slice SqlResultCell nc))]
                                    [nc : u64]) -> Unit
  (sql-repl-tag-update! tx tm tid old_row new_row nc))

(export-c (mvcc_repl_eng_tag_delete [tx : (Mut TxState)] [tm : (Ref SqlTable)] [tid : u32]
                                    [old_row : (Ref (Slice SqlResultCell nc))]
                                    [nc : u64] [has_old : bool]) -> Unit
  (sql-repl-tag-delete! tx tm tid old_row nc has_old))

(export-c (mvcc_repl_eng_tag_pk_move [tx : (Mut TxState)] [tm : (Ref SqlTable)] [tid : u32]
                                     [old_row : (Ref (Slice SqlResultCell nc))]
                                     [nc : u64]) -> Unit
  (sql-repl-tag-pk-move! tx tm tid old_row nc))

(export-c (mvcc_repl_eng_stage_create_table [tx : (Mut TxState)] [tm : (Ref SqlTable)]
                                            [tid : u32]) -> Unit
  (sql-repl-stage-ddl-create-table! tx tm tid))

(export-c (mvcc_repl_eng_stage_drop_table [tx : (Mut TxState)] [tid : u32]
                                          [name : (Ref (Slice u8 nl))] [nl : u64]) -> Unit
  (sql-repl-stage-ddl-drop-table! tx tid name nl))

(export-c (mvcc_repl_eng_stage_add_col [tx : (Mut TxState)] [ntm : (Ref SqlTable)]
                                       [tid : u32] [col_idx : u16]) -> Unit
  (sql-repl-stage-ddl-add-col! tx ntm tid col_idx))

(export-c (mvcc_repl_eng_stage_rename_col [tx : (Mut TxState)] [ntm : (Ref SqlTable)]
                                          [tid : u32] [col_idx : u16]
                                          [old_c : (Ref (Slice u8 ol))] [ol : u64]
                                          [new_c : (Ref (Slice u8 nl))] [nl : u64]) -> Unit
  (sql-repl-stage-ddl-rename-col! tx ntm tid col_idx old_c ol new_c nl))

(export-c (mvcc_repl_eng_stage_rename_table [tx : (Mut TxState)]
                                            [old_tid : u32] [new_tid : u32]
                                            [old_n : (Ref (Slice u8 ol))] [ol : u64]
                                            [ntm : (Ref SqlTable)]) -> Unit
  (sql-repl-stage-ddl-rename-table! tx old_tid new_tid old_n ol ntm))

(export-c (mvcc_repl_eng_stage_alter_table [tx : (Mut TxState)] [ntm : (Ref SqlTable)]
                                           [tid : u32]
                                           [asql : (Ref (Slice u8 al))] [al : u64]) -> Unit
  (sql-repl-stage-ddl-alter-table! tx ntm tid asql al))

(export-c (mvcc_repl_eng_stage_create_index [tx : (Mut TxState)] [tid : u32]
                                            [im : (Ref SqlIndex)]) -> Unit
  (sql-repl-stage-ddl-create-index! tx tid im))

(export-c (mvcc_repl_eng_stage_drop_index [tx : (Mut TxState)] [parent_tid : u32]
                                          [iname : (Ref (Slice u8 il))] [il : u64]
                                          [tname : (Ref (Slice u8 tl))] [tl : u64]) -> Unit
  (sql-repl-stage-ddl-drop-index! tx parent_tid iname il tname tl))

(export-c (mvcc_repl_eng_stage_create_view [tx : (Mut TxState)] [vm : (Ref SqlDefinition)]) -> Unit
  (sql-repl-stage-ddl-create-view! tx vm))

(export-c (mvcc_repl_eng_stage_drop_view [tx : (Mut TxState)]
                                         [vname : (Ref (Slice u8 vl))] [vl : u64]) -> Unit
  (sql-repl-stage-ddl-drop-view! tx vname vl))

(export-c (mvcc_repl_eng_stage_create_trigger [tx : (Mut TxState)] [tr : (Ref SqlDefinition)]) -> Unit
  (sql-repl-stage-ddl-create-trigger! tx tr))

(export-c (mvcc_repl_eng_stage_drop_trigger [tx : (Mut TxState)]
                                            [tname : (Ref (Slice u8 tl))] [tl : u64]
                                            [tbl : (Ref (Slice u8 bl))] [bl : u64]) -> Unit
  (sql-repl-stage-ddl-drop-trigger! tx tname tl tbl bl))

(export-c (mvcc_repl_eng_stage_type [tx : (Mut TxState)] [kind : u8]
                                    [name : (Ref (Slice u8 nl))] [nl : u64]
                                    [sql : (Ref (Slice u8 sl))] [sl : u64]) -> Unit
  (sql-repl-stage-ddl-type! tx kind name nl sql sl))

(export-c (mvcc_repl_eng_read_db_id [tx : (Mut TxState)]
                                    [out_id : (Mut (Slice u8 n))] [n : u64]) -> i32
  (sql-repl-read-db-id-tx! tx out_id n))

(export-c (mvcc_repl_eng_ensure_tables [eng : (Ref DbEngine)] [tx : (Mut TxState)]
                                       [out_id : (Mut (Slice u8 n))] [n : u64]
                                       [out_created_ddl : (Mut bool)]) -> i32
  (sql-repl-ensure-tables-tx! eng tx out_id n out_created_ddl))

(export-c (mvcc_repl_eng_seed_schema [tx : (Mut TxState)] [tm : (Ref SqlTable)] [tid : u32]) -> Unit
  (sql-repl-seed-schema-tx! tx tm tid))

(export-c (mvcc_repl_eng_slot_create [tx : (Mut TxState)]
                                     [name : (Ref (Slice u8 nl))] [nl : u64]
                                     [sflags : u32]
                                     [out_info : (Mut ReplSlotInfo)]) -> i32
  (sql-repl-slot-create-tx! tx name nl sflags out_info))

(export-c (mvcc_repl_eng_slot_get [tx : (Mut TxState)]
                                  [name : (Ref (Slice u8 nl))] [nl : u64]
                                  [out_info : (Mut ReplSlotInfo)]) -> i32
  (sql-repl-slot-get-tx! tx name nl out_info))

(export-c (mvcc_repl_eng_slot_drop [tx : (Mut TxState)]
                                   [name : (Ref (Slice u8 nl))] [nl : u64]) -> i32
  (sql-repl-slot-drop-tx! tx name nl))

(export-c (mvcc_repl_eng_slot_advance [tx : (Mut TxState)]
                                      [name : (Ref (Slice u8 nl))] [nl : u64]
                                      [confirmed_lsn : u64]
                                      [out_changed : (Mut bool)]) -> i32
  (sql-repl-slot-advance-tx! tx name nl confirmed_lsn out_changed))

(export-c (mvcc_repl_eng_prune [tx : (Mut TxState)] [out_ndel : (Mut u64)]) -> i32
  (sql-repl-prune-tx! tx out_ndel))

(export-c (mvcc_repl_eng_applied_lsn [tx : (Mut TxState)]
                                     [src_id : (Ref (Slice u8 sl))] [sl : u64]
                                     [out_lsn : (Mut u64)]) -> i32
  (sql-repl-applied-lsn-tx! tx src_id sl out_lsn))

(export-c (mvcc_repl_eng_write_progress [tx : (Mut TxState)] [meta_tid : u32]
                                        [src_id : (Ref (Slice u8 sl))] [sl : u64]
                                        [lsn : u64] [origin : u64]) -> i32
  (sql-repl-write-progress-tx! tx meta_tid src_id sl lsn origin))

(export-c (mvcc_repl_eng_snap_new [tx : (Mut TxState)]
                                  [slot_name : (Ref (Slice u8 nl))] [nl : u64]
                                  [has_slot : bool]
                                  [out_rc : (Mut i32)]) -> (Box SqlReplSnapPlan)
  (box-new (sql-repl-snap-new! tx slot_name nl has_slot out_rc)))

(export-c (mvcc_repl_eng_snap_free [plan : (Box SqlReplSnapPlan)]) -> Unit
  (ignore plan))

(export-c (mvcc_repl_eng_snap_add_table [plan : (Mut SqlReplSnapPlan)]
                                        [tx : (Ref TxState)]
                                        [tm : (Ref SqlTable)] [tid : u32]) -> Unit
  (sql-repl-snap-add-table! plan tx tm tid))

(export-c (mvcc_repl_eng_snap_lsn [plan : (Ref SqlReplSnapPlan)]) -> u64
  (sql-repl-snap-lsn plan))

(export-c (mvcc_repl_eng_snap_next_batch [plan : (Mut SqlReplSnapPlan)]
                                         [tx : (Mut TxState)]
                                         [indexes : (Ref SqlIndexes)]
                                         [views : (Ref SqlDefinitions)]
                                         [triggers : (Ref SqlDefinitions)]
                                         [has_cat : bool]
                                         [max_bytes : u64]
                                         [out_has : (Mut bool)]
                                         [out_rc : (Mut i32)]) -> (Box SqlReplBatch)
  (box-new (sql-repl-snap-next-batch! plan tx indexes views triggers has_cat max_bytes out_has out_rc)))

(export-c (mvcc_repl_eng_read_tx [tx : (Mut TxState)] [after_lsn : u64]
                                 [dur_lsn : u64] [max_bytes : u64]
                                 [out_has : (Mut bool)]
                                 [out_rc : (Mut i32)]) -> (Box SqlReplBatch)
  (box-new (sql-repl-read-tx! tx after_lsn dur_lsn max_bytes out_has out_rc)))

(import-c (mvcc_repl_cb_read_applied [ctx : (Ptr u8)] [src_id : (Ref (Slice u8 16))]
                                     [out_applied : (Mut u64)]) -> i32)
(import-c (mvcc_repl_cb_begin_tx [ctx : (Ptr u8)] [allow_cascade : bool] [eff_origin : u64]
                                 [out_meta_tid : (Mut i32)] [out_created_meta : (Mut bool)]) -> i32)
(import-c (mvcc_repl_cb_apply_ddl [ctx : (Ptr u8)] [kind : u8]
                                  [sql : (Ref (Slice u8 sl))] [sl : u64]
                                  [arg1 : (Ref (Slice u8 a1l))] [a1l : u64]
                                  [arg2 : (Ref (Slice u8 a2l))] [a2l : u64]) -> i32)
(import-c (mvcc_repl_cb_truncate [ctx : (Ptr u8)] [tname : (Ref (Slice u8 tl))] [tl : u64]) -> i32)
(import-c (mvcc_repl_cb_apply_row [ctx : (Ptr u8)] [tname : (Ref (Slice u8 tl))] [tl : u64]
                                  [op : u8] [rowid : i64]
                                  [pk : (Ref (Slice u8 pl))] [pl : u64]
                                  [aft : (Ref (Slice u8 al))] [al : u64]
                                  [rec : (Ref (Slice u8 rlen))] [rlen : u64]
                                  [frame : (Ref SqlReplRowFrame)]
                                  [cache : (Ref SqlReplSchemaCache)]) -> i32)
(import-c (mvcc_repl_cb_commit_tx [ctx : (Ptr u8)] [record_progress : bool] [meta_tid : i32]
                                  [src_id : (Ref (Slice u8 16))]
                                  [commit_lsn : u64] [eff_origin : u64] [created_meta : bool]) -> i32)
(import-c (mvcc_repl_cb_abort_tx [ctx : (Ptr u8)]) -> Unit)

(export-c (mvcc_repl_eng_tx_init_apply [eng : (Ref DbEngine)] [tx : (Mut TxState)]
                                       [allow_cascade : bool] [eff_origin : u64]
                                       [out_meta_tid : (Mut i32)]
                                       [out_created_meta : (Mut bool)]) -> i32
  (sql-repl-tx-init-apply! eng tx allow_cascade eff_origin out_meta_tid out_created_meta))

(export-c (mvcc_repl_eng_apply_row [eng : (Ref DbEngine)] [tx : (Mut TxState)]
                                   [tbl : (Ref SqlTable)] [tid : u32]
                                   [all_idxs : (Ref SqlIndexes)]
                                   [op : u8] [rowid : i64]
                                   [pk : (Ref (Slice u8 pl))] [pl : u64]
                                   [aft : (Ref (Slice u8 al))] [al : u64]
                                   [rec : (Ref (Slice u8 rlen))] [rlen : u64]
                                   [frame : (Ref SqlReplRowFrame)]
                                   [cache : (Ref SqlReplSchemaCache)]) -> i32
  (sql-repl-apply-row! eng tx tbl tid all_idxs op rowid pk pl aft al rec rlen frame cache))

(export-c (mvcc_repl_eng_apply_batch [ctx : (Ptr u8)]
                                     [data : (Ref (Slice u8 dlen))] [dlen : u64]
                                     [skip_ddl : bool] [allow_cascade : bool]
                                     [override_origin : u64]
                                     [out_applied_lsn : (Mut u64)]) -> i32
  (handle
    (sql-repl-apply-batch! data dlen skip_ddl allow_cascade override_origin out_applied_lsn)
    [(ReplReadApplied src-id out-app)
     (mvcc_repl_cb_read_applied ctx src-id out-app)]
    [(ReplBeginTx allow-c eff-o out-mt out-cm)
     (mvcc_repl_cb_begin_tx ctx allow-c eff-o out-mt out-cm)]
    [(ReplApplyDdl kind sql sl arg1 a1l arg2 a2l)
     (mvcc_repl_cb_apply_ddl ctx kind sql sl arg1 a1l arg2 a2l)]
    [(ReplTruncateTable tname tl)
     (mvcc_repl_cb_truncate ctx tname tl)]
    [(ReplApplyRow tname tl op rowid pk pl aft al rec rlen frame cache)
     (mvcc_repl_cb_apply_row ctx tname tl op rowid pk pl aft al rec rlen frame cache)]
    [(ReplCommitTx rec-prog mt src-id clsn eff-o cm)
     (mvcc_repl_cb_commit_tx ctx rec-prog mt src-id clsn eff-o cm)]
    [(ReplAbortTx)
     (mvcc_repl_cb_abort_tx ctx)]))

;; ============================================================================
;; ENUM Type Catalog, Table Binding & DDL Engine (`sqlite/sql-enums.rkt`)
;; ============================================================================

(export-c (mvcc_enums_new) -> (Box SqlEnums)
  (box-new (sql-enums-new)))

(export-c (mvcc_enums_free [e : (Box SqlEnums)]) -> Unit
  (ignore e))

(export-c (mvcc_enums_copy [dst : (Mut SqlEnums)] [src : (Ref SqlEnums)]) -> Unit
  (sql-enums-copy! dst src))

(export-c (mvcc_enums_count [e : (Ref SqlEnums)]) -> i32
  (sql-enums-count e))

(export-c (mvcc_enums_find_id [e : (Ref SqlEnums)]
                              [s : (Ref (Slice u8 n))] [n : u64]) -> u32
  (sql-enums-find-id e s n))

(export-c (mvcc_enums_copy_name_by_id [e : (Ref SqlEnums)] [tid : u32]
                                      [out : (Mut (Slice u8 cap))] [cap : u64]) -> bool
  (sql-enums-copy-name-by-id! e tid out cap))

(export-c (mvcc_enums_drop [e : (Mut SqlEnums)]
                           [s : (Ref (Slice u8 n))] [n : u64]) -> i32
  (sql-enums-drop! e s n))

(export-c (mvcc_enums_cmp_enum_text [e : (Ref SqlEnums)]
                                    [a : (Ref SqlResultCell)]
                                    [b : (Ref SqlResultCell)]) -> i32
  (sql-enums-cmp-enum-text e a b))

(export-c (mvcc_enums_decode_idx_key [e : (Ref SqlEnums)]
                                     [kptr : (Ref (Slice u8 klen))] [klen : u64]
                                     [pos : u64] [desc : bool]
                                     [out_val : (Mut SqlResultCell)]) -> i32
  (sql-enums-decode-idx-key! e kptr klen pos desc out_val))

(export-c (mvcc_table_bind_enums [tm : (Mut SqlTable)] [enums : (Ref SqlEnums)]
                                 [has_enums : bool]
                                 [err : (Mut (Slice u8 cap))] [cap : u64]) -> i32
  (if (or (= cap 0) (unsafe (ptr-null? (slice-as-ptr err))))
      (let ([de : (Array u8 1) (array-make 0)])
        (let-view #:mut ([da (array-slice de)] [ee (sub-slice da 0 0)])
          (sql-table-bind-enums! tm enums has_enums ee 0)))
      (sql-table-bind-enums! tm enums has_enums err cap)))

(export-c (mvcc_enum_create_from_sql [eng : (Ref DbEngine)] [tx : (Mut TxState)]
                                     [cur_enums : (Ref SqlEnums)]
                                     [new_enums : (Mut SqlEnums)]
                                     [raw_sql : (Ref (Slice u8 slen))] [slen : u64]
                                     [repl_active : bool]
                                     [out_changed : (Mut bool)]
                                     [err : (Mut (Slice u8 cap))] [cap : u64]) -> i32
  (sql-enum-create-from-sql-tx! eng tx cur_enums new_enums raw_sql slen repl_active out_changed err cap))

(export-c (mvcc_enum_drop_stage [tx : (Mut TxState)] [enums : (Ref SqlEnums)]
                                [tid : u32]) -> i32
  (sql-enum-drop-stage-tx! tx enums tid))

(export-c (mvcc_enum_alter_tx [tx : (Mut TxState)]
                              [cur_enums : (Ref SqlEnums)]
                              [new_enums : (Mut SqlEnums)]
                              [tname : (Ref (Slice u8 tlen))] [tlen : u64]
                              [subkind : i32] [if_not_exists : bool]
                              [enum_before : bool] [enum_after : bool]
                              [old_lbl : (Ref (Slice u8 olen))] [olen : u64] [has_old : bool]
                              [new_lbl : (Ref (Slice u8 nlen))] [nlen : u64] [has_new : bool]
                              [out_changed : (Mut bool)]
                              [out_need_rewrite : (Mut bool)]
                              [out_tid : (Mut u32)]
                              [err : (Mut (Slice u8 cap))] [cap : u64]) -> i32
  (sql-enum-alter-tx! tx cur_enums new_enums tname tlen subkind if_not_exists
                      enum_before enum_after old_lbl olen has_old new_lbl nlen has_new
                      out_changed out_need_rewrite out_tid err cap))

(export-c (mvcc_table_rewrite_enum_defaults [tm : (Mut SqlTable)] [new_enums : (Ref SqlEnums)]
                                            [tid : u32] [col_mask : u64]
                                            [ren_old : (Ref (Slice u8 ol))] [ol : u64]
                                            [ren_new : (Ref (Slice u8 nl))] [nl : u64]
                                            [has_ren : bool]) -> Unit
  (sql-table-rewrite-enum-defaults! tm new_enums tid col_mask ren_old ol ren_new nl has_ren))

(export-c (mvcc_enum_rewrite_cell [new_enums : (Ref SqlEnums)] [tid : u32]
                                  [is_drop : bool]
                                  [ren_old : (Ref (Slice u8 ol))] [ol : u64]
                                  [ren_new : (Ref (Slice u8 nl))] [nl : u64]
                                  [has_ren : bool]
                                  [v : (Mut SqlResultCell)]) -> Unit
  (sql-enum-rewrite-cell! new_enums tid is_drop ren_old ol ren_new nl has_ren v))

;; ============================================================================
;; Branch TVFs, AS OF & Full SQL Branch / 3-Way Merge Execution (sql-branch-merge.rkt)
;; ============================================================================

(import-c (mvcc_br_eval_arg [env : (Ptr u8)] [fi : (Ptr u8)] [idx : u64]
                            [out : (Mut Bytes)] [out_null : (Mut bool)]) -> i32)
(import-c (mvcc_br_exec_sql [db : (Ptr u8)] [sql : (Ptr u8)]) -> i32)
(import-c (mvcc_br_commit_lock [db : (Ptr u8)] [lock? : bool]) -> Unit)
(import-c (mvcc_br_reload_catalog [db : (Ptr u8)]) -> Unit)
(import-c (mvcc_br_get_errmsg [db : (Ptr u8)] [out : (Mut Bytes)]) -> Unit)
(import-c (mvcc_br_lookup_table [db : (Ptr u8)] [tname : (Ptr u8)]
                                [out_tid : (Mut u32)]
                                [out_tm : (Mut (Ptr SqlTable))]
                                [out_idxs : (Mut (Ptr SqlIndexes))]
                                [out_tx : (Mut (Ptr TxState))]
                                [out_colls : (Mut (Ptr SqlCollations))]
                                [out_intr : (Mut (Ptr u8))]) -> bool)

(export-c (mvcc_br_materialize_tvf [eng : (Ref DbEngine)]
                                   [env : (Ptr u8)] [fi : (Ptr u8)]
                                   [name : (Ref (Slice u8 nlen))] [nlen : u64]
                                   [lbl : (Ref (Slice u8 llen))] [llen : u64]
                                   [n_args : u64] [add_hidden_rowid : bool]
                                   [cols : (Mut SqlResultColumns)]
                                   [rows : (Mut SqlResultRows)]
                                   [err : (Mut (Slice u8 ecap))] [ecap : u64]) -> i32
  (handle
    (br-materialize-tvf! eng name nlen lbl llen n_args add_hidden_rowid cols rows err ecap)
    [(BrEvalArgText idx out out-null)
     (mvcc_br_eval_arg env fi idx out out-null)]))

(export-c (mvcc_br_materialize_as_of [eng : (Ref DbEngine)] [rkind : i32]
                                     [rname : (Ref (Slice u8 rlen))] [rlen : u64]
                                     [tname : (Ref (Slice u8 tlen))] [tlen : u64]
                                     [alias : (Ref (Slice u8 alen))] [alen : u64]
                                     [add_hidden_rowid : bool]
                                     [cols : (Mut SqlResultColumns)]
                                     [rows : (Mut SqlResultRows)]
                                     [err : (Mut (Slice u8 ecap))] [ecap : u64]) -> i32
  (br-materialize-as-of! eng rkind rname rlen tname tlen alias alen
                         add_hidden_rowid cols rows err ecap))

(export-c (mvcc_br_exec_stmt [eng : (Ref DbEngine)] [db : (Ptr u8)]
                             [is_ro : bool] [has_tx : bool] [kind : i32]
                             [tname : (Ref (Slice u8 tn))] [tn : u64]
                             [rname : (Ref (Slice u8 rn))] [rn : u64]
                             [if_not_exists : bool] [if_exists : bool]
                             [src_is_snap : bool] [force? : bool]
                             [expires_sec : i64] [conflict : i32]
                             [cols : (Mut SqlResultColumns)]
                             [rows : (Mut SqlResultRows)]
                             [err : (Mut (Slice u8 ecap))] [ecap : u64]) -> i32
  (let ([def-colls (sql-collations)])
    (handle
      (br-exec-stmt! eng is_ro has_tx kind tname tn rname rn
                     if_not_exists if_exists src_is_snap force? expires_sec conflict
                     cols rows err ecap)
      [(BrExecSql sq sn)
       (if (> sn 0) (mvcc_br_exec_sql db (unsafe (slice-as-ptr sq))) 0)]
      [(BrCommitLock lock?)
       (mvcc_br_commit_lock db lock?)]
      [(BrReloadCatalog)
       (mvcc_br_reload_catalog db)]
      [(BrWallMs)
       (sqlite_obj_wall_ms)]
      [(BrGetDbErrmsg eb)
       (mvcc_br_get_errmsg db eb)]
      [(BrApplyRowOp op out-existed ebuf ec)
       (var [tid : u32 0])
       (var [tm-p : (Ptr SqlTable) (unsafe (null-ptr SqlTable))])
       (var [idxs-p : (Ptr SqlIndexes) (unsafe (null-ptr SqlIndexes))])
       (var [tx-p : (Ptr TxState) (unsafe (null-ptr TxState))])
       (var [colls-p : (Ptr SqlCollations) (unsafe (null-ptr SqlCollations))])
       (var [intr-p : (Ptr u8) (unsafe (null-ptr u8))])
       (let ([found (with-view ([tnb op -> table-name])
                      (let-view ([(ts tl) (bytes-slice tnb)])
                        (if (> tl 0)
                            (mvcc_br_lookup_table db (unsafe (slice-as-ptr ts))
                                                  tid tm-p idxs-p tx-p colls-p intr-p)
                            #f)))])
         (if (not found)
             -99
             (unsafe
               (if (or (ptr-null? tm-p) (ptr-null? idxs-p) (ptr-null? tx-p))
                   1
                   (let ([tx-sl (slice-from-raw-parts tx-p 1)]
                         [tm-sl (slice-from-raw-parts tm-p 1)]
                         [idxs-sl (slice-from-raw-parts idxs-p 1)])
                     (let-view ([tm-r (slice-at tm-sl 0)]
                                [idxs-r (slice-at idxs-sl 0)]
                                [colls-r (raw-or-default-ref #:types (SqlCollations) colls-p def-colls)])
                       (let-view #:mut ([tx-r (slice-at tx-sl 0)])
                         (handle
                           (br-apply-row-with-table! eng op tid tm-r idxs-r tx-r colls-r
                                                     out-existed ebuf ec)
                           [(WriteInterrupted) (sqlite-interrupted? intr-p)]
                           [(SqlCollate a ao an b bo bn cl) (custom-collate a ao an b bo bn cl)]))))))))])))

;; ============================================================================
;; Unified FTS, Vector & Hybrid Search Execution Engine (sql-search-engine.rkt)
;; ============================================================================

(export-c (mvcc_se_cache_new) -> (Box SqlSearchCache)
  (box-new (sql-search-cache-new)))

(export-c (mvcc_se_cache_free [c : (Box SqlSearchCache)]) -> Unit
  (ignore c))

(export-c (mvcc_se_cat_find_index [indexes : (Ref SqlIndexes)]
                                  [name : (Ref (Slice u8 nlen))] [nlen : u64]
                                  [is_vec : bool]) -> i32
  (sql-search-cat-find-index indexes name nlen is_vec))

(export-c (mvcc_se_fts_row_tx_op [tx : (Mut TxState)] [im : (Ref SqlIndex)]
                                 [row : (Ref (Slice SqlResultCell nc))] [nc : u64]
                                 [rowid : i64] [is_del : bool]) -> i32
  (sql-fts-row-tx-op! tx im row nc rowid is_del))

(export-c (mvcc_se_fts_row_build_add [build : (Mut IndexBuild)] [im : (Ref SqlIndex)]
                                     [row : (Ref (Slice SqlResultCell nc))] [nc : u64]
                                     [rowid : i64]) -> i32
  (sql-fts-row-build-add! build im row nc rowid))

(export-c (mvcc_se_vec_extract_f32 [v : (Ref SqlResultCell)] [out : (Mut Bytes)]) -> i32
  (sql-vec-extract-f32-bytes! v out))

(export-c (mvcc_se_vec_row_tx_insert [tx : (Mut TxState)] [im : (Ref SqlIndex)]
                                     [row : (Ref (Slice SqlResultCell nc))] [nc : u64]
                                     [rowid : i64]) -> i32
  (sql-vec-row-tx-insert! tx im row nc rowid))

(export-c (mvcc_se_vec_row_tx_delete [tx : (Mut TxState)] [im : (Ref SqlIndex)]
                                     [rowid : i64]) -> i32
  (sql-vec-row-tx-delete! tx im rowid))

(export-c (mvcc_se_vec_row_ivf_add [b : (Mut IvfBuilder)] [im : (Ref SqlIndex)]
                                   [row : (Ref (Slice SqlResultCell nc))] [nc : u64]
                                   [rowid : i64]) -> i32
  (sql-vec-row-ivf-add! b im row nc rowid))

(export-c (mvcc_se_fts_run_tx [cache : (Mut SqlSearchCache)] [sdb_tag : u64]
                              [tx : (Mut TxState)] [im : (Ref SqlIndex)]
                              [tm : (Ref SqlTable)] [has_tm : bool] [tid : u32]
                              [q : (Ref (Slice u8 qlen))] [qlen : u64]
                              [k1 : f64] [b : f64]
                              [req_limit : u64] [reuse_limited : bool]
                              [out_slot : (Mut i64)]
                              [err : (Mut (Slice u8 ecap))] [ecap : u64]) -> i32
  (sql-fts-run-and-cache-tx! cache sdb_tag tx im tm has_tm tid q qlen k1 b
                             req_limit reuse_limited out_slot err ecap))

(export-c (mvcc_se_fts_run_eng [cache : (Mut SqlSearchCache)] [sdb_tag : u64]
                               [eng : (Ref DbEngine)] [im : (Ref SqlIndex)]
                               [tm : (Ref SqlTable)] [has_tm : bool] [tid : u32]
                               [q : (Ref (Slice u8 qlen))] [qlen : u64]
                               [k1 : f64] [b : f64]
                               [req_limit : u64] [reuse_limited : bool]
                               [out_slot : (Mut i64)]
                               [err : (Mut (Slice u8 ecap))] [ecap : u64]) -> i32
  (sql-fts-run-and-cache-eng! cache sdb_tag eng im tm has_tm tid q qlen k1 b
                              req_limit reuse_limited out_slot err ecap))

(export-c (mvcc_se_fts_lookup [cache : (Ref SqlSearchCache)] [slot : i64] [rowid : i64]
                              [out_score : (Mut f64)] [out_rank : (Mut i64)]) -> bool
  (sql-fts-slot-lookup cache slot rowid out_score out_rank))

(export-c (mvcc_se_fts_rids [cache : (Ref SqlSearchCache)] [slot : i64]) -> (Box SqlRowidList)
  (box-new (sql-fts-slot-rids cache slot)))

(export-c (mvcc_se_vec_search_raw_tx [tx : (Mut TxState)] [im : (Ref SqlIndex)]
                                     [tm : (Ref SqlTable)] [has_tm : bool] [tid : u32]
                                     [q : (Ref (Slice u8 qlen))] [qlen : u64]
                                     [k : u64] [eff_np : u32]
                                     [out_rc : (Mut i32)]
                                     [err : (Mut (Slice u8 ecap))] [ecap : u64]) -> (Box SqlVecHitList)
  (box-new (sql-vec-search-raw-tx! tx im tm has_tm tid q qlen k eff_np out_rc err ecap)))

(export-c (mvcc_se_vec_search_raw_eng [eng : (Ref DbEngine)] [im : (Ref SqlIndex)]
                                      [tm : (Ref SqlTable)] [has_tm : bool] [tid : u32]
                                      [q : (Ref (Slice u8 qlen))] [qlen : u64]
                                      [k : u64] [eff_np : u32]
                                      [out_rc : (Mut i32)]
                                      [err : (Mut (Slice u8 ecap))] [ecap : u64]) -> (Box SqlVecHitList)
  (box-new (sql-vec-search-raw-eng! eng im tm has_tm tid q qlen k eff_np out_rc err ecap)))

(export-c (mvcc_se_vec_run_tx [cache : (Mut SqlSearchCache)] [sdb_tag : u64]
                              [tx : (Mut TxState)] [im : (Ref SqlIndex)]
                              [tm : (Ref SqlTable)] [has_tm : bool] [tid : u32]
                              [q : (Ref (Slice u8 qlen))] [qlen : u64]
                              [k : u64] [req_np : u32]
                              [out_slot : (Mut i64)]
                              [err : (Mut (Slice u8 ecap))] [ecap : u64]) -> i32
  (sql-vec-run-and-cache-tx! cache sdb_tag tx im tm has_tm tid q qlen k req_np out_slot err ecap))

(export-c (mvcc_se_vec_run_eng [cache : (Mut SqlSearchCache)] [sdb_tag : u64]
                               [eng : (Ref DbEngine)] [im : (Ref SqlIndex)]
                               [tm : (Ref SqlTable)] [has_tm : bool] [tid : u32]
                               [q : (Ref (Slice u8 qlen))] [qlen : u64]
                               [k : u64] [req_np : u32]
                               [out_slot : (Mut i64)]
                               [err : (Mut (Slice u8 ecap))] [ecap : u64]) -> i32
  (sql-vec-run-and-cache-eng! cache sdb_tag eng im tm has_tm tid q qlen k req_np out_slot err ecap))

(export-c (mvcc_se_vec_lookup [cache : (Ref SqlSearchCache)] [slot : i64] [rowid : i64]
                              [out_dist : (Mut f64)] [out_rank : (Mut i64)]) -> bool
  (sql-vec-slot-lookup cache slot rowid out_dist out_rank))

(export-c (mvcc_se_vec_rids [cache : (Ref SqlSearchCache)] [slot : i64]) -> (Box SqlRowidList)
  (box-new (sql-vec-slot-rids cache slot)))

(export-c (mvcc_se_vec_find_any_k [cache : (Ref SqlSearchCache)] [sdb_tag : u64]
                                  [idx_id : i32] [q : (Ref (Slice u8 qlen))] [qlen : u64]
                                  [rowid : i64] [out_dist : (Mut f64)]) -> bool
  (sql-vec-find-any-k-lookup cache sdb_tag idx_id q qlen rowid out_dist))

(export-c (mvcc_se_vec_exact_dist_tx [tx : (Mut TxState)] [tm : (Ref SqlTable)]
                                     [im : (Ref SqlIndex)] [tid : u32] [rowid : i64]
                                     [q : (Ref (Slice u8 qlen))] [qlen : u64]
                                     [out_dist : (Mut f64)]
                                     [err : (Mut (Slice u8 ecap))] [ecap : u64]) -> i32
  (sql-vec-exact-row-dist-tx! tx tm im tid rowid q qlen out_dist err ecap))

(export-c (mvcc_se_vec_exact_dist_eng [eng : (Ref DbEngine)] [tm : (Ref SqlTable)]
                                      [im : (Ref SqlIndex)] [tid : u32] [rowid : i64]
                                      [q : (Ref (Slice u8 qlen))] [qlen : u64]
                                      [out_dist : (Mut f64)]
                                      [err : (Mut (Slice u8 ecap))] [ecap : u64]) -> i32
  (sql-vec-exact-row-dist-eng! eng tm im tid rowid q qlen out_dist err ecap))

(export-c (mvcc_se_hitlist_new [cap : u64]) -> (Box SqlVecHitList)
  (box-new (sql-vec-hitlist-new cap)))

(export-c (mvcc_se_hitlist_free [hl : (Box SqlVecHitList)]) -> Unit
  (ignore hl))

(export-c (mvcc_se_hitlist_clear [hl : (Mut SqlVecHitList)]) -> Unit
  (with-view #:mut ([hs hl -> hits]) (vec-clear! hs)))

(export-c (mvcc_se_hitlist_len [hl : (Ref SqlVecHitList)]) -> u64
  (with-view ([hs hl -> hits]) (vec-len hs)))

(export-c (mvcc_se_hitlist_get [hl : (Ref SqlVecHitList)] [idx : u64]
                               [out_rid : (Mut i64)] [out_dist : (Mut f64)]) -> bool
  (with-view ([hs hl -> hits])
    (let-view ([(xs n) (vec-slice hs)])
      (if (< idx n)
          (let ([h (slice-ref xs idx)])
            (mut-set! out_rid (field h rowid))
            (mut-set! out_dist (field h dist))
            #t)
          #f))))

(export-c (mvcc_se_hitlist_push [hl : (Mut SqlVecHitList)] [rowid : i64] [dist : f64]) -> Unit
  (with-view #:mut ([hs hl -> hits])
    (vec-push! hs (VecCacheHit rowid dist 0))))

(export-c (mvcc_se_cache_put_hitlist [cache : (Mut SqlSearchCache)] [sdb_tag : u64]
                                     [idx_id : i32] [eff_np : u32] [k : u64]
                                     [q : (Ref (Slice u8 qlen))] [qlen : u64]
                                     [hl : (Box SqlVecHitList)]) -> i64
  (var [unboxed : SqlVecHitList (box-unbox hl)])
  (let ([hs (replace-field! unboxed hits (vec-new #:types (VecCacheHit)))])
    (sql-vec-cache-put-hits! cache sdb_tag idx_id eff_np k q qlen hs)))

(export-c (mvcc_se_prefilter_score [cache : (Mut SqlSearchCache)] [sdb_tag : u64]
                                   [im : (Ref SqlIndex)]
                                   [q : (Ref (Slice u8 qlen))] [qlen : u64]
                                   [k : u64] [req_np : u32]
                                   [vec_active : bool] [fts_slot : i64]
                                   [rel_rows : (Mut SqlResultRows)]
                                   [out_rows : (Mut SqlResultRows)]) -> Unit
  (sql-vec-prefilter-score-and-transfer! cache sdb_tag im q qlen k req_np vec_active fts_slot rel_rows out_rows))

(export-c (mvcc_se_hybrid_union_rids [cache : (Ref SqlSearchCache)]
                                     [fts_slot : i64] [vec_slot : i64]) -> (Box SqlRowidList)
  (box-new (sql-search-hybrid-union-rids cache fts_slot vec_slot)))

(export-c (mvcc_se_ridlist_free [rl : (Box SqlRowidList)]) -> Unit
  (ignore rl))

(export-c (mvcc_se_ridlist_data [rl : (Ref SqlRowidList)] [out_len : (Mut u64)]) -> (Ptr i64)
  (with-view ([rs rl -> rids])
    (let-view ([(s n) (vec-slice rs)])
      (mut-set! out_len n)
      (if (> n 0) (unsafe (slice-as-ptr s)) (unsafe (null-ptr i64))))))

;; ============================================================================
;; 0-Unsafe Savepoint Stack & Multi-DB DML Marks (`sqlite/sql-savepoints.rkt`)
;; ============================================================================

(import-c (mvcc_sp_release_cat [tok : u64]) -> Unit)

(export-c (mvcc_sp_new) -> (Box SqlSavepoints)
  (box-new (sql-savepoints-new)))

(export-c (mvcc_sp_free [sp : (Box SqlSavepoints)]) -> Unit
  (var [s : SqlSavepoints (box-unbox sp)])
  (handle
    (sql-savepoints-pop-from! s 0)
    [(SpReleaseCat tok) (mvcc_sp_release_cat tok)]))

(export-c (mvcc_sp_len [sp : (Ref SqlSavepoints)]) -> i32
  (sql-savepoints-len sp))

(export-c (mvcc_sp_push [sp : (Mut SqlSavepoints)]
                        [name : (Ref (Slice u8 n))] [n : u64]
                        [implicit_tx : bool]) -> Unit
  (sql-savepoints-push! sp name n implicit_tx))

(export-c (mvcc_sp_mark [sp : (Mut SqlSavepoints)] [slot : i32]
                        [tx : (Ref TxState)] [cat_tok : u64]) -> Unit
  (sql-savepoints-mark! sp slot tx cat_tok))

(export-c (mvcc_sp_find [sp : (Ref SqlSavepoints)]
                        [name : (Ref (Slice u8 n))] [n : u64]) -> i32
  (sql-savepoints-find sp name n))

(export-c (mvcc_sp_is_implicit [sp : (Ref SqlSavepoints)] [idx : i32]) -> bool
  (sql-savepoints-is-implicit? sp idx))

(export-c (mvcc_sp_pop_from [sp : (Mut SqlSavepoints)] [from_idx : i32]) -> Unit
  (handle
    (sql-savepoints-pop-from! sp from_idx)
    [(SpReleaseCat tok) (mvcc_sp_release_cat tok)]))

(export-c (mvcc_sp_rollback_slot [sp : (Ref SqlSavepoints)] [idx : i32] [slot : i32]
                                 [eng : (Ref DbEngine)] [tx : (Mut TxState)]) -> u64
  (sql-savepoints-rollback-slot! sp idx slot eng tx))

(export-c (mvcc_stmt_marks_new) -> (Box SqlStmtMarks)
  (box-new (sql-stmt-marks-new)))

(export-c (mvcc_stmt_marks_free [sm : (Box SqlStmtMarks)]) -> Unit
  (ignore sm))

(export-c (mvcc_stmt_marks_clear [sm : (Mut SqlStmtMarks)]) -> Unit
  (sql-stmt-marks-clear! sm))

(export-c (mvcc_stmt_marks_capture [sm : (Mut SqlStmtMarks)] [slot : i32]
                                   [tx : (Ref TxState)]) -> Unit
  (sql-stmt-marks-capture! sm slot tx))

(export-c (mvcc_stmt_marks_rollback [sm : (Ref SqlStmtMarks)] [slot : i32]
                                    [tx : (Mut TxState)]) -> Unit
  (sql-stmt-marks-rollback! sm slot tx))

;; ============================================================================
;; Cooperative Per-Thread Worker & Async Fiber Scheduler (`sqlite/sql-worker.rkt`)
;; ============================================================================

(export-c (mvcc_worker_create [yield_quantum : u32]) -> (Ptr u8)
  (unsafe (ptr-cast u8 (sql-worker-create yield_quantum))))

(export-c (mvcc_worker_create_async [yield_quantum : u32] [fiber_stack_bytes : u64]) -> (Ptr u8)
  (unsafe (ptr-cast u8 (sql-worker-create-async yield_quantum fiber_stack_bytes))))

(export-c (mvcc_worker_set_wake_cb [worker : (Ptr u8)]
                                   [cb : (CFn ((Ptr u8)) -> Unit)]
                                   [user_data : (Ptr u8)]) -> Unit
  (sql-worker-set-wake-cb! (unsafe (ptr-cast SqlWorker worker)) cb user_data))

(export-c (mvcc_worker_destroy [worker : (Ptr u8)]) -> Unit
  (sql-worker-destroy! (unsafe (ptr-cast SqlWorker worker))))

(export-c (mvcc_worker_tick [worker : (Ptr u8)]) -> i32
  (sql-worker-tick! (unsafe (ptr-cast SqlWorker worker))))

(export-c (mvcc_worker_run [worker : (Ptr u8)] [max_ticks : u32]) -> i32
  (sql-worker-run! (unsafe (ptr-cast SqlWorker worker)) max_ticks))

(export-c (mvcc_worker_yield_count [worker : (Ptr u8)]) -> u64
  (sql-worker-yield-count (unsafe (ptr-cast SqlWorker worker))))

(export-c (mvcc_worker_poll [worker : (Ptr u8)] [timeout_ms : i32]) -> i32
  (sql-worker-poll! (unsafe (ptr-cast SqlWorker worker)) timeout_ms))

(export-c (mvcc_worker_next_ready [worker : (Ptr u8)]) -> (Ptr u8)
  (unsafe (ptr-cast u8 (sql-worker-next-ready! (unsafe (ptr-cast SqlWorker worker))))))

(export-c (mvcc_worker_wait_count [worker : (Ptr u8)]) -> u64
  (sql-worker-wait-count (unsafe (ptr-cast SqlWorker worker))))

(export-c (mvcc_worker_ready_count [worker : (Ptr u8)]) -> u64
  (sql-worker-ready-count (unsafe (ptr-cast SqlWorker worker))))

(export-c (mvcc_worker_io_wait_count [worker : (Ptr u8)]) -> u64
  (sql-worker-io-wait-count (unsafe (ptr-cast SqlWorker worker))))

(export-c (mvcc_worker_run_yield_vdbe [worker : (Ptr u8)] [iterations : u64]
                                      [out_yields : (Ptr u64)]) -> i64
  (sql-worker-run-yield-vdbe! (unsafe (ptr-cast SqlWorker worker)) iterations out_yields vdbe-yield-sum-1-to-n))

(export-c (mvcc_wstmt_new [ps : (Ptr u8)] [worker : (Ptr u8)]
                          [is_object : bool]) -> (Ptr u8)
  (unsafe (ptr-cast u8 (sql-wstmt-new ps (unsafe (ptr-cast SqlWorker worker)) is_object))))

(export-c (mvcc_wstmt_bind_null [stmt : (Ptr u8)] [idx : i32]) -> i32
  (sql-wstmt-bind-null (unsafe (ptr-cast SqlWorkerStmt stmt)) idx))

(export-c (mvcc_wstmt_bind_int64 [stmt : (Ptr u8)] [idx : i32] [val : i64]) -> i32
  (sql-wstmt-bind-int64 (unsafe (ptr-cast SqlWorkerStmt stmt)) idx val))

(export-c (mvcc_wstmt_bind_double [stmt : (Ptr u8)] [idx : i32] [val : f64]) -> i32
  (sql-wstmt-bind-double (unsafe (ptr-cast SqlWorkerStmt stmt)) idx val))

(export-c (mvcc_wstmt_bind_text [stmt : (Ptr u8)] [idx : i32]
                                [val : (Ptr u8)] [n_bytes : i32]) -> i32
  (sql-wstmt-bind-text (unsafe (ptr-cast SqlWorkerStmt stmt)) idx val n_bytes))

(export-c (mvcc_wstmt_bind_blob [stmt : (Ptr u8)] [idx : i32]
                                [val : (Ptr u8)] [n_bytes : i32]) -> i32
  (sql-wstmt-bind-blob (unsafe (ptr-cast SqlWorkerStmt stmt)) idx val n_bytes))

(export-c (mvcc_wstmt_bind_bool [stmt : (Ptr u8)] [idx : i32] [val : i32]) -> i32
  (sql-wstmt-bind-bool (unsafe (ptr-cast SqlWorkerStmt stmt)) idx val))

(export-c (mvcc_wstmt_bind_uuid [stmt : (Ptr u8)] [idx : i32] [uuid16 : (Ptr u8)]) -> i32
  (sql-wstmt-bind-uuid (unsafe (ptr-cast SqlWorkerStmt stmt)) idx uuid16))

(export-c (mvcc_wstmt_bind_json [stmt : (Ptr u8)] [idx : i32]
                                [json : (Ptr u8)] [n_bytes : i32]) -> i32
  (sql-wstmt-bind-json (unsafe (ptr-cast SqlWorkerStmt stmt)) idx json n_bytes))

(export-c (mvcc_wstmt_bind_array_json [stmt : (Ptr u8)] [idx : i32]
                                      [json : (Ptr u8)] [n_bytes : i32]) -> i32
  (sql-wstmt-bind-array-json (unsafe (ptr-cast SqlWorkerStmt stmt)) idx json n_bytes))

(export-c (mvcc_wstmt_step [stmt : (Ptr u8)]) -> i32
  (sql-wstmt-step! (unsafe (ptr-cast SqlWorkerStmt stmt))))

(export-c (mvcc_wstmt_step_blocking [stmt : (Ptr u8)]) -> i32
  (sql-wstmt-step-blocking! (unsafe (ptr-cast SqlWorkerStmt stmt))))

(export-c (mvcc_wstmt_reset [stmt : (Ptr u8)]) -> i32
  (sql-wstmt-reset! (unsafe (ptr-cast SqlWorkerStmt stmt))))

(export-c (mvcc_wstmt_finalize [stmt : (Ptr u8)]) -> i32
  (sql-wstmt-finalize! (unsafe (ptr-cast SqlWorkerStmt stmt))))

(export-c (mvcc_wstmt_column_count [stmt : (Ptr u8)]) -> i32
  (sql-wstmt-column-count (unsafe (ptr-cast SqlWorkerStmt stmt))))

(export-c (mvcc_wstmt_column_name [stmt : (Ptr u8)] [col : i32]) -> (Ptr u8)
  (sql-wstmt-column-name (unsafe (ptr-cast SqlWorkerStmt stmt)) col))

(export-c (mvcc_wstmt_column_type [stmt : (Ptr u8)] [col : i32]) -> i32
  (sql-wstmt-column-type (unsafe (ptr-cast SqlWorkerStmt stmt)) col))

(export-c (mvcc_wstmt_column_subtype [stmt : (Ptr u8)] [col : i32]) -> u32
  (sql-wstmt-column-subtype (unsafe (ptr-cast SqlWorkerStmt stmt)) col))

(export-c (mvcc_wstmt_column_bool [stmt : (Ptr u8)] [col : i32]) -> i32
  (sql-wstmt-column-bool (unsafe (ptr-cast SqlWorkerStmt stmt)) col))

(export-c (mvcc_wstmt_column_uuid [stmt : (Ptr u8)] [col : i32] [out16 : (Ptr u8)]) -> i32
  (sql-wstmt-column-uuid (unsafe (ptr-cast SqlWorkerStmt stmt)) col out16))

(export-c (mvcc_wstmt_column_int64 [stmt : (Ptr u8)] [col : i32]) -> i64
  (sql-wstmt-column-int64 (unsafe (ptr-cast SqlWorkerStmt stmt)) col))

(export-c (mvcc_wstmt_column_double [stmt : (Ptr u8)] [col : i32]) -> f64
  (sql-wstmt-column-double (unsafe (ptr-cast SqlWorkerStmt stmt)) col))

(export-c (mvcc_wstmt_column_text [stmt : (Ptr u8)] [col : i32]) -> (Ptr u8)
  (sql-wstmt-column-text (unsafe (ptr-cast SqlWorkerStmt stmt)) col))

(export-c (mvcc_wstmt_column_blob [stmt : (Ptr u8)] [col : i32]) -> (Ptr u8)
  (sql-wstmt-column-blob (unsafe (ptr-cast SqlWorkerStmt stmt)) col))

(export-c (mvcc_wstmt_column_bytes [stmt : (Ptr u8)] [col : i32]) -> i32
  (sql-wstmt-column-bytes (unsafe (ptr-cast SqlWorkerStmt stmt)) col))

(export-c (mvcc_wstmt_column_text_span [stmt : (Ptr u8)] [col : i32]
                                       [out_ptr : (Ptr (Ptr u8))] [out_len : (Ptr u64)]) -> i32
  (sql-wstmt-column-text-span (unsafe (ptr-cast SqlWorkerStmt stmt)) col out_ptr out_len))

;; ============================================================================
;; Expression Equivalence, sqlite_master Materialization & Column Origin Meta
;; ============================================================================

(export-c (mvcc_expr_same_group_ref [a : (Ptr SqlExpr)] [b : (Ptr SqlExpr)]) -> bool
  (unsafe
    (when (or (ptr-null? a) (ptr-null? b)) (return #f))
    (when (= (ptr-to-int a) (ptr-to-int b)) (return #t))
    (let ([sa (slice-from-raw-parts a 1)] [sb (slice-from-raw-parts b 1)])
      (let-view ([ea (slice-at sa 0)] [eb (slice-at sb 0)])
        (sql-expr-same-group-ref? ea eb)))))

(export-c (mvcc_expr_struct_eq [a : (Ptr SqlExpr)] [b : (Ptr SqlExpr)]) -> bool
  (unsafe
    (when (or (ptr-null? a) (ptr-null? b)) (return #f))
    (when (= (ptr-to-int a) (ptr-to-int b)) (return #t))
    (let ([sa (slice-from-raw-parts a 1)] [sb (slice-from-raw-parts b 1)])
      (let-view ([ea (slice-at sa 0)] [eb (slice-at sb 0)])
        (sql-expr-struct-eq? ea eb)))))

(export-c (mvcc_master_init_cols [cols : (Mut SqlResultColumns)]
                                 [alias : (Ref (Slice u8 al))] [al : u64] [has_alias : bool]
                                 [add_hidden_rowid : bool]) -> Unit
  (sql-master-init-cols! cols alias al has_alias add_hidden_rowid))

(export-c (mvcc_master_push_table [rows : (Mut SqlResultRows)]
                                  [tm : (Ref SqlTable)] [table_id : i32] [slot_idx : i32]
                                  [add_hidden_rowid : bool]) -> Unit
  (sql-master-push-table! rows tm table_id slot_idx add_hidden_rowid))

(export-c (mvcc_master_push_schema_objs [rows : (Mut SqlResultRows)]
                                        [indexes : (Ref SqlIndexes)]
                                        [triggers : (Ref SqlDefinitions)]
                                        [views : (Ref SqlDefinitions)]
                                        [add_hidden_rowid : bool]) -> Unit
  (sql-master-push-schema-objs! rows indexes triggers views add_hidden_rowid))

(import-c (mvcc_meta_resolve_obj [db : (Ptr u8)]
                                 [schema : (Ptr u8)] [name : (Ptr u8)]
                                 [want_views : bool]
                                 [out_kind : (Mut i32)]
                                 [out_db : (Mut (Ptr u8))]) -> u64)

(define-fn (cstr-raw-ptr [s : (Ref CString)]) -> (Ptr u8) #:inline always
  (if (cstring-null? s)
      (unsafe (null-ptr u8))
      (let-view ([(xs _n) (cstring-view s)]) (unsafe (slice-as-ptr xs)))))

(define-fn (copy-cstr-ptr-to-bytes! [p : (Ptr u8)] [dst : (Mut Bytes)]) -> Unit
  (bytes-clear! dst)
  (unsafe
    (when (ptr-null? p) (return))
    (loop ([i : u64 0])
      (when (< i 256)
        (let ([b (ptr-read (ptr-add p i))])
          (when (!= b 0)
            (bytes-push! dst b)
            (recur (+! i 1))))))))

(export-c (mvcc_stmt_resolve_col_meta [db : (Ptr u8)] [st : (Ref SqlStatement)]
                                      [out : (Mut SqlStmtMeta)]) -> Unit
  (handle
    (sql-stmt-resolve-col-meta! st out)
    [(MetaResolve schema name want-views out-kind out-db)
     (var [dbp : (Ptr u8) (unsafe (null-ptr u8))])
     (let ([tok (mvcc_meta_resolve_obj db (cstr-raw-ptr schema) (cstr-raw-ptr name)
                                       want-views out-kind dbp)])
       (copy-cstr-ptr-to-bytes! dbp out-db)
       tok)]
    [(MetaPushTableStar tok dbn meta)
     (unsafe
       (let ([p (int-to-ptr SqlTable tok)])
         (when (not (ptr-null? p))
           (let ([s (slice-from-raw-parts p 1)])
             (let-view ([tm (slice-at s 0)])
               (sql-meta-push-table-star! tm dbn meta))))))]
    [(MetaLookupTableCol tok col dbn out-name meta)
     (unsafe
       (let ([p (int-to-ptr SqlTable tok)])
         (if (ptr-null? p)
             #f
             (let ([s (slice-from-raw-parts p 1)])
               (let-view ([tm (slice-at s 0)])
                 (sql-meta-push-table-col! tm col dbn out-name meta))))))]
    [(MetaExpandView tok out-sql out-cols)
     (unsafe
       (let ([p (int-to-ptr SqlDefinition tok)])
         (when (not (ptr-null? p))
           (let ([s (slice-from-raw-parts p 1)])
             (let-view ([vm (slice-at s 0)])
               (with-view ([bsql vm -> body-sql] [vcols vm -> columns])
                 (let-view ([(bs bn) (bytes-slice bsql)])
                   (when (> bn 1)
                     (let-view ([bs0 (sub-slice bs 0 (- bn 1))])
                       (bytes-append-slice! out-sql bs0 (- bn 1)))))
                 (let-view ([(cs cn) (vec-slice vcols)])
                   (for-index ([k cn])
                     (let-view ([cb (slice-at cs k)])
                       (let-view ([(cbs cbn) (bytes-slice cb)])
                         (if (> cbn 0)
                             (let-view ([cbs0 (sub-slice cbs 0 (- cbn 1))])
                               (vec-push! out-cols (cstring-copy cbs0 (- cbn 1))))
                             (vec-push! out-cols (cstring-null)))))))))))))]))


;; ============================================================================
;; Wave 5: AST Correlation Walkers & 0-Unsafe AST Expression Evaluator
;; ============================================================================

(export-c (mvcc_expr_only_refs_table [e : (Ptr SqlExpr)] [tm : (Ref SqlTable)]
                                     [lbl : (Ref CString)] [single_from : bool]) -> bool
  (unsafe
    (when (ptr-null? e) (return #t))
    (let ([s (slice-from-raw-parts e 1)])
      (let-view ([ex (slice-at s 0)])
        (sql-expr-only-refs-table? ex tm lbl single_from)))))

(import-c (mvcc_corr_resolve_from [env : (Ptr u8)] [name : (Ptr u8)]) -> u64)
(import-c (mvcc_hoist_get_cache [env : (Ptr u8)] [out_allow : (Mut bool)]
                                [out_colls : (Mut (Ptr SqlCollations))])
          -> (Ptr (SqlExecCache NativeExprBinding)))
(import-c (mvcc_hoist_exec_subq [env : (Ptr u8)] [sc : (Ptr u8)] [subq : (Ref SqlSelect)] [esl : i32]
                                [out_cols : (Mut SqlResultColumns)]
                                [out_rows : (Mut SqlResultRows)]) -> i32)

(define-fn (bridge-corr-has-col [tok : u64] [col : (Ref CString)]) -> bool
  (unsafe
    (let ([p (int-to-ptr SqlTable tok)])
      (if (or (ptr-null? p) (cstring-null? col))
          #f
          (let ([ts (slice-from-raw-parts p 1)])
            (let-view ([tm (slice-at ts 0)] [(cs cn) (cstring-view col)])
              (>= (sql-table-column tm cs cn) 0)))))))

(define-fn (bridge-select-is-correlated? [env : (Ptr u8)] [sq : (Ref SqlSelect)]) -> bool
  (handle
    (sql-select-is-correlated? sq)
    [(CorrResolveFrom name) (mvcc_corr_resolve_from env (cstr-raw-ptr name))]
    [(CorrTableHasCol tok col) (bridge-corr-has-col tok col)]))

(define-fn (bridge-set-subq-aff! [e : (Ref SqlExpr)] [aff : u8]) -> Unit
  (unsafe
    (let ([es (slice-from-raw-parts (ref-as-ptr e) 1)])
      (let-view #:mut ([me (slice-at es 0)])
        (set-field! me subq-affinity aff)))))

(define-fn (bridge-cache-scalar-has [cp : (Ptr (SqlExecCache NativeExprBinding))] [key : u64]) -> bool
  (if (unsafe (ptr-null? cp)) #f
      (unsafe (let ([cs (slice-from-raw-parts cp 1)])
                (let-view ([c (slice-at cs 0)]) (sql-hoist-scalar-has? c key))))))

(define-fn (bridge-cache-scalar-put! [cp : (Ptr (SqlExecCache NativeExprBinding))]
                                     [key : u64] [cell : (Ref SqlResultCell)]) -> Unit
  (when (not (unsafe (ptr-null? cp)))
    (unsafe (let ([cs (slice-from-raw-parts cp 1)])
              (let-view #:mut ([c (slice-at cs 0)])
                (sql-hoist-scalar-put! c key (sql-cell-clone cell)))))))

(define-fn (bridge-cache-in-has [cp : (Ptr (SqlExecCache NativeExprBinding))] [key : u64]) -> bool
  (if (unsafe (ptr-null? cp)) #f
      (unsafe (let ([cs (slice-from-raw-parts cp 1)])
                (let-view ([c (slice-at cs 0)]) (sql-hoist-in-has? c key))))))

(define-fn (bridge-cache-in-put-rows! [cp : (Ptr (SqlExecCache NativeExprBinding))]
                                      [key : u64] [aff : u8] [coll : u8] [cs : i32]
                                      [aff-b : u8] [eff-coll : u8] [rows : (Ref SqlResultRows)]) -> Unit
  (when (not (unsafe (ptr-null? cp)))
    (unsafe (let ([csl (slice-from-raw-parts cp 1)])
              (let-view #:mut ([c (slice-at csl 0)])
                (handle (sql-hoist-in-from-rows! c key aff coll cs aff-b eff-coll rows)
                  [(SqlCollate a ao an b bo bn cl) (custom-collate a ao an b bo bn cl)]))))))

(define-fn (bridge-cache-exists-find [cp : (Ptr (SqlExecCache NativeExprBinding))] [key : u64]) -> i32
  (if (unsafe (ptr-null? cp)) -1
      (unsafe (let ([cs (slice-from-raw-parts cp 1)])
                (let-view ([c (slice-at cs 0)]) (sql-hoist-exists-find c key))))))

(define-fn (bridge-cache-exists-put! [cp : (Ptr (SqlExecCache NativeExprBinding))]
                                     [key : u64] [has : bool]) -> Unit
  (when (not (unsafe (ptr-null? cp)))
    (unsafe (let ([cs (slice-from-raw-parts cp 1)])
              (let-view #:mut ([c (slice-at cs 0)]) (sql-hoist-exists-put! c key has))))))

(define-fn (bridge-hoist-eval-scalar! [env : (Ptr u8)]
                                      [cp : (Ptr (SqlExecCache NativeExprBinding))]
                                      [allow : bool] [e : (Ref SqlExpr)]) -> bool
  (let ([null-sc (unsafe (null-ptr u8))])
    (handle
      (sql-hoist-eval-scalar! allow e)
      [(HoistExprKey xe) (unsafe (ptr-to-int (ref-as-ptr xe)))]
      [(HoistExecSubq sq esl oc orw) (mvcc_hoist_exec_subq env null-sc sq esl oc orw)]
      [(HoistSetSubqAff xe aff) (bridge-set-subq-aff! xe aff)]
      [(HoistSetError code msg n)
       (mvcc_ev_error env code (if (> n 0) (unsafe (slice-as-ptr msg)) (unsafe (null-ptr u8))) n #f)]
      [(HoistScalarHas k) (bridge-cache-scalar-has cp k)]
      [(HoistScalarPut k cell) (bridge-cache-scalar-put! cp k cell)]
      [(CorrResolveFrom name) (mvcc_corr_resolve_from env (cstr-raw-ptr name))]
      [(CorrTableHasCol tok col) (bridge-corr-has-col tok col)])))

(define-fn (bridge-hoist-eval-in-set! [env : (Ptr u8)]
                                      [cp : (Ptr (SqlExecCache NativeExprBinding))]
                                      [allow : bool] [e : (Ref SqlExpr)]
                                      [aff : u8] [coll : u8] [cs : i32]) -> bool
  (let ([null-sc (unsafe (null-ptr u8))])
    (handle
      (sql-hoist-eval-in-set! allow e aff coll cs)
      [(HoistExprKey xe) (unsafe (ptr-to-int (ref-as-ptr xe)))]
      [(HoistExecSubq sq esl oc orw) (mvcc_hoist_exec_subq env null-sc sq esl oc orw)]
      [(HoistSetError code msg n)
       (mvcc_ev_error env code (if (> n 0) (unsafe (slice-as-ptr msg)) (unsafe (null-ptr u8))) n #f)]
      [(HoistInHas k) (bridge-cache-in-has cp k)]
      [(HoistInPutRows k a cl cstr ab ecl rs) (bridge-cache-in-put-rows! cp k a cl cstr ab ecl rs)]
      [(CorrResolveFrom name) (mvcc_corr_resolve_from env (cstr-raw-ptr name))]
      [(CorrTableHasCol tok col) (bridge-corr-has-col tok col)])))

(define-fn (bridge-hoist-eval-exists! [env : (Ptr u8)]
                                      [cp : (Ptr (SqlExecCache NativeExprBinding))]
                                      [allow : bool] [e : (Ref SqlExpr)]) -> i32
  (let ([null-sc (unsafe (null-ptr u8))])
    (handle
      (sql-hoist-eval-exists! allow e)
      [(HoistExprKey xe) (unsafe (ptr-to-int (ref-as-ptr xe)))]
      [(HoistExecSubq sq esl oc orw) (mvcc_hoist_exec_subq env null-sc sq esl oc orw)]
      [(HoistSetError code msg n)
       (mvcc_ev_error env code (if (> n 0) (unsafe (slice-as-ptr msg)) (unsafe (null-ptr u8))) n #f)]
      [(HoistExistsFind k) (bridge-cache-exists-find cp k)]
      [(HoistExistsPut k has) (bridge-cache-exists-put! cp k has)]
      [(CorrResolveFrom name) (mvcc_corr_resolve_from env (cstr-raw-ptr name))]
      [(CorrTableHasCol tok col) (bridge-corr-has-col tok col)])))

(define-fn (bridge-pre-hoist-where-cols! [env : (Ptr u8)] [outer_sc : (Ptr u8)]
                                         [where : (Ref SqlExpr)]
                                         [cols : (Ref SqlResultColumns)]
                                         [has_rowid : bool]) -> i32
  (var [allow : bool #f])
  (var [colls_p : (Ptr SqlCollations) (unsafe (null-ptr SqlCollations))])
  (let ([cp (mvcc_hoist_get_cache env allow colls_p)]
        [null-sc (unsafe (null-ptr u8))]
        [def-cl (sql-collations)])
    (when (and allow (not (unsafe (ptr-null? cp))))
      (unsafe
        (let-view ([colls (raw-or-default-ref #:types (SqlCollations) colls_p def-cl)])
          (handle
            (sql-pre-hoist-where! #t colls #t where)
            [(HoistExprKey xe) (ptr-to-int (ref-as-ptr xe))]
            [(HoistExecSubq sq esl oc orw) (mvcc_hoist_exec_subq env null-sc sq esl oc orw)]
            [(HoistSetSubqAff xe aff) (bridge-set-subq-aff! xe aff)]
            [(HoistSetError code msg n)
             (mvcc_ev_error env code (if (> n 0) (slice-as-ptr msg) (null-ptr u8)) n #f)]
            [(HoistGetErr) (mvcc_sel_cb_get_err env)]
            [(HoistScalarHas k) (bridge-cache-scalar-has cp k)]
            [(HoistScalarPut k cell) (bridge-cache-scalar-put! cp k cell)]
            [(HoistInHas k) (bridge-cache-in-has cp k)]
            [(HoistInPutRows k a cl cstr ab ecl rs) (bridge-cache-in-put-rows! cp k a cl cstr ab ecl rs)]
            [(HoistExistsFind k) (bridge-cache-exists-find cp k)]
            [(HoistExistsPut k has) (bridge-cache-exists-put! cp k has)]
            [(CorrResolveFrom name) (mvcc_corr_resolve_from env (cstr-raw-ptr name))]
            [(CorrTableHasCol tok col) (bridge-corr-has-col tok col)]
            [(ScopeColBind ce out-aff out-coll)
             (let ([hit (let-view ([(cs cn) (boxed-slice-view (field cols values))])
                          (sql-scope-find-col cs cn has_rowid (field ce tbl) (field ce col)))])
               (cond
                 [(> (field hit status) 0)
                  (mut-set! out-aff (field hit affinity))
                  (mut-set! out-coll (field hit collation))
                  #t]
                 [(< (field hit status) 0) #f]
                 [(not (ptr-null? outer_sc))
                  (mvcc_scope_bind_col outer_sc ce out-aff out-coll)]
                 [else #f]))]))))
    (mvcc_sel_cb_get_err env)))

(export-c (mvcc_pre_hoist_where [env : (Ptr u8)] [meta_sc : (Ptr u8)]
                                [cp : (Ptr (SqlExecCache NativeExprBinding))]
                                [colls_p : (Ptr SqlCollations)]
                                [e : (Ref SqlExpr)]) -> Unit
  (let ([null-sc (unsafe (null-ptr u8))]
        [def-cl (sql-collations)]
        [has-sc (not (unsafe (ptr-null? meta_sc)))])
    (let-view ([colls (raw-or-default-ref #:types (SqlCollations) colls_p def-cl)])
      (handle
        (sql-pre-hoist-where! #t colls has-sc e)
        [(HoistExprKey xe) (unsafe (ptr-to-int (ref-as-ptr xe)))]
        [(HoistExecSubq sq esl oc orw) (mvcc_hoist_exec_subq env null-sc sq esl oc orw)]
        [(HoistSetSubqAff xe aff) (bridge-set-subq-aff! xe aff)]
        [(HoistSetError code msg n)
         (mvcc_ev_error env code (if (> n 0) (unsafe (slice-as-ptr msg)) (unsafe (null-ptr u8))) n #f)]
        [(HoistGetErr) (mvcc_sel_cb_get_err env)]
        [(HoistScalarHas k) (bridge-cache-scalar-has cp k)]
        [(HoistScalarPut k cell) (bridge-cache-scalar-put! cp k cell)]
        [(HoistInHas k) (bridge-cache-in-has cp k)]
        [(HoistInPutRows k a cl cstr ab ecl rs) (bridge-cache-in-put-rows! cp k a cl cstr ab ecl rs)]
        [(HoistExistsFind k) (bridge-cache-exists-find cp k)]
        [(HoistExistsPut k has) (bridge-cache-exists-put! cp k has)]
        [(CorrResolveFrom name) (mvcc_corr_resolve_from env (cstr-raw-ptr name))]
        [(CorrTableHasCol tok col) (bridge-corr-has-col tok col)]
        [(ScopeColBind ce out-aff out-coll) (mvcc_scope_bind_col meta_sc ce out-aff out-coll)]))))

(import-c (mvcc_ev_col [sc : (Ptr u8)] [e : (Ref SqlExpr)] [out : (Mut SqlResultCell)]) -> i32)
(import-c (mvcc_ev_agg_win [env : (Ptr u8)] [e : (Ref SqlExpr)] [out : (Mut SqlResultCell)]) -> bool)
(import-c (mvcc_ev_cb_subq_depth [env : (Ptr u8)] [depth : i32]) -> i32)
(import-c (mvcc_ev_subq_lhs [env : (Ptr u8)] [sc : (Ptr u8)] [e : (Ref SqlExpr)]
                            [out_cell : (Mut SqlResultCell)] [out_aff : (Mut u8)]
                            [out_coll : (Mut u8)] [out_cs : (Mut i32)]) -> i32)
(import-c (mvcc_ev_exists_fast [env : (Ptr u8)] [sc : (Ptr u8)] [e : (Ref SqlExpr)]
                               [out_found : (Mut i32)]) -> i32)
(import-c (mvcc_ev_special [env : (Ptr u8)] [sc : (Ptr u8)] [e : (Ref SqlExpr)]
                           [args : (Ptr SqlResultCell)] [argc : u64]
                           [depth : i32] [out : (Mut SqlResultCell)]) -> i32)
(import-c (mvcc_ev_special2 [env : (Ptr u8)] [sc : (Ptr u8)] [e : (Ref SqlExpr)]
                            [a0 : (Ref SqlResultCell)] [a1 : (Ref SqlResultCell)]
                            [depth : i32] [out : (Mut SqlResultCell)]) -> i32)
(import-c (mvcc_ev_error [env : (Ptr u8)] [code : i32] [msg : (Ptr u8)] [n : u64]
                         [rollback : bool]) -> Unit)

(define-fn (bridge-eval-subq! [env : (Ptr u8)] [sc : (Ptr u8)] [e : (Ref SqlExpr)]
                              [depth : i32] [out : (Mut SqlResultCell)]) -> bool
  (let ([saved-depth (mvcc_ev_cb_subq_depth env depth)])
    (let ([ok
           (handle
             (sql-eval-subq! e out)
             [(SelSetError code msg n)
              (mvcc_ev_error env code (if (> n 0) (unsafe (slice-as-ptr msg)) (unsafe (null-ptr u8))) n #f)]
             [(EvSubqEvalLhs xe olhs oaff ocoll ocs)
              (mvcc_ev_subq_lhs env sc xe olhs oaff ocoll ocs)]
             [(EvSubqInCache xe aff coll cs lhs oans)
              (var [allow : bool #f])
              (var [colls_p : (Ptr SqlCollations) (unsafe (null-ptr SqlCollations))])
              (let ([cp (mvcc_hoist_get_cache env allow colls_p)]
                    [key (unsafe (ptr-to-int (ref-as-ptr xe)))])
                (if (unsafe (ptr-null? cp))
                    0
                    (begin
                      (var [ret : i32 0])
                      (when (and allow (not (bridge-cache-in-has cp key)))
                        (ignore (bridge-hoist-eval-in-set! env cp #t xe aff coll cs))
                        (let ([err (mvcc_sel_cb_get_err env)])
                          (when (!= err 0) (set! ret (- 0 err)))))
                      (if (= ret 0)
                          (unsafe
                            (let ([csl (slice-from-raw-parts cp 1)])
                              (let-view #:mut ([cache (slice-at csl 0)])
                                (if (handle (sql-hoist-in-test! cache key aff coll cs (field xe negated) lhs oans)
                                      [(SqlCollate a ao an b bo bn cl) (custom-collate a ao an b bo bn cl)])
                                    1 0))))
                          ret))))]
             [(EvSubqExecSelect xe es ocols orows)
              (let-view ([(sqs sn) (optional-box-view (field xe subq))])
                (if (> sn 0)
                    (let-view ([sq (slice-at sqs 0)])
                      (mvcc_hoist_exec_subq env sc sq es ocols orows))
                    1))]
             [(EvSubqExistsProbe xe ohas)
              (var [allow : bool #f])
              (var [colls_p : (Ptr SqlCollations) (unsafe (null-ptr SqlCollations))])
              (let ([cp (mvcc_hoist_get_cache env allow colls_p)]
                    [key (unsafe (ptr-to-int (ref-as-ptr xe)))])
                (let ([he (bridge-cache-exists-find cp key)])
                  (if (>= he 0)
                      (begin (mut-set! ohas he) 1)
                      (begin
                        (var [ff : i32 0])
                        (let ([fr (mvcc_ev_exists_fast env sc xe ff)])
                          (cond
                            [(> fr 0)
                             (let ([err (mvcc_sel_cb_get_err env)])
                               (if (!= err 0) (- 0 err) (begin (mut-set! ohas ff) 1)))]
                            [(and (= fr 0) allow (not (unsafe (ptr-null? cp))))
                             (let ([he2 (bridge-hoist-eval-exists! env cp #t xe)]
                                   [err (mvcc_sel_cb_get_err env)])
                               (cond
                                 [(!= err 0) (- 0 err)]
                                 [(>= he2 0) (mut-set! ohas he2) 1]
                                 [else 0]))]
                            [else 0]))))))]
             [(EvSubqScalarHoist xe oval)
              (var [allow : bool #f])
              (var [colls_p : (Ptr SqlCollations) (unsafe (null-ptr SqlCollations))])
              (let ([cp (mvcc_hoist_get_cache env allow colls_p)]
                    [key (unsafe (ptr-to-int (ref-as-ptr xe)))])
                (if (unsafe (ptr-null? cp))
                    0
                    (let ([hit1 (unsafe
                                  (let ([csl (slice-from-raw-parts cp 1)])
                                    (let-view ([cache (slice-at csl 0)])
                                      (handle
                                        (let-view ([v (sql-hoist-scalar-at cache key)])
                                          (mut-set! oval (sql-cell-clone v))
                                          #t)
                                        [(CacheMiss) #f]))))])
                      (if hit1
                          1
                          (if allow
                              (let ([ok-h (bridge-hoist-eval-scalar! env cp #t xe)])
                                (if ok-h
                                    (unsafe
                                      (let ([csl (slice-from-raw-parts cp 1)])
                                        (let-view ([cache (slice-at csl 0)])
                                          (if (handle
                                                (let-view ([v (sql-hoist-scalar-at cache key)])
                                                  (mut-set! oval (sql-cell-clone v))
                                                  #t)
                                                [(CacheMiss) #f])
                                              1 0))))
                                    (let ([err (mvcc_sel_cb_get_err env)])
                                      (if (!= err 0) (- 0 err) 0))))
                              0)))))]
             [(EvSubqSetAff xe aff) (bridge-set-subq-aff! xe aff)]
             [(EvSubqScalarEarlyStop xe)
              (let-view ([(sqs sn) (optional-box-view (field xe subq))])
                (and (> sn 0) (let-view ([sq (slice-at sqs 0)]) (field (field sq facts) early-stop))))]
             [(SqlCollate a ao an b bo bn coll) (custom-collate a ao an b bo bn coll)])])
      (ignore (mvcc_ev_cb_subq_depth env saved-depth))
      ok)))

(define-fn (bridge-benv-udf-mask [benv : (Ref SqlBindEnv)]) -> u64 #:inline always
  (let ([up (field benv udfs)])
    (if (unsafe (ptr-null? up))
        0
        (unsafe
          (let ([s (slice-from-raw-parts up 1)])
            (let-view ([u (slice-at s 0)])
              (sql-functions-builtin-mask u)))))))

(define-fn (bridge-eval-expr-ast-impl! [env : (Ptr u8)] [sc : (Ptr u8)] [e : (Ref SqlExpr)]
                                       [benv : (Ref SqlBindEnv)]
                                       [row0_p : (Ptr SqlResultCell)] [row0_n : u64]
                                       [row1_p : (Ptr SqlResultCell)] [row1_n : u64]
                                       [scope_id : u64] [cols_key : u64]
                                       [rowid0 : i64] [has_rowid0 : bool]
                                       [rowid1 : i64] [has_rowid1 : bool]
                                       [has_agg_win : bool] [try_pure : bool]
                                       [max_len : u64] [depth : i32]
                                       [out : (Mut SqlResultCell)]) -> bool
  #:inline always
  (let ([emp-p (vec-new #:types (SqlResultCell))]
        [udf-mask (bridge-benv-udf-mask benv)])
    (let-view ([(row0 n0) (raw-or-empty-slice #:types (SqlResultCell) row0_p row0_n emp-p)]
               [(row1 n1) (raw-or-empty-slice #:types (SqlResultCell) row1_p row1_n emp-p)]
               [(pars m-par) (raw-or-empty-slice #:types (SqlResultCell) (field benv params) (field benv nparams) emp-p)])
      ;; Zero-effect pure fast path (no `handle`, no collation/enum defaults).
      (when (and try_pure (not has_agg_win))
        (let ([pctx (SqlEvalCtx scope_id cols_key rowid0 rowid1 max_len udf-mask
                                has_rowid0 has_rowid1 #f #f #t)])
          (when (sql-eval-pure-expr! e row0 n0 row1 n1 pars m-par pctx depth out)
            (return #t))))
      (let ([def-c (sql-collations)]
            [def-e (sql-enums-new)]
            [has-enums-ptr (not (unsafe (ptr-null? (field benv enums))))])
        (let-view ([colls (raw-or-default-ref #:types (SqlCollations) (field benv colls) def-c)]
                   [enums (raw-or-default-ref #:types (SqlEnums) (field benv enums) def-e)])
          (let ([ctx (SqlEvalCtx scope_id cols_key rowid0 rowid1 max_len udf-mask
                                 has_rowid0 has_rowid1
                                 (and has-enums-ptr (> (sql-enums-count enums) 0))
                                 has_agg_win #t)])
            (handle
              (sql-eval-expr! e row0 n0 row1 n1 pars m-par colls enums ctx depth out)
              [(ScopeColBind ce out-aff out-coll) (mvcc_scope_bind_col sc ce out-aff out-coll)]
              [(SqlCollateSlices xa na xb nb cl) (mvcc_custom_collate xa na xb nb cl)]
              [(ExtClockMillis) (sqlite_os_unix_millis)]
              [(ExtLocalOffset sec) (sqlite_os_local_offset_seconds sec)]
              [(EvalResolveCol ce cout) (mvcc_ev_col sc ce cout)]
              [(EvalAggOrWin ce cout) (mvcc_ev_agg_win env ce cout)]
              [(EvalSubq ce d cout) (bridge-eval-subq! env sc ce d cout)]
              [(EvalCallSpecial ce args argc d cout)
               (mvcc_ev_special env sc ce
                                (if (> argc 0) (unsafe (slice-as-ptr args)) (unsafe (null-ptr SqlResultCell)))
                                argc d cout)]
              [(EvalCallSpecial2 ce a0 a1 d cout)
               (mvcc_ev_special2 env sc ce a0 a1 d cout)]
              [(EvalSetError code msg mn rb)
               (mvcc_ev_error env code
                              (if (> mn 0) (unsafe (slice-as-ptr msg)) (unsafe (null-ptr u8)))
                              mn rb)])))))))

(export-c (mvcc_eval_expr_ast [env : (Ptr u8)] [sc : (Ptr u8)] [e : (Ref SqlExpr)]
                              [benv : (Ref SqlBindEnv)]
                              [row0_p : (Ptr SqlResultCell)] [row0_n : u64]
                              [row1_p : (Ptr SqlResultCell)] [row1_n : u64]
                              [scope_id : u64] [cols_key : u64]
                              [rowid0 : i64] [has_rowid0 : bool]
                              [rowid1 : i64] [has_rowid1 : bool]
                              [has_agg_win : bool] [max_len : u64] [depth : i32]
                              [out : (Mut SqlResultCell)]) -> bool
  (bridge-eval-expr-ast-impl! env sc e benv row0_p row0_n row1_p row1_n
                              scope_id cols_key rowid0 has_rowid0 rowid1 has_rowid1
                              has_agg_win #t max_len depth out))

(export-c (mvcc_eval_expr_ast_full [env : (Ptr u8)] [sc : (Ptr u8)] [e : (Ref SqlExpr)]
                                   [benv : (Ref SqlBindEnv)]
                                   [row0_p : (Ptr SqlResultCell)] [row0_n : u64]
                                   [row1_p : (Ptr SqlResultCell)] [row1_n : u64]
                                   [scope_id : u64] [cols_key : u64]
                                   [rowid0 : i64] [has_rowid0 : bool]
                                   [rowid1 : i64] [has_rowid1 : bool]
                                   [has_agg_win : bool] [max_len : u64] [depth : i32]
                                   [out : (Mut SqlResultCell)]) -> bool
  (bridge-eval-expr-ast-impl! env sc e benv row0_p row0_n row1_p row1_n
                              scope_id cols_key rowid0 has_rowid0 rowid1 has_rowid1
                              has_agg_win #f max_len depth out))

(export-c (mvcc_eval_where_truthy [env : (Ptr u8)] [sc : (Ptr u8)] [e : (Ref SqlExpr)]
                                  [benv : (Ref SqlBindEnv)]
                                  [row0_p : (Ptr SqlResultCell)] [row0_n : u64]
                                  [row1_p : (Ptr SqlResultCell)] [row1_n : u64]
                                  [scope_id : u64] [cols_key : u64]
                                  [rowid0 : i64] [has_rowid0 : bool]
                                  [rowid1 : i64] [has_rowid1 : bool]
                                  [has_agg_win : bool] [max_len : u64] [depth : i32]) -> i32
  (let ([emp-p (vec-new #:types (SqlResultCell))]
        [udf-mask (bridge-benv-udf-mask benv)])
    (let-view ([(row0 n0) (raw-or-empty-slice #:types (SqlResultCell) row0_p row0_n emp-p)]
               [(row1 n1) (raw-or-empty-slice #:types (SqlResultCell) row1_p row1_n emp-p)]
               [(pars m-par) (raw-or-empty-slice #:types (SqlResultCell) (field benv params) (field benv nparams) emp-p)])
      ;; Zero-effect pure fast path (no `handle`, no collation/enum defaults).
      (when (not has_agg_win)
        (let ([pctx (SqlEvalCtx scope_id cols_key rowid0 rowid1 max_len udf-mask
                                has_rowid0 has_rowid1 #f #f #t)])
          (let ([pr (sql-eval-pure-where! e row0 n0 row1 n1 pars m-par pctx depth)])
            (when (>= pr 0) (return pr)))))
      (let ([def-c (sql-collations)]
            [def-e (sql-enums-new)]
            [has-enums-ptr (not (unsafe (ptr-null? (field benv enums))))])
        (let-view ([colls (raw-or-default-ref #:types (SqlCollations) (field benv colls) def-c)]
                   [enums (raw-or-default-ref #:types (SqlEnums) (field benv enums) def-e)])
          (let ([ctx (SqlEvalCtx scope_id cols_key rowid0 rowid1 max_len udf-mask
                                 has_rowid0 has_rowid1
                                 (and has-enums-ptr (> (sql-enums-count enums) 0))
                                 has_agg_win #t)])
            (handle
              (sql-eval-where-truthy! e row0 n0 row1 n1 pars m-par colls enums ctx depth)
              [(ScopeColBind ce out-aff out-coll) (mvcc_scope_bind_col sc ce out-aff out-coll)]
              [(SqlCollateSlices xa na xb nb cl) (mvcc_custom_collate xa na xb nb cl)]
              [(ExtClockMillis) (sqlite_os_unix_millis)]
              [(ExtLocalOffset sec) (sqlite_os_local_offset_seconds sec)]
              [(EvalResolveCol ce cout) (mvcc_ev_col sc ce cout)]
              [(EvalAggOrWin ce cout) (mvcc_ev_agg_win env ce cout)]
              [(EvalSubq ce d cout) (bridge-eval-subq! env sc ce d cout)]
              [(EvalCallSpecial ce args argc d cout)
               (mvcc_ev_special env sc ce
                                (if (> argc 0) (unsafe (slice-as-ptr args)) (unsafe (null-ptr SqlResultCell)))
                                argc d cout)]
              [(EvalCallSpecial2 ce a0 a1 d cout)
               (mvcc_ev_special2 env sc ce a0 a1 d cout)]
              [(EvalSetError code msg mn rb)
               (mvcc_ev_error env code
                              (if (> mn 0) (unsafe (slice-as-ptr msg)) (unsafe (null-ptr u8)))
                              mn rb)])))))))

;; ============================================================================
;; Wave 5 Step 3: EXISTS Fast Path, Bitmap Semijoin, and EXPLAIN Orchestration
;; ============================================================================

(define-fn (empty-sql-table) -> SqlTable
  (SqlTable (bytes-empty) (bytes-empty) (bytes-empty)
            (vec-new #:types (SqlField)) (vec-new #:types (SqlCheck)) (vec-new #:types (SqlForeignKey))
            (ast-table-schema-empty) #f #f))

(define-fn (ex-storage-get-row! [tx-p : (Ptr TxState)] [eng : (Ref DbEngine)]
                                [tid : u32] [rid : i64] [out : (Mut Bytes)]) -> i32
  (bytes-clear! out)
  (if (not (unsafe (ptr-null? tx-p)))
      (unsafe
        (let ([ts (slice-from-raw-parts tx-p 1)])
          (let-view #:mut ([tx (slice-at ts 0)])
            (handle
              (let ([src (handle (tx-get-span-source tx tid rid)
                           [(EmitValSpan buf off len)
                            (use-view [(s n) (bytes-slice buf)])
                            (when (and (> len 0) (<= off n) (<= len (- n off)))
                              (use-view [sub (sub-slice s off len)])
                              (bytes-append-slice! out sub len))])])
                (if (> src 0) 1 0))
              [(TableNotFound) -1]))))
      (handle
        (let ([found (handle (db-engine-get-span-fast eng tid rid)
                       [(EmitValSpan buf off len)
                        (use-view [(s n) (bytes-slice buf)])
                        (when (and (> len 0) (<= off n) (<= len (- n off)))
                          (use-view [sub (sub-slice s off len)])
                          (bytes-append-slice! out sub len))])])
          (if found 1 0))
        [(TableNotFound) -1])))

(define-fn (ex-storage-idx-first! [tx-p : (Ptr TxState)] [eng : (Ref DbEngine)]
                                  [iid : u32] [lo : (Ref Bytes)] [hi : (Ref Bytes)]
                                  [out-rid : (Mut i64)]) -> i32
  (if (not (unsafe (ptr-null? tx-p)))
      (unsafe
        (let ([ts (slice-from-raw-parts tx-p 1)])
          (let-view #:mut ([tx (slice-at ts 0)])
            (handle
              (match (tx-idx-first-in-range tx iid lo hi)
                [(KNoEntry) 0]
                [(KSomeEntry rid _k) (mut-set! out-rid rid) 1])
              [(TableNotFound) -1]))))
      (handle
        (match (db-engine-idx-first-in-range-fast eng iid lo hi)
          [(KNoEntry) 0]
          [(KSomeEntry rid _k) (mut-set! out-rid rid) 1])
        [(TableNotFound) -1])))

(define-fn (ex-storage-idx-keys-batch! [tx-p : (Ptr TxState)] [eng : (Ref DbEngine)]
                                       [iid : u32] [lo : (Ref Bytes)] [hi : (Ref Bytes)]
                                       [off : u64] [lim : u64] [out-rids : (Mut (Vec i64))]) -> i64
  (if (not (unsafe (ptr-null? tx-p)))
      (unsafe
        (let ([ts (slice-from-raw-parts tx-p 1)])
          (let-view #:mut ([tx (slice-at ts 0)])
            (handle
              (let ([cnt (handle (tx-idx-scan-keys-offset-span tx iid lo hi off lim #f)
                           [(KEmitKeySpan _kb _ko _kl rowid) (vec-push! out-rids rowid)])])
                (zext i64 cnt))
              [(InvalidScanSpan) -1]
              [(TableNotFound) -1]))))
      (handle
        (let ([cnt (handle (db-engine-idx-scan-keys-offset-span-fast eng iid lo hi off lim #f)
                     [(KEmitKeySpan _kb _ko _kl rowid) (vec-push! out-rids rowid)])])
          (zext i64 cnt))
        [(InvalidScanSpan) -1]
        [(TableNotFound) -1])))

(define-fn (ex-push-span-row! [k : i64] [buf : (Ref Bytes)] [off : u64] [len : u64]
                              [out-rids : (Mut (Vec i64))] [out-vals : (Mut (Vec Bytes))]) -> Unit
  (vec-push! out-rids k)
  (var [b : Bytes (bytes-empty)])
  (use-view [(s n) (bytes-slice buf)])
  (when (and (> len 0) (<= off n) (<= len (- n off)))
    (use-view [sub (sub-slice s off len)])
    (bytes-append-slice! b sub len))
  (vec-push! out-vals b))

(define-fn (ex-storage-idx-scan-rows-offset! [tx-p : (Ptr TxState)] [eng : (Ref DbEngine)]
                                             [without : bool]
                                             [iid : u32] [tid : u32] [lo : (Ref Bytes)] [hi : (Ref Bytes)]
                                             [off : u64] [lim : u64]
                                             [out-rids : (Mut (Vec i64))] [out-vals : (Mut (Vec Bytes))]) -> i64
  (if (not (unsafe (ptr-null? tx-p)))
      (unsafe
        (let ([ts (slice-from-raw-parts tx-p 1)])
          (let-view #:mut ([tx (slice-at ts 0)])
            (if without
                (let ([cid (tx-table-clustered-idx tx tid)])
                  (if (< cid 0)
                      -1
                      (let ([cid-u (zext u32 cid)])
                        (handle
                          (let ([cnt (if (= iid cid-u)
                                         (handle (tx-idx-scan-kv-offset-span tx cid-u lo hi off lim)
                                           [(KEmitKvSpan _kb _ko _kl buf bo bl)
                                            (ex-push-span-row! 0 buf bo bl out-rids out-vals)])
                                         (handle (tx-idx-scan-clustered-rows-offset-span tx iid cid-u lo hi off lim)
                                           [(KEmitKvSpan _kb _ko _kl buf bo bl)
                                            (ex-push-span-row! 0 buf bo bl out-rids out-vals)]))])
                            (zext i64 cnt))
                          [(TableNotFound) -1]))))
                (handle
                  (let ([cnt (handle (tx-idx-scan-rows-offset-span tx iid tid lo hi off lim)
                               [(EmitKvSpan k buf bo bl) (ex-push-span-row! k buf bo bl out-rids out-vals)])])
                    (zext i64 cnt))
                  [(InvalidScanSpan) -1]
                  [(TableNotFound) -1])))))
      (if without
          (let ([cid (db-engine-table-clustered-idx eng tid)])
            (if (< cid 0)
                -1
                (let ([cid-u (zext u32 cid)])
                  (handle
                    (let ([cnt (if (= iid cid-u)
                                   (handle (db-engine-idx-scan-kv-offset-span-fast eng cid-u lo hi off lim)
                                     [(KEmitKvSpan _kb _ko _kl buf bo bl)
                                      (ex-push-span-row! 0 buf bo bl out-rids out-vals)])
                                   (handle (db-engine-idx-scan-clustered-rows-offset-span-fast eng iid cid-u lo hi off lim)
                                     [(KEmitKvSpan _kb _ko _kl buf bo bl)
                                      (ex-push-span-row! 0 buf bo bl out-rids out-vals)]))])
                      (zext i64 cnt))
                    [(TableNotFound) -1]))))
          (handle
            (let ([cnt (handle (db-engine-idx-scan-rows-offset-span-fast eng iid tid lo hi off lim)
                         [(EmitKvSpan k buf bo bl) (ex-push-span-row! k buf bo bl out-rids out-vals)])])
              (zext i64 cnt))
            [(InvalidScanSpan) -1]
            [(TableNotFound) -1]))))

(define-fn (ex-storage-table-scan-offset! [tx-p : (Ptr TxState)] [eng : (Ref DbEngine)]
                                          [without : bool]
                                          [tid : u32] [lo : i64] [hi : i64] [off : u64] [lim : u64]
                                          [out-rids : (Mut (Vec i64))] [out-vals : (Mut (Vec Bytes))]) -> i64
  (if (not (unsafe (ptr-null? tx-p)))
      (unsafe
        (let ([ts (slice-from-raw-parts tx-p 1)])
          (let-view #:mut ([tx (slice-at ts 0)])
            (if without
                (let ([cid (tx-table-clustered-idx tx tid)])
                  (if (< cid 0)
                      -1
                      (handle
                        (let ([cnt (handle (tx-idx-scan-all-kv-offset-span tx (zext u32 cid) off lim)
                                     [(KEmitKvSpan _kb _ko _kl buf bo bl)
                                      (ex-push-span-row! 0 buf bo bl out-rids out-vals)])])
                          (zext i64 cnt))
                        [(TableNotFound) -1])))
                (handle
                  (let ([cnt (handle (tx-table-scan-range-offset-span tx tid lo hi off lim)
                               [(EmitKvSpan k buf bo bl) (ex-push-span-row! k buf bo bl out-rids out-vals)])])
                    (zext i64 cnt))
                  [(InvalidScanSpan) -1]
                  [(TableNotFound) -1])))))
      (if without
          (let ([cid (db-engine-table-clustered-idx eng tid)])
            (if (< cid 0)
                -1
                (handle
                  (let ([cnt (handle (db-engine-idx-scan-all-kv-offset-span-fast eng (zext u32 cid) off lim)
                               [(KEmitKvSpan _kb _ko _kl buf bo bl)
                                (ex-push-span-row! 0 buf bo bl out-rids out-vals)])])
                    (zext i64 cnt))
                  [(TableNotFound) -1])))
          (handle
            (let ([cnt (handle (db-engine-table-scan-range-offset-span-fast eng tid lo hi off lim)
                         [(EmitKvSpan k buf bo bl) (ex-push-span-row! k buf bo bl out-rids out-vals)])])
              (zext i64 cnt))
            [(InvalidScanSpan) -1]
            [(TableNotFound) -1]))))

(import-c (mvcc_ex_alloc_scope_id) -> u64)
(import-c (mvcc_ex_outer_has_col [outer : (Ptr u8)] [tbl : (Ptr u8)] [col : (Ptr u8)]) -> bool)
(import-c (mvcc_ex_index_fanout [env : (Ptr u8)] [slot : i32]) -> f64)
(import-c (mvcc_ex_init_proj_cols [c : (Ptr u8)] [scope_cols : (Ref SqlResultColumns)]
                                  [has_rowid : bool] [out_cols : (Mut SqlResultColumns)]) -> Unit)

(define-fn (bridge-eval-outer-expr [env : (Ptr u8)] [outer : (Ptr u8)] [e : (Ref SqlExpr)]
                                   [out : (Mut SqlResultCell)]) -> bool
  (mvcc_xs_eval_expr env outer (unsafe (null-ptr u8)) 0 0 e 0 #f
                     (unsafe (null-ptr SqlResultCell)) 0 #f out))

(define-fn (bridge-eval-row-expr [env : (Ptr u8)] [outer : (Ptr u8)] [e : (Ref SqlExpr)]
                                 [rid : i64] [hr : bool] [row : (Ref (Slice SqlResultCell nc))] [nc : u64]
                                 [cols : (Ref SqlResultColumns)] [sid : u64]
                                 [wo : bool] [out : (Mut SqlResultCell)]) -> bool
  (let-view ([(cs cn) (boxed-slice-view (field cols values))])
    (let ([cp (if (> cn 0) (unsafe (ptr-cast u8 (slice-as-ptr cs))) (unsafe (null-ptr u8)))]
          [rp (if (> nc 0) (unsafe (slice-as-ptr row)) (unsafe (null-ptr SqlResultCell)))]
          [op (if wo outer (unsafe (null-ptr u8)))])
      (mvcc_xs_eval_expr env op cp 0 (trunc i32 cn) e rid hr rp sid #f out))))

(define-fn (bridge-eval-row-where [env : (Ptr u8)] [outer : (Ptr u8)] [e : (Ref SqlExpr)]
                                  [rid : i64] [hr : bool] [row : (Ref (Slice SqlResultCell nc))] [nc : u64]
                                  [cols : (Ref SqlResultColumns)] [sid : u64] [wo : bool]) -> i32
  (let-view ([(cs cn) (boxed-slice-view (field cols values))])
    (let ([cp (if (> cn 0) (unsafe (ptr-cast u8 (slice-as-ptr cs))) (unsafe (null-ptr u8)))]
          [rp (if (> nc 0) (unsafe (slice-as-ptr row)) (unsafe (null-ptr SqlResultCell)))]
          [op (if wo outer (unsafe (null-ptr u8)))])
      (mvcc_xs_eval_where env op cp 0 (trunc i32 cn) e rid hr rp sid))))

(define-struct RawSqlPredicates #:layout c
  [terms : (Ptr (Ptr SqlExpr))] [count : u64]
  [params : (Ptr SqlResultCell)] [nparams : u64]
  [label : (Ptr u8)] [registry : (Ptr SqlCollations)])

(define-fn (bridge-collect-conj-32! [e : (Ref SqlExpr)]
                                    [out : (Mut (Slice (Ptr SqlExpr) 32))]
                                    [n : (Mut u64)]) -> bool
  (if (and (= (field e kind) EXPR_BIN) (= (field e op) TOK_AND))
      (let ([ok-a (let-view ([(as an) (optional-box-view (field e a))])
                    (or (= an 0) (let-view ([ea (slice-at as 0)]) (bridge-collect-conj-32! ea out n))))])
        (and ok-a
             (let-view ([(bs bn) (optional-box-view (field e b))])
               (or (= bn 0) (let-view ([eb (slice-at bs 0)]) (bridge-collect-conj-32! eb out n))))))
      (let ([cur n])
        (if (>= cur 32)
            #f
            (begin
              (slice-set! out cur (unsafe (ref-as-ptr e)))
              (mut-set! n (+ cur 1))
              #t)))))

(define-fn (bridge-ex-analyze-pk-idx! [env : (Ptr u8)] [idx_ctx : (Ptr u8)]
                                      [pred_in : (Ref SqlPredicates)]
                                      [tm : (Ref SqlTable)] [all_idxs : (Ref SqlIndexes)]
                                      [not_indexed : bool] [indexed_by : (Ref CString)]
                                      [where : (Ref SqlExpr)] [skip_idx : i32] [want_idx : bool]
                                      [out_pk : (Mut PkRange)] [out_cov_mask : (Mut u32)]
                                      [out_use_sec : (Mut bool)] [out_all_cov : (Mut bool)]
                                      [out_idx_empty : (Mut bool)] [out_idx_id : (Mut u32)]
                                      [out_lo : (Mut Bytes)] [out_hi : (Mut Bytes)]) -> i32
  (var [all_c : (Array (Ptr SqlExpr) 32) (array-repeat (unsafe (null-ptr SqlExpr)) 32)])
  (var [n_all : u64 0])
  (unless (let-view #:mut ([as (array-slice all_c)]) (bridge-collect-conj-32! where as n_all))
    (return -1))
  (var [preds : (Array (Ptr SqlExpr) 32) (array-repeat (unsafe (null-ptr SqlExpr)) 32)])
  (var [orig : (Array i32 32) (array-repeat (trunc i32 0) 32)])
  (var [np : u64 0])
  (let ([nal (min n_all 32)])
    (let-view ([as (array-slice all_c)])
      (let-view #:mut ([ps (array-slice preds)] [os (array-slice orig)])
        (for-index ([i nal])
          (when (!= (trunc i32 i) skip_idx)
            (let ([cur np])
              (when (< cur 32)
                (slice-set! os cur (trunc i32 i))
                (slice-set! ps cur (slice-ref as i))
                (set! np (+ cur 1)))))))))
  (var [cov : (Array bool 32) (array-repeat #f 32)])
  (let ([npu (min np 32)]
        [npi (trunc i32 (min np 32))])
    (var [raw_p : RawSqlPredicates
          (unsafe
            (let ([in_s (slice-from-raw-parts (ptr-cast RawSqlPredicates (ref-as-ptr pred_in)) 1)])
              (let-view ([inp (slice-at in_s 0)] [ps (array-slice preds)])
                (RawSqlPredicates (slice-as-ptr ps) npu
                                  (field inp params) (field inp nparams)
                                  (field inp label) (field inp registry)))))])
    (unsafe
      (let ([psl (slice-from-raw-parts (ptr-cast SqlPredicates (ref-as-ptr raw_p)) 1)])
        (let-view ([pview (slice-at psl 0)])
          (let-view #:mut ([cs (array-slice cov)])
            (let-view #:mut ([csub (sub-slice cs 0 npu)])
              (handle (sql-index-primary! pview tm (box-empty #:types (SqlExpr)) npi -1 #t out_pk csub npu)
                [(PredicateId pred) pred]
                [(PrimaryInteger expr value) (mvcc_primary_integer idx_ctx expr value)]
                [(PrimaryRows lo hi) (mvcc_primary_rows idx_ctx lo hi)]
                [(TableRows) (mvcc_table_rows idx_ctx)]))))))
    (var [cm : u32 0])
    (let-view ([cs (array-slice cov)] [os (array-slice orig)])
      (for-index ([i npu])
        (when (slice-ref cs i)
          (let ([oi (slice-ref os i)])
            (when (and (>= oi 0) (< oi 32))
              (set! cm (bitor cm (shl (trunc u32 1) (trunc u32 (bitand oi 31))))))))))
    (mut-set! out_cov_mask cm)
    (mut-set! out_use_sec #f)
    (mut-set! out_all_cov #f)
    (mut-set! out_idx_empty #f)
    (mut-set! out_idx_id 0)
    (when (and want_idx (not (field out_pk empty-range)) (not (field out_pk is-point))
               (> npu 0) (not not_indexed))
      (let ([tbl-rows (mvcc_table_rows idx_ctx)]
            [has-ib (not (cstring-null? indexed_by))])
        (var [choice : SqlIndexChoice
              (SqlIndexChoice -1 #f (SqlIndexCost 0 0 0 #f #f #f #f #f))])
        (var [lo_k : SqlIndexKey (SqlIndexKey (array-repeat (trunc u8 0) 256) (bytes-empty) 0)])
        (var [hi_k : SqlIndexKey (SqlIndexKey (array-repeat (trunc u8 0) 256) (bytes-empty) 0)])
        (let* ([q (SqlIndexSearch npi tbl-rows 0 #f has-ib #f #f)]
               [ok-ch
               (unsafe
                 (let ([psl (slice-from-raw-parts (ptr-cast SqlPredicates (ref-as-ptr raw_p)) 1)])
                   (let-view ([pview (slice-at psl 0)])
                     (if has-ib
                         (let-view ([(ibs ibn) (cstring-view indexed_by)])
                           (handle (sql-index-choice! pview all_idxs tm (box-empty #:types (SqlExpr))
                                                      q ibs ibn choice lo_k hi_k)
                             [(PredicateId pred) pred]
                             [(PlanHoisted child) (mvcc_index_hoisted idx_ctx child)]
                             [(SourceOuterType child operand) (mvcc_index_outer idx_ctx child operand)]
                             [(BoundValue child aff slab cell) (mvcc_bound_value idx_ctx child aff slab cell)]
                             [(ReadIndexSample im stats) (mvcc_index_sample idx_ctx im stats)]
                             [(IndexRows id lo hi) (mvcc_index_rows idx_ctx id lo hi)]))
                         (let ([emp (bytes-empty)])
                           (let-view ([(es _en) (bytes-slice emp)])
                             (let-view ([es0 (sub-slice es 0 0)])
                               (handle (sql-index-choice! pview all_idxs tm (box-empty #:types (SqlExpr))
                                                          q es0 0 choice lo_k hi_k)
                                 [(PredicateId pred) pred]
                                 [(PlanHoisted child) (mvcc_index_hoisted idx_ctx child)]
                                 [(SourceOuterType child operand) (mvcc_index_outer idx_ctx child operand)]
                                 [(BoundValue child aff slab cell) (mvcc_bound_value idx_ctx child aff slab cell)]
                                 [(ReadIndexSample im stats) (mvcc_index_sample idx_ctx im stats)]
                                 [(IndexRows id lo hi) (mvcc_index_rows idx_ctx id lo hi)]))))))))])
          (when (and (not ok-ch) (= (mvcc_sel_cb_get_err env) 0))
            (let ([msg (bytes-lit "index key too large")])
              (let-view ([(ms mn) (bytes-slice msg)])
                (mvcc_ev_error env 18 (unsafe (slice-as-ptr ms)) mn #f))))
          (when (!= (mvcc_sel_cb_get_err env) 0) (return 1))
          (let ([slot (field choice slot)])
            (when (>= slot 0)
              (when (field choice empty)
                (mut-set! out_idx_empty #t)
                (return 0))
              (let-view ([(es en) (vec-slice (field all_idxs entries))])
                (let ([su (zext u64 slot)])
                  (when (< su en)
                    (let-view ([sh (slice-at es su)] [im (shared-deref sh)])
                      (when (sql-prefer-secondary? out_pk (field (field choice cost) rows) has-ib)
                        (mut-set! out_use_sec #t)
                        (mut-set! out_all_cov (field (field choice cost) complete))
                        (mut-set! out_idx_id (trunc u32 (field im engine-idx-id)))
                        (let ([lb (index-key-bytes lo_k)] [hb (index-key-bytes hi_k)])
                          (let-view ([(ls ln) (bytes-slice lb)] [(hs hn) (bytes-slice hb)])
                            (when (> ln 0) (bytes-append-slice! out_lo ls ln))
                            (when (> hn 0) (bytes-append-slice! out_hi hs hn))))))))))))))
    0))

(export-c (mvcc_exec_exists_fast
            [env : (Ptr u8)] [outer_sc : (Ptr u8)] [idx_ctx : (Ptr u8)] [pred_in : (Ref SqlPredicates)]
            [benv : (Ref SqlBindEnv)] [eval_depth : i32]
            [tx_p : (Ptr TxState)] [eng : (Ref DbEngine)]
            [cache : (Mut (SqlExecCache NativeExprBinding))]
            [expr_key : u64] [outer_sig : u64] [outer_scope_id : u64]
            [exists_expr : (Ref SqlExpr)]
            [is_cte : bool] [cr_cols_p : (Ptr SqlResultColumn)] [cr_nc : u64] [cr_rows_p : (Ptr SqlResultRows)]
            [has_tm : bool] [tm_p : (Ptr SqlTable)] [tid : u32]
            [all_idxs_p : (Ptr SqlIndexes)] [colls_p : (Ptr SqlCollations)] [enums_p : (Ptr SqlEnums)]
            [ocols_p : (Ptr SqlResultColumn)] [onc : u64] [orow_p : (Ptr SqlResultCell)] [orl : u64]
            [orowid : i64] [ohas_rowid : bool]
            [has_outer : bool] [allow_hoist : bool]
            [out_found : (Mut i32)]) -> i32
  (let ([emp-cc (vec-new #:types (SqlResultColumn))]
        [emp-rr (SqlResultRows (vec-new #:types (SqlResultRow)))]
        [emp-tm (empty-sql-table)]
        [emp-ix (sql-schema-indexes-new)]
        [emp-cl (sql-collations)]
        [emp-en (sql-enums-new)]
        [emp-oc (vec-new #:types (SqlResultColumn))]
        [emp-or (vec-new #:types (SqlResultCell))]
        [udf-mask (bridge-benv-udf-mask benv)]
        [fi-not-idx : bool
         (let-view ([(sqs sn) (optional-box-view (field exists_expr subq))])
           (and (> sn 0)
                (let-view ([sq (slice-at sqs 0)] [(cs cn) (boxed-slice-view (field sq cores))])
                  (and (> cn 0)
                       (let-view ([c0 (slice-at cs 0)] [(fs fn) (boxed-slice-view (field c0 from))])
                         (and (> fn 0) (let-view ([f0 (slice-at fs 0)]) (field f0 not-indexed))))))))]
        [fi-idx-by : CString
         (let-view ([(sqs sn) (optional-box-view (field exists_expr subq))])
           (if (> sn 0)
               (let-view ([sq (slice-at sqs 0)] [(cs cn) (boxed-slice-view (field sq cores))])
                 (if (> cn 0)
                     (let-view ([c0 (slice-at cs 0)] [(fs fn) (boxed-slice-view (field c0 from))])
                       (if (> fn 0)
                           (let-view ([f0 (slice-at fs 0)])
                             (if (cstring-null? (field f0 indexed-by))
                                 (cstring-null)
                                 (let-view ([(s n) (cstring-view (field f0 indexed-by))])
                                   (cstring-copy s n))))
                           (cstring-null)))
                     (cstring-null)))
               (cstring-null)))])
    (let-view ([(cr-cols m-cr-nc) (raw-or-empty-slice #:types (SqlResultColumn) cr_cols_p cr_nc emp-cc)]
               [cr-rows (raw-or-default-ref #:types (SqlResultRows) cr_rows_p emp-rr)]
               [tm (raw-or-default-ref #:types (SqlTable) tm_p emp-tm)]
               [all-idxs (raw-or-default-ref #:types (SqlIndexes) all_idxs_p emp-ix)]
               [colls (raw-or-default-ref #:types (SqlCollations) colls_p emp-cl)]
               [enums (raw-or-default-ref #:types (SqlEnums) enums_p emp-en)]
               [(ocols m-onc) (raw-or-empty-slice #:types (SqlResultColumn) ocols_p onc emp-oc)]
               [(orow m-orl) (raw-or-empty-slice #:types (SqlResultCell) orow_p orl emp-or)]
               [(pars m-par) (raw-or-empty-slice #:types (SqlResultCell) (field benv params) (field benv nparams) emp-or)]
               [(empty-r1 empty-n1) (vec-slice emp-or)])
      (handle
        (sql-exec-exists-fast! cache expr_key outer_sig outer_scope_id exists_expr
                               is_cte cr-cols m-cr-nc cr-rows
                               has_tm tm tid all-idxs colls enums
                               ocols m-onc orow m-orl has_outer allow_hoist out_found)
        [(ScopeColBind ce out-aff out-coll) (mvcc_scope_bind_col outer_sc ce out-aff out-coll)]
        [(PlanHoisted child) (mvcc_plan_hoisted env child)]
        [(PlanOuter child) (mvcc_plan_outer outer_sc child)]
        [(ExAllocScopeId) (mvcc_ex_alloc_scope_id)]
        [(ExSelectCorrelated sq) (bridge-select-is-correlated? env sq)]
        [(ExOuterHasCol tbl col) (mvcc_ex_outer_has_col outer_sc (cstr-raw-ptr tbl) (cstr-raw-ptr col))]
        [(ExPreHoist we cols hr) (bridge-pre-hoist-where-cols! env outer_sc we cols hr)]
        [(ExIndexFanout slot) (mvcc_ex_index_fanout env slot)]
        [(ExConstIntBound e _ii out)
         (if has_tm
             (handle (sql-integer-bound! pred_in tm e out)
               [(PrimaryInteger expr value) (mvcc_primary_integer idx_ctx expr value)])
             #f)]
        [(ExEvalOuterExpr e out) (bridge-eval-outer-expr env outer_sc e out)]
        [(ExEvalRowWhere e rid hr row nc cols sid wo)
         (let ([ckey (with-view ([cv cols -> values])
                       (let-view ([(cs cn) (boxed-slice-view cv)])
                         (if (> cn 0) (unsafe (ptr-to-int (slice-as-ptr cs))) 0)))])
           (let ([pr (if (!= sid 0)
                         (if wo
                             (let ([pctx (SqlEvalCtx sid ckey rid orowid 100000000 udf-mask hr ohas_rowid #f #f #t)])
                               (sql-eval-pure-where! e row nc orow m-orl pars m-par pctx eval_depth))
                             (let ([pctx (SqlEvalCtx sid ckey rid 0 100000000 udf-mask hr #f #f #f #t)])
                               (sql-eval-pure-where! e row nc empty-r1 empty-n1 pars m-par pctx eval_depth)))
                         -2)])
             (if (>= pr 0)
                 pr
                 (bridge-eval-row-where env outer_sc e rid hr row nc cols sid wo))))]
        [(ExAnalyzePkIdx we skip _io wi opk ocov osec oac oie oiid olo ohi)
         (bridge-ex-analyze-pk-idx! env idx_ctx pred_in tm all-idxs fi-not-idx fi-idx-by
                                    we skip wi opk ocov osec oac oie oiid olo ohi)]
        [(ExSetError code msg mn)
         (mvcc_ev_error env code
                        (if (> mn 0) (unsafe (slice-as-ptr msg)) (unsafe (null-ptr u8)))
                        mn #f)]
        [(ExGetRow t r out) (ex-storage-get-row! tx_p eng t r out)]
        [(ExIdxFirst iid lo hi orid) (ex-storage-idx-first! tx_p eng iid lo hi orid)]
        [(ExIdxKeysBatch iid lo hi off lim orids)
         (ex-storage-idx-keys-batch! tx_p eng iid lo hi off lim orids)]
        [(ExIdxScanRowsOffset iid t lo hi off lim orids ovals)
         (ex-storage-idx-scan-rows-offset! tx_p eng (and has_tm (!= (field (field tm layout) without-rowid) 0))
                                           iid t lo hi off lim orids ovals)]
        [(ExTableScanOffset t lo hi off lim orids ovals)
         (ex-storage-table-scan-offset! tx_p eng (and has_tm (!= (field (field tm layout) without-rowid) 0))
                                        t lo hi off lim orids ovals)]))))

(export-c (mvcc_try_exec_exists_semijoin
            [env : (Ptr u8)] [c_raw : (Ptr u8)]
            [oidx_ctx : (Ptr u8)] [opred_in : (Ref SqlPredicates)]
            [iidx_ctx : (Ptr u8)] [ipred_in : (Ref SqlPredicates)]
            [eng : (Ref DbEngine)] [c : (Ref SqlCore)]
            [otm : (Ref SqlTable)] [otid : u32]
            [itm : (Ref SqlTable)] [itid : u32]
            [all_idxs : (Ref SqlIndexes)] [colls_p : (Ptr SqlCollations)]
            [ex_idx : i32] [n_conj : u64]
            [out_cols : (Mut SqlResultColumns)] [out_rows : (Mut SqlResultRows)]) -> i32
  (let ([emp-cl (sql-collations)]
        [null-sc (unsafe (null-ptr u8))]
        [ofi-not-idx : bool
         (let-view ([(fs fn) (boxed-slice-view (field c from))])
           (and (> fn 0) (let-view ([f0 (slice-at fs 0)]) (field f0 not-indexed))))]
        [ofi-idx-by : CString
         (let-view ([(fs fn) (boxed-slice-view (field c from))])
           (if (> fn 0)
               (let-view ([f0 (slice-at fs 0)])
                 (if (cstring-null? (field f0 indexed-by))
                     (cstring-null)
                     (let-view ([(s n) (cstring-view (field f0 indexed-by))])
                       (cstring-copy s n))))
               (cstring-null)))])
    (let-view ([colls (raw-or-default-ref #:types (SqlCollations) colls_p emp-cl)])
      (handle
        (sql-try-exec-exists-semijoin! eng c otm otid itm itid all_idxs colls ex_idx n_conj out_cols out_rows)
        [(PlanHoisted child) (mvcc_plan_hoisted env child)]
        [(ExAllocScopeId) (mvcc_ex_alloc_scope_id)]
        [(ExIndexFanout slot) (mvcc_ex_index_fanout env slot)]
        [(ExConstIntBound e _ii out)
         (handle (sql-integer-bound! ipred_in itm e out)
           [(PrimaryInteger expr value) (mvcc_primary_integer iidx_ctx expr value)])]
        [(ExEvalRowExpr e rid hr row nc cols sid wo out)
         (bridge-eval-row-expr env null-sc e rid hr row nc cols sid wo out)]
        [(ExEvalRowWhere e rid hr row nc cols sid wo)
         (bridge-eval-row-where env null-sc e rid hr row nc cols sid wo)]
        [(ExAnalyzePkIdx we skip _io wi opk ocov osec oac oie oiid olo ohi)
         (bridge-ex-analyze-pk-idx! env oidx_ctx opred_in otm all_idxs ofi-not-idx ofi-idx-by
                                    we skip wi opk ocov osec oac oie oiid olo ohi)]
        [(ExInitProjCols scols hr ocols) (mvcc_ex_init_proj_cols c_raw scols hr ocols)]
        [(ExSetError code msg mn)
         (mvcc_ev_error env code
                        (if (> mn 0) (unsafe (slice-as-ptr msg)) (unsafe (null-ptr u8)))
                        mn #f)]))))

;; EXPLAIN & EXPLAIN QUERY PLAN orchestration (`sqlite/sql-explain.rkt`)
(define-struct RawIndexBinding #:layout c
  [env : (Ptr u8)] [tm : (Ptr u8)] [outer : (Ptr u8)] [input : RawSqlPredicates])

(import-c (mvcc_qp_clear_err [env : (Ptr u8)]) -> Unit)
(import-c (mvcc_qp_resolve_table [env : (Ptr u8)] [fi : (Ptr u8)] [is_dml : bool]
                                 [dml_name : (Ptr u8)] [out_owner : (Mut (Ptr SqlTable))]) -> (Ptr u8))
(import-c (mvcc_qp_init_binding [env : (Ptr u8)] [tm : (Ptr u8)] [alias : (Ptr u8)]
                                [out : (Mut RawIndexBinding)]) -> Unit)
(import-c (mvcc_qp_open_base_scan [env : (Ptr u8)] [tm : (Ptr u8)] [fi : (Ptr u8)]
                                  [conj : (Ptr u8)] [n_conj : i32]
                                  [parent : i32] [has_cov : bool] [cov_mask : u64] [for_count : bool]
                                  [id : (Mut i32)] [rows : (Mut SqlResultRows)]) -> bool)
(import-c (mvcc_qp_bind_idx_bounds [env : (Ptr u8)] [tm : (Ptr u8)] [fi : (Ptr u8)]
                                   [conj_buf : (Ptr u8)] [n_conj : i32]
                                   [im : (Ref SqlIndex)] [skip_c0 : bool] [target_k : i32] [want_max : bool]
                                   [lo : (Mut Bytes)] [hi : (Mut Bytes)]
                                   [out_last : (Mut bool)] [out_empty : (Mut bool)]
                                   [out_complete : (Mut bool)]) -> i32)
(import-c (mvcc_qp_try_ordered [env : (Ptr u8)] [sel : (Ref SqlSelect)] [c : (Ref SqlCore)]
                               [id : (Mut i32)] [rows : (Mut SqlResultRows)]) -> bool)
(import-c (mvcc_qp_try_dp_join [env : (Ptr u8)] [c : (Ref SqlCore)]
                               [id : (Mut i32)] [rows : (Mut SqlResultRows)]) -> bool)

(define-fn (qp-empty-binding) -> RawIndexBinding
  (RawIndexBinding (unsafe (null-ptr u8)) (unsafe (null-ptr u8)) (unsafe (null-ptr u8))
                   (RawSqlPredicates (unsafe (null-ptr (Ptr (Ptr SqlExpr)))) 0
                                     (unsafe (null-ptr SqlResultCell)) 0
                                     (unsafe (null-ptr u8)) (unsafe (null-ptr SqlCollations)))))

(define-fn (qp-collect-conj-vec! [e : (Ref SqlExpr)] [out : (Mut (Vec (Ptr SqlExpr)))]) -> Unit
  (if (and (= (field e kind) EXPR_BIN) (= (field e op) TOK_AND))
      (begin
        (let-view ([(as an) (optional-box-view (field e a))])
          (when (> an 0) (let-view ([ea (slice-at as 0)]) (qp-collect-conj-vec! ea out))))
        (let-view ([(bs bn) (optional-box-view (field e b))])
          (when (> bn 0) (let-view ([eb (slice-at bs 0)]) (qp-collect-conj-vec! eb out)))))
      (vec-push! out (unsafe (ref-as-ptr e)))))

(define-fn (qp-analyze-pk! [bind : (Mut RawIndexBinding)] [tm : (Ref SqlTable)]
                           [conj_p : (Ptr (Ptr SqlExpr))] [n_conj : i32]
                           [out_pk : (Mut PkRange)]) -> Unit
  (let ([nc (if (and (> n_conj 0) (not (unsafe (ptr-null? conj_p)))) (zext u64 n_conj) 0)])
    (set-field! (field bind input) terms conj_p)
    (set-field! (field bind input) count nc)
    (var [cov0 : (Array bool 1) (array-repeat #f 1)])
    (unsafe
      (let ([ctx-p (ptr-cast u8 (mut-as-ptr bind))]
            [psl (slice-from-raw-parts (ptr-cast SqlPredicates (ref-as-ptr (field bind input))) 1)])
        (let-view ([pview (slice-at psl 0)])
          (let-view #:mut ([cs (array-slice cov0)])
            (let-view #:mut ([c0 (sub-slice cs 0 0)])
              (handle (sql-index-primary! pview tm (box-empty #:types (SqlExpr))
                                          (trunc i32 nc) -1 #t out_pk c0 0)
                [(PredicateId pred) pred]
                [(PrimaryInteger expr value) (mvcc_primary_integer ctx-p expr value)]
                [(PrimaryRows lo hi) (mvcc_primary_rows ctx-p lo hi)]
                [(TableRows) (mvcc_table_rows ctx-p)]))))))))

(define-fn (qp-choose-index! [env : (Ptr u8)] [bind : (Mut RawIndexBinding)]
                             [all_idxs : (Ref SqlIndexes)] [tm : (Ref SqlTable)]
                             [conj_p : (Ptr (Ptr SqlExpr))] [n_conj : i32]
                             [not_indexed : bool] [indexed_by : (Ref CString)]
                             [allow_wide : bool] [has_cov : bool] [cov_mask : u64]
                             [out_choice : (Mut SqlIndexChoice)]
                             [out_lo : (Mut SqlIndexKey)] [out_hi : (Mut SqlIndexKey)]
                             [out_tbl_rows : (Mut i64)]) -> Unit
  (let ([ctx-p (unsafe (ptr-cast u8 (mut-as-ptr bind)))]
        [trows (mvcc_table_rows (unsafe (ptr-cast u8 (mut-as-ptr bind))))])
    (mut-set! out_tbl_rows trows)
    (mut-set! out_choice (SqlIndexChoice -1 #f (SqlIndexCost 0 0 0 #f #f #f #f #f)))
    (when (or (<= n_conj 0) not_indexed (unsafe (ptr-null? conj_p))) (return))
    (set-field! (field bind input) terms conj_p)
    (set-field! (field bind input) count (zext u64 n_conj))
    (let* ([has-ib (not (cstring-null? indexed_by))]
           [q (SqlIndexSearch n_conj trows cov_mask allow_wide has-ib has_cov #f)]
           [ok
            (unsafe
              (let ([psl (slice-from-raw-parts (ptr-cast SqlPredicates (ref-as-ptr (field bind input))) 1)])
                (let-view ([pview (slice-at psl 0)])
                  (if has-ib
                      (let-view ([(ibs ibn) (cstring-view indexed_by)])
                        (handle (sql-index-choice! pview all_idxs tm (box-empty #:types (SqlExpr))
                                                   q ibs ibn out_choice out_lo out_hi)
                          [(PredicateId pred) pred]
                          [(PlanHoisted child) (mvcc_index_hoisted ctx-p child)]
                          [(SourceOuterType child operand) (mvcc_index_outer ctx-p child operand)]
                          [(BoundValue child aff slab cell) (mvcc_bound_value ctx-p child aff slab cell)]
                          [(ReadIndexSample im stats) (mvcc_index_sample ctx-p im stats)]
                          [(IndexRows id lo hi) (mvcc_index_rows ctx-p id lo hi)]))
                      (let ([emp (bytes-empty)])
                        (let-view ([(es _en) (bytes-slice emp)])
                          (let-view ([es0 (sub-slice es 0 0)])
                            (handle (sql-index-choice! pview all_idxs tm (box-empty #:types (SqlExpr))
                                                       q es0 0 out_choice out_lo out_hi)
                              [(PredicateId pred) pred]
                              [(PlanHoisted child) (mvcc_index_hoisted ctx-p child)]
                              [(SourceOuterType child operand) (mvcc_index_outer ctx-p child operand)]
                              [(BoundValue child aff slab cell) (mvcc_bound_value ctx-p child aff slab cell)]
                              [(ReadIndexSample im stats) (mvcc_index_sample ctx-p im stats)]
                              [(IndexRows id lo hi) (mvcc_index_rows ctx-p id lo hi)]))))))))])
      (when (and (not ok) (= (mvcc_sel_cb_get_err env) 0))
        (let ([msg (bytes-lit "index key too large")])
          (let-view ([(ms mn) (bytes-slice msg)])
            (mvcc_ev_error env 18 (unsafe (slice-as-ptr ms)) mn #f)))))))

(define-fn (qp-copy-table-name-bytes! [src : (Ref Bytes)] [dst : (Mut Bytes)]) -> Unit
  (let ([nl (ddl-cstr-len-b src)])
    (let-view ([(bs bn) (bytes-slice src)])
      (let ([tk (min nl bn)])
        (when (> tk 0)
          (let-view ([sub (sub-slice bs 0 tk)])
            (bytes-append-slice! dst sub tk)))))))

(define-fn (bridge-explain-single-table! [env : (Ptr u8)] [tm_raw : (Ptr u8)] [fi_raw : (Ptr u8)]
                                         [all_idxs : (Ref SqlIndexes)]
                                         [conj_p : (Ptr (Ptr SqlExpr))] [n_conj : i32]
                                         [rows : (Mut SqlResultRows)] [id : (Mut i32)] [parent : i32]
                                         [tm_p : (Ptr SqlTable)] [fb-cs : (Ref CString)]
                                         [alias-cs : (Ref CString)] [ib-cs : (Ref CString)]
                                         [not_indexed : bool] [has_cov : bool] [cov_mask : u64]) -> Unit
  (let ([emp-tm (empty-sql-table)]
        [has-tm (not (unsafe (ptr-null? tm_p)))])
    (let-view ([tm (raw-or-default-ref #:types (SqlTable) tm_p emp-tm)])
      (handle
        (sql-explain-single-table! rows id parent has-tm tm fb-cs ib-cs not_indexed n_conj has_cov cov_mask)
        [(QpDetectSearchAt pi oinfo)
         (if (or (< pi 0) (>= pi n_conj) (unsafe (ptr-null? conj_p)))
             #f
             (unsafe
               (let ([ps (slice-from-raw-parts conj_p (zext u64 n_conj))])
                 (let ([ep (slice-ref ps (zext u64 pi))])
                   (if (ptr-null? ep)
                       #f
                       (let ([es (slice-from-raw-parts ep 1)])
                         (let-view ([e (slice-at es 0)])
                           (handle
                             (sql-search-detect-pred! tm e oinfo)
                             [(PlanHoisted child) (mvcc_plan_hoisted env child)]
                             [(SearchLookupIndex nm n is-vec tlo) (ss-bridge-lookup-index env nm n is-vec tlo)]))))))))]
        [(SearchIndexMetaName im-tok onm)
         (bytes-clear! onm)
         (when (!= im-tok 0)
           (unsafe
             (let ([imp (int-to-ptr SqlIndex im-tok)])
               (let ([s (slice-from-raw-parts imp 1)])
                 (let-view ([im (slice-at s 0)])
                   (with-view ([nm im -> name])
                     (qp-copy-table-name-bytes! nm onm)))))))]
        [(SearchVecInfo im-tok okind onp odims ocol0 oeid)
         (when (!= im-tok 0)
           (unsafe
             (let ([imp (int-to-ptr SqlIndex im-tok)])
               (let ([s (slice-from-raw-parts imp 1)])
                 (let-view ([im (slice-at s 0)])
                   (mut-set! okind (field im index-kind))
                   (mut-set! onp (field im vec-nprobe))
                   (mut-set! odims (field im vec-dims))
                   (mut-set! ocol0 (array-ref (field im col-idxs) 0))
                   (mut-set! oeid (field im engine-idx-id)))))))]
        [(QpProbeSearchRel wpf cm ope opp opk opest optot opnm)
         (bytes-clear! opnm)
         (var [bind : RawIndexBinding (qp-empty-binding)])
         (mvcc_qp_init_binding env tm_raw (cstr-raw-ptr alias-cs) bind)
         (var [pkr : PkRange (sql-pk-new #f)])
         (qp-analyze-pk! bind tm conj_p n_conj pkr)
         (mut-set! ope (field pkr empty-range))
         (mut-set! opp (field pkr is-point))
         (when (and has-tm (not (field pkr empty-range)) (not (field pkr is-point)) wpf)
           (var [ch : SqlIndexChoice (SqlIndexChoice -1 #f (SqlIndexCost 0 0 0 #f #f #f #f #f))])
           (var [lok : SqlIndexKey (SqlIndexKey (array-repeat (trunc u8 0) 256) (bytes-empty) 0)])
           (var [hik : SqlIndexKey (SqlIndexKey (array-repeat (trunc u8 0) 256) (bytes-empty) 0)])
           (var [trows : i64 0])
           (qp-choose-index! env bind all_idxs tm conj_p n_conj #f ib-cs #f #f cm ch lok hik trows)
           (when (and (= (mvcc_sel_cb_get_err env) 0) (not (and (>= (field ch slot) 0) (field ch empty))))
             (let ([slot (field ch slot)]
                   [erows (field (field ch cost) rows)])
               (if (and (>= slot 0) (>= erows 0) (<= erows 256))
                   (let-view ([(es en) (vec-slice (field all_idxs entries))])
                     (let ([su (zext u64 slot)])
                       (when (< su en)
                         (let-view ([sh (slice-at es su)] [im (shared-deref sh)])
                           (with-view ([nm im -> name]) (qp-copy-table-name-bytes! nm opnm))
                           (mut-set! opk 1)
                           (mut-set! opest erows)
                           (mut-set! optot trows)))))
                   (when (and (or (field pkr has-lo) (field pkr has-hi))
                              (>= (field pkr est-rows) 0) (<= (field pkr est-rows) 256))
                     (mut-set! opk 2)
                     (mut-set! opest (field pkr est-rows))
                     (mut-set! optot (field pkr table-rows)))))))]
        [(QpOpenBaseScan p hc cm fcnt oid orows)
         (mvcc_qp_open_base_scan env tm_raw fi_raw (unsafe (ptr-cast u8 conj_p)) n_conj p hc cm fcnt oid orows)]))))

(export-c (mvcc_explain_vm_stmt [inner_p : (Ptr SqlStatement)] [rows : (Mut SqlResultRows)]) -> Unit
  (if (unsafe (ptr-null? inner_p))
      (let ([nil : (Array u8 1) (array-make 0)])
        (let-view ([es (array-slice nil)])
          (let-view ([e0 (sub-slice es 0 0)])
            (sql-explain-dml-ops! rows 0 e0 0 0))))
      (unsafe
        (let ([s (slice-from-raw-parts inner_p 1)])
          (let-view ([st (slice-at s 0)])
            (sql-explain-vm-stmt! #t st rows))))))

(export-c (mvcc_explain_dp_emit [env : (Ptr u8)] [c : (Ref SqlCore)] [all_idxs : (Ref SqlIndexes)]
                                [src_tm_p : (Ptr (Ptr u8))] [src_own_p : (Ptr (Ptr SqlTable))] [nf : u64]
                                [any_empty : bool] [steps_p : (Ptr SqlJoinPlanStep)]
                                [ptrs_p : (Ptr (Ptr (Ptr SqlExpr)))] [cnts_p : (Ptr i32)]
                                [id : (Mut i32)] [rows : (Mut SqlResultRows)]) -> Unit
  (if any_empty
      (let ([emp (bytes-empty)])
        (let-view ([(es _en) (bytes-slice emp)])
          (let-view ([e0 (sub-slice es 0 0)])
            (sql-explain-emit-note! rows id 0 2 0 e0 0))))
      (when (and (> nf 0) (not (unsafe (ptr-null? steps_p)))
                 (not (unsafe (ptr-null? src_tm_p))) (not (unsafe (ptr-null? src_own_p))))
        (unsafe
          (let ([sts (slice-from-raw-parts steps_p nf)]
                [tms (slice-from-raw-parts src_tm_p nf)]
                [owns (slice-from-raw-parts src_own_p nf)]
                [ptrs (slice-from-raw-parts ptrs_p nf)]
                [cnts (slice-from-raw-parts cnts_p nf)])
            (with-view ([fs c -> from])
              (let-view ([(fxs fn) (boxed-slice-view fs)])
                (for-index ([k nf])
                  (let-view ([stp (slice-at sts k)])
                    (let ([ti-i (field stp tbl-idx)])
                      (when (and (>= ti-i 0) (< (zext u64 ti-i) nf))
                        (let ([ti (zext u64 ti-i)])
                          (let ([tm-raw (slice-ref tms ti)]
                                [tm-own (slice-ref owns ti)])
                            (if (= k 0)
                                (when (< ti fn)
                                  (let-view ([fi (slice-at fxs ti)])
                                    (bridge-explain-single-table!
                                      env tm-raw (ptr-cast u8 (ref-as-ptr fi)) all_idxs
                                      (slice-ref ptrs ti) (slice-ref cnts ti)
                                      rows id 0 tm-own (field fi table-name) (field fi alias)
                                      (field fi indexed-by) (field fi not-indexed) #f 0)))
                                (when (not (ptr-null? tm-own))
                                  (let ([os (slice-from-raw-parts tm-own 1)])
                                    (let-view ([tm (slice-at os 0)])
                                      (sql-explain-join-step! rows id tm all_idxs stp))))))))))))))))))

(export-c (mvcc_explain_qp_stmt [env : (Ptr u8)] [inner_p : (Ptr SqlStatement)]
                                [allow_hoist : bool] [has_multi_db : bool] [single_db_bound : bool]
                                [single_tm_raw : (Ptr u8)] [single_fi_raw : (Ptr u8)]
                                [single_tm_p : (Ptr SqlTable)] [single_tid : u32]
                                [indexes_p : (Ptr SqlIndexes)] [colls_p : (Ptr SqlCollations)]
                                [rows : (Mut SqlResultRows)]) -> Unit
  (when (unsafe (ptr-null? inner_p)) (return))
  (let ([emp-tm (empty-sql-table)]
        [emp-ix (sql-schema-indexes-new)]
        [emp-cl (sql-collations)]
        [has-stm (not (unsafe (ptr-null? single_tm_p)))]
        [null-u8 (unsafe (null-ptr u8))])
    (var [agg-buf : (Array NativeExprBinding 32) (array-repeat (null-native-binding) 32)])
    (var [conj-buf : (Array NativeExprBinding 32) (array-repeat (null-native-binding) 32)])
    (var [na-cnt : i32 0])
    (var [nc-cnt : i32 0])
    (unsafe
      (let ([s (slice-from-raw-parts inner_p 1)])
        (let-view ([st (slice-at s 0)]
                   [stm (raw-or-default-ref #:types (SqlTable) single_tm_p emp-tm)]
                   [idxs (raw-or-default-ref #:types (SqlIndexes) indexes_p emp-ix)]
                   [colls (raw-or-default-ref #:types (SqlCollations) colls_p emp-cl)])
          (handle
            (sql-explain-qp-stmt! #t st allow_hoist has_multi_db single_db_bound
                                  has-stm stm single_tid idxs colls rows)
            [(PlanHoisted child) (mvcc_plan_hoisted env child)]
            [(RecordAggregate ch)
             (let-view #:mut ([as (array-slice agg-buf)])
               (sql-bind-fixed! as 32 na-cnt (native-binding ch) same-binding?))]
            [(AggRecordConjunct ch)
             (let ([idx nc-cnt])
               (if (and (>= idx 0) (< idx 32))
                   (begin
                     (array-set! conj-buf (zext u64 idx) (native-binding ch))
                     (set! nc-cnt (+ idx 1))
                     #t)
                   #f))]
            [(AggIndexStats im st-out) (mvcc_ae_cb_index_stats env im st-out)]
            [(AggBindIndexBounds im sc0 tk wmax lo hi ol oe oc)
             (let-view ([cs (array-slice conj-buf)])
               (mvcc_qp_bind_idx_bounds env single_tm_raw single_fi_raw
                                        (ptr-cast u8 (slice-as-ptr cs)) nc-cnt
                                        im sc0 tk wmax lo hi ol oe oc))]
            [(QpPreHoist we fi)
             (when (and has-stm (not has_multi_db) (cstring-null? (field fi schema-name))
                        (<= (field (field stm layout) ncols) 64))
               (var [mcols : SqlResultColumns
                     (SqlResultColumns (vec-into-boxed-slice (vec-new #:types (SqlResultColumn))))])
               (let ([nc (with-view ([f stm -> cols]) (vec-len f))])
                 (sql-columns-init! mcols nc)
                 (with-view #:mut ([vs mcols -> values])
                   (let-view #:mut ([(cs m) (boxed-slice-mut-view vs)])
                     (if (not (cstring-null? (field fi alias)))
                         (let-view ([(as an) (cstring-view (field fi alias))])
                           (ignore (sql-columns-table! cs m 0 stm as an #f colls)))
                         (with-view ([tn stm -> name])
                           (let ([nl (ddl-cstr-len-b tn)])
                             (let-view ([(ns nn) (bytes-slice tn)])
                               (let ([tk (min nl nn)])
                                 (let-view ([sub (sub-slice ns 0 tk)])
                                   (ignore (sql-columns-table! cs m 0 stm sub tk #f colls)))))))))))
               (ignore (bridge-pre-hoist-where-cols! env null-u8 we mcols
                                                     (= (field (field stm layout) without-rowid) 0)))
               (mvcc_qp_clear_err env))]
            [(QpOpenBaseScan p hc cm fcnt oid orows)
             (let-view ([cs (array-slice conj-buf)])
               (mvcc_qp_open_base_scan env single_tm_raw single_fi_raw
                                       (ptr-cast u8 (slice-as-ptr cs)) nc-cnt
                                       p hc cm fcnt oid orows))]
            [(QpTryMinmaxOrBestEst acls na nc amask oid orows ohit obest)
             (mut-set! ohit #f)
             (mut-set! obest 0)
             (when (and has-stm (not (ptr-null? single_fi_raw)))
               (let ([fs-raw (slice-from-raw-parts (ptr-cast SqlFrom single_fi_raw) 1)])
                 (let-view ([fi (slice-at fs-raw 0)]
                            [as (array-slice agg-buf)]
                            [cs (array-slice conj-buf)])
                   (let ([cp (ptr-cast (Ptr (Ptr SqlExpr)) (slice-as-ptr cs))])
                     (var [bind : RawIndexBinding (qp-empty-binding)])
                     (mvcc_qp_init_binding env single_tm_raw (cstr-raw-ptr (field fi alias)) bind)
                     (var [pkr : PkRange (sql-pk-new #f)])
                     (qp-analyze-pk! bind stm cp nc pkr)
                     (when (= acls 2)
                       (var [mm : SqlExtrema
                             (sql-extrema-new single_tid (field (field stm layout) ncols)
                                              (field (field stm layout) int-pk-col) (= nc 0))])
                       (let ([lbl : CString
                              (if (not (cstring-null? (field fi alias)))
                                  (cstring-clone (field fi alias))
                                  (let ([b (bytes-empty)])
                                    (with-view ([tn stm -> name]) (qp-copy-table-name-bytes! tn b))
                                    (let-view ([(bs bn) (bytes-slice b)])
                                      (if (> bn 0) (cstring-copy bs bn) (cstring-null)))))]
                             [na-u (if (> na 0) (min (zext u64 na) 32) 0)])
                         (let ([ap (ptr-cast (OptionalBox SqlExpr) (slice-as-ptr as))]
                               [emp-an (vec-new #:types ((OptionalBox SqlExpr)))])
                           (let-view ([(an-s mna) (raw-or-empty-slice #:types ((OptionalBox SqlExpr)) ap na-u emp-an)])
                             (let ([mm-ok
                                    (handle
                                      (sql-agg-plan-fast-minmax! stm fi lbl idxs colls an-s mna nc pkr mm)
                                      [(AggBindIndexBounds im sc0 tk wmax lo hi ol oe oc)
                                       (mvcc_qp_bind_idx_bounds env single_tm_raw single_fi_raw
                                                                (ptr-cast u8 cp) nc im sc0 tk wmax lo hi ol oe oc)]
                                      [(AggAnalyzeCountIdx oe oiid olo ohi)
                                       (var [c2 : SqlIndexChoice (SqlIndexChoice -1 #f (SqlIndexCost 0 0 0 #f #f #f #f #f))])
                                       (var [l2 : SqlIndexKey (SqlIndexKey (array-repeat (trunc u8 0) 256) (bytes-empty) 0)])
                                       (var [h2 : SqlIndexKey (SqlIndexKey (array-repeat (trunc u8 0) 256) (bytes-empty) 0)])
                                       (var [tr2 : i64 0])
                                       (qp-choose-index! env bind idxs stm cp nc (field fi not-indexed)
                                                         (field fi indexed-by) #t #f 0 c2 l2 h2 tr2)
                                       (let ([err (mvcc_sel_cb_get_err env)]
                                             [s2 (field c2 slot)])
                                         (if (!= err 0)
                                             -1
                                             (if (and (>= s2 0)
                                                      (or (field c2 empty) (field (field c2 cost) complete)))
                                                 (begin
                                                   (mut-set! oe (field c2 empty))
                                                   (when (not (field c2 empty))
                                                     (let-view ([(es en) (vec-slice (field idxs entries))])
                                                       (let ([su (zext u64 s2)])
                                                         (when (< su en)
                                                           (let-view ([sh (slice-at es su)] [im (shared-deref sh)])
                                                             (mut-set! oiid (trunc u32 (field im engine-idx-id)))
                                                             (let ([lb (index-key-bytes l2)] [hb (index-key-bytes h2)])
                                                               (let-view ([(ls ln) (bytes-slice lb)] [(hs hn) (bytes-slice hb)])
                                                                 (when (> ln 0) (bytes-append-slice! olo ls ln))
                                                                 (when (> hn 0) (bytes-append-slice! ohi hs hn)))))))))
                                                   1)
                                                 0)))])])
                               (mvcc_qp_clear_err env)
                               (when (!= mm-ok 0)
                                 (sql-explain-extrema! orows oid stm idxs mm na)
                                 (mut-set! ohit #t)))))))
                     (when (and (not ohit) (> nc 0) (not (field pkr empty-range))
                                (not (field pkr is-point)) (not (field fi not-indexed)))
                       (var [ch : SqlIndexChoice (SqlIndexChoice -1 #f (SqlIndexCost 0 0 0 #f #f #f #f #f))])
                       (var [lok : SqlIndexKey (SqlIndexKey (array-repeat (trunc u8 0) 256) (bytes-empty) 0)])
                       (var [hik : SqlIndexKey (SqlIndexKey (array-repeat (trunc u8 0) 256) (bytes-empty) 0)])
                       (var [trows : i64 0])
                       (qp-choose-index! env bind idxs stm cp nc (field fi not-indexed)
                                         (field fi indexed-by) #f #t amask ch lok hik trows)
                       (mvcc_qp_clear_err env)
                       (let* ([best0 (if (or (field pkr has-lo) (field pkr has-hi))
                                         (field pkr est-rows) (field pkr table-rows))]
                              [best (if (and (>= (field ch slot) 0) (< (field (field ch cost) rows) best0))
                                        (field (field ch cost) rows) best0)])
                         (mut-set! obest best)))))))]
            [(QpTryOrderedExplain sel c oid orows) (mvcc_qp_try_ordered env sel c oid orows)]
            [(QpRunDpJoin c oid orows) (mvcc_qp_try_dp_join env c oid orows)]
            [(QpDescribeSingle fidx is_dml hc cm oid orows)
             (var [conj : (Vec (Ptr SqlExpr)) (vec-new #:types ((Ptr SqlExpr)))])
             (var [tm-own : (Ptr SqlTable) (null-ptr SqlTable)])
             (if is_dml
                 (begin
                   (let-view ([(ws wn) (optional-box-view (field st where-expr))])
                     (when (> wn 0) (let-view ([we (slice-at ws 0)]) (qp-collect-conj-vec! we conj))))
                   (let ([tm-raw (mvcc_qp_resolve_table env null-u8 #t (cstr-raw-ptr (field st table-name)) tm-own)]
                         [emp-cs (cstring-null)])
                     (let-view ([(cs cn) (vec-slice conj)])
                       (bridge-explain-single-table!
                         env tm-raw null-u8 idxs
                         (if (> cn 0) (slice-as-ptr cs) (null-ptr (Ptr (Ptr SqlExpr)))) (trunc i32 cn)
                         orows oid 0 tm-own emp-cs emp-cs emp-cs #f #f 0))))
                 (let-view ([(ss sn) (optional-box-view (field st select))])
                   (when (> sn 0)
                     (let-view ([sel (slice-at ss 0)] [(cs cn) (boxed-slice-view (field sel cores))])
                       (when (> cn 0)
                         (let-view ([c0 (slice-at cs 0)] [(fs fn) (boxed-slice-view (field c0 from))])
                           (when (and (>= fidx 0) (< (zext u64 fidx) fn))
                             (let-view ([fi (slice-at fs (zext u64 fidx))])
                               (let-view ([(ws wn) (optional-box-view (field c0 where-expr))])
                                 (when (> wn 0) (let-view ([we (slice-at ws 0)]) (qp-collect-conj-vec! we conj))))
                               (let ([fi-raw (ptr-cast u8 (ref-as-ptr fi))]
                                     [tm-raw (mvcc_qp_resolve_table env (ptr-cast u8 (ref-as-ptr fi)) #f null-u8 tm-own)])
                                 (let-view ([(cjs cjn) (vec-slice conj)])
                                   (bridge-explain-single-table!
                                     env tm-raw fi-raw idxs
                                     (if (> cjn 0) (slice-as-ptr cjs) (null-ptr (Ptr (Ptr SqlExpr)))) (trunc i32 cjn)
                                     orows oid 0 tm-own (field fi table-name) (field fi alias)
                                     (field fi indexed-by) (field fi not-indexed) hc cm)))))))))))]))))))

;; ============================================================================
;; Wave 5 Step 4: Transactional DDL & Extended ALTER TABLE Engine
;; (`sqlite/sql-ddl-engine.rkt`)
;; ============================================================================

(import-c (mvcc_ddl_cb_set_error [db : (Ptr u8)] [code : i32] [msg : (Ptr u8)] [n : u64]) -> Unit)
(import-c (mvcc_ddl_cb_missing_coll [db : (Ptr u8)] [name : (Ptr u8)] [n : u64]) -> i32)
(import-c (mvcc_ddl_cb_cat_ptrs [cat : u64]
                                [out_idxs : (Mut (Ptr SqlIndexes))]
                                [out_trigs : (Mut (Ptr SqlDefinitions))]
                                [out_views : (Mut (Ptr SqlDefinitions))]
                                [out_enums : (Mut (Ptr SqlEnums))]) -> Unit)
(import-c (mvcc_ddl_cb_tm_owner [tm : u64]) -> (Ptr SqlTable))
(import-c (mvcc_ddl_cb_cat_clone [src : u64] [min_cap : i32]) -> u64)
(import-c (mvcc_ddl_cb_cat_release [cat : u64]) -> Unit)
(import-c (mvcc_ddl_cb_cat_find_table [cat : u64] [name : (Ptr u8)] [n : u64] [out_tid : (Mut i32)]) -> u64)
(import-c (mvcc_ddl_cb_cat_find_view [cat : u64] [name : (Ptr u8)] [n : u64] [out_name : (Mut Bytes)]) -> u64)
(import-c (mvcc_ddl_cb_cat_table_count [cat : u64]) -> i32)
(import-c (mvcc_ddl_cb_cat_table_at [cat : u64] [tid : i32]) -> u64)
(import-c (mvcc_ddl_cb_cat_set_table [cat : u64] [tid : i32] [tm : u64]) -> Unit)
(import-c (mvcc_ddl_cb_parse_table [cat : u64] [tid : i32] [sql : (Ptr u8)] [n : u64]
                                   [out_err : (Mut Bytes)]) -> u64)
(import-c (mvcc_ddl_cb_release_table [tm : u64]) -> Unit)
(import-c (mvcc_ddl_cb_set_table_id [tm : u64] [tid : i32]) -> Unit)
(import-c (mvcc_ddl_cb_temp_find [db : (Ptr u8)] [name : (Ptr u8)] [n : u64] [is_view : bool]) -> bool)
(import-c (mvcc_ddl_cb_eval_checks [db : (Ptr u8)] [sdb : (Ptr u8)] [tx : (Ptr u8)]
                                   [cat : u64] [tm : u64] [rid : i64] [row : (Ptr SqlResultCell)]) -> i32)
(import-c (mvcc_ddl_cb_check_fk [db : (Ptr u8)] [sdb : (Ptr u8)] [tx : (Ptr u8)]
                                [cat : u64] [tm : u64] [view : (Ref SqlWriteView)]) -> i32)
(import-c (mvcc_ddl_cb_eval_using [db : (Ptr u8)] [sdb : (Ptr u8)] [tx : (Ptr u8)]
                                  [cat : u64] [tm : u64] [rid : i64] [row : (Ptr SqlResultCell)]
                                  [expr : (Ref SqlExpr)] [sid : u64] [out : (Mut SqlResultCell)]) -> i32)
(import-c (mvcc_ddl_cb_eval_gen [db : (Ptr u8)] [sdb : (Ptr u8)] [tx : (Ptr u8)]
                                [cat : u64] [tm : u64] [rid : i64] [row : (Ptr SqlResultCell)]) -> i32)
(import-c (mvcc_ddl_cb_stage_pop_index [db : (Ptr u8)] [eng : (Ptr u8)] [tx : (Ptr u8)]
                                       [tm : u64] [im : (Mut SqlIndex)]) -> i32)
(import-c (mvcc_ddl_cb_backfill_virtual [db : (Ptr u8)] [eng : (Ptr u8)] [tx : (Ptr u8)]
                                        [cur_cat : u64] [old_tm : u64] [new_tm : u64]) -> i32)
(import-c (mvcc_ddl_cb_check_view_foreign [db : (Ptr u8)] [vm : (Ref SqlDefinition)]
                                          [own_sc : (Ptr u8)]) -> i32)
(import-c (mvcc_ddl_cb_set_deferred_fk [db : (Ptr u8)]) -> Unit)
(import-c (mvcc_ddl_cb_page_err [db : (Ptr u8)] [perr : i32]) -> i32)
(import-c (mvcc_ddl_cb_alloc_scope_id) -> u64)

(define-fn (ddl-slice-ptr [s : (Ref (Slice u8 n))] [n : u64]) -> (Ptr u8) #:inline always
  (if (> n 0) (unsafe (slice-as-ptr s)) (unsafe (null-ptr u8))))

(define-fn (ddl-cstr-len-b [b : (Ref Bytes)]) -> u64
  (let-view ([(s n) (bytes-slice b)])
    (loop ([i : u64 0]) #:invariant (<= i n)
      (if (and (< i n) (!= (slice-ref s i) 0)) (recur (+! i 1)) i))))

(define-fn (ddl-report-missing-coll [db : (Ptr u8)] [tm : (Ref SqlTable)] [ci : i32]) -> i32
  (when (< ci 0) (return 1))
  (let ([u (zext u64 ci)])
    (with-view ([tcols tm -> cols])
      (let-view ([(cs cn) (vec-slice tcols)])
        (if (< u cn)
            (let-view ([cm (slice-at cs u)])
              (with-view ([cname cm -> custom-name])
                (let ([cl (ddl-cstr-len-b cname)])
                  (let-view ([(s sn) (bytes-slice cname)])
                    (let ([tk (min cl sn)])
                      (mvcc_ddl_cb_missing_coll db (if (> tk 0) (unsafe (slice-as-ptr s)) (unsafe (null-ptr u8))) tk))))))
            1)))))

(define-fn (ddl-err-b! [db : (Ptr u8)] [code : i32] [b : (Ref Bytes)]) -> Unit
  (let ([cl (ddl-cstr-len-b b)])
    (let-view ([(s n) (bytes-slice b)])
      (let ([tk (min cl n)])
        (mvcc_ddl_cb_set_error db code (if (> tk 0) (unsafe (slice-as-ptr s)) (unsafe (null-ptr u8))) tk)))))

(define-fn (ddl-err-sl! [db : (Ptr u8)] [code : i32] [s : (Ref (Slice u8 n))] [n : u64]) -> Unit
  (mvcc_ddl_cb_set_error db code (ddl-slice-ptr s n) n))

(define-fn (ddl-err-cstr-buf! [db : (Ptr u8)] [code : i32] [ebuf : (Ref (Slice u8 n))] [n : u64]
                              [fb : (Ref (Slice u8 fn))] [fn : u64]) -> Unit
  (var [el : u64 0])
  (loop ([i : u64 0]) #:invariant (<= i n)
    (when (< i n)
      (if (!= (slice-ref ebuf i) 0)
          (begin (set! el (+! i 1)) (recur (+! i 1)))
          (void))))
  (let ([k (min el n)])
    (if (> k 0)
        (let-view ([sub (sub-slice ebuf 0 k)])
          (mvcc_ddl_cb_set_error db code (ddl-slice-ptr sub k) k))
        (mvcc_ddl_cb_set_error db code (ddl-slice-ptr fb fn) fn))))

(define-fn (ddl-bridge-drop-table-fk! [db : (Ptr u8)] [tx : (Mut TxState)] [cur-cat : u64]
                                      [existing-tok : u64] [existing-tid : u32]
                                      [fk-enabled : bool] [explicit-tx : bool]
                                      [defer-fks : bool] [flag : (Ptr u8)]) -> i32
  (when (not fk-enabled) (return 0))
  (let ([ep (mvcc_ddl_cb_tm_owner existing-tok)]
        [nt (mvcc_ddl_cb_cat_table_count cur-cat)])
    (when (unsafe (ptr-null? ep)) (return 0))
    (unsafe
      (let ([es (slice-from-raw-parts ep 1)])
        (let-view ([etm (slice-at es 0)])
          (var [rc : i32 0])
          (var [t : i32 0])
          (loop ()
            (when (and (= rc 0) (< t nt))
              (let ([ctok (mvcc_ddl_cb_cat_table_at cur-cat t)])
                (when (and (!= ctok 0) (!= (zext u32 t) existing-tid))
                  (let ([cp (mvcc_ddl_cb_tm_owner ctok)])
                    (when (not (ptr-null? cp))
                      (let ([cs (slice-from-raw-parts cp 1)])
                        (let-view ([ctm (slice-at cs 0)])
                          (when (> (field (field ctm layout) n-fks) 0)
                            (var [deferred : bool #f])
                            (set! rc
                              (handle (sql-schema-check-drop! tx (zext u32 t) ctm etm explicit-tx defer-fks deferred)
                                [(WriteInterrupted) (sqlite-interrupted? flag)]))
                            (when deferred (mvcc_ddl_cb_set_deferred_fk db))
                            (when (!= rc 0)
                              (let ([perr (sqlite_io_take_page_err)])
                                (if (!= perr 0)
                                    (set! rc (mvcc_ddl_cb_page_err db perr))
                                    (let ([msg (cond
                                                 [(= rc 787) (bytes-lit "FOREIGN KEY constraint failed")]
                                                 [(= rc 11)  (bytes-lit "corrupt record")]
                                                 [(= rc 9)   (bytes-lit "interrupted")]
                                                 [else       (bytes-lit "table scan error")])])
                                      (ddl-err-b! db rc msg))))))))))))
              (set! t (+ t 1))
              (recur)))
          rc)))))

(define-fn (ddl-bridge-create-index! [db : (Ptr u8)] [eng-p : (Ptr u8)] [tx-p : (Ptr u8)]
                                     [tx : (Mut TxState)] [new-cat : u64] [tm : u64] [tid : u32]
                                     [rs : (Ref (Slice u8 rn))] [rn : u64] [repl : bool]) -> i32
  (var [ix : (Ptr SqlIndexes) (unsafe (null-ptr SqlIndexes))])
  (var [tr : (Ptr SqlDefinitions) (unsafe (null-ptr SqlDefinitions))])
  (var [vw : (Ptr SqlDefinitions) (unsafe (null-ptr SqlDefinitions))])
  (var [en : (Ptr SqlEnums) (unsafe (null-ptr SqlEnums))])
  (mvcc_ddl_cb_cat_ptrs new-cat ix tr vw en)
  (let ([tp (mvcc_ddl_cb_tm_owner tm)])
    (when (or (unsafe (ptr-null? tp)) (unsafe (ptr-null? ix))) (return 1))
    (unsafe
      (let ([ts (slice-from-raw-parts tp 1)] [is (slice-from-raw-parts ix 1)])
        (let-view ([t (slice-at ts 0)])
          (let-view #:mut ([idxs (slice-at is 0)])
            (var [ebuf : (Array u8 256) (array-repeat (trunc u8 0) 256)])
            (var [im : SqlIndex (let-view #:mut ([es (array-slice ebuf)]) (sql-index-parse rs rn es 256))])
            (when (= (field im ncols) 0)
              (let ([fb (bytes-lit "invalid CREATE INDEX")])
                (let-view ([es (array-slice ebuf)] [(fs fn) (bytes-slice fb)])
                  (ddl-err-cstr-buf! db 1 es 256 fs fn)))
              (return 1))
            (var [mcol : (Array u8 128) (array-repeat (trunc u8 0) 128)])
            (unless (let-view #:mut ([ms (array-slice mcol)]) (sql-index-bind! im t ms 128))
              (var [msg : Bytes (bytes-empty)])
              (let ([pfx (bytes-lit "no such column: ")])
                (let-view ([(ps pn) (bytes-slice pfx)]) (bytes-append-slice! msg ps pn)))
              (loop ([k : u64 0]) #:invariant (<= k 128)
                (when (< k 128)
                  (let ([ch (array-ref mcol k)])
                    (when (!= ch 0) (bytes-push! msg ch) (recur (+! k 1))))))
              (ddl-err-b! db 1 msg)
              (return 1))
            (when (and (!= (field (field t layout) without-rowid) 0) (!= (field im index-kind) 0))
              (let ([m (bytes-lit "FTS/vector indexes are not supported on WITHOUT ROWID tables")])
                (ddl-err-b! db 1 m))
              (return 1))
            (let ([prc (mvcc_ddl_cb_stage_pop_index db eng-p tx-p tm im)])
              (when (< prc 0) (return (ddl-report-missing-coll db t (- -1 prc))))
              (when (!= prc 0)
                (if (= (bitand prc #xFF) 19)
                    (if (or (= (field im index-kind) 2) (= (field im index-kind) 3))
                        (let ([m (bytes-lit "vector dimension or format mismatch")])
                          (ddl-err-b! db 19 m))
                        (begin
                          (var [ucols : (Array u8 512) (array-repeat (trunc u8 0) 512)])
                          (let-view #:mut ([us (array-slice ucols)]) (sql-unique-columns! im t us 512))
                          (var [msg : Bytes (bytes-empty)])
                          (let ([pfx (bytes-lit "UNIQUE constraint failed: ")])
                            (let-view ([(ps pn) (bytes-slice pfx)]) (bytes-append-slice! msg ps pn)))
                          (loop ([k : u64 0]) #:invariant (<= k 512)
                            (when (< k 512)
                              (let ([ch (array-ref ucols k)])
                                (when (!= ch 0) (bytes-push! msg ch) (recur (+! k 1))))))
                          (ddl-err-b! db 2067 msg)))
                    (begin
                      (var [msg : Bytes (bytes-empty)])
                      (let ([pfx (bytes-lit "failed to populate index ")])
                        (let-view ([(ps pn) (bytes-slice pfx)]) (bytes-append-slice! msg ps pn)))
                      (with-view ([inm im -> name])
                        (let ([il (ddl-cstr-len-b inm)])
                          (let-view ([(is2 in2) (bytes-slice inm)])
                            (let ([tk (min il in2)])
                              (when (> tk 0)
                                (let-view ([sub (sub-slice is2 0 tk)])
                                  (bytes-append-slice! msg sub tk)))))))
                      (ddl-err-b! db prc msg)))
                (return prc))
              (when repl (sql-repl-stage-ddl-create-index! tx tid im))
              (sql-index-put! idxs im)
              0)))))))

(define-fn (ddl-bridge-put-def! [db : (Ptr u8)] [eng : (Ref DbEngine)] [tx : (Mut TxState)]
                                [own-sc : (Ptr u8)] [new-cat : u64] [is-view : bool]
                                [check-foreign : bool] [rs : (Ref (Slice u8 rn))] [rn : u64]
                                [repl : bool]) -> i32
  (var [ix : (Ptr SqlIndexes) (unsafe (null-ptr SqlIndexes))])
  (var [tr : (Ptr SqlDefinitions) (unsafe (null-ptr SqlDefinitions))])
  (var [vw : (Ptr SqlDefinitions) (unsafe (null-ptr SqlDefinitions))])
  (var [en : (Ptr SqlEnums) (unsafe (null-ptr SqlEnums))])
  (mvcc_ddl_cb_cat_ptrs new-cat ix tr vw en)
  (let ([dp (if is-view vw tr)])
    (when (unsafe (ptr-null? dp)) (return 1))
    (unsafe
      (let ([ds (slice-from-raw-parts dp 1)])
        (let-view #:mut ([defs (slice-at ds 0)])
          (var [ebuf : (Array u8 256) (array-repeat (trunc u8 0) 256)])
          (var [def : SqlDefinition
                 (let-view #:mut ([es (array-slice ebuf)])
                   (sql-parse-definition rs rn is-view es 256))])
          (when (= (with-view ([nm def -> name]) (bytes-len nm)) 0)
            (let ([fb (if is-view (bytes-lit "invalid CREATE VIEW") (bytes-lit "invalid CREATE TRIGGER"))])
              (let-view ([es (array-slice ebuf)] [(fs fn) (bytes-slice fb)])
                (ddl-err-cstr-buf! db 1 es 256 fs fn)))
            (return 1))
          (when (and is-view check-foreign)
            (let ([frc (mvcc_ddl_cb_check_view_foreign db def own-sc)])
              (when (!= frc 0) (return frc))))
          (var [dname : Bytes (bytes-empty)])
          (with-view ([nm def -> name])
            (let ([nl (ddl-cstr-len-b nm)])
              (let-view ([(ns nb) (bytes-slice nm)])
                (let ([tk (min nl nb)])
                  (when (> tk 0) (let-view ([sub (sub-slice ns 0 tk)]) (bytes-append-slice! dname sub tk)))))))
          (let ([rc (sql-ddl-put-definition! eng tx defs def)])
            (when (!= rc 0)
              (ddl-err-b! db rc (if is-view (bytes-lit "failed to stage CREATE VIEW")
                                            (bytes-lit "failed to stage CREATE TRIGGER")))
              (return rc))
            (when repl
              (let ([slot (let-view ([(ns nn) (bytes-slice dname)]) (sql-definition-find defs ns nn))])
                (when (>= slot 0)
                  (with-view ([ents defs -> entries])
                    (let-view ([(exs enx) (vec-slice ents)])
                      (let ([su (zext u64 slot)])
                        (when (< su enx)
                          (let-view ([sh (slice-at exs su)] [stored (shared-deref sh)])
                            (if is-view
                                (sql-repl-stage-ddl-create-view! tx stored)
                                (sql-repl-stage-ddl-create-trigger! tx stored))))))))))
            0))))))

(export-c (mvcc_ddl_stage_schema_change
            [db : (Ptr u8)] [sdb : (Ptr u8)]
            [eng : (Ref DbEngine)] [tx0 : (Mut TxState)]
            [colls : (Ref SqlCollations)] [flag : (Ptr u8)]
            [own_sc : (Ptr u8)] [is_temp_target : bool] [repl_on : bool]
            [fk_enabled : bool] [explicit_tx : bool] [defer_fks : bool]
            [cur_cat : u64] [st : (Ref SqlStatement)]
            [out_new_cat : (Mut u64)]) -> i32
  (let ([eng-p (unsafe (ptr-cast u8 (ref-as-ptr eng)))])
    (handle
      (sql-ddl-stage-schema-change! eng tx0 cur_cat st is_temp_target repl_on out_new_cat)
      [(DdlSetError code msg n) (ddl-err-sl! db code msg n)]
      [(DdlCatClone src mc) (mvcc_ddl_cb_cat_clone src mc)]
      [(DdlCatRelease c) (mvcc_ddl_cb_cat_release c)]
      [(DdlCatFindTable c nm n otid) (mvcc_ddl_cb_cat_find_table c (ddl-slice-ptr nm n) n otid)]
      [(DdlCatFindView c nm n onm) (mvcc_ddl_cb_cat_find_view c (ddl-slice-ptr nm n) n onm)]
      [(DdlCatFindViewSlot c nm n)
       (var [ix : (Ptr SqlIndexes) (unsafe (null-ptr SqlIndexes))])
       (var [tr : (Ptr SqlDefinitions) (unsafe (null-ptr SqlDefinitions))])
       (var [vw : (Ptr SqlDefinitions) (unsafe (null-ptr SqlDefinitions))])
       (var [en : (Ptr SqlEnums) (unsafe (null-ptr SqlEnums))])
       (mvcc_ddl_cb_cat_ptrs c ix tr vw en)
       (if (unsafe (ptr-null? vw))
           -1
           (unsafe
             (let ([s (slice-from-raw-parts vw 1)])
               (let-view ([v (slice-at s 0)])
                 (sql-definition-find v nm n)))))]
      [(DdlCatFindIndex c nm n)
       (var [ix : (Ptr SqlIndexes) (unsafe (null-ptr SqlIndexes))])
       (var [tr : (Ptr SqlDefinitions) (unsafe (null-ptr SqlDefinitions))])
       (var [vw : (Ptr SqlDefinitions) (unsafe (null-ptr SqlDefinitions))])
       (var [en : (Ptr SqlEnums) (unsafe (null-ptr SqlEnums))])
       (mvcc_ddl_cb_cat_ptrs c ix tr vw en)
       (if (unsafe (ptr-null? ix))
           -1
           (unsafe
             (let ([s (slice-from-raw-parts ix 1)])
               (let-view ([v (slice-at s 0)])
                 (sql-index-find v nm n)))))]
      [(DdlCatFindTrigger c nm n)
       (var [ix : (Ptr SqlIndexes) (unsafe (null-ptr SqlIndexes))])
       (var [tr : (Ptr SqlDefinitions) (unsafe (null-ptr SqlDefinitions))])
       (var [vw : (Ptr SqlDefinitions) (unsafe (null-ptr SqlDefinitions))])
       (var [en : (Ptr SqlEnums) (unsafe (null-ptr SqlEnums))])
       (mvcc_ddl_cb_cat_ptrs c ix tr vw en)
       (if (unsafe (ptr-null? tr))
           -1
           (unsafe
             (let ([s (slice-from-raw-parts tr 1)])
               (let-view ([v (slice-at s 0)])
                 (sql-definition-find v nm n)))))]
      [(DdlCatTableCount c) (mvcc_ddl_cb_cat_table_count c)]
      [(DdlCatTableAt c tid) (mvcc_ddl_cb_cat_table_at c tid)]
      [(DdlCatSetTable c tid tm) (mvcc_ddl_cb_cat_set_table c tid tm)]
      [(DdlParseTable c tid sq n oerr) (mvcc_ddl_cb_parse_table c tid (ddl-slice-ptr sq n) n oerr)]
      [(DdlReleaseTable tm) (mvcc_ddl_cb_release_table tm)]
      [(DdlTempFindTable nm n) (mvcc_ddl_cb_temp_find db (ddl-slice-ptr nm n) n #f)]
      [(DdlTempFindView nm n) (mvcc_ddl_cb_temp_find db (ddl-slice-ptr nm n) n #t)]
      [(DdlTmInfo tm out)
       (let ([p (mvcc_ddl_cb_tm_owner tm)])
         (when (not (unsafe (ptr-null? p)))
           (unsafe
             (let ([s (slice-from-raw-parts p 1)])
               (let-view ([t (slice-at s 0)]) (sql-ddl-tm-info! t out))))))]
      [(DdlTmFindCol tm nm n)
       (let ([p (mvcc_ddl_cb_tm_owner tm)])
         (if (unsafe (ptr-null? p))
             -1
             (unsafe
               (let ([s (slice-from-raw-parts p 1)])
                 (let-view ([t (slice-at s 0)]) (sql-table-column t nm n))))))]
      [(DdlTmColMeta tm ci og opk onm)
       (bytes-clear! onm)
       (let ([p (mvcc_ddl_cb_tm_owner tm)])
         (when (and (>= ci 0) (not (unsafe (ptr-null? p))))
           (unsafe
             (let ([s (slice-from-raw-parts p 1)])
               (let-view ([t (slice-at s 0)])
                 (with-view ([cols t -> cols])
                   (let-view ([(cs cn) (vec-slice cols)])
                     (let ([u (zext u64 ci)])
                       (when (< u cn)
                         (let-view ([cm (slice-at cs u)])
                           (mut-set! og (field cm gen-kind))
                           (mut-set! opk (field cm is-pk))
                           (with-view ([cnm cm -> name])
                             (let ([cl (ddl-cstr-len-b cnm)])
                               (let-view ([(bs bn) (bytes-slice cnm)])
                                 (let ([tk (min cl bn)])
                                   (when (> tk 0)
                                     (let-view ([sub (sub-slice bs 0 tk)])
                                       (bytes-append-slice! onm sub tk)))))))))))))))))]
      [(DdlTmColUniqDiff t1 t2)
       (let ([p1 (mvcc_ddl_cb_tm_owner t1)] [p2 (mvcc_ddl_cb_tm_owner t2)])
         (if (or (unsafe (ptr-null? p1)) (unsafe (ptr-null? p2)))
             #f
             (unsafe
               (let ([s1 (slice-from-raw-parts p1 1)] [s2 (slice-from-raw-parts p2 1)])
                 (let-view ([r1 (slice-at s1 0)] [r2 (slice-at s2 0)])
                   (sql-ddl-cols-uniq-diff? r1 r2))))))]
      [(DdlBackfillVirtualCol tx c ot nt)
       (mvcc_ddl_cb_backfill_virtual db (unsafe (ptr-cast u8 (ref-as-ptr eng)))
                                     (unsafe (ptr-cast u8 (mut-as-ptr tx))) c ot nt)]
      [(DdlBridgeCreateTable tx cat tm repl out-tid)
       (var [ix : (Ptr SqlIndexes) (unsafe (null-ptr SqlIndexes))])
       (var [tr : (Ptr SqlDefinitions) (unsafe (null-ptr SqlDefinitions))])
       (var [vw : (Ptr SqlDefinitions) (unsafe (null-ptr SqlDefinitions))])
       (var [en : (Ptr SqlEnums) (unsafe (null-ptr SqlEnums))])
       (mvcc_ddl_cb_cat_ptrs cat ix tr vw en)
       (let ([tp (mvcc_ddl_cb_tm_owner tm)])
         (if (or (unsafe (ptr-null? tp)) (unsafe (ptr-null? ix)))
             (begin (mvcc_ddl_cb_release_table tm) 1)
             (unsafe
               (let ([ts (slice-from-raw-parts tp 1)] [is (slice-from-raw-parts ix 1)])
                 (let-view ([t (slice-at ts 0)])
                   (let-view #:mut ([idxs (slice-at is 0)])
                     (let ([tid (sql-ddl-create! eng tx t idxs)])
                       (if (< tid 0)
                           (let ([erc : i32 (if (= tid -2) 1 13)])
                             (var [msg : Bytes (bytes-empty)])
                             (let ([p1 (bytes-lit "failed to create table ")]
                                   [p2 (bytes-lit " or its indexes")])
                               (let-view ([(s1 n1) (bytes-slice p1)] [(s2 n2) (bytes-slice p2)])
                                 (bytes-append-slice! msg s1 n1)
                                 (with-view ([tn t -> name])
                                   (let ([tl (ddl-cstr-len-b tn)])
                                     (let-view ([(ts2 tn2) (bytes-slice tn)])
                                       (let ([tk (min tl tn2)])
                                         (when (> tk 0)
                                           (let-view ([sub (sub-slice ts2 0 tk)])
                                             (bytes-append-slice! msg sub tk)))))))
                                 (bytes-append-slice! msg s2 n2)))
                             (ddl-err-b! db erc msg)
                             (mvcc_ddl_cb_release_table tm)
                             erc)
                           (begin
                             (mvcc_ddl_cb_set_table_id tm tid)
                             (mvcc_ddl_cb_cat_set_table cat tid tm)
                             (mut-set! out-tid tid)
                             (when repl (sql-repl-stage-ddl-create-table! tx t (zext u32 tid)))
                             0)))))))))]
      [(DdlBridgeUpdateTable tx tid tm)
       (let ([tp (mvcc_ddl_cb_tm_owner tm)])
         (if (unsafe (ptr-null? tp))
             #f
             (unsafe
               (let ([ts (slice-from-raw-parts tp 1)])
                 (let-view ([t (slice-at ts 0)])
                   (sql-ddl-update! tx tid t))))))]
      [(DdlBridgeDropTable tx cat tm tid seq-tid repl)
       (var [ix : (Ptr SqlIndexes) (unsafe (null-ptr SqlIndexes))])
       (var [tr : (Ptr SqlDefinitions) (unsafe (null-ptr SqlDefinitions))])
       (var [vw : (Ptr SqlDefinitions) (unsafe (null-ptr SqlDefinitions))])
       (var [en : (Ptr SqlEnums) (unsafe (null-ptr SqlEnums))])
       (mvcc_ddl_cb_cat_ptrs cat ix tr vw en)
       (let ([tp (mvcc_ddl_cb_tm_owner tm)])
         (if (or (unsafe (ptr-null? tp)) (unsafe (ptr-null? ix)) (unsafe (ptr-null? tr)))
             #f
             (unsafe
               (let ([ts (slice-from-raw-parts tp 1)]
                     [is (slice-from-raw-parts ix 1)]
                     [trs (slice-from-raw-parts tr 1)])
                 (let-view ([t (slice-at ts 0)])
                   (let-view #:mut ([idxs (slice-at is 0)] [trigs (slice-at trs 0)])
                     (let ([prev-supp (tx-set-repl-suppress! tx #t)])
                       (let ([ok (sql-ddl-drop! tx t idxs trigs seq-tid)])
                         (ignore (tx-set-repl-suppress! tx prev-supp))
                         (when ok
                           (mvcc_ddl_cb_cat_set_table cat (trunc i32 tid) 0)
                           (when repl
                             (with-view ([tn t -> name])
                               (let ([tl (ddl-cstr-len-b tn)])
                                 (let-view ([(ts2 tn2) (bytes-slice tn)])
                                   (let ([tk (min tl tn2)])
                                     (let-view ([sub (sub-slice ts2 0 tk)])
                                       (sql-repl-stage-ddl-drop-table! tx tid sub tk))))))))
                         ok))))))))]
      [(DdlBridgeDropTableFk tx cur-cat tm tid)
       (ddl-bridge-drop-table-fk! db tx cur-cat tm tid fk_enabled explicit_tx defer_fks flag)]
      [(DdlBridgeMissingColl tm start)
       (let ([tp (mvcc_ddl_cb_tm_owner tm)])
         (if (unsafe (ptr-null? tp))
             0
             (unsafe
               (let ([ts (slice-from-raw-parts tp 1)])
                 (let-view ([t (slice-at ts 0)])
                   (let ([m (sql-missing-collation colls t start)])
                     (if (>= m 0) (ddl-report-missing-coll db t m) 0)))))))]
      [(DdlBridgeAddCheck tx tm ntm tid why)
       (let ([p1 (mvcc_ddl_cb_tm_owner tm)] [p2 (mvcc_ddl_cb_tm_owner ntm)])
         (if (or (unsafe (ptr-null? p1)) (unsafe (ptr-null? p2)))
             -1
             (unsafe
               (let ([s1 (slice-from-raw-parts p1 1)] [s2 (slice-from-raw-parts p2 1)])
                 (let-view ([t1 (slice-at s1 0)] [t2 (slice-at s2 0)])
                   (sql-add-check! tx tid t1 t2 why))))))]
      [(DdlBridgeAddSource tm cs cn out)
       (let ([tp (mvcc_ddl_cb_tm_owner tm)])
         (if (unsafe (ptr-null? tp))
             #f
             (unsafe
               (let ([ts (slice-from-raw-parts tp 1)])
                 (let-view ([t (slice-at ts 0)])
                   (sql-add-source! t cs cn out))))))]
      [(DdlBridgeSchemaCopy tx old-tid new-tid ntm new-cat)
       (var [ix : (Ptr SqlIndexes) (unsafe (null-ptr SqlIndexes))])
       (var [tr : (Ptr SqlDefinitions) (unsafe (null-ptr SqlDefinitions))])
       (var [vw : (Ptr SqlDefinitions) (unsafe (null-ptr SqlDefinitions))])
       (var [en : (Ptr SqlEnums) (unsafe (null-ptr SqlEnums))])
       (mvcc_ddl_cb_cat_ptrs new-cat ix tr vw en)
       (let ([tp (mvcc_ddl_cb_tm_owner ntm)])
         (if (or (unsafe (ptr-null? tp)) (unsafe (ptr-null? ix)))
             1
             (unsafe
               (let ([ts (slice-from-raw-parts tp 1)] [is (slice-from-raw-parts ix 1)])
                 (let-view ([t (slice-at ts 0)] [idxs (slice-at is 0)])
                   (let ([prev-supp (tx-set-repl-suppress! tx #t)])
                     (let ([rc (sql-schema-copy! eng tx old-tid new-tid t idxs)])
                       (ignore (tx-set-repl-suppress! tx prev-supp))
                       rc)))))))]
      [(DdlBridgeAlterDeps tx old-tm ntm tid col src-cat dst-cat ocs ocn nns nnn)
       (var [six : (Ptr SqlIndexes) (unsafe (null-ptr SqlIndexes))])
       (var [str : (Ptr SqlDefinitions) (unsafe (null-ptr SqlDefinitions))])
       (var [svw : (Ptr SqlDefinitions) (unsafe (null-ptr SqlDefinitions))])
       (var [sen : (Ptr SqlEnums) (unsafe (null-ptr SqlEnums))])
       (var [dix : (Ptr SqlIndexes) (unsafe (null-ptr SqlIndexes))])
       (var [dtr : (Ptr SqlDefinitions) (unsafe (null-ptr SqlDefinitions))])
       (var [dvw : (Ptr SqlDefinitions) (unsafe (null-ptr SqlDefinitions))])
       (var [den : (Ptr SqlEnums) (unsafe (null-ptr SqlEnums))])
       (mvcc_ddl_cb_cat_ptrs src-cat six str svw sen)
       (mvcc_ddl_cb_cat_ptrs dst-cat dix dtr dvw den)
       (let ([op (mvcc_ddl_cb_tm_owner old-tm)] [np (mvcc_ddl_cb_tm_owner ntm)])
         (if (or (unsafe (ptr-null? op)) (unsafe (ptr-null? np))
                 (unsafe (ptr-null? six)) (unsafe (ptr-null? str))
                 (unsafe (ptr-null? dix)) (unsafe (ptr-null? dtr)))
             1
             (unsafe
               (let ([os (slice-from-raw-parts op 1)] [ns (slice-from-raw-parts np 1)]
                     [sis (slice-from-raw-parts six 1)] [sts (slice-from-raw-parts str 1)]
                     [dis (slice-from-raw-parts dix 1)] [dts (slice-from-raw-parts dtr 1)])
                 (let-view ([ot (slice-at os 0)] [nt (slice-at ns 0)]
                            [sidxs (slice-at sis 0)] [strigs (slice-at sts 0)])
                   (let-view #:mut ([didxs (slice-at dis 0)] [dtrigs (slice-at dts 0)])
                     (var [ebuf : (Array u8 256) (array-repeat (trunc u8 0) 256)])
                     (let ([rc (let-view #:mut ([es (array-slice ebuf)])
                                 (handle
                                   (sql-alter-dependencies! eng tx ot nt tid col sidxs strigs didxs dtrigs colls es 256)
                                   [(WriteInterrupted) (sqlite-interrupted? flag)]
                                   [(SqlCollate a ao an b bo bn cl) (custom-collate a ao an b bo bn cl)]))])
                       (cond
                         [(< rc 0) (ddl-report-missing-coll db nt (- -1 rc))]
                         [(!= rc 0)
                          (let ([fb (bytes-lit "failed to rebuild dependencies during RENAME")])
                            (let-view ([es (array-slice ebuf)] [(fs fn) (bytes-slice fb)])
                              (ddl-err-cstr-buf! db rc es 256 fs fn)))
                          rc]
                         [else
                          (let ([tx-p (ptr-cast u8 (mut-as-ptr tx))])
                            (handle
                              (sql-ddl-rename-non-btree-indexes! tx sidxs didxs ot ntm nt col ocs ocn nns nnn)
                              [(DdlSetError code msg mn) (ddl-err-sl! db code msg mn)]
                              [(DdlStagePopIndex ttok im) (mvcc_ddl_cb_stage_pop_index db eng-p tx-p ttok im)]))]))))))))]
      [(DdlBridgeCreateIndex tx new-cat tm tid rs rn repl)
       (let ([tx-p (unsafe (ptr-cast u8 (mut-as-ptr tx)))])
         (ddl-bridge-create-index! db eng-p tx-p tx new-cat tm tid rs rn repl))]
      [(DdlBridgeDropIndex tx cur-cat new-cat slot repl)
       (var [six : (Ptr SqlIndexes) (unsafe (null-ptr SqlIndexes))])
       (var [str : (Ptr SqlDefinitions) (unsafe (null-ptr SqlDefinitions))])
       (var [svw : (Ptr SqlDefinitions) (unsafe (null-ptr SqlDefinitions))])
       (var [sen : (Ptr SqlEnums) (unsafe (null-ptr SqlEnums))])
       (var [dix : (Ptr SqlIndexes) (unsafe (null-ptr SqlIndexes))])
       (var [dtr : (Ptr SqlDefinitions) (unsafe (null-ptr SqlDefinitions))])
       (var [dvw : (Ptr SqlDefinitions) (unsafe (null-ptr SqlDefinitions))])
       (var [den : (Ptr SqlEnums) (unsafe (null-ptr SqlEnums))])
       (mvcc_ddl_cb_cat_ptrs cur-cat six str svw sen)
       (mvcc_ddl_cb_cat_ptrs new-cat dix dtr dvw den)
       (if (or (< slot 0) (unsafe (ptr-null? six)) (unsafe (ptr-null? dix)))
           1
           (unsafe
             (let ([ss (slice-from-raw-parts six 1)] [ds (slice-from-raw-parts dix 1)])
               (let-view ([sidxs (slice-at ss 0)])
                 (let-view #:mut ([didxs (slice-at ds 0)])
                   (with-view ([ies sidxs -> entries])
                     (let-view ([(ixs nix) (vec-slice ies)])
                       (let ([su (zext u64 slot)])
                         (if (>= su nix)
                             1
                             (let-view ([sh (slice-at ixs su)] [im (shared-deref sh)])
                               (if (field im is-autoindex)
                                   (begin
                                     (ddl-err-b! db 1 (bytes-lit "index associated with UNIQUE or PRIMARY KEY constraint cannot be dropped"))
                                     1)
                                   (if (not (sql-ddl-drop-index! tx didxs im))
                                       (begin
                                         (ddl-err-b! db 13 (bytes-lit "failed to stage DROP INDEX"))
                                         13)
                                       (begin
                                         (when repl
                                           (with-view ([inm im -> name] [tnm im -> tbl-name])
                                             (let ([il (ddl-cstr-len-b inm)] [tl (ddl-cstr-len-b tnm)])
                                               (let-view ([(is2 ibn) (bytes-slice inm)] [(ts2 tbn) (bytes-slice tnm)])
                                                 (let ([itk (min il ibn)] [ttk (min tl tbn)])
                                                   (var [ptid : i32 0])
                                                   (let ([ptm (mvcc_ddl_cb_cat_find_table cur-cat
                                                                (if (> ttk 0) (slice-as-ptr ts2) (null-ptr u8)) ttk ptid)])
                                                     (let-view ([isub (sub-slice is2 0 itk)] [tsub (sub-slice ts2 0 ttk)])
                                                       (sql-repl-stage-ddl-drop-index! tx
                                                         (if (!= ptm 0) (zext u32 ptid) 0) isub itk tsub ttk))))))))
                                         0)))))))))))))]
      [(DdlBridgePutDef tx new-cat is-view check-foreign rs rn repl)
       (ddl-bridge-put-def! db eng tx own_sc new-cat is-view check-foreign rs rn repl)]
      [(DdlBridgeDropDef tx cur-cat new-cat is-view slot repl)
       (var [six : (Ptr SqlIndexes) (unsafe (null-ptr SqlIndexes))])
       (var [str : (Ptr SqlDefinitions) (unsafe (null-ptr SqlDefinitions))])
       (var [svw : (Ptr SqlDefinitions) (unsafe (null-ptr SqlDefinitions))])
       (var [sen : (Ptr SqlEnums) (unsafe (null-ptr SqlEnums))])
       (var [dix : (Ptr SqlIndexes) (unsafe (null-ptr SqlIndexes))])
       (var [dtr : (Ptr SqlDefinitions) (unsafe (null-ptr SqlDefinitions))])
       (var [dvw : (Ptr SqlDefinitions) (unsafe (null-ptr SqlDefinitions))])
       (var [den : (Ptr SqlEnums) (unsafe (null-ptr SqlEnums))])
       (mvcc_ddl_cb_cat_ptrs cur-cat six str svw sen)
       (mvcc_ddl_cb_cat_ptrs new-cat dix dtr dvw den)
       (let ([sp (if is-view svw str)] [dp (if is-view dvw dtr)])
         (if (or (< slot 0) (unsafe (ptr-null? sp)) (unsafe (ptr-null? dp)))
             1
             (unsafe
               (let ([ss (slice-from-raw-parts sp 1)] [ds (slice-from-raw-parts dp 1)])
                 (let-view ([sdefs (slice-at ss 0)])
                   (let-view #:mut ([ddefs (slice-at ds 0)])
                     (with-view ([ents sdefs -> entries])
                       (let-view ([(exs enx) (vec-slice ents)])
                         (let ([su (zext u64 slot)])
                           (if (>= su enx)
                               1
                               (let-view ([sh (slice-at exs su)] [ex (shared-deref sh)])
                                 (if (not (sql-ddl-drop-definition! tx ddefs ex))
                                     (begin
                                       (ddl-err-b! db 13 (if is-view (bytes-lit "failed to stage DROP VIEW")
                                                                     (bytes-lit "failed to stage DROP TRIGGER")))
                                       13)
                                     (begin
                                       (when repl
                                         (with-view ([nm ex -> name] [tnm ex -> tbl-name])
                                           (let ([nl (ddl-cstr-len-b nm)] [tl (ddl-cstr-len-b tnm)])
                                             (let-view ([(ns nb) (bytes-slice nm)] [(ts tb) (bytes-slice tnm)])
                                               (let ([ntk (min nl nb)] [ttk (min tl tb)])
                                                 (let-view ([nsub (sub-slice ns 0 ntk)] [tsub (sub-slice ts 0 ttk)])
                                                   (if is-view
                                                       (sql-repl-stage-ddl-drop-view! tx nsub ntk)
                                                       (sql-repl-stage-ddl-drop-trigger! tx nsub ntk tsub ttk))))))))
                                       0)))))))))))))]
      [(DdlBridgeValidateRows tx cat tm tid nnci do-strict do-checks do-fks)
       (var [ix : (Ptr SqlIndexes) (unsafe (null-ptr SqlIndexes))])
       (var [tr : (Ptr SqlDefinitions) (unsafe (null-ptr SqlDefinitions))])
       (var [vw : (Ptr SqlDefinitions) (unsafe (null-ptr SqlDefinitions))])
       (var [en : (Ptr SqlEnums) (unsafe (null-ptr SqlEnums))])
       (mvcc_ddl_cb_cat_ptrs cat ix tr vw en)
       (let ([tp (mvcc_ddl_cb_tm_owner tm)] [emp-en (sql-enums-new)])
         (if (unsafe (ptr-null? tp))
             0
             (unsafe
               (let ([ts (slice-from-raw-parts tp 1)] [tx-p (ptr-cast u8 (mut-as-ptr tx))])
                 (let-view ([t (slice-at ts 0)]
                            [enums (raw-or-default-ref #:types (SqlEnums) en emp-en)])
                   (handle
                     (sql-ddl-validate-table-rows! tx tid cat tm t enums nnci do-strict do-checks do-fks fk_enabled)
                     [(DdlSetError code msg mn) (ddl-err-sl! db code msg mn)]
                     [(DdlEvalChecks c ttok rid row nc)
                      (mvcc_ddl_cb_eval_checks db sdb tx-p c ttok rid
                        (if (> nc 0) (slice-as-ptr row) (null-ptr SqlResultCell)))]
                     [(DdlCheckFkView c ttok v) (mvcc_ddl_cb_check_fk db sdb tx-p c ttok v)]))))))]
      [(DdlBridgeDropCollectIndexes tx cur-cat new-cat tm has-dc dc dcl out-sqls)
       (var [six : (Ptr SqlIndexes) (unsafe (null-ptr SqlIndexes))])
       (var [str : (Ptr SqlDefinitions) (unsafe (null-ptr SqlDefinitions))])
       (var [svw : (Ptr SqlDefinitions) (unsafe (null-ptr SqlDefinitions))])
       (var [sen : (Ptr SqlEnums) (unsafe (null-ptr SqlEnums))])
       (var [dix : (Ptr SqlIndexes) (unsafe (null-ptr SqlIndexes))])
       (var [dtr : (Ptr SqlDefinitions) (unsafe (null-ptr SqlDefinitions))])
       (var [dvw : (Ptr SqlDefinitions) (unsafe (null-ptr SqlDefinitions))])
       (var [den : (Ptr SqlEnums) (unsafe (null-ptr SqlEnums))])
       (mvcc_ddl_cb_cat_ptrs cur-cat six str svw sen)
       (mvcc_ddl_cb_cat_ptrs new-cat dix dtr dvw den)
       (let ([tp (mvcc_ddl_cb_tm_owner tm)])
         (if (or (unsafe (ptr-null? tp)) (unsafe (ptr-null? six)) (unsafe (ptr-null? dix)))
             1
             (unsafe
               (let ([ts (slice-from-raw-parts tp 1)] [ss (slice-from-raw-parts six 1)] [ds (slice-from-raw-parts dix 1)])
                 (let-view ([t (slice-at ts 0)] [sidxs (slice-at ss 0)])
                   (let-view #:mut ([didxs (slice-at ds 0)])
                     (sql-ddl-drop-collect-indexes! tx sidxs didxs t has-dc dc dcl out-sqls)))))))]
      [(DdlBridgeRebuildIndexes tx new-cat ntm tid idx-sqls)
       (var [ix : (Ptr SqlIndexes) (unsafe (null-ptr SqlIndexes))])
       (var [tr : (Ptr SqlDefinitions) (unsafe (null-ptr SqlDefinitions))])
       (var [vw : (Ptr SqlDefinitions) (unsafe (null-ptr SqlDefinitions))])
       (var [en : (Ptr SqlEnums) (unsafe (null-ptr SqlEnums))])
       (mvcc_ddl_cb_cat_ptrs new-cat ix tr vw en)
       (let ([tp (mvcc_ddl_cb_tm_owner ntm)])
         (if (or (unsafe (ptr-null? tp)) (unsafe (ptr-null? ix)))
             1
             (unsafe
               (let ([ts (slice-from-raw-parts tp 1)] [is (slice-from-raw-parts ix 1)]
                     [tx-p (ptr-cast u8 (mut-as-ptr tx))])
                 (let-view ([t (slice-at ts 0)])
                   (let-view #:mut ([idxs (slice-at is 0)])
                     (handle
                       (sql-ddl-rebuild-indexes! eng tx tid ntm t idxs colls idx-sqls)
                       [(WriteInterrupted) (sqlite-interrupted? flag)]
                       [(SqlCollate a ao an b bo bn cl) (custom-collate a ao an b bo bn cl)]
                       [(DdlSetError code msg mn) (ddl-err-sl! db code msg mn)]
                       [(DdlMissingCollation nm nn) (mvcc_ddl_cb_missing_coll db (ddl-slice-ptr nm nn) nn)]
                       [(DdlStagePopIndex ttok im) (mvcc_ddl_cb_stage_pop_index db eng-p tx-p ttok im)])))))))]
      [(DdlBridgeRebuildAutoindexes tx new-cat ntm tid)
       (var [ix : (Ptr SqlIndexes) (unsafe (null-ptr SqlIndexes))])
       (var [tr : (Ptr SqlDefinitions) (unsafe (null-ptr SqlDefinitions))])
       (var [vw : (Ptr SqlDefinitions) (unsafe (null-ptr SqlDefinitions))])
       (var [en : (Ptr SqlEnums) (unsafe (null-ptr SqlEnums))])
       (mvcc_ddl_cb_cat_ptrs new-cat ix tr vw en)
       (let ([tp (mvcc_ddl_cb_tm_owner ntm)])
         (if (or (unsafe (ptr-null? tp)) (unsafe (ptr-null? ix)))
             1
             (unsafe
               (let ([ts (slice-from-raw-parts tp 1)] [is (slice-from-raw-parts ix 1)])
                 (let-view ([t (slice-at ts 0)])
                   (let-view #:mut ([idxs (slice-at is 0)])
                     (let ([rc (handle (sql-ddl-rebuild-autoindexes! eng tx tid t idxs colls)
                                 [(WriteInterrupted) (sqlite-interrupted? flag)]
                                 [(SqlCollate a ao an b bo bn cl) (custom-collate a ao an b bo bn cl)])])
                       (cond
                         [(< rc 0) (ddl-report-missing-coll db t (- -1 rc))]
                         [(!= rc 0)
                          (var [msg : Bytes (bytes-empty)])
                          (let ([pfx (if (= rc 1555)
                                         (bytes-lit "PRIMARY KEY constraint failed: ")
                                         (bytes-lit "UNIQUE constraint failed: "))])
                            (let-view ([(ps pn) (bytes-slice pfx)]) (bytes-append-slice! msg ps pn)))
                          (with-view ([tn t -> name])
                            (let ([tl (ddl-cstr-len-b tn)])
                              (let-view ([(ts2 tn2) (bytes-slice tn)])
                                (let ([tk (min tl tn2)])
                                  (when (> tk 0)
                                    (let-view ([sub (sub-slice ts2 0 tk)]) (bytes-append-slice! msg sub tk)))))))
                          (ddl-err-b! db rc msg)
                          rc]
                         [else 0]))))))))]
      [(DdlBridgeRekeyIntPk tx old-tm new-tm tid)
       (let ([p1 (mvcc_ddl_cb_tm_owner old-tm)] [p2 (mvcc_ddl_cb_tm_owner new-tm)])
         (if (or (unsafe (ptr-null? p1)) (unsafe (ptr-null? p2)))
             1
             (unsafe
               (let ([s1 (slice-from-raw-parts p1 1)] [s2 (slice-from-raw-parts p2 1)])
                 (let-view ([t1 (slice-at s1 0)] [t2 (slice-at s2 0)])
                   (handle (sql-ddl-rekey-rows-for-int-pk! eng tx tid t1 t2)
                     [(DdlSetError code msg mn) (ddl-err-sl! db code msg mn)]))))))]
      [(DdlBridgeMatIntPk tx old-tm tid)
       (let ([p1 (mvcc_ddl_cb_tm_owner old-tm)])
         (if (unsafe (ptr-null? p1))
             1
             (unsafe
               (let ([s1 (slice-from-raw-parts p1 1)])
                 (let-view ([t1 (slice-at s1 0)])
                   (handle (sql-ddl-materialize-int-pk-rows! tx tid t1)
                     [(DdlSetError code msg mn) (ddl-err-sl! db code msg mn)]))))))]
      [(DdlBridgeRewriteDropCol tx old-tm tid drop-ci)
       (let ([p1 (mvcc_ddl_cb_tm_owner old-tm)])
         (if (unsafe (ptr-null? p1))
             1
             (unsafe
               (let ([s1 (slice-from-raw-parts p1 1)])
                 (let-view ([t1 (slice-at s1 0)])
                   (handle (sql-ddl-rewrite-drop-col-rows! tx tid t1 drop-ci)
                     [(DdlSetError code msg mn) (ddl-err-sl! db code msg mn)]))))))]
      [(DdlBridgeRewriteAlterCol tx cur-cat new-cat old-tm new-tm tid ci using-slot)
       (var [six : (Ptr SqlIndexes) (unsafe (null-ptr SqlIndexes))])
       (var [str : (Ptr SqlDefinitions) (unsafe (null-ptr SqlDefinitions))])
       (var [svw : (Ptr SqlDefinitions) (unsafe (null-ptr SqlDefinitions))])
       (var [sen : (Ptr SqlEnums) (unsafe (null-ptr SqlEnums))])
       (var [dix : (Ptr SqlIndexes) (unsafe (null-ptr SqlIndexes))])
       (var [dtr : (Ptr SqlDefinitions) (unsafe (null-ptr SqlDefinitions))])
       (var [dvw : (Ptr SqlDefinitions) (unsafe (null-ptr SqlDefinitions))])
       (var [den : (Ptr SqlEnums) (unsafe (null-ptr SqlEnums))])
       (mvcc_ddl_cb_cat_ptrs cur-cat six str svw sen)
       (mvcc_ddl_cb_cat_ptrs new-cat dix dtr dvw den)
       (let ([p1 (mvcc_ddl_cb_tm_owner old-tm)] [p2 (mvcc_ddl_cb_tm_owner new-tm)]
             [emp-e1 (sql-enums-new)] [emp-e2 (sql-enums-new)]
             [usid (if (not (box-empty? using-slot)) (mvcc_ddl_cb_alloc_scope_id) 0)])
         (if (or (unsafe (ptr-null? p1)) (unsafe (ptr-null? p2)))
             1
             (unsafe
               (let ([s1 (slice-from-raw-parts p1 1)] [s2 (slice-from-raw-parts p2 1)]
                     [tx-p (ptr-cast u8 (mut-as-ptr tx))])
                 (let-view ([t1 (slice-at s1 0)] [t2 (slice-at s2 0)]
                            [ce (raw-or-default-ref #:types (SqlEnums) sen emp-e1)]
                            [ne (raw-or-default-ref #:types (SqlEnums) den emp-e2)])
                   (handle
                     (sql-ddl-rewrite-alter-col-rows! eng tx tid new-cat old-tm new-tm t1 t2 ce ne ci using-slot usid fk_enabled)
                     [(DdlSetError code msg mn) (ddl-err-sl! db code msg mn)]
                     [(DdlEvalUsing c ttok rid row nc expr sid out)
                      (mvcc_ddl_cb_eval_using db sdb tx-p c ttok rid
                        (if (> nc 0) (slice-as-ptr row) (null-ptr SqlResultCell)) expr sid out)]
                     [(DdlEvalGenCols c ttok rid row nc)
                      (mvcc_ddl_cb_eval_gen db sdb tx-p c ttok rid
                        (if (> nc 0) (slice-as-ptr row) (null-ptr SqlResultCell)))]
                     [(DdlEvalChecks c ttok rid row nc)
                      (mvcc_ddl_cb_eval_checks db sdb tx-p c ttok rid
                        (if (> nc 0) (slice-as-ptr row) (null-ptr SqlResultCell)))]
                     [(DdlCheckFkView c ttok v) (mvcc_ddl_cb_check_fk db sdb tx-p c ttok v)]))))))]
      [(DdlBridgeCheckDropColLocal cur-cat tm drop-ci cs cn is-casc)
       (var [ix : (Ptr SqlIndexes) (unsafe (null-ptr SqlIndexes))])
       (var [tr : (Ptr SqlDefinitions) (unsafe (null-ptr SqlDefinitions))])
       (var [vw : (Ptr SqlDefinitions) (unsafe (null-ptr SqlDefinitions))])
       (var [en : (Ptr SqlEnums) (unsafe (null-ptr SqlEnums))])
       (mvcc_ddl_cb_cat_ptrs cur-cat ix tr vw en)
       (let ([tp (mvcc_ddl_cb_tm_owner tm)])
         (if (or (unsafe (ptr-null? tp)) (unsafe (ptr-null? ix)) (unsafe (ptr-null? tr)))
             1
             (unsafe
               (let ([ts (slice-from-raw-parts tp 1)] [is (slice-from-raw-parts ix 1)] [trs (slice-from-raw-parts tr 1)])
                 (let-view ([t (slice-at ts 0)] [idxs (slice-at is 0)] [trigs (slice-at trs 0)])
                   (handle (sql-ddl-check-drop-col-local! t drop-ci cs cn idxs trigs is-casc)
                     [(DdlSetError code msg mn) (ddl-err-sl! db code msg mn)]))))))]
      [(DdlBridgeCheckDropColParentFk tm ctm cs cn)
       (let ([p1 (mvcc_ddl_cb_tm_owner tm)] [p2 (mvcc_ddl_cb_tm_owner ctm)])
         (if (or (unsafe (ptr-null? p1)) (unsafe (ptr-null? p2)))
             0
             (unsafe
               (let ([s1 (slice-from-raw-parts p1 1)] [s2 (slice-from-raw-parts p2 1)])
                 (let-view ([t1 (slice-at s1 0)] [t2 (slice-at s2 0)])
                   (handle (sql-ddl-check-drop-col-parent-fk! t1 t2 cs cn)
                     [(DdlSetError code msg mn) (ddl-err-sl! db code msg mn)]))))))]
      [(DdlBridgeCheckDropColChecks ntm cs cn)
       (let ([p1 (mvcc_ddl_cb_tm_owner ntm)])
         (if (unsafe (ptr-null? p1))
             0
             (unsafe
               (let ([s1 (slice-from-raw-parts p1 1)])
                 (let-view ([t1 (slice-at s1 0)])
                   (handle (sql-ddl-check-drop-col-surviving-checks! t1 cs cn)
                     [(DdlSetError code msg mn) (ddl-err-sl! db code msg mn)]))))))]
      [(DdlBridgeDropCascadeTrigs tx cur-cat new-cat tm cs cn)
       (var [six : (Ptr SqlIndexes) (unsafe (null-ptr SqlIndexes))])
       (var [str : (Ptr SqlDefinitions) (unsafe (null-ptr SqlDefinitions))])
       (var [svw : (Ptr SqlDefinitions) (unsafe (null-ptr SqlDefinitions))])
       (var [sen : (Ptr SqlEnums) (unsafe (null-ptr SqlEnums))])
       (var [dix : (Ptr SqlIndexes) (unsafe (null-ptr SqlIndexes))])
       (var [dtr : (Ptr SqlDefinitions) (unsafe (null-ptr SqlDefinitions))])
       (var [dvw : (Ptr SqlDefinitions) (unsafe (null-ptr SqlDefinitions))])
       (var [den : (Ptr SqlEnums) (unsafe (null-ptr SqlEnums))])
       (mvcc_ddl_cb_cat_ptrs cur-cat six str svw sen)
       (mvcc_ddl_cb_cat_ptrs new-cat dix dtr dvw den)
       (let ([tp (mvcc_ddl_cb_tm_owner tm)])
         (when (and (not (unsafe (ptr-null? tp))) (not (unsafe (ptr-null? str))) (not (unsafe (ptr-null? dtr))))
           (unsafe
             (let ([ts (slice-from-raw-parts tp 1)] [ss (slice-from-raw-parts str 1)] [ds (slice-from-raw-parts dtr 1)])
               (let-view ([t (slice-at ts 0)] [strigs (slice-at ss 0)])
                 (let-view #:mut ([dtrigs (slice-at ds 0)])
                   (sql-ddl-drop-cascade-triggers! tx strigs dtrigs t cs cn)))))))]
      [(DdlBridgeEnumCreate tx cur-cat new-cat rs rn repl out-changed)
       (var [six : (Ptr SqlIndexes) (unsafe (null-ptr SqlIndexes))])
       (var [str : (Ptr SqlDefinitions) (unsafe (null-ptr SqlDefinitions))])
       (var [svw : (Ptr SqlDefinitions) (unsafe (null-ptr SqlDefinitions))])
       (var [sen : (Ptr SqlEnums) (unsafe (null-ptr SqlEnums))])
       (var [dix : (Ptr SqlIndexes) (unsafe (null-ptr SqlIndexes))])
       (var [dtr : (Ptr SqlDefinitions) (unsafe (null-ptr SqlDefinitions))])
       (var [dvw : (Ptr SqlDefinitions) (unsafe (null-ptr SqlDefinitions))])
       (var [den : (Ptr SqlEnums) (unsafe (null-ptr SqlEnums))])
       (mvcc_ddl_cb_cat_ptrs cur-cat six str svw sen)
       (mvcc_ddl_cb_cat_ptrs new-cat dix dtr dvw den)
       (let ([emp-e (sql-enums-new)])
         (if (unsafe (ptr-null? den))
             1
             (unsafe
               (let ([ds (slice-from-raw-parts den 1)])
                 (let-view ([ce (raw-or-default-ref #:types (SqlEnums) sen emp-e)])
                   (let-view #:mut ([ne (slice-at ds 0)])
                     (var [ebuf : (Array u8 256) (array-repeat (trunc u8 0) 256)])
                     (let ([rc (let-view #:mut ([es (array-slice ebuf)])
                                 (sql-enum-create-from-sql-tx! eng tx ce ne rs rn repl out-changed es 256))])
                       (when (!= rc 0)
                         (let ([fb (bytes-lit "failed to create enum type")])
                           (let-view ([es (array-slice ebuf)] [(fs fn) (bytes-slice fb)])
                             (ddl-err-cstr-buf! db rc es 256 fs fn))))
                       rc)))))))]
      [(DdlBridgeEnumFind cat nm n out-name)
       (var [ix : (Ptr SqlIndexes) (unsafe (null-ptr SqlIndexes))])
       (var [tr : (Ptr SqlDefinitions) (unsafe (null-ptr SqlDefinitions))])
       (var [vw : (Ptr SqlDefinitions) (unsafe (null-ptr SqlDefinitions))])
       (var [en : (Ptr SqlEnums) (unsafe (null-ptr SqlEnums))])
       (mvcc_ddl_cb_cat_ptrs cat ix tr vw en)
       (bytes-clear! out-name)
       (if (unsafe (ptr-null? en))
           0
           (unsafe
             (let ([es (slice-from-raw-parts en 1)])
               (let-view ([enums (slice-at es 0)])
                 (let ([tid (sql-enums-find-id enums nm n)])
                   (when (!= tid 0)
                     (var [nbuf : (Array u8 256) (array-repeat (trunc u8 0) 256)])
                     (let-view #:mut ([ns (array-slice nbuf)])
                       (ignore (sql-enums-copy-name-by-id! enums tid ns 256)))
                     (loop ([k : u64 0]) #:invariant (<= k 256)
                       (when (< k 256)
                         (let ([ch (array-ref nbuf k)])
                           (when (!= ch 0) (bytes-push! out-name ch) (recur (+! k 1)))))))
                   tid)))))]
      [(DdlBridgeEnumDropDep tm etid out-col)
       (bytes-clear! out-col)
       (let ([tp (mvcc_ddl_cb_tm_owner tm)])
         (if (unsafe (ptr-null? tp))
             -1
             (unsafe
               (let ([ts (slice-from-raw-parts tp 1)])
                 (let-view ([t (slice-at ts 0)])
                   (let ([ci (sql-ddl-enum-drop-has-dep t etid)])
                     (when (>= ci 0)
                       (with-view ([tcols t -> cols])
                         (let-view ([(cs cn) (vec-slice tcols)])
                           (let ([u (zext u64 ci)])
                             (when (< u cn)
                               (let-view ([cm (slice-at cs u)])
                                 (with-view ([cnm cm -> name])
                                   (let ([cl (ddl-cstr-len-b cnm)])
                                     (let-view ([(bs bn) (bytes-slice cnm)])
                                       (let ([tk (min cl bn)])
                                         (when (> tk 0)
                                           (let-view ([sub (sub-slice bs 0 tk)])
                                             (bytes-append-slice! out-col sub tk)))))))))))))
                     ci))))))]
      [(DdlBridgeEnumDropCat new-cat nm n)
       (var [ix : (Ptr SqlIndexes) (unsafe (null-ptr SqlIndexes))])
       (var [tr : (Ptr SqlDefinitions) (unsafe (null-ptr SqlDefinitions))])
       (var [vw : (Ptr SqlDefinitions) (unsafe (null-ptr SqlDefinitions))])
       (var [en : (Ptr SqlEnums) (unsafe (null-ptr SqlEnums))])
       (mvcc_ddl_cb_cat_ptrs new-cat ix tr vw en)
       (when (not (unsafe (ptr-null? en)))
         (unsafe
           (let ([es (slice-from-raw-parts en 1)])
             (let-view #:mut ([enums (slice-at es 0)])
               (ignore (sql-enums-drop! enums nm n))))))]
      [(DdlBridgeEnumDropStage tx cur-cat etid)
       (var [ix : (Ptr SqlIndexes) (unsafe (null-ptr SqlIndexes))])
       (var [tr : (Ptr SqlDefinitions) (unsafe (null-ptr SqlDefinitions))])
       (var [vw : (Ptr SqlDefinitions) (unsafe (null-ptr SqlDefinitions))])
       (var [en : (Ptr SqlEnums) (unsafe (null-ptr SqlEnums))])
       (mvcc_ddl_cb_cat_ptrs cur-cat ix tr vw en)
       (if (unsafe (ptr-null? en))
           1
           (unsafe
             (let ([es (slice-from-raw-parts en 1)])
               (let-view ([enums (slice-at es 0)])
                 (sql-enum-drop-stage-tx! tx enums etid)))))]
      [(DdlBridgeEnumAlter tx cur-cat new-cat est out-changed out-rewrite out-etid)
       (var [six : (Ptr SqlIndexes) (unsafe (null-ptr SqlIndexes))])
       (var [str : (Ptr SqlDefinitions) (unsafe (null-ptr SqlDefinitions))])
       (var [svw : (Ptr SqlDefinitions) (unsafe (null-ptr SqlDefinitions))])
       (var [sen : (Ptr SqlEnums) (unsafe (null-ptr SqlEnums))])
       (var [dix : (Ptr SqlIndexes) (unsafe (null-ptr SqlIndexes))])
       (var [dtr : (Ptr SqlDefinitions) (unsafe (null-ptr SqlDefinitions))])
       (var [dvw : (Ptr SqlDefinitions) (unsafe (null-ptr SqlDefinitions))])
       (var [den : (Ptr SqlEnums) (unsafe (null-ptr SqlEnums))])
       (mvcc_ddl_cb_cat_ptrs cur-cat six str svw sen)
       (mvcc_ddl_cb_cat_ptrs new-cat dix dtr dvw den)
       (let ([emp-e (sql-enums-new)])
         (if (unsafe (ptr-null? den))
             1
             (unsafe
               (let ([ds (slice-from-raw-parts den 1)])
                 (let-view ([ce (raw-or-default-ref #:types (SqlEnums) sen emp-e)])
                   (let-view #:mut ([ne (slice-at ds 0)])
                     (let ([tnb (if (cstring-null? (field est table-name)) (bytes-empty)
                                    (let-view ([(s n) (cstring-view (field est table-name))]) (bytes-from-slice s n)))]
                           [olb (if (cstring-null? (field est alter-old-col)) (bytes-empty)
                                    (let-view ([(s n) (cstring-view (field est alter-old-col))]) (bytes-from-slice s n)))]
                           [nlb (if (cstring-null? (field est alter-new-col)) (bytes-empty)
                                    (let-view ([(s n) (cstring-view (field est alter-new-col))]) (bytes-from-slice s n)))])
                       (var [ebuf : (Array u8 256) (array-repeat (trunc u8 0) 256)])
                       (let ([rc (let-view ([(ts tn) (bytes-slice tnb)] [(os on) (bytes-slice olb)] [(ns nn) (bytes-slice nlb)])
                                   (let-view #:mut ([es (array-slice ebuf)])
                                     (sql-enum-alter-tx! tx ce ne ts tn (field est alter-subkind)
                                                         (field est if-not-exists) (field est enum-before) (field est enum-after)
                                                         os on (not (cstring-null? (field est alter-old-col)))
                                                         ns nn (not (cstring-null? (field est alter-new-col)))
                                                         out-changed out-rewrite out-etid es 256)))])
                         (when (!= rc 0)
                           (let ([fb (bytes-lit "failed to alter enum type")])
                             (let-view ([es (array-slice ebuf)] [(fs fn) (bytes-slice fb)])
                               (ddl-err-cstr-buf! db rc es 256 fs fn))))
                         rc))))))))]
      [(DdlBridgeEnumColMask tm etid out-arr-mask)
       (let ([tp (mvcc_ddl_cb_tm_owner tm)])
         (if (unsafe (ptr-null? tp))
             (begin (mut-set! out-arr-mask 0) 0)
             (unsafe
               (let ([ts (slice-from-raw-parts tp 1)])
                 (let-view ([t (slice-at ts 0)])
                   (mut-set! out-arr-mask (sql-ddl-table-enum-arr-mask t etid))
                   (sql-ddl-table-enum-col-mask t etid))))))]
      [(DdlBridgeEnumRewriteDefaults work-tm new-cat etid col-mask ro rn has-ren)
       (var [ix : (Ptr SqlIndexes) (unsafe (null-ptr SqlIndexes))])
       (var [tr : (Ptr SqlDefinitions) (unsafe (null-ptr SqlDefinitions))])
       (var [vw : (Ptr SqlDefinitions) (unsafe (null-ptr SqlDefinitions))])
       (var [en : (Ptr SqlEnums) (unsafe (null-ptr SqlEnums))])
       (mvcc_ddl_cb_cat_ptrs new-cat ix tr vw en)
       (let ([tp (mvcc_ddl_cb_tm_owner work-tm)] [emp-e (sql-enums-new)])
         (when (not (unsafe (ptr-null? tp)))
           (unsafe
             (let ([ts (slice-from-raw-parts tp 1)])
               (let-view ([ne (raw-or-default-ref #:types (SqlEnums) en emp-e)])
                 (let-view #:mut ([t (slice-at ts 0)])
                   (let ([rol (ddl-cstr-len-b ro)] [rnl (ddl-cstr-len-b rn)])
                     (let-view ([(ros ron) (bytes-slice ro)] [(rns rnn) (bytes-slice rn)])
                       (let ([rotk (min rol ron)] [rntk (min rnl rnn)])
                         (let-view ([rosub (sub-slice ros 0 rotk)] [rnsub (sub-slice rns 0 rntk)])
                           (sql-table-rewrite-enum-defaults! t ne etid col-mask rosub rotk rnsub rntk has-ren)))))))))))]
      [(DdlBridgeEnumRewriteRows tx old-tm work-tm new-cat tid etid col-mask is-drop ro rn has-ren)
       (var [ix : (Ptr SqlIndexes) (unsafe (null-ptr SqlIndexes))])
       (var [tr : (Ptr SqlDefinitions) (unsafe (null-ptr SqlDefinitions))])
       (var [vw : (Ptr SqlDefinitions) (unsafe (null-ptr SqlDefinitions))])
       (var [en : (Ptr SqlEnums) (unsafe (null-ptr SqlEnums))])
       (mvcc_ddl_cb_cat_ptrs new-cat ix tr vw en)
       (let ([tp (mvcc_ddl_cb_tm_owner old-tm)]
             [wp (mvcc_ddl_cb_tm_owner work-tm)]
             [emp-e (sql-enums-new)])
         (if (or (unsafe (ptr-null? tp)) (unsafe (ptr-null? wp)))
             1
             (unsafe
               (let ([ts (slice-from-raw-parts tp 1)] [ws (slice-from-raw-parts wp 1)])
                 (let-view ([t1 (slice-at ts 0)] [t2 (slice-at ws 0)]
                            [ne (raw-or-default-ref #:types (SqlEnums) en emp-e)])
                   (handle (sql-ddl-rewrite-enum-rows! tx tid t1 t2 ne etid col-mask is-drop ro rn has-ren)
                     [(DdlSetError code msg mn) (ddl-err-sl! db code msg mn)]))))))]
      [(DdlBridgeReplStage tx kind tm tid i2 s1 s2)
       (let ([l1 (ddl-cstr-len-b s1)] [l2 (ddl-cstr-len-b s2)])
         (let-view ([(p1 n1) (bytes-slice s1)] [(p2 n2) (bytes-slice s2)])
           (let ([k1 (min l1 n1)] [k2 (min l2 n2)])
             (let-view ([sub1 (sub-slice p1 0 k1)] [sub2 (sub-slice p2 0 k2)])
               (cond
                 [(= kind 5) (sql-repl-stage-ddl-type! tx (REPL_DDL_DROP_TYPE) sub1 k1 sub2 k2)]
                 [(= kind 6) (sql-repl-stage-ddl-type! tx (REPL_DDL_ALTER_TYPE) sub1 k1 sub2 k2)]
                 [else
                  (let ([tp (mvcc_ddl_cb_tm_owner tm)])
                    (when (not (unsafe (ptr-null? tp)))
                      (unsafe
                        (let ([ts (slice-from-raw-parts tp 1)])
                          (let-view ([t (slice-at ts 0)])
                            (cond
                              [(= kind 1) (sql-repl-stage-ddl-add-col! tx t tid (trunc u16 i2))]
                              [(= kind 2) (sql-repl-stage-ddl-rename-col! tx t tid (trunc u16 i2) sub1 k1 sub2 k2)]
                              [(= kind 3) (sql-repl-stage-ddl-rename-table! tx (zext u32 i2) tid sub1 k1 t)]
                              [(= kind 4) (sql-repl-stage-ddl-alter-table! tx t tid sub1 k1)]))))))])))))])))

;; ============================================================================
;; Wave 6 Step 1: SQL Search Predicates, Scans & Scalar Functions
;; (`sqlite/sql-search-sql.rkt`)
;; ============================================================================

(import-c (mvcc_ss_cb_set_error [env : (Ptr u8)] [code : i32] [msg : (Ptr u8)] [n : u64]) -> Unit)
(import-c (mvcc_ss_cb_check_page_err [env : (Ptr u8)]) -> bool)
(import-c (mvcc_ss_cb_find_index [env : (Ptr u8)] [name : (Ptr u8)] [n : u64] [is_vec : bool]
                                 [out_tm_p : (Mut (Ptr SqlTable))] [out_tid : (Mut u32)]
                                 [out_sdb_tag : (Mut u64)] [out_eng_p : (Mut (Ptr DbEngine))]
                                 [out_tx_p : (Mut (Ptr TxState))]) -> (Ptr SqlIndex))
(import-c (mvcc_ss_cb_eval_expr [env : (Ptr u8)] [outer : (Ptr u8)]
                                [expr : (Ref SqlExpr)] [out : (Mut SqlResultCell)]) -> i32)
(import-c (mvcc_ss_cb_eval_where [env : (Ptr u8)] [outer : (Ptr u8)] [out_rs : (Ptr u8)]
                                 [without_rowid : bool] [scan_sid : u64]
                                 [pred : (Ptr SqlExpr)] [row : (Ptr SqlResultCell)]
                                 [rid : i64] [out_keep : (Mut bool)]) -> i32)
(import-c (mvcc_ss_cb_probe_rel [ctx : (Ptr u8)] [out_est : (Mut i64)]
                                [out_point : (Mut bool)] [out_empty : (Mut bool)]) -> i32)
(import-c (mvcc_ss_cb_prefilter_scan [ctx : (Ptr u8)] [skip_idx : i32] [rel_mask : u64]
                                     [out_rows : (Mut SqlResultRows)]) -> i32)

(define-fn (ss-bridge-lookup-index [env : (Ptr u8)] [nm : (Ref (Slice u8 n))] [n : u64]
                                   [is-vec : bool] [out-tbl-lo : (Mut Bytes)]) -> u64
  (bytes-clear! out-tbl-lo)
  (var [tmp : (Ptr SqlTable) (unsafe (null-ptr SqlTable))])
  (var [tid : u32 0])
  (var [sdb : u64 0])
  (var [engp : (Ptr DbEngine) (unsafe (null-ptr DbEngine))])
  (var [txp : (Ptr TxState) (unsafe (null-ptr TxState))])
  (let ([imp (mvcc_ss_cb_find_index env (ddl-slice-ptr nm n) n is-vec tmp tid sdb engp txp)])
    (when (unsafe (ptr-null? imp)) (return 0))
    (unsafe
      (let ([s (slice-from-raw-parts imp 1)])
        (let-view ([im (slice-at s 0)])
          (with-view ([tlo im -> tbl-lower])
            (let ([tl (ddl-cstr-len-b tlo)])
              (let-view ([(bs bn) (bytes-slice tlo)])
                (let ([tk (min tl bn)])
                  (when (> tk 0)
                    (let-view ([sub (sub-slice bs 0 tk)])
                      (bytes-append-slice! out-tbl-lo sub tk))))))))))
    (unsafe (ptr-to-int imp))))

(define-fn (ss-bridge-get-row! [eng : (Ref DbEngine)] [tx-p : (Ptr TxState)]
                               [tid : u32] [rid : i64] [buf : (Mut (Vec u8))]) -> i32
  (vec-clear! buf)
  (if (not (unsafe (ptr-null? tx-p)))
      (unsafe
        (let ([ts (slice-from-raw-parts tx-p 1)])
          (let-view #:mut ([tx (slice-at ts 0)])
            (handle
              (let ([src (handle
                           (tx-get-span-source tx tid rid)
                           [(EmitValSpan b off len)
                            (use-view [(s n) (bytes-slice b)])
                            (when (and (> len 0) (<= off n) (<= len (- n off)))
                              (use-view [sub (sub-slice s off len)])
                              (vec-append-slice-u8! buf sub len))])])
                (if (> src 0) 1 0))
              [(TableNotFound) -1]))))
      (handle
        (let ([found (handle
                       (db-engine-get-span-fast eng tid rid)
                       [(EmitValSpan b off len)
                        (use-view [(s n) (bytes-slice b)])
                        (when (and (> len 0) (<= off n) (<= len (- n off)))
                          (use-view [sub (sub-slice s off len)])
                          (vec-append-slice-u8! buf sub len))])])
          (if found 1 0))
        [(TableNotFound) -1])))

(define-fn (ss-bridge-copy-err! [msg : (Ref Bytes)] [err : (Mut (Slice u8 ecap))] [ecap : u64]) -> Unit
  (when (= ecap 0) (return))
  (let-view ([(ms mn) (bytes-slice msg)])
    (let ([k (min mn (- ecap 1))])
      (for-index ([i k]) (slice-set! err i (slice-ref ms i)))
      (slice-set! err k (trunc u8 0)))))

(define-fn (ss-bridge-append-u64! [dst : (Mut Bytes)] [v : u64]) -> Unit
  (var [tmp : (Array u8 24) (array-repeat (trunc u8 0) 24)])
  (if (= v 0)
      (bytes-push! dst 48)
      (let ([n (loop ([len : u64 0] [x : u64 v]) #:invariant (<= len 24)
                 (if (and (> x 0) (< len 24))
                     (let ([d (rem x 10)])
                       (array-set! tmp len (trunc u8 (+! 48 d)))
                       (recur (+! len 1) (/ x 10)))
                     len))])
        (let ([n0 (min n 24)])
          (loop ([i : u64 n0]) #:invariant (<= i 24)
            (when (> i 0)
              (let ([p (- i 1)])
                (bytes-push! dst (array-ref tmp p))
                (recur p))))))))

(define-fn (ss-bridge-func-run-fts! [env : (Ptr u8)] [cache : (Mut SqlSearchCache)]
                                    [iname : (Ref (Slice u8 inl))] [inl : u64]
                                    [q : (Ref (Slice u8 qlen))] [qlen : u64]
                                    [k1 : f64] [b : f64] [req-lim : u64] [reuse-lim : bool]
                                    [out-slot : (Mut i64)]
                                    [err : (Mut (Slice u8 ecap))] [ecap : u64]) -> i32
  (var [tmp : (Ptr SqlTable) (unsafe (null-ptr SqlTable))])
  (var [tid : u32 0])
  (var [sdb : u64 0])
  (var [engp : (Ptr DbEngine) (unsafe (null-ptr DbEngine))])
  (var [txp : (Ptr TxState) (unsafe (null-ptr TxState))])
  (let ([imp (mvcc_ss_cb_find_index env (ddl-slice-ptr iname inl) inl #f tmp tid sdb engp txp)])
    (when (unsafe (ptr-null? imp)) (return -3))
    (let ([emp-tm (empty-sql-table)]
          [has-tm (not (unsafe (ptr-null? tmp)))])
      (unsafe
        (let ([is (slice-from-raw-parts imp 1)])
          (let-view ([im (slice-at is 0)]
                     [tm (raw-or-default-ref #:types (SqlTable) tmp emp-tm)])
            (if (not (ptr-null? txp))
                (let ([ts (slice-from-raw-parts txp 1)])
                  (let-view #:mut ([tx (slice-at ts 0)])
                    (sql-fts-run-and-cache-tx! cache sdb tx im tm has-tm tid q qlen k1 b
                      req-lim reuse-lim out-slot err ecap)))
                (if (not (ptr-null? engp))
                    (let ([es (slice-from-raw-parts engp 1)])
                      (let-view ([eng (slice-at es 0)])
                        (sql-fts-run-and-cache-eng! cache sdb eng im tm has-tm tid q qlen k1 b
                          req-lim reuse-lim out-slot err ecap)))
                    1))))))))

(define-fn (ss-bridge-func-run-vec! [env : (Ptr u8)] [cache : (Mut SqlSearchCache)]
                                    [iname : (Ref (Slice u8 inl))] [inl : u64]
                                    [q-valid : bool] [q : (Ref (Slice u8 qlen))] [qlen : u64]
                                    [have-k : bool] [k : u64] [req-np : u32] [rid : i64]
                                    [out-slot : (Mut i64)]
                                    [out-exact-hit : (Mut bool)] [out-exact-dist : (Mut f64)]
                                    [err : (Mut (Slice u8 ecap))] [ecap : u64]) -> i32
  (mut-set! out-exact-hit #f)
  (var [tmp : (Ptr SqlTable) (unsafe (null-ptr SqlTable))])
  (var [tid : u32 0])
  (var [sdb : u64 0])
  (var [engp : (Ptr DbEngine) (unsafe (null-ptr DbEngine))])
  (var [txp : (Ptr TxState) (unsafe (null-ptr TxState))])
  (let ([imp (mvcc_ss_cb_find_index env (ddl-slice-ptr iname inl) inl #t tmp tid sdb engp txp)])
    (when (unsafe (ptr-null? imp)) (return -3))
    (when (not q-valid) (return 0))
    (let ([emp-tm (empty-sql-table)]
          [has-tm (not (unsafe (ptr-null? tmp)))])
      (unsafe
        (let ([is (slice-from-raw-parts imp 1)])
          (let-view ([im (slice-at is 0)]
                     [tm (raw-or-default-ref #:types (SqlTable) tmp emp-tm)])
            (if have-k
                (if (not (ptr-null? txp))
                    (let ([ts (slice-from-raw-parts txp 1)])
                      (let-view #:mut ([tx (slice-at ts 0)])
                        (sql-vec-run-and-cache-tx! cache sdb tx im tm has-tm tid q qlen k req-np out-slot err ecap)))
                    (if (not (ptr-null? engp))
                        (let ([es (slice-from-raw-parts engp 1)])
                          (let-view ([eng (slice-at es 0)])
                            (sql-vec-run-and-cache-eng! cache sdb eng im tm has-tm tid q qlen k req-np out-slot err ecap)))
                        1))
                (begin
                  (var [cdist : f64 0.0])
                  (when (sql-vec-find-any-k-lookup cache sdb (field im engine-idx-id) q qlen rid cdist)
                    (mut-set! out-exact-hit #t)
                    (mut-set! out-exact-dist cdist)
                    (return 0))
                  (let ([dims (field im vec-dims)])
                    (when (!= qlen (*! (zext u64 dims) 4))
                      (var [msg : Bytes (bytes-empty)])
                      (let ([p1 (bytes-lit "vector query dimension mismatch: expected ")]
                            [p2 (bytes-lit " dims, got ")])
                        (let-view ([(s1 n1) (bytes-slice p1)] [(s2 n2) (bytes-slice p2)])
                          (bytes-append-slice! msg s1 n1)
                          (ss-bridge-append-u64! msg (zext u64 dims))
                          (bytes-append-slice! msg s2 n2)
                          (ss-bridge-append-u64! msg (shr qlen 2))))
                      (ss-bridge-copy-err! msg err ecap)
                      (return 1)))
                  (when (not has-tm) (return 0))
                  (var [edist : f64 0.0])
                  (let ([rrc (if (not (ptr-null? txp))
                                 (let ([ts (slice-from-raw-parts txp 1)])
                                   (let-view #:mut ([tx (slice-at ts 0)])
                                     (sql-vec-exact-row-dist-tx! tx tm im tid rid q qlen edist err ecap)))
                                 (if (not (ptr-null? engp))
                                     (let ([es (slice-from-raw-parts engp 1)])
                                       (let-view ([eng (slice-at es 0)])
                                         (sql-vec-exact-row-dist-eng! eng tm im tid rid q qlen edist err ecap)))
                                     0))])
                    (when (= rrc -2) (return -2))
                    (when (> rrc 1) (return rrc))
                    (when (= rrc 1)
                      (mut-set! out-exact-hit #t)
                      (mut-set! out-exact-dist edist))
                    0)))))))))

(export-c (mvcc_ss_detect_pred [env : (Ptr u8)] [tm : (Ref SqlTable)]
                               [e : (Ref SqlExpr)] [out : (Mut SqlSearchPredInfo)]) -> bool
  (handle
    (sql-search-detect-pred! tm e out)
    [(PlanHoisted child) (mvcc_plan_hoisted env child)]
    [(SearchLookupIndex nm n is-vec tlo) (ss-bridge-lookup-index env nm n is-vec tlo)]))

(export-c (mvcc_ss_try_scan_table
            [env : (Ptr u8)] [outer : (Ptr u8)] [out_rs : (Ptr u8)] [ctx : (Ptr u8)]
            [cache0 : (Mut SqlSearchCache)] [sdb_tag : u64]
            [eng : (Ref DbEngine)] [tx_p : (Ptr TxState)]
            [tm : (Ref SqlTable)] [tid : u32] [alias : (Ref CString)]
            [preds : (Ptr (Ptr SqlExpr))] [n_pushed : i32]
            [col_mask : u64] [not_indexed : bool]
            [idx_by : (Ref (Slice u8 ibl))] [ibl : u64] [has_idx_by : bool]
            [has_hr : bool] [scan_sid : u64]
            [out_rows0 : (Mut SqlResultRows)] [out_handled : (Mut bool)]) -> i32
  (let ([without-rid (!= (field (field tm layout) without-rowid) 0)])
    (handle
      (sql-search-try-scan-table! cache0 sdb_tag tm tid n_pushed col_mask not_indexed
        has_idx_by idx_by ibl has_hr out_rows0 out_handled)
      [(SearchSetError code msg n) (mvcc_ss_cb_set_error env code (ddl-slice-ptr msg n) n)]
      [(SearchCheckPageErr) (mvcc_ss_cb_check_page_err env)]
      [(SearchProbeRelPlan oest opt oemp) (mvcc_ss_cb_probe_rel ctx oest opt oemp)]
      [(SearchRunPrefilterScan skip-i rmask orows) (mvcc_ss_cb_prefilter_scan ctx skip-i rmask orows)]
      [(SearchGetRow rtid rid buf) (ss-bridge-get-row! eng tx_p rtid rid buf)]
      [(SearchPrefetchRowids rtid rids nr)
       (when (> nr 0)
         (let ([v (vec-with-cap #:types (i64) nr)])
           (for-index ([i nr])
             (vec-push! v (slice-ref rids i)))
           (if (not (unsafe (ptr-null? tx_p)))
               (unsafe
                 (let ([ts (slice-from-raw-parts tx_p 1)])
                   (let-view ([tx (slice-at ts 0)])
                     (tx-prefetch-rowids! tx rtid v))))
               (db-engine-prefetch-rowids! eng rtid v))))]
      [(SearchIndexMetaName im-tok onm)
       (bytes-clear! onm)
       (when (!= im-tok 0)
         (unsafe
           (let ([imp (int-to-ptr SqlIndex im-tok)])
             (let ([s (slice-from-raw-parts imp 1)])
               (let-view ([im (slice-at s 0)])
                 (with-view ([nm im -> name])
                   (let ([nl (ddl-cstr-len-b nm)])
                     (let-view ([(bs bn) (bytes-slice nm)])
                       (let ([tk (min nl bn)])
                         (when (> tk 0)
                           (let-view ([sub (sub-slice bs 0 tk)])
                             (bytes-append-slice! onm sub tk))))))))))))]
      [(SearchVecInfo im-tok okind onp odims ocol0 oeid)
       (when (!= im-tok 0)
         (unsafe
           (let ([imp (int-to-ptr SqlIndex im-tok)])
             (let ([s (slice-from-raw-parts imp 1)])
               (let-view ([im (slice-at s 0)])
                 (mut-set! okind (field im index-kind))
                 (mut-set! onp (field im vec-nprobe))
                 (mut-set! odims (field im vec-dims))
                 (mut-set! ocol0 (array-ref (field im col-idxs) 0))
                 (mut-set! oeid (field im engine-idx-id)))))))]
      [(SearchDetectPredAt pi oinfo)
       (if (or (< pi 0) (>= pi n_pushed) (unsafe (ptr-null? preds)))
           #f
           (unsafe
             (let ([ps (slice-from-raw-parts preds (zext u64 n_pushed))])
               (let ([ep (slice-ref ps (zext u64 pi))])
                 (if (ptr-null? ep)
                     #f
                     (let ([es (slice-from-raw-parts ep 1)])
                       (let-view ([e (slice-at es 0)])
                         (handle
                           (sql-search-detect-pred! tm e oinfo)
                           [(PlanHoisted child) (mvcc_plan_hoisted env child)]
                           [(SearchLookupIndex nm n is-vec tlo) (ss-bridge-lookup-index env nm n is-vec tlo)]))))))))]
      [(SearchEvalPredArgAt pi pinfo which oval)
       (if (or (< pi 0) (>= pi n_pushed) (unsafe (ptr-null? preds)))
           0
           (unsafe
             (let ([ps (slice-from-raw-parts preds (zext u64 n_pushed))])
               (let ([ep (slice-ref ps (zext u64 pi))])
                 (if (ptr-null? ep)
                     0
                     (let ([es (slice-from-raw-parts ep 1)])
                       (let-view ([e (slice-at es 0)])
                         (handle
                           (sql-search-eval-pred-arg! e pinfo which oval)
                           [(SearchEvalExpr ex ov) (mvcc_ss_cb_eval_expr env outer ex ov)]))))))))]
      [(SearchPredMaskAt pi mask)
       (if (or (< pi 0) (>= pi n_pushed) (unsafe (ptr-null? preds)))
           #t
           (unsafe
             (let ([ps (slice-from-raw-parts preds (zext u64 n_pushed))])
               (let ([ep (slice-ref ps (zext u64 pi))])
                 (if (ptr-null? ep)
                     #t
                     (let ([es (slice-from-raw-parts ep 1)])
                       (let-view ([e (slice-at es 0)])
                         (handle
                           (sql-expression-mask! tm alias e mask)
                           [(PlanHoisted child) (mvcc_plan_hoisted env child)]))))))))]
      [(SearchEvalWhere pi row nc rid okeep)
       (if (or (< pi 0) (>= pi n_pushed) (unsafe (ptr-null? preds)))
           (begin (mut-set! okeep #t) 0)
           (unsafe
             (let ([ps (slice-from-raw-parts preds (zext u64 n_pushed))])
               (let ([ep (slice-ref ps (zext u64 pi))])
                 (if (ptr-null? ep)
                     (begin (mut-set! okeep #t) 0)
                     (mvcc_ss_cb_eval_where env outer out_rs without-rid scan_sid ep
                       (if (> nc 0) (slice-as-ptr row) (null-ptr SqlResultCell)) rid okeep))))))]
      [(SearchRunFts cache im-tok q ql k1 b rlim reuse oslot err ecap)
       (if (= im-tok 0)
           1
           (unsafe
             (let ([imp (int-to-ptr SqlIndex im-tok)])
               (let ([is (slice-from-raw-parts imp 1)])
                 (let-view ([im (slice-at is 0)])
                   (if (not (ptr-null? tx_p))
                       (let ([ts (slice-from-raw-parts tx_p 1)])
                         (let-view #:mut ([tx (slice-at ts 0)])
                           (sql-fts-run-and-cache-tx! cache sdb_tag tx im tm #t tid q ql k1 b rlim reuse oslot err ecap)))
                       (sql-fts-run-and-cache-eng! cache sdb_tag eng im tm #t tid q ql k1 b rlim reuse oslot err ecap)))))))]
      [(SearchRunVec cache im-tok q ql k rnp oslot err ecap)
       (if (= im-tok 0)
           1
           (unsafe
             (let ([imp (int-to-ptr SqlIndex im-tok)])
               (let ([is (slice-from-raw-parts imp 1)])
                 (let-view ([im (slice-at is 0)])
                   (if (not (ptr-null? tx_p))
                       (let ([ts (slice-from-raw-parts tx_p 1)])
                         (let-view #:mut ([tx (slice-at ts 0)])
                           (sql-vec-run-and-cache-tx! cache sdb_tag tx im tm #t tid q ql k rnp oslot err ecap)))
                       (sql-vec-run-and-cache-eng! cache sdb_tag eng im tm #t tid q ql k rnp oslot err ecap)))))))]
      [(SearchRunVecRaw im-tok q ql k enp orc err ecap)
       (if (= im-tok 0)
           (begin (mut-set! orc 1) (sql-vec-hitlist-new 0))
           (unsafe
             (let ([imp (int-to-ptr SqlIndex im-tok)])
               (let ([is (slice-from-raw-parts imp 1)])
                 (let-view ([im (slice-at is 0)])
                   (if (not (ptr-null? tx_p))
                       (let ([ts (slice-from-raw-parts tx_p 1)])
                         (let-view #:mut ([tx (slice-at ts 0)])
                           (sql-vec-search-raw-tx! tx im tm #t tid q ql k enp orc err ecap)))
                       (sql-vec-search-raw-eng! eng im tm #t tid q ql k enp orc err ecap)))))))]
      [(SearchPrefilterScore cache im-tok q ql k rnp vact fslot rrows orows)
       (when (!= im-tok 0)
         (unsafe
           (let ([imp (int-to-ptr SqlIndex im-tok)])
             (let ([is (slice-from-raw-parts imp 1)])
               (let-view ([im (slice-at is 0)])
                 (sql-vec-prefilter-score-and-transfer! cache sdb_tag im q ql k rnp vact fslot rrows orows))))))])))

(export-c (mvcc_ss_eval_func [env : (Ptr u8)] [cache0 : (Mut SqlSearchCache)]
                             [fn_name : (Ref (Slice u8 fn_len))] [fn_len : u64]
                             [args : (Ref (Slice SqlResultCell argc))] [argc : u64]
                             [has_scope_rid : bool] [scope_rid : i64]
                             [out : (Mut SqlResultCell)]) -> bool
  (handle
    (sql-search-eval-func! cache0 fn_name fn_len args argc has_scope_rid scope_rid out)
    [(SearchSetError code msg n) (mvcc_ss_cb_set_error env code (ddl-slice-ptr msg n) n)]
    [(SearchCheckPageErr) (mvcc_ss_cb_check_page_err env)]
    [(SearchFuncRunFts cache iname inl q ql k1 b rlim reuse oslot err ecap)
     (ss-bridge-func-run-fts! env cache iname inl q ql k1 b rlim reuse oslot err ecap)]
    [(SearchFuncRunVec cache iname inl qv q ql have-k k rnp rid oslot ohit odist err ecap)
     (ss-bridge-func-run-vec! env cache iname inl qv q ql have-k k rnp rid oslot ohit odist err ecap)]))

;; ============================================================================
;; Wave 6 Step 2: Streaming Aggregates, Skip-Scans, Range-Agg & Direct Planner
;; (`sqlite/sql-agg-exec.rkt`)
;; ============================================================================

(import-c (mvcc_ae_cb_set_error [env : (Ptr u8)] [code : i32] [msg : (Ptr u8)] [n : u64]) -> Unit)
(import-c (mvcc_ae_cb_index_stats [env : (Ptr u8)] [im : (Ref SqlIndex)] [out : (Mut IdxSampleStats)]) -> bool)
(import-c (mvcc_ae_cb_bind_index_bounds [ctx : (Ptr u8)] [im : (Ref SqlIndex)]
                                        [skip_c0 : bool] [target_k : i32] [want_max : bool]
                                        [lo : (Mut Bytes)] [hi : (Mut Bytes)]
                                        [out_last : (Mut bool)] [out_empty : (Mut bool)]
                                        [out_complete : (Mut bool)]) -> i32)
(import-c (mvcc_ae_cb_analyze_count_idx [ctx : (Ptr u8)] [out_empty : (Mut bool)]
                                        [out_iid : (Mut u32)]
                                        [out_lo : (Mut Bytes)] [out_hi : (Mut Bytes)]) -> i32)
(import-c (mvcc_ae_cb_prepare_bound [ctx : (Ptr u8)] [ci : i32] [coll : u8]
                                    [expr : (Ref SqlExpr)] [out : (Mut SqlResultCell)]) -> i32)
(import-c (mvcc_ae_cb_bound_leaf [env : (Ptr u8)] [expr : (Ref SqlExpr)] [out : (Mut SqlResultCell)]) -> bool)
(import-c (mvcc_ae_cb_outer_has_col [outer : (Ptr u8)] [has_tbl : bool]
                                    [tbl : (Ptr u8)] [tl : u64]
                                    [col : (Ptr u8)] [cl : u64]) -> bool)
(import-c (mvcc_ae_cb_resolve_col_fast [scope : (Ptr u8)] [e : (Ref SqlExpr)]
                                       [out_depth : (Mut i32)] [out_col : (Mut i32)]) -> i32)
(import-c (mvcc_ae_cb_detect_search [env : (Ptr u8)] [tm : (Ptr u8)] [e : (Ref SqlExpr)]) -> bool)

(define-fn (ae-bridge-run-skip! [eng : (Ref DbEngine)] [tx-p : (Ptr TxState)]
                                [s : (Mut SqlSkip)]) -> i32
  (if (not (unsafe (ptr-null? tx-p)))
      (unsafe
        (let ([ts (slice-from-raw-parts tx-p 1)])
          (let-view #:mut ([tx (slice-at ts 0)])
            (handle (sql-tx-skip! tx s #f)
              [(AggregatePrefix v count) (void)]))))
      (handle (sql-engine-skip! eng s #f)
        [(AggregatePrefix v count) (void)])))

(define-fn (ae-bridge-run-counted-skip! [eng : (Ref DbEngine)] [tx-p : (Ptr TxState)]
                                        [s : (Mut SqlSkip)] [accs : (Mut SqlAggregates)]) -> i32
  (if (not (unsafe (ptr-null? tx-p)))
      (unsafe
        (let ([ts (slice-from-raw-parts tx-p 1)])
          (let-view #:mut ([tx (slice-at ts 0)])
            (handle (sql-tx-skip! tx s #t)
              [(AggregatePrefix v count) (sum-prefix! accs v count)]))))
      (handle (sql-engine-skip! eng s #t)
        [(AggregatePrefix v count) (sum-prefix! accs v count)])))

(define-fn (ae-bridge-run-records! [eng : (Ref DbEngine)] [tx-p : (Ptr TxState)]
                                   [tid : u32] [lo : i64] [hi : i64]
                                   [accs : (Mut SqlAggregates)] [filter : (Ref SqlAggFilter)]
                                   [interrupt : (Ptr u8)]) -> i32
  (if (not (unsafe (ptr-null? tx-p)))
      (unsafe
        (let ([ts (slice-from-raw-parts tx-p 1)])
          (let-view #:mut ([tx (slice-at ts 0)])
            (handle (sql-tx-records! tx tid lo hi accs filter)
              [(SqlAggInterrupt) (sqlite-interrupted? interrupt)]
              [(SqlCollate a ao an b bo bn coll) (custom-collate a ao an b bo bn coll)]))))
      (handle (sql-engine-records! eng tid lo hi accs filter)
        [(SqlAggInterrupt) (sqlite-interrupted? interrupt)]
        [(SqlCollate a ao an b bo bn coll) (custom-collate a ao an b bo bn coll)])))

(define-fn (ae-bridge-run-range! [eng : (Ref DbEngine)] [tx-p : (Ptr TxState)]
                                 [iid : u32] [tid : u32] [lo : (Ref Bytes)] [hi : (Ref Bytes)]
                                 [accs : (Mut SqlAggregates)] [interrupt : (Ptr u8)]) -> i32
  (if (not (unsafe (ptr-null? tx-p)))
      (unsafe
        (let ([ts (slice-from-raw-parts tx-p 1)])
          (let-view #:mut ([tx (slice-at ts 0)])
            (handle (sql-tx-range! tx iid tid lo hi accs)
              [(SqlAggInterrupt) (sqlite-interrupted? interrupt)]
              [(SqlCollate a ao an b bo bn coll) (custom-collate a ao an b bo bn coll)]))))
      (handle (sql-engine-range! eng iid tid lo hi accs)
        [(SqlAggInterrupt) (sqlite-interrupted? interrupt)]
        [(SqlCollate a ao an b bo bn coll) (custom-collate a ao an b bo bn coll)])))

(define-fn (ae-bridge-run-keys! [eng : (Ref DbEngine)] [tx-p : (Ptr TxState)]
                                [iid : u32] [lo : (Ref Bytes)] [hi : (Ref Bytes)]
                                [accs : (Mut SqlAggregates)] [interrupt : (Ptr u8)]) -> i32
  (if (not (unsafe (ptr-null? tx-p)))
      (unsafe
        (let ([ts (slice-from-raw-parts tx-p 1)])
          (let-view #:mut ([tx (slice-at ts 0)])
            (handle (sql-tx-keys! tx iid lo hi accs)
              [(SqlAggInterrupt) (sqlite-interrupted? interrupt)]
              [(SqlCollate a ao an b bo bn coll) (custom-collate a ao an b bo bn coll)]))))
      (handle (sql-engine-keys! eng iid lo hi accs)
        [(SqlAggInterrupt) (sqlite-interrupted? interrupt)]
        [(SqlCollate a ao an b bo bn coll) (custom-collate a ao an b bo bn coll)])))

(define-fn (ae-bridge-run-table-reduction! [eng : (Ref DbEngine)] [tx-p : (Ptr TxState)]
                                           [tid : u32] [lo : i64] [hi : i64]
                                           [a : (Mut ScanAggregate)] [interrupt : (Ptr u8)]) -> i64
  (let ([scratch (bytes-empty)])
    (if (not (unsafe (ptr-null? tx-p)))
        (unsafe
          (let ([ts (slice-from-raw-parts tx-p 1)])
            (let-view #:mut ([tx (slice-at ts 0)])
              (handle
                (begin
                  (handle (tx-scan-range-span tx tid lo hi)
                    [(EmitKvSpan k buf off len) (table-aggregate-row! a scratch k buf off len)])
                  (field a rows))
                [(SqlAggInterrupt) (sqlite-interrupted? interrupt)]
                [(TableNotFound) -1]))))
        (handle
          (begin
            (handle (db-engine-scan-range-span-fast eng tid lo hi)
              [(EmitKvSpan k buf off len)
               (table-aggregate-row! a scratch k buf off len)
               (when (< (field a rows) 0) (perform ScanStop))])
            (field a rows))
          [(SqlAggInterrupt) (sqlite-interrupted? interrupt)]
          [(TableNotFound) -1]
          [(ScanStop) (field a rows)]))))

(define-fn (ae-bridge-run-product! [eng : (Ref DbEngine)] [tx-p : (Ptr TxState)]
                                   [p : (Mut SqlProduct)] [accs : (Mut SqlAggregates)]
                                   [interrupt : (Ptr u8)]) -> i32
  (if (not (unsafe (ptr-null? tx-p)))
      (unsafe
        (let ([ts (slice-from-raw-parts tx-p 1)])
          (let-view #:mut ([tx (slice-at ts 0)])
            (handle (sql-tx-product! tx p accs)
              [(SqlAggInterrupt) (sqlite-interrupted? interrupt)]
              [(SqlCollate a ao an b bo bn coll) (custom-collate a ao an b bo bn coll)]))))
      (handle (sql-engine-product! eng p accs)
        [(SqlAggInterrupt) (sqlite-interrupted? interrupt)]
        [(SqlCollate a ao an b bo bn coll) (custom-collate a ao an b bo bn coll)])))

(define-fn (ae-bridge-skip-err! [env : (Ptr u8)] [rc : i32]) -> Unit
  (let ([code : i32 (if (or (= rc -2) (= rc -3) (= rc -11)) 11 1)]
        [msg  (cond
                [(= rc -2)  (bytes-lit "corrupt index key")]
                [(= rc -3)  (bytes-lit "non-monotonic skip key")]
                [(= rc -4)  (bytes-lit "index range count error")]
                [(= rc -5)  (bytes-lit "table lookup error")]
                [(= rc -11) (bytes-lit "table lookup error")]
                [else       (bytes-lit "composite skip-scan error")])])
    (let-view ([(s n) (bytes-slice msg)])
      (mvcc_ae_cb_set_error env code (ddl-slice-ptr s n) n))))

(export-c (mvcc_ae_plan_loose_skip [env : (Ptr u8)] [c : (Ref SqlCore)]
                                   [ob_p : (Ptr SqlTerm)] [nob : u64]
                                   [tm : (Ref SqlTable)] [lbl : (Ref CString)]
                                   [indexes : (Ref SqlIndexes)] [colls_p : (Ptr SqlCollations)]
                                   [out : (Mut SqlLoosePlanOut)]) -> bool
  (let ([emp-ob (vec-new #:types (SqlTerm))]
        [emp-cl (sql-collations)])
    (let-view ([(ob mnob) (raw-or-empty-slice #:types (SqlTerm) ob_p nob emp-ob)]
               [colls (raw-or-default-ref #:types (SqlCollations) colls_p emp-cl)])
      (handle
        (sql-agg-plan-loose-skip! c ob mnob tm lbl indexes colls out)
        [(AggIndexStats im st) (mvcc_ae_cb_index_stats env im st)]))))

(export-c (mvcc_ae_exec_loose_skip [env : (Ptr u8)] [eng : (Ref DbEngine)] [tx_p : (Ptr TxState)]
                                   [c : (Ref SqlCore)] [tm : (Ref SqlTable)] [tid : u32]
                                   [im : (Ref SqlIndex)] [colls_p : (Ptr SqlCollations)]
                                   [plan : (Ref SqlLoosePlanOut)]
                                   [out_cols : (Mut SqlResultColumns)]
                                   [out_rows : (Mut SqlResultRows)]) -> i32
  (let ([emp-cl (sql-collations)])
    (let-view ([colls (raw-or-default-ref #:types (SqlCollations) colls_p emp-cl)])
      (handle
        (sql-agg-exec-loose-skip! c tm tid im colls plan out_cols out_rows)
        [(AggSetError code msg n) (mvcc_ae_cb_set_error env code (ddl-slice-ptr msg n) n)]
        [(AggRunSkip s) (ae-bridge-run-skip! eng tx_p s)]))))

(export-c (mvcc_ae_plan_fast_minmax [ctx : (Ptr u8)] [tm : (Ref SqlTable)] [fi : (Ref SqlFrom)]
                                    [lbl : (Ref CString)] [indexes : (Ref SqlIndexes)]
                                    [colls_p : (Ptr SqlCollations)]
                                    [agg_nodes_p : (Ptr (OptionalBox SqlExpr))] [na : u64]
                                    [n_conj : i32] [pkr : (Ref PkRange)]
                                    [items : (Mut SqlExtrema)]) -> i32
  (let ([emp-cl (sql-collations)]
        [emp-an (vec-new #:types ((OptionalBox SqlExpr)))])
    (let-view ([colls (raw-or-default-ref #:types (SqlCollations) colls_p emp-cl)]
               [(an mna) (raw-or-empty-slice #:types ((OptionalBox SqlExpr)) agg_nodes_p na emp-an)])
      (handle
        (sql-agg-plan-fast-minmax! tm fi lbl indexes colls an mna n_conj pkr items)
        [(AggBindIndexBounds im sc0 tk wmax lo hi ol oe oc)
         (mvcc_ae_cb_bind_index_bounds ctx im sc0 tk wmax lo hi ol oe oc)]
        [(AggAnalyzeCountIdx oe oiid olo ohi)
         (mvcc_ae_cb_analyze_count_idx ctx oe oiid olo ohi)]))))

(export-c (mvcc_ae_explain_composite_prefix_skip [env : (Ptr u8)] [ctx : (Ptr u8)]
                                                 [tm : (Ref SqlTable)] [tid : u32]
                                                 [fi : (Ref SqlFrom)]
                                                 [indexes : (Ref SqlIndexes)]
                                                 [colls_p : (Ptr SqlCollations)]
                                                 [specs_p : (Ptr SqlAggSpec)]
                                                 [direct_p : (Ptr i32)] [na : u64]
                                                 [n_conj : i32] [best_est : i64]
                                                 [out_best : (Mut SqlSkipIndex)]) -> bool
  (let ([emp-cl (sql-collations)]
        [emp-sp (vec-new #:types (SqlAggSpec))]
        [emp-dc (vec-new #:types (i32))])
    (let-view ([colls (raw-or-default-ref #:types (SqlCollations) colls_p emp-cl)]
               [(sp mns) (raw-or-empty-slice #:types (SqlAggSpec) specs_p na emp-sp)]
               [(dc mnd) (raw-or-empty-slice #:types (i32) direct_p na emp-dc)])
      (let ([k (min mns mnd)])
        (let-view ([sp2 (sub-slice sp 0 k)] [dc2 (sub-slice dc 0 k)])
          (let ([s-opt (handle
                         (sql-agg-plan-composite-prefix-skip! tm tid fi indexes colls sp2 dc2 k
                                                              n_conj best_est out_best)
                         [(AggIndexStats im st) (mvcc_ae_cb_index_stats env im st)]
                         [(AggBindIndexBounds im sc0 tk wmax lo hi ol oe oc)
                          (mvcc_ae_cb_bind_index_bounds ctx im sc0 tk wmax lo hi ol oe oc)])])
            (not (box-empty? s-opt))))))))

(export-c (mvcc_ae_run_composite_prefix_skip [env : (Ptr u8)] [ctx : (Ptr u8)]
                                             [eng : (Ref DbEngine)] [tx_p : (Ptr TxState)]
                                             [tm : (Ref SqlTable)] [tid : u32]
                                             [fi : (Ref SqlFrom)]
                                             [indexes : (Ref SqlIndexes)]
                                             [colls_p : (Ptr SqlCollations)]
                                             [specs_p : (Ptr SqlAggSpec)]
                                             [direct_p : (Ptr i32)] [na : u64]
                                             [n_conj : i32] [best_est : i64]
                                             [accs : (Mut SqlAggregates)]
                                             [out_set_lookup : (Mut bool)]) -> i32
  (mut-set! out_set_lookup #f)
  (let ([emp-cl (sql-collations)]
        [emp-sp (vec-new #:types (SqlAggSpec))]
        [emp-dc (vec-new #:types (i32))])
    (let-view ([colls (raw-or-default-ref #:types (SqlCollations) colls_p emp-cl)]
               [(sp mns) (raw-or-empty-slice #:types (SqlAggSpec) specs_p na emp-sp)]
               [(dc mnd) (raw-or-empty-slice #:types (i32) direct_p na emp-dc)])
      (let ([k (min mns mnd)])
        (let-view ([sp2 (sub-slice sp 0 k)] [dc2 (sub-slice dc 0 k)])
          (var [best : SqlSkipIndex (SqlSkipIndex -1 0 0 0 0 0 0 #f #f #f)])
          (var [s-opt : (OptionalBox SqlSkip)
                 (handle
                   (sql-agg-plan-composite-prefix-skip! tm tid fi indexes colls sp2 dc2 k
                                                        n_conj best_est best)
                   [(AggIndexStats im st) (mvcc_ae_cb_index_stats env im st)]
                   [(AggBindIndexBounds im sc0 tk wmax lo hi ol oe oc)
                    (mvcc_ae_cb_bind_index_bounds ctx im sc0 tk wmax lo hi ol oe oc)])])
          (when (box-empty? s-opt) (return 0))
          (when (unsafe (ptr-null? tx_p)) (mut-set! out_set_lookup #t))
          (when (field best empty) (return 1))
          (var [rc : i32 0])
          (let-view #:mut ([(ss sn) (optional-box-mut-view s-opt)])
            (when (> sn 0)
              (let-view #:mut ([s (slice-at ss 0)])
                (set! rc (ae-bridge-run-counted-skip! eng tx_p s accs)))))
          (when (= rc 0) (return 1))
          (when (= rc -6)
            (sql-aggs-reset! accs)
            (return 0))
          (ae-bridge-skip-err! env rc)
          1)))))

(export-c (mvcc_ae_is_pure_count_star [c : (Ref SqlCore)] [tm : (Ref SqlTable)]
                                      [lbl : (Ref CString)]) -> i32
  (sql-agg-is-pure-count-star? c tm lbl))

(export-c (mvcc_ae_remember_range [c : (Mut SqlCore)] [tm : (Ref SqlTable)] [tid : i32]
                                  [lbl : (Ref CString)] [cached_gen : u64]
                                  [slot : i32] [idx_col0 : i32] [idx_coll0 : u8]
                                  [specs_p : (Ptr SqlAggSpec)] [direct_p : (Ptr i32)]
                                  [na : u64] [all_items_direct : bool]) -> Unit
  (let ([emp-sp (vec-new #:types (SqlAggSpec))]
        [emp-dc (vec-new #:types (i32))])
    (let-view ([(sp mns) (raw-or-empty-slice #:types (SqlAggSpec) specs_p na emp-sp)]
               [(dc mnd) (raw-or-empty-slice #:types (i32) direct_p na emp-dc)])
      (let ([k (min mns mnd)])
        (let-view ([sp2 (sub-slice sp 0 k)] [dc2 (sub-slice dc 0 k)])
          (sql-agg-remember-range! c tm tid lbl cached_gen slot idx_col0 idx_coll0
                                   sp2 dc2 k all_items_direct))))))

(export-c (mvcc_ae_rebind_range [env : (Ptr u8)] [ctx : (Ptr u8)]
                                [udfs : (Ref (SqlFunctions NativeDefinition))]
                                [eng : (Ref DbEngine)] [tx_p : (Ptr TxState)] [interrupt : (Ptr u8)]
                                [c : (Mut SqlCore)] [tm : (Ref SqlTable)] [tid : i32]
                                [indexes : (Ref SqlIndexes)] [cached_gen : u64]
                                [out_cols : (Mut SqlResultColumns)]
                                [out_rows : (Mut SqlResultRows)]
                                [out_err : (Mut i32)]) -> i32
  (let ([has-udfs (with-view ([es udfs -> entries]) (> (vec-len es) 0))]
        [len-b (bytes-lit "length")])
    (handle
      (sql-agg-rebind-range! c tm tid indexes cached_gen has-udfs out_cols out_rows out_err)
      [(AggSetError code msg n) (mvcc_ae_cb_set_error env code (ddl-slice-ptr msg n) n)]
      [(AggBoundLeaf ex ov) (mvcc_ae_cb_bound_leaf env ex ov)]
      [(AggBindIndexBounds im sc0 tk wmax lo hi ol oe oc)
       (mvcc_ae_cb_bind_index_bounds ctx im sc0 tk wmax lo hi ol oe oc)]
      [(AggCheckUdfMatch e oid ocl)
       (mut-set! oid (sql-aggregate-id udfs e))
       (mut-set! ocl (let-view ([(ls ln) (bytes-slice len-b)]) (sql-function? udfs ls ln 1 #f)))]
      [(AggRunRecords rtid lo hi accs flt)
       (ae-bridge-run-records! eng tx_p rtid lo hi accs flt interrupt)]
      [(AggRunRange iid rtid lo hi accs)
       (ae-bridge-run-range! eng tx_p iid rtid lo hi accs interrupt)]
      [(SqlFinalize idx user? v)
       (mvcc_agg_finalize_cb env (unsafe (null-ptr u8)) 0 idx user? v)])))

(export-c (mvcc_ae_plan_between_filter [ctx : (Ptr u8)] [tm : (Ref SqlTable)]
                                       [lbl : (Ref CString)] [colls_p : (Ptr SqlCollations)]
                                       [p : (Ref SqlExpr)] [out : (Mut SqlAggFilter)]) -> Unit
  (let ([emp-cl (sql-collations)])
    (let-view ([colls (raw-or-default-ref #:types (SqlCollations) colls_p emp-cl)])
      (handle
        (sql-agg-plan-between-filter! tm lbl colls p out)
        [(AggPrepareBound ci coll ex ov) (mvcc_ae_cb_prepare_bound ctx ci coll ex ov)]))))

(export-c (mvcc_ae_cross_arg_ok [udfs : (Ref (SqlFunctions NativeDefinition))]
                                [e : (Ref SqlExpr)]) -> bool
  (let ([has-udfs (with-view ([es udfs -> entries]) (> (vec-len es) 0))])
    (handle
      (sql-agg-cross-arg-ok? e has-udfs)
      [(AggHasUdf nm n argc is-agg) (sql-function? udfs nm n argc is-agg)])))

(export-c (mvcc_ae_exists_cte_expr_ok [outer : (Ptr u8)] [e : (Ref SqlExpr)]
                                      [cols_p : (Ptr SqlResultColumn)] [nc : u64]
                                      [has_outer : bool]) -> bool
  (let ([emp-c (vec-new #:types (SqlResultColumn))])
    (let-view ([(cols mnc) (raw-or-empty-slice #:types (SqlResultColumn) cols_p nc emp-c)])
      (handle
        (sql-agg-exists-cte-expr-ok? e cols mnc has_outer)
        [(AggOuterHasCol ht tbl tl col cl)
         (mvcc_ae_cb_outer_has_col outer ht (ddl-slice-ptr tbl tl) tl (ddl-slice-ptr col cl) cl)]))))

(export-c (mvcc_ae_plan_formats [env : (Ptr u8)] [scope : (Ptr u8)]
                                [c : (Ref SqlCore)] [tm : (Ref SqlTable)]
                                [cte_rows : (Ref SqlResultRows)]
                                [scope_ncols : i32] [eval_depth : i32]
                                [accs : (Mut SqlAggregates)]) -> i32
  (handle
    (sql-agg-plan-formats! c tm cte_rows scope_ncols eval_depth accs)
    [(AggResolveColFast e od oc) (mvcc_ae_cb_resolve_col_fast scope e od oc)]
    [(AggBoundLeaf ex ov) (mvcc_ae_cb_bound_leaf env ex ov)]))

(export-c (mvcc_ae_scan_product [env : (Ptr u8)] [scope : (Ptr u8)]
                                [eng : (Ref DbEngine)] [tx_p : (Ptr TxState)] [interrupt : (Ptr u8)]
                                [c : (Ref SqlCore)] [tm : (Ref SqlTable)] [tid : u32]
                                [cte_rows : (Ref SqlResultRows)] [cte_ncols : i32]
                                [scope_ncols : i32] [eval_depth : i32] [fmt_col : i32]
                                [accs0 : (Mut SqlAggregates)]) -> bool
  (handle
    (sql-agg-scan-product! c tm tid cte_rows cte_ncols scope_ncols eval_depth fmt_col accs0)
    [(AggSetError code msg n) (mvcc_ae_cb_set_error env code (ddl-slice-ptr msg n) n)]
    [(AggResolveColFast e od oc) (mvcc_ae_cb_resolve_col_fast scope e od oc)]
    [(AggRunProduct p accs) (ae-bridge-run-product! eng tx_p p accs interrupt)]))

(export-c (mvcc_ae_scalar_local_key [e : (Ref SqlExpr)] [tm : (Ref SqlTable)]
                                    [lbl : (Ref CString)]) -> bool
  (sql-direct-scalar-local-key? e tm lbl))

(export-c (mvcc_ae_plan_direct_single [env : (Ptr u8)] [tm_p : (Ptr u8)]
                                      [c : (Ref SqlCore)] [tm : (Ref SqlTable)]
                                      [lbl : (Ref CString)]
                                      [conj_p : (Ptr (OptionalBox SqlExpr))] [nc : u64]
                                      [out : (Mut SqlDirectPlanOut)]) -> bool
  (let ([emp-cj (vec-new #:types ((OptionalBox SqlExpr)))])
    (let-view ([(conj mnc) (raw-or-empty-slice #:types ((OptionalBox SqlExpr)) conj_p nc emp-cj)])
      (handle
        (sql-direct-plan-single-table! c tm lbl conj mnc out)
        [(PlanHoisted child) (mvcc_plan_hoisted env child)]
        [(AggDetectSearch ex) (mvcc_ae_cb_detect_search env tm_p ex)]))))

(export-c (mvcc_ae_extrema_error [env : (Ptr u8)] [rc : i32]) -> Unit
  (handle
    (sql-agg-extrema-error! rc)
    [(AggSetError code msg n) (mvcc_ae_cb_set_error env code (ddl-slice-ptr msg n) n)]))

(export-c (mvcc_ae_loose_eligible [c : (Ref SqlCore)] [n_order_by : i32]
                                  [single_db_bound : bool] [has_temp_or_att : bool]) -> bool
  (sql-agg-loose-eligible? c n_order_by single_db_bound has_temp_or_att))

(export-c (mvcc_ae_streaming_eligible [udfs : (Ref (SqlFunctions NativeDefinition))]
                                      [c : (Ref SqlCore)] [n_order_by : i32]
                                      [single_db_bound : bool] [has_temp_or_att : bool]) -> bool
  (sql-agg-streaming-eligible? udfs c n_order_by single_db_bound has_temp_or_att))

(export-c (mvcc_ae_streaming_analyze [env : (Ptr u8)] [c : (Ref SqlCore)]
                                     [tm : (Ref SqlTable)] [lbl : (Ref CString)]
                                     [agg_buf : (Mut (Slice NativeExprBinding 32))]
                                     [specs : (Mut (Slice SqlAggSpec 32))]
                                     [conj_buf : (Mut (Slice NativeExprBinding 32))]
                                     [out_na : (Mut i32)] [out_nc : (Mut i32)]
                                     [out_cls : (Mut i32)] [out_mask : (Mut u64)]) -> bool
  (var [na-cnt : i32 0])
  (var [nc-cnt : i32 0])
  (handle
    (sql-agg-streaming-analyze! c tm lbl specs out_na out_nc out_cls out_mask)
    [(PlanHoisted child) (mvcc_plan_hoisted env child)]
    [(RecordAggregate ch)
     (sql-bind-fixed! agg_buf 32 na-cnt (native-binding ch) same-binding?)]
    [(AggRecordConjunct ch)
     (let ([idx nc-cnt])
       (if (and (>= idx 0) (< idx 32))
           (begin
             (slice-set! conj_buf (zext u64 idx) (native-binding ch))
             (set! nc-cnt (+ idx 1))
             #t)
           #f))]))

(export-c (mvcc_ae_exec_base_scan [env : (Ptr u8)] [bctx : (Ptr u8)]
                                  [outer : (Ptr u8)] [cols_p : (Ptr u8)]
                                  [benv : (Ref SqlBindEnv)]
                                  [meta_sc : (Ptr u8)]
                                  [eng : (Ref DbEngine)] [tx_p : (Ptr TxState)] [interrupt : (Ptr u8)]
                                  [udfs : (Ref (SqlFunctions NativeDefinition))]
                                  [enums_p : (Ptr SqlEnums)]
                                  [c : (Mut SqlCore)]
                                  [tm : (Ref SqlTable)] [tid : u32] [lbl : (Ref CString)]
                                  [indexes : (Ref SqlIndexes)] [im_p : (Ptr SqlIndex)]
                                  [colls_p : (Ptr SqlCollations)]
                                  [path : (Ref SqlBasePlan)]
                                  [agg_mask : u64] [scope_id : u64] [has_agg_or_win : bool]
                                  [conj_p : (Ptr (OptionalBox SqlExpr))] [nconj : u64]
                                  [ids_p : (Ptr i32)] [nres : u64]
                                  [agg_nodes_p : (Ptr (OptionalBox SqlExpr))]
                                  [specs_p : (Ptr SqlAggSpec)]
                                  [direct_p : (Ptr i32)] [na : u64]
                                  [all_direct_items : bool]
                                  [can_remember : bool] [cached_gen : u64]
                                  [has_progress : bool] [eval_depth : i32]
                                  [out_set_lookup : (Mut bool)]
                                  [out_row : (Mut SqlResultRow)]) -> i32
  (let ([emp-im (sql-index-empty)]
        [emp-cl (sql-collations)]
        [def-e  (sql-enums-new)]
        [emp-e (vec-new #:types ((OptionalBox SqlExpr)))]
        [emp-i (vec-new #:types (i32))]
        [emp-c (vec-new #:types (SqlResultCell))]
        [has-im (not (unsafe (ptr-null? im_p)))]
        [has-tx (not (unsafe (ptr-null? tx_p)))]
        [has-outer (not (unsafe (ptr-null? outer)))]
        [ckey (if (unsafe (ptr-null? cols_p)) 0 (unsafe (ptr-to-int cols_p)))]
        [udf-mask (sql-functions-builtin-mask udfs)])
    (let-view ([im (raw-or-default-ref #:types (SqlIndex) im_p emp-im)]
               [colls (raw-or-default-ref #:types (SqlCollations) colls_p emp-cl)]
               [enums (raw-or-default-ref #:types (SqlEnums) enums_p def-e)]
               [(cj mcj) (raw-or-empty-slice #:types ((OptionalBox SqlExpr)) conj_p nconj emp-e)]
               [(ids mid) (raw-or-empty-slice #:types (i32) ids_p nres emp-i)]
               [(an mna) (raw-or-empty-slice #:types ((OptionalBox SqlExpr)) agg_nodes_p na emp-e)]
               [(pars m-par) (raw-or-empty-slice #:types (SqlResultCell) (field benv params) (field benv nparams) emp-c)]
               [(empty-r1 empty-n1) (vec-slice emp-c)])
      (let ([ok-ptrs (and (not (unsafe (ptr-null? specs_p))) (not (unsafe (ptr-null? direct_p))) (> mna 0))])
        (if (not ok-ptrs)
            0
            (unsafe
              (let ([sp-sl (slice-from-raw-parts specs_p mna)]
                    [dc-sl (slice-from-raw-parts direct_p mna)])
                (handle
                  (sql-agg-exec-base-scan! udfs c tm tid lbl indexes im has-im colls path
                                           cj mcj ids mid an sp-sl dc-sl mna
                                           all_direct_items can_remember cached_gen
                                           has-tx has_progress eval_depth out_set_lookup out_row)
                  [(AggSetError code msg n) (mvcc_ae_cb_set_error env code (ddl-slice-ptr msg n) n)]
                  [(AggIndexStats im2 st) (mvcc_ae_cb_index_stats env im2 st)]
                  [(AggBindIndexBounds im2 sc0 tk wmax lo hi ol oe oc)
                   (mvcc_ae_cb_bind_index_bounds bctx im2 sc0 tk wmax lo hi ol oe oc)]
                  [(AggPrepareBound ci coll ex ov) (mvcc_ae_cb_prepare_bound bctx ci coll ex ov)]
                  [(AggBoundLeaf ex ov) (mvcc_ae_cb_bound_leaf env ex ov)]
                  [(AggIdxScanBlocks iid blo bhi a accs2)
                   (let ([dc-ro (slice-from-raw-parts direct_p mna)]
                         [cid-nonobj (if (and (not has-tx) (!= (field (field tm layout) without-rowid) 0))
                                         (db-engine-table-clustered-idx eng tid) -1)])
                     (handle
                       (cond
                         [has-tx
                          (handle
                            (let ([ts (slice-from-raw-parts tx_p 1)])
                              (let-view #:mut ([tx (slice-at ts 0)])
                                (sql-exec-agg-idx-blocks-tx! tx iid blo bhi a udfs enums tm tid im has-im accs2
                                                             (field path where-mask) agg_mask cj mcj ids mid an dc-ro mna
                                                             scope_id has_agg_or_win)))
                            [(CpLookupColumn spec rid ov) (cp-bridge-lookup-col! tx_p eng spec rid ov)]
                            [(CpLookupKColumn spec ktid pk n ov) (cp-bridge-lookup-kcol! tx_p eng spec ktid pk n ov)])]
                         [(db-engine-is-object? eng)
                          (handle
                            (sql-exec-agg-idx-blocks-obj! eng iid blo bhi a udfs enums tm tid im has-im accs2
                                                          (field path where-mask) agg_mask cj mcj ids mid an dc-ro mna
                                                          scope_id has_agg_or_win)
                            [(CpLookupColumn spec rid ov) (sql-engine-column! eng spec rid ov)]
                            [(CpLookupKColumn spec _ktid pk n ov)
                             (if (< cid-nonobj 0) -1 (sql-engine-kcolumn! eng spec (zext u32 cid-nonobj) pk n ov))])]
                         [else
                          (handle
                            (sql-exec-agg-idx-blocks! eng iid blo bhi a udfs enums tm tid im has-im accs2
                                                      (field path where-mask) agg_mask cj mcj ids mid an dc-ro mna
                                                      scope_id has_agg_or_win)
                            [(CpLookupColumn spec rid ov) (sql-engine-column-nonobj! eng spec rid ov)]
                            [(CpLookupKColumn spec _ktid pk n ov) (cp-bridge-lookup-kcol-nonobj! eng spec cid-nonobj pk n ov)])])
                       [(XsMarkIdxRowLookup) (mvcc_xs_mark_idx_row_lookup env)]
                       [(XsEvalExpr co nc e rid hr row nr sid raw ov)
                        (if (and (= co 0) (not has_agg_or_win) (not has-outer) (!= sid 0) (!= ckey 0)
                                 (let ([pctx (SqlEvalCtx sid ckey rid 0 100000000 udf-mask hr #f #f #f #t)])
                                   (sql-eval-pure-expr! e row nr empty-r1 empty-n1 pars m-par pctx eval_depth ov)))
                            #t
                            (mvcc_xs_eval_expr env outer cols_p co nc e rid hr (xs-row-ptr row nr) sid raw ov))]
                       [(XsEvalWhere co nc e rid hr row nr sid)
                        (let ([pr (if (and (= co 0) (not has_agg_or_win) (not has-outer) (!= sid 0) (!= ckey 0))
                                      (let ([pctx (SqlEvalCtx sid ckey rid 0 100000000 udf-mask hr #f #f #f #t)])
                                        (sql-eval-pure-where! e row nr empty-r1 empty-n1 pars m-par pctx eval_depth))
                                      -2)])
                          (if (>= pr 0)
                              pr
                              (mvcc_xs_eval_where env outer cols_p co nc e rid hr (xs-row-ptr row nr) sid)))]
                       [(XsBoundLeaf co nc e rid hr row nr sid ov)
                        (mvcc_xs_bound_leaf env outer cols_p co nc e rid hr (xs-row-ptr row nr) sid ov)]
                       [(XsCheckInterrupt) (mvcc_ic_check_interrupt env)]
                       [(XsSetError code msg n) (mvcc_ae_cb_set_error env code (ddl-slice-ptr msg n) n)]
                       [(SqlCollate a2 ao an2 b2 bo bn2 coll) (custom-collate a2 ao an2 b2 bo bn2 coll)]
                       [(SqlAggInterrupt) (sqlite-interrupted? interrupt)]))]
                  [(AggRunCountedSkip s accs2) (ae-bridge-run-counted-skip! eng tx_p s accs2)]
                  [(AggRunRecords rtid lo hi accs2 flt)
                   (ae-bridge-run-records! eng tx_p rtid lo hi accs2 flt interrupt)]
                  [(AggRunRange iid rtid blo bhi accs2)
                   (ae-bridge-run-range! eng tx_p iid rtid blo bhi accs2 interrupt)]
                  [(AggRunKeys iid blo bhi accs2)
                   (ae-bridge-run-keys! eng tx_p iid blo bhi accs2 interrupt)]
                  [(AggRunTableReduction rtid rlo rhi a)
                   (ae-bridge-run-table-reduction! eng tx_p rtid rlo rhi a interrupt)]
                  [(AggBaseCount p2)
                   (if has-tx
                       (let ([ts (slice-from-raw-parts tx_p 1)])
                         (let-view #:mut ([tx (slice-at ts 0)])
                           (sql-base-count-tx! tx p2)))
                       (sql-base-count eng p2))]
                  [(AggBaseFallback mode accs2 flt dc2 nd2)
                   (let ([k (min mna nd2)])
                     (let-view ([an-sub (sub-slice an 0 k)] [dc-sub (sub-slice dc2 0 k)])
                       (handle
                         (cond
                           [has-tx
                            (let ([ts (slice-from-raw-parts tx_p 1)])
                              (let-view #:mut ([tx (slice-at ts 0)])
                                (sql-exec-agg-base-fallback-tx! tx mode udfs tm tid im path accs2 flt agg_mask
                                                                cj mcj ids mid pars m-par has-outer an-sub dc-sub k scope_id has_agg_or_win)))]
                           [(db-engine-is-object? eng)
                            (sql-exec-agg-base-fallback-obj! eng mode udfs tm tid im path accs2 flt agg_mask
                                                             cj mcj ids mid pars m-par has-outer an-sub dc-sub k scope_id has_agg_or_win)]
                           [else
                            (sql-exec-agg-base-fallback! eng mode udfs tm tid im path accs2 flt agg_mask
                                                         cj mcj ids mid pars m-par has-outer an-sub dc-sub k scope_id has_agg_or_win)])
                         [(XsMarkIdxRowLookup) (mvcc_xs_mark_idx_row_lookup env)]
                         [(XsEvalExpr co nc e rid hr row nr sid raw ov)
                          (if (and (= co 0) (not has_agg_or_win) (not has-outer) (!= sid 0) (!= ckey 0)
                                   (let ([pctx (SqlEvalCtx sid ckey rid 0 100000000 udf-mask hr #f #f #f #t)])
                                     (sql-eval-pure-expr! e row nr empty-r1 empty-n1 pars m-par pctx eval_depth ov)))
                              #t
                              (mvcc_xs_eval_expr env outer cols_p co nc e rid hr (xs-row-ptr row nr) sid raw ov))]
                         [(XsEvalWhere co nc e rid hr row nr sid)
                          (let ([pr (if (and (= co 0) (not has_agg_or_win) (not has-outer) (!= sid 0) (!= ckey 0))
                                        (let ([pctx (SqlEvalCtx sid ckey rid 0 100000000 udf-mask hr #f #f #f #t)])
                                          (sql-eval-pure-where! e row nr empty-r1 empty-n1 pars m-par pctx eval_depth))
                                        -2)])
                            (if (>= pr 0)
                                pr
                                (mvcc_xs_eval_where env outer cols_p co nc e rid hr (xs-row-ptr row nr) sid)))]
                         [(XsBoundLeaf co nc e rid hr row nr sid ov)
                          (mvcc_xs_bound_leaf env outer cols_p co nc e rid hr (xs-row-ptr row nr) sid ov)]
                         [(XsCheckInterrupt) (mvcc_ic_check_interrupt env)]
                         [(XsSetError code msg n) (mvcc_ae_cb_set_error env code (ddl-slice-ptr msg n) n)]
                         [(SqlCollate a2 ao an2 b2 bo bn2 coll) (custom-collate a2 ao an2 b2 bo bn2 coll)]
                         [(ReadContinue) (mvcc_read_continue env)])))]
                  [(ScopeColBind ch a co) (mvcc_scope_bind_col meta_sc ch a co)]
                  [(SqlFinalize idx user? v)
                   (mvcc_agg_finalize_cb env (unsafe (null-ptr u8)) 0 idx user? v)]))))))))

(export-c (mvcc_ae_cte_product_eligible [c : (Ref SqlCore)] [n_order_by : i32]
                                        [has_temp_or_att : bool]) -> bool
  (sql-agg-cte-product-eligible? c n_order_by has_temp_or_att))

(export-c (mvcc_ae_cte_product_exec [env : (Ptr u8)]
                                    [scope : (Ptr u8)] [outer : (Ptr u8)] [scope_id : u64]
                                    [eng : (Ref DbEngine)] [tx_p : (Ptr TxState)] [interrupt : (Ptr u8)]
                                    [udfs : (Ref (SqlFunctions NativeDefinition))]
                                    [colls_p : (Ptr SqlCollations)]
                                    [c : (Ref SqlCore)] [tm : (Ref SqlTable)] [tid : u32]
                                    [cte_rows : (Ref SqlResultRows)] [cte_ncols : i32]
                                    [cols_p : (Ptr SqlResultColumn)] [nc : u64]
                                    [has_progress : bool] [has_agg_or_win_res : bool] [eval_depth : i32]
                                    [out_row : (Mut SqlResultRow)]
                                    [out_err : (Mut i32)]) -> i32
  (let ([emp-cl (sql-collations)]
        [emp-c (vec-new #:types (SqlResultColumn))]
        [has-outer (not (unsafe (ptr-null? outer)))]
        [cols-raw (unsafe (ptr-cast u8 cols_p))])
    (let-view ([colls (raw-or-default-ref #:types (SqlCollations) colls_p emp-cl)]
               [(cols mnc) (raw-or-empty-slice #:types (SqlResultColumn) cols_p nc emp-c)])
      (handle
        (sql-agg-cte-product-exec! udfs colls c tm tid cte_rows cte_ncols cols mnc
                                   has-outer has_progress has_agg_or_win_res eval_depth out_row out_err)
        [(AggSetError code msg n) (mvcc_ae_cb_set_error env code (ddl-slice-ptr msg n) n)]
        [(AggHasUdf nm n argc is-agg) (sql-function? udfs nm n argc is-agg)]
        [(AggOuterHasCol ht tbl tl col cl)
         (mvcc_ae_cb_outer_has_col outer ht (ddl-slice-ptr tbl tl) tl (ddl-slice-ptr col cl) cl)]
        [(AggResolveColFast e od oc) (mvcc_ae_cb_resolve_col_fast scope e od oc)]
        [(AggBoundLeaf ex ov) (mvcc_ae_cb_bound_leaf env ex ov)]
        [(AggRunProduct p accs2) (ae-bridge-run-product! eng tx_p p accs2 interrupt)]
        [(AggCteFallback accs2 fmt-col)
         (handle
           (if (unsafe (ptr-null? tx_p))
               (sql-exec-agg-cte-fallback! eng tid udfs c tm cte_rows cte_ncols accs2 fmt-col
                                           scope_id has_agg_or_win_res)
               (unsafe
                 (let ([ts (slice-from-raw-parts tx_p 1)])
                   (let-view #:mut ([tx (slice-at ts 0)])
                     (sql-exec-agg-cte-fallback-tx! tx tid udfs c tm cte_rows cte_ncols accs2 fmt-col
                                                    scope_id has_agg_or_win_res)))))
           [(XsEvalExpr co nc2 e rid hr row nr sid raw ov)
            (mvcc_xs_eval_expr env outer cols-raw co nc2 e rid hr (xs-row-ptr row nr) sid raw ov)]
           [(XsBoundLeaf co nc2 e rid hr row nr sid ov)
            (mvcc_xs_bound_leaf env outer cols-raw co nc2 e rid hr (xs-row-ptr row nr) sid ov)]
           [(XsCheckInterrupt) (mvcc_ic_check_interrupt env)]
           [(XsSetError code msg n) (mvcc_ae_cb_set_error env code (ddl-slice-ptr msg n) n)]
           [(SqlCollate a2 ao an2 b2 bo bn2 coll) (custom-collate a2 ao an2 b2 bo bn2 coll)]
           [(SqlAggInterrupt) (sqlite-interrupted? interrupt)])]
        [(ScopeColBind ch a co) (mvcc_scope_bind_col scope ch a co)]
        [(SqlFinalize idx user? v)
         (mvcc_agg_finalize_cb env (unsafe (null-ptr u8)) 0 idx user? v)]))))

;; ============================================================================
;; Wave 6 Step 3: SQL DML Engine (INSERT / UPDATE / DELETE / FK / UPSERT)
;; (`sqlite/sql-dml-engine.rkt`)
;; ============================================================================

(import-c (mvcc_dml_cb_set_error [env : (Ptr u8)] [code : i32] [msg : (Ptr u8)] [n : u64]) -> Unit)
(import-c (mvcc_dml_cb_check_page_err [env : (Ptr u8)]) -> i32)
(import-c (mvcc_dml_cb_check_interrupt [env : (Ptr u8)]) -> bool)
(import-c (mvcc_dml_cb_alloc_scope_id) -> u64)
(import-c (mvcc_dml_cb_has_triggers [env : (Ptr u8)] [tm_p : (Ptr u8)] [ev : i32]) -> bool)
(import-c (mvcc_dml_cb_fk_has_child_refs [env : (Ptr u8)] [tm_p : (Ptr u8)]) -> bool)
(import-c (mvcc_dml_cb_set_has_deferred_fk [env : (Ptr u8)]) -> Unit)
(import-c (mvcc_dml_cb_set_last_insert_rowid [env : (Ptr u8)] [rid : i64]) -> Unit)
(import-c (mvcc_dml_cb_update_hook [env : (Ptr u8)] [tm_p : (Ptr u8)] [op : i32] [rid : i64]) -> Unit)
(import-c (mvcc_dml_cb_repl_tag [env : (Ptr u8)] [tm_p : (Ptr u8)] [mode : i32]
                                [has_ov : bool] [ov : (Ref SqlWriteView)]
                                [has_or : bool] [orow : (Ref SqlResultRow)]
                                [has_nv : bool] [nv : (Ref SqlWriteView)]) -> Unit)
(import-c (mvcc_dml_cb_non_btree_insert [env : (Ptr u8)] [idxs : (Ref SqlIndexes)]
                                        [view : (Ref SqlWriteView)]) -> i32)
(import-c (mvcc_dml_cb_non_btree_delete [env : (Ptr u8)] [idxs : (Ref SqlIndexes)]
                                        [has_v : bool] [view : (Ref SqlWriteView)]
                                        [has_r : bool] [row : (Ref SqlResultRow)]) -> i32)
(import-c (mvcc_dml_cb_coerce_rich_col [env : (Ptr u8)] [tm_p : (Ptr u8)] [ci : i32]
                                       [in_v : (Ref SqlResultCell)] [out_v : (Mut SqlResultCell)]
                                       [ebuf : (Mut Bytes)]) -> i32)
(import-c (mvcc_dml_cb_eval_default_expr [env : (Ptr u8)] [expr : (Ref SqlExpr)]
                                         [out_v : (Mut SqlResultCell)]) -> i32)
(import-c (mvcc_dml_cb_eval_gen_expr [env : (Ptr u8)] [tm_p : (Ptr u8)] [expr : (Ref SqlExpr)]
                                     [view : (Ref SqlWriteView)] [has_rid : bool]
                                     [out_v : (Mut SqlResultCell)]) -> i32)
(import-c (mvcc_dml_cb_eval_gen_expr_cells [env : (Ptr u8)] [tm_p : (Ptr u8)] [expr : (Ref SqlExpr)]
                                           [row : (Ptr SqlResultCell)] [nc : u64]
                                           [rid : i64] [has_rid : bool]
                                           [out_v : (Mut SqlResultCell)]) -> i32)
(import-c (mvcc_dml_cb_eval_table_checks [env : (Ptr u8)] [tm_p : (Ptr u8)]
                                         [view : (Ref SqlWriteView)] [cmode : i32]) -> i32)
(import-c (mvcc_dml_cb_cat_retain [cat_tok : u64]) -> Unit)
(import-c (mvcc_dml_cb_fire_triggers [env : (Ptr u8)] [tm_p : (Ptr u8)]
                                     [timing : i32] [ev : i32] [mask : u64]
                                     [has_ov : bool] [ov : (Ref SqlWriteView)]
                                     [has_or : bool] [orow : (Ref SqlResultRow)] [orid : i64]
                                     [has_nv : bool] [nv : (Ref SqlWriteView)] [nrid : i64]) -> i32)
(import-c (mvcc_dml_cb_upsert_target_where [env : (Ptr u8)] [tm_p : (Ptr u8)]
                                           [expr : (Ref SqlExpr)] [view : (Ref SqlWriteView)]) -> i32)
(import-c (mvcc_dml_cb_upsert_update_where [env : (Ptr u8)] [tm_p : (Ptr u8)]
                                           [expr : (Ref SqlExpr)]
                                           [existing : (Ref SqlWriteView)] [excluded : (Ref SqlWriteView)]
                                           [ups_sid : u64]) -> i32)
(import-c (mvcc_dml_cb_upsert_assign [env : (Ptr u8)] [tm_p : (Ptr u8)] [st_p : (Ptr u8)]
                                     [s : (Mut SqlCandidate)] [uc_idx : u64]
                                     [existing : (Ref SqlWriteView)] [excluded : (Ref SqlWriteView)]
                                     [ups_sid : u64]) -> i32)
(import-c (mvcc_dml_cb_update_assign [env : (Ptr u8)] [st_p : (Ptr u8)] [s : (Mut SqlCandidate)]
                                     [old : (Ref SqlResultRow)] [cols : (Ptr SqlResultColumn)]
                                     [nc : u64] [has_rowid : bool] [scope_id : u64]) -> i32)
(import-c (mvcc_dml_cb_scan_table [env : (Ptr u8)] [tm_p : (Ptr u8)] [where_p : (Ptr SqlExpr)]
                                  [del_mask : u64]
                                  [out_cols : (Mut SqlResultColumns)]
                                  [out_rows : (Mut SqlResultRows)]) -> i32)
(import-c (mvcc_dml_cb_exec_select [env : (Ptr u8)] [st_p : (Ptr u8)]
                                   [out_cols : (Mut SqlResultColumns)]
                                   [out_rows : (Mut SqlResultRows)]) -> i32)
(import-c (mvcc_dml_cb_stage_values [env : (Ptr u8)] [st_p : (Ptr u8)]
                                    [rows : (Mut SqlWriteRows)] [view : (Mut SqlWriteView)]
                                    [actual : (Mut u64)]) -> i32)
(import-c (mvcc_dml_cb_next_child_fk [env : (Ptr u8)] [ptm_p : (Ptr u8)]
                                     [t_cur : (Mut i32)] [fk_cur : (Mut i32)]
                                     [out_ptm_owner : (Mut (Ptr SqlTable))] [out_ptid : (Mut u32)]
                                     [out_ctm_p : (Mut (Ptr u8))] [out_ctm_owner : (Mut (Ptr SqlTable))]
                                     [out_ctid : (Mut u32)] [out_fk_idx : (Mut u64)]
                                     [out_cat_idxs : (Mut (Ptr SqlIndexes))] [out_colls : (Mut (Ptr SqlCollations))]
                                     [out_in_tx : (Mut bool)] [out_defer_all : (Mut bool)]
                                     [out_repl_active : (Mut bool)]) -> bool)

(define-fn (dml-tok-ptr [tok : u64]) -> (Ptr u8)
  (unsafe (int-to-ptr u8 tok)))

(define-fn (dml-bridge-fk-parent-actions! [env : (Ptr u8)] [eng : (Ref DbEngine)]
                                          [flag : (Ptr u8)] [tx0 : (Mut TxState)]
                                          [ptm-tok : u64]
                                          [source : (Ref (Slice SqlResultRow src-len))] [src-len : u64]
                                          [nr : u64]
                                          [has-old : bool] [old : (Ref SqlWriteView)]
                                          [has-next : bool] [next : (Ref SqlWriteView)]
                                          [has-rows : bool] [rows : (Ref SqlWriteRows)]
                                          [depth : i32] [deleting : bool]) -> i32
  (when (> depth 32)
    (let ([msg (bytes-lit "too many levels of foreign key cascade")])
      (let-view ([(ms mn) (bytes-slice msg)])
        (mvcc_dml_cb_set_error env 1 (ddl-slice-ptr ms mn) mn)))
    (return 1))
  (var [t-cur : i32 0])
  (var [fk-cur : i32 0])
  (let ([emp-tm (empty-sql-table)]
        [emp-ix (sql-schema-indexes-new)]
        [emp-cl (sql-collations)])
    (loop ()
      (var [ptm-op : (Ptr SqlTable) (unsafe (null-ptr SqlTable))])
      (var [ptid : u32 0])
      (var [ctm-p : (Ptr u8) (unsafe (null-ptr u8))])
      (var [ctm-op : (Ptr SqlTable) (unsafe (null-ptr SqlTable))])
      (var [ctid : u32 0])
      (var [fk-idx : u64 0])
      (var [cat-ix-p : (Ptr SqlIndexes) (unsafe (null-ptr SqlIndexes))])
      (var [colls-p : (Ptr SqlCollations) (unsafe (null-ptr SqlCollations))])
      (var [in-tx : bool #f])
      (var [defer-all : bool #f])
      (var [repl-active : bool #f])
      (unless (mvcc_dml_cb_next_child_fk env (dml-tok-ptr ptm-tok) t-cur fk-cur
                                         ptm-op ptid ctm-p ctm-op ctid fk-idx
                                         cat-ix-p colls-p in-tx defer-all repl-active)
        (return 0))
      (let ([rc : i32
              (let-view ([ptm (raw-or-default-ref #:types (SqlTable) ptm-op emp-tm)]
                         [ctm (raw-or-default-ref #:types (SqlTable) ctm-op emp-tm)]
                         [cat-ix (raw-or-default-ref #:types (SqlIndexes) cat-ix-p emp-ix)]
                         [colls (raw-or-default-ref #:types (SqlCollations) colls-p emp-cl)])
                (handle
                  (sql-dml-fk-exec-one-fk! eng tx0 ptm ptid ctm (unsafe (ptr-to-int ctm-p)) ctid
                                           fk-idx cat-ix colls source src-len nr
                                           has-old old has-next next has-rows rows
                                           depth deleting in-tx defer-all repl-active)
                  [(DmlSetError code msg n) (mvcc_dml_cb_set_error env code (ddl-slice-ptr msg n) n)]
                  [(DmlCheckPageErr) (mvcc_dml_cb_check_page_err env)]
                  [(DmlHasTriggers tok ev) (mvcc_dml_cb_has_triggers env (dml-tok-ptr tok) ev)]
                  [(DmlFkHasChildRefs tok) (mvcc_dml_cb_fk_has_child_refs env (dml-tok-ptr tok))]
                  [(DmlSetHasDeferredFk) (mvcc_dml_cb_set_has_deferred_fk env)]
                  [(DmlSetLastInsertRowid rid) (mvcc_dml_cb_set_last_insert_rowid env rid)]
                  [(DmlCoerceRichCol tok ci iv ov eb)
                   (mvcc_dml_cb_coerce_rich_col env (dml-tok-ptr tok) ci iv ov eb)]
                  [(DmlEvalDefaultExpr tx ex ov) (mvcc_dml_cb_eval_default_expr env ex ov)]
                  [(DmlEvalGenExpr tx tok ex vw hrid ov)
                   (mvcc_dml_cb_eval_gen_expr env (dml-tok-ptr tok) ex vw hrid ov)]
                  [(DmlEvalTableChecks tx tok vw cm)
                   (mvcc_dml_cb_eval_table_checks env (dml-tok-ptr tok) vw cm)]
                  [(DmlFireTriggers tx tok tmng ev msk hov ov hor orw orid hnv nv nrid)
                   (mvcc_dml_cb_fire_triggers env (dml-tok-ptr tok) tmng ev msk hov ov hor orw orid hnv nv nrid)]
                  [(DmlNonBtreeInsert tx ixs vw) (mvcc_dml_cb_non_btree_insert env ixs vw)]
                  [(DmlNonBtreeDelete tx ixs hv vw hr rw) (mvcc_dml_cb_non_btree_delete env ixs hv vw hr rw)]
                  [(DmlReplTag tok mode hov ov hor orw hnv nv)
                   (mvcc_dml_cb_repl_tag env (dml-tok-ptr tok) mode hov ov hor orw hnv nv)]
                  [(DmlFkLookup ctok fk tgt prnt need)
                   (mvcc_fk_lookup env (dml-tok-ptr ctok) fk tgt prnt need)]
                  [(DmlFkParentActions tx ptok s2 sl2 nr2 ho2 o2 hn2 n2 hr2 r2 dep2 del2)
                   (dml-bridge-fk-parent-actions! env eng flag tx ptok s2 sl2 nr2 ho2 o2 hn2 n2 hr2 r2 dep2 del2)]
                  [(WriteInterrupted) (sqlite-interrupted? flag)]
                  [(SqlCollate a ao an b bo bn coll) (custom-collate a ao an b bo bn coll)]))])
        (if (= rc 0) (recur) rc)))))

(define-fn (dml-bridge-find-seq-tid [cat-tok : u64]) -> i32
  (when (= cat-tok 0) (return -1))
  (var [tid : i32 -1])
  (let ([nm (bytes-lit "sqlite_sequence")])
    (let-view ([(ns nn) (bytes-slice nm)])
      (let ([tok (mvcc_ddl_cb_cat_find_table cat-tok (ddl-slice-ptr ns nn) nn tid)])
        (when (= tok 0) (return -1))
        (let ([tp (mvcc_ddl_cb_tm_owner tok)])
          (if (unsafe (ptr-null? tp))
              -1
              (unsafe
                (let ([ts (slice-from-raw-parts tp 1)])
                  (let-view ([tm (slice-at ts 0)])
                    (if (>= (field (field tm layout) ncols) 2) tid -1))))))))))

(export-c (mvcc_write_plan_new) -> (Box SqlWritePlan)
  (box-new (sql-write-plan-new)))

(export-c (mvcc_write_plan_free [p : (Box SqlWritePlan)]) -> Unit
  (var [wp : SqlWritePlan (box-unbox p)])
  (handle
    (sql-write-plan-clear! wp)
    [(DmlCatRelease tok) (mvcc_ddl_cb_cat_release tok)]))

(export-c (mvcc_dml_eval_generated_cols [env : (Ptr u8)] [tx0 : (Mut TxState)]
                                        [tm : (Ref SqlTable)] [tm_p : (Ptr u8)]
                                        [row_p : (Ptr SqlResultCell)] [nc : u64]
                                        [rowid : i64] [has_rowid : bool]) -> i32
  (when (or (= nc 0) (unsafe (ptr-null? row_p))) (return 0))
  (unsafe
    (let ([rs (slice-from-raw-parts row_p nc)])
      (handle
        (sql-dml-eval-generated-cols! tx0 tm (ptr-to-int tm_p) rs nc rowid has_rowid)
        [(DmlSetError code msg n) (mvcc_dml_cb_set_error env code (ddl-slice-ptr msg n) n)]
        [(DmlCoerceRichCol tok ci iv ov eb)
         (mvcc_dml_cb_coerce_rich_col env (dml-tok-ptr tok) ci iv ov eb)]
        [(DmlEvalGenExprCells tx tok ex rws rnc rid hrid ov)
         (mvcc_dml_cb_eval_gen_expr_cells env (dml-tok-ptr tok) ex
           (if (> rnc 0) (slice-as-ptr rws) (null-ptr SqlResultCell)) rnc rid hrid ov)]))))

(export-c (mvcc_dml_fk_check_child_row [env : (Ptr u8)] [tx : (Mut TxState)]
                                       [tm : (Ref SqlTable)] [tm_p : (Ptr u8)] [tid : u32]
                                       [view : (Ref SqlWriteView)] [refresh : bool]
                                       [in_tx : bool] [defer_all : bool] [flag : (Ptr u8)]) -> i32
  (handle
    (sql-dml-fk-check-child-row! tx tm (unsafe (ptr-to-int tm_p)) tid view refresh in_tx defer_all)
    [(DmlSetError code msg n) (mvcc_dml_cb_set_error env code (ddl-slice-ptr msg n) n)]
    [(DmlCheckPageErr) (mvcc_dml_cb_check_page_err env)]
    [(DmlSetHasDeferredFk) (mvcc_dml_cb_set_has_deferred_fk env)]
    [(DmlFkLookup ctok fk tgt prnt need) (mvcc_fk_lookup env (dml-tok-ptr ctok) fk tgt prnt need)]
    [(WriteInterrupted) (sqlite-interrupted? flag)]
    [(SqlCollate a ao an b bo bn coll) (custom-collate a ao an b bo bn coll)]))

(export-c (mvcc_dml_fk_verify_table [env : (Ptr u8)] [tx : (Mut TxState)]
                                    [tm : (Ref SqlTable)] [tm_p : (Ptr u8)] [tid : u32]
                                    [flag : (Ptr u8)]) -> i32
  (handle
    (sql-dml-fk-verify-table! tx tm (unsafe (ptr-to-int tm_p)) tid)
    [(DmlSetError code msg n) (mvcc_dml_cb_set_error env code (ddl-slice-ptr msg n) n)]
    [(DmlCheckPageErr) (mvcc_dml_cb_check_page_err env)]
    [(DmlCheckInterrupt) (mvcc_dml_cb_check_interrupt env)]
    [(DmlSetHasDeferredFk) (mvcc_dml_cb_set_has_deferred_fk env)]
    [(DmlFkLookup ctok fk tgt prnt need) (mvcc_fk_lookup env (dml-tok-ptr ctok) fk tgt prnt need)]
    [(WriteInterrupted) (sqlite-interrupted? flag)]
    [(SqlCollate a ao an b bo bn coll) (custom-collate a ao an b bo bn coll)]))

(export-c (mvcc_dml_backfill_virtual [env : (Ptr u8)] [eng : (Ref DbEngine)] [tx0 : (Mut TxState)]
                                     [old_tm : (Ref SqlTable)] [old_tid : u32]
                                     [new_tm : (Ref SqlTable)] [new_tm_p : (Ptr u8)] [new_tid : u32]) -> i32
  (handle
    (sql-dml-backfill-virtual-col! eng tx0 old_tm old_tid new_tm (unsafe (ptr-to-int new_tm_p)) new_tid)
    [(DmlSetError code msg n) (mvcc_dml_cb_set_error env code (ddl-slice-ptr msg n) n)]
    [(DmlCheckPageErr) (mvcc_dml_cb_check_page_err env)]
    [(DmlCheckInterrupt) (mvcc_dml_cb_check_interrupt env)]
    [(DmlCoerceRichCol tok ci iv ov eb)
     (mvcc_dml_cb_coerce_rich_col env (dml-tok-ptr tok) ci iv ov eb)]
    [(DmlEvalDefaultExpr tx ex ov) (mvcc_dml_cb_eval_default_expr env ex ov)]
    [(DmlEvalGenExpr tx tok ex vw hrid ov)
     (mvcc_dml_cb_eval_gen_expr env (dml-tok-ptr tok) ex vw hrid ov)]
    [(DmlEvalTableChecks tx tok vw cm)
     (mvcc_dml_cb_eval_table_checks env (dml-tok-ptr tok) vw cm)]
    [(DmlSetLastInsertRowid rid) (mvcc_dml_cb_set_last_insert_rowid env rid)]))

(export-c (mvcc_dml_try_prepared_write [env : (Ptr u8)] [p : (Mut SqlWritePlan)] [cur_cat_tok : u64]
                                       [has_tm : bool] [tm_p : (Ptr SqlTable)] [tm_raw : (Ptr u8)] [tid : u32]
                                       [all_idxs : (Ref SqlIndexes)] [colls_p : (Ptr SqlCollations)]
                                       [eng : (Ref DbEngine)] [tx0 : (Mut TxState)]
                                       [st : (Ref SqlStatement)]
                                       [params_p : (Ptr SqlResultCell)] [np : u64]
                                       [has_update_cb : bool] [has_temp_db : bool]
                                       [has_progress_cb : bool] [repl_active : bool]
                                       [flag : (Ptr u8)]
                                       [out_changes : (Mut i32)] [out_used : (Mut bool)]
                                       [out_lid : (Mut i64)] [out_set_lid : (Mut bool)]) -> i32
  (mut-set! out_lid 0)
  (mut-set! out_set_lid #f)
  (let ([emp-tm (empty-sql-table)]
        [emp-cl (sql-collations)]
        [emp-p  (vec-new #:types (SqlResultCell))]
        [null-sc (unsafe (null-ptr u8))]
        [dm (tx-write-count tx0)]
        [im (tx-idx-write-count tx0)]
        [tm-m (tx-trunc-count tx0)])
    (let-view ([tm (raw-or-default-ref #:types (SqlTable) tm_p emp-tm)]
               [colls (raw-or-default-ref #:types (SqlCollations) colls_p emp-cl)]
               [(ps mnp) (raw-or-empty-slice #:types (SqlResultCell) params_p np emp-p)])
      (let ([rc
             (handle
               (sql-dml-try-prepared-write! p cur_cat_tok has_tm tm (unsafe (ptr-to-int tm_raw)) tid
                                            all_idxs colls eng tx0 st ps mnp
                                            has_update_cb has_temp_db has_progress_cb repl_active
                                            out_changes out_used)
               [(DmlSetError code msg n) (mvcc_dml_cb_set_error env code (ddl-slice-ptr msg n) n)]
               [(DmlCheckPageErr) (mvcc_dml_cb_check_page_err env)]
               [(DmlAllocScopeId) (mvcc_dml_cb_alloc_scope_id)]
               [(DmlCatRetain tok) (mvcc_dml_cb_cat_retain tok)]
               [(DmlCatRelease tok) (mvcc_ddl_cb_cat_release tok)]
               [(DmlHasTriggers tok ev) (mvcc_dml_cb_has_triggers env (dml-tok-ptr tok) ev)]
               [(DmlFkHasChildRefs tok) (mvcc_dml_cb_fk_has_child_refs env (dml-tok-ptr tok))]
               [(DmlFindSeqTid) (dml-bridge-find-seq-tid cur_cat_tok)]
               [(DmlSetLastInsertRowid rid) (mut-set! out_lid rid) (mut-set! out_set_lid #t)]
               [(DmlEvalRowExpr ex cols row nc rid hr sid out)
                (bridge-eval-row-expr env null-sc ex rid hr row nc cols sid #f out)]
               [(DmlGetErr) (mvcc_sel_cb_get_err env)]
               [(WriteInterrupted) (sqlite-interrupted? flag)]
               [(SqlCollate a ao an b bo bn coll) (custom-collate a ao an b bo bn coll)])])
        (when (and (deref out_used) (!= rc 0))
          (tx-rollback-to-with-trunc! tx0 dm im tm-m))
        rc))))

(export-c (mvcc_dml_exec_write [env : (Ptr u8)] [st_p : (Ptr u8)] [cat_tok : u64]
                               [eng : (Ref DbEngine)] [tx0 : (Mut TxState)]
                               [st : (Ref SqlStatement)]
                               [tm : (Ref SqlTable)] [tm_p : (Ptr u8)] [tid : u32]
                               [all_idxs : (Ref SqlIndexes)] [colls_p : (Ptr SqlCollations)]
                               [params_p : (Ptr SqlResultCell)] [np : u64]
                               [has_out : bool] [has_trig_scope : bool] [has_multi_db : bool]
                               [has_update_cb : bool] [has_progress_cb : bool]
                               [fk_enabled : bool] [in_tx : bool] [defer_all : bool]
                               [repl_active : bool] [flag : (Ptr u8)]
                               [out_changes : (Mut i32)]
                               [out_cols : (Mut SqlResultColumns)]
                               [out_rows : (Mut SqlResultRows)]) -> i32
  (let ([emp-cl (sql-collations)]
        [emp-p  (vec-new #:types (SqlResultCell))]
        [null-sc (unsafe (null-ptr u8))])
    (let-view ([colls (raw-or-default-ref #:types (SqlCollations) colls_p emp-cl)]
               [(ps mnp) (raw-or-empty-slice #:types (SqlResultCell) params_p np emp-p)])
      (handle
        (sql-dml-exec-write! eng tx0 st tm (unsafe (ptr-to-int tm_p)) tid all_idxs colls
                             has_out has_trig_scope has_multi_db has_update_cb has_progress_cb
                             fk_enabled in_tx defer_all repl_active
                             out_changes out_cols out_rows)
        [(DmlSetError code msg n) (mvcc_dml_cb_set_error env code (ddl-slice-ptr msg n) n)]
        [(DmlCheckPageErr) (mvcc_dml_cb_check_page_err env)]
        [(DmlAllocScopeId) (mvcc_dml_cb_alloc_scope_id)]
        [(DmlHasTriggers tok ev) (mvcc_dml_cb_has_triggers env (dml-tok-ptr tok) ev)]
        [(DmlFkHasChildRefs tok) (mvcc_dml_cb_fk_has_child_refs env (dml-tok-ptr tok))]
        [(DmlSetHasDeferredFk) (mvcc_dml_cb_set_has_deferred_fk env)]
        [(DmlSetLastInsertRowid rid) (mvcc_dml_cb_set_last_insert_rowid env rid)]
        [(DmlUpdateHook tok op rid) (mvcc_dml_cb_update_hook env (dml-tok-ptr tok) op rid)]
        [(DmlCoerceRichCol tok ci iv ov eb)
         (mvcc_dml_cb_coerce_rich_col env (dml-tok-ptr tok) ci iv ov eb)]
        [(DmlEvalDefaultExpr tx ex ov) (mvcc_dml_cb_eval_default_expr env ex ov)]
        [(DmlEvalGenExpr tx tok ex vw hrid ov)
         (mvcc_dml_cb_eval_gen_expr env (dml-tok-ptr tok) ex vw hrid ov)]
        [(DmlEvalTableChecks tx tok vw cm)
         (mvcc_dml_cb_eval_table_checks env (dml-tok-ptr tok) vw cm)]
        [(DmlFireTriggers tx tok tmng ev msk hov ov hor orw orid hnv nv nrid)
         (mvcc_dml_cb_fire_triggers env (dml-tok-ptr tok) tmng ev msk hov ov hor orw orid hnv nv nrid)]
        [(DmlNonBtreeInsert tx ixs vw) (mvcc_dml_cb_non_btree_insert env ixs vw)]
        [(DmlNonBtreeDelete tx ixs hv vw hr rw) (mvcc_dml_cb_non_btree_delete env ixs hv vw hr rw)]
        [(DmlReplTag tok mode hov ov hor orw hnv nv)
         (mvcc_dml_cb_repl_tag env (dml-tok-ptr tok) mode hov ov hor orw hnv nv)]
        [(DmlFkLookup ctok fk tgt prnt need)
         (mvcc_fk_lookup env (dml-tok-ptr ctok) fk tgt prnt need)]
        [(DmlFkParentActions tx ptok s2 sl2 nr2 ho2 o2 hn2 n2 hr2 r2 dep2 del2)
         (dml-bridge-fk-parent-actions! env eng flag tx ptok s2 sl2 nr2 ho2 o2 hn2 n2 hr2 r2 dep2 del2)]
        [(DmlUpsertTargetWhere tx tok ex vw)
         (mvcc_dml_cb_upsert_target_where env (dml-tok-ptr tok) ex vw)]
        [(DmlUpsertUpdateWhere tx tok ex exv exc sid)
         (mvcc_dml_cb_upsert_update_where env (dml-tok-ptr tok) ex exv exc sid)]
        [(DmlUpsertAssign tx tok cand uci exv exc sid)
         (mvcc_dml_cb_upsert_assign env (dml-tok-ptr tok) st_p cand uci exv exc sid)]
        [(DmlUpdateAssign tx cand old cols nc hrid sid)
         (mvcc_dml_cb_update_assign env st_p cand old
           (if (> nc 0) (unsafe (slice-as-ptr cols)) (unsafe (null-ptr SqlResultColumn))) nc hrid sid)]
        [(DmlScanTable tx dmask oc orw)
         (let ([wp (let-view ([(ws wn) (optional-box-view (field st where-expr))])
                     (if (> wn 0) (let-view ([w (slice-at ws 0)]) (unsafe (ref-as-ptr w)))
                         (unsafe (null-ptr SqlExpr))))])
           (mvcc_dml_cb_scan_table env tm_p wp dmask oc orw))]
        [(DmlExecSelect tx oc orw) (mvcc_dml_cb_exec_select env st_p oc orw)]
        [(DmlStageValues tx rws vw act) (mvcc_dml_cb_stage_values env st_p rws vw act)]
        [(DmlEvalRowExpr ex cols row nc rid hr sid out)
         (bridge-eval-row-expr env null-sc ex rid hr row nc cols sid #f out)]
        [(DmlFindSeqTid) (dml-bridge-find-seq-tid cat_tok)]
        [(DmlTryInsertSelectSrc tx src-name src-alias dst dst-tok dst-tid dst-idxs tgts seq-tid ochg olid oslid)
         (if (cstring-null? src-name)
             0
             (begin
               (var [src-tid : i32 -1])
               (let ([src-tok (let-view ([(sn sl) (cstring-view src-name)])
                                (mvcc_ddl_cb_cat_find_table cat_tok (ddl-slice-ptr sn sl) sl src-tid))])
                 (if (or (= src-tok 0) (= src-tok dst-tok) (< src-tid 0))
                     0
                     (let ([stp (mvcc_ddl_cb_tm_owner src-tok)])
                       (if (unsafe (ptr-null? stp))
                           0
                           (unsafe
                             (let ([ss (slice-from-raw-parts stp 1)])
                               (let-view ([src (slice-at ss 0)])
                                 (if (or (> (field (field src layout) ncols) 64)
                                         (> (field (field dst layout) ncols) 64))
                                     0
                                     (let ([lbl : CString
                                            (if (not (cstring-null? src-alias))
                                                (cstring-clone src-alias)
                                                (let-view ([(sn sl) (cstring-view src-name)])
                                                  (cstring-copy sn sl)))])
                                       (handle
                                         (sql-dml-try-insert-select! eng tx st dst dst-tid dst-idxs colls
                                                                     src (trunc u32 src-tid) lbl tgts
                                                                     ps mnp seq-tid ochg olid oslid)
                                         [(DmlSetError code msg n)
                                          (mvcc_dml_cb_set_error env code (ddl-slice-ptr msg n) n)]
                                         [(DmlCheckPageErr) (mvcc_dml_cb_check_page_err env)]
                                         [(DmlAllocScopeId) (mvcc_dml_cb_alloc_scope_id)]
                                         [(DmlEvalRowWhere ex cols row nc rid hr sid)
                                          (bridge-eval-row-where env null-sc ex rid hr row nc cols sid #f)]
                                         [(DmlGetErr) (mvcc_sel_cb_get_err env)]
                                         [(WriteInterrupted) (sqlite-interrupted? flag)]
                                         [(SqlCollate a ao an b bo bn coll)
                                          (custom-collate a ao an b bo bn coll)]))))))))))))]
        [(DmlGetErr) (mvcc_sel_cb_get_err env)]
        [(WriteInterrupted) (sqlite-interrupted? flag)]
        [(SqlCollate a ao an b bo bn coll) (custom-collate a ao an b bo bn coll)]))))

;; ============================================================================
;; CTE, Recursive Queue & Compound SELECT Bridge (`sqlite/sql-cte-exec.rkt`)
;; ============================================================================

(import-c mvcc_cte_cb_set_error ((Ptr u8) i32 (Ptr u8) u64) -> Unit)
(import-c mvcc_cte_cb_check_interrupt ((Ptr u8)) -> bool)
(import-c mvcc_cte_cb_set_allow_hoist ((Ptr u8) bool) -> bool)
(import-c mvcc_cte_cb_set_early_stop ((Ptr u8) i32) -> i32)
(import-c mvcc_cte_cb_exec_core ((Ptr u8) (Ptr u8) (Ref SqlCore) (Ptr SqlTerm) i32
                                 (Ptr SqlExpr) (Ptr SqlExpr)
                                 (Mut SqlResultColumns) (Mut SqlResultRows) (Mut bool)) -> i32)
(import-c mvcc_cte_cb_scope_push ((Ptr u8) (Ptr SqlCte) u64) -> (Ptr u8))
(import-c mvcc_cte_cb_scope_pop ((Ptr u8) (Ptr u8)) -> Unit)
(import-c mvcc_cte_cb_scope_begin ((Ptr u8) bool) -> bool)
(import-c mvcc_cte_cb_scope_set_view ((Ptr u8) (Ptr SqlResultColumn) u64 (Ptr SqlResultRow) u64) -> Unit)
(import-c mvcc_cte_cb_scope_clear_view ((Ptr u8)) -> Unit)
(import-c mvcc_cte_cb_scope_publish ((Ptr u8) (Mut SqlResultColumns) (Mut SqlResultRows)) -> bool)
(import-c mvcc_cte_cb_prepare_direct ((Ptr u8) (Ptr u8) (Ptr u8) (Ref SqlCore)
                                      (Mut (Ptr u8)) (Mut bool) (Mut bool)) -> bool)
(import-c mvcc_cte_cb_direct_info ((Ptr u8) (Ptr u8)
                                   (Mut (Ptr SqlResultRow)) (Mut u64)
                                   (Mut (Ptr Val)) (Mut u64) (Mut (Ptr u8))
                                   (Mut u64) (Mut u64)
                                   (Mut (Ptr (OptionalBox SqlExpr))) (Mut u64)
                                   (Mut (Ptr SqlResultCell)) (Mut u64)
                                   (Mut bool) (Mut i32)
                                   (Mut (Ptr u8)) (Mut bool)) -> Unit)
(import-c mvcc_cte_cb_drop_direct ((Ptr u8)) -> Unit)
(import-c mvcc_cte_cb_enqueue ((Ptr u8) (Ptr u8) (Ptr SqlResultColumn) u64
                               (Mut SqlRecursion) (Mut SqlResultRows) (Ptr SqlTerm) u64
                               (Ptr SqlResultColumn) u64 bool) -> i32)

(define-fn (cte-project-pure-slice! [rec : (Ref SqlCore)]
                                    [row0 : (Ref (Slice SqlResultCell n0))] [n0 : u64]
                                    [empty-r1 : (Ref (Slice SqlResultCell en1))] [en1 : u64]
                                    [pars : (Ref (Slice SqlResultCell npar))] [npar : u64]
                                    [pctx : (Ref SqlEvalCtx)] [depth : i32]
                                    [preds : (Ref (Slice (OptionalBox SqlExpr) np))] [np : u64]
                                    [out : (Mut SqlResultRow)]) -> i32
  (for-index ([k np])
    (let-view ([pb (slice-at preds k)])
      (let-view ([(ps pn) (optional-box-view pb)])
        (when (> pn 0)
          (let-view ([pe (slice-at ps 0)])
            (let ([pr (sql-eval-pure-where! pe row0 n0 empty-r1 en1 pars npar pctx depth)])
              (when (= pr 0) (return 0))
              (when (< pr 0) (return -2))))))))
  (with-view ([its rec -> items])
    (let-view ([(is in-n) (boxed-slice-view its)])
      (with-view #:mut ([ov out -> values])
        (let-view #:mut ([(os on) (boxed-slice-mut-view ov)])
          (when (< in-n on) (return -2))
          (for-index ([k on])
            (let-view ([it (slice-at is k)])
              (let-view ([(es en) (optional-box-view (field it expr))])
                (if (= en 0)
                    (begin
                      (for-index ([j k]) (slice-set! os j (sql-null-cell)))
                      (return -2))
                    (let-view ([e (slice-at es 0)])
                      (let ([ok (let-view #:mut ([dst (slice-at os k)])
                                  (sql-eval-pure-expr! e row0 n0 empty-r1 en1 pars npar pctx depth dst))])
                        (unless ok
                          (for-index ([j (+ k 1)]) (slice-set! os j (sql-null-cell)))
                          (return -2))))))))))))
  1)

(define-fn (cte-project-fast! [env : (Ptr u8)] [rec : (Ref SqlCore)] [proj-p : (Ptr u8)]
                              [row : (Ref SqlResultRow)] [merged : (Ref (Slice Val m))] [m : u64]
                              [checks : u64] [out : (Mut SqlResultRow)]
                              [can-pure : bool] [sid : u64] [ckey : u64] [udf-mask : u64] [depth : i32]
                              [int-p : (Ptr u8)] [has-prog : bool]
                              [preds : (Ref (Slice (OptionalBox SqlExpr) np))] [np : u64]
                              [pars : (Ref (Slice SqlResultCell npar))] [npar : u64]
                              [empty-r1 : (Ref (Slice SqlResultCell en1))] [en1 : u64]) -> i32
  (when (and can-pure (!= sid 0) (!= ckey 0))
    (when (> checks 0)
      (if has-prog
          (for-index ([_c checks])
            (when (mvcc_cte_cb_check_interrupt env) (return -1)))
          (when (and (not (unsafe (ptr-null? int-p))) (sqlite-interrupted? int-p))
            (return (mvcc_cte_project_cb env (unsafe (ptr-cast u8 (ref-as-ptr rec))) proj-p row merged m checks out)))))
    (let ([pctx (SqlEvalCtx sid ckey 0 0 100000000 udf-mask #f #f #f #f #t)])
      (if (= m 0)
          (let ([r (with-view ([rv row -> values])
                     (let-view ([(rs rn) (boxed-slice-view rv)])
                       (cte-project-pure-slice! rec rs rn empty-r1 en1 pars npar pctx depth preds np out)))])
            (when (>= r 0) (return r)))
          (let ([r (unsafe
                     (let ([cs (slice-from-raw-parts (ptr-cast SqlResultCell (slice-as-ptr merged)) m)])
                       (cte-project-pure-slice! rec cs m empty-r1 en1 pars npar pctx depth preds np out)))])
            (when (>= r 0) (return r))))))
  (mvcc_cte_project_cb env (unsafe (ptr-cast u8 (ref-as-ptr rec))) proj-p row merged m checks out))

(define-fn (cte-bridge-run! [env : (Ptr u8)] [outer : (Ptr u8)]
                            [udfs : (Ref (SqlFunctions NativeDefinition))]
                            [s : (Mut SqlSelect)] [is-stmt : bool]
                            [scope-p : (Ptr u8)] [lazy-p : (Ptr u8)] [lazy-len : u64] [budget : i64]
                            [row-sz : u64] [val-sz : u64]
                            [out-cols : (Mut SqlResultColumns)]
                            [out-rows : (Mut SqlResultRows)]
                            [out-inc : (Mut bool)]) -> i32
  (let* ([emp-u8 (vec-new #:types (u8))]
         [has-lazy (and (not (unsafe (ptr-null? lazy-p))) (> lazy-len 0))]
         [lazy-cs (if has-lazy
                      (let-view ([(ls ln) (raw-or-empty-slice #:types (u8) lazy-p lazy-len emp-u8)])
                        (cstring-copy ls ln))
                      (cstring-null))])
    (handle
      (if is-stmt
          (sql-cte-exec-stmt! udfs s row-sz val-sz out-cols out-rows)
          (sql-cte-build-scope! udfs (unsafe (ptr-to-int scope-p)) s has-lazy lazy-cs
                                budget row-sz val-sz out-inc))
      [(CteSetError code msg n) (mvcc_cte_cb_set_error env code (ddl-slice-ptr msg n) n)]
      [(CteCheckInterrupt) (mvcc_cte_cb_check_interrupt env)]
      [(CteSetAllowHoist allow) (mvcc_cte_cb_set_allow_hoist env allow)]
      [(CteSetEarlyStop val) (mvcc_cte_cb_set_early_stop env val)]
      [(CteEvalLimitOffset q want-off olim ooff)
       (mut-set! olim -1)
       (mut-set! ooff 0)
       (let ([def-e (bridge-dummy-expr)]
             [nil-e (unsafe (null-ptr (OptionalBox SqlExpr)))])
         (with-view ([lb q -> limit-expr] [ob q -> offset-expr])
           (let-view ([(ls ln) (optional-box-view lb)]
                      [(os on2) (optional-box-view ob)])
             (let ([lp (if (> ln 0) (unsafe (slice-as-ptr ls)) (unsafe (null-ptr SqlExpr)))]
                   [op (if (> on2 0) (unsafe (slice-as-ptr os)) (unsafe (null-ptr SqlExpr)))])
               (let-view ([le (raw-or-default-ref #:types (SqlExpr) lp def-e)]
                          [oe (raw-or-default-ref #:types (SqlExpr) op def-e)])
                 (handle
                   (sql-sel-eval-limit-offset! #t (> ln 0) le want-off (> on2 0) oe olim ooff)
                   [(SelEvalExpr c hc chr hr rw rn rid rhr sid pc hpc pchr hpr prw prn prid prhr psid am ar hw wr e raw ov)
                    (bridge-sel-eval-expr! env outer nil-e nil-e c hc chr hr rw rn rid rhr sid pc hpc pchr hpr prw prn prid prhr psid am ar hw wr e raw ov)]))))))]
      [(CteExecCore c hord ord on lim off ocols orows ola)
       (let ([ord-p (if (and hord (> on 0)) (unsafe (slice-as-ptr ord)) (unsafe (null-ptr SqlTerm)))]
             [ord-n (if hord (trunc i32 on) 0)]
             [lim-p (let-view ([(ls ln) (optional-box-view lim)])
                      (if (> ln 0) (unsafe (slice-as-ptr ls)) (unsafe (null-ptr SqlExpr))))]
             [off-p (let-view ([(os on2) (optional-box-view off)])
                      (if (> on2 0) (unsafe (slice-as-ptr os)) (unsafe (null-ptr SqlExpr))))])
         (mvcc_cte_cb_exec_core env outer c ord-p ord-n lim-p off-p ocols orows ola))]
      [(CteSortCompound ord on ocols orows)
       (let ([nil-e (unsafe (null-ptr (OptionalBox SqlExpr)))])
         (handle
           (sql-sel-sort-compound! ord on ocols orows)
           [(SelAllocScopeId) (mvcc_ex_alloc_scope_id)]
           [(SelEvalExpr c hc chr hr rw rn rid rhr sid pc hpc pchr hpr prw prn prid prhr psid am ar hw wr e raw ov)
            (bridge-sel-eval-expr! env outer nil-e nil-e c hc chr hr rw rn rid rhr sid pc hpc pchr hpr prw prn prid prhr psid am ar hw wr e raw ov)]
           [(SelExprMeta c hc chr pc hpc pchr e oa oc)
            (bridge-sel-expr-meta! outer c hc chr pc hpc pchr e oa oc)]
           [(SqlCollate a ao an b bo bn coll) (custom-collate a ao an b bo bn coll)]))]
      [(CteScopePush defs dn)
       (let ([p (mvcc_cte_cb_scope_push env
                  (if (> dn 0) (unsafe (slice-as-ptr defs)) (unsafe (null-ptr SqlCte))) dn)])
         (unsafe (ptr-to-int p)))]
      [(CteScopePop tok) (mvcc_cte_cb_scope_pop env (dml-tok-ptr tok))]
      [(CteScopeBegin tok rec) (mvcc_cte_cb_scope_begin (dml-tok-ptr tok) rec)]
      [(CteScopeSetView tok cls rws)
       (with-view ([cv cls -> values] [rv rws -> rows])
         (let-view ([(cs cn) (boxed-slice-view cv)] [(rs rn) (vec-slice rv)])
           (mvcc_cte_cb_scope_set_view (dml-tok-ptr tok)
             (if (> cn 0) (unsafe (slice-as-ptr cs)) (unsafe (null-ptr SqlResultColumn))) cn
             (if (> rn 0) (unsafe (slice-as-ptr rs)) (unsafe (null-ptr SqlResultRow))) rn)))]
      [(CteScopeClearView tok) (mvcc_cte_cb_scope_clear_view (dml-tok-ptr tok))]
      [(CteScopePublish tok cls rws) (mvcc_cte_cb_scope_publish (dml-tok-ptr tok) cls rws)]
      [(CtePrepareDirect tok rec optok ohc ocne)
       (var [pp : (Ptr u8) (unsafe (null-ptr u8))])
       (let ([ok (mvcc_cte_cb_prepare_direct env outer (dml-tok-ptr tok) rec pp ohc ocne)])
         (mut-set! optok (unsafe (ptr-to-int pp)))
         ok)]
      [(CteRunDirect ptok rec queue fifo seed input)
       (var [cr-p : (Ptr SqlResultRow) (unsafe (null-ptr SqlResultRow))])
       (var [cr-n : u64 0])
       (var [pr-p : (Ptr Val) (unsafe (null-ptr Val))])
       (var [pr-n : u64 0])
       (var [proj-p : (Ptr u8) (unsafe (null-ptr u8))])
       (var [sid : u64 0])
       (var [ckey : u64 0])
       (var [preds-p : (Ptr (OptionalBox SqlExpr)) (unsafe (null-ptr (OptionalBox SqlExpr)))])
       (var [npreds : u64 0])
       (var [pars-p : (Ptr SqlResultCell) (unsafe (null-ptr SqlResultCell))])
       (var [npars : u64 0])
       (var [can-pure : bool #f])
       (var [depth : i32 0])
       (var [int-p : (Ptr u8) (unsafe (null-ptr u8))])
       (var [has-prog : bool #f])
       (mvcc_cte_cb_direct_info env (dml-tok-ptr ptok) cr-p cr-n pr-p pr-n proj-p
                                sid ckey preds-p npreds pars-p npars can-pure depth int-p has-prog)
       (let ([emp-r (vec-new #:types (SqlResultRow))]
             [emp-v (vec-new #:types (Val))]
             [emp-e (vec-new #:types ((OptionalBox SqlExpr)))]
             [emp-c (vec-new #:types (SqlResultCell))]
             [udf-mask (sql-functions-builtin-mask udfs)])
         (with-view ([in-v input -> rows])
           (let-view ([(is in-n) (vec-slice in-v)]
                      [(crs crn) (raw-or-empty-slice #:types (SqlResultRow) cr-p cr-n emp-r)]
                      [(preds np) (raw-or-empty-slice #:types ((OptionalBox SqlExpr)) preds-p npreds emp-e)]
                      [(pars npar) (raw-or-empty-slice #:types (SqlResultCell) pars-p npars emp-c)]
                      [(empty-r1 en1) (vec-slice emp-c)])
             (if (or (= pr-n 0) (unsafe (ptr-null? pr-p)))
                 (let-view #:mut ([(prs prn) (vec-mut-slice emp-v)])
                   (handle
                     (sql-recursion-project! queue seed is in-n crs crn prs prn
                                             fifo 1073741824 borrow-result-cell
                       (lambda ([row : (Ref SqlResultRow)] [merged : (Ref (Slice Val m))] [m : u64]
                                [checks : u64] [out : (Mut SqlResultRow)])
                         (cte-project-fast! env rec proj-p row merged m checks out
                                            can-pure sid ckey udf-mask depth int-p has-prog
                                            preds np pars npar empty-r1 en1)))
                     [(SqlCollate a ao an b bo bn coll) (custom-collate a ao an b bo bn coll)]))
                 (unsafe
                   (let ([pn pr-n])
                     (let ([prs (slice-from-raw-parts pr-p pn)])
                       (handle
                         (sql-recursion-project! queue seed is in-n crs crn prs pn
                                                 fifo 1073741824 borrow-result-cell
                           (lambda ([row : (Ref SqlResultRow)] [merged : (Ref (Slice Val m))] [m : u64]
                                    [checks : u64] [out : (Mut SqlResultRow)])
                             (cte-project-fast! env rec proj-p row merged m checks out
                                                can-pure sid ckey udf-mask depth int-p has-prog
                                                preds np pars npar empty-r1 en1)))
                         [(SqlCollate a ao an b bo bn coll) (custom-collate a ao an b bo bn coll)]))))))))]
      [(CteDropDirect ptok) (mvcc_cte_cb_drop_direct (dml-tok-ptr ptok))]
      [(CteEnqueueScope cls queue rws terms tn scols wn seed)
       (with-view ([cv cls -> values])
         (let-view ([(cs cn) (boxed-slice-view cv)])
           (mvcc_cte_cb_enqueue env outer
             (if (> cn 0) (unsafe (slice-as-ptr cs)) (unsafe (null-ptr SqlResultColumn))) cn
             queue rws
             (if (> tn 0) (unsafe (slice-as-ptr terms)) (unsafe (null-ptr SqlTerm))) tn
             (if (> wn 0) (unsafe (slice-as-ptr scols)) (unsafe (null-ptr SqlResultColumn))) wn seed)))]
      [(SqlCollate a ao an b bo bn coll) (custom-collate a ao an b bo bn coll)])))

(export-c (mvcc_cte_exec_stmt [env : (Ptr u8)] [outer : (Ptr u8)]
                              [udfs : (Ref (SqlFunctions NativeDefinition))]
                              [s : (Mut SqlSelect)]
                              [row_sz : u64] [val_sz : u64]
                              [out_cols : (Mut SqlResultColumns)]
                              [out_rows : (Mut SqlResultRows)]) -> i32
  (var [dummy-inc : bool #f])
  (cte-bridge-run! env outer udfs s #t (unsafe (null-ptr u8)) (unsafe (null-ptr u8)) 0 -1
                   row_sz val_sz out_cols out_rows dummy-inc))

(export-c (mvcc_cte_apply_limit [env : (Ptr u8)] [outer : (Ptr u8)]
                                [s : (Ref SqlSelect)]
                                [out_rows : (Mut SqlResultRows)]) -> i32
  (var [lim : i64 -1])
  (var [off : i64 0])
  (let ([def-e (bridge-dummy-expr)]
        [nil-e (unsafe (null-ptr (OptionalBox SqlExpr)))])
    (let ([erc
           (with-view ([lb s -> limit-expr] [ob s -> offset-expr])
             (let-view ([(ls ln) (optional-box-view lb)]
                        [(os on2) (optional-box-view ob)])
               (let ([lp (if (> ln 0) (unsafe (slice-as-ptr ls)) (unsafe (null-ptr SqlExpr)))]
                     [op (if (> on2 0) (unsafe (slice-as-ptr os)) (unsafe (null-ptr SqlExpr)))])
                 (let-view ([le (raw-or-default-ref #:types (SqlExpr) lp def-e)]
                            [oe (raw-or-default-ref #:types (SqlExpr) op def-e)])
                   (handle
                     (sql-sel-eval-limit-offset! #t (> ln 0) le (> on2 0) (> on2 0) oe lim off)
                     [(SelEvalExpr c hc chr hr rw rn rid rhr sid pc hpc pchr hpr prw prn prid prhr psid am ar hw wr e raw ov)
                      (bridge-sel-eval-expr! env outer nil-e nil-e c hc chr hr rw rn rid rhr sid pc hpc pchr hpr prw prn prid prhr psid am ar hw wr e raw ov)])))))])
      (when (!= erc 0) (return erc))
      (when (< off 0) (set! off 0))
      (let* ([nrows (with-view ([rs out_rows -> rows]) (vec-len rs))]
             [uoff (zext u64 off)]
             [start (if (> uoff nrows) nrows uoff)]
             [avail (- nrows start)]
             [keep (if (>= lim 0) (min avail (zext u64 lim)) avail)])
        (ignore (sql-results-limit! out_rows start keep)))
      0)))

(export-c (mvcc_cte_env_build [env : (Ptr u8)] [outer : (Ptr u8)]
                              [udfs : (Ref (SqlFunctions NativeDefinition))]
                              [s : (Mut SqlSelect)] [scope_p : (Ptr u8)]
                              [lazy_p : (Ptr u8)] [lazy_len : u64] [budget : i64]
                              [row_sz : u64] [val_sz : u64]
                              [out_inc : (Mut bool)]) -> i32
  (var [dc : SqlResultColumns (SqlResultColumns (vec-into-boxed-slice (vec-new #:types (SqlResultColumn))))])
  (var [dr : SqlResultRows (SqlResultRows (vec-new #:types (SqlResultRow)))])
  (cte-bridge-run! env outer udfs s #f scope_p lazy_p lazy_len budget row_sz val_sz dc dr out_inc))

;; ============================================================================
;; SELECT Core Execution Bridge (`sqlite/sql-select-exec.rkt`)
;; ============================================================================

(import-c mvcc_sel_cb_set_error ((Ptr u8) i32 (Ptr u8) u64) -> Unit)
(import-c mvcc_sel_cb_check_interrupt ((Ptr u8)) -> bool)
(import-c mvcc_sel_cb_get_err ((Ptr u8)) -> i32)
(import-c mvcc_sel_cb_ctx_slice ((Ptr u8) i32 (Mut (Ptr (OptionalBox SqlExpr))) (Mut u64)) -> i32)
(import-c mvcc_sel_eval_expr ((Ptr u8) (Ptr u8)
                              (Ptr (OptionalBox SqlExpr)) i32 (Ptr SqlResultRow)
                              (Ptr (OptionalBox SqlExpr)) (Ptr SqlResultRow)
                              bool (Ptr SqlResultColumn) i32 (Ptr SqlResultCell) i64 bool u64
                              bool (Ptr SqlResultColumn) i32 (Ptr SqlResultCell) i64 bool u64
                              (Ref SqlExpr) bool (Mut SqlResultCell)) -> i32)
(import-c mvcc_sel_eval_where ((Ptr u8) (Ptr u8)
                               (Ptr (OptionalBox SqlExpr)) i32 (Ptr SqlResultRow)
                               bool (Ptr SqlResultColumn) i32 (Ptr SqlResultCell) i64 bool u64
                               (Ref SqlExpr)) -> i32)
(import-c mvcc_sel_expr_meta ((Ptr u8)
                              bool (Ptr SqlResultColumn) i32 bool
                              bool (Ptr SqlResultColumn) i32 bool
                              (Ref SqlExpr) (Mut u8) (Mut u8)) -> Unit)
(import-c mvcc_sel_udf_call ((Ptr u8) (Ref NativeTarget) (Mut (SqlUserState NativeAux))
                             (Ptr SqlResultCell) i32 bool (Mut SqlResultCell)) -> Unit)
(import-c mvcc_sel_cb_seq_take_right ((Ptr u8) u64 (Mut SqlResultColumns) (Mut SqlResultRows)) -> Unit)
(import-c mvcc_sel_cb_seq_eval_tvf ((Ptr u8) u64 (Ref SqlResultRows) (Ref SqlResultColumns) (Ref SqlFrom) (Mut SqlResultRow)) -> i32)
(import-c mvcc_sel_cb_seq_bind_equi ((Ptr u8) (Ref SqlResultColumns) (Ref SqlResultColumns) (Ref SqlFrom) (Ptr EquiKeyPlan) (Mut u64)) -> i32)
(import-c mvcc_sel_cb_dp_prep_step ((Ptr u8) u64 u64 (Ref SqlResultColumns) u64
                                    (Mut i32) (Mut i32) (Mut u32) (Mut bool) (Mut i32) (Mut f64)
                                    (Mut SqlJoinSource) (Mut SqlJoinTerms) (Mut u8) (Mut u8) (Mut u8) (Mut bool)
                                    (Ptr EquiKeyPlan) (Mut SqlResultColumns)) -> i32)
(import-c mvcc_sel_cb_dp_pk_match_row ((Ptr u8) u64 i64 (Ptr u8) u64 (Ref SqlResultColumns) (Ref SqlResultRows) (Ref SqlResultColumns) (Mut SqlResultRows)) -> i32)
(import-c mvcc_sel_cb_dp_idx_scan_one ((Ptr u8) u64 (Ref Bytes) (Ref Bytes) (Ref SqlResultColumns) (Ref SqlResultRows) (Ref SqlResultColumns) (Mut SqlResultRows)) -> i32)
(import-c mvcc_sel_cb_dp_stream_hash ((Ptr u8) (Mut SqlHashJoin) (Ref SqlResultColumns) (Ref SqlResultRows) (Ref SqlResultColumns) (Mut SqlResultRows)) -> i32)
(import-c mvcc_sel_cb_dp_scan_cand ((Ptr u8) i32 (Mut SqlResultColumns) (Mut SqlResultRows)) -> i32)
(import-c mvcc_sel_cb_dp_end_step ((Ptr u8)) -> Unit)
(import-c mvcc_sel_cb_bind_post_proj ((Ptr u8) (Ref SqlResultColumns) (Mut SqlResultColumns)
                                      (Mut (Ptr SqlProjected)) (Mut u64)
                                      (Mut (Ptr (OptionalBox SqlExpr))) (Mut u64)
                                      (Mut (Ptr (OptionalBox SqlExpr))) (Mut u64)) -> i32)
(import-c mvcc_sel_cb_view_has_cycle ((Ptr u8) (Ptr u8) u64) -> bool)
(import-c mvcc_sel_cb_view_exec_body ((Ptr u8) bool (Mut SqlResultColumns) (Mut SqlResultRows)) -> i32)
(import-c mvcc_sel_cb_core_fast_path ((Ptr u8) bool (Mut i32)) -> i32)
(import-c mvcc_sel_cb_core_init_srcs ((Ptr u8) i32) -> Unit)
(import-c mvcc_sel_cb_core_load_src ((Ptr u8) u64 i32 bool (Mut bool)) -> i32)
(import-c mvcc_sel_cb_core_empty_schema ((Ptr u8) (Mut SqlResultColumns)) -> Unit)
(import-c mvcc_sel_cb_core_dp_setup ((Ptr u8) (Mut SqlResultColumns) (Mut SqlResultRows)
                                     (Mut SqlResultColumns) (Mut SqlResultRows) (Mut i32) (Mut u64)) -> i32)
(import-c mvcc_sel_cb_core_dp_finish ((Ptr u8) i32 (Mut u64)) -> Unit)
(import-c mvcc_sel_cb_core_seq_setup ((Ptr u8) (Mut SqlResultColumns) (Mut SqlResultRows)
                                      (Mut bool) (Mut u64)) -> i32)
(import-c mvcc_sel_cb_core_seq_finish ((Ptr u8)) -> Unit)
(import-c mvcc_sel_cb_core_push_where ((Ptr u8)) -> u64)
(import-c mvcc_sel_cb_core_cleanup ((Ptr u8) i32 i32) -> Unit)

(define-fn (bridge-dummy-expr) -> SqlExpr
  (SqlExpr
    (vec-into-boxed-slice (vec-new #:types ((OptionalBox SqlExpr))))
    (vec-into-boxed-slice (vec-new #:types ((OptionalBox SqlExpr))))
    (vec-into-boxed-slice (vec-new #:types ((OptionalBox SqlExpr))))
    0 #f (sql-null-cell) 0 (cstring-null) (cstring-null) 0 #f #f #f 0 0
    (box-empty #:types (SqlExpr)) (box-empty #:types (SqlExpr)) (box-empty #:types (SqlExpr))
    (box-empty #:types (SqlSelect)) (box-empty #:types (SqlWindow))
    (cstring-null) (ExprFacts 0 #f #f #f 0 0 0) 0 0 0 0 0 0 0 0 (sql-null-cell)))

(define-fn (bridge-sel-eval-expr! [env : (Ptr u8)] [outer : (Ptr u8)]
                                  [agg-nodes : (Ptr (OptionalBox SqlExpr))]
                                  [win-nodes : (Ptr (OptionalBox SqlExpr))]
                                  [cols : (Ref SqlResultColumns)] [has-cols : bool] [col-hr : bool]
                                  [has-row : bool] [row : (Ref (Slice SqlResultCell nr))] [nr : u64]
                                  [rid : i64] [rhr : bool] [sid : u64]
                                  [pcols : (Ref SqlResultColumns)] [has-pcols : bool] [pcol-hr : bool]
                                  [has-prow : bool] [prow : (Ref (Slice SqlResultCell pnr))] [pnr : u64]
                                  [prid : i64] [prhr : bool] [psid : u64]
                                  [agg-mode : i32] [agg-row : (Ref SqlResultRow)]
                                  [has-win : bool] [win-row : (Ref SqlResultRow)]
                                  [e : (Ref SqlExpr)] [raw : bool] [out : (Mut SqlResultCell)]) -> i32
  (with-view ([cv cols -> values] [pv pcols -> values])
    (let-view ([(cs cn) (boxed-slice-view cv)] [(ps pn) (boxed-slice-view pv)])
      (mvcc_sel_eval_expr env outer
        agg-nodes agg-mode (if (= agg-mode 2) (unsafe (ref-as-ptr agg-row)) (unsafe (null-ptr SqlResultRow)))
        (if has-win win-nodes (unsafe (null-ptr (OptionalBox SqlExpr))))
        (if has-win (unsafe (ref-as-ptr win-row)) (unsafe (null-ptr SqlResultRow)))
        has-cols
        (if (and has-cols (> cn 0)) (unsafe (slice-as-ptr cs)) (unsafe (null-ptr SqlResultColumn)))
        (if has-cols (trunc i32 cn) 0)
        (if (and has-row (> nr 0)) (unsafe (slice-as-ptr row)) (unsafe (null-ptr SqlResultCell)))
        rid (if has-row rhr col-hr) sid
        has-pcols
        (if (and has-pcols (> pn 0)) (unsafe (slice-as-ptr ps)) (unsafe (null-ptr SqlResultColumn)))
        (if has-pcols (trunc i32 pn) 0)
        (if (and has-prow (> pnr 0)) (unsafe (slice-as-ptr prow)) (unsafe (null-ptr SqlResultCell)))
        prid (if has-prow prhr pcol-hr) psid
        e raw out))))

(define-fn (bridge-sel-eval-where! [env : (Ptr u8)] [outer : (Ptr u8)]
                                   [agg-nodes : (Ptr (OptionalBox SqlExpr))]
                                   [cols : (Ref SqlResultColumns)] [has-cols : bool] [col-hr : bool]
                                   [has-row : bool] [row : (Ref (Slice SqlResultCell nr))] [nr : u64]
                                   [rid : i64] [rhr : bool] [sid : u64]
                                   [agg-mode : i32] [agg-row : (Ref SqlResultRow)]
                                   [e : (Ref SqlExpr)]) -> i32
  (with-view ([cv cols -> values])
    (let-view ([(cs cn) (boxed-slice-view cv)])
      (mvcc_sel_eval_where env outer
        agg-nodes agg-mode (if (= agg-mode 2) (unsafe (ref-as-ptr agg-row)) (unsafe (null-ptr SqlResultRow)))
        has-cols
        (if (and has-cols (> cn 0)) (unsafe (slice-as-ptr cs)) (unsafe (null-ptr SqlResultColumn)))
        (if has-cols (trunc i32 cn) 0)
        (if (and has-row (> nr 0)) (unsafe (slice-as-ptr row)) (unsafe (null-ptr SqlResultCell)))
        rid (if has-row rhr col-hr) sid e))))

(define-fn (bridge-sel-expr-meta! [outer : (Ptr u8)]
                                  [cols : (Ref SqlResultColumns)] [has-cols : bool] [col-hr : bool]
                                  [pcols : (Ref SqlResultColumns)] [has-pcols : bool] [pcol-hr : bool]
                                  [e : (Ref SqlExpr)] [out-aff : (Mut u8)] [out-coll : (Mut u8)]) -> Unit
  (with-view ([cv cols -> values] [pv pcols -> values])
    (let-view ([(cs cn) (boxed-slice-view cv)] [(ps pn) (boxed-slice-view pv)])
      (mvcc_sel_expr_meta outer
        has-cols
        (if (and has-cols (> cn 0)) (unsafe (slice-as-ptr cs)) (unsafe (null-ptr SqlResultColumn)))
        (if has-cols (trunc i32 cn) 0) col-hr
        has-pcols
        (if (and has-pcols (> pn 0)) (unsafe (slice-as-ptr ps)) (unsafe (null-ptr SqlResultColumn)))
        (if has-pcols (trunc i32 pn) 0) pcol-hr
        e out-aff out-coll))))

(define-fn (bridge-sel-bound-leaf! [env : (Ptr u8)] [outer : (Ptr u8)]
                                   [cols : (Ref SqlResultColumns)] [has-cols : bool] [col-hr : bool]
                                   [row : (Ref (Slice SqlResultCell nr))] [nr : u64]
                                   [rid : i64] [rhr : bool] [sid : u64]
                                   [e : (Ref SqlExpr)] [out : (Mut SqlResultCell)]) -> bool
  (with-view ([cv cols -> values])
    (let-view ([(cs cn) (boxed-slice-view cv)])
      (mvcc_xs_bound_leaf env outer
        (if (and has-cols (> cn 0)) (unsafe (ptr-cast u8 (slice-as-ptr cs))) (unsafe (null-ptr u8)))
        0 (if has-cols (trunc i32 cn) 0)
        e rid (or rhr col-hr)
        (if (> nr 0) (unsafe (slice-as-ptr row)) (unsafe (null-ptr SqlResultCell)))
        sid out))))

(export-c (mvcc_sel_exec_view [env : (Ptr u8)] [ctx : (Ptr u8)] [vm : (Ref SqlDefinition)]
                              [has_alias : bool] [alias_p : (Ptr u8)] [alias_n : u64]
                              [limit_zero : bool] [view_depth : i32]
                              [out_cols : (Mut SqlResultColumns)]
                              [out_rows : (Mut SqlResultRows)]) -> i32
  (let ([emp (vec-new #:types (u8))])
    (let-view ([(as an) (raw-or-empty-slice #:types (u8) alias_p alias_n emp)])
      (handle
        (sql-sel-exec-view! vm has_alias as an limit_zero view_depth out_cols out_rows)
        [(SelSetError code msg n) (mvcc_sel_cb_set_error env code (ddl-slice-ptr msg n) n)]
        [(SelViewHasCycle vn vlen) (mvcc_sel_cb_view_has_cycle ctx (ddl-slice-ptr vn vlen) vlen)]
        [(SelViewExecBody lz oc orw) (mvcc_sel_cb_view_exec_body ctx lz oc orw)]))))

(define-fn (bridge-expr-ptr-has-subq? [p : (Ptr SqlExpr)]) -> bool
  (if (unsafe (ptr-null? p))
      #f
      (unsafe
        (let ([s (slice-from-raw-parts p 1)])
          (let-view ([e (slice-at s 0)])
            (field (field e facts) subquery))))))

(define-fn (bridge-sel-eval-expr-fast! [env : (Ptr u8)] [outer : (Ptr u8)]
                                       [benv : (Ref SqlBindEnv)] [outer-has-aw : bool] [eval-depth : i32]
                                       [agg-nodes : (Ptr (OptionalBox SqlExpr))]
                                       [win-nodes : (Ptr (OptionalBox SqlExpr))]
                                       [cols : (Ref SqlResultColumns)] [has-cols : bool] [col-hr : bool]
                                       [has-row : bool] [row : (Ref (Slice SqlResultCell nr))] [nr : u64]
                                       [rid : i64] [rhr : bool] [sid : u64]
                                       [pcols : (Ref SqlResultColumns)] [has-pcols : bool] [pcol-hr : bool]
                                       [has-prow : bool] [prow : (Ref (Slice SqlResultCell pnr))] [pnr : u64]
                                       [prid : i64] [prhr : bool] [psid : u64]
                                       [agg-mode : i32] [agg-row : (Ref SqlResultRow)]
                                       [has-win : bool] [win-row : (Ref SqlResultRow)]
                                       [e : (Ref SqlExpr)] [raw : bool] [out : (Mut SqlResultCell)]) -> i32
  (when (and (= agg-mode 0) (not has-win) (not outer-has-aw)
             has-cols has-row (!= sid 0) (not has-pcols) (unsafe (ptr-null? outer)))
    (let ([ckey (with-view ([cv cols -> values])
                  (let-view ([(cs cn) (boxed-slice-view cv)])
                    (if (> cn 0) (unsafe (ptr-to-int (slice-as-ptr cs))) 0)))])
      ;; Fast depth-0 bound column/literal shortcut (hot in GROUP BY / aggregate projection).
      (let ([k (field e kind)])
        (when (and (= k EXPR_COL)
                   (= (field e bind-scope-id) sid)
                   (= (field e bind-cols-key) ckey)
                   (= (field e bind-depth) 0))
          (let ([cidx (sext i32 (field e bind-col-idx))])
            (if (>= cidx 0)
                (when (< (zext u64 cidx) nr)
                  (let-view ([cv (slice-at row (zext u64 cidx))])
                    (let ([t (field cv tag)])
                      (if (or (= t 1) (= t 2) (= t 5))
                          (mut-set! out (SqlResultCell t #f (field cv subtype) #f (field cv num)
                                                       (vec-into-boxed-slice (vec-new #:types (u8)))))
                          (mut-set! out (sql-cell-clone cv)))))
                  (return 0))
                (begin
                  (mut-set! out (if rhr
                                    (SqlResultCell 1 #f 0 #f (ValNum #:i rid)
                                                   (vec-into-boxed-slice (vec-new #:types (u8))))
                                    (sql-null-cell)))
                  (return 0)))))
        (when (= k EXPR_LIT)
          (with-view ([lit e -> lit])
            (let ([t (field lit tag)])
              (if (or (= t 1) (= t 2) (= t 5))
                  (mut-set! out (SqlResultCell t #f (field lit subtype) #f (field lit num)
                                               (vec-into-boxed-slice (vec-new #:types (u8)))))
                  (mut-set! out (sql-cell-clone lit)))))
          (return 0)))
      (let ([emp-p (vec-new #:types (SqlResultCell))]
            [udf-mask (bridge-benv-udf-mask benv)])
        (let-view ([(pars m-par) (raw-or-empty-slice #:types (SqlResultCell) (field benv params) (field benv nparams) emp-p)]
                   [(empty-r1 empty-n1) (vec-slice emp-p)])
          (let ([pctx (SqlEvalCtx sid ckey rid 0 100000000 udf-mask rhr #f #f #f #t)])
            (when (sql-eval-pure-expr! e row nr empty-r1 empty-n1 pars m-par pctx eval-depth out)
              (return 0)))))))
  (bridge-sel-eval-expr! env outer agg-nodes win-nodes
    cols has-cols col-hr has-row row nr rid rhr sid
    pcols has-pcols pcol-hr has-prow prow pnr prid prhr psid
    agg-mode agg-row has-win win-row e raw out))

(define-fn (bridge-sel-eval-where-fast! [env : (Ptr u8)] [outer : (Ptr u8)]
                                        [benv : (Ref SqlBindEnv)] [outer-has-aw : bool] [eval-depth : i32]
                                        [agg-nodes : (Ptr (OptionalBox SqlExpr))]
                                        [cols : (Ref SqlResultColumns)] [has-cols : bool] [col-hr : bool]
                                        [has-row : bool] [row : (Ref (Slice SqlResultCell nr))] [nr : u64]
                                        [rid : i64] [rhr : bool] [sid : u64]
                                        [agg-mode : i32] [agg-row : (Ref SqlResultRow)]
                                        [e : (Ref SqlExpr)]) -> i32
  (when (and (= agg-mode 0) (not outer-has-aw)
             has-cols has-row (!= sid 0) (unsafe (ptr-null? outer)))
    (let ([ckey (with-view ([cv cols -> values])
                  (let-view ([(cs cn) (boxed-slice-view cv)])
                    (if (> cn 0) (unsafe (ptr-to-int (slice-as-ptr cs))) 0)))]
          [emp-p (vec-new #:types (SqlResultCell))]
          [udf-mask (bridge-benv-udf-mask benv)])
      (let-view ([(pars m-par) (raw-or-empty-slice #:types (SqlResultCell) (field benv params) (field benv nparams) emp-p)]
                 [(empty-r1 empty-n1) (vec-slice emp-p)])
        (let ([pctx (SqlEvalCtx sid ckey rid 0 100000000 udf-mask rhr #f #f #f #t)])
          (let ([pr (sql-eval-pure-where! e row nr empty-r1 empty-n1 pars m-par pctx eval-depth)])
            (when (>= pr 0) (return pr)))))))
  (bridge-sel-eval-where! env outer agg-nodes
    cols has-cols col-hr has-row row nr rid rhr sid agg-mode agg-row e))

(export-c (mvcc_sel_exec_core [env : (Ptr u8)] [outer : (Ptr u8)] [ctx : (Ptr u8)]
                              [benv : (Ref SqlBindEnv)] [eval_depth : i32]
                              [eng_p : (Ptr DbEngine)] [tx_p : (Ptr TxState)]
                              [udfs_p : (Ptr (SqlFunctions NativeDefinition))]
                              [colls_p : (Ptr SqlCollations)]
                              [outer_has_aw : bool]
                              [c : (Ref SqlCore)]
                              [order_p : (Ptr SqlTerm)] [on : u64]
                              [lim_p : (Ptr SqlExpr)] [off_p : (Ptr SqlExpr)]
                              [has_out_lim_app : bool]
                              [early_stop_limit : i32]
                              [has_attached_env : bool]
                              [jcols : (Mut SqlResultColumns)]
                              [jrows : (Mut SqlResultRows)]
                              [out_j_borrowed : (Mut bool)]
                              [ocols : (Mut SqlResultColumns)]
                              [orows : (Mut SqlResultRows)]
                              [out_lim_app : (Mut bool)]) -> i32
  (let ([emp-t (vec-new #:types (SqlTerm))]
        [emp-e (vec-new #:types ((OptionalBox SqlExpr)))]
        [emp-pr (vec-new #:types (SqlProjected))]
        [def-e (bridge-dummy-expr)]
        [def-c (sql-collations)]
        [nil-e (unsafe (null-ptr (OptionalBox SqlExpr)))]
        [has-lim (not (unsafe (ptr-null? lim_p)))]
        [has-off (not (unsafe (ptr-null? off_p)))]
        [lim-sq (bridge-expr-ptr-has-subq? lim_p)]
        [off-sq (bridge-expr-ptr-has-subq? off_p)])
    (let-view ([(obs obn) (raw-or-empty-slice #:types (SqlTerm) order_p on emp-t)]
               [lim-e (raw-or-default-ref #:types (SqlExpr) lim_p def-e)]
               [off-e (raw-or-default-ref #:types (SqlExpr) off_p def-e)]
               [colls (raw-or-default-ref #:types (SqlCollations) colls_p def-c)])
      (unsafe
        (let ([us-r (slice-from-raw-parts udfs_p 1)])
          (let-view ([udfs-r (slice-at us-r 0)])
            (handle
              (sql-sel-exec-core! udfs-r c obs obn has-lim lim-e lim-sq has-off off-e off-sq
                                  early_stop_limit has_attached_env
                                  jcols jrows out_j_borrowed ocols orows out_lim_app)
              [(SelSetError code msg n) (mvcc_sel_cb_set_error env code (ddl-slice-ptr msg n) n)]
              [(SelCheckInterrupt) (mvcc_sel_cb_check_interrupt env)]
              [(SelAllocScopeId) (mvcc_ex_alloc_scope_id)]
              [(SelEvalExpr c2 hc chr hr rw rn rid rhr sid pc hpc pchr hpr prw prn prid prhr psid am ar hw wr e raw ov)
               (bridge-sel-eval-expr-fast! env outer benv outer_has_aw eval_depth nil-e nil-e c2 hc chr hr rw rn rid rhr sid pc hpc pchr hpr prw prn prid prhr psid am ar hw wr e raw ov)]
              [(SelEvalWhere c2 hc chr hr rw rn rid rhr sid am ar e)
               (bridge-sel-eval-where-fast! env outer benv outer_has_aw eval_depth nil-e c2 hc chr hr rw rn rid rhr sid am ar e)]
              [(SelExprMeta c2 hc chr pc hpc pchr e oa oc2)
               (bridge-sel-expr-meta! outer c2 hc chr pc hpc pchr e oa oc2)]
              [(SelSeqTakeRight i ocols2 orows2) (mvcc_sel_cb_seq_take_right ctx i ocols2 orows2)]
              [(SelSeqEvalTvf lr jr jc fi elems) (mvcc_sel_cb_seq_eval_tvf ctx lr jr jc fi elems)]
              [(SelSeqEvalResOn lr rr jsid jr rr2 fc)
               (var [ep : (Ptr (OptionalBox SqlExpr)) (null-ptr (OptionalBox SqlExpr))])
               (var [en : u64 0])
               (ignore (mvcc_sel_cb_ctx_slice ctx 2 ep en))
               (let-view ([(es el) (raw-or-empty-slice #:types ((OptionalBox SqlExpr)) ep en emp-e)])
                 (handle
                   (sql-sel-eval-pair-where-list! jr lr rr2 rr fc jsid es el)
                   [(SelEvalWhere c2 hc chr hr rw rn rid rhr sid am ar e)
                    (bridge-sel-eval-where-fast! env outer benv outer_has_aw eval_depth nil-e c2 hc chr hr rw rn rid rhr sid am ar e)]))]
              [(SelSeqBindEquiOn jc rc fi plans nres)
               (mvcc_sel_cb_seq_bind_equi ctx jc rc fi (slice-as-ptr plans) nres)]
              [(SelSeqEvalHashKeys side bld r sid cols rows ht)
               (var [ep : (Ptr (OptionalBox SqlExpr)) (null-ptr (OptionalBox SqlExpr))])
               (var [en : u64 0])
               (ignore (mvcc_sel_cb_ctx_slice ctx (if (or (= side 0) (= side 3)) 1 0) ep en))
               (let-view ([(es el) (raw-or-empty-slice #:types ((OptionalBox SqlExpr)) ep en emp-e)])
                 (handle
                   (sql-sel-eval-hash-keys! cols rows r sid es el bld ht)
                   [(SelEvalExpr c2 hc chr hr rw rn rid rhr sid2 pc hpc pchr hpr prw prn prid prhr psid am ar hw wr e raw ov)
                    (bridge-sel-eval-expr-fast! env outer benv outer_has_aw eval_depth nil-e nil-e c2 hc chr hr rw rn rid rhr sid2 pc hpc pchr hpr prw prn prid prhr psid am ar hw wr e raw ov)]
                   [(SqlCollate a ao an b bo bn coll) (custom-collate a ao an b bo bn coll)]))]
              [(SelDpPrepStep sk jm jc jnr oc ornc otid oib opm ofan osrc otms oal oar oic oid opls oncols)
               (mvcc_sel_cb_dp_prep_step ctx sk jm jc jnr oc ornc otid oib opm ofan osrc otms
                                         oal oar oic oid (slice-as-ptr opls) oncols)]
              [(SelDpEvalDriveKey lr lsid jc jr cell)
               (var [ep : (Ptr (OptionalBox SqlExpr)) (null-ptr (OptionalBox SqlExpr))])
               (var [en : u64 0])
               (let ([dei (mvcc_sel_cb_ctx_slice ctx 0 ep en)])
                 (if (and (>= dei 0) (< (zext u64 dei) en))
                     (let-view ([(es el) (raw-or-empty-slice #:types ((OptionalBox SqlExpr)) ep en emp-e)])
                       (let ([du (zext u64 dei)])
                         (if (< du el)
                             (let-view ([eb (slice-at es du)])
                               (let-view ([(exs exn) (optional-box-view eb)])
                                 (if (> exn 0)
                                     (let-view ([de (slice-at exs 0)])
                                       (handle
                                         (sql-sel-eval-drive-key! jc jr lr lsid de cell)
                                         [(SelEvalExpr c2 hc chr hr rw rn rid rhr sid2 pc hpc pchr hpr prw prn prid prhr psid am ar hw wr e raw ov)
                                          (bridge-sel-eval-expr-fast! env outer benv outer_has_aw eval_depth nil-e nil-e c2 hc chr hr rw rn rid rhr sid2 pc hpc pchr hpr prw prn prid prhr psid am ar hw wr e raw ov)]))
                                     0)))
                             0)))
                     0))]
              [(SelDpGetRow tid pk out)
               (if (not (ptr-null? tx_p))
                   (let ([ts (slice-from-raw-parts tx_p 1)])
                     (let-view #:mut ([tx (slice-at ts 0)])
                       (bridge-tx-get-bytes tx tid pk out)))
                   (if (not (ptr-null? eng_p))
                       (let ([es (slice-from-raw-parts eng_p 1)])
                         (let-view ([eng (slice-at es 0)])
                           (bridge-engine-get-bytes eng tid pk out)))
                       -1))]
              [(SelDpPkMatchRow lr pk rs rn jc jr nc nr)
               (mvcc_sel_cb_dp_pk_match_row ctx lr pk (ddl-slice-ptr rs rn) rn jc jr nc nr)]
              [(SelDpIdxScanOne lr lo hi jc jr nc nr)
               (mvcc_sel_cb_dp_idx_scan_one ctx lr lo hi jc jr nc nr)]
              [(SelDpStreamHashScan ht jc jr nc nr)
               (mvcc_sel_cb_dp_stream_hash ctx ht jc jr nc nr)]
              [(SelDpScanCand cand ocols2 orows2) (mvcc_sel_cb_dp_scan_cand ctx cand ocols2 orows2)]
              [(SelDpEvalResPair lr rr jsid jr rrs nc)
               (var [ep : (Ptr (OptionalBox SqlExpr)) (null-ptr (OptionalBox SqlExpr))])
               (var [en : u64 0])
               (ignore (mvcc_sel_cb_ctx_slice ctx 3 ep en))
               (let-view ([(es el) (raw-or-empty-slice #:types ((OptionalBox SqlExpr)) ep en emp-e)])
                 (handle
                   (sql-sel-eval-pair-where-list! jr lr rrs rr nc jsid es el)
                   [(SelEvalWhere c2 hc chr hr rw rn rid rhr sid am ar e)
                    (bridge-sel-eval-where-fast! env outer benv outer_has_aw eval_depth nil-e c2 hc chr hr rw rn rid rhr sid am ar e)]))]
              [(SelDpEmptySchema ocols2) (mvcc_sel_cb_core_empty_schema ctx ocols2)]
              [(SelDpEndStep) (mvcc_sel_cb_dp_end_step ctx)]
              [(SelEvalRemWhere r sid jc jr)
               (var [ep : (Ptr (OptionalBox SqlExpr)) (null-ptr (OptionalBox SqlExpr))])
               (var [en : u64 0])
               (ignore (mvcc_sel_cb_ctx_slice ctx 4 ep en))
               (let-view ([(es el) (raw-or-empty-slice #:types ((OptionalBox SqlExpr)) ep en emp-e)])
                 (handle
                   (sql-sel-eval-where-list! jc jr r sid es el)
                   [(SelEvalWhere c2 hc chr hr rw rn rid rhr sid2 am ar e)
                    (bridge-sel-eval-where-fast! env outer benv outer_has_aw eval_depth nil-e c2 hc chr hr rw rn rid rhr sid2 am ar e)]))]
              [(SelRunPostBound jc jr oc orw ola shr lz rlim)
               (var [pr-p : (Ptr SqlProjected) (null-ptr SqlProjected)])
               (var [np : u64 0])
               (var [ag-p : (Ptr (OptionalBox SqlExpr)) (null-ptr (OptionalBox SqlExpr))])
               (var [na : u64 0])
               (var [wn-p : (Ptr (OptionalBox SqlExpr)) (null-ptr (OptionalBox SqlExpr))])
               (var [nw : u64 0])
               (let ([brc (mvcc_sel_cb_bind_post_proj ctx jc oc pr-p np ag-p na wn-p nw)])
                 (if (!= brc 0)
                     brc
                     (let-view ([(prs np2) (raw-or-empty-slice #:types (SqlProjected) pr-p np emp-pr)]
                                [(ags na2) (raw-or-empty-slice #:types ((OptionalBox SqlExpr)) ag-p na emp-e)]
                                [(wns nw2) (raw-or-empty-slice #:types ((OptionalBox SqlExpr)) wn-p nw emp-e)])
                       (let ([us-m (slice-from-raw-parts udfs_p 1)])
                         (let-view #:mut ([udfs-m (slice-at us-m 0)])
                           (handle
                             (sql-sel-exec-post-bound! #:types (NativeAux NativeTarget NativeDefinition)
                               udfs-m
                               (lambda ([v : (Ref NativeDefinition)]) (field v target))
                               (lambda ([f : (Ref NativeTarget)] [st : (Mut (SqlUserState NativeAux))]
                                        [args : (Ref (Vec SqlResultCell))] [is-final : bool] [out : (Mut SqlResultCell)])
                                 (let-view ([(as an) (vec-slice args)])
                                   (mvcc_sel_udf_call env f st
                                     (if (> an 0) (slice-as-ptr as) (null-ptr SqlResultCell))
                                     (trunc i32 an) is-final out)))
                               colls c obs obn has-lim lim-e has-off off-e
                               lz rlim has_out_lim_app early_stop_limit shr outer_has_aw
                               prs np2 ags na2 wns nw2 jc jr oc orw ola)
                             [(SelSetError code msg n) (mvcc_sel_cb_set_error env code (ddl-slice-ptr msg n) n)]
                             [(SelCheckInterrupt) (mvcc_sel_cb_check_interrupt env)]
                             [(SelAllocScopeId) (mvcc_ex_alloc_scope_id)]
                             [(SelGetErr) (mvcc_sel_cb_get_err env)]
                             [(SelEvalExpr c2 hc chr hr rw rn rid rhr sid2 pc hpc pchr hpr prw prn prid prhr psid am ar hw wr e raw ov)
                              (bridge-sel-eval-expr-fast! env outer benv outer_has_aw eval_depth ag-p wn-p c2 hc chr hr rw rn rid rhr sid2 pc hpc pchr hpr prw prn prid prhr psid am ar hw wr e raw ov)]
                             [(SelEvalWhere c2 hc chr hr rw rn rid rhr sid2 am ar e)
                              (bridge-sel-eval-where-fast! env outer benv outer_has_aw eval_depth ag-p c2 hc chr hr rw rn rid rhr sid2 am ar e)]
                             [(SelBoundLeaf c2 hc chr rw rn rid rhr sid2 e ov)
                              (bridge-sel-bound-leaf! env outer c2 hc chr rw rn rid rhr sid2 e ov)]
                             [(SelExprMeta c2 hc chr pc hpc pchr e oa oc2)
                              (bridge-sel-expr-meta! outer c2 hc chr pc hpc pchr e oa oc2)]
                             [(SqlCollate a ao an b bo bn coll) (custom-collate a ao an b bo bn coll)]))))))]
              [(SelCoreFastPath am oe) (mvcc_sel_cb_core_fast_path ctx am oe)]
              [(SelCoreInitSrcs nf) (mvcc_sel_cb_core_init_srcs ctx nf)]
              [(SelCoreLoadSrc i sk lz osh) (mvcc_sel_cb_core_load_src ctx i sk lz osh)]
              [(SelCoreEmptySchema jc) (mvcc_sel_cb_core_empty_schema ctx jc)]
              [(SelCoreDpSetup jc jr oc orw ofi orl) (mvcc_sel_cb_core_dp_setup ctx jc jr oc orw ofi orl)]
              [(SelCoreDpFinish drc orl) (mvcc_sel_cb_core_dp_finish ctx drc orl)]
              [(SelCoreSeqSetup jc jr ob orl) (mvcc_sel_cb_core_seq_setup ctx jc jr ob orl)]
              [(SelCoreSeqFinish) (mvcc_sel_cb_core_seq_finish ctx)]
              [(SelCorePushWhere) (mvcc_sel_cb_core_push_where ctx)]
              [(SelCoreCleanup m ns) (mvcc_sel_cb_core_cleanup ctx m ns)]
              [(SqlCollate a ao an b bo bn coll) (custom-collate a ao an b bo bn coll)])))))))

;; ============================================================================
;; Statement, Transaction & Multi-DB Atomic Commit Bridge (`sqlite/sql-stmt-exec.rkt`)
;; ============================================================================

(import-c mvcc_st_cb_commit_slot ((Ptr u8) u64 (Mut u64) (Mut (Ptr DbEngine)) (Mut (Ptr TxState))
                                  (Mut bool) (Mut bool) (Mut bool) (Mut u64)) -> bool)
(import-c mvcc_st_cb_commit_order_less ((Ptr u8) u64 u64) -> bool)
(import-c mvcc_st_cb_commit_op ((Ptr u8) i32 u64 u64 (Mut u64)) -> i32)
(import-c mvcc_st_cb_db_err ((Ptr u8) i32 (Ptr u8) u64) -> Unit)
(import-c mvcc_st_cb_tx_op ((Ptr u8) i32 i32) -> i32)
(import-c mvcc_st_cb_sp_op ((Ptr u8) i32 i32 bool (Ptr u8) u64) -> i32)
(import-c mvcc_st_cb_simple ((Ptr u8) i32 i32 (Ptr u8) (Mut bool)) -> i32)
(import-c mvcc_st_cb_read_op ((Ptr u8) i32 i32 i32 bool bool bool bool u64 u64 u64 (Ptr u8)
                              (Mut u64) (Mut u64) (Mut u64) (Mut bool) (Mut bool)) -> i32)
(import-c mvcc_st_cb_dml_op ((Ptr u8) i32 i32 bool (Ptr SqlStmtMarks)
                             (Mut i32) (Mut i32) (Mut bool) (Mut (Ptr u8)) (Mut u64)) -> i32)
(import-c mvcc_st_cb_ddl_resolve ((Ptr u8) i32 (Ptr u8) bool bool (Mut bool)) -> i32)
(import-c mvcc_st_cb_ddl_op ((Ptr u8) i32 u64 (Mut u64) (Mut bool) (Mut bool) (Mut bool) (Mut bool)) -> i32)
(import-c mvcc_st_cb_est_table_cols ((Ptr u8) (Ptr u8) (Ptr u8) i32) -> i32)
(import-c mvcc_st_cb_pull_op ((Ptr u8) i32 i32 u64 bool) -> i32)

(define-fn (st-bridge-commit-ddl-cow [ctx : (Ptr u8)] [idx : u64]
                                     [out-perr : (Mut i32)] [out-enospc : (Mut bool)]) -> i32
  (var [saddr : u64 0])
  (var [eng-p : (Ptr DbEngine) (unsafe (null-ptr DbEngine))])
  (var [tx-p : (Ptr TxState) (unsafe (null-ptr TxState))])
  (var [hddl : bool #f])
  (var [icow : bool #f])
  (var [iobj : bool #f])
  (var [fms : u64 0])
  (var [du : u64 0])
  (unless (mvcc_st_cb_commit_slot ctx idx saddr eng-p tx-p hddl icow iobj fms) (return -1))
  (var [dirty-before : u64 0])
  (when iobj (ignore (mvcc_st_cb_commit_op ctx 6 idx 0 dirty-before)))
  (ignore (mvcc_st_cb_commit_op ctx 1 idx 0 du))
  (let ([status : i32
         (if (or (unsafe (ptr-null? eng-p)) (unsafe (ptr-null? tx-p)))
             -1
             (unsafe
               (let ([es (slice-from-raw-parts eng-p 1)]
                     [ts (slice-from-raw-parts tx-p 1)])
                 (let-view ([eng (slice-at es 0)]
                            [tx  (slice-at ts 0)])
                   (handle
                     (begin (ignore (db-engine-commit-cow eng tx)) 0)
                     [(Conflict) 1]
                     [(DiskIO) -1])))))])
    (var [perr : i32 0])
    (var [enospc-u : u64 0])
    (when (< status 0)
      (set! perr (mvcc_st_cb_commit_op ctx 2 idx 0 enospc-u)))
    (ignore (mvcc_st_cb_commit_op ctx 1 idx 0 du))
    (when iobj
      (when (and (= status 0) (> dirty-before 0))
        (ignore (mvcc_st_cb_commit_op ctx 8 idx dirty-before du)))
      (ignore (mvcc_st_cb_commit_op ctx 7 idx 0 du)))
    (mut-set! out-perr perr)
    (mut-set! out-enospc (!= enospc-u 0))
    status))

(define-fn (st-bridge-batch-begin-apply [ctx : (Ptr u8)] [idx : u64] [has-ddl : bool]
                                        [batches : (Mut (Vec (OptionalBox CommitBatch)))]
                                        [out-is-def : (Mut bool)] [out-dirty : (Mut u64)]) -> i32
  (var [saddr : u64 0])
  (var [eng-p : (Ptr DbEngine) (unsafe (null-ptr DbEngine))])
  (var [tx-p : (Ptr TxState) (unsafe (null-ptr TxState))])
  (var [hddl : bool #f])
  (var [icow : bool #f])
  (var [iobj : bool #f])
  (var [fms : u64 0])
  (unless (mvcc_st_cb_commit_slot ctx idx saddr eng-p tx-p hddl icow iobj fms) (return 1))
  (when (or (unsafe (ptr-null? eng-p)) (unsafe (ptr-null? tx-p))) (return 1))
  (let ([use-def (and iobj (not has-ddl) (> fms 0))])
    (mut-set! out-is-def use-def)
    (when (and (not use-def) icow iobj)
      (ignore (mvcc_st_cb_commit_op ctx 13 idx 0 out-dirty)))
    (unsafe
      (let ([es (slice-from-raw-parts eng-p 1)]
            [ts (slice-from-raw-parts tx-p 1)])
        (let-view ([eng (slice-at es 0)]
                   [tx  (slice-at ts 0)])
          (var [b : CommitBatch
                (cond [use-def (db-batch-begin-object-deferred eng)]
                      [icow    (db-batch-begin-cow eng)]
                      [else    (db-batch-begin-mem eng)])])
          (let ([arc (db-batch-try-apply-status! eng b tx)])
            (vec-push! batches (box-present b))
            arc))))))

(define-fn (st-bridge-batch-publish [ctx : (Ptr u8)] [idx : u64] [is-def : bool]
                                    [dirty-before : u64]
                                    [batch : (Mut (OptionalBox CommitBatch))]
                                    [out-notify : (Mut bool)]) -> i32
  (var [saddr : u64 0])
  (var [eng-p : (Ptr DbEngine) (unsafe (null-ptr DbEngine))])
  (var [tx-p : (Ptr TxState) (unsafe (null-ptr TxState))])
  (var [hddl : bool #f])
  (var [icow : bool #f])
  (var [iobj : bool #f])
  (var [fms : u64 0])
  (var [du : u64 0])
  (unless (mvcc_st_cb_commit_slot ctx idx saddr eng-p tx-p hddl icow iobj fms) (return 778))
  (when (or (unsafe (ptr-null? eng-p)) (unsafe (ptr-null? tx-p))) (return 778))
  (ignore (mvcc_st_cb_commit_op ctx 1 idx 0 du))
  (let-view #:mut ([(bs bn) (optional-box-mut-view batch)])
    (when (= bn 0) (return 778))
    (let-view #:mut ([b (slice-at bs 0)])
      (unsafe
        (let ([es (slice-from-raw-parts eng-p 1)]
              [ts (slice-from-raw-parts tx-p 1)])
          (let-view ([eng (slice-at es 0)]
                     [tx  (slice-at ts 0)])
            (cond
              [is-def
               (let ([dprc : i64 (handle
                             (begin (ignore (db-batch-publish-deferred-mut! eng b)) 0)
                             [(DiskIO) -1])])
                 (if (< dprc 0)
                     (begin
                       (var [en-u : u64 0])
                       (let ([perr (mvcc_st_cb_commit_op ctx 2 idx 0 en-u)])
                         (if (= perr 1) 11 (if (!= en-u 0) 13 778))))
                     (begin
                       (when (or (> (tx-write-count tx) 0)
                                 (> (tx-idx-write-count tx) 0)
                                 (> (tx-trunc-count tx) 0))
                         (ignore (mvcc_st_cb_commit_op ctx 9 idx 0 du)))
                       0)))]
              [icow
               (let* ([before-ftx (if iobj (db-engine-cow-flushed-txid eng) 0)]
                      [prc : i64 (handle
                             (begin (ignore (db-batch-publish-cow-cas-mut! eng b)) 0)
                             [(CasConflict) -2]
                             [(DiskIO) -1])])
                 (if (< prc 0)
                     (begin
                       (var [en-u : u64 0])
                       (let ([perr (mvcc_st_cb_commit_op ctx 2 idx 0 en-u)])
                         (cond [(= prc -2) 517]
                               [(= perr 1) 11]
                               [(!= en-u 0) 13]
                               [else 778])))
                     (begin
                       (when iobj
                         (when (> dirty-before 0)
                           (ignore (mvcc_st_cb_commit_op ctx 8 idx dirty-before du)))
                         (when (> (db-engine-cow-flushed-txid eng) before-ftx)
                           (mut-set! out-notify #t)))
                       0)))]
              [else
               (ignore (db-batch-publish-mut! eng b))
               0])))))))

(export-c (mvcc_tx_needs_commit [eng : (Ref DbEngine)] [tx : (Ref TxState)]
                                [has_tx_cat : bool]) -> bool
  (sql-tx-needs-commit? eng tx has_tx_cat))

(export-c (mvcc_commit_ddl_locked [ctx : (Ptr u8)]) -> i32
  (var [du : u64 0])
  (handle
    (sql-commit-ddl-locked! 0)
    [(CommitHasObjMiss) (!= (mvcc_st_cb_commit_op ctx 0 0 0 du) 0)]
    [(CommitDdlCowOnce idx perr en) (st-bridge-commit-ddl-cow ctx idx perr en)]
    [(CommitDdlPublish idx) (ignore (mvcc_st_cb_commit_op ctx 11 idx 0 du))]))

(export-c (mvcc_commit_one_tx [ctx : (Ptr u8)] [has_ddl : bool] [is_obj : bool]) -> i32
  (var [du : u64 0])
  (handle
    (sql-commit-one-tx! 0 has_ddl is_obj)
    [(CommitHasObjMiss) (!= (mvcc_st_cb_commit_op ctx 0 0 0 du) 0)]
    [(CommitSingleFast idx) (mvcc_st_cb_commit_op ctx 10 idx 0 du)]
    [(CommitLockSlot idx hd lk) (ignore (mvcc_st_cb_commit_op ctx (if lk (if hd 4 3) 5) idx 0 du))]
    [(CommitDdlCowOnce idx perr en) (st-bridge-commit-ddl-cow ctx idx perr en)]
    [(CommitDdlPublish idx) (ignore (mvcc_st_cb_commit_op ctx 11 idx 0 du))]
    [(CommitNotifyObj idx) (ignore (mvcc_st_cb_commit_op ctx 12 idx 0 du))]))

(export-c (mvcc_commit_multi_atomic [ctx : (Ptr u8)] [n : u64]) -> i32
  (var [du : u64 0])
  (handle
    (sql-commit-multi-atomic! n)
    [(CommitHasObjMiss) (!= (mvcc_st_cb_commit_op ctx 0 0 0 du) 0)]
    [(CommitIoTakeErr clr op oe)
     (if clr
         (ignore (mvcc_st_cb_commit_op ctx 1 0 0 du))
         (begin
           (var [eu : u64 0])
           (mut-set! op (mvcc_st_cb_commit_op ctx 2 0 0 eu))
           (mut-set! oe (!= eu 0))))]
    [(CommitSlotInfo i os oh oo)
     (var [ep : (Ptr DbEngine) (unsafe (null-ptr DbEngine))])
     (var [tp : (Ptr TxState) (unsafe (null-ptr TxState))])
     (var [ic : bool #f])
     (var [fm : u64 0])
     (mvcc_st_cb_commit_slot ctx i os ep tp oh ic oo fm)]
    [(CommitOrderLess i j) (mvcc_st_cb_commit_order_less ctx i j)]
    [(CommitLockSlot idx hd lk) (ignore (mvcc_st_cb_commit_op ctx (if lk (if hd 4 3) 5) idx 0 du))]
    [(CommitObjLockSlot idx lk) (ignore (mvcc_st_cb_commit_op ctx (if lk 6 7) idx 0 du))]
    [(CommitSingleFast idx) (mvcc_st_cb_commit_op ctx 10 idx 0 du)]
    [(CommitDdlCowOnce idx perr en) (st-bridge-commit-ddl-cow ctx idx perr en)]
    [(CommitDdlPublish idx) (ignore (mvcc_st_cb_commit_op ctx 11 idx 0 du))]
    [(CommitBatchBeginApply idx hd bts oid od)
     (st-bridge-batch-begin-apply ctx idx hd bts oid od)]
    [(CommitBatchPublish idx id db b on)
     (st-bridge-batch-publish ctx idx id db b on)]
    [(CommitNotifyObj idx) (ignore (mvcc_st_cb_commit_op ctx 12 idx 0 du))]))

(export-c (mvcc_tx_exec_stmt [db : (Ptr u8)] [st : (Ref SqlStatement)]
                             [has_tx : bool] [db_readonly : bool]) -> i32
  (handle
    (sql-tx-exec! st has_tx db_readonly)
    [(StmtSetDbError code msg n) (mvcc_st_cb_db_err db code (ddl-slice-ptr msg n) n)]
    [(StmtTxBegin ro) (mvcc_st_cb_tx_op db 8 ro)]
    [(StmtTxOp op) (mvcc_st_cb_tx_op db op 0)]
    [(StmtTxSpPush s n started) (ignore (mvcc_st_cb_sp_op db 0 0 started (ddl-slice-ptr s n) n))]
    [(StmtTxSpFind s n) (mvcc_st_cb_sp_op db 1 0 #f (ddl-slice-ptr s n) n)]
    [(StmtTxSpIsImplicit idx) (!= (mvcc_st_cb_sp_op db 2 idx #f (unsafe (null-ptr u8)) 0) 0)]
    [(StmtTxSpPopFrom idx) (ignore (mvcc_st_cb_sp_op db 3 idx #f (unsafe (null-ptr u8)) 0))]
    [(StmtTxSpRollbackAll idx) (ignore (mvcc_st_cb_sp_op db 4 idx #f (unsafe (null-ptr u8)) 0))]))

(export-c (mvcc_stmt_exec_inner [db : (Ptr u8)] [ctx : (Ptr u8)] [st : (Ref SqlStatement)]
                                [has_sdb : bool] [is_cow : bool] [has_tx : bool]
                                [db_readonly : bool] [has_multi_db : bool]
                                [has_cached_pipe : bool] [has_progress : bool]
                                [has_colls : bool] [has_udfs : bool]
                                [has_busy_cb : bool]) -> i32
  (var [du1 : u64 0]) (var [du2 : u64 0]) (var [du3 : u64 0])
  (var [db1 : bool #f]) (var [db2 : bool #f])
  (var [di1 : i32 0]) (var [di2 : i32 0])
  (var [dvp : (Ptr u8) (unsafe (null-ptr u8))]) (var [dvl : u64 0])
  (handle
    (sql-stmt-exec! st has_sdb is_cow has_tx db_readonly has_multi_db
                    has_cached_pipe has_progress has_colls has_udfs has_busy_cb)
    [(StmtSetDbError code msg n) (mvcc_st_cb_db_err db code (ddl-slice-ptr msg n) n)]
    [(StmtCheckInterrupt) (!= (mvcc_st_cb_tx_op db 9 0) 0)]
    [(StmtSyncCow) (mvcc_st_cb_tx_op db 10 0)]
    [(StmtTxBegin ro) (mvcc_st_cb_tx_op db 8 ro)]
    [(StmtTxOp op) (mvcc_st_cb_tx_op db op 0)]
    [(StmtTxSpPush s n started) (ignore (mvcc_st_cb_sp_op db 0 0 started (ddl-slice-ptr s n) n))]
    [(StmtTxSpFind s n) (mvcc_st_cb_sp_op db 1 0 #f (ddl-slice-ptr s n) n)]
    [(StmtTxSpIsImplicit idx) (!= (mvcc_st_cb_sp_op db 2 idx #f (unsafe (null-ptr u8)) 0) 0)]
    [(StmtTxSpPopFrom idx) (ignore (mvcc_st_cb_sp_op db 3 idx #f (unsafe (null-ptr u8)) 0))]
    [(StmtTxSpRollbackAll idx) (ignore (mvcc_st_cb_sp_op db 4 idx #f (unsafe (null-ptr u8)) 0))]
    [(StmtExecDelegate k) (mvcc_st_cb_simple ctx 0 k (unsafe (null-ptr u8)) db1)]
    [(StmtAnalyzeHas what nm) (!= (mvcc_st_cb_simple ctx 1 what (field nm ptr) db1) 0)]
    [(StmtInvokeBusy att) (!= (mvcc_st_cb_tx_op db 11 att) 0)]
    [(StmtVacuumOnce oen) (mvcc_st_cb_simple ctx 2 0 (unsafe (null-ptr u8)) oen)]
    [(StmtReadPipeCheck nf ni op oc og)
     (!= (mvcc_st_cb_read_op ctx 0 nf ni #f #f #f #f 0 0 0 (unsafe (null-ptr u8)) op oc og db1 db2) 0)]
    [(StmtReadPipeRun p0 c0 g0 ov)
     (mvcc_st_cb_read_op ctx 1 0 0 #f #f #f #f p0 c0 g0 (unsafe (null-ptr u8)) du1 du2 du3 ov db2)]
    [(StmtReadInitState cv vn op oc og oiv odr)
     (ignore (mvcc_st_cb_read_op ctx 2 0 0 cv #f #f #f 0 0 0 (field vn ptr) op oc og oiv odr))]
    [(StmtReadBeginPin wa)
     (mvcc_st_cb_read_op ctx 3 0 0 wa #f #f #f 0 0 0 (unsafe (null-ptr u8)) du1 du2 du3 db1 db2)]
    [(StmtReadExecRun k up ah as cp ps oil)
     (mvcc_st_cb_read_op ctx 4 k 0 up ah as cp ps 0 0 (unsafe (null-ptr u8)) du1 du2 du3 oil db2)]
    [(StmtReadPostSeq fc p0 c0 g0)
     (!= (mvcc_st_cb_read_op ctx 5 0 0 fc #f #f #f p0 c0 g0 (unsafe (null-ptr u8)) du1 du2 du3 db1 db2) 0)]
    [(StmtReadRetryPin as)
     (mvcc_st_cb_read_op ctx 6 0 0 as #f #f #f 0 0 0 (unsafe (null-ptr u8)) du1 du2 du3 db1 db2)]
    [(StmtReadFinish rc)
     (ignore (mvcc_st_cb_read_op ctx 7 rc 0 #f #f #f #f 0 0 0 (unsafe (null-ptr u8)) du1 du2 du3 db1 db2))]
    [(StmtDmlResolveTarget oit ovn)
     (var [vp : (Ptr u8) (unsafe (null-ptr u8))])
     (var [vl : u64 0])
     (let ([tr (mvcc_st_cb_dml_op ctx 0 0 #f (unsafe (null-ptr SqlStmtMarks)) di1 di2 oit vp vl)])
       (when (and (= tr 2) (not (unsafe (ptr-null? vp))) (> vl 0))
         (let ([n vl])
           (unsafe
             (let ([s (slice-from-raw-parts vp n)])
               (bytes-append-slice! ovn s n)))))
       tr)]
    [(StmtDmlBeginAuto)
     (mvcc_st_cb_dml_op ctx 1 0 #f (unsafe (null-ptr SqlStmtMarks)) di1 di2 db1 dvp dvl)]
    [(StmtDmlBeginExplicit m)
     (mvcc_st_cb_dml_op ctx 2 0 #f (unsafe (mut-as-ptr m)) di1 di2 db1 dvp dvl)]
    [(StmtDmlRunBody ac och orb ont)
     (mvcc_st_cb_dml_op ctx 3 0 ac (unsafe (null-ptr SqlStmtMarks)) och ont orb dvp dvl)]
    [(StmtDmlCheckIoErr rc)
     (mvcc_st_cb_dml_op ctx 4 rc #f (unsafe (null-ptr SqlStmtMarks)) di1 di2 db1 dvp dvl)]
    [(StmtDmlCommitAuto nt)
     (mvcc_st_cb_dml_op ctx 5 nt #f (unsafe (null-ptr SqlStmtMarks)) di1 di2 db1 dvp dvl)]
    [(StmtDmlRetryCleanup)
     (ignore (mvcc_st_cb_dml_op ctx 6 0 #f (unsafe (null-ptr SqlStmtMarks)) di1 di2 db1 dvp dvl))]
    [(StmtDmlFreeAutoTxs)
     (ignore (mvcc_st_cb_dml_op ctx 7 0 #f (unsafe (null-ptr SqlStmtMarks)) di1 di2 db1 dvp dvl))]
    [(StmtDmlRollbackMarks m)
     (ignore (mvcc_st_cb_dml_op ctx 8 0 #f (unsafe (ref-as-ptr m)) di1 di2 db1 dvp dvl))]
    [(StmtDmlSetErrFromEnv rc)
     (ignore (mvcc_st_cb_dml_op ctx 9 rc #f (unsafe (null-ptr SqlStmtMarks)) di1 di2 db1 dvp dvl))]
    [(StmtDmlFinish ch rc fbe)
     (set! di1 rc)
     (ignore (mvcc_st_cb_dml_op ctx 10 ch fbe (unsafe (null-ptr SqlStmtMarks)) di1 di2 db1 dvp dvl))]))

(export-c (mvcc_ddl_exec_staged [db : (Ptr u8)] [ctx : (Ptr u8)]
                                [has_db_tx : bool] [db_tx_ro : bool]) -> i32
  (handle
    (sql-ddl-exec-staged! has_db_tx db_tx_ro)
    [(StmtSetDbError code msg n) (mvcc_st_cb_db_err db code (ddl-slice-ptr msg n) n)]
    [(DdlOp op au ou b1 b2 b3 b4) (mvcc_st_cb_ddl_op ctx op au ou b1 b2 b3 b4)]))

(export-c (mvcc_ddl_exec_on_sdb [db : (Ptr u8)] [ctx : (Ptr u8)]
                                [has_db_tx : bool] [db_readonly : bool] [db_tx_ro : bool]
                                [target_is_temp : bool] [is_obj : bool] [is_cow : bool]
                                [target_tx_ro : bool]) -> i32
  (handle
    (sql-ddl-exec-on-sdb! has_db_tx db_readonly db_tx_ro target_is_temp is_obj is_cow target_tx_ro)
    [(StmtSetDbError code msg n) (mvcc_st_cb_db_err db code (ddl-slice-ptr msg n) n)]
    [(DdlOp op au ou b1 b2 b3 b4) (mvcc_st_cb_ddl_op ctx op au ou b1 b2 b3 b4)]))

(export-c (mvcc_ddl_exec [db : (Ptr u8)] [ctx : (Ptr u8)] [st : (Ref SqlStatement)]
                         [has_db_tx : bool] [db_readonly : bool] [db_tx_ro : bool]) -> i32
  (handle
    (sql-ddl-exec! st has_db_tx db_readonly db_tx_ro)
    [(StmtSetDbError code msg n) (mvcc_st_cb_db_err db code (ddl-slice-ptr msg n) n)]
    [(DdlResolve m nm it ct ohs) (mvcc_st_cb_ddl_resolve ctx m (field nm ptr) it ct ohs)]
    [(DdlOp op au ou b1 b2 b3 b4) (mvcc_st_cb_ddl_op ctx op au ou b1 b2 b3 b4)]))

(export-c (mvcc_est_select_ncols [db : (Ptr u8)] [s : (Ref SqlSelect)]
                                 [outer_ctes_p : (Ptr SqlCte)] [n_outer : u64]
                                 [depth : i32]) -> i32
  (let ([emp (vec-new #:types (SqlCte))])
    (let-view ([(oc on) (raw-or-empty-slice #:types (SqlCte) outer_ctes_p n_outer emp)])
      (handle
        (sql-estimate-select-ncols s oc on depth)
        [(EstTableCols sc tb d)
         (mvcc_st_cb_est_table_cols db (field sc ptr) (field tb ptr) d)]))))

(export-c (mvcc_stmt_pull [ps : (Ptr u8)] [kind : i32] [has_lit : bool] [executed : bool]
                          [has_tx : bool] [ungrouped_agg : bool]
                          [pragma_p : (Ptr u8)] [pragma_n : u64]
                          [scan_budget : u64] [has_budget : bool]) -> i32
  (let ([emp (vec-new #:types (u8))])
    (let-view ([(psl pln) (raw-or-empty-slice #:types (u8) pragma_p pragma_n emp)])
      (handle
        (sql-stmt-pull! kind has_lit executed has_tx ungrouped_agg psl pln scan_budget has_budget)
        [(PullOp op ai au ab) (mvcc_st_cb_pull_op ps op ai au ab)]))))

;; ============================================================================
;; Scan, Join-Prep, Pipeline, Semijoin, Direct & Base Helpers (`sql-scan-exec.rkt`)
;; ============================================================================

(export-c (mvcc_sx_collect_join_conjuncts [c : (Ref SqlCore)]
                                          [out : (Mut (Slice NativeExprBinding cap))] [cap : u64]
                                          [out_n : (Mut i32)]) -> bool
  (handle (sql-se-collect-join-conjuncts! c)
    [(RecordConjunct e)
     (let ([cur (deref out_n)])
       (if (and (>= cur 0) (< (zext u64 cur) cap))
           (begin
             (slice-set! out (zext u64 cur) (native-binding e))
             (mut-set! out_n (+ cur 1))
             #t)
           #f))]))

(export-c (mvcc_sx_join_predicate_facts [env : (Ptr u8)] [outer : (Ptr u8)]
                                        [srcs : (Ref (Slice SqlPlanSource nf))] [nf : u64]
                                        [indexes_p : (Ptr SqlIndexes)]
                                        [terms_p : (Ptr (OptionalBox SqlExpr))] [nt : u64]
                                        [facts : (Mut (Slice SqlJoinPredicate nt))]) -> Unit
  (let ([emp-e (vec-new #:types ((OptionalBox SqlExpr)))]
        [def-ix (sql-schema-indexes-new)]
        [has-ix (not (unsafe (ptr-null? indexes_p)))])
    (let-view ([(ts m-t) (raw-or-empty-slice #:types ((OptionalBox SqlExpr)) terms_p nt emp-e)]
               [ixs (raw-or-default-ref #:types (SqlIndexes) indexes_p def-ix)])
      (when (= m-t nt)
        (handle (sql-se-join-predicate-facts! srcs nf ixs has-ix ts nt facts)
          [(PlanHoisted child) (mvcc_plan_hoisted env child)]
          [(PlanOuter child) (mvcc_plan_visible outer child)])))))

(export-c (mvcc_sx_join_split_where [env : (Ptr u8)] [outer : (Ptr u8)]
                                    [srcs : (Ref (Slice SqlPlanSource nf))] [nf : u64]
                                    [from_p : (Ptr SqlFrom)]
                                    [indexes_p : (Ptr SqlIndexes)]
                                    [all_p : (Ptr NativeExprBinding)] [nt : u64]
                                    [out : (Mut (SqlJoinPushes NativeExprBinding NativeExprListPtr))]
                                    [rem_p : (Ptr (SqlExprVec NativeExprBinding))]) -> i32
  (var [def-rem : (SqlExprVec NativeExprBinding) (sql-expr-vec-new #:types (NativeExprBinding))])
  (let ([emp-e (vec-new #:types ((OptionalBox SqlExpr)))]
        [emp-b (vec-new #:types (NativeExprBinding))]
        [emp-f (vec-new #:types (SqlFrom))]
        [def-ix (sql-schema-indexes-new)]
        [has-ix (not (unsafe (ptr-null? indexes_p)))]
        [has-rem (not (unsafe (ptr-null? rem_p)))]
        [terms-p (if (or (= nt 0) (unsafe (ptr-null? all_p)))
                     (unsafe (null-ptr (OptionalBox SqlExpr)))
                     (unsafe (ptr-cast (OptionalBox SqlExpr) all_p)))])
    (let-view ([(ts m-t) (raw-or-empty-slice #:types ((OptionalBox SqlExpr)) terms-p nt emp-e)]
               [(as m-a) (raw-or-empty-slice #:types (NativeExprBinding) all_p nt emp-b)]
               [(fs m-f) (raw-or-empty-slice #:types (SqlFrom) from_p nf emp-f)]
               [ixs (raw-or-default-ref #:types (SqlIndexes) indexes_p def-ix)])
      (let* ([eff-n (if (and (= m-t m-a) (= m-f nf)) m-t 0)]
             [n-rem
              (if (= m-f nf)
                  (let-view ([tsub (sub-slice ts 0 eff-n)] [asub (sub-slice as 0 eff-n)])
                    (if has-rem
                        (unsafe
                          (let ([rs (slice-from-raw-parts rem_p 1)])
                            (let-view #:mut ([rem-r (slice-at rs 0)])
                              (handle
                                (sql-se-join-split-where! srcs nf fs ixs has-ix tsub asub eff-n
                                                          out rem-r #t
                                                          clone-native-binding null-native-binding null-native-list-ptr)
                                [(PlanHoisted child) (mvcc_plan_hoisted env child)]
                                [(PlanOuter child) (mvcc_plan_visible outer child)]))))
                        (handle
                          (sql-se-join-split-where! srcs nf fs ixs has-ix tsub asub eff-n
                                                    out def-rem #f
                                                    clone-native-binding null-native-binding null-native-list-ptr)
                          [(PlanHoisted child) (mvcc_plan_hoisted env child)]
                          [(PlanOuter child) (mvcc_plan_visible outer child)])))
                  0)])
        (use-view [(es en) (vec-slice (field out exprs))]
                  [(os on) (vec-slice (field out offsets))]
                  [(cs cn) (vec-slice (field out counts))])
        (use-view #:mut [(ps pn) (vec-mut-slice (field out ptrs))])
        (let ([m (min (min on cn) pn)])
          (for-index ([i m])
            (let ([off (slice-ref os i)] [ci (slice-ref cs i)])
              (if (and (> ci 0) (<= off en) (<= (zext u64 ci) (- en off)))
                  (begin
                    (use-view [sub (sub-slice es off (zext u64 ci))])
                    (slice-set! ps i (NativeExprListPtr (unsafe (slice-as-ptr sub)))))
                  (slice-set! ps i (NativeExprListPtr (unsafe (null-ptr NativeExprBinding))))))))
        (trunc i32 n-rem)))))

(export-c (mvcc_sx_join_match_cols [left_p : (Ptr SqlResultColumn)] [nl : u64]
                                   [right_p : (Ptr SqlResultColumn)] [nr : u64]
                                   [natural : bool] [using_p : (Ptr CString)] [nu : u64]
                                   [bounded : bool] [ignore_hidden : bool] [pk : i32]
                                   [out : (Mut SqlJoinLayout)]) -> Unit
  (let ([emp-c (vec-new #:types (SqlResultColumn))]
        [emp-u (vec-new #:types (CString))])
    (let-view ([(ls m-l) (raw-or-empty-slice #:types (SqlResultColumn) left_p nl emp-c)]
               [(rs m-r) (raw-or-empty-slice #:types (SqlResultColumn) right_p nr emp-c)]
               [(us m-u) (raw-or-empty-slice #:types (CString) using_p nu emp-u)])
      (sql-se-join-match-cols! ls m-l rs m-r natural us m-u bounded ignore_hidden pk out))))

(export-c (mvcc_sx_join_bind_step [facts : (Mut (Slice SqlJoinPredicate nt))]
                                  [all_p : (Ptr (OptionalBox SqlExpr))] [nt : u64]
                                  [joined : u64] [key_sources : u64]
                                  [cand : i32] [driver : i32] [on : bool]
                                  [right_p : (Ptr NativeExprBinding)]
                                  [el_p : (Ptr NativeExprBinding)] [er_p : (Ptr NativeExprBinding)]
                                  [swapped_p : (Ptr bool)]
                                  [res_p : (Ptr NativeExprBinding)] [cap : i32]
                                  [out : (Mut SqlJoinTerms)]) -> bool
  (let ([has-right (not (unsafe (ptr-null? right_p)))])
    (unless (and (sql-join-step! facts nt joined key_sources cand driver on has-right out)
                 (<= (field out residual) cap))
      (return #f))
    (let ([emp-e (vec-new #:types ((OptionalBox SqlExpr)))]
          [cnt (if (> (field out count) 0) (min (zext u64 (field out count)) 16) 0)])
      (let-view ([(ts m-t) (raw-or-empty-slice #:types ((OptionalBox SqlExpr)) all_p nt emp-e)])
        (for-index ([i cnt])
          (let ([kid (array-ref (field out keys) i)]
                [sw (array-ref (field out swapped) i)])
            (unless (unsafe (ptr-null? swapped_p))
              (unsafe (ptr-write! (ptr-add swapped_p i) sw)))
            (when (and (>= kid 0) (< (zext u64 kid) m-t))
              (let-view ([eb (slice-at ts (zext u64 kid))])
                (let-view ([(es en) (optional-box-view eb)])
                  (when (> en 0)
                    (let-view ([e (slice-at es 0)])
                      (let ([ap (with-view ([ea e -> a]) (bridge-opt-expr-ptr ea))]
                            [bp (with-view ([eb2 e -> b]) (bridge-opt-expr-ptr eb2))])
                        (unless (unsafe (ptr-null? el_p))
                          (unsafe (ptr-write! (ptr-add el_p i) (NativeExprBinding (if sw bp ap)))))
                        (unless (unsafe (ptr-null? er_p))
                          (unsafe (ptr-write! (ptr-add er_p i) (NativeExprBinding (if sw ap bp)))))))))))))
        (when (or (> (field out residual) 0) (> (field out pushed) 0))
          (for-index ([i m-t])
            (when (< i nt)
              (let ([p (slice-ref facts i)])
                (when (>= (field p slot) 0)
                  (let ([sl (zext u64 (field p slot))]
                        [ep (let-view ([ti (slice-at ts i)]) (bridge-opt-expr-ptr ti))])
                    (if (>= (field p target) 0)
                        (when has-right
                          (unsafe (ptr-write! (ptr-add right_p sl) (NativeExprBinding ep))))
                        (unless (unsafe (ptr-null? res_p))
                          (unsafe (ptr-write! (ptr-add res_p sl) (NativeExprBinding ep)))))))))))))
    #t))

(export-c (mvcc_sx_join_index_bounds [lo : (Mut SqlIndexKey)] [hi : (Mut SqlIndexKey)]
                                     [v : (Ref SqlResultCell)]
                                     [left : u8] [right : u8] [coll : u8] [desc : bool]) -> bool
  (sql-se-join-index-bounds! lo hi v left right coll desc))

(export-c (mvcc_sx_find_join_index [ctx : (Ptr u8)] [outer : (Ptr u8)]
                                   [colls_p : (Ptr SqlCollations)] [indexes : (Ref SqlIndexes)]
                                   [srcs : (Ref (Slice SqlPlanSource nf))] [nf : u64]
                                   [tm : (Ref SqlTable)] [label : (Ref CString)]
                                   [not_indexed : bool]
                                   [idx_name_p : (Ptr u8)] [inl : u64]
                                   [el : (Ref SqlExpr)] [er : (Ref SqlExpr)]
                                   [right_first : bool] [cost : bool]
                                   [choice : (Mut SqlJoinLookup)]) -> i32
  (let ([def-c (sql-collations)]
        [emp-u (vec-new #:types (u8))]
        [forced (not (unsafe (ptr-null? idx_name_p)))])
    (let-view ([colls (raw-or-default-ref #:types (SqlCollations) colls_p def-c)]
               [(nm nl) (raw-or-empty-slice #:types (u8) idx_name_p inl emp-u)])
      (handle
        (sql-se-find-join-index! colls indexes srcs nf tm label not_indexed forced nm nl
                                 el er right_first cost choice)
        [(SourceOuterType child operand) (mvcc_plan_outer_type outer child operand)]
        [(ReadIndexSample im stats) (mvcc_index_sample ctx im stats)]))))

(export-c (mvcc_sx_equi_key_plan [colls_p : (Ptr SqlCollations)]
                                 [el : (Ref SqlExpr)] [lsc : (Ptr u8)]
                                 [er : (Ref SqlExpr)] [rsc : (Ptr u8)]
                                 [swapped : bool] [out : (Mut SeEquiKeyPlan)]) -> Unit
  (let ([def-c (sql-collations)]
        [has-l (not (unsafe (ptr-null? lsc)))]
        [has-r (not (unsafe (ptr-null? rsc)))])
    (let-view ([colls (raw-or-default-ref #:types (SqlCollations) colls_p def-c)])
      (var [sl : i32 0]) (var [sr : i32 0])
      (let ([al (sql-cmp-column-affinity
                  (handle (sql-expr-affinity el has-l)
                    [(ScopeColBind ch a c) (mvcc_scope_bind_col lsc ch a c)]))]
            [ar (sql-cmp-column-affinity
                  (handle (sql-expr-affinity er has-r)
                    [(ScopeColBind ch a c) (mvcc_scope_bind_col rsc ch a c)]))]
            [cl (handle (sql-expr-collation-strength colls el has-l sl)
                  [(ScopeColBind ch a c) (mvcc_scope_bind_col lsc ch a c)])]
            [cr (handle (sql-expr-collation-strength colls er has-r sr)
                  [(ScopeColBind ch a c) (mvcc_scope_bind_col rsc ch a c)])])
        (sql-se-compute-equi-key-plan! al ar cl sl cr sr swapped out)))))

(export-c (mvcc_sx_pipeline_prepare [udfs : (Ref (SqlFunctions NativeDefinition))]
                                    [tx_p : (Ptr TxState)] [outer : (Ptr u8)]
                                    [c : (Ref SqlCore)]
                                    [srcs : (Ref (Slice SqlPlanSource nf))] [nf : u64]
                                    [tids : (Ref (Slice i32 nf))]
                                    [steps : (Ref (Slice SqlJoinPlanStep nf))]
                                    [indexes : (Ref SqlIndexes)]
                                    [masks : (Ref (Slice u64 nf))]
                                    [preds_p : (Ptr (OptionalBox SqlExpr))]
                                    [initial : (Ref (Slice SqlJoinPredicate np))] [np : u64]
                                    [n_order_by : i32] [has_lim : bool] [has_off : bool]
                                    [early_stop : i32] [plan : (Mut SqlPipeline)]) -> bool
  (let ([emp-e (vec-new #:types ((OptionalBox SqlExpr)))]
        [tx-clean (if (unsafe (ptr-null? tx_p))
                      #t
                      (unsafe
                        (let ([ts (slice-from-raw-parts tx_p 1)])
                          (let-view ([tx (slice-at ts 0)])
                            (and (field tx read-only) (sql-stream-clean? tx))))))]
        [has-outer (not (unsafe (ptr-null? outer)))])
    (let-view ([(ps m-p) (raw-or-empty-slice #:types ((OptionalBox SqlExpr)) preds_p np emp-e)])
      (when (!= m-p np) (return #f))
      (handle
        (sql-se-pipeline-prepare! udfs tx-clean c srcs nf tids steps indexes masks
                                  ps initial np n_order_by has_lim has_off early_stop has-outer plan)
        [(ScopeColBind ch a co) (mvcc_scope_bind_col outer ch a co)]))))

(export-c (mvcc_sx_pipeline_remember [env : (Ptr u8)] [plan : (Mut SqlPipeline)]
                                     [tm : (Ref SqlTable)] [label : (Ref CString)]
                                     [im : (Ref SqlIndex)] [pred : (Ref SqlExpr)]
                                     [path : (Ref SqlBasePlan)]
                                     [n_first : i32] [cat_gen : u64] [seq : u64]) -> bool
  (handle
    (sql-se-pipeline-remember! plan tm label im pred path n_first cat_gen seq)
    [(SeIdxStats im2 st) (mvcc_ae_cb_index_stats env im2 st)]))

(export-c (mvcc_sx_pipeline_coerce_bounds [enums_p : (Ptr SqlEnums)] [tm_p : (Ptr SqlTable)]
                                          [col : i32] [left_aff : u8] [right_aff : u8]
                                          [coll : u8] [desc : bool]
                                          [v : (Ref SqlResultCell)]
                                          [lo : (Mut SqlIndexKey)] [hi : (Mut SqlIndexKey)]) -> i32
  (let ([def-e (sql-enums-new)]
        [has-tm (not (unsafe (ptr-null? tm_p)))])
    (let-view ([enums (raw-or-default-ref #:types (SqlEnums) enums_p def-e)])
      (if has-tm
          (unsafe
            (let ([ts (slice-from-raw-parts tm_p 1)])
              (let-view ([tm (slice-at ts 0)])
                (handle
                  (sql-se-pipeline-coerce-bounds! tm #t col left_aff right_aff coll desc v lo hi)
                  [(RichEnumLookup tid lbl ln) (sql-enums-rich-lookup enums tid lbl ln)]
                  [(RichEnumFindByName nm nl) (sql-enums-rich-find-by-name enums nm nl)]
                  [(RichEnumGetInfo tid idx ob) (sql-enums-rich-get-info enums tid idx ob)]))))
          (if (sql-se-join-index-bounds! lo hi v left_aff right_aff coll desc) 1 -1)))))

(export-c (mvcc_sx_exists_semijoin_check [udfs : (Ref (SqlFunctions NativeDefinition))]
                                         [c : (Ref SqlCore)] [n_order_by : i32]
                                         [has_lim : bool] [has_off : bool] [early_stop : i32]
                                         [out : (Mut SeExistsCheckOut)]) -> bool
  (sql-se-exists-semijoin-check! udfs c n_order_by has_lim has_off early_stop out))

(export-c (mvcc_sx_direct_single_eligible [udfs : (Ref (SqlFunctions NativeDefinition))]
                                          [c : (Ref SqlCore)] [n_order_by : i32]
                                          [has_lim : bool] [has_off : bool] [early_stop : i32]
                                          [single_db_bound : bool] [has_temp_or_att : bool]) -> bool
  (sql-se-direct-single-eligible? udfs c n_order_by has_lim has_off early_stop
                                  single_db_bound has_temp_or_att))

(export-c (mvcc_sx_scalar_index_probe [env : (Ptr u8)] [outer : (Ptr u8)] [sc : (Ptr u8)]
                                      [cache : (Mut (SqlExecCache NativeExprBinding))]
                                      [colls_p : (Ptr SqlCollations)]
                                      [tm : (Ref SqlTable)] [label : (Ref CString)]
                                      [pred : (Ref SqlExpr)]
                                      [pred_key : u64] [tm_key : u64] [a_key : u64] [b_key : u64]
                                      [direct_cols : (Ref (Slice i32 ni))] [ni : u64]
                                      [pkr : (Mut PkRange)]
                                      [out_build_side : (Mut i32)]
                                      [out_interrupted : (Mut bool)]) -> i32
  (let ([def-c (sql-collations)])
    (let-view ([colls (raw-or-default-ref #:types (SqlCollations) colls_p def-c)])
      (handle
        (sql-se-scalar-index-probe! cache colls tm label pred pred_key tm_key a_key b_key
                                    direct_cols ni pkr out_build_side out_interrupted)
        [(PlanHoisted child) (mvcc_plan_hoisted env child)]
        [(PlanOuter child) (mvcc_plan_visible outer child)]
        [(ScopeColBind ch a c) (mvcc_scope_bind_col sc ch a c)]
        [(SeEvalExpr e out-v) (bridge-eval-outer-expr env sc e out-v)]
        [(SeCheckInterrupt) (mvcc_ic_check_interrupt env)]))))

(export-c (mvcc_sx_base_probe_est [path : (Ref SqlBasePlan)]
                                  [out_empty : (Mut bool)] [out_point : (Mut bool)]) -> i64
  (sql-se-base-probe-est! path out_empty out_point))

(export-c (mvcc_sx_read_base_err [env : (Ptr u8)] [failed : i32]) -> Unit
  (handle
    (sql-se-read-base-err-msg failed)
    [(SeReadError code msg n) (mvcc_ae_cb_set_error env code (ddl-slice-ptr msg n) n)]))

;; ============================================================================
;; Wave 7 Step 4: Control-Plane Helpers, Decoders & Index Population
;; (`sqlite/sql-control-plane.rkt`)
;; ============================================================================

(define-fn (cp-bridge-lookup-col! [tx-p : (Ptr TxState)] [eng : (Ref DbEngine)]
                                  [spec : SqlColumn] [rowid : i64]
                                  [out : (Mut SqlAggResult)]) -> i32
  (if (not (unsafe (ptr-null? tx-p)))
      (unsafe
        (let ([ts (slice-from-raw-parts tx-p 1)])
          (let-view #:mut ([tx (slice-at ts 0)])
            (sql-tx-column! tx spec rowid out))))
      (sql-engine-column! eng spec rowid out)))

(define-fn (cp-bridge-lookup-kcol! [tx_p : (Ptr TxState)] [eng : (Ref DbEngine)]
                                   [spec : SqlColumn] [tid : u32]
                                   [pk : (Ref (Slice u8 n))] [n : u64]
                                   [out : (Mut SqlAggResult)]) -> i32
  (if (not (unsafe (ptr-null? tx_p)))
      (unsafe
        (let ([ts (slice-from-raw-parts tx_p 1)])
          (let-view #:mut ([tx (slice-at ts 0)])
            (let ([cid (tx-table-clustered-idx tx tid)])
              (if (< cid 0) -1 (sql-tx-kcolumn! tx spec (zext u32 cid) pk n out))))))
      (let ([cid (db-engine-table-clustered-idx eng tid)])
        (if (< cid 0) -1 (sql-engine-kcolumn! eng spec (zext u32 cid) pk n out)))))

(define-fn (cp-bridge-lookup-kcol-nonobj! [eng : (Ref DbEngine)]
                                          [spec : SqlColumn] [cid : i32]
                                          [pk : (Ref (Slice u8 n))] [n : u64]
                                          [out : (Mut SqlAggResult)]) -> i32
  (if (< cid 0) -1 (sql-engine-kcolumn-nonobj! eng spec (zext u32 cid) pk n out)))

(export-c (mvcc_cp_apply_column_affinity [v : (Ref SqlResultCell)] [aff : u8]
                                         [out : (Mut SqlResultCell)]) -> Unit
  (mut-set! out (sql-cp-apply-column-affinity v aff)))

(export-c (mvcc_cp_stage_non_btree_index [eng : (Ref DbEngine)] [tx : (Mut TxState)]
                                         [tid : u32] [tm : (Ref SqlTable)]
                                         [im : (Mut SqlIndex)]) -> i32
  (sql-cp-stage-non-btree-index! eng tx tid tm im))

(export-c (mvcc_cp_fetch_col_by_rowid [tx_p : (Ptr TxState)] [eng : (Ref DbEngine)]
                                      [tm : (Ref SqlTable)] [tid : u32]
                                      [rowid : i64] [ci : i32]
                                      [out_val : (Mut SqlResultCell)]) -> i32
  (handle
    (sql-cp-fetch-col-by-rowid! tm tid rowid ci out_val)
    [(CpLookupColumn spec rid out) (cp-bridge-lookup-col! tx_p eng spec rid out)]))

(export-c (mvcc_cp_decode_idx_key [tx_p : (Ptr TxState)] [eng : (Ref DbEngine)]
                                  [enums : (Ref SqlEnums)] [tm : (Ref SqlTable)] [tid : u32]
                                  [im : (Ref SqlIndex)] [rowid : i64]
                                  [kptr : (Ref (Slice u8 klen))] [klen : u64]
                                  [col_mask : u64] [borrow_slices : bool]
                                  [out : (Mut (Slice SqlResultCell nc))] [nc : u64]
                                  [bcells : (Mut (Slice BvCell 64))]
                                  [out_bmask : (Mut u64)]
                                  [out_any_owned : (Mut bool)]
                                  [out_row_lookup : (Mut bool)]) -> i32
  (handle
    (sql-cp-decode-idx-key! enums tm tid im rowid kptr klen col_mask borrow_slices
                            out nc bcells 64 out_bmask out_any_owned out_row_lookup)
    [(CpLookupColumn spec rid out-r) (cp-bridge-lookup-col! tx_p eng spec rid out-r)]
    [(CpLookupKColumn spec ktid pk n out-r) (cp-bridge-lookup-kcol! tx_p eng spec ktid pk n out-r)]))

(export-c (mvcc_cp_indexes_has_non_btree [idxs : (Ref SqlIndexes)]) -> bool
  (sql-cp-indexes-has-non-btree? idxs))

(export-c (mvcc_cp_prepare_index_bound [ctx : (Ptr u8)] [env : (Ptr u8)] [outer : (Ptr u8)]
                                       [p : (Ref SqlPredicates)] [enums : (Ref SqlEnums)]
                                       [tm : (Ref SqlTable)] [ci : i32] [idx_coll : u8]
                                       [bound_expr : (Ref SqlExpr)] [col_is_lhs : bool]
                                       [out_val : (Mut SqlResultCell)]) -> i32
  (handle
    (sql-cp-prepare-index-bound! p enums tm ci idx_coll bound_expr col_is_lhs out_val)
    [(PlanHoisted child) (mvcc_index_hoisted ctx child)]
    [(SourceOuterType child operand) (mvcc_index_outer ctx child operand)]
    [(CpEvalBoundExpr e _raw ov)
     (if (bridge-eval-outer-expr env outer e ov) 0 1)]))

(export-c (mvcc_cp_bound_value [env : (Ptr u8)] [outer : (Ptr u8)]
                               [enums : (Ref SqlEnums)] [tm_p : (Ptr SqlTable)]
                               [e : (Ref SqlExpr)] [aff : u8] [slab : (Mut Bytes)]
                               [out : (Mut BvCell)]) -> i32
  (let ([emp-tm (empty-sql-table)]
        [has-tm (not (unsafe (ptr-null? tm_p)))])
    (let-view ([tm (raw-or-default-ref #:types (SqlTable) tm_p emp-tm)])
      (handle
        (sql-cp-bound-value! enums has-tm tm e aff slab out)
        [(CpEvalBoundExpr ex _raw ov)
         (if (bridge-eval-outer-expr env outer ex ov) 0 1)]))))

(export-c (mvcc_cp_init_limits [limits : (Mut (Slice i32 n))] [n : u64] [max_len : i32]) -> Unit
  (sql-cp-init-limits! limits n max_len))

(export-c (mvcc_cp_set_limit [limits : (Mut (Slice i32 n))] [n : u64]
                             [id : i32] [new_val : i32] [max_len : i32]) -> i32
  (sql-cp-set-limit! limits n id new_val max_len))

(export-c (mvcc_cp_busy_delay_ms [count : i32] [timeout_ms : i32]) -> i32
  (sql-cp-busy-delay-ms count timeout_ms))

(export-c (mvcc_cp_clamp_commit_policy [linger_ms : u32] [flush_ms : u32] [max_commits : u32]
                                       [out_linger : (Mut u32)] [out_flush : (Mut u32)]
                                       [out_max : (Mut u32)]) -> Unit
  (sql-cp-clamp-commit-policy! linger_ms flush_ms max_commits out_linger out_flush out_max))

(export-c (mvcc_cp_clamp_sync_policy [sync_ms : u32] [max_stale_ms : u32]
                                     [out_sync : (Mut u32)] [out_stale : (Mut u64)]) -> Unit
  (sql-cp-clamp-sync-policy! sync_ms max_stale_ms out_sync out_stale))

(export-c (mvcc_cp_txn_state [tx_p : (Ptr TxState)]) -> i32
  (if (unsafe (ptr-null? tx_p))
      0
      (unsafe
        (let ([ts (slice-from-raw-parts tx_p 1)])
          (let-view ([tx (slice-at ts 0)])
            (sql-cp-txn-state tx))))))

(export-c (mvcc_cp_table_col_meta [tm : (Ref SqlTable)]
                                  [col_name : (Ref (Slice u8 cn))] [cn : u64]
                                  [out_nn : (Mut i32)] [out_pk : (Mut i32)]
                                  [out_ai : (Mut i32)] [out_coll : (Mut u8)]) -> i32
  (sql-cp-table-col-meta! tm col_name cn out_nn out_pk out_ai out_coll))

(export-c (mvcc_cp_non_btree_insert [tx : (Mut TxState)] [idxs : (Ref SqlIndexes)]
                                    [view : (Ref SqlWriteView)]) -> i32
  (sql-cp-non-btree-insert! tx idxs view))

(export-c (mvcc_cp_non_btree_delete_view [tx : (Mut TxState)] [idxs : (Ref SqlIndexes)]
                                         [view : (Ref SqlWriteView)]) -> i32
  (sql-cp-non-btree-delete-view! tx idxs view))

(export-c (mvcc_cp_non_btree_delete_cells [tx : (Mut TxState)] [idxs : (Ref SqlIndexes)]
                                          [row : (Ref (Slice SqlResultCell nc))] [nc : u64]
                                          [rid : i64]) -> i32
  (sql-cp-non-btree-delete-cells! tx idxs row nc rid))

(import-c (mvcc_cp_cb_flush_op [sdb : (Ptr u8)] [holds_lane : bool] [op : i32] [arg : u64]) -> u64)
(import-c (mvcc_cp_cb_req_reset [head : (Ptr u8)] [status : i32]) -> Unit)
(import-c (mvcc_cp_cb_req_next [cur : (Ptr u8)] [out_tx : (Mut (Ptr TxState))]) -> (Ptr u8))
(import-c (mvcc_cp_cb_req_set_status [cur : (Ptr u8)] [status : i32]) -> Unit)
(import-c (mvcc_cp_cb_commit_side [sdb : (Ptr u8)] [op : i32] [arg : u64]) -> i32)
(import-c (mvcc_repl_cb_admin_op [ctx : (Ptr u8)] [op : i32] [flag : bool]
                                 [out_b : (Mut bool)] [out_b2 : (Mut bool)]) -> i32)

(export-c (mvcc_cp_flush_object [sdb : (Ptr u8)] [eng : (Ref DbEngine)]
                                [drain_all : bool] [holds_lane : bool]
                                [out_any : (Mut bool)]) -> i32
  (handle
    (sql-cp-flush-object! eng drain_all holds_lane out_any)
    [(CpFlushOp op arg) (mvcc_cp_cb_flush_op sdb holds_lane op arg)]))

(define-fn (cp-bridge-apply-batch! [eng : (Ref DbEngine)] [head : (Ptr u8)]
                                   [batch : (Mut CommitBatch)] [is-deferred : bool]) -> u64
  (var [dirty-added : u64 0])
  (var [cur : (Ptr u8) head])
  (loop ()
    (when (not (unsafe (ptr-null? cur)))
      (var [tx-p : (Ptr TxState) (unsafe (null-ptr TxState))])
      (let ([nxt (mvcc_cp_cb_req_next cur tx-p)])
        (when (not (unsafe (ptr-null? tx-p)))
          (unsafe
            (let ([ts (slice-from-raw-parts tx-p 1)])
              (let-view ([tx (slice-at ts 0)])
                (let* ([arc (db-batch-try-apply-status! eng batch tx)]
                       [st : i32 (cond [(= arc 0) 0] [(= arc 3) 11] [(= arc 2) 266] [else 517])])
                  (mvcc_cp_cb_req_set_status cur st)
                  (when (and is-deferred (= arc 0)
                             (or (> (tx-write-count tx) 0)
                                 (> (tx-idx-write-count tx) 0)
                                 (> (tx-trunc-count tx) 0)))
                    (set! dirty-added (+ dirty-added 1))))))))
        (set! cur nxt)
        (recur))))
  dirty-added)

(define-fn (cp-bridge-single-cow! [eng : (Ref DbEngine)] [head : (Ptr u8)]
                                  [out-ver : (Mut u64)]) -> i32
  (var [tx-p : (Ptr TxState) (unsafe (null-ptr TxState))])
  (ignore (mvcc_cp_cb_req_next head tx-p))
  (if (unsafe (ptr-null? tx-p))
      -1
      (unsafe
        (let ([ts (slice-from-raw-parts tx-p 1)])
          (let-view ([tx (slice-at ts 0)])
            (var [crc : i32 0])
            (handle
              (let ([nv (db-engine-commit-cow eng tx)])
                (mut-set! out-ver nv))
              [(Conflict) (set! crc 1)]
              [(DiskIO) (set! crc -1)])
            (mvcc_cp_cb_req_set_status head (if (= crc 1) 517 0))
            crc)))))

(export-c (mvcc_cp_object_commit_batch [sdb : (Ptr u8)] [head : (Ptr u8)] [eng : (Ref DbEngine)]
                                       [flush_ms : u64] [out_ver : (Mut u64)]
                                       [out_io_err : (Mut i32)]) -> Unit
  (handle
    (sql-cp-object-commit-batch! eng flush_ms out_ver out_io_err)
    [(CpBatchOp e op batch arg _ov)
     (if (= op 0)
         (begin (mvcc_cp_cb_req_reset head arg) 0)
         (cp-bridge-apply-batch! e head batch (= arg 1)))]
    [(CpCommitSideOp _e op arg _ov) (mvcc_cp_cb_commit_side sdb op arg)]))

(export-c (mvcc_cp_local_commit_batch [sdb : (Ptr u8)] [head : (Ptr u8)] [eng : (Mut DbEngine)]
                                      [is_cow : bool] [single_tx : bool]
                                      [out_ver : (Mut u64)] [out_io_err : (Mut i32)]) -> Unit
  (handle
    (sql-cp-local-commit-batch! eng is_cow single_tx out_ver out_io_err)
    [(CpBatchOp e op batch arg _ov)
     (if (= op 0)
         (begin (mvcc_cp_cb_req_reset head arg) 0)
         (cp-bridge-apply-batch! e head batch (= arg 1)))]
    [(CpCommitSideOp e op arg ov)
     (if (= op 5)
         (cp-bridge-single-cow! e head ov)
         (mvcc_cp_cb_commit_side sdb op arg))]))

(export-c (mvcc_cp_checkpoint_cow [eng : (Ref DbEngine)] [written_base : u64]
                                  [out_written : (Mut u64)] [out_delta : (Mut u64)]) -> i32
  (sql-cp-checkpoint-cow! eng written_base out_written out_delta))

(export-c (mvcc_repl_validate_parsed_ddl [kind : u8] [st : (Mut SqlStatement)]) -> bool
  (sql-repl-validate-parsed-ddl! kind st))

(export-c (mvcc_repl_build_synthetic_ddl [kind : u8]
                                         [sql : (Ref (Slice u8 sl))] [sl : u64]
                                         [arg1 : (Ref (Slice u8 a1l))] [a1l : u64]
                                         [arg2 : (Ref (Slice u8 a2l))] [a2l : u64]
                                         [out : (Mut (OptionalBox SqlStatement))]) -> bool
  (var [st : SqlStatement
           (SqlStatement
             (vec-into-boxed-slice (vec-new #:types (CString)))
             (vec-into-boxed-slice (vec-new #:types (CString)))
             (vec-into-boxed-slice (vec-new #:types ((BoxedSlice (OptionalBox SqlExpr)))))
             (vec-into-boxed-slice (vec-new #:types (SqlUpsert)))
             (vec-into-boxed-slice (vec-new #:types (CString)))
             (vec-into-boxed-slice (vec-new #:types ((OptionalBox SqlExpr))))
             (vec-into-boxed-slice (vec-new #:types (SqlItem)))
             0 (cstring-null) (box-empty #:types (SqlSelect))
             (cstring-null) #f (cstring-null) (cstring-null) (cstring-null)
             (box-empty #:types (SqlExpr)) (cstring-null)
             #f #f #f #f #f #f
             0 (box-empty #:types (SqlExpr))
             (cstring-null) (cstring-null) (cstring-null) 0 #f
             (box-empty #:types (SqlSelect)) (box-empty #:types (SqlExpr))
             (box-empty #:types (SqlSelect)) #f
             (cstring-null) (cstring-null) (cstring-null)
             (box-empty #:types (SqlStatement)) #f #f 0)])
  (let ([ok (sql-repl-build-synthetic-ddl! kind sql sl arg1 a1l arg2 a2l st)])
    (if ok
        (begin (mut-set! out (box-present st)) #t)
        (begin (mut-set! out (box-empty #:types (SqlStatement))) #f))))

(export-c (mvcc_repl_run_admin_tx [ctx : (Ptr u8)] [out_published : (Mut bool)]) -> i32
  (handle
    (sql-repl-run-admin-tx! out_published)
    [(ReplAdminOp op flag ob1 ob2) (mvcc_repl_cb_admin_op ctx op flag ob1 ob2)]))

;; ============================================================================
;; Wave 8 Step 1: Pure-Bedrock Scan Executors (`sqlite/sql-exec-scans.rkt`)
;; ============================================================================

(import-c (mvcc_xs_eval_expr [env : (Ptr u8)] [outer : (Ptr u8)]
                             [cols : (Ptr u8)] [col_off : i32] [ncols : i32]
                             [e : (Ref SqlExpr)] [rowid : i64] [has_rowid : bool]
                             [row : (Ptr SqlResultCell)] [scope_id : u64] [raw : bool]
                             [out : (Mut SqlResultCell)]) -> bool)
(import-c (mvcc_xs_eval_where [env : (Ptr u8)] [outer : (Ptr u8)]
                              [cols : (Ptr u8)] [col_off : i32] [ncols : i32]
                              [e : (Ref SqlExpr)] [rowid : i64] [has_rowid : bool]
                              [row : (Ptr SqlResultCell)] [scope_id : u64]) -> i32)
(import-c (mvcc_xs_cmp_expr_aff [outer : (Ptr u8)]
                                [cols : (Ptr u8)] [col_off : i32] [ncols : i32]
                                [a : (Ref SqlResultCell)] [ea : (Ref SqlExpr)]
                                [b : (Ref SqlResultCell)] [eb : (Ref SqlExpr)]
                                [row : (Ptr SqlResultCell)] [scope_id : u64]) -> i32)
(import-c (mvcc_xs_mark_idx_row_lookup [env : (Ptr u8)]) -> Unit)
(import-c (mvcc_xs_bound_leaf [env : (Ptr u8)] [outer : (Ptr u8)]
                              [cols : (Ptr u8)] [col_off : i32] [ncols : i32]
                              [e : (Ref SqlExpr)] [rowid : i64] [has_rowid : bool]
                              [row : (Ptr SqlResultCell)] [scope_id : u64]
                              [out : (Mut SqlResultCell)]) -> bool)

(define-fn (xs-row-ptr [row : (Ref (Slice SqlResultCell n))] [n : u64]) -> (Ptr SqlResultCell)
  (if (> n 0) (unsafe (slice-as-ptr row)) (unsafe (null-ptr SqlResultCell))))

(define-fn (xs-bridge-get-point! [tx-p : (Ptr TxState)] [eng : (Ref DbEngine)]
                                 [tid : u32] [key : i64] [out : (Mut Bytes)]) -> i32
  (if (unsafe (ptr-null? tx-p))
      (begin
        (var [res : i32 0])
        (handle
          (set! res
            (if (handle (db-engine-get-span-fast eng tid key)
                  [(EmitValSpan data off len)
                   (bytes-clear! out)
                   (let-view ([(ds dn) (bytes-slice data)])
                     (when (and (<= off dn) (<= len (- dn off)))
                       (let-view ([sub (sub-slice ds off len)])
                         (bytes-append-slice! out sub len))))])
                1 0))
          [(TableNotFound) (set! res -1)])
        res)
      (unsafe
        (let ([ts (slice-from-raw-parts tx-p 1)])
          (let-view #:mut ([tx (slice-at ts 0)])
            (var [res : i32 0])
            (handle
              (set! res
                (if (handle (tx-get-span tx tid key)
                      [(EmitValSpan data off len)
                       (bytes-clear! out)
                       (let-view ([(ds dn) (bytes-slice data)])
                         (when (and (<= off dn) (<= len (- dn off)))
                           (let-view ([sub (sub-slice ds off len)])
                             (bytes-append-slice! out sub len))))])
                    1 0))
              [(TableNotFound) (set! res -1)])
            res)))))

(define-fn (xs-bridge-idx-collect! [tx-p : (Ptr TxState)] [eng : (Ref DbEngine)]
                                   [iid : u32] [tid : u32] [has-rowid : bool] [cid : i32]
                                   [lo : (Ref Bytes)] [hi : (Ref Bytes)]
                                   [keys : (Mut (Vec i64))] [vals : (Mut (Vec Bytes))]) -> i32
  (if (unsafe (ptr-null? tx-p))
      (begin
        (var [ok : bool #t])
        (if (not has-rowid)
            (if (< cid 0)
                (set! ok #f)
                (let ([cid-u (zext u32 cid)])
                  (handle
                    (if (= iid cid-u)
                        (handle
                          (db-engine-idx-scan-kv-span-obj eng cid-u lo hi)
                          [(KEmitKvSpan _kb _ko _kl buf off len)
                           (let ([copy (bytes-empty)])
                             (let-view ([(bs bn) (bytes-slice buf)])
                               (when (and (<= off bn) (<= len (- bn off)))
                                 (let-view ([sub (sub-slice bs off len)])
                                   (bytes-append-slice! copy sub len))))
                             (vec-push! keys 0)
                             (vec-push! vals copy))])
                        (handle
                          (db-engine-idx-scan-clustered-rows-span-obj eng iid cid-u lo hi)
                          [(KEmitKvSpan _kb _ko _kl buf off len)
                           (let ([copy (bytes-empty)])
                             (let-view ([(bs bn) (bytes-slice buf)])
                               (when (and (<= off bn) (<= len (- bn off)))
                                 (let-view ([sub (sub-slice bs off len)])
                                   (bytes-append-slice! copy sub len))))
                             (vec-push! keys 0)
                             (vec-push! vals copy))]))
                    [(TableNotFound) (set! ok #f)])))
            (handle
              (handle
                (db-engine-idx-scan-rows-span-obj eng iid tid lo hi)
                [(EmitKvSpan k buf off len)
                 (let ([copy (bytes-empty)])
                   (let-view ([(bs bn) (bytes-slice buf)])
                     (when (and (<= off bn) (<= len (- bn off)))
                       (let-view ([sub (sub-slice bs off len)])
                         (bytes-append-slice! copy sub len))))
                   (vec-push! keys k)
                   (vec-push! vals copy))])
              [(TableNotFound) (set! ok #f)]))
        (if ok 0 -1))
      (unsafe
        (let ([ts (slice-from-raw-parts tx-p 1)])
          (let-view #:mut ([tx (slice-at ts 0)])
            (var [ok : bool #t])
            (if (not has-rowid)
                (if (< cid 0)
                    (set! ok #f)
                    (let ([cid-u (zext u32 cid)])
                      (handle
                        (if (= iid cid-u)
                            (handle
                              (tx-idx-scan-kv-span tx cid-u lo hi)
                              [(KEmitKvSpan _kb _ko _kl buf off len)
                               (let ([copy (bytes-empty)])
                                 (let-view ([(bs bn) (bytes-slice buf)])
                                   (when (and (<= off bn) (<= len (- bn off)))
                                     (let-view ([sub (sub-slice bs off len)])
                                       (bytes-append-slice! copy sub len))))
                                 (vec-push! keys 0)
                                 (vec-push! vals copy))])
                            (handle
                              (tx-idx-scan-clustered-rows-span tx iid cid-u lo hi)
                              [(KEmitKvSpan _kb _ko _kl buf off len)
                               (let ([copy (bytes-empty)])
                                 (let-view ([(bs bn) (bytes-slice buf)])
                                   (when (and (<= off bn) (<= len (- bn off)))
                                     (let-view ([sub (sub-slice bs off len)])
                                       (bytes-append-slice! copy sub len))))
                                 (vec-push! keys 0)
                                 (vec-push! vals copy))]))
                        [(TableNotFound) (set! ok #f)])))
                (handle
                  (handle
                    (tx-idx-scan-rows-span tx iid tid lo hi #f)
                    [(EmitKvSpan k buf off len)
                     (let ([copy (bytes-empty)])
                       (let-view ([(bs bn) (bytes-slice buf)])
                         (when (and (<= off bn) (<= len (- bn off)))
                           (let-view ([sub (sub-slice bs off len)])
                             (bytes-append-slice! copy sub len))))
                       (vec-push! keys k)
                       (vec-push! vals copy))])
                  [(TableNotFound) (set! ok #f)]))
            (if ok 0 -1))))))

(define-fn (xs-bridge-init-pipe-steps! [tx-p : (Ptr TxState)] [eng : (Ref DbEngine)]
                                       [tables-p : (Ptr (Ptr SqlTable))] [plan : (Ref SqlPipeline)]
                                       [step-hr : (Mut (Slice bool 16))]
                                       [step-cids : (Mut (Slice i32 16))]) -> Unit
  (let ([n-steps (min (if (> (field plan count) 0) (zext u64 (field plan count)) 0) 16)])
    (when (and (> n-steps 0) (not (unsafe (ptr-null? tables-p))))
      (for-index ([i n-steps])
        (let ([wor : bool
               (unsafe
                 (let* ([tps (slice-from-raw-parts tables-p n-steps)]
                        [tp (slice-ref tps i)])
                   (if (ptr-null? tp)
                       #f
                       (let ([ts (slice-from-raw-parts tp 1)])
                         (let-view ([tm (slice-at ts 0)])
                           (!= (field (field tm layout) without-rowid) 0))))))])
          (slice-set! step-hr i (not wor))
          (when wor
            (let* ([st (with-view ([sts plan -> steps]) (array-ref sts i))]
                   [tid (trunc u32 (field st table-id))]
                   [cid (if (unsafe (ptr-null? tx-p))
                            (db-engine-table-clustered-idx eng tid)
                            (unsafe
                              (let ([ts (slice-from-raw-parts tx-p 1)])
                                (let-view #:mut ([tx (slice-at ts 0)])
                                  (tx-table-clustered-idx tx tid)))))])
              (slice-set! step-cids i cid))))))))

(define-fn (xs-bridge-pipe-decode-step! [tables-p : (Ptr (Ptr SqlTable))] [n-steps : u64]
                                        [sk : i32] [key : i64]
                                        [raw : (Ref (Slice u8 rlen))] [rlen : u64]
                                        [mask : u64]
                                        [out : (Mut (Slice SqlResultCell w))] [w : u64]) -> bool
  (when (or (< sk 0) (>= (zext u64 sk) n-steps) (unsafe (ptr-null? tables-p))) (return #f))
  (unsafe
    (let* ([tps (slice-from-raw-parts tables-p n-steps)]
           [tp (slice-ref tps (zext u64 sk))])
      (if (ptr-null? tp)
          #f
          (let ([ts (slice-from-raw-parts tp 1)])
            (let-view ([tm (slice-at ts 0)])
              (xs-decode-table-row-into! tm key raw rlen mask out w)))))))

(define-fn (xs-bridge-pipe-coerce-bounds! [enums-p : (Ptr SqlEnums)]
                                          [tables-p : (Ptr (Ptr SqlTable))] [n-steps : u64]
                                          [sk : i32] [col : i32]
                                          [laff : u8] [raff : u8] [coll : u8] [desc : bool]
                                          [v : (Ref SqlResultCell)]
                                          [lo : (Mut SqlIndexKey)] [hi : (Mut SqlIndexKey)]) -> i32
  (let ([def-e (sql-enums-new)]
        [tp (if (or (< sk 0) (>= (zext u64 sk) n-steps) (unsafe (ptr-null? tables-p)))
                (unsafe (null-ptr SqlTable))
                (unsafe
                  (let ([tps (slice-from-raw-parts tables-p n-steps)])
                    (slice-ref tps (zext u64 sk)))))])
    (let-view ([enums (raw-or-default-ref #:types (SqlEnums) enums-p def-e)])
      (if (unsafe (ptr-null? tp))
          (if (sql-se-join-index-bounds! lo hi v laff raff coll desc) 1 -1)
          (unsafe
            (let ([ts (slice-from-raw-parts tp 1)])
              (let-view ([tm (slice-at ts 0)])
                (handle
                  (sql-se-pipeline-coerce-bounds! tm #t col laff raff coll desc v lo hi)
                  [(RichEnumLookup tid lbl ln) (sql-enums-rich-lookup enums tid lbl ln)]
                  [(RichEnumFindByName nm nl) (sql-enums-rich-find-by-name enums nm nl)]
                  [(RichEnumGetInfo tid idx ob) (sql-enums-rich-get-info enums tid idx ob)]))))))))

(define-view (raw-or-default-mut #:forall (T) [p : (Ptr T)] [def : (Mut T)]) -> ([x : (Mut T)])
  (if (unsafe (ptr-null? p))
      (yield def)
      (unsafe
        (let ([s (slice-from-raw-parts p 1)])
          (let-view #:mut ([v (slice-at s 0)])
            (yield v))))))

(export-c (mvcc_xs_exec_ordered_scan [env : (Ptr u8)] [outer : (Ptr u8)] [cols_p : (Ptr u8)]
                                     [eng : (Ref DbEngine)] [tx_p : (Ptr TxState)]
                                     [enums_p : (Ptr SqlEnums)] [tm : (Ref SqlTable)] [tid : u32]
                                     [im_p : (Ptr SqlIndex)] [iid : u32]
                                     [path : (Ref SqlOrderedPlan)]
                                     [low : (Ref SqlIndexKey)] [high : (Ref SqlIndexKey)]
                                     [projs_p : (Ptr SqlProjected)] [direct_p : (Ptr i32)] [np : u64]
                                     [scope_id : u64] [out : (Mut SqlResultRows)]) -> i32
  (let ([def-e (sql-enums-new)]
        [def-im (sql-index-empty)]
        [emp-pr (vec-new #:types (SqlProjected))]
        [emp-dc (vec-new #:types (i32))]
        [has-im (not (unsafe (ptr-null? im_p)))])
    (let-view ([enums (raw-or-default-ref #:types (SqlEnums) enums_p def-e)]
               [im (raw-or-default-ref #:types (SqlIndex) im_p def-im)]
               [(prs npr) (raw-or-empty-slice #:types (SqlProjected) projs_p np emp-pr)]
               [(dcs ndc) (raw-or-empty-slice #:types (i32) direct_p np emp-dc)])
      (when (or (!= npr np) (!= ndc np)) (return 1))
      (let ([has-tx (not (unsafe (ptr-null? tx_p)))]
            [cid-nonobj (if (and (unsafe (ptr-null? tx_p)) (!= (field (field tm layout) without-rowid) 0))
                            (db-engine-table-clustered-idx eng tid) -1)])
      (handle
        (cond
          [has-tx
           (handle
             (unsafe
               (let ([ts (slice-from-raw-parts tx_p 1)])
                 (let-view #:mut ([tx (slice-at ts 0)])
                   (sql-exec-ordered-scan-tx! tx enums tm tid im has-im iid path low high prs dcs np scope_id out))))
             [(CpLookupColumn spec rid ov) (cp-bridge-lookup-col! tx_p eng spec rid ov)]
             [(CpLookupKColumn spec ktid pk n ov) (cp-bridge-lookup-kcol! tx_p eng spec ktid pk n ov)])]
          [(db-engine-is-object? eng)
           (handle
             (sql-exec-ordered-scan-obj! eng enums tm tid im has-im iid path low high prs dcs np scope_id out)
             [(CpLookupColumn spec rid ov) (sql-engine-column! eng spec rid ov)]
             [(CpLookupKColumn spec _ktid pk n ov)
              (if (< cid-nonobj 0) -1 (sql-engine-kcolumn! eng spec (zext u32 cid-nonobj) pk n ov))])]
          [else
           (handle
             (sql-exec-ordered-scan! eng enums tm tid im has-im iid path low high prs dcs np scope_id out)
             [(CpLookupColumn spec rid ov) (sql-engine-column-nonobj! eng spec rid ov)]
             [(CpLookupKColumn spec _ktid pk n ov) (cp-bridge-lookup-kcol-nonobj! eng spec cid-nonobj pk n ov)])])
        [(XsMarkIdxRowLookup) (mvcc_xs_mark_idx_row_lookup env)]
        [(XsEvalExpr co nc e rid hr row nr sid raw ov)
         (mvcc_xs_eval_expr env outer cols_p co nc e rid hr (xs-row-ptr row nr) sid raw ov)]
        [(XsCheckInterrupt) (mvcc_ic_check_interrupt env)]
        [(XsSetError code msg n) (mvcc_ae_cb_set_error env code (ddl-slice-ptr msg n) n)])))))

(export-c (mvcc_xs_exec_direct_scan [env : (Ptr u8)] [outer : (Ptr u8)]
                                    [cols_p : (Ptr u8)] [probe_sc : (Ptr u8)]
                                    [eng : (Ref DbEngine)] [tx_p : (Ptr TxState)]
                                    [enums_p : (Ptr SqlEnums)] [colls_p : (Ptr SqlCollations)]
                                    [tm : (Ref SqlTable)] [tid : u32] [label : (Ref CString)]
                                    [im_p : (Ptr SqlIndex)] [path : (Mut SqlBasePlan)]
                                    [cache_p : (Ptr (SqlExecCache NativeExprBinding))]
                                    [allow_scalar_idx : bool]
                                    [tm_key : u64] [pred_key : u64] [a_key : u64] [b_key : u64]
                                    [preds_p : (Ptr (OptionalBox SqlExpr))] [np : u64]
                                    [ids_p : (Ptr i32)] [n_res : u64]
                                    [items_p : (Ptr SqlItem)] [direct_p : (Ptr i32)] [ni : u64]
                                    [proj_mask : u64] [init_sid : u64] [row_limit : u64]
                                    [out : (Mut SqlResultRows)]) -> i32
  (let ([def-e (sql-enums-new)]
        [def-c (sql-collations)]
        [def-im (sql-index-empty)]
        [def-ca (sql-exec-cache-new #:types (NativeExprBinding))]
        [emp-pr (vec-new #:types ((OptionalBox SqlExpr)))]
        [emp-id (vec-new #:types (i32))]
        [emp-it (vec-new #:types (SqlItem))]
        [emp-dc (vec-new #:types (i32))]
        [has-im (not (unsafe (ptr-null? im_p)))]
        [has-ca (not (unsafe (ptr-null? cache_p)))])
    (let-view ([enums (raw-or-default-ref #:types (SqlEnums) enums_p def-e)]
               [colls (raw-or-default-ref #:types (SqlCollations) colls_p def-c)]
               [im (raw-or-default-ref #:types (SqlIndex) im_p def-im)]
               [(ps nps) (raw-or-empty-slice #:types ((OptionalBox SqlExpr)) preds_p np emp-pr)]
               [(ids nids) (raw-or-empty-slice #:types (i32) ids_p n_res emp-id)]
               [(its nits) (raw-or-empty-slice #:types (SqlItem) items_p ni emp-it)]
               [(dcs ndcs) (raw-or-empty-slice #:types (i32) direct_p ni emp-dc)])
      (when (or (!= nps np) (!= nids n_res) (!= nits ni) (!= ndcs ni)) (return 1))
      (let-view #:mut ([cache (raw-or-default-mut #:types ((SqlExecCache NativeExprBinding)) cache_p def-ca)])
        (let ([has-tx (not (unsafe (ptr-null? tx_p)))]
              [cid-nonobj (if (and (unsafe (ptr-null? tx_p)) (!= (field (field tm layout) without-rowid) 0))
                              (db-engine-table-clustered-idx eng tid) -1)])
        (handle
          (cond
            [has-tx
             (handle
               (unsafe
                 (let ([ts (slice-from-raw-parts tx_p 1)])
                   (let-view #:mut ([tx (slice-at ts 0)])
                     (sql-exec-direct-base-scan-tx! tx enums colls tm tid label im has-im path
                                                    cache has-ca allow_scalar_idx tm_key pred_key a_key b_key
                                                    ps np ids n_res its dcs ni proj_mask init_sid row_limit out))))
               [(CpLookupColumn spec rid ov) (cp-bridge-lookup-col! tx_p eng spec rid ov)]
               [(CpLookupKColumn spec ktid pk n ov) (cp-bridge-lookup-kcol! tx_p eng spec ktid pk n ov)])]
            [(db-engine-is-object? eng)
             (handle
               (sql-exec-direct-base-scan-obj! eng enums colls tm tid label im has-im path
                                               cache has-ca allow_scalar_idx tm_key pred_key a_key b_key
                                               ps np ids n_res its dcs ni proj_mask init_sid row_limit out)
               [(CpLookupColumn spec rid ov) (sql-engine-column! eng spec rid ov)]
               [(CpLookupKColumn spec _ktid pk n ov)
                (if (< cid-nonobj 0) -1 (sql-engine-kcolumn! eng spec (zext u32 cid-nonobj) pk n ov))])]
            [else
             (handle
               (sql-exec-direct-base-scan! eng enums colls tm tid label im has-im path
                                           cache has-ca allow_scalar_idx tm_key pred_key a_key b_key
                                           ps np ids n_res its dcs ni proj_mask init_sid row_limit out)
               [(CpLookupColumn spec rid ov) (sql-engine-column-nonobj! eng spec rid ov)]
               [(CpLookupKColumn spec _ktid pk n ov) (cp-bridge-lookup-kcol-nonobj! eng spec cid-nonobj pk n ov)])])
          [(XsMarkIdxRowLookup) (mvcc_xs_mark_idx_row_lookup env)]
          [(XsEvalExpr co nc e rid hr row nr sid raw ov)
           (mvcc_xs_eval_expr env outer cols_p co nc e rid hr (xs-row-ptr row nr) sid raw ov)]
          [(XsEvalWhere co nc e rid hr row nr sid)
           (mvcc_xs_eval_where env outer cols_p co nc e rid hr (xs-row-ptr row nr) sid)]
          [(XsCheckInterrupt) (mvcc_ic_check_interrupt env)]
          [(XsAllocScopeId) (mvcc_ex_alloc_scope_id)]
          [(XsSetError code msg n) (mvcc_ae_cb_set_error env code (ddl-slice-ptr msg n) n)]
          [(ReadContinue) (mvcc_read_continue env)]
          [(PlanHoisted child) (mvcc_plan_hoisted env child)]
          [(PlanOuter child) (mvcc_plan_visible outer child)]
          [(ScopeColBind ch a c) (mvcc_scope_bind_col probe_sc ch a c)]
          [(SeEvalExpr e ov) (bridge-eval-outer-expr env probe_sc e ov)]
          [(SeCheckInterrupt) (mvcc_ic_check_interrupt env)]))))))

(export-c (mvcc_xs_exec_materialize_base [env : (Ptr u8)] [outer : (Ptr u8)] [cols_p : (Ptr u8)]
                                         [benv : (Ref SqlBindEnv)]
                                         [has_agg_or_win : bool] [eval_depth : i32]
                                         [eng : (Ref DbEngine)] [tx_p : (Ptr TxState)]
                                         [enums_p : (Ptr SqlEnums)] [tm : (Ref SqlTable)] [tid : u32]
                                         [im_p : (Ptr SqlIndex)] [path : (Ref SqlBasePlan)]
                                         [col_mask : u64] [add_hr : bool]
                                         [preds_p : (Ptr (OptionalBox SqlExpr))] [np : u64]
                                         [ids_p : (Ptr i32)] [n_res : u64]
                                         [out : (Mut SqlResultRows)]) -> i32
  (let ([def-e (sql-enums-new)]
        [def-im (sql-index-empty)]
        [emp-pr (vec-new #:types ((OptionalBox SqlExpr)))]
        [emp-id (vec-new #:types (i32))]
        [emp-c (vec-new #:types (SqlResultCell))]
        [has-im (not (unsafe (ptr-null? im_p)))]
        [has-outer (not (unsafe (ptr-null? outer)))]
        [ckey (if (unsafe (ptr-null? cols_p)) 0 (unsafe (ptr-to-int cols_p)))]
        [udf-mask (bridge-benv-udf-mask benv)])
    (let-view ([enums (raw-or-default-ref #:types (SqlEnums) enums_p def-e)]
               [im (raw-or-default-ref #:types (SqlIndex) im_p def-im)]
               [(ps nps) (raw-or-empty-slice #:types ((OptionalBox SqlExpr)) preds_p np emp-pr)]
               [(ids nids) (raw-or-empty-slice #:types (i32) ids_p n_res emp-id)]
               [(pars m-par) (raw-or-empty-slice #:types (SqlResultCell) (field benv params) (field benv nparams) emp-c)]
               [(empty-r1 empty-n1) (vec-slice emp-c)])
      (when (or (!= nps np) (!= nids n_res)) (return 1))
      (let ([has-tx (not (unsafe (ptr-null? tx_p)))]
            [cid-nonobj (if (and (unsafe (ptr-null? tx_p)) (!= (field (field tm layout) without-rowid) 0))
                            (db-engine-table-clustered-idx eng tid) -1)])
      (handle
        (cond
          [has-tx
           (handle
             (unsafe
               (let ([ts (slice-from-raw-parts tx_p 1)])
                 (let-view #:mut ([tx (slice-at ts 0)])
                   (sql-exec-materialize-base-tx! tx enums tm tid im has-im path col_mask add_hr ps np ids n_res pars m-par has-outer out))))
             [(CpLookupColumn spec rid ov) (cp-bridge-lookup-col! tx_p eng spec rid ov)]
             [(CpLookupKColumn spec ktid pk n ov) (cp-bridge-lookup-kcol! tx_p eng spec ktid pk n ov)])]
          [(db-engine-is-object? eng)
           (handle
             (sql-exec-materialize-base-obj! eng enums tm tid im has-im path col_mask add_hr ps np ids n_res pars m-par has-outer out)
             [(CpLookupColumn spec rid ov) (sql-engine-column! eng spec rid ov)]
             [(CpLookupKColumn spec _ktid pk n ov)
              (if (< cid-nonobj 0) -1 (sql-engine-kcolumn! eng spec (zext u32 cid-nonobj) pk n ov))])]
          [else
           (handle
             (sql-exec-materialize-base! eng enums tm tid im has-im path col_mask add_hr ps np ids n_res pars m-par has-outer out)
             [(CpLookupColumn spec rid ov) (sql-engine-column-nonobj! eng spec rid ov)]
             [(CpLookupKColumn spec _ktid pk n ov) (cp-bridge-lookup-kcol-nonobj! eng spec cid-nonobj pk n ov)])])
        [(XsMarkIdxRowLookup) (mvcc_xs_mark_idx_row_lookup env)]
        [(XsEvalWhere co nc e rid hr row nr sid)
         (let ([pr (if (and (= co 0) (not has_agg_or_win) (not has-outer) (!= sid 0) (!= ckey 0))
                       (let ([pctx (SqlEvalCtx sid ckey rid 0 100000000 udf-mask hr #f #f #f #t)])
                         (sql-eval-pure-where! e row nr empty-r1 empty-n1 pars m-par pctx eval_depth))
                       -2)])
           (if (>= pr 0)
               pr
               (mvcc_xs_eval_where env outer cols_p co nc e rid hr (xs-row-ptr row nr) sid)))]
        [(XsAllocScopeId) (mvcc_ex_alloc_scope_id)]
        [(XsSetError code msg n) (mvcc_ae_cb_set_error env code (ddl-slice-ptr msg n) n)]
        [(ReadContinue) (mvcc_read_continue env)])))))

(export-c (mvcc_xs_exec_pipeline_scan [env : (Ptr u8)] [outer : (Ptr u8)] [cols_p : (Ptr u8)]
                                      [eng : (Ref DbEngine)] [tx_p : (Ptr TxState)]
                                      [enums_p : (Ptr SqlEnums)]
                                      [tables_p : (Ptr (Ptr SqlTable))]
                                      [plan : (Ref SqlPipeline)] [path : (Ref SqlBasePlan)]
                                      [preds_p : (Ptr (OptionalBox SqlExpr))] [np : u64]
                                      [first_p : (Ptr (OptionalBox SqlExpr))] [nfp : u64]
                                      [fids_p : (Ptr i32)] [n_first : u64]
                                      [items_p : (Ptr SqlItem)] [ni : u64]
                                      [out : (Mut SqlResultRows)]) -> i32
  (let ([emp-pr (vec-new #:types ((OptionalBox SqlExpr)))]
        [emp-fp (vec-new #:types ((OptionalBox SqlExpr)))]
        [emp-id (vec-new #:types (i32))]
        [emp-it (vec-new #:types (SqlItem))]
        [n-steps (if (> (field plan count) 0) (zext u64 (field plan count)) 0)])
    (let-view ([(ps nps) (raw-or-empty-slice #:types ((OptionalBox SqlExpr)) preds_p np emp-pr)]
               [(fps nfps) (raw-or-empty-slice #:types ((OptionalBox SqlExpr)) first_p nfp emp-fp)]
               [(fids nfids) (raw-or-empty-slice #:types (i32) fids_p n_first emp-id)]
               [(its nits) (raw-or-empty-slice #:types (SqlItem) items_p ni emp-it)])
      (when (or (!= nps np) (!= nfps nfp) (!= nfids n_first) (!= nits ni)) (return 1))
      (var [step-hr-arr : (Array bool 16) (array-repeat #t 16)])
      (var [step-cid-arr : (Array i32 16) (array-repeat (trunc i32 -1) 16)])
      (let-view #:mut ([hrs (array-slice step-hr-arr)] [cids (array-slice step-cid-arr)])
        (xs-bridge-init-pipe-steps! tx_p eng tables_p plan hrs cids))
      (let-view ([hrs (array-slice step-hr-arr)] [cids (array-slice step-cid-arr)])
      (handle
        (cond
          [(not (unsafe (ptr-null? tx_p)))
           (handle
             (unsafe
               (let ([ts (slice-from-raw-parts tx_p 1)])
                 (let-view #:mut ([tx (slice-at ts 0)])
                   (sql-exec-pipeline-scan-tx! tx plan path hrs cids ps np fps nfp fids n_first its ni out))))
             [(XsGetPoint tid key rec) (xs-bridge-get-point! tx_p eng tid key rec)]
             [(XsTxIdxCollect iid tid hr cid lo hi ks vs) (xs-bridge-idx-collect! tx_p eng iid tid hr cid lo hi ks vs)])]
          [(db-engine-is-object? eng)
           (handle
             (sql-exec-pipeline-scan-obj! eng plan path hrs cids ps np fps nfp fids n_first its ni out)
             [(XsGetPoint tid key rec) (xs-bridge-get-point! tx_p eng tid key rec)]
             [(XsTxIdxCollect iid tid hr cid lo hi ks vs) (xs-bridge-idx-collect! tx_p eng iid tid hr cid lo hi ks vs)])]
          [else
           (sql-exec-pipeline-scan! eng plan path hrs cids ps np fps nfp fids n_first its ni out)])
        [(XsEvalExpr co nc e rid hr row nr sid raw ov)
         (mvcc_xs_eval_expr env outer cols_p co nc e rid hr (xs-row-ptr row nr) sid raw ov)]
        [(XsEvalWhere co nc e rid hr row nr sid)
         (mvcc_xs_eval_where env outer cols_p co nc e rid hr (xs-row-ptr row nr) sid)]
        [(XsCmpExprAff co nc a ea b eb row nr sid)
         (mvcc_xs_cmp_expr_aff outer cols_p co nc a ea b eb (xs-row-ptr row nr) sid)]
        [(XsAllocScopeId) (mvcc_ex_alloc_scope_id)]
        [(XsSetError code msg n) (mvcc_ae_cb_set_error env code (ddl-slice-ptr msg n) n)]
        [(XsMarkIdxRowLookup) (mvcc_xs_mark_idx_row_lookup env)]
        [(XsPipeDecodeStep sk key raw rlen mask slot w)
         (xs-bridge-pipe-decode-step! tables_p n-steps sk key raw rlen mask slot w)]
        [(XsPipeCoerceBounds sk col laff raff coll desc v lo hi)
         (xs-bridge-pipe-coerce-bounds! enums_p tables_p n-steps sk col laff raff coll desc v lo hi)]
        [(ReadContinue) (mvcc_read_continue env)])))))

(export-c (mvcc_xs_exec_cached_pipeline [env : (Ptr u8)] [cols_p : (Ptr u8)]
                                        [eng : (Ref DbEngine)] [tx_p : (Ptr TxState)]
                                        [enums_p : (Ptr SqlEnums)]
                                        [tables_p : (Ptr (Ptr SqlTable))]
                                        [plan : (Ref SqlPipeline)]
                                        [preds_p : (Ptr (OptionalBox SqlExpr))] [np : u64]
                                        [items_p : (Ptr SqlItem)] [ni : u64]
                                        [out : (Mut SqlResultRows)]) -> i32
  (let ([emp-pr (vec-new #:types ((OptionalBox SqlExpr)))]
        [emp-it (vec-new #:types (SqlItem))]
        [null-u8 (unsafe (null-ptr u8))]
        [n-steps (if (> (field plan count) 0) (zext u64 (field plan count)) 0)])
    (let-view ([(ps nps) (raw-or-empty-slice #:types ((OptionalBox SqlExpr)) preds_p np emp-pr)]
               [(its nits) (raw-or-empty-slice #:types (SqlItem) items_p ni emp-it)])
      (when (or (!= nps np) (!= nits ni)) (return 1))
      (var [step-hr-arr : (Array bool 16) (array-repeat #t 16)])
      (var [step-cid-arr : (Array i32 16) (array-repeat (trunc i32 -1) 16)])
      (let-view #:mut ([hrs (array-slice step-hr-arr)] [cids (array-slice step-cid-arr)])
        (xs-bridge-init-pipe-steps! tx_p eng tables_p plan hrs cids))
      (let-view ([hrs (array-slice step-hr-arr)] [cids (array-slice step-cid-arr)])
      (handle
        (if (or (not (unsafe (ptr-null? tx_p))) (db-engine-is-object? eng))
            (handle
              (sql-exec-cached-pipeline-tx! plan hrs cids ps np its ni out)
              [(XsGetPoint tid key rec) (xs-bridge-get-point! tx_p eng tid key rec)]
              [(XsTxIdxCollect iid tid hr cid lo hi ks vs) (xs-bridge-idx-collect! tx_p eng iid tid hr cid lo hi ks vs)])
            (sql-exec-cached-pipeline! eng plan hrs cids ps np its ni out))
        [(XsEvalExpr co nc e rid hr row nr sid raw ov)
         (mvcc_xs_eval_expr env null-u8 (if (= nc 0) null-u8 cols_p) co nc e rid hr (xs-row-ptr row nr) sid raw ov)]
        [(XsEvalWhere co nc e rid hr row nr sid)
         (mvcc_xs_eval_where env null-u8 cols_p co nc e rid hr (xs-row-ptr row nr) sid)]
        [(XsCmpExprAff co nc a ea b eb row nr sid)
         (mvcc_xs_cmp_expr_aff null-u8 cols_p co nc a ea b eb (xs-row-ptr row nr) sid)]
        [(XsAllocScopeId) (mvcc_ex_alloc_scope_id)]
        [(XsSetError code msg n) (mvcc_ae_cb_set_error env code (ddl-slice-ptr msg n) n)]
        [(XsPipeDecodeStep sk key raw rlen mask slot w)
         (xs-bridge-pipe-decode-step! tables_p n-steps sk key raw rlen mask slot w)]
        [(XsPipeCoerceBounds sk col laff raff coll desc v lo hi)
         (xs-bridge-pipe-coerce-bounds! enums_p tables_p n-steps sk col laff raff coll desc v lo hi)]
        [(ReadContinue) (mvcc_read_continue env)])))))

(export-c (mvcc_xs_exec_dp_pk_match_row [env : (Ptr u8)] [outer : (Ptr u8)] [cols_p : (Ptr u8)]
                                        [tm : (Ref SqlTable)] [lnc : i32] [add_hr : bool]
                                        [pushed_p : (Ptr (OptionalBox SqlExpr))] [np : u64]
                                        [eq_l_p : (Ptr (OptionalBox SqlExpr))]
                                        [eq_r_p : (Ptr (OptionalBox SqlExpr))]
                                        [sw_p : (Ptr bool)] [ne : u64] [drv_ei : i32]
                                        [res_p : (Ptr (OptionalBox SqlExpr))] [ns : u64]
                                        [full_mask : u64] [right_sid : u64] [comb_sid : u64]
                                        [left_rows : (Ref SqlResultRows)] [lr : u64]
                                        [pk_key : i64] [rp : (Ptr u8)] [rlen : u64]
                                        [out : (Mut SqlResultRows)]) -> i32
  (let ([emp-p (vec-new #:types ((OptionalBox SqlExpr)))]
        [emp-l (vec-new #:types ((OptionalBox SqlExpr)))]
        [emp-r (vec-new #:types ((OptionalBox SqlExpr)))]
        [emp-s (vec-new #:types (bool))]
        [emp-q (vec-new #:types ((OptionalBox SqlExpr)))]
        [emp-b (vec-new #:types (u8))])
    (let-view ([(ps nps) (raw-or-empty-slice #:types ((OptionalBox SqlExpr)) pushed_p np emp-p)]
               [(el nel) (raw-or-empty-slice #:types ((OptionalBox SqlExpr)) eq_l_p ne emp-l)]
               [(er ner) (raw-or-empty-slice #:types ((OptionalBox SqlExpr)) eq_r_p ne emp-r)]
               [(sw nsw) (raw-or-empty-slice #:types (bool) sw_p ne emp-s)]
               [(sr nsr) (raw-or-empty-slice #:types ((OptionalBox SqlExpr)) res_p ns emp-q)]
               [(raw nraw) (raw-or-empty-slice #:types (u8) rp rlen emp-b)])
      (when (or (!= nps np) (!= nel ne) (!= ner ne) (!= nsw ne) (!= nsr ns) (!= nraw rlen)) (return 1))
      (handle
        (sql-exec-dp-pk-match-row! tm lnc add_hr ps np el er sw ne drv_ei sr ns
                                   full_mask right_sid comb_sid left_rows lr pk_key raw rlen out)
        [(XsEvalExpr co nc e rid hr row nr sid raw2 ov)
         (mvcc_xs_eval_expr env outer cols_p co nc e rid hr (xs-row-ptr row nr) sid raw2 ov)]
        [(XsEvalWhere co nc e rid hr row nr sid)
         (mvcc_xs_eval_where env outer cols_p co nc e rid hr (xs-row-ptr row nr) sid)]
        [(XsCmpExprAff co nc a ea b eb row nr sid)
         (mvcc_xs_cmp_expr_aff outer cols_p co nc a ea b eb (xs-row-ptr row nr) sid)]
        [(XsSetError code msg n) (mvcc_ae_cb_set_error env code (ddl-slice-ptr msg n) n)]))))

(export-c (mvcc_xs_exec_dp_inlj_probe [env : (Ptr u8)] [outer : (Ptr u8)] [cols_p : (Ptr u8)]
                                      [eng : (Ref DbEngine)] [tx_p : (Ptr TxState)]
                                      [iid : u32] [tid : u32] [cid : i32] [is_cpk : bool]
                                      [lo : (Ref Bytes)] [hi : (Ref Bytes)]
                                      [tm : (Ref SqlTable)] [lnc : i32] [add_hr : bool]
                                      [pushed_p : (Ptr (OptionalBox SqlExpr))] [np : u64]
                                      [eq_l_p : (Ptr (OptionalBox SqlExpr))]
                                      [eq_r_p : (Ptr (OptionalBox SqlExpr))]
                                      [sw_p : (Ptr bool)] [ne : u64] [drv_ei : i32] [drv_r_ci : i32]
                                      [res_p : (Ptr (OptionalBox SqlExpr))] [ns : u64]
                                      [chk_mask : u64] [full_mask : u64]
                                      [right_sid : u64] [comb_sid : u64]
                                      [left_rows : (Ref SqlResultRows)] [lr : u64]
                                      [out : (Mut SqlResultRows)]) -> i32
  (let ([emp-p (vec-new #:types ((OptionalBox SqlExpr)))]
        [emp-l (vec-new #:types ((OptionalBox SqlExpr)))]
        [emp-r (vec-new #:types ((OptionalBox SqlExpr)))]
        [emp-s (vec-new #:types (bool))]
        [emp-q (vec-new #:types ((OptionalBox SqlExpr)))])
    (let-view ([(ps nps) (raw-or-empty-slice #:types ((OptionalBox SqlExpr)) pushed_p np emp-p)]
               [(el nel) (raw-or-empty-slice #:types ((OptionalBox SqlExpr)) eq_l_p ne emp-l)]
               [(er ner) (raw-or-empty-slice #:types ((OptionalBox SqlExpr)) eq_r_p ne emp-r)]
               [(sw nsw) (raw-or-empty-slice #:types (bool) sw_p ne emp-s)]
               [(sr nsr) (raw-or-empty-slice #:types ((OptionalBox SqlExpr)) res_p ns emp-q)])
      (when (or (!= nps np) (!= nel ne) (!= ner ne) (!= nsw ne) (!= nsr ns)) (return 1))
      (handle
        (if (unsafe (ptr-null? tx_p))
            (sql-exec-dp-inlj-probe! eng iid tid cid is_cpk lo hi tm lnc add_hr ps np el er sw ne drv_ei drv_r_ci
                                     sr ns chk_mask full_mask right_sid comb_sid left_rows lr out)
            (unsafe
              (let ([ts (slice-from-raw-parts tx_p 1)])
                (let-view #:mut ([tx (slice-at ts 0)])
                  (sql-exec-dp-inlj-probe-tx! tx iid tid cid is_cpk lo hi tm lnc add_hr ps np el er sw ne drv_ei drv_r_ci
                                              sr ns chk_mask full_mask right_sid comb_sid left_rows lr out)))))
        [(XsEvalExpr co nc e rid hr row nr sid raw2 ov)
         (mvcc_xs_eval_expr env outer cols_p co nc e rid hr (xs-row-ptr row nr) sid raw2 ov)]
        [(XsEvalWhere co nc e rid hr row nr sid)
         (mvcc_xs_eval_where env outer cols_p co nc e rid hr (xs-row-ptr row nr) sid)]
        [(XsCmpExprAff co nc a ea b eb row nr sid)
         (mvcc_xs_cmp_expr_aff outer cols_p co nc a ea b eb (xs-row-ptr row nr) sid)]
        [(XsSetError code msg n) (mvcc_ae_cb_set_error env code (ddl-slice-ptr msg n) n)]))))

(export-c (mvcc_xs_exec_dp_stream_hash [env : (Ptr u8)] [outer : (Ptr u8)] [cols_p : (Ptr u8)]
                                       [eng : (Ref DbEngine)] [tx_p : (Ptr TxState)]
                                       [tid : u32] [cid : i32] [tm : (Ref SqlTable)] [lnc : i32] [add_hr : bool]
                                       [ht : (Mut SqlHashJoin)]
                                       [pushed_p : (Ptr (OptionalBox SqlExpr))] [np : u64]
                                       [eq_r_p : (Ptr (OptionalBox SqlExpr))] [ne : u64]
                                       [res_p : (Ptr (OptionalBox SqlExpr))] [ns : u64]
                                       [key_mask : u64] [full_mask : u64]
                                       [right_sid : u64] [comb_sid : u64]
                                       [left_rows : (Ref SqlResultRows)]
                                       [out : (Mut SqlResultRows)]) -> i32
  (let ([emp-p (vec-new #:types ((OptionalBox SqlExpr)))]
        [emp-r (vec-new #:types ((OptionalBox SqlExpr)))]
        [emp-q (vec-new #:types ((OptionalBox SqlExpr)))])
    (let-view ([(ps nps) (raw-or-empty-slice #:types ((OptionalBox SqlExpr)) pushed_p np emp-p)]
               [(er ner) (raw-or-empty-slice #:types ((OptionalBox SqlExpr)) eq_r_p ne emp-r)]
               [(sr nsr) (raw-or-empty-slice #:types ((OptionalBox SqlExpr)) res_p ns emp-q)])
      (when (or (!= nps np) (!= ner ne) (!= nsr ns)) (return 1))
      (handle
        (if (unsafe (ptr-null? tx_p))
            (sql-exec-dp-stream-hash! eng tid cid tm lnc add_hr ht ps np er ne sr ns
                                      key_mask full_mask right_sid comb_sid left_rows out)
            (unsafe
              (let ([ts (slice-from-raw-parts tx_p 1)])
                (let-view #:mut ([tx (slice-at ts 0)])
                  (sql-exec-dp-stream-hash-tx! tx tid cid tm lnc add_hr ht ps np er ne sr ns
                                               key_mask full_mask right_sid comb_sid left_rows out)))))
        [(XsEvalExpr co nc e rid hr row nr sid raw2 ov)
         (mvcc_xs_eval_expr env outer cols_p co nc e rid hr (xs-row-ptr row nr) sid raw2 ov)]
        [(XsEvalWhere co nc e rid hr row nr sid)
         (mvcc_xs_eval_where env outer cols_p co nc e rid hr (xs-row-ptr row nr) sid)]
        [(XsSetError code msg n) (mvcc_ae_cb_set_error env code (ddl-slice-ptr msg n) n)]
        [(SqlCollate a ao an b bo bn coll) (custom-collate a ao an b bo bn coll)]))))
