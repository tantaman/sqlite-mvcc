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
         (only-in bedrock/std/cstring CString cstring-null cstring-null?)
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
         "sql-tree.rkt"
         "sql-collation.rkt"
         "sql-alter.rkt"
         "sql-reopen.rkt"
         "sql-ddl.rkt"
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
         "sql-join-scratch.rkt"
         "sql-scope.rkt"
         "sql-value-cache.rkt"
         "sql-results.rkt"
         "sql-result-columns.rkt"
         "sql-rows.rkt"
         "sql-order.rkt"
         "sql-window.rkt"
         "sql-compile.rkt"
         "sql-buffer.rkt"
         "sql-join.rkt"
         "sql-hash-join.rkt"
         (only-in "sql-lexer-safe.rkt" sql-complete? sql-hex-val sql-lookup-keyword
                                       safe-tok-empty sql-safe-lex-next!)
         "sql-uri.rkt"
         "sql-sets.rkt"
         "sql-scalar.rkt"
         (only-in "sql-parser-ast.rkt"
                  SqlAstArena AstSpan AstExpr AstSelectItem AstOrderItem AstWindowSpec
                  AstFromItem AstRowSpan AstSelectCore AstCteDef AstSelectStmt AstUpsert
                  AstStmt AstColDef AstFkDef AstTableSchema AstIndexSchema
                  AstTriggerSchema AstViewSchema sql-ast-arena-new span-sql)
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

(import-c (mvcc_agg_key_cb [ctx : (Ptr u8)] [rowid : i64]
                            [key : (Ref (Slice u8 len))] [len : u64]) -> i32)

(define-fn (emit-idx-block [ctx : (Ptr u8)] [a : (Mut ScanAggregate)] [scratch : (Mut Bytes)]
                           [lf : (Ref KLeafNode)] [start : u64] [end : u64]) -> Unit
  #:effects (ScanStop IndexCorrupt IndexInterrupt SqlAggInterrupt)
  (handle
    (index-aggregate-block! a scratch lf start end)
    [(KEmitKeySpan buf off len rowid)
     (let ([rc (bytes-with-slice #:types (i32) buf
                 (lambda ([p : (Ref (Slice u8 n))] [n : u64])
                   (if (and (<= off n) (<= len (- n off)))
                       (let-view ([k (sub-slice p off len)]) (mvcc_agg_key_cb ctx rowid k len))
                       -1)))])
       (when (< rc 0) (perform IndexCorrupt))
       (when (!= rc 0) (perform ScanStop)))]))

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

(export-c (mvcc_engine_get_bytes [eng : (Ref DbEngine)]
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

(define-struct PointOut #:layout c
  [values_ptr : (Ptr Val)] [rowid : i64] [hit : bool])

(define-fn (bridge-null-val) -> Val #:inline always
  (Val 5 #f 0 #f 0 0.0 (unsafe (null-ptr u8)) 0))

(define-fn (bridge-publish-val! [dst : (Mut Val)] [tag : i32] [subtype : u8]
                                [i : i64] [f : f64]
                                [s : (Ref (Slice u8 n))] [n : u64]
                                [empty : (Ptr u8)]) -> Unit
  #:inline always
  (let ([bytes? (or (= tag 3) (= tag 4))])
    (mut-set! dst
      (Val tag bytes? subtype #f i f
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

(export-c (mvcc_engine_table_scan_range_offset_fast [eng : (Ref DbEngine)]
                                                    [table_id : u32]
                                                    [lo : i64]
                                                    [hi : i64]
                                                    [offset : u64]
                                                    [limit : u64]
                                                    [cb_ctx : (Ptr u8)]) -> i64
  (handle
    (let ([cnt
           (handle
             (db-engine-table-scan-range-offset-span-fast eng table_id lo hi offset limit)
             [(EmitKvSpan k buf off len)
              (ignore (emit-scan-span cb_ctx k buf off len #f))])])
      (zext i64 cnt))
    [(InvalidScanSpan) -1]
    [(TableNotFound) -1]))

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

(export-c (mvcc_tx_get_bytes [tx : (Mut TxState)]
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

;; SSI-tracked O(log N + limit) offset-jumping primary-key range scan (-1 on TableNotFound).
(export-c (mvcc_tx_table_scan_range_offset [tx : (Mut TxState)]
                                           [table_id : u32]
                                           [lo : i64]
                                           [hi : i64]
                                           [offset : u64]
                                           [limit : u64]
                                           [cb_ctx : (Ptr u8)]) -> i64
  (handle
    (let ([cnt
           (handle
             (tx-table-scan-range-offset-span tx table_id lo hi offset limit)
             [(EmitKvSpan k buf off len)
              (ignore (emit-scan-span cb_ctx k buf off len #f))])])
      (zext i64 cnt))
    [(InvalidScanSpan) -1]
    [(TableNotFound) -1]))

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

(export-c (mvcc_engine_idx_scan_range_fast [eng : (Ref DbEngine)]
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
          (db-engine-idx-scan-range-span-fast eng index_id lob hib)
          [(KEmitKeySpan kbuf koff klen rowid)
           (ignore (emit-scan-span cb_ctx rowid kbuf koff klen #f))])
        0)
      [(InvalidScanSpan) -1]
      [(TableNotFound) -1])))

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

(export-c (mvcc_engine_idx_scan_rows_offset_fast [eng : (Ref DbEngine)]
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
               (db-engine-idx-scan-rows-offset-span-fast eng index_id table_id lob hib offset limit)
               [(EmitKvSpan k buf off len)
                (ignore (emit-scan-span cb_ctx k buf off len #f))])])
        (zext i64 cnt))
      [(InvalidScanSpan) -1]
      [(TableNotFound) -1])))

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

;; Return the number of matching keys or a negated SQLite error code.
(export-c (mvcc_engine_idx_scan_blocks [eng : (Ref DbEngine)] [index_id : u32]
                                       [lo : (Ref Bytes)] [hi : (Ref Bytes)]
                                       [a : (Mut ScanAggregate)] [cb_ctx : (Ptr u8)]
                                       [interrupt : (Ptr u8)]) -> i64
  (let ([scratch (bytes-empty)])
    (handle
      (zext i64
        (handle
          (db-engine-idx-scan-blocks-fast eng index_id lo hi)
          [(KEmitKeyBlock lf start end) (emit-idx-block cb_ctx a scratch lf start end)]))
      [(SqlAggInterrupt) (sqlite-interrupted? interrupt)]
      [(TableNotFound) -1]
      [(IndexInterrupt) -9]
      [(IndexCorrupt) -11]
      [(ScanStop) 0])))

(export-c (mvcc_tx_idx_scan_blocks [tx : (Mut TxState)] [index_id : u32]
                                   [lo : (Ref Bytes)] [hi : (Ref Bytes)]
                                   [a : (Mut ScanAggregate)] [cb_ctx : (Ptr u8)]
                                   [interrupt : (Ptr u8)]) -> i64
  (let ([scratch (bytes-empty)])
    (handle
      (zext i64
        (handle
          (tx-idx-scan-blocks tx index_id lo hi)
          [(KEmitKeyBlock lf start end) (emit-idx-block cb_ctx a scratch lf start end)]))
      [(SqlAggInterrupt) (sqlite-interrupted? interrupt)]
      [(TableNotFound) -1]
      [(IndexInterrupt) -9]
      [(IndexCorrupt) -11]
      [(ScanStop) 0])))

;; Wait-free covering index-only key scan (ASC when desc=0, DESC when desc!=0, ZERO base-row fetches!).
;; Emits `(rowid, key_ptr, key_len)` via `mvcc_scan_emit_cb`.
(export-c (mvcc_engine_idx_scan_keys_offset_fast [eng : (Ref DbEngine)]
                                                 [index_id : u32]
                                                 [lo : (Ref (Slice u8 lolen))]
                                                 [lolen : u64]
                                                 [hi : (Ref (Slice u8 hilen))]
                                                 [hilen : u64]
                                                 [offset : u64]
                                                 [limit : u64]
                                                 [desc : i32]
                                                 [cb_ctx : (Ptr u8)]) -> i64
  (let ([lob (bytes-from-slice lo lolen)]
        [hib (bytes-from-slice hi hilen)])
    (handle
      (let ([cnt
             (handle
               (db-engine-idx-scan-keys-offset-span-fast eng index_id lob hib offset limit (!= desc 0))
               [(KEmitKeySpan kbuf koff klen rowid)
                (when (emit-scan-span cb_ctx rowid kbuf koff klen #t) (perform ScanStop))])])
        (zext i64 cnt))
      [(InvalidScanSpan) -1]
      [(TableNotFound) -1]
      [(ScanStop) 0])))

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

(export-c (mvcc_tx_idx_scan_rows_offset [tx : (Mut TxState)]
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
               (tx-idx-scan-rows-offset-span tx index_id table_id lob hib offset limit)
               [(EmitKvSpan k buf off len)
                (ignore (emit-scan-span cb_ctx k buf off len #f))])])
        (zext i64 cnt))
      [(InvalidScanSpan) -1]
      [(TableNotFound) -1])))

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

;; SSI-tracked covering index-only key scan (ASC when desc=0, DESC when desc!=0, ZERO base-row fetches!).
(export-c (mvcc_tx_idx_scan_keys_offset [tx : (Mut TxState)]
                                        [index_id : u32]
                                        [lo : (Ref (Slice u8 lolen))]
                                        [lolen : u64]
                                        [hi : (Ref (Slice u8 hilen))]
                                        [hilen : u64]
                                        [offset : u64]
                                        [limit : u64]
                                        [desc : i32]
                                        [cb_ctx : (Ptr u8)]) -> i64
  (let ([lob (bytes-from-slice lo lolen)]
        [hib (bytes-from-slice hi hilen)])
    (handle
      (let ([cnt
             (handle
               (tx-idx-scan-keys-offset-span tx index_id lob hib offset limit (!= desc 0))
               [(KEmitKeySpan kbuf koff klen rowid)
                (ignore (emit-scan-span cb_ctx rowid kbuf koff klen #f))])])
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
  (mut-set! out (bv-apply-numeric (BvCell t 0 0 0 i f 0 n) aff s n)))

(export-c (mvcc_exact_pk [t : i32] [i : i64] [f : f64]
                         [s : (Ref (Slice u8 n))] [n : u64]
                         [aff : u8] [out : (Mut i64)]) -> i32
  (let* ([c (BvCell t 0 0 0 i f 0 n)]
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

(import-c (mvcc_join_projection [ctx : (Ptr u8)] [merged : bool]) -> i32)
(import-c (mvcc_join_order [ctx : (Ptr u8)] [source : i32]
                           [ids : (Ref (Slice i32 n))] [n : u64]) -> i32)
(import-c (mvcc_join_scan [ctx : (Ptr u8)] [source : i32] [ordered : bool]
                          [ids : (Ref (Slice i32 n))] [n : u64]) -> i32)
(import-c (mvcc_join_projected [ctx : (Ptr u8)]) -> bool)
(import-c (mvcc_join_facts [ctx : (Ptr u8)] [first : u64] [scope : u64]
                           [facts : (Mut (Slice SqlJoinPredicate n))] [n : u64]) -> Unit)
(import-c (mvcc_join_estimate_input [ctx : (Ptr u8)] [src : i32]
                                    [ids : (Ref (Slice i32 n))] [n : u64]
                                    [out : (Mut SqlJoinSource)]) -> i32)
(import-c (mvcc_join_merge [ctx : (Ptr u8)] [src : i32] [out : (Mut SqlJoinLayout)]) -> Unit)
(import-c (mvcc_join_primary [ctx : (Ptr u8)] [src : i32] [key : i32] [swapped : bool]) -> bool)
(import-c (mvcc_join_index [ctx : (Ptr u8)] [src : i32] [key : i32] [swapped : bool] [merged : bool]
                           [lookup : (Mut SqlJoinLookup)]) -> i32)
(import-c (mvcc_join_rows [ctx : (Ptr u8)] [src : i32]) -> i64)
(import-c (mvcc_join_combine [ctx : (Ptr u8)] [op : (Ref SqlJoinOperator)]
                             [push : (Ref (Slice i32 n))] [n : u64]
                             [residual : (Ref (Slice i32 m))] [m : u64]) -> i32)
(import-c (mvcc_join_remap [ctx : (Ptr u8)] [columns : (Ref (Slice i32 n))] [n : u64]) -> Unit)
(import-c (mvcc_join_filter [ctx : (Ptr u8)] [ids : (Ref (Slice i32 n))] [n : u64]) -> Unit)

(export-c (mvcc_join_stream [ctx : (Ptr u8)] [cat : (Ptr u8)] [shape : (Ref SqlJoinShape)]
                            [limits : (Ref SqlPlanLimits)]
                            [inputs : (Ref (Slice SqlJoinInput nt))] [nt : u64]
                            [np : u64] [m : u64]) -> i32
  (handle (sql-join-stream! shape limits inputs nt np m)
    [(JoinKey predicate dst swapped key) (mvcc_join_key cat predicate dst swapped key)]
    [(JoinProjection merged) (mvcc_join_projection ctx merged)]
    [(JoinOrder source ids n) (mvcc_join_order ctx source ids n)]
    [(JoinScan source ordered ids n) (mvcc_join_scan ctx source ordered ids n)]
    [(JoinProjected) (mvcc_join_projected ctx)]
    [(JoinFacts first scope facts n) (mvcc_join_facts ctx first scope facts n)]
    [(JoinEstimate src ids n out) (mvcc_join_estimate_input ctx src ids n out)]
    [(JoinMerge src out) (mvcc_join_merge ctx src out)]
    [(JoinPrimary src key swapped) (mvcc_join_primary ctx src key swapped)]
    [(JoinIndex src key swapped merged lookup) (mvcc_join_index ctx src key swapped merged lookup)]
    [(JoinRows src) (mvcc_join_rows ctx src)]
    [(JoinCombine op push n residual nr) (mvcc_join_combine ctx op push n residual nr)]
    [(JoinRemap columns n) (mvcc_join_remap ctx columns n)]
    [(JoinFilter ids n) (mvcc_join_filter ctx ids n)]))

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
  [i : i64] [f : f64] [s : (Ptr u8)] [len : u64])

(define-fn (borrow-result-cell [v : (Ref SqlResultCell)]) -> Val
  (let-view ([(data n) (sql-cell-bytes v)])
    (Val (field v tag) (or (= (field v tag) 3) (= (field v tag) 4))
         (field v subtype) (field v raw) (field v i) (field v f) (unsafe (slice-as-ptr data)) n)))

;; These descriptors borrow their values from the active input. Only
;; the conversion buffer belongs to the handle. sqlite3_value_dup has
;; the same layout but uses a checked owning cell.
(define-struct NativeValue #:layout c
  [value : Val] [text : SqlValueText] [owned : bool])

(define-fn (empty-native-value) -> NativeValue
  (NativeValue (Val 5 #f 0 #f 0 0.0 (unsafe (null-ptr u8)) 0) (sql-empty-text) #f))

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
  (mut-set! out (sql-cte-pair #:types (Val) n (lambda () (Val 5 #f 0 #f 0 0.0 (unsafe (null-ptr u8)) 0)))))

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
                                       [expr-key : (Ptr u8)]
                                       [outer-sig : (Ptr u8)]) -> (Ptr (SqlExistsPlan NativeExprBinding))
  (let ([ek (NativeExprBinding expr-key)]
        [os (NativeExprBinding outer-sig)])
    (let ([idx (sql-exists-plan-find-idx c ek os same-binding?)])
      (if (< idx 0)
          (unsafe (null-ptr (SqlExistsPlan NativeExprBinding)))
          (unsafe
            (use-view [plans c -> exists-plans])
            (use-view [(xs n) (vec-slice plans)])
            (let ([ui (zext u64 idx)])
              (if (< ui n)
                  (begin
                    (use-view [bx (slice-at xs ui)])
                    (use-view [p (box-deref bx)])
                    (ref-as-ptr p))
                  (null-ptr (SqlExistsPlan NativeExprBinding)))))))))

(export-c (mvcc_cache_exists_plan_push [c : (Mut (SqlExecCache NativeExprBinding))]
                                       [expr-key : (Ptr u8)]
                                       [outer-sig : (Ptr u8)]) -> (Ptr (SqlExistsPlan NativeExprBinding))
  (let ([idx (sql-exists-plan-push! c (NativeExprBinding expr-key) (NativeExprBinding outer-sig)
                                    null-native-binding)])
    (unsafe
      (use-view [plans c -> exists-plans])
      (use-view [(xs n) (vec-slice plans)])
      (if (< idx n)
          (begin
            (use-view [bx (slice-at xs idx)])
            (use-view [p (box-deref bx)])
            (ref-as-ptr p))
          (null-ptr (SqlExistsPlan NativeExprBinding))))))

(export-c (mvcc_cache_exists_plan_table_cols [p : (Mut (SqlExistsPlan NativeExprBinding))]
                                             [tbl : (Ref SqlTable)]
                                             [label : (Ref (Slice u8 len))] [len : u64]
                                             [colls : (Ref SqlCollations)]) -> bool
  (sql-exists-plan-set-table-cols! p tbl label len colls))

(export-c (mvcc_cache_exists_plan_cte_cols [p : (Mut (SqlExistsPlan NativeExprBinding))]
                                           [src : (Ref (Slice SqlResultColumn n))] [n : u64]
                                           [label : (Ref (Slice u8 len))] [len : u64]) -> bool
  (sql-exists-plan-set-cte-cols! p src n label len))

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

(export-c (mvcc_read_base [eng : (Ref DbEngine)] [plan : (Ref SqlBasePlan)] [keys : bool]
                          [env : (Ptr u8)] [ctx : (Ptr u8)]) -> i32
  (var [mode : i32 SCAN_MODE_PK_RANGE])
  (let ([stop (!= (field plan mode) SCAN_MODE_OR_UNION)])
    (handle
      (if (handle (sql-read-base eng plan keys mode)
            [(ReadContinue) (mvcc_read_continue env)]
            [(EmitKvSpan k buf off len) (when (emit-scan-span ctx k buf off len stop) (perform ScanStop))]
            [(KEmitKeySpan buf off len k) (when (emit-scan-span ctx k buf off len #t) (perform ScanStop))])
          0 mode)
      [(InvalidScanSpan) mode]
      [(TableNotFound) mode]
      [(ScanStop) 0])))

(export-c (mvcc_read_base_tx [tx : (Mut TxState)] [plan : (Ref SqlBasePlan)] [keys : bool]
                             [env : (Ptr u8)] [ctx : (Ptr u8)]) -> i32
  (var [mode : i32 SCAN_MODE_PK_RANGE])
  (handle
    (if (handle (sql-read-base-tx! tx plan keys mode)
          [(ReadContinue) (mvcc_read_continue env)]
          [(EmitKvSpan k buf off len) (ignore (emit-scan-span ctx k buf off len #f))]
          [(KEmitKeySpan buf off len k) (ignore (emit-scan-span ctx k buf off len #f))])
        0 mode)
    [(InvalidScanSpan) mode]
    [(TableNotFound) mode]))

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

(import-c (mvcc_returning_type [scope : (Ptr u8)] [expr : (Ref SqlExpr)]
                                [out : (Mut SqlResultColumn)]) -> Unit)

(export-c (mvcc_returning_bind [map : (Mut SqlProjection)]
                               [cols : (Ref (Slice SqlResultColumn width))] [width : u64]
                               [items : (Ref (Slice SqlItem count))] [count : u64]
                               [out : (Mut SqlResultColumns)] [bad : (Mut u64)]
                               [scope : (Ptr u8)]) -> i32
  (handle
    (sql-returning-bind! map cols width items count out bad)
    [(ReturningType expr dst) (mvcc_returning_type scope expr dst)]))

(export-c (mvcc_returning_row [map : (Ref SqlProjection)]
                              [values : (Ref (Slice SqlResultCell width))] [width : u64]
                              [items : (Mut (Slice SqlItem count))] [count : u64]
                              [id : i64] [row : (Mut SqlResultRow)]
                              [env : (Ptr u8)] [scope : (Ptr u8)]) -> i32
  (handle
    (sql-returning-row! map values width items count id row)
    [(WriteExpression expr dst) (mvcc_write_expression env scope expr dst)]))

(export-c (mvcc_table_checks [table : (Ref SqlTable)] [mode : i32]
                             [env : (Ptr u8)] [scope : (Ptr u8)]) -> i32
  (handle
    (sql-table-checks! table mode)
    [(CheckScalar expr out) (mvcc_check_scalar env scope expr out)]
    [(WriteExpression expr out) (mvcc_write_expression env scope expr out)]
    [(CheckViolation error) #f]))

(import-c (mvcc_check_report [env : (Ptr u8)] [report : (Ptr u8)]
                              [name : (Ptr u8)] [error : bool]) -> Unit)

(export-c (mvcc_integrity_checks [table : (Ref SqlTable)] [env : (Ptr u8)] [scope : (Ptr u8)]
                                 [report : (Ptr u8)] [name : (Ptr u8)]) -> Unit
  (ignore (handle
    (sql-table-checks! table 0)
    [(CheckScalar expr out) (mvcc_check_scalar env scope expr out)]
    [(WriteExpression expr out) (mvcc_write_expression env scope expr out)]
    [(CheckViolation error) (mvcc_check_report env report name error) #t])))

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

;; Backup callbacks borrow catalog entries and SQL text only for the
;; duration of each call. The source transaction owns a separate snapshot.
(import-c (mvcc_backup_ddl [ctx : (Ptr u8)] [sql : (Ref (Slice u8 n))] [n : u64]
                            [sequence? : bool]) -> i32)
(import-c (mvcc_backup_bind [source : (Ptr u8)] [dest : (Ptr u8)] [tid : u32]
                             [batch : (Mut SqlWriteBatch)]) -> i32)

(export-c (mvcc_backup_new) -> (Box SqlBackup)
  (box-new (sql-backup-new)))

(export-c (mvcc_backup_free [p : (Box SqlBackup)]) -> Unit
  (void))

(export-c (mvcc_backup_table [p : (Mut SqlBackup)] [tx : (Mut TxState)] [tid : u32]
                              [sql : (Ref (Slice u8 n))] [n : u64] [sequence? : bool]) -> bool
  (sql-backup-table! p tx tid sql n sequence?))

(export-c (mvcc_backup_create [p : (Mut SqlBackup)] [sql : (Ref (Slice u8 n))] [n : u64]) -> Unit
  (sql-backup-create! p sql n))

(export-c (mvcc_backup_add [p : (Mut SqlBackup)] [sql : (Ref (Slice u8 n))] [n : u64]) -> Unit
  (sql-backup-add! p sql n))

(export-c (mvcc_backup_drop [p : (Mut SqlBackup)] [s : (Ref (Slice u8 n))] [n : u64]
                             [kind : i32]) -> Unit
  (sql-backup-drop! p s n kind))

(export-c (mvcc_backup_stage [p : (Mut SqlBackup)] [ctx : (Ptr u8)] [finish? : bool]) -> i32
  (handle
    (sql-backup-stage! p finish?)
    [(BackupDdl stmt seq?)
     (let-view ([(sql n) (bytes-slice stmt)]) (mvcc_backup_ddl ctx sql n seq?))]))

(export-c (mvcc_backup_copy [p : (Mut SqlBackup)] [src : (Mut TxState)] [eng : (Ref DbEngine)]
                             [dest : (Mut TxState)] [budget : (Mut i32)]
                             [src-cat : (Ptr u8)] [dest-cat : (Ptr u8)]) -> i32
  (sql-backup-copy! p src eng dest budget
    (lambda ([tid : u32] [batch : (Mut SqlWriteBatch)])
      (mvcc_backup_bind src-cat dest-cat tid batch))))

(export-c (mvcc_backup_pages [p : (Ref SqlBackup)] [remaining? : bool]) -> i32
  (sql-backup-pages p remaining?))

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

(export-c (mvcc_update_assign [s : (Mut SqlUpdate)] [plan : (Ref SqlWriteIndexes)]
                              [targets : (Ref SqlWriteTargets)]
                              [exprs : (Mut (Slice (OptionalBox SqlExpr) count))]
                              [count : u64] [env : (Ptr u8)] [scope : (Ptr u8)]) -> i32
  (handle (sql-update-assign! s plan targets exprs count)
    [(WriteExpression expr out) (mvcc_write_expression env scope expr out)]))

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
(export-c (mvcc_vdbe_yield_sum_1_to_n [n : u64]) -> i64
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

(export-c (mvcc_read_ordered [eng : (Ref DbEngine)] [table : u32] [idx : u32]
                             [path : (Ref SqlOrderedPlan)] [low : (Ref SqlIndexKey)]
                             [high : (Ref SqlIndexKey)] [ctx : (Ptr u8)]) -> i64
  (handle
    (zext i64
      (handle (sql-read-ordered eng table idx path low high)
        [(EmitKvSpan k buf off len) (ignore (emit-scan-span ctx k buf off len #f))]
        [(KEmitKeySpan buf off len k) (when (emit-scan-span ctx k buf off len #t) (perform ScanStop))]))
    [(InvalidScanSpan) -1]
    [(TableNotFound) -1]
    [(ScanStop) 0]))

(export-c (mvcc_read_ordered_tx [tx : (Mut TxState)] [table : u32] [idx : u32]
                                [path : (Ref SqlOrderedPlan)] [low : (Ref SqlIndexKey)]
                                [high : (Ref SqlIndexKey)] [ctx : (Ptr u8)]) -> i64
  (handle
    (zext i64
      (handle (sql-read-ordered-tx! tx table idx path low high)
        [(EmitKvSpan k buf off len) (ignore (emit-scan-span ctx k buf off len #f))]
        [(KEmitKeySpan buf off len k) (ignore (emit-scan-span ctx k buf off len #f))]))
    [(InvalidScanSpan) -1]
    [(TableNotFound) -1]))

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

;; A SelectBuild borrows the parsed SELECT and its compilation arena.
;; Branch and group indices passed back to it are scoped to this call.
(import-c (mvcc_select_term [ctx : (Ptr u8)] [ordering : bool] [slot : i32]
                            [out : (Mut SqlSelectTerm)]) -> Unit)
(import-c (mvcc_union_start [ctx : (Ptr u8)]) -> i32)
(import-c (mvcc_union_next [ctx : (Ptr u8)] [out : (Mut SqlUnionBranch)]) -> bool)
(import-c (mvcc_union_star [ctx : (Ptr u8)] [item : i32]) -> bool)
(import-c (mvcc_union_source [ctx : (Ptr u8)] [item : i32] [src : i32]
                             [out : (Mut SqlUnionInput)]) -> Unit)
(import-c (mvcc_union_width [ctx : (Ptr u8)] [src : i32]) -> i32)

(export-c (mvcc_plan_compound [ctx : (Ptr u8)] [limits : (Ref SqlPlanLimits)] [orders : i32]) -> i32
  (handle (sql-plan-compound limits orders)
    [(SelectTerm ordering index out) (mvcc_select_term ctx ordering index out)]
    [(UnionStart) (mvcc_union_start ctx)]
    [(UnionNext out) (mvcc_union_next ctx out)]
    [(UnionStar item) (mvcc_union_star ctx item)]
    [(UnionSource item src out) (mvcc_union_source ctx item src out)]
    [(UnionWidth src) (mvcc_union_width ctx src)]))

(import-c (mvcc_group_loose [ctx : (Ptr u8)]) -> bool)
(import-c (mvcc_group_scope [ctx : (Ptr u8)]) -> i32)
(import-c (mvcc_group_mask [ctx : (Ptr u8)] [group : bool] [slot : i32]) -> u64)
(import-c (mvcc_group_scan [ctx : (Ptr u8)] [mask : u64]) -> i32)
(import-c (mvcc_group_join [ctx : (Ptr u8)] [outer : bool]) -> i32)
(import-c (mvcc_group_project [ctx : (Ptr u8)]) -> i32)
(import-c (mvcc_group_collect [ctx : (Ptr u8)] [slot : i32]) -> i32)
(import-c (mvcc_group_call [ctx : (Ptr u8)] [slot : i32] [out : (Mut SqlGroupCall)]) -> Unit)
(import-c (mvcc_group_bind [ctx : (Ptr u8)] [group : i32] [projection : i32]) -> i32)
(import-c (mvcc_group_match [ctx : (Ptr u8)] [order : i32] [projection : i32] [group : i32]) -> bool)

(export-c (mvcc_plan_groups [ctx : (Ptr u8)] [route : (Ref SqlPlanRoute)] [limits : (Ref SqlPlanLimits)]
                            [single : bool] [items : i32] [groups : i32] [orders : i32]
                            [distinct : bool] [invalid-where : bool] [layout : (Mut SqlGroupLayout)]) -> i32
  (handle (sql-plan-groups! route limits single items groups orders distinct invalid-where layout)
    [(SelectTerm ordering index out) (mvcc_select_term ctx ordering index out)]
    [(GroupLoose) (mvcc_group_loose ctx)]
    [(GroupScope) (mvcc_group_scope ctx)]
    [(GroupMask group slot) (mvcc_group_mask ctx group slot)]
    [(GroupScan mask) (mvcc_group_scan ctx mask)]
    [(GroupJoin outer) (mvcc_group_join ctx outer)]
    [(GroupProject) (mvcc_group_project ctx)]
    [(GroupCollect slot) (mvcc_group_collect ctx slot)]
    [(GroupCall slot call) (mvcc_group_call ctx slot call)]
    [(GroupBind group slot) (mvcc_group_bind ctx group slot)]
    [(GroupMatch order slot group) (mvcc_group_match ctx order slot group)]))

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
                     (Val tag #t 0 raw (field c ival) (field c fval)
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
