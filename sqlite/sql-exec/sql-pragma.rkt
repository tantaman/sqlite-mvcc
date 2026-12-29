#lang bedrock

;; 0-Unsafe, Z3-Verified PRAGMA Schemas, Argument Parsers, Introspection Emitters,
;; and Fixed Statement Column Metadata (`sqlite/sql-pragma.rkt`).
;;
;; Migrated from `sqlite/engine/statement.brk` (`stmt-ensure-col-meta`),
;; `sqlite/engine/pragma.brk` (`exec-pragma`), and `sqlite/engine/integrity.brk`.

(require (for-syntax racket/base)
         bedrock/std/vec
         bedrock/std/cstring
         bedrock/std/optional-box
         (only-in bedrock/std/bytes-sugar bytes-lit bytes-append-lit!)
         "../common/bytes.rkt"
         "../storage/mvcc.rkt"
         "../storage/branch.rkt"
         "../search/fts.rkt"
         "../search/vec-ivf.rkt"
         "../common/sql-text.rkt"
         "../common/sql-cell.rkt"
         "../sql-core/sql-results.rkt"
         "../sql-core/sql-result-columns.rkt"
         "../sql-core/sql-catalog.rkt"
         "../sql-core/sql-table.rkt"
         "../sql-core/sql-index.rkt"
         "../sql-core/sql-tree.rkt"
         "../sql-core/sql-prepare.rkt"
         (only-in "../grammar/sql-parser-ast.rkt"
                  sql-ast-arena-new
                  STMT_SELECT STMT_INSERT STMT_UPDATE STMT_DELETE
                  STMT_EXPLAIN STMT_EXPLAIN_QP STMT_PRAGMA
                  EXPR_COL AFF_TEXT AFF_INTEGER COLL_BINARY
                  GEN_NONE GEN_VIRTUAL GEN_STORED
                  IDX_KIND_FTS IDX_KIND_VEC_FLAT IDX_KIND_VEC_IVF
                  FTS_OPT_STEM_PORTER FTS_OPT_STEM_CODE
                  VEC_OPT_METRIC_L2 VEC_OPT_METRIC_DOT
                  VEC_OPT_QUANT_F16 VEC_OPT_QUANT_SQ8 VEC_OPT_QUANT_BIT))

(provide PRAGMA_SHAPE_TABLE_INFO
         PRAGMA_SHAPE_TABLE_XINFO
         PRAGMA_SHAPE_FTS_INFO
         PRAGMA_SHAPE_VEC_INFO
         PRAGMA_SHAPE_DATABASE_LIST
         PRAGMA_SHAPE_INDEX_LIST
         PRAGMA_SHAPE_FK_LIST
         PRAGMA_SHAPE_WAL_CHECKPOINT
         PRAGMA_SHAPE_MVCC_STATS
         PRAGMA_SHAPE_PAGE_CACHE_STATS
         PRAGMA_SHAPE_SYNC_REMOTE
         PRAGMA_SHAPE_BRANCHES
         PRAGMA_SHAPE_SNAPSHOTS
         PRAGMA_SHAPE_BRANCH_SWEEP
         PRAGMA_SHAPE_EXPLAIN
         PRAGMA_SHAPE_EXPLAIN_QP
         sql-stmt-init-fixed-meta!
         sql-pragma-set-cols!
         sql-pragma-parse-bool
         sql-pragma-parse-sync
         sql-pragma-parse-cache-sets
         sql-pragma-parse-sync-ms
         sql-pragma-parse-max-stale
         sql-pragma-parse-integrity-arg
         sql-pragma-find-index-slot
         sql-pragma-emit-table-info!
         sql-pragma-emit-view-info!
         sql-pragma-push-db-entry!
         sql-pragma-emit-index-list!
         sql-pragma-emit-fk-one!
         sql-pragma-emit-fts-info!
         sql-pragma-emit-vec-info!
         sql-pragma-exec-search-info-tx!
         sql-pragma-exec-search-info-eng!
         sql-pragma-exec-engine!
         sql-pragma-push-ints-2!
         sql-pragma-push-ints-3!
         sql-pragma-push-ints-5!
         sql-pragma-push-ints-8!
         sql-master-init-cols!
         sql-master-push-table!
         sql-master-push-schema-objs!
         MetaResolve
         MetaPushTableStar
         MetaLookupTableCol
         MetaExpandView
         sql-meta-push-table-star!
         sql-meta-push-table-col!
         sql-stmt-resolve-col-meta!
         PragmaSetErr
         PragmaDbIntOp
         PragmaDbList
         PragmaTableInfo
         PragmaIndexList
         PragmaFkList
         PragmaSearchInfo
         PragmaSpecial
         sql-pragma-exec-all!)

;; Fixed column-shape enum matching `pragma.brk` & `explain.brk`
(define-const PRAGMA_SHAPE_TABLE_INFO       : i32 1)
(define-const PRAGMA_SHAPE_TABLE_XINFO      : i32 2)
(define-const PRAGMA_SHAPE_FTS_INFO         : i32 3)
(define-const PRAGMA_SHAPE_VEC_INFO         : i32 4)
(define-const PRAGMA_SHAPE_DATABASE_LIST    : i32 5)
(define-const PRAGMA_SHAPE_INDEX_LIST       : i32 6)
(define-const PRAGMA_SHAPE_FK_LIST          : i32 7)
(define-const PRAGMA_SHAPE_WAL_CHECKPOINT   : i32 8)
(define-const PRAGMA_SHAPE_MVCC_STATS       : i32 9)
(define-const PRAGMA_SHAPE_PAGE_CACHE_STATS : i32 10)
(define-const PRAGMA_SHAPE_SYNC_REMOTE      : i32 11)
(define-const PRAGMA_SHAPE_BRANCHES         : i32 12)
(define-const PRAGMA_SHAPE_SNAPSHOTS        : i32 13)
(define-const PRAGMA_SHAPE_BRANCH_SWEEP     : i32 14)
(define-const PRAGMA_SHAPE_EXPLAIN          : i32 15)
(define-const PRAGMA_SHAPE_EXPLAIN_QP       : i32 16)

;; Compile-time ASCII case-insensitive equality against a string literal
(define-syntax (slice-ci-eq-lit? stx)
  (syntax-case stx ()
    [(_ s n str)
     (let* ([bs (bytes->list (string->bytes/utf-8 (syntax-e #'str)))]
            [len (length bs)]
            [checks
             (for/list ([b (in-list bs)] [i (in-naturals)])
               (define lo (if (and (>= b 65) (<= b 90)) (+ b 32) b))
               #`(= (ascii-lower (slice-ref s #,(datum->syntax stx i)))
                    (trunc u8 #,(datum->syntax stx lo))))])
       #`(and (= n #,(datum->syntax stx len))
              #,@checks))]))

;; Compile-time push of a literal column name into `SqlStmtMeta`
(define-syntax (meta-push-lit! stx)
  (syntax-case stx ()
    [(_ m str)
     (let* ([bs (bytes->list (string->bytes/utf-8 (syntax-e #'str)))]
            [len (length bs)])
       #`(let ([arr : (Array u8 #,(datum->syntax stx len)) (array-make #,@(map (lambda (b) (datum->syntax stx b)) bs))]
               [nil : (Array u8 1) (array-make 0)])
           (let-view ([ns (array-slice arr)] [es (array-slice nil)])
             (let-view ([e0 (sub-slice es 0 0)])
               (sql-stmt-meta-push! m ns #,(datum->syntax stx len) #t
                                    e0 0 #f e0 0 #f e0 0 #f e0 0 #f)))))]))

;; Compile-time set column name on `SqlResultColumns`
(define-syntax (col-set-lit! stx)
  (syntax-case stx ()
    [(_ cols i str)
     (let* ([bs (bytes->list (string->bytes/utf-8 (syntax-e #'str)))]
            [len (length bs)])
       #`(let ([arr : (Array u8 #,(datum->syntax stx len)) (array-make #,@(map (lambda (b) (datum->syntax stx b)) bs))])
           (with-view #:mut ([vs cols -> values])
             (let-view #:mut ([(cs cn) (boxed-slice-mut-view vs)])
               (let-view ([ns (array-slice arr)])
                 (ignore (sql-column-name! cs cn i ns #,(datum->syntax stx len) #t)))))))]))

;; Compile-time text `SqlResultCell` from literal
(define-syntax (text-cell-lit stx)
  (syntax-case stx ()
    [(_ str)
     (let* ([bs (bytes->list (string->bytes/utf-8 (syntax-e #'str)))]
            [len (length bs)])
       (if (= len 0)
           #'(let ([nil : (Array u8 1) (array-make 0)])
               (let-view ([es (array-slice nil)])
                 (let-view ([e0 (sub-slice es 0 0)])
                   (sql-result-copy 3 0 e0 0))))
           #`(let ([arr : (Array u8 #,(datum->syntax stx len)) (array-make #,@(map (lambda (b) (datum->syntax stx b)) bs))])
               (let-view ([ns (array-slice arr)])
                 (sql-result-copy 3 0 ns #,(datum->syntax stx len))))))]))

(define-fn (ascii-lower [c : u8]) -> u8 #:inline always
  (if (and (>= c 65) (<= c 90)) (+ c 32) c))

(define-fn (int-cell [x : i64]) -> SqlResultCell #:inline always
  (SqlResultCell 1 #f 0 #f (ValNum #:i x) (vec-into-boxed-slice (vec-new #:types (u8)))))

(define-fn (bytes-cstr-prefix-len [b : (Ref Bytes)]) -> u64
  (let-view ([(s n) (bytes-slice b)])
    (loop ([i : u64 0]) #:invariant (<= i n)
      (if (and (< i n) (!= (slice-ref s i) 0))
          (recur (+! i 1))
          i))))

(define-fn (text-cell-from-schema-bytes [b : (Ref Bytes)]) -> SqlResultCell
  (let ([clen (bytes-cstr-prefix-len b)])
    (let-view ([(s n) (bytes-slice b)])
      (let ([take (min clen n)])
        (let-view ([sub (sub-slice s 0 take)])
          (sql-result-copy 3 0 sub take))))))

(define-fn (push-cells-row! [rows : (Mut SqlResultRows)] [cells : (Vec SqlResultCell)]
                            [rowid : i64]) -> Unit
  (var [row : SqlResultRow (SqlResultRow (vec-into-boxed-slice cells) rowid #f)])
  (sql-results-push! rows row))

;; ============================================================================
;; 1. Fixed Statement Column Metadata (`stmt-ensure-col-meta`)
;; ============================================================================

(define-fn (sql-stmt-init-fixed-meta! [kind : i32]
                                      [pname : (Ref (Slice u8 pn))] [pn : u64]
                                      [has-pname : bool] [has-arg : bool]
                                      [meta : (Mut SqlStmtMeta)]) -> Unit
  (cond
    [(= kind STMT_EXPLAIN)
     (meta-push-lit! meta "addr")
     (meta-push-lit! meta "opcode")
     (meta-push-lit! meta "p1")
     (meta-push-lit! meta "p2")
     (meta-push-lit! meta "p3")
     (meta-push-lit! meta "p4")
     (meta-push-lit! meta "p5")
     (meta-push-lit! meta "comment")]
    [(= kind STMT_EXPLAIN_QP)
     (meta-push-lit! meta "id")
     (meta-push-lit! meta "parent")
     (meta-push-lit! meta "notused")
     (meta-push-lit! meta "detail")]
    [(and (= kind STMT_PRAGMA) has-pname)
     (cond
       [(slice-ci-eq-lit? pname pn "table_info")
        (meta-push-lit! meta "cid")
        (meta-push-lit! meta "name")
        (meta-push-lit! meta "type")
        (meta-push-lit! meta "notnull")
        (meta-push-lit! meta "dflt_value")
        (meta-push-lit! meta "pk")]
       [(slice-ci-eq-lit? pname pn "table_xinfo")
        (meta-push-lit! meta "cid")
        (meta-push-lit! meta "name")
        (meta-push-lit! meta "type")
        (meta-push-lit! meta "notnull")
        (meta-push-lit! meta "dflt_value")
        (meta-push-lit! meta "pk")
        (meta-push-lit! meta "hidden")]
       [(slice-ci-eq-lit? pname pn "database_list")
        (meta-push-lit! meta "seq")
        (meta-push-lit! meta "name")
        (meta-push-lit! meta "file")]
       [(slice-ci-eq-lit? pname pn "index_list")
        (meta-push-lit! meta "seq")
        (meta-push-lit! meta "name")
        (meta-push-lit! meta "unique")
        (meta-push-lit! meta "origin")
        (meta-push-lit! meta "partial")]
       [(slice-ci-eq-lit? pname pn "foreign_key_list")
        (meta-push-lit! meta "id")
        (meta-push-lit! meta "seq")
        (meta-push-lit! meta "table")
        (meta-push-lit! meta "from")
        (meta-push-lit! meta "to")
        (meta-push-lit! meta "on_update")
        (meta-push-lit! meta "on_delete")
        (meta-push-lit! meta "match")]
       [(slice-ci-eq-lit? pname pn "wal_checkpoint")
        (meta-push-lit! meta "busy")
        (meta-push-lit! meta "log")
        (meta-push-lit! meta "checkpointed")]
       [(slice-ci-eq-lit? pname pn "mvcc_stats")
        (meta-push-lit! meta "commits")
        (meta-push-lit! meta "conflicts")
        (meta-push-lit! meta "commit_seq")]
       [(slice-ci-eq-lit? pname pn "page_cache_stats")
        (meta-push-lit! meta "hits")
        (meta-push-lit! meta "misses")
        (meta-push-lit! meta "evictions")
        (meta-push-lit! meta "resident")
        (meta-push-lit! meta "capacity")
        (meta-push-lit! meta "pages_written")
        (meta-push-lit! meta "pages_recycled")
        (meta-push-lit! meta "fsyncs")]
       [(slice-ci-eq-lit? pname pn "journal_mode")
        (meta-push-lit! meta "journal_mode")]
       [(slice-ci-eq-lit? pname pn "busy_timeout")
        (meta-push-lit! meta "timeout")]
       [(slice-ci-eq-lit? pname pn "integrity_check")
        (meta-push-lit! meta "integrity_check")]
       [(slice-ci-eq-lit? pname pn "quick_check")
        (meta-push-lit! meta "quick_check")]
       [(slice-ci-eq-lit? pname pn "fts_optimize")
        (meta-push-lit! meta "wand_blocks")]
       [(slice-ci-eq-lit? pname pn "fts_info")
        (meta-push-lit! meta "name")
        (meta-push-lit! meta "stemmer")
        (meta-push-lit! meta "docs")
        (meta-push-lit! meta "wand_blocks")
        (meta-push-lit! meta "dirty_overrides")]
       [(slice-ci-eq-lit? pname pn "vec_info")
        (meta-push-lit! meta "name")
        (meta-push-lit! meta "kind")
        (meta-push-lit! meta "dims")
        (meta-push-lit! meta "metric")
        (meta-push-lit! meta "quant")
        (meta-push-lit! meta "lists")
        (meta-push-lit! meta "nprobe")
        (meta-push-lit! meta "centroids")
        (meta-push-lit! meta "clustered_rows")
        (meta-push-lit! meta "delta_rows")]
       [(slice-ci-eq-lit? pname pn "sync_remote")
        (meta-push-lit! meta "updated")
        (meta-push-lit! meta "commit_seq")]
       [(slice-ci-eq-lit? pname pn "branches")
        (meta-push-lit! meta "name")
        (meta-push-lit! meta "parent")
        (meta-push-lit! meta "parent_is_snapshot")
        (meta-push-lit! meta "fork_txid")
        (meta-push-lit! meta "created_at_ms")]
       [(slice-ci-eq-lit? pname pn "snapshots")
        (meta-push-lit! meta "name")
        (meta-push-lit! meta "source_branch")
        (meta-push-lit! meta "txid")
        (meta-push-lit! meta "created_at_ms")]
       [(slice-ci-eq-lit? pname pn "branch_sweep")
        (meta-push-lit! meta "branches_scanned")
        (meta-push-lit! meta "snapshots_scanned")
        (meta-push-lit! meta "live_segs")
        (meta-push-lit! meta "segs_deleted")
        (meta-push-lit! meta "heads_deleted")]
       [(and (not has-arg)
             (or (slice-ci-eq-lit? pname pn "cache_size")
                 (slice-ci-eq-lit? pname pn "synchronous")
                 (slice-ci-eq-lit? pname pn "fullfsync")
                 (slice-ci-eq-lit? pname pn "foreign_keys")
                 (slice-ci-eq-lit? pname pn "defer_foreign_keys")
                 (slice-ci-eq-lit? pname pn "user_version")
                 (slice-ci-eq-lit? pname pn "page_size")
                 (slice-ci-eq-lit? pname pn "encoding")
                 (slice-ci-eq-lit? pname pn "sync_ms")
                 (slice-ci-eq-lit? pname pn "max_stale_ms")))
        (let ([nil : (Array u8 1) (array-make 0)])
          (let-view ([es (array-slice nil)])
            (let-view ([e0 (sub-slice es 0 0)])
              (sql-stmt-meta-push! meta pname pn #t e0 0 #f e0 0 #f e0 0 #f e0 0 #f))))]
       [else (void)])]
    [else (void)]))

;; ============================================================================
;; 2. Fixed ResultSet Column Header Shapes
;; ============================================================================

(define-fn (sql-pragma-set-cols! [shape : i32] [cols : (Mut SqlResultColumns)]) -> Unit
  (switch shape
    [PRAGMA_SHAPE_TABLE_INFO
     (sql-columns-init! cols 6)
     (col-set-lit! cols 0 "cid")
     (col-set-lit! cols 1 "name")
     (col-set-lit! cols 2 "type")
     (col-set-lit! cols 3 "notnull")
     (col-set-lit! cols 4 "dflt_value")
     (col-set-lit! cols 5 "pk")]
    [PRAGMA_SHAPE_TABLE_XINFO
     (sql-columns-init! cols 7)
     (col-set-lit! cols 0 "cid")
     (col-set-lit! cols 1 "name")
     (col-set-lit! cols 2 "type")
     (col-set-lit! cols 3 "notnull")
     (col-set-lit! cols 4 "dflt_value")
     (col-set-lit! cols 5 "pk")
     (col-set-lit! cols 6 "hidden")]
    [PRAGMA_SHAPE_FTS_INFO
     (sql-columns-init! cols 5)
     (col-set-lit! cols 0 "name")
     (col-set-lit! cols 1 "stemmer")
     (col-set-lit! cols 2 "docs")
     (col-set-lit! cols 3 "wand_blocks")
     (col-set-lit! cols 4 "dirty_overrides")]
    [PRAGMA_SHAPE_VEC_INFO
     (sql-columns-init! cols 10)
     (col-set-lit! cols 0 "name")
     (col-set-lit! cols 1 "kind")
     (col-set-lit! cols 2 "dims")
     (col-set-lit! cols 3 "metric")
     (col-set-lit! cols 4 "quant")
     (col-set-lit! cols 5 "lists")
     (col-set-lit! cols 6 "nprobe")
     (col-set-lit! cols 7 "centroids")
     (col-set-lit! cols 8 "clustered_rows")
     (col-set-lit! cols 9 "delta_rows")]
    [PRAGMA_SHAPE_DATABASE_LIST
     (sql-columns-init! cols 3)
     (col-set-lit! cols 0 "seq")
     (col-set-lit! cols 1 "name")
     (col-set-lit! cols 2 "file")]
    [PRAGMA_SHAPE_INDEX_LIST
     (sql-columns-init! cols 5)
     (col-set-lit! cols 0 "seq")
     (col-set-lit! cols 1 "name")
     (col-set-lit! cols 2 "unique")
     (col-set-lit! cols 3 "origin")
     (col-set-lit! cols 4 "partial")]
    [PRAGMA_SHAPE_FK_LIST
     (sql-columns-init! cols 8)
     (col-set-lit! cols 0 "id")
     (col-set-lit! cols 1 "seq")
     (col-set-lit! cols 2 "table")
     (col-set-lit! cols 3 "from")
     (col-set-lit! cols 4 "to")
     (col-set-lit! cols 5 "on_update")
     (col-set-lit! cols 6 "on_delete")
     (col-set-lit! cols 7 "match")]
    [PRAGMA_SHAPE_WAL_CHECKPOINT
     (sql-columns-init! cols 3)
     (col-set-lit! cols 0 "busy")
     (col-set-lit! cols 1 "log")
     (col-set-lit! cols 2 "checkpointed")]
    [PRAGMA_SHAPE_MVCC_STATS
     (sql-columns-init! cols 3)
     (col-set-lit! cols 0 "commits")
     (col-set-lit! cols 1 "conflicts")
     (col-set-lit! cols 2 "commit_seq")]
    [PRAGMA_SHAPE_PAGE_CACHE_STATS
     (sql-columns-init! cols 8)
     (col-set-lit! cols 0 "hits")
     (col-set-lit! cols 1 "misses")
     (col-set-lit! cols 2 "evictions")
     (col-set-lit! cols 3 "resident")
     (col-set-lit! cols 4 "capacity")
     (col-set-lit! cols 5 "pages_written")
     (col-set-lit! cols 6 "pages_recycled")
     (col-set-lit! cols 7 "fsyncs")]
    [PRAGMA_SHAPE_SYNC_REMOTE
     (sql-columns-init! cols 2)
     (col-set-lit! cols 0 "updated")
     (col-set-lit! cols 1 "commit_seq")]
    [PRAGMA_SHAPE_BRANCHES
     (sql-columns-init! cols 5)
     (col-set-lit! cols 0 "name")
     (col-set-lit! cols 1 "parent")
     (col-set-lit! cols 2 "parent_is_snapshot")
     (col-set-lit! cols 3 "fork_txid")
     (col-set-lit! cols 4 "created_at_ms")]
    [PRAGMA_SHAPE_SNAPSHOTS
     (sql-columns-init! cols 4)
     (col-set-lit! cols 0 "name")
     (col-set-lit! cols 1 "source_branch")
     (col-set-lit! cols 2 "txid")
     (col-set-lit! cols 3 "created_at_ms")]
    [PRAGMA_SHAPE_BRANCH_SWEEP
     (sql-columns-init! cols 5)
     (col-set-lit! cols 0 "branches_scanned")
     (col-set-lit! cols 1 "snapshots_scanned")
     (col-set-lit! cols 2 "live_segs")
     (col-set-lit! cols 3 "segs_deleted")
     (col-set-lit! cols 4 "heads_deleted")]
    [PRAGMA_SHAPE_EXPLAIN
     (sql-columns-init! cols 8)
     (col-set-lit! cols 0 "addr")
     (col-set-lit! cols 1 "opcode")
     (col-set-lit! cols 2 "p1")
     (col-set-lit! cols 3 "p2")
     (col-set-lit! cols 4 "p3")
     (col-set-lit! cols 5 "p4")
     (col-set-lit! cols 6 "p5")
     (col-set-lit! cols 7 "comment")]
    [PRAGMA_SHAPE_EXPLAIN_QP
     (sql-columns-init! cols 4)
     (col-set-lit! cols 0 "id")
     (col-set-lit! cols 1 "parent")
     (col-set-lit! cols 2 "notused")
     (col-set-lit! cols 3 "detail")]
    [else (void)]))

;; ============================================================================
;; 3. Pure PRAGMA Argument Parsers
;; ============================================================================

(define-fn (pragma-space? [c : u8]) -> bool #:inline always
  (or (= c 32) (= c 9) (= c 10) (= c 11) (= c 12) (= c 13)))

(define-fn (parse-i64-dec [s : (Ref (Slice u8 n))] [n : u64]
                          [out-val : (Mut i64)] [out-exact : (Mut bool)]) -> Unit
  (let ([p0 (loop ([i : u64 0]) #:invariant (<= i n)
              (if (and (< i n) (pragma-space? (slice-ref s i)))
                  (recur (+! i 1))
                  i))])
    (when (>= p0 n)
      (mut-set! out-val 0)
      (mut-set! out-exact #f)
      (return))
    (let* ([c0 (slice-ref s p0)]
           [neg (= c0 45)]
           [p1 (if (or (= c0 45) (= c0 43)) (+! p0 1) p0)])
      (var [acc : u64 0])
      (var [ovf : bool #f])
      (var [digits : u64 0])
      (let ([end-p
             (loop ([i : u64 p1]) #:invariant (<= i n)
               (if (< i n)
                   (let ([c (slice-ref s i)])
                     (if (and (>= c 48) (<= c 57))
                         (let ([d (zext u64 (- c 48))]
                               [lim : u64 (if neg #x8000000000000000 #x7fffffffffffffff)])
                           (set! digits (+ digits 1))
                           (if (or (> acc (/ lim 10))
                                   (and (= acc (/ lim 10)) (> d (rem lim 10))))
                               (set! ovf #t)
                               (set! acc (+ (* acc 10) d)))
                           (recur (+! i 1)))
                         i))
                   i))])
        (mut-set! out-exact (and (> digits 0) (= end-p n)))
        (cond
          [(= digits 0) (mut-set! out-val 0)]
          [ovf (mut-set! out-val (if neg -9223372036854775808 9223372036854775807))]
          [neg (mut-set! out-val (- 0 (zext i64 acc)))]
          [else (mut-set! out-val (zext i64 acc))])))))

;; Returns 1 for ON/1/TRUE/YES, 0 for OFF/0/FALSE/NO, -1 otherwise.
(define-fn (sql-pragma-parse-bool [s : (Ref (Slice u8 n))] [n : u64]) -> i32
  (cond
    [(or (slice-ci-eq-lit? s n "ON")
         (slice-ci-eq-lit? s n "1")
         (slice-ci-eq-lit? s n "TRUE")
         (slice-ci-eq-lit? s n "YES")) 1]
    [(or (slice-ci-eq-lit? s n "OFF")
         (slice-ci-eq-lit? s n "0")
         (slice-ci-eq-lit? s n "FALSE")
         (slice-ci-eq-lit? s n "NO")) 0]
    [else -1]))

;; Returns 0..3 for OFF/NORMAL/FULL/EXTRA, -1 otherwise.
(define-fn (sql-pragma-parse-sync [s : (Ref (Slice u8 n))] [n : u64]) -> i32
  (cond
    [(or (slice-ci-eq-lit? s n "OFF")
         (slice-ci-eq-lit? s n "0")
         (slice-ci-eq-lit? s n "FALSE")) 0]
    [(or (slice-ci-eq-lit? s n "NORMAL")
         (slice-ci-eq-lit? s n "1")
         (slice-ci-eq-lit? s n "TRUE")) 1]
    [(or (slice-ci-eq-lit? s n "FULL")
         (slice-ci-eq-lit? s n "2")) 2]
    [(or (slice-ci-eq-lit? s n "EXTRA")
         (slice-ci-eq-lit? s n "3")) 3]
    [else -1]))

;; Parse `PRAGMA cache_size = N` into CoW cache set count (min 4).
(define-fn (sql-pragma-parse-cache-sets [s : (Ref (Slice u8 n))] [n : u64]) -> u64
  (var [req : i64 0])
  (var [exact : bool #f])
  (parse-i64-dec s n req exact)
  (let* ([pages : u64
          (if (< req 0)
              (let ([kib : u64 (if (= req -9223372036854775808)
                                   #x8000000000000000
                                   (zext u64 (- 0 req)))])
                (/ kib 4))
              (zext u64 req))]
         [max-p : u64 (- #xffffffffffffffff 3)]
         [sets : u64 (if (> pages max-p)
                         (/ #xffffffffffffffff 4)
                         (/ (+ pages 3) 4))])
    (if (< sets 4) 4 sets)))

;; Parse `PRAGMA sync_ms = N` clamped to [0, 3600000].
(define-fn (sql-pragma-parse-sync-ms [s : (Ref (Slice u8 n))] [n : u64]) -> u32
  (var [req : i64 0])
  (var [exact : bool #f])
  (parse-i64-dec s n req exact)
  (cond
    [(< req 0) 0]
    [(> req 3600000) 3600000]
    [else (trunc u32 req)]))

;; Parse `PRAGMA max_stale_ms = ...` (`OFF`/`NONE`/`DISABLED` or negative -> #xFFFFFFFF).
(define-fn (sql-pragma-parse-max-stale [s : (Ref (Slice u8 n))] [n : u64]) -> u32
  (when (or (slice-ci-eq-lit? s n "OFF")
            (slice-ci-eq-lit? s n "NONE")
            (slice-ci-eq-lit? s n "DISABLED"))
    (return #xffffffff))
  (var [req : i64 0])
  (var [exact : bool #f])
  (parse-i64-dec s n req exact)
  (cond
    [(< req 0) #xffffffff]
    [(> req 3600000) 3600000]
    [else (trunc u32 req)]))

;; Returns #t if `s` is an integer argument (updating `out-max` if > 0), #f if table name.
(define-fn (sql-pragma-parse-integrity-arg [s : (Ref (Slice u8 n))] [n : u64]
                                           [out-max : (Mut i32)]) -> bool
  (var [val : i64 0])
  (var [exact : bool #f])
  (parse-i64-dec s n val exact)
  (when exact
    (when (> val 0)
      (mut-set! out-max (if (> val 2147483647) 2147483647 (trunc i32 val))))
    (return #t))
  #f)

;; ============================================================================
;; 4. Catalog Introspection & Row Emitters
;; ============================================================================

;; Find index slot matching `name` (case-insensitive) whose `index-kind` bit is in `kind-mask`.
(define-fn (sql-pragma-find-index-slot [indexes : (Ref SqlIndexes)]
                                       [name : (Ref (Slice u8 n))] [n : u64]
                                       [kind-mask : u32] [need-engine-id : bool]) -> i32
  (with-view ([items indexes -> entries])
    (let-view ([(xs count) (vec-slice items)])
      (loop ([i : u64 0]) #:invariant (<= i count)
        (if (< i count)
            (let ([hit
                   (let-view ([entry (slice-at xs i)] [im (shared-deref entry)])
                     (let ([k (zext u32 (field im index-kind))])
                       (and (< k 32)
                            (!= (bitand kind-mask (shl 1 k)) 0)
                            (or (not need-engine-id) (>= (field im engine-idx-id) 0))
                            (with-view ([nm im -> name])
                              (schema-identifier=? nm name n)))))])
              (if hit (trunc i32 i) (recur (+! i 1))))
            -1)))))

;; Emit all rows for `PRAGMA table_info(t)` / `PRAGMA table_xinfo(t)` from `SqlTable`.
(define-fn (sql-pragma-emit-table-info! [tbl : (Ref SqlTable)] [is-xinfo : bool]
                                        [rows : (Mut SqlResultRows)]) -> Unit
  (let ([n-pk (field (field tbl layout) n-pk-cols)]
        [pk-cols (field (field tbl layout) pk-cols)])
    (with-view ([cols tbl -> cols])
      (let-view ([(cs nc) (vec-slice cols)])
        (var [cid : i64 0])
        (for-index ([i nc])
          (let-view ([c (slice-at cs i)])
            (let ([gk (field c gen-kind)])
              (when (or is-xinfo (= gk GEN_NONE))
                (let ([cells (vec-with-cap #:types (SqlResultCell) (if is-xinfo 7 6))]
                      [pk-ord
                       (let* ([npk : u64 (if (> n-pk 0) (zext u64 n-pk) 0)]
                              [lim (min npk 16)])
                         (loop ([p : u64 0]) #:invariant (<= p lim)
                           (if (< p lim)
                               (if (= (sext i64 (array-ref pk-cols p)) (zext i64 i))
                                   (+ (zext i64 p) 1)
                                   (recur (+! p 1)))
                               0)))])
                  (vec-push! cells (int-cell (if is-xinfo (zext i64 i) cid)))
                  (with-view ([nm c -> name])
                    (vec-push! cells (text-cell-from-schema-bytes nm)))
                  (with-view ([tn c -> type-name])
                    (vec-push! cells (text-cell-from-schema-bytes tn)))
                  (vec-push! cells (int-cell (if (field c not-null) 1 0)))
                  (if (field c has-default)
                      (with-view ([ds c -> default-sql])
                        (vec-push! cells (text-cell-from-schema-bytes ds)))
                      (vec-push! cells (sql-null-cell)))
                  (vec-push! cells (int-cell pk-ord))
                  (when is-xinfo
                    (let ([hid : i64 (cond [(= gk GEN_VIRTUAL) 2] [(= gk GEN_STORED) 3] [else 0])])
                      (vec-push! cells (int-cell hid))))
                  (push-cells-row! rows cells cid)
                  (set! cid (+ cid 1)))))))))))

;; Emit all rows for `PRAGMA index_list(t)` from `SqlTable` + `SqlIndexes`.
(define-fn (sql-pragma-emit-index-list! [tbl : (Ref SqlTable)] [indexes : (Ref SqlIndexes)]
                                        [rows : (Mut SqlResultRows)]) -> Unit
  (with-view ([tlower tbl -> lower-name] [items indexes -> entries])
    (let-view ([(xs count) (vec-slice items)])
      (var [seq : i64 0])
      (for-index ([i count])
        (let-view ([entry (slice-at xs i)] [im (shared-deref entry)])
          (when (with-view ([itbl im -> tbl-lower]) (bytes-eq itbl tlower))
            (let ([cells (vec-with-cap #:types (SqlResultCell) 5)])
              (vec-push! cells (int-cell seq))
              (with-view ([nm im -> name])
                (vec-push! cells (text-cell-from-schema-bytes nm)))
              (vec-push! cells (int-cell (if (field im is-unique) 1 0)))
              (vec-push! cells
                (cond
                  [(field im is-pk-autoindex) (text-cell-lit "pk")]
                  [(field im is-autoindex) (text-cell-lit "u")]
                  [else (text-cell-lit "c")]))
              (vec-push! cells (int-cell (if (field im is-partial) 1 0)))
              (push-cells-row! rows cells seq)
              (set! seq (+ seq 1)))))))))

(define-fn (fk-action-cell [a : i32]) -> SqlResultCell
  (switch a
    [2    (text-cell-lit "CASCADE")]
    [3    (text-cell-lit "SET NULL")]
    [4    (text-cell-lit "SET DEFAULT")]
    [1    (text-cell-lit "RESTRICT")]
    [else (text-cell-lit "NO ACTION")]))

;; Emit all rows for one ForeignKeyDef (index `fi`) of `PRAGMA foreign_key_list(t)`.
(define-fn (sql-pragma-emit-fk-one! [tm : (Ref SqlTable)] [fi : i32]
                                    [ptm : (Ref SqlTable)] [has-ptm : bool]
                                    [ridx : (Mut i32)] [rows : (Mut SqlResultRows)]) -> Unit
  (when (< fi 0) (return))
  (let ([fi-u (zext u64 fi)])
    (with-view ([fks tm -> fks] [tcols tm -> cols] [pcols ptm -> cols])
      (let-view ([(fs nf) (vec-slice fks)]
                 [(tcs ntc) (vec-slice tcols)]
                 [(pcs npc) (vec-slice pcols)])
        (when (>= fi-u nf) (return))
        (let-view ([fk (slice-at fs fi-u)])
          (let* ([ncols-i (field fk n-cols)]
                 [ncols (if (> ncols-i 0) (min (zext u64 ncols-i) 16) 0)]
                 [child-cols (field fk child-cols)]
                 [on-upd (field fk on-update)]
                 [on-del (field fk on-delete)]
                 [p-npk (field (field ptm layout) n-pk-cols)]
                 [p-pkcols (field (field ptm layout) pk-cols)])
            (with-view ([ptbl fk -> parent-table] [fpcols fk -> parent-cols])
              (let-view ([(fpcs nfpc) (vec-slice fpcols)])
                (for-index ([k ncols])
                  (let ([cells (vec-with-cap #:types (SqlResultCell) 8)]
                        [cc (array-ref child-cols k)])
                    (vec-push! cells (int-cell (sext i64 fi)))
                    (vec-push! cells (int-cell (zext i64 k)))
                    (vec-push! cells (text-cell-from-schema-bytes ptbl))
                    (if (and (>= cc 0) (< (zext u64 cc) ntc))
                        (let-view ([tc (slice-at tcs (zext u64 cc))])
                          (with-view ([cn tc -> name])
                            (vec-push! cells (text-cell-from-schema-bytes cn))))
                        (vec-push! cells (text-cell-lit "")))
                    (cond
                      [(and (< k nfpc)
                            (let-view ([pc (slice-at fpcs k)]) (> (bytes-len pc) 0)))
                       (let-view ([pc (slice-at fpcs k)])
                         (vec-push! cells (text-cell-from-schema-bytes pc)))]
                      [(and has-ptm (> p-npk 0) (< k (min (zext u64 p-npk) 16)))
                       (let ([pkc (array-ref p-pkcols k)])
                         (if (and (>= pkc 0) (< (zext u64 pkc) npc))
                             (let-view ([pcol (slice-at pcs (zext u64 pkc))])
                               (with-view ([pcn pcol -> name])
                                 (vec-push! cells (text-cell-from-schema-bytes pcn))))
                             (vec-push! cells (sql-null-cell))))]
                      [else (vec-push! cells (sql-null-cell))])
                    (vec-push! cells (fk-action-cell on-upd))
                    (vec-push! cells (fk-action-cell on-del))
                    (vec-push! cells (text-cell-lit "NONE"))
                    (let ([rid (deref ridx)])
                      (mut-set! ridx (+ rid 1))
                      (var [row : SqlResultRow (SqlResultRow (vec-into-boxed-slice cells) (sext i64 rid) #f)])
                      (sql-results-push! rows row))))))))))))

;; Emit 1 row for `PRAGMA fts_info(idx)`.
(define-fn (sql-pragma-emit-fts-info! [im : (Ref SqlIndex)]
                                      [ndocs : u64] [nblks : u64] [ndirty : u64]
                                      [rows : (Mut SqlResultRows)]) -> Unit
  (let ([cells (vec-with-cap #:types (SqlResultCell) 5)]
        [st (field im fts-stemmer)])
    (with-view ([nm im -> name])
      (vec-push! cells (text-cell-from-schema-bytes nm)))
    (vec-push! cells
      (cond
        [(= st FTS_OPT_STEM_PORTER) (text-cell-lit "porter")]
        [(= st FTS_OPT_STEM_CODE) (text-cell-lit "code")]
        [else (text-cell-lit "none")]))
    (vec-push! cells (int-cell (zext i64 ndocs)))
    (vec-push! cells (int-cell (zext i64 nblks)))
    (vec-push! cells (int-cell (zext i64 ndirty)))
    (push-cells-row! rows cells 0)))

;; Emit 1 row for `PRAGMA vec_info(idx)`.
(define-fn (sql-pragma-emit-vec-info! [im : (Ref SqlIndex)]
                                      [ncent : u32] [nclus : u64] [ndelt : u64]
                                      [rows : (Mut SqlResultRows)]) -> Unit
  (let ([cells (vec-with-cap #:types (SqlResultCell) 10)]
        [ik (field im index-kind)]
        [mt (field im vec-metric)]
        [qt (field im vec-quant)])
    (with-view ([nm im -> name])
      (vec-push! cells (text-cell-from-schema-bytes nm)))
    (vec-push! cells
      (if (= ik IDX_KIND_VEC_IVF) (text-cell-lit "vec_ivf") (text-cell-lit "vec_flat")))
    (vec-push! cells (int-cell (zext i64 (field im vec-dims))))
    (vec-push! cells
      (cond
        [(= mt VEC_OPT_METRIC_L2) (text-cell-lit "l2")]
        [(= mt VEC_OPT_METRIC_DOT) (text-cell-lit "dot")]
        [else (text-cell-lit "cosine")]))
    (vec-push! cells
      (cond
        [(= qt VEC_OPT_QUANT_F16) (text-cell-lit "f16")]
        [(= qt VEC_OPT_QUANT_SQ8) (text-cell-lit "sq8")]
        [(= qt VEC_OPT_QUANT_BIT) (text-cell-lit "bit")]
        [else (text-cell-lit "f32")]))
    (vec-push! cells (int-cell (zext i64 (field im vec-lists))))
    (vec-push! cells (int-cell (zext i64 (field im vec-nprobe))))
    (vec-push! cells (int-cell (zext i64 ncent)))
    (vec-push! cells (int-cell (zext i64 nclus)))
    (vec-push! cells (int-cell (zext i64 ndelt)))
    (push-cells-row! rows cells 0)))

;; Compact integer-row pushers for stats pragmas
(define-fn (sql-pragma-push-ints-2! [rows : (Mut SqlResultRows)] [a : i64] [b : i64]) -> Unit
  (let ([cells (vec-with-cap #:types (SqlResultCell) 2)])
    (vec-push! cells (int-cell a))
    (vec-push! cells (int-cell b))
    (push-cells-row! rows cells 0)))

(define-fn (sql-pragma-push-ints-3! [rows : (Mut SqlResultRows)] [a : i64] [b : i64] [c : i64]) -> Unit
  (let ([cells (vec-with-cap #:types (SqlResultCell) 3)])
    (vec-push! cells (int-cell a))
    (vec-push! cells (int-cell b))
    (vec-push! cells (int-cell c))
    (push-cells-row! rows cells 0)))

(define-fn (sql-pragma-push-ints-5! [rows : (Mut SqlResultRows)]
                                    [a : i64] [b : i64] [c : i64] [d : i64] [e : i64]
                                    [rid : i64]) -> Unit
  (let ([cells (vec-with-cap #:types (SqlResultCell) 5)])
    (vec-push! cells (int-cell a))
    (vec-push! cells (int-cell b))
    (vec-push! cells (int-cell c))
    (vec-push! cells (int-cell d))
    (vec-push! cells (int-cell e))
    (push-cells-row! rows cells rid)))

(define-fn (sql-pragma-push-ints-8! [rows : (Mut SqlResultRows)]
                                    [a : i64] [b : i64] [c : i64] [d : i64]
                                    [e : i64] [f : i64] [g : i64] [h : i64]) -> Unit
  (let ([cells (vec-with-cap #:types (SqlResultCell) 8)])
    (vec-push! cells (int-cell a))
    (vec-push! cells (int-cell b))
    (vec-push! cells (int-cell c))
    (vec-push! cells (int-cell d))
    (vec-push! cells (int-cell e))
    (vec-push! cells (int-cell f))
    (vec-push! cells (int-cell g))
    (vec-push! cells (int-cell h))
    (push-cells-row! rows cells 0)))

;; ============================================================================
;; 5. View Introspection, Database List, Search Info & Engine PRAGMA Dispatcher
;; ============================================================================

(define-fn (pragma-push-int-1! [rows : (Mut SqlResultRows)] [x : i64]) -> Unit
  (let ([cells (vec-with-cap #:types (SqlResultCell) 1)])
    (vec-push! cells (int-cell x))
    (push-cells-row! rows cells 0)))

(define-fn (pragma-push-text-1! [rows : (Mut SqlResultRows)] [cell : SqlResultCell]) -> Unit
  (let ([cells (vec-with-cap #:types (SqlResultCell) 1)])
    (vec-push! cells cell)
    (push-cells-row! rows cells 0)))

;; Emit `PRAGMA table_info` / `table_xinfo` rows for a view's result columns.
(define-fn (sql-pragma-emit-view-info! [vcols : (Ref SqlResultColumns)] [is-xinfo : bool]
                                       [rows : (Mut SqlResultRows)]) -> Unit
  (let ([nc : u64 (if is-xinfo 7 6)])
    (with-view ([vs vcols -> values])
      (let-view ([(cs n) (boxed-slice-view vs)])
        (for-index ([i n])
          (let ([cells (vec-with-cap #:types (SqlResultCell) nc)])
            (vec-push! cells (int-cell (zext i64 i)))
            (let-view ([c (slice-at cs i)])
              (with-view ([nm c -> name])
                (if (cstring-null? nm)
                    (vec-push! cells (text-cell-lit ""))
                    (let-view ([(s l) (cstring-view nm)])
                      (vec-push! cells (sql-result-copy 3 0 s l))))))
            (vec-push! cells (text-cell-lit ""))
            (vec-push! cells (int-cell 0))
            (vec-push! cells (sql-null-cell))
            (vec-push! cells (int-cell 0))
            (when is-xinfo (vec-push! cells (int-cell 0)))
            (push-cells-row! rows cells (zext i64 i))))))))

;; Emit one `(seq, name, file)` row for `PRAGMA database_list`.
(define-fn (sql-pragma-push-db-entry! [rows : (Mut SqlResultRows)] [seq : i64]
                                      [name : (Ref (Slice u8 nl))] [nl : u64]
                                      [file : (Ref (Slice u8 fl))] [fl : u64]) -> Unit
  (let ([cells (vec-with-cap #:types (SqlResultCell) 3)])
    (vec-push! cells (int-cell seq))
    (vec-push! cells (sql-result-copy 3 0 name nl))
    (vec-push! cells (sql-result-copy 3 0 file fl))
    (push-cells-row! rows cells seq)))

;; Fused `PRAGMA fts_info` / `PRAGMA vec_info` on active `TxState`.
(define-fn (sql-pragma-exec-search-info-tx! [is-vec : bool] [indexes : (Ref SqlIndexes)]
                                            [name : (Ref (Slice u8 n))] [n : u64]
                                            [tx : (Mut TxState)]
                                            [cols : (Mut SqlResultColumns)]
                                            [rows : (Mut SqlResultRows)]) -> Unit
  (sql-pragma-set-cols! (if is-vec PRAGMA_SHAPE_VEC_INFO PRAGMA_SHAPE_FTS_INFO) cols)
  (when (= n 0) (return))
  (let* ([mask : u32 (if is-vec
                         (bitor (shl (trunc u32 1) (zext u32 IDX_KIND_VEC_FLAT))
                                (shl (trunc u32 1) (zext u32 IDX_KIND_VEC_IVF)))
                         (shl (trunc u32 1) (zext u32 IDX_KIND_FTS)))]
         [slot (sql-pragma-find-index-slot indexes name n mask #t)])
    (when (< slot 0) (return))
    (with-view ([items indexes -> entries])
      (let-view ([(xs count) (vec-slice items)])
        (let ([u (zext u64 slot)])
          (when (< u count)
            (let-view ([entry (slice-at xs u)] [im (shared-deref entry)])
              (let ([iid (trunc u32 (field im engine-idx-id))])
                (if is-vec
                    (let ([st (vec-ivf-stats-tx tx iid)])
                      (sql-pragma-emit-vec-info! im (field st n-centroids)
                                                 (field st n-clustered) (field st n-delta) rows))
                    (let ([st (fts-stats-tx tx iid)])
                      (sql-pragma-emit-fts-info! im (field st n-docs)
                                                 (field st n-wand-blks) (field st n-dirty) rows)))))))))))

;; Fused `PRAGMA fts_info` / `PRAGMA vec_info` on committed `DbEngine`.
(define-fn (sql-pragma-exec-search-info-eng! [is-vec : bool] [indexes : (Ref SqlIndexes)]
                                             [name : (Ref (Slice u8 n))] [n : u64]
                                             [eng : (Ref DbEngine)]
                                             [cols : (Mut SqlResultColumns)]
                                             [rows : (Mut SqlResultRows)]) -> Unit
  (sql-pragma-set-cols! (if is-vec PRAGMA_SHAPE_VEC_INFO PRAGMA_SHAPE_FTS_INFO) cols)
  (when (= n 0) (return))
  (let* ([mask : u32 (if is-vec
                         (bitor (shl (trunc u32 1) (zext u32 IDX_KIND_VEC_FLAT))
                                (shl (trunc u32 1) (zext u32 IDX_KIND_VEC_IVF)))
                         (shl (trunc u32 1) (zext u32 IDX_KIND_FTS)))]
         [slot (sql-pragma-find-index-slot indexes name n mask #t)])
    (when (< slot 0) (return))
    (with-view ([items indexes -> entries])
      (let-view ([(xs count) (vec-slice items)])
        (let ([u (zext u64 slot)])
          (when (< u count)
            (let-view ([entry (slice-at xs u)] [im (shared-deref entry)])
              (let ([iid (trunc u32 (field im engine-idx-id))])
                (if is-vec
                    (let ([st (vec-ivf-stats-engine eng iid)])
                      (sql-pragma-emit-vec-info! im (field st n-centroids)
                                                 (field st n-clustered) (field st n-delta) rows))
                    (let ([st (fts-stats-engine eng iid)])
                      (sql-pragma-emit-fts-info! im (field st n-docs)
                                                 (field st n-wand-blks) (field st n-dirty) rows)))))))))))

(define-fn (pragma-bytes-text-cell [b : (Ref Bytes)]) -> SqlResultCell
  (let-view ([(s n) (bytes-slice b)])
    (sql-result-copy 3 0 s n)))

;; Unified 0-unsafe dispatcher for DbEngine-only and constant PRAGMAs:
;;   page_size, encoding, journal_mode, mvcc_stats, cache_size, shrink_memory,
;;   page_cache_stats, synchronous, fullfsync, branches, snapshots, branch_sweep.
;;
;; Return codes:
;;   -1 -> unhandled PRAGMA name (fall through to caller)
;;    0 -> SQLITE_OK
;;    1 -> SQLITE_ERROR ("failed to load branch registry")
;;    2 -> SQLITE_ERROR ("PRAGMA branch_sweep failed")
;;    8 -> SQLITE_READONLY ("cannot run PRAGMA branch_sweep on a read-only database")
(define-fn (sql-pragma-exec-engine!
             [pname : (Ref (Slice u8 pn))] [pn : u64]
             [parg : (Ref (Slice u8 an))] [an : u64] [has-arg : bool]
             [main-eng : (Ref DbEngine)] [main-is-cow : bool] [is-readonly : bool]
             [target-eng : (Ref DbEngine)] [has-target : bool] [target-is-cow : bool]
             [cols : (Mut SqlResultColumns)]
             [rows : (Mut SqlResultRows)]) -> i32
  (cond
    [(slice-ci-eq-lit? pname pn "page_size")
     (when (and has-arg (> an 0)) (return 0))
     (sql-columns-init! cols 1)
     (col-set-lit! cols 0 "page_size")
     (pragma-push-int-1! rows 4096)
     0]
    [(slice-ci-eq-lit? pname pn "encoding")
     (when (and has-arg (> an 0)) (return 0))
     (sql-columns-init! cols 1)
     (col-set-lit! cols 0 "encoding")
     (pragma-push-text-1! rows (text-cell-lit "UTF-8"))
     0]
    [(slice-ci-eq-lit? pname pn "journal_mode")
     (sql-columns-init! cols 1)
     (col-set-lit! cols 0 "journal_mode")
     (pragma-push-text-1! rows (if main-is-cow (text-cell-lit "mvcc-cow") (text-cell-lit "memory")))
     0]
    [(slice-ci-eq-lit? pname pn "mvcc_stats")
     (sql-pragma-set-cols! PRAGMA_SHAPE_MVCC_STATS cols)
     (sql-pragma-push-ints-3! rows
       (zext i64 (db-engine-total-commits main-eng))
       (zext i64 (db-engine-total-conflicts main-eng))
       (zext i64 (db-engine-commit-seq main-eng)))
     0]
    [(slice-ci-eq-lit? pname pn "cache_size")
     (when (and has-arg (> an 0))
       (let ([num-sets (sql-pragma-parse-cache-sets parg an)])
         (when main-is-cow (ignore (db-engine-set-cache-sets! main-eng num-sets))))
       (return 0))
     (var [cap : u64 0])
     (when main-is-cow
       (let ([st (db-engine-cow-stats main-eng)])
         (when (field st valid) (set! cap (field st capacity)))))
     (sql-columns-init! cols 1)
     (col-set-lit! cols 0 "cache_size")
     (pragma-push-int-1! rows (zext i64 cap))
     0]
    [(slice-ci-eq-lit? pname pn "shrink_memory")
     (when (and has-target target-is-cow)
       (ignore (db-engine-cow-evict-all! target-eng)))
     0]
    [(slice-ci-eq-lit? pname pn "page_cache_stats")
     (sql-pragma-set-cols! PRAGMA_SHAPE_PAGE_CACHE_STATS cols)
     (if (and has-target target-is-cow)
         (let ([st (db-engine-cow-stats target-eng)])
           (if (field st valid)
               (sql-pragma-push-ints-8! rows
                 (zext i64 (field st hits)) (zext i64 (field st misses))
                 (zext i64 (field st evictions)) (zext i64 (field st resident))
                 (zext i64 (field st capacity)) (zext i64 (field st pages-written))
                 (zext i64 (field st pages-recycled)) (zext i64 (field st fsyncs)))
               (sql-pragma-push-ints-8! rows 0 0 0 0 0 0 0 0)))
         (sql-pragma-push-ints-8! rows 0 0 0 0 0 0 0 0))
     0]
    [(slice-ci-eq-lit? pname pn "synchronous")
     (when (and has-arg (> an 0))
       (let ([mode (sql-pragma-parse-sync parg an)])
         (when (>= mode 0) (db-engine-set-sync-mode! main-eng (zext u64 mode))))
       (return 0))
     (sql-columns-init! cols 1)
     (col-set-lit! cols 0 "synchronous")
     (pragma-push-int-1! rows (zext i64 (db-engine-get-sync-mode main-eng)))
     0]
    [(slice-ci-eq-lit? pname pn "fullfsync")
     (when (and has-arg (> an 0))
       (let ([b (sql-pragma-parse-bool parg an)])
         (when (>= b 0) (db-engine-set-sync-mode! main-eng (if (!= b 0) 3 2))))
       (return 0))
     (sql-columns-init! cols 1)
     (col-set-lit! cols 0 "fullfsync")
     (pragma-push-int-1! rows (if (>= (db-engine-get-sync-mode main-eng) 3) 1 0))
     0]
    [(slice-ci-eq-lit? pname pn "branches")
     (sql-pragma-set-cols! PRAGMA_SHAPE_BRANCHES cols)
     (var [rc : i32 0])
     (let ([reg (db-engine-load-registry-copy main-eng rc)])
       (when (!= rc 0) (return 1))
       (let ([c0 (vec-with-cap #:types (SqlResultCell) 5)])
         (vec-push! c0 (text-cell-lit "main"))
         (vec-push! c0 (text-cell-lit ""))
         (vec-push! c0 (int-cell 0))
         (vec-push! c0 (int-cell 0))
         (vec-push! c0 (int-cell 0))
         (push-cells-row! rows c0 0))
       (with-view ([bs reg -> branches])
         (let-view ([(s nb) (vec-slice bs)])
           (for-index ([i nb])
             (let-view ([b (slice-at s i)])
               (let ([cells (vec-with-cap #:types (SqlResultCell) 5)])
                 (with-view ([nm b -> name]) (vec-push! cells (pragma-bytes-text-cell nm)))
                 (with-view ([pn2 b -> parent-name]) (vec-push! cells (pragma-bytes-text-cell pn2)))
                 (vec-push! cells (int-cell (zext i64 (field b parent-is-snap))))
                 (vec-push! cells (int-cell (zext i64 (field b fork-txid))))
                 (vec-push! cells (int-cell (zext i64 (field b created-at-ms))))
                 (push-cells-row! rows cells (zext i64 (+ i 1)))))))))
     0]
    [(slice-ci-eq-lit? pname pn "snapshots")
     (sql-pragma-set-cols! PRAGMA_SHAPE_SNAPSHOTS cols)
     (var [rc : i32 0])
     (let ([reg (db-engine-load-registry-copy main-eng rc)])
       (when (!= rc 0) (return 1))
       (with-view ([snaps reg -> snapshots])
         (let-view ([(s ns) (vec-slice snaps)])
           (for-index ([i ns])
             (let-view ([sn (slice-at s i)])
               (let ([cells (vec-with-cap #:types (SqlResultCell) 4)])
                 (with-view ([nm sn -> name]) (vec-push! cells (pragma-bytes-text-cell nm)))
                 (with-view ([sb sn -> source-branch]) (vec-push! cells (pragma-bytes-text-cell sb)))
                 (vec-push! cells (int-cell (zext i64 (field sn txid))))
                 (vec-push! cells (int-cell (zext i64 (field sn created-at-ms))))
                 (push-cells-row! rows cells (zext i64 i))))))))
     0]
    [(slice-ci-eq-lit? pname pn "branch_sweep")
     (when (or is-readonly (and main-is-cow (db-engine-cow-read-only? main-eng)))
       (return 8))
     (var [grace : i64 -1])
     (when (and has-arg (> an 0))
       (var [exact : bool #f])
       (parse-i64-dec parg an grace exact))
     (let ([st (db-engine-sweep-objects! main-eng grace)])
       (when (!= (field st rc) 0) (return 2))
       (sql-pragma-set-cols! PRAGMA_SHAPE_BRANCH_SWEEP cols)
       (sql-pragma-push-ints-5! rows
         (zext i64 (field st branches-scanned))
         (zext i64 (field st snapshots-scanned))
         (zext i64 (field st live-segs))
         (zext i64 (field st segs-deleted))
         (zext i64 (field st heads-deleted))
         1))
     0]
    [else -1]))

;; ============================================================================
;; 5. Materialize `sqlite_master` (`ranges.brk`)
;; ============================================================================

(define-fn (push-cells-row-with-id! [rows : (Mut SqlResultRows)]
                                    [cells : (Vec SqlResultCell)]
                                    [rid : i64]) -> Unit
  (var [row : SqlResultRow (SqlResultRow (vec-into-boxed-slice cells) rid #t)])
  (sql-results-push! rows row))

(define-syntax (master-set-col-lit! stx)
  (syntax-case stx ()
    [(_ cs cn idx lbl lbl-n name-str aff)
     (let* ([bs (bytes->list (string->bytes/utf-8 (syntax-e #'name-str)))]
            [len (length bs)])
       #`(let ([arr : (Array u8 #,(datum->syntax stx len)) (array-make #,@(map (lambda (b) (datum->syntax stx b)) bs))])
           (let-view ([ns (array-slice arr)])
             (ignore (sql-column-set! cs cn idx lbl lbl-n #t ns #,(datum->syntax stx len) #t
                                      aff COLL_BINARY #f #f)))))]))

(define-fn (sql-master-init-cols! [cols : (Mut SqlResultColumns)]
                                  [alias : (Ref (Slice u8 al))] [al : u64] [has-alias : bool]
                                  [add-hidden-rowid : bool]) -> Unit
  (let ([nc : u64 (if add-hidden-rowid 6 5)]
        [def-arr : (Array u8 13) (array-make 115 113 108 105 116 101 95 109 97 115 116 101 114)]
        [nil : (Array u8 1) (array-make 0)])
    (sql-columns-init! cols nc)
    (with-view #:mut ([vs cols -> values])
      (let-view #:mut ([(cs cn) (boxed-slice-mut-view vs)])
        (let-view ([ds (array-slice def-arr)] [es (array-slice nil)])
          (let-view ([e0 (sub-slice es 0 0)])
            (if has-alias
                (begin
                  (master-set-col-lit! cs cn 0 alias al "type" AFF_TEXT)
                  (master-set-col-lit! cs cn 1 alias al "name" AFF_TEXT)
                  (master-set-col-lit! cs cn 2 alias al "tbl_name" AFF_TEXT)
                  (master-set-col-lit! cs cn 3 alias al "rootpage" AFF_INTEGER)
                  (master-set-col-lit! cs cn 4 alias al "sql" AFF_TEXT)
                  (when add-hidden-rowid
                    (ignore (sql-column-set! cs cn 5 alias al #t e0 0 #f AFF_INTEGER COLL_BINARY #f #t))))
                (begin
                  (master-set-col-lit! cs cn 0 ds 13 "type" AFF_TEXT)
                  (master-set-col-lit! cs cn 1 ds 13 "name" AFF_TEXT)
                  (master-set-col-lit! cs cn 2 ds 13 "tbl_name" AFF_TEXT)
                  (master-set-col-lit! cs cn 3 ds 13 "rootpage" AFF_INTEGER)
                  (master-set-col-lit! cs cn 4 ds 13 "sql" AFF_TEXT)
                  (when add-hidden-rowid
                    (ignore (sql-column-set! cs cn 5 ds 13 #t e0 0 #f AFF_INTEGER COLL_BINARY #f #t)))))))))))

(define-fn (sql-master-push-table! [rows : (Mut SqlResultRows)]
                                   [tm : (Ref SqlTable)] [table-id : i32] [slot-idx : i32]
                                   [add-hidden-rowid : bool]) -> Unit
  (let ([nc : u64 (if add-hidden-rowid 6 5)]
        [rid : i64 (+ (sext i64 slot-idx) 1)])
    (let ([cells (vec-with-cap #:types (SqlResultCell) nc)])
      (vec-push! cells (text-cell-lit "table"))
      (with-view ([nm tm -> name] [sq tm -> sql])
        (vec-push! cells (text-cell-from-schema-bytes nm))
        (vec-push! cells (text-cell-from-schema-bytes nm))
        (vec-push! cells (int-cell (+ (sext i64 table-id) 2)))
        (vec-push! cells (text-cell-from-schema-bytes sq)))
      (when add-hidden-rowid (vec-push! cells (int-cell rid)))
      (push-cells-row-with-id! rows cells rid))))

(define-fn (sql-master-push-schema-objs! [rows : (Mut SqlResultRows)]
                                         [indexes : (Ref SqlIndexes)]
                                         [triggers : (Ref SqlDefinitions)]
                                         [views : (Ref SqlDefinitions)]
                                         [add-hidden-rowid : bool]) -> Unit
  (let ([nc : u64 (if add-hidden-rowid 6 5)])
    (with-view ([items indexes -> entries])
      (let-view ([(xs count) (vec-slice items)])
        (for-index ([i count])
          (let-view ([entry (slice-at xs i)] [im (shared-deref entry)])
            (unless (field im is-autoindex)
              (let ([cells (vec-with-cap #:types (SqlResultCell) nc)]
                    [rid : i64 (+ 100 (zext i64 i))])
                (vec-push! cells (text-cell-lit "index"))
                (with-view ([nm im -> name] [tn im -> tbl-name] [sq im -> sql])
                  (vec-push! cells (text-cell-from-schema-bytes nm))
                  (vec-push! cells (text-cell-from-schema-bytes tn))
                  (vec-push! cells (int-cell rid))
                  (vec-push! cells (text-cell-from-schema-bytes sq)))
                (when add-hidden-rowid (vec-push! cells (int-cell rid)))
                (push-cells-row-with-id! rows cells rid)))))))
    (with-view ([titems triggers -> entries])
      (let-view ([(xs count) (vec-slice titems)])
        (for-index ([i count])
          (let-view ([entry (slice-at xs i)] [tr (shared-deref entry)])
            (let ([cells (vec-with-cap #:types (SqlResultCell) nc)]
                  [rid : i64 (+ 1000 (zext i64 i))])
              (vec-push! cells (text-cell-lit "trigger"))
              (with-view ([nm tr -> name] [tn tr -> tbl-name] [sq tr -> sql])
                (vec-push! cells (text-cell-from-schema-bytes nm))
                (vec-push! cells (text-cell-from-schema-bytes tn))
                (vec-push! cells (int-cell 0))
                (vec-push! cells (text-cell-from-schema-bytes sq)))
              (when add-hidden-rowid (vec-push! cells (int-cell rid)))
              (push-cells-row-with-id! rows cells rid))))))
    (with-view ([vitems views -> entries])
      (let-view ([(xs count) (vec-slice vitems)])
        (for-index ([i count])
          (let-view ([entry (slice-at xs i)] [vm (shared-deref entry)])
            (let ([cells (vec-with-cap #:types (SqlResultCell) nc)]
                  [rid : i64 (+ 2000 (zext i64 i))])
              (vec-push! cells (text-cell-lit "view"))
              (with-view ([nm vm -> name] [sq vm -> sql])
                (vec-push! cells (text-cell-from-schema-bytes nm))
                (vec-push! cells (text-cell-from-schema-bytes nm))
                (vec-push! cells (int-cell 0))
                (vec-push! cells (text-cell-from-schema-bytes sq)))
              (when add-hidden-rowid (vec-push! cells (int-cell rid)))
              (push-cells-row-with-id! rows cells rid))))))))

;; ============================================================================
;; 6. Lazy Statement Column Origin Metadata (`statement.brk`)
;; ============================================================================

;; Effects connecting 0-unsafe column-origin resolution to the connection catalog.
(define-effect (MetaResolve [schema : (Ref CString)] [name : (Ref CString)]
                            [want-views : bool] [out-kind : (Mut i32)]
                            [out-db : (Mut Bytes)]) -> u64 #:call)
(define-effect (MetaPushTableStar [tok : u64] [dbn : (Ref Bytes)]
                                  [out : (Mut SqlStmtMeta)]) -> Unit #:call)
(define-effect (MetaLookupTableCol [tok : u64] [col : (Ref CString)]
                                   [dbn : (Ref Bytes)] [out-name : (Ref CString)]
                                   [out : (Mut SqlStmtMeta)]) -> bool #:call)
(define-effect (MetaExpandView [tok : u64] [out-sql : (Mut Bytes)]
                               [out-cols : (Mut (Vec CString))]) -> Unit #:call)

(define-struct MetaSrcEntry #:layout c
  [alias     : CString]
  [db-name   : Bytes]
  [tok       : u64]
  [kind      : i32]   ;; 0=none, 1=table, 2=view
  [is-master : bool])

(define-fn (meta-is-master-name? [name : (Ref CString)]) -> bool
  (when (cstring-null? name) (return #f))
  (let-view ([(s n) (cstring-view name)])
    (or (slice-ci-eq-lit? s n "sqlite_master")
        (slice-ci-eq-lit? s n "sqlite_schema")
        (slice-ci-eq-lit? s n "sqlite_temp_master")
        (slice-ci-eq-lit? s n "sqlite_temp_schema"))))

(define-fn (meta-cstr-ci-eq? [a : (Ref CString)] [b : (Ref CString)]) -> bool
  (and (not (cstring-null? a)) (not (cstring-null? b))
       (let-view ([(sa na) (cstring-view a)] [(sb nb) (cstring-view b)])
         (and (= na nb) (= (slice-cmp-nocase sa sb na) 0)))))

;; Push all columns of a `SqlTable` for `SELECT *` / `RETURNING *`.
(define-fn (sql-meta-push-table-star! [tm : (Ref SqlTable)] [dbn : (Ref Bytes)]
                                      [out : (Mut SqlStmtMeta)]) -> Unit
  (with-view ([tname tm -> name] [cols tm -> cols])
    (let-view ([(ts tlen) (bytes-slice tname)]
               [(ds dlen) (bytes-slice dbn)]
               [(cs nc) (vec-slice cols)])
      (let ([tn (if (> tlen 0) (- tlen 1) 0)])
        (let-view ([ts0 (sub-slice ts 0 tn)])
          (for-index ([k nc])
            (let-view ([c (slice-at cs k)])
              (with-view ([cn c -> name] [ct c -> type-name])
                (let-view ([(ns nlen) (bytes-slice cn)]
                           [(ys ylen) (bytes-slice ct)])
                  (let ([nn (if (> nlen 0) (- nlen 1) 0)]
                        [yn (if (> ylen 0) (- ylen 1) 0)])
                    (let-view ([ns0 (sub-slice ns 0 nn)]
                               [ys0 (sub-slice ys 0 yn)])
                      (sql-stmt-meta-push! out ns0 nn #t ys0 yn (> yn 0)
                                           ds dlen (> dlen 0) ts0 tn #t ns0 nn #t))))))))))))

;; Look up `col` in `SqlTable`; if found, push metadata with `out-name` and return `#t`.
(define-fn (sql-meta-push-table-col! [tm : (Ref SqlTable)] [col : (Ref CString)]
                                     [dbn : (Ref Bytes)] [out-name : (Ref CString)]
                                     [out : (Mut SqlStmtMeta)]) -> bool
  (when (cstring-null? col) (return #f))
  (let ([ci (let-view ([(s n) (cstring-view col)]) (sql-table-column tm s n))])
    (when (< ci 0) (return #f))
    (let ([u (zext u64 ci)])
      (with-view ([tname tm -> name] [cols tm -> cols])
        (let-view ([(ts tlen) (bytes-slice tname)]
                   [(ds dlen) (bytes-slice dbn)]
                   [(cs nc) (vec-slice cols)])
          (when (>= u nc) (return #f))
          (let ([tn (if (> tlen 0) (- tlen 1) 0)])
            (let-view ([ts0 (sub-slice ts 0 tn)] [c (slice-at cs u)])
              (with-view ([cn c -> name] [ct c -> type-name])
                (let-view ([(ons onl) (cstring-view out-name)]
                           [(ns nlen) (bytes-slice cn)]
                           [(ys ylen) (bytes-slice ct)])
                  (let ([nn (if (> nlen 0) (- nlen 1) 0)]
                        [yn (if (> ylen 0) (- ylen 1) 0)])
                    (let-view ([ns0 (sub-slice ns 0 nn)]
                               [ys0 (sub-slice ys 0 yn)])
                      (sql-stmt-meta-push! out ons onl (not (cstring-null? out-name))
                                           ys0 yn (> yn 0)
                                           ds dlen (> dlen 0)
                                           ts0 tn #t ns0 nn #t)))))))
          #t)))))

(define-fn (meta-push-name-only! [out : (Mut SqlStmtMeta)] [name : (Ref CString)]) -> Unit
  (let ([nil : (Array u8 1) (array-make 0)])
    (let-view ([es (array-slice nil)] [(ns nl) (cstring-view name)])
      (let-view ([e0 (sub-slice es 0 0)])
        (sql-stmt-meta-push! out ns nl (not (cstring-null? name))
                             e0 0 #f e0 0 #f e0 0 #f e0 0 #f)))))

(define-fn (meta-push-column-k! [out : (Mut SqlStmtMeta)] [k1 : u64]) -> Unit
  (let ([b (bytes-empty)])
    (bytes-push! b 99) (bytes-push! b 111) (bytes-push! b 108)
    (bytes-push! b 117) (bytes-push! b 109) (bytes-push! b 110)
    (let ([digits : (Array u8 24) (array-repeat (trunc u8 0) 24)])
      (var [v : u64 k1])
      (var [nd : u64 0])
      (loop ()
        (let ([pos nd])
          (when (and (< pos 24) (or (> v 0) (= pos 0)))
            (array-set! digits pos (trunc u8 (+ 48 (rem v 10))))
            (set! v (/ v 10))
            (set! nd (+ pos 1))
            (recur))))
      (let ([cnt nd])
        (loop ([i : u64 cnt]) #:invariant (<= i cnt)
          (when (> i 0)
            (let ([idx (-! i 1)])
              (when (< idx 24) (bytes-push! b (array-ref digits idx)))
              (recur idx))))))
    (let ([nil : (Array u8 1) (array-make 0)])
      (let-view ([(bs bn) (bytes-slice b)] [es (array-slice nil)])
        (let-view ([e0 (sub-slice es 0 0)])
          (sql-stmt-meta-push! out bs bn #t e0 0 #f e0 0 #f e0 0 #f e0 0 #f))))))

(define-syntax (meta-push-master-col! stx)
  (syntax-case stx ()
    [(_ out col-str type-str)
     (let* ([cb (bytes->list (string->bytes/utf-8 (syntax-e #'col-str)))]
            [cl (length cb)]
            [tb (bytes->list (string->bytes/utf-8 (syntax-e #'type-str)))]
            [tl (length tb)])
       #`(let ([ca : (Array u8 #,(datum->syntax stx cl)) (array-make #,@(map (lambda (b) (datum->syntax stx b)) cb))]
               [ta : (Array u8 #,(datum->syntax stx tl)) (array-make #,@(map (lambda (b) (datum->syntax stx b)) tb))]
               [da : (Array u8 4) (array-make 109 97 105 110)]
               [ma : (Array u8 13) (array-make 115 113 108 105 116 101 95 109 97 115 116 101 114)])
           (let-view ([cs (array-slice ca)] [ts (array-slice ta)]
                      [ds (array-slice da)] [ms (array-slice ma)])
             (sql-stmt-meta-push! out cs #,(datum->syntax stx cl) #t
                                  ts #,(datum->syntax stx tl) #t
                                  ds 4 #t ms 13 #t cs #,(datum->syntax stx cl) #t))))]))

(define-fn (meta-item-name [it : (Ref SqlItem)]) -> CString
  (with-view ([al it -> alias] [ex it -> expr])
    (cond
      [(not (cstring-null? al)) (cstring-clone al)]
      [else
       (let-view ([(xs n) (optional-box-view ex)])
         (if (> n 0)
             (let-view ([e (slice-at xs 0)]) (sql-expression-name e al))
             (let ([arr : (Array u8 6) (array-make 99 111 108 117 109 110)])
               (let-view ([s (array-slice arr)]) (cstring-copy s 6)))))])))

(define-fn (meta-resolve-select! [sel : (Ref SqlSelect)] [out : (Mut SqlStmtMeta)]
                                 [depth : i32]) -> Unit
  #:effects (MetaResolve MetaPushTableStar MetaLookupTableCol MetaExpandView)
  (when (> depth 16) (return))
  (with-view ([cores sel -> cores])
    (let-view ([(cs nc) (boxed-slice-view cores)])
      (when (= nc 0) (return))
      (let-view ([c (slice-at cs 0)])
        (when (field c is-values)
          (with-view ([vrows c -> val-rows])
            (let-view ([(rs nr) (boxed-slice-view vrows)])
              (when (> nr 0)
                (let-view ([r0 (slice-at rs 0)])
                  (let ([ncols (boxed-slice-len r0)])
                    (for-index ([i ncols])
                      (meta-push-column-k! out (+ i 1))))))))
          (return))
        (let ([srcs (vec-new #:types (MetaSrcEntry))])
          (with-view ([froms c -> from])
            (let-view ([(fs nf) (boxed-slice-view froms)])
              (let ([n-srcs (min nf 32)])
                (for-index ([f n-srcs])
                  (let-view ([fi (slice-at fs f)])
                    (let ([alias (with-view ([al fi -> alias] [tn fi -> table-name])
                                   (if (not (cstring-null? al)) (cstring-clone al) (cstring-clone tn)))]
                          [dbn (bytes-empty)])
                      (var [kind : i32 0])
                      (var [tok : u64 0])
                      (var [is-m : bool #f])
                      (when (and (box-empty? (field fi subq)) (not (cstring-null? (field fi table-name))))
                        (if (meta-is-master-name? (field fi table-name))
                            (set! is-m #t)
                            (with-view ([sn fi -> schema-name] [tn fi -> table-name])
                              (set! tok (perform MetaResolve sn tn #t kind dbn)))))
                      (vec-push! srcs (MetaSrcEntry alias dbn tok kind is-m))))))))
          (with-view ([items c -> items] [froms c -> from])
            (let-view ([(its ni) (boxed-slice-view items)]
                       [(fs nf) (boxed-slice-view froms)]
                       [(ss ns) (vec-slice srcs)])
              (for-index ([i ni])
                (let-view ([it (slice-at its i)])
                  (if (field it is-star)
                      (for-index ([f ns])
                        (let-view ([sr (slice-at ss f)])
                          (let ([skip (and (not (cstring-null? (field it star-tbl)))
                                           (not (meta-cstr-ci-eq? (field sr alias) (field it star-tbl))))])
                            (unless skip
                              (cond
                                [(and (< f nf)
                                      (let-view ([fi (slice-at fs f)])
                                        (not (box-empty? (field fi subq)))))
                                 (let-view ([fi (slice-at fs f)])
                                   (let-view ([(sqs sqn) (optional-box-view (field fi subq))])
                                     (when (> sqn 0)
                                       (let-view ([sq (slice-at sqs 0)])
                                         (meta-resolve-select! sq out (+ depth 1))))))]
                                [(field sr is-master)
                                 (meta-push-master-col! out "type" "TEXT")
                                 (meta-push-master-col! out "name" "TEXT")
                                 (meta-push-master-col! out "tbl_name" "TEXT")
                                 (meta-push-master-col! out "rootpage" "INTEGER")
                                 (meta-push-master-col! out "sql" "TEXT")]
                                [(and (= (field sr kind) 1) (!= (field sr tok) 0))
                                 (with-view ([dbn sr -> db-name])
                                   (perform MetaPushTableStar (field sr tok) dbn out))]
                                [(and (= (field sr kind) 2) (!= (field sr tok) 0))
                                 (let ([start-n (with-view ([vs out -> items]) (vec-len vs))]
                                       [vsql (bytes-empty)]
                                       [vcols (vec-new #:types (CString))])
                                   (perform MetaExpandView (field sr tok) vsql vcols)
                                   (when (and (> (bytes-len vsql) 0) (< depth 16))
                                     (let ([arena (sql-ast-arena-new)]
                                           [err : (Array u8 1) (array-make 0)])
                                       (let-view ([(sb sl) (bytes-slice vsql)])
                                         (let-view #:mut ([es (array-slice err)])
                                           (let-view #:mut ([e0 (sub-slice es 0 0)])
                                             ;; Only the names of its result columns matter here.
                                             (let ([vsel (handle (sql-prepare-select! arena sb sl e0 0)
                                                           [(LacksColumn schema table col exp) #f])])
                                               (let-view ([(vs vn) (optional-box-view vsel)])
                                                 (when (> vn 0)
                                                   (let-view ([v0 (slice-at vs 0)])
                                                     (meta-resolve-select! v0 out (+ depth 1)))))))))))
                                   (let ([end-n (with-view ([vs out -> items]) (vec-len vs))]
                                         [vcn (vec-len vcols)])
                                     (when (> vcn 0)
                                       (let ([added (if (>= end-n start-n) (- end-n start-n) 0)])
                                         (cond
                                           [(= added vcn)
                                            (let-view ([(vc-s vc-n) (vec-slice vcols)])
                                              (for-index ([k vc-n])
                                                (let-view ([cn (slice-at vc-s k)])
                                                  (let-view ([(cns cnl) (cstring-view cn)])
                                                    (ignore (sql-stmt-meta-set-name! out (+ start-n k)
                                                                                     cns cnl (not (cstring-null? cn))))))))]
                                           [(= added 0)
                                            (let-view ([(vc-s vc-n) (vec-slice vcols)])
                                              (for-index ([k vc-n])
                                                (let-view ([cn (slice-at vc-s k)])
                                                  (meta-push-name-only! out cn))))]
                                           [else (void)])))))]
                                [else (void)])))))
                      (let ([out-name (meta-item-name it)])
                        (var [pushed : bool #f])
                        (with-view ([ex it -> expr])
                          (let-view ([(xs en) (optional-box-view ex)])
                            (when (> en 0)
                              (let-view ([e (slice-at xs 0)])
                                (when (and (= (field e kind) EXPR_COL) (not (cstring-null? (field e col))))
                                  (loop ([f : u64 0]) #:invariant (<= f ns)
                                    (when (and (not pushed) (< f ns))
                                      (let-view ([sr (slice-at ss f)])
                                        (let ([skip (and (not (cstring-null? (field e tbl)))
                                                         (not (meta-cstr-ci-eq? (field sr alias) (field e tbl))))])
                                          (when (and (not skip) (= (field sr kind) 1) (!= (field sr tok) 0))
                                            (with-view ([ec e -> col] [dbn sr -> db-name])
                                              (when (perform MetaLookupTableCol (field sr tok) ec dbn out-name out)
                                                (set! pushed #t))))))
                                      (recur (+! f 1)))))))))
                        (unless pushed
                          (meta-push-name-only! out out-name)))))))))))))

(define-fn (sql-stmt-resolve-col-meta! [st : (Ref SqlStatement)]
                                       [out : (Mut SqlStmtMeta)]) -> Unit
  #:effects (MetaResolve MetaPushTableStar MetaLookupTableCol MetaExpandView)
  (let ([k (field st kind)])
    (cond
      [(= k STMT_SELECT)
       (with-view ([sel st -> select])
         (let-view ([(xs n) (optional-box-view sel)])
           (when (> n 0)
             (let-view ([s (slice-at xs 0)])
               (meta-resolve-select! s out 0)))))]
      [(or (= k STMT_EXPLAIN) (= k STMT_EXPLAIN_QP) (= k STMT_PRAGMA))
       (with-view ([pn st -> pragma-name] [pa st -> pragma-arg])
         (let-view ([(pns pnl) (cstring-view pn)])
           (sql-stmt-init-fixed-meta! k pns pnl (not (cstring-null? pn))
                                      (and (not (cstring-null? pa)) (> (cstring-len pa) 0))
                                      out)))]
      [(and (or (= k STMT_INSERT) (= k STMT_UPDATE) (= k STMT_DELETE))
            (not (cstring-null? (field st table-name))))
       (with-view ([rets st -> returning-items])
         (let-view ([(its ni) (boxed-slice-view rets)])
           (when (> ni 0)
             (let ([dbn (bytes-empty)])
               (var [okind : i32 0])
               (let ([tok (with-view ([sn st -> schema-name] [tn st -> table-name])
                            (perform MetaResolve sn tn #f okind dbn))])
                 (for-index ([i ni])
                   (let-view ([it (slice-at its i)])
                     (if (field it is-star)
                         (when (and (= okind 1) (!= tok 0)
                                    (or (cstring-null? (field it star-tbl))
                                        (meta-cstr-ci-eq? (field it star-tbl) (field st table-name))))
                           (perform MetaPushTableStar tok dbn out))
                         (let ([out-name (meta-item-name it)])
                           (var [pushed : bool #f])
                           (when (and (= okind 1) (!= tok 0))
                             (with-view ([ex it -> expr])
                               (let-view ([(xs en) (optional-box-view ex)])
                                 (when (> en 0)
                                   (let-view ([e (slice-at xs 0)])
                                     (when (and (= (field e kind) EXPR_COL) (not (cstring-null? (field e col))))
                                       (with-view ([ec e -> col])
                                         (when (perform MetaLookupTableCol tok ec dbn out-name out)
                                           (set! pushed #t)))))))))
                           (unless pushed
                             (meta-push-name-only! out out-name)))))))))))]
      [else (void)])))

;; ============================================================================
;; 7. Complete PRAGMA Dispatcher (`pragma.brk`)
;; ============================================================================

(define-effect (PragmaSetErr [code : i32] [msg : (Ref (Slice u8 n))] [n : u64]) -> Unit #:call)
;; op: 1=busy_timeout, 2=user_version, 3=foreign_keys, 4=defer_foreign_keys,
;;     5=wal_checkpoint, 6=sync_remote, 7=sync_ms, 8=max_stale_ms
;; Returns: 0=OK, -2=unknown schema, >0=SQLite error code
(define-effect (PragmaDbIntOp [op : i32] [is-set : bool] [val : i64]
                              [out-a : (Mut i64)] [out-b : (Mut i64)]) -> i32 #:call)
(define-effect (PragmaDbList [idx : i32] [out-seq : (Mut i64)]
                             [out-name : (Mut Bytes)] [out-file : (Mut Bytes)]) -> bool #:call)
(define-effect (PragmaTableInfo [is-xinfo : bool] [rows : (Mut SqlResultRows)]) -> i32 #:call)
(define-effect (PragmaIndexList [rows : (Mut SqlResultRows)]) -> Unit #:call)
(define-effect (PragmaFkList [rows : (Mut SqlResultRows)]) -> Unit #:call)
(define-effect (PragmaSearchInfo [is-vec : bool] [cols : (Mut SqlResultColumns)]
                                 [rows : (Mut SqlResultRows)]) -> Unit #:call)
;; special kind: 1=integrity_check, 2=quick_check, 3=fts_optimize, 4=vec_compact/rebuild
(define-effect (PragmaSpecial [kind : i32] [cols : (Mut SqlResultColumns)]
                              [rows : (Mut SqlResultRows)]) -> i32 #:call)

(define-fn (pragma-err-lit! [code : i32] [msg : Bytes]) -> i32
  #:effects (PragmaSetErr)
  (let-view ([(s n) (bytes-slice msg)])
    (perform PragmaSetErr code s n))
  code)

(define-fn (pragma-err-unknown-db! [schema : (Ref (Slice u8 sn))] [sn : u64]) -> i32
  #:effects (PragmaSetErr)
  (let ([b (bytes-empty)])
    (bytes-append-lit! b "unknown database: ")
    (for-index ([i sn]) (bytes-push! b (slice-ref schema i)))
    (let-view ([(bs bn) (bytes-slice b)])
      (perform PragmaSetErr 1 bs bn)))
  1)

(define-fn (sql-pragma-exec-all!
             [pname : (Ref (Slice u8 pn))] [pn : u64]
             [parg : (Ref (Slice u8 an))] [an : u64] [has-arg : bool]
             [schema : (Ref (Slice u8 sn))] [sn : u64]
             [has-main-eng : bool] [main-eng : (Ref DbEngine)]
             [main-is-cow : bool] [is-readonly : bool]
             [target-eng : (Ref DbEngine)] [has-target : bool] [target-is-cow : bool]
             [cols : (Mut SqlResultColumns)]
             [rows : (Mut SqlResultRows)]) -> i32
  #:effects (PragmaSetErr PragmaDbIntOp PragmaDbList PragmaTableInfo
             PragmaIndexList PragmaFkList PragmaSearchInfo PragmaSpecial)
  (when (= pn 0) (return 0))
  ;; 1. Fast-path all DbEngine-only and constant PRAGMAs
  (when has-main-eng
    (let ([erc (sql-pragma-exec-engine! pname pn parg an has-arg
                                        main-eng main-is-cow is-readonly
                                        target-eng has-target target-is-cow cols rows)])
      (when (>= erc 0)
        (when (= erc 0) (return 0))
        (when (= erc 8)
          (return (pragma-err-lit! 8 (bytes-lit "cannot run PRAGMA branch_sweep on a read-only database"))))
        (return (pragma-err-lit! 1 (if (= erc 1)
                                       (bytes-lit "failed to load branch registry")
                                       (bytes-lit "PRAGMA branch_sweep failed")))))))
  ;; 2. Introspection, maintenance & connection-state PRAGMAs
  (cond
    [(or (slice-ci-eq-lit? pname pn "table_info") (slice-ci-eq-lit? pname pn "table_xinfo"))
     (let ([is-x (slice-ci-eq-lit? pname pn "table_xinfo")])
       (sql-pragma-set-cols! (if is-x PRAGMA_SHAPE_TABLE_XINFO PRAGMA_SHAPE_TABLE_INFO) cols)
       (perform PragmaTableInfo is-x rows))]
    [(or (slice-ci-eq-lit? pname pn "integrity_check") (slice-ci-eq-lit? pname pn "quick_check"))
     (perform PragmaSpecial (if (slice-ci-eq-lit? pname pn "integrity_check") 1 2) cols rows)]
    [(or (slice-ci-eq-lit? pname pn "fts_info") (slice-ci-eq-lit? pname pn "vec_info"))
     (perform PragmaSearchInfo (slice-ci-eq-lit? pname pn "vec_info") cols rows)
     0]
    [(slice-ci-eq-lit? pname pn "fts_optimize")
     (perform PragmaSpecial 3 cols rows)]
    [(or (slice-ci-eq-lit? pname pn "vec_compact") (slice-ci-eq-lit? pname pn "vec_rebuild"))
     (perform PragmaSpecial 4 cols rows)]
    [(slice-ci-eq-lit? pname pn "busy_timeout")
     (var [a : i64 0])
     (var [b : i64 0])
     (when (and has-arg (> an 0))
       (var [v : i64 0])
       (var [ex : bool #f])
       (parse-i64-dec parg an v ex)
       (let ([ms (cond [(< v 0) 0] [(> v 2147483647) 2147483647] [else v])])
         (ignore (perform PragmaDbIntOp 1 #t ms a b))))
     (ignore (perform PragmaDbIntOp 1 #f 0 a b))
     (sql-columns-init! cols 1)
     (col-set-lit! cols 0 "timeout")
     (pragma-push-int-1! rows a)
     0]
    [(slice-ci-eq-lit? pname pn "user_version")
     (var [a : i64 0])
     (var [b : i64 0])
     (when (and has-arg (> an 0))
       (var [v : i64 0])
       (var [ex : bool #f])
       (parse-i64-dec parg an v ex)
       (ignore (perform PragmaDbIntOp 2 #t v a b))
       (return 0))
     (ignore (perform PragmaDbIntOp 2 #f 0 a b))
     (sql-columns-init! cols 1)
     (col-set-lit! cols 0 "user_version")
     (pragma-push-int-1! rows a)
     0]
    [(slice-ci-eq-lit? pname pn "database_list")
     (sql-pragma-set-cols! PRAGMA_SHAPE_DATABASE_LIST cols)
     (var [idx : i32 0])
     (var [seq : i64 0])
     (var [nm : Bytes (bytes-empty)])
     (var [fl : Bytes (bytes-empty)])
     (loop ()
       (bytes-clear! nm)
       (bytes-clear! fl)
       (when (perform PragmaDbList idx seq nm fl)
         (let-view ([(ns nn) (bytes-slice nm)] [(fs fn) (bytes-slice fl)])
           (sql-pragma-push-db-entry! rows seq ns nn fs fn))
         (set! idx (+ idx 1))
         (recur)))
     0]
    [(slice-ci-eq-lit? pname pn "index_list")
     (sql-pragma-set-cols! PRAGMA_SHAPE_INDEX_LIST cols)
     (perform PragmaIndexList rows)
     0]
    [(slice-ci-eq-lit? pname pn "foreign_key_list")
     (sql-pragma-set-cols! PRAGMA_SHAPE_FK_LIST cols)
     (perform PragmaFkList rows)
     0]
    [(slice-ci-eq-lit? pname pn "wal_checkpoint")
     (var [frames : i64 0])
     (var [unused : i64 0])
     (let ([rc (perform PragmaDbIntOp 5 #f 0 frames unused)])
       (when (!= rc 0)
         (return (pragma-err-lit! rc (bytes-lit "checkpoint failed"))))
       (sql-pragma-set-cols! PRAGMA_SHAPE_WAL_CHECKPOINT cols)
       (sql-pragma-push-ints-3! rows 0 frames frames)
       0)]
    [(slice-ci-eq-lit? pname pn "foreign_keys")
     (var [a : i64 0])
     (var [b : i64 0])
     (when (and has-arg (> an 0))
       (let ([bv (sql-pragma-parse-bool parg an)])
         (when (>= bv 0)
           (ignore (perform PragmaDbIntOp 3 #t (if (!= bv 0) 1 0) a b))))
       (return 0))
     (ignore (perform PragmaDbIntOp 3 #f 0 a b))
     (sql-columns-init! cols 1)
     (col-set-lit! cols 0 "foreign_keys")
     (pragma-push-int-1! rows a)
     0]
    [(slice-ci-eq-lit? pname pn "defer_foreign_keys")
     (var [a : i64 0])
     (var [b : i64 0])
     (when (and has-arg (> an 0))
       (let ([bv (sql-pragma-parse-bool parg an)])
         (when (>= bv 0)
           (ignore (perform PragmaDbIntOp 4 #t (if (!= bv 0) 1 0) a b))))
       (return 0))
     (ignore (perform PragmaDbIntOp 4 #f 0 a b))
     (sql-columns-init! cols 1)
     (col-set-lit! cols 0 "defer_foreign_keys")
     (pragma-push-int-1! rows a)
     0]
    [(slice-ci-eq-lit? pname pn "sync_remote")
     (var [upd : i64 0])
     (var [cseq : i64 0])
     (let ([rc (perform PragmaDbIntOp 6 #f 0 upd cseq)])
       (when (= rc -2) (return (pragma-err-unknown-db! schema sn)))
       (when (!= rc 0) (return (pragma-err-lit! rc (bytes-lit "remote sync failed"))))
       (sql-pragma-set-cols! PRAGMA_SHAPE_SYNC_REMOTE cols)
       (sql-pragma-push-ints-2! rows upd cseq)
       0)]
    [(slice-ci-eq-lit? pname pn "sync_ms")
     (var [a : i64 0])
     (var [b : i64 0])
     (when (and has-arg (> an 0))
       (let* ([ns (zext i64 (sql-pragma-parse-sync-ms parg an))]
              [rc (perform PragmaDbIntOp 7 #t ns a b)])
         (when (= rc -2) (return (pragma-err-unknown-db! schema sn)))
         (when (!= rc 0) (return (pragma-err-lit! rc (bytes-lit "failed to set sync_ms"))))
         (return 0)))
     (let ([rc (perform PragmaDbIntOp 7 #f 0 a b)])
       (when (= rc -2) (return (pragma-err-unknown-db! schema sn)))
       (sql-columns-init! cols 1)
       (col-set-lit! cols 0 "sync_ms")
       (pragma-push-int-1! rows a)
       0)]
    [(slice-ci-eq-lit? pname pn "max_stale_ms")
     (var [a : i64 0])
     (var [b : i64 0])
     (when (and has-arg (> an 0))
       (let* ([ns (zext i64 (sql-pragma-parse-max-stale parg an))]
              [rc (perform PragmaDbIntOp 8 #t ns a b)])
         (when (= rc -2) (return (pragma-err-unknown-db! schema sn)))
         (when (!= rc 0) (return (pragma-err-lit! rc (bytes-lit "failed to set max_stale_ms"))))
         (return 0)))
     (let ([rc (perform PragmaDbIntOp 8 #f 0 a b)])
       (when (= rc -2) (return (pragma-err-unknown-db! schema sn)))
       (sql-columns-init! cols 1)
       (col-set-lit! cols 0 "max_stale_ms")
       (pragma-push-int-1! rows a)
       0)]
    [else 0]))
