#lang bedrock

;; A direct INSERT SELECT pins an independent source table before writing.
;; Integer predicates run over the physical record. Other predicates pause
;; the scan with a private view and resume from the next cursor position.
(require bedrock/std/vec bedrock/std/cstring bedrock/std/optional-box
         "../common/bytes.rkt" "../runtime/volcano-expr.rkt" "../storage/btree.rkt" "../storage/kbtree.rkt" "../storage/mvcc.rkt"
         "../sql-core/sql-table.rkt" "../sql-rows/sql-write-index.rkt" "sql-write-insert.rkt" "../sql-rows/sql-write-rows.rkt"
         "../sql-rows/sql-write-scan.rkt" "../sql-rows/sql-write-target.rkt" "sql-write-int.rkt" "../sql-rows/sql-write-bulk.rkt"
         (only-in "../runtime/sql-rows.rkt" SqlCollate)
         (only-in "../grammar/sql-parser-ast.rkt" CONFLICT_REPLACE EXPR_BETWEEN EXPR_BIN)
         (only-in "../grammar/sql-lexer-safe.rkt" TOK_AND TOK_OR TOK_EQ TOK_LT TOK_LE TOK_GT TOK_GE)
         (only-in "../sql-core/sql-plan-expr.rkt" sql-column? sql-column-index sql-name=?)
         (only-in "sql-write-plan.rkt" sql-write-row-expr? sql-write-program! sql-write-refresh!)
         (only-in "../sql-core/sql-tree.rkt" SqlStatement SqlSelect SqlCore SqlExpr SqlItem)
         (only-in "../sql-core/sql-results.rkt" SqlResultCell)
         (only-in "../storage/storage-io.rkt" sqlite_io_peek_page_err))

(provide SqlInsertSelect SqlInsertSpec sql-insert-select! sql-insert-select-next!
         sql-insert-select-result sql-insert-source? sql-insert-projection!)

(define-struct SqlInsertSpec #:layout c
  [src-col : (Array i32 64)] [predicate : SqlWriteExpr] [conflict : i32] [sequence : i32]
  [filtered : bool] [identity : bool] [primary-index : bool])

;; The ABI resolves the first FROM name only after proving the entire
;; source is a single base table. Catalog and connection state are still
;; checked by the caller before opening a cursor.
(define-fn (direct-core? [core : (Ref SqlCore)]) -> bool
  (with-view ([from core -> from] [group core -> group-by] [having core -> having-expr])
    (and (not (field core is-values)) (not (field core distinct))
         (= (boxed-slice-len group) 0) (box-empty? having)
         (let-view ([(xs n) (boxed-slice-view from)])
           (and (= n 1)
                (let-view ([item (slice-at xs 0)])
                  (and (not (field item is-tvf))
                       (= (field item as-of-kind) 0)
                       (with-view ([name item -> table-name] [schema item -> schema-name]
                                   [subq item -> subq] [on item -> on-expr] [index item -> indexed-by])
                         (and (not (cstring-null? name)) (cstring-null? schema) (box-empty? subq)
                              (box-empty? on) (cstring-null? index))))))))))

(define-fn (direct-select? [q : (Ref SqlSelect)]) -> bool
  (with-view ([ctes q -> ctes] [order q -> order-by] [limit q -> limit-expr]
              [offset q -> offset-expr] [cores q -> cores])
    (and (= (boxed-slice-len ctes) 0) (= (boxed-slice-len order) 0)
         (box-empty? limit) (box-empty? offset)
         (let-view ([(xs n) (boxed-slice-view cores)])
           (and (= n 1) (let-view ([core (slice-at xs 0)]) (direct-core? core)))))))

(define-fn (sql-insert-source? [st : (Ref SqlStatement)]) -> bool
  (with-view ([select st -> insert-select] [ups st -> upserts] [ret st -> returning-items]
              [with st -> with-ctes])
    (and (= (boxed-slice-len ups) 0) (= (boxed-slice-len ret) 0) (box-empty? with)
         (let-view ([(xs n) (optional-box-view select)])
           (and (> n 0) (let-view ([q (slice-at xs 0)]) (direct-select? q)))))))

;; Keep searches that could use an index with the regular SELECT planner.
(define-fn (seek-child? [slot : (Ref (OptionalBox SqlExpr))] [column : bool]) -> bool
  (let-view ([(xs n) (optional-box-view slot)])
    (and (> n 0)
         (let-view ([e (slice-at xs 0)]) (if column (sql-column? e) (may-seek? e))))))

(define-fn (may-seek? [e : (Ref SqlExpr)]) -> bool
  (with-view ([a e -> a] [b e -> b])
    (let ([k (field e kind)] [op (field e op)])
      (cond
        [(= k EXPR_BETWEEN) (seek-child? a #t)]
        [(!= k EXPR_BIN) #f]
        [(or (= op TOK_AND) (= op TOK_OR)) (or (seek-child? a #f) (seek-child? b #f))]
        [(or (= op TOK_EQ) (= op TOK_GT) (= op TOK_GE) (= op TOK_LT) (= op TOK_LE))
         (or (seek-child? a #t) (seek-child? b #t))]
        [else #f]))))

(define-fn (select-filter! [spec : (Mut SqlInsertSpec)] [tm : (Ref SqlTable)]
                            [label : (Ref CString)] [core : (Ref SqlCore)]
                            [params : (Ref (Slice SqlResultCell n))] [n : u64]) -> bool
  (let-view ([slot (field core where-expr)] [(xs m) (optional-box-view slot)])
    (set-field! spec filtered (> m 0))
    (or (= m 0)
        (let-view ([e (slice-at xs 0)])
          (and (sql-write-row-expr? tm label e) (not (may-seek? e))
               (with-view #:mut ([p spec -> predicate])
                 (sql-write-program! p tm label e n)
                 (unless (sql-write-refresh! p params n) (set-field! p count 0))
                 #t))))))

;; -1 expands the complete source. Keep invalid names and implicit rowids
;; distinct from stars so the ordinary planner can resolve them.
(define-fn (select-item [item : (Ref SqlItem)] [tm : (Ref SqlTable)] [label : (Ref CString)]) -> i32
  (if (field item is-star)
      (with-view ([name item -> star-tbl])
        (if (or (cstring-null? name) (sql-name=? name label)) -1 -2))
      (let-view ([slot (field item expr)] [(xs n) (optional-box-view slot)])
        (if (= n 0) -2
            (let-view ([e (slice-at xs 0)])
              (let ([ci (if (sql-column? e) (sql-column-index tm label e) -1)])
                (if (>= ci 0) ci -2)))))))

(define-fn (sql-insert-projection! [spec : (Mut SqlInsertSpec)] [targets : (Ref SqlWriteTargets)]
                                   [tm : (Ref SqlTable)] [label : (Ref CString)] [core : (Ref SqlCore)]
                                   [params : (Ref (Slice SqlResultCell n))] [n : u64]) -> bool
  (unless (select-filter! spec tm label core params n) (return #f))
  (let ([dst (field targets width)] [src (zext u64 (field (field tm layout) ncols))]
        [pk (field (field tm layout) int-pk-col)] [items (array-repeat (trunc i32 -2) 64)])
    (let-view ([cols (field core items)] [(xs count) (boxed-slice-view cols)])
      (and (<= count 64) (<= dst 64) (<= src 64)
           (begin
             (for-index ([i count])
               (let-view ([item (slice-at xs i)]) (array-set! items i (select-item item tm label))))
             (let ([rc (let-view ([all (array-slice items)] [used (sub-slice all 0 count)])
                         (with-view #:mut ([out spec -> src-col])
                           (let-view #:mut ([buf (array-slice out)] [projection (sub-slice buf 0 dst)])
                             (sql-write-project! targets used count src pk projection dst))))])
               (set-field! spec identity (= rc 2))
               (!= rc 0)))))))

(define-struct SelectWork #:layout c
  [src : BvTableMeta] [source : BvRowBuf] [plan : SqlWriteIndexes] [insert : SqlInsert]
  [bulk : SqlBulk] [track : bool] [truncate : bool] [visits : u64] [status : i32]
  [pending : Bytes] [complete : bool])

;; Snapshot the resolved projection together with both bound table
;; schemas. It cannot change between preflight and the last write.
(define-struct SqlInsertSelect #:layout c
  [cur : SqlWriteCursor] [work : SelectWork] [targets : SqlWriteTargets] [spec : SqlInsertSpec])

(define-fn (prepare! [w : (Mut SelectWork)] [tx : (Mut TxState)] [spec : (Ref SqlInsertSpec)]) -> i32
  #:effects (WriteInterrupted)
  (when (or (>= (field (field (field w plan) table) int-pk-col) 0)
            (field (field w insert) without)
            (field (field w src) without-rowid)) (return 0))
  (with-view #:mut ([bulk w -> bulk] [plan w -> plan] [insert w -> insert])
    (with-view #:mut ([p bulk -> plan])
      (with-view ([map spec -> src-col])
        (unless (sql-indexes-bulk! plan p map) (return 0))))
    (let ([rc (with-view #:mut ([result insert -> result])
                (with-view #:mut ([last result -> last-id])
                  (sql-bulk-prepare! tx bulk (field spec filtered) last)))])
      (when (= rc 2) (set-field! insert sequential #t))
      rc)))

(define-fn (sql-insert-select! [tx : (Mut TxState)] [table : (Ref SqlTable)] [src : BvTableMeta]
                               [plan : SqlWriteIndexes] [targets : (Ref SqlWriteTargets)]
                               [spec : (Ref SqlInsertSpec)]) -> SqlInsertSelect
  #:effects (WriteInterrupted)
  (let* ([n (zext u64 (field src ncols))] [dst (field (field plan table) table-id)]
         [width (field targets width)] [mode (field spec conflict)]
         [bulk (SqlBulkPlan (field src table-id) dst (field src int-pk-col)
                            (= mode CONFLICT_REPLACE) 0 0 0 0
                            (array-repeat (zext u64 0) 64) (array-repeat (zext u64 0) 64))]
         [valid (and (> n 0) (<= n 64) (> width 0) (<= width 64)
                     (= width (zext u64 (field (field plan table) ncols)))
                     (!= (field src table-id) dst) (field targets distinct)
                     (= (field targets generated) 0))]
         [w (SelectWork src (bv-rowbuf-new (min n 64)) plan
                        (sql-insert-new table targets mode (field spec sequence) (field spec primary-index))
                        (SqlBulk bulk (vec-new #:types (u8)) (vec-new #:types (i64)))
                        #f #f 0 0 (bytes-empty) #f)]
         [rc (if valid (prepare! w tx spec) -11)])
    (when (or (< rc 0) (!= (sqlite_io_peek_page_err) 0))
      (set-field! w status (if (< rc 0) rc -1))
      (with-view #:mut ([insert w -> insert])
        (with-view #:mut ([result insert -> result]) (set-field! result stage 3)))
      (return (SqlInsertSelect (sql-write-cursor-empty) w (deref targets) (deref spec))))
    (set-field! w track (= rc 1))
    (set-field! w truncate (= rc 2))
    (let ([cur (handle
                 (with-view ([meta w -> src]) (sql-write-cursor tx meta))
                 [(TableNotFound) (set-field! w status -1) (sql-write-cursor-empty)])])
      (SqlInsertSelect cur w (deref targets) (deref spec)))))

(define-fn (decode! [meta : (Ref BvTableMeta)] [row : (Mut BvRowBuf)] [id : i64]
                    [rec : (Ref (Slice u8 n))] [n : u64] [info : (Mut RecordInfo)]) -> i32
  (bv-rowbuf-reset! row)
  (set-field! row rowid id)
  (set-field! row has-rowid (not (field meta without-rowid)))
  (with-view #:mut ([cells row -> cells] [slab row -> slab])
    (let-view #:mut ([(out width) (vec-mut-slice cells)])
      (bv-decode-table-slice! meta id rec n 0 #xffffffffffffffff #t out width slab info))))

;; Only qualifying rows allocate an id or extend the bulk proof. An
;; ignored row invalidates tracking. Normal probes must handle later keys.
(define-fn (accept! [w : (Mut SelectWork)] [eng : (Ref DbEngine)] [tx : (Mut TxState)]
                    [targets : (Ref SqlWriteTargets)] [spec : (Ref SqlInsertSpec)]
                    [rec : (Ref (Slice u8 n))] [n : u64]) -> i32
  #:effects (WriteInterrupted SqlCollate)
  (let ([track (field w track)] [truncate (field w truncate)]
        [inputs (zext u64 (field (field w src) ncols))])
    (var [complete : bool (field w complete)])
    (with-view #:mut ([plan w -> plan] [insert w -> insert] [source w -> source])
      (with-view ([tm plan -> table] [map spec -> src-col])
        (let ([same (sql-insert-project! insert tm targets map source)])
          (when (< same 0) (return same))
          (when (= same 0) (set! complete #f))
          (with-view ([slab source -> slab])
            (let ([rc (sql-insert-id! insert eng tx tm slab)])
              (when (!= rc 0) (return rc)))))))
    (let* ([id (field (field w source) rowid)]
           [tracking (and track
                          (with-view #:mut ([bulk w -> bulk] [cells w -> source cells])
                            (let-view #:mut ([(cs cap) (vec-mut-slice cells)])
                              (sql-bulk-track-buf! bulk id rec n cs cap))))])
      (set-field! w track tracking)
      (let ([rc
             (with-view #:mut ([plan w -> plan] [insert w -> insert] [source w -> source])
               (with-view ([slab source -> slab])
                 (sql-insert-apply! insert tx plan targets slab rec n complete
                                    (> (field targets width) inputs) (or tracking truncate))))])
        (if (= rc 1000) (begin (set-field! w track #f) 0) rc)))))

(define-fn (visit-record! [w : (Mut SelectWork)] [eng : (Ref DbEngine)] [tx : (Mut TxState)]
                          [targets : (Ref SqlWriteTargets)]
                          [spec : (Ref SqlInsertSpec)] [view : (Mut SqlWriteView)]
                          [id : i64] [rec : (Ref (Slice u8 len))] [len : u64]) -> i32
  #:effects (WriteInterrupted SqlCollate)
  (let ([width (field (field w src) ncols)] [pk (field (field w src) int-pk-col)]
        [info (RecordInfo -1 -1 0 0 0)])
    (let ([test (with-view ([p spec -> predicate])
                  (if (= (field p count) 0)
                      0
                      (with-view #:mut ([cells w -> source cells])
                        (let-view #:mut ([(cs cap) (vec-mut-slice cells)])
                          (sql-write-test-buf p rec len id pk (zext u64 width) cs cap)))))])
      (when (= test 2) (return 0))
      (with-view #:mut ([meta w -> src] [source w -> source])
        (when (!= (decode! meta source id rec len info) 0) (return -11)))
      (set-field! w complete (and (field spec identity) (= (field info stored) (trunc i32 width))))
      (when (and (field spec filtered) (= test 0))
        (with-view #:mut ([source w -> source])
          (unless (sql-write-publish! view source) (return -11)))
        (set-field! w pending (bytes-from-slice rec len))
        (return 1))
      (accept! w eng tx targets spec rec len))))

(define-fn (visit! [w : (Mut SelectWork)] [eng : (Ref DbEngine)] [tx : (Mut TxState)]
                   [targets : (Ref SqlWriteTargets)]
                   [spec : (Ref SqlInsertSpec)] [view : (Mut SqlWriteView)]
                   [id : i64] [buf : (Ref Bytes)] [off : u64] [len : u64]) -> i32
  #:effects (WriteInterrupted SqlCollate)
  (let ([i (field w visits)])
    (when (= (bitand i 255) 0)
      (when (!= (sqlite_io_peek_page_err) 0) (return -1))
      (when (perform WriteInterrupted) (return -9)))
    (set-field! w visits (+ i 1)))
  (let-view ([(data n) (bytes-slice buf)])
    (if (and (<= off n) (<= len (- n off)))
        (let-view ([rec (sub-slice data off len)])
          (visit-record! w eng tx targets spec view id rec len))
        -11)))

(define-fn (sql-insert-select-next! [s : (Mut SqlInsertSelect)] [eng : (Ref DbEngine)] [tx : (Mut TxState)]
                                    [view : (Mut SqlWriteView)] [accepted : bool]) -> i32
  #:effects (WriteInterrupted SqlCollate)
  (with-view #:mut ([cur s -> cur] [w s -> work] [targets s -> targets] [spec s -> spec])
    (when (= (field w status) 1)
      (with-view #:mut ([row w -> source])
        (set-field! row slab (replace-field! view slab (bytes-empty))))
      (let ([pending (replace-field! w pending (bytes-empty))])
        (set-field! w status
          (if accepted
              (let-view ([(rec n) (bytes-slice pending)]) (accept! w eng tx targets spec rec n))
              0))))
    (when (= (field w status) 0)
      (if (not (field cur clustered))
          (with-view #:mut ([tc cur -> tcur])
            (ignore
              (handle
                (tx-table-cursor-scan! tc)
                [(ScanKvSpan id buf off len)
                 (set-field! w status (visit! w eng tx targets spec view id buf off len))
                 (= (field w status) 0)])))
          (with-view #:mut ([ic cur -> icur])
            (ignore
              (handle
                (tx-index-cursor-scan-kv! ic)
                [(KScanKvSpan _kbuf _koff _klen vbuf voff vlen)
                 (set-field! w status (visit! w eng tx targets spec view 0 vbuf voff vlen))
                 (= (field w status) 0)])))))
    (field w status)))

(define-fn (sql-insert-select-result [s : (Ref SqlInsertSelect)]) -> SqlInsertResult
  (field (field (field s work) insert) result))
