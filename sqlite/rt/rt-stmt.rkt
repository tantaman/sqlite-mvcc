#lang bedrock

;; 0-Unsafe Prepared Statement Lifecycle, Binding, Execution, Stepping,
;; Column Access & `sqlite3_exec` / `db_*` Runtime (`sqlite/rt-stmt.rkt`).
;;
;; Replaces `parser.brk`, `statement.brk`, `prepare.brk`, `transaction.brk`,
;; `step.brk`, and statement/exec wrappers in `connection.brk` & `worker.brk`.

(require (for-syntax racket/base)
         bedrock/std/vec
         bedrock/std/cstring
         bedrock/std/optional-box
         bedrock/std/sync
         bedrock/std/bytes-sugar
         "../common/bytes.rkt"
         "../storage/mvcc.rkt"
         "../storage/storage-io.rkt"
         "../grammar/sql-lexer-safe.rkt"
         "../grammar/sql-parser-ast.rkt"
         "../sql-core/sql-prepare.rkt"
         "../sql-core/sql-resolve.rkt"
         "../common/sql-text.rkt"
         "../sql-core/sql-buffer.rkt"
         "../common/sql-cell.rkt"
         "../sql-core/sql-eval.rkt"
         "../sql-core/sql-results.rkt"
         "../sql-core/sql-result-columns.rkt"
         "../runtime/sql-rows.rkt"
         "../sql-core/sql-table.rkt"
         "../sql-core/sql-index.rkt"
         "../sql-core/sql-catalog.rkt"
         "../sql-core/sql-collation.rkt"
         "../sql-core/sql-enums.rkt"
         "../sql-core/sql-tree.rkt"
         "../sql-core/sql-parameters.rkt"
         "../sql-core/sql-value-cache.rkt"
         "../sql-exec/sql-point.rkt"
         "../sql-core/sql-stream.rkt"
         "../sql-plan/sql-plan-pipeline.rkt"
         "../sql-write/sql-dml-engine.rkt"
         "../sql-core/sql-savepoints.rkt"
         "../sql-exec/sql-stmt-exec.rkt"
         "sql-library.rkt"
         (only-in "../sql-core/sql-functions.rkt" sql-functions-builtin-mask)
         (only-in "../sql-exec/sql-pragma.rkt"
                  MetaResolve MetaPushTableStar MetaLookupTableCol MetaExpandView
                  sql-meta-push-table-star! sql-meta-push-table-col! sql-stmt-resolve-col-meta!)
         (only-in "../storage/branch.rkt" db-engine-sweep-after-gc!)
         (only-in "../sql-branch/sql-branch-merge.rkt" BrExecSql)
         (only-in "../sql-core/sql-rich-types.rkt"
                  SUBTYPE_NONE SUBTYPE_ENUM
                  RichEnumLookup RichEnumFindByName RichEnumGetInfo
                  rich-val-extract-uuid! rich-val-format-text! rich-array-parse-json-text!)
         (only-in "../json/ext-json-tree.rkt" json-valid?)
         "rt-ffi.rkt"
         "rt-types.rkt"
         "rt-shared-db.rkt"
         "rt-conn.rkt"
         "rt-udf.rkt"
         "rt-eval.rkt"
         "rt-query.rkt"
         "rt-dml-ddl.rkt"
         (except-in "rt-admin.rkt" rt-sqlite-rc-to-db-rc rt-ic-open-snapshot!))

(provide
  ;; Borrowed-cursor materialization & effect-handling wrappers
  rt-db-materialize-borrowed-cursors!
  rt-db-clear-tx-state-full!
  rt-db-abort-main-tx-full!
  rt-sqlite3-backup-init-full!
  rt-sqlite3-backup-step-full!
  rt-sqlite3-backup-finish-full!
  rt-db-conn-rollback-full!

  ;; Statement preparation, lifecycle & inspection (`sqlite3_prepare_*`, `reset`, `finalize`, `sql`, `stmt_*`)
  rt-sqlite3-prepare-v3!
  rt-sqlite3-prepare-v2!
  rt-sqlite3-prepare!
  rt-sqlite3-reset!
  rt-sqlite3-finalize!
  rt-sqlite3-sql
  rt-sqlite3-expanded-sql
  rt-sqlite3-stmt-readonly
  rt-sqlite3-stmt-isexplain
  rt-sqlite3-stmt-busy
  rt-sqlite3-stmt-status!
  rt-sqlite3-db-handle
  rt-sqlite3-next-stmt

  ;; Parameter binding (`sqlite3_bind_*`, `clear_bindings`)
  rt-sqlite3-bind-parameter-count
  rt-sqlite3-bind-parameter-index
  rt-sqlite3-bind-parameter-name
  rt-sqlite3-clear-bindings!
  rt-sqlite3-bind-null!
  rt-sqlite3-bind-int!
  rt-sqlite3-bind-int64!
  rt-sqlite3-bind-double!
  rt-sqlite3-bind-text!
  rt-sqlite3-bind-text64!
  rt-sqlite3-bind-blob!
  rt-sqlite3-bind-blob64!
  rt-sqlite3-bind-zeroblob!
  rt-sqlite3-bind-zeroblob64!
  rt-sqlite3-bind-value!
  rt-sqlite3-bind-bool!
  rt-sqlite3-bind-uuid!
  rt-sqlite3-bind-json!
  rt-sqlite3-bind-array-json!

  ;; Stepping & worker hooks (`sqlite3_step`, `rt-stmt-step-ex!`, `rt-stmt-pre-yield!`, etc.)
  rt-stmt-step-ex!
  rt-sqlite3-step!
  rt-stmt-pre-yield!
  rt-stmt-resume-row!
  rt-stmt-cancel-begin!
  rt-stmt-cancel-end!
  rt-stmt-col-bool
  rt-stmt-col-uuid

  ;; Column count, origin metadata & value accessors (`sqlite3_column_*`, `data_count`)
  rt-sqlite3-column-count
  rt-sqlite3-data-count
  rt-sqlite3-column-name
  rt-sqlite3-column-decltype
  rt-sqlite3-column-database-name
  rt-sqlite3-column-table-name
  rt-sqlite3-column-origin-name
  rt-sqlite3-column-type
  rt-sqlite3-column-subtype
  rt-sqlite3-column-int
  rt-sqlite3-column-int64
  rt-sqlite3-column-double
  rt-sqlite3-column-text!
  rt-sqlite3-column-text-span!
  rt-sqlite3-column-blob!
  rt-sqlite3-column-bytes!
  rt-sqlite3-column-value!

  ;; `sqlite3_exec` & concurrency-first `db_commit` / `db_exec` / `db_conn_is_object?`
  rt-exec-internal-sql!
  rt-sqlite3-exec!
  rt-db-conn-commit!
  rt-db-conn-exec!
  rt-db-conn-is-object?
  rt-db-conn-is-async-commit?)

;; ============================================================================
;; 0. Small Helpers & Statement Resource Management
;; ============================================================================

(define-fn (rt-stmt-cat-some? [c : (Ref OptCatalogSnap)]) -> bool #:inline always
  (match c [(CatSome _) #t] [(CatNone) #f]))

(define-fn (rt-stmt-sdb-some? [s : (Ref OptSharedDb)]) -> bool #:inline always
  (match s [(SdbSome _) #t] [(SdbNone) #f]))

(define-fn (rt-stmt-cat-id [c : (Ref OptCatalogSnap)]) -> u64 #:inline always
  (match c
    [(CatSome sh) (let-view ([cat (shared-deref sh)]) (rt-ref-id cat))]
    [(CatNone) 0]))

(define-view (rt-stmt-opt-cstr-view [use : bool] [cs : (Ref CString)] [eb : (Ref Bytes)])
  -> ([s : (Ref (Slice u8 n))] [n : u64])
  (if (and use (not (cstring-null? cs)))
      (let-view ([(xs xn) (cstring-view cs)]) (yield xs xn))
      (let-view ([(xs _xn) (bytes-slice eb)])
        (let-view ([z (sub-slice xs 0 0)]) (yield z 0)))))

(define-fn (rt-stmt-max-len [dbh : u64]) -> u64
  (when (= dbh 0) (return 1000000000))
  (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
    (if (= xn 0)
        1000000000
        (let-view ([db (slice-at xs 0)])
          (let ([lim (array-ref (field db limits) RT_SQLITE_LIMIT_LENGTH)])
            (if (> lim 0) (zext u64 lim) 1000000000))))))

(define-fn (rt-stmt-clear-text-cache-slow! [p : (Mut RtStmt)]) -> Unit
  #:inline never
  (set-field! p held-row (box-empty #:types (SqlHeldRow)))
  (with-view #:mut ([cc p -> column-cache])
    (sql-cache-clear! cc rt-value-empty))
  (set-field! p text-cache-dirty #f))

(define-fn (rt-stmt-clear-text-cache! [p : (Mut RtStmt)]) -> Unit
  #:inline always
  (when (field p text-cache-dirty)
    (rt-stmt-clear-text-cache-slow! p)))

(define-fn (rt-stmt-free-text-cache! [p : (Mut RtStmt)]) -> Unit
  (rt-stmt-clear-text-cache! p)
  (with-view #:mut ([cc p -> column-cache])
    (sql-cache-drop! cc)))

(define-fn (rt-stmt-free-col-meta! [p : (Mut RtStmt)]) -> Unit
  (with-view #:mut ([cm p -> col-meta])
    (sql-stmt-meta-clear! cm))
  (set-field! p col-meta-ready #f))

(define-fn (rt-stmt-clear-cur-vals! [p : (Mut RtStmt)]) -> Unit #:inline always
  (set-field! p cur-vals-ptr (rt-null-ptr))
  (set-field! p cur-vals-len 0))

(define-fn (rt-stmt-sync-point-vals! [p : (Mut RtStmt)]) -> Unit #:inline always
  (var [ptr : (Ptr u8) (rt-null-ptr)])
  (var [len : u64 0])
  (when (field p point-hit)
    (with-view ([ptb p -> point])
      (let-view ([(pts ptn) (optional-box-view ptb)])
        (when (> ptn 0)
          (let-view ([pt (slice-at pts 0)])
            (with-view ([vs pt -> values])
              (let-view ([(xs xn) (boxed-slice-view vs)])
                (set! ptr (rt-rtval-slice-ptr xs xn))
                (set! len xn))))))))
  (set-field! p cur-vals-ptr ptr)
  (set-field! p cur-vals-len len))

(define-fn (rt-stmt-sync-volcano-vals! [p : (Mut RtStmt)]) -> Unit #:inline always
  (var [ptr : (Ptr u8) (rt-null-ptr)])
  (var [len : u64 0])
  (with-view ([vp p -> volcano])
    (with-view ([stb vp -> stream])
      (let-view ([(sts stn) (optional-box-view stb)])
        (when (> stn 0)
          (let-view ([st (slice-at sts 0)])
            (with-view ([vs st -> values])
              (let-view ([(xs xn) (vec-slice vs)])
                (set! ptr (rt-rtval-slice-ptr xs xn))
                (set! len xn))))))))
  (set-field! p cur-vals-ptr ptr)
  (set-field! p cur-vals-len len))

(define-fn (rt-stmt-cursor-close! [p : (Mut RtStmt)]) -> Unit
  #:inline never
  (rt-stmt-clear-cur-vals! p)
  (with-view #:mut ([vp p -> volcano])
    (rt-volcano-plan-close! vp)))

(define-fn (rt-stmt-drop-point! [p : (Mut RtStmt)]) -> Unit
  (rt-stmt-clear-cur-vals! p)
  (when (with-view ([pt p -> point]) (box-empty? pt)) (return))
  (with-view #:mut ([rs p -> rs]) (rt-result-set-clear! rs))
  (set-field! p point (box-empty #:types ((SqlPoint RtVal))))
  (set-field! p point-cat (CatNone))
  (set-field! p point-tid 0)
  (set-field! p point-hit #f)
  (set-field! p point-rowid 0))

(define-fn (rt-stmt-reset-results! [p : (Mut RtStmt)]) -> Unit
  #:inline always
  (rt-stmt-clear-cur-vals! p)
  (when (with-view ([lr p -> literal-row]) (not (box-empty? lr))) (return))
  (when (with-view ([pt p -> point]) (not (box-empty? pt)))
    (set-field! p point-hit #f)
    (set-field! p row-source RT_ROW_SRC_NONE)
    (return))
  (when (and (field (field p volcano) exhausted) (> (field (field p volcano) bound-lo) 0))
    (return))
  (rt-stmt-cursor-close! p)
  (with-view #:mut ([rs p -> rs]) (rt-result-set-clear! rs)))

(define-fn (rt-stmt-is-busy? [p : (Ref RtStmt)]) -> bool #:inline always
  (or (!= (field p row-source) RT_ROW_SRC_NONE)
      (field (field p volcano) active)))

(define-fn (rt-stmt-nrows [p : (Ref RtStmt)]) -> u64 #:inline always
  (cond
    [(with-view ([lr p -> literal-row]) (not (box-empty? lr))) 1]
    [(with-view ([pt p -> point]) (not (box-empty? pt))) (if (field p point-hit) 1 0)]
    [(field (field p volcano) active) (if (field (field p volcano) has-cur-row) 1 0)]
    [else (with-view ([rs p -> rs]) (with-view ([rw rs -> rows]) (with-view ([rv rw -> rows]) (vec-len rv))))]))

(define-fn (rt-stmt-ncols [p : (Ref RtStmt)]) -> u64 #:inline always
  (if (with-view ([lr p -> literal-row]) (not (box-empty? lr)))
      (with-view ([lr p -> literal-row])
        (let-view ([(ls ln) (optional-box-view lr)])
          (if (> ln 0)
              (let-view ([lit (slice-at ls 0)])
                (with-view ([r lit -> row]) (with-view ([vs r -> values]) (boxed-slice-len vs))))
              0)))
      (with-view ([rs p -> rs])
        (with-view ([cs rs -> cols]) (with-view ([cv cs -> values]) (boxed-slice-len cv))))))

(define-fn (rt-db-has-busy-stmt? [dbh : u64] [exclude-sh : u64]) -> bool
  (when (= dbh 0) (return #f))
  (var [handles : (Vec u64) (vec-new #:types (u64))])
  (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
    (when (> xn 0)
      (let-view ([db (slice-at xs 0)])
        (with-view ([st db -> stmts])
          (let-view ([(ss sn) (vec-slice st)])
            (for-index ([i sn])
              (let ([sh (slice-ref ss i)])
                (when (!= sh exclude-sh) (vec-push! handles sh)))))))))
  (var [busy : bool #f])
  (let-view ([(hs hn) (vec-slice handles)])
    (for-index ([i hn])
      (when (not busy)
        (let-view ([(ps pn) (rt-handle-view #:types (RtStmt) (slice-ref hs i))])
          (when (> pn 0)
            (let-view ([p (slice-at ps 0)])
              (when (rt-stmt-is-busy? p) (set! busy #t))))))))
  busy)

(define-fn (rt-db-maybe-clear-interrupt-slow! [dbh : u64] [exclude-sh : u64]) -> Unit
  #:inline never
  (when (not (rt-db-has-busy-stmt? dbh exclude-sh))
    (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
      (when (> xn 0)
        (let-view #:mut ([db (slice-at xs 0)])
          (with-view #:mut ([intr db -> interrupted])
            (ignore (atomic-cas! intr RT_INTERRUPT_USER 0 #:order acq-rel))))))))

(define-fn (rt-db-maybe-clear-interrupt! [dbh : u64] [exclude-sh : u64]) -> Unit
  #:inline always
  (when (= dbh 0) (return))
  (let ([is-int (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
                  (and (> xn 0)
                       (let-view ([db (slice-at xs 0)])
                         (with-view ([intr db -> interrupted])
                           (!= (atomic-load intr #:order relaxed) 0)))))])
    (when is-int (rt-db-maybe-clear-interrupt-slow! dbh exclude-sh))))

;; Values of a connection's `interrupted` atomic:
;;   1 (`RT_INTERRUPT_USER`): set by `sqlite3_interrupt`
;;   2 (`RT_INTERRUPT_CANCEL`): set while `sh` is stopped for reset/finalize
(define-const RT_INTERRUPT_USER   : u64 1)
(define-const RT_INTERRUPT_CANCEL : u64 2)

;; Makes the unfinished step of `sh` stop as after `sqlite3_interrupt`, once it
;; goes on. Follow with `rt-stmt-cancel-end!` when the step has returned.
(define-fn (rt-stmt-cancel-begin! [sh : u64]) -> Unit
  (let ([dbh (rt-stmt-db-handle sh)])
    (when (!= dbh 0)
      (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
        (when (> xn 0)
          (let-view ([db (slice-at xs 0)])
            (with-view ([intr db -> interrupted])
              (ignore (atomic-cas! intr 0 RT_INTERRUPT_CANCEL #:order acq-rel)))))))))

;; Takes back what `rt-stmt-cancel-begin!` left: nobody saw the step's result.
;; An interrupt from `sqlite3_interrupt` (`RT_INTERRUPT_USER`) stays intact.
(define-fn (rt-stmt-cancel-end! [sh : u64]) -> Unit
  (var [cleared-cancel : bool #f])
  (let ([dbh (rt-stmt-db-handle sh)])
    (when (!= dbh 0)
      (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
        (when (> xn 0)
          (let-view ([db (slice-at xs 0)])
            (with-view ([intr db -> interrupted])
              (set! cleared-cancel (atomic-cas! intr RT_INTERRUPT_CANCEL 0 #:order acq-rel))))))))
  (when cleared-cancel
    (let-view ([(ps pn) (rt-handle-mut-view #:types (RtStmt) sh)])
      (when (> pn 0)
        (let-view #:mut ([p (slice-at ps 0)])
          (when (= (field p last-step-rc) RT_SQLITE_INTERRUPT)
            (set-field! p last-step-rc RT_SQLITE_OK)
            (rt-stmt-clear-db-err! (field p db-handle))))))))

(define-fn (rt-stmt-db-handle [sh : u64]) -> u64
  (when (= sh 0) (return 0))
  (let-view ([(ps pn) (rt-handle-view #:types (RtStmt) sh)])
    (if (= pn 0) 0 (let-view ([p (slice-at ps 0)]) (field p db-handle)))))

(define-fn (rt-stmt-fail-step! [p : (Mut RtStmt)] [rc : i32]) -> i32
  (set-field! p executed #t)
  (set-field! p row-source RT_ROW_SRC_NONE)
  (rt-stmt-clear-cur-vals! p)
  (let ([dbh (field p db-handle)])
    (var [r : i32 rc])
    (when (!= dbh 0)
      (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
        (when (> xn 0)
          (let-view ([db (slice-at xs 0)])
            (set! r (rt-db-return-rc db rc))))))
    (set-field! p last-step-rc r)
    r))

(define-fn (rt-stmt-params-to-shared [p : (Ref RtStmt)]) -> (Shared (Vec SqlResultCell))
  (let ([pv (vec-new #:types (SqlResultCell))])
    (with-view ([pars p -> parameters])
      (with-view ([vs pars -> values])
        (let-view ([(xs xn) (boxed-slice-view vs)])
          (for-index ([i xn])
            (let-view ([v (slice-at xs i)])
              (vec-push! pv (rt-val-to-owned-cell v)))))))
    (share pv)))

(define-fn (rt-stmt-set-db-err-bytes! [dbh : u64] [code : i32] [msg : (Ref Bytes)]) -> Unit
  (when (!= dbh 0)
    (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
      (when (> xn 0)
        (let-view #:mut ([db (slice-at xs 0)])
          (rt-db-set-error-bytes! db code msg))))))

(define-fn (rt-stmt-set-db-err-slice! [dbh : u64] [code : i32]
                                      [msg : (Ref (Slice u8 n))] [n : u64]) -> Unit
  (when (!= dbh 0)
    (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
      (when (> xn 0)
        (let-view #:mut ([db (slice-at xs 0)])
          (rt-db-set-error! db code msg n))))))

(define-fn (rt-stmt-set-db-err-cstr! [dbh : u64] [code : i32] [cstr : (Ptr u8)]) -> Unit
  (when (!= dbh 0)
    (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
      (when (> xn 0)
        (let-view #:mut ([db (slice-at xs 0)])
          (rt-db-set-error-cstr! db code cstr))))))

(define-fn (rt-stmt-clear-db-err! [dbh : u64]) -> Unit
  (when (!= dbh 0)
    (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
      (when (> xn 0)
        (let-view #:mut ([db (slice-at xs 0)])
          (rt-db-clear-error! db))))))

;; ============================================================================
;; 1. Borrowed Volcano Cursor Materialization & Effect-Handling Wrappers
;; ============================================================================

;; Clone the current Volcano `SqlStream.values` row into an owned `SqlResultRow`.
(define-fn (rt-volcano-push-cur-row! [p : (Ref RtStmt)] [dst : (Mut SqlResultRows)]) -> Unit
  (with-view ([vp p -> volcano])
    (let ([rid (field vp cur-rowid)]
          [hr (field vp cur-has-rowid)])
      (with-view ([stb vp -> stream])
        (let-view ([(sts stn) (optional-box-view stb)])
          (when (> stn 0)
            (let-view ([st (slice-at sts 0)])
              (with-view ([vs st -> values])
                (let-view ([(xs xn) (vec-slice vs)])
                  (var [cells : (Vec SqlResultCell) (vec-with-cap #:types (SqlResultCell) xn)])
                  (for-index ([i xn])
                    (let-view ([v (slice-at xs i)])
                      (vec-push! cells (rt-val-to-owned-cell v))))
                  (var [row : SqlResultRow (SqlResultRow (vec-into-boxed-slice cells) rid hr)])
                  (sql-results-push! dst row))))))))))

;; Materialize any open Volcano streaming cursor borrowing `db.tx` into owned rows
;; in `s.rs` and detach its Volcano cursor BEFORE COMMIT / ROLLBACK / ROLLBACK TO / DML / DDL.
(define-fn (rt-db-materialize-borrowed-cursors! [dbh : u64]) -> Unit
  (when (= dbh 0) (return))
  (var [saved-err : i32 RT_SQLITE_OK])
  (var [saved-ext : i32 RT_SQLITE_OK])
  (var [saved-off : i32 -1])
  (var [saved-msg : Bytes (bytes-empty)])
  (var [handles : (Vec u64) (vec-new #:types (u64))])
  (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
    (when (= xn 0) (return))
    (let-view ([db (slice-at xs 0)])
      (set! saved-err (field db errcode))
      (set! saved-ext (field db extended-errcode))
      (set! saved-off (field db error-offset))
      (with-view ([em db -> errmsg])
        (let-view ([(es en) (bytes-slice em)])
          (when (> en 0) (bytes-append-slice! saved-msg es en))))
      (with-view ([st db -> stmts])
        (let-view ([(ss sn) (vec-slice st)])
          (for-index ([i sn]) (vec-push! handles (slice-ref ss i)))))))
  (let-view ([(hs hn) (vec-slice handles)])
    (for-index ([i hn])
      (let ([sh (slice-ref hs i)])
        (let-view ([(ps pn) (rt-handle-mut-view #:types (RtStmt) sh)])
          (when (> pn 0)
            (let-view #:mut ([s (slice-at ps 0)])
              (let ([has-stream (with-view ([vp s -> volcano])
                                  (and (not (field vp owns-tx))
                                       (or (!= (field vp tx-id) 0) (field vp active))))]
                    [is-active (field (field s volcano) active)])
                (when has-stream
                  (if (not is-active)
                      (rt-stmt-cursor-close! s)
                      (begin
                        (let ([had-cur (and (= (field s row-source) RT_ROW_SRC_VOLCANO)
                                            (field (field s volcano) has-cur-row))])
                          (var [tmp-rows : SqlResultRows (rt-empty-rows)])
                          (when had-cur
                            (rt-volcano-push-cur-row! s tmp-rows)
                            (var [held : (OptionalBox SqlHeldRow) (box-empty #:types (SqlHeldRow))])
                            (with-view #:mut ([vp s -> volcano])
                              (with-view #:mut ([stb vp -> stream])
                                (let-view ([(sts stn) (optional-box-mut-view stb)])
                                  (when (> stn 0)
                                    (let-view #:mut ([st (slice-at sts 0)])
                                      (set! held (box-present (sql-stream-hold! st))))))))
                            (set-field! s held-row held)
                            (set-field! s text-cache-dirty #t))
                          (loop ()
                            (when (field (field s volcano) active)
                              (let ([src (rt-volcano-plan-step! s 0 #f)])
                                (if (= src RT_SQLITE_ROW)
                                    (begin
                                      (when (field (field s volcano) has-cur-row)
                                        (rt-volcano-push-cur-row! s tmp-rows))
                                      (recur))
                                    (when (and (!= src RT_SQLITE_DONE) (= (field s last-step-rc) RT_SQLITE_OK))
                                      (var [rrc : i32 src])
                                      (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
                                        (when (> xn 0)
                                          (let-view ([db (slice-at xs 0)])
                                            (set! rrc (rt-db-return-rc db src)))))
                                      (set-field! s last-step-rc rrc))))))
                          (rt-stmt-cursor-close! s)
                          (let ([nr (with-view ([rv tmp-rows -> rows]) (vec-len rv))])
                            (with-view #:mut ([rs s -> rs])
                              (set-field! rs rows tmp-rows)
                              (set-field! rs borrowed-rows #f))
                            (when (> nr (field s stream-peak-rows))
                              (set-field! s stream-peak-rows nr))
                            (set-field! s cur-row 0)
                            (set-field! s row-source
                              (if (and had-cur (> nr 0)) RT_ROW_SRC_RS RT_ROW_SRC_NONE))))))))))))))
  ;; Restore caller error state on `db`
  (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
    (when (> xn 0)
      (let-view #:mut ([db (slice-at xs 0)])
        (set-field! db errcode saved-err)
        (set-field! db extended-errcode saved-ext)
        (set-field! db error-offset saved-off)
        (set-field! db errmsg saved-msg)))))

(define-fn (rt-db-clear-tx-state-full! [dbh : u64]) -> Unit
  (when (= dbh 0) (return))
  (rt-db-materialize-borrowed-cursors! dbh)
  (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
    (when (> xn 0)
      (let-view #:mut ([db (slice-at xs 0)])
        (handle (rt-db-clear-tx-state! db) [(RtMaterializeCursors _d) (void)])))))

(define-fn (rt-db-abort-main-tx-full! [dbh : u64]) -> Unit
  (when (= dbh 0) (return))
  (rt-db-materialize-borrowed-cursors! dbh)
  (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
    (when (> xn 0)
      (let-view #:mut ([db (slice-at xs 0)])
        (handle (rt-db-clear-tx-state! db) [(RtMaterializeCursors _d) (void)])
        (with-view ([rh db -> rollback-hook])
          (when (rt-rollback-present? rh) (rt-rollback-call! rh)))))))

(define-fn (rt-sqlite3-backup-init-full! [dest-dbh : u64] [dest-name : (Ref (Slice u8 dn))] [dn : u64]
                                         [src-dbh : u64] [src-name : (Ref (Slice u8 sn))] [sn : u64]) -> u64
  (handle
    (rt-sqlite3-backup-init! dest-dbh dest-name dn src-dbh src-name sn)
    [(RtMaterializeCursors d) (rt-db-materialize-borrowed-cursors! d)]))

(define-fn (rt-sqlite3-backup-step-full! [bh : u64] [n-page : i32]) -> i32
  (handle
    (rt-sqlite3-backup-step! bh n-page)
    [(RtMaterializeCursors d) (rt-db-materialize-borrowed-cursors! d)]))

(define-fn (rt-sqlite3-backup-finish-full! [bh : u64]) -> i32
  (handle
    (rt-sqlite3-backup-finish! bh)
    [(RtMaterializeCursors d) (rt-db-materialize-borrowed-cursors! d)]))

(define-fn (rt-db-conn-rollback-full! [ch : u64]) -> i32
  (handle
    (rt-db-conn-rollback! ch)
    [(RtMaterializeCursors d) (rt-db-materialize-borrowed-cursors! d)]))

;; ============================================================================
;; 2. SQL Preparation, Authorizer, Reset, Finalize & Statement Metadata
;; ============================================================================

(define-fn (rt-parse-stmt-from-sql-ex! [dbh : u64] [sql : (Ref (Slice u8 len))] [len : u64]
                                       [start : u64] [is-public : bool] [skip-lits : bool]
                                       [out : (Mut SqlPrepared)] [out-err : (Mut Bytes)]) -> Unit
  (bytes-clear! out-err)
  (var [ebuf : (Array u8 256) (array-repeat (trunc u8 0) 256)])
  (var [arena-opt : (OptionalBox SqlAstArena) (box-empty #:types (SqlAstArena))])
  (when (!= dbh 0)
    (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
      (when (> xn 0)
        (let-view #:mut ([db (slice-at xs 0)])
          (when (with-view ([ab db -> ast-arena]) (box-empty? ab))
            (set-field! db ast-arena (box-present (sql-ast-arena-new))))
          (set! arena-opt (replace-field! db ast-arena (box-empty #:types (SqlAstArena))))))))
  (when (box-empty? arena-opt)
    (set! arena-opt (box-present (sql-ast-arena-new))))
  (let-view #:mut ([(as an) (optional-box-mut-view arena-opt)] [ea (array-slice ebuf)])
    (when (> an 0)
      (let-view #:mut ([arena (slice-at as 0)])
        (handle
          (sql-prepare-ex! arena sql len start is-public skip-lits out ea 256)
          [(LacksColumn schema table col exp) (rt-lacks-column? dbh schema table col exp)]))))
  ;; Return reusable AST arena back to `db`
  (when (!= dbh 0)
    (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
      (when (> xn 0)
        (let-view #:mut ([db (slice-at xs 0)])
          (set-field! db ast-arena arena-opt)))))
  (when (unlikely (!= (array-ref ebuf 0) 0))
    (var [el : u64 0])
    (loop ([i : u64 0]) #:invariant (<= i 256)
      (when (< i 256)
        (if (!= (array-ref ebuf i) 0)
            (begin (set! el (+! i 1)) (recur (+! i 1)))
            (void))))
    (when (> el 0)
      (let ([el2 (min el 256)])
        (let-view ([ea (array-slice ebuf)])
          (let-view ([es (sub-slice ea 0 el2)])
            (bytes-append-slice! out-err es el2)))))))

(define-fn (rt-parse-stmt-from-sql! [dbh : u64] [sql : (Ref (Slice u8 len))] [len : u64]
                                    [start : u64] [is-public : bool]
                                    [out : (Mut SqlPrepared)] [out-err : (Mut Bytes)]) -> Unit
  (rt-parse-stmt-from-sql-ex! dbh sql len start is-public #f out out-err))

(define-fn (rt-parse-select-from-sql! [dbh : u64] [sql : (Ref (Slice u8 len))] [len : u64]
                                      [out-sel : (Mut (OptionalBox SqlSelect))]) -> Unit
  (mut-set! out-sel (box-empty #:types (SqlSelect)))
  (when (= dbh 0) (return))
  (var [ebuf : (Array u8 256) (array-repeat (trunc u8 0) 256)])
  (var [arena-opt : (OptionalBox SqlAstArena) (box-empty #:types (SqlAstArena))])
  (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
    (when (> xn 0)
      (let-view #:mut ([db (slice-at xs 0)])
        (when (with-view ([ab db -> ast-arena]) (box-empty? ab))
          (set-field! db ast-arena (box-present (sql-ast-arena-new))))
        (set! arena-opt (replace-field! db ast-arena (box-empty #:types (SqlAstArena)))))))
  (when (box-empty? arena-opt) (return))
  (let-view #:mut ([(as an) (optional-box-mut-view arena-opt)] [ea (array-slice ebuf)])
    (when (> an 0)
      (let-view #:mut ([arena (slice-at as 0)])
        (mut-set! out-sel
          (handle (sql-prepare-select! arena sql len ea 256)
            [(LacksColumn schema table col exp) (rt-lacks-column? dbh schema table col exp)])))))
  (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
    (when (> xn 0)
      (let-view #:mut ([db (slice-at xs 0)])
        (set-field! db ast-arena arena-opt)))))

(define-fn (rt-stmt-authorize-prepared! [dbh : u64] [parsed : (Ref SqlPrepared)]) -> i32
  (let ([has-auth (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
                    (and (> xn 0)
                         (let-view ([db (slice-at xs 0)])
                           (with-view ([ah db -> auth-hook]) (rt-auth-present? ah)))))])
    (when (not has-auth) (return RT_SQLITE_OK)))
  (var [mname : Bytes (bytes-lit "main")])
  (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
    (when (> xn 0)
      (let-view ([db (slice-at xs 0)])
        (with-view ([mn db -> main-db-name])
          (when (not (cstring-null? mn))
            (let-view ([(ms mln) (cstring-view mn)])
              (when (> mln 0) (set! mname (bytes-from-slice ms mln)))))))))
  (let-view ([(ms mln) (bytes-slice mname)])
    (handle
      (sql-authorize parsed ms mln)
      [(SqlAuthorize action a b schema)
       (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
         (if (= xn 0)
             RT_SQLITE_OK
             (let-view ([db (slice-at xs 0)])
               (with-view ([ah db -> auth-hook])
                 (rt-auth-call! ah action a b schema)))))]
      [(SqlTempView vname)
       (if (cstring-null? vname)
           #f
           (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
             (if (= xn 0)
                 #f
                 (let-view #:mut ([db (slice-at xs 0)])
                   (with-view #:mut ([tb db -> temp-db])
                     (let-view ([(ts tn) (optional-box-mut-view tb)])
                       (and (> tn 0)
                            (let-view #:mut ([tdb (slice-at ts 0)])
                              (let ([csh (rt-adb-get-catalog! tdb)])
                                (let-view ([cat (shared-deref csh)] [(vn vnl) (cstring-view vname)])
                                  (>= (rt-catalog-find-view-slot cat vn vnl) 0)))))))))))])
      ))

(define-fn (rt-stmt-new-empty [dbh : u64] [prep-flags : u32] [info : SqlStatementInfo]
                              [ast : (OptionalBox SqlStatement)]
                              [lit : (OptionalBox SqlLiterals)]
                              [n-params : u64] [cache-write : bool]) -> RtStmt
  (let ([wp (if cache-write
                (box-present (sql-write-plan-new))
                (box-empty #:types (SqlWritePlan)))])
    (RtStmt
      (rt-null-ptr) 0
      0 dbh ast prep-flags info
      (sql-parameters n-params rt-val-null)
      #f (rt-result-set-empty) lit #f #f RT_ROW_SRC_NONE RT_SQLITE_OK 0
      (SqlColumnCache (vec-into-boxed-slice (vec-new #:types (SqlValueText)))
                      (vec-into-boxed-slice (vec-new #:types (RtValue))))
      (box-empty #:types (SqlHeldRow))
      #f (sql-stmt-meta-new) #f wp (CatNone)
      (box-empty #:types (SqlPipeline))
      (box-empty #:types ((SqlPoint RtVal)))
      (CatNone) 0 #f 0
      (rt-volcano-plan-empty)
      0 0 0 0 0 0 0)))

(define-fn (rt-prepare-v3-ex! [dbh : u64] [z-sql : (Ptr u8)] [n-byte : i32]
                              [prep-flags : u32] [allow-skip-lits : bool]
                              [out-sh : (Mut u64)]
                              [out-tail : (Mut (Ptr u8))]) -> i32
  (mut-set! out-sh 0)
  (mut-set! out-tail (rt-null-ptr))
  (when (= dbh 0) (return RT_SQLITE_MISUSE))
  (var [has-sdb : bool #f])
  (var [can-skip-lits : bool #f])
  (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
    (when (> xn 0)
      (let-view #:mut ([db (slice-at xs 0)])
        (set! has-sdb (with-view ([s db -> sdb]) (rt-stmt-sdb-some? s)))
        (when has-sdb
          (rt-db-clear-error! db)
          (when allow-skip-lits
            (let ([has-auth (with-view ([ah db -> auth-hook]) (rt-auth-present? ah))]
                  [is-intr (with-view ([intr db -> interrupted])
                             (!= (atomic-load intr #:order relaxed) 0))])
              (set! can-skip-lits (and (not has-auth) (not is-intr)))))))))
  (when (not has-sdb) (return RT_SQLITE_MISUSE))
  (when (rt-ptr-null? z-sql)
    (return RT_SQLITE_OK))
  (let ([len (if (< n-byte 0) (rt-cstr-len z-sql) (zext u64 n-byte))])
    (var [parsed : SqlPrepared
           (SqlPrepared (box-empty #:types (SqlStatement))
                        (box-empty #:types (SqlLiterals))
                        0 0 -1 (SqlStatementInfo #f 0 #f))])
    (var [perr : Bytes (bytes-empty)])
    (let-view ([(ss sn) (rt-raw-bytes-view z-sql len)])
      (rt-parse-stmt-from-sql-ex! dbh ss sn 0 #t can-skip-lits parsed perr))
    (when (and (!= (field parsed eof) 0) (= (bytes-len perr) 0))
      (mut-set! out-tail (rt-ptr-add z-sql (if (= (field parsed eof) 2) (field parsed next) len)))
      (return RT_SQLITE_OK))
    (let ([has-ast (with-view ([ab parsed -> statement]) (not (box-empty? ab)))]
          [has-lit (with-view ([lb parsed -> literals]) (not (box-empty? lb)))])
      (when (or (> (bytes-len perr) 0) (and (not has-ast) (not has-lit)))
        (let ([emsg (if (> (bytes-len perr) 0) perr (bytes-lit "syntax error"))])
          (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
            (when (> xn 0)
              (let-view #:mut ([db (slice-at xs 0)])
                (rt-db-set-error-bytes! db RT_SQLITE_ERROR emsg)
                (set-field! db error-offset (field parsed error-offset))))))
        (return RT_SQLITE_ERROR))
      (let ([arc (rt-stmt-authorize-prepared! dbh parsed)])
        (when (= arc RT_SQLITE_DENY)
          (rt-stmt-set-db-err-bytes! dbh RT_SQLITE_AUTH (bytes-lit "not authorized"))
          (return RT_SQLITE_AUTH)))
      (mut-set! out-tail (rt-ptr-add z-sql (field parsed next)))
      (let* ([info (field parsed info)]
             [n-params (if has-lit
                           0
                           (with-view ([ab parsed -> statement])
                             (let-view ([(as an) (optional-box-view ab)])
                               (if (> an 0)
                                   (let-view ([st (slice-at as 0)])
                                     (with-view ([pn st -> param-names]) (boxed-slice-len pn)))
                                   0))))]
             [cache-wr (and (not has-lit) (field info cache-write))]
             [ast-box (replace-field! parsed statement (box-empty #:types (SqlStatement)))]
             [lit-box (replace-field! parsed literals (box-empty #:types (SqlLiterals)))])
        (let ([sh (rt-handle-alloc (rt-stmt-new-empty dbh prep-flags info ast-box lit-box n-params cache-wr))])
          (let-view ([(ps pn) (rt-handle-mut-view #:types (RtStmt) sh)])
            (when (> pn 0)
              (let-view #:mut ([p (slice-at ps 0)])
                (set-field! p self-handle sh))))
          (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
            (when (> xn 0)
              (let-view #:mut ([db (slice-at xs 0)])
                (with-view #:mut ([sts db -> stmts]) (vec-push! sts sh)))))
          (mut-set! out-sh sh)
          RT_SQLITE_OK)))))

(define-fn (rt-prepare-v3-core! [dbh : u64] [z-sql : (Ptr u8)] [n-byte : i32]
                                [prep-flags : u32] [out-sh : (Mut u64)]
                                [out-tail : (Mut (Ptr u8))]) -> i32
  (rt-prepare-v3-ex! dbh z-sql n-byte prep-flags #f out-sh out-tail))

(define-fn (rt-sqlite3-prepare-v3! [dbh : u64] [z-sql : (Ptr u8)] [n-byte : i32]
                                   [prep-flags : u32] [pp-stmt : (Ptr u8)]
                                   [pz-tail : (Ptr u8)]) -> i32
  (when (or (= dbh 0) (rt-ptr-null? pp-stmt)) (return RT_SQLITE_MISUSE))
  (rt-write-ptr-ptr! pp-stmt (rt-null-ptr))
  (var [sh : u64 0])
  (var [tail : (Ptr u8) (rt-null-ptr)])
  (let ([rc (rt-prepare-v3-core! dbh z-sql n-byte prep-flags sh tail)])
    (when (= rc RT_SQLITE_OK)
      (unless (rt-ptr-null? pz-tail) (rt-write-ptr-ptr! pz-tail tail))
      (when (!= sh 0) (rt-write-ptr-ptr! pp-stmt (rt-handle-to-ptr sh))))
    rc))

(define-fn (rt-sqlite3-prepare-v2! [dbh : u64] [z-sql : (Ptr u8)] [n-byte : i32]
                                   [pp-stmt : (Ptr u8)] [pz-tail : (Ptr u8)]) -> i32
  (rt-sqlite3-prepare-v3! dbh z-sql n-byte 0 pp-stmt pz-tail))

(define-fn (rt-sqlite3-prepare! [dbh : u64] [z-sql : (Ptr u8)] [n-byte : i32]
                                [pp-stmt : (Ptr u8)] [pz-tail : (Ptr u8)]) -> i32
  (rt-sqlite3-prepare-v3! dbh z-sql n-byte 0 pp-stmt pz-tail))

(define-fn (rt-sqlite3-reset! [sh : u64]) -> i32
  #:inline always
  (when (= sh 0) (return RT_SQLITE_MISUSE))
  (var [rc : i32 RT_SQLITE_MISUSE])
  (var [dbh : u64 0])
  (let-view ([(ps pn) (rt-handle-mut-view #:types (RtStmt) sh)])
    (when (> pn 0)
      (let-view #:mut ([p (slice-at ps 0)])
        (if (field p stepping)
            (return RT_SQLITE_MISUSE)
            (begin
              (set! rc (field p last-step-rc))
              (set! dbh (field p db-handle))
              (set-field! p last-step-rc RT_SQLITE_OK)
              (set-field! p row-source RT_ROW_SRC_NONE)
              (rt-stmt-clear-cur-vals! p)
              (rt-stmt-clear-text-cache! p)
              (rt-stmt-reset-results! p)
              (set-field! p executed #f)
              (set-field! p cur-row 0))))))
  (when (!= dbh 0) (rt-db-maybe-clear-interrupt! dbh sh))
  rc)

(define-fn (rt-sqlite3-finalize! [sh : u64]) -> i32
  (when (= sh 0) (return RT_SQLITE_OK))
  (var [dbh : u64 0])
  (let-view ([(ps pn) (rt-handle-mut-view #:types (RtStmt) sh)])
    (when (= pn 0) (return RT_SQLITE_OK))
    (let-view #:mut ([p (slice-at ps 0)])
      (when (field p stepping) (return RT_SQLITE_MISUSE))
      (rt-stmt-cursor-close! p)
      (set! dbh (field p db-handle))
      (rt-stmt-free-text-cache! p)
      (rt-stmt-free-col-meta! p)
      (rt-stmt-drop-point! p)
      (with-view #:mut ([rs p -> rs]) (rt-result-set-clear! rs))
      (with-view #:mut ([wpb p -> write-plan])
        (let-view ([(ws wn) (optional-box-mut-view wpb)])
          (when (> wn 0)
            (let-view #:mut ([wp (slice-at ws 0)])
              (rt-write-plan-clear! wp)))))
      (set-field! p write-plan (box-empty #:types (SqlWritePlan)))
      (set-field! p write-plan-cat (CatNone))
      (set-field! p cached-pipe (box-empty #:types (SqlPipeline)))))
  ;; Unlink from `db.stmts` and check `zombie-close`
  (var [do-destroy : bool #f])
  (when (!= dbh 0)
    (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
      (when (> xn 0)
        (let-view #:mut ([db (slice-at xs 0)])
          (with-view #:mut ([sts db -> stmts])
            (let ([n (vec-len sts)])
              (var [found : u64 n])
              (let-view ([(ss sn) (vec-slice sts)])
                (for-index ([i sn])
                  (when (and (= found n) (= (slice-ref ss i) sh))
                    (set! found i))))
              (when (< found n)
                (ignore (vec-swap-remove! sts found)))))
          (when (and (field db zombie-close) (= (with-view ([sts db -> stmts]) (vec-len sts)) 0))
            (set! do-destroy #t)))))
    (unless do-destroy (rt-db-maybe-clear-interrupt! dbh sh)))
  (rt-handle-free! #:types (RtStmt) sh)
  (when do-destroy (rt-conn-destroy-now! dbh))
  RT_SQLITE_OK)

(define-fn (rt-sqlite3-sql [sh : u64]) -> (Ptr u8)
  (when (= sh 0) (return (rt-null-ptr)))
  (let-view ([(ps pn) (rt-handle-view #:types (RtStmt) sh)])
    (if (= pn 0)
        (rt-null-ptr)
        (let-view ([p (slice-at ps 0)])
          (if (with-view ([lr p -> literal-row]) (not (box-empty? lr)))
              (with-view ([lr p -> literal-row])
                (let-view ([(ls ln) (optional-box-view lr)])
                  (if (> ln 0)
                      (let-view ([lit (slice-at ls 0)]) (with-view ([rs lit -> raw-sql]) (rt-cstring-ptr rs)))
                      (rt-null-ptr))))
              (with-view ([ab p -> ast])
                (let-view ([(as an) (optional-box-view ab)])
                  (if (> an 0)
                      (let-view ([st (slice-at as 0)]) (with-view ([rs st -> raw-sql]) (rt-cstring-ptr rs)))
                      (rt-null-ptr)))))))))

(define-fn (rt-sqlite3-expanded-sql [sh : u64]) -> (Ptr u8)
  (when (= sh 0) (return (rt-null-ptr)))
  (let ([sql-p (rt-sqlite3-sql sh)])
    (when (rt-ptr-null? sql-p) (return (rt-null-ptr)))
    (let ([slen (rt-cstr-len sql-p)])
      (var [out : Bytes (bytes-empty)])
      (var [ok : bool #f])
      (let-view ([(ps pn) (rt-handle-view #:types (RtStmt) sh)])
        (when (> pn 0)
          (let-view ([p (slice-at ps 0)])
            (let ([max-len (rt-stmt-max-len (field p db-handle))])
              (with-view ([pars p -> parameters])
                (with-view ([vs pars -> values])
                  (let-view ([(xs xn) (boxed-slice-view vs)]
                             [(ss sn) (rt-raw-bytes-view sql-p slen)])
                    (let-view ([cs (rt-vals-as-cells-view xs xn)])
                      (set! ok (sql-expand! ss sn cs xn max-len out))))))))))
      (if (not ok)
          (rt-null-ptr)
          (let-view ([(os on) (bytes-slice out)])
            (rt-malloc-cstr os on))))))

(define-fn (rt-sqlite3-stmt-readonly [sh : u64]) -> i32
  (when (= sh 0) (return 1))
  (let-view ([(ps pn) (rt-handle-view #:types (RtStmt) sh)])
    (if (= pn 0)
        1
        (let-view ([p (slice-at ps 0)])
          (if (field (field p info) read-only) 1 0)))))

(define-fn (rt-sqlite3-stmt-isexplain [sh : u64]) -> i32
  (when (= sh 0) (return 0))
  (let-view ([(ps pn) (rt-handle-view #:types (RtStmt) sh)])
    (if (= pn 0)
        0
        (let-view ([p (slice-at ps 0)])
          (zext i32 (field (field p info) explain))))))

(define-fn (rt-sqlite3-stmt-busy [sh : u64]) -> i32
  (when (= sh 0) (return 0))
  (let-view ([(ps pn) (rt-handle-view #:types (RtStmt) sh)])
    (if (= pn 0)
        0
        (let-view ([p (slice-at ps 0)])
          (if (rt-stmt-is-busy? p) 1 0)))))

(define-fn (rt-sqlite3-stmt-status! [sh : u64] [op : i32] [reset-flg : i32]) -> i32
  (when (= sh 0) (return 0))
  (let-view ([(ps pn) (rt-handle-mut-view #:types (RtStmt) sh)])
    (if (= pn 0)
        0
        (let-view #:mut ([p (slice-at ps 0)])
          (cond
            [(= op RT_SQLITE_STMTSTATUS_FULLSCAN_STEP)
             (let ([v (field p status-fullscan-step)])
               (when (!= reset-flg 0) (set-field! p status-fullscan-step 0)) v)]
            [(= op RT_SQLITE_STMTSTATUS_SORT)
             (let ([v (field p status-sort)])
               (when (!= reset-flg 0) (set-field! p status-sort 0)) v)]
            [(= op RT_SQLITE_STMTSTATUS_AUTOINDEX)
             (let ([v (field p status-autoindex)])
               (when (!= reset-flg 0) (set-field! p status-autoindex 0)) v)]
            [(= op RT_SQLITE_STMTSTATUS_VM_STEP)
             (let ([v (field p status-vm-step)])
               (when (!= reset-flg 0) (set-field! p status-vm-step 0)) v)]
            [(= op RT_SQLITE_STMTSTATUS_RUN)
             (let ([v (field p status-run)])
               (when (!= reset-flg 0) (set-field! p status-run 0)) v)]
            [(= op RT_SQLITE_STMTSTATUS_MEMUSED)
             (let ([nr (with-view ([rs p -> rs]) (with-view ([rw rs -> rows]) (with-view ([rv rw -> rows]) (vec-len rv))))])
               (trunc i32 (+ 512 (* nr 32))))]
            [(= op RT_SQLITE_STMTSTATUS_STREAM_ROWS)
             (let* ([nr (rt-stmt-nrows p)]
                    [live (if (and (field (field p volcano) active)
                                   (> (field (field p volcano) live-buffered-rows) nr))
                              (field (field p volcano) live-buffered-rows)
                              nr)])
               (trunc i32 live))]
            [(= op RT_SQLITE_STMTSTATUS_STREAM_PEAK)
             (let ([v (trunc i32 (field p stream-peak-rows))])
               (when (!= reset-flg 0) (set-field! p stream-peak-rows 0)) v)]
            [(= op RT_SQLITE_STMTSTATUS_ENGINE) (field p status-engine)]
            [else 0])))))

(define-fn (rt-sqlite3-db-handle [sh : u64]) -> (Ptr u8)
  (when (= sh 0) (return (rt-null-ptr)))
  (let-view ([(ps pn) (rt-handle-view #:types (RtStmt) sh)])
    (if (= pn 0)
        (rt-null-ptr)
        (let-view ([p (slice-at ps 0)]) (rt-handle-to-ptr (field p db-handle))))))

(define-fn (rt-sqlite3-next-stmt [dbh : u64] [sh : u64]) -> (Ptr u8)
  (when (= dbh 0) (return (rt-null-ptr)))
  (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
    (if (= xn 0)
        (rt-null-ptr)
        (let-view ([db (slice-at xs 0)])
          (with-view ([sts db -> stmts])
            (let-view ([(ss sn) (vec-slice sts)])
              (if (= sn 0)
                  (rt-null-ptr)
                  (if (= sh 0)
                      (rt-handle-to-ptr (slice-ref ss 0))
                      (begin
                        (var [out : (Ptr u8) (rt-null-ptr)])
                        (for-index ([i sn])
                          (when (and (rt-ptr-null? out) (= (slice-ref ss i) sh) (< (+ i 1) sn))
                            (set! out (rt-handle-to-ptr (slice-ref ss (+ i 1))))))
                        out)))))))))

;; ============================================================================
;; 3. Parameter Binding (`sqlite3_bind_*`, `clear_bindings`)
;; ============================================================================

(define-fn (rt-sqlite3-bind-parameter-count [sh : u64]) -> i32
  (when (= sh 0) (return 0))
  (let-view ([(ps pn) (rt-handle-view #:types (RtStmt) sh)])
    (if (= pn 0)
        0
        (let-view ([p (slice-at ps 0)])
          (trunc i32 (with-view ([pars p -> parameters]) (with-view ([vs pars -> values]) (boxed-slice-len vs))))))))

(define-fn (rt-sqlite3-bind-parameter-index [sh : u64] [z-name : (Ptr u8)]) -> i32
  (when (or (= sh 0) (rt-ptr-null? z-name)) (return 0))
  (let ([nlen (rt-cstr-len z-name)])
    (let-view ([(ps pn) (rt-handle-view #:types (RtStmt) sh)]
               [(ns nn) (rt-raw-bytes-view z-name nlen)])
      (if (= pn 0)
          0
          (let-view ([p (slice-at ps 0)])
            (with-view ([ab p -> ast])
              (let-view ([(as an) (optional-box-view ab)])
                (if (= an 0)
                    0
                    (let-view ([st (slice-at as 0)])
                      (sql-parameter-index st ns nn))))))))))

(define-fn (rt-sqlite3-bind-parameter-name [sh : u64] [idx : i32]) -> (Ptr u8)
  (when (or (= sh 0) (< idx 1)) (return (rt-null-ptr)))
  (let ([slot (- (zext u64 idx) 1)])
    (let-view ([(ps pn) (rt-handle-view #:types (RtStmt) sh)])
      (if (= pn 0)
          (rt-null-ptr)
          (let-view ([p (slice-at ps 0)])
            (with-view ([ab p -> ast])
              (let-view ([(as an) (optional-box-view ab)])
                (if (= an 0)
                    (rt-null-ptr)
                    (let-view ([st (slice-at as 0)])
                      (with-view ([pns st -> param-names])
                        (let-view ([(ns nn) (boxed-slice-view pns)])
                          (if (>= slot nn)
                              (rt-null-ptr)
                              (let-view ([nm (slice-at ns slot)]) (rt-cstring-ptr nm))))))))))))))

(define-fn (rt-sqlite3-clear-bindings! [sh : u64]) -> i32
  (when (= sh 0) (return RT_SQLITE_MISUSE))
  (let-view ([(ps pn) (rt-handle-mut-view #:types (RtStmt) sh)])
    (if (= pn 0)
        RT_SQLITE_MISUSE
        (let-view #:mut ([p (slice-at ps 0)])
          (if (field p stepping)
              RT_SQLITE_MISUSE
              (begin
                (with-view #:mut ([pars p -> parameters])
                  (sql-parameters-clear! pars rt-val-null))
                RT_SQLITE_OK))))))

(define-fn (rt-bind-range-error! [dbh : u64]) -> i32
  #:inline never
  (rt-stmt-set-db-err-bytes! dbh RT_SQLITE_RANGE (bytes-lit "column index out of range"))
  RT_SQLITE_RANGE)

(define-fn (rt-bind-size-error! [dbh : u64]) -> i32
  #:inline never
  (rt-stmt-set-db-err-bytes! dbh RT_SQLITE_TOOBIG (bytes-lit "string or blob too big"))
  RT_SQLITE_TOOBIG)

(define-fn (rt-bind-scalar-at! [sh : u64] [idx : i32] [v : RtVal]) -> i32
  #:inline always
  (when (= sh 0) (return RT_SQLITE_MISUSE))
  (var [dbh : u64 0])
  (var [out-rc : i32 RT_SQLITE_OK])
  (let-view ([(ps pn) (rt-handle-mut-view #:types (RtStmt) sh)])
    (if (= pn 0)
        (return RT_SQLITE_MISUSE)
        (let-view #:mut ([p (slice-at ps 0)])
          (when (or (field p stepping) (field p executed)) (return RT_SQLITE_MISUSE))
          (set! dbh (field p db-handle))
          (with-view #:mut ([pars p -> parameters])
            (with-view #:mut ([vs pars -> values])
              (let-view #:mut ([(xs xn) (boxed-slice-mut-view vs)])
                (if (or (< idx 1) (>= (- (zext u64 idx) 1) xn))
                    (set! out-rc RT_SQLITE_RANGE)
                    (slice-set! xs (- (zext u64 idx) 1) v))))))))
  (if (= out-rc RT_SQLITE_RANGE) (rt-bind-range-error! dbh) out-rc))

(define-fn (rt-bind-cell-at! [sh : u64] [idx : i32] [c : (Ref SqlResultCell)]) -> i32
  (when (= sh 0) (return RT_SQLITE_MISUSE))
  (var [dbh : u64 0])
  (var [bad-state : bool #f])
  (let-view ([(ps pn) (rt-handle-view #:types (RtStmt) sh)])
    (if (= pn 0)
        (return RT_SQLITE_MISUSE)
        (let-view ([p (slice-at ps 0)])
          (set! dbh (field p db-handle))
          (set! bad-state (or (field p stepping) (field p executed))))))
  (when bad-state (return RT_SQLITE_MISUSE))
  (let ([max-len (rt-stmt-max-len dbh)]
        [clen (let-view ([(s n) (sql-cell-bytes c)]) n)])
    (if (> clen max-len)
        (let ([emp (sql-null-cell)])
          (var [in-range : bool #f])
          (let-view ([(ps pn) (rt-handle-mut-view #:types (RtStmt) sh)])
            (when (> pn 0)
              (let-view #:mut ([p (slice-at ps 0)])
                (with-view #:mut ([pars p -> parameters])
                  (set! in-range (sql-parameter-set! pars idx emp rt-val-publish!))))))
          (if in-range (rt-bind-size-error! dbh) (rt-bind-range-error! dbh)))
        (begin
          (var [ok : bool #f])
          (let-view ([(ps pn) (rt-handle-mut-view #:types (RtStmt) sh)])
            (when (> pn 0)
              (let-view #:mut ([p (slice-at ps 0)])
                (with-view #:mut ([pars p -> parameters])
                  (set! ok (sql-parameter-set! pars idx c rt-val-publish!))))))
          (if ok RT_SQLITE_OK (rt-bind-range-error! dbh))))))

(define-fn (rt-sqlite3-bind-null! [sh : u64] [idx : i32]) -> i32
  #:inline always
  (rt-bind-scalar-at! sh idx (rt-val-null)))

(define-fn (rt-sqlite3-bind-int! [sh : u64] [idx : i32] [val : i32]) -> i32
  #:inline always
  (rt-bind-scalar-at! sh idx (rt-val-int (sext i64 val))))

(define-fn (rt-sqlite3-bind-int64! [sh : u64] [idx : i32] [val : i64]) -> i32
  #:inline always
  (rt-bind-scalar-at! sh idx (rt-val-int val)))

(define-fn (rt-sqlite3-bind-double! [sh : u64] [idx : i32] [val : f64]) -> i32
  #:inline always
  (rt-bind-scalar-at! sh idx (rt-val-real val)))

(define-fn (rt-bind-bytes! [sh : u64] [idx : i32] [tag : i32] [data : (Ptr u8)] [n : u64]
                           [dtor : (CFn ((Ptr u8)) -> Unit)]) -> i32
  (when (rt-ptr-null? data) (return (rt-sqlite3-bind-null! sh idx)))
  (let ([rc (let-view ([cv (rt-raw-cell-view tag 0 data n)])
              (rt-bind-cell-at! sh idx cv))])
    (rt-invoke-destroy! dtor data)
    rc))

(define-fn (rt-sqlite3-bind-text64! [sh : u64] [idx : i32] [val : (Ptr u8)] [n-bytes : u64]
                                    [dtor : (CFn ((Ptr u8)) -> Unit)] [_enc : u8]) -> i32
  (rt-bind-bytes! sh idx SQLITE_TEXT val n-bytes dtor))

(define-fn (rt-sqlite3-bind-text! [sh : u64] [idx : i32] [val : (Ptr u8)] [n-bytes : i32]
                                  [dtor : (CFn ((Ptr u8)) -> Unit)]) -> i32
  (let ([n (if (and (not (rt-ptr-null? val)) (< n-bytes 0))
               (rt-cstr-len val)
               (if (> n-bytes 0) (zext u64 n-bytes) 0))])
    (rt-bind-bytes! sh idx SQLITE_TEXT val n dtor)))

(define-fn (rt-sqlite3-bind-blob64! [sh : u64] [idx : i32] [val : (Ptr u8)] [n-bytes : u64]
                                    [dtor : (CFn ((Ptr u8)) -> Unit)]) -> i32
  (rt-bind-bytes! sh idx SQLITE_BLOB val n-bytes dtor))

(define-fn (rt-sqlite3-bind-blob! [sh : u64] [idx : i32] [val : (Ptr u8)] [n-bytes : i32]
                                  [dtor : (CFn ((Ptr u8)) -> Unit)]) -> i32
  (when (and (not (rt-ptr-null? val)) (< n-bytes 0))
    (rt-invoke-destroy! dtor val)
    (return RT_SQLITE_MISUSE))
  (rt-bind-bytes! sh idx SQLITE_BLOB val (if (> n-bytes 0) (zext u64 n-bytes) 0) dtor))

(define-fn (rt-sqlite3-bind-bool! [sh : u64] [idx : i32] [val : i32]) -> i32
  (rt-bind-scalar-at! sh idx (rt-val-bool (!= val 0))))

(define-fn (rt-sqlite3-bind-uuid! [sh : u64] [idx : i32] [uuid16 : (Ptr u8)]) -> i32
  (when (rt-ptr-null? uuid16) (return (rt-sqlite3-bind-null! sh idx)))
  (let-view ([cv (rt-raw-cell-view SQLITE_BLOB RT_SUBTYPE_UUID uuid16 16)])
    (rt-bind-cell-at! sh idx cv)))

(define-fn (rt-bind-json-len! [sh : u64] [json : (Ptr u8)] [n-bytes : i32]
                              [out-n : (Mut u64)]) -> i32
  (let ([n (if (< n-bytes 0) (rt-cstr-len json) (zext u64 n-bytes))])
    (var [dbh : u64 0])
    (when (!= sh 0)
      (let-view ([(ps pn) (rt-handle-view #:types (RtStmt) sh)])
        (when (> pn 0) (let-view ([p (slice-at ps 0)]) (set! dbh (field p db-handle))))))
    (when (> n (rt-stmt-max-len dbh))
      (rt-stmt-set-db-err-bytes! dbh RT_SQLITE_TOOBIG (bytes-lit "string or blob too big"))
      (return RT_SQLITE_TOOBIG))
    (mut-set! out-n n)
    RT_SQLITE_OK))

(define-fn (rt-sqlite3-bind-json! [sh : u64] [idx : i32] [json : (Ptr u8)] [n-bytes : i32]) -> i32
  (when (rt-ptr-null? json) (return (rt-sqlite3-bind-null! sh idx)))
  (var [n : u64 0])
  (let ([lrc (rt-bind-json-len! sh json n-bytes n)])
    (when (!= lrc RT_SQLITE_OK) (return lrc)))
  (let ([valid (let-view ([(js jn) (rt-raw-bytes-view json n)]) (json-valid? js jn))])
    (when (not valid)
      (var [dbh : u64 0])
      (when (!= sh 0)
        (let-view ([(ps pn) (rt-handle-view #:types (RtStmt) sh)])
          (when (> pn 0) (let-view ([p (slice-at ps 0)]) (set! dbh (field p db-handle))))))
      (rt-stmt-set-db-err-bytes! dbh RT_SQLITE_ERROR (bytes-lit "malformed JSON"))
      (return RT_SQLITE_ERROR)))
  (let-view ([cv (rt-raw-cell-view SQLITE_TEXT RT_SUBTYPE_JSON json n)])
    (rt-bind-cell-at! sh idx cv)))

(define-fn (rt-sqlite3-bind-array-json! [sh : u64] [idx : i32] [json : (Ptr u8)] [n-bytes : i32]) -> i32
  (when (rt-ptr-null? json) (return (rt-sqlite3-bind-null! sh idx)))
  (var [n : u64 0])
  (let ([lrc (rt-bind-json-len! sh json n-bytes n)])
    (when (!= lrc RT_SQLITE_OK) (return lrc)))
  (var [av : SqlResultCell (sql-null-cell)])
  (var [ebuf : (Array u8 128) (array-repeat (trunc u8 0) 128)])
  (let ([prc (let-view ([(js jn) (rt-raw-bytes-view json n)])
               (let-view #:mut ([es (array-slice ebuf)])
                 (handle
                   (rich-array-parse-json-text! ELEM_ANY 0 js jn av es 128)
                   [(RichEnumLookup _t _b _n) -1]
                   [(RichEnumFindByName _s _n) 0]
                   [(RichEnumGetInfo _t _idx _o) 0])))])
    (when (!= prc RT_SQLITE_OK)
      (var [dbh : u64 0])
      (when (!= sh 0)
        (let-view ([(ps pn) (rt-handle-view #:types (RtStmt) sh)])
          (when (> pn 0) (let-view ([p (slice-at ps 0)]) (set! dbh (field p db-handle))))))
      (let ([el (min (let-view ([es (array-slice ebuf)])
                       (loop ([i : u64 0]) #:invariant (<= i 128)
                         (if (and (< i 128) (!= (slice-ref es i) 0)) (recur (+! i 1)) i)))
                     128)])
        (if (> el 0)
            (let-view ([es (array-slice ebuf)])
              (let-view ([sub (sub-slice es 0 el)])
                (rt-stmt-set-db-err-slice! dbh RT_SQLITE_ERROR sub el)))
            (rt-stmt-set-db-err-bytes! dbh RT_SQLITE_ERROR (bytes-lit "invalid JSON array"))))
      (return RT_SQLITE_ERROR)))
  (rt-bind-cell-at! sh idx av))

(define-fn (rt-sqlite3-bind-zeroblob64! [sh : u64] [idx : i32] [n : u64]) -> i32
  (when (= sh 0) (return RT_SQLITE_MISUSE))
  (var [dbh : u64 0])
  (var [bad-state : bool #f])
  (let-view ([(ps pn) (rt-handle-view #:types (RtStmt) sh)])
    (if (= pn 0)
        (return RT_SQLITE_MISUSE)
        (let-view ([p (slice-at ps 0)])
          (set! dbh (field p db-handle))
          (set! bad-state (or (field p stepping) (field p executed))))))
  (when bad-state (return RT_SQLITE_MISUSE))
  (when (> n (rt-stmt-max-len dbh)) (return (rt-bind-size-error! dbh)))
  (var [ok : bool #f])
  (let-view ([(ps pn) (rt-handle-mut-view #:types (RtStmt) sh)])
    (when (> pn 0)
      (let-view #:mut ([p (slice-at ps 0)])
        (with-view #:mut ([pars p -> parameters])
          (set! ok (sql-parameter-zeros! pars idx n rt-val-publish!))))))
  (if ok RT_SQLITE_OK (rt-bind-range-error! dbh)))

(define-fn (rt-sqlite3-bind-zeroblob! [sh : u64] [idx : i32] [n : i32]) -> i32
  (rt-sqlite3-bind-zeroblob64! sh idx (if (> n 0) (zext u64 n) 0)))

(define-fn (rt-sqlite3-bind-value! [sh : u64] [idx : i32] [p-val : (Ptr u8)]) -> i32
  (if (rt-ptr-null? p-val)
      (rt-sqlite3-bind-null! sh idx)
      (let-view ([(vs vn) (rt-handle-view #:types (RtValue) (rt-handle-from-ptr p-val))])
        (if (= vn 0)
            (rt-sqlite3-bind-null! sh idx)
            (let-view ([rv (slice-at vs 0)])
              (let-view ([cv (rt-val-as-cell-view (field rv val))])
                (rt-bind-cell-at! sh idx cv)))))))

;; ============================================================================
;; 4. Statement Execution Orchestrator (`transaction.brk` & `sql-stmt-exec.rkt`)
;; ============================================================================

(define-fn (rt-stmt-db-interrupted? [dbh : u64]) -> bool
  (when (= dbh 0) (return #f))
  (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
    (and (> xn 0)
         (let-view ([db (slice-at xs 0)])
           (with-view ([intr db -> interrupted])
             (!= (atomic-load intr #:order acquire) 0))))))

(define-fn (rt-stmt-fire-wal-hook! [dbh : u64]) -> Unit
  (when (= dbh 0) (return))
  (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
    (when (> xn 0)
      (let-view ([db (slice-at xs 0)])
        (with-view ([wh db -> wal-hook] [mn db -> main-db-name])
          (when (rt-wal-present? wh)
            (let ([mp (if (cstring-null? mn) (rt-cstr-main-ptr) (rt-cstring-ptr mn))])
              (ignore (rt-wal-call! wh (rt-handle-to-ptr dbh) mp 1)))))))))

(define-fn (rt-stmt-sp-push! [dbh : u64] [name : (Ref (Slice u8 n))] [n : u64] [started : bool]) -> Unit
  (when (= dbh 0) (return))
  (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
    (when (> xn 0)
      (let-view #:mut ([db (slice-at xs 0)])
        (when (with-view ([spb db -> savepoints]) (box-empty? spb))
          (set-field! db savepoints (box-present (sql-savepoints-new))))
        (with-view #:mut ([spb db -> savepoints])
          (let-view ([(sps spn) (optional-box-mut-view spb)])
            (when (> spn 0)
              (let-view #:mut ([sp (slice-at sps 0)])
                (sql-savepoints-push! sp name n started)
                ;; Slot 0: main tx
                (let ([mtok (with-view ([tc db -> tx-cat])
                              (match tc [(CatSome sh) (rt-cat-box-to-token (shared-clone sh))] [(CatNone) 0]))])
                  (with-view ([mtx db -> tx])
                    (let-view ([(ts tn) (optional-box-view mtx)])
                      (if (> tn 0)
                          (let-view ([tx (slice-at ts 0)]) (sql-savepoints-mark! sp 0 tx mtok))
                          (rt-cat-token-release! mtok)))))
                ;; Slot 1: temp tx
                (with-view ([tb db -> temp-db])
                  (let-view ([(ts tn) (optional-box-view tb)])
                    (when (> tn 0)
                      (let-view ([tdb (slice-at ts 0)])
                        (with-view ([ttx tdb -> tx])
                          (let-view ([(txs txn) (optional-box-view ttx)])
                            (when (> txn 0)
                              (let ([ttok (with-view ([tc tdb -> tx-cat])
                                            (match tc [(CatSome sh) (rt-cat-box-to-token (shared-clone sh))] [(CatNone) 0]))])
                                (let-view ([tx (slice-at txs 0)])
                                  (sql-savepoints-mark! sp 1 tx ttok))))))))))
                ;; Slots 2+i: attached txs
                (with-view ([att db -> attached])
                  (let-view ([(as an) (vec-slice att)])
                    (for-index ([i an])
                      (let-view ([adb (slice-at as i)])
                        (with-view ([atx adb -> tx])
                          (let-view ([(txs txn) (optional-box-view atx)])
                            (when (> txn 0)
                              (let ([atok (with-view ([tc adb -> tx-cat])
                                            (match tc [(CatSome sh) (rt-cat-box-to-token (shared-clone sh))] [(CatNone) 0]))])
                                (let-view ([tx (slice-at txs 0)])
                                  (sql-savepoints-mark! sp (+ 2 (trunc i32 i)) tx atok))))))))))))))))))

(define-fn (rt-stmt-sp-rollback-all! [dbh : u64] [found : i32]) -> Unit
  (when (= dbh 0) (return))
  (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
    (when (> xn 0)
      (let-view #:mut ([db (slice-at xs 0)])
        (var [sp-opt : (OptionalBox SqlSavepoints)
               (replace-field! db savepoints (box-empty #:types (SqlSavepoints)))])
        (let-view ([(sps spn) (optional-box-view sp-opt)])
          (when (> spn 0)
            (let-view ([sp (slice-at sps 0)])
              ;; Slot 0: main
              (match (rt-db-main-sdb db)
                [(SdbNone) (void)]
                [(SdbSome msh)
                 (var [has-m : bool #f])
                 (var [mtok : u64 0])
                 (let-view ([msdb (shared-deref msh)])
                   (with-view ([eng msdb -> engine])
                     (with-view #:mut ([mtx db -> tx])
                       (let-view ([(txs txn) (optional-box-mut-view mtx)])
                         (when (> txn 0)
                           (set! has-m #t)
                           (let-view #:mut ([tx (slice-at txs 0)])
                             (set! mtok (sql-savepoints-rollback-slot! sp found 0 eng tx))))))))
                 (when has-m
                   (if (!= mtok 0)
                       (rt-db-set-tx-cat! db (rt-cat-token-clone mtok))
                       (rt-db-set-tx-cat! db (CatNone))))])
              ;; Slot 1: temp
              (var [has-t : bool #f])
              (var [ttok : u64 0])
              (with-view #:mut ([tb db -> temp-db])
                (let-view ([(ts tn) (optional-box-mut-view tb)])
                  (when (> tn 0)
                    (let-view #:mut ([tdb (slice-at ts 0)])
                      (let ([tsh (shared-clone (field tdb sdb))])
                        (let-view ([tsdb (shared-deref tsh)])
                          (with-view ([eng tsdb -> engine])
                            (with-view #:mut ([ttx tdb -> tx])
                              (let-view ([(txs txn) (optional-box-mut-view ttx)])
                                (when (> txn 0)
                                  (set! has-t #t)
                                  (let-view #:mut ([tx (slice-at txs 0)])
                                    (set! ttok (sql-savepoints-rollback-slot! sp found 1 eng tx)))))))))))))
              (when has-t
                (if (!= ttok 0)
                    (rt-adb-set-tx-cat! db #t -1 (rt-cat-token-clone ttok))
                    (rt-adb-set-tx-cat! db #t -1 (CatNone))))
              ;; Slots 2+i: attached
              (let ([n-att (with-view ([att db -> attached]) (vec-len att))])
                (for-index ([i n-att])
                  (var [has-a : bool #f])
                  (var [atok : u64 0])
                  (with-view #:mut ([att db -> attached])
                    (let-view ([(as an) (vec-mut-slice att)])
                      (when (< i an)
                        (let-view #:mut ([adb (slice-at as i)])
                          (let ([ash (shared-clone (field adb sdb))])
                            (let-view ([asdb (shared-deref ash)])
                              (with-view ([eng asdb -> engine])
                                (with-view #:mut ([atx adb -> tx])
                                  (let-view ([(txs txn) (optional-box-mut-view atx)])
                                    (when (> txn 0)
                                      (set! has-a #t)
                                      (let-view #:mut ([tx (slice-at txs 0)])
                                        (set! atok (sql-savepoints-rollback-slot! sp found (+ 2 (trunc i32 i)) eng tx)))))))))))))
                  (when has-a
                    (if (!= atok 0)
                        (rt-adb-set-tx-cat! db #f (trunc i32 i) (rt-cat-token-clone atok))
                        (rt-adb-set-tx-cat! db #f (trunc i32 i) (CatNone)))))))))
        (set-field! db savepoints sp-opt)))))

(define-fn (rt-stmt-vacuum-once! [dbh : u64] [out-enospc : (Mut bool)]) -> i32
  (mut-set! out-enospc #f)
  (var [sdb-opt : OptSharedDb (SdbNone)])
  (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
    (when (> xn 0)
      (let-view ([db (slice-at xs 0)])
        (set! sdb-opt (rt-db-active-sdb db)))))
  (match sdb-opt
    [(SdbNone) -1]
    [(SdbSome ssh)
     (let-view ([sdb (shared-deref ssh)])
       (rt-errno-clear!)
       (rt-commit-exec-lock! sdb)
       (when (field sdb is-object)
         (ignore (rt-sdb-flush-object-ex! sdb #t #t))
         (rt-sdb-obj-flush-lock! sdb))
       (let* ([before-ftx (if (field sdb is-object)
                              (with-view ([eng sdb -> engine]) (db-engine-cow-flushed-txid eng))
                              0)]
              [vrc (with-view ([eng sdb -> engine]) (db-engine-vacuum! eng))]
              [after-ftx (if (field sdb is-object)
                             (with-view ([eng sdb -> engine]) (db-engine-cow-flushed-txid eng))
                             0)]
              [enospc (rt-errno-is-enospc?)])
         (when (field sdb is-object) (rt-sdb-obj-flush-unlock! sdb))
         (rt-commit-exec-unlock! sdb)
         (when (field sdb is-object)
           (rt-sdb-finish-remote-sync! sdb 0)
           (when (and (= vrc 0) (> after-ftx before-ftx))
             (rt-sdb-note-local-publish! sdb))
           (when (= vrc 0)
             (with-view ([eng sdb -> engine])
               (db-engine-sweep-after-gc! eng (rt-sdb-active-snapshots sdb)))))
         (mut-set! out-enospc enospc)
         vrc))]))

(define-fn (rt-stmt-free-trig-txs! [env : (Mut RtExecEnv)] [skip-slot0 : bool]) -> Unit
  (let ([tt (replace-field! env trig-txs (vec-new #:types (RtTrigTxSlot)))])
    (let-view ([(xs xn) (vec-mut-slice tt)])
      (for-index ([i xn])
        (when (or (not skip-slot0) (> i 0))
          (let-view #:mut ([sl (slice-at xs i)])
            (let ([sh (shared-clone (field sl sdb))]
                  [st (field sl stripe)])
              (let-view ([sdb (shared-deref sh)])
                (with-view #:mut ([tb sl -> tx])
                  (rt-engine-tx-free! sdb tb st))))))))))

(define-fn (rt-stmt-sdb-seq-state [dbh : u64]
                                  [out-pseq : (Mut u64)] [out-cseq : (Mut u64)]
                                  [out-cgen : (Mut u64)] [out-cow-raced : (Mut bool)]) -> Unit
  (mut-set! out-pseq 0) (mut-set! out-cseq 0) (mut-set! out-cgen 0) (mut-set! out-cow-raced #f)
  (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
    (when (> xn 0)
      (let-view ([db (slice-at xs 0)])
        (with-view ([s db -> sdb] [ms db -> main-sdb])
          (match s
            [(SdbSome ssh)
             (let-view ([sdb (shared-deref ssh)])
               (mut-set! out-pseq (with-view ([ps sdb -> publish-seq]) (atomic-load ps #:order seq-cst)))
               (mut-set! out-cseq (with-view ([eng sdb -> engine]) (db-engine-commit-seq eng)))
               (mut-set! out-cgen (with-view ([cg sdb -> catalog-gen]) (atomic-load cg #:order acquire)))
               (mut-set! out-cow-raced
                 (and (field sdb is-cow)
                      (!= (with-view ([eng sdb -> engine]) (db-engine-schema-epoch eng))
                          (with-view ([lse sdb -> last-schema-epoch]) (atomic-load lse #:order acquire))))))]
            [(SdbNone)
             (match ms
               [(SdbSome ssh)
                (let-view ([sdb (shared-deref ssh)])
                  (mut-set! out-pseq (with-view ([ps sdb -> publish-seq]) (atomic-load ps #:order seq-cst)))
                  (mut-set! out-cseq (with-view ([eng sdb -> engine]) (db-engine-commit-seq eng)))
                  (mut-set! out-cgen (with-view ([cg sdb -> catalog-gen]) (atomic-load cg #:order acquire)))
                  (mut-set! out-cow-raced
                    (and (field sdb is-cow)
                         (!= (with-view ([eng sdb -> engine]) (db-engine-schema-epoch eng))
                             (with-view ([lse sdb -> last-schema-epoch]) (atomic-load lse #:order acquire))))))]
               [(SdbNone) (void)])]))))))

(define-fn (rt-stmt-sync-active-cow! [dbh : u64]) -> Unit
  (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
    (when (> xn 0)
      (let-view ([db (slice-at xs 0)])
        (with-view ([s db -> sdb] [ms db -> main-sdb])
          (match s
            [(SdbSome ssh)
             (let-view ([sdb (shared-deref ssh)])
               (when (field sdb is-cow) (rt-sdb-sync-cow-if-needed! sdb)))]
            [(SdbNone)
             (match ms
               [(SdbSome ssh)
                (let-view ([sdb (shared-deref ssh)])
                  (when (field sdb is-cow) (rt-sdb-sync-cow-if-needed! sdb)))]
               [(SdbNone) (void)])]))))))

(define-fn (rt-execute-stmt-ex! [p : (Mut RtStmt)]) -> i32
  (let ([dbh (field p db-handle)])
    (when (= dbh 0) (return RT_SQLITE_MISUSE))
    (var [has-ast : bool #f])
    (var [stmt-kind : i32 -1])
    (with-view ([ab p -> ast])
      (let-view ([(as an) (optional-box-view ab)])
        (when (> an 0)
          (set! has-ast #t)
          (let-view ([st (slice-at as 0)]) (set! stmt-kind (field st kind))))))
    (when (not has-ast) (return RT_SQLITE_MISUSE))
    (when (!= stmt-kind STMT_SELECT)
      (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
        (when (> xn 0)
          (let-view #:mut ([db (slice-at xs 0)])
            (set-field! db cursor-epoch (+ (field db cursor-epoch) 1))))))
    (let ([prev-coll (rt-active-coll-db-get)])
      (rt-active-coll-db-set! dbh)
      (let ([rc (rt-execute-stmt-ex-inner! p)])
        (rt-active-coll-db-set! prev-coll)
        rc))))

(define-fn (rt-execute-stmt-ex-inner! [p : (Mut RtStmt)]) -> i32
  (let ([dbh (field p db-handle)]
        [params-sh (rt-stmt-params-to-shared p)])
    (with-view #:mut ([rs p -> rs]) (rt-result-set-clear! rs))
    (var [has-sdb : bool #f])
    (var [is-cow : bool #f])
    (var [has-tx : bool #f])
    (var [db-ro : bool #f])
    (var [has-multi : bool #f])
    (var [has-prog : bool #f])
    (var [has-colls : bool #f])
    (var [has-udfs : bool #f])
    (var [has-busy : bool #f])
    (var [prev-pinned : OptCatalogSnap (CatNone)])
    (var [main-sdb : OptSharedDb (SdbNone)])
    (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
      (when (= xn 0) (return RT_SQLITE_MISUSE))
      (let-view #:mut ([db (slice-at xs 0)])
        (rt-db-clear-error! db)
        (set! main-sdb (rt-db-active-sdb db))
        (set! has-sdb (rt-stmt-sdb-some? main-sdb))
        (set! is-cow (match (rt-opt-sdb-clone main-sdb)
                       [(SdbSome sh) (let-view ([s (shared-deref sh)]) (field s is-cow))]
                       [(SdbNone) #f]))
        (set! has-tx (with-view ([t db -> tx]) (not (box-empty? t))))
        (set! db-ro (!= (bitand (field db open-flags) RT_SQLITE_OPEN_READONLY) 0))
        (set! has-multi (or (with-view ([tb db -> temp-db]) (not (box-empty? tb)))
                            (> (with-view ([att db -> attached]) (vec-len att)) 0)))
        (set! has-prog (with-view ([ph db -> progress-hook]) (rt-progress-present? ph)))
        (set! has-colls (with-view ([cn db -> coll-names]) (with-view ([ns cn -> names]) (> (vec-len ns) 0))))
        (set! has-udfs (> (with-view ([u db -> udfs]) (with-view ([us u -> entries]) (vec-len us))) 0))
        (set! has-busy (with-view ([bh db -> busy-hook]) (rt-busy-present? bh)))
        (set! prev-pinned (with-view ([pc db -> pinned-cat]) (rt-opt-cat-clone pc)))))
    (let ([has-cpipe (with-view ([cp p -> cached-pipe]) (not (box-empty? cp)))]
          [st-box (replace-field! p ast (box-empty #:types (SqlStatement)))])
      ;; Execution state shared across `sql-stmt-exec!` effect handlers
      (var [use-cat : OptCatalogSnap (CatNone)])
      (var [owned-tx : (OptionalBox TxState) (box-empty #:types (TxState))])
      (var [owned-stripe : u8 0])
      (var [has-owned-tx : bool #f])
      (var [owned-att-txs : bool #f])
      (var [has-owned-pinned : bool #f])
      (var [read-errmsg : Bytes (bytes-empty)])
      ;; DML state
      (var [tgt-kind : i32 0])       ;; 0=main, 1=temp, 2=attached
      (var [tgt-att-idx : i32 -1])
      (var [tgt-sdb : OptSharedDb (SdbNone)])
      (var [tgt-cat : OptCatalogSnap (CatNone)])
      (var [dml-auto-tx : (OptionalBox TxState) (box-empty #:types (TxState))])
      (var [dml-auto-stripe : u8 0])
      (var [dml-trig-txs : (Vec RtTrigTxSlot) (vec-new #:types (RtTrigTxSlot))])
      (var [dml-begin-emsg : Bytes (bytes-empty)])
      (var [dml-env-errmsg : Bytes (bytes-empty)])
      (let ([rc
             (let-view ([(sts stn) (optional-box-view st-box)])
               (if (= stn 0)
                   RT_SQLITE_MISUSE
                   (let-view ([st (slice-at sts 0)])
                     (handle
                       (sql-stmt-exec! st has-sdb is-cow has-tx db-ro has-multi has-cpipe
                                       has-prog has-colls has-udfs has-busy)
                       [(StmtSetDbError code msg n) (rt-stmt-set-db-err-slice! dbh code msg n)]
                       [(StmtCheckInterrupt) (rt-stmt-db-interrupted? dbh)]
                       [(StmtSyncCow)
                        (rt-stmt-sync-active-cow! dbh)
                        (let ([perr (sqlite_io_take_page_err)])
                          (if (!= perr 0)
                              (let ([erc (rt-page-err-to-rc perr)])
                                (rt-stmt-set-db-err-bytes! dbh erc (rt-page-err-to-msg perr))
                                erc)
                              RT_SQLITE_OK))]
                       [(StmtTxBegin ro-i)
                        (let ([ro (!= ro-i 0)])
                          (var [brc : i32 RT_SQLITE_OK])
                          (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
                            (when (> xn 0)
                              (let-view #:mut ([db (slice-at xs 0)])
                                (match (rt-db-main-sdb db)
                                  [(SdbNone) (set! brc RT_SQLITE_MISUSE)]
                                  [(SdbSome msh)
                                   (var [stripe : u8 0])
                                   (var [ucat : OptCatalogSnap (CatNone)])
                                   (let ([txb (let-view ([msdb (shared-deref msh)])
                                                (rt-begin-catalog-tx! db msdb #f -1 ro stripe ucat))])
                                     (if (box-empty? txb)
                                         (begin
                                           (var [emsg : Bytes (bytes-empty)])
                                           (set! brc (rt-take-tx-begin-err emsg))
                                           (rt-db-set-error-bytes! db brc emsg))
                                         (begin
                                           (set-field! db tx txb)
                                           (set-field! db tx-stripe stripe)
                                           (let ([arc (rt-db-begin-attached-txs! db ro)])
                                             (when (!= arc RT_SQLITE_OK)
                                               (let-view ([msdb (shared-deref msh)])
                                                 (with-view #:mut ([t db -> tx])
                                                   (rt-engine-tx-free! msdb t stripe)))
                                               (rt-db-set-tx-cat! db (CatNone))
                                               (rt-db-set-error-cstr! db arc (sql-lib-errstr arc))
                                               (set! brc arc))))))]))))
                          brc)]
                       [(StmtTxOp op)
                        (cond
                          [(= op TX_OP_ABORT_MAIN) (rt-db-abort-main-tx-full! dbh) 0]
                          [(= op TX_OP_VERIFY_FKS) (rt-db-verify-deferred-fks! dbh)]
                          [(= op TX_OP_COMMIT_HOOK)
                           (var [veto : i32 0])
                           (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
                             (when (> xn 0)
                               (let-view ([db (slice-at xs 0)])
                                 (with-view ([ch db -> commit-hook])
                                   (when (and (rt-commit-present? ch) (!= (rt-commit-call! ch) 0))
                                     (set! veto 1))))))
                           veto]
                          [(= op TX_OP_MAT_CURSORS) (rt-db-materialize-borrowed-cursors! dbh) 0]
                          [(= op TX_OP_COMMIT_ALL)
                           (var [crc : i32 RT_SQLITE_MISUSE])
                           (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
                             (when (> xn 0)
                               (let-view #:mut ([db (slice-at xs 0)])
                                 (set! crc (rt-db-commit-all-txs! db)))))
                           crc]
                          [(= op TX_OP_FINISH_COMMIT)
                           (rt-db-clear-tx-state-full! dbh)
                           (rt-stmt-fire-wal-hook! dbh)
                           0]
                          [(= op TX_OP_ROLLBACK_HOOK)
                           (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
                             (when (> xn 0)
                               (let-view ([db (slice-at xs 0)])
                                 (with-view ([rh db -> rollback-hook])
                                   (when (rt-rollback-present? rh) (rt-rollback-call! rh))))))
                           0]
                          [(= op TX_OP_WAL_HOOK) (rt-stmt-fire-wal-hook! dbh) 0]
                          [else 0])]
                       [(StmtTxSpPush name n started) (rt-stmt-sp-push! dbh name n started)]
                       [(StmtTxSpFind name n)
                        (var [f : i32 -1])
                        (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
                          (when (> xn 0)
                            (let-view ([db (slice-at xs 0)])
                              (with-view ([spb db -> savepoints])
                                (let-view ([(sps spn) (optional-box-view spb)])
                                  (when (> spn 0)
                                    (let-view ([sp (slice-at sps 0)])
                                      (set! f (sql-savepoints-find sp name n)))))))))
                        f]
                       [(StmtTxSpIsImplicit idx)
                        (var [imp : bool #f])
                        (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
                          (when (> xn 0)
                            (let-view ([db (slice-at xs 0)])
                              (with-view ([spb db -> savepoints])
                                (let-view ([(sps spn) (optional-box-view spb)])
                                  (when (> spn 0)
                                    (let-view ([sp (slice-at sps 0)])
                                      (set! imp (sql-savepoints-is-implicit? sp idx)))))))))
                        imp]
                       [(StmtTxSpPopFrom from-idx)
                        (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
                          (when (> xn 0)
                            (let-view #:mut ([db (slice-at xs 0)])
                              (with-view #:mut ([spb db -> savepoints])
                                (let-view ([(sps spn) (optional-box-mut-view spb)])
                                  (when (> spn 0)
                                    (let-view #:mut ([sp (slice-at sps 0)])
                                      (handle
                                        (sql-savepoints-pop-from! sp from-idx)
                                        [(SpReleaseCat tok) (rt-cat-token-release! tok)]))))))))]
                       [(StmtTxSpRollbackAll found) (rt-stmt-sp-rollback-all! dbh found)]
                       [(StmtExecDelegate kind)
                        (cond
                          [(= kind STMT_ATTACH) (rt-exec-attach! dbh st (shared-clone params-sh))]
                          [(= kind STMT_DETACH) (rt-exec-detach! dbh st)]
                          [(= kind STMT_PRAGMA)
                           (with-view #:mut ([out p -> rs]) (rt-exec-pragma! dbh st out))]
                          [(and (>= kind STMT_CREATE_BRANCH) (<= kind STMT_DROP_SNAPSHOT))
                           (with-view #:mut ([out p -> rs])
                             (handle
                               (rt-exec-branch-stmt! dbh st out)
                               [(BrExecSql sql slen) (rt-exec-internal-sql! dbh sql slen)]))]
                          [else
                           (handle
                             (rt-exec-ddl! dbh st)
                             [(RtMaterializeCursors d) (rt-db-materialize-borrowed-cursors! d)])])]
                       [(StmtAnalyzeHas what name)
                        (if (cstring-null? name)
                            #f
                            (let-view ([(ns nn) (cstring-view name)]
                                       [(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
                              (and (> xn 0)
                                   (let-view #:mut ([db (slice-at xs 0)])
                                     (cond
                                       [(= what 0) (>= (rt-db-find-attached-idx db ns nn) 0)]
                                       [(= what 2)
                                        (with-view ([cl db -> coll-names])
                                          (!= (sql-find-collation cl ns nn) (trunc u8 255)))]
                                       [else
                                        (let ([csh (rt-db-get-catalog! db)])
                                          (let-view ([cat (shared-deref csh)])
                                            (or (rt-opt-tm-some? (rt-catalog-find-table cat ns nn))
                                                (>= (rt-catalog-find-index-slot cat ns nn) 0))))])))))]
                       [(StmtInvokeBusy attempt)
                        (var [cont : bool #f])
                        (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
                          (when (> xn 0)
                            (let-view ([db (slice-at xs 0)])
                              (set! cont (rt-db-invoke-busy! db attempt)))))
                        cont]
                       [(StmtVacuumOnce out-enospc) (rt-stmt-vacuum-once! dbh out-enospc)]
                       ;; --- SELECT / EXPLAIN effects ---
                       [(StmtReadPipeCheck n-from n-items out-pseq out-cseq out-cgen)
                        (var [cow-r : bool #f])
                        (rt-stmt-sdb-seq-state dbh out-pseq out-cseq out-cgen cow-r)
                        (var [ok-db : bool #f])
                        (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
                          (when (> xn 0)
                            (let-view ([db (slice-at xs 0)])
                              (set! ok-db
                                (and (with-view ([cc db -> cached-cat]) (rt-stmt-cat-some? cc))
                                     (with-view ([pc db -> pinned-cat]) (not (rt-stmt-cat-some? pc)))
                                     (= (field db cached-gen) (deref out-cgen)))))))
                        (and ok-db
                             (with-view ([cpb p -> cached-pipe])
                               (let-view ([(cps cpn) (optional-box-view cpb)])
                                 (and (> cpn 0)
                                      (let-view ([cp (slice-at cps 0)])
                                        (sql-pipeline-valid? cp (deref out-cgen) (deref out-pseq) n-from n-items))))))]
                       [(StmtReadPipeRun pseq0 cseq0 cgen0 out-valid)
                        (var [cat0 : OptCatalogSnap (CatNone)])
                        (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
                          (when (> xn 0)
                            (let-view ([db (slice-at xs 0)])
                              (set! cat0 (with-view ([cc db -> cached-cat]) (rt-opt-cat-clone cc))))))
                        (var [env : RtExecEnv
                               (rt-exec-env-new dbh (rt-opt-sdb-clone main-sdb) cat0 RT_TX_SRC_NONE
                                                (shared-clone params-sh))])
                        (set-field! env exec-id (rt-alloc-scope-id))
                        (var [prc : i32 -1])
                        (with-view ([sb st -> select])
                          (let-view ([(ss sn) (optional-box-view sb)])
                            (when (> sn 0)
                              (let-view ([sel (slice-at ss 0)])
                                (with-view ([cs sel -> cores])
                                  (let-view ([(cxs cn) (boxed-slice-view cs)])
                                    (when (> cn 0)
                                      (let-view ([c0 (slice-at cxs 0)])
                                        (with-view ([cpb p -> cached-pipe])
                                          (with-view #:mut ([out p -> rs])
                                            (let-view ([(cps cpn) (optional-box-view cpb)])
                                              (when (> cpn 0)
                                                (let-view ([cp (slice-at cps 0)])
                                                  (set! prc
                                                    (handle
                                                      (rt-exec-cached-pipe-plan! env cp c0 out)
                                                      [(RtExecSubq sub-env subq esl sub-out)
                                                       (let ([saved-esl (field sub-env early-stop-limit)])
                                                         (set-field! sub-env early-stop-limit esl)
                                                         (var [no-pipe : (OptionalBox SqlPipeline) (box-empty #:types (SqlPipeline))])
                                                         (let ([src (rt-exec-select-stmt-with-cache! sub-env subq no-pipe sub-out)])
                                                           (set-field! sub-env early-stop-limit saved-esl)
                                                           src))])))))))))))))))
                        (rt-stmt-sync-active-cow! dbh)
                        (var [pseq1 : u64 0]) (var [cseq1 : u64 0]) (var [cgen1 : u64 0]) (var [cow-r : bool #f])
                        (rt-stmt-sdb-seq-state dbh pseq1 cseq1 cgen1 cow-r)
                        (let ([valid (and (= pseq1 pseq0) (= cseq1 cseq0) (= cgen1 cgen0) (not cow-r))])
                          (mut-set! out-valid valid)
                          (if (and (>= prc 0) valid)
                              (when (!= prc RT_SQLITE_OK)
                                (with-view ([em env -> errmsg])
                                  (if (> (bytes-len em) 0)
                                      (rt-stmt-set-db-err-bytes! dbh prc em)
                                      (rt-stmt-set-db-err-bytes! dbh prc (bytes-lit "query execution error"))))
                                (with-view #:mut ([out p -> rs]) (rt-result-set-clear! out)))
                              (with-view #:mut ([out p -> rs]) (rt-result-set-clear! out)))
                          prc)]
                       [(StmtReadInitState check-view vname out-pseq out-cseq out-gen out-is-view out-raced)
                        (var [cgen : u64 0]) (var [cow-r : bool #f])
                        (rt-stmt-sdb-seq-state dbh out-pseq out-cseq cgen cow-r)
                        (var [gen0 : u64 0])
                        (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
                          (when (> xn 0)
                            (let-view #:mut ([db (slice-at xs 0)])
                              (let ([csh (rt-db-get-catalog! db)])
                                (set! use-cat (CatSome (shared-clone csh)))
                                (set! gen0 (field db cached-gen))
                                (mut-set! out-is-view
                                  (and check-view (not (cstring-null? vname))
                                       (let-view ([cat (shared-deref csh)] [(vn vnl) (cstring-view vname)])
                                         (>= (rt-catalog-find-view-slot cat vn vnl) 0))))))))
                        (mut-set! out-gen gen0)
                        (mut-set! out-raced
                          (or (!= (bitand (deref out-pseq) 1) 0) (!= cgen gen0) cow-r))]
                       [(StmtReadBeginPin with-att)
                        (var [prc : i32 RT_SQLITE_OK])
                        (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
                          (when (> xn 0)
                            (let-view #:mut ([db (slice-at xs 0)])
                              (match (rt-db-active-sdb db)
                                [(SdbNone) (set! prc RT_SQLITE_MISUSE)]
                                [(SdbSome ssh)
                                 (var [st2 : u8 0])
                                 (var [pcat : OptCatalogSnap (CatNone)])
                                 (let ([txb (let-view ([sdb (shared-deref ssh)])
                                              (rt-begin-catalog-tx! db sdb #f -1 #t st2 pcat))])
                                   (if (box-empty? txb)
                                       (begin
                                         (var [emsg : Bytes (bytes-empty)])
                                         (set! prc (rt-take-tx-begin-err emsg))
                                         (rt-db-set-error-bytes! db prc emsg))
                                       (begin
                                         (set! owned-tx txb)
                                         (set! owned-stripe st2)
                                         (set! use-cat (rt-opt-cat-clone pcat))
                                         (if with-att
                                             (let ([arc (rt-db-begin-attached-txs! db #t)])
                                               (if (!= arc RT_SQLITE_OK)
                                                   (begin
                                                     (let-view ([sdb (shared-deref ssh)])
                                                       (rt-engine-tx-free! sdb owned-tx owned-stripe))
                                                     (rt-db-set-error-cstr! db arc (sql-lib-errstr arc))
                                                     (set! prc arc))
                                                   (begin
                                                     (set! owned-att-txs #t)
                                                     (set! has-owned-tx #t)
                                                     (set! has-owned-pinned #t)
                                                     (set-field! db pinned-cat pcat))))
                                             (begin
                                               (set! has-owned-tx #t)
                                               (set! has-owned-pinned #t)
                                               (set-field! db pinned-cat pcat))))))]))))
                        prc]
                       [(StmtReadExecRun kind use-pinned allow-h allow-si can-cp opt-pseq out-idx-lk)
                        (when (not (rt-stmt-cat-some? use-cat))
                          (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
                            (when (> xn 0)
                              (let-view #:mut ([db (slice-at xs 0)])
                                (set! use-cat (CatSome (rt-db-get-catalog! db)))))))
                        (let ([tx-src (cond [has-owned-tx RT_TX_SRC_AUTO] [has-tx RT_TX_SRC_MAIN] [else RT_TX_SRC_NONE])])
                          (var [env : RtExecEnv
                                 (rt-exec-env-new dbh (rt-opt-sdb-clone main-sdb) (rt-opt-cat-clone use-cat)
                                                  tx-src (shared-clone params-sh))])
                          (when has-owned-tx
                            (set-field! env auto-tx (replace-field! env auto-tx (box-empty #:types (TxState))))
                            (swap! owned-tx (field env auto-tx))
                            (set-field! env auto-tx-stripe owned-stripe))
                          (set-field! env exec-id (rt-alloc-scope-id))
                          (set-field! env allow-hoist allow-h)
                          (set-field! env allow-scalar-index allow-si)
                          (when (and can-cp (= kind STMT_SELECT))
                            (with-view ([sb st -> select])
                              (let-view ([(ss sn) (optional-box-view sb)])
                                (when (> sn 0)
                                  (let-view ([sel (slice-at ss 0)])
                                    (with-view ([cs sel -> cores])
                                      (let-view ([(cxs cn) (boxed-slice-view cs)])
                                        (when (> cn 0)
                                          (let-view ([c0 (slice-at cxs 0)])
                                            (set-field! env stmt-cache-root-id (rt-ref-id c0))
                                            (set-field! env stmt-cache-seq opt-pseq))))))))))
                          (var [rrc : i32 RT_SQLITE_OK])
                          (var [cp-slot : (OptionalBox SqlPipeline)
                                 (if can-cp
                                     (replace-field! p cached-pipe (box-empty #:types (SqlPipeline)))
                                     (box-empty #:types (SqlPipeline)))])
                          (with-view #:mut ([out p -> rs])
                            (cond
                              [(= kind STMT_SELECT)
                               (with-view ([sb st -> select])
                                 (let-view ([(ss sn) (optional-box-view sb)])
                                   (when (> sn 0)
                                     (let-view ([sel (slice-at ss 0)])
                                       (set! rrc (rt-exec-select-stmt-with-cache! env sel cp-slot out))))))]
                              [(= kind STMT_EXPLAIN_QP)
                               (with-view ([ib st -> inner-stmt])
                                 (let-view ([(is in) (optional-box-view ib)])
                                   (if (> in 0)
                                       (let-view ([in0 (slice-at is 0)])
                                         (set! rrc (rt-exec-explain-qp! env #t in0 out)))
                                       (set! rrc (rt-exec-explain-qp! env #f st out)))))]
                              [else
                               (with-view ([ib st -> inner-stmt])
                                 (let-view ([(is in) (optional-box-view ib)])
                                   (if (> in 0)
                                       (let-view ([in0 (slice-at is 0)])
                                         (set! rrc (rt-exec-explain! env #t in0 out)))
                                       (set! rrc (rt-exec-explain! env #f st out)))))]))
                          (when can-cp (set-field! p cached-pipe cp-slot))
                          (when has-owned-tx (swap! owned-tx (field env auto-tx)))
                          (mut-set! out-idx-lk (field env index-row-lookup))
                          (set! read-errmsg (replace-field! env errmsg (bytes-empty)))
                          rrc)]
                       [(StmtReadPostSeq full-check pseq0 cseq0 gen0)
                        (if full-check
                            (begin
                              (rt-stmt-sync-active-cow! dbh)
                              (var [pseq1 : u64 0]) (var [cseq1 : u64 0]) (var [cgen1 : u64 0]) (var [cow-r : bool #f])
                              (rt-stmt-sdb-seq-state dbh pseq1 cseq1 cgen1 cow-r)
                              (or (!= pseq1 pseq0) (!= cseq1 cseq0) (!= cgen1 gen0)
                                  (!= (bitand pseq0 1) 0) cow-r))
                            (begin
                              (var [pseq1 : u64 0]) (var [cseq1 : u64 0]) (var [cgen1 : u64 0]) (var [cow-r : bool #f])
                              (rt-stmt-sdb-seq-state dbh pseq1 cseq1 cgen1 cow-r)
                              (or (!= cgen1 gen0) cow-r)))]
                       [(StmtReadRetryPin allow-si)
                        (with-view #:mut ([out p -> rs]) (rt-result-set-clear! out))
                        (var [rrc : i32 RT_SQLITE_OK])
                        (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
                          (when (> xn 0)
                            (let-view #:mut ([db (slice-at xs 0)])
                              (match (rt-db-active-sdb db)
                                [(SdbNone) (set! rrc RT_SQLITE_MISUSE)]
                                [(SdbSome ssh)
                                 (var [st2 : u8 0])
                                 (var [pcat : OptCatalogSnap (CatNone)])
                                 (let ([txb (let-view ([sdb (shared-deref ssh)])
                                              (rt-begin-catalog-tx! db sdb #f -1 #t st2 pcat))])
                                   (if (box-empty? txb)
                                       (set! rrc (rt-take-tx-begin-err read-errmsg))
                                       (begin
                                         (set! owned-tx txb)
                                         (set! owned-stripe st2)
                                         (set! has-owned-tx #t)
                                         (set! use-cat (rt-opt-cat-clone pcat))
                                         (set! has-owned-pinned #t)
                                         (set-field! db pinned-cat pcat))))]))))
                        (when (= rrc RT_SQLITE_OK)
                          (var [env : RtExecEnv
                                 (rt-exec-env-new dbh (rt-opt-sdb-clone main-sdb) (rt-opt-cat-clone use-cat)
                                                  RT_TX_SRC_AUTO (shared-clone params-sh))])
                          (swap! owned-tx (field env auto-tx))
                          (set-field! env auto-tx-stripe owned-stripe)
                          (set-field! env exec-id (rt-alloc-scope-id))
                          (set-field! env allow-hoist #t)
                          (set-field! env allow-scalar-index allow-si)
                          (with-view ([sb st -> select])
                            (with-view #:mut ([out p -> rs])
                              (let-view ([(ss sn) (optional-box-view sb)])
                                (when (> sn 0)
                                  (let-view ([sel (slice-at ss 0)])
                                    (set! rrc (rt-exec-select-stmt! env sel out)))))))
                          (swap! owned-tx (field env auto-tx))
                          (set! read-errmsg (replace-field! env errmsg (bytes-empty))))
                        rrc]
                       [(StmtReadFinish frc)
                        (when owned-att-txs
                          (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
                            (when (> xn 0)
                              (let-view #:mut ([db (slice-at xs 0)]) (rt-db-abort-attached-txs! db))))
                          (set! owned-att-txs #f))
                        (when has-owned-pinned
                          (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
                            (when (> xn 0)
                              (let-view #:mut ([db (slice-at xs 0)])
                                (set-field! db pinned-cat (rt-opt-cat-clone prev-pinned)))))
                          (set! has-owned-pinned #f))
                        (when has-owned-tx
                          (match (rt-opt-sdb-clone main-sdb)
                            [(SdbSome ssh)
                             (let-view ([sdb (shared-deref ssh)]) (rt-engine-tx-free! sdb owned-tx owned-stripe))]
                            [(SdbNone) (set! owned-tx (box-empty #:types (TxState)))])
                          (set! has-owned-tx #f))
                        (when (!= frc RT_SQLITE_OK)
                          (if (> (bytes-len read-errmsg) 0)
                              (rt-stmt-set-db-err-bytes! dbh frc read-errmsg)
                              (rt-stmt-set-db-err-bytes! dbh frc (bytes-lit "query execution error")))
                          (with-view #:mut ([out p -> rs]) (rt-result-set-clear! out)))]
                       ;; --- DML effects ---
                       [(StmtDmlResolveTarget out-is-temp out-vname)
                        (mut-set! out-is-temp #f)
                        (bytes-clear! out-vname)
                        (set! tgt-kind 0)
                        (set! tgt-att-idx -1)
                        (var [tr : i32 1])
                        (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
                          (when (> xn 0)
                            (let-view #:mut ([db (slice-at xs 0)])
                              (set! tgt-sdb (rt-db-main-sdb db))
                              (set! tgt-cat (CatSome (rt-db-get-catalog! db)))
                              (let ([has-sc (with-view ([sc st -> schema-name]) (not (cstring-null? sc)))]
                                    [has-ex (or (with-view ([tb db -> temp-db]) (not (box-empty? tb)))
                                                (> (with-view ([att db -> attached]) (vec-len att)) 0))])
                                (when (or has-sc has-ex)
                                  (let ([eb (bytes-empty)])
                                    (with-view ([sc st -> schema-name] [tn st -> table-name])
                                      (let-view ([(ss sn) (rt-stmt-opt-cstr-view has-sc sc eb)]
                                                 [(ts tlen) (rt-stmt-opt-cstr-view (not (cstring-null? tn)) tn eb)])
                                        (let ([res (rt-db-resolve-table-or-view! db has-sc ss sn ts tlen)])
                                          (set! tr (field res kind))
                                          (when (with-view ([rsdb res -> sdb]) (rt-stmt-sdb-some? rsdb))
                                            (set! tgt-sdb (with-view ([rsdb res -> sdb]) (rt-opt-sdb-clone rsdb))))
                                          (when (with-view ([rcat res -> cat]) (rt-stmt-cat-some? rcat))
                                            (set! tgt-cat (with-view ([rcat res -> cat]) (rt-opt-cat-clone rcat))))
                                          (cond
                                            [(field res is-temp) (set! tgt-kind 1) (mut-set! out-is-temp #t)]
                                            [(>= (field res att-idx) 0)
                                             (set! tgt-kind 2) (set! tgt-att-idx (field res att-idx))]
                                            [else (set! tgt-kind 0)])
                                          (when (= tr 2)
                                            (with-view ([rcat res -> cat])
                                              (let ([vslot (field res view-slot)])
                                                (match rcat
                                                  [(CatSome csh)
                                                   (let-view ([cat (shared-deref csh)])
                                                     (with-view ([vs cat -> views])
                                                       (with-view ([vvec vs -> entries])
                                                         (let-view ([(vxs vn) (vec-slice vvec)])
                                                           (when (and (>= vslot 0) (< (zext u64 vslot) vn))
                                                             (let-view ([vsh (slice-at vxs (zext u64 vslot))])
                                                               (let-view ([vm (shared-deref vsh)])
                                                                 (with-view ([vnm vm -> name])
                                                                   (let ([vl (rt-bytes-cstr-len vnm)])
                                                                     (let-view ([(bs bn) (bytes-slice vnm)])
                                                                       (let ([tk (min vl bn)])
                                                                         (when (> tk 0)
                                                                           (let-view ([sub (sub-slice bs 0 tk)])
                                                                             (bytes-append-slice! out-vname sub tk))))))))))))))]
                                                  [(CatNone) (void)])))))))))))))
                        tr]
                       [(StmtDmlBeginAuto)
                        (bytes-clear! dml-begin-emsg)
                        (var [brc : i32 RT_SQLITE_OK])
                        (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
                          (when (> xn 0)
                            (let-view #:mut ([db (slice-at xs 0)])
                              (match (rt-opt-sdb-clone tgt-sdb)
                                [(SdbNone) (set! brc RT_SQLITE_MISUSE)]
                                [(SdbSome tsh)
                                 (var [st2 : u8 0])
                                 (var [pcat : OptCatalogSnap (CatNone)])
                                 (let ([txb (let-view ([tsdb (shared-deref tsh)])
                                              (rt-begin-catalog-tx! db tsdb (= tgt-kind 1) tgt-att-idx #f st2 pcat))])
                                   (if (box-empty? txb)
                                       (set! brc (rt-take-tx-begin-err dml-begin-emsg))
                                       (begin
                                         (set! dml-auto-tx txb)
                                         (set! dml-auto-stripe st2)
                                         (set! tgt-cat pcat))))]))))
                        brc]
                       [(StmtDmlBeginExplicit marks)
                        (bytes-clear! dml-begin-emsg)
                        (var [brc : i32 RT_SQLITE_OK])
                        (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
                          (when (> xn 0)
                            (let-view #:mut ([db (slice-at xs 0)])
                              (let ([ok (if (= tgt-kind 0)
                                            (with-view ([t db -> tx]) (not (box-empty? t)))
                                            (rt-db-get-tx-for-adb! db (= tgt-kind 1) tgt-att-idx))])
                                (if (not ok)
                                    (set! brc (rt-take-tx-begin-err dml-begin-emsg))
                                    (begin
                                      (with-view ([t db -> tx])
                                        (let-view ([(txs txn) (optional-box-view t)])
                                          (when (> txn 0)
                                            (let-view ([tx (slice-at txs 0)])
                                              (sql-stmt-marks-capture! marks 0 tx)))))
                                      (with-view ([tb db -> temp-db])
                                        (let-view ([(ts tn) (optional-box-view tb)])
                                          (when (> tn 0)
                                            (let-view ([tdb (slice-at ts 0)])
                                              (with-view ([ttx tdb -> tx])
                                                (let-view ([(txs txn) (optional-box-view ttx)])
                                                  (when (> txn 0)
                                                    (let-view ([tx (slice-at txs 0)])
                                                      (sql-stmt-marks-capture! marks 1 tx)))))))))
                                      (with-view ([att db -> attached])
                                        (let-view ([(as an) (vec-slice att)])
                                          (for-index ([ai an])
                                            (let-view ([adb (slice-at as ai)])
                                              (with-view ([atx adb -> tx])
                                                (let-view ([(txs txn) (optional-box-view atx)])
                                                  (when (> txn 0)
                                                    (let-view ([tx (slice-at txs 0)])
                                                      (sql-stmt-marks-capture! marks (+ 2 (trunc i32 ai)) tx)))))))))))))))
                        brc]
                       [(StmtDmlRunBody autocommit out-changes out-raise-rb out-ntt)
                        (mut-set! out-changes 0) (mut-set! out-raise-rb #f) (mut-set! out-ntt 0)
                        (var [prev-db-sdb : OptSharedDb (SdbNone)])
                        (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
                          (when (> xn 0)
                            (let-view #:mut ([db (slice-at xs 0)])
                              (set! prev-db-sdb (replace-field! db sdb (rt-opt-sdb-clone tgt-sdb))))))
                        (let ([tx-src (cond
                                        [autocommit RT_TX_SRC_AUTO]
                                        [(= tgt-kind 1) RT_TX_SRC_TEMP]
                                        [(= tgt-kind 2) (+ RT_TX_SRC_ATT_BASE tgt-att-idx)]
                                        [else RT_TX_SRC_MAIN])])
                          (var [env : RtExecEnv
                                 (rt-exec-env-new dbh (rt-opt-sdb-clone tgt-sdb) (rt-opt-cat-clone tgt-cat)
                                                  tx-src (shared-clone params-sh))])
                          (when (!= tgt-kind 0)
                            (set-field! env main-tx-source RT_TX_SRC_NONE))
                          (when autocommit
                            (swap! dml-auto-tx (field env auto-tx))
                            (set-field! env auto-tx-stripe dml-auto-stripe)
                            ;; Slot 0 in `trig-txs` holds target's `sdb` metadata so triggers targeting the same DB reuse `auto-tx`!
                            (match (rt-opt-sdb-clone tgt-sdb)
                              [(SdbSome tsh)
                               (with-view #:mut ([tt env -> trig-txs])
                                 (vec-push! tt (RtTrigTxSlot tsh (box-empty #:types (TxState)) dml-auto-stripe)))]
                              [(SdbNone) (void)]))
                          (var [changes : i32 0])
                          (var [drc : i32 RT_SQLITE_OK])
                          (var [used-fast : bool #f])
                          (var [lid : i64 0])
                          (var [set-lid : bool #f])
                          (with-view #:mut ([wpb p -> write-plan] [wpc p -> write-plan-cat])
                            (let-view ([(ws wn) (optional-box-mut-view wpb)])
                              (when (> wn 0)
                                (let-view #:mut ([wp (slice-at ws 0)])
                                  (set! drc (rt-try-prepared-write! env wp wpc st changes used-fast lid set-lid))))))
                          (when set-lid
                            (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
                              (when (> xn 0)
                                (let-view #:mut ([db (slice-at xs 0)]) (set-field! db last-insert-rowid lid)))))
                          (when (not used-fast)
                            (set-field! env exec-id (rt-alloc-scope-id))
                            (var [pushed-cte : bool #f])
                            (with-view ([wc st -> with-ctes])
                              (let-view ([(ws wn) (optional-box-view wc)])
                                (when (> wn 0)
                                  (let-view ([w0 (slice-at ws 0)])
                                    (var [cte-inc : bool #f])
                                    (set! drc
                                      (handle
                                        (rt-cte-build-scope! env w0 #f (cstring-null) -1 cte-inc)
                                        [(RtExecSubq sub-env subq esl sub-out)
                                         (let ([saved-esl (field sub-env early-stop-limit)])
                                           (set-field! sub-env early-stop-limit esl)
                                           (var [no-pipe : (OptionalBox SqlPipeline) (box-empty #:types (SqlPipeline))])
                                           (let ([src (rt-exec-select-stmt-with-cache! sub-env subq no-pipe sub-out)])
                                             (set-field! sub-env early-stop-limit saved-esl)
                                             src))]))
                                    (when (= drc RT_SQLITE_OK) (set! pushed-cte #t))))))
                            (when (= drc RT_SQLITE_OK)
                              (with-view #:mut ([out p -> rs])
                                (set! drc (rt-exec-write! env st #t changes out))))
                            (when pushed-cte
                              (with-view #:mut ([cs env -> cte-stack]) (ignore (vec-pop! cs)))))
                          (when autocommit
                            (swap! dml-auto-tx (field env auto-tx))
                            (set! dml-trig-txs (replace-field! env trig-txs (vec-new #:types (RtTrigTxSlot)))))
                          (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
                            (when (> xn 0)
                              (let-view #:mut ([db (slice-at xs 0)]) (set-field! db sdb prev-db-sdb))))
                          (mut-set! out-changes changes)
                          (mut-set! out-ntt (trunc i32 (vec-len dml-trig-txs)))
                          (mut-set! out-raise-rb (field env raise-rollback))
                          (set! dml-env-errmsg (replace-field! env errmsg (bytes-empty)))
                          drc)]
                       [(StmtDmlCheckIoErr cur-rc)
                        (let ([perr (sqlite_io_take_page_err)]
                              [miss (rt-obj-has-misses?)])
                          (if (and (= cur-rc RT_SQLITE_OK) (or (!= perr 0) miss))
                              (let ([erc (if (!= perr 0) (rt-page-err-to-rc perr) RT_SQLITE_IOERR_READ)])
                                (set! dml-env-errmsg
                                  (if (!= perr 0) (rt-page-err-to-msg perr) (bytes-lit "disk I/O error")))
                                erc)
                              cur-rc))]
                       [(StmtDmlCommitAuto ntt)
                        (if (> ntt 1)
                            (begin
                              (var [slots : (Vec RtCommitParticipant) (vec-new #:types (RtCommitParticipant))])
                              (match (rt-opt-sdb-clone tgt-sdb)
                                [(SdbSome tsh)
                                 (var [tx0 : (OptionalBox TxState) (box-empty #:types (TxState))])
                                 (swap! tx0 dml-auto-tx)
                                 (vec-push! slots (RtCommitParticipant tsh tx0 (CatNone)))]
                                [(SdbNone) (void)])
                              (let-view ([(ts tn) (vec-mut-slice dml-trig-txs)])
                                (for-index ([ti tn])
                                  (when (> ti 0)
                                    (let-view #:mut ([sl (slice-at ts ti)])
                                      (let ([txi (replace-field! sl tx (box-empty #:types (TxState)))])
                                        (vec-push! slots (RtCommitParticipant (shared-clone (field sl sdb)) txi (CatNone))))))))
                              (var [crc : i32 RT_SQLITE_MISUSE])
                              (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
                                (when (> xn 0)
                                  (let-view #:mut ([db (slice-at xs 0)])
                                    (set! crc (rt-db-commit-multi-atomic! db slots)))))
                              ;; Restore `tx` boxes back for `StmtDmlFreeAutoTxs` / `StmtDmlRetryCleanup`
                              (let-view ([(ps pn) (vec-mut-slice slots)])
                                (when (> pn 0)
                                  (let-view #:mut ([p0 (slice-at ps 0)])
                                    (set! dml-auto-tx (replace-field! p0 tx (box-empty #:types (TxState))))))
                                (let-view ([(ts tn) (vec-mut-slice dml-trig-txs)])
                                  (for-index ([ti tn])
                                    (when (and (> ti 0) (< ti pn))
                                      (let-view #:mut ([sl (slice-at ts ti)] [pi (slice-at ps ti)])
                                        (set-field! sl tx (replace-field! pi tx (box-empty #:types (TxState)))))))))
                              crc)
                            (match (rt-opt-sdb-clone tgt-sdb)
                              [(SdbNone) RT_SQLITE_MISUSE]
                              [(SdbSome tsh)
                               (var [nv : u64 0])
                               (let-view ([tsdb (shared-deref tsh)])
                                 (rt-sdb-commit-tx! tsdb dml-auto-tx nv))]))]
                       [(StmtDmlRetryCleanup)
                        (var [tmp-tt : (Vec RtTrigTxSlot) (vec-new #:types (RtTrigTxSlot))])
                        (swap! tmp-tt dml-trig-txs)
                        (let-view ([(ts tn) (vec-mut-slice tmp-tt)])
                          (for-index ([ti tn])
                            (when (> ti 0)
                              (let-view #:mut ([sl (slice-at ts ti)])
                                (let ([sh (shared-clone (field sl sdb))] [st2 (field sl stripe)])
                                  (let-view ([sdb (shared-deref sh)])
                                    (with-view #:mut ([tb sl -> tx]) (rt-engine-tx-free! sdb tb st2))))))))
                        (match (rt-opt-sdb-clone tgt-sdb)
                          [(SdbSome tsh)
                           (let-view ([tsdb (shared-deref tsh)])
                             (rt-engine-tx-free! tsdb dml-auto-tx dml-auto-stripe))]
                          [(SdbNone) (set! dml-auto-tx (box-empty #:types (TxState)))])
                        (with-view #:mut ([out p -> rs]) (rt-result-set-clear! out))]
                       [(StmtDmlFreeAutoTxs)
                        (var [tmp-tt : (Vec RtTrigTxSlot) (vec-new #:types (RtTrigTxSlot))])
                        (swap! tmp-tt dml-trig-txs)
                        (let-view ([(ts tn) (vec-mut-slice tmp-tt)])
                          (for-index ([ti tn])
                            (when (> ti 0)
                              (let-view #:mut ([sl (slice-at ts ti)])
                                (let ([sh (shared-clone (field sl sdb))] [st2 (field sl stripe)])
                                  (let-view ([sdb (shared-deref sh)])
                                    (with-view #:mut ([tb sl -> tx]) (rt-engine-tx-free! sdb tb st2))))))))
                        (match (rt-opt-sdb-clone tgt-sdb)
                          [(SdbSome tsh)
                           (let-view ([tsdb (shared-deref tsh)])
                             (rt-engine-tx-free! tsdb dml-auto-tx dml-auto-stripe))]
                          [(SdbNone) (set! dml-auto-tx (box-empty #:types (TxState)))])]
                       [(StmtDmlRollbackMarks marks)
                        (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
                          (when (> xn 0)
                            (let-view #:mut ([db (slice-at xs 0)])
                              (with-view #:mut ([t db -> tx])
                                (let-view ([(txs txn) (optional-box-mut-view t)])
                                  (when (> txn 0)
                                    (let-view #:mut ([tx (slice-at txs 0)])
                                      (sql-stmt-marks-rollback! marks 0 tx)))))
                              (with-view #:mut ([tb db -> temp-db])
                                (let-view ([(ts tn) (optional-box-mut-view tb)])
                                  (when (> tn 0)
                                    (let-view #:mut ([tdb (slice-at ts 0)])
                                      (with-view #:mut ([ttx tdb -> tx])
                                        (let-view ([(txs txn) (optional-box-mut-view ttx)])
                                          (when (> txn 0)
                                            (let-view #:mut ([tx (slice-at txs 0)])
                                              (sql-stmt-marks-rollback! marks 1 tx)))))))))
                              (with-view #:mut ([att db -> attached])
                                (let-view ([(as an) (vec-mut-slice att)])
                                  (for-index ([ai an])
                                    (let-view #:mut ([adb (slice-at as ai)])
                                      (with-view #:mut ([atx adb -> tx])
                                        (let-view ([(txs txn) (optional-box-mut-view atx)])
                                          (when (> txn 0)
                                            (let-view #:mut ([tx (slice-at txs 0)])
                                              (sql-stmt-marks-rollback! marks (+ 2 (trunc i32 ai)) tx))))))))))))]
                       [(StmtDmlSetErrFromEnv erc)
                        (if (> (bytes-len dml-env-errmsg) 0)
                            (rt-stmt-set-db-err-bytes! dbh erc dml-env-errmsg)
                            (rt-stmt-set-db-err-bytes! dbh erc (bytes-lit "statement error")))]
                       [(StmtDmlFinish changes frc from-begin)
                        (when from-begin
                          (if (> (bytes-len dml-begin-emsg) 0)
                              (rt-stmt-set-db-err-bytes! dbh frc dml-begin-emsg)
                              (rt-stmt-set-db-err-bytes! dbh frc (bytes-lit "transaction error"))))
                        (if (= frc RT_SQLITE_OK)
                            (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
                              (when (> xn 0)
                                (let-view #:mut ([db (slice-at xs 0)])
                                  (set-field! db last-changes (sext i64 changes))
                                  (set-field! db total-changes (+ (field db total-changes) (sext i64 changes))))))
                            (begin
                              (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
                                (when (> xn 0)
                                  (let-view #:mut ([db (slice-at xs 0)]) (set-field! db last-changes 0))))
                              (with-view #:mut ([out p -> rs]) (rt-result-set-clear! out))))]))))])
        (set-field! p ast st-box)
        rc))))

;; ============================================================================
;; 5. Fast Paths, Stepping & Cooperative Worker Hooks (`step.brk`)
;; ============================================================================

(define-fn (rt-stmt-plan-point! [p : (Mut RtStmt)] [c : (Ref SqlCore)]
                                [cat-sh : (Ref (Shared RtCatalogSnap))]) -> bool
  (let ([tm-opt
         (with-view ([fr c -> from])
           (let-view ([(fs fn) (boxed-slice-view fr)])
             (if (= fn 0)
                 (TmNone)
                 (let-view ([f0 (slice-at fs 0)])
                   (with-view ([tn f0 -> table-name])
                     (if (cstring-null? tn)
                         (TmNone)
                         (let-view ([cat (shared-deref cat-sh)] [(ts tlen) (cstring-view tn)])
                           (rt-catalog-find-table cat ts tlen))))))))])
    (match tm-opt
      [(TmNone) #f]
      [(TmSome tsh)
       (let ([n-pars (with-view ([pars p -> parameters]) (with-view ([vs pars -> values]) (boxed-slice-len vs)))])
         (var [cols : SqlResultColumns (rt-empty-cols)])
         (var [ok : bool #f])
         (let-view ([cat (shared-deref cat-sh)] [tm (shared-deref tsh)])
           (with-view ([ow tm -> owner] [ixs cat -> indexes])
             (with-view #:mut ([pt p -> point])
               (set! ok (sql-point-plan! pt c ow (zext u32 (field tm table-id)) ixs n-pars cols rt-val-null)))))
         (if (not ok)
             #f
             (begin
               (set-field! p point-cat (CatSome (shared-clone cat-sh)))
               (set-field! p point-tid (let-view ([tm (shared-deref tsh)]) (field tm table-id)))
               (with-view #:mut ([rs p -> rs])
                 (set-field! rs cols cols)
                 (set-field! rs borrowed-rows #t))
               #t)))])))

;; Returns 1 on success, 0 to replan normally, -1 with a database error.
(define-fn (rt-stmt-try-point! [p : (Mut RtStmt)]) -> i32
  (let ([dbh (field p db-handle)])
    (when (or (= dbh 0) (> (field (field p volcano) bound-lo) 0)) (return 0))
    (let ([n-pars (with-view ([pars p -> parameters]) (with-view ([vs pars -> values]) (boxed-slice-len vs)))])
      (when (= n-pars 0) (return 0)))
    (var [has-cand : bool #f])
    (var [has-pt : bool (with-view ([pt p -> point]) (not (box-empty? pt)))])
    (with-view ([ab p -> ast])
      (let-view ([(as an) (optional-box-view ab)])
        (when (> an 0)
          (let-view ([st (slice-at as 0)])
            (with-view ([sb st -> select])
              (let-view ([(ss sn) (optional-box-view sb)])
                (when (> sn 0)
                  (let-view ([sel (slice-at ss 0)])
                    (let ([has-w (with-view ([cs sel -> cores])
                                   (let-view ([(cxs cn) (boxed-slice-view cs)])
                                     (and (> cn 0)
                                          (let-view ([c0 (slice-at cxs 0)])
                                            (with-view ([we c0 -> where-expr]) (not (box-empty? we)))))))])
                      (when has-w
                        (set! has-cand (or has-pt (sql-point-candidate? sel)))))))))))))
    (when (not has-cand) (return 0))
    (var [sdb-opt : OptSharedDb (SdbNone)])
    (var [cat-opt : OptCatalogSnap (CatNone)])
    (var [has-tx : bool #f])
    (var [cgen0 : u64 0])
    (var [fallback : bool #f])
    (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
      (when (= xn 0) (return 0))
      (let-view #:mut ([db (slice-at xs 0)])
        (set! sdb-opt (rt-db-active-sdb db))
        (if (or (not (rt-stmt-sdb-some? sdb-opt))
                (with-view ([tc db -> tx-cat]) (rt-stmt-cat-some? tc))
                (with-view ([tb db -> temp-db]) (not (box-empty? tb)))
                (> (with-view ([att db -> attached]) (vec-len att)) 0)
                (with-view ([ph db -> progress-hook]) (rt-progress-present? ph)))
            (set! fallback #t)
            (begin
              (set! has-tx (with-view ([t db -> tx]) (not (box-empty? t))))
              (when (not has-tx)
                (match (rt-opt-sdb-clone sdb-opt)
                  [(SdbSome ssh)
                   (let-view ([sdb (shared-deref ssh)])
                     (when (field sdb is-cow) (rt-sdb-sync-cow-if-needed! sdb)))]
                  [(SdbNone) (void)]))
              (set! cat-opt (CatSome (rt-db-get-catalog! db)))
              (set! cgen0 (field db cached-gen))))))
    (when fallback (rt-stmt-drop-point! p) (return 0))
    (match cat-opt
      [(CatNone) 0]
      [(CatSome csh)
       (let ([cid (let-view ([c (shared-deref csh)]) (rt-ref-id c))]
             [pcid (with-view ([pc p -> point-cat]) (rt-stmt-cat-id pc))])
         (when (and has-pt (!= pcid cid))
           (rt-stmt-drop-point! p)
           (set! has-pt #f))
         (when (not has-pt)
           (var [planned : bool #f])
           (let ([ast-box (replace-field! p ast (box-empty #:types (SqlStatement)))])
             (let-view ([(as an) (optional-box-view ast-box)])
               (when (> an 0)
                 (let-view ([st (slice-at as 0)])
                   (with-view ([sb st -> select])
                     (let-view ([(ss sn) (optional-box-view sb)])
                       (when (> sn 0)
                         (let-view ([sel (slice-at ss 0)])
                           (with-view ([cs sel -> cores])
                             (let-view ([(cxs cn) (boxed-slice-view cs)])
                               (when (> cn 0)
                                 (let-view ([c0 (slice-at cxs 0)])
                                   (set! planned (rt-stmt-plan-point! p c0 csh)))))))))))))
             (set-field! p ast ast-box))
           (when (not planned) (return 0)))
         ;; Lookup `RtTableMeta` from `csh` by `point-tid`
         (let ([tm-opt (let-view ([cat (shared-deref csh)]) (rt-catalog-table-at cat (field p point-tid)))])
           (match tm-opt
             [(TmNone) (rt-stmt-drop-point! p) 0]
             [(TmSome tsh)
              (rt-stmt-clear-db-err! dbh)
              (var [hit : bool #f])
              (var [rid : i64 0])
              (var [rc : i32 -1])
              (let-view ([tm (shared-deref tsh)])
                (with-view ([ow tm -> owner] [pars p -> parameters])
                  (with-view ([pvs pars -> values])
                    (with-view #:mut ([ptb p -> point])
                      (let-view ([(pts ptn) (optional-box-mut-view ptb)]
                                 [(pxs pxn) (boxed-slice-view pvs)])
                        (when (> ptn 0)
                          (let-view #:mut ([pt (slice-at pts 0)])
                            (let-view ([cells (rt-vals-as-cells-view pxs pxn)])
                              (if has-tx
                                  (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
                                    (when (> xn 0)
                                      (let-view #:mut ([db (slice-at xs 0)])
                                        (with-view #:mut ([txb db -> tx])
                                          (let-view ([(txs txn) (optional-box-mut-view txb)])
                                            (when (> txn 0)
                                              (let-view #:mut ([tx (slice-at txs 0)])
                                                (set! rc (sql-point-tx! pt tx ow cells pxn hit rid rt-val-publish!)))))))))
                                  (match (rt-opt-sdb-clone sdb-opt)
                                    [(SdbSome ssh)
                                     (let-view ([sdb (shared-deref ssh)])
                                       (with-view ([eng sdb -> engine])
                                         (set! rc (sql-point-engine! pt eng ow cells pxn hit rid rt-val-publish!))))]
                                    [(SdbNone) (set! rc -1)]))))))))))
              (when (< rc 0) (rt-stmt-drop-point! p) (return 0))
              (when (not has-tx)
                (let ([raced (match (rt-opt-sdb-clone sdb-opt)
                               [(SdbSome ssh)
                                (let-view ([sdb (shared-deref ssh)])
                                  (or (!= (with-view ([cg sdb -> catalog-gen]) (atomic-load cg #:order acquire)) cgen0)
                                      (and (field sdb is-cow)
                                           (!= (with-view ([eng sdb -> engine]) (db-engine-schema-epoch eng))
                                               (with-view ([lse sdb -> last-schema-epoch]) (atomic-load lse #:order acquire))))))]
                               [(SdbNone) #t])])
                  (when raced (rt-stmt-drop-point! p) (return 0))))
              (when (!= rc RT_SQLITE_OK)
                (rt-stmt-set-db-err-cstr! dbh rc (sql-lib-errstr rc))
                (return -1))
              (set-field! p point-hit hit)
              (set-field! p point-rowid rid)
              1])))])))

(define-fn (rt-stmt-step-stream! [p : (Mut RtStmt)] [scan-budget : u64] [has-budget : bool]) -> i32
  (let ([rc (rt-volcano-plan-step! p scan-budget has-budget)])
    (set-field! p cur-row 0)
    (set-field! p row-source (if (= rc RT_SQLITE_ROW) RT_ROW_SRC_VOLCANO RT_ROW_SRC_NONE))
    (when (!= rc RT_SQLITE_ROW) (rt-stmt-clear-cur-vals! p))
    (when (or (= rc RT_SQLITE_ROW) (= rc RT_DB_YIELD) (= rc RT_SQLITE_DONE)) (return rc))
    (when (= rc RT_SQLITE_INTERRUPT)
      (rt-db-maybe-clear-interrupt! (field p db-handle) (field p self-handle)))
    (rt-stmt-fail-step! p rc)))

;; Single-hop fast path for repeated prepared INSERT/UPDATE/DELETE in an explicit transaction.
(define-fn (rt-stmt-try-prepared-dml! [p : (Mut RtStmt)]) -> i32
  (let ([dbh (field p db-handle)])
    (when (or (= dbh 0) (field p executed)
              (with-view ([wp p -> write-plan]) (box-empty? wp))
              (with-view ([ab p -> ast]) (box-empty? ab))
              (field p text-cache-dirty)
              (> (rt-stmt-nrows p) 0))
      (return -1))
    (var [stmt-ok : bool #f])
    (with-view ([ab p -> ast])
      (let-view ([(as an) (optional-box-view ab)])
        (when (> an 0)
          (let-view ([st (slice-at as 0)])
            (let ([k (field st kind)])
              (set! stmt-ok
                (and (or (= k STMT_INSERT) (= k STMT_UPDATE) (= k STMT_DELETE))
                     (with-view ([sc st -> schema-name]) (cstring-null? sc))
                     (= (with-view ([ri st -> returning-items]) (boxed-slice-len ri)) 0)
                     (with-view ([wc st -> with-ctes]) (box-empty? wc)))))))))
    (when (not stmt-ok) (return -1))
    ;; Check if borrowed cursors on other statements need materialization first.
    (var [need-mat : bool #f])
    (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
      (when (> xn 0)
        (let-view ([db (slice-at xs 0)])
          (set! need-mat (> (with-view ([sts db -> stmts]) (vec-len sts)) 1)))))
    (when need-mat (rt-db-materialize-borrowed-cursors! dbh))
    ;; Zero-alloc, zero-`shared-clone` hot path for an already-bound `SqlWritePlan`.
    (var [fast-used : bool #f])
    (var [fast-rc : i32 RT_SQLITE_OK])
    (var [fast-raise-rb : bool #f])
    (var [fast-errmsg : Bytes (bytes-empty)])
    (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
      (when (> xn 0)
        (let-view #:mut ([db (slice-at xs 0)])
          (when (and (with-view ([t db -> tx]) (not (box-empty? t)))
                     (with-view ([tb db -> temp-db]) (box-empty? tb))
                     (= (with-view ([att db -> attached]) (vec-len att)) 0)
                     (= (bitand (field db open-flags) RT_SQLITE_OPEN_READONLY) 0)
                     (with-view ([t1 db -> trace-v1]) (not (rt-trace-v1-present? t1)))
                     (with-view ([t2 db -> trace-v2]) (not (rt-trace-v2-present? t2)))
                     (with-view ([uh db -> update-hook]) (not (rt-update-present? uh)))
                     (with-view ([ph db -> progress-hook]) (not (rt-progress-present? ph)))
                     (with-view ([cn db -> coll-names]) (with-view ([ns cn -> names]) (= (vec-len ns) 0)))
                     (with-view ([intr db -> interrupted]) (= (atomic-load intr #:order acquire) 0)))
            (var [changes : i32 0])
            (var [lid : i64 0])
            (var [set-lid : bool #f])
            (var [is-cow-f : bool #f])
            (with-view #:mut ([sdb-slot db -> sdb] [txb db -> tx]
                              [tcat db -> tx-cat] [ccat db -> cached-cat]
                              [colls db -> coll-names] [udfs db -> udfs]
                              [intr db -> interrupted])
              (match sdb-slot
                [(SdbNone) (void)]
                [(SdbSome ssh)
                 (let-view ([sdb (shared-deref ssh)])
                   (when (not (field sdb is-object))
                     (set! is-cow-f (field sdb is-cow))
                     (when is-cow-f (ignore (sqlite_io_take_page_err)))
                     (let ([um (sql-functions-builtin-mask udfs)]
                           [ip (rt-atomic-u64-ptr intr)])
                       (let-view ([(txs txn) (optional-box-mut-view txb)])
                         (when (> txn 0)
                           (let-view #:mut ([tx0 (slice-at txs 0)])
                             (with-view ([eng sdb -> engine] [ab p -> ast] [pars p -> parameters])
                               (with-view ([pvs pars -> values])
                                 (with-view #:mut ([wpb p -> write-plan])
                                   (let-view ([(as an) (optional-box-view ab)]
                                              [(ws wn) (optional-box-mut-view wpb)]
                                              [(pxs pxn) (boxed-slice-view pvs)])
                                     (when (and (> an 0) (> wn 0))
                                       (let-view ([st (slice-at as 0)]
                                                  [cells (rt-vals-as-cells-view pxs pxn)])
                                         (let-view #:mut ([wp (slice-at ws 0)])
                                           (match tcat
                                             [(CatSome csh)
                                              (let-view ([cat (shared-deref csh)])
                                                (set! fast-rc
                                                  (rt-try-prepared-write-fast!
                                                    wp cat eng tx0 colls st cells pxn is-cow-f um ip
                                                    changes fast-used lid set-lid fast-raise-rb fast-errmsg)))]
                                             [(CatNone)
                                              (match ccat
                                                [(CatSome csh)
                                                 (let-view ([cat (shared-deref csh)])
                                                   (set! fast-rc
                                                     (rt-try-prepared-write-fast!
                                                       wp cat eng tx0 colls st cells pxn is-cow-f um ip
                                                       changes fast-used lid set-lid fast-raise-rb fast-errmsg)))]
                                                [(CatNone) (void)])]))))))))))))))]))
            (when fast-used
              (when set-lid (set-field! db last-insert-rowid lid))
              (set-field! db cursor-epoch (+ (field db cursor-epoch) 1))
              (when (and (= fast-rc RT_SQLITE_OK) is-cow-f)
                (let ([perr (sqlite_io_take_page_err)])
                  (when (!= perr 0)
                    (set! fast-rc (rt-page-err-to-rc perr))
                    (set! fast-errmsg (rt-page-err-to-msg perr)))))
              (if (= fast-rc RT_SQLITE_OK)
                  (begin
                    (rt-db-clear-error! db)
                    (set-field! db last-changes (sext i64 changes))
                    (set-field! db total-changes (+ (field db total-changes) (sext i64 changes))))
                  (set-field! db last-changes 0)))))))
    (when fast-used
      (set-field! p status-vm-step (+ (field p status-vm-step) 1))
      (set-field! p status-run (+ (field p status-run) 1))
      (set-field! p stream-peak-rows 0)
      (set-field! p status-engine 0)
      (when (= fast-rc RT_SQLITE_OK)
        (set-field! p cur-row 0)
        (set-field! p executed #t)
        (set-field! p row-source RT_ROW_SRC_NONE)
        (set-field! p last-step-rc RT_SQLITE_OK)
        (return RT_SQLITE_DONE))
      (when fast-raise-rb (rt-db-abort-main-tx-full! dbh))
      (if (> (bytes-len fast-errmsg) 0)
          (rt-stmt-set-db-err-bytes! dbh fast-rc fast-errmsg)
          (rt-stmt-set-db-err-bytes! dbh fast-rc (bytes-lit "statement error")))
      (when (= fast-rc RT_SQLITE_INTERRUPT)
        (rt-db-maybe-clear-interrupt! dbh (field p self-handle)))
      (return (rt-stmt-fail-step! p fast-rc)))
    ;; Fallback: plan not yet bound, catalog rotated, or expression required full `RtExecEnv`.
    (var [sdb-opt : OptSharedDb (SdbNone)])
    (var [cat-opt : OptCatalogSnap (CatNone)])
    (var [is-cow : bool #f])
    (var [db-ok : bool #f])
    (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
      (when (> xn 0)
        (let-view #:mut ([db (slice-at xs 0)])
          (set! sdb-opt (rt-db-active-sdb db))
          (let ([is-obj (match (rt-opt-sdb-clone sdb-opt)
                          [(SdbSome sh) (let-view ([s (shared-deref sh)]) (field s is-object))]
                          [(SdbNone) #t])])
            (when (and (not is-obj)
                       (with-view ([t db -> tx]) (not (box-empty? t)))
                       (with-view ([tb db -> temp-db]) (box-empty? tb))
                       (= (with-view ([att db -> attached]) (vec-len att)) 0)
                       (= (bitand (field db open-flags) RT_SQLITE_OPEN_READONLY) 0)
                       (with-view ([t1 db -> trace-v1]) (not (rt-trace-v1-present? t1)))
                       (with-view ([t2 db -> trace-v2]) (not (rt-trace-v2-present? t2)))
                       (with-view ([uh db -> update-hook]) (not (rt-update-present? uh)))
                       (with-view ([ph db -> progress-hook]) (not (rt-progress-present? ph)))
                       (with-view ([cn db -> coll-names]) (with-view ([ns cn -> names]) (= (vec-len ns) 0)))
                       (with-view ([intr db -> interrupted]) (= (atomic-load intr #:order acquire) 0)))
              (set! db-ok #t)
              (set! is-cow (match (rt-opt-sdb-clone sdb-opt)
                             [(SdbSome sh) (let-view ([s (shared-deref sh)]) (field s is-cow))]
                             [(SdbNone) #f]))
              (set! cat-opt (CatSome (rt-db-get-catalog! db))))))))
    (when (not db-ok) (return -1))
    (when is-cow (ignore (sqlite_io_take_page_err)))
    (let ([params-sh (rt-stmt-params-to-shared p)])
      (var [env : RtExecEnv
             (rt-exec-env-new dbh (rt-opt-sdb-clone sdb-opt) (rt-opt-cat-clone cat-opt)
                              RT_TX_SRC_MAIN params-sh)])
      (var [changes : i32 0])
      (var [used-fast : bool #f])
      (var [lid : i64 0])
      (var [set-lid : bool #f])
      (var [rc : i32 RT_SQLITE_OK])
      (with-view ([ab p -> ast])
        (with-view #:mut ([wpb p -> write-plan] [wpc p -> write-plan-cat])
          (let-view ([(as an) (optional-box-view ab)] [(ws wn) (optional-box-mut-view wpb)])
            (when (and (> an 0) (> wn 0))
              (let-view ([st (slice-at as 0)])
                (let-view #:mut ([wp (slice-at ws 0)])
                  (set! rc (rt-try-prepared-write! env wp wpc st changes used-fast lid set-lid))))))))
      (when (not used-fast) (return -1))
      (set-field! p status-vm-step (+ (field p status-vm-step) 1))
      (set-field! p status-run (+ (field p status-run) 1))
      (set-field! p stream-peak-rows 0)
      (set-field! p status-engine 0)
      (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
        (when (> xn 0)
          (let-view #:mut ([db (slice-at xs 0)])
            (when set-lid (set-field! db last-insert-rowid lid))
            (set-field! db cursor-epoch (+ (field db cursor-epoch) 1)))))
      (when (and (= rc RT_SQLITE_OK) is-cow)
        (let ([perr (sqlite_io_take_page_err)])
          (when (!= perr 0)
            (set! rc (rt-page-err-to-rc perr))
            (rt-exec-set-error! env rc (rt-page-err-to-msg perr)))))
      (when (= rc RT_SQLITE_OK)
        (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
          (when (> xn 0)
            (let-view #:mut ([db (slice-at xs 0)])
              (rt-db-clear-error! db)
              (set-field! db last-changes (sext i64 changes))
              (set-field! db total-changes (+ (field db total-changes) (sext i64 changes))))))
        (set-field! p cur-row 0)
        (set-field! p executed #t)
        (set-field! p row-source RT_ROW_SRC_NONE)
        (set-field! p last-step-rc RT_SQLITE_OK)
        (return RT_SQLITE_DONE))
      (when (field env raise-rollback) (rt-db-abort-main-tx-full! dbh))
      (with-view ([em env -> errmsg])
        (if (> (bytes-len em) 0)
            (rt-stmt-set-db-err-bytes! dbh rc em)
            (rt-stmt-set-db-err-bytes! dbh rc (bytes-lit "statement error"))))
      (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
        (when (> xn 0)
          (let-view #:mut ([db (slice-at xs 0)]) (set-field! db last-changes 0))))
      (when (= rc RT_SQLITE_INTERRUPT)
        (rt-db-maybe-clear-interrupt! dbh (field p self-handle)))
      (rt-stmt-fail-step! p rc))))

;; Single-hop fast path for an already-planned point lookup.
;; Borrows `db->sdb`, `db->cached-cat`, and `cat->tables[tid]` directly with
;; ZERO `shared-clone` / ZERO atomic refcount RMWs on both autocommit and explicit-tx reads.
(define-fn (rt-stmt-try-prepared-point! [p : (Mut RtStmt)]) -> i32
  (let ([dbh (field p db-handle)])
    (when (or (= dbh 0)
              (with-view ([lr p -> literal-row]) (not (box-empty? lr)))
              (field p ungrouped-agg)
              (> (field (field p volcano) bound-lo) 0)
              (= (with-view ([pars p -> parameters]) (with-view ([vs pars -> values]) (boxed-slice-len vs))) 0)
              (with-view ([ab p -> ast])
                (let-view ([(as an) (optional-box-view ab)])
                  (or (= an 0) (let-view ([st (slice-at as 0)]) (!= (field st kind) STMT_SELECT))))))
      (return -1))
    ;; 1) Zero-atomic-RMW single-borrow fast path (autocommit or explicit tx, non-object, clean catalog; supports CoW!)
    (let ([pcid (with-view ([pc p -> point-cat]) (rt-stmt-cat-id pc))]
          [ptid (field p point-tid)])
      (when (and (!= pcid 0) (>= ptid 0))
        (var [fast-done : bool #f])
        (var [fast-hit : bool #f])
        (var [fast-rid : i64 0])
        (var [fast-rc : i32 -1])
        (var [fast-perr : i32 0])
        (var [need-clear-err : bool #f])
        ;; Check if db currently holds a stale error (99.999% false -> pure read-only borrow!)
        (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
          (when (> xn 0)
            (let-view ([db (slice-at xs 0)])
              (when (or (!= (field db errcode) RT_SQLITE_OK)
                        (!= (field db extended-errcode) RT_SQLITE_OK)
                        (!= (field db error-offset) -1))
                (set! need-clear-err #t)))))
        (when need-clear-err (rt-stmt-clear-db-err! dbh))
        (var [has-tx-f : bool #f])
        (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
          (when (> xn 0)
            (let-view ([db (slice-at xs 0)])
              (set! has-tx-f (with-view ([t db -> tx]) (not (box-empty? t))))
              (when (and (not has-tx-f)
                         (with-view ([tc db -> tx-cat]) (not (rt-stmt-cat-some? tc)))
                         (with-view ([pc db -> pinned-cat]) (not (rt-stmt-cat-some? pc)))
                         (with-view ([tb db -> temp-db]) (box-empty? tb))
                         (= (with-view ([att db -> attached]) (vec-len att)) 0)
                         (with-view ([t1 db -> trace-v1]) (not (rt-trace-v1-present? t1)))
                         (with-view ([t2 db -> trace-v2]) (not (rt-trace-v2-present? t2)))
                         (with-view ([ph db -> progress-hook]) (not (rt-progress-present? ph)))
                         (with-view ([intr db -> interrupted]) (= (atomic-load intr #:order acquire) 0)))
                (with-view ([sdb-slot db -> sdb] [cc db -> cached-cat])
                  (match sdb-slot
                    [(SdbNone) (void)]
                    [(SdbSome ssh)
                     (let-view ([sdb (shared-deref ssh)])
                       (when (not (field sdb is-object))
                         (let ([cow (field sdb is-cow)])
                           (when cow
                             (ignore (sqlite_io_take_page_err))
                             (rt-sdb-sync-cow-if-needed! sdb))
                           (let ([g0 (with-view ([cg sdb -> catalog-gen]) (atomic-load cg #:order acquire))])
                             (when (= (field db cached-gen) g0)
                               (match cc
                                 [(CatNone) (void)]
                                 [(CatSome csh)
                                  (let-view ([cat (shared-deref csh)])
                                    (when (= (rt-ref-id cat) pcid)
                                      (with-view ([ts cat -> tables])
                                        (let-view ([(tms tmn) (vec-slice ts)])
                                          (let ([tidx (zext u64 ptid)])
                                            (when (< tidx tmn)
                                              (let-view ([tslot (slice-at tms tidx)])
                                                (match tslot
                                                  [(TmNone) (void)]
                                                  [(TmSome tsh)
                                                   (rt-stmt-clear-text-cache! p)
                                                   (set-field! p point-hit #f)
                                                   (set-field! p row-source RT_ROW_SRC_NONE)
                                                   (rt-stmt-clear-cur-vals! p)
                                                   (let-view ([tm (shared-deref tsh)])
                                                     (with-view ([ow tm -> owner] [eng sdb -> engine] [pars p -> parameters])
                                                       (with-view ([pvs pars -> values])
                                                         (with-view #:mut ([ptb p -> point])
                                                           (let-view ([(pts ptn) (optional-box-mut-view ptb)]
                                                                      [(pxs pxn) (boxed-slice-view pvs)])
                                                             (when (> ptn 0)
                                                               (let-view #:mut ([pt (slice-at pts 0)])
                                                                 (let-view ([cells (rt-vals-as-cells-view pxs pxn)])
                                                                   (set! fast-rc (sql-point-engine! pt eng ow cells pxn fast-hit fast-rid rt-val-publish!))))))))))
                                                   (when cow (set! fast-perr (sqlite_io_take_page_err)))
                                                   (let ([raced (or (!= (with-view ([cg sdb -> catalog-gen]) (atomic-load cg #:order acquire)) g0)
                                                                    (and cow
                                                                         (!= (with-view ([eng sdb -> engine]) (db-engine-schema-epoch eng))
                                                                             (with-view ([lse sdb -> last-schema-epoch]) (atomic-load lse #:order acquire)))))])
                                                     (when (or (!= fast-perr 0) (and (>= fast-rc 0) (not raced)))
                                                       (set! fast-done #t)))]))))))))]))))))]))))))
        ;; Explicit-tx zero-atomic-RMW single-borrow fast path (`main 410/510`)
        (when (and has-tx-f (not fast-done))
          (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
            (when (> xn 0)
              (let-view #:mut ([db (slice-at xs 0)])
                (when (and (with-view ([t db -> tx]) (not (box-empty? t)))
                           (with-view ([tc db -> tx-cat]) (not (rt-stmt-cat-some? tc)))
                           (with-view ([tb db -> temp-db]) (box-empty? tb))
                           (= (with-view ([att db -> attached]) (vec-len att)) 0)
                           (with-view ([t1 db -> trace-v1]) (not (rt-trace-v1-present? t1)))
                           (with-view ([t2 db -> trace-v2]) (not (rt-trace-v2-present? t2)))
                           (with-view ([ph db -> progress-hook]) (not (rt-progress-present? ph)))
                           (with-view ([intr db -> interrupted]) (= (atomic-load intr #:order acquire) 0)))
                  (with-view #:mut ([sdb-slot db -> sdb] [txb db -> tx] [cc db -> cached-cat])
                    (match sdb-slot
                      [(SdbNone) (void)]
                      [(SdbSome ssh)
                       (let-view ([sdb (shared-deref ssh)])
                         (when (not (field sdb is-object))
                           (let ([cow (field sdb is-cow)])
                             (when cow (ignore (sqlite_io_take_page_err)))
                             (match cc
                               [(CatNone) (void)]
                               [(CatSome csh)
                                (let-view ([cat (shared-deref csh)])
                                  (when (= (rt-ref-id cat) pcid)
                                    (with-view ([ts cat -> tables])
                                      (let-view ([(tms tmn) (vec-slice ts)])
                                        (let ([tidx (zext u64 ptid)])
                                          (when (< tidx tmn)
                                            (let-view ([tslot (slice-at tms tidx)])
                                              (match tslot
                                                [(TmNone) (void)]
                                                [(TmSome tsh)
                                                 (rt-stmt-clear-text-cache! p)
                                                 (set-field! p point-hit #f)
                                                 (set-field! p row-source RT_ROW_SRC_NONE)
                                                 (rt-stmt-clear-cur-vals! p)
                                                 (let-view ([tm (shared-deref tsh)])
                                                   (let-view ([(txs txn) (optional-box-mut-view txb)])
                                                     (when (> txn 0)
                                                       (let-view #:mut ([tx (slice-at txs 0)])
                                                         (with-view ([ow tm -> owner] [pars p -> parameters])
                                                           (with-view ([pvs pars -> values])
                                                             (with-view #:mut ([ptb p -> point])
                                                               (let-view ([(pts ptn) (optional-box-mut-view ptb)]
                                                                          [(pxs pxn) (boxed-slice-view pvs)])
                                                                 (when (> ptn 0)
                                                                   (let-view #:mut ([pt (slice-at pts 0)])
                                                                     (let-view ([cells (rt-vals-as-cells-view pxs pxn)])
                                                                       (set! fast-rc (sql-point-tx! pt tx ow cells pxn fast-hit fast-rid rt-val-publish!)))))))))))))
                                                 (when cow (set! fast-perr (sqlite_io_take_page_err)))
                                                 (when (or (!= fast-perr 0) (>= fast-rc 0)) (set! fast-done #t))]))))))))]))))])))))))
        (when fast-done
          (set-field! p status-vm-step (+ (field p status-vm-step) 1))
          (set-field! p status-run (+ (field p status-run) 1))
          (set-field! p last-step-rc RT_SQLITE_OK)
          (set-field! p stream-peak-rows 0)
          (when (!= fast-perr 0)
            (rt-stmt-cursor-close! p)
            (set-field! p point-hit #f)
            (let ([erc (rt-page-err-to-rc fast-perr)])
              (rt-stmt-set-db-err-bytes! dbh erc (rt-page-err-to-msg fast-perr))
              (return (rt-stmt-fail-step! p erc))))
          (set-field! p status-engine 0)
          (set-field! p cur-row 0)
          (when (!= fast-rc RT_SQLITE_OK)
            (rt-stmt-set-db-err-cstr! dbh fast-rc (sql-lib-errstr fast-rc))
            (when (= fast-rc RT_SQLITE_INTERRUPT)
              (rt-db-maybe-clear-interrupt! dbh (field p self-handle)))
            (return (rt-stmt-fail-step! p fast-rc)))
          (set-field! p point-hit fast-hit)
          (set-field! p point-rowid fast-rid)
          (set-field! p executed #t)
          (if fast-hit
              (begin
                (set-field! p stream-peak-rows 1)
                (set-field! p row-source RT_ROW_SRC_POINT)
                (rt-stmt-sync-point-vals! p)
                (return RT_SQLITE_ROW))
              (begin
                (set-field! p row-source RT_ROW_SRC_NONE)
                (rt-stmt-clear-cur-vals! p)
                (return RT_SQLITE_DONE))))))
    ;; 2) Fallback: CoW sync, catalog refresh, re-planning, or raced generation.
    (var [is-cow : bool #f])
    (var [db-ok : bool #f])
    (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
      (when (> xn 0)
        (let-view ([db (slice-at xs 0)])
          (let ([sdb-opt (rt-db-active-sdb db)])
            (let ([is-obj (match (rt-opt-sdb-clone sdb-opt)
                            [(SdbSome sh) (let-view ([s (shared-deref sh)]) (field s is-object))]
                            [(SdbNone) #t])])
              (when (and (not is-obj)
                         (= (with-view ([att db -> attached]) (vec-len att)) 0)
                         (with-view ([t1 db -> trace-v1]) (not (rt-trace-v1-present? t1)))
                         (with-view ([t2 db -> trace-v2]) (not (rt-trace-v2-present? t2)))
                         (with-view ([intr db -> interrupted]) (= (atomic-load intr #:order acquire) 0)))
                (set! db-ok #t)
                (set! is-cow (match (rt-opt-sdb-clone sdb-opt)
                               [(SdbSome sh) (let-view ([s (shared-deref sh)]) (field s is-cow))]
                               [(SdbNone) #f]))))))))
    (when (not db-ok) (return -1))
    (rt-stmt-clear-text-cache! p)
    (rt-stmt-reset-results! p)
    (when is-cow (ignore (sqlite_io_take_page_err)))
    (let ([pr (rt-stmt-try-point! p)])
      (when (= pr 0) (return -1))
      (set-field! p status-vm-step (+ (field p status-vm-step) 1))
      (set-field! p status-run (+ (field p status-run) 1))
      (set-field! p last-step-rc RT_SQLITE_OK)
      (set-field! p stream-peak-rows 0)
      (when is-cow
        (let ([perr (sqlite_io_take_page_err)])
          (when (!= perr 0)
            (rt-stmt-cursor-close! p)
            (set-field! p point-hit #f)
            (let ([erc (rt-page-err-to-rc perr)])
              (rt-stmt-set-db-err-bytes! dbh erc (rt-page-err-to-msg perr))
              (return (rt-stmt-fail-step! p erc))))))
      (set-field! p status-engine 0)
      (set-field! p cur-row 0)
      (when (< pr 0)
        (let ([rc (rt-db-extended-errcode dbh)])
          (when (= rc RT_SQLITE_INTERRUPT)
            (rt-db-maybe-clear-interrupt! dbh (field p self-handle)))
          (return (rt-stmt-fail-step! p rc))))
      (set-field! p executed #t)
      (if (field p point-hit)
          (begin
            (when (< (field p stream-peak-rows) 1) (set-field! p stream-peak-rows 1))
            (set-field! p row-source RT_ROW_SRC_POINT)
            (rt-stmt-sync-point-vals! p)
            RT_SQLITE_ROW)
          (begin
            (set-field! p row-source RT_ROW_SRC_NONE)
            (rt-stmt-clear-cur-vals! p)
            RT_SQLITE_DONE)))))

;; Single-hop fast path for cached autocommit SELECT pipelines.
(define-fn (rt-stmt-try-cached-pipe! [p : (Mut RtStmt)]) -> i32
  (let ([dbh (field p db-handle)])
    (when (or (= dbh 0)
              (with-view ([lr p -> literal-row]) (not (box-empty? lr)))
              (with-view ([pt p -> point]) (not (box-empty? pt)))
              (> (field (field p volcano) bound-lo) 0)
              (with-view ([cp p -> cached-pipe]) (box-empty? cp)))
      (return -1))
    (var [n-from : i32 0])
    (var [n-items : i32 0])
    (var [sel-ok : bool #f])
    (with-view ([ab p -> ast])
      (let-view ([(as an) (optional-box-view ab)])
        (when (> an 0)
          (let-view ([st (slice-at as 0)])
            (when (= (field st kind) STMT_SELECT)
              (with-view ([sb st -> select])
                (let-view ([(ss sn) (optional-box-view sb)])
                  (when (> sn 0)
                    (let-view ([sel (slice-at ss 0)])
                      (with-view ([cs sel -> cores])
                        (let-view ([(cxs cn) (boxed-slice-view cs)])
                          (when (> cn 0)
                            (let-view ([c0 (slice-at cxs 0)])
                              (set! n-from (trunc i32 (with-view ([fr c0 -> from]) (boxed-slice-len fr))))
                              (set! n-items (trunc i32 (with-view ([its c0 -> items]) (boxed-slice-len its))))
                              (set! sel-ok #t))))))))))))))
    (when (not sel-ok) (return -1))
    (var [sdb-opt : OptSharedDb (SdbNone)])
    (var [cat-opt : OptCatalogSnap (CatNone)])
    (var [cached-gen : u64 0])
    (var [is-cow : bool #f])
    (var [db-ok : bool #f])
    (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
      (when (> xn 0)
        (let-view ([db (slice-at xs 0)])
          (when (and (with-view ([t db -> tx]) (box-empty? t))
                     (with-view ([pc db -> pinned-cat]) (not (rt-stmt-cat-some? pc)))
                     (with-view ([cc db -> cached-cat]) (rt-stmt-cat-some? cc))
                     (with-view ([tb db -> temp-db]) (box-empty? tb))
                     (= (with-view ([att db -> attached]) (vec-len att)) 0)
                     (with-view ([t1 db -> trace-v1]) (not (rt-trace-v1-present? t1)))
                     (with-view ([t2 db -> trace-v2]) (not (rt-trace-v2-present? t2)))
                     (with-view ([ph db -> progress-hook]) (not (rt-progress-present? ph)))
                     (= (with-view ([u db -> udfs]) (with-view ([us u -> entries]) (vec-len us))) 0)
                     (with-view ([cn db -> coll-names]) (with-view ([ns cn -> names]) (= (vec-len ns) 0)))
                     (with-view ([intr db -> interrupted]) (= (atomic-load intr #:order acquire) 0)))
            (with-view ([s db -> sdb] [ms db -> main-sdb])
              (match s
                [(SdbSome sh)
                 (let-view ([sdb (shared-deref sh)])
                   (when (not (field sdb is-object))
                     (set! db-ok #t)
                     (set! is-cow (field sdb is-cow))
                     (set! sdb-opt (SdbSome (shared-clone sh)))
                     (set! cat-opt (with-view ([cc db -> cached-cat]) (rt-opt-cat-clone cc)))
                     (set! cached-gen (field db cached-gen))))]
                [(SdbNone)
                 (match ms
                   [(SdbSome sh)
                    (let-view ([sdb (shared-deref sh)])
                      (when (not (field sdb is-object))
                        (set! db-ok #t)
                        (set! is-cow (field sdb is-cow))
                        (set! sdb-opt (SdbSome (shared-clone sh)))
                        (set! cat-opt (with-view ([cc db -> cached-cat]) (rt-opt-cat-clone cc)))
                        (set! cached-gen (field db cached-gen))))]
                   [(SdbNone) (void)])]))))))
    (when (not db-ok) (return -1))
    (when is-cow
      (ignore (sqlite_io_take_page_err))
      (rt-stmt-sync-active-cow! dbh)
      (when (!= (sqlite_io_take_page_err) 0) (return -1)))
    (var [pseq0 : u64 0]) (var [cseq0 : u64 0]) (var [cgen0 : u64 0]) (var [cow-r : bool #f])
    (rt-stmt-sdb-seq-state dbh pseq0 cseq0 cgen0 cow-r)
    (let ([pipe-ok (and (= cached-gen cgen0)
                        (with-view ([cpb p -> cached-pipe])
                          (let-view ([(cps cpn) (optional-box-view cpb)])
                            (and (> cpn 0)
                                 (let-view ([cp (slice-at cps 0)])
                                   (sql-pipeline-valid? cp cgen0 pseq0 n-from n-items))))))])
      (when (not pipe-ok) (return -1)))
    (rt-stmt-clear-text-cache! p)
    (rt-stmt-reset-results! p)
    (with-view #:mut ([rs p -> rs]) (rt-result-set-clear! rs))
    (rt-stmt-clear-db-err! dbh)
    (when is-cow (ignore (sqlite_io_take_page_err)))
    (let ([params-sh (rt-stmt-params-to-shared p)]
          [prev-coll (rt-active-coll-db-get)])
      (var [env : RtExecEnv
             (rt-exec-env-new dbh sdb-opt cat-opt
                              RT_TX_SRC_NONE params-sh)])
      (set-field! env exec-id (rt-alloc-scope-id))
      (rt-active-coll-db-set! dbh)
      (var [rc : i32 -1])
      (with-view ([ab p -> ast] [cpb p -> cached-pipe])
        (with-view #:mut ([out p -> rs])
          (let-view ([(as an) (optional-box-view ab)] [(cps cpn) (optional-box-view cpb)])
            (when (and (> an 0) (> cpn 0))
              (let-view ([st (slice-at as 0)] [cp (slice-at cps 0)])
                (with-view ([sb st -> select])
                  (let-view ([(ss sn) (optional-box-view sb)])
                    (when (> sn 0)
                      (let-view ([sel (slice-at ss 0)])
                        (with-view ([cs sel -> cores])
                          (let-view ([(cxs cn) (boxed-slice-view cs)])
                            (when (> cn 0)
                              (let-view ([c0 (slice-at cxs 0)])
                                (set! rc
                                  (handle
                                    (rt-exec-cached-pipe-plan! env cp c0 out)
                                    [(RtExecSubq sub-env subq esl sub-out)
                                     (let ([saved-esl (field sub-env early-stop-limit)])
                                       (set-field! sub-env early-stop-limit esl)
                                       (var [no-pipe : (OptionalBox SqlPipeline) (box-empty #:types (SqlPipeline))])
                                       (let ([src (rt-exec-select-stmt-with-cache! sub-env subq no-pipe sub-out)])
                                         (set-field! sub-env early-stop-limit saved-esl)
                                         src))])))))))))))))))
      (rt-active-coll-db-set! prev-coll)
      (when is-cow (rt-stmt-sync-active-cow! dbh))
      (var [pseq1 : u64 0]) (var [cseq1 : u64 0]) (var [cgen1 : u64 0]) (var [cow-r1 : bool #f])
      (rt-stmt-sdb-seq-state dbh pseq1 cseq1 cgen1 cow-r1)
      (let ([valid (and (= pseq1 pseq0) (= cseq1 cseq0) (= cgen1 cgen0) (not cow-r1))])
        (when (or (< rc 0) (not valid))
          (with-view #:mut ([out p -> rs]) (rt-result-set-clear! out))
          (return -1)))
      (when (and (= rc RT_SQLITE_OK) is-cow)
        (let ([perr (sqlite_io_take_page_err)])
          (when (!= perr 0)
            (set! rc (rt-page-err-to-rc perr))
            (rt-exec-set-error! env rc (rt-page-err-to-msg perr))
            (with-view #:mut ([out p -> rs]) (with-view #:mut ([r out -> rows]) (sql-results-drop! r))))))
      (set-field! p status-vm-step (+ (field p status-vm-step) 1))
      (set-field! p status-run (+ (field p status-run) 1))
      (set-field! p last-step-rc RT_SQLITE_OK)
      (set-field! p stream-peak-rows 0)
      (set-field! p status-engine 0)
      (set-field! p cur-row 0)
      (when (!= rc RT_SQLITE_OK)
        (with-view ([em env -> errmsg])
          (if (> (bytes-len em) 0)
              (rt-stmt-set-db-err-bytes! dbh rc em)
              (rt-stmt-set-db-err-bytes! dbh rc (bytes-lit "query execution error"))))
        (with-view #:mut ([out p -> rs]) (rt-result-set-clear! out))
        (when (= rc RT_SQLITE_INTERRUPT)
          (rt-db-maybe-clear-interrupt! dbh (field p self-handle)))
        (return (rt-stmt-fail-step! p rc)))
      (set-field! p executed #t)
      (let ([nr (rt-stmt-nrows p)])
        (if (> nr 0)
            (begin
              (set-field! p stream-peak-rows nr)
              (set-field! p row-source RT_ROW_SRC_RS)
              RT_SQLITE_ROW)
            (begin
              (set-field! p row-source RT_ROW_SRC_NONE)
              RT_SQLITE_DONE))))))

;; Single-hop fast path for clean single-DB `STMT_SELECT`.
(define-fn (rt-stmt-try-fast-select! [p : (Mut RtStmt)] [scan-budget : u64] [has-budget : bool]) -> i32
  (let ([dbh (field p db-handle)])
    (when (or (= dbh 0)
              (with-view ([lr p -> literal-row]) (not (box-empty? lr))))
      (return -1))
    (var [sel-ok : bool #f])
    (var [single-read : bool #f])
    (var [can-cache-pipe : bool #f])
    (var [n-from : u64 0])
    (with-view ([ab p -> ast])
      (let-view ([(as an) (optional-box-view ab)])
        (when (> an 0)
          (let-view ([st (slice-at as 0)])
            (when (= (field st kind) STMT_SELECT)
              (with-view ([sb st -> select])
                (let-view ([(ss sn) (optional-box-view sb)])
                  (when (> sn 0)
                    (let-view ([sel (slice-at ss 0)])
                      (with-view ([cs sel -> cores])
                        (let-view ([(cxs cn) (boxed-slice-view cs)])
                          (when (> cn 0)
                            (set! sel-ok #t)
                            (set! single-read (field (field sel facts) single-read))
                            (set! can-cache-pipe
                              (and (= (with-view ([ct sel -> ctes]) (boxed-slice-len ct)) 0)
                                   (= cn 1)
                                   (with-view ([lb sel -> limit-expr]) (box-empty? lb))
                                   (with-view ([ob sel -> offset-expr]) (box-empty? ob))
                                   (= (with-view ([ord sel -> order-by]) (boxed-slice-len ord)) 0)))
                            (let-view ([c0 (slice-at cxs 0)])
                              (with-view ([fr c0 -> from])
                                (set! n-from (boxed-slice-len fr))))))))))))))))
    (when (not sel-ok) (return -1))
    (var [has-tx : bool #f])
    (var [is-cow : bool #f])
    (var [db-ok : bool #f])
    (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
      (when (> xn 0)
        (let-view ([db (slice-at xs 0)])
          (when (and (with-view ([tb db -> temp-db]) (box-empty? tb))
                     (= (with-view ([att db -> attached]) (vec-len att)) 0)
                     (with-view ([t1 db -> trace-v1]) (not (rt-trace-v1-present? t1)))
                     (with-view ([t2 db -> trace-v2]) (not (rt-trace-v2-present? t2)))
                     (with-view ([ph db -> progress-hook]) (not (rt-progress-present? ph)))
                     (= (with-view ([u db -> udfs]) (with-view ([us u -> entries]) (vec-len us))) 0)
                     (with-view ([cn db -> coll-names]) (with-view ([ns cn -> names]) (= (vec-len ns) 0)))
                     (with-view ([intr db -> interrupted]) (= (atomic-load intr #:order acquire) 0)))
            (with-view ([sdb-slot db -> sdb] [msdb-slot db -> main-sdb])
              (match sdb-slot
                [(SdbSome sh)
                 (let-view ([s (shared-deref sh)])
                   (when (not (field s is-object))
                     (set! db-ok #t)
                     (set! has-tx (with-view ([t db -> tx]) (not (box-empty? t))))
                     (set! is-cow (field s is-cow))))]
                [(SdbNone)
                 (match msdb-slot
                   [(SdbSome sh)
                    (let-view ([s (shared-deref sh)])
                      (when (not (field s is-object))
                        (set! db-ok #t)
                        (set! has-tx (with-view ([t db -> tx]) (not (box-empty? t))))
                        (set! is-cow (field s is-cow))))]
                   [(SdbNone) (void)])]))))))
    (when (not db-ok) (return -1))
    (rt-stmt-clear-text-cache! p)
    (rt-stmt-reset-results! p)
    (when is-cow (ignore (sqlite_io_take_page_err)))
    ;; 1) Point lookup or Volcano streaming
    (when (not (field p ungrouped-agg))
      (let ([pr (rt-stmt-try-point! p)])
        (when (!= pr 0)
          (set-field! p status-vm-step (+ (field p status-vm-step) 1))
          (set-field! p status-run (+ (field p status-run) 1))
          (set-field! p last-step-rc RT_SQLITE_OK)
          (set-field! p stream-peak-rows 0)
          (when is-cow
            (let ([perr (sqlite_io_take_page_err)])
              (when (!= perr 0)
                (rt-stmt-cursor-close! p)
                (set-field! p point-hit #f)
                (let ([erc (rt-page-err-to-rc perr)])
                  (rt-stmt-set-db-err-bytes! dbh erc (rt-page-err-to-msg perr))
                  (return (rt-stmt-fail-step! p erc))))))
          (set-field! p status-engine 0)
          (set-field! p cur-row 0)
          (when (< pr 0)
            (let ([rc (rt-db-extended-errcode dbh)])
              (when (= rc RT_SQLITE_INTERRUPT)
                (rt-db-maybe-clear-interrupt! dbh (field p self-handle)))
              (return (rt-stmt-fail-step! p rc))))
          (set-field! p executed #t)
          (if (field p point-hit)
              (begin
                (when (< (field p stream-peak-rows) 1) (set-field! p stream-peak-rows 1))
                (set-field! p row-source RT_ROW_SRC_POINT)
                (rt-stmt-sync-point-vals! p)
                (return RT_SQLITE_ROW))
              (begin
                (set-field! p row-source RT_ROW_SRC_NONE)
                (rt-stmt-clear-cur-vals! p)
                (return RT_SQLITE_DONE)))))
      (let ([stream-rc (rt-volcano-try-open-select! p)])
        (when (< stream-rc 0)
          (set-field! p status-vm-step (+ (field p status-vm-step) 1))
          (set-field! p status-run (+ (field p status-run) 1))
          (set-field! p last-step-rc RT_SQLITE_OK)
          (set-field! p stream-peak-rows 0)
          (ignore (sqlite_io_take_page_err))
          (return (rt-stmt-fail-step! p (rt-db-extended-errcode dbh))))
        (when is-cow
          (let ([perr (sqlite_io_take_page_err)])
            (when (!= perr 0)
              (set-field! p status-vm-step (+ (field p status-vm-step) 1))
              (set-field! p status-run (+ (field p status-run) 1))
              (set-field! p last-step-rc RT_SQLITE_OK)
              (set-field! p stream-peak-rows 0)
              (rt-stmt-cursor-close! p)
              (with-view #:mut ([rs p -> rs]) (with-view #:mut ([r rs -> rows]) (sql-results-drop! r)))
              (let ([erc (rt-page-err-to-rc perr)])
                (rt-stmt-set-db-err-bytes! dbh erc (rt-page-err-to-msg perr))
                (return (rt-stmt-fail-step! p erc))))))
        (when (= stream-rc 1)
          (set-field! p status-vm-step (+ (field p status-vm-step) 1))
          (set-field! p status-run (+ (field p status-run) 1))
          (set-field! p last-step-rc RT_SQLITE_OK)
          (set-field! p stream-peak-rows 0)
          (set-field! p status-engine 2)
          (set-field! p executed #t)
          (set-field! p cur-row 0)
          (set-field! p row-source RT_ROW_SRC_NONE)
          (return (rt-stmt-step-stream! p scan-budget has-budget)))))
    ;; 2) Direct materialized SELECT (explicit tx or wait-free optimistic autocommit)
    (var [sdb-opt : OptSharedDb (SdbNone)])
    (var [cat-opt : OptCatalogSnap (CatNone)])
    (var [pseq0 : u64 0]) (var [cseq0 : u64 0]) (var [gen0 : u64 0])
    (var [need-opt-val : bool #f])
    (var [do-cache-pipe : bool #f])
    (if has-tx
        (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
          (when (> xn 0)
            (let-view #:mut ([db (slice-at xs 0)])
              (set! sdb-opt (rt-db-active-sdb db))
              (set! cat-opt (CatSome (rt-db-get-catalog! db))))))
        (begin
          (when is-cow
            (rt-stmt-sync-active-cow! dbh)
            (when (!= (sqlite_io_take_page_err) 0) (return -1)))
          (var [cgen : u64 0]) (var [cow-r : bool #f])
          (rt-stmt-sdb-seq-state dbh pseq0 cseq0 cgen cow-r)
          (var [is-view : bool #f])
          (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
            (when (> xn 0)
              (let-view #:mut ([db (slice-at xs 0)])
                (set! sdb-opt (rt-db-active-sdb db))
                (let ([csh (rt-db-get-catalog! db)])
                  (set! gen0 (field db cached-gen))
                  (when (and single-read (= n-from 1))
                    (with-view ([ab p -> ast])
                      (let-view ([(as an) (optional-box-view ab)])
                        (when (> an 0)
                          (let-view ([st (slice-at as 0)])
                            (with-view ([sb st -> select])
                              (let-view ([(ss sn) (optional-box-view sb)])
                                (when (> sn 0)
                                  (let-view ([sel (slice-at ss 0)])
                                    (with-view ([cs sel -> cores])
                                      (let-view ([(cxs cn) (boxed-slice-view cs)])
                                        (when (> cn 0)
                                          (let-view ([c0 (slice-at cxs 0)])
                                            (with-view ([fr c0 -> from])
                                              (let-view ([(fs fn) (boxed-slice-view fr)])
                                                (when (= fn 1)
                                                  (let-view ([f0 (slice-at fs 0)])
                                                    (with-view ([tn f0 -> table-name])
                                                      (when (not (cstring-null? tn))
                                                        (let-view ([cat (shared-deref csh)] [(ts tlen) (cstring-view tn)])
                                                          (when (>= (rt-catalog-find-view-slot cat ts tlen) 0)
                                                            (set! is-view #t))))))))))))))))))))))
                  (set! cat-opt (CatSome csh))))))
          (when (or (!= (bitand pseq0 1) 0) (!= cgen gen0) cow-r) (return -1))
          (set! need-opt-val (not (and single-read (not is-view))))
          (set! do-cache-pipe can-cache-pipe)))
    (with-view #:mut ([out p -> rs]) (rt-result-set-clear! out))
    (rt-stmt-clear-db-err! dbh)
    (let ([params-sh (rt-stmt-params-to-shared p)]
          [prev-coll (rt-active-coll-db-get)])
      (var [env : RtExecEnv
             (rt-exec-env-new dbh sdb-opt cat-opt
                              (if has-tx RT_TX_SRC_MAIN RT_TX_SRC_NONE) params-sh)])
      (set-field! env exec-id (rt-alloc-scope-id))
      (set-field! env allow-hoist #t)
      (set-field! env allow-scalar-index (or has-tx need-opt-val))
      (var [cp-slot : (OptionalBox SqlPipeline)
             (if do-cache-pipe
                 (replace-field! p cached-pipe (box-empty #:types (SqlPipeline)))
                 (box-empty #:types (SqlPipeline)))])
      (when do-cache-pipe
        (with-view ([ab p -> ast])
          (let-view ([(as an) (optional-box-view ab)])
            (when (> an 0)
              (let-view ([st (slice-at as 0)])
                (with-view ([sb st -> select])
                  (let-view ([(ss sn) (optional-box-view sb)])
                    (when (> sn 0)
                      (let-view ([sel (slice-at ss 0)])
                        (with-view ([cs sel -> cores])
                          (let-view ([(cxs cn) (boxed-slice-view cs)])
                            (when (> cn 0)
                              (let-view ([c0 (slice-at cxs 0)])
                                (set-field! env stmt-cache-root-id (rt-ref-id c0))
                                (set-field! env stmt-cache-seq pseq0))))))))))))))
      (rt-active-coll-db-set! dbh)
      (var [rc : i32 RT_SQLITE_OK])
      (with-view ([ab p -> ast])
        (with-view #:mut ([out p -> rs])
          (let-view ([(as an) (optional-box-view ab)])
            (when (> an 0)
              (let-view ([st (slice-at as 0)])
                (with-view ([sb st -> select])
                  (let-view ([(ss sn) (optional-box-view sb)])
                    (when (> sn 0)
                      (let-view ([sel (slice-at ss 0)])
                        (set! rc (rt-exec-select-stmt-with-cache! env sel cp-slot out)))))))))))
      (rt-active-coll-db-set! prev-coll)
      (when do-cache-pipe (set-field! p cached-pipe cp-slot))
      (when (not has-tx)
        (var [raced : bool #f])
        (if (or need-opt-val (field env index-row-lookup))
            (begin
              (when is-cow (rt-stmt-sync-active-cow! dbh))
              (var [pseq1 : u64 0]) (var [cseq1 : u64 0]) (var [cgen1 : u64 0]) (var [cow-r1 : bool #f])
              (rt-stmt-sdb-seq-state dbh pseq1 cseq1 cgen1 cow-r1)
              (set! raced (or (!= pseq1 pseq0) (!= cseq1 cseq0) (!= cgen1 gen0)
                              (!= (bitand pseq0 1) 0) cow-r1)))
            (begin
              (var [pseq1 : u64 0]) (var [cseq1 : u64 0]) (var [cgen1 : u64 0]) (var [cow-r1 : bool #f])
              (rt-stmt-sdb-seq-state dbh pseq1 cseq1 cgen1 cow-r1)
              (set! raced (or (!= cgen1 gen0) cow-r1))))
        (when raced
          (with-view #:mut ([out p -> rs]) (rt-result-set-clear! out))
          (return -1)))
      (when (and (= rc RT_SQLITE_OK) is-cow)
        (let ([perr (sqlite_io_take_page_err)])
          (when (!= perr 0)
            (set! rc (rt-page-err-to-rc perr))
            (rt-exec-set-error! env rc (rt-page-err-to-msg perr))
            (with-view #:mut ([out p -> rs]) (with-view #:mut ([r out -> rows]) (sql-results-drop! r))))))
      (set-field! p status-vm-step (+ (field p status-vm-step) 1))
      (set-field! p status-run (+ (field p status-run) 1))
      (set-field! p last-step-rc RT_SQLITE_OK)
      (set-field! p stream-peak-rows 0)
      (set-field! p status-engine 0)
      (set-field! p cur-row 0)
      (when (!= rc RT_SQLITE_OK)
        (with-view ([em env -> errmsg])
          (if (> (bytes-len em) 0)
              (rt-stmt-set-db-err-bytes! dbh rc em)
              (rt-stmt-set-db-err-bytes! dbh rc (bytes-lit "query execution error"))))
        (with-view #:mut ([out p -> rs]) (rt-result-set-clear! out))
        (when (= rc RT_SQLITE_INTERRUPT)
          (rt-db-maybe-clear-interrupt! dbh (field p self-handle)))
        (return (rt-stmt-fail-step! p rc)))
      (set-field! p executed #t)
      (let ([nr (rt-stmt-nrows p)])
        (if (> nr 0)
            (begin
              (set-field! p stream-peak-rows nr)
              (set-field! p row-source RT_ROW_SRC_RS)
              RT_SQLITE_ROW)
            (begin
              (set-field! p row-source RT_ROW_SRC_NONE)
              RT_SQLITE_DONE))))))

(define-fn (rt-stmt-pull! [p : (Mut RtStmt)] [scan-budget : u64] [has-budget : bool]) -> i32
  (let ([dbh (field p db-handle)]
        [sh (field p self-handle)]
        [has-ast (with-view ([ab p -> ast]) (not (box-empty? ab)))]
        [has-lit (with-view ([lr p -> literal-row]) (not (box-empty? lr)))])
    (when (or (= dbh 0) (and (not has-ast) (not has-lit))) (return RT_SQLITE_MISUSE))
    ;; Subsequent pulls after first execution
    (when (field p executed)
      (rt-stmt-clear-text-cache! p)
      (set-field! p status-vm-step (+ (field p status-vm-step) 1))
      (when (rt-stmt-db-interrupted? dbh)
        (rt-stmt-cursor-close! p)
        (when (not has-lit)
          (with-view #:mut ([rs p -> rs]) (with-view #:mut ([r rs -> rows]) (sql-results-drop! r)))
          (set-field! p point-hit #f))
        (set-field! p cur-row (rt-stmt-nrows p))
        (rt-stmt-set-db-err-bytes! dbh RT_SQLITE_INTERRUPT (bytes-lit "interrupted"))
        (rt-db-maybe-clear-interrupt! dbh sh)
        (return (rt-stmt-fail-step! p RT_SQLITE_INTERRUPT)))
      (when (field (field p volcano) active)
        (return (rt-stmt-step-stream! p scan-budget has-budget)))
      (when (!= (field p row-source) RT_ROW_SRC_NONE)
        (set-field! p cur-row (+ (field p cur-row) 1)))
      (let ([nr (rt-stmt-nrows p)])
        (if (< (field p cur-row) nr)
            (begin
              (let ([src (cond
                           [has-lit RT_ROW_SRC_LITERAL]
                           [(with-view ([pt p -> point]) (not (box-empty? pt))) RT_ROW_SRC_POINT]
                           [else RT_ROW_SRC_RS])])
                (set-field! p row-source src)
                (if (= src RT_ROW_SRC_POINT)
                    (rt-stmt-sync-point-vals! p)
                    (rt-stmt-clear-cur-vals! p)))
              (return RT_SQLITE_ROW))
            (begin
              (set-field! p row-source RT_ROW_SRC_NONE)
              (rt-stmt-clear-cur-vals! p)
              (return RT_SQLITE_DONE)))))
    ;; First-execution fast paths
    (when has-lit
      (let ([lit-clean
             (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
               (and (> xn 0)
                    (let-view #:mut ([db (slice-at xs 0)])
                      (and (with-view ([t1 db -> trace-v1]) (not (rt-trace-v1-present? t1)))
                           (with-view ([t2 db -> trace-v2]) (not (rt-trace-v2-present? t2)))
                           (with-view ([ph db -> progress-hook]) (not (rt-progress-present? ph)))
                           (with-view ([intr db -> interrupted]) (= (atomic-load intr #:order acquire) 0))
                           (begin (rt-db-clear-error! db) #t)))))])
        (when lit-clean
          (rt-stmt-clear-text-cache! p)
          (set-field! p status-vm-step (+ (field p status-vm-step) 1))
          (set-field! p status-run (+ (field p status-run) 1))
          (set-field! p last-step-rc RT_SQLITE_OK)
          (set-field! p executed #t)
          (set-field! p row-source RT_ROW_SRC_LITERAL)
          (set-field! p cur-row 0)
          (set-field! p stream-peak-rows 1)
          (return RT_SQLITE_ROW))))
    (when (with-view ([wp p -> write-plan]) (not (box-empty? wp)))
      (let ([frc (rt-stmt-try-prepared-dml! p)])
        (when (>= frc 0) (return frc))))
    (when (with-view ([pt p -> point]) (not (box-empty? pt)))
      (let ([prc (rt-stmt-try-prepared-point! p)])
        (when (>= prc 0) (return prc))))
    (when (with-view ([cp p -> cached-pipe]) (not (box-empty? cp)))
      (let ([crc (rt-stmt-try-cached-pipe! p)])
        (when (>= crc 0) (return crc))))
    (var [kind : i32 -1])
    (var [pname : CString (cstring-null)])
    (with-view ([ab p -> ast])
      (let-view ([(as an) (optional-box-view ab)])
        (when (> an 0)
          (let-view ([st (slice-at as 0)])
            (set! kind (field st kind))
            (set! pname (cstring-clone (field st pragma-name)))))))
    (when (= kind STMT_SELECT)
      (let ([src (rt-stmt-try-fast-select! p scan-budget has-budget)])
        (when (>= src 0) (return src))))
    ;; General state machine (`sql-stmt-pull!`)
    (let ([has-tx (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
                    (and (> xn 0) (let-view ([db (slice-at xs 0)]) (with-view ([t db -> tx]) (not (box-empty? t))))))]
          [ung (field p ungrouped-agg)]
          [was-exec (field p executed)]
          [eb (bytes-empty)])
      (let-view ([(pns pnn) (rt-stmt-opt-cstr-view (not (cstring-null? pname)) pname eb)])
        (handle
          (sql-stmt-pull! kind has-lit was-exec has-tx ung pns pnn scan-budget has-budget)
          [(PullOp op ai au ab)
           (cond
             [(= op 0)
              (rt-stmt-clear-text-cache! p)
              (set-field! p status-vm-step (+ (field p status-vm-step) 1))
              (rt-stmt-reset-results! p)
              (set-field! p last-step-rc RT_SQLITE_OK)
              (set-field! p status-run (+ (field p status-run) 1))
              (set-field! p stream-peak-rows 0)
              (let ([sql-p (if (with-view ([lr p -> literal-row]) (not (box-empty? lr)))
                               (with-view ([lr p -> literal-row])
                                 (let-view ([(ls ln) (optional-box-view lr)])
                                   (if (> ln 0) (let-view ([lit (slice-at ls 0)]) (with-view ([rs lit -> raw-sql]) (rt-cstring-ptr rs))) (rt-null-ptr))))
                               (with-view ([ab2 p -> ast])
                                 (let-view ([(as2 an2) (optional-box-view ab2)])
                                   (if (> an2 0) (let-view ([st2 (slice-at as2 0)]) (with-view ([rs st2 -> raw-sql]) (rt-cstring-ptr rs))) (rt-null-ptr)))))])
                (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
                  (when (> xn 0)
                    (let-view #:mut ([db (slice-at xs 0)])
                      (with-view ([t1 db -> trace-v1])
                        (when (rt-trace-v1-present? t1) (rt-trace-v1-call! t1 sql-p)))
                      (with-view ([t2 db -> trace-v2])
                        (when (rt-trace-v2-present? t2)
                          (ignore (rt-trace-v2-call! t2 RT_SQLITE_TRACE_STMT (rt-handle-to-ptr sh) sql-p))))))))
              (let ([interrupted
                     (or (rt-stmt-db-interrupted? dbh)
                         (and has-lit
                              (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
                                (and (> xn 0) (let-view #:mut ([db (slice-at xs 0)]) (rt-db-progress-cancelled! db))))))])
                (if interrupted 1 0))]
             [(= op 1)
              (rt-stmt-set-db-err-bytes! dbh RT_SQLITE_INTERRUPT (bytes-lit "interrupted"))
              (set-field! p cur-row (rt-stmt-nrows p))
              (rt-db-maybe-clear-interrupt! dbh sh)
              (rt-stmt-fail-step! p RT_SQLITE_INTERRUPT)]
             [(= op 2)
              (rt-stmt-clear-db-err! dbh)
              (set-field! p executed #t)
              (set-field! p row-source RT_ROW_SRC_LITERAL)
              (set-field! p cur-row 0)
              (set-field! p stream-peak-rows 1)
              RT_SQLITE_ROW]
             [(= op 3)
              (ignore (sqlite_io_take_page_err))
              (var [syrc : i32 RT_SQLITE_OK])
              (when ab
                (var [sdbs : (Vec (Shared RtSharedDb)) (vec-new #:types ((Shared RtSharedDb)))])
                (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
                  (when (> xn 0)
                    (let-view ([db (slice-at xs 0)])
                      (match (rt-db-active-sdb db)
                        [(SdbSome sh2) (vec-push! sdbs sh2)]
                        [(SdbNone) (void)])
                      (with-view ([att db -> attached])
                        (let-view ([(as an) (vec-slice att)])
                          (for-index ([i an])
                            (let-view ([adb (slice-at as i)])
                              (vec-push! sdbs (shared-clone (field adb sdb))))))))))
                (let-view ([(ss sn) (vec-slice sdbs)])
                  (for-index ([i sn])
                    (let-view ([ssh (slice-at ss i)])
                      (let-view ([sdb (shared-deref ssh)])
                        (when (field sdb is-object)
                          (let ([arc (rt-sdb-sync-object-if-stale! sdb)])
                            (when (and (= syrc RT_SQLITE_OK) (!= arc RT_SQLITE_OK))
                              (set! syrc arc))))))))
                (when (!= syrc RT_SQLITE_OK)
                  (rt-stmt-set-db-err-cstr! dbh syrc (sql-lib-errstr syrc))
                  (set! syrc (rt-stmt-fail-step! p syrc))))
              syrc]
             [(= op 4) (rt-stmt-try-point! p)]
             [(= op 5) (rt-volcano-try-open-select! p)]
             [(= op 12)
              (ignore (sqlite_io_take_page_err))
              (rt-stmt-fail-step! p (rt-db-extended-errcode dbh))]
             [(= op 6)
              (let ([perr (sqlite_io_take_page_err)])
                (if (!= perr 0)
                    (begin
                      (rt-stmt-cursor-close! p)
                      (with-view #:mut ([rs p -> rs]) (with-view #:mut ([r rs -> rows]) (sql-results-drop! r)))
                      (set-field! p point-hit #f)
                      (let ([erc (rt-page-err-to-rc perr)])
                        (rt-stmt-set-db-err-bytes! dbh erc (rt-page-err-to-msg perr))
                        (rt-stmt-fail-step! p erc)))
                    RT_SQLITE_OK))]
             [(= op 7)
              (set-field! p status-engine 2)
              (set-field! p executed #t)
              (set-field! p cur-row 0)
              (set-field! p row-source RT_ROW_SRC_NONE)
              (rt-stmt-step-stream! p au ab)]
             [(= op 8)
              (set-field! p status-engine 0)
              (var [erc : i32 (if (!= ai 0)
                                  (if (> ai 0) RT_SQLITE_OK (rt-db-extended-errcode dbh))
                                  (rt-execute-stmt-ex! p))])
              (let ([perr (if (!= ai 0) 0 (sqlite_io_take_page_err))])
                (when (and (= erc RT_SQLITE_OK) (!= perr 0))
                  (set! erc (rt-page-err-to-rc perr))
                  (rt-stmt-set-db-err-bytes! dbh erc (rt-page-err-to-msg perr))
                  (with-view #:mut ([rs p -> rs]) (with-view #:mut ([r rs -> rows]) (sql-results-drop! r)))))
              (set-field! p cur-row 0)
              (if (!= erc RT_SQLITE_OK)
                  (begin
                    (when (= erc RT_SQLITE_INTERRUPT) (rt-db-maybe-clear-interrupt! dbh sh))
                    (rt-stmt-fail-step! p erc))
                  (begin
                    (set-field! p executed #t)
                    (set-field! p row-source RT_ROW_SRC_NONE)
                    (let ([nr (rt-stmt-nrows p)])
                      (when (> nr (field p stream-peak-rows)) (set-field! p stream-peak-rows nr)))
                    RT_SQLITE_OK))]
             [(= op 9)
              (rt-stmt-clear-text-cache! p)
              (set-field! p status-vm-step (+ (field p status-vm-step) 1))
              (if (rt-stmt-db-interrupted? dbh)
                  (begin
                    (rt-stmt-cursor-close! p)
                    (when (not has-lit)
                      (with-view #:mut ([rs p -> rs]) (with-view #:mut ([r rs -> rows]) (sql-results-drop! r)))
                      (set-field! p point-hit #f))
                    (set-field! p cur-row (rt-stmt-nrows p))
                    (rt-stmt-set-db-err-bytes! dbh RT_SQLITE_INTERRUPT (bytes-lit "interrupted"))
                    (rt-db-maybe-clear-interrupt! dbh sh)
                    (- 0 (rt-stmt-fail-step! p RT_SQLITE_INTERRUPT)))
                  (if (field (field p volcano) active) 1 0))]
             [(= op 10) (rt-stmt-step-stream! p au ab)]
             [(= op 11)
              (when (and ab (!= (field p row-source) RT_ROW_SRC_NONE))
                (set-field! p cur-row (+ (field p cur-row) 1)))
              (let ([nr (rt-stmt-nrows p)])
                (if (< (field p cur-row) nr)
                    (begin
                      (let ([src (cond
                                   [has-lit RT_ROW_SRC_LITERAL]
                                   [(with-view ([pt p -> point]) (not (box-empty? pt))) RT_ROW_SRC_POINT]
                                   [else RT_ROW_SRC_RS])])
                        (set-field! p row-source src)
                        (if (= src RT_ROW_SRC_POINT)
                            (rt-stmt-sync-point-vals! p)
                            (rt-stmt-clear-cur-vals! p)))
                      RT_SQLITE_ROW)
                    (begin
                      (set-field! p row-source RT_ROW_SRC_NONE)
                      (rt-stmt-clear-cur-vals! p)
                      RT_SQLITE_DONE)))]
             [else RT_SQLITE_ERROR])])))))

(define-fn (rt-stmt-volcano-step-err-cold! [p : (Mut RtStmt)] [sh : u64] [rc : i32]) -> i32
  #:inline never
  (set-field! p row-source RT_ROW_SRC_NONE)
  (rt-stmt-clear-cur-vals! p)
  (when (= rc RT_SQLITE_INTERRUPT)
    (let ([dbh (field p db-handle)])
      (rt-stmt-cursor-close! p)
      (with-view #:mut ([rs p -> rs]) (with-view #:mut ([r rs -> rows]) (sql-results-drop! r)))
      (set-field! p point-hit #f)
      (set-field! p cur-row (rt-stmt-nrows p))
      (rt-stmt-set-db-err-bytes! dbh RT_SQLITE_INTERRUPT (bytes-lit "interrupted"))
      (rt-db-maybe-clear-interrupt! dbh sh)))
  (rt-stmt-fail-step! p rc))

(define-fn (rt-stmt-step-ex! [sh : u64] [budget : u64] [bounded : bool]) -> i32
  (when (= sh 0) (return RT_SQLITE_MISUSE))
  (let-view ([(ps pn) (rt-handle-mut-view #:types (RtStmt) sh)])
    (if (= pn 0)
        RT_SQLITE_MISUSE
        (let-view #:mut ([p (slice-at ps 0)])
          (when (field p stepping) (return RT_SQLITE_MISUSE))
          (set-field! p stepping #t)
          (when (and (not bounded) (field p executed) (field (field p volcano) active))
            (when (field p text-cache-dirty) (rt-stmt-clear-text-cache! p))
            (set-field! p status-vm-step (+ (field p status-vm-step) 1))
            (let ([rc (rt-volcano-plan-step-hot! p)])
              (set-field! p cur-row 0)
              (cond
                [(= rc RT_SQLITE_ROW)
                 (set-field! p row-source RT_ROW_SRC_VOLCANO)
                 (set-field! p stepping #f)
                 (return RT_SQLITE_ROW)]
                [(= rc RT_SQLITE_DONE)
                 (set-field! p row-source RT_ROW_SRC_NONE)
                 (set-field! p stepping #f)
                 (return RT_SQLITE_DONE)]
                [else
                 (let ([frc (rt-stmt-volcano-step-err-cold! p sh rc)])
                   (set-field! p stepping #f)
                   (return frc))])))
          (let ([rc (rt-stmt-pull! p budget bounded)])
            (set-field! p stepping #f)
            rc)))))

(define-fn (rt-sqlite3-step! [sh : u64]) -> i32
  #:inline always
  (rt-stmt-step-ex! sh 0 #f))

;; Worker cooperative yield & rich-column hooks (consumed directly by `sqlite/sql-worker.rkt`)
(define-fn (rt-stmt-pre-yield! [sh : u64] [steps : u32] [quantum : u32]) -> bool
  (when (= sh 0) (return #f))
  (let-view ([(ps pn) (rt-handle-mut-view #:types (RtStmt) sh)])
    (if (= pn 0)
        #f
        (let-view #:mut ([p (slice-at ps 0)])
          (if (and (field p executed)
                   (!= (field p row-source) RT_ROW_SRC_NONE)
                   (>= steps quantum)
                   (or (field (field p volcano) active)
                       (< (+ (field p cur-row) 1) (rt-stmt-nrows p))))
              (begin (set-field! p row-source RT_ROW_SRC_NONE) (rt-stmt-clear-cur-vals! p) #t)
              #f)))))

(define-fn (rt-stmt-resume-row! [sh : u64]) -> Unit
  (when (= sh 0) (return))
  (let-view ([(ps pn) (rt-handle-mut-view #:types (RtStmt) sh)])
    (when (> pn 0)
      (let-view #:mut ([p (slice-at ps 0)])
        (when (< (field p cur-row) (rt-stmt-nrows p))
          (let ([src (cond
                       [(with-view ([lr p -> literal-row]) (not (box-empty? lr))) RT_ROW_SRC_LITERAL]
                       [(with-view ([pt p -> point]) (not (box-empty? pt))) RT_ROW_SRC_POINT]
                       [(field (field p volcano) active) RT_ROW_SRC_VOLCANO]
                       [else RT_ROW_SRC_RS])])
            (set-field! p row-source src)
            (cond
              [(= src RT_ROW_SRC_VOLCANO) (rt-stmt-sync-volcano-vals! p)]
              [(= src RT_ROW_SRC_POINT) (rt-stmt-sync-point-vals! p)]
              [else (rt-stmt-clear-cur-vals! p)])))))))

;; ============================================================================
;; 6. Column Count, Origin Metadata & Value Accessors (`step.brk` & `statement.brk`)
;; ============================================================================

(define-fn (rt-stmt-ensure-col-meta! [p : (Mut RtStmt)]) -> Unit
  (when (or (field p col-meta-ready) (with-view ([ab p -> ast]) (box-empty? ab))) (return))
  (set-field! p col-meta-ready #t)
  (let ([dbh (field p db-handle)]
        [eb (bytes-empty)])
    (var [tms : (Vec OptTableMeta) (vec-new #:types (OptTableMeta))])
    (var [vs-sql : (Vec Bytes) (vec-new #:types (Bytes))])
    (var [vs-cols : (Vec (Vec CString)) (vec-new #:types ((Vec CString)))])
    (with-view ([ab p -> ast])
      (with-view #:mut ([cm p -> col-meta])
        (let-view ([(as an) (optional-box-view ab)])
          (when (> an 0)
            (let-view ([st (slice-at as 0)])
              (handle
                (sql-stmt-resolve-col-meta! st cm)
                [(MetaResolve sc nm want-v out-kind out-db)
                 (mut-set! out-kind 0)
                 (bytes-clear! out-db)
                 (if (or (= dbh 0) (cstring-null? nm))
                     0
                     (let-view ([(ss sn) (rt-stmt-opt-cstr-view (not (cstring-null? sc)) sc eb)]
                                [(ns nn) (cstring-view nm)])
                       (var [res : RtResolvedObj (rt-resolved-none 0)])
                       (var [dbn : Bytes (bytes-lit "main")])
                       (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
                         (when (> xn 0)
                           (let-view #:mut ([db (slice-at xs 0)])
                             (set! res (rt-db-resolve-object! db (not (cstring-null? sc)) ss sn ns nn want-v))
                             (cond
                               [(field res is-temp) (set! dbn (bytes-lit "temp"))]
                               [(>= (field res att-idx) 0)
                                (let ([au (zext u64 (field res att-idx))])
                                  (with-view ([att db -> attached])
                                    (let-view ([(as2 an2) (vec-slice att)])
                                      (when (< au an2)
                                        (let-view ([adb (slice-at as2 au)])
                                          (with-view ([al adb -> alias])
                                            (when (not (cstring-null? al))
                                              (let-view ([(als aln) (cstring-view al)])
                                                (set! dbn (bytes-from-slice als aln))))))))))]))))
                       (let ([k (field res kind)])
                         (cond
                           [(= k 1)
                            (mut-set! out-kind 1)
                            (let-view ([(ds dn) (bytes-slice dbn)]) (bytes-append-slice! out-db ds dn))
                            (let ([tok (+ (vec-len tms) 1)])
                              (vec-push! tms (with-view ([t res -> tm]) (rt-opt-tm-clone t)))
                              tok)]
                           [(= k 2)
                            (mut-set! out-kind 2)
                            (let-view ([(ds dn) (bytes-slice dbn)]) (bytes-append-slice! out-db ds dn))
                            (var [vsql : Bytes (bytes-empty)])
                            (var [vcols : (Vec CString) (vec-new #:types (CString))])
                            (with-view ([rcat res -> cat])
                              (let ([vslot (field res view-slot)])
                                (match rcat
                                  [(CatSome csh)
                                   (let-view ([cat (shared-deref csh)])
                                     (with-view ([vs cat -> views])
                                       (with-view ([vv vs -> entries])
                                         (let-view ([(vxs vn) (vec-slice vv)])
                                           (when (and (>= vslot 0) (< (zext u64 vslot) vn))
                                             (let-view ([vsh (slice-at vxs (zext u64 vslot))])
                                               (let-view ([vm (shared-deref vsh)])
                                                 (with-view ([bs vm -> body-sql] [vcs vm -> columns])
                                                   (let ([bl (rt-bytes-cstr-len bs)])
                                                     (let-view ([(s n) (bytes-slice bs)])
                                                       (let ([tk (min bl n)])
                                                         (when (> tk 0)
                                                           (let-view ([sub (sub-slice s 0 tk)])
                                                             (bytes-append-slice! vsql sub tk))))))
                                                   (let-view ([(cs cn) (vec-slice vcs)])
                                                     (for-index ([ci cn])
                                                       (let-view ([cnm (slice-at cs ci)])
                                                         (let ([cl (rt-bytes-cstr-len cnm)])
                                                            (let-view ([(cbs cbn) (bytes-slice cnm)])
                                                              (let ([ctk (min cl cbn)])
                                                                (let-view ([csub (sub-slice cbs 0 ctk)])
                                                                  (vec-push! vcols (cstring-copy csub ctk)))))))))))))))))]
                                  [(CatNone) (void)])))
                            (let ([tok (+ (vec-len vs-sql) 1)])
                              (vec-push! vs-sql vsql)
                              (vec-push! vs-cols vcols)
                              tok)]
                           [else 0]))))]
                [(MetaPushTableStar tok dbn out-m)
                 (when (> tok 0)
                   (let ([idx (- tok 1)])
                     (let-view ([(ts tn) (vec-slice tms)])
                       (when (< idx tn)
                         (let-view ([tmo (slice-at ts idx)])
                           (match tmo
                             [(TmSome tsh)
                              (let-view ([tm (shared-deref tsh)])
                                (with-view ([ow tm -> owner]) (sql-meta-push-table-star! ow dbn out-m)))]
                             [(TmNone) (void)]))))))]
                [(MetaLookupTableCol tok col dbn onm out-m)
                 (if (= tok 0)
                     #f
                     (let ([idx (- tok 1)])
                       (let-view ([(ts tn) (vec-slice tms)])
                         (and (< idx tn)
                              (let-view ([tmo (slice-at ts idx)])
                                (match tmo
                                  [(TmSome tsh)
                                   (let-view ([tm (shared-deref tsh)])
                                     (with-view ([ow tm -> owner]) (sql-meta-push-table-col! ow col dbn onm out-m)))]
                                  [(TmNone) #f]))))))]
                [(MetaExpandView tok out-sql out-cols)
                 (bytes-clear! out-sql)
                 (vec-clear! out-cols)
                 (when (> tok 0)
                   (let ([idx (- tok 1)])
                     (let-view ([(ss sn) (vec-slice vs-sql)] [(cs cn) (vec-slice vs-cols)])
                       (when (and (< idx sn) (< idx cn))
                         (let-view ([sb (slice-at ss idx)] [cv (slice-at cs idx)])
                           (let-view ([(bs bn) (bytes-slice sb)])
                             (when (> bn 0) (bytes-append-slice! out-sql bs bn)))
                           (let-view ([(cxs cxn) (vec-slice cv)])
                             (for-index ([ci cxn])
                               (let-view ([cnm (slice-at cxs ci)])
                                 (vec-push! out-cols (cstring-clone cnm))))))))))]))))))))

(define-fn (rt-est-table-cols! [dbh : u64] [schema : (Ref CString)] [tbl : (Ref CString)]
                               [depth : i32]) -> i32
  (when (or (= dbh 0) (cstring-null? tbl)) (return 0))
  (let ([eb (bytes-empty)])
    (var [res : RtResolvedObj (rt-resolved-none 0)])
    (let-view ([(ss sn) (rt-stmt-opt-cstr-view (not (cstring-null? schema)) schema eb)]
               [(ts tn) (cstring-view tbl)]
               [(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
      (when (> xn 0)
        (let-view #:mut ([db (slice-at xs 0)])
          (set! res (rt-db-resolve-table-or-view! db (not (cstring-null? schema)) ss sn ts tn)))))
    (let ([k (field res kind)])
      (cond
        [(= k 1)
         (with-view ([tmo res -> tm])
           (match tmo
             [(TmSome tsh) (let-view ([tm (shared-deref tsh)]) (with-view ([ow tm -> owner]) (field (field ow layout) ncols)))]
             [(TmNone) 0]))]
        [(= k 2)
         (var [vcols-len : i32 0])
         (var [vsql : Bytes (bytes-empty)])
         (with-view ([rcat res -> cat])
           (let ([vslot (field res view-slot)])
             (match rcat
               [(CatSome csh)
                (let-view ([cat (shared-deref csh)])
                  (with-view ([vs cat -> views])
                    (with-view ([vv vs -> entries])
                      (let-view ([(vxs vn) (vec-slice vv)])
                        (when (and (>= vslot 0) (< (zext u64 vslot) vn))
                          (let-view ([vsh (slice-at vxs (zext u64 vslot))])
                            (let-view ([vm (shared-deref vsh)])
                              (set! vcols-len (trunc i32 (with-view ([cs vm -> columns]) (vec-len cs))))
                              (with-view ([bs vm -> body-sql])
                                (let ([bl (rt-bytes-cstr-len bs)])
                                  (let-view ([(s n) (bytes-slice bs)])
                                    (let ([tk (min bl n)])
                                      (when (> tk 0)
                                        (let-view ([sub (sub-slice s 0 tk)])
                                          (bytes-append-slice! vsql sub tk))))))))))))))]
               [(CatNone) (void)])))
         (cond
           [(> vcols-len 0) vcols-len]
           [(and (> (bytes-len vsql) 0) (< depth 16))
            (var [vsel-opt : (OptionalBox SqlSelect) (box-empty #:types (SqlSelect))])
            (let-view ([(vs vn) (bytes-slice vsql)])
              (rt-parse-select-from-sql! dbh vs vn vsel-opt))
            (let-view ([(ss sn) (optional-box-view vsel-opt)])
              (if (> sn 0)
                  (let-view ([vsel (slice-at ss 0)])
                    (rt-estimate-select-ncols! dbh vsel (+ depth 1)))
                  0))]
           [else 0])]
        [else 0]))))

(define-fn (rt-estimate-select-ncols! [dbh : u64] [s : (Ref SqlSelect)] [depth : i32]) -> i32
  (when (> depth 32) (return 0))
  (let ([emp (vec-new #:types (SqlCte))])
    (let-view ([(es en) (vec-slice emp)])
      (handle
        (sql-estimate-select-ncols s es en depth)
        [(EstTableCols sc tb d) (rt-est-table-cols! dbh sc tb d)]))))

(define-fn (rt-sqlite3-column-count [sh : u64]) -> i32
  (when (= sh 0) (return 0))
  (let-view ([(ps pn) (rt-handle-mut-view #:types (RtStmt) sh)])
    (if (= pn 0)
        0
        (let-view #:mut ([p (slice-at ps 0)])
          (let ([nc (rt-stmt-ncols p)])
            (when (> nc 0) (return (trunc i32 nc))))
          (when (with-view ([ab p -> ast]) (box-empty? ab)) (return 0))
          (let ([dbh (field p db-handle)])
            (var [kind : i32 -1])
            (var [has-pname : bool #f])
            (with-view ([ab p -> ast])
              (let-view ([(as an) (optional-box-view ab)])
                (when (> an 0)
                  (let-view ([st (slice-at as 0)])
                    (set! kind (field st kind))
                    (set! has-pname (with-view ([pn2 st -> pragma-name]) (not (cstring-null? pn2))))))))
            (cond
              [(= kind STMT_SELECT)
               (with-view ([ab p -> ast])
                 (let-view ([(as an) (optional-box-view ab)])
                   (if (= an 0)
                       0
                       (let-view ([st (slice-at as 0)])
                         (with-view ([sb st -> select])
                           (let-view ([(ss sn) (optional-box-view sb)])
                             (if (= sn 0)
                                 0
                                 (let-view ([sel (slice-at ss 0)])
                                   (rt-estimate-select-ncols! dbh sel 0)))))))))]
              [(= kind STMT_EXPLAIN_QP) 4]
              [(= kind STMT_EXPLAIN) 8]
              [(= kind STMT_MERGE_BRANCH) 7]
              [(or (= kind STMT_INSERT) (= kind STMT_UPDATE) (= kind STMT_DELETE))
               (with-view ([ab p -> ast])
                 (let-view ([(as an) (optional-box-view ab)])
                   (if (= an 0)
                       0
                       (let-view ([st (slice-at as 0)])
                         (with-view ([ris st -> returning-items])
                           (let-view ([(rs rn) (boxed-slice-view ris)])
                             (if (= rn 0)
                                 0
                                 (begin
                                   (var [tmo : OptTableMeta (TmNone)])
                                   (when (and (!= dbh 0) (with-view ([tn st -> table-name]) (not (cstring-null? tn))))
                                     (let ([eb (bytes-empty)])
                                       (with-view ([sc st -> schema-name] [tn st -> table-name])
                                         (let-view ([(ss sn) (rt-stmt-opt-cstr-view (not (cstring-null? sc)) sc eb)]
                                                    [(ts tlen) (cstring-view tn)]
                                                    [(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
                                           (when (> xn 0)
                                             (let-view #:mut ([db (slice-at xs 0)])
                                               (let ([res (rt-db-resolve-table! db (not (cstring-null? sc)) ss sn ts tlen)])
                                                 (when (= (field res kind) 1)
                                                   (set! tmo (with-view ([t res -> tm]) (rt-opt-tm-clone t)))))))))))
                                   (var [total : i32 0])
                                   (for-index ([i rn])
                                     (let-view ([ri (slice-at rs i)])
                                       (if (field ri is-star)
                                           (match (rt-opt-tm-clone tmo)
                                             [(TmNone) (void)]
                                             [(TmSome tsh)
                                              (let-view ([tm (shared-deref tsh)])
                                                (with-view ([ow tm -> owner] [stbl ri -> star-tbl])
                                                  (let ([match-tbl
                                                         (or (cstring-null? stbl)
                                                             (with-view ([tnm ow -> name])
                                                               (let ([tl (rt-bytes-cstr-len tnm)])
                                                                 (let-view ([(ss sn) (cstring-view stbl)] [(ts tn2) (bytes-slice tnm)])
                                                                   (let ([tk (min tl tn2)])
                                                                     (and (= sn tk)
                                                                           (let-view ([tsub (sub-slice ts 0 tk)])
                                                                             (= (slice-cmp-nocase ss tsub sn) 0))))))))])
                                                    (when match-tbl
                                                      (set! total (+ total (field (field ow layout) ncols)))))))])
                                           (set! total (+ total 1)))))
                                   total))))))))]
              [(and (= kind STMT_PRAGMA) has-pname)
               (rt-stmt-ensure-col-meta! p)
               (trunc i32 (with-view ([cm p -> col-meta]) (with-view ([it cm -> items]) (vec-len it))))]
              [else 0]))))))

(define-fn (rt-sqlite3-data-count [sh : u64]) -> i32
  (when (= sh 0) (return 0))
  (let-view ([(ps pn) (rt-handle-view #:types (RtStmt) sh)])
    (if (= pn 0)
        0
        (let-view ([p (slice-at ps 0)])
          (if (= (field p row-source) RT_ROW_SRC_NONE) 0 (trunc i32 (rt-stmt-ncols p)))))))

(define-fn (rt-sqlite3-column-name [sh : u64] [i-col : i32]) -> (Ptr u8)
  (when (or (= sh 0) (< i-col 0)) (return (rt-null-ptr)))
  (let ([ci (zext u64 i-col)])
    (let-view ([(ps pn) (rt-handle-mut-view #:types (RtStmt) sh)])
      (if (= pn 0)
          (rt-null-ptr)
          (let-view #:mut ([p (slice-at ps 0)])
            (when (with-view ([lr p -> literal-row]) (not (box-empty? lr)))
              (when (>= ci (rt-stmt-ncols p)) (return (rt-null-ptr)))
              (return
                (with-view ([lr p -> literal-row])
                  (let-view ([(ls ln) (optional-box-view lr)])
                    (if (= ln 0)
                        (rt-null-ptr)
                        (let-view ([lit (slice-at ls 0)])
                          (let ([off (sql-literal-offset lit ci)])
                            (with-view ([nms lit -> names])
                              (let-view ([(ns nn) (boxed-slice-view nms)])
                                (if (< off nn)
                                    (let ([rem (- nn off)])
                                      (let-view ([sub (sub-slice ns off rem)])
                                        (rt-slice-ptr sub rem)))
                                    (rt-null-ptr)))))))))))
            (with-view ([rs p -> rs])
              (with-view ([cs rs -> cols])
                (with-view ([cv cs -> values])
                  (let-view ([(xs xn) (boxed-slice-view cv)])
                    (when (< ci xn)
                      (let-view ([col (slice-at xs ci)])
                        (return (with-view ([cn col -> name]) (rt-cstring-ptr cn)))))))))
            (rt-stmt-ensure-col-meta! p)
            (with-view ([cm p -> col-meta])
              (with-view ([its cm -> items])
                (let-view ([(ms mn) (vec-slice its)])
                  (if (< ci mn)
                      (let-view ([m (slice-at ms ci)]) (with-view ([nm m -> name]) (rt-cstring-ptr nm)))
                      (rt-null-ptr))))))))))

(define-fn (rt-stmt-col-meta-field-ptr! [sh : u64] [i-col : i32] [which : i32]) -> (Ptr u8)
  (when (or (= sh 0) (< i-col 0)) (return (rt-null-ptr)))
  (let ([ci (zext u64 i-col)])
    (let-view ([(ps pn) (rt-handle-mut-view #:types (RtStmt) sh)])
      (if (= pn 0)
          (rt-null-ptr)
          (let-view #:mut ([p (slice-at ps 0)])
            (rt-stmt-ensure-col-meta! p)
            (with-view ([cm p -> col-meta])
              (with-view ([its cm -> items])
                (let-view ([(ms mn) (vec-slice its)])
                  (if (>= ci mn)
                      (rt-null-ptr)
                      (let-view ([m (slice-at ms ci)])
                        (cond
                          [(= which 0) (with-view ([f m -> decl-type]) (rt-cstring-ptr f))]
                          [(= which 1) (with-view ([f m -> db-name]) (rt-cstring-ptr f))]
                          [(= which 2) (with-view ([f m -> table-name]) (rt-cstring-ptr f))]
                          [else (with-view ([f m -> origin-name]) (rt-cstring-ptr f))])))))))))))

(define-fn (rt-sqlite3-column-decltype [sh : u64] [i-col : i32]) -> (Ptr u8)
  (rt-stmt-col-meta-field-ptr! sh i-col 0))

(define-fn (rt-sqlite3-column-database-name [sh : u64] [i-col : i32]) -> (Ptr u8)
  (rt-stmt-col-meta-field-ptr! sh i-col 1))

(define-fn (rt-sqlite3-column-table-name [sh : u64] [i-col : i32]) -> (Ptr u8)
  (rt-stmt-col-meta-field-ptr! sh i-col 2))

(define-fn (rt-sqlite3-column-origin-name [sh : u64] [i-col : i32]) -> (Ptr u8)
  (rt-stmt-col-meta-field-ptr! sh i-col 3))

;; Helper: execute `use` on the current column cell `(Ref SqlResultCell)` + `is-raw : bool`.
(define-fn (rt-stmt-with-cur-cell #:forall (R)
                                  [p : (Ref RtStmt)] [i-col : i32]
                                  [use : (Fn ([c : (Ref SqlResultCell)] [is-raw : bool]) -> R)]
                                  [missing : R]) -> R
  #:inline always
  (let ([src (field p row-source)])
    (when (or (= src RT_ROW_SRC_NONE) (< i-col 0)) (return missing))
    (let ([ci (zext u64 i-col)])
      (cond
        [(= src RT_ROW_SRC_VOLCANO)
         (with-view ([vp p -> volcano])
           (with-view ([stb vp -> stream])
             (let-view ([(sts stn) (optional-box-view stb)])
               (if (= stn 0)
                   missing
                   (let-view ([st (slice-at sts 0)])
                     (with-view ([vs st -> values])
                       (let-view ([(xs xn) (vec-slice vs)])
                         (if (>= ci xn)
                             missing
                             (let-view ([v (slice-at xs ci)])
                               (let-view ([c (rt-val-as-cell-view v)])
                                 (use c (field v raw))))))))))))]
        [(= src RT_ROW_SRC_POINT)
         (with-view ([ptb p -> point])
           (let-view ([(pts ptn) (optional-box-view ptb)])
             (if (or (= ptn 0) (not (field p point-hit)))
                 missing
                 (let-view ([pt (slice-at pts 0)])
                   (with-view ([vs pt -> values])
                     (let-view ([(xs xn) (boxed-slice-view vs)])
                       (if (>= ci xn)
                           missing
                           (let-view ([v (slice-at xs ci)])
                             (let-view ([c (rt-val-as-cell-view v)])
                               (use c (field v raw)))))))))))]
        [(= src RT_ROW_SRC_RS)
         (let ([ri (field p cur-row)])
           (with-view ([rs p -> rs])
             (with-view ([rw rs -> rows])
               (with-view ([rv rw -> rows])
                 (let-view ([(rows rn) (vec-slice rv)])
                   (if (>= ri rn)
                       missing
                       (let-view ([row (slice-at rows ri)])
                         (with-view ([vs row -> values])
                           (let-view ([(cs cn) (boxed-slice-view vs)])
                             (if (>= ci cn)
                                 missing
                                 (let-view ([cell (slice-at cs ci)]) (use cell #f))))))))))))]
        [(= src RT_ROW_SRC_LITERAL)
         (with-view ([lr p -> literal-row])
           (let-view ([(ls ln) (optional-box-view lr)])
             (if (= ln 0)
                 missing
                 (let-view ([lit (slice-at ls 0)])
                   (with-view ([row lit -> row])
                     (with-view ([vs row -> values])
                       (let-view ([(cs cn) (boxed-slice-view vs)])
                         (if (>= ci cn)
                             missing
                             (let-view ([cell (slice-at cs ci)]) (use cell #f))))))))))]
        [else missing]))))

(define-fn (rt-stmt-terminate-text! [p : (Mut RtStmt)] [i-col : i32]) -> bool
  #:inline never
  (when (< i-col 0) (return #f))
  (let ([ci (zext u64 i-col)])
    (with-view #:mut ([vp p -> volcano])
      (with-view #:mut ([stb vp -> stream])
        (let-view ([(sts stn) (optional-box-mut-view stb)])
          (and (> stn 0)
               (let-view #:mut ([st (slice-at sts 0)])
                 (sql-stream-terminate! st ci rt-val-terminate!))))))))

(define-fn (rt-stmt-terminate-text-ptr! [p : (Mut RtStmt)] [i-col : i32]) -> (Ptr u8)
  #:inline never
  (when (< i-col 0) (return (rt-null-ptr)))
  (let ([ci (zext u64 i-col)])
    (with-view #:mut ([vp p -> volcano])
      (with-view #:mut ([stb vp -> stream])
        (let-view ([(sts stn) (optional-box-mut-view stb)])
          (if (= stn 0)
              (rt-null-ptr)
              (let-view #:mut ([st (slice-at sts 0)])
                (if (not (sql-stream-terminate! st ci rt-val-terminate!))
                    (rt-null-ptr)
                    (with-view ([vs st -> values])
                      (let-view ([(xs xn) (vec-slice vs)])
                        (if (>= ci xn)
                            (rt-null-ptr)
                            (let-view ([v (slice-at xs ci)])
                              (rt-val-data-or-empty-ptr v)))))))))))))

(define-fn (rt-cell-is-binary-rich? [c : (Ref SqlResultCell)]) -> bool #:inline always
  (and (= (field c tag) SQLITE_BLOB)
       (let ([st (field c subtype)])
         (or (= st RT_SUBTYPE_UUID) (= st RT_SUBTYPE_JSONB) (= st RT_SUBTYPE_ARRAY)))))

(define-fn (rt-stmt-format-column! [p : (Mut RtStmt)] [i-col : i32]
                                   [out-len : (Mut u64)]) -> (Ptr u8)
  #:inline never
  (mut-set! out-len 0)
  (when (< i-col 0) (return (rt-null-ptr)))
  (let ([ci (zext u64 i-col)]
        [width (rt-stmt-ncols p)])
    ;; Clone cell into local so we can mutate `p.column-cache` cleanly without aliasing `p`!
    (var [has-c : bool #f])
    (var [cell : SqlResultCell (sql-null-cell)])
    (ignore
      (rt-stmt-with-cur-cell p i-col
        (lambda ([c : (Ref SqlResultCell)] [_raw : bool])
          (set! has-c #t)
          (set! cell (sql-cell-clone c))
          0)
        0))
    (when (not has-c) (return (rt-null-ptr)))
    (when (!= (field cell subtype) SUBTYPE_NONE)
      (var [cached-p : (Ptr u8) (rt-null-ptr)])
      (var [cached-l : u64 0])
      (with-view ([cc p -> column-cache])
        (ignore
          (sql-cache-peek-text cc ci
            (lambda ([s : (Ref (Slice u8 n))] [n : u64])
              (set! cached-p (rt-slice-or-empty-ptr s n))
              (set! cached-l n)
              #t)
            (lambda () #f))))
      (when (not (rt-ptr-null? cached-p))
        (mut-set! out-len cached-l)
        (return cached-p))
      (var [rv : SqlResultCell (sql-null-cell)])
      (when (rich-val-format-text! cell rv)
        (var [sp : (Ptr u8) (rt-null-ptr)])
        (var [sl : u64 0])
        (let-view ([(rs rn) (sql-cell-bytes rv)])
          (with-view #:mut ([cc p -> column-cache])
            (ignore
              (sql-cache-store-text! cc width ci rs rn
                (lambda ([s : (Ref (Slice u8 n))] [n : u64])
                  (set! sp (rt-slice-or-empty-ptr s n))
                  (set! sl n)
                  #t)
                (lambda () #f)))))
        (set-field! p text-cache-dirty #t)
        (mut-set! out-len sl)
        (return sp)))
    (var [fp : (Ptr u8) (rt-null-ptr)])
    (var [fl : u64 0])
    (with-view #:mut ([cc p -> column-cache])
      (ignore
        (sql-cache-text! cc width ci cell
          (lambda ([s : (Ref (Slice u8 n))] [n : u64])
            (set! fp (rt-slice-or-empty-ptr s n))
            (set! fl n)
            #t)
          (lambda () #f))))
    (set-field! p text-cache-dirty #t)
    (mut-set! out-len fl)
    fp))

;; Cold fallback column accessors (RS / LITERAL / OOB / cross-type coercion).
(define-fn (rt-stmt-col-type-slow [p : (Ref RtStmt)] [i-col : i32]) -> i32 #:inline never
  (rt-stmt-with-cur-cell p i-col
    (lambda ([c : (Ref SqlResultCell)] [_raw : bool]) (field c tag))
    SQLITE_NULL))

(define-fn (rt-stmt-col-subtype-slow [p : (Ref RtStmt)] [i-col : i32]) -> u32 #:inline never
  (rt-stmt-with-cur-cell p i-col
    (lambda ([c : (Ref SqlResultCell)] [_raw : bool]) (zext u32 (field c subtype)))
    0))

(define-fn (rt-stmt-col-int-slow [p : (Ref RtStmt)] [i-col : i32]) -> i32 #:inline never
  (rt-stmt-with-cur-cell p i-col
    (lambda ([c : (Ref SqlResultCell)] [_raw : bool])
      (if (= (field c tag) SQLITE_INTEGER)
          (trunc i32 (field c i))
          (trunc i32 (sql-cell-integer c))))
    0))

(define-fn (rt-stmt-col-int64-slow [p : (Ref RtStmt)] [i-col : i32]) -> i64 #:inline never
  (rt-stmt-with-cur-cell p i-col
    (lambda ([c : (Ref SqlResultCell)] [_raw : bool])
      (if (= (field c tag) SQLITE_INTEGER)
          (field c i)
          (sql-cell-integer c)))
    0))

(define-fn (rt-stmt-col-double-slow [p : (Ref RtStmt)] [i-col : i32]) -> f64 #:inline never
  (rt-stmt-with-cur-cell p i-col
    (lambda ([c : (Ref SqlResultCell)] [_raw : bool])
      (if (= (field c tag) SQLITE_FLOAT)
          (field c f)
          (sql-cell-real c)))
    0.0))

(define-fn (rt-stmt-col-text-slow! [p : (Mut RtStmt)] [i-col : i32]) -> (Ptr u8) #:inline never
  (var [kind : i32 0]) ;; 0=null, 1=direct, 2=need-term, 3=format
  (var [dp : (Ptr u8) (rt-null-ptr)])
  (ignore
    (rt-stmt-with-cur-cell p i-col
      (lambda ([c : (Ref SqlResultCell)] [raw : bool])
        (let ([t (field c tag)])
          (cond
            [(= t SQLITE_NULL) (set! kind 0)]
            [(and (or (= t SQLITE_TEXT) (= t SQLITE_BLOB)) (not (rt-cell-is-binary-rich? c)))
             (if raw
                 (set! kind 2)
                 (begin (set! kind 1) (set! dp (rt-cell-data-or-empty-ptr c))))]
            [else (set! kind 3)]))
        0)
      0))
  (cond
    [(= kind 0) (rt-null-ptr)]
    [(= kind 1) dp]
    [(= kind 2) (rt-stmt-terminate-text-ptr! p i-col)]
    [else
     (var [fl : u64 0])
     (rt-stmt-format-column! p i-col fl)]))

(define-fn (rt-stmt-col-bytes-slow! [p : (Mut RtStmt)] [i-col : i32]) -> i32 #:inline never
  (var [kind : i32 0])
  (var [blen : u64 0])
  (var [rich-bin : bool #f])
  (ignore
    (rt-stmt-with-cur-cell p i-col
      (lambda ([c : (Ref SqlResultCell)] [_raw : bool])
        (let ([t (field c tag)])
          (cond
            [(= t SQLITE_NULL) (set! kind 0)]
            [(or (= t SQLITE_TEXT) (= t SQLITE_BLOB))
             (set! kind 1)
             (set! rich-bin (rt-cell-is-binary-rich? c))
             (set! blen (let-view ([(s n) (sql-cell-bytes c)]) n))]
            [else (set! kind 2)]))
        0)
      0))
  (when (= kind 0) (return 0))
  (when (and (= kind 1) rich-bin (>= i-col 0))
    (var [clen : u64 0])
    (var [hit : bool #f])
    (with-view ([cc p -> column-cache])
      (ignore
        (sql-cache-peek-text cc (zext u64 i-col)
          (lambda ([_s : (Ref (Slice u8 n))] [n : u64]) (set! clen n) (set! hit #t) #t)
          (lambda () #f))))
    (when hit (return (trunc i32 clen))))
  (when (= kind 1) (return (trunc i32 blen)))
  (var [fl : u64 0])
  (ignore (rt-stmt-format-column! p i-col fl))
  (trunc i32 fl))

(define-fn (rt-sqlite3-column-type [sh : u64] [i-col : i32]) -> i32
  #:inline always
  (when (= sh 0) (return SQLITE_NULL))
  (let-view ([(ps pn) (rt-handle-view #:types (RtStmt) sh)])
    (if (= pn 0)
        SQLITE_NULL
        (let-view ([p (slice-at ps 0)])
          (let ([n (field p cur-vals-len)])
            (if (and (>= i-col 0) (< (zext u64 i-col) n))
                (let-view ([vs (rt-cur-vals-view (field p cur-vals-ptr) n)])
                  (let-view ([v (slice-at vs (zext u64 i-col))])
                    (field v tag)))
                (rt-stmt-col-type-slow p i-col)))))))

(define-fn (rt-sqlite3-column-subtype [sh : u64] [i-col : i32]) -> u32
  #:inline always
  (when (= sh 0) (return 0))
  (let-view ([(ps pn) (rt-handle-view #:types (RtStmt) sh)])
    (if (= pn 0)
        0
        (let-view ([p (slice-at ps 0)])
          (let ([n (field p cur-vals-len)])
            (if (and (>= i-col 0) (< (zext u64 i-col) n))
                (let-view ([vs (rt-cur-vals-view (field p cur-vals-ptr) n)])
                  (let-view ([v (slice-at vs (zext u64 i-col))])
                    (zext u32 (field v subtype))))
                (rt-stmt-col-subtype-slow p i-col)))))))

(define-fn (rt-sqlite3-column-int [sh : u64] [i-col : i32]) -> i32
  #:inline always
  (when (= sh 0) (return 0))
  (let-view ([(ps pn) (rt-handle-view #:types (RtStmt) sh)])
    (if (= pn 0)
        0
        (let-view ([p (slice-at ps 0)])
          (let ([n (field p cur-vals-len)])
            (if (and (>= i-col 0) (< (zext u64 i-col) n))
                (let-view ([vs (rt-cur-vals-view (field p cur-vals-ptr) n)])
                  (let-view ([v (slice-at vs (zext u64 i-col))])
                    (if (= (field v tag) SQLITE_INTEGER)
                        (trunc i32 (field v i))
                        (let-view ([c (rt-val-as-cell-view v)])
                          (trunc i32 (sql-cell-integer c))))))
                (rt-stmt-col-int-slow p i-col)))))))

(define-fn (rt-sqlite3-column-int64 [sh : u64] [i-col : i32]) -> i64
  #:inline always
  (when (= sh 0) (return 0))
  (let-view ([(ps pn) (rt-handle-view #:types (RtStmt) sh)])
    (if (= pn 0)
        0
        (let-view ([p (slice-at ps 0)])
          (let ([n (field p cur-vals-len)])
            (if (and (>= i-col 0) (< (zext u64 i-col) n))
                (let-view ([vs (rt-cur-vals-view (field p cur-vals-ptr) n)])
                  (let-view ([v (slice-at vs (zext u64 i-col))])
                    (if (= (field v tag) SQLITE_INTEGER)
                        (field v i)
                        (let-view ([c (rt-val-as-cell-view v)])
                          (sql-cell-integer c)))))
                (rt-stmt-col-int64-slow p i-col)))))))

(define-fn (rt-sqlite3-column-double [sh : u64] [i-col : i32]) -> f64
  #:inline always
  (when (= sh 0) (return 0.0))
  (let-view ([(ps pn) (rt-handle-view #:types (RtStmt) sh)])
    (if (= pn 0)
        0.0
        (let-view ([p (slice-at ps 0)])
          (let ([n (field p cur-vals-len)])
            (if (and (>= i-col 0) (< (zext u64 i-col) n))
                (let-view ([vs (rt-cur-vals-view (field p cur-vals-ptr) n)])
                  (let-view ([v (slice-at vs (zext u64 i-col))])
                    (if (= (field v tag) SQLITE_FLOAT)
                        (field v f)
                        (let-view ([c (rt-val-as-cell-view v)])
                          (sql-cell-real c)))))
                (rt-stmt-col-double-slow p i-col)))))))

(define-fn (rt-sqlite3-column-text! [sh : u64] [i-col : i32]) -> (Ptr u8)
  #:inline always
  (when (= sh 0) (return (rt-null-ptr)))
  (let-view ([(ps pn) (rt-handle-mut-view #:types (RtStmt) sh)])
    (if (= pn 0)
        (rt-null-ptr)
        (let-view #:mut ([p (slice-at ps 0)])
          (let ([n (field p cur-vals-len)])
            (if (and (>= i-col 0) (< (zext u64 i-col) n))
                (begin
                  (var [kind : i32 0]) ;; 0=null, 1=direct, 2=need-term, 3=format
                  (var [dp : (Ptr u8) (rt-null-ptr)])
                  (let-view ([vs (rt-cur-vals-view (field p cur-vals-ptr) n)])
                    (let-view ([v (slice-at vs (zext u64 i-col))])
                      (let ([t (field v tag)])
                        (cond
                          [(= t SQLITE_NULL) (set! kind 0)]
                          [(and (or (= t SQLITE_TEXT) (= t SQLITE_BLOB)) (not (rt-val-is-binary-rich? v)))
                           (if (field v raw)
                               (set! kind 2)
                               (begin (set! kind 1) (set! dp (rt-val-data-or-empty-ptr v))))]
                          [else (set! kind 3)]))))
                  (cond
                    [(= kind 1) dp]
                    [(= kind 2) (rt-stmt-terminate-text-ptr! p i-col)]
                    [(= kind 0) (rt-null-ptr)]
                    [else
                     (var [fl : u64 0])
                     (rt-stmt-format-column! p i-col fl)]))
                (rt-stmt-col-text-slow! p i-col)))))))

(define-fn (rt-sqlite3-column-text-span! [sh : u64] [i-col : i32]
                                         [out-ptr : (Ptr u8)] [out-len : (Ptr u8)]) -> i32
  (when (= sh 0)
    (rt-write-ptr-ptr! out-ptr (rt-null-ptr))
    (rt-write-u64-ptr! out-len 0)
    (return 0))
  (let-view ([(ps pn) (rt-handle-mut-view #:types (RtStmt) sh)])
    (if (= pn 0)
        (begin
          (rt-write-ptr-ptr! out-ptr (rt-null-ptr))
          (rt-write-u64-ptr! out-len 0)
          0)
        (let-view #:mut ([p (slice-at ps 0)])
          (var [kind : i32 0])
          (var [dp : (Ptr u8) (rt-null-ptr)])
          (var [dl : u64 0])
          (ignore
            (rt-stmt-with-cur-cell p i-col
              (lambda ([c : (Ref SqlResultCell)] [_raw : bool])
                (let ([t (field c tag)])
                  (cond
                    [(= t SQLITE_NULL) (set! kind 0)]
                    [(and (or (= t SQLITE_TEXT) (= t SQLITE_BLOB)) (not (rt-cell-is-binary-rich? c)))
                     (set! kind 1)
                     (set! dp (rt-cell-data-or-empty-ptr c))
                     (set! dl (let-view ([(s n) (sql-cell-bytes c)]) n))]
                    [else (set! kind 2)]))
                0)
              0))
          (cond
            [(= kind 0)
             (rt-write-ptr-ptr! out-ptr (rt-null-ptr))
             (rt-write-u64-ptr! out-len 0)
             0]
            [(= kind 1)
             (rt-write-ptr-ptr! out-ptr dp)
             (rt-write-u64-ptr! out-len dl)
             1]
            [else
             (var [fl : u64 0])
             (let ([fp (rt-stmt-format-column! p i-col fl)])
               (rt-write-ptr-ptr! out-ptr fp)
               (rt-write-u64-ptr! out-len fl)
               (if (rt-ptr-null? fp) 0 1))])))))

(define-fn (rt-sqlite3-column-blob! [sh : u64] [i-col : i32]) -> (Ptr u8)
  (when (= sh 0) (return (rt-null-ptr)))
  (var [kind : i32 0])
  (var [dp : (Ptr u8) (rt-null-ptr)])
  (let-view ([(ps pn) (rt-handle-view #:types (RtStmt) sh)])
    (when (> pn 0)
      (let-view ([p (slice-at ps 0)])
        (ignore
          (rt-stmt-with-cur-cell p i-col
            (lambda ([c : (Ref SqlResultCell)] [_raw : bool])
              (let ([t (field c tag)])
                (cond
                  [(= t SQLITE_NULL) (set! kind 0)]
                  [(or (= t SQLITE_BLOB) (= t SQLITE_TEXT))
                   (set! kind 1)
                   (set! dp (rt-cell-data-ptr c))]
                  [else (set! kind 2)]))
              0)
            0)))))
  (cond
    [(= kind 0) (rt-null-ptr)]
    [(= kind 1) dp]
    [else (rt-sqlite3-column-text! sh i-col)]))

(define-fn (rt-sqlite3-column-bytes! [sh : u64] [i-col : i32]) -> i32
  #:inline always
  (when (= sh 0) (return 0))
  (let-view ([(ps pn) (rt-handle-mut-view #:types (RtStmt) sh)])
    (if (= pn 0)
        0
        (let-view #:mut ([p (slice-at ps 0)])
          (let ([n (field p cur-vals-len)])
            (if (and (>= i-col 0) (< (zext u64 i-col) n))
                (begin
                  (var [fast : i32 -1])
                  (let-view ([vs (rt-cur-vals-view (field p cur-vals-ptr) n)])
                    (let-view ([v (slice-at vs (zext u64 i-col))])
                      (let ([t (field v tag)])
                        (cond
                          [(= t SQLITE_NULL) (set! fast 0)]
                          [(and (or (= t SQLITE_TEXT) (= t SQLITE_BLOB)) (not (rt-val-is-binary-rich? v)))
                           (set! fast (trunc i32 (field v len)))]
                          [else (void)]))))
                  (if (>= fast 0) fast (rt-stmt-col-bytes-slow! p i-col)))
                (rt-stmt-col-bytes-slow! p i-col)))))))

(define-fn (rt-sqlite3-column-value! [sh : u64] [i-col : i32]) -> (Ptr u8)
  (when (or (= sh 0) (< i-col 0)) (return (rt-null-ptr)))
  (let ([ci (zext u64 i-col)])
    (let-view ([(ps pn) (rt-handle-mut-view #:types (RtStmt) sh)])
      (if (= pn 0)
          (rt-null-ptr)
          (let-view #:mut ([p (slice-at ps 0)])
            (var [present : bool #f])
            (var [raw : bool #f])
            (ignore
              (rt-stmt-with-cur-cell p i-col
                (lambda ([_c : (Ref SqlResultCell)] [r : bool]) (set! present #t) (set! raw r) 0)
                0))
            (when (not present) (return (rt-null-ptr)))
            (when (and raw (not (rt-stmt-terminate-text! p i-col))) (return (rt-null-ptr)))
            ;; Borrow current `RtVal` safely as a copy into `p.column-cache.values[ci]`
            (var [rv-borrow : RtValue (rt-value-empty)])
            (ignore
              (rt-stmt-with-cur-cell p i-col
                (lambda ([c : (Ref SqlResultCell)] [_r : bool])
                  (set! rv-borrow (rt-value-from-cell-borrowed c))
                  0)
                0))
            (let ([width (rt-stmt-ncols p)])
              (set-field! p text-cache-dirty #t)
              (let-view ([bc (rt-val-as-cell-view (field rv-borrow val))])
                (with-view #:mut ([cc p -> column-cache])
                  (sql-cache-value! cc width ci bc rt-value-empty rt-value-from-cell-borrowed
                    (lambda ([slot : (Mut RtValue)]) (rt-value-mut-ptr slot))
                    (lambda () (rt-null-ptr)))))))))))

(define-fn (rt-stmt-col-bool [sh : u64] [i-col : i32]) -> i32
  (when (= sh 0) (return 0))
  (let-view ([(ps pn) (rt-handle-view #:types (RtStmt) sh)])
    (if (= pn 0)
        0
        (let-view ([p (slice-at ps 0)])
          (rt-stmt-with-cur-cell p i-col
            (lambda ([c : (Ref SqlResultCell)] [_raw : bool]) (if (sql-truthy? c) 1 0))
            0)))))

(define-fn (rt-stmt-col-uuid [sh : u64] [i-col : i32] [out16 : (Ptr u8)]) -> i32
  (when (or (= sh 0) (rt-ptr-null? out16)) (return 0))
  (var [buf : (Array u8 16) (array-repeat (trunc u8 0) 16)])
  (var [ok : bool #f])
  (let-view ([(ps pn) (rt-handle-view #:types (RtStmt) sh)])
    (when (> pn 0)
      (let-view ([p (slice-at ps 0)])
        (set! ok
          (rt-stmt-with-cur-cell p i-col
            (lambda ([c : (Ref SqlResultCell)] [_raw : bool])
              (let-view #:mut ([bs (array-slice buf)])
                (rich-val-extract-uuid! c bs 16)))
            #f)))))
  (if ok
      (begin
        (let-view ([bs (array-slice buf)]) (ignore (rt-copy-slice-to-ptr! out16 16 bs 16 #f)))
        1)
      0))

;; ============================================================================
;; 7. `rt-exec-internal-sql!`, `rt-sqlite3-exec!` & Concurrency-First `db_*`
;; ============================================================================

(define-fn (rt-exec-set-errmsg-cstr! [errmsg-pp : (Ptr u8)] [src : (Ptr u8)]) -> Unit
  (when (or (rt-ptr-null? errmsg-pp) (rt-ptr-null? src)) (return))
  (let ([n (rt-cstr-len src)])
    (let-view ([(s sn) (rt-raw-bytes-view src n)])
      (rt-write-ptr-ptr! errmsg-pp (rt-malloc-cstr s sn)))))

(define-fn (rt-sqlite3-exec! [dbh : u64] [sql : (Ptr u8)]
                             [cb : (CFn ((Ptr u8) i32 (Ptr (Ptr u8)) (Ptr (Ptr u8))) -> i32)]
                             [arg : (Ptr u8)] [errmsg-pp : (Ptr u8)]) -> i32
  (unless (rt-ptr-null? errmsg-pp) (rt-write-ptr-ptr! errmsg-pp (rt-null-ptr)))
  (when (or (= dbh 0) (rt-ptr-null? sql)) (return RT_SQLITE_MISUSE))
  (let ([has-cb (not (rt-exec-cb-null? cb))]
        [slen (rt-cstr-len sql)])
    (var [vals : (Vec (Ptr u8)) (vec-new #:types ((Ptr u8)))])
    (var [cols : (Vec (Ptr u8)) (vec-new #:types ((Ptr u8)))])
    (var [off : u64 0])
    (loop ()
      (when (>= off slen) (return RT_SQLITE_OK))
      (let* ([cur-p (rt-ptr-add sql off)]
             [rem (- slen off)]
             [rem-i32 : i32 (if (<= rem #x7fffffff) (trunc i32 rem) -1)])
        (var [sh : u64 0])
        (var [tail-p : (Ptr u8) (rt-null-ptr)])
        (let ([prc (rt-prepare-v3-ex! dbh cur-p rem-i32 0 (not has-cb) sh tail-p)])
          (when (!= prc RT_SQLITE_OK)
            (rt-exec-set-errmsg-cstr! errmsg-pp (rt-db-errmsg-ptr dbh))
            (return prc))
          (let ([tail-addr (rt-handle-from-ptr tail-p)])
            (if (= sh 0)
                (let ([cur-addr (rt-handle-from-ptr cur-p)])
                  (when (or (= tail-addr 0) (<= tail-addr cur-addr)) (return RT_SQLITE_OK))
                  (let ([adv (- tail-addr cur-addr)])
                    (when (or (= adv 0) (>= adv rem)) (return RT_SQLITE_OK))
                    (set! off (+ off adv))
                    (recur)))
                (begin
                  (var [cb-aborted : bool #f])
                  (let ([step-rc
                         (loop ()
                           (let ([rc (rt-sqlite3-step! sh)])
                             (if (!= rc RT_SQLITE_ROW)
                                 rc
                                 (if (not has-cb)
                                     (recur)
                                     (let ([nc (rt-sqlite3-column-count sh)])
                                       (vec-clear! vals)
                                       (vec-clear! cols)
                                       (for-index ([i (if (> nc 0) (zext u64 nc) 0)])
                                         (let ([ci (trunc i32 i)])
                                           (vec-push! cols (rt-sqlite3-column-name sh ci))
                                           (vec-push! vals
                                             (if (= (rt-sqlite3-column-type sh ci) SQLITE_NULL)
                                                 (rt-null-ptr)
                                                 (rt-sqlite3-column-text! sh ci)))))
                                       (let ([cb-rc (let-view ([(vs vn) (vec-slice vals)] [(cs cn) (vec-slice cols)])
                                                      (rt-exec-call-cb! cb arg nc vs vn cs cn))])
                                         (if (!= cb-rc 0)
                                             (begin (set! cb-aborted #t) RT_SQLITE_ABORT)
                                             (recur))))))))])
                    (ignore (rt-sqlite3-finalize! sh))
                    (when cb-aborted
                      (rt-stmt-set-db-err-bytes! dbh RT_SQLITE_ABORT (bytes-lit "query aborted"))
                      (let ([ab-msg (bytes-lit "query aborted")])
                        (unless (rt-ptr-null? errmsg-pp)
                          (let-view ([(ms mn) (bytes-slice ab-msg)])
                            (rt-write-ptr-ptr! errmsg-pp (rt-malloc-cstr ms mn)))))
                      (return RT_SQLITE_ABORT))
                    (when (!= step-rc RT_SQLITE_DONE)
                      (rt-exec-set-errmsg-cstr! errmsg-pp (rt-db-errmsg-ptr dbh))
                      (return step-rc))
                    (let ([cur-addr (rt-handle-from-ptr cur-p)])
                      (when (or (= tail-addr 0) (<= tail-addr cur-addr)) (return RT_SQLITE_OK))
                      (let ([adv (- tail-addr cur-addr)])
                        (when (or (= adv 0) (> adv rem)) (return RT_SQLITE_OK))
                        (set! off (+ off adv))
                        (recur))))))))))))

(define-fn (rt-exec-internal-sql! [dbh : u64] [sql : (Ref (Slice u8 slen))] [slen : u64]) -> i32
  (when (= dbh 0) (return RT_SQLITE_MISUSE))
  (let ([buf (bytes-from-slice sql slen)])
    (bytes-push! buf 0)
    (let-view ([(bs bn) (bytes-slice buf)])
      (let ([p (rt-slice-ptr bs bn)])
        (rt-sqlite3-exec! dbh p (rt-exec-cb-null)
                          (rt-null-ptr) (rt-null-ptr))))))

(define-fn (rt-db-conn-commit! [ch : u64]) -> i32
  (when (= ch 0) (return RT_DB_MISUSE))
  (var [dbh : u64 0])
  (let-view ([(xs xn) (rt-handle-view #:types (RtDbConn) ch)])
    (when (> xn 0) (let-view ([c (slice-at xs 0)]) (set! dbh (field c db-handle)))))
  (when (= dbh 0) (return RT_DB_MISUSE))
  (var [has-tx : bool #f])
  (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
    (when (> xn 0) (let-view ([db (slice-at xs 0)]) (set! has-tx (with-view ([t db -> tx]) (not (box-empty? t)))))))
  (when (not has-tx)
    (rt-stmt-set-db-err-bytes! dbh RT_SQLITE_ERROR (bytes-lit "cannot commit - no transaction is active"))
    (return RT_DB_ERROR))
  (let ([fk-rc (rt-db-verify-deferred-fks! dbh)])
    (when (!= fk-rc RT_SQLITE_OK)
      (return (rt-sqlite-rc-to-db-rc fk-rc))))
  (var [veto : bool #f])
  (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
    (when (> xn 0)
      (let-view ([db (slice-at xs 0)])
        (with-view ([chk db -> commit-hook])
          (when (and (rt-commit-present? chk) (!= (rt-commit-call! chk) 0))
            (set! veto #t))))))
  (when veto
    (rt-db-abort-main-tx-full! dbh)
    (rt-stmt-set-db-err-bytes! dbh RT_SQLITE_CONSTRAINT_COMMITHOOK (bytes-lit "commit hook rejected transaction"))
    (return RT_SQLITE_CONSTRAINT_COMMITHOOK))
  (rt-db-materialize-borrowed-cursors! dbh)
  (var [crc : i32 RT_SQLITE_MISUSE])
  (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
    (when (> xn 0)
      (let-view #:mut ([db (slice-at xs 0)])
        (set! crc (rt-db-commit-all-txs! db)))))
  (rt-db-clear-tx-state-full! dbh)
  (when (!= crc RT_SQLITE_OK)
    (if (= crc RT_SQLITE_BUSY_SNAPSHOT)
        (rt-stmt-set-db-err-bytes! dbh RT_SQLITE_BUSY_SNAPSHOT (bytes-lit "transaction conflict"))
        (rt-stmt-set-db-err-bytes! dbh crc (bytes-lit "pager commit I/O error")))
    (return (rt-sqlite-rc-to-db-rc crc)))
  (rt-stmt-fire-wal-hook! dbh)
  (rt-stmt-clear-db-err! dbh)
  RT_DB_OK)

(define-fn (rt-db-conn-exec! [ch : u64] [sql : (Ptr u8)] [errmsg-pp : (Ptr u8)]) -> i32
  (unless (rt-ptr-null? errmsg-pp) (rt-write-ptr-ptr! errmsg-pp (rt-null-ptr)))
  (when (or (= ch 0) (rt-ptr-null? sql)) (return RT_DB_MISUSE))
  (var [dbh : u64 0])
  (let-view ([(xs xn) (rt-handle-view #:types (RtDbConn) ch)])
    (when (> xn 0) (let-view ([c (slice-at xs 0)]) (set! dbh (field c db-handle)))))
  (when (= dbh 0) (return RT_DB_MISUSE))
  (let ([rc (rt-sqlite3-exec! dbh sql
              (rt-exec-cb-null)
              (rt-null-ptr) errmsg-pp)])
    (rt-sqlite-rc-to-db-rc rc)))

(define-fn (rt-db-conn-is-object? [ch : u64]) -> bool
  (when (= ch 0) (return #f))
  (var [eh : u64 0])
  (let-view ([(xs xn) (rt-handle-view #:types (RtDbConn) ch)])
    (when (> xn 0) (let-view ([c (slice-at xs 0)]) (set! eh (field c engine-handle)))))
  (when (= eh 0) (return #f))
  (let-view ([(xs xn) (rt-handle-view #:types (RtDbEngine) eh)])
    (and (> xn 0)
         (let-view ([e (slice-at xs 0)])
           (let-view ([sdb (shared-deref (field e sdb))])
             (field sdb is-object))))))

(define-fn (rt-db-conn-is-async-commit? [ch : u64]) -> bool
  (when (= ch 0) (return #f))
  (var [eh : u64 0])
  (let-view ([(xs xn) (rt-handle-view #:types (RtDbConn) ch)])
    (when (> xn 0) (let-view ([c (slice-at xs 0)]) (set! eh (field c engine-handle)))))
  (when (= eh 0) (return #f))
  (let-view ([(xs xn) (rt-handle-view #:types (RtDbEngine) eh)])
    (and (> xn 0)
         (let-view ([e (slice-at xs 0)])
           (let-view ([sdb (shared-deref (field e sdb))])
             (or (field sdb is-object)
                 (and (field sdb is-cow)
                      (>= (with-view ([eng sdb -> engine]) (db-engine-get-sync-mode eng)) 2))))))))
