#lang bedrock

;; 0-Unsafe, Z3-Verified SQL DML Engine:
;; Strict Validation, Defaults/Generated Columns, Constraint & Conflict Resolution,
;; Foreign Key Cascades & Deferred Verification, UPSERT Probing, Prepared Writes,
;; Streaming INSERT..SELECT, and INSERT / UPDATE / DELETE Executors
;; (`sqlite/sql-dml-engine.rkt`).
;;
;; Migrated from `sqlite/engine/insert.brk` and `sqlite/engine/update.brk`.

(require bedrock/std/vec
         bedrock/std/cstring
         bedrock/std/optional-box
         bedrock/std/bytes-sugar
         "../common/bytes.rkt"
         "../storage/mvcc.rkt"
         "../runtime/volcano-expr.rkt"
         "../common/sql-text.rkt"
         "../common/sql-cell.rkt"
         "../sql-core/sql-results.rkt"
         "../sql-core/sql-result-columns.rkt"
         "../runtime/sql-rows.rkt"
         "../sql-core/sql-eval.rkt"
         "../sql-core/sql-table.rkt"
         "../sql-core/sql-index.rkt"
         "../sql-core/sql-collation.rkt"
         "../sql-rows/sql-bind.rkt"
         "../sql-core/sql-tree.rkt"
         "../sql-rows/sql-write-target.rkt"
         "../sql-rows/sql-write-rows.rkt"
         "../sql-rows/sql-write-record.rkt"
         "../sql-rows/sql-write-scan.rkt"
         "../sql-rows/sql-write-check.rkt"
         "../sql-rows/sql-write-index.rkt"
         "sql-write-insert.rkt"
         "sql-write-candidate.rkt"
         "sql-write-fk.rkt"
         "sql-write-cascade.rkt"
         "sql-write-plan.rkt"
         "sql-write-update.rkt"
         "sql-write-select.rkt"
         "sql-write-values.rkt"
         "sql-write-int.rkt"
         "../sql-rows/sql-write-bulk.rkt"
         "../sql-core/sql-plan-columns.rkt"
         "sql-write-returning.rkt"
         "../sql-core/sql-scope.rkt"
         (only-in "../sql-core/sql-rich-types.rkt"
                  SUBTYPE_BOOL SUBTYPE_UUID SUBTYPE_JSON SUBTYPE_JSONB
                  SUBTYPE_ENUM SUBTYPE_ARRAY)
         "../grammar/sql-parser-ast.rkt")

(provide DmlSetError DmlCheckPageErr DmlCheckInterrupt DmlAllocScopeId
         DmlHasTriggers DmlFkHasChildRefs DmlSetHasDeferredFk DmlSetLastInsertRowid
         DmlUpdateHook DmlReplTag DmlNonBtreeInsert DmlNonBtreeDelete
         DmlCoerceRichCol DmlEvalDefaultExpr DmlEvalGenExpr DmlEvalGenExprCells
         DmlEvalTableChecks DmlFireTriggers DmlEmitReturning DmlFkLookup
         DmlFkParentActions DmlUpsertTargetWhere DmlUpsertUpdateWhere DmlUpsertAssign
         DmlUpdateAssign DmlEvalRowExpr DmlEvalRowWhere
         DmlCatRetain DmlCatRelease DmlFindSeqTid DmlTryInsertSelectSrc DmlGetErr
         DmlScanTable DmlExecSelect DmlStageValues
         SqlWritePlan sql-write-plan-new sql-write-plan-clear!
         sql-dml-strict-val-ok?
         sql-dml-resolve-targets!
         sql-dml-check-row-columns!
         sql-dml-put-table-row!
         sql-dml-write-scan-error!
         sql-dml-insert-result!
         sql-dml-bind-write-table!
         sql-dml-bind-write-indexes!
         sql-dml-indexes-has-non-btree?
         sql-dml-insert-primary-index?
         sql-dml-eval-col-default!
         sql-dml-eval-generated-cols!
         sql-dml-finish-candidate!
         sql-dml-delete-replacement!
         sql-dml-check-constraints!
         sql-dml-replace-table-row!
         sql-dml-write-insert-row!
         sql-dml-fk-check-child-row!
         sql-dml-fk-verify-table!
         sql-dml-fk-exec-one-fk!
         sql-dml-probe-upsert-conflicts!
         sql-dml-exec-bound-delete!
         sql-dml-exec-modify-update!
         sql-dml-try-insert-select!
         sql-dml-exec-insert!
         sql-dml-exec-update!
         sql-dml-exec-delete!
         sql-dml-backfill-virtual-col!
         sql-dml-try-prepared-write!
         sql-dml-exec-write!)

;; ============================================================================
;; Constants
;; ============================================================================

(define-const DML_OK                    : i32 0)
(define-const DML_ERROR                 : i32 1)
(define-const DML_READONLY              : i32 8)
(define-const DML_INTERRUPT             : i32 9)
(define-const DML_CORRUPT               : i32 11)
(define-const DML_FULL                  : i32 13)
(define-const DML_TOOBIG                : i32 18)
(define-const DML_CONSTRAINT            : i32 19)
(define-const DML_MISMATCH              : i32 20)
(define-const DML_CONSTRAINT_CHECK      : i32 275)
(define-const DML_CONSTRAINT_FOREIGNKEY : i32 787)
(define-const DML_CONSTRAINT_NOTNULL    : i32 1299)
(define-const DML_CONSTRAINT_PRIMARYKEY : i32 1555)
(define-const DML_CONSTRAINT_UNIQUE     : i32 2067)
(define-const DML_CONSTRAINT_ROWID      : i32 2579)
(define-const DML_CONSTRAINT_DATATYPE   : i32 3091)
(define-const DML_SKIP_IGNORE           : i32 1000)
(define-const DML_RAISE_IGNORE          : i32 1001)
(define-const DML_OP_DELETE             : i32 9)
(define-const DML_OP_INSERT             : i32 18)
(define-const DML_OP_UPDATE             : i32 23)

;; ============================================================================
;; Bridge Effects (handled in `sqlite/core_bridge.rkt`)
;; ============================================================================

(define-effect (DmlSetError [code : i32] [msg : (Ref (Slice u8 n))] [n : u64]) -> Unit #:call)
(define-effect (DmlCheckPageErr) -> i32 #:call)
(define-effect (DmlCheckInterrupt) -> bool #:call)
(define-effect (DmlAllocScopeId) -> u64 #:call)
(define-effect (DmlHasTriggers [tm-tok : u64] [ev : i32]) -> bool #:call)
(define-effect (DmlFkHasChildRefs [tm-tok : u64]) -> bool #:call)
(define-effect (DmlSetHasDeferredFk) -> Unit #:call)
(define-effect (DmlSetLastInsertRowid [rid : i64]) -> Unit #:call)
(define-effect (DmlUpdateHook [tm-tok : u64] [op : i32] [rid : i64]) -> Unit #:call)
(define-effect (DmlReplTag [tm-tok : u64] [mode : i32]
                           [has-old-view : bool] [old-view : (Ref SqlWriteView)]
                           [has-old-row : bool] [old-row : (Ref SqlResultRow)]
                           [has-new-view : bool] [new-view : (Ref SqlWriteView)]) -> Unit #:call)
(define-effect (DmlNonBtreeInsert [tx : (Mut TxState)] [idxs : (Ref SqlIndexes)]
                                  [view : (Ref SqlWriteView)]) -> i32 #:call)
(define-effect (DmlNonBtreeDelete [tx : (Mut TxState)] [idxs : (Ref SqlIndexes)]
                                  [has-view : bool] [view : (Ref SqlWriteView)]
                                  [has-row : bool] [row : (Ref SqlResultRow)]) -> i32 #:call)
(define-effect (DmlCoerceRichCol [tm-tok : u64] [ci : i32] [in : (Ref SqlResultCell)]
                                 [out : (Mut SqlResultCell)] [err-buf : (Mut Bytes)]) -> i32 #:call)
(define-effect (DmlEvalDefaultExpr [tx : (Mut TxState)] [expr : (Ref SqlExpr)]
                                   [out : (Mut SqlResultCell)]) -> i32 #:call)
(define-effect (DmlEvalGenExpr [tx : (Mut TxState)] [tm-tok : u64] [expr : (Ref SqlExpr)]
                               [view : (Ref SqlWriteView)] [has-rowid : bool]
                               [out : (Mut SqlResultCell)]) -> i32 #:call)
(define-effect (DmlEvalGenExprCells [tx : (Mut TxState)] [tm-tok : u64] [expr : (Ref SqlExpr)]
                                    [row : (Ref (Slice SqlResultCell nc))] [nc : u64]
                                    [rowid : i64] [has-rowid : bool]
                                    [out : (Mut SqlResultCell)]) -> i32 #:call)
(define-effect (DmlEvalTableChecks [tx : (Mut TxState)] [tm-tok : u64]
                                   [view : (Ref SqlWriteView)] [cmode : i32]) -> i32 #:call)
(define-effect (DmlFireTriggers [tx : (Mut TxState)] [tm-tok : u64]
                                [timing : i32] [ev : i32] [mask : u64]
                                [has-old-view : bool] [old-view : (Ref SqlWriteView)]
                                [has-old-row : bool] [old-row : (Ref SqlResultRow)] [old-rid : i64]
                                [has-new-view : bool] [new-view : (Ref SqlWriteView)] [new-rid : i64]) -> i32 #:call)
(define-effect (DmlEmitReturning [tx : (Mut TxState)] [has-view : bool] [view : (Ref SqlWriteView)]
                                 [has-row : bool] [row : (Ref SqlResultRow)]) -> i32 #:call)
(define-effect (DmlFkLookup [child-tok : u64] [fk : (Ref SqlForeignKey)]
                            [target : (Mut SqlFkTarget)] [parent : (Mut BvTableMeta)]
                            [needed : bool]) -> i32 #:call)
(define-effect (DmlFkParentActions [tx : (Mut TxState)] [ptm-tok : u64]
                                   [source : (Ref (Slice SqlResultRow src-len))] [src-len : u64] [nr : u64]
                                   [has-old : bool] [old : (Ref SqlWriteView)]
                                   [has-next : bool] [next : (Ref SqlWriteView)]
                                   [has-rows : bool] [rows : (Ref SqlWriteRows)]
                                   [depth : i32] [deleting : bool]) -> i32 #:call)
(define-effect (DmlUpsertTargetWhere [tx : (Mut TxState)] [tm-tok : u64]
                                     [expr : (Ref SqlExpr)] [view : (Ref SqlWriteView)]) -> i32 #:call)
(define-effect (DmlUpsertUpdateWhere [tx : (Mut TxState)] [tm-tok : u64] [expr : (Ref SqlExpr)]
                                     [existing : (Ref SqlWriteView)] [excluded : (Ref SqlWriteView)]
                                     [ups-sid : u64]) -> i32 #:call)
(define-effect (DmlUpsertAssign [tx : (Mut TxState)] [tm-tok : u64] [s : (Mut SqlCandidate)]
                                [uc-idx : u64] [existing : (Ref SqlWriteView)]
                                [excluded : (Ref SqlWriteView)] [ups-sid : u64]) -> i32 #:call)
(define-effect (DmlUpdateAssign [tx : (Mut TxState)] [s : (Mut SqlCandidate)]
                                [old : (Ref SqlResultRow)]
                                [cols : (Ref (Slice SqlResultColumn nc))] [nc : u64]
                                [has-rowid : bool] [scope-id : u64]) -> i32 #:call)
(define-effect (DmlEvalRowExpr [expr : (Ref SqlExpr)] [cols : (Ref SqlResultColumns)]
                               [row : (Ref (Slice SqlResultCell nc))] [nc : u64]
                               [rowid : i64] [has-rowid : bool] [scope-id : u64]
                               [out : (Mut SqlResultCell)]) -> bool #:call)
(define-effect (DmlEvalRowWhere [expr : (Ref SqlExpr)] [cols : (Ref SqlResultColumns)]
                                [row : (Ref (Slice SqlResultCell nc))] [nc : u64]
                                [rowid : i64] [has-rowid : bool] [scope-id : u64]) -> i32 #:call)
(define-effect (DmlCatRetain [cat-tok : u64]) -> Unit #:call)
(define-effect (DmlCatRelease [cat-tok : u64]) -> Unit #:call)
(define-effect (DmlFindSeqTid) -> i32 #:call)
(define-effect (DmlTryInsertSelectSrc [tx : (Mut TxState)] [src-name : (Ref CString)]
                                      [src-alias : (Ref CString)] [dst : (Ref SqlTable)]
                                      [dst-tok : u64] [dst-tid : u32] [dst-idxs : (Ref SqlIndexes)]
                                      [targets : (Ref SqlWriteTargets)] [seq-tid : i32]
                                      [out-changes : (Mut i32)] [out-lid : (Mut i64)]
                                      [out-set-lid : (Mut bool)]) -> i32 #:call)
(define-effect (DmlGetErr) -> i32 #:call)
(define-effect (DmlScanTable [tx : (Mut TxState)] [del-mask : u64]
                             [out-cols : (Mut SqlResultColumns)]
                             [out-rows : (Mut SqlResultRows)]) -> i32 #:call)
(define-effect (DmlExecSelect [tx : (Mut TxState)]
                              [out-cols : (Mut SqlResultColumns)]
                              [out-rows : (Mut SqlResultRows)]) -> i32 #:call)
(define-effect (DmlStageValues [tx : (Mut TxState)] [rows : (Mut SqlWriteRows)]
                               [view : (Mut SqlWriteView)] [actual : (Mut u64)]) -> i32 #:call)

;; ============================================================================
;; Byte / Error Formatting Helpers (0 unsafe)
;; ============================================================================

(define-fn (dml-cstr-len [b : (Ref Bytes)]) -> u64
  (let-view ([(s n) (bytes-slice b)])
    (loop ([i : u64 0]) #:invariant (<= i n)
      (if (and (< i n) (!= (slice-ref s i) 0)) (recur (+! i 1)) i))))

(define-fn (dml-append-lit! [dst : (Mut Bytes)] [lit : (Ref Bytes)]) -> Unit
  (let-view ([(s n) (bytes-slice lit)])
    (when (> n 0) (bytes-append-slice! dst s n))))

(define-fn (dml-append-cstr-bytes! [dst : (Mut Bytes)] [src : (Ref Bytes)]) -> Unit
  (let ([cl (dml-cstr-len src)])
    (let-view ([(s n) (bytes-slice src)])
      (let ([k (min cl n)])
        (when (> k 0)
          (let-view ([sub (sub-slice s 0 k)])
            (bytes-append-slice! dst sub k)))))))

(define-fn (dml-append-cstring! [dst : (Mut Bytes)] [cs : (Ref CString)]) -> Unit
  (when (not (cstring-null? cs))
    (let-view ([(s n) (cstring-view cs)])
      (when (> n 0) (bytes-append-slice! dst s n)))))

(define-fn (dml-append-u64! [dst : (Mut Bytes)] [v : u64]) -> Unit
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

(define-fn (dml-err! [code : i32] [msg : (Ref Bytes)]) -> Unit
  #:effects (DmlSetError)
  (let-view ([(s n) (bytes-slice msg)])
    (perform DmlSetError code s n)))

(define-fn (dml-append-col-name! [dst : (Mut Bytes)] [tm : (Ref SqlTable)] [ci : u64]) -> Unit
  (with-view ([cols tm -> cols])
    (let-view ([(cs cn) (vec-slice cols)])
      (when (< ci cn)
        (let-view ([cm (slice-at cs ci)])
          (with-view ([nm cm -> name]) (dml-append-cstr-bytes! dst nm)))))))

(define-fn (dml-col-strict-type [tm : (Ref SqlTable)] [ci : u64]) -> u8
  (with-view ([cols tm -> cols])
    (let-view ([(cs cn) (vec-slice cols)])
      (if (< ci cn)
          (let-view ([cm (slice-at cs ci)]) (field cm strict-type))
          STRICT_NONE))))

(define-fn (dml-empty-row) -> SqlResultRow
  (SqlResultRow (vec-into-boxed-slice (vec-new #:types (SqlResultCell))) 0 #f))

(define-fn (dml-empty-rows) -> SqlWriteRows
  (sql-write-rows-new 0 0))

(define-fn (dml-empty-targets) -> SqlWriteTargets
  (SqlWriteTargets 0 0 0 0 -1 #t #f #f #f #f #f #f 0
                   (array-repeat (trunc u8 0) 64)
                   (array-repeat 0 64)
                   (array-repeat -1 64)))

(define-fn (dml-tx-delete! [tx : (Mut TxState)] [tid : u32] [rid : i64]) -> i32
  (handle
    (begin (tx-delete tx tid rid) 0)
    [(Conflict) -1]))

(define-fn (dml-tx-idx-delete! [tx : (Mut TxState)] [cid : u32] [pk : (Ref Bytes)]) -> i32
  (handle
    (begin (tx-idx-delete tx cid (bytes-clone pk)) 0)
    [(Conflict) -1]))

(define-fn (dml-table-pk-mask [tm : (Ref SqlTable)]) -> u64
  (with-view ([layout tm -> layout])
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

(define-fn (dml-write-row-present [tx : (Mut TxState)] [tm : (Ref SqlTable)] [tid : u32]
                                  [rid : i64] [pk : (Ref Bytes)]) -> i32
  (if (!= (field (field tm layout) without-rowid) 0)
      (let ([cid (tx-table-clustered-idx tx tid)])
        (if (and (>= cid 0) (> (bytes-len pk) 0))
            (sql-write-present-pk tx (zext u32 cid) pk)
            -1))
      (sql-write-present tx tid rid)))

(define-fn (dml-delete-table-row-key! [tx : (Mut TxState)] [tm : (Ref SqlTable)] [tid : u32]
                                      [rid : i64] [pk : (Ref Bytes)]) -> i32
  (if (!= (field (field tm layout) without-rowid) 0)
      (let ([cid (tx-table-clustered-idx tx tid)])
        (if (and (>= cid 0) (> (bytes-len pk) 0))
            (dml-tx-idx-delete! tx (zext u32 cid) pk)
            -1))
      (dml-tx-delete! tx tid rid)))

(define-fn (dml-fetch-write-row! [rdr : (Mut SqlWriteReader)] [tx : (Mut TxState)]
                                 [without-rid : bool] [rid : i64] [pk : (Ref Bytes)]
                                 [view : (Mut SqlWriteView)]) -> i32
  (if without-rid
      (sql-write-fetch-pk! rdr tx pk view)
      (sql-write-fetch! rdr tx rid view)))

;; ============================================================================
;; 1. Strict Validation, Targets, Column Checks, Put-Row, Errors & Binding
;; ============================================================================

(define-fn (sql-dml-strict-val-ok? [st : u8] [tag : i32] [subtype : u8] [len : u64]) -> bool
  (when (or (= tag SQLITE_NULL) (= st STRICT_NONE) (= st STRICT_ANY)) (return #t))
  (cond
    [(or (= st STRICT_INT) (= st STRICT_INTEGER)) (= tag SQLITE_INTEGER)]
    [(= st STRICT_REAL)  (= tag SQLITE_FLOAT)]
    [(= st STRICT_TEXT)  (= tag SQLITE_TEXT)]
    [(= st STRICT_BLOB)  (= tag SQLITE_BLOB)]
    [(= st STRICT_BOOL)  (and (= tag SQLITE_INTEGER) (= subtype SUBTYPE_BOOL))]
    [(= st STRICT_UUID)  (and (= tag SQLITE_BLOB) (= subtype SUBTYPE_UUID) (= len 16))]
    [(= st STRICT_JSON)  (and (= tag SQLITE_TEXT) (= subtype SUBTYPE_JSON))]
    [(= st STRICT_JSONB) (and (= tag SQLITE_BLOB) (= subtype SUBTYPE_JSONB))]
    [(= st STRICT_ENUM)  (and (= tag SQLITE_TEXT) (= subtype SUBTYPE_ENUM))]
    [(= st STRICT_ARRAY) (and (= tag SQLITE_BLOB) (= subtype SUBTYPE_ARRAY))]
    [else #t]))

(define-fn (dml-strict-val-type-name [vtype : i32]) -> Bytes
  (cond
    [(= vtype SQLITE_INTEGER) (bytes-lit "INT")]
    [(= vtype SQLITE_FLOAT)   (bytes-lit "REAL")]
    [(= vtype SQLITE_TEXT)    (bytes-lit "TEXT")]
    [(= vtype SQLITE_BLOB)    (bytes-lit "BLOB")]
    [else                     (bytes-lit "NULL")]))

(define-fn (dml-strict-col-type-name [st : u8]) -> Bytes
  (cond
    [(= st STRICT_INT)     (bytes-lit "INT")]
    [(= st STRICT_INTEGER) (bytes-lit "INTEGER")]
    [(= st STRICT_REAL)    (bytes-lit "REAL")]
    [(= st STRICT_TEXT)    (bytes-lit "TEXT")]
    [(= st STRICT_BLOB)    (bytes-lit "BLOB")]
    [(= st STRICT_BOOL)    (bytes-lit "BOOLEAN")]
    [(= st STRICT_UUID)    (bytes-lit "UUID")]
    [(= st STRICT_JSON)    (bytes-lit "JSON")]
    [(= st STRICT_JSONB)   (bytes-lit "JSONB")]
    [(= st STRICT_ENUM)    (bytes-lit "ENUM")]
    [(= st STRICT_ARRAY)   (bytes-lit "ARRAY")]
    [else                  (bytes-lit "ANY")]))

(define-fn (dml-err-datatype! [tm : (Ref SqlTable)] [ci : u64] [vtag : i32]) -> Unit
  #:effects (DmlSetError)
  (var [msg : Bytes (bytes-empty)])
  (dml-append-lit! msg (bytes-lit "cannot store "))
  (dml-append-lit! msg (dml-strict-val-type-name vtag))
  (dml-append-lit! msg (bytes-lit " value in "))
  (dml-append-lit! msg (dml-strict-col-type-name (dml-col-strict-type tm ci)))
  (dml-append-lit! msg (bytes-lit " column "))
  (with-view ([tn tm -> name]) (dml-append-cstr-bytes! msg tn))
  (dml-append-lit! msg (bytes-lit "."))
  (dml-append-col-name! msg tm ci)
  (dml-err! DML_CONSTRAINT_DATATYPE msg))

(define-fn (dml-err-notnull! [tm : (Ref SqlTable)] [ci : u64]) -> Unit
  #:effects (DmlSetError)
  (var [msg : Bytes (bytes-empty)])
  (dml-append-lit! msg (bytes-lit "NOT NULL constraint failed: "))
  (with-view ([tn tm -> name]) (dml-append-cstr-bytes! msg tn))
  (dml-append-lit! msg (bytes-lit "."))
  (dml-append-col-name! msg tm ci)
  (dml-err! DML_CONSTRAINT_NOTNULL msg))

(define-fn (dml-err-pk-unique! [tm : (Ref SqlTable)] [ecode : i32]) -> Unit
  #:effects (DmlSetError)
  (if (!= (field (field tm layout) without-rowid) 0)
      (begin
        (var [buf : (Array u8 512) (array-repeat (trunc u8 0) 512)])
        (let-view #:mut ([bs (array-slice buf)])
          (sql-unique-pk-columns! tm bs 512))
        (var [msg : Bytes (bytes-empty)])
        (dml-append-lit! msg (bytes-lit "UNIQUE constraint failed: "))
        (let ([ul (loop ([i : u64 0]) #:invariant (<= i 512)
                    (if (and (< i 512) (!= (array-ref buf i) 0)) (recur (+! i 1)) i))])
          (let ([ul0 (min ul 512)])
            (when (> ul0 0)
              (let-view ([bs (array-slice buf)])
                (let-view ([sub (sub-slice bs 0 ul0)])
                  (bytes-append-slice! msg sub ul0))))))
        (dml-err! DML_CONSTRAINT_PRIMARYKEY msg))
      (let ([ipk (field (field tm layout) int-pk-col)])
        (var [msg : Bytes (bytes-empty)])
        (dml-append-lit! msg (bytes-lit "UNIQUE constraint failed: "))
        (with-view ([tn tm -> name]) (dml-append-cstr-bytes! msg tn))
        (dml-append-lit! msg (bytes-lit "."))
        (if (>= ipk 0)
            (dml-append-col-name! msg tm (zext u64 ipk))
            (dml-append-lit! msg (bytes-lit "rowid")))
        (dml-err! ecode msg))))

(define-fn (dml-err-index-unique! [tm : (Ref SqlTable)] [im : (Ref SqlIndex)]) -> i32
  #:effects (DmlSetError)
  (let ([ecode (if (field im is-pk-autoindex) DML_CONSTRAINT_PRIMARYKEY DML_CONSTRAINT_UNIQUE)])
    (var [buf : (Array u8 512) (array-repeat (trunc u8 0) 512)])
    (let-view #:mut ([bs (array-slice buf)])
      (sql-unique-columns! im tm bs 512))
    (var [msg : Bytes (bytes-empty)])
    (dml-append-lit! msg (bytes-lit "UNIQUE constraint failed: "))
    (let ([ul (loop ([i : u64 0]) #:invariant (<= i 512)
                (if (and (< i 512) (!= (array-ref buf i) 0)) (recur (+! i 1)) i))])
      (let ([ul0 (min ul 512)])
        (when (> ul0 0)
          (let-view ([bs (array-slice buf)])
            (let-view ([sub (sub-slice bs 0 ul0)])
              (bytes-append-slice! msg sub ul0))))))
    (dml-err! ecode msg)
    ecode))

(define-fn (dml-err-missing-collation! [tm : (Ref SqlTable)] [ci : i32]) -> i32
  #:effects (DmlSetError)
  (let ([nc (field (field tm layout) ncols)])
    (if (and (>= ci 0) (< ci nc))
        (begin
          (var [msg : Bytes (bytes-empty)])
          (dml-append-lit! msg (bytes-lit "no such collation sequence: "))
          (with-view ([cols tm -> cols])
            (let-view ([(cs cn) (vec-slice cols)])
              (let ([u (zext u64 ci)])
                (when (< u cn)
                  (let-view ([cm (slice-at cs u)])
                    (with-view ([cnm cm -> custom-name]) (dml-append-cstr-bytes! msg cnm)))))))
          (dml-err! DML_ERROR msg)
          DML_ERROR)
        (begin
          (dml-err! DML_CORRUPT (bytes-lit "invalid column metadata"))
          DML_CORRUPT))))

(define-fn (sql-dml-resolve-targets! [tm : (Ref SqlTable)]
                                     [names : (Ref (Slice CString n))] [n : u64]
                                     [is-insert : bool] [report-err : bool]
                                     [t : (Mut SqlWriteTargets)]) -> bool
  #:effects (DmlSetError)
  (let ([nc (field (field tm layout) ncols)])
    (when (or (> n 64) (< nc 0) (> nc 64))
      (when report-err
        (dml-err! DML_ERROR (if is-insert (bytes-lit "too many columns") (bytes-lit "too many SET clauses"))))
      (return #f))
    (var [rejected : i32 -1])
    (let ([rc (sql-bind-names! t tm names n is-insert rejected)])
      (when (= rc 0) (return #t))
      (when (not report-err) (return #f))
      (cond
        [(= rc 1)
         (var [msg : Bytes (bytes-empty)])
         (if is-insert
             (begin
               (dml-append-lit! msg (bytes-lit "table "))
               (with-view ([tn tm -> name]) (dml-append-cstr-bytes! msg tn))
               (dml-append-lit! msg (bytes-lit " has no column named ")))
             (dml-append-lit! msg (bytes-lit "no such column: ")))
         (let ([cnt (field t count)])
           (when (< cnt n)
             (let-view ([nm (slice-at names cnt)]) (dml-append-cstring! msg nm))))
         (dml-err! DML_ERROR msg)]
        [(= rc 2)
         (var [msg : Bytes (bytes-empty)])
         (dml-append-lit! msg (if is-insert
                                  (bytes-lit "cannot INSERT into generated column \"")
                                  (bytes-lit "cannot UPDATE generated column \"")))
         (let ([rj rejected])
           (when (>= rj 0) (dml-append-col-name! msg tm (zext u64 rj))))
         (dml-append-lit! msg (bytes-lit "\""))
         (dml-err! DML_ERROR msg)]
        [else
         (dml-err! DML_CORRUPT (bytes-lit "invalid column metadata"))])
      #f)))

(define-fn (sql-dml-check-row-columns! [tm : (Ref SqlTable)] [view : (Ref SqlWriteView)]
                                       [mode : i32]) -> i32
  #:effects (DmlSetError)
  (var [col : u64 0])
  (let ([rc (sql-write-view-check! tm view mode col)])
    (let ([c0 col])
      (when (= rc DML_CONSTRAINT_DATATYPE)
        (let ([vtag (if (< c0 64)
                        (field (field (array-ref (field view cells) c0) value) tag)
                        SQLITE_NULL)])
          (dml-err-datatype! tm c0 vtag)))
      (when (= rc DML_CONSTRAINT_NOTNULL)
        (dml-err-notnull! tm c0)))
    rc))

(define-fn (sql-dml-put-table-row! [tx : (Mut TxState)] [tm : (Ref SqlTable)] [tid : u32]
                                   [view : (Ref SqlWriteView)]) -> i32
  #:effects (DmlSetError)
  (let ([nc (field (field tm layout) ncols)])
    (when (or (< nc 0) (!= (field view width) (zext u64 nc))) (return DML_CORRUPT))
    (let ([rc (if (!= (field (field tm layout) without-rowid) 0)
                  (let ([cid (tx-table-clustered-idx tx tid)])
                    (if (>= cid 0) (sql-put-kview! tx (zext u32 cid) view) -1))
                  (sql-put-view! tx tid view))])
      (when (= rc 0) (return DML_OK))
      (when (= rc (- 0 DML_TOOBIG)) (return DML_TOOBIG))
      (when (= rc (- 0 DML_CORRUPT)) (return DML_CORRUPT))
      (when (= rc -1)
        (dml-err! DML_ERROR (bytes-lit "record encode failed"))
        (return DML_ERROR))
      (let ([code (if (field tx read-only) DML_READONLY DML_FULL)])
        (dml-err! code (if (= code DML_READONLY)
                           (bytes-lit "attempt to write a readonly database")
                           (bytes-lit "transaction write failed")))
        code))))

(define-fn (sql-dml-write-scan-error! [status : i32]) -> i32
  #:effects (DmlSetError DmlCheckPageErr)
  (let ([perr (perform DmlCheckPageErr)])
    (when (!= perr DML_OK) (return perr)))
  (when (>= status 0) (return DML_OK))
  (cond
    [(= status -11) (dml-err! DML_CORRUPT   (bytes-lit "corrupt record"))  DML_CORRUPT]
    [(= status -9)  (dml-err! DML_INTERRUPT (bytes-lit "interrupted"))     DML_INTERRUPT]
    [else           (dml-err! DML_ERROR     (bytes-lit "table scan error")) DML_ERROR]))

;; Lets other statements run now and then while a write goes through its rows
;; `r`, and tells whether the statement was cancelled.
(define-fn (dml-row-interrupted? [r : u64]) -> bool
  #:inline always
  #:effects (WriteInterrupted)
  (and (= (bitand r 63) 0) (perform WriteInterrupted)))

(define-fn (dml-rowid-status! [rc : i32]) -> i32
  #:effects (DmlSetError)
  (cond
    [(= rc DML_OK)       (void)]
    [(= rc DML_FULL)     (dml-err! rc (bytes-lit "database or disk is full"))]
    [(= rc DML_MISMATCH) (dml-err! rc (bytes-lit "datatype mismatch"))]
    [(= rc DML_CORRUPT)  (dml-err! rc (bytes-lit "corrupt record"))]
    [(= rc DML_READONLY) (dml-err! rc (bytes-lit "attempt to write a readonly database"))]
    [else                (dml-err! rc (bytes-lit "rowid allocation failed"))])
  rc)

(define-fn (sql-dml-insert-result! [tm : (Ref SqlTable)] [idxs : (Ref SqlIndexes)] [has-idxs : bool]
                                   [r : (Ref SqlInsertResult)] [rc : i32]
                                   [out-changes : (Mut i32)] [out-last-id : (Mut i64)]
                                   [out-set-last-id : (Mut bool)]) -> i32
  #:effects (DmlSetError DmlCheckPageErr)
  (mut-set! out-set-last-id #f)
  (when (and (> (field r changes) 0) (= (field (field tm layout) without-rowid) 0))
    (mut-set! out-last-id (field r last-id))
    (mut-set! out-set-last-id #t))
  (let ([perr (perform DmlCheckPageErr)])
    (when (!= perr DML_OK) (return perr)))
  (when (= rc 0)
    (mut-set! out-changes (trunc i32 (field r changes)))
    (return DML_OK))
  (let ([code (- 0 rc)]
        [stage (field r stage)])
    (when (= stage 1) (return (dml-rowid-status! code)))
    (when (= stage 2)
      (dml-err! code (if (or (= code DML_READONLY) (= code DML_FULL))
                         (bytes-lit "replace delete failed")
                         (bytes-lit "replace conflicting row lookup failed")))
      (return code))
    (cond
      [(= code DML_CONSTRAINT_DATATYPE)
       (dml-err-datatype! tm (field r column) (field r tag))
       code]
      [(= code DML_CONSTRAINT_NOTNULL)
       (dml-err-notnull! tm (field r column))
       code]
      [(or (= code DML_CONSTRAINT_PRIMARYKEY) (= code DML_CONSTRAINT_ROWID))
       (dml-err-pk-unique! tm code)
       code]
      [(= code DML_CONSTRAINT_UNIQUE)
       (let ([sl (field r slot)])
         (if (or (not has-idxs) (< sl 0))
             (sql-dml-write-scan-error! -11)
             (with-view ([ies idxs -> entries])
               (let-view ([(ixs nix) (vec-slice ies)])
                 (let ([su (zext u64 sl)])
                   (if (>= su nix)
                       (sql-dml-write-scan-error! -11)
                       (let-view ([sh (slice-at ixs su)] [im (shared-deref sh)])
                         (dml-err-index-unique! tm im))))))))]
      [(= code DML_READONLY)
       (dml-err! code (bytes-lit "attempt to write a readonly database"))
       code]
      [(= code DML_FULL)
       (dml-err! code (if (= stage 3)
                          (bytes-lit "table truncate failed")
                          (bytes-lit "transaction write failed")))
       code]
      [(= code DML_CORRUPT)
       (dml-err! code (bytes-lit "record decode failed"))
       code]
      [(= code DML_INTERRUPT)
       (dml-err! code (bytes-lit "interrupted"))
       code]
      [else
       (dml-err! code (bytes-lit "insert failed"))
       code])))

(define-fn (sql-dml-indexes-has-non-btree? [idxs : (Ref SqlIndexes)]) -> bool
  (with-view ([ies idxs -> entries])
    (let-view ([(ixs nix) (vec-slice ies)])
      (loop ([i : u64 0]) #:invariant (<= i nix)
        (if (>= i nix)
            #f
            (let ([nb (let-view ([sh (slice-at ixs i)] [im (shared-deref sh)])
                        (!= (field im index-kind) IDX_KIND_BTREE))])
              (if nb #t (recur (+! i 1)))))))))

(define-fn (sql-dml-insert-primary-index? [idxs : (Ref SqlIndexes)]) -> bool
  (with-view ([ies idxs -> entries])
    (let-view ([(ixs nix) (vec-slice ies)])
      (if (!= nix 1)
          #f
          (let-view ([sh (slice-at ixs 0)] [im (shared-deref sh)])
            (and (field im is-unique) (field im is-pk-autoindex)))))))

(define-fn (sql-dml-bind-write-table! [tx : (Ref TxState)] [tm : (Ref SqlTable)] [tid : u32]
                                      [out : (Mut BvTableMeta)]) -> bool
  (let ([nc (field (field tm layout) ncols)]
        [ipk (field (field tm layout) int-pk-col)])
    (when (or (<= nc 0) (> nc 64)) (return #f))
    (var [meta : BvTableMeta (sql-write-table-new tid ipk)])
    (unless (sql-bind-fields! meta tm) (return #f))
    (when (!= (field (field tm layout) without-rowid) 0)
      (let ([cid (tx-table-clustered-idx tx tid)])
        (when (>= cid 0) (sql-bind-clustered! meta cid))))
    (mut-set! out meta)
    #t))

(define-fn (sql-dml-bind-write-indexes! [tx : (Ref TxState)] [tm : (Ref SqlTable)] [tid : u32]
                                        [idxs : (Ref SqlIndexes)] [colls : (Ref SqlCollations)]
                                        [has-targets : bool] [targets : (Mut SqlWriteTargets)]
                                        [read-old : bool] [out-has : (Mut bool)]
                                        [out-err : (Mut i32)]) -> SqlWriteIndexes
  #:effects (DmlSetError)
  (mut-set! out-has #f)
  (mut-set! out-err DML_OK)
  (let ([n (with-view ([ies idxs -> entries]) (vec-len ies))])
    (when (and (= n 0) (not read-old))
      (return (sql-indexes-new 0)))
    (var [plan : SqlWriteIndexes (sql-indexes-new n)])
    (when (> n 0)
      (unless (and (sql-indexes-bind-schema! plan idxs)
                   (or (not has-targets) (sql-indexes-targets! plan targets)))
        (mut-set! out-err DML_CORRUPT)
        (return (sql-indexes-new 0))))
    (when (field tm has-custom)
      (let ([ci (sql-indexes-collations! plan tm colls read-old)])
        (when (>= ci 0)
          (mut-set! out-err (dml-err-missing-collation! tm ci))
          (return (sql-indexes-new 0)))))
    (when (or read-old (!= (field (field tm layout) without-rowid) 0))
      (var [meta : BvTableMeta (bv-table-meta-empty)])
      (unless (and (sql-dml-bind-write-table! tx tm tid meta) (sql-indexes-table! plan meta))
        (mut-set! out-err DML_CORRUPT)
        (return (sql-indexes-new 0))))
    (mut-set! out-has #t)
    plan))

(define-fn (dml-delete-row-from-indexes! [tx : (Mut TxState)] [tm : (Ref SqlTable)] [tid : u32]
                                         [idxs : (Ref SqlIndexes)]
                                         [view : (Ref SqlWriteView)]) -> i32
  #:effects (DmlNonBtreeDelete)
  (let ([n (with-view ([ies idxs -> entries]) (vec-len ies))])
    (when (= n 0) (return 0))
    (var [plan : SqlWriteIndexes (sql-indexes-new n)])
    (unless (sql-indexes-bind-schema! plan idxs) (return -1))
    (when (!= (field (field tm layout) without-rowid) 0)
      (var [meta : BvTableMeta (bv-table-meta-empty)])
      (unless (and (sql-dml-bind-write-table! tx tm tid meta) (sql-indexes-table! plan meta))
        (return -1)))
    (let ([rc (if (sql-indexes-view! plan view #t #f) (sql-indexes-apply! plan tx #t) -1)])
      (when (!= rc 0) (return rc))
      (when (sql-dml-indexes-has-non-btree? idxs)
        (let ([emp (dml-empty-row)])
          (let ([drc (perform DmlNonBtreeDelete tx idxs #t view #f emp)])
            (when (!= drc DML_OK) (return -1)))))
      0)))

;; ============================================================================
;; 2. Affinity, Default / Generated Columns & Candidate Completion
;; ============================================================================

(define-fn (dml-apply-affinity [v : (Ref SqlResultCell)] [aff : u8]) -> SqlResultCell
  (let ([tg (field v tag)])
    (when (or (= tg SQLITE_NULL) (= tg SQLITE_BLOB) (= aff AFF_BLOB))
      (return (sql-cell-clone v)))
    (when (= aff AFF_TEXT)
      (return (if (= tg SQLITE_TEXT) (sql-cell-clone v) (sql-cast AFF_TEXT v))))
    (let ([cell (let-view ([(s n) (sql-cell-bytes v)])
                  (let ([bc (BvCell tg 0 (field v subtype) 0 (bv-num-of tg (field v i) (field v f)) 0 n)])
                    (bv-apply-numeric bc aff s n)))])
      (let ([nt (field cell tag)])
        (if (or (= nt SQLITE_INTEGER) (= nt SQLITE_FLOAT))
            (sql-number-cell cell)
            (sql-cell-clone v))))))

(define-fn (sql-dml-eval-col-default! [tx : (Mut TxState)] [tm : (Ref SqlTable)] [tm-tok : u64]
                                      [ci : i32] [out : (Mut SqlResultCell)]) -> i32
  #:effects (DmlSetError DmlCoerceRichCol DmlEvalDefaultExpr)
  (mut-set! out (sql-null-cell))
  (when (< ci 0) (return DML_OK))
  (let ([u (zext u64 ci)])
    (with-view ([cols tm -> cols])
      (let-view ([(cs cn) (vec-slice cols)])
        (when (>= u cn) (return DML_OK))
        (let-view ([cm (slice-at cs u)])
          (when (not (field cm has-default)) (return DML_OK))
          (let-view ([(ds dn) (optional-box-view (field cm default-expr))])
            (when (= dn 0)
              (with-view ([dv cm -> default-val])
                (mut-set! out (sql-cell-clone dv)))
              (return DML_OK))
            (let-view ([de (slice-at ds 0)])
              (var [raw : SqlResultCell (sql-null-cell)])
              (let ([erc (perform DmlEvalDefaultExpr tx de raw)])
                (when (!= erc DML_OK) (return erc))
                (if (!= (field cm rich-type) RICH_NONE)
                    (begin
                      (var [ebuf : Bytes (bytes-empty)])
                      (var [rco : SqlResultCell (sql-null-cell)])
                      (let ([crc (perform DmlCoerceRichCol tm-tok ci raw rco ebuf)])
                        (when (!= crc DML_OK)
                          (dml-err! DML_CONSTRAINT_DATATYPE
                            (if (> (dml-cstr-len ebuf) 0) ebuf (bytes-lit "invalid default value")))
                          (return DML_CONSTRAINT_DATATYPE))
                        (mut-set! out rco)
                        DML_OK))
                    (begin
                      (mut-set! out (dml-apply-affinity raw (field cm affinity)))
                      DML_OK))))))))))

(define-fn (sql-dml-eval-generated-cols! [tx : (Mut TxState)] [tm : (Ref SqlTable)] [tm-tok : u64]
                                         [row : (Mut (Slice SqlResultCell nc))] [nc : u64]
                                         [rowid : i64] [has-rowid : bool]) -> i32
  #:effects (DmlSetError DmlCoerceRichCol DmlEvalGenExprCells)
  (let ([ngen (field (field tm layout) n-gen-cols)]
        [is-strict (!= (field (field tm layout) is-strict) 0)])
    (when (<= ngen 0) (return DML_OK))
    (let ([ng (min (zext u64 ngen) 64)])
      (for-index ([k ng])
        (let ([ci (array-ref (field (field tm layout) gen-order) k)])
          (when (and (>= ci 0) (< (zext u64 ci) nc))
            (let ([cu (zext u64 ci)])
              (with-view ([cols tm -> cols])
                (let-view ([(cs cn) (vec-slice cols)])
                  (when (< cu cn)
                    (let-view ([cm (slice-at cs cu)])
                      (let-view ([(gs gn) (optional-box-view (field cm gen-expr))])
                        (when (> gn 0)
                          (let-view ([ge (slice-at gs 0)])
                            (var [raw : SqlResultCell (sql-null-cell)])
                            (let ([erc (perform DmlEvalGenExprCells tx tm-tok ge row nc rowid has-rowid raw)])
                              (when (!= erc DML_OK) (return erc))
                              (var [conv : SqlResultCell (sql-null-cell)])
                              (if (!= (field cm rich-type) RICH_NONE)
                                  (begin
                                    (var [ebuf : Bytes (bytes-empty)])
                                    (let ([crc (perform DmlCoerceRichCol tm-tok ci raw conv ebuf)])
                                      (when (!= crc DML_OK)
                                        (dml-err! DML_CONSTRAINT_DATATYPE
                                          (if (> (dml-cstr-len ebuf) 0) ebuf (bytes-lit "invalid generated value")))
                                        (return DML_CONSTRAINT_DATATYPE))))
                                  (set! conv (dml-apply-affinity raw (field cm affinity))))
                              (let ([ok (or (not is-strict)
                                            (let-view ([(bs bn) (sql-cell-bytes conv)])
                                              (sql-dml-strict-val-ok? (field cm strict-type)
                                                                      (field conv tag) (field conv subtype) bn)))]
                                    [vtag (field conv tag)])
                                (slice-set! row cu conv)
                                (when (not ok)
                                  (dml-err-datatype! tm cu vtag)
                                  (return DML_CONSTRAINT_DATATYPE)))))))))))))))
      DML_OK)))

(define-fn (dml-view-cell-to-result [view : (Ref SqlWriteView)] [ci : u64]) -> SqlResultCell
  (when (>= ci 64) (return (sql-null-cell)))
  (let* ([wc (array-ref (field view cells) ci)]
         [bc (field wc value)]
         [tg (field bc tag)]
         [sub (if (!= (field wc subtype) 0) (field wc subtype) (field bc subtype))])
    (cond
      [(= tg SQLITE_INTEGER)
       (SqlResultCell tg #f sub #f (ValNum #:i (field bc ival)) (vec-into-boxed-slice (vec-new #:types (u8))))]
      [(= tg SQLITE_FLOAT)
       (SqlResultCell tg #f sub #f (ValNum #:f (field bc fval)) (vec-into-boxed-slice (vec-new #:types (u8))))]
      [(or (= tg SQLITE_TEXT) (= tg SQLITE_BLOB))
       (let ([off (field bc off)] [len (field bc len)])
         (with-view ([slab view -> slab])
           (let-view ([(s n) (bytes-slice slab)])
             (if (and (<= off n) (<= len (- n off)))
                 (let-view ([part (sub-slice s off len)]) (sql-result-copy tg sub part len))
                 (sql-null-cell)))))]
      [else (sql-null-cell)])))

(define-fn (dml-candidate-feed-cell! [s : (Mut SqlCandidate)] [out : (Mut SqlWriteView)]
                                     [v : (Ref SqlResultCell)]) -> bool
  (let-view ([(ds dn) (sql-cell-bytes v)])
    (sql-candidate-value! s out (field v tag) (field v subtype) (field v i) (field v f) ds dn)))

(define-fn (sql-dml-finish-candidate! [eng : (Ref DbEngine)] [tx : (Mut TxState)]
                                      [tm : (Ref SqlTable)] [tm-tok : u64]
                                      [s : (Mut SqlCandidate)]
                                      [has-values : bool] [values : (Ref SqlWriteRows)]
                                      [src-view : (Mut SqlWriteView)]
                                      [has-src : bool] [src-rows : (Ref SqlResultRows)]
                                      [r : u64] [out : (Mut SqlWriteView)]
                                      [out-alloc : (Mut bool)]) -> i32
  #:effects (DmlSetError DmlCheckPageErr DmlCoerceRichCol DmlEvalDefaultExpr
             DmlEvalGenExpr DmlSetLastInsertRowid)
  (var [res : SqlInsertResult (SqlInsertResult 0 0 0 0 0 0)])
  (let ([emp-ix (sql-schema-indexes-new)])
    (loop ()
      (let ([rc (sql-candidate-next! s eng tx out res out-alloc)])
        (cond
          [(= rc 0) DML_OK]
          [(< rc 0)
           (var [unused-chg : i32 0])
           (var [lid : i64 0])
           (var [set-lid : bool #f])
           (let ([erc (sql-dml-insert-result! tm emp-ix #f res rc unused-chg lid set-lid)])
             (when set-lid (perform DmlSetLastInsertRowid lid))
             erc)]
          [(= rc 2)
           (let ([ok (if has-values
                         (sql-candidate-staged! s values src-view r)
                         (if has-src
                             (with-view ([rs src-rows -> rows])
                               (let-view ([(xs xn) (vec-slice rs)])
                                 (and (< r xn)
                                      (let-view ([row (slice-at xs r)])
                                        (sql-candidate-result! s row)))))
                             #f))])
             (if ok (recur) (sql-dml-write-scan-error! -11)))]
          [(= rc 4)
           (let ([cc (field res column)])
             (let ([in-v (dml-view-cell-to-result out cc)])
               (var [ebuf : Bytes (bytes-empty)])
               (var [coerced : SqlResultCell (sql-null-cell)])
               (let ([crc (perform DmlCoerceRichCol tm-tok (trunc i32 cc) in-v coerced ebuf)])
                 (when (!= crc DML_OK)
                   (dml-err! DML_CONSTRAINT_DATATYPE
                     (if (> (dml-cstr-len ebuf) 0) ebuf (bytes-lit "datatype mismatch")))
                   (return DML_CONSTRAINT_DATATYPE))
                 (if (dml-candidate-feed-cell! s out coerced)
                     (recur)
                     (sql-dml-write-scan-error! -11)))))]
          [(= rc 1)
           (let ([cc (trunc i32 (field res column))])
             (var [raw : SqlResultCell (sql-null-cell)])
             (let ([erc (sql-dml-eval-col-default! tx tm tm-tok cc raw)])
               (when (!= erc DML_OK) (return erc))
               (if (dml-candidate-feed-cell! s out raw)
                   (recur)
                   (sql-dml-write-scan-error! -11))))]
          [else
           ;; rc == 3: generated column
           (let ([cc (field res column)])
             (var [raw : SqlResultCell (sql-null-cell)])
             (var [ge-rc : i32 DML_OK])
             (var [rich-t : u8 RICH_NONE])
             (with-view ([cols tm -> cols])
               (let-view ([(cs cn) (vec-slice cols)])
                 (when (< cc cn)
                   (let-view ([cm (slice-at cs cc)])
                     (set! rich-t (field cm rich-type))
                     (let-view ([(gs gn) (optional-box-view (field cm gen-expr))])
                       (when (> gn 0)
                         (let-view ([ge (slice-at gs 0)])
                           (set! ge-rc (perform DmlEvalGenExpr tx tm-tok ge out #f raw)))))))))
             (when (!= ge-rc DML_OK) (return ge-rc))
             (when (!= rich-t RICH_NONE)
               (var [ebuf : Bytes (bytes-empty)])
               (var [gco : SqlResultCell (sql-null-cell)])
               (let ([gcrc (perform DmlCoerceRichCol tm-tok (trunc i32 cc) raw gco ebuf)])
                 (when (!= gcrc DML_OK)
                   (dml-err! DML_CONSTRAINT_DATATYPE
                     (if (> (dml-cstr-len ebuf) 0) ebuf (bytes-lit "invalid generated value")))
                   (return DML_CONSTRAINT_DATATYPE))
                 (set! raw gco)))
             (if (dml-candidate-feed-cell! s out raw)
                 (recur)
                 (sql-dml-write-scan-error! -11)))])))))

;; ============================================================================
;; 3. Constraint Checking, Conflict Resolution & Row Replacement
;; ============================================================================

(define-fn (sql-dml-delete-replacement! [tx : (Mut TxState)] [tm : (Ref SqlTable)] [tm-tok : u64]
                                        [tid : u32] [idxs : (Ref SqlIndexes)] [rid : i64]
                                        [victim-pk : (Ref Bytes)]
                                        [replacement : (Ref SqlWriteView)]
                                        [need-fk-parent : bool] [has-del-trigs : bool]
                                        [repl-active : bool] [out-existed : (Mut bool)]) -> i32
  #:effects (DmlSetError DmlFireTriggers DmlNonBtreeDelete DmlReplTag DmlFkParentActions)
  (mut-set! out-existed #f)
  (let ([without-rid (!= (field (field tm layout) without-rowid) 0)])
    (var [meta : BvTableMeta (bv-table-meta-empty)])
    (unless (sql-dml-bind-write-table! tx tm tid meta) (return DML_CORRUPT))
    (var [reader : SqlWriteReader (sql-write-reader meta)])
    (var [view : SqlWriteView (sql-write-view-empty)])
    (let ([grc (dml-fetch-write-row! reader tx without-rid rid victim-pk view)])
      (when (= grc 0) (return DML_OK))
      (when (< grc 0)
        (dml-err! (- 0 grc) (if (= grc -1)
                                (bytes-lit "replace row lookup failed")
                                (bytes-lit "replace row decode failed")))
        (return (- 0 grc)))
      (mut-set! out-existed #t)
      (let ([emp-r (dml-empty-row)]
            [emp-v (sql-write-view-empty)])
        (when has-del-trigs
          (let ([bd-rc (perform DmlFireTriggers tx tm-tok TRIG_BEFORE TRIG_DELETE 0
                                #t view #f emp-r rid #f emp-v 0)])
            (when (= bd-rc DML_RAISE_IGNORE) (return DML_SKIP_IGNORE))
            (when (!= bd-rc DML_OK) (return bd-rc))
            (let ([grc2 (dml-fetch-write-row! reader tx without-rid rid victim-pk view)])
              (when (= grc2 0) (return DML_OK))
              (when (< grc2 0)
                (dml-err! (- 0 grc2) (bytes-lit "replace row re-decode failed"))
                (return (- 0 grc2))))))
        (when (!= (dml-delete-row-from-indexes! tx tm tid idxs view) 0)
          (let ([code (if (field tx read-only) DML_READONLY DML_FULL)])
            (dml-err! code (bytes-lit "replace index delete failed"))
            (return code)))
        (let ([drc (with-view ([vpk view -> pk]) (dml-delete-table-row-key! tx tm tid rid vpk))])
          (when (!= drc 0)
            (let ([code (if (field tx read-only) DML_READONLY DML_FULL)])
              (dml-err! code (bytes-lit "replace delete failed"))
              (return code))))
        (when repl-active
          (perform DmlReplTag tm-tok 0 #t view #f emp-r #f emp-v))
        (when need-fk-parent
          (let ([emp-src (vec-new #:types (SqlResultRow))]
                [emp-rows (dml-empty-rows)])
            (let ([fkrc (let-view ([(ss sn) (vec-slice emp-src)])
                          (perform DmlFkParentActions tx tm-tok ss sn 1 #t view #t replacement
                                   #f emp-rows 0 #t))])
              (when (!= fkrc DML_OK) (return fkrc)))))
        (when has-del-trigs
          (let ([ad-rc (perform DmlFireTriggers tx tm-tok TRIG_AFTER TRIG_DELETE 0
                                #t view #f emp-r rid #f emp-v 0)])
            (when (and (!= ad-rc DML_OK) (!= ad-rc DML_RAISE_IGNORE)) (return ad-rc))))
        DML_OK))))

(define-fn (sql-dml-check-constraints! [tx : (Mut TxState)] [tm : (Ref SqlTable)] [tm-tok : u64]
                                       [tid : u32] [idxs : (Ref SqlIndexes)]
                                       [has-plan : bool] [plan : (Mut SqlWriteIndexes)]
                                       [view : (Ref SqlWriteView)] [cmode : i32] [check-ipk : bool]
                                       [need-fk-parent : bool] [has-del-trigs : bool]
                                       [repl-active : bool] [out-replaced-other : (Mut bool)]) -> i32
  #:effects (DmlSetError DmlCheckPageErr DmlFireTriggers DmlNonBtreeDelete DmlReplTag
             DmlFkParentActions WriteInterrupted SqlCollate)
  (mut-set! out-replaced-other #f)
  (let ([rowid (field view id)]
        [without-rid (!= (field (field tm layout) without-rowid) 0)]
        [n-idxs (with-view ([ies idxs -> entries]) (vec-len ies))])
    (let ([crc (sql-dml-check-row-columns! tm view cmode)])
      (when (!= crc DML_OK) (return crc)))
    (let ([has-nb (sql-dml-indexes-has-non-btree? idxs)])
      (let ([need-hooks (and (= cmode CONFLICT_REPLACE)
                             (or need-fk-parent has-del-trigs has-nb repl-active))])
        (when (and (= cmode CONFLICT_REPLACE) (not need-hooks))
          (when (and (= n-idxs 0) (not without-rid))
            (when check-ipk
              (mut-set! out-replaced-other (= (sql-write-present tx tid rowid) 1)))
            (return DML_OK))
          (when (and without-rid (not has-plan))
            (when check-ipk
              (mut-set! out-replaced-other
                        (= (with-view ([vpk view -> pk]) (dml-write-row-present tx tm tid 0 vpk)) 1)))
            (return DML_OK))
          (var [reuse : i64 0])
          (let ([rc (sql-indexes-replace! plan tx rowid check-ipk #f reuse)])
            (when (= rc -9) (return (sql-dml-write-scan-error! rc)))
            (when (< rc 0)
              (dml-err! (- 0 rc) (if (or (= rc -8) (= rc -13))
                                     (bytes-lit "replace delete failed")
                                     (bytes-lit "replace conflicting row lookup failed")))
              (return (- 0 rc)))
            (when (= rc 1) (mut-set! out-replaced-other #t))
            (return DML_OK)))
        (when check-ipk
          (if need-hooks
              (begin
                (var [existed : bool #f])
                (let ([drc (with-view ([vpk view -> pk])
                             (sql-dml-delete-replacement! tx tm tm-tok tid idxs rowid vpk view
                                                          need-fk-parent has-del-trigs repl-active existed))])
                  (when existed (mut-set! out-replaced-other #t))
                  (when (!= drc DML_OK) (return drc))))
              (when (= (with-view ([vpk view -> pk]) (dml-write-row-present tx tm tid rowid vpk)) 1)
                (when (= cmode CONFLICT_IGNORE) (return DML_SKIP_IGNORE))
                (let ([ecode (if (or without-rid (>= (field (field tm layout) int-pk-col) 0))
                                 DML_CONSTRAINT_PRIMARYKEY DML_CONSTRAINT_ROWID)])
                  (dml-err-pk-unique! tm ecode)
                  (return ecode)))))
        (when (and has-plan (> n-idxs 0))
          (var [from : u64 0])
          (var [hit-pk : Bytes (bytes-empty)])
          (loop ()
            (let ([f0 from])
              (when (< f0 n-idxs)
                (var [crid : i64 0])
                (let ([i (sql-indexes-next-pk! plan tx f0 crid hit-pk)])
                  (cond
                    [(= i -1) (void)]
                    [(< i -2) (return (sql-dml-write-scan-error! i))]
                    [(or (< i 0) (>= (zext u64 i) n-idxs))
                     (dml-err! DML_ERROR (bytes-lit "index uniqueness lookup failed"))
                     (return DML_ERROR)]
                    [else
                     (set! from (+! (zext u64 i) 1))
                     (when (= cmode CONFLICT_IGNORE) (return DML_SKIP_IGNORE))
                     (when (!= cmode CONFLICT_REPLACE)
                       (let ([iu (zext u64 i)])
                         (with-view ([ies idxs -> entries])
                           (let-view ([(ixs nix) (vec-slice ies)])
                             (if (< iu nix)
                                 (let-view ([sh (slice-at ixs iu)] [im (shared-deref sh)])
                                   (return (dml-err-index-unique! tm im)))
                                 (return DML_CORRUPT))))))
                     (var [unused-ex : bool #f])
                     (let ([drc (sql-dml-delete-replacement! tx tm tm-tok tid idxs crid hit-pk view
                                                             need-fk-parent has-del-trigs repl-active unused-ex)])
                       (when (!= drc DML_OK) (return drc))
                       (mut-set! out-replaced-other #t)
                       (recur))]))))))
        DML_OK))))

(define-fn (sql-dml-replace-table-row! [tx : (Mut TxState)] [tm : (Ref SqlTable)] [tm-tok : u64]
                                       [tid : u32] [idxs : (Ref SqlIndexes)]
                                       [has-plan : bool] [plan : (Mut SqlWriteIndexes)]
                                       [old : (Ref SqlWriteView)] [view : (Ref SqlWriteView)]
                                       [cascade : bool] [need-fk-parent : bool]
                                       [has-del-trigs : bool] [repl-active : bool]) -> i32
  #:effects (DmlSetError DmlCheckPageErr DmlFireTriggers DmlNonBtreeInsert DmlNonBtreeDelete
             DmlReplTag DmlFkParentActions WriteInterrupted SqlCollate)
  (let ([old-id (field old id)]
        [new-id (field view id)]
        [without-rid (!= (field (field tm layout) without-rowid) 0)]
        [has-nb (sql-dml-indexes-has-non-btree? idxs)]
        [emp-r  (dml-empty-row)]
        [emp-v  (sql-write-view-empty)])
    (when has-plan
      (when (or (not (sql-indexes-view! plan old #t #f))
                (!= (sql-indexes-apply! plan tx #t) 0))
        (dml-err! DML_FULL (if cascade (bytes-lit "index delete failed") (bytes-lit "upsert index delete failed")))
        (return DML_FULL))
      (unless (sql-indexes-view! plan view #f #f) (return DML_CORRUPT)))
    (when has-nb
      (let ([dnb (perform DmlNonBtreeDelete tx idxs #t old #f emp-r)])
        (when (!= dnb DML_OK) (return dnb))))
    (let ([key-changed (if without-rid
                           (with-view ([opk old -> pk] [npk view -> pk]) (not (bytes-eq opk npk)))
                           (!= new-id old-id))])
      (var [unused-ro : bool #f])
      (let ([rc (sql-dml-check-constraints! tx tm tm-tok tid idxs has-plan plan view
                                            CONFLICT_ABORT key-changed need-fk-parent has-del-trigs
                                            repl-active unused-ro)])
        (when (!= rc DML_OK) (return rc)))
      (when key-changed
        (let ([drc (with-view ([opk old -> pk]) (dml-delete-table-row-key! tx tm tid old-id opk))])
          (when (!= drc 0)
            (when cascade (dml-err! DML_FULL (bytes-lit "cascade row delete failed")))
            (return DML_FULL)))
        (when (and repl-active (not without-rid))
          (perform DmlReplTag tm-tok 0 #t old #f emp-r #f emp-v)))
      (let ([prc (sql-dml-put-table-row! tx tm tid view)])
        (when (!= prc DML_OK) (return prc)))
      (when repl-active
        (if (not key-changed)
            (perform DmlReplTag tm-tok 1 #t old #f emp-r #t view)
            (when without-rid
              (perform DmlReplTag tm-tok 2 #t old #f emp-r #f emp-v))))
      (when (and has-plan (!= (sql-indexes-apply! plan tx #f) 0))
        (when cascade (dml-err! DML_FULL (bytes-lit "cascade index insert failed")))
        (return DML_FULL))
      (when has-nb
        (let ([inb (perform DmlNonBtreeInsert tx idxs view)])
          (when (!= inb DML_OK) (return inb))))
      DML_OK)))

(define-fn (sql-dml-write-insert-row! [tx : (Mut TxState)] [tm : (Ref SqlTable)] [tm-tok : u64]
                                      [tid : u32] [idxs : (Ref SqlIndexes)]
                                      [has-plan : bool] [plan : (Mut SqlWriteIndexes)]
                                      [conflict : i32] [view : (Ref SqlWriteView)]
                                      [rowid-was-alloc : bool] [need-fk-parent : bool]
                                      [has-del-trigs : bool] [repl-active : bool]) -> i32
  #:effects (DmlSetError DmlCheckPageErr DmlFireTriggers DmlNonBtreeInsert DmlNonBtreeDelete
             DmlReplTag DmlFkParentActions WriteInterrupted SqlCollate)
  (var [unused-ro : bool #f])
  (let ([rc (sql-dml-check-constraints! tx tm tm-tok tid idxs has-plan plan view
                                        conflict (not rowid-was-alloc) need-fk-parent has-del-trigs
                                        repl-active unused-ro)])
    (when (!= rc DML_OK) (return rc)))
  (let ([prc (sql-dml-put-table-row! tx tm tid view)])
    (when (!= prc DML_OK) (return prc)))
  (when (and has-plan (!= (sql-indexes-apply! plan tx #f) 0))
    (let ([code (if (field tx read-only) DML_READONLY DML_FULL)])
      (dml-err! code (if (= code DML_READONLY)
                         (bytes-lit "attempt to write a readonly database")
                         (bytes-lit "transaction write failed")))
      (return code)))
  (when (sql-dml-indexes-has-non-btree? idxs)
    (let ([inb (perform DmlNonBtreeInsert tx idxs view)])
      (when (!= inb DML_OK) (return inb))))
  DML_OK)

;; ============================================================================
;; 4. Foreign Key Engine (Child Check, Deferred Verify & Parent Cascades)
;; ============================================================================

(define-fn (dml-fk-child-status! [rc : i32] [deferred : bool]) -> i32
  #:effects (DmlSetError DmlCheckPageErr DmlSetHasDeferredFk)
  (when deferred (perform DmlSetHasDeferredFk))
  (when (< rc 0) (return (sql-dml-write-scan-error! rc)))
  (when (= rc DML_CONSTRAINT_FOREIGNKEY)
    (dml-err! rc (bytes-lit "FOREIGN KEY constraint failed")))
  rc)

(define-fn (sql-dml-fk-check-child-row! [tx : (Mut TxState)] [tm : (Ref SqlTable)] [tm-tok : u64]
                                        [tid : u32] [view : (Ref SqlWriteView)]
                                        [refresh : bool] [in-tx : bool] [defer-all : bool]) -> i32
  #:effects (DmlSetError DmlCheckPageErr DmlSetHasDeferredFk DmlFkLookup WriteInterrupted SqlCollate)
  (let ([nfks (with-view ([fs tm -> fks]) (vec-len fs))])
    (when (= nfks 0) (return DML_OK))
    (var [deferred : bool #f])
    (let ([rc (handle
                (sql-fk-check! tx tm tid view refresh in-tx defer-all deferred)
                [(FkParent fk target parent needed)
                 (perform DmlFkLookup tm-tok fk target parent needed)])])
      (dml-fk-child-status! rc deferred))))

(define-fn (sql-dml-fk-verify-table! [tx : (Mut TxState)] [tm : (Ref SqlTable)] [tm-tok : u64]
                                     [tid : u32]) -> i32
  #:effects (DmlSetError DmlCheckPageErr DmlCheckInterrupt DmlSetHasDeferredFk
             DmlFkLookup WriteInterrupted SqlCollate)
  (when (<= (field (field tm layout) n-fks) 0) (return DML_OK))
  (var [meta : BvTableMeta (bv-table-meta-empty)])
  (unless (sql-dml-bind-write-table! tx tm tid meta) (return DML_CORRUPT))
  (var [walk : SqlWriteWalk (sql-write-walk! tx meta #xffffffffffffffff)])
  (var [view : SqlWriteView (sql-write-view-empty)])
  (var [finished : bool #f])
  (loop ()
    (when finished (return DML_OK))
    (when (perform DmlCheckInterrupt) (return DML_INTERRUPT))
    (let ([step (handle
                  (sql-fk-verify! tx tm walk view finished)
                  [(FkParent fk target parent needed)
                   (perform DmlFkLookup tm-tok fk target parent needed)])])
      (let ([rc (if (and finished (= step 0))
                    (sql-dml-write-scan-error! 0)
                    (dml-fk-child-status! step #f))])
        (if (= rc DML_OK) (recur) rc)))))

(define-fn (dml-fk-child-still-matches? [tx : (Mut TxState)] [ctm : (Ref SqlTable)] [ctid : u32]
                                        [fk : (Ref SqlForeignKey)] [id : i64]
                                        [child-pk : (Ref Bytes)]
                                        [plan : (Mut SqlCascade)] [parent : u64]) -> bool
  #:effects (SqlCollate)
  (var [meta : BvTableMeta (bv-table-meta-empty)])
  (unless (sql-dml-bind-write-table! tx ctm ctid meta) (return #t))
  (let ([nc (min (zext u64 (if (< (field fk n-cols) 0) 0 (field fk n-cols))) 16)])
    (with-view ([ccols fk -> child-cols array-slice])
      (let-view ([csub (sub-slice ccols 0 nc)])
        (if (!= (field (field ctm layout) without-rowid) 0)
            (sql-cascade-still-pk! plan tx meta csub nc child-pk parent)
            (sql-cascade-still! plan tx meta csub nc id parent))))))

(define-fn (dml-fk-apply-child-update! [tx : (Mut TxState)] [ctm : (Ref SqlTable)] [ctm-tok : u64]
                                       [ctid : u32] [cat-idxs : (Ref SqlIndexes)]
                                       [colls : (Ref SqlCollations)]
                                       [old : (Ref SqlWriteView)] [view : (Ref SqlWriteView)]
                                       [upd-mask : u64] [depth : i32]
                                       [in-tx : bool] [defer-all : bool] [repl-active : bool]
                                       [out-ignored : (Mut bool)]) -> i32
  #:effects (DmlSetError DmlCheckPageErr DmlHasTriggers DmlFkHasChildRefs DmlSetHasDeferredFk
             DmlFireTriggers DmlEvalTableChecks DmlNonBtreeInsert DmlNonBtreeDelete DmlReplTag
             DmlFkLookup DmlFkParentActions WriteInterrupted SqlCollate)
  (mut-set! out-ignored #f)
  (let ([c-rid (field old id)]
        [new-rid (field view id)]
        [emp-r (dml-empty-row)])
    (let ([bu-rc (perform DmlFireTriggers tx ctm-tok TRIG_BEFORE TRIG_UPDATE upd-mask
                          #t old #f emp-r c-rid #t view new-rid)])
      (when (= bu-rc DML_RAISE_IGNORE)
        (mut-set! out-ignored #t)
        (return DML_OK))
      (when (!= bu-rc DML_OK) (return bu-rc)))
    (when (= (with-view ([opk old -> pk]) (dml-write-row-present tx ctm ctid c-rid opk)) 0)
      (return DML_OK))
    (let ([nn-rc (sql-dml-check-row-columns! ctm view CONFLICT_ABORT)])
      (when (!= nn-rc DML_OK) (return nn-rc)))
    (let ([chk-rc (perform DmlEvalTableChecks tx ctm-tok view CONFLICT_ABORT)])
      (when (!= chk-rc DML_OK) (return chk-rc)))
    (let ([cidxs (sql-table-indexes cat-idxs ctm)])
      (var [dummy-t : SqlWriteTargets (dml-empty-targets)])
      (var [has-plan : bool #f])
      (var [berr : i32 DML_OK])
      (var [plan : SqlWriteIndexes
             (sql-dml-bind-write-indexes! tx ctm ctid cidxs colls #f dummy-t #f has-plan berr)])
      (when (!= berr DML_OK) (return berr))
      (let ([has-del-trigs (perform DmlHasTriggers ctm-tok TRIG_DELETE)]
            [need-fk-p     (perform DmlFkHasChildRefs ctm-tok)])
        (let ([wrc (sql-dml-replace-table-row! tx ctm ctm-tok ctid cidxs has-plan plan old view
                                               #t need-fk-p has-del-trigs repl-active)])
          (when (!= wrc DML_OK) (return wrc)))))
    (let ([emp-src (vec-new #:types (SqlResultRow))]
          [emp-rows (dml-empty-rows)])
      (let ([fkrc (let-view ([(ss sn) (vec-slice emp-src)])
                    (perform DmlFkParentActions tx ctm-tok ss sn 1 #t old #t view
                             #f emp-rows (+ depth 1) #f))])
        (when (!= fkrc DML_OK) (return fkrc))))
    (let ([fkrc2 (sql-dml-fk-check-child-row! tx ctm ctm-tok ctid view #t in-tx defer-all)])
      (when (!= fkrc2 DML_OK) (return fkrc2)))
    (let ([au-rc (perform DmlFireTriggers tx ctm-tok TRIG_AFTER TRIG_UPDATE upd-mask
                          #t old #f emp-r c-rid #t view new-rid)])
      (when (and (!= au-rc DML_OK) (!= au-rc DML_RAISE_IGNORE)) (return au-rc)))
    DML_OK))

(define-fn (dml-fk-delete-child! [tx : (Mut TxState)] [ctm : (Ref SqlTable)] [ctm-tok : u64]
                                 [ctid : u32] [cat-idxs : (Ref SqlIndexes)]
                                 [fk : (Ref SqlForeignKey)] [view : (Ref SqlWriteView)]
                                 [depth : i32] [plan : (Mut SqlCascade)] [parent : u64]
                                 [repl-active : bool]) -> i32
  #:effects (DmlSetError DmlFireTriggers DmlNonBtreeDelete DmlReplTag DmlFkParentActions SqlCollate)
  (let ([id (field view id)]
        [emp-r (dml-empty-row)]
        [emp-v (sql-write-view-empty)])
    (let ([rc (perform DmlFireTriggers tx ctm-tok TRIG_BEFORE TRIG_DELETE 0
                       #t view #f emp-r id #f emp-v 0)])
      (when (= rc DML_RAISE_IGNORE)
        (unless (with-view ([vpk view -> pk]) (dml-fk-child-still-matches? tx ctm ctid fk id vpk plan parent))
          (return DML_OK))
        (dml-err! DML_CONSTRAINT_FOREIGNKEY (bytes-lit "FOREIGN KEY constraint failed"))
        (return DML_CONSTRAINT_FOREIGNKEY))
      (when (!= rc DML_OK) (return rc)))
    (when (= (with-view ([vpk view -> pk]) (dml-write-row-present tx ctm ctid id vpk)) 0)
      (return DML_OK))
    (let ([cidxs (sql-table-indexes cat-idxs ctm)])
      (when (!= (dml-delete-row-from-indexes! tx ctm ctid cidxs view) 0)
        (dml-err! DML_FULL (bytes-lit "cascade index delete failed"))
        (return DML_FULL)))
    (let ([drc (with-view ([vpk view -> pk]) (dml-delete-table-row-key! tx ctm ctid id vpk))])
      (when (!= drc 0)
        (dml-err! DML_FULL (bytes-lit "cascade delete failed"))
        (return DML_FULL)))
    (when repl-active (perform DmlReplTag ctm-tok 0 #t view #f emp-r #f emp-v))
    (let ([emp-src (vec-new #:types (SqlResultRow))]
          [emp-rows (dml-empty-rows)])
      (let ([fkrc (let-view ([(ss sn) (vec-slice emp-src)])
                    (perform DmlFkParentActions tx ctm-tok ss sn 1 #t view #f emp-v
                             #f emp-rows (+ depth 1) #t))])
        (when (!= fkrc DML_OK) (return fkrc))))
    (let ([rc2 (perform DmlFireTriggers tx ctm-tok TRIG_AFTER TRIG_DELETE 0
                        #t view #f emp-r id #f emp-v 0)])
      (if (= rc2 DML_RAISE_IGNORE) DML_OK rc2))))

(define-fn (sql-dml-fk-exec-one-fk! [eng : (Ref DbEngine)] [tx : (Mut TxState)]
                                    [ptm : (Ref SqlTable)] [ptid : u32]
                                    [ctm : (Ref SqlTable)] [ctm-tok : u64] [ctid : u32]
                                    [fk-idx : u64]
                                    [cat-idxs : (Ref SqlIndexes)] [colls : (Ref SqlCollations)]
                                    [source : (Ref (Slice SqlResultRow src-len))] [src-len : u64] [nr : u64]
                                    [has-old : bool] [old : (Ref SqlWriteView)]
                                    [has-next : bool] [next-in : (Ref SqlWriteView)]
                                    [has-rows : bool] [rows : (Ref SqlWriteRows)]
                                    [depth : i32] [deleting : bool]
                                    [in-tx : bool] [defer-all : bool] [repl-active : bool]) -> i32
  #:effects (DmlSetError DmlCheckPageErr DmlHasTriggers DmlFkHasChildRefs DmlSetHasDeferredFk
             DmlSetLastInsertRowid DmlCoerceRichCol DmlEvalDefaultExpr DmlEvalGenExpr
             DmlEvalTableChecks DmlFireTriggers DmlNonBtreeInsert DmlNonBtreeDelete
             DmlReplTag DmlFkLookup DmlFkParentActions WriteInterrupted SqlCollate)
  (let ([ctm-nc (field (field ctm layout) ncols)])
    (when (<= ctm-nc 0) (return DML_OK))
    (with-view ([fks ctm -> fks])
      (let-view ([(fs fn) (vec-slice fks)])
        (when (>= fk-idx fn) (return DML_OK))
        (let-view ([fk (slice-at fs fk-idx)])
          (var [target : SqlFkTarget (SqlFkTarget 0 (array-repeat 0 16) (array-repeat 0 16) (array-repeat 0 16))])
          (let ([trc (sql-fk-target! target cat-idxs ptm fk (zext u64 ctm-nc) colls)])
            (when (< trc 0) (return (dml-err-missing-collation! ptm (- -1 trc))))
            (when (= trc DML_ERROR)
              (var [msg : Bytes (bytes-empty)])
              (dml-append-lit! msg (bytes-lit "foreign key mismatch - \""))
              (with-view ([cn ctm -> name]) (dml-append-cstr-bytes! msg cn))
              (dml-append-lit! msg (bytes-lit "\" referencing \""))
              (with-view ([pn ptm -> name]) (dml-append-cstr-bytes! msg pn))
              (dml-append-lit! msg (bytes-lit "\""))
              (dml-err! DML_ERROR msg)
              (return DML_ERROR))
            (when (!= trc DML_OK) (return trc)))
          (let ([tw (min (field target width) 16)])
            (var [plan : SqlCascade
                   (with-view ([ta target -> aff array-slice] [tc target -> coll array-slice])
                     (let-view ([asub (sub-slice ta 0 tw)] [csub (sub-slice tc 0 tw)])
                       (sql-cascade-new asub csub tw nr)))])
            (var [batch-next : SqlWriteView (sql-write-view-empty)])
            (when (and has-rows has-next)
              (set-field! batch-next width (field next-in width))
              (with-view ([sb next-in -> slab])
                (bytes-append! (field batch-next slab) sb)))
            (let* ([use-next (and has-next (or (not deleting) (= (field fk on-delete) FK_NO_ACTION)))]
                   [emp-v (sql-write-view-empty)]
                   [staged : bool
                    (cond
                      [has-rows
                       (sql-cascade-batch! plan target source src-len rows batch-next)]
                      [has-old
                       (if use-next
                           (and (> (field next-in width) 0) (sql-cascade-views! plan target old next-in))
                           (sql-cascade-views! plan target old emp-v))]
                      [(> src-len 0)
                       (let-view ([s0 (slice-at source 0)])
                         (if use-next
                             (and (> (field next-in width) 0) (sql-cascade-result! plan target s0 next-in))
                             (sql-cascade-result! plan target s0 emp-v)))]
                      [else #f])])
              (let ([cnt (sql-cascade-count plan)])
                (when (or (< cnt 0) (not staged)) (return DML_CORRUPT))
                (when (= cnt 0) (return DML_OK))))
            ;; Snapshot matching child rows before triggers can modify the table
            (var [children : SqlWriteRows (sql-write-rows-new (zext u64 ctm-nc) 0)])
            (var [child-view : SqlWriteView (sql-write-view-empty)])
            (var [cmeta : BvTableMeta (bv-table-meta-empty)])
            (unless (sql-dml-bind-write-table! tx ctm ctid cmeta) (return DML_CORRUPT))
            (let* ([fk-nc (min (zext u64 (if (< (field fk n-cols) 0) 0 (field fk n-cols))) 16)]
                   [n-raw (with-view ([ccols fk -> child-cols array-slice])
                            (let-view ([csub (sub-slice ccols 0 fk-nc)])
                              (sql-cascade-scan! plan tx cmeta csub fk-nc children)))])
              (let ([src (sql-dml-write-scan-error! (if (< n-raw 0) (trunc i32 n-raw) 0))])
                (when (!= src DML_OK) (return src)))
              (unless (sql-write-rows-seal! children child-view) (return DML_CORRUPT))
              (let* ([n-ch (zext u64 n-raw)]
                     [action (if deleting (field fk on-delete) (field fk on-update))]
                     [need-cand (and (> n-ch 0)
                                     (or (= action FK_SET_NULL) (= action FK_SET_DEFAULT)
                                         (and (not deleting) (= action FK_CASCADE))))])
                (var [updates : SqlWriteTargets (dml-empty-targets)])
                (var [cand-opt : (OptionalBox SqlCandidate) (box-empty #:types (SqlCandidate))])
                (var [updated : SqlWriteView (sql-write-view-empty)])
                (when need-cand
                  (let ([bound (with-view ([ccols fk -> child-cols array-slice])
                                 (let-view ([csub (sub-slice ccols 0 tw)])
                                   (sql-bind-targets! updates ctm csub tw #f)))])
                    (cond
                      [(= bound 0)
                       (set! cand-opt (box-present (sql-candidate-new ctm updates ctid CONFLICT_ABORT -1)))]
                      [(= bound 2)
                       (let ([uc (field updates count)])
                         (var [msg : Bytes (bytes-empty)])
                         (dml-append-lit! msg (bytes-lit "cannot UPDATE generated column \""))
                         (when (< uc 16)
                           (let ([ci (array-ref (field fk child-cols) uc)])
                             (when (>= ci 0) (dml-append-col-name! msg ctm (zext u64 ci)))))
                         (dml-append-lit! msg (bytes-lit "\""))
                         (dml-err! DML_ERROR msg)
                         (return DML_ERROR))]
                      [else (return DML_CORRUPT)])))
                (let ([emp-src-r (SqlResultRows (vec-new #:types (SqlResultRow)))]
                      [emp-rows2 (dml-empty-rows)])
                  (var [emp-sv : SqlWriteView (sql-write-view-empty)])
                  (for-index ([i n-ch])
                    (let ([p-raw (sql-cascade-match plan i)])
                      (when (or (< p-raw 0) (>= (zext u64 p-raw) nr)) (return DML_CORRUPT))
                      (let ([p (zext u64 p-raw)])
                        (when (and has-rows (= action FK_CASCADE)
                                   (not (sql-write-rows-get! rows p batch-next)))
                          (return DML_CORRUPT))
                        (unless (sql-write-rows-get! children i child-view) (return DML_CORRUPT))
                        (let ([c-rid (field child-view id)])
                          (var [handled : bool #f])
                          (when deleting
                            (if (= (with-view ([cpk child-view -> pk])
                                     (dml-write-row-present tx ctm ctid c-rid cpk)) 0)
                                (set! handled #t)
                                (when (= action FK_CASCADE)
                                  (let ([drc (dml-fk-delete-child! tx ctm ctm-tok ctid cat-idxs fk
                                                                   child-view depth plan p repl-active)])
                                    (when (!= drc DML_OK) (return drc)))
                                  (set! handled #t))))
                          (when (and (not handled) (not (box-empty? cand-opt)))
                            (var [c-err : i32 DML_OK])
                            (var [alloc : bool #f])
                            (let-view #:mut ([(cs cn) (optional-box-mut-view cand-opt)])
                              (when (> cn 0)
                                (let-view #:mut ([cand (slice-at cs 0)])
                                  (if (not (sql-candidate-child! cand updated child-view action))
                                      (set! c-err DML_CORRUPT)
                                      (if (and (= action FK_CASCADE)
                                               (not (if has-rows
                                                        (sql-cascade-values! cand updated target batch-next)
                                                        (sql-cascade-values! cand updated target next-in))))
                                          (set! c-err DML_CORRUPT)
                                          (set! c-err (sql-dml-finish-candidate!
                                                        eng tx ctm ctm-tok cand
                                                        #f emp-rows2 emp-sv #f emp-src-r 0 updated alloc)))))))
                            (when (!= c-err DML_OK) (return c-err))
                            (var [ignored : bool #f])
                            (let ([urc (dml-fk-apply-child-update!
                                         tx ctm ctm-tok ctid cat-idxs colls child-view updated
                                         (field updates mask) depth in-tx defer-all repl-active ignored)])
                              (when (!= urc DML_OK) (return urc))
                              (when (or (not ignored)
                                        (not (with-view ([cpk child-view -> pk])
                                               (dml-fk-child-still-matches? tx ctm ctid fk c-rid cpk plan p))))
                                (set! handled #t))))
                          (when (not handled)
                            (when (= action FK_NO_ACTION)
                              (when (not deleting)
                                (let ([found (sql-cascade-recheck! plan i tx ptm ptid target)])
                                  (when (< found 0) (return (sql-dml-write-scan-error! found)))
                                  (when (= found 1) (set! handled #t))))
                              (when (and (not handled) in-tx (or defer-all (field fk initially-deferred)))
                                (perform DmlSetHasDeferredFk)
                                (set! handled #t)))
                            (when (not handled)
                              (dml-err! DML_CONSTRAINT_FOREIGNKEY (bytes-lit "FOREIGN KEY constraint failed"))
                              (return DML_CONSTRAINT_FOREIGNKEY))))))))
                DML_OK))))))))

;; ============================================================================
;; 5. UPSERT Conflict Probing
;; ============================================================================

(define-fn (sql-dml-probe-upsert-conflicts! [tx : (Mut TxState)] [tm : (Ref SqlTable)] [tm-tok : u64]
                                            [tid : u32] [has-plan : bool] [plan : (Mut SqlWriteIndexes)]
                                            [rowid : i64] [proposed-pk : (Ref Bytes)] [check-ipk : bool]
                                            [upserts : (Ref (Slice SqlUpsert nu))] [nu : u64]
                                            [reader : (Mut SqlWriteReader)] [view : (Mut SqlWriteView)]
                                            [out-rid : (Mut i64)] [out-pk : (Mut Bytes)]
                                            [out-which : (Mut i32)]) -> i32
  #:effects (DmlSetError DmlCheckPageErr DmlUpsertTargetWhere WriteInterrupted SqlCollate)
  (mut-set! out-which -1)
  (let ([without-rid (!= (field (field tm layout) without-rowid) 0)])
    (var [hits : SqlWriteConflicts (sql-conflicts-new)])
    (when check-ipk
      (if without-rid
          (let ([cid (tx-table-clustered-idx tx tid)]
                [npk (min (zext u64 (field (field tm layout) n-pk-cols)) 16)])
            (when (or (< cid 0) (= npk 0)) (return -1))
            (let ([ok (with-view ([pks tm -> layout pk-cols array-slice])
                        (let-view ([sub (sub-slice pks 0 npk)])
                          (sql-conflict-clustered-pk! hits tx (zext u32 cid) proposed-pk sub npk)))])
              (when (not ok) (return -1))))
          (when (not (sql-conflict-primary! hits tx tid rowid (field (field tm layout) int-pk-col)))
            (return -1))))
    (when has-plan
      (let ([rc (sql-indexes-conflicts! plan tx hits)])
        (when (< rc 0)
          (when (!= rc -2) (ignore (sql-dml-write-scan-error! rc)))
          (return -1))))
    (var [which : u64 0])
    (var [cursor : u64 0])
    (var [rid : i64 0])
    (var [cpk : Bytes (bytes-empty)])
    (loop ()
      (if (not (sql-upsert-next-pk! hits tm upserts nu which cursor rid cpk))
          0
          (let ([w0 which])
            (if (>= w0 nu)
                0
                (let-view ([uc (slice-at upserts w0)])
                  (let ([wok (let-view ([(ts tn) (optional-box-view (field uc target-where))])
                               (if (= tn 0)
                                   1
                                   (if (!= (dml-fetch-write-row! reader tx without-rid rid cpk view) 1)
                                       -1
                                       (let-view ([tw (slice-at ts 0)])
                                         (perform DmlUpsertTargetWhere tx tm-tok tw view)))))])
                    (cond
                      [(< wok 0) -1]
                      [(= wok 1)
                       (mut-set! out-rid rid)
                       (bytes-clear! out-pk)
                       (when (> (bytes-len cpk) 0) (bytes-append! out-pk cpk))
                       (mut-set! out-which (trunc i32 w0))
                       1]
                      [else (recur)])))))))))

;; ============================================================================
;; 6. Prepared Writes & Streaming INSERT..SELECT
;; ============================================================================

(define-fn (sql-dml-exec-bound-delete! [bounds : (Mut SqlWriteRange)] [plan : (Mut SqlWriteIndexes)]
                                       [tx : (Mut TxState)] [st : (Ref SqlStatement)]
                                       [params : (Ref (Slice SqlResultCell np))] [np : u64]
                                       [out-changes : (Mut i32)]) -> i32
  #:effects (DmlSetError DmlCheckPageErr WriteInterrupted)
  (let ([count (sql-modify-delete! bounds plan tx st params np)])
    (let ([perr (perform DmlCheckPageErr)])
      (when (!= perr DML_OK) (return perr)))
    (when (or (= count -8) (= count -13))
      (let ([code (trunc i32 (- 0 count))])
        (dml-err! code (if (= count -8) (bytes-lit "readonly database") (bytes-lit "transaction write failed")))
        (return code)))
    (when (< count 0) (return (sql-dml-write-scan-error! (trunc i32 count))))
    (mut-set! out-changes (trunc i32 count))
    DML_OK))

(define-fn (sql-dml-exec-modify-update! [s : (Mut SqlUpdate)] [bounds : (Mut SqlWriteRange)]
                                        [plan : (Mut SqlWriteIndexes)] [tx : (Mut TxState)]
                                        [tm : (Ref SqlTable)] [colls : (Ref SqlCollations)]
                                        [targets : (Ref SqlWriteTargets)]
                                        [expr : (Mut SqlWriteExpr)] [st : (Ref SqlStatement)]
                                        [params : (Ref (Slice SqlResultCell np))] [np : u64]
                                        [out-changes : (Mut i32)]) -> i32
  #:effects (DmlSetError DmlCheckPageErr DmlAllocScopeId DmlEvalRowExpr DmlGetErr WriteInterrupted)
  (var [view : SqlWriteView (sql-write-view-empty)])
  (var [col : u64 0])
  (var [tag : i32 0])
  (var [is-int : bool #f])
  (var [count : i64 0])
  (var [rc : i32 (sql-modify-update-exec! s bounds plan tx targets expr st params np
                                          view col tag is-int count)])
  (when (= rc 1)
    (var [cols : SqlResultColumns (dml-empty-cols)])
    (dml-init-table-cols! cols tm colls)
    (let ([sid (perform DmlAllocScopeId)])
      (var [row : (Vec SqlResultCell) (vec-with-cap #:types (SqlResultCell) 64)])
      (var [err-rc : i32 DML_OK])
      (loop ()
        (when (and (= err-rc DML_OK) (= rc 1))
          (dml-decode-write-view! view row)
          (let ([erc
                 (let-view ([(exs enx) (boxed-slice-view (field st set-exprs))]
                            [(rv rvn) (vec-slice row)])
                   (if (!= enx (field targets count))
                       (begin (dml-err! DML_CORRUPT (bytes-lit "invalid update binding")) DML_CORRUPT)
                       (begin
                         (var [val : SqlResultCell (sql-null-cell)])
                         (var [ar : i32 DML_OK])
                         (for-index ([i enx])
                           (when (= ar DML_OK)
                             (let-view ([slot (slice-at exs i)] [(es en) (optional-box-view slot)])
                               (if (= en 0)
                                   (begin (dml-err! DML_CORRUPT (bytes-lit "invalid update binding"))
                                          (set! ar DML_CORRUPT))
                                   (let-view ([ex (slice-at es 0)])
                                     (if (not (perform DmlEvalRowExpr ex cols rv rvn (field view id)
                                                       (= (field (field tm layout) without-rowid) 0) sid val))
                                         (let ([ge (perform DmlGetErr)])
                                           (set! ar (if (!= ge DML_OK) ge DML_ERROR)))
                                         (let-view ([(ds dn) (sql-cell-bytes val)])
                                           (unless (sql-update-value! s plan targets (field val tag)
                                                                      (field val i) (field val f) ds dn)
                                             (dml-err! DML_CORRUPT (bytes-lit "invalid update binding"))
                                             (set! ar DML_CORRUPT)))))))))
                         ar)))])
            (set! err-rc erc))
          (when (= err-rc DML_OK)
            (set! rc (sql-update-next! s plan tx targets expr is-int view col tag))
            (recur))))
      (set! count (sql-update-changes s))
      (sql-update-release! s)
      (when (!= err-rc DML_OK) (return err-rc))))
  (let ([perr (perform DmlCheckPageErr)])
    (when (!= perr DML_OK) (return perr)))
  (let ([rc0 rc])
    (when (< rc0 0)
      (let ([code (- 0 rc0)]
            [c0 col]
            [t0 tag])
        (cond
          [(= code DML_CONSTRAINT_DATATYPE) (dml-err-datatype! tm c0 t0) (return code)]
          [(= code DML_CONSTRAINT_NOTNULL)  (dml-err-notnull! tm c0)     (return code)]
          [(= code DML_READONLY) (dml-err! code (bytes-lit "attempt to write a readonly database")) (return code)]
          [(= code DML_FULL)     (dml-err! code (bytes-lit "transaction write failed"))             (return code)]
          [(= code DML_TOOBIG)   (dml-err! code (bytes-lit "update failed"))                        (return code)]
          [else                  (return (sql-dml-write-scan-error! rc0))]))))
  (mut-set! out-changes (trunc i32 count))
  DML_OK)

;; Returns: 0 = declined (fall back to general INSERT), 1 = handled OK, <0 = handled with error
(define-fn (sql-dml-try-insert-select! [eng : (Ref DbEngine)] [tx : (Mut TxState)]
                                       [st : (Ref SqlStatement)]
                                       [dst : (Ref SqlTable)] [dst-tid : u32]
                                       [dst-idxs : (Ref SqlIndexes)] [colls : (Ref SqlCollations)]
                                       [src : (Ref SqlTable)] [src-tid : u32] [src-lbl : (Ref CString)]
                                       [targets : (Ref SqlWriteTargets)]
                                       [params : (Ref (Slice SqlResultCell np))] [np : u64]
                                       [seq-tid : i32]
                                       [out-changes : (Mut i32)] [out-last-id : (Mut i64)]
                                       [out-set-last-id : (Mut bool)]) -> i32
  #:effects (DmlSetError DmlCheckPageErr DmlAllocScopeId DmlEvalRowWhere DmlGetErr
             WriteInterrupted SqlCollate)
  (let-view ([(ss sn) (optional-box-view (field st insert-select))])
    (when (= sn 0) (return 0))
    (let-view ([sel (slice-at ss 0)])
      (let-view ([(cs cn) (boxed-slice-view (field sel cores))])
        (when (= cn 0) (return 0))
        (let-view ([core (slice-at cs 0)])
          (var [spec : SqlInsertSpec (SqlInsertSpec (array-repeat 0 64) (sql-write-expr-empty) 0 -1 #f #f #f)])
          (unless (sql-insert-projection! spec targets src src-lbl core params np) (return 0))
          (set-field! spec conflict (field st conflict))
          (set-field! spec sequence seq-tid)
          (set-field! spec primary-index (sql-dml-insert-primary-index? dst-idxs))
          (var [smeta : BvTableMeta (bv-table-meta-empty)])
          (unless (sql-dml-bind-write-table! tx src src-tid smeta) (return 0))
          (var [dummy-t : SqlWriteTargets (dml-empty-targets)])
          (var [has-plan : bool #f])
          (var [berr : i32 DML_OK])
          (var [plan : SqlWriteIndexes
                 (sql-dml-bind-write-indexes! tx dst dst-tid dst-idxs colls #f dummy-t #t has-plan berr)])
          (when (or (not has-plan) (!= berr DML_OK)) (return 0))
          (var [src-cols : SqlResultColumns (dml-empty-cols)])
          (var [sid : u64 0])
          (let ([has-w (not (box-empty? (field core where-expr)))])
            (when has-w
              (dml-init-table-cols-lbl! src-cols src src-lbl colls)
              (set! sid (perform DmlAllocScopeId))))
          (var [wrow : (Vec SqlResultCell) (vec-with-cap #:types (SqlResultCell) 64)])
          (var [s : SqlInsertSelect
                 (sql-insert-select! tx dst smeta plan targets spec)])
          (var [view : SqlWriteView (sql-write-view-empty)])
          (var [accepted : bool #f])
          (var [rc : i32 0])
          (var [werr : i32 DML_OK])
          (loop ()
            (when (= werr DML_OK)
              (let ([nrc (sql-insert-select-next! s eng tx view accepted)])
                (set! rc nrc)
                (when (> nrc 0)
                  (let ([keep
                         (let-view ([(ws wn) (optional-box-view (field core where-expr))])
                           (if (= wn 0)
                               1
                               (begin
                                 (dml-decode-write-view! view wrow)
                                 (let-view ([we (slice-at ws 0)] [(rv rvn) (vec-slice wrow)])
                                   (let ([kr (perform DmlEvalRowWhere we src-cols rv rvn (field view id)
                                                      (= (field (field src layout) without-rowid) 0) sid)])
                                     (if (< kr 0)
                                         (let ([ge (perform DmlGetErr)])
                                           (- 0 (if (!= ge DML_OK) ge DML_ERROR)))
                                         kr))))))])
                    (if (< keep 0)
                        (set! werr (- 0 keep))
                        (begin (set! accepted (!= keep 0)) (recur))))))))
          (let ([result (sql-insert-select-result s)])
            (let ([irc (sql-dml-insert-result! dst dst-idxs #t result rc
                                               out-changes out-last-id out-set-last-id)])
              (if (!= werr DML_OK)
                  (- 0 werr)
                  (if (!= irc DML_OK) (- 0 irc) 1)))))))))

;; ============================================================================
;; 7. General INSERT, UPDATE & DELETE Executors
;; ============================================================================

(define-fn (dml-err-col-count! [tm : (Ref SqlTable)] [expected : u64] [actual : u64]) -> Unit
  #:effects (DmlSetError)
  (var [msg : Bytes (bytes-empty)])
  (dml-append-lit! msg (bytes-lit "table "))
  (with-view ([tn tm -> name]) (dml-append-cstr-bytes! msg tn))
  (dml-append-lit! msg (bytes-lit " has "))
  (dml-append-u64! msg expected)
  (dml-append-lit! msg (bytes-lit " columns but "))
  (dml-append-u64! msg actual)
  (dml-append-lit! msg (bytes-lit " values were supplied"))
  (dml-err! DML_ERROR msg))

(define-fn (sql-dml-exec-insert! [eng : (Ref DbEngine)] [tx : (Mut TxState)]
                                 [st : (Ref SqlStatement)] [tm : (Ref SqlTable)] [tm-tok : u64]
                                 [tid : u32] [idxs : (Ref SqlIndexes)] [colls : (Ref SqlCollations)]
                                 [targets : (Ref SqlWriteTargets)] [seq-tid : i32]
                                 [has-ret : bool] [fk-enabled : bool] [in-tx : bool]
                                 [defer-all : bool] [need-fk-parent : bool]
                                 [has-del-trigs : bool] [has-upd-trigs : bool]
                                 [repl-active : bool] [has-update-cb : bool]
                                 [out-changes : (Mut i32)]) -> i32
  #:effects (DmlSetError DmlCheckPageErr DmlAllocScopeId DmlSetHasDeferredFk
             DmlSetLastInsertRowid DmlUpdateHook DmlCoerceRichCol DmlEvalDefaultExpr
             DmlEvalGenExpr DmlEvalTableChecks DmlFireTriggers DmlEmitReturning
             DmlNonBtreeInsert DmlNonBtreeDelete DmlReplTag DmlFkLookup
             DmlFkParentActions DmlUpsertTargetWhere DmlUpsertUpdateWhere DmlUpsertAssign
             DmlExecSelect DmlStageValues WriteInterrupted SqlCollate)
  (let ([n-target (field targets count)]
        [without-rid (!= (field (field tm layout) without-rowid) 0)]
        [n-upserts (with-view ([us st -> upserts]) (boxed-slice-len us))]
        [n-idxs    (with-view ([ies idxs -> entries]) (vec-len ies))])
    ;; Materialize source rows (INSERT..SELECT or staged VALUES or DEFAULT VALUES)
    (var [src-cols : SqlResultColumns (SqlResultColumns (vec-into-boxed-slice (vec-new #:types (SqlResultColumn))))])
    (var [src-rows : SqlResultRows (SqlResultRows (vec-new #:types (SqlResultRow)))])
    (var [values-opt : (OptionalBox SqlWriteRows) (box-empty #:types (SqlWriteRows))])
    (var [stage-view : SqlWriteView (sql-write-view-empty)])
    (var [count : u64 1])
    (let ([has-ins-sel (not (box-empty? (field st insert-select)))])
      (when (not (field st default-values))
        (if has-ins-sel
            (begin
              (let ([src-rc (perform DmlExecSelect tx src-cols src-rows)])
                (when (!= src-rc DML_OK) (return src-rc)))
              (set! count (with-view ([rs src-rows -> rows]) (vec-len rs)))
              (let ([sc-nc (with-view ([cs src-cols -> values]) (boxed-slice-len cs))])
                (when (!= sc-nc n-target)
                  (dml-err-col-count! tm n-target sc-nc)
                  (return DML_ERROR))))
            (let ([nr (with-view ([irs st -> insert-rows]) (boxed-slice-len irs))])
              (set! count nr)
              (set! values-opt (box-present (sql-write-rows-new n-target nr)))
              (var [actual : u64 0])
              (var [src-rc : i32 DML_OK])
              (let-view #:mut ([(vs vn) (optional-box-mut-view values-opt)])
                (when (> vn 0)
                  (let-view #:mut ([vrows (slice-at vs 0)])
                    (set! src-rc (perform DmlStageValues tx vrows stage-view actual)))))
              (when (= src-rc -1)
                (dml-err-col-count! tm n-target actual)
                (return DML_ERROR))
              (when (< src-rc 0) (return DML_CORRUPT))
              (when (!= src-rc DML_OK) (return src-rc)))))
      ;; Bind secondary indexes
      (var [dummy-t : SqlWriteTargets (dml-empty-targets)])
      (var [has-plan : bool #f])
      (var [berr : i32 DML_OK])
      (var [plan : SqlWriteIndexes
             (if (> n-idxs 0)
                 (sql-dml-bind-write-indexes! tx tm tid idxs colls #f dummy-t (= (field st conflict) CONFLICT_REPLACE) has-plan berr)
                 (sql-indexes-new 0))])
      (when (!= berr DML_OK) (return berr))
      ;; Setup UPSERT reader & candidate
      (var [reader-opt : (OptionalBox SqlWriteReader) (box-empty #:types (SqlWriteReader))])
      (when (> n-upserts 0)
        (var [rmeta : BvTableMeta (bv-table-meta-empty)])
        (when (sql-dml-bind-write-table! tx tm tid rmeta)
          (set! reader-opt (box-present (sql-write-reader rmeta)))))
      (var [updater-opt : (OptionalBox SqlCandidate) (box-empty #:types (SqlCandidate))])
      (var [updated : SqlWriteView (sql-write-view-empty)])
      (var [existing-view : SqlWriteView (sql-write-view-empty)])
      (let ([ups-sid (if (> n-upserts 0) (perform DmlAllocScopeId) 0)]
            [emp-r (dml-empty-row)]
            [emp-v (sql-write-view-empty)]
            [emp-rows (dml-empty-rows)]
            [emp-srows (SqlResultRows (vec-new #:types (SqlResultRow)))]
            [n-rows count])
        (var [candidate : SqlCandidate (sql-candidate-new tm targets tid (field st conflict) seq-tid)])
        (var [proposed : SqlWriteView (sql-write-view-empty)])
        (var [conflict-pk : Bytes (bytes-empty)])
        (var [changes : i32 0])
        (for-index ([r n-rows])
          (when (dml-row-interrupted? r) (return (sql-dml-write-scan-error! -9)))
          (var [rowid-alloc : bool #f])
          (unless (sql-candidate-start! candidate proposed r (field st default-values))
            (return (sql-dml-write-scan-error! -11)))
          (var [fc-rc : i32 DML_OK])
          (if (box-empty? values-opt)
              (set! fc-rc (sql-dml-finish-candidate!
                            eng tx tm tm-tok candidate #f emp-rows stage-view
                            has-ins-sel src-rows r proposed rowid-alloc))
              (let-view ([(vs vn) (optional-box-view values-opt)])
                (when (> vn 0)
                  (let-view ([vrows (slice-at vs 0)])
                    (set! fc-rc (sql-dml-finish-candidate!
                                  eng tx tm tm-tok candidate #t vrows stage-view
                                  #f emp-srows r proposed rowid-alloc))))))
          (when (!= fc-rc DML_OK) (return fc-rc))
          (let ([rowid (field proposed id)])
            (var [skip-row : bool #f])
            ;; BEFORE INSERT triggers
            (let ([btr-rc (perform DmlFireTriggers tx tm-tok TRIG_BEFORE TRIG_INSERT 0
                                   #f emp-v #f emp-r 0 #t proposed rowid)])
              (cond
                [(= btr-rc DML_RAISE_IGNORE) (set! skip-row #t)]
                [(!= btr-rc DML_OK) (return btr-rc)]
                [else (void)]))
            ;; CHECK constraints
            (when (not skip-row)
              (let ([chk-rc (perform DmlEvalTableChecks tx tm-tok proposed (field st conflict))])
                (cond
                  [(= chk-rc DML_SKIP_IGNORE) (set! skip-row #t)]
                  [(!= chk-rc DML_OK) (return chk-rc)]
                  [else (void)])))
            ;; Stage index keys
            (when (and (not skip-row) has-plan)
              (unless (sql-indexes-view! plan proposed #f #f) (return DML_CORRUPT)))
            ;; UPSERT path
            (when (and (not skip-row) (> n-upserts 0))
              (let ([nn-rc (sql-dml-check-row-columns! tm proposed (field st conflict))])
                (cond
                  [(= nn-rc DML_SKIP_IGNORE) (set! skip-row #t)]
                  [(!= nn-rc DML_OK) (return nn-rc)]
                  [else (void)]))
              (when (not skip-row)
                (when (box-empty? reader-opt) (return DML_CORRUPT))
                (var [conflict-rid : i64 0])
                (var [matched-idx : i32 -1])
                (var [cf : i32 0])
                (with-view ([us st -> upserts])
                  (let-view ([(uxs un) (boxed-slice-view us)])
                    (let-view #:mut ([(rs rn) (optional-box-mut-view reader-opt)])
                      (when (> rn 0)
                        (let-view #:mut ([rdr (slice-at rs 0)])
                          (set! cf (with-view ([ppk proposed -> pk])
                                     (sql-dml-probe-upsert-conflicts!
                                       tx tm tm-tok tid has-plan plan rowid ppk (not rowid-alloc)
                                       uxs un rdr existing-view conflict-rid conflict-pk matched-idx))))))))
                (when (< cf 0)
                  (dml-err! DML_ERROR (bytes-lit "upsert conflict probe failed"))
                  (return DML_ERROR))
                (let ([mi matched-idx])
                  (when (and (= cf 1) (>= mi 0))
                    (set! skip-row #t)
                    (let ([miu (zext u64 mi)])
                      (with-view ([us st -> upserts])
                        (let-view ([(uxs un) (boxed-slice-view us)])
                          (when (< miu un)
                            (let-view ([uc (slice-at uxs miu)])
                              (when (not (field uc do-nothing))
                                ;; Fetch existing row
                                (var [fr : i32 0])
                                (let-view #:mut ([(rs rn) (optional-box-mut-view reader-opt)])
                                  (when (> rn 0)
                                    (let-view #:mut ([rdr (slice-at rs 0)])
                                      (set! fr (dml-fetch-write-row! rdr tx without-rid conflict-rid conflict-pk existing-view)))))
                                (when (!= fr 1)
                                  (dml-err! DML_ERROR (bytes-lit "upsert existing row fetch failed"))
                                  (return DML_ERROR))
                                ;; Optional DO UPDATE WHERE
                                (var [apply-upd : bool #t])
                                (let-view ([(uws uwn) (optional-box-view (field uc update-where))])
                                  (when (> uwn 0)
                                    (let-view ([uwe (slice-at uws 0)])
                                      (let ([keep (perform DmlUpsertUpdateWhere tx tm-tok uwe existing-view proposed ups-sid)])
                                        (when (< keep 0) (return (- 0 keep)))
                                        (when (= keep 0) (set! apply-upd #f))))))
                                (when apply-upd
                                  (var [updates : SqlWriteTargets (dml-empty-targets)])
                                  (let-view ([(scs scn) (boxed-slice-view (field uc set-cols))])
                                    (unless (sql-dml-resolve-targets! tm scs scn #f #t updates)
                                      (return DML_ERROR)))
                                  (when (box-empty? updater-opt)
                                    (set! updater-opt (box-present (sql-candidate-new tm updates tid CONFLICT_ABORT -1))))
                                  (var [u-err : i32 DML_OK])
                                  (var [u-alloc : bool #f])
                                  (var [emp-sv2 : SqlWriteView (sql-write-view-empty)])
                                  (let-view #:mut ([(us2 un2) (optional-box-mut-view updater-opt)])
                                    (when (> un2 0)
                                      (let-view #:mut ([upd (slice-at us2 0)])
                                        (if (not (sql-candidate-upsert! upd updated updates existing-view))
                                            (set! u-err (sql-dml-write-scan-error! -11))
                                            (let ([arc (perform DmlUpsertAssign tx tm-tok upd miu existing-view proposed ups-sid)])
                                              (if (< arc 0)
                                                  (set! u-err (sql-dml-write-scan-error! arc))
                                                  (if (!= arc DML_OK)
                                                      (set! u-err arc)
                                                      (set! u-err (sql-dml-finish-candidate!
                                                                    eng tx tm tm-tok upd
                                                                    #f emp-rows emp-sv2 #f emp-srows 0 updated u-alloc)))))))))
                                  (when (!= u-err DML_OK) (return u-err))
                                  ;; BEFORE UPDATE triggers
                                  (var [upd-go : bool #t])
                                  (let ([bu-rc (perform DmlFireTriggers tx tm-tok TRIG_BEFORE TRIG_UPDATE
                                                        (field updates mask) #t existing-view #f emp-r conflict-rid
                                                        #t updated conflict-rid)])
                                    (cond
                                      [(= bu-rc DML_RAISE_IGNORE) (set! upd-go #f)]
                                      [(!= bu-rc DML_OK) (return bu-rc)]
                                      [else (void)]))
                                  (when (and upd-go has-upd-trigs)
                                    (var [rl : i32 0])
                                    (let-view #:mut ([(rs rn) (optional-box-mut-view reader-opt)])
                                      (when (> rn 0)
                                        (let-view #:mut ([rdr (slice-at rs 0)])
                                          (set! rl (dml-fetch-write-row! rdr tx without-rid conflict-rid conflict-pk existing-view)))))
                                    (when (= rl 0) (set! upd-go #f))
                                    (when (< rl 0)
                                      (dml-err! (- 0 rl) (if (= rl -1) (bytes-lit "row reload failed") (bytes-lit "row decode failed")))
                                      (return (- 0 rl))))
                                  (when upd-go
                                    (let ([chk2 (perform DmlEvalTableChecks tx tm-tok updated CONFLICT_ABORT)])
                                      (when (!= chk2 DML_OK) (return chk2)))
                                    (var [id-ok : bool #f])
                                    (let-view #:mut ([(us2 un2) (optional-box-mut-view updater-opt)])
                                      (when (> un2 0)
                                        (let-view #:mut ([upd (slice-at us2 0)])
                                          (set! id-ok (sql-candidate-upsert-id! upd eng updated)))))
                                    (when (not id-ok)
                                      (dml-err! DML_MISMATCH (bytes-lit "datatype mismatch"))
                                      (return DML_MISMATCH))
                                    (let ([rrc (sql-dml-replace-table-row!
                                                 tx tm tm-tok tid idxs has-plan plan existing-view updated
                                                 #f need-fk-parent has-del-trigs repl-active)])
                                      (when (!= rrc DML_OK) (return rrc)))
                                    (when need-fk-parent
                                      (let ([emp-src (vec-new #:types (SqlResultRow))])
                                        (let ([pfk (let-view ([(ss sn) (vec-slice emp-src)])
                                                     (perform DmlFkParentActions tx tm-tok ss sn 1 #t existing-view
                                                              #t updated #f emp-rows 0 #f))])
                                          (when (!= pfk DML_OK) (return pfk)))))
                                    (when fk-enabled
                                      (let ([cfk (sql-dml-fk-check-child-row! tx tm tm-tok tid updated #t in-tx defer-all)])
                                        (when (!= cfk DML_OK) (return cfk))))
                                    (let ([au-rc (perform DmlFireTriggers tx tm-tok TRIG_AFTER TRIG_UPDATE
                                                          (field updates mask) #t existing-view #f emp-r conflict-rid
                                                          #t updated (field updated id))])
                                      (when (and (!= au-rc DML_OK) (!= au-rc DML_RAISE_IGNORE)) (return au-rc)))
                                    (when has-ret
                                      (let ([ret-rc (perform DmlEmitReturning tx #t updated #f emp-r)])
                                        (when (!= ret-rc DML_OK) (return ret-rc))))
                                    (set! changes (+ changes 1))))))))))))))
            ;; Normal insert write
            (when (not skip-row)
              (let ([wrc (sql-dml-write-insert-row!
                           tx tm tm-tok tid idxs has-plan plan (field st conflict) proposed
                           rowid-alloc need-fk-parent has-del-trigs repl-active)])
                (cond
                  [(= wrc DML_SKIP_IGNORE) (set! skip-row #t)]
                  [(!= wrc DML_OK) (return wrc)]
                  [else (void)]))
              (when (not skip-row)
                (when fk-enabled
                  (let ([fk-rc (sql-dml-fk-check-child-row! tx tm tm-tok tid proposed #f in-tx defer-all)])
                    (when (!= fk-rc DML_OK) (return fk-rc))))
                (when has-ret
                  (let ([ret-rc (perform DmlEmitReturning tx #t proposed #f emp-r)])
                    (when (!= ret-rc DML_OK) (return ret-rc))))
                (when (not without-rid)
                  (perform DmlSetLastInsertRowid rowid)
                  (when has-update-cb (perform DmlUpdateHook tm-tok DML_OP_INSERT rowid)))
                (let ([atr-rc (perform DmlFireTriggers tx tm-tok TRIG_AFTER TRIG_INSERT 0
                                       #f emp-v #f emp-r 0 #t proposed rowid)])
                  (when (and (!= atr-rc DML_OK) (!= atr-rc DML_RAISE_IGNORE)) (return atr-rc)))
                (set! changes (+ changes 1))))))
        (sql-results-drop! src-rows)
        (mut-set! out-changes changes)
        DML_OK))))

(define-fn (sql-dml-exec-update! [eng : (Ref DbEngine)] [tx : (Mut TxState)]
                                 [st : (Ref SqlStatement)] [tm : (Ref SqlTable)] [tm-tok : u64]
                                 [tid : u32] [idxs : (Ref SqlIndexes)] [colls : (Ref SqlCollations)]
                                 [has-ret : bool] [fk-enabled : bool] [in-tx : bool]
                                 [defer-all : bool] [need-fk-parent : bool]
                                 [has-upd-trigs : bool] [has-del-trigs : bool]
                                 [repl-active : bool] [has-update-cb : bool]
                                 [out-changes : (Mut i32)]) -> i32
  #:effects (DmlSetError DmlCheckPageErr DmlAllocScopeId DmlSetHasDeferredFk
             DmlSetLastInsertRowid DmlUpdateHook DmlCoerceRichCol DmlEvalDefaultExpr
             DmlEvalGenExpr DmlEvalTableChecks DmlFireTriggers DmlEmitReturning
             DmlNonBtreeInsert DmlNonBtreeDelete DmlReplTag DmlFkLookup
             DmlFkParentActions DmlUpdateAssign DmlScanTable WriteInterrupted SqlCollate)
  (var [targets : SqlWriteTargets (dml-empty-targets)])
  (let-view ([(scs scn) (boxed-slice-view (field st set-cols))])
    (unless (sql-dml-resolve-targets! tm scs scn #f #t targets) (return DML_ERROR)))
  (var [mcols : SqlResultColumns (SqlResultColumns (vec-into-boxed-slice (vec-new #:types (SqlResultColumn))))])
  (var [mrows : SqlResultRows (SqlResultRows (vec-new #:types (SqlResultRow)))])
  (let ([src-rc (perform DmlScanTable tx #xffffffffffffffff mcols mrows)])
    (when (!= src-rc DML_OK) (return src-rc)))
  (let ([n-idxs (with-view ([ies idxs -> entries]) (vec-len ies))]
        [nr     (with-view ([rs mrows -> rows]) (vec-len rs))]
        [without-rid (!= (field (field tm layout) without-rowid) 0)]
        [has-nb (sql-dml-indexes-has-non-btree? idxs)])
    (var [has-plan : bool #f])
    (var [berr : i32 DML_OK])
    (var [plan : SqlWriteIndexes
           (sql-dml-bind-write-indexes! tx tm tid idxs colls #t targets
                                        (and (> n-idxs 0) (= (field st conflict) CONFLICT_REPLACE))
                                        has-plan berr)])
    (when (!= berr DML_OK) (return berr))
    (when (= nr 0) (return DML_OK))
    (let ([upd-sid (perform DmlAllocScopeId)]
          [emp-r (dml-empty-row)]
          [emp-v (sql-write-view-empty)]
          [emp-rows (dml-empty-rows)]
          [emp-srows (SqlResultRows (vec-new #:types (SqlResultRow)))]
          [tm-nc (field (field tm layout) ncols)])
      (var [candidate : SqlCandidate (sql-candidate-new tm targets tid (field st conflict) -1)])
      (var [proposed : SqlWriteView (sql-write-view-empty)])
      (var [emp-sv : SqlWriteView (sql-write-view-empty)])
      ;; 2-phase delete-all-then-insert-all for multi-row ABORT updates affecting PK or UNIQUE
      (when (and (not has-upd-trigs) (> nr 1) (= (field st conflict) CONFLICT_ABORT)
                 (or (field targets changes-unique) (field targets changes-pk)) (> tm-nc 0))
        (var [staged : SqlWriteRows (sql-write-rows-new (zext u64 tm-nc) nr)])
        (var [view : SqlWriteView (sql-write-view-empty)])
        ;; Phase 1: validate every candidate before removing any key
        (with-view ([rs mrows -> rows] [cs-b mcols -> values])
          (let-view ([(rxs rn) (vec-slice rs)] [(cxs cn) (boxed-slice-view cs-b)])
            (let ([lim (min nr rn)])
              (for-index ([r lim])
                (when (dml-row-interrupted? r) (return (sql-dml-write-scan-error! -9)))
                (let-view ([old-row (slice-at rxs r)])
                  (unless (sql-candidate-update! candidate proposed old-row #t)
                    (return (sql-dml-write-scan-error! -11)))
                  (let ([arc (perform DmlUpdateAssign tx candidate old-row cxs cn (not without-rid) upd-sid)])
                    (when (< arc 0) (return (sql-dml-write-scan-error! arc)))
                    (when (!= arc DML_OK) (return arc)))
                  (var [alloc : bool #f])
                  (let ([frc (sql-dml-finish-candidate!
                               eng tx tm tm-tok candidate #f emp-rows emp-sv #f emp-srows 0 proposed alloc)])
                    (when (!= frc DML_OK) (return frc)))
                  (let ([chk (perform DmlEvalTableChecks tx tm-tok proposed CONFLICT_ABORT)])
                    (when (!= chk DML_OK) (return chk)))
                  (unless (sql-candidate-save! staged proposed) (return DML_CORRUPT)))))))
        (unless (sql-write-rows-seal! staged view) (return DML_CORRUPT))
        ;; Phase 2: remove all affected keys
        (when (and (not has-plan) without-rid)
          (var [pmeta : BvTableMeta (bv-table-meta-empty)])
          (unless (and (sql-dml-bind-write-table! tx tm tid pmeta) (sql-indexes-table! plan pmeta))
            (return DML_CORRUPT)))
        (if (and without-rid (field targets changes-pk) repl-active)
            (with-view ([rs mrows -> rows])
              (let-view ([(rxs rn) (vec-slice rs)])
                (for-index ([r rn])
                  (when (dml-row-interrupted? r) (return (sql-dml-write-scan-error! -9)))
                  (let-view ([sub (sub-slice rxs r 1)] [old-row (slice-at rxs r)])
                    (let ([rm1 (sql-update-remove! plan tx tid sub 1 #t)])
                      (when (< rm1 0) (return (sql-dml-write-scan-error! rm1)))
                      (when (> rm1 0)
                        (let ([code (if (field tx read-only) DML_READONLY DML_FULL)])
                          (dml-err! code (if (= rm1 1) (bytes-lit "index delete failed") (bytes-lit "row delete failed")))
                          (return code)))
                      (perform DmlReplTag tm-tok 0 #f emp-v #t old-row #f emp-v))))))
            (begin
              (var [rm-st : i32 0])
              (with-view ([rs mrows -> rows])
                (let-view ([(rxs rn) (vec-slice rs)])
                  (set! rm-st (sql-update-remove! plan tx tid rxs rn (field targets changes-pk)))))
              (when (< rm-st 0) (return (sql-dml-write-scan-error! rm-st)))
              (when (> rm-st 0)
                (let ([code (if (field tx read-only) DML_READONLY DML_FULL)])
                  (dml-err! code (if (= rm-st 1) (bytes-lit "index delete failed") (bytes-lit "row delete failed")))
                  (return code)))))
        (when has-nb
          (with-view ([rs mrows -> rows])
            (let-view ([(rxs rn) (vec-slice rs)])
              (for-index ([r rn])
                (let-view ([old-row (slice-at rxs r)])
                  (let ([drc (perform DmlNonBtreeDelete tx idxs #f emp-v #t old-row)])
                    (when (!= drc DML_OK) (return drc))))))))
        ;; Phase 3: check constraints & insert all new rows + new index entries
        (var [changes : i32 0])
        (for-index ([r nr])
          (when (dml-row-interrupted? r) (return (sql-dml-write-scan-error! -9)))
          (unless (sql-write-rows-get! staged r view) (return DML_CORRUPT))
          (unless (sql-indexes-view! plan view #f #f) (return DML_CORRUPT))
          (var [unused-ro : bool #f])
          (let ([crc (sql-dml-check-constraints!
                       tx tm tm-tok tid idxs #t plan view CONFLICT_ABORT
                       (field targets changes-pk) need-fk-parent has-del-trigs
                       repl-active unused-ro)])
            (when (!= crc DML_OK) (return crc)))
          (let ([prc (sql-dml-put-table-row! tx tm tid view)])
            (when (!= prc DML_OK) (return prc)))
          (when (and (not (field targets changes-pk)) repl-active)
            (with-view ([rs mrows -> rows])
              (let-view ([(rxs rn) (vec-slice rs)])
                (when (< r rn)
                  (let-view ([old-row (slice-at rxs r)])
                    (perform DmlReplTag tm-tok 1 #f emp-v #t old-row #t view))))))
          (when (!= (sql-indexes-apply! plan tx #f) 0)
            (let ([code (if (field tx read-only) DML_READONLY DML_FULL)])
              (dml-err! code (if (= code DML_READONLY) (bytes-lit "readonly database") (bytes-lit "transaction write failed")))
              (return code)))
          (when has-nb
            (let ([inb (perform DmlNonBtreeInsert tx idxs view)])
              (when (!= inb DML_OK) (return inb))))
          (when has-ret
            (let ([rrc (perform DmlEmitReturning tx #t view #f emp-r)])
              (when (!= rrc DML_OK) (return rrc))))
          (set! changes (+ changes 1)))
        ;; Phase 4: cascade from original keys, then validate children
        (when fk-enabled
          (with-view ([rs mrows -> rows])
            (let-view ([(rxs rn) (vec-slice rs)])
              (let ([pfk (perform DmlFkParentActions tx tm-tok rxs rn rn #f emp-v #t view #t staged 0 #f)])
                (when (!= pfk DML_OK) (return pfk)))))
          (when (> (field (field tm layout) n-fks) 0)
            (var [deferred : bool #f])
            (let ([st-fk (handle
                           (sql-fk-proposals! tx tm tid staged view in-tx defer-all deferred)
                           [(FkParent fk target parent needed)
                            (perform DmlFkLookup tm-tok fk target parent needed)])])
              (let ([fkrc (dml-fk-child-status! st-fk deferred)])
                (when (!= fkrc DML_OK) (return fkrc))))))
        (mut-set! out-changes changes)
        (return DML_OK))
      ;; Row-by-row UPDATE path
      (var [reader-opt : (OptionalBox SqlWriteReader) (box-empty #:types (SqlWriteReader))])
      (when has-upd-trigs
        (var [rmeta : BvTableMeta (bv-table-meta-empty)])
        (when (sql-dml-bind-write-table! tx tm tid rmeta)
          (set! reader-opt (box-present (sql-write-reader rmeta)))))
      (var [fresh : SqlWriteView (sql-write-view-empty)])
      (var [old-pk : Bytes (bytes-empty)])
      (var [changes : i32 0])
      (var [any-replaced : bool #f])
      (with-view ([rs mrows -> rows] [cs-b mcols -> values])
        (let-view ([(rxs rn) (vec-slice rs)] [(cxs cn) (boxed-slice-view cs-b)])
          (for-index ([r rn])
            (when (dml-row-interrupted? r) (return (sql-dml-write-scan-error! -9)))
            (let-view ([old-row (slice-at rxs r)])
              (let ([old-rid (field old-row rowid)])
                (when without-rid
                  (unless (sql-encode-result-pk! tm old-row old-pk)
                    (return DML_CORRUPT)))
                (var [skip-row : bool #f])
                (when (and any-replaced (= (dml-write-row-present tx tm tid old-rid old-pk) 0))
                  (set! skip-row #t))
                (when (not skip-row)
                  (unless (sql-candidate-update! candidate proposed old-row #f)
                    (return (sql-dml-write-scan-error! -11)))
                  (let ([arc (perform DmlUpdateAssign tx candidate old-row cxs cn (not without-rid) upd-sid)])
                    (when (< arc 0) (return (sql-dml-write-scan-error! arc)))
                    (when (!= arc DML_OK) (return arc)))
                  (var [alloc : bool #f])
                  (let ([frc (sql-dml-finish-candidate!
                               eng tx tm tm-tok candidate #f emp-rows emp-sv #f emp-srows 0 proposed alloc)])
                    (when (!= frc DML_OK) (return frc)))
                  (let ([new-rid (field proposed id)])
                    (when has-upd-trigs
                      (let ([bu-rc (perform DmlFireTriggers tx tm-tok TRIG_BEFORE TRIG_UPDATE
                                            (field targets mask) #f emp-v #t old-row old-rid #t proposed new-rid)])
                        (cond
                          [(= bu-rc DML_RAISE_IGNORE) (set! skip-row #t)]
                          [(!= bu-rc DML_OK) (return bu-rc)]
                          [else (void)]))
                      (when (not skip-row)
                        (var [rl : i32 -11])
                        (let-view #:mut ([(rds rdn) (optional-box-mut-view reader-opt)])
                          (when (> rdn 0)
                            (let-view #:mut ([rdr (slice-at rds 0)])
                              (set! rl (dml-fetch-write-row! rdr tx without-rid old-rid old-pk fresh)))))
                        (when (= rl 0) (set! skip-row #t))
                        (when (< rl 0)
                          (dml-err! (- 0 rl) (if (= rl -1) (bytes-lit "row reload failed") (bytes-lit "row decode failed")))
                          (return (- 0 rl)))))
                    (when (not skip-row)
                      (let ([chk-rc (perform DmlEvalTableChecks tx tm-tok proposed (field st conflict))])
                        (cond
                          [(= chk-rc DML_SKIP_IGNORE) (set! skip-row #t)]
                          [(!= chk-rc DML_OK) (return chk-rc)]
                          [else (void)])))
                    (when (not skip-row)
                      (let ([key-changed (if without-rid
                                             (with-view ([npk proposed -> pk]) (not (bytes-eq old-pk npk)))
                                             (!= new-rid old-rid))])
                        (let ([force (or has-upd-trigs key-changed)])
                          (when has-plan
                            (unless (and (if has-upd-trigs
                                             (sql-indexes-view! plan fresh #t force)
                                             (sql-indexes-previous! plan old-row force))
                                         (sql-indexes-view! plan proposed #f force)
                                         (sql-indexes-changes! plan))
                              (return DML_CORRUPT)))
                          (let ([row-dmark (tx-write-count tx)]
                                [row-imark (tx-idx-write-count tx)])
                            (when (and has-plan (!= (sql-indexes-apply! plan tx #t) 0))
                              (let ([code (if (field tx read-only) DML_READONLY DML_FULL)])
                                (dml-err! code (bytes-lit "index delete failed"))
                                (return code)))
                            (when has-nb
                              (let ([dnb (perform DmlNonBtreeDelete tx idxs has-upd-trigs fresh (not has-upd-trigs) old-row)])
                                (when (!= dnb DML_OK) (return dnb))))
                            (var [repl-other : bool #f])
                            (let ([crc (sql-dml-check-constraints!
                                         tx tm tm-tok tid idxs has-plan plan proposed (field st conflict)
                                         key-changed need-fk-parent has-del-trigs repl-active repl-other)])
                              (cond
                                [(= crc DML_SKIP_IGNORE)
                                 (tx-rollback-to! tx row-dmark row-imark)
                                 (set! skip-row #t)]
                                [(!= crc DML_OK) (return crc)]
                                [else (void)]))
                            (when (not skip-row)
                              (when repl-other (set! any-replaced #t))
                              (when key-changed
                                (when (!= (dml-delete-table-row-key! tx tm tid old-rid old-pk) 0)
                                  (dml-err! DML_FULL (bytes-lit "transaction write failed"))
                                  (return DML_FULL))
                                (when (and repl-active (not without-rid))
                                  (perform DmlReplTag tm-tok 0 has-upd-trigs fresh (not has-upd-trigs) old-row #f emp-v)))
                              (let ([prc (sql-dml-put-table-row! tx tm tid proposed)])
                                (when (!= prc DML_OK) (return prc)))
                              (when repl-active
                                (if (not key-changed)
                                    (perform DmlReplTag tm-tok 1 has-upd-trigs fresh (not has-upd-trigs) old-row #t proposed)
                                    (when without-rid
                                      (perform DmlReplTag tm-tok 2 has-upd-trigs fresh (not has-upd-trigs) old-row #f emp-v))))
                              (when (and has-plan (!= (sql-indexes-apply! plan tx #f) 0))
                                (let ([code (if (field tx read-only) DML_READONLY DML_FULL)])
                                  (dml-err! code (if (= code DML_READONLY) (bytes-lit "readonly database") (bytes-lit "transaction write failed")))
                                  (return code)))
                              (when has-nb
                                (let ([inb (perform DmlNonBtreeInsert tx idxs proposed)])
                                  (when (!= inb DML_OK) (return inb))))
                              (when need-fk-parent
                                (let-view ([sub (sub-slice rxs r 1)])
                                  (let ([pfk (perform DmlFkParentActions tx tm-tok sub 1 1
                                                      has-upd-trigs fresh #t proposed #f emp-rows 0 #f)])
                                    (when (!= pfk DML_OK) (return pfk)))))
                              (when fk-enabled
                                (let ([cfk (sql-dml-fk-check-child-row! tx tm tm-tok tid proposed #t in-tx defer-all)])
                                  (when (!= cfk DML_OK) (return cfk))))
                              (when has-ret
                                (let ([rrc (perform DmlEmitReturning tx #t proposed #f emp-r)])
                                  (when (!= rrc DML_OK) (return rrc))))
                              (when (and has-update-cb (not without-rid))
                                (perform DmlUpdateHook tm-tok DML_OP_UPDATE new-rid))
                              (when has-upd-trigs
                                (let ([au-rc (perform DmlFireTriggers tx tm-tok TRIG_AFTER TRIG_UPDATE
                                                      (field targets mask) #f emp-v #t old-row old-rid
                                                      #t proposed new-rid)])
                                  (when (and (!= au-rc DML_OK) (!= au-rc DML_RAISE_IGNORE)) (return au-rc))))
                              (set! changes (+ changes 1))))))))))))))
      (sql-results-drop! mrows)
      (mut-set! out-changes changes)
      DML_OK)))

(define-fn (sql-dml-exec-delete! [tx : (Mut TxState)] [st : (Ref SqlStatement)]
                                 [tm : (Ref SqlTable)] [tm-tok : u64] [tid : u32]
                                 [idxs : (Ref SqlIndexes)] [colls : (Ref SqlCollations)]
                                 [has-ret : bool] [need-fk-parent : bool] [has-del-trigs : bool]
                                 [repl-active : bool] [needs-old-pk : bool] [has-update-cb : bool]
                                 [out-changes : (Mut i32)]) -> i32
  #:effects (DmlSetError DmlUpdateHook DmlFireTriggers DmlEmitReturning DmlNonBtreeDelete
             DmlReplTag DmlFkParentActions DmlScanTable DmlCheckPageErr WriteInterrupted)
  ;; O(1) whole-table truncation fast path
  (when (and (box-empty? (field st where-expr)) (not has-ret) (not need-fk-parent)
             (not has-del-trigs) (not has-update-cb))
    (when (field tx read-only)
      (dml-err! DML_READONLY (bytes-lit "readonly database"))
      (return DML_READONLY))
    (let ([n-rows (if (!= (field (field tm layout) without-rowid) 0)
                      (let ([cid (tx-table-clustered-idx tx tid)])
                        (if (>= cid 0)
                            (handle (zext i64 (tx-idx-count tx (zext u32 cid))) [(TableNotFound) -1])
                            -1))
                      (handle (zext i64 (tx-table-count tx tid)) [(TableNotFound) -1]))])
      (when (< n-rows 0)
        (dml-err! DML_ERROR (bytes-lit "table count failed"))
        (return DML_ERROR))
      (let ([trc (handle (handle (begin (tx-truncate-table! tx tid) 0) [(Conflict) -1]) [(TableNotFound) -1])])
        (when (!= trc 0)
          (let ([code (if (field tx read-only) DML_READONLY DML_FULL)])
            (dml-err! code (if (= code DML_READONLY) (bytes-lit "readonly database") (bytes-lit "table truncate failed")))
            (return code)))
        (mut-set! out-changes (trunc i32 n-rows))
        (return DML_OK))))
  (let ([n-idxs (with-view ([ies idxs -> entries]) (vec-len ies))]
        [has-nb (sql-dml-indexes-has-non-btree? idxs)]
        [without-rid (!= (field (field tm layout) without-rowid) 0)])
    (var [del-mask : u64 (if (or has-ret need-fk-parent has-del-trigs has-nb (and repl-active needs-old-pk))
                             #xffffffffffffffff 0)])
    (var [dummy-t : SqlWriteTargets (dml-empty-targets)])
    (var [has-plan : bool #f])
    (var [berr : i32 DML_OK])
    (var [plan : SqlWriteIndexes
           (sql-dml-bind-write-indexes! tx tm tid idxs colls #f dummy-t #f has-plan berr)])
    (when (!= berr DML_OK) (return berr))
    (when has-plan (set! del-mask (bitor del-mask (sql-indexes-mask plan))))
    (when without-rid (set! del-mask (bitor del-mask (dml-table-pk-mask tm))))
    (var [mcols : SqlResultColumns (SqlResultColumns (vec-into-boxed-slice (vec-new #:types (SqlResultColumn))))])
    (var [mrows : SqlResultRows (SqlResultRows (vec-new #:types (SqlResultRow)))])
    (let ([src-rc (perform DmlScanTable tx del-mask mcols mrows)])
      (when (!= src-rc DML_OK) (return src-rc)))
    (var [reader-opt : (OptionalBox SqlWriteReader) (box-empty #:types (SqlWriteReader))])
    (when has-del-trigs
      (var [rmeta : BvTableMeta (bv-table-meta-empty)])
      (when (sql-dml-bind-write-table! tx tm tid rmeta)
        (set! reader-opt (box-present (sql-write-reader rmeta)))))
    (var [fresh : SqlWriteView (sql-write-view-empty)])
    (var [del-pk : Bytes (bytes-empty)])
    (var [changes : i32 0])
    (let ([emp-v (sql-write-view-empty)]
          [emp-rows (dml-empty-rows)])
      (with-view ([rs mrows -> rows])
        (let-view ([(rxs rn) (vec-slice rs)])
          (for-index ([r rn])
            (when (dml-row-interrupted? r) (return (sql-dml-write-scan-error! -9)))
            (let-view ([old-row (slice-at rxs r)])
              (let ([rid (field old-row rowid)])
                (when without-rid
                  (unless (sql-encode-result-pk! tm old-row del-pk)
                    (return DML_CORRUPT)))
                (var [skip-row : bool #f])
                (when (and (or need-fk-parent has-del-trigs)
                           (= (dml-write-row-present tx tm tid rid del-pk) 0))
                  (set! skip-row #t))
                (when (and (not skip-row) has-del-trigs)
                  (let ([bd-rc (perform DmlFireTriggers tx tm-tok TRIG_BEFORE TRIG_DELETE 0
                                        #f emp-v #t old-row rid #f emp-v 0)])
                    (cond
                      [(= bd-rc DML_RAISE_IGNORE) (set! skip-row #t)]
                      [(!= bd-rc DML_OK) (return bd-rc)]
                      [else (void)]))
                  (when (not skip-row)
                    (var [rl : i32 -11])
                    (let-view #:mut ([(rds rdn) (optional-box-mut-view reader-opt)])
                      (when (> rdn 0)
                        (let-view #:mut ([rdr (slice-at rds 0)])
                          (set! rl (dml-fetch-write-row! rdr tx without-rid rid del-pk fresh)))))
                    (when (= rl 0) (set! skip-row #t))
                    (when (< rl 0)
                      (dml-err! (- 0 rl) (if (= rl -1) (bytes-lit "row reload failed") (bytes-lit "row decode failed")))
                      (return (- 0 rl)))))
                (when (not skip-row)
                  (when (> n-idxs 0)
                    (let ([del-ok (and has-plan
                                       (if has-del-trigs
                                           (sql-indexes-view! plan fresh #t #f)
                                           (sql-indexes-previous! plan old-row #f))
                                       (= (sql-indexes-apply! plan tx #t) 0))])
                      (when (not del-ok)
                        (let ([code (if (field tx read-only) DML_READONLY DML_FULL)])
                          (dml-err! code (if (= code DML_READONLY) (bytes-lit "readonly database") (bytes-lit "index delete failed")))
                          (return code))))
                    (when has-nb
                      (let ([dnb (perform DmlNonBtreeDelete tx idxs has-del-trigs fresh (not has-del-trigs) old-row)])
                        (when (!= dnb DML_OK) (return dnb)))))
                  (let ([del-rc (if has-del-trigs
                                    (with-view ([fpk fresh -> pk]) (dml-delete-table-row-key! tx tm tid rid fpk))
                                    (dml-delete-table-row-key! tx tm tid rid del-pk))])
                    (when (!= del-rc 0)
                      (let ([code (if (field tx read-only) DML_READONLY DML_FULL)])
                        (dml-err! code (if (= code DML_READONLY) (bytes-lit "readonly database") (bytes-lit "transaction write failed")))
                        (return code))))
                  (when repl-active
                    (perform DmlReplTag tm-tok 0 has-del-trigs fresh (not has-del-trigs) old-row #f emp-v))
                  (when (and has-update-cb (not without-rid))
                    (perform DmlUpdateHook tm-tok DML_OP_DELETE rid))
                  (when need-fk-parent
                    (let-view ([sub (sub-slice rxs r 1)])
                      (let ([fkrc (perform DmlFkParentActions tx tm-tok sub 1 1
                                           has-del-trigs fresh #f emp-v #f emp-rows 0 #t)])
                        (when (!= fkrc DML_OK) (return fkrc)))))
                  (when has-ret
                    (let ([rrc (perform DmlEmitReturning tx has-del-trigs fresh (not has-del-trigs) old-row)])
                      (when (!= rrc DML_OK) (return rrc))))
                  (when has-del-trigs
                    (let ([ad-rc (perform DmlFireTriggers tx tm-tok TRIG_AFTER TRIG_DELETE 0
                                          #t fresh #f old-row rid #f emp-v 0)])
                      (when (and (!= ad-rc DML_OK) (!= ad-rc DML_RAISE_IGNORE)) (return ad-rc))))
                  (set! changes (+ changes 1))))))))
      (sql-results-drop! mrows)
      (mut-set! out-changes changes)
      DML_OK)))

;; ============================================================================
;; 8. Virtual-Column Backfill, Prepared WritePlan, RETURNING & exec-write
;; ============================================================================

(define-fn (dml-empty-cols) -> SqlResultColumns
  (SqlResultColumns (vec-into-boxed-slice (vec-new #:types (SqlResultColumn)))))

(define-fn (dml-init-table-cols-lbl! [out : (Mut SqlResultColumns)] [tm : (Ref SqlTable)]
                                     [lbl : (Ref CString)] [colls : (Ref SqlCollations)]) -> Unit
  (let ([nc (with-view ([f tm -> cols]) (vec-len f))])
    (sql-columns-init! out nc)
    (with-view #:mut ([vals out -> values])
      (let-view #:mut ([(cs m) (boxed-slice-mut-view vals)])
        (if (not (cstring-null? lbl))
            (let-view ([(ls ln) (cstring-view lbl)])
              (ignore (sql-columns-table! cs m 0 tm ls ln #f colls)))
            (with-view ([tn tm -> name])
              (let ([cl (dml-cstr-len tn)])
                (let-view ([(ns nn) (bytes-slice tn)])
                  (let ([k (min cl nn)])
                    (let-view ([sub (sub-slice ns 0 k)])
                      (ignore (sql-columns-table! cs m 0 tm sub k #f colls))))))))))))

(define-fn (dml-init-table-cols! [out : (Mut SqlResultColumns)] [tm : (Ref SqlTable)]
                                 [colls : (Ref SqlCollations)]) -> Unit
  (let ([emp (cstring-null)])
    (dml-init-table-cols-lbl! out tm emp colls)))

(define-fn (dml-decode-write-view! [view : (Ref SqlWriteView)]
                                   [out : (Mut (Vec SqlResultCell))]) -> Unit
  (vec-clear! out)
  (let ([w (min (field view width) 64)])
    (let-view ([(slab sn) (bytes-slice (field view slab))]
               [cs (array-slice (field view cells))])
      (for-index ([i w])
        (let-view ([wc (slice-at cs i)])
          (let* ([bv (field wc value)]
                 [tag (field bv tag)]
                 [sub (field wc subtype)])
            (cond
              [(= tag SQLITE_INTEGER)
               (vec-push! out (SqlResultCell SQLITE_INTEGER #f sub #f (ValNum #:i (field bv ival))
                                             (vec-into-boxed-slice (vec-new #:types (u8)))))]
              [(= tag SQLITE_FLOAT)
               (vec-push! out (SqlResultCell SQLITE_FLOAT #f sub #f (ValNum #:f (field bv fval))
                                             (vec-into-boxed-slice (vec-new #:types (u8)))))]
              [(or (= tag SQLITE_TEXT) (= tag SQLITE_BLOB))
               (let ([off (field bv off)] [len (field bv len)])
                 (if (and (<= off sn) (<= len (- sn off)))
                     (let-view ([sp (sub-slice slab off len)])
                       (let ([c (sql-result-copy tag sub sp len)])
                         (when (and (= tag SQLITE_TEXT) (= sub SUBTYPE_ENUM))
                           (set-field! c i (field bv ival)))
                         (vec-push! out c)))
                     (vec-push! out (sql-null-cell))))]
              [else (vec-push! out (sql-null-cell))])))))))

(define-fn (dml-table-has-autoincrement? [tm : (Ref SqlTable)]) -> bool
  (let ([pk (field (field tm layout) int-pk-col)])
    (if (< pk 0)
        #f
        (let-view ([(cs cn) (vec-slice (field tm cols))])
          (let ([pku (zext u64 pk)])
            (and (< pku cn) (let-view ([c (slice-at cs pku)]) (field c autoincrement))))))))

(define-fn (dml-table-has-default-expr? [tm : (Ref SqlTable)]) -> bool
  (let-view ([(cs cn) (vec-slice (field tm cols))])
    (for-index ([i cn])
      (let-view ([c (slice-at cs i)])
        (when (sql-field-dynamic-default? c) (return #t))))
    #f))

(define-fn (dml-table-needs-old-pk? [tm : (Ref SqlTable)]) -> bool
  (and (> (field (field tm layout) n-pk-cols) 0)
       (< (field (field tm layout) int-pk-col) 0)))

(define-fn (dml-table-name-cstr [tm : (Ref SqlTable)]) -> CString
  (with-view ([tn tm -> name])
    (let ([cl (dml-cstr-len tn)])
      (let-view ([(ns nn) (bytes-slice tn)])
        (let ([k (min cl nn)])
          (if (> k 0)
              (let-view ([sub (sub-slice ns 0 k)]) (cstring-copy sub k))
              (cstring-null)))))))

;; Pure-Bedrock replacement for `schema.brk:backfill-added-virtual-col`.
(define-fn (sql-dml-backfill-virtual-col! [eng : (Ref DbEngine)] [tx : (Mut TxState)]
                                          [old-tm : (Ref SqlTable)] [old-tid : u32]
                                          [new-tm : (Ref SqlTable)] [new-tm-tok : u64]
                                          [new-tid : u32]) -> i32
  #:effects (DmlSetError DmlCheckPageErr DmlCheckInterrupt DmlCoerceRichCol
             DmlEvalDefaultExpr DmlEvalGenExpr DmlEvalTableChecks DmlSetLastInsertRowid)
  (let ([old-nc (field (field old-tm layout) ncols)]
        [new-nc (field (field new-tm layout) ncols)])
    (when (or (< old-nc 0) (> new-nc 64) (!= new-nc (+ old-nc 1)))
      (return DML_CORRUPT))
    (var [targets : SqlWriteTargets (dml-empty-targets)])
    (let ([emp-cols (vec-new #:types (i32))])
      (let-view ([(es _en) (vec-slice emp-cols)])
        (let-view ([e0 (sub-slice es 0 0)])
          (when (!= (sql-bind-targets! targets new-tm e0 0 #f) 0)
            (return DML_CORRUPT)))))
    (var [meta : BvTableMeta (bv-table-meta-empty)])
    (unless (sql-dml-bind-write-table! tx old-tm old-tid meta)
      (return DML_CORRUPT))
    (var [candidate : SqlCandidate (sql-candidate-new new-tm targets new-tid CONFLICT_ABORT -1)])
    (var [proposed : SqlWriteView (sql-write-view-empty)])
    (var [allocated : bool #f])
    (var [walk : SqlWriteWalk (sql-write-walk! tx meta #xffffffffffffffff)])
    (var [view : SqlWriteView (sql-write-view-empty)])
    (let ([prev-supp (tx-set-repl-suppress! tx #t)]
          [emp-rows (sql-write-rows-new 0 0)]
          [emp-src (SqlResultRows (vec-new #:types (SqlResultRow)))]
          [col (zext u64 old-nc)])
      (var [dummy-v : SqlWriteView (sql-write-view-empty)])
      (var [rc : i32 DML_OK])
      (loop ([r : u64 0])
        (when (= rc DML_OK)
          (if (and (= (bitand r 255) 0) (perform DmlCheckInterrupt))
              (set! rc DML_INTERRUPT)
              (let ([step (sql-write-walk-next! walk view)])
                (if (<= step 0)
                    (set! rc (sql-dml-write-scan-error! step))
                    (if (not (sql-candidate-backfill! candidate proposed view))
                        (set! rc DML_CORRUPT)
                        (begin
                          (set! rc (sql-dml-finish-candidate! eng tx new-tm new-tm-tok candidate
                                                              #f emp-rows dummy-v #f emp-src 0
                                                              proposed allocated))
                          (when (= rc DML_OK)
                            (let ([nn-fail : bool
                                   (and (< col 64)
                                        (let-view ([(fcs fcn) (vec-slice (field new-tm cols))])
                                          (and (< col fcn)
                                               (let-view ([f (slice-at fcs col)]) (field f not-null))))
                                        (let-view ([cs (array-slice (field proposed cells))])
                                          (let-view ([wc (slice-at cs col)])
                                            (= (field (field wc value) tag) SQLITE_NULL))))])
                              (when nn-fail
                                (dml-err! DML_CONSTRAINT_NOTNULL (bytes-lit "NOT NULL constraint failed"))
                                (set! rc DML_CONSTRAINT_NOTNULL))))
                          (when (= rc DML_OK)
                            (set! rc (perform DmlEvalTableChecks tx new-tm-tok proposed CONFLICT_ABORT)))
                          (when (= rc DML_OK)
                            (set! rc (sql-dml-put-table-row! tx new-tm new-tid proposed)))
                          (when (= rc DML_OK)
                            (recur (+ r 1))))))))))
      (ignore (tx-set-repl-suppress! tx prev-supp))
      rc)))

;; Prepared WritePlan (replaces `WritePlan` + `bind-write-plan` + `exec-insert-values` + `exec-modify`)
(define-struct SqlWritePlan #:layout c
  [cat-tok     : u64]
  [tm-tok      : u64]
  [tid         : u32]
  [bound       : bool]
  [idxs        : SqlIndexes]
  [indexes     : (OptionalBox SqlWriteIndexes)]
  [bound-ins   : (OptionalBox SqlInsertValues)]
  [bound-upd   : (OptionalBox SqlUpdate)]
  [targets     : SqlWriteTargets]
  [assignment  : SqlWriteExpr]
  [bounds      : SqlWriteRange])

(define-fn (sql-write-plan-new) -> SqlWritePlan
  (SqlWritePlan 0 0 0 #f (sql-schema-indexes-new)
                (box-empty #:types (SqlWriteIndexes))
                (box-empty #:types (SqlInsertValues))
                (box-empty #:types (SqlUpdate))
                (dml-empty-targets)
                (sql-write-expr-empty)
                (SqlWriteRange -1 AFF_INTEGER #f #f)))

(define-fn (sql-write-plan-clear! [p : (Mut SqlWritePlan)]) -> Unit
  #:effects (DmlCatRelease)
  (let ([old-cat (field p cat-tok)])
    (when (!= old-cat 0)
      (perform DmlCatRelease old-cat)))
  (set-field! p cat-tok 0)
  (set-field! p tm-tok 0)
  (set-field! p tid 0)
  (set-field! p bound #f)
  (set-field! p idxs (sql-schema-indexes-new))
  (set-field! p indexes (box-empty #:types (SqlWriteIndexes)))
  (set-field! p bound-ins (box-empty #:types (SqlInsertValues)))
  (set-field! p bound-upd (box-empty #:types (SqlUpdate)))
  (set-field! p targets (dml-empty-targets))
  (set-field! p assignment (sql-write-expr-empty))
  (set-field! p bounds (SqlWriteRange -1 AFF_INTEGER #f #f)))

(define-fn (sql-dml-bind-write-plan! [p : (Mut SqlWritePlan)] [cur-cat-tok : u64]
                                     [tx : (Ref TxState)]
                                     [has-tm : bool] [tm : (Ref SqlTable)] [tm-tok : u64] [tid : u32]
                                     [all-idxs : (Ref SqlIndexes)] [colls : (Ref SqlCollations)]
                                     [st : (Ref SqlStatement)]
                                     [params : (Ref (Slice SqlResultCell np))] [np : u64]
                                     [has-update-cb : bool] [has-temp-db : bool]
                                     [has-progress-cb : bool] [repl-active : bool]) -> bool
  #:effects (DmlSetError DmlCatRetain DmlCatRelease DmlHasTriggers DmlFkHasChildRefs DmlFindSeqTid)
  (when (or has-update-cb has-temp-db has-progress-cb (> (vec-len (field colls names)) 0))
    (return #f))
  (let ([kind (field st kind)])
    (when (and (or (!= kind STMT_INSERT) (= (field st conflict) CONFLICT_REPLACE)) repl-active)
      (when (and has-tm (dml-table-needs-old-pk? tm))
        (return #f)))
    (when (!= (field p cat-tok) cur-cat-tok)
      (sql-write-plan-clear! p)
      (set-field! p cat-tok cur-cat-tok)
      (when (!= cur-cat-tok 0) (perform DmlCatRetain cur-cat-tok))
      (when (not has-tm) (return #f))
      (let ([ev : i32 (if (= kind STMT_INSERT) TRIG_INSERT
                          (if (= kind STMT_UPDATE) TRIG_UPDATE TRIG_DELETE))]
            [lay (field tm layout)])
        (when (or (field tm has-custom) (field tm has-rich-cols)
                  (> (field lay ncols) 64)
                  (> (field lay n-checks) 0) (> (field lay n-fks) 0)
                  (> (field lay n-gen-cols) 0)
                  (dml-table-has-default-expr? tm)
                  (perform DmlHasTriggers tm-tok ev))
          (return #f))
        (when (and (or (= kind STMT_INSERT) (= kind STMT_UPDATE))
                   (= (field st conflict) CONFLICT_REPLACE)
                   (or (perform DmlFkHasChildRefs tm-tok)
                       (perform DmlHasTriggers tm-tok TRIG_DELETE)))
          (return #f))
        (set-field! p idxs (sql-table-indexes all-idxs tm))
        (when (sql-dml-indexes-has-non-btree? (field p idxs)) (return #f))
        (let ([ok-bind : bool
               (if (= kind STMT_INSERT)
                   (sql-values-bind! (field p targets) tm st params np)
                   (and (not (perform DmlFkHasChildRefs tm-tok))
                        (let ([lbl (dml-table-name-cstr tm)])
                          (sql-modify-bind! (field p bounds) (field p assignment) (field p targets)
                                            tm (field p idxs) lbl st np))))])
          (unless ok-bind (return #f)))
        (var [dummy-t : SqlWriteTargets (dml-empty-targets)])
        (var [has-plan : bool #f])
        (var [berr : i32 DML_OK])
        (let ([indexes (sql-dml-bind-write-indexes! tx tm tid (field p idxs) colls #f dummy-t #t has-plan berr)])
          (when (or (not has-plan) (!= berr DML_OK)) (return #f))
          (when (and (= kind STMT_UPDATE)
                     (!= (bitand (field (field p targets) mask) (sql-indexes-mask indexes)) 0))
            (return #f))
          (if (= kind STMT_INSERT)
              (let ([seq-tid : i32 (if (dml-table-has-autoincrement? tm) (perform DmlFindSeqTid) -1)]
                    [prim-idx (sql-dml-insert-primary-index? (field p idxs))])
                (set-field! p bound-ins
                            (box-present (sql-values-new tm (field p targets) indexes (field st conflict)
                                                         seq-tid prim-idx))))
              (begin
                (when (= kind STMT_UPDATE)
                  (set-field! p bound-upd (box-present (sql-update-new indexes))))
                (set-field! p indexes (box-present indexes)))))
        (set-field! p tm-tok tm-tok)
        (set-field! p tid tid)
        (set-field! p bound #t)))
    (and (field p bound)
         (or (= kind STMT_INSERT)
             (sql-modify-ready? (field p bounds) st params np)))))

(define-fn (sql-dml-try-prepared-write! [p : (Mut SqlWritePlan)] [cur-cat-tok : u64]
                                        [has-tm : bool] [tm : (Ref SqlTable)] [tm-tok : u64] [tid : u32]
                                        [all-idxs : (Ref SqlIndexes)] [colls : (Ref SqlCollations)]
                                        [eng : (Ref DbEngine)] [tx : (Mut TxState)]
                                        [st : (Ref SqlStatement)]
                                        [params : (Ref (Slice SqlResultCell np))] [np : u64]
                                        [has-update-cb : bool] [has-temp-db : bool]
                                        [has-progress-cb : bool] [repl-active : bool]
                                        [out-changes : (Mut i32)] [out-used : (Mut bool)]) -> i32
  #:effects (DmlSetError DmlCheckPageErr DmlAllocScopeId DmlCatRetain DmlCatRelease
             DmlHasTriggers DmlFkHasChildRefs DmlFindSeqTid DmlSetLastInsertRowid
             DmlEvalRowExpr DmlGetErr WriteInterrupted SqlCollate)
  (mut-set! out-used #f)
  (unless (sql-dml-bind-write-plan! p cur-cat-tok tx has-tm tm tm-tok tid all-idxs colls st params np
                                    has-update-cb has-temp-db has-progress-cb repl-active)
    (return DML_OK))
  (mut-set! out-used #t)
  (let ([kind (field st kind)])
    (cond
      [(= kind STMT_INSERT)
       (var [res : SqlInsertResult (SqlInsertResult 0 0 0 0 0 0)])
       (var [rc : i32 DML_CORRUPT])
       (with-view #:mut ([bi p -> bound-ins])
         (let-view #:mut ([(bs bn) (optional-box-mut-view bi)])
           (when (> bn 0)
             (let-view #:mut ([ins (slice-at bs 0)])
               (set! rc (sql-values-exec! ins st params np eng tx res))))))
       (var [lid : i64 0])
       (var [set-lid : bool #f])
       (let ([orc (sql-dml-insert-result! tm (field p idxs) #t res rc out-changes lid set-lid)])
         (when set-lid (perform DmlSetLastInsertRowid lid))
         (if (= orc DML_OK)
             DML_OK
             (let ([ge (perform DmlGetErr)])
               (if (!= ge DML_OK) ge orc))))]
      [(= kind STMT_DELETE)
       (var [rc : i32 DML_CORRUPT])
       (with-view #:mut ([ixb p -> indexes] [bnds p -> bounds])
         (let-view #:mut ([(xs xn) (optional-box-mut-view ixb)])
           (when (> xn 0)
             (let-view #:mut ([ix (slice-at xs 0)])
               (set! rc (sql-dml-exec-bound-delete! bnds ix tx st params np out-changes))))))
       (let ([ge (perform DmlGetErr)]) (if (!= ge DML_OK) ge rc))]
      [else
       (var [rc : i32 DML_CORRUPT])
       (with-view #:mut ([ub p -> bound-upd] [ixb p -> indexes] [bnds p -> bounds]
                         [tg p -> targets] [asgn p -> assignment])
         (let-view #:mut ([(us un) (optional-box-mut-view ub)]
                          [(xs xn) (optional-box-mut-view ixb)])
           (when (and (> un 0) (> xn 0))
             (let-view #:mut ([upd (slice-at us 0)] [ix (slice-at xs 0)])
               (set! rc (sql-dml-exec-modify-update! upd bnds ix tx tm colls tg asgn st params np out-changes))))))
       (let ([ge (perform DmlGetErr)]) (if (!= ge DML_OK) ge rc))])))

;; Pure-Bedrock RETURNING initialization & emission + unified `exec-write`.
(define-fn (dml-init-returning! [tm : (Ref SqlTable)] [st : (Ref SqlStatement)]
                                [colls : (Ref SqlCollations)] [has-out : bool]
                                [out-in-cols : (Mut SqlResultColumns)]
                                [out-proj : (Mut SqlProjection)]
                                [out-cols : (Mut SqlResultColumns)]
                                [out-sid : (Mut u64)] [out-count : (Mut i32)]) -> i32
  #:effects (DmlSetError DmlAllocScopeId)
  (mut-set! out-count 0)
  (let ([nret (with-view ([ri st -> returning-items]) (boxed-slice-len ri))])
    (when (or (not has-out) (= nret 0)) (return DML_OK))
    (dml-init-table-cols! out-in-cols tm colls)
    (let* ([has-rid (= (field (field tm layout) without-rowid) 0)]
           [nc (boxed-slice-len (field out-in-cols values))])
      (var [pmap : SqlProjection (sql-projection nc nret has-rid)])
      (var [bad : u64 0])
      (let ([rc
             (with-view ([ri st -> returning-items])
               (let-view ([(cs cn) (boxed-slice-view (field out-in-cols values))]
                          [(its in) (boxed-slice-view ri)])
                 (handle
                   (sql-returning-bind! pmap cs cn its in out-cols bad)
                   [(ReturningType expr dst)
                    (var [cstr : i32 0])
                    (let ([aff (handle (sql-expr-affinity expr #t)
                                 [(ScopeColBind ce oaff ocoll)
                                  (let ([hit (sql-scope-find-col cs cn has-rid (field ce tbl) (field ce col))])
                                    (if (> (field hit status) 0)
                                        (begin (mut-set! oaff (field hit affinity))
                                               (mut-set! ocoll (field hit collation))
                                               #t)
                                        #f))])]
                          [coll (handle (sql-expr-collation-strength colls expr #t cstr)
                                  [(ScopeColBind ce oaff ocoll)
                                   (let ([hit (sql-scope-find-col cs cn has-rid (field ce tbl) (field ce col))])
                                     (if (> (field hit status) 0)
                                         (begin (mut-set! oaff (field hit affinity))
                                                (mut-set! ocoll (field hit collation))
                                                #t)
                                         #f))])])
                      (set-field! dst affinity aff)
                      (set-field! dst collation coll))])))])
        (when (< rc 0)
          (cond
            [(= rc -1)
             (var [msg : Bytes (bytes-empty)])
             (dml-append-lit! msg (bytes-lit "no such table: "))
             (with-view ([ri st -> returning-items])
               (let-view ([(its in) (boxed-slice-view ri)])
                 (let ([bi bad])
                   (when (< bi in)
                     (let-view ([it (slice-at its bi)])
                       (dml-append-cstring! msg (field it star-tbl)))))))
             (dml-err! DML_ERROR msg)
             (return DML_ERROR)]
            [(= rc -2)
             (dml-err! DML_TOOBIG (bytes-lit "too many columns in result set"))
             (return DML_TOOBIG)]
            [else
             (dml-err! 2 (bytes-lit "invalid projection slot"))
             (return 2)]))
        (mut-set! out-proj pmap)
        (mut-set! out-sid (perform DmlAllocScopeId))
        (mut-set! out-count rc)
        DML_OK))))

(define-fn (dml-emit-returning-cells! [pmap : (Ref SqlProjection)] [in-cols : (Ref SqlResultColumns)]
                                      [st : (Ref SqlStatement)]
                                      [vals : (Ref (Slice SqlResultCell nc))] [nc : u64]
                                      [rid : i64] [sid : u64]
                                      [out-rows : (Mut SqlResultRows)]) -> i32
  #:effects (DmlSetError DmlCheckPageErr DmlEvalRowExpr DmlGetErr)
  (with-view ([slots pmap -> slots] [ri st -> returning-items])
    (let-view ([(sxs sn) (vec-slice slots)] [(its in) (boxed-slice-view ri)])
      (var [row : SqlResultRow (sql-result-row-new sn)])
      (var [rc : i32 DML_OK])
      (with-view #:mut ([cells row -> values])
        (let-view #:mut ([(dst dn) (boxed-slice-mut-view cells)])
          (for-index ([i sn])
            (when (= rc DML_OK)
              (if (>= i dn)
                  (set! rc -11)
                  (let ([sl (slice-ref sxs i)])
                    (if (>= (field sl source) 0)
                        (let ([k (zext u64 (field sl source))])
                          (if (>= k nc)
                              (set! rc -11)
                              (let-view ([v (slice-at vals k)])
                                (let-view #:mut ([d (slice-at dst i)])
                                  (mut-set! d (sql-cell-clone v))))))
                        (let ([k (zext u64 (field sl item))])
                          (if (>= k in)
                              (set! rc -11)
                              (let-view ([it (slice-at its k)] [(es en) (optional-box-view (field it expr))])
                                (if (= en 0)
                                    (set! rc -11)
                                    (let-view ([ex (slice-at es 0)])
                                      (let-view #:mut ([d (slice-at dst i)])
                                        (unless (perform DmlEvalRowExpr ex in-cols vals nc rid (field pmap has-rowid) sid d)
                                          (let ([ge (perform DmlGetErr)])
                                            (set! rc (if (!= ge DML_OK) ge DML_ERROR)))))))))))))))))
      (when (< rc 0) (return (sql-dml-write-scan-error! rc)))
      (when (= rc DML_OK)
        (set-field! row rowid rid)
        (set-field! row has-rowid (field pmap has-rowid))
        (sql-results-push! out-rows row))
      rc)))

(define-fn (dml-emit-returning! [pmap : (Ref SqlProjection)] [in-cols : (Ref SqlResultColumns)]
                                [st : (Ref SqlStatement)] [sid : u64]
                                [has-view : bool] [view : (Ref SqlWriteView)]
                                [has-row : bool] [row : (Ref SqlResultRow)]
                                [out-rows : (Mut SqlResultRows)]) -> i32
  #:effects (DmlSetError DmlCheckPageErr DmlEvalRowExpr DmlGetErr)
  (cond
    [has-view
     (var [vals : (Vec SqlResultCell) (vec-with-cap #:types (SqlResultCell) 64)])
     (dml-decode-write-view! view vals)
     (let-view ([(vs vn) (vec-slice vals)])
       (dml-emit-returning-cells! pmap in-cols st vs vn (field view id) sid out-rows))]
    [has-row
     (let-view ([(vs vn) (boxed-slice-view (field row values))])
       (dml-emit-returning-cells! pmap in-cols st vs vn (field row rowid) sid out-rows))]
    [else DML_OK]))

(define-fn (sql-dml-exec-write! [eng : (Ref DbEngine)] [tx : (Mut TxState)]
                                [st : (Ref SqlStatement)]
                                [tm : (Ref SqlTable)] [tm-tok : u64] [tid : u32]
                                [all-idxs : (Ref SqlIndexes)] [colls : (Ref SqlCollations)]
                                [has-out : bool] [has-trig-scope : bool] [has-multi-db : bool]
                                [has-update-cb : bool] [has-progress-cb : bool]
                                [fk-enabled : bool] [in-tx : bool] [defer-all : bool]
                                [repl-active : bool]
                                [out-changes : (Mut i32)]
                                [out-cols : (Mut SqlResultColumns)]
                                [out-rows : (Mut SqlResultRows)]) -> i32
  #:effects (DmlSetError DmlCheckPageErr DmlAllocScopeId DmlHasTriggers DmlFkHasChildRefs
             DmlSetHasDeferredFk DmlSetLastInsertRowid DmlUpdateHook DmlCoerceRichCol
             DmlEvalDefaultExpr DmlEvalGenExpr DmlEvalTableChecks DmlFireTriggers
             DmlNonBtreeInsert DmlNonBtreeDelete DmlReplTag DmlFkLookup DmlFkParentActions
             DmlUpsertTargetWhere DmlUpsertUpdateWhere DmlUpsertAssign DmlUpdateAssign
             DmlScanTable DmlExecSelect DmlStageValues DmlEvalRowExpr DmlFindSeqTid
             DmlTryInsertSelectSrc DmlGetErr WriteInterrupted SqlCollate)
  (mut-set! out-changes 0)
  (let ([idxs (sql-table-indexes all-idxs tm)]
        [kind (field st kind)])
    (cond
      [(= kind STMT_INSERT)
       (var [targets : SqlWriteTargets (dml-empty-targets)])
       (let ([ok-t (with-view ([cns st -> col-names])
                     (let-view ([(xs xn) (boxed-slice-view cns)])
                       (sql-dml-resolve-targets! tm xs xn #t #t targets)))])
         (unless ok-t (let ([ge (perform DmlGetErr)]) (return (if (!= ge DML_OK) ge DML_ERROR)))))
       (var [up-t : SqlWriteTargets (dml-empty-targets)])
       (with-view ([us st -> upserts])
         (let-view ([(uxs un) (boxed-slice-view us)])
           (for-index ([u un])
             (let-view ([uc (slice-at uxs u)])
               (when (not (field uc do-nothing))
                 (let ([ok-u (with-view ([scs uc -> set-cols])
                               (let-view ([(sx sn) (boxed-slice-view scs)])
                                 (sql-dml-resolve-targets! tm sx sn #f #t up-t)))])
                   (unless ok-u
                     (let ([ge (perform DmlGetErr)])
                       (return (if (!= ge DML_OK) ge DML_ERROR))))))))))
       (let ([seq-tid : i32 (if (dml-table-has-autoincrement? tm) (perform DmlFindSeqTid) -1)])
         ;; Fast path: streaming INSERT INTO dst SELECT ... FROM src
         (let-view ([(ss sn) (optional-box-view (field st insert-select))])
           (when (and (> sn 0) (sql-insert-source? st)
                      (not has-trig-scope) (not has-multi-db) (not has-update-cb)
                      (not has-progress-cb) (= (vec-len (field colls names)) 0)
                      (not (field tm has-custom)) (not (field tm has-rich-cols))
                      (not (sql-dml-indexes-has-non-btree? idxs))
                      (= (field (field tm layout) n-fks) 0)
                      (= (field (field tm layout) n-checks) 0)
                      (= (field (field tm layout) n-gen-cols) 0)
                      (not (dml-table-has-default-expr? tm))
                      (not (perform DmlHasTriggers tm-tok TRIG_INSERT))
                      (or (!= (field st conflict) CONFLICT_REPLACE)
                          (and (not (perform DmlFkHasChildRefs tm-tok))
                               (not (perform DmlHasTriggers tm-tok TRIG_DELETE))
                               (not (and repl-active (dml-table-needs-old-pk? tm))))))
             (let-view ([sel (slice-at ss 0)] [(cs cn) (boxed-slice-view (field sel cores))])
               (when (> cn 0)
                 (let-view ([core (slice-at cs 0)] [(fs fn) (boxed-slice-view (field core from))])
                   (when (> fn 0)
                     (let-view ([fi (slice-at fs 0)])
                       (var [lid : i64 0])
                       (var [set-lid : bool #f])
                       (let ([is-rc (perform DmlTryInsertSelectSrc tx (field fi table-name) (field fi alias)
                                             tm tm-tok tid idxs targets seq-tid out-changes lid set-lid)])
                         (when set-lid (perform DmlSetLastInsertRowid lid))
                         (when (!= is-rc 0)
                           (let ([ge (perform DmlGetErr)])
                             (return (if (!= ge DML_OK) ge (if (< is-rc 0) (- 0 is-rc) DML_OK)))))))))))))
         (var [ret-in-cols : SqlResultColumns (dml-empty-cols)])
         (var [ret-proj : SqlProjection (sql-projection 0 0 #f)])
         (var [ret-sid : u64 0])
         (var [ret-cnt : i32 0])
         (let ([rrc (dml-init-returning! tm st colls has-out ret-in-cols ret-proj out-cols ret-sid ret-cnt)])
           (when (!= rrc DML_OK) (return rrc)))
         (let ([need-fk-p (and fk-enabled (perform DmlFkHasChildRefs tm-tok))]
               [has-del-t (perform DmlHasTriggers tm-tok TRIG_DELETE)]
               [has-upd-t (perform DmlHasTriggers tm-tok TRIG_UPDATE)])
           (let ([rc (handle
                       (sql-dml-exec-insert! eng tx st tm tm-tok tid idxs colls targets seq-tid
                                             (> ret-cnt 0) fk-enabled in-tx defer-all need-fk-p
                                             has-del-t has-upd-t repl-active has-update-cb out-changes)
                       [(DmlEmitReturning _tx hv v hr r)
                        (dml-emit-returning! ret-proj ret-in-cols st ret-sid hv v hr r out-rows)])])
             (let ([ge (perform DmlGetErr)]) (if (!= ge DML_OK) ge rc)))))]
      [(= kind STMT_UPDATE)
       (var [ret-in-cols : SqlResultColumns (dml-empty-cols)])
       (var [ret-proj : SqlProjection (sql-projection 0 0 #f)])
       (var [ret-sid : u64 0])
       (var [ret-cnt : i32 0])
       (let ([rrc (dml-init-returning! tm st colls has-out ret-in-cols ret-proj out-cols ret-sid ret-cnt)])
         (when (!= rrc DML_OK) (return rrc)))
       (let ([need-fk-p (and fk-enabled (perform DmlFkHasChildRefs tm-tok))]
             [has-upd-t (perform DmlHasTriggers tm-tok TRIG_UPDATE)]
             [has-del-t (perform DmlHasTriggers tm-tok TRIG_DELETE)])
         (let ([rc (handle
                     (sql-dml-exec-update! eng tx st tm tm-tok tid idxs colls
                                           (> ret-cnt 0) fk-enabled in-tx defer-all need-fk-p
                                           has-upd-t has-del-t repl-active has-update-cb out-changes)
                     [(DmlEmitReturning _tx hv v hr r)
                      (dml-emit-returning! ret-proj ret-in-cols st ret-sid hv v hr r out-rows)])])
           (let ([ge (perform DmlGetErr)]) (if (!= ge DML_OK) ge rc))))]
      [else
       (var [ret-in-cols : SqlResultColumns (dml-empty-cols)])
       (var [ret-proj : SqlProjection (sql-projection 0 0 #f)])
       (var [ret-sid : u64 0])
       (var [ret-cnt : i32 0])
       (let ([rrc (dml-init-returning! tm st colls has-out ret-in-cols ret-proj out-cols ret-sid ret-cnt)])
         (when (!= rrc DML_OK) (return rrc)))
       (let ([need-fk-p (and fk-enabled (perform DmlFkHasChildRefs tm-tok))]
             [has-del-t (perform DmlHasTriggers tm-tok TRIG_DELETE)]
             [needs-old-pk (dml-table-needs-old-pk? tm)])
         (let ([rc (handle
                     (sql-dml-exec-delete! tx st tm tm-tok tid idxs colls
                                           (> ret-cnt 0) need-fk-p has-del-t
                                           repl-active needs-old-pk has-update-cb out-changes)
                     [(DmlEmitReturning _tx hv v hr r)
                      (dml-emit-returning! ret-proj ret-in-cols st ret-sid hv v hr r out-rows)])])
           (let ([ge (perform DmlGetErr)]) (if (!= ge DML_OK) ge rc))))])))
