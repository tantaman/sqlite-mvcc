#lang bedrock

;; 0-Unsafe, Z3-Verified Transactional DDL & Extended ALTER TABLE Engine
;; (`sqlite/sql-ddl-engine.rkt`).
;;
;; Migrated from `sqlite/engine/schema.brk` (`validate-table-rows-on-tx`,
;; `rekey-rows-for-int-pk`, `materialize-int-pk-rows`, `drop-and-collect-table-indexes-on-tx`,
;; `rebuild-table-indexes-on-tx`, `ddl-rename-dependencies`, `apply-rename-col-on-tx`,
;; `apply-rename-table-on-tx`, `apply-drop-col-on-tx`, `apply-alter-col-on-tx`,
;; `apply-add-constraint-on-tx`, `apply-drop-constraint-on-tx`, `apply-table-opt-on-tx`,
;; `enum-rewrite-dependent-tables-tx`, `apply-create-type-on-tx`, `apply-drop-type-on-tx`,
;; `apply-alter-type-on-tx`, and `stage-schema-change`).
;;
;; ZERO unsafe code, ZERO raw C allocations, SIMD HashMap PK duplicate detection,
;; and automatic savepoint rollback on any failure.

(require bedrock/std/vec
         bedrock/std/hashmap
         bedrock/std/cstring
         bedrock/std/optional-box
         bedrock/std/bytes-sugar
         "../common/bytes.rkt"
         "../storage/mvcc.rkt"
         "../format/repl-format.rkt"
         "../storage/storage-io.rkt"
         "../common/sql-text.rkt"
         "../grammar/sql-lexer-safe.rkt"
         "../grammar/sql-parser-ast.rkt"
         "../sql-core/sql-tree.rkt"
         "../common/sql-cell.rkt"
         "../sql-core/sql-results.rkt"
         "../sql-core/sql-table.rkt"
         "../sql-core/sql-index.rkt"
         "../sql-core/sql-catalog.rkt"
         "../sql-core/sql-collation.rkt"
         "sql-ddl.rkt"
         "../sql-rows/sql-schema.rkt"
         "../grammar/sql-rename.rkt"
         "sql-alter.rkt"
         "../sql-core/sql-alter-rewrite.rkt"
         "../sql-core/sql-enums.rkt"
         "../sql-rows/sql-write-rows.rkt"
         "../sql-rows/sql-write-record.rkt"
         "sql-write-rowid.rkt"
         "../sql-rows/sql-write-scan.rkt"
         "../sql-rows/sql-write-index.rkt"
         "../sql-rows/sql-bind.rkt"
         "../runtime/sql-sets.rkt"
         (only-in "../sql-rows/sql-write-bulk.rkt" WriteInterrupted)
         (only-in "../runtime/sql-rows.rkt" SqlCollate)
         (only-in "../sql-core/sql-eval.rkt" sql-cast)
         (only-in "../sql-core/sql-rich-types.rkt"
                  RichEnumLookup RichEnumFindByName RichEnumGetInfo
                  SUBTYPE_NONE SUBTYPE_BOOL SUBTYPE_UUID SUBTYPE_JSON
                  SUBTYPE_JSONB SUBTYPE_ENUM SUBTYPE_ARRAY
                  rich-coerce-col-val! rich-val-format-text!)
         "../runtime/volcano-expr.rkt")

(provide DdlTableInfo
         ddl-table-info-empty
         sql-ddl-tm-info!
         DdlSetError DdlMissingCollation
         DdlEvalChecks DdlCheckFkView DdlEvalUsing DdlEvalGenCols
         DdlStagePopIndex DdlBackfillVirtualCol DdlCheckViewForeign
         DdlCatClone DdlCatRelease DdlCatFindTable DdlCatFindView DdlCatFindViewSlot
         DdlCatFindIndex DdlCatFindTrigger DdlCatTableCount DdlCatTableAt DdlCatSetTable
         DdlParseTable DdlReleaseTable DdlSetTableId
         DdlTempFindTable DdlTempFindView
         DdlTmInfo DdlTmFindCol DdlTmColMeta DdlTmColUniqDiff
         DdlBridgeCreateTable DdlBridgeUpdateTable DdlBridgeDropTable DdlBridgeDropTableFk
         DdlBridgeMissingColl DdlBridgeAddCheck DdlBridgeAddSource DdlBridgeSchemaCopy
         DdlBridgeAlterDeps DdlBridgeCreateIndex DdlBridgeDropIndex
         DdlBridgePutDef DdlBridgeDropDef DdlBridgeValidateRows
         DdlBridgeDropCollectIndexes DdlBridgeRebuildIndexes DdlBridgeRebuildAutoindexes
         DdlBridgeRekeyIntPk DdlBridgeMatIntPk DdlBridgeRewriteDropCol DdlBridgeRewriteAlterCol
         DdlBridgeCheckDropColLocal DdlBridgeCheckDropColParentFk
         DdlBridgeCheckDropColChecks DdlBridgeDropCascadeTrigs
         DdlBridgeEnumCreate DdlBridgeEnumFind DdlBridgeEnumDropDep DdlBridgeEnumDropCat
         DdlBridgeEnumDropStage DdlBridgeEnumAlter DdlBridgeEnumColMask
         DdlBridgeEnumRewriteDefaults DdlBridgeEnumRewriteRows
         DdlBridgeReplStage
         sql-ddl-expr-references-col?
         sql-ddl-validate-table-rows!
         sql-ddl-rekey-rows-for-int-pk!
         sql-ddl-materialize-int-pk-rows!
         sql-ddl-rewrite-drop-col-rows!
         sql-ddl-rewrite-alter-col-rows!
         sql-ddl-rewrite-enum-rows!
         sql-ddl-drop-collect-indexes!
         sql-ddl-rebuild-indexes!
         sql-ddl-rename-non-btree-indexes!
         sql-ddl-check-drop-col-local!
         sql-ddl-check-drop-col-parent-fk!
         sql-ddl-check-drop-col-surviving-checks!
         sql-ddl-drop-cascade-triggers!
         sql-ddl-table-enum-col-mask
         sql-ddl-table-enum-arr-mask
         sql-ddl-enum-drop-has-dep
         sql-ddl-alter-col-needs-wrap?
         sql-ddl-table-has-autoincrement?
         sql-ddl-is-internal-name?
         sql-ddl-cols-uniq-diff?
         sql-ddl-stage-schema-change!)

;; ============================================================================
;; Constants & Thin Effects
;; ============================================================================

(define-const DDL_SQLITE_OK                  : i32 0)
(define-const DDL_SQLITE_ERROR               : i32 1)
(define-const DDL_SQLITE_READONLY            : i32 8)
(define-const DDL_SQLITE_INTERRUPT           : i32 9)
(define-const DDL_SQLITE_IOERR_READ          : i32 266)
(define-const DDL_SQLITE_CORRUPT             : i32 11)
(define-const DDL_SQLITE_FULL                : i32 13)
(define-const DDL_SQLITE_CONSTRAINT          : i32 19)
(define-const DDL_SQLITE_CONSTRAINT_FOREIGNKEY : i32 787)
(define-const DDL_SQLITE_CONSTRAINT_NOTNULL  : i32 1299)
(define-const DDL_SQLITE_CONSTRAINT_PRIMARYKEY : i32 1555)
(define-const DDL_SQLITE_CONSTRAINT_UNIQUE   : i32 2067)
(define-const DDL_SQLITE_CONSTRAINT_DATATYPE : i32 3091)
(define-const DDL_INT64_MIN                  : i64 -9223372036854775808)
(define-const DDL_INT64_MAX                  : i64 9223372036854775807)

(define-const DDL_RENAME_CREATE_NAME         : i32 0)
(define-const DDL_RENAME_ON_NAME             : i32 1)
(define-const DDL_RENAME_TABLE_COLUMN        : i32 2)
(define-const DDL_RENAME_INDEX_COLUMN        : i32 3)
(define-const DDL_RENAME_PARENT_COLUMN       : i32 4)
(define-const DDL_RENAME_PARENT_TABLE        : i32 5)

(define-const DDL_REPL_ADD_COL     : i32 1)
(define-const DDL_REPL_RENAME_COL  : i32 2)
(define-const DDL_REPL_RENAME_TBL  : i32 3)
(define-const DDL_REPL_ALTER_TBL   : i32 4)
(define-const DDL_REPL_DROP_TYPE   : i32 5)
(define-const DDL_REPL_ALTER_TYPE  : i32 6)

(define-struct DdlTableInfo #:layout c
  [ncols           : i32]
  [int-pk-col      : i32]
  [n-pk-cols       : i32]
  [n-unique-groups : i32]
  [n-checks        : u64]
  [n-fks           : u64]
  [is-strict       : bool]
  [without-rowid   : bool]
  [has-autoinc     : bool]
  [is-internal     : bool]
  [has-rich-cols   : bool]
  [name            : Bytes]
  [sql             : Bytes])

;; Diagnostic & callback effects
(define-effect (DdlSetError [code : i32] [msg : (Ref (Slice u8 n))] [n : u64]) -> Unit #:call)
(define-effect (DdlMissingCollation [name : (Ref (Slice u8 n))] [n : u64]) -> i32 #:call)
(define-effect (DdlEvalChecks [cat : u64] [tm : u64] [rid : i64]
                              [row : (Ref (Slice SqlResultCell nc))] [nc : u64]) -> i32 #:call)
(define-effect (DdlCheckFkView [tx : (Mut TxState)] [cat : u64] [tm : u64] [view : (Ref SqlWriteView)]) -> i32 #:call)
(define-effect (DdlEvalUsing [cat : u64] [tm : u64] [rid : i64]
                             [row : (Ref (Slice SqlResultCell nc))] [nc : u64]
                             [expr : (Ref SqlExpr)] [sid : u64]
                             [out : (Mut SqlResultCell)]) -> i32 #:call)
(define-effect (DdlEvalGenCols [tx : (Mut TxState)] [cat : u64] [tm : u64] [rid : i64]
                               [row : (Mut (Slice SqlResultCell nc))] [nc : u64]) -> i32 #:call)
(define-effect (DdlStagePopIndex [tx : (Mut TxState)] [tm : u64] [im : (Mut SqlIndex)]) -> i32 #:call)
(define-effect (DdlBackfillVirtualCol [tx : (Mut TxState)] [cur-cat : u64] [old-tm : u64] [new-tm : u64]) -> i32 #:call)
(define-effect (DdlCheckViewForeign [vm : (Ref SqlDefinition)]) -> i32 #:call)

;; Catalog snapshot token operations
(define-effect (DdlCatClone [src-cat : u64] [min-cap : i32]) -> u64 #:call)
(define-effect (DdlCatRelease [cat : u64]) -> Unit #:call)
(define-effect (DdlCatFindTable [cat : u64] [name : (Ref (Slice u8 n))] [n : u64]
                                [out-tid : (Mut i32)]) -> u64 #:call)
(define-effect (DdlCatFindView [cat : u64] [name : (Ref (Slice u8 n))] [n : u64]
                               [out-name : (Mut Bytes)]) -> u64 #:call)
(define-effect (DdlCatFindViewSlot [cat : u64] [name : (Ref (Slice u8 n))] [n : u64]) -> i32 #:call)
(define-effect (DdlCatFindIndex [cat : u64] [name : (Ref (Slice u8 n))] [n : u64]) -> i32 #:call)
(define-effect (DdlCatFindTrigger [cat : u64] [name : (Ref (Slice u8 n))] [n : u64]) -> i32 #:call)
(define-effect (DdlCatTableCount [cat : u64]) -> i32 #:call)
(define-effect (DdlCatTableAt [cat : u64] [tid : i32]) -> u64 #:call)
(define-effect (DdlCatSetTable [cat : u64] [tid : i32] [tm : u64]) -> Unit #:call)
(define-effect (DdlParseTable [cat : u64] [tid : i32] [sql : (Ref (Slice u8 n))] [n : u64]
                              [out-err : (Mut Bytes)]) -> u64 #:call)
(define-effect (DdlReleaseTable [tm : u64]) -> Unit #:call)
(define-effect (DdlSetTableId [tm : u64] [tid : i32]) -> Unit #:call)
(define-effect (DdlTempFindTable [name : (Ref (Slice u8 n))] [n : u64]) -> bool #:call)
(define-effect (DdlTempFindView [name : (Ref (Slice u8 n))] [n : u64]) -> bool #:call)

;; Table metadata & token-to-checked-Bedrock bridge effects (each handled in 3-8 lines in `core_bridge.rkt`)
(define-effect (DdlTmInfo [tm : u64] [out : (Mut DdlTableInfo)]) -> Unit #:call)
(define-effect (DdlTmFindCol [tm : u64] [name : (Ref (Slice u8 n))] [n : u64]) -> i32 #:call)
(define-effect (DdlTmColMeta [tm : u64] [ci : i32] [out-gen : (Mut u8)]
                             [out-is-pk : (Mut bool)] [out-name : (Mut Bytes)]) -> Unit #:call)
(define-effect (DdlTmColUniqDiff [tm1 : u64] [tm2 : u64]) -> bool #:call)

(define-effect (DdlBridgeCreateTable [tx : (Mut TxState)] [cat : u64] [tm : u64] [repl : bool] [out-tid : (Mut i32)]) -> i32 #:call)
(define-effect (DdlBridgeUpdateTable [tx : (Mut TxState)] [tid : u32] [tm : u64]) -> bool #:call)
(define-effect (DdlBridgeDropTable [tx : (Mut TxState)] [cat : u64] [tm : u64] [tid : u32] [seq-tid : i32] [repl : bool]) -> bool #:call)
(define-effect (DdlBridgeDropTableFk [tx : (Mut TxState)] [cur-cat : u64] [tm : u64] [tid : u32]) -> i32 #:call)
(define-effect (DdlBridgeMissingColl [tm : u64] [start : i32]) -> i32 #:call)
(define-effect (DdlBridgeAddCheck [tx : (Mut TxState)] [tm : u64] [ntm : u64] [tid : u32] [out-err : (Mut Bytes)]) -> i32 #:call)
(define-effect (DdlBridgeAddSource [tm : u64] [col : (Ref (Slice u8 n))] [n : u64] [out : (Mut Bytes)]) -> bool #:call)
(define-effect (DdlBridgeSchemaCopy [tx : (Mut TxState)] [old-tid : u32] [new-tid : u32] [ntm : u64] [new-cat : u64]) -> i32 #:call)
(define-effect (DdlBridgeAlterDeps [tx : (Mut TxState)] [old-tm : u64] [ntm : u64] [tid : u32] [col : i32]
                                   [src-cat : u64] [dst-cat : u64]
                                   [old-col : (Ref (Slice u8 ocl))] [ocl : u64]
                                   [new-name : (Ref (Slice u8 nnl))] [nnl : u64]) -> i32 #:call)
(define-effect (DdlBridgeCreateIndex [tx : (Mut TxState)] [new-cat : u64] [tm : u64] [tid : u32]
                                     [raw-sql : (Ref (Slice u8 sl))] [sl : u64] [repl : bool]) -> i32 #:call)
(define-effect (DdlBridgeDropIndex [tx : (Mut TxState)] [cur-cat : u64] [new-cat : u64] [slot : i32] [repl : bool]) -> i32 #:call)
(define-effect (DdlBridgePutDef [tx : (Mut TxState)] [new-cat : u64] [is-view : bool] [check-foreign : bool]
                                [raw-sql : (Ref (Slice u8 sl))] [sl : u64] [repl : bool]) -> i32 #:call)
(define-effect (DdlBridgeDropDef [tx : (Mut TxState)] [cur-cat : u64] [new-cat : u64] [is-view : bool]
                                 [slot : i32] [repl : bool]) -> i32 #:call)
(define-effect (DdlBridgeValidateRows [tx : (Mut TxState)] [cat : u64] [tm : u64] [tid : u32]
                                      [not-null-ci : i32] [do-strict : bool]
                                      [do-checks : bool] [do-fks : bool]) -> i32 #:call)
(define-effect (DdlBridgeDropCollectIndexes [tx : (Mut TxState)] [cur-cat : u64] [new-cat : u64] [tm : u64]
                                            [has-dc : bool] [dc : (Ref (Slice u8 n))] [n : u64]
                                            [out-sqls : (Mut (Vec Bytes))]) -> i32 #:call)
(define-effect (DdlBridgeRebuildIndexes [tx : (Mut TxState)] [new-cat : u64] [ntm : u64] [tid : u32]
                                        [idx-sqls : (Ref (Vec Bytes))]) -> i32 #:call)
(define-effect (DdlBridgeRebuildAutoindexes [tx : (Mut TxState)] [new-cat : u64] [ntm : u64] [tid : u32]) -> i32 #:call)
(define-effect (DdlBridgeRekeyIntPk [tx : (Mut TxState)] [old-tm : u64] [new-tm : u64] [tid : u32]) -> i32 #:call)
(define-effect (DdlBridgeMatIntPk [tx : (Mut TxState)] [old-tm : u64] [tid : u32]) -> i32 #:call)
(define-effect (DdlBridgeRewriteDropCol [tx : (Mut TxState)] [old-tm : u64] [tid : u32] [drop-ci : i32]) -> i32 #:call)
(define-effect (DdlBridgeRewriteAlterCol [tx : (Mut TxState)] [cur-cat : u64] [new-cat : u64]
                                         [old-tm : u64] [new-tm : u64] [tid : u32] [ci : i32]
                                         [using-slot : (Ref (OptionalBox SqlExpr))]) -> i32 #:call)
(define-effect (DdlBridgeCheckDropColLocal [cur-cat : u64] [tm : u64] [drop-ci : i32]
                                           [col : (Ref (Slice u8 n))] [n : u64]
                                           [is-cascade : bool]) -> i32 #:call)
(define-effect (DdlBridgeCheckDropColParentFk [tm : u64] [ctm : u64]
                                              [col : (Ref (Slice u8 n))] [n : u64]) -> i32 #:call)
(define-effect (DdlBridgeCheckDropColChecks [ntm : u64] [col : (Ref (Slice u8 n))] [n : u64]) -> i32 #:call)
(define-effect (DdlBridgeDropCascadeTrigs [tx : (Mut TxState)] [cur-cat : u64] [new-cat : u64] [tm : u64]
                                          [col : (Ref (Slice u8 n))] [n : u64]) -> Unit #:call)
(define-effect (DdlBridgeEnumCreate [tx : (Mut TxState)] [cur-cat : u64] [new-cat : u64]
                                    [raw-sql : (Ref (Slice u8 n))] [n : u64] [repl : bool]
                                    [out-changed : (Mut bool)]) -> i32 #:call)
(define-effect (DdlBridgeEnumFind [cat : u64] [name : (Ref (Slice u8 n))] [n : u64]
                                  [out-name : (Mut Bytes)]) -> u32 #:call)
(define-effect (DdlBridgeEnumDropDep [tm : u64] [etid : u32] [out-col : (Mut Bytes)]) -> i32 #:call)
(define-effect (DdlBridgeEnumDropCat [new-cat : u64] [ename : (Ref (Slice u8 n))] [n : u64]) -> Unit #:call)
(define-effect (DdlBridgeEnumDropStage [tx : (Mut TxState)] [cur-cat : u64] [etid : u32]) -> i32 #:call)
(define-effect (DdlBridgeEnumAlter [tx : (Mut TxState)] [cur-cat : u64] [new-cat : u64] [st : (Ref SqlStatement)]
                                   [out-changed : (Mut bool)] [out-rewrite : (Mut bool)]
                                   [out-etid : (Mut u32)]) -> i32 #:call)
(define-effect (DdlBridgeEnumColMask [tm : u64] [etid : u32] [out-arr-mask : (Mut u64)]) -> u64 #:call)
(define-effect (DdlBridgeEnumRewriteDefaults [work-tm : u64] [new-cat : u64] [etid : u32]
                                             [col-mask : u64] [ro : (Ref Bytes)] [rn : (Ref Bytes)]
                                             [has-ren : bool]) -> Unit #:call)
(define-effect (DdlBridgeEnumRewriteRows [tx : (Mut TxState)] [old-tm : u64] [work-tm : u64]
                                         [new-cat : u64] [tid : u32] [etid : u32]
                                         [col-mask : u64] [is-drop : bool]
                                         [ro : (Ref Bytes)] [rn : (Ref Bytes)] [has-ren : bool]) -> i32 #:call)
(define-effect (DdlBridgeReplStage [tx : (Mut TxState)] [kind : i32] [tm : u64] [tid : u32] [i2 : i32]
                                   [s1 : (Ref Bytes)] [s2 : (Ref Bytes)]) -> Unit #:call)

;; ============================================================================
;; Local Helpers (0 unsafe)
;; ============================================================================

(define-fn (ddl-cstr-len [b : (Ref Bytes)]) -> u64
  (let-view ([(s n) (bytes-slice b)])
    (loop ([i : u64 0]) #:invariant (<= i n)
      (if (and (< i n) (!= (slice-ref s i) 0)) (recur (+! i 1)) i))))

(define-fn (ddl-err-bytes! [code : i32] [b : (Ref Bytes)]) -> Unit
  #:effects (DdlSetError)
  (let ([cl (ddl-cstr-len b)])
    (let-view ([(s n) (bytes-slice b)])
      (let ([tk (min cl n)])
        (let-view ([sub (sub-slice s 0 tk)])
          (perform DdlSetError code sub tk))))))

(define-fn (ddl-err-lit! [code : i32] [lit : Bytes]) -> Unit
  #:effects (DdlSetError)
  (ddl-err-bytes! code lit))

(define-fn (ddl-append-cstr! [out : (Mut Bytes)] [b : (Ref Bytes)]) -> Unit
  (let ([cl (ddl-cstr-len b)])
    (let-view ([(s n) (bytes-slice b)])
      (let ([tk (min cl n)])
        (when (> tk 0)
          (let-view ([sub (sub-slice s 0 tk)])
            (bytes-append-slice! out sub tk)))))))

(define-fn (ddl-append-lit! [out : (Mut Bytes)] [lit : Bytes]) -> Unit
  (let-view ([(s n) (bytes-slice lit)])
    (when (> n 0) (bytes-append-slice! out s n))))

(define-fn (ddl-err-fmt1! [code : i32] [p1 : Bytes] [arg : (Ref (Slice u8 n))] [n : u64] [p2 : Bytes]) -> Unit
  #:effects (DdlSetError)
  (var [b : Bytes (bytes-empty)])
  (ddl-append-lit! b p1)
  (when (> n 0) (bytes-append-slice! b arg n))
  (ddl-append-lit! b p2)
  (ddl-err-bytes! code b))

(define-fn (ddl-err-fmt2! [code : i32] [p1 : Bytes]
                          [a1 : (Ref (Slice u8 n1))] [n1 : u64] [p2 : Bytes]
                          [a2 : (Ref (Slice u8 n2))] [n2 : u64] [p3 : Bytes]) -> Unit
  #:effects (DdlSetError)
  (var [b : Bytes (bytes-empty)])
  (ddl-append-lit! b p1)
  (when (> n1 0) (bytes-append-slice! b a1 n1))
  (ddl-append-lit! b p2)
  (when (> n2 0) (bytes-append-slice! b a2 n2))
  (ddl-append-lit! b p3)
  (ddl-err-bytes! code b))

(define-fn (ddl-ci-eq-bytes-slice? [b : (Ref Bytes)] [s : (Ref (Slice u8 n))] [n : u64]) -> bool
  (let ([cl (ddl-cstr-len b)])
    (and (= cl n)
         (let-view ([(bs bn) (bytes-slice b)])
           (and (<= cl bn)
                (let-view ([sub (sub-slice bs 0 cl)])
                  (= (slice-cmp-nocase sub s cl) 0)))))))

(define-fn (ddl-ci-eq-slices? [a : (Ref (Slice u8 na))] [na : u64]
                              [b : (Ref (Slice u8 nb))] [nb : u64]) -> bool
  (and (= na nb) (= (slice-cmp-nocase a b na) 0)))

(define-fn (ddl-ci-eq-bytes? [a : (Ref Bytes)] [b : (Ref Bytes)]) -> bool
  (let ([la (ddl-cstr-len a)] [lb (ddl-cstr-len b)])
    (and (= la lb)
         (let-view ([(as na) (bytes-slice a)] [(bs nb) (bytes-slice b)])
           (and (<= la na) (<= lb nb)
                (let-view ([sa (sub-slice as 0 la)] [sb (sub-slice bs 0 la)])
                  (= (slice-cmp-nocase sa sb la) 0)))))))

(define-fn (ddl-bit64 [i : u64]) -> u64 #:inline always
  (if (< i 64) (shl (trunc u64 1) i) 0))

(define-fn (ddl-hash-i64 [k : (Ref i64)]) -> u64
  (let* ([v (zext u64 (deref k))]
         [h (* (bitxor v (shr v 33)) #xff51afd7ed558ccd)])
    (bitxor h (shr h 33))))

(define-fn (ddl-eq-i64 [a : (Ref i64)] [b : (Ref i64)]) -> bool
  (= (deref a) (deref b)))

(define-fn (ddl-int-cell [x : i64] [sub : u8]) -> SqlResultCell #:inline always
  (SqlResultCell SQLITE_INTEGER #f sub #f (ValNum #:i x)
                 (vec-into-boxed-slice (vec-new #:types (u8)))))

(define-fn (ddl-float-cell [f : f64]) -> SqlResultCell #:inline always
  (if (f-nan? f)
      (sql-null-cell)
      (SqlResultCell SQLITE_FLOAT #f 0 #f (ValNum #:f f)
                     (vec-into-boxed-slice (vec-new #:types (u8))))))

(define-fn (sql-ddl-table-has-autoincrement? [tm : (Ref SqlTable)]) -> bool
  (let ([pk (field (field tm layout) int-pk-col)])
    (when (< pk 0) (return #f))
    (with-view ([cols tm -> cols])
      (let-view ([(cs cn) (vec-slice cols)])
        (let ([u (zext u64 pk)])
          (and (< u cn) (let-view ([cm (slice-at cs u)]) (field cm autoincrement))))))))

(define-fn (sql-ddl-is-internal-name? [lower-name : (Ref Bytes)]) -> bool
  (let ([pfx (bytes-lit "__mvcc_")])
    (let-view ([(bs bn) (bytes-slice lower-name)] [(ps pn) (bytes-slice pfx)])
      (and (>= bn pn)
           (loop ([i : u64 0]) #:invariant (<= i pn)
             (if (< i pn)
                 (if (= (slice-ref bs i) (slice-ref ps i)) (recur (+! i 1)) #f)
                 #t))))))

;; Recursively test whether `e` references column `col-name`.
(define-fn (sql-ddl-expr-references-col? [e : (Ref SqlExpr)]
                                         [col : (Ref (Slice u8 clen))] [clen : u64]) -> bool
  (when (= (field e kind) EXPR_COL)
    (when (not (cstring-null? (field e col)))
      (let-view ([(cs cn) (cstring-view (field e col))])
        (when (ddl-ci-eq-slices? cs cn col clen) (return #t)))))
  (when (let-view ([(xs n) (optional-box-view (field e a))])
          (and (> n 0) (let-view ([ea (slice-at xs 0)]) (sql-ddl-expr-references-col? ea col clen))))
    (return #t))
  (when (let-view ([(xs n) (optional-box-view (field e b))])
          (and (> n 0) (let-view ([eb (slice-at xs 0)]) (sql-ddl-expr-references-col? eb col clen))))
    (return #t))
  (when (let-view ([(xs n) (optional-box-view (field e c))])
          (and (> n 0) (let-view ([ec (slice-at xs 0)]) (sql-ddl-expr-references-col? ec col clen))))
    (return #t))
  (with-view ([as e -> args] [ws e -> whens] [ts e -> thens])
    (let-view ([(axs an) (boxed-slice-view as)]
               [(wxs wn) (boxed-slice-view ws)]
               [(txs tn) (boxed-slice-view ts)])
      (for-index ([i an])
        (let-view ([sl (slice-at axs i)])
          (when (let-view ([(xs n) (optional-box-view sl)])
                  (and (> n 0) (let-view ([ea (slice-at xs 0)]) (sql-ddl-expr-references-col? ea col clen))))
            (return #t))))
      (for-index ([i wn])
        (let-view ([sl (slice-at wxs i)])
          (when (let-view ([(xs n) (optional-box-view sl)])
                  (and (> n 0) (let-view ([ew (slice-at xs 0)]) (sql-ddl-expr-references-col? ew col clen))))
            (return #t))))
      (for-index ([i tn])
        (let-view ([sl (slice-at txs i)])
          (when (let-view ([(xs n) (optional-box-view sl)])
                  (and (> n 0) (let-view ([et (slice-at xs 0)]) (sql-ddl-expr-references-col? et col clen))))
            (return #t))))))
  #f)

;; ============================================================================
;; Row Decoding, Encoding, STRICT/Rich Validation & WriteView Conversion
;; ============================================================================

(define-fn (ddl-decode-row! [tm : (Ref SqlTable)] [rowid : i64]
                            [raw : (Ref (Slice u8 rlen))] [rlen : u64]
                            [out : (Mut (Vec SqlResultCell))]) -> bool
  (vec-clear! out)
  (let ([nc-i (field (field tm layout) ncols)]
        [pk (field (field tm layout) int-pk-col)])
    (when (or (< nc-i 0) (> nc-i 64)) (return #f))
    (let ([nc (zext u64 nc-i)])
      (var [cells : (Array BvCell 64) (array-repeat (bv-cell-null) 64)])
      (var [info : RecordInfo (RecordInfo -1 -1 0 0 0)])
      (var [scratch : Bytes (bytes-empty)])
      (let ([end (let-view #:mut ([cs (array-slice cells)])
                   (let-view #:mut ([cs0 (sub-slice cs 0 nc)])
                     (bv-decode-record! raw rlen rowid pk #xffffffffffffffff 0 #f scratch cs0 nc info)))])
        ;; A malformed record gives UINT64_MAX.
        (when (> end nc) (return #f))
        (let ([endu (zext u64 end)])
          (with-view ([tcols tm -> cols])
            (let-view ([(tcs tcn) (vec-slice tcols)])
              (for-index ([c nc])
                (if (or (< c endu) (and (>= pk 0) (= c (zext u64 pk))))
                    (let* ([bc (array-ref cells c)]
                           [tag (field bc tag)]
                           [sub (field bc subtype)])
                      (cond
                        [(= tag SQLITE_INTEGER)
                         (vec-push! out (ddl-int-cell (field bc ival) sub))]
                        [(= tag SQLITE_FLOAT)
                         (vec-push! out (ddl-float-cell (field bc fval)))]
                        [(or (= tag SQLITE_TEXT) (= tag SQLITE_BLOB))
                         (let ([off (field bc off)] [len (field bc len)])
                           (if (and (<= off rlen) (<= len (- rlen off)))
                               (let-view ([sub-s (sub-slice raw off len)])
                                 (var [cell : SqlResultCell (sql-result-copy tag sub sub-s len)])
                                 (when (and (= tag SQLITE_TEXT) (= sub SUBTYPE_ENUM))
                                   (set-field! cell num (ValNum #:i (field bc ival))))
                                 (vec-push! out cell))
                               (let-view ([e0 (sub-slice raw 0 0)])
                                 (vec-push! out (sql-result-copy tag sub e0 0)))))]
                        [else (vec-push! out (sql-null-cell))]))
                    (if (< c tcn)
                        (let-view ([cm (slice-at tcs c)])
                          (if (field cm has-default)
                              (with-view ([dv cm -> default-val])
                                (vec-push! out (sql-cell-clone dv)))
                              (vec-push! out (sql-null-cell))))
                        (vec-push! out (sql-null-cell))))))))
        #t))))

(define-fn (ddl-put-cells! [tx : (Mut TxState)] [tid : u32] [rid : i64]
                           [row : (Ref (Slice SqlResultCell nc))] [nc : u64]) -> i32
  #:effects (DdlSetError)
  (when (> nc 64)
    (ddl-err-lit! DDL_SQLITE_ERROR (bytes-lit "too many columns"))
    (return DDL_SQLITE_ERROR))
  (var [tags  : (Array i32 64) (array-repeat (trunc i32 0) 64)])
  (var [ivals : (Array i64 64) (array-repeat (trunc i64 0) 64)])
  (var [fvals : (Array f64 64) (array-repeat 0.0 64)])
  (var [offs  : (Array u64 64) (array-repeat (trunc u64 0) 64)])
  (var [lens  : (Array u64 64) (array-repeat (trunc u64 0) 64)])
  (var [blob  : Bytes (bytes-empty)])
  (for-index ([i nc])
    (let-view ([v (slice-at row i)])
      (let ([vt (field v tag)] [vs (zext i32 (field v subtype))])
        (array-set! tags i (bitor vt (shl vs 8)))
        (array-set! ivals i (field v i))
        (array-set! fvals i (field v f))
        (if (or (= vt SQLITE_TEXT) (= vt SQLITE_BLOB))
            (let ([off (bytes-len blob)])
              (let-view ([(bs bl) (sql-cell-bytes v)])
                (array-set! offs i off)
                (array-set! lens i bl)
                (when (> bl 0) (bytes-append-slice! blob bs bl))))
            (begin
              (array-set! offs i (bytes-len blob))
              (array-set! lens i 0))))))
  (let ([rc (let-view ([ts (array-slice tags)] [is (array-slice ivals)] [fs (array-slice fvals)]
                       [os (array-slice offs)] [ls (array-slice lens)] [(bs bl) (bytes-slice blob)])
              (let-view ([tsn (sub-slice ts 0 nc)] [isn (sub-slice is 0 nc)] [fsn (sub-slice fs 0 nc)]
                         [osn (sub-slice os 0 nc)] [lsn (sub-slice ls 0 nc)])
                (sql-put-columns! tx tid rid tsn isn fsn bs bl osn lsn nc)))])
    (cond
      [(= rc 0) DDL_SQLITE_OK]
      [(= rc -1)
       (ddl-err-lit! DDL_SQLITE_ERROR (bytes-lit "record encode failed"))
       DDL_SQLITE_ERROR]
      [else
       (if (field tx read-only)
           (begin
             (ddl-err-lit! DDL_SQLITE_READONLY (bytes-lit "attempt to write a readonly database"))
             DDL_SQLITE_READONLY)
           (begin
             (ddl-err-lit! DDL_SQLITE_FULL (bytes-lit "transaction write failed"))
             DDL_SQLITE_FULL))])))

(define-fn (ddl-bind-write-table! [tx : (Mut TxState)] [tid : u32] [tm : (Ref SqlTable)]
                                  [out : (Mut BvTableMeta)]) -> bool
  (mut-set! out (sql-write-table-new tid (field (field tm layout) int-pk-col)))
  (unless (sql-bind-fields! out tm) (return #f))
  (when (!= (field (field tm layout) without-rowid) 0)
    (let ([cid (tx-table-clustered-idx tx tid)])
      (when (< cid 0) (return #f))
      (sql-bind-clustered! out cid)))
  #t)

(define-fn (ddl-view->cells! [view : (Ref SqlWriteView)] [out : (Mut (Vec SqlResultCell))]) -> Unit
  (vec-clear! out)
  (let ([w (min (field view width) 64)])
    (with-view ([slab view -> slab])
      (let-view ([(sb slen) (bytes-slice slab)])
        (for-index ([c w])
          (let* ([wc (array-ref (field view cells) c)]
                 [bc (field wc value)]
                 [tag (field bc tag)]
                 [sub (field wc subtype)])
            (cond
              [(= tag SQLITE_INTEGER)
               (vec-push! out (ddl-int-cell (field bc ival) sub))]
              [(= tag SQLITE_FLOAT)
               (vec-push! out (ddl-float-cell (field bc fval)))]
              [(or (= tag SQLITE_TEXT) (= tag SQLITE_BLOB))
               (let ([off (field bc off)] [len (field bc len)])
                 (if (and (<= off slen) (<= len (- slen off)))
                     (let-view ([sub-s (sub-slice sb off len)])
                       (var [cell : SqlResultCell (sql-result-copy tag sub sub-s len)])
                       (when (and (= tag SQLITE_TEXT) (= sub SUBTYPE_ENUM))
                         (set-field! cell num (ValNum #:i (field bc ival))))
                       (vec-push! out cell))
                     (let-view ([e0 (sub-slice sb 0 0)])
                       (vec-push! out (sql-result-copy tag sub e0 0)))))]
              [else (vec-push! out (sql-null-cell))])))))))

(define-fn (ddl-encode-cells-pk! [tm : (Ref SqlTable)]
                                 [row : (Ref (Slice SqlResultCell nc))] [nc : u64]
                                 [out : (Mut Bytes)]) -> bool
  (when (> nc 64) (return #f))
  (var [tags  : (Array i32 64) (array-repeat (trunc i32 0) 64)])
  (var [ivals : (Array i64 64) (array-repeat (trunc i64 0) 64)])
  (var [fvals : (Array f64 64) (array-repeat 0.0 64)])
  (var [offs  : (Array u64 64) (array-repeat (trunc u64 0) 64)])
  (var [lens  : (Array u64 64) (array-repeat (trunc u64 0) 64)])
  (var [blob  : Bytes (bytes-empty)])
  (for-index ([i nc])
    (let-view ([v (slice-at row i)])
      (let ([vt (field v tag)] [vs (zext i32 (field v subtype))])
        (array-set! tags i (bitor vt (shl vs 8)))
        (array-set! ivals i (field v i))
        (array-set! fvals i (field v f))
        (if (or (= vt SQLITE_TEXT) (= vt SQLITE_BLOB))
            (let ([off (bytes-len blob)])
              (let-view ([(bs bl) (sql-cell-bytes v)])
                (array-set! offs i off)
                (array-set! lens i bl)
                (when (> bl 0) (bytes-append-slice! blob bs bl))))
            (begin
              (array-set! offs i (bytes-len blob))
              (array-set! lens i 0))))))
  (let-view ([ts (array-slice tags)] [is (array-slice ivals)] [fs (array-slice fvals)]
             [os (array-slice offs)] [ls (array-slice lens)] [(bs bl) (bytes-slice blob)])
    (let-view ([tsn (sub-slice ts 0 nc)] [isn (sub-slice is 0 nc)] [fsn (sub-slice fs 0 nc)]
               [osn (sub-slice os 0 nc)] [lsn (sub-slice ls 0 nc)])
      (sql-encode-cols-pk! tm tsn isn fsn bs bl osn lsn nc out))))

(define-fn (ddl-put-cells-pk! [tx : (Mut TxState)] [tm : (Ref SqlTable)] [tid : u32]
                              [rid : i64] [has-pk : bool] [pk : (Ref Bytes)]
                              [row : (Ref (Slice SqlResultCell nc))] [nc : u64]) -> i32
  #:effects (DdlSetError)
  (when (= (field (field tm layout) without-rowid) 0)
    (return (ddl-put-cells! tx tid rid row nc)))
  (when (> nc 64)
    (ddl-err-lit! DDL_SQLITE_ERROR (bytes-lit "too many columns"))
    (return DDL_SQLITE_ERROR))
  (let ([cid (tx-table-clustered-idx tx tid)])
    (when (< cid 0)
      (ddl-err-lit! DDL_SQLITE_ERROR (bytes-lit "missing clustered primary key index"))
      (return DDL_SQLITE_ERROR))
    (var [enc-pk : Bytes (bytes-empty)])
    (if (and has-pk (> (bytes-len pk) 0))
        (bytes-append! enc-pk pk)
        (unless (ddl-encode-cells-pk! tm row nc enc-pk)
          (ddl-err-lit! DDL_SQLITE_CORRUPT (bytes-lit "corrupt record"))
          (return DDL_SQLITE_CORRUPT)))
    (var [tags  : (Array i32 64) (array-repeat (trunc i32 0) 64)])
    (var [ivals : (Array i64 64) (array-repeat (trunc i64 0) 64)])
    (var [fvals : (Array f64 64) (array-repeat 0.0 64)])
    (var [offs  : (Array u64 64) (array-repeat (trunc u64 0) 64)])
    (var [lens  : (Array u64 64) (array-repeat (trunc u64 0) 64)])
    (var [blob  : Bytes (bytes-empty)])
    (for-index ([i nc])
      (let-view ([v (slice-at row i)])
        (let ([vt (field v tag)] [vs (zext i32 (field v subtype))])
          (array-set! tags i (bitor vt (shl vs 8)))
          (array-set! ivals i (field v i))
          (array-set! fvals i (field v f))
          (if (or (= vt SQLITE_TEXT) (= vt SQLITE_BLOB))
              (let ([off (bytes-len blob)])
                (let-view ([(bs bl) (sql-cell-bytes v)])
                  (array-set! offs i off)
                  (array-set! lens i bl)
                  (when (> bl 0) (bytes-append-slice! blob bs bl))))
              (begin
                (array-set! offs i (bytes-len blob))
                (array-set! lens i 0))))))
    (let ([rc (let-view ([(pks pkl) (bytes-slice enc-pk)]
                         [ts (array-slice tags)] [is (array-slice ivals)] [fs (array-slice fvals)]
                         [os (array-slice offs)] [ls (array-slice lens)] [(bs bl) (bytes-slice blob)])
                (let-view ([tsn (sub-slice ts 0 nc)] [isn (sub-slice is 0 nc)] [fsn (sub-slice fs 0 nc)]
                           [osn (sub-slice os 0 nc)] [lsn (sub-slice ls 0 nc)])
                  (sql-put-kcolumns! tx (zext u32 cid) pks pkl tsn isn fsn bs bl osn lsn nc)))])
      (cond
        [(= rc 0) DDL_SQLITE_OK]
        [(= rc -1)
         (ddl-err-lit! DDL_SQLITE_ERROR (bytes-lit "record encode failed"))
         DDL_SQLITE_ERROR]
        [else
         (if (field tx read-only)
             (begin
               (ddl-err-lit! DDL_SQLITE_READONLY (bytes-lit "attempt to write a readonly database"))
               DDL_SQLITE_READONLY)
             (begin
               (ddl-err-lit! DDL_SQLITE_FULL (bytes-lit "transaction write failed"))
               DDL_SQLITE_FULL))]))))

(define-fn (ddl-build-write-view! [rid : i64] [row : (Ref (Slice SqlResultCell nc))] [nc : u64]
                                  [out : (Mut SqlWriteView)]) -> Unit
  (set-field! out id rid)
  (bytes-clear! (field out pk))
  (let ([lim (min nc 64)])
    (set-field! out width lim)
    (with-view #:mut ([slab out -> slab])
      (bytes-clear! slab)
      (for-index ([c lim])
        (let-view ([v (slice-at row c)])
          (let* ([vt (field v tag)]
                 [sub (field v subtype)]
                 [ctag (if (= vt SQLITE_NULL) 0 vt)]
                 [is-b (or (= vt SQLITE_TEXT) (= vt SQLITE_BLOB))]
                 [off (bytes-len slab)])
            (var [bl : u64 0])
            (when is-b
              (let-view ([(bs n) (sql-cell-bytes v)])
                (set! bl n)
                (when (> n 0) (bytes-append-slice! slab bs n))))
            (let ([bc (BvCell ctag 0 sub 0 (bv-num-of vt (field v i) (field v f))
                              (if is-b off 0) (if is-b bl 0))])
              (array-set! (field out cells) c (WriteCell bc sub)))))))))

(define-fn (ddl-strict-val-ok? [st : u8] [v : (Ref SqlResultCell)]) -> bool
  (let ([t (field v tag)] [sub (field v subtype)])
    (when (or (= t SQLITE_NULL) (= st STRICT_NONE) (= st STRICT_ANY)) (return #t))
    (cond
      [(or (= st STRICT_INT) (= st STRICT_INTEGER)) (= t SQLITE_INTEGER)]
      [(= st STRICT_REAL) (= t SQLITE_FLOAT)]
      [(= st STRICT_TEXT) (= t SQLITE_TEXT)]
      [(= st STRICT_BLOB) (= t SQLITE_BLOB)]
      [(= st STRICT_BOOL) (and (= t SQLITE_INTEGER) (= sub SUBTYPE_BOOL))]
      [(= st STRICT_UUID)
       (and (= t SQLITE_BLOB) (= sub SUBTYPE_UUID)
            (let-view ([(_s bl) (sql-cell-bytes v)]) (= bl 16)))]
      [(= st STRICT_JSON) (and (= t SQLITE_TEXT) (= sub SUBTYPE_JSON))]
      [(= st STRICT_JSONB) (and (= t SQLITE_BLOB) (= sub SUBTYPE_JSONB))]
      [(= st STRICT_ENUM) (and (= t SQLITE_TEXT) (= sub SUBTYPE_ENUM))]
      [(= st STRICT_ARRAY) (and (= t SQLITE_BLOB) (= sub SUBTYPE_ARRAY))]
      [else #t])))

(define-fn (ddl-strict-val-type-name [vt : i32]) -> Bytes
  (cond
    [(= vt SQLITE_INTEGER) (bytes-lit "INT")]
    [(= vt SQLITE_FLOAT) (bytes-lit "REAL")]
    [(= vt SQLITE_TEXT) (bytes-lit "TEXT")]
    [(= vt SQLITE_BLOB) (bytes-lit "BLOB")]
    [else (bytes-lit "NULL")]))

(define-fn (ddl-strict-col-type-name [st : u8]) -> Bytes
  (cond
    [(= st STRICT_INT) (bytes-lit "INT")]
    [(= st STRICT_INTEGER) (bytes-lit "INTEGER")]
    [(= st STRICT_REAL) (bytes-lit "REAL")]
    [(= st STRICT_TEXT) (bytes-lit "TEXT")]
    [(= st STRICT_BLOB) (bytes-lit "BLOB")]
    [(= st STRICT_BOOL) (bytes-lit "BOOLEAN")]
    [(= st STRICT_UUID) (bytes-lit "UUID")]
    [(= st STRICT_JSON) (bytes-lit "JSON")]
    [(= st STRICT_JSONB) (bytes-lit "JSONB")]
    [(= st STRICT_ENUM) (bytes-lit "ENUM")]
    [(= st STRICT_ARRAY) (bytes-lit "ARRAY")]
    [else (bytes-lit "ANY")]))

(define-fn (ddl-coerce-rich-cell! [enums : (Ref SqlEnums)] [cm : (Ref SqlField)]
                                  [v : (Ref SqlResultCell)] [out : (Mut SqlResultCell)]
                                  [err-out : (Mut Bytes)]) -> i32
  (var [ebuf : (Array u8 160) (array-repeat (trunc u8 0) 160)])
  (let ([rc
         (with-view ([cn cm -> name] [en cm -> enum-type-name])
           (let ([cl (ddl-cstr-len cn)] [el (ddl-cstr-len en)])
             (let-view ([(cs cbn) (bytes-slice cn)] [(es ebn) (bytes-slice en)])
               (let ([ctk (min cl cbn)] [etk (min el ebn)])
                 (let-view ([csub (sub-slice cs 0 ctk)] [esub (sub-slice es 0 etk)])
                   (let-view #:mut ([esl (array-slice ebuf)])
                     (handle
                       (rich-coerce-col-val! (field cm rich-type) (field cm elem-rich-type)
                                             (field cm enum-type-id)
                                             csub ctk esub etk v out esl 160)
                       [(RichEnumLookup tid lbl ln) (sql-enums-rich-lookup enums tid lbl ln)]
                       [(RichEnumFindByName nm nn) (sql-enums-rich-find-by-name enums nm nn)]
                       [(RichEnumGetInfo tid idx ob) (sql-enums-rich-get-info enums tid idx ob)])))))))])
    (when (!= rc DDL_SQLITE_OK)
      (bytes-clear! err-out)
      (loop ([i : u64 0]) #:invariant (<= i 160)
        (when (< i 160)
          (let ([ch (array-ref ebuf i)])
            (when (!= ch 0)
              (bytes-push! err-out ch)
              (recur (+! i 1)))))))
    rc))

(define-fn (ddl-check-strict-row! [tm : (Ref SqlTable)] [enums : (Ref SqlEnums)]
                                  [row : (Mut (Vec SqlResultCell))]) -> i32
  #:effects (DdlSetError)
  (let ([is-strict (!= (field (field tm layout) is-strict) 0)])
    (when (and (not is-strict) (not (field tm has-rich-cols))) (return DDL_SQLITE_OK))
    (let ([nc (with-view ([cs tm -> cols]) (vec-len cs))])
      (for-index ([i nc])
        (with-view ([tcols tm -> cols])
          (let-view ([(cs cn) (vec-slice tcols)])
            (when (< i cn)
              (let-view ([cm (slice-at cs i)])
                (when (!= (field cm rich-type) RICH_NONE)
                  (var [coerced : SqlResultCell (sql-null-cell)])
                  (var [emsg : Bytes (bytes-empty)])
                  (let ([crc (let-view ([(rs rn) (vec-slice row)])
                               (if (< i rn)
                                   (let-view ([rv (slice-at rs i)])
                                     (ddl-coerce-rich-cell! enums cm rv coerced emsg))
                                   DDL_SQLITE_OK))])
                    (when (!= crc DDL_SQLITE_OK)
                      (if (> (bytes-len emsg) 0)
                          (ddl-err-bytes! DDL_SQLITE_CONSTRAINT_DATATYPE emsg)
                          (ddl-err-lit! DDL_SQLITE_CONSTRAINT_DATATYPE (bytes-lit "datatype mismatch")))
                      (return DDL_SQLITE_CONSTRAINT_DATATYPE))
                    (let-view #:mut ([(rs rn) (vec-mut-slice row)])
                      (when (< i rn)
                        (slice-set! rs i coerced)))))
                (when is-strict
                  (let ([st (field cm strict-type)])
                    (let ([bad-vt (let-view ([(rs rn) (vec-slice row)])
                                    (if (< i rn)
                                        (let-view ([rv (slice-at rs i)])
                                          (if (ddl-strict-val-ok? st rv) -1 (field rv tag)))
                                        -1))])
                      (when (>= bad-vt 0)
                        (var [msg : Bytes (bytes-empty)])
                        (ddl-append-lit! msg (bytes-lit "cannot store "))
                        (ddl-append-lit! msg (ddl-strict-val-type-name bad-vt))
                        (ddl-append-lit! msg (bytes-lit " value in "))
                        (ddl-append-lit! msg (ddl-strict-col-type-name st))
                        (ddl-append-lit! msg (bytes-lit " column "))
                        (with-view ([tn tm -> name] [cnm cm -> name])
                          (ddl-append-cstr! msg tn)
                          (bytes-push! msg 46)
                          (ddl-append-cstr! msg cnm))
                        (ddl-err-bytes! DDL_SQLITE_CONSTRAINT_DATATYPE msg)
                        (return DDL_SQLITE_CONSTRAINT_DATATYPE))))))))))
      DDL_SQLITE_OK)))

(define-fn (ddl-val-to-text [v : (Ref SqlResultCell)]) -> SqlResultCell
  (when (!= (field v subtype) SUBTYPE_NONE)
    (var [rv : SqlResultCell (sql-null-cell)])
    (when (rich-val-format-text! v rv) (return rv)))
  (sql-cast AFF_TEXT v))

(define-fn (ddl-apply-col-affinity [v : (Ref SqlResultCell)] [aff : u8]) -> SqlResultCell
  (let ([t (field v tag)])
    (when (and (= aff AFF_TEXT) (!= (field v subtype) SUBTYPE_NONE) (!= t SQLITE_NULL))
      (return (ddl-val-to-text v)))
    (when (or (= aff AFF_NONE) (= aff AFF_BLOB) (= t SQLITE_NULL) (= t SQLITE_BLOB)
              (and (= aff AFF_TEXT) (not (bv-tag-needs-conv? t aff))))
      (return (sql-cell-clone v)))
    (when (= aff AFF_TEXT)
      (return (sql-cast AFF_TEXT v)))
    (let-view ([(s n) (sql-cell-bytes v)])
      (let ([c (bv-apply-numeric (BvCell t 0 0 0 (bv-num-of t (field v i) (field v f)) 0 n) aff s n)])
        (cond
          [(and (= (field c tag) t) (!= t SQLITE_FLOAT)) (sql-cell-clone v)]
          [(= (field c tag) SQLITE_INTEGER) (ddl-int-cell (field c ival) 0)]
          [(= (field c tag) SQLITE_FLOAT) (ddl-float-cell (field c fval))]
          [else (sql-cell-clone v)])))))

;; Collect all rows of `tid` in `tx` into owned `(Vec i64)` + `(Vec Bytes)`.
(define-fn (ddl-scan-all-rows! [tx : (Mut TxState)] [tid : u32]
                               [rids : (Mut (Vec i64))] [vals : (Mut (Vec Bytes))]) -> i32
  (vec-clear! rids)
  (vec-clear! vals)
  (handle
    (begin
      (handle
        (tx-scan-range-span tx tid DDL_INT64_MIN DDL_INT64_MAX)
        [(EmitKvSpan k buf off len)
         (vec-push! rids k)
         (var [b : Bytes (bytes-empty)])
         (let-view ([(s n) (bytes-slice buf)])
           (when (and (> len 0) (<= off n) (<= len (- n off)))
             (let-view ([sub (sub-slice s off len)])
               (bytes-append-slice! b sub len))))
         (vec-push! vals b)])
      0)
    [(TableNotFound) -1]))

;; ============================================================================
;; Part 1: Verified Row Validation, Rekey, Materialize & Rewrite Engines
;; ============================================================================

;; Validate all existing rows of `tm` on `tx` without modifying any row.
(define-fn (sql-ddl-validate-table-rows! [tx : (Mut TxState)] [tid : u32]
                                         [cat-tok : u64] [tm-tok : u64]
                                         [tm : (Ref SqlTable)] [enums : (Ref SqlEnums)]
                                         [not-null-ci : i32] [do-strict : bool]
                                         [do-checks : bool] [do-fks : bool]
                                         [fk-enabled : bool]) -> i32
  #:effects (DdlSetError DdlEvalChecks DdlCheckFkView)
  (var [meta : BvTableMeta (bv-table-meta-empty)])
  (unless (ddl-bind-write-table! tx tid tm meta)
    (ddl-err-lit! DDL_SQLITE_CORRUPT (bytes-lit "corrupt table schema"))
    (return DDL_SQLITE_CORRUPT))
  (var [walk : SqlWriteWalk (sql-write-walk! tx meta #xffffffffffffffff)])
  (var [view : SqlWriteView (sql-write-view-empty)])
  (var [fk-view : SqlWriteView (sql-write-view-empty)])
  (let ([nc-i (field (field tm layout) ncols)]
        [has-checks (> (with-view ([ck tm -> checks]) (vec-len ck)) 0)]
        [has-fks (> (with-view ([fk tm -> fks]) (vec-len fk)) 0)])
    (var [rc : i32 DDL_SQLITE_OK])
    (var [row : (Vec SqlResultCell) (vec-with-cap #:types (SqlResultCell) 64)])
    (loop ()
      (when (= rc DDL_SQLITE_OK)
        (let ([step (sql-write-walk-next! walk view)])
          (cond
            [(= step 0) (void)]
            [(< step 0)
             (let ([erc (if (= step -11) DDL_SQLITE_CORRUPT DDL_SQLITE_ERROR)])
               (ddl-err-lit! erc (if (= step -11) (bytes-lit "corrupt record") (bytes-lit "table scan error")))
               (set! rc erc))]
            [else
             (let ([rid (field view id)])
               (ddl-view->cells! view row)
               (when (and (= rc DDL_SQLITE_OK) (>= not-null-ci 0) (< not-null-ci nc-i))
                 (let ([is-null (let-view ([(rs rn) (vec-slice row)])
                                  (let ([u (zext u64 not-null-ci)])
                                    (and (< u rn) (let-view ([cv (slice-at rs u)]) (= (field cv tag) SQLITE_NULL)))))])
                   (when is-null
                     (var [msg : Bytes (bytes-empty)])
                     (ddl-append-lit! msg (bytes-lit "NOT NULL constraint failed: "))
                     (with-view ([tn tm -> name] [tcols tm -> cols])
                       (ddl-append-cstr! msg tn)
                       (bytes-push! msg 46)
                       (let-view ([(cs cn) (vec-slice tcols)])
                         (let ([u (zext u64 not-null-ci)])
                           (when (< u cn)
                             (let-view ([cm (slice-at cs u)])
                               (with-view ([cnm cm -> name]) (ddl-append-cstr! msg cnm)))))))
                     (ddl-err-bytes! DDL_SQLITE_CONSTRAINT_NOTNULL msg)
                     (set! rc DDL_SQLITE_CONSTRAINT_NOTNULL))))
               (when (and (= rc DDL_SQLITE_OK) do-strict)
                 (set! rc (ddl-check-strict-row! tm enums row)))
               (when (and (= rc DDL_SQLITE_OK) do-checks has-checks)
                 (set! rc (let-view ([(rs rn) (vec-slice row)])
                            (perform DdlEvalChecks cat-tok tm-tok rid rs rn))))
               (when (and (= rc DDL_SQLITE_OK) do-fks fk-enabled has-fks)
                 (let-view ([(rs rn) (vec-slice row)])
                   (ddl-build-write-view! rid rs rn fk-view))
                 (set! rc (perform DdlCheckFkView tx cat-tok tm-tok fk-view)))
               (when (= rc DDL_SQLITE_OK) (recur)))]))))
    rc))

;; Re-key rows when `new-tm` gains an INTEGER PRIMARY KEY column.
(define-fn (sql-ddl-rekey-rows-for-int-pk! [eng : (Ref DbEngine)] [tx : (Mut TxState)] [tid : u32]
                                           [old-tm : (Ref SqlTable)] [new-tm : (Ref SqlTable)]) -> i32
  #:effects (DdlSetError)
  (var [rids : (Vec i64) (vec-new #:types (i64))])
  (var [vals : (Vec Bytes) (vec-new #:types (Bytes))])
  (ignore (ddl-scan-all-rows! tx tid rids vals))
  (let ([n (vec-len rids)]
        [pk-ci (field (field new-tm layout) int-pk-col)])
    (when (or (= n 0) (< pk-ci 0)) (return DDL_SQLITE_OK))
    (let ([prev-supp (tx-set-repl-suppress! tx #t)])
      (var [seen : (HashMap i64 u8) (hashmap-with-cap #:types (i64 u8) n)])
      (var [new-rids : (Vec i64) (vec-with-cap #:types (i64) n)])
      (var [row : (Vec SqlResultCell) (vec-with-cap #:types (SqlResultCell) 64)])
      (var [rc : i32 DDL_SQLITE_OK])
      ;; Pass 1: validate all new PKs and detect duplicates before mutating
      (loop ([i : u64 0]) #:invariant (<= i n)
        (when (and (< i n) (= rc DDL_SQLITE_OK))
          (let ([rid (let-view ([(rs rn) (vec-slice rids)]) (if (< i rn) (slice-ref rs i) 0))])
            (let ([dok (let-view ([(vs vn) (vec-slice vals)])
                         (if (< i vn)
                             (let-view ([rb (slice-at vs i)] [(bs bl) (bytes-slice rb)])
                               (ddl-decode-row! old-tm rid bs bl row))
                             #f))])
              (if (not dok)
                  (begin
                    (ddl-err-lit! DDL_SQLITE_CORRUPT (bytes-lit "corrupt record"))
                    (set! rc DDL_SQLITE_CORRUPT))
                  (let ([pku (zext u64 pk-ci)])
                    (let-view ([(rs rn) (vec-slice row)])
                      (let ([is-int (and (< pku rn) (let-view ([pv (slice-at rs pku)]) (= (field pv tag) SQLITE_INTEGER)))]
                            [kval (if (< pku rn) (let-view ([pv (slice-at rs pku)]) (field pv i)) 0)])
                        (if (not is-int)
                            (begin
                              (var [msg : Bytes (bytes-empty)])
                              (ddl-append-lit! msg (bytes-lit "PRIMARY KEY column "))
                              (with-view ([tcols new-tm -> cols])
                                (let-view ([(cs cn) (vec-slice tcols)])
                                  (when (< pku cn)
                                    (let-view ([cm (slice-at cs pku)])
                                      (with-view ([cnm cm -> name]) (ddl-append-cstr! msg cnm))))))
                              (ddl-append-lit! msg (bytes-lit " must contain non-NULL integers"))
                              (ddl-err-bytes! DDL_SQLITE_CONSTRAINT_PRIMARYKEY msg)
                              (set! rc DDL_SQLITE_CONSTRAINT_PRIMARYKEY))
                            (match (hashmap-insert-or-replace! seen kval (trunc u8 1) ddl-hash-i64 ddl-eq-i64)
                              [(MapSome _old)
                               (var [msg : Bytes (bytes-empty)])
                               (ddl-append-lit! msg (bytes-lit "UNIQUE constraint failed: "))
                               (with-view ([tn new-tm -> name] [tcols new-tm -> cols])
                                 (ddl-append-cstr! msg tn)
                                 (bytes-push! msg 46)
                                 (let-view ([(cs cn) (vec-slice tcols)])
                                   (when (< pku cn)
                                     (let-view ([cm (slice-at cs pku)])
                                       (with-view ([cnm cm -> name]) (ddl-append-cstr! msg cnm))))))
                               (ddl-err-bytes! DDL_SQLITE_CONSTRAINT_PRIMARYKEY msg)
                               (set! rc DDL_SQLITE_CONSTRAINT_PRIMARYKEY)]
                              [(MapNone)
                               (vec-push! new-rids kval)]))))))))
          (recur (+! i 1))))
      ;; Pass 2: delete old rowids and re-insert at new integer PKs
      (when (= rc DDL_SQLITE_OK)
        (for-index ([i n])
          (let ([old-rid (let-view ([(rs rn) (vec-slice rids)]) (if (< i rn) (slice-ref rs i) 0))])
            (ignore (handle (begin (tx-delete tx tid old-rid) 0) [(Conflict) -1]))))
        (loop ([i : u64 0]) #:invariant (<= i n)
          (when (and (< i n) (= rc DDL_SQLITE_OK))
            (let ([old-rid (let-view ([(rs rn) (vec-slice rids)]) (if (< i rn) (slice-ref rs i) 0))]
                  [new-rid (let-view ([(ns nn) (vec-slice new-rids)]) (if (< i nn) (slice-ref ns i) 0))])
              (let ([dok (let-view ([(vs vn) (vec-slice vals)])
                           (if (< i vn)
                               (let-view ([rb (slice-at vs i)] [(bs bl) (bytes-slice rb)])
                                 (ddl-decode-row! old-tm old-rid bs bl row))
                               #f))])
                (if (not dok)
                    (begin
                      (ddl-err-lit! DDL_SQLITE_CORRUPT (bytes-lit "corrupt record"))
                      (set! rc DDL_SQLITE_CORRUPT))
                    (begin
                      (set! rc (let-view ([(rs rn) (vec-slice row)])
                                 (ddl-put-cells! tx tid new-rid rs rn)))
                      (when (and (= rc DDL_SQLITE_OK) (>= new-rid 0))
                        (db-engine-sync-rowid! eng (+ (zext u64 new-rid) 1)))))))
            (recur (+! i 1)))))
      (ignore (tx-set-repl-suppress! tx prev-supp))
      rc)))

;; Materialize implicit INTEGER PRIMARY KEY values into stored records when dropping/changing PK.
(define-fn (sql-ddl-materialize-int-pk-rows! [tx : (Mut TxState)] [tid : u32]
                                             [old-tm : (Ref SqlTable)]) -> i32
  #:effects (DdlSetError)
  (var [rids : (Vec i64) (vec-new #:types (i64))])
  (var [vals : (Vec Bytes) (vec-new #:types (Bytes))])
  (ignore (ddl-scan-all-rows! tx tid rids vals))
  (let ([n (vec-len rids)])
    (when (= n 0) (return DDL_SQLITE_OK))
    (let ([prev-supp (tx-set-repl-suppress! tx #t)])
      (var [row : (Vec SqlResultCell) (vec-with-cap #:types (SqlResultCell) 64)])
      (var [rc : i32 DDL_SQLITE_OK])
      (loop ([i : u64 0]) #:invariant (<= i n)
        (when (and (< i n) (= rc DDL_SQLITE_OK))
          (let ([rid (let-view ([(rs rn) (vec-slice rids)]) (if (< i rn) (slice-ref rs i) 0))])
            (let ([dok (let-view ([(vs vn) (vec-slice vals)])
                         (if (< i vn)
                             (let-view ([rb (slice-at vs i)] [(bs bl) (bytes-slice rb)])
                               (ddl-decode-row! old-tm rid bs bl row))
                             #f))])
              (if (not dok)
                  (begin
                    (ddl-err-lit! DDL_SQLITE_CORRUPT (bytes-lit "corrupt record"))
                    (set! rc DDL_SQLITE_CORRUPT))
                  (set! rc (let-view ([(rs rn) (vec-slice row)])
                             (ddl-put-cells! tx tid rid rs rn))))))
          (recur (+! i 1))))
      (ignore (tx-set-repl-suppress! tx prev-supp))
      rc)))

;; Rewrite all rows of `tid` removing column `drop-ci`.
(define-fn (sql-ddl-rewrite-drop-col-rows! [tx : (Mut TxState)] [tid : u32]
                                           [old-tm : (Ref SqlTable)] [drop-ci : i32]) -> i32
  #:effects (DdlSetError)
  (var [meta : BvTableMeta (bv-table-meta-empty)])
  (unless (ddl-bind-write-table! tx tid old-tm meta)
    (ddl-err-lit! DDL_SQLITE_CORRUPT (bytes-lit "corrupt table schema"))
    (return DDL_SQLITE_CORRUPT))
  (var [walk : SqlWriteWalk (sql-write-walk! tx meta #xffffffffffffffff)])
  (var [view : SqlWriteView (sql-write-view-empty)])
  (let ([drop-u (if (>= drop-ci 0) (zext u64 drop-ci) 999)]
        [prev-supp (tx-set-repl-suppress! tx #t)])
    (var [old-row : (Vec SqlResultCell) (vec-with-cap #:types (SqlResultCell) 64)])
    (var [new-row : (Vec SqlResultCell) (vec-with-cap #:types (SqlResultCell) 64)])
    (var [rc : i32 DDL_SQLITE_OK])
    (loop ()
      (when (= rc DDL_SQLITE_OK)
        (let ([step (sql-write-walk-next! walk view)])
          (cond
            [(= step 0) (void)]
            [(< step 0)
             (let ([erc (if (= step -11) DDL_SQLITE_CORRUPT DDL_SQLITE_ERROR)])
               (ddl-err-lit! erc (if (= step -11) (bytes-lit "corrupt record") (bytes-lit "table scan error")))
               (set! rc erc))]
            [else
             (ddl-view->cells! view old-row)
             (vec-clear! new-row)
             (let-view ([(os on) (vec-slice old-row)])
               (for-index ([c on])
                 (when (!= c drop-u)
                   (vec-push! new-row (let-view ([cv (slice-at os c)]) (sql-cell-clone cv))))))
             (set! rc (with-view ([vpk view -> pk])
                        (let-view ([(ns nn) (vec-slice new-row)])
                          (ddl-put-cells-pk! tx old-tm tid (field view id) #t vpk ns nn))))
             (when (= rc DDL_SQLITE_OK) (recur))]))))
    (ignore (tx-set-repl-suppress! tx prev-supp))
    rc))

;; Rewrite all rows of `tid` for `ALTER COLUMN TYPE [USING expr]` with full validation & optional PK rekey.
(define-fn (sql-ddl-rewrite-alter-col-rows! [eng : (Ref DbEngine)] [tx : (Mut TxState)] [tid : u32]
                                            [new-cat-tok : u64] [old-tm-tok : u64] [new-tm-tok : u64]
                                            [old-tm : (Ref SqlTable)] [new-tm : (Ref SqlTable)]
                                            [cur-enums : (Ref SqlEnums)] [new-enums : (Ref SqlEnums)]
                                            [ci : i32] [using-slot : (Ref (OptionalBox SqlExpr))]
                                            [using-sid : u64] [fk-enabled : bool]) -> i32
  #:effects (DdlSetError DdlEvalUsing DdlEvalGenCols DdlEvalChecks DdlCheckFkView)
  (when (< ci 0) (return DDL_SQLITE_OK))
  (var [meta : BvTableMeta (bv-table-meta-empty)])
  (unless (ddl-bind-write-table! tx tid old-tm meta)
    (ddl-err-lit! DDL_SQLITE_CORRUPT (bytes-lit "corrupt table schema"))
    (return DDL_SQLITE_CORRUPT))
  (var [walk : SqlWriteWalk (sql-write-walk! tx meta #xffffffffffffffff)])
  (var [view : SqlWriteView (sql-write-view-empty)])
  (var [fk-view : SqlWriteView (sql-write-view-empty)])
  (let* ([old-pk (field (field old-tm layout) int-pk-col)]
         [new-pk (field (field new-tm layout) int-pk-col)]
         [without (!= (field (field old-tm layout) without-rowid) 0)]
         [has-gen (!= (field (field new-tm layout) has-generated) 0)]
         [is-strict (!= (field (field new-tm layout) is-strict) 0)]
         [has-checks (> (with-view ([ck new-tm -> checks]) (vec-len ck)) 0)]
         [has-fks (> (with-view ([fk new-tm -> fks]) (vec-len fk)) 0)]
         [ciu (zext u64 ci)]
         [rekey-int-pk (and (not without) (>= new-pk 0) (or (!= old-pk new-pk) (= ci new-pk)))])
    (var [rekey-clustered-pk : bool #f])
    (when without
      (let ([npk (min (if (> (field (field new-tm layout) n-pk-cols) 0)
                          (zext u64 (field (field new-tm layout) n-pk-cols)) 0) 16)])
        (for-index ([pk-i npk])
          (when (= (array-ref (field (field new-tm layout) pk-cols) pk-i) ci)
            (set! rekey-clustered-pk #t)))))
    (let ([need-rekey (or rekey-int-pk rekey-clustered-pk)]
          [prev-supp (tx-set-repl-suppress! tx #t)])
      (var [seen : (HashMap i64 u8) (hashmap-with-cap #:types (i64 u8) 0)])
      (var [seen-keys : SqlUniqueKeys (sql-unique-keys-new)])
      (var [old-rids : (Vec i64) (vec-new #:types (i64))])
      (var [new-rids : (Vec i64) (vec-new #:types (i64))])
      (var [old-pks  : (Vec Bytes) (vec-new #:types (Bytes))])
      (var [new-pks  : (Vec Bytes) (vec-new #:types (Bytes))])
      (var [staged-rows : (Vec (BoxedSlice SqlResultCell)) (vec-new #:types ((BoxedSlice SqlResultCell)))])
      (var [row : (Vec SqlResultCell) (vec-with-cap #:types (SqlResultCell) 64)])
      (var [rc : i32 DDL_SQLITE_OK])
      (loop ()
        (when (= rc DDL_SQLITE_OK)
          (let ([step (sql-write-walk-next! walk view)])
            (cond
              [(= step 0) (void)]
              [(< step 0)
               (let ([erc (if (= step -11) DDL_SQLITE_CORRUPT DDL_SQLITE_ERROR)])
                 (ddl-err-lit! erc (if (= step -11) (bytes-lit "corrupt record") (bytes-lit "table scan error")))
                 (set! rc erc))]
              [else
               (let ([rid (field view id)])
                 (ddl-view->cells! view row)
                 ;; Convert column `ci` using optional USING expression + target rich-type/affinity
                 (var [src-val : SqlResultCell (sql-null-cell)])
                 (let-view ([(ux un) (optional-box-view using-slot)])
                   (if (> un 0)
                       (let-view ([uexpr (slice-at ux 0)])
                         (set! rc (let-view ([(rs rn) (vec-slice row)])
                                    (perform DdlEvalUsing new-cat-tok old-tm-tok rid rs rn uexpr using-sid src-val))))
                       (let-view ([(rs rn) (vec-slice row)])
                         (when (< ciu rn)
                           (set! src-val (let-view ([cv (slice-at rs ciu)]) (sql-cell-clone cv)))))))
                 (when (= rc DDL_SQLITE_OK)
                   (var [converted : SqlResultCell (sql-null-cell)])
                   (var [emsg : Bytes (bytes-empty)])
                   (var [ncm-not-null : bool #f])
                   (with-view ([tcols new-tm -> cols])
                     (let-view ([(cs cn) (vec-slice tcols)])
                       (when (< ciu cn)
                         (let-view ([ncm (slice-at cs ciu)])
                           (set! ncm-not-null (field ncm not-null))
                           (if (!= (field ncm rich-type) RICH_NONE)
                               (begin
                                 (set! rc (ddl-coerce-rich-cell! cur-enums ncm src-val converted emsg))
                                 (when (!= rc DDL_SQLITE_OK)
                                   (if (> (bytes-len emsg) 0)
                                       (ddl-err-bytes! rc emsg)
                                       (ddl-err-lit! rc (bytes-lit "datatype mismatch")))))
                               (set! converted (ddl-apply-col-affinity src-val (field ncm affinity))))))))
                   (when (= rc DDL_SQLITE_OK)
                     (let-view #:mut ([(rs rn) (vec-mut-slice row)])
                       (when (< ciu rn) (slice-set! rs ciu converted)))
                     ;; Re-evaluate generated columns
                     (when has-gen
                       (set! rc (let-view #:mut ([(rs rn) (vec-mut-slice row)])
                                  (perform DdlEvalGenCols tx new-cat-tok new-tm-tok rid rs rn))))
                     ;; Check NOT NULL on altered column
                     (when (and (= rc DDL_SQLITE_OK) ncm-not-null)
                       (let ([is-null (let-view ([(rs rn) (vec-slice row)])
                                        (and (< ciu rn) (let-view ([cv (slice-at rs ciu)]) (= (field cv tag) SQLITE_NULL))))])
                         (when is-null
                           (var [msg : Bytes (bytes-empty)])
                           (ddl-append-lit! msg (bytes-lit "NOT NULL constraint failed: "))
                           (with-view ([tn new-tm -> name] [tcols new-tm -> cols])
                             (ddl-append-cstr! msg tn)
                             (bytes-push! msg 46)
                             (let-view ([(cs cn) (vec-slice tcols)])
                               (when (< ciu cn)
                                 (let-view ([cm (slice-at cs ciu)])
                                   (with-view ([cnm cm -> name]) (ddl-append-cstr! msg cnm))))))
                           (ddl-err-bytes! DDL_SQLITE_CONSTRAINT_NOTNULL msg)
                           (set! rc DDL_SQLITE_CONSTRAINT_NOTNULL))))
                     ;; Check STRICT / rich columns
                     (when (and (= rc DDL_SQLITE_OK) (or is-strict (field new-tm has-rich-cols)))
                       (set! rc (ddl-check-strict-row! new-tm new-enums row)))
                     ;; Check CHECK constraints
                     (when (and (= rc DDL_SQLITE_OK) has-checks)
                       (set! rc (let-view ([(rs rn) (vec-slice row)])
                                  (perform DdlEvalChecks new-cat-tok new-tm-tok rid rs rn))))
                     ;; Check FK constraints
                     (when (and (= rc DDL_SQLITE_OK) fk-enabled has-fks)
                       (let-view ([(rs rn) (vec-slice row)])
                         (ddl-build-write-view! rid rs rn fk-view))
                       (set! rc (perform DdlCheckFkView tx new-cat-tok new-tm-tok fk-view)))
                     ;; Stage for PK rekey or write immediately
                     (when (= rc DDL_SQLITE_OK)
                       (cond
                         [(and rekey-int-pk (>= new-pk 0))
                          (let ([pku (zext u64 new-pk)])
                            (let ([pk-ok (let-view ([(rs rn) (vec-slice row)])
                                           (and (< pku rn) (let-view ([pv (slice-at rs pku)]) (= (field pv tag) SQLITE_INTEGER))))]
                                  [kval (let-view ([(rs rn) (vec-slice row)])
                                          (if (< pku rn) (let-view ([pv (slice-at rs pku)]) (field pv i)) 0))])
                              (if (not pk-ok)
                                  (begin
                                    (var [msg : Bytes (bytes-empty)])
                                    (ddl-append-lit! msg (bytes-lit "PRIMARY KEY column "))
                                    (with-view ([tcols new-tm -> cols])
                                      (let-view ([(cs cn) (vec-slice tcols)])
                                        (when (< pku cn)
                                          (let-view ([cm (slice-at cs pku)])
                                            (with-view ([cnm cm -> name]) (ddl-append-cstr! msg cnm))))))
                                    (ddl-append-lit! msg (bytes-lit " must be INTEGER"))
                                    (ddl-err-bytes! DDL_SQLITE_CONSTRAINT_PRIMARYKEY msg)
                                    (set! rc DDL_SQLITE_CONSTRAINT_PRIMARYKEY))
                                  (match (hashmap-insert-or-replace! seen kval (trunc u8 1) ddl-hash-i64 ddl-eq-i64)
                                    [(MapSome _old)
                                     (var [msg : Bytes (bytes-empty)])
                                     (ddl-append-lit! msg (bytes-lit "UNIQUE constraint failed: "))
                                     (with-view ([tn new-tm -> name] [tcols new-tm -> cols])
                                       (ddl-append-cstr! msg tn)
                                       (bytes-push! msg 46)
                                       (let-view ([(cs cn) (vec-slice tcols)])
                                         (when (< pku cn)
                                           (let-view ([cm (slice-at cs pku)])
                                             (with-view ([cnm cm -> name]) (ddl-append-cstr! msg cnm))))))
                                     (ddl-err-bytes! DDL_SQLITE_CONSTRAINT_PRIMARYKEY msg)
                                     (set! rc DDL_SQLITE_CONSTRAINT_PRIMARYKEY)]
                                    [(MapNone)
                                     (vec-push! old-rids rid)
                                     (vec-push! new-rids kval)
                                     (let ([copy-v (vec-with-cap #:types (SqlResultCell) (vec-len row))])
                                       (let-view ([(rs rn) (vec-slice row)])
                                         (for-index ([c rn])
                                           (vec-push! copy-v (let-view ([cv (slice-at rs c)]) (sql-cell-clone cv)))))
                                       (vec-push! staged-rows (vec-into-boxed-slice copy-v)))]))))]
                         [rekey-clustered-pk
                          (var [npk : Bytes (bytes-empty)])
                          (let ([eok (let-view ([(rs rn) (vec-slice row)])
                                       (ddl-encode-cells-pk! new-tm rs rn npk))])
                            (if (not eok)
                                (begin
                                  (ddl-err-lit! DDL_SQLITE_CORRUPT (bytes-lit "corrupt record"))
                                  (set! rc DDL_SQLITE_CORRUPT))
                                (let ([dup (let-view ([(ps pn) (bytes-slice npk)])
                                             (sql-duplicate-key! seen-keys 0 ps pn))])
                                  (if dup
                                      (begin
                                        (var [pcols : (Array u8 512) (array-repeat (trunc u8 0) 512)])
                                        (let-view #:mut ([ps (array-slice pcols)])
                                          (sql-unique-pk-columns! new-tm ps 512))
                                        (var [msg : Bytes (bytes-empty)])
                                        (ddl-append-lit! msg (bytes-lit "UNIQUE constraint failed: "))
                                        (loop ([k : u64 0]) #:invariant (<= k 512)
                                          (when (< k 512)
                                            (let ([ch (array-ref pcols k)])
                                              (when (!= ch 0) (bytes-push! msg ch) (recur (+! k 1))))))
                                        (ddl-err-bytes! DDL_SQLITE_CONSTRAINT_PRIMARYKEY msg)
                                        (set! rc DDL_SQLITE_CONSTRAINT_PRIMARYKEY))
                                      (begin
                                        (vec-push! old-pks (with-view ([vpk view -> pk]) (bytes-clone vpk)))
                                        (vec-push! new-pks npk)
                                        (let ([copy-v (vec-with-cap #:types (SqlResultCell) (vec-len row))])
                                          (let-view ([(rs rn) (vec-slice row)])
                                            (for-index ([c rn])
                                              (vec-push! copy-v (let-view ([cv (slice-at rs c)]) (sql-cell-clone cv)))))
                                          (vec-push! staged-rows (vec-into-boxed-slice copy-v))))))))]
                         [else
                          (set! rc (with-view ([vpk view -> pk])
                                     (let-view ([(rs rn) (vec-slice row)])
                                       (ddl-put-cells-pk! tx new-tm tid rid #t vpk rs rn))))]))))
                 (when (= rc DDL_SQLITE_OK) (recur)))]))))
      ;; Commit rekeyed rows if needed
      (when (and need-rekey (= rc DDL_SQLITE_OK))
        (let ([ns (vec-len staged-rows)])
          (when (> ns 0)
            (if rekey-int-pk
                (begin
                  (let ([no (vec-len old-rids)])
                    (for-index ([i no])
                      (let ([old-rid (let-view ([(rs rn) (vec-slice old-rids)]) (if (< i rn) (slice-ref rs i) 0))])
                        (ignore (handle (begin (tx-delete tx tid old-rid) 0) [(Conflict) -1])))))
                  (loop ([i : u64 0]) #:invariant (<= i ns)
                    (when (and (< i ns) (= rc DDL_SQLITE_OK))
                      (let ([new-rid (let-view ([(nrs nrn) (vec-slice new-rids)]) (if (< i nrn) (slice-ref nrs i) 0))])
                        (set! rc (let-view ([(srs srn) (vec-slice staged-rows)])
                                   (if (< i srn)
                                       (let-view ([bs (slice-at srs i)] [(cs cn) (boxed-slice-view bs)])
                                         (ddl-put-cells! tx tid new-rid cs cn))
                                       DDL_SQLITE_OK)))
                        (when (and (= rc DDL_SQLITE_OK) (>= new-rid 0))
                          (db-engine-sync-rowid! eng (+ (zext u64 new-rid) 1))))
                      (recur (+! i 1)))))
                (let ([cid (tx-table-clustered-idx tx tid)])
                  (if (< cid 0)
                      (begin
                        (ddl-err-lit! DDL_SQLITE_ERROR (bytes-lit "missing clustered primary key index"))
                        (set! rc DDL_SQLITE_ERROR))
                      (begin
                        (let ([no (vec-len old-pks)])
                          (for-index ([i no])
                            (let ([opk (let-view ([(ops opn) (vec-slice old-pks)])
                                         (if (< i opn) (let-view ([b (slice-at ops i)]) (bytes-clone b)) (bytes-empty)))])
                              (ignore (handle (begin (tx-idx-delete tx (zext u32 cid) opk) 0) [(Conflict) -1])))))
                        (loop ([i : u64 0]) #:invariant (<= i ns)
                          (when (and (< i ns) (= rc DDL_SQLITE_OK))
                            (set! rc (let-view ([(srs srn) (vec-slice staged-rows)]
                                                [(nps npn) (vec-slice new-pks)])
                                       (if (and (< i srn) (< i npn))
                                           (let-view ([bs (slice-at srs i)] [(cs cn) (boxed-slice-view bs)]
                                                      [npk (slice-at nps i)])
                                             (ddl-put-cells-pk! tx new-tm tid 0 #t npk cs cn))
                                           DDL_SQLITE_OK)))
                            (recur (+! i 1)))))))))))
      (ignore (tx-set-repl-suppress! tx prev-supp))
      rc)))

;; Rewrite ENUM/ENUM[] cells of table `tid` on `tx` for DROP TYPE CASCADE or ALTER TYPE.
(define-fn (sql-ddl-rewrite-enum-rows! [tx : (Mut TxState)] [tid : u32]
                                       [old-tm : (Ref SqlTable)] [work-tm : (Ref SqlTable)]
                                       [new-enums : (Ref SqlEnums)]
                                       [etid : u32] [col-mask : u64] [is-drop : bool]
                                       [ro : (Ref Bytes)] [rn : (Ref Bytes)] [has-ren : bool]) -> i32
  #:effects (DdlSetError)
  (var [meta : BvTableMeta (bv-table-meta-empty)])
  (unless (ddl-bind-write-table! tx tid old-tm meta)
    (ddl-err-lit! DDL_SQLITE_CORRUPT (bytes-lit "corrupt table schema"))
    (return DDL_SQLITE_CORRUPT))
  (var [walk : SqlWriteWalk (sql-write-walk! tx meta #xffffffffffffffff)])
  (var [view : SqlWriteView (sql-write-view-empty)])
  (var [rekey-enum-pk : bool #f])
  (when (!= (field (field work-tm layout) without-rowid) 0)
    (let ([npk (min (if (> (field (field work-tm layout) n-pk-cols) 0)
                        (zext u64 (field (field work-tm layout) n-pk-cols)) 0) 16)])
      (for-index ([pk-i npk])
        (let ([pci (array-ref (field (field work-tm layout) pk-cols) pk-i)])
          (when (and (>= pci 0) (!= (bitand col-mask (ddl-bit64 (zext u64 pci))) 0))
            (set! rekey-enum-pk #t))))))
  (var [ek-old-pks : (Vec Bytes) (vec-new #:types (Bytes))])
  (var [ek-rows : (Vec (BoxedSlice SqlResultCell)) (vec-new #:types ((BoxedSlice SqlResultCell)))])
  (var [row : (Vec SqlResultCell) (vec-with-cap #:types (SqlResultCell) 64)])
  (var [rc : i32 DDL_SQLITE_OK])
  (let ([rol (ddl-cstr-len ro)] [rnl (ddl-cstr-len rn)])
    (let-view ([(ros ron) (bytes-slice ro)] [(rns rnn) (bytes-slice rn)])
      (let ([rotk (min rol ron)] [rntk (min rnl rnn)])
        (let-view ([rosub (sub-slice ros 0 rotk)] [rnsub (sub-slice rns 0 rntk)])
          (loop ()
            (when (= rc DDL_SQLITE_OK)
              (let ([step (sql-write-walk-next! walk view)])
                (cond
                  [(= step 0) (void)]
                  [(< step 0)
                   (let ([erc (if (= step -11) DDL_SQLITE_CORRUPT DDL_SQLITE_ERROR)])
                     (ddl-err-lit! erc (if (= step -11) (bytes-lit "corrupt record") (bytes-lit "table scan error")))
                     (set! rc erc))]
                  [else
                   (let ([rid (field view id)])
                     (ddl-view->cells! view row)
                     (let-view #:mut ([(rs rn2) (vec-mut-slice row)])
                       (for-index ([c rn2])
                         (when (!= (bitand col-mask (ddl-bit64 c)) 0)
                           (let-view #:mut ([cv (slice-at rs c)])
                             (sql-enum-rewrite-cell! new-enums etid is-drop
                                                     rosub rotk rnsub rntk has-ren cv)))))
                     (if rekey-enum-pk
                         (begin
                           (vec-push! ek-old-pks (with-view ([vpk view -> pk]) (bytes-clone vpk)))
                           (let ([copy-v (vec-with-cap #:types (SqlResultCell) (vec-len row))])
                             (let-view ([(rs rn2) (vec-slice row)])
                               (for-index ([c rn2])
                                 (vec-push! copy-v (let-view ([cv (slice-at rs c)]) (sql-cell-clone cv)))))
                             (vec-push! ek-rows (vec-into-boxed-slice copy-v))))
                         (set! rc (with-view ([vpk view -> pk])
                                    (let-view ([(rs rn2) (vec-slice row)])
                                      (ddl-put-cells-pk! tx work-tm tid rid #t vpk rs rn2)))))
                     (when (= rc DDL_SQLITE_OK) (recur)))]))))))))
  (when (and rekey-enum-pk (= rc DDL_SQLITE_OK))
    (let ([ns (vec-len ek-rows)])
      (when (> ns 0)
        (let ([cid (tx-table-clustered-idx tx tid)])
          (if (< cid 0)
              (begin
                (ddl-err-lit! DDL_SQLITE_ERROR (bytes-lit "missing clustered primary key index"))
                (set! rc DDL_SQLITE_ERROR))
              (let ([emp-pk (bytes-empty)])
                (let ([no (vec-len ek-old-pks)])
                  (for-index ([i no])
                    (let ([opk (let-view ([(ops opn) (vec-slice ek-old-pks)])
                                 (if (< i opn) (let-view ([b (slice-at ops i)]) (bytes-clone b)) (bytes-empty)))])
                      (ignore (handle (begin (tx-idx-delete tx (zext u32 cid) opk) 0) [(Conflict) -1])))))
                (loop ([i : u64 0]) #:invariant (<= i ns)
                  (when (and (< i ns) (= rc DDL_SQLITE_OK))
                    (set! rc (let-view ([(srs srn) (vec-slice ek-rows)])
                               (if (< i srn)
                                   (let-view ([bs (slice-at srs i)] [(cs cn) (boxed-slice-view bs)])
                                     (ddl-put-cells-pk! tx work-tm tid 0 #f emp-pk cs cn))
                                   DDL_SQLITE_OK)))
                    (recur (+! i 1))))))))))
  rc)

;; ============================================================================
;; Part 2: Index Collection/Rebuild & Schema Restriction Checkers (0 unsafe)
;; ============================================================================

;; Drop all indexes of `tm` on `tx` and `new-idxs`, collecting surviving explicit index SQLs.
(define-fn (sql-ddl-drop-collect-indexes! [tx : (Mut TxState)] [cur-idxs : (Ref SqlIndexes)]
                                          [new-idxs : (Mut SqlIndexes)] [tm : (Ref SqlTable)]
                                          [has-drop-col : bool]
                                          [drop-col : (Ref (Slice u8 dcl))] [dcl : u64]
                                          [out-sqls : (Mut (Vec Bytes))]) -> i32
  (vec-clear! out-sqls)
  (with-view ([ies cur-idxs -> entries] [tname tm -> name])
    (let-view ([(ixs nix) (vec-slice ies)])
      (for-index ([i nix])
        (let-view ([sh (slice-at ixs i)] [im (shared-deref sh)])
          (when (and (not (field im is-autoindex))
                     (with-view ([itn im -> tbl-name]) (ddl-ci-eq-bytes? itn tname)))
            (var [uses-dropped : bool #f])
            (when has-drop-col
              (with-view ([icols im -> cols])
                (let-view ([(ics icn) (vec-slice icols)])
                  (let ([lim (min (if (> (field im ncols) 0) (zext u64 (field im ncols)) 0) icn)])
                    (for-index ([k lim])
                      (let-view ([cn (slice-at ics k)])
                        (when (ddl-ci-eq-bytes-slice? cn drop-col dcl)
                          (set! uses-dropped #t))))))))
            (when (not uses-dropped)
              (with-view ([isql im -> sql])
                (when (> (ddl-cstr-len isql) 0)
                  (vec-push! out-sqls (bytes-clone isql))))))))))
  (unless (sql-ddl-drop-table-indexes! tx tm new-idxs)
    (return (if (field tx read-only) DDL_SQLITE_READONLY DDL_SQLITE_FULL)))
  DDL_SQLITE_OK)

;; Recreate & populate all autoindexes and surviving explicit indexes for `ntm` on `tx`.
(define-fn (sql-ddl-rebuild-indexes! [eng : (Ref DbEngine)] [tx : (Mut TxState)] [tid : u32]
                                     [ntm-tok : u64] [ntm : (Ref SqlTable)]
                                     [new-idxs : (Mut SqlIndexes)] [colls : (Ref SqlCollations)]
                                     [idx-sqls : (Ref (Vec Bytes))]) -> i32
  #:effects (WriteInterrupted SqlCollate DdlSetError DdlMissingCollation DdlStagePopIndex)
  (let ([arc (sql-ddl-rebuild-autoindexes! eng tx tid ntm new-idxs colls)])
    (when (< arc 0)
      (let ([ci (zext u64 (- -1 arc))])
        (return (with-view ([tcols ntm -> cols])
                  (let-view ([(cs cn) (vec-slice tcols)])
                    (if (< ci cn)
                        (let-view ([cm (slice-at cs ci)])
                          (with-view ([cname cm -> custom-name])
                            (let ([cl (ddl-cstr-len cname)])
                              (let-view ([(s sn) (bytes-slice cname)])
                                (let ([tk (min cl sn)])
                                  (let-view ([sub (sub-slice s 0 tk)])
                                    (perform DdlMissingCollation sub tk)))))))
                        DDL_SQLITE_ERROR))))))
    (when (!= arc DDL_SQLITE_OK)
      (with-view ([tn ntm -> name])
        (let ([tl (ddl-cstr-len tn)])
          (let-view ([(ts tbn) (bytes-slice tn)])
            (let ([tk (min tl tbn)])
              (let-view ([sub (sub-slice ts 0 tk)])
                (cond
                  [(= arc DDL_SQLITE_CONSTRAINT_PRIMARYKEY)
                   (ddl-err-fmt1! arc (bytes-lit "PRIMARY KEY constraint failed: ") sub tk (bytes-empty))]
                  [(= arc DDL_SQLITE_CONSTRAINT_NOTNULL)
                   (ddl-err-fmt1! arc (bytes-lit "NOT NULL constraint failed: ") sub tk (bytes-empty))]
                  [else
                   (ddl-err-fmt1! arc (bytes-lit "UNIQUE constraint failed: ") sub tk (bytes-empty))]))))))
      (return arc)))
  (let-view ([(sqs nsq) (vec-slice idx-sqls)])
    (for-index ([i nsq])
      (var [ebuf : (Array u8 256) (array-repeat (trunc u8 0) 256)])
      (var [im : SqlIndex
             (let-view ([sb (slice-at sqs i)])
               (let ([sl (ddl-cstr-len sb)])
                 (let-view ([(ss sbn) (bytes-slice sb)])
                   (let ([tk (min sl sbn)])
                     (let-view ([sub (sub-slice ss 0 tk)])
                       (let-view #:mut ([es (array-slice ebuf)])
                         (sql-index-parse sub tk es 256)))))))])
      (when (= (field im ncols) 0)
        (var [emsg : Bytes (bytes-empty)])
        (loop ([k : u64 0]) #:invariant (<= k 256)
          (when (< k 256)
            (let ([ch (array-ref ebuf k)])
              (when (!= ch 0) (bytes-push! emsg ch) (recur (+! k 1))))))
        (if (> (bytes-len emsg) 0)
            (ddl-err-bytes! DDL_SQLITE_ERROR emsg)
            (ddl-err-lit! DDL_SQLITE_ERROR (bytes-lit "invalid index after ALTER TABLE")))
        (return DDL_SQLITE_ERROR))
      (var [mcol : (Array u8 128) (array-repeat (trunc u8 0) 128)])
      (unless (let-view #:mut ([ms (array-slice mcol)]) (sql-index-bind! im ntm ms 128))
        (var [mc : Bytes (bytes-empty)])
        (loop ([k : u64 0]) #:invariant (<= k 128)
          (when (< k 128)
            (let ([ch (array-ref mcol k)])
              (when (!= ch 0) (bytes-push! mc ch) (recur (+! k 1))))))
        (let-view ([(ms mn) (bytes-slice mc)])
          (ddl-err-fmt1! DDL_SQLITE_ERROR (bytes-lit "no such column: ") ms mn (bytes-empty)))
        (return DDL_SQLITE_ERROR))
      (let ([prc (perform DdlStagePopIndex tx ntm-tok im)])
        (when (< prc 0)
          (let ([ci (zext u64 (- -1 prc))])
            (return (with-view ([tcols ntm -> cols])
                      (let-view ([(cs cn) (vec-slice tcols)])
                        (if (< ci cn)
                            (let-view ([cm (slice-at cs ci)])
                              (with-view ([cname cm -> custom-name])
                                (let ([cl (ddl-cstr-len cname)])
                                  (let-view ([(s sn) (bytes-slice cname)])
                                    (let ([tk (min cl sn)])
                                      (let-view ([sub (sub-slice s 0 tk)])
                                        (perform DdlMissingCollation sub tk)))))))
                            DDL_SQLITE_ERROR))))))
        (when (!= prc DDL_SQLITE_OK)
          (with-view ([inm im -> name])
            (let ([il (ddl-cstr-len inm)])
              (let-view ([(is ibn) (bytes-slice inm)])
                (let ([tk (min il ibn)])
                  (let-view ([sub (sub-slice is 0 tk)])
                    (if (= prc DDL_SQLITE_CONSTRAINT_UNIQUE)
                        (ddl-err-fmt1! prc (bytes-lit "UNIQUE constraint failed: ") sub tk (bytes-empty))
                        (ddl-err-fmt1! prc (bytes-lit "failed to rebuild index ") sub tk
                                       (bytes-lit " after ALTER TABLE"))))))))
          (return prc))
        (sql-index-put! new-idxs im))))
  DDL_SQLITE_OK)

;; Rebuild non-BTREE (FTS / VEC) indexes skipped by `sql-alter-dependencies!`.
(define-fn (sql-ddl-rename-non-btree-indexes! [tx : (Mut TxState)]
                                              [src-idxs : (Ref SqlIndexes)] [dst-idxs : (Mut SqlIndexes)]
                                              [old-tm : (Ref SqlTable)] [ntm-tok : u64] [ntm : (Ref SqlTable)]
                                              [col : i32]
                                              [old-col : (Ref (Slice u8 ocl))] [ocl : u64]
                                              [new-name : (Ref (Slice u8 nnl))] [nnl : u64]) -> i32
  #:effects (DdlSetError DdlStagePopIndex)
  (with-view ([ies src-idxs -> entries] [otn old-tm -> name])
    (let ([otl (ddl-cstr-len otn)])
      (let-view ([(ots otbn) (bytes-slice otn)])
        (let ([otk (min otl otbn)])
          (let-view ([ot-sub (sub-slice ots 0 otk)]
                     [(ixs nix) (vec-slice ies)])
            (for-index ([i nix])
              (let-view ([sh (slice-at ixs i)] [im (shared-deref sh)])
                (when (and (not (field im is-autoindex))
                           (!= (field im index-kind) IDX_KIND_BTREE)
                           (with-view ([itn im -> tbl-name]) (ddl-ci-eq-bytes? itn otn)))
                  (var [nsql : Bytes (bytes-empty)])
                  (let* ([rw-mode (if (>= col 0) DDL_RENAME_INDEX_COLUMN DDL_RENAME_ON_NAME)]
                        [changed (with-view ([isql im -> sql])
                                   (let ([sl (ddl-cstr-len isql)])
                                     (let-view ([(ss sbn) (bytes-slice isql)])
                                       (let ([stk (min sl sbn)])
                                         (let-view ([s-sub (sub-slice ss 0 stk)])
                                           (sql-rename! s-sub stk rw-mode #t ot-sub otk old-col ocl new-name nnl nsql))))))])
                    (if (not changed)
                        (when (< col 0)
                          (with-view ([inm im -> name])
                            (let ([il (ddl-cstr-len inm)])
                              (let-view ([(is ibn) (bytes-slice inm)])
                                (let ([tk (min il ibn)])
                                  (let-view ([sub (sub-slice is 0 tk)])
                                    (ddl-err-fmt1! DDL_SQLITE_ERROR (bytes-lit "failed to rewrite index ")
                                                   sub tk (bytes-lit " during RENAME TABLE")))))))
                          (return DDL_SQLITE_ERROR))
                        (begin
                          (var [ebuf : (Array u8 256) (array-repeat (trunc u8 0) 256)])
                          (var [nim : SqlIndex
                                 (let ([sl (ddl-cstr-len nsql)])
                                   (let-view ([(ss sbn) (bytes-slice nsql)])
                                     (let ([stk (min sl sbn)])
                                       (let-view ([s-sub (sub-slice ss 0 stk)])
                                         (let-view #:mut ([es (array-slice ebuf)])
                                           (sql-index-parse s-sub stk es 256))))))])
                          (when (= (field nim ncols) 0)
                            (var [emsg : Bytes (bytes-empty)])
                            (loop ([k : u64 0]) #:invariant (<= k 256)
                              (when (< k 256)
                                (let ([ch (array-ref ebuf k)])
                                  (when (!= ch 0) (bytes-push! emsg ch) (recur (+! k 1))))))
                            (if (> (bytes-len emsg) 0)
                                (ddl-err-bytes! DDL_SQLITE_ERROR emsg)
                                (ddl-err-lit! DDL_SQLITE_ERROR (bytes-lit "invalid index after RENAME")))
                            (return DDL_SQLITE_ERROR))
                          (var [mcol : (Array u8 128) (array-repeat (trunc u8 0) 128)])
                          (unless (let-view #:mut ([ms (array-slice mcol)]) (sql-index-bind! nim ntm ms 128))
                            (var [mc : Bytes (bytes-empty)])
                            (loop ([k : u64 0]) #:invariant (<= k 128)
                              (when (< k 128)
                                (let ([ch (array-ref mcol k)])
                                  (when (!= ch 0) (bytes-push! mc ch) (recur (+! k 1))))))
                            (let-view ([(ms mn) (bytes-slice mc)])
                              (ddl-err-fmt1! DDL_SQLITE_ERROR (bytes-lit "no such column: ") ms mn (bytes-empty)))
                            (return DDL_SQLITE_ERROR))
                          (when (and (>= col 0) (not (sql-ddl-drop-index! tx dst-idxs im)))
                            (ddl-err-lit! DDL_SQLITE_FULL (bytes-lit "failed to drop old index during RENAME COLUMN"))
                            (return DDL_SQLITE_FULL))
                          (let ([prc (perform DdlStagePopIndex tx ntm-tok nim)])
                            (when (!= prc DDL_SQLITE_OK)
                              (with-view ([inm im -> name])
                                (let ([il (ddl-cstr-len inm)])
                                  (let-view ([(is ibn) (bytes-slice inm)])
                                    (let ([tk (min il ibn)])
                                      (let-view ([sub (sub-slice is 0 tk)])
                                        (ddl-err-fmt1! prc (bytes-lit "failed to rebuild index ")
                                                       sub tk (bytes-lit " during RENAME")))))))
                              (return prc))
                            (sql-index-put! dst-idxs nim)))))))))))))
  DDL_SQLITE_OK)

;; Check all table-local, index, and trigger DROP COLUMN restrictions.
(define-fn (sql-ddl-check-drop-col-local! [tm : (Ref SqlTable)] [drop-ci : i32]
                                          [col : (Ref (Slice u8 clen))] [clen : u64]
                                          [idxs : (Ref SqlIndexes)] [trigs : (Ref SqlDefinitions)]
                                          [is-cascade : bool]) -> i32
  #:effects (DdlSetError)
  (let ([nc (field (field tm layout) ncols)])
    (when (<= nc 1)
      (with-view ([tn tm -> name])
        (let ([tl (ddl-cstr-len tn)])
          (let-view ([(ts tbn) (bytes-slice tn)])
            (let ([tk (min tl tbn)])
              (let-view ([sub (sub-slice ts 0 tk)])
                (ddl-err-fmt1! DDL_SQLITE_ERROR (bytes-lit "cannot drop the only column of table ")
                               sub tk (bytes-empty)))))))
      (return DDL_SQLITE_ERROR))
    ;; Reject dropping PRIMARY KEY column
    (let ([npk (field (field tm layout) n-pk-cols)])
      (for-index ([k (min (if (> npk 0) (zext u64 npk) 0) 16)])
        (when (= (array-ref (field (field tm layout) pk-cols) k) drop-ci)
          (ddl-err-fmt1! DDL_SQLITE_ERROR (bytes-lit "cannot drop PRIMARY KEY column: \"") col clen (bytes-lit "\""))
          (return DDL_SQLITE_ERROR))))
    ;; Reject dropping column in table-level UNIQUE constraint
    (let ([nug (field (field tm layout) n-unique-groups)])
      (for-index ([g (min (if (> nug 0) (zext u64 nug) 0) 16)])
        (let ([glen (array-ref (field (field tm layout) unique-group-len) g)])
          (for-index ([k (min (if (> glen 0) (zext u64 glen) 0) 16)])
            (let ([idx (+ (* g 16) k)])
              (when (and (< idx 256) (= (array-ref (field (field tm layout) unique-groups) idx) drop-ci))
                (ddl-err-fmt1! DDL_SQLITE_ERROR (bytes-lit "cannot drop UNIQUE column: \"") col clen (bytes-lit "\""))
                (return DDL_SQLITE_ERROR)))))))
    ;; Reject dropping column referenced by another generated column
    (with-view ([tcols tm -> cols])
      (let-view ([(cs cn) (vec-slice tcols)])
        (for-index ([i cn])
          (when (!= (trunc i32 i) drop-ci)
            (let-view ([cm (slice-at cs i)])
              (let-view ([(gx gn) (optional-box-view (field cm gen-expr))])
                (when (and (> gn 0) (let-view ([ge (slice-at gx 0)]) (sql-ddl-expr-references-col? ge col clen)))
                  (with-view ([cnm cm -> name])
                    (let ([cl2 (ddl-cstr-len cnm)])
                      (let-view ([(cs2 cb2) (bytes-slice cnm)])
                        (let ([tk2 (min cl2 cb2)])
                          (let-view ([sub2 (sub-slice cs2 0 tk2)])
                            (ddl-err-fmt2! DDL_SQLITE_ERROR
                                           (bytes-lit "cannot drop column \"") col clen
                                           (bytes-lit "\": referenced by generated column \"") sub2 tk2
                                           (bytes-lit "\"")))))))
                  (return DDL_SQLITE_ERROR))))))))
    ;; Reject dropping column referenced by multi-column child FK on this table
    (with-view ([fks tm -> fks])
      (let-view ([(fxs fn) (vec-slice fks)])
        (for-index ([fi fn])
          (let-view ([fk (slice-at fxs fi)])
            (when (> (field fk n-cols) 1)
              (for-index ([k (min (zext u64 (field fk n-cols)) 16)])
                (when (= (array-ref (field fk child-cols) k) drop-ci)
                  (ddl-err-fmt1! DDL_SQLITE_ERROR
                                 (bytes-lit "cannot drop column \"") col clen
                                 (bytes-lit "\": referenced by FOREIGN KEY"))
                  (return DDL_SQLITE_ERROR))))))))
    ;; Check explicit indexes (reject unless CASCADE)
    (when (not is-cascade)
      (with-view ([ies idxs -> entries] [tn tm -> name])
        (let-view ([(ixs nix) (vec-slice ies)])
          (for-index ([i nix])
            (let-view ([sh (slice-at ixs i)] [im (shared-deref sh)])
              (when (and (not (field im is-autoindex))
                         (with-view ([itn im -> tbl-name]) (ddl-ci-eq-bytes? itn tn)))
                (let ([inc (if (> (field im ncols) 0) (zext u64 (field im ncols)) 0)])
                  (for-index ([k (min inc 16)])
                    (when (= (array-ref (field im col-idxs) k) drop-ci)
                      (with-view ([inm im -> name])
                        (let ([il (ddl-cstr-len inm)])
                          (let-view ([(is ibn) (bytes-slice inm)])
                            (let ([tk (min il ibn)])
                              (let-view ([sub (sub-slice is 0 tk)])
                                (ddl-err-fmt2! DDL_SQLITE_ERROR
                                               (bytes-lit "cannot drop column \"") col clen
                                               (bytes-lit "\": column is used in index ") sub tk
                                               (bytes-empty)))))))
                      (return DDL_SQLITE_ERROR))))))))))
    ;; Check triggers UPDATE OF list (reject unless CASCADE)
    (when (not is-cascade)
      (with-view ([tes trigs -> entries] [tn tm -> name])
        (let-view ([(txs nt) (vec-slice tes)])
          (for-index ([i nt])
            (let-view ([sh (slice-at txs i)] [tr (shared-deref sh)])
              (when (with-view ([ttn tr -> tbl-name]) (ddl-ci-eq-bytes? ttn tn))
                (with-view ([tcols tr -> columns])
                  (let-view ([(cs cn) (vec-slice tcols)])
                    (for-index ([k cn])
                      (let-view ([uc (slice-at cs k)])
                        (when (ddl-ci-eq-bytes-slice? uc col clen)
                          (with-view ([trnm tr -> name])
                            (let ([tl (ddl-cstr-len trnm)])
                              (let-view ([(ts tbn) (bytes-slice trnm)])
                                (let ([tk (min tl tbn)])
                                  (let-view ([sub (sub-slice ts 0 tk)])
                                    (ddl-err-fmt2! DDL_SQLITE_ERROR
                                                   (bytes-lit "cannot drop column \"") col clen
                                                   (bytes-lit "\": referenced by trigger ") sub tk
                                                   (bytes-empty)))))))
                          (return DDL_SQLITE_ERROR))))))))))))
    DDL_SQLITE_OK))

;; Check whether child table `ctm` has a parent FK referencing `tm`'s dropped column `col`.
(define-fn (sql-ddl-check-drop-col-parent-fk! [tm : (Ref SqlTable)] [ctm : (Ref SqlTable)]
                                              [col : (Ref (Slice u8 clen))] [clen : u64]) -> i32
  #:effects (DdlSetError)
  (with-view ([fks ctm -> fks] [tlo tm -> lower-name])
    (let-view ([(fxs fn) (vec-slice fks)])
      (for-index ([fi fn])
        (let-view ([fk (slice-at fxs fi)])
          (when (with-view ([plo fk -> parent-lower]) (bytes-eq plo tlo))
            (with-view ([pcols fk -> parent-cols])
              (let-view ([(ps pn) (vec-slice pcols)])
                (for-index ([k pn])
                  (let-view ([pc (slice-at ps k)])
                    (when (ddl-ci-eq-bytes-slice? pc col clen)
                      (with-view ([ctn ctm -> name])
                        (let ([cl2 (ddl-cstr-len ctn)])
                          (let-view ([(cs2 cb2) (bytes-slice ctn)])
                            (let ([tk2 (min cl2 cb2)])
                              (let-view ([sub2 (sub-slice cs2 0 tk2)])
                                (ddl-err-fmt2! DDL_SQLITE_ERROR
                                               (bytes-lit "cannot drop column \"") col clen
                                               (bytes-lit "\": referenced by FOREIGN KEY in table ") sub2 tk2
                                               (bytes-empty)))))))
                      (return DDL_SQLITE_ERROR)))))))))))
  DDL_SQLITE_OK)

;; Reject if any surviving CHECK constraint on `ntm` references the dropped column `col`.
(define-fn (sql-ddl-check-drop-col-surviving-checks! [ntm : (Ref SqlTable)]
                                                     [col : (Ref (Slice u8 clen))] [clen : u64]) -> i32
  #:effects (DdlSetError)
  (with-view ([cks ntm -> checks])
    (let-view ([(cxs cn) (vec-slice cks)])
      (for-index ([k cn])
        (let-view ([chk (slice-at cxs k)])
          (let ([refs
                 (let-view ([(ex en) (optional-box-view (field chk expr))])
                   (if (> en 0)
                       (let-view ([ce (slice-at ex 0)]) (sql-ddl-expr-references-col? ce col clen))
                       (with-view ([src chk -> source])
                         (let ([sl (ddl-cstr-len src)])
                           (let-view ([(ss sbn) (bytes-slice src)])
                             (let ([stk (min sl sbn)])
                               (and (> stk 0) (> clen 0)
                                    (let-view ([sub (sub-slice ss 0 stk)])
                                      (sql-contains-ident? sub stk col clen)))))))))])
            (when refs
              (ddl-err-fmt1! DDL_SQLITE_ERROR (bytes-lit "cannot drop column \"") col clen
                             (bytes-lit "\": referenced by CHECK constraint"))
              (return DDL_SQLITE_ERROR)))))))
  DDL_SQLITE_OK)

;; Drop CASCADE triggers on `tm` whose `UPDATE OF` column list mentions `col`.
(define-fn (sql-ddl-drop-cascade-triggers! [tx : (Mut TxState)] [cur-trigs : (Ref SqlDefinitions)]
                                           [new-trigs : (Mut SqlDefinitions)] [tm : (Ref SqlTable)]
                                           [col : (Ref (Slice u8 clen))] [clen : u64]) -> Unit
  (with-view ([tes cur-trigs -> entries] [tn tm -> name])
    (let-view ([(txs nt) (vec-slice tes)])
      (for-index ([i nt])
        (let-view ([sh (slice-at txs i)] [tr (shared-deref sh)])
          (when (with-view ([ttn tr -> tbl-name]) (ddl-ci-eq-bytes? ttn tn))
            (var [hit : bool #f])
            (with-view ([tcols tr -> columns])
              (let-view ([(cs cn) (vec-slice tcols)])
                (for-index ([k cn])
                  (let-view ([uc (slice-at cs k)])
                    (when (ddl-ci-eq-bytes-slice? uc col clen)
                      (set! hit #t))))))
            (when hit
              (ignore (sql-ddl-drop-definition! tx new-trigs tr)))))))))

;; Compute 64-bit column bitmask for columns referencing ENUM type `etid`.
(define-fn (sql-ddl-table-enum-col-mask [tm : (Ref SqlTable)] [etid : u32]) -> u64
  (when (not (field tm has-rich-cols)) (return 0))
  (var [mask : u64 0])
  (with-view ([tcols tm -> cols])
    (let-view ([(cs cn) (vec-slice tcols)])
      (for-index ([c (min cn 64)])
        (let-view ([cm (slice-at cs c)])
          (when (or (and (= (field cm rich-type) RICH_ENUM) (= (field cm enum-type-id) etid))
                    (and (= (field cm rich-type) RICH_ARRAY) (= (field cm elem-rich-type) RICH_ENUM)
                         (= (field cm enum-type-id) etid)))
            (set! mask (bitor mask (ddl-bit64 c))))))))
  mask)

;; Return column index of first dependency on ENUM `etid`, or `-1`.
(define-fn (sql-ddl-enum-drop-has-dep [tm : (Ref SqlTable)] [etid : u32]) -> i32
  (when (not (field tm has-rich-cols)) (return -1))
  (with-view ([tcols tm -> cols])
    (let-view ([(cs cn) (vec-slice tcols)])
      (for-index ([c cn])
        (let-view ([cm (slice-at cs c)])
          (when (or (and (= (field cm rich-type) RICH_ENUM) (= (field cm enum-type-id) etid))
                    (and (= (field cm rich-type) RICH_ARRAY) (= (field cm elem-rich-type) RICH_ENUM)
                         (= (field cm enum-type-id) etid)))
            (return (trunc i32 c)))))))
  -1)

;; Decide whether `ALTER COLUMN SET DEFAULT <expr>` needs surrounding parentheses in CREATE TABLE SQL.
(define-fn (sql-ddl-alter-col-needs-wrap? [st : (Ref SqlStatement)]) -> bool
  (when (or (!= (field st alter-subkind) ALTER_COL_SET_DEFAULT)
            (cstring-null? (field st alter-col-sql)))
    (return #f))
  (let-view ([(ds dn) (cstring-view (field st alter-col-sql))])
    (when (= dn 0) (return #f))
    (when (= (slice-ref ds 0) 40) (return #f)) ;; already starts with '('
    (let ([is-bare-cur
           (or (ddl-ci-eq-bytes-slice? (bytes-lit "CURRENT_TIMESTAMP") ds dn)
               (ddl-ci-eq-bytes-slice? (bytes-lit "CURRENT_DATE") ds dn)
               (ddl-ci-eq-bytes-slice? (bytes-lit "CURRENT_TIME") ds dn))]
          [is-bare-lit
           (let-view ([(ax an) (optional-box-view (field st alter-expr))])
             (and (> an 0)
                  (let-view ([ae (slice-at ax 0)])
                    (or (= (field ae kind) EXPR_LIT)
                        (and (= (field ae kind) EXPR_UNARY)
                             (or (= (field ae op) TOK_MINUS) (= (field ae op) TOK_PLUS))
                             (let-view ([(cx cn) (optional-box-view (field ae a))])
                               (and (> cn 0) (let-view ([ce (slice-at cx 0)]) (= (field ce kind) EXPR_LIT)))))))))])
      (and (not is-bare-cur) (not is-bare-lit)))))

;; ============================================================================
;; Part 3: Full Transactional DDL & Extended ALTER TABLE Orchestrators (0 unsafe)
;; ============================================================================

(define-fn (ddl-table-info-empty) -> DdlTableInfo
  (DdlTableInfo 0 -1 0 0 0 0 #f #f #f #f #f (bytes-empty) (bytes-empty)))

(define-fn (sql-ddl-tm-info! [tm : (Ref SqlTable)] [out : (Mut DdlTableInfo)]) -> Unit
  (set-field! out ncols (field (field tm layout) ncols))
  (set-field! out int-pk-col (field (field tm layout) int-pk-col))
  (set-field! out n-pk-cols (field (field tm layout) n-pk-cols))
  (set-field! out n-unique-groups (field (field tm layout) n-unique-groups))
  (set-field! out n-checks (with-view ([ck tm -> checks]) (vec-len ck)))
  (set-field! out n-fks (with-view ([fk tm -> fks]) (vec-len fk)))
  (set-field! out is-strict (!= (field (field tm layout) is-strict) 0))
  (set-field! out without-rowid (!= (field (field tm layout) without-rowid) 0))
  (set-field! out has-autoinc (sql-ddl-table-has-autoincrement? tm))
  (set-field! out is-internal (with-view ([lo tm -> lower-name]) (sql-ddl-is-internal-name? lo)))
  (set-field! out has-rich-cols (field tm has-rich-cols))
  (with-view #:mut ([on out -> name] [os out -> sql])
    (bytes-clear! on)
    (bytes-clear! os)
    (with-view ([tn tm -> name] [ts tm -> sql])
      (ddl-append-cstr! on tn)
      (ddl-append-cstr! os ts))))

(define-fn (sql-ddl-table-enum-arr-mask [tm : (Ref SqlTable)] [etid : u32]) -> u64
  (when (not (field tm has-rich-cols)) (return 0))
  (var [mask : u64 0])
  (with-view ([tcols tm -> cols])
    (let-view ([(cs cn) (vec-slice tcols)])
      (for-index ([c (min cn 64)])
        (let-view ([cm (slice-at cs c)])
          (when (and (= (field cm rich-type) RICH_ARRAY)
                     (= (field cm elem-rich-type) RICH_ENUM)
                     (= (field cm enum-type-id) etid))
            (set! mask (bitor mask (ddl-bit64 c))))))))
  mask)

(define-fn (sql-ddl-cols-uniq-diff? [t1 : (Ref SqlTable)] [t2 : (Ref SqlTable)]) -> bool
  (with-view ([c1 t1 -> cols] [c2 t2 -> cols])
    (let-view ([(s1 n1) (vec-slice c1)] [(s2 n2) (vec-slice c2)])
      (let ([n (min n1 n2)])
        (for-index ([c n])
          (let-view ([f1 (slice-at s1 c)] [f2 (slice-at s2 c)])
            (when (!= (field f1 is-unique) (field f2 is-unique))
              (return #t)))))))
  #f)

(define-fn (ddl-cstr-bytes [c : (Ref CString)]) -> Bytes
  (if (cstring-null? c)
      (bytes-empty)
      (let-view ([(s n) (cstring-view c)]) (bytes-from-slice s n))))

(define-fn (ddl-find-table-for-alter! [cur-cat : u64] [st : (Ref SqlStatement)]
                                      [out-tid : (Mut i32)]) -> u64
  #:effects (DdlSetError DdlCatFindTable DdlCatFindView)
  (let ([tname (ddl-cstr-bytes (field st table-name))])
    (let-view ([(ts tn) (bytes-slice tname)])
      (let ([tm (perform DdlCatFindTable cur-cat ts tn out-tid)])
        (when (!= tm 0) (return tm))
        (var [vname : Bytes (bytes-empty)])
        (if (!= (perform DdlCatFindView cur-cat ts tn vname) 0)
            (ddl-err-fmt1! DDL_SQLITE_ERROR (bytes-lit "view ") ts tn (bytes-lit " may not be altered"))
            (ddl-err-fmt1! DDL_SQLITE_ERROR (bytes-lit "no such table: ") ts tn (bytes-empty)))
        0))))

;; Shared helper for RENAME TABLE & RENAME COLUMN: rewrite child FKs, rebuild B-tree/FTS/VEC deps & triggers.
(define-fn (ddl-rename-dependencies! [tx : (Mut TxState)] [src-cat : u64] [dst-cat : u64]
                                     [old-tm : u64] [old-tid : i32] [old-name : (Ref Bytes)]
                                     [ntm : u64] [ntid : i32] [col : i32]
                                     [st : (Ref SqlStatement)]) -> i32
  #:effects (DdlSetError DdlCatTableCount DdlCatTableAt DdlCatSetTable
             DdlTmInfo DdlParseTable DdlReleaseTable
             DdlBridgeUpdateTable DdlBridgeAlterDeps)
  (let ([old-col (if (< col 0) (bytes-empty) (ddl-cstr-bytes (field st alter-old-col)))]
        [new-nm  (if (< col 0) (ddl-cstr-bytes (field st rename-to)) (ddl-cstr-bytes (field st alter-new-col)))]
        [cap-tbls (perform DdlCatTableCount src-cat)])
    (let-view ([(ons onn) (bytes-slice old-name)]
               [(ocs ocn) (bytes-slice old-col)]
               [(nns nnn) (bytes-slice new-nm)])
      (var [cinfo : DdlTableInfo (ddl-table-info-empty)])
      (for-index ([i (if (> cap-tbls 0) (zext u64 cap-tbls) 0)])
        (let* ([ci (trunc i32 i)]
               [child (perform DdlCatTableAt src-cat ci)])
          (when (and (!= child 0) (!= child old-tm))
            (perform DdlTmInfo child cinfo)
            (when (> (field cinfo n-fks) 0)
              (var [nsql : Bytes (bytes-empty)])
              (let ([changed
                     (with-view ([csql cinfo -> sql])
                       (let-view ([(ss sn) (bytes-slice csql)])
                         (sql-rename! ss sn (if (< col 0) DDL_RENAME_PARENT_TABLE DDL_RENAME_PARENT_COLUMN)
                                      #f ons onn ocs ocn nns nnn nsql)))])
                (when changed
                  (var [ebuf : Bytes (bytes-empty)])
                  (let ([updated
                         (let ([sl (ddl-cstr-len nsql)])
                           (let-view ([(ss sbn) (bytes-slice nsql)])
                             (let ([tk (min sl sbn)])
                               (let-view ([sub (sub-slice ss 0 tk)])
                                 (perform DdlParseTable src-cat ci sub tk ebuf)))))])
                    (when (= updated 0)
                      (if (> (bytes-len ebuf) 0)
                          (ddl-err-bytes! DDL_SQLITE_ERROR ebuf)
                          (ddl-err-lit! DDL_SQLITE_ERROR (bytes-lit "invalid foreign key after RENAME")))
                      (return DDL_SQLITE_ERROR))
                    (unless (perform DdlBridgeUpdateTable tx (zext u32 ci) updated)
                      (perform DdlReleaseTable updated)
                      (ddl-err-lit! DDL_SQLITE_FULL (bytes-lit "failed to update child foreign key"))
                      (return DDL_SQLITE_FULL))
                    (perform DdlCatSetTable dst-cat ci updated))))))))
      (let ([rc (perform DdlBridgeAlterDeps tx old-tm ntm (zext u32 ntid) col src-cat dst-cat ocs ocn nns nnn)])
        (when (!= rc DDL_SQLITE_OK) (return rc)))
      (when (< col 0)
        (perform DdlCatSetTable dst-cat old-tid 0))
      DDL_SQLITE_OK)))

;; 1. CREATE TABLE
(define-fn (ddl-apply-create-table! [tx : (Mut TxState)] [cur-cat : u64] [st : (Ref SqlStatement)]
                                    [repl-on : bool] [out-new-cat : (Mut u64)]) -> i32
  #:effects (DdlSetError DdlCatFindTable DdlCatFindView DdlParseTable DdlReleaseTable
             DdlCatClone DdlCatRelease DdlTmInfo DdlBridgeMissingColl DdlBridgeCreateTable)
  (let ([tname (ddl-cstr-bytes (field st table-name))]
        [rsql  (ddl-cstr-bytes (field st raw-sql))])
    (let-view ([(ts tn) (bytes-slice tname)] [(rs rn) (bytes-slice rsql)])
      (var [dummy-tid : i32 0])
      (when (!= (perform DdlCatFindTable cur-cat ts tn dummy-tid) 0)
        (unless (field st if-not-exists)
          (ddl-err-fmt1! DDL_SQLITE_ERROR (bytes-lit "table ") ts tn (bytes-lit " already exists"))
          (return DDL_SQLITE_ERROR))
        (return DDL_SQLITE_OK))
      (var [vname : Bytes (bytes-empty)])
      (when (!= (perform DdlCatFindView cur-cat ts tn vname) 0)
        (unless (field st if-not-exists)
          (ddl-err-fmt1! DDL_SQLITE_ERROR (bytes-lit "view ") ts tn (bytes-lit " already exists"))
          (return DDL_SQLITE_ERROR))
        (return DDL_SQLITE_OK))
      (var [ebuf : Bytes (bytes-empty)])
      (let ([tm (perform DdlParseTable cur-cat 0 rs rn ebuf)])
        (when (= tm 0)
          (if (> (bytes-len ebuf) 0)
              (ddl-err-bytes! DDL_SQLITE_ERROR ebuf)
              (ddl-err-lit! DDL_SQLITE_ERROR (bytes-lit "invalid CREATE TABLE")))
          (return DDL_SQLITE_ERROR))
        (let ([mrc (perform DdlBridgeMissingColl tm 0)])
          (when (!= mrc DDL_SQLITE_OK)
            (perform DdlReleaseTable tm)
            (return mrc)))
        (var [info : DdlTableInfo (ddl-table-info-empty)])
        (perform DdlTmInfo tm info)
        (let ([new-cat (perform DdlCatClone cur-cat 0)])
          (var [tid : i32 0])
          (let ([rc (perform DdlBridgeCreateTable tx new-cat tm (and repl-on (not (field info is-internal))) tid)])
            (when (!= rc DDL_SQLITE_OK)
              (perform DdlCatRelease new-cat)
              (return rc)))
          (when (field info has-autoinc)
            (let ([sn (bytes-lit "sqlite_sequence")])
              (let-view ([(sns snn) (bytes-slice sn)])
                (when (= (perform DdlCatFindTable new-cat sns snn dummy-tid) 0)
                  (let ([ssql (bytes-lit "CREATE TABLE sqlite_sequence(name,seq)")])
                    (var [sebuf : Bytes (bytes-empty)])
                    (let ([seq (let-view ([(ss ssn) (bytes-slice ssql)])
                                 (perform DdlParseTable 0 0 ss ssn sebuf))])
                      (when (= seq 0)
                        (perform DdlCatRelease new-cat)
                        (ddl-err-lit! DDL_SQLITE_ERROR (bytes-lit "failed to create sqlite_sequence"))
                        (return DDL_SQLITE_ERROR))
                      (var [stid : i32 0])
                      (let ([src (perform DdlBridgeCreateTable tx new-cat seq repl-on stid)])
                        (when (!= src DDL_SQLITE_OK)
                          (perform DdlCatRelease new-cat)
                          (return src)))))))))
          (mut-set! out-new-cat new-cat)
          DDL_SQLITE_OK)))))

;; 2. DROP TABLE
(define-fn (ddl-apply-drop-table! [tx : (Mut TxState)] [cur-cat : u64] [st : (Ref SqlStatement)]
                                  [repl-on : bool] [out-new-cat : (Mut u64)]) -> i32
  #:effects (DdlSetError DdlCatFindTable DdlCatFindView DdlCatClone DdlCatRelease
             DdlTmInfo DdlBridgeDropTableFk DdlBridgeDropTable)
  (let ([tname (ddl-cstr-bytes (field st table-name))])
    (let-view ([(ts tn) (bytes-slice tname)])
      (var [tid : i32 0])
      (let ([existing (perform DdlCatFindTable cur-cat ts tn tid)])
        (when (= existing 0)
          (var [vname : Bytes (bytes-empty)])
          (when (!= (perform DdlCatFindView cur-cat ts tn vname) 0)
            (let-view ([(vs vn) (bytes-slice vname)])
              (ddl-err-fmt1! DDL_SQLITE_ERROR (bytes-lit "use DROP VIEW to delete view ") vs vn (bytes-empty)))
            (return DDL_SQLITE_ERROR))
          (unless (field st if-exists)
            (ddl-err-fmt1! DDL_SQLITE_ERROR (bytes-lit "no such table: ") ts tn (bytes-empty))
            (return DDL_SQLITE_ERROR))
          (return DDL_SQLITE_OK))
        (let ([fk-rc (perform DdlBridgeDropTableFk tx cur-cat existing (zext u32 tid))])
          (when (!= fk-rc DDL_SQLITE_OK) (return fk-rc)))
        (var [info : DdlTableInfo (ddl-table-info-empty)])
        (perform DdlTmInfo existing info)
        (var [seq-tid : i32 -1])
        (let ([sn (bytes-lit "sqlite_sequence")])
          (var [stid : i32 0])
          (let ([seq (let-view ([(sns snn) (bytes-slice sn)])
                       (perform DdlCatFindTable cur-cat sns snn stid))])
            (when (and (!= seq 0) (!= seq existing))
              (var [sinfo : DdlTableInfo (ddl-table-info-empty)])
              (perform DdlTmInfo seq sinfo)
              (when (>= (field sinfo ncols) 2) (set! seq-tid stid)))))
        (let ([new-cat (perform DdlCatClone cur-cat 0)])
          (unless (perform DdlBridgeDropTable tx new-cat existing (zext u32 tid) seq-tid
                           (and repl-on (not (field info is-internal))))
            (perform DdlCatRelease new-cat)
            (ddl-err-lit! DDL_SQLITE_FULL (bytes-lit "failed to stage DROP TABLE"))
            (return DDL_SQLITE_FULL))
          (mut-set! out-new-cat new-cat)
          DDL_SQLITE_OK)))))

;; 3. CREATE INDEX
(define-fn (ddl-apply-create-index! [tx : (Mut TxState)] [cur-cat : u64] [st : (Ref SqlStatement)]
                                    [repl-on : bool] [out-new-cat : (Mut u64)]) -> i32
  #:effects (DdlSetError DdlCatFindIndex DdlCatFindTable DdlCatFindView
             DdlCatClone DdlCatRelease DdlBridgeCreateIndex)
  (let ([iname (ddl-cstr-bytes (field st index-name))]
        [tname (ddl-cstr-bytes (field st table-name))]
        [rsql  (ddl-cstr-bytes (field st raw-sql))])
    (let-view ([(is in) (bytes-slice iname)] [(ts tn) (bytes-slice tname)] [(rs rn) (bytes-slice rsql)])
      (when (>= (perform DdlCatFindIndex cur-cat is in) 0)
        (unless (field st if-not-exists)
          (ddl-err-fmt1! DDL_SQLITE_ERROR (bytes-lit "index ") is in (bytes-lit " already exists"))
          (return DDL_SQLITE_ERROR))
        (return DDL_SQLITE_OK))
      (var [tid : i32 0])
      (let ([tm (perform DdlCatFindTable cur-cat ts tn tid)])
        (when (= tm 0)
          (var [vname : Bytes (bytes-empty)])
          (if (!= (perform DdlCatFindView cur-cat ts tn vname) 0)
              (ddl-err-lit! DDL_SQLITE_ERROR (bytes-lit "views may not be indexed"))
              (ddl-err-fmt1! DDL_SQLITE_ERROR (bytes-lit "no such table: ") ts tn (bytes-empty)))
          (return DDL_SQLITE_ERROR))
        (let ([new-cat (perform DdlCatClone cur-cat 0)])
          (let ([rc (perform DdlBridgeCreateIndex tx new-cat tm (zext u32 tid) rs rn repl-on)])
            (when (!= rc DDL_SQLITE_OK)
              (perform DdlCatRelease new-cat)
              (return rc)))
          (mut-set! out-new-cat new-cat)
          DDL_SQLITE_OK)))))

;; 4. DROP INDEX
(define-fn (ddl-apply-drop-index! [tx : (Mut TxState)] [cur-cat : u64] [st : (Ref SqlStatement)]
                                  [repl-on : bool] [out-new-cat : (Mut u64)]) -> i32
  #:effects (DdlSetError DdlCatFindIndex DdlCatClone DdlCatRelease DdlBridgeDropIndex)
  (let ([iname (ddl-cstr-bytes (field st index-name))])
    (let-view ([(is in) (bytes-slice iname)])
      (let ([slot (perform DdlCatFindIndex cur-cat is in)])
        (when (< slot 0)
          (unless (field st if-exists)
            (ddl-err-fmt1! DDL_SQLITE_ERROR (bytes-lit "no such index: ") is in (bytes-empty))
            (return DDL_SQLITE_ERROR))
          (return DDL_SQLITE_OK))
        (let ([new-cat (perform DdlCatClone cur-cat 0)])
          (let ([rc (perform DdlBridgeDropIndex tx cur-cat new-cat slot repl-on)])
            (when (!= rc DDL_SQLITE_OK)
              (perform DdlCatRelease new-cat)
              (return rc)))
          (mut-set! out-new-cat new-cat)
          DDL_SQLITE_OK)))))

;; 5. CREATE TRIGGER
(define-fn (ddl-apply-create-trigger! [tx : (Mut TxState)] [cur-cat : u64] [st : (Ref SqlStatement)]
                                      [is-temp-target : bool] [repl-on : bool]
                                      [out-new-cat : (Mut u64)]) -> i32
  #:effects (DdlSetError DdlCatFindTrigger DdlCatFindTable DdlCatFindView
             DdlTempFindTable DdlTempFindView DdlCatClone DdlCatRelease DdlBridgePutDef)
  (let ([iname (ddl-cstr-bytes (field st index-name))]
        [tname (ddl-cstr-bytes (field st table-name))]
        [rsql  (ddl-cstr-bytes (field st raw-sql))])
    (let-view ([(is in) (bytes-slice iname)] [(ts tn) (bytes-slice tname)] [(rs rn) (bytes-slice rsql)])
      (when (>= (perform DdlCatFindTrigger cur-cat is in) 0)
        (unless (field st if-not-exists)
          (ddl-err-fmt1! DDL_SQLITE_ERROR (bytes-lit "trigger ") is in (bytes-lit " already exists"))
          (return DDL_SQLITE_ERROR))
        (return DDL_SQLITE_OK))
      (var [tid : i32 0])
      (let ([has-tbl (or (!= (perform DdlCatFindTable cur-cat ts tn tid) 0)
                         (and is-temp-target (perform DdlTempFindTable ts tn)))])
        (when (not has-tbl)
          (var [vname : Bytes (bytes-empty)])
          (if (or (!= (perform DdlCatFindView cur-cat ts tn vname) 0)
                  (and is-temp-target (perform DdlTempFindView ts tn)))
              (ddl-err-fmt1! DDL_SQLITE_ERROR (bytes-lit "cannot create trigger on view: ") ts tn (bytes-empty))
              (ddl-err-fmt1! DDL_SQLITE_ERROR (bytes-lit "no such table: ") ts tn (bytes-empty)))
          (return DDL_SQLITE_ERROR)))
      (let ([new-cat (perform DdlCatClone cur-cat 0)])
        (let ([rc (perform DdlBridgePutDef tx new-cat #f #f rs rn repl-on)])
          (when (!= rc DDL_SQLITE_OK)
            (perform DdlCatRelease new-cat)
            (return rc)))
        (mut-set! out-new-cat new-cat)
        DDL_SQLITE_OK))))

;; 6. DROP TRIGGER
(define-fn (ddl-apply-drop-trigger! [tx : (Mut TxState)] [cur-cat : u64] [st : (Ref SqlStatement)]
                                    [repl-on : bool] [out-new-cat : (Mut u64)]) -> i32
  #:effects (DdlSetError DdlCatFindTrigger DdlCatClone DdlCatRelease DdlBridgeDropDef)
  (let ([iname (ddl-cstr-bytes (field st index-name))])
    (let-view ([(is in) (bytes-slice iname)])
      (let ([slot (perform DdlCatFindTrigger cur-cat is in)])
        (when (< slot 0)
          (unless (field st if-exists)
            (ddl-err-fmt1! DDL_SQLITE_ERROR (bytes-lit "no such trigger: ") is in (bytes-empty))
            (return DDL_SQLITE_ERROR))
          (return DDL_SQLITE_OK))
        (let ([new-cat (perform DdlCatClone cur-cat 0)])
          (let ([rc (perform DdlBridgeDropDef tx cur-cat new-cat #f slot repl-on)])
            (when (!= rc DDL_SQLITE_OK)
              (perform DdlCatRelease new-cat)
              (return rc)))
          (mut-set! out-new-cat new-cat)
          DDL_SQLITE_OK)))))

;; 7. CREATE VIEW
(define-fn (ddl-apply-create-view! [tx : (Mut TxState)] [cur-cat : u64] [st : (Ref SqlStatement)]
                                   [is-temp-target : bool] [repl-on : bool]
                                   [out-new-cat : (Mut u64)]) -> i32
  #:effects (DdlSetError DdlCatFindTable DdlCatFindView DdlCatClone DdlCatRelease DdlBridgePutDef)
  (let ([tname (ddl-cstr-bytes (field st table-name))]
        [rsql  (ddl-cstr-bytes (field st raw-sql))])
    (let-view ([(ts tn) (bytes-slice tname)] [(rs rn) (bytes-slice rsql)])
      (var [tid : i32 0])
      (when (!= (perform DdlCatFindTable cur-cat ts tn tid) 0)
        (unless (field st if-not-exists)
          (ddl-err-fmt1! DDL_SQLITE_ERROR (bytes-lit "table ") ts tn (bytes-lit " already exists"))
          (return DDL_SQLITE_ERROR))
        (return DDL_SQLITE_OK))
      (var [vname : Bytes (bytes-empty)])
      (when (!= (perform DdlCatFindView cur-cat ts tn vname) 0)
        (unless (field st if-not-exists)
          (ddl-err-fmt1! DDL_SQLITE_ERROR (bytes-lit "view ") ts tn (bytes-lit " already exists"))
          (return DDL_SQLITE_ERROR))
        (return DDL_SQLITE_OK))
      (let ([new-cat (perform DdlCatClone cur-cat 0)])
        (let ([rc (perform DdlBridgePutDef tx new-cat #t (not is-temp-target) rs rn repl-on)])
          (when (!= rc DDL_SQLITE_OK)
            (perform DdlCatRelease new-cat)
            (return rc)))
        (mut-set! out-new-cat new-cat)
        DDL_SQLITE_OK))))

;; 8. DROP VIEW
(define-fn (ddl-apply-drop-view! [tx : (Mut TxState)] [cur-cat : u64] [st : (Ref SqlStatement)]
                                 [repl-on : bool] [out-new-cat : (Mut u64)]) -> i32
  #:effects (DdlSetError DdlCatFindViewSlot DdlCatFindTable DdlTmInfo
             DdlCatClone DdlCatRelease DdlBridgeDropDef)
  (let ([tname (ddl-cstr-bytes (field st table-name))])
    (let-view ([(ts tn) (bytes-slice tname)])
      (let ([slot (perform DdlCatFindViewSlot cur-cat ts tn)])
        (when (< slot 0)
          (var [tid : i32 0])
          (let ([et (perform DdlCatFindTable cur-cat ts tn tid)])
            (when (!= et 0)
              (var [einfo : DdlTableInfo (ddl-table-info-empty)])
              (perform DdlTmInfo et einfo)
              (with-view ([en einfo -> name])
                (let-view ([(es enn) (bytes-slice en)])
                  (ddl-err-fmt1! DDL_SQLITE_ERROR (bytes-lit "use DROP TABLE to delete table ") es enn (bytes-empty))))
              (return DDL_SQLITE_ERROR)))
          (unless (field st if-exists)
            (ddl-err-fmt1! DDL_SQLITE_ERROR (bytes-lit "no such view: ") ts tn (bytes-empty))
            (return DDL_SQLITE_ERROR))
          (return DDL_SQLITE_OK))
        (let ([new-cat (perform DdlCatClone cur-cat 0)])
          (let ([rc (perform DdlBridgeDropDef tx cur-cat new-cat #t slot repl-on)])
            (when (!= rc DDL_SQLITE_OK)
              (perform DdlCatRelease new-cat)
              (return rc)))
          (mut-set! out-new-cat new-cat)
          DDL_SQLITE_OK)))))

;; 9. ALTER TABLE ADD COLUMN
(define-fn (ddl-apply-add-col! [tx : (Mut TxState)] [cur-cat : u64] [st : (Ref SqlStatement)]
                               [repl-on : bool] [out-new-cat : (Mut u64)]) -> i32
  #:effects (DdlSetError DdlCatFindTable DdlCatFindView DdlTmInfo
             DdlBridgeAddSource DdlParseTable DdlReleaseTable DdlBridgeMissingColl
             DdlBridgeAddCheck DdlBackfillVirtualCol DdlBridgeValidateRows
             DdlBridgeUpdateTable DdlCatClone DdlCatSetTable DdlBridgeReplStage)
  (var [tid : i32 0])
  (let ([tm (ddl-find-table-for-alter! cur-cat st tid)])
    (when (= tm 0) (return DDL_SQLITE_ERROR))
    (let ([col-sql (ddl-cstr-bytes (field st alter-col-sql))])
      (when (= (bytes-len col-sql) 0)
        (ddl-err-lit! DDL_SQLITE_ERROR (bytes-lit "expected one new column"))
        (return DDL_SQLITE_ERROR))
      (var [nsql : Bytes (bytes-empty)])
      (let ([ok (let-view ([(cs cn) (bytes-slice col-sql)])
                  (perform DdlBridgeAddSource tm cs cn nsql))])
        (when (not ok)
          (ddl-err-lit! DDL_SQLITE_ERROR (bytes-lit "corrupt table schema"))
          (return DDL_SQLITE_ERROR)))
      (var [ebuf : Bytes (bytes-empty)])
      (let ([ntm (let ([sl (ddl-cstr-len nsql)])
                   (let-view ([(ss sbn) (bytes-slice nsql)])
                     (let ([tk (min sl sbn)])
                       (let-view ([sub (sub-slice ss 0 tk)])
                         (perform DdlParseTable cur-cat tid sub tk ebuf)))))])
        (when (= ntm 0)
          (if (> (bytes-len ebuf) 0)
              (ddl-err-bytes! DDL_SQLITE_ERROR ebuf)
              (ddl-err-lit! DDL_SQLITE_ERROR (bytes-lit "invalid ALTER TABLE")))
          (return DDL_SQLITE_ERROR))
        (var [oinfo : DdlTableInfo (ddl-table-info-empty)])
        (var [ninfo : DdlTableInfo (ddl-table-info-empty)])
        (perform DdlTmInfo tm oinfo)
        (perform DdlTmInfo ntm ninfo)
        (let ([mrc (perform DdlBridgeMissingColl ntm (field oinfo ncols))])
          (when (!= mrc DDL_SQLITE_OK)
            (perform DdlReleaseTable ntm)
            (return mrc)))
        (let ([saved-dw (tx-write-count tx)]
              [saved-iw (tx-idx-write-count tx)]
              [saved-tw (tx-trunc-count tx)])
          (var [why : Bytes (bytes-empty)])
          (let ([action (perform DdlBridgeAddCheck tx tm ntm (zext u32 tid) why)])
            (when (< action 0)
              (if (> (ddl-cstr-len why) 0)
                  (ddl-err-bytes! DDL_SQLITE_ERROR why)
                  (ddl-err-lit! DDL_SQLITE_ERROR (bytes-lit "invalid ALTER TABLE")))
              (perform DdlReleaseTable ntm)
              (return DDL_SQLITE_ERROR))
            (when (> action 0)
              (let ([brc (perform DdlBackfillVirtualCol tx cur-cat tm ntm)])
                (when (!= brc DDL_SQLITE_OK)
                  (tx-rollback-to-with-trunc! tx saved-dw saved-iw saved-tw)
                  (perform DdlReleaseTable ntm)
                  (return brc))))
            (let ([added-check (> (field ninfo n-checks) (field oinfo n-checks))]
                  [added-fk    (> (field ninfo n-fks) (field oinfo n-fks))])
              (when (or added-check added-fk)
                (let ([vrc (perform DdlBridgeValidateRows tx cur-cat ntm (zext u32 tid) -1 #f added-check added-fk)])
                  (when (!= vrc DDL_SQLITE_OK)
                    (when (> action 0) (tx-rollback-to-with-trunc! tx saved-dw saved-iw saved-tw))
                    (perform DdlReleaseTable ntm)
                    (return vrc)))))))
        (unless (perform DdlBridgeUpdateTable tx (zext u32 tid) ntm)
          (perform DdlReleaseTable ntm)
          (let ([erc (if (field tx read-only) DDL_SQLITE_READONLY DDL_SQLITE_FULL)])
            (ddl-err-lit! erc (bytes-lit "failed to stage ALTER TABLE ADD COLUMN"))
            (return erc)))
        (when repl-on
          (let ([emp (bytes-empty)])
            (perform DdlBridgeReplStage tx DDL_REPL_ADD_COL ntm (zext u32 tid) (- (field ninfo ncols) 1) emp emp)))
        (let ([new-cat (perform DdlCatClone cur-cat (+ tid 1))])
          (perform DdlCatSetTable new-cat tid ntm)
          (mut-set! out-new-cat new-cat)
          DDL_SQLITE_OK)))))

;; 10. ALTER TABLE RENAME COLUMN
(define-fn (ddl-apply-rename-col! [tx : (Mut TxState)] [cur-cat : u64] [st : (Ref SqlStatement)]
                                  [repl-on : bool] [out-new-cat : (Mut u64)]) -> i32
  #:effects (DdlSetError DdlCatFindTable DdlCatFindView DdlTmInfo DdlTmFindCol DdlTmColMeta
             DdlParseTable DdlReleaseTable DdlBridgeUpdateTable DdlCatClone DdlCatRelease
             DdlCatTableCount DdlCatTableAt DdlCatSetTable DdlBridgeAlterDeps DdlBridgeReplStage)
  (var [tid : i32 0])
  (let ([tm (ddl-find-table-for-alter! cur-cat st tid)])
    (when (= tm 0) (return DDL_SQLITE_ERROR))
    (let ([old-col (ddl-cstr-bytes (field st alter-old-col))]
          [new-col (ddl-cstr-bytes (field st alter-new-col))])
      (let-view ([(ocs ocn) (bytes-slice old-col)] [(ncs ncn) (bytes-slice new-col)])
        (let ([old-ci (perform DdlTmFindCol tm ocs ocn)])
          (when (< old-ci 0)
            (ddl-err-fmt1! DDL_SQLITE_ERROR (bytes-lit "no such column: \"") ocs ocn (bytes-lit "\""))
            (return DDL_SQLITE_ERROR))
          (let ([dup-ci (perform DdlTmFindCol tm ncs ncn)])
            (when (and (>= dup-ci 0) (!= dup-ci old-ci))
              (ddl-err-fmt1! DDL_SQLITE_ERROR (bytes-lit "duplicate column name: ") ncs ncn (bytes-empty))
              (return DDL_SQLITE_ERROR)))
          (var [oinfo : DdlTableInfo (ddl-table-info-empty)])
          (perform DdlTmInfo tm oinfo)
          (var [new-sql : Bytes (bytes-empty)])
          (with-view ([tsql oinfo -> sql] [tnm oinfo -> name])
            (let-view ([(ss sn) (bytes-slice tsql)] [(tns tnn) (bytes-slice tnm)])
              (ignore (sql-rename! ss sn DDL_RENAME_TABLE_COLUMN #t tns tnn ocs ocn ncs ncn new-sql))))
          (var [ebuf : Bytes (bytes-empty)])
          (let ([ntm (let ([sl (ddl-cstr-len new-sql)])
                       (let-view ([(ss sbn) (bytes-slice new-sql)])
                         (let ([tk (min sl sbn)])
                           (let-view ([sub (sub-slice ss 0 tk)])
                             (perform DdlParseTable cur-cat tid sub tk ebuf)))))])
            (var [ninfo : DdlTableInfo (ddl-table-info-empty)])
            (when (!= ntm 0) (perform DdlTmInfo ntm ninfo))
            (when (or (= ntm 0) (!= (field ninfo ncols) (field oinfo ncols)))
              (when (!= ntm 0) (perform DdlReleaseTable ntm))
              (if (> (bytes-len ebuf) 0)
                  (ddl-err-bytes! DDL_SQLITE_ERROR ebuf)
                  (ddl-err-lit! DDL_SQLITE_ERROR (bytes-lit "invalid RENAME COLUMN")))
              (return DDL_SQLITE_ERROR))
            (unless (perform DdlBridgeUpdateTable tx (zext u32 tid) ntm)
              (perform DdlReleaseTable ntm)
              (ddl-err-lit! DDL_SQLITE_FULL (bytes-lit "failed to stage RENAME COLUMN"))
              (return DDL_SQLITE_FULL))
            (let ([new-cat (perform DdlCatClone cur-cat (+ tid 1))])
              (perform DdlCatSetTable new-cat tid ntm)
              (let ([rc (with-view ([onm oinfo -> name])
                          (ddl-rename-dependencies! tx cur-cat new-cat tm tid onm ntm tid old-ci st))])
                (when (!= rc DDL_SQLITE_OK)
                  (perform DdlCatRelease new-cat)
                  (return rc)))
              (when repl-on
                (var [og : u8 0]) (var [opk : bool #f]) (var [ocn-b : Bytes (bytes-empty)])
                (var [ng : u8 0]) (var [npk : bool #f]) (var [ncn-b : Bytes (bytes-empty)])
                (perform DdlTmColMeta tm old-ci og opk ocn-b)
                (perform DdlTmColMeta ntm old-ci ng npk ncn-b)
                (perform DdlBridgeReplStage tx DDL_REPL_RENAME_COL ntm (zext u32 tid) old-ci ocn-b ncn-b))
              (mut-set! out-new-cat new-cat)
              DDL_SQLITE_OK)))))))

;; 11. ALTER TABLE RENAME TO
(define-fn (ddl-apply-rename-table! [tx : (Mut TxState)] [cur-cat : u64] [st : (Ref SqlStatement)]
                                    [repl-on : bool] [out-new-cat : (Mut u64)]) -> i32
  #:effects (DdlSetError DdlCatFindTable DdlCatFindView DdlTmInfo DdlParseTable DdlReleaseTable
             DdlCatClone DdlCatRelease DdlCatTableCount DdlCatTableAt DdlCatSetTable
             DdlBridgeCreateTable DdlBridgeSchemaCopy DdlBridgeUpdateTable
             DdlBridgeAlterDeps DdlBridgeReplStage)
  (var [old-tid : i32 0])
  (let ([old-tm (ddl-find-table-for-alter! cur-cat st old-tid)])
    (when (= old-tm 0) (return DDL_SQLITE_ERROR))
    (let ([rto (ddl-cstr-bytes (field st rename-to))])
      (let-view ([(rts rtn) (bytes-slice rto)])
        (var [dummy-tid : i32 0])
        (var [vname : Bytes (bytes-empty)])
        (when (or (!= (perform DdlCatFindTable cur-cat rts rtn dummy-tid) 0)
                  (!= (perform DdlCatFindView cur-cat rts rtn vname) 0))
          (ddl-err-fmt1! DDL_SQLITE_ERROR
                         (bytes-lit "there is already another table or index with this name: ")
                         rts rtn (bytes-empty))
          (return DDL_SQLITE_ERROR))
        (var [oinfo : DdlTableInfo (ddl-table-info-empty)])
        (perform DdlTmInfo old-tm oinfo)
        (var [hdr-sql : Bytes (bytes-empty)])
        (var [new-sql : Bytes (bytes-empty)])
        (let ([emp (bytes-empty)])
          (let-view ([(es en) (bytes-slice emp)])
            (with-view ([osql oinfo -> sql] [onm oinfo -> name])
              (let-view ([(ss sn) (bytes-slice osql)] [(ons onn) (bytes-slice onm)])
                (ignore (sql-rename! ss sn DDL_RENAME_CREATE_NAME #f es en es en rts rtn hdr-sql))
                (let ([hl (ddl-cstr-len hdr-sql)])
                  (let-view ([(hs hbn) (bytes-slice hdr-sql)])
                    (let ([htk (min hl hbn)])
                      (let-view ([hsub (sub-slice hs 0 htk)])
                        (ignore (sql-rename! hsub htk DDL_RENAME_PARENT_TABLE #f ons onn es en rts rtn new-sql))))))))))
        (var [ebuf : Bytes (bytes-empty)])
        (let ([ntm (let ([sl (ddl-cstr-len new-sql)])
                     (let-view ([(ss sbn) (bytes-slice new-sql)])
                       (let ([tk (min sl sbn)])
                         (let-view ([sub (sub-slice ss 0 tk)])
                           (perform DdlParseTable cur-cat 0 sub tk ebuf)))))])
          (when (= ntm 0)
            (if (> (bytes-len ebuf) 0)
                (ddl-err-bytes! DDL_SQLITE_ERROR ebuf)
                (ddl-err-lit! DDL_SQLITE_ERROR (bytes-lit "invalid RENAME TABLE")))
            (return DDL_SQLITE_ERROR))
          (let ([new-cat (perform DdlCatClone cur-cat 0)])
            (var [new-tid : i32 0])
            (var [rc : i32 (perform DdlBridgeCreateTable tx new-cat ntm #f new-tid)])
            (when (!= rc DDL_SQLITE_OK)
              (perform DdlCatRelease new-cat)
              (return rc))
            (set! rc (perform DdlBridgeSchemaCopy tx (zext u32 old-tid) (zext u32 new-tid) ntm new-cat))
            (when (!= rc DDL_SQLITE_OK)
              (ddl-err-lit! rc (bytes-lit "failed to copy rows during RENAME TABLE")))
            (when (= rc DDL_SQLITE_OK)
              (set! rc (with-view ([onm oinfo -> name])
                         (ddl-rename-dependencies! tx cur-cat new-cat old-tm old-tid onm ntm new-tid -1 st))))
            ;; Update sqlite_sequence entry if renamed table had AUTOINCREMENT sequence row
            (when (and (= rc DDL_SQLITE_OK)
                       (with-view ([onm oinfo -> name])
                         (not (ddl-ci-eq-bytes? onm (bytes-lit "sqlite_sequence")))))
              (let ([sn (bytes-lit "sqlite_sequence")])
                (var [stid : i32 0])
                (let ([seq-tm (let-view ([(sns snn) (bytes-slice sn)])
                                (perform DdlCatFindTable new-cat sns snn stid))])
                  (when (!= seq-tm 0)
                    (var [sinfo : DdlTableInfo (ddl-table-info-empty)])
                    (perform DdlTmInfo seq-tm sinfo)
                    (when (>= (field sinfo ncols) 2)
                      (var [ninfo : DdlTableInfo (ddl-table-info-empty)])
                      (perform DdlTmInfo ntm ninfo)
                      (let ([prev-supp (tx-set-repl-suppress! tx #t)])
                        (set! rc
                          (with-view ([onm oinfo -> name] [nnm ninfo -> name])
                            (let-view ([(ons onn) (bytes-slice onm)] [(nns nnn) (bytes-slice nnm)])
                              (sql-sequence-rename! tx stid ons onn nns nnn))))
                        (ignore (tx-set-repl-suppress! tx prev-supp)))
                      (when (!= rc DDL_SQLITE_OK)
                        (ddl-err-lit! rc (bytes-lit "failed to update sqlite_sequence after RENAME TABLE"))))))))
            (when (!= rc DDL_SQLITE_OK)
              (perform DdlCatRelease new-cat)
              (return rc))
            (when repl-on
              (let ([emp (bytes-empty)])
                (with-view ([onm oinfo -> name])
                  (perform DdlBridgeReplStage tx DDL_REPL_RENAME_TBL ntm (zext u32 new-tid) old-tid onm emp))))
            (mut-set! out-new-cat new-cat)
            DDL_SQLITE_OK))))))

;; 12. ALTER TABLE DROP COLUMN [IF EXISTS] col [RESTRICT|CASCADE]
(define-fn (ddl-apply-drop-col! [eng : (Ref DbEngine)] [tx : (Mut TxState)]
                                [cur-cat : u64] [st : (Ref SqlStatement)]
                                [repl-on : bool] [out-new-cat : (Mut u64)]) -> i32
  #:effects (DdlSetError DdlCatFindTable DdlCatFindView DdlTmInfo DdlTmFindCol
             DdlCatTableCount DdlCatTableAt DdlCatClone DdlCatRelease DdlCatSetTable
             DdlParseTable DdlReleaseTable
             DdlBridgeCheckDropColLocal DdlBridgeCheckDropColParentFk DdlBridgeCheckDropColChecks
             DdlBridgeDropCascadeTrigs DdlBridgeDropCollectIndexes DdlBridgeRewriteDropCol
             DdlBridgeUpdateTable DdlBridgeRebuildIndexes DdlBridgeReplStage)
  (var [tid : i32 0])
  (let ([tm (ddl-find-table-for-alter! cur-cat st tid)])
    (when (= tm 0) (return DDL_SQLITE_ERROR))
    (let ([col-b (ddl-cstr-bytes (field st alter-old-col))])
      (let-view ([(cs cn) (bytes-slice col-b)])
        (let ([drop-ci (perform DdlTmFindCol tm cs cn)])
          (when (< drop-ci 0)
            (when (field st if-exists) (return DDL_SQLITE_OK))
            (ddl-err-fmt1! DDL_SQLITE_ERROR (bytes-lit "no such column: \"") cs cn (bytes-lit "\""))
            (return DDL_SQLITE_ERROR))
          (let ([lrc (perform DdlBridgeCheckDropColLocal cur-cat tm drop-ci cs cn (field st is-cascade))])
            (when (!= lrc DDL_SQLITE_OK) (return lrc)))
          (let ([cap-tbls (perform DdlCatTableCount cur-cat)])
            (for-index ([t (if (> cap-tbls 0) (zext u64 cap-tbls) 0)])
              (let ([ctm (perform DdlCatTableAt cur-cat (trunc i32 t))])
                (when (!= ctm 0)
                  (let ([prc (perform DdlBridgeCheckDropColParentFk tm ctm cs cn)])
                    (when (!= prc DDL_SQLITE_OK) (return prc)))))))
          (var [oinfo : DdlTableInfo (ddl-table-info-empty)])
          (perform DdlTmInfo tm oinfo)
          (var [new-sql : Bytes (bytes-empty)])
          (let ([found (with-view ([tsql oinfo -> sql])
                         (let-view ([(ss sn) (bytes-slice tsql)])
                           (and (> sn 0) (> cn 0) (sql-alter-rewrite-drop-col! ss sn cs cn new-sql))))])
            (when (not found)
              (ddl-err-fmt1! DDL_SQLITE_ERROR (bytes-lit "failed to rewrite schema for DROP COLUMN \"")
                             cs cn (bytes-lit "\""))
              (return DDL_SQLITE_ERROR)))
          (var [ebuf : Bytes (bytes-empty)])
          (let ([ntm (let ([sl (ddl-cstr-len new-sql)])
                       (let-view ([(ss sbn) (bytes-slice new-sql)])
                         (let ([tk (min sl sbn)])
                           (let-view ([sub (sub-slice ss 0 tk)])
                             (perform DdlParseTable cur-cat tid sub tk ebuf)))))])
            (var [ninfo : DdlTableInfo (ddl-table-info-empty)])
            (when (!= ntm 0) (perform DdlTmInfo ntm ninfo))
            (when (or (= ntm 0) (!= (field ninfo ncols) (- (field oinfo ncols) 1)))
              (when (!= ntm 0) (perform DdlReleaseTable ntm))
              (if (> (bytes-len ebuf) 0)
                  (ddl-err-bytes! DDL_SQLITE_ERROR ebuf)
                  (ddl-err-lit! DDL_SQLITE_ERROR (bytes-lit "cannot drop column referenced by table constraint")))
              (return DDL_SQLITE_ERROR))
            (let ([crc (perform DdlBridgeCheckDropColChecks ntm cs cn)])
              (when (!= crc DDL_SQLITE_OK)
                (perform DdlReleaseTable ntm)
                (return crc)))
            ;; Stage atomically with savepoint rollback on any failure
            (let ([saved-ddl (tx-ddl-savepoint tx)]
                  [saved-dw  (tx-write-count tx)]
                  [saved-iw  (tx-idx-write-count tx)]
                  [saved-tw  (tx-trunc-count tx)]
                  [new-cat   (perform DdlCatClone cur-cat (+ tid 1))])
              (perform DdlCatSetTable new-cat tid ntm)
              (when (field st is-cascade)
                (perform DdlBridgeDropCascadeTrigs tx cur-cat new-cat tm cs cn))
              (var [idx-sqls : (Vec Bytes) (vec-new #:types (Bytes))])
              (var [rc : i32 (perform DdlBridgeDropCollectIndexes tx cur-cat new-cat tm #t cs cn idx-sqls)])
              (when (= rc DDL_SQLITE_OK)
                (set! rc (perform DdlBridgeRewriteDropCol tx tm (zext u32 tid) drop-ci)))
              (when (= rc DDL_SQLITE_OK)
                (unless (perform DdlBridgeUpdateTable tx (zext u32 tid) ntm)
                  (set! rc (if (field tx read-only) DDL_SQLITE_READONLY DDL_SQLITE_FULL))
                  (ddl-err-lit! rc (bytes-lit "failed to stage ALTER TABLE DROP COLUMN"))))
              (when (= rc DDL_SQLITE_OK)
                (set! rc (perform DdlBridgeRebuildIndexes tx new-cat ntm (zext u32 tid) idx-sqls)))
              (when (!= rc DDL_SQLITE_OK)
                (tx-rollback-to-with-trunc! tx saved-dw saved-iw saved-tw)
                (tx-ddl-rollback-to! eng tx saved-ddl)
                (perform DdlCatRelease new-cat)
                (return rc))
              (when repl-on
                (let ([rsql (ddl-cstr-bytes (field st raw-sql))] [emp (bytes-empty)])
                  (perform DdlBridgeReplStage tx DDL_REPL_ALTER_TBL ntm (zext u32 tid) 0 rsql emp)))
              (mut-set! out-new-cat new-cat)
              DDL_SQLITE_OK)))))))

;; 13. ALTER TABLE ALTER COLUMN (TYPE | SET/DROP DEFAULT | SET/DROP NOT NULL)
(define-fn (ddl-apply-alter-col! [eng : (Ref DbEngine)] [tx : (Mut TxState)]
                                 [cur-cat : u64] [st : (Ref SqlStatement)]
                                 [repl-on : bool] [out-new-cat : (Mut u64)]) -> i32
  #:effects (DdlSetError DdlCatFindTable DdlCatFindView DdlTmInfo DdlTmFindCol DdlTmColMeta
             DdlParseTable DdlReleaseTable DdlCatClone DdlCatRelease DdlCatSetTable
             DdlBridgeValidateRows DdlBridgeUpdateTable DdlBridgeDropCollectIndexes
             DdlBridgeRewriteAlterCol DdlBridgeRebuildIndexes DdlBridgeReplStage)
  (var [tid : i32 0])
  (let ([tm (ddl-find-table-for-alter! cur-cat st tid)])
    (when (= tm 0) (return DDL_SQLITE_ERROR))
    (let ([col-b (ddl-cstr-bytes (field st alter-old-col))]
          [sub   (field st alter-subkind)])
      (let-view ([(cs cn) (bytes-slice col-b)])
        (let ([ci (perform DdlTmFindCol tm cs cn)])
          (when (< ci 0)
            (ddl-err-fmt1! DDL_SQLITE_ERROR (bytes-lit "no such column: \"") cs cn (bytes-lit "\""))
            (return DDL_SQLITE_ERROR))
          (var [oinfo : DdlTableInfo (ddl-table-info-empty)])
          (perform DdlTmInfo tm oinfo)
          (var [gkind : u8 0]) (var [ispk : bool #f]) (var [cname : Bytes (bytes-empty)])
          (perform DdlTmColMeta tm ci gkind ispk cname)
          (when (and (!= gkind GEN_NONE)
                     (or (= sub ALTER_COL_SET_DEFAULT) (= sub ALTER_COL_DROP_DEFAULT) (= sub ALTER_COL_SET_TYPE)))
            (let-view ([(cns cnn) (bytes-slice cname)])
              (ddl-err-fmt1! DDL_SQLITE_ERROR (bytes-lit "cannot alter generated column \"") cns cnn (bytes-lit "\"")))
            (return DDL_SQLITE_ERROR))
          (when (and (= sub ALTER_COL_DROP_NOT_NULL) (field oinfo without-rowid) ispk)
            (let-view ([(cns cnn) (bytes-slice cname)])
              (ddl-err-fmt1! DDL_SQLITE_ERROR
                             (bytes-lit "cannot drop NOT NULL on WITHOUT ROWID PRIMARY KEY column \"")
                             cns cnn (bytes-lit "\"")))
            (return DDL_SQLITE_ERROR))
          (let ([wrap-def (sql-ddl-alter-col-needs-wrap? st)]
                [has-payload (not (cstring-null? (field st alter-col-sql)))]
                [payload-b (ddl-cstr-bytes (field st alter-col-sql))])
            (var [new-sql : Bytes (bytes-empty)])
            (let ([found (with-view ([tsql oinfo -> sql])
                           (let-view ([(ss sn) (bytes-slice tsql)] [(ps pn) (bytes-slice payload-b)])
                             (and (> sn 0) (> cn 0)
                                  (sql-alter-rewrite-col! ss sn cs cn sub ps pn has-payload wrap-def new-sql))))])
              (when (not found)
                (ddl-err-fmt1! DDL_SQLITE_ERROR (bytes-lit "failed to rewrite column \"") cs cn (bytes-lit "\""))
                (return DDL_SQLITE_ERROR)))
            (var [ebuf : Bytes (bytes-empty)])
            (let ([ntm (let ([sl (ddl-cstr-len new-sql)])
                         (let-view ([(ss sbn) (bytes-slice new-sql)])
                           (let ([tk (min sl sbn)])
                             (let-view ([sub-s (sub-slice ss 0 tk)])
                               (perform DdlParseTable cur-cat tid sub-s tk ebuf)))))])
              (var [ninfo : DdlTableInfo (ddl-table-info-empty)])
              (when (!= ntm 0) (perform DdlTmInfo ntm ninfo))
              (when (or (= ntm 0) (!= (field ninfo ncols) (field oinfo ncols)))
                (when (!= ntm 0) (perform DdlReleaseTable ntm))
                (if (> (bytes-len ebuf) 0)
                    (ddl-err-bytes! DDL_SQLITE_ERROR ebuf)
                    (ddl-err-lit! DDL_SQLITE_ERROR (bytes-lit "invalid ALTER COLUMN")))
                (return DDL_SQLITE_ERROR))
              ;; Metadata-only or validate-only subkinds
              (when (or (= sub ALTER_COL_SET_DEFAULT) (= sub ALTER_COL_DROP_DEFAULT)
                        (= sub ALTER_COL_DROP_NOT_NULL) (= sub ALTER_COL_SET_NOT_NULL))
                (when (= sub ALTER_COL_SET_NOT_NULL)
                  (let ([vrc (perform DdlBridgeValidateRows tx cur-cat ntm (zext u32 tid) ci #f #f #f)])
                    (when (!= vrc DDL_SQLITE_OK)
                      (perform DdlReleaseTable ntm)
                      (return vrc))))
                (unless (perform DdlBridgeUpdateTable tx (zext u32 tid) ntm)
                  (perform DdlReleaseTable ntm)
                  (let ([erc (if (field tx read-only) DDL_SQLITE_READONLY DDL_SQLITE_FULL)])
                    (ddl-err-lit! erc (bytes-lit "failed to stage ALTER COLUMN"))
                    (return erc)))
                (let ([new-cat (perform DdlCatClone cur-cat (+ tid 1))])
                  (perform DdlCatSetTable new-cat tid ntm)
                  (when repl-on
                    (let ([rsql (ddl-cstr-bytes (field st raw-sql))] [emp (bytes-empty)])
                      (perform DdlBridgeReplStage tx DDL_REPL_ALTER_TBL ntm (zext u32 tid) 0 rsql emp)))
                  (mut-set! out-new-cat new-cat)
                  (return DDL_SQLITE_OK)))
              ;; ALTER_COL_SET_TYPE: rewrite rows, validate, rebuild indexes
              (let ([saved-ddl (tx-ddl-savepoint tx)]
                    [saved-dw  (tx-write-count tx)]
                    [saved-iw  (tx-idx-write-count tx)]
                    [saved-tw  (tx-trunc-count tx)]
                    [new-cat   (perform DdlCatClone cur-cat (+ tid 1))])
                (perform DdlCatSetTable new-cat tid ntm)
                (var [idx-sqls : (Vec Bytes) (vec-new #:types (Bytes))])
                (let ([emp (bytes-empty)])
                  (var [rc : i32 (let-view ([(es en) (bytes-slice emp)])
                                   (perform DdlBridgeDropCollectIndexes tx cur-cat new-cat tm #f es en idx-sqls))])
                  (when (= rc DDL_SQLITE_OK)
                    (set! rc (perform DdlBridgeRewriteAlterCol tx cur-cat new-cat tm ntm (zext u32 tid) ci (field st alter-expr))))
                  (when (= rc DDL_SQLITE_OK)
                    (unless (perform DdlBridgeUpdateTable tx (zext u32 tid) ntm)
                      (set! rc (if (field tx read-only) DDL_SQLITE_READONLY DDL_SQLITE_FULL))
                      (ddl-err-lit! rc (bytes-lit "failed to stage ALTER COLUMN TYPE"))))
                  (when (= rc DDL_SQLITE_OK)
                    (set! rc (perform DdlBridgeRebuildIndexes tx new-cat ntm (zext u32 tid) idx-sqls)))
                  (when (!= rc DDL_SQLITE_OK)
                    (tx-rollback-to-with-trunc! tx saved-dw saved-iw saved-tw)
                    (tx-ddl-rollback-to! eng tx saved-ddl)
                    (perform DdlCatRelease new-cat)
                    (return rc))
                  (when repl-on
                    (let ([rsql (ddl-cstr-bytes (field st raw-sql))])
                      (perform DdlBridgeReplStage tx DDL_REPL_ALTER_TBL ntm (zext u32 tid) 0 rsql emp)))
                  (mut-set! out-new-cat new-cat)
                  DDL_SQLITE_OK)))))))))

;; 14. ALTER TABLE ADD CONSTRAINT
(define-fn (ddl-apply-add-constraint! [eng : (Ref DbEngine)] [tx : (Mut TxState)]
                                      [cur-cat : u64] [st : (Ref SqlStatement)]
                                      [repl-on : bool] [out-new-cat : (Mut u64)]) -> i32
  #:effects (DdlSetError DdlCatFindTable DdlCatFindView DdlTmInfo DdlParseTable DdlReleaseTable
             DdlBridgeValidateRows DdlCatClone DdlCatRelease DdlCatSetTable
             DdlBridgeDropCollectIndexes DdlBridgeRekeyIntPk DdlBridgeRebuildIndexes
             DdlBridgeRebuildAutoindexes DdlBridgeUpdateTable DdlBridgeReplStage)
  (var [tid : i32 0])
  (let ([tm (ddl-find-table-for-alter! cur-cat st tid)])
    (when (= tm 0) (return DDL_SQLITE_ERROR))
    (var [oinfo : DdlTableInfo (ddl-table-info-empty)])
    (perform DdlTmInfo tm oinfo)
    (let ([has-c (not (cstring-null? (field st alter-col-sql)))]
          [cb    (ddl-cstr-bytes (field st alter-col-sql))])
      (var [new-sql : Bytes (bytes-empty)])
      (with-view ([tsql oinfo -> sql])
        (let-view ([(ss sn) (bytes-slice tsql)] [(cs cn) (bytes-slice cb)])
          (sql-alter-rewrite-add-constraint! ss sn cs cn has-c new-sql)))
      (var [ebuf : Bytes (bytes-empty)])
      (let ([ntm (let ([sl (ddl-cstr-len new-sql)])
                   (let-view ([(ss sbn) (bytes-slice new-sql)])
                     (let ([tk (min sl sbn)])
                       (let-view ([sub-s (sub-slice ss 0 tk)])
                         (perform DdlParseTable cur-cat tid sub-s tk ebuf)))))])
        (var [ninfo : DdlTableInfo (ddl-table-info-empty)])
        (when (!= ntm 0) (perform DdlTmInfo ntm ninfo))
        (when (or (= ntm 0) (!= (field ninfo ncols) (field oinfo ncols)))
          (when (!= ntm 0) (perform DdlReleaseTable ntm))
          (if (> (bytes-len ebuf) 0)
              (ddl-err-bytes! DDL_SQLITE_ERROR ebuf)
              (ddl-err-lit! DDL_SQLITE_ERROR (bytes-lit "invalid ADD CONSTRAINT")))
          (return DDL_SQLITE_ERROR))
        (let ([added-pk    (and (= (field oinfo n-pk-cols) 0) (> (field ninfo n-pk-cols) 0))]
              [added-uniq  (> (field ninfo n-unique-groups) (field oinfo n-unique-groups))]
              [added-check (> (field ninfo n-checks) (field oinfo n-checks))]
              [added-fk    (> (field ninfo n-fks) (field oinfo n-fks))])
          (when (and (not added-pk) (not added-uniq) (not added-check) (not added-fk))
            (perform DdlReleaseTable ntm)
            (with-view ([tn oinfo -> name])
              (let-view ([(ts tnn) (bytes-slice tn)])
                (ddl-err-fmt1! DDL_SQLITE_ERROR (bytes-lit "invalid or duplicate constraint on table ") ts tnn (bytes-empty))))
            (return DDL_SQLITE_ERROR))
          (when (or added-check added-fk)
            (let ([vrc (perform DdlBridgeValidateRows tx cur-cat ntm (zext u32 tid) -1 #f added-check added-fk)])
              (when (!= vrc DDL_SQLITE_OK)
                (perform DdlReleaseTable ntm)
                (return vrc))))
          (let ([saved-ddl (tx-ddl-savepoint tx)]
                [saved-dw  (tx-write-count tx)]
                [saved-iw  (tx-idx-write-count tx)]
                [saved-tw  (tx-trunc-count tx)]
                [new-cat   (perform DdlCatClone cur-cat (+ tid 1))])
            (perform DdlCatSetTable new-cat tid ntm)
            (var [rc : i32 DDL_SQLITE_OK])
            (var [rebuilt-all : bool #f])
            (when (and added-pk (>= (field ninfo int-pk-col) 0))
              (set! rebuilt-all #t)
              (var [idx-sqls : (Vec Bytes) (vec-new #:types (Bytes))])
              (let ([emp (bytes-empty)])
                (set! rc (let-view ([(es en) (bytes-slice emp)])
                           (perform DdlBridgeDropCollectIndexes tx cur-cat new-cat tm #f es en idx-sqls))))
              (when (= rc DDL_SQLITE_OK)
                (set! rc (perform DdlBridgeRekeyIntPk tx tm ntm (zext u32 tid))))
              (when (= rc DDL_SQLITE_OK)
                (set! rc (perform DdlBridgeRebuildIndexes tx new-cat ntm (zext u32 tid) idx-sqls))))
            (when (and (= rc DDL_SQLITE_OK) (not rebuilt-all) (or added-pk added-uniq))
              (set! rc (perform DdlBridgeRebuildAutoindexes tx new-cat ntm (zext u32 tid))))
            (when (= rc DDL_SQLITE_OK)
              (unless (perform DdlBridgeUpdateTable tx (zext u32 tid) ntm)
                (set! rc (if (field tx read-only) DDL_SQLITE_READONLY DDL_SQLITE_FULL))
                (ddl-err-lit! rc (bytes-lit "failed to stage ADD CONSTRAINT"))))
            (when (!= rc DDL_SQLITE_OK)
              (tx-rollback-to-with-trunc! tx saved-dw saved-iw saved-tw)
              (tx-ddl-rollback-to! eng tx saved-ddl)
              (perform DdlCatRelease new-cat)
              (return rc))
            (when repl-on
              (let ([rsql (ddl-cstr-bytes (field st raw-sql))] [emp (bytes-empty)])
                (perform DdlBridgeReplStage tx DDL_REPL_ALTER_TBL ntm (zext u32 tid) 0 rsql emp)))
            (mut-set! out-new-cat new-cat)
            DDL_SQLITE_OK))))))

;; 15. ALTER TABLE DROP CONSTRAINT / DROP PRIMARY KEY
(define-fn (ddl-apply-drop-constraint! [eng : (Ref DbEngine)] [tx : (Mut TxState)]
                                       [cur-cat : u64] [st : (Ref SqlStatement)]
                                       [repl-on : bool] [out-new-cat : (Mut u64)]) -> i32
  #:effects (DdlSetError DdlCatFindTable DdlCatFindView DdlTmInfo DdlTmColUniqDiff
             DdlParseTable DdlReleaseTable DdlCatClone DdlCatRelease DdlCatSetTable
             DdlBridgeMatIntPk DdlBridgeRebuildAutoindexes DdlBridgeUpdateTable DdlBridgeReplStage)
  (var [tid : i32 0])
  (let ([tm (ddl-find-table-for-alter! cur-cat st tid)])
    (when (= tm 0) (return DDL_SQLITE_ERROR))
    (var [oinfo : DdlTableInfo (ddl-table-info-empty)])
    (perform DdlTmInfo tm oinfo)
    (let ([is-drop-pk (= (field st alter-subkind) ALTER_DROP_PRIMARY_KEY)])
      (when (and is-drop-pk (= (field oinfo n-pk-cols) 0))
        (when (field st if-exists) (return DDL_SQLITE_OK))
        (with-view ([tn oinfo -> name])
          (let-view ([(ts tnn) (bytes-slice tn)])
            (ddl-err-fmt1! DDL_SQLITE_ERROR (bytes-lit "table ") ts tnn (bytes-lit " has no PRIMARY KEY"))))
        (return DDL_SQLITE_ERROR))
      (when (and is-drop-pk (field oinfo without-rowid))
        (with-view ([tn oinfo -> name])
          (let-view ([(ts tnn) (bytes-slice tn)])
            (ddl-err-fmt1! DDL_SQLITE_ERROR (bytes-lit "cannot drop PRIMARY KEY on WITHOUT ROWID table ")
                           ts tnn (bytes-empty))))
        (return DDL_SQLITE_ERROR))
      (let ([has-cn (not (cstring-null? (field st alter-old-col)))]
            [cnb    (ddl-cstr-bytes (field st alter-old-col))])
        (var [new-sql : Bytes (bytes-empty)])
        (let ([found (with-view ([tsql oinfo -> sql])
                       (let-view ([(ss sn) (bytes-slice tsql)] [(cs cn) (bytes-slice cnb)])
                         (and (> sn 0) (sql-alter-rewrite-drop-constraint! ss sn cs cn has-cn is-drop-pk new-sql))))])
          (when (not found)
            (when (field st if-exists) (return DDL_SQLITE_OK))
            (if is-drop-pk
                (with-view ([tn oinfo -> name])
                  (let-view ([(ts tnn) (bytes-slice tn)])
                    (ddl-err-fmt1! DDL_SQLITE_ERROR (bytes-lit "table ") ts tnn (bytes-lit " has no PRIMARY KEY"))))
                (let-view ([(cs cn) (bytes-slice cnb)])
                  (ddl-err-fmt1! DDL_SQLITE_ERROR (bytes-lit "no such constraint: \"") cs cn (bytes-lit "\""))))
            (return DDL_SQLITE_ERROR)))
        (var [ebuf : Bytes (bytes-empty)])
        (let ([ntm (let ([sl (ddl-cstr-len new-sql)])
                     (let-view ([(ss sbn) (bytes-slice new-sql)])
                       (let ([tk (min sl sbn)])
                         (let-view ([sub-s (sub-slice ss 0 tk)])
                           (perform DdlParseTable cur-cat tid sub-s tk ebuf)))))])
          (var [ninfo : DdlTableInfo (ddl-table-info-empty)])
          (when (!= ntm 0) (perform DdlTmInfo ntm ninfo))
          (when (or (= ntm 0) (!= (field ninfo ncols) (field oinfo ncols)))
            (when (!= ntm 0) (perform DdlReleaseTable ntm))
            (if (> (bytes-len ebuf) 0)
                (ddl-err-bytes! DDL_SQLITE_ERROR ebuf)
                (ddl-err-lit! DDL_SQLITE_ERROR (bytes-lit "invalid DROP CONSTRAINT")))
            (return DDL_SQLITE_ERROR))
          (let ([saved-ddl (tx-ddl-savepoint tx)]
                [saved-dw  (tx-write-count tx)]
                [saved-iw  (tx-idx-write-count tx)]
                [saved-tw  (tx-trunc-count tx)]
                [new-cat   (perform DdlCatClone cur-cat (+ tid 1))])
            (perform DdlCatSetTable new-cat tid ntm)
            (var [rc : i32 DDL_SQLITE_OK])
            (when (and (>= (field oinfo int-pk-col) 0) (< (field ninfo int-pk-col) 0))
              (set! rc (perform DdlBridgeMatIntPk tx tm (zext u32 tid))))
            (when (and (= rc DDL_SQLITE_OK)
                       (or (!= (field oinfo n-pk-cols) (field ninfo n-pk-cols))
                           (!= (field oinfo n-unique-groups) (field ninfo n-unique-groups))
                           (!= (field oinfo int-pk-col) (field ninfo int-pk-col))
                           (perform DdlTmColUniqDiff tm ntm)))
              (set! rc (perform DdlBridgeRebuildAutoindexes tx new-cat ntm (zext u32 tid))))
            (when (= rc DDL_SQLITE_OK)
              (unless (perform DdlBridgeUpdateTable tx (zext u32 tid) ntm)
                (set! rc (if (field tx read-only) DDL_SQLITE_READONLY DDL_SQLITE_FULL))
                (ddl-err-lit! rc (bytes-lit "failed to stage DROP CONSTRAINT"))))
            (when (!= rc DDL_SQLITE_OK)
              (tx-rollback-to-with-trunc! tx saved-dw saved-iw saved-tw)
              (tx-ddl-rollback-to! eng tx saved-ddl)
              (perform DdlCatRelease new-cat)
              (return rc))
            (when repl-on
              (let ([rsql (ddl-cstr-bytes (field st raw-sql))] [emp (bytes-empty)])
                (perform DdlBridgeReplStage tx DDL_REPL_ALTER_TBL ntm (zext u32 tid) 0 rsql emp)))
            (mut-set! out-new-cat new-cat)
            DDL_SQLITE_OK))))))

;; 16. ALTER TABLE SET STRICT / DROP STRICT
(define-fn (ddl-apply-table-opt! [tx : (Mut TxState)] [cur-cat : u64] [st : (Ref SqlStatement)]
                                 [repl-on : bool] [out-new-cat : (Mut u64)]) -> i32
  #:effects (DdlSetError DdlCatFindTable DdlCatFindView DdlTmInfo DdlParseTable DdlReleaseTable
             DdlBridgeValidateRows DdlBridgeUpdateTable DdlCatClone DdlCatSetTable DdlBridgeReplStage)
  (var [tid : i32 0])
  (let ([tm (ddl-find-table-for-alter! cur-cat st tid)])
    (when (= tm 0) (return DDL_SQLITE_ERROR))
    (var [oinfo : DdlTableInfo (ddl-table-info-empty)])
    (perform DdlTmInfo tm oinfo)
    (let ([want-strict (= (field st alter-subkind) ALTER_OPT_SET_STRICT)])
      (when (= (field oinfo is-strict) want-strict) (return DDL_SQLITE_OK))
      (var [new-sql : Bytes (bytes-empty)])
      (with-view ([tsql oinfo -> sql])
        (let-view ([(ss sn) (bytes-slice tsql)])
          (sql-alter-rewrite-table-opt! ss sn want-strict (field oinfo without-rowid) new-sql)))
      (var [ebuf : Bytes (bytes-empty)])
      (let ([ntm (let ([sl (ddl-cstr-len new-sql)])
                   (let-view ([(ss sbn) (bytes-slice new-sql)])
                     (let ([tk (min sl sbn)])
                       (let-view ([sub-s (sub-slice ss 0 tk)])
                         (perform DdlParseTable cur-cat tid sub-s tk ebuf)))))])
        (when (= ntm 0)
          (if (> (bytes-len ebuf) 0)
              (ddl-err-bytes! DDL_SQLITE_ERROR ebuf)
              (ddl-err-lit! DDL_SQLITE_ERROR (bytes-lit "invalid SET STRICT")))
          (return DDL_SQLITE_ERROR))
        (when want-strict
          (let ([vrc (perform DdlBridgeValidateRows tx cur-cat ntm (zext u32 tid) -1 #t #f #f)])
            (when (!= vrc DDL_SQLITE_OK)
              (perform DdlReleaseTable ntm)
              (return vrc))))
        (unless (perform DdlBridgeUpdateTable tx (zext u32 tid) ntm)
          (perform DdlReleaseTable ntm)
          (let ([erc (if (field tx read-only) DDL_SQLITE_READONLY DDL_SQLITE_FULL)])
            (ddl-err-lit! erc (bytes-lit "failed to stage ALTER TABLE option"))
            (return erc)))
        (let ([new-cat (perform DdlCatClone cur-cat (+ tid 1))])
          (perform DdlCatSetTable new-cat tid ntm)
          (when repl-on
            (let ([rsql (ddl-cstr-bytes (field st raw-sql))] [emp (bytes-empty)])
              (perform DdlBridgeReplStage tx DDL_REPL_ALTER_TBL ntm (zext u32 tid) 0 rsql emp)))
          (mut-set! out-new-cat new-cat)
          DDL_SQLITE_OK)))))

;; Dependent-table ENUM rewrite helper for DROP TYPE CASCADE and ALTER TYPE.
(define-fn (ddl-enum-rewrite-dependent-tables! [tx : (Mut TxState)] [new-cat : u64]
                                               [etid : u32] [is-drop : bool]
                                               [ro : (Ref Bytes)] [rn : (Ref Bytes)]
                                               [has-ren : bool]) -> i32
  #:effects (DdlSetError DdlCatTableCount DdlCatTableAt DdlCatSetTable DdlTmInfo DdlTmColMeta
             DdlParseTable DdlReleaseTable DdlBridgeUpdateTable
             DdlBridgeEnumColMask DdlBridgeEnumRewriteDefaults DdlBridgeEnumRewriteRows
             DdlBridgeDropCollectIndexes DdlBridgeRebuildIndexes)
  (let* ([prev-supp (tx-set-repl-suppress! tx #t)]
         [cap-tbls  (perform DdlCatTableCount new-cat)]
         [cap-u     (if (> cap-tbls 0) (zext u64 cap-tbls) 0)])
    (var [rc : i32 DDL_SQLITE_OK])
    (var [tinfo : DdlTableInfo (ddl-table-info-empty)])
    (loop ([ti : u64 0]) #:invariant (<= ti cap-u)
      (when (and (< ti cap-u) (= rc DDL_SQLITE_OK))
        (let* ([tid (trunc i32 ti)]
               [tm  (perform DdlCatTableAt new-cat tid)])
          (when (!= tm 0)
            (var [arr-mask : u64 0])
            (let ([col-mask (perform DdlBridgeEnumColMask tm etid arr-mask)])
              (when (!= col-mask 0)
                (perform DdlTmInfo tm tinfo)
                (var [work-tm : u64 tm])
                (when is-drop
                  (var [cur-sql : Bytes (bytes-empty)])
                  (with-view ([tsql tinfo -> sql]) (ddl-append-cstr! cur-sql tsql))
                  (let ([nc (if (> (field tinfo ncols) 0) (zext u64 (field tinfo ncols)) 0)])
                    (for-index ([c (min nc 64)])
                      (when (!= (bitand col-mask (ddl-bit64 c)) 0)
                        (var [gk : u8 0]) (var [ip : bool #f]) (var [cname : Bytes (bytes-empty)])
                        (perform DdlTmColMeta tm (trunc i32 c) gk ip cname)
                        (let ([nt-str (if (!= (bitand arr-mask (ddl-bit64 c)) 0)
                                          (bytes-lit "TEXT[]")
                                          (bytes-lit "TEXT"))])
                          (var [next-sql : Bytes (bytes-empty)])
                          (let ([sl (ddl-cstr-len cur-sql)])
                            (let-view ([(ss sbn) (bytes-slice cur-sql)]
                                       [(cns cnn) (bytes-slice cname)]
                                       [(nts ntn) (bytes-slice nt-str)])
                              (let ([tk (min sl sbn)])
                                (let-view ([sub-s (sub-slice ss 0 tk)])
                                  (ignore (sql-alter-rewrite-col! sub-s tk cns cnn ALTER_COL_SET_TYPE
                                                                  nts ntn #t #f next-sql))))))
                          (set! cur-sql next-sql)))))
                  (var [ebuf : Bytes (bytes-empty)])
                  (let ([ntm (let ([sl (ddl-cstr-len cur-sql)])
                               (let-view ([(ss sbn) (bytes-slice cur-sql)])
                                 (let ([tk (min sl sbn)])
                                   (let-view ([sub-s (sub-slice ss 0 tk)])
                                     (perform DdlParseTable new-cat tid sub-s tk ebuf)))))])
                    (if (= ntm 0)
                        (begin
                          (if (> (bytes-len ebuf) 0)
                              (ddl-err-bytes! DDL_SQLITE_ERROR ebuf)
                              (ddl-err-lit! DDL_SQLITE_ERROR (bytes-lit "failed to cascade DROP TYPE")))
                          (set! rc DDL_SQLITE_ERROR))
                        (if (not (perform DdlBridgeUpdateTable tx (zext u32 tid) ntm))
                            (begin
                              (perform DdlReleaseTable ntm)
                              (set! rc DDL_SQLITE_FULL))
                            (begin
                              (perform DdlCatSetTable new-cat tid ntm)
                              (set! work-tm ntm))))))
                (when (= rc DDL_SQLITE_OK)
                  (when (not is-drop)
                    (perform DdlBridgeEnumRewriteDefaults work-tm new-cat etid col-mask ro rn has-ren))
                  (set! rc (perform DdlBridgeEnumRewriteRows tx tm work-tm new-cat (zext u32 tid) etid col-mask is-drop ro rn has-ren)))
                (when (= rc DDL_SQLITE_OK)
                  (var [idx-sqls : (Vec Bytes) (vec-new #:types (Bytes))])
                  (let ([emp (bytes-empty)])
                    (set! rc (let-view ([(es en) (bytes-slice emp)])
                               (perform DdlBridgeDropCollectIndexes tx new-cat new-cat work-tm #f es en idx-sqls))))
                  (when (= rc DDL_SQLITE_OK)
                    (set! rc (perform DdlBridgeRebuildIndexes tx new-cat work-tm (zext u32 tid) idx-sqls))))))))
        (recur (+! ti 1))))
    (ignore (tx-set-repl-suppress! tx prev-supp))
    rc))

;; 17. CREATE TYPE
(define-fn (ddl-apply-create-type! [tx : (Mut TxState)] [cur-cat : u64] [st : (Ref SqlStatement)]
                                   [repl-on : bool] [out-new-cat : (Mut u64)]) -> i32
  #:effects (DdlCatClone DdlCatRelease DdlBridgeEnumCreate)
  (let ([new-cat (perform DdlCatClone cur-cat 0)]
        [rsql    (ddl-cstr-bytes (field st raw-sql))])
    (var [changed : bool #f])
    (let ([rc (let-view ([(rs rn) (bytes-slice rsql)])
                (perform DdlBridgeEnumCreate tx cur-cat new-cat rs rn repl-on changed))])
      (when (!= rc DDL_SQLITE_OK)
        (perform DdlCatRelease new-cat)
        (return rc))
      (if changed
          (mut-set! out-new-cat new-cat)
          (perform DdlCatRelease new-cat))
      DDL_SQLITE_OK)))

;; 18. DROP TYPE
(define-fn (ddl-apply-drop-type! [eng : (Ref DbEngine)] [tx : (Mut TxState)]
                                 [cur-cat : u64] [st : (Ref SqlStatement)]
                                 [repl-on : bool] [out-new-cat : (Mut u64)]) -> i32
  #:effects (DdlSetError DdlBridgeEnumFind DdlCatTableCount DdlCatTableAt DdlTmInfo DdlTmColMeta
             DdlBridgeEnumDropDep DdlCatClone DdlCatRelease DdlCatSetTable
             DdlBridgeEnumDropCat DdlBridgeEnumDropStage
             DdlParseTable DdlReleaseTable DdlBridgeUpdateTable
             DdlBridgeEnumColMask DdlBridgeEnumRewriteDefaults DdlBridgeEnumRewriteRows
             DdlBridgeDropCollectIndexes DdlBridgeRebuildIndexes DdlBridgeReplStage)
  (let ([tname (ddl-cstr-bytes (field st table-name))])
    (var [ename : Bytes (bytes-empty)])
    (let ([etid (let-view ([(ts tn) (bytes-slice tname)])
                  (perform DdlBridgeEnumFind cur-cat ts tn ename))])
      (when (= etid 0)
        (when (field st if-exists) (return DDL_SQLITE_OK))
        (let-view ([(ts tn) (bytes-slice tname)])
          (ddl-err-fmt1! DDL_SQLITE_ERROR (bytes-lit "no such type: ") ts tn (bytes-empty)))
        (return DDL_SQLITE_ERROR))
      (var [has-deps : bool #f])
      (let ([cap-tbls (perform DdlCatTableCount cur-cat)])
        (for-index ([t (if (> cap-tbls 0) (zext u64 cap-tbls) 0)])
          (let ([tm (perform DdlCatTableAt cur-cat (trunc i32 t))])
            (when (!= tm 0)
              (var [dcol : Bytes (bytes-empty)])
              (when (>= (perform DdlBridgeEnumDropDep tm etid dcol) 0)
                (when (not (field st is-cascade))
                  (var [tinfo : DdlTableInfo (ddl-table-info-empty)])
                  (perform DdlTmInfo tm tinfo)
                  (var [msg : Bytes (bytes-empty)])
                  (ddl-append-lit! msg (bytes-lit "cannot drop type "))
                  (ddl-append-cstr! msg ename)
                  (ddl-append-lit! msg (bytes-lit " because table "))
                  (with-view ([tn tinfo -> name]) (ddl-append-cstr! msg tn))
                  (bytes-push! msg 46)
                  (ddl-append-cstr! msg dcol)
                  (ddl-append-lit! msg (bytes-lit " depends on it"))
                  (ddl-err-bytes! DDL_SQLITE_ERROR msg)
                  (return DDL_SQLITE_ERROR))
                (set! has-deps #t))))))
      (let ([saved-ddl (tx-ddl-savepoint tx)]
            [saved-dw  (tx-write-count tx)]
            [saved-iw  (tx-idx-write-count tx)]
            [saved-tw  (tx-trunc-count tx)]
            [new-cat   (perform DdlCatClone cur-cat 0)])
        (let ([el (ddl-cstr-len ename)])
          (let-view ([(es ebn) (bytes-slice ename)])
            (let ([tk (min el ebn)])
              (let-view ([sub-e (sub-slice es 0 tk)])
                (perform DdlBridgeEnumDropCat new-cat sub-e tk)))))
        (var [rc : i32 DDL_SQLITE_OK])
        (when has-deps
          (let ([emp (bytes-empty)])
            (set! rc (ddl-enum-rewrite-dependent-tables! tx new-cat etid #t emp emp #f))))
        (when (= rc DDL_SQLITE_OK)
          (set! rc (perform DdlBridgeEnumDropStage tx cur-cat etid))
          (when (!= rc DDL_SQLITE_OK)
            (ddl-err-lit! rc (bytes-lit "failed to stage DROP TYPE"))))
        (when (!= rc DDL_SQLITE_OK)
          (tx-rollback-to-with-trunc! tx saved-dw saved-iw saved-tw)
          (tx-ddl-rollback-to! eng tx saved-ddl)
          (perform DdlCatRelease new-cat)
          (return rc))
        (when repl-on
          (let ([rsql (ddl-cstr-bytes (field st raw-sql))])
            (perform DdlBridgeReplStage tx DDL_REPL_DROP_TYPE 0 0 0 ename rsql)))
        (mut-set! out-new-cat new-cat)
        DDL_SQLITE_OK))))

;; 19. ALTER TYPE
(define-fn (ddl-apply-alter-type! [eng : (Ref DbEngine)] [tx : (Mut TxState)]
                                  [cur-cat : u64] [st : (Ref SqlStatement)]
                                  [repl-on : bool] [out-new-cat : (Mut u64)]) -> i32
  #:effects (DdlSetError DdlCatClone DdlCatRelease DdlCatTableCount DdlCatTableAt DdlCatSetTable
             DdlTmInfo DdlTmColMeta DdlParseTable DdlReleaseTable DdlBridgeUpdateTable
             DdlBridgeEnumAlter DdlBridgeEnumColMask DdlBridgeEnumRewriteDefaults
             DdlBridgeEnumRewriteRows DdlBridgeDropCollectIndexes DdlBridgeRebuildIndexes
             DdlBridgeReplStage)
  (let ([saved-ddl (tx-ddl-savepoint tx)]
        [saved-dw  (tx-write-count tx)]
        [saved-iw  (tx-idx-write-count tx)]
        [saved-tw  (tx-trunc-count tx)]
        [new-cat   (perform DdlCatClone cur-cat 0)])
    (var [changed : bool #f])
    (var [need-rewrite : bool #f])
    (var [etid : u32 0])
    (var [rc : i32 (perform DdlBridgeEnumAlter tx cur-cat new-cat st changed need-rewrite etid)])
    (when (!= rc DDL_SQLITE_OK)
      (perform DdlCatRelease new-cat)
      (return rc))
    (when (not changed)
      (perform DdlCatRelease new-cat)
      (return DDL_SQLITE_OK))
    (when need-rewrite
      (let ([is-ren (= (field st alter-subkind) ALTER_TYPE_RENAME_VALUE)]
            [ro (ddl-cstr-bytes (field st alter-old-col))]
            [rn (ddl-cstr-bytes (field st alter-new-col))])
        (set! rc (ddl-enum-rewrite-dependent-tables! tx new-cat etid #f ro rn is-ren))))
    (when (!= rc DDL_SQLITE_OK)
      (tx-rollback-to-with-trunc! tx saved-dw saved-iw saved-tw)
      (tx-ddl-rollback-to! eng tx saved-ddl)
      (perform DdlCatRelease new-cat)
      (return rc))
    (when repl-on
      (let ([tname (ddl-cstr-bytes (field st table-name))]
            [rsql  (ddl-cstr-bytes (field st raw-sql))])
        (perform DdlBridgeReplStage tx DDL_REPL_ALTER_TYPE 0 0 0 tname rsql)))
    (mut-set! out-new-cat new-cat)
    DDL_SQLITE_OK))

;; Top-level transactional DDL dispatcher (replaces `stage-schema-change` in `schema.brk`).
(define-fn (sql-ddl-stage-schema-change! [eng : (Ref DbEngine)] [tx : (Mut TxState)]
                                         [cur-cat : u64] [st : (Ref SqlStatement)]
                                         [is-temp-target : bool] [repl-on : bool]
                                         [out-new-cat : (Mut u64)]) -> i32
  #:effects (DdlSetError DdlCatClone DdlCatRelease DdlCatFindTable DdlCatFindView DdlCatFindViewSlot
             DdlCatFindIndex DdlCatFindTrigger DdlCatTableCount DdlCatTableAt DdlCatSetTable
             DdlParseTable DdlReleaseTable DdlTempFindTable DdlTempFindView
             DdlTmInfo DdlTmFindCol DdlTmColMeta DdlTmColUniqDiff
             DdlBackfillVirtualCol
             DdlBridgeCreateTable DdlBridgeUpdateTable DdlBridgeDropTable DdlBridgeDropTableFk
             DdlBridgeMissingColl DdlBridgeAddCheck DdlBridgeAddSource DdlBridgeSchemaCopy
             DdlBridgeAlterDeps DdlBridgeCreateIndex DdlBridgeDropIndex
             DdlBridgePutDef DdlBridgeDropDef DdlBridgeValidateRows
             DdlBridgeDropCollectIndexes DdlBridgeRebuildIndexes DdlBridgeRebuildAutoindexes
             DdlBridgeRekeyIntPk DdlBridgeMatIntPk DdlBridgeRewriteDropCol DdlBridgeRewriteAlterCol
             DdlBridgeCheckDropColLocal DdlBridgeCheckDropColParentFk
             DdlBridgeCheckDropColChecks DdlBridgeDropCascadeTrigs
             DdlBridgeEnumCreate DdlBridgeEnumFind DdlBridgeEnumDropDep DdlBridgeEnumDropCat
             DdlBridgeEnumDropStage DdlBridgeEnumAlter DdlBridgeEnumColMask
             DdlBridgeEnumRewriteDefaults DdlBridgeEnumRewriteRows
             DdlBridgeReplStage)
  (mut-set! out-new-cat 0)
  (let ([k (field st kind)])
    (cond
      [(= k STMT_CREATE_TABLE)          (ddl-apply-create-table! tx cur-cat st repl-on out-new-cat)]
      [(= k STMT_DROP_TABLE)            (ddl-apply-drop-table! tx cur-cat st repl-on out-new-cat)]
      [(= k STMT_CREATE_INDEX)          (ddl-apply-create-index! tx cur-cat st repl-on out-new-cat)]
      [(= k STMT_DROP_INDEX)            (ddl-apply-drop-index! tx cur-cat st repl-on out-new-cat)]
      [(= k STMT_CREATE_TRIGGER)        (ddl-apply-create-trigger! tx cur-cat st is-temp-target repl-on out-new-cat)]
      [(= k STMT_DROP_TRIGGER)          (ddl-apply-drop-trigger! tx cur-cat st repl-on out-new-cat)]
      [(= k STMT_CREATE_VIEW)           (ddl-apply-create-view! tx cur-cat st is-temp-target repl-on out-new-cat)]
      [(= k STMT_DROP_VIEW)             (ddl-apply-drop-view! tx cur-cat st repl-on out-new-cat)]
      [(= k STMT_ALTER_ADD_COL)         (ddl-apply-add-col! tx cur-cat st repl-on out-new-cat)]
      [(= k STMT_ALTER_RENAME_COL)      (ddl-apply-rename-col! tx cur-cat st repl-on out-new-cat)]
      [(= k STMT_ALTER_RENAME_TABLE)    (ddl-apply-rename-table! tx cur-cat st repl-on out-new-cat)]
      [(= k STMT_ALTER_DROP_COL)        (ddl-apply-drop-col! eng tx cur-cat st repl-on out-new-cat)]
      [(= k STMT_ALTER_COL)             (ddl-apply-alter-col! eng tx cur-cat st repl-on out-new-cat)]
      [(= k STMT_ALTER_ADD_CONSTRAINT)  (ddl-apply-add-constraint! eng tx cur-cat st repl-on out-new-cat)]
      [(= k STMT_ALTER_DROP_CONSTRAINT) (ddl-apply-drop-constraint! eng tx cur-cat st repl-on out-new-cat)]
      [(= k STMT_ALTER_TABLE_OPT)       (ddl-apply-table-opt! tx cur-cat st repl-on out-new-cat)]
      [(= k STMT_CREATE_TYPE)           (ddl-apply-create-type! tx cur-cat st repl-on out-new-cat)]
      [(= k STMT_DROP_TYPE)             (ddl-apply-drop-type! eng tx cur-cat st repl-on out-new-cat)]
      [(= k STMT_ALTER_TYPE)            (ddl-apply-alter-type! eng tx cur-cat st repl-on out-new-cat)]
      [else DDL_SQLITE_ERROR])))
