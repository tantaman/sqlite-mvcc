#lang bedrock

;; 0-Unsafe, Z3-Verified Logical Replication Engine (`sqlite/sql-repl-engine.rkt`).
;;
;; Migrated from `sqlite/engine/replication.brk`. Implements:
;;   - DML old-PK tagging (`sql-repl-tag-update!`, `sql-repl-tag-delete!`)
;;   - All 13 structured DDL staging helpers (`sql-repl-stage-ddl-*`)
;;   - Internal table provisioning & schema seeding (`__mvcc_repl_{meta,slots,schemas,log}`)
;;   - Slot lifecycle (`create`, `get`, `drop`, `advance`) & log/schema pruning (`prune`)
;;   - Subscriber progress (`applied_lsn`, `write_progress`)
;;   - Consistent wait-free MVCC snapshot backfill (`SqlReplSnapPlan`, `snap-next-batch!`)
;;   - Incremental self-describing batch reader (`sql-repl-read-tx!`)

(require bedrock/std/vec
         bedrock/std/cstring
         "../common/bytes.rkt"
         "../storage/btree.rkt"
         "../storage/kbtree.rkt"
         "../format/key-codec.rkt"
         "../storage/mvcc.rkt"
         "../format/value.rkt"
         "../runtime/os-runtime.rkt"
         "../format/repl-format.rkt"
         "../runtime/volcano-expr.rkt"
         "../common/sql-cell.rkt"
         "../sql-core/sql-results.rkt"
         "../sql-core/sql-table.rkt"
         "../sql-core/sql-index.rkt"
         "../sql-core/sql-collation.rkt"
         "../sql-core/sql-catalog.rkt"
         "../sql-rows/sql-bind.rkt"
         "../sql-rows/sql-write-scan.rkt"
         "../sql-rows/sql-write-rows.rkt"
         "../sql-rows/sql-write-index.rkt"
         "../sql-search/sql-search-engine.rkt"
         "sql-repl-codec.rkt"
         "sql-repl-decode.rkt"
         "../sql-core/sql-tree.rkt"
         (only-in "../grammar/sql-parser-ast.rkt"
                  IDX_KIND_BTREE IDX_KIND_FTS IDX_KIND_VEC_FLAT IDX_KIND_VEC_IVF
                  STMT_CREATE_TABLE STMT_DROP_TABLE STMT_CREATE_INDEX STMT_DROP_INDEX
                  STMT_CREATE_TRIGGER STMT_DROP_TRIGGER STMT_CREATE_VIEW STMT_DROP_VIEW
                  STMT_ALTER_ADD_COL STMT_ALTER_RENAME_TABLE STMT_ALTER_RENAME_COL
                  STMT_ALTER_DROP_COL STMT_ALTER_COL STMT_ALTER_ADD_CONSTRAINT
                  STMT_ALTER_DROP_CONSTRAINT STMT_ALTER_TABLE_OPT
                  STMT_CREATE_TYPE STMT_DROP_TYPE STMT_ALTER_TYPE))

(provide ReplSlotInfo
         SqlReplSnapTable
         SqlReplSnapPlan
         ReplReadApplied
         ReplBeginTx
         ReplApplyDdl
         ReplTruncateTable
         ReplApplyRow
         ReplCommitTx
         ReplAbortTx
         ReplAdminOp
         sql-repl-tag-update!
         sql-repl-tag-delete!
         sql-repl-tag-pk-move!
         sql-repl-stage-ddl-create-table!
         sql-repl-stage-ddl-drop-table!
         sql-repl-stage-ddl-add-col!
         sql-repl-stage-ddl-rename-col!
         sql-repl-stage-ddl-rename-table!
         sql-repl-stage-ddl-alter-table!
         sql-repl-stage-ddl-create-index!
         sql-repl-stage-ddl-drop-index!
         sql-repl-stage-ddl-create-view!
         sql-repl-stage-ddl-drop-view!
         sql-repl-stage-ddl-create-trigger!
         sql-repl-stage-ddl-drop-trigger!
         sql-repl-stage-ddl-type!
         sql-repl-read-db-id-tx!
         sql-repl-ensure-tables-tx!
         sql-repl-seed-schema-tx!
         sql-repl-slot-create-tx!
         sql-repl-slot-get-tx!
         sql-repl-slot-drop-tx!
         sql-repl-slot-advance-tx!
         sql-repl-prune-tx!
         sql-repl-applied-lsn-tx!
         sql-repl-write-progress-tx!
         sql-repl-snap-new!
         sql-repl-snap-add-table!
         sql-repl-snap-lsn
         sql-repl-snap-next-batch!
         sql-repl-read-tx!
         sql-repl-tx-init-apply!
         sql-repl-apply-row!
         sql-repl-apply-batch!
         sql-repl-validate-parsed-ddl!
         sql-repl-build-synthetic-ddl!
         sql-repl-run-admin-tx!)

;; ============================================================================
;; Constants & ABI Structs
;; ============================================================================

(define-const REPL_DB_OK         : i32 0)
(define-const REPL_DB_ERROR      : i32 1)
(define-const REPL_DB_CORRUPT    : i32 11)
(define-const REPL_DB_NOTFOUND   : i32 12)
(define-const REPL_DB_CONSTRAINT : i32 19)
(define-const REPL_DB_CONFLICT   : i32 103)

(define-const REPL_SLOT_INCLUDE_INDEXES  : u32 1)
(define-const REPL_SLOT_INCLUDE_VIEWS    : u32 2)
(define-const REPL_SLOT_INCLUDE_TRIGGERS : u32 4)
(define-const REPL_SLOT_INCLUDE_ALL_DDL  : u32 7)

(define-const REPL_BATCH_SNAPSHOT      : u16 1)
(define-const REPL_BATCH_SNAPSHOT_DONE : u16 2)

(define-const REPL_I64_MAX : i64 9223372036854775807)
(define-const REPL_I64_MIN : i64 -9223372036854775808)

;; Matches `db_repl_slot_info` bit-for-bit.
(define-struct ReplSlotInfo #:layout c
  [db-id         : (Array u8 16)]
  [snapshot-lsn  : u64]
  [confirmed-lsn : u64]
  [flags         : u32])

(define-struct SqlReplSnapTable #:layout c
  [table-id      : u32]
  [table-epoch   : u64]
  [name          : Bytes]
  [schema-buf    : Bytes]
  [ddl-buf       : Bytes]
  [ddl-emitted   : bool]
  [next-rowid    : i64]
  [done          : bool]
  [without-rowid : bool]
  [clustered-idx : i32]
  [next-offset   : u64])

(define-struct SqlReplSnapPlan #:layout c
  [db-id         : (Array u8 16)]
  [snapshot-lsn  : u64]
  [flags         : u32]
  [tables        : (Vec SqlReplSnapTable)]
  [cur-table     : u64]
  [extra-emitted : bool]
  [finished      : bool])

;; ============================================================================
;; Small Internal Helpers (0 unsafe)
;; ============================================================================

(define-fn (tx-put-safe! [tx : (Mut TxState)] [tid : u32] [key : i64] [val : Bytes]) -> bool
  (handle
    (begin (tx-put tx tid key val) #t)
    [(Conflict) #f]))

(define-fn (tx-delete-safe! [tx : (Mut TxState)] [tid : u32] [key : i64]) -> bool
  (handle
    (begin (tx-delete tx tid key) #t)
    [(Conflict) #f]))

(define-fn (tx-key-exists? [tx : (Mut TxState)] [tid : u32] [key : i64]) -> bool
  (handle
    (match (tx-get tx tid key)
      [(SomeBytes _b) #t]
      [(NoBytes) #f])
    [(TableNotFound) #f]))

(define-fn (tx-table-epoch-of [tx : (Ref TxState)] [tid : u32]) -> u64
  (let-view ([sn (field tx snapshot)])
    (db-root-table-epoch sn tid)))

(define-fn (tx-scan-into-list! [tx : (Mut TxState)] [tid : u32] [lo : i64] [hi : i64]
                               [sl : (Mut SqlReplScanList)]) -> Unit
  (handle
    (handle
      (tx-scan-range-span tx tid lo hi)
      [(EmitKvSpan k buf off len)
       (let-view ([(s blen) (bytes-slice buf)])
         (when (and (<= off blen) (<= len (- blen off)))
           (let-view ([sub (sub-slice s off len)])
             (ignore (repl-scan-list-push! sl k sub len)))))])
    [(TableNotFound) (void)]))

(define-fn (random-u64-repl) -> u64
  (match (sql-random-os)
    [(SqlInt x) (zext u64 x)]
    [else 0]))

(define-fn (bytes-cstr-len [b : (Ref Bytes)]) -> u64
  (let-view ([(s n) (bytes-slice b)])
    (loop ([i : u64 0]) #:invariant (<= i n)
      (if (and (< i n) (!= (slice-ref s i) 0))
          (recur (+! i 1))
          i))))

(define-fn (copy-16! [src : (Ref (Slice u8 n))] [n : u64]
                     [dst : (Mut (Slice u8 m))] [m : u64]) -> Unit
  (when (and (>= n 16) (>= m 16))
    (for-index ([i 16])
      (slice-set! dst i (slice-ref src i)))))

;; ============================================================================
;; 1. DML Old-PK Capture Hooks (`repl-tag-update`, `repl-tag-delete`)
;; ============================================================================

(define-fn (table-needs-old-pk? [tm : (Ref SqlTable)]) -> bool
  (let ([lay (field tm layout)])
    (and (> (field lay n-pk-cols) 0) (< (field lay int-pk-col) 0))))

(define-fn (encode-old-pk! [tm : (Ref SqlTable)]
                           [row : (Ref (Slice SqlResultCell nc))] [nc : u64]
                           [out : (Mut Bytes)]) -> Unit
  (let* ([lay (field tm layout)]
         [npk-i (field lay n-pk-cols)]
         [pk-cols (field lay pk-cols)])
    (when (or (<= npk-i 0) (> npk-i 16)) (return))
    (let ([npk (zext u64 npk-i)]
          [pvals (vec-with-cap #:types (SqlResultCell) (zext u64 npk-i))])
      (loop ([k : u64 0]) #:invariant (and (<= k npk) (<= npk 16))
        (when (< k npk)
          (let ([ci (array-ref pk-cols k)])
            (if (and (>= ci 0) (< (zext u64 ci) nc))
                (let-view ([c (slice-at row (zext u64 ci))])
                  (vec-push! pvals (sql-cell-clone c)))
                (vec-push! pvals (sql-null-cell))))
          (recur (+ k 1))))
      (let-view ([(ps pn) (vec-slice pvals)])
        (repl-encode-cells-record! ps pn out)))))

(define-fn (row-pk-changed? [tm : (Ref SqlTable)]
                            [old-row : (Ref (Slice SqlResultCell nc))]
                            [new-row : (Ref (Slice SqlResultCell nc))]
                            [nc : u64]) -> bool
  (let* ([lay (field tm layout)]
         [npk-i (field lay n-pk-cols)]
         [pk-cols (field lay pk-cols)])
    (when (<= npk-i 0) (return #f))
    (let ([npk (min (zext u64 npk-i) 16)])
      (loop ([k : u64 0]) #:invariant (and (<= k npk) (<= npk 16))
        (if (>= k npk)
            #f
            (let ([ci (array-ref pk-cols k)])
              (if (and (>= ci 0) (< (zext u64 ci) nc))
                  (let ([same (let-view ([oc (slice-at old-row (zext u64 ci))]
                                         [ncell (slice-at new-row (zext u64 ci))])
                                (repl-same-storage-cell? oc ncell))])
                    (if (not same) #t (recur (+ k 1))))
                  (recur (+ k 1)))))))))

(define-fn (sql-repl-tag-update! [tx : (Mut TxState)] [tm : (Ref SqlTable)] [tid : u32]
                                 [old-row : (Ref (Slice SqlResultCell nc))]
                                 [new-row : (Ref (Slice SqlResultCell nc))]
                                 [nc : u64]) -> Unit
  (let ([pk (bytes-empty)])
    (when (and (table-needs-old-pk? tm) (row-pk-changed? tm old-row new-row nc))
      (encode-old-pk! tm old-row nc pk))
    (if (!= (field (field tm layout) without-rowid) 0)
        (tx-idx-tag-last-write! tx tid (REPL_OP_UPDATE) pk)
        (tx-tag-last-write! tx (REPL_OP_UPDATE) pk))))

(define-fn (sql-repl-tag-delete! [tx : (Mut TxState)] [tm : (Ref SqlTable)] [tid : u32]
                                 [old-row : (Ref (Slice SqlResultCell nc))]
                                 [nc : u64] [has-old : bool]) -> Unit
  (let ([pk (bytes-empty)])
    (when (and has-old (table-needs-old-pk? tm))
      (encode-old-pk! tm old-row nc pk))
    (if (!= (field (field tm layout) without-rowid) 0)
        (tx-idx-tag-last-write! tx tid (REPL_OP_DELETE) pk)
        (tx-tag-last-write! tx (REPL_OP_DELETE) pk))))

(define-fn (sql-repl-tag-pk-move! [tx : (Mut TxState)] [tm : (Ref SqlTable)] [tid : u32]
                                  [old-row : (Ref (Slice SqlResultCell nc))]
                                  [nc : u64]) -> Unit
  (when (= (field (field tm layout) without-rowid) 0) (return))
  (let ([pk (bytes-empty)])
    (when (> nc 0) (encode-old-pk! tm old-row nc pk))
    (tx-idx-tag-pk-move! tx tid pk)))

;; ============================================================================
;; 2. Structured DDL Staging Helpers (`repl-stage-ddl-*`)
;; ============================================================================

(define-fn (sql-repl-stage-ddl-create-table! [tx : (Mut TxState)] [tm : (Ref SqlTable)]
                                             [tid : u32]) -> Unit
  (let ([sbuf (bytes-empty)] [ev (bytes-empty)])
    (repl-encode-ddl-create-table! tm tid 0 sbuf ev)
    (ignore (tx-stage-repl-ddl! tx (REPL_DDL_CREATE_TABLE) tid 0 sbuf ev))))

(define-fn (sql-repl-stage-ddl-drop-table! [tx : (Mut TxState)] [tid : u32]
                                           [name : (Ref (Slice u8 nl))] [nl : u64]) -> Unit
  (let ([empty (bytes-empty)] [ev (bytes-empty)])
    (repl-encode-ddl-drop-table! tid name nl ev)
    (ignore (tx-stage-repl-ddl! tx (REPL_DDL_DROP_TABLE) tid 0 empty ev))))

(define-fn (sql-repl-stage-ddl-add-col! [tx : (Mut TxState)] [ntm : (Ref SqlTable)]
                                        [tid : u32] [col-idx : u16]) -> Unit
  (let ([sbuf (bytes-empty)] [ev (bytes-empty)])
    (repl-encode-ddl-add-col! ntm tid col-idx sbuf ev)
    (ignore (tx-stage-repl-ddl! tx (REPL_DDL_ALTER_ADD_COL) tid 0 sbuf ev))))

(define-fn (sql-repl-stage-ddl-rename-col! [tx : (Mut TxState)] [ntm : (Ref SqlTable)]
                                           [tid : u32] [col-idx : u16]
                                           [old-c : (Ref (Slice u8 ol))] [ol : u64]
                                           [new-c : (Ref (Slice u8 nl))] [nl : u64]) -> Unit
  (let ([sbuf (bytes-empty)] [ev (bytes-empty)])
    (repl-encode-ddl-rename-col! ntm tid col-idx old-c ol new-c nl sbuf ev)
    (ignore (tx-stage-repl-ddl! tx (REPL_DDL_ALTER_RENAME_COL) tid 0 sbuf ev))))

(define-fn (sql-repl-stage-ddl-rename-table! [tx : (Mut TxState)]
                                             [old-tid : u32] [new-tid : u32]
                                             [old-name : (Ref (Slice u8 ol))] [ol : u64]
                                             [ntm : (Ref SqlTable)]) -> Unit
  (let ([sbuf (bytes-empty)] [ev (bytes-empty)])
    (repl-encode-ddl-rename-table! old-tid new-tid old-name ol ntm sbuf ev)
    (ignore (tx-stage-repl-ddl! tx (REPL_DDL_ALTER_RENAME_TBL) new-tid old-tid sbuf ev))))

(define-fn (sql-repl-stage-ddl-alter-table! [tx : (Mut TxState)] [ntm : (Ref SqlTable)]
                                            [tid : u32]
                                            [asql : (Ref (Slice u8 al))] [al : u64]) -> Unit
  (let ([sbuf (bytes-empty)] [ev (bytes-empty)])
    (repl-encode-ddl-alter-table! ntm tid asql al sbuf ev)
    (ignore (tx-stage-repl-ddl! tx (REPL_DDL_ALTER_TABLE) tid 0 sbuf ev))))

(define-fn (sql-repl-stage-ddl-create-index! [tx : (Mut TxState)] [tid : u32]
                                             [im : (Ref SqlIndex)]) -> Unit
  (let ([empty (bytes-empty)] [ev (bytes-empty)])
    (repl-encode-ddl-create-index! tid 0 im ev)
    (ignore (tx-stage-repl-ddl! tx (REPL_DDL_CREATE_INDEX) tid 0 empty ev))))

(define-fn (sql-repl-stage-ddl-drop-index! [tx : (Mut TxState)] [parent-tid : u32]
                                           [iname : (Ref (Slice u8 il))] [il : u64]
                                           [tname : (Ref (Slice u8 tl))] [tl : u64]) -> Unit
  (let ([empty (bytes-empty)] [ev (bytes-empty)])
    (repl-encode-ddl-drop-index! iname il tname tl ev)
    (ignore (tx-stage-repl-ddl! tx (REPL_DDL_DROP_INDEX) parent-tid 0 empty ev))))

(define-fn (sql-repl-stage-ddl-create-view! [tx : (Mut TxState)]
                                            [vm : (Ref SqlDefinition)]) -> Unit
  (let ([empty (bytes-empty)] [ev (bytes-empty)])
    (repl-encode-ddl-create-view! vm ev)
    (ignore (tx-stage-repl-ddl! tx (REPL_DDL_CREATE_VIEW) 0 0 empty ev))))

(define-fn (sql-repl-stage-ddl-drop-view! [tx : (Mut TxState)]
                                          [vname : (Ref (Slice u8 vl))] [vl : u64]) -> Unit
  (let ([empty (bytes-empty)] [ev (bytes-empty)])
    (repl-encode-ddl-drop-view! vname vl ev)
    (ignore (tx-stage-repl-ddl! tx (REPL_DDL_DROP_VIEW) 0 0 empty ev))))

(define-fn (sql-repl-stage-ddl-create-trigger! [tx : (Mut TxState)]
                                               [tr : (Ref SqlDefinition)]) -> Unit
  (let ([empty (bytes-empty)] [ev (bytes-empty)])
    (repl-encode-ddl-create-trigger! tr ev)
    (ignore (tx-stage-repl-ddl! tx (REPL_DDL_CREATE_TRIGGER) 0 0 empty ev))))

(define-fn (sql-repl-stage-ddl-drop-trigger! [tx : (Mut TxState)]
                                             [tname : (Ref (Slice u8 tl))] [tl : u64]
                                             [tbl : (Ref (Slice u8 bl))] [bl : u64]) -> Unit
  (let ([empty (bytes-empty)] [ev (bytes-empty)])
    (repl-encode-ddl-drop-trigger! tname tl tbl bl ev)
    (ignore (tx-stage-repl-ddl! tx (REPL_DDL_DROP_TRIGGER) 0 0 empty ev))))

(define-fn (sql-repl-stage-ddl-type! [tx : (Mut TxState)] [kind : u8]
                                     [name : (Ref (Slice u8 nl))] [nl : u64]
                                     [sql : (Ref (Slice u8 sl))] [sl : u64]) -> Unit
  (let ([empty (bytes-empty)] [ev (bytes-empty)])
    (repl-encode-ddl-type! kind name nl sql sl ev)
    (ignore (tx-stage-repl-ddl! tx kind 0 0 empty ev))))

;; ============================================================================
;; 3. Internal Table Helpers, Slots, Prune & Progress
;; ============================================================================

(define-fn (read-db-id-by-tid! [tx : (Mut TxState)] [mt : u32]
                               [out-id : (Mut (Slice u8 n))] [n : u64]) -> bool
  (when (< n 16) (return #f))
  (handle
    (match (tx-get tx mt 1)
      [(SomeBytes b)
       (let-view ([(s bl) (bytes-slice b)])
         (if (>= bl 16)
             (begin (copy-16! s bl out-id n) #t)
             #f))]
      [(NoBytes) #f])
    [(TableNotFound) #f]))

(define-fn (sql-repl-read-db-id-tx! [tx : (Mut TxState)]
                                    [out-id : (Mut (Slice u8 n))] [n : u64]) -> i32
  (let* ([mname (repl-name-meta)]
         [mt (tx-find-table tx mname)])
    (if (and (>= mt 0) (read-db-id-by-tid! tx (zext u32 mt) out-id n))
        REPL_DB_OK
        REPL_DB_NOTFOUND)))

(define-fn (ensure-one-repl-table! [eng : (Ref DbEngine)] [tx : (Mut TxState)]
                                   [name : (Ref Bytes)] [created : (Mut bool)]) -> i32
  (let ([tid (tx-find-table tx name)])
    (if (>= tid 0)
        tid
        (let* ([empty (bytes-empty)]
               [ntid (tx-stage-create-table! eng tx name empty)])
          (when (>= ntid 0) (mut-set! created #t))
          ntid))))

(define-fn (sql-repl-ensure-tables-tx! [eng : (Ref DbEngine)] [tx : (Mut TxState)]
                                       [out-db-id : (Mut (Slice u8 n))] [n : u64]
                                       [out-created-ddl : (Mut bool)]) -> i32
  (mut-set! out-created-ddl #f)
  (let ([prev-supp (tx-set-repl-suppress! tx #t)])
    (let* ([mn (repl-name-meta)]    [mt  (ensure-one-repl-table! eng tx mn out-created-ddl)]
           [sn (repl-name-slots)]   [st  (if (>= mt 0) (ensure-one-repl-table! eng tx sn out-created-ddl) -1)]
           [sc (repl-name-schemas)] [sct (if (>= st 0) (ensure-one-repl-table! eng tx sc out-created-ddl) -1)]
           [ln (repl-name-log)]     [lt  (if (>= sct 0) (ensure-one-repl-table! eng tx ln out-created-ddl) -1)])
      (when (or (< mt 0) (< st 0) (< sct 0) (< lt 0))
        (ignore (tx-set-repl-suppress! tx prev-supp))
        (return REPL_DB_ERROR))
      (var [idbuf : (Array u8 16) (array-repeat (trunc u8 0) 16)])
      (let ([have-id (let-view #:mut ([ms (array-slice idbuf)])
                       (read-db-id-by-tid! tx (zext u32 mt) ms 16))])
        (when (not have-id)
          (let* ([r0a (random-u64-repl)]
                 [r1  (random-u64-repl)]
                 [r0  (if (and (= r0a 0) (= r1 0)) 1 r0a)])
            (let-view #:mut ([ms (array-slice idbuf)])
              (store-be! u64 ms 0 r0)
              (store-be! u64 ms 8 r1)))
          (let ([idbytes (let-view ([rs (array-slice idbuf)]) (bytes-from-slice rs 16))])
            (unless (tx-put-safe! tx (zext u32 mt) 1 idbytes)
              (ignore (tx-set-repl-suppress! tx prev-supp))
              (return REPL_DB_ERROR)))))
      (when (>= n 16)
        (let-view ([rs (array-slice idbuf)])
          (copy-16! rs 16 out-db-id n)))
      (ignore (tx-set-repl-suppress! tx prev-supp))
      REPL_DB_OK)))

;; Seed one user table's current schema epoch into `__mvcc_repl_schemas` if absent.
(define-fn (sql-repl-seed-schema-tx! [tx : (Mut TxState)] [tm : (Ref SqlTable)]
                                     [tid : u32]) -> Unit
  (let* ([scn (repl-name-schemas)]
         [sct (tx-find-table tx scn)])
    (when (< sct 0) (return))
    (let ([ep (tx-table-epoch-of tx tid)])
      (when (= ep 0) (return))
      (let ([prev-supp (tx-set-repl-suppress! tx #t)])
        (unless (tx-key-exists? tx (zext u32 sct) (zext i64 ep))
          (let ([ent (bytes-with-cap 128)])
            (bytes-push-be-u64! ent 0) ;; retired_lsn = 0 (active)
            (repl-encode-table-schema! tm tid ep ent)
            (ignore (tx-put-safe! tx (zext u32 sct) (zext i64 ep) ent))))
        (ignore (tx-set-repl-suppress! tx prev-supp))))))

(define-fn (find-slot-in-tx! [tx : (Mut TxState)] [slots-tid : u32]
                             [name : (Ref (Slice u8 nl))] [nl : u64]
                             [out-key : (Mut i64)] [out-confirmed : (Mut u64)]
                             [out-snapshot : (Mut u64)] [out-flags : (Mut u32)]) -> bool
  (var [sl : SqlReplScanList (repl-scan-list-new 0 0)])
  (tx-scan-into-list! tx slots-tid 0 REPL_I64_MAX sl)
  (sql-repl-find-slot sl name nl out-key out-confirmed out-snapshot out-flags))

(define-fn (sql-repl-slot-create-tx! [tx : (Mut TxState)]
                                     [name : (Ref (Slice u8 nl))] [nl : u64]
                                     [sflags : u32]
                                     [out-info : (Mut ReplSlotInfo)]) -> i32
  (let* ([sn (repl-name-slots)]
         [st-i (tx-find-table tx sn)])
    (when (< st-i 0) (return REPL_DB_ERROR))
    (let ([st (zext u32 st-i)])
      (var [dk : i64 0])
      (var [dc : u64 0])
      (var [ds : u64 0])
      (var [df : u32 0])
      (when (find-slot-in-tx! tx st name nl dk dc ds df)
        (return REPL_DB_CONSTRAINT))
      (let ([skey
             (loop ([k : i64 (repl-fnv1a-63 name nl)])
               (if (tx-key-exists? tx st k)
                   (let ([nk (if (= k REPL_I64_MAX) 1 (+ k 1))])
                     (recur (if (<= nk 0) 1 nk)))
                   k))]
            [base-lsn (field tx snap-ver)]
            [snap-lsn (+ (field tx snap-ver) 1)]
            [sval (bytes-with-cap (+ nl 32))])
        (repl-slot-encode-slice base-lsn snap-lsn sflags name nl sval)
        (unless (tx-put-safe! tx st skey sval)
          (return REPL_DB_ERROR))
        (set-field! out-info snapshot-lsn snap-lsn)
        (set-field! out-info confirmed-lsn base-lsn)
        (set-field! out-info flags sflags)
        REPL_DB_OK))))

(define-fn (sql-repl-slot-get-tx! [tx : (Mut TxState)]
                                  [name : (Ref (Slice u8 nl))] [nl : u64]
                                  [out-info : (Mut ReplSlotInfo)]) -> i32
  (let* ([sn (repl-name-slots)]
         [st-i (tx-find-table tx sn)]
         [mn (repl-name-meta)]
         [mt-i (tx-find-table tx mn)])
    (when (< st-i 0) (return REPL_DB_NOTFOUND))
    (var [dk : i64 0])
    (var [clsn : u64 0])
    (var [slsn : u64 0])
    (var [flg : u32 0])
    (unless (find-slot-in-tx! tx (zext u32 st-i) name nl dk clsn slsn flg)
      (return REPL_DB_NOTFOUND))
    (var [idbuf : (Array u8 16) (array-repeat (trunc u8 0) 16)])
    (when (>= mt-i 0)
      (let-view #:mut ([ms (array-slice idbuf)])
        (ignore (read-db-id-by-tid! tx (zext u32 mt-i) ms 16))))
    (mut-set! out-info (ReplSlotInfo idbuf slsn clsn flg))
    REPL_DB_OK))

(define-fn (sql-repl-slot-drop-tx! [tx : (Mut TxState)]
                                   [name : (Ref (Slice u8 nl))] [nl : u64]) -> i32
  (let* ([sn (repl-name-slots)]
         [st-i (tx-find-table tx sn)])
    (when (< st-i 0) (return REPL_DB_NOTFOUND))
    (var [skey : i64 0])
    (var [dc : u64 0])
    (var [ds : u64 0])
    (var [df : u32 0])
    (unless (find-slot-in-tx! tx (zext u32 st-i) name nl skey dc ds df)
      (return REPL_DB_NOTFOUND))
    (if (tx-delete-safe! tx (zext u32 st-i) skey)
        REPL_DB_OK
        REPL_DB_ERROR)))

(define-fn (sql-repl-slot-advance-tx! [tx : (Mut TxState)]
                                      [name : (Ref (Slice u8 nl))] [nl : u64]
                                      [confirmed-lsn : u64]
                                      [out-changed : (Mut bool)]) -> i32
  (mut-set! out-changed #f)
  (let* ([sn (repl-name-slots)]
         [st-i (tx-find-table tx sn)])
    (when (< st-i 0) (return REPL_DB_NOTFOUND))
    (var [skey : i64 0])
    (var [old-clsn : u64 0])
    (var [slsn : u64 0])
    (var [sflg : u32 0])
    (unless (find-slot-in-tx! tx (zext u32 st-i) name nl skey old-clsn slsn sflg)
      (return REPL_DB_NOTFOUND))
    (when (<= confirmed-lsn old-clsn)
      (return REPL_DB_OK))
    (let ([sval (bytes-with-cap (+ nl 32))])
      (repl-slot-encode-slice confirmed-lsn slsn sflg name nl sval)
      (unless (tx-put-safe! tx (zext u32 st-i) skey sval)
        (return REPL_DB_ERROR))
      (mut-set! out-changed #t)
      REPL_DB_OK)))

(define-fn (sql-repl-prune-tx! [tx : (Mut TxState)] [out-ndel : (Mut u64)]) -> i32
  (mut-set! out-ndel 0)
  (let* ([sn  (repl-name-slots)]   [st-i  (tx-find-table tx sn)]
         [ln  (repl-name-log)]     [lt-i  (tx-find-table tx ln)]
         [scn (repl-name-schemas)] [sct-i (tx-find-table tx scn)])
    (when (and (< lt-i 0) (< sct-i 0))
      (return REPL_DB_OK))
    (var [prune-lsn : u64 (field tx snap-ver)])
    (when (>= st-i 0)
      (var [slots : SqlReplScanList (repl-scan-list-new 0 0)])
      (tx-scan-into-list! tx (zext u32 st-i) 0 REPL_I64_MAX slots)
      (set! prune-lsn (sql-repl-scan-min-confirmed slots prune-lsn)))
    (var [ndel : u64 0])
    (when (and (>= lt-i 0) (> prune-lsn 0))
      (let ([lt (zext u32 lt-i)])
        (var [logs : SqlReplScanList (repl-scan-list-new 0 0)])
        (tx-scan-into-list! tx lt 0 (repl-log-key prune-lsn #xFFFF) logs)
        (with-view ([rs logs -> rows])
          (let-view ([(s n) (vec-slice rs)])
            (for-index ([i n])
              (let ([k (let-view ([r (slice-at s i)]) (field r key))])
                (when (tx-delete-safe! tx lt k)
                  (set! ndel (+ ndel 1)))))))))
    (when (and (>= sct-i 0) (> prune-lsn 0))
      (let ([sct (zext u32 sct-i)])
        (var [schs : SqlReplScanList (repl-scan-list-new 0 0)])
        (tx-scan-into-list! tx sct 0 REPL_I64_MAX schs)
        (with-view ([rs schs -> rows])
          (let-view ([(s n) (vec-slice rs)])
            (for-index ([i n])
              (let ([should-del
                     (let-view ([r (slice-at s i)])
                       (with-view ([d r -> data])
                         (let-view ([(ds dl) (bytes-slice d)])
                           (if (>= dl 8)
                               (let ([ret-lsn (load-be u64 ds 0)])
                                 (and (> ret-lsn 0) (<= ret-lsn prune-lsn)))
                               #f))))]
                    [k (let-view ([r (slice-at s i)]) (field r key))])
                (when (and should-del (tx-delete-safe! tx sct k))
                  (set! ndel (+ ndel 1)))))))))
    (mut-set! out-ndel ndel)
    REPL_DB_OK))

(define-fn (find-progress-in-tx! [tx : (Mut TxState)] [meta-tid : u32]
                                 [src-id : (Ref (Slice u8 sl))] [sl : u64]
                                 [out-key : (Mut i64)] [out-lsn : (Mut u64)]) -> bool
  (var [list : SqlReplScanList (repl-scan-list-new 0 0)])
  (tx-scan-into-list! tx meta-tid 100 REPL_I64_MAX list)
  (sql-repl-find-progress list src-id sl out-key out-lsn))

(define-fn (sql-repl-applied-lsn-tx! [tx : (Mut TxState)]
                                     [src-id : (Ref (Slice u8 sl))] [sl : u64]
                                     [out-lsn : (Mut u64)]) -> i32
  (mut-set! out-lsn 0)
  (let* ([mn (repl-name-meta)]
         [mt-i (tx-find-table tx mn)])
    (when (>= mt-i 0)
      (var [dk : i64 0])
      (ignore (find-progress-in-tx! tx (zext u32 mt-i) src-id sl dk out-lsn)))
    REPL_DB_OK))

(define-fn (sql-repl-write-progress-tx! [tx : (Mut TxState)] [meta-tid : u32]
                                        [src-id : (Ref (Slice u8 sl))] [sl : u64]
                                        [lsn : u64] [origin : u64]) -> i32
  (var [pkey : i64 0])
  (var [dlsn : u64 0])
  (unless (find-progress-in-tx! tx meta-tid src-id sl pkey dlsn)
    (let ([h (repl-fnv1a-63 src-id sl)])
      (set! pkey
        (loop ([k : i64 (+ 100 (rem h 1000000000))])
          (if (tx-key-exists? tx meta-tid k)
              (let ([nk (if (= k REPL_I64_MAX) 100 (+ k 1))])
                (recur (if (< nk 100) 100 nk)))
              k)))))
  (let ([buf (bytes-with-cap 32)])
    (repl-progress-encode-slice src-id sl lsn origin buf)
    (let* ([prev-supp (tx-set-repl-suppress! tx #t)]
           [ok (tx-put-safe! tx meta-tid pkey buf)])
      (ignore (tx-set-repl-suppress! tx prev-supp))
      (if ok REPL_DB_OK REPL_DB_ERROR))))

;; ============================================================================
;; 4. Consistent Wait-Free MVCC Snapshot Backfill (`SqlReplSnapPlan`)
;; ============================================================================

(define-fn (sql-repl-snap-new! [tx : (Mut TxState)]
                               [slot-name : (Ref (Slice u8 nl))] [nl : u64]
                               [has-slot : bool]
                               [out-rc : (Mut i32)]) -> SqlReplSnapPlan
  (var [sflags : u32 REPL_SLOT_INCLUDE_ALL_DDL])
  (var [idbuf : (Array u8 16) (array-repeat (trunc u8 0) 16)])
  (when (and has-slot (> nl 0))
    (let* ([sn (repl-name-slots)]
           [st-i (tx-find-table tx sn)])
      (var [dk : i64 0])
      (var [dc : u64 0])
      (var [ds : u64 0])
      (when (or (< st-i 0)
                (not (find-slot-in-tx! tx (zext u32 st-i) slot-name nl dk dc ds sflags)))
        (mut-set! out-rc REPL_DB_NOTFOUND)
        (return (SqlReplSnapPlan idbuf 0 0 (vec-new #:types (SqlReplSnapTable)) 0 #f #t)))))
  (let* ([mn (repl-name-meta)]
         [mt-i (tx-find-table tx mn)])
    (when (>= mt-i 0)
      (let-view #:mut ([ms (array-slice idbuf)])
        (ignore (read-db-id-by-tid! tx (zext u32 mt-i) ms 16)))))
  (mut-set! out-rc REPL_DB_OK)
  (SqlReplSnapPlan idbuf (field tx snap-ver) sflags (vec-new #:types (SqlReplSnapTable)) 0 #f #f))

(define-fn (sql-repl-snap-add-table! [plan : (Mut SqlReplSnapPlan)]
                                     [tx : (Ref TxState)]
                                     [tm : (Ref SqlTable)] [tid : u32]) -> Unit
  (let* ([ep0 (tx-table-epoch-of tx tid)]
         [ep  (if (= ep0 0) (+ (zext u64 tid) 1) ep0)]
         [without (!= (field (field tm layout) without-rowid) 0)]
         [cid (if without (tx-table-clustered-idx tx tid) -1)]
         [sbuf (bytes-empty)]
         [dbuf (bytes-empty)]
         [tname (with-view ([nm tm -> name]) (bytes-clone nm))])
    (repl-encode-ddl-create-table! tm tid ep sbuf dbuf)
    (with-view #:mut ([tbls plan -> tables])
      (vec-push! tbls (SqlReplSnapTable tid ep tname sbuf dbuf #f REPL_I64_MIN #f without cid 0)))))

(define-fn (sql-repl-snap-lsn [plan : (Ref SqlReplSnapPlan)]) -> u64
  (field plan snapshot-lsn))

(define-fn (snap-find-table-id-ep [plan : (Ref SqlReplSnapPlan)]
                                  [tname : (Ref Bytes)]
                                  [out-tid : (Mut u32)] [out-ep : (Mut u64)]) -> Unit
  (mut-set! out-tid 0)
  (mut-set! out-ep 0)
  (let ([tlen (bytes-cstr-len tname)])
    (when (= tlen 0) (return))
    (let-view ([(ts tn) (bytes-slice tname)])
      (let ([take (min tlen tn)])
        (let-view ([tsub (sub-slice ts 0 take)])
          (with-view ([tbls plan -> tables])
            (let-view ([(s nt) (vec-slice tbls)])
              (loop ([i : u64 0]) #:invariant (<= i nt)
                (when (< i nt)
                  (let ([hit (let-view ([t (slice-at s i)])
                               (with-view ([nm t -> name])
                                 (schema-identifier=? nm tsub take)))])
                    (if hit
                        (let-view ([t (slice-at s i)])
                          (mut-set! out-tid (field t table-id))
                          (mut-set! out-ep (field t table-epoch)))
                        (recur (+ i 1)))))))))))))

(define-fn (empty-repl-batch) -> SqlReplBatch
  (SqlReplBatch (bytes-empty) 0 0 0 0))

(define-fn (sql-repl-snap-next-batch! [plan : (Mut SqlReplSnapPlan)]
                                      [tx : (Mut TxState)]
                                      [indexes : (Ref SqlIndexes)]
                                      [views : (Ref SqlDefinitions)]
                                      [triggers : (Ref SqlDefinitions)]
                                      [has-cat : bool]
                                      [max-bytes : u64]
                                      [out-has : (Mut bool)]
                                      [out-rc : (Mut i32)]) -> SqlReplBatch
  (mut-set! out-has #f)
  (mut-set! out-rc REPL_DB_OK)
  (when (field plan finished)
    (return (empty-repl-batch)))
  (let* ([budget (if (> max-bytes 0) max-bytes 262144)]
         [snap-lsn (field plan snapshot-lsn)]
         [ntables (with-view ([ts plan -> tables]) (vec-len ts))]
         [rels (bytes-empty)]
         [txb  (bytes-empty)])
    (repl-append-begin! txb snap-lsn 0 (zext u32 REPL_BATCH_SNAPSHOT))
    (var [err : i32 REPL_DB_OK])
    (var [break-loop : bool #f])
    (loop ()
      (let ([ci (field plan cur-table)])
        (when (and (not break-loop) (= err REPL_DB_OK) (< ci ntables))
          (var [already-done : bool #f])
          (var [tid : u32 0])
          (var [tep : u64 0])
          (var [next-rid : i64 REPL_I64_MIN])
          (var [is-without : bool #f])
          (var [clu-cid : i32 -1])
          (var [next-off : u64 0])
          (with-view #:mut ([ts plan -> tables])
            (let-view #:mut ([(s nt) (vec-mut-slice ts)])
              (when (< ci nt)
                (let-view #:mut ([tbl (slice-at s ci)])
                  (if (field tbl done)
                      (set! already-done #t)
                      (begin
                        (set! tid (field tbl table-id))
                        (set! tep (field tbl table-epoch))
                        (set! next-rid (field tbl next-rowid))
                        (set! is-without (field tbl without-rowid))
                        (set! clu-cid (field tbl clustered-idx))
                        (set! next-off (field tbl next-offset))
                        (with-view ([sb tbl -> schema-buf])
                          (repl-append-relation! rels sb))
                        (when (not (field tbl ddl-emitted))
                          (with-view ([db tbl -> ddl-buf])
                            (repl-append-ddl! txb db))
                          (set-field! tbl ddl-emitted #t))))))))
          (if already-done
              (begin
                (set-field! plan cur-table (+ ci 1))
                (recur))
              (if is-without
                  (if (< clu-cid 0)
                      (set! err REPL_DB_ERROR)
                      (let ([cur-ok
                             (handle
                               (begin
                                 (var [stop : bool #f])
                                 (var [hit-end : bool #f])
                                 (var [n-emitted : u64 0])
                                 (var [cur-off : u64 next-off])
                                 (loop ()
                                   (when (not stop)
                                     (let ([prev-em n-emitted])
                                       (let ([got
                                              (handle
                                                (tx-idx-scan-all-kv-offset-span tx (zext u32 clu-cid) cur-off 128)
                                                [(KEmitKvSpan _kb _ko _kl vbuf voff vlen)
                                                 (unless stop
                                                   (let ([blen (bytes-len txb)])
                                                     (if (and (> n-emitted 0)
                                                              (or (> vlen budget)
                                                                  (> blen budget)
                                                                  (>= (+ (+ blen vlen) 32) budget)))
                                                         (set! stop #t)
                                                         (begin
                                                           (let-view ([(bs bn) (bytes-slice vbuf)])
                                                             (if (and (<= voff bn) (<= vlen (- bn voff)))
                                                                 (let-view ([vsub (sub-slice bs voff vlen)]
                                                                            [esub (sub-slice bs 0 0)])
                                                                   (repl-append-row-slices! txb (REPL_OP_INSERT) tid tep 0
                                                                                            esub 0 vsub vlen))
                                                                 (let-view ([esub (sub-slice bs 0 0)])
                                                                   (repl-append-row-slices! txb (REPL_OP_INSERT) tid tep 0
                                                                                            esub 0 esub 0))))
                                                           (set! n-emitted (+ n-emitted 1))
                                                           (when (>= (bytes-len txb) budget)
                                                             (set! stop #t))))))])])
                                         (set! cur-off (+ cur-off (- n-emitted prev-em)))
                                         (if (and (not stop) (< got 128))
                                             (set! hit-end #t)
                                             (when (not stop) (recur)))))))
                                 (with-view #:mut ([ts plan -> tables])
                                   (let-view #:mut ([(s nt) (vec-mut-slice ts)])
                                     (when (< ci nt)
                                       (let-view #:mut ([tbl (slice-at s ci)])
                                         (set-field! tbl next-offset cur-off)
                                         (when (and (not stop) hit-end)
                                           (set-field! tbl done #t))))))
                                 (if (and (not stop) hit-end)
                                     (set-field! plan cur-table (+ ci 1))
                                     (set! break-loop #t))
                                 #t)
                               [(TableNotFound) #f])])
                        (if (not cur-ok)
                            (set! err REPL_DB_ERROR)
                            (when (not break-loop)
                              (when (>= (+ (bytes-len rels) (bytes-len txb)) budget)
                                (set! break-loop #t))
                              (recur)))))
                  (let ([cur-ok
                         (handle
                           (let ([cur (tx-table-cursor-open tx tid next-rid REPL_I64_MAX 0 #f)])
                             (var [stop : bool #f])
                             (var [n-emitted : u64 0])
                             (var [last-rid : i64 0])
                             (loop ()
                               (when (and (not stop) (tx-table-cursor-valid? cur))
                                 (let ([got
                                        (handle
                                          (tx-table-cursor-next-batch! cur 128)
                                          [(EmitKvSpan k buf off len)
                                           (unless stop
                                             (let ([blen (bytes-len txb)])
                                               (if (and (> n-emitted 0)
                                                        (or (> len budget)
                                                            (> blen budget)
                                                            (>= (+ (+ blen len) 32) budget)))
                                                   (set! stop #t)
                                                   (begin
                                                     (let-view ([(bs bn) (bytes-slice buf)])
                                                       (if (and (<= off bn) (<= len (- bn off)))
                                                           (let-view ([vsub (sub-slice bs off len)]
                                                                      [esub (sub-slice bs 0 0)])
                                                             (repl-append-row-slices! txb (REPL_OP_INSERT) tid tep k
                                                                                      esub 0 vsub len))
                                                           (let-view ([esub (sub-slice bs 0 0)])
                                                             (repl-append-row-slices! txb (REPL_OP_INSERT) tid tep k
                                                                                      esub 0 esub 0))))
                                                     (set! last-rid k)
                                                     (set! n-emitted (+ n-emitted 1))
                                                     (when (>= (bytes-len txb) budget)
                                                       (set! stop #t))))))])])
                                   (when (> got 0) (recur)))))
                             (let ([more-in-table (tx-table-cursor-valid? cur)])
                               (if (and (not stop) (not more-in-table))
                                   (begin
                                     (with-view #:mut ([ts plan -> tables])
                                       (let-view #:mut ([(s nt) (vec-mut-slice ts)])
                                         (when (< ci nt)
                                           (let-view #:mut ([tbl (slice-at s ci)])
                                             (set-field! tbl done #t)))))
                                     (set-field! plan cur-table (+ ci 1)))
                                   (begin
                                     (when (> n-emitted 0)
                                       (if (= last-rid REPL_I64_MAX)
                                           (begin
                                             (with-view #:mut ([ts plan -> tables])
                                               (let-view #:mut ([(s nt) (vec-mut-slice ts)])
                                                 (when (< ci nt)
                                                   (let-view #:mut ([tbl (slice-at s ci)])
                                                     (set-field! tbl done #t)))))
                                             (set-field! plan cur-table (+ ci 1)))
                                           (with-view #:mut ([ts plan -> tables])
                                             (let-view #:mut ([(s nt) (vec-mut-slice ts)])
                                               (when (< ci nt)
                                                 (let-view #:mut ([tbl (slice-at s ci)])
                                                   (set-field! tbl next-rowid (+ last-rid 1))))))))
                                     (set! break-loop #t))))
                             #t)
                           [(TableNotFound) #f])])
                    (if (not cur-ok)
                        (set! err REPL_DB_ERROR)
                        (when (not break-loop)
                          (when (>= (+ (bytes-len rels) (bytes-len txb)) budget)
                            (set! break-loop #t))
                          (recur)))))))))
    (when (!= err REPL_DB_OK)
      (mut-set! out-rc err)
      (return (empty-repl-batch)))
    ;; Append secondary indexes, views & triggers once all tables are complete
    (when (and (>= (field plan cur-table) ntables) (not (field plan extra-emitted)))
      (when (or (= (bytes-len txb) 25) (< (+ (bytes-len rels) (bytes-len txb)) budget))
        (let ([fl (field plan flags)])
          (when (and has-cat (!= (bitand fl REPL_SLOT_INCLUDE_INDEXES) 0))
            (with-view ([items indexes -> entries])
              (let-view ([(xs count) (vec-slice items)])
                (for-index ([i count])
                  (let-view ([entry (slice-at xs i)] [im (shared-deref entry)])
                    (when (and (not (field im is-autoindex))
                               (with-view ([sq im -> sql]) (> (bytes-cstr-len sq) 0)))
                      (var [itid : u32 0])
                      (var [iep : u64 0])
                      (with-view ([tn im -> tbl-name])
                        (snap-find-table-id-ep plan tn itid iep))
                      (let ([ev (bytes-empty)])
                        (repl-encode-ddl-create-index! itid iep im ev)
                        (repl-append-ddl! txb ev))))))))
          (when (and has-cat (!= (bitand fl REPL_SLOT_INCLUDE_VIEWS) 0))
            (with-view ([items views -> entries])
              (let-view ([(xs count) (vec-slice items)])
                (for-index ([i count])
                  (let-view ([entry (slice-at xs i)] [vm (shared-deref entry)])
                    (when (with-view ([sq vm -> sql]) (> (bytes-cstr-len sq) 0))
                      (let ([ev (bytes-empty)])
                        (repl-encode-ddl-create-view! vm ev)
                        (repl-append-ddl! txb ev))))))))
          (when (and has-cat (!= (bitand fl REPL_SLOT_INCLUDE_TRIGGERS) 0))
            (with-view ([items triggers -> entries])
              (let-view ([(xs count) (vec-slice items)])
                (for-index ([i count])
                  (let-view ([entry (slice-at xs i)] [tr (shared-deref entry)])
                    (when (with-view ([sq tr -> sql]) (> (bytes-cstr-len sq) 0))
                      (let ([ev (bytes-empty)])
                        (repl-encode-ddl-create-trigger! tr ev)
                        (repl-append-ddl! txb ev)))))))))
        (set-field! plan extra-emitted #t)
        (set-field! plan finished #t)))
    (repl-append-commit! txb snap-lsn)
    (let ([full (bytes-with-cap (+ (bytes-len rels) (bytes-len txb)))])
      (when (> (bytes-len rels) 0) (bytes-append! full rels))
      (bytes-append! full txb)
      (let* ([fin (field plan finished)]
             [bflags (if fin (bitor REPL_BATCH_SNAPSHOT REPL_BATCH_SNAPSHOT_DONE) REPL_BATCH_SNAPSHOT)]
             [idarr (field plan db-id)]
             [framed (let-view ([ids (array-slice idarr)])
                       (let-view ([(fs flen) (bytes-slice full)])
                         (repl-batch-wrap-slice ids 16 bflags snap-lsn snap-lsn fs flen)))])
        (var [fmut : Bytes framed])
        (mut-set! out-has #t)
        (repl-batch-take-bytes! fmut snap-lsn snap-lsn bflags (if fin 0 1))))))

;; ============================================================================
;; 5. Incremental Self-Describing Batch Reader (`db_repl_read`)
;; ============================================================================

(define-fn (sql-repl-read-tx! [tx : (Mut TxState)] [after-lsn : u64]
                              [dur-lsn : u64] [max-bytes : u64]
                              [out-has : (Mut bool)]
                              [out-rc : (Mut i32)]) -> SqlReplBatch
  (mut-set! out-has #f)
  (mut-set! out-rc REPL_DB_OK)
  (let* ([snap-lsn (field tx snap-ver)]
         [eff-max (if (< snap-lsn dur-lsn) snap-lsn dur-lsn)])
    (when (<= eff-max after-lsn)
      (return (empty-repl-batch)))
    (let* ([ln  (repl-name-log)]     [lt-i  (tx-find-table tx ln)]
           [scn (repl-name-schemas)] [sct-i (tx-find-table tx scn)]
           [mn  (repl-name-meta)]    [mt-i  (tx-find-table tx mn)])
      (when (or (< lt-i 0) (< sct-i 0))
        (return (empty-repl-batch)))
      (var [idbuf : (Array u8 16) (array-repeat (trunc u8 0) 16)])
      (when (>= mt-i 0)
        (let-view #:mut ([ms (array-slice idbuf)])
          (ignore (read-db-id-by-tid! tx (zext u32 mt-i) ms 16))))
      (let ([txs-body (bytes-empty)]
            [lo-key (repl-log-key (+ after-lsn 1) 0)]
            [hi-key (repl-log-key eff-max #xFFFF)])
        (var [re : SqlReplChunkReassembler
               (SqlReplChunkReassembler (bytes-empty) max-bytes 0 0 0 #f 0 0 0 #f 0 0)])
        (sql-repl-reassembler-init! re max-bytes)
        (let ([cur-ok
               (handle
                 (let ([cur (tx-table-cursor-open tx (zext u32 lt-i) lo-key hi-key 0 #f)])
                   (var [stop : bool #f])
                   (loop ()
                     (when (and (not stop) (= (field re err) REPL_DB_OK) (tx-table-cursor-valid? cur))
                       (let ([got
                              (handle
                                (tx-table-cursor-next-batch! cur 64)
                                [(EmitKvSpan k buf off len)
                                 (unless stop
                                   (let-view ([(bs bn) (bytes-slice buf)])
                                     (if (and (<= off bn) (<= len (- bn off)))
                                         (let-view ([vsub (sub-slice bs off len)])
                                           (unless (sql-repl-read-on-chunk! re txs-body k vsub len)
                                             (set! stop #t)))
                                         (let-view ([esub (sub-slice bs 0 0)])
                                           (unless (sql-repl-read-on-chunk! re txs-body k esub 0)
                                             (set! stop #t))))))])])
                         (when (> got 0) (recur)))))
                   #t)
                 [(TableNotFound) #f])])
          (when (not cur-ok)
            (mut-set! out-rc REPL_DB_ERROR)
            (return (empty-repl-batch)))
          (let ([re-err (field re err)]
                [re-in-tx (field re in-tx)]
                [re-tx-count (field re tx-count)]
                [re-first (field re first-lsn)]
                [re-last (field re last-lsn)]
                [re-more (field re has-more)])
            (when (or (!= re-err REPL_DB_OK) re-in-tx)
              (mut-set! out-rc (if (!= re-err REPL_DB_OK) re-err REPL_DB_CORRUPT))
              (return (empty-repl-batch)))
            (when (= re-tx-count 0)
              (return (empty-repl-batch)))
            (let ([eps (vec-new #:types (u64))])
              (let ([ep-ok
                     (handle
                       (begin
                         (let-view ([(ts tl) (bytes-slice txs-body)])
                           (repl-collect-epochs-slice! ts tl eps))
                         #t)
                       [(ReplCorrupt) #f])])
                (when (not ep-ok)
                  (mut-set! out-rc REPL_DB_CORRUPT)
                  (return (empty-repl-batch)))
                (let ([full (bytes-with-cap (+ (bytes-len txs-body) 256))]
                      [sct (zext u32 sct-i)])
                  (let-view ([(es ne) (vec-slice eps)])
                    (for-index ([i ne])
                      (let ([ep (slice-ref es i)])
                        (handle
                          (match (tx-get tx sct (zext i64 ep))
                            [(SomeBytes sb)
                             (let-view ([(ss sl) (bytes-slice sb)])
                               (when (> sl 8)
                                 (let-view ([pay (sub-slice ss 8 (- sl 8))])
                                   (repl-append-rec-slice! full (REPL_REC_RELATION) pay (- sl 8)))))]
                            [(NoBytes) (void)])
                          [(TableNotFound) (void)]))))
                  (bytes-append! full txs-body)
                  (let ([framed (let-view ([ids (array-slice idbuf)])
                                  (let-view ([(fs fl) (bytes-slice full)])
                                    (repl-batch-wrap-slice ids 16 0 re-first re-last fs fl)))])
                    (var [fmut : Bytes framed])
                    (mut-set! out-has #t)
                    (repl-batch-take-bytes! fmut re-first re-last 0 re-more)))))))))))

;; ============================================================================
;; 6. Subscriber Atomic Applier (`db_repl_apply` + `REPL_REC_ROW`, 0 unsafe)
;; ============================================================================

(define-effect (ReplReadApplied [src-id : (Ref (Slice u8 16))]
                                [out-applied : (Mut u64)]) -> i32 #:call)
(define-effect (ReplBeginTx [allow-cascade : bool] [eff-origin : u64]
                            [out-meta-tid : (Mut i32)] [out-created-meta : (Mut bool)]) -> i32 #:call)
(define-effect (ReplApplyDdl [kind : u8]
                             [sql : (Ref (Slice u8 sl))] [sl : u64]
                             [arg1 : (Ref (Slice u8 a1l))] [a1l : u64]
                             [arg2 : (Ref (Slice u8 a2l))] [a2l : u64]) -> i32 #:call)
(define-effect (ReplTruncateTable [tname : (Ref (Slice u8 tl))] [tl : u64]) -> i32 #:call)
(define-effect (ReplApplyRow [tname : (Ref (Slice u8 tl))] [tl : u64]
                             [op : u8] [rowid : i64]
                             [pk : (Ref (Slice u8 pl))] [pl : u64]
                             [aft : (Ref (Slice u8 al))] [al : u64]
                             [rec : (Ref (Slice u8 rlen))] [rlen : u64]
                             [frame : (Ref SqlReplRowFrame)]
                             [cache : (Ref SqlReplSchemaCache)]) -> i32 #:call)
(define-effect (ReplCommitTx [record-progress : bool] [meta-tid : i32]
                             [src-id : (Ref (Slice u8 16))]
                             [commit-lsn : u64] [eff-origin : u64]
                             [created-meta : bool]) -> i32 #:call)
(define-effect (ReplAbortTx) -> Unit #:call)

;; Reject any `__mvcc_*` internal table name (7-byte prefix).
(define-fn (slice-has-mvcc-prefix? [s : (Ref (Slice u8 n))] [n : u64]) -> bool
  (and (>= n 7)
       (= (slice-ref s 0) 95)
       (= (slice-ref s 1) 95)
       (= (slice-ref s 2) 109)
       (= (slice-ref s 3) 118)
       (= (slice-ref s 4) 99)
       (= (slice-ref s 5) 99)
       (= (slice-ref s 6) 95)))

(define-fn (cstr-has-mvcc-prefix? [c : (Ref CString)]) -> bool
  (if (cstring-null? c)
      #f
      (let-view ([(s n) (cstring-view c)])
        (slice-has-mvcc-prefix? s n))))

(define-fn (cstr-empty? [c : (Ref CString)]) -> bool
  (if (cstring-null? c)
      #t
      (let-view ([(s n) (cstring-view c)])
        (= n 0))))

;; Copy slice into a NUL-terminated `Bytes` so `.brk` C-string consumers get `ptr[len] == 0`.
(define-fn (slice-to-nul-bytes [s : (Ref (Slice u8 n))] [n : u64]) -> Bytes
  (let ([b (bytes-with-cap (+ n 1))])
    (when (> n 0) (bytes-append-slice! b s n))
    (bytes-push! b 0)
    b))

(define-fn (cstr-to-nul-bytes [c : (Ref CString)]) -> Bytes
  (if (cstring-null? c)
      (let ([b (bytes-with-cap 1)]) (bytes-push! b 0) b)
      (let-view ([(s n) (cstring-view c)])
        (slice-to-nul-bytes s n))))

;; Initialize a subscriber apply transaction: set suppress/origin and ensure `__mvcc_repl_meta`.
(define-fn (sql-repl-tx-init-apply! [eng : (Ref DbEngine)] [tx : (Mut TxState)]
                                    [allow-cascade : bool] [eff-origin : u64]
                                    [out-meta-tid : (Mut i32)]
                                    [out-created-meta : (Mut bool)]) -> i32
  (ignore (tx-set-repl-suppress! tx (not allow-cascade)))
  (tx-set-repl-origin! tx eff-origin)
  (let* ([mn (repl-name-meta)]
         [mt0 (tx-find-table tx mn)])
    (var [mt : i32 mt0])
    (mut-set! out-created-meta #f)
    (when (< mt 0)
      (let* ([psupp (tx-set-repl-suppress! tx #t)]
             [created (tx-stage-create-table! eng tx mn (bytes-empty))])
        (ignore (tx-set-repl-suppress! tx psupp))
        (when (< created 0)
          (mut-set! out-meta-tid -1)
          (return REPL_DB_ERROR))
        (set! mt created)
        (mut-set! out-created-meta #t)))
    (mut-set! out-meta-tid mt)
    REPL_DB_OK))

;; Convert a `SqlWriteView` into owned `SqlResultCell` vector for FTS/Vector index maintenance.
(define-fn (write-view-to-cells [view : (Ref SqlWriteView)]) -> (Vec SqlResultCell)
  (let* ([w (min (field view width) 64)]
         [out (vec-with-cap #:types (SqlResultCell) w)])
    (with-view ([slab view -> slab])
      (let-view ([(bs bn) (bytes-slice slab)])
        (for-index ([i w])
          (let* ([wc (array-ref (field view cells) i)]
                 [v (field wc value)]
                 [tag (field v tag)]
                 [sub (field wc subtype)])
            (cond
              [(= tag (BV_TAG_INT))
               (vec-push! out (SqlResultCell 1 #f sub #f (ValNum #:i (field v ival))
                                             (vec-into-boxed-slice (vec-new #:types (u8)))))]
              [(= tag (BV_TAG_FLOAT))
               (vec-push! out (SqlResultCell 2 #f sub #f (ValNum #:f (field v fval))
                                             (vec-into-boxed-slice (vec-new #:types (u8)))))]
              [(or (= tag (BV_TAG_TEXT)) (= tag (BV_TAG_BLOB)))
               (let ([off (field v off)] [len (field v len)])
                 (if (and (<= off bn) (<= len (- bn off)))
                     (let-view ([part (sub-slice bs off len)])
                       (vec-push! out (sql-result-copy tag sub part len)))
                     (vec-push! out (sql-null-cell))))]
              [else (vec-push! out (sql-null-cell))])))))
    out))

(define-fn (repl-delete-non-btree! [tx : (Mut TxState)] [sub-idxs : (Ref SqlIndexes)]
                                   [view : (Ref SqlWriteView)] [rowid : i64]) -> i32
  (let ([cells (write-view-to-cells view)])
    (with-view ([items sub-idxs -> entries])
      (let-view ([(xs count) (vec-slice items)]
                 [(cs nc) (vec-slice cells)])
        (for-index ([i count])
          (let-view ([entry (slice-at xs i)] [im (shared-deref entry)])
            (let ([ik (field im index-kind)])
              (cond
                [(= ik IDX_KIND_FTS)
                 (when (!= (sql-fts-row-tx-op! tx im cs nc rowid #t) 0)
                   (return REPL_DB_ERROR))]
                [(or (= ik IDX_KIND_VEC_FLAT) (= ik IDX_KIND_VEC_IVF))
                 (when (!= (sql-vec-row-tx-delete! tx im rowid) 0)
                   (return REPL_DB_ERROR))]
                [else (void)]))))))
    REPL_DB_OK))

(define-fn (repl-insert-non-btree! [tx : (Mut TxState)] [sub-idxs : (Ref SqlIndexes)]
                                   [view : (Ref SqlWriteView)] [rowid : i64]) -> i32
  (let ([cells (write-view-to-cells view)])
    (with-view ([items sub-idxs -> entries])
      (let-view ([(xs count) (vec-slice items)]
                 [(cs nc) (vec-slice cells)])
        (for-index ([i count])
          (let-view ([entry (slice-at xs i)] [im (shared-deref entry)])
            (let ([ik (field im index-kind)])
              (cond
                [(= ik IDX_KIND_FTS)
                 (when (!= (sql-fts-row-tx-op! tx im cs nc rowid #f) 0)
                   (return REPL_DB_ERROR))]
                [(or (= ik IDX_KIND_VEC_FLAT) (= ik IDX_KIND_VEC_IVF))
                 (when (!= (sql-vec-row-tx-insert! tx im cs nc rowid) 0)
                   (return REPL_DB_ERROR))]
                [else (void)]))))))
    REPL_DB_OK))

;; Encode a `WITHOUT ROWID` table's clustered PK `kbtree` key from decoded replication values.
;; When `by-pk-order` is #t, `vals[0..npk-1]` are in PK column order (`old_pk`);
;; when #f, `vals[0..ncols-1]` are in table column order (`cols` / after-image).
(define-fn (repl-encode-clustered-pk! [tm : (Ref SqlTable)]
                                      [vals : (Ref (Slice SqlReplVal nvals))] [nvals : u64]
                                      [by-pk-order : bool]
                                      [out : (Mut Bytes)]) -> bool
  (bytes-clear! out)
  (with-view ([lay tm -> layout] [tcols tm -> cols])
    (let ([npk-i (field lay n-pk-cols)]
          [ncols (vec-len tcols)])
      (when (or (<= npk-i 0) (> npk-i 16)) (return #f))
      (let ([npk (zext u64 npk-i)])
        (loop ([k : u64 0]) #:invariant (and (<= k npk) (<= npk 16))
          (if (>= k npk)
              (> (bytes-len out) 0)
              (let ([ci (array-ref (field lay pk-cols) k)])
                (if (or (< ci 0) (>= (zext u64 ci) ncols))
                    #f
                    (let ([src (if by-pk-order k (zext u64 ci))])
                      (if (>= src nvals)
                          #f
                          (let-view ([rv (slice-at vals src)])
                            (let ([tag (field rv type)]
                                  [sub (field rv subtype)])
                              (if (= tag 5)
                                  #f
                                  (let* ([explicit (!= (array-ref (field lay pk-has-explicit-coll) k) 0)]
                                         [coll (if explicit
                                                   (array-ref (field lay pk-colls) k)
                                                   (vec-with-ref tcols (zext u64 ci)
                                                     (lambda (c) (field c collation)) 0))]
                                         [desc (!= (array-ref (field lay pk-desc) k) 0)]
                                         [start (bytes-len out)])
                                    (cond
                                      [(and (= tag 3) (= sub 69))
                                       (bytes-push! out #x21)
                                       (bytes-push-be-u64! out (zext u64 (field rv i)))]
                                      [(or (= tag 1) (and (= tag 2) (f= (field rv f) (field rv f))))
                                       (key-append-number! out (= tag 1) (field rv i) (field rv f))]
                                      [(or (= tag 3) (= tag 4))
                                       (with-view ([bs rv -> data])
                                         (let-view ([(ds dn) (boxed-slice-view bs)])
                                           (key-append-slice! out ds dn (= tag 3) coll)))]
                                      [else (bytes-push! out #x05)])
                                    (when desc (key-invert-tail! out start))
                                    (recur (+! k 1))))))))))))))))

;; Apply one validated subscriber `REPL_REC_ROW` mutation (primary table + B-tree/FTS/Vec indexes).
(define-fn (sql-repl-apply-row! [eng : (Ref DbEngine)] [tx : (Mut TxState)]
                                [tbl : (Ref SqlTable)] [tid : u32]
                                [all-idxs : (Ref SqlIndexes)]
                                [op : u8] [rowid : i64]
                                [pk : (Ref (Slice u8 pl))] [pl : u64]
                                [aft : (Ref (Slice u8 al))] [al : u64]
                                [rec : (Ref (Slice u8 rlen))] [rlen : u64]
                                [frame : (Ref SqlReplRowFrame)]
                                [cache : (Ref SqlReplSchemaCache)]) -> i32
  (let* ([sub-idxs (sql-table-indexes all-idxs tbl)]
         [n-sub-idxs (with-view ([es sub-idxs -> entries]) (vec-len es))]
         [without-rid (!= (field (field tbl layout) without-rowid) 0)]
         [has-nb
          (with-view ([es sub-idxs -> entries])
            (let-view ([(xs count) (vec-slice es)])
              (loop ([i : u64 0]) #:invariant (<= i count)
                (if (< i count)
                    (let ([nb (let-view ([entry (slice-at xs i)] [im (shared-deref entry)])
                                (!= (field im index-kind) IDX_KIND_BTREE))])
                      (if nb #t (recur (+! i 1))))
                    #f))))])
    (when without-rid
      (let ([cid (tx-table-clustered-idx tx tid)])
        (when (< cid 0) (return REPL_DB_ERROR))
        (var [dec-ok : bool #f])
        (let ([dec (handle
                     (let ([d (repl-decode-row-event rec rlen frame cache)])
                       (set! dec-ok #t)
                       d)
                     [(ReplCorrupt)
                      (SqlReplDecodedRow
                        (vec-into-boxed-slice (vec-new #:types (SqlReplVal)))
                        (vec-into-boxed-slice (vec-new #:types (SqlReplVal))))])])
          (when (not dec-ok) (return REPL_DB_CORRUPT))
          (var [widxs : SqlWriteIndexes (sql-indexes-new n-sub-idxs)])
          (var [meta : BvTableMeta (sql-write-table-new tid (with-view ([l tbl -> layout]) (field l int-pk-col)))])
          (when (> n-sub-idxs 0)
            (unless (sql-indexes-bind-schema! widxs sub-idxs) (return REPL_DB_ERROR))
            (when (field tbl has-custom)
              (let ([empty-colls (sql-collations)])
                (when (>= (sql-indexes-collations! widxs tbl empty-colls #f) 0)
                  (return REPL_DB_ERROR))))
            (let ([ncols (with-view ([cs tbl -> cols]) (vec-len cs))])
              (unless (and (> ncols 0) (<= ncols 64) (sql-bind-fields! meta tbl))
                (return REPL_DB_ERROR))
              (sql-bind-clustered! meta cid)
              (var [imeta : BvTableMeta (sql-write-table-new tid (with-view ([l tbl -> layout]) (field l int-pk-col)))])
              (unless (sql-bind-fields! imeta tbl) (return REPL_DB_ERROR))
              (sql-bind-clustered! imeta cid)
              (unless (sql-indexes-table! widxs imeta) (return REPL_DB_ERROR))))
          (var [reader : SqlWriteReader (sql-write-reader meta)])
          (var [view : SqlWriteView (sql-write-view-empty)])
          (var [old-pk-k : Bytes (bytes-empty)])
          (var [new-pk-k : Bytes (bytes-empty)])
          (let ([pk-b (if (> pl 0) (bytes-from-slice pk pl) (bytes-empty))])
            (if (= op (REPL_OP_DELETE))
                (let ([ok-opk
                       (and (field frame has-old-pk)
                            (with-view ([opks dec -> old-pk])
                              (let-view ([(vs vn) (boxed-slice-view opks)])
                                (and (> vn 0) (repl-encode-clustered-pk! tbl vs vn #t old-pk-k)))))])
                  (when (not ok-opk) (return REPL_DB_CORRUPT))
                  (when (> n-sub-idxs 0)
                    (let ([frc (sql-write-fetch-pk! reader tx old-pk-k view)])
                      (when (< frc 0)
                        (return (if (= frc -11) REPL_DB_CORRUPT REPL_DB_ERROR)))
                      (when (= frc 1)
                        (unless (and (sql-indexes-view! widxs view #t #t)
                                     (= (sql-indexes-apply! widxs tx #t) 0))
                          (return REPL_DB_ERROR)))))
                  (let ([dok (handle
                               (begin (tx-idx-delete-repl! tx tid (zext u32 cid) (bytes-clone old-pk-k) pk-b) #t)
                               [(Conflict) #f])])
                    (return (if dok REPL_DB_OK REPL_DB_ERROR))))
                (let ([ok-npk
                       (with-view ([cls dec -> cols])
                         (let-view ([(vs vn) (boxed-slice-view cls)])
                           (and (> vn 0) (repl-encode-clustered-pk! tbl vs vn #f new-pk-k))))])
                  (when (not ok-npk) (return REPL_DB_CORRUPT))
                  (var [eff-op : u8 op])
                  (var [eff-pk-b : Bytes (bytes-clone pk-b)])
                  ;; If UPDATE carried an `old-pk` different from `new-pk`, remove the old clustered row first.
                  (let ([has-opk (and (field frame has-old-pk)
                                      (with-view ([opks dec -> old-pk]) (> (boxed-slice-len opks) 0)))])
                    (when has-opk
                      (let ([ok-opk (with-view ([opks dec -> old-pk])
                                      (let-view ([(vs vn) (boxed-slice-view opks)])
                                        (repl-encode-clustered-pk! tbl vs vn #t old-pk-k)))])
                        (when (not ok-opk) (return REPL_DB_CORRUPT))
                        (when (not (bytes-eq old-pk-k new-pk-k))
                          (when (> n-sub-idxs 0)
                            (let ([frc (sql-write-fetch-pk! reader tx old-pk-k view)])
                              (when (< frc 0)
                                (return (if (= frc -11) REPL_DB_CORRUPT REPL_DB_ERROR)))
                              (when (= frc 1)
                                (unless (and (sql-indexes-view! widxs view #t #t)
                                             (= (sql-indexes-apply! widxs tx #t) 0))
                                  (return REPL_DB_ERROR)))))
                          (let ([dok (handle
                                       (begin (tx-idx-delete-repl! tx tid (zext u32 cid) (bytes-clone old-pk-k) pk-b) #t)
                                       [(Conflict) #f])])
                            (when (not dok) (return REPL_DB_ERROR)))
                          (set! eff-op (REPL_OP_INSERT))
                          (set! eff-pk-b (bytes-empty))))))
                  ;; Remove pre-existing secondary index entries at `new-pk` before overwriting.
                  (when (> n-sub-idxs 0)
                    (let ([frc (sql-write-fetch-pk! reader tx new-pk-k view)])
                      (when (< frc 0)
                        (return (if (= frc -11) REPL_DB_CORRUPT REPL_DB_ERROR)))
                      (when (= frc 1)
                        (unless (and (sql-indexes-view! widxs view #t #t)
                                     (= (sql-indexes-apply! widxs tx #t) 0))
                          (return REPL_DB_ERROR)))))
                  (let* ([aft-b (if (> al 0) (bytes-from-slice aft al) (bytes-empty))]
                         [pok (handle
                                (begin
                                  (tx-idx-put-val-repl! tx tid (zext u32 cid) (bytes-clone new-pk-k)
                                                        aft-b eff-op eff-pk-b)
                                  #t)
                                [(Conflict) #f])])
                    (when (not pok) (return REPL_DB_ERROR))
                    (when (> n-sub-idxs 0)
                      (let ([frc2 (sql-write-fetch-pk! reader tx new-pk-k view)])
                        (unless (and (= frc2 1)
                                     (sql-indexes-view! widxs view #f #t)
                                     (= (sql-indexes-apply! widxs tx #f) 0))
                          (return REPL_DB_ERROR))))
                    (return REPL_DB_OK))))))))
    (var [widxs : SqlWriteIndexes (sql-indexes-new n-sub-idxs)])
    (var [meta : BvTableMeta (sql-write-table-new tid (with-view ([l tbl -> layout]) (field l int-pk-col)))])
    (when (> n-sub-idxs 0)
      (unless (sql-indexes-bind-schema! widxs sub-idxs) (return REPL_DB_ERROR))
      (when (field tbl has-custom)
        (let ([empty-colls (sql-collations)])
          (when (>= (sql-indexes-collations! widxs tbl empty-colls #f) 0)
            (return REPL_DB_ERROR))))
      (let ([ncols (with-view ([cs tbl -> cols]) (vec-len cs))])
        (unless (and (> ncols 0) (<= ncols 64) (sql-bind-fields! meta tbl))
          (return REPL_DB_ERROR))))
    (var [reader : SqlWriteReader (sql-write-reader meta)])
    (var [view : SqlWriteView (sql-write-view-empty)])
    (when (> n-sub-idxs 0)
      (let ([frc (sql-write-fetch! reader tx rowid view)])
        (when (< frc 0)
          (return (if (= frc -11) REPL_DB_CORRUPT REPL_DB_ERROR)))
        (when (= frc 1)
          (unless (and (sql-indexes-view! widxs view #t #t)
                       (= (sql-indexes-apply! widxs tx #t) 0))
            (return REPL_DB_ERROR))
          (when has-nb
            (let ([drc (repl-delete-non-btree! tx sub-idxs view rowid)])
              (when (!= drc REPL_DB_OK) (return drc)))))))
    (let ([pk-b (if (> pl 0) (bytes-from-slice pk pl) (bytes-empty))])
      (if (= op (REPL_OP_DELETE))
          (let ([ok (handle (begin (tx-delete-repl tx tid rowid pk-b) #t) [(Conflict) #f])])
            (if ok REPL_DB_OK REPL_DB_ERROR))
          (let* ([aft-b (if (> al 0) (bytes-from-slice aft al) (bytes-empty))]
                 [ok (handle (begin (tx-put-repl tx tid rowid aft-b op pk-b) #t) [(Conflict) #f])])
            (when (not ok) (return REPL_DB_ERROR))
            (when (> n-sub-idxs 0)
              (let ([frc2 (sql-write-fetch! reader tx rowid view)])
                (unless (and (= frc2 1)
                             (sql-indexes-view! widxs view #f #t)
                             (= (sql-indexes-apply! widxs tx #f) 0))
                  (return REPL_DB_ERROR))
                (when has-nb
                  (let ([irc (repl-insert-non-btree! tx sub-idxs view rowid)])
                    (when (!= irc REPL_DB_OK) (return irc))))))
            (when (>= rowid 0)
              (db-engine-sync-rowid! eng (+ (zext u64 rowid) 1)))
            REPL_DB_OK)))))

;; Validate one parsed `SqlReplDdlEvent` and dispatch via `ReplApplyDdl`.
(define-fn (repl-dispatch-ddl! [dev : (Ref SqlReplDdlEvent)]) -> i32
  #:effects (ReplApplyDdl)
  (let ([k (field dev kind)])
    (with-view ([obj dev -> object-name]
                [oldn dev -> old-name]
                [newn dev -> new-name]
                [tnm dev -> table-name]
                [sql dev -> sql])
      (cond
        [(or (= k (REPL_DDL_CREATE_TABLE)) (= k (REPL_DDL_CREATE_INDEX))
             (= k (REPL_DDL_CREATE_VIEW))  (= k (REPL_DDL_CREATE_TRIGGER))
             (= k (REPL_DDL_CREATE_TYPE))  (= k (REPL_DDL_DROP_TYPE))
             (= k (REPL_DDL_ALTER_TYPE)))
         (when (if (or (= k (REPL_DDL_CREATE_TYPE)) (= k (REPL_DDL_DROP_TYPE)) (= k (REPL_DDL_ALTER_TYPE)))
                   (cstr-empty? sql)
                   (cstring-null? sql))
           (return REPL_DB_CORRUPT))
         (let ([sb (cstr-to-nul-bytes sql)]
               [eb (let ([z (bytes-with-cap 1)]) (bytes-push! z 0) z)])
           (let-view ([(ss sn) (bytes-slice sb)] [(es en) (bytes-slice eb)])
             (let ([sl (if (> sn 0) (- sn 1) 0)])
               (let-view ([s0 (sub-slice ss 0 sl)] [e0 (sub-slice es 0 0)])
                 (perform ReplApplyDdl k s0 sl e0 0 e0 0)))))]
        [(= k (REPL_DDL_DROP_TABLE))
         (when (or (cstr-empty? obj) (cstr-has-mvcc-prefix? obj))
           (return REPL_DB_CORRUPT))
         (let ([ob (cstr-to-nul-bytes obj)]
               [eb (let ([z (bytes-with-cap 1)]) (bytes-push! z 0) z)])
           (let-view ([(os on) (bytes-slice ob)] [(es en) (bytes-slice eb)])
             (let ([ol (if (> on 0) (- on 1) 0)])
               (let-view ([o0 (sub-slice os 0 ol)] [e0 (sub-slice es 0 0)])
                 (perform ReplApplyDdl k e0 0 o0 ol e0 0)))))]
        [(or (= k (REPL_DDL_DROP_INDEX)) (= k (REPL_DDL_DROP_VIEW)) (= k (REPL_DDL_DROP_TRIGGER)))
         (when (cstr-empty? obj) (return REPL_DB_CORRUPT))
         (let ([ob (cstr-to-nul-bytes obj)]
               [eb (let ([z (bytes-with-cap 1)]) (bytes-push! z 0) z)])
           (let-view ([(os on) (bytes-slice ob)] [(es en) (bytes-slice eb)])
             (let ([ol (if (> on 0) (- on 1) 0)])
               (let-view ([o0 (sub-slice os 0 ol)] [e0 (sub-slice es 0 0)])
                 (perform ReplApplyDdl k e0 0 o0 ol e0 0)))))]
        [(= k (REPL_DDL_ALTER_ADD_COL))
         (when (or (cstr-empty? tnm) (cstr-has-mvcc-prefix? tnm) (cstring-null? sql))
           (return REPL_DB_CORRUPT))
         (let ([col-cs (let-view ([(ss sn) (cstring-view sql)])
                         (repl-extract-last-col-def ss sn))])
           (when (cstring-null? col-cs) (return REPL_DB_CORRUPT))
           (let ([cb (cstr-to-nul-bytes col-cs)]
                 [tb (cstr-to-nul-bytes tnm)]
                 [eb (let ([z (bytes-with-cap 1)]) (bytes-push! z 0) z)])
             (let-view ([(cs cn) (bytes-slice cb)] [(ts tn) (bytes-slice tb)] [(es en) (bytes-slice eb)])
               (let ([cl (if (> cn 0) (- cn 1) 0)] [tl (if (> tn 0) (- tn 1) 0)])
                 (let-view ([c0 (sub-slice cs 0 cl)] [t0 (sub-slice ts 0 tl)] [e0 (sub-slice es 0 0)])
                   (perform ReplApplyDdl k c0 cl t0 tl e0 0))))))]
        [(= k (REPL_DDL_ALTER_RENAME_COL))
         (when (or (cstr-empty? tnm) (cstr-has-mvcc-prefix? tnm)
                   (cstr-empty? oldn) (cstr-empty? newn))
           (return REPL_DB_CORRUPT))
         (let ([tb (cstr-to-nul-bytes tnm)]
               [ob (cstr-to-nul-bytes oldn)]
               [nb (cstr-to-nul-bytes newn)])
           (let-view ([(ts tn) (bytes-slice tb)] [(os on) (bytes-slice ob)] [(ns nn) (bytes-slice nb)])
             (let ([tl (if (> tn 0) (- tn 1) 0)] [ol (if (> on 0) (- on 1) 0)] [nl (if (> nn 0) (- nn 1) 0)])
               (let-view ([t0 (sub-slice ts 0 tl)] [o0 (sub-slice os 0 ol)] [n0 (sub-slice ns 0 nl)])
                 (perform ReplApplyDdl k t0 tl o0 ol n0 nl)))))]
        [(= k (REPL_DDL_ALTER_RENAME_TBL))
         (when (or (cstr-empty? oldn) (cstr-has-mvcc-prefix? oldn)
                   (cstr-empty? newn) (cstr-has-mvcc-prefix? newn))
           (return REPL_DB_CORRUPT))
         (let ([ob (cstr-to-nul-bytes oldn)]
               [nb (cstr-to-nul-bytes newn)]
               [eb (let ([z (bytes-with-cap 1)]) (bytes-push! z 0) z)])
           (let-view ([(os on) (bytes-slice ob)] [(ns nn) (bytes-slice nb)] [(es en) (bytes-slice eb)])
             (let ([ol (if (> on 0) (- on 1) 0)] [nl (if (> nn 0) (- nn 1) 0)])
               (let-view ([e0 (sub-slice es 0 0)] [o0 (sub-slice os 0 ol)] [n0 (sub-slice ns 0 nl)])
                 (perform ReplApplyDdl k e0 0 o0 ol n0 nl)))))]
        [(= k (REPL_DDL_ALTER_TABLE))
         (when (or (cstr-empty? sql) (cstr-empty? tnm) (cstr-has-mvcc-prefix? tnm))
           (return REPL_DB_CORRUPT))
         (let ([sb (cstr-to-nul-bytes sql)]
               [eb (let ([z (bytes-with-cap 1)]) (bytes-push! z 0) z)])
           (let-view ([(ss sn) (bytes-slice sb)] [(es en) (bytes-slice eb)])
             (let ([sl (if (> sn 0) (- sn 1) 0)])
               (let-view ([s0 (sub-slice ss 0 sl)] [e0 (sub-slice es 0 0)])
                 (perform ReplApplyDdl k s0 sl e0 0 e0 0)))))]
        [else REPL_DB_CORRUPT]))))

;; Look up cached table name for `epoch` into NUL-terminated `Bytes`. Returns `#t` if found.
(define-fn (repl-cache-copy-tname! [cache : (Ref SqlReplSchemaCache)] [epoch : u64]
                                   [out : (Mut Bytes)]) -> bool
  (let ([idx (repl-schema-cache-find-idx cache epoch)])
    (when (< idx 0) (return #f))
    (with-view ([items cache -> items])
      (let-view ([(xs n) (vec-slice items)])
        (let ([u (zext u64 idx)])
          (when (>= u n) (return #f))
          (let-view ([b (slice-at xs u)] [sch (box-deref b)])
            (with-view ([tn sch -> table-name])
              (when (cstring-null? tn) (return #f))
              (bytes-clear! out)
              (let-view ([(s sl) (cstring-view tn)])
                (when (> sl 0) (bytes-append-slice! out s sl))
                (bytes-push! out 0))
              #t)))))))

;; Full wire-protocol state machine for `db_repl_apply` (0 unsafe, Z3 verified).
(define-fn (sql-repl-apply-batch! [data : (Ref (Slice u8 dlen))] [dlen : u64]
                                  [skip-ddl : bool] [allow-cascade : bool]
                                  [override-origin : u64]
                                  [out-applied-lsn : (Mut u64)]) -> i32
  #:effects (ReplReadApplied ReplBeginTx ReplApplyDdl ReplTruncateTable ReplApplyRow ReplCommitTx ReplAbortTx)
  (mut-set! out-applied-lsn 0)
  (var [hdr-ok : bool #f])
  (let ([hdr (handle
               (let ([h (repl-batch-verify data dlen)])
                 (set! hdr-ok #t)
                 h)
               [(ReplCorrupt) (ReplBatchHdr 0 0 0 0 0 0 0 0)])])
    (when (not hdr-ok) (return REPL_DB_CORRUPT))
    (when (< dlen 48) (return REPL_DB_CORRUPT))
    (let* ([bflags (field hdr flags)]
           [last-lsn (field hdr last-lsn)]
           [boff (field hdr body-off)]
           [blen (field hdr body-len)]
           [is-snapshot (!= (bitand bflags REPL_BATCH_SNAPSHOT) 0)]
           [is-snap-done (!= (bitand bflags REPL_BATCH_SNAPSHOT_DONE) 0)])
      (when (or (> boff dlen) (> blen (- dlen boff)))
        (return REPL_DB_CORRUPT))
      (let-view ([src-id (sub-slice data 8 16)])
        (var [cur-applied : u64 0])
        (let ([aprc (perform ReplReadApplied src-id cur-applied)])
          (when (!= aprc REPL_DB_OK) (return aprc)))
        (when (and (> last-lsn 0) (<= last-lsn cur-applied))
          (mut-set! out-applied-lsn cur-applied)
          (return REPL_DB_OK))
        (var [cache : SqlReplSchemaCache (repl-schema-cache-new)])
        (var [in-tx : bool #f])
        (var [skip-tx : bool #f])
        (var [meta-tid : i32 -1])
        (var [tx-created-meta : bool #f])
        (var [tx-eff-origin : u64 0])
        (var [rc : i32 REPL_DB_OK])
        (var [tname-buf : Bytes (bytes-empty)])
        (let ([end (+! boff blen)])
          (loop ([pos : u64 boff]) #:invariant (and (<= pos end) (<= end dlen))
            (when (and (< pos end) (= rc REPL_DB_OK))
              (if (< (- end pos) 5)
                  (set! rc REPL_DB_CORRUPT)
                  (let ([rtype (slice-ref data pos)]
                        [rlen (zext u64 (load-be u32 data (+ pos 1)))]
                        [pay-off (+ pos 5)])
                    (if (or (< (- end pay-off) rlen) (> pay-off dlen) (< (- dlen pay-off) rlen))
                        (set! rc REPL_DB_CORRUPT)
                        (let ([next-pos (+ pay-off rlen)])
                          (let-view ([rec (sub-slice data pay-off rlen)])
                            (cond
                              [(= rtype (REPL_REC_RELATION))
                               (unless (repl-schema-cache-parse-put! cache rec rlen)
                                 (set! rc REPL_DB_CORRUPT))]
                              [(= rtype (REPL_REC_BEGIN))
                               (if (or (< rlen 20) in-tx)
                                   (set! rc REPL_DB_CORRUPT)
                                   (let* ([tx-lsn (load-be u64 rec 0)]
                                          [orig (load-be u64 rec 8)]
                                          [eff-orig (if (!= override-origin 0) override-origin orig)])
                                     (set! tx-eff-origin eff-orig)
                                     (if (and (not is-snapshot) (<= tx-lsn cur-applied))
                                         (set! skip-tx #t)
                                         (begin
                                           (set! skip-tx #f)
                                           (set! tx-created-meta #f)
                                           (set! meta-tid -1)
                                           (let ([brc (perform ReplBeginTx allow-cascade eff-orig
                                                               meta-tid tx-created-meta)])
                                             (if (= brc REPL_DB_OK)
                                                 (set! in-tx #t)
                                                 (set! rc brc)))))))]
                              [(= rtype (REPL_REC_DDL))
                               (var [dev-ok : bool #f])
                               (let ([dev (handle
                                            (let ([d (repl-parse-ddl-event! rec rlen cache)])
                                              (set! dev-ok #t)
                                              d)
                                            [(ReplCorrupt)
                                             (SqlReplDdlEvent 0 0 0 0 0
                                               (cstring-null) (cstring-null) (cstring-null)
                                               (cstring-null) (cstring-null) (cstring-null)
                                               0 0 0 0 #f 0
                                               (vec-into-boxed-slice (vec-new #:types (SqlReplIndexCol))))])])
                                 (if (not dev-ok)
                                     (set! rc REPL_DB_CORRUPT)
                                     (when (and (not skip-tx) (not skip-ddl))
                                       (if (not in-tx)
                                           (set! rc REPL_DB_CORRUPT)
                                           (set! rc (repl-dispatch-ddl! dev))))))]
                              [(= rtype (REPL_REC_TRUNCATE))
                               (if (< rlen 14)
                                   (set! rc REPL_DB_CORRUPT)
                                   (when (not skip-tx)
                                     (if (not in-tx)
                                         (set! rc REPL_DB_CORRUPT)
                                         (let ([ep (load-be u64 rec 4)]
                                               [nlen (zext u64 (load-be u16 rec 12))])
                                           (if (< (- rlen 14) nlen)
                                               (set! rc REPL_DB_CORRUPT)
                                               (begin
                                                 (unless (repl-cache-copy-tname! cache ep tname-buf)
                                                   (bytes-clear! tname-buf)
                                                   (when (> nlen 0)
                                                     (let-view ([ns (sub-slice rec 14 nlen)])
                                                       (bytes-append-slice! tname-buf ns nlen)))
                                                   (bytes-push! tname-buf 0))
                                                 (let-view ([(ts tn) (bytes-slice tname-buf)])
                                                   (let ([tl (if (> tn 0) (- tn 1) 0)])
                                                     (let-view ([t0 (sub-slice ts 0 tl)])
                                                       (if (slice-has-mvcc-prefix? t0 tl)
                                                           (set! rc REPL_DB_CORRUPT)
                                                           (set! rc (perform ReplTruncateTable t0 tl))))))))))))]
                              [(= rtype (REPL_REC_ROW))
                               (var [f-ok : bool #f])
                               (let ([frame (handle
                                              (let ([f (repl-parse-row-frame rec rlen)])
                                                (set! f-ok #t)
                                                f)
                                              [(ReplCorrupt) (SqlReplRowFrame 0 #f #f 0 0 0 0 0 0 0)])])
                                 (if (not f-ok)
                                     (set! rc REPL_DB_CORRUPT)
                                     (when (not skip-tx)
                                       (if (not in-tx)
                                           (set! rc REPL_DB_CORRUPT)
                                           (let ([op (field frame op)]
                                                 [rowid (field frame rowid)]
                                                 [pk-off (if (field frame has-old-pk) (field frame pk-off) 0)]
                                                 [pk-len (if (field frame has-old-pk) (field frame pk-len) 0)]
                                                 [aft-off (if (field frame has-after) (field frame aft-off) 0)]
                                                 [aft-len (if (field frame has-after) (field frame aft-len) 0)])
                                             (cond
                                               [(not (repl-cache-copy-tname! cache (field frame table-epoch) tname-buf))
                                                (set! rc REPL_DB_CORRUPT)]
                                               [(or (> pk-off rlen) (> pk-len (- rlen pk-off))
                                                    (> aft-off rlen) (> aft-len (- rlen aft-off)))
                                                (set! rc REPL_DB_CORRUPT)]
                                               [else
                                                (let-view ([(ts tn) (bytes-slice tname-buf)]
                                                           [pks (sub-slice rec pk-off pk-len)]
                                                           [afts (sub-slice rec aft-off aft-len)])
                                                  (let ([tl (if (> tn 0) (- tn 1) 0)])
                                                    (let-view ([t0 (sub-slice ts 0 tl)])
                                                      (cond
                                                        [(slice-has-mvcc-prefix? t0 tl)
                                                         (set! rc REPL_DB_CORRUPT)]
                                                        [(and (!= op (REPL_OP_DELETE))
                                                              (or (not (field frame has-after))
                                                                  (not (repl-validate-raw-record afts aft-len))))
                                                         (set! rc REPL_DB_CORRUPT)]
                                                        [else
                                                         (set! rc (perform ReplApplyRow t0 tl op rowid
                                                                           pks pk-len afts aft-len
                                                                           rec rlen frame cache))]))))]))))))]
                              [(= rtype (REPL_REC_COMMIT))
                               (if (< rlen 8)
                                   (set! rc REPL_DB_CORRUPT)
                                   (if skip-tx
                                       (set! skip-tx #f)
                                       (if (not in-tx)
                                           (set! rc REPL_DB_CORRUPT)
                                           (let* ([commit-lsn (load-be u64 rec 0)]
                                                  [rec-prog (or (not is-snapshot) is-snap-done)]
                                                  [crc (perform ReplCommitTx rec-prog meta-tid src-id
                                                                commit-lsn tx-eff-origin tx-created-meta)])
                                             (set! in-tx #f)
                                             (if (= crc REPL_DB_OK)
                                                 (when rec-prog (set! cur-applied commit-lsn))
                                                 (set! rc crc))))))]
                              [else (set! rc REPL_DB_CORRUPT)]))
                          (when (and (<= next-pos end) (<= end dlen))
                            (recur next-pos)))))))))
        (when in-tx
          (when (= rc REPL_DB_OK) (set! rc REPL_DB_CORRUPT))
          (perform ReplAbortTx))
        (when (= rc REPL_DB_OK)
          (mut-set! out-applied-lsn cur-applied))
        rc))))

;; ============================================================================
;; 9. Subscriber DDL Validation/Synthesis & Locked Admin Retry Driver
;; ============================================================================

(define-fn (repl-cstr-non-internal? [cs : (Ref CString)]) -> bool
  (if (cstring-null? cs)
      #f
      (let-view ([(s n) (cstring-view cs)])
        (not (slice-has-mvcc-prefix? s n)))))

(define-fn (sql-repl-validate-parsed-ddl! [kind : u8] [st : (Mut SqlStatement)]) -> bool
  (let ([sk (field st kind)])
    (cond
      [(= kind (REPL_DDL_CREATE_TABLE))
       (set-field! st if-not-exists #t)
       (and (= sk STMT_CREATE_TABLE)
            (with-view ([tn st -> table-name]) (repl-cstr-non-internal? tn)))]
      [(= kind (REPL_DDL_CREATE_INDEX))
       (set-field! st if-not-exists #t)
       (and (= sk STMT_CREATE_INDEX)
            (with-view ([tn st -> table-name]) (repl-cstr-non-internal? tn)))]
      [(= kind (REPL_DDL_CREATE_VIEW))
       (set-field! st if-not-exists #t)
       (= sk STMT_CREATE_VIEW)]
      [(= kind (REPL_DDL_CREATE_TRIGGER))
       (set-field! st if-not-exists #t)
       (= sk STMT_CREATE_TRIGGER)]
      [(= kind (REPL_DDL_ALTER_TABLE))
       (or (= sk STMT_ALTER_DROP_COL) (= sk STMT_ALTER_COL)
           (= sk STMT_ALTER_ADD_CONSTRAINT) (= sk STMT_ALTER_DROP_CONSTRAINT)
           (= sk STMT_ALTER_TABLE_OPT))]
      [(= kind (REPL_DDL_CREATE_TYPE))
       (set-field! st if-not-exists #t)
       (= sk STMT_CREATE_TYPE)]
      [(= kind (REPL_DDL_DROP_TYPE))
       (set-field! st if-exists #t)
       (= sk STMT_DROP_TYPE)]
      [(= kind (REPL_DDL_ALTER_TYPE))
       (= sk STMT_ALTER_TYPE)]
      [else #f])))

(define-fn (sql-repl-build-synthetic-ddl! [kind : u8]
                                          [sql : (Ref (Slice u8 sl))] [sl : u64]
                                          [arg1 : (Ref (Slice u8 a1l))] [a1l : u64]
                                          [arg2 : (Ref (Slice u8 a2l))] [a2l : u64]
                                          [st : (Mut SqlStatement)]) -> bool
  (cond
    [(= kind (REPL_DDL_DROP_TABLE))
     (set-field! st kind STMT_DROP_TABLE)
     (set-field! st if-exists #t)
     (set-field! st table-name (cstring-copy arg1 a1l))
     #t]
    [(= kind (REPL_DDL_DROP_INDEX))
     (set-field! st kind STMT_DROP_INDEX)
     (set-field! st if-exists #t)
     (set-field! st index-name (cstring-copy arg1 a1l))
     #t]
    [(= kind (REPL_DDL_DROP_VIEW))
     (set-field! st kind STMT_DROP_VIEW)
     (set-field! st if-exists #t)
     (set-field! st table-name (cstring-copy arg1 a1l))
     #t]
    [(= kind (REPL_DDL_DROP_TRIGGER))
     (set-field! st kind STMT_DROP_TRIGGER)
     (set-field! st if-exists #t)
     (set-field! st index-name (cstring-copy arg1 a1l))
     #t]
    [(= kind (REPL_DDL_ALTER_ADD_COL))
     (set-field! st kind STMT_ALTER_ADD_COL)
     (set-field! st table-name (cstring-copy arg1 a1l))
     (set-field! st alter-col-sql (cstring-copy sql sl))
     #t]
    [(= kind (REPL_DDL_ALTER_RENAME_COL))
     (set-field! st kind STMT_ALTER_RENAME_COL)
     (set-field! st table-name (cstring-copy sql sl))
     (set-field! st alter-old-col (cstring-copy arg1 a1l))
     (set-field! st alter-new-col (cstring-copy arg2 a2l))
     #t]
    [(= kind (REPL_DDL_ALTER_RENAME_TBL))
     (set-field! st kind STMT_ALTER_RENAME_TABLE)
     (set-field! st table-name (cstring-copy arg1 a1l))
     (set-field! st rename-to (cstring-copy arg2 a2l))
     #t]
    [else #f]))

;; Admin tx helper effect:
;;   op 0: begin tx + suppress repl -> returns DB_OK or error
;;   op 1: seed catalog tables into active tx (used for slot_create) -> returns 0
;;   op 2: execute op (0..3) on active tx; outputs need-commit in `out-b` & sync-ddl in `out-b2`
;;   op 3: commit locked tx (sync-ddl = `flag`) + free tx -> returns 0 ok, 1 conflict, -2 corrupt, -1 ioerr
;;   op 4: abort/free active tx -> returns 0
;;   op 5: sync remote/cow after conflict -> returns 0
(define-effect (ReplAdminOp [op : i32] [flag : bool]
                            [out-b : (Mut bool)] [out-b2 : (Mut bool)]) -> i32 #:call)

(define-fn (sql-repl-run-admin-tx! [out-published : (Mut bool)]) -> i32
  #:effects (ReplAdminOp)
  (mut-set! out-published #f)
  (var [rc : i32 REPL_DB_OK])
  (var [need-commit : bool #t])
  (var [sync-ddl : bool #f])
  (loop ([attempt : i32 0])
    (when (< attempt 4)
      (let ([brc (perform ReplAdminOp 0 #f need-commit sync-ddl)])
        (if (!= brc REPL_DB_OK)
            (set! rc brc)
            (let ([trc (perform ReplAdminOp 2 #f need-commit sync-ddl)])
              (if (or (!= trc REPL_DB_OK) (not need-commit))
                  (begin
                    (ignore (perform ReplAdminOp 4 #f need-commit sync-ddl))
                    (set! rc trc))
                  (let ([crc (perform ReplAdminOp 3 sync-ddl need-commit sync-ddl)])
                    (cond
                      [(= crc 0)
                       (mut-set! out-published #t)
                       (set! rc REPL_DB_OK)]
                      [(= crc 1)
                       (set! rc REPL_DB_CONFLICT)
                       (ignore (perform ReplAdminOp 5 #f need-commit sync-ddl))
                       (recur (+ attempt 1))]
                      [else
                       (set! rc (if (= crc -2) REPL_DB_CORRUPT REPL_DB_ERROR))]))))))))
  rc)
