#lang bedrock

;; 0-Unsafe Core Engine Runtime Types & Constants (`sqlite/rt-types.rkt`).
;;
;; Safe `#lang bedrock` definitions for `RtSharedDb`, `RtCatalogSnap`,
;; `RtTableMeta`, `RtConn` (`sqlite3`), `RtStmt` (`sqlite3_stmt`),
;; `RtVolcanoPlan`, `RtExecEnv`, `RtEvalScope`, `RtResultSet`, `RtDbEngine`,
;; `RtDbConn`, `RtReplSnap`, `RtReplApplyCtx`, and `RtUserCtx` (`sqlite3_context`).
;; Zero `unsafe` — all concurrency uses `Shared`, `Mutex`, `Condvar`, `AtomicU64`.

(require (for-syntax racket/base)
         bedrock/std/vec
         bedrock/std/cstring
         bedrock/std/optional-box
         bedrock/std/sync
         "../common/bytes.rkt"
         "../storage/mvcc.rkt"
         "../common/sql-cell.rkt"
         "../sql-core/sql-tree.rkt"
         "../sql-core/sql-table.rkt"
         "../sql-core/sql-index.rkt"
         "../sql-core/sql-catalog.rkt"
         "../sql-core/sql-enums.rkt"
         "../sql-core/sql-collation.rkt"
         "../sql-core/sql-functions.rkt"
         "../sql-core/sql-aggregate-callbacks.rkt"
         "../sql-core/sql-savepoints.rkt"
         "../sql-core/sql-stats.rkt"
         "../grammar/sql-parser-ast.rkt"
         "../sql-core/sql-prepare.rkt"
         "../sql-core/sql-parameters.rkt"
         "../sql-core/sql-value-cache.rkt"
         "../sql-core/sql-result-columns.rkt"
         "../sql-core/sql-results.rkt"
         "../sql-exec/sql-point.rkt"
         "../sql-core/sql-stream.rkt"
         "../sql-plan/sql-plan-pipeline.rkt"
         "../sql-write/sql-dml-engine.rkt"
         "../sql-plan/sql-cte.rkt"
         "../sql-exec/sql-exec-cache.rkt"
         "../sql-search/sql-search-engine.rkt"
         "../sql-repl/sql-repl-engine.rkt"
         "rt-ffi.rkt")

(provide
  ;; SQLite & DB error/type/option constants
  RT_SQLITE_OK RT_SQLITE_ERROR RT_SQLITE_INTERNAL RT_SQLITE_ABORT RT_SQLITE_BUSY
  RT_SQLITE_NOMEM RT_SQLITE_READONLY RT_SQLITE_INTERRUPT RT_SQLITE_IOERR
  RT_SQLITE_CORRUPT RT_SQLITE_NOTFOUND RT_SQLITE_FULL RT_SQLITE_CANTOPEN
  RT_SQLITE_TOOBIG RT_SQLITE_CONSTRAINT RT_SQLITE_MISUSE RT_SQLITE_AUTH
  RT_SQLITE_RANGE RT_SQLITE_NOTADB RT_SQLITE_ROW RT_SQLITE_DONE
  RT_SQLITE_IOERR_READ RT_SQLITE_IOERR_WRITE RT_SQLITE_BUSY_SNAPSHOT
  RT_SQLITE_CONSTRAINT_CHECK RT_SQLITE_CONSTRAINT_COMMITHOOK
  RT_SQLITE_CONSTRAINT_FOREIGNKEY RT_SQLITE_CONSTRAINT_PRIMARYKEY
  RT_SQLITE_CONSTRAINT_TRIGGER RT_SQLITE_CONSTRAINT_UNIQUE
  RT_SQLITE_INTEGER RT_SQLITE_FLOAT RT_SQLITE_TEXT RT_SQLITE_BLOB RT_SQLITE_NULL
  RT_SQLITE_OPEN_READONLY RT_SQLITE_OPEN_READWRITE RT_SQLITE_OPEN_CREATE
  RT_SQLITE_OPEN_URI RT_SQLITE_OPEN_MEMORY RT_SQLITE_OPEN_SHAREDCACHE
  RT_SQLITE_OPEN_PRIVATECACHE
  RT_SQLITE_CHECKPOINT_PASSIVE
  RT_SQLITE_STMTSTATUS_FULLSCAN_STEP RT_SQLITE_STMTSTATUS_SORT
  RT_SQLITE_STMTSTATUS_AUTOINDEX RT_SQLITE_STMTSTATUS_VM_STEP
  RT_SQLITE_STMTSTATUS_RUN RT_SQLITE_STMTSTATUS_MEMUSED
  RT_SQLITE_STMTSTATUS_STREAM_ROWS RT_SQLITE_STMTSTATUS_STREAM_PEAK
  RT_SQLITE_STMTSTATUS_ENGINE
  RT_SQLITE_LIMIT_LENGTH
  RT_SQLITE_DBCONFIG_MAINDBNAME RT_SQLITE_DBCONFIG_LOOKASIDE
  RT_SQLITE_DBCONFIG_ENABLE_FKEY RT_SQLITE_DBCONFIG_ENABLE_TRIGGER
  RT_SQLITE_TXN_NONE RT_SQLITE_TXN_READ RT_SQLITE_TXN_WRITE
  RT_SQLITE_TRACE_STMT RT_SQLITE_TRACE_CLOSE
  RT_SQLITE_DENY
  RT_SQLITE_FCNTL_LOCKSTATE RT_SQLITE_FCNTL_SIZE_HINT RT_SQLITE_FCNTL_CHUNK_SIZE
  RT_SQLITE_FCNTL_PERSIST_WAL RT_SQLITE_FCNTL_BUSYHANDLER
  RT_DB_OK RT_DB_ERROR RT_DB_NOMEM RT_DB_READONLY RT_DB_CORRUPT RT_DB_MISUSE
  RT_DB_ROW RT_DB_DONE RT_DB_YIELD RT_DB_CONFLICT RT_DB_WAIT_IO
  RT_DB_READ_ONLY RT_DB_READ_WRITE
  RT_DB_SYNC_STALE_DISABLED
  RT_MVCC_MAX_LENGTH
  RT_ACTIVE_SNAP_STRIPES
  RT_MVCC_MAX_CUSTOM_COLLS
  RT_DBCFG_BIT_DQS_DDL RT_DBCFG_BIT_DQS_DML RT_DBCFG_BIT_TRUSTED_SCHEMA
  RT_DBCFG_BIT_ENABLE_LOAD_EXT
  RT_MVCC_MAX_VIEW_DEPTH
  RT_MVCC_RAISE_IGNORE
  RT_SUBTYPE_NONE RT_SUBTYPE_BOOL RT_SUBTYPE_UUID RT_SUBTYPE_JSON
  RT_SUBTYPE_JSONB RT_SUBTYPE_ENUM RT_SUBTYPE_ARRAY
  RT_ROW_SRC_NONE RT_ROW_SRC_RS RT_ROW_SRC_LITERAL RT_ROW_SRC_POINT RT_ROW_SRC_VOLCANO
  RT_TX_SRC_NONE RT_TX_SRC_MAIN RT_TX_SRC_AUTO RT_TX_SRC_TEMP RT_TX_SRC_ATT_BASE RT_TX_SRC_TRIG_BASE
  RT_REPL_SLOT_INCLUDE_ALL_DDL RT_REPL_READ_STRICT_SYNCED
  RT_REPL_APPLY_SKIP_DDL RT_REPL_APPLY_ALLOW_CASCADE

  ;; Catalog & SharedDb structs
  RtTableMeta OptTableMeta TmNone TmSome
  RtCatalogSnap OptCatalogSnap CatNone CatSome
  RtDdlState
  RtCommitSlotInner RtCommitSlot RtCommitQueue RT_COMMIT_DONE
  RT_LANE_ANY RT_LANE_COMMITS RT_LANE_OTHERS RT_LANE_TURN_MS
  RtObjPolicy
  RtManualLock
  ActiveSnapStripe
  RtSharedDb OptSharedDb SdbNone SdbSome
  RtDbRegEntry RtDbRegistry
  RtDbEngine

  ;; Connection & Statement structs
  RtAttachedDb
  RtConn
  RtVolcanoPlan
  RtStmt
  RtDbConn
  RtRootPin

  ;; Execution environment & query structs
  RtResultSet OptSharedRs RsNone RsSome
  RtIdxPlan
  rt-idx-plan-empty
  RtEvalScopeFrame
  RtAggBinding
  RtCteFrame rt-cte-frame-drop!
  RtTrigTxSlot
  RtViewStackEntry
  RtExecEnv

  ;; UDF context struct (`sqlite3_context`)
  RtUserCtx

  ;; Replication handles & C-ABI option structs
  RtReplSlotOpts RtReplSlotInfo RtReplReadOpts RtReplApplyOpts
  RtReplSnap RtReplApplyCtx

  ;; Helpers
  rt-sqlite-rc->db-rc
  rt-result-set-empty
  rt-result-set-clear!
  rt-volcano-plan-empty)

;; ============================================================================
;; Constants
;; ============================================================================

(define-const RT_SQLITE_OK                    : i32 0)
(define-const RT_SQLITE_ERROR                 : i32 1)
(define-const RT_SQLITE_INTERNAL              : i32 2)
(define-const RT_SQLITE_ABORT                 : i32 4)
(define-const RT_SQLITE_BUSY                  : i32 5)
(define-const RT_SQLITE_NOMEM                 : i32 7)
(define-const RT_SQLITE_READONLY              : i32 8)
(define-const RT_SQLITE_INTERRUPT             : i32 9)
(define-const RT_SQLITE_IOERR                 : i32 10)
(define-const RT_SQLITE_CORRUPT               : i32 11)
(define-const RT_SQLITE_NOTFOUND              : i32 12)
(define-const RT_SQLITE_FULL                  : i32 13)
(define-const RT_SQLITE_CANTOPEN              : i32 14)
(define-const RT_SQLITE_TOOBIG                : i32 18)
(define-const RT_SQLITE_CONSTRAINT            : i32 19)
(define-const RT_SQLITE_MISUSE                : i32 21)
(define-const RT_SQLITE_AUTH                  : i32 23)
(define-const RT_SQLITE_RANGE                 : i32 25)
(define-const RT_SQLITE_NOTADB                : i32 26)
(define-const RT_SQLITE_ROW                   : i32 100)
(define-const RT_SQLITE_DONE                  : i32 101)
(define-const RT_SQLITE_IOERR_READ            : i32 266)
(define-const RT_SQLITE_IOERR_WRITE           : i32 778)
(define-const RT_SQLITE_BUSY_SNAPSHOT         : i32 517)
(define-const RT_SQLITE_CONSTRAINT_CHECK      : i32 275)
(define-const RT_SQLITE_CONSTRAINT_COMMITHOOK : i32 531)
(define-const RT_SQLITE_CONSTRAINT_FOREIGNKEY : i32 787)
(define-const RT_SQLITE_CONSTRAINT_PRIMARYKEY : i32 1555)
(define-const RT_SQLITE_CONSTRAINT_TRIGGER    : i32 1811)
(define-const RT_SQLITE_CONSTRAINT_UNIQUE     : i32 2067)

(define-const RT_SQLITE_INTEGER               : i32 1)
(define-const RT_SQLITE_FLOAT                 : i32 2)
(define-const RT_SQLITE_TEXT                  : i32 3)
(define-const RT_SQLITE_BLOB                  : i32 4)
(define-const RT_SQLITE_NULL                  : i32 5)

(define-const RT_SQLITE_OPEN_READONLY         : i32 #x00000001)
(define-const RT_SQLITE_OPEN_READWRITE        : i32 #x00000002)
(define-const RT_SQLITE_OPEN_CREATE           : i32 #x00000004)
(define-const RT_SQLITE_OPEN_URI              : i32 #x00000040)
(define-const RT_SQLITE_OPEN_MEMORY           : i32 #x00000080)
(define-const RT_SQLITE_OPEN_SHAREDCACHE      : i32 #x00020000)
(define-const RT_SQLITE_OPEN_PRIVATECACHE     : i32 #x00040000)

(define-const RT_SQLITE_CHECKPOINT_PASSIVE    : i32 0)

(define-const RT_SQLITE_STMTSTATUS_FULLSCAN_STEP : i32 1)
(define-const RT_SQLITE_STMTSTATUS_SORT          : i32 2)
(define-const RT_SQLITE_STMTSTATUS_AUTOINDEX     : i32 3)
(define-const RT_SQLITE_STMTSTATUS_VM_STEP       : i32 4)
(define-const RT_SQLITE_STMTSTATUS_RUN           : i32 6)
(define-const RT_SQLITE_STMTSTATUS_MEMUSED       : i32 99)
(define-const RT_SQLITE_STMTSTATUS_STREAM_ROWS   : i32 100)
(define-const RT_SQLITE_STMTSTATUS_STREAM_PEAK   : i32 101)
(define-const RT_SQLITE_STMTSTATUS_ENGINE        : i32 102)

(define-const RT_SQLITE_LIMIT_LENGTH          : i32 0)
(define-const RT_SQLITE_DBCONFIG_MAINDBNAME   : i32 1000)
(define-const RT_SQLITE_DBCONFIG_LOOKASIDE    : i32 1001)
(define-const RT_SQLITE_DBCONFIG_ENABLE_FKEY  : i32 1002)
(define-const RT_SQLITE_DBCONFIG_ENABLE_TRIGGER : i32 1003)

(define-const RT_SQLITE_TXN_NONE              : i32 0)
(define-const RT_SQLITE_TXN_READ              : i32 1)
(define-const RT_SQLITE_TXN_WRITE             : i32 2)

(define-const RT_SQLITE_TRACE_STMT            : u32 #x01)
(define-const RT_SQLITE_TRACE_CLOSE           : u32 #x08)
(define-const RT_SQLITE_DENY                  : i32 1)

(define-const RT_SQLITE_FCNTL_LOCKSTATE       : i32 1)
(define-const RT_SQLITE_FCNTL_SIZE_HINT       : i32 5)
(define-const RT_SQLITE_FCNTL_CHUNK_SIZE      : i32 6)
(define-const RT_SQLITE_FCNTL_PERSIST_WAL     : i32 10)
(define-const RT_SQLITE_FCNTL_BUSYHANDLER     : i32 15)

(define-const RT_DB_OK                        : i32 0)
(define-const RT_DB_ERROR                     : i32 1)
(define-const RT_DB_NOMEM                     : i32 7)
(define-const RT_DB_READONLY                  : i32 8)
(define-const RT_DB_CORRUPT                   : i32 11)
(define-const RT_DB_MISUSE                    : i32 21)
(define-const RT_DB_ROW                       : i32 100)
(define-const RT_DB_DONE                      : i32 101)
(define-const RT_DB_YIELD                     : i32 102)
(define-const RT_DB_CONFLICT                  : i32 103)
(define-const RT_DB_WAIT_IO                   : i32 104)

(define-const RT_DB_READ_ONLY                 : i32 0)
(define-const RT_DB_READ_WRITE                : i32 1)
(define-const RT_DB_SYNC_STALE_DISABLED       : u64 #xffffffff)
(define-const RT_MVCC_MAX_LENGTH              : u64 100000000)

(define-const RT_ACTIVE_SNAP_STRIPES          : u64 16)
(define-const RT_MVCC_MAX_CUSTOM_COLLS        : u64 64)

(define-const RT_DBCFG_BIT_DQS_DDL            : u32 4)
(define-const RT_DBCFG_BIT_DQS_DML            : u32 8)
(define-const RT_DBCFG_BIT_TRUSTED_SCHEMA     : u32 16)
(define-const RT_DBCFG_BIT_ENABLE_LOAD_EXT    : u32 256)

(define-const RT_MVCC_MAX_VIEW_DEPTH          : u64 32)
(define-const RT_MVCC_RAISE_IGNORE            : i32 1001)

(define-const RT_SUBTYPE_NONE                 : u8 0)
(define-const RT_SUBTYPE_BOOL                 : u8 66)  ;; 'B'
(define-const RT_SUBTYPE_UUID                 : u8 85)  ;; 'U'
(define-const RT_SUBTYPE_JSON                 : u8 74)  ;; 'J'
(define-const RT_SUBTYPE_JSONB                : u8 98)  ;; 'b'
(define-const RT_SUBTYPE_ENUM                 : u8 69)  ;; 'E'
(define-const RT_SUBTYPE_ARRAY                : u8 65)  ;; 'A'

;; Current-row source tag on `RtStmt` (replaces raw borrowed `current-values` pointer)
(define-const RT_ROW_SRC_NONE                 : i32 0)
(define-const RT_ROW_SRC_RS                   : i32 1)
(define-const RT_ROW_SRC_LITERAL              : i32 2)
(define-const RT_ROW_SRC_POINT                : i32 3)
(define-const RT_ROW_SRC_VOLCANO              : i32 4)

;; Active transaction source selector on `RtExecEnv`:
;;   0 = none (wait-free reads), 1 = db.tx, 2 = E.auto-tx, 3 = db.temp-db.tx,
;;   4 + i = db.attached[i].tx, 100 + k = E.trig-txs[k].tx
(define-const RT_TX_SRC_NONE                  : i32 0)
(define-const RT_TX_SRC_MAIN                  : i32 1)
(define-const RT_TX_SRC_AUTO                  : i32 2)
(define-const RT_TX_SRC_TEMP                  : i32 3)
(define-const RT_TX_SRC_ATT_BASE              : i32 4)
(define-const RT_TX_SRC_TRIG_BASE             : i32 100)

;; Logical replication option flags (must match `include/mvcc_sqlite.h`)
(define-const RT_REPL_SLOT_INCLUDE_ALL_DDL    : u32 #x0007)
(define-const RT_REPL_READ_STRICT_SYNCED      : u32 #x0001)
(define-const RT_REPL_APPLY_SKIP_DDL          : u32 #x0001)
(define-const RT_REPL_APPLY_ALLOW_CASCADE     : u32 #x0002)

(define-fn (rt-sqlite-rc->db-rc [rc : i32]) -> i32 #:inline always
  (if (= rc RT_SQLITE_BUSY_SNAPSHOT) RT_DB_CONFLICT rc))

;; ============================================================================
;; Catalog & SharedDb Runtime Structures (100% Send, 0 Unsafe)
;; ============================================================================

;; Immutable once installed in a published `RtCatalogSnap`.
(define-struct RtTableMeta
  [table-id         : i32]
  [clustered-idx-id : i32]
  [owner            : SqlTable])

(define-union OptTableMeta
  (TmNone)
  (TmSome [val : (Shared RtTableMeta)]))

(define-struct RtCatalogSnap
  [id       : u64]
  [tables   : (Vec OptTableMeta)]
  [indexes  : SqlIndexes]
  [triggers : SqlDefinitions]
  [views    : SqlDefinitions]
  [enums    : SqlEnums])

(define-union OptCatalogSnap
  (CatNone)
  (CatSome [val : (Shared RtCatalogSnap)]))

(define-struct RtDdlState
  [current-cat : (Shared RtCatalogSnap)])

;; Per-request group-commit slot shared between submitter and leader.
;; On local storage the submitter blocks on `cv` until `done`, or until `lead`
;; makes it the next leader.
(define-struct RtCommitSlotInner
  [tx       : (OptionalBox TxState)]
  [status   : i32]
  [new-ver  : u64]
  [done     : bool]
  [lead     : bool])

;; On object storage the submitter waits on the barrier in `wait`, which is
;; `RT_COMMIT_DONE` once the commit is finished. It is not behind `mu`, because the
;; leader may hold `mu` while its fiber is parked on a page read.
(define-const RT_COMMIT_DONE : u64 #xffffffffffffffff)
(define-struct RtCommitSlot
  [mu   : (Mutex RtCommitSlotInner)]
  [cv   : Condvar]
  [wait : AtomicU64])

;; Whose turn it is to take the free lane on object storage: queued commits, or others
;; such as DDL. Without turns, whoever polls last would lose to every new commit. A turn
;; ends after a few milliseconds, because the waiter's thread may be busy or blocked.
(define-const RT_LANE_ANY     : i32 0)
(define-const RT_LANE_COMMITS : i32 1)
(define-const RT_LANE_OTHERS  : i32 2)
(define-const RT_LANE_TURN_MS : u64 3)

;; Group-commit FIFO queue and fiber-aware lane/flush waiter lists.
(define-struct RtCommitQueue
  [queue         : (Vec (Shared RtCommitSlot))]
  [leader-active : bool]
  [turn          : i32]
  [turn-end-ms   : u64]
  [lane-waiters  : (Vec u64)]
  [flush-active  : bool]
  [flush-waiters : (Vec u64)])

;; Background flusher/syncer/local-committer handles and head-change notification hooks.
(define-struct RtObjPolicy
  [flusher         : RtBgHandle]
  [syncer          : RtBgHandle]
  [local-committer : RtBgHandle]
  [commit-cb       : RtHeadNotifyHook]
  [sync-cb         : RtHeadNotifyHook])

;; 0-unsafe manual lock/unlock mutex for cross-effect commit-lane locking.
(define-struct RtManualLock
  [mu : (Mutex bool)]
  [cv : Condvar])

;; 128-byte cache-line padded per-stripe active snapshot counter.
(define-struct ActiveSnapStripe #:layout c
  [count   : AtomicU64]
  [padding : (Array u64 15)])

(define-struct RtSharedDb
  [id                    : u64]
  [active-snap-stripes   : (Array ActiveSnapStripe 16)]
  [publish-seq           : AtomicU64]
  [publishing-ddl        : AtomicU64]
  [canon-path            : CString]
  [registry-key          : CString]
  [unreg-refs            : AtomicU64]
  [ddl-state             : (Mutex RtDdlState)]
  [catalog-gen           : AtomicU64]
  [commit-q              : (Mutex RtCommitQueue)]
  [commit-active         : AtomicU64]
  [commit-exec-mu        : RtManualLock]
  [engine                : DbEngine]
  [is-cow                : bool]
  [is-object             : bool]
  [is-readonly           : bool]
  [user-version          : AtomicU64]
  [last-schema-epoch     : AtomicU64]
  [last-commit-seq       : AtomicU64]
  [cow-checkpoints       : AtomicU64]
  [cow-ckpt-written-base : AtomicU64]
  [obj-linger-ms         : AtomicU64]
  [obj-flush-ms          : AtomicU64]
  [obj-flush-max-commits : AtomicU64]
  [obj-dirty-commits     : AtomicU64]
  [obj-policy            : (Mutex RtObjPolicy)]
  [local-committer-ready : AtomicU64]
  [obj-sync-ms           : AtomicU64]
  [obj-max-stale-ms      : AtomicU64]
  [obj-last-sync-ms      : AtomicU64])

(define-union OptSharedDb
  (SdbNone)
  (SdbSome [val : (Shared RtSharedDb)]))

(define-struct RtDbRegEntry
  [sdb      : (Shared RtSharedDb)]
  [refcount : i64])

;; `opening` holds the keys that a connection is opening right now, without the
;; registry's mutex. `open-waiters` are completed each time one of them ends.
(define-struct RtDbRegistry
  [entries      : (Vec RtDbRegEntry)]
  [opening      : (Vec CString)]
  [open-waiters : (Vec u64)])

(define-struct RtDbEngine
  [sdb        : (Shared RtSharedDb)]
  [open-flags : i32])

;; ============================================================================
;; Connection (`sqlite3`) & Statement (`sqlite3_stmt`) Runtime Structures
;; ============================================================================

(define-struct RtAttachedDb
  [alias      : CString]
  [lower-alias : CString]
  [sdb        : (Shared RtSharedDb)]
  [tx         : (OptionalBox TxState)]
  [tx-stripe  : u8]
  [tx-cat     : OptCatalogSnap]
  [cached-cat : OptCatalogSnap]
  [cached-gen : u64]
  [is-temp    : bool])

(define-struct RtConn
  [self-handle          : u64]
  [sdb                  : OptSharedDb]
  [main-sdb             : OptSharedDb]
  [open-flags           : i32]
  [zombie-close         : bool]
  [mutex                : RtRecursiveMutex]
  [tx                   : (OptionalBox TxState)]
  [tx-stripe            : u8]
  [tx-cat               : OptCatalogSnap]
  [pinned-cat           : OptCatalogSnap]
  [cached-cat           : OptCatalogSnap]
  [cached-gen           : u64]
  [temp-db              : (OptionalBox RtAttachedDb)]
  [attached             : (Vec RtAttachedDb)]
  [stats                : SqlStats]
  [savepoints           : (OptionalBox SqlSavepoints)]
  [last-changes         : i64]
  [total-changes        : i64]
  [last-insert-rowid    : i64]
  [cursor-epoch         : u64]
  [foreign-keys-enabled : bool]
  [defer-foreign-keys   : bool]
  [has-deferred-fk      : bool]
  [triggers-enabled     : bool]
  [dbcfg-flags          : u32]
  [main-db-name         : CString]
  [errcode              : i32]
  [extended-errcode     : i32]
  [extended-rc-enabled  : bool]
  [error-offset         : i32]
  [errmsg               : Bytes]
  [interrupted          : AtomicU64]
  [busy-timeout-ms      : i32]
  [busy-hook            : RtBusyHook]
  [stmts                : (Vec u64)]
  [udfs                 : (SqlFunctions RtUdfDef)]
  [limits               : (Array i32 12)]
  [collations           : (Vec RtCollationEntry)]
  [coll-names           : SqlCollations]
  [trace-v1             : RtTraceV1Hook]
  [trace-v2             : RtTraceV2Hook]
  [progress-nops        : i32]
  [progress-hook        : RtProgressHook]
  [progress-counter     : i32]
  [auth-hook            : RtAuthHook]
  [update-hook          : RtUpdateHook]
  [commit-hook          : RtCommitHook]
  [rollback-hook        : RtRollbackHook]
  [wal-hook             : RtWalHook]
  [wal-autocheckpoint   : i32]
  [ast-arena            : (OptionalBox SqlAstArena)])

(define-struct RtResultSet
  [cols          : SqlResultColumns]
  [rows          : SqlResultRows]
  [borrowed-rows : bool])

(define-union OptSharedRs
  (RsNone)
  (RsSome [val : (Shared RtResultSet)]))

(define-fn (rt-result-set-empty) -> RtResultSet
  (RtResultSet (SqlResultColumns (vec-into-boxed-slice (vec-new #:types (SqlResultColumn))))
               (SqlResultRows (vec-new #:types (SqlResultRow)))
               #f))

(define-fn (rt-result-set-clear! [rs : (Mut RtResultSet)]) -> Unit
  (with-view #:mut ([c rs -> cols]) (sql-columns-drop! c))
  (with-view #:mut ([r rs -> rows]) (sql-results-drop! r))
  (set-field! rs borrowed-rows #f))

(define-struct RtVolcanoPlan
  [active             : bool]
  [owns-tx            : bool]
  [sdb                : OptSharedDb]
  [tx                 : (OptionalBox TxState)]
  [tx-id              : u64]
  [tx-stripe          : u8]
  [cat                : OptCatalogSnap]
  [stream             : (OptionalBox (SqlStream RtVal))]
  [cur-rowid          : i64]
  [cur-has-rowid      : bool]
  [has-cur-row        : bool]
  [bound-lo           : i32]
  [bound-hi           : i32]
  [cursor-epoch       : u64]
  [exhausted          : bool]
  [live-buffered-rows : u64])

(define-fn (rt-volcano-plan-empty) -> RtVolcanoPlan
  (RtVolcanoPlan #f #f (SdbNone) (box-empty #:types (TxState)) 0 0 (CatNone)
                 (box-empty #:types ((SqlStream RtVal)))
                 0 #f #f 0 0 0 #f 0))

(define-struct RtStmt
  [cur-vals-ptr        : (Ptr u8)]
  [cur-vals-len        : u64]
  [self-handle         : u64]
  [db-handle           : u64]
  [ast                 : (OptionalBox SqlStatement)]
  [prep-flags          : u32]
  [info                : SqlStatementInfo]
  [parameters          : (SqlParameters RtVal)]
  [stepping            : bool]
  [rs                  : RtResultSet]
  [literal-row         : (OptionalBox SqlLiterals)]
  [ungrouped-agg       : bool]
  [executed            : bool]
  [row-source          : i32]
  [last-step-rc        : i32]
  [cur-row             : u64]
  [column-cache        : (SqlColumnCache RtValue)]
  [held-row            : (OptionalBox SqlHeldRow)]
  [text-cache-dirty    : bool]
  [col-meta            : SqlStmtMeta]
  [col-meta-ready      : bool]
  [write-plan          : (OptionalBox SqlWritePlan)]
  [write-plan-cat      : OptCatalogSnap]
  [cached-pipe         : (OptionalBox SqlPipeline)]
  [point               : (OptionalBox (SqlPoint RtVal))]
  [point-cat           : OptCatalogSnap]
  [point-tid           : i32]
  [point-hit           : bool]
  [point-rowid         : i64]
  [volcano             : RtVolcanoPlan]
  [status-fullscan-step : i32]
  [status-sort         : i32]
  [status-autoindex    : i32]
  [status-vm-step      : i32]
  [status-run          : i32]
  [status-engine       : i32]
  [stream-peak-rows    : u64])

(define-struct RtDbConn
  [db-handle     : u64]
  [engine-handle : u64]
  [worker-ptr    : (Ptr u8)])

(define-struct RtRootPin
  [engine-handle : u64]
  [sdb           : (Shared RtSharedDb)]
  [tx            : (OptionalBox TxState)]
  [stripe        : u8]
  [cat           : (Shared RtCatalogSnap)])

;; ============================================================================
;; Execution Environment, Scopes, CTEs & UDF Context
;; ============================================================================

;; Secondary-index access-path plan (`index-slot` indexes into `cat.indexes`, `-1` if unused).
(define-struct RtIdxPlan
  [use-index        : bool]
  [empty-range      : bool]
  [all-conj-covered : bool]
  [is-covering      : bool]
  [eq-count         : i32]
  [has-range        : bool]
  [index-slot       : i32]
  [lo               : Bytes]
  [hi               : Bytes]
  [est-rows         : i64]
  [table-rows       : i64])

(define-fn (rt-idx-plan-empty) -> RtIdxPlan
  (RtIdxPlan #f #f #f #f 0 #f -1 (bytes-empty) (bytes-empty) 0 0))

;; One evaluation scope frame (stored in a small `Vec` stack instead of raw
;; linked-list pointers, so correlated subqueries walk `depth = 0, 1, ...` cleanly).
(define-struct RtEvalScopeFrame
  [cols      : SqlResultColumns]
  [row       : (Vec SqlResultCell)]
  [has-row   : bool]
  [rowid     : i64]
  [has-rowid : bool]
  [scope-id  : u64])

;; Precomputed aggregate or window expression results matched by `rt-ref-id(expr)`.
(define-struct RtAggBinding
  [expr-ids : (Vec u64)]
  [values   : SqlResultRow])

;; One lexical `WITH` CTE scope frame.
(define-struct RtCteFrame
  [scope : (SqlCteScope OptSharedRs)])

;; Releases the rows of a finished `WITH` scope, letting other statements run in
;; between if there are many. Rows that are still borrowed stay.
(define-fn (rt-cte-frame-drop! [fr : (Mut RtCteFrame)]) -> Unit
  (with-view #:mut ([es fr -> scope entries])
    (let-view #:mut ([(xs n) (boxed-slice-mut-view es)])
      (for-index ([i n])
        (let-view #:mut ([e (slice-at xs i)])
          (match (replace-field! e view (RsNone))
            [(RsSome sh)
             (var [own : (Shared RtResultSet) sh])
             (let-view #:mut ([(rs rn) (rt-shared-unique-view own)])
               (when (> rn 0)
                 (let-view #:mut ([r (slice-at rs 0)]) (rt-result-set-clear! r))))]
            [(RsNone) (void)]))))))

;; Autocommit cross-DB trigger sub-transaction slot.
(define-struct RtTrigTxSlot
  [sdb    : (Shared RtSharedDb)]
  [tx     : (OptionalBox TxState)]
  [stripe : u8])

;; View expansion recursion stack entry.
(define-struct RtViewStackEntry
  [sdb-id : u64]
  [name   : Bytes])

(define-struct RtExecEnv
  [db-handle          : u64]
  [sdb                : OptSharedDb]
  [cat                : OptCatalogSnap]
  [tx-source          : i32]
  [main-tx-source     : i32]
  [auto-tx            : (OptionalBox TxState)]
  [auto-tx-stripe     : u8]
  [params             : (Shared (Vec SqlResultCell))]
  [outer-scopes       : (Vec RtEvalScopeFrame)]
  [cte-stack          : (Vec RtCteFrame)]
  [agg-results        : (OptionalBox RtAggBinding)]
  [win-results        : (OptionalBox RtAggBinding)]
  [exec-id            : u64]
  [allow-hoist        : bool]
  [allow-scalar-index : bool]
  [index-row-lookup   : bool]
  [early-stop-limit   : i32]
  [exec-cache         : (OptionalBox (SqlExecCache u64))]
  [exists-cache       : (OptionalBox (SqlExecCache u64))]
  [stmt-cache-root-id : u64]
  [stmt-cache-seq     : u64]
  [err                : i32]
  [errmsg             : Bytes]
  [eval-depth         : i32]
  [trigger-depth      : i32]
  [trig-txs           : (Vec RtTrigTxSlot)]
  [view-stack         : (Vec RtViewStackEntry)]
  [view-schema        : CString]
  [raise-rollback     : bool]
  [single-db-bound    : bool]
  [udf-mask           : u64]
  [search-cache       : (OptionalBox SqlSearchCache)])

;; UDF execution context passed as `sqlite3_context*` to C scalar/aggregate callbacks.
(define-struct RtUserCtx
  [db-handle : u64]
  [user-data : (Ptr u8)]
  [state     : (OptionalBox (SqlUserState RtNativeAux))]
  [errcode   : i32]
  [errmsg    : Bytes])

;; ============================================================================
;; Logical Replication C-ABI Structs & Runtime Handles
;; ============================================================================

;; Must match `include/mvcc_sqlite.h` field-for-field!
(define-struct RtReplSlotOpts #:layout c
  [flags : u32])

(define-struct RtReplSlotInfo #:layout c
  [db-id         : (Array u8 16)]
  [snapshot-lsn  : u64]
  [confirmed-lsn : u64]
  [flags         : u32])

(define-struct RtReplReadOpts #:layout c
  [flags     : u32]
  [max-bytes : u64])

(define-struct RtReplApplyOpts #:layout c
  [flags     : u32]
  [origin-id : u64])

(define-struct RtReplSnap
  [sdb       : (Shared RtSharedDb)]
  [tx        : (OptionalBox TxState)]
  [tx-stripe : u8]
  [cat       : (Shared RtCatalogSnap)]
  [plan      : SqlReplSnapPlan])

(define-struct RtReplApplyCtx
  [engine-handle : u64]
  [sub-db-handle : u64]
  [sdb           : (Shared RtSharedDb)]
  [tx            : (OptionalBox TxState)]
  [cur-cat       : OptCatalogSnap]
  [tx-stripe     : u8]
  [tx-has-ddl    : bool])
