#lang bedrock

;; Scalable Lock-Free MVCC Database Engine with Serializable Snapshot Isolation (SSI),
;; Wait-Free Epoch-Protected `BEGIN`, O(1) Vec+HashMap Transaction Buffers, O(delta)
;; Savepoint Rollback, Incremental Per-Table / Per-Index CoW Overlays, First-Class MVCC
;; CoW `kbtree` Secondary Indexes, Group Commit, and Compacting Checkpointing.
;;
;; 100% safe `#lang bedrock` (zero unsafe blocks):
;;   - Wait-free `BEGIN` (`tx-begin`), `db-engine-snapshot-clone`, and zero-write epoch
;;     reads (`db-engine-get-span-fast`, `db-engine-scan-range-span-fast`,
;;     `db-engine-idx-scan-range-fast`, `db-engine-idx-first-in-range-fast`) via
;;     `(AtomicPtr (Shared DbRoot))` protected by `with-epoch` + `epoch-retire`.
;;   - O(1) append-only write-log (`Vec WriteEntry`) + position directory (`LogIndex`)
;;     with `prev-idx` back-links enabling O(1) point lookup, O(1) write-at-index, and
;;     O(delta) savepoint rollback (`tx-rollback-to!`).
;;   - O(1) read-key and read-range dedup (`Vec` + `LogIndex`) for both primary tables
;;     and secondary `kbtree` indexes.
;;   - Incremental per-table (`TableOverlay`) and per-index (`IdxOverlay`) CoW scan
;;     overlays that apply only writes since `applied-up-to`, avoiding O(N^2 log N)
;;     rebuilds across interleaved scan + DML statements.
;;   - First-class MVCC CoW `kbtree` secondary indexes stored directly in `DbRoot.indexes`
;;     (`IndexChunk`) with monotonic `index-epoch`, atomic commit alongside primary rows,
;;     wait-free epoch-scoped reads, and full SSI range conflict validation.
;;   - CoW page-store group commit (`CommitBatch`) coalescing non-conflicting transactions
;;     into one dirty-page flush and one dual-meta atomic flip.

(require bedrock/std/vec
         bedrock/std/hashmap
         bedrock/std/sync
         bedrock/std/bytes-sugar
         "../format/log-index.rkt"
         "../common/bytes.rkt"
         "storage-io.rkt"
         "btree.rkt"
         "../format/key-codec.rkt"
         "kbtree.rkt"
         "../format/format.rkt"
         "../format/cow-format.rkt"
         "page-cache.rkt"
         "../format/branch-format.rkt"
         "cow-pager.rkt"
         "../format/repl-format.rkt")

(provide Conflict
         MaxKeyRes
         SqliteFormat
         TableNotFound
         EmitValSpan
         EmitKvSpan
         ScanKvSpan
         KEmitValSpan
         KEmitKeySpan
         KEmitKvSpan
         KScanKeySpan
         KScanKvSpan
         COW_IDX_FLAG_CLUSTERED_PK
         COW_IDX_FLAG_WITHOUT_ROWID_SEC
         MAX_TABLES
         MAX_WRITE_SET
         MAX_READ_KEYS
         MAX_READ_RANGES
         OptCowPager NoCowPager SomeCowPager
         OptDbRoot NoDbRoot SomeDbRoot
         TxShmPin
         tx-shm-pin-empty
         tx-shm-pin-posix
         CowEngineStats
         TableSlot
         TableChunk
         OptTableChunk NoTableChunk SomeTableChunk
         IndexSlot
         IndexChunk
         OptIndexChunk NoIndexChunk SomeIndexChunk
         DbRoot
         TableOverlay
         IdxWriteEntry
         IdxReadRangeEntry
         IdxOverlay
         IdxSampleStats
         TruncEntry
         TruncMarks
         TxDdlOp
         TxReplDdl
         WriteEntry
         OptWriteEntry NoWriteEntry SomeWriteEntry
         ReadKeyEntry
         ReadRangeEntry
         TxState
         LocalBranchEntry
         LocalSnapshotEntry
         LocalBranchStore
         local-branch-store-empty
         DbEngine
         CommitBatch
         ;; DbRoot operations
         db-root-empty
         db-root-commit-seq
         db-root-table-count
         db-root-table-slot-bound
         db-root-sync-repl-schemas-for-epoch-bump!
         db-root-find-table
         db-root-table-active?
         db-root-table-epoch
         db-root-get-table-name
         db-root-get-schema
         db-root-create-table
         db-root-create-table-with-epoch
         db-root-create-table-at
         db-root-drop-table
         db-root-update-schema
         db-root-get-untracked
         db-root-get-span-untracked
         db-root-scan-range-span-untracked
         db-root-index-count
         db-root-index-slot-bound
         db-root-find-index
         db-root-index-active?
         db-root-index-epoch
         db-root-index-table-id
         db-root-get-index-name
         db-root-get-index-sql
         db-root-clone-index-tree
         ;; DbEngine operations & wait-free accessors
         db-engine-new
         db-engine-open-cow
         db-engine-open-cow-ex
         db-engine-open-object-handle
         db-engine-open-object-uri
         db-engine-is-cow?
         db-engine-is-object?
         db-engine-cow-read-only?
         db-engine-sync-cow!
         db-engine-sync-remote!
         db-engine-sync-remote-ex!
         db-engine-head-export
         db-engine-set-head-etag!
         db-engine-etag-matches?
         db-engine-apply-remote-head!
         db-engine-gc-objects!
         cow-obj-has-active-readers?
         db-engine-gc-objects-ex!
         ObjFlushStaged
         db-engine-cow-flushed-txid
         db-engine-cow-synced-txid
         db-engine-durable-lsn
         db-engine-repl-active?
         tx-set-repl-suppress!
         tx-set-repl-origin!
         tx-tag-last-write!
         tx-put-repl
         tx-delete-repl
         tx-stage-repl-ddl!
         tx-repl-get-skey
         db-engine-flush-object-stage!
         db-engine-flush-object-install!
         db-engine-flush-object-dirty!
         db-engine-cow-stats
         db-engine-cow-obj-stats
         db-engine-cow-evict-all!
         db-engine-checkpoint-cow!
         db-engine-set-cache-sets!
         db-engine-set-sync-mode!
         db-engine-get-sync-mode
         db-engine-vacuum!
         db-engine-schema-epoch
         db-root-from-cow-catalog
         cow-vec-opt
         table-chunk-flush-cow!
         index-chunk-flush-cow!
         db-root-clone-struct
         table-chunk-bump-epochs!
         index-chunk-bump-epochs!
         db-engine-publish-diverged-root!
         db-engine-local-branch-active?
         db-engine-switch-local-branch!
         db-engine-switch-object-snap!
         db-engine-object-install-diverged!
         db-engine-posix-publish-root!
         cow-vec-load-bnode
         db-root-compact-cow
         db-engine-object-install-published!
         cow-obj-append-active-segs!
         cow-obj-delete-segs!
         cow-obj-defer-segs!
         db-engine-alloc-rowid
         db-engine-get-next-rowid
         db-engine-sync-rowid!
         db-engine-create-table
         db-engine-create-table-at!
         db-engine-drop-table
         db-engine-find-table
         db-engine-table-count
         db-engine-table-slot-bound
         db-engine-get-table-name
         db-engine-get-table-schema
         db-engine-table-epoch
         db-engine-update-schema
         db-engine-get-untracked
         db-engine-get-span-fast
         db-engine-get-span-nonobj
         db-engine-scan-range-span-fast
         db-engine-scan-range-span-obj
         db-engine-table-count-fast
         db-engine-table-verify
         db-engine-idx-verify
         tx-snapshot-table-verify
         tx-snapshot-idx-verify
         db-engine-table-range-count-fast
         db-engine-table-nth-span-fast
         db-engine-table-scan-range-offset-span-fast
         db-engine-table-scan-range-offset-span-obj
         db-engine-table-scan-range-offset-desc-span-fast
         db-engine-table-scan-range-offset-desc-span-obj
         db-engine-idx-scan-rows-offset-span-obj
         db-engine-idx-scan-rows-offset-desc-span-obj
         db-engine-idx-scan-keys-offset-span-obj
         db-engine-idx-scan-blocks-obj
         db-engine-idx-scan-rows-span-nonobj
         db-engine-idx-scan-rows-span-obj
         db-engine-idx-get-span-nonobj
         db-engine-idx-scan-kv-span-nonobj
         db-engine-idx-scan-kv-span-obj
         db-engine-idx-scan-all-kv-span-obj
         db-engine-idx-scan-kv-offset-span-obj
         db-engine-idx-scan-kv-offset-desc-span-obj
         db-engine-idx-scan-all-kv-offset-span-obj
         db-engine-idx-scan-all-kv-offset-desc-span-obj
         db-engine-idx-scan-clustered-rows-span-nonobj
         db-engine-idx-scan-clustered-rows-span-obj
         db-engine-idx-scan-clustered-rows-offset-span-obj
         db-engine-idx-scan-clustered-rows-offset-desc-span-obj
         db-engine-table-range-edge-span-fast
         ;; Secondary index DDL & wait-free epoch reads
         db-engine-create-index
         db-engine-create-index-with-sql
         db-engine-drop-index
         db-engine-drop-table-indexes!
         db-engine-find-index
         db-engine-index-count
         db-engine-index-slot-bound
         db-engine-index-epoch
         db-engine-get-index-name
         db-engine-get-index-sql
         db-engine-get-index-table-id
         db-root-index-flags
         db-root-table-clustered-idx
         db-engine-index-flags
         db-engine-table-clustered-idx
         db-engine-table-clustered-idx-nonobj
         tx-table-clustered-idx
         tx-index-flags
         db-engine-index-clear!
         db-engine-idx-count-fast
         db-engine-idx-range-count-fast
         db-engine-idx-scan-range-fast
         db-engine-idx-scan-range-span-fast
         db-engine-idx-scan-rows-span-fast
         db-engine-idx-scan-rows-offset-span-fast
         db-engine-idx-scan-rows-offset-desc-span-fast
         db-engine-idx-scan-keys-offset-span-fast
         db-engine-idx-scan-blocks-fast
         db-engine-idx-range-edge-span-fast
         db-engine-idx-first-in-range-fast
         db-engine-idx-get-span-fast
         db-engine-idx-scan-kv-span-fast
         db-engine-idx-scan-all-kv-span-fast
         db-engine-idx-scan-kv-offset-span-fast
         db-engine-idx-scan-kv-offset-desc-span-fast
         db-engine-idx-scan-all-kv-offset-span-fast
         db-engine-idx-scan-all-kv-offset-desc-span-fast
         db-engine-idx-range-edge-kv-span-fast
         db-engine-idx-all-edge-kv-span-fast
         db-engine-idx-scan-clustered-rows-span-fast
         db-engine-idx-scan-clustered-rows-offset-span-fast
         db-engine-idx-scan-clustered-rows-offset-desc-span-fast
         db-engine-prefetch-idx-keys!
         kbtree-sample-stats
         kbtree-sample-stats-paged
         db-engine-idx-sample-stats
         db-engine-snapshot-clone
         db-engine-restore-root!
         db-engine-set-max-snapshot-lag!
         db-engine-get-max-snapshot-lag
         db-engine-total-commits
         db-engine-total-conflicts
         db-engine-total-group-commits
         db-engine-commit-seq
         db-engine-active-snapshots
         db-engine-inc-active-snapshots!
         db-engine-dec-active-snapshots!
         db-engine-reset-stats!
         ;; Transaction lifecycle, O(1) read/write buffers, rollback & SSI validation
         tx-begin
         tx-begin-from-snapshot
         tx-shm-pin-ok?
         tx-is-stale?
         tx-write-count
         tx-record-schema-read!
         tx-read-key-count
         tx-read-range-count
         tx-idx-write-count
         tx-idx-read-range-count
         tx-index-read-id!
         tx-trunc-count
         tx-get-trunc-table-id
         tx-table-count
         tx-table-count-est
         tx-table-range-count-est
         tx-idx-range-count-est
         tx-table-count-tracked
         tx-table-range-count
         tx-idx-count
         tx-idx-count-est
         tx-idx-count-tracked
         tx-idx-count-plan
         tx-idx-range-count
         tx-idx-get-span
         tx-idx-get-span-source
         tx-idx-has-key?
         tx-idx-scan-kv-span
         tx-idx-scan-kv-span-id
         tx-idx-scan-all-kv-span
         tx-idx-scan-kv-offset-span
         tx-idx-scan-kv-offset-desc-span
         tx-idx-scan-all-kv-offset-span
         tx-idx-scan-all-kv-offset-desc-span
         tx-idx-range-edge-kv-span
         tx-idx-all-edge-kv-span
         tx-idx-scan-clustered-rows-span
         tx-idx-scan-clustered-rows-offset-span
         tx-idx-scan-clustered-rows-offset-desc-span
         tx-prefetch-idx-keys!
         tx-table-scan-range-offset-span
         tx-table-scan-range-offset-desc-span
         tx-table-range-edge-span
         tx-table-max-key
         tx-idx-scan-rows-offset-span
         tx-idx-scan-rows-offset-desc-span
         tx-idx-scan-keys-offset-span
         tx-idx-scan-blocks
         tx-idx-range-edge-span
         tx-idx-sample-stats
         ;; Stateful MVCC Pull Cursors (Volcano O(1) amortized streaming)
         TxTableCursor
         TxIndexCursor
         tx-table-cursor-empty
         tx-table-cursor-open
         tx-table-cursor-reseek!
         tx-table-cursor-next-batch!
         tx-table-cursor-scan!
         tx-table-cursor-valid?
         tx-table-cursor-leaf-gen
         tx-table-cursor-clone-leaf
         tx-index-cursor-empty
         tx-index-cursor-open
         tx-index-cursor-open-all
         tx-index-cursor-open-dml
         tx-index-cursor-open-dml-all
         tx-index-cursor-next-rowids!
         tx-index-cursor-reseek!
         tx-index-cursor-reseek-id!
         tx-index-cursor-reseek-all!
         tx-index-cursor-leaf-gen
         tx-index-cursor-clone-leaf
         tx-index-cursor-next-keys!
         tx-index-cursor-next-rows!
         tx-index-cursor-next-kv!
         tx-index-cursor-next-clustered-rows!
         tx-index-cursor-scan-keys!
         tx-index-cursor-scan-rows!
         tx-index-cursor-scan-kv!
         tx-index-cursor-scan-clustered-rows!
         tx-index-cursor-valid?
         tx-table-fast-root
         tx-index-fast-root
         tx-is-cow?
         tx-is-object?
         tx-truncate-table!
         tx-clear-writes!
         tx-rollback-to!
         tx-rollback-to-with-trunc!
         tx-find-table
         tx-find-index
         tx-stage-create-table!
         tx-stage-drop-table!
         tx-stage-update-schema!
         tx-stage-create-index!
         tx-stage-create-index-flags!
         tx-stage-create-clustered-index!
         IndexBuild index-build-new index-build-add! tx-stage-built-index! tx-stage-built-index-flags!
         tx-stage-drop-index!
         tx-ddl-savepoint
         tx-ddl-rollback-to!
         tx-get-write-at
         tx-record-read-key!
         tx-record-read-range!
         tx-record-idx-read-all!
         tx-get
         tx-get-span
         tx-get-span-source
         tx-put
         tx-delete
         tx-scan-range
         tx-scan-range-span
         tx-scan-all
         tx-idx-put
         tx-idx-put-val
         tx-idx-put-val-repl!
         tx-idx-delete
         tx-idx-delete-repl!
         tx-idx-tag-last-write!
         tx-idx-tag-pk-move!
         tx-idx-scan-range
         tx-idx-scan-range-span
         tx-idx-scan-range-span-id
         tx-idx-scan-rows-span
         tx-idx-first-in-range
         tx-idx-prefetch-range!
         db-engine-idx-prefetch-range!
         tx-prefetch-rowids!
         db-engine-prefetch-rowids!
         tx-idx-unique-probe
         tx-table-count-plan
         tx-table-range-count-plan
         tx-idx-range-count-plan
         db-engine-commit
         db-engine-commit-cow
         db-engine-commit-object-deferred
         ;; Group commit
         db-batch-begin
         db-batch-begin-mem
         db-batch-begin-cow
         db-batch-begin-object-deferred
         db-batch-try-apply!
         db-batch-try-apply-status!
         db-batch-publish!
         db-batch-publish-mut!
         db-batch-publish-cow!
         db-batch-publish-cow-mut!
         db-batch-publish-cow-cas-mut!
         db-batch-publish-deferred-mut!)

;; ============================================================================
;; Effects & Constants
;; ============================================================================

(define-effect Conflict #:abort)
(define-effect TableNotFound #:abort)

;; Legacy compatibility constants (tables, indexes, writes, read keys, and read ranges
;; are all unbounded; MAX_TABLES = 64 kept for legacy callers).
(define-fn (MAX_TABLES)      -> u64 64)
(define-fn (MAX_WRITE_SET)   -> u64 0)
(define-fn (MAX_READ_KEYS)   -> u64 0)
(define-fn (MAX_READ_RANGES) -> u64 0)

;; ============================================================================
;; Data Structures
;; ============================================================================

(define-struct TableSlot #:layout c
  [active      : bool]
  [table-id    : u32]
  [table-epoch : u64]
  [name        : Bytes]
  [schema-blob : Bytes]
  [tree        : (Shared BNode)])

(define-union OptTableChunk
  (NoTableChunk)
  (SomeTableChunk [chunk : (Box TableChunk)]))

(define-struct TableChunk #:layout c
  [slots : (Array TableSlot 16)]
  [next  : OptTableChunk])

(define-struct IndexSlot #:layout c
  [active      : bool]
  [index-id    : u32]
  [index-epoch : u64]
  [table-id    : u32]
  [flags       : u8]
  [name        : Bytes]
  [sql         : Bytes]
  [tree        : (Shared KBNode)])

(define-union OptIndexChunk
  (NoIndexChunk)
  (SomeIndexChunk [chunk : (Box IndexChunk)]))

(define-struct IndexChunk #:layout c
  [slots : (Array IndexSlot 16)]
  [next  : OptIndexChunk])

(define-struct DbRoot #:layout c #:align 128
  [commit-seq  : u64]
  [next-rowid  : u64]
  [table-count : u32]
  [tables      : TableChunk]
  [index-count : u32]
  [indexes     : IndexChunk]
  ;; Disk pages displaced by committed deltas are still part of the base
  ;; catalog used on reopen. Retire them only on the next physical flush.
  [deferred    : (Vec u64)]
  ;; The history this root belongs to. A root derived from another one (commit,
  ;; DDL, vacuum, flush, reload) keeps its lineage. A root installed over one it
  ;; does not descend from (branch switch, reset, promote) gets a new lineage.
  ;; `ver > snap-ver` only means "changed since my snapshot" within one lineage,
  ;; so SSI validation requires equal lineages (`tx-snapshot-diverged?`).
  [lineage     : u64])

;; Primary write-log entry with `prev-idx` back-link (-1 if first write to (tid, key) in tx).
(define-struct WriteEntry #:layout c
  [active      : bool]
  [table-id    : u32]
  [table-epoch : u64]
  [is-delete   : bool]
  [key         : i64]
  [val         : Bytes]
  [prev-idx    : i64]
  ;; Logical replication metadata (0=internal/skip, 1=INSERT, 2=UPDATE, 3=DELETE).
  [repl-op     : u8]
  [repl-seq    : u64]
  [repl-skey   : u64]
  [old-pk      : Bytes])

(define-union OptWriteEntry
  (NoWriteEntry)
  (SomeWriteEntry [entry : WriteEntry]))

(define-struct TableOverlay #:layout c
  [applied-up-to : u64]
  [tree          : (Shared BNode)]
  ;; The table's dirty count (`dirty-tables`) when `tree` was brought up to date.
  [dirty-at      : u64]
  ;; Largest live key of the table as of write `mk-upto` (see `tx-table-max-key`).
  [mk-valid      : bool]
  [mk-has        : bool]
  [mk-key        : i64]
  [mk-upto       : u64])

;; Largest live key of a table: `has` is #f for an empty table.
(define-struct MaxKeyRes #:layout c
  [valid : bool]
  [has   : bool]
  [key   : i64]
  [upto  : u64])

;; Secondary index write-log, read-range, key, and incremental overlay records
(define-struct IdxWriteEntry #:layout c
  [active      : bool]
  [prefix-many : bool]
  [is-delete   : bool]
  [index-id    : u32]
  [index-epoch : u64]
  [key         : Bytes]
  [val         : Bytes]
  [rowid       : i64]
  [prev-idx    : i64])

(define-struct IdxReadRangeEntry #:layout c
  [index-id     : u32]
  [index-epoch  : u64]
  ;; The bounds are `TxState.idx-read-arena[lo-off .. lo-off+lo-len)` and
  ;; `[hi-off .. hi-off+hi-len)`; a point probe stores its key once. One arena
  ;; instead of two allocations per entry keeps large read sets cheap to record
  ;; and to free. When `unbounded-hi` is #t, the range covers `[lo, +inf)` (used
  ;; by full-table/index scans and `tx-truncate-table!`).
  [lo-off       : u64]
  [lo-len       : u64]
  [hi-off       : u64]
  [hi-len       : u64]
  [unbounded-hi : bool])

(define-struct IdxOverlay #:layout c
  [applied-up-to : u64]
  [tree          : (Shared KBNode)]
  ;; The index's dirty count (`dirty-indexes`) when `tree` was brought up to date.
  [dirty-at      : u64])

(define-struct TruncEntry #:layout c
  [table-id     : u32]
  [table-epoch  : u64]
  [at-data-mark : u64]
  [at-idx-mark  : u64]
  [repl-seq     : u64]
  [repl-skey    : u64])

(define-struct TruncMarks #:layout c
  [truncated : bool]
  [data-mark : u64]
  [idx-mark  : u64])

(define-struct IdxReplTag #:layout c
  [idx-write-pos : u64]
  [table-id      : u32]
  [repl-op       : u8]
  [repl-seq      : u64]
  [repl-skey     : u64]
  [old-pk        : Bytes])

;; Staged transactional DDL operation (100% owned & structurally `#:send`).
;; Applied privately to `TxState.snapshot` until atomic COMMIT.
(define-struct TxDdlOp #:layout c
  [kind     : u8]     ;; 1=CreateTable, 2=DropTable, 3=UpdateSchema, 4=CreateIndex, 5=DropIndex
  [slot-id  : u32]    ;; allocated tid (CreateTable/DropTable/UpdateSchema) or iid (CreateIndex/DropIndex)
  [table-id : u32]    ;; parent tid for CreateIndex (0 otherwise)
  [flags    : u8]     ;; COW_IDX_FLAG_CLUSTERED_PK for CreateIndex (0 otherwise)
  [name     : Bytes]  ;; table/index name
  [blob     : Bytes]  ;; schema-blob or index-sql
  ;; A newly built index belongs to the CREATE, just like its SQL. Savepoint
  ;; replay and commit both start from this immutable root, then apply DML.
  [initial  : KOptNode])

;; Staged structured DDL event for logical replication (100% owned & structurally `#:send`).
;; Rolled back cleanly with `tx-ddl-rollback-to!` using `at-ddl-len`.
(define-struct TxReplDdl #:layout c
  [seq            : u64]
  [at-ddl-len     : u64]
  [ddl-kind       : u8]
  [table-id       : u32]
  [old-table-id   : u32]
  [schema-key     : u64]
  [old-schema-key : u64]
  [schema-blob    : Bytes]
  [event-blob     : Bytes])

(define-struct ReadKeyEntry #:layout c
  [table-id    : u32]
  [table-epoch : u64]
  [key         : i64])

(define-struct ReadRangeEntry #:layout c
  [table-id    : u32]
  [table-epoch : u64]
  [lo          : i64]
  [hi          : i64])

;; Optional shared CoW pager union (exported for Bedrock/Racket callers).
(define-union OptCowPager
  (NoCowPager)
  (SomeCowPager [pager : (Shared CowPager)]))

;; Leaf RAII guard for `.shm` reader slot pinning (auto-unpins on normal exit & abort).
;; Declared AFTER `cow-pager` in `TxState` so reverse-order structural drop always unpins
;; the `.shm` slot while `CowPager` (and its mapped `.shm` handle) is still alive!
(define-struct TxShmPin #:layout c #:drop tx-shm-pin-drop
  [shm-handle : i64]
  [shm-slot   : i32]
  [obj-pin    : OptCowPager])

(define-fn (tx-shm-pin-drop [p : (Mut TxShmPin)]) -> Unit
  (let ([h (field p shm-handle)]
        [s (field p shm-slot)])
    (when (and (!= h 0) (>= s 0))
      (set-field! p shm-slot -1)
      (sqlite_shm_unpin_reader h s)))
  (let-view ([op (field p obj-pin)])
    (match op
      [(NoCowPager) (void)]
      [(SomeCowPager cp-sh)
       (let-view ([cp (shared-deref cp-sh)])
         (cow-pager-obj-unpin-reader! cp))]))
  (set-field! p obj-pin (NoCowPager)))

(define-fn (tx-shm-pin-empty) -> TxShmPin
  (TxShmPin 0 -1 (NoCowPager)))

(define-fn (tx-shm-pin-posix [shm : i64] [slot : i32]) -> TxShmPin
  (TxShmPin shm slot (NoCowPager)))

;; Stack-local RAII guard for per-thread sticky `.shm` fast pin & object-store reader pin on autocommit reads.
(define-struct FastShmPin #:layout c #:drop fast-shm-pin-drop
  [shm-handle : i64]
  [token      : i32]
  [obj-pin    : OptCowPager])

(define-fn (fast-shm-pin-drop [p : (Mut FastShmPin)]) -> Unit
  (let ([h (field p shm-handle)]
        [t (field p token)])
    (when (and (!= h 0) (>= t 0))
      (set-field! p token -1)
      (sqlite_shm_fast_unpin h t)))
  (let-view ([op (field p obj-pin)])
    (match op
      [(NoCowPager) (void)]
      [(SomeCowPager cp-sh)
       (let-view ([cp (shared-deref cp-sh)])
         (cow-pager-obj-unpin-reader! cp))]))
  (set-field! p obj-pin (NoCowPager)))

(define-fn (fast-shm-pin-ok? [p : (Ref FastShmPin)]) -> bool
  #:inline always
  (or (= (field p shm-handle) 0)
      (>= (field p token) 0)))

(define-fn (tx-shm-pin-ok? [tx : (Ref TxState)]) -> bool
  #:inline always
  (with-view ([p (field tx shm-pin)])
    (or (= (field p shm-handle) 0)
        (>= (field p shm-slot) 0))))

;; Stack-local RAII guard for SHM `vacuum_pid` publication during `db-engine-vacuum-cow!`.
(define-struct CowVacuumGuard #:layout c #:drop cow-vacuum-guard-drop
  [shm-handle : i64]
  [active     : bool])

(define-fn (cow-vacuum-guard-drop [g : (Mut CowVacuumGuard)]) -> Unit
  (when (and (field g active) (!= (field g shm-handle) 0))
    (set-field! g active #f)
    (sqlite_shm_end_vacuum (field g shm-handle))))

(define-fn (cow-vacuum-guard-release! [g : (Mut CowVacuumGuard)]) -> Unit
  (when (and (field g active) (!= (field g shm-handle) 0))
    (set-field! g active #f)
    (sqlite_shm_end_vacuum (field g shm-handle))))

;; Wait-free CoW pager & PageCache observability snapshot.
(define-struct CowEngineStats #:layout c
  [valid          : bool]
  [hits           : u64]
  [misses         : u64]
  [evictions      : u64]
  [resident       : u64]
  [capacity       : u64]
  [pages-written  : u64]
  [pages-recycled : u64]
  [fsyncs         : u64])

;; Optional shared root: the lazily cloned `TxState.ddl-base-snap`.
(define-union OptDbRoot
  (NoDbRoot)
  (SomeDbRoot [root : (Shared DbRoot)]))

(define-struct TxState #:layout c
  [tx-id                : u64]
  [snap-ver             : u64]
  [snapshot             : (Shared DbRoot)]
  [read-only            : bool]
  [dense-writes         : bool]
  [write-count          : u64]
  [writes               : (Vec WriteEntry)]
  [write-map            : LogIndex]
  [dirty-tables         : (HashMap u32 u64)]
  [table-overlays       : (HashMap u32 TableOverlay)]
  [read-key-count       : u64]
  [read-keys            : (Vec ReadKeyEntry)]
  [read-key-set         : LogIndex]
  [read-range-count     : u64]
  [read-ranges          : (Vec ReadRangeEntry)]
  [read-range-set       : LogIndex]
  [read-schema          : bool]
  [idx-write-count      : u64]
  [idx-writes           : (Vec IdxWriteEntry)]
  [idx-write-map        : LogIndex]
  [dirty-indexes        : (HashMap u32 u64)]
  [dirty-idx-puts       : (HashMap u32 u64)]
  [idx-overlays         : (HashMap u32 IdxOverlay)]
  ;; Candidate by prefix hash and the log position scanned up to for each index.
  [idx-put-prefixes     : LogIndex]
  [idx-prefix-tracked   : (HashMap u32 u64)]
  [idx-read-range-count : u64]
  [idx-read-ranges      : (Vec IdxReadRangeEntry)]
  [idx-read-range-set   : LogIndex]
  [idx-read-arena       : Bytes]
  [trunc-count          : u64]
  [truncated-tables     : (Vec TruncEntry)]
  [truncated-table-map  : (HashMap u32 TruncMarks)]
  [ddl-ops              : (Vec TxDdlOp)]
  ;; Set by the first staged DDL op; until then it equals `snapshot` (`tx-ensure-ddl-base!`).
  [ddl-base-snap        : OptDbRoot]
  ;; Logical replication staging (0 overhead when `eng.repl-active == 0`)
  [repl-seq             : u64]
  [repl-origin          : u64]
  [repl-suppress        : bool]
  [repl-next-skey       : u64]
  [repl-ddls            : (Vec TxReplDdl)]
  [repl-skey-map        : (HashMap u32 u64)]
  [idx-repl-tags        : (Vec IdxReplTag)]
  [cow-pager            : (Vec (Shared CowPager))]
  [shm-pin              : TxShmPin])

;; In-process local branch & snapshot store (powers `:memory:` and local POSIX/OPFS branching).
;; Held inside `(Mutex LocalBranchStore)` at the END of `DbEngine` so reverse-order structural
;; drop always unpins `shm-pin` BEFORE `cow-pager` closes `.shm`.
(define-struct LocalBranchEntry #:layout c
  [name           : Bytes]
  [root           : (Shared DbRoot)]
  [base-root      : (Shared DbRoot)]
  [parent-name    : Bytes]
  [parent-is-snap : u8]
  [fork-txid      : u64]
  [created-at-ms  : u64]
  [expires-at-ms  : u64])

(define-struct LocalSnapshotEntry #:layout c
  [name          : Bytes]
  [root          : (Shared DbRoot)]
  [source-branch : Bytes]
  [txid          : u64]
  [created-at-ms : u64])

(define-struct LocalBranchStore #:layout c
  [current-branch : Bytes]
  [main-root      : OptDbRoot]
  [shm-pin        : TxShmPin]
  [pinned-txid    : u64]
  [branches       : (Vec LocalBranchEntry)]
  [snapshots      : (Vec LocalSnapshotEntry)])

(define-fn (local-branch-store-empty) -> LocalBranchStore
  (LocalBranchStore (bytes-lit #"main")
                    (NoDbRoot)
                    (TxShmPin 0 -1 (NoCowPager))
                    0
                    (vec-new #:types (LocalBranchEntry))
                    (vec-new #:types (LocalSnapshotEntry))))

;; Automatic drop retires `root-ptr` via EBR and drops any attached `(Shared CowPager)`.
(define-struct DbEngine #:layout c #:align 128
  ;; Cache line 0 (read-mostly wait-free reader hot path)
  [root-ptr            : (AtomicPtr (Shared DbRoot))]
  [local-commit-seq    : AtomicU64]
  [max-snapshot-lag    : AtomicU64]
  [cow-pager           : (Vec (Shared CowPager))]
  [repl-active         : AtomicU64]
  [local-branch-active : AtomicU64]
  ;; Cache line 1 (per-tx monotonic id allocator)
  [next-tx-id          : AtomicU64 #:align 128]
  ;; Cache line 2 (rowid allocator)
  [rowid-seq           : AtomicU64 #:align 128]
  ;; Cache line 3 (read-mostly DDL schema epochs)
  [next-table-epoch    : AtomicU64 #:align 128]
  [next-index-epoch    : AtomicU64]
  [next-lineage        : AtomicU64]
  ;; Cache line 4 (commit/conflict stats)
  [total-commits       : AtomicU64 #:align 128]
  [total-conflicts     : AtomicU64]
  [total-group-commits : AtomicU64]
  ;; Cache line 5 (active snapshot counter & local branch/snapshot store)
  [active-snapshots    : AtomicU64 #:align 128]
  [local-branches      : (Mutex LocalBranchStore)])

(define-struct CommitBatch #:layout c
  [base-ver       : u64]
  [working-root   : (Shared DbRoot)]
  [applied-count  : u64]
  [dirty-count    : u64]
  [conflict-count : u64]
  [has-ddl        : bool]
  [delta          : CowDelta]
  [cow-pager      : (Vec (Shared CowPager))]
  [retired-pids   : (Vec u64)]
  [writer-lock    : CowWriterLockGuard]
  [base-etag      : Bytes])

(define-struct ObjFlushStaged #:layout c
  [status   : i32]   ;; 0=clean, 1=flushed, -1=DiskIO, -2=CasConflict
  [snap-ver : u64]
  [root     : (Shared DbRoot)])

;; Stateful MVCC Pull Cursors (rely on automatic structural drop — zero unsafe!)
(define-struct TxTableCursor #:layout c
  [cur       : BTreeCursor]
  [cow-pager : (Vec (Shared CowPager))]
  [is-cow    : bool])

(define-struct TxIndexCursor #:layout c
  [cur              : KBTreeCursor]
  [cow-pager        : (Vec (Shared CowPager))]
  [is-cow           : bool]
  [table-id         : u32]
  [fast-root        : OptNode]
  [index-id         : u32]
  [delete-only      : bool]
  [clustered-idx-id : u32]
  [fast-kroot       : KOptNode])

;; Internal lookup & error helpers
(define-union WriteLookup
  (WriteMiss)
  (WriteHitDeleted)
  (WriteHitPos [idx : u64]))

(define-union OptTableInfo
  (NoTableInfo)
  (SomeTableInfo [table-epoch : u64] [tree : (Shared BNode)]))

(define-union OptIndexInfo
  (NoIndexInfo)
  (SomeIndexInfo [index-epoch : u64] [tree : (Shared KBNode)]))

(define-struct IoErrFlag #:layout c
  [failed : bool])

(define-struct VacuumFlushRes #:layout c
  [cat-pid : u64]
  [end-pid : u64]
  [root    : (Shared DbRoot)])

(define-struct VacuumFlRes #:layout c
  [fl-pid  : u64]
  [end-pid : u64])

(define-struct ObjCommitBase #:layout c
  [ver         : u64]
  [flushed-ver : u64]
  [root        : (Shared DbRoot)]
  [etag        : Bytes])

(define-struct ObjCasResult #:layout c
  [hdr  : CowMetaHdr]
  [etag : Bytes])

(define-struct TreeAcc #:layout c
  [tree : (Shared BNode)])

(define-struct KTreeAcc #:layout c
  [tree : (Shared KBNode)])

(define-struct TrackedKey #:layout c
  [has : bool]
  [key : i64])

(define-struct TrackedRange #:layout c
  [has : bool]
  [lo  : i64]
  [hi  : i64])

(define-struct EmitCountAcc #:layout c
  [count : u64])

(define-struct IdxSampleStats #:layout c
  [valid           : bool]
  [total-rows      : u64]
  [est-ndv         : u64]
  [avg-fanout-x100 : u64]
  [max-sample-mult : u64])

(define-struct SampleKeyAcc #:layout c
  [found : bool]
  [key   : Bytes])

;; ============================================================================
;; Hash & Equality Helpers for O(1) HashMaps
;; ============================================================================

(define-fn (splitmix64 [x : u64]) -> u64
  #:inline always
  (let* ([x0 (+ x #x9E3779B97F4A7C15)]
         [x1 (* (bitxor x0 (shr x0 30)) #xBF58476D1CE4E5B9)]
         [x2 (* (bitxor x1 (shr x1 27)) #x94D049BB133111EB)])
    (bitxor x2 (shr x2 31))))

(define-fn (hash-u32 [k : (Ref u32)]) -> u64
  #:inline always
  (splitmix64 (zext u64 (deref k))))

(define-fn (eq-u32 [a : (Ref u32)] [b : (Ref u32)]) -> bool
  #:inline always
  (= (deref a) (deref b)))

(define-fn (hash-u64 [k : (Ref u64)]) -> u64
  #:inline always
  (splitmix64 (deref k)))

(define-fn (eq-u64 [a : (Ref u64)] [b : (Ref u64)]) -> bool
  #:inline always
  (= (deref a) (deref b)))

;; Wait-free atomic monotonic max sync via bounded CAS loop (never goes backwards!).
(define-fn (atomic-sync-max! [a : (Ref AtomicU64)] [min-val : u64]) -> Unit
  (loop ([spins : u64 0]) #:invariant (<= spins 64)
    (when (< spins 64)
      (let ([cur (atomic-load a)])
        (when (< cur min-val)
          (unless (atomic-cas! a cur min-val)
            (recur (+ spins 1))))))))

;; Helpers for optional shared `CowPager` stored as a 0-or-1-element `(Vec (Shared CowPager))`.
;; Zero heap allocations and zero atomic ops on `:memory:` (`len == 0`)!
(define-fn (cow-vec-empty) -> (Vec (Shared CowPager))
  (vec-new #:types ((Shared CowPager))))

(define-fn (cow-vec-some [cp : (Shared CowPager)]) -> (Vec (Shared CowPager))
  (let ([v (vec-with-cap #:types ((Shared CowPager)) 1)])
    (vec-push! v cp)
    v))

(define-fn (cow-vec-is-cow? [cv : (Ref (Vec (Shared CowPager)))]) -> bool
  (> (vec-len cv) 0))

(define-fn (cow-vec-opt [cv : (Ref (Vec (Shared CowPager)))]) -> OptCowPager
  (if (= (vec-len cv) 0)
      (NoCowPager)
      (vec-with-ref #:types ((Shared CowPager) OptCowPager) cv 0
        (lambda ([cp-sh : (Ref (Shared CowPager))])
          (SomeCowPager (shared-clone cp-sh)))
        (NoCowPager))))

(define-fn (cow-vec-clone [cv : (Ref (Vec (Shared CowPager)))]) -> (Vec (Shared CowPager))
  (match (cow-vec-opt cv)
    [(NoCowPager) (cow-vec-empty)]
    [(SomeCowPager cp-sh) (cow-vec-some cp-sh)]))

(define-fn (cow-vec-shm [cv : (Ref (Vec (Shared CowPager)))]) -> i64
  (if (= (vec-len cv) 0)
      0
      (vec-with-ref #:types ((Shared CowPager) i64) cv 0
        (lambda ([cp-sh : (Ref (Shared CowPager))])
          (let-view ([cp (shared-deref cp-sh)])
            (cow-pager-shm-handle cp)))
        0)))

(define-fn (cow-vec-is-object? [cv : (Ref (Vec (Shared CowPager)))]) -> bool
  (if (= (vec-len cv) 0)
      #f
      (vec-with-ref #:types ((Shared CowPager) bool) cv 0
        (lambda ([cp-sh : (Ref (Shared CowPager))])
          (let-view ([cp (shared-deref cp-sh)])
            (cow-pager-is-object? cp)))
        #f)))

(define-fn (cow-vec-read-only? [cv : (Ref (Vec (Shared CowPager)))]) -> bool
  (if (= (vec-len cv) 0)
      #f
      (vec-with-ref #:types ((Shared CowPager) bool) cv 0
        (lambda ([cp-sh : (Ref (Shared CowPager))])
          (let-view ([cp (shared-deref cp-sh)])
            (cow-pager-read-only? cp)))
        #f)))

(define-fn (cow-vec-prefetch-page! [cv : (Ref (Vec (Shared CowPager)))] [pid : u64]) -> Unit
  (when (> (vec-len cv) 0)
    (let ([_r (vec-with-ref #:types ((Shared CowPager) i32) cv 0
                (lambda ([cp-sh : (Ref (Shared CowPager))])
                  (let-view ([cp (shared-deref cp-sh)])
                    (cow-pager-prefetch-page! cp pid)
                    0))
                0)])
      (void))))

(define-fn (cow-vec-peek-bnode [cv : (Ref (Vec (Shared CowPager)))]
                               [pid : u64]
                               [txid : u64]) -> OptNode
  (if (= (vec-len cv) 0)
      (NoNode)
      (vec-with-ref #:types ((Shared CowPager) OptNode) cv 0
        (lambda ([cp-sh : (Ref (Shared CowPager))])
          (let-view ([cp (shared-deref cp-sh)])
            (cow-pager-peek-bnode cp pid txid)))
        (NoNode))))

(define-fn (cow-vec-peek-kbnode [cv : (Ref (Vec (Shared CowPager)))]
                                [pid : u64]
                                [txid : u64]) -> KOptNode
  (if (= (vec-len cv) 0)
      (KNoNode)
      (vec-with-ref #:types ((Shared CowPager) KOptNode) cv 0
        (lambda ([cp-sh : (Ref (Shared CowPager))])
          (let-view ([cp (shared-deref cp-sh)])
            (cow-pager-peek-kbnode cp pid txid)))
        (KNoNode))))

;; POSIX-only loaders (statically non-suspending so `with-epoch` fast paths keep zero-retain speed).
(define-fn (cow-pager-load-bnode-posix-safe [cp : (Ref CowPager)]
                                            [pid : u64]
                                            [txid : u64]) -> (Shared BNode)
  (handle
    (cow-pager-load-bnode-posix cp pid txid)
    [(PageDiskIO)
     (sqlite_io_set_page_err 2)
     (btree-empty)]
    [(Corrupt)
     (sqlite_io_set_page_err 1)
     (btree-empty)]))

(define-fn (cow-pager-load-kbnode-posix-safe [cp : (Ref CowPager)]
                                             [pid : u64]
                                             [txid : u64]) -> (Shared KBNode)
  (handle
    (cow-pager-load-kbnode-posix cp pid txid)
    [(PageDiskIO)
     (sqlite_io_set_page_err 2)
     (kbtree-empty)]
    [(Corrupt)
     (sqlite_io_set_page_err 1)
     (kbtree-empty)]))

(define-fn (cow-vec-load-bnode-posix [cv : (Ref (Vec (Shared CowPager)))]
                                     [pid : u64]
                                     [txid : u64]) -> (Shared BNode)
  (let ([res (vec-with-ref #:types ((Shared CowPager) OptNode) cv 0
               (lambda ([cp-sh : (Ref (Shared CowPager))])
                 (let-view ([cp (shared-deref cp-sh)])
                   (handle
                     (SomeNode (cow-pager-load-bnode-posix cp pid txid))
                     [(PageDiskIO)
                      (sqlite_io_set_page_err 2)
                      (NoNode)]
                     [(Corrupt)
                      (sqlite_io_set_page_err 1)
                      (NoNode)])))
               (NoNode))])
    (match res
      [(SomeNode n) n]
      [(NoNode)     (btree-empty)])))

(define-fn (cow-vec-load-kbnode-posix [cv : (Ref (Vec (Shared CowPager)))]
                                      [pid : u64]
                                      [txid : u64]) -> (Shared KBNode)
  (let ([res (vec-with-ref #:types ((Shared CowPager) KOptNode) cv 0
               (lambda ([cp-sh : (Ref (Shared CowPager))])
                 (let-view ([cp (shared-deref cp-sh)])
                   (handle
                     (KSomeNode (cow-pager-load-kbnode-posix cp pid txid))
                     [(PageDiskIO)
                      (sqlite_io_set_page_err 2)
                      (KNoNode)]
                     [(Corrupt)
                      (sqlite_io_set_page_err 1)
                      (KNoNode)])))
               (KNoNode))])
    (match res
      [(KSomeNode n) n]
      [(KNoNode)     (kbtree-empty)])))
(define-fn (cow-vec-load-bnode [cv : (Ref (Vec (Shared CowPager)))]
                               [pid : u64]
                               [txid : u64]) -> (Shared BNode)
  (let ([res (vec-with-ref #:types ((Shared CowPager) OptNode) cv 0
               (lambda ([cp-sh : (Ref (Shared CowPager))])
                 (let-view ([cp (shared-deref cp-sh)])
                   (handle
                     (SomeNode (cow-pager-load-bnode cp pid txid))
                     [(PageDiskIO)
                      (sqlite_io_set_page_err 2)
                      (NoNode)]
                     [(Corrupt)
                      (sqlite_io_set_page_err 1)
                      (NoNode)])))
               (NoNode))])
    (match res
      [(SomeNode n) n]
      [(NoNode)     (btree-empty)])))

(define-fn (cow-vec-load-kbnode [cv : (Ref (Vec (Shared CowPager)))]
                                [pid : u64]
                                [txid : u64]) -> (Shared KBNode)
  (let ([res (vec-with-ref #:types ((Shared CowPager) KOptNode) cv 0
               (lambda ([cp-sh : (Ref (Shared CowPager))])
                 (let-view ([cp (shared-deref cp-sh)])
                   (handle
                     (KSomeNode (cow-pager-load-kbnode cp pid txid))
                     [(PageDiskIO)
                      (sqlite_io_set_page_err 2)
                      (KNoNode)]
                     [(Corrupt)
                      (sqlite_io_set_page_err 1)
                      (KNoNode)])))
               (KNoNode))])
    (match res
      [(KSomeNode n) n]
      [(KNoNode)     (kbtree-empty)])))

(define-fn (hash-tx-key [tid : u32] [key : i64]) -> u64
  #:inline always
  (splitmix64 (bitxor (* (zext u64 tid) #x9E3779B97F4A7C15) (zext u64 key))))

(define-fn (hash-idx-key [iid : u32] [key : (Ref Bytes)]) -> u64
  #:inline always
  (splitmix64 (bitxor (* (zext u64 iid) #x9E3779B97F4A7C15) (bytes-hash64 key))))

(define-fn (hash-idx-key-span [iid : u32] [kbuf : (Ref Bytes)] [koff : u64] [klen : u64]) -> u64
  #:inline always
  (splitmix64 (bitxor (* (zext u64 iid) #x9E3779B97F4A7C15) (bytes-hash64-sub kbuf koff klen))))

(define-fn (write-matches? [ws : (Ref (Vec WriteEntry))] [pos : u64]
                            [tid : u32] [key : i64]) -> bool
  #:inline always
  (vec-with-ref ws pos
    (lambda ([e : (Ref WriteEntry)])
      (and (= (field e table-id) tid) (= (field e key) key)))
    #f))

(define-fn (idx-write-matches? [ws : (Ref (Vec IdxWriteEntry))] [pos : u64]
                                [iid : u32] [key : (Ref Bytes)]) -> bool
  #:inline always
  (vec-with-ref ws pos
    (lambda ([e : (Ref IdxWriteEntry)])
      (and (= (field e index-id) iid)
           (let-view ([k (field e key)]) (bytes-eq k key))))
    #f))

(define-fn (idx-write-matches-span? [ws : (Ref (Vec IdxWriteEntry))] [pos : u64]
                                    [iid : u32] [kbuf : (Ref Bytes)] [koff : u64] [klen : u64]) -> bool
  #:inline always
  (vec-with-ref ws pos
    (lambda ([e : (Ref IdxWriteEntry)])
      (and (= (field e index-id) iid)
           (let-view ([k (field e key)])
             (and (= (bytes-len k) klen)
                  (or (= klen 0) (= (bytes-cmp-sub-vs-bytes kbuf koff klen k 0) 0))))))
    #f))

;; Hash of (index, key without its trailing 8-byte rowid), the form every index key the C API
;; writes has. A key too short for that hashes to a per-index marker that turns
;; `tx-idx-unique-probe` off for the index.
(define-fn (idx-put-prefix-hash-len [index-id : u32] [key : (Ref Bytes)] [plen : u64]) -> u64
  (let ([hi (splitmix64 (+ (zext u64 index-id) #x51ED27))])
    (if (> plen (bytes-len key))
        (idx-short-key-marker index-id)
        (splitmix64 (bitxor hi (* (bytes-hash64-prefix key plen)
                                  #x9E3779B97F4A7C15))))))

(define-fn (idx-put-prefix-hash [index-id : u32] [key : (Ref Bytes)]) -> u64
  (let ([hi (splitmix64 (+ (zext u64 index-id) #x51ED27))])
    (if (< (bytes-len key) 8)
        (idx-short-key-marker index-id)
        (splitmix64 (bitxor hi (* (bytes-hash64-prefix key (- (bytes-len key) 8))
                                  #x9E3779B97F4A7C15))))))

(define-fn (idx-short-key-marker [index-id : u32]) -> u64
  (splitmix64 (bitxor (zext u64 index-id) #xA5A5F00DD00DA5A5)))

;; Hash `idx-put-prefix-hash` gives the keys `prefix` || rowid.
(define-fn (idx-prefix-hash [index-id : u32] [prefix : (Ref Bytes)]) -> u64
  (let ([hi (splitmix64 (+ (zext u64 index-id) #x51ED27))])
    (splitmix64 (bitxor hi (* (bytes-hash64 prefix) #x9E3779B97F4A7C15)))))

;; Dirty-table / dirty-index reference-count helpers
(define-fn (dirty-count-inc! [m : (Mut (HashMap u32 u64))] [id : u32]) -> Unit
  (let ([found (hashmap-with-mut m id
                 (lambda ([k : (Ref u32)]) (hash-u32 k))
                 (lambda ([a : (Ref u32)] [b : (Ref u32)]) (eq-u32 a b))
                 (lambda ([v : (Mut u64)])
                   (mut-set! v (+ (deref v) 1))
                   #t)
                 #f)])
    (unless found
      (let ([one : u64 1])
        (let ([_ins (hashmap-insert! m id one
                      (lambda ([k : (Ref u32)]) (hash-u32 k))
                      (lambda ([a : (Ref u32)] [b : (Ref u32)]) (eq-u32 a b)))])
          (void))))))

(define-fn (dirty-count-dec! [m : (Mut (HashMap u32 u64))] [id : u32]) -> Unit
  (let ([_found (hashmap-with-mut m id
                  (lambda ([k : (Ref u32)]) (hash-u32 k))
                  (lambda ([a : (Ref u32)] [b : (Ref u32)]) (eq-u32 a b))
                  (lambda ([v : (Mut u64)])
                    (let ([cur (deref v)])
                      (when (> cur 0)
                        (mut-set! v (- cur 1))))
                    #t)
                  #f)])
    (void)))

(define-fn (dirty-count-get [m : (Ref (HashMap u32 u64))] [id : u32]) -> u64
  (let ([z0 : u64 0])
    (hashmap-with-ref m id
      (lambda ([k : (Ref u32)]) (hash-u32 k))
      (lambda ([a : (Ref u32)] [b : (Ref u32)]) (eq-u32 a b))
      (lambda ([v : (Ref u64)]) (deref v))
      z0)))

;; ============================================================================
;; Clamping & Chunk Constructors (TableChunk & IndexChunk)
;; ============================================================================

(define-fn (clamp16 [n : u64]) -> u64
  #:ensures (<= result 16)
  (if (> n 16) 16 n))

(define-fn (empty-table-slot [e : (Ref (Shared BNode))]) -> TableSlot
  (TableSlot #f 0 0 (bytes-empty) (bytes-empty) (shared-clone e)))

(define-fn (empty-table-slots-16) -> (Array TableSlot 16)
  (let ([e (btree-empty)])
    (array-make
      (empty-table-slot e) (empty-table-slot e) (empty-table-slot e) (empty-table-slot e)
      (empty-table-slot e) (empty-table-slot e) (empty-table-slot e) (empty-table-slot e)
      (empty-table-slot e) (empty-table-slot e) (empty-table-slot e) (empty-table-slot e)
      (empty-table-slot e) (empty-table-slot e) (empty-table-slot e) (empty-table-slot e))))

(define-fn (table-chunk-empty) -> TableChunk
  (TableChunk (empty-table-slots-16) (NoTableChunk)))

(define-fn (empty-index-slot [e : (Ref (Shared KBNode))]) -> IndexSlot
  (IndexSlot #f 0 0 0 (trunc u8 0) (bytes-empty) (bytes-empty) (shared-clone e)))

(define-fn (empty-index-slots-16) -> (Array IndexSlot 16)
  (let ([e (kbtree-empty)])
    (array-make
      (empty-index-slot e) (empty-index-slot e) (empty-index-slot e) (empty-index-slot e)
      (empty-index-slot e) (empty-index-slot e) (empty-index-slot e) (empty-index-slot e)
      (empty-index-slot e) (empty-index-slot e) (empty-index-slot e) (empty-index-slot e)
      (empty-index-slot e) (empty-index-slot e) (empty-index-slot e) (empty-index-slot e))))

(define-fn (index-chunk-empty) -> IndexChunk
  (IndexChunk (empty-index-slots-16) (NoIndexChunk)))

;; ============================================================================
;; Unbounded TableChunk Helpers
;; ============================================================================

(define-fn (table-slot-clone [s : (Ref TableSlot)]) -> TableSlot
  (with-view ([nm (field s name)]
              [sc (field s schema-blob)]
              [tr (field s tree)])
    (TableSlot (field s active)
               (field s table-id)
               (field s table-epoch)
               (bytes-clone nm)
               (bytes-clone sc)
               (shared-clone tr))))

(define-fn (table-chunk-clone [src : (Ref TableChunk)]) -> TableChunk
  (let ([next-cloned
         (let-view ([nx (field src next)])
           (match nx
             [(NoTableChunk) (NoTableChunk)]
             [(SomeTableChunk b)
              (let-view ([nch (box-deref b)])
                (SomeTableChunk (box-new (table-chunk-clone nch))))]))])
    (let ([dst (TableChunk (empty-table-slots-16) next-cloned)])
      (with-view ([src-sl src -> (field slots) array-slice])
        (let-view #:mut ([dst-arr (field dst slots)])
          (loop ([i : u64 0]) #:invariant (<= i 16)
            (when (< i 16)
              (with-view ([s (slice-at src-sl i)])
                (when (field s active)
                  (array-set! dst-arr i (table-slot-clone s))))
              (recur (+ i 1))))))
      dst)))

(define-fn (table-chunk-find-by-name [ch : (Ref TableChunk)]
                                     [name : (Ref Bytes)]
                                     [base-id : u64]) -> i32
  (let ([local
         (with-view ([ts ch -> (field slots) array-slice])
           (loop ([i : u64 0]) #:invariant (<= i 16)
             (if (< i 16)
                 (let ([matched
                        (with-view ([slot (slice-at ts i)]
                                    [sn   slot -> (field name)])
                          (and (field slot active) (bytes-eq sn name)))])
                   (if matched
                       (trunc i32 (+ base-id i))
                       (recur (+ i 1))))
                 -1)))])
    (if (>= local 0)
        local
        (let-view ([nx (field ch next)])
          (match nx
            [(NoTableChunk) -1]
            [(SomeTableChunk b)
             (let-view ([nch (box-deref b)])
               (table-chunk-find-by-name nch name (+ base-id 16)))])))))

(define-fn (table-chunk-find-free [ch : (Ref TableChunk)] [base-id : u64]) -> u64
  (let ([local
         (with-view ([ts ch -> (field slots) array-slice])
           (loop ([i : u64 0]) #:invariant (<= i 16)
             (if (< i 16)
                 (let ([act (let-view ([slot (slice-at ts i)]) (field slot active))])
                   (if (not act)
                       i
                       (recur (+ i 1))))
                 16)))])
    (if (< local 16)
        (+ base-id local)
        (let-view ([nx (field ch next)])
          (match nx
            [(NoTableChunk) (+ base-id 16)]
            [(SomeTableChunk b)
             (let-view ([nch (box-deref b)])
               (table-chunk-find-free nch (+ base-id 16)))])))))

(define-fn (table-chunk-active? [ch : (Ref TableChunk)] [rel-idx : u64]) -> bool
  (if (< rel-idx 16)
      (with-view ([slot ch -> (field slots) array-slice (slice-at rel-idx)])
        (field slot active))
      (let-view ([nx (field ch next)])
        (match nx
          [(NoTableChunk) #f]
          [(SomeTableChunk b)
           (let-view ([nch (box-deref b)])
             (table-chunk-active? nch (- rel-idx 16)))]))))

(define-fn (table-chunk-epoch [ch : (Ref TableChunk)] [rel-idx : u64]) -> u64
  (if (< rel-idx 16)
      (with-view ([slot ch -> (field slots) array-slice (slice-at rel-idx)])
        (if (field slot active)
            (field slot table-epoch)
            0))
      (let-view ([nx (field ch next)])
        (match nx
          [(NoTableChunk) 0]
          [(SomeTableChunk b)
           (let-view ([nch (box-deref b)])
             (table-chunk-epoch nch (- rel-idx 16)))]))))

(define-fn (table-chunk-get-name [ch : (Ref TableChunk)] [rel-idx : u64]) -> OptBytes
  (if (< rel-idx 16)
      (with-view ([slot ch -> (field slots) array-slice (slice-at rel-idx)]
                  [nm   slot -> (field name)])
        (if (field slot active)
            (SomeBytes (bytes-clone nm))
            (NoBytes)))
      (let-view ([nx (field ch next)])
        (match nx
          [(NoTableChunk) (NoBytes)]
          [(SomeTableChunk b)
           (let-view ([nch (box-deref b)])
             (table-chunk-get-name nch (- rel-idx 16)))]))))

(define-fn (table-chunk-get-schema [ch : (Ref TableChunk)] [rel-idx : u64]) -> OptBytes
  (if (< rel-idx 16)
      (with-view ([slot ch -> (field slots) array-slice (slice-at rel-idx)]
                  [sc   slot -> (field schema-blob)])
        (if (field slot active)
            (SomeBytes (bytes-clone sc))
            (NoBytes)))
      (let-view ([nx (field ch next)])
        (match nx
          [(NoTableChunk) (NoBytes)]
          [(SomeTableChunk b)
           (let-view ([nch (box-deref b)])
             (table-chunk-get-schema nch (- rel-idx 16)))]))))

(define-fn (table-chunk-slot-bound [ch : (Ref TableChunk)] [base-id : u64]) -> u64
  (let ([local-max
         (with-view ([ts ch -> (field slots) array-slice])
           (loop ([i : u64 0] [best : u64 0]) #:invariant (<= i 16)
             (if (< i 16)
                 (let ([act (with-view ([slot (slice-at ts i)]) (field slot active))])
                   (recur (+ i 1) (if act (+ (+ base-id i) 1) best)))
                 best)))])
    (let ([rest-max : u64
           (let-view ([nx (field ch next)])
             (match nx
               [(NoTableChunk) 0]
               [(SomeTableChunk b)
                (let-view ([nch (box-deref b)])
                  (table-chunk-slot-bound nch (+ base-id 16)))]))])
      (if (> rest-max local-max) rest-max local-max))))

(define-fn (table-chunk-lookup-info [ch : (Ref TableChunk)] [rel-idx : u64]) -> OptTableInfo
  (if (< rel-idx 16)
      (with-view ([slot ch -> (field slots) array-slice (slice-at rel-idx)]
                  [tr   slot -> (field tree)])
        (if (field slot active)
            (SomeTableInfo (field slot table-epoch) (shared-clone tr))
            (NoTableInfo)))
      (let-view ([nx (field ch next)])
        (match nx
          [(NoTableChunk) (NoTableInfo)]
          [(SomeTableChunk b)
           (let-view ([nch (box-deref b)])
             (table-chunk-lookup-info nch (- rel-idx 16)))]))))

(define-fn (table-chunk-get-untracked [ch : (Ref TableChunk)] [rel-idx : u64] [key : i64]) -> OptBytes
  (if (< rel-idx 16)
      (with-view ([slot ch -> (field slots) array-slice (slice-at rel-idx)]
                  [tr   slot -> (field tree)])
        (if (field slot active)
            (btree-get-untracked tr key)
            (NoBytes)))
      (let-view ([nx (field ch next)])
        (match nx
          [(NoTableChunk) (NoBytes)]
          [(SomeTableChunk b)
           (let-view ([nch (box-deref b)])
             (table-chunk-get-untracked nch (- rel-idx 16) key))]))))

;; Zero-copy, zero-shared-clone point lookup on a TableChunk (untracked).
(define-fn (table-chunk-get-span-untracked [ch : (Ref TableChunk)]
                                           [rel-idx : u64]
                                           [key : i64]) -> bool
  #:effects (EmitValSpan TableNotFound)
  (if (< rel-idx 16)
      (with-view ([slot ch -> (field slots) array-slice (slice-at rel-idx)]
                  [tr   slot -> (field tree)])
        (if (field slot active)
            (btree-get-span-untracked tr key)
            (perform TableNotFound)))
      (let-view ([nx (field ch next)])
        (match nx
          [(NoTableChunk) (perform TableNotFound)]
          [(SomeTableChunk b)
           (let-view ([nch (box-deref b)])
             (table-chunk-get-span-untracked nch (- rel-idx 16) key))]))))

;; Zero-copy, zero-shared-clone point lookup on a TableChunk (SSI-tracked).
(define-fn (table-chunk-get-span [ch : (Ref TableChunk)]
                                 [rel-idx : u64]
                                 [key : i64]) -> bool
  #:effects (Track EmitValSpan TableNotFound)
  (if (< rel-idx 16)
      (with-view ([slot ch -> (field slots) array-slice (slice-at rel-idx)]
                  [tr   slot -> (field tree)])
        (if (field slot active)
            (btree-get-span tr key)
            (perform TableNotFound)))
      (let-view ([nx (field ch next)])
        (match nx
          [(NoTableChunk) (perform TableNotFound)]
          [(SomeTableChunk b)
           (let-view ([nch (box-deref b)])
             (table-chunk-get-span nch (- rel-idx 16) key))]))))

;; Zero-copy, zero-shared-clone range scan on a TableChunk (untracked).
(define-fn (table-chunk-scan-range-span-untracked [ch : (Ref TableChunk)]
                                                  [rel-idx : u64]
                                                  [lo : i64]
                                                  [hi : i64]) -> Unit
  #:effects (EmitKvSpan TableNotFound)
  (if (< rel-idx 16)
      (with-view ([slot ch -> (field slots) array-slice (slice-at rel-idx)]
                  [tr   slot -> (field tree)])
        (if (field slot active)
            (btree-scan-range-span-untracked tr lo hi)
            (perform TableNotFound)))
      (let-view ([nx (field ch next)])
        (match nx
          [(NoTableChunk) (perform TableNotFound)]
          [(SomeTableChunk b)
           (let-view ([nch (box-deref b)])
             (table-chunk-scan-range-span-untracked nch (- rel-idx 16) lo hi))]))))

;; Zero-copy, zero-shared-clone range scan on a TableChunk (SSI-tracked).
(define-fn (table-chunk-scan-range-span [ch : (Ref TableChunk)]
                                        [rel-idx : u64]
                                        [lo : i64]
                                        [hi : i64]) -> Unit
  #:effects (TrackRange EmitKvSpan TableNotFound)
  (if (< rel-idx 16)
      (with-view ([slot ch -> (field slots) array-slice (slice-at rel-idx)]
                  [tr   slot -> (field tree)])
        (if (field slot active)
            (btree-scan-range-span tr lo hi)
            (perform TableNotFound)))
      (let-view ([nx (field ch next)])
        (match nx
          [(NoTableChunk) (perform TableNotFound)]
          [(SomeTableChunk b)
           (let-view ([nch (box-deref b)])
             (table-chunk-scan-range-span nch (- rel-idx 16) lo hi))]))))

(define-fn (table-chunk-set-slot! [ch : (Mut TableChunk)] [rel-idx : u64] [slot : TableSlot]) -> Unit
  (if (< rel-idx 16)
      (let-view #:mut ([ta (field ch slots)])
        (array-set! ta rel-idx slot))
      (let ([has-next
             (let-view ([nx (field ch next)])
               (match nx
                 [(NoTableChunk) #f]
                 [(SomeTableChunk _) #t]))])
        (unless has-next
          (set-field! ch next (SomeTableChunk (box-new (table-chunk-empty)))))
        (let-view #:mut ([nx (field ch next)])
          (match nx
            [(NoTableChunk) (let ([_drop slot]) (void))]
            [(SomeTableChunk b)
             (let-view #:mut ([nch (box-deref b)])
               (table-chunk-set-slot! nch (- rel-idx 16) slot))])))))

;; A table write depends on the table definition and all indexes it must
;; maintain. In particular, a writer predating CREATE INDEX cannot have
;; recorded any reads or writes against that new index. Advance the existing
;; table epoch on publication so ordinary SSI validation catches it, without
;; invalidating writers on unrelated tables. Private DDL replay passes zero.
(define-fn (table-chunk-set-epoch! [ch : (Mut TableChunk)] [idx : u64] [epoch : u64]) -> Unit
  (if (< idx 16)
      (with-view #:mut ([slot ch -> (field slots) array-slice (slice-at idx)])
        (when (field slot active) (set-field! slot table-epoch epoch)))
      (let-view #:mut ([nx (field ch next)])
        (match nx
          [(NoTableChunk) (void)]
          [(SomeTableChunk b)
           (let-view #:mut ([nch (box-deref b)])
             (table-chunk-set-epoch! nch (- idx 16) epoch))]))))

(define-fn (db-root-set-table-epoch! [dst : (Mut DbRoot)] [tid : u32] [epoch : u64]) -> Unit
  (when (> epoch 0)
    (let-view #:mut ([tc (field dst tables)])
      (table-chunk-set-epoch! tc (zext u64 tid) epoch))))

(define-fn (db-root-retag-index-table! [eng : (Ref DbEngine)] [dst : (Mut DbRoot)] [idx : u64]) -> Unit
  (let ([tid (let-view ([ic (field dst indexes)]) (index-chunk-table-id ic idx))])
    (when (>= tid 0)
      (db-root-set-table-epoch! dst (trunc u32 tid) (atomic-fetch-add! (field eng next-table-epoch) 1)))))

(define-fn (table-chunk-update-schema! [ch : (Mut TableChunk)]
                                       [rel-idx : u64]
                                       [schema-blob : (Ref Bytes)]) -> bool
  (if (< rel-idx 16)
      (with-view #:mut ([slot ch -> (field slots) array-slice (slice-at rel-idx)])
        (if (field slot active)
            (begin
              (set-field! slot schema-blob (bytes-clone schema-blob))
              #t)
            #f))
      (let-view #:mut ([nx (field ch next)])
        (match nx
          [(NoTableChunk) #f]
          [(SomeTableChunk b)
           (let-view #:mut ([nch (box-deref b)])
             (table-chunk-update-schema! nch (- rel-idx 16) schema-blob))]))))

(define-fn (table-chunk-apply-write! [ch : (Mut TableChunk)]
                                     [rel-idx : u64]
                                     [is-del : bool]
                                     [key : i64]
                                     [val : (Ref Bytes)]
                                     [ver : u64]) -> Unit
  (if (< rel-idx 16)
      (with-view #:mut ([slot ch -> (field slots) array-slice (slice-at rel-idx)])
        (when (field slot active)
          (let ([next-tree
                 (let-view ([old-tr (field slot tree)])
                   (if is-del
                       (btree-delete old-tr key ver)
                       (btree-put old-tr key (bytes-clone val) ver)))])
            (set-field! slot tree next-tree))))
      (let-view #:mut ([nx (field ch next)])
        (match nx
          [(NoTableChunk) (void)]
          [(SomeTableChunk b)
           (let-view #:mut ([nch (box-deref b)])
             (table-chunk-apply-write! nch (- rel-idx 16) is-del key val ver))]))))

(define-fn (table-chunk-is-tree-empty? [ch : (Ref TableChunk)] [rel-idx : u64]) -> bool
  (if (< rel-idx 16)
      (with-view ([slot ch -> (field slots) array-slice (slice-at rel-idx)]
                  [tr   slot -> (field tree)])
        (and (field slot active) (btree-is-empty? tr)))
      (let-view ([nx (field ch next)])
        (match nx
          [(NoTableChunk) #f]
          [(SomeTableChunk b)
           (let-view ([nch (box-deref b)])
             (table-chunk-is-tree-empty? nch (- rel-idx 16)))]))))

;; Rows in slot `rel-idx`'s tree (0 when inactive).
(define-fn (table-chunk-tree-count [ch : (Ref TableChunk)] [rel-idx : u64]) -> u64
  (if (< rel-idx 16)
      (with-view ([slot ch -> (field slots) array-slice (slice-at rel-idx)]
                  [tr   slot -> (field tree)])
        (if (field slot active) (btree-count tr) 0))
      (let-view ([nx (field ch next)])
        (match nx
          [(NoTableChunk) 0]
          [(SomeTableChunk b)
           (let-view ([nch (box-deref b)])
             (table-chunk-tree-count nch (- rel-idx 16)))]))))

;; Replaces slot `rel-idx`'s tree by `btree-merge-rebuild-paged` with the sorted writes `ws`
;; (values in `warena`), retiring every page of the old tree.
(define-fn (table-chunk-rebuild-slot! [ch : (Mut TableChunk)] [rel-idx : u64]
                                      [warena : (Ref Bytes)] [ws : (Ref (Vec BPackedItem))]
                                      [est : u64] [ver : u64]) -> Unit
  #:effects (LoadBNode RetireBPage)
  (if (< rel-idx 16)
      (with-view #:mut ([slot ch -> (field slots) array-slice (slice-at rel-idx)])
        (when (field slot active)
          (let ([next-tree
                 (let-view ([old-tr (field slot tree)])
                   (let ([nt (btree-merge-rebuild-paged old-tr warena ws est ver)])
                     (btree-retire-all! old-tr)
                     nt))])
            (set-field! slot tree next-tree))))
      (let-view #:mut ([nx (field ch next)])
        (match nx
          [(NoTableChunk) (void)]
          [(SomeTableChunk b)
           (let-view #:mut ([nch (box-deref b)])
             (table-chunk-rebuild-slot! nch (- rel-idx 16) warena ws est ver))]))))

;; Structure check of table slot `rel-idx`'s tree (`btree-verify-invariants-paged`).
(define-fn (table-chunk-verify-paged [ch : (Ref TableChunk)] [rel-idx : u64]) -> bool
  #:effects (TableNotFound LoadBNode)
  (if (< rel-idx 16)
      (with-view ([slot ch -> (field slots) array-slice (slice-at rel-idx)]
                  [tr   slot -> (field tree)])
        (if (field slot active)
            (btree-verify-invariants-paged tr)
            (perform TableNotFound)))
      (let-view ([nx (field ch next)])
        (match nx
          [(NoTableChunk) (perform TableNotFound)]
          [(SomeTableChunk b)
           (let-view ([nch (box-deref b)])
             (table-chunk-verify-paged nch (- rel-idx 16)))]))))

(define-fn (table-chunk-row-count [ch : (Ref TableChunk)] [rel-idx : u64]) -> u64
  #:effects (TableNotFound)
  (if (< rel-idx 16)
      (with-view ([slot ch -> (field slots) array-slice (slice-at rel-idx)]
                  [tr   slot -> (field tree)])
        (if (field slot active)
            (btree-count tr)
            (perform TableNotFound)))
      (let-view ([nx (field ch next)])
        (match nx
          [(NoTableChunk) (perform TableNotFound)]
          [(SomeTableChunk b)
           (let-view ([nch (box-deref b)])
             (table-chunk-row-count nch (- rel-idx 16)))]))))

(define-fn (table-chunk-range-count [ch : (Ref TableChunk)] [rel-idx : u64]
                                    [lo : i64] [hi : i64]) -> u64
  #:effects (TableNotFound)
  (if (< rel-idx 16)
      (with-view ([slot ch -> (field slots) array-slice (slice-at rel-idx)]
                  [tr   slot -> (field tree)])
        (if (field slot active)
            (btree-count-range tr lo hi)
            (perform TableNotFound)))
      (let-view ([nx (field ch next)])
        (match nx
          [(NoTableChunk) (perform TableNotFound)]
          [(SomeTableChunk b)
           (let-view ([nch (box-deref b)])
             (table-chunk-range-count nch (- rel-idx 16) lo hi))]))))

(define-fn (table-chunk-nth-span [ch : (Ref TableChunk)] [rel-idx : u64] [k : u64]) -> bool
  #:effects (TableNotFound EmitKvSpan)
  (if (< rel-idx 16)
      (with-view ([slot ch -> (field slots) array-slice (slice-at rel-idx)]
                  [tr   slot -> (field tree)])
        (if (field slot active)
            (btree-nth-span tr k)
            (perform TableNotFound)))
      (let-view ([nx (field ch next)])
        (match nx
          [(NoTableChunk) (perform TableNotFound)]
          [(SomeTableChunk b)
           (let-view ([nch (box-deref b)])
             (table-chunk-nth-span nch (- rel-idx 16) k))]))))

(define-fn (table-chunk-scan-range-offset-span-untracked [ch : (Ref TableChunk)]
                                                         [rel-idx : u64]
                                                         [lo : i64]
                                                         [hi : i64]
                                                         [offset : u64]
                                                         [limit : u64]) -> u64
  #:effects (TableNotFound EmitKvSpan)
  (if (< rel-idx 16)
      (with-view ([slot ch -> (field slots) array-slice (slice-at rel-idx)]
                  [tr   slot -> (field tree)])
        (if (field slot active)
            (btree-scan-range-offset-span-untracked tr lo hi offset limit)
            (perform TableNotFound)))
      (let-view ([nx (field ch next)])
        (match nx
          [(NoTableChunk) (perform TableNotFound)]
          [(SomeTableChunk b)
           (let-view ([nch (box-deref b)])
             (table-chunk-scan-range-offset-span-untracked nch (- rel-idx 16) lo hi offset limit))]))))

(define-fn (table-chunk-scan-range-offset-desc-span-untracked [ch : (Ref TableChunk)]
                                                              [rel-idx : u64]
                                                              [lo : i64]
                                                              [hi : i64]
                                                              [offset : u64]
                                                              [limit : u64]) -> u64
  #:effects (TableNotFound EmitKvSpan)
  (if (< rel-idx 16)
      (with-view ([slot ch -> (field slots) array-slice (slice-at rel-idx)]
                  [tr   slot -> (field tree)])
        (if (field slot active)
            (btree-scan-range-offset-desc-span-untracked tr lo hi offset limit)
            (perform TableNotFound)))
      (let-view ([nx (field ch next)])
        (match nx
          [(NoTableChunk) (perform TableNotFound)]
          [(SomeTableChunk b)
           (let-view ([nch (box-deref b)])
             (table-chunk-scan-range-offset-desc-span-untracked nch (- rel-idx 16) lo hi offset limit))]))))

(define-fn (table-chunk-range-edge-span-untracked [ch : (Ref TableChunk)]
                                                  [rel-idx : u64]
                                                  [lo : i64]
                                                  [hi : i64]
                                                  [want-last : bool]) -> bool
  #:effects (TableNotFound EmitKvSpan)
  (if (< rel-idx 16)
      (with-view ([slot ch -> (field slots) array-slice (slice-at rel-idx)]
                  [tr   slot -> (field tree)])
        (if (field slot active)
            (btree-range-edge-span-untracked tr lo hi want-last)
            (perform TableNotFound)))
      (let-view ([nx (field ch next)])
        (match nx
          [(NoTableChunk) (perform TableNotFound)]
          [(SomeTableChunk b)
           (let-view ([nch (box-deref b)])
             (table-chunk-range-edge-span-untracked nch (- rel-idx 16) lo hi want-last))]))))

(define-fn (table-chunk-set-tree! [ch : (Mut TableChunk)] [rel-idx : u64]
                                  [tree : (Shared BNode)]) -> Unit
  (if (< rel-idx 16)
      (with-view #:mut ([slot ch -> (field slots) array-slice (slice-at rel-idx)])
        (when (field slot active)
          (set-field! slot tree tree)))
      (let-view #:mut ([nx (field ch next)])
        (match nx
          [(NoTableChunk) (let ([_drop tree]) (void))]
          [(SomeTableChunk b)
           (let-view #:mut ([nch (box-deref b)])
             (table-chunk-set-tree! nch (- rel-idx 16) tree))]))))

(define-fn (table-chunk-truncate-slot! [ch : (Mut TableChunk)] [rel-idx : u64] [ver : u64]) -> Unit
  (if (< rel-idx 16)
      (with-view #:mut ([slot ch -> (field slots) array-slice (slice-at rel-idx)])
        (when (field slot active)
          (set-field! slot tree (btree-empty-with-ver ver))))
      (let-view #:mut ([nx (field ch next)])
        (match nx
          [(NoTableChunk) (void)]
          [(SomeTableChunk b)
           (let-view #:mut ([nch (box-deref b)])
             (table-chunk-truncate-slot! nch (- rel-idx 16) ver))]))))

;; Paged variants of TableChunk operations (`LoadBNode` / `RetireBPage` / `StoreBPage`).
(define-fn (table-chunk-get-untracked-paged [ch : (Ref TableChunk)] [rel-idx : u64] [key : i64]) -> OptBytes
  #:effects (LoadBNode)
  (if (< rel-idx 16)
      (with-view ([slot ch -> (field slots) array-slice (slice-at rel-idx)]
                  [tr   slot -> (field tree)])
        (if (field slot active)
            (btree-get-untracked-paged tr key)
            (NoBytes)))
      (let-view ([nx (field ch next)])
        (match nx
          [(NoTableChunk) (NoBytes)]
          [(SomeTableChunk b)
           (let-view ([nch (box-deref b)])
             (table-chunk-get-untracked-paged nch (- rel-idx 16) key))]))))

(define-fn (table-chunk-get-span-untracked-paged [ch : (Ref TableChunk)]
                                                 [rel-idx : u64]
                                                 [key : i64]) -> bool
  #:effects (EmitValSpan TableNotFound LoadBNode)
  (if (< rel-idx 16)
      (with-view ([slot ch -> (field slots) array-slice (slice-at rel-idx)]
                  [tr   slot -> (field tree)])
        (if (field slot active)
            (btree-get-span-untracked-paged tr key)
            (perform TableNotFound)))
      (let-view ([nx (field ch next)])
        (match nx
          [(NoTableChunk) (perform TableNotFound)]
          [(SomeTableChunk b)
           (let-view ([nch (box-deref b)])
             (table-chunk-get-span-untracked-paged nch (- rel-idx 16) key))]))))

(define-fn (table-chunk-get-span-untracked-cow-fast [ch : (Ref TableChunk)]
                                                    [nc : (Ref (NodeCache BNode))]
                                                    [rel-idx : u64]
                                                    [key : i64]) -> bool
  #:effects (EmitValSpan TableNotFound LoadBNode)
  (if (< rel-idx 16)
      (with-view ([slot ch -> (field slots) array-slice (slice-at rel-idx)]
                  [tr   slot -> (field tree)])
        (if (field slot active)
            (btree-get-span-untracked-cow-fast tr nc key)
            (perform TableNotFound)))
      (let-view ([nx (field ch next)])
        (match nx
          [(NoTableChunk) (perform TableNotFound)]
          [(SomeTableChunk b)
           (let-view ([nch (box-deref b)])
             (table-chunk-get-span-untracked-cow-fast nch nc (- rel-idx 16) key))]))))

(define-fn (table-chunk-get-span-paged [ch : (Ref TableChunk)]
                                       [rel-idx : u64]
                                       [key : i64]) -> bool
  #:effects (Track EmitValSpan TableNotFound LoadBNode)
  (if (< rel-idx 16)
      (with-view ([slot ch -> (field slots) array-slice (slice-at rel-idx)]
                  [tr   slot -> (field tree)])
        (if (field slot active)
            (btree-get-span-paged tr key)
            (perform TableNotFound)))
      (let-view ([nx (field ch next)])
        (match nx
          [(NoTableChunk) (perform TableNotFound)]
          [(SomeTableChunk b)
           (let-view ([nch (box-deref b)])
             (table-chunk-get-span-paged nch (- rel-idx 16) key))]))))

(define-fn (table-chunk-scan-range-span-untracked-paged [ch : (Ref TableChunk)]
                                                        [rel-idx : u64]
                                                        [lo : i64]
                                                        [hi : i64]) -> Unit
  #:effects (EmitKvSpan TableNotFound LoadBNode)
  (if (< rel-idx 16)
      (with-view ([slot ch -> (field slots) array-slice (slice-at rel-idx)]
                  [tr   slot -> (field tree)])
        (if (field slot active)
            (btree-scan-range-span-untracked-paged tr lo hi)
            (perform TableNotFound)))
      (let-view ([nx (field ch next)])
        (match nx
          [(NoTableChunk) (perform TableNotFound)]
          [(SomeTableChunk b)
           (let-view ([nch (box-deref b)])
             (table-chunk-scan-range-span-untracked-paged nch (- rel-idx 16) lo hi))]))))

(define-fn (table-chunk-scan-range-span-untracked-cow-fast [ch : (Ref TableChunk)]
                                                           [nc : (Ref (NodeCache BNode))]
                                                           [rel-idx : u64]
                                                           [lo : i64]
                                                           [hi : i64]) -> Unit
  #:effects (EmitKvSpan TableNotFound LoadBNode)
  (if (< rel-idx 16)
      (with-view ([slot ch -> (field slots) array-slice (slice-at rel-idx)]
                  [tr   slot -> (field tree)])
        (if (field slot active)
            (btree-scan-range-span-untracked-cow-fast tr nc lo hi)
            (perform TableNotFound)))
      (let-view ([nx (field ch next)])
        (match nx
          [(NoTableChunk) (perform TableNotFound)]
          [(SomeTableChunk b)
           (let-view ([nch (box-deref b)])
             (table-chunk-scan-range-span-untracked-cow-fast nch nc (- rel-idx 16) lo hi))]))))

(define-fn (table-chunk-scan-range-span-untracked-prefetch-paged [ch : (Ref TableChunk)]
                                                                 [rel-idx : u64]
                                                                 [lo : i64]
                                                                 [hi : i64]) -> Unit
  #:effects (EmitKvSpan TableNotFound LoadBNode PrefetchBPage)
  (if (< rel-idx 16)
      (with-view ([slot ch -> (field slots) array-slice (slice-at rel-idx)]
                  [tr   slot -> (field tree)])
        (if (field slot active)
            (btree-scan-range-span-untracked-prefetch-paged tr lo hi)
            (perform TableNotFound)))
      (let-view ([nx (field ch next)])
        (match nx
          [(NoTableChunk) (perform TableNotFound)]
          [(SomeTableChunk b)
           (let-view ([nch (box-deref b)])
             (table-chunk-scan-range-span-untracked-prefetch-paged nch (- rel-idx 16) lo hi))]))))

(define-fn (table-chunk-prefetch-key-cached [ch : (Ref TableChunk)]
                                            [rel-idx : u64]
                                            [key : i64]) -> Unit
  #:effects (PeekBNode PrefetchBPage)
  (if (< rel-idx 16)
      (with-view ([slot ch -> (field slots) array-slice (slice-at rel-idx)]
                  [tr   slot -> (field tree)])
        (when (field slot active)
          (btree-prefetch-key-cached tr key)))
      (let-view ([nx (field ch next)])
        (match nx
          [(NoTableChunk) (void)]
          [(SomeTableChunk b)
           (let-view ([nch (box-deref b)])
             (table-chunk-prefetch-key-cached nch (- rel-idx 16) key))]))))

(define-fn (table-chunk-scan-range-span-paged [ch : (Ref TableChunk)]
                                              [rel-idx : u64]
                                              [lo : i64]
                                              [hi : i64]) -> Unit
  #:effects (TrackRange EmitKvSpan TableNotFound LoadBNode)
  (if (< rel-idx 16)
      (with-view ([slot ch -> (field slots) array-slice (slice-at rel-idx)]
                  [tr   slot -> (field tree)])
        (if (field slot active)
            (btree-scan-range-span-paged tr lo hi)
            (perform TableNotFound)))
      (let-view ([nx (field ch next)])
        (match nx
          [(NoTableChunk) (perform TableNotFound)]
          [(SomeTableChunk b)
           (let-view ([nch (box-deref b)])
             (table-chunk-scan-range-span-paged nch (- rel-idx 16) lo hi))]))))

(define-fn (table-chunk-range-count-paged [ch : (Ref TableChunk)] [rel-idx : u64]
                                          [lo : i64] [hi : i64]) -> u64
  #:effects (TableNotFound LoadBNode)
  (if (< rel-idx 16)
      (with-view ([slot ch -> (field slots) array-slice (slice-at rel-idx)]
                  [tr   slot -> (field tree)])
        (if (field slot active)
            (btree-count-range-paged tr lo hi)
            (perform TableNotFound)))
      (let-view ([nx (field ch next)])
        (match nx
          [(NoTableChunk) (perform TableNotFound)]
          [(SomeTableChunk b)
           (let-view ([nch (box-deref b)])
             (table-chunk-range-count-paged nch (- rel-idx 16) lo hi))]))))

(define-fn (table-chunk-nth-span-paged [ch : (Ref TableChunk)] [rel-idx : u64] [k : u64]) -> bool
  #:effects (TableNotFound EmitKvSpan LoadBNode)
  (if (< rel-idx 16)
      (with-view ([slot ch -> (field slots) array-slice (slice-at rel-idx)]
                  [tr   slot -> (field tree)])
        (if (field slot active)
            (btree-nth-span-paged tr k)
            (perform TableNotFound)))
      (let-view ([nx (field ch next)])
        (match nx
          [(NoTableChunk) (perform TableNotFound)]
          [(SomeTableChunk b)
           (let-view ([nch (box-deref b)])
             (table-chunk-nth-span-paged nch (- rel-idx 16) k))]))))

(define-fn (table-chunk-scan-range-offset-span-untracked-paged [ch : (Ref TableChunk)]
                                                               [rel-idx : u64]
                                                               [lo : i64]
                                                               [hi : i64]
                                                               [offset : u64]
                                                               [limit : u64]) -> u64
  #:effects (TableNotFound EmitKvSpan LoadBNode)
  (if (< rel-idx 16)
      (with-view ([slot ch -> (field slots) array-slice (slice-at rel-idx)]
                  [tr   slot -> (field tree)])
        (if (field slot active)
            (btree-scan-range-offset-span-untracked-paged tr lo hi offset limit)
            (perform TableNotFound)))
      (let-view ([nx (field ch next)])
        (match nx
          [(NoTableChunk) (perform TableNotFound)]
          [(SomeTableChunk b)
           (let-view ([nch (box-deref b)])
             (table-chunk-scan-range-offset-span-untracked-paged nch (- rel-idx 16) lo hi offset limit))]))))

(define-fn (table-chunk-scan-range-offset-desc-span-untracked-paged [ch : (Ref TableChunk)]
                                                                    [rel-idx : u64]
                                                                    [lo : i64]
                                                                    [hi : i64]
                                                                    [offset : u64]
                                                                    [limit : u64]) -> u64
  #:effects (TableNotFound EmitKvSpan LoadBNode)
  (if (< rel-idx 16)
      (with-view ([slot ch -> (field slots) array-slice (slice-at rel-idx)]
                  [tr   slot -> (field tree)])
        (if (field slot active)
            (btree-scan-range-offset-desc-span-untracked-paged tr lo hi offset limit)
            (perform TableNotFound)))
      (let-view ([nx (field ch next)])
        (match nx
          [(NoTableChunk) (perform TableNotFound)]
          [(SomeTableChunk b)
           (let-view ([nch (box-deref b)])
             (table-chunk-scan-range-offset-desc-span-untracked-paged nch (- rel-idx 16) lo hi offset limit))]))))

(define-fn (table-chunk-range-edge-span-untracked-paged [ch : (Ref TableChunk)]
                                                        [rel-idx : u64]
                                                        [lo : i64]
                                                        [hi : i64]
                                                        [want-last : bool]) -> bool
  #:effects (TableNotFound EmitKvSpan LoadBNode)
  (if (< rel-idx 16)
      (with-view ([slot ch -> (field slots) array-slice (slice-at rel-idx)]
                  [tr   slot -> (field tree)])
        (if (field slot active)
            (btree-range-edge-span-untracked-paged tr lo hi want-last)
            (perform TableNotFound)))
      (let-view ([nx (field ch next)])
        (match nx
          [(NoTableChunk) (perform TableNotFound)]
          [(SomeTableChunk b)
           (let-view ([nch (box-deref b)])
             (table-chunk-range-edge-span-untracked-paged nch (- rel-idx 16) lo hi want-last))]))))

(define-fn (table-chunk-apply-write-paged! [ch : (Mut TableChunk)]
                                           [rel-idx : u64]
                                           [is-del : bool]
                                           [key : i64]
                                           [val : (Ref Bytes)]
                                           [ver : u64]) -> Unit
  #:effects (LoadBNode RetireBPage)
  (if (< rel-idx 16)
      (with-view #:mut ([slot ch -> (field slots) array-slice (slice-at rel-idx)])
        (when (field slot active)
          (let ([next-tree
                 (let-view ([old-tr (field slot tree)])
                   (if is-del
                       (btree-delete-paged old-tr key ver)
                       (btree-put-paged old-tr key (bytes-clone val) ver)))])
            (set-field! slot tree next-tree))))
      (let-view #:mut ([nx (field ch next)])
        (match nx
          [(NoTableChunk) (void)]
          [(SomeTableChunk b)
           (let-view #:mut ([nch (box-deref b)])
             (table-chunk-apply-write-paged! nch (- rel-idx 16) is-del key val ver))]))))

(define-fn (table-chunk-retire-slot-paged! [ch : (Ref TableChunk)] [rel-idx : u64]) -> Unit
  #:effects (LoadBNode RetireBPage)
  (if (< rel-idx 16)
      (with-view ([slot ch -> (field slots) array-slice (slice-at rel-idx)]
                  [tr   slot -> (field tree)])
        (when (field slot active)
          (btree-retire-all! tr)))
      (let-view ([nx (field ch next)])
        (match nx
          [(NoTableChunk) (void)]
          [(SomeTableChunk b)
           (let-view ([nch (box-deref b)])
             (table-chunk-retire-slot-paged! nch (- rel-idx 16)))]))))

(define-fn (table-chunk-truncate-slot-paged! [ch : (Mut TableChunk)] [rel-idx : u64] [ver : u64]) -> Unit
  #:effects (LoadBNode RetireBPage)
  (if (< rel-idx 16)
      (with-view #:mut ([slot ch -> (field slots) array-slice (slice-at rel-idx)])
        (when (field slot active)
          (let-view ([old-tr (field slot tree)])
            (btree-retire-all! old-tr))
          (set-field! slot tree (btree-empty-with-ver ver))))
      (let-view #:mut ([nx (field ch next)])
        (match nx
          [(NoTableChunk) (void)]
          [(SomeTableChunk b)
           (let-view #:mut ([nch (box-deref b)])
             (table-chunk-truncate-slot-paged! nch (- rel-idx 16) ver))]))))

;; Flush every dirty B+Tree node in `ch` to CoW pages, replacing each active slot's tree
;; with its dehydrated `BOnDisk` root (or `btree-empty-with-ver` when count==0 && pid==0),
;; and populating `cat-tables`.
(define-fn (table-chunk-flush-cow! [ch : (Mut TableChunk)]
                                   [cp : (Ref CowPager)]
                                   [alloc : (Mut CowPageAlloc)]
                                   [new-txid : u64]
                                   [cat-tables : (Mut (Vec CowCatalogTable))]) -> Unit
  #:effects (DiskIO)
  (let-view #:mut ([ta (field ch slots)])
    (loop ([i : u64 0]) #:invariant (<= i 16)
      (when (< i 16)
        (with-view #:mut ([slot ta -> array-slice (slice-at i)])
          (when (field slot active)
            (let* ([tid   (field slot table-id)]
                   [tep   (field slot table-epoch)]
                   [nm    (let-view ([n (field slot name)]) (bytes-clone n))]
                   [sc    (let-view ([s (field slot schema-blob)]) (bytes-clone s))]
                   [cnt   (let-view ([tr (field slot tree)]) (btree-count tr))]
                   [dpid  (let-view ([tr (field slot tree)]) (btree-disk-pid tr))]
                   [mv    (let-view ([tr (field slot tree)]) (btree-max-ver tr))])
              (if (and (= cnt 0) (= dpid 0))
                  (begin
                    (set-field! slot tree (btree-empty-with-ver mv))
                    (vec-push! cat-tables (CowCatalogTable tid tep nm sc 0 0 0 mv)))
                  (let ([io-err (IoErrFlag #f)])
                    (let ([flushed
                           (let-view ([tr (field slot tree)])
                             (handle
                               (btree-flush-dirty tr new-txid)
                               [(StoreBPage pt enc)
                                (if (field io-err failed)
                                    0
                                    (handle
                                      (cow-pager-stage-node! cp alloc pt new-txid enc)
                                      [(PageDiskIO)
                                       (set-field! io-err failed #t)
                                       0]))]))])
                      (when (field io-err failed)
                        (perform DiskIO))
                      (let ([rpid  (btree-disk-pid flushed)]
                            [rtxid (btree-disk-txid flushed)]
                            [rcnt  (btree-count flushed)]
                            [rmver (btree-max-ver flushed)])
                        (set-field! slot tree flushed)
                        (vec-push! cat-tables
                                   (CowCatalogTable tid tep nm sc rpid rtxid rcnt rmver)))))))))
        (recur (+ i 1)))))
  (let-view #:mut ([nx (field ch next)])
    (match nx
      [(NoTableChunk) (void)]
      [(SomeTableChunk b)
       (let-view #:mut ([nch (box-deref b)])
         (table-chunk-flush-cow! nch cp alloc new-txid cat-tables))])))

;; ============================================================================
;; Unbounded IndexChunk Helpers (MVCC CoW `kbtree` Secondary Indexes)
;; ============================================================================

(define-fn (index-slot-clone [s : (Ref IndexSlot)]) -> IndexSlot
  (with-view ([nm (field s name)]
              [sq (field s sql)]
              [tr (field s tree)])
    (IndexSlot (field s active)
               (field s index-id)
               (field s index-epoch)
               (field s table-id)
               (field s flags)
               (bytes-clone nm)
               (bytes-clone sq)
               (shared-clone tr))))

(define-fn (index-chunk-clone [src : (Ref IndexChunk)]) -> IndexChunk
  (let ([next-cloned
         (let-view ([nx (field src next)])
           (match nx
             [(NoIndexChunk) (NoIndexChunk)]
             [(SomeIndexChunk b)
              (let-view ([nch (box-deref b)])
                (SomeIndexChunk (box-new (index-chunk-clone nch))))]))])
    (let ([dst (IndexChunk (empty-index-slots-16) next-cloned)])
      (with-view ([src-sl src -> (field slots) array-slice])
        (let-view #:mut ([dst-arr (field dst slots)])
          (loop ([i : u64 0]) #:invariant (<= i 16)
            (when (< i 16)
              (with-view ([s (slice-at src-sl i)])
                (when (field s active)
                  (array-set! dst-arr i (index-slot-clone s))))
              (recur (+ i 1))))))
      dst)))

(define-fn (index-chunk-find-by-name [ch : (Ref IndexChunk)]
                                     [name : (Ref Bytes)]
                                     [base-id : u64]) -> i32
  (let ([local
         (with-view ([is ch -> (field slots) array-slice])
           (loop ([i : u64 0]) #:invariant (<= i 16)
             (if (< i 16)
                 (let ([matched
                        (with-view ([slot (slice-at is i)]
                                    [sn   slot -> (field name)])
                          (and (field slot active) (bytes-eq sn name)))])
                   (if matched
                       (trunc i32 (+ base-id i))
                       (recur (+ i 1))))
                 -1)))])
    (if (>= local 0)
        local
        (let-view ([nx (field ch next)])
          (match nx
            [(NoIndexChunk) -1]
            [(SomeIndexChunk b)
             (let-view ([nch (box-deref b)])
               (index-chunk-find-by-name nch name (+ base-id 16)))])))))

(define-fn (index-chunk-find-free [ch : (Ref IndexChunk)] [base-id : u64]) -> u64
  (let ([local
         (with-view ([is ch -> (field slots) array-slice])
           (loop ([i : u64 0]) #:invariant (<= i 16)
             (if (< i 16)
                 (let ([act (let-view ([slot (slice-at is i)]) (field slot active))])
                   (if (not act)
                       i
                       (recur (+ i 1))))
                 16)))])
    (if (< local 16)
        (+ base-id local)
        (let-view ([nx (field ch next)])
          (match nx
            [(NoIndexChunk) (+ base-id 16)]
            [(SomeIndexChunk b)
             (let-view ([nch (box-deref b)])
               (index-chunk-find-free nch (+ base-id 16)))])))))

(define-fn (index-chunk-active? [ch : (Ref IndexChunk)] [rel-idx : u64]) -> bool
  (if (< rel-idx 16)
      (with-view ([slot ch -> (field slots) array-slice (slice-at rel-idx)])
        (field slot active))
      (let-view ([nx (field ch next)])
        (match nx
          [(NoIndexChunk) #f]
          [(SomeIndexChunk b)
           (let-view ([nch (box-deref b)])
             (index-chunk-active? nch (- rel-idx 16)))]))))

(define-fn (index-chunk-epoch [ch : (Ref IndexChunk)] [rel-idx : u64]) -> u64
  (if (< rel-idx 16)
      (with-view ([slot ch -> (field slots) array-slice (slice-at rel-idx)])
        (if (field slot active)
            (field slot index-epoch)
            0))
      (let-view ([nx (field ch next)])
        (match nx
          [(NoIndexChunk) 0]
          [(SomeIndexChunk b)
           (let-view ([nch (box-deref b)])
             (index-chunk-epoch nch (- rel-idx 16)))]))))

(define-fn (index-chunk-table-id [ch : (Ref IndexChunk)] [rel-idx : u64]) -> i32
  (if (< rel-idx 16)
      (with-view ([slot ch -> (field slots) array-slice (slice-at rel-idx)])
        (if (field slot active)
            (trunc i32 (zext u64 (field slot table-id)))
            -1))
      (let-view ([nx (field ch next)])
        (match nx
          [(NoIndexChunk) -1]
          [(SomeIndexChunk b)
           (let-view ([nch (box-deref b)])
             (index-chunk-table-id nch (- rel-idx 16)))]))))

(define-fn (index-chunk-flags [ch : (Ref IndexChunk)] [rel-idx : u64]) -> u8
  (if (< rel-idx 16)
      (with-view ([slot ch -> (field slots) array-slice (slice-at rel-idx)])
        (if (field slot active)
            (field slot flags)
            (trunc u8 0)))
      (let-view ([nx (field ch next)])
        (match nx
          [(NoIndexChunk) (trunc u8 0)]
          [(SomeIndexChunk b)
           (let-view ([nch (box-deref b)])
             (index-chunk-flags nch (- rel-idx 16)))]))))

(define-fn (index-chunk-find-clustered-for-table [ch : (Ref IndexChunk)] [table-id : u32]) -> i32
  (let ([hit (with-view ([is ch -> (field slots) array-slice])
               (loop ([i : u64 0]) #:invariant (<= i 16)
                 (if (< i 16)
                     (let ([matched
                            (with-view ([slot (slice-at is i)])
                              (and (field slot active)
                                   (= (field slot table-id) table-id)
                                   (!= (bitand (field slot flags) (COW_IDX_FLAG_CLUSTERED_PK)) 0)))])
                       (if matched
                           (with-view ([slot (slice-at is i)])
                             (trunc i32 (zext u64 (field slot index-id))))
                           (recur (+ i 1))))
                     -1)))])
    (if (>= hit 0)
        hit
        (let-view ([nx (field ch next)])
          (match nx
            [(NoIndexChunk) -1]
            [(SomeIndexChunk b)
             (let-view ([nch (box-deref b)])
               (index-chunk-find-clustered-for-table nch table-id))])))))

(define-fn (index-chunk-get-name [ch : (Ref IndexChunk)] [rel-idx : u64]) -> OptBytes
  (if (< rel-idx 16)
      (with-view ([slot ch -> (field slots) array-slice (slice-at rel-idx)]
                  [nm   slot -> (field name)])
        (if (field slot active)
            (SomeBytes (bytes-clone nm))
            (NoBytes)))
      (let-view ([nx (field ch next)])
        (match nx
          [(NoIndexChunk) (NoBytes)]
          [(SomeIndexChunk b)
           (let-view ([nch (box-deref b)])
             (index-chunk-get-name nch (- rel-idx 16)))]))))

(define-fn (index-chunk-get-sql [ch : (Ref IndexChunk)] [rel-idx : u64]) -> OptBytes
  (if (< rel-idx 16)
      (with-view ([slot ch -> (field slots) array-slice (slice-at rel-idx)]
                  [sq   slot -> (field sql)])
        (if (field slot active)
            (SomeBytes (bytes-clone sq))
            (NoBytes)))
      (let-view ([nx (field ch next)])
        (match nx
          [(NoIndexChunk) (NoBytes)]
          [(SomeIndexChunk b)
           (let-view ([nch (box-deref b)])
             (index-chunk-get-sql nch (- rel-idx 16)))]))))

(define-fn (index-chunk-slot-bound [ch : (Ref IndexChunk)] [base-id : u64]) -> u64
  (let ([local-max
         (with-view ([is ch -> (field slots) array-slice])
           (loop ([i : u64 0] [best : u64 0]) #:invariant (<= i 16)
             (if (< i 16)
                 (let ([act (with-view ([slot (slice-at is i)]) (field slot active))])
                   (recur (+ i 1) (if act (+ (+ base-id i) 1) best)))
                 best)))])
    (let ([rest-max : u64
           (let-view ([nx (field ch next)])
             (match nx
               [(NoIndexChunk) 0]
               [(SomeIndexChunk b)
                (let-view ([nch (box-deref b)])
                  (index-chunk-slot-bound nch (+ base-id 16)))]))])
      (if (> rest-max local-max) rest-max local-max))))

(define-fn (index-chunk-collect-for-table! [ch : (Ref IndexChunk)] [table-id : u32]
                                           [out : (Mut (Vec u32))]) -> Unit
  (with-view ([is ch -> (field slots) array-slice])
    (loop ([i : u64 0]) #:invariant (<= i 16)
      (when (< i 16)
        (with-view ([slot (slice-at is i)])
          (when (and (field slot active) (= (field slot table-id) table-id))
            (vec-push! out (field slot index-id))))
        (recur (+ i 1)))))
  (let-view ([nx (field ch next)])
    (match nx
      [(NoIndexChunk) (void)]
      [(SomeIndexChunk b)
       (let-view ([nch (box-deref b)])
         (index-chunk-collect-for-table! nch table-id out))])))

(define-fn (index-chunk-lookup-info [ch : (Ref IndexChunk)] [rel-idx : u64]) -> OptIndexInfo
  (if (< rel-idx 16)
      (with-view ([slot ch -> (field slots) array-slice (slice-at rel-idx)]
                  [tr   slot -> (field tree)])
        (if (field slot active)
            (SomeIndexInfo (field slot index-epoch) (shared-clone tr))
            (NoIndexInfo)))
      (let-view ([nx (field ch next)])
        (match nx
          [(NoIndexChunk) (NoIndexInfo)]
          [(SomeIndexChunk b)
           (let-view ([nch (box-deref b)])
             (index-chunk-lookup-info nch (- rel-idx 16)))]))))

(define-fn (index-chunk-scan-range-untracked [ch : (Ref IndexChunk)]
                                             [rel-idx : u64]
                                             [lo : (Ref Bytes)]
                                             [hi : (Ref Bytes)]) -> Unit
  #:effects (TableNotFound KEmitKv)
  (if (< rel-idx 16)
      (with-view ([slot ch -> (field slots) array-slice (slice-at rel-idx)]
                  [tr   slot -> (field tree)])
        (if (field slot active)
            (handle
              (kbtree-scan-range tr lo hi)
              [(KTrackRange _l _h) (void)])
            (perform TableNotFound)))
      (let-view ([nx (field ch next)])
        (match nx
          [(NoIndexChunk) (perform TableNotFound)]
          [(SomeIndexChunk b)
           (let-view ([nch (box-deref b)])
             (index-chunk-scan-range-untracked nch (- rel-idx 16) lo hi))]))))

(define-fn (index-chunk-scan-range-span-untracked [ch : (Ref IndexChunk)]
                                                  [rel-idx : u64]
                                                  [lo : (Ref Bytes)]
                                                  [hi : (Ref Bytes)]) -> Unit
  #:effects (TableNotFound KEmitKeySpan)
  (if (< rel-idx 16)
      (with-view ([slot ch -> (field slots) array-slice (slice-at rel-idx)]
                  [tr   slot -> (field tree)])
        (if (field slot active)
            (kbtree-scan-range-span-untracked tr lo hi)
            (perform TableNotFound)))
      (let-view ([nx (field ch next)])
        (match nx
          [(NoIndexChunk) (perform TableNotFound)]
          [(SomeIndexChunk b)
           (let-view ([nch (box-deref b)])
             (index-chunk-scan-range-span-untracked nch (- rel-idx 16) lo hi))]))))

(define-fn (index-chunk-first-in-range [ch : (Ref IndexChunk)]
                                       [rel-idx : u64]
                                       [lo : (Ref Bytes)]
                                       [hi : (Ref Bytes)]) -> KOptEntry
  #:effects (TableNotFound)
  (if (< rel-idx 16)
      (with-view ([slot ch -> (field slots) array-slice (slice-at rel-idx)]
                  [tr   slot -> (field tree)])
        (if (field slot active)
            (kbtree-first-in-range tr lo hi)
            (perform TableNotFound)))
      (let-view ([nx (field ch next)])
        (match nx
          [(NoIndexChunk) (perform TableNotFound)]
          [(SomeIndexChunk b)
           (let-view ([nch (box-deref b)])
             (index-chunk-first-in-range nch (- rel-idx 16) lo hi))]))))

;; Structure check of index slot `rel-idx`'s tree (`kbtree-verify-invariants-paged`).
(define-fn (index-chunk-verify-paged [ch : (Ref IndexChunk)] [rel-idx : u64]) -> bool
  #:effects (TableNotFound LoadKBNode)
  (if (< rel-idx 16)
      (with-view ([slot ch -> (field slots) array-slice (slice-at rel-idx)]
                  [tr   slot -> (field tree)])
        (if (field slot active)
            (kbtree-verify-invariants-paged tr)
            (perform TableNotFound)))
      (let-view ([nx (field ch next)])
        (match nx
          [(NoIndexChunk) (perform TableNotFound)]
          [(SomeIndexChunk b)
           (let-view ([nch (box-deref b)])
             (index-chunk-verify-paged nch (- rel-idx 16)))]))))

(define-fn (index-chunk-count [ch : (Ref IndexChunk)] [rel-idx : u64]) -> u64
  #:effects (TableNotFound)
  (if (< rel-idx 16)
      (with-view ([slot ch -> (field slots) array-slice (slice-at rel-idx)]
                  [tr   slot -> (field tree)])
        (if (field slot active)
            (kbtree-count tr)
            (perform TableNotFound)))
      (let-view ([nx (field ch next)])
        (match nx
          [(NoIndexChunk) (perform TableNotFound)]
          [(SomeIndexChunk b)
           (let-view ([nch (box-deref b)])
             (index-chunk-count nch (- rel-idx 16)))]))))

(define-fn (index-chunk-range-count [ch : (Ref IndexChunk)]
                                    [rel-idx : u64]
                                    [lo : (Ref Bytes)]
                                    [hi : (Ref Bytes)]) -> u64
  #:effects (TableNotFound)
  (if (< rel-idx 16)
      (with-view ([slot ch -> (field slots) array-slice (slice-at rel-idx)]
                  [tr   slot -> (field tree)])
        (if (field slot active)
            (kbtree-count-range tr lo hi)
            (perform TableNotFound)))
      (let-view ([nx (field ch next)])
        (match nx
          [(NoIndexChunk) (perform TableNotFound)]
          [(SomeIndexChunk b)
           (let-view ([nch (box-deref b)])
             (index-chunk-range-count nch (- rel-idx 16) lo hi))]))))

(define-fn (index-chunk-scan-range-offset-span [ch : (Ref IndexChunk)]
                                               [rel-idx : u64]
                                               [lo : (Ref Bytes)]
                                               [hi : (Ref Bytes)]
                                               [offset : u64]
                                               [limit : u64]) -> u64
  #:effects (TableNotFound KEmitKeySpan)
  (if (< rel-idx 16)
      (with-view ([slot ch -> (field slots) array-slice (slice-at rel-idx)]
                  [tr   slot -> (field tree)])
        (if (field slot active)
            (kbtree-scan-range-offset-span tr lo hi offset limit)
            (perform TableNotFound)))
      (let-view ([nx (field ch next)])
        (match nx
          [(NoIndexChunk) (perform TableNotFound)]
          [(SomeIndexChunk b)
           (let-view ([nch (box-deref b)])
             (index-chunk-scan-range-offset-span nch (- rel-idx 16) lo hi offset limit))]))))

(define-fn (index-chunk-scan-range-offset-desc-span [ch : (Ref IndexChunk)]
                                                    [rel-idx : u64]
                                                    [lo : (Ref Bytes)]
                                                    [hi : (Ref Bytes)]
                                                    [offset : u64]
                                                    [limit : u64]) -> u64
  #:effects (TableNotFound KEmitKeySpan)
  (if (< rel-idx 16)
      (with-view ([slot ch -> (field slots) array-slice (slice-at rel-idx)]
                  [tr   slot -> (field tree)])
        (if (field slot active)
            (kbtree-scan-range-offset-desc-span tr lo hi offset limit)
            (perform TableNotFound)))
      (let-view ([nx (field ch next)])
        (match nx
          [(NoIndexChunk) (perform TableNotFound)]
          [(SomeIndexChunk b)
           (let-view ([nch (box-deref b)])
             (index-chunk-scan-range-offset-desc-span nch (- rel-idx 16) lo hi offset limit))]))))

(define-fn (index-chunk-range-edge-span [ch : (Ref IndexChunk)]
                                        [rel-idx : u64]
                                        [lo : (Ref Bytes)]
                                        [hi : (Ref Bytes)]
                                        [want-last : bool]) -> bool
  #:effects (TableNotFound KEmitKeySpan)
  (if (< rel-idx 16)
      (with-view ([slot ch -> (field slots) array-slice (slice-at rel-idx)]
                  [tr   slot -> (field tree)])
        (if (field slot active)
            (kbtree-range-edge-span tr lo hi want-last)
            (perform TableNotFound)))
      (let-view ([nx (field ch next)])
        (match nx
          [(NoIndexChunk) (perform TableNotFound)]
          [(SomeIndexChunk b)
           (let-view ([nch (box-deref b)])
             (index-chunk-range-edge-span nch (- rel-idx 16) lo hi want-last))]))))

(define-fn (index-chunk-get-span-untracked [ch : (Ref IndexChunk)]
                                           [rel-idx : u64]
                                           [key : (Ref Bytes)]) -> bool
  #:effects (TableNotFound KEmitValSpan)
  (if (< rel-idx 16)
      (with-view ([slot ch -> (field slots) array-slice (slice-at rel-idx)]
                  [tr   slot -> (field tree)])
        (if (field slot active)
            (kbtree-get-span-untracked tr key)
            (perform TableNotFound)))
      (let-view ([nx (field ch next)])
        (match nx
          [(NoIndexChunk) (perform TableNotFound)]
          [(SomeIndexChunk b)
           (let-view ([nch (box-deref b)])
             (index-chunk-get-span-untracked nch (- rel-idx 16) key))]))))

(define-fn (index-chunk-scan-kv-span-untracked [ch : (Ref IndexChunk)]
                                               [rel-idx : u64]
                                               [lo : (Ref Bytes)]
                                               [hi : (Ref Bytes)]) -> Unit
  #:effects (TableNotFound KEmitKvSpan)
  (if (< rel-idx 16)
      (with-view ([slot ch -> (field slots) array-slice (slice-at rel-idx)]
                  [tr   slot -> (field tree)])
        (if (field slot active)
            (kbtree-scan-kv-span-untracked tr lo hi)
            (perform TableNotFound)))
      (let-view ([nx (field ch next)])
        (match nx
          [(NoIndexChunk) (perform TableNotFound)]
          [(SomeIndexChunk b)
           (let-view ([nch (box-deref b)])
             (index-chunk-scan-kv-span-untracked nch (- rel-idx 16) lo hi))]))))

(define-fn (index-chunk-scan-all-kv-span-untracked [ch : (Ref IndexChunk)]
                                                   [rel-idx : u64]) -> Unit
  #:effects (TableNotFound KEmitKvSpan)
  (if (< rel-idx 16)
      (with-view ([slot ch -> (field slots) array-slice (slice-at rel-idx)]
                  [tr   slot -> (field tree)])
        (if (field slot active)
            (kbtree-scan-all-kv-span-untracked tr)
            (perform TableNotFound)))
      (let-view ([nx (field ch next)])
        (match nx
          [(NoIndexChunk) (perform TableNotFound)]
          [(SomeIndexChunk b)
           (let-view ([nch (box-deref b)])
             (index-chunk-scan-all-kv-span-untracked nch (- rel-idx 16)))]))))

(define-fn (index-chunk-scan-kv-offset-span [ch : (Ref IndexChunk)]
                                            [rel-idx : u64]
                                            [lo : (Ref Bytes)]
                                            [hi : (Ref Bytes)]
                                            [offset : u64]
                                            [limit : u64]) -> u64
  #:effects (TableNotFound KEmitKvSpan)
  (if (< rel-idx 16)
      (with-view ([slot ch -> (field slots) array-slice (slice-at rel-idx)]
                  [tr   slot -> (field tree)])
        (if (field slot active)
            (kbtree-scan-kv-offset-span tr lo hi offset limit)
            (perform TableNotFound)))
      (let-view ([nx (field ch next)])
        (match nx
          [(NoIndexChunk) (perform TableNotFound)]
          [(SomeIndexChunk b)
           (let-view ([nch (box-deref b)])
             (index-chunk-scan-kv-offset-span nch (- rel-idx 16) lo hi offset limit))]))))

(define-fn (index-chunk-scan-kv-offset-desc-span [ch : (Ref IndexChunk)]
                                                 [rel-idx : u64]
                                                 [lo : (Ref Bytes)]
                                                 [hi : (Ref Bytes)]
                                                 [offset : u64]
                                                 [limit : u64]) -> u64
  #:effects (TableNotFound KEmitKvSpan)
  (if (< rel-idx 16)
      (with-view ([slot ch -> (field slots) array-slice (slice-at rel-idx)]
                  [tr   slot -> (field tree)])
        (if (field slot active)
            (kbtree-scan-kv-offset-desc-span tr lo hi offset limit)
            (perform TableNotFound)))
      (let-view ([nx (field ch next)])
        (match nx
          [(NoIndexChunk) (perform TableNotFound)]
          [(SomeIndexChunk b)
           (let-view ([nch (box-deref b)])
             (index-chunk-scan-kv-offset-desc-span nch (- rel-idx 16) lo hi offset limit))]))))

(define-fn (index-chunk-scan-all-kv-offset-span [ch : (Ref IndexChunk)]
                                                [rel-idx : u64]
                                                [offset : u64]
                                                [limit : u64]) -> u64
  #:effects (TableNotFound KEmitKvSpan)
  (if (< rel-idx 16)
      (with-view ([slot ch -> (field slots) array-slice (slice-at rel-idx)]
                  [tr   slot -> (field tree)])
        (if (field slot active)
            (kbtree-scan-all-kv-offset-span tr offset limit)
            (perform TableNotFound)))
      (let-view ([nx (field ch next)])
        (match nx
          [(NoIndexChunk) (perform TableNotFound)]
          [(SomeIndexChunk b)
           (let-view ([nch (box-deref b)])
             (index-chunk-scan-all-kv-offset-span nch (- rel-idx 16) offset limit))]))))

(define-fn (index-chunk-scan-all-kv-offset-desc-span [ch : (Ref IndexChunk)]
                                                     [rel-idx : u64]
                                                     [offset : u64]
                                                     [limit : u64]) -> u64
  #:effects (TableNotFound KEmitKvSpan)
  (if (< rel-idx 16)
      (with-view ([slot ch -> (field slots) array-slice (slice-at rel-idx)]
                  [tr   slot -> (field tree)])
        (if (field slot active)
            (kbtree-scan-all-kv-offset-desc-span tr offset limit)
            (perform TableNotFound)))
      (let-view ([nx (field ch next)])
        (match nx
          [(NoIndexChunk) (perform TableNotFound)]
          [(SomeIndexChunk b)
           (let-view ([nch (box-deref b)])
             (index-chunk-scan-all-kv-offset-desc-span nch (- rel-idx 16) offset limit))]))))

(define-fn (index-chunk-range-edge-kv-span [ch : (Ref IndexChunk)]
                                           [rel-idx : u64]
                                           [lo : (Ref Bytes)]
                                           [hi : (Ref Bytes)]
                                           [want-last : bool]) -> bool
  #:effects (TableNotFound KEmitKvSpan)
  (if (< rel-idx 16)
      (with-view ([slot ch -> (field slots) array-slice (slice-at rel-idx)]
                  [tr   slot -> (field tree)])
        (if (field slot active)
            (kbtree-range-edge-kv-span tr lo hi want-last)
            (perform TableNotFound)))
      (let-view ([nx (field ch next)])
        (match nx
          [(NoIndexChunk) (perform TableNotFound)]
          [(SomeIndexChunk b)
           (let-view ([nch (box-deref b)])
             (index-chunk-range-edge-kv-span nch (- rel-idx 16) lo hi want-last))]))))

(define-fn (index-chunk-all-edge-kv-span [ch : (Ref IndexChunk)]
                                         [rel-idx : u64]
                                         [want-last : bool]) -> bool
  #:effects (TableNotFound KEmitKvSpan)
  (if (< rel-idx 16)
      (with-view ([slot ch -> (field slots) array-slice (slice-at rel-idx)]
                  [tr   slot -> (field tree)])
        (if (field slot active)
            (kbtree-all-edge-kv-span tr want-last)
            (perform TableNotFound)))
      (let-view ([nx (field ch next)])
        (match nx
          [(NoIndexChunk) (perform TableNotFound)]
          [(SomeIndexChunk b)
           (let-view ([nch (box-deref b)])
             (index-chunk-all-edge-kv-span nch (- rel-idx 16) want-last))]))))

;; Live 16-quantile unbiased harmonic-mean NDV / fanout / skew sampler over a counted KBTree.
;; Computes exact multiplicity `m_i` of the leading column at up to 16 evenly spaced quantiles:
;;   E[1 / m_i] = D / N  =>  est_ndv = round(N * (1/S) * sum(1 / m_i))  (unbiased under arbitrary skew!)
(define-fn (kbtree-sample-stats [root : (Ref (Shared KBNode))] [col0-desc : bool]) -> IdxSampleStats
  (let ([total (kbtree-count root)])
    (if (= total 0)
        (IdxSampleStats #t 0 0 100 0)
        (let* ([samples   : u64 (if (< total 16) total 16)]
               [step      : u64 (shr total 4)]
               [rem       : u64 (bitand total 15)]
               [half-step : u64 (shr step 1)]
               [odd-half  : u64 (if (!= (bitand step 1) 0) 8 0)]
               [half-rem  : u64 (+ odd-half (shr rem 1))])
          (loop ([i : u64 0] [inv-sum : f64 0.0] [max-mult : u64 0])
            #:invariant (<= i samples)
            (if (< i samples)
                (let* ([rank-i : u64 (if (< total 16)
                                         i
                                         (+ (+ (* i step) half-step)
                                            (shr (+ (* i rem) half-rem) 4)))]
                       [kacc   (SampleKeyAcc #f (bytes-empty))])
                  (let ([_ok
                         (handle
                           (kbtree-nth-span root rank-i)
                           [(KEmitKeySpan kbuf koff klen _rid)
                            (set-field! kacc found #t)
                            (set-field! kacc key (bytes-sub-copy kbuf koff klen))])])
                    (if (field kacc found)
                        (let* ([plen (let-view ([k (field kacc key)])
                                       (key-first-col-len k col0-desc))]
                               [p-lo (let-view ([k (field kacc key)])
                                       (bytes-sub-copy k 0 plen))]
                               [p-hi (bytes-with-cap (+ plen 9))])
                          (bytes-append! p-hi p-lo)
                          (loop ([j : u64 0]) #:invariant (<= j 9)
                            (when (< j 9)
                              (bytes-push! p-hi #xFF)
                              (recur (+ j 1))))
                          (let* ([raw-m : u64 (kbtree-count-range root p-lo p-hi)]
                                 [m     : u64 (if (= raw-m 0) 1 raw-m)]
                                 [nm    : u64 (if (> m max-mult) m max-mult)]
                                 [ninv  : f64 (f+ inv-sum (f/ 1.0 (u64->f64 m)))])
                            (recur (+ i 1) ninv nm)))
                        (let ([nm : u64 (if (< max-mult 1) 1 max-mult)])
                          (recur (+ i 1) (f+ inv-sum 1.0) nm)))))
                (let* ([ndv-f   : f64 (f+ (f* (u64->f64 total) (f/ inv-sum (u64->f64 samples))) 0.5)]
                       [ndv-raw : u64 (if (and (f>= ndv-f 1.0) (f<= ndv-f 9007199254740991.0))
                                          (f64->u64 ndv-f)
                                          (if (f> ndv-f 9007199254740991.0) total 1))]
                       [est-ndv : u64 (cond
                                        [(< ndv-raw 1) 1]
                                        [(> ndv-raw total) total]
                                        [else ndv-raw])]
                       [raw-fanout : u64 (if (= est-ndv 0)
                                             100
                                             (if (<= total 184467440737095516)
                                                 (/ (* total 100) est-ndv)
                                                 (* (/ total est-ndv) 100)))]
                       [avg-fanout-x100 : u64 (if (< raw-fanout 100) 100 raw-fanout)])
                  (IdxSampleStats #t total est-ndv avg-fanout-x100 max-mult))))))))

(define-fn (index-chunk-sample-stats [ch : (Ref IndexChunk)]
                                     [rel-idx : u64]
                                     [col0-desc : bool]) -> IdxSampleStats
  (if (< rel-idx 16)
      (with-view ([slot ch -> (field slots) array-slice (slice-at rel-idx)]
                  [tr   slot -> (field tree)])
        (if (field slot active)
            (kbtree-sample-stats tr col0-desc)
            (IdxSampleStats #f 0 0 100 0)))
      (let-view ([nx (field ch next)])
        (match nx
          [(NoIndexChunk) (IdxSampleStats #f 0 0 100 0)]
          [(SomeIndexChunk b)
           (let-view ([nch (box-deref b)])
             (index-chunk-sample-stats nch (- rel-idx 16) col0-desc))]))))

(define-fn (index-chunk-set-slot! [ch : (Mut IndexChunk)] [rel-idx : u64] [slot : IndexSlot]) -> Unit
  (if (< rel-idx 16)
      (let-view #:mut ([ia (field ch slots)])
        (array-set! ia rel-idx slot))
      (let ([has-next
             (let-view ([nx (field ch next)])
               (match nx
                 [(NoIndexChunk) #f]
                 [(SomeIndexChunk _) #t]))])
        (unless has-next
          (set-field! ch next (SomeIndexChunk (box-new (index-chunk-empty)))))
        (let-view #:mut ([nx (field ch next)])
          (match nx
            [(NoIndexChunk) (let ([_drop slot]) (void))]
            [(SomeIndexChunk b)
             (let-view #:mut ([nch (box-deref b)])
               (index-chunk-set-slot! nch (- rel-idx 16) slot))])))))

(define-fn (index-chunk-clear-slot! [ch : (Mut IndexChunk)]
                                    [rel-idx : u64]
                                    [new-epoch : u64]) -> bool
  (if (< rel-idx 16)
      (with-view #:mut ([slot ch -> (field slots) array-slice (slice-at rel-idx)])
        (if (field slot active)
            (begin
              (set-field! slot index-epoch (if (= new-epoch 0) 1 new-epoch))
              (set-field! slot tree (kbtree-empty))
              #t)
            #f))
      (let-view #:mut ([nx (field ch next)])
        (match nx
          [(NoIndexChunk) #f]
          [(SomeIndexChunk b)
           (let-view #:mut ([nch (box-deref b)])
             (index-chunk-clear-slot! nch (- rel-idx 16) new-epoch))]))))

;; Deactivate all active indexes belonging to `table-id`, returning count dropped.
(define-fn (index-chunk-drop-for-table! [ch : (Mut IndexChunk)] [table-id : u32]) -> u32
  (let ([local-dropped
         (let-view #:mut ([ia (field ch slots)])
           (loop ([i : u64 0] [cnt : u32 0]) #:invariant (<= i 16)
             (if (< i 16)
                 (let ([matches
                        (with-view ([sl ia -> array-slice (slice-at i)])
                          (and (field sl active) (= (field sl table-id) table-id)))])
                   (if matches
                       (begin
                         (array-set! ia i (IndexSlot #f 0 0 0 (trunc u8 0) (bytes-empty) (bytes-empty) (kbtree-empty)))
                         (recur (+ i 1) (+ cnt 1)))
                       (recur (+ i 1) cnt)))
                 cnt)))])
    (let ([rest-dropped
           (let-view #:mut ([nx (field ch next)])
             (match nx
               [(NoIndexChunk) (trunc u32 0)]
               [(SomeIndexChunk b)
                (let-view #:mut ([nch (box-deref b)])
                  (index-chunk-drop-for-table! nch table-id))]))])
      (+ local-dropped rest-dropped))))

(define-fn (index-chunk-apply-write! [ch : (Mut IndexChunk)]
                                     [rel-idx : u64]
                                     [is-del : bool]
                                     [key : (Ref Bytes)]
                                     [rowid : i64]
                                     [val : (Ref Bytes)]
                                     [ver : u64]) -> Unit
  (if (< rel-idx 16)
      (with-view #:mut ([slot ch -> (field slots) array-slice (slice-at rel-idx)])
        (when (field slot active)
          (let ([next-tree
                 (let-view ([old-tr (field slot tree)])
                   (if is-del
                       (kbtree-delete old-tr key ver)
                       (kbtree-put-ref old-tr key rowid val ver)))])
            (set-field! slot tree next-tree))))
      (let-view #:mut ([nx (field ch next)])
        (match nx
          [(NoIndexChunk) (void)]
          [(SomeIndexChunk b)
           (let-view #:mut ([nch (box-deref b)])
             (index-chunk-apply-write! nch (- rel-idx 16) is-del key rowid val ver))]))))

(define-fn (index-chunk-is-tree-empty? [ch : (Ref IndexChunk)] [rel-idx : u64]) -> bool
  (if (< rel-idx 16)
      (with-view ([slot ch -> (field slots) array-slice (slice-at rel-idx)]
                  [tr   slot -> (field tree)])
        (and (field slot active) (kbtree-is-empty? tr)))
      (let-view ([nx (field ch next)])
        (match nx
          [(NoIndexChunk) #f]
          [(SomeIndexChunk b)
           (let-view ([nch (box-deref b)])
             (index-chunk-is-tree-empty? nch (- rel-idx 16)))]))))

;; Entries in slot `rel-idx`'s tree (0 when inactive).
(define-fn (index-chunk-tree-count [ch : (Ref IndexChunk)] [rel-idx : u64]) -> u64
  (if (< rel-idx 16)
      (with-view ([slot ch -> (field slots) array-slice (slice-at rel-idx)]
                  [tr   slot -> (field tree)])
        (if (field slot active) (kbtree-count tr) 0))
      (let-view ([nx (field ch next)])
        (match nx
          [(NoIndexChunk) 0]
          [(SomeIndexChunk b)
           (let-view ([nch (box-deref b)])
             (index-chunk-tree-count nch (- rel-idx 16)))]))))

;; Replaces slot `rel-idx`'s tree by `kbtree-merge-rebuild-paged` with the sorted writes,
;; retiring every page of the old tree.
(define-fn (index-chunk-rebuild-slot! [ch : (Mut IndexChunk)] [rel-idx : u64]
                                      [warena : (Ref Bytes)] [ws : (Ref (Vec KPackedItem))]
                                      [wdel : (Ref (Vec u8))] [est : u64] [ver : u64]) -> Unit
  #:effects (LoadKBNode RetireKBPage)
  (if (< rel-idx 16)
      (with-view #:mut ([slot ch -> (field slots) array-slice (slice-at rel-idx)])
        (when (field slot active)
          (let ([next-tree
                 (let-view ([old-tr (field slot tree)])
                   (let ([nt (kbtree-merge-rebuild-paged old-tr warena ws wdel est ver)])
                     (kbtree-retire-all! old-tr)
                     nt))])
            (set-field! slot tree next-tree))))
      (let-view #:mut ([nx (field ch next)])
        (match nx
          [(NoIndexChunk) (void)]
          [(SomeIndexChunk b)
           (let-view #:mut ([nch (box-deref b)])
             (index-chunk-rebuild-slot! nch (- rel-idx 16) warena ws wdel est ver))]))))

(define-fn (index-chunk-rebuild-slot-kv! [ch : (Mut IndexChunk)] [rel-idx : u64]
                                         [karena : (Ref Bytes)] [varena : (Ref Bytes)]
                                         [ws : (Ref (Vec KPackedKvItem))]
                                         [wdel : (Ref (Vec u8))] [est : u64] [ver : u64]) -> Unit
  #:effects (LoadKBNode RetireKBPage)
  (if (< rel-idx 16)
      (with-view #:mut ([slot ch -> (field slots) array-slice (slice-at rel-idx)])
        (when (field slot active)
          (let ([next-tree
                 (let-view ([old-tr (field slot tree)])
                   (let ([nt (kbtree-merge-rebuild-kv-paged old-tr karena varena ws wdel est ver)])
                     (kbtree-retire-all! old-tr)
                     nt))])
            (set-field! slot tree next-tree))))
      (let-view #:mut ([nx (field ch next)])
        (match nx
          [(NoIndexChunk) (void)]
          [(SomeIndexChunk b)
           (let-view #:mut ([nch (box-deref b)])
             (index-chunk-rebuild-slot-kv! nch (- rel-idx 16) karena varena ws wdel est ver))]))))

(define-fn (index-chunk-set-tree! [ch : (Mut IndexChunk)] [rel-idx : u64]
                                  [tree : (Shared KBNode)]) -> Unit
  (if (< rel-idx 16)
      (with-view #:mut ([slot ch -> (field slots) array-slice (slice-at rel-idx)])
        (when (field slot active)
          (set-field! slot tree tree)))
      (let-view #:mut ([nx (field ch next)])
        (match nx
          [(NoIndexChunk) (let ([_drop tree]) (void))]
          [(SomeIndexChunk b)
           (let-view #:mut ([nch (box-deref b)])
             (index-chunk-set-tree! nch (- rel-idx 16) tree))]))))

;; Replace `tree` with `(kbtree-empty-with-ver ver)` on every active index belonging to `table-id`.
(define-fn (index-chunk-clear-for-table! [ch : (Mut IndexChunk)]
                                         [table-id : u32]
                                         [ver : u64]) -> Unit
  (let-view #:mut ([ia (field ch slots)])
    (loop ([i : u64 0]) #:invariant (<= i 16)
      (when (< i 16)
        (with-view #:mut ([sl ia -> array-slice (slice-at i)])
          (when (and (field sl active) (= (field sl table-id) table-id))
            (set-field! sl tree (kbtree-empty-with-ver ver))))
        (recur (+ i 1)))))
  (let-view #:mut ([nx (field ch next)])
    (match nx
      [(NoIndexChunk) (void)]
      [(SomeIndexChunk b)
       (let-view #:mut ([nch (box-deref b)])
         (index-chunk-clear-for-table! nch table-id ver))])))

(define-fn (index-chunk-prefetch-range-cached [ch : (Ref IndexChunk)]
                                              [rel-idx : u64]
                                              [lo : (Ref Bytes)]
                                              [hi : (Ref Bytes)]) -> Unit
  #:effects (PeekKBNode PrefetchKBPage)
  (if (< rel-idx 16)
      (with-view ([slot ch -> (field slots) array-slice (slice-at rel-idx)]
                  [tr   slot -> (field tree)])
        (when (field slot active)
          (kbtree-prefetch-range-cached tr lo hi)))
      (let-view ([nx (field ch next)])
        (match nx
          [(NoIndexChunk) (void)]
          [(SomeIndexChunk b)
           (let-view ([nch (box-deref b)])
             (index-chunk-prefetch-range-cached nch (- rel-idx 16) lo hi))]))))

(define-fn (index-chunk-prefetch-key-cached [ch : (Ref IndexChunk)]
                                            [rel-idx : u64]
                                            [key : (Ref Bytes)]) -> Unit
  #:effects (PeekKBNode PrefetchKBPage)
  (if (< rel-idx 16)
      (with-view ([slot ch -> (field slots) array-slice (slice-at rel-idx)]
                  [tr   slot -> (field tree)])
        (when (field slot active)
          (kbtree-prefetch-key-cached tr key)))
      (let-view ([nx (field ch next)])
        (match nx
          [(NoIndexChunk) (void)]
          [(SomeIndexChunk b)
           (let-view ([nch (box-deref b)])
             (index-chunk-prefetch-key-cached nch (- rel-idx 16) key))]))))

;; Paged variants of IndexChunk operations (`LoadKBNode` / `RetireKBPage` / `StoreKBPage`).
(define-fn (index-chunk-scan-range-untracked-paged [ch : (Ref IndexChunk)]
                                                   [rel-idx : u64]
                                                   [lo : (Ref Bytes)]
                                                   [hi : (Ref Bytes)]) -> Unit
  #:effects (TableNotFound KEmitKv LoadKBNode)
  (if (< rel-idx 16)
      (with-view ([slot ch -> (field slots) array-slice (slice-at rel-idx)]
                  [tr   slot -> (field tree)])
        (if (field slot active)
            (handle
              (kbtree-scan-range-paged tr lo hi)
              [(KTrackRange _l _h) (void)])
            (perform TableNotFound)))
      (let-view ([nx (field ch next)])
        (match nx
          [(NoIndexChunk) (perform TableNotFound)]
          [(SomeIndexChunk b)
           (let-view ([nch (box-deref b)])
             (index-chunk-scan-range-untracked-paged nch (- rel-idx 16) lo hi))]))))

(define-fn (index-chunk-scan-range-span-untracked-paged [ch : (Ref IndexChunk)]
                                                        [rel-idx : u64]
                                                        [lo : (Ref Bytes)]
                                                        [hi : (Ref Bytes)]) -> Unit
  #:effects (TableNotFound KEmitKeySpan LoadKBNode)
  (if (< rel-idx 16)
      (with-view ([slot ch -> (field slots) array-slice (slice-at rel-idx)]
                  [tr   slot -> (field tree)])
        (if (field slot active)
            (kbtree-scan-range-span-untracked-paged tr lo hi)
            (perform TableNotFound)))
      (let-view ([nx (field ch next)])
        (match nx
          [(NoIndexChunk) (perform TableNotFound)]
          [(SomeIndexChunk b)
           (let-view ([nch (box-deref b)])
             (index-chunk-scan-range-span-untracked-paged nch (- rel-idx 16) lo hi))]))))

(define-fn (index-chunk-scan-range-span-untracked-cow-fast [ch : (Ref IndexChunk)]
                                                           [nc : (Ref (NodeCache KBNode))]
                                                           [rel-idx : u64]
                                                           [lo : (Ref Bytes)]
                                                           [hi : (Ref Bytes)]) -> Unit
  #:effects (TableNotFound KEmitKeySpan LoadKBNode)
  (if (< rel-idx 16)
      (with-view ([slot ch -> (field slots) array-slice (slice-at rel-idx)]
                  [tr   slot -> (field tree)])
        (if (field slot active)
            (kbtree-scan-range-span-untracked-cow-fast tr nc lo hi)
            (perform TableNotFound)))
      (let-view ([nx (field ch next)])
        (match nx
          [(NoIndexChunk) (perform TableNotFound)]
          [(SomeIndexChunk b)
           (let-view ([nch (box-deref b)])
             (index-chunk-scan-range-span-untracked-cow-fast nch nc (- rel-idx 16) lo hi))]))))

(define-fn (index-chunk-first-in-range-paged [ch : (Ref IndexChunk)]
                                             [rel-idx : u64]
                                             [lo : (Ref Bytes)]
                                             [hi : (Ref Bytes)]) -> KOptEntry
  #:effects (TableNotFound LoadKBNode)
  (if (< rel-idx 16)
      (with-view ([slot ch -> (field slots) array-slice (slice-at rel-idx)]
                  [tr   slot -> (field tree)])
        (if (field slot active)
            (kbtree-first-in-range-paged tr lo hi)
            (perform TableNotFound)))
      (let-view ([nx (field ch next)])
        (match nx
          [(NoIndexChunk) (perform TableNotFound)]
          [(SomeIndexChunk b)
           (let-view ([nch (box-deref b)])
             (index-chunk-first-in-range-paged nch (- rel-idx 16) lo hi))]))))

(define-fn (index-chunk-first-in-range-cow-fast [ch : (Ref IndexChunk)]
                                                [nc : (Ref (NodeCache KBNode))]
                                                [rel-idx : u64]
                                                [lo : (Ref Bytes)]
                                                [hi : (Ref Bytes)]) -> KOptEntry
  #:effects (TableNotFound LoadKBNode)
  (if (< rel-idx 16)
      (with-view ([slot ch -> (field slots) array-slice (slice-at rel-idx)]
                  [tr   slot -> (field tree)])
        (if (field slot active)
            (kbtree-first-in-range-cow-fast tr nc lo hi)
            (perform TableNotFound)))
      (let-view ([nx (field ch next)])
        (match nx
          [(NoIndexChunk) (perform TableNotFound)]
          [(SomeIndexChunk b)
           (let-view ([nch (box-deref b)])
             (index-chunk-first-in-range-cow-fast nch nc (- rel-idx 16) lo hi))]))))

(define-fn (index-chunk-scan-key-blocks-paged [ch : (Ref IndexChunk)]
                                              [rel-idx : u64]
                                              [lo : (Ref Bytes)]
                                              [hi : (Ref Bytes)]) -> u64
  #:effects (TableNotFound KEmitKeyBlock LoadKBNode)
  (if (< rel-idx 16)
      (with-view ([slot ch -> (field slots) array-slice (slice-at rel-idx)]
                  [tr   slot -> (field tree)])
        (if (field slot active)
            (kbtree-scan-key-blocks-paged tr lo hi 0 #xFFFFFFFFFFFFFFFF)
            (perform TableNotFound)))
      (let-view ([nx (field ch next)])
        (match nx
          [(NoIndexChunk) (perform TableNotFound)]
          [(SomeIndexChunk b)
           (let-view ([nch (box-deref b)])
             (index-chunk-scan-key-blocks-paged nch (- rel-idx 16) lo hi))]))))

(define-fn (index-chunk-range-count-paged [ch : (Ref IndexChunk)]
                                          [rel-idx : u64]
                                          [lo : (Ref Bytes)]
                                          [hi : (Ref Bytes)]) -> u64
  #:effects (TableNotFound LoadKBNode)
  (if (< rel-idx 16)
      (with-view ([slot ch -> (field slots) array-slice (slice-at rel-idx)]
                  [tr   slot -> (field tree)])
        (if (field slot active)
            (kbtree-count-range-paged tr lo hi)
            (perform TableNotFound)))
      (let-view ([nx (field ch next)])
        (match nx
          [(NoIndexChunk) (perform TableNotFound)]
          [(SomeIndexChunk b)
           (let-view ([nch (box-deref b)])
             (index-chunk-range-count-paged nch (- rel-idx 16) lo hi))]))))

(define-fn (index-chunk-scan-range-offset-span-paged [ch : (Ref IndexChunk)]
                                                     [rel-idx : u64]
                                                     [lo : (Ref Bytes)]
                                                     [hi : (Ref Bytes)]
                                                     [offset : u64]
                                                     [limit : u64]) -> u64
  #:effects (TableNotFound KEmitKeySpan LoadKBNode)
  (if (< rel-idx 16)
      (with-view ([slot ch -> (field slots) array-slice (slice-at rel-idx)]
                  [tr   slot -> (field tree)])
        (if (field slot active)
            (kbtree-scan-range-offset-span-paged tr lo hi offset limit)
            (perform TableNotFound)))
      (let-view ([nx (field ch next)])
        (match nx
          [(NoIndexChunk) (perform TableNotFound)]
          [(SomeIndexChunk b)
           (let-view ([nch (box-deref b)])
             (index-chunk-scan-range-offset-span-paged nch (- rel-idx 16) lo hi offset limit))]))))

(define-fn (index-chunk-scan-range-offset-desc-span-paged [ch : (Ref IndexChunk)]
                                                          [rel-idx : u64]
                                                          [lo : (Ref Bytes)]
                                                          [hi : (Ref Bytes)]
                                                          [offset : u64]
                                                          [limit : u64]) -> u64
  #:effects (TableNotFound KEmitKeySpan LoadKBNode)
  (if (< rel-idx 16)
      (with-view ([slot ch -> (field slots) array-slice (slice-at rel-idx)]
                  [tr   slot -> (field tree)])
        (if (field slot active)
            (kbtree-scan-range-offset-desc-span-paged tr lo hi offset limit)
            (perform TableNotFound)))
      (let-view ([nx (field ch next)])
        (match nx
          [(NoIndexChunk) (perform TableNotFound)]
          [(SomeIndexChunk b)
           (let-view ([nch (box-deref b)])
             (index-chunk-scan-range-offset-desc-span-paged nch (- rel-idx 16) lo hi offset limit))]))))

(define-fn (index-chunk-range-edge-span-paged [ch : (Ref IndexChunk)]
                                              [rel-idx : u64]
                                              [lo : (Ref Bytes)]
                                              [hi : (Ref Bytes)]
                                              [want-last : bool]) -> bool
  #:effects (TableNotFound KEmitKeySpan LoadKBNode)
  (if (< rel-idx 16)
      (with-view ([slot ch -> (field slots) array-slice (slice-at rel-idx)]
                  [tr   slot -> (field tree)])
        (if (field slot active)
            (kbtree-range-edge-span-paged tr lo hi want-last)
            (perform TableNotFound)))
      (let-view ([nx (field ch next)])
        (match nx
          [(NoIndexChunk) (perform TableNotFound)]
          [(SomeIndexChunk b)
           (let-view ([nch (box-deref b)])
             (index-chunk-range-edge-span-paged nch (- rel-idx 16) lo hi want-last))]))))

(define-fn (index-chunk-get-span-untracked-paged [ch : (Ref IndexChunk)]
                                                 [rel-idx : u64]
                                                 [key : (Ref Bytes)]) -> bool
  #:effects (TableNotFound KEmitValSpan LoadKBNode)
  (if (< rel-idx 16)
      (with-view ([slot ch -> (field slots) array-slice (slice-at rel-idx)]
                  [tr   slot -> (field tree)])
        (if (field slot active)
            (kbtree-get-span-untracked-paged tr key)
            (perform TableNotFound)))
      (let-view ([nx (field ch next)])
        (match nx
          [(NoIndexChunk) (perform TableNotFound)]
          [(SomeIndexChunk b)
           (let-view ([nch (box-deref b)])
             (index-chunk-get-span-untracked-paged nch (- rel-idx 16) key))]))))

(define-fn (index-chunk-get-span-untracked-cow-fast [ch : (Ref IndexChunk)]
                                                    [nc : (Ref (NodeCache KBNode))]
                                                    [rel-idx : u64]
                                                    [key : (Ref Bytes)]) -> bool
  #:effects (TableNotFound KEmitValSpan LoadKBNode)
  (if (< rel-idx 16)
      (with-view ([slot ch -> (field slots) array-slice (slice-at rel-idx)]
                  [tr   slot -> (field tree)])
        (if (field slot active)
            (kbtree-get-span-untracked-cow-fast tr nc key)
            (perform TableNotFound)))
      (let-view ([nx (field ch next)])
        (match nx
          [(NoIndexChunk) (perform TableNotFound)]
          [(SomeIndexChunk b)
           (let-view ([nch (box-deref b)])
             (index-chunk-get-span-untracked-cow-fast nch nc (- rel-idx 16) key))]))))

(define-fn (index-chunk-scan-kv-span-untracked-paged [ch : (Ref IndexChunk)]
                                                     [rel-idx : u64]
                                                     [lo : (Ref Bytes)]
                                                     [hi : (Ref Bytes)]) -> Unit
  #:effects (TableNotFound KEmitKvSpan LoadKBNode)
  (if (< rel-idx 16)
      (with-view ([slot ch -> (field slots) array-slice (slice-at rel-idx)]
                  [tr   slot -> (field tree)])
        (if (field slot active)
            (kbtree-scan-kv-span-untracked-paged tr lo hi)
            (perform TableNotFound)))
      (let-view ([nx (field ch next)])
        (match nx
          [(NoIndexChunk) (perform TableNotFound)]
          [(SomeIndexChunk b)
           (let-view ([nch (box-deref b)])
             (index-chunk-scan-kv-span-untracked-paged nch (- rel-idx 16) lo hi))]))))

(define-fn (index-chunk-scan-kv-span-untracked-cow-fast [ch : (Ref IndexChunk)]
                                                        [nc : (Ref (NodeCache KBNode))]
                                                        [rel-idx : u64]
                                                        [lo : (Ref Bytes)]
                                                        [hi : (Ref Bytes)]) -> Unit
  #:effects (TableNotFound KEmitKvSpan LoadKBNode)
  (if (< rel-idx 16)
      (with-view ([slot ch -> (field slots) array-slice (slice-at rel-idx)]
                  [tr   slot -> (field tree)])
        (if (field slot active)
            (kbtree-scan-kv-span-untracked-cow-fast tr nc lo hi)
            (perform TableNotFound)))
      (let-view ([nx (field ch next)])
        (match nx
          [(NoIndexChunk) (perform TableNotFound)]
          [(SomeIndexChunk b)
           (let-view ([nch (box-deref b)])
             (index-chunk-scan-kv-span-untracked-cow-fast nch nc (- rel-idx 16) lo hi))]))))

(define-fn (index-chunk-scan-all-kv-span-untracked-paged [ch : (Ref IndexChunk)]
                                                         [rel-idx : u64]) -> Unit
  #:effects (TableNotFound KEmitKvSpan LoadKBNode)
  (if (< rel-idx 16)
      (with-view ([slot ch -> (field slots) array-slice (slice-at rel-idx)]
                  [tr   slot -> (field tree)])
        (if (field slot active)
            (kbtree-scan-all-kv-span-untracked-paged tr)
            (perform TableNotFound)))
      (let-view ([nx (field ch next)])
        (match nx
          [(NoIndexChunk) (perform TableNotFound)]
          [(SomeIndexChunk b)
           (let-view ([nch (box-deref b)])
             (index-chunk-scan-all-kv-span-untracked-paged nch (- rel-idx 16)))]))))

(define-fn (index-chunk-scan-all-kv-span-untracked-cow-fast [ch : (Ref IndexChunk)]
                                                            [nc : (Ref (NodeCache KBNode))]
                                                            [rel-idx : u64]) -> Unit
  #:effects (TableNotFound KEmitKvSpan LoadKBNode)
  (if (< rel-idx 16)
      (with-view ([slot ch -> (field slots) array-slice (slice-at rel-idx)]
                  [tr   slot -> (field tree)])
        (if (field slot active)
            (kbtree-scan-all-kv-span-untracked-cow-fast tr nc)
            (perform TableNotFound)))
      (let-view ([nx (field ch next)])
        (match nx
          [(NoIndexChunk) (perform TableNotFound)]
          [(SomeIndexChunk b)
           (let-view ([nch (box-deref b)])
             (index-chunk-scan-all-kv-span-untracked-cow-fast nch nc (- rel-idx 16)))]))))

(define-fn (index-chunk-scan-kv-offset-span-paged [ch : (Ref IndexChunk)]
                                                  [rel-idx : u64]
                                                  [lo : (Ref Bytes)]
                                                  [hi : (Ref Bytes)]
                                                  [offset : u64]
                                                  [limit : u64]) -> u64
  #:effects (TableNotFound KEmitKvSpan LoadKBNode)
  (if (< rel-idx 16)
      (with-view ([slot ch -> (field slots) array-slice (slice-at rel-idx)]
                  [tr   slot -> (field tree)])
        (if (field slot active)
            (kbtree-scan-kv-offset-span-paged tr lo hi offset limit)
            (perform TableNotFound)))
      (let-view ([nx (field ch next)])
        (match nx
          [(NoIndexChunk) (perform TableNotFound)]
          [(SomeIndexChunk b)
           (let-view ([nch (box-deref b)])
             (index-chunk-scan-kv-offset-span-paged nch (- rel-idx 16) lo hi offset limit))]))))

(define-fn (index-chunk-scan-kv-offset-desc-span-paged [ch : (Ref IndexChunk)]
                                                       [rel-idx : u64]
                                                       [lo : (Ref Bytes)]
                                                       [hi : (Ref Bytes)]
                                                       [offset : u64]
                                                       [limit : u64]) -> u64
  #:effects (TableNotFound KEmitKvSpan LoadKBNode)
  (if (< rel-idx 16)
      (with-view ([slot ch -> (field slots) array-slice (slice-at rel-idx)]
                  [tr   slot -> (field tree)])
        (if (field slot active)
            (kbtree-scan-kv-offset-desc-span-paged tr lo hi offset limit)
            (perform TableNotFound)))
      (let-view ([nx (field ch next)])
        (match nx
          [(NoIndexChunk) (perform TableNotFound)]
          [(SomeIndexChunk b)
           (let-view ([nch (box-deref b)])
             (index-chunk-scan-kv-offset-desc-span-paged nch (- rel-idx 16) lo hi offset limit))]))))

(define-fn (index-chunk-scan-all-kv-offset-span-paged [ch : (Ref IndexChunk)]
                                                      [rel-idx : u64]
                                                      [offset : u64]
                                                      [limit : u64]) -> u64
  #:effects (TableNotFound KEmitKvSpan LoadKBNode)
  (if (< rel-idx 16)
      (with-view ([slot ch -> (field slots) array-slice (slice-at rel-idx)]
                  [tr   slot -> (field tree)])
        (if (field slot active)
            (kbtree-scan-all-kv-offset-span-paged tr offset limit)
            (perform TableNotFound)))
      (let-view ([nx (field ch next)])
        (match nx
          [(NoIndexChunk) (perform TableNotFound)]
          [(SomeIndexChunk b)
           (let-view ([nch (box-deref b)])
             (index-chunk-scan-all-kv-offset-span-paged nch (- rel-idx 16) offset limit))]))))

(define-fn (index-chunk-scan-all-kv-offset-desc-span-paged [ch : (Ref IndexChunk)]
                                                           [rel-idx : u64]
                                                           [offset : u64]
                                                           [limit : u64]) -> u64
  #:effects (TableNotFound KEmitKvSpan LoadKBNode)
  (if (< rel-idx 16)
      (with-view ([slot ch -> (field slots) array-slice (slice-at rel-idx)]
                  [tr   slot -> (field tree)])
        (if (field slot active)
            (kbtree-scan-all-kv-offset-desc-span-paged tr offset limit)
            (perform TableNotFound)))
      (let-view ([nx (field ch next)])
        (match nx
          [(NoIndexChunk) (perform TableNotFound)]
          [(SomeIndexChunk b)
           (let-view ([nch (box-deref b)])
             (index-chunk-scan-all-kv-offset-desc-span-paged nch (- rel-idx 16) offset limit))]))))

(define-fn (index-chunk-range-edge-kv-span-paged [ch : (Ref IndexChunk)]
                                                 [rel-idx : u64]
                                                 [lo : (Ref Bytes)]
                                                 [hi : (Ref Bytes)]
                                                 [want-last : bool]) -> bool
  #:effects (TableNotFound KEmitKvSpan LoadKBNode)
  (if (< rel-idx 16)
      (with-view ([slot ch -> (field slots) array-slice (slice-at rel-idx)]
                  [tr   slot -> (field tree)])
        (if (field slot active)
            (kbtree-range-edge-kv-span-paged tr lo hi want-last)
            (perform TableNotFound)))
      (let-view ([nx (field ch next)])
        (match nx
          [(NoIndexChunk) (perform TableNotFound)]
          [(SomeIndexChunk b)
           (let-view ([nch (box-deref b)])
             (index-chunk-range-edge-kv-span-paged nch (- rel-idx 16) lo hi want-last))]))))

(define-fn (index-chunk-all-edge-kv-span-paged [ch : (Ref IndexChunk)]
                                               [rel-idx : u64]
                                               [want-last : bool]) -> bool
  #:effects (TableNotFound KEmitKvSpan LoadKBNode)
  (if (< rel-idx 16)
      (with-view ([slot ch -> (field slots) array-slice (slice-at rel-idx)]
                  [tr   slot -> (field tree)])
        (if (field slot active)
            (kbtree-all-edge-kv-span-paged tr want-last)
            (perform TableNotFound)))
      (let-view ([nx (field ch next)])
        (match nx
          [(NoIndexChunk) (perform TableNotFound)]
          [(SomeIndexChunk b)
           (let-view ([nch (box-deref b)])
             (index-chunk-all-edge-kv-span-paged nch (- rel-idx 16) want-last))]))))

;; Paged live 16-quantile unbiased harmonic-mean NDV / fanout / skew sampler over a counted KBTree.
(define-fn (kbtree-sample-stats-paged [root : (Ref (Shared KBNode))] [col0-desc : bool]) -> IdxSampleStats
  #:effects (LoadKBNode)
  (let ([total (kbtree-count root)])
    (if (= total 0)
        (IdxSampleStats #t 0 0 100 0)
        (let* ([samples   : u64 (if (< total 16) total 16)]
               [step      : u64 (shr total 4)]
               [rem       : u64 (bitand total 15)]
               [half-step : u64 (shr step 1)]
               [odd-half  : u64 (if (!= (bitand step 1) 0) 8 0)]
               [half-rem  : u64 (+ odd-half (shr rem 1))])
          (loop ([i : u64 0] [inv-sum : f64 0.0] [max-mult : u64 0])
            #:invariant (<= i samples)
            (if (< i samples)
                (let* ([rank-i : u64 (if (< total 16)
                                         i
                                         (+ (+ (* i step) half-step)
                                            (shr (+ (* i rem) half-rem) 4)))]
                       [kacc   (SampleKeyAcc #f (bytes-empty))])
                  (let ([_ok
                         (handle
                           (kbtree-nth-span-paged root rank-i)
                           [(KEmitKeySpan kbuf koff klen _rid)
                            (set-field! kacc found #t)
                            (set-field! kacc key (bytes-sub-copy kbuf koff klen))])])
                    (if (field kacc found)
                        (let* ([plen (let-view ([k (field kacc key)])
                                       (key-first-col-len k col0-desc))]
                               [p-lo (let-view ([k (field kacc key)])
                                       (bytes-sub-copy k 0 plen))]
                               [p-hi (bytes-with-cap (+ plen 9))])
                          (bytes-append! p-hi p-lo)
                          (loop ([j : u64 0]) #:invariant (<= j 9)
                            (when (< j 9)
                              (bytes-push! p-hi #xFF)
                              (recur (+ j 1))))
                          (let* ([raw-m : u64 (kbtree-count-range-paged root p-lo p-hi)]
                                 [m     : u64 (if (= raw-m 0) 1 raw-m)]
                                 [nm    : u64 (if (> m max-mult) m max-mult)]
                                 [ninv  : f64 (f+ inv-sum (f/ 1.0 (u64->f64 m)))])
                            (recur (+ i 1) ninv nm)))
                        (let ([nm : u64 (if (< max-mult 1) 1 max-mult)])
                          (recur (+ i 1) (f+ inv-sum 1.0) nm)))))
                (let* ([ndv-f   : f64 (f+ (f* (u64->f64 total) (f/ inv-sum (u64->f64 samples))) 0.5)]
                       [ndv-raw : u64 (if (and (f>= ndv-f 1.0) (f<= ndv-f 9007199254740991.0))
                                          (f64->u64 ndv-f)
                                          (if (f> ndv-f 9007199254740991.0) total 1))]
                       [est-ndv : u64 (cond
                                        [(< ndv-raw 1) 1]
                                        [(> ndv-raw total) total]
                                        [else ndv-raw])]
                       [raw-fanout : u64 (if (= est-ndv 0)
                                             100
                                             (if (<= total 184467440737095516)
                                                 (/ (* total 100) est-ndv)
                                                 (* (/ total est-ndv) 100)))]
                       [avg-fanout-x100 : u64 (if (< raw-fanout 100) 100 raw-fanout)])
                  (IdxSampleStats #t total est-ndv avg-fanout-x100 max-mult))))))))

(define-fn (index-chunk-sample-stats-paged [ch : (Ref IndexChunk)]
                                           [rel-idx : u64]
                                           [col0-desc : bool]) -> IdxSampleStats
  #:effects (LoadKBNode)
  (if (< rel-idx 16)
      (with-view ([slot ch -> (field slots) array-slice (slice-at rel-idx)]
                  [tr   slot -> (field tree)])
        (if (field slot active)
            (kbtree-sample-stats-paged tr col0-desc)
            (IdxSampleStats #f 0 0 100 0)))
      (let-view ([nx (field ch next)])
        (match nx
          [(NoIndexChunk) (IdxSampleStats #f 0 0 100 0)]
          [(SomeIndexChunk b)
           (let-view ([nch (box-deref b)])
             (index-chunk-sample-stats-paged nch (- rel-idx 16) col0-desc))]))))

(define-fn (index-chunk-apply-write-paged! [ch : (Mut IndexChunk)]
                                           [rel-idx : u64]
                                           [is-del : bool]
                                           [key : (Ref Bytes)]
                                           [rowid : i64]
                                           [val : (Ref Bytes)]
                                           [ver : u64]) -> Unit
  #:effects (LoadKBNode RetireKBPage)
  (if (< rel-idx 16)
      (with-view #:mut ([slot ch -> (field slots) array-slice (slice-at rel-idx)])
        (when (field slot active)
          (let ([next-tree
                 (let-view ([old-tr (field slot tree)])
                   (if is-del
                       (kbtree-delete-paged old-tr key ver)
                       (kbtree-put-ref-paged old-tr key rowid val ver)))])
            (set-field! slot tree next-tree))))
      (let-view #:mut ([nx (field ch next)])
        (match nx
          [(NoIndexChunk) (void)]
          [(SomeIndexChunk b)
           (let-view #:mut ([nch (box-deref b)])
             (index-chunk-apply-write-paged! nch (- rel-idx 16) is-del key rowid val ver))]))))

(define-fn (index-chunk-retire-slot-paged! [ch : (Ref IndexChunk)] [rel-idx : u64]) -> Unit
  #:effects (LoadKBNode RetireKBPage)
  (if (< rel-idx 16)
      (with-view ([slot ch -> (field slots) array-slice (slice-at rel-idx)]
                  [tr   slot -> (field tree)])
        (when (field slot active)
          (kbtree-retire-all! tr)))
      (let-view ([nx (field ch next)])
        (match nx
          [(NoIndexChunk) (void)]
          [(SomeIndexChunk b)
           (let-view ([nch (box-deref b)])
             (index-chunk-retire-slot-paged! nch (- rel-idx 16)))]))))

(define-fn (index-chunk-clear-slot-paged! [ch : (Mut IndexChunk)]
                                          [rel-idx : u64]
                                          [new-epoch : u64]) -> bool
  #:effects (LoadKBNode RetireKBPage)
  (if (< rel-idx 16)
      (with-view #:mut ([slot ch -> (field slots) array-slice (slice-at rel-idx)])
        (if (field slot active)
            (begin
              (let-view ([old-tr (field slot tree)])
                (kbtree-retire-all! old-tr))
              (set-field! slot index-epoch (if (= new-epoch 0) 1 new-epoch))
              (set-field! slot tree (kbtree-empty))
              #t)
            #f))
      (let-view #:mut ([nx (field ch next)])
        (match nx
          [(NoIndexChunk) #f]
          [(SomeIndexChunk b)
           (let-view #:mut ([nch (box-deref b)])
             (index-chunk-clear-slot-paged! nch (- rel-idx 16) new-epoch))]))))

(define-fn (index-chunk-drop-for-table-paged! [ch : (Mut IndexChunk)] [table-id : u32]) -> u32
  #:effects (LoadKBNode RetireKBPage)
  (let ([local-dropped
         (let-view #:mut ([ia (field ch slots)])
           (loop ([i : u64 0] [cnt : u32 0]) #:invariant (<= i 16)
             (if (< i 16)
                 (let ([matches
                        (with-view ([sl ia -> array-slice (slice-at i)])
                          (and (field sl active) (= (field sl table-id) table-id)))])
                   (if matches
                       (begin
                         (with-view ([sl ia -> array-slice (slice-at i)]
                                     [tr sl -> (field tree)])
                           (kbtree-retire-all! tr))
                         (array-set! ia i (IndexSlot #f 0 0 0 (trunc u8 0) (bytes-empty) (bytes-empty) (kbtree-empty)))
                         (recur (+ i 1) (+ cnt 1)))
                       (recur (+ i 1) cnt)))
                 cnt)))])
    (let ([rest-dropped
           (let-view #:mut ([nx (field ch next)])
             (match nx
               [(NoIndexChunk) (trunc u32 0)]
               [(SomeIndexChunk b)
                (let-view #:mut ([nch (box-deref b)])
                  (index-chunk-drop-for-table-paged! nch table-id))]))])
      (+ local-dropped rest-dropped))))

(define-fn (index-chunk-clear-for-table-paged! [ch : (Mut IndexChunk)]
                                               [table-id : u32]
                                               [ver : u64]) -> Unit
  #:effects (LoadKBNode RetireKBPage)
  (let-view #:mut ([ia (field ch slots)])
    (loop ([i : u64 0]) #:invariant (<= i 16)
      (when (< i 16)
        (with-view #:mut ([sl ia -> array-slice (slice-at i)])
          (when (and (field sl active) (= (field sl table-id) table-id))
            (let-view ([old-tr (field sl tree)])
              (kbtree-retire-all! old-tr))
            (set-field! sl tree (kbtree-empty-with-ver ver))))
        (recur (+ i 1)))))
  (let-view #:mut ([nx (field ch next)])
    (match nx
      [(NoIndexChunk) (void)]
      [(SomeIndexChunk b)
       (let-view #:mut ([nch (box-deref b)])
         (index-chunk-clear-for-table-paged! nch table-id ver))])))

;; Flush every dirty KB+Tree node in `ch` to CoW pages, replacing each active slot's tree
;; with its dehydrated `KBOnDisk` root (or `kbtree-empty-with-ver` when count==0 && pid==0),
;; and populating `cat-indexes`.
(define-fn (index-chunk-flush-cow! [ch : (Mut IndexChunk)]
                                   [cp : (Ref CowPager)]
                                   [alloc : (Mut CowPageAlloc)]
                                   [new-txid : u64]
                                   [cat-indexes : (Mut (Vec CowCatalogIndex))]) -> Unit
  #:effects (DiskIO)
  (let-view #:mut ([ia (field ch slots)])
    (loop ([i : u64 0]) #:invariant (<= i 16)
      (when (< i 16)
        (with-view #:mut ([slot ia -> array-slice (slice-at i)])
          (when (field slot active)
            (let* ([iid  (field slot index-id)]
                   [iep  (field slot index-epoch)]
                   [tid  (field slot table-id)]
                   [flg  (field slot flags)]
                   [nm   (let-view ([n (field slot name)]) (bytes-clone n))]
                   [sq   (let-view ([s (field slot sql)]) (bytes-clone s))]
                   [cnt  (let-view ([tr (field slot tree)]) (kbtree-count tr))]
                   [dpid (let-view ([tr (field slot tree)]) (kbtree-disk-pid tr))]
                   [mv   (let-view ([tr (field slot tree)]) (kbtree-max-ver tr))])
              (if (and (= cnt 0) (= dpid 0))
                  (begin
                    (set-field! slot tree (kbtree-empty-with-ver mv))
                    (vec-push! cat-indexes (CowCatalogIndex iid iep tid flg nm sq 0 0 0 mv)))
                  (let ([io-err (IoErrFlag #f)])
                    (let ([flushed
                           (let-view ([tr (field slot tree)])
                             (handle
                               (kbtree-flush-dirty tr new-txid)
                               [(StoreKBPage pt enc)
                                (if (field io-err failed)
                                    0
                                    (handle
                                      (cow-pager-stage-node! cp alloc pt new-txid enc)
                                      [(PageDiskIO)
                                       (set-field! io-err failed #t)
                                       0]))]))])
                      (when (field io-err failed)
                        (perform DiskIO))
                      (let ([rpid  (kbtree-disk-pid flushed)]
                            [rtxid (kbtree-disk-txid flushed)]
                            [rcnt  (kbtree-count flushed)]
                            [rmver (kbtree-max-ver flushed)])
                        (set-field! slot tree flushed)
                        (vec-push! cat-indexes
                                   (CowCatalogIndex iid iep tid flg nm sq rpid rtxid rcnt rmver)))))))))
        (recur (+ i 1)))))
  (let-view #:mut ([nx (field ch next)])
    (match nx
      [(NoIndexChunk) (void)]
      [(SomeIndexChunk b)
       (let-view #:mut ([nch (box-deref b)])
         (index-chunk-flush-cow! nch cp alloc new-txid cat-indexes))])))

;; ============================================================================
;; DbRoot Operations (Tables & Secondary Indexes)
;; ============================================================================

(define-fn (append-pids! [out : (Mut (Vec u64))] [src : (Ref (Vec u64))]) -> Unit
  (vec-with-slice #:types (u64 Unit) src
    (lambda ([s : (Ref (Slice u64 n))] [n : u64])
      (for-index ([i n]) (vec-push! out (slice-ref s i))))))

(define-fn (clone-deferred [r : (Ref DbRoot)]) -> (Vec u64)
  (let-view ([pids (field r deferred)])
    (let ([out (vec-with-cap #:types (u64) (vec-len pids))])
      (append-pids! out pids)
      out)))

(define-fn (db-root-clone-struct [root : (Ref (Shared DbRoot))]
                                 [new-ver : u64]
                                 [new-next-rowid : u64]) -> DbRoot
  (with-view ([r  (shared-deref root)]
              [tc r -> (field tables)]
              [ic r -> (field indexes)])
    (DbRoot new-ver
            new-next-rowid
            (field r table-count)
            (table-chunk-clone tc)
            (field r index-count)
            (index-chunk-clone ic)
            (clone-deferred r)
            (field r lineage))))

(define-fn (db-root-clone-ref [r : (Ref DbRoot)]) -> DbRoot
  (with-view ([tc (field r tables)]
              [ic (field r indexes)])
    (DbRoot (field r commit-seq)
            (field r next-rowid)
            (field r table-count)
            (table-chunk-clone tc)
            (field r index-count)
            (index-chunk-clone ic)
            (clone-deferred r)
            (field r lineage))))

(define-fn (db-root-empty) -> (Shared DbRoot)
  (share (DbRoot 0 1 0 (table-chunk-empty) 0 (index-chunk-empty) (vec-new #:types (u64)) (LINEAGE_INITIAL))))

(define-fn (db-root-commit-seq [root : (Ref (Shared DbRoot))]) -> u64
  (let-view ([r (shared-deref root)])
    (field r commit-seq)))

;; Lineage of the root an engine opens with (`DbEngine.next-lineage` starts just above it).
(define-fn (LINEAGE_INITIAL) -> u64 1)

(define-fn (db-root-lineage [root : (Ref (Shared DbRoot))]) -> u64
  (let-view ([r (shared-deref root)])
    (field r lineage)))

(define-fn (db-root-table-count [root : (Ref (Shared DbRoot))]) -> u32
  (let-view ([r (shared-deref root)])
    (field r table-count)))

(define-fn (db-root-table-slot-bound [root : (Ref (Shared DbRoot))]) -> u32
  (with-view ([tc root -> shared-deref (field tables)])
    (trunc u32 (table-chunk-slot-bound tc 0))))

(define-fn (db-root-find-table [root : (Ref (Shared DbRoot))] [name : (Ref Bytes)]) -> i32
  (with-view ([tc root -> shared-deref (field tables)])
    (table-chunk-find-by-name tc name 0)))

(define-fn (db-root-table-active? [root : (Ref (Shared DbRoot))] [table-id : u32]) -> bool
  (with-view ([tc root -> shared-deref (field tables)])
    (table-chunk-active? tc (zext u64 table-id))))

(define-fn (db-root-table-epoch [root : (Ref (Shared DbRoot))] [table-id : u32]) -> u64
  (with-view ([tc root -> shared-deref (field tables)])
    (table-chunk-epoch tc (zext u64 table-id))))

(define-fn (db-root-get-table-name [root : (Ref (Shared DbRoot))] [table-id : u32]) -> OptBytes
  (with-view ([tc root -> shared-deref (field tables)])
    (table-chunk-get-name tc (zext u64 table-id))))

(define-fn (db-root-get-schema [root : (Ref (Shared DbRoot))] [table-id : u32]) -> OptBytes
  (with-view ([tc root -> shared-deref (field tables)])
    (table-chunk-get-schema tc (zext u64 table-id))))

(define-fn (db-root-lookup-table-info [root : (Ref (Shared DbRoot))] [table-id : u32]) -> OptTableInfo
  (with-view ([tc root -> shared-deref (field tables)])
    (table-chunk-lookup-info tc (zext u64 table-id))))

(define-fn (db-root-clone-table-tree [root : (Ref (Shared DbRoot))]
                                     [table-id : u32]) -> (Shared BNode)
  #:effects (TableNotFound)
  (match (db-root-lookup-table-info root table-id)
    [(NoTableInfo) (perform TableNotFound)]
    [(SomeTableInfo _ep tr) tr]))

(define-fn (db-root-get-untracked [root : (Ref (Shared DbRoot))]
                                  [table-id : u32]
                                  [key : i64]) -> OptBytes
  (with-view ([tc root -> shared-deref (field tables)])
    (table-chunk-get-untracked tc (zext u64 table-id) key)))

(define-fn (db-root-get-span-untracked [root : (Ref (Shared DbRoot))]
                                       [table-id : u32]
                                       [key : i64]) -> bool
  #:effects (EmitValSpan TableNotFound)
  (with-view ([tc root -> shared-deref (field tables)])
    (table-chunk-get-span-untracked tc (zext u64 table-id) key)))

(define-fn (db-root-get-span [root : (Ref (Shared DbRoot))]
                             [table-id : u32]
                             [key : i64]) -> bool
  #:effects (Track EmitValSpan TableNotFound)
  (with-view ([tc root -> shared-deref (field tables)])
    (table-chunk-get-span tc (zext u64 table-id) key)))

(define-fn (db-root-scan-range-span-untracked [root : (Ref (Shared DbRoot))]
                                              [table-id : u32]
                                              [lo : i64]
                                              [hi : i64]) -> Unit
  #:effects (EmitKvSpan TableNotFound)
  (with-view ([tc root -> shared-deref (field tables)])
    (table-chunk-scan-range-span-untracked tc (zext u64 table-id) lo hi)))

(define-fn (db-root-scan-range-span [root : (Ref (Shared DbRoot))]
                                    [table-id : u32]
                                    [lo : i64]
                                    [hi : i64]) -> Unit
  #:effects (TrackRange EmitKvSpan TableNotFound)
  (with-view ([tc root -> shared-deref (field tables)])
    (table-chunk-scan-range-span tc (zext u64 table-id) lo hi)))

;; DbRoot secondary index accessors
(define-fn (db-root-index-count [root : (Ref (Shared DbRoot))]) -> u32
  (let-view ([r (shared-deref root)])
    (field r index-count)))

(define-fn (db-root-index-slot-bound [root : (Ref (Shared DbRoot))]) -> u32
  (with-view ([ic root -> shared-deref (field indexes)])
    (trunc u32 (index-chunk-slot-bound ic 0))))

(define-fn (db-root-find-index [root : (Ref (Shared DbRoot))] [name : (Ref Bytes)]) -> i32
  (with-view ([ic root -> shared-deref (field indexes)])
    (index-chunk-find-by-name ic name 0)))

(define-fn (db-root-index-active? [root : (Ref (Shared DbRoot))] [index-id : u32]) -> bool
  (with-view ([ic root -> shared-deref (field indexes)])
    (index-chunk-active? ic (zext u64 index-id))))

(define-fn (db-root-index-epoch [root : (Ref (Shared DbRoot))] [index-id : u32]) -> u64
  (with-view ([ic root -> shared-deref (field indexes)])
    (index-chunk-epoch ic (zext u64 index-id))))

(define-fn (db-root-index-table-id [root : (Ref (Shared DbRoot))] [index-id : u32]) -> i32
  (with-view ([ic root -> shared-deref (field indexes)])
    (index-chunk-table-id ic (zext u64 index-id))))

(define-fn (db-root-index-flags [root : (Ref (Shared DbRoot))] [index-id : u32]) -> u8
  (with-view ([ic root -> shared-deref (field indexes)])
    (index-chunk-flags ic (zext u64 index-id))))

(define-fn (db-root-table-clustered-idx [root : (Ref (Shared DbRoot))] [table-id : u32]) -> i32
  (with-view ([ic root -> shared-deref (field indexes)])
    (index-chunk-find-clustered-for-table ic table-id)))

(define-fn (db-root-get-index-name [root : (Ref (Shared DbRoot))] [index-id : u32]) -> OptBytes
  (with-view ([ic root -> shared-deref (field indexes)])
    (index-chunk-get-name ic (zext u64 index-id))))

(define-fn (db-root-get-index-sql [root : (Ref (Shared DbRoot))] [index-id : u32]) -> OptBytes
  (with-view ([ic root -> shared-deref (field indexes)])
    (index-chunk-get-sql ic (zext u64 index-id))))

(define-fn (db-root-table-row-count [root : (Ref (Shared DbRoot))] [table-id : u32]) -> u64
  #:effects (TableNotFound)
  (with-view ([tc root -> shared-deref (field tables)])
    (table-chunk-row-count tc (zext u64 table-id))))

(define-fn (db-root-table-range-count [root : (Ref (Shared DbRoot))]
                                      [table-id : u32]
                                      [lo : i64]
                                      [hi : i64]) -> u64
  #:effects (TableNotFound)
  (with-view ([tc root -> shared-deref (field tables)])
    (table-chunk-range-count tc (zext u64 table-id) lo hi)))

(define-fn (db-root-table-nth-span [root : (Ref (Shared DbRoot))]
                                   [table-id : u32]
                                   [k : u64]) -> bool
  #:effects (TableNotFound EmitKvSpan)
  (with-view ([tc root -> shared-deref (field tables)])
    (table-chunk-nth-span tc (zext u64 table-id) k)))

(define-fn (db-root-table-scan-range-offset-span-untracked [root : (Ref (Shared DbRoot))]
                                                           [table-id : u32]
                                                           [lo : i64]
                                                           [hi : i64]
                                                           [offset : u64]
                                                           [limit : u64]) -> u64
  #:effects (TableNotFound EmitKvSpan)
  (with-view ([tc root -> shared-deref (field tables)])
    (table-chunk-scan-range-offset-span-untracked tc (zext u64 table-id) lo hi offset limit)))

(define-fn (db-root-table-scan-range-offset-desc-span-untracked [root : (Ref (Shared DbRoot))]
                                                                [table-id : u32]
                                                                [lo : i64]
                                                                [hi : i64]
                                                                [offset : u64]
                                                                [limit : u64]) -> u64
  #:effects (TableNotFound EmitKvSpan)
  (with-view ([tc root -> shared-deref (field tables)])
    (table-chunk-scan-range-offset-desc-span-untracked tc (zext u64 table-id) lo hi offset limit)))

(define-fn (db-root-table-range-edge-span-untracked [root : (Ref (Shared DbRoot))]
                                                    [table-id : u32]
                                                    [lo : i64]
                                                    [hi : i64]
                                                    [want-last : bool]) -> bool
  #:effects (TableNotFound EmitKvSpan)
  (with-view ([tc root -> shared-deref (field tables)])
    (table-chunk-range-edge-span-untracked tc (zext u64 table-id) lo hi want-last)))

(define-fn (db-root-idx-count [root : (Ref (Shared DbRoot))] [index-id : u32]) -> u64
  #:effects (TableNotFound)
  (with-view ([ic root -> shared-deref (field indexes)])
    (index-chunk-count ic (zext u64 index-id))))

(define-fn (db-root-idx-range-count [root : (Ref (Shared DbRoot))]
                                    [index-id : u32]
                                    [lo : (Ref Bytes)]
                                    [hi : (Ref Bytes)]) -> u64
  #:effects (TableNotFound)
  (with-view ([ic root -> shared-deref (field indexes)])
    (index-chunk-range-count ic (zext u64 index-id) lo hi)))

(define-fn (db-root-idx-scan-range-offset-span [root : (Ref (Shared DbRoot))]
                                               [index-id : u32]
                                               [lo : (Ref Bytes)]
                                               [hi : (Ref Bytes)]
                                               [offset : u64]
                                               [limit : u64]) -> u64
  #:effects (TableNotFound KEmitKeySpan)
  (with-view ([ic root -> shared-deref (field indexes)])
    (index-chunk-scan-range-offset-span ic (zext u64 index-id) lo hi offset limit)))

(define-fn (db-root-idx-scan-range-offset-desc-span [root : (Ref (Shared DbRoot))]
                                                    [index-id : u32]
                                                    [lo : (Ref Bytes)]
                                                    [hi : (Ref Bytes)]
                                                    [offset : u64]
                                                    [limit : u64]) -> u64
  #:effects (TableNotFound KEmitKeySpan)
  (with-view ([ic root -> shared-deref (field indexes)])
    (index-chunk-scan-range-offset-desc-span ic (zext u64 index-id) lo hi offset limit)))

(define-fn (db-root-idx-range-edge-span [root : (Ref (Shared DbRoot))]
                                        [index-id : u32]
                                        [lo : (Ref Bytes)]
                                        [hi : (Ref Bytes)]
                                        [want-last : bool]) -> bool
  #:effects (TableNotFound KEmitKeySpan)
  (with-view ([ic root -> shared-deref (field indexes)])
    (index-chunk-range-edge-span ic (zext u64 index-id) lo hi want-last)))

(define-fn (db-root-idx-sample-stats [root : (Ref (Shared DbRoot))]
                                     [index-id : u32]
                                     [col0-desc : bool]) -> IdxSampleStats
  (with-view ([ic root -> shared-deref (field indexes)])
    (index-chunk-sample-stats ic (zext u64 index-id) col0-desc)))

(define-fn (db-root-lookup-index-info [root : (Ref (Shared DbRoot))] [index-id : u32]) -> OptIndexInfo
  (with-view ([ic root -> shared-deref (field indexes)])
    (index-chunk-lookup-info ic (zext u64 index-id))))

(define-fn (db-root-clone-index-tree [root : (Ref (Shared DbRoot))]
                                     [index-id : u32]) -> (Shared KBNode)
  #:effects (TableNotFound)
  (match (db-root-lookup-index-info root index-id)
    [(NoIndexInfo) (perform TableNotFound)]
    [(SomeIndexInfo _ep tr) tr]))

(define-fn (db-root-idx-scan-range-untracked [root : (Ref (Shared DbRoot))]
                                             [index-id : u32]
                                             [lo : (Ref Bytes)]
                                             [hi : (Ref Bytes)]) -> Unit
  #:effects (TableNotFound KEmitKv)
  (with-view ([ic root -> shared-deref (field indexes)])
    (index-chunk-scan-range-untracked ic (zext u64 index-id) lo hi)))

(define-fn (db-root-idx-scan-range-span-untracked [root : (Ref (Shared DbRoot))]
                                                  [index-id : u32]
                                                  [lo : (Ref Bytes)]
                                                  [hi : (Ref Bytes)]) -> Unit
  #:effects (TableNotFound KEmitKeySpan)
  (with-view ([ic root -> shared-deref (field indexes)])
    (index-chunk-scan-range-span-untracked ic (zext u64 index-id) lo hi)))

(define-fn (db-root-idx-first-in-range [root : (Ref (Shared DbRoot))]
                                       [index-id : u32]
                                       [lo : (Ref Bytes)]
                                       [hi : (Ref Bytes)]) -> KOptEntry
  #:effects (TableNotFound)
  (with-view ([ic root -> shared-deref (field indexes)])
    (index-chunk-first-in-range ic (zext u64 index-id) lo hi)))

(define-fn (db-root-idx-get-span-untracked [root : (Ref (Shared DbRoot))]
                                           [index-id : u32]
                                           [key : (Ref Bytes)]) -> bool
  #:effects (TableNotFound KEmitValSpan)
  (with-view ([ic root -> shared-deref (field indexes)])
    (index-chunk-get-span-untracked ic (zext u64 index-id) key)))

(define-fn (db-root-idx-scan-kv-span-untracked [root : (Ref (Shared DbRoot))]
                                               [index-id : u32]
                                               [lo : (Ref Bytes)]
                                               [hi : (Ref Bytes)]) -> Unit
  #:effects (TableNotFound KEmitKvSpan)
  (with-view ([ic root -> shared-deref (field indexes)])
    (index-chunk-scan-kv-span-untracked ic (zext u64 index-id) lo hi)))

(define-fn (db-root-idx-scan-all-kv-span-untracked [root : (Ref (Shared DbRoot))]
                                                   [index-id : u32]) -> Unit
  #:effects (TableNotFound KEmitKvSpan)
  (with-view ([ic root -> shared-deref (field indexes)])
    (index-chunk-scan-all-kv-span-untracked ic (zext u64 index-id))))

(define-fn (db-root-idx-scan-kv-offset-span [root : (Ref (Shared DbRoot))]
                                            [index-id : u32]
                                            [lo : (Ref Bytes)]
                                            [hi : (Ref Bytes)]
                                            [offset : u64]
                                            [limit : u64]) -> u64
  #:effects (TableNotFound KEmitKvSpan)
  (with-view ([ic root -> shared-deref (field indexes)])
    (index-chunk-scan-kv-offset-span ic (zext u64 index-id) lo hi offset limit)))

(define-fn (db-root-idx-scan-kv-offset-desc-span [root : (Ref (Shared DbRoot))]
                                                 [index-id : u32]
                                                 [lo : (Ref Bytes)]
                                                 [hi : (Ref Bytes)]
                                                 [offset : u64]
                                                 [limit : u64]) -> u64
  #:effects (TableNotFound KEmitKvSpan)
  (with-view ([ic root -> shared-deref (field indexes)])
    (index-chunk-scan-kv-offset-desc-span ic (zext u64 index-id) lo hi offset limit)))

(define-fn (db-root-idx-scan-all-kv-offset-span [root : (Ref (Shared DbRoot))]
                                                [index-id : u32]
                                                [offset : u64]
                                                [limit : u64]) -> u64
  #:effects (TableNotFound KEmitKvSpan)
  (with-view ([ic root -> shared-deref (field indexes)])
    (index-chunk-scan-all-kv-offset-span ic (zext u64 index-id) offset limit)))

(define-fn (db-root-idx-scan-all-kv-offset-desc-span [root : (Ref (Shared DbRoot))]
                                                     [index-id : u32]
                                                     [offset : u64]
                                                     [limit : u64]) -> u64
  #:effects (TableNotFound KEmitKvSpan)
  (with-view ([ic root -> shared-deref (field indexes)])
    (index-chunk-scan-all-kv-offset-desc-span ic (zext u64 index-id) offset limit)))

(define-fn (db-root-idx-range-edge-kv-span [root : (Ref (Shared DbRoot))]
                                           [index-id : u32]
                                           [lo : (Ref Bytes)]
                                           [hi : (Ref Bytes)]
                                           [want-last : bool]) -> bool
  #:effects (TableNotFound KEmitKvSpan)
  (with-view ([ic root -> shared-deref (field indexes)])
    (index-chunk-range-edge-kv-span ic (zext u64 index-id) lo hi want-last)))

(define-fn (db-root-idx-all-edge-kv-span [root : (Ref (Shared DbRoot))]
                                         [index-id : u32]
                                         [want-last : bool]) -> bool
  #:effects (TableNotFound KEmitKvSpan)
  (with-view ([ic root -> shared-deref (field indexes)])
    (index-chunk-all-edge-kv-span ic (zext u64 index-id) want-last)))

(define-fn (db-root-create-table-with-epoch [root : (Ref (Shared DbRoot))]
                                            [name : (Ref Bytes)]
                                            [schema-blob : (Ref Bytes)]
                                            [ver : u64]
                                            [epoch : u64]) -> (Shared DbRoot)
  (let ([existing (db-root-find-table root name)])
    (if (>= existing 0)
        (shared-clone root)
        (with-view ([r  (shared-deref root)]
                    [tc r -> (field tables)])
          (let* ([free-idx (table-chunk-find-free tc 0)]
                 [dst      (db-root-clone-struct root ver (field r next-rowid))])
            (set-field! dst table-count (+ (field r table-count) 1))
            (let-view #:mut ([dtc (field dst tables)])
              (table-chunk-set-slot! dtc
                                     free-idx
                                     (TableSlot #t
                                                (trunc u32 free-idx)
                                                (if (= epoch 0) 1 epoch)
                                                (bytes-clone name)
                                                (bytes-clone schema-blob)
                                                (btree-empty))))
            (share dst))))))

(define-fn (db-root-create-table [root : (Ref (Shared DbRoot))]
                                 [name : (Ref Bytes)]
                                 [schema-blob : (Ref Bytes)]
                                 [ver : u64]) -> (Shared DbRoot)
  (db-root-create-table-with-epoch root name schema-blob ver (if (= ver 0) 1 ver)))

;; Create or overwrite a table slot at an explicit `table-id` (used for WAL replay).
(define-fn (db-root-create-table-at [root : (Ref (Shared DbRoot))]
                                    [table-id : u32]
                                    [name : (Ref Bytes)]
                                    [schema-blob : (Ref Bytes)]
                                    [ver : u64]
                                    [epoch : u64]) -> (Shared DbRoot)
  (let ([was-active (db-root-table-active? root table-id)])
    (with-view ([r (shared-deref root)])
      (let ([dst (db-root-clone-struct root ver (field r next-rowid))])
        (unless was-active
          (set-field! dst table-count (+ (field r table-count) 1)))
        (let-view #:mut ([tc (field dst tables)])
          (table-chunk-set-slot! tc
                                 (zext u64 table-id)
                                 (TableSlot #t
                                            table-id
                                            (if (= epoch 0) 1 epoch)
                                            (bytes-clone name)
                                            (bytes-clone schema-blob)
                                            (btree-empty))))
        (share dst)))))

;; Drop a table by name and atomically deactivate all indexes belonging to that table.
(define-fn (db-root-drop-table [root : (Ref (Shared DbRoot))]
                               [name : (Ref Bytes)]
                               [ver : u64]) -> (Shared DbRoot)
  (let ([found (db-root-find-table root name)])
    (if (< found 0)
        (shared-clone root)
        (with-view ([r (shared-deref root)])
          (let* ([tid    (trunc u32 found)]
                 [idx    (zext u64 tid)]
                 [old-tc (field r table-count)]
                 [dst    (db-root-clone-struct root ver (field r next-rowid))])
            (set-field! dst table-count (if (> old-tc 0) (- old-tc 1) 0))
            (let-view #:mut ([tc (field dst tables)])
              (table-chunk-set-slot! tc idx (TableSlot #f 0 0 (bytes-empty) (bytes-empty) (btree-empty))))
            (let ([dropped-idxs
                   (let-view #:mut ([ic (field dst indexes)])
                     (index-chunk-drop-for-table! ic tid))])
              (let ([old-ic (field dst index-count)])
                (set-field! dst index-count (if (>= old-ic dropped-idxs) (- old-ic dropped-idxs) 0))))
            (share dst))))))

(define-fn (db-root-update-schema [root : (Ref (Shared DbRoot))]
                                  [table-id : u32]
                                  [schema-blob : (Ref Bytes)]
                                  [ver : u64]) -> (Shared DbRoot)
  (db-root-update-schema-with-epoch root table-id schema-blob ver 0))

(define-fn (db-root-update-schema-with-epoch [root : (Ref (Shared DbRoot))]
                                             [table-id : u32]
                                             [schema-blob : (Ref Bytes)]
                                             [ver : u64] [epoch : u64]) -> (Shared DbRoot)
  (if (not (db-root-table-active? root table-id))
      (shared-clone root)
      (let ([dst (with-view ([r (shared-deref root)])
                   (db-root-clone-struct root ver (field r next-rowid)))])
        (db-root-set-table-epoch! dst table-id epoch)
        (let-view #:mut ([tc (field dst tables)])
          (let ([_ok (table-chunk-update-schema! tc (zext u64 table-id) schema-blob)])
            (void)))
        (share dst))))

(define-fn (db-root-create-index-with-sql-epoch [root : (Ref (Shared DbRoot))]
                                                [table-id : u32]
                                                [name : (Ref Bytes)]
                                                [sql : (Ref Bytes)]
                                                [ver : u64]
                                                [epoch : u64]
                                                [table-epoch : u64]) -> (Shared DbRoot)
  (let ([existing (db-root-find-index root name)])
    (if (>= existing 0)
        (shared-clone root)
        (with-view ([r  (shared-deref root)]
                    [ic r -> (field indexes)])
          (let* ([free-idx (index-chunk-find-free ic 0)]
                 [dst      (db-root-clone-struct root ver (field r next-rowid))])
            (db-root-set-table-epoch! dst table-id table-epoch)
            (set-field! dst index-count (+ (field r index-count) 1))
            (let-view #:mut ([dic (field dst indexes)])
              (index-chunk-set-slot! dic
                                     free-idx
                                     (IndexSlot #t
                                                (trunc u32 free-idx)
                                                (if (= epoch 0) 1 epoch)
                                                table-id
                                                (trunc u8 0)
                                                (bytes-clone name)
                                                (bytes-clone sql)
                                                (kbtree-empty))))
            (share dst))))))

(define-fn (db-root-create-index-with-epoch [root : (Ref (Shared DbRoot))]
                                            [table-id : u32]
                                            [name : (Ref Bytes)]
                                            [ver : u64]
                                            [epoch : u64]) -> (Shared DbRoot)
  (let ([esql (bytes-empty)])
    (db-root-create-index-with-sql-epoch root table-id name esql ver epoch 0)))

(define-fn (db-root-drop-index [root : (Ref (Shared DbRoot))]
                               [name : (Ref Bytes)]
                               [ver : u64] [table-epoch : u64]) -> (Shared DbRoot)
  (let ([found (db-root-find-index root name)])
    (if (< found 0)
        (shared-clone root)
        (with-view ([r (shared-deref root)])
          (let* ([idx    (zext u64 (trunc u32 found))]
                 [old-ic (field r index-count)]
                 [dst    (db-root-clone-struct root ver (field r next-rowid))])
            (db-root-set-table-epoch! dst (trunc u32 (db-root-index-table-id root (trunc u32 found))) table-epoch)
            (set-field! dst index-count (if (> old-ic 0) (- old-ic 1) 0))
            (let-view #:mut ([ic (field dst indexes)])
              (index-chunk-set-slot! ic idx (IndexSlot #f 0 0 0 (trunc u8 0) (bytes-empty) (bytes-empty) (kbtree-empty))))
            (share dst))))))

;; ============================================================================
;; Paged DbRoot Wrappers & On-Disk CoW Catalog Reconstruction
;; ============================================================================

(define-fn (db-root-get-untracked-paged [root : (Ref (Shared DbRoot))]
                                        [table-id : u32]
                                        [key : i64]) -> OptBytes
  #:effects (LoadBNode)
  (with-view ([tc root -> shared-deref (field tables)])
    (table-chunk-get-untracked-paged tc (zext u64 table-id) key)))

(define-fn (db-root-get-span-untracked-paged [root : (Ref (Shared DbRoot))]
                                             [table-id : u32]
                                             [key : i64]) -> bool
  #:effects (EmitValSpan TableNotFound LoadBNode)
  (with-view ([tc root -> shared-deref (field tables)])
    (table-chunk-get-span-untracked-paged tc (zext u64 table-id) key)))

(define-fn (db-root-get-span-untracked-cow-fast [root : (Ref (Shared DbRoot))]
                                                [nc : (Ref (NodeCache BNode))]
                                                [table-id : u32]
                                                [key : i64]) -> bool
  #:effects (EmitValSpan TableNotFound LoadBNode)
  (with-view ([tc root -> shared-deref (field tables)])
    (table-chunk-get-span-untracked-cow-fast tc nc (zext u64 table-id) key)))

(define-fn (db-root-get-span-paged [root : (Ref (Shared DbRoot))]
                                   [table-id : u32]
                                   [key : i64]) -> bool
  #:effects (Track EmitValSpan TableNotFound LoadBNode)
  (with-view ([tc root -> shared-deref (field tables)])
    (table-chunk-get-span-paged tc (zext u64 table-id) key)))

(define-fn (db-root-scan-range-span-untracked-paged [root : (Ref (Shared DbRoot))]
                                                    [table-id : u32]
                                                    [lo : i64]
                                                    [hi : i64]) -> Unit
  #:effects (EmitKvSpan TableNotFound LoadBNode)
  (with-view ([tc root -> shared-deref (field tables)])
    (table-chunk-scan-range-span-untracked-paged tc (zext u64 table-id) lo hi)))

(define-fn (db-root-scan-range-span-untracked-cow-fast [root : (Ref (Shared DbRoot))]
                                                       [nc : (Ref (NodeCache BNode))]
                                                       [table-id : u32]
                                                       [lo : i64]
                                                       [hi : i64]) -> Unit
  #:effects (EmitKvSpan TableNotFound LoadBNode)
  (with-view ([tc root -> shared-deref (field tables)])
    (table-chunk-scan-range-span-untracked-cow-fast tc nc (zext u64 table-id) lo hi)))

(define-fn (db-root-scan-range-span-untracked-prefetch-paged [root : (Ref (Shared DbRoot))]
                                                             [table-id : u32]
                                                             [lo : i64]
                                                             [hi : i64]) -> Unit
  #:effects (EmitKvSpan TableNotFound LoadBNode PrefetchBPage)
  (with-view ([tc root -> shared-deref (field tables)])
    (table-chunk-scan-range-span-untracked-prefetch-paged tc (zext u64 table-id) lo hi)))

(define-fn (db-root-prefetch-key-cached [root : (Ref (Shared DbRoot))]
                                        [table-id : u32]
                                        [key : i64]) -> Unit
  #:effects (PeekBNode PrefetchBPage)
  (with-view ([tc root -> shared-deref (field tables)])
    (table-chunk-prefetch-key-cached tc (zext u64 table-id) key)))

(define-fn (db-root-scan-range-span-paged [root : (Ref (Shared DbRoot))]
                                          [table-id : u32]
                                          [lo : i64]
                                          [hi : i64]) -> Unit
  #:effects (TrackRange EmitKvSpan TableNotFound LoadBNode)
  (with-view ([tc root -> shared-deref (field tables)])
    (table-chunk-scan-range-span-paged tc (zext u64 table-id) lo hi)))

(define-fn (db-root-table-range-count-paged [root : (Ref (Shared DbRoot))]
                                            [table-id : u32]
                                            [lo : i64]
                                            [hi : i64]) -> u64
  #:effects (TableNotFound LoadBNode)
  (with-view ([tc root -> shared-deref (field tables)])
    (table-chunk-range-count-paged tc (zext u64 table-id) lo hi)))

(define-fn (db-root-table-nth-span-paged [root : (Ref (Shared DbRoot))]
                                         [table-id : u32]
                                         [k : u64]) -> bool
  #:effects (TableNotFound EmitKvSpan LoadBNode)
  (with-view ([tc root -> shared-deref (field tables)])
    (table-chunk-nth-span-paged tc (zext u64 table-id) k)))

(define-fn (db-root-table-scan-range-offset-span-untracked-paged [root : (Ref (Shared DbRoot))]
                                                                 [table-id : u32]
                                                                 [lo : i64]
                                                                 [hi : i64]
                                                                 [offset : u64]
                                                                 [limit : u64]) -> u64
  #:effects (TableNotFound EmitKvSpan LoadBNode)
  (with-view ([tc root -> shared-deref (field tables)])
    (table-chunk-scan-range-offset-span-untracked-paged tc (zext u64 table-id) lo hi offset limit)))

(define-fn (db-root-table-scan-range-offset-desc-span-untracked-paged [root : (Ref (Shared DbRoot))]
                                                                      [table-id : u32]
                                                                      [lo : i64]
                                                                      [hi : i64]
                                                                      [offset : u64]
                                                                      [limit : u64]) -> u64
  #:effects (TableNotFound EmitKvSpan LoadBNode)
  (with-view ([tc root -> shared-deref (field tables)])
    (table-chunk-scan-range-offset-desc-span-untracked-paged tc (zext u64 table-id) lo hi offset limit)))

(define-fn (db-root-table-range-edge-span-untracked-paged [root : (Ref (Shared DbRoot))]
                                                          [table-id : u32]
                                                          [lo : i64]
                                                          [hi : i64]
                                                          [want-last : bool]) -> bool
  #:effects (TableNotFound EmitKvSpan LoadBNode)
  (with-view ([tc root -> shared-deref (field tables)])
    (table-chunk-range-edge-span-untracked-paged tc (zext u64 table-id) lo hi want-last)))

(define-fn (db-root-idx-range-count-paged [root : (Ref (Shared DbRoot))]
                                          [index-id : u32]
                                          [lo : (Ref Bytes)]
                                          [hi : (Ref Bytes)]) -> u64
  #:effects (TableNotFound LoadKBNode)
  (with-view ([ic root -> shared-deref (field indexes)])
    (index-chunk-range-count-paged ic (zext u64 index-id) lo hi)))

(define-fn (db-root-idx-scan-range-offset-span-paged [root : (Ref (Shared DbRoot))]
                                                     [index-id : u32]
                                                     [lo : (Ref Bytes)]
                                                     [hi : (Ref Bytes)]
                                                     [offset : u64]
                                                     [limit : u64]) -> u64
  #:effects (TableNotFound KEmitKeySpan LoadKBNode)
  (with-view ([ic root -> shared-deref (field indexes)])
    (index-chunk-scan-range-offset-span-paged ic (zext u64 index-id) lo hi offset limit)))

(define-fn (db-root-idx-scan-range-offset-desc-span-paged [root : (Ref (Shared DbRoot))]
                                                          [index-id : u32]
                                                          [lo : (Ref Bytes)]
                                                          [hi : (Ref Bytes)]
                                                          [offset : u64]
                                                          [limit : u64]) -> u64
  #:effects (TableNotFound KEmitKeySpan LoadKBNode)
  (with-view ([ic root -> shared-deref (field indexes)])
    (index-chunk-scan-range-offset-desc-span-paged ic (zext u64 index-id) lo hi offset limit)))

(define-fn (db-root-idx-range-edge-span-paged [root : (Ref (Shared DbRoot))]
                                              [index-id : u32]
                                              [lo : (Ref Bytes)]
                                              [hi : (Ref Bytes)]
                                              [want-last : bool]) -> bool
  #:effects (TableNotFound KEmitKeySpan LoadKBNode)
  (with-view ([ic root -> shared-deref (field indexes)])
    (index-chunk-range-edge-span-paged ic (zext u64 index-id) lo hi want-last)))

(define-fn (db-root-idx-sample-stats-paged [root : (Ref (Shared DbRoot))]
                                           [index-id : u32]
                                           [col0-desc : bool]) -> IdxSampleStats
  #:effects (LoadKBNode)
  (with-view ([ic root -> shared-deref (field indexes)])
    (index-chunk-sample-stats-paged ic (zext u64 index-id) col0-desc)))

(define-fn (db-root-idx-scan-range-untracked-paged [root : (Ref (Shared DbRoot))]
                                                   [index-id : u32]
                                                   [lo : (Ref Bytes)]
                                                   [hi : (Ref Bytes)]) -> Unit
  #:effects (TableNotFound KEmitKv LoadKBNode)
  (with-view ([ic root -> shared-deref (field indexes)])
    (index-chunk-scan-range-untracked-paged ic (zext u64 index-id) lo hi)))

(define-fn (db-root-idx-scan-range-span-untracked-paged [root : (Ref (Shared DbRoot))]
                                                        [index-id : u32]
                                                        [lo : (Ref Bytes)]
                                                        [hi : (Ref Bytes)]) -> Unit
  #:effects (TableNotFound KEmitKeySpan LoadKBNode)
  (with-view ([ic root -> shared-deref (field indexes)])
    (index-chunk-scan-range-span-untracked-paged ic (zext u64 index-id) lo hi)))

(define-fn (db-root-idx-scan-range-span-untracked-cow-fast [root : (Ref (Shared DbRoot))]
                                                           [nc : (Ref (NodeCache KBNode))]
                                                           [index-id : u32]
                                                           [lo : (Ref Bytes)]
                                                           [hi : (Ref Bytes)]) -> Unit
  #:effects (TableNotFound KEmitKeySpan LoadKBNode)
  (with-view ([ic root -> shared-deref (field indexes)])
    (index-chunk-scan-range-span-untracked-cow-fast ic nc (zext u64 index-id) lo hi)))

(define-fn (db-root-idx-first-in-range-paged [root : (Ref (Shared DbRoot))]
                                             [index-id : u32]
                                             [lo : (Ref Bytes)]
                                             [hi : (Ref Bytes)]) -> KOptEntry
  #:effects (TableNotFound LoadKBNode)
  (with-view ([ic root -> shared-deref (field indexes)])
    (index-chunk-first-in-range-paged ic (zext u64 index-id) lo hi)))

(define-fn (db-root-idx-first-in-range-cow-fast [root : (Ref (Shared DbRoot))]
                                                [nc : (Ref (NodeCache KBNode))]
                                                [index-id : u32]
                                                [lo : (Ref Bytes)]
                                                [hi : (Ref Bytes)]) -> KOptEntry
  #:effects (TableNotFound LoadKBNode)
  (with-view ([ic root -> shared-deref (field indexes)])
    (index-chunk-first-in-range-cow-fast ic nc (zext u64 index-id) lo hi)))

(define-fn (db-root-idx-scan-key-blocks-paged [root : (Ref (Shared DbRoot))]
                                              [index-id : u32]
                                              [lo : (Ref Bytes)]
                                              [hi : (Ref Bytes)]) -> u64
  #:effects (TableNotFound KEmitKeyBlock LoadKBNode)
  (with-view ([ic root -> shared-deref (field indexes)])
    (index-chunk-scan-key-blocks-paged ic (zext u64 index-id) lo hi)))

(define-fn (db-root-idx-get-span-untracked-paged [root : (Ref (Shared DbRoot))]
                                                 [index-id : u32]
                                                 [key : (Ref Bytes)]) -> bool
  #:effects (TableNotFound KEmitValSpan LoadKBNode)
  (with-view ([ic root -> shared-deref (field indexes)])
    (index-chunk-get-span-untracked-paged ic (zext u64 index-id) key)))

(define-fn (db-root-idx-get-span-untracked-cow-fast [root : (Ref (Shared DbRoot))]
                                                    [nc : (Ref (NodeCache KBNode))]
                                                    [index-id : u32]
                                                    [key : (Ref Bytes)]) -> bool
  #:effects (TableNotFound KEmitValSpan LoadKBNode)
  (with-view ([ic root -> shared-deref (field indexes)])
    (index-chunk-get-span-untracked-cow-fast ic nc (zext u64 index-id) key)))

(define-fn (db-root-idx-prefetch-key-cached [root : (Ref (Shared DbRoot))]
                                            [index-id : u32]
                                            [key : (Ref Bytes)]) -> Unit
  #:effects (PeekKBNode PrefetchKBPage)
  (with-view ([ic root -> shared-deref (field indexes)])
    (index-chunk-prefetch-key-cached ic (zext u64 index-id) key)))

(define-fn (db-root-idx-scan-kv-span-untracked-paged [root : (Ref (Shared DbRoot))]
                                                     [index-id : u32]
                                                     [lo : (Ref Bytes)]
                                                     [hi : (Ref Bytes)]) -> Unit
  #:effects (TableNotFound KEmitKvSpan LoadKBNode)
  (with-view ([ic root -> shared-deref (field indexes)])
    (index-chunk-scan-kv-span-untracked-paged ic (zext u64 index-id) lo hi)))

(define-fn (db-root-idx-scan-kv-span-untracked-cow-fast [root : (Ref (Shared DbRoot))]
                                                        [nc : (Ref (NodeCache KBNode))]
                                                        [index-id : u32]
                                                        [lo : (Ref Bytes)]
                                                        [hi : (Ref Bytes)]) -> Unit
  #:effects (TableNotFound KEmitKvSpan LoadKBNode)
  (with-view ([ic root -> shared-deref (field indexes)])
    (index-chunk-scan-kv-span-untracked-cow-fast ic nc (zext u64 index-id) lo hi)))

(define-fn (db-root-idx-scan-all-kv-span-untracked-paged [root : (Ref (Shared DbRoot))]
                                                         [index-id : u32]) -> Unit
  #:effects (TableNotFound KEmitKvSpan LoadKBNode)
  (with-view ([ic root -> shared-deref (field indexes)])
    (index-chunk-scan-all-kv-span-untracked-paged ic (zext u64 index-id))))

(define-fn (db-root-idx-scan-all-kv-span-untracked-cow-fast [root : (Ref (Shared DbRoot))]
                                                            [nc : (Ref (NodeCache KBNode))]
                                                            [index-id : u32]) -> Unit
  #:effects (TableNotFound KEmitKvSpan LoadKBNode)
  (with-view ([ic root -> shared-deref (field indexes)])
    (index-chunk-scan-all-kv-span-untracked-cow-fast ic nc (zext u64 index-id))))

(define-fn (db-root-idx-scan-kv-offset-span-paged [root : (Ref (Shared DbRoot))]
                                                  [index-id : u32]
                                                  [lo : (Ref Bytes)]
                                                  [hi : (Ref Bytes)]
                                                  [offset : u64]
                                                  [limit : u64]) -> u64
  #:effects (TableNotFound KEmitKvSpan LoadKBNode)
  (with-view ([ic root -> shared-deref (field indexes)])
    (index-chunk-scan-kv-offset-span-paged ic (zext u64 index-id) lo hi offset limit)))

(define-fn (db-root-idx-scan-kv-offset-desc-span-paged [root : (Ref (Shared DbRoot))]
                                                       [index-id : u32]
                                                       [lo : (Ref Bytes)]
                                                       [hi : (Ref Bytes)]
                                                       [offset : u64]
                                                       [limit : u64]) -> u64
  #:effects (TableNotFound KEmitKvSpan LoadKBNode)
  (with-view ([ic root -> shared-deref (field indexes)])
    (index-chunk-scan-kv-offset-desc-span-paged ic (zext u64 index-id) lo hi offset limit)))

(define-fn (db-root-idx-scan-all-kv-offset-span-paged [root : (Ref (Shared DbRoot))]
                                                      [index-id : u32]
                                                      [offset : u64]
                                                      [limit : u64]) -> u64
  #:effects (TableNotFound KEmitKvSpan LoadKBNode)
  (with-view ([ic root -> shared-deref (field indexes)])
    (index-chunk-scan-all-kv-offset-span-paged ic (zext u64 index-id) offset limit)))

(define-fn (db-root-idx-scan-all-kv-offset-desc-span-paged [root : (Ref (Shared DbRoot))]
                                                           [index-id : u32]
                                                           [offset : u64]
                                                           [limit : u64]) -> u64
  #:effects (TableNotFound KEmitKvSpan LoadKBNode)
  (with-view ([ic root -> shared-deref (field indexes)])
    (index-chunk-scan-all-kv-offset-desc-span-paged ic (zext u64 index-id) offset limit)))

(define-fn (db-root-idx-range-edge-kv-span-paged [root : (Ref (Shared DbRoot))]
                                                 [index-id : u32]
                                                 [lo : (Ref Bytes)]
                                                 [hi : (Ref Bytes)]
                                                 [want-last : bool]) -> bool
  #:effects (TableNotFound KEmitKvSpan LoadKBNode)
  (with-view ([ic root -> shared-deref (field indexes)])
    (index-chunk-range-edge-kv-span-paged ic (zext u64 index-id) lo hi want-last)))

(define-fn (db-root-idx-all-edge-kv-span-paged [root : (Ref (Shared DbRoot))]
                                               [index-id : u32]
                                               [want-last : bool]) -> bool
  #:effects (TableNotFound KEmitKvSpan LoadKBNode)
  (with-view ([ic root -> shared-deref (field indexes)])
    (index-chunk-all-edge-kv-span-paged ic (zext u64 index-id) want-last)))

;; Recreate the dirty paths and the exact set of displaced page heads. A
;; read error here must abort the entire load, never install a partial tree.
(define-fn (db-root-replay-delta! [cp : (Ref CowPager)] [dst : (Mut DbRoot)]
                                  [hdr : (Ref CowMetaHdr)]) -> Unit
  #:effects (DiskIO Corrupt)
  (let ([rp (vec-new #:types (u64))])
    (handle
      (handle
        (cow-delta-replay hdr)
        [(ReplayDelta idx? del? id k data val ver)
         (let ([slot (zext u64 id)])
           (if idx?
               (let-view #:mut ([ic (field dst indexes)])
                 (unless (index-chunk-active? ic slot) (perform Corrupt))
                 (index-chunk-apply-write-paged! ic slot del? data k val ver))
               (let-view #:mut ([tc (field dst tables)])
                 (unless (table-chunk-active? tc slot) (perform Corrupt))
                 (table-chunk-apply-write-paged! tc slot del? k data ver))))])
      [(LoadBNode pid txid)
       (handle (cow-pager-load-bnode cp pid txid) [(PageDiskIO) (perform DiskIO)])]
      [(LoadKBNode pid txid)
       (handle (cow-pager-load-kbnode cp pid txid) [(PageDiskIO) (perform DiskIO)])]
      [(RetireBPage pid) (when (>= pid 2) (vec-push! rp pid))]
      [(RetireKBPage pid) (when (>= pid 2) (vec-push! rp pid))])
    (set-field! dst deferred rp)))

;; Reconstruct the lazy catalog, loading only paths touched by its delta.
;; `lineage` is the caller's claim about where the root belongs: the live root's
;; lineage when reloading the branch the engine is on, a new one when switching.
(define-fn (db-root-from-cow-catalog [cp : (Ref CowPager)] [hdr : (Ref CowMetaHdr)]
                                     [cat : (Ref CowCatalogData)]
                                     [lineage : u64]) -> (Shared DbRoot)
  #:effects (DiskIO Corrupt)
  (let* ([tcnt (with-view ([ts cat -> tables])  (vec-len ts))]
         [icnt (with-view ([is cat -> indexes]) (vec-len is))]
         [dst  (DbRoot (field hdr txid)
                       (if (> (field hdr next-rowid) 0) (field hdr next-rowid) 1)
                       (trunc u32 tcnt)
                       (table-chunk-empty)
                       (trunc u32 icnt)
                       (index-chunk-empty)
                       (vec-new #:types (u64))
                       lineage)])
    (with-view ([ts cat -> tables])
      (vec-with-slice #:types (CowCatalogTable Unit) ts
        (lambda ([s : (Ref (Slice CowCatalogTable n))] [n : u64])
          (for-index ([i n])
            (with-view ([t s -> (slice-at i)])
              (let* ([tid   (field t table-id)]
                     [tep   (field t table-epoch)]
                     [rpid  (field t root-pid)]
                     [rtxid (field t root-txid)]
                     [rcnt  (field t root-count)]
                     [rmver (field t root-max-ver)]
                     [nm    (let-view ([nb (field t name)]) (bytes-clone nb))]
                     [sc    (let-view ([sb (field t schema-blob)]) (bytes-clone sb))]
                     [tr    (if (>= rpid 2)
                                (btree-make-ondisk rpid rtxid rcnt rmver)
                                (btree-empty-with-ver rmver))])
                (let-view #:mut ([tc (field dst tables)])
                  (table-chunk-set-slot! tc (zext u64 tid)
                                         (TableSlot #t tid (if (= tep 0) 1 tep) nm sc tr)))))))))
    (with-view ([is cat -> indexes])
      (vec-with-slice #:types (CowCatalogIndex Unit) is
        (lambda ([s : (Ref (Slice CowCatalogIndex n))] [n : u64])
          (for-index ([i n])
            (with-view ([ix s -> (slice-at i)])
              (let* ([iid   (field ix index-id)]
                     [iep   (field ix index-epoch)]
                     [tid   (field ix table-id)]
                     [flg   (field ix flags)]
                     [rpid  (field ix root-pid)]
                     [rtxid (field ix root-txid)]
                     [rcnt  (field ix root-count)]
                     [rmver (field ix root-max-ver)]
                     [nm    (let-view ([nb (field ix name)]) (bytes-clone nb))]
                     [sq    (let-view ([sb (field ix sql)]) (bytes-clone sb))]
                     [tr    (if (>= rpid 2)
                                (kbtree-make-ondisk rpid rtxid rcnt rmver)
                                (kbtree-empty-with-ver rmver))])
                (let-view #:mut ([ic (field dst indexes)])
                  (index-chunk-set-slot! ic (zext u64 iid)
                                         (IndexSlot #t iid (if (= iep 0) 1 iep) tid flg nm sq tr)))))))))
    (when (let-view ([d (field hdr delta)]) (> (bytes-len d) 0))
      (db-root-replay-delta! cp dst hdr))
    (share dst)))

;; ============================================================================
;; DbEngine Lifecycle, Wait-Free Root Access & Atomic Stats
;; ============================================================================

;; O(1) wait-free check: returns 1 if `__mvcc_repl_slots` exists and has >= 1 row in `root`, else 0.
;; Uses `table-chunk-tree-count` which reads cached `BOnDisk.count` without any disk/S3 I/O!
(define-fn (db-root-repl-active-flag [root : (Ref (Shared DbRoot))]) -> u64
  (let ([sn (repl-name-slots)])
    (let ([tid (db-root-find-table root sn)])
      (if (< tid 0)
          0
          (let ([cnt (with-view ([tc root -> shared-deref (field tables)])
                       (table-chunk-tree-count tc (zext u64 tid)))])
            (if (> cnt 0) 1 0))))))

(define-fn (db-engine-repl-active? [eng : (Ref DbEngine)]) -> bool
  (!= (atomic-load (field eng repl-active) #:order relaxed) 0))
(define-fn (db-engine-new) -> DbEngine
  (DbEngine (atomic-ptr-new (db-root-empty))
            (atomic-u64-new 0)
            (atomic-u64-new 0)
            (cow-vec-empty)
            (atomic-u64-new 0)
            (atomic-u64-new 0)
            (atomic-u64-new 1)
            (atomic-u64-new 1)
            (atomic-u64-new 1)
            (atomic-u64-new 1)
            (atomic-u64-new (+ (LINEAGE_INITIAL) 1))
            (atomic-u64-new 0)
            (atomic-u64-new 0)
            (atomic-u64-new 0)
            (atomic-u64-new 0)
            (mutex-new (local-branch-store-empty))))

;; Open or create a Path B LMDB-style multi-process shared on-disk CoW `DbEngine`
;; backed by 4 KiB CRC32 pages, `.shm` cross-process reader table, and a configurable
;; 4-way set-associative `PageCache` (`cache-sets * 4` resident 4 KiB slots).
(define-fn (db-engine-open-cow-ex [path : (Ref Bytes)] [cache-sets : u64] [read-only? : bool]) -> DbEngine
  #:effects (DiskIO Corrupt SqliteFormat)
  (let* ([cp     (cow-pager-open-ex path cache-sets read-only?)]
         [shm    (cow-pager-shm-handle cp)]
         [tx0    (cow-pager-txid cp)]
         [shm-v  (if (!= shm 0) (sqlite_shm_commit_seq shm) 0)]
         [pin-v  (if (> shm-v tx0) shm-v tx0)]
         [_pin   (cow-pin-reload cp pin-v)]
         [meta   (if (and (!= shm 0) (> (sqlite_shm_commit_seq shm) tx0))
                     (cow-pager-read-latest-meta cp)
                     (cow-pager-current-meta-snapshot cp))]
         [cat  (with-view ([hdr (field meta hdr)])
                 (handle
                   (cow-pager-load-catalog cp (field hdr catalog-pid) (field hdr catalog-txid))
                   [(PageDiskIO) (perform DiskIO)]))]
         [root (with-view ([hdr (field meta hdr)])
                 (db-root-from-cow-catalog cp hdr cat (LINEAGE_INITIAL)))]
         [nrid (with-view ([hdr (field meta hdr)])
                 (if (> (field hdr next-rowid) 0) (field hdr next-rowid) 1))]
         [ntep (with-view ([hdr (field meta hdr)])
                 (if (> (field hdr next-table-epoch) 0) (field hdr next-table-epoch) 1))]
         [niep (with-view ([hdr (field meta hdr)])
                 (if (> (field hdr next-index-epoch) 0) (field hdr next-index-epoch) 1))])
    (let ([root-ver (db-root-commit-seq root)]
          [ract     (db-root-repl-active-flag root)])
      (when (!= (cow-pager-txid cp) root-ver)
        (cow-pager-sync-meta! cp meta))
      (DbEngine (atomic-ptr-new root)
                (atomic-u64-new root-ver)
                (atomic-u64-new 0)
                (cow-vec-some (share cp))
                (atomic-u64-new ract)
                (atomic-u64-new 0)
                (atomic-u64-new 1)
                (atomic-u64-new nrid)
                (atomic-u64-new ntep)
                (atomic-u64-new niep)
                (atomic-u64-new (+ (LINEAGE_INITIAL) 1))
                (atomic-u64-new 0)
                (atomic-u64-new 0)
                (atomic-u64-new 0)
                (atomic-u64-new 0)
                (mutex-new (local-branch-store-empty))))))

(define-fn (db-engine-open-cow [path : (Ref Bytes)] [cache-sets : u64]) -> DbEngine
  #:effects (DiskIO Corrupt SqliteFormat)
  (db-engine-open-cow-ex path cache-sets #f))

(define-fn (db-engine-is-cow? [eng : (Ref DbEngine)]) -> bool
  (let-view ([cv (field eng cow-pager)])
    (cow-vec-is-cow? cv)))

(define-fn (db-engine-is-object? [eng : (Ref DbEngine)]) -> bool
  (let-view ([cv (field eng cow-pager)])
    (cow-vec-is-object? cv)))

;; Open or initialize a `DbEngine` backed by a pre-opened `sqlite_obj_*` handle (takes ownership).
(define-fn (db-engine-open-object-handle [obj-handle : i64] [cache-sets : u64]) -> DbEngine
  #:effects (DiskIO Corrupt)
  (handle
    (let* ([cp   (cow-pager-open-object-handle obj-handle cache-sets)]
           [cat  (handle
                   (cow-pager-load-catalog-obj cp (cow-pager-catalog-pid cp) (cow-pager-catalog-txid cp))
                   [(PageDiskIO) (perform DiskIO)])]
           [hdr  (let-view ([cm (field cp cur-meta)]) (cow-meta-atoms-load cm))]
           [root (db-root-from-cow-catalog cp hdr cat (LINEAGE_INITIAL))]
           [nrid (if (> (field hdr next-rowid) 0) (field hdr next-rowid) 1)]
           [ntep (if (> (field hdr next-table-epoch) 0) (field hdr next-table-epoch) 1)]
           [niep (if (> (field hdr next-index-epoch) 0) (field hdr next-index-epoch) 1)])
      (let ([root-ver (db-root-commit-seq root)]
            [ract     (db-root-repl-active-flag root)])
        (DbEngine (atomic-ptr-new root)
                  (atomic-u64-new root-ver)
                  (atomic-u64-new 0)
                  (cow-vec-some (share cp))
                  (atomic-u64-new ract)
                  (atomic-u64-new 0)
                  (atomic-u64-new 1)
                  (atomic-u64-new nrid)
                  (atomic-u64-new ntep)
                  (atomic-u64-new niep)
                  (atomic-u64-new (+ (LINEAGE_INITIAL) 1))
                  (atomic-u64-new 0)
                  (atomic-u64-new 0)
                  (atomic-u64-new 0)
                  (atomic-u64-new 0)
                  (mutex-new (local-branch-store-empty)))))
    [(SuspendWait _tok) 0]))

;; Open or initialize a `DbEngine` backed by an `s3://...` or `mem://...` object-storage URI.
(define-fn (db-engine-open-object-uri [uri : (Ref Bytes)] [cache-sets : u64]) -> DbEngine
  #:effects (DiskIO Corrupt)
  (let ([h (sqlite-obj-open-uri uri)])
    (when (<= h 0)
      (perform DiskIO))
    (db-engine-open-object-handle h cache-sets)))

(define-fn (db-engine-cow-shm [eng : (Ref DbEngine)]) -> i64
  (let-view ([cv (field eng cow-pager)])
    (cow-vec-shm cv)))

(define-fn (db-engine-cow-read-only? [eng : (Ref DbEngine)]) -> bool
  (let-view ([cv (field eng cow-pager)])
    (cow-vec-read-only? cv)))

;; Internal helper: atomically publish a new `(Shared DbRoot)`, sync `repl-active`, and retire the old root.
;; Swaps `root-ptr` BEFORE updating `local-commit-seq` (release) so readers seeing `ver`
;; via acquire are guaranteed to see the corresponding (or newer) `DbRoot`.
;; `new-root` must descend from the live root or carry a newly allocated lineage. Other
;; modules only get `db-engine-publish-diverged-root!`, which is why this is not exported.
(define-fn (db-engine-publish-root! [eng : (Ref DbEngine)] [new-root : (Shared DbRoot)]) -> Unit
  (let* ([ver  (db-root-commit-seq new-root)]
         [ract (db-root-repl-active-flag new-root)]
         [old  (atomic-shared-swap! (field eng root-ptr) new-root)])
    (atomic-store! (field eng repl-active) ract #:order release)
    (atomic-store! (field eng local-commit-seq) ver #:order release)
    (epoch-retire old)))

(define-fn (db-engine-alloc-lineage! [eng : (Ref DbEngine)]) -> u64
  (atomic-fetch-add! (field eng next-lineage) 1))

(define-fn (db-engine-root-lineage [eng : (Ref DbEngine)]) -> u64
  (let ([cur (db-engine-snapshot-clone eng)])
    (db-root-lineage cur)))

;; Publish a root that need not descend from the live one (branch switch, reset,
;; promote). The new lineage makes every write transaction already open on this
;; engine fail validation instead of comparing versions across two histories.
(define-fn (db-engine-publish-diverged-root! [eng : (Ref DbEngine)]
                                             [root : (Ref (Shared DbRoot))]) -> Unit
  (let ([dst (with-view ([r (shared-deref root)])
               (db-root-clone-struct root (field r commit-seq) (field r next-rowid)))])
    (set-field! dst lineage (db-engine-alloc-lineage! eng))
    (db-engine-publish-root! eng (share dst))))

(define-fn (db-engine-local-branch-active? [eng : (Ref DbEngine)]) -> bool
  (!= (atomic-load (field eng local-branch-active) #:order acquire) 0))

(define-fn (db-engine-set-local-branch-active! [eng : (Ref DbEngine)] [active? : bool]) -> Unit
  (atomic-store! (field eng local-branch-active) (if active? 1 0) #:order release))

;; Atomically update `local-branch-active` and publish a diverged root, serialized under
;; `cp.sync-lock` when a `CowPager` is attached so an in-flight cross-process reload
;; (`db-engine-reload-cow-pinned!`) cannot clobber the switched branch or adopt its lineage.
(define-fn (db-engine-switch-local-branch! [eng : (Ref DbEngine)]
                                           [active? : bool]
                                           [root : (Ref OptDbRoot)]) -> bool
  (match (let-view ([cv (field eng cow-pager)]) (cow-vec-opt cv))
    [(NoCowPager)
     (db-engine-set-local-branch-active! eng active?)
     (match root
       [(NoDbRoot)     (void)]
       [(SomeDbRoot r) (db-engine-publish-diverged-root! eng r)])
     #t]
    [(SomeCowPager cp-sh)
     (let-view ([cp (shared-deref cp-sh)])
       (if (not (cow-pager-try-lock-sync! cp))
           #f
           (begin
             (if active?
                 (begin
                   (db-engine-set-local-branch-active! eng #t)
                   (match root
                     [(NoDbRoot)     (void)]
                     [(SomeDbRoot r) (db-engine-publish-diverged-root! eng r)]))
                 (begin
                   (match root
                     [(NoDbRoot)     (void)]
                     [(SomeDbRoot r) (db-engine-publish-diverged-root! eng r)])
                   (db-engine-set-local-branch-active! eng #f)))
             (cow-pager-unlock-sync! cp)
             #t)))]))

;; Unconditionally install a target branch's verified object-storage manifest + catalog (`USE BRANCH`).
;; `rel` and `name` are the branch's head key and name. The pager is pointed at them only once
;; the catalog is loaded, together with the root: a load that fails must leave the engine
;; entirely on its old branch, or the next commit would go to a branch it never read.
(define-fn (db-engine-switch-object-snap! [eng : (Ref DbEngine)]
                                          [cp : (Ref CowPager)]
                                          [rel : (Ref Bytes)]
                                          [name : (Ref Bytes)]
                                          [snap : (Ref CowObjHeadSnap)]) -> bool
  #:effects (DiskIO Corrupt SuspendWait)
  (cow-pager-obj-pin-reader! cp)
  (let ([nr (handle
              (let* ([cat (with-view ([h (field snap hdr)])
                            (handle
                              (cow-pager-load-catalog-obj cp (field h catalog-pid) (field h catalog-txid))
                              [(PageDiskIO) (perform DiskIO)]))]
                     [r   (with-view ([h (field snap hdr)])
                            (db-root-from-cow-catalog cp h cat (db-engine-alloc-lineage! eng)))])
                (cow-pager-obj-unpin-reader! cp)
                r)
              [(DiskIO)
               (cow-pager-obj-unpin-reader! cp)
               (perform DiskIO)]
              [(Corrupt)
               (cow-pager-obj-unpin-reader! cp)
               (perform Corrupt)])])
    (if (not (cow-pager-try-lock-sync! cp))
        #f
        (let ([ok (and (cow-pager-set-head-rel-key! cp rel)
                       (cow-pager-set-ref-info! cp (DB_REF_BRANCH) name))])
          (when ok
            (cow-pager-sync-object-meta! cp snap)
            (with-view ([h (field snap hdr)])
              (atomic-sync-max! (field eng rowid-seq) (field h next-rowid))
              (atomic-sync-max! (field eng next-table-epoch) (field h next-table-epoch))
              (atomic-sync-max! (field eng next-index-epoch) (field h next-index-epoch)))
            (db-engine-publish-root! eng nr))
          (cow-pager-unlock-sync! cp)
          ok))))

;; Install a diverged root published onto the current object branch (`RESET`/`PROMOTE`
;; / fast-forward `MERGE`), allocating a new lineage unconditionally so open write
;; transactions on this engine always fail validation even if dirty Tier-3 RAM commits
;; were present or a concurrent remote sync already installed a newer root.
(define-fn (db-engine-object-install-diverged! [eng : (Ref DbEngine)]
                                               [cp : (Ref CowPager)]
                                               [new-hdr : (Ref CowMetaHdr)]
                                               [new-etag : (Ref Bytes)]
                                               [root : (Shared DbRoot)]) -> Unit
  (let ([locked (cow-pager-try-lock-sync! cp)]
        [ntx    (field new-hdr txid)])
    (atomic-sync-max! (field eng rowid-seq) (field new-hdr next-rowid))
    (atomic-sync-max! (field eng next-table-epoch) (field new-hdr next-table-epoch))
    (atomic-sync-max! (field eng next-index-epoch) (field new-hdr next-index-epoch))
    (if (> ntx (cow-pager-txid cp))
        (begin
          (cow-pager-apply-object-meta-locked! cp new-hdr new-etag)
          (db-engine-publish-diverged-root! eng root))
        (let ([cur (db-engine-snapshot-clone eng)])
          (db-engine-publish-diverged-root! eng cur)))
    (when locked
      (cow-pager-unlock-sync! cp))))

;; Bump every active table's `table-epoch` strictly above `cur-ep`, returning the last one used.
(define-fn (table-chunk-bump-epochs! [ch : (Mut TableChunk)] [cur-ep : u64]) -> u64
  (var [ep : u64 cur-ep])
  (let-view #:mut ([slots (field ch slots)])
    (for-index ([i 16])
      (with-view #:mut ([sl slots -> array-slice (slice-at i)])
        (when (field sl active)
          (set! ep (+ ep 1))
          (set-field! sl table-epoch ep)))))
  (let-view #:mut ([nx (field ch next)])
    (match nx
      [(NoTableChunk) ep]
      [(SomeTableChunk nbox)
       (let-view #:mut ([nch (box-deref nbox)])
         (table-chunk-bump-epochs! nch ep))])))

;; Bump every active index's `index-epoch` strictly above `cur-ep`, returning the last one used.
(define-fn (index-chunk-bump-epochs! [ch : (Mut IndexChunk)] [cur-ep : u64]) -> u64
  (var [ep : u64 cur-ep])
  (let-view #:mut ([slots (field ch slots)])
    (for-index ([i 16])
      (with-view #:mut ([sl slots -> array-slice (slice-at i)])
        (when (field sl active)
          (set! ep (+ ep 1))
          (set-field! sl index-epoch ep)))))
  (let-view #:mut ([nx (field ch next)])
    (match nx
      [(NoIndexChunk) ep]
      [(SomeIndexChunk nbox)
       (let-view #:mut ([nch (box-deref nbox)])
         (index-chunk-bump-epochs! nch ep))])))

;; Give every active table and index of the unpublished `dst` an epoch no root of `eng` has
;; used, so any transaction that touched one conflicts, in this process or another.
(define-fn (db-engine-bump-root-epochs! [eng : (Ref DbEngine)] [dst : (Mut DbRoot)]) -> Unit
  (let ([last-tep (let-view #:mut ([tc (field dst tables)])
                    (table-chunk-bump-epochs! tc (atomic-load (field eng next-table-epoch))))]
        [last-iep (let-view #:mut ([ic (field dst indexes)])
                    (index-chunk-bump-epochs! ic (atomic-load (field eng next-index-epoch))))])
    (atomic-sync-max! (field eng next-table-epoch) (+ last-tep 1))
    (atomic-sync-max! (field eng next-index-epoch) (+ last-iep 1))))

;; Durably publish a target `(Shared DbRoot)` onto the POSIX disk primary branch (`main`),
;; detaching all `BOnDisk`/`KBOnDisk` pointers via `db-root-compact-cow` so zero freelist
;; aliasing can ever occur even when resetting backward to an older snapshot.
;; Syncs `cp` and schema/rowid counters against `.shm` directly under `WRITER_LOCK` (even
;; when the engine is on a local scratch branch whose `commit-seq` exceeds `shm.commit_seq`).
;; When `publish-to-engine?` is `#t`, installs the new root into `eng.root-ptr` under a fresh
;; lineage before publishing `.shm`; when `#f`, leaves the active scratch branch untouched in
;; `eng.root-ptr`. Lineages are not stored on disk, so the bumped table/index epochs fence
;; transactions open in other processes.
(define-fn (db-engine-posix-publish-root! [eng : (Ref DbEngine)]
                                          [src-root : (Ref (Shared DbRoot))]
                                          [publish-to-engine? : bool]) -> OptDbRoot
  (match (let-view ([cv (field eng cow-pager)]) (cow-vec-opt cv))
    [(NoCowPager) (NoDbRoot)]
    [(SomeCowPager cp-sh)
     (let-view ([cp (shared-deref cp-sh)])
       (if (or (cow-pager-is-object? cp) (cow-pager-read-only? cp))
           (NoDbRoot)
           (let* ([shm  (cow-pager-shm-handle cp)]
                  [lrc  (sqlite_shm_lock_writer shm)]
                  [lock (cow-writer-lock-guard-new shm (= lrc 0))])
             (if (!= lrc 0)
                 (NoDbRoot)
                 (let ([sync-ok : bool
                        (if (or (= shm 0)
                                (<= (sqlite_shm_commit_seq shm) (cow-pager-txid cp)))
                            #t
                            (if (not (cow-pager-try-lock-sync! cp))
                                #f
                                (let ([ok : bool
                                       (handle
                                         (let ([meta (cow-pager-read-latest-meta cp)])
                                           (with-view ([h (field meta hdr)])
                                             (atomic-sync-max! (field eng rowid-seq) (field h next-rowid))
                                             (atomic-sync-max! (field eng next-table-epoch) (field h next-table-epoch))
                                             (atomic-sync-max! (field eng next-index-epoch) (field h next-index-epoch)))
                                           (cow-pager-sync-meta! cp meta)
                                           #t)
                                         [(DiskIO)  #f]
                                         [(Corrupt) #f])])
                                  (cow-pager-unlock-sync! cp)
                                  ok)))])
                   (if (or (not sync-ok)
                           (and (!= shm 0)
                                (!= (cow-pager-txid cp) (sqlite_shm_commit_seq shm))))
                       (begin
                         (cow-writer-lock-unlock! lock)
                         (NoDbRoot))
                       (let* ([disk-ver (cow-pager-txid cp)]
                              [src-ver  (db-root-commit-seq src-root)]
                              [base-ver (if (> disk-ver src-ver) disk-ver src-ver)]
                              [new-ver  (+ base-ver 1)]
                              [src-rid  (with-view ([sr (shared-deref src-root)]) (field sr next-rowid))]
                              [_srid    (atomic-sync-max! (field eng rowid-seq) src-rid)]
                              [next-rid (atomic-load (field eng rowid-seq) #:order relaxed)]
                              [res : OptDbRoot
                               (handle
                                 (let* ([comp      (db-root-compact-cow src-root cp)]
                                        [dst       (db-root-clone-struct comp new-ver next-rid)]
                                        [empty-ret (vec-new #:types (u64))])
                                   (set-field! dst lineage (db-engine-alloc-lineage! eng))
                                   (db-engine-bump-root-epochs! eng dst)
                                   (handle
                                     (db-root-sync-repl-schemas-for-epoch-bump! cp comp dst new-ver)
                                     [(SuspendWait _tok) 0])
                                   (let ([staged
                                          (handle
                                            (cow-flush-root-locked! eng cp dst empty-ret)
                                            [(DiskIO)
                                             (let ([_n (cow-pager-evict-all! cp)]) (void))
                                             (perform DiskIO)])])
                                     (let ([pub (share dst)])
                                       (when publish-to-engine?
                                         (db-engine-publish-root! eng (shared-clone pub)))
                                       (cow-pager-finish-publish! cp staged)
                                       (SomeDbRoot pub))))
                                 [(DiskIO)  (NoDbRoot)]
                                 [(Corrupt) (NoDbRoot)])])
                         (cow-writer-lock-unlock! lock)
                         res)))))))]))

;; The pager is opened under WRITER_LOCK, but another process may advance
;; the file before the catalog is loaded. Pin *before* fetching the published
;; meta so its base pages cannot be recycled during delta replay.
;; Pin `pin-ver` (never `0` when `published > 0`) so writers can still recycle
;; older retired pages concurrently during cross-process reloads.
(define-fn (cow-pin-reload [cp : (Ref CowPager)] [pin-ver : u64]) -> TxShmPin
  #:effects (DiskIO)
  (let ([shm (cow-pager-shm-handle cp)])
    (if (= shm 0)
        (TxShmPin 0 -1 (NoCowPager))
        (let ([slot (sqlite_shm_pin_reader shm pin-ver)])
          (when (< slot 0) (perform DiskIO))
          (TxShmPin shm slot (NoCowPager))))))
;; Atomically capture a consistent `(root, head-etag, flushed-ver)` triple for object-storage
;; commits, flushes, GC, and DDL under `cp.sync-lock` (~50 ns RAM copy, NEVER held across I/O).
(define-fn (db-engine-object-capture-base [eng : (Ref DbEngine)]
                                          [cp : (Ref CowPager)]) -> ObjCommitBase
  (let ([locked (cow-pager-try-lock-sync! cp)])
    (let* ([cur     (db-engine-snapshot-clone eng)]
           [ver     (db-root-commit-seq cur)]
           [flushed (cow-pager-txid cp)]
           [etag    (cow-pager-head-etag cp)])
      (when locked
        (cow-pager-unlock-sync! cp))
      (ObjCommitBase ver flushed cur etag))))

;; Atomically and monotonically install a winning S3 CAS publish `(new-hdr, new-etag)` and
;; `new-root` into `cp` and `eng.root-ptr` under `cp.sync-lock`. Never regresses `cp.txid`
;; or `eng.root-ptr` backwards if a concurrent remote sync already installed a newer txid.
(define-fn (db-engine-object-install-published! [eng : (Ref DbEngine)]
                                                [cp : (Ref CowPager)]
                                                [new-hdr : (Ref CowMetaHdr)]
                                                [new-etag : (Ref Bytes)]
                                                [new-root : (Shared DbRoot)]) -> Unit
  (let ([locked (cow-pager-try-lock-sync! cp)]
        [ntx    (field new-hdr txid)])
    (when (= (db-root-lineage new-root) (db-engine-root-lineage eng))
      (when (> ntx (cow-pager-txid cp))
        (cow-pager-apply-object-meta-locked! cp new-hdr new-etag))
      (when (> ntx (db-engine-commit-seq eng))
        (db-engine-publish-root! eng new-root)))
    (when locked
      (cow-pager-unlock-sync! cp))))

;; Apply a verified remote `CowObjHeadSnap` to `eng` if it advances past local state and
;; belongs to `expected-lineage`. Callers doing a remote `GET meta/head` capture `lineage`
;; before the GET so a `USE BRANCH` finishing during the GET or catalog load cannot be
;; overwritten by the old branch's head.
;; Safe to call from fibers: all I/O (`SuspendWait`) happens outside locks while pinning
;; `cp.obj-readers` against concurrent local compaction/GC, and the ~50 ns final atomic
;; install is serialized by `cp.sync-lock` so concurrent reloads or local publishes cannot
;; tear `(head-etag, root-ptr)` or regress `eng.root-ptr`.
(define-fn (db-engine-apply-object-snap-for-lineage! [eng : (Ref DbEngine)]
                                                     [cp : (Ref CowPager)]
                                                     [snap : (Ref CowObjHeadSnap)]
                                                     [lineage : u64]) -> bool
  #:effects (DiskIO Corrupt SuspendWait)
  (when (!= lineage (db-engine-root-lineage eng))
    (return #f))
  (let* ([local-seq (db-engine-commit-seq eng)]
         [local-ptx (cow-pager-txid cp)]
         [dirty-ram (> local-seq local-ptx)]
         [local     (if (> local-ptx local-seq) local-ptx local-seq)]
         [rem-txid  (with-view ([h (field snap hdr)]) (field h txid))]
         [cur-etag  (cow-pager-head-etag cp)]
         [rem-empty (with-view ([re (field snap etag)]) (= (bytes-len re) 0))]
         [etag-diff (if rem-empty
                        #f
                        (with-view ([re (field snap etag)]) (not (cow-etag-eq-normalized cur-etag re))))])
    (if (or dirty-ram (< rem-txid local) (and (= rem-txid local) (not etag-diff)))
        #f
        (begin
          (cow-pager-obj-pin-reader! cp)
          (let ([nr (handle
                      (let* ([cat (with-view ([h (field snap hdr)])
                                    (handle
                                      (cow-pager-load-catalog-obj cp (field h catalog-pid) (field h catalog-txid))
                                      [(PageDiskIO) (perform DiskIO)]))]
                             [r   (with-view ([h (field snap hdr)])
                                    (db-root-from-cow-catalog cp h cat lineage))])
                        (cow-pager-obj-unpin-reader! cp)
                        r)
                      [(DiskIO)
                       (cow-pager-obj-unpin-reader! cp)
                       (perform DiskIO)]
                      [(Corrupt)
                       (cow-pager-obj-unpin-reader! cp)
                       (perform Corrupt)])])
            (if (not (cow-pager-try-lock-sync! cp))
                #f
                (let* ([cseq   (db-engine-commit-seq eng)]
                       [cptx   (cow-pager-txid cp)]
                       [dirty2 (> cseq cptx)]
                       [cmax   (if (> cptx cseq) cptx cseq)]
                       [cetag  (cow-pager-head-etag cp)]
                       [ediff2 (if rem-empty
                                   #f
                                   (with-view ([re (field snap etag)])
                                     (not (cow-etag-eq-normalized cetag re))))]
                       ;; A `USE BRANCH` that finished during the load owns the root now.
                       [apply? (and (not dirty2)
                                    (= lineage (db-engine-root-lineage eng))
                                    (or (> rem-txid cmax) (and (= rem-txid cmax) ediff2)))])
                  (when apply?
                    (cow-pager-sync-object-meta! cp snap)
                    (with-view ([h (field snap hdr)])
                      (atomic-sync-max! (field eng rowid-seq) (field h next-rowid))
                      (atomic-sync-max! (field eng next-table-epoch) (field h next-table-epoch))
                      (atomic-sync-max! (field eng next-index-epoch) (field h next-index-epoch)))
                    (db-engine-publish-root! eng nr))
                  (cow-pager-unlock-sync! cp)
                  apply?)))))))

(define-fn (db-engine-apply-object-snap! [eng : (Ref DbEngine)]
                                         [cp : (Ref CowPager)]
                                         [snap : (Ref CowObjHeadSnap)]) -> bool
  #:effects (DiskIO Corrupt SuspendWait)
  (db-engine-apply-object-snap-for-lineage! eng cp snap (db-engine-root-lineage eng)))

;; Conditionally fetch remote `meta/head` (`If-None-Match` -> 304) and advance local root if newer.
;; Captures `lineage` before the GET so a racing `USE BRANCH` is never overwritten by the old branch.
;; Safe to call from fibers (suspends via `SuspendWait`, never holds OS locks).
(define-fn (db-engine-reload-object! [eng : (Ref DbEngine)] [cp : (Ref CowPager)]) -> bool
  #:effects (DiskIO Corrupt SuspendWait)
  (let ([lineage (db-engine-root-lineage eng)])
    (match (cow-pager-read-object-head-if-changed cp)
      [(ObjHeadNotModified) #f]
      [(ObjHeadMissing)     (perform DiskIO)]
      [(ObjHeadFound snap)  (db-engine-apply-object-snap-for-lineage! eng cp snap lineage)])))

;; Explicit remote sync returning: 1 = updated, 0 = unchanged/304, -1 = DiskIO, -2 = Corrupt.
(define-fn (db-engine-sync-remote-ex! [eng : (Ref DbEngine)]) -> i32
  (match (let-view ([cv (field eng cow-pager)]) (cow-vec-opt cv))
    [(NoCowPager) 0]
    [(SomeCowPager cp-sh)
     (let-view ([cp (shared-deref cp-sh)])
       (if (cow-pager-is-object? cp)
           (if (cow-pager-read-only? cp)
               0
               (handle
                 (handle
                   (if (db-engine-reload-object! eng cp) 1 0)
                   [(SuspendWait _tok) 0])
                 [(DiskIO)  (sqlite_io_set_page_err 2) -1]
                 [(Corrupt) (sqlite_io_set_page_err 1) -2]))
           (if (db-engine-sync-cow! eng) 1 0)))]))

;; Explicit remote sync for object-storage engines (no-op / delegates to shm sync on POSIX).
(define-fn (db-engine-sync-remote! [eng : (Ref DbEngine)]) -> bool
  (= (db-engine-sync-remote-ex! eng) 1))

;; Export consistent `(txid, etag, optional 4 KiB head-bytes)` for an object-backed engine.
(define-fn (db-engine-head-export [eng : (Ref DbEngine)] [include-bytes? : bool]) -> CowObjHeadExport
  (match (let-view ([cv (field eng cow-pager)]) (cow-vec-opt cv))
    [(NoCowPager) (CowObjHeadExport #f 0 (bytes-empty) (bytes-empty))]
    [(SomeCowPager cp-sh)
     (let-view ([cp (shared-deref cp-sh)])
       (cow-pager-head-export cp include-bytes?))]))

;; Update the cached object-storage `meta/head` ETag after an async host CAS flush.
(define-fn (db-engine-set-head-etag! [eng : (Ref DbEngine)] [etag : (Ref Bytes)]) -> bool
  (match (let-view ([cv (field eng cow-pager)]) (cow-vec-opt cv))
    [(NoCowPager) #f]
    [(SomeCowPager cp-sh)
     (let-view ([cp (shared-deref cp-sh)])
       (if (not (cow-pager-is-object? cp))
           #f
           (begin
             (cow-pager-set-head-etag! cp etag)
             #t)))]))

;; Check whether `etag` (with optional surrounding `"` quotes normalized) matches local head ETag.
(define-fn (db-engine-etag-matches? [eng : (Ref DbEngine)] [etag : (Ref Bytes)]) -> bool
  (match (let-view ([cv (field eng cow-pager)]) (cow-vec-opt cv))
    [(NoCowPager) #f]
    [(SomeCowPager cp-sh)
     (let-view ([cp (shared-deref cp-sh)])
       (if (not (cow-pager-is-object? cp))
           #f
           (let ([cur (cow-pager-head-etag cp)])
             (cow-etag-eq-normalized cur etag))))]))

;; Directly apply a pushed 4096-byte `meta/head` manifest + ETag with zero `GET meta/head` calls.
;; Returns: 1 = updated, 0 = unchanged/older/non-object, -1 = DiskIO, -2 = Corrupt.
(define-fn (db-engine-apply-remote-head! [eng : (Ref DbEngine)]
                                         [head-bytes : (Ref Bytes)]
                                         [etag : (Ref Bytes)]) -> i32
  (match (let-view ([cv (field eng cow-pager)]) (cow-vec-opt cv))
    [(NoCowPager) 0]
    [(SomeCowPager cp-sh)
     (let-view ([cp (shared-deref cp-sh)])
       (if (not (cow-pager-is-object? cp))
           0
           (handle
             (handle
               (let ([snap (cow-pager-decode-object-head head-bytes etag)])
                 (if (db-engine-apply-object-snap! eng cp snap) 1 0))
               [(SuspendWait _tok) 0])
             [(DiskIO)  (sqlite_io_set_page_err 2) -1]
             [(Corrupt) (sqlite_io_set_page_err 1) -2])))]))

(define-fn (db-engine-cow-obj-stats [eng : (Ref DbEngine)]) -> CowObjStats
  (match (let-view ([cv (field eng cow-pager)]) (cow-vec-opt cv))
    [(NoCowPager) (CowObjStats #f 0 0 0 0 0 0 0 0 0 0 0 0)]
    [(SomeCowPager cp-sh)
     (let-view ([cp (shared-deref cp-sh)])
       (cow-pager-obj-stats cp))]))

;; Reload latest published meta & catalog into `eng` while caller ALREADY holds a verified
;; SHM reader pin protecting all pages `>= pin-ver` (and `!is_vacuum_active()`) and `cp.sync-lock`.
;; Installs `eng.root-ptr` BEFORE syncing `cp.txid` so same-process readers never observe
;; `cp.txid > db-engine-commit-seq(eng)`.
(define-fn (db-engine-reload-cow-pinned! [eng : (Ref DbEngine)] [cp : (Ref CowPager)]) -> bool
  #:effects (DiskIO Corrupt)
  (when (db-engine-local-branch-active? eng) (return #f))
  (let* ([lineage (db-engine-root-lineage eng)]
         [local   (db-engine-commit-seq eng)]
         [meta    (cow-pager-read-latest-meta cp)])
    (let-view ([h (field meta hdr)])
      (if (<= (field h txid) local)
          #f
          (let* ([cat (handle
                        (cow-pager-load-catalog cp (field h catalog-pid) (field h catalog-txid))
                        [(PageDiskIO) (perform DiskIO)])]
                 [nr  (db-root-from-cow-catalog cp h cat lineage)])
            (atomic-sync-max! (field eng rowid-seq) (field h next-rowid))
            (atomic-sync-max! (field eng next-table-epoch) (field h next-table-epoch))
            (atomic-sync-max! (field eng next-index-epoch) (field h next-index-epoch))
            (db-engine-publish-root! eng nr)
            (cow-pager-sync-meta! cp meta)
            #t)))))

;; Standalone cross-process reload: pins `published = shm.commit_seq()`, verifies
;; `!is_vacuum_active() && shm.commit_seq() == published`, and refreshes under the pin.
;; Fails closed (sets `page_err = 3` BUSY) if retries are exhausted.
(define-fn (db-engine-reload-cow! [eng : (Ref DbEngine)] [cp : (Ref CowPager)]) -> bool
  #:effects (DiskIO Corrupt)
  (when (db-engine-local-branch-active? eng) (return #f))
  (let ([shm (cow-pager-shm-handle cp)])
    (loop ([attempt : u64 0]) #:invariant (<= attempt 64)
      (if (>= attempt 64)
          (begin
            (sqlite_io_set_page_err 3)
            #f)
          (let ([local     (db-engine-commit-seq eng)]
                [published (sqlite_shm_commit_seq shm)])
            (if (<= published local)
                #f
                (let ([pin (cow-pin-reload cp published)])
                  (cond
                    [(!= (sqlite_shm_is_vacuum_active shm) 0)
                     (tx-shm-pin-drop pin)
                     (sqlite_os_backoff (+ 256 (* attempt 16)))
                     (recur (+! attempt 1))]
                    [(!= (sqlite_shm_commit_seq shm) published)
                     (tx-shm-pin-drop pin)
                     (sqlite_os_backoff (+ 64 attempt))
                     (recur (+! attempt 1))]
                    [else
                     (db-engine-reload-cow-pinned! eng cp)]))))))))

;; Sync helper for callers that ALREADY hold a verified SHM reader pin.
(define-fn (db-engine-sync-cow-pinned! [eng : (Ref DbEngine)]) -> bool
  (when (db-engine-local-branch-active? eng) (return #f))
  (let-view ([cv (field eng cow-pager)])
    (vec-with-ref #:types ((Shared CowPager) bool) cv 0
      (lambda ([cp-sh : (Ref (Shared CowPager))])
        (let-view ([cp (shared-deref cp-sh)])
          (let ([shm (cow-pager-shm-handle cp)])
            (if (or (cow-pager-is-object? cp)
                    (= shm 0)
                    (<= (sqlite_shm_commit_seq shm) (db-engine-commit-seq eng)))
                #f
                (if (not (cow-pager-try-lock-sync! cp))
                    (begin (sqlite_io_set_page_err 2) #f)
                    (let ([updated (handle
                                     (db-engine-reload-cow-pinned! eng cp)
                                     [(DiskIO)  (sqlite_io_set_page_err 2) #f]
                                     [(Corrupt) (sqlite_io_set_page_err 1) #f])])
                      (cow-pager-unlock-sync! cp)
                      updated))))))
      #f)))

;; Common case: the local root is up to date. Only cross-process reloads
;; need the sync lock or a temporary reader slot.
(define-fn (db-engine-sync-cow! [eng : (Ref DbEngine)]) -> bool
  (when (db-engine-local-branch-active? eng) (return #f))
  (let-view ([cv (field eng cow-pager)])
    (vec-with-ref #:types ((Shared CowPager) bool) cv 0
      (lambda ([cp-sh : (Ref (Shared CowPager))])
        (let-view ([cp (shared-deref cp-sh)])
          (let ([shm (cow-pager-shm-handle cp)])
            (if (or (cow-pager-is-object? cp)
                    (= shm 0)
                    (<= (sqlite_shm_commit_seq shm) (db-engine-commit-seq eng)))
                #f
                (if (not (cow-pager-try-lock-sync! cp))
                    (begin (sqlite_io_set_page_err 2) #f)
                    (let ([updated (handle
                                     (db-engine-reload-cow! eng cp)
                                     [(DiskIO)  (sqlite_io_set_page_err 2) #f]
                                     [(Corrupt) (sqlite_io_set_page_err 1) #f])])
                      (cow-pager-unlock-sync! cp)
                      updated))))))
      #f)))

;; Wait-free CoW pager & PageCache stats snapshot.
(define-fn (db-engine-cow-stats [eng : (Ref DbEngine)]) -> CowEngineStats
  (match (let-view ([cv (field eng cow-pager)]) (cow-vec-opt cv))
    [(NoCowPager) (CowEngineStats #f 0 0 0 0 0 0 0 0)]
    [(SomeCowPager cp-sh)
     (let-view ([cp (shared-deref cp-sh)])
       (CowEngineStats #t
                       (cow-pager-cache-hits cp)
                       (cow-pager-cache-misses cp)
                       (cow-pager-cache-evictions cp)
                       (cow-pager-cache-resident cp)
                       (cow-pager-cache-capacity cp)
                       (cow-pager-pages-written cp)
                       (cow-pager-pages-recycled cp)
                       (cow-pager-fsync-count cp)))]))

(define-fn (db-engine-cow-evict-all! [eng : (Ref DbEngine)]) -> u64
  (match (let-view ([cv (field eng cow-pager)]) (cow-vec-opt cv))
    [(NoCowPager) 0]
    [(SomeCowPager cp-sh)
     (let-view ([cp (shared-deref cp-sh)])
       (cow-pager-evict-all! cp))]))

;; Make the newest commit durable and self-anchored (see `cow-pager-checkpoint!`).
;; #f on an I/O error.
(define-fn (db-engine-checkpoint-cow! [eng : (Ref DbEngine)]) -> bool
  (match (let-view ([cv (field eng cow-pager)]) (cow-vec-opt cv))
    [(NoCowPager) #t]
    [(SomeCowPager cp-sh)
     (let-view ([cp (shared-deref cp-sh)])
       (cow-pager-checkpoint! cp))]))

(define-fn (db-engine-set-cache-sets! [eng : (Ref DbEngine)] [num-sets : u64]) -> u64
  (match (let-view ([cv (field eng cow-pager)]) (cow-vec-opt cv))
    [(NoCowPager) 0]
    [(SomeCowPager cp-sh)
     (let-view ([cp (shared-deref cp-sh)])
       (cow-pager-set-cache-sets! cp num-sets))]))

(define-fn (db-engine-set-sync-mode! [eng : (Ref DbEngine)] [mode : u64]) -> Unit
  (match (let-view ([cv (field eng cow-pager)]) (cow-vec-opt cv))
    [(NoCowPager) (void)]
    [(SomeCowPager cp-sh)
     (let-view ([cp (shared-deref cp-sh)])
       (cow-pager-set-sync-mode! cp mode))]))

(define-fn (db-engine-get-sync-mode [eng : (Ref DbEngine)]) -> u64
  (match (let-view ([cv (field eng cow-pager)]) (cow-vec-opt cv))
    [(NoCowPager) 0]
    [(SomeCowPager cp-sh)
     (let-view ([cp (shared-deref cp-sh)])
       (cow-pager-get-sync-mode cp))]))

;; Wait-free monotonic schema epoch: strictly increases on EVERY DDL across ALL OS processes.
(define-fn (db-engine-schema-epoch [eng : (Ref DbEngine)]) -> u64
  (+ (atomic-load (field eng next-table-epoch))
     (atomic-load (field eng next-index-epoch))))

;; Outlined slow path for `db-engine-cow-pin-fast`: pins `shm.commit_seq()` FIRST,
;; checks `!is_vacuum_active() && shm.commit_seq() == pv`, syncs under the pin, and
;; fails closed (`page_err = 3` BUSY) if 64 retries are exhausted (never pins stale root).
(define-fn (db-engine-cow-pin-slow [eng : (Ref DbEngine)]
                                   [shm : i64]
                                   [prev-err : i32]) -> FastShmPin
  #:inline never
  (loop ([attempt : u64 0]) #:invariant (<= attempt 64)
    (if (>= attempt 64)
        (begin
          (when (= (sqlite_io_peek_page_err) 0)
            (sqlite_io_set_page_err 3))
          (FastShmPin shm -1 (NoCowPager)))
        (let* ([pv  (sqlite_shm_commit_seq shm)]
               [tok (sqlite_shm_fast_pin shm pv)])
          (if (< tok 0)
              (begin
                (when (= (sqlite_io_peek_page_err) 0)
                  (sqlite_io_set_page_err 3))
                (FastShmPin shm -1 (NoCowPager)))
              (cond
                [(!= (sqlite_shm_is_vacuum_active shm) 0)
                 (sqlite_shm_fast_unpin shm tok)
                 (sqlite_os_backoff (+ 256 (* attempt 16)))
                 (recur (+! attempt 1))]
                [(!= (sqlite_shm_commit_seq shm) pv)
                 (sqlite_shm_fast_unpin shm tok)
                 (sqlite_os_backoff (+ 64 attempt))
                 (recur (+! attempt 1))]
                [else
                 ;; `tok` holds a verified pin at `pv` with no active VACUUM.
                 (when (< (db-engine-commit-seq eng) pv)
                   (let ([_sy (db-engine-sync-cow-pinned! eng)]) (void)))
                 (if (!= (sqlite_io_peek_page_err) 0)
                     (begin
                       (sqlite_shm_fast_unpin shm tok)
                       (FastShmPin shm -1 (NoCowPager)))
                     (let ([nv (db-engine-commit-seq eng)])
                       (if (>= nv pv)
                           (begin
                             (when (!= prev-err 0)
                               (sqlite_io_set_page_err prev-err))
                             (FastShmPin shm tok (NoCowPager)))
                           (begin
                             (sqlite_shm_fast_unpin shm tok)
                             (sqlite_os_backoff (+ 64 attempt))
                             (recur (+! attempt 1))))))]))))))

;; Race-free per-thread sticky `.shm` fast pin (or object-store `obj-readers` pin) for autocommit reads.
;; Hot path: 1 `sqlite_shm_fast_pin_current` call verifying `!vacuum_active && commit_seq == local`
;; in a single SHM guard; auto-unpins via `FastShmPin` drop!
(define-fn (db-engine-cow-pin-fast [eng : (Ref DbEngine)]) -> FastShmPin
  (let ([shm (db-engine-cow-shm eng)])
    (if (or (= shm 0) (db-engine-local-branch-active? eng))
        (match (let-view ([cv (field eng cow-pager)]) (cow-vec-opt cv))
          [(NoCowPager) (FastShmPin 0 -1 (NoCowPager))]
          [(SomeCowPager cp-sh)
           (if (let-view ([cp (shared-deref cp-sh)]) (cow-pager-is-object? cp))
               (begin
                 (let-view ([cp (shared-deref cp-sh)])
                   (cow-pager-obj-pin-reader! cp))
                 (FastShmPin 0 -1 (SomeCowPager cp-sh)))
               (FastShmPin 0 -1 (NoCowPager)))])
        (let* ([prev-err (sqlite_io_take_page_err)]
               [ver0     (db-engine-commit-seq eng)]
               [tok      (sqlite_shm_fast_pin_current shm ver0)])
          (cond
            [(>= tok 0)
             (when (!= prev-err 0)
               (sqlite_io_set_page_err prev-err))
             (FastShmPin shm tok (NoCowPager))]
            [(or (= tok -2) (= tok -3))
             (when (= tok -2)
               (sqlite_os_backoff 256))
             (db-engine-cow-pin-slow eng shm prev-err)]
            [else
             (when (= (sqlite_io_peek_page_err) 0)
               (sqlite_io_set_page_err 3))
             (FastShmPin shm -1 (NoCowPager))])))))

;; Non-effectful helper: deduplicate & merge retired page chains + unused reusable pages
;; into `alloc.kept-freelist` (specializes ONCE across all `DiskIO` handlers!).
(define-fn (seen-u64-insert! [m : (Mut (HashMap u64 u64))] [k : u64]) -> Unit
  (let ([one : u64 1])
    (let ([_ins (hashmap-insert! m k one
                  (lambda ([x : (Ref u64)]) (hash-u64 x))
                  (lambda ([a : (Ref u64)] [b : (Ref u64)]) (eq-u64 a b)))])
      (void))))

(define-fn (seen-u64-contains? [m : (Ref (HashMap u64 u64))] [k : u64]) -> bool
  (hashmap-contains? m k
    (lambda ([x : (Ref u64)]) (hash-u64 x))
    (lambda ([a : (Ref u64)] [b : (Ref u64)]) (eq-u64 a b))))

(define-fn (vec-u64-get [v : (Ref (Vec u64))] [idx : u64]) -> u64
  (vec-with-slice #:types (u64 u64) v
    (lambda ([s : (Ref (Slice u64 n))] [n : u64])
      (if (< idx n)
          (slice-ref s idx)
          0))))

(define-fn (seen-u64-remove! [m : (Mut (HashMap u64 u64))] [k : u64]) -> Unit
  (let ([_rem (hashmap-remove! m k
                (lambda ([x : (Ref u64)]) (hash-u64 x))
                (lambda ([a : (Ref u64)] [b : (Ref u64)]) (eq-u64 a b)))])
    (void)))

;; Move each pid of `cands` that is still in `fresh` into `out` (as `(CowFreedPage pid ret)`
;; when `out-kept?`, else as a bare pid into `out-pids`), removing it from `fresh` so a pid
;; listed twice is taken once.
(define-fn (cow-take-fresh! [cands : (Ref (Vec u64))]
                            [fresh : (Mut (HashMap u64 u64))]
                            [ret : u64]
                            [kept : (Mut (Vec CowFreedPage))]) -> Unit
  (let ([n (vec-len cands)])
    (loop ([i : u64 0]) #:invariant (<= i n)
      (when (< i n)
        (let ([p (vec-u64-get cands i)])
          (when (seen-u64-contains? fresh p)
            (seen-u64-remove! fresh p)
            (vec-push! kept (CowFreedPage p ret))))
        (recur (+ i 1))))))

;; Drop the node tags before inserting physical page numbers into the
;; freelist. A single-frame reference already gives us the entire chain.
(define-fn (cow-expand-retired-nodes! [cp : (Ref CowPager)] [refs : (Ref (Vec u64))]
                                     [out : (Mut (Vec u64))]) -> Unit
  (vec-with-slice #:types (u64 Unit) refs
    (lambda ([s : (Ref (Slice u64 n))] [n : u64])
      (for-index ([i n])
        (let* ([r (slice-ref s i)] [pid (cow-node-pid r)])
          (if (cow-node-single? r)
              (vec-push! out pid)
              (cow-pager-collect-chain-pids! cp pid out)))))))

;; Build the new freelist in `alloc.kept-freelist` and choose the pages of its own chain,
;; returned in chain order (empty when the freelist is empty). The new entries are:
;;   - every page of the chains in `retired-pids` plus the old catalog and freelist chains,
;;     retired at `new-txid` (meta `new-txid - 1` still references them);
;;   - every `alloc.reusable` page this commit did not use, at retired-at 0.
;; A retired pid already in the list (or listed twice) is taken once: only the retired pids go
;; in the hash set, and the kept and unused-reusable lists are each scanned once. The two lists
;; are disjoint parts of the old freelist, so they need no check against each other.
;;
;; A chain can survive many delta commits. Never list its own pages as free:
;; only the physical commit that replaces the chain can retire those pages.
(define-fn (cow-merge-retired-freelist! [cp : (Ref CowPager)]
                                        [alloc : (Mut CowPageAlloc)]
                                        [retired-pids : (Ref (Vec u64))]
                                        [deferred : (Ref (Vec u64))]
                                        [old-cat-pid : u64]
                                        [old-fl-pid : u64]
                                        [new-txid : u64]) -> (Vec u64)
  (let ([expanded (vec-new #:types (u64))]
        [leftover (vec-new #:types (u64))]
        [fresh    (hashmap-new #:types (u64 u64))])
    (cow-expand-retired-nodes! cp retired-pids expanded)
    (cow-expand-retired-nodes! cp deferred expanded)
    (cow-pager-collect-chain-pids! cp old-cat-pid expanded)
    (cow-pager-collect-chain-pids! cp old-fl-pid expanded)
    (let ([rem-reuse (let-view ([rv (field alloc reusable)]) (vec-len rv))])
      (loop ([rem : u64 rem-reuse]) #:invariant (<= rem rem-reuse)
        (when (> rem 0)
          (let ([popped (let-view #:mut ([rv (field alloc reusable)]) (vec-pop! rv))])
            (match popped
              [(VecNone) (void)]
              [(VecSome p) (vec-push! leftover p)]))
          (recur (- rem 1)))))
    ;; Candidate set: the retired pids (>= 2).
    (let ([ne (vec-len expanded)])
      (loop ([i : u64 0]) #:invariant (<= i ne)
        (when (< i ne)
          (let ([p (vec-u64-get expanded i)])
            (when (>= p 2) (seen-u64-insert! fresh p)))
          (recur (+ i 1)))))
    ;; Drop candidates already listed, as kept or as unused reusable pages.
    (when (> (vec-len expanded) 0)
      (let-view ([kf (field alloc kept-freelist)])
        (vec-with-slice #:types (CowFreedPage Unit) kf
          (lambda ([s : (Ref (Slice CowFreedPage n))] [n : u64])
            (for-index ([i n])
              (let ([p (with-view ([e s -> (slice-at i)]) (field e pid))])
                (when (seen-u64-contains? fresh p)
                  (seen-u64-remove! fresh p)))))))
      (let ([nl (vec-len leftover)])
        (loop ([i : u64 0]) #:invariant (<= i nl)
          (when (< i nl)
            (let ([p (vec-u64-get leftover i)])
              (when (seen-u64-contains? fresh p)
                (seen-u64-remove! fresh p)))
            (recur (+ i 1))))))
    (let-view #:mut ([kf (field alloc kept-freelist)])
      (cow-take-fresh! expanded fresh new-txid kf))
    ;; Unused reusable pages, in their original order.
    (let ([spare (vec-new #:types (CowFreedPage))])
      (let ([nl (vec-len leftover)])
        (loop ([i : u64 0]) #:invariant (<= i nl)
          (when (< i nl)
            (let ([p (vec-u64-get leftover i)])
              (when (>= p 2) (vec-push! spare (CowFreedPage p 0))))
            (recur (+ i 1)))))
      (let* ([nk    (let-view ([kf (field alloc kept-freelist)]) (vec-len kf))]
             [ns    (vec-len spare)]
             [total (+ nk ns)]
             [chain (vec-new #:types (u64))])
        (when (> total 0)
          ;; Each page fits 254 entries minus the four-byte count on
          ;; page one. Reusing k spare pages removes k entries. The
          ;; largest k <= 1 + floor((total - k) / 254) is ceil(total / 255).
          (let* ([limit (if (= total 1) 0 (+ 1 (/ (- total 1) 255)))]
                 [reuse (if (< ns limit) ns limit)]
                 [npages (cow-frame-pages-needed (+ 4 (* (- total reuse) 16)))])
            (loop ([k : u64 0]) #:invariant (<= k npages)
              (when (< k npages)
                (if (< k reuse)
                    (let ([p (vec-with-slice #:types (CowFreedPage u64) spare
                               (lambda ([s : (Ref (Slice CowFreedPage n))] [n : u64])
                                 (if (< k n) (with-view ([e s -> (slice-at k)]) (field e pid)) 0)))])
                      (vec-push! chain p)
                      (set-field! alloc recycled-count (+ (field alloc recycled-count) 1)))
                    (vec-push! chain (cow-alloc-page! alloc)))
                (recur (+ k 1))))
            ;; The spare pages not used by the chain stay free (retired-at 0).
            (vec-with-slice #:types (CowFreedPage Unit) spare
              (lambda ([s : (Ref (Slice CowFreedPage n))] [n : u64])
                (for-index ([i n])
                  (when (>= i reuse)
                    (let ([p (with-view ([e s -> (slice-at i)]) (field e pid))])
                      (let-view #:mut ([kf (field alloc kept-freelist)])
                        (vec-push! kf (CowFreedPage p 0))))))))))
        chain))))

;; Load the object-store segment directory stored in `COW_PT_FREELIST`.
;; Entries use `CowFreedPage(pid = seg_id, retired-at = 0 for active | compact_txid for retired)`.
;; Never silently wipes the segment directory on corruption: surfaces `DiskIO` with page_err=1.
(define-fn (cow-obj-load-seg-list [cp : (Ref CowPager)]) -> (Vec CowFreedPage)
  #:effects (DiskIO SuspendWait)
  (let ([fl-pid  (cow-pager-freelist-pid cp)]
        [fl-txid (cow-pager-freelist-txid cp)])
    (if (< fl-pid 2)
        (vec-new #:types (CowFreedPage))
        (handle
          (let ([raw (cow-pager-read-chain-obj cp fl-pid fl-txid (COW_PT_FREELIST))])
            (cow-freelist-decode raw))
          [(PageDiskIO)
           (sqlite_io_set_page_err 2)
           (perform DiskIO)]
          [(Corrupt)
           (sqlite_io_set_page_err 1)
           (perform DiskIO)]))))

(define-fn (cow-obj-seg-list-has-seg? [segs : (Ref (Vec CowFreedPage))] [sid : u64]) -> bool
  (vec-with-slice #:types (CowFreedPage bool) segs
    (lambda ([es : (Ref (Slice CowFreedPage n))] [n : u64])
      (loop ([j : u64 0]) #:invariant (<= j n)
        (if (< j n)
            (if (= (with-view ([e es -> (slice-at j)]) (field e pid)) sid)
                #t
                (recur (+ j 1)))
            #f)))))

(define-fn (cow-obj-u64-vec-has? [vs : (Ref (Vec u64))] [sid : u64]) -> bool
  (let ([n (vec-len vs)])
    (loop ([i : u64 0]) #:invariant (<= i n)
      (if (< i n)
          (if (= (vec-u64-get vs i) sid) #t (recur (+ i 1)))
          #f))))

;; Ensure any still-pending deferred-GC segments in RAM are also persisted into `seg-list`
;; (deduplicated) so a crash or close cannot permanently orphan them on S3.
(define-fn (cow-obj-merge-deferred-gc! [cp : (Ref CowPager)]
                                       [seg-list : (Mut (Vec CowFreedPage))]) -> Unit
  (let ([nd (cow-pager-obj-deferred-gc-count cp)])
    (when (> nd 0)
      (loop ([i : u64 0]) #:invariant (<= i nd)
        (when (< i nd)
          (var ([ret : u64 0])
            (let ([sid (cow-pager-obj-peek-deferred-gc-seg cp i ret)])
              (when (and (> sid 0) (not (cow-obj-seg-list-has-seg? seg-list sid)))
                (vec-push! seg-list (CowFreedPage sid (if (= ret 0) 1 ret))))))
          (recur (+ i 1)))))))

(define-fn (cow-obj-delete-segs! [cp : (Ref CowPager)]
                                 [segs : (Ref (Vec u64))]
                                 [retry-ret : u64]) -> u64
  #:effects (SuspendWait)
  (let ([n (vec-len segs)])
    (loop ([i : u64 0] [deleted : u64 0]) #:invariant (and (<= i n) (<= deleted i))
      (if (< i n)
          (let ([sid (vec-u64-get segs i)])
            (if (> sid 0)
                (if (cow-pager-delete-object-seg! cp sid)
                    (recur (+ i 1) (+ deleted 1))
                    (begin
                      (cow-pager-obj-defer-gc-seg! cp sid retry-ret)
                      (recur (+ i 1) deleted)))
                (recur (+ i 1) deleted)))
          deleted))))

(define-fn (cow-obj-defer-segs! [cp : (Ref CowPager)]
                                [segs : (Ref (Vec u64))]
                                [retired-at : u64]) -> Unit
  (let ([n (vec-len segs)])
    (loop ([i : u64 0]) #:invariant (<= i n)
      (when (< i n)
        (let ([sid (vec-u64-get segs i)])
          (when (> sid 0)
            (cow-pager-obj-defer-gc-seg! cp sid retired-at)))
        (recur (+ i 1))))))

(define-fn (cow-obj-drain-deferred-gc-safe! [cp : (Ref CowPager)]
                                            [live-or-kept : (Ref (Vec CowFreedPage))]
                                            [already-deleted : (Ref (Vec u64))]
                                            [max-ret : u64]) -> u64
  #:effects (SuspendWait)
  (let ([n (cow-pager-obj-deferred-gc-count cp)])
    (if (= n 0)
        0
        (let ([batch (vec-new #:types (u64))])
          (loop ([i : u64 0]) #:invariant (<= i n)
            (when (< i n)
              (let ([sid (cow-pager-obj-take-deferred-gc-seg! cp max-ret)])
                (when (> sid 0)
                  (when (and (not (cow-obj-seg-list-has-seg? live-or-kept sid))
                             (not (cow-obj-u64-vec-has? already-deleted sid)))
                    (vec-push! batch sid))
                  (recur (+ i 1))))))
          (if (= (vec-len batch) 0)
              0
              (cow-obj-delete-segs! cp batch max-ret))))))

(define-fn (cow-obj-flush-deferred-to-registry! [cp : (Ref CowPager)]) -> Unit
  #:effects (SuspendWait)
  (let ([n (cow-pager-obj-deferred-gc-count cp)])
    (when (> n 0)
      (let ([batch (vec-new #:types (u64))])
        (loop ([i : u64 0]) #:invariant (<= i n)
          (when (< i n)
            (let ([sid (cow-pager-obj-take-deferred-gc-seg! cp #xffffffffffffffff)])
              (when (> sid 0)
                (vec-push! batch sid)
                (recur (+ i 1))))))
        (when (> (vec-len batch) 0)
          (let ([ok : bool
                 (handle
                   (cow-pager-registry-retire-segs! cp batch)
                   [(DiskIO)  #f]
                   [(Corrupt) #f])])
            (when (not ok)
              (cow-obj-defer-segs! cp batch 1))))))))

(define-fn (cow-obj-has-active-readers? [eng : (Ref DbEngine)]
                                        [cp : (Ref CowPager)]
                                        [extra-active-snaps : u64]) -> bool
  (or (> (db-engine-active-snapshots eng) 0)
      (> extra-active-snaps 0)
      (> (cow-pager-obj-active-readers cp) 0)))

;; Append any already-spilled segments + current active segment ID as active entries (`retired-at = 0`).
(define-fn (cow-obj-append-active-segs! [alloc : (Ref CowPageAlloc)]
                                        [seg-list : (Mut (Vec CowFreedPage))]) -> Unit
  (let-view ([spilled (field alloc obj-segs)])
    (let ([ns (vec-len spilled)])
      (loop ([i : u64 0]) #:invariant (<= i ns)
        (when (< i ns)
          (let ([sid (vec-u64-get spilled i)])
            (when (> sid 0)
              (vec-push! seg-list (CowFreedPage sid 0))))
          (recur (+ i 1))))))
  (let ([cur-sid (field alloc obj-seg-id)])
    (when (> cur-sid 0)
      (vec-push! seg-list (CowFreedPage cur-sid 0)))))

;; Flush dirty pages of `new-root` + catalog + active-segment directory into ONE packed
;; immutable object segment (`seg/<seg_id>.cow`) and CAS-publish `meta/head` against `exp-etag`.
;; Returns `(ObjCasResult new-hdr new-etag)` WITHOUT mutating `cp` atomics yet so callers can
;; install `(new-hdr, new-etag, new-root)` atomically under `cp.sync-lock`.
;; On `CasConflict` (412), deletes uncommitted orphan segment(s). On `DiskIO` AFTER `meta/head`
;; CAS was started (ambiguous timeout/reset/5xx), NEVER deletes segments because S3 may have
;; committed `meta/head`!
(define-fn (cow-flush-root-object-etag! [eng : (Ref DbEngine)]
                                        [cp : (Ref CowPager)]
                                        [new-root : (Mut DbRoot)]
                                        [cur-txid : u64]
                                        [exp-etag : (Ref Bytes)]) -> ObjCasResult
  #:effects (DiskIO CasConflict SuspendWait)
  (let* ([new-txid     (field new-root commit-seq)]
         [seg-list     (cow-obj-load-seg-list cp)]
         [_md          (cow-obj-merge-deferred-gc! cp seg-list)]
         [alloc        (cow-alloc-begin-object-unique cp (cow-pager-next-page-id cp) seg-list)]
         [cat-tables   (vec-new #:types (CowCatalogTable))]
         [cat-indexes  (vec-new #:types (CowCatalogIndex))]
         [meta-started (IoErrFlag #f)])
    (handle
      (begin
        ;; 1. Pack dirty primary B+Tree pages bottom-up into `alloc.pending`
        (let-view #:mut ([tc (field new-root tables)])
          (table-chunk-flush-cow! tc cp alloc new-txid cat-tables))
        ;; 2. Pack dirty secondary KB+Tree pages bottom-up into `alloc.pending`
        (let-view #:mut ([ic (field new-root indexes)])
          (index-chunk-flush-cow! ic cp alloc new-txid cat-indexes))
        ;; 3. Pack catalog into `alloc.pending`
        (let* ([tcnt        (trunc u32 (vec-len cat-tables))]
               [icnt        (trunc u32 (vec-len cat-indexes))]
               [cat-data    (CowCatalogData tcnt icnt cat-tables cat-indexes)]
               [cat-bytes   (cow-catalog-encode cat-data)]
               [new-cat-pid (handle
                              (cow-pager-write-chain! cp alloc (COW_PT_CATALOG) new-txid cat-bytes)
                              [(PageDiskIO) (perform DiskIO)])])
          ;; 4. Record all segment IDs of this commit in `seg-list` and pack into the SAME segment PUT!
          (cow-obj-append-active-segs! alloc seg-list)
          (let* ([fl-bytes   (cow-freelist-encode seg-list)]
                 [new-fl-pid (handle
                               (cow-pager-write-chain! cp alloc (COW_PT_FREELIST) new-txid fl-bytes)
                               [(PageDiskIO) (perform DiskIO)])]
                 ;; 5. Single S3 PUT for the entire packed commit segment!
                 [next-seq   (cow-pager-flush-object-seg! cp alloc new-txid)]
                 [new-hdr    (CowMetaHdr new-txid
                                         cur-txid
                                         new-cat-pid
                                         new-txid
                                         new-fl-pid
                                         new-txid
                                         next-seq
                                         (db-engine-get-next-rowid eng)
                                         (atomic-load (field eng next-table-epoch))
                                         (atomic-load (field eng next-index-epoch))
                                         new-txid (bytes-empty))])
            ;; 6. Conditional PUT `meta/head` with `If-Match: exp-etag`!
            (set-field! meta-started failed #t)
            (let ([new-etag (cow-pager-cas-object-meta-only! cp new-hdr exp-etag)])
              (set-field! new-root deferred (vec-new #:types (u64)))
              (ObjCasResult new-hdr new-etag)))))
      [(CasConflict)
       (let-view ([orphans (field alloc obj-segs)])
         (let ([_d (cow-obj-delete-segs! cp orphans 0)]) (void)))
       (perform CasConflict)]
      [(DiskIO)
       ;; Only delete immediately if failure occurred BEFORE `PUT meta/head` started!
       ;; Otherwise defer at `cur-txid`: never deleted if `meta/head` actually landed
       ;; (kept in live `seg-list`), and reclaimed once a later sync/GC confirms it is orphaned.
       (let-view ([orphans (field alloc obj-segs)])
         (if (field meta-started failed)
             (cow-obj-defer-segs! cp orphans (if (> cur-txid 0) cur-txid 1))
             (let ([_d (cow-obj-delete-segs! cp orphans 0)]) (void))))
       (perform DiskIO)])))

;; Flush & publish an object-storage root against explicit `exp-etag` & `cur-txid`.
(define-fn (cow-flush-and-publish-object-root-etag! [eng : (Ref DbEngine)]
                                                    [cp : (Ref CowPager)]
                                                    [new-root : DbRoot]
                                                    [cur-txid : u64]
                                                    [exp-etag : (Ref Bytes)]) -> u64
  #:effects (DiskIO CasConflict SuspendWait)
  (let* ([new-txid (field new-root commit-seq)]
         [res      (cow-flush-root-object-etag! eng cp new-root cur-txid exp-etag)])
    (with-view ([nh (field res hdr)]
                [ne (field res etag)])
      (db-engine-object-install-published! eng cp nh ne (share new-root)))
    new-txid))

;; Flush & publish an object-storage root against current `cp.head-etag`.
(define-fn (cow-flush-and-publish-object-root! [eng : (Ref DbEngine)]
                                               [cp : (Ref CowPager)]
                                               [new-root : DbRoot]) -> u64
  #:effects (DiskIO CasConflict SuspendWait)
  (let ([exp-etag (cow-pager-head-etag cp)]
        [cur-txid (cow-pager-txid cp)])
    (cow-flush-and-publish-object-root-etag! eng cp new-root cur-txid exp-etag)))

;; Publish one object-storage commit or coalesced group-commit batch against explicit `exp-etag`.
;; Tier 1 fast path: tries inline `meta/head` delta first (1 CAS PUT, 0 segment PUTs!).
;; Automatically falls back to `cow-flush-and-publish-object-root-etag!` (1 packed segment PUT
;; + 1 CAS PUT with empty delta) whenever the accumulated delta exceeds `COW_DELTA_CAP` (1960 B)
;; or the batch contains DDL/truncation/bulk writes.
(define-fn (cow-publish-object-commit-etag! [eng : (Ref DbEngine)]
                                            [cp : (Ref CowPager)]
                                            [new-root : DbRoot]
                                            [base-ver : u64]
                                            [delta : (Ref CowDelta)]
                                            [exp-etag : (Ref Bytes)]) -> u64
  #:effects (DiskIO CasConflict SuspendWait)
  (when (!= (sqlite_io_peek_page_err) 0)
    (perform DiskIO))
  (let ([ver (field new-root commit-seq)])
    (match (cow-pager-try-delta-object-cas! cp delta base-ver ver
                                            (db-engine-get-next-rowid eng)
                                            (atomic-load (field eng next-table-epoch))
                                            (atomic-load (field eng next-index-epoch))
                                            exp-etag)
      [(SomeObjDelta nh ne)
       (db-engine-object-install-published! eng cp nh ne (share new-root))
       ver]
      [(NoObjDelta)
       (cow-flush-and-publish-object-root-etag! eng cp new-root base-ver exp-etag)])))

;; Return the latest txid durably flushed to `CowPager` (equals `commit-seq` on `:memory:` engines).
(define-fn (db-engine-cow-flushed-txid [eng : (Ref DbEngine)]) -> u64
  (match (let-view ([cv (field eng cow-pager)]) (cow-vec-opt cv))
    [(NoCowPager) (db-engine-commit-seq eng)]
    [(SomeCowPager cp-sh)
     (let-view ([cp (shared-deref cp-sh)])
       (cow-pager-txid cp))]))

;; Return the latest power-loss-durable (fsynced anchor) txid on POSIX CoW, or flushed txid on S3/:memory:.
(define-fn (db-engine-cow-synced-txid [eng : (Ref DbEngine)]) -> u64
  (match (let-view ([cv (field eng cow-pager)]) (cow-vec-opt cv))
    [(NoCowPager) (db-engine-commit-seq eng)]
    [(SomeCowPager cp-sh)
     (let-view ([cp (shared-deref cp-sh)])
       (if (cow-pager-is-object? cp)
           (cow-pager-txid cp)
           (cow-pager-synced-txid cp)))]))

;; Durable LSN safe to stream for logical replication:
;;   - Object storage: `flushed_txid` (gates Tier-3 deferred-flush RAM commits until S3 CAS lands!)
;;   - POSIX CoW: `cow-pager-txid` (or `synced-txid` when `strict-sync?` is #t)
;;   - `:memory:`: `commit-seq`
(define-fn (db-engine-durable-lsn [eng : (Ref DbEngine)] [strict-sync? : bool]) -> u64
  (if strict-sync?
      (db-engine-cow-synced-txid eng)
      (db-engine-cow-flushed-txid eng)))

;; Stage a Tier 3 deferred-flush upload for any dirty in-RAM commits (`commit-seq > cp.txid`).
;; Uploads ONE packed segment + ONE conditional `PUT meta/head` WITHOUT modifying `eng.root-ptr`,
;; so concurrent RAM commits arriving mid-PUT are never clobbered.
;; Caller installs the dehydrated root under serialization via `db-engine-flush-object-install!`.
(define-fn (db-engine-flush-object-stage! [eng : (Ref DbEngine)]) -> ObjFlushStaged
  (match (let-view ([cv (field eng cow-pager)]) (cow-vec-opt cv))
    [(NoCowPager)
     (ObjFlushStaged 0 0 (db-engine-snapshot-clone eng))]
    [(SomeCowPager cp-sh)
     (let-view ([cp (shared-deref cp-sh)])
       (if (not (cow-pager-is-object? cp))
           (ObjFlushStaged 0 0 (db-engine-snapshot-clone eng))
           (let* ([base        (db-engine-object-capture-base eng cp)]
                  [snap-ver    (field base ver)]
                  [flushed-ver (field base flushed-ver)])
             (if (<= snap-ver flushed-ver)
                 (ObjFlushStaged 0 snap-ver (let-view ([r (field base root)]) (shared-clone r)))
                 (let ([next-rid (db-engine-get-next-rowid eng)])
                   (handle
                     (handle
                       (let* ([dst (let-view ([r (field base root)])
                                     (db-root-clone-struct r snap-ver next-rid))]
                              [res (let-view ([be (field base etag)])
                                     (cow-flush-root-object-etag! eng cp dst flushed-ver be))])
                         (let ([locked   (cow-pager-try-lock-sync! cp)]
                               [base-lin (with-view ([r (field base root)]) (db-root-lineage r))])
                           (with-view ([nh (field res hdr)]
                                       [ne (field res etag)])
                             (when (and (= base-lin (db-engine-root-lineage eng))
                                        (> (field nh txid) (cow-pager-txid cp)))
                               (cow-pager-apply-object-meta-locked! cp nh ne)))
                           (when locked
                             (cow-pager-unlock-sync! cp)))
                         (ObjFlushStaged 1 snap-ver (share dst)))
                       [(SuspendWait _tok) 0])
                     [(CasConflict) (ObjFlushStaged -2 snap-ver (let-view ([r (field base root)]) (shared-clone r)))]
                     [(DiskIO)      (ObjFlushStaged -1 snap-ver (let-view ([r (field base root)]) (shared-clone r)))]))))))] ))

;; Install the dehydrated root produced by `db-engine-flush-object-stage!` ONLY if `eng` is
;; still at the same `(commit-seq, lineage)` (so neither newer deferred RAM commits nor a
;; switched branch sharing `snap-ver` are ever overwritten).
(define-fn (db-engine-flush-object-install! [eng : (Ref DbEngine)]
                                            [staged : (Ref ObjFlushStaged)]) -> Unit
  (when (and (= (field staged status) 1)
             (= (db-engine-commit-seq eng) (field staged snap-ver))
             (= (db-engine-root-lineage eng)
                (let-view ([sr (field staged root)]) (db-root-lineage sr))))
    (let ([r (let-view ([sr (field staged root)]) (shared-clone sr))])
      (db-engine-publish-root! eng r))))

;; Convenience single-caller flush: stages dirty RAM commits to S3 and installs dehydrated root.
;; Returns 0 (already clean), 1 (flushed), -1 (DiskIO), or -2 (CasConflict).
(define-fn (db-engine-flush-object-dirty! [eng : (Ref DbEngine)]) -> i32
  (let ([staged (db-engine-flush-object-stage! eng)])
    (db-engine-flush-object-install! eng staged)
    (field staged status)))

;; Helper for `db-engine-gc-objects!`: partition segment directory entries without `handle` inside `vec-with-slice`.
(define-fn (cow-obj-partition-gc-segs! [entries : (Ref (Vec CowFreedPage))]
                                       [retire-active-at : u64]
                                       [eff-keep : u64]
                                       [to-delete : (Mut (Vec u64))]
                                       [kept : (Mut (Vec CowFreedPage))]) -> Unit
  (vec-with-slice #:types (CowFreedPage Unit) entries
    (lambda ([es : (Ref (Slice CowFreedPage n))] [n : u64])
      (for-index ([i n])
        (with-view ([e es -> (slice-at i)])
          (let* ([sid (field e pid)]
                 [ret0 (field e retired-at)]
                 [ret  (if (and (= ret0 0) (> retire-active-at 0)) retire-active-at ret0)])
            (when (> sid 0)
              (if (and (> ret 0) (<= ret eff-keep))
                  (vec-push! to-delete sid)
                  (vec-push! kept (CowFreedPage sid ret))))))))))

;; Compact live B+Trees (if `compact?`) into a fresh segment and delete unreachable retired segments
;; whose `retired-at <= eff-keep` (snapshot-safe GC!).
;; If `min-keep-txid == 0`, uses `new-txid` when no local active snapshots exist (else `0` = keep all).
;; Returns deleted segment count (`>= 0`), or `-1` on I/O error.
(define-fn (db-engine-gc-objects-inner! [eng : (Ref DbEngine)]
                                        [cp : (Ref CowPager)]
                                        [compact? : bool]
                                        [min-keep-txid : u64]
                                        [extra-active-snaps : u64]) -> i64
  #:effects (SuspendWait)
  (if (cow-pager-read-only? cp)
      -1
      (let ([sy (db-engine-sync-remote-ex! eng)])
        (if (< sy 0)
            -1
            (handle
              ;; Retire through `meta/registry` instead of deleting inline when other branches or
              ;; snapshots may share segments, or when readers on other nodes may still need them
              ;; (`cow-obj-has-active-readers?` only sees this engine's own readers).
              (let* ([via-reg?   (or (cow-pager-has-remote-readers? cp)
                                     (match (cow-pager-load-registry cp)
                                       [(NoBranchReg) #f]
                                       [(SomeBranchReg _r _e) #t]))]
                     [base       (db-engine-object-capture-base eng cp)]
                     [cur-txid   (field base flushed-ver)]
                     [local-ver  (field base ver)]
                     [base-ver   (if (> local-ver cur-txid) local-ver cur-txid)]
                     [seg-list   (cow-obj-load-seg-list cp)]
                     [empty-del  (vec-new #:types (u64))]
                     [pre-del0   (if via-reg? 0 (cow-obj-drain-deferred-gc-safe! cp seg-list empty-del 0))]
                     [_md        (cow-obj-merge-deferred-gc! cp seg-list)]
                     [to-delete  (vec-new #:types (u64))]
                     [kept       (vec-new #:types (CowFreedPage))])
                (if compact?
                    (let* ([next-rid     (db-engine-get-next-rowid eng)]
                           [next-tep     (atomic-load (field eng next-table-epoch))]
                           [next-iep     (atomic-load (field eng next-index-epoch))]
                           [compacted    (let-view ([cur (field base root)])
                                           (db-root-compact-cow cur cp))]
                           [new-txid     (+ base-ver 1)]
                           ;; Local active readers MUST ALWAYS be protected even when caller passed
                           ;; an explicit `min-keep-txid > 0` for remote readers!
                           [has-local    (cow-obj-has-active-readers? eng cp extra-active-snaps)]
                           [eff-keep     (if via-reg?
                                             #xffffffffffffffff
                                             (if has-local
                                                 0
                                                 (if (> min-keep-txid 0)
                                                     (if (< min-keep-txid new-txid) min-keep-txid new-txid)
                                                     new-txid)))]
                           [dst          (db-root-clone-struct compacted new-txid next-rid)]
                           [alloc        (cow-alloc-begin-object-unique cp (cow-pager-next-page-id cp) seg-list)]
                           [cat-tabs     (vec-new #:types (CowCatalogTable))]
                           [cat-idxs     (vec-new #:types (CowCatalogIndex))]
                           [meta-started (IoErrFlag #f)])
                      (cow-obj-partition-gc-segs! seg-list new-txid eff-keep to-delete kept)
                      (handle
                        (begin
                          (let-view #:mut ([tc (field dst tables)])
                            (table-chunk-flush-cow! tc cp alloc new-txid cat-tabs))
                          (let-view #:mut ([ic (field dst indexes)])
                            (index-chunk-flush-cow! ic cp alloc new-txid cat-idxs))
                          (let* ([tcnt        (trunc u32 (vec-len cat-tabs))]
                                 [icnt        (trunc u32 (vec-len cat-idxs))]
                                 [cat-data    (CowCatalogData tcnt icnt cat-tabs cat-idxs)]
                                 [cat-bytes   (cow-catalog-encode cat-data)]
                                 [new-cat-pid (handle
                                                (cow-pager-write-chain! cp alloc (COW_PT_CATALOG) new-txid cat-bytes)
                                                [(PageDiskIO) (perform DiskIO)])])
                            (cow-obj-append-active-segs! alloc kept)
                            (let* ([fl-bytes   (cow-freelist-encode kept)]
                                   [new-fl-pid (handle
                                                 (cow-pager-write-chain! cp alloc (COW_PT_FREELIST) new-txid fl-bytes)
                                                 [(PageDiskIO) (perform DiskIO)])]
                                   [next-seq   (cow-pager-flush-object-seg! cp alloc new-txid)]
                                   [new-hdr    (CowMetaHdr new-txid
                                                           cur-txid
                                                           new-cat-pid
                                                           new-txid
                                                           new-fl-pid
                                                           new-txid
                                                           next-seq
                                                           next-rid
                                                           next-tep
                                                           next-iep
                                                           new-txid (bytes-empty))])
                              (set-field! meta-started failed #t)
                              (let ([new-etag (let-view ([be (field base etag)])
                                                (cow-pager-cas-object-meta-only! cp new-hdr be))])
                                (db-engine-object-install-published! eng cp new-hdr new-etag (share dst)))
                              ;; When retiring via `meta/registry`, NEVER delete segments inline — queue displaced
                              ;; segments into `meta/registry.retired-segs` for branch-safe `sweep`.
                              ;; If `meta/registry` update fails transiently, push displaced segs back into
                              ;; RAM deferred-gc so no segment is ever orphaned.
                              (if via-reg?
                                  (begin
                                    (let ([qok : bool
                                           (handle
                                             (cow-pager-registry-retire-segs! cp to-delete)
                                             [(DiskIO)  #f]
                                             [(Corrupt) #f])])
                                      (if qok
                                          (cow-obj-flush-deferred-to-registry! cp)
                                          (cow-obj-defer-segs! cp to-delete new-txid)))
                                    0)
                                  ;; Dekker seq-cst post-publish check: ALWAYS protect racing local readers,
                                  ;; regardless of whether `min-keep-txid` was 0 or explicit!
                                  (if (cow-obj-has-active-readers? eng cp 0)
                                      (begin
                                        (cow-obj-defer-segs! cp to-delete new-txid)
                                        (zext i64 pre-del0))
                                      (let* ([def-del (if (> eff-keep 0) (cow-obj-drain-deferred-gc-safe! cp kept to-delete eff-keep) 0)]
                                             [del-cnt (cow-obj-delete-segs! cp to-delete eff-keep)])
                                        (zext i64 (+ pre-del0 (+ def-del del-cnt)))))))))
                        [(CasConflict)
                         (let-view ([orphans (field alloc obj-segs)])
                           (let ([_d (cow-obj-delete-segs! cp orphans 0)]) (void)))
                         (let ([_s2 (db-engine-sync-remote! eng)]) (void))
                         (zext i64 pre-del0)]
                        [(DiskIO)
                         (let-view ([orphans (field alloc obj-segs)])
                           (if (field meta-started failed)
                               (cow-obj-defer-segs! cp orphans (if (> cur-txid 0) cur-txid 1))
                               (let ([_d (cow-obj-delete-segs! cp orphans 0)]) (void))))
                         -1]))
                    ;; Sweep-only GC (no compaction): when retiring via registry, never delete inline;
                    ;; flush any RAM deferred-gc orphan segs into `meta/registry` for branch-safe `sweep`.
                    (if via-reg?
                        (begin
                          (cow-obj-flush-deferred-to-registry! cp)
                          0)
                        (let* ([has-local (cow-obj-has-active-readers? eng cp extra-active-snaps)]
                               [eff-keep  (if has-local
                                              0
                                              (if (> min-keep-txid 0)
                                                  (if (< min-keep-txid base-ver) min-keep-txid base-ver)
                                                  base-ver))])
                          (cow-obj-partition-gc-segs! seg-list 0 eff-keep to-delete kept)
                          (if (= (vec-len to-delete) 0)
                              (let ([def-del (if (> eff-keep 0) (cow-obj-drain-deferred-gc-safe! cp kept to-delete eff-keep) 0)])
                                (zext i64 (+ pre-del0 def-del)))
                              (let* ([new-txid     (+ base-ver 1)]
                                     [next-rid     (db-engine-get-next-rowid eng)]
                                     [next-tep     (atomic-load (field eng next-table-epoch))]
                                     [next-iep     (atomic-load (field eng next-index-epoch))]
                                     [needs-fold?  (or (> (cow-pager-cur-delta-len cp) 0) (> local-ver cur-txid))]
                                     [dst          (let-view ([cur (field base root)])
                                                     (db-root-clone-struct cur new-txid next-rid))]
                                     [alloc        (cow-alloc-begin-object-unique cp (cow-pager-next-page-id cp) seg-list)]
                                     [meta-started (IoErrFlag #f)])
                                (handle
                                  (if needs-fold?
                                      (let ([cat-tabs (vec-new #:types (CowCatalogTable))]
                                            [cat-idxs (vec-new #:types (CowCatalogIndex))])
                                        (let-view #:mut ([tc (field dst tables)])
                                          (table-chunk-flush-cow! tc cp alloc new-txid cat-tabs))
                                        (let-view #:mut ([ic (field dst indexes)])
                                          (index-chunk-flush-cow! ic cp alloc new-txid cat-idxs))
                                        (let* ([tcnt        (trunc u32 (vec-len cat-tabs))]
                                               [icnt        (trunc u32 (vec-len cat-idxs))]
                                               [cat-data    (CowCatalogData tcnt icnt cat-tabs cat-idxs)]
                                               [cat-bytes   (cow-catalog-encode cat-data)]
                                               [new-cat-pid (handle
                                                              (cow-pager-write-chain! cp alloc (COW_PT_CATALOG) new-txid cat-bytes)
                                                              [(PageDiskIO) (perform DiskIO)])])
                                          (cow-obj-append-active-segs! alloc kept)
                                          (let* ([fl-bytes   (cow-freelist-encode kept)]
                                                 [new-fl-pid (handle
                                                               (cow-pager-write-chain! cp alloc (COW_PT_FREELIST) new-txid fl-bytes)
                                                               [(PageDiskIO) (perform DiskIO)])]
                                                 [next-seq   (cow-pager-flush-object-seg! cp alloc new-txid)]
                                                 [new-hdr    (CowMetaHdr new-txid
                                                                         cur-txid
                                                                         new-cat-pid
                                                                         new-txid
                                                                         new-fl-pid
                                                                         new-txid
                                                                         next-seq
                                                                         next-rid
                                                                         next-tep
                                                                         next-iep
                                                                         new-txid (bytes-empty))])
                                            (set-field! meta-started failed #t)
                                            (let ([new-etag (let-view ([be (field base etag)])
                                                              (cow-pager-cas-object-meta-only! cp new-hdr be))])
                                              (db-engine-object-install-published! eng cp new-hdr new-etag (share dst)))
                                            (if (cow-obj-has-active-readers? eng cp 0)
                                                (begin
                                                  (cow-obj-defer-segs! cp to-delete new-txid)
                                                  (zext i64 pre-del0))
                                                (let* ([def-del (if (> eff-keep 0) (cow-obj-drain-deferred-gc-safe! cp kept to-delete eff-keep) 0)]
                                                       [del-cnt (cow-obj-delete-segs! cp to-delete eff-keep)])
                                                  (zext i64 (+ pre-del0 (+ def-del del-cnt))))))))
                                      (begin
                                        (cow-obj-append-active-segs! alloc kept)
                                        (let* ([fl-bytes   (cow-freelist-encode kept)]
                                               [new-fl-pid (handle
                                                             (cow-pager-write-chain! cp alloc (COW_PT_FREELIST) new-txid fl-bytes)
                                                             [(PageDiskIO) (perform DiskIO)])]
                                               [next-seq   (cow-pager-flush-object-seg! cp alloc new-txid)]
                                               [new-hdr    (CowMetaHdr new-txid
                                                                       cur-txid
                                                                       (cow-pager-catalog-pid cp)
                                                                       (cow-pager-catalog-txid cp)
                                                                       new-fl-pid
                                                                       new-txid
                                                                       next-seq
                                                                       next-rid
                                                                       next-tep
                                                                       next-iep
                                                                       new-txid (bytes-empty))])
                                          (set-field! meta-started failed #t)
                                          (let ([new-etag (let-view ([be (field base etag)])
                                                            (cow-pager-cas-object-meta-only! cp new-hdr be))])
                                            (db-engine-object-install-published! eng cp new-hdr new-etag (share dst)))
                                          (if (cow-obj-has-active-readers? eng cp 0)
                                              (begin
                                                (cow-obj-defer-segs! cp to-delete new-txid)
                                                (zext i64 pre-del0))
                                              (let* ([def-del (if (> eff-keep 0) (cow-obj-drain-deferred-gc-safe! cp kept to-delete eff-keep) 0)]
                                                     [del-cnt (cow-obj-delete-segs! cp to-delete eff-keep)])
                                                (zext i64 (+ pre-del0 (+ def-del del-cnt))))))))
                                  [(CasConflict)
                                   (let-view ([orphans (field alloc obj-segs)])
                                     (let ([_d (cow-obj-delete-segs! cp orphans 0)]) (void)))
                                   (let ([_s2 (db-engine-sync-remote! eng)]) (void))
                                   (zext i64 pre-del0)]
                                  [(DiskIO)
                                   (let-view ([orphans (field alloc obj-segs)])
                                     (if (field meta-started failed)
                                         (cow-obj-defer-segs! cp orphans (if (> cur-txid 0) cur-txid 1))
                                         (let ([_d (cow-obj-delete-segs! cp orphans 0)]) (void))))
                                   -1])))))))
              [(DiskIO)  -1]
              [(Corrupt) -1])))))

(define-fn (db-engine-gc-objects-ex! [eng : (Ref DbEngine)]
                                     [compact? : bool]
                                     [min-keep-txid : u64]
                                     [extra-active-snaps : u64]) -> i64
  (match (let-view ([cv (field eng cow-pager)]) (cow-vec-opt cv))
    [(NoCowPager) 0]
    [(SomeCowPager cp-sh)
     (let-view ([cp (shared-deref cp-sh)])
       (if (not (cow-pager-is-object? cp))
           0
           (handle
             (db-engine-gc-objects-inner! eng cp compact? min-keep-txid extra-active-snaps)
             [(SuspendWait _tok) 0])))]))

(define-fn (db-engine-gc-objects! [eng : (Ref DbEngine)]
                                  [compact? : bool]
                                  [min-keep-txid : u64]) -> i64
  (db-engine-gc-objects-ex! eng compact? min-keep-txid 0))

;; Flush dirty pages of `new-root`, write catalog + epoch-gated freelist, fsync, flip dual-meta,
;; fsync, publish to `.shm`, and install the dehydrated `DbRoot` into `eng.root-ptr`.
;; Caller MUST hold `WRITER_LOCK` and have synced `eng` beforehand!
(define-fn (cow-flush-and-publish-root! [eng : (Ref DbEngine)]
                                        [cp : (Ref CowPager)]
                                        [new-root : DbRoot]
                                        [retired-pids : (Ref (Vec u64))]) -> u64
  #:effects (DiskIO)
  (if (cow-pager-is-object? cp)
      (handle
        (handle
          (cow-flush-and-publish-object-root! eng cp new-root)
          [(SuspendWait _tok) 0])
        [(CasConflict) (perform DiskIO)])
      ;; A successful frame write warms the cache before the catalog and meta
      ;; writes. If publication fails, a different process can reuse both the
      ;; page and its proposed txid. Discard those entries under WRITER_LOCK.
      (let ([new-txid (field new-root commit-seq)])
        (let ([staged
               (handle
                 (cow-flush-root-locked! eng cp new-root retired-pids)
                 [(DiskIO)
                  (let ([_n (cow-pager-evict-all! cp)]) (void))
                  (perform DiskIO)])])
          ;; Swap local root BEFORE publishing `cp.txid` and `.shm` so same-process
          ;; readers never observe `shm.commit_seq > db-engine-commit-seq(eng)`.
          (db-engine-publish-root! eng (share new-root))
          (cow-pager-finish-publish! cp staged)
          new-txid))))

(define-fn (cow-flush-root-locked! [eng : (Ref DbEngine)]
                                  [cp : (Ref CowPager)]
                                  [new-root : (Mut DbRoot)]
                                  [retired-pids : (Ref (Vec u64))]) -> CowStagedMeta
  #:effects (DiskIO)
  (when (cow-pager-read-only? cp)
    (perform DiskIO))
  (let* ([new-txid    (field new-root commit-seq)]
         [cur-txid    (cow-pager-txid cp)]
         [prev-txid   (cow-pager-prev-txid cp)]
         [old-cat-pid (cow-pager-catalog-pid cp)]
         [old-fl-pid  (cow-pager-freelist-pid cp)]
         [alloc       (cow-alloc-begin cp cur-txid prev-txid)]
         [cat-tables  (vec-new #:types (CowCatalogTable))]
         [cat-indexes (vec-new #:types (CowCatalogIndex))])
    ;; 1. Flush dirty primary B+Tree pages bottom-up & dehydrate TableSlots
    (let-view #:mut ([tc (field new-root tables)])
      (table-chunk-flush-cow! tc cp alloc new-txid cat-tables))
    ;; 2. Flush dirty secondary KB+Tree pages bottom-up & dehydrate IndexSlots
    (let-view #:mut ([ic (field new-root indexes)])
      (index-chunk-flush-cow! ic cp alloc new-txid cat-indexes))
    ;; Finish any contiguous run before allocating catalog pages and
    ;; publishing the physical root. A short write aborts this commit.
    (handle (cow-pager-drain! cp alloc)
      [(PageDiskIO) (perform DiskIO)])
    ;; 3. Encode & write catalog page chain
    (let* ([tcnt        (trunc u32 (vec-len cat-tables))]
           [icnt        (trunc u32 (vec-len cat-indexes))]
           [cat-data    (CowCatalogData tcnt icnt cat-tables cat-indexes)]
           [cat-bytes   (cow-catalog-encode cat-data)]
           [new-cat-pid (handle
                          (cow-pager-write-chain! cp alloc (COW_PT_CATALOG) new-txid cat-bytes)
                          [(PageDiskIO) (perform DiskIO)])])
      ;; 4. Expand retired chains (data + old catalog + old freelist), deduplicate, drain the
      ;;    unused `alloc.reusable`, and pick the new freelist chain's pages (see the helper).
      (let* ([fl-chain   (let-view ([pids (field new-root deferred)])
                           (cow-merge-retired-freelist! cp alloc retired-pids pids old-cat-pid old-fl-pid new-txid))]
      ;; 5. Write freelist chain (skip writing a page if freelist is empty)
             [fl-len     (let-view ([kf (field alloc kept-freelist)]) (vec-len kf))]
             [new-fl-pid : u64
              (if (= fl-len 0)
                  0
                  (let ([fl-bytes (let-view ([kf (field alloc kept-freelist)])
                                    (cow-freelist-encode kf))])
                    (handle
                      (cow-pager-write-chain-at! cp fl-chain (COW_PT_FREELIST) new-txid fl-bytes)
                      [(PageDiskIO) (perform DiskIO)])))]
             [new-fl-txid : u64 (if (>= new-fl-pid 2) new-txid 0)]
             [next-pid    (field alloc next-pid)]
             [recycled    (field alloc recycled-count)]
             [new-hdr     (CowMetaHdr new-txid
                                      cur-txid
                                      new-cat-pid
                                      new-txid
                                      new-fl-pid
                                      new-fl-txid
                                      next-pid
                                      (db-engine-get-next-rowid eng)
                                      (atomic-load (field eng next-table-epoch))
                                      (atomic-load (field eng next-index-epoch))
                                      0 (bytes-empty))])
        ;; 6. Fsync + alternating dual-meta disk write (+ meta fsync unless synchronous=NORMAL).
        ;; Caller publishes `eng.root-ptr` first, then calls `cow-pager-finish-publish!`.
        (let ([staged (cow-pager-stage-meta-commit! cp new-hdr)])
          (cow-pager-add-recycled! cp recycled)
          (set-field! new-root deferred (vec-new #:types (u64)))
          staged)))))

;; ============================================================================
;; Crash-Safe 2-Phase In-Place `VACUUM` with `ftruncate` File Shrinking
;; ============================================================================

;; Compaction is a merge with no new writes. The streaming builders retain
;; row versions and index payloads without a table-sized temporary byte arena.
(define-fn (cow-compact-bnode [cp : (Ref CowPager)]
                              [tr : (Ref (Shared BNode))]) -> (Shared BNode)
  #:effects (DiskIO)
  (let* ([io-err (IoErrFlag #f)]
         [count  (btree-count tr)]
         [tree
          (handle
            (btree-merge-rebuild-paged tr (bytes-empty) (vec-new #:types (BPackedItem))
                                       count (btree-max-ver tr))
            [(LoadBNode pid txid)
             (if (field io-err failed)
                 (btree-empty)
                 (handle
                   (cow-pager-load-bnode cp pid txid)
                   [(PageDiskIO) (set-field! io-err failed #t) (btree-empty)]
                   [(Corrupt)    (set-field! io-err failed #t) (btree-empty)]))])])
    (when (or (field io-err failed) (!= (btree-count tree) count))
      (perform DiskIO))
    tree))

(define-fn (cow-compact-kbnode [cp : (Ref CowPager)]
                               [tr : (Ref (Shared KBNode))]) -> (Shared KBNode)
  #:effects (DiskIO)
  (let* ([io-err (IoErrFlag #f)]
         [count  (kbtree-count tr)]
         [tree
          (handle
            (kbtree-merge-rebuild-paged tr (bytes-empty) (vec-new #:types (KPackedItem))
                                        (vec-new #:types (u8)) count (kbtree-max-ver tr))
            [(LoadKBNode pid txid)
             (if (field io-err failed)
                 (kbtree-empty)
                 (handle
                   (cow-pager-load-kbnode cp pid txid)
                   [(PageDiskIO) (set-field! io-err failed #t) (kbtree-empty)]
                   [(Corrupt)    (set-field! io-err failed #t) (kbtree-empty)]))])])
    (when (or (field io-err failed) (!= (kbtree-count tree) count))
      (perform DiskIO))
    tree))

(define-fn (table-chunk-compact-cow [src : (Ref TableChunk)]
                                    [cp : (Ref CowPager)]) -> TableChunk
  #:effects (DiskIO)
  (let ([next-compacted
         (let-view ([nx (field src next)])
           (match nx
             [(NoTableChunk) (NoTableChunk)]
             [(SomeTableChunk b)
              (let-view ([nch (box-deref b)])
                (SomeTableChunk (box-new (table-chunk-compact-cow nch cp))))]))])
    (let ([dst (TableChunk (empty-table-slots-16) next-compacted)])
      (with-view ([src-sl src -> (field slots) array-slice])
        (let-view #:mut ([dst-arr (field dst slots)])
          (loop ([i : u64 0]) #:invariant (<= i 16)
            (when (< i 16)
              (with-view ([s (slice-at src-sl i)])
                (when (field s active)
                  (let ([nslot
                         (with-view ([nm s -> (field name)]
                                     [sc s -> (field schema-blob)]
                                     [tr s -> (field tree)])
                           (let ([ctr (cow-compact-bnode cp tr)])
                             (TableSlot #t
                                        (field s table-id)
                                        (field s table-epoch)
                                        (bytes-clone nm)
                                        (bytes-clone sc)
                                        ctr)))])
                    (array-set! dst-arr i nslot))))
              (recur (+ i 1))))))
      dst)))

(define-fn (index-chunk-compact-cow [src : (Ref IndexChunk)]
                                    [cp : (Ref CowPager)]) -> IndexChunk
  #:effects (DiskIO)
  (let ([next-compacted
         (let-view ([nx (field src next)])
           (match nx
             [(NoIndexChunk) (NoIndexChunk)]
             [(SomeIndexChunk b)
              (let-view ([nch (box-deref b)])
                (SomeIndexChunk (box-new (index-chunk-compact-cow nch cp))))]))])
    (let ([dst (IndexChunk (empty-index-slots-16) next-compacted)])
      (with-view ([src-sl src -> (field slots) array-slice])
        (let-view #:mut ([dst-arr (field dst slots)])
          (loop ([i : u64 0]) #:invariant (<= i 16)
            (when (< i 16)
              (with-view ([s (slice-at src-sl i)])
                (when (field s active)
                  (let ([nslot
                         (with-view ([nm s -> (field name)]
                                     [sq s -> (field sql)]
                                     [tr s -> (field tree)])
                           (let ([ctr (cow-compact-kbnode cp tr)])
                             (IndexSlot #t
                                        (field s index-id)
                                        (field s index-epoch)
                                        (field s table-id)
                                        (field s flags)
                                        (bytes-clone nm)
                                        (bytes-clone sq)
                                        ctr)))])
                    (array-set! dst-arr i nslot))))
              (recur (+ i 1))))))
      dst)))

(define-fn (db-root-compact-cow [cur : (Ref (Shared DbRoot))]
                                [cp : (Ref CowPager)]) -> (Shared DbRoot)
  #:effects (DiskIO)
  (with-view ([r  (shared-deref cur)]
              [tc r -> (field tables)]
              [ic r -> (field indexes)])
    (let ([ctc (table-chunk-compact-cow tc cp)]
          [cic (index-chunk-compact-cow ic cp)])
      (share (DbRoot (field r commit-seq)
                     (field r next-rowid)
                     (field r table-count)
                     ctc
                     (field r index-count)
                     cic
                     (vec-new #:types (u64))
                     (field r lineage))))))

;; Sequentially flush all pages of `compacted` (all nodes have `disk-pid == 0`) starting at
;; `start-pid` with an empty freelist, returning `(VacuumFlushRes cat-pid end-pid dehydrated-root)`.
;; Never mutates `compacted`, so Phase 1 and Phase 2 both flush from the same compacted trees.
(define-fn (cow-vacuum-flush-at! [cp : (Ref CowPager)]
                                 [compacted : (Ref (Shared DbRoot))]
                                 [start-pid : u64]
                                 [max-end-pid : u64]
                                 [new-txid : u64]
                                 [next-rid : u64]) -> VacuumFlushRes
  #:effects (DiskIO)
  (let ([alloc       (cow-alloc-sequential start-pid max-end-pid)]
        [dst         (db-root-clone-struct compacted new-txid next-rid)]
        [cat-tables  (vec-new #:types (CowCatalogTable))]
        [cat-indexes (vec-new #:types (CowCatalogIndex))])
    (let-view #:mut ([tc (field dst tables)])
      (table-chunk-flush-cow! tc cp alloc new-txid cat-tables))
    (let-view #:mut ([ic (field dst indexes)])
      (index-chunk-flush-cow! ic cp alloc new-txid cat-indexes))
    (let* ([tcnt        (trunc u32 (vec-len cat-tables))]
           [icnt        (trunc u32 (vec-len cat-indexes))]
           [cat-data    (CowCatalogData tcnt icnt cat-tables cat-indexes)]
           [cat-bytes   (cow-catalog-encode cat-data)]
           [new-cat-pid (handle
                          (cow-pager-stage-chain! cp alloc (COW_PT_CATALOG) new-txid cat-bytes)
                          [(PageDiskIO) (perform DiskIO)])]
           [end-pid     (field alloc next-pid)])
      (handle (cow-pager-drain! cp alloc)
        [(PageDiskIO) (perform DiskIO)])
      (VacuumFlushRes new-cat-pid end-pid (share dst)))))

(define-fn (cow-vacuum-write-freelist! [cp : (Ref CowPager)]
                                       [start-pid : u64]
                                       [new-txid : u64]
                                       [lo1 : u64] [hi1 : u64] [ret1 : u64]
                                       [lo2 : u64] [hi2 : u64] [ret2 : u64]) -> VacuumFlRes
  #:effects (DiskIO)
  (let ([entries (vec-new #:types (CowFreedPage))])
    (when (< lo1 hi1)
      (loop ([p : u64 lo1]) #:invariant (and (>= p lo1) (<= p hi1))
        (when (< p hi1)
          (vec-push! entries (CowFreedPage p ret1))
          (recur (+! p 1)))))
    (when (< lo2 hi2)
      (loop ([p : u64 lo2]) #:invariant (and (>= p lo2) (<= p hi2))
        (when (< p hi2)
          (vec-push! entries (CowFreedPage p ret2))
          (recur (+! p 1)))))
    (if (= (vec-len entries) 0)
        (VacuumFlRes 0 start-pid)
        (let* ([alloc    (cow-alloc-sequential start-pid 0)]
               [fl-bytes (cow-freelist-encode entries)]
               [fl-pid   (handle
                           (cow-pager-stage-chain! cp alloc (COW_PT_FREELIST) new-txid fl-bytes)
                           [(PageDiskIO) (perform DiskIO)])]
               [end-pid  (field alloc next-pid)])
          (handle (cow-pager-drain! cp alloc)
            [(PageDiskIO) (perform DiskIO)])
          (VacuumFlRes fl-pid end-pid)))))

;; Crash-safe 2-phase in-place `VACUUM` on a Path B `CowPager`:
;;   - Phase 1: defragment all live tables & indexes to 100% fill factor and stage at `[p1-start .. p1-end)`
;;     (strictly disjoint from pre-vacuum `[2 .. p1-start)`), publishing dual-meta `txid = cur+1`.
;;   - Phase 2A: relocate to `[2 .. final-end)` (strictly disjoint from `[p1-start .. p1-end)`),
;;     publishing alternating meta slot `txid = cur+2` with `next-page-id = p1-end` so any reader
;;     racing in at `p1-txid` keeps `[p1-start .. p1-end)` protected.
;;   - Phase 2B: once `txid = cur+2` is published in SHM & root-ptr (preventing any new reader from
;;     pinning `p1-txid`), re-check `sqlite_shm_min_reader_snap`:
;;       - No reader pins `<= p1-txid`: publish `txid = cur+3` with `next-page-id = final-end`,
;;         `freelist-pid = 0`, then `ftruncate` to `final-end * 4096` bytes and sync.
;;       - A racing reader pinned `p1-txid`: keep `[p1-start .. p1-end)` pinned in a freelist
;;         retired at `p2a-txid` (with `[final-end .. p1-start)` immediately reusable at `ret = 0`)
;;         and publish `next-page-id = fl-end` (`>= p1-end`) without truncating, so subsequent
;;         commits never overwrite the active reader's pages and reclaim them once it finishes.
;; Returns: 0 = OK, 1 = SQLITE_BUSY (active reader snapshot), -1 = DiskIO / ENOSPC error.
(define-fn (db-engine-vacuum-cow! [eng : (Ref DbEngine)]
                                  [cp : (Ref CowPager)]) -> i32
  (if (cow-pager-read-only? cp)
      -1
      (let* ([shm  (cow-pager-shm-handle cp)]
             [lrc  (sqlite_shm_lock_writer shm)]
             [lock (cow-writer-lock-guard-new shm (= lrc 0))])
        (if (!= lrc 0)
            -1
            (if (or (= (sqlite_shm_check_alive shm) 0)
                    (let ([_sy (db-engine-sync-cow! eng)])
                      (!= (db-engine-commit-seq eng) (sqlite_shm_commit_seq shm))))
                (begin
                  (cow-writer-lock-unlock! lock)
                  -1)
                (begin
                  (sqlite_shm_begin_vacuum shm)
                  (let ([vguard (CowVacuumGuard shm (!= shm 0))])
                    (let* ([cur-txid   (cow-pager-txid cp)]
                           [snap-ceil  (+ cur-txid 1)]
                           [min-reader (sqlite_shm_min_reader_snap shm snap-ceil)])
                      (if (< min-reader snap-ceil)
                          (begin
                            (cow-vacuum-guard-release! vguard)
                            (cow-writer-lock-unlock! lock)
                            1)
                          (let ([rc : i32
                                 (handle
                                   (let* ([cur       (db-engine-snapshot-clone eng)]
                                          [next-rid  (db-engine-get-next-rowid eng)]
                                          [next-tep  (atomic-load (field eng next-table-epoch))]
                                          [next-iep  (atomic-load (field eng next-index-epoch))]
                                          [compacted (db-root-compact-cow cur cp)]
                                          [p1-start0 (cow-pager-next-page-id cp)]
                                          [p1-start  (if (< p1-start0 2) 2 p1-start0)]
                                          [p1-txid   (+ cur-txid 1)]
                                          [p1-res    (cow-vacuum-flush-at! cp compacted p1-start 0 p1-txid next-rid)]
                                          [p1-cat    (field p1-res cat-pid)]
                                          [p1-end    (field p1-res end-pid)]
                                          [p1-len    (if (>= p1-end p1-start) (- p1-end p1-start) 0)]
                                          [skip-p2?  (or (= p1-len 0) (< p1-start 2) (> p1-len (- p1-start 2)))])
                                     (if skip-p2?
                                         (let* ([fl     (cow-vacuum-write-freelist! cp p1-end p1-txid
                                                                                    2 p1-start p1-txid 0 0 0)]
                                                [fl-pid (field fl fl-pid)]
                                                [fl-tx  (if (> fl-pid 0) p1-txid 0)]
                                                [p1-hdr (CowMetaHdr p1-txid
                                                                    cur-txid
                                                                    p1-cat
                                                                    p1-txid
                                                                    fl-pid
                                                                    fl-tx
                                                                    (field fl end-pid)
                                                                    next-rid
                                                                    next-tep
                                                                    next-iep
                                                                    0 (bytes-empty))]
                                                [st1    (cow-pager-stage-meta! cp p1-hdr)])
                                           (db-engine-publish-root! eng
                                                                    (let-view ([r (field p1-res root)]) (shared-clone r)))
                                           (cow-pager-finish-publish! cp st1)
                                           (let ([_ev (cow-pager-evict-all! cp)]) (void))
                                           0)
                                         (let* ([p1-hdr (CowMetaHdr p1-txid
                                                                    cur-txid
                                                                    p1-cat
                                                                    p1-txid
                                                                    0
                                                                    0
                                                                    p1-end
                                                                    next-rid
                                                                    next-tep
                                                                    next-iep
                                                                    0 (bytes-empty))]
                                                [st1    (cow-pager-stage-meta! cp p1-hdr)])
                                           ;; Phase 1 commit: staged copy at [p1-start .. p1-end)
                                           (db-engine-publish-root! eng
                                                                    (let-view ([r (field p1-res root)]) (shared-clone r)))
                                           (cow-pager-finish-publish! cp st1)
                                           ;; Phase 2: relocate to [2 .. final-end) if no reader pinned p1-txid yet
                                           (let* ([p2-ceil (+ p1-txid 1)]
                                                  [min-r2  (sqlite_shm_min_reader_snap shm p2-ceil)])
                                             (if (< min-r2 p2-ceil)
                                                 (let* ([p1b-txid (+ p1-txid 1)]
                                                        [fl       (cow-vacuum-write-freelist! cp p1-end p1b-txid
                                                                                              2 p1-start p1-txid 0 0 0)]
                                                        [fl-pid   (field fl fl-pid)]
                                                        [fl-tx    (if (> fl-pid 0) p1b-txid 0)]
                                                        [p1b-hdr  (CowMetaHdr p1b-txid
                                                                              p1-txid
                                                                              p1-cat
                                                                              p1-txid
                                                                              fl-pid
                                                                              fl-tx
                                                                              (field fl end-pid)
                                                                              next-rid
                                                                              next-tep
                                                                              next-iep
                                                                              0 (bytes-empty))]
                                                        [p1b-root (let-view ([r (field p1-res root)])
                                                                    (db-root-clone-struct r p1b-txid next-rid))]
                                                        [st1b     (cow-pager-stage-meta! cp p1b-hdr)])
                                                   (db-engine-publish-root! eng (share p1b-root))
                                                   (cow-pager-finish-publish! cp st1b)
                                                   (let ([_ev (cow-pager-evict-all! cp)]) (void))
                                                   1)
                                                 (let* ([p2a-txid  (+ p1-txid 1)]
                                                        [p2-res    (cow-vacuum-flush-at! cp compacted 2 p1-start p2a-txid next-rid)]
                                                        [p2-cat    (field p2-res cat-pid)]
                                                        [final-end (field p2-res end-pid)]
                                                        ;; Keep next-page-id = p1-end in Phase 2A so [p1-start .. p1-end)
                                                        ;; stays protected until we verify no racing reader pins p1-txid.
                                                        [hdr2a     (CowMetaHdr p2a-txid
                                                                               p1-txid
                                                                               p2-cat
                                                                               p2a-txid
                                                                               0
                                                                               0
                                                                               p1-end
                                                                               next-rid
                                                                               next-tep
                                                                               next-iep
                                                                               0 (bytes-empty))]
                                                        [st2a      (cow-pager-stage-meta! cp hdr2a)])
                                                   ;; Phase 2A: publish alternating slot pointing to [2 .. final-end)
                                                   (db-engine-publish-root! eng
                                                                            (let-view ([r (field p2-res root)]) (shared-clone r)))
                                                   (cow-pager-finish-publish! cp st2a)
                                                   ;; Now SHM & root-ptr are at p2a-txid: no new reader can pin p1-txid.
                                                   (let* ([p2b-txid (+ p2a-txid 1)]
                                                          [can-trunc (>= (sqlite_shm_min_reader_snap shm p2a-txid) p2a-txid)]
                                                          [p2b-root  (let-view ([r (field p2-res root)])
                                                                       (db-root-clone-struct r p2b-txid next-rid))])
                                                     (if can-trunc
                                                         (let* ([hdr2b (CowMetaHdr p2b-txid
                                                                                   p2a-txid
                                                                                   p2-cat
                                                                                   p2a-txid
                                                                                   0
                                                                                   0
                                                                                   final-end
                                                                                   next-rid
                                                                                   next-tep
                                                                                   next-iep
                                                                                   0 (bytes-empty))]
                                                                [st2b  (cow-pager-stage-meta! cp hdr2b)])
                                                           ;; Phase 2B: BOTH slots point strictly inside [2 .. final-end)
                                                           (cow-pager-truncate-and-sync! cp final-end)
                                                           (db-engine-publish-root! eng (share p2b-root))
                                                           (cow-pager-finish-publish! cp st2b)
                                                           (let ([_ev (cow-pager-evict-all! cp)]) (void))
                                                           0)
                                                         ;; A racing reader pinned p1-txid during Phase 2A: retire
                                                         ;; [p1-start .. p1-end) at p2a-txid (protected by min-reader)
                                                         ;; and [final-end .. p1-start) at 0 (reusable), keeping
                                                         ;; next-page-id >= p1-end so future commits NEVER overwrite p1!
                                                         (let* ([fl     (cow-vacuum-write-freelist! cp p1-end p2b-txid
                                                                                                    final-end p1-start 0
                                                                                                    p1-start p1-end p2a-txid)]
                                                                [fl-pid (field fl fl-pid)]
                                                                [fl-tx  (if (> fl-pid 0) p2b-txid 0)]
                                                                [hdr2b  (CowMetaHdr p2b-txid
                                                                                    p2a-txid
                                                                                    p2-cat
                                                                                    p2a-txid
                                                                                    fl-pid
                                                                                    fl-tx
                                                                                    (field fl end-pid)
                                                                                    next-rid
                                                                                    next-tep
                                                                                    next-iep
                                                                                    0 (bytes-empty))]
                                                                [st2b   (cow-pager-stage-meta! cp hdr2b)])
                                                           (db-engine-publish-root! eng (share p2b-root))
                                                           (cow-pager-finish-publish! cp st2b)
                                                           (let ([_ev (cow-pager-evict-all! cp)]) (void))
                                                           0)))))))))
                                   [(DiskIO)
                                    (let ([_ev (cow-pager-evict-all! cp)]) (void))
                                    -1])])
                            (cow-vacuum-guard-release! vguard)
                            (cow-writer-lock-unlock! lock)
                            rc))))))))))

(define-fn (db-engine-vacuum! [eng : (Ref DbEngine)]) -> i32
  (match (let-view ([cv (field eng cow-pager)]) (cow-vec-opt cv))
    [(NoCowPager) 0]
    [(SomeCowPager cp-sh)
     (let-view ([cp (shared-deref cp-sh)])
       (if (cow-pager-is-object? cp)
           (if (>= (db-engine-gc-objects! eng #t 0) 0) 0 -1)
           (db-engine-vacuum-cow! eng cp)))]))

;; Wait-free outside-MVCC atomic rowid allocator.
(define-fn (db-engine-alloc-rowid [eng : (Ref DbEngine)]) -> i64
  (zext i64 (atomic-fetch-add! (field eng rowid-seq) 1 #:order relaxed)))

(define-fn (db-engine-get-next-rowid [eng : (Ref DbEngine)]) -> u64
  (atomic-load (field eng rowid-seq) #:order relaxed))

(define-fn (db-engine-sync-rowid! [eng : (Ref DbEngine)] [min-next : u64]) -> Unit
  (atomic-sync-max! (field eng rowid-seq) min-next))

;; Wait-free snapshot acquisition via per-thread epoch pinning.
(define-fn (db-engine-snapshot-clone [eng : (Ref DbEngine)]) -> (Shared DbRoot)
  (with-epoch
    (let ([cur (epoch-load (field eng root-ptr))])
      (retain cur))))

(define-fn (db-engine-restore-root! [eng : (Ref DbEngine)] [root : (Shared DbRoot)]) -> Unit
  (db-engine-publish-diverged-root! eng root))

;; Wait-free untracked point lookup directly under epoch protection (zero retain!).
(define-fn (db-engine-get-untracked [eng : (Ref DbEngine)] [table-id : u32] [key : i64]) -> OptBytes
  (cond
    [(not (db-engine-is-cow? eng))
     (with-epoch
       (let ([cur (epoch-load (field eng root-ptr))])
         (db-root-get-untracked cur table-id key)))]
    [(not (db-engine-is-object? eng))
     (let ([pin (db-engine-cow-pin-fast eng)])
       (if (not (fast-shm-pin-ok? pin))
           (NoBytes)
           (with-epoch
             (let-view ([cv (field eng cow-pager)])
               (let ([cur (epoch-load (field eng root-ptr))])
                 (handle
                   (db-root-get-untracked-paged cur table-id key)
                   [(LoadBNode pid txid) (cow-vec-load-bnode-posix cv pid txid)]))))))]
    [else
     (let* ([_pin (db-engine-cow-pin-fast eng)]
            [cur  (with-epoch (retain (epoch-load (field eng root-ptr))))])
       (let-view ([cv (field eng cow-pager)])
         (handle
           (db-root-get-untracked-paged cur table-id key)
           [(LoadBNode pid txid) (cow-vec-load-bnode cv pid txid)])))]))

;; Zero-Suspend epoch-scoped point lookup for `:memory:` and POSIX CoW engines
;; when the caller ALREADY holds a `FastShmPin` (nested inside an active scan).
(define-fn (db-engine-get-span-nonobj [eng : (Ref DbEngine)]
                                      [table-id : u32]
                                      [key : i64]) -> bool
  #:effects (EmitValSpan TableNotFound)
  (cond
    [(not (db-engine-is-cow? eng))
     (with-epoch
       (let ([cur (epoch-load (field eng root-ptr))])
         (db-root-get-span-untracked cur table-id key)))]
    [else
     (with-epoch
       (let-view ([cv (field eng cow-pager)])
         (let ([cur (epoch-load (field eng root-ptr))])
           (vec-with-ref #:types ((Shared CowPager) bool) cv 0
             (lambda ([cp-sh : (Ref (Shared CowPager))])
               (with-view ([cp (shared-deref cp-sh)]
                           [bn (cow-pager-with-bnodes cp)])
                 (handle
                   (db-root-get-span-untracked-cow-fast cur bn table-id key)
                   [(LoadBNode pid txid) (cow-pager-load-bnode-posix-safe cp pid txid)])))
             #f))))]))

;; Zero-write, zero-retain, zero-shared-clone, zero-malloc epoch-scoped point lookup!
(define-fn (db-engine-get-span-fast [eng : (Ref DbEngine)]
                                    [table-id : u32]
                                    [key : i64]) -> bool
  #:effects (EmitValSpan TableNotFound)
  (cond
    [(not (db-engine-is-cow? eng))
     (with-epoch
       (let ([cur (epoch-load (field eng root-ptr))])
         (db-root-get-span-untracked cur table-id key)))]
    [(not (db-engine-is-object? eng))
     (let ([pin (db-engine-cow-pin-fast eng)])
       (if (not (fast-shm-pin-ok? pin))
           #f
           (db-engine-get-span-nonobj eng table-id key)))]
    [else
     (let* ([_pin (db-engine-cow-pin-fast eng)]
            [cur  (with-epoch (retain (epoch-load (field eng root-ptr))))])
       (let-view ([cv (field eng cow-pager)])
         (handle
           (db-root-get-span-untracked-paged cur table-id key)
           [(LoadBNode pid txid) (cow-vec-load-bnode cv pid txid)])))]))

(define-fn (db-engine-scan-range-span-obj [eng : (Ref DbEngine)]
                                          [table-id : u32]
                                          [lo : i64]
                                          [hi : i64]) -> Unit
  #:effects (EmitKvSpan TableNotFound)
  (let ([_pin (db-engine-cow-pin-fast eng)])
    (let-view ([cv (field eng cow-pager)])
      (let ([cur (with-epoch (retain (epoch-load (field eng root-ptr))))])
        (handle
          (db-root-scan-range-span-untracked-prefetch-paged cur table-id lo hi)
          [(LoadBNode pid txid) (cow-vec-load-bnode cv pid txid)]
          [(PrefetchBPage pid)  (cow-vec-prefetch-page! cv pid)])))))

;; Zero-retain, zero-shared-clone lock-free range scan for `:memory:` and POSIX CoW;
;; object storage retains one `DbRoot` snapshot outside `with-epoch` so `SuspendWait` works.
(define-fn (db-engine-scan-range-span-fast [eng : (Ref DbEngine)]
                                           [table-id : u32]
                                           [lo : i64]
                                           [hi : i64]) -> Unit
  #:effects (EmitKvSpan TableNotFound)
  (cond
    [(not (db-engine-is-cow? eng))
     (with-epoch
       (let ([cur (epoch-load (field eng root-ptr))])
         (db-root-scan-range-span-untracked cur table-id lo hi)))]
    [(db-engine-is-object? eng)
     (db-engine-scan-range-span-obj eng table-id lo hi)]
    [else
     (let ([pin (db-engine-cow-pin-fast eng)])
       (when (fast-shm-pin-ok? pin)
         (with-epoch
           (let-view ([cv (field eng cow-pager)])
             (let ([cur (epoch-load (field eng root-ptr))])
               (vec-with-ref #:types ((Shared CowPager) Unit) cv 0
                 (lambda ([cp-sh : (Ref (Shared CowPager))])
                   (with-view ([cp (shared-deref cp-sh)]
                               [bn (cow-pager-with-bnodes cp)])
                     (handle
                       (db-root-scan-range-span-untracked-cow-fast cur bn table-id lo hi)
                       [(LoadBNode pid txid) (cow-pager-load-bnode-posix-safe cp pid txid)])))
                 (void)))))))]))

;; PRAGMA integrity_check keeps a single read-only transaction open across
;; verification and data scans, so even a concurrent commit cannot change
;; the tree being checked. Return its verified count or -1 (missing) / -2
;; (invalid). Private overlays are deliberately outside these snapshot APIs.
(define-fn (tx-snapshot-table-verify [tx : (Ref TxState)] [table-id : u32]) -> i64
  (handle
    (with-view ([sn (field tx snapshot)] [cv (field tx cow-pager)])
      (if (handle
            (with-view ([tc sn -> shared-deref (field tables)])
              (table-chunk-verify-paged tc (zext u64 table-id)))
            [(LoadBNode pid txid) (cow-vec-load-bnode cv pid txid)])
          (zext i64 (db-root-table-row-count sn table-id))
          -2))
    [(TableNotFound) -1]))

(define-fn (tx-snapshot-idx-verify [tx : (Ref TxState)] [index-id : u32]) -> i64
  (handle
    (with-view ([sn (field tx snapshot)] [cv (field tx cow-pager)])
      (if (handle
            (with-view ([ic sn -> shared-deref (field indexes)])
              (index-chunk-verify-paged ic (zext u64 index-id)))
            [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)])
          (zext i64 (db-root-idx-count sn index-id))
          -2))
    [(TableNotFound) -1]))

;; Structure check of the committed tree of table `table-id` (`PRAGMA integrity_check`):
;; 1 valid, 0 invalid, -1 TableNotFound. Holds one root retain; loads pages as needed.
(define-fn (db-engine-table-verify [eng : (Ref DbEngine)] [table-id : u32]) -> i32
  (when (db-engine-is-cow? eng)
    (let ([_s (db-engine-sync-cow! eng)]) (void)))
  (if (not (db-engine-is-cow? eng))
      (let ([cur (with-epoch (retain (epoch-load (field eng root-ptr))))])
        (handle
          (handle
            (with-view ([tc cur -> shared-deref (field tables)])
              (if (table-chunk-verify-paged tc (zext u64 table-id)) 1 0))
            [(LoadBNode _p _t) (btree-empty)])
          [(TableNotFound) -1]))
      (let ([pin (db-engine-cow-pin-fast eng)])
        (if (not (fast-shm-pin-ok? pin))
            0
            (let-view ([cv (field eng cow-pager)])
              (let ([cur (with-epoch (retain (epoch-load (field eng root-ptr))))])
                (handle
                  (handle
                    (with-view ([tc cur -> shared-deref (field tables)])
                      (if (table-chunk-verify-paged tc (zext u64 table-id)) 1 0))
                    [(LoadBNode pid txid) (cow-vec-load-bnode cv pid txid)])
                  [(TableNotFound) -1])))))))

;; As `db-engine-table-verify`, for index `index-id`.
(define-fn (db-engine-idx-verify [eng : (Ref DbEngine)] [index-id : u32]) -> i32
  (when (db-engine-is-cow? eng)
    (let ([_s (db-engine-sync-cow! eng)]) (void)))
  (if (not (db-engine-is-cow? eng))
      (let ([cur (with-epoch (retain (epoch-load (field eng root-ptr))))])
        (handle
          (handle
            (with-view ([ic cur -> shared-deref (field indexes)])
              (if (index-chunk-verify-paged ic (zext u64 index-id)) 1 0))
            [(LoadKBNode _p _t) (kbtree-empty)])
          [(TableNotFound) -1]))
      (let ([pin (db-engine-cow-pin-fast eng)])
        (if (not (fast-shm-pin-ok? pin))
            0
            (let-view ([cv (field eng cow-pager)])
              (let ([cur (with-epoch (retain (epoch-load (field eng root-ptr))))])
                (handle
                  (handle
                    (with-view ([ic cur -> shared-deref (field indexes)])
                      (if (index-chunk-verify-paged ic (zext u64 index-id)) 1 0))
                    [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)])
                  [(TableNotFound) -1])))))))

;; Wait-free epoch-scoped O(1) exact table row count (-1 if TableNotFound).
(define-fn (db-engine-table-count-fast [eng : (Ref DbEngine)] [table-id : u32]) -> i64
  (when (db-engine-is-cow? eng)
    (let ([_s (db-engine-sync-cow! eng)]) (void)))
  (with-epoch
    (let ([cur (epoch-load (field eng root-ptr))])
      (handle
        (zext i64 (db-root-table-row-count cur table-id))
        [(TableNotFound) -1]))))

;; Wait-free epoch-scoped O(log N) exact primary-key range row count (-1 if TableNotFound).
(define-fn (db-engine-table-range-count-fast [eng : (Ref DbEngine)]
                                             [table-id : u32]
                                             [lo : i64]
                                             [hi : i64]) -> i64
  (cond
    [(not (db-engine-is-cow? eng))
     (with-epoch
       (let ([cur (epoch-load (field eng root-ptr))])
         (handle
           (zext i64 (db-root-table-range-count cur table-id lo hi))
           [(TableNotFound) -1])))]
    [(not (db-engine-is-object? eng))
     (let ([pin (db-engine-cow-pin-fast eng)])
       (if (not (fast-shm-pin-ok? pin))
           0
           (with-epoch
             (let-view ([cv (field eng cow-pager)])
               (let ([cur (epoch-load (field eng root-ptr))])
                 (handle
                   (handle
                     (zext i64 (db-root-table-range-count-paged cur table-id lo hi))
                     [(LoadBNode pid txid) (cow-vec-load-bnode-posix cv pid txid)])
                   [(TableNotFound) -1]))))))]
    [else
     (let* ([_pin (db-engine-cow-pin-fast eng)]
            [cur  (with-epoch (retain (epoch-load (field eng root-ptr))))])
       (let-view ([cv (field eng cow-pager)])
         (handle
           (handle
             (zext i64 (db-root-table-range-count-paged cur table-id lo hi))
             [(LoadBNode pid txid) (cow-vec-load-bnode cv pid txid)])
           [(TableNotFound) -1])))]))

;; Wait-free epoch-scoped O(log N) k-th entry zero-copy span lookup.
(define-fn (db-engine-table-nth-span-fast [eng : (Ref DbEngine)]
                                          [table-id : u32]
                                          [k : u64]) -> bool
  #:effects (TableNotFound EmitKvSpan)
  (cond
    [(not (db-engine-is-cow? eng))
     (with-epoch
       (let ([cur (epoch-load (field eng root-ptr))])
         (db-root-table-nth-span cur table-id k)))]
    [(not (db-engine-is-object? eng))
     (let ([pin (db-engine-cow-pin-fast eng)])
       (if (not (fast-shm-pin-ok? pin))
           #f
           (with-epoch
             (let-view ([cv (field eng cow-pager)])
               (let ([cur (epoch-load (field eng root-ptr))])
                 (handle
                   (db-root-table-nth-span-paged cur table-id k)
                   [(LoadBNode pid txid) (cow-vec-load-bnode-posix cv pid txid)]))))))]
    [else
     (let* ([_pin (db-engine-cow-pin-fast eng)]
            [cur  (with-epoch (retain (epoch-load (field eng root-ptr))))])
       (let-view ([cv (field eng cow-pager)])
         (handle
           (db-root-table-nth-span-paged cur table-id k)
           [(LoadBNode pid txid) (cow-vec-load-bnode cv pid txid)])))]))

;; Wait-free epoch-scoped O(log N + limit) offset-jumping primary-key range scan.
(define-fn (db-engine-table-scan-range-offset-span-obj [eng : (Ref DbEngine)]
                                                       [table-id : u32]
                                                       [lo : i64] [hi : i64]
                                                       [offset : u64] [limit : u64]) -> u64
  #:effects (TableNotFound EmitKvSpan)
  (let* ([_pin (db-engine-cow-pin-fast eng)]
         [cur  (with-epoch (retain (epoch-load (field eng root-ptr))))])
    (let-view ([cv (field eng cow-pager)])
      (handle
        (db-root-table-scan-range-offset-span-untracked-paged cur table-id lo hi offset limit)
        [(LoadBNode pid txid) (cow-vec-load-bnode cv pid txid)]))))

(define-fn (db-engine-table-scan-range-offset-span-fast [eng : (Ref DbEngine)]
                                                        [table-id : u32]
                                                        [lo : i64]
                                                        [hi : i64]
                                                        [offset : u64]
                                                        [limit : u64]) -> u64
  #:effects (TableNotFound EmitKvSpan)
  (cond
    [(not (db-engine-is-cow? eng))
     (with-epoch
       (let ([cur (epoch-load (field eng root-ptr))])
         (db-root-table-scan-range-offset-span-untracked cur table-id lo hi offset limit)))]
    [(not (db-engine-is-object? eng))
     (let ([pin (db-engine-cow-pin-fast eng)])
       (if (not (fast-shm-pin-ok? pin))
           0
           (with-epoch
             (let-view ([cv (field eng cow-pager)])
               (let ([cur (epoch-load (field eng root-ptr))])
                 (handle
                   (db-root-table-scan-range-offset-span-untracked-paged cur table-id lo hi offset limit)
                   [(LoadBNode pid txid) (cow-vec-load-bnode-posix cv pid txid)]))))))]
    [else
     (db-engine-table-scan-range-offset-span-obj eng table-id lo hi offset limit)]))

(define-fn (db-engine-table-scan-range-offset-desc-span-obj [eng : (Ref DbEngine)]
                                                            [table-id : u32]
                                                            [lo : i64] [hi : i64]
                                                            [offset : u64] [limit : u64]) -> u64
  #:effects (TableNotFound EmitKvSpan)
  (let* ([_pin (db-engine-cow-pin-fast eng)]
         [cur  (with-epoch (retain (epoch-load (field eng root-ptr))))])
    (let-view ([cv (field eng cow-pager)])
      (handle
        (db-root-table-scan-range-offset-desc-span-untracked-paged cur table-id lo hi offset limit)
        [(LoadBNode pid txid) (cow-vec-load-bnode cv pid txid)]))))

;; Wait-free epoch-scoped O(log N + limit) DESCENDING offset-jumping primary-key range scan.
(define-fn (db-engine-table-scan-range-offset-desc-span-fast [eng : (Ref DbEngine)]
                                                             [table-id : u32]
                                                             [lo : i64]
                                                             [hi : i64]
                                                             [offset : u64]
                                                             [limit : u64]) -> u64
  #:effects (TableNotFound EmitKvSpan)
  (cond
    [(not (db-engine-is-cow? eng))
     (with-epoch
       (let ([cur (epoch-load (field eng root-ptr))])
         (db-root-table-scan-range-offset-desc-span-untracked cur table-id lo hi offset limit)))]
    [(not (db-engine-is-object? eng))
     (let ([pin (db-engine-cow-pin-fast eng)])
       (if (not (fast-shm-pin-ok? pin))
           0
           (with-epoch
             (let-view ([cv (field eng cow-pager)])
               (let ([cur (epoch-load (field eng root-ptr))])
                 (handle
                   (db-root-table-scan-range-offset-desc-span-untracked-paged cur table-id lo hi offset limit)
                   [(LoadBNode pid txid) (cow-vec-load-bnode-posix cv pid txid)]))))))]
    [else
     (db-engine-table-scan-range-offset-desc-span-obj eng table-id lo hi offset limit)]))

;; Wait-free epoch-scoped O(log N) primary-key range edge lookup (MIN when want-last=#f, MAX when #t).
(define-fn (db-engine-table-range-edge-span-fast [eng : (Ref DbEngine)]
                                                 [table-id : u32]
                                                 [lo : i64]
                                                 [hi : i64]
                                                 [want-last : bool]) -> bool
  #:effects (TableNotFound EmitKvSpan)
  (cond
    [(not (db-engine-is-cow? eng))
     (with-epoch
       (let ([cur (epoch-load (field eng root-ptr))])
         (db-root-table-range-edge-span-untracked cur table-id lo hi want-last)))]
    [(not (db-engine-is-object? eng))
     (let ([pin (db-engine-cow-pin-fast eng)])
       (if (not (fast-shm-pin-ok? pin))
           #f
           (with-epoch
             (let-view ([cv (field eng cow-pager)])
               (let ([cur (epoch-load (field eng root-ptr))])
                 (handle
                   (db-root-table-range-edge-span-untracked-paged cur table-id lo hi want-last)
                   [(LoadBNode pid txid) (cow-vec-load-bnode-posix cv pid txid)]))))))]
    [else
     (let* ([_pin (db-engine-cow-pin-fast eng)]
            [cur  (with-epoch (retain (epoch-load (field eng root-ptr))))])
       (let-view ([cv (field eng cow-pager)])
         (handle
           (db-root-table-range-edge-span-untracked-paged cur table-id lo hi want-last)
           [(LoadBNode pid txid) (cow-vec-load-bnode cv pid txid)])))]))

;; Wait-free epoch-scoped O(1) exact secondary-index entry count (-1 if TableNotFound).
(define-fn (db-engine-idx-count-fast [eng : (Ref DbEngine)] [index-id : u32]) -> i64
  (when (db-engine-is-cow? eng)
    (let ([_s (db-engine-sync-cow! eng)]) (void)))
  (with-epoch
    (let ([cur (epoch-load (field eng root-ptr))])
      (handle
        (zext i64 (db-root-idx-count cur index-id))
        [(TableNotFound) -1]))))

;; Wait-free epoch-scoped O(log N) exact secondary-index range count (-1 if TableNotFound).
(define-fn (db-engine-idx-range-count-fast [eng : (Ref DbEngine)]
                                           [index-id : u32]
                                           [lo : (Ref Bytes)]
                                           [hi : (Ref Bytes)]) -> i64
  (cond
    [(not (db-engine-is-cow? eng))
     (with-epoch
       (let ([cur (epoch-load (field eng root-ptr))])
         (handle
           (zext i64 (db-root-idx-range-count cur index-id lo hi))
           [(TableNotFound) -1])))]
    [(not (db-engine-is-object? eng))
     (let ([pin (db-engine-cow-pin-fast eng)])
       (if (not (fast-shm-pin-ok? pin))
           0
           (with-epoch
             (let-view ([cv (field eng cow-pager)])
               (let ([cur (epoch-load (field eng root-ptr))])
                 (handle
                   (handle
                     (zext i64 (db-root-idx-range-count-paged cur index-id lo hi))
                     [(LoadKBNode pid txid) (cow-vec-load-kbnode-posix cv pid txid)])
                   [(TableNotFound) -1]))))))]
    [else
     (let* ([_pin (db-engine-cow-pin-fast eng)]
            [cur  (with-epoch (retain (epoch-load (field eng root-ptr))))])
       (let-view ([cv (field eng cow-pager)])
         (handle
           (handle
             (zext i64 (db-root-idx-range-count-paged cur index-id lo hi))
             [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)])
           [(TableNotFound) -1])))]))

;; O(log N + limit) secondary index -> base-table offset-jumping row scan (zero-retain on
;; `:memory:` and POSIX CoW, zero-RC BNode lookups on POSIX CoW).
(define-fn (db-engine-idx-scan-rows-offset-span-fast [eng : (Ref DbEngine)]
                                                     [index-id : u32]
                                                     [table-id : u32]
                                                     [lo : (Ref Bytes)]
                                                     [hi : (Ref Bytes)]
                                                     [offset : u64]
                                                     [limit : u64]) -> u64
  #:effects (TableNotFound EmitKvSpan)
  (cond
    [(not (db-engine-is-cow? eng))
     (with-epoch
       (let ([cur (epoch-load (field eng root-ptr))])
         (unless (db-root-table-active? cur table-id)
           (perform TableNotFound))
         (let ([acc (EmitCountAcc 0)])
           (let ([_n
                  (handle
                    (db-root-idx-scan-range-offset-span cur index-id lo hi offset limit)
                    [(KEmitKeySpan _kb _ko _kl rid)
                     (let ([_found
                            (handle
                              (db-root-get-span-untracked cur table-id rid)
                              [(EmitValSpan buf off len)
                               (set-field! acc count (+ (field acc count) 1))
                               (perform EmitKvSpan rid buf off len)])])
                       (void))])])
             (field acc count)))))]
    [(not (db-engine-is-object? eng))
     (let ([pin (db-engine-cow-pin-fast eng)])
       (if (not (fast-shm-pin-ok? pin))
           0
           (with-epoch
             (let-view ([cv (field eng cow-pager)])
               (let ([cur (epoch-load (field eng root-ptr))])
                 (unless (db-root-table-active? cur table-id)
                   (perform TableNotFound))
                 (let ([acc (EmitCountAcc 0)])
                   (vec-with-ref #:types ((Shared CowPager) u64) cv 0
                     (lambda ([cp-sh : (Ref (Shared CowPager))])
                       (with-view ([cp (shared-deref cp-sh)]
                                   [bn (cow-pager-with-bnodes cp)])
                         (let ([_n
                                (handle
                                  (db-root-idx-scan-range-offset-span-paged cur index-id lo hi offset limit)
                                  [(LoadKBNode pid txid) (cow-pager-load-kbnode-posix-safe cp pid txid)]
                                  [(KEmitKeySpan _kb _ko _kl rid)
                                   (let ([_found
                                          (handle
                                            (db-root-get-span-untracked-cow-fast cur bn table-id rid)
                                            [(LoadBNode pid txid) (cow-pager-load-bnode-posix-safe cp pid txid)]
                                            [(EmitValSpan buf off len)
                                             (set-field! acc count (+ (field acc count) 1))
                                             (perform EmitKvSpan rid buf off len)])])
                                     (void))])])
                           (field acc count))))
                     0)))))))]
    [else
     (db-engine-idx-scan-rows-offset-span-obj eng index-id table-id lo hi offset limit)]))

(define-fn (db-engine-idx-scan-rows-offset-span-obj [eng : (Ref DbEngine)]
                                                    [index-id : u32] [table-id : u32]
                                                    [lo : (Ref Bytes)] [hi : (Ref Bytes)]
                                                    [offset : u64] [limit : u64]) -> u64
  #:effects (TableNotFound EmitKvSpan)
  (let* ([_pin (db-engine-cow-pin-fast eng)]
         [cur  (with-epoch (retain (epoch-load (field eng root-ptr))))])
    (let-view ([cv (field eng cow-pager)])
      (unless (db-root-table-active? cur table-id)
        (perform TableNotFound))
      (let ([acc (EmitCountAcc 0)])
        (let ([_n
               (handle
                 (db-root-idx-scan-range-offset-span-paged cur index-id lo hi offset limit)
                 [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)]
                 [(KEmitKeySpan _kb _ko _kl rid)
                  (let ([_found
                         (handle
                           (db-root-get-span-untracked-paged cur table-id rid)
                           [(LoadBNode pid txid) (cow-vec-load-bnode cv pid txid)]
                           [(EmitValSpan buf off len)
                            (set-field! acc count (+ (field acc count) 1))
                            (perform EmitKvSpan rid buf off len)])])
                    (void))])])
          (field acc count))))))

;; O(log N + limit) DESCENDING secondary index -> base-table offset-jumping row scan.
(define-fn (db-engine-idx-scan-rows-offset-desc-span-fast [eng : (Ref DbEngine)]
                                                          [index-id : u32]
                                                          [table-id : u32]
                                                          [lo : (Ref Bytes)]
                                                          [hi : (Ref Bytes)]
                                                          [offset : u64]
                                                          [limit : u64]) -> u64
  #:effects (TableNotFound EmitKvSpan)
  (cond
    [(not (db-engine-is-cow? eng))
     (with-epoch
       (let ([cur (epoch-load (field eng root-ptr))])
         (unless (db-root-table-active? cur table-id)
           (perform TableNotFound))
         (let ([acc (EmitCountAcc 0)])
           (let ([_n
                  (handle
                    (db-root-idx-scan-range-offset-desc-span cur index-id lo hi offset limit)
                    [(KEmitKeySpan _kb _ko _kl rid)
                     (let ([_found
                            (handle
                              (db-root-get-span-untracked cur table-id rid)
                              [(EmitValSpan buf off len)
                               (set-field! acc count (+ (field acc count) 1))
                               (perform EmitKvSpan rid buf off len)])])
                       (void))])])
             (field acc count)))))]
    [(not (db-engine-is-object? eng))
     (let ([pin (db-engine-cow-pin-fast eng)])
       (if (not (fast-shm-pin-ok? pin))
           0
           (with-epoch
             (let-view ([cv (field eng cow-pager)])
               (let ([cur (epoch-load (field eng root-ptr))])
                 (unless (db-root-table-active? cur table-id)
                   (perform TableNotFound))
                 (let ([acc (EmitCountAcc 0)])
                   (vec-with-ref #:types ((Shared CowPager) u64) cv 0
                     (lambda ([cp-sh : (Ref (Shared CowPager))])
                       (with-view ([cp (shared-deref cp-sh)]
                                   [bn (cow-pager-with-bnodes cp)])
                         (let ([_n
                                (handle
                                  (db-root-idx-scan-range-offset-desc-span-paged cur index-id lo hi offset limit)
                                  [(LoadKBNode pid txid) (cow-pager-load-kbnode-posix-safe cp pid txid)]
                                  [(KEmitKeySpan _kb _ko _kl rid)
                                   (let ([_found
                                          (handle
                                            (db-root-get-span-untracked-cow-fast cur bn table-id rid)
                                            [(LoadBNode pid txid) (cow-pager-load-bnode-posix-safe cp pid txid)]
                                            [(EmitValSpan buf off len)
                                             (set-field! acc count (+ (field acc count) 1))
                                             (perform EmitKvSpan rid buf off len)])])
                                     (void))])])
                           (field acc count))))
                     0)))))))]
    [else
     (db-engine-idx-scan-rows-offset-desc-span-obj eng index-id table-id lo hi offset limit)]))

(define-fn (db-engine-idx-scan-rows-offset-desc-span-obj [eng : (Ref DbEngine)]
                                                         [index-id : u32] [table-id : u32]
                                                         [lo : (Ref Bytes)] [hi : (Ref Bytes)]
                                                         [offset : u64] [limit : u64]) -> u64
  #:effects (TableNotFound EmitKvSpan)
  (let* ([_pin (db-engine-cow-pin-fast eng)]
         [cur  (with-epoch (retain (epoch-load (field eng root-ptr))))])
    (let-view ([cv (field eng cow-pager)])
      (unless (db-root-table-active? cur table-id)
        (perform TableNotFound))
      (let ([acc (EmitCountAcc 0)])
        (let ([_n
               (handle
                 (db-root-idx-scan-range-offset-desc-span-paged cur index-id lo hi offset limit)
                 [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)]
                 [(KEmitKeySpan _kb _ko _kl rid)
                  (let ([_found
                         (handle
                           (db-root-get-span-untracked-paged cur table-id rid)
                           [(LoadBNode pid txid) (cow-vec-load-bnode cv pid txid)]
                           [(EmitValSpan buf off len)
                            (set-field! acc count (+ (field acc count) 1))
                            (perform EmitKvSpan rid buf off len)])])
                    (void))])])
          (field acc count))))))

;; Wait-free epoch-scoped covering index-only key scan (ASC or DESC, with offset & limit,
;; ZERO base-table fetches!).
(define-fn (db-engine-idx-scan-keys-offset-span-obj [eng : (Ref DbEngine)]
                                                    [index-id : u32]
                                                    [lo : (Ref Bytes)] [hi : (Ref Bytes)]
                                                    [offset : u64] [limit : u64]
                                                    [desc : bool]) -> u64
  #:effects (TableNotFound KEmitKeySpan)
  (let* ([_pin (db-engine-cow-pin-fast eng)]
         [cur  (with-epoch (retain (epoch-load (field eng root-ptr))))])
    (let-view ([cv (field eng cow-pager)])
      (handle
        (if desc
            (db-root-idx-scan-range-offset-desc-span-paged cur index-id lo hi offset limit)
            (db-root-idx-scan-range-offset-span-paged cur index-id lo hi offset limit))
        [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)]))))

(define-fn (db-engine-idx-scan-keys-offset-span-fast [eng : (Ref DbEngine)]
                                                     [index-id : u32]
                                                     [lo : (Ref Bytes)]
                                                     [hi : (Ref Bytes)]
                                                     [offset : u64]
                                                     [limit : u64]
                                                     [desc : bool]) -> u64
  #:effects (TableNotFound KEmitKeySpan)
  (cond
    [(not (db-engine-is-cow? eng))
     (with-epoch
       (let ([cur (epoch-load (field eng root-ptr))])
         (if desc
             (db-root-idx-scan-range-offset-desc-span cur index-id lo hi offset limit)
             (db-root-idx-scan-range-offset-span cur index-id lo hi offset limit))))]
    [(not (db-engine-is-object? eng))
     (let ([pin (db-engine-cow-pin-fast eng)])
       (if (not (fast-shm-pin-ok? pin))
           0
           (with-epoch
             (let-view ([cv (field eng cow-pager)])
               (let ([cur (epoch-load (field eng root-ptr))])
                 (handle
                   (if desc
                       (db-root-idx-scan-range-offset-desc-span-paged cur index-id lo hi offset limit)
                       (db-root-idx-scan-range-offset-span-paged cur index-id lo hi offset limit))
                   [(LoadKBNode pid txid) (cow-vec-load-kbnode-posix cv pid txid)]))))))]
    [else
     (db-engine-idx-scan-keys-offset-span-obj eng index-id lo hi offset limit desc)]))

(define-fn (db-engine-idx-scan-blocks-obj [eng : (Ref DbEngine)] [index-id : u32]
                                          [lo : (Ref Bytes)] [hi : (Ref Bytes)]) -> u64
  #:effects (TableNotFound KEmitKeyBlock)
  (let* ([_pin (db-engine-cow-pin-fast eng)]
         [cur  (with-epoch (retain (epoch-load (field eng root-ptr))))])
    (let-view ([cv (field eng cow-pager)])
      (handle
        (db-root-idx-scan-key-blocks-paged cur index-id lo hi)
        [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)]))))

;; Pin one root for a whole covering range, emitting its matching leaf
;; intervals in the same order as the ascending key-at-a-time scan.
(define-fn (db-engine-idx-scan-blocks-fast [eng : (Ref DbEngine)] [index-id : u32]
                                           [lo : (Ref Bytes)] [hi : (Ref Bytes)]) -> u64
  #:effects (TableNotFound KEmitKeyBlock)
  (cond
    [(not (db-engine-is-cow? eng))
     (with-epoch
       (let ([cur (epoch-load (field eng root-ptr))])
         (handle
           (db-root-idx-scan-key-blocks-paged cur index-id lo hi)
           [(LoadKBNode _p _t) (kbtree-empty)])))]
    [(not (db-engine-is-object? eng))
     (let ([pin (db-engine-cow-pin-fast eng)])
       (if (not (fast-shm-pin-ok? pin))
           0
           (with-epoch
             (let-view ([cv (field eng cow-pager)])
               (let ([cur (epoch-load (field eng root-ptr))])
                 (handle
                   (db-root-idx-scan-key-blocks-paged cur index-id lo hi)
                   [(LoadKBNode pid txid) (cow-vec-load-kbnode-posix cv pid txid)]))))))]
    [else
     (db-engine-idx-scan-blocks-obj eng index-id lo hi)]))

;; Wait-free epoch-scoped O(log N) secondary-index range edge lookup (MIN / next-key-ge / MAX).
(define-fn (db-engine-idx-range-edge-span-fast [eng : (Ref DbEngine)]
                                               [index-id : u32]
                                               [lo : (Ref Bytes)]
                                               [hi : (Ref Bytes)]
                                               [want-last : bool]) -> bool
  #:effects (TableNotFound KEmitKeySpan)
  (cond
    [(not (db-engine-is-cow? eng))
     (with-epoch
       (let ([cur (epoch-load (field eng root-ptr))])
         (db-root-idx-range-edge-span cur index-id lo hi want-last)))]
    [(not (db-engine-is-object? eng))
     (let ([pin (db-engine-cow-pin-fast eng)])
       (if (not (fast-shm-pin-ok? pin))
           #f
           (with-epoch
             (let-view ([cv (field eng cow-pager)])
               (let ([cur (epoch-load (field eng root-ptr))])
                 (handle
                   (db-root-idx-range-edge-span-paged cur index-id lo hi want-last)
                   [(LoadKBNode pid txid) (cow-vec-load-kbnode-posix cv pid txid)]))))))]
    [else
     (let* ([_pin (db-engine-cow-pin-fast eng)]
            [cur  (with-epoch (retain (epoch-load (field eng root-ptr))))])
       (let-view ([cv (field eng cow-pager)])
         (handle
           (db-root-idx-range-edge-span-paged cur index-id lo hi want-last)
           [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)])))]))

;; Wait-free epoch-scoped live 16-quantile index NDV / fanout / skew sampler (untracked!).
(define-fn (db-engine-idx-sample-stats [eng : (Ref DbEngine)]
                                       [index-id : u32]
                                       [col0-desc : bool]) -> IdxSampleStats
  (cond
    [(not (db-engine-is-cow? eng))
     (with-epoch
       (let ([cur (epoch-load (field eng root-ptr))])
         (db-root-idx-sample-stats cur index-id col0-desc)))]
    [(not (db-engine-is-object? eng))
     (let ([pin (db-engine-cow-pin-fast eng)])
       (if (not (fast-shm-pin-ok? pin))
           (IdxSampleStats #f 0 0 0 0)
           (with-epoch
             (let-view ([cv (field eng cow-pager)])
               (let ([cur (epoch-load (field eng root-ptr))])
                 (handle
                   (db-root-idx-sample-stats-paged cur index-id col0-desc)
                   [(LoadKBNode pid txid) (cow-vec-load-kbnode-posix cv pid txid)]))))))]
    [else
     (let* ([_pin (db-engine-cow-pin-fast eng)]
            [cur  (with-epoch (retain (epoch-load (field eng root-ptr))))])
       (let-view ([cv (field eng cow-pager)])
         (handle
           (db-root-idx-sample-stats-paged cur index-id col0-desc)
           [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)])))]))

(define-fn (db-root-idx-prefetch-range-cached [root : (Ref (Shared DbRoot))]
                                              [index-id : u32]
                                              [lo : (Ref Bytes)]
                                              [hi : (Ref Bytes)]) -> Unit
  #:effects (PeekKBNode PrefetchKBPage)
  (with-view ([r root -> shared-deref] [ic r -> (field indexes)])
    (index-chunk-prefetch-range-cached ic (zext u64 index-id) lo hi)))

(define-fn (db-engine-idx-prefetch-range! [eng : (Ref DbEngine)]
                                          [index-id : u32]
                                          [lo : (Ref Bytes)]
                                          [hi : (Ref Bytes)]) -> Unit
  (when (db-engine-is-object? eng)
    (let* ([_pin (db-engine-cow-pin-fast eng)]
           [cur  (with-epoch (retain (epoch-load (field eng root-ptr))))])
      (let-view ([cv (field eng cow-pager)])
        (handle
          (db-root-idx-prefetch-range-cached cur index-id lo hi)
          [(PeekKBNode pid txid) (cow-vec-peek-kbnode cv pid txid)]
          [(PrefetchKBPage pid)  (cow-vec-prefetch-page! cv pid)])))))

(define-fn (tx-idx-prefetch-range! [tx : (Ref TxState)]
                                   [index-id : u32]
                                   [lo : (Ref Bytes)]
                                   [hi : (Ref Bytes)]) -> Unit
  (when (tx-is-object? tx)
    (with-view ([sn (field tx snapshot)]
                [cv (field tx cow-pager)])
      (handle
        (db-root-idx-prefetch-range-cached sn index-id lo hi)
        [(PeekKBNode pid txid) (cow-vec-peek-kbnode cv pid txid)]
        [(PrefetchKBPage pid)  (cow-vec-prefetch-page! cv pid)]))))

(define-fn (db-engine-prefetch-rowids! [eng : (Ref DbEngine)]
                                       [table-id : u32]
                                       [rids : (Ref (Vec i64))]) -> Unit
  (when (db-engine-is-object? eng)
    (let* ([_pin (db-engine-cow-pin-fast eng)]
           [cur  (with-epoch (retain (epoch-load (field eng root-ptr))))])
      (let-view ([cv (field eng cow-pager)])
        (obj-prefetch-rowid-slice! cur cv table-id rids 0)))))

(define-fn (tx-prefetch-rowids! [tx : (Ref TxState)]
                                [table-id : u32]
                                [rids : (Ref (Vec i64))]) -> Unit
  (when (tx-is-object? tx)
    (with-view ([sn (field tx snapshot)]
                [cv (field tx cow-pager)])
      (obj-prefetch-rowid-slice! sn cv table-id rids 0))))

(define-fn (obj-prefetch-idx-key-slice! [cur : (Ref (Shared DbRoot))]
                                        [cv : (Ref (Vec (Shared CowPager)))]
                                        [index-id : u32]
                                        [keys : (Ref (Vec Bytes))]
                                        [start : u64]) -> Unit
  (vec-with-slice #:types (Bytes Unit) keys
    (lambda ([s : (Ref (Slice Bytes m))] [m : u64])
      (when (< start m)
        (loop ([i : u64 start]) #:invariant (<= i m)
          (when (< i m)
            (with-view ([k s -> (slice-at i)])
              (handle
                (db-root-idx-prefetch-key-cached cur index-id k)
                [(PeekKBNode pid txid) (cow-vec-peek-kbnode cv pid txid)]
                [(PrefetchKBPage pid)  (cow-vec-prefetch-page! cv pid)]))
            (recur (+ i 1))))))))

(define-fn (db-engine-prefetch-idx-keys! [eng : (Ref DbEngine)]
                                         [index-id : u32]
                                         [keys : (Ref (Vec Bytes))]) -> Unit
  (when (db-engine-is-object? eng)
    (let* ([_pin (db-engine-cow-pin-fast eng)]
           [cur  (with-epoch (retain (epoch-load (field eng root-ptr))))])
      (let-view ([cv (field eng cow-pager)])
        (obj-prefetch-idx-key-slice! cur cv index-id keys 0)))))

(define-fn (tx-prefetch-idx-keys! [tx : (Ref TxState)]
                                  [index-id : u32]
                                  [keys : (Ref (Vec Bytes))]) -> Unit
  (when (tx-is-object? tx)
    (with-view ([sn (field tx snapshot)]
                [cv (field tx cow-pager)])
      (obj-prefetch-idx-key-slice! sn cv index-id keys 0))))

;; Secondary index range scan (zero-retain on `:memory:` and POSIX CoW).
(define-fn (db-engine-idx-scan-range-fast [eng : (Ref DbEngine)]
                                          [index-id : u32]
                                          [lo : (Ref Bytes)]
                                          [hi : (Ref Bytes)]) -> Unit
  #:effects (TableNotFound KEmitKv)
  (cond
    [(not (db-engine-is-cow? eng))
     (with-epoch
       (let ([cur (epoch-load (field eng root-ptr))])
         (db-root-idx-scan-range-untracked cur index-id lo hi)))]
    [(not (db-engine-is-object? eng))
     (let ([pin (db-engine-cow-pin-fast eng)])
       (when (fast-shm-pin-ok? pin)
         (with-epoch
           (let-view ([cv (field eng cow-pager)])
             (let ([cur (epoch-load (field eng root-ptr))])
               (handle
                 (db-root-idx-scan-range-untracked-paged cur index-id lo hi)
                 [(LoadKBNode pid txid) (cow-vec-load-kbnode-posix cv pid txid)]))))))]
    [else
     (let* ([_pin (db-engine-cow-pin-fast eng)]
            [cur  (with-epoch (retain (epoch-load (field eng root-ptr))))])
       (let-view ([cv (field eng cow-pager)])
         (handle
           (db-root-idx-scan-range-untracked-paged cur index-id lo hi)
           [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)])))]))

;; Zero-copy, zero-retain, zero-RC span secondary index range scan.
(define-fn (db-engine-idx-scan-range-span-fast [eng : (Ref DbEngine)]
                                               [index-id : u32]
                                               [lo : (Ref Bytes)]
                                               [hi : (Ref Bytes)]) -> Unit
  #:effects (TableNotFound KEmitKeySpan)
  (cond
    [(not (db-engine-is-cow? eng))
     (with-epoch
       (let ([cur (epoch-load (field eng root-ptr))])
         (db-root-idx-scan-range-span-untracked cur index-id lo hi)))]
    [(not (db-engine-is-object? eng))
     (let ([pin (db-engine-cow-pin-fast eng)])
       (when (fast-shm-pin-ok? pin)
         (with-epoch
           (let-view ([cv (field eng cow-pager)])
             (let ([cur (epoch-load (field eng root-ptr))])
               (vec-with-ref #:types ((Shared CowPager) Unit) cv 0
                 (lambda ([cp-sh : (Ref (Shared CowPager))])
                   (with-view ([cp (shared-deref cp-sh)]
                               [kn (cow-pager-with-kbnodes cp)])
                     (handle
                       (db-root-idx-scan-range-span-untracked-cow-fast cur kn index-id lo hi)
                       [(LoadKBNode pid txid) (cow-pager-load-kbnode-posix-safe cp pid txid)])))
                 (void)))))))]
    [else
     (let* ([_pin (db-engine-cow-pin-fast eng)]
            [cur  (with-epoch (retain (epoch-load (field eng root-ptr))))])
       (let-view ([cv (field eng cow-pager)])
         (handle
           (db-root-idx-scan-range-span-untracked-paged cur index-id lo hi)
           [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)])))]))

;; Helper: prefetch all cold base-table leaf paths for a batch of rowids in `rids[start..n)`,
;; then fetch and emit each row via `EmitKvSpan`.
(define-fn (obj-prefetch-rowid-slice! [cur : (Ref (Shared DbRoot))]
                                      [cv : (Ref (Vec (Shared CowPager)))]
                                      [table-id : u32]
                                      [rids : (Ref (Vec i64))]
                                      [start : u64]) -> Unit
  (vec-with-slice #:types (i64 Unit) rids
    (lambda ([s : (Ref (Slice i64 m))] [m : u64])
      (when (< start m)
        (loop ([i : u64 start]) #:invariant (<= i m)
          (when (< i m)
            (let ([rid (slice-ref s i)])
              (handle
                (db-root-prefetch-key-cached cur table-id rid)
                [(PeekBNode pid txid) (cow-vec-peek-bnode cv pid txid)]
                [(PrefetchBPage pid)  (cow-vec-prefetch-page! cv pid)]))
            (recur (+ i 1))))))))

(define-fn (obj-flush-idx-rowid-batch! [cur : (Ref (Shared DbRoot))]
                                       [cv : (Ref (Vec (Shared CowPager)))]
                                       [table-id : u32]
                                       [rids : (Mut (Vec i64))]) -> Unit
  #:effects (TableNotFound EmitKvSpan)
  (let ([n (vec-len rids)])
    (when (> n 0)
      ;; Pre-pass: fire parallel S3 Range GETs for all rowids whose internal path is cached
      (when (> n 1)
        (obj-prefetch-rowid-slice! cur cv table-id rids 0))
      (loop ([i : u64 0]) #:invariant (<= i n)
        (when (< i n)
          (let ([rid (vec-with-slice #:types (i64 i64) rids
                       (lambda ([s : (Ref (Slice i64 m))] [m : u64])
                         (if (< i m) (slice-ref s i) 0)))])
            (let ([_found
                   (handle
                     (db-root-get-span-untracked-paged cur table-id rid)
                     [(LoadBNode pid txid) (cow-vec-load-bnode cv pid txid)]
                     [(EmitValSpan buf off len)
                      (perform EmitKvSpan rid buf off len)])])
              (void))
            ;; After resolving the first row (which populates root/internal nodes into `bnodes`
            ;; on a cold table), re-prefetch the remaining rowids so all their leaf GETs overlap!
            (when (and (= i 0) (> n 1))
              (obj-prefetch-rowid-slice! cur cv table-id rids 1)))
          (recur (+ i 1))))
      (vec-clear! rids))))

;; Zero-Suspend secondary index -> base-table row scan (`:memory:` and POSIX CoW)
;; when the caller ALREADY holds a `FastShmPin` (nested inside an active scan).
(define-fn (db-engine-idx-scan-rows-span-nonobj [eng : (Ref DbEngine)]
                                                [index-id : u32]
                                                [table-id : u32]
                                                [lo : (Ref Bytes)]
                                                [hi : (Ref Bytes)]) -> Unit
  #:effects (TableNotFound EmitKvSpan)
  (cond
    [(not (db-engine-is-cow? eng))
     (with-epoch
       (let ([cur (epoch-load (field eng root-ptr))])
         (unless (db-root-table-active? cur table-id)
           (perform TableNotFound))
         (handle
           (db-root-idx-scan-range-span-untracked cur index-id lo hi)
           [(KEmitKeySpan _kb _ko _kl rid)
            (let ([_found
                   (handle
                     (db-root-get-span-untracked cur table-id rid)
                     [(EmitValSpan buf off len)
                      (perform EmitKvSpan rid buf off len)])])
              (void))])))]
    [else
     (with-epoch
       (let-view ([cv (field eng cow-pager)])
         (let ([cur (epoch-load (field eng root-ptr))])
           (unless (db-root-table-active? cur table-id)
             (perform TableNotFound))
           (vec-with-ref #:types ((Shared CowPager) Unit) cv 0
             (lambda ([cp-sh : (Ref (Shared CowPager))])
               (with-view ([cp (shared-deref cp-sh)]
                           [(bn kn) (cow-pager-with-caches cp)])
                 (handle
                   (db-root-idx-scan-range-span-untracked-cow-fast cur kn index-id lo hi)
                   [(LoadKBNode pid txid) (cow-pager-load-kbnode-posix-safe cp pid txid)]
                   [(KEmitKeySpan _kb _ko _kl rid)
                    (let ([_found
                           (handle
                             (db-root-get-span-untracked-cow-fast cur bn table-id rid)
                             [(LoadBNode pid txid) (cow-pager-load-bnode-posix-safe cp pid txid)]
                             [(EmitValSpan buf off len)
                              (perform EmitKvSpan rid buf off len)])])
                      (void))])))
             (void)))))]))

(define-fn (db-engine-idx-scan-rows-span-obj [eng : (Ref DbEngine)]
                                             [index-id : u32]
                                             [table-id : u32]
                                             [lo : (Ref Bytes)]
                                             [hi : (Ref Bytes)]) -> Unit
  #:effects (TableNotFound EmitKvSpan)
  (let ([_pin (db-engine-cow-pin-fast eng)])
    (let-view ([cv (field eng cow-pager)])
      (let ([cur   (with-epoch (retain (epoch-load (field eng root-ptr))))]
            [batch (vec-new #:types (i64))])
        (unless (db-root-table-active? cur table-id)
          (perform TableNotFound))
        (handle
          (db-root-idx-scan-range-span-untracked-paged cur index-id lo hi)
          [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)]
          [(KEmitKeySpan _kb _ko _kl rid)
           (vec-push! batch rid)
           (when (>= (vec-len batch) 32)
             (obj-flush-idx-rowid-batch! cur cv table-id batch))])
        (obj-flush-idx-rowid-batch! cur cv table-id batch)))))

;; Zero-retain, zero-RC secondary index -> base-table row scan (`:memory:` and POSIX CoW).
(define-fn (db-engine-idx-scan-rows-span-fast [eng : (Ref DbEngine)]
                                              [index-id : u32]
                                              [table-id : u32]
                                              [lo : (Ref Bytes)]
                                              [hi : (Ref Bytes)]) -> Unit
  #:effects (TableNotFound EmitKvSpan)
  (cond
    [(not (db-engine-is-cow? eng))
     (db-engine-idx-scan-rows-span-nonobj eng index-id table-id lo hi)]
    [(db-engine-is-object? eng)
     (db-engine-idx-scan-rows-span-obj eng index-id table-id lo hi)]
    [else
     (let ([pin (db-engine-cow-pin-fast eng)])
       (when (fast-shm-pin-ok? pin)
         (db-engine-idx-scan-rows-span-nonobj eng index-id table-id lo hi)))]))

;; Wait-free epoch-scoped secondary index first-in-range lookup (zero locks, zero retain, zero RC!).
(define-fn (db-engine-idx-first-in-range-fast [eng : (Ref DbEngine)]
                                              [index-id : u32]
                                              [lo : (Ref Bytes)]
                                              [hi : (Ref Bytes)]) -> KOptEntry
  #:effects (TableNotFound)
  (cond
    [(not (db-engine-is-cow? eng))
     (with-epoch
       (let ([cur (epoch-load (field eng root-ptr))])
         (db-root-idx-first-in-range cur index-id lo hi)))]
    [(not (db-engine-is-object? eng))
     (let ([pin (db-engine-cow-pin-fast eng)])
       (if (not (fast-shm-pin-ok? pin))
           (KNoEntry)
           (with-epoch
             (let-view ([cv (field eng cow-pager)])
               (let ([cur (epoch-load (field eng root-ptr))])
                 (vec-with-ref #:types ((Shared CowPager) KOptEntry) cv 0
                   (lambda ([cp-sh : (Ref (Shared CowPager))])
                     (with-view ([cp (shared-deref cp-sh)]
                                 [kn (cow-pager-with-kbnodes cp)])
                       (handle
                         (db-root-idx-first-in-range-cow-fast cur kn index-id lo hi)
                         [(LoadKBNode pid txid) (cow-pager-load-kbnode-posix-safe cp pid txid)])))
                   (KNoEntry)))))))]
    [else
     (let* ([_pin (db-engine-cow-pin-fast eng)]
            [cur  (with-epoch (retain (epoch-load (field eng root-ptr))))])
       (let-view ([cv (field eng cow-pager)])
         (handle
           (db-root-idx-first-in-range-paged cur index-id lo hi)
           [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)])))]))

;; Wait-free epoch-scoped clustered PK point get (zero-copy `KEmitValSpan`).
(define-fn (db-engine-idx-get-span-nonobj [eng : (Ref DbEngine)]
                                          [index-id : u32]
                                          [key : (Ref Bytes)]) -> bool
  #:effects (TableNotFound KEmitValSpan)
  (cond
    [(not (db-engine-is-cow? eng))
     (with-epoch
       (let ([cur (epoch-load (field eng root-ptr))])
         (db-root-idx-get-span-untracked cur index-id key)))]
    [else
     (with-epoch
       (let-view ([cv (field eng cow-pager)])
         (let ([cur (epoch-load (field eng root-ptr))])
           (vec-with-ref #:types ((Shared CowPager) bool) cv 0
             (lambda ([cp-sh : (Ref (Shared CowPager))])
               (with-view ([cp (shared-deref cp-sh)]
                           [kn (cow-pager-with-kbnodes cp)])
                 (handle
                   (db-root-idx-get-span-untracked-cow-fast cur kn index-id key)
                   [(LoadKBNode pid txid) (cow-pager-load-kbnode-posix-safe cp pid txid)])))
             #f))))]))

(define-fn (db-engine-idx-get-span-fast [eng : (Ref DbEngine)]
                                        [index-id : u32]
                                        [key : (Ref Bytes)]) -> bool
  #:effects (TableNotFound KEmitValSpan)
  (cond
    [(not (db-engine-is-cow? eng))
     (db-engine-idx-get-span-nonobj eng index-id key)]
    [(not (db-engine-is-object? eng))
     (let ([pin (db-engine-cow-pin-fast eng)])
       (if (not (fast-shm-pin-ok? pin))
           #f
           (db-engine-idx-get-span-nonobj eng index-id key)))]
    [else
     (let* ([_pin (db-engine-cow-pin-fast eng)]
            [cur  (with-epoch (retain (epoch-load (field eng root-ptr))))])
       (let-view ([cv (field eng cow-pager)])
         (handle
           (db-root-idx-get-span-untracked-paged cur index-id key)
           [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)])))]))

(define-fn (db-engine-idx-scan-kv-span-nonobj [eng : (Ref DbEngine)]
                                              [index-id : u32]
                                              [lo : (Ref Bytes)]
                                              [hi : (Ref Bytes)]) -> Unit
  #:effects (TableNotFound KEmitKvSpan)
  (cond
    [(not (db-engine-is-cow? eng))
     (with-epoch
       (let ([cur (epoch-load (field eng root-ptr))])
         (db-root-idx-scan-kv-span-untracked cur index-id lo hi)))]
    [else
     (with-epoch
       (let-view ([cv (field eng cow-pager)])
         (let ([cur (epoch-load (field eng root-ptr))])
           (vec-with-ref #:types ((Shared CowPager) Unit) cv 0
             (lambda ([cp-sh : (Ref (Shared CowPager))])
               (with-view ([cp (shared-deref cp-sh)]
                           [kn (cow-pager-with-kbnodes cp)])
                 (handle
                   (db-root-idx-scan-kv-span-untracked-cow-fast cur kn index-id lo hi)
                   [(LoadKBNode pid txid) (cow-pager-load-kbnode-posix-safe cp pid txid)])))
             (void)))))]))

(define-fn (db-engine-idx-scan-kv-span-obj [eng : (Ref DbEngine)]
                                           [index-id : u32]
                                           [lo : (Ref Bytes)]
                                           [hi : (Ref Bytes)]) -> Unit
  #:effects (TableNotFound KEmitKvSpan)
  (let* ([_pin (db-engine-cow-pin-fast eng)]
         [cur  (with-epoch (retain (epoch-load (field eng root-ptr))))])
    (let-view ([cv (field eng cow-pager)])
      (handle
        (db-root-idx-scan-kv-span-untracked-paged cur index-id lo hi)
        [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)]))))

;; Wait-free epoch-scoped clustered PK range KV scan (zero-copy `KEmitKvSpan`).
(define-fn (db-engine-idx-scan-kv-span-fast [eng : (Ref DbEngine)]
                                            [index-id : u32]
                                            [lo : (Ref Bytes)]
                                            [hi : (Ref Bytes)]) -> Unit
  #:effects (TableNotFound KEmitKvSpan)
  (cond
    [(not (db-engine-is-cow? eng))
     (db-engine-idx-scan-kv-span-nonobj eng index-id lo hi)]
    [(not (db-engine-is-object? eng))
     (let ([pin (db-engine-cow-pin-fast eng)])
       (when (fast-shm-pin-ok? pin)
         (db-engine-idx-scan-kv-span-nonobj eng index-id lo hi)))]
    [else
     (db-engine-idx-scan-kv-span-obj eng index-id lo hi)]))

(define-fn (db-engine-idx-scan-all-kv-span-obj [eng : (Ref DbEngine)]
                                               [index-id : u32]) -> Unit
  #:effects (TableNotFound KEmitKvSpan)
  (let* ([_pin (db-engine-cow-pin-fast eng)]
         [cur  (with-epoch (retain (epoch-load (field eng root-ptr))))])
    (let-view ([cv (field eng cow-pager)])
      (handle
        (db-root-idx-scan-all-kv-span-untracked-paged cur index-id)
        [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)]))))

;; Wait-free epoch-scoped clustered PK full-table KV scan (unbounded, zero-copy `KEmitKvSpan`).
(define-fn (db-engine-idx-scan-all-kv-span-fast [eng : (Ref DbEngine)]
                                                [index-id : u32]) -> Unit
  #:effects (TableNotFound KEmitKvSpan)
  (cond
    [(not (db-engine-is-cow? eng))
     (with-epoch
       (let ([cur (epoch-load (field eng root-ptr))])
         (db-root-idx-scan-all-kv-span-untracked cur index-id)))]
    [(not (db-engine-is-object? eng))
     (let ([pin (db-engine-cow-pin-fast eng)])
       (when (fast-shm-pin-ok? pin)
         (with-epoch
           (let-view ([cv (field eng cow-pager)])
             (let ([cur (epoch-load (field eng root-ptr))])
               (vec-with-ref #:types ((Shared CowPager) Unit) cv 0
                 (lambda ([cp-sh : (Ref (Shared CowPager))])
                   (with-view ([cp (shared-deref cp-sh)]
                               [kn (cow-pager-with-kbnodes cp)])
                     (handle
                       (db-root-idx-scan-all-kv-span-untracked-cow-fast cur kn index-id)
                       [(LoadKBNode pid txid) (cow-pager-load-kbnode-posix-safe cp pid txid)])))
                 (void)))))))]
    [else
     (db-engine-idx-scan-all-kv-span-obj eng index-id)]))

(define-fn (db-engine-idx-scan-kv-offset-span-obj [eng : (Ref DbEngine)]
                                                  [index-id : u32]
                                                  [lo : (Ref Bytes)]
                                                  [hi : (Ref Bytes)]
                                                  [offset : u64]
                                                  [limit : u64]) -> u64
  #:effects (TableNotFound KEmitKvSpan)
  (let* ([_pin (db-engine-cow-pin-fast eng)]
         [cur  (with-epoch (retain (epoch-load (field eng root-ptr))))])
    (let-view ([cv (field eng cow-pager)])
      (handle
        (db-root-idx-scan-kv-offset-span-paged cur index-id lo hi offset limit)
        [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)]))))

(define-fn (db-engine-idx-scan-kv-offset-span-fast [eng : (Ref DbEngine)]
                                                   [index-id : u32]
                                                   [lo : (Ref Bytes)]
                                                   [hi : (Ref Bytes)]
                                                   [offset : u64]
                                                   [limit : u64]) -> u64
  #:effects (TableNotFound KEmitKvSpan)
  (cond
    [(not (db-engine-is-cow? eng))
     (with-epoch
       (let ([cur (epoch-load (field eng root-ptr))])
         (db-root-idx-scan-kv-offset-span cur index-id lo hi offset limit)))]
    [(not (db-engine-is-object? eng))
     (let ([pin (db-engine-cow-pin-fast eng)])
       (if (not (fast-shm-pin-ok? pin))
           0
           (with-epoch
             (let-view ([cv (field eng cow-pager)])
               (let ([cur (epoch-load (field eng root-ptr))])
                 (handle
                   (db-root-idx-scan-kv-offset-span-paged cur index-id lo hi offset limit)
                   [(LoadKBNode pid txid) (cow-vec-load-kbnode-posix cv pid txid)]))))))]
    [else
     (db-engine-idx-scan-kv-offset-span-obj eng index-id lo hi offset limit)]))

(define-fn (db-engine-idx-scan-kv-offset-desc-span-obj [eng : (Ref DbEngine)]
                                                       [index-id : u32]
                                                       [lo : (Ref Bytes)]
                                                       [hi : (Ref Bytes)]
                                                       [offset : u64]
                                                       [limit : u64]) -> u64
  #:effects (TableNotFound KEmitKvSpan)
  (let* ([_pin (db-engine-cow-pin-fast eng)]
         [cur  (with-epoch (retain (epoch-load (field eng root-ptr))))])
    (let-view ([cv (field eng cow-pager)])
      (handle
        (db-root-idx-scan-kv-offset-desc-span-paged cur index-id lo hi offset limit)
        [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)]))))

(define-fn (db-engine-idx-scan-kv-offset-desc-span-fast [eng : (Ref DbEngine)]
                                                        [index-id : u32]
                                                        [lo : (Ref Bytes)]
                                                        [hi : (Ref Bytes)]
                                                        [offset : u64]
                                                        [limit : u64]) -> u64
  #:effects (TableNotFound KEmitKvSpan)
  (cond
    [(not (db-engine-is-cow? eng))
     (with-epoch
       (let ([cur (epoch-load (field eng root-ptr))])
         (db-root-idx-scan-kv-offset-desc-span cur index-id lo hi offset limit)))]
    [(not (db-engine-is-object? eng))
     (let ([pin (db-engine-cow-pin-fast eng)])
       (if (not (fast-shm-pin-ok? pin))
           0
           (with-epoch
             (let-view ([cv (field eng cow-pager)])
               (let ([cur (epoch-load (field eng root-ptr))])
                 (handle
                   (db-root-idx-scan-kv-offset-desc-span-paged cur index-id lo hi offset limit)
                   [(LoadKBNode pid txid) (cow-vec-load-kbnode-posix cv pid txid)]))))))]
    [else
     (db-engine-idx-scan-kv-offset-desc-span-obj eng index-id lo hi offset limit)]))

(define-fn (db-engine-idx-scan-all-kv-offset-span-obj [eng : (Ref DbEngine)]
                                                      [index-id : u32]
                                                      [offset : u64]
                                                      [limit : u64]) -> u64
  #:effects (TableNotFound KEmitKvSpan)
  (let* ([_pin (db-engine-cow-pin-fast eng)]
         [cur  (with-epoch (retain (epoch-load (field eng root-ptr))))])
    (let-view ([cv (field eng cow-pager)])
      (handle
        (db-root-idx-scan-all-kv-offset-span-paged cur index-id offset limit)
        [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)]))))

(define-fn (db-engine-idx-scan-all-kv-offset-span-fast [eng : (Ref DbEngine)]
                                                       [index-id : u32]
                                                       [offset : u64]
                                                       [limit : u64]) -> u64
  #:effects (TableNotFound KEmitKvSpan)
  (cond
    [(not (db-engine-is-cow? eng))
     (with-epoch
       (let ([cur (epoch-load (field eng root-ptr))])
         (db-root-idx-scan-all-kv-offset-span cur index-id offset limit)))]
    [(not (db-engine-is-object? eng))
     (let ([pin (db-engine-cow-pin-fast eng)])
       (if (not (fast-shm-pin-ok? pin))
           0
           (with-epoch
             (let-view ([cv (field eng cow-pager)])
               (let ([cur (epoch-load (field eng root-ptr))])
                 (handle
                   (db-root-idx-scan-all-kv-offset-span-paged cur index-id offset limit)
                   [(LoadKBNode pid txid) (cow-vec-load-kbnode-posix cv pid txid)]))))))]
    [else
     (db-engine-idx-scan-all-kv-offset-span-obj eng index-id offset limit)]))

(define-fn (db-engine-idx-scan-all-kv-offset-desc-span-obj [eng : (Ref DbEngine)]
                                                           [index-id : u32]
                                                           [offset : u64]
                                                           [limit : u64]) -> u64
  #:effects (TableNotFound KEmitKvSpan)
  (let* ([_pin (db-engine-cow-pin-fast eng)]
         [cur  (with-epoch (retain (epoch-load (field eng root-ptr))))])
    (let-view ([cv (field eng cow-pager)])
      (handle
        (db-root-idx-scan-all-kv-offset-desc-span-paged cur index-id offset limit)
        [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)]))))

(define-fn (db-engine-idx-scan-all-kv-offset-desc-span-fast [eng : (Ref DbEngine)]
                                                            [index-id : u32]
                                                            [offset : u64]
                                                            [limit : u64]) -> u64
  #:effects (TableNotFound KEmitKvSpan)
  (cond
    [(not (db-engine-is-cow? eng))
     (with-epoch
       (let ([cur (epoch-load (field eng root-ptr))])
         (db-root-idx-scan-all-kv-offset-desc-span cur index-id offset limit)))]
    [(not (db-engine-is-object? eng))
     (let ([pin (db-engine-cow-pin-fast eng)])
       (if (not (fast-shm-pin-ok? pin))
           0
           (with-epoch
             (let-view ([cv (field eng cow-pager)])
               (let ([cur (epoch-load (field eng root-ptr))])
                 (handle
                   (db-root-idx-scan-all-kv-offset-desc-span-paged cur index-id offset limit)
                   [(LoadKBNode pid txid) (cow-vec-load-kbnode-posix cv pid txid)]))))))]
    [else
     (db-engine-idx-scan-all-kv-offset-desc-span-obj eng index-id offset limit)]))

(define-fn (db-engine-idx-range-edge-kv-span-fast [eng : (Ref DbEngine)]
                                                  [index-id : u32]
                                                  [lo : (Ref Bytes)]
                                                  [hi : (Ref Bytes)]
                                                  [want-last : bool]) -> bool
  #:effects (TableNotFound KEmitKvSpan)
  (cond
    [(not (db-engine-is-cow? eng))
     (with-epoch
       (let ([cur (epoch-load (field eng root-ptr))])
         (db-root-idx-range-edge-kv-span cur index-id lo hi want-last)))]
    [(not (db-engine-is-object? eng))
     (let ([pin (db-engine-cow-pin-fast eng)])
       (if (not (fast-shm-pin-ok? pin))
           #f
           (with-epoch
             (let-view ([cv (field eng cow-pager)])
               (let ([cur (epoch-load (field eng root-ptr))])
                 (handle
                   (db-root-idx-range-edge-kv-span-paged cur index-id lo hi want-last)
                   [(LoadKBNode pid txid) (cow-vec-load-kbnode-posix cv pid txid)]))))))]
    [else
     (let* ([_pin (db-engine-cow-pin-fast eng)]
            [cur  (with-epoch (retain (epoch-load (field eng root-ptr))))])
       (let-view ([cv (field eng cow-pager)])
         (handle
           (db-root-idx-range-edge-kv-span-paged cur index-id lo hi want-last)
           [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)])))]))

(define-fn (db-engine-idx-all-edge-kv-span-fast [eng : (Ref DbEngine)]
                                                [index-id : u32]
                                                [want-last : bool]) -> bool
  #:effects (TableNotFound KEmitKvSpan)
  (cond
    [(not (db-engine-is-cow? eng))
     (with-epoch
       (let ([cur (epoch-load (field eng root-ptr))])
         (db-root-idx-all-edge-kv-span cur index-id want-last)))]
    [(not (db-engine-is-object? eng))
     (let ([pin (db-engine-cow-pin-fast eng)])
       (if (not (fast-shm-pin-ok? pin))
           #f
           (with-epoch
             (let-view ([cv (field eng cow-pager)])
               (let ([cur (epoch-load (field eng root-ptr))])
                 (handle
                   (db-root-idx-all-edge-kv-span-paged cur index-id want-last)
                   [(LoadKBNode pid txid) (cow-vec-load-kbnode-posix cv pid txid)]))))))]
    [else
     (let* ([_pin (db-engine-cow-pin-fast eng)]
            [cur  (with-epoch (retain (epoch-load (field eng root-ptr))))])
       (let-view ([cv (field eng cow-pager)])
         (handle
           (db-root-idx-all-edge-kv-span-paged cur index-id want-last)
           [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)])))]))

;; Object-storage parallel prefetch batch flush for secondary-index -> clustered-PK scans.
(define-fn (obj-flush-idx-pk-batch! [cur : (Ref (Shared DbRoot))]
                                    [cv : (Ref (Vec (Shared CowPager)))]
                                    [clustered-idx-id : u32]
                                    [pks : (Mut (Vec Bytes))]) -> Unit
  #:effects (TableNotFound KEmitKvSpan)
  (let ([n (vec-len pks)])
    (when (> n 0)
      (when (> n 1)
        (obj-prefetch-idx-key-slice! cur cv clustered-idx-id pks 0))
      (loop ([i : u64 0]) #:invariant (<= i n)
        (when (< i n)
          (vec-with-ref #:types (Bytes Unit) pks i
            (lambda ([pk : (Ref Bytes)])
              (let ([_found
                     (handle
                       (db-root-idx-get-span-untracked-paged cur clustered-idx-id pk)
                       [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)]
                       [(KEmitValSpan vbuf voff vlen)
                        (perform KEmitKvSpan pk 0 (bytes-len pk) vbuf voff vlen)])])
                (void)))
            (void))
          (when (and (= i 0) (> n 1))
            (obj-prefetch-idx-key-slice! cur cv clustered-idx-id pks 1))
          (recur (+ i 1))))
      (vec-clear! pks))))

(define-fn (db-engine-idx-scan-clustered-rows-span-nonobj [eng : (Ref DbEngine)]
                                                          [index-id : u32]
                                                          [clustered-idx-id : u32]
                                                          [lo : (Ref Bytes)]
                                                          [hi : (Ref Bytes)]) -> Unit
  #:effects (TableNotFound KEmitKvSpan)
  (cond
    [(not (db-engine-is-cow? eng))
     (with-epoch
       (let ([cur (epoch-load (field eng root-ptr))]
             [pk  (bytes-with-cap 64)])
         (unless (db-root-index-active? cur clustered-idx-id)
           (perform TableNotFound))
         (handle
           (db-root-idx-scan-range-span-untracked cur index-id lo hi)
           [(KEmitKeySpan kb ko kl rid)
            (when (and (>= rid 0) (<= (zext u64 rid) kl))
              (let ([pko (zext u64 rid)])
                (bytes-clear! pk)
                (bytes-append-sub! pk kb (+ ko pko) (- kl pko))
                (let ([_found
                       (handle
                         (db-root-idx-get-span-untracked cur clustered-idx-id pk)
                         [(KEmitValSpan vbuf voff vlen)
                          (perform KEmitKvSpan pk 0 (bytes-len pk) vbuf voff vlen)])])
                  (void))))])))]
    [else
     (with-epoch
       (let-view ([cv (field eng cow-pager)])
         (let ([cur (epoch-load (field eng root-ptr))]
               [pk  (bytes-with-cap 64)])
           (unless (db-root-index-active? cur clustered-idx-id)
             (perform TableNotFound))
           (vec-with-ref #:types ((Shared CowPager) Unit) cv 0
             (lambda ([cp-sh : (Ref (Shared CowPager))])
               (with-view ([cp (shared-deref cp-sh)]
                           [kn (cow-pager-with-kbnodes cp)])
                 (handle
                   (db-root-idx-scan-range-span-untracked-cow-fast cur kn index-id lo hi)
                   [(LoadKBNode pid txid) (cow-pager-load-kbnode-posix-safe cp pid txid)]
                   [(KEmitKeySpan kb ko kl rid)
                    (when (and (>= rid 0) (<= (zext u64 rid) kl))
                      (let ([pko (zext u64 rid)])
                        (bytes-clear! pk)
                        (bytes-append-sub! pk kb (+ ko pko) (- kl pko))
                        (let ([_found
                               (handle
                                 (db-root-idx-get-span-untracked-cow-fast cur kn clustered-idx-id pk)
                                 [(LoadKBNode pid txid) (cow-pager-load-kbnode-posix-safe cp pid txid)]
                                 [(KEmitValSpan vbuf voff vlen)
                                  (perform KEmitKvSpan pk 0 (bytes-len pk) vbuf voff vlen)])])
                          (void))))])))
             (void)))))]))

(define-fn (db-engine-idx-scan-clustered-rows-span-obj [eng : (Ref DbEngine)]
                                                       [index-id : u32]
                                                       [clustered-idx-id : u32]
                                                       [lo : (Ref Bytes)]
                                                       [hi : (Ref Bytes)]) -> Unit
  #:effects (TableNotFound KEmitKvSpan)
  (let ([_pin (db-engine-cow-pin-fast eng)])
    (let-view ([cv (field eng cow-pager)])
      (let ([cur   (with-epoch (retain (epoch-load (field eng root-ptr))))]
            [batch (vec-new #:types (Bytes))])
        (unless (db-root-index-active? cur clustered-idx-id)
          (perform TableNotFound))
        (handle
          (db-root-idx-scan-range-span-untracked-paged cur index-id lo hi)
          [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)]
          [(KEmitKeySpan kb ko kl rid)
           (when (and (>= rid 0) (<= (zext u64 rid) kl))
             (let ([pko (zext u64 rid)])
               (vec-push! batch (bytes-sub-copy kb (+ ko pko) (- kl pko)))
               (when (>= (vec-len batch) 32)
                 (obj-flush-idx-pk-batch! cur cv clustered-idx-id batch))))])
        (obj-flush-idx-pk-batch! cur cv clustered-idx-id batch)))))

;; Wait-free epoch-scoped secondary index -> clustered PK row scan (`pk_offset = rid`).
(define-fn (db-engine-idx-scan-clustered-rows-span-fast [eng : (Ref DbEngine)]
                                                        [index-id : u32]
                                                        [clustered-idx-id : u32]
                                                        [lo : (Ref Bytes)]
                                                        [hi : (Ref Bytes)]) -> Unit
  #:effects (TableNotFound KEmitKvSpan)
  (cond
    [(not (db-engine-is-cow? eng))
     (db-engine-idx-scan-clustered-rows-span-nonobj eng index-id clustered-idx-id lo hi)]
    [(db-engine-is-object? eng)
     (db-engine-idx-scan-clustered-rows-span-obj eng index-id clustered-idx-id lo hi)]
    [else
     (let ([pin (db-engine-cow-pin-fast eng)])
       (when (fast-shm-pin-ok? pin)
         (db-engine-idx-scan-clustered-rows-span-nonobj eng index-id clustered-idx-id lo hi)))]))

(define-fn (db-engine-idx-scan-clustered-rows-offset-span-obj [eng : (Ref DbEngine)]
                                                              [index-id : u32]
                                                              [clustered-idx-id : u32]
                                                              [lo : (Ref Bytes)]
                                                              [hi : (Ref Bytes)]
                                                              [offset : u64]
                                                              [limit : u64]) -> u64
  #:effects (TableNotFound KEmitKvSpan)
  (let* ([_pin (db-engine-cow-pin-fast eng)]
         [cur  (with-epoch (retain (epoch-load (field eng root-ptr))))])
    (let-view ([cv (field eng cow-pager)])
      (unless (db-root-index-active? cur clustered-idx-id)
        (perform TableNotFound))
      (let ([acc (EmitCountAcc 0)]
            [batch (vec-new #:types (Bytes))])
        (let ([_n
               (handle
                 (db-root-idx-scan-range-offset-span-paged cur index-id lo hi offset limit)
                 [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)]
                 [(KEmitKeySpan kb ko kl rid)
                  (when (and (>= rid 0) (<= (zext u64 rid) kl))
                    (let ([pko (zext u64 rid)])
                      (vec-push! batch (bytes-sub-copy kb (+ ko pko) (- kl pko)))
                      (when (>= (vec-len batch) 32)
                        (handle
                          (obj-flush-idx-pk-batch! cur cv clustered-idx-id batch)
                          [(KEmitKvSpan kbuf koff klen vbuf voff vlen)
                           (set-field! acc count (+ (field acc count) 1))
                           (perform KEmitKvSpan kbuf koff klen vbuf voff vlen)]))))])])
          (handle
            (obj-flush-idx-pk-batch! cur cv clustered-idx-id batch)
            [(KEmitKvSpan kbuf koff klen vbuf voff vlen)
             (set-field! acc count (+ (field acc count) 1))
             (perform KEmitKvSpan kbuf koff klen vbuf voff vlen)])
          (field acc count))))))

;; Wait-free epoch-scoped offset-jumping secondary index -> clustered PK row scan (ASC).
(define-fn (db-engine-idx-scan-clustered-rows-offset-span-fast [eng : (Ref DbEngine)]
                                                               [index-id : u32]
                                                               [clustered-idx-id : u32]
                                                               [lo : (Ref Bytes)]
                                                               [hi : (Ref Bytes)]
                                                               [offset : u64]
                                                               [limit : u64]) -> u64
  #:effects (TableNotFound KEmitKvSpan)
  (cond
    [(not (db-engine-is-cow? eng))
     (with-epoch
       (let ([cur (epoch-load (field eng root-ptr))]
             [pk  (bytes-with-cap 64)]
             [acc (EmitCountAcc 0)])
         (unless (db-root-index-active? cur clustered-idx-id)
           (perform TableNotFound))
         (let ([_n
                (handle
                  (db-root-idx-scan-range-offset-span cur index-id lo hi offset limit)
                  [(KEmitKeySpan kb ko kl rid)
                   (when (and (>= rid 0) (<= (zext u64 rid) kl))
                     (let ([pko (zext u64 rid)])
                       (bytes-clear! pk)
                       (bytes-append-sub! pk kb (+ ko pko) (- kl pko))
                       (let ([_found
                              (handle
                                (db-root-idx-get-span-untracked cur clustered-idx-id pk)
                                [(KEmitValSpan vbuf voff vlen)
                                 (set-field! acc count (+ (field acc count) 1))
                                 (perform KEmitKvSpan pk 0 (bytes-len pk) vbuf voff vlen)])])
                         (void))))])])
           (field acc count))))]
    [(not (db-engine-is-object? eng))
     (let ([pin (db-engine-cow-pin-fast eng)])
       (if (not (fast-shm-pin-ok? pin))
           0
           (with-epoch
             (let-view ([cv (field eng cow-pager)])
               (let ([cur (epoch-load (field eng root-ptr))]
                     [pk  (bytes-with-cap 64)]
                     [acc (EmitCountAcc 0)])
                 (unless (db-root-index-active? cur clustered-idx-id)
                   (perform TableNotFound))
                 (vec-with-ref #:types ((Shared CowPager) u64) cv 0
                   (lambda ([cp-sh : (Ref (Shared CowPager))])
                     (with-view ([cp (shared-deref cp-sh)]
                                 [kn (cow-pager-with-kbnodes cp)])
                       (let ([_n
                              (handle
                                (db-root-idx-scan-range-offset-span-paged cur index-id lo hi offset limit)
                                [(LoadKBNode pid txid) (cow-pager-load-kbnode-posix-safe cp pid txid)]
                                [(KEmitKeySpan kb ko kl rid)
                                 (when (and (>= rid 0) (<= (zext u64 rid) kl))
                                   (let ([pko (zext u64 rid)])
                                     (bytes-clear! pk)
                                     (bytes-append-sub! pk kb (+ ko pko) (- kl pko))
                                     (let ([_found
                                            (handle
                                              (db-root-idx-get-span-untracked-cow-fast cur kn clustered-idx-id pk)
                                              [(LoadKBNode pid txid) (cow-pager-load-kbnode-posix-safe cp pid txid)]
                                              [(KEmitValSpan vbuf voff vlen)
                                               (set-field! acc count (+ (field acc count) 1))
                                               (perform KEmitKvSpan pk 0 (bytes-len pk) vbuf voff vlen)])])
                                       (void))))])])
                         (field acc count))))
                   0))))))]
    [else
     (db-engine-idx-scan-clustered-rows-offset-span-obj eng index-id clustered-idx-id lo hi offset limit)]))

(define-fn (db-engine-idx-scan-clustered-rows-offset-desc-span-obj [eng : (Ref DbEngine)]
                                                                   [index-id : u32]
                                                                   [clustered-idx-id : u32]
                                                                   [lo : (Ref Bytes)]
                                                                   [hi : (Ref Bytes)]
                                                                   [offset : u64]
                                                                   [limit : u64]) -> u64
  #:effects (TableNotFound KEmitKvSpan)
  (let* ([_pin (db-engine-cow-pin-fast eng)]
         [cur  (with-epoch (retain (epoch-load (field eng root-ptr))))])
    (let-view ([cv (field eng cow-pager)])
      (unless (db-root-index-active? cur clustered-idx-id)
        (perform TableNotFound))
      (let ([acc (EmitCountAcc 0)]
            [batch (vec-new #:types (Bytes))])
        (let ([_n
               (handle
                 (db-root-idx-scan-range-offset-desc-span-paged cur index-id lo hi offset limit)
                 [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)]
                 [(KEmitKeySpan kb ko kl rid)
                  (when (and (>= rid 0) (<= (zext u64 rid) kl))
                    (let ([pko (zext u64 rid)])
                      (vec-push! batch (bytes-sub-copy kb (+ ko pko) (- kl pko)))
                      (when (>= (vec-len batch) 32)
                        (handle
                          (obj-flush-idx-pk-batch! cur cv clustered-idx-id batch)
                          [(KEmitKvSpan kbuf koff klen vbuf voff vlen)
                           (set-field! acc count (+ (field acc count) 1))
                           (perform KEmitKvSpan kbuf koff klen vbuf voff vlen)]))))])])
          (handle
            (obj-flush-idx-pk-batch! cur cv clustered-idx-id batch)
            [(KEmitKvSpan kbuf koff klen vbuf voff vlen)
             (set-field! acc count (+ (field acc count) 1))
             (perform KEmitKvSpan kbuf koff klen vbuf voff vlen)])
          (field acc count))))))

;; Wait-free epoch-scoped offset-jumping secondary index -> clustered PK row scan (DESC).
(define-fn (db-engine-idx-scan-clustered-rows-offset-desc-span-fast [eng : (Ref DbEngine)]
                                                                    [index-id : u32]
                                                                    [clustered-idx-id : u32]
                                                                    [lo : (Ref Bytes)]
                                                                    [hi : (Ref Bytes)]
                                                                    [offset : u64]
                                                                    [limit : u64]) -> u64
  #:effects (TableNotFound KEmitKvSpan)
  (cond
    [(not (db-engine-is-cow? eng))
     (with-epoch
       (let ([cur (epoch-load (field eng root-ptr))]
             [pk  (bytes-with-cap 64)]
             [acc (EmitCountAcc 0)])
         (unless (db-root-index-active? cur clustered-idx-id)
           (perform TableNotFound))
         (let ([_n
                (handle
                  (db-root-idx-scan-range-offset-desc-span cur index-id lo hi offset limit)
                  [(KEmitKeySpan kb ko kl rid)
                   (when (and (>= rid 0) (<= (zext u64 rid) kl))
                     (let ([pko (zext u64 rid)])
                       (bytes-clear! pk)
                       (bytes-append-sub! pk kb (+ ko pko) (- kl pko))
                       (let ([_found
                              (handle
                                (db-root-idx-get-span-untracked cur clustered-idx-id pk)
                                [(KEmitValSpan vbuf voff vlen)
                                 (set-field! acc count (+ (field acc count) 1))
                                 (perform KEmitKvSpan pk 0 (bytes-len pk) vbuf voff vlen)])])
                         (void))))])])
           (field acc count))))]
    [(not (db-engine-is-object? eng))
     (let ([pin (db-engine-cow-pin-fast eng)])
       (if (not (fast-shm-pin-ok? pin))
           0
           (with-epoch
             (let-view ([cv (field eng cow-pager)])
               (let ([cur (epoch-load (field eng root-ptr))]
                     [pk  (bytes-with-cap 64)]
                     [acc (EmitCountAcc 0)])
                 (unless (db-root-index-active? cur clustered-idx-id)
                   (perform TableNotFound))
                 (vec-with-ref #:types ((Shared CowPager) u64) cv 0
                   (lambda ([cp-sh : (Ref (Shared CowPager))])
                     (with-view ([cp (shared-deref cp-sh)]
                                 [kn (cow-pager-with-kbnodes cp)])
                       (let ([_n
                              (handle
                                (db-root-idx-scan-range-offset-desc-span-paged cur index-id lo hi offset limit)
                                [(LoadKBNode pid txid) (cow-pager-load-kbnode-posix-safe cp pid txid)]
                                [(KEmitKeySpan kb ko kl rid)
                                 (when (and (>= rid 0) (<= (zext u64 rid) kl))
                                   (let ([pko (zext u64 rid)])
                                     (bytes-clear! pk)
                                     (bytes-append-sub! pk kb (+ ko pko) (- kl pko))
                                     (let ([_found
                                            (handle
                                              (db-root-idx-get-span-untracked-cow-fast cur kn clustered-idx-id pk)
                                              [(LoadKBNode pid txid) (cow-pager-load-kbnode-posix-safe cp pid txid)]
                                              [(KEmitValSpan vbuf voff vlen)
                                               (set-field! acc count (+ (field acc count) 1))
                                               (perform KEmitKvSpan pk 0 (bytes-len pk) vbuf voff vlen)])])
                                       (void))))])])
                         (field acc count))))
                   0))))))]
    [else
     (db-engine-idx-scan-clustered-rows-offset-desc-span-obj eng index-id clustered-idx-id lo hi offset limit)]))

;; Read the published `commit-seq` directly from `eng.root-ptr` inside `with-epoch`
;; so optimistic autocommit validation (`opt_cseq0 == opt_cseq1`) observes the exact
;; same atomic variable as fast readers (`epoch-load eng.root-ptr`), eliminating any
;; visibility window between `atomic-shared-swap! root-ptr` and `local-commit-seq`.
(define-fn (db-engine-commit-seq [eng : (Ref DbEngine)]) -> u64
  (with-epoch
    (let ([cur (epoch-load (field eng root-ptr))])
      (db-root-commit-seq cur))))

(define-fn (db-engine-find-table [eng : (Ref DbEngine)] [name : (Ref Bytes)]) -> i32
  (when (db-engine-is-cow? eng)
    (let ([_s (db-engine-sync-cow! eng)]) (void)))
  (with-epoch
    (let ([cur (epoch-load (field eng root-ptr))])
      (db-root-find-table cur name))))

(define-fn (db-engine-table-count [eng : (Ref DbEngine)]) -> u32
  (when (db-engine-is-cow? eng)
    (let ([_s (db-engine-sync-cow! eng)]) (void)))
  (with-epoch
    (let ([cur (epoch-load (field eng root-ptr))])
      (db-root-table-count cur))))

(define-fn (db-engine-table-slot-bound [eng : (Ref DbEngine)]) -> u32
  (when (db-engine-is-cow? eng)
    (let ([_s (db-engine-sync-cow! eng)]) (void)))
  (with-epoch
    (let ([cur (epoch-load (field eng root-ptr))])
      (db-root-table-slot-bound cur))))

(define-fn (db-engine-get-table-name [eng : (Ref DbEngine)] [table-id : u32]) -> OptBytes
  (when (db-engine-is-cow? eng)
    (let ([_s (db-engine-sync-cow! eng)]) (void)))
  (with-epoch
    (let ([cur (epoch-load (field eng root-ptr))])
      (db-root-get-table-name cur table-id))))

(define-fn (db-engine-get-table-schema [eng : (Ref DbEngine)] [table-id : u32]) -> OptBytes
  (when (db-engine-is-cow? eng)
    (let ([_s (db-engine-sync-cow! eng)]) (void)))
  (with-epoch
    (let ([cur (epoch-load (field eng root-ptr))])
      (db-root-get-schema cur table-id))))

(define-fn (db-engine-table-epoch [eng : (Ref DbEngine)] [table-id : u32]) -> u64
  (when (db-engine-is-cow? eng)
    (let ([_s (db-engine-sync-cow! eng)]) (void)))
  (with-epoch
    (let ([cur (epoch-load (field eng root-ptr))])
      (db-root-table-epoch cur table-id))))

(define-fn (db-engine-find-index [eng : (Ref DbEngine)] [name : (Ref Bytes)]) -> i32
  (when (db-engine-is-cow? eng)
    (let ([_s (db-engine-sync-cow! eng)]) (void)))
  (with-epoch
    (let ([cur (epoch-load (field eng root-ptr))])
      (db-root-find-index cur name))))

(define-fn (db-engine-index-count [eng : (Ref DbEngine)]) -> u32
  (when (db-engine-is-cow? eng)
    (let ([_s (db-engine-sync-cow! eng)]) (void)))
  (with-epoch
    (let ([cur (epoch-load (field eng root-ptr))])
      (db-root-index-count cur))))

(define-fn (db-engine-index-slot-bound [eng : (Ref DbEngine)]) -> u32
  (when (db-engine-is-cow? eng)
    (let ([_s (db-engine-sync-cow! eng)]) (void)))
  (with-epoch
    (let ([cur (epoch-load (field eng root-ptr))])
      (db-root-index-slot-bound cur))))

(define-fn (db-engine-index-epoch [eng : (Ref DbEngine)] [index-id : u32]) -> u64
  (when (db-engine-is-cow? eng)
    (let ([_s (db-engine-sync-cow! eng)]) (void)))
  (with-epoch
    (let ([cur (epoch-load (field eng root-ptr))])
      (db-root-index-epoch cur index-id))))

(define-fn (db-engine-get-index-name [eng : (Ref DbEngine)] [index-id : u32]) -> OptBytes
  (when (db-engine-is-cow? eng)
    (let ([_s (db-engine-sync-cow! eng)]) (void)))
  (with-epoch
    (let ([cur (epoch-load (field eng root-ptr))])
      (db-root-get-index-name cur index-id))))

(define-fn (db-engine-get-index-sql [eng : (Ref DbEngine)] [index-id : u32]) -> OptBytes
  (when (db-engine-is-cow? eng)
    (let ([_s (db-engine-sync-cow! eng)]) (void)))
  (with-epoch
    (let ([cur (epoch-load (field eng root-ptr))])
      (db-root-get-index-sql cur index-id))))

(define-fn (db-engine-get-index-table-id [eng : (Ref DbEngine)] [index-id : u32]) -> i32
  (when (db-engine-is-cow? eng)
    (let ([_s (db-engine-sync-cow! eng)]) (void)))
  (with-epoch
    (let ([cur (epoch-load (field eng root-ptr))])
      (db-root-index-table-id cur index-id))))

(define-fn (db-engine-index-flags [eng : (Ref DbEngine)] [index-id : u32]) -> u8
  (when (db-engine-is-cow? eng)
    (let ([_s (db-engine-sync-cow! eng)]) (void)))
  (with-epoch
    (let ([cur (epoch-load (field eng root-ptr))])
      (db-root-index-flags cur index-id))))

(define-fn (db-engine-table-clustered-idx [eng : (Ref DbEngine)] [table-id : u32]) -> i32
  (when (db-engine-is-cow? eng)
    (let ([_s (db-engine-sync-cow! eng)]) (void)))
  (with-epoch
    (let ([cur (epoch-load (field eng root-ptr))])
      (db-root-table-clustered-idx cur table-id))))

(define-fn (db-engine-table-clustered-idx-nonobj [eng : (Ref DbEngine)] [table-id : u32]) -> i32
  (with-epoch
    (let ([cur (epoch-load (field eng root-ptr))])
      (db-root-table-clustered-idx cur table-id))))

(define-fn (db-engine-set-max-snapshot-lag! [eng : (Ref DbEngine)] [max-lag : u64]) -> Unit
  (atomic-store! (field eng max-snapshot-lag) max-lag #:order relaxed))

(define-fn (db-engine-get-max-snapshot-lag [eng : (Ref DbEngine)]) -> u64
  (atomic-load (field eng max-snapshot-lag) #:order relaxed))

(define-fn (db-engine-total-commits [eng : (Ref DbEngine)]) -> u64
  (atomic-load (field eng total-commits) #:order relaxed))

(define-fn (db-engine-total-conflicts [eng : (Ref DbEngine)]) -> u64
  (atomic-load (field eng total-conflicts) #:order relaxed))

(define-fn (db-engine-total-group-commits [eng : (Ref DbEngine)]) -> u64
  (atomic-load (field eng total-group-commits) #:order relaxed))

(define-fn (db-engine-active-snapshots [eng : (Ref DbEngine)]) -> u64
  (atomic-load (field eng active-snapshots) #:order relaxed))

(define-fn (db-engine-inc-active-snapshots! [eng : (Ref DbEngine)]) -> u64
  (atomic-fetch-add! (field eng active-snapshots) 1 #:order relaxed))

(define-fn (db-engine-dec-active-snapshots! [eng : (Ref DbEngine)]) -> u64
  (atomic-fetch-sub! (field eng active-snapshots) 1 #:order relaxed))

(define-fn (db-engine-reset-stats! [eng : (Ref DbEngine)]) -> Unit
  (atomic-store! (field eng total-commits) 0 #:order relaxed)
  (atomic-store! (field eng total-conflicts) 0 #:order relaxed)
  (atomic-store! (field eng total-group-commits) 0 #:order relaxed))

;; Lock helper: POSIX acquires `.shm` writer lock; object mode (`shm == 0`) uses optimistic CAS.
(define-fn (cow-lock-writer-or-obj [shm : i64]) -> i32
  (if (= shm 0) 0 (sqlite_shm_lock_writer shm)))

;; Internal helper: flush & publish a mutated `DbRoot` for a CoW DDL operation against an
;; explicit `(cur-txid, exp-etag)` (object mode) or `WRITER_LOCK` (POSIX).
;; Returns: 0 = published, 1 = CasConflict (remote synced, caller may retry), -1 = DiskIO / RO.
(define-fn (db-engine-cow-publish-ddl-status! [eng : (Ref DbEngine)]
                                              [dst : DbRoot]
                                              [retired-pids : (Ref (Vec u64))]
                                              [cur-txid : u64]
                                              [exp-etag : (Ref Bytes)]) -> i32
  (match (let-view ([cv (field eng cow-pager)]) (cow-vec-opt cv))
    [(NoCowPager) -1]
    [(SomeCowPager cp-sh)
     (let-view ([cp (shared-deref cp-sh)])
       (cond
         [(cow-pager-read-only? cp) -1]
         [(cow-pager-is-object? cp)
          (handle
            (handle
              (begin
                (when (!= (sqlite_io_peek_page_err) 0) (perform DiskIO))
                (let ([owned-dst (db-root-clone-ref dst)])
                  (let ([_nv (cow-flush-and-publish-object-root-etag! eng cp owned-dst cur-txid exp-etag)])
                    0)))
              [(SuspendWait _tok) 0])
            [(CasConflict)
             (let ([_sy (db-engine-sync-remote! eng)]) (void))
             1]
            [(DiskIO) -1])]
         [else
          (handle
            (let* ([_check (when (or (!= (sqlite_io_peek_page_err) 0)
                                     (!= (cow-pager-txid cp) (sqlite_shm_commit_seq (cow-pager-shm-handle cp))))
                             (perform DiskIO))]
                   [owned-dst (db-root-clone-ref dst)]
                   [_nv (cow-flush-and-publish-root! eng cp owned-dst retired-pids)])
              0)
            [(DiskIO) -1])]))]))

(define-fn (db-engine-cow-publish-ddl! [eng : (Ref DbEngine)]
                                       [dst : DbRoot]
                                       [retired-pids : (Ref (Vec u64))]) -> bool
  (let ([base (db-engine-ddl-capture-base eng)])
    (let-view ([be (field base etag)])
      (= (db-engine-cow-publish-ddl-status! eng dst retired-pids (field base flushed-ver) be) 0))))

(define-fn (db-engine-ddl-capture-base [eng : (Ref DbEngine)]) -> ObjCommitBase
  (match (let-view ([cv (field eng cow-pager)]) (cow-vec-opt cv))
    [(NoCowPager)
     (let ([cur (db-engine-snapshot-clone eng)])
       (ObjCommitBase (db-root-commit-seq cur) (db-root-commit-seq cur) cur (bytes-empty)))]
    [(SomeCowPager cp-sh)
     (let-view ([cp (shared-deref cp-sh)])
       (if (cow-pager-is-object? cp)
           (db-engine-object-capture-base eng cp)
           (let ([cur (db-engine-snapshot-clone eng)])
             (ObjCommitBase (db-root-commit-seq cur) (cow-pager-txid cp) cur (bytes-empty)))))]))

;; Create a table with a fresh monotonic `table-epoch`, publishing the new `DbRoot` atomically.
(define-fn (db-engine-create-table [eng : (Ref DbEngine)]
                                   [name : (Ref Bytes)]
                                   [schema-blob : (Ref Bytes)]) -> i32
  (if (not (db-engine-is-cow? eng))
      (let* ([cur      (db-engine-snapshot-clone eng)]
             [existing (db-root-find-table cur name)])
        (if (>= existing 0)
            existing
            (let* ([new-ver (+ (db-root-commit-seq cur) 1)]
                   [epoch   (atomic-fetch-add! (field eng next-table-epoch) 1)]
                   [nr      (db-root-create-table-with-epoch cur name schema-blob new-ver epoch)]
                   [tid     (db-root-find-table nr name)])
              (db-engine-publish-root! eng nr)
              tid)))
      (if (db-engine-cow-read-only? eng)
          -1
          (let ([shm (db-engine-cow-shm eng)]
                [obj? (db-engine-is-object? eng)])
            (if (< (cow-lock-writer-or-obj shm) 0)
                -1
                (let ([wlock (cow-writer-lock-guard-new shm (!= shm 0))])
                  (if obj?
                      (let ([_sy (db-engine-sync-remote! eng)]) (void))
                      (let ([_sy (db-engine-sync-cow! eng)]) (void)))
                  (let ([res : i32
                         (loop ([attempt : u64 0]) #:invariant (<= attempt 16)
                           (if (>= attempt 16)
                               -1
                               (let* ([base     (db-engine-ddl-capture-base eng)]
                                      [existing (let-view ([cur (field base root)])
                                                  (db-root-find-table cur name))])
                                 (if (>= existing 0)
                                     existing
                                     (let* ([new-ver  (+ (field base ver) 1)]
                                            [epoch    (atomic-fetch-add! (field eng next-table-epoch) 1)]
                                            [free-idx (with-view ([tc base -> (field root) shared-deref (field tables)])
                                                        (table-chunk-find-free tc 0))]
                                            [dst      (with-view ([cur (field base root)]
                                                                  [r   cur -> shared-deref])
                                                        (db-root-clone-struct cur new-ver (field r next-rowid)))]
                                            [retired  (vec-new #:types (u64))])
                                       (set-field! dst table-count (+ (field dst table-count) 1))
                                       (let-view #:mut ([dtc (field dst tables)])
                                         (table-chunk-set-slot! dtc
                                                                free-idx
                                                                (TableSlot #t
                                                                           (trunc u32 free-idx)
                                                                           (if (= epoch 0) 1 epoch)
                                                                           (bytes-clone name)
                                                                           (bytes-clone schema-blob)
                                                                           (btree-empty))))
                                       (let ([st (let-view ([be (field base etag)])
                                                   (db-engine-cow-publish-ddl-status! eng dst retired (field base flushed-ver) be))])
                                         (cond
                                           [(= st 0) (trunc i32 free-idx)]
                                           [(and obj? (= st 1)) (recur (+ attempt 1))]
                                           [else -1])))))))])
                    (cow-writer-lock-unlock! wlock)
                    res)))))))

(define-fn (db-engine-create-table-at! [eng : (Ref DbEngine)]
                                       [table-id : u32]
                                       [name : (Ref Bytes)]
                                       [schema-blob : (Ref Bytes)]) -> i32
  (if (not (db-engine-is-cow? eng))
      (let* ([cur     (db-engine-snapshot-clone eng)]
             [new-ver (+ (db-root-commit-seq cur) 1)]
             [epoch   (atomic-fetch-add! (field eng next-table-epoch) 1)]
             [nr      (db-root-create-table-at cur table-id name schema-blob new-ver epoch)])
        (db-engine-publish-root! eng nr)
        (trunc i32 (zext u64 table-id)))
      (if (db-engine-cow-read-only? eng)
          -1
          (let ([shm  (db-engine-cow-shm eng)]
                [obj? (db-engine-is-object? eng)])
            (if (< (cow-lock-writer-or-obj shm) 0)
                -1
                (let ([wlock (cow-writer-lock-guard-new shm (!= shm 0))])
                  (if obj?
                      (let ([_sy (db-engine-sync-remote! eng)]) (void))
                      (let ([_sy (db-engine-sync-cow! eng)]) (void)))
                  (let ([res : i32
                         (loop ([attempt : u64 0]) #:invariant (<= attempt 16)
                           (if (>= attempt 16)
                               -1
                               (let* ([base       (db-engine-ddl-capture-base eng)]
                                      [was-active (let-view ([cur (field base root)])
                                                    (db-root-table-active? cur table-id))]
                                      [new-ver    (+ (field base ver) 1)]
                                      [epoch      (atomic-fetch-add! (field eng next-table-epoch) 1)]
                                      [dst        (with-view ([cur (field base root)]
                                                              [r   cur -> shared-deref])
                                                    (db-root-clone-struct cur new-ver (field r next-rowid)))]
                                      [retired    (vec-new #:types (u64))])
                                 (when was-active
                                   (let-view ([cv (field eng cow-pager)]
                                              [tc (field dst tables)])
                                     (handle
                                       (table-chunk-retire-slot-paged! tc (zext u64 table-id))
                                       [(LoadBNode pid txid) (cow-vec-load-bnode cv pid txid)]
                                       [(RetireBPage p)      (vec-push! retired p)])))
                                 (unless was-active
                                   (set-field! dst table-count (+ (field dst table-count) 1)))
                                 (let-view #:mut ([tc (field dst tables)])
                                   (table-chunk-set-slot! tc
                                                          (zext u64 table-id)
                                                          (TableSlot #t
                                                                     table-id
                                                                     (if (= epoch 0) 1 epoch)
                                                                     (bytes-clone name)
                                                                     (bytes-clone schema-blob)
                                                                     (btree-empty))))
                                 (let ([st (let-view ([be (field base etag)])
                                             (db-engine-cow-publish-ddl-status! eng dst retired (field base flushed-ver) be))])
                                   (cond
                                     [(= st 0) (trunc i32 (zext u64 table-id))]
                                     [(and obj? (= st 1)) (recur (+ attempt 1))]
                                     [else -1])))))])
                    (cow-writer-lock-unlock! wlock)
                    res)))))))

(define-fn (db-engine-drop-table [eng : (Ref DbEngine)] [name : (Ref Bytes)]) -> bool
  (if (not (db-engine-is-cow? eng))
      (let* ([cur (db-engine-snapshot-clone eng)]
             [had (db-root-find-table cur name)])
        (if (< had 0)
            #f
            (let* ([new-ver (+ (db-root-commit-seq cur) 1)]
                   [_ep     (atomic-fetch-add! (field eng next-table-epoch) 1)]
                   [nr      (db-root-drop-table cur name new-ver)])
              (db-engine-publish-root! eng nr)
              #t)))
      (if (db-engine-cow-read-only? eng)
          #f
          (let ([shm  (db-engine-cow-shm eng)]
                [obj? (db-engine-is-object? eng)])
            (if (< (cow-lock-writer-or-obj shm) 0)
                #f
                (let ([wlock (cow-writer-lock-guard-new shm (!= shm 0))])
                  (if obj?
                      (let ([_sy (db-engine-sync-remote! eng)]) (void))
                      (let ([_sy (db-engine-sync-cow! eng)]) (void)))
                  (let ([ok
                         (loop ([attempt : u64 0]) #:invariant (<= attempt 16)
                           (if (>= attempt 16)
                               #f
                               (let* ([base (db-engine-ddl-capture-base eng)]
                                      [had  (let-view ([cur (field base root)])
                                              (db-root-find-table cur name))])
                                 (if (< had 0)
                                     #f
                                     (let* ([tid     (trunc u32 had)]
                                            [idx     (zext u64 tid)]
                                            [new-ver (+ (field base ver) 1)]
                                            [_ep     (atomic-fetch-add! (field eng next-table-epoch) 1)]
                                            [dst     (with-view ([cur (field base root)]
                                                                 [r   cur -> shared-deref])
                                                       (db-root-clone-struct cur new-ver (field r next-rowid)))]
                                            [retired (vec-new #:types (u64))])
                                       (let-view ([cv (field eng cow-pager)]
                                                  [tc (field dst tables)])
                                         (handle
                                           (table-chunk-retire-slot-paged! tc idx)
                                           [(LoadBNode pid txid) (cow-vec-load-bnode cv pid txid)]
                                           [(RetireBPage p)      (vec-push! retired p)]))
                                       (let ([old-tc (field dst table-count)])
                                         (set-field! dst table-count (if (> old-tc 0) (- old-tc 1) 0)))
                                       (let-view #:mut ([tc (field dst tables)])
                                         (table-chunk-set-slot! tc idx (TableSlot #f 0 0 (bytes-empty) (bytes-empty) (btree-empty))))
                                       (let ([dropped-idxs
                                              (let-view ([cv (field eng cow-pager)])
                                                (let-view #:mut ([ic (field dst indexes)])
                                                  (handle
                                                    (index-chunk-drop-for-table-paged! ic tid)
                                                    [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)]
                                                    [(RetireKBPage p)      (vec-push! retired p)])))])
                                         (let ([old-ic (field dst index-count)])
                                           (set-field! dst index-count (if (>= old-ic dropped-idxs) (- old-ic dropped-idxs) 0))))
                                       (let ([st (let-view ([be (field base etag)])
                                                   (db-engine-cow-publish-ddl-status! eng dst retired (field base flushed-ver) be))])
                                         (cond
                                           [(= st 0) #t]
                                           [(and obj? (= st 1)) (recur (+ attempt 1))]
                                           [else #f])))))))])
                    (cow-writer-lock-unlock! wlock)
                    ok)))))))

(define-fn (db-engine-update-schema [eng : (Ref DbEngine)]
                                    [table-id : u32]
                                    [schema-blob : (Ref Bytes)]) -> bool
  (if (not (db-engine-is-cow? eng))
      (let ([cur (db-engine-snapshot-clone eng)])
        (if (not (db-root-table-active? cur table-id))
            #f
            (let* ([new-ver (+ (db-root-commit-seq cur) 1)]
                   [ep      (atomic-fetch-add! (field eng next-table-epoch) 1)]
                   [nr      (db-root-update-schema-with-epoch cur table-id schema-blob new-ver ep)])
              (db-engine-publish-root! eng nr)
              #t)))
      (if (db-engine-cow-read-only? eng)
          #f
          (let ([shm  (db-engine-cow-shm eng)]
                [obj? (db-engine-is-object? eng)])
            (if (< (cow-lock-writer-or-obj shm) 0)
                #f
                (let ([wlock (cow-writer-lock-guard-new shm (!= shm 0))])
                  (if obj?
                      (let ([_sy (db-engine-sync-remote! eng)]) (void))
                      (let ([_sy (db-engine-sync-cow! eng)]) (void)))
                  (let ([ok
                         (loop ([attempt : u64 0]) #:invariant (<= attempt 16)
                           (if (>= attempt 16)
                               #f
                               (let* ([base (db-engine-ddl-capture-base eng)]
                                      [act? (let-view ([cur (field base root)])
                                              (db-root-table-active? cur table-id))])
                                 (if (not act?)
                                     #f
                                     (let* ([new-ver (+ (field base ver) 1)]
                                            [ep      (atomic-fetch-add! (field eng next-table-epoch) 1)]
                                            [dst     (with-view ([cur (field base root)]
                                                                 [r   cur -> shared-deref])
                                                       (db-root-clone-struct cur new-ver (field r next-rowid)))]
                                            [retired (vec-new #:types (u64))])
                                       (db-root-set-table-epoch! dst table-id ep)
                                       (let-view #:mut ([tc (field dst tables)])
                                         (let ([_ok (table-chunk-update-schema! tc (zext u64 table-id) schema-blob)])
                                           (void)))
                                       (let ([st (let-view ([be (field base etag)])
                                                   (db-engine-cow-publish-ddl-status! eng dst retired (field base flushed-ver) be))])
                                         (cond
                                           [(= st 0) #t]
                                           [(and obj? (= st 1)) (recur (+ attempt 1))]
                                           [else #f])))))))])
                    (cow-writer-lock-unlock! wlock)
                    ok)))))))

;; Secondary index DDL on DbEngine (with persisted SQL for explicit indexes, empty for auto-indexes).
;; Returns allocated `index-id` (>= 0), or -1 if an active index with `name` already exists.
(define-fn (db-engine-create-index-with-sql [eng : (Ref DbEngine)]
                                            [table-id : u32]
                                            [name : (Ref Bytes)]
                                            [sql : (Ref Bytes)]) -> i32
  (if (not (db-engine-is-cow? eng))
      (let* ([cur      (db-engine-snapshot-clone eng)]
             [existing (db-root-find-index cur name)])
        (if (>= existing 0)
            -1
            (let* ([new-ver (+ (db-root-commit-seq cur) 1)]
                   [epoch   (atomic-fetch-add! (field eng next-index-epoch) 1)]
                   [tep     (atomic-fetch-add! (field eng next-table-epoch) 1)]
                   [nr      (db-root-create-index-with-sql-epoch cur table-id name sql new-ver epoch tep)]
                   [iid     (db-root-find-index nr name)])
              (db-engine-publish-root! eng nr)
              iid)))
      (if (db-engine-cow-read-only? eng)
          -1
          (let ([shm  (db-engine-cow-shm eng)]
                [obj? (db-engine-is-object? eng)])
            (if (< (cow-lock-writer-or-obj shm) 0)
                -1
                (let ([wlock (cow-writer-lock-guard-new shm (!= shm 0))])
                  (if obj?
                      (let ([_sy (db-engine-sync-remote! eng)]) (void))
                      (let ([_sy (db-engine-sync-cow! eng)]) (void)))
                  (let ([res : i32
                         (loop ([attempt : u64 0]) #:invariant (<= attempt 16)
                           (if (>= attempt 16)
                               -1
                               (let* ([base     (db-engine-ddl-capture-base eng)]
                                      [existing (let-view ([cur (field base root)])
                                                  (db-root-find-index cur name))])
                                 (if (>= existing 0)
                                     -1
                                     (let* ([new-ver  (+ (field base ver) 1)]
                                            [epoch    (atomic-fetch-add! (field eng next-index-epoch) 1)]
                                            [free-idx (with-view ([ic base -> (field root) shared-deref (field indexes)])
                                                        (index-chunk-find-free ic 0))]
                                            [dst      (with-view ([cur (field base root)]
                                                                  [r   cur -> shared-deref])
                                                        (db-root-clone-struct cur new-ver (field r next-rowid)))]
                                            [retired  (vec-new #:types (u64))])
                                       (db-root-set-table-epoch! dst table-id (atomic-fetch-add! (field eng next-table-epoch) 1))
                                       (set-field! dst index-count (+ (field dst index-count) 1))
                                       (let-view #:mut ([dic (field dst indexes)])
                                         (index-chunk-set-slot! dic
                                                                free-idx
                                                                (IndexSlot #t
                                                                           (trunc u32 free-idx)
                                                                           (if (= epoch 0) 1 epoch)
                                                                           table-id
                                                                           (trunc u8 0)
                                                                           (bytes-clone name)
                                                                           (bytes-clone sql)
                                                                           (kbtree-empty))))
                                       (let ([st (let-view ([be (field base etag)])
                                                   (db-engine-cow-publish-ddl-status! eng dst retired (field base flushed-ver) be))])
                                         (cond
                                           [(= st 0) (trunc i32 free-idx)]
                                           [(and obj? (= st 1)) (recur (+ attempt 1))]
                                           [else -1])))))))])
                    (cow-writer-lock-unlock! wlock)
                    res)))))))

(define-fn (db-engine-create-index [eng : (Ref DbEngine)]
                                   [table-id : u32]
                                   [name : (Ref Bytes)]) -> i32
  (let ([esql (bytes-empty)])
    (db-engine-create-index-with-sql eng table-id name esql)))

(define-fn (db-engine-drop-index [eng : (Ref DbEngine)] [name : (Ref Bytes)]) -> bool
  (if (not (db-engine-is-cow? eng))
      (let* ([cur (db-engine-snapshot-clone eng)]
             [had (db-root-find-index cur name)])
        (if (< had 0)
            #f
            (let* ([new-ver (+ (db-root-commit-seq cur) 1)]
                   [_ep     (atomic-fetch-add! (field eng next-index-epoch) 1)]
                   [tep     (atomic-fetch-add! (field eng next-table-epoch) 1)]
                   [nr      (db-root-drop-index cur name new-ver tep)])
              (db-engine-publish-root! eng nr)
              #t)))
      (if (db-engine-cow-read-only? eng)
          #f
          (let ([shm  (db-engine-cow-shm eng)]
                [obj? (db-engine-is-object? eng)])
            (if (< (cow-lock-writer-or-obj shm) 0)
                #f
                (let ([wlock (cow-writer-lock-guard-new shm (!= shm 0))])
                  (if obj?
                      (let ([_sy (db-engine-sync-remote! eng)]) (void))
                      (let ([_sy (db-engine-sync-cow! eng)]) (void)))
                  (let ([ok
                         (loop ([attempt : u64 0]) #:invariant (<= attempt 16)
                           (if (>= attempt 16)
                               #f
                               (let* ([base (db-engine-ddl-capture-base eng)]
                                      [had  (let-view ([cur (field base root)])
                                              (db-root-find-index cur name))])
                                 (if (< had 0)
                                     #f
                                     (let* ([idx     (zext u64 (trunc u32 had))]
                                            [new-ver (+ (field base ver) 1)]
                                            [_ep     (atomic-fetch-add! (field eng next-index-epoch) 1)]
                                            [dst     (with-view ([cur (field base root)]
                                                                 [r   cur -> shared-deref])
                                                       (db-root-clone-struct cur new-ver (field r next-rowid)))]
                                            [retired (vec-new #:types (u64))])
                                       (let-view ([cv (field eng cow-pager)]
                                                  [ic (field dst indexes)])
                                         (handle
                                           (index-chunk-retire-slot-paged! ic idx)
                                           [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)]
                                           [(RetireKBPage p)      (vec-push! retired p)]))
                                       (db-root-retag-index-table! eng dst idx)
                                       (let ([old-ic (field dst index-count)])
                                         (set-field! dst index-count (if (> old-ic 0) (- old-ic 1) 0)))
                                       (let-view #:mut ([ic (field dst indexes)])
                                         (index-chunk-set-slot! ic idx (IndexSlot #f 0 0 0 (trunc u8 0) (bytes-empty) (bytes-empty) (kbtree-empty))))
                                       (let ([st (let-view ([be (field base etag)])
                                                   (db-engine-cow-publish-ddl-status! eng dst retired (field base flushed-ver) be))])
                                         (cond
                                           [(= st 0) #t]
                                           [(and obj? (= st 1)) (recur (+ attempt 1))]
                                           [else #f])))))))])
                    (cow-writer-lock-unlock! wlock)
                    ok)))))))

(define-fn (db-engine-drop-table-indexes! [eng : (Ref DbEngine)] [table-id : u32]) -> Unit
  (if (not (db-engine-is-cow? eng))
      (let* ([cur     (db-engine-snapshot-clone eng)]
             [new-ver (+ (db-root-commit-seq cur) 1)]
             [dst     (with-view ([r (shared-deref cur)])
                        (db-root-clone-struct cur new-ver (field r next-rowid)))]
             [dropped (let-view #:mut ([ic (field dst indexes)])
                        (index-chunk-drop-for-table! ic table-id))])
        (when (> dropped 0)
          (db-root-set-table-epoch! dst table-id (atomic-fetch-add! (field eng next-table-epoch) 1))
          (let ([_ep (atomic-fetch-add! (field eng next-index-epoch) 1)]) (void))
          (let ([old-ic (field dst index-count)])
            (set-field! dst index-count (if (>= old-ic dropped) (- old-ic dropped) 0)))
          (db-engine-publish-root! eng (share dst))))
      (unless (db-engine-cow-read-only? eng)
        (let ([shm  (db-engine-cow-shm eng)]
              [obj? (db-engine-is-object? eng)])
          (when (>= (cow-lock-writer-or-obj shm) 0)
            (let ([wlock (cow-writer-lock-guard-new shm (!= shm 0))])
              (if obj?
                  (let ([_sy (db-engine-sync-remote! eng)]) (void))
                  (let ([_sy (db-engine-sync-cow! eng)]) (void)))
              (loop ([attempt : u64 0]) #:invariant (<= attempt 16)
                (when (< attempt 16)
                  (let* ([base    (db-engine-ddl-capture-base eng)]
                         [new-ver (+ (field base ver) 1)]
                         [dst     (with-view ([cur (field base root)]
                                              [r   cur -> shared-deref])
                                    (db-root-clone-struct cur new-ver (field r next-rowid)))]
                         [retired (vec-new #:types (u64))]
                         [dropped (let-view ([cv (field eng cow-pager)])
                                    (let-view #:mut ([ic (field dst indexes)])
                                      (handle
                                        (index-chunk-drop-for-table-paged! ic table-id)
                                        [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)]
                                        [(RetireKBPage p)      (vec-push! retired p)])))])
                    (when (> dropped 0)
                      (db-root-set-table-epoch! dst table-id (atomic-fetch-add! (field eng next-table-epoch) 1))
                      (let ([_ep (atomic-fetch-add! (field eng next-index-epoch) 1)]) (void))
                      (let ([old-ic (field dst index-count)])
                        (set-field! dst index-count (if (>= old-ic dropped) (- old-ic dropped) 0)))
                      (let ([st (let-view ([be (field base etag)])
                                  (db-engine-cow-publish-ddl-status! eng dst retired (field base flushed-ver) be))])
                        (when (and obj? (= st 1))
                          (recur (+ attempt 1))))))))
              (cow-writer-lock-unlock! wlock)))))))

;; Replace `index-id`'s tree with `(kbtree-empty)` and bump its `index-epoch` for SSI soundness.
(define-fn (db-engine-index-clear! [eng : (Ref DbEngine)] [index-id : u32]) -> bool
  (if (not (db-engine-is-cow? eng))
      (let ([cur (db-engine-snapshot-clone eng)])
        (if (not (db-root-index-active? cur index-id))
            #f
            (let* ([new-ver (+ (db-root-commit-seq cur) 1)]
                   [epoch   (atomic-fetch-add! (field eng next-index-epoch) 1)]
                   [dst     (with-view ([r (shared-deref cur)])
                              (db-root-clone-struct cur new-ver (field r next-rowid)))]
                   [ok      (let-view #:mut ([ic (field dst indexes)])
                              (index-chunk-clear-slot! ic (zext u64 index-id) epoch))])
              (if ok
                  (begin
                    (db-engine-publish-root! eng (share dst))
                    #t)
                  #f))))
      (if (db-engine-cow-read-only? eng)
          #f
          (let ([shm  (db-engine-cow-shm eng)]
                [obj? (db-engine-is-object? eng)])
            (if (< (cow-lock-writer-or-obj shm) 0)
                #f
                (let ([wlock (cow-writer-lock-guard-new shm (!= shm 0))])
                  (if obj?
                      (let ([_sy (db-engine-sync-remote! eng)]) (void))
                      (let ([_sy (db-engine-sync-cow! eng)]) (void)))
                  (let ([res
                         (loop ([attempt : u64 0]) #:invariant (<= attempt 16)
                           (if (>= attempt 16)
                               #f
                               (let* ([base (db-engine-ddl-capture-base eng)]
                                      [act? (let-view ([cur (field base root)])
                                              (db-root-index-active? cur index-id))])
                                 (if (not act?)
                                     #f
                                     (let* ([new-ver (+ (field base ver) 1)]
                                            [epoch   (atomic-fetch-add! (field eng next-index-epoch) 1)]
                                            [dst     (with-view ([cur (field base root)]
                                                                 [r   cur -> shared-deref])
                                                       (db-root-clone-struct cur new-ver (field r next-rowid)))]
                                            [retired (vec-new #:types (u64))]
                                            [ok      (let-view ([cv (field eng cow-pager)])
                                                       (let-view #:mut ([ic (field dst indexes)])
                                                         (handle
                                                           (index-chunk-clear-slot-paged! ic (zext u64 index-id) epoch)
                                                           [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)]
                                                           [(RetireKBPage p)      (vec-push! retired p)])))])
                                       (if ok
                                           (let ([st (let-view ([be (field base etag)])
                                                       (db-engine-cow-publish-ddl-status! eng dst retired (field base flushed-ver) be))])
                                             (cond
                                               [(= st 0) #t]
                                               [(and obj? (= st 1)) (recur (+ attempt 1))]
                                               [else #f]))
                                           #f))))))])
                    (cow-writer-lock-unlock! wlock)
                    res)))))))

;; ============================================================================
;; Entry Clone & WAL Batch Helpers
;; ============================================================================

(define-fn (write-entry-clone [e : (Ref WriteEntry)]) -> WriteEntry
  (WriteEntry (field e active)
              (field e table-id)
              (field e table-epoch)
              (field e is-delete)
              (field e key)
              (let-view ([v (field e val)]) (bytes-clone v))
              (field e prev-idx)
              (field e repl-op)
              (field e repl-seq)
              (field e repl-skey)
              (let-view ([pk (field e old-pk)]) (bytes-clone pk))))

;; ============================================================================
;; Transaction Lifecycle, O(1) Write-Log, Rollback & Tracked Read-Sets
;; ============================================================================

(define-fn (tx-begin-from-snapshot-cow-obj [tx-id : u64]
                                           [snap : (Shared DbRoot)]
                                           [read-only : bool]
                                           [cp-vec : (Vec (Shared CowPager))]
                                           [shm : i64]
                                           [slot : i32]
                                           [obj-pin : OptCowPager]) -> TxState
  (let ([sver (db-root-commit-seq snap)])
    (TxState tx-id
             sver
             snap
             read-only
             #t
             0
             (vec-new #:types (WriteEntry))
             (log-index-new)
             (hashmap-new #:types (u32 u64))
             (hashmap-new #:types (u32 TableOverlay))
             0
             (vec-new #:types (ReadKeyEntry))
             (log-index-new)
             0
             (vec-new #:types (ReadRangeEntry))
             (log-index-new)
             #f
             0
             (vec-new #:types (IdxWriteEntry))
             (log-index-new)
             (hashmap-new #:types (u32 u64))
             (hashmap-new #:types (u32 u64))
             (hashmap-new #:types (u32 IdxOverlay))
             (log-index-new)
             (hashmap-new #:types (u32 u64))
             0
             (vec-new #:types (IdxReadRangeEntry))
             (log-index-new)
             (bytes-with-cap 0)
             0
             (vec-new #:types (TruncEntry))
             (hashmap-new #:types (u32 TruncMarks))
             (vec-new #:types (TxDdlOp))
             (NoDbRoot)
             0
             0
             #f
             1
             (vec-new #:types (TxReplDdl))
             (hashmap-new #:types (u32 u64))
             (vec-new #:types (IdxReplTag))
             cp-vec
             (TxShmPin shm slot obj-pin))))

(define-fn (tx-begin-from-snapshot-cow [tx-id : u64]
                                       [snap : (Shared DbRoot)]
                                       [read-only : bool]
                                       [cp-vec : (Vec (Shared CowPager))]
                                       [shm : i64]
                                       [slot : i32]) -> TxState
  (tx-begin-from-snapshot-cow-obj tx-id snap read-only cp-vec shm slot (NoCowPager)))

(define-fn (tx-begin-from-snapshot [tx-id : u64]
                                   [snap : (Shared DbRoot)]
                                   [read-only : bool]) -> TxState
  (tx-begin-from-snapshot-cow tx-id snap read-only (cow-vec-empty) 0 -1))

;; `tx.ddl-base-snap` is the snapshot that rolling back staged DDL restores. The
;; first staged DDL op clones it from `tx.snapshot`, which only DDL replaces, so
;; until then the two are the same root. Every transaction begin and end updates
;; the shared root's refcount, a cache line all threads contend on; deferring the
;; clone halves those updates for transactions without DDL.
(define-fn (tx-ensure-ddl-base! [tx : (Mut TxState)]) -> Unit
  (let ([unset (let-view ([b (field tx ddl-base-snap)])
                 (match b
                   [(NoDbRoot) #t]
                   [(SomeDbRoot _) #f]))])
    (when unset
      (let ([base (let-view ([sn (field tx snapshot)]) (shared-clone sn))])
        (set-field! tx ddl-base-snap (SomeDbRoot base))))))

;; A new reference to the DDL base snapshot.
(define-fn (tx-ddl-base [tx : (Ref TxState)]) -> (Shared DbRoot)
  (let-view ([b (field tx ddl-base-snap)])
    (match b
      [(NoDbRoot) (let-view ([sn (field tx snapshot)]) (shared-clone sn))]
      [(SomeDbRoot bs) (shared-clone bs)])))

(define-fn (tx-ddl-base-index-active? [tx : (Ref TxState)] [index-id : u32]) -> bool
  (let-view ([b (field tx ddl-base-snap)])
    (match b
      [(NoDbRoot) (let-view ([sn (field tx snapshot)]) (db-root-index-active? sn index-id))]
      [(SomeDbRoot bs) (db-root-index-active? bs index-id)])))

(define-fn (tx-is-cow? [tx : (Ref TxState)]) -> bool
  (let-view ([cv (field tx cow-pager)])
    (cow-vec-is-cow? cv)))

(define-fn (tx-is-object? [tx : (Ref TxState)]) -> bool
  (let-view ([cv (field tx cow-pager)])
    (cow-vec-is-object? cv)))

;; Outlined Path B CoW transaction begin so `:memory:` `tx-begin` keeps a lean stack frame.
(define-fn (tx-begin-cow [eng : (Ref DbEngine)] [tid : u64] [read-only : bool]) -> TxState
  #:inline never
  (let ([shm (db-engine-cow-shm eng)])
    (if (or (= shm 0) (db-engine-local-branch-active? eng))
        ;; Object-storage CoW mode / read-only without `.shm`: pin `obj-readers` (seq-cst)
        ;; BEFORE loading `root-ptr` so concurrent object GC can never delete segments in use!
        (let* ([cp-clone (let-view ([cv (field eng cow-pager)]) (cow-vec-clone cv))]
               [obj-pin  (match (let-view ([cv (field eng cow-pager)]) (cow-vec-opt cv))
                           [(NoCowPager) (NoCowPager)]
                           [(SomeCowPager cp-sh)
                            (if (let-view ([cp (shared-deref cp-sh)]) (cow-pager-is-object? cp))
                                (begin
                                  (let-view ([cp (shared-deref cp-sh)])
                                    (cow-pager-obj-pin-reader! cp))
                                  (SomeCowPager cp-sh))
                                (NoCowPager))])]
               [snap     (with-epoch
                           (let ([cur (epoch-load (field eng root-ptr))])
                             (retain cur)))])
          (tx-begin-from-snapshot-cow-obj tid snap read-only cp-clone 0 -1 obj-pin))
        ;; Pin-before-refresh protocol:
        ;;   1. Read `pv = shm.commit_seq()` and pin `slot` at `pv` BEFORE refreshing from disk/SHM.
        ;;   2. Check `!is_vacuum_active() && shm.commit_seq() == pv` after the `SeqCst` pin.
        ;;   3. Refresh under the verified pin so pages alive at `>= pv` can never be recycled/truncated.
        ;;   4. Fail closed (`slot = -1`, `page_err = 3` BUSY) if 64 retries are exhausted.
        (let ([prev-err (sqlite_io_take_page_err)])
          (loop ([attempt : u64 0]) #:invariant (<= attempt 64)
            (if (>= attempt 64)
                (begin
                  (when (= (sqlite_io_peek_page_err) 0)
                    (sqlite_io_set_page_err 3))
                  (tx-begin-from-snapshot-cow tid (db-root-empty) read-only (cow-vec-empty) shm -1))
                (let* ([pv   (sqlite_shm_commit_seq shm)]
                       [slot (sqlite_shm_pin_reader shm pv)])
                  (if (< slot 0)
                      (begin
                        (when (= (sqlite_io_peek_page_err) 0)
                          (sqlite_io_set_page_err 3))
                        (tx-begin-from-snapshot-cow tid (db-root-empty) read-only (cow-vec-empty) shm -1))
                      (cond
                        [(!= (sqlite_shm_is_vacuum_active shm) 0)
                         (sqlite_shm_unpin_reader shm slot)
                         (sqlite_os_backoff (+ 256 (* attempt 16)))
                         (recur (+! attempt 1))]
                        [(!= (sqlite_shm_commit_seq shm) pv)
                         (sqlite_shm_unpin_reader shm slot)
                         (sqlite_os_backoff (+ 64 attempt))
                         (recur (+! attempt 1))]
                        [else
                         (when (< (db-engine-commit-seq eng) pv)
                           (let ([_sy (db-engine-sync-cow-pinned! eng)]) (void)))
                         (if (!= (sqlite_io_peek_page_err) 0)
                             (begin
                               (sqlite_shm_unpin_reader shm slot)
                               (tx-begin-from-snapshot-cow tid (db-root-empty) read-only (cow-vec-empty) shm -1))
                             (let* ([snap (with-epoch
                                            (let ([cur (epoch-load (field eng root-ptr))])
                                              (retain cur)))]
                                    [sver (db-root-commit-seq snap)])
                               (if (>= sver pv)
                                   (begin
                                     (when (> sver pv)
                                       (sqlite_shm_update_reader shm slot sver))
                                     (when (!= prev-err 0)
                                       (sqlite_io_set_page_err prev-err))
                                     (let ([cp-clone (let-view ([cv (field eng cow-pager)]) (cow-vec-clone cv))])
                                       (tx-begin-from-snapshot-cow tid snap read-only cp-clone shm slot)))
                                   (begin
                                     (sqlite_shm_unpin_reader shm slot)
                                     (sqlite_os_backoff (+ 64 attempt))
                                     (recur (+! attempt 1))))))])))))))))

;; Wait-free transaction begin! Callable concurrently from any thread on `(Ref DbEngine)`.
;; For Path B CoW DBs, performs race-free sync + `.shm` reader pinning loop before snapshot capture.
(define-fn (tx-begin [eng : (Ref DbEngine)] [read-only : bool]) -> TxState
  ;; Nothing reads `tx-id`. Read-only transactions skip the global counter so
  ;; concurrent readers do not contend on its cache line.
  (let ([tid (if read-only 0 (atomic-fetch-add! (field eng next-tx-id) 1 #:order relaxed))])
    (if (not (db-engine-is-cow? eng))
        (let ([snap (with-epoch
                      (let ([cur (epoch-load (field eng root-ptr))])
                        (retain cur)))])
          (tx-begin-from-snapshot tid snap read-only))
        (tx-begin-cow eng tid read-only))))

(define-fn (tx-is-stale? [eng : (Ref DbEngine)] [tx : (Ref TxState)]) -> bool
  (let ([max-lag (atomic-load (field eng max-snapshot-lag) #:order relaxed)])
    (if (= max-lag 0)
        #f
        (let ([cur-ver  (db-engine-commit-seq eng)]
              [snap-ver (field tx snap-ver)])
          (and (> cur-ver snap-ver)
               (> (- cur-ver snap-ver) max-lag))))))

(define-fn (tx-write-count [tx : (Ref TxState)]) -> u64
  (field tx write-count))

(define-fn (tx-read-key-count [tx : (Ref TxState)]) -> u64
  (field tx read-key-count))

(define-fn (tx-read-range-count [tx : (Ref TxState)]) -> u64
  (field tx read-range-count))

(define-fn (tx-idx-write-count [tx : (Ref TxState)]) -> u64
  (field tx idx-write-count))

(define-fn (tx-idx-read-range-count [tx : (Ref TxState)]) -> u64
  (field tx idx-read-range-count))

(define-fn (vec-u32-get [v : (Ref (Vec u32))] [idx : u64]) -> u32
  (vec-with-slice v
    (lambda ([s : (Ref (Slice u32 n))] [n : u64])
      (if (< idx n)
          (slice-ref s idx)
          0))))

(define-fn (tx-trunc-count [tx : (Ref TxState)]) -> u64
  (field tx trunc-count))

(define-fn (trunc-vec-get [tt : (Ref (Vec TruncEntry))] [idx : u64]) -> TruncEntry
  (vec-with-slice #:types (TruncEntry TruncEntry) tt
    (lambda ([s : (Ref (Slice TruncEntry n))] [n : u64])
      (if (< idx n)
          (with-view ([e s -> (slice-at idx)])
            (TruncEntry (field e table-id) (field e table-epoch)
                        (field e at-data-mark) (field e at-idx-mark)
                        (field e repl-seq) (field e repl-skey)))
          (TruncEntry 0 0 0 0 0 0)))))

(define-fn (tx-get-trunc-table-id [tx : (Ref TxState)] [idx : u64]) -> i32
  (let-view ([tt (field tx truncated-tables)])
    (if (< idx (vec-len tt))
        (let ([e (trunc-vec-get tt idx)])
          (trunc i32 (zext u64 (field e table-id))))
        -1)))

;; O(1) lookup of truncation state for `table-id` (zero hashmap probe when trunc-count == 0!).
(define-fn (tx-get-table-trunc [tx : (Ref TxState)] [table-id : u32]) -> TruncMarks
  (if (= (field tx trunc-count) 0)
      (TruncMarks #f 0 0)
      (let-view ([tm (field tx truncated-table-map)])
        (hashmap-with-ref tm table-id
          (lambda ([k : (Ref u32)]) (hash-u32 k))
          (lambda ([a : (Ref u32)] [b : (Ref u32)]) (eq-u32 a b))
          (lambda ([v : (Ref TruncMarks)])
            (TruncMarks (field v truncated) (field v data-mark) (field v idx-mark)))
          (TruncMarks #f 0 0)))))

;; O(1) lookup of truncation state for `index-id` via its owning `table-id`.
(define-fn (tx-get-index-trunc [tx : (Ref TxState)] [index-id : u32]) -> TruncMarks
  (if (= (field tx trunc-count) 0)
      (TruncMarks #f 0 0)
      (let ([tid (let-view ([sn (field tx snapshot)])
                   (db-root-index-table-id sn index-id))])
        (if (< tid 0)
            (TruncMarks #f 0 0)
            (tx-get-table-trunc tx (trunc u32 (zext u64 tid)))))))

(define-fn (tx-set-repl-suppress! [tx : (Mut TxState)] [suppress? : bool]) -> bool
  (let ([prev (field tx repl-suppress)])
    (set-field! tx repl-suppress suppress?)
    prev))

(define-fn (tx-set-repl-origin! [tx : (Mut TxState)] [origin : u64]) -> Unit
  (set-field! tx repl-origin origin))

(define-fn (tx-repl-get-skey [tx : (Ref TxState)] [tid : u32]) -> u64
  (let-view ([m (field tx repl-skey-map)])
    (if (= (hashmap-len m) 0)
        0
        (hashmap-with-ref m tid
          (lambda ([k : (Ref u32)]) (hash-u32 k))
          (lambda ([a : (Ref u32)] [b : (Ref u32)]) (eq-u32 a b))
          (lambda ([v : (Ref u64)]) (deref v))
          0))))

(define-fn (tx-repl-set-skey! [tx : (Mut TxState)] [tid : u32] [skey : u64]) -> Unit
  (let-view #:mut ([m (field tx repl-skey-map)])
    (let ([_ins (hashmap-insert! m tid skey
                  (lambda ([k : (Ref u32)]) (hash-u32 k))
                  (lambda ([a : (Ref u32)] [b : (Ref u32)]) (eq-u32 a b)))])
      (void))))

(define-fn (tx-rebuild-repl-skey-map! [tx : (Mut TxState)]) -> Unit
  (let-view #:mut ([m (field tx repl-skey-map)])
    (hashmap-clear! m))
  (let ([n (let-view ([ds (field tx repl-ddls)]) (vec-len ds))])
    (loop ([i : u64 0]) #:invariant (<= i n)
      (when (< i n)
        (let* ([tid (let-view ([ds (field tx repl-ddls)])
                      (vec-with-ref ds i (lambda ([d : (Ref TxReplDdl)]) (field d table-id)) (trunc u32 0)))]
               [sk  (let-view ([ds (field tx repl-ddls)])
                      (vec-with-ref ds i (lambda ([d : (Ref TxReplDdl)]) (field d schema-key)) 0))]
               [k   (let-view ([ds (field tx repl-ddls)])
                      (vec-with-ref ds i (lambda ([d : (Ref TxReplDdl)]) (field d ddl-kind)) (trunc u8 0)))]
               [otid (let-view ([ds (field tx repl-ddls)])
                       (vec-with-ref ds i (lambda ([d : (Ref TxReplDdl)]) (field d old-table-id)) (trunc u32 0)))])
          (when (> sk 0)
            (tx-repl-set-skey! tx tid sk))
          (when (= k (REPL_DDL_DROP_TABLE))
            (tx-repl-set-skey! tx tid 0))
          (when (= k (REPL_DDL_ALTER_RENAME_TBL))
            (tx-repl-set-skey! tx otid 0)))
        (recur (+ i 1))))))

;; Stage a structured DDL event into `tx.repl-ddls`, allocating a fresh tx-local `schema-key`
;; if `schema-blob` is non-empty (table create/alter/rename) or if `ddl-kind` creates/drops an index.
(define-fn (tx-stage-repl-ddl! [tx : (Mut TxState)]
                               [ddl-kind : u8]
                               [table-id : u32]
                               [old-table-id : u32]
                               [schema-blob : (Ref Bytes)]
                               [event-blob : (Ref Bytes)]) -> u64
  (let* ([seq      (field tx repl-seq)]
         [at-ddl   (let-view ([ops (field tx ddl-ops)]) (vec-len ops))]
         [old-tid  (if (= ddl-kind (REPL_DDL_ALTER_RENAME_TBL)) old-table-id table-id)]
         [old-skey (tx-repl-get-skey tx old-tid)]
         [needs-sk (or (> (bytes-len schema-blob) 0)
                       (= ddl-kind (REPL_DDL_CREATE_INDEX))
                       (= ddl-kind (REPL_DDL_DROP_INDEX)))]
         [new-skey (if needs-sk (field tx repl-next-skey) 0)])
    (set-field! tx repl-seq (+ seq 1))
    (when needs-sk
      (set-field! tx repl-next-skey (+ new-skey 1))
      (tx-repl-set-skey! tx table-id new-skey))
    (when (= ddl-kind (REPL_DDL_DROP_TABLE))
      (tx-repl-set-skey! tx table-id 0))
    (when (= ddl-kind (REPL_DDL_ALTER_RENAME_TBL))
      (tx-repl-set-skey! tx old-table-id 0))
    (let-view #:mut ([ds (field tx repl-ddls)])
      (vec-push! ds (TxReplDdl seq at-ddl ddl-kind table-id old-table-id new-skey old-skey
                               (bytes-clone schema-blob) (bytes-clone event-blob))))
    new-skey))

(define-fn (tx-clear-writes! [tx : (Mut TxState)]) -> Unit
  (let-view #:mut ([ws  (field tx writes)])              (vec-clear! ws))
  (set-field! tx dense-writes #t)
  (set-field! tx write-map (log-index-new))
  (let-view #:mut ([dt  (field tx dirty-tables)])        (hashmap-clear! dt))
  (let-view #:mut ([ov  (field tx table-overlays)])      (hashmap-clear! ov))
  (let-view #:mut ([iws (field tx idx-writes)])          (vec-clear! iws))
  (set-field! tx idx-write-map (log-index-new))
  (let-view #:mut ([di  (field tx dirty-indexes)])       (hashmap-clear! di))
  (let-view #:mut ([dip (field tx dirty-idx-puts)])      (hashmap-clear! dip))
  (let-view #:mut ([iov (field tx idx-overlays)])        (hashmap-clear! iov))
  (set-field! tx idx-put-prefixes (log-index-new))
  (let-view #:mut ([ipt (field tx idx-prefix-tracked)])  (hashmap-clear! ipt))
  (let-view #:mut ([tt  (field tx truncated-tables)])    (vec-clear! tt))
  (let-view #:mut ([tm  (field tx truncated-table-map)]) (hashmap-clear! tm))
  (set-field! tx write-count 0)
  (set-field! tx idx-write-count 0)
  (set-field! tx trunc-count 0)
  (set-field! tx repl-seq 0)
  (let-view #:mut ([rds (field tx repl-ddls)])           (vec-clear! rds))
  (let-view #:mut ([rsm (field tx repl-skey-map)])       (hashmap-clear! rsm))
  (let-view #:mut ([irt (field tx idx-repl-tags)])       (vec-clear! irt))
  (let ([has-ddl (> (let-view ([ops (field tx ddl-ops)]) (vec-len ops)) 0)])
    (when has-ddl
      (let-view #:mut ([ops (field tx ddl-ops)]) (vec-clear! ops))
      (set-field! tx snapshot (tx-ddl-base tx)))))

;; ============================================================================
;; Crash-Atomic Transactional DDL Staged Privately Inside `TxState`
;; ============================================================================

(define-fn (tx-find-table [tx : (Ref TxState)] [name : (Ref Bytes)]) -> i32
  (let-view ([sn (field tx snapshot)])
    (db-root-find-table sn name)))

(define-fn (tx-find-index [tx : (Ref TxState)] [name : (Ref Bytes)]) -> i32
  (let-view ([sn (field tx snapshot)])
    (db-root-find-index sn name)))

(define-fn (tx-index-flags [tx : (Ref TxState)] [index-id : u32]) -> u8
  (let-view ([sn (field tx snapshot)])
    (db-root-index-flags sn index-id)))

(define-fn (tx-table-clustered-idx [tx : (Ref TxState)] [table-id : u32]) -> i32
  (let-view ([sn (field tx snapshot)])
    (db-root-table-clustered-idx sn table-id)))

(define-fn (table-overlay-remove! [ov : (Mut (HashMap u32 TableOverlay))] [tid : u32]) -> Unit
  (let ([_rem (hashmap-remove! ov tid
                (lambda ([k : (Ref u32)]) (hash-u32 k))
                (lambda ([a : (Ref u32)] [b : (Ref u32)]) (eq-u32 a b)))])
    (void)))

(define-fn (idx-overlay-remove! [iov : (Mut (HashMap u32 IdxOverlay))] [iid : u32]) -> Unit
  (let ([_rem (hashmap-remove! iov iid
                (lambda ([k : (Ref u32)]) (hash-u32 k))
                (lambda ([a : (Ref u32)] [b : (Ref u32)]) (eq-u32 a b)))])
    (void)))

(define-fn (ddl-op-clone [op : (Ref TxDdlOp)]) -> TxDdlOp
  (with-view ([nm (field op name)]
              [bl (field op blob)]
              [tr (field op initial)])
    (TxDdlOp (field op kind)
             (field op slot-id)
             (field op table-id)
             (field op flags)
             (bytes-clone nm)
             (bytes-clone bl)
             (kopt-node-clone tr))))

(define-fn (ddl-index-tree [op : (Ref TxDdlOp)]) -> (Shared KBNode)
  (let-view ([tr (field op initial)])
    (match tr
      [(KNoNode) (kbtree-empty)]
      [(KSomeNode tree) (shared-clone tree)])))

(define-fn (ddl-ops-get [ops : (Ref (Vec TxDdlOp))] [idx : u64]) -> TxDdlOp
  (vec-with-ref #:types (TxDdlOp TxDdlOp) ops idx
    (lambda ([op : (Ref TxDdlOp)]) (ddl-op-clone op))
    (TxDdlOp (trunc u8 0) (trunc u32 0) (trunc u32 0) (trunc u8 0) (bytes-empty) (bytes-empty) (KNoNode))))

(define-fn (ddl-ops-uses-slot? [ops : (Ref (Vec TxDdlOp))]
                               [k1 : u8]
                               [k2 : u8]
                               [slot : u64]) -> bool
  (let ([n (vec-len ops)])
    (loop ([i : u64 0]) #:invariant (<= i n)
      (if (< i n)
          (let* ([op (ddl-ops-get ops i)]
                 [k  (field op kind)])
            (if (and (or (= k k1) (= k k2))
                     (= (zext u64 (field op slot-id)) slot))
                #t
                (recur (+ i 1))))
          #f))))

;; Pick a table slot index free across `tx.snapshot`, `tx.ddl-base-snap`, and all
;; earlier `tx.ddl-ops` so dropped+recreated tables within one tx never alias writes.
(define-fn (tx-find-free-table-slot [tx : (Ref TxState)]) -> u64
  (let ([bound0 (let-view ([sn (field tx snapshot)]) (zext u64 (db-root-table-slot-bound sn)))]
        [base   (tx-ddl-base tx)]
        [nops   (let-view ([ops (field tx ddl-ops)]) (vec-len ops))])
    (let* ([bound1 (zext u64 (db-root-table-slot-bound base))]
           [limit  (+ (+ (if (> bound0 bound1) bound0 bound1) nops) 16)])
      (loop ([cand : u64 0]) #:invariant (<= cand limit)
        (if (< cand limit)
            (let ([tid (trunc u32 cand)])
              (let ([used
                     (or (let-view ([sn (field tx snapshot)]) (db-root-table-active? sn tid))
                         (db-root-table-active? base tid)
                         (let-view ([ops (field tx ddl-ops)])
                           (ddl-ops-uses-slot? ops (trunc u8 1) (trunc u8 2) cand)))])
                (if (not used)
                    cand
                    (recur (+ cand 1)))))
            limit)))))

;; Pick an index slot index free across `tx.snapshot`, `tx.ddl-base-snap`, and all
;; earlier `tx.ddl-ops` so dropped+recreated indexes within one tx never alias writes.
(define-fn (tx-find-free-index-slot [tx : (Ref TxState)]) -> u64
  (let ([bound0 (let-view ([sn (field tx snapshot)]) (zext u64 (db-root-index-slot-bound sn)))]
        [base   (tx-ddl-base tx)]
        [nops   (let-view ([ops (field tx ddl-ops)]) (vec-len ops))])
    (let* ([bound1 (zext u64 (db-root-index-slot-bound base))]
           [limit  (+ (+ (if (> bound0 bound1) bound0 bound1) nops) 16)])
      (loop ([cand : u64 0]) #:invariant (<= cand limit)
        (if (< cand limit)
            (let ([iid (trunc u32 cand)])
              (let ([used
                     (or (let-view ([sn (field tx snapshot)]) (db-root-index-active? sn iid))
                         (db-root-index-active? base iid)
                         (let-view ([ops (field tx ddl-ops)])
                           (ddl-ops-uses-slot? ops (trunc u8 4) (trunc u8 5) cand)))])
                (if (not used)
                    cand
                    (recur (+ cand 1)))))
            limit)))))

;; Stage CREATE TABLE privately inside `tx.snapshot` (0 disk writes, 0 visibility to other threads/procs).
;; Returns existing `tid` if already active in `tx.snapshot`, allocated `tid >= 0`, or `-1` if read-only.
(define-fn (tx-stage-create-table! [eng : (Ref DbEngine)]
                                   [tx : (Mut TxState)]
                                   [name : (Ref Bytes)]
                                   [schema-blob : (Ref Bytes)]) -> i32
  (if (field tx read-only)
      -1
      (let ([existing (let-view ([sn (field tx snapshot)]) (db-root-find-table sn name))])
        (if (>= existing 0)
            existing
            (let* ([free-idx (tx-find-free-table-slot tx)]
                   [tid      (trunc u32 free-idx)]
                   [base-ep  (atomic-load (field eng next-table-epoch))]
                   [nops     (let-view ([ops (field tx ddl-ops)]) (vec-len ops))]
                   [ep0      (+ base-ep (+ nops 1))]
                   [ep       (if (= ep0 0) 1 ep0)]
                   [dst      (let-view ([sn (field tx snapshot)])
                               (with-view ([r (shared-deref sn)])
                                 (db-root-clone-struct sn (field r commit-seq) (field r next-rowid))))])
              (set-field! dst table-count (+ (field dst table-count) 1))
              (let-view #:mut ([dtc (field dst tables)])
                (table-chunk-set-slot! dtc
                                       free-idx
                                       (TableSlot #t
                                                  tid
                                                  ep
                                                  (bytes-clone name)
                                                  (bytes-clone schema-blob)
                                                  (btree-empty))))
              (tx-ensure-ddl-base! tx)
              (set-field! tx snapshot (share dst))
              (let-view #:mut ([ops (field tx ddl-ops)])
                (vec-push! ops (TxDdlOp (trunc u8 1) tid (trunc u32 0) (trunc u8 0)
                                        (bytes-clone name) (bytes-clone schema-blob) (KNoNode))))
              (trunc i32 free-idx))))))

;; Stage DROP TABLE privately inside `tx.snapshot` (also drops dependent indexes in `tx.snapshot`).
(define-fn (tx-stage-drop-table! [tx : (Mut TxState)]
                                 [name : (Ref Bytes)]) -> bool
  (if (field tx read-only)
      #f
      (let ([found (let-view ([sn (field tx snapshot)]) (db-root-find-table sn name))])
        (if (< found 0)
            #f
            (let ([tid     (trunc u32 found)]
                  [idx-ids (vec-new #:types (u32))])
              (with-view ([ic tx -> (field snapshot) shared-deref (field indexes)])
                (index-chunk-collect-for-table! ic tid idx-ids))
              (let ([new-snap (let-view ([sn (field tx snapshot)])
                                (db-root-drop-table sn name (db-root-commit-seq sn)))])
                (tx-ensure-ddl-base! tx)
                (set-field! tx snapshot new-snap))
              (let-view #:mut ([ov (field tx table-overlays)])
                (table-overlay-remove! ov tid))
              (let ([ni (vec-len idx-ids)])
                (loop ([i : u64 0]) #:invariant (<= i ni)
                  (when (< i ni)
                    (let ([iid (vec-u32-get idx-ids i)])
                      (let-view #:mut ([iov (field tx idx-overlays)])
                        (idx-overlay-remove! iov iid)))
                    (recur (+ i 1)))))
              (let-view #:mut ([ops (field tx ddl-ops)])
                (vec-push! ops (TxDdlOp (trunc u8 2) tid (trunc u32 0) (trunc u8 0)
                                        (bytes-clone name) (bytes-empty) (KNoNode))))
              #t)))))

;; Stage ALTER / schema blob update privately inside `tx.snapshot`.
(define-fn (tx-stage-update-schema! [tx : (Mut TxState)]
                                    [table-id : u32]
                                    [new-schema-blob : (Ref Bytes)]) -> bool
  (if (field tx read-only)
      #f
      (let ([active (let-view ([sn (field tx snapshot)])
                      (db-root-table-active? sn table-id))])
        (if (not active)
            #f
            (begin
              (let ([new-snap (let-view ([sn (field tx snapshot)])
                                (db-root-update-schema sn table-id new-schema-blob (db-root-commit-seq sn)))])
                (tx-ensure-ddl-base! tx)
                (set-field! tx snapshot new-snap))
              (let-view #:mut ([ops (field tx ddl-ops)])
                (vec-push! ops (TxDdlOp (trunc u8 3) table-id (trunc u32 0) (trunc u8 0)
                                        (bytes-empty) (bytes-clone new-schema-blob) (KNoNode))))
              #t)))))

;; Stage CREATE INDEX privately inside `tx.snapshot`.
;; Returns existing `iid` if already active in `tx.snapshot`, allocated `iid >= 0`, or `-1` if read-only.
(define-fn (tx-stage-create-index! [eng : (Ref DbEngine)]
                                   [tx : (Mut TxState)]
                                   [table-id : u32]
                                   [name : (Ref Bytes)]
                                   [sql : (Ref Bytes)]) -> i32
  (tx-stage-index-root-flags! eng tx table-id (trunc u8 0) name sql (kbtree-empty)))

(define-fn (tx-stage-create-index-flags! [eng : (Ref DbEngine)]
                                         [tx : (Mut TxState)]
                                         [table-id : u32]
                                         [flags : u8]
                                         [name : (Ref Bytes)]
                                         [sql : (Ref Bytes)]) -> i32
  (tx-stage-index-root-flags! eng tx table-id flags name sql (kbtree-empty)))

(define-fn (tx-stage-create-clustered-index! [eng : (Ref DbEngine)]
                                             [tx : (Mut TxState)]
                                             [table-id : u32]
                                             [name : (Ref Bytes)]
                                             [sql : (Ref Bytes)]) -> i32
  (tx-stage-index-root-flags! eng tx table-id (COW_IDX_FLAG_CLUSTERED_PK) name sql (kbtree-empty)))

(define-fn (tx-stage-index-root! [eng : (Ref DbEngine)]
                                 [tx : (Mut TxState)]
                                 [table-id : u32]
                                 [name : (Ref Bytes)]
                                 [sql : (Ref Bytes)]
                                 [tree : (Shared KBNode)]) -> i32
  (tx-stage-index-root-flags! eng tx table-id (trunc u8 0) name sql tree))

(define-fn (tx-stage-index-root-flags! [eng : (Ref DbEngine)]
                                       [tx : (Mut TxState)]
                                       [table-id : u32]
                                       [flags : u8]
                                       [name : (Ref Bytes)]
                                       [sql : (Ref Bytes)]
                                       [tree : (Shared KBNode)]) -> i32
  (if (field tx read-only)
      -1
      (let ([existing (let-view ([sn (field tx snapshot)]) (db-root-find-index sn name))])
        (if (>= existing 0)
            existing
            (let* ([free-idx (tx-find-free-index-slot tx)]
                   [iid      (trunc u32 free-idx)]
                   [base-ep  (atomic-load (field eng next-index-epoch))]
                   [nops     (let-view ([ops (field tx ddl-ops)]) (vec-len ops))]
                   [ep0      (+ base-ep (+ nops 1))]
                   [ep       (if (= ep0 0) 1 ep0)]
                   [dst      (let-view ([sn (field tx snapshot)])
                               (with-view ([r (shared-deref sn)])
                                 (db-root-clone-struct sn (field r commit-seq) (field r next-rowid))))])
              (set-field! dst index-count (+ (field dst index-count) 1))
              (let-view #:mut ([dic (field dst indexes)])
                (index-chunk-set-slot! dic
                                       free-idx
                                       (IndexSlot #t
                                                  iid
                                                  ep
                                                  table-id
                                                  flags
                                                  (bytes-clone name)
                                                  (bytes-clone sql)
                                                  (shared-clone tree))))
              (tx-ensure-ddl-base! tx)
              (set-field! tx snapshot (share dst))
              (let-view #:mut ([ops (field tx ddl-ops)])
                (vec-push! ops (TxDdlOp (trunc u8 4) iid table-id flags
                                        (bytes-clone name) (bytes-clone sql) (KSomeNode tree))))
              (trunc i32 free-idx))))))

;; Stage DROP INDEX privately inside `tx.snapshot`.
(define-fn (tx-stage-drop-index! [tx : (Mut TxState)]
                                 [name : (Ref Bytes)]) -> bool
  (if (field tx read-only)
      #f
      (let ([found (let-view ([sn (field tx snapshot)]) (db-root-find-index sn name))])
        (if (< found 0)
            #f
            (let ([iid (trunc u32 found)])
              (let ([new-snap (let-view ([sn (field tx snapshot)])
                                (db-root-drop-index sn name (db-root-commit-seq sn) 0))])
                (tx-ensure-ddl-base! tx)
                (set-field! tx snapshot new-snap))
              (let-view #:mut ([iov (field tx idx-overlays)])
                (idx-overlay-remove! iov iid))
              (let-view #:mut ([ops (field tx ddl-ops)])
                (vec-push! ops (TxDdlOp (trunc u8 5) iid (trunc u32 0) (trunc u8 0)
                                        (bytes-clone name) (bytes-empty) (KNoNode))))
              #t)))))

(define-fn (tx-ddl-savepoint [tx : (Ref TxState)]) -> u64
  (let-view ([ops (field tx ddl-ops)])
    (vec-len ops)))

;; Replay staged DDL ops onto `dst` without mutating `eng` epoch counters (used by `tx-ddl-rollback-to!`).
(define-fn (db-root-apply-ddl-ops-replay! [eng : (Ref DbEngine)]
                                          [dst : (Mut DbRoot)]
                                          [ops : (Ref (Vec TxDdlOp))]) -> Unit
  (let ([base-t-ep (atomic-load (field eng next-table-epoch))]
        [base-i-ep (atomic-load (field eng next-index-epoch))]
        [n         (vec-len ops)])
    (loop ([i : u64 0]) #:invariant (<= i n)
      (when (< i n)
        (let* ([op  (ddl-ops-get ops i)]
               [k   (field op kind)]
               [sid (field op slot-id)]
               [tid (field op table-id)])
          (cond
            [(= k 1)
             (let* ([idx        (zext u64 sid)]
                    [was-active (let-view ([tc (field dst tables)])
                                  (table-chunk-active? tc idx))]
                    [ep0        (+ base-t-ep (+ i 1))]
                    [ep         (if (= ep0 0) 1 ep0)])
               (unless was-active
                 (set-field! dst table-count (+ (field dst table-count) 1)))
               (let ([nm (let-view ([on (field op name)]) (bytes-clone on))]
                     [bl (let-view ([ob (field op blob)]) (bytes-clone ob))])
                 (let-view #:mut ([tc (field dst tables)])
                   (table-chunk-set-slot! tc idx (TableSlot #t sid ep nm bl (btree-empty))))))]
            [(= k 2)
             (let* ([idx        (zext u64 sid)]
                    [was-active (let-view ([tc (field dst tables)])
                                  (table-chunk-active? tc idx))])
               (when was-active
                 (let ([old-tc (field dst table-count)])
                   (set-field! dst table-count (if (> old-tc 0) (- old-tc 1) 0)))
                 (let-view #:mut ([tc (field dst tables)])
                   (table-chunk-set-slot! tc idx (TableSlot #f 0 0 (bytes-empty) (bytes-empty) (btree-empty)))))
               (let ([dropped (let-view #:mut ([ic (field dst indexes)])
                                (index-chunk-drop-for-table! ic sid))])
                 (let ([old-ic (field dst index-count)])
                   (set-field! dst index-count (if (>= old-ic dropped) (- old-ic dropped) 0)))))]
            [(= k 3)
             (let-view ([bl (field op blob)])
               (let-view #:mut ([tc (field dst tables)])
                 (let ([_ok (table-chunk-update-schema! tc (zext u64 sid) bl)])
                   (void))))]
            [(= k 4)
             (let* ([idx        (zext u64 sid)]
                    [was-active (let-view ([ic (field dst indexes)])
                                  (index-chunk-active? ic idx))]
                    [ep0        (+ base-i-ep (+ i 1))]
                    [ep         (if (= ep0 0) 1 ep0)])
               (unless was-active
                 (set-field! dst index-count (+ (field dst index-count) 1)))
               (let ([nm (let-view ([on (field op name)]) (bytes-clone on))]
                     [bl (let-view ([ob (field op blob)]) (bytes-clone ob))])
                 (let-view #:mut ([ic (field dst indexes)])
                   (index-chunk-set-slot! ic idx (IndexSlot #t sid ep tid (field op flags) nm bl (ddl-index-tree op))))))]
            [(= k 5)
             (let* ([idx        (zext u64 sid)]
                    [was-active (let-view ([ic (field dst indexes)])
                                  (index-chunk-active? ic idx))])
               (when was-active
                 (let ([old-ic (field dst index-count)])
                   (set-field! dst index-count (if (> old-ic 0) (- old-ic 1) 0)))
                 (let-view #:mut ([ic (field dst indexes)])
                   (index-chunk-set-slot! ic idx (IndexSlot #f 0 0 0 (trunc u8 0) (bytes-empty) (bytes-empty) (kbtree-empty))))))]
            [else (void)]))
        (recur (+ i 1))))))

;; Roll back staged DDL ops to `saved-len`, restoring `tx.snapshot` from `tx.ddl-base-snap`
;; plus `ddl-ops[0..saved-len)` and clearing cached table/index overlays.
(define-fn (tx-ddl-rollback-to! [eng : (Ref DbEngine)]
                                [tx : (Mut TxState)]
                                [saved-len : u64]) -> Unit
  (let ([cur-len (let-view ([ops (field tx ddl-ops)]) (vec-len ops))])
    (when (> cur-len saved-len)
      (let ([delta (- cur-len saved-len)])
        (loop ([rem : u64 delta]) #:invariant (<= rem delta)
          (when (> rem 0)
            (let ([_pop (let-view #:mut ([ops (field tx ddl-ops)]) (vec-pop! ops))])
              (void))
            (recur (- rem 1)))))
      (if (= saved-len 0)
          (set-field! tx snapshot (tx-ddl-base tx))
          (let ([dst (let ([bs (tx-ddl-base tx)])
                       (with-view ([r (shared-deref bs)])
                         (db-root-clone-struct bs (field r commit-seq) (field r next-rowid))))])
            (let-view ([ops (field tx ddl-ops)])
              (db-root-apply-ddl-ops-replay! eng dst ops))
            (set-field! tx snapshot (share dst))))
      (let-view #:mut ([ov (field tx table-overlays)])
        (hashmap-clear! ov))
      (let-view #:mut ([iov (field tx idx-overlays)])
        (hashmap-clear! iov)))
    ;; Roll back any staged logical replication DDL entries past `saved-len`.
    (let ([rlen (let-view ([rds (field tx repl-ddls)]) (vec-len rds))])
      (when (> rlen 0)
        (var ([popped-any : bool #f])
          (loop ([rem : u64 rlen]) #:invariant (<= rem rlen)
            (when (> rem 0)
              (let ([top-mark (let-view ([rds (field tx repl-ddls)])
                                (vec-with-ref rds (- rem 1)
                                  (lambda ([d : (Ref TxReplDdl)]) (field d at-ddl-len))
                                  0))])
                (when (> top-mark saved-len)
                  (let ([_p (let-view #:mut ([rds (field tx repl-ddls)]) (vec-pop! rds))])
                    (set! popped-any #t)
                    (recur (- rem 1)))))))
          (when popped-any
            (tx-rebuild-repl-skey-map! tx)))))))

;; Rebuild `tx.truncated-table-map` from `tx.truncated-tables` after a savepoint rollback.
(define-fn (tx-rebuild-trunc-map! [tx : (Mut TxState)]) -> Unit
  (let-view #:mut ([tm (field tx truncated-table-map)])
    (hashmap-clear! tm))
  (let ([n (let-view ([tt (field tx truncated-tables)]) (vec-len tt))])
    (loop ([i : u64 0]) #:invariant (<= i n)
      (when (< i n)
        (let ([entry (let-view ([tt (field tx truncated-tables)])
                       (trunc-vec-get tt i))])
          (let-view #:mut ([tm (field tx truncated-table-map)])
            (let ([_ins (hashmap-insert! tm (field entry table-id)
                          (TruncMarks #t (field entry at-data-mark) (field entry at-idx-mark))
                          (lambda ([k : (Ref u32)]) (hash-u32 k))
                          (lambda ([a : (Ref u32)] [b : (Ref u32)]) (eq-u32 a b)))])
              (void))))
        (recur (+ i 1))))))

;; O(delta) savepoint rollback to watermarks `(data-mark, idx-mark, trunc-mark)`.
;; Restores prior active entries via `prev-idx` back-links and rolls back truncations.
(define-fn (tx-rollback-to-with-trunc! [tx : (Mut TxState)]
                                       [data-mark : u64]
                                       [idx-mark : u64]
                                       [trunc-mark : u64]) -> Unit
  (let ([cur-data  (let-view ([ws  (field tx writes)])           (vec-len ws))]
        [cur-idx   (let-view ([iws (field tx idx-writes)])       (vec-len iws))]
        [cur-trunc (let-view ([tt  (field tx truncated-tables)]) (vec-len tt))])
    ;; 1. Roll back primary write log down to data-mark
    (when (> cur-data data-mark)
      (let ([delta (- cur-data data-mark)])
        (loop ([rem : u64 delta]) #:invariant (<= rem delta)
          (when (> rem 0)
            (let ([popped (let-view #:mut ([ws (field tx writes)]) (vec-pop! ws))])
              (match popped
                [(VecNone) (void)]
                [(VecSome e)
                 (let ([tid  (field e table-id)]
                       [key  (field e key)]
                       [prev (field e prev-idx)])
                   (unless (field tx dense-writes)
                     (with-view #:mut ([wm (field tx write-map)] [ws (field tx writes)])
                       (log-index-undo! wm (hash-tx-key tid key) (vec-len ws) prev)
                       (when (>= prev 0)
                         (vec-with-mut ws (zext u64 prev)
                           (lambda ([pe : (Mut WriteEntry)]) (set-field! pe active #t))
                           (void)))))
                   (let-view #:mut ([dt (field tx dirty-tables)])
                     (dirty-count-dec! dt tid)))]))
            (recur (- rem 1)))))
      (set-field! tx write-count (let-view ([ws (field tx writes)]) (vec-len ws)))
      (let-view #:mut ([ov (field tx table-overlays)])
        (hashmap-clear! ov)))

    ;; 2. Roll back secondary index write log down to idx-mark
    (when (> cur-idx idx-mark)
      (let ([idelta (- cur-idx idx-mark)])
        (loop ([rem : u64 idelta]) #:invariant (<= rem idelta)
          (when (> rem 0)
            (let ([popped (let-view #:mut ([iws (field tx idx-writes)]) (vec-pop! iws))])
              (match popped
                [(VecNone) (void)]
                [(VecSome e)
                 (let ([iid  (field e index-id)]
                       [prev (field e prev-idx)])
                   (with-view #:mut ([wm (field tx idx-write-map)] [ws (field tx idx-writes)])
                     (let-view ([k (field e key)])
                       (log-index-undo! wm (hash-idx-key iid k) (vec-len ws) prev))
                     (when (>= prev 0)
                       (vec-with-mut ws (zext u64 prev)
                         (lambda ([pe : (Mut IdxWriteEntry)]) (set-field! pe active #t))
                         (void))))
                   (let-view #:mut ([di (field tx dirty-indexes)])
                     (dirty-count-dec! di iid))
                   (unless (field e is-delete)
                     (let-view #:mut ([dip (field tx dirty-idx-puts)])
                       (dirty-count-dec! dip iid))))]))
            (recur (- rem 1)))))
      (set-field! tx idx-write-count (let-view ([iws (field tx idx-writes)]) (vec-len iws)))
      ;; Trim any clustered-CDC tags pointing at rolled-back idx-writes.
      (let ([new-ic (field tx idx-write-count)])
        (loop ()
          (let ([tn (let-view ([irt (field tx idx-repl-tags)]) (vec-len irt))])
            (when (> tn 0)
              (let ([pos (let-view ([irt (field tx idx-repl-tags)])
                           (vec-with-ref irt (- tn 1)
                             (lambda ([t : (Ref IdxReplTag)]) (field t idx-write-pos))
                             0))])
                (when (>= pos new-ic)
                  (let ([_p (let-view #:mut ([irt (field tx idx-repl-tags)]) (vec-pop! irt))])
                    (void))
                  (recur)))))))
      ;; Rolled-back positions can be reused by unrelated keys. Rebuild on demand.
      (set-field! tx idx-put-prefixes (log-index-new))
      (let-view #:mut ([ipt (field tx idx-prefix-tracked)]) (hashmap-clear! ipt))
      (let-view #:mut ([iov (field tx idx-overlays)])
        (hashmap-clear! iov)))

    ;; 3. Roll back table truncations down to trunc-mark
    (when (> cur-trunc trunc-mark)
      (let ([tdelta (- cur-trunc trunc-mark)])
        (loop ([rem : u64 tdelta]) #:invariant (<= rem tdelta)
          (when (> rem 0)
            (let ([_pop (let-view #:mut ([tt (field tx truncated-tables)]) (vec-pop! tt))])
              (void))
            (recur (- rem 1)))))
      (set-field! tx trunc-count (let-view ([tt (field tx truncated-tables)]) (vec-len tt)))
      (tx-rebuild-trunc-map! tx)
      (let-view #:mut ([ov (field tx table-overlays)])
        (hashmap-clear! ov))
      (let-view #:mut ([iov (field tx idx-overlays)])
        (hashmap-clear! iov)))))

;; Backward-compatible 3-arg savepoint rollback to `(data-mark, idx-mark)`.
(define-fn (tx-rollback-to! [tx : (Mut TxState)] [data-mark : u64] [idx-mark : u64]) -> Unit
  (let ([keep-trunc
         (let-view ([tt (field tx truncated-tables)])
           (let ([cur-trunc (vec-len tt)])
             (loop ([k : u64 cur-trunc]) #:invariant (<= k cur-trunc)
               (if (> k 0)
                   (let ([e (trunc-vec-get tt (- k 1))])
                     (if (or (> (field e at-data-mark) data-mark)
                             (> (field e at-idx-mark) idx-mark))
                         (recur (- k 1))
                         k))
                   0))))])
    (tx-rollback-to-with-trunc! tx data-mark idx-mark keep-trunc)))

;; O(1) indexed write-log lookup (skips entries shadowed by a subsequent truncate of the same table)
(define-fn (tx-get-write-at [tx : (Ref TxState)] [idx : u64]) -> OptWriteEntry
  (let-view ([ws (field tx writes)])
    (vec-with-ref ws idx
      (lambda ([e : (Ref WriteEntry)])
        (let ([tm (tx-get-table-trunc tx (field e table-id))])
          (if (and (field tm truncated) (< idx (field tm data-mark)))
              (NoWriteEntry)
              (SomeWriteEntry (write-entry-clone e)))))
      (NoWriteEntry))))

;; O(1) single-probe dedup + append for primary range read-set (capturing `table-epoch`).
(define-fn (tx-record-read-range! [tx : (Mut TxState)]
                                  [table-id : u32]
                                  [lo : i64]
                                  [hi : i64]) -> Unit
  (let* ([h (bitxor (hash-tx-key table-id lo) (* (zext u64 hi) #xBF58476D1CE4E5B9))]
         [prev (with-view #:mut ([m (field tx read-range-set)] [rs (field tx read-ranges)])
                 (log-index-set! m h (vec-len rs) #f
                   (lambda ([i : u64])
                     (vec-with-ref rs i
                       (lambda ([e : (Ref ReadRangeEntry)])
                         (and (= (field e table-id) table-id) (= (field e lo) lo) (= (field e hi) hi)))
                       #f))))])
    (when (< prev 0)
      (let ([ep (let-view ([sn (field tx snapshot)])
                  (db-root-table-epoch sn table-id))])
        (let-view #:mut ([rr (field tx read-ranges)])
          (vec-push! rr (ReadRangeEntry table-id ep lo hi)))
        (set-field! tx read-range-count (+ (field tx read-range-count) 1))))))

;; O(1) single-probe dedup + append for primary point read-set (capturing `table-epoch`).
(define-fn (tx-record-read-key! [tx : (Mut TxState)] [table-id : u32] [key : i64]) -> Unit
  (let ([prev (with-view #:mut ([m (field tx read-key-set)] [rs (field tx read-keys)])
                (log-index-set! m (hash-tx-key table-id key) (vec-len rs) #f
                  (lambda ([i : u64])
                    (vec-with-ref rs i
                      (lambda ([e : (Ref ReadKeyEntry)])
                        (and (= (field e table-id) table-id) (= (field e key) key)))
                      #f))))])
    (when (< prev 0)
      (let ([ep (let-view ([sn (field tx snapshot)])
                  (db-root-table-epoch sn table-id))])
        (let-view #:mut ([rk (field tx read-keys)])
          (vec-push! rk (ReadKeyEntry table-id ep key)))
        (set-field! tx read-key-count (+ (field tx read-key-count) 1))))))

(define-fn (idx-read-arena-eq? [arena : (Ref Bytes)] [off : u64] [len : u64]
                               [k : (Ref Bytes)]) -> bool
  #:inline always
  (and (= len (bytes-len k))
       (or (= len 0) (= (bytes-cmp-sub-vs-bytes arena off len k 0) 0))))

(define-fn (idx-read-matches? [rs : (Ref (Vec IdxReadRangeEntry))] [arena : (Ref Bytes)]
                              [i : u64] [index-id : u32]
                              [lo : (Ref Bytes)] [hi : (Ref Bytes)] [unbounded : bool]) -> bool
  #:inline always
  (vec-with-ref rs i
    (lambda ([e : (Ref IdxReadRangeEntry)])
      (and (= (field e index-id) index-id)
           (= (field e unbounded-hi) unbounded)
           (idx-read-arena-eq? arena (field e lo-off) (field e lo-len) lo)
           (or unbounded (idx-read-arena-eq? arena (field e hi-off) (field e hi-len) hi))))
    #f))

;; O(1) single-probe dedup + append for secondary index range read-set (capturing `index-epoch`).
(define-fn (tx-record-idx-read-id-ex! [tx : (Mut TxState)]
                                      [index-id : u32]
                                      [lo : (Ref Bytes)]
                                      [hi : (Ref Bytes)]
                                      [unbounded : bool]) -> u64
  (let* ([h (bitxor (hash-idx-key index-id lo)
                    (if unbounded #x9E3779B97F4A7C15 (* (bytes-hash64 hi) #xBF58476D1CE4E5B9)))]
         [prev (with-view #:mut ([m (field tx idx-read-range-set)] [rs (field tx idx-read-ranges)])
                 (let-view ([ar (field tx idx-read-arena)])
                   (log-index-set! m h (vec-len rs) #f
                     (lambda ([i : u64]) (idx-read-matches? rs ar i index-id lo hi unbounded)))))])
    (if (>= prev 0)
        (zext u64 prev)
        (let* ([id (field tx idx-read-range-count)]
               [ep (let-view ([sn (field tx snapshot)])
                     (db-root-index-epoch sn index-id))]
               [lo-off (let-view ([ar (field tx idx-read-arena)]) (bytes-len ar))]
               [point (or unbounded (bytes-eq lo hi))])
          (let-view #:mut ([ar (field tx idx-read-arena)])
            (bytes-append! ar lo)
            (unless point (bytes-append! ar hi)))
          (let-view #:mut ([irr (field tx idx-read-ranges)])
            (vec-push! irr (IdxReadRangeEntry index-id ep
                                              lo-off (bytes-len lo)
                                              (if point lo-off (+ lo-off (bytes-len lo)))
                                              (if unbounded 0 (bytes-len hi))
                                              unbounded)))
          (set-field! tx idx-read-range-count (+ id 1))
          id))))

(define-fn (tx-record-idx-read-id! [tx : (Mut TxState)]
                                   [index-id : u32]
                                   [lo : (Ref Bytes)]
                                   [hi : (Ref Bytes)]) -> u64
  (tx-record-idx-read-id-ex! tx index-id lo hi #f))

(define-fn (tx-record-idx-read-all! [tx : (Mut TxState)] [index-id : u32]) -> Unit
  (let ([empty (bytes-empty)])
    (let ([_id (tx-record-idx-read-id-ex! tx index-id empty empty #t)]) (void))))

(define-fn (tx-record-idx-read-range! [tx : (Mut TxState)] [index-id : u32]
                                      [lo : (Ref Bytes)] [hi : (Ref Bytes)]) -> Unit
  (let ([_id (tx-record-idx-read-id! tx index-id lo hi)]) (void)))

;; The id names an exact (index, lo, hi) predicate within a single
;; transaction's read log. Read-only transactions have no such log.
(define-fn (tx-index-read-id! [tx : (Mut TxState)] [index-id : u32]
                              [lo : (Ref Bytes)] [hi : (Ref Bytes)]) -> u64
  (if (field tx read-only)
      #xFFFFFFFFFFFFFFFF
      (tx-record-idx-read-id! tx index-id lo hi)))

;; Generated rowids and scans often write consecutive keys in one table. The
;; log itself then supplies exact positions without a separate hash table.
;; Subtract unsigned so a range crossing zero also works at the i64 limits.
(define-fn (dense-write-position [ws : (Ref (Vec WriteEntry))] [tid : u32] [key : i64]) -> i64
  (let ([n (vec-len ws)])
    (vec-with-ref ws 0
      (lambda ([first : (Ref WriteEntry)])
        (let ([pos (- (zext u64 key) (zext u64 (field first key)))])
          (if (and (= (field first table-id) tid) (< pos n)) (zext i64 pos) -1)))
      -1)))

;; At the first discontinuity, index all earlier writes once. Every key is
;; distinct, with prev-idx = -1, so ordinary undo works across the transition.
(define-fn (tx-index-dense-writes! [tx : (Mut TxState)]) -> Unit
  #:inline never
  (with-view #:mut ([wm (field tx write-map)] [ws (field tx writes)])
    (vec-with-slice #:types (WriteEntry Unit) ws
      (lambda ([s : (Ref (Slice WriteEntry n))] [n : u64])
        (for-index ([i n])
          (with-view ([e s -> (slice-at i)])
            (let ([_pos (log-index-set! wm (hash-tx-key (field e table-id) (field e key)) i #f
                          (lambda ([_p : u64]) #f))])
              (void)))))))
  (set-field! tx dense-writes #f))

;; Private write-set lookup, respecting transactional truncation.
(define-fn (tx-lookup-write [tx : (Ref TxState)] [table-id : u32] [key : i64]) -> WriteLookup
  (let ([tm (tx-get-table-trunc tx table-id)])
    (if (= (field tx write-count) 0)
        (if (field tm truncated) (WriteHitDeleted) (WriteMiss))
        (let ([idx (if (field tx dense-writes)
                       (let-view ([ws (field tx writes)]) (dense-write-position ws table-id key))
                       (with-view ([wm (field tx write-map)] [ws (field tx writes)])
                         (log-index-find wm (hash-tx-key table-id key)
                           (lambda ([i : u64]) (write-matches? ws i table-id key)))))])
          (if (< idx 0)
              (if (field tm truncated) (WriteHitDeleted) (WriteMiss))
              (let ([uidx (zext u64 idx)])
                (if (and (field tm truncated) (< uidx (field tm data-mark)))
                    (WriteHitDeleted)
                    (let-view ([ws (field tx writes)])
                      (vec-with-ref ws uidx
                        (lambda ([e : (Ref WriteEntry)])
                          (if (not (field e active))
                              (if (field tm truncated) (WriteHitDeleted) (WriteMiss))
                              (if (field e is-delete)
                                  (WriteHitDeleted)
                                  (WriteHitPos uidx))))
                        (if (field tm truncated) (WriteHitDeleted) (WriteMiss)))))))))))

;; Append and shadow the previous write to this table/key, if any.
(define-fn (tx-append-write-ex! [tx : (Mut TxState)]
                                [table-id : u32]
                                [is-del : bool]
                                [key : i64]
                                [val : Bytes]
                                [repl-op : u8]
                                [old-pk : Bytes]) -> Unit
  #:effects (Conflict)
  (when (unlikely (field tx read-only))
    (perform Conflict))
  (let* ([ep      (let-view ([sn (field tx snapshot)])
                    (db-root-table-epoch sn table-id))]
         [new-idx (field tx write-count)]
         [rseq    (field tx repl-seq)]
         [rskey   (tx-repl-get-skey tx table-id)]
         [eff-op  (if (field tx repl-suppress) (trunc u8 0) repl-op)]
         [dense (and (field tx dense-writes)
                     (or (= new-idx 0)
                         (and (> key -9223372036854775808)
                              (let-view ([ws (field tx writes)])
                                (write-matches? ws (- new-idx 1) table-id (- key 1))))))]
         [_index (when (and (not dense) (field tx dense-writes)) (tx-index-dense-writes! tx))]
         [prev : i64
               (if dense -1
                   (with-view #:mut ([wm (field tx write-map)] [ws (field tx writes)])
                     (log-index-set! wm (hash-tx-key table-id key) new-idx #t
                       (lambda ([i : u64]) (write-matches? ws i table-id key)))))])
    (set-field! tx repl-seq (+ rseq 1))
    (when (>= prev 0)
      (let-view #:mut ([ws (field tx writes)])
        (vec-with-mut ws (zext u64 prev)
          (lambda ([pe : (Mut WriteEntry)])
            (set-field! pe active #f)
            (void))
          (void))))
    (let-view #:mut ([ws (field tx writes)])
      (vec-push! ws (WriteEntry #t table-id ep is-del key val prev eff-op rseq rskey old-pk)))
    (let-view #:mut ([dt (field tx dirty-tables)])
      (dirty-count-inc! dt table-id))
    (set-field! tx write-count (+ new-idx 1))))

(define-fn (tx-append-write! [tx : (Mut TxState)]
                             [table-id : u32]
                             [is-del : bool]
                             [key : i64]
                             [val : Bytes]) -> Unit
  #:effects (Conflict)
  (tx-append-write-ex! tx table-id is-del key val
                       (if is-del (REPL_OP_DELETE) (REPL_OP_INSERT))
                       (bytes-empty)))

(define-fn (tx-put [tx : (Mut TxState)] [table-id : u32] [key : i64] [val : Bytes]) -> Unit
  #:effects (Conflict)
  (tx-append-write-ex! tx table-id #f key val (REPL_OP_INSERT) (bytes-empty)))

(define-fn (tx-put-repl [tx : (Mut TxState)] [table-id : u32] [key : i64] [val : Bytes]
                        [repl-op : u8] [old-pk : Bytes]) -> Unit
  #:effects (Conflict)
  (tx-append-write-ex! tx table-id #f key val repl-op old-pk))

(define-fn (tx-delete [tx : (Mut TxState)] [table-id : u32] [key : i64]) -> Unit
  #:effects (Conflict)
  (tx-append-write-ex! tx table-id #t key (bytes-empty) (REPL_OP_DELETE) (bytes-empty)))

(define-fn (tx-delete-repl [tx : (Mut TxState)] [table-id : u32] [key : i64] [old-pk : Bytes]) -> Unit
  #:effects (Conflict)
  (tx-append-write-ex! tx table-id #t key (bytes-empty) (REPL_OP_DELETE) old-pk))

;; Tag the most recently appended `WriteEntry` (used after zero-alloc fast paths `tx-put-cols`/`reals`/`int-field`).
(define-fn (tx-tag-last-write! [tx : (Mut TxState)] [repl-op : u8] [old-pk : (Ref Bytes)]) -> Unit
  (let ([n (field tx write-count)])
    (when (and (> n 0) (not (field tx repl-suppress)))
      (let-view #:mut ([ws (field tx writes)])
        (vec-with-mut ws (- n 1)
          (lambda ([e : (Mut WriteEntry)])
            (set-field! e repl-op repl-op)
            (when (> (bytes-len old-pk) 0)
              (set-field! e old-pk (bytes-clone old-pk)))
            (void))
          (void))))))

;; Secondary writes own the only copy of each key (and optional val payload).
(define-fn (tx-append-idx-write! [tx : (Mut TxState)]
                                 [index-id : u32]
                                 [is-del : bool]
                                 [key : Bytes]
                                 [rowid : i64]
                                 [val : Bytes]) -> Unit
  #:effects (Conflict)
  (when (unlikely (field tx read-only))
    (perform Conflict))
  (let* ([ep      (let-view ([sn (field tx snapshot)])
                    (db-root-index-epoch sn index-id))]
         [flags   (let-view ([sn (field tx snapshot)])
                    (db-root-index-flags sn index-id))]
         [new-idx (field tx idx-write-count)]
         [prev (with-view #:mut ([wm (field tx idx-write-map)] [ws (field tx idx-writes)])
                 (log-index-set! wm (hash-idx-key index-id key) new-idx #t
                   (lambda ([i : u64]) (idx-write-matches? ws i index-id key))))])
    (when (>= prev 0)
      (let-view #:mut ([iws (field tx idx-writes)])
        (vec-with-mut iws (zext u64 prev)
          (lambda ([pe : (Mut IdxWriteEntry)])
            (set-field! pe active #f)
            (void))
          (void))))
    (let-view #:mut ([iws (field tx idx-writes)])
      (vec-push! iws (IdxWriteEntry #t #f is-del index-id ep key val rowid prev)))
    (let-view #:mut ([di (field tx dirty-indexes)])
      (dirty-count-inc! di index-id))
    (unless is-del
      (let-view #:mut ([dip (field tx dirty-idx-puts)])
        (dirty-count-inc! dip index-id)))
    (set-field! tx idx-write-count (+ new-idx 1))
    (when (and (!= (bitand flags (COW_IDX_FLAG_CLUSTERED_PK)) (trunc u8 0))
               (not (field tx repl-suppress)))
      (let ([tid (let-view ([sn (field tx snapshot)])
                   (db-root-index-table-id sn index-id))])
        (when (>= tid 0)
          (let* ([tid32 (trunc u32 tid)]
                 [rseq  (field tx repl-seq)]
                 [rskey (tx-repl-get-skey tx tid32)]
                 [rop   (if is-del (REPL_OP_DELETE) (REPL_OP_INSERT))])
            (set-field! tx repl-seq (+ rseq 1))
            (let-view #:mut ([irt (field tx idx-repl-tags)])
              (vec-push! irt (IdxReplTag new-idx tid32 rop rseq rskey (bytes-empty))))))))))

;; True iff `index-id` has pending writes in `tx`, was NOT truncated, and has ZERO pending puts
;; (every pending write in `idx-writes` for `index-id` is a delete).
(define-fn (tx-idx-delete-only? [tx : (Ref TxState)] [index-id : u32]) -> bool
  (and (not (field (tx-get-index-trunc tx index-id) truncated))
       (> (field tx idx-write-count) 0)
       (let-view ([di (field tx dirty-indexes)])
         (> (dirty-count-get di index-id) 0))
       (let-view ([dip (field tx dirty-idx-puts)])
         (= (dirty-count-get dip index-id) 0))))

;; O(1) zero-alloc check whether `(iid, kbuf[koff..koff+klen))` has an active delete in `tx`.
(define-fn (tx-idx-key-deleted-span? [tx : (Ref TxState)] [iid : u32]
                                     [kbuf : (Ref Bytes)] [koff : u64] [klen : u64]) -> bool
  (with-view ([wm (field tx idx-write-map)] [ws (field tx idx-writes)])
    (let ([pos (log-index-find wm (hash-idx-key-span iid kbuf koff klen)
                 (lambda ([i : u64]) (idx-write-matches-span? ws i iid kbuf koff klen)))])
      (and (>= pos 0)
           (vec-with-ref ws (zext u64 pos)
             (lambda ([e : (Ref IdxWriteEntry)]) (and (field e active) (field e is-delete)))
             #f)))))

(define-fn (tx-idx-put [tx : (Mut TxState)] [index-id : u32] [key : Bytes] [rowid : i64]) -> Unit
  #:effects (Conflict)
  (tx-append-idx-write! tx index-id #f key rowid (bytes-empty)))

(define-fn (tx-idx-put-val [tx : (Mut TxState)] [index-id : u32] [key : Bytes] [rowid : i64] [val : Bytes]) -> Unit
  #:effects (Conflict)
  (tx-append-idx-write! tx index-id #f key rowid val))

(define-fn (tx-idx-delete [tx : (Mut TxState)] [index-id : u32] [key : Bytes]) -> Unit
  #:effects (Conflict)
  (tx-append-idx-write! tx index-id #t key 0 (bytes-empty)))

;; Tag the most recently appended `IdxWriteEntry` with logical CDC metadata for clustered
;; `WITHOUT ROWID` tables (0 overhead when `repl-suppress` is #t or `repl-op == 0`).
(define-fn (tx-idx-tag-last-write! [tx : (Mut TxState)]
                                   [table-id : u32]
                                   [repl-op : u8]
                                   [old-pk : (Ref Bytes)]) -> Unit
  (let ([n (field tx idx-write-count)])
    (when (and (> n 0) (not (field tx repl-suppress)) (!= repl-op 0))
      (let* ([target (- n 1)]
             [updated : bool
               (let-view #:mut ([irt (field tx idx-repl-tags)])
                 (let ([tn (vec-len irt)])
                   (if (> tn 0)
                       (vec-with-mut irt (- tn 1)
                         (lambda ([tag : (Mut IdxReplTag)])
                           (if (= (field tag idx-write-pos) target)
                               (begin
                                 (set-field! tag repl-op repl-op)
                                 (when (> (bytes-len old-pk) 0)
                                   (set-field! tag old-pk (bytes-clone old-pk)))
                                 #t)
                               #f))
                         #f)
                       #f)))])
        (unless updated
          (let ([rseq  (field tx repl-seq)]
                [rskey (tx-repl-get-skey tx table-id)])
            (set-field! tx repl-seq (+ rseq 1))
            (let-view #:mut ([irt (field tx idx-repl-tags)])
              (vec-push! irt (IdxReplTag target table-id repl-op rseq rskey (bytes-clone old-pk))))))))))

(define-fn (tx-idx-find-repl-tag-by-pos [tags : (Ref (Vec IdxReplTag))] [pos : u64]) -> i64
  (let ([n (vec-len tags)])
    (loop ([lo : u64 0] [hi : u64 n]) #:invariant (and (<= lo hi) (<= hi n))
      (if (< lo hi)
          (let* ([mid (+ lo (shr (- hi lo) 1))]
                 [mp  (vec-with-ref tags mid (lambda ([t : (Ref IdxReplTag)]) (field t idx-write-pos)) 0)])
            (cond
              [(= mp pos) (zext i64 mid)]
              [(< mp pos) (recur (+ mid 1) hi)]
              [else       (recur lo mid)]))
          -1))))

;; Merge a `WITHOUT ROWID` PK-changing UPDATE's `DELETE(old-pk) + PUT(new-pk)` pair into a
;; single logical `UPDATE(old_pk, after)` CDC event (matching the rowid CDC contract), while
;; preserving same-tx collapse invariants (`INSERT -> MOVE => INSERT`, `MOVE1 -> MOVE2 =>
;; UPDATE(orig_pk)`, and falling back to `DELETE(old_pk) + PUT(new_pk)` when `new-pk` already
;; had a prior write in the same tx such as `OR REPLACE`).
(define-fn (tx-idx-tag-pk-move! [tx : (Mut TxState)]
                                [table-id : u32]
                                [old-pk : (Ref Bytes)]) -> Unit
  (let ([n (field tx idx-write-count)])
    (when (and (>= n 2) (not (field tx repl-suppress)))
      (let* ([put-pos (- n 1)]
             [del-pos (- n 2)]
             [tn      (let-view ([irt (field tx idx-repl-tags)]) (vec-len irt))])
        (when (>= tn 2)
          (let* ([del-ti  (- tn 2)]
                 [put-ti  (- tn 1)]
                 [del-ok  (let-view ([irt (field tx idx-repl-tags)])
                            (vec-with-ref irt del-ti
                              (lambda ([t : (Ref IdxReplTag)])
                                (and (= (field t idx-write-pos) del-pos)
                                     (= (field t repl-op) (REPL_OP_DELETE))))
                              #f))]
                 [put-ok  (let-view ([irt (field tx idx-repl-tags)])
                            (vec-with-ref irt put-ti
                              (lambda ([t : (Ref IdxReplTag)])
                                (= (field t idx-write-pos) put-pos))
                              #f))])
            (when (and del-ok put-ok)
              (let ([put-prev (let-view ([iws (field tx idx-writes)])
                                (vec-with-ref iws put-pos
                                  (lambda ([e : (Ref IdxWriteEntry)]) (field e prev-idx))
                                  -1))])
                (if (>= put-prev 0)
                    ;; `new-pk` already had a write in this tx (e.g. OR REPLACE): keep DELETE(old-pk) + PUT(new-pk)
                    (let-view #:mut ([irt (field tx idx-repl-tags)])
                      (vec-with-mut irt del-ti
                        (lambda ([t : (Mut IdxReplTag)])
                          (when (> (bytes-len old-pk) 0)
                            (set-field! t old-pk (bytes-clone old-pk)))
                          (void))
                        (void)))
                    ;; Merge into a single event on `put-ti` and suppress `del-ti`.
                    (let* ([tm      (tx-get-table-trunc tx table-id)]
                           [min-i   (if (field tm truncated) (field tm idx-mark) 0)]
                           [del-seq (let-view ([irt (field tx idx-repl-tags)])
                                      (vec-with-ref irt del-ti
                                        (lambda ([t : (Ref IdxReplTag)]) (field t repl-seq))
                                        0))]
                           [drop-s  (let-view ([rds (field tx repl-ddls)])
                                      (repl-last-drop-seq-before rds table-id del-seq))]
                           [del-prev (let-view ([iws (field tx idx-writes)])
                                       (vec-with-ref iws del-pos
                                         (lambda ([e : (Ref IdxWriteEntry)]) (field e prev-idx))
                                         -1))])
                      (var ([orig-op : u8 (trunc u8 0)])
                        (var ([orig-pk : Bytes (bytes-empty)])
                          (var ([steps : u64 0])
                            (loop ([p : i64 del-prev])
                              (when (and (>= p 0) (< steps 4096))
                                (let ([up (zext u64 p)])
                                  (when (>= up min-i)
                                    (let ([next-p (let-view ([iws (field tx idx-writes)])
                                                    (vec-with-ref iws up
                                                      (lambda ([e : (Ref IdxWriteEntry)]) (field e prev-idx))
                                                      -1))]
                                          [ti     (let-view ([irt (field tx idx-repl-tags)])
                                                    (tx-idx-find-repl-tag-by-pos irt up))])
                                      (when (>= ti 0)
                                        (let* ([uti  (zext u64 ti)]
                                               [pseq (let-view ([irt (field tx idx-repl-tags)])
                                                       (vec-with-ref irt uti
                                                         (lambda ([t : (Ref IdxReplTag)]) (zext i64 (field t repl-seq)))
                                                         -1))]
                                               [pop  (let-view ([irt (field tx idx-repl-tags)])
                                                       (vec-with-ref irt uti
                                                         (lambda ([t : (Ref IdxReplTag)]) (field t repl-op))
                                                         (trunc u8 0)))])
                                          (when (and (> pseq drop-s) (> pop (trunc u8 0)))
                                            (set! orig-op pop)
                                            (let ([ppk (let-view ([irt (field tx idx-repl-tags)])
                                                         (vec-with-ref irt uti
                                                           (lambda ([t : (Ref IdxReplTag)])
                                                             (let-view ([pk (field t old-pk)]) (bytes-clone pk)))
                                                           (bytes-empty)))])
                                              (when (> (bytes-len ppk) 0)
                                                (set! orig-pk ppk)))
                                            (set! steps (+ steps 1))
                                            (recur next-p))))))))))
                          ;; Suppress `del-ti`
                          (let-view #:mut ([irt (field tx idx-repl-tags)])
                            (vec-with-mut irt del-ti
                              (lambda ([t : (Mut IdxReplTag)])
                                (set-field! t repl-op (trunc u8 0))
                                (void))
                              (void)))
                          ;; Update `put-ti`: INSERT if row originated as INSERT in this tx, else UPDATE(orig_pk or old_pk)
                          (let ([eff-op (if (= orig-op (REPL_OP_INSERT))
                                            (REPL_OP_INSERT)
                                            (REPL_OP_UPDATE))]
                                [eff-pk (if (= orig-op (REPL_OP_INSERT))
                                            (bytes-empty)
                                            (if (> (bytes-len orig-pk) 0)
                                                orig-pk
                                                (bytes-clone old-pk)))])
                            (let-view #:mut ([irt (field tx idx-repl-tags)])
                              (vec-with-mut irt put-ti
                                (lambda ([t : (Mut IdxReplTag)])
                                  (set-field! t repl-op eff-op)
                                  (set-field! t old-pk (bytes-clone eff-pk))
                                  (void))
                                (void))))))))))))))))

(define-fn (tx-idx-put-val-repl! [tx : (Mut TxState)]
                                 [table-id : u32]
                                 [index-id : u32]
                                 [key : Bytes]
                                 [val : Bytes]
                                 [repl-op : u8]
                                 [old-pk : (Ref Bytes)]) -> Unit
  #:effects (Conflict)
  (tx-append-idx-write! tx index-id #f key 0 val)
  (tx-idx-tag-last-write! tx table-id repl-op old-pk))

(define-fn (tx-idx-delete-repl! [tx : (Mut TxState)]
                                [table-id : u32]
                                [index-id : u32]
                                [key : Bytes]
                                [old-pk : (Ref Bytes)]) -> Unit
  #:effects (Conflict)
  (tx-append-idx-write! tx index-id #t key 0 (bytes-empty))
  (tx-idx-tag-last-write! tx table-id (REPL_OP_DELETE) old-pk))

;; Private write-set lookup for an index / clustered PK key, respecting transactional truncation.
(define-fn (tx-lookup-idx-write [tx : (Ref TxState)] [index-id : u32] [key : (Ref Bytes)]) -> WriteLookup
  (let ([tm (tx-get-index-trunc tx index-id)])
    (if (= (field tx idx-write-count) 0)
        (if (field tm truncated) (WriteHitDeleted) (WriteMiss))
        (let ([idx (with-view ([wm (field tx idx-write-map)] [ws (field tx idx-writes)])
                     (log-index-find wm (hash-idx-key index-id key)
                       (lambda ([i : u64]) (idx-write-matches? ws i index-id key))))])
          (if (< idx 0)
              (if (field tm truncated) (WriteHitDeleted) (WriteMiss))
              (let ([uidx (zext u64 idx)])
                (if (and (field tm truncated) (< uidx (field tm idx-mark)))
                    (WriteHitDeleted)
                    (let-view ([ws (field tx idx-writes)])
                      (vec-with-ref ws uidx
                        (lambda ([e : (Ref IdxWriteEntry)])
                          (if (not (field e active))
                              (if (field tm truncated) (WriteHitDeleted) (WriteMiss))
                              (if (field e is-delete)
                                  (WriteHitDeleted)
                                  (WriteHitPos uidx))))
                        (if (field tm truncated) (WriteHitDeleted) (WriteMiss)))))))))))

;; O(1) transactional table truncation (`DELETE FROM t;` with no WHERE):
;;   - Records full-table SSI read-range `[INT64_MIN, INT64_MAX]` on `table-id`
;;     AND full-range SSI read-ranges on all active secondary indexes of `table-id`.
;;   - Records `(TruncEntry table-id ep cur-data-mark cur-idx-mark)` so any prior
;;     uncommitted writes on `table-id` (and its indexes) are shadowed cleanly without
;;     breaking `SAVEPOINT` / `tx-rollback-to-with-trunc!`.
;;   - Evicts stale cached overlays for `table-id` and its indexes.
(define-fn (tx-truncate-table! [tx : (Mut TxState)] [table-id : u32]) -> Unit
  #:effects (Conflict TableNotFound)
  (when (field tx read-only)
    (perform Conflict))
  (unless (let-view ([sn (field tx snapshot)])
            (db-root-table-active? sn table-id))
    (perform TableNotFound))
  (let ([ep      (let-view ([sn (field tx snapshot)])
                   (db-root-table-epoch sn table-id))]
        [idx-ids (vec-new #:types (u32))])
    (with-view ([ic tx -> (field snapshot) shared-deref (field indexes)])
      (index-chunk-collect-for-table! ic table-id idx-ids))
    ;; Record SSI read-ranges so concurrent writes to `table-id` or its indexes conflict!
    (tx-record-read-range! tx table-id -9223372036854775808 9223372036854775807)
    (let ([ni (vec-len idx-ids)])
      (when (> ni 0)
        (loop ([i : u64 0]) #:invariant (<= i ni)
          (when (< i ni)
            (tx-record-idx-read-all! tx (vec-u32-get idx-ids i))
            (recur (+ i 1))))))
    ;; Record truncation marks and evict cached overlays
    (let ([dmark (let-view ([ws  (field tx writes)])     (vec-len ws))]
          [imark (let-view ([iws (field tx idx-writes)]) (vec-len iws))]
          [rseq  (field tx repl-seq)]
          [rskey (tx-repl-get-skey tx table-id)])
      (set-field! tx repl-seq (+ rseq 1))
      (let-view #:mut ([tt (field tx truncated-tables)])
        (vec-push! tt (TruncEntry table-id ep dmark imark rseq rskey)))
      (set-field! tx trunc-count (+ (field tx trunc-count) 1))
      (let-view #:mut ([tm (field tx truncated-table-map)])
        (let ([_ins (hashmap-insert! tm table-id (TruncMarks #t dmark imark)
                      (lambda ([k : (Ref u32)]) (hash-u32 k))
                      (lambda ([a : (Ref u32)] [b : (Ref u32)]) (eq-u32 a b)))])
          (void)))
      (let-view #:mut ([ov (field tx table-overlays)])
        (table-overlay-remove! ov table-id))
      (let ([ni (vec-len idx-ids)])
        (loop ([i : u64 0]) #:invariant (<= i ni)
          (when (< i ni)
            (let ([iid (vec-u32-get idx-ids i)])
              (let-view #:mut ([iov (field tx idx-overlays)])
                (idx-overlay-remove! iov iid)))
            (recur (+ i 1))))))))

;; ============================================================================
;; In-place MSD radix partitioning + bulk-load tree builders
;; ============================================================================

;; Partition large runs by the most significant *varying* bits. Both the signed
;; rowid (sign bit flipped) and an index key's big-endian head preserve order.
;; Equal heads still need a full comparison, including the length of short keys.
;; Each level consumes at least eight bits (or the last partial digit), so the
;; stack is bounded even with adversarial keys. The leaf sort handles small runs
;; and arbitrarily long common prefixes in O(n log n) worst-case time.
(define-fn (radix-shift [diff : u64]) -> u64
  #:inline always
  #:ensures (< result 64)
  (let ([lz (clz diff)]) (if (< lz 56) (- 56 lz) 0)))

(define-fn (radix-digit [key : u64] [shift : u64]) -> u64
  #:inline always
  #:requires (< shift 64)
  #:ensures (< result 256)
  (bitand (shr key shift) 255))

(define-fn (packed-radix! #:forall (T)
                          [v : (Mut (Vec T))] [lo : u64] [hi : u64]
                          [head : (Fn ([item : (Ref T)]) -> u64)]
                          [finish : (Fn ([s : (Mut (Slice T n))] [n : u64]) -> Unit)]) -> Unit
  (when (and (< lo hi) (<= hi (vec-len v)) (> (- hi lo) 1))
    (let* ([first (vec-with-ref v lo head 0)]
           [diff (if (< (- hi lo) 256)
                     0
                     (loop ([i : u64 lo] [d : u64 0]) #:invariant (<= i hi)
                       (if (< i hi)
                           (recur (+! i 1) (bitor d (bitxor first (vec-with-ref v i head 0))))
                           d)))])
      (if (= diff 0)
          (vec-with-mut-slice #:types (T Unit) v
            (lambda ([s : (Mut (Slice T n))] [n : u64])
              (when (<= hi n)
                (let ([len (- hi lo)])
                  (let-view #:mut ([run (sub-slice s lo len)])
                    (finish run len))))))
          (let* ([shift (radix-shift diff)]
                 [ends : (Array u64 256) (array-repeat 0 256)]
                 [next : (Array u64 256) (array-repeat 0 256)])
            (loop ([i : u64 lo]) #:invariant (<= i hi)
              (when (< i hi)
                (let ([b (radix-digit (vec-with-ref v i head 0) shift)])
                  (array-set! ends b (+ (array-ref ends b) 1)))
                (recur (+! i 1))))
            (loop ([b : u64 0] [start : u64 lo]) #:invariant (<= b 256)
              (when (< b 256)
                (let ([end (+ start (array-ref ends b))])
                  (array-set! next b start)
                  (array-set! ends b end)
                  (recur (+! b 1) end))))
            ;; Each exchange fills a previously unfilled slot in bucket d.
            (loop ([b : u64 0]) #:invariant (<= b 256)
              (when (< b 256)
                (let ([i (array-ref next b)])
                  (if (< i (array-ref ends b))
                      (let* ([d (radix-digit (vec-with-ref v i head 0) shift)]
                             [dst (array-ref next d)])
                        (when (!= b d)
                          (let ([_swapped (vec-swap! v i dst)]) (void)))
                        (array-set! next d (+ dst 1))
                        (recur b))
                      (recur (+! b 1))))))
            (loop ([b : u64 0] [start : u64 lo]) #:invariant (<= b 256)
              (when (< b 256)
                (let ([end (array-ref ends b)])
                  (when (> (- end start) 1)
                    (packed-radix! v start end head finish))
                  (recur (+! b 1) end)))))))))

(define-fn (bpacked-best-child [s : (Ref (Slice BPackedItem n))] [n : u64]
                               [left : u64] [end : u64]) -> u64
  #:inline always
  #:requires (and (< left end) (<= end n))
  #:ensures (< result end)
  (let ([right (+! left 1)])
    (if (< right end)
        (let ([lk (with-view ([el s -> (slice-at left)])  (field el key))]
              [rk (with-view ([er s -> (slice-at right)]) (field er key))])
          (if (> rk lk) right left))
        left)))

;; Direct-slice hole-sifting heapsort step with 2-level grandchild prefetching.
(define-fn (bpacked-slice-sift-down! [s : (Mut (Slice BPackedItem n))] [n : u64]
                                     [start : u64] [end : u64]) -> Unit
  #:requires (and (<= start end) (<= end n))
  (let ([half (shr end 1)])
    (when (< start half)
      (let* ([val (slice-ref s start)]
             [vk  (field val key)])
        (loop ([hole : u64 start]) #:invariant (< hole end)
          (if (< hole half)
              (let* ([left  (+! (shl hole 1) 1)]
                     [right (+! left 1)])
                (prefetch s (+ (shl left 1) 1))
                (prefetch s (+ (shl right 1) 1))
                (let* ([child (bpacked-best-child s n left end)]
                       [ck    (with-view ([ec s -> (slice-at child)]) (field ec key))])
                  (if (> ck vk)
                      (begin
                        (slice-set! s hole (slice-ref s child))
                        (recur child))
                      (slice-set! s hole val))))
              (slice-set! s hole val)))))))

(define-fn (bpacked-sort! [v : (Mut (Vec BPackedItem))]) -> Unit
  (unless (vec-with-slice v
            (lambda ([s : (Ref (Slice BPackedItem n))] [n : u64])
              (loop ([i : u64 1]) #:invariant (>= i 1)
                (or (>= i n)
                    (and (<= (field (slice-ref s (- i 1)) key) (field (slice-ref s i) key))
                         (recur (+! i 1)))))))
    (packed-radix! v 0 (vec-len v)
      (lambda ([e : (Ref BPackedItem)]) (bitxor (zext u64 (field e key)) #x8000000000000000))
      (lambda ([s : (Mut (Slice BPackedItem n))] [n : u64])
        (when (> n 1)
          (loop ([i : u64 (shr n 1)]) #:invariant (<= i n)
            (when (> i 0)
              (bpacked-slice-sift-down! s n (- i 1) n)
              (recur (- i 1))))
          (loop ([end : u64 (- n 1)]) #:invariant (< end n)
            (when (> end 0)
              (let ([top (slice-ref s 0)])
                (slice-set! s 0 (slice-ref s end))
                (slice-set! s end top))
              (bpacked-slice-sift-down! s n 0 end)
              (recur (- end 1)))))))))

;; Single-cycle 8-byte `head` fast path + zero-copy `bytes-cmp-sub-sub` tie breaker!
(define-fn (kpacked-item-cmp [arena : (Ref Bytes)]
                             [a : (Ref KPackedItem)]
                             [b : (Ref KPackedItem)]) -> i32
  #:inline always
  (let ([ha (field a head)]
        [hb (field b head)])
    (cond
      [(< ha hb) -1]
      [(> ha hb)  1]
      [else
       (bytes-cmp-sub-sub arena
                          (zext u64 (field a koff))
                          (zext u64 (field a klen))
                          (zext u64 (field b koff))
                          (zext u64 (field b klen)))])))

(define-fn (kpacked-best-child [arena : (Ref Bytes)]
                               [s : (Ref (Slice KPackedItem n))] [n : u64]
                               [left : u64] [end : u64]) -> u64
  #:inline always
  #:requires (and (< left end) (<= end n))
  #:ensures (< result end)
  (let ([right (+! left 1)])
    (if (< right end)
        (if (> (with-view ([er s -> (slice-at right)]
                           [el s -> (slice-at left)])
                 (kpacked-item-cmp arena er el))
               0)
            right
            left)
        left)))

;; Direct-slice hole-sifting heapsort step with 2-level grandchild prefetching.
(define-fn (kpacked-slice-sift-down! [arena : (Ref Bytes)]
                                     [s : (Mut (Slice KPackedItem n))] [n : u64]
                                     [start : u64] [end : u64]) -> Unit
  #:requires (and (<= start end) (<= end n))
  (let ([half (shr end 1)])
    (when (< start half)
      (let ([val (slice-ref s start)])
        (loop ([hole : u64 start]) #:invariant (< hole end)
          (if (< hole half)
              (let* ([left  (+! (shl hole 1) 1)]
                     [right (+! left 1)])
                (prefetch s (+ (shl left 1) 1))
                (prefetch s (+ (shl right 1) 1))
                (let ([child (kpacked-best-child arena s n left end)])
                  (if (> (with-view ([ec s -> (slice-at child)])
                           (kpacked-item-cmp arena ec val))
                         0)
                      (begin
                        (slice-set! s hole (slice-ref s child))
                        (recur child))
                      (slice-set! s hole val))))
              (slice-set! s hole val)))))))

(define-fn (kpacked-sort! [arena : (Ref Bytes)] [v : (Mut (Vec KPackedItem))]) -> Unit
  (unless (vec-with-slice v
            (lambda ([s : (Ref (Slice KPackedItem n))] [n : u64])
              (loop ([i : u64 1]) #:invariant (>= i 1)
                (or (>= i n)
                    (and (<= (with-view ([a s -> (slice-at (- i 1))] [b s -> (slice-at i)])
                               (kpacked-item-cmp arena a b)) 0)
                         (recur (+! i 1)))))))
    (packed-radix! v 0 (vec-len v)
      (lambda ([e : (Ref KPackedItem)]) (field e head))
      (lambda ([s : (Mut (Slice KPackedItem n))] [n : u64])
        (when (> n 1)
          (loop ([i : u64 (shr n 1)]) #:invariant (<= i n)
            (when (> i 0)
              (kpacked-slice-sift-down! arena s n (- i 1) n)
              (recur (- i 1))))
          (loop ([end : u64 (- n 1)]) #:invariant (< end n)
            (when (> end 0)
              (let ([top (slice-ref s 0)])
                (slice-set! s 0 (slice-ref s end))
                (slice-set! s end top))
              (kpacked-slice-sift-down! arena s n 0 end)
              (recur (- end 1)))))))))

(define-fn (kpacked-kv-item-cmp [arena : (Ref Bytes)]
                                [a : (Ref KPackedKvItem)]
                                [b : (Ref KPackedKvItem)]) -> i32
  #:inline always
  (let ([ha (field a head)]
        [hb (field b head)])
    (cond
      [(< ha hb) -1]
      [(> ha hb)  1]
      [else
       (bytes-cmp-sub-sub arena
                          (zext u64 (field a koff))
                          (zext u64 (field a klen))
                          (zext u64 (field b koff))
                          (zext u64 (field b klen)))])))

(define-fn (kpacked-kv-best-child [arena : (Ref Bytes)]
                                  [s : (Ref (Slice KPackedKvItem n))] [n : u64]
                                  [left : u64] [end : u64]) -> u64
  #:inline always
  #:requires (and (< left end) (<= end n))
  #:ensures (< result end)
  (let ([right (+! left 1)])
    (if (< right end)
        (if (> (with-view ([er s -> (slice-at right)]
                           [el s -> (slice-at left)])
                 (kpacked-kv-item-cmp arena er el))
               0)
            right
            left)
        left)))

(define-fn (kpacked-kv-slice-sift-down! [arena : (Ref Bytes)]
                                        [s : (Mut (Slice KPackedKvItem n))] [n : u64]
                                        [start : u64] [end : u64]) -> Unit
  #:requires (and (<= start end) (<= end n))
  (let ([half (shr end 1)])
    (when (< start half)
      (let ([val (slice-ref s start)])
        (loop ([hole : u64 start]) #:invariant (< hole end)
          (if (< hole half)
              (let* ([left  (+! (shl hole 1) 1)]
                     [right (+! left 1)])
                (prefetch s (+ (shl left 1) 1))
                (prefetch s (+ (shl right 1) 1))
                (let ([child (kpacked-kv-best-child arena s n left end)])
                  (if (> (with-view ([ec s -> (slice-at child)])
                           (kpacked-kv-item-cmp arena ec val))
                         0)
                      (begin
                        (slice-set! s hole (slice-ref s child))
                        (recur child))
                      (slice-set! s hole val))))
              (slice-set! s hole val)))))))

(define-fn (kpacked-kv-sort! [arena : (Ref Bytes)] [v : (Mut (Vec KPackedKvItem))]) -> Unit
  (unless (vec-with-slice v
            (lambda ([s : (Ref (Slice KPackedKvItem n))] [n : u64])
              (loop ([i : u64 1]) #:invariant (>= i 1)
                (or (>= i n)
                    (and (<= (with-view ([a s -> (slice-at (- i 1))] [b s -> (slice-at i)])
                               (kpacked-kv-item-cmp arena a b)) 0)
                         (recur (+! i 1)))))))
    (packed-radix! v 0 (vec-len v)
      (lambda ([e : (Ref KPackedKvItem)]) (field e head))
      (lambda ([s : (Mut (Slice KPackedKvItem n))] [n : u64])
        (when (> n 1)
          (loop ([i : u64 (shr n 1)]) #:invariant (<= i n)
            (when (> i 0)
              (kpacked-kv-slice-sift-down! arena s n (- i 1) n)
              (recur (- i 1))))
          (loop ([end : u64 (- n 1)]) #:invariant (< end n)
            (when (> end 0)
              (let ([top (slice-ref s 0)])
                (slice-set! s 0 (slice-ref s end))
                (slice-set! s end top))
              (kpacked-kv-slice-sift-down! arena s n 0 end)
              (recur (- end 1)))))))))

;; CREATE INDEX scans each live row once and the encoded key ends in its rowid.
;; There are no overwrites to merge or undo individually. Keep one key arena
;; and one packed item per row, without an index write log or a hash table.
(define-struct IndexBuild #:layout c
  [arena : Bytes]
  [items : (Vec KPackedItem)])

(define-fn (index-build-new [estimate : u64]) -> IndexBuild
  (let ([cap (if (< estimate 1048576) estimate 1048576)])
    (IndexBuild (bytes-with-cap (* cap 24)) (vec-with-cap #:types (KPackedItem) cap))))

(define-fn (index-build-add! [build : (Mut IndexBuild)]
                             [key : (Ref (Slice u8 n))] [n : u64] [rowid : i64]) -> bool
  (with-view #:mut ([arena (field build arena)] [items (field build items)])
    (let ([off (bytes-len arena)])
      (if (or (= n 0) (> n #xFFFFFFFF) (> off (- #xFFFFFFFF n)))
          #f
          (begin
            (bytes-append-slice! arena key n)
            (vec-push! items (KPackedItem (bytes-window-u64 arena off)
                                         (trunc u32 off) (trunc u32 n) rowid))
            #t)))))

;; Staged DDL requires an unchanged snapshot at commit. The next commit
;; therefore assigns exactly snap-ver + 1. A previous truncate would clear
;; this new root at commit, so that case uses ordinary logged index writes.
(define-fn (tx-stage-built-index-flags! [eng : (Ref DbEngine)] [tx : (Mut TxState)]
                                        [table-id : u32] [flags : u8] [name : (Ref Bytes)] [sql : (Ref Bytes)]
                                        [build : (Mut IndexBuild)]) -> i32
  (if (or (field tx read-only) (field (tx-get-table-trunc tx table-id) truncated)
          (let-view ([sn (field tx snapshot)])
            (or (not (db-root-table-active? sn table-id)) (>= (db-root-find-index sn name) 0))))
      -1
      (let ([tree (with-view #:mut ([arena (field build arena)] [items (field build items)])
                    (kpacked-sort! arena items)
                    (kbtree-from-sorted-packed arena items (+ (field tx snap-ver) 1)))])
        (tx-stage-index-root-flags! eng tx table-id flags name sql tree))))

(define-fn (tx-stage-built-index! [eng : (Ref DbEngine)] [tx : (Mut TxState)]
                                  [table-id : u32] [name : (Ref Bytes)] [sql : (Ref Bytes)]
                                  [build : (Mut IndexBuild)]) -> i32
  (tx-stage-built-index-flags! eng tx table-id (trunc u8 0) name sql build))

;; Collect active non-delete primary writes for `table-id` at index >= `min-idx`,
;; sort in-place, and bottom-up bulk-load a balanced `BNode` with ZERO per-row mallocs!
(define-fn (build-bulk-table-tree [ws : (Ref (Vec WriteEntry))]
                                  [table-id : u32]
                                  [min-idx : u64]
                                  [ver : u64]) -> (Shared BNode)
  (vec-with-slice ws
    (lambda ([s : (Ref (Slice WriteEntry wlen))] [wlen : u64])
      (if (>= min-idx wlen)
          (btree-empty-with-ver ver)
          (let ([cnt (loop ([i : u64 min-idx] [c : u64 0]) #:invariant (and (>= i min-idx) (<= i wlen))
                       (if (< i wlen)
                           (let ([hit (with-view ([e s -> (slice-at i)])
                                        (and (field e active)
                                             (not (field e is-delete))
                                             (= (field e table-id) table-id)))])
                             (recur (+ i 1) (if hit (+ c 1) c)))
                           c))]
                [tot (loop ([i : u64 min-idx] [b : u64 0]) #:invariant (and (>= i min-idx) (<= i wlen))
                       (if (< i wlen)
                           (let ([add (with-view ([e s -> (slice-at i)])
                                        (if (and (field e active)
                                                 (not (field e is-delete))
                                                 (= (field e table-id) table-id))
                                            (let-view ([v (field e val)]) (bytes-len v))
                                            0))])
                             (recur (+ i 1) (+ b add)))
                           b))])
            (if (= cnt 0)
                (btree-empty-with-ver ver)
                (let ([arena (bytes-with-cap tot)]
                      [items (vec-with-cap #:types (BPackedItem) cnt)])
                  (loop ([i : u64 min-idx]) #:invariant (and (>= i min-idx) (<= i wlen))
                    (when (< i wlen)
                      (with-view ([e s -> (slice-at i)])
                        (when (and (field e active)
                                   (not (field e is-delete))
                                   (= (field e table-id) table-id))
                          (let-view ([v (field e val)])
                            (let ([voff (bytes-len arena)]
                                  [vlen (bytes-len v)])
                              (when (> vlen 0)
                                (bytes-append! arena v))
                              (vec-push! items (BPackedItem (field e key)
                                                            (trunc u32 voff)
                                                            (trunc u32 vlen)))))))
                      (recur (+ i 1))))
                  (bpacked-sort! items)
                  (btree-from-sorted-packed arena items ver))))))))

;; Collect active non-delete secondary index writes for `index-id` at index >= `min-idx`,
;; sort in-place using 8-byte `head` fast path, and bottom-up bulk-load a balanced `KBNode`!
(define-fn (build-bulk-idx-tree [iws : (Ref (Vec IdxWriteEntry))]
                                [index-id : u32]
                                [min-idx : u64]
                                [ver : u64]) -> (Shared KBNode)
  (vec-with-slice iws
    (lambda ([s : (Ref (Slice IdxWriteEntry iwlen))] [iwlen : u64])
      (if (>= min-idx iwlen)
          (kbtree-empty-with-ver ver)
          (let ([cnt (loop ([i : u64 min-idx] [c : u64 0]) #:invariant (and (>= i min-idx) (<= i iwlen))
                       (if (< i iwlen)
                           (let ([hit (with-view ([e s -> (slice-at i)])
                                        (and (field e active)
                                             (not (field e is-delete))
                                             (= (field e index-id) index-id)))])
                             (recur (+ i 1) (if hit (+ c 1) c)))
                           c))]
                [has-val (loop ([i : u64 min-idx] [hv : bool #f]) #:invariant (and (>= i min-idx) (<= i iwlen))
                           (if (< i iwlen)
                               (let ([hit (with-view ([e s -> (slice-at i)])
                                            (and (field e active)
                                                 (not (field e is-delete))
                                                 (= (field e index-id) index-id)
                                                 (let-view ([v (field e val)]) (> (bytes-len v) 0))))])
                                 (recur (+ i 1) (or hv hit)))
                               hv))]
                [tot (loop ([i : u64 min-idx] [b : u64 0]) #:invariant (and (>= i min-idx) (<= i iwlen))
                       (if (< i iwlen)
                           (let ([add (with-view ([e s -> (slice-at i)])
                                        (if (and (field e active)
                                                 (not (field e is-delete))
                                                 (= (field e index-id) index-id))
                                            (let-view ([k (field e key)]) (bytes-len k))
                                            0))])
                             (recur (+ i 1) (+ b add)))
                           b))])
            (cond
              [(= cnt 0)
               (kbtree-empty-with-ver ver)]
              [has-val
               (let ([vtot (loop ([i : u64 min-idx] [b : u64 0]) #:invariant (and (>= i min-idx) (<= i iwlen))
                             (if (< i iwlen)
                                 (let ([add (with-view ([e s -> (slice-at i)])
                                              (if (and (field e active)
                                                       (not (field e is-delete))
                                                       (= (field e index-id) index-id))
                                                  (let-view ([v (field e val)]) (bytes-len v))
                                                  0))])
                                   (recur (+ i 1) (+ b add)))
                                 b))])
                 (if (and (< tot #xFFFFFFF0) (< vtot #xFFFFFFF0))
                     (let ([karena (bytes-with-cap tot)]
                           [varena (bytes-with-cap vtot)]
                           [items  (vec-with-cap #:types (KPackedKvItem) cnt)])
                       (loop ([i : u64 min-idx]) #:invariant (and (>= i min-idx) (<= i iwlen))
                         (when (< i iwlen)
                           (with-view ([e s -> (slice-at i)])
                             (when (and (field e active)
                                        (not (field e is-delete))
                                        (= (field e index-id) index-id))
                               (with-view ([k (field e key)]
                                           [v (field e val)])
                                 (let ([koff (bytes-len karena)]
                                       [klen (bytes-len k)]
                                       [voff (bytes-len varena)]
                                       [vlen (bytes-len v)]
                                       [hd   (bytes-window-u64 k 0)])
                                   (when (> klen 0) (bytes-append! karena k))
                                   (when (> vlen 0) (bytes-append! varena v))
                                   (vec-push! items (KPackedKvItem hd
                                                                   (trunc u32 koff) (trunc u32 klen)
                                                                   (trunc u32 voff) (trunc u32 vlen)
                                                                   (field e rowid)))))))
                           (recur (+ i 1))))
                       (kpacked-kv-sort! karena items)
                       (kbtree-from-sorted-packed-kv karena varena items ver))
                     (let ([acc (KTreeAcc (kbtree-empty-with-ver ver))])
                       (loop ([i : u64 min-idx]) #:invariant (and (>= i min-idx) (<= i iwlen))
                         (when (< i iwlen)
                           (with-view ([e s -> (slice-at i)])
                             (when (and (field e active)
                                        (not (field e is-delete))
                                        (= (field e index-id) index-id))
                               (let ([nt (with-view ([cur-tr (field acc tree)]
                                                     [k e -> (field key)]
                                                     [v e -> (field val)])
                                           (kbtree-put-ref cur-tr k (field e rowid) v ver))])
                                 (set-field! acc tree nt))))
                           (recur (+ i 1))))
                       (let-view ([tr (field acc tree)]) (shared-clone tr)))))]
              [else
               (let ([arena (bytes-with-cap tot)]
                     [items (vec-with-cap #:types (KPackedItem) cnt)])
                 (loop ([i : u64 min-idx]) #:invariant (and (>= i min-idx) (<= i iwlen))
                   (when (< i iwlen)
                     (with-view ([e s -> (slice-at i)])
                       (when (and (field e active)
                                  (not (field e is-delete))
                                  (= (field e index-id) index-id))
                         (let-view ([k (field e key)])
                           (let ([koff (bytes-len arena)]
                                 [klen (bytes-len k)]
                                 [hd   (bytes-window-u64 k 0)])
                             (when (> klen 0)
                               (bytes-append! arena k))
                             (vec-push! items (KPackedItem hd
                                                           (trunc u32 koff)
                                                           (trunc u32 klen)
                                                           (field e rowid)))))))
                     (recur (+ i 1))))
                 (kpacked-sort! arena items)
                 (kbtree-from-sorted-packed arena items ver))]))))))

;; ============================================================================
;; Incremental Per-Table & Per-Index CoW Overlays (With Truncate & Bulk-Load!)
;; ============================================================================

;; Non-effectful helper: apply table writes in `[start-idx .. wlen)` onto `acc.tree`
;; (specializes ONCE across the entire program instead of once per `TableNotFound` handler!).
(define-fn (overlay-apply-table-writes! [ws : (Ref (Vec WriteEntry))]
                                        [cv : (Ref (Vec (Shared CowPager)))]
                                        [table-id : u32]
                                        [start-idx : u64]
                                        [acc : (Mut TreeAcc)]) -> Unit
  (vec-with-slice #:types (WriteEntry Unit) ws
    (lambda ([s : (Ref (Slice WriteEntry n))] [n : u64])
      (when (< start-idx n)
        (if (not (cow-vec-is-cow? cv))
            (loop ([i : u64 start-idx]) #:invariant (<= i n)
              (when (< i n)
                (with-view ([e s -> (slice-at i)])
                  (when (and (field e active) (= (field e table-id) table-id))
                    (let ([nt (with-view ([cur-tr (field acc tree)]
                                          [v      e -> (field val)])
                                (if (field e is-delete)
                                    (btree-delete cur-tr (field e key) 0)
                                    (btree-put cur-tr (field e key) (bytes-clone v) 0)))])
                      (set-field! acc tree nt))))
                (recur (+ i 1))))
            (loop ([i : u64 start-idx]) #:invariant (<= i n)
              (when (< i n)
                (with-view ([e s -> (slice-at i)])
                  (when (and (field e active) (= (field e table-id) table-id))
                    (let ([nt (with-view ([cur-tr (field acc tree)]
                                          [v      e -> (field val)])
                                (handle
                                  (if (field e is-delete)
                                      (btree-delete-paged cur-tr (field e key) 0)
                                      (btree-put-paged cur-tr (field e key) (bytes-clone v) 0))
                                  [(LoadBNode pid txid) (cow-vec-load-bnode cv pid txid)]
                                  [(RetireBPage _p)     (void)]))])
                      (set-field! acc tree nt))))
                (recur (+ i 1)))))))))

;; Non-effectful helper: apply index writes in `[start-idx .. iwlen)` onto `acc.tree`.
(define-fn (overlay-apply-idx-writes! [iws : (Ref (Vec IdxWriteEntry))]
                                      [cv : (Ref (Vec (Shared CowPager)))]
                                      [index-id : u32]
                                      [start-idx : u64]
                                      [acc : (Mut KTreeAcc)]) -> Unit
  (vec-with-slice #:types (IdxWriteEntry Unit) iws
    (lambda ([s : (Ref (Slice IdxWriteEntry n))] [n : u64])
      (when (< start-idx n)
        (if (not (cow-vec-is-cow? cv))
            (loop ([i : u64 start-idx]) #:invariant (<= i n)
              (when (< i n)
                (with-view ([e s -> (slice-at i)])
                  (when (and (field e active) (= (field e index-id) index-id))
                    (let ([nt (with-view ([cur-tr (field acc tree)]
                                          [k      e -> (field key)]
                                          [v      e -> (field val)])
                                (if (field e is-delete)
                                    (kbtree-delete cur-tr k 0)
                                    (kbtree-put-ref cur-tr k (field e rowid) v 0)))])
                      (set-field! acc tree nt))))
                (recur (+ i 1))))
            (loop ([i : u64 start-idx]) #:invariant (<= i n)
              (when (< i n)
                (with-view ([e s -> (slice-at i)])
                  (when (and (field e active) (= (field e index-id) index-id))
                    (let ([nt (with-view ([cur-tr (field acc tree)]
                                          [k      e -> (field key)]
                                          [v      e -> (field val)])
                                (handle
                                  (if (field e is-delete)
                                      (kbtree-delete-paged cur-tr k 0)
                                      (kbtree-put-ref-paged cur-tr k (field e rowid) v 0))
                                  [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)]
                                  [(RetireKBPage _p)     (void)]))])
                      (set-field! acc tree nt))))
                (recur (+ i 1)))))))))

;; Shared HashMap helpers for `TableOverlay` / `IdxOverlay` (avoid duplicate `vec-with-ref` specializations!).
(define-fn (table-ov-insert! [ovs : (Mut (HashMap u32 TableOverlay))]
                             [tid : u32]
                             [ov : TableOverlay]) -> Unit
  (let ([_ins (hashmap-insert! ovs tid ov
                (lambda ([k : (Ref u32)]) (hash-u32 k))
                (lambda ([a : (Ref u32)] [b : (Ref u32)]) (eq-u32 a b)))])
    (void)))

(define-fn (table-ov-tree [ovs : (Ref (HashMap u32 TableOverlay))]
                          [tid : u32]) -> (Shared BNode)
  (hashmap-with-ref ovs tid
    (lambda ([k : (Ref u32)]) (hash-u32 k))
    (lambda ([a : (Ref u32)] [b : (Ref u32)]) (eq-u32 a b))
    (lambda ([ov : (Ref TableOverlay)])
      (let-view ([tr (field ov tree)]) (shared-clone tr)))
    (btree-empty)))

(define-fn (idx-ov-insert! [ovs : (Mut (HashMap u32 IdxOverlay))]
                           [iid : u32]
                           [ov : IdxOverlay]) -> Unit
  (let ([_ins (hashmap-insert! ovs iid ov
                (lambda ([k : (Ref u32)]) (hash-u32 k))
                (lambda ([a : (Ref u32)] [b : (Ref u32)]) (eq-u32 a b)))])
    (void)))

(define-fn (idx-ov-tree [ovs : (Ref (HashMap u32 IdxOverlay))]
                        [iid : u32]) -> (Shared KBNode)
  (hashmap-with-ref ovs iid
    (lambda ([k : (Ref u32)]) (hash-u32 k))
    (lambda ([a : (Ref u32)] [b : (Ref u32)]) (eq-u32 a b))
    (lambda ([ov : (Ref IdxOverlay)])
      (let-view ([tr (field ov tree)]) (shared-clone tr)))
    (kbtree-empty)))

;; Obtain an up-to-date CoW B+Tree overlay for dirty/truncated `table-id`, incrementally
;; applying only writes in `[applied-up-to .. vec-len(writes))` (bulk-loading empty bases!).
(define-fn (tx-get-table-overlay! [tx : (Mut TxState)] [table-id : u32]) -> (Shared BNode)
  #:effects (TableNotFound)
  (let ([wlen   (let-view ([ws (field tx writes)]) (vec-len ws))]
        [has-ov (let-view ([ovs (field tx table-overlays)])
                  (hashmap-contains? ovs table-id
                    (lambda ([k : (Ref u32)]) (hash-u32 k))
                    (lambda ([a : (Ref u32)] [b : (Ref u32)]) (eq-u32 a b))))])
    (unless has-ov
      (let ([tm (tx-get-table-trunc tx table-id)])
        (if (field tm truncated)
            (begin
              (unless (let-view ([sn (field tx snapshot)])
                        (db-root-table-active? sn table-id))
                (perform TableNotFound))
              (let-view #:mut ([ovs (field tx table-overlays)])
                (table-ov-insert! ovs table-id (TableOverlay (field tm data-mark) (btree-empty) 0 #f #f 0 0))))
            (let ([base (let-view ([sn (field tx snapshot)])
                          (db-root-clone-table-tree sn table-id))])
              (let-view #:mut ([ovs (field tx table-overlays)])
                (table-ov-insert! ovs table-id (TableOverlay 0 base 0 #f #f 0 0)))))))
    (let* ([z0 : u64 0]
           [start-idx : u64
            (let-view ([ovs (field tx table-overlays)])
              (hashmap-with-ref ovs table-id
                (lambda ([k : (Ref u32)]) (hash-u32 k))
                (lambda ([a : (Ref u32)] [b : (Ref u32)]) (eq-u32 a b))
                (lambda ([ov : (Ref TableOverlay)]) (field ov applied-up-to))
                z0))])
      (if (>= start-idx wlen)
          (let-view ([ovs (field tx table-overlays)])
            (table-ov-tree ovs table-id))
          (let ([acc (TreeAcc (let-view ([ovs (field tx table-overlays)])
                                (table-ov-tree ovs table-id)))])
            (if (and (>= (- wlen start-idx) 16)
                     (let-view ([tr (field acc tree)]) (btree-is-empty? tr)))
                (let ([built (let-view ([ws (field tx writes)])
                               (build-bulk-table-tree ws table-id start-idx 0))])
                  (set-field! acc tree built))
                (with-view ([ws (field tx writes)]
                            [cv (field tx cow-pager)])
                  (overlay-apply-table-writes! ws cv table-id start-idx acc)))
            (let ([final-tr (let-view ([tr (field acc tree)]) (shared-clone tr))]
                  [dcnt     (let-view ([dt (field tx dirty-tables)]) (dirty-count-get dt table-id))])
              (let-view #:mut ([ovs (field tx table-overlays)])
                (let ([_upd (hashmap-with-mut ovs table-id
                              (lambda ([k : (Ref u32)]) (hash-u32 k))
                              (lambda ([a : (Ref u32)] [b : (Ref u32)]) (eq-u32 a b))
                              (lambda ([ov : (Mut TableOverlay)])
                                (set-field! ov applied-up-to wlen)
                                (set-field! ov dirty-at dcnt)
                                (set-field! ov tree (shared-clone final-tr))
                                #t)
                              #f)])
                  (void)))
              final-tr))))))

;; Obtain an up-to-date CoW KBTree overlay for dirty/truncated `index-id`, incrementally
;; applying only index writes in `[applied-up-to .. vec-len(idx-writes))` (bulk-loading empty bases!).
(define-fn (tx-get-idx-overlay! [tx : (Mut TxState)] [index-id : u32]) -> (Shared KBNode)
  #:effects (TableNotFound)
  (let ([iwlen  (let-view ([iws (field tx idx-writes)]) (vec-len iws))]
        [has-ov (let-view ([ovs (field tx idx-overlays)])
                  (hashmap-contains? ovs index-id
                    (lambda ([k : (Ref u32)]) (hash-u32 k))
                    (lambda ([a : (Ref u32)] [b : (Ref u32)]) (eq-u32 a b))))])
    (unless has-ov
      (let ([tm (tx-get-index-trunc tx index-id)])
        (if (field tm truncated)
            (begin
              (unless (let-view ([sn (field tx snapshot)])
                        (db-root-index-active? sn index-id))
                (perform TableNotFound))
              (let-view #:mut ([ovs (field tx idx-overlays)])
                (idx-ov-insert! ovs index-id (IdxOverlay (field tm idx-mark) (kbtree-empty) 0))))
            (let ([base (let-view ([sn (field tx snapshot)])
                          (db-root-clone-index-tree sn index-id))])
              (let-view #:mut ([ovs (field tx idx-overlays)])
                (idx-ov-insert! ovs index-id (IdxOverlay 0 base 0)))))))
    (let* ([z0 : u64 0]
           [start-idx : u64
            (let-view ([ovs (field tx idx-overlays)])
              (hashmap-with-ref ovs index-id
                (lambda ([k : (Ref u32)]) (hash-u32 k))
                (lambda ([a : (Ref u32)] [b : (Ref u32)]) (eq-u32 a b))
                (lambda ([ov : (Ref IdxOverlay)]) (field ov applied-up-to))
                z0))])
      (if (>= start-idx iwlen)
          (let-view ([ovs (field tx idx-overlays)])
            (idx-ov-tree ovs index-id))
          (let ([acc (KTreeAcc (let-view ([ovs (field tx idx-overlays)])
                                 (idx-ov-tree ovs index-id)))])
            (if (and (>= (- iwlen start-idx) 16)
                     (let-view ([tr (field acc tree)]) (kbtree-is-empty? tr)))
                (let ([built (let-view ([iws (field tx idx-writes)])
                               (build-bulk-idx-tree iws index-id start-idx 0))])
                  (set-field! acc tree built))
                (with-view ([iws (field tx idx-writes)]
                            [cv  (field tx cow-pager)])
                  (overlay-apply-idx-writes! iws cv index-id start-idx acc)))
            (let ([final-tr (let-view ([tr (field acc tree)]) (shared-clone tr))]
                  [dcnt     (let-view ([di (field tx dirty-indexes)]) (dirty-count-get di index-id))])
              (let-view #:mut ([ovs (field tx idx-overlays)])
                (let ([_upd (hashmap-with-mut ovs index-id
                              (lambda ([k : (Ref u32)]) (hash-u32 k))
                              (lambda ([a : (Ref u32)] [b : (Ref u32)]) (eq-u32 a b))
                              (lambda ([ov : (Mut IdxOverlay)])
                                (set-field! ov applied-up-to iwlen)
                                (set-field! ov dirty-at dcnt)
                                (set-field! ov tree (shared-clone final-tr))
                                #t)
                              #f)])
                  (void)))
              final-tr))))))

;; Fast row count for `table-id` inside `tx` (O(1) via counted `btree-count`; untracked).
(define-fn (tx-table-count [tx : (Mut TxState)] [table-id : u32]) -> u64
  #:effects (TableNotFound)
  (let ([tm    (tx-get-table-trunc tx table-id)]
        [dirty (and (> (field tx write-count) 0)
                    (let-view ([dt (field tx dirty-tables)])
                      (> (dirty-count-get dt table-id) 0)))])
    (cond
      [(and (not (field tm truncated)) (not dirty))
       (let-view ([sn (field tx snapshot)])
         (db-root-table-row-count sn table-id))]
      [(and (field tm truncated)
            (<= (let-view ([ws (field tx writes)]) (vec-len ws)) (field tm data-mark)))
       (unless (let-view ([sn (field tx snapshot)])
                 (db-root-table-active? sn table-id))
         (perform TableNotFound))
       0]
      [else
       (let ([ov (tx-get-table-overlay! tx table-id)])
         (btree-count ov))])))

;; Untracked O(1) table row count estimator for planner costing (NEVER records SSI read-ranges; -1 if not found).
(define-fn (tx-table-count-est [tx : (Mut TxState)] [table-id : u32]) -> i64
  (handle
    (zext i64 (tx-table-count tx table-id))
    [(TableNotFound) -1]))

;; Untracked O(log N) PK range count estimator for planner costing (NEVER records SSI read-ranges; -1 if not found).
(define-fn (tx-table-range-count-est [tx : (Mut TxState)]
                                     [table-id : u32]
                                     [lo : i64]
                                     [hi : i64]) -> i64
  (let ([tm    (tx-get-table-trunc tx table-id)]
        [dirty (and (> (field tx write-count) 0)
                    (let-view ([dt (field tx dirty-tables)])
                      (> (dirty-count-get dt table-id) 0)))])
    (handle
      (cond
        [(and (not (field tm truncated)) (not dirty))
         (if (not (tx-is-cow? tx))
             (let-view ([sn (field tx snapshot)])
               (zext i64 (db-root-table-range-count sn table-id lo hi)))
             (with-view ([sn (field tx snapshot)]
                         [cv (field tx cow-pager)])
               (handle
                 (zext i64 (db-root-table-range-count-paged sn table-id lo hi))
                 [(LoadBNode pid txid) (cow-vec-load-bnode cv pid txid)])))]
        [(and (field tm truncated)
              (<= (let-view ([ws (field tx writes)]) (vec-len ws)) (field tm data-mark)))
         (if (let-view ([sn (field tx snapshot)])
               (db-root-table-active? sn table-id))
             0
             -1)]
        [else
         (let ([ov (tx-get-table-overlay! tx table-id)])
           (if (not (tx-is-cow? tx))
               (zext i64 (btree-count-range ov lo hi))
               (let-view ([cv (field tx cow-pager)])
                 (handle
                   (zext i64 (btree-count-range-paged ov lo hi))
                   [(LoadBNode pid txid) (cow-vec-load-bnode cv pid txid)]))))])
      [(TableNotFound) -1])))

;; Untracked O(log N) secondary-index range count estimator for planner costing (NEVER records SSI read-ranges).
(define-fn (tx-idx-range-count-est [tx : (Mut TxState)]
                                   [index-id : u32]
                                   [lo : (Ref Bytes)]
                                   [hi : (Ref Bytes)]) -> i64
  (let ([tm    (tx-get-index-trunc tx index-id)]
        [dirty (and (> (field tx idx-write-count) 0)
                    (let-view ([di (field tx dirty-indexes)])
                      (> (dirty-count-get di index-id) 0)))])
    (handle
      (cond
        [(and (not (field tm truncated)) (not dirty))
         (if (not (tx-is-cow? tx))
             (let-view ([sn (field tx snapshot)])
               (zext i64 (db-root-idx-range-count sn index-id lo hi)))
             (with-view ([sn (field tx snapshot)]
                         [cv (field tx cow-pager)])
               (handle
                 (zext i64 (db-root-idx-range-count-paged sn index-id lo hi))
                 [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)])))]
        [(and (field tm truncated)
              (<= (let-view ([iws (field tx idx-writes)]) (vec-len iws)) (field tm idx-mark)))
         (if (let-view ([sn (field tx snapshot)])
               (db-root-index-active? sn index-id))
             0
             -1)]
        [else
         (let ([ov (tx-get-idx-overlay! tx index-id)])
           (if (not (tx-is-cow? tx))
               (zext i64 (kbtree-count-range ov lo hi))
               (let-view ([cv (field tx cow-pager)])
                 (handle
                   (zext i64 (kbtree-count-range-paged ov lo hi))
                   [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)]))))])
      [(TableNotFound) -1])))

;; SSI-tracked O(1) exact table count (`SELECT COUNT(*) FROM t` inside a transaction).
;; Records full-table SSI read range [INT64_MIN, INT64_MAX] unless tx is read-only.
(define-fn (tx-table-count-tracked [tx : (Mut TxState)] [table-id : u32]) -> i64
  (let ([cnt (tx-table-count-est tx table-id)])
    (when (and (>= cnt 0) (not (field tx read-only)))
      (tx-record-read-range! tx table-id -9223372036854775808 9223372036854775807))
    cnt))

;; Fast entry count for `index-id` (or clustered WITHOUT ROWID table) inside `tx` (O(1) untracked).
(define-fn (tx-idx-count [tx : (Mut TxState)] [index-id : u32]) -> u64
  #:effects (TableNotFound)
  (let ([tm    (tx-get-index-trunc tx index-id)]
        [dirty (and (> (field tx idx-write-count) 0)
                    (let-view ([di (field tx dirty-indexes)])
                      (> (dirty-count-get di index-id) 0)))])
    (cond
      [(and (not (field tm truncated)) (not dirty))
       (let-view ([sn (field tx snapshot)])
         (db-root-idx-count sn index-id))]
      [(and (field tm truncated)
            (<= (let-view ([iws (field tx idx-writes)]) (vec-len iws)) (field tm idx-mark)))
       (unless (let-view ([sn (field tx snapshot)])
                 (db-root-index-active? sn index-id))
         (perform TableNotFound))
       0]
      [else
       (let ([ov (tx-get-idx-overlay! tx index-id)])
         (kbtree-count ov))])))

;; Untracked O(1) exact index/clustered row count (-1 if not found).
(define-fn (tx-idx-count-est [tx : (Mut TxState)] [index-id : u32]) -> i64
  (handle
    (zext i64 (tx-idx-count tx index-id))
    [(TableNotFound) -1]))

;; SSI-tracked O(1) exact count for a clustered WITHOUT ROWID table or full index.
(define-fn (tx-idx-count-tracked [tx : (Mut TxState)] [index-id : u32]) -> i64
  (let ([cnt (tx-idx-count-est tx index-id)])
    (when (and (>= cnt 0) (not (field tx read-only)))
      (tx-record-idx-read-all! tx index-id))
    cnt))

;; Loose planner row count for an index / clustered WITHOUT ROWID table (never builds overlay).
(define-fn (tx-idx-count-plan [tx : (Mut TxState)] [index-id : u32]) -> i64
  (let* ([trunc (field (tx-get-index-trunc tx index-id) truncated)]
         [dcnt  (if (> (field tx idx-write-count) 0)
                    (let-view ([di (field tx dirty-indexes)]) (dirty-count-get di index-id))
                    0)]
         [ov-at (tx-idx-ov-dirty-at tx index-id)]
         [pend  (plan-pending dcnt ov-at)])
    (if (or (and (not trunc) (= dcnt 0))
            (not (let-view ([sn (field tx snapshot)]) (db-root-index-active? sn index-id))))
        (tx-idx-count-est tx index-id)
        (let ([total (handle (tx-idx-stale-count tx index-id (>= ov-at 0) trunc)
                       [(TableNotFound) 0])])
          (zext i64 (+ total pend))))))

;; SSI-tracked O(log N) exact PK range count (`SELECT COUNT(*) FROM t WHERE pk BETWEEN lo AND hi`).
(define-fn (tx-table-range-count [tx : (Mut TxState)]
                                 [table-id : u32]
                                 [lo : i64]
                                 [hi : i64]) -> i64
  (let ([cnt (tx-table-range-count-est tx table-id lo hi)])
    (when (and (>= cnt 0) (not (field tx read-only)))
      (tx-record-read-range! tx table-id lo hi))
    cnt))

;; SSI-tracked O(log N) exact secondary-index range count (`SELECT COUNT(*) FROM t WHERE idx_col ...`).
(define-fn (tx-idx-range-count [tx : (Mut TxState)]
                               [index-id : u32]
                               [lo : (Ref Bytes)]
                               [hi : (Ref Bytes)]) -> i64
  (let ([cnt (tx-idx-range-count-est tx index-id lo hi)])
    (when (and (>= cnt 0) (not (field tx read-only)))
      (tx-record-idx-read-range! tx index-id lo hi))
    cnt))

;; SSI-tracked O(log N + limit) offset-jumping primary-key range scan.
(define-fn (tx-table-scan-range-offset-span [tx : (Mut TxState)]
                                            [table-id : u32]
                                            [lo : i64]
                                            [hi : i64]
                                            [offset : u64]
                                            [limit : u64]) -> u64
  #:effects (TableNotFound EmitKvSpan)
  (let ([ro    (field tx read-only)]
        [dirty (or (field (tx-get-table-trunc tx table-id) truncated)
                   (and (> (field tx write-count) 0)
                        (let-view ([dt (field tx dirty-tables)])
                          (> (dirty-count-get dt table-id) 0))))])
    (if (not dirty)
        (begin
          (unless (let-view ([sn (field tx snapshot)])
                    (db-root-table-active? sn table-id))
            (perform TableNotFound))
          (unless ro
            (tx-record-read-range! tx table-id lo hi))
          (if (not (tx-is-cow? tx))
              (let-view ([sn (field tx snapshot)])
                (db-root-table-scan-range-offset-span-untracked sn table-id lo hi offset limit))
              (with-view ([sn (field tx snapshot)]
                          [cv (field tx cow-pager)])
                (handle
                  (db-root-table-scan-range-offset-span-untracked-paged sn table-id lo hi offset limit)
                  [(LoadBNode pid txid) (cow-vec-load-bnode cv pid txid)]))))
        (let ([merged (tx-get-table-overlay! tx table-id)])
          (unless ro
            (tx-record-read-range! tx table-id lo hi))
          (if (not (tx-is-cow? tx))
              (btree-scan-range-offset-span-untracked merged lo hi offset limit)
              (let-view ([cv (field tx cow-pager)])
                (handle
                  (btree-scan-range-offset-span-untracked-paged merged lo hi offset limit)
                  [(LoadBNode pid txid) (cow-vec-load-bnode cv pid txid)])))))))

;; SSI-tracked O(log N + limit) DESCENDING offset-jumping primary-key range scan.
(define-fn (tx-table-scan-range-offset-desc-span [tx : (Mut TxState)]
                                                 [table-id : u32]
                                                 [lo : i64]
                                                 [hi : i64]
                                                 [offset : u64]
                                                 [limit : u64]) -> u64
  #:effects (TableNotFound EmitKvSpan)
  (let ([ro    (field tx read-only)]
        [dirty (or (field (tx-get-table-trunc tx table-id) truncated)
                   (and (> (field tx write-count) 0)
                        (let-view ([dt (field tx dirty-tables)])
                          (> (dirty-count-get dt table-id) 0))))])
    (if (not dirty)
        (begin
          (unless (let-view ([sn (field tx snapshot)])
                    (db-root-table-active? sn table-id))
            (perform TableNotFound))
          (unless ro
            (tx-record-read-range! tx table-id lo hi))
          (if (not (tx-is-cow? tx))
              (let-view ([sn (field tx snapshot)])
                (db-root-table-scan-range-offset-desc-span-untracked sn table-id lo hi offset limit))
              (with-view ([sn (field tx snapshot)]
                          [cv (field tx cow-pager)])
                (handle
                  (db-root-table-scan-range-offset-desc-span-untracked-paged sn table-id lo hi offset limit)
                  [(LoadBNode pid txid) (cow-vec-load-bnode cv pid txid)]))))
        (let ([merged (tx-get-table-overlay! tx table-id)])
          (unless ro
            (tx-record-read-range! tx table-id lo hi))
          (if (not (tx-is-cow? tx))
              (btree-scan-range-offset-desc-span-untracked merged lo hi offset limit)
              (let-view ([cv (field tx cow-pager)])
                (handle
                  (btree-scan-range-offset-desc-span-untracked-paged merged lo hi offset limit)
                  [(LoadBNode pid txid) (cow-vec-load-bnode cv pid txid)])))))))

;; SSI-tracked O(log N) primary-key range edge lookup (MIN when want-last=#f, MAX when #t).
(define-fn (tx-table-range-edge-span [tx : (Mut TxState)]
                                     [table-id : u32]
                                     [lo : i64]
                                     [hi : i64]
                                     [want-last : bool]) -> bool
  #:effects (TableNotFound EmitKvSpan)
  (let ([ro    (field tx read-only)]
        [dirty (or (field (tx-get-table-trunc tx table-id) truncated)
                   (and (> (field tx write-count) 0)
                        (let-view ([dt (field tx dirty-tables)])
                          (> (dirty-count-get dt table-id) 0))))])
    (if (not dirty)
        (begin
          (unless (let-view ([sn (field tx snapshot)])
                    (db-root-table-active? sn table-id))
            (perform TableNotFound))
          (unless ro
            (tx-record-read-range! tx table-id lo hi))
          (if (not (tx-is-cow? tx))
              (let-view ([sn (field tx snapshot)])
                (db-root-table-range-edge-span-untracked sn table-id lo hi want-last))
              (with-view ([sn (field tx snapshot)]
                          [cv (field tx cow-pager)])
                (handle
                  (db-root-table-range-edge-span-untracked-paged sn table-id lo hi want-last)
                  [(LoadBNode pid txid) (cow-vec-load-bnode cv pid txid)]))))
        (let ([merged (tx-get-table-overlay! tx table-id)])
          (unless ro
            (tx-record-read-range! tx table-id lo hi))
          (if (not (tx-is-cow? tx))
              (btree-range-edge-span-untracked merged lo hi want-last)
              (let-view ([cv (field tx cow-pager)])
                (handle
                  (btree-range-edge-span-untracked-paged merged lo hi want-last)
                  [(LoadBNode pid txid) (cow-vec-load-bnode cv pid txid)])))))))

;; Fold writes `[start .. n)` of `table-id` into a cached max key: a put raises it; a delete
;; of the max makes it unknown (`valid` #f).
(define-fn (max-key-fold-writes! [ws : (Ref (Vec WriteEntry))]
                                 [table-id : u32]
                                 [start : u64]
                                 [acc : (Mut MaxKeyRes)]) -> Unit
  (vec-with-slice #:types (WriteEntry Unit) ws
    (lambda ([s : (Ref (Slice WriteEntry n))] [n : u64])
      (when (<= start n)
        (loop ([i : u64 start]) #:invariant (<= i n)
          (when (and (< i n) (field acc valid))
            (with-view ([e s -> (slice-at i)])
              (when (= (field e table-id) table-id)
                (let ([k (field e key)])
                  (if (field e is-delete)
                      (when (and (field acc has) (= k (field acc key)))
                        (set-field! acc valid #f))
                      (when (or (not (field acc has)) (> k (field acc key)))
                        (set-field! acc has #t)
                        (set-field! acc key k))))))
            (recur (+ i 1))))))))

;; On a dirty table the overlay holds a maximum and a cursor into the
;; write log. Creating that cache also registered the full-table SSI range.
;; The range lives for the entire transaction. Rollback, truncation and
;; DROP invalidate the overlay, so a cache hit can advance it in place
;; without revisiting the read set or constructing an updated tree.
(define-fn (tx-cached-max-key [tx : (Mut TxState)] [table-id : u32]) -> MaxKeyRes
  (let ([n (field tx write-count)])
    (if (= n 0)
        (MaxKeyRes #f #f 0 0)
        (with-view #:mut ([ovs (field tx table-overlays)] [ws (field tx writes)])
          (hashmap-with-mut ovs table-id
            (lambda ([k : (Ref u32)]) (hash-u32 k))
            (lambda ([a : (Ref u32)] [b : (Ref u32)]) (eq-u32 a b))
            (lambda ([ov : (Mut TableOverlay)])
              (let* ([start (field ov mk-upto)]
                     [res (MaxKeyRes (and (field ov mk-valid) (<= start n))
                                     (field ov mk-has) (field ov mk-key) 0)])
                (when (and (field res valid) (< start n))
                  (max-key-fold-writes! ws table-id start res)
                  (set-field! ov mk-valid (field res valid))
                  (set-field! ov mk-has (field res has))
                  (set-field! ov mk-key (field res key))
                  (set-field! ov mk-upto n))
                res))
            (MaxKeyRes #f #f 0 0))))))

;; Resolve a cold edge from the snapshot or from a merged overlay when
;; private writes might have deleted the previous maximum.
(define-fn (tx-resolve-max-key [tx : (Mut TxState)] [table-id : u32]) -> MaxKeyRes
  #:inline never
  #:effects (TableNotFound)
  (let ([lo   : i64 -9223372036854775808]
        [hi   : i64 9223372036854775807]
        [res  (MaxKeyRes #t #f 0 0)]
        [dirty (or (field (tx-get-table-trunc tx table-id) truncated)
                   (and (> (field tx write-count) 0)
                        (let-view ([dt (field tx dirty-tables)])
                          (> (dirty-count-get dt table-id) 0))))])
    (if (not dirty)
        (begin
          (unless (let-view ([sn (field tx snapshot)])
                    (db-root-table-active? sn table-id))
            (perform TableNotFound))
          (let ([found
                 (handle
                   (if (not (tx-is-cow? tx))
                       (let-view ([sn (field tx snapshot)])
                         (db-root-table-range-edge-span-untracked sn table-id lo hi #t))
                       (with-view ([sn (field tx snapshot)]
                                   [cv (field tx cow-pager)])
                         (handle
                           (db-root-table-range-edge-span-untracked-paged sn table-id lo hi #t)
                           [(LoadBNode pid txid) (cow-vec-load-bnode cv pid txid)])))
                   [(EmitKvSpan k _b _o _l) (set-field! res key k)])])
            (set-field! res has found)))
        (let ([wlen (field tx write-count)])
          (let ([merged (tx-get-table-overlay! tx table-id)])
            (let ([found
                   (handle
                     (if (not (tx-is-cow? tx))
                         (btree-range-edge-span-untracked merged lo hi #t)
                         (let-view ([cv (field tx cow-pager)])
                           (handle
                             (btree-range-edge-span-untracked-paged merged lo hi #t)
                             [(LoadBNode pid txid) (cow-vec-load-bnode cv pid txid)])))
                     [(EmitKvSpan k _b _o _l) (set-field! res key k)])])
              (set-field! res has found)))
          (let ([mh  (field res has)]
                [mk  (field res key)])
            (let-view #:mut ([ovs (field tx table-overlays)])
              (let ([_upd (hashmap-with-mut ovs table-id
                            (lambda ([k : (Ref u32)]) (hash-u32 k))
                            (lambda ([a : (Ref u32)] [b : (Ref u32)]) (eq-u32 a b))
                            (lambda ([ov : (Mut TableOverlay)])
                              (set-field! ov mk-valid #t)
                              (set-field! ov mk-has mh)
                              (set-field! ov mk-key mk)
                              (set-field! ov mk-upto wlen)
                              #t)
                            #f)])
                (void))))))
    (unless (field tx read-only)
      (tx-record-read-range! tx table-id lo hi))
    res))

(define-fn (tx-table-max-key [tx : (Mut TxState)] [table-id : u32]) -> MaxKeyRes
  #:effects (TableNotFound)
  (let ([cached (tx-cached-max-key tx table-id)])
    (if (field cached valid)
        cached
        (tx-resolve-max-key tx table-id))))

;; SSI-tracked O(log N + limit) offset-jumping secondary index -> base-table row scan.
(define-fn (tx-idx-scan-rows-offset-span [tx : (Mut TxState)]
                                         [index-id : u32]
                                         [table-id : u32]
                                         [lo : (Ref Bytes)]
                                         [hi : (Ref Bytes)]
                                         [offset : u64]
                                         [limit : u64]) -> u64
  #:effects (TableNotFound EmitKvSpan)
  (unless (let-view ([sn (field tx snapshot)])
            (db-root-table-active? sn table-id))
    (perform TableNotFound))
  (let ([ro    (field tx read-only)]
        [dirty (or (field (tx-get-index-trunc tx index-id) truncated)
                   (and (> (field tx idx-write-count) 0)
                        (let-view ([di (field tx dirty-indexes)])
                          (> (dirty-count-get di index-id) 0))))])
    (let ([idx-tree (if dirty
                        (tx-get-idx-overlay! tx index-id)
                        (let-view ([sn (field tx snapshot)])
                          (db-root-clone-index-tree sn index-id)))])
      (unless ro
        (tx-record-idx-read-range! tx index-id lo hi))
      (let ([acc (EmitCountAcc 0)])
        (if (not (tx-is-cow? tx))
            (let ([_n
                   (handle
                     (kbtree-scan-range-offset-span idx-tree lo hi offset limit)
                     [(KEmitKeySpan _kb _ko _kl rid)
                      (let ([_found
                             (handle
                               (tx-get-span tx table-id rid)
                               [(EmitValSpan buf off len)
                                (set-field! acc count (+ (field acc count) 1))
                                (perform EmitKvSpan rid buf off len)])])
                        (void))])])
              (field acc count))
            (if (not (tx-is-object? tx))
                (let ([cv (let-view ([c (field tx cow-pager)]) (cow-vec-clone c))])
                  (let ([_n
                         (handle
                           (kbtree-scan-range-offset-span-paged idx-tree lo hi offset limit)
                           [(LoadKBNode pid txid) (cow-vec-load-kbnode-posix cv pid txid)]
                           [(KEmitKeySpan _kb _ko _kl rid)
                            (let ([_found
                                   (handle
                                     (tx-get-span-posix tx table-id rid)
                                     [(EmitValSpan buf off len)
                                      (set-field! acc count (+ (field acc count) 1))
                                      (perform EmitKvSpan rid buf off len)])])
                              (void))])])
                    (field acc count)))
                (let ([cv (let-view ([c (field tx cow-pager)]) (cow-vec-clone c))])
                  (let ([_n
                         (handle
                           (kbtree-scan-range-offset-span-paged idx-tree lo hi offset limit)
                           [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)]
                           [(KEmitKeySpan _kb _ko _kl rid)
                            (let ([_found
                                   (handle
                                     (tx-get-span tx table-id rid)
                                     [(EmitValSpan buf off len)
                                      (set-field! acc count (+ (field acc count) 1))
                                      (perform EmitKvSpan rid buf off len)])])
                              (void))])])
                    (field acc count)))))))))

;; SSI-tracked O(log N + limit) DESCENDING offset-jumping secondary index -> base-table row scan.
(define-fn (tx-idx-scan-rows-offset-desc-span [tx : (Mut TxState)]
                                              [index-id : u32]
                                              [table-id : u32]
                                              [lo : (Ref Bytes)]
                                              [hi : (Ref Bytes)]
                                              [offset : u64]
                                              [limit : u64]) -> u64
  #:effects (TableNotFound EmitKvSpan)
  (unless (let-view ([sn (field tx snapshot)])
            (db-root-table-active? sn table-id))
    (perform TableNotFound))
  (let ([ro    (field tx read-only)]
        [dirty (or (field (tx-get-index-trunc tx index-id) truncated)
                   (and (> (field tx idx-write-count) 0)
                        (let-view ([di (field tx dirty-indexes)])
                          (> (dirty-count-get di index-id) 0))))])
    (let ([idx-tree (if dirty
                        (tx-get-idx-overlay! tx index-id)
                        (let-view ([sn (field tx snapshot)])
                          (db-root-clone-index-tree sn index-id)))])
      (unless ro
        (tx-record-idx-read-range! tx index-id lo hi))
      (let ([acc (EmitCountAcc 0)])
        (if (not (tx-is-cow? tx))
            (let ([_n
                   (handle
                     (kbtree-scan-range-offset-desc-span idx-tree lo hi offset limit)
                     [(KEmitKeySpan _kb _ko _kl rid)
                      (let ([_found
                             (handle
                               (tx-get-span tx table-id rid)
                               [(EmitValSpan buf off len)
                                (set-field! acc count (+ (field acc count) 1))
                                (perform EmitKvSpan rid buf off len)])])
                        (void))])])
              (field acc count))
            (if (not (tx-is-object? tx))
                (let ([cv (let-view ([c (field tx cow-pager)]) (cow-vec-clone c))])
                  (let ([_n
                         (handle
                           (kbtree-scan-range-offset-desc-span-paged idx-tree lo hi offset limit)
                           [(LoadKBNode pid txid) (cow-vec-load-kbnode-posix cv pid txid)]
                           [(KEmitKeySpan _kb _ko _kl rid)
                            (let ([_found
                                   (handle
                                     (tx-get-span-posix tx table-id rid)
                                     [(EmitValSpan buf off len)
                                      (set-field! acc count (+ (field acc count) 1))
                                      (perform EmitKvSpan rid buf off len)])])
                              (void))])])
                    (field acc count)))
                (let ([cv (let-view ([c (field tx cow-pager)]) (cow-vec-clone c))])
                  (let ([_n
                         (handle
                           (kbtree-scan-range-offset-desc-span-paged idx-tree lo hi offset limit)
                           [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)]
                           [(KEmitKeySpan _kb _ko _kl rid)
                            (let ([_found
                                   (handle
                                     (tx-get-span tx table-id rid)
                                     [(EmitValSpan buf off len)
                                      (set-field! acc count (+ (field acc count) 1))
                                      (perform EmitKvSpan rid buf off len)])])
                              (void))])])
                    (field acc count)))))))))

;; Match the transactional covering scan, including a private overlay when
;; the index is dirty. Register the full range before any callback.
(define-fn (tx-idx-scan-blocks [tx : (Mut TxState)] [index-id : u32]
                               [lo : (Ref Bytes)] [hi : (Ref Bytes)]) -> u64
  #:effects (TableNotFound KEmitKeyBlock)
  (let* ([dirty (or (field (tx-get-index-trunc tx index-id) truncated)
                    (and (> (field tx idx-write-count) 0)
                         (let-view ([di (field tx dirty-indexes)])
                           (> (dirty-count-get di index-id) 0))))]
         [tr (if dirty
                 (tx-get-idx-overlay! tx index-id)
                 (let-view ([sn (field tx snapshot)]) (db-root-clone-index-tree sn index-id)))])
    (unless (field tx read-only)
      (tx-record-idx-read-range! tx index-id lo hi))
    (if (not (tx-is-cow? tx))
        (handle
          (kbtree-scan-key-blocks-paged tr lo hi 0 #xFFFFFFFFFFFFFFFF)
          [(LoadKBNode _p _t) (kbtree-empty)])
        (let-view ([cv (field tx cow-pager)])
          (handle
            (kbtree-scan-key-blocks-paged tr lo hi 0 #xFFFFFFFFFFFFFFFF)
            [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)])))))

;; SSI-tracked covering index-only key scan (ASC or DESC, with offset & limit, ZERO base-row fetches!).
(define-fn (tx-idx-scan-keys-offset-span [tx : (Mut TxState)]
                                         [index-id : u32]
                                         [lo : (Ref Bytes)]
                                         [hi : (Ref Bytes)]
                                         [offset : u64]
                                         [limit : u64]
                                         [desc : bool]) -> u64
  #:effects (TableNotFound KEmitKeySpan)
  (let ([ro    (field tx read-only)]
        [dirty (or (field (tx-get-index-trunc tx index-id) truncated)
                   (and (> (field tx idx-write-count) 0)
                        (let-view ([di (field tx dirty-indexes)])
                          (> (dirty-count-get di index-id) 0))))])
    (if (not dirty)
        (begin
          (unless (let-view ([sn (field tx snapshot)])
                    (db-root-index-active? sn index-id))
            (perform TableNotFound))
          (unless ro
            (tx-record-idx-read-range! tx index-id lo hi))
          (if (not (tx-is-cow? tx))
              (let-view ([sn (field tx snapshot)])
                (if desc
                    (db-root-idx-scan-range-offset-desc-span sn index-id lo hi offset limit)
                    (db-root-idx-scan-range-offset-span sn index-id lo hi offset limit)))
              (with-view ([sn (field tx snapshot)]
                          [cv (field tx cow-pager)])
                (handle
                  (if desc
                      (db-root-idx-scan-range-offset-desc-span-paged sn index-id lo hi offset limit)
                      (db-root-idx-scan-range-offset-span-paged sn index-id lo hi offset limit))
                  [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)]))))
        (let ([merged (tx-get-idx-overlay! tx index-id)])
          (unless ro
            (tx-record-idx-read-range! tx index-id lo hi))
          (if (not (tx-is-cow? tx))
              (if desc
                  (kbtree-scan-range-offset-desc-span merged lo hi offset limit)
                  (kbtree-scan-range-offset-span merged lo hi offset limit))
              (let-view ([cv (field tx cow-pager)])
                (handle
                  (if desc
                      (kbtree-scan-range-offset-desc-span-paged merged lo hi offset limit)
                      (kbtree-scan-range-offset-span-paged merged lo hi offset limit))
                  [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)])))))))

;; ============================================================================
;; Stateful MVCC Pull Cursors (`TxTableCursor`, `TxIndexCursor`)
;; ============================================================================

(define-fn (tx-table-cursor-empty) -> TxTableCursor
  (TxTableCursor (btree-cursor-empty) (cow-vec-empty) #f))

(define-fn (tx-table-cursor-open [tx : (Mut TxState)]
                                 [table-id : u32]
                                 [lo : i64]
                                 [hi : i64]
                                 [skip-offset : u64]
                                 [desc : bool]) -> TxTableCursor
  #:effects (TableNotFound)
  (let ([ro    (field tx read-only)]
        [dirty (or (field (tx-get-table-trunc tx table-id) truncated)
                   (and (> (field tx write-count) 0)
                        (let-view ([dt (field tx dirty-tables)])
                          (> (dirty-count-get dt table-id) 0))))])
    (let ([tree (if dirty
                    (tx-get-table-overlay! tx table-id)
                    (let-view ([sn (field tx snapshot)])
                      (db-root-clone-table-tree sn table-id)))])
      (unless ro
        (tx-record-read-range! tx table-id lo hi))
      (if (not (tx-is-cow? tx))
          (TxTableCursor (btree-cursor-open tree lo hi skip-offset desc)
                         (cow-vec-empty)
                         #f)
          (let ([cv (let-view ([c (field tx cow-pager)]) (cow-vec-clone c))])
            (let ([bcur
                   (handle
                     (btree-cursor-open-paged tree lo hi skip-offset desc)
                     [(LoadBNode pid txid) (cow-vec-load-bnode cv pid txid)])])
              (when (cow-vec-is-object? cv)
                (handle
                  (btree-cursor-prefetch-siblings! bcur)
                  [(PrefetchBPage pid) (cow-vec-prefetch-page! cv pid)]))
              (TxTableCursor bcur cv #t)))))))

(define-fn (tx-table-cursor-reseek! [c : (Mut TxTableCursor)]
                                    [tx : (Mut TxState)]
                                    [table-id : u32]
                                    [lo : i64]
                                    [hi : i64]
                                    [skip-offset : u64]
                                    [desc : bool]) -> Unit
  (unless (field tx read-only)
    (tx-record-read-range! tx table-id lo hi))
  (if (not (field c is-cow))
      (with-view #:mut ([bc c -> cur])
        (btree-cursor-reseek! bc lo hi skip-offset desc))
      (with-view #:mut ([bc c -> cur])
        (with-view ([cv c -> cow-pager])
          (handle
            (btree-cursor-reseek-paged! bc lo hi skip-offset desc)
            [(LoadBNode pid txid) (cow-vec-load-bnode cv pid txid)])))))

(define-fn (tx-table-cursor-next-batch! [c : (Mut TxTableCursor)]
                                        [max-rows : u64]) -> u64
  #:effects (EmitKvSpan)
  (if (not (field c is-cow))
      (with-view #:mut ([bc c -> cur])
        (btree-cursor-step-batch! bc max-rows))
      (with-view #:mut ([bc c -> cur])
        (with-view ([cv c -> cow-pager])
          (let ([n (handle
                     (btree-cursor-step-batch-paged! bc max-rows)
                     [(LoadBNode pid txid) (cow-vec-load-bnode cv pid txid)])])
            (when (and (> n 0) (cow-vec-is-object? cv))
              (handle
                (btree-cursor-prefetch-siblings! bc)
                [(PrefetchBPage pid) (cow-vec-prefetch-page! cv pid)]))
            n)))))

(define-fn (tx-table-cursor-valid? [c : (Ref TxTableCursor)]) -> bool
  (with-view ([bc c -> cur])
    (btree-cursor-valid? bc)))

(define-fn (tx-table-cursor-leaf-gen [c : (Ref TxTableCursor)]) -> u64 #:inline always
  (with-view ([bc c -> cur])
    (btree-cursor-leaf-gen bc)))

(define-fn (tx-table-cursor-clone-leaf [c : (Ref TxTableCursor)]) -> OptNode
  (with-view ([bc c -> cur])
    (btree-cursor-clone-leaf bc)))

(define-fn (tx-table-cursor-scan! [c : (Mut TxTableCursor)]) -> u64
  #:effects (ScanKvSpan)
  (if (not (field c is-cow))
      (with-view #:mut ([bc c -> cur])
        (btree-cursor-scan! bc))
      (with-view #:mut ([bc c -> cur])
        (with-view ([cv c -> cow-pager])
          (when (cow-vec-is-object? cv)
            (handle
              (btree-cursor-prefetch-siblings! bc)
              [(PrefetchBPage pid) (cow-vec-prefetch-page! cv pid)]))
          (handle
            (btree-cursor-scan-paged! bc)
            [(LoadBNode pid txid) (cow-vec-load-bnode cv pid txid)])))))

;; Fast-path table root handle for clean, read-only, in-memory point lookups (`BvPkInlj` / `BvIdxScan`).
;; Returns `(NoNode)` whenever writes, truncation, SSI read-tracking, or CoW paging apply.
(define-fn (tx-table-fast-root [tx : (Ref TxState)] [table-id : u32]) -> OptNode
  (if (or (not (field tx read-only))
          (tx-is-cow? tx)
          (field (tx-get-table-trunc tx table-id) truncated)
          (and (> (field tx write-count) 0)
               (let-view ([dt (field tx dirty-tables)])
                 (> (dirty-count-get dt table-id) 0))))
      (NoNode)
      (handle
        (let ([rt (let-view ([sn (field tx snapshot)])
                    (db-root-clone-table-tree sn table-id))])
          (SomeNode rt))
        [(TableNotFound) (NoNode)])))

;; Fast-path clustered index root handle for clean, read-only, in-memory point lookups.
(define-fn (tx-index-fast-root [tx : (Ref TxState)] [index-id : u32]) -> KOptNode
  (if (or (not (field tx read-only))
          (tx-is-cow? tx)
          (field (tx-get-index-trunc tx index-id) truncated)
          (and (> (field tx idx-write-count) 0)
               (let-view ([di (field tx dirty-indexes)])
                 (> (dirty-count-get di index-id) 0))))
      (KNoNode)
      (handle
        (let ([rt (let-view ([sn (field tx snapshot)])
                    (db-root-clone-index-tree sn index-id))])
          (KSomeNode rt))
        [(TableNotFound) (KNoNode)])))

(define-fn (tx-index-cursor-empty) -> TxIndexCursor
  (TxIndexCursor (kbtree-cursor-empty) (cow-vec-empty) #f 4294967295 (NoNode) 0 #f 4294967295 (KNoNode)))

(define-fn (tx-index-cursor-open [tx : (Mut TxState)]
                                 [index-id : u32]
                                 [table-id : u32]
                                 [lo : (Ref Bytes)]
                                 [hi : (Ref Bytes)]
                                 [skip-offset : u64]
                                 [desc : bool]) -> TxIndexCursor
  #:effects (TableNotFound)
  (when (!= table-id 4294967295)
    (unless (let-view ([sn (field tx snapshot)])
              (db-root-table-active? sn table-id))
      (perform TableNotFound)))
  (let* ([ro    (field tx read-only)]
         [cid-i (if (!= table-id 4294967295)
                    (let-view ([sn (field tx snapshot)])
                      (db-root-table-clustered-idx sn table-id))
                    -1)]
         [cid   (if (>= cid-i 0) (trunc u32 cid-i) 4294967295)]
         [dirty (or (field (tx-get-index-trunc tx index-id) truncated)
                    (and (> (field tx idx-write-count) 0)
                         (let-view ([di (field tx dirty-indexes)])
                           (> (dirty-count-get di index-id) 0))))])
    (let ([idx-tree (if dirty
                        (tx-get-idx-overlay! tx index-id)
                        (let-view ([sn (field tx snapshot)])
                          (db-root-clone-index-tree sn index-id)))])
      (unless ro
        (tx-record-idx-read-range! tx index-id lo hi))
      (if (not (tx-is-cow? tx))
          (let ([froot  (if (and (!= table-id 4294967295) (< cid-i 0))
                            (tx-table-fast-root tx table-id)
                            (NoNode))]
                [fkroot (if (>= cid-i 0) (tx-index-fast-root tx cid) (KNoNode))])
            (TxIndexCursor (kbtree-cursor-open idx-tree lo hi skip-offset desc)
                           (cow-vec-empty)
                           #f
                           table-id
                           froot
                           index-id
                           #f
                           cid
                           fkroot))
          (let ([cv (let-view ([c (field tx cow-pager)]) (cow-vec-clone c))])
            (let ([kcur
                   (handle
                     (kbtree-cursor-open-paged idx-tree lo hi skip-offset desc)
                     [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)])])
              (TxIndexCursor kcur cv #t table-id (NoNode) index-id #f cid (KNoNode))))))))

;; Open an unbounded full-tree cursor over `index-id` (for clustered WITHOUT ROWID full scans).
(define-fn (tx-index-cursor-open-all [tx : (Mut TxState)]
                                     [index-id : u32]
                                     [skip-offset : u64]
                                     [desc : bool]) -> TxIndexCursor
  #:effects (TableNotFound)
  (let* ([ro    (field tx read-only)]
         [dirty (or (field (tx-get-index-trunc tx index-id) truncated)
                    (and (> (field tx idx-write-count) 0)
                         (let-view ([di (field tx dirty-indexes)])
                           (> (dirty-count-get di index-id) 0))))]
         [idx-tree (if dirty
                       (tx-get-idx-overlay! tx index-id)
                       (let-view ([sn (field tx snapshot)])
                         (db-root-clone-index-tree sn index-id)))])
    (unless ro
      (tx-record-idx-read-all! tx index-id))
    (if (not (tx-is-cow? tx))
        (TxIndexCursor (kbtree-cursor-open-all idx-tree skip-offset desc)
                       (cow-vec-empty)
                       #f
                       4294967295
                       (NoNode)
                       index-id
                       #f
                       4294967295
                       (KNoNode))
        (let ([cv (let-view ([c (field tx cow-pager)]) (cow-vec-clone c))])
          (let ([kcur
                 (handle
                   (kbtree-cursor-open-all-paged idx-tree skip-offset desc)
                   [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)])])
            (TxIndexCursor kcur cv #t 4294967295 (NoNode) index-id #f 4294967295 (KNoNode)))))))

;; Open a DML index range cursor (`modify-index-range`): when `index-id` has only pending
;; deletes (0 puts, not truncated), skips `tx-get-idx-overlay!` CoW KBTree materialization
;; and scans the immutable snapshot KBTree while `tx-index-cursor-next-rowids!` filters out
;; deleted keys via O(1) `idx-write-map` probes.
(define-fn (tx-index-cursor-open-dml [tx : (Mut TxState)]
                                     [index-id : u32]
                                     [lo : (Ref Bytes)]
                                     [hi : (Ref Bytes)]) -> TxIndexCursor
  #:effects (TableNotFound)
  (let* ([ro       (field tx read-only)]
         [del-only (tx-idx-delete-only? tx index-id)]
         [dirty    (or (field (tx-get-index-trunc tx index-id) truncated)
                       (and (> (field tx idx-write-count) 0)
                            (let-view ([di (field tx dirty-indexes)])
                              (> (dirty-count-get di index-id) 0))))]
         [idx-tree (if (and dirty (not del-only))
                       (tx-get-idx-overlay! tx index-id)
                       (let-view ([sn (field tx snapshot)])
                         (db-root-clone-index-tree sn index-id)))])
    (unless ro
      (tx-record-idx-read-range! tx index-id lo hi))
    (if (not (tx-is-cow? tx))
        (TxIndexCursor (kbtree-cursor-open idx-tree lo hi 0 #f)
                       (cow-vec-empty)
                       #f
                       4294967295
                       (NoNode)
                       index-id
                       del-only
                       4294967295
                       (KNoNode))
        (let ([cv (let-view ([c (field tx cow-pager)]) (cow-vec-clone c))])
          (let ([kcur
                 (handle
                   (kbtree-cursor-open-paged idx-tree lo hi 0 #f)
                   [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)])])
            (TxIndexCursor kcur cv #t 4294967295 (NoNode) index-id del-only 4294967295 (KNoNode)))))))

(define-fn (tx-index-cursor-open-dml-all [tx : (Mut TxState)]
                                         [index-id : u32]) -> TxIndexCursor
  #:effects (TableNotFound)
  (let* ([ro       (field tx read-only)]
         [del-only (tx-idx-delete-only? tx index-id)]
         [dirty    (or (field (tx-get-index-trunc tx index-id) truncated)
                       (and (> (field tx idx-write-count) 0)
                            (let-view ([di (field tx dirty-indexes)])
                              (> (dirty-count-get di index-id) 0))))]
         [idx-tree (if (and dirty (not del-only))
                       (tx-get-idx-overlay! tx index-id)
                       (let-view ([sn (field tx snapshot)])
                         (db-root-clone-index-tree sn index-id)))])
    (unless ro
      (tx-record-idx-read-all! tx index-id))
    (if (not (tx-is-cow? tx))
        (TxIndexCursor (kbtree-cursor-open-all idx-tree 0 #f)
                       (cow-vec-empty)
                       #f
                       4294967295
                       (NoNode)
                       index-id
                       del-only
                       4294967295
                       (KNoNode))
        (let ([cv (let-view ([c (field tx cow-pager)]) (cow-vec-clone c))])
          (let ([kcur
                 (handle
                   (kbtree-cursor-open-all-paged idx-tree 0 #f)
                   [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)])])
            (TxIndexCursor kcur cv #t 4294967295 (NoNode) index-id del-only 4294967295 (KNoNode)))))))

;; Collect up to `cap` live rowids from `c` into `out[0..cap)`. When `c.delete-only` is set,
;; filters out keys with pending deletes in `tx.idx-write-map` in O(1) without allocating.
(define-fn (tx-index-cursor-next-rowids! [c : (Mut TxIndexCursor)]
                                         [tx : (Ref TxState)]
                                         [out : (Mut (Slice i64 cap))]
                                         [cap : u64]) -> u64
  (let ([del-only (field c delete-only)]
        [iid      (field c index-id)]
        [acc      (EmitCountAcc 0)])
    (loop ([cur-n : u64 0]) #:invariant (<= cur-n cap)
      (when (and (< cur-n cap) (tx-index-cursor-valid? c))
        (let* ([rem (- cap cur-n)]
               [stepped : u64
                (if (not (field c is-cow))
                    (with-view #:mut ([kc c -> cur])
                      (handle
                        (kbtree-cursor-step-batch! kc rem)
                        [(KEmitKeySpan kb ko kl rid)
                         (when (or (not del-only)
                                   (not (tx-idx-key-deleted-span? tx iid kb ko kl)))
                           (let ([pos (field acc count)])
                             (when (< pos cap)
                               (slice-set! out pos rid)
                               (set-field! acc count (+! pos 1)))))]))
                    (with-view #:mut ([kc c -> cur])
                      (with-view ([cv c -> cow-pager])
                        (handle
                          (kbtree-cursor-step-batch-paged! kc rem)
                          [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)]
                          [(KEmitKeySpan kb ko kl rid)
                           (when (or (not del-only)
                                     (not (tx-idx-key-deleted-span? tx iid kb ko kl)))
                             (let ([pos (field acc count)])
                               (when (< pos cap)
                                 (slice-set! out pos rid)
                                 (set-field! acc count (+! pos 1)))))]))))])
          (when (> stepped 0)
            (let ([next-n (field acc count)])
              (when (<= next-n cap)
                (recur next-n)))))))
    (field acc count)))

(define-fn (tx-index-cursor-reseek! [c : (Mut TxIndexCursor)]
                                    [tx : (Mut TxState)]
                                    [index-id : u32]
                                    [lo : (Ref Bytes)]
                                    [hi : (Ref Bytes)]
                                    [skip-offset : u64]
                                    [desc : bool]) -> Unit
  (tx-index-cursor-reseek-id! c tx index-id lo hi skip-offset desc #xFFFFFFFFFFFFFFFF))

(define-fn (tx-index-cursor-reseek-id! [c : (Mut TxIndexCursor)] [tx : (Mut TxState)]
                                       [index-id : u32] [lo : (Ref Bytes)] [hi : (Ref Bytes)]
                                       [skip-offset : u64] [desc : bool] [id : u64]) -> Unit
  (unless (or (field tx read-only)
              (and (< id (field tx idx-read-range-count))
                   (with-view ([rs tx -> idx-read-ranges] [ar tx -> idx-read-arena])
                     (idx-read-matches? rs ar id index-id lo hi #f))))
    (tx-record-idx-read-range! tx index-id lo hi))
  (if (not (field c is-cow))
      (with-view #:mut ([kc c -> cur])
        (kbtree-cursor-reseek! kc lo hi skip-offset desc))
      (with-view #:mut ([kc c -> cur])
        (with-view ([cv c -> cow-pager])
          (handle
            (kbtree-cursor-reseek-paged! kc lo hi skip-offset desc)
            [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)])))))

(define-fn (tx-index-cursor-reseek-all! [c : (Mut TxIndexCursor)]
                                        [tx : (Mut TxState)]
                                        [index-id : u32]
                                        [skip-offset : u64]
                                        [desc : bool]) -> Unit
  (unless (field tx read-only)
    (tx-record-idx-read-all! tx index-id))
  (if (not (field c is-cow))
      (with-view #:mut ([kc c -> cur])
        (kbtree-cursor-reseek-all! kc skip-offset desc))
      (with-view #:mut ([kc c -> cur])
        (with-view ([cv c -> cow-pager])
          (handle
            (kbtree-cursor-reseek-all-paged! kc skip-offset desc)
            [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)])))))

(define-fn (tx-index-cursor-leaf-gen [c : (Ref TxIndexCursor)]) -> u64 #:inline always
  (with-view ([kc c -> cur])
    (kbtree-cursor-leaf-gen kc)))

(define-fn (tx-index-cursor-clone-leaf [c : (Ref TxIndexCursor)]) -> KOptNode
  (with-view ([kc c -> cur])
    (kbtree-cursor-leaf-node kc)))

(define-fn (tx-index-cursor-next-kv! [c : (Mut TxIndexCursor)]
                                     [max-rows : u64]) -> u64
  #:effects (KEmitKvSpan)
  (if (not (field c is-cow))
      (with-view #:mut ([kc c -> cur])
        (kbtree-cursor-step-kv-batch! kc max-rows))
      (with-view #:mut ([kc c -> cur])
        (with-view ([cv c -> cow-pager])
          (handle
            (kbtree-cursor-step-kv-batch-paged! kc max-rows)
            [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)])))))

(define-fn (tx-index-cursor-scan-kv! [c : (Mut TxIndexCursor)]) -> u64
  #:effects (KScanKvSpan)
  (if (not (field c is-cow))
      (with-view #:mut ([kc c -> cur])
        (kbtree-cursor-scan-kv! kc))
      (with-view #:mut ([kc c -> cur])
        (with-view ([cv c -> cow-pager])
          (handle
            (kbtree-cursor-scan-kv-paged! kc)
            [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)])))))

(define-fn (tx-index-cursor-next-clustered-rows! [c : (Mut TxIndexCursor)]
                                                 [tx : (Mut TxState)]
                                                 [max-rows : u64]) -> u64
  #:effects (TableNotFound KEmitKvSpan)
  (let ([cid (field c clustered-idx-id)]
        [acc (EmitCountAcc 0)])
    (if (not (field c is-cow))
        (let ([pk (bytes-with-cap 64)])
          (let ([_n
                 (with-view #:mut ([kc c -> cur])
                   (handle
                     (kbtree-cursor-step-batch! kc max-rows)
                     [(KEmitKeySpan kb ko kl rid)
                      (when (and (>= rid 0) (<= (zext u64 rid) kl))
                        (let ([pko (zext u64 rid)])
                          (bytes-clear! pk)
                          (bytes-append-sub! pk kb (+ ko pko) (- kl pko))
                          (let ([_found
                                 (handle
                                   (tx-idx-get-span tx cid pk)
                                   [(KEmitValSpan vbuf voff vlen)
                                    (set-field! acc count (+ (field acc count) 1))
                                    (perform KEmitKvSpan pk 0 (bytes-len pk) vbuf voff vlen)])])
                            (void))))]))])
            (field acc count)))
        (with-view #:mut ([kc c -> cur])
          (with-view ([cv c -> cow-pager])
            (if (cow-vec-is-object? cv)
                (let ([batch (vec-new #:types (Bytes))])
                  (let ([_n
                         (handle
                           (kbtree-cursor-step-batch-paged! kc max-rows)
                           [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)]
                           [(KEmitKeySpan kb ko kl rid)
                            (when (and (>= rid 0) (<= (zext u64 rid) kl))
                              (let ([pko (zext u64 rid)])
                                (vec-push! batch (bytes-sub-copy kb (+ ko pko) (- kl pko)))))])])
                    (let ([bn (vec-len batch)])
                      (when (> bn 1)
                        (let-view ([sn (field tx snapshot)])
                          (obj-prefetch-idx-key-slice! sn cv cid batch 0)))
                      (loop ([i : u64 0]) #:invariant (<= i bn)
                        (when (< i bn)
                          (vec-with-ref #:types (Bytes Unit) batch i
                            (lambda ([pk : (Ref Bytes)])
                              (let ([_found
                                     (handle
                                       (tx-idx-get-span tx cid pk)
                                       [(KEmitValSpan vbuf voff vlen)
                                        (set-field! acc count (+ (field acc count) 1))
                                        (perform KEmitKvSpan pk 0 (bytes-len pk) vbuf voff vlen)])])
                                (void)))
                            (void))
                          (when (and (= i 0) (> bn 1))
                            (let-view ([sn (field tx snapshot)])
                              (obj-prefetch-idx-key-slice! sn cv cid batch 1)))
                          (recur (+ i 1)))))
                    (field acc count)))
                (let ([pk (bytes-with-cap 64)])
                  (let ([_n
                         (handle
                           (kbtree-cursor-step-batch-paged! kc max-rows)
                           [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)]
                           [(KEmitKeySpan kb ko kl rid)
                            (when (and (>= rid 0) (<= (zext u64 rid) kl))
                              (let ([pko (zext u64 rid)])
                                (bytes-clear! pk)
                                (bytes-append-sub! pk kb (+ ko pko) (- kl pko))
                                (let ([_found
                                       (handle
                                         (tx-idx-get-span tx cid pk)
                                         [(KEmitValSpan vbuf voff vlen)
                                          (set-field! acc count (+ (field acc count) 1))
                                          (perform KEmitKvSpan pk 0 (bytes-len pk) vbuf voff vlen)])])
                                  (void))))])])
                    (field acc count)))))))))

(define-fn (tx-index-cursor-scan-clustered-rows! [c : (Mut TxIndexCursor)]
                                                 [tx : (Mut TxState)]) -> u64
  #:effects (TableNotFound KScanKvSpan)
  (let ([cid (field c clustered-idx-id)]
        [acc (EmitCountAcc 0)]
        [pk  (bytes-with-cap 64)])
    (if (not (field c is-cow))
        (with-view #:mut ([kc c -> cur])
          (with-view ([fkr c -> fast-kroot])
            (match fkr
              [(KSomeNode kroot)
               (let ([_n
                      (handle
                        (kbtree-cursor-scan! kc)
                        [(KScanKeySpan kb ko kl rid)
                         (if (and (>= rid 0) (<= (zext u64 rid) kl))
                             (let ([pko (zext u64 rid)]
                                   [cont-box (EmitCountAcc 1)])
                               (bytes-clear! pk)
                               (bytes-append-sub! pk kb (+ ko pko) (- kl pko))
                               (let ([_found
                                      (handle
                                        (kbtree-get-span-untracked kroot pk)
                                        [(KEmitValSpan vbuf voff vlen)
                                         (set-field! acc count (+ (field acc count) 1))
                                         (unless (perform KScanKvSpan pk 0 (bytes-len pk) vbuf voff vlen)
                                           (set-field! cont-box count 0))])])
                                 (!= (field cont-box count) 0)))
                             #t)])])
                 (field acc count))]
              [(KNoNode)
               (let ([_n
                      (handle
                        (kbtree-cursor-scan! kc)
                        [(KScanKeySpan kb ko kl rid)
                         (if (and (>= rid 0) (<= (zext u64 rid) kl))
                             (let ([pko (zext u64 rid)]
                                   [cont-box (EmitCountAcc 1)])
                               (bytes-clear! pk)
                               (bytes-append-sub! pk kb (+ ko pko) (- kl pko))
                               (let ([_found
                                      (handle
                                        (tx-idx-get-span tx cid pk)
                                        [(KEmitValSpan vbuf voff vlen)
                                         (set-field! acc count (+ (field acc count) 1))
                                         (unless (perform KScanKvSpan pk 0 (bytes-len pk) vbuf voff vlen)
                                           (set-field! cont-box count 0))])])
                                 (!= (field cont-box count) 0)))
                             #t)])])
                 (field acc count))])))
        (with-view #:mut ([kc c -> cur])
          (with-view ([cv c -> cow-pager])
            (let ([_n
                   (handle
                     (kbtree-cursor-scan-paged! kc)
                     [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)]
                     [(KScanKeySpan kb ko kl rid)
                      (if (and (>= rid 0) (<= (zext u64 rid) kl))
                          (let ([pko (zext u64 rid)]
                                [cont-box (EmitCountAcc 1)])
                            (bytes-clear! pk)
                            (bytes-append-sub! pk kb (+ ko pko) (- kl pko))
                            (let ([_found
                                   (handle
                                     (tx-idx-get-span tx cid pk)
                                     [(KEmitValSpan vbuf voff vlen)
                                      (set-field! acc count (+ (field acc count) 1))
                                      (unless (perform KScanKvSpan pk 0 (bytes-len pk) vbuf voff vlen)
                                        (set-field! cont-box count 0))])])
                              (!= (field cont-box count) 0)))
                          #t)])])
              (field acc count)))))))

(define-fn (tx-index-cursor-next-keys! [c : (Mut TxIndexCursor)]
                                       [max-rows : u64]) -> u64
  #:effects (KEmitKeySpan)
  (if (not (field c is-cow))
      (with-view #:mut ([kc c -> cur])
        (kbtree-cursor-step-batch! kc max-rows))
      (with-view #:mut ([kc c -> cur])
        (with-view ([cv c -> cow-pager])
          (handle
            (kbtree-cursor-step-batch-paged! kc max-rows)
            [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)])))))

(define-fn (tx-index-cursor-next-rows! [c : (Mut TxIndexCursor)]
                                       [tx : (Mut TxState)]
                                       [max-rows : u64]) -> u64
  #:effects (TableNotFound EmitKvSpan)
  (let ([tid (field c table-id)]
        [acc (EmitCountAcc 0)])
    (if (not (field c is-cow))
        (let ([_n
               (with-view #:mut ([kc c -> cur])
                 (handle
                   (kbtree-cursor-step-batch! kc max-rows)
                   [(KEmitKeySpan _kb _ko _kl rid)
                    (let ([_found
                           (handle
                             (tx-get-span tx tid rid)
                             [(EmitValSpan buf off len)
                              (set-field! acc count (+ (field acc count) 1))
                              (perform EmitKvSpan rid buf off len)])])
                      (void))]))])
          (field acc count))
        (with-view #:mut ([kc c -> cur])
          (with-view ([cv c -> cow-pager])
            (if (cow-vec-is-object? cv)
                (let ([batch (vec-new #:types (i64))])
                  (let ([_n
                         (handle
                           (kbtree-cursor-step-batch-paged! kc max-rows)
                           [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)]
                           [(KEmitKeySpan _kb _ko _kl rid)
                            (vec-push! batch rid)])])
                    (let ([bn (vec-len batch)])
                      (when (> bn 1)
                        (let-view ([sn (field tx snapshot)])
                          (obj-prefetch-rowid-slice! sn cv tid batch 0)))
                      (loop ([i : u64 0]) #:invariant (<= i bn)
                        (when (< i bn)
                          (let ([rid (vec-with-slice #:types (i64 i64) batch
                                       (lambda ([s : (Ref (Slice i64 m))] [m : u64])
                                         (if (< i m) (slice-ref s i) 0)))])
                            (let ([_found
                                   (handle
                                     (tx-get-span tx tid rid)
                                     [(EmitValSpan buf off len)
                                      (set-field! acc count (+ (field acc count) 1))
                                      (perform EmitKvSpan rid buf off len)])])
                              (void))
                            (when (and (= i 0) (> bn 1))
                              (let-view ([sn (field tx snapshot)])
                                (obj-prefetch-rowid-slice! sn cv tid batch 1))))
                          (recur (+ i 1)))))
                    (field acc count)))
                (let ([_n
                       (handle
                         (kbtree-cursor-step-batch-paged! kc max-rows)
                         [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)]
                         [(KEmitKeySpan _kb _ko _kl rid)
                          (let ([_found
                                 (handle
                                   (tx-get-span tx tid rid)
                                   [(EmitValSpan buf off len)
                                    (set-field! acc count (+ (field acc count) 1))
                                    (perform EmitKvSpan rid buf off len)])])
                            (void))])])
                  (field acc count))))))))

(define-fn (tx-index-cursor-valid? [c : (Ref TxIndexCursor)]) -> bool
  (with-view ([kc c -> cur])
    (kbtree-cursor-valid? kc)))

(define-fn (tx-index-cursor-scan-keys! [c : (Mut TxIndexCursor)]) -> u64
  #:effects (KScanKeySpan)
  (if (not (field c is-cow))
      (with-view #:mut ([kc c -> cur])
        (kbtree-cursor-scan! kc))
      (with-view #:mut ([kc c -> cur])
        (with-view ([cv c -> cow-pager])
          (handle
            (kbtree-cursor-scan-paged! kc)
            [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)])))))

(define-fn (tx-index-cursor-scan-rows! [c : (Mut TxIndexCursor)]
                                       [tx : (Mut TxState)]) -> u64
  #:effects (TableNotFound ScanKvSpan)
  (let ([tid (field c table-id)]
        [acc (EmitCountAcc 0)])
    (if (not (field c is-cow))
        (with-view #:mut ([kc c -> cur])
          (with-view ([fr c -> fast-root])
            (match fr
              [(SomeNode troot)
               (let ([_n
                      (handle
                        (kbtree-cursor-scan! kc)
                        [(KScanKeySpan _kb _ko _kl rid)
                         (let ([cont-box (EmitCountAcc 1)])
                           (let ([_found
                                  (handle
                                    (btree-get-span-untracked troot rid)
                                    [(EmitValSpan buf off len)
                                     (set-field! acc count (+ (field acc count) 1))
                                     (unless (perform ScanKvSpan rid buf off len)
                                       (set-field! cont-box count 0))])])
                             (!= (field cont-box count) 0)))])])
                 (field acc count))]
              [(NoNode)
               (let ([_n
                      (handle
                        (kbtree-cursor-scan! kc)
                        [(KScanKeySpan _kb _ko _kl rid)
                         (let ([cont-box (EmitCountAcc 1)])
                           (let ([_found
                                  (handle
                                    (tx-get-span tx tid rid)
                                    [(EmitValSpan buf off len)
                                     (set-field! acc count (+ (field acc count) 1))
                                     (unless (perform ScanKvSpan rid buf off len)
                                       (set-field! cont-box count 0))])])
                             (!= (field cont-box count) 0)))])])
                 (field acc count))])))
        (with-view #:mut ([kc c -> cur])
          (with-view ([cv c -> cow-pager])
            (let ([_n
                   (handle
                     (kbtree-cursor-scan-paged! kc)
                     [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)]
                     [(KScanKeySpan _kb _ko _kl rid)
                      (let ([cont-box (EmitCountAcc 1)])
                        (let ([_found
                               (handle
                                 (tx-get-span tx tid rid)
                                 [(EmitValSpan buf off len)
                                  (set-field! acc count (+ (field acc count) 1))
                                  (unless (perform ScanKvSpan rid buf off len)
                                    (set-field! cont-box count 0))])])
                          (!= (field cont-box count) 0)))])])
              (field acc count)))))))

;; SSI-tracked O(log N) secondary-index range edge lookup (MIN / next-key-ge / MAX).
(define-fn (tx-idx-range-edge-span [tx : (Mut TxState)]
                                   [index-id : u32]
                                   [lo : (Ref Bytes)]
                                   [hi : (Ref Bytes)]
                                   [want-last : bool]) -> bool
  #:effects (TableNotFound KEmitKeySpan)
  (let ([ro    (field tx read-only)]
        [dirty (or (field (tx-get-index-trunc tx index-id) truncated)
                   (and (> (field tx idx-write-count) 0)
                        (let-view ([di (field tx dirty-indexes)])
                          (> (dirty-count-get di index-id) 0))))])
    (if (not dirty)
        (begin
          (unless (let-view ([sn (field tx snapshot)])
                    (db-root-index-active? sn index-id))
            (perform TableNotFound))
          (unless ro
            (tx-record-idx-read-range! tx index-id lo hi))
          (if (not (tx-is-cow? tx))
              (let-view ([sn (field tx snapshot)])
                (db-root-idx-range-edge-span sn index-id lo hi want-last))
              (with-view ([sn (field tx snapshot)]
                          [cv (field tx cow-pager)])
                (handle
                  (db-root-idx-range-edge-span-paged sn index-id lo hi want-last)
                  [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)]))))
        (let ([merged (tx-get-idx-overlay! tx index-id)])
          (unless ro
            (tx-record-idx-read-range! tx index-id lo hi))
          (if (not (tx-is-cow? tx))
              (kbtree-range-edge-span merged lo hi want-last)
              (let-view ([cv (field tx cow-pager)])
                (handle
                  (kbtree-range-edge-span-paged merged lo hi want-last)
                  [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)])))))))

;; Untracked live 16-quantile secondary-index NDV / fanout / skew sampler (NEVER adds SSI locks!).
(define-fn (tx-idx-sample-stats [tx : (Mut TxState)]
                                [index-id : u32]
                                [col0-desc : bool]) -> IdxSampleStats
  (let ([tm    (tx-get-index-trunc tx index-id)]
        [dirty (and (> (field tx idx-write-count) 0)
                    (let-view ([di (field tx dirty-indexes)])
                      (> (dirty-count-get di index-id) 0)))])
    (cond
      [(and (not (field tm truncated)) (not dirty))
       (if (not (tx-is-cow? tx))
           (let-view ([sn (field tx snapshot)])
             (db-root-idx-sample-stats sn index-id col0-desc))
           (with-view ([sn (field tx snapshot)]
                       [cv (field tx cow-pager)])
             (handle
               (db-root-idx-sample-stats-paged sn index-id col0-desc)
               [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)])))]
      [(and (field tm truncated)
            (<= (let-view ([iws (field tx idx-writes)]) (vec-len iws)) (field tm idx-mark)))
       (if (let-view ([sn (field tx snapshot)])
             (db-root-index-active? sn index-id))
           (IdxSampleStats #t 0 0 100 0)
           (IdxSampleStats #f 0 0 100 0))]
      [else
       (handle
         (let ([ov (tx-get-idx-overlay! tx index-id)])
           (if (not (tx-is-cow? tx))
               (kbtree-sample-stats ov col0-desc)
               (let-view ([cv (field tx cow-pager)])
                 (handle
                   (kbtree-sample-stats-paged ov col0-desc)
                   [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)]))))
         [(TableNotFound) (IdxSampleStats #f 0 0 100 0)])])))

;; ============================================================================
;; Transactional Reads & Range Scans (Primary Tables & Secondary Indexes)
;; ============================================================================

;; Point read merging O(1) private write-set OVER immutable snapshot.
(define-fn (tx-get [tx : (Mut TxState)] [table-id : u32] [key : i64]) -> OptBytes
  #:effects (TableNotFound)
  (unless (let-view ([sn (field tx snapshot)])
            (db-root-table-active? sn table-id))
    (perform TableNotFound))
  (match (tx-lookup-write tx table-id key)
    [(WriteHitDeleted) (NoBytes)]
    [(WriteHitPos idx)
     (let-view ([ws (field tx writes)])
       (vec-with-ref ws idx
         (lambda ([e : (Ref WriteEntry)])
           (with-view ([v e -> (field val)])
             (SomeBytes (bytes-clone v))))
         (NoBytes)))]
    [(WriteMiss)
     (let ([tree (let-view ([sn (field tx snapshot)])
                   (db-root-clone-table-tree sn table-id))])
       (if (not (tx-is-cow? tx))
           (if (field tx read-only)
               (handle
                 (btree-get tree key)
                 [(Track _k) (void)])
               (handle
                 (btree-get tree key)
                 [(Track k) (tx-record-read-key! tx table-id k)]))
           (if (field tx read-only)
               (let-view ([cv (field tx cow-pager)])
                 (handle
                   (btree-get-paged tree key)
                   [(Track _k) (void)]
                   [(LoadBNode pid txid) (cow-vec-load-bnode cv pid txid)]))
               (let ([tk (TrackedKey #f 0)])
                 (let ([res
                        (let-view ([cv (field tx cow-pager)])
                          (handle
                            (btree-get-paged tree key)
                            [(Track k)
                             (set-field! tk has #t)
                             (set-field! tk key k)]
                            [(LoadBNode pid txid) (cow-vec-load-bnode cv pid txid)]))])
                   (when (field tk has)
                     (tx-record-read-key! tx table-id (field tk key)))
                   res)))))]))

;; Range scan merging snapshot B+Tree with incremental per-table overlay.
(define-fn (tx-scan-range [tx : (Mut TxState)] [table-id : u32] [lo : i64] [hi : i64]) -> Unit
  #:effects (TableNotFound EmitKv)
  (let ([ro    (field tx read-only)]
        [dirty (or (field (tx-get-table-trunc tx table-id) truncated)
                   (and (> (field tx write-count) 0)
                        (let-view ([dt (field tx dirty-tables)])
                          (> (dirty-count-get dt table-id) 0))))])
    (let ([merged (if dirty
                      (tx-get-table-overlay! tx table-id)
                      (let-view ([sn (field tx snapshot)])
                        (db-root-clone-table-tree sn table-id)))])
      (if (not (tx-is-cow? tx))
          (if ro
              (handle
                (btree-scan-range merged lo hi)
                [(TrackRange _l _h) (void)])
              (handle
                (btree-scan-range merged lo hi)
                [(TrackRange l h) (tx-record-read-range! tx table-id l h)]))
          (if ro
              (let-view ([cv (field tx cow-pager)])
                (handle
                  (btree-scan-range-paged merged lo hi)
                  [(TrackRange _l _h) (void)]
                  [(LoadBNode pid txid) (cow-vec-load-bnode cv pid txid)]))
              (let ([tr (TrackedRange #f 0 0)])
                (let-view ([cv (field tx cow-pager)])
                  (handle
                    (btree-scan-range-paged merged lo hi)
                    [(TrackRange l h)
                     (set-field! tr has #t)
                     (set-field! tr lo l)
                     (set-field! tr hi h)]
                    [(LoadBNode pid txid) (cow-vec-load-bnode cv pid txid)]))
                (when (field tr has)
                  (tx-record-read-range! tx table-id (field tr lo) (field tr hi)))))))))

(define-fn (tx-scan-all [tx : (Mut TxState)] [table-id : u32]) -> Unit
  #:effects (TableNotFound EmitKv)
  (tx-scan-range tx table-id -9223372036854775808 9223372036854775807))

;; POSIX-only non-suspending snapshot point lookup (safe inside outer `with-epoch` scan).
(define-fn (tx-snapshot-get-span-posix [tx : (Mut TxState)] [table-id : u32] [key : i64]) -> bool
  #:effects (EmitValSpan TableNotFound)
  (if (field tx read-only)
      (with-view ([sn (field tx snapshot)]
                  [cv (field tx cow-pager)])
        (handle
          (db-root-get-span-untracked-paged sn table-id key)
          [(LoadBNode pid txid) (cow-vec-load-bnode-posix cv pid txid)]))
      (let ([tk (TrackedKey #f 0)])
        (let ([found
               (with-view ([sn (field tx snapshot)]
                           [cv (field tx cow-pager)])
                 (handle
                   (db-root-get-span-paged sn table-id key)
                   [(Track k)
                    (set-field! tk has #t)
                    (set-field! tk key k)]
                   [(LoadBNode pid txid) (cow-vec-load-bnode-posix cv pid txid)]))])
          (when (field tk has)
            (tx-record-read-key! tx table-id (field tk key)))
          found))))

(define-fn (tx-get-span-posix [tx : (Mut TxState)] [table-id : u32] [key : i64]) -> bool
  #:effects (EmitValSpan TableNotFound)
  (let ([dirty (or (field (tx-get-table-trunc tx table-id) truncated)
                   (and (> (field tx write-count) 0)
                        (let-view ([dt (field tx dirty-tables)])
                          (> (dirty-count-get dt table-id) 0))))])
    (when dirty
      (unless (let-view ([sn (field tx snapshot)])
                (db-root-table-active? sn table-id))
        (perform TableNotFound)))
    (match (if dirty (tx-lookup-write tx table-id key) (WriteMiss))
      [(WriteHitDeleted) #f]
      [(WriteHitPos idx)
       (let-view ([ws (field tx writes)])
         (vec-with-ref ws idx
           (lambda ([e : (Ref WriteEntry)])
             (with-view ([v e -> (field val)])
               (perform EmitValSpan v 0 (bytes-len v)))
             #t)
           #f))]
      [(WriteMiss) (tx-snapshot-get-span-posix tx table-id key)])))

;; Read from the immutable snapshot after excluding a private put or deletion.
(define-fn (tx-snapshot-get-span [tx : (Mut TxState)] [table-id : u32] [key : i64]) -> bool
  #:effects (EmitValSpan TableNotFound)
  (cond
    [(not (tx-is-cow? tx))
     (if (field tx read-only)
         (let-view ([sn (field tx snapshot)])
           (db-root-get-span-untracked sn table-id key))
         (let ([tk (TrackedKey #f 0)])
           (let ([found
                  (let-view ([sn (field tx snapshot)])
                    (handle
                      (db-root-get-span sn table-id key)
                      [(Track k)
                       (set-field! tk has #t)
                       (set-field! tk key k)]))])
             (when (field tk has)
               (tx-record-read-key! tx table-id (field tk key)))
             found)))]
    [(not (tx-is-object? tx))
     (tx-snapshot-get-span-posix tx table-id key)]
    [else
     (if (field tx read-only)
         (with-view ([sn (field tx snapshot)]
                     [cv (field tx cow-pager)])
           (handle
             (db-root-get-span-untracked-paged sn table-id key)
             [(LoadBNode pid txid) (cow-vec-load-bnode cv pid txid)]))
         (let ([tk (TrackedKey #f 0)])
           (let ([found
                  (with-view ([sn (field tx snapshot)]
                              [cv (field tx cow-pager)])
                    (handle
                      (db-root-get-span-paged sn table-id key)
                      [(Track k)
                       (set-field! tk has #t)
                       (set-field! tk key k)]
                      [(LoadBNode pid txid) (cow-vec-load-bnode cv pid txid)]))])
             (when (field tk has)
               (tx-record-read-key! tx table-id (field tk key)))
             found)))]))

;; A private row remains owned by the log throughout the effect call. Its
;; position is only used while the transaction is exclusively borrowed here.
;; Report the origin so an UPDATE may elide an identical private overwrite
;; without ever skipping the first write against the shared snapshot.
(define-fn (tx-get-span-source [tx : (Mut TxState)] [table-id : u32] [key : i64]) -> i32
  #:effects (EmitValSpan TableNotFound)
  (let ([dirty (or (field (tx-get-table-trunc tx table-id) truncated)
                   (and (> (field tx write-count) 0)
                        (let-view ([dt (field tx dirty-tables)])
                          (> (dirty-count-get dt table-id) 0))))])
    (when dirty
      (unless (let-view ([sn (field tx snapshot)])
                (db-root-table-active? sn table-id))
        (perform TableNotFound)))
    (match (if dirty (tx-lookup-write tx table-id key) (WriteMiss))
      [(WriteHitDeleted) 0]
      [(WriteHitPos idx)
       (let-view ([ws (field tx writes)])
         (vec-with-ref ws idx
           (lambda ([e : (Ref WriteEntry)])
             (with-view ([v e -> (field val)])
               (perform EmitValSpan v 0 (bytes-len v)))
             2)
           0))]
      [(WriteMiss) (if (tx-snapshot-get-span tx table-id key) 1 0)])))

(define-fn (tx-get-span [tx : (Mut TxState)] [table-id : u32] [key : i64]) -> bool
  #:effects (EmitValSpan TableNotFound)
  (> (tx-get-span-source tx table-id key) 0))

;; POSIX-only non-suspending snapshot clustered-PK point lookup.
(define-fn (tx-idx-snapshot-get-span-posix [tx : (Mut TxState)] [index-id : u32] [key : (Ref Bytes)]) -> bool
  #:effects (KEmitValSpan TableNotFound)
  (unless (field tx read-only)
    (tx-record-idx-read-range! tx index-id key key))
  (with-view ([sn (field tx snapshot)]
              [cv (field tx cow-pager)])
    (handle
      (db-root-idx-get-span-untracked-paged sn index-id key)
      [(LoadKBNode pid txid) (cow-vec-load-kbnode-posix cv pid txid)])))

(define-fn (tx-idx-get-span-posix [tx : (Mut TxState)] [index-id : u32] [key : (Ref Bytes)]) -> bool
  #:effects (KEmitValSpan TableNotFound)
  (let ([dirty (or (field (tx-get-index-trunc tx index-id) truncated)
                   (and (> (field tx idx-write-count) 0)
                        (let-view ([di (field tx dirty-indexes)])
                          (> (dirty-count-get di index-id) 0))))])
    (when dirty
      (unless (let-view ([sn (field tx snapshot)])
                (db-root-index-active? sn index-id))
        (perform TableNotFound)))
    (match (if dirty (tx-lookup-idx-write tx index-id key) (WriteMiss))
      [(WriteHitDeleted) #f]
      [(WriteHitPos idx)
       (let-view ([iws (field tx idx-writes)])
         (vec-with-ref iws idx
           (lambda ([e : (Ref IdxWriteEntry)])
             (with-view ([v e -> (field val)])
               (perform KEmitValSpan v 0 (bytes-len v)))
             #t)
           #f))]
      [(WriteMiss) (tx-idx-snapshot-get-span-posix tx index-id key)])))

(define-fn (tx-idx-snapshot-get-span [tx : (Mut TxState)] [index-id : u32] [key : (Ref Bytes)]) -> bool
  #:effects (KEmitValSpan TableNotFound)
  (unless (let-view ([sn (field tx snapshot)])
            (db-root-index-active? sn index-id))
    (perform TableNotFound))
  (unless (field tx read-only)
    (tx-record-idx-read-range! tx index-id key key))
  (cond
    [(not (tx-is-cow? tx))
     (let-view ([sn (field tx snapshot)])
       (db-root-idx-get-span-untracked sn index-id key))]
    [(not (tx-is-object? tx))
     (with-view ([sn (field tx snapshot)]
                 [cv (field tx cow-pager)])
       (handle
         (db-root-idx-get-span-untracked-paged sn index-id key)
         [(LoadKBNode pid txid) (cow-vec-load-kbnode-posix cv pid txid)]))]
    [else
     (with-view ([sn (field tx snapshot)]
                 [cv (field tx cow-pager)])
       (handle
         (db-root-idx-get-span-untracked-paged sn index-id key)
         [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)]))]))

;; Clustered PK point get reporting origin: 0 = absent, 1 = snapshot, 2 = private write log.
(define-fn (tx-idx-get-span-source [tx : (Mut TxState)] [index-id : u32] [key : (Ref Bytes)]) -> i32
  #:effects (KEmitValSpan TableNotFound)
  (let ([dirty (or (field (tx-get-index-trunc tx index-id) truncated)
                   (and (> (field tx idx-write-count) 0)
                        (let-view ([di (field tx dirty-indexes)])
                          (> (dirty-count-get di index-id) 0))))])
    (when dirty
      (unless (let-view ([sn (field tx snapshot)])
                (db-root-index-active? sn index-id))
        (perform TableNotFound)))
    (match (if dirty (tx-lookup-idx-write tx index-id key) (WriteMiss))
      [(WriteHitDeleted) 0]
      [(WriteHitPos idx)
       (let-view ([iws (field tx idx-writes)])
         (vec-with-ref iws idx
           (lambda ([e : (Ref IdxWriteEntry)])
             (with-view ([v e -> (field val)])
               (perform KEmitValSpan v 0 (bytes-len v)))
             2)
           0))]
      [(WriteMiss) (if (tx-idx-snapshot-get-span tx index-id key) 1 0)])))

(define-fn (tx-idx-get-span [tx : (Mut TxState)] [index-id : u32] [key : (Ref Bytes)]) -> bool
  #:effects (KEmitValSpan TableNotFound)
  (> (tx-idx-get-span-source tx index-id key) 0))

;; Exact O(log N) existence check for clustered PKs (tracks `[key, key]` SSI range, never touches max-key!).
(define-fn (tx-idx-has-key? [tx : (Mut TxState)] [index-id : u32] [key : (Ref Bytes)]) -> bool
  #:effects (TableNotFound)
  (handle
    (tx-idx-get-span tx index-id key)
    [(KEmitValSpan _vb _vo _vl) (void)]))

;; Transactional clustered PK range KV scan (zero-copy `KEmitKvSpan`, exact `[lo, hi]` SSI tracking).
(define-fn (tx-idx-scan-kv-span-id [tx : (Mut TxState)] [index-id : u32]
                                   [lo : (Ref Bytes)] [hi : (Ref Bytes)] [id : u64]) -> Unit
  #:effects (TableNotFound KEmitKvSpan)
  (let ([tracked  (or (field tx read-only)
                      (and (< id (field tx idx-read-range-count))
                           (with-view ([rs tx -> idx-read-ranges] [ar tx -> idx-read-arena])
                             (idx-read-matches? rs ar id index-id lo hi #f))))]
        [del-only (tx-idx-delete-only? tx index-id)]
        [dirty    (or (field (tx-get-index-trunc tx index-id) truncated)
                      (and (> (field tx idx-write-count) 0)
                           (let-view ([di (field tx dirty-indexes)])
                             (> (dirty-count-get di index-id) 0))))])
    (cond
      [(not dirty)
       (unless (let-view ([sn (field tx snapshot)])
                 (db-root-index-active? sn index-id))
         (perform TableNotFound))
       (unless tracked
         (tx-record-idx-read-range! tx index-id lo hi))
       (if (not (tx-is-cow? tx))
           (let-view ([sn (field tx snapshot)])
             (db-root-idx-scan-kv-span-untracked sn index-id lo hi))
           (with-view ([sn (field tx snapshot)]
                       [cv (field tx cow-pager)])
             (handle
               (db-root-idx-scan-kv-span-untracked-paged sn index-id lo hi)
               [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)])))]
      [del-only
       (let ([snap-tree (let-view ([sn (field tx snapshot)])
                          (db-root-clone-index-tree sn index-id))])
         (unless tracked
           (tx-record-idx-read-range! tx index-id lo hi))
         (if (not (tx-is-cow? tx))
             (handle
               (kbtree-scan-kv-span-untracked snap-tree lo hi)
               [(KEmitKvSpan kb ko kl vb vo vl)
                (unless (tx-idx-key-deleted-span? tx index-id kb ko kl)
                  (perform KEmitKvSpan kb ko kl vb vo vl))])
             (let ([cv (let-view ([c (field tx cow-pager)]) (cow-vec-clone c))])
               (handle
                 (kbtree-scan-kv-span-untracked-paged snap-tree lo hi)
                 [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)]
                 [(KEmitKvSpan kb ko kl vb vo vl)
                  (unless (tx-idx-key-deleted-span? tx index-id kb ko kl)
                    (perform KEmitKvSpan kb ko kl vb vo vl))]))))]
      [else
       (let ([merged (tx-get-idx-overlay! tx index-id)])
         (unless tracked
           (tx-record-idx-read-range! tx index-id lo hi))
         (if (not (tx-is-cow? tx))
             (kbtree-scan-kv-span-untracked merged lo hi)
             (let-view ([cv (field tx cow-pager)])
               (handle
                 (kbtree-scan-kv-span-untracked-paged merged lo hi)
                 [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)]))))])))

(define-fn (tx-idx-scan-kv-span [tx : (Mut TxState)] [index-id : u32]
                                [lo : (Ref Bytes)] [hi : (Ref Bytes)]) -> Unit
  #:effects (TableNotFound KEmitKvSpan)
  (tx-idx-scan-kv-span-id tx index-id lo hi #xFFFFFFFFFFFFFFFF))

;; Transactional clustered PK full-table KV scan (unbounded, exact `unbounded-hi` SSI tracking).
(define-fn (tx-idx-scan-all-kv-span [tx : (Mut TxState)] [index-id : u32]) -> Unit
  #:effects (TableNotFound KEmitKvSpan)
  (let ([ro       (field tx read-only)]
        [del-only (tx-idx-delete-only? tx index-id)]
        [dirty    (or (field (tx-get-index-trunc tx index-id) truncated)
                      (and (> (field tx idx-write-count) 0)
                           (let-view ([di (field tx dirty-indexes)])
                             (> (dirty-count-get di index-id) 0))))])
    (cond
      [(not dirty)
       (unless (let-view ([sn (field tx snapshot)])
                 (db-root-index-active? sn index-id))
         (perform TableNotFound))
       (unless ro
         (tx-record-idx-read-all! tx index-id))
       (if (not (tx-is-cow? tx))
           (let-view ([sn (field tx snapshot)])
             (db-root-idx-scan-all-kv-span-untracked sn index-id))
           (with-view ([sn (field tx snapshot)]
                       [cv (field tx cow-pager)])
             (handle
               (db-root-idx-scan-all-kv-span-untracked-paged sn index-id)
               [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)])))]
      [del-only
       (let ([snap-tree (let-view ([sn (field tx snapshot)])
                          (db-root-clone-index-tree sn index-id))])
         (unless ro
           (tx-record-idx-read-all! tx index-id))
         (if (not (tx-is-cow? tx))
             (handle
               (kbtree-scan-all-kv-span-untracked snap-tree)
               [(KEmitKvSpan kb ko kl vb vo vl)
                (unless (tx-idx-key-deleted-span? tx index-id kb ko kl)
                  (perform KEmitKvSpan kb ko kl vb vo vl))])
             (let ([cv (let-view ([c (field tx cow-pager)]) (cow-vec-clone c))])
               (handle
                 (kbtree-scan-all-kv-span-untracked-paged snap-tree)
                 [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)]
                 [(KEmitKvSpan kb ko kl vb vo vl)
                  (unless (tx-idx-key-deleted-span? tx index-id kb ko kl)
                    (perform KEmitKvSpan kb ko kl vb vo vl))]))))]
      [else
       (let ([merged (tx-get-idx-overlay! tx index-id)])
         (unless ro
           (tx-record-idx-read-all! tx index-id))
         (if (not (tx-is-cow? tx))
             (kbtree-scan-all-kv-span-untracked merged)
             (let-view ([cv (field tx cow-pager)])
               (handle
                 (kbtree-scan-all-kv-span-untracked-paged merged)
                 [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)]))))])))

(define-fn (tx-idx-scan-kv-offset-span [tx : (Mut TxState)] [index-id : u32]
                                       [lo : (Ref Bytes)] [hi : (Ref Bytes)]
                                       [offset : u64] [limit : u64]) -> u64
  #:effects (TableNotFound KEmitKvSpan)
  (let ([ro    (field tx read-only)]
        [dirty (or (field (tx-get-index-trunc tx index-id) truncated)
                   (and (> (field tx idx-write-count) 0)
                        (let-view ([di (field tx dirty-indexes)])
                          (> (dirty-count-get di index-id) 0))))])
    (if (not dirty)
        (begin
          (unless (let-view ([sn (field tx snapshot)])
                    (db-root-index-active? sn index-id))
            (perform TableNotFound))
          (unless ro
            (tx-record-idx-read-range! tx index-id lo hi))
          (if (not (tx-is-cow? tx))
              (let-view ([sn (field tx snapshot)])
                (db-root-idx-scan-kv-offset-span sn index-id lo hi offset limit))
              (with-view ([sn (field tx snapshot)]
                          [cv (field tx cow-pager)])
                (handle
                  (db-root-idx-scan-kv-offset-span-paged sn index-id lo hi offset limit)
                  [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)]))))
        (let ([merged (tx-get-idx-overlay! tx index-id)])
          (unless ro
            (tx-record-idx-read-range! tx index-id lo hi))
          (if (not (tx-is-cow? tx))
              (kbtree-scan-kv-offset-span merged lo hi offset limit)
              (let-view ([cv (field tx cow-pager)])
                (handle
                  (kbtree-scan-kv-offset-span-paged merged lo hi offset limit)
                  [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)])))))))

(define-fn (tx-idx-scan-kv-offset-desc-span [tx : (Mut TxState)] [index-id : u32]
                                            [lo : (Ref Bytes)] [hi : (Ref Bytes)]
                                            [offset : u64] [limit : u64]) -> u64
  #:effects (TableNotFound KEmitKvSpan)
  (let ([ro    (field tx read-only)]
        [dirty (or (field (tx-get-index-trunc tx index-id) truncated)
                   (and (> (field tx idx-write-count) 0)
                        (let-view ([di (field tx dirty-indexes)])
                          (> (dirty-count-get di index-id) 0))))])
    (if (not dirty)
        (begin
          (unless (let-view ([sn (field tx snapshot)])
                    (db-root-index-active? sn index-id))
            (perform TableNotFound))
          (unless ro
            (tx-record-idx-read-range! tx index-id lo hi))
          (if (not (tx-is-cow? tx))
              (let-view ([sn (field tx snapshot)])
                (db-root-idx-scan-kv-offset-desc-span sn index-id lo hi offset limit))
              (with-view ([sn (field tx snapshot)]
                          [cv (field tx cow-pager)])
                (handle
                  (db-root-idx-scan-kv-offset-desc-span-paged sn index-id lo hi offset limit)
                  [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)]))))
        (let ([merged (tx-get-idx-overlay! tx index-id)])
          (unless ro
            (tx-record-idx-read-range! tx index-id lo hi))
          (if (not (tx-is-cow? tx))
              (kbtree-scan-kv-offset-desc-span merged lo hi offset limit)
              (let-view ([cv (field tx cow-pager)])
                (handle
                  (kbtree-scan-kv-offset-desc-span-paged merged lo hi offset limit)
                  [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)])))))))

(define-fn (tx-idx-scan-all-kv-offset-span [tx : (Mut TxState)] [index-id : u32]
                                           [offset : u64] [limit : u64]) -> u64
  #:effects (TableNotFound KEmitKvSpan)
  (let ([ro    (field tx read-only)]
        [dirty (or (field (tx-get-index-trunc tx index-id) truncated)
                   (and (> (field tx idx-write-count) 0)
                        (let-view ([di (field tx dirty-indexes)])
                          (> (dirty-count-get di index-id) 0))))])
    (if (not dirty)
        (begin
          (unless (let-view ([sn (field tx snapshot)])
                    (db-root-index-active? sn index-id))
            (perform TableNotFound))
          (unless ro
            (tx-record-idx-read-all! tx index-id))
          (if (not (tx-is-cow? tx))
              (let-view ([sn (field tx snapshot)])
                (db-root-idx-scan-all-kv-offset-span sn index-id offset limit))
              (with-view ([sn (field tx snapshot)]
                          [cv (field tx cow-pager)])
                (handle
                  (db-root-idx-scan-all-kv-offset-span-paged sn index-id offset limit)
                  [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)]))))
        (let ([merged (tx-get-idx-overlay! tx index-id)])
          (unless ro
            (tx-record-idx-read-all! tx index-id))
          (if (not (tx-is-cow? tx))
              (kbtree-scan-all-kv-offset-span merged offset limit)
              (let-view ([cv (field tx cow-pager)])
                (handle
                  (kbtree-scan-all-kv-offset-span-paged merged offset limit)
                  [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)])))))))

(define-fn (tx-idx-scan-all-kv-offset-desc-span [tx : (Mut TxState)] [index-id : u32]
                                                [offset : u64] [limit : u64]) -> u64
  #:effects (TableNotFound KEmitKvSpan)
  (let ([ro    (field tx read-only)]
        [dirty (or (field (tx-get-index-trunc tx index-id) truncated)
                   (and (> (field tx idx-write-count) 0)
                        (let-view ([di (field tx dirty-indexes)])
                          (> (dirty-count-get di index-id) 0))))])
    (if (not dirty)
        (begin
          (unless (let-view ([sn (field tx snapshot)])
                    (db-root-index-active? sn index-id))
            (perform TableNotFound))
          (unless ro
            (tx-record-idx-read-all! tx index-id))
          (if (not (tx-is-cow? tx))
              (let-view ([sn (field tx snapshot)])
                (db-root-idx-scan-all-kv-offset-desc-span sn index-id offset limit))
              (with-view ([sn (field tx snapshot)]
                          [cv (field tx cow-pager)])
                (handle
                  (db-root-idx-scan-all-kv-offset-desc-span-paged sn index-id offset limit)
                  [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)]))))
        (let ([merged (tx-get-idx-overlay! tx index-id)])
          (unless ro
            (tx-record-idx-read-all! tx index-id))
          (if (not (tx-is-cow? tx))
              (kbtree-scan-all-kv-offset-desc-span merged offset limit)
              (let-view ([cv (field tx cow-pager)])
                (handle
                  (kbtree-scan-all-kv-offset-desc-span-paged merged offset limit)
                  [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)])))))))

(define-fn (tx-idx-range-edge-kv-span [tx : (Mut TxState)] [index-id : u32]
                                      [lo : (Ref Bytes)] [hi : (Ref Bytes)]
                                      [want-last : bool]) -> bool
  #:effects (TableNotFound KEmitKvSpan)
  (let ([ro    (field tx read-only)]
        [dirty (or (field (tx-get-index-trunc tx index-id) truncated)
                   (and (> (field tx idx-write-count) 0)
                        (let-view ([di (field tx dirty-indexes)])
                          (> (dirty-count-get di index-id) 0))))])
    (if (not dirty)
        (begin
          (unless (let-view ([sn (field tx snapshot)])
                    (db-root-index-active? sn index-id))
            (perform TableNotFound))
          (unless ro
            (tx-record-idx-read-range! tx index-id lo hi))
          (if (not (tx-is-cow? tx))
              (let-view ([sn (field tx snapshot)])
                (db-root-idx-range-edge-kv-span sn index-id lo hi want-last))
              (with-view ([sn (field tx snapshot)]
                          [cv (field tx cow-pager)])
                (handle
                  (db-root-idx-range-edge-kv-span-paged sn index-id lo hi want-last)
                  [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)]))))
        (let ([merged (tx-get-idx-overlay! tx index-id)])
          (unless ro
            (tx-record-idx-read-range! tx index-id lo hi))
          (if (not (tx-is-cow? tx))
              (kbtree-range-edge-kv-span merged lo hi want-last)
              (let-view ([cv (field tx cow-pager)])
                (handle
                  (kbtree-range-edge-kv-span-paged merged lo hi want-last)
                  [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)])))))))

(define-fn (tx-idx-all-edge-kv-span [tx : (Mut TxState)] [index-id : u32]
                                    [want-last : bool]) -> bool
  #:effects (TableNotFound KEmitKvSpan)
  (let ([ro    (field tx read-only)]
        [dirty (or (field (tx-get-index-trunc tx index-id) truncated)
                   (and (> (field tx idx-write-count) 0)
                        (let-view ([di (field tx dirty-indexes)])
                          (> (dirty-count-get di index-id) 0))))])
    (if (not dirty)
        (begin
          (unless (let-view ([sn (field tx snapshot)])
                    (db-root-index-active? sn index-id))
            (perform TableNotFound))
          (unless ro
            (tx-record-idx-read-all! tx index-id))
          (if (not (tx-is-cow? tx))
              (let-view ([sn (field tx snapshot)])
                (db-root-idx-all-edge-kv-span sn index-id want-last))
              (with-view ([sn (field tx snapshot)]
                          [cv (field tx cow-pager)])
                (handle
                  (db-root-idx-all-edge-kv-span-paged sn index-id want-last)
                  [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)]))))
        (let ([merged (tx-get-idx-overlay! tx index-id)])
          (unless ro
            (tx-record-idx-read-all! tx index-id))
          (if (not (tx-is-cow? tx))
              (kbtree-all-edge-kv-span merged want-last)
              (let-view ([cv (field tx cow-pager)])
                (handle
                  (kbtree-all-edge-kv-span-paged merged want-last)
                  [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)])))))))

;; Transactional secondary index -> clustered PK row scan (`pk_offset = rid`).
(define-fn (tx-idx-scan-clustered-rows-span [tx : (Mut TxState)]
                                            [index-id : u32]
                                            [clustered-idx-id : u32]
                                            [lo : (Ref Bytes)]
                                            [hi : (Ref Bytes)]) -> Unit
  #:effects (TableNotFound KEmitKvSpan)
  (unless (let-view ([sn (field tx snapshot)])
            (db-root-index-active? sn clustered-idx-id))
    (perform TableNotFound))
  (let ([ro       (field tx read-only)]
        [del-only (tx-idx-delete-only? tx index-id)]
        [dirty    (or (field (tx-get-index-trunc tx index-id) truncated)
                      (and (> (field tx idx-write-count) 0)
                           (let-view ([di (field tx dirty-indexes)])
                             (> (dirty-count-get di index-id) 0))))])
    (let ([idx-tree (if (and dirty (not del-only))
                        (tx-get-idx-overlay! tx index-id)
                        (let-view ([sn (field tx snapshot)])
                          (db-root-clone-index-tree sn index-id)))]
          [pk       (bytes-with-cap 64)])
      (unless ro
        (tx-record-idx-read-range! tx index-id lo hi))
      (if (not (tx-is-cow? tx))
          (handle
            (kbtree-scan-range-span idx-tree lo hi)
            [(KTrackRange _l _h) (void)]
            [(KEmitKeySpan kb ko kl rid)
             (when (and (or (not del-only) (not (tx-idx-key-deleted-span? tx index-id kb ko kl)))
                        (>= rid 0) (<= (zext u64 rid) kl))
               (let ([pko (zext u64 rid)])
                 (bytes-clear! pk)
                 (bytes-append-sub! pk kb (+ ko pko) (- kl pko))
                 (let ([_found
                        (handle
                          (tx-idx-get-span tx clustered-idx-id pk)
                          [(KEmitValSpan vbuf voff vlen)
                           (perform KEmitKvSpan pk 0 (bytes-len pk) vbuf voff vlen)])])
                   (void))))])
          (let ([cv (let-view ([c (field tx cow-pager)]) (cow-vec-clone c))])
            (handle
              (kbtree-scan-range-span-paged idx-tree lo hi)
              [(KTrackRange _l _h) (void)]
              [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)]
              [(KEmitKeySpan kb ko kl rid)
               (when (and (or (not del-only) (not (tx-idx-key-deleted-span? tx index-id kb ko kl)))
                          (>= rid 0) (<= (zext u64 rid) kl))
                 (let ([pko (zext u64 rid)])
                   (bytes-clear! pk)
                   (bytes-append-sub! pk kb (+ ko pko) (- kl pko))
                   (let ([_found
                          (handle
                            (tx-idx-get-span tx clustered-idx-id pk)
                            [(KEmitValSpan vbuf voff vlen)
                             (perform KEmitKvSpan pk 0 (bytes-len pk) vbuf voff vlen)])])
                     (void))))]))))))

(define-fn (tx-idx-scan-clustered-rows-offset-span [tx : (Mut TxState)]
                                                   [index-id : u32]
                                                   [clustered-idx-id : u32]
                                                   [lo : (Ref Bytes)]
                                                   [hi : (Ref Bytes)]
                                                   [offset : u64]
                                                   [limit : u64]) -> u64
  #:effects (TableNotFound KEmitKvSpan)
  (unless (let-view ([sn (field tx snapshot)])
            (db-root-index-active? sn clustered-idx-id))
    (perform TableNotFound))
  (let ([ro    (field tx read-only)]
        [dirty (or (field (tx-get-index-trunc tx index-id) truncated)
                   (and (> (field tx idx-write-count) 0)
                        (let-view ([di (field tx dirty-indexes)])
                          (> (dirty-count-get di index-id) 0))))])
    (let ([idx-tree (if dirty
                        (tx-get-idx-overlay! tx index-id)
                        (let-view ([sn (field tx snapshot)])
                          (db-root-clone-index-tree sn index-id)))]
          [acc      (EmitCountAcc 0)]
          [pk       (bytes-with-cap 64)])
      (unless ro
        (tx-record-idx-read-range! tx index-id lo hi))
      (cond
        [(not (tx-is-cow? tx))
         (let ([_n
                (handle
                  (kbtree-scan-range-offset-span idx-tree lo hi offset limit)
                  [(KEmitKeySpan kb ko kl rid)
                   (when (and (>= rid 0) (<= (zext u64 rid) kl))
                     (let ([pko (zext u64 rid)])
                       (bytes-clear! pk)
                       (bytes-append-sub! pk kb (+ ko pko) (- kl pko))
                       (let ([_found
                              (handle
                                (tx-idx-get-span tx clustered-idx-id pk)
                                [(KEmitValSpan vbuf voff vlen)
                                 (set-field! acc count (+ (field acc count) 1))
                                 (perform KEmitKvSpan pk 0 (bytes-len pk) vbuf voff vlen)])])
                         (void))))])])
           (field acc count))]
        [(not (tx-is-object? tx))
         (let ([cv (let-view ([c (field tx cow-pager)]) (cow-vec-clone c))])
           (let ([_n
                  (handle
                    (kbtree-scan-range-offset-span-paged idx-tree lo hi offset limit)
                    [(LoadKBNode pid txid) (cow-vec-load-kbnode-posix cv pid txid)]
                    [(KEmitKeySpan kb ko kl rid)
                     (when (and (>= rid 0) (<= (zext u64 rid) kl))
                       (let ([pko (zext u64 rid)])
                         (bytes-clear! pk)
                         (bytes-append-sub! pk kb (+ ko pko) (- kl pko))
                         (let ([_found
                                (handle
                                  (tx-idx-get-span-posix tx clustered-idx-id pk)
                                  [(KEmitValSpan vbuf voff vlen)
                                   (set-field! acc count (+ (field acc count) 1))
                                   (perform KEmitKvSpan pk 0 (bytes-len pk) vbuf voff vlen)])])
                           (void))))])])
             (field acc count)))]
        [else
         (let ([cv (let-view ([c (field tx cow-pager)]) (cow-vec-clone c))])
           (let ([_n
                  (handle
                    (kbtree-scan-range-offset-span-paged idx-tree lo hi offset limit)
                    [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)]
                    [(KEmitKeySpan kb ko kl rid)
                     (when (and (>= rid 0) (<= (zext u64 rid) kl))
                       (let ([pko (zext u64 rid)])
                         (bytes-clear! pk)
                         (bytes-append-sub! pk kb (+ ko pko) (- kl pko))
                         (let ([_found
                                (handle
                                  (tx-idx-get-span tx clustered-idx-id pk)
                                  [(KEmitValSpan vbuf voff vlen)
                                   (set-field! acc count (+ (field acc count) 1))
                                   (perform KEmitKvSpan pk 0 (bytes-len pk) vbuf voff vlen)])])
                           (void))))])])
             (field acc count)))]))))

(define-fn (tx-idx-scan-clustered-rows-offset-desc-span [tx : (Mut TxState)]
                                                        [index-id : u32]
                                                        [clustered-idx-id : u32]
                                                        [lo : (Ref Bytes)]
                                                        [hi : (Ref Bytes)]
                                                        [offset : u64]
                                                        [limit : u64]) -> u64
  #:effects (TableNotFound KEmitKvSpan)
  (unless (let-view ([sn (field tx snapshot)])
            (db-root-index-active? sn clustered-idx-id))
    (perform TableNotFound))
  (let ([ro    (field tx read-only)]
        [dirty (or (field (tx-get-index-trunc tx index-id) truncated)
                   (and (> (field tx idx-write-count) 0)
                        (let-view ([di (field tx dirty-indexes)])
                          (> (dirty-count-get di index-id) 0))))])
    (let ([idx-tree (if dirty
                        (tx-get-idx-overlay! tx index-id)
                        (let-view ([sn (field tx snapshot)])
                          (db-root-clone-index-tree sn index-id)))]
          [acc      (EmitCountAcc 0)]
          [pk       (bytes-with-cap 64)])
      (unless ro
        (tx-record-idx-read-range! tx index-id lo hi))
      (cond
        [(not (tx-is-cow? tx))
         (let ([_n
                (handle
                  (kbtree-scan-range-offset-desc-span idx-tree lo hi offset limit)
                  [(KEmitKeySpan kb ko kl rid)
                   (when (and (>= rid 0) (<= (zext u64 rid) kl))
                     (let ([pko (zext u64 rid)])
                       (bytes-clear! pk)
                       (bytes-append-sub! pk kb (+ ko pko) (- kl pko))
                       (let ([_found
                              (handle
                                (tx-idx-get-span tx clustered-idx-id pk)
                                [(KEmitValSpan vbuf voff vlen)
                                 (set-field! acc count (+ (field acc count) 1))
                                 (perform KEmitKvSpan pk 0 (bytes-len pk) vbuf voff vlen)])])
                         (void))))])])
           (field acc count))]
        [(not (tx-is-object? tx))
         (let ([cv (let-view ([c (field tx cow-pager)]) (cow-vec-clone c))])
           (let ([_n
                  (handle
                    (kbtree-scan-range-offset-desc-span-paged idx-tree lo hi offset limit)
                    [(LoadKBNode pid txid) (cow-vec-load-kbnode-posix cv pid txid)]
                    [(KEmitKeySpan kb ko kl rid)
                     (when (and (>= rid 0) (<= (zext u64 rid) kl))
                       (let ([pko (zext u64 rid)])
                         (bytes-clear! pk)
                         (bytes-append-sub! pk kb (+ ko pko) (- kl pko))
                         (let ([_found
                                (handle
                                  (tx-idx-get-span-posix tx clustered-idx-id pk)
                                  [(KEmitValSpan vbuf voff vlen)
                                   (set-field! acc count (+ (field acc count) 1))
                                   (perform KEmitKvSpan pk 0 (bytes-len pk) vbuf voff vlen)])])
                           (void))))])])
             (field acc count)))]
        [else
         (let ([cv (let-view ([c (field tx cow-pager)]) (cow-vec-clone c))])
           (let ([_n
                  (handle
                    (kbtree-scan-range-offset-desc-span-paged idx-tree lo hi offset limit)
                    [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)]
                    [(KEmitKeySpan kb ko kl rid)
                     (when (and (>= rid 0) (<= (zext u64 rid) kl))
                       (let ([pko (zext u64 rid)])
                         (bytes-clear! pk)
                         (bytes-append-sub! pk kb (+ ko pko) (- kl pko))
                         (let ([_found
                                (handle
                                  (tx-idx-get-span tx clustered-idx-id pk)
                                  [(KEmitValSpan vbuf voff vlen)
                                   (set-field! acc count (+ (field acc count) 1))
                                   (perform KEmitKvSpan pk 0 (bytes-len pk) vbuf voff vlen)])])
                           (void))))])])
             (field acc count)))]))))

;; Zero-copy span range scan on TxState:
;;   - Clean table (`dirty-tables[table-id] == 0` and not truncated): borrows snapshot BNode directly.
;;   - Dirty/truncated table: updates incremental `TableOverlay` with only new writes since `applied-up-to`.
(define-fn (tx-scan-range-span [tx : (Mut TxState)]
                               [table-id : u32]
                               [lo : i64]
                               [hi : i64]) -> Unit
  #:effects (EmitKvSpan TableNotFound)
  (let ([ro    (field tx read-only)]
        [dirty (or (field (tx-get-table-trunc tx table-id) truncated)
                   (and (> (field tx write-count) 0)
                        (let-view ([dt (field tx dirty-tables)])
                          (> (dirty-count-get dt table-id) 0))))])
    (if (not dirty)
        (if (not (tx-is-cow? tx))
            (if ro
                (let-view ([sn (field tx snapshot)])
                  (db-root-scan-range-span-untracked sn table-id lo hi))
                (let ([tr (TrackedRange #f 0 0)])
                  (let-view ([sn (field tx snapshot)])
                    (handle
                      (db-root-scan-range-span sn table-id lo hi)
                      [(TrackRange l h)
                       (set-field! tr has #t)
                       (set-field! tr lo l)
                       (set-field! tr hi h)]))
                  (when (field tr has)
                    (tx-record-read-range! tx table-id (field tr lo) (field tr hi)))))
            (if ro
                (with-view ([sn (field tx snapshot)]
                            [cv (field tx cow-pager)])
                  (handle
                    (db-root-scan-range-span-untracked-paged sn table-id lo hi)
                    [(LoadBNode pid txid) (cow-vec-load-bnode cv pid txid)]))
                (let ([tr (TrackedRange #f 0 0)])
                  (with-view ([sn (field tx snapshot)]
                              [cv (field tx cow-pager)])
                    (handle
                      (db-root-scan-range-span-paged sn table-id lo hi)
                      [(TrackRange l h)
                       (set-field! tr has #t)
                       (set-field! tr lo l)
                       (set-field! tr hi h)]
                      [(LoadBNode pid txid) (cow-vec-load-bnode cv pid txid)]))
                  (when (field tr has)
                    (tx-record-read-range! tx table-id (field tr lo) (field tr hi))))))
        (let ([merged (tx-get-table-overlay! tx table-id)])
          (if (not (tx-is-cow? tx))
              (if ro
                  (btree-scan-range-span-untracked merged lo hi)
                  (handle
                    (btree-scan-range-span merged lo hi)
                    [(TrackRange l h) (tx-record-read-range! tx table-id l h)]))
              (if ro
                  (let-view ([cv (field tx cow-pager)])
                    (handle
                      (btree-scan-range-span-untracked-paged merged lo hi)
                      [(LoadBNode pid txid) (cow-vec-load-bnode cv pid txid)]))
                  (let ([tr (TrackedRange #f 0 0)])
                    (let-view ([cv (field tx cow-pager)])
                      (handle
                        (btree-scan-range-span-paged merged lo hi)
                        [(TrackRange l h)
                         (set-field! tr has #t)
                         (set-field! tr lo l)
                         (set-field! tr hi h)]
                        [(LoadBNode pid txid) (cow-vec-load-bnode cv pid txid)]))
                    (when (field tr has)
                      (tx-record-read-range! tx table-id (field tr lo) (field tr hi))))))))))

;; Transactional secondary index range scan with SSI range tracking, delete-only fast path & incremental overlay.
(define-fn (tx-idx-scan-range [tx : (Mut TxState)]
                              [index-id : u32]
                              [lo : (Ref Bytes)]
                              [hi : (Ref Bytes)]) -> Unit
  #:effects (TableNotFound KEmitKv)
  (let ([ro       (field tx read-only)]
        [del-only (tx-idx-delete-only? tx index-id)]
        [dirty    (or (field (tx-get-index-trunc tx index-id) truncated)
                      (and (> (field tx idx-write-count) 0)
                           (let-view ([di (field tx dirty-indexes)])
                             (> (dirty-count-get di index-id) 0))))])
    (cond
      [(not dirty)
       (unless (let-view ([sn (field tx snapshot)])
                 (db-root-index-active? sn index-id))
         (perform TableNotFound))
       (unless ro
         (tx-record-idx-read-range! tx index-id lo hi))
       (if (not (tx-is-cow? tx))
           (let-view ([sn (field tx snapshot)])
             (db-root-idx-scan-range-untracked sn index-id lo hi))
           (with-view ([sn (field tx snapshot)]
                       [cv (field tx cow-pager)])
             (handle
               (db-root-idx-scan-range-untracked-paged sn index-id lo hi)
               [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)])))]
      [del-only
       (let ([snap-tree (let-view ([sn (field tx snapshot)])
                          (db-root-clone-index-tree sn index-id))])
         (unless ro
           (tx-record-idx-read-range! tx index-id lo hi))
         (if (not (tx-is-cow? tx))
             (handle
               (kbtree-scan-range snap-tree lo hi)
               [(KTrackRange _l _h) (void)]
               [(KEmitKv k rid v)
                (unless (tx-idx-key-deleted-span? tx index-id k 0 (bytes-len k))
                  (perform KEmitKv k rid v))])
             (let ([cv (let-view ([c (field tx cow-pager)]) (cow-vec-clone c))])
               (handle
                 (kbtree-scan-range-paged snap-tree lo hi)
                 [(KTrackRange _l _h) (void)]
                 [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)]
                 [(KEmitKv k rid v)
                  (unless (tx-idx-key-deleted-span? tx index-id k 0 (bytes-len k))
                    (perform KEmitKv k rid v))]))))]
      [else
       (let ([merged (tx-get-idx-overlay! tx index-id)])
         (unless ro
           (tx-record-idx-read-range! tx index-id lo hi))
         (if (not (tx-is-cow? tx))
             (handle
               (kbtree-scan-range merged lo hi)
               [(KTrackRange _l _h) (void)])
             (let-view ([cv (field tx cow-pager)])
               (handle
                 (kbtree-scan-range-paged merged lo hi)
                 [(KTrackRange _l _h) (void)]
                 [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)]))))])))

;; Zero-copy span transactional secondary index range scan (0 bytes-clone per entry!).
(define-fn (tx-idx-scan-range-span [tx : (Mut TxState)]
                                   [index-id : u32]
                                   [lo : (Ref Bytes)]
                                   [hi : (Ref Bytes)]) -> Unit
  #:effects (TableNotFound KEmitKeySpan)
  (tx-idx-scan-range-span-id tx index-id lo hi #xFFFFFFFFFFFFFFFF))

(define-fn (tx-idx-scan-range-span-id [tx : (Mut TxState)] [index-id : u32]
                                      [lo : (Ref Bytes)] [hi : (Ref Bytes)] [id : u64]) -> Unit
  #:effects (TableNotFound KEmitKeySpan)
  (let ([tracked  (or (field tx read-only)
                      (and (< id (field tx idx-read-range-count))
                           (with-view ([rs tx -> idx-read-ranges] [ar tx -> idx-read-arena])
                             (idx-read-matches? rs ar id index-id lo hi #f))))]
        [del-only (tx-idx-delete-only? tx index-id)]
        [dirty    (or (field (tx-get-index-trunc tx index-id) truncated)
                      (and (> (field tx idx-write-count) 0)
                           (let-view ([di (field tx dirty-indexes)])
                             (> (dirty-count-get di index-id) 0))))])
    (cond
      [(not dirty)
       (unless (let-view ([sn (field tx snapshot)])
                 (db-root-index-active? sn index-id))
         (perform TableNotFound))
       (unless tracked
         (tx-record-idx-read-range! tx index-id lo hi))
       (if (not (tx-is-cow? tx))
           (let-view ([sn (field tx snapshot)])
             (db-root-idx-scan-range-span-untracked sn index-id lo hi))
           (with-view ([sn (field tx snapshot)]
                       [cv (field tx cow-pager)])
             (handle
               (db-root-idx-scan-range-span-untracked-paged sn index-id lo hi)
               [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)])))]
      [del-only
       (let ([snap-tree (let-view ([sn (field tx snapshot)])
                          (db-root-clone-index-tree sn index-id))])
         (unless tracked
           (tx-record-idx-read-range! tx index-id lo hi))
         (if (not (tx-is-cow? tx))
             (handle
               (kbtree-scan-range-span snap-tree lo hi)
               [(KTrackRange _l _h) (void)]
               [(KEmitKeySpan kb ko kl rid)
                (unless (tx-idx-key-deleted-span? tx index-id kb ko kl)
                  (perform KEmitKeySpan kb ko kl rid))])
             (let ([cv (let-view ([c (field tx cow-pager)]) (cow-vec-clone c))])
               (handle
                 (kbtree-scan-range-span-paged snap-tree lo hi)
                 [(KTrackRange _l _h) (void)]
                 [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)]
                 [(KEmitKeySpan kb ko kl rid)
                  (unless (tx-idx-key-deleted-span? tx index-id kb ko kl)
                    (perform KEmitKeySpan kb ko kl rid))]))))]
      [else
       (let ([merged (tx-get-idx-overlay! tx index-id)])
         (unless tracked
           (tx-record-idx-read-range! tx index-id lo hi))
         (if (not (tx-is-cow? tx))
             (handle
               (kbtree-scan-range-span merged lo hi)
               [(KTrackRange _l _h) (void)])
             (let-view ([cv (field tx cow-pager)])
               (handle
                 (kbtree-scan-range-span-paged merged lo hi)
                 [(KTrackRange _l _h) (void)]
                 [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)]))))])))

;; Consecutive rowids in index order identify an exact primary key range. A
;; single tracked range scan sees the same overlay and protects precisely those
;; keys, including any missing row. Keep isolated probes on the point path.
(define-fn (tx-emit-row-run! [tx : (Mut TxState)] [table-id : u32]
                            [lo : i64] [hi : i64]) -> Unit
  #:effects (TableNotFound EmitKvSpan)
  (if (= lo hi)
      (let ([_found (handle
                      (tx-get-span tx table-id lo)
                      [(EmitValSpan buf off len) (perform EmitKvSpan lo buf off len)])])
        (void))
      (tx-scan-range-span tx table-id lo hi)))

(define-fn (tx-visit-idx-row! [tx : (Mut TxState)] [table-id : u32]
                             [run : (Mut TrackedRange)] [clustered : bool] [rid : i64]) -> Unit
  #:effects (TableNotFound EmitKvSpan)
  (if (not clustered)
      (tx-emit-row-run! tx table-id rid rid)
      (let ([hi (field run hi)])
        ;; Limit read-ahead to 64 entries for prompt interrupt polling.
        (if (and (field run has) (< hi 9223372036854775807)
                 (= rid (+ hi 1)) (< (- hi (field run lo)) 63))
            (set-field! run hi rid)
            (begin
              (when (field run has)
                (tx-emit-row-run! tx table-id (field run lo) hi))
              (set-field! run has #t)
              (set-field! run lo rid)
              (set-field! run hi rid))))))

;; Transactional secondary index -> base-table scan with full SSI tracking & delete-only fast path.
;; Only group runs for consumers that allow read-ahead (pure aggregates).
(define-fn (tx-idx-scan-rows-span [tx : (Mut TxState)]
                                  [index-id : u32]
                                  [table-id : u32]
                                  [lo : (Ref Bytes)]
                                  [hi : (Ref Bytes)]
                                  [clustered : bool]) -> Unit
  #:effects (TableNotFound EmitKvSpan)
  (unless (let-view ([sn (field tx snapshot)])
            (db-root-table-active? sn table-id))
    (perform TableNotFound))
  (let ([ro       (field tx read-only)]
        [del-only (tx-idx-delete-only? tx index-id)]
        [dirty    (or (field (tx-get-index-trunc tx index-id) truncated)
                      (and (> (field tx idx-write-count) 0)
                           (let-view ([di (field tx dirty-indexes)])
                             (> (dirty-count-get di index-id) 0))))])
    (let ([run (TrackedRange #f 0 0)]
          [idx-tree (if (and dirty (not del-only))
                        (tx-get-idx-overlay! tx index-id)
                        (let-view ([sn (field tx snapshot)])
                          (db-root-clone-index-tree sn index-id)))])
      (unless ro
        (tx-record-idx-read-range! tx index-id lo hi))
      (if (not (tx-is-cow? tx))
          (handle
            (kbtree-scan-range-span idx-tree lo hi)
            [(KTrackRange _l _h) (void)]
            [(KEmitKeySpan kb ko kl rid)
             (when (or (not del-only) (not (tx-idx-key-deleted-span? tx index-id kb ko kl)))
               (tx-visit-idx-row! tx table-id run clustered rid))])
          (let ([cv (let-view ([c (field tx cow-pager)]) (cow-vec-clone c))])
            (handle
              (kbtree-scan-range-span-paged idx-tree lo hi)
              [(KTrackRange _l _h) (void)]
              [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)]
              [(KEmitKeySpan kb ko kl rid)
               (when (or (not del-only) (not (tx-idx-key-deleted-span? tx index-id kb ko kl)))
                 (tx-visit-idx-row! tx table-id run clustered rid))])))
      (when (field run has)
        (tx-emit-row-run! tx table-id (field run lo) (field run hi))))))

;; Transactional secondary index first-in-range lookup with SSI range tracking, delete-only fast path & incremental overlay.
(define-fn (tx-idx-first-in-range [tx : (Mut TxState)]
                                  [index-id : u32]
                                  [lo : (Ref Bytes)]
                                  [hi : (Ref Bytes)]) -> KOptEntry
  #:effects (TableNotFound)
  (let* ([ro       (field tx read-only)]
         [trunc    (field (tx-get-index-trunc tx index-id) truncated)]
         [del-only (tx-idx-delete-only? tx index-id)]
         [dirty    (or trunc
                       (and (> (field tx idx-write-count) 0)
                            (let-view ([di (field tx dirty-indexes)])
                              (> (dirty-count-get di index-id) 0))))])
    (cond
      [(not dirty)
       (unless (let-view ([sn (field tx snapshot)])
                 (db-root-index-active? sn index-id))
         (perform TableNotFound))
       (unless ro
         (tx-record-idx-read-range! tx index-id lo hi))
       (if (not (tx-is-cow? tx))
           (let-view ([sn (field tx snapshot)])
             (db-root-idx-first-in-range sn index-id lo hi))
           (with-view ([sn (field tx snapshot)]
                       [cv (field tx cow-pager)])
             (handle
               (db-root-idx-first-in-range-paged sn index-id lo hi)
               [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)])))]
      [del-only
       (let ([snap-tree (let-view ([sn (field tx snapshot)])
                          (db-root-clone-index-tree sn index-id))])
         (unless ro
           (tx-record-idx-read-range! tx index-id lo hi))
         (let ([cv (if (tx-is-cow? tx)
                       (let-view ([c (field tx cow-pager)]) (cow-vec-clone c))
                       (cow-vec-empty))]
               [is-cow (tx-is-cow? tx)])
           (let ([kc (if (not is-cow)
                         (kbtree-cursor-open snap-tree lo hi 0 #f)
                         (handle
                           (kbtree-cursor-open-paged snap-tree lo hi 0 #f)
                           [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)]))]
                 [res     (SampleKeyAcc #f (bytes-empty))]
                 [rid-acc (EmitCountAcc 0)])
             (loop ([keep-going : bool #t])
               (when (and keep-going (kbtree-cursor-valid? kc))
                 (let ([stepped : u64
                        (if (not is-cow)
                            (handle
                              (kbtree-cursor-step-batch! kc 1)
                              [(KEmitKeySpan kb ko kl rid)
                               (unless (tx-idx-key-deleted-span? tx index-id kb ko kl)
                                 (set-field! res found #t)
                                 (set-field! res key (bytes-sub-copy kb ko kl))
                                 (set-field! rid-acc count (zext u64 rid)))])
                            (handle
                              (kbtree-cursor-step-batch-paged! kc 1)
                              [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)]
                              [(KEmitKeySpan kb ko kl rid)
                               (unless (tx-idx-key-deleted-span? tx index-id kb ko kl)
                                 (set-field! res found #t)
                                 (set-field! res key (bytes-sub-copy kb ko kl))
                                 (set-field! rid-acc count (zext u64 rid)))]))])
                   (when (and (> stepped 0) (not (field res found)))
                     (recur #t)))))
             (if (field res found)
                 (KSomeEntry (zext i64 (field rid-acc count))
                             (let-view ([k (field res key)]) (bytes-clone k)))
                 (KNoEntry)))))]
      [else
       (let ([merged (tx-get-idx-overlay! tx index-id)])
         ;; When `trunc` is #t, `tx-truncate-table!` ALREADY recorded full-range [0x00.., 0xFF..] SSI read!
         (unless (or ro trunc)
           (tx-record-idx-read-range! tx index-id lo hi))
         (if (not (tx-is-cow? tx))
             (kbtree-first-in-range merged lo hi)
             (let-view ([cv (field tx cow-pager)])
               (handle
                 (kbtree-first-in-range-paged merged lo hi)
                 [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)]))))])))

;; The C index codec appends an eight-byte rowid to a prefix-free tuple.
;; Bring the prefix directory up to date only for indexes with UNIQUE probes.
;; A hash points at one candidate in the log. Two live candidates (including
;; hash collisions) mark it ambiguous until a rebuild, forcing an ordered scan.
(define-fn (tx-advance-prefixes! [tx : (Mut TxState)] [iid : u32] [flags : u8]) -> Unit
  (let* ([end (field tx idx-write-count)]
         [start (let-view ([tracked (field tx idx-prefix-tracked)])
                  (hashmap-with-ref #:types (u32 u64 u64) tracked iid
                    (lambda ([k : (Ref u32)]) (hash-u32 k))
                    (lambda ([a : (Ref u32)] [b : (Ref u32)]) (eq-u32 a b))
                    (lambda ([p : (Ref u64)]) (deref p)) 0))]
         [var-pk? (!= (bitand flags (COW_IDX_FLAG_WITHOUT_ROWID_SEC)) 0)]
         [clust?  (!= (bitand flags (COW_IDX_FLAG_CLUSTERED_PK)) 0)])
    (when (< start end)
      (with-view #:mut ([dir (field tx idx-put-prefixes)] [log (field tx idx-writes)])
        (vec-with-mut-slice #:types (IdxWriteEntry Unit) log
          (lambda ([s : (Mut (Slice IdxWriteEntry n))] [n : u64])
            (when (< start n)
              (loop ([i : u64 start]) #:invariant (<= i n)
                (when (< i n)
                  (let ([prev : i64
                         (with-view ([e s -> (slice-at i)])
                           (if (and (= (field e index-id) iid) (field e active) (not (field e is-delete)))
                               (with-view ([k e -> (field key)])
                                 (let ([ph (cond
                                             [clust? (idx-short-key-marker iid)]
                                             [var-pk?
                                              (let ([rid (field e rowid)])
                                                (if (< rid 0)
                                                    (idx-short-key-marker iid)
                                                    (idx-put-prefix-hash-len iid k (zext u64 rid))))]
                                             [else (idx-put-prefix-hash iid k)])])
                                   (log-index-set! dir ph i #t
                                     (lambda ([_p : u64]) #t))))
                               -1))])
                    (let ([many (and (>= prev 0) (< (zext u64 prev) n)
                                     (with-view ([p s -> (slice-at (zext u64 prev))])
                                       (or (field p active) (field p prefix-many))))])
                      (with-view #:mut ([e s -> (slice-at i)])
                        (when (= (field e index-id) iid)
                          (set-field! e prefix-many many)))))
                  (recur (+! i 1))))))))
      (let-view #:mut ([tracked (field tx idx-prefix-tracked)])
        (let ([_added (hashmap-insert! tracked iid end
                        (lambda ([k : (Ref u32)]) (hash-u32 k))
                        (lambda ([a : (Ref u32)] [b : (Ref u32)]) (eq-u32 a b)))])
          (void))))))

;; -1 = absent, -2 = ask the ordered overlay, otherwise a verified log position.
(define-fn (tx-prefix-position [tx : (Ref TxState)] [iid : u32] [flags : u8]
                               [lo : (Ref Bytes)] [start : u64]) -> i64
  (if (!= (bitand flags (COW_IDX_FLAG_CLUSTERED_PK)) 0)
      -2
      (let ([var-pk? (!= (bitand flags (COW_IDX_FLAG_WITHOUT_ROWID_SEC)) 0)]
            [pos (let-view ([dir (field tx idx-put-prefixes)])
                   (if (>= (log-index-find dir (idx-short-key-marker iid) (lambda ([_i : u64]) #t)) 0)
                       -2
                       (log-index-find dir (idx-prefix-hash iid lo) (lambda ([_i : u64]) #t))))])
        (if (< pos 0)
            pos
            (let-view ([log (field tx idx-writes)])
              (vec-with-ref #:types (IdxWriteEntry i64) log (zext u64 pos)
                (lambda ([e : (Ref IdxWriteEntry)])
                  (cond
                    [(field e prefix-many) -2]
                    [(or (not (field e active)) (< (zext u64 pos) start)) -1]
                    [(and (= (field e index-id) iid)
                          (let-view ([k (field e key)])
                            (if var-pk?
                                (and (>= (field e rowid) 0)
                                     (= (zext u64 (field e rowid)) (bytes-len lo))
                                     (<= (bytes-len lo) (bytes-len k))
                                     (= (bytes-cmp-prefix lo k (bytes-len lo)) 0))
                                (and (= (bytes-len k) (+ (bytes-len lo) 8))
                                     (= (bytes-cmp-prefix lo k (bytes-len lo)) 0))))) pos]
                    [else -2]))
                -2))))))

;; A UNIQUE check covers [lo, lo || 9 x FF]. If the snapshot has no entry
;; in the range, the one verified private put (or its absence) is definitive.
;; Record the SSI range even for a hit in the log. A truncate already recorded
;; the whole range. Newly staged indexes have no public keys to protect and DDL
;; requires an unchanged snapshot at commit. Keep tracking pre-existing indexes
;; even during DDL because a savepoint may roll that DDL back.
(define-fn (tx-idx-unique-probe [tx : (Mut TxState)]
                                [index-id : u32]
                                [lo : (Ref Bytes)]
                                [hi : (Ref Bytes)]) -> KOptEntry
  #:effects (TableNotFound)
  (unless (let-view ([sn (field tx snapshot)]) (db-root-index-active? sn index-id))
    (perform TableNotFound))
  (let* ([tm (tx-get-index-trunc tx index-id)]
         [trunc (field tm truncated)]
         [flags (let-view ([sn (field tx snapshot)]) (db-root-index-flags sn index-id))]
         [dirty (and (> (field tx idx-write-count) 0)
                     (let-view ([di (field tx dirty-indexes)]) (> (dirty-count-get di index-id) 0)))]
         [_trk (when dirty (tx-advance-prefixes! tx index-id flags))]
         [pos (if dirty (tx-prefix-position tx index-id flags lo (field tm idx-mark)) -1)])
    (when (and (not (field tx read-only)) (not trunc)
               (tx-ddl-base-index-active? tx index-id))
      (tx-record-idx-read-range! tx index-id lo hi))
    (if (= pos -2)
        (tx-idx-first-in-range tx index-id lo hi)
        (let ([base
               (cond
                 [(or trunc (let-view ([sn (field tx snapshot)]) (= 0 (db-root-idx-count sn index-id))))
                  (KNoEntry)]
                 [(not (tx-is-cow? tx))
                  (let-view ([sn (field tx snapshot)])
                    (db-root-idx-first-in-range sn index-id lo hi))]
                 [else
                  (with-view ([sn (field tx snapshot)] [cv (field tx cow-pager)])
                    (handle
                      (db-root-idx-first-in-range-paged sn index-id lo hi)
                      [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)]))])])
          (match base
            [(KNoEntry)
             (if (< pos 0)
                 (KNoEntry)
                 (let-view ([log (field tx idx-writes)])
                   (vec-with-ref log (zext u64 pos)
                     (lambda ([e : (Ref IdxWriteEntry)])
                       (let-view ([k (field e key)])
                         (KSomeEntry (field e rowid) (bytes-clone k))))
                     (KNoEntry))))]
            [(KSomeEntry r k)
             (if (or (>= pos 0)
                     (and dirty
                          (with-view ([wm (field tx idx-write-map)] [ws (field tx idx-writes)])
                            (>= (log-index-find wm (hash-idx-key index-id k)
                                  (lambda ([i : u64]) (idx-write-matches? ws i index-id k))) 0))))
                 (tx-idx-first-in-range tx index-id lo hi)
                 (KSomeEntry r k))])))))

;; Planner row counts (C `est_*`; untracked, -1 if not found). On a table or index the tx
;; wrote, the exact `*-est` forms bring its overlay up to date: a path copy per write since the
;; last time, paid again at commit. These never do: they use the tree as last brought up to
;; date (or the snapshot's) plus the writes since, each of which adds at most one row. An upper
;; bound, so 0 still means empty; a tx that rewrites the same rows makes it loose, which only
;; makes index plans look cheaper.

;; The table's dirty count when its overlay was last brought up to date, or -1 without one.
(define-fn (tx-table-ov-dirty-at [tx : (Ref TxState)] [table-id : u32]) -> i64
  (let ([neg1 : i64 -1])
    (let-view ([ovs (field tx table-overlays)])
      (hashmap-with-ref ovs table-id
        (lambda ([k : (Ref u32)]) (hash-u32 k))
        (lambda ([a : (Ref u32)] [b : (Ref u32)]) (eq-u32 a b))
        (lambda ([ov : (Ref TableOverlay)]) (zext i64 (field ov dirty-at)))
        neg1))))

(define-fn (tx-idx-ov-dirty-at [tx : (Ref TxState)] [index-id : u32]) -> i64
  (let ([neg1 : i64 -1])
    (let-view ([ovs (field tx idx-overlays)])
      (hashmap-with-ref ovs index-id
        (lambda ([k : (Ref u32)]) (hash-u32 k))
        (lambda ([a : (Ref u32)] [b : (Ref u32)]) (eq-u32 a b))
        (lambda ([ov : (Ref IdxOverlay)]) (zext i64 (field ov dirty-at)))
        neg1))))

;; Writes since the overlay was brought up to date (all of them without an overlay).
(define-fn (plan-pending [dcnt : u64] [ov-at : i64]) -> u64
  (if (< ov-at 0)
      dcnt
      (let ([at (zext u64 ov-at)])
        (if (>= dcnt at) (- dcnt at) 0))))

;; Rows in the table's overlay as last brought up to date, or else in the snapshot.
(define-fn (tx-table-stale-count [tx : (Ref TxState)] [table-id : u32]
                                 [has-ov : bool] [trunc : bool]) -> u64
  #:effects (TableNotFound)
  (cond
    [has-ov
     (let ([ov (let-view ([ovs (field tx table-overlays)]) (table-ov-tree ovs table-id))])
       (btree-count ov))]
    [trunc 0]
    [else (let-view ([sn (field tx snapshot)]) (db-root-table-row-count sn table-id))]))

(define-fn (tx-idx-stale-count [tx : (Ref TxState)] [index-id : u32]
                               [has-ov : bool] [trunc : bool]) -> u64
  #:effects (TableNotFound)
  (cond
    [has-ov
     (let ([ov (let-view ([ovs (field tx idx-overlays)]) (idx-ov-tree ovs index-id))])
       (kbtree-count ov))]
    [trunc 0]
    [else (let-view ([sn (field tx snapshot)]) (db-root-idx-count sn index-id))]))

;; `loose?`: never bring the overlay up to date, whatever the error (for a plan the count does
;; not choose, such as a primary-key point lookup).
(define-fn (tx-table-count-plan [tx : (Mut TxState)] [table-id : u32]) -> i64
  (let* ([trunc (field (tx-get-table-trunc tx table-id) truncated)]
         [dcnt  (if (> (field tx write-count) 0)
                    (let-view ([dt (field tx dirty-tables)]) (dirty-count-get dt table-id))
                    0)]
         [ov-at (tx-table-ov-dirty-at tx table-id)]
         [pend  (plan-pending dcnt ov-at)])
    (if (or (and (not trunc) (= dcnt 0))
            (not (let-view ([sn (field tx snapshot)]) (db-root-table-active? sn table-id))))
        (tx-table-count-est tx table-id)
        (let ([total (handle (tx-table-stale-count tx table-id (>= ov-at 0) trunc)
                       [(TableNotFound) 0])])
          (zext i64 (+ total pend))))))

(define-fn (tx-table-range-count-plan [tx : (Mut TxState)]
                                      [table-id : u32]
                                      [lo : i64]
                                      [hi : i64]) -> i64
  (let* ([trunc (field (tx-get-table-trunc tx table-id) truncated)]
         [dcnt  (if (> (field tx write-count) 0)
                    (let-view ([dt (field tx dirty-tables)]) (dirty-count-get dt table-id))
                    0)]
         [ov-at (tx-table-ov-dirty-at tx table-id)]
         [pend  (plan-pending dcnt ov-at)])
    (if (or (and (not trunc) (= dcnt 0))
            (not (let-view ([sn (field tx snapshot)]) (db-root-table-active? sn table-id))))
        (tx-table-range-count-est tx table-id lo hi)
        (handle
          (let ([stale : u64
                       (cond
                         [(>= ov-at 0)
                          (let ([ov (let-view ([ovs (field tx table-overlays)]) (table-ov-tree ovs table-id))])
                            (if (not (tx-is-cow? tx))
                                (btree-count-range ov lo hi)
                                (let-view ([cv (field tx cow-pager)])
                                  (handle
                                    (btree-count-range-paged ov lo hi)
                                    [(LoadBNode pid txid) (cow-vec-load-bnode cv pid txid)]))))]
                         [trunc 0]
                         [(not (tx-is-cow? tx))
                          (let-view ([sn (field tx snapshot)])
                            (db-root-table-range-count sn table-id lo hi))]
                         [else
                          (with-view ([sn (field tx snapshot)]
                                      [cv (field tx cow-pager)])
                            (handle
                              (db-root-table-range-count-paged sn table-id lo hi)
                              [(LoadBNode pid txid) (cow-vec-load-bnode cv pid txid)]))])])
            (let ([est (+ stale pend)])
              (zext i64 (if (and (= lo hi) (> est 1)) 1 est))))
          [(TableNotFound) -1]))))

(define-fn (tx-idx-range-count-plan [tx : (Mut TxState)]
                                    [index-id : u32]
                                    [lo : (Ref Bytes)]
                                    [hi : (Ref Bytes)]) -> i64
  (let* ([trunc (field (tx-get-index-trunc tx index-id) truncated)]
         [dcnt  (if (> (field tx idx-write-count) 0)
                    (let-view ([di (field tx dirty-indexes)]) (dirty-count-get di index-id))
                    0)]
         [ov-at (tx-idx-ov-dirty-at tx index-id)]
         [pend  (plan-pending dcnt ov-at)])
    (if (or (and (not trunc) (= dcnt 0))
            (not (let-view ([sn (field tx snapshot)]) (db-root-index-active? sn index-id))))
        (tx-idx-range-count-est tx index-id lo hi)
        (handle
          (let ([stale : u64
                       (cond
                         [(>= ov-at 0)
                          (let ([ov (let-view ([ovs (field tx idx-overlays)]) (idx-ov-tree ovs index-id))])
                            (if (not (tx-is-cow? tx))
                                (kbtree-count-range ov lo hi)
                                (let-view ([cv (field tx cow-pager)])
                                  (handle
                                    (kbtree-count-range-paged ov lo hi)
                                    [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)]))))]
                         [trunc 0]
                         [(not (tx-is-cow? tx))
                          (let-view ([sn (field tx snapshot)])
                            (db-root-idx-range-count sn index-id lo hi))]
                         [else
                          (with-view ([sn (field tx snapshot)]
                                      [cv (field tx cow-pager)])
                            (handle
                              (db-root-idx-range-count-paged sn index-id lo hi)
                              [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)]))])])
            (zext i64 (+ stale pend)))
          [(TableNotFound) -1]))))

;; ============================================================================
;; Serializable MVCC Validation (Epoch + Staleness + WW + Point RW + Phantoms + Indexes)
;; ============================================================================

;; Verify table `table-id` is active in `cur` with exact `expected-epoch` (> 0).
(define-fn (check-table-epoch-mismatch [cur : (Ref (Shared DbRoot))]
                                       [table-id : u32]
                                       [expected-epoch : u64]) -> bool
  (if (= expected-epoch 0)
      #t
      (!= (db-root-table-epoch cur table-id) expected-epoch)))

;; Verify index `index-id` is active in `cur` with exact `expected-epoch` (> 0).
(define-fn (check-index-epoch-mismatch [cur : (Ref (Shared DbRoot))]
                                       [index-id : u32]
                                       [expected-epoch : u64]) -> bool
  (if (= expected-epoch 0)
      #t
      (!= (db-root-index-epoch cur index-id) expected-epoch)))

;; Verify table epoch matches in BOTH `snap` and `cur`, and check whether `key`
;; was modified since `snap-ver`.
(define-fn (check-key-conflict [snap : (Ref (Shared DbRoot))]
                               [cur  : (Ref (Shared DbRoot))]
                               [snap-ver : u64]
                               [table-id : u32]
                               [expected-epoch : u64]
                               [key  : i64]) -> bool
  (if (= expected-epoch 0)
      #t
      (match (db-root-lookup-table-info cur table-id)
        [(NoTableInfo) #t]
        [(SomeTableInfo cur-ep cur-tree)
         (if (!= cur-ep expected-epoch)
             #t
             (match (db-root-lookup-table-info snap table-id)
               [(NoTableInfo) #t]
               [(SomeTableInfo snap-ep snap-tree)
                (if (!= snap-ep expected-epoch)
                    #t
                    (btree-key-modified-since? snap-tree cur-tree snap-ver key))]))])))

;; Verify table epoch matches in BOTH `snap` and `cur`, and check whether ANY key
;; in `[lo, hi]` was inserted, updated, or deleted since `snap-ver`.
(define-fn (check-range-conflict [snap : (Ref (Shared DbRoot))]
                                 [cur  : (Ref (Shared DbRoot))]
                                 [snap-ver : u64]
                                 [table-id : u32]
                                 [expected-epoch : u64]
                                 [lo   : i64]
                                 [hi   : i64]) -> bool
  (if (= expected-epoch 0)
      #t
      (match (db-root-lookup-table-info cur table-id)
        [(NoTableInfo) #t]
        [(SomeTableInfo cur-ep cur-tree)
         (if (!= cur-ep expected-epoch)
             #t
             (match (db-root-lookup-table-info snap table-id)
               [(NoTableInfo) #t]
               [(SomeTableInfo snap-ep snap-tree)
                (if (!= snap-ep expected-epoch)
                    #t
                    (btree-range-modified-since? snap-tree cur-tree snap-ver lo hi))]))])))

;; Verify index epoch matches in BOTH `snap` and `cur`, and check whether `key`
;; in `index-id` was modified since `snap-ver`.
(define-fn (check-idx-key-conflict [snap : (Ref (Shared DbRoot))]
                                   [cur  : (Ref (Shared DbRoot))]
                                   [snap-ver : u64]
                                   [index-id : u32]
                                   [expected-epoch : u64]
                                   [key  : (Ref Bytes)]) -> bool
  (if (= expected-epoch 0)
      #t
      (match (db-root-lookup-index-info cur index-id)
        [(NoIndexInfo) #t]
        [(SomeIndexInfo cur-ep cur-tree)
         (if (!= cur-ep expected-epoch)
             #t
             (match (db-root-lookup-index-info snap index-id)
               [(NoIndexInfo) #t]
               [(SomeIndexInfo snap-ep snap-tree)
                (if (!= snap-ep expected-epoch)
                    #t
                    (kbtree-key-modified-since? snap-tree cur-tree snap-ver key))]))])))

;; Verify index epoch matches in BOTH `snap` and `cur`, and check whether ANY key
;; in the entire `index-id` tree was inserted, updated, deleted, or truncated since `snap-ver`.
(define-fn (check-idx-all-conflict [snap : (Ref (Shared DbRoot))]
                                   [cur  : (Ref (Shared DbRoot))]
                                   [snap-ver : u64]
                                   [index-id : u32]
                                   [expected-epoch : u64]) -> bool
  (if (= expected-epoch 0)
      #t
      (match (db-root-lookup-index-info cur index-id)
        [(NoIndexInfo) #t]
        [(SomeIndexInfo cur-ep cur-tree)
         (if (!= cur-ep expected-epoch)
             #t
             (match (db-root-lookup-index-info snap index-id)
               [(NoIndexInfo) #t]
               [(SomeIndexInfo snap-ep _snap-tree)
                (if (!= snap-ep expected-epoch)
                    #t
                    (> (kbnode-max-ver cur-tree) snap-ver))]))])))

;; Verify index epoch matches in BOTH `snap` and `cur`, and check whether ANY key
;; in `[lo, hi]` of `index-id` was inserted, updated, or deleted since `snap-ver`.
(define-fn (check-idx-range-conflict [snap : (Ref (Shared DbRoot))]
                                     [cur  : (Ref (Shared DbRoot))]
                                     [snap-ver : u64]
                                     [index-id : u32]
                                     [expected-epoch : u64]
                                     [lo   : (Ref Bytes)]
                                     [hi   : (Ref Bytes)]) -> bool
  (if (= expected-epoch 0)
      #t
      (match (db-root-lookup-index-info cur index-id)
        [(NoIndexInfo) #t]
        [(SomeIndexInfo cur-ep cur-tree)
         (if (!= cur-ep expected-epoch)
             #t
             (match (db-root-lookup-index-info snap index-id)
               [(NoIndexInfo) #t]
               [(SomeIndexInfo snap-ep snap-tree)
                (if (!= snap-ep expected-epoch)
                    #t
                    (kbtree-range-modified-since? snap-tree cur-tree snap-ver lo hi))]))])))

;; Vector-backed SSI validators (O(N), skipping inactive overwritten log entries!)
(define-fn (writes-vec-has-conflict? [ws : (Ref (Vec WriteEntry))]
                                     [snap : (Ref (Shared DbRoot))]
                                     [cur  : (Ref (Shared DbRoot))]
                                     [snap-ver : u64]
                                     [cur-ver  : u64]) -> bool
  (let ([n (vec-len ws)])
    (loop ([i : u64 0]) #:invariant (<= i n)
      (if (< i n)
          (let ([bad (vec-with-ref ws i
                       (lambda ([e : (Ref WriteEntry)])
                         (and (field e active)
                              (if (> cur-ver snap-ver)
                                  (check-key-conflict snap cur snap-ver
                                                      (field e table-id)
                                                      (field e table-epoch)
                                                      (field e key))
                                  (check-table-epoch-mismatch cur
                                                              (field e table-id)
                                                              (field e table-epoch)))))
                       #f)])
            (if bad #t (recur (+ i 1))))
          #f))))

(define-fn (idx-writes-vec-has-conflict? [iws : (Ref (Vec IdxWriteEntry))]
                                         [snap : (Ref (Shared DbRoot))]
                                         [cur  : (Ref (Shared DbRoot))]
                                         [snap-ver : u64]
                                         [cur-ver  : u64]) -> bool
  (let ([n (vec-len iws)])
    (loop ([i : u64 0]) #:invariant (<= i n)
      (if (< i n)
          (let ([bad (vec-with-ref iws i
                       (lambda ([e : (Ref IdxWriteEntry)])
                         (and (field e active)
                              (if (> cur-ver snap-ver)
                                  (let-view ([ek (field e key)])
                                    (check-idx-key-conflict snap cur snap-ver
                                                            (field e index-id)
                                                            (field e index-epoch)
                                                            ek))
                                  (check-index-epoch-mismatch cur
                                                              (field e index-id)
                                                              (field e index-epoch)))))
                       #f)])
            (if bad #t (recur (+ i 1))))
          #f))))

(define-fn (read-keys-vec-has-conflict? [rks : (Ref (Vec ReadKeyEntry))]
                                        [snap : (Ref (Shared DbRoot))]
                                        [cur  : (Ref (Shared DbRoot))]
                                        [snap-ver : u64]
                                        [epoch-only : bool]) -> bool
  (let ([n (vec-len rks)])
    (loop ([i : u64 0]) #:invariant (<= i n)
      (if (< i n)
          (let ([bad (vec-with-ref rks i
                       (lambda ([e : (Ref ReadKeyEntry)])
                         (if epoch-only
                             (check-table-epoch-mismatch cur
                                                         (field e table-id)
                                                         (field e table-epoch))
                             (check-key-conflict snap cur snap-ver
                                                 (field e table-id)
                                                 (field e table-epoch)
                                                 (field e key))))
                       #f)])
            (if bad #t (recur (+ i 1))))
          #f))))

(define-fn (read-ranges-vec-has-conflict? [rrs : (Ref (Vec ReadRangeEntry))]
                                          [snap : (Ref (Shared DbRoot))]
                                          [cur  : (Ref (Shared DbRoot))]
                                          [snap-ver : u64]
                                          [epoch-only : bool]) -> bool
  (let ([n (vec-len rrs)])
    (loop ([i : u64 0]) #:invariant (<= i n)
      (if (< i n)
          (let ([bad (vec-with-ref rrs i
                       (lambda ([e : (Ref ReadRangeEntry)])
                         (if epoch-only
                             (check-table-epoch-mismatch cur
                                                         (field e table-id)
                                                         (field e table-epoch))
                             (check-range-conflict snap cur snap-ver
                                                   (field e table-id)
                                                   (field e table-epoch)
                                                   (field e lo)
                                                   (field e hi))))
                       #f)])
            (if bad #t (recur (+ i 1))))
          #f))))

(define-fn (idx-read-ranges-vec-has-conflict? [irrs : (Ref (Vec IdxReadRangeEntry))]
                                              [arena : (Ref Bytes)]
                                              [snap : (Ref (Shared DbRoot))]
                                              [cur  : (Ref (Shared DbRoot))]
                                              [snap-ver : u64]
                                              [epoch-only : bool]) -> bool
  (let ([n (vec-len irrs)])
    (loop ([i : u64 0]) #:invariant (<= i n)
      (if (< i n)
          (let ([bad (vec-with-ref irrs i
                       (lambda ([e : (Ref IdxReadRangeEntry)])
                         (if epoch-only
                             (check-index-epoch-mismatch cur
                                                         (field e index-id)
                                                         (field e index-epoch))
                             (if (field e unbounded-hi)
                                 (check-idx-all-conflict snap cur snap-ver
                                                         (field e index-id)
                                                         (field e index-epoch))
                                 (let ([lo (bytes-sub-copy arena (field e lo-off) (field e lo-len))]
                                       [hi (bytes-sub-copy arena (field e hi-off) (field e hi-len))])
                                   (check-idx-range-conflict snap cur snap-ver
                                                             (field e index-id)
                                                             (field e index-epoch)
                                                             lo hi)))))
                       #f)])
            (if bad #t (recur (+ i 1))))
          #f))))

(define-fn (truncs-vec-has-conflict? [tt : (Ref (Vec TruncEntry))]
                                     [snap : (Ref (Shared DbRoot))]
                                     [cur  : (Ref (Shared DbRoot))]
                                     [snap-ver : u64]
                                     [cur-ver  : u64]) -> bool
  (let ([n (vec-len tt)])
    (loop ([i : u64 0]) #:invariant (<= i n)
      (if (< i n)
          (let* ([e (trunc-vec-get tt i)]
                 [bad (if (> cur-ver snap-ver)
                          (check-range-conflict snap cur snap-ver
                                                (field e table-id)
                                                (field e table-epoch)
                                                -9223372036854775808
                                                9223372036854775807)
                          (check-table-epoch-mismatch cur
                                                      (field e table-id)
                                                      (field e table-epoch)))])
            (if bad #t (recur (+ i 1))))
          #f))))

;; Record that `tx` read `sqlite_master` / `sqlite_schema` so any concurrent DDL
;; committed after `tx.snap-ver` triggers an SSI conflict at commit time.
(define-fn (tx-record-schema-read! [tx : (Mut TxState)]) -> Unit
  (set-field! tx read-schema #t))

(define-fn (table-chunk-any-active? [tc : (Ref TableChunk)]) -> bool
  (let ([hit (loop ([i : u64 0]) #:invariant (<= i 16)
               (if (< i 16)
                   (if (with-view ([s tc -> (field slots) array-slice (slice-at i)]) (field s active))
                       #t
                       (recur (+ i 1)))
                   #f))])
    (if hit
        #t
        (let-view ([nxt (field tc next)])
          (match nxt
            [(NoTableChunk) #f]
            [(SomeTableChunk bx)
             (let-view ([nt (box-deref bx)])
               (table-chunk-any-active? nt))])))))

(define-fn (table-chunk-schema-changed? [a : (Ref TableChunk)]
                                        [b : (Ref TableChunk)]) -> bool
  (let ([diff (loop ([i : u64 0]) #:invariant (<= i 16)
                (if (< i 16)
                    (let ([d (with-view ([sa a -> (field slots) array-slice (slice-at i)]
                                         [sb b -> (field slots) array-slice (slice-at i)])
                               (if (!= (field sa active) (field sb active))
                                   #t
                                   (if (not (field sa active))
                                       #f
                                       (or (!= (field sa table-epoch) (field sb table-epoch))
                                           (with-view ([na  (field sa name)]
                                                       [nb  (field sb name)]
                                                       [sca (field sa schema-blob)]
                                                       [scb (field sb schema-blob)])
                                             (or (not (bytes-eq na nb))
                                                 (not (bytes-eq sca scb))))))))])
                      (if d #t (recur (+ i 1))))
                    #f))])
    (if diff
        #t
        (with-view ([na (field a next)]
                    [nb (field b next)])
          (match na
            [(NoTableChunk)
             (match nb
               [(NoTableChunk) #f]
               [(SomeTableChunk bx)
                (let-view ([nt (box-deref bx)]) (table-chunk-any-active? nt))])]
            [(SomeTableChunk bxa)
             (match nb
               [(NoTableChunk)
                (let-view ([nt (box-deref bxa)]) (table-chunk-any-active? nt))]
               [(SomeTableChunk bxb)
                (with-view ([ta (box-deref bxa)]
                            [tb (box-deref bxb)])
                  (table-chunk-schema-changed? ta tb))])])))))

(define-fn (index-chunk-any-active? [ic : (Ref IndexChunk)]) -> bool
  (let ([hit (loop ([i : u64 0]) #:invariant (<= i 16)
               (if (< i 16)
                   (if (with-view ([s ic -> (field slots) array-slice (slice-at i)]) (field s active))
                       #t
                       (recur (+ i 1)))
                   #f))])
    (if hit
        #t
        (let-view ([nxt (field ic next)])
          (match nxt
            [(NoIndexChunk) #f]
            [(SomeIndexChunk bx)
             (let-view ([nt (box-deref bx)])
               (index-chunk-any-active? nt))])))))

(define-fn (index-chunk-schema-changed? [a : (Ref IndexChunk)]
                                        [b : (Ref IndexChunk)]) -> bool
  (let ([diff (loop ([i : u64 0]) #:invariant (<= i 16)
                (if (< i 16)
                    (let ([d (with-view ([sa a -> (field slots) array-slice (slice-at i)]
                                         [sb b -> (field slots) array-slice (slice-at i)])
                               (if (!= (field sa active) (field sb active))
                                   #t
                                   (if (not (field sa active))
                                       #f
                                       (or (!= (field sa index-epoch) (field sb index-epoch))
                                           (!= (field sa table-id) (field sb table-id))
                                           (with-view ([na (field sa name)]
                                                       [nb (field sb name)]
                                                       [qa (field sa sql)]
                                                       [qb (field sb sql)])
                                             (or (not (bytes-eq na nb))
                                                 (not (bytes-eq qa qb))))))))])
                      (if d #t (recur (+ i 1))))
                    #f))])
    (if diff
        #t
        (with-view ([na (field a next)]
                    [nb (field b next)])
          (match na
            [(NoIndexChunk)
             (match nb
               [(NoIndexChunk) #f]
               [(SomeIndexChunk bx)
                (let-view ([nt (box-deref bx)]) (index-chunk-any-active? nt))])]
            [(SomeIndexChunk bxa)
             (match nb
               [(NoIndexChunk)
                (let-view ([nt (box-deref bxa)]) (index-chunk-any-active? nt))]
               [(SomeIndexChunk bxb)
                (with-view ([ta (box-deref bxa)]
                            [tb (box-deref bxb)])
                  (index-chunk-schema-changed? ta tb))])])))))

(define-fn (db-root-schema-changed? [snap : (Ref (Shared DbRoot))]
                                    [cur  : (Ref (Shared DbRoot))]) -> bool
  (with-view ([sr (shared-deref snap)]
              [cr (shared-deref cur)])
    (if (or (!= (field sr table-count) (field cr table-count))
            (!= (field sr index-count) (field cr index-count)))
        #t
        (or (with-view ([st (field sr tables)]
                        [ct (field cr tables)])
              (table-chunk-schema-changed? st ct))
            (with-view ([si (field sr indexes)]
                        [ci (field cr indexes)])
              (index-chunk-schema-changed? si ci))))))

;; #t when `cur` does not descend from `tx`'s snapshot. The per-key and per-range checks
;; below compare `ver` with `snap-ver`, which says nothing across two histories.
(define-fn (tx-snapshot-diverged? [tx : (Ref TxState)] [cur : (Ref (Shared DbRoot))]) -> bool
  (let-view ([sn (field tx snapshot)])
    (!= (db-root-lineage sn) (db-root-lineage cur))))

;; Validate `tx` against `cur` root under `max-lag` policy.
;; Returns #t if there is ANY conflict (staleness, DDL table/index epoch, WW, RW, or phantom).
(define-fn (tx-conflicts-with-root? [tx : (Ref TxState)]
                                    [cur : (Ref (Shared DbRoot))]
                                    [max-lag : u64]) -> bool
  (let ([snap-ver (field tx snap-ver)]
        [cur-ver  (db-root-commit-seq cur)]
        [has-ddl  (> (let-view ([ops (field tx ddl-ops)]) (vec-len ops)) 0)]
        [has-w    (or (> (field tx write-count) 0)
                      (> (field tx idx-write-count) 0)
                      (> (field tx trunc-count) 0))])
    (cond
      ;; 1. Idle-transaction / snapshot-lag policy
      [(and (> max-lag 0)
            (> cur-ver snap-ver)
            (> (- cur-ver snap-ver) max-lag))
       #t]

      ;; 2. Explicit read-only transactions never conflict on DML/DDL
      [(field tx read-only)
       #f]

      ;; A branch switch/reset/promote replaced the root since `tx` began.
      [(and (or has-ddl has-w) (tx-snapshot-diverged? tx cur))
       #t]

      ;; 3. Staged DDL transaction: requires exact snapshot match (cur-ver == snap-ver).
      ;;    Any concurrent commit aborts with Conflict; when cur-ver == snap-ver there are
      ;;    zero concurrent mutations so staged slot IDs & writes cannot conflict.
      [has-ddl
       (!= cur-ver snap-ver)]

      ;; 4. Read-write tx with empty write-sets: check DDL table/index/schema epoch invalidation only
      [(not has-w)
       (and (> cur-ver snap-ver)
            (with-view ([sn   (field tx snapshot)]
                        [rks  (field tx read-keys)]
                        [rrs  (field tx read-ranges)]
                        [irrs (field tx idx-read-ranges)]
                        [iar  (field tx idx-read-arena)])
              (or (and (field tx read-schema) (db-root-schema-changed? sn cur))
                  (read-keys-vec-has-conflict? rks sn cur snap-ver #t)
                  (read-ranges-vec-has-conflict? rrs sn cur snap-ver #t)
                  (idx-read-ranges-vec-has-conflict? irrs iar sn cur snap-ver #t))))]

      ;; 4. Write-bearing transaction: full SSI validation (truncs + WW + RW + phantoms + indexes + epochs)
      [else
       (with-view ([sn   (field tx snapshot)]
                   [tt   (field tx truncated-tables)]
                   [ws   (field tx writes)]
                   [iws  (field tx idx-writes)]
                   [rks  (field tx read-keys)]
                   [rrs  (field tx read-ranges)]
                   [irrs (field tx idx-read-ranges)]
                   [iar  (field tx idx-read-arena)])
         (or (truncs-vec-has-conflict? tt sn cur snap-ver cur-ver)
             (writes-vec-has-conflict? ws sn cur snap-ver cur-ver)
             (idx-writes-vec-has-conflict? iws sn cur snap-ver cur-ver)
             (and (> cur-ver snap-ver)
                  (or (and (field tx read-schema) (db-root-schema-changed? sn cur))
                      (read-keys-vec-has-conflict? rks sn cur snap-ver #f)
                      (read-ranges-vec-has-conflict? rrs sn cur snap-ver #f)
                      (idx-read-ranges-vec-has-conflict? irrs iar sn cur snap-ver #f)))))])))

;; Paged SSI validators for CoW on-disk `BOnDisk` / `KBOnDisk` trees (transparently fault pages on demand).
(define-fn (check-key-conflict-paged [snap : (Ref (Shared DbRoot))]
                                     [cur  : (Ref (Shared DbRoot))]
                                     [snap-ver : u64]
                                     [table-id : u32]
                                     [expected-epoch : u64]
                                     [key  : i64]) -> bool
  #:effects (LoadBNode)
  (if (= expected-epoch 0)
      #t
      (match (db-root-lookup-table-info cur table-id)
        [(NoTableInfo) #t]
        [(SomeTableInfo cur-ep cur-tree)
         (if (!= cur-ep expected-epoch)
             #t
             (match (db-root-lookup-table-info snap table-id)
               [(NoTableInfo) #t]
               [(SomeTableInfo snap-ep snap-tree)
                (if (!= snap-ep expected-epoch)
                    #t
                    (btree-key-modified-since-paged? snap-tree cur-tree snap-ver key))]))])))

(define-fn (check-range-conflict-paged [snap : (Ref (Shared DbRoot))]
                                       [cur  : (Ref (Shared DbRoot))]
                                       [snap-ver : u64]
                                       [table-id : u32]
                                       [expected-epoch : u64]
                                       [lo   : i64]
                                       [hi   : i64]) -> bool
  #:effects (LoadBNode)
  (if (= expected-epoch 0)
      #t
      (match (db-root-lookup-table-info cur table-id)
        [(NoTableInfo) #t]
        [(SomeTableInfo cur-ep cur-tree)
         (if (!= cur-ep expected-epoch)
             #t
             (match (db-root-lookup-table-info snap table-id)
               [(NoTableInfo) #t]
               [(SomeTableInfo snap-ep snap-tree)
                (if (!= snap-ep expected-epoch)
                    #t
                    (btree-range-modified-since-paged? snap-tree cur-tree snap-ver lo hi))]))])))

(define-fn (check-idx-key-conflict-paged [snap : (Ref (Shared DbRoot))]
                                         [cur  : (Ref (Shared DbRoot))]
                                         [snap-ver : u64]
                                         [index-id : u32]
                                         [expected-epoch : u64]
                                         [key  : (Ref Bytes)]) -> bool
  #:effects (LoadKBNode)
  (if (= expected-epoch 0)
      #t
      (match (db-root-lookup-index-info cur index-id)
        [(NoIndexInfo) #t]
        [(SomeIndexInfo cur-ep cur-tree)
         (if (!= cur-ep expected-epoch)
             #t
             (match (db-root-lookup-index-info snap index-id)
               [(NoIndexInfo) #t]
               [(SomeIndexInfo snap-ep snap-tree)
                (if (!= snap-ep expected-epoch)
                    #t
                    (kbtree-key-modified-since-paged? snap-tree cur-tree snap-ver key))]))])))

(define-fn (check-idx-range-conflict-paged [snap : (Ref (Shared DbRoot))]
                                           [cur  : (Ref (Shared DbRoot))]
                                           [snap-ver : u64]
                                           [index-id : u32]
                                           [expected-epoch : u64]
                                           [lo   : (Ref Bytes)]
                                           [hi   : (Ref Bytes)]) -> bool
  #:effects (LoadKBNode)
  (if (= expected-epoch 0)
      #t
      (match (db-root-lookup-index-info cur index-id)
        [(NoIndexInfo) #t]
        [(SomeIndexInfo cur-ep cur-tree)
         (if (!= cur-ep expected-epoch)
             #t
             (match (db-root-lookup-index-info snap index-id)
               [(NoIndexInfo) #t]
               [(SomeIndexInfo snap-ep snap-tree)
                (if (!= snap-ep expected-epoch)
                    #t
                    (kbtree-range-modified-since-paged? snap-tree cur-tree snap-ver lo hi))]))])))

(define-fn (writes-vec-has-conflict-paged? [ws : (Ref (Vec WriteEntry))]
                                           [snap : (Ref (Shared DbRoot))]
                                           [cur  : (Ref (Shared DbRoot))]
                                           [snap-ver : u64]
                                           [cur-ver  : u64]) -> bool
  #:effects (LoadBNode)
  (vec-with-slice #:types (WriteEntry bool) ws
    (lambda ([s : (Ref (Slice WriteEntry n))] [n : u64])
      (loop ([i : u64 0]) #:invariant (<= i n)
        (if (< i n)
            (let ([bad (with-view ([e s -> (slice-at i)])
                         (and (field e active)
                              (if (> cur-ver snap-ver)
                                  (check-key-conflict-paged snap cur snap-ver
                                                            (field e table-id)
                                                            (field e table-epoch)
                                                            (field e key))
                                  (check-table-epoch-mismatch cur
                                                              (field e table-id)
                                                              (field e table-epoch)))))])
              (if bad #t (recur (+ i 1))))
            #f)))))

(define-fn (idx-writes-vec-has-conflict-paged? [iws : (Ref (Vec IdxWriteEntry))]
                                               [snap : (Ref (Shared DbRoot))]
                                               [cur  : (Ref (Shared DbRoot))]
                                               [snap-ver : u64]
                                               [cur-ver  : u64]) -> bool
  #:effects (LoadKBNode)
  (vec-with-slice #:types (IdxWriteEntry bool) iws
    (lambda ([s : (Ref (Slice IdxWriteEntry n))] [n : u64])
      (loop ([i : u64 0]) #:invariant (<= i n)
        (if (< i n)
            (let ([bad (with-view ([e s -> (slice-at i)])
                         (and (field e active)
                              (if (> cur-ver snap-ver)
                                  (let-view ([ek (field e key)])
                                    (check-idx-key-conflict-paged snap cur snap-ver
                                                                  (field e index-id)
                                                                  (field e index-epoch)
                                                                  ek))
                                  (check-index-epoch-mismatch cur
                                                              (field e index-id)
                                                              (field e index-epoch)))))])
              (if bad #t (recur (+ i 1))))
            #f)))))

(define-fn (read-keys-vec-has-conflict-paged? [rks : (Ref (Vec ReadKeyEntry))]
                                              [snap : (Ref (Shared DbRoot))]
                                              [cur  : (Ref (Shared DbRoot))]
                                              [snap-ver : u64]
                                              [epoch-only : bool]) -> bool
  #:effects (LoadBNode)
  (vec-with-slice #:types (ReadKeyEntry bool) rks
    (lambda ([s : (Ref (Slice ReadKeyEntry n))] [n : u64])
      (loop ([i : u64 0]) #:invariant (<= i n)
        (if (< i n)
            (let ([bad (with-view ([e s -> (slice-at i)])
                         (if epoch-only
                             (check-table-epoch-mismatch cur
                                                         (field e table-id)
                                                         (field e table-epoch))
                             (check-key-conflict-paged snap cur snap-ver
                                                       (field e table-id)
                                                       (field e table-epoch)
                                                       (field e key))))])
              (if bad #t (recur (+ i 1))))
            #f)))))

(define-fn (read-ranges-vec-has-conflict-paged? [rrs : (Ref (Vec ReadRangeEntry))]
                                                [snap : (Ref (Shared DbRoot))]
                                                [cur  : (Ref (Shared DbRoot))]
                                                [snap-ver : u64]
                                                [epoch-only : bool]) -> bool
  #:effects (LoadBNode)
  (vec-with-slice #:types (ReadRangeEntry bool) rrs
    (lambda ([s : (Ref (Slice ReadRangeEntry n))] [n : u64])
      (loop ([i : u64 0]) #:invariant (<= i n)
        (if (< i n)
            (let ([bad (with-view ([e s -> (slice-at i)])
                         (if epoch-only
                             (check-table-epoch-mismatch cur
                                                         (field e table-id)
                                                         (field e table-epoch))
                             (check-range-conflict-paged snap cur snap-ver
                                                         (field e table-id)
                                                         (field e table-epoch)
                                                         (field e lo)
                                                         (field e hi))))])
              (if bad #t (recur (+ i 1))))
            #f)))))

(define-fn (idx-read-ranges-vec-has-conflict-paged? [irrs : (Ref (Vec IdxReadRangeEntry))]
                                                    [arena : (Ref Bytes)]
                                                    [snap : (Ref (Shared DbRoot))]
                                                    [cur  : (Ref (Shared DbRoot))]
                                                    [snap-ver : u64]
                                                    [epoch-only : bool]) -> bool
  #:effects (LoadKBNode)
  (vec-with-slice #:types (IdxReadRangeEntry bool) irrs
    (lambda ([s : (Ref (Slice IdxReadRangeEntry n))] [n : u64])
      (loop ([i : u64 0]) #:invariant (<= i n)
        (if (< i n)
            (let ([bad (with-view ([e s -> (slice-at i)])
                         (if epoch-only
                             (check-index-epoch-mismatch cur
                                                         (field e index-id)
                                                         (field e index-epoch))
                             (if (field e unbounded-hi)
                                 (check-idx-all-conflict snap cur snap-ver
                                                         (field e index-id)
                                                         (field e index-epoch))
                                 (let ([lo (bytes-sub-copy arena (field e lo-off) (field e lo-len))]
                                       [hi (bytes-sub-copy arena (field e hi-off) (field e hi-len))])
                                   (check-idx-range-conflict-paged snap cur snap-ver
                                                                   (field e index-id)
                                                                   (field e index-epoch)
                                                                   lo hi)))))])
              (if bad #t (recur (+ i 1))))
            #f)))))

(define-fn (truncs-vec-has-conflict-paged? [tt : (Ref (Vec TruncEntry))]
                                           [snap : (Ref (Shared DbRoot))]
                                           [cur  : (Ref (Shared DbRoot))]
                                           [snap-ver : u64]
                                           [cur-ver  : u64]) -> bool
  #:effects (LoadBNode)
  (let ([n (vec-len tt)])
    (loop ([i : u64 0]) #:invariant (<= i n)
      (if (< i n)
          (let* ([e (trunc-vec-get tt i)]
                 [bad (if (> cur-ver snap-ver)
                          (check-range-conflict-paged snap cur snap-ver
                                                      (field e table-id)
                                                      (field e table-epoch)
                                                      -9223372036854775808
                                                      9223372036854775807)
                          (check-table-epoch-mismatch cur
                                                      (field e table-id)
                                                      (field e table-epoch)))])
            (if bad #t (recur (+ i 1))))
          #f))))

(define-fn (tx-conflicts-with-root-paged? [tx : (Ref TxState)]
                                          [cur : (Ref (Shared DbRoot))]
                                          [max-lag : u64]) -> bool
  #:effects (LoadBNode LoadKBNode)
  (let ([snap-ver (field tx snap-ver)]
        [cur-ver  (db-root-commit-seq cur)]
        [has-ddl  (> (let-view ([ops (field tx ddl-ops)]) (vec-len ops)) 0)]
        [has-w    (or (> (field tx write-count) 0)
                      (> (field tx idx-write-count) 0)
                      (> (field tx trunc-count) 0))])
    (cond
      [(and (> max-lag 0)
            (> cur-ver snap-ver)
            (> (- cur-ver snap-ver) max-lag))
       #t]
      [(field tx read-only)
       #f]
      [(and (or has-ddl has-w) (tx-snapshot-diverged? tx cur))
       #t]
      [has-ddl
       (!= cur-ver snap-ver)]
      [(not has-w)
       (and (> cur-ver snap-ver)
            (with-view ([sn   (field tx snapshot)]
                        [rks  (field tx read-keys)]
                        [rrs  (field tx read-ranges)]
                        [irrs (field tx idx-read-ranges)]
                        [iar  (field tx idx-read-arena)])
              (or (and (field tx read-schema) (db-root-schema-changed? sn cur))
                  (read-keys-vec-has-conflict-paged? rks sn cur snap-ver #t)
                  (read-ranges-vec-has-conflict-paged? rrs sn cur snap-ver #t)
                  (idx-read-ranges-vec-has-conflict-paged? irrs iar sn cur snap-ver #t))))]
      [else
       (with-view ([sn   (field tx snapshot)]
                   [tt   (field tx truncated-tables)]
                   [ws   (field tx writes)]
                   [iws  (field tx idx-writes)]
                   [rks  (field tx read-keys)]
                   [rrs  (field tx read-ranges)]
                   [irrs (field tx idx-read-ranges)]
                   [iar  (field tx idx-read-arena)])
         (or (truncs-vec-has-conflict-paged? tt sn cur snap-ver cur-ver)
             (writes-vec-has-conflict-paged? ws sn cur snap-ver cur-ver)
             (idx-writes-vec-has-conflict-paged? iws sn cur snap-ver cur-ver)
             (and (> cur-ver snap-ver)
                  (or (and (field tx read-schema) (db-root-schema-changed? sn cur))
                      (read-keys-vec-has-conflict-paged? rks sn cur snap-ver #f)
                      (read-ranges-vec-has-conflict-paged? rrs sn cur snap-ver #f)
                      (idx-read-ranges-vec-has-conflict-paged? irrs iar sn cur snap-ver #f)))))])))

;; Commit-time staged DDL application (in-memory `:memory:` engine): applies each `TxDdlOp`
;; at its exact staged `slot-id` and bumps `eng.next-table-epoch` / `eng.next-index-epoch`.
(define-fn (db-root-apply-ddl-ops-mem! [eng : (Ref DbEngine)]
                                       [dst : (Mut DbRoot)]
                                       [ops : (Ref (Vec TxDdlOp))]) -> Unit
  (let ([n (vec-len ops)])
    (loop ([i : u64 0]) #:invariant (<= i n)
      (when (< i n)
        (let* ([op  (ddl-ops-get ops i)]
               [k   (field op kind)]
               [sid (field op slot-id)]
               [tid (field op table-id)])
          (cond
            [(= k 1)
             (let* ([idx        (zext u64 sid)]
                    [was-active (let-view ([tc (field dst tables)])
                                  (table-chunk-active? tc idx))]
                    [ep0        (atomic-fetch-add! (field eng next-table-epoch) 1)]
                    [ep         (if (= ep0 0) 1 ep0)])
               (unless was-active
                 (set-field! dst table-count (+ (field dst table-count) 1)))
               (let ([nm (let-view ([on (field op name)]) (bytes-clone on))]
                     [bl (let-view ([ob (field op blob)]) (bytes-clone ob))])
                 (let-view #:mut ([tc (field dst tables)])
                   (table-chunk-set-slot! tc idx (TableSlot #t sid ep nm bl (btree-empty))))))]
            [(= k 2)
             (let* ([idx        (zext u64 sid)]
                    [was-active (let-view ([tc (field dst tables)])
                                  (table-chunk-active? tc idx))]
                    [_ep        (atomic-fetch-add! (field eng next-table-epoch) 1)])
               (when was-active
                 (let ([old-tc (field dst table-count)])
                   (set-field! dst table-count (if (> old-tc 0) (- old-tc 1) 0)))
                 (let-view #:mut ([tc (field dst tables)])
                   (table-chunk-set-slot! tc idx (TableSlot #f 0 0 (bytes-empty) (bytes-empty) (btree-empty)))))
               (let ([dropped (let-view #:mut ([ic (field dst indexes)])
                                (index-chunk-drop-for-table! ic sid))])
                 (when (> dropped 0)
                   (let ([_iep (atomic-fetch-add! (field eng next-index-epoch) 1)]) (void))
                   (let ([old-ic (field dst index-count)])
                     (set-field! dst index-count (if (>= old-ic dropped) (- old-ic dropped) 0))))))]
            [(= k 3)
             (db-root-set-table-epoch! dst sid (atomic-fetch-add! (field eng next-table-epoch) 1))
             (let-view ([bl (field op blob)])
               (let-view #:mut ([tc (field dst tables)])
                 (let ([_ok (table-chunk-update-schema! tc (zext u64 sid) bl)])
                   (void))))]
            [(= k 4)
             (db-root-set-table-epoch! dst tid (atomic-fetch-add! (field eng next-table-epoch) 1))
             (let* ([idx        (zext u64 sid)]
                    [was-active (let-view ([ic (field dst indexes)])
                                  (index-chunk-active? ic idx))]
                    [ep0        (atomic-fetch-add! (field eng next-index-epoch) 1)]
                    [ep         (if (= ep0 0) 1 ep0)])
               (unless was-active
                 (set-field! dst index-count (+ (field dst index-count) 1)))
               (let ([nm (let-view ([on (field op name)]) (bytes-clone on))]
                     [bl (let-view ([ob (field op blob)]) (bytes-clone ob))])
                 (let-view #:mut ([ic (field dst indexes)])
                   (index-chunk-set-slot! ic idx (IndexSlot #t sid ep tid (field op flags) nm bl (ddl-index-tree op))))))]
            [(= k 5)
             (db-root-retag-index-table! eng dst (zext u64 sid))
             (let* ([idx        (zext u64 sid)]
                    [was-active (let-view ([ic (field dst indexes)])
                                  (index-chunk-active? ic idx))]
                    [_iep       (atomic-fetch-add! (field eng next-index-epoch) 1)])
               (when was-active
                 (let ([old-ic (field dst index-count)])
                   (set-field! dst index-count (if (> old-ic 0) (- old-ic 1) 0)))
                 (let-view #:mut ([ic (field dst indexes)])
                   (index-chunk-set-slot! ic idx (IndexSlot #f 0 0 0 (trunc u8 0) (bytes-empty) (bytes-empty) (kbtree-empty))))))]
            [else (void)]))
        (recur (+ i 1))))))

;; Commit-time staged DDL application (Path B CoW engine): applies each `TxDdlOp` at its
;; exact staged `slot-id`, retires pages of dropped tables/indexes via `RetireBPage`/`RetireKBPage`,
;; and bumps `eng.next-table-epoch` / `eng.next-index-epoch`.
(define-fn (db-root-apply-ddl-ops-paged! [eng : (Ref DbEngine)]
                                         [dst : (Mut DbRoot)]
                                         [ops : (Ref (Vec TxDdlOp))]) -> Unit
  #:effects (LoadBNode LoadKBNode RetireBPage RetireKBPage)
  (let ([n (vec-len ops)])
    (loop ([i : u64 0]) #:invariant (<= i n)
      (when (< i n)
        (let* ([op  (ddl-ops-get ops i)]
               [k   (field op kind)]
               [sid (field op slot-id)]
               [tid (field op table-id)])
          (cond
            [(= k 1)
             (let* ([idx        (zext u64 sid)]
                    [was-active (let-view ([tc (field dst tables)])
                                  (table-chunk-active? tc idx))]
                    [ep0        (atomic-fetch-add! (field eng next-table-epoch) 1)]
                    [ep         (if (= ep0 0) 1 ep0)])
               (if was-active
                   (let-view ([tc (field dst tables)])
                     (table-chunk-retire-slot-paged! tc idx))
                   (set-field! dst table-count (+ (field dst table-count) 1)))
               (let ([nm (let-view ([on (field op name)]) (bytes-clone on))]
                     [bl (let-view ([ob (field op blob)]) (bytes-clone ob))])
                 (let-view #:mut ([tc (field dst tables)])
                   (table-chunk-set-slot! tc idx (TableSlot #t sid ep nm bl (btree-empty))))))]
            [(= k 2)
             (let* ([idx        (zext u64 sid)]
                    [was-active (let-view ([tc (field dst tables)])
                                  (table-chunk-active? tc idx))]
                    [_ep        (atomic-fetch-add! (field eng next-table-epoch) 1)])
               (when was-active
                 (let-view ([tc (field dst tables)])
                   (table-chunk-retire-slot-paged! tc idx))
                 (let ([old-tc (field dst table-count)])
                   (set-field! dst table-count (if (> old-tc 0) (- old-tc 1) 0)))
                 (let-view #:mut ([tc (field dst tables)])
                   (table-chunk-set-slot! tc idx (TableSlot #f 0 0 (bytes-empty) (bytes-empty) (btree-empty)))))
               (let ([dropped (let-view #:mut ([ic (field dst indexes)])
                                (index-chunk-drop-for-table-paged! ic sid))])
                 (when (> dropped 0)
                   (let ([_iep (atomic-fetch-add! (field eng next-index-epoch) 1)]) (void))
                   (let ([old-ic (field dst index-count)])
                     (set-field! dst index-count (if (>= old-ic dropped) (- old-ic dropped) 0))))))]
            [(= k 3)
             (db-root-set-table-epoch! dst sid (atomic-fetch-add! (field eng next-table-epoch) 1))
             (let-view ([bl (field op blob)])
               (let-view #:mut ([tc (field dst tables)])
                 (let ([_ok (table-chunk-update-schema! tc (zext u64 sid) bl)])
                   (void))))]
            [(= k 4)
             (db-root-set-table-epoch! dst tid (atomic-fetch-add! (field eng next-table-epoch) 1))
             (let* ([idx        (zext u64 sid)]
                    [was-active (let-view ([ic (field dst indexes)])
                                  (index-chunk-active? ic idx))]
                    [ep0        (atomic-fetch-add! (field eng next-index-epoch) 1)]
                    [ep         (if (= ep0 0) 1 ep0)])
               (if was-active
                   (let-view ([ic (field dst indexes)])
                     (index-chunk-retire-slot-paged! ic idx))
                   (set-field! dst index-count (+ (field dst index-count) 1)))
               (let ([nm (let-view ([on (field op name)]) (bytes-clone on))]
                     [bl (let-view ([ob (field op blob)]) (bytes-clone ob))])
                 (let-view #:mut ([ic (field dst indexes)])
                   (index-chunk-set-slot! ic idx (IndexSlot #t sid ep tid (field op flags) nm bl (ddl-index-tree op))))))]
            [(= k 5)
             (db-root-retag-index-table! eng dst (zext u64 sid))
             (let* ([idx        (zext u64 sid)]
                    [was-active (let-view ([ic (field dst indexes)])
                                  (index-chunk-active? ic idx))]
                    [_iep       (atomic-fetch-add! (field eng next-index-epoch) 1)])
               (when was-active
                 (let-view ([ic (field dst indexes)])
                   (index-chunk-retire-slot-paged! ic idx))
                 (let ([old-ic (field dst index-count)])
                   (set-field! dst index-count (if (> old-ic 0) (- old-ic 1) 0)))
                 (let-view #:mut ([ic (field dst indexes)])
                   (index-chunk-set-slot! ic idx (IndexSlot #f 0 0 0 (trunc u8 0) (bytes-empty) (bytes-empty) (kbtree-empty))))))]
            [else (void)]))
        (recur (+ i 1))))))

;; Apply staged DDL ops, truncations, AND active primary + secondary index writes of `tx` atomically onto ONE CoW `DbRoot`.
;; Uses O(1) CoW clear for truncated tables/indexes and bottom-up `btree-from-sorted-packed` /
;; `kbtree-from-sorted-packed` bulk loaders whenever committing >= 16 writes into an empty tree!
(define-fn (db-root-apply-tx-writes [eng : (Ref DbEngine)]
                                    [cur : (Ref (Shared DbRoot))]
                                    [tx : (Ref TxState)]
                                    [new-ver : u64]
                                    [next-rid : u64]) -> (Shared DbRoot)
  (let ([new-root (db-root-clone-struct cur new-ver next-rid)])
    ;; 0. Staged transactional DDL ops (applied BEFORE truncations & DML writes so slot IDs match!)
    (let ([ddl-len (let-view ([ops (field tx ddl-ops)]) (vec-len ops))])
      (when (> ddl-len 0)
        (let-view ([ops (field tx ddl-ops)])
          (db-root-apply-ddl-ops-mem! eng new-root ops))))

    ;; 1. O(1) table & dependent secondary-index truncation (preserving `max-ver = new-ver` for SSI!)
    (when (> (field tx trunc-count) 0)
      (let ([trunc-tids (vec-new #:types (u32))])
        (let-view ([tm (field tx truncated-table-map)])
          (hashmap-for-each tm
            (lambda ([tid-ref : (Ref u32)] [_m : (Ref TruncMarks)])
              (vec-push! trunc-tids (deref tid-ref)))))
        (let ([nt (vec-len trunc-tids)])
          (loop ([i : u64 0]) #:invariant (<= i nt)
            (when (< i nt)
              (let ([tid (vec-u32-get trunc-tids i)])
                (let-view #:mut ([tc (field new-root tables)])
                  (table-chunk-truncate-slot! tc (zext u64 tid) new-ver))
                (let-view #:mut ([ic (field new-root indexes)])
                  (index-chunk-clear-for-table! ic tid new-ver)))
              (recur (+ i 1)))))))

    ;; 2. Primary table writes (bulk-load fast path for empty tables with >= 16 writes!)
    (let ([wlen (let-view ([ws (field tx writes)]) (vec-len ws))])
      (when (> wlen 0)
        (let ([bulk-tids (vec-new #:types (u32))]
              [bulk-done (hashmap-new #:types (u32 u64))])
          (when (>= wlen 16)
            (let-view ([dt (field tx dirty-tables)]
                       [tc (field new-root tables)])
              (hashmap-for-each dt
                (lambda ([tid-ref : (Ref u32)] [cnt-ref : (Ref u64)])
                  (let ([tid (deref tid-ref)]
                        [cnt (deref cnt-ref)])
                    (when (and (>= cnt 16)
                               (table-chunk-is-tree-empty? tc (zext u64 tid)))
                      (vec-push! bulk-tids tid)))))))
          (let ([nb (vec-len bulk-tids)])
            (let* ([bulk-applied
                   (loop ([b : u64 0] [applied : u64 0]) #:invariant (<= b nb)
                     (if (< b nb)
                         (let* ([tid (vec-u32-get bulk-tids b)]
                                [tm  (tx-get-table-trunc tx tid)]
                                [min-i (if (field tm truncated) (field tm data-mark) 0)]
                                [tr  (let-view ([ws (field tx writes)])
                                       (build-bulk-table-tree ws tid min-i new-ver))]
                                [dc  (let-view ([dt (field tx dirty-tables)])
                                       (dirty-count-get dt tid))])
                           (let-view #:mut ([tc (field new-root tables)])
                             (table-chunk-set-tree! tc (zext u64 tid) tr))
                           (u32-set-insert! bulk-done tid)
                           (recur (+ b 1) (+ applied dc)))
                         applied))]
                  ;; Large write batches commit as one merge rebuild per table, as on the
                  ;; paged path, instead of one path copy per write.
                  [rebuilt
                   (if (>= wlen 256)
                       (let* ([rb-tids (let-view ([tc (field new-root tables)])
                                         (collect-rebuild-table-tids tx tc bulk-done))]
                              [nr (vec-len rb-tids)])
                         (loop ([r : u64 0] [applied : u64 0]) #:invariant (<= r nr)
                           (if (< r nr)
                               (let* ([tid  (vec-u32-get rb-tids r)]
                                      [dc   (let-view ([dt (field tx dirty-tables)])
                                              (dirty-count-get dt tid))]
                                      [done (let-view ([ws (field tx writes)])
                                              (let-view #:mut ([tc (field new-root tables)])
                                                (table-merge-rebuild-mem! tc ws tid new-ver)))])
                                 (if done
                                     (begin
                                       (u32-set-insert! bulk-done tid)
                                       (recur (+ r 1) (+ applied dc)))
                                     (recur (+ r 1) applied)))
                               applied)))
                       0)])
              (when (< (+ bulk-applied rebuilt) wlen)
                (let-view ([ws (field tx writes)])
                  (loop ([i : u64 0]) #:invariant (<= i wlen)
                    (when (< i wlen)
                      (vec-with-ref ws i
                        (lambda ([w : (Ref WriteEntry)])
                          (when (field w active)
                            (let ([tid (field w table-id)])
                              (let ([skip-bulk (and (> (hashmap-len bulk-done) 0) (u32-set-contains? bulk-done tid))]
                                    [tm (tx-get-table-trunc tx tid)])
                                (unless (or skip-bulk
                                            (and (field tm truncated) (< i (field tm data-mark))))
                                  (let-view ([wv (field w val)])
                                    (let-view #:mut ([tc (field new-root tables)])
                                      (table-chunk-apply-write! tc
                                                                (zext u64 tid)
                                                                (field w is-delete)
                                                                (field w key)
                                                                wv
                                                                new-ver)))))))
                          (void))
                        (void))
                      (recur (+ i 1)))))))))))

    ;; 3. Secondary index writes (bulk-load fast path for empty indexes with >= 16 writes!)
    (let ([iwlen (let-view ([iws (field tx idx-writes)]) (vec-len iws))])
      (when (> iwlen 0)
        (let ([bulk-iids (if (>= iwlen 16)
                             (let-view ([di (field tx dirty-indexes)]
                                        [ic (field new-root indexes)])
                               (collect-bulk-idx-iids di ic))
                             (vec-new #:types (u32)))]
              [bulk-done (hashmap-new #:types (u32 u64))])
          (let ([nb (vec-len bulk-iids)])
            (let* ([bulk-applied
                   (loop ([b : u64 0] [applied : u64 0]) #:invariant (<= b nb)
                     (if (< b nb)
                         (let* ([iid (vec-u32-get bulk-iids b)]
                                [tm  (tx-get-index-trunc tx iid)]
                                [min-i (if (field tm truncated) (field tm idx-mark) 0)]
                                [ktr (let-view ([iws (field tx idx-writes)])
                                       (build-bulk-idx-tree iws iid min-i new-ver))]
                                [dc  (let-view ([di (field tx dirty-indexes)])
                                       (dirty-count-get di iid))])
                           (let-view #:mut ([ic (field new-root indexes)])
                             (index-chunk-set-tree! ic (zext u64 iid) ktr))
                           (u32-set-insert! bulk-done iid)
                           (recur (+ b 1) (+ applied dc)))
                         applied))]
                  ;; Large write batches commit as one merge rebuild per index.
                  [rebuilt
                   (if (>= iwlen 256)
                       (let* ([rb-iids (let-view ([ic (field new-root indexes)])
                                         (collect-rebuild-idx-iids tx ic bulk-done))]
                              [nr (vec-len rb-iids)])
                         (loop ([r : u64 0] [applied : u64 0]) #:invariant (<= r nr)
                           (if (< r nr)
                               (let* ([iid  (vec-u32-get rb-iids r)]
                                      [dc   (let-view ([di (field tx dirty-indexes)])
                                              (dirty-count-get di iid))]
                                      [done (let-view ([iws (field tx idx-writes)])
                                              (let-view #:mut ([ic (field new-root indexes)])
                                                (idx-merge-rebuild-mem! ic iws iid new-ver)))])
                                 (if done
                                     (begin
                                       (u32-set-insert! bulk-done iid)
                                       (recur (+ r 1) (+ applied dc)))
                                     (recur (+ r 1) applied)))
                               applied)))
                       0)])
              (when (< (+ bulk-applied rebuilt) iwlen)
                (let-view ([iws (field tx idx-writes)])
                  (loop ([i : u64 0]) #:invariant (<= i iwlen)
                    (when (< i iwlen)
                      (vec-with-ref iws i
                        (lambda ([w : (Ref IdxWriteEntry)])
                          (when (field w active)
                            (let ([iid (field w index-id)])
                              (let ([skip-bulk (and (> (hashmap-len bulk-done) 0) (u32-set-contains? bulk-done iid))]
                                    [tm (tx-get-index-trunc tx iid)])
                                (unless (or skip-bulk
                                            (and (field tm truncated) (< i (field tm idx-mark))))
                                  (with-view ([wk (field w key)]
                                              [wv (field w val)])
                                    (let-view #:mut ([ic (field new-root indexes)])
                                      (index-chunk-apply-write! ic
                                                                (zext u64 iid)
                                                                (field w is-delete)
                                                                wk
                                                                (field w rowid)
                                                                wv
                                                                new-ver)))))))
                          (void))
                        (void))
                      (recur (+ i 1)))))))))))
    ;; 4. Logical replication log capture (0 overhead when no slots active)
    (let ([dummy-delta (CowDelta #f (bytes-empty))])
      (db-root-append-repl-log-mem! eng cur new-root tx new-ver dummy-delta))
    (share new-root)))

;; Non-effectful HashMap helpers for `db-root-apply-tx-writes-paged-struct` (specialize ONCE!).
(define-fn (u32-set-insert! [m : (Mut (HashMap u32 u64))] [k : u32]) -> Unit
  (let ([one : u64 1])
    (let ([_ins (hashmap-insert! m k one
                  (lambda ([x : (Ref u32)]) (hash-u32 x))
                  (lambda ([a : (Ref u32)] [b : (Ref u32)]) (eq-u32 a b)))])
      (void))))

(define-fn (u32-set-contains? [m : (Ref (HashMap u32 u64))] [k : u32]) -> bool
  (hashmap-contains? m k
    (lambda ([x : (Ref u32)]) (hash-u32 x))
    (lambda ([a : (Ref u32)] [b : (Ref u32)]) (eq-u32 a b))))

(define-fn (collect-trunc-tids [tm : (Ref (HashMap u32 TruncMarks))]) -> (Vec u32)
  (let ([out (vec-new #:types (u32))])
    (hashmap-for-each tm
      (lambda ([tid-ref : (Ref u32)] [_m : (Ref TruncMarks)])
        (vec-push! out (deref tid-ref))))
    out))

(define-fn (collect-bulk-table-tids [dt : (Ref (HashMap u32 u64))]
                                    [tc : (Ref TableChunk)]) -> (Vec u32)
  (let ([out (vec-new #:types (u32))])
    (hashmap-for-each dt
      (lambda ([tid-ref : (Ref u32)] [cnt-ref : (Ref u64)])
        (let ([tid (deref tid-ref)]
              [cnt (deref cnt-ref)])
          (when (and (>= cnt 16)
                     (table-chunk-is-tree-empty? tc (zext u64 tid)))
            (vec-push! out tid)))))
    out))

(define-fn (collect-bulk-idx-iids [di : (Ref (HashMap u32 u64))]
                                  [ic : (Ref IndexChunk)]) -> (Vec u32)
  (let ([out (vec-new #:types (u32))])
    (hashmap-for-each di
      (lambda ([iid-ref : (Ref u32)] [cnt-ref : (Ref u64)])
        (let ([iid (deref iid-ref)]
              [cnt (deref cnt-ref)])
          (when (and (>= cnt 16)
                     (index-chunk-is-tree-empty? ic (zext u64 iid)))
            (vec-push! out iid)))))
    out))

;; Tables whose writes commit as one merge rebuild (`btree-merge-rebuild-paged`) rather than
;; write by write: at least 256 writes and at least an eighth of the rows. Leaves out tables
;; in `done` (bulk loaded) and truncated ones.
(define-fn (collect-rebuild-table-tids [tx : (Ref TxState)]
                                       [tc : (Ref TableChunk)]
                                       [done : (Ref (HashMap u32 u64))]) -> (Vec u32)
  (let ([cands (vec-new #:types (u32))])
    (let-view ([dt (field tx dirty-tables)])
      (hashmap-for-each dt
        (lambda ([tid-ref : (Ref u32)] [cnt-ref : (Ref u64)])
          (let ([tid (deref tid-ref)]
                [cnt (deref cnt-ref)])
            (when (and (>= cnt 256)
                       (<= (shr (table-chunk-tree-count tc (zext u64 tid)) 3) cnt))
              (vec-push! cands tid))))))
    (let ([n (vec-len cands)]
          [out (vec-new #:types (u32))])
      (loop ([i : u64 0]) #:invariant (<= i n)
        (when (< i n)
          (let* ([tid (vec-u32-get cands i)]
                 [tm  (tx-get-table-trunc tx tid)])
            (unless (or (field tm truncated) (u32-set-contains? done tid))
              (vec-push! out tid)))
          (recur (+ i 1))))
      out)))

(define-struct MergeWrites #:layout c
  [ok    : bool]
  [arena : Bytes]
  [items : (Vec BPackedItem)])

;; The active writes to `table-id` as merge items (`BMERGE_DELETE_LEN` marks a delete), in
;; log order; `ok` is #f when the values overflow the items' u32 offsets.
(define-fn (collect-merge-writes [ws : (Ref (Vec WriteEntry))] [table-id : u32]) -> MergeWrites
  (vec-with-slice #:types (WriteEntry MergeWrites) ws
    (lambda ([s : (Ref (Slice WriteEntry n))] [n : u64])
      (let ([mw (MergeWrites #t (bytes-with-cap 0) (vec-new #:types (BPackedItem)))])
        (loop ([i : u64 0]) #:invariant (<= i n)
          (when (< i n)
            (with-view ([e s -> (slice-at i)])
              (when (and (field e active) (= (field e table-id) table-id))
                (if (field e is-delete)
                    (with-view #:mut ([its (field mw items)])
                      (vec-push! its (BPackedItem (field e key) 0 (BMERGE_DELETE_LEN))))
                    (let-view ([v (field e val)])
                      (let ([voff (with-view ([a (field mw arena)]) (bytes-len a))]
                            [vlen (bytes-len v)])
                        (if (and (< vlen #x7FFFFFFF) (< voff (- #xFFFFFFF0 vlen)))
                            (begin
                              (when (> vlen 0)
                                (with-view #:mut ([a (field mw arena)])
                                  (bytes-append! a v)))
                              (with-view #:mut ([its (field mw items)])
                                (vec-push! its (BPackedItem (field e key)
                                                            (trunc u32 voff)
                                                            (trunc u32 vlen)))))
                            (set-field! mw ok #f)))))))
            (recur (+ i 1))))
        mw))))

;; Commits the writes to `table-id` (not truncated in this tx) as one merge rebuild of its
;; tree. Returns #f, changing nothing, when they do not fit `collect-merge-writes`.
(define-fn (table-merge-rebuild! [tc : (Mut TableChunk)] [ws : (Ref (Vec WriteEntry))]
                                 [table-id : u32] [ver : u64]) -> bool
  #:effects (LoadBNode RetireBPage)
  (let ([mw (collect-merge-writes ws table-id)])
    (if (not (field mw ok))
        #f
        (begin
          (with-view #:mut ([its (field mw items)])
            (bpacked-sort! its))
          (let ([est (+ (table-chunk-tree-count tc (zext u64 table-id))
                        (with-view ([its (field mw items)]) (vec-len its)))])
            (with-view ([a (field mw arena)]
                        [its (field mw items)])
              (table-chunk-rebuild-slot! tc (zext u64 table-id) a its est ver)))
          #t))))

;; Indexes whose writes commit as one merge rebuild (`kbtree-merge-rebuild-paged`): as
;; `collect-rebuild-table-tids`.
(define-fn (collect-rebuild-idx-iids [tx : (Ref TxState)]
                                     [ic : (Ref IndexChunk)]
                                     [done : (Ref (HashMap u32 u64))]) -> (Vec u32)
  (let ([cands (vec-new #:types (u32))])
    (let-view ([di (field tx dirty-indexes)])
      (hashmap-for-each di
        (lambda ([iid-ref : (Ref u32)] [cnt-ref : (Ref u64)])
          (let ([iid (deref iid-ref)]
                [cnt (deref cnt-ref)])
            (when (and (>= cnt 256)
                       (<= (shr (index-chunk-tree-count ic (zext u64 iid)) 3) cnt))
              (vec-push! cands iid))))))
    (let ([n (vec-len cands)]
          [out (vec-new #:types (u32))])
      (loop ([i : u64 0]) #:invariant (<= i n)
        (when (< i n)
          (let* ([iid (vec-u32-get cands i)]
                 [tm  (tx-get-index-trunc tx iid)])
            (unless (or (field tm truncated) (u32-set-contains? done iid))
              (vec-push! out iid)))
          (recur (+ i 1))))
      out)))

(define-struct MergeIdxWrites #:layout c
  [ok    : bool]
  [arena : Bytes]
  [items : (Vec KPackedItem)]   ; key order; `rowid` the write's rowid
  [dels  : (Vec u8)])           ; parallel to `items`: 1 deletes

;; The active writes to `index-id` as key-sorted merge items; `ok` is #f when the keys
;; overflow the items' u32 offsets.
(define-fn (collect-merge-idx-writes [iws : (Ref (Vec IdxWriteEntry))] [index-id : u32]) -> MergeIdxWrites
  (vec-with-slice #:types (IdxWriteEntry MergeIdxWrites) iws
    (lambda ([s : (Ref (Slice IdxWriteEntry n))] [n : u64])
      (let ([arena (bytes-with-cap 0)]
            [byidx (vec-new #:types (KPackedItem))])   ; `rowid` = index of the write
        (let ([ok (loop ([i : u64 0] [ok : bool #t]) #:invariant (<= i n)
                    (if (< i n)
                        (let ([ok2
                               (with-view ([e s -> (slice-at i)])
                                 (if (and (field e active) (= (field e index-id) index-id))
                                     (with-view ([k e -> (field key)]
                                                 [v e -> (field val)])
                                       (let ([koff (bytes-len arena)]
                                             [klen (bytes-len k)]
                                             [vlen (bytes-len v)])
                                         (if (and (= vlen 0) (< klen #x7FFFFFFF) (< koff (- #xFFFFFFF0 klen)))
                                             (begin
                                               (when (> klen 0)
                                                 (bytes-append! arena k))
                                               (vec-push! byidx (KPackedItem (bytes-window-u64 k 0)
                                                                             (trunc u32 koff)
                                                                             (trunc u32 klen)
                                                                             (zext i64 i)))
                                               ok)
                                             #f)))
                                     ok))])
                          (recur (+ i 1) ok2))
                        ok))])
          (kpacked-sort! arena byidx)
          (let* ([m     (vec-len byidx)]
                 [items (vec-with-cap #:types (KPackedItem) m)]
                 [dels  (vec-with-cap #:types (u8) m)])
            (vec-with-slice #:types (KPackedItem Unit) byidx
              (lambda ([bs : (Ref (Slice KPackedItem bn))] [bn : u64])
                (loop ([j : u64 0]) #:invariant (<= j bn)
                  (when (< j bn)
                    (with-view ([it bs -> (slice-at j)])
                      (let ([wi (zext u64 (field it rowid))])
                        (when (< wi n)
                          (with-view ([e s -> (slice-at wi)])
                            (vec-push! items (KPackedItem (field it head) (field it koff)
                                                          (field it klen) (field e rowid)))
                            (vec-push! dels (if (field e is-delete) 1 0))))))
                    (recur (+ j 1))))))
            (MergeIdxWrites ok arena items dels)))))))

(define-struct MergeIdxKvWrites #:layout c
  [ok     : bool]
  [karena : Bytes]
  [varena : Bytes]
  [items  : (Vec KPackedKvItem)]
  [dels   : (Vec u8)])

(define-fn (collect-merge-idx-kv-writes [iws : (Ref (Vec IdxWriteEntry))] [index-id : u32]) -> MergeIdxKvWrites
  (vec-with-slice #:types (IdxWriteEntry MergeIdxKvWrites) iws
    (lambda ([s : (Ref (Slice IdxWriteEntry n))] [n : u64])
      (let ([karena (bytes-with-cap 0)]
            [varena (bytes-with-cap 0)]
            [byidx  (vec-new #:types (KPackedKvItem))])
        (let ([ok (loop ([i : u64 0] [ok : bool #t]) #:invariant (<= i n)
                    (if (< i n)
                        (let ([ok2
                               (with-view ([e s -> (slice-at i)])
                                 (if (and (field e active) (= (field e index-id) index-id))
                                     (with-view ([k e -> (field key)]
                                                 [v e -> (field val)])
                                       (let ([koff (bytes-len karena)]
                                             [klen (bytes-len k)]
                                             [voff (bytes-len varena)]
                                             [vlen (bytes-len v)])
                                         (if (and (< klen #x7FFFFFFF) (< koff (- #xFFFFFFF0 klen))
                                                  (< vlen #x7FFFFFFF) (< voff (- #xFFFFFFF0 vlen)))
                                             (begin
                                               (when (> klen 0) (bytes-append! karena k))
                                               (when (> vlen 0) (bytes-append! varena v))
                                               (vec-push! byidx (KPackedKvItem (bytes-window-u64 k 0)
                                                                               (trunc u32 koff) (trunc u32 klen)
                                                                               (trunc u32 voff) (trunc u32 vlen)
                                                                               (zext i64 i)))
                                               ok)
                                             #f)))
                                     ok))])
                          (recur (+ i 1) ok2))
                        ok))])
          (kpacked-kv-sort! karena byidx)
          (let* ([m     (vec-len byidx)]
                 [items (vec-with-cap #:types (KPackedKvItem) m)]
                 [dels  (vec-with-cap #:types (u8) m)])
            (vec-with-slice #:types (KPackedKvItem Unit) byidx
              (lambda ([bs : (Ref (Slice KPackedKvItem bn))] [bn : u64])
                (loop ([j : u64 0]) #:invariant (<= j bn)
                  (when (< j bn)
                    (with-view ([it bs -> (slice-at j)])
                      (let ([wi (zext u64 (field it rowid))])
                        (when (< wi n)
                          (with-view ([e s -> (slice-at wi)])
                            (vec-push! items (KPackedKvItem (field it head)
                                                            (field it koff) (field it klen)
                                                            (field it voff) (field it vlen)
                                                            (field e rowid)))
                            (vec-push! dels (if (field e is-delete) 1 0))))))
                    (recur (+ j 1))))))
            (MergeIdxKvWrites ok karena varena items dels)))))))

;; Commits the writes to `index-id` (not truncated in this tx) as one merge rebuild of its
;; tree. Uses value-aware `kbtree-merge-rebuild-kv-paged` for clustered PK slots (`flags & 1 != 0`).
(define-fn (idx-merge-rebuild! [ic : (Mut IndexChunk)] [iws : (Ref (Vec IdxWriteEntry))]
                               [index-id : u32] [ver : u64]) -> bool
  #:effects (LoadKBNode RetireKBPage)
  (let ([clustered? (!= (bitand (index-chunk-flags ic (zext u64 index-id)) (COW_IDX_FLAG_CLUSTERED_PK)) 0)])
    (if clustered?
        (let ([mw (collect-merge-idx-kv-writes iws index-id)])
          (if (not (field mw ok))
              #f
              (let ([est (+ (index-chunk-tree-count ic (zext u64 index-id))
                            (with-view ([its (field mw items)]) (vec-len its)))])
                (with-view ([ka  (field mw karena)]
                            [va  (field mw varena)]
                            [its (field mw items)]
                            [ds  (field mw dels)])
                  (index-chunk-rebuild-slot-kv! ic (zext u64 index-id) ka va its ds est ver))
                #t)))
        (let ([mw (collect-merge-idx-writes iws index-id)])
          (if (not (field mw ok))
              #f
              (let ([est (+ (index-chunk-tree-count ic (zext u64 index-id))
                            (with-view ([its (field mw items)]) (vec-len its)))])
                (with-view ([a (field mw arena)]
                            [its (field mw items)]
                            [ds (field mw dels)])
                  (index-chunk-rebuild-slot! ic (zext u64 index-id) a its ds est ver))
                #t))))))

;; `table-merge-rebuild!` / `idx-merge-rebuild!` for `:memory:` roots, whose trees hold no
;; on-disk pages: nothing is loaded and nothing is retired.
(define-fn (table-merge-rebuild-mem! [tc : (Mut TableChunk)] [ws : (Ref (Vec WriteEntry))]
                                     [table-id : u32] [ver : u64]) -> bool
  (handle
    (table-merge-rebuild! tc ws table-id ver)
    [(LoadBNode _p _t) (btree-empty)]
    [(RetireBPage _p)  (void)]))

(define-fn (idx-merge-rebuild-mem! [ic : (Mut IndexChunk)] [iws : (Ref (Vec IdxWriteEntry))]
                                   [index-id : u32] [ver : u64]) -> bool
  (handle
    (idx-merge-rebuild! ic iws index-id ver)
    [(LoadKBNode _p _t) (kbtree-empty)]
    [(RetireKBPage _p)  (void)]))

;; ============================================================================
;; Storage-Agnostic Commit-Time Logical Replication Capture
;; ============================================================================

(define-fn (repl-u64-map-set! [m : (Mut (HashMap u64 u64))] [k : u64] [v : u64]) -> Unit
  (let ([_ins (hashmap-insert! m k v
                (lambda ([x : (Ref u64)]) (hash-u64 x))
                (lambda ([a : (Ref u64)] [b : (Ref u64)]) (eq-u64 a b)))])
    (void)))

(define-fn (repl-u64-map-get [m : (Ref (HashMap u64 u64))] [k : u64]) -> u64
  (if (= (hashmap-len m) 0)
      0
      (hashmap-with-ref m k
        (lambda ([x : (Ref u64)]) (hash-u64 x))
        (lambda ([a : (Ref u64)] [b : (Ref u64)]) (eq-u64 a b))
        (lambda ([v : (Ref u64)]) (deref v))
        0)))

(define-fn (repl-u32-map-set! [m : (Mut (HashMap u32 u64))] [k : u32] [v : u64]) -> Unit
  (let ([_ins (hashmap-insert! m k v
                (lambda ([x : (Ref u32)]) (hash-u32 x))
                (lambda ([a : (Ref u32)] [b : (Ref u32)]) (eq-u32 a b)))])
    (void)))

(define-fn (repl-u32-map-get [m : (Ref (HashMap u32 u64))] [k : u32]) -> u64
  (if (= (hashmap-len m) 0)
      0
      (hashmap-with-ref m k
        (lambda ([x : (Ref u32)]) (hash-u32 x))
        (lambda ([a : (Ref u32)] [b : (Ref u32)]) (eq-u32 a b))
        (lambda ([v : (Ref u64)]) (deref v))
        0)))

;; Check if `name` starts with "__mvcc_" (covers __mvcc_repl_*, __mvcc_trig_*, __mvcc_view_*).
(define-fn (repl-is-hidden-mvcc-name? [name : (Ref Bytes)]) -> bool
  (if (repl-is-internal-name? name)
      #t
      (let ([n (bytes-len name)])
        (if (< n 7)
            #f
            (bytes-with-slice #:types (bool) name
              (lambda ([s : (Ref (Slice u8 len))] [len : u64])
                (if (< len 7)
                    #f
                    (and (= (slice-ref s 0) (trunc u8 95))   ;; '_'
                         (= (slice-ref s 1) (trunc u8 95))   ;; '_'
                         (= (slice-ref s 2) (trunc u8 109))  ;; 'm'
                         (= (slice-ref s 3) (trunc u8 118))  ;; 'v'
                         (= (slice-ref s 4) (trunc u8 99))   ;; 'c'
                         (= (slice-ref s 5) (trunc u8 99))   ;; 'c'
                         (= (slice-ref s 6) (trunc u8 95)))))))))) ;; '_'

(define-fn (repl-table-hidden? [cur : (Ref (Shared DbRoot))]
                               [new-tc : (Ref TableChunk)]
                               [tid : u32]) -> bool
  (match (table-chunk-get-name new-tc (zext u64 tid))
    [(SomeBytes nm) (repl-is-hidden-mvcc-name? nm)]
    [(NoBytes)
     (match (with-view ([ctc cur -> shared-deref (field tables)])
              (table-chunk-get-name ctc (zext u64 tid)))
       [(SomeBytes nm2) (repl-is-hidden-mvcc-name? nm2)]
       [(NoBytes) #f])]))

(define-fn (repl-table-name-or-empty [cur : (Ref (Shared DbRoot))]
                                     [new-tc : (Ref TableChunk)]
                                     [tid : u32]) -> Bytes
  (match (table-chunk-get-name new-tc (zext u64 tid))
    [(SomeBytes nm) nm]
    [(NoBytes)
     (match (with-view ([ctc cur -> shared-deref (field tables)])
              (table-chunk-get-name ctc (zext u64 tid)))
       [(SomeBytes nm2) nm2]
       [(NoBytes) (bytes-empty)])]))

(define-struct ReplCollapsedWrite #:layout c
  [op     : u8]     ;; 0=skip (INSERT+DELETE no-op), 1=INSERT, 2=UPDATE, 3=DELETE
  [old-pk : Bytes])

;; Find the latest `seq` (< max-seq) of any DROP_TABLE or ALTER_RENAME_TBL affecting `tid`.
(define-fn (repl-last-drop-seq-before [rds : (Ref (Vec TxReplDdl))] [tid : u32] [max-seq : u64]) -> i64
  (let ([n (vec-len rds)])
    (loop ([i : u64 0] [best : i64 -1]) #:invariant (<= i n)
      (if (< i n)
          (let ([hit (vec-with-ref rds i
                       (lambda ([d : (Ref TxReplDdl)])
                         (if (and (< (field d seq) max-seq)
                                  (or (and (= (field d ddl-kind) (REPL_DDL_DROP_TABLE))
                                           (= (field d table-id) tid))
                                      (and (= (field d ddl-kind) (REPL_DDL_ALTER_RENAME_TBL))
                                           (= (field d old-table-id) tid))))
                             (zext i64 (field d seq))
                             -1))
                       -1)])
            (recur (+ i 1) (if (> hit best) hit best)))
          best))))

;; Collapse same-tx `prev-idx` chain on `(tid, key)` after `min-idx` (truncate) and `drop-seq` (drop):
;;   INSERT -> UPDATE  ==> INSERT (no old-pk)
;;   INSERT -> DELETE  ==> NO-OP (op = 0)
;;   DELETE -> INSERT  ==> UPDATE (preserving DELETE's old-pk if any)
(define-fn (repl-collapse-write-chain [ws : (Ref (Vec WriteEntry))]
                                      [wi : u64]
                                      [min-idx : u64]
                                      [drop-seq : i64]
                                      [final-op : u8]
                                      [final-pk : (Ref Bytes)]) -> ReplCollapsedWrite
  (var ([first-op : u8 final-op])
    (var ([first-pk : Bytes (bytes-clone final-pk)])
      (var ([steps : u64 0])
        (let ([start-prev (vec-with-ref ws wi (lambda ([e : (Ref WriteEntry)]) (field e prev-idx)) -1)])
          (loop ([p : i64 start-prev])
            (when (and (>= p 0) (< steps 4096))
              (let ([up (zext u64 p)])
                (when (>= up min-idx)
                  (let ([pseq    (vec-with-ref ws up
                                   (lambda ([e : (Ref WriteEntry)]) (zext i64 (field e repl-seq)))
                                   -1)]
                        [pop     (vec-with-ref ws up
                                   (lambda ([e : (Ref WriteEntry)]) (field e repl-op))
                                   (trunc u8 0))]
                        [next-p  (vec-with-ref ws up
                                   (lambda ([e : (Ref WriteEntry)]) (field e prev-idx))
                                   -1)])
                    (when (and (> pseq drop-seq) (> pop (trunc u8 0)))
                      (set! first-op pop)
                      (let ([ppk (vec-with-ref ws up
                                   (lambda ([e : (Ref WriteEntry)])
                                     (let-view ([pk (field e old-pk)]) (bytes-clone pk)))
                                   (bytes-empty))])
                        (when (> (bytes-len ppk) 0)
                          (set! first-pk ppk)))
                      (set! steps (+ steps 1))
                      (recur next-p))))))))
        (cond
          [(and (= first-op (REPL_OP_INSERT)) (= final-op (REPL_OP_DELETE)))
           (ReplCollapsedWrite (trunc u8 0) (bytes-empty))]
          [(and (= first-op (REPL_OP_INSERT)) (= final-op (REPL_OP_UPDATE)))
           (ReplCollapsedWrite (REPL_OP_INSERT) (bytes-empty))]
          [(and (= first-op (REPL_OP_DELETE)) (= final-op (REPL_OP_INSERT)))
           (ReplCollapsedWrite (REPL_OP_UPDATE) first-pk)]
          [else
           (ReplCollapsedWrite final-op first-pk)])))))

(define-fn (repl-ddl-is-last-schema-for-tid? [rds : (Ref (Vec TxReplDdl))]
                                             [idx : u64]
                                             [tid : u32]) -> bool
  (let ([n (vec-len rds)])
    (if (>= idx n)
        #t
        (loop ([j : u64 (+ idx 1)]) #:invariant (<= j n)
          (if (< j n)
              (let ([same-tid (vec-with-ref rds j
                                (lambda ([d : (Ref TxReplDdl)])
                                  (and (= (field d table-id) tid) (> (field d schema-key) 0)))
                                #f)])
                (if same-tid #f (recur (+ j 1))))
              #t)))))

(define-fn (repl-ddl-get-seq [rds : (Ref (Vec TxReplDdl))] [idx : u64]) -> u64
  (vec-with-ref rds idx (lambda ([d : (Ref TxReplDdl)]) (field d seq)) #xFFFFFFFFFFFFFFFF))

(define-fn (repl-trunc-get-seq [tt : (Ref (Vec TruncEntry))] [idx : u64]) -> u64
  (vec-with-ref tt idx (lambda ([t : (Ref TruncEntry)]) (field t repl-seq)) #xFFFFFFFFFFFFFFFF))

(define-fn (repl-write-get-seq [ws : (Ref (Vec WriteEntry))] [idx : u64]) -> u64
  (vec-with-ref ws idx (lambda ([w : (Ref WriteEntry)]) (field w repl-seq)) #xFFFFFFFFFFFFFFFF))

(define-fn (repl-idx-tag-get-seq [tags : (Ref (Vec IdxReplTag))] [idx : u64]) -> u64
  (vec-with-ref tags idx (lambda ([t : (Ref IdxReplTag)]) (field t repl-seq)) #xFFFFFFFFFFFFFFFF))

;; Collapse same-tx `prev-idx` chain on a clustered PK `(iid, key)` after `min-idx` (truncate)
;; and `drop-seq` (drop), matching `repl-collapse-write-chain`.
(define-fn (repl-collapse-idx-write-chain [iws : (Ref (Vec IdxWriteEntry))]
                                          [tags : (Ref (Vec IdxReplTag))]
                                          [tag-map : (Ref (HashMap u64 u64))]
                                          [wpos : u64]
                                          [min-idx : u64]
                                          [drop-seq : i64]
                                          [final-op : u8]
                                          [final-pk : (Ref Bytes)]) -> ReplCollapsedWrite
  (var ([first-op : u8 final-op])
    (var ([first-pk : Bytes (bytes-clone final-pk)])
      (var ([steps : u64 0])
        (let ([start-prev (vec-with-ref iws wpos (lambda ([e : (Ref IdxWriteEntry)]) (field e prev-idx)) -1)])
          (loop ([p : i64 start-prev])
            (when (and (>= p 0) (< steps 4096))
              (let ([up (zext u64 p)])
                (when (>= up min-idx)
                  (let ([next-p (vec-with-ref iws up
                                  (lambda ([e : (Ref IdxWriteEntry)]) (field e prev-idx))
                                  -1)]
                        [t1     (repl-u64-map-get tag-map up)])
                    (when (> t1 0)
                      (let* ([ti   (- t1 1)]
                             [pseq (vec-with-ref tags ti
                                     (lambda ([t : (Ref IdxReplTag)]) (zext i64 (field t repl-seq)))
                                     -1)]
                             [pop  (vec-with-ref tags ti
                                     (lambda ([t : (Ref IdxReplTag)]) (field t repl-op))
                                     (trunc u8 0))])
                        (when (and (> pseq drop-seq) (> pop (trunc u8 0)))
                          (set! first-op pop)
                          (let ([ppk (vec-with-ref tags ti
                                       (lambda ([t : (Ref IdxReplTag)])
                                         (let-view ([pk (field t old-pk)]) (bytes-clone pk)))
                                       (bytes-empty))])
                            (when (> (bytes-len ppk) 0)
                              (set! first-pk ppk)))
                          (set! steps (+ steps 1))
                          (recur next-p))))))))))
        (cond
          [(and (= first-op (REPL_OP_INSERT)) (= final-op (REPL_OP_DELETE)))
           (ReplCollapsedWrite (trunc u8 0) (bytes-empty))]
          [(and (= first-op (REPL_OP_INSERT))
                (or (= final-op (REPL_OP_UPDATE)) (= final-op (REPL_OP_INSERT))))
           (ReplCollapsedWrite (REPL_OP_INSERT) (bytes-empty))]
          [(and (= first-op (REPL_OP_DELETE)) (= final-op (REPL_OP_INSERT)))
           (ReplCollapsedWrite (REPL_OP_UPDATE) first-pk)]
          [else
           (ReplCollapsedWrite final-op first-pk)])))))

;; Atomically capture logical replication DDL, TRUNCATE, and ROW events of `tx` into
;; `__mvcc_repl_schemas` and `__mvcc_repl_log` on `new-root` at `new-ver`, keeping `delta`
;; synchronized for Tier-1 inline deltas (NVMe NORMAL / S3 meta/head).
;; Zero overhead when `eng.repl-active == 0`.
(define-fn (db-root-append-repl-log-paged! [eng : (Ref DbEngine)]
                                           [cur : (Ref (Shared DbRoot))]
                                           [new-root : (Mut DbRoot)]
                                           [tx : (Ref TxState)]
                                           [new-ver : u64]
                                           [delta : (Mut CowDelta)]) -> Unit
  #:effects (LoadBNode RetireBPage)
  (when (and (!= (atomic-load (field eng repl-active) #:order relaxed) 0)
             (not (field tx repl-suppress)))
    (let* ([log-nm  (repl-name-log)]
           [sch-nm  (repl-name-schemas)]
           [log-tid (let-view ([tc (field new-root tables)])
                      (table-chunk-find-by-name tc log-nm 0))]
           [sch-tid (let-view ([tc (field new-root tables)])
                      (table-chunk-find-by-name tc sch-nm 0))])
      (when (and (>= log-tid 0) (>= sch-tid 0))
        (let* ([log-u32 (trunc u32 log-tid)]
               [sch-u32 (trunc u32 sch-tid)]
               [nd      (let-view ([rds (field tx repl-ddls)]) (vec-len rds))]
               [nt      (let-view ([tt  (field tx truncated-tables)]) (vec-len tt))]
               [nw      (let-view ([ws  (field tx writes)]) (vec-len ws))]
               [ni      (let-view ([irt (field tx idx-repl-tags)]) (vec-len irt))]
               [skey-map (hashmap-new #:types (u64 u64))]
               [idx-tag-map (hashmap-new #:types (u64 u64))])
          ;; 0. Map clustered `idx-write-pos -> (+ tag-idx 1)` for O(1) chain collapse.
          (when (> ni 0)
            (loop ([i : u64 0]) #:invariant (<= i ni)
              (when (< i ni)
                (let ([wpos (let-view ([irt (field tx idx-repl-tags)])
                              (vec-with-ref irt i (lambda ([t : (Ref IdxReplTag)]) (field t idx-write-pos)) 0))])
                  (repl-u64-map-set! idx-tag-map wpos (+ i 1)))
                (recur (+ i 1)))))
          ;; 1. Map every tx-local `schema-key` (> 0) to its committed `table_epoch`.
          ;;    The final schema-producing DDL for an active table gets `new-root`'s exact
          ;;    `table-epoch`; any earlier intermediate DDL in the same tx gets a fresh epoch.
          (loop ([i : u64 0]) #:invariant (<= i nd)
            (when (< i nd)
              (let* ([tid (let-view ([rds (field tx repl-ddls)])
                            (vec-with-ref rds i (lambda ([d : (Ref TxReplDdl)]) (field d table-id)) (trunc u32 0)))]
                     [sk  (let-view ([rds (field tx repl-ddls)])
                            (vec-with-ref rds i (lambda ([d : (Ref TxReplDdl)]) (field d schema-key)) 0))])
                (when (> sk 0)
                  (let* ([active? (let-view ([tc (field new-root tables)])
                                    (table-chunk-active? tc (zext u64 tid)))]
                         [is-last (let-view ([rds (field tx repl-ddls)])
                                    (repl-ddl-is-last-schema-for-tid? rds i tid))]
                         [ep      (if (and active? is-last)
                                      (let-view ([tc (field new-root tables)])
                                        (table-chunk-epoch tc (zext u64 tid)))
                                      (let ([e0 (atomic-fetch-add! (field eng next-table-epoch) 1)])
                                        (if (= e0 0) 1 e0)))])
                    (repl-u64-map-set! skey-map sk ep))))
              (recur (+ i 1))))

          ;; 2. Chronological 4-way merge of `repl-ddls`, `truncated-tables`, `writes`,
          ;;    and clustered `idx-repl-tags` by `repl-seq`.
          (let ([tx-stream (bytes-with-cap 256)])
            (repl-append-begin! tx-stream new-ver (field tx repl-origin) (trunc u32 0))
            (var ([events-emitted : u64 0])
              (var ([did-schema-write : bool #f])
                (loop ([di : u64 0] [ti : u64 0] [wi : u64 0] [ii : u64 0])
                  #:invariant (and (<= di nd) (<= ti nt) (<= wi nw) (<= ii ni))
                  (when (or (< di nd) (< ti nt) (< wi nw) (< ii ni))
                    (let* ([dseq (if (< di nd)
                                     (let-view ([rds (field tx repl-ddls)]) (repl-ddl-get-seq rds di))
                                     #xFFFFFFFFFFFFFFFF)]
                           [tseq (if (< ti nt)
                                     (let-view ([tt (field tx truncated-tables)]) (repl-trunc-get-seq tt ti))
                                     #xFFFFFFFFFFFFFFFF)]
                           [wseq (if (< wi nw)
                                     (let-view ([ws (field tx writes)]) (repl-write-get-seq ws wi))
                                     #xFFFFFFFFFFFFFFFF)]
                           [iseq (if (< ii ni)
                                     (let-view ([irt (field tx idx-repl-tags)]) (repl-idx-tag-get-seq irt ii))
                                     #xFFFFFFFFFFFFFFFF)])
                      (cond
                        [(and (< di nd) (<= dseq tseq) (<= dseq wseq) (<= dseq iseq))
                         (let* ([dk     (let-view ([rds (field tx repl-ddls)])
                                          (vec-with-ref rds di (lambda ([d : (Ref TxReplDdl)]) (field d ddl-kind)) (trunc u8 0)))]
                                [tid    (let-view ([rds (field tx repl-ddls)])
                                          (vec-with-ref rds di (lambda ([d : (Ref TxReplDdl)]) (field d table-id)) (trunc u32 0)))]
                                [otid   (let-view ([rds (field tx repl-ddls)])
                                          (vec-with-ref rds di (lambda ([d : (Ref TxReplDdl)]) (field d old-table-id)) (trunc u32 0)))]
                                [sk     (let-view ([rds (field tx repl-ddls)])
                                          (vec-with-ref rds di (lambda ([d : (Ref TxReplDdl)]) (field d schema-key)) 0))]
                                [osk    (let-view ([rds (field tx repl-ddls)])
                                          (vec-with-ref rds di (lambda ([d : (Ref TxReplDdl)]) (field d old-schema-key)) 0))]
                                [sblob  (let-view ([rds (field tx repl-ddls)])
                                          (vec-with-ref rds di
                                            (lambda ([d : (Ref TxReplDdl)]) (let-view ([b (field d schema-blob)]) (bytes-clone b)))
                                            (bytes-empty)))]
                                [eblob  (let-view ([rds (field tx repl-ddls)])
                                          (vec-with-ref rds di
                                            (lambda ([d : (Ref TxReplDdl)]) (let-view ([b (field d event-blob)]) (bytes-clone b)))
                                            (bytes-empty)))]
                                [ref-tid (if (= dk (REPL_DDL_ALTER_RENAME_TBL)) otid tid)]
                                [old-ep (if (> osk 0)
                                            (repl-u64-map-get skey-map osk)
                                            (db-root-table-epoch cur ref-tid))]
                                [new-ep (if (> sk 0)
                                            (repl-u64-map-get skey-map sk)
                                            old-ep)])
                           ;; Retire superseded schema entry in `__mvcc_repl_schemas`
                           (when (and (> old-ep 0)
                                      (or (= dk (REPL_DDL_DROP_TABLE))
                                          (= dk (REPL_DDL_ALTER_ADD_COL))
                                          (= dk (REPL_DDL_ALTER_RENAME_COL))
                                          (= dk (REPL_DDL_ALTER_RENAME_TBL))
                                          (= dk (REPL_DDL_ALTER_TABLE))
                                          (= dk (REPL_DDL_CREATE_INDEX))
                                          (= dk (REPL_DDL_DROP_INDEX))))
                             (let ([old-ent (let-view ([tc (field new-root tables)])
                                              (table-chunk-get-untracked-paged tc (zext u64 sch-u32) (zext i64 old-ep)))])
                               (match old-ent
                                 [(NoBytes) (void)]
                                 [(SomeBytes eb)
                                  (let ([ret-eb (bytes-clone eb)])
                                    (repl-schema-entry-retire! ret-eb new-ver)
                                    (let-view #:mut ([tc (field new-root tables)])
                                      (table-chunk-apply-write-paged! tc (zext u64 sch-u32) #f (zext i64 old-ep) ret-eb new-ver))
                                    (set! did-schema-write #t)
                                    (when (and (or (= dk (REPL_DDL_CREATE_INDEX)) (= dk (REPL_DDL_DROP_INDEX)))
                                               (= (bytes-len sblob) 0)
                                               (> new-ep 0)
                                               (!= new-ep old-ep))
                                      (let ([cloned (repl-schema-entry-clone-with-epoch eb tid new-ep)])
                                        (let-view #:mut ([tc (field new-root tables)])
                                          (table-chunk-apply-write-paged! tc (zext u64 sch-u32) #f (zext i64 new-ep) cloned new-ver)))))])))
                           ;; Insert new structured `TableSchema` into `__mvcc_repl_schemas`
                           (when (and (> (bytes-len sblob) 0) (> new-ep 0))
                             (repl-schema-patch-id-epoch! sblob tid new-ep)
                             (let* ([still-live (let-view ([tc (field new-root tables)])
                                                  (and (table-chunk-active? tc (zext u64 tid))
                                                       (= (table-chunk-epoch tc (zext u64 tid)) new-ep)))]
                                    [ret-at     (if still-live 0 new-ver)]
                                    [ent        (repl-schema-entry-encode ret-at sblob)])
                               (let-view #:mut ([tc (field new-root tables)])
                                 (table-chunk-apply-write-paged! tc (zext u64 sch-u32) #f (zext i64 new-ep) ent new-ver))
                               (set! did-schema-write #t)))
                           ;; Patch committed epochs into DDL event and append to stream
                           (repl-ddl-patch-epochs! eblob tid old-ep new-ep)
                           (repl-append-ddl! tx-stream eblob)
                           (set! events-emitted (+ events-emitted 1)))
                         (recur (+ di 1) ti wi ii)]

                        [(and (< ti nt) (<= tseq wseq) (<= tseq iseq))
                         (let* ([te      (let-view ([tt (field tx truncated-tables)]) (trunc-vec-get tt ti))]
                                [tid     (field te table-id)]
                                [tsk     (field te repl-skey)]
                                [hidden? (let-view ([tc (field new-root tables)])
                                           (repl-table-hidden? cur tc tid))])
                           (unless hidden?
                             (let ([ep    (if (> tsk 0) (repl-u64-map-get skey-map tsk) (db-root-table-epoch cur tid))]
                                   [tname (let-view ([tc (field new-root tables)])
                                            (repl-table-name-or-empty cur tc tid))])
                               (repl-append-truncate! tx-stream tid ep tname)
                               (set! events-emitted (+ events-emitted 1)))))
                         (recur di (+ ti 1) wi ii)]

                        [(and (< wi nw) (<= wseq iseq))
                         (let* ([w-act  (let-view ([ws (field tx writes)])
                                          (vec-with-ref ws wi (lambda ([w : (Ref WriteEntry)]) (field w active)) #f))]
                                [w-op   (let-view ([ws (field tx writes)])
                                          (vec-with-ref ws wi (lambda ([w : (Ref WriteEntry)]) (field w repl-op)) (trunc u8 0)))])
                           (when (and w-act (> w-op (trunc u8 0)))
                             (let* ([tid     (let-view ([ws (field tx writes)])
                                               (vec-with-ref ws wi (lambda ([w : (Ref WriteEntry)]) (field w table-id)) (trunc u32 0)))]
                                    [tm      (tx-get-table-trunc tx tid)]
                                    [shad?   (and (field tm truncated) (< wi (field tm data-mark)))]
                                    [hidden? (let-view ([tc (field new-root tables)])
                                               (repl-table-hidden? cur tc tid))])
                               (unless (or shad? hidden?)
                                 (let* ([wsk     (let-view ([ws (field tx writes)])
                                                   (vec-with-ref ws wi (lambda ([w : (Ref WriteEntry)]) (field w repl-skey)) 0))]
                                        [wkey    (let-view ([ws (field tx writes)])
                                                   (vec-with-ref ws wi (lambda ([w : (Ref WriteEntry)]) (field w key)) 0))]
                                        [min-i   (if (field tm truncated) (field tm data-mark) 0)]
                                        [wval    (let-view ([ws (field tx writes)])
                                                   (vec-with-ref ws wi
                                                     (lambda ([w : (Ref WriteEntry)]) (let-view ([v (field w val)]) (bytes-clone v)))
                                                     (bytes-empty)))]
                                        [wpk     (let-view ([ws (field tx writes)])
                                                   (vec-with-ref ws wi
                                                     (lambda ([w : (Ref WriteEntry)]) (let-view ([pk (field w old-pk)]) (bytes-clone pk)))
                                                     (bytes-empty)))]
                                        [drop-s  (let-view ([rds (field tx repl-ddls)])
                                                   (repl-last-drop-seq-before rds tid wseq))]
                                        [col     (let-view ([ws (field tx writes)])
                                                   (repl-collapse-write-chain ws wi min-i drop-s w-op wpk))]
                                        [net-op  (field col op)])
                                   (when (> net-op (trunc u8 0))
                                     (let ([ep (if (> wsk 0)
                                                   (repl-u64-map-get skey-map wsk)
                                                   (db-root-table-epoch cur tid))])
                                       (let-view ([epk (field col old-pk)])
                                         (repl-append-row! tx-stream net-op tid ep wkey epk wval))
                                       (set! events-emitted (+ events-emitted 1)))))))))
                         (recur di ti (+ wi 1) ii)]

                        [(< ii ni)
                         (let* ([wpos  (let-view ([irt (field tx idx-repl-tags)])
                                         (vec-with-ref irt ii (lambda ([t : (Ref IdxReplTag)]) (field t idx-write-pos)) 0))]
                                [w-op  (let-view ([irt (field tx idx-repl-tags)])
                                         (vec-with-ref irt ii (lambda ([t : (Ref IdxReplTag)]) (field t repl-op)) (trunc u8 0)))]
                                [w-act (let-view ([iws (field tx idx-writes)])
                                         (vec-with-ref iws wpos (lambda ([e : (Ref IdxWriteEntry)]) (field e active)) #f))])
                           (when (and w-act (> w-op (trunc u8 0)))
                             (let* ([tid     (let-view ([irt (field tx idx-repl-tags)])
                                               (vec-with-ref irt ii (lambda ([t : (Ref IdxReplTag)]) (field t table-id)) (trunc u32 0)))]
                                    [tm      (tx-get-table-trunc tx tid)]
                                    [shad?   (and (field tm truncated) (< wpos (field tm idx-mark)))]
                                    [hidden? (let-view ([tc (field new-root tables)])
                                               (repl-table-hidden? cur tc tid))])
                               (unless (or shad? hidden?)
                                 (let* ([wsk     (let-view ([irt (field tx idx-repl-tags)])
                                                   (vec-with-ref irt ii (lambda ([t : (Ref IdxReplTag)]) (field t repl-skey)) 0))]
                                        [min-i   (if (field tm truncated) (field tm idx-mark) 0)]
                                        [wpk     (let-view ([irt (field tx idx-repl-tags)])
                                                   (vec-with-ref irt ii
                                                     (lambda ([t : (Ref IdxReplTag)]) (let-view ([pk (field t old-pk)]) (bytes-clone pk)))
                                                     (bytes-empty)))]
                                        [drop-s  (let-view ([rds (field tx repl-ddls)])
                                                   (repl-last-drop-seq-before rds tid iseq))]
                                        [col     (with-view ([iws (field tx idx-writes)]
                                                             [irt (field tx idx-repl-tags)])
                                                   (repl-collapse-idx-write-chain iws irt idx-tag-map wpos min-i drop-s w-op wpk))]
                                        [net-op  (field col op)])
                                   (when (> net-op (trunc u8 0))
                                     (let ([ep   (if (> wsk 0)
                                                     (repl-u64-map-get skey-map wsk)
                                                     (db-root-table-epoch cur tid))]
                                           [wval (if (= net-op (REPL_OP_DELETE))
                                                     (bytes-empty)
                                                     (let-view ([iws (field tx idx-writes)])
                                                       (vec-with-ref iws wpos
                                                         (lambda ([e : (Ref IdxWriteEntry)]) (let-view ([v (field e val)]) (bytes-clone v)))
                                                         (bytes-empty))))])
                                       (let-view ([epk (field col old-pk)])
                                         (repl-append-row! tx-stream net-op tid ep 0 epk wval))
                                       (set! events-emitted (+ events-emitted 1)))))))))
                         (recur di ti wi (+ ii 1))]

                        [else (void)]))))

                ;; 2b. Catch-all sync for any table slot whose `epoch` changed via implicit DDL
                ;;     (e.g. child FK SQL rewrite during ALTER TABLE RENAME) without its own `TxReplDdl`.
                (let ([ddl-ops-len (let-view ([ops (field tx ddl-ops)]) (vec-len ops))])
                  (when (> ddl-ops-len 0)
                    (loop ([oi : u64 0]) #:invariant (<= oi ddl-ops-len)
                      (when (< oi ddl-ops-len)
                        (let* ([op  (let-view ([ops (field tx ddl-ops)]) (ddl-ops-get ops oi))]
                               [k   (field op kind)]
                               [tid (if (or (= k 3) (= k 4))
                                        (if (= k 3) (field op slot-id) (field op table-id))
                                        (trunc u32 0))])
                          (when (or (= k 3) (= k 4))
                            (let ([act? (let-view ([tc (field new-root tables)])
                                          (table-chunk-active? tc (zext u64 tid)))]
                                  [hid? (let-view ([tc (field new-root tables)])
                                          (repl-table-hidden? cur tc tid))])
                              (when (and act? (not hid?))
                                (let ([cur-ep (db-root-table-epoch cur tid)]
                                      [new-ep (let-view ([tc (field new-root tables)])
                                                (table-chunk-epoch tc (zext u64 tid)))])
                                  (when (and (> cur-ep 0) (> new-ep 0) (!= cur-ep new-ep))
                                    (let ([has-new (let-view ([tc (field new-root tables)])
                                                     (table-chunk-get-untracked-paged tc (zext u64 sch-u32) (zext i64 new-ep)))])
                                      (match has-new
                                        [(SomeBytes _b) (void)]
                                        [(NoBytes)
                                         (let ([old-ent (let-view ([tc (field new-root tables)])
                                                          (table-chunk-get-untracked-paged tc (zext u64 sch-u32) (zext i64 cur-ep)))])
                                           (match old-ent
                                             [(NoBytes) (void)]
                                             [(SomeBytes eb)
                                              (let ([ret-eb (bytes-clone eb)]
                                                    [cloned (repl-schema-entry-clone-with-epoch eb tid new-ep)])
                                                (repl-schema-entry-retire! ret-eb new-ver)
                                                (let-view #:mut ([tc (field new-root tables)])
                                                  (table-chunk-apply-write-paged! tc (zext u64 sch-u32) #f (zext i64 cur-ep) ret-eb new-ver)
                                                  (table-chunk-apply-write-paged! tc (zext u64 sch-u32) #f (zext i64 new-ep) cloned new-ver))
                                                (set! did-schema-write #t))]))]))))))))
                        (recur (+ oi 1))))))

                ;; 3. Persist chunked transaction record into `__mvcc_repl_log` & sync `CowDelta`.
                (when (> events-emitted 0)
                  (repl-append-commit! tx-stream new-ver)
                  (let* ([chunks (repl-encode-tx-chunks tx-stream)]
                         [nc     (vec-len chunks)])
                    (loop ([ci : u64 0]) #:invariant (<= ci nc)
                      (when (< ci nc)
                        (let ([lkey (repl-log-key new-ver ci)])
                          (vec-with-ref #:types (Bytes Unit) chunks ci
                            (lambda ([ch : (Ref Bytes)])
                              (let-view #:mut ([tc (field new-root tables)])
                                (table-chunk-apply-write-paged! tc (zext u64 log-u32) #f lkey ch new-ver)))
                            (void)))
                        (recur (+ ci 1))))
                    (if (and (field delta enabled) (= nc 1) (not did-schema-write))
                        (let ([lkey0 (repl-log-key new-ver 0)])
                          (vec-with-ref #:types (Bytes Unit) chunks 0
                            (lambda ([ch0 : (Ref Bytes)])
                              (cow-delta-push! delta #f #f log-u32 lkey0 ch0 new-ver))
                            (void)))
                        (set-field! delta enabled #f))))))))))))

(define-fn (db-root-append-repl-log-mem! [eng : (Ref DbEngine)]
                                         [cur : (Ref (Shared DbRoot))]
                                         [new-root : (Mut DbRoot)]
                                         [tx : (Ref TxState)]
                                         [new-ver : u64]
                                         [delta : (Mut CowDelta)]) -> Unit
  (handle
    (db-root-append-repl-log-paged! eng cur new-root tx new-ver delta)
    [(LoadBNode _p _t) (btree-empty)]
    [(RetireBPage _p)  (void)]))

;; Synchronize `__mvcc_repl_schemas` after `branch-reset-or-promote` bumps every active table's
;; `table-epoch` from `src-root` -> `dst`, so post-promote/reset writes retain valid schema epochs.
;; Zero-cost no-op when `__mvcc_repl_schemas` does not exist in `src-root`.
(define-fn (db-root-sync-repl-schemas-for-epoch-bump! [cp : (Ref CowPager)]
                                                      [src-root : (Ref (Shared DbRoot))]
                                                      [dst : (Mut DbRoot)]
                                                      [new-txid : u64]) -> Unit
  #:effects (DiskIO Corrupt SuspendWait)
  (let* ([sch-nm  (repl-name-schemas)]
         [sch-tid (db-root-find-table src-root sch-nm)])
    (when (>= sch-tid 0)
      (let ([sch-u32 (trunc u32 (zext u64 sch-tid))]
            [bound   (zext u64 (db-root-table-slot-bound src-root))])
        (loop ([t : u64 0]) #:invariant (<= t bound)
          (when (< t bound)
            (let ([active-both (and (with-view ([stc src-root -> shared-deref (field tables)])
                                      (table-chunk-active? stc t))
                                    (let-view ([dtc (field dst tables)])
                                      (table-chunk-active? dtc t)))])
              (when active-both
                (let ([old-ep (with-view ([stc src-root -> shared-deref (field tables)])
                                (table-chunk-epoch stc t))]
                      [new-ep (let-view ([dtc (field dst tables)])
                                (table-chunk-epoch dtc t))]
                      [is-int (match (with-view ([stc src-root -> shared-deref (field tables)])
                                       (table-chunk-get-name stc t))
                                [(NoBytes) #t]
                                [(SomeBytes nm) (repl-is-internal-name? nm)])])
                  (when (and (not is-int) (> old-ep 0) (> new-ep 0) (!= old-ep new-ep))
                    (let ([old-ent (handle
                                     (let-view ([dtc (field dst tables)])
                                       (table-chunk-get-untracked-paged dtc (zext u64 sch-u32) (zext i64 old-ep)))
                                     [(LoadBNode pid txid)
                                      (handle
                                        (cow-pager-load-bnode cp pid txid)
                                        [(PageDiskIO) (perform DiskIO)])])])
                      (match old-ent
                        [(NoBytes) (void)]
                        [(SomeBytes eb)
                         (let ([ret-eb (bytes-clone eb)]
                               [cloned (repl-schema-entry-clone-with-epoch eb (trunc u32 t) new-ep)])
                           (repl-schema-entry-retire! ret-eb new-txid)
                           (handle
                             (let-view #:mut ([dtc (field dst tables)])
                               (table-chunk-apply-write-paged! dtc (zext u64 sch-u32) #f (zext i64 old-ep) ret-eb new-txid)
                               (table-chunk-apply-write-paged! dtc (zext u64 sch-u32) #f (zext i64 new-ep) cloned new-txid))
                             [(LoadBNode pid txid)
                              (handle
                                (cow-pager-load-bnode cp pid txid)
                                [(PageDiskIO) (perform DiskIO)])]
                             [(RetireBPage _p) (void)]))]))))))
            (recur (+ t 1))))))))

;; Paged CoW write application: returns owned `DbRoot` ready for `cow-flush-and-publish-root!`,
;; applying staged DDL ops FIRST, then truncations and primary/index writes, performing
;; `LoadBNode`/`LoadKBNode` on demand and `RetireBPage`/`RetireKBPage` for every replaced/dropped page.
(define-fn (db-root-apply-tx-writes-paged-struct [eng : (Ref DbEngine)]
                                                 [cur : (Ref (Shared DbRoot))]
                                                 [tx : (Ref TxState)]
                                                 [new-ver : u64]
                                                 [next-rid : u64]
                                                 [delta : (Mut CowDelta)]) -> DbRoot
  #:effects (LoadBNode LoadKBNode RetireBPage RetireKBPage)
  (let ([new-root (db-root-clone-struct cur new-ver next-rid)])
    ;; 0. Staged transactional DDL ops (applied BEFORE truncations & DML writes so slot IDs match!)
    (let ([ddl-len (let-view ([ops (field tx ddl-ops)]) (vec-len ops))])
      (when (> ddl-len 0)
        (let-view ([ops (field tx ddl-ops)])
          (db-root-apply-ddl-ops-paged! eng new-root ops))))

    ;; 1. O(1) table & dependent secondary-index truncation (retiring old disk pages + preserving max-ver!)
    (when (> (field tx trunc-count) 0)
      (let ([trunc-tids (let-view ([tm (field tx truncated-table-map)])
                          (collect-trunc-tids tm))])
        (let ([nt (vec-len trunc-tids)])
          (loop ([i : u64 0]) #:invariant (<= i nt)
            (when (< i nt)
              (let ([tid (vec-u32-get trunc-tids i)])
                (let-view #:mut ([tc (field new-root tables)])
                  (table-chunk-truncate-slot-paged! tc (zext u64 tid) new-ver))
                (let-view #:mut ([ic (field new-root indexes)])
                  (index-chunk-clear-for-table-paged! ic tid new-ver)))
              (recur (+ i 1)))))))

    ;; 2. Primary table writes (bulk-load fast path for empty tables with >= 16 writes!)
    (let ([wlen (let-view ([ws (field tx writes)]) (vec-len ws))])
      (when (> wlen 0)
        (let ([bulk-tids (if (>= wlen 16)
                             (let-view ([dt (field tx dirty-tables)]
                                        [tc (field new-root tables)])
                               (collect-bulk-table-tids dt tc))
                             (vec-new #:types (u32)))]
              [bulk-done (hashmap-new #:types (u32 u64))])
          (let ([nb (vec-len bulk-tids)])
            (let* ([bulk-applied
                   (loop ([b : u64 0] [applied : u64 0]) #:invariant (<= b nb)
                     (if (< b nb)
                         (let* ([tid (vec-u32-get bulk-tids b)]
                                [tm  (tx-get-table-trunc tx tid)]
                                [min-i (if (field tm truncated) (field tm data-mark) 0)]
                                [tr  (let-view ([ws (field tx writes)])
                                       (build-bulk-table-tree ws tid min-i new-ver))]
                                [dc  (let-view ([dt (field tx dirty-tables)])
                                       (dirty-count-get dt tid))])
                           (let-view ([tc (field new-root tables)])
                             (table-chunk-retire-slot-paged! tc (zext u64 tid)))
                           (let-view #:mut ([tc (field new-root tables)])
                             (table-chunk-set-tree! tc (zext u64 tid) tr))
                           (u32-set-insert! bulk-done tid)
                           (recur (+ b 1) (+ applied dc)))
                         applied))]
                  ;; Large write batches commit as one merge rebuild per table.
                  [rebuilt
                   (if (>= wlen 256)
                       (let* ([rb-tids (let-view ([tc (field new-root tables)])
                                         (collect-rebuild-table-tids tx tc bulk-done))]
                              [nr (vec-len rb-tids)])
                         (loop ([r : u64 0] [applied : u64 0]) #:invariant (<= r nr)
                           (if (< r nr)
                               (let* ([tid  (vec-u32-get rb-tids r)]
                                      [dc   (let-view ([dt (field tx dirty-tables)])
                                              (dirty-count-get dt tid))]
                                      [done (let-view ([ws (field tx writes)])
                                              (let-view #:mut ([tc (field new-root tables)])
                                                (table-merge-rebuild! tc ws tid new-ver)))])
                                 (if done
                                     (begin
                                       (u32-set-insert! bulk-done tid)
                                       (recur (+ r 1) (+ applied dc)))
                                     (recur (+ r 1) applied)))
                               applied)))
                       0)])
              (when (< (+ bulk-applied rebuilt) wlen)
                (let-view ([ws (field tx writes)])
                  (vec-with-slice #:types (WriteEntry Unit) ws
                    (lambda ([s : (Ref (Slice WriteEntry n))] [n : u64])
                      (loop ([i : u64 0]) #:invariant (<= i n)
                        (when (< i n)
                          (with-view ([w s -> (slice-at i)])
                            (when (field w active)
                              (let ([tid (field w table-id)])
                                (let ([skip-bulk (and (> (hashmap-len bulk-done) 0)
                                                      (u32-set-contains? bulk-done tid))]
                                      [tm (tx-get-table-trunc tx tid)])
                                  (unless (or skip-bulk
                                              (and (field tm truncated) (< i (field tm data-mark))))
                                    (let-view ([wv (field w val)])
                                      (let-view #:mut ([tc (field new-root tables)])
                                        (table-chunk-apply-write-paged! tc
                                                                        (zext u64 tid)
                                                                        (field w is-delete)
                                                                        (field w key)
                                                                        wv
                                                                        new-ver))))))))
                          (recur (+ i 1)))))))))))))

    ;; 3. Secondary index writes (bulk-load fast path for empty indexes with >= 16 writes!)
    (let ([iwlen (let-view ([iws (field tx idx-writes)]) (vec-len iws))])
      (when (> iwlen 0)
        (let ([bulk-iids (if (>= iwlen 16)
                             (let-view ([di (field tx dirty-indexes)]
                                        [ic (field new-root indexes)])
                               (collect-bulk-idx-iids di ic))
                             (vec-new #:types (u32)))]
              [bulk-done (hashmap-new #:types (u32 u64))])
          (let ([nb (vec-len bulk-iids)])
            (let* ([bulk-applied
                   (loop ([b : u64 0] [applied : u64 0]) #:invariant (<= b nb)
                     (if (< b nb)
                         (let* ([iid (vec-u32-get bulk-iids b)]
                                [tm  (tx-get-index-trunc tx iid)]
                                [min-i (if (field tm truncated) (field tm idx-mark) 0)]
                                [ktr (let-view ([iws (field tx idx-writes)])
                                       (build-bulk-idx-tree iws iid min-i new-ver))]
                                [dc  (let-view ([di (field tx dirty-indexes)])
                                       (dirty-count-get di iid))])
                           (let-view ([ic (field new-root indexes)])
                             (index-chunk-retire-slot-paged! ic (zext u64 iid)))
                           (let-view #:mut ([ic (field new-root indexes)])
                             (index-chunk-set-tree! ic (zext u64 iid) ktr))
                           (u32-set-insert! bulk-done iid)
                           (recur (+ b 1) (+ applied dc)))
                         applied))]
                  ;; Large write batches commit as one merge rebuild per index.
                  [rebuilt
                   (if (>= iwlen 256)
                       (let* ([rb-iids (let-view ([ic (field new-root indexes)])
                                         (collect-rebuild-idx-iids tx ic bulk-done))]
                              [nr (vec-len rb-iids)])
                         (loop ([r : u64 0] [applied : u64 0]) #:invariant (<= r nr)
                           (if (< r nr)
                               (let* ([iid  (vec-u32-get rb-iids r)]
                                      [dc   (let-view ([di (field tx dirty-indexes)])
                                              (dirty-count-get di iid))]
                                      [done (let-view ([iws (field tx idx-writes)])
                                              (let-view #:mut ([ic (field new-root indexes)])
                                                (idx-merge-rebuild! ic iws iid new-ver)))])
                                 (if done
                                     (begin
                                       (u32-set-insert! bulk-done iid)
                                       (recur (+ r 1) (+ applied dc)))
                                     (recur (+ r 1) applied)))
                               applied)))
                       0)])
              (when (< (+ bulk-applied rebuilt) iwlen)
                (let-view ([iws (field tx idx-writes)])
                  (vec-with-slice #:types (IdxWriteEntry Unit) iws
                    (lambda ([s : (Ref (Slice IdxWriteEntry n))] [n : u64])
                      (loop ([i : u64 0]) #:invariant (<= i n)
                        (when (< i n)
                          (with-view ([w s -> (slice-at i)])
                            (when (field w active)
                              (let ([iid (field w index-id)])
                                (let ([skip-bulk (and (> (hashmap-len bulk-done) 0)
                                                      (u32-set-contains? bulk-done iid))]
                                      [tm (tx-get-index-trunc tx iid)])
                                  (unless (or skip-bulk
                                              (and (field tm truncated) (< i (field tm idx-mark))))
                                    (with-view ([wk (field w key)]
                                                [wv (field w val)])
                                      (let-view #:mut ([ic (field new-root indexes)])
                                        (index-chunk-apply-write-paged! ic
                                                                        (zext u64 iid)
                                                                        (field w is-delete)
                                                                        wk
                                                                        (field w rowid)
                                                                        wv
                                                                        new-ver))))))))
                          (recur (+ i 1)))))))))))))
    ;; 4. Logical replication log capture (0 overhead when no slots active)
    (db-root-append-repl-log-paged! eng cur new-root tx new-ver delta)
    new-root))

;; Fast-path single-transaction serializable commit for `:memory:` engines (zero CoW overhead!).
(define-fn (db-engine-commit-mem [eng : (Ref DbEngine)] [tx : (Ref TxState)]) -> u64
  #:effects (Conflict)
  (let ([cur     (db-engine-snapshot-clone eng)]
        [max-lag (atomic-load (field eng max-snapshot-lag) #:order relaxed)]
        [ddl-cnt (let-view ([ops (field tx ddl-ops)]) (vec-len ops))])
    (when (tx-conflicts-with-root? tx cur max-lag)
      (let ([_c (atomic-fetch-add! (field eng total-conflicts) 1 #:order relaxed)])
        (perform Conflict)))
    (if (and (= (field tx write-count) 0)
             (= (field tx idx-write-count) 0)
             (= (field tx trunc-count) 0)
             (= ddl-cnt 0))
        (field tx snap-ver)
        (let* ([new-ver  (+ (db-root-commit-seq cur) 1)]
               [next-rid (atomic-load (field eng rowid-seq) #:order relaxed)]
               [pub      (db-root-apply-tx-writes eng cur tx new-ver next-rid)])
          (db-engine-publish-root! eng pub)
          (let ([_c (atomic-fetch-add! (field eng total-commits) 1 #:order relaxed)])
            new-ver)))))

;; Single non-effectful wrappers so paged SSI + write-apply specialize ONCE across
;; both `db-engine-commit-cow` and `db-batch-try-apply!`.
(define-fn (tx-conflicts-with-root-cow? [tx : (Ref TxState)]
                                        [cur : (Ref (Shared DbRoot))]
                                        [cv : (Ref (Vec (Shared CowPager)))]
                                        [max-lag : u64]) -> bool
  (handle
    (tx-conflicts-with-root-paged? tx cur max-lag)
    [(LoadBNode pid txid)  (cow-vec-load-bnode cv pid txid)]
    [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)]))

(define-fn (db-root-apply-tx-writes-cow! [eng : (Ref DbEngine)]
                                         [cur : (Ref (Shared DbRoot))]
                                         [tx : (Ref TxState)]
                                         [cv : (Ref (Vec (Shared CowPager)))]
                                         [new-ver : u64]
                                         [next-rid : u64]
                                         [retired-pids : (Mut (Vec u64))]
                                         [delta : (Mut CowDelta)]) -> DbRoot
  (handle
    (db-root-apply-tx-writes-paged-struct eng cur tx new-ver next-rid delta)
    [(LoadBNode pid txid)  (cow-vec-load-bnode cv pid txid)]
    [(LoadKBNode pid txid) (cow-vec-load-kbnode cv pid txid)]
    [(RetireBPage pid)     (when (>= pid 2) (vec-push! retired-pids pid))]
    [(RetireKBPage pid)    (when (>= pid 2) (vec-push! retired-pids pid))]))

(define-fn (tx-has-idx-val-writes? [tx : (Ref TxState)]) -> bool
  (if (= (field tx idx-write-count) 0)
      #f
      (let-view ([ws (field tx idx-writes)])
        (vec-with-slice #:types (IdxWriteEntry bool) ws
          (lambda ([s : (Ref (Slice IdxWriteEntry n))] [n : u64])
            (loop ([i : u64 0]) #:invariant (<= i n)
              (if (< i n)
                  (let ([has (with-view ([w s -> (slice-at i)] [v w -> (field val)])
                               (and (field w active) (not (field w is-delete)) (> (bytes-len v) 0)))])
                    (if has #t (recur (+ i 1))))
                  #f)))))))

;; Only use deltas when the normal commit applies each point mutation in
;; log order. DDL, truncation, and bulk builds use the physical flush path;
;; Format v6 kind 4 handles payloaded KB+Tree puts (clustered WITHOUT ROWID) inline!
(define-fn (cow-delta-add-tx! [batch : (Mut CowDelta)] [tx : (Ref TxState)] [ver : u64]) -> Unit
  (when (field batch enabled)
    (if (or (> (field tx trunc-count) 0)
            (>= (field tx write-count) 16)
            (>= (field tx idx-write-count) 16)
            (let-view ([ops (field tx ddl-ops)]) (> (vec-len ops) 0)))
        (set-field! batch enabled #f)
        (let ([before (let-view ([b (field batch data)]) (bytes-len b))])
          (let-view ([ws (field tx writes)])
            (vec-with-slice #:types (WriteEntry Unit) ws
              (lambda ([s : (Ref (Slice WriteEntry n))] [n : u64])
                (for-index ([i n])
                  (with-view ([w s -> (slice-at i)] [v w -> (field val)])
                    (when (field w active)
                      (cow-delta-push! batch #f (field w is-delete) (field w table-id)
                                       (field w key) v ver)))))))
          (let-view ([ws (field tx idx-writes)])
            (vec-with-slice #:types (IdxWriteEntry Unit) ws
              (lambda ([s : (Ref (Slice IdxWriteEntry n))] [n : u64])
                (for-index ([i n])
                  (with-view ([w s -> (slice-at i)] [k w -> (field key)] [v w -> (field val)])
                    (when (field w active)
                      (if (and (not (field w is-delete)) (> (bytes-len v) 0))
                          (cow-delta-push-kv! batch (field w index-id) (field w rowid) k v ver)
                          (cow-delta-push! batch #t (field w is-delete) (field w index-id)
                                           (field w rowid) k ver))))))))
          (when (= before (let-view ([b (field batch data)]) (bytes-len b)))
            (set-field! batch enabled #f))))))

;; The committed in-memory root already contains these writes. Publishing
;; a delta defers serialization only. Readers can use the new paths without
;; interpreting a log, and older snapshots keep their original paths.
(define-fn (cow-publish-commit! [eng : (Ref DbEngine)] [cp : (Ref CowPager)]
                               [new-root : DbRoot] [retired-pids : (Ref (Vec u64))]
                               [delta : (Ref CowDelta)]) -> u64
  #:effects (DiskIO)
  (when (cow-pager-read-only? cp) (perform DiskIO))
  ;; The paged write handlers latch errors and supply a placeholder node.
  ;; Never publish a tree or log derived from a failed load.
  (when (!= (sqlite_io_peek_page_err) 0) (perform DiskIO))
  (let ([ver (field new-root commit-seq)])
    (let ([staged (cow-pager-try-stage-delta! cp delta ver (db-engine-get-next-rowid eng)
                                              (atomic-load (field eng next-table-epoch))
                                              (atomic-load (field eng next-index-epoch)))])
      (if (field staged ok)
          (begin
            (let-view #:mut ([pids (field new-root deferred)])
              (append-pids! pids retired-pids))
            (db-engine-publish-root! eng (share new-root))
            (cow-pager-finish-publish! cp staged)
            ver)
          (cow-flush-and-publish-root! eng cp new-root retired-pids)))))

;; Lock-free optimistic ETag-CAS commit for object-storage engines.
;; Never holds an OS `pthread_mutex` across `SuspendWait`!
;; On HTTP 412 (`CasConflict`), deletes uncommitted orphan segments, reloads the new remote
;; manifest via `db-engine-sync-remote!`, re-runs SSI validation against the new remote root,
;; and retries if disjoint (or aborts with `Conflict` if SSI detects write skew / overlap).
(define-fn (db-engine-commit-object [eng : (Ref DbEngine)]
                                    [cp : (Ref CowPager)]
                                    [tx : (Ref TxState)]) -> u64
  #:effects (Conflict DiskIO)
  (let ([max-lag (atomic-load (field eng max-snapshot-lag))]
        [ddl-cnt (let-view ([ops (field tx ddl-ops)]) (vec-len ops))])
    (loop ([attempt : u64 0]) #:invariant (<= attempt 16)
      (if (>= attempt 16)
          (begin
            (let ([_c (atomic-fetch-add! (field eng total-conflicts) 1)]) (void))
            (perform Conflict))
          (let* ([base    (db-engine-object-capture-base eng cp)]
                 [base-ver (field base ver)])
            (let ([has-conflict
                   (with-view ([cur (field base root)]
                               [cv  (field eng cow-pager)])
                     (tx-conflicts-with-root-cow? tx cur cv max-lag))])
              (when (!= (sqlite_io_peek_page_err) 0)
                (perform DiskIO))
              (when has-conflict
                (let ([_c (atomic-fetch-add! (field eng total-conflicts) 1)]) (void))
                (perform Conflict)))
            (if (and (= (field tx write-count) 0)
                     (= (field tx idx-write-count) 0)
                     (= (field tx trunc-count) 0)
                     (= ddl-cnt 0))
                (field tx snap-ver)
                (let* ([new-ver      (+ base-ver 1)]
                       [next-rid     (atomic-load (field eng rowid-seq))]
                       [retired-pids (vec-new #:types (u64))]
                       [delta        (CowDelta #t (bytes-empty))]
                       [cas-hit      (IoErrFlag #f)])
                  (cow-delta-add-tx! delta tx new-ver)
                  (let ([new-root
                         (with-view ([cur (field base root)]
                                     [cv  (field eng cow-pager)])
                           (db-root-apply-tx-writes-cow! eng cur tx cv new-ver next-rid retired-pids delta))])
                    (when (!= (sqlite_io_peek_page_err) 0)
                      (perform DiskIO))
                    (let ([pub-ver
                           (handle
                             (handle
                               (let-view ([be (field base etag)])
                                 (cow-publish-object-commit-etag! eng cp new-root base-ver delta be))
                               [(SuspendWait _tok) 0])
                             [(CasConflict)
                              (set-field! cas-hit failed #t)
                              0])])
                      (if (field cas-hit failed)
                          (begin
                            ;; Reload winner's remote manifest & ETag, then re-validate SSI on next loop!
                            (let ([_sy (db-engine-sync-remote! eng)]) (void))
                            (recur (+ attempt 1)))
                          (begin
                            (let ([_c (atomic-fetch-add! (field eng total-commits) 1)]) (void))
                            pub-ver)))))))))))

;; Opt-in single-writer deferred-flush object commit (Tier 3):
;; Runs full paged SSI validation and applies writes into `eng.root-ptr` in RAM (supporting
;; lazy `BOnDisk`/`KBOnDisk` reads), deferring segment PUT + `meta/head` CAS to
;; `db-engine-flush-object-stage!` / `db-engine-flush-object-dirty!`.
(define-fn (db-engine-commit-object-deferred [eng : (Ref DbEngine)]
                                             [tx : (Ref TxState)]) -> u64
  #:effects (Conflict DiskIO)
  (if (not (db-engine-is-cow? eng))
      (db-engine-commit-mem eng tx)
      (let* ([cur     (db-engine-snapshot-clone eng)]
             [max-lag (atomic-load (field eng max-snapshot-lag))]
             [ddl-cnt (let-view ([ops (field tx ddl-ops)]) (vec-len ops))])
        (let ([has-conflict
               (let-view ([cv (field eng cow-pager)])
                 (tx-conflicts-with-root-cow? tx cur cv max-lag))])
          (when (!= (sqlite_io_peek_page_err) 0)
            (perform DiskIO))
          (when has-conflict
            (let ([_c (atomic-fetch-add! (field eng total-conflicts) 1)]) (void))
            (perform Conflict)))
        (if (and (= (field tx write-count) 0)
                 (= (field tx idx-write-count) 0)
                 (= (field tx trunc-count) 0)
                 (= ddl-cnt 0))
            (field tx snap-ver)
            (let* ([new-ver      (+ (db-root-commit-seq cur) 1)]
                   [next-rid     (atomic-load (field eng rowid-seq))]
                   [retired-pids (vec-new #:types (u64))]
                   [dummy-delta  (CowDelta #f (bytes-empty))]
                   [new-root
                    (let-view ([cv (field eng cow-pager)])
                      (db-root-apply-tx-writes-cow! eng cur tx cv new-ver next-rid retired-pids dummy-delta))])
              (when (!= (sqlite_io_peek_page_err) 0)
                (perform DiskIO))
              (db-engine-publish-root! eng (share new-root))
              (let ([_c (atomic-fetch-add! (field eng total-commits) 1)]) (void))
              new-ver)))))

;; In-memory CoW commit on a POSIX-disk local scratch branch (`local-branch-active == 1`):
;; resolves any `BOnDisk`/`KBOnDisk` nodes transparently via `eng.cow-pager` (pinned safe in `.shm`)
;; while publishing dirty CoW B+Tree paths only in RAM so the POSIX `.db` file stays untouched.
(define-fn (db-engine-commit-local-branch [eng : (Ref DbEngine)] [tx : (Ref TxState)]) -> u64
  #:effects (Conflict DiskIO)
  (let ([cur     (db-engine-snapshot-clone eng)]
        [max-lag (atomic-load (field eng max-snapshot-lag) #:order relaxed)]
        [ddl-cnt (let-view ([ops (field tx ddl-ops)]) (vec-len ops))])
    (let ([has-conflict
           (let-view ([cv (field eng cow-pager)])
             (tx-conflicts-with-root-cow? tx cur cv max-lag))])
      (when (!= (sqlite_io_peek_page_err) 0)
        (perform DiskIO))
      (when has-conflict
        (let ([_c (atomic-fetch-add! (field eng total-conflicts) 1 #:order relaxed)])
          (perform Conflict))))
    (if (and (= (field tx write-count) 0)
             (= (field tx idx-write-count) 0)
             (= (field tx trunc-count) 0)
             (= ddl-cnt 0))
        (field tx snap-ver)
        (let* ([new-ver      (+ (db-root-commit-seq cur) 1)]
               [next-rid     (atomic-load (field eng rowid-seq) #:order relaxed)]
               [retired-pids (vec-new #:types (u64))]
               [delta        (CowDelta #f (bytes-empty))]
               [new-root     (let-view ([cv (field eng cow-pager)])
                               (db-root-apply-tx-writes-cow! eng cur tx cv new-ver next-rid retired-pids delta))])
          (when (!= (sqlite_io_peek_page_err) 0)
            (perform DiskIO))
          (db-engine-publish-root! eng (share new-root))
          (let ([_c (atomic-fetch-add! (field eng total-commits) 1 #:order relaxed)])
            new-ver)))))

;; Single-transaction serializable commit, distinguishing Conflict from DiskIO.
(define-fn (db-engine-commit-cow [eng : (Ref DbEngine)] [tx : (Ref TxState)]) -> u64
  #:effects (Conflict DiskIO)
  (match (let-view ([cv (field eng cow-pager)]) (cow-vec-opt cv))
    [(NoCowPager)
     (db-engine-commit-mem eng tx)]
    [(SomeCowPager cp-sh)
     (let ([is-obj  (let-view ([cp (shared-deref cp-sh)]) (cow-pager-is-object? cp))]
           [ro?     (let-view ([cp (shared-deref cp-sh)]) (cow-pager-read-only? cp))]
           [ddl-cnt (let-view ([ops (field tx ddl-ops)]) (vec-len ops))])
       (cond
         [(and (not is-obj) (db-engine-local-branch-active? eng))
          (db-engine-commit-local-branch eng tx)]
         [ro?
          (if (or (> (field tx write-count) 0)
                  (> (field tx idx-write-count) 0)
                  (> (field tx trunc-count) 0)
                  (> ddl-cnt 0))
              (perform DiskIO)
              (let ([_sy (db-engine-sync-cow! eng)])
                (let ([cur     (db-engine-snapshot-clone eng)]
                      [max-lag (atomic-load (field eng max-snapshot-lag) #:order relaxed)])
                  (let ([has-conflict
                         (let-view ([cv (field eng cow-pager)])
                           (tx-conflicts-with-root-cow? tx cur cv max-lag))])
                    (when (!= (sqlite_io_peek_page_err) 0)
                      (perform DiskIO))
                    (when has-conflict
                      (let ([_c (atomic-fetch-add! (field eng total-conflicts) 1 #:order relaxed)])
                        (perform Conflict)))
                    (field tx snap-ver)))))]
         [is-obj
          (let-view ([cp (shared-deref cp-sh)])
            (db-engine-commit-object eng cp tx))]
         [else
          (let* ([shm  (let-view ([cp (shared-deref cp-sh)]) (cow-pager-shm-handle cp))]
                 [lrc  (sqlite_shm_lock_writer shm)]
                 [lock (cow-writer-lock-guard-new shm (= lrc 0))])
            (unless (= lrc 0)
              (perform DiskIO))
            (let ([_sy (db-engine-sync-cow! eng)]) (void))
            (let ([cur     (db-engine-snapshot-clone eng)]
                  [max-lag (atomic-load (field eng max-snapshot-lag) #:order relaxed)])
              (when (!= (db-root-commit-seq cur) (sqlite_shm_commit_seq shm))
                (perform DiskIO))
              (let ([has-conflict
                     (let-view ([cv (field eng cow-pager)])
                       (tx-conflicts-with-root-cow? tx cur cv max-lag))])
                (when (!= (sqlite_io_peek_page_err) 0)
                  (cow-writer-lock-unlock! lock)
                  (perform DiskIO))
                (when has-conflict
                  (cow-writer-lock-unlock! lock)
                  (let ([_c (atomic-fetch-add! (field eng total-conflicts) 1 #:order relaxed)])
                    (perform Conflict))))
              (if (and (= (field tx write-count) 0)
                       (= (field tx idx-write-count) 0)
                       (= (field tx trunc-count) 0)
                       (= ddl-cnt 0))
                  (begin
                    (cow-writer-lock-unlock! lock)
                    (field tx snap-ver))
                  (let* ([new-ver      (+ (db-root-commit-seq cur) 1)]
                         [next-rid     (atomic-load (field eng rowid-seq) #:order relaxed)]
                         [retired-pids (vec-new #:types (u64))]
                         [delta        (CowDelta (= (db-engine-get-sync-mode eng) 1) (bytes-empty))])
                    (cow-delta-add-tx! delta tx new-ver)
                    (let ([new-root
                           (let-view ([cv (field eng cow-pager)])
                             (db-root-apply-tx-writes-cow! eng cur tx cv new-ver next-rid retired-pids delta))])
                      (let ([pub-ver (let-view ([cp (shared-deref cp-sh)])
                                       (cow-publish-commit! eng cp new-root retired-pids delta))])
                        (cow-writer-lock-unlock! lock)
                        (let ([_c (atomic-fetch-add! (field eng total-commits) 1 #:order relaxed)])
                          pub-ver)))))))]))]))

;; Single-transaction serializable commit (publishes new root via atomic-shared-swap! + epoch-retire,
;; or durably via Path B CoW pages + dual-meta fsync + SHM when backed by `CowPager`).
(define-fn (db-engine-commit [eng : (Ref DbEngine)] [tx : (Ref TxState)]) -> u64
  #:effects (Conflict)
  (if (not (db-engine-is-cow? eng))
      (db-engine-commit-mem eng tx)
      (handle
        (db-engine-commit-cow eng tx)
        [(DiskIO) (perform Conflict)])))

;; ============================================================================
;; Group Commit Engine API (Coalescing Multiple Non-Conflicting Txns)
;; ============================================================================

(define-fn (db-batch-begin-mem [eng : (Ref DbEngine)]) -> CommitBatch
  (let* ([cur (db-engine-snapshot-clone eng)]
         [ver (db-root-commit-seq cur)])
    (CommitBatch ver cur 0 0 0 #f
                 (CowDelta #f (bytes-empty))
                 (cow-vec-empty) (vec-new #:types (u64)) (cow-writer-lock-guard-new 0 #f)
                 (bytes-empty))))

(define-fn (db-batch-begin [eng : (Ref DbEngine)]) -> CommitBatch
  (db-batch-begin-mem eng))

;; CoW group-commit batch: locks cross-process `WRITER_LOCK` (POSIX) or captures `head-etag`
;; with inline delta enabled (object storage), coalescing N non-conflicting transactions into
;; ONE inline-delta CAS PUT (<= 1960 B) or ONE packed segment PUT + ONE CAS PUT!
;; Falls back cleanly to `db-batch-begin-mem` on `:memory:` engines.
(define-fn (db-batch-begin-cow [eng : (Ref DbEngine)]) -> CommitBatch
  (cond
    [(not (db-engine-is-cow? eng))
     (db-batch-begin-mem eng)]
    [(db-engine-cow-read-only? eng)
     (let ([_sy (db-engine-sync-cow! eng)])
       (let* ([cur (db-engine-snapshot-clone eng)]
              [ver (db-root-commit-seq cur)]
              [cv  (let-view ([c (field eng cow-pager)]) (cow-vec-clone c))])
         (CommitBatch ver cur 0 0 0 #f
                      (CowDelta #f (bytes-empty))
                      cv (vec-new #:types (u64)) (cow-writer-lock-guard-new 0 #f)
                      (bytes-empty))))]
    [(db-engine-is-object? eng)
     (let* ([base
             (match (let-view ([c (field eng cow-pager)]) (cow-vec-opt c))
               [(NoCowPager)
                (let ([c0 (db-engine-snapshot-clone eng)])
                  (ObjCommitBase (db-root-commit-seq c0) (db-root-commit-seq c0) c0 (bytes-empty)))]
               [(SomeCowPager cp-sh)
                (let-view ([cp (shared-deref cp-sh)])
                  (db-engine-object-capture-base eng cp))])]
            [ver       (field base ver)]
            [cur       (let-view ([r (field base root)]) (shared-clone r))]
            [base-etag (let-view ([e (field base etag)]) (bytes-clone e))]
            [cv        (let-view ([c (field eng cow-pager)]) (cow-vec-clone c))])
       ;; Object mode uses optimistic CAS + Tier 1 inline delta (`shm = 0, locked = #t`).
       (CommitBatch ver cur 0 0 0 #f
                    (CowDelta #t (bytes-empty))
                    cv (vec-new #:types (u64)) (cow-writer-lock-guard-new 0 #t)
                    base-etag))]
    [else
     (let* ([shm  (db-engine-cow-shm eng)]
            [lrc  (sqlite_shm_lock_writer shm)]
            [lock (cow-writer-lock-guard-new shm (= lrc 0))])
       (let ([_sy (db-engine-sync-cow! eng)]) (void))
       (let* ([cur (db-engine-snapshot-clone eng)]
              [ver (db-root-commit-seq cur)]
              [cv  (let-view ([c (field eng cow-pager)]) (cow-vec-clone c))])
         (when (!= ver (sqlite_shm_commit_seq shm))
           (cow-writer-lock-unlock! lock))
         (CommitBatch ver cur 0 0 0 #f
                      (CowDelta (= (db-engine-get-sync-mode eng) 1) (bytes-empty))
                      cv (vec-new #:types (u64)) lock
                      (bytes-empty))))]))

;; Tier 3 deferred-flush batch: paged CoW SSI & lazy BOnDisk loading, without encoding
;; unused inline-delta bytes (published into RAM via `db-batch-publish-deferred-mut!`).
(define-fn (db-batch-begin-object-deferred [eng : (Ref DbEngine)]) -> CommitBatch
  (if (not (db-engine-is-object? eng))
      (db-batch-begin-cow eng)
      (let* ([cur (db-engine-snapshot-clone eng)]
             [ver (db-root-commit-seq cur)]
             [cv  (let-view ([c (field eng cow-pager)]) (cow-vec-clone c))])
        (CommitBatch ver cur 0 0 0 #f
                     (CowDelta #f (bytes-empty))
                     cv (vec-new #:types (u64)) (cow-writer-lock-guard-new 0 #t)
                     (bytes-empty)))))

;; Validate `tx` against `batch.working-root` and apply if conflict-free.
;; Returns: 0 = applied, 1 = SSI conflict, 2 = page DiskIO error, 3 = page Corrupt error.
;; On conflict or validation page error, leaves `batch.working-root` untouched and clears the
;; validation-only page error latch so unrelated subsequent transactions in the batch aren't poisoned.
(define-fn (db-batch-try-apply-status! [eng : (Ref DbEngine)]
                                       [batch : (Mut CommitBatch)]
                                       [tx : (Ref TxState)]) -> i32
  (let* ([is-cow   (let-view ([cv (field batch cow-pager)]) (cow-vec-is-cow? cv))]
         [max-lag  (atomic-load (field eng max-snapshot-lag) #:order relaxed)]
         [ddl-cnt  (let-view ([ops (field tx ddl-ops)]) (vec-len ops))]
         [pre-err  (if is-cow (sqlite_io_peek_page_err) 0)]
         [conflict
          (cond
            [(field batch has-ddl) #t]
            [(and (> ddl-cnt 0) (> (field batch dirty-count) 0)) #t]
            [(not is-cow)
             (let-view ([wr (field batch working-root)])
               (tx-conflicts-with-root? tx wr max-lag))]
            [else
             (with-view ([wr (field batch working-root)]
                         [cv (field eng cow-pager)])
               (tx-conflicts-with-root-cow? tx wr cv max-lag))])])
    (if (and is-cow (= pre-err 0) (!= (sqlite_io_peek_page_err) 0))
        (let ([perr (sqlite_io_take_page_err)])
          (if (= perr 1) 3 2))
        (if conflict
            (begin
              (let ([_c (atomic-fetch-add! (field eng total-conflicts) 1 #:order relaxed)])
                (void))
              (set-field! batch conflict-count (+ (field batch conflict-count) 1))
              1)
            (if (and (= (field tx write-count) 0)
                     (= (field tx idx-write-count) 0)
                     (= (field tx trunc-count) 0)
                     (= ddl-cnt 0))
                (begin
                  (set-field! batch applied-count (+ (field batch applied-count) 1))
                  0)
                (let* ([cur-ver  (with-view ([r batch -> (field working-root) shared-deref])
                                   (field r commit-seq))]
                       [new-ver  (+ cur-ver 1)]
                       [next-rid (atomic-load (field eng rowid-seq) #:order relaxed)])
                  (if (not is-cow)
                      (let ([next-root
                             (let-view ([wr (field batch working-root)])
                               (db-root-apply-tx-writes eng wr tx new-ver next-rid))])
                        (set-field! batch working-root next-root))
                      (begin
                        (let-view #:mut ([d (field batch delta)])
                          (cow-delta-add-tx! d tx new-ver))
                        (let ([old-wr (let-view ([wr (field batch working-root)]) (shared-clone wr))])
                          (let ([next-root
                                 (let-view ([cv (field eng cow-pager)])
                                   (with-view #:mut ([rp (field batch retired-pids)]
                                                     [d  (field batch delta)])
                                     (share
                                       (db-root-apply-tx-writes-cow! eng old-wr tx cv new-ver next-rid rp d))))])
                            (set-field! batch working-root next-root)))))
                  (when (> ddl-cnt 0)
                    (set-field! batch has-ddl #t))
                  (set-field! batch applied-count (+ (field batch applied-count) 1))
                  (set-field! batch dirty-count (+ (field batch dirty-count) 1))
                  (let ([_c (atomic-fetch-add! (field eng total-commits) 1 #:order relaxed)])
                    (void))
                  0))))))

(define-fn (db-batch-try-apply! [eng : (Ref DbEngine)]
                                [batch : (Mut CommitBatch)]
                                [tx : (Ref TxState)]) -> bool
  (= (db-batch-try-apply-status! eng batch tx) 0))

;; Publish a coalesced batch in memory (atomic swap + epoch-retire, 1 group commit).
(define-fn (db-batch-publish-mut! [eng : (Ref DbEngine)] [batch : (Mut CommitBatch)]) -> u64
  (if (> (field batch dirty-count) 0)
      (with-view ([wr (field batch working-root)]
                  [r  wr -> shared-deref])
        (let ([new-ver (field r commit-seq)])
          (db-engine-publish-root! eng (shared-clone wr))
          (let ([_gc (atomic-fetch-add! (field eng total-group-commits) 1 #:order relaxed)])
            new-ver)))
      (field batch base-ver)))

(define-fn (db-batch-publish! [eng : (Ref DbEngine)] [batch : CommitBatch]) -> u64
  (let ([b batch])
    (db-batch-publish-mut! eng b)))

;; Publish a coalesced CoW/object batch durably, distinguishing `CasConflict` (HTTP 412)
;; from fatal `DiskIO` so callers can reload remote state and retry per-tx SSI validation.
(define-fn (db-batch-publish-cow-cas-mut! [eng : (Ref DbEngine)] [batch : (Mut CommitBatch)]) -> u64
  #:effects (DiskIO CasConflict)
  (match (let-view ([cv (field batch cow-pager)]) (cow-vec-opt cv))
    [(NoCowPager)
     (db-batch-publish-mut! eng batch)]
    [(SomeCowPager cp-sh)
     (let ([dc     (field batch dirty-count)]
           [is-obj (let-view ([cp (shared-deref cp-sh)]) (cow-pager-is-object? cp))]
           [ro?    (let-view ([cp (shared-deref cp-sh)]) (cow-pager-read-only? cp))])
       (if (and ro? (= dc 0))
           (begin
             (let-view #:mut ([lk (field batch writer-lock)])
               (cow-writer-lock-unlock! lk))
             (when (!= (sqlite_io_peek_page_err) 0)
               (perform DiskIO))
             (field batch base-ver))
           (begin
             (when (or ro? (not (let-view ([lk (field batch writer-lock)]) (field lk locked))))
               (when (> dc 0)
                 (let ([_rb (atomic-fetch-sub! (field eng total-commits) dc #:order relaxed)]) (void)))
               (perform DiskIO))
             (if (> dc 0)
                 (let* ([base-ver (field batch base-ver)]
                        [new-ver  (with-view ([r batch -> (field working-root) shared-deref])
                                    (field r commit-seq))]
                        [next-rid (atomic-load (field eng rowid-seq) #:order relaxed)])
                   (if is-obj
                       (handle
                         (handle
                           (let* ([new-root (let-view ([wr (field batch working-root)])
                                              (db-root-clone-struct wr new-ver next-rid))]
                                  [pub-ver  (with-view ([cp (shared-deref cp-sh)]
                                                        [d  (field batch delta)]
                                                        [be (field batch base-etag)])
                                              (cow-publish-object-commit-etag! eng cp new-root base-ver d be))])
                             (let ([_gc (atomic-fetch-add! (field eng total-group-commits) 1 #:order relaxed)])
                               (void))
                             (let-view #:mut ([lk (field batch writer-lock)])
                               (cow-writer-lock-unlock! lk))
                             pub-ver)
                           [(SuspendWait _tok) 0])
                         [(CasConflict)
                          (let ([_rb (atomic-fetch-sub! (field eng total-commits) dc #:order relaxed)])
                            (let-view #:mut ([lk (field batch writer-lock)])
                              (cow-writer-lock-unlock! lk))
                            (perform CasConflict))]
                         [(DiskIO)
                          (let ([_rb (atomic-fetch-sub! (field eng total-commits) dc #:order relaxed)])
                            (let-view #:mut ([lk (field batch writer-lock)])
                              (cow-writer-lock-unlock! lk))
                            (perform DiskIO))])
                       (handle
                         (let* ([new-root (let-view ([wr (field batch working-root)])
                                            (db-root-clone-struct wr new-ver next-rid))]
                                [pub-ver  (with-view ([cp (shared-deref cp-sh)]
                                                      [rp (field batch retired-pids)]
                                                      [d (field batch delta)])
                                            (cow-publish-commit! eng cp new-root rp d))])
                           (let ([_gc (atomic-fetch-add! (field eng total-group-commits) 1 #:order relaxed)])
                             (void))
                           (let-view #:mut ([lk (field batch writer-lock)])
                             (cow-writer-lock-unlock! lk))
                           pub-ver)
                         [(DiskIO)
                          (let ([_rb (atomic-fetch-sub! (field eng total-commits) dc #:order relaxed)])
                            (let-view #:mut ([lk (field batch writer-lock)])
                              (cow-writer-lock-unlock! lk))
                            (perform DiskIO))])))
                 (begin
                   (let-view #:mut ([lk (field batch writer-lock)])
                     (cow-writer-lock-unlock! lk))
                   (when (!= (sqlite_io_peek_page_err) 0)
                     (perform DiskIO))
                   (field batch base-ver))))))]))

;; Publish a coalesced CoW batch durably via ONE dirty-page flush + ONE dual-meta fsync pair
;; + SHM publish (or object-store inline delta / segment CAS), then unlock `WRITER_LOCK`.
;; Takes `(Mut CommitBatch)` so callers wrapping `(handle ... [(DiskIO) ...])` never move an outer
;; owned `CommitBatch` across the `handle` unwind boundary.
(define-fn (db-batch-publish-cow-mut! [eng : (Ref DbEngine)] [batch : (Mut CommitBatch)]) -> u64
  #:effects (DiskIO)
  (handle
    (db-batch-publish-cow-cas-mut! eng batch)
    [(CasConflict) (perform DiskIO)]))

;; Tier 3 deferred-flush batch publish: installs coalesced working root in RAM only
;; (0 S3 PUTs), rolling back `total-commits` if any lazy page load failed.
(define-fn (db-batch-publish-deferred-mut! [eng : (Ref DbEngine)] [batch : (Mut CommitBatch)]) -> u64
  #:effects (DiskIO)
  (let ([dc (field batch dirty-count)])
    (when (!= (sqlite_io_peek_page_err) 0)
      (when (> dc 0)
        (let ([_rb (atomic-fetch-sub! (field eng total-commits) dc #:order relaxed)]) (void)))
      (let-view #:mut ([lk (field batch writer-lock)])
        (cow-writer-lock-unlock! lk))
      (perform DiskIO))
    (let ([ver (db-batch-publish-mut! eng batch)])
      (let-view #:mut ([lk (field batch writer-lock)])
        (cow-writer-lock-unlock! lk))
      ver)))

(define-fn (db-batch-publish-cow! [eng : (Ref DbEngine)] [batch : CommitBatch]) -> u64
  #:effects (DiskIO)
  (let ([b batch])
    (db-batch-publish-cow-mut! eng b)))
