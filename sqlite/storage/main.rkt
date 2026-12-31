#lang bedrock/package

(package sqlite/storage
  (description "CoW B+Tree, byte-keyed KB+Tree, concurrent page cache, CoW pager, MVCC/SSI engine, and zero-copy branching")
  (deps bedrock/std sqlite/common sqlite/format)
  (cone-excludes sqlite/s3 sqlite/json sqlite/grammar sqlite/search sqlite/ext sqlite/runtime sqlite/sql-core sqlite/sql-rows sqlite/sql-search sqlite/sql-plan sqlite/sql-exec sqlite/sql-write sqlite/sql-branch sqlite/sql-repl sqlite/rt sqlite/ext-abi sqlite daemon)
  (unsafe (allow "storage-io.rkt"))
  (effects (allow
    Corrupt DiskIO FsClose FsFsync FsOpen FsPread FsPwrite FsSize FsTruncate ReplayDelta
    SqliteFormat Suspend SuspendWait))
  (import-c (allow ("storage-io.rkt" "sqlite_io_*" "sqlite_shm_*" "sqlite_obj_*" "sqlite_os_backoff" "sqlite_thread_stripe")
                   ("time-slice.rkt" "bedrock_os_clock_monotonic_ns")))
  (exports
    (from "btree.rkt"
      Track TrackRange EmitKv EmitValSpan EmitKvSpan ScanKvSpan LoadBNode StoreBPage
      RetireBPage OptBytes NoBytes SomeBytes OptNode NoNode SomeNode LeafNode InternalNode
      BNode BLeaf BInternal BOnDisk BBulkEntry BPackedItem BMERGE_DELETE_LEN
      btree-merge-rebuild-paged leaf-count-lt btree-disk-pid btree-flush-dirty
      btree-retire-all! btree-empty btree-height btree-count btree-leaf-count
      btree-verify-invariants btree-get btree-get-untracked btree-get-span-untracked btree-put
      btree-delete btree-scan-range-offset-desc-span-untracked btree-range-edge-span-untracked
      btree-from-sorted btree-key-modified-since? (opaque BTreeCursor))
    (from "kbtree.rkt"
      KTrackRange KEmitKv KEmitValSpan KEmitKeySpan KEmitKvSpan KEmitKeyBlock KScanKeySpan
      KScanKvSpan LoadKBNode KOptEntry KNoEntry KSomeEntry KOptNode KNoNode KSomeNode KLeafNode
      KInternalNode KBNode KBLeaf KBInternal KBOnDisk KBulkEntry KPackedItem
      kbtree-merge-rebuild-paged kbtree-empty kbtree-empty-with-ver kbtree-height kbtree-count
      kbtree-leaf-count kbtree-max-leaf-prefix-len kbtree-verify-invariants
      kbtree-get-untracked kbtree-put kbtree-put-ref kbtree-delete kbtree-scan-range
      kbtree-scan-range-span kbtree-scan-range-span-untracked kbtree-first-in-range
      kbtree-rank-lt kbtree-count-range kbtree-nth-span kbtree-scan-range-offset-desc-span
      kbtree-range-edge-span kbtree-from-sorted kbtree-key-modified-since?
      kbtree-range-modified-since? (opaque KBTreeCursor))
    (from "mvcc.rkt"
      Conflict MaxKeyRes SqliteFormat TableNotFound EmitValSpan EmitKvSpan ScanKvSpan
      KEmitValSpan KEmitKeySpan KEmitKvSpan KScanKeySpan KScanKvSpan COW_IDX_FLAG_CLUSTERED_PK
      COW_IDX_FLAG_WITHOUT_ROWID_SEC OptCowPager NoCowPager SomeCowPager OptDbRoot NoDbRoot
      SomeDbRoot TxShmPin CowEngineStats TableSlot TableChunk OptTableChunk NoTableChunk
      SomeTableChunk IndexSlot IndexChunk OptIndexChunk NoIndexChunk SomeIndexChunk
      (opaque DbRoot) TableOverlay IdxWriteEntry IdxReadRangeEntry IdxOverlay IdxSampleStats
      TruncEntry TruncMarks TxDdlOp TxReplDdl WriteEntry OptWriteEntry NoWriteEntry
      SomeWriteEntry ReadKeyEntry ReadRangeEntry TxState LocalBranchEntry LocalSnapshotEntry
      LocalBranchStore (opaque DbEngine) CommitBatch db-root-commit-seq db-root-lineage db-root-table-count
      db-root-table-slot-bound db-root-table-epoch db-root-get-table-name db-root-get-schema
      db-root-index-slot-bound db-root-find-index db-root-index-table-id db-root-get-index-sql
      db-engine-new db-engine-open-cow db-engine-open-cow-ex db-engine-open-object-handle
      db-engine-open-object-handle-ex db-engine-open-object-uri db-engine-open-object-uri-ex
      db-engine-is-cow? db-engine-is-object? db-engine-cow-read-only?
      db-engine-sync-cow! db-engine-sync-remote! db-engine-sync-remote-ex!
      db-engine-head-export db-engine-set-head-etag! db-engine-etag-matches?
      db-engine-apply-remote-head! db-engine-gc-objects! db-engine-gc-objects-ex!
      ObjFlushStaged db-engine-cow-flushed-txid db-engine-durable-lsn db-engine-repl-active?
      tx-set-repl-suppress! tx-set-repl-origin! tx-tag-last-write! tx-put-repl tx-delete-repl
      tx-stage-repl-ddl! db-engine-flush-object-stage! db-engine-flush-object-install!
      db-engine-flush-object-dirty! db-engine-cow-stats db-engine-cow-obj-stats
      db-engine-cow-evict-all! db-engine-checkpoint-cow! db-engine-set-cache-sets!
      db-engine-set-sync-mode! db-engine-get-sync-mode db-engine-vacuum! db-engine-schema-epoch
      db-engine-alloc-rowid db-engine-get-next-rowid db-engine-sync-rowid!
      db-engine-create-table db-engine-drop-table db-engine-find-table
      db-engine-table-slot-bound db-engine-get-table-name db-engine-get-table-schema
      db-engine-update-schema db-engine-get-untracked db-engine-get-span-fast
      db-engine-get-span-nonobj db-engine-scan-range-span-fast db-engine-scan-range-span-obj
      db-engine-table-count-fast tx-snapshot-table-verify tx-snapshot-idx-verify
      db-engine-table-range-count-fast db-engine-table-nth-span-fast
      db-engine-table-scan-range-offset-span-fast db-engine-table-scan-range-offset-span-obj
      db-engine-table-scan-range-offset-desc-span-fast
      db-engine-table-scan-range-offset-desc-span-obj db-engine-idx-scan-rows-offset-span-obj
      db-engine-idx-scan-rows-offset-desc-span-obj db-engine-idx-scan-keys-offset-span-obj
      db-engine-idx-scan-blocks-obj db-engine-idx-scan-rows-span-nonobj
      db-engine-idx-scan-rows-span-obj db-engine-idx-get-span-nonobj
      db-engine-idx-scan-kv-span-nonobj db-engine-idx-scan-kv-span-obj
      db-engine-idx-scan-all-kv-span-obj db-engine-idx-scan-kv-offset-span-obj
      db-engine-idx-scan-kv-offset-desc-span-obj db-engine-idx-scan-all-kv-offset-span-obj
      db-engine-idx-scan-all-kv-offset-desc-span-obj
      db-engine-idx-scan-clustered-rows-span-nonobj db-engine-idx-scan-clustered-rows-span-obj
      db-engine-idx-scan-clustered-rows-offset-span-obj
      db-engine-idx-scan-clustered-rows-offset-desc-span-obj
      db-engine-table-range-edge-span-fast db-engine-create-index
      db-engine-create-index-with-sql db-engine-drop-index db-engine-find-index
      db-engine-index-count db-engine-index-slot-bound db-engine-get-index-name
      db-engine-get-index-sql db-engine-get-index-table-id db-engine-table-clustered-idx
      db-engine-table-clustered-idx-nonobj tx-table-clustered-idx db-engine-index-clear!
      db-engine-idx-count-fast db-engine-idx-range-count-fast db-engine-idx-scan-range-fast
      db-engine-idx-scan-range-span-fast db-engine-idx-scan-rows-span-fast
      db-engine-idx-scan-rows-offset-span-fast db-engine-idx-scan-rows-offset-desc-span-fast
      db-engine-idx-scan-keys-offset-span-fast db-engine-idx-scan-blocks-fast
      db-engine-idx-range-edge-span-fast db-engine-idx-first-in-range-fast
      db-engine-idx-get-span-fast db-engine-idx-scan-kv-span-fast
      db-engine-idx-scan-all-kv-span-fast db-engine-idx-scan-kv-offset-span-fast
      db-engine-idx-scan-kv-offset-desc-span-fast db-engine-idx-scan-all-kv-offset-span-fast
      db-engine-idx-scan-all-kv-offset-desc-span-fast
      db-engine-idx-scan-clustered-rows-span-fast
      db-engine-idx-scan-clustered-rows-offset-span-fast
      db-engine-idx-scan-clustered-rows-offset-desc-span-fast db-engine-idx-sample-stats
      db-engine-snapshot-clone db-engine-set-max-snapshot-lag! db-engine-get-max-snapshot-lag
      db-engine-total-commits db-engine-total-conflicts db-engine-total-group-commits
      db-engine-commit-seq db-engine-active-snapshots db-engine-inc-active-snapshots!
      db-engine-dec-active-snapshots! db-engine-reset-stats! tx-begin tx-begin-pinned-ro tx-table-dirty? tx-index-dirty? tx-get-table-overlay! tx-get-idx-overlay! tx-shm-pin-ok?
      tx-is-stale? tx-write-count tx-record-schema-read! tx-read-key-count tx-read-range-count
      tx-idx-write-count tx-idx-read-range-count tx-index-read-id! tx-trunc-count
      tx-get-trunc-table-id tx-table-count tx-table-count-est tx-table-range-count-est
      tx-idx-range-count-est tx-table-count-tracked tx-table-range-count tx-idx-count
      tx-idx-count-tracked tx-idx-count-plan tx-idx-range-count tx-idx-get-span tx-idx-has-key?
      tx-idx-scan-kv-span tx-idx-scan-kv-span-id tx-idx-scan-all-kv-span
      tx-idx-scan-kv-offset-span tx-idx-scan-kv-offset-desc-span tx-idx-scan-all-kv-offset-span
      tx-idx-scan-all-kv-offset-desc-span tx-idx-range-edge-kv-span
      tx-idx-scan-clustered-rows-span tx-idx-scan-clustered-rows-offset-span
      tx-idx-scan-clustered-rows-offset-desc-span tx-table-scan-range-offset-span
      tx-table-scan-range-offset-desc-span tx-table-range-edge-span tx-table-max-key
      tx-idx-scan-rows-offset-span tx-idx-scan-rows-offset-desc-span
      tx-idx-scan-keys-offset-span tx-idx-scan-blocks tx-idx-range-edge-span
      tx-idx-sample-stats (opaque TxTableCursor) (opaque TxIndexCursor) tx-table-cursor-empty
      tx-table-cursor-open tx-table-cursor-reseek! tx-table-cursor-next-batch!
      tx-table-cursor-scan! tx-table-cursor-valid? tx-table-cursor-leaf-gen
      tx-table-cursor-clone-leaf tx-index-cursor-empty tx-index-cursor-open
      tx-index-cursor-open-all tx-index-cursor-open-dml tx-index-cursor-next-rowids!
      tx-index-cursor-reseek! tx-index-cursor-reseek-id! tx-index-cursor-reseek-all!
      tx-index-cursor-leaf-gen tx-index-cursor-clone-leaf tx-index-cursor-next-kv!
      tx-index-cursor-scan-keys! tx-index-cursor-scan-rows! tx-index-cursor-scan-kv!
      tx-index-cursor-scan-clustered-rows! tx-index-cursor-valid? tx-table-fast-root tx-is-cow?
      tx-truncate-table! tx-clear-writes! tx-drop-writes! tx-rollback-to! tx-rollback-to-with-trunc!
      tx-find-table tx-find-index tx-stage-create-table! tx-stage-drop-table!
      tx-stage-update-schema! tx-stage-create-index! tx-stage-create-index-flags!
      tx-stage-create-clustered-index! (opaque IndexBuild) index-build-new index-build-add!
      tx-stage-built-index! tx-stage-built-index-flags! tx-stage-drop-index! tx-ddl-savepoint
      tx-ddl-rollback-to! tx-get-write-at tx-get tx-get-span tx-get-span-source tx-put
      tx-delete tx-scan-range tx-scan-range-span tx-scan-all tx-idx-put tx-idx-put-val
      tx-idx-put-val-repl! tx-idx-delete tx-idx-delete-repl! tx-idx-tag-last-write!
      tx-idx-tag-pk-move! tx-idx-scan-range tx-idx-scan-range-span tx-idx-scan-range-span-id
      tx-idx-scan-rows-span tx-idx-first-in-range tx-idx-prefetch-range!
      db-engine-idx-prefetch-range! tx-prefetch-rowids! db-engine-prefetch-rowids!
      tx-idx-unique-probe tx-table-count-plan tx-idx-range-count-plan db-engine-commit
      db-engine-commit-cow db-engine-commit-object-deferred db-batch-begin db-batch-begin-mem
      db-batch-begin-cow db-batch-begin-object-deferred db-batch-try-apply!
      db-batch-try-apply-status! db-batch-publish! db-batch-publish-mut! db-batch-publish-cow!
      db-batch-publish-cow-mut! db-batch-publish-cow-cas-mut! db-batch-publish-deferred-mut!)
    (from "branch.rkt"
      BR_CONFLICT BR_NOT_FOUND BR_EXISTS BR_INVALID BR_CORRUPT
      DiffEntry DiffResult DiffTableMeta RefEmitRow RefView SweepStats db-engine-branch-create!
      db-engine-branch-create-ex! db-engine-branch-delete! db-engine-branch-reset!
      db-engine-branch-promote! db-engine-branch-switch! db-engine-branch-current
      db-engine-branch-update-base! db-engine-snapshot-create! db-engine-snapshot-delete!
      db-engine-load-registry-copy db-engine-sweep-objects! db-engine-sweep-after-gc! db-engine-diff-refs db-engine-diff-roots db-tx-diff-dirty!
      db-engine-diff-branch-from-base db-engine-diff-target-from-branch-base
      db-engine-open-ref-view ref-view-scan-table!))
  (entry "branch.rkt"
    BR_CONFLICT BR_NOT_FOUND BR_EXISTS BR_INVALID BR_CORRUPT
    DiffEntry DiffResult DiffTableMeta RefEmitRow RefView SweepStats db-engine-branch-create!
    db-engine-branch-create-ex! db-engine-branch-delete! db-engine-branch-reset!
    db-engine-branch-promote! db-engine-branch-switch! db-engine-branch-current
    db-engine-branch-update-base! db-engine-snapshot-create! db-engine-snapshot-delete!
    db-engine-load-registry-copy db-engine-sweep-objects! db-engine-sweep-after-gc! db-engine-diff-refs db-engine-diff-roots db-tx-diff-dirty!
    db-engine-diff-branch-from-base db-engine-diff-target-from-branch-base
    db-engine-open-ref-view ref-view-scan-table!)
  (entry "btree.rkt"
    Track TrackRange EmitKv EmitValSpan EmitKvSpan ScanKvSpan LoadBNode StoreBPage RetireBPage
    OptBytes NoBytes SomeBytes OptNode NoNode SomeNode LeafNode InternalNode BNode BLeaf
    BInternal BOnDisk BBulkEntry BPackedItem BMERGE_DELETE_LEN btree-merge-rebuild-paged
    leaf-count-lt btree-disk-pid btree-flush-dirty btree-retire-all! btree-empty btree-height
    btree-count btree-leaf-count btree-verify-invariants btree-get btree-get-untracked
    btree-get-span-untracked btree-put btree-delete btree-scan-range-offset-desc-span-untracked
    btree-range-edge-span-untracked btree-from-sorted btree-key-modified-since?
    (opaque BTreeCursor))
  (entry "cow-pager.rkt"
    DiskIO PageDiskIO Corrupt SqliteFormat CasConflict CowMetaAtoms CowIoGuard
    CowWriterLockGuard (opaque CowPager) CowObjHeadExport CowObjStats CowPageAlloc
    cow-pager-open-io cow-pager-close-io cow-pager-read-chain-io cow-alloc-begin-io
    cow-pager-write-chain-io! cow-pager-load-bnode-io cow-pager-publish-meta-io!
    cow-pager-truncate-and-sync-io! cow-pager-open cow-pager-open-object-handle-ex cow-pager-read-chain
    cow-pager-collect-chain-pids! cow-alloc-begin cow-alloc-sequential cow-pager-stage-chain!
    cow-pager-stage-node! cow-pager-drain! cow-pager-write-chain-at! cow-pager-write-page-at!
    cow-pager-load-bnode
    cow-pager-publish-meta! cow-pager-cache-misses cow-pager-pages-written cow-pager-evict-all!
    cow-pager-set-cache-sets! cow-pager-txid cow-pager-catalog-pid cow-pager-catalog-txid)
  (entry "kbtree.rkt"
    KTrackRange KEmitKv KEmitValSpan KEmitKeySpan KEmitKvSpan KEmitKeyBlock KScanKeySpan
    KScanKvSpan LoadKBNode KOptEntry KNoEntry KSomeEntry KOptNode KNoNode KSomeNode KLeafNode
    KInternalNode KBNode KBLeaf KBInternal KBOnDisk KBulkEntry KPackedItem
    kbtree-merge-rebuild-paged kbtree-empty kbtree-empty-with-ver kbtree-height kbtree-count
    kbtree-leaf-count kbtree-max-leaf-prefix-len kbtree-verify-invariants kbtree-get-untracked
    kbtree-put kbtree-put-ref kbtree-delete kbtree-scan-range kbtree-scan-range-span
    kbtree-scan-range-span-untracked kbtree-first-in-range kbtree-rank-lt kbtree-count-range
    kbtree-nth-span kbtree-scan-range-offset-desc-span kbtree-range-edge-span
    kbtree-from-sorted kbtree-key-modified-since? kbtree-range-modified-since?
    (opaque KBTreeCursor))
  (entry "mvcc.rkt"
    Conflict MaxKeyRes SqliteFormat TableNotFound EmitValSpan EmitKvSpan ScanKvSpan
    KEmitValSpan KEmitKeySpan KEmitKvSpan KScanKeySpan KScanKvSpan COW_IDX_FLAG_CLUSTERED_PK
    COW_IDX_FLAG_WITHOUT_ROWID_SEC OptCowPager NoCowPager SomeCowPager OptDbRoot NoDbRoot
    SomeDbRoot TxShmPin CowEngineStats TableSlot TableChunk OptTableChunk NoTableChunk
    SomeTableChunk IndexSlot IndexChunk OptIndexChunk NoIndexChunk SomeIndexChunk
    (opaque DbRoot) TableOverlay IdxWriteEntry IdxReadRangeEntry IdxOverlay IdxSampleStats
    TruncEntry TruncMarks TxDdlOp TxReplDdl WriteEntry OptWriteEntry NoWriteEntry
    SomeWriteEntry ReadKeyEntry ReadRangeEntry TxState LocalBranchEntry LocalSnapshotEntry
    LocalBranchStore (opaque DbEngine) CommitBatch db-root-commit-seq db-root-lineage db-root-table-count
    db-root-table-slot-bound db-root-table-epoch db-root-get-table-name db-root-get-schema
    db-root-index-slot-bound db-root-find-index db-root-index-table-id db-root-get-index-sql
    db-engine-new db-engine-open-cow db-engine-open-cow-ex db-engine-open-object-handle
    db-engine-open-object-handle-ex db-engine-open-object-uri db-engine-open-object-uri-ex
    db-engine-is-cow? db-engine-is-object? db-engine-cow-read-only?
    db-engine-sync-cow! db-engine-sync-remote! db-engine-sync-remote-ex! db-engine-head-export
    db-engine-set-head-etag! db-engine-etag-matches? db-engine-apply-remote-head!
    db-engine-gc-objects! db-engine-gc-objects-ex! ObjFlushStaged db-engine-cow-flushed-txid
    db-engine-durable-lsn db-engine-repl-active? tx-set-repl-suppress! tx-set-repl-origin!
    tx-tag-last-write! tx-put-repl tx-delete-repl tx-stage-repl-ddl!
    db-engine-flush-object-stage! db-engine-flush-object-install! db-engine-flush-object-dirty!
    db-engine-cow-stats db-engine-cow-obj-stats db-engine-cow-evict-all!
    db-engine-checkpoint-cow! db-engine-set-cache-sets! db-engine-set-sync-mode!
    db-engine-get-sync-mode db-engine-vacuum! db-engine-schema-epoch db-engine-alloc-rowid
    db-engine-get-next-rowid db-engine-sync-rowid! db-engine-create-table db-engine-drop-table
    db-engine-find-table db-engine-table-slot-bound db-engine-get-table-name
    db-engine-get-table-schema db-engine-update-schema db-engine-get-untracked
    db-engine-get-span-fast db-engine-get-span-nonobj db-engine-scan-range-span-fast
    db-engine-scan-range-span-obj db-engine-table-count-fast tx-snapshot-table-verify
    tx-snapshot-idx-verify db-engine-table-range-count-fast db-engine-table-nth-span-fast
    db-engine-table-scan-range-offset-span-fast db-engine-table-scan-range-offset-span-obj
    db-engine-table-scan-range-offset-desc-span-fast
    db-engine-table-scan-range-offset-desc-span-obj db-engine-idx-scan-rows-offset-span-obj
    db-engine-idx-scan-rows-offset-desc-span-obj db-engine-idx-scan-keys-offset-span-obj
    db-engine-idx-scan-blocks-obj db-engine-idx-scan-rows-span-nonobj
    db-engine-idx-scan-rows-span-obj db-engine-idx-get-span-nonobj
    db-engine-idx-scan-kv-span-nonobj db-engine-idx-scan-kv-span-obj
    db-engine-idx-scan-all-kv-span-obj db-engine-idx-scan-kv-offset-span-obj
    db-engine-idx-scan-kv-offset-desc-span-obj db-engine-idx-scan-all-kv-offset-span-obj
    db-engine-idx-scan-all-kv-offset-desc-span-obj
    db-engine-idx-scan-clustered-rows-span-nonobj db-engine-idx-scan-clustered-rows-span-obj
    db-engine-idx-scan-clustered-rows-offset-span-obj
    db-engine-idx-scan-clustered-rows-offset-desc-span-obj db-engine-table-range-edge-span-fast
    db-engine-create-index db-engine-create-index-with-sql db-engine-drop-index
    db-engine-find-index db-engine-index-count db-engine-index-slot-bound
    db-engine-get-index-name db-engine-get-index-sql db-engine-get-index-table-id
    db-engine-table-clustered-idx db-engine-table-clustered-idx-nonobj tx-table-clustered-idx
    db-engine-index-clear! db-engine-idx-count-fast db-engine-idx-range-count-fast
    db-engine-idx-scan-range-fast db-engine-idx-scan-range-span-fast
    db-engine-idx-scan-rows-span-fast db-engine-idx-scan-rows-offset-span-fast
    db-engine-idx-scan-rows-offset-desc-span-fast db-engine-idx-scan-keys-offset-span-fast
    db-engine-idx-scan-blocks-fast db-engine-idx-range-edge-span-fast
    db-engine-idx-first-in-range-fast db-engine-idx-get-span-fast
    db-engine-idx-scan-kv-span-fast db-engine-idx-scan-all-kv-span-fast
    db-engine-idx-scan-kv-offset-span-fast db-engine-idx-scan-kv-offset-desc-span-fast
    db-engine-idx-scan-all-kv-offset-span-fast db-engine-idx-scan-all-kv-offset-desc-span-fast
    db-engine-idx-scan-clustered-rows-span-fast
    db-engine-idx-scan-clustered-rows-offset-span-fast
    db-engine-idx-scan-clustered-rows-offset-desc-span-fast db-engine-idx-sample-stats
    db-engine-snapshot-clone db-engine-set-max-snapshot-lag! db-engine-get-max-snapshot-lag
    db-engine-total-commits db-engine-total-conflicts db-engine-total-group-commits
    db-engine-commit-seq db-engine-active-snapshots db-engine-inc-active-snapshots!
    db-engine-dec-active-snapshots! db-engine-reset-stats! tx-begin tx-begin-pinned-ro tx-table-dirty? tx-index-dirty? tx-get-table-overlay! tx-get-idx-overlay! tx-shm-pin-ok? tx-is-stale?
    tx-write-count tx-record-schema-read! tx-read-key-count tx-read-range-count
    tx-idx-write-count tx-idx-read-range-count tx-index-read-id! tx-trunc-count
    tx-get-trunc-table-id tx-table-count tx-table-count-est tx-table-range-count-est
    tx-idx-range-count-est tx-table-count-tracked tx-table-range-count tx-idx-count
    tx-idx-count-tracked tx-idx-count-plan tx-idx-range-count tx-idx-get-span tx-idx-has-key?
    tx-idx-scan-kv-span tx-idx-scan-kv-span-id tx-idx-scan-all-kv-span
    tx-idx-scan-kv-offset-span tx-idx-scan-kv-offset-desc-span tx-idx-scan-all-kv-offset-span
    tx-idx-scan-all-kv-offset-desc-span tx-idx-range-edge-kv-span
    tx-idx-scan-clustered-rows-span tx-idx-scan-clustered-rows-offset-span
    tx-idx-scan-clustered-rows-offset-desc-span tx-table-scan-range-offset-span
    tx-table-scan-range-offset-desc-span tx-table-range-edge-span tx-table-max-key
    tx-idx-scan-rows-offset-span tx-idx-scan-rows-offset-desc-span tx-idx-scan-keys-offset-span
    tx-idx-scan-blocks tx-idx-range-edge-span tx-idx-sample-stats (opaque TxTableCursor)
    (opaque TxIndexCursor) tx-table-cursor-empty tx-table-cursor-open tx-table-cursor-reseek!
    tx-table-cursor-next-batch! tx-table-cursor-scan! tx-table-cursor-valid?
    tx-table-cursor-leaf-gen tx-table-cursor-clone-leaf tx-index-cursor-empty
    tx-index-cursor-open tx-index-cursor-open-all tx-index-cursor-open-dml
    tx-index-cursor-next-rowids! tx-index-cursor-reseek! tx-index-cursor-reseek-id!
    tx-index-cursor-reseek-all! tx-index-cursor-leaf-gen tx-index-cursor-clone-leaf
    tx-index-cursor-next-kv! tx-index-cursor-scan-keys! tx-index-cursor-scan-rows!
    tx-index-cursor-scan-kv! tx-index-cursor-scan-clustered-rows! tx-index-cursor-valid?
    tx-table-fast-root tx-is-cow? tx-truncate-table! tx-clear-writes! tx-drop-writes! tx-rollback-to!
    tx-rollback-to-with-trunc! tx-find-table tx-find-index tx-stage-create-table!
    tx-stage-drop-table! tx-stage-update-schema! tx-stage-create-index!
    tx-stage-create-index-flags! tx-stage-create-clustered-index! (opaque IndexBuild)
    index-build-new index-build-add! tx-stage-built-index! tx-stage-built-index-flags!
    tx-stage-drop-index! tx-ddl-savepoint tx-ddl-rollback-to! tx-get-write-at tx-get
    tx-get-span tx-get-span-source tx-put tx-delete tx-scan-range tx-scan-range-span
    tx-scan-all tx-idx-put tx-idx-put-val tx-idx-put-val-repl! tx-idx-delete
    tx-idx-delete-repl! tx-idx-tag-last-write! tx-idx-tag-pk-move! tx-idx-scan-range
    tx-idx-scan-range-span tx-idx-scan-range-span-id tx-idx-scan-rows-span
    tx-idx-first-in-range tx-idx-prefetch-range! db-engine-idx-prefetch-range!
    tx-prefetch-rowids! db-engine-prefetch-rowids! tx-idx-unique-probe tx-table-count-plan
    tx-idx-range-count-plan db-engine-commit db-engine-commit-cow
    db-engine-commit-object-deferred db-batch-begin db-batch-begin-mem db-batch-begin-cow
    db-batch-begin-object-deferred db-batch-try-apply! db-batch-try-apply-status!
    db-batch-publish! db-batch-publish-mut! db-batch-publish-cow! db-batch-publish-cow-mut!
    db-batch-publish-cow-cas-mut! db-batch-publish-deferred-mut!)
  (entry "page-cache.rkt"
    PageDiskIO CachedPage CacheSlot (opaque PageCache) page-cache-new page-cache-new-with-sets
    page-cache-capacity page-cache-get page-cache-get-ver page-cache-put!
    page-cache-invalidate! page-cache-evict-all! page-cache-read-byte page-cache-page-id
    page-cache-version page-cache-copy-bytes page-cache-hits page-cache-misses
    page-cache-evictions page-cache-writes page-cache-resident-count CachedNode NodeSlot
    OptNodeVal NoNodeVal SomeNodeVal (opaque NodeCache))
  (entry "storage-io.rkt"
    sqlite-no-interrupt sqlite-interrupted? sqlite_io_open sqlite_io_close sqlite_io_pread
    sqlite_io_pwrite sqlite_io_fsync sqlite_io_sync sqlite_io_sim_crashed sqlite_os_backoff
    sqlite_io_inject_fail_after sqlite_io_set_page_err sqlite_io_take_page_err
    sqlite_io_peek_page_err sqlite_io_size sqlite_io_file_size sqlite_io_truncate
    sqlite_shm_close sqlite_shm_lock_writer sqlite_shm_unlock_writer sqlite_shm_commit_seq
    sqlite_shm_meta_slot sqlite_shm_next_rowid sqlite_shm_next_table_epoch
    sqlite_shm_next_index_epoch sqlite_shm_publish sqlite_shm_sync_from_meta
    sqlite_shm_pin_reader sqlite_shm_update_reader sqlite_shm_unpin_reader sqlite_shm_fast_pin
    sqlite_shm_fast_pin_current sqlite_shm_fast_unpin sqlite_shm_begin_vacuum
    sqlite_shm_end_vacuum sqlite_shm_is_vacuum_active sqlite_shm_min_reader_snap
    sqlite_shm_durable_txid sqlite_shm_forget_meta sqlite_shm_note_durable
    sqlite_shm_check_alive sqlite_obj_close sqlite_obj_prefetch_page sqlite_obj_begin_read_page
    sqlite_obj_finish_read_page sqlite_obj_finish_op sqlite_obj_finish_get_head
    sqlite_obj_finish_cas_head sqlite_obj_begin_delete_seg sqlite_obj_defer_gc_seg
    sqlite_obj_deferred_gc_count sqlite_obj_has_remote_readers sqlite_obj_take_deferred_gc_seg
    sqlite_obj_peek_deferred_gc_seg sqlite_obj_seg_salt sqlite_obj_evict_page_cache
    sqlite_obj_get_stats_raw sqlite_obj_mono_ms sqlite_obj_wall_ms sqlite_obj_rand_u64
    sqlite-obj-set-ref-info sqlite_obj_get_ref_info sqlite_obj_peek_req_len
    sqlite_obj_finish_get_meta)
  (entry "time-slice.rkt"
    TIME_SLICE_TOKEN time-slice-begin! time-slice-end! time-slice-save-and-clear!
    time-slice-restore-end! time-slice-get-holds time-slice-get-held-end
    time-slice-restore-holds! time-slice-hold! time-slice-release! time-slice-check!
    time-slice-check-nth! time-slice-tick! time-slice-interrupted?))
