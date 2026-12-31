#lang bedrock/package

(package sqlite/format
  (description "0-unsafe SQLite dynamic values, binary record & varint codec, composite keys, and CoW/branch/replication wire formats")
  (deps bedrock/std sqlite/common)
  (cone-excludes sqlite/s3 sqlite/json sqlite/grammar sqlite/storage sqlite/search sqlite/ext sqlite/runtime sqlite/sql-core sqlite/sql-rows sqlite/sql-search sqlite/sql-plan sqlite/sql-exec sqlite/sql-write sqlite/sql-branch sqlite/sql-repl sqlite/rt sqlite/ext-abi sqlite daemon)
  (unsafe none)
  (effects none)
  (import-c none)
  (exports
    (from "value.rkt"
      SqlVal SqlNull SqlInt SqlReal SqlText SqlBlob SQLITE_INTEGER SQLITE_FLOAT SQLITE_TEXT
      SQLITE_BLOB SQLITE_NULL AFF_BLOB AFF_TEXT AFF_NUMERIC AFF_INTEGER AFF_REAL sql-val-clone
      sql-val-type-code sql-val-is-null sql-val-truthy? sql-val-to-i64 sql-val-to-f64
      sql-val-to-text sql-val-apply-affinity sql-val-cmp sql-cmp-i64-f64 sql-cmp-numbers
      sql-sort-class sql-cmp-fields sql-val-cmp-nocase sql-val-cmp-rtrim sql-val-eq
      sql-val-sql-eq sql-val-sql-ne sql-val-sql-lt sql-val-sql-le sql-val-sql-gt sql-val-sql-ge
      sql-val-add sql-val-sub sql-val-mul sql-val-div sql-val-rem sql-val-neg sql-val-concat)
    (from "format.rkt"
      Corrupt DiskIO varint-size decode-varint encode-varint serial-type-body-len
      ext-serial-body-len record-builder-encode record-col-count record-decode-col
      record-encode-2 crc32-bytes)
    (from "key-codec.rkt"
      COLL_BINARY COLL_NOCASE COLL_RTRIM key-encode-val! key-append-number! key-append-bytes!
      key-append-slice! key-invert-tail! key-write-value! key-write-rowid!
      key-encode-rowid-suffix! key-encode-prefix-lo-with key-encode-prefix-hi-with KeySpan
      key-escaped-span key-first-col-len))
  (entry "branch-format.rkt"
    DB_REF_BRANCH DB_REF_SNAPSHOT RETIRED_HEAD_BRANCH RETIRED_HEAD_SNAPSHOT RETIRED_HEAD_BASE
    BranchEntry SnapshotEntry RetiredSegEntry RetiredHeadEntry BranchRegistry
    branch-valid-ref-name? branch-is-main? branch-format-head-rel-key
    branch-format-snap-rel-key branch-format-registry-rel-key branch-registry-empty
    branch-registry-encode branch-registry-decode branch-registry-find-branch-idx
    branch-registry-find-branch-uid branch-registry-find-branch-base-uid
    branch-registry-find-snap-idx branch-registry-find-snap-uid
    branch-registry-add-retired-seg! branch-registry-add-retired-head! br-tvf-estimated-ncols)
  (entry "cow-format.rkt"
    Corrupt SqliteFormat cow-is-sqlite-header? COW_IDX_FLAG_CLUSTERED_PK
    COW_IDX_FLAG_WITHOUT_ROWID_SEC COW_PT_BLEAF COW_PT_BINTERNAL COW_PT_KBLEAF
    COW_PT_KBINTERNAL COW_PT_CATALOG COW_PT_FREELIST COW_PT_OVERFLOW cow-node-ref cow-node-pid
    cow-node-leaf? cow-node-single? obj-make-pid obj-pid-seg obj-pid-page CowFrameHdr
    cow-frame-pages-needed cow-frame-pack-page cow-frame-append-page! cow-frame-parse-header
    cow-frame-parse-header-slice cow-frame-parse-header-verified cow-frame-append-payload!
    CowMetaHdr cow-meta-encode cow-meta-encode-anchored cow-meta-decode-anchor COW_DELTA_CAP
    CowDelta cow-delta-push! cow-delta-push-kv! cow-delta-replay ReplayDelta cow-meta-decode
    cow-meta-valid? CowBLeafData cow-bleaf-encode cow-bleaf-decode cow-bleaf-decode-slice
    CowBInternalData cow-binternal-encode cow-binternal-decode cow-binternal-decode-slice
    CowKBLeafData cow-kbleaf-encode cow-kbleaf-decode cow-kbleaf-decode-slice CowKBInternalData
    cow-kbinternal-encode cow-kbinternal-decode cow-kbinternal-decode-slice CowCatalogTable
    CowCatalogIndex CowCatalogData cow-catalog-encode cow-catalog-decode CowFreedPage
    cow-freelist-encode cow-freelist-decode COW_FREELIST_V2_MAGIC COW_FREELIST_V2_ROOT_CAP
    COW_FREELIST_V2_BLOCK_CAP CowFreelistV2Root CowFreelistV2Block cow-freelist-is-v2?
    cow-freelist-v2-encode-root cow-freelist-v2-decode-root cow-freelist-v2-encode-block-range
    cow-freelist-v2-decode-block)
  (entry "format.rkt"
    Corrupt DiskIO varint-size decode-varint encode-varint serial-type-body-len
    ext-serial-body-len record-builder-encode record-col-count record-decode-col
    record-encode-2 crc32-bytes)
  (entry "key-codec.rkt"
    COLL_BINARY COLL_NOCASE COLL_RTRIM key-encode-val! key-append-number! key-append-bytes!
    key-append-slice! key-invert-tail! key-write-value! key-write-rowid!
    key-encode-rowid-suffix! key-encode-prefix-lo-with key-encode-prefix-hi-with KeySpan
    key-escaped-span key-first-col-len)
  (entry "log-index.rkt"
    (opaque LogIndex) log-index-new log-index-find log-index-set! log-index-undo!)
  (entry "repl-format.rkt"
    ReplCorrupt REPL_BATCH_MAGIC REPL_FORMAT_VER REPL_REC_RELATION REPL_REC_BEGIN
    REPL_REC_COMMIT REPL_REC_ROW REPL_REC_TRUNCATE REPL_REC_DDL REPL_OP_INSERT REPL_OP_UPDATE
    REPL_OP_DELETE REPL_ROW_FLAG_HAS_OLD_PK REPL_ROW_FLAG_HAS_AFTER REPL_DDL_CREATE_TABLE
    REPL_DDL_DROP_TABLE REPL_DDL_ALTER_ADD_COL REPL_DDL_ALTER_RENAME_COL
    REPL_DDL_ALTER_RENAME_TBL REPL_DDL_CREATE_INDEX REPL_DDL_DROP_INDEX REPL_DDL_CREATE_VIEW
    REPL_DDL_DROP_VIEW REPL_DDL_CREATE_TRIGGER REPL_DDL_DROP_TRIGGER REPL_DDL_ALTER_TABLE
    REPL_DDL_CREATE_TYPE REPL_DDL_DROP_TYPE REPL_DDL_ALTER_TYPE REPL_SCHEMA_FLAG_WITHOUT_ROWID
    REPL_SCHEMA_FLAG_STRICT REPL_COL_FLAG_NOT_NULL REPL_COL_FLAG_IS_PK REPL_COL_FLAG_IS_INT_PK
    REPL_COL_FLAG_AUTOINC REPL_COL_FLAG_UNIQUE REPL_COL_FLAG_HAS_DEFAULT
    REPL_COL_FLAG_HAS_DEFAULT_VAL repl-name-meta repl-name-slots repl-name-schemas
    repl-name-log repl-is-internal-name? repl-log-key repl-log-key-lsn repl-log-key-chunk
    repl-append-begin! repl-append-commit! repl-append-row! repl-append-truncate!
    repl-append-relation! repl-append-ddl! repl-encode-ddl-type! ReplChunkHdr
    repl-encode-tx-chunks repl-parse-tx-chunk ReplBatchHdr repl-batch-verify
    repl-schema-patch-id-epoch! repl-schema-entry-encode repl-schema-entry-retire!
    repl-schema-entry-clone-with-epoch repl-ddl-patch-epochs! ReplSlotData repl-slot-encode
    repl-slot-decode ReplProgressData repl-progress-encode repl-progress-decode)
  (entry "value.rkt"
    SqlVal SqlNull SqlInt SqlReal SqlText SqlBlob SQLITE_INTEGER SQLITE_FLOAT SQLITE_TEXT
    SQLITE_BLOB SQLITE_NULL AFF_BLOB AFF_TEXT AFF_NUMERIC AFF_INTEGER AFF_REAL sql-val-clone
    sql-val-type-code sql-val-is-null sql-val-truthy? sql-val-to-i64 sql-val-to-f64
    sql-val-to-text sql-val-apply-affinity sql-val-cmp sql-cmp-i64-f64 sql-cmp-numbers
    sql-sort-class sql-cmp-fields sql-val-cmp-nocase sql-val-cmp-rtrim sql-val-eq
    sql-val-sql-eq sql-val-sql-ne sql-val-sql-lt sql-val-sql-le sql-val-sql-gt sql-val-sql-ge
    sql-val-add sql-val-sub sql-val-mul sql-val-div sql-val-rem sql-val-neg sql-val-concat))
