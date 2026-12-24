#lang bedrock/package

(package sqlite
  (description "C-ABI & WebAssembly export bridge roots (core_bridge.rkt, core_test_bridge.rkt, s3_bridge.rkt) linking all verified MVCC SQLite packages")
  (kind root)
  (deps bedrock/std sqlite/common sqlite/s3 sqlite/json sqlite/format sqlite/grammar sqlite/storage sqlite/search sqlite/ext sqlite/runtime sqlite/sql-core sqlite/sql-rows sqlite/sql-search sqlite/sql-plan sqlite/sql-exec sqlite/sql-write sqlite/sql-branch sqlite/sql-repl sqlite/rt sqlite/ext-abi)
  (cone-excludes daemon)
  (unsafe (allow "core_bridge.rkt" "core_test_bridge.rkt" "s3_bridge.rkt"))
  (effects (allow
    AggregatePrefix AutoIndex CacheMiss Conflict Corrupt CteCollation CtePriority DiskIO
    EmitKvSpan EmitValSpan ExtClockMillis ExtLocalOffset LegacyChoice MemInstallAtexit MemInvokeCb
    MemJoinThread MemMonoNs MemSpawnTimer ObjCsprngU64 ObjDiskRead ObjDiskScanExisting
    ObjDiskUnlink ObjDiskUnlinkPrefix ObjDiskWriteAtomic ObjGetenv ObjMemOpsPtr ObjMkdirP
    ObjVtableDelete ObjVtableGetHead ObjVtableGetRange ObjVtablePutCas ParseErr RecordAggregate
    RecordWindow ReplCorrupt ReplayDelta ReqInvokeWake S3CreateBackendClient
    S3DestroyBackendClient ScalarCompare SqlAggInterrupt SqlCheckInterrupt SqlCollate SqlCollateSlices SqlFinalize
    SqliteFormat Suspend TableNotFound TimerJoinThread TimerMonoNs TimerSpawnThread Track VmErr
    WriteInterrupted))
  (import-c (allow
    ("core_bridge.rkt" "sqlite_os_unix_millis" "sqlite_os_local_offset_seconds")
    ("s3_bridge.rkt" "s3_os_*")))
  (root "core_bridge.rkt")
  (root "core_test_bridge.rkt")
  (root "s3_bridge.rkt"))
