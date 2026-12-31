#lang bedrock/package

(package sqlite/ext-abi
  (description "Standalone sql_ext.h C-ABI boundary and export macros (ext-abi.rkt, ext.rkt)")
  (kind root)
  (deps bedrock/std sqlite/common sqlite/json sqlite/ext)
  (cone-excludes sqlite/s3 sqlite/format sqlite/grammar sqlite/storage sqlite/search sqlite/runtime sqlite/sql-core sqlite/sql-rows sqlite/sql-search sqlite/sql-plan sqlite/sql-exec sqlite/sql-write sqlite/sql-branch sqlite/sql-repl sqlite/rt sqlite daemon)
  (unsafe (allow "ext-abi.rkt" "ext-exports.rkt" "ext.rkt"))
  (effects (allow ExtClockMillis ExtLocalOffset))
  (import-c (allow ("ext.rkt" "sqlite_os_unix_millis" "sqlite_os_local_offset_seconds")
                   ("ext-exports.rkt" "sqlite_os_unix_millis" "sqlite_os_local_offset_seconds")))
  (root "ext.rkt")
  (exports
    (from "ext-abi.rkt"
      ExtArg ext-c-id ext-c-find ext-c-known ext-c-token ext-c-dispatch! ext-c-numeric!
      ext-c-arrow! ext-c-free! ext-c-json-valid ext-c-jsonb-valid ext-c-json-to-jsonb!
      ext-c-jsonb-to-text!))
  (entry "decimal-api.rkt"
    decimal-exports)
  (entry "ext-abi.rkt"
    ExtArg ext-c-id ext-c-find ext-c-known ext-c-token ext-c-dispatch! ext-c-numeric!
    ext-c-arrow! ext-c-free! ext-c-json-valid ext-c-jsonb-valid ext-c-json-to-jsonb!
    ext-c-jsonb-to-text!)
  (entry "ext-exports.rkt"
    ext-exports))
