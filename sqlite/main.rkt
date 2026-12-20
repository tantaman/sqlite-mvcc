#lang bedrock/package

(package sqlite
  (description "C-ABI & WebAssembly export bridge roots (core_bridge.rkt, core_test_bridge.rkt, s3_bridge.rkt) linking all verified MVCC SQLite packages")
  (kind root)
  (deps bedrock/std sqlite/common sqlite/s3 sqlite/json sqlite/format sqlite/grammar sqlite/storage sqlite/search sqlite/ext sqlite/runtime sqlite/sql-core sqlite/sql-rows sqlite/sql-search sqlite/sql-plan sqlite/sql-exec sqlite/sql-write sqlite/sql-branch sqlite/sql-repl sqlite/rt sqlite/ext-abi)
  (cone-excludes daemon)
  (unsafe (allow "core_bridge.rkt" "core_test_bridge.rkt" "s3_bridge.rkt"))
  (root "core_bridge.rkt")
  (root "core_test_bridge.rkt")
  (root "s3_bridge.rkt"))
