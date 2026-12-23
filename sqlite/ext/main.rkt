#lang bedrock/package

(package sqlite/ext
  (description "0-unsafe SQL date/time, printf/format, and builtin extension dispatch over sqlite/json")
  (deps bedrock/std sqlite/common sqlite/json)
  (cone-excludes sqlite/s3 sqlite/format sqlite/grammar sqlite/storage sqlite/search sqlite/runtime sqlite/sql-core sqlite/sql-rows sqlite/sql-search sqlite/sql-plan sqlite/sql-exec sqlite/sql-write sqlite/sql-branch sqlite/sql-repl sqlite/rt sqlite/ext-abi sqlite daemon)
  (unsafe none)
  (effects none)
  (import-c none)
  (exports
    (from "ext-api.rkt"
      SqlResultCell ext-run! ext-numeric! ext-code ext-printf-sum! ext-printf! ext-printf-id?
      ExtClockMillis ExtLocalOffset ext-json-valid? ext-jsonb-valid? ext-json-to-jsonb!
      ext-jsonb-to-text!))
  (entry "ext-api.rkt"
    SqlResultCell ext-run! ext-numeric! ext-code ext-printf-sum! ext-printf! ext-printf-id?
    ExtClockMillis ExtLocalOffset ext-json-valid? ext-jsonb-valid? ext-json-to-jsonb!
    ext-jsonb-to-text!)
  (entry "ext-format.rkt"
    ext-printf! ext-printf-code ext-printf-sum!))
