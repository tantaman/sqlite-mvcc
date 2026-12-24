#lang bedrock/package

(package sqlite/json
  (description "0-unsafe JSON1/JSONB codec, JSONPath engine, JSON tree parser, and value conversion helpers")
  (deps bedrock/std sqlite/common)
  (cone-excludes sqlite/s3 sqlite/format sqlite/grammar sqlite/storage sqlite/search sqlite/ext sqlite/runtime sqlite/sql-core sqlite/sql-rows sqlite/sql-search sqlite/sql-plan sqlite/sql-exec sqlite/sql-write sqlite/sql-branch sqlite/sql-repl sqlite/rt sqlite/ext-abi sqlite daemon)
  (unsafe none)
  (effects (allow JsonCheckInterrupt))
  (import-c none)
  (exports
    (from "ext-json.rkt"
      ext-json! json-each! JsonCheckInterrupt ext-json-valid? ext-jsonb-valid? ext-json-to-jsonb! ext-jsonb-to-text!)
    (from "ext-json-tree.rkt"
      JsonNode jt-null jt-false jt-true jt-int jt-real jt-string jt-array jt-object json-node
      json-parse! json-valid? json-emit!)
    (from "ext-json-string.rkt"
      JsonString BadJSON json-decode json-quote! json-same-label?))
  (entry "ext-json-path.rkt"
    json-arrow-label)
  (entry "ext-json-string.rkt"
    JsonString BadJSON json-decode json-quote! json-same-label?)
  (entry "ext-json-tree.rkt"
    JsonNode jt-null jt-false jt-true jt-int jt-real jt-string jt-array jt-object json-node
    json-parse! json-valid? json-emit!)
  (entry "ext-json.rkt"
    ext-json! json-each! JsonCheckInterrupt ext-json-valid? ext-jsonb-valid? ext-json-to-jsonb! ext-jsonb-to-text!)
  (entry "ext-result.rkt"
    ext-int! ext-real! ext-text! ext-error!)
  (entry "ext-values.rkt"
    SqlResultCell ext-arg ext-slice sql-null-cell ext-int! ext-real! ext-text! ext-with-text
    ext-to-int ext-to-real ext-digit? ext-space? ext-lower ext-at ext-min ext-abs ext-mag
    ext-uint! ext-repeat! ext-error!))
