#lang bedrock

;; Standalone native extensions for differential testing against libsqlite3.
(require bedrock/unsafe "aggregate.rkt" "ext-abi.rkt" "ext-api.rkt" "ext-exports.rkt" "decimal.rkt" "decimal-api.rkt")
(decimal-exports)
(ext-exports)
