#lang bedrock

;; Standalone native extensions for differential testing against libsqlite3.
(require bedrock/unsafe "../common/aggregate.rkt" "ext-abi.rkt" "../ext/ext-api.rkt" "ext-exports.rkt" "../common/decimal.rkt" "decimal-api.rkt")
(decimal-exports)
(ext-exports)
