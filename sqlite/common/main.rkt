#lang bedrock/package

(package sqlite/common
  (description "0-unsafe shared byte buffers, IEEE CRC32, exact IEEE-754 decimal codec, Kahan sum, ASCII/UTF-8 text, SQL builtin IDs, and SQL result cells")
  (deps bedrock/std)
  (cone-excludes sqlite/s3 sqlite/json sqlite/format sqlite/grammar sqlite/storage sqlite/search sqlite/ext sqlite/runtime sqlite/sql-core sqlite/sql-rows sqlite/sql-search sqlite/sql-plan sqlite/sql-exec sqlite/sql-write sqlite/sql-branch sqlite/sql-repl sqlite/rt sqlite/ext-abi sqlite daemon)
  (unsafe none)
  (effects none)
  (import-c none)
  (exports
    (from "bytes.rkt"
      Bytes bytes-empty bytes-with-cap bytes-zeroed bytes-from-slice bytes-from-u8
      bytes-from-i64-text bytes-from-u64-text bytes-from-f64-text
    bytes-from-f64-exact-text bytes-from-f64-quoted-text bytes-append-i64-text!
      bytes-append-u64-text! bytes-clone bytes-len bytes-is-empty bytes-get bytes-set!
      bytes-reserve! bytes-push! bytes-push-be-u16! bytes-push-be-u32! bytes-push-be-u64!
      bytes-push-be-i64! bytes-append-slice! bytes-append! bytes-append-zeros! bytes-clear!
      bytes-eq bytes-eq? bytes-cmp bytes-cmp-nocase bytes-cmp-rtrim slice-cmp-collated
      slice-contains-nocase slice-rtrim-space-len bytes-hash64 bytes-hash slice-hash64 bytes-hash64-prefix
      bytes-hash64-sub bytes-crc32 bytes-crc32-range bytes-concat bytes-substr bytes-lower
      bytes-upper bytes-trim bytes-ltrim bytes-rtrim bytes-instr slice-instr slice-utf8-pos
      bytes-utf8-instr bytes-utf8-len bytes-utf8-substr bytes-utf8-sub-count
      bytes-utf8-sub-skip sqlite-substr-first sqlite-substr-count bytes-replace slice-replace!
      bytes-hex hex-digit bytes-like bytes-parse-i64 bytes-parse-f64 bytes-with-slice
      bytes-with-mut-slice bytes-prefetch bytes-slice bytes-mut-slice bytes-window-u64
      bytes-cmp-prefix bytes-cmp-from bytes-tag-u8 bytes-sub-copy bytes-append-sub!
      bytes-sub-window-u64 bytes-sub-tag-u8 bytes-sub-lcp bytes-cmp-prefix-sub
      bytes-cmp-sub-vs-bytes bytes-cmp-sub-sub bytes-cmp-sub2 slice-find-byte slice-fill-u8!
      bytes-append-sub-nul! bytes-append-slice-nul! bytes-append-case-nul!
      bytes-append-i64-text-nul! bytes-append-f64-text-nul! bytes-append-real-text-nul!
      bytes-parse-sub-i64 bytes-parse-sub-f64 bytes-truncate!)
    (from "crc32.rkt"
      crc32-slice)
    (from "ext-syntax.rkt"
      byte-in? put-lit! ext-id ext-lookup-code ci-at? lit-at? ext-name
      ext-byte-in-slice? ext-lit-at-slice? ext-ci-at-slice?)
    (from "sql-text.rkt"
      ascii-lower-byte slice-cmp-nocase sql-utf8-next slice-utf8-count slice-utf8-skip
      sql-like? sql-glob? s3-valid-ref-name-slice?)
    (from "aggregate.rkt"
      SqlSum sum-new sum-add-int! sum-add-real! sum-total sum-repeat-int! sum-repeat-real!
      sum-sub-int! sum-sub-real!)
    (from "sql-builtin-ids.rkt"
      FN_ABS FN_LENGTH FN_LOWER FN_UPPER FN_SUBSTR FN_TRIM FN_REPLACE FN_INSTR FN_TYPEOF
      FN_IFNULL FN_COALESCE FN_NULLIF FN_IIF FN_ROUND FN_SIGN FN_HEX FN_UNICODE FN_CHAR FN_MIN
      FN_LIKE FN_RANDOM FN_UNIXEPOCH FN_LTRIM FN_RTRIM FN_MAX AGG_COUNT AGG_COUNT_STAR AGG_SUM
      AGG_TOTAL AGG_AVG AGG_MIN AGG_MAX AGG_GROUP_CONCAT AGG_ARRAY_AGG sql-fn-is-deterministic?
      sql-fn-id-from-name sql-fn-id-from-slice sql-agg-id-from-name sql-agg-id-from-slice
      sql-agg-id))
  (entry "aggregate.rkt"
    SqlSum sum-new sum-add-int! sum-add-real! sum-total sum-repeat-int! sum-repeat-real!
    sum-sub-int! sum-sub-real!)
  (entry "bytes.rkt"
    Bytes bytes-empty bytes-with-cap bytes-zeroed bytes-from-slice bytes-from-u8
    bytes-from-i64-text bytes-from-u64-text bytes-from-f64-text
    bytes-from-f64-exact-text bytes-from-f64-quoted-text bytes-append-i64-text!
    bytes-append-u64-text! bytes-clone bytes-len bytes-is-empty bytes-get bytes-set!
    bytes-reserve! bytes-push! bytes-push-be-u16! bytes-push-be-u32! bytes-push-be-u64!
    bytes-push-be-i64! bytes-append-slice! bytes-append! bytes-append-zeros! bytes-clear!
    bytes-eq bytes-eq? bytes-cmp bytes-cmp-nocase bytes-cmp-rtrim slice-cmp-collated
    slice-contains-nocase slice-rtrim-space-len bytes-hash64 bytes-hash slice-hash64 bytes-hash64-prefix
    bytes-hash64-sub bytes-crc32 bytes-crc32-range bytes-concat bytes-substr bytes-lower
    bytes-upper bytes-trim bytes-ltrim bytes-rtrim bytes-instr slice-instr slice-utf8-pos
    bytes-utf8-instr bytes-utf8-len bytes-utf8-substr bytes-utf8-sub-count bytes-utf8-sub-skip
    sqlite-substr-first sqlite-substr-count bytes-replace slice-replace! bytes-hex hex-digit
    bytes-like bytes-parse-i64 bytes-parse-f64 bytes-with-slice bytes-with-mut-slice
    bytes-prefetch bytes-slice bytes-mut-slice bytes-window-u64 bytes-cmp-prefix bytes-cmp-from
    bytes-tag-u8 bytes-sub-copy bytes-append-sub! bytes-sub-window-u64 bytes-sub-tag-u8
    bytes-sub-lcp bytes-cmp-prefix-sub bytes-cmp-sub-vs-bytes bytes-cmp-sub-sub bytes-cmp-sub2
    slice-find-byte slice-fill-u8! bytes-append-sub-nul! bytes-append-slice-nul!
    bytes-append-case-nul! bytes-append-i64-text-nul! bytes-append-f64-text-nul!
    bytes-append-real-text-nul! bytes-parse-sub-i64 bytes-parse-sub-f64 bytes-truncate!)
  (entry "crc32.rkt"
    crc32-slice)
  (entry "decimal.rkt"
    decimal-pow10 decimal-to-double decimal-round PrintDecimal printf-decimal
    decimal-f64-to-i64 decimal-parse-int decimal-strict-int! decimal-float-arith?
    decimal-lex-number! ParsedDecimal parse-decimal decimal-parse-real decimal-strict-real!
    decimal-uint! decimal-format-int! decimal-fmt-double decimal-fmt-g15 decimal-format-real!)
  (entry "ext-syntax.rkt"
    byte-in? put-lit! ext-id ext-lookup-code ci-at? lit-at? ext-name
    ext-byte-in-slice? ext-lit-at-slice? ext-ci-at-slice?)
  (entry "sql-builtin-ids.rkt"
    FN_ABS FN_LENGTH FN_LOWER FN_UPPER FN_SUBSTR FN_TRIM FN_REPLACE FN_INSTR FN_TYPEOF
    FN_IFNULL FN_COALESCE FN_NULLIF FN_IIF FN_ROUND FN_SIGN FN_HEX FN_UNICODE FN_CHAR FN_MIN
    FN_LIKE FN_RANDOM FN_UNIXEPOCH FN_LTRIM FN_RTRIM FN_MAX AGG_COUNT AGG_COUNT_STAR AGG_SUM
    AGG_TOTAL AGG_AVG AGG_MIN AGG_MAX AGG_GROUP_CONCAT AGG_ARRAY_AGG sql-fn-is-deterministic?
    sql-fn-id-from-name sql-fn-id-from-slice sql-agg-id-from-name sql-agg-id-from-slice
    sql-agg-id)
  (entry "sql-cell.rkt"
    ValNum val-num-of SqlResultCell sql-cell-clone sql-null-cell sql-cell-bytes
    sql-result-buffer sql-result-copy sql-result-zeros)
  (entry "sql-text.rkt"
    ascii-lower-byte slice-cmp-nocase sql-utf8-next slice-utf8-count slice-utf8-skip sql-like?
    sql-glob? s3-valid-ref-name-slice?))
