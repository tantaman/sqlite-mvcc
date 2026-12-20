#lang bedrock

;; Pure compile-time SQL scalar and aggregate function ID registry (`sqlite/common/sql-builtin-ids.rkt`).
;;
;; Lives in `sqlite/common` (Layer 0) so both the SQL grammar (`sqlite/grammar`, Layer 1)
;; and the SQL execution runtime (`sqlite/runtime`, Layer 3) share one source of truth
;; without coupling the parser to storage or VDBE execution.

(require bedrock/std/bytes-sugar
         "bytes.rkt")

(provide
 FN_ABS FN_LENGTH FN_LOWER FN_UPPER FN_SUBSTR FN_TRIM
 FN_REPLACE FN_INSTR FN_TYPEOF FN_IFNULL FN_COALESCE FN_NULLIF
 FN_IIF FN_ROUND FN_SIGN FN_HEX FN_UNICODE FN_CHAR
 FN_MIN FN_LIKE FN_RANDOM FN_UNIXEPOCH FN_LTRIM FN_RTRIM FN_MAX
 AGG_COUNT AGG_COUNT_STAR AGG_SUM AGG_TOTAL AGG_AVG AGG_MIN AGG_MAX AGG_GROUP_CONCAT AGG_ARRAY_AGG
 sql-fn-is-deterministic?
 sql-fn-id-from-name sql-fn-id-from-slice
 sql-agg-id-from-name sql-agg-id-from-slice sql-agg-id)

(define-fn (FN_ABS)       -> u32 1)
(define-fn (FN_LENGTH)    -> u32 2)
(define-fn (FN_LOWER)     -> u32 3)
(define-fn (FN_UPPER)     -> u32 4)
(define-fn (FN_SUBSTR)    -> u32 5)
(define-fn (FN_TRIM)      -> u32 6)
(define-fn (FN_REPLACE)   -> u32 7)
(define-fn (FN_INSTR)     -> u32 8)
(define-fn (FN_TYPEOF)    -> u32 9)
(define-fn (FN_IFNULL)    -> u32 10)
(define-fn (FN_COALESCE)  -> u32 10)
(define-fn (FN_NULLIF)    -> u32 11)
(define-fn (FN_IIF)       -> u32 12)
(define-fn (FN_ROUND)     -> u32 13)
(define-fn (FN_SIGN)      -> u32 14)
(define-fn (FN_HEX)       -> u32 15)
(define-fn (FN_UNICODE)   -> u32 16)
(define-fn (FN_CHAR)      -> u32 17)
(define-fn (FN_MIN)       -> u32 18)
(define-fn (FN_LIKE)      -> u32 19)
(define-fn (FN_RANDOM)    -> u32 20)
(define-fn (FN_UNIXEPOCH) -> u32 21)
(define-fn (FN_LTRIM)     -> u32 22)
(define-fn (FN_RTRIM)     -> u32 23)
(define-fn (FN_MAX)       -> u32 24)

(define-fn (AGG_COUNT)        -> u32 1)
(define-fn (AGG_COUNT_STAR)   -> u32 2)
(define-fn (AGG_SUM)          -> u32 3)
(define-fn (AGG_TOTAL)        -> u32 4)
(define-fn (AGG_AVG)          -> u32 5)
(define-fn (AGG_MIN)          -> u32 6)
(define-fn (AGG_MAX)          -> u32 7)
(define-fn (AGG_GROUP_CONCAT) -> u32 8)
(define-fn (AGG_ARRAY_AGG)    -> u32 21)

(define-fn (sql-fn-is-deterministic? [fn-id : u32]) -> bool
  (and (!= fn-id 20) (!= fn-id 21)))

;; Resolve SQL scalar function name (ASCII case-insensitive) -> FN_* id (0 if unknown)
;; Uses compile-time length-bucketed `slice-match-ci` from `bedrock/std/bytes-sugar`.
(define-fn (sql-fn-id-from-name [name : (Ref Bytes)]) -> u32
  (let-view ([(s n) (bytes-slice name)]) (sql-fn-id-from-slice s n)))

(define-fn (sql-fn-id-from-slice [name : (Ref (Slice u8 n))] [n : u64]) -> u32
  (slice-match-ci name n
    ["abs"                  1]
    ["length"               2]
    ["lower"                3]
    ["upper"                4]
    [("substr" "substring") 5]
    ["trim"                 6]
    ["replace"              7]
    ["instr"                8]
    ["typeof"               9]
    [("ifnull" "coalesce") 10]
    ["nullif"              11]
    ["iif"                 12]
    ["round"               13]
    ["sign"                14]
    ["hex"                 15]
    ["unicode"             16]
    ["char"                17]
    ["min"                 18]
    ["like"                19]
    ["random"              20]
    ["unixepoch"           21]
    ["ltrim"               22]
    ["rtrim"               23]
    ["max"                 24]
    [else                   0]))

;; Resolve SQL aggregate function name (ASCII case-insensitive) -> AGG_* id (0 if unknown)
(define-fn (sql-agg-id-from-name [name : (Ref Bytes)]) -> u32
  (let-view ([(s n) (bytes-slice name)]) (sql-agg-id-from-slice s n)))

(define-fn (sql-agg-id-from-slice [name : (Ref (Slice u8 n))] [n : u64]) -> u32
  (slice-match-ci name n
    ["count"        1]
    ["sum"          3]
    ["total"        4]
    ["avg"          5]
    ["min"          6]
    ["max"          7]
    ["group_concat" 8]
    ["array_agg"   21]
    [else           0]))

(define-fn (sql-agg-id [name : (Ref (Slice u8 n))] [n : u64] [star : bool] [argc : i32]) -> u32
  (let ([id (sql-agg-id-from-slice name n)])
    (cond [(and star (= id (AGG_COUNT))) (AGG_COUNT_STAR)]
          [(or (= argc 1) (and (= argc 2) (= id (AGG_GROUP_CONCAT)))) id]
          [else 0])))
