#lang bedrock

;; Both native roots export the public sql_ext.h ABI. The generated C header
;; uses Bedrock's fixed-width types, including uint8_t for char and ExtArg
;; for the layout-compatible ExtVal structure.
(require bedrock/unsafe
         "../common/aggregate.rkt"
         "../common/decimal.rkt"
         "../common/sql-cell.rkt"
         "ext-abi.rkt"
         "../ext/ext-api.rkt")
(provide ext-exports)

(define-syntax-rule (ext-exports)
  (begin
    (import-c (sqlite_os_unix_millis) -> i64)
    (import-c (sqlite_os_local_offset_seconds [unix-seconds : i64]) -> i64)
    (define-fn (ext-native-run! [id : i32] [args : (Ref (Slice SqlResultCell n))] [n : u64]
                                [out : (Mut SqlResultCell)] [err : (Mut (Slice u8 cap))]
                                [cap : u64]) -> i32
      (handle (ext-run! id args n out err cap)
        [(ExtClockMillis) (sqlite_os_unix_millis)]
        [(ExtLocalOffset sec) (sqlite_os_local_offset_seconds sec)]))

    (export-c (ext_val_free [v : (Ptr ExtArg)]) -> Unit
      (ext-c-free! v))
    (export-c (sql_ext_find [name : (Ptr u8)]) -> (Ptr u8)
      (ext-c-find name))
    (export-c (sql_ext_is_func [name : (Ptr u8)]) -> i32
      (ext-c-known name))
    (export-c (sql_ext_call [name : (Ptr u8)] [args : (Ptr ExtArg)] [n : i32]
                            [out : (Ptr ExtArg)] [err : (Ptr u8)] [cap : u64]) -> i32
      (ext-c-dispatch! (ext-c-id name) name args n out err cap ext-native-run!))
    (export-c (sql_ext_call_found [fn : (Ptr u8)] [args : (Ptr ExtArg)] [n : i32]
                                  [out : (Ptr ExtArg)] [err : (Ptr u8)] [cap : u64]) -> i32
      (ext-c-dispatch! (ext-c-token fn) (unsafe (null-ptr u8)) args n out err cap ext-native-run!))
    (export-c (sql_ext_json_arrow [lhs : (Ptr ExtArg)] [rhs : (Ptr ExtArg)] [unquote : i32]
                                  [out : (Ptr ExtArg)] [err : (Ptr u8)] [cap : u64]) -> i32
      (ext-c-arrow! lhs rhs unquote out err cap ext-native-run!))
    (export-c (mvcc_printf_code [fn : (Ptr u8)] [fmt : (Ref (Slice u8 n))] [n : u64]) -> u32
      (ext-code (ext-c-token fn) fmt n))
    (export-c (mvcc_sum_formats [codes : (Ref (Slice u32 n))] [n : u64] [x : f64]
                                [sum : (Mut SqlSum)]) -> u64
      (ext-printf-sum! codes n x sum))
    (export-c (sql_ext_printf_numeric [fn : (Ptr u8)] [fmt : (Ptr u8)] [n : u64]
                                      [input : f64] [out : (Ptr ExtArg)]) -> i32
      (ext-c-numeric! (ext-c-token fn) fmt n input out ext-numeric!))
    (export-c (sql_ext_fmt_double [out : (Mut (Slice u8 n))] [n : u64] [spec : u8]
                                  [alt : i32] [prec : i32] [d : f64]) -> i32
      (decimal-fmt-double out n spec alt prec d))
    (export-c (sql_ext_fmt_g15 [out : (Mut (Slice u8 n))] [n : u64] [d : f64]) -> i32
      (decimal-fmt-g15 out n d))
    (export-c (sql_json_validate [ptr : (Ptr u8)] [len : u64]) -> i32
      (ext-c-json-valid ptr len))
    (export-c (sql_jsonb_valid [ptr : (Ptr u8)] [len : u64]) -> i32
      (ext-c-jsonb-valid ptr len))
    (export-c (sql_json_to_jsonb [ptr : (Ptr u8)] [len : u64] [out : (Ptr ExtArg)]) -> i32
      (ext-c-json-to-jsonb! ptr len out))
    (export-c (sql_jsonb_to_text [ptr : (Ptr u8)] [len : u64] [out : (Ptr ExtArg)]) -> i32
      (ext-c-jsonb-to-text! ptr len out))))
