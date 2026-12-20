#lang racket/base

;; Share all C ABI entry points between the engine and standalone extension
;; builds. Bedrock only emits export-c declarations in a build root.
(require (for-syntax racket/base))
(provide decimal-exports)

(define-syntax (decimal-exports stx)
  (datum->syntax
   stx
   '(begin
      (export-c (sqlite_round_f64 [x : f64] [digits : i64]) -> f64 #:inline always
        (decimal-round x digits))
      (export-c (sqlite_parse_i64 [s : (Ref (Slice u8 n))] [n : u64]) -> i64
        (decimal-parse-int s n))
      (export-c (sqlite_parse_f64 [s : (Ref (Slice u8 n))] [n : u64]) -> f64
        (decimal-parse-real s n))
      (export-c (sqlite_format_i64 [v : i64] [out : (Mut (Slice u8 n))] [n : u64]) -> u64 #:inline always
        (decimal-format-int! v out n))
      (export-c (sqlite_format_f64 [v : f64] [out : (Mut (Slice u8 n))] [n : u64]) -> u64
        (decimal-format-real! v out n #f))
      (export-c (mvcc_format_f64_sqlite [v : f64] [out : (Mut (Slice u8 n))] [n : u64]) -> u64
        (decimal-format-real! v out n #t))
      (export-c (mvcc_f64_to_i64 [v : f64]) -> i64
        (decimal-f64-to-i64 v))
      (export-c (mvcc_lex_number [s : (Ref (Slice u8 n))] [n : u64] [len : (Mut u64)]
                                 [iv : (Mut i64)] [fv : (Mut f64)]) -> i32
        (decimal-lex-number! s n len iv fv))
      (export-c (mvcc_text_is_float_arith [s : (Ref (Slice u8 n))] [n : u64]) -> i32
        (if (decimal-float-arith? s n) 1 0))
      (export-c (mvcc_text_is_strict_int [s : (Ref (Slice u8 n))] [n : u64]
                                         [out : (Mut i64)]) -> i32
        (decimal-strict-int! s n out))
      (export-c (mvcc_text_is_strict_real [s : (Ref (Slice u8 n))] [n : u64]
                                          [out : (Mut f64)]) -> i32
        (decimal-strict-real! s n out))
      (export-c (mvcc_fmt_u64_digits [out : (Mut (Slice u8 n))] [n : u64] [u : u64]) -> u64
        (decimal-uint! out n u))
      (export-c (sql_ext_decimal_to_double [m : u64] [q : i32] [out : (Mut f64)]) -> i32
        (if (decimal-to-double m q out) 1 0)))
   stx))
