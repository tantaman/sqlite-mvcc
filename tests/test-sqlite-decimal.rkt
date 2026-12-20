#lang racket/base

;; Exercise the actual interpreted and native Bedrock functions against
;; fixed answers. A numeric prefix and a complete numeric text have distinct
;; uses in SQLite; a failed strict conversion must leave the output alone.
(require ffi/unsafe
         bedrock/model/runtime
         sqlite/common/decimal
         (only-in sqlite/common/aggregate sum-new sum-total)
         (only-in sqlite/ext/ext-format ext-printf-code ext-printf-sum!)
         (only-in sqlite/format/value SqlReal sql-val-to-i64 sql-val-type-code sql-val-apply-affinity))
(provide check-sqlite-decimals)

(define (check-sqlite-decimals lib check)
  (define (get name ty) (get-ffi-obj name lib ty))
  (define native-int (get "sqlite_parse_i64" (_fun _bytes _uint64 -> _int64)))
  (define native-real (get "sqlite_parse_f64" (_fun _bytes _uint64 -> _double)))
  (define native-round (get "sqlite_round_f64" (_fun _double _int64 -> _double)))
  (define native-cast (get "mvcc_f64_to_i64" (_fun _double -> _int64)))
  (define strict-type (_fun _bytes _uint64 _pointer -> _int32))
  (define strict-int (get "mvcc_text_is_strict_int" strict-type))
  (define strict-real (get "mvcc_text_is_strict_real" strict-type))
  (define arith (get "mvcc_text_is_float_arith" (_fun _bytes _uint64 -> _int32)))
  (define lex (get "mvcc_lex_number" (_fun _bytes _uint64 _pointer _pointer _pointer -> _int32)))
  (define native-fmt-int (get "sqlite_format_i64" (_fun _int64 _bytes _uint64 -> _uint64)))
  (define native-fmt-real (get "sqlite_format_f64" (_fun _double _bytes _uint64 -> _uint64)))
  (define max-i 9223372036854775807)
  (define min-i -9223372036854775808)
  (define tiny (exact->inexact (expt 2 -1074)))
  (define halfway (number->string (expt 5 1075)))
  (define (parse-case label bs real? wanted valid)
    (define n (bytes-length bs))
    ;; Leave digits after the end of the slice. No trailing NUL is required.
    (define input (bytes-append bs #"123"))
    (define s (br:slice input 0 n #f))
    (define model ((if real? decimal-parse-real decimal-parse-int) s n))
    (define native ((if real? native-real native-int) input n))
    (define ty (if real? _double _int64))
    (define init (if real? -21.25 -21))
    (define a (br:make-mut init))
    (define b (malloc ty 'atomic))
    (ptr-set! b ty init)
    (define ok-a ((if real? decimal-strict-real! decimal-strict-int!) s n a))
    (define ok-b ((if real? strict-real strict-int) input n b))
    (define expected (if valid wanted init))
    (define ok (if valid 1 0))
    (check label (list model native ok-a ok-b (br:read-val a) (ptr-ref b ty))
           (list wanted wanted ok ok expected expected)))
  (parse-case "empty decimal" #"" #t 0.0 #f)
  (parse-case "short leading zeroes" #"001e308" #t 1e308 #t)
  (parse-case "unaligned packed digits" #" +12345678.25" #t 12345678.25 #t)
  (parse-case "high bit inside a digit group" #"1234567\3779" #f 1234567 #f)
  (parse-case "signed zero" #"\t-0.000E+17\r" #t -0.0 #t)
  (parse-case "incomplete exponent" #" +.25e-" #t 0.25 #f)
  (parse-case "embedded NUL" #"4.5\0e2" #t 4.5 #f)
  (parse-case "hexadecimal text" #"0x1.fp3" #t 0.0 #f)
  (parse-case "non-numeric text" #"Inf" #t 0.0 #f)
  (parse-case "overflow exponent" #"1e9999999999999999999999" #t +inf.0 #t)
  (parse-case "smallest subnormal" #"5e-324" #t tiny #t)
  (parse-case "binary64 midpoint" #"1.00000000000000011102230246251565404236316680908203125"
              #t 1.0 #t)
  ;; 5^1075 * 10^-1075 is exactly halfway from zero to the least
  ;; subnormal. The next case differs only after the first 800 digits.
  (parse-case "tie at underflow" (string->bytes/utf-8 (string-append halfway "e-1075"))
              #t 0.0 #t)
  (parse-case "sticky bit at underflow"
              (string->bytes/utf-8 (string-append halfway (make-string 99 #\0) "1e-1175"))
              #t tiny #t)
  (parse-case "integer maximum" #" +9223372036854775807 " #f max-i #t)
  (parse-case "integer minimum" #"-9223372036854775808" #f min-i #t)
  (parse-case "positive integer overflow" #"9223372036854775808" #f max-i #f)
  (parse-case "negative integer overflow" #"-9223372036854775809" #f min-i #f)
  (parse-case "integer prefix" #"-321.75" #f -321 #f)
  (parse-case "leading zeroes" (bytes-append (make-bytes 100 48) #"17") #f 17 #t)

  ;; Compare exact binary results, including the sign of a rounded zero.
  (for ([x (list 0.005 -0.005 0.0049 -0.001953125 (- tiny) +inf.0)]
        [p '(2 2 2 2 30 1)]
        [want '(0.01 -0.01 0.0 -0.0 -0.0 +inf.0)])
    (check (format "decimal round(~a, ~a)" x p)
           (list (decimal-round x p) (native-round x p)) (list want want)))

  ;; Keep the model's partial sum and restart position in sync with the
  ;; SQL execution path exercised by formatted_aggregates in test_read_paths.
  (define codes
    (for/vector ([s '(#"%g" #"%.0f" #"%!g")])
      (define n (bytes-length s))
      (ext-printf-code (br:slice s 0 n #f) n)))
  (for ([x '(1.25 1.25e19 +inf.0)] [want '((3 3.5) (1 1.25e19) (0 0.0))])
    (define sum (br:make-mut (sum-new)))
    (define consumed (ext-printf-sum! (br:slice codes 0 3 #f) 3 x sum))
    (check (format "formatted sum prefix for ~a" x)
           (list consumed (sum-total (br:read-val sum))) want))

  (for ([bs (list #"-.5" #"1e+" #" 1. " #"0xF" #"1e+9z" #"9223372036854775808"
                  (bytes-append (make-bytes 70 48) #"9z"))]
        [want '(1 0 1 0 1 1 0)])
    (define n (bytes-length bs))
    (define model (if (decimal-float-arith? (br:slice bs 0 n #f) n) 1 0))
    (check (format "arithmetic promotion ~s" bs) (list model (arith bs n)) (list want want)))

  ;; Cast saturates, while column affinity leaves out-of-range and
  ;; non-integral real values as REAL (SQLite type code 2).
  (for ([v (list +inf.0 -inf.0 9223372036854775808.0 -9223372036854775808.0 -3.75 42.0)]
        [expected (list max-i min-i max-i min-i -3 42)]
        [kind '(2 2 2 2 2 1)])
    (check (format "integer conversion and affinity ~a" v)
           (list (sql-val-to-i64 (SqlReal v)) (native-cast v)
                 (sql-val-type-code (sql-val-apply-affinity (SqlReal v) 3)))
           (list expected expected kind)))

  (for ([bs '(#"0xFFFFFFFFFFFFFFFF," #"0x10000000000000000)" #"9223372036854775808*"
              #".125e+1;" #"23e- " #"0009+")]
        [want '((1 18 -1) (1 19 -1) (0 19 9223372036854775808.0)
                (0 7 1.25) (0 4 23.0) (1 4 9))])
    (define n (bytes-length bs))
    (define len (br:make-mut 0))
    (define iv (br:make-mut 0))
    (define fv (br:make-mut 0.0))
    (define kind (decimal-lex-number! (br:slice bs 0 n #f) n len iv fv))
    (define out-len (malloc _uint64 'atomic))
    (define out-i (malloc _int64 'atomic))
    (define out-f (malloc _double 'atomic))
    (define native-kind (lex bs n out-len out-i out-f))
    (check (format "literal ~s" bs)
           (list (list kind (br:read-val len) (br:read-val (if (= kind 1) iv fv)))
                 (list native-kind (ptr-ref out-len _uint64)
                       (if (= native-kind 1) (ptr-ref out-i _int64) (ptr-ref out-f _double))))
           (list want want)))

  ;; Each buffer includes one extra canary. Both writers must terminate
  ;; within their capacity, return only the bytes used and preserve the rest.
  (for ([v (list 0 max-i min-i 0.0 -0.0 -42.0 1e15 1e-5 0.0001 1.2345678901234567 tiny +inf.0)]
        [expected '(#"0" #"9223372036854775807" #"-9223372036854775808"
                    #"0.0" #"0.0" #"-42.0" #"1.0e+15" #"1.0e-05" #"0.0001"
                    #"1.23456789012346" #"4.94065645841247e-324" #"inf")])
    (for ([n '(0 1 2 32)])
      (define a (make-bytes (add1 n) 255))
      (define b (bytes-copy a))
      (define s (br:slice a 0 n #f))
      (define used-a (if (exact? v) (decimal-format-int! v s n) (decimal-format-real! v s n #f)))
      (define used-b ((if (exact? v) native-fmt-int native-fmt-real) v b n))
      (define k (min (bytes-length expected) (max 0 (sub1 n))))
      (define target (make-bytes (add1 n) 255))
      (bytes-copy! target 0 expected 0 k)
      (when (> n 0) (bytes-set! target k 0))
      (check (format "decimal text ~a with cap ~a" v n)
             (list used-a used-b a b) (list k k target target)))))
