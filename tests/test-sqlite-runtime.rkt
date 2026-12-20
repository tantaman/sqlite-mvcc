#lang racket/base

(require ffi/unsafe
         (only-in bedrock/model/runtime current-c-import-impls br:union-values br:slice)
         (only-in sqlite/format/format crc32-bytes)
         (only-in sqlite/common/bytes bytes-crc32-range bytes-cmp bytes-cmp-nocase bytes-cmp-rtrim
                  bytes-append-sub-nul! slice-contains-nocase bytes-zeroed bytes-clone
                  bytes-truncate! bytes-push-be-u16! bytes-push-be-u32! bytes-push-be-i64!
                  bytes-append-zeros! bytes-append-i64-text-nul! bytes-append-real-text-nul!)
         (only-in sqlite/model-shims make-sqlite-c-imports
                  racket-bytes->sqlite-model-bytes sqlite-model-bytes->racket-bytes)
         (only-in sqlite/runtime/os-runtime sql-random-os))

(provide check-sqlite-runtime)

(define (check-sqlite-runtime lib check)
  ;; Buffer ownership and growth now work without any model C imports.
  (let* ([b (bytes-zeroed 2)]
         [copy (bytes-clone b)])
    (bytes-truncate! b 1)
    (bytes-push-be-u16! b #x1234)
    (bytes-push-be-u32! b #x56789abc)
    (bytes-push-be-i64! b -2)
    (bytes-append-zeros! b 2)
    (check "Vector growth preserves big-endian fields, zeroes and independent clones"
           (list (sqlite-model-bytes->racket-bytes b) (sqlite-model-bytes->racket-bytes copy))
           (list (bytes 0 18 52 86 120 154 188 255 255 255 255 255 255 255 254 0 0) #"\0\0"))
    (bytes-truncate! b 0)
    (check "Decimal appends retain one NUL per value after growth"
           (list (bytes-append-i64-text-nul! b -9223372036854775808)
                 (bytes-append-real-text-nul! b 3.125 #f)
                 (sqlite-model-bytes->racket-bytes b))
           (list 20 5 #"-9223372036854775808\0003.125\0")))
  (check-sqlite-collations lib check)
  (check-sqlite-literal-search lib check)
  (check-sqlite-crc lib check)
  (parameterize ([current-c-import-impls (make-sqlite-c-imports)])
    (define dst (racket-bytes->sqlite-model-bytes #"a"))
    (define src (racket-bytes->sqlite-model-bytes #"b\0cd"))
    (check "Appending clamped slices preserves embedded NULs, offsets and terminators"
           (list (bytes-append-sub-nul! dst src 1 2)
                 (bytes-append-sub-nul! dst src 2 #xffffffffffffffff)
                 (bytes-append-sub-nul! dst src 9 1)
                 (sqlite-model-bytes->racket-bytes dst))
           (list 1 4 7 #"a\0c\0cd\0\0")))
  (define (draw seed)
    (parameterize ([current-c-import-impls (make-sqlite-c-imports #:prng-seed seed)])
      (for/list ([i (in-range 4)]) (vector-ref (br:union-values (sql-random-os)) 0))))
  (check "Deterministic xorshift64* stream for an explicit model seed"
         (draw 1) '(5180492295206395165 -6066446928794000099
                    -5057245994778681513 5599127315341312413))
  (check "Explicit zero seed stays zero in the model" (draw 0) '(0 0 0 0)))

;; The two ends of a candidate can agree even when its middle differs.
;; Compare native code and the checked model with a scalar byte search.
(define (check-sqlite-literal-search lib check)
  (define contains
    (get-ffi-obj "mvcc_contains_nocase" lib
                 (_fun _bytes _uint64 _bytes _uint64 -> _int32)))
  (define (lower byte) (if (<= 65 byte 90) (+ byte 32) byte))
  (define (matches? s pat)
    (define n (bytes-length s))
    (define m (bytes-length pat))
    (define expected
      (for/or ([i (in-range (add1 (- n m)))])
        (for/and ([j (in-range m)])
          (= (lower (bytes-ref s (+ i j))) (lower (bytes-ref pat j))))))
    (and (= (contains s n pat m) (if expected 1 0))
         (equal? (slice-contains-nocase (br:slice s 0 n #f) n (br:slice pat 0 m #f) m)
                 expected)))
  (for ([n '(0 1 2 3 15 16 17 31 32 33 64)])
    (check (format "Literal LIKE search at every offset of a ~a-byte input" n)
           (for*/and ([i (in-range (add1 n))]
                      [pat (in-list (list #"" #"A" #"AB" #"AbA" #"AbaBA" #"a\0b" #"[" #"\300"))])
             (define s (make-bytes n 97))
             (when (< i n) (bytes-set! s i 98))
             (matches? s pat))
           #t))
  (check "Literal LIKE preserves punctuation, non-ASCII, NUL and long interiors"
         (for/and ([pat (in-list (list #"[" #"\300" #"a\0b" #"ABcdefghiJKLMnopqrS"))]
                   [s (in-list (list #"{{{{{{{{{{{{{{{{{{{{{{" (make-bytes 48 224)
                                     #"xxxxxxxxxxxxxxA\0B" #"AbcdefghijklmnoXqrsabcdefghijklmnopqrs"))])
           (matches? s pat))
         #t))

;; Compare native dispatch and the model's portable table with the independent
;; bit-at-a-time file-format recurrence. Include both stripe widths, unaligned
;; slices and requests whose unchecked offset + length would wrap.
(define (check-sqlite-crc lib check)
  (define native-crc (get-ffi-obj "sqlite_crc32_fast" lib (_fun _pointer _uint64 -> _uint32)))
  (check "IEEE CRC32 of the standard check string and a null pointer"
         (list (native-crc #"123456789" 9) (native-crc #f 0) (native-crc #f 1))
         (list #xcbf43926 0 0))
  (define bs (make-bytes 8217))
  (for/fold ([seed 1]) ([i (in-range (bytes-length bs))])
    (define next (bitwise-and #xffffffff (+ 1013904223 (* seed 1664525))))
    (bytes-set! bs i (arithmetic-shift next -24))
    next)
  (define b (racket-bytes->sqlite-model-bytes bs))
  (check "Frame CRC matches the portable model and independent bit recurrence"
         (for/and ([request '(0 1 2 3 4 7 8 9 15 16 17 31 32 33 47 63 64 65 239 240 241 479 480 481
                              4064 4080 4092 4096 8192 #xffffffffffffffff)]
                   [i (in-naturals)])
           (define off (modulo i 13))
           (define n (min request (- (bytes-length bs) off)))
           (= (bytes-crc32-range b off request)
              (native-crc (ptr-add bs off) n)
              (crc32-bytes (br:slice bs off n #f) n)))
         #t)
  (check "Frame CRC outside the buffer is empty"
         (bytes-crc32-range b #xffffffffffffffff 2) 0))

;; Exercise the same byte ranges through the interpreted Bytes API and
;; the native SQL value comparator. Embedded NULs are part of the range.
(define (check-sqlite-collations lib check)
  (define cmp
    (get-ffi-obj "mvcc_sql_val_cmp" lib
                 (_fun _int32 _int64 _double _bytes _uint64
                       _int32 _int64 _double _bytes _uint64 _uint8 -> _int32)))
  (define (native tag a b coll)
    ;; Distinct suffixes outside the range must never affect the result.
    (cmp tag 0 0.0 (bytes-append a #"a") (bytes-length a)
         tag 0 0.0 (bytes-append b #"b") (bytes-length b) coll))
  (define (model proc a b)
    (proc (racket-bytes->sqlite-model-bytes a) (racket-bytes->sqlite-model-bytes b)))
  (for ([case (in-list
               (list (list #"" #"" 0 0 0)
                     (list #"" #"  " -1 -1 0)
                     (list #"a " #"a  " -1 -1 0)
                     (list #"a\t " #"a" 1 1 1)
                     (list #"A" #"a" -1 0 -1)
                     (list #"Z" #"[" -1 1 -1)
                     (list #"A\0Z" #"a\0a" -1 1 -1)
                     (list #"a\0 " #"a\0" 1 1 0)
                     (list #"\300" #"\340" -1 -1 -1)
                     (list #"\377" #"\177" 1 1 1)))])
    (define a (car case))
    (define b (cadr case))
    (for ([coll (in-range 3)] [proc (in-list (list bytes-cmp bytes-cmp-nocase bytes-cmp-rtrim))]
          [expected (in-list (cddr case))])
      (check (format "Byte collation ~a of ~s and ~s" coll a b)
             (list (native 3 a b coll) (model proc a b) (native 4 a b coll))
             (list expected expected (caddr case)))))
  ;; Locate the first mismatch at every lane and either side of each
  ;; vector boundary, with case-only differences throughout the prefix.
  (for ([n (in-list '(15 16 17 31 32 33 65))])
    (define a (make-bytes n 65))
    (define padding (make-bytes n 32))
    (check (format "RTRIM removes ~a trailing spaces and preserves tabs" n)
           (for/and ([prefix (in-list (list #"" #"a" #"a\t"))])
             (define padded (bytes-append prefix padding))
             (= 0 (native 3 padded prefix 2) (model bytes-cmp-rtrim padded prefix)))
           #t)
    (check (format "NOCASE first differing byte at all positions of a ~a-byte value" n)
           (for/and ([i (in-range (add1 n))])
             (define b (make-bytes n 97))
             (when (< i n) (bytes-set! b i 66))
             (define expected (if (= i n) 0 -1))
             (= expected (native 3 a b 1) (model bytes-cmp-nocase a b)
                (- (native 3 b a 1)) (- (model bytes-cmp-nocase b a))))
           #t)))
