#lang bedrock

;; Safe Freestanding UTF-8 String Buffer (`StrBuf`) and Slice Utilities (`bedrock/std/str`).
;;
;; 100% safe `#lang bedrock`:
;;   - ZERO `bedrock/unsafe`
;;   - ZERO `import-c`
;;   - ZERO Racket expansion (`was_expanded == #f`)
;;   - 100% freestanding & WebAssembly-compatible
;;   - Z3-proven memory & bounds safety on every slice access
;;
;; `StrBuf` wraps `(Vec u8)` (inheriting deterministic `#:drop` and `#:send`),
;; maintaining the RFC 3629 UTF-8 validity invariant across every mutating operation.

(require bedrock/std/vec
         bedrock/std/bytes
         bedrock/std/option
         bedrock/std/result)

(provide Utf8Error
         Utf8Step
         ParseIntError
         StrBuf
         UTF8_ERR_UNEXPECTED_CONT
         UTF8_ERR_TRUNCATED
         UTF8_ERR_OVERLONG
         UTF8_ERR_SURROGATE
         UTF8_ERR_OUT_OF_RANGE
         UTF8_ERR_INVALID_LEAD
         PARSE_INT_EMPTY
         PARSE_INT_INVALID_DIGIT
         PARSE_INT_OVERFLOW
         strbuf-new
         strbuf-with-cap
         strbuf-from-utf8
         strbuf-push-char!
         strbuf-push-str!
         strbuf-push-buf!
         strbuf-push-lit!
         strbuf-push-i64!
         strbuf-push-u64!
         strbuf-len
         strbuf-char-count
         strbuf-slice
         strbuf-clear!
         strbuf-into-bytes
         strbuf-clone
         strbuf-eq?
         strbuf-hash
         str-utf8-valid?
         str-utf8-validate
         str-decode-char
         str-encode-char!
         str-char-count
         str-is-char-boundary?
         str-eq?
         str-eq-ascii-ci?
         str-cmp
         str-starts-with?
         str-ends-with?
         str-find
         str-contains?
         str-trim-view
         str-parse-i64
         str-parse-u64
         str-ascii-lower!
         str-ascii-upper!)

;; ============================================================================
;; 1. Error & Result Types
;; ============================================================================

(define-const UTF8_ERR_UNEXPECTED_CONT : u8 1)
(define-const UTF8_ERR_TRUNCATED       : u8 2)
(define-const UTF8_ERR_OVERLONG        : u8 3)
(define-const UTF8_ERR_SURROGATE       : u8 4)
(define-const UTF8_ERR_OUT_OF_RANGE    : u8 5)
(define-const UTF8_ERR_INVALID_LEAD    : u8 6)

(define-const PARSE_INT_EMPTY          : u8 1)
(define-const PARSE_INT_INVALID_DIGIT  : u8 2)
(define-const PARSE_INT_OVERFLOW       : u8 3)

(define-struct Utf8Error #:layout c
  [offset : u64]
  [kind   : u8])

(define-struct Utf8Step #:layout c
  [cp   : u32]
  [next : u64])

(define-struct ParseIntError #:layout c
  [kind : u8])

;; Owned validated UTF-8 buffer (auto `#:drop` and `#:send` from `(Vec u8)`).
(define-struct StrBuf #:layout c
  [data : (Vec u8)])

;; ============================================================================
;; 2. RFC 3629 Strict UTF-8 Validation, Decoding & Encoding
;; ============================================================================

(define-fn (is-cont? [b : u8]) -> bool
  (= (bitand b #xC0) #x80))

(define-fn (str-utf8-validate [s : (Ref (Slice u8 n))] [n : u64]) -> (Result Unit Utf8Error)
  (loop ([i : u64 0]) #:invariant (<= i n)
    (if (= i n)
        (Ok (void))
        ;; Fast 8-byte ASCII stride
        (if (and (>= (- n i) 8)
                 (= (bitand (load-le u64 s i) #x8080808080808080) 0))
            (recur (+! i 8))
            (let ([b0 (slice-ref s i)])
              (cond
                ;; 1-byte ASCII: 0x00..=0x7F
                [(< b0 #x80)
                 (recur (+! i 1))]
                ;; Unexpected continuation byte: 0x80..=0xBF
                [(< b0 #xC0)
                 (Err (Utf8Error i UTF8_ERR_UNEXPECTED_CONT))]
                ;; Overlong 2-byte lead: 0xC0..=0xC1
                [(< b0 #xC2)
                 (Err (Utf8Error i UTF8_ERR_OVERLONG))]
                ;; 2-byte sequence: 0xC2..=0xDF, 0x80..=0xBF
                [(< b0 #xE0)
                 (if (< (- n i) 2)
                     (Err (Utf8Error i UTF8_ERR_TRUNCATED))
                     (if (is-cont? (slice-ref s (+! i 1)))
                         (recur (+! i 2))
                         (Err (Utf8Error (+! i 1) UTF8_ERR_UNEXPECTED_CONT))))]
                ;; 3-byte sequence: 0xE0..=0xEF
                [(< b0 #xF0)
                 (if (< (- n i) 3)
                     (Err (Utf8Error i UTF8_ERR_TRUNCATED))
                     (let ([b1 (slice-ref s (+! i 1))]
                           [b2 (slice-ref s (+! i 2))])
                       (cond
                         [(not (is-cont? b1))
                          (Err (Utf8Error (+! i 1) UTF8_ERR_UNEXPECTED_CONT))]
                         [(and (= b0 #xE0) (< b1 #xA0))
                          (Err (Utf8Error i UTF8_ERR_OVERLONG))]
                         [(and (= b0 #xED) (>= b1 #xA0))
                          (Err (Utf8Error i UTF8_ERR_SURROGATE))]
                         [(not (is-cont? b2))
                          (Err (Utf8Error (+! i 2) UTF8_ERR_UNEXPECTED_CONT))]
                         [else
                          (recur (+! i 3))])))]
                ;; 4-byte sequence: 0xF0..=0xF4
                [(<= b0 #xF4)
                 (if (< (- n i) 4)
                     (Err (Utf8Error i UTF8_ERR_TRUNCATED))
                     (let ([b1 (slice-ref s (+! i 1))]
                           [b2 (slice-ref s (+! i 2))]
                           [b3 (slice-ref s (+! i 3))])
                       (cond
                         [(not (is-cont? b1))
                          (Err (Utf8Error (+! i 1) UTF8_ERR_UNEXPECTED_CONT))]
                         [(and (= b0 #xF0) (< b1 #x90))
                          (Err (Utf8Error i UTF8_ERR_OVERLONG))]
                         [(and (= b0 #xF4) (>= b1 #x90))
                          (Err (Utf8Error i UTF8_ERR_OUT_OF_RANGE))]
                         [(not (is-cont? b2))
                          (Err (Utf8Error (+! i 2) UTF8_ERR_UNEXPECTED_CONT))]
                         [(not (is-cont? b3))
                          (Err (Utf8Error (+! i 3) UTF8_ERR_UNEXPECTED_CONT))]
                         [else
                          (recur (+! i 4))])))]
                ;; 0xF5..=0xFF: invalid lead byte
                [else
                 (Err (Utf8Error i UTF8_ERR_INVALID_LEAD))]))))))

(define-fn (str-utf8-valid? [s : (Ref (Slice u8 n))] [n : u64]) -> bool
  (match (str-utf8-validate s n)
    [(Ok _u) #t]
    [(Err _e) #f]))

(define-fn (str-decode-char [s : (Ref (Slice u8 n))] [n : u64] [off : u64]) -> (Option Utf8Step)
  (if (>= off n)
      (None)
      (let ([b0 (slice-ref s off)])
        (cond
          [(< b0 #x80)
           (Some (Utf8Step (zext u32 b0) (+! off 1)))]
          [(< b0 #xC2)
           (None)]
          [(< b0 #xE0)
           (if (< (- n off) 2)
               (None)
               (let ([b1 (slice-ref s (+! off 1))])
                 (if (not (is-cont? b1))
                     (None)
                     (let ([cp (bitor (shl (zext u32 (bitand b0 #x1F)) 6)
                                      (zext u32 (bitand b1 #x3F)))])
                       (Some (Utf8Step cp (+! off 2)))))))]
          [(< b0 #xF0)
           (if (< (- n off) 3)
               (None)
               (let ([b1 (slice-ref s (+! off 1))]
                     [b2 (slice-ref s (+! off 2))])
                 (if (or (not (is-cont? b1))
                         (not (is-cont? b2))
                         (and (= b0 #xE0) (< b1 #xA0))
                         (and (= b0 #xED) (>= b1 #xA0)))
                     (None)
                     (let ([cp (bitor (bitor (shl (zext u32 (bitand b0 #x0F)) 12)
                                             (shl (zext u32 (bitand b1 #x3F)) 6))
                                      (zext u32 (bitand b2 #x3F)))])
                       (Some (Utf8Step cp (+! off 3)))))))]
          [(<= b0 #xF4)
           (if (< (- n off) 4)
               (None)
               (let ([b1 (slice-ref s (+! off 1))]
                     [b2 (slice-ref s (+! off 2))]
                     [b3 (slice-ref s (+! off 3))])
                 (if (or (not (is-cont? b1))
                         (not (is-cont? b2))
                         (not (is-cont? b3))
                         (and (= b0 #xF0) (< b1 #x90))
                         (and (= b0 #xF4) (>= b1 #x90)))
                     (None)
                     (let ([cp (bitor (bitor (shl (zext u32 (bitand b0 #x07)) 18)
                                             (shl (zext u32 (bitand b1 #x3F)) 12))
                                      (bitor (shl (zext u32 (bitand b2 #x3F)) 6)
                                             (zext u32 (bitand b3 #x3F))))])
                       (Some (Utf8Step cp (+! off 4)))))))]
          [else
           (None)]))))

(define-fn (is-valid-scalar? [cp : u32]) -> bool
  (and (<= cp #x10FFFF)
       (or (< cp #xD800) (> cp #xDFFF))))

;; Encode Unicode scalar value `cp` into `out[0..cap]`.
;; Returns encoded byte length (1..4), or 0 if `cp` is invalid or `cap` is too small.
(define-fn (str-encode-char! [cp : u32]
                             [out : (Mut (Slice u8 cap))]
                             [cap : u64]) -> u64
  (if (not (is-valid-scalar? cp))
      0
      (cond
        [(< cp #x80)
         (if (< cap 1)
             0
             (begin
               (slice-set! out 0 (trunc u8 cp))
               1))]
        [(< cp #x800)
         (if (< cap 2)
             0
             (begin
               (slice-set! out 0 (bitor #xC0 (trunc u8 (shr cp 6))))
               (slice-set! out 1 (bitor #x80 (trunc u8 (bitand cp #x3F))))
               2))]
        [(< cp #x10000)
         (if (< cap 3)
             0
             (begin
               (slice-set! out 0 (bitor #xE0 (trunc u8 (shr cp 12))))
               (slice-set! out 1 (bitor #x80 (trunc u8 (bitand (shr cp 6) #x3F))))
               (slice-set! out 2 (bitor #x80 (trunc u8 (bitand cp #x3F))))
               3))]
        [else
         (if (< cap 4)
             0
             (begin
               (slice-set! out 0 (bitor #xF0 (trunc u8 (shr cp 18))))
               (slice-set! out 1 (bitor #x80 (trunc u8 (bitand (shr cp 12) #x3F))))
               (slice-set! out 2 (bitor #x80 (trunc u8 (bitand (shr cp 6) #x3F))))
               (slice-set! out 3 (bitor #x80 (trunc u8 (bitand cp #x3F))))
               4))])))

(define-fn (str-char-count [s : (Ref (Slice u8 n))] [n : u64]) -> u64
  (loop ([i : u64 0] [cnt : u64 0]) #:invariant (and (<= i n) (<= cnt i))
    (if (< i n)
        (let ([b (slice-ref s i)])
          (recur (+! i 1) (if (is-cont? b) cnt (+! cnt 1))))
        cnt)))

(define-fn (str-is-char-boundary? [s : (Ref (Slice u8 n))] [n : u64] [idx : u64]) -> bool
  (cond
    [(= idx 0) #t]
    [(= idx n) #t]
    [(> idx n) #f]
    [else (not (is-cont? (slice-ref s idx)))]))

;; ============================================================================
;; 3. Slice Comparison, Search, Trim, Case & Checked Integer Parsing
;; ============================================================================

(define-fn (ascii-lower-byte [b : u8]) -> u8
  (if (and (>= b 65) (<= b 90))
      (+ b 32)
      b))

(define-fn (ascii-ws? [b : u8]) -> bool
  (or (= b 32) (= b 9) (= b 10) (= b 13) (= b 11) (= b 12)))

(define-fn (str-eq? [a : (Ref (Slice u8 na))] [na : u64]
                    [b : (Ref (Slice u8 nb))] [nb : u64]) -> bool
  (and (= na nb)
       (slice-equal? a 0 b 0 na)))

(define-fn (str-eq-ascii-ci? [a : (Ref (Slice u8 na))] [na : u64]
                             [b : (Ref (Slice u8 nb))] [nb : u64]) -> bool
  (if (!= na nb)
      #f
      (loop ([i : u64 0]) #:invariant (<= i na)
        (if (< i na)
            (if (!= (ascii-lower-byte (slice-ref a i))
                    (ascii-lower-byte (slice-ref b i)))
                #f
                (recur (+! i 1)))
            #t))))

(define-fn (str-cmp [a : (Ref (Slice u8 na))] [na : u64]
                    [b : (Ref (Slice u8 nb))] [nb : u64]) -> i64
  (let* ([m (min na nb)]
         [c (slice-compare a 0 b 0 m)])
    (cond
      [(< c 0) -1]
      [(> c 0) 1]
      [(< na nb) -1]
      [(> na nb) 1]
      [else 0])))

(define-fn (str-starts-with? [hay : (Ref (Slice u8 nh))] [nh : u64]
                             [pfx : (Ref (Slice u8 np))] [np : u64]) -> bool
  (and (<= np nh)
       (slice-equal? hay 0 pfx 0 np)))

(define-fn (str-ends-with? [hay : (Ref (Slice u8 nh))] [nh : u64]
                           [sfx : (Ref (Slice u8 ns))] [ns : u64]) -> bool
  (and (<= ns nh)
       (slice-equal? hay (- nh ns) sfx 0 ns)))

(define-fn (str-find [hay : (Ref (Slice u8 nh))] [nh : u64]
                     [needle : (Ref (Slice u8 nn))] [nn : u64]) -> (Option u64)
  (cond
    [(= nn 0) (Some 0)]
    [(> nn nh) (None)]
    [else
     (let ([first (slice-ref needle 0)]
           [limit (- nh nn)])
       (loop ([i : u64 0]) #:invariant (<= i (+ limit 1))
         (if (<= i limit)
             (if (and (= (slice-ref hay i) first)
                      (slice-equal? hay i needle 0 nn))
                 (Some i)
                 (recur (+ i 1)))
             (None))))]))

(define-fn (str-contains? [hay : (Ref (Slice u8 nh))] [nh : u64]
                          [needle : (Ref (Slice u8 nn))] [nn : u64]) -> bool
  (match (str-find hay nh needle nn)
    [(Some _i) #t]
    [(None) #f]))

(define-fn (str-trim-start [s : (Ref (Slice u8 n))] [n : u64]) -> u64
  #:ensures (<= result n)
  (loop ([i : u64 0]) #:invariant (<= i n)
    (if (and (< i n) (ascii-ws? (slice-ref s i)))
        (recur (+! i 1))
        i)))

(define-fn (str-trim-end [s : (Ref (Slice u8 n))] [n : u64] [start : u64]) -> u64
  #:requires (<= start n)
  #:ensures (and (<= start result) (<= result n))
  (loop ([j : u64 n]) #:invariant (and (<= start j) (<= j n))
    (if (and (> j start) (ascii-ws? (slice-ref s (- j 1))))
        (recur (- j 1))
        j)))

(define-view (str-trim-view [s : (Ref (Slice u8 n))] [n : u64])
  -> ([out : (Ref (Slice u8 out-len))] [out-len : u64])
  (let* ([start (str-trim-start s n)]
         [end (str-trim-end s n start)]
         [out-len (- end start)])
    (let-view ([sub (sub-slice s start out-len)])
      (yield sub out-len))))

(define-fn (str-parse-u64 [s : (Ref (Slice u8 n))] [n : u64]) -> (Result u64 ParseIntError)
  (if (= n 0)
      (Err (ParseIntError PARSE_INT_EMPTY))
      (loop ([i : u64 0] [acc : u64 0]) #:invariant (<= i n)
        (if (= i n)
            (Ok acc)
            (let ([b (slice-ref s i)])
              (if (or (< b 48) (> b 57))
                  (Err (ParseIntError PARSE_INT_INVALID_DIGIT))
                  (let ([d (zext u64 (- b 48))])
                    (if (or (> acc 1844674407370955161)
                            (and (= acc 1844674407370955161) (> d 5)))
                        (Err (ParseIntError PARSE_INT_OVERFLOW))
                        (recur (+! i 1) (+! (*! acc 10) d))))))))))

(define-fn (str-parse-i64 [s : (Ref (Slice u8 n))] [n : u64]) -> (Result i64 ParseIntError)
  (if (= n 0)
      (Err (ParseIntError PARSE_INT_EMPTY))
      (let* ([b0 (slice-ref s 0)]
             [neg? (= b0 45)]
             [start : u64 (if (or neg? (= b0 43)) 1 0)])
        (if (= start n)
            (Err (ParseIntError PARSE_INT_EMPTY))
            (let ([max-rem : u64 (if neg? 8 7)])
              (loop ([i : u64 start] [acc : u64 0]) #:invariant (<= i n)
                (if (= i n)
                    (if neg?
                        (if (= acc #x8000000000000000)
                            (Ok (zext i64 acc))
                            (Ok (- 0 (zext i64 acc))))
                        (Ok (zext i64 acc)))
                    (let ([b (slice-ref s i)])
                      (if (or (< b 48) (> b 57))
                          (Err (ParseIntError PARSE_INT_INVALID_DIGIT))
                          (let ([d (zext u64 (- b 48))])
                            (if (or (> acc 922337203685477580)
                                    (and (= acc 922337203685477580) (> d max-rem)))
                                (Err (ParseIntError PARSE_INT_OVERFLOW))
                                (recur (+! i 1) (+! (*! acc 10) d)))))))))))))

(define-fn (str-ascii-lower! [s : (Mut (Slice u8 n))] [n : u64]) -> Unit
  (for-index ([i n])
    (let ([b (slice-ref s i)])
      (when (and (>= b 65) (<= b 90))
        (slice-set! s i (+ b 32))))))

(define-fn (str-ascii-upper! [s : (Mut (Slice u8 n))] [n : u64]) -> Unit
  (for-index ([i n])
    (let ([b (slice-ref s i)])
      (when (and (>= b 97) (<= b 122))
        (slice-set! s i (- b 32))))))

;; ============================================================================
;; 4. Owned Validated UTF-8 Buffer (`StrBuf`)
;; ============================================================================

(define-fn (strbuf-new) -> StrBuf
  (StrBuf (vec-new #:types (u8))))

(define-fn (strbuf-with-cap [cap : u64]) -> StrBuf
  (StrBuf (vec-with-cap #:types (u8) cap)))

(define-fn (strbuf-from-utf8 [s : (Ref (Slice u8 n))] [n : u64]) -> (Result StrBuf Utf8Error)
  (match (str-utf8-validate s n)
    [(Err e) (Err e)]
    [(Ok _u)
     (let ([v : (Vec u8) (vec-with-cap n)])
       (vec-append-slice-u8! v s n)
       (Ok (StrBuf v)))]))

(define-fn (strbuf-push-char! [b : (Mut StrBuf)] [cp : u32]) -> bool
  (var ([tmp : (Array u8 4) (array-repeat (trunc u8 0) 4)])
    (let ([wrote
           (let-view #:mut ([sl (array-slice tmp)])
             (str-encode-char! cp sl 4))])
      (if (= wrote 0)
          #f
          (begin
            (let-view ([sl (array-slice tmp)])
              (when (<= wrote 4)
                (let-view ([sub (sub-slice sl 0 wrote)])
                  (let-view #:mut ([v (field b data)])
                    (vec-append-slice-u8! v sub wrote)))))
            #t)))))

(define-fn (strbuf-push-str! [b : (Mut StrBuf)]
                             [s : (Ref (Slice u8 n))]
                             [n : u64]) -> (Result Unit Utf8Error)
  (match (str-utf8-validate s n)
    [(Err e) (Err e)]
    [(Ok _u)
     (let-view #:mut ([v (field b data)])
       (vec-append-slice-u8! v s n))
     (Ok (void))]))

(define-fn (strbuf-push-u64! [b : (Mut StrBuf)] [val : u64]) -> Unit
  (if (= val 0)
      (let-view #:mut ([v (field b data)])
        (vec-push! v 48))
      (var ([digits : (Array u8 24) (array-repeat (trunc u8 0) 24)])
        (let ([cnt
               (loop ([cur : u64 val] [k : u64 0]) #:invariant (<= k 24)
                 (if (and (> cur 0) (< k 24))
                     (let ([d (trunc u8 (+ 48 (rem cur 10)))])
                       (array-set! digits k d)
                       (recur (/ cur 10) (+! k 1)))
                     k))])
          (when (<= cnt 24)
            (let-view #:mut ([v (field b data)])
              (vec-reserve! v cnt)
              (loop ([j : u64 cnt]) #:invariant (and (<= j cnt) (<= cnt 24))
                (when (> j 0)
                  (let ([idx (- j 1)])
                    (vec-push! v (array-ref digits idx))
                    (recur idx))))))))))

(define-fn (strbuf-push-i64! [b : (Mut StrBuf)] [val : i64]) -> Unit
  (if (< val 0)
      (begin
        (let-view #:mut ([v (field b data)])
          (vec-push! v 45))
        (let ([mag : u64 (- 0 (zext u64 val))])
          (strbuf-push-u64! b mag)))
      (strbuf-push-u64! b (zext u64 val))))

(define-fn (strbuf-len [b : (Ref StrBuf)]) -> u64
  (let-view ([v (field b data)])
    (vec-len v)))

(define-fn (strbuf-char-count [b : (Ref StrBuf)]) -> u64
  (let-view ([v (field b data)]
             [(s n) (vec-slice v)])
    (str-char-count s n)))

(define-view (strbuf-slice [b : (Ref StrBuf)])
  -> ([s : (Ref (Slice u8 n))] [n : u64])
  (let-view ([v (field b data)]
             [(s n) (vec-slice v)])
    (yield s n)))

(define-fn (strbuf-clear! [b : (Mut StrBuf)]) -> Unit
  (let-view #:mut ([v (field b data)])
    (vec-clear! v)))

(define-fn (strbuf-into-bytes [b : StrBuf]) -> (Vec u8)
  (let ([owned b])
    (replace-field! owned data (vec-new #:types (u8)))))

;; Append another validated `StrBuf` without re-validating UTF-8.
(define-fn (strbuf-push-buf! [dst : (Mut StrBuf)] [src : (Ref StrBuf)]) -> Unit
  (let-view ([(s n) (strbuf-slice src)])
    (let-view #:mut ([v (field dst data)])
      (vec-append-slice-u8! v s n))))

;; Hygienic zero-Racket literal append macro: `(strbuf-push-lit! buf "hello")`.
(define-syntax-rule (strbuf-push-lit! buf lit)
  (let-view ([(s n) (slice-lit lit)])
    (ignore (strbuf-push-str! buf s n))))

(define-fn (strbuf-clone [b : (Ref StrBuf)]) -> StrBuf
  (let-view ([(s n) (strbuf-slice b)])
    (let ([v : (Vec u8) (vec-with-cap n)])
      (vec-append-slice-u8! v s n)
      (StrBuf v))))

(define-fn (strbuf-eq? [a : (Ref StrBuf)] [b : (Ref StrBuf)]) -> bool
  (let-view ([(sa na) (strbuf-slice a)]
             [(sb nb) (strbuf-slice b)])
    (bytes-eq? sa na sb nb)))

(define-fn (strbuf-hash [b : (Ref StrBuf)]) -> u64
  (let-view ([(s n) (strbuf-slice b)])
    (bytes-hash s n)))
