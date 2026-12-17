#lang db/func

;; SQLite Standard Library of Scalar & Aggregate Functions (`#lang db/func`).
;;
;; All deterministic scalar functions and aggregates are annotated with
;; `#:deterministic`, which is statically enforced by Bedrock's effect checker
;; (forbidding any direct or transitive `Clock` or `Random` effects so they are
;; proven safe inside index expressions and generated columns).
;;
;; Non-deterministic functions (`sql-random`, `sql-unixepoch`) perform the
;; algebraic `Random` and `Clock` call effects, enabling deterministic replay in
;; tests; real OS effect handlers live exclusively at the top-level runtime
;; boundary in `sqlite/os-runtime.rkt`.

(require bedrock/std/bytes-sugar
         "bytes.rkt"
         "decimal.rkt"
         "value.rkt")

(provide
 ;; Effect re-exports
 Clock Random
 ;; Deterministic scalar functions
 sql-abs
 sql-length
 sql-lower
 sql-upper
 sql-substr
 sql-substr2
 sql-trim
 sql-ltrim
 sql-rtrim
 sql-trim-space
 sql-ltrim-space
 sql-rtrim-space
 sql-replace
 sql-instr
 sql-typeof
 sql-ifnull
 sql-coalesce2
 sql-coalesce3
 sql-nullif
 sql-iif
 sql-round
 sql-round1
 sql-sign
 sql-hex
 sql-unicode
 sql-char1 sql-append-codepoint!
 sql-min2
 sql-max2
 sql-like
 ;; Non-deterministic scalar functions (pure algebraic effects; OS handlers live in `sqlite/os-runtime.rkt`)
 sql-random
 sql-unixepoch
 ;; Deterministic aggregate functions (state structs + init/step/final)
 agg-count-state agg-count-init agg-count-step agg-count-final
 agg-count-star-state agg-count-star-init agg-count-star-step agg-count-star-final
 agg-sum-state agg-sum-init agg-sum-step agg-sum-final
 agg-total-state agg-total-init agg-total-step agg-total-final
 agg-avg-state agg-avg-init agg-avg-step agg-avg-final
 agg-min-state agg-min-init agg-min-step agg-min-final
 agg-max-state agg-max-init agg-max-step agg-max-final
 agg-group-concat-state agg-group-concat-init agg-group-concat-step agg-group-concat-final
 agg-group-concat-default-step
 agg-group-concat1-state agg-group-concat1-init agg-group-concat1-step agg-group-concat1-final
 ;; Compiled function ID constants
 FN_ABS FN_LENGTH FN_LOWER FN_UPPER FN_SUBSTR FN_TRIM
 FN_REPLACE FN_INSTR FN_TYPEOF FN_IFNULL FN_COALESCE FN_NULLIF
 FN_IIF FN_ROUND FN_SIGN FN_HEX FN_UNICODE FN_CHAR
 FN_MIN FN_LIKE FN_RANDOM FN_UNIXEPOCH FN_LTRIM FN_RTRIM FN_MAX
 ;; Aggregate ID constants
 AGG_COUNT AGG_COUNT_STAR AGG_SUM AGG_TOTAL AGG_AVG AGG_MIN AGG_MAX AGG_GROUP_CONCAT AGG_ARRAY_AGG
 ;; Metadata & compiled native dispatchers
 sql-fn-is-deterministic?
 sql-fn-id-from-name sql-fn-id-from-slice
 sql-agg-id-from-name sql-agg-id-from-slice sql-agg-id
 call-sql-fn-0
 call-sql-fn-1
 call-sql-fn-2
 call-sql-fn-3)

;; ============================================================================
;; Strict Numeric Classifiers (Byte-string literals via `bedrock/std/bytes-sugar`)
;; ============================================================================

(define-fn (is-ascii-ws [c : u8]) -> bool
  (or (= c 32) (or (= c 9) (or (= c 10) (or (= c 11) (or (= c 12) (= c 13)))))))

(define-fn (is-ascii-digit [c : u8]) -> bool
  (and (>= c 48) (<= c 57)))

;; Returns #t iff `b` (trimmed of ASCII whitespace) is a valid base-10 integer.
;; Single-pass DFA:
;;   0 = leading ws, 1 = after sign, 2 = digits, 3 = trailing ws
(define-fn (bytes-is-int-strict? [b : (Ref Bytes)]) -> bool
  (let ([n (bytes-len b)])
    (loop ([i : u64 0] [st : u8 0]) #:invariant (<= i n)
      (if (< i n)
          (let ([c (bytes-get b i)])
            (cond
              [(= st 0)
               (cond
                 [(is-ascii-ws c) (recur (+ i 1) 0)]
                 [(or (= c 43) (= c 45)) (recur (+ i 1) 1)]
                 [(is-ascii-digit c) (recur (+ i 1) 2)]
                 [else #f])]
              [(= st 1)
               (if (is-ascii-digit c) (recur (+ i 1) 2) #f)]
              [(= st 2)
               (cond
                 [(is-ascii-digit c) (recur (+ i 1) 2)]
                 [(is-ascii-ws c) (recur (+ i 1) 3)]
                 [else #f])]
              [else
               (if (is-ascii-ws c) (recur (+ i 1) 3) #f)]))
          (or (= st 2) (= st 3))))))

;; Returns #t iff `b` (trimmed of ASCII whitespace) is a valid SQLite numeric literal.
;; Single-pass DFA:
;;   0 = leading ws, 1 = after sign, 2 = pre-dot digits, 3 = leading dot (no digits yet),
;;   4 = post-dot (has >=1 digit), 5 = after e/E, 6 = after e/E sign,
;;   7 = exp digits, 8 = trailing ws
(define-fn (bytes-is-numeric-strict? [b : (Ref Bytes)]) -> bool
  (let ([n (bytes-len b)])
    (loop ([i : u64 0] [st : u8 0]) #:invariant (<= i n)
      (if (< i n)
          (let ([c (bytes-get b i)])
            (cond
              [(= st 0)
               (cond
                 [(is-ascii-ws c) (recur (+ i 1) 0)]
                 [(or (= c 43) (= c 45)) (recur (+ i 1) 1)]
                 [(is-ascii-digit c) (recur (+ i 1) 2)]
                 [(= c 46) (recur (+ i 1) 3)]
                 [else #f])]
              [(= st 1)
               (cond
                 [(is-ascii-digit c) (recur (+ i 1) 2)]
                 [(= c 46) (recur (+ i 1) 3)]
                 [else #f])]
              [(= st 2)
               (cond
                 [(is-ascii-digit c) (recur (+ i 1) 2)]
                 [(= c 46) (recur (+ i 1) 4)]
                 [(or (= c 101) (= c 69)) (recur (+ i 1) 5)]
                 [(is-ascii-ws c) (recur (+ i 1) 8)]
                 [else #f])]
              [(= st 3)
               (if (is-ascii-digit c) (recur (+ i 1) 4) #f)]
              [(= st 4)
               (cond
                 [(is-ascii-digit c) (recur (+ i 1) 4)]
                 [(or (= c 101) (= c 69)) (recur (+ i 1) 5)]
                 [(is-ascii-ws c) (recur (+ i 1) 8)]
                 [else #f])]
              [(= st 5)
               (cond
                 [(or (= c 43) (= c 45)) (recur (+ i 1) 6)]
                 [(is-ascii-digit c) (recur (+ i 1) 7)]
                 [else #f])]
              [(= st 6)
               (if (is-ascii-digit c) (recur (+ i 1) 7) #f)]
              [(= st 7)
               (cond
                 [(is-ascii-digit c) (recur (+ i 1) 7)]
                 [(is-ascii-ws c) (recur (+ i 1) 8)]
                 [else #f])]
              [else
               (if (is-ascii-ws c) (recur (+ i 1) 8) #f)]))
          (or (= st 2) (or (= st 4) (or (= st 7) (= st 8))))))))

;; ============================================================================
;; UTF-8 Helpers for `unicode(x)` and `char(code)`
;; ============================================================================

(define-fn (utf8-first-codepoint [b : (Ref Bytes)]) -> i64
  (let ([n (bytes-len b)])
    (if (= n 0)
        0
        (let ([b0 (zext i64 (bytes-get b 0))])
          (cond
            [(< b0 128) b0]
            [(and (>= b0 192) (< b0 224) (>= n 2))
             (let ([b1 (zext i64 (bytes-get b 1))])
               (bitor (shl (bitand b0 31) 6) (bitand b1 63)))]
            [(and (>= b0 224) (< b0 240) (>= n 3))
             (let ([b1 (zext i64 (bytes-get b 1))]
                   [b2 (zext i64 (bytes-get b 2))])
               (bitor (shl (bitand b0 15) 12)
                      (bitor (shl (bitand b1 63) 6) (bitand b2 63))))]
            [(and (>= b0 240) (< b0 248) (>= n 4))
             (let ([b1 (zext i64 (bytes-get b 1))]
                   [b2 (zext i64 (bytes-get b 2))]
                   [b3 (zext i64 (bytes-get b 3))])
               (bitor (shl (bitand b0 7) 18)
                      (bitor (shl (bitand b1 63) 12)
                             (bitor (shl (bitand b2 63) 6) (bitand b3 63)))))]
            [else b0])))))

;; Append in place so variadic CHAR needs only one output allocation.
(define-fn (sql-append-codepoint! [out : (Mut Bytes)] [cp : i64]) -> Unit
  (let ([c (if (or (< cp 0) (> cp #x10FFFF)) #xFFFD cp)])
    (cond
      [(<= c #x7F) (bytes-push! out (trunc u8 c))]
      [(<= c #x7FF)
       (bytes-push! out (trunc u8 (bitor #xC0 (shr c 6))))
       (bytes-push! out (trunc u8 (bitor #x80 (bitand c #x3F))))]
      [(<= c #xFFFF)
       (bytes-push! out (trunc u8 (bitor #xE0 (shr c 12))))
       (bytes-push! out (trunc u8 (bitor #x80 (bitand (shr c 6) #x3F))))
       (bytes-push! out (trunc u8 (bitor #x80 (bitand c #x3F))))]
      [else
       (bytes-push! out (trunc u8 (bitor #xF0 (shr c 18))))
       (bytes-push! out (trunc u8 (bitor #x80 (bitand (shr c 12) #x3F))))
       (bytes-push! out (trunc u8 (bitor #x80 (bitand (shr c 6) #x3F))))
       (bytes-push! out (trunc u8 (bitor #x80 (bitand c #x3F))))])))

;; ============================================================================
;; 1. Deterministic Scalar Functions (`#:deterministic`)
;; ============================================================================

;; 1. abs(x): NULL -> NULL, Int -> |x|, Real -> |x|, Text/Blob -> numeric real |x|
(define-sql-fn (sql-abs [x : (Ref SqlVal)]) -> SqlVal
  #:deterministic
  #:strict-null
  #:sqlite-name "abs"
  (match x
    [(SqlNull) (SqlNull)]
    [(SqlInt v)
     (let ([iv (deref v)])
       (SqlInt (if (< iv 0) (- 0 iv) iv)))]
    [(SqlReal r)
     (let ([rv (deref r)])
       (SqlReal (if (f< rv 0.0) (fneg rv) rv)))]
    [_
     (let ([rv (sql-val-to-f64 x)])
       (SqlReal (if (f< rv 0.0) (fneg rv) rv)))]))

;; 2. length(x): NULL -> NULL, Text -> characters before the first NUL, Blob -> bytes,
;;    Int/Real -> length of the text form
(define-sql-fn (sql-length [x : (Ref SqlVal)]) -> SqlVal
  #:deterministic
  #:strict-null
  #:sqlite-name "length"
  (match x
    [(SqlNull) (SqlNull)]
    [(SqlText s) (SqlInt (zext i64 (bytes-utf8-len s)))]
    [(SqlBlob b) (SqlInt (zext i64 (bytes-len b)))]
    [_
     (let ([t (sql-val-to-text x)])
       (SqlInt (zext i64 (bytes-len t))))]))

;; 3. lower(x): NULL -> NULL, ASCII lowercase SqlText
(define-sql-fn (sql-lower [x : (Ref SqlVal)]) -> SqlVal
  #:deterministic
  #:strict-null
  #:sqlite-name "lower"
  (let ([t (sql-val-to-text x)])
    (SqlText (bytes-lower t))))

;; 4. upper(x): NULL -> NULL, ASCII uppercase SqlText
(define-sql-fn (sql-upper [x : (Ref SqlVal)]) -> SqlVal
  #:deterministic
  #:strict-null
  #:sqlite-name "upper"
  (let ([t (sql-val-to-text x)])
    (SqlText (bytes-upper t))))

;; Helper: compute exact SQLite 3-arg substr byte slice over `raw`
(define-fn (sqlite-substr-bytes [raw : (Ref Bytes)] [start-i : i64] [len-i : i64]) -> Bytes
  (let* ([n (zext i64 (bytes-len raw))]
         ;; SQLite 1-based start -> 0-based p1 (start=0 maps to -1, start<0 counts from end)
         [p1-init (cond
                    [(< start-i 0) (+ start-i n)]
                    [(> start-i 0) (- start-i 1)]
                    [else -1])]
         ;; Negative length shifts start left by |len|
         [neg-l (if (< len-i 0)
                    (if (= len-i -9223372036854775808) 9223372036854775807 (- 0 len-i))
                    len-i)]
         [p1 (if (< len-i 0) (- p1-init neg-l) p1-init)]
         [p2 neg-l]
         ;; Clamp negative start against beginning of string (reducing p2 accordingly)
         [p2-adj (if (< p1 0) (+ p2 p1) p2)]
         [p1-adj (if (< p1 0) 0 p1)])
    (if (or (<= p2-adj 0) (>= p1-adj n))
        (bytes-empty)
        (bytes-substr raw (zext u64 p1-adj) (zext u64 p2-adj)))))

;; 5a. substr(x, start, len): exact SQLite 1-based indexing (negative start, start=0, negative len),
;;     in bytes for a Blob and in characters otherwise
(define-sql-fn (sql-substr [x : (Ref SqlVal)] [start : (Ref SqlVal)] [len : (Ref SqlVal)]) -> SqlVal
  #:deterministic
  #:strict-null
  #:sqlite-name "substr"
  (let ([s0 (sql-val-to-i64 start)]
        [l0 (sql-val-to-i64 len)])
    (match x
      [(SqlBlob b) (SqlBlob (sqlite-substr-bytes b s0 l0))]
      [(SqlText s) (SqlText (bytes-utf8-substr s s0 l0 #t))]
      [_
       (let ([t (sql-val-to-text x)])
         (SqlText (bytes-utf8-substr t s0 l0 #t)))])))

;; 5b. substr(x, start): 2-argument form (to the end of the string or blob)
(define-sql-fn (sql-substr2 [x : (Ref SqlVal)] [start : (Ref SqlVal)]) -> SqlVal
  #:deterministic
  #:strict-null
  #:sqlite-name "substr"
  (let ([s0 (sql-val-to-i64 start)])
    (match x
      [(SqlBlob b)
       (let* ([n (zext i64 (bytes-len b))]
              [p1-init (cond [(< s0 0) (+ s0 n)] [(> s0 0) (- s0 1)] [else -1])]
              [p1 (if (< p1-init 0) 0 p1-init)])
         (if (>= p1 n)
             (SqlBlob (bytes-empty))
             (SqlBlob (bytes-substr b (zext u64 p1) (zext u64 (- n p1))))))]
      [(SqlText s) (SqlText (bytes-utf8-substr s s0 0 #f))]
      [_
       (let ([t (sql-val-to-text x)])
         (SqlText (bytes-utf8-substr t s0 0 #f)))])))

;; 6. trim(x, chars), ltrim(x, chars), rtrim(x, chars) + default ASCII space helpers
(define-sql-fn (sql-trim [x : (Ref SqlVal)] [chars : (Ref SqlVal)]) -> SqlVal
  #:deterministic
  #:strict-null
  #:sqlite-name "trim"
  (let ([tx (sql-val-to-text x)]
        [tc (sql-val-to-text chars)])
    (SqlText (bytes-trim tx tc))))

(define-sql-fn (sql-ltrim [x : (Ref SqlVal)] [chars : (Ref SqlVal)]) -> SqlVal
  #:deterministic
  #:strict-null
  #:sqlite-name "ltrim"
  (let ([tx (sql-val-to-text x)]
        [tc (sql-val-to-text chars)])
    (SqlText (bytes-ltrim tx tc))))

(define-sql-fn (sql-rtrim [x : (Ref SqlVal)] [chars : (Ref SqlVal)]) -> SqlVal
  #:deterministic
  #:strict-null
  #:sqlite-name "rtrim"
  (let ([tx (sql-val-to-text x)]
        [tc (sql-val-to-text chars)])
    (SqlText (bytes-rtrim tx tc))))

(define-sql-fn (sql-trim-space [x : (Ref SqlVal)]) -> SqlVal
  #:deterministic
  #:strict-null
  #:sqlite-name "trim"
  (let ([tx (sql-val-to-text x)]
        [sp (bytes-lit " ")])
    (SqlText (bytes-trim tx sp))))

(define-sql-fn (sql-ltrim-space [x : (Ref SqlVal)]) -> SqlVal
  #:deterministic
  #:strict-null
  #:sqlite-name "ltrim"
  (let ([tx (sql-val-to-text x)]
        [sp (bytes-lit " ")])
    (SqlText (bytes-ltrim tx sp))))

(define-sql-fn (sql-rtrim-space [x : (Ref SqlVal)]) -> SqlVal
  #:deterministic
  #:strict-null
  #:sqlite-name "rtrim"
  (let ([tx (sql-val-to-text x)]
        [sp (bytes-lit " ")])
    (SqlText (bytes-rtrim tx sp))))

;; 7. replace(s, old, new): NULL propagation via #:strict-null
(define-sql-fn (sql-replace [s : (Ref SqlVal)] [old : (Ref SqlVal)] [rep : (Ref SqlVal)]) -> SqlVal
  #:deterministic
  #:strict-null
  #:sqlite-name "replace"
  (let ([ts (sql-val-to-text s)]
        [to (sql-val-to-text old)]
        [tr (sql-val-to-text rep)])
    (SqlText (bytes-replace ts to tr))))

;; 8. instr(haystack, needle): 1-based position or 0; in bytes when both are Blobs, in
;;    characters otherwise
(define-sql-fn (sql-instr [haystack : (Ref SqlVal)] [needle : (Ref SqlVal)]) -> SqlVal
  #:deterministic
  #:strict-null
  #:sqlite-name "instr"
  (let ([th (sql-val-to-text haystack)]
        [tn (sql-val-to-text needle)])
    (if (and (sql-val-is-blob? haystack) (sql-val-is-blob? needle))
        (SqlInt (bytes-instr th tn))
        (SqlInt (bytes-utf8-instr th tn)))))

(define-fn (sql-val-is-blob? [x : (Ref SqlVal)]) -> bool
  (match x
    [(SqlBlob _) #t]
    [_ #f]))

;; 9. typeof(x): returns "null", "integer", "real", "text", or "blob"
(define-sql-fn (sql-typeof [x : (Ref SqlVal)]) -> SqlVal
  #:deterministic
  #:sqlite-name "typeof"
  (match x
    [(SqlNull)   (SqlText (bytes-lit "null"))]
    [(SqlInt _)  (SqlText (bytes-lit "integer"))]
    [(SqlReal _) (SqlText (bytes-lit "real"))]
    [(SqlText _) (SqlText (bytes-lit "text"))]
    [(SqlBlob _) (SqlText (bytes-lit "blob"))]))

;; 10. ifnull(a, b) / coalesce(a, b) / coalesce(a, b, c)
(define-sql-fn (sql-ifnull [a : (Ref SqlVal)] [b : (Ref SqlVal)]) -> SqlVal
  #:deterministic
  #:sqlite-name "ifnull"
  (if (sql-val-is-null a)
      (sql-val-clone b)
      (sql-val-clone a)))

(define-sql-fn (sql-coalesce2 [a : (Ref SqlVal)] [b : (Ref SqlVal)]) -> SqlVal
  #:deterministic
  #:sqlite-name "coalesce"
  (if (sql-val-is-null a)
      (sql-val-clone b)
      (sql-val-clone a)))

(define-sql-fn (sql-coalesce3 [a : (Ref SqlVal)] [b : (Ref SqlVal)] [c : (Ref SqlVal)]) -> SqlVal
  #:deterministic
  #:sqlite-name "coalesce"
  (cond
    [(not (sql-val-is-null a)) (sql-val-clone a)]
    [(not (sql-val-is-null b)) (sql-val-clone b)]
    [else                      (sql-val-clone c)]))

;; 11. nullif(a, b): SqlNull if a == b (or a is NULL), else a
(define-sql-fn (sql-nullif [a : (Ref SqlVal)] [b : (Ref SqlVal)]) -> SqlVal
  #:deterministic
  #:sqlite-name "nullif"
  (cond
    [(sql-val-is-null a) (SqlNull)]
    [(sql-val-is-null b) (sql-val-clone a)]
    [(sql-val-eq a b)    (SqlNull)]
    [else                (sql-val-clone a)]))

;; 12. iif(cond, t, f): t if truthy(cond) else f
(define-sql-fn (sql-iif [cond-v : (Ref SqlVal)] [t : (Ref SqlVal)] [f : (Ref SqlVal)]) -> SqlVal
  #:deterministic
  #:sqlite-name "iif"
  (if (sql-val-truthy? cond-v)
      (sql-val-clone t)
      (sql-val-clone f)))

;; 13. round(x, digits) & round(x) -> SqlReal (or SqlNull if any arg NULL)
(define-sql-fn (sql-round [x : (Ref SqlVal)] [digits : (Ref SqlVal)]) -> SqlVal
  #:deterministic
  #:strict-null
  #:sqlite-name "round"
  (SqlReal (decimal-round (sql-val-to-f64 x) (sql-val-to-i64 digits))))

(define-sql-fn (sql-round1 [x : (Ref SqlVal)]) -> SqlVal
  #:deterministic
  #:strict-null
  #:sqlite-name "round"
  (SqlReal (decimal-round (sql-val-to-f64 x) 0)))

;; 14. sign(x): NULL -> NULL, <0 -> -1, =0 -> 0, >0 -> 1 (non-numeric text -> NULL)
(define-sql-fn (sql-sign [x : (Ref SqlVal)]) -> SqlVal
  #:deterministic
  #:strict-null
  #:sqlite-name "sign"
  (match x
    [(SqlNull) (SqlNull)]
    [(SqlInt v)
     (let ([iv (deref v)])
       (SqlInt (cond [(< iv 0) -1] [(> iv 0) 1] [else 0])))]
    [(SqlReal r)
     (let ([rv (deref r)])
       (SqlInt (cond [(f< rv 0.0) -1] [(f> rv 0.0) 1] [else 0])))]
    [(SqlText s)
     (if (bytes-is-numeric-strict? s)
         (let ([rv (bytes-parse-f64 s)])
           (SqlInt (cond [(f< rv 0.0) -1] [(f> rv 0.0) 1] [else 0])))
         (SqlNull))]
    [(SqlBlob b)
     (if (bytes-is-numeric-strict? b)
         (let ([rv (bytes-parse-f64 b)])
           (SqlInt (cond [(f< rv 0.0) -1] [(f> rv 0.0) 1] [else 0])))
         (SqlNull))]))

;; 15. hex(x): uppercase hex encoding of text/blob bytes (SQLite: hex(NULL) -> "")
(define-sql-fn (sql-hex [x : (Ref SqlVal)]) -> SqlVal
  #:deterministic
  #:sqlite-name "hex"
  (match x
    [(SqlNull)   (SqlText (bytes-empty))]
    [(SqlText s) (SqlText (bytes-hex s))]
    [(SqlBlob b) (SqlText (bytes-hex b))]
    [_
     (let ([t (sql-val-to-text x)])
       (SqlText (bytes-hex t)))]))

;; 16. unicode(x): first UTF-8 codepoint as SqlInt, or SqlNull if empty/NULL
(define-sql-fn (sql-unicode [x : (Ref SqlVal)]) -> SqlVal
  #:deterministic
  #:strict-null
  #:sqlite-name "unicode"
  (let ([t (sql-val-to-text x)])
    (if (= (bytes-len t) 0)
        (SqlNull)
        (SqlInt (utf8-first-codepoint t)))))

;; 17. char(code): UTF-8 SqlText for codepoint (SQLite: char(NULL) coerces to 0 -> NUL byte)
(define-sql-fn (sql-char1 [code : (Ref SqlVal)]) -> SqlVal
  #:deterministic
  #:sqlite-name "char"
  (let ([out (bytes-with-cap 4)])
    (sql-append-codepoint! out (sql-val-to-i64 code))
    (SqlText out)))

;; 18. scalar min(a, b) and max(a, b): returns NULL if either arg is NULL!
(define-sql-fn (sql-min2 [a : (Ref SqlVal)] [b : (Ref SqlVal)]) -> SqlVal
  #:deterministic
  #:strict-null
  #:sqlite-name "min"
  (if (<= (sql-val-cmp a b) 0)
      (sql-val-clone a)
      (sql-val-clone b)))

(define-sql-fn (sql-max2 [a : (Ref SqlVal)] [b : (Ref SqlVal)]) -> SqlVal
  #:deterministic
  #:strict-null
  #:sqlite-name "max"
  (if (>= (sql-val-cmp a b) 0)
      (sql-val-clone a)
      (sql-val-clone b)))

;; 19. like(pat, str): SQLite arg order (pattern first, string second) -> SqlInt 1/0 or SqlNull
(define-sql-fn (sql-like [pat : (Ref SqlVal)] [str : (Ref SqlVal)]) -> SqlVal
  #:deterministic
  #:strict-null
  #:sqlite-name "like"
  (let ([tpat (sql-val-to-text pat)]
        [tstr (sql-val-to-text str)])
    (SqlInt (if (bytes-like tstr tpat) 1 0))))

;; ============================================================================
;; 2. Non-Deterministic Scalar Functions (`Clock` / `Random` Effects)
;; ============================================================================

;; 20. random(): performs algebraic `Random` effect
(define-sql-fn (sql-random) -> SqlVal
  #:nondeterministic
  #:sqlite-name "random"
  #:effects (Random)
  (SqlInt (perform Random)))

;; 21. unixepoch(): performs algebraic `Clock` effect
(define-sql-fn (sql-unixepoch) -> SqlVal
  #:nondeterministic
  #:sqlite-name "unixepoch"
  #:effects (Clock)
  (SqlInt (perform Clock)))

;; ============================================================================
;; 3. Deterministic Aggregate Functions (`define-sql-agg ... #:deterministic`)
;; ============================================================================

;; 1. count(x): counts non-NULL values -> SqlInt
(define-sql-agg agg-count
  #:deterministic
  #:sqlite-name "count"
  #:state ([cnt : i64 0])
  #:step (st [x : (Ref SqlVal)])
  (unless (sql-val-is-null x)
    (set-field! st cnt (+ (field st cnt) 1)))
  #:final (st) -> SqlVal
  (SqlInt (field st cnt)))

;; 2. count(*): counts all rows -> SqlInt
(define-sql-agg agg-count-star
  #:deterministic
  #:sqlite-name "count"
  #:state ([cnt : i64 0])
  #:step (st)
  (set-field! st cnt (+ (field st cnt) 1))
  #:final (st) -> SqlVal
  (SqlInt (field st cnt)))

;; 3. sum(x): skips NULLs; SqlNull if 0 non-NULL rows; SqlInt unless Real seen
(define-sql-agg agg-sum
  #:deterministic
  #:sqlite-name "sum"
  #:state ([int-sum : i64 0]
           [real-sum : f64 0.0]
           [has-val : bool #f]
           [is-real : bool #f])
  #:step (st [x : (Ref SqlVal)])
  (match x
    [(SqlNull) (void)]
    [(SqlInt v)
     (let ([iv (deref v)])
       (set-field! st has-val #t)
       (if (field st is-real)
           (set-field! st real-sum (f+ (field st real-sum) (i64->f64 iv)))
           (set-field! st int-sum (+ (field st int-sum) iv))))]
    [(SqlReal r)
     (let ([rv (deref r)])
       (set-field! st has-val #t)
       (if (field st is-real)
           (set-field! st real-sum (f+ (field st real-sum) rv))
           (begin
             (set-field! st real-sum (f+ (i64->f64 (field st int-sum)) rv))
             (set-field! st is-real #t))))]
    [(SqlText s)
     (set-field! st has-val #t)
     (if (and (not (field st is-real)) (bytes-is-int-strict? s))
         (set-field! st int-sum (+ (field st int-sum) (bytes-parse-i64 s)))
         (let ([rv (bytes-parse-f64 s)])
           (if (field st is-real)
               (set-field! st real-sum (f+ (field st real-sum) rv))
               (begin
                 (set-field! st real-sum (f+ (i64->f64 (field st int-sum)) rv))
                 (set-field! st is-real #t)))))]
    [(SqlBlob b)
     (set-field! st has-val #t)
     (if (and (not (field st is-real)) (bytes-is-int-strict? b))
         (set-field! st int-sum (+ (field st int-sum) (bytes-parse-i64 b)))
         (let ([rv (bytes-parse-f64 b)])
           (if (field st is-real)
               (set-field! st real-sum (f+ (field st real-sum) rv))
               (begin
                 (set-field! st real-sum (f+ (i64->f64 (field st int-sum)) rv))
                 (set-field! st is-real #t)))))])
  #:final (st) -> SqlVal
  (if (not (field st has-val))
      (SqlNull)
      (if (field st is-real)
          (SqlReal (field st real-sum))
          (SqlInt (field st int-sum)))))

;; 4. total(x): always returns SqlReal (0.0 if 0 non-NULL rows)
(define-sql-agg agg-total
  #:deterministic
  #:sqlite-name "total"
  #:state ([sum : f64 0.0])
  #:step (st [x : (Ref SqlVal)])
  (unless (sql-val-is-null x)
    (set-field! st sum (f+ (field st sum) (sql-val-to-f64 x))))
  #:final (st) -> SqlVal
  (SqlReal (field st sum)))

;; 5. avg(x): skips NULLs; SqlNull if 0 non-NULL rows, else SqlReal (sum / cnt)
(define-sql-agg agg-avg
  #:deterministic
  #:sqlite-name "avg"
  #:state ([sum : f64 0.0]
           [cnt : i64 0])
  #:step (st [x : (Ref SqlVal)])
  (unless (sql-val-is-null x)
    (set-field! st sum (f+ (field st sum) (sql-val-to-f64 x)))
    (set-field! st cnt (+ (field st cnt) 1)))
  #:final (st) -> SqlVal
  (if (= (field st cnt) 0)
      (SqlNull)
      (SqlReal (f/ (field st sum) (i64->f64 (field st cnt))))))

;; 6. min(x): skips NULLs; uses SQLite total sort order `sql-val-cmp`
(define-sql-agg agg-min
  #:deterministic
  #:sqlite-name "min"
  #:state ([has-val : bool #f]
           [best : SqlVal (SqlNull)])
  #:step (st [x : (Ref SqlVal)])
  (unless (sql-val-is-null x)
    (if (not (field st has-val))
        (begin
          (set-field! st best (sql-val-clone x))
          (set-field! st has-val #t))
        (let ([is-smaller (let-view ([b (field st best)])
                            (< (sql-val-cmp x b) 0))])
          (when is-smaller
            (set-field! st best (sql-val-clone x))))))
  #:final (st) -> SqlVal
  (if (field st has-val)
      (let-view ([b (field st best)])
        (sql-val-clone b))
      (SqlNull)))

;; 7. max(x): skips NULLs; uses SQLite total sort order `sql-val-cmp`
(define-sql-agg agg-max
  #:deterministic
  #:sqlite-name "max"
  #:state ([has-val : bool #f]
           [best : SqlVal (SqlNull)])
  #:step (st [x : (Ref SqlVal)])
  (unless (sql-val-is-null x)
    (if (not (field st has-val))
        (begin
          (set-field! st best (sql-val-clone x))
          (set-field! st has-val #t))
        (let ([is-larger (let-view ([b (field st best)])
                           (> (sql-val-cmp x b) 0))])
          (when is-larger
            (set-field! st best (sql-val-clone x))))))
  #:final (st) -> SqlVal
  (if (field st has-val)
      (let-view ([b (field st best)])
        (sql-val-clone b))
      (SqlNull)))

;; 8a. group_concat(x, sep): skips NULLs; joins text reprs with sep (NULL sep -> "")
(define-sql-agg agg-group-concat
  #:deterministic
  #:sqlite-name "group_concat"
  #:state ([cnt : i64 0]
           [buf : Bytes (bytes-empty)])
  #:step (st [x : (Ref SqlVal)] [sep : (Ref SqlVal)])
  (unless (sql-val-is-null x)
    (when (> (field st cnt) 0)
      (let ([s (sql-val-to-text sep)])
        (let-view #:mut ([b (field st buf)])
          (bytes-append! b s))))
    (let ([t (sql-val-to-text x)])
      (let-view #:mut ([b (field st buf)])
        (bytes-append! b t)))
    (set-field! st cnt (+ (field st cnt) 1)))
  #:final (st) -> SqlVal
  (if (= (field st cnt) 0)
      (SqlNull)
      (let-view ([b (field st buf)])
        (SqlText (bytes-clone b)))))

;; Convenience 1-arg step using default "," separator on `agg-group-concat-state`
(define-fn (agg-group-concat-default-step [st : (Mut agg-group-concat-state)]
                                          [x : (Ref SqlVal)]) -> Unit
  (let ([comma (SqlText (bytes-lit ","))])
    (agg-group-concat-step st x comma)))

;; 8b. group_concat(x): 1-argument aggregate with default "," separator
(define-sql-agg agg-group-concat1
  #:deterministic
  #:sqlite-name "group_concat"
  #:state ([cnt : i64 0]
           [buf : Bytes (bytes-empty)])
  #:step (st [x : (Ref SqlVal)])
  (unless (sql-val-is-null x)
    (when (> (field st cnt) 0)
      (let ([comma (bytes-lit ",")])
        (let-view #:mut ([b (field st buf)])
          (bytes-append! b comma))))
    (let ([t (sql-val-to-text x)])
      (let-view #:mut ([b (field st buf)])
        (bytes-append! b t)))
    (set-field! st cnt (+ (field st cnt) 1)))
  #:final (st) -> SqlVal
  (if (= (field st cnt) 0)
      (SqlNull)
      (let-view ([b (field st buf)])
        (SqlText (bytes-clone b)))))

;; ============================================================================
;; 4. Compiled Function IDs & Native Dispatchers (for VM & Planner)
;; ============================================================================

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

;; 0-argument compiled dispatcher
(define-fn (call-sql-fn-0 [fn-id : u32]) -> SqlVal
  #:effects (Clock Random)
  (cond
    [(= fn-id 20) (sql-random)]
    [(= fn-id 21) (sql-unixepoch)]
    [else         (SqlNull)]))

;; 1-argument compiled dispatcher
(define-fn (call-sql-fn-1 [fn-id : u32] [a : (Ref SqlVal)]) -> SqlVal
  #:effects (Clock Random)
  (cond
    [(= fn-id 1)  (sql-abs a)]
    [(= fn-id 2)  (sql-length a)]
    [(= fn-id 3)  (sql-lower a)]
    [(= fn-id 4)  (sql-upper a)]
    [(= fn-id 6)  (sql-trim-space a)]
    [(= fn-id 9)  (sql-typeof a)]
    [(= fn-id 13) (sql-round1 a)]
    [(= fn-id 14) (sql-sign a)]
    [(= fn-id 15) (sql-hex a)]
    [(= fn-id 16) (sql-unicode a)]
    [(= fn-id 17) (sql-char1 a)]
    [(= fn-id 20) (sql-random)]
    [(= fn-id 21) (sql-unixepoch)]
    [(= fn-id 22) (sql-ltrim-space a)]
    [(= fn-id 23) (sql-rtrim-space a)]
    [else         (SqlNull)]))

;; 2-argument compiled dispatcher
(define-fn (call-sql-fn-2 [fn-id : u32] [a : (Ref SqlVal)] [b : (Ref SqlVal)]) -> SqlVal
  #:effects (Clock Random)
  (cond
    [(= fn-id 5)  (sql-substr2 a b)]
    [(= fn-id 6)  (sql-trim a b)]
    [(= fn-id 8)  (sql-instr a b)]
    [(= fn-id 10) (sql-ifnull a b)]
    [(= fn-id 11) (sql-nullif a b)]
    [(= fn-id 13) (sql-round a b)]
    [(= fn-id 18) (sql-min2 a b)]
    [(= fn-id 19) (sql-like a b)]
    [(= fn-id 22) (sql-ltrim a b)]
    [(= fn-id 23) (sql-rtrim a b)]
    [(= fn-id 24) (sql-max2 a b)]
    [else         (SqlNull)]))

;; 3-argument compiled dispatcher
(define-fn (call-sql-fn-3 [fn-id : u32]
                          [a : (Ref SqlVal)]
                          [b : (Ref SqlVal)]
                          [c : (Ref SqlVal)]) -> SqlVal
  #:effects (Clock Random)
  (cond
    [(= fn-id 5)  (sql-substr a b c)]
    [(= fn-id 7)  (sql-replace a b c)]
    [(= fn-id 10) (sql-coalesce3 a b c)]
    [(= fn-id 12) (sql-iif a b c)]
    [else         (SqlNull)]))
