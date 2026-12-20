#lang bedrock

;; Core SQLite Dynamic Value Model (`SqlVal`), SQLite Type Codes, Sort Order,
;; Affinities, Truthiness, and SQL Arithmetic/Comparison Semantics.

(require "../common/bytes.rkt" "../common/decimal.rkt")

(provide SqlVal SqlNull SqlInt SqlReal SqlText SqlBlob
         SQLITE_INTEGER SQLITE_FLOAT SQLITE_TEXT SQLITE_BLOB SQLITE_NULL
         AFF_BLOB AFF_TEXT AFF_NUMERIC AFF_INTEGER AFF_REAL
         sql-val-clone
         sql-val-type-code
         sql-val-is-null
         sql-val-truthy?
         sql-val-to-i64
         sql-val-to-f64
         sql-val-to-text
         sql-val-apply-affinity
         sql-val-cmp
         sql-cmp-i64-f64 sql-cmp-numbers sql-sort-class sql-cmp-fields
         sql-val-cmp-nocase
         sql-val-cmp-rtrim
         sql-val-eq
         sql-val-sql-eq
         sql-val-sql-ne
         sql-val-sql-lt
         sql-val-sql-le
         sql-val-sql-gt
         sql-val-sql-ge
         sql-val-add
         sql-val-sub
         sql-val-mul
         sql-val-div
         sql-val-rem
         sql-val-neg
         sql-val-concat)

(define-union SqlVal
  (SqlNull)
  (SqlInt  [v : i64])
  (SqlReal [v : f64])
  (SqlText [s : Bytes])
  (SqlBlob [b : Bytes]))

;; Standard SQLite column type constants
(define-fn (SQLITE_INTEGER) -> i32 1)
(define-fn (SQLITE_FLOAT)   -> i32 2)
(define-fn (SQLITE_TEXT)    -> i32 3)
(define-fn (SQLITE_BLOB)    -> i32 4)
(define-fn (SQLITE_NULL)    -> i32 5)

;; SQLite column affinity tags
(define-fn (AFF_BLOB)    -> u8 0)
(define-fn (AFF_TEXT)    -> u8 1)
(define-fn (AFF_NUMERIC) -> u8 2)
(define-fn (AFF_INTEGER) -> u8 3)
(define-fn (AFF_REAL)    -> u8 4)

(define-fn (sql-val-clone [v : (Ref SqlVal)]) -> SqlVal
  (match v
    [(SqlNull)   (SqlNull)]
    [(SqlInt x)  (SqlInt (deref x))]
    [(SqlReal r) (SqlReal (deref r))]
    [(SqlText s) (SqlText (bytes-clone s))]
    [(SqlBlob b) (SqlBlob (bytes-clone b))]))

(define-fn (sql-val-type-code [v : (Ref SqlVal)]) -> i32
  (match v
    [(SqlNull)   5]
    [(SqlInt _)  1]
    [(SqlReal _) 2]
    [(SqlText _) 3]
    [(SqlBlob _) 4]))

(define-fn (sql-val-is-null [v : (Ref SqlVal)]) -> bool
  (match v
    [(SqlNull) #t]
    [_ #f]))

(define-fn (sql-val-to-i64 [v : (Ref SqlVal)]) -> i64
  (match v
    [(SqlNull)   0]
    [(SqlInt x)  (deref x)]
    [(SqlReal r) (decimal-f64-to-i64 (deref r))]
    [(SqlText s) (bytes-parse-i64 s)]
    [(SqlBlob b) (bytes-parse-i64 b)]))

(define-fn (sql-val-to-f64 [v : (Ref SqlVal)]) -> f64
  (match v
    [(SqlNull)   0.0]
    [(SqlInt x)  (i64->f64 (deref x))]
    [(SqlReal r) (deref r)]
    [(SqlText s) (bytes-parse-f64 s)]
    [(SqlBlob b) (bytes-parse-f64 b)]))

(define-fn (sql-val-to-text [v : (Ref SqlVal)]) -> Bytes
  (match v
    [(SqlNull)   (bytes-empty)]
    [(SqlInt x)  (bytes-from-i64-text (deref x))]
    [(SqlReal r) (bytes-from-f64-text (deref r))]
    [(SqlText s) (bytes-clone s)]
    [(SqlBlob b) (bytes-clone b)]))

(define-fn (sql-val-truthy? [v : (Ref SqlVal)]) -> bool
  (match v
    [(SqlNull)   #f]
    [(SqlInt x)  (!= (deref x) 0)]
    [(SqlReal r) (f!= (deref r) 0.0)]
    [(SqlText s) (f!= (bytes-parse-f64 s) 0.0)]
    [(SqlBlob b) (f!= (bytes-parse-f64 b) 0.0)]))

(define-fn (sql-val-apply-affinity [v : (Ref SqlVal)] [aff : u8]) -> SqlVal
  (match v
    [(SqlNull) (SqlNull)]
    [_
     (cond
       [(= aff 0) (sql-val-clone v)] ; BLOB: no conversion
       [(= aff 1) (SqlText (sql-val-to-text v))] ; TEXT
       [(= aff 3) ; INTEGER
        (match v
          [(SqlInt x) (SqlInt (deref x))]
          [(SqlReal r)
           ;; Integer affinity only changes a real when the conversion
           ;; is lossless. SQLite keeps both binary64 endpoints as reals.
           (let ([rv (deref r)])
             (if (and (f> rv -9223372036854775808.0) (f< rv 9223372036854775808.0))
                 (let ([iv (f64->i64 rv)])
                   (if (f= (i64->f64 iv) rv) (SqlInt iv) (SqlReal rv)))
                 (SqlReal rv)))]
          [(SqlText s) (SqlInt (bytes-parse-i64 s))]
          [_ (sql-val-clone v)])]
       [(= aff 4) ; REAL
        (match v
          [(SqlReal r) (SqlReal (deref r))]
          [(SqlInt x)  (SqlReal (i64->f64 (deref x)))]
          [(SqlText s) (SqlReal (bytes-parse-f64 s))]
          [_ (sql-val-clone v)])]
       [else (sql-val-clone v)])]))

;; Numeric comparison helper (handles i64 vs f64 cleanly)
(define-fn (cmp-i64 [a : i64] [b : i64]) -> i32
  (cond [(< a b) -1]
        [(> a b)  1]
        [else     0]))

(define-fn (cmp-f64 [a : f64] [b : f64]) -> i32
  (cond [(f< a b) -1]
        [(f> a b)  1]
        [else      0]))

;; Compare the integer part exactly even when the integer rounds to the
;; same binary64 as its neighbor. Check the range before the narrowing cast.
(define-fn (sql-cmp-i64-f64 [i : i64] [r : f64]) -> i32 #:inline always
  (cond
    [(f!= r r) 1] ; SQLite treats NaN as NULL
    [(f< r -9223372036854775808.0) 1]
    [(f>= r 9223372036854775808.0) -1]
    [else
     (let ([whole (f64->i64 r)])
       (if (= i whole) (cmp-f64 (i64->f64 i) r) (cmp-i64 i whole)))]))

(define-fn (sql-cmp-numbers [ta : i32] [ia : i64] [fa : f64]
                            [tb : i32] [ib : i64] [fb : f64]) -> i32 #:inline always
  (cond
    [(= ta 1) (if (= tb 1) (cmp-i64 ia ib) (sql-cmp-i64-f64 ia fb))]
    [(= tb 1) (- 0 (sql-cmp-i64-f64 ib fa))]
    [else (cmp-f64 fa fb)]))

(define-fn (sql-sort-class [t : i32]) -> i32 #:inline always
  (cond [(or (= t 1) (= t 2)) 1] [(= t 3) 2] [(= t 4) 3] [else 0]))

;; Compare borrowed fields without constructing temporary SqlVal owners.
(define-fn (sql-cmp-fields [ta : i32] [ia : i64] [fa : f64]
                           [ba : (Ref (Slice u8 la))] [la : u64]
                           [tb : i32] [ib : i64] [fb : f64]
                           [bb : (Ref (Slice u8 lb))] [lb : u64]
                           [coll : u8]) -> i32
  #:inline always
  (let ([ca (sql-sort-class ta)] [cb (sql-sort-class tb)])
    (cond
      [(< ca cb) -1] [(> ca cb) 1] [(= ca 0) 0]
      [(= ca 1) (sql-cmp-numbers ta ia fa tb ib fb)]
      [else (slice-cmp-collated ba la 0 la bb lb 0 lb (if (= ta 3) coll 0))])))

;; Exact SQLite sort order:
;;   0: NULL < 1: NUMERIC (INT/REAL) < 2: TEXT < 3: BLOB
(define-fn (sql-val-sort-class [v : (Ref SqlVal)]) -> i32
  (sql-sort-class (sql-val-type-code v)))

(define-fn (sql-val-cmp-with [a : (Ref SqlVal)] [b : (Ref SqlVal)] [coll : u8]) -> i32
  (let ([ca (sql-val-sort-class a)]
        [cb (sql-val-sort-class b)])
    (cond
      [(< ca cb) -1]
      [(> ca cb)  1]
      [(= ca 0)   0] ; both NULL
      [(= ca 1)      ; numeric: Int/Real cross-comparison
       (match a
         [(SqlInt xa)
          (match b
            [(SqlInt xb)  (cmp-i64 (deref xa) (deref xb))]
            [(SqlReal rb) (sql-cmp-i64-f64 (deref xa) (deref rb))]
            [_ 0])]
         [(SqlReal ra)
          (match b
            [(SqlInt xb)  (- 0 (sql-cmp-i64-f64 (deref xb) (deref ra)))]
            [(SqlReal rb) (cmp-f64 (deref ra) (deref rb))]
            [_ 0])]
         [_ 0])]
      [(= ca 2) ; TEXT
       (match a
         [(SqlText sa)
          (match b
            [(SqlText sb)
             (cond [(= coll 1) (bytes-cmp-nocase sa sb)]
                   [(= coll 2) (bytes-cmp-rtrim sa sb)]
                   [else       (bytes-cmp sa sb)])]
            [_ 0])]
         [_ 0])]
      [else ; BLOB
       (match a
         [(SqlBlob ba)
          (match b
            [(SqlBlob bb) (bytes-cmp ba bb)]
            [_ 0])]
         [_ 0])])))

(define-fn (sql-val-cmp [a : (Ref SqlVal)] [b : (Ref SqlVal)]) -> i32
  (sql-val-cmp-with a b 0))

(define-fn (sql-val-cmp-nocase [a : (Ref SqlVal)] [b : (Ref SqlVal)]) -> i32
  (sql-val-cmp-with a b 1))

(define-fn (sql-val-cmp-rtrim [a : (Ref SqlVal)] [b : (Ref SqlVal)]) -> i32
  (sql-val-cmp-with a b 2))

(define-fn (sql-val-eq [a : (Ref SqlVal)] [b : (Ref SqlVal)]) -> bool
  (= (sql-val-cmp a b) 0))

;; 3-valued SQL comparison helpers (return SqlNull if either operand is NULL)
(define-fn (sql-val-sql-eq [a : (Ref SqlVal)] [b : (Ref SqlVal)]) -> SqlVal
  (if (or (sql-val-is-null a) (sql-val-is-null b))
      (SqlNull)
      (SqlInt (if (= (sql-val-cmp a b) 0) 1 0))))

(define-fn (sql-val-sql-ne [a : (Ref SqlVal)] [b : (Ref SqlVal)]) -> SqlVal
  (if (or (sql-val-is-null a) (sql-val-is-null b))
      (SqlNull)
      (SqlInt (if (!= (sql-val-cmp a b) 0) 1 0))))

(define-fn (sql-val-sql-lt [a : (Ref SqlVal)] [b : (Ref SqlVal)]) -> SqlVal
  (if (or (sql-val-is-null a) (sql-val-is-null b))
      (SqlNull)
      (SqlInt (if (< (sql-val-cmp a b) 0) 1 0))))

(define-fn (sql-val-sql-le [a : (Ref SqlVal)] [b : (Ref SqlVal)]) -> SqlVal
  (if (or (sql-val-is-null a) (sql-val-is-null b))
      (SqlNull)
      (SqlInt (if (<= (sql-val-cmp a b) 0) 1 0))))

(define-fn (sql-val-sql-gt [a : (Ref SqlVal)] [b : (Ref SqlVal)]) -> SqlVal
  (if (or (sql-val-is-null a) (sql-val-is-null b))
      (SqlNull)
      (SqlInt (if (> (sql-val-cmp a b) 0) 1 0))))

(define-fn (sql-val-sql-ge [a : (Ref SqlVal)] [b : (Ref SqlVal)]) -> SqlVal
  (if (or (sql-val-is-null a) (sql-val-is-null b))
      (SqlNull)
      (SqlInt (if (>= (sql-val-cmp a b) 0) 1 0))))

;; SQLite arithmetic (NULL propagates; Int+Int -> Int; Real mixes -> Real; div-by-0 -> NULL!)
(define-fn (sql-val-is-real [v : (Ref SqlVal)]) -> bool
  (match v [(SqlReal _) #t] [_ #f]))

(define-fn (sql-val-add [a : (Ref SqlVal)] [b : (Ref SqlVal)]) -> SqlVal
  (cond
    [(or (sql-val-is-null a) (sql-val-is-null b)) (SqlNull)]
    [(or (sql-val-is-real a) (sql-val-is-real b))
     (SqlReal (f+ (sql-val-to-f64 a) (sql-val-to-f64 b)))]
    [else
     (SqlInt (+ (sql-val-to-i64 a) (sql-val-to-i64 b)))]))

(define-fn (sql-val-sub [a : (Ref SqlVal)] [b : (Ref SqlVal)]) -> SqlVal
  (cond
    [(or (sql-val-is-null a) (sql-val-is-null b)) (SqlNull)]
    [(or (sql-val-is-real a) (sql-val-is-real b))
     (SqlReal (f- (sql-val-to-f64 a) (sql-val-to-f64 b)))]
    [else
     (SqlInt (- (sql-val-to-i64 a) (sql-val-to-i64 b)))]))

(define-fn (sql-val-mul [a : (Ref SqlVal)] [b : (Ref SqlVal)]) -> SqlVal
  (cond
    [(or (sql-val-is-null a) (sql-val-is-null b)) (SqlNull)]
    [(or (sql-val-is-real a) (sql-val-is-real b))
     (SqlReal (f* (sql-val-to-f64 a) (sql-val-to-f64 b)))]
    [else
     (SqlInt (* (sql-val-to-i64 a) (sql-val-to-i64 b)))]))

(define-fn (sql-val-div [a : (Ref SqlVal)] [b : (Ref SqlVal)]) -> SqlVal
  (cond
    [(or (sql-val-is-null a) (sql-val-is-null b)) (SqlNull)]
    [(or (sql-val-is-real a) (sql-val-is-real b))
     (let ([bv (sql-val-to-f64 b)])
       (if (f= bv 0.0) (SqlNull) (SqlReal (f/ (sql-val-to-f64 a) bv))))]
    [else
     (let ([av (sql-val-to-i64 a)]
           [bv (sql-val-to-i64 b)])
       (cond
         [(= bv 0) (SqlNull)]
         [(and (= av -9223372036854775808) (= bv -1)) (SqlReal 9223372036854775808.0)]
         [else (SqlInt (/ av bv))]))]))

(define-fn (sql-val-rem [a : (Ref SqlVal)] [b : (Ref SqlVal)]) -> SqlVal
  (cond
    [(or (sql-val-is-null a) (sql-val-is-null b)) (SqlNull)]
    [else
     (let ([av (sql-val-to-i64 a)]
           [bv (sql-val-to-i64 b)])
       (cond
         [(= bv 0) (SqlNull)]
         [(and (= av -9223372036854775808) (= bv -1)) (SqlInt 0)]
         [else (SqlInt (rem av bv))]))]))

(define-fn (sql-val-neg [a : (Ref SqlVal)]) -> SqlVal
  (match a
    [(SqlNull)   (SqlNull)]
    [(SqlInt x)  (SqlInt (- 0 (deref x)))]
    [(SqlReal r) (SqlReal (fneg (deref r)))]
    [_           (SqlReal (fneg (sql-val-to-f64 a)))]))

(define-fn (sql-val-concat [a : (Ref SqlVal)] [b : (Ref SqlVal)]) -> SqlVal
  (if (or (sql-val-is-null a) (sql-val-is-null b))
      (SqlNull)
      (let ([ta (sql-val-to-text a)]
            [tb (sql-val-to-text b)])
        (SqlText (bytes-concat ta tb)))))
