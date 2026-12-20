#lang bedrock

;; Order-Preserving Binary Key Codec for Composite `SqlVal` Index Keys.
;;
;; 100% safe `#lang bedrock` module (zero unsafe blocks).
;;
;; Encodes arbitrary `SqlVal` tuples into lexicographically comparable byte strings
;; (`bytes-cmp`) matching exact SQLite sort order (`sql-val-cmp`):
;;
;;   NULL (0x05) < NUMERIC [INT & REAL unified!] (0x10) < TEXT (0x20) < BLOB (0x30)
;;
;; Encoding guarantees:
;;   1. Exact SQLite cross-type numeric equivalence:
;;        encode(SqlInt 5)  == encode(SqlReal 5.0)
;;        encode(SqlInt 0)  == encode(SqlReal 0.0) == encode(SqlReal -0.0)
;;        encode(SqlInt -10) < encode(SqlReal -5.5) < encode(SqlInt 0)
;;          < encode(SqlInt 5) == encode(SqlReal 5.0) < encode(SqlReal 5.5) < encode(SqlInt 6)
;;   2. Full 64-bit integer injectivity & ordering even outside exact f64 range (|x| > 2^53):
;;        - Exact f64 / exact i64:  [0x10] [8-byte ordered IEEE f64] [0x80]
;;        - Inexact huge i64 < d:   [0x10] [8-byte ordered IEEE f64] [0x7F] [8-byte ordered i64]
;;        - Inexact huge i64 > d:   [0x10] [8-byte ordered IEEE f64] [0x81] [8-byte ordered i64]
;;   3. Prefix-free escaped zero-termination for TEXT and BLOB (FoundationDB/CockroachDB style):
;;        Every `0x00` byte -> `0x00 0xFF`, terminated by `0x00 0x00`.
;;        Preserves exact byte order including embedded NULs (`"" < "\0" < "\0a" < "a" < "a\0" < "aa" < "ab"`)
;;        and prevents collisions across adjacent columns in composite keys.
;;   4. Collation support on TEXT:
;;        - `COLL_BINARY` (0): raw byte order
;;        - `COLL_NOCASE` (1): ASCII lowercase folding (`A..Z` -> `a..z`)
;;        - `COLL_RTRIM`  (2): strip trailing ASCII space (`0x20`) bytes
;;   5. Per-column `DESC` inversion:
;;        Because single-column encodings are 100% prefix-free, bitwise inversion (`b XOR 0xFF`)
;;        of every byte of a column's encoding reverses sort order cleanly in composite keys.

(require "../common/bytes.rkt"
         "../common/sql-text.rkt"
         "value.rkt")

(provide COLL_BINARY
         COLL_NOCASE
         COLL_RTRIM
         KEY_TAG_NULL
         KEY_TAG_NUM
         KEY_TAG_TEXT
         KEY_TAG_BLOB
         key-encode-val!
         key-append-number! key-append-bytes! key-append-slice! key-invert-tail!
         key-write-value! key-write-rowid!
         key-encode-1
         key-encode-2
         key-encode-3
         key-encode-rowid-suffix!
         key-decode-rowid-suffix
         key-encode-index-entry
         key-encode-prefix-lo
         key-encode-prefix-hi
         key-encode-prefix-lo-with
         key-encode-prefix-hi-with
         KeySpan key-escaped-span key-first-col-len)

;; ============================================================================
;; Constants
;; ============================================================================

(define-fn (COLL_BINARY)  -> u8 0)
(define-fn (COLL_NOCASE)  -> u8 1)
(define-fn (COLL_RTRIM)   -> u8 2)

(define-fn (KEY_TAG_NULL) -> u8 #x05)
(define-fn (KEY_TAG_NUM)  -> u8 #x10)
(define-fn (KEY_TAG_TEXT) -> u8 #x20)
(define-fn (KEY_TAG_BLOB) -> u8 #x30)

;; ============================================================================
;; Primitive Order-Preserving Encoders (`store-be!`, `load-be`, SIMD)
;; ============================================================================

(define-fn (push-be-u64! [out : (Mut Bytes)] [u : u64]) -> Unit
  #:inline always
  (bytes-push-be-u64! out u))

(define-fn (ordered-i64-u64 [x : i64]) -> u64
  #:inline always
  (bitxor (zext u64 x) #x8000000000000000))

;; IEEE 754 order-preserving 64-bit unsigned transform:
;;   - Normalize `-0.0` to `+0.0` so `-0.0`, `+0.0`, and `0` encode identically.
;;   - Negative numbers (sign bit set): flip ALL 64 bits.
;;   - Non-negative numbers (sign bit clear): flip ONLY the sign bit.
(define-fn (ordered-f64-u64 [raw : f64]) -> u64
  #:inline always
  (let* ([d    (if (f= raw 0.0) 0.0 raw)]
         [bits (f64->bits d)])
    (if (!= (bitand bits #x8000000000000000) 0)
        (bitxor bits #xFFFFFFFFFFFFFFFF)
        (bitxor bits #x8000000000000000))))

;; The discriminator preserves the order of integers that round to the
;; same double. The range check in sql-cmp-i64-f64 covers INT64_MAX.
(define-fn (key-number-marker [integer? : bool] [i : i64] [d : f64]) -> u8 #:inline always
  (if integer?
      (let ([cmp (sql-cmp-i64-f64 i d)])
        (cond [(< cmp 0) #x7f] [(> cmp 0) #x81] [else #x80]))
      #x80))

(define-fn (key-append-number! [out : (Mut Bytes)] [integer? : bool] [i : i64] [f : f64]) -> Unit
  (let* ([d (if integer? (i64->f64 i) f)] [marker (key-number-marker integer? i d)])
    (bytes-push! out #x10)
    (push-be-u64! out (ordered-f64-u64 d))
    (bytes-push! out marker)
    (when (!= marker #x80)
      (push-be-u64! out (ordered-i64-u64 i)))))

;; Find the exact encoded length before changing a caller's buffer. Most
;; inputs have no embedded zeroes and need only the vectorized search.
(define-fn (key-text-size [s : (Ref (Slice u8 n))] [n : u64]) -> u64
  #:requires (<= n #x7ffffffffffffffe)
  #:ensures (>= result (+ n 3))
  (let ([first (slice-find-byte s n 0 0)])
    (loop ([i : u64 first] [extra : u64 0]) #:invariant (and (<= i n) (<= extra i))
      (if (< i n)
          (recur (+! i 1) (if (= (slice-ref s i) 0) (+! extra 1) extra))
          (+! (+! n 3) extra)))))

(define-fn (key-write-text! [s : (Ref (Slice u8 n))] [n : u64] [text? : bool] [nocase? : bool]
                            [out : (Mut (Slice u8 need))] [need : u64]) -> Unit
  #:requires (and (<= n #x7ffffffffffffffe) (>= need (+ n 3)))
  (slice-set! out 0 (if text? #x20 #x30))
  (if (and (not nocase?) (= need (+ n 3)))
      (slice-copy! out 1 s 0 n)
      (loop ([i : u64 0] [j : u64 1]) #:invariant (and (<= i n) (<= j need))
        (when (and (< i n) (>= (- need j) 3))
          (let ([c (slice-ref s i)])
            (slice-set! out j (if nocase? (ascii-lower-byte c) c))
            (if (= c 0)
                (begin
                  (slice-set! out (+ j 1) #xff)
                  (recur (+! i 1) (+! j 2)))
                (recur (+! i 1) (+! j 1)))))))
  (store-be! u16 out (- need 2) 0))

;; Accept a disjoint, borrowed payload directly. A write can append the
;; column as soon as it is evaluated, before another column is available.
(define-fn (key-append-slice! [out : (Mut Bytes)] [s : (Ref (Slice u8 n))] [n : u64]
                              [text? : bool] [coll : u8]) -> Unit
  (let ([k (if (and text? (= coll 2)) (slice-rtrim-space-len s n 0 n) n)])
    (when (and (<= k n) (<= k #x7ffffffffffffffe))
      (let-view ([part (sub-slice s 0 k)])
        (let ([need (key-text-size part k)] [start (bytes-len out)])
          (bytes-append-zeros! out need)
          (bytes-with-mut-slice #:types (Unit) out
            (lambda ([dst : (Mut (Slice u8 end))] [end : u64])
              (when (and (<= start end) (<= need (- end start)))
                (let-view #:mut ([span (sub-slice dst start need)])
                  (key-write-text! part k text? (and text? (= coll 1)) span need))))))))))

(define-fn (key-append-bytes! [out : (Mut Bytes)] [src : (Ref Bytes)] [off : u64] [len : u64]
                              [text? : bool] [coll : u8]) -> Unit
  (bytes-with-slice #:types (Unit) src
    (lambda ([s : (Ref (Slice u8 n))] [n : u64])
      (let* ([so (min off n)] [size (min len (- n so))])
        (let-view ([part (sub-slice s so size)])
          (key-append-slice! out part size text? coll))))))

;; SIMD bitwise inversion of `s[start..end)` for DESC column encodings.
(define-fn (slice-invert-range! [s : (Mut (Slice u8 n))] [n : u64] [start : u64] [end : u64]) -> Unit
  #:requires (and (<= start end) (<= end n))
  (let ([vff (simd-splat (Simd u8 16) #xFF)])
    (loop ([i : u64 start]) #:invariant (and (>= i start) (<= i end))
      (if (and (>= (- end i) 16) (<= i (- n 16)))
          (begin
            (simd-store! s i (simd-xor (simd-load (Simd u8 16) s i) vff))
            (recur (+! i 16)))
          (loop ([j : u64 i]) #:invariant (and (>= j start) (<= j end))
            (when (< j end)
              (slice-set! s j (bitxor (slice-ref s j) #xFF))
              (recur (+! j 1))))))))

;; ============================================================================
;; Public Key Encoding APIs
;; ============================================================================

;; The stack-backed scalar adapter and the owned Bytes encoder use the
;; same markers, escaping and collation. Report the full size on a short
;; buffer and leave it untouched. A zero return means length overflow.
(define-fn (key-write-value! [t : i32] [i : i64] [f : f64]
                             [s : (Ref (Slice u8 n))] [n : u64] [coll : u8] [desc : bool]
                             [out : (Mut (Slice u8 cap))] [cap : u64]) -> u64
  (let ([need : u64
         (cond
           [(or (= t 1) (and (= t 2) (f= f f)))
            (let* ([d (if (= t 1) (i64->f64 i) f)]
                   [marker (key-number-marker (= t 1) i d)]
                   [k : u64 (if (= marker #x80) 10 18)])
              (when (and (>= cap k) (>= cap 10))
                (slice-set! out 0 #x10)
                (store-be! u64 out 1 (ordered-f64-u64 d))
                (slice-set! out 9 marker)
                (when (and (!= marker #x80) (>= cap 18))
                  (store-be! u64 out 10 (ordered-i64-u64 i))))
              k)]
           [(or (= t 3) (= t 4))
            (let ([k (if (and (= t 3) (= coll 2)) (slice-rtrim-space-len s n 0 n) n)])
              (when (> k #x7ffffffffffffffe) (return 0))
              (let-view ([part (sub-slice s 0 k)])
                (let ([size (key-text-size part k)])
                  (when (>= cap size)
                    (let-view #:mut ([span (sub-slice out 0 size)])
                      (key-write-text! part k (= t 3) (and (= t 3) (= coll 1)) span size)))
                  size)))]
           [else
            (when (> cap 0) (slice-set! out 0 #x05))
            1])])
    (when (and desc (<= need cap)) (slice-invert-range! out cap 0 need))
    need))

(define-fn (key-write-rowid! [out : (Mut (Slice u8 cap))] [cap : u64] [rowid : i64]) -> Unit
  (when (>= cap 8) (store-be! u64 out 0 (ordered-i64-u64 rowid))))

(define-fn (key-invert-tail! [out : (Mut Bytes)] [start : u64]) -> Unit
  (bytes-with-mut-slice #:types (Unit) out
    (lambda ([s : (Mut (Slice u8 end))] [end : u64])
      (when (< start end)
        (slice-invert-range! s end start end)))))

(define-fn (key-encode-val! [out : (Mut Bytes)] [v : (Ref SqlVal)]
                            [coll : u8] [desc : bool]) -> Unit
  (let ([start (bytes-len out)])
    (match v
      [(SqlNull) (bytes-push! out #x05)]
      [(SqlInt x) (key-append-number! out #t (deref x) 0.0)]
      [(SqlReal r)
       (if (f!= (deref r) (deref r))
           (bytes-push! out #x05)
           (key-append-number! out #f 0 (deref r)))]
      [(SqlText s) (key-append-bytes! out s 0 (bytes-len s) #t coll)]
      [(SqlBlob b) (key-append-bytes! out b 0 (bytes-len b) #f 0)])
    (when desc (key-invert-tail! out start))))

;; Convenience 1-, 2-, and 3-column ASC BINARY encoders.
(define-fn (key-encode-1 [v : (Ref SqlVal)]) -> Bytes
  (let ([out (bytes-with-cap 16)])
    (key-encode-val! out v 0 #f)
    out))

(define-fn (key-encode-2 [v1 : (Ref SqlVal)] [v2 : (Ref SqlVal)]) -> Bytes
  (let ([out (bytes-with-cap 32)])
    (key-encode-val! out v1 0 #f)
    (key-encode-val! out v2 0 #f)
    out))

(define-fn (key-encode-3 [v1 : (Ref SqlVal)] [v2 : (Ref SqlVal)] [v3 : (Ref SqlVal)]) -> Bytes
  (let ([out (bytes-with-cap 48)])
    (key-encode-val! out v1 0 #f)
    (key-encode-val! out v2 0 #f)
    (key-encode-val! out v3 0 #f)
    out))

;; Append unique 8-byte order-preserving signed `i64` rowid suffix for non-unique indexes.
(define-fn (key-encode-rowid-suffix! [out : (Mut Bytes)] [rowid : i64]) -> Unit
  #:inline always
  (push-be-u64! out (ordered-i64-u64 rowid)))

;; Decode the trailing 8-byte order-preserving rowid suffix from a non-unique index key
;; via a single `load-be u64` (`ldr` + `rev` / `bswap`).
(define-fn (key-decode-rowid-suffix-inner [key : (Ref Bytes)]) -> i64
  #:inline always
  (bytes-with-slice key
    (lambda ([s : (Ref (Slice u8 n))] [n : u64])
      (if (< n 8)
          0
          (let ([ord (load-be u64 s (- n 8))])
            (sext i64 (bitxor ord #x8000000000000000)))))))

(define-fn (key-decode-rowid-suffix [key : (Ref Bytes)]) -> i64
  #:inline always
  (key-decode-rowid-suffix-inner key))

;; Encode a composite index entry of `n` columns.
;; If `unique` is #f, appends the 8-byte ordered `rowid` suffix for uniqueness & ordering.
(define-fn (key-encode-index-entry [cols : (Ref (Slice SqlVal n))] [n : u64]
                                   [rowid : i64] [unique : bool]) -> Bytes
  (let ([out (bytes-with-cap (+ (* n 16) 8))])
    (for-index ([i n])
      (let-view ([v (slice-at cols i)])
        (key-encode-val! out v 0 #f)))
    (unless unique
      (key-encode-rowid-suffix! out rowid))
    out))

;; Helper: check if `v` is an inexact huge `SqlInt` (18-byte numeric encoding).
(define-fn (val-is-inexact-int? [v : (Ref SqlVal)]) -> bool
  (match v
    [(SqlInt x-ref)
     (let* ([x (deref x-ref)]
            [d (i64->f64 x)])
       (if (f>= d 9223372036854775808.0)
           #t
           (!= x (f64->i64 d))))]
    [_ #f]))

;; Increment a non-empty big-endian byte string in-place by 1 (with carry propagation).
;; Returns #t on normal increment, #f if all bytes were 0xFF (overflow).
(define-fn (bytes-inc-be! [b : (Mut Bytes)]) -> bool
  (bytes-with-mut-slice b
    (lambda ([s : (Mut (Slice u8 n))] [n : u64])
      (loop ([i : u64 n]) #:invariant (<= i n)
        (if (> i 0)
            (let* ([idx (- i 1)]
                   [c   (slice-ref s idx)])
              (if (likely (< c #xFF))
                  (begin
                    (slice-set! s idx (+ c 1))
                    #t)
                  (begin
                    (slice-set! s idx 0)
                    (recur idx))))
            #f)))))

;; Lower bound for secondary-index prefix range scans `[prefix_lo, prefix_hi]`
;; matching all composite keys whose leading column equals `v` under `(coll, desc)`.
(define-fn (key-encode-prefix-lo-with [v : (Ref SqlVal)] [coll : u8] [desc : bool]) -> Bytes
  (let ([out (bytes-with-cap 16)])
    (key-encode-val! out v coll desc)
    out))

;; Inclusive upper bound for secondary-index prefix range scans `[prefix_lo, prefix_hi]`
;; matching ALL composite keys whose leading column equals `v` under `(coll, desc)`,
;; while excluding every key whose leading column is strictly greater than `v`.
(define-fn (key-encode-prefix-hi-with [v : (Ref SqlVal)] [coll : u8] [desc : bool]) -> Bytes
  (let ([out (key-encode-prefix-lo-with v coll desc)])
    (if (unlikely (val-is-inexact-int? v))
        ;; Inexact 18-byte huge i64: append 9x 0xFF (> any 8-byte rowid or column tag <= 0xFA),
        ;; while staying strictly < next adjacent i64's 18-byte encoding!
        (begin
          (loop ([k : u64 0]) #:invariant (<= k 9)
            (when (< k 9)
              (bytes-push! out #xFF)
              (recur (+! k 1))))
          out)
        ;; NULL, exact numeric, TEXT, BLOB: big-endian +1 on the prefix-free encoding
        ;; is strictly > `out || ANY_SUFFIX` and strictly < `encode(w)` for all `w > v`.
        (begin
          (unless (bytes-inc-be! out)
            (bytes-push! out #xFF))
          out))))

(define-fn (key-encode-prefix-lo [v : (Ref SqlVal)]) -> Bytes
  (key-encode-prefix-lo-with v 0 #f))

(define-fn (key-encode-prefix-hi [v : (Ref SqlVal)]) -> Bytes
  (key-encode-prefix-hi-with v 0 #f))

;; ============================================================================
;; Leading-Column Length Introspection (for 16-Quantile Index Sampling & Skip-Scan)
;; ============================================================================

;; The end offset includes both terminator bytes. Zero marks a malformed
;; or truncated field. A zero byte inside the payload must be escaped
;; with 0xff, including when the whole field is inverted for DESC.
(define-struct KeySpan #:layout c [next : u64] [escaped : bool])

(define-fn (key-escaped-span [s : (Ref (Slice u8 n))] [n : u64]
                             [payload : u64] [desc : bool]) -> KeySpan
  #:requires (<= payload n)
  (let ([z : u8 (if desc #xff 0)])
    (loop ([pos : u64 payload] [escaped : bool #f]) #:invariant (<= pos n)
      (let ([p (slice-find-byte s n pos z)])
        (if (< (- n p) 2)
            (KeySpan 0 #f)
            (let ([b (slice-ref s (+ p 1))])
              (cond
                [(= b z) (KeySpan (+! p 2) escaped)]
                [(= b (bitxor z #xff)) (recur (+! p 2) #t)]
                [else (KeySpan 0 #f)])))))))

;; Returns the exact byte length of the leading encoded column (column 0) in `key`,
;; or `(bytes-len key)` if truncated/malformed/unrecognized.
;; Uses SIMD `slice-find-byte` to scan straight to the `0x00 0x00` (or `0xFF 0xFF` for DESC)
;; terminator without byte-by-byte bounds checks!
(define-fn (key-first-col-len [key : (Ref Bytes)] [desc : bool]) -> u64
  (bytes-with-slice key
    (lambda ([s : (Ref (Slice u8 n))] [n : u64])
      (if (= n 0)
          0
          (let* ([raw-tag (slice-ref s 0)]
                 [tag     (if desc (bitxor raw-tag #xFF) raw-tag)])
            (cond
              [(= tag #x05)
               ;; NULL: 1-byte tag
               1]
              [(= tag #x10)
               ;; NUM: 10 bytes (exact: sub == 0x80) or 18 bytes (inexact huge i64: sub == 0x7F/0x81)
               (if (< n 10)
                   n
                   (let* ([raw-sub (slice-ref s 9)]
                          [sub     (if desc (bitxor raw-sub #xFF) raw-sub)])
                     (if (= sub #x80)
                         10
                         (if (>= n 18) 18 n))))]
              [(or (= tag #x20) (= tag #x30))
               (let ([end (field (key-escaped-span s n 1 desc) next)])
                 (if (= end 0) n end))]
              [else n]))))))
