#lang bedrock

;; First-class rich SQL types: BOOLEAN, UUID (v4 & monotonic v7), JSON/JSONB,
;; ENUM comparison helpers, and binary ARRAY wire codec, JSON parser,
;; formatter, operators, and built-in scalar functions.
;;
;; Migrated from `sqlite/engine/rich-types.brk` (+ `os_uuidv7_next` from
;; `sqlite/c_api.c` and `sql-val-cmp-fast` from `sqlite/engine/record.brk`)
;; into safe `#lang bedrock`.

(require bedrock/std/vec
         bedrock/std/bytes-sugar
         "../common/bytes.rkt"
         "../common/decimal.rkt"
         "../common/sql-cell.rkt"
         "../common/sql-text.rkt"
         "sql-eval.rkt"
         "../grammar/sql-lexer-safe.rkt"
         (only-in "../grammar/sql-parser-ast.rkt" AFF_TEXT)
         "sql-scope.rkt"
         (only-in "../format/value.rkt" sql-cmp-fields)
         "../runtime/volcano-expr.rkt"
         "../common/ext-syntax.rkt"
         "../json/ext-values.rkt"
         "../json/ext-json.rkt"
         "../runtime/os-runtime.rkt"
         "../storage/storage-io.rkt")

(provide RichEnumLookup
         RichEnumFindByName
         RichEnumGetInfo
         SUBTYPE_NONE SUBTYPE_BOOL SUBTYPE_UUID SUBTYPE_JSON
         SUBTYPE_JSONB SUBTYPE_ENUM SUBTYPE_ARRAY
         RICH_NONE RICH_BOOL RICH_UUID RICH_JSON RICH_JSONB RICH_ENUM RICH_ARRAY
         ELEM_ANY ELEM_INT ELEM_REAL ELEM_TEXT ELEM_BLOB
         rich-uuidv7-next!
         rich-uuid-parse!
         rich-uuid-format!
         rich-uuid-v4!
         rich-uuid-v7!
         rich-val-extract-uuid!
         rich-parse-bool!
         rich-type-name-is-rich?
         rich-val-is-array?
         rich-array-read-count
         rich-array-pack!
         rich-array-decode-one!
         rich-array-skip-one!
         rich-array-get-1based!
         rich-array-compare
         rich-val-cmp-fast
         rich-array-hash-canonical
         rich-val-format-text!
         rich-array-format-bytes!
         rich-json-parse-array-raw!
         rich-array-concat!
         rich-array-contains!
         rich-array-overlap!
         rich-array-elem-kind-from-base
         rich-array-parse-json-text!
         rich-coerce-col-val!
         rich-cast-pure!
         rich-cast!
         rich-eval-builtin!)

;; Algebraic effects for querying ENUM catalog metadata from the active CatalogSnap.
;; RichEnumLookup: returns ordinal >= 0 if exact label found, or -1 if unknown / no catalog.
(define-effect (RichEnumLookup [tid : u32] [lbl : (Ref (Slice u8 n))] [n : u64]) -> i32 #:call)
;; RichEnumFindByName: returns non-zero enum type_id if found by name, or 0 if not found.
(define-effect (RichEnumFindByName [name : (Ref (Slice u8 n))] [n : u64]) -> u32 #:call)
;; RichEnumGetInfo: idx < 0 appends enum type name into out (returns 1 if exists, 0 else);
;;                  idx >= 0 appends label[idx] into out (returns 1 if idx < n_labels, 0 else).
(define-effect (RichEnumGetInfo [tid : u32] [idx : i32] [out : (Mut Bytes)]) -> i32 #:call)

;; SQLite storage tags & rich type constants
(define-const RT_INT : i32 1)
(define-const RT_FLOAT : i32 2)
(define-const RT_TEXT : i32 3)
(define-const RT_BLOB : i32 4)
(define-const RT_NULL : i32 5)

(define-const SUBTYPE_NONE : u8 0)
(define-const SUBTYPE_BOOL : u8 66)   ;; 'B'
(define-const SUBTYPE_UUID : u8 85)   ;; 'U'
(define-const SUBTYPE_JSON : u8 74)   ;; 'J'
(define-const SUBTYPE_JSONB : u8 98)  ;; 'b'
(define-const SUBTYPE_ENUM : u8 69)   ;; 'E'
(define-const SUBTYPE_ARRAY : u8 65)  ;; 'A'

(define-const RICH_NONE : u8 0)
(define-const RICH_BOOL : u8 1)
(define-const RICH_UUID : u8 2)
(define-const RICH_JSON : u8 3)
(define-const RICH_JSONB : u8 4)
(define-const RICH_ENUM : u8 5)
(define-const RICH_ARRAY : u8 6)

(define-const ELEM_ANY : u8 0)
(define-const ELEM_INT : u8 10)
(define-const ELEM_REAL : u8 11)
(define-const ELEM_TEXT : u8 12)
(define-const ELEM_BLOB : u8 13)

(define-const COLL_BINARY : u8 0)
(define-const COLL_RTRIM : u8 2)
(define-const RT_SQLITE_CONSTRAINT_DATATYPE : i32 3091)

;; ============================================================================
;; Low-level cell constructors & error/string helpers
;; ============================================================================

(define-fn (rich-cell-int [x : i64]) -> SqlResultCell #:inline always
  (SqlResultCell RT_INT #f SUBTYPE_NONE #f (ValNum #:i x)
                 (vec-into-boxed-slice (vec-new #:types (u8)))))

(define-fn (rich-cell-bool [b : bool]) -> SqlResultCell #:inline always
  (SqlResultCell RT_INT #f SUBTYPE_BOOL #f (ValNum #:i (if b 1 0))
                 (vec-into-boxed-slice (vec-new #:types (u8)))))

(define-fn (rich-cell-real [d : f64]) -> SqlResultCell #:inline always
  (if (f-nan? d)
      (sql-null-cell)
      (SqlResultCell RT_FLOAT #f SUBTYPE_NONE #f (ValNum #:f d)
                     (vec-into-boxed-slice (vec-new #:types (u8))))))

(define-fn (rich-cell-from-bytes [tag : i32] [sub : u8] [b : (Mut Bytes)]) -> SqlResultCell
  (sql-result-buffer tag sub (replace-field! b data (vec-new #:types (u8)))))

(define-fn (rich-cell-uuid [raw16 : (Ref (Slice u8 n))] [n : u64]) -> SqlResultCell
  (let ([k (min n 16)])
    (let-view ([sub (sub-slice raw16 0 k)])
      (sql-result-copy RT_BLOB SUBTYPE_UUID sub k))))

(define-fn (rich-cell-json [s : (Ref (Slice u8 n))] [n : u64]) -> SqlResultCell
  (sql-result-copy RT_TEXT SUBTYPE_JSON s n))

(define-fn (rich-cell-jsonb [s : (Ref (Slice u8 n))] [n : u64]) -> SqlResultCell
  (sql-result-copy RT_BLOB SUBTYPE_JSONB s n))

(define-fn (rich-cell-enum [type-id : u32] [ordinal : u32]
                           [s : (Ref (Slice u8 n))] [n : u64]) -> SqlResultCell
  (let* ([packed (bitor (shl (zext u64 type-id) 32) (zext u64 ordinal))]
         [cell (sql-result-copy RT_TEXT SUBTYPE_ENUM s n)])
    (set-field! cell i (zext i64 packed))
    cell))

(define-fn (rich-cell-text-bytes [b : (Mut Bytes)]) -> SqlResultCell
  (rich-cell-from-bytes RT_TEXT SUBTYPE_NONE b))

(define-fn (rich-set-err! [err : (Mut (Slice u8 cap))] [cap : u64] [msg : (Ref Bytes)]) -> i32
  (ext-error! err cap msg))

(define-fn (rich-slice-eq-ci? [a : (Ref (Slice u8 na))] [na : u64]
                              [b : (Ref (Slice u8 nb))] [nb : u64]) -> bool #:inline always
  (and (= na nb)
       (let-view ([sa (sub-slice a 0 na)]
                  [sb (sub-slice b 0 na)])
         (= (slice-cmp-nocase sa sb na) 0))))

(define-fn (rich-slice-eq-lit? [s : (Ref (Slice u8 n))] [n : u64] [lit : (Ref Bytes)]) -> bool
  (let-view ([(lb ln) (bytes-slice lit)])
    (rich-slice-eq-ci? s n lb ln)))

(define-fn (rich-slice-eq-exact? [a : (Ref (Slice u8 na))] [na : u64]
                                 [b : (Ref (Slice u8 nb))] [nb : u64]) -> bool
  (if (!= na nb)
      #f
      (loop ([i : u64 0]) #:invariant (<= i na)
        (if (>= i na)
            #t
            (if (!= (slice-ref a i) (slice-ref b i))
                #f
                (recur (+ i 1)))))))

(define-fn (rich-slice-cmp-bytes [a : (Ref (Slice u8 na))] [na : u64]
                                 [b : (Ref (Slice u8 nb))] [nb : u64]) -> i32
  (let ([mn (min na nb)])
    (loop ([i : u64 0]) #:invariant (<= i mn)
      (if (< i mn)
          (let ([ca (slice-ref a i)] [cb (slice-ref b i)])
            (cond [(< ca cb) -1]
                  [(> ca cb) 1]
                  [else (recur (+ i 1))]))
          (cond [(< na nb) -1]
                [(> na nb) 1]
                [else 0])))))

(define-fn (rich-hex-val [c : u8]) -> i32 #:inline always
  (cond
    [(and (>= c 48) (<= c 57)) (zext i32 (- c 48))]
    [(and (>= c 97) (<= c 102)) (+ (zext i32 (- c 97)) 10)]
    [(and (>= c 65) (<= c 70)) (+ (zext i32 (- c 65)) 10)]
    [else -1]))

(define-fn (rich-hex-char [n : u8]) -> u8 #:inline always
  (if (< n 10) (+ n 48) (+ (- n 10) 97)))

(define-fn (rich-is-space? [c : u8]) -> bool #:inline always
  (or (= c 32) (and (>= c 9) (<= c 13))))

(define-fn (rich-random-u64) -> u64
  (match (sql-random-os)
    [(SqlInt x) (zext u64 x)]
    [else 0]))

;; ============================================================================
;; UUIDv7 monotonic atomic state, UUID parser, formatter, v4 & v7 generators
;; ============================================================================

;; Replaces `os_uuidv7_next` in C (`sqlite/c_api.c` & `sqlite/wasm/wasm_platform.c`).
(define-static G_UUIDV7_STATE : AtomicU64 0)

(define-fn (rich-uuidv7-next! [now-ms-in : u64] [rand-seed : u64]
                              [out-ms : (Mut u64)] [out-seq : (Mut u64)]) -> Unit
  (let ([now-ms (bitand now-ms-in #xFFFFFFFFFFFF)])
    (loop ([prev : u64 (atomic-load (static-ref G_UUIDV7_STATE) #:order acquire)])
      (let* ([prev-ms (shr prev 12)]
             [prev-seq (bitand prev #xFFF)]
             [next-ms (if (> now-ms prev-ms)
                          now-ms
                          (if (> (+ prev-seq 1) #xFFF)
                              (bitand (+ prev-ms 1) #xFFFFFFFFFFFF)
                              prev-ms))]
             [next-seq (if (> now-ms prev-ms)
                           (bitand rand-seed #x3FF)
                           (if (> (+ prev-seq 1) #xFFF) 0 (+ prev-seq 1)))]
             [desired (bitor (shl next-ms 12) (bitand next-seq #xFFF))])
        (if (atomic-cas! (static-ref G_UUIDV7_STATE) prev desired #:order acq-rel)
            (begin
              (mut-set! out-ms next-ms)
              (mut-set! out-seq next-seq))
            (recur (atomic-load (static-ref G_UUIDV7_STATE) #:order acquire)))))))

(define-fn (rich-skip-ws-fwd [s : (Ref (Slice u8 len))] [len : u64]) -> u64
  #:ensures (<= result len)
  (loop ([i : u64 0]) #:invariant (<= i len)
    (if (and (< i len) (rich-is-space? (slice-ref s i)))
        (recur (+ i 1))
        i)))

(define-fn (rich-skip-ws-rev [s : (Ref (Slice u8 len))] [len : u64] [lo : u64]) -> u64
  #:requires (<= lo len)
  #:ensures (and (>= result lo) (<= result len))
  (loop ([j : u64 len]) #:invariant (and (>= j lo) (<= j len))
    (if (and (> j lo) (rich-is-space? (slice-ref s (- j 1))))
        (recur (- j 1))
        j)))

;; Parse canonical (36-char), bare (32-char), braced ({...}), or URN (urn:uuid:...) UUID string.
(define-fn (rich-uuid-parse! [s : (Ref (Slice u8 len))] [len : u64]
                             [out16 : (Mut (Slice u8 cap))] [cap : u64]) -> bool
  (when (or (= len 0) (< cap 16)) (return #f))
  (let* ([lo0 (rich-skip-ws-fwd s len)]
         [hi0 (rich-skip-ws-rev s len lo0)]
         [rem0 (- hi0 lo0)]
         ;; Optional urn:uuid: prefix
         [lo1 (if (and (>= rem0 9)
                       (let-view ([pfx (sub-slice s lo0 9)])
                         (slice-match-ci pfx 9 ["urn:uuid:" #t] [else #f])))
                  (+ lo0 9)
                  lo0)]
         [rem1 (- hi0 lo1)]
         ;; Optional surrounding { ... }
         [has-braces (and (>= rem1 2)
                          (< lo1 len)
                          (> hi0 0)
                          (= (slice-ref s lo1) 123)
                          (= (slice-ref s (- hi0 1)) 125))]
         [lo (if has-braces (+ lo1 1) lo1)]
         [hi (if has-braces (- hi0 1) hi0)])
    (when (or (> lo hi) (> hi len)) (return #f))
    (let ([rem (- hi lo)])
      (cond
        [(= rem 32)
         (loop ([i : u64 0]) #:invariant (<= i 16)
           (if (>= i 16)
               #t
               (let ([h1 (rich-hex-val (slice-ref s (+ lo (* i 2))))]
                     [h2 (rich-hex-val (slice-ref s (+ (+ lo (* i 2)) 1)))])
                 (if (or (< h1 0) (< h2 0))
                     #f
                     (begin
                       (slice-set! out16 i (trunc u8 (bitor (shl h1 4) h2)))
                       (recur (+ i 1)))))))]
        [(= rem 36)
         (when (or (!= (slice-ref s (+ lo 8)) 45)
                   (!= (slice-ref s (+ lo 13)) 45)
                   (!= (slice-ref s (+ lo 18)) 45)
                   (!= (slice-ref s (+ lo 23)) 45))
           (return #f))
         (loop ([i : u64 0] [pos : u64 0]) #:invariant (and (<= i 16) (<= pos 36))
           (if (>= i 16)
               #t
               (let ([p (if (or (= pos 8) (= pos 13) (= pos 18) (= pos 23)) (+ pos 1) pos)])
                 (if (> (+ p 2) 36)
                     #f
                     (let ([h1 (rich-hex-val (slice-ref s (+ lo p)))]
                           [h2 (rich-hex-val (slice-ref s (+ lo (+ p 1))))])
                       (if (or (< h1 0) (< h2 0))
                           #f
                           (begin
                             (slice-set! out16 i (trunc u8 (bitor (shl h1 4) h2)))
                             (recur (+ i 1) (+ p 2)))))))))]
        [else #f]))))

;; Format 16 raw big-endian UUID bytes into canonical 36-char lowercase hyphenated string (+ NUL if cap >= 37).
(define-fn (rich-uuid-format! [raw16 : (Ref (Slice u8 rlen))] [rlen : u64]
                              [out : (Mut (Slice u8 cap))] [cap : u64]) -> Unit
  (when (or (< rlen 16) (< cap 36)) (return))
  (loop ([i : u64 0] [pos : u64 0]) #:invariant (and (<= i 16) (<= pos 36))
    (when (< i 16)
      (let ([p (if (or (= i 4) (= i 6) (= i 8) (= i 10))
                   (if (< pos 36)
                       (begin (slice-set! out pos 45) (+ pos 1))
                       pos)
                   pos)])
        (when (<= (+ p 2) 36)
          (let ([b (slice-ref raw16 i)])
            (slice-set! out p (rich-hex-char (shr b 4)))
            (slice-set! out (+ p 1) (rich-hex-char (bitand b 15)))
            (recur (+ i 1) (+ p 2)))))))
  (when (>= cap 37)
    (slice-set! out 36 0)))

;; Generate RFC 9562 / 4122 random UUIDv4.
(define-fn (rich-uuid-v4! [out16 : (Mut (Slice u8 cap))] [cap : u64]) -> Unit
  (when (< cap 16) (return))
  (let ([r0 (rich-random-u64)]
        [r1 (rich-random-u64)])
    (loop ([i : u64 0]) #:invariant (<= i 8)
      (when (< i 8)
        (let ([shift (* (- 7 i) 8)])
          (slice-set! out16 i (trunc u8 (shr r0 shift)))
          (slice-set! out16 (+ i 8) (trunc u8 (shr r1 shift)))
          (recur (+ i 1)))))
    (slice-set! out16 6 (bitor (bitand (slice-ref out16 6) #x0F) #x40))
    (slice-set! out16 8 (bitor (bitand (slice-ref out16 8) #x3F) #x80))))

;; Generate RFC 9562 monotonic time-ordered UUIDv7.
(define-fn (rich-uuid-v7! [out16 : (Mut (Slice u8 cap))] [cap : u64]) -> Unit
  (when (< cap 16) (return))
  (let ([now-ms (bitand (sqlite_obj_wall_ms) #xFFFFFFFFFFFF)])
    (var [use-ms : u64 0])
    (var [seq : u64 0])
    (rich-uuidv7-next! now-ms (rich-random-u64) use-ms seq)
    (slice-set! out16 0 (trunc u8 (shr use-ms 40)))
    (slice-set! out16 1 (trunc u8 (shr use-ms 32)))
    (slice-set! out16 2 (trunc u8 (shr use-ms 24)))
    (slice-set! out16 3 (trunc u8 (shr use-ms 16)))
    (slice-set! out16 4 (trunc u8 (shr use-ms 8)))
    (slice-set! out16 5 (trunc u8 use-ms))
    (slice-set! out16 6 (bitor #x70 (trunc u8 (bitand (shr seq 8) #x0F))))
    (slice-set! out16 7 (trunc u8 (bitand seq #xFF)))
    (let ([r1 (rich-random-u64)])
      (loop ([i : u64 0]) #:invariant (<= i 8)
        (when (< i 8)
          (slice-set! out16 (+ i 8) (trunc u8 (shr r1 (* (- 7 i) 8))))
          (recur (+ i 1)))))
    (slice-set! out16 8 (bitor (bitand (slice-ref out16 8) #x3F) #x80))))

;; Extract 16 raw UUID bytes from a UUID Val, 16-byte BLOB, or valid UUID TEXT.
(define-fn (rich-val-extract-uuid! [v : (Ref SqlResultCell)]
                                   [out16 : (Mut (Slice u8 cap))] [cap : u64]) -> bool
  (when (< cap 16) (return #f))
  (let ([tag (field v tag)])
    (cond
      [(= tag RT_BLOB)
       (let-view ([(s n) (sql-cell-bytes v)])
         (if (= n 16)
             (begin (slice-copy! out16 0 s 0 16) #t)
             #f))]
      [(= tag RT_TEXT)
       (let-view ([(s n) (sql-cell-bytes v)])
         (rich-uuid-parse! s n out16 cap))]
      [else #f])))

;; ============================================================================
;; Strict SQL boolean string parser & rich type name check
;; ============================================================================

(define-fn (rich-parse-bool! [s : (Ref (Slice u8 len))] [len : u64] [out : (Mut bool)]) -> bool
  (when (= len 0) (return #f))
  (let* ([lo (rich-skip-ws-fwd s len)]
         [hi (rich-skip-ws-rev s len lo)]
         [n (- hi lo)])
    (when (= n 0) (return #f))
    (let-view ([sub (sub-slice s lo n)])
      (slice-match-ci sub n
        ["true"  (mut-set! out #t) #t]
        ["t"     (mut-set! out #t) #t]
        ["yes"   (mut-set! out #t) #t]
        ["y"     (mut-set! out #t) #t]
        ["on"    (mut-set! out #t) #t]
        ["1"     (mut-set! out #t) #t]
        ["false" (mut-set! out #f) #t]
        ["f"     (mut-set! out #f) #t]
        ["no"    (mut-set! out #f) #t]
        ["n"     (mut-set! out #f) #t]
        ["off"   (mut-set! out #f) #t]
        ["0"     (mut-set! out #f) #t]
        [else    #f]))))

(define-fn (rich-type-name-is-rich? [s : (Ref (Slice u8 n))] [n : u64]) -> bool
  (when (= n 0) (return #f))
  (when (and (>= n 2) (= (slice-ref s (- n 2)) 91) (= (slice-ref s (- n 1)) 93))
    (return #t))
  (slice-match-ci s n
    ["BOOLEAN" #t]
    ["BOOL"    #t]
    ["UUID"    #t]
    ["JSON"    #t]
    ["JSONB"   #t]
    ["ARRAY"   #t]
    [else      #f]))

;; ============================================================================
;; Binary ARRAY Wire Codec
;; ============================================================================

(define-fn (arr-push-be32! [bb : (Mut Bytes)] [u : u32]) -> Unit #:inline always
  (bytes-push! bb (trunc u8 (shr u 24)))
  (bytes-push! bb (trunc u8 (shr u 16)))
  (bytes-push! bb (trunc u8 (shr u 8)))
  (bytes-push! bb (trunc u8 u)))

(define-fn (arr-push-be64! [bb : (Mut Bytes)] [u : u64]) -> Unit #:inline always
  (arr-push-be32! bb (trunc u32 (shr u 32)))
  (arr-push-be32! bb (trunc u32 u)))

(define-fn (arr-read-be32 [buf : (Ref (Slice u8 blen))] [blen : u64] [off : u64]) -> u32 #:inline always
  (if (and (<= off blen) (<= 4 (- blen off)))
      (bitor (shl (zext u32 (slice-ref buf off)) 24)
             (bitor (shl (zext u32 (slice-ref buf (+ off 1))) 16)
                    (bitor (shl (zext u32 (slice-ref buf (+ off 2))) 8)
                           (zext u32 (slice-ref buf (+ off 3))))))
      0))

(define-fn (arr-read-be64 [buf : (Ref (Slice u8 blen))] [blen : u64] [off : u64]) -> u64 #:inline always
  (bitor (shl (zext u64 (arr-read-be32 buf blen off)) 32)
         (zext u64 (arr-read-be32 buf blen (+ off 4)))))

(define-fn (rich-val-is-array? [v : (Ref SqlResultCell)]) -> bool #:inline always
  (and (= (field v tag) RT_BLOB)
       (= (field v subtype) SUBTYPE_ARRAY)
       (let-view ([(s n) (sql-cell-bytes v)])
         (and (>= n 6) (= (slice-ref s 0) 1)))))

(define-fn (rich-array-elem-kind [v : (Ref SqlResultCell)]) -> u8 #:inline always
  (let-view ([(s n) (sql-cell-bytes v)])
    (if (>= n 2) (slice-ref s 1) ELEM_ANY)))

(define-fn (rich-array-read-count [v : (Ref SqlResultCell)]) -> i64
  (if (not (rich-val-is-array? v))
      -1
      (let-view ([(s n) (sql-cell-bytes v)])
        (zext i64 (arr-read-be32 s n 2)))))

(define-fn (arr-pack-one! [bb : (Mut Bytes)] [v : (Ref SqlResultCell)]) -> Unit
  (let ([tag (field v tag)]
        [sub (field v subtype)])
    (bytes-push! bb (trunc u8 tag))
    (bytes-push! bb sub)
    (switch tag
      [RT_NULL (void)]
      [RT_INT
        (arr-push-be64! bb (zext u64 (field v i)))]
      [RT_FLOAT
        (arr-push-be64! bb (f64->bits (field v f)))]
      [RT_TEXT
        (when (= sub SUBTYPE_ENUM)
          (arr-push-be64! bb (zext u64 (field v i))))
        (let-view ([(s n) (sql-cell-bytes v)])
          (arr-push-be32! bb (trunc u32 n))
          (when (> n 0) (bytes-append-slice! bb s n)))]
      [RT_BLOB
        (let-view ([(s n) (sql-cell-bytes v)])
          (arr-push-be32! bb (trunc u32 n))
          (when (> n 0) (bytes-append-slice! bb s n)))]
      [else (void)])))

(define-fn (rich-array-pack-slice [elem-kind : u8]
                                  [vals : (Ref (Slice SqlResultCell n))] [n : u64]) -> SqlResultCell
  (let ([bb (bytes-with-cap (+ 6 (* n 12)))])
    (bytes-push! bb 1)
    (bytes-push! bb elem-kind)
    (arr-push-be32! bb (trunc u32 n))
    (loop ([i : u64 0]) #:invariant (<= i n)
      (when (< i n)
        (let-view ([v (slice-at vals i)])
          (arr-pack-one! bb v))
        (recur (+ i 1))))
    (rich-cell-from-bytes RT_BLOB SUBTYPE_ARRAY bb)))

(define-fn (rich-array-pack-vec [elem-kind : u8] [vals : (Ref (Vec SqlResultCell))]) -> SqlResultCell
  (let-view ([(sl n) (vec-slice vals)])
    (rich-array-pack-slice elem-kind sl n)))

(define-fn (rich-array-pack! [elem-kind : u8]
                             [vals : (Ref (Slice SqlResultCell n))] [n : u64]
                             [out : (Mut SqlResultCell)]) -> Unit
  (mut-set! out (rich-array-pack-slice elem-kind vals n)))

(define-fn (rich-array-decode-one! [buf : (Ref (Slice u8 blen))] [blen : u64]
                                   [pos-io : (Mut u64)] [out : (Mut SqlResultCell)]) -> bool
  (let ([pos (deref pos-io)])
    (when (or (> pos blen) (> 2 (- blen pos))) (return #f))
    (let ([et (zext i32 (slice-ref buf pos))]
          [es (slice-ref buf (+ pos 1))]
          [p (+ pos 2)])
      (switch et
        [RT_NULL
          (mut-set! out (sql-null-cell))
          (mut-set! pos-io p)
          #t]
        [RT_INT
          (when (> 8 (- blen p)) (return #f))
          (let ([iv (sext i64 (arr-read-be64 buf blen p))])
            (mut-set! out (SqlResultCell RT_INT #f es #f (ValNum #:i iv)
                                         (vec-into-boxed-slice (vec-new #:types (u8)))))
            (mut-set! pos-io (+ p 8))
            #t)]
        [RT_FLOAT
          (when (> 8 (- blen p)) (return #f))
          (let ([dv (bits->f64 (arr-read-be64 buf blen p))])
            (mut-set! out (rich-cell-real dv))
            (mut-set! pos-io (+ p 8))
            #t)]
        [RT_TEXT
          (var [eiv : i64 0])
          (var [p2 : u64 p])
          (when (= es SUBTYPE_ENUM)
            (when (> 8 (- blen p)) (return #f))
            (set! eiv (sext i64 (arr-read-be64 buf blen p)))
            (set! p2 (+ p 8)))
          (when (or (> p2 blen) (> 4 (- blen p2))) (return #f))
          (let ([tlen (zext u64 (arr-read-be32 buf blen p2))]
                [p3 (+ p2 4)])
            (when (or (> p3 blen) (> tlen (- blen p3))) (return #f))
            (let-view ([sub (sub-slice buf p3 tlen)])
              (let ([res (sql-result-copy RT_TEXT es sub tlen)])
                (set-field! res i eiv)
                (mut-set! out res)))
            (mut-set! pos-io (+ p3 tlen))
            #t)]
        [RT_BLOB
          (when (> 4 (- blen p)) (return #f))
          (let ([slen (zext u64 (arr-read-be32 buf blen p))]
                [p2 (+ p 4)])
            (when (or (> p2 blen) (> slen (- blen p2))) (return #f))
            (let-view ([sub (sub-slice buf p2 slen)])
              (mut-set! out (sql-result-copy RT_BLOB es sub slen)))
            (mut-set! pos-io (+ p2 slen))
            #t)]
        [else #f]))))

(define-fn (rich-array-skip-one! [buf : (Ref (Slice u8 blen))] [blen : u64]
                                 [pos-io : (Mut u64)]) -> bool
  (let ([pos (deref pos-io)])
    (when (or (> pos blen) (> 2 (- blen pos))) (return #f))
    (let ([et (zext i32 (slice-ref buf pos))]
          [es (slice-ref buf (+ pos 1))]
          [p (+ pos 2)])
      (switch et
        [RT_NULL
          (mut-set! pos-io p)
          #t]
        [(RT_INT RT_FLOAT)
          (when (> 8 (- blen p)) (return #f))
          (mut-set! pos-io (+ p 8))
          #t]
        [RT_TEXT
          (var [p2 : u64 p])
          (when (= es SUBTYPE_ENUM)
            (when (> 8 (- blen p)) (return #f))
            (set! p2 (+ p 8)))
          (when (or (> p2 blen) (> 4 (- blen p2))) (return #f))
          (let ([tlen (zext u64 (arr-read-be32 buf blen p2))]
                [p3 (+ p2 4)])
            (when (or (> p3 blen) (> tlen (- blen p3))) (return #f))
            (mut-set! pos-io (+ p3 tlen))
            #t)]
        [RT_BLOB
          (when (> 4 (- blen p)) (return #f))
          (let ([slen (zext u64 (arr-read-be32 buf blen p))]
                [p2 (+ p 4)])
            (when (or (> p2 blen) (> slen (- blen p2))) (return #f))
            (mut-set! pos-io (+ p2 slen))
            #t)]
        [else #f]))))

(define-fn (rich-array-decode-vec! [v : (Ref SqlResultCell)]
                                   [out : (Mut (Vec SqlResultCell))]) -> bool
  (when (not (rich-val-is-array? v)) (return #f))
  (let-view ([(s blen) (sql-cell-bytes v)])
    (let ([cnt (zext u64 (arr-read-be32 s blen 2))])
      (var [pos : u64 6])
      (loop ([i : u64 0]) #:invariant (<= i cnt)
        (if (>= i cnt)
            #t
            (let ([el (sql-null-cell)])
              (if (rich-array-decode-one! s blen pos el)
                  (begin
                    (vec-push! out el)
                    (recur (+ i 1)))
                  #f)))))))

(define-fn (rich-array-get-1based! [v : (Ref SqlResultCell)] [idx1 : i64]
                                   [out : (Mut SqlResultCell)]) -> bool
  (when (not (rich-val-is-array? v)) (return #f))
  (let-view ([(s blen) (sql-cell-bytes v)])
    (let ([cnt (zext u64 (arr-read-be32 s blen 2))])
      (when (or (< idx1 1) (> (zext u64 idx1) cnt))
        (mut-set! out (sql-null-cell))
        (return #t))
      (let ([target (- (zext u64 idx1) 1)])
        (var [pos : u64 6])
        (let ([ok (loop ([i : u64 0]) #:invariant (<= i target)
                    (if (>= i target)
                        #t
                        (if (rich-array-skip-one! s blen pos)
                            (recur (+ i 1))
                            #f)))])
          (if (not ok)
              #f
              (rich-array-decode-one! s blen pos out)))))))

;; ============================================================================
;; Rich Value Comparison & Canonical Hash
;; ============================================================================

(define-fn (rich-array-compare [a : (Ref SqlResultCell)] [b : (Ref SqlResultCell)]
                               [coll : u8]) -> i32
  #:effects (SqlCollateSlices)
  (let ([av (vec-new #:types (SqlResultCell))]
        [bv (vec-new #:types (SqlResultCell))])
    (if (or (not (rich-array-decode-vec! a av))
            (not (rich-array-decode-vec! b bv)))
        (let-view ([(sa la) (sql-cell-bytes a)]
                   [(sb lb) (sql-cell-bytes b)])
          (rich-slice-cmp-bytes sa la sb lb))
        (let-view ([(avs an) (vec-slice av)]
                   [(bvs bn) (vec-slice bv)])
          (let ([mn (min an bn)])
            (loop ([i : u64 0]) #:invariant (<= i mn)
              (if (< i mn)
                  (let ([c (let-view ([va (slice-at avs i)]
                                      [vb (slice-at bvs i)])
                             (rich-val-cmp-fast va vb coll))])
                    (if (!= c 0)
                        c
                        (recur (+ i 1))))
                  (cond [(< an bn) -1]
                        [(> an bn) 1]
                        [else 0]))))))))

(define-fn (rich-val-cmp-fast [a : (Ref SqlResultCell)] [b : (Ref SqlResultCell)]
                              [coll : u8]) -> i32
  #:effects (SqlCollateSlices)
  (let ([sa (field a subtype)]
        [sb (field b subtype)]
        [ta (field a tag)]
        [tb (field b tag)])
    (when (or (!= sa SUBTYPE_NONE) (!= sb SUBTYPE_NONE))
      ;; ENUM vs ENUM of same type_id -> compare declaration ordinals
      (when (and (= ta RT_TEXT) (= tb RT_TEXT) (= sa SUBTYPE_ENUM) (= sb SUBTYPE_ENUM))
        (let ([ta-id (trunc u32 (shr (zext u64 (field a i)) 32))]
              [tb-id (trunc u32 (shr (zext u64 (field b i)) 32))])
          (when (and (!= ta-id 0) (= ta-id tb-id))
            (let ([oa (trunc u32 (bitand (zext u64 (field a i)) #xFFFFFFFF))]
                  [ob (trunc u32 (bitand (zext u64 (field b i)) #xFFFFFFFF))])
              (return (cond [(< oa ob) -1] [(> oa ob) 1] [else 0]))))))
      ;; ARRAY vs ARRAY
      (when (and (= ta RT_BLOB) (= tb RT_BLOB) (= sa SUBTYPE_ARRAY) (= sb SUBTYPE_ARRAY))
        (return (rich-array-compare a b coll)))
      ;; UUID vs TEXT
      (when (and (= ta RT_BLOB) (= sa SUBTYPE_UUID) (= tb RT_TEXT))
        (let-view ([(ba la) (sql-cell-bytes a)]
                   [(bb lb) (sql-cell-bytes b)])
          (when (= la 16)
            (let ([tmp16 : (Array u8 16) (array-repeat 0 16)])
              (when (let-view #:mut ([t (array-slice tmp16)])
                      (rich-uuid-parse! bb lb t 16))
                (let-view ([t (array-slice tmp16)])
                  (return (rich-slice-cmp-bytes ba 16 t 16))))))))
      ;; TEXT vs UUID
      (when (and (= tb RT_BLOB) (= sb SUBTYPE_UUID) (= ta RT_TEXT))
        (let-view ([(ba la) (sql-cell-bytes a)]
                   [(bb lb) (sql-cell-bytes b)])
          (when (= lb 16)
            (let ([tmp16 : (Array u8 16) (array-repeat 0 16)])
              (when (let-view #:mut ([t (array-slice tmp16)])
                      (rich-uuid-parse! ba la t 16))
                (let-view ([t (array-slice tmp16)])
                  (return (rich-slice-cmp-bytes t 16 bb 16))))))))
      ;; BOOL vs TEXT
      (when (and (= ta RT_INT) (= sa SUBTYPE_BOOL) (= tb RT_TEXT))
        (var [bval : bool #f])
        (when (let-view ([(bb lb) (sql-cell-bytes b)])
                (rich-parse-bool! bb lb bval))
          (let ([bi : i64 (if bval 1 0)])
            (return (cond [(< (field a i) bi) -1] [(> (field a i) bi) 1] [else 0])))))
      ;; TEXT vs BOOL
      (when (and (= tb RT_INT) (= sb SUBTYPE_BOOL) (= ta RT_TEXT))
        (var [bval : bool #f])
        (when (let-view ([(ba la) (sql-cell-bytes a)])
                (rich-parse-bool! ba la bval))
          (let ([ai : i64 (if bval 1 0)])
            (return (cond [(< ai (field b i)) -1] [(> ai (field b i)) 1] [else 0])))))
      ;; JSONB vs TEXT
      (when (and (= ta RT_BLOB) (= sa SUBTYPE_JSONB) (= tb RT_TEXT))
        (let-view ([(ba la) (sql-cell-bytes a)]
                   [(bb lb) (sql-cell-bytes b)])
          (when (> la 0)
            (let ([jb (sql-null-cell)])
              (when (= (ext-json-to-jsonb! bb lb jb) 0)
                (let-view ([(jb-s jb-n) (sql-cell-bytes jb)])
                  (return (rich-slice-cmp-bytes ba la jb-s jb-n))))))))
      ;; TEXT vs JSONB
      (when (and (= tb RT_BLOB) (= sb SUBTYPE_JSONB) (= ta RT_TEXT))
        (let-view ([(ba la) (sql-cell-bytes a)]
                   [(bb lb) (sql-cell-bytes b)])
          (when (> lb 0)
            (let ([ja (sql-null-cell)])
              (when (= (ext-json-to-jsonb! ba la ja) 0)
                (let-view ([(ja-s ja-n) (sql-cell-bytes ja)])
                  (return (rich-slice-cmp-bytes ja-s ja-n bb lb)))))))))
    (let-view ([(ba la) (sql-cell-bytes a)]
               [(bb lb) (sql-cell-bytes b)])
      (if (and (> coll COLL_RTRIM) (= ta RT_TEXT) (= tb RT_TEXT))
          (perform SqlCollateSlices ba la bb lb coll)
          (sql-cmp-fields ta (field a i) (field a f) ba la
                          tb (field b i) (field b f) bb lb coll)))))

(define-fn (rich-val-cmp-E [a : (Ref SqlResultCell)] [b : (Ref SqlResultCell)]) -> i32
  #:effects (SqlCollateSlices RichEnumLookup)
  (let ([ta (field a tag)]
        [tb (field b tag)]
        [sa (field a subtype)]
        [sb (field b subtype)])
    (when (and (= ta RT_TEXT) (= tb RT_TEXT))
      (when (and (= sa SUBTYPE_ENUM) (!= sb SUBTYPE_ENUM))
        (let* ([tid (trunc u32 (shr (zext u64 (field a i)) 32))]
               [ob (let-view ([(bb lb) (sql-cell-bytes b)])
                     (perform RichEnumLookup tid bb lb))])
          (when (>= ob 0)
            (let ([oa (trunc u32 (bitand (zext u64 (field a i)) #xFFFFFFFF))]
                  [obu (trunc u32 ob)])
              (return (cond [(< oa obu) -1] [(> oa obu) 1] [else 0]))))))
      (when (and (= sb SUBTYPE_ENUM) (!= sa SUBTYPE_ENUM))
        (let* ([tid (trunc u32 (shr (zext u64 (field b i)) 32))]
               [oa (let-view ([(ba la) (sql-cell-bytes a)])
                     (perform RichEnumLookup tid ba la))])
          (when (>= oa 0)
            (let ([oau (trunc u32 oa)]
                  [ob (trunc u32 (bitand (zext u64 (field b i)) #xFFFFFFFF))])
              (return (cond [(< oau ob) -1] [(> oau ob) 1] [else 0])))))))
    (rich-val-cmp-fast a b COLL_BINARY)))

(define-fn (rich-val-hash-canonical [v : (Ref SqlResultCell)] [coll : u8]) -> u64
  (if (and (= (field v tag) RT_BLOB) (= (field v subtype) SUBTYPE_ARRAY))
      (rich-array-hash-canonical v coll)
      (let-view ([(s n) (sql-cell-bytes v)])
        (bv-hash-value (field v tag) (field v i) (field v f) s n coll))))

(define-fn (rich-array-hash-canonical [v : (Ref SqlResultCell)] [coll : u8]) -> u64
  (let ([av (vec-new #:types (SqlResultCell))])
    (if (not (rich-array-decode-vec! v av))
        #x4A4A4A4A
        (let-view ([(avs an) (vec-slice av)])
          (loop ([i : u64 0] [h : u64 (bv-hash-mix-step (bitxor an #x6A09E667F3BCC908))])
            #:invariant (<= i an)
            (if (>= i an)
                h
                (let ([eh (let-view ([el (slice-at avs i)])
                            (rich-val-hash-canonical el coll))])
                  (recur (+ i 1) (bv-hash-mix-step (bitxor h eh))))))))))

;; ============================================================================
;; Rich Value & Array JSON Formatting
;; ============================================================================

(define-fn (arr-push-json-str! [bb : (Mut Bytes)] [s : (Ref (Slice u8 len))] [len : u64]) -> Unit
  (bytes-push! bb 34)
  (loop ([i : u64 0]) #:invariant (<= i len)
    (when (< i len)
      (let ([ch (slice-ref s i)])
        (switch ch
          [34 (put-lit! bb "\\\"")]
          [92 (put-lit! bb "\\\\")]
          [8  (put-lit! bb "\\b")]
          [12 (put-lit! bb "\\f")]
          [10 (put-lit! bb "\\n")]
          [13 (put-lit! bb "\\r")]
          [9  (put-lit! bb "\\t")]
          [else
            (if (< ch 32)
                (begin
                  (put-lit! bb "\\u00")
                  (bytes-push! bb (rich-hex-char (shr ch 4)))
                  (bytes-push! bb (rich-hex-char (bitand ch 15))))
                (bytes-push! bb ch))]))
      (recur (+ i 1))))
  (bytes-push! bb 34))

(define-fn (rich-array-format-bytes! [v : (Ref SqlResultCell)] [bb : (Mut Bytes)]
                                     [depth : i32]) -> bool
  (when (or (> depth 64) (not (rich-val-is-array? v))) (return #f))
  (let ([vals (vec-new #:types (SqlResultCell))])
    (when (not (rich-array-decode-vec! v vals)) (return #f))
    (let-view ([(vs n) (vec-slice vals)])
      (bytes-push! bb 91)
      (loop ([i : u64 0]) #:invariant (<= i n)
        (when (< i n)
          (when (> i 0) (bytes-push! bb 44))
          (let-view ([el (slice-at vs i)])
            (switch (field el tag)
              [RT_NULL
                (put-lit! bb "null")]
              [RT_INT
                (if (= (field el subtype) SUBTYPE_BOOL)
                    (if (!= (field el i) 0)
                        (put-lit! bb "true")
                        (put-lit! bb "false"))
                    (let* ([tmp : (Array u8 32) (array-repeat 0 32)]
                           [ln (let-view #:mut ([dst (array-slice tmp)])
                                 (decimal-format-int! (field el i) dst 32))]
                           [k (min ln 32)])
                      (when (> k 0)
                        (let-view ([all (array-slice tmp)]
                                   [sub (sub-slice all 0 k)])
                          (bytes-append-slice! bb sub k)))))]
              [RT_FLOAT
                (let ([bits (f64->bits (field el f))])
                  (if (= (bitand bits #x7ff0000000000000) #x7ff0000000000000)
                      (put-lit! bb "null")
                      (let* ([tmp : (Array u8 64) (array-repeat 0 64)]
                             [ln (let-view #:mut ([dst (array-slice tmp)])
                                   (decimal-format-real! (field el f) dst 64 #t))]
                             [k (min ln 64)])
                        (when (> k 0)
                          (let-view ([all (array-slice tmp)]
                                     [sub (sub-slice all 0 k)])
                            (bytes-append-slice! bb sub k))))))]
              [RT_TEXT
                (let-view ([(sp slen) (sql-cell-bytes el)])
                  (if (and (= (field el subtype) SUBTYPE_JSON) (!= (ext-json-valid? sp slen) 0))
                      (bytes-append-slice! bb sp slen)
                      (arr-push-json-str! bb sp slen)))]
              [RT_BLOB
                (let ([esub (field el subtype)])
                  (let-view ([(sp slen) (sql-cell-bytes el)])
                    (cond
                      [(and (= esub SUBTYPE_UUID) (= slen 16))
                       (let ([ubuf : (Array u8 37) (array-repeat 0 37)])
                         (let-view #:mut ([dst (array-slice ubuf)])
                           (rich-uuid-format! sp 16 dst 37))
                         (bytes-push! bb 34)
                         (let-view ([all (array-slice ubuf)]
                                    [sub (sub-slice all 0 36)])
                           (bytes-append-slice! bb sub 36))
                         (bytes-push! bb 34))]
                      [(and (= esub SUBTYPE_JSONB) (> slen 0))
                       (let ([jout (sql-null-cell)])
                         (if (= (ext-jsonb-to-text! sp slen jout) 0)
                             (let-view ([(js jn) (sql-cell-bytes jout)])
                               (bytes-append-slice! bb js jn))
                             (put-lit! bb "null")))]
                      [(= esub SUBTYPE_ARRAY)
                       (when (not (rich-array-format-bytes! el bb (+ depth 1)))
                         (put-lit! bb "null"))]
                      [else
                       (bytes-push! bb 34)
                       (loop ([k : u64 0]) #:invariant (<= k slen)
                         (when (< k slen)
                           (let ([b (slice-ref sp k)])
                             (bytes-push! bb (rich-hex-char (shr b 4)))
                             (bytes-push! bb (rich-hex-char (bitand b 15))))
                           (recur (+ k 1))))
                       (bytes-push! bb 34)])))]
              [else
                (put-lit! bb "null")]))
          (recur (+ i 1))))
      (bytes-push! bb 93)
      #t)))

(define-fn (rich-val-format-text! [v : (Ref SqlResultCell)] [out : (Mut SqlResultCell)]) -> bool
  (let ([sub (field v subtype)]
        [tag (field v tag)])
    (when (= sub SUBTYPE_NONE) (return #f))
    (when (and (= sub SUBTYPE_BOOL) (= tag RT_INT))
      (let ([b (if (!= (field v i) 0) (bytes-lit "true") (bytes-lit "false"))])
        (mut-set! out (rich-cell-text-bytes b))
        (return #t)))
    (when (and (= sub SUBTYPE_UUID) (= tag RT_BLOB))
      (let-view ([(s n) (sql-cell-bytes v)])
        (when (= n 16)
          (let ([buf : (Array u8 37) (array-repeat 0 37)])
            (let-view #:mut ([dst (array-slice buf)])
              (rich-uuid-format! s 16 dst 37))
            (let-view ([all (array-slice buf)]
                       [s36 (sub-slice all 0 36)])
              (mut-set! out (sql-result-copy RT_TEXT SUBTYPE_NONE s36 36)))
            (return #t)))))
    (when (and (= sub SUBTYPE_JSONB) (= tag RT_BLOB))
      (let-view ([(s n) (sql-cell-bytes v)])
        (when (> n 0)
          (let ([jout (sql-null-cell)])
            (when (= (ext-jsonb-to-text! s n jout) 0)
              (set-field! jout subtype SUBTYPE_JSON)
              (mut-set! out jout)
              (return #t))))))
    (when (and (= sub SUBTYPE_ARRAY) (= tag RT_BLOB))
      (let ([bb (bytes-with-cap 32)])
        (when (rich-array-format-bytes! v bb 0)
          (mut-set! out (rich-cell-text-bytes bb))
          (return #t))))
    #f))

(define-fn (rich-val-to-text [v : (Ref SqlResultCell)]) -> SqlResultCell
  (when (!= (field v subtype) SUBTYPE_NONE)
    (let ([rv (sql-null-cell)])
      (when (rich-val-format-text! v rv)
        (return rv))))
  (sql-cast AFF_TEXT v))

;; ============================================================================
;; JSON Array Literal Parser
;; ============================================================================

(define-fn (arr-json-skip-ws [s : (Ref (Slice u8 len))] [len : u64] [pos0 : u64]) -> u64
  #:ensures (<= result len)
  (loop ([pos : u64 (min pos0 len)]) #:invariant (<= pos len)
    (if (and (< pos len)
             (let ([c (slice-ref s pos)])
               (or (= c 32) (= c 9) (= c 10) (= c 13))))
        (recur (+ pos 1))
        pos)))

(define-fn (arr-push-utf8! [bb : (Mut Bytes)] [cp : u32]) -> Unit
  (cond
    [(< cp #x80)
     (bytes-push! bb (trunc u8 cp))]
    [(< cp #x800)
     (bytes-push! bb (trunc u8 (bitor #xC0 (shr cp 6))))
     (bytes-push! bb (trunc u8 (bitor #x80 (bitand cp #x3F))))]
    [(< cp #x10000)
     (bytes-push! bb (trunc u8 (bitor #xE0 (shr cp 12))))
     (bytes-push! bb (trunc u8 (bitor #x80 (bitand (shr cp 6) #x3F))))
     (bytes-push! bb (trunc u8 (bitor #x80 (bitand cp #x3F))))]
    [else
     (bytes-push! bb (trunc u8 (bitor #xF0 (shr cp 18))))
     (bytes-push! bb (trunc u8 (bitor #x80 (bitand (shr cp 12) #x3F))))
     (bytes-push! bb (trunc u8 (bitor #x80 (bitand (shr cp 6) #x3F))))
     (bytes-push! bb (trunc u8 (bitor #x80 (bitand cp #x3F))))]))

(define-fn (arr-parse-hex4 [s : (Ref (Slice u8 len))] [len : u64] [off : u64]) -> i32
  (when (or (> off len) (> 4 (- len off))) (return -1))
  (let ([h0 (rich-hex-val (slice-ref s off))]
        [h1 (rich-hex-val (slice-ref s (+ off 1)))]
        [h2 (rich-hex-val (slice-ref s (+ off 2)))]
        [h3 (rich-hex-val (slice-ref s (+ off 3)))])
    (if (or (< h0 0) (< h1 0) (< h2 0) (< h3 0))
        -1
        (bitor (shl h0 12) (bitor (shl h1 8) (bitor (shl h2 4) h3))))))

(define-fn (arr-json-parse-string! [s : (Ref (Slice u8 len))] [len : u64]
                                   [pos-io : (Mut u64)] [out : (Mut SqlResultCell)]) -> bool
  (let ([p0 (deref pos-io)])
    (when (or (>= p0 len) (!= (slice-ref s p0) 34)) (return #f))
    (let ([bb (bytes-with-cap 32)])
      (loop ([pos : u64 (+ p0 1)]) #:invariant (<= pos len)
        (if (>= pos len)
            #f
            (let ([ch (slice-ref s pos)]
                  [p1 (+ pos 1)])
              (cond
                [(= ch 34)
                 (mut-set! out (rich-cell-text-bytes bb))
                 (mut-set! pos-io p1)
                 #t]
                [(= ch 92)
                 (when (>= p1 len) (return #f))
                 (let ([ec (slice-ref s p1)]
                       [p2 (+ p1 1)])
                   (switch ec
                     [34  (bytes-push! bb 34) (recur p2)]
                     [92  (bytes-push! bb 92) (recur p2)]
                     [47  (bytes-push! bb 47) (recur p2)]
                     [98  (bytes-push! bb 8)  (recur p2)]
                     [102 (bytes-push! bb 12) (recur p2)]
                     [110 (bytes-push! bb 10) (recur p2)]
                     [114 (bytes-push! bb 13) (recur p2)]
                     [116 (bytes-push! bb 9)  (recur p2)]
                     [117
                       (when (or (> p2 len) (> 4 (- len p2))) (return #f))
                       (let ([hi (arr-parse-hex4 s len p2)])
                         (when (< hi 0) (return #f))
                         (let ([p3 (+! p2 4)]
                               [cp (zext u32 hi)])
                           (if (and (>= cp #xD800) (<= cp #xDBFF)
                                    (<= p3 len)
                                    (<= 6 (- len p3))
                                    (= (slice-ref s p3) 92)
                                    (= (slice-ref s (+ p3 1)) 117))
                               (let ([lo (arr-parse-hex4 s len (+ p3 2))])
                                 (if (and (>= lo #xDC00) (<= lo #xDFFF))
                                     (begin
                                       (arr-push-utf8! bb (+ #x10000 (bitor (shl (- cp #xD800) 10)
                                                                            (- (zext u32 lo) #xDC00))))
                                       (recur (+ p3 6)))
                                     (begin
                                       (arr-push-utf8! bb cp)
                                       (recur p3))))
                               (begin
                                 (arr-push-utf8! bb cp)
                                 (recur p3)))))]
                     [else #f]))]
                [else
                 (bytes-push! bb ch)
                 (recur p1)])))))))

(define-fn (arr-json-skip-balanced! [s : (Ref (Slice u8 len))] [len : u64]
                                    [pos-io : (Mut u64)]) -> bool
  (let ([p0 (deref pos-io)])
    (when (>= p0 len) (return #f))
    (loop ([pos : u64 p0] [depth : i32 0] [in-str : bool #f]) #:invariant (<= pos len)
      (if (>= pos len)
          #f
          (let ([ch (slice-ref s pos)]
                [p1 (+ pos 1)])
            (if in-str
                (if (= ch 92)
                    (recur (if (< p1 len) (+ p1 1) p1) depth #t)
                    (recur p1 depth (!= ch 34)))
                (let* ([now-str (= ch 34)]
                       [d1 (if (or (= ch 123) (= ch 91)) (+ depth 1) depth)]
                       [d2 (if (or (= ch 125) (= ch 93)) (- d1 1) d1)])
                  (if (and (or (= ch 125) (= ch 93)) (= d2 0))
                      (begin
                        (mut-set! pos-io p1)
                        #t)
                      (recur p1 d2 now-str)))))))))

(define-fn (arr-match-lit? [s : (Ref (Slice u8 len))] [len : u64] [pos : u64]
                           [lit : (Ref Bytes)]) -> bool
  (let-view ([(lb ln) (bytes-slice lit)])
    (and (<= pos len)
         (<= ln (- len pos))
         (let-view ([sub (sub-slice s pos ln)])
           (rich-slice-eq-exact? sub ln lb ln)))))

(define-fn (arr-scan-digits [s : (Ref (Slice u8 len))] [len : u64] [start : u64]) -> u64
  #:requires (<= start len)
  #:ensures (and (>= result start) (<= result len))
  (loop ([i : u64 start]) #:invariant (and (>= i start) (<= i len))
    (if (and (< i len) (ext-digit? (slice-ref s i))) (recur (+ i 1)) i)))

(define-fn (arr-json-parse-elem! [s : (Ref (Slice u8 len))] [len : u64]
                                 [pos-io : (Mut u64)] [depth : i32]
                                 [out : (Mut SqlResultCell)]) -> bool
  (when (> depth 64) (return #f))
  (let ([pos (arr-json-skip-ws s len (deref pos-io))])
    (when (>= pos len) (return #f))
    (let ([ch (slice-ref s pos)])
      (cond
        [(= ch 34)
         (mut-set! pos-io pos)
         (arr-json-parse-string! s len pos-io out)]
        [(and (= ch 110) (<= 4 (- len pos))
              (let-view ([sub (sub-slice s pos 4)]) (slice-match sub 4 ["null" #t] [else #f])))
         (mut-set! out (sql-null-cell))
         (mut-set! pos-io (+ pos 4))
         #t]
        [(and (= ch 116) (<= 4 (- len pos))
              (let-view ([sub (sub-slice s pos 4)]) (slice-match sub 4 ["true" #t] [else #f])))
         (mut-set! out (rich-cell-bool #t))
         (mut-set! pos-io (+ pos 4))
         #t]
        [(and (= ch 102) (<= 5 (- len pos))
              (let-view ([sub (sub-slice s pos 5)]) (slice-match sub 5 ["false" #t] [else #f])))
         (mut-set! out (rich-cell-bool #f))
         (mut-set! pos-io (+ pos 5))
         #t]
        [(= ch 123)
         (var [p1 : u64 pos])
         (if (not (arr-json-skip-balanced! s len p1))
             #f
             (let ([p1c (min p1 len)])
               (if (< p1c pos)
                   #f
                   (begin
                     (let-view ([sub (sub-slice s pos (- p1c pos))])
                       (mut-set! out (rich-cell-json sub (- p1c pos))))
                     (mut-set! pos-io p1c)
                     #t))))]
        [(= ch 91)
         (let ([p1 (arr-json-skip-ws s len (+ pos 1))]
               [vals (vec-new #:types (SqlResultCell))])
           (if (and (< p1 len) (= (slice-ref s p1) 93))
               (begin
                 (mut-set! out (rich-array-pack-vec ELEM_ANY vals))
                 (mut-set! pos-io (+ p1 1))
                 #t)
               (loop ([p : u64 p1]) #:invariant (<= p len)
                 (var [ev : SqlResultCell (sql-null-cell)])
                 (var [p-io : u64 p])
                 (if (not (arr-json-parse-elem! s len p-io (+ depth 1) ev))
                     #f
                     (begin
                       (vec-push! vals ev)
                       (let ([p2 (arr-json-skip-ws s len p-io)])
                         (if (>= p2 len)
                             #f
                             (let ([sep (slice-ref s p2)])
                               (cond
                                 [(= sep 93)
                                  (mut-set! out (rich-array-pack-vec ELEM_ANY vals))
                                  (mut-set! pos-io (+ p2 1))
                                  #t]
                                 [(= sep 44) (recur (+ p2 1))]
                                 [else #f])))))))))]
        [(or (= ch 45) (and (>= ch 48) (<= ch 57)))
         (let* ([p0 pos]
                [p1 (if (= ch 45) (+ pos 1) pos)]
                [p2 (arr-scan-digits s len p1)]
                [has-dot (and (< p2 len) (= (slice-ref s p2) 46))]
                [p3 (if (and (< p2 len) (= (slice-ref s p2) 46))
                        (arr-scan-digits s len (+ p2 1))
                        p2)]
                [has-exp (and (< p3 len) (or (= (slice-ref s p3) 101) (= (slice-ref s p3) 69)))]
                [p4 (if (and (< p3 len) (or (= (slice-ref s p3) 101) (= (slice-ref s p3) 69)))
                        (let* ([es (+ p3 1)]
                               [es2 (if (and (< es len)
                                             (or (= (slice-ref s es) 43) (= (slice-ref s es) 45)))
                                        (+ es 1)
                                        es)])
                          (arr-scan-digits s len es2))
                        p3)]
                [is-float (or has-dot has-exp)])
           (when (or (< p4 p0) (> p4 len)) (return #f))
           (let ([nlen (- p4 p0)])
             (let-view ([num (sub-slice s p0 nlen)])
               (var [iv : i64 0])
               (if (and (not is-float) (!= (decimal-strict-int! num nlen iv) 0))
                   (mut-set! out (rich-cell-int iv))
                   (mut-set! out (rich-cell-real (decimal-parse-real num nlen))))))
           (mut-set! pos-io p4)
           #t)]
        [else #f]))))

;; Validate and parse a JSON array text literal into an ELEM_ANY packed array cell.
;; Returns 0 on success, -1 on error (with message in err).
(define-fn (rich-json-parse-array-raw! [s : (Ref (Slice u8 len))] [len : u64]
                                       [out : (Mut SqlResultCell)]
                                       [err : (Mut (Slice u8 ecap))] [ecap : u64]) -> i32
  (when (= (ext-json-valid? s len) 0)
    (return (rich-set-err! err ecap (bytes-lit "invalid JSON array syntax"))))
  (let ([pos (arr-json-skip-ws s len 0)])
    (when (or (>= pos len) (!= (slice-ref s pos) 91))
      (return (rich-set-err! err ecap (bytes-lit "array literal must start with '['"))))
    (var [p : u64 pos])
    (if (not (arr-json-parse-elem! s len p 0 out))
        (rich-set-err! err ecap (bytes-lit "invalid JSON array literal"))
        0)))

;; ============================================================================
;; Array Operators (`||`, `@>`, `&&`)
;; ============================================================================

;; Returns 0 if neither operand is an array, 1 if handled OK, -1 on error.
(define-fn (rich-array-concat! [a : (Ref SqlResultCell)] [b : (Ref SqlResultCell)]
                               [out : (Mut SqlResultCell)]
                               [err : (Mut (Slice u8 ecap))] [ecap : u64]) -> i32
  (let ([a-arr (rich-val-is-array? a)]
        [b-arr (rich-val-is-array? b)])
    (when (and (not a-arr) (not b-arr)) (return 0))
    (let ([res (vec-new #:types (SqlResultCell))])
      (if a-arr
          (when (not (rich-array-decode-vec! a res))
            (return (rich-set-err! err ecap (bytes-lit "corrupt array value"))))
          (vec-push! res (sql-cell-clone a)))
      (if b-arr
          (when (not (rich-array-decode-vec! b res))
            (return (rich-set-err! err ecap (bytes-lit "corrupt array value"))))
          (vec-push! res (sql-cell-clone b)))
      (let ([ek (if a-arr (rich-array-elem-kind a) (rich-array-elem-kind b))])
        (mut-set! out (rich-array-pack-vec ek res))
        1))))

;; Returns 1 if OK (including NULL result), -1 on error.
(define-fn (rich-array-contains! [a : (Ref SqlResultCell)] [b : (Ref SqlResultCell)]
                                 [out : (Mut SqlResultCell)]
                                 [err : (Mut (Slice u8 ecap))] [ecap : u64]) -> i32
  #:effects (SqlCollateSlices RichEnumLookup)
  (when (or (= (field a tag) RT_NULL) (= (field b tag) RT_NULL))
    (mut-set! out (sql-null-cell))
    (return 1))
  (when (or (not (rich-val-is-array? a)) (not (rich-val-is-array? b)))
    (mut-set! out (sql-null-cell))
    (return (rich-set-err! err ecap (bytes-lit "array containment requires array operands"))))
  (let ([av (vec-new #:types (SqlResultCell))]
        [bv (vec-new #:types (SqlResultCell))])
    (when (or (not (rich-array-decode-vec! a av))
              (not (rich-array-decode-vec! b bv)))
      (mut-set! out (sql-null-cell))
      (return (rich-set-err! err ecap (bytes-lit "corrupt array value"))))
    (let ([ok (let-view ([(avs an) (vec-slice av)]
                         [(bvs bn) (vec-slice bv)])
                (loop ([j : u64 0]) #:invariant (<= j bn)
                  (if (>= j bn)
                      #t
                      (let ([bj-ok
                             (let-view ([bj (slice-at bvs j)])
                               (if (= (field bj tag) RT_NULL)
                                   #f
                                   (loop ([i : u64 0]) #:invariant (<= i an)
                                     (if (>= i an)
                                         #f
                                         (let ([hit (let-view ([ai (slice-at avs i)])
                                                      (and (!= (field ai tag) RT_NULL)
                                                           (= (rich-val-cmp-E ai bj) 0)))])
                                           (if hit #t (recur (+ i 1))))))))])
                        (if bj-ok (recur (+ j 1)) #f)))))])
      (mut-set! out (rich-cell-bool ok))
      1)))

;; Returns 1 if OK (including NULL result), -1 on error.
(define-fn (rich-array-overlap! [a : (Ref SqlResultCell)] [b : (Ref SqlResultCell)]
                                [out : (Mut SqlResultCell)]
                                [err : (Mut (Slice u8 ecap))] [ecap : u64]) -> i32
  #:effects (SqlCollateSlices RichEnumLookup)
  (when (or (= (field a tag) RT_NULL) (= (field b tag) RT_NULL))
    (mut-set! out (sql-null-cell))
    (return 1))
  (when (or (not (rich-val-is-array? a)) (not (rich-val-is-array? b)))
    (mut-set! out (sql-null-cell))
    (return (rich-set-err! err ecap (bytes-lit "array overlap requires array operands"))))
  (let ([av (vec-new #:types (SqlResultCell))]
        [bv (vec-new #:types (SqlResultCell))])
    (when (or (not (rich-array-decode-vec! a av))
              (not (rich-array-decode-vec! b bv)))
      (mut-set! out (sql-null-cell))
      (return (rich-set-err! err ecap (bytes-lit "corrupt array value"))))
    (let ([found (let-view ([(avs an) (vec-slice av)]
                            [(bvs bn) (vec-slice bv)])
                   (loop ([i : u64 0]) #:invariant (<= i an)
                     (if (>= i an)
                         #f
                         (let ([hit
                                (let-view ([ai (slice-at avs i)])
                                  (if (= (field ai tag) RT_NULL)
                                      #f
                                      (loop ([j : u64 0]) #:invariant (<= j bn)
                                        (if (>= j bn)
                                            #f
                                            (let ([eq (let-view ([bj (slice-at bvs j)])
                                                        (and (!= (field bj tag) RT_NULL)
                                                             (= (rich-val-cmp-E ai bj) 0)))])
                                              (if eq #t (recur (+ j 1))))))))])
                           (if hit #t (recur (+ i 1)))))))])
      (mut-set! out (rich-cell-bool found))
      1)))

;; ============================================================================
;; Pure CAST(a AS BOOLEAN|BOOL|UUID|JSON|JSONB)
;; ============================================================================

;; Returns 1 if handled OK, -1 on error (message in err), 0 if not a pure rich target type.
(define-fn (rich-cast-pure! [tname : (Ref (Slice u8 tlen))] [tlen : u64]
                            [a : (Ref SqlResultCell)] [out : (Mut SqlResultCell)]
                            [err : (Mut (Slice u8 ecap))] [ecap : u64]) -> i32
  (when (= tlen 0) (return 0))
  (let ([tag (field a tag)]
        [kind : i32 (slice-match-ci tname tlen
                      ["BOOLEAN" 1]
                      ["BOOL"    1]
                      ["UUID"    2]
                      ["JSON"    3]
                      ["JSONB"   4]
                      [else      0])])
    (when (= kind 0) (return 0))
    (when (= kind 1)
      (cond
        [(= tag RT_INT)
         (mut-set! out (rich-cell-bool (!= (field a i) 0)))
         (return 1)]
        [(= tag RT_FLOAT)
         (mut-set! out (rich-cell-bool (f!= (field a f) 0.0)))
         (return 1)]
        [(= tag RT_TEXT)
         (var [b : bool #f])
         (if (let-view ([(s n) (sql-cell-bytes a)])
               (rich-parse-bool! s n b))
             (begin
               (mut-set! out (rich-cell-bool b))
               (return 1))
             (return (rich-set-err! err ecap (bytes-lit "invalid input syntax for type boolean"))))]
        [else
         (return (rich-set-err! err ecap (bytes-lit "cannot cast value to boolean")))]))
    (when (= kind 2)
      (when (= tag RT_BLOB)
        (let-view ([(s n) (sql-cell-bytes a)])
          (when (= n 16)
            (mut-set! out (rich-cell-uuid s 16))
            (return 1))))
      (when (= tag RT_TEXT)
        (let ([raw : (Array u8 16) (array-repeat 0 16)])
          (if (let-view ([(s n) (sql-cell-bytes a)])
                (let-view #:mut ([dst (array-slice raw)])
                  (rich-uuid-parse! s n dst 16)))
              (begin
                (let-view ([r (array-slice raw)])
                  (mut-set! out (rich-cell-uuid r 16)))
                (return 1))
              (return (rich-set-err! err ecap (bytes-lit "invalid input syntax for type uuid"))))))
      (return (rich-set-err! err ecap (bytes-lit "cannot cast value to uuid"))))
    (let ([is-json (= kind 3)]
          [is-jsonb (= kind 4)])
      (when (or is-json is-jsonb)
        (var [jtxt : SqlResultCell (sql-null-cell)])
        (var [have-txt : bool #f])
        (cond
            [(and (= tag RT_BLOB) (= (field a subtype) SUBTYPE_JSONB))
             (let-view ([(s n) (sql-cell-bytes a)])
               (if (= n 0)
                   (return (rich-set-err! err ecap (if is-jsonb
                                                       (bytes-lit "cannot cast value to jsonb")
                                                       (bytes-lit "cannot cast value to json"))))
                   (if is-jsonb
                       (if (!= (ext-jsonb-valid? s n) 0)
                           (begin (mut-set! out (rich-cell-jsonb s n)) (return 1))
                           (return (rich-set-err! err ecap (bytes-lit "invalid input syntax for type jsonb"))))
                       (let ([jout (sql-null-cell)])
                         (if (= (ext-jsonb-to-text! s n jout) 0)
                             (begin
                               (set-field! jout subtype SUBTYPE_JSON)
                               (mut-set! out jout)
                               (return 1))
                             (return (rich-set-err! err ecap (bytes-lit "invalid input syntax for type json"))))))))]
            [(= tag RT_TEXT)
             (let-view ([(s n) (sql-cell-bytes a)])
               (if (!= (ext-json-valid? s n) 0)
                   (begin
                     (set! jtxt (rich-cell-json s n))
                     (set! have-txt #t))
                   (return (rich-set-err! err ecap (if is-jsonb
                                                       (bytes-lit "invalid input syntax for type jsonb")
                                                       (bytes-lit "invalid input syntax for type json"))))))]
            [(or (= tag RT_INT) (= tag RT_FLOAT)
                 (and (= tag RT_BLOB) (= (field a subtype) SUBTYPE_UUID)
                      (let-view ([(s n) (sql-cell-bytes a)]) (= n 16))))
             (let ([arr1 : (Array SqlResultCell 1) (array-make (sql-cell-clone a))]
                   [ebuf : (Array u8 128) (array-repeat 0 128)])
               (let ([rc (let-view ([as (array-slice arr1)])
                           (let-view #:mut ([es (array-slice ebuf)])
                             (ext-json! (ext-id json_quote) as 1 jtxt es 128)))])
                 (if (= rc 0)
                     (begin
                       (set-field! jtxt subtype SUBTYPE_JSON)
                       (set! have-txt #t))
                     (return (rich-set-err! err ecap (if is-jsonb
                                                         (bytes-lit "cannot cast value to jsonb")
                                                         (bytes-lit "cannot cast value to json")))))))]
            [else
             (return (rich-set-err! err ecap (if is-jsonb
                                                 (bytes-lit "cannot cast value to jsonb")
                                                 (bytes-lit "cannot cast value to json"))))])
          (when have-txt
            (if (not is-jsonb)
                (begin (mut-set! out jtxt) (return 1))
                (let ([jout (sql-null-cell)])
                  (let ([rcb (let-view ([(js jn) (sql-cell-bytes jtxt)])
                               (ext-json-to-jsonb! js jn jout))])
                    (if (= rcb 0)
                        (begin
                          (set-field! jout subtype SUBTYPE_JSONB)
                          (mut-set! out jout)
                          (return 1))
                        (return (rich-set-err! err ecap (bytes-lit "invalid input syntax for type jsonb"))))))))))
    0))

;; ============================================================================
;; Catalog-Backed Coercion, Typed Array Parsing & Full CAST
;; ============================================================================

(define-fn (rich-set-err-prefix! [err : (Mut (Slice u8 cap))] [cap : u64]
                                 [pfx : (Ref Bytes)]
                                 [sfx : (Ref (Slice u8 slen))] [slen : u64]) -> i32
  (let ([msg (bytes-with-cap (+ (bytes-len pfx) slen))])
    (bytes-append! msg pfx)
    (when (> slen 0) (bytes-append-slice! msg sfx slen))
    (rich-set-err! err cap msg)))

(define-fn (rich-array-elem-kind-from-base [base : (Ref (Slice u8 blen))] [blen : u64]
                                           [out-enum-tid : (Mut u32)]) -> u8
  #:effects (RichEnumFindByName)
  (mut-set! out-enum-tid 0)
  (when (= blen 0) (return ELEM_ANY))
  (let ([known : u8 (slice-match-ci base blen
                      ["BOOL"    RICH_BOOL]
                      ["BOOLEAN" RICH_BOOL]
                      ["UUID"    RICH_UUID]
                      ["JSON"    RICH_JSON]
                      ["JSONB"   RICH_JSONB]
                      ["ARRAY"   RICH_ARRAY]
                      ["ANY"     254]
                      [else      255])])
    (when (= known 254) (return ELEM_ANY))
    (when (!= known 255) (return known)))
  (when (and (>= blen 2)
             (= (slice-ref base (- blen 2)) 91)
             (= (slice-ref base (- blen 1)) 93))
    (return RICH_ARRAY))
  (let ([tid (perform RichEnumFindByName base blen)])
    (when (!= tid 0)
      (mut-set! out-enum-tid tid)
      (return RICH_ENUM)))
  (slice-match-ci base blen
    ["INT"              ELEM_INT]
    ["INTEGER"          ELEM_INT]
    ["BIGINT"           ELEM_INT]
    ["SMALLINT"         ELEM_INT]
    ["TINYINT"          ELEM_INT]
    ["REAL"             ELEM_REAL]
    ["FLOAT"            ELEM_REAL]
    ["DOUBLE"           ELEM_REAL]
    ["DOUBLE PRECISION" ELEM_REAL]
    ["TEXT"             ELEM_TEXT]
    ["VARCHAR"          ELEM_TEXT]
    ["CHAR"             ELEM_TEXT]
    ["CLOB"             ELEM_TEXT]
    ["BLOB"             ELEM_BLOB]
    [else               ELEM_ANY]))

(define-fn (rich-array-coerce-elem! [elem-kind : u8] [enum-tid : u32]
                                    [v : (Ref SqlResultCell)] [out : (Mut SqlResultCell)]
                                    [err : (Mut (Slice u8 ecap))] [ecap : u64]) -> i32
  #:effects (RichEnumLookup RichEnumFindByName RichEnumGetInfo)
  (let ([tag (field v tag)]
        [sub (field v subtype)])
    (when (= tag RT_NULL)
      (mut-set! out (sql-null-cell))
      (return 0))
    (when (= elem-kind ELEM_ANY)
      (mut-set! out (sql-cell-clone v))
      (return 0))
    (when (= elem-kind ELEM_INT)
      (when (and (= tag RT_INT) (!= sub SUBTYPE_BOOL))
        (mut-set! out (rich-cell-int (field v i)))
        (return 0))
      (ignore (rich-set-err! err ecap (bytes-lit "invalid INT element in array")))
      (return RT_SQLITE_CONSTRAINT_DATATYPE))
    (when (= elem-kind ELEM_REAL)
      (when (= tag RT_FLOAT)
        (mut-set! out (rich-cell-real (field v f)))
        (return 0))
      (when (and (= tag RT_INT) (!= sub SUBTYPE_BOOL))
        (mut-set! out (rich-cell-real (i64->f64 (field v i))))
        (return 0))
      (ignore (rich-set-err! err ecap (bytes-lit "invalid REAL element in array")))
      (return RT_SQLITE_CONSTRAINT_DATATYPE))
    (when (= elem-kind ELEM_TEXT)
      (when (= tag RT_TEXT)
        (let-view ([(s n) (sql-cell-bytes v)])
          (mut-set! out (sql-result-copy RT_TEXT SUBTYPE_NONE s n)))
        (return 0))
      (ignore (rich-set-err! err ecap (bytes-lit "invalid TEXT element in array")))
      (return RT_SQLITE_CONSTRAINT_DATATYPE))
    (when (= elem-kind ELEM_BLOB)
      (when (and (= tag RT_BLOB) (= sub SUBTYPE_NONE))
        (let-view ([(s n) (sql-cell-bytes v)])
          (mut-set! out (sql-result-copy RT_BLOB SUBTYPE_NONE s n)))
        (return 0))
      (ignore (rich-set-err! err ecap (bytes-lit "invalid BLOB element in array")))
      (return RT_SQLITE_CONSTRAINT_DATATYPE))
    (let ([el-nm (bytes-lit "element")]
          [empty (bytes-empty)])
      (let-view ([(cs cl) (bytes-slice el-nm)]
                 [(es el) (bytes-slice empty)])
        (rich-coerce-col-val! elem-kind ELEM_ANY enum-tid cs cl es el v out err ecap)))))

(define-fn (rich-array-parse-json-text! [elem-kind : u8] [enum-tid : u32]
                                        [s : (Ref (Slice u8 slen))] [slen : u64]
                                        [out : (Mut SqlResultCell)]
                                        [err : (Mut (Slice u8 ecap))] [ecap : u64]) -> i32
  #:effects (RichEnumLookup RichEnumFindByName RichEnumGetInfo)
  (var [raw-arr : SqlResultCell (sql-null-cell)])
  (when (!= (rich-json-parse-array-raw! s slen raw-arr err ecap) 0)
    (return RT_SQLITE_CONSTRAINT_DATATYPE))
  (when (= elem-kind ELEM_ANY)
    (mut-set! out raw-arr)
    (return 0))
  (let ([av (vec-new #:types (SqlResultCell))])
    (when (not (rich-array-decode-vec! raw-arr av))
      (ignore (rich-set-err! err ecap (bytes-lit "corrupt array value")))
      (return RT_SQLITE_CONSTRAINT_DATATYPE))
    (let ([cv (vec-new #:types (SqlResultCell))])
      (let ([rc (let-view ([(avs an) (vec-slice av)])
                  (loop ([i : u64 0]) #:invariant (<= i an)
                    (if (>= i an)
                        0
                        (let ([co (sql-null-cell)])
                          (let ([crc (let-view ([el (slice-at avs i)])
                                       (rich-array-coerce-elem! elem-kind enum-tid el co err ecap))])
                            (if (!= crc 0)
                                crc
                                (begin
                                  (vec-push! cv co)
                                  (recur (+ i 1)))))))))])
        (when (!= rc 0) (return rc))
        (mut-set! out (rich-array-pack-vec elem-kind cv))
        0))))

;; Coerce & validate `v` for a rich column.
;; Returns 0 (SQLITE_OK) on success, RT_SQLITE_CONSTRAINT_DATATYPE (3091) on failure,
;; or 1 if `rt` is not a rich type (caller should apply standard column affinity).
(define-fn (rich-coerce-col-val! [rt : u8] [elem-rt : u8] [enum-tid : u32]
                                 [cname : (Ref (Slice u8 clen))] [clen : u64]
                                 [ename : (Ref (Slice u8 elen))] [elen : u64]
                                 [v : (Ref SqlResultCell)] [out : (Mut SqlResultCell)]
                                 [err : (Mut (Slice u8 ecap))] [ecap : u64]) -> i32
  #:effects (RichEnumLookup RichEnumFindByName RichEnumGetInfo)
  (let ([tag (field v tag)]
        [sub (field v subtype)])
    (when (= tag RT_NULL)
      (mut-set! out (sql-null-cell))
      (return 0))
    (when (= rt RICH_BOOL)
      (when (and (= tag RT_INT)
                 (or (= sub SUBTYPE_BOOL) (= (field v i) 0) (= (field v i) 1)))
        (mut-set! out (rich-cell-bool (!= (field v i) 0)))
        (return 0))
      (when (= tag RT_TEXT)
        (var [b : bool #f])
        (when (let-view ([(s n) (sql-cell-bytes v)]) (rich-parse-bool! s n b))
          (mut-set! out (rich-cell-bool b))
          (return 0)))
      (ignore (rich-set-err-prefix! err ecap (bytes-lit "invalid BOOLEAN value for column ") cname clen))
      (return RT_SQLITE_CONSTRAINT_DATATYPE))
    (when (= rt RICH_UUID)
      (let ([raw : (Array u8 16) (array-repeat 0 16)])
        (when (let-view #:mut ([dst (array-slice raw)]) (rich-val-extract-uuid! v dst 16))
          (let-view ([r (array-slice raw)])
            (mut-set! out (rich-cell-uuid r 16)))
          (return 0)))
      (ignore (rich-set-err-prefix! err ecap (bytes-lit "invalid UUID value for column ") cname clen))
      (return RT_SQLITE_CONSTRAINT_DATATYPE))
    (when (= rt RICH_JSON)
      (when (= tag RT_TEXT)
        (let-view ([(s n) (sql-cell-bytes v)])
          (when (and (> n 0) (!= (ext-json-valid? s n) 0))
            (mut-set! out (rich-cell-json s n))
            (return 0))))
      (when (and (= tag RT_BLOB) (= sub SUBTYPE_JSONB))
        (let-view ([(s n) (sql-cell-bytes v)])
          (when (> n 0)
            (var [jout : SqlResultCell (sql-null-cell)])
            (when (= (ext-jsonb-to-text! s n jout) 0)
              (set-field! jout subtype SUBTYPE_JSON)
              (mut-set! out jout)
              (return 0)))))
      (ignore (rich-set-err-prefix! err ecap (bytes-lit "invalid JSON value for column ") cname clen))
      (return RT_SQLITE_CONSTRAINT_DATATYPE))
    (when (= rt RICH_JSONB)
      (when (and (= tag RT_BLOB) (= sub SUBTYPE_JSONB))
        (let-view ([(s n) (sql-cell-bytes v)])
          (when (and (> n 0) (!= (ext-jsonb-valid? s n) 0))
            (mut-set! out (rich-cell-jsonb s n))
            (return 0))))
      (when (= tag RT_TEXT)
        (let-view ([(s n) (sql-cell-bytes v)])
          (when (> n 0)
            (var [jout : SqlResultCell (sql-null-cell)])
            (when (= (ext-json-to-jsonb! s n jout) 0)
              (set-field! jout subtype SUBTYPE_JSONB)
              (mut-set! out jout)
              (return 0)))))
      (ignore (rich-set-err-prefix! err ecap (bytes-lit "invalid JSONB value for column ") cname clen))
      (return RT_SQLITE_CONSTRAINT_DATATYPE))
    (when (= rt RICH_ENUM)
      (let* ([tid (if (!= enum-tid 0)
                      enum-tid
                      (if (> elen 0) (perform RichEnumFindByName ename elen) 0))]
             [em-name (bytes-empty)]
             [has-em (and (!= tid 0) (!= (perform RichEnumGetInfo tid -1 em-name) 0))])
        (when (and has-em (= tag RT_TEXT))
          (let ([ord (let-view ([(s n) (sql-cell-bytes v)]) (perform RichEnumLookup tid s n))])
            (when (>= ord 0)
              (let-view ([(s n) (sql-cell-bytes v)])
                (mut-set! out (rich-cell-enum tid (zext u32 ord) s n)))
              (return 0))))
        (if has-em
            (let-view ([(ns nl) (bytes-slice em-name)])
              (ignore (rich-set-err-prefix! err ecap (bytes-lit "invalid input value for enum ") ns nl)))
            (if (> elen 0)
                (ignore (rich-set-err-prefix! err ecap (bytes-lit "invalid input value for enum ") ename elen))
                (ignore (rich-set-err! err ecap (bytes-lit "invalid input value for enum enum")))))
        (return RT_SQLITE_CONSTRAINT_DATATYPE)))
    (when (= rt RICH_ARRAY)
      (when (rich-val-is-array? v)
        (when (= elem-rt ELEM_ANY)
          (mut-set! out (sql-cell-clone v))
          (return 0))
        (let ([av (vec-new #:types (SqlResultCell))])
          (when (not (rich-array-decode-vec! v av))
            (ignore (rich-set-err-prefix! err ecap (bytes-lit "corrupt ARRAY value for column ") cname clen))
            (return RT_SQLITE_CONSTRAINT_DATATYPE))
          (let ([cv (vec-new #:types (SqlResultCell))])
            (let ([rc (let-view ([(avs an) (vec-slice av)])
                        (loop ([i : u64 0]) #:invariant (<= i an)
                          (if (>= i an)
                              0
                              (let ([co (sql-null-cell)])
                                (let ([crc (let-view ([el (slice-at avs i)])
                                             (rich-array-coerce-elem! elem-rt enum-tid el co err ecap))])
                                  (if (!= crc 0)
                                      crc
                                      (begin
                                        (vec-push! cv co)
                                        (recur (+ i 1)))))))))])
              (when (!= rc 0) (return rc))
              (mut-set! out (rich-array-pack-vec elem-rt cv))
              (return 0)))))
      (when (= tag RT_TEXT)
        (let-view ([(s n) (sql-cell-bytes v)])
          (return (rich-array-parse-json-text! elem-rt enum-tid s n out err ecap))))
      (ignore (rich-set-err-prefix! err ecap (bytes-lit "invalid ARRAY value for column ") cname clen))
      (return RT_SQLITE_CONSTRAINT_DATATYPE))
    1))

;; Full `CAST(a AS <rich-type>)` including ARRAY, T[], and ENUM.
;; Returns 1 if handled OK, -1 if error recorded in err, 0 if not a rich target type.
(define-fn (rich-cast! [tname : (Ref (Slice u8 tlen))] [tlen : u64]
                       [a : (Ref SqlResultCell)] [out : (Mut SqlResultCell)]
                       [err : (Mut (Slice u8 ecap))] [ecap : u64]) -> i32
  #:effects (RichEnumLookup RichEnumFindByName RichEnumGetInfo)
  (when (= tlen 0) (return 0))
  (let ([prc (rich-cast-pure! tname tlen a out err ecap)])
    (when (!= prc 0) (return prc)))
  (let ([is-typed-arr (and (>= tlen 3)
                           (= (slice-ref tname (- tlen 2)) 91)
                           (= (slice-ref tname (- tlen 1)) 93))])
    (when (or is-typed-arr (slice-match-ci tname tlen ["ARRAY" #t] [else #f]))
      (var [ek : u8 ELEM_ANY])
      (var [etid : u32 0])
      (when (and is-typed-arr (>= tlen 3))
        (let-view ([base (sub-slice tname 0 (- tlen 2))])
          (set! ek (rich-array-elem-kind-from-base base (- tlen 2) etid))))
      (let ([cn (bytes-lit "cast")]
            [en (bytes-empty)])
        (let ([rc (let-view ([(cs cl) (bytes-slice cn)]
                             [(es el) (bytes-slice en)])
                    (rich-coerce-col-val! RICH_ARRAY ek etid cs cl es el a out err ecap))])
          (when (!= rc 0)
            (when (and (> ecap 0) (= (slice-ref err 0) 0))
              (ignore (rich-set-err! err ecap (bytes-lit "cannot cast value to array"))))
            (return -1))
          (return 1)))))
  (let ([etid (perform RichEnumFindByName tname tlen)])
    (when (!= etid 0)
      (let ([em-name (bytes-empty)])
        (ignore (perform RichEnumGetInfo etid -1 em-name))
        (when (= (field a tag) RT_TEXT)
          (let ([ord (let-view ([(s n) (sql-cell-bytes a)]) (perform RichEnumLookup etid s n))])
            (when (>= ord 0)
              (let-view ([(s n) (sql-cell-bytes a)])
                (mut-set! out (rich-cell-enum etid (zext u32 ord) s n)))
              (return 1)))
          (let-view ([(ns nl) (bytes-slice em-name)])
            (return (rich-set-err-prefix! err ecap (bytes-lit "invalid input value for enum ") ns nl))))
        (let-view ([(ns nl) (bytes-slice em-name)])
          (return (rich-set-err-prefix! err ecap (bytes-lit "cannot cast value to enum ") ns nl))))))
  0)

;; ============================================================================
;; Pure & Catalog-Backed Rich Built-in SQL Scalar Functions
;; ============================================================================

(define-fn (rich-builtin-id [fn-name : (Ref (Slice u8 fn-len))] [fn-len : u64]) -> i32
  (slice-match-ci fn-name fn-len
    ["enum_type"         1]
    ["enum_range"        2]
    ["typeof"            3]
    ["bool"              4]
    ["uuidv4"            5]
    ["gen_random_uuid"   5]
    ["uuidv7"            6]
    ["uuid"              7]
    ["uuid_str"          8]
    ["uuid_blob"         9]
    ["uuid_version"     10]
    ["uuid_timestamp_ms" 11]
    ["enum_ordinal"     12]
    ["__mvcc_array"     13]
    ["__mvcc_array_get" 14]
    ["__mvcc_array_any" 15]
    ["__mvcc_array_all" 16]
    ["cardinality"      17]
    ["array_length"     18]
    ["array_append"     19]
    ["array_prepend"    20]
    ["array_cat"        21]
    ["array_position"   22]
    ["array_contains"   23]
    ["array_overlap"    24]
    ["array_remove"     25]
    ["array_distinct"   26]
    ["array_slice"      27]
    ["array_to_string"  28]
    ["string_to_array"  29]
    [else                0]))

;; Returns 1 if handled OK, -1 if error recorded in err, 0 to fall through.
(define-fn (rich-eval-builtin! [fn-name : (Ref (Slice u8 fn-len))] [fn-len : u64]
                               [args : (Ref (Slice SqlResultCell argc))] [argc : u64]
                               [out : (Mut SqlResultCell)]
                               [err : (Mut (Slice u8 ecap))] [ecap : u64]) -> i32
  #:effects (SqlCollateSlices RichEnumLookup RichEnumFindByName RichEnumGetInfo)
  (when (= fn-len 0) (return 0))
  (let ([rbid (rich-builtin-id fn-name fn-len)])
    (when (= rbid 0) (return 0))
  ;; enum_type(val) -> enum type name
  (when (and (= rbid 1) (= argc 1))
    (let-view ([a0 (slice-at args 0)])
      (if (and (= (field a0 tag) RT_TEXT) (= (field a0 subtype) SUBTYPE_ENUM))
          (let ([tid (trunc u32 (shr (zext u64 (field a0 i)) 32))]
                [nb (bytes-empty)])
            (if (!= (perform RichEnumGetInfo tid -1 nb) 0)
                (mut-set! out (rich-cell-text-bytes nb))
                (mut-set! out (sql-null-cell))))
          (mut-set! out (sql-null-cell)))
      (return 1)))
  ;; enum_range(enum_val_or_type_name) -> JSON array of labels in declaration order
  (when (and (= rbid 2) (= argc 1))
    (let-view ([a0 (slice-at args 0)])
      (when (= (field a0 tag) RT_NULL)
        (mut-set! out (sql-null-cell))
        (return 1))
      (let* ([tid : u32
              (cond
                [(and (= (field a0 tag) RT_TEXT) (= (field a0 subtype) SUBTYPE_ENUM))
                 (trunc u32 (shr (zext u64 (field a0 i)) 32))]
                [(= (field a0 tag) RT_TEXT)
                 (let-view ([(s n) (sql-cell-bytes a0)]) (perform RichEnumFindByName s n))]
                [else 0])]
             [check-nm (bytes-empty)])
        (when (or (= tid 0) (= (perform RichEnumGetInfo tid -1 check-nm) 0))
          (return (rich-set-err! err ecap (bytes-lit "no such enum type"))))
        (let ([bb (bytes-with-cap 64)]
              [lbl (bytes-empty)])
          (bytes-push! bb 91)
          (loop ([i : i32 0])
            (bytes-clear! lbl)
            (when (!= (perform RichEnumGetInfo tid i lbl) 0)
              (when (> i 0) (bytes-push! bb 44))
              (bytes-push! bb 34)
              (let-view ([(ls ln) (bytes-slice lbl)])
                (loop ([k : u64 0]) #:invariant (<= k ln)
                  (when (< k ln)
                    (let ([ch (slice-ref ls k)])
                      (when (or (= ch 34) (= ch 92)) (bytes-push! bb 92))
                      (bytes-push! bb ch))
                    (recur (+ k 1)))))
              (bytes-push! bb 34)
              (when (< i 2147483647) (recur (+ i 1)))))
          (bytes-push! bb 93)
          (mut-set! out (rich-cell-from-bytes RT_TEXT SUBTYPE_JSON bb))
          (return 1)))))
  ;; typeof(x) override when x has a rich subtype
  (when (and (= rbid 3) (= argc 1))
    (let ([sub (let-view ([a0 (slice-at args 0)]) (field a0 subtype))])
      (when (= sub SUBTYPE_NONE) (return 0))
      (switch sub
        [SUBTYPE_BOOL  (let ([b (bytes-lit "boolean")]) (mut-set! out (rich-cell-text-bytes b))) (return 1)]
        [SUBTYPE_UUID  (let ([b (bytes-lit "uuid")])    (mut-set! out (rich-cell-text-bytes b))) (return 1)]
        [SUBTYPE_JSON  (let ([b (bytes-lit "json")])    (mut-set! out (rich-cell-text-bytes b))) (return 1)]
        [SUBTYPE_JSONB (let ([b (bytes-lit "jsonb")])   (mut-set! out (rich-cell-text-bytes b))) (return 1)]
        [SUBTYPE_ENUM  (let ([b (bytes-lit "enum")])    (mut-set! out (rich-cell-text-bytes b))) (return 1)]
        [SUBTYPE_ARRAY (let ([b (bytes-lit "array")])   (mut-set! out (rich-cell-text-bytes b))) (return 1)]
        [else (return 0)])))
  ;; bool(x)
  (when (and (= rbid 4) (= argc 1))
    (let-view ([a0 (slice-at args 0)])
      (when (= (field a0 tag) RT_NULL)
        (mut-set! out (sql-null-cell))
        (return 1))
      (let ([tn (bytes-lit "BOOLEAN")])
        (let-view ([(ts tlen) (bytes-slice tn)])
          (return (rich-cast-pure! ts tlen a0 out err ecap))))))
  ;; uuidv4() / gen_random_uuid()
  (when (and (= rbid 5) (= argc 0))
    (let ([raw : (Array u8 16) (array-repeat 0 16)])
      (let-view #:mut ([dst (array-slice raw)]) (rich-uuid-v4! dst 16))
      (let-view ([r (array-slice raw)]) (mut-set! out (rich-cell-uuid r 16)))
      (return 1)))
  ;; uuidv7()
  (when (and (= rbid 6) (= argc 0))
    (let ([raw : (Array u8 16) (array-repeat 0 16)])
      (let-view #:mut ([dst (array-slice raw)]) (rich-uuid-v7! dst 16))
      (let-view ([r (array-slice raw)]) (mut-set! out (rich-cell-uuid r 16)))
      (return 1)))
  ;; uuid(x)
  (when (and (= rbid 7) (= argc 1))
    (let-view ([a0 (slice-at args 0)])
      (when (= (field a0 tag) RT_NULL) (mut-set! out (sql-null-cell)) (return 1))
      (let ([raw : (Array u8 16) (array-repeat 0 16)])
        (if (let-view #:mut ([dst (array-slice raw)]) (rich-val-extract-uuid! a0 dst 16))
            (begin
              (let-view ([r (array-slice raw)]) (mut-set! out (rich-cell-uuid r 16)))
              (return 1))
            (return (rich-set-err! err ecap (bytes-lit "invalid UUID value")))))))
  ;; uuid_str(u)
  (when (and (= rbid 8) (= argc 1))
    (let-view ([a0 (slice-at args 0)])
      (when (= (field a0 tag) RT_NULL) (mut-set! out (sql-null-cell)) (return 1))
      (let ([raw : (Array u8 16) (array-repeat 0 16)])
        (if (let-view #:mut ([dst (array-slice raw)]) (rich-val-extract-uuid! a0 dst 16))
            (let ([buf : (Array u8 37) (array-repeat 0 37)])
              (let-view ([r (array-slice raw)])
                (let-view #:mut ([d (array-slice buf)]) (rich-uuid-format! r 16 d 37)))
              (let-view ([all (array-slice buf)] [s36 (sub-slice all 0 36)])
                (mut-set! out (sql-result-copy RT_TEXT SUBTYPE_NONE s36 36)))
              (return 1))
            (return (rich-set-err! err ecap (bytes-lit "invalid UUID value")))))))
  ;; uuid_blob(u)
  (when (and (= rbid 9) (= argc 1))
    (let-view ([a0 (slice-at args 0)])
      (when (= (field a0 tag) RT_NULL) (mut-set! out (sql-null-cell)) (return 1))
      (let ([raw : (Array u8 16) (array-repeat 0 16)])
        (if (let-view #:mut ([dst (array-slice raw)]) (rich-val-extract-uuid! a0 dst 16))
            (begin
              (let-view ([r (array-slice raw)]) (mut-set! out (sql-result-copy RT_BLOB SUBTYPE_NONE r 16)))
              (return 1))
            (return (rich-set-err! err ecap (bytes-lit "invalid UUID value")))))))
  ;; uuid_version(u)
  (when (and (= rbid 10) (= argc 1))
    (let-view ([a0 (slice-at args 0)])
      (when (= (field a0 tag) RT_NULL) (mut-set! out (sql-null-cell)) (return 1))
      (let ([raw : (Array u8 16) (array-repeat 0 16)])
        (if (let-view #:mut ([dst (array-slice raw)]) (rich-val-extract-uuid! a0 dst 16))
            (begin
              (mut-set! out (rich-cell-int (zext i64 (shr (array-ref raw 6) 4))))
              (return 1))
            (return (rich-set-err! err ecap (bytes-lit "invalid UUID value")))))))
  ;; uuid_timestamp_ms(u)
  (when (and (= rbid 11) (= argc 1))
    (let-view ([a0 (slice-at args 0)])
      (when (= (field a0 tag) RT_NULL) (mut-set! out (sql-null-cell)) (return 1))
      (let ([raw : (Array u8 16) (array-repeat 0 16)])
        (if (let-view #:mut ([dst (array-slice raw)]) (rich-val-extract-uuid! a0 dst 16))
            (if (= (shr (array-ref raw 6) 4) 7)
                (let ([ms (bitor (bitor (shl (zext u64 (array-ref raw 0)) 40)
                                        (shl (zext u64 (array-ref raw 1)) 32))
                                 (bitor (bitor (shl (zext u64 (array-ref raw 2)) 24)
                                               (shl (zext u64 (array-ref raw 3)) 16))
                                        (bitor (shl (zext u64 (array-ref raw 4)) 8)
                                               (zext u64 (array-ref raw 5)))))])
                  (mut-set! out (rich-cell-int (sext i64 ms)))
                  (return 1))
                (begin (mut-set! out (sql-null-cell)) (return 1)))
            (return (rich-set-err! err ecap (bytes-lit "invalid UUID value")))))))
  ;; enum_ordinal(val) -> 0-based declaration ordinal
  (when (and (= rbid 12) (= argc 1))
    (let-view ([a0 (slice-at args 0)])
      (if (and (= (field a0 tag) RT_TEXT) (= (field a0 subtype) SUBTYPE_ENUM))
          (mut-set! out (rich-cell-int (sext i64 (bitand (zext u64 (field a0 i)) #xFFFFFFFF))))
          (mut-set! out (sql-null-cell)))
      (return 1)))
  ;; Internal array literal constructor: ARRAY[e1, e2, ...]
  (when (= rbid 13)
    (mut-set! out (rich-array-pack-slice ELEM_ANY args argc))
    (return 1))
  ;; Internal 1-based array subscript: arr[idx]
  (when (and (= rbid 14) (= argc 2))
    (let-view ([a0 (slice-at args 0)]
               [a1 (slice-at args 1)])
      (when (or (= (field a0 tag) RT_NULL) (= (field a1 tag) RT_NULL))
        (mut-set! out (sql-null-cell))
        (return 1))
      (when (not (rich-val-is-array? a0))
        (return (rich-set-err! err ecap (bytes-lit "cannot subscript non-array value"))))
      (when (not (rich-array-get-1based! a0 (sql-cell-integer a1) out))
        (return (rich-set-err! err ecap (bytes-lit "corrupt array value"))))
      (return 1)))
  ;; Internal x <op> ANY(arr) / x <op> ALL(arr) with SQL 3-valued logic
  (when (and (= argc 3) (or (= rbid 15) (= rbid 16)))
    (let ([is-all (= rbid 16)])
      (let-view ([lhs (slice-at args 0)]
                 [arr (slice-at args 1)]
                 [op-cell (slice-at args 2)])
        (when (= (field arr tag) RT_NULL)
          (mut-set! out (sql-null-cell))
          (return 1))
        (when (not (rich-val-is-array? arr))
          (return (rich-set-err! err ecap (bytes-lit "right-hand side of ANY/ALL must be an array"))))
        (let ([vals (vec-new #:types (SqlResultCell))])
          (when (not (rich-array-decode-vec! arr vals))
            (return (rich-set-err! err ecap (bytes-lit "corrupt array value"))))
          (let-view ([(vs n) (vec-slice vals)])
            (let ([op (trunc i32 (sql-cell-integer op-cell))])
              (when (= n 0)
                (mut-set! out (rich-cell-bool is-all))
                (return 1))
              (var [saw-null : bool #f])
              (var [decided : bool #f])
              (var [dec-val : bool #f])
              (loop ([i : u64 0]) #:invariant (<= i n)
                (when (and (< i n) (not decided))
                  (let-view ([el (slice-at vs i)])
                    (if (or (= (field lhs tag) RT_NULL) (= (field el tag) RT_NULL))
                        (set! saw-null #t)
                        (let* ([c (rich-val-cmp-E lhs el)]
                               [hit (switch op
                                      [TOK_EQ (= c 0)]
                                      [TOK_NE (!= c 0)]
                                      [TOK_LT (< c 0)]
                                      [TOK_LE (<= c 0)]
                                      [TOK_GT (> c 0)]
                                      [TOK_GE (>= c 0)]
                                      [else #f])])
                          (if is-all
                              (when (not hit) (set! decided #t) (set! dec-val #f))
                              (when hit (set! decided #t) (set! dec-val #t))))))
                  (recur (+ i 1))))
              (cond
                [decided  (mut-set! out (rich-cell-bool dec-val))]
                [saw-null (mut-set! out (sql-null-cell))]
                [else     (mut-set! out (rich-cell-bool is-all))])
              (return 1)))))))
  ;; array_length(arr [, dim]) / cardinality(arr)
  (when (or (and (= rbid 17) (= argc 1))
            (and (= rbid 18) (>= argc 1) (<= argc 2)))
    (let-view ([a0 (slice-at args 0)])
      (when (= (field a0 tag) RT_NULL) (mut-set! out (sql-null-cell)) (return 1))
      (when (not (rich-val-is-array? a0))
        (return (rich-set-err! err ecap (bytes-lit "expected array argument"))))
      (when (= argc 2)
        (let-view ([a1 (slice-at args 1)])
          (when (or (= (field a1 tag) RT_NULL) (!= (sql-cell-integer a1) 1))
            (mut-set! out (sql-null-cell))
            (return 1))))
      (mut-set! out (rich-cell-int (rich-array-read-count a0)))
      (return 1)))
  ;; array_append(arr, elem)
  (when (and (= rbid 19) (= argc 2))
    (let-view ([a0 (slice-at args 0)]
               [a1 (slice-at args 1)])
      (when (= (field a0 tag) RT_NULL)
        (let-view ([one (sub-slice args 1 1)])
          (mut-set! out (rich-array-pack-slice ELEM_ANY one 1)))
        (return 1))
      (when (not (rich-val-is-array? a0))
        (return (rich-set-err! err ecap (bytes-lit "array_append() first argument must be an array"))))
      (let ([nv (vec-new #:types (SqlResultCell))])
        (when (not (rich-array-decode-vec! a0 nv))
          (return (rich-set-err! err ecap (bytes-lit "corrupt array value"))))
        (vec-push! nv (sql-cell-clone a1))
        (mut-set! out (rich-array-pack-vec (rich-array-elem-kind a0) nv))
        (return 1))))
  ;; array_prepend(elem, arr)
  (when (and (= rbid 20) (= argc 2))
    (let-view ([a0 (slice-at args 0)]
               [a1 (slice-at args 1)])
      (when (= (field a1 tag) RT_NULL)
        (let-view ([one (sub-slice args 0 1)])
          (mut-set! out (rich-array-pack-slice ELEM_ANY one 1)))
        (return 1))
      (when (not (rich-val-is-array? a1))
        (return (rich-set-err! err ecap (bytes-lit "array_prepend() second argument must be an array"))))
      (let ([nv (vec-new #:types (SqlResultCell))])
        (vec-push! nv (sql-cell-clone a0))
        (when (not (rich-array-decode-vec! a1 nv))
          (return (rich-set-err! err ecap (bytes-lit "corrupt array value"))))
        (mut-set! out (rich-array-pack-vec (rich-array-elem-kind a1) nv))
        (return 1))))
  ;; array_cat(a, b)
  (when (and (= rbid 21) (= argc 2))
    (let-view ([a0 (slice-at args 0)]
               [a1 (slice-at args 1)])
      (when (and (= (field a0 tag) RT_NULL) (= (field a1 tag) RT_NULL))
        (mut-set! out (sql-null-cell))
        (return 1))
      (when (= (field a0 tag) RT_NULL)
        (if (rich-val-is-array? a1)
            (begin (mut-set! out (sql-cell-clone a1)) (return 1))
            (return (rich-set-err! err ecap (bytes-lit "array_cat() requires array arguments")))))
      (when (= (field a1 tag) RT_NULL)
        (if (rich-val-is-array? a0)
            (begin (mut-set! out (sql-cell-clone a0)) (return 1))
            (return (rich-set-err! err ecap (bytes-lit "array_cat() requires array arguments")))))
      (when (or (not (rich-val-is-array? a0)) (not (rich-val-is-array? a1)))
        (return (rich-set-err! err ecap (bytes-lit "array_cat() requires array arguments"))))
      (return (rich-array-concat! a0 a1 out err ecap))))
  ;; array_position(arr, elem) -> 1-based index or NULL
  (when (and (= rbid 22) (= argc 2))
    (let-view ([a0 (slice-at args 0)]
               [a1 (slice-at args 1)])
      (when (= (field a0 tag) RT_NULL) (mut-set! out (sql-null-cell)) (return 1))
      (when (not (rich-val-is-array? a0))
        (return (rich-set-err! err ecap (bytes-lit "array_position() first argument must be an array"))))
      (let ([av (vec-new #:types (SqlResultCell))])
        (when (not (rich-array-decode-vec! a0 av))
          (return (rich-set-err! err ecap (bytes-lit "corrupt array value"))))
        (let* ([a1-null (= (field a1 tag) RT_NULL)]
               [found (let-view ([(avs an) (vec-slice av)])
                        (loop ([i : u64 0]) #:invariant (<= i an)
                          (if (>= i an)
                              0
                              (let ([hit (let-view ([el (slice-at avs i)])
                                           (if a1-null
                                               (= (field el tag) RT_NULL)
                                               (and (!= (field el tag) RT_NULL)
                                                    (= (rich-val-cmp-E el a1) 0))))])
                                (if hit (sext i64 (+ i 1)) (recur (+ i 1)))))))])
          (mut-set! out (if (> found 0) (rich-cell-int found) (sql-null-cell)))
          (return 1)))))
  ;; array_contains(a, b) / array_overlap(a, b)
  (when (and (= rbid 23) (= argc 2))
    (let-view ([a0 (slice-at args 0)] [a1 (slice-at args 1)])
      (return (rich-array-contains! a0 a1 out err ecap))))
  (when (and (= rbid 24) (= argc 2))
    (let-view ([a0 (slice-at args 0)] [a1 (slice-at args 1)])
      (return (rich-array-overlap! a0 a1 out err ecap))))
  ;; array_remove(arr, elem)
  (when (and (= rbid 25) (= argc 2))
    (let-view ([a0 (slice-at args 0)]
               [a1 (slice-at args 1)])
      (when (= (field a0 tag) RT_NULL) (mut-set! out (sql-null-cell)) (return 1))
      (when (not (rich-val-is-array? a0))
        (return (rich-set-err! err ecap (bytes-lit "array_remove() first argument must be an array"))))
      (let ([av (vec-new #:types (SqlResultCell))])
        (when (not (rich-array-decode-vec! a0 av))
          (return (rich-set-err! err ecap (bytes-lit "corrupt array value"))))
        (let ([a1-null (= (field a1 tag) RT_NULL)]
              [nv (vec-new #:types (SqlResultCell))])
          (let-view ([(avs an) (vec-slice av)])
            (loop ([i : u64 0]) #:invariant (<= i an)
              (when (< i an)
                (let-view ([el (slice-at avs i)])
                  (let ([keep (not (if a1-null
                                       (= (field el tag) RT_NULL)
                                       (and (!= (field el tag) RT_NULL)
                                            (= (rich-val-cmp-E el a1) 0))))])
                    (when keep (vec-push! nv (sql-cell-clone el)))))
                (recur (+ i 1)))))
          (mut-set! out (rich-array-pack-vec (rich-array-elem-kind a0) nv))
          (return 1)))))
  ;; array_distinct(arr)
  (when (and (= rbid 26) (= argc 1))
    (let-view ([a0 (slice-at args 0)])
      (when (= (field a0 tag) RT_NULL) (mut-set! out (sql-null-cell)) (return 1))
      (when (not (rich-val-is-array? a0))
        (return (rich-set-err! err ecap (bytes-lit "array_distinct() argument must be an array"))))
      (let ([av (vec-new #:types (SqlResultCell))])
        (when (not (rich-array-decode-vec! a0 av))
          (return (rich-set-err! err ecap (bytes-lit "corrupt array value"))))
        (let ([nv (vec-new #:types (SqlResultCell))])
          (let-view ([(avs an) (vec-slice av)])
            (loop ([i : u64 0]) #:invariant (<= i an)
              (when (< i an)
                (let-view ([ai (slice-at avs i)])
                  (let ([dup (let-view ([(nvs nn) (vec-slice nv)])
                               (loop ([j : u64 0]) #:invariant (<= j nn)
                                 (if (>= j nn)
                                     #f
                                     (let ([eq (let-view ([nj (slice-at nvs j)])
                                                 (= (rich-val-cmp-E ai nj) 0))])
                                       (if eq #t (recur (+ j 1)))))))])
                    (when (not dup)
                      (vec-push! nv (sql-cell-clone ai)))))
                (recur (+ i 1)))))
          (mut-set! out (rich-array-pack-vec (rich-array-elem-kind a0) nv))
          (return 1)))))
  ;; array_slice(arr, lo, hi) — 1-based inclusive slice
  (when (and (= rbid 27) (= argc 3))
    (let-view ([a0 (slice-at args 0)]
               [a1 (slice-at args 1)]
               [a2 (slice-at args 2)])
      (when (or (= (field a0 tag) RT_NULL) (= (field a1 tag) RT_NULL) (= (field a2 tag) RT_NULL))
        (mut-set! out (sql-null-cell))
        (return 1))
      (when (not (rich-val-is-array? a0))
        (return (rich-set-err! err ecap (bytes-lit "array_slice() first argument must be an array"))))
      (let ([av (vec-new #:types (SqlResultCell))])
        (when (not (rich-array-decode-vec! a0 av))
          (return (rich-set-err! err ecap (bytes-lit "corrupt array value"))))
        (let-view ([(avs an) (vec-slice av)])
          (let* ([an-i64 (sext i64 an)]
                 [lo0 (sql-cell-integer a1)]
                 [hi0 (sql-cell-integer a2)]
                 [lo (if (< lo0 1) 1 lo0)]
                 [hi (if (> hi0 an-i64) an-i64 hi0)]
                 [ek (rich-array-elem-kind a0)])
            (if (or (= an 0) (> lo hi))
                (let ([empty (vec-new #:types (SqlResultCell))])
                  (mut-set! out (rich-array-pack-vec ek empty)))
                (let* ([start (zext u64 (- lo 1))]
                       [cnt (zext u64 (+ (- hi lo) 1))]
                       [nv (vec-new #:types (SqlResultCell))])
                  (loop ([i : u64 0]) #:invariant (<= i cnt)
                    (when (< i cnt)
                      (let ([idx (+ start i)])
                        (when (< idx an)
                          (let-view ([el (slice-at avs idx)])
                            (vec-push! nv (sql-cell-clone el)))))
                      (recur (+ i 1))))
                  (mut-set! out (rich-array-pack-vec ek nv))))
            (return 1))))))
  ;; array_to_string(arr, delim [, null_str])
  (when (and (= rbid 28) (or (= argc 2) (= argc 3)))
    (let-view ([a0 (slice-at args 0)]
               [a1 (slice-at args 1)])
      (when (or (= (field a0 tag) RT_NULL) (= (field a1 tag) RT_NULL))
        (mut-set! out (sql-null-cell))
        (return 1))
      (when (not (rich-val-is-array? a0))
        (return (rich-set-err! err ecap (bytes-lit "array_to_string() first argument must be an array"))))
      (let ([av (vec-new #:types (SqlResultCell))])
        (when (not (rich-array-decode-vec! a0 av))
          (return (rich-set-err! err ecap (bytes-lit "corrupt array value"))))
        (let* ([dval (rich-val-to-text a1)]
               [has-ns (and (= argc 3) (let-view ([a2 (slice-at args 2)]) (!= (field a2 tag) RT_NULL)))]
               [nsval (if (and (= argc 3) has-ns) (let-view ([a2 (slice-at args 2)]) (rich-val-to-text a2)) (sql-null-cell))]
               [bb (bytes-with-cap 32)])
          (var [emitted : u64 0])
          (let-view ([(avs an) (vec-slice av)])
            (loop ([i : u64 0]) #:invariant (<= i an)
              (when (< i an)
                (let-view ([el (slice-at avs i)])
                  (if (= (field el tag) RT_NULL)
                      (when has-ns
                        (when (> emitted 0)
                          (let-view ([(ds dn) (sql-cell-bytes dval)])
                            (when (> dn 0) (bytes-append-slice! bb ds dn))))
                        (let-view ([(ns nn) (sql-cell-bytes nsval)])
                          (when (> nn 0) (bytes-append-slice! bb ns nn)))
                        (set! emitted (+ emitted 1)))
                      (begin
                        (when (> emitted 0)
                          (let-view ([(ds dn) (sql-cell-bytes dval)])
                            (when (> dn 0) (bytes-append-slice! bb ds dn))))
                        (let ([tv (rich-val-to-text el)])
                          (let-view ([(ts tn) (sql-cell-bytes tv)])
                            (when (> tn 0) (bytes-append-slice! bb ts tn))))
                        (set! emitted (+ emitted 1)))))
                (recur (+ i 1)))))
          (mut-set! out (rich-cell-text-bytes bb))
          (return 1)))))
  ;; string_to_array(s, delim [, null_str])
  (when (and (= rbid 29) (or (= argc 2) (= argc 3)))
    (let-view ([a0 (slice-at args 0)]
               [a1 (slice-at args 1)])
      (when (= (field a0 tag) RT_NULL)
        (mut-set! out (sql-null-cell))
        (return 1))
      (let* ([sv (rich-val-to-text a0)]
             [has-ns (and (= argc 3) (let-view ([a2 (slice-at args 2)]) (!= (field a2 tag) RT_NULL)))]
             [nsv (if (and (= argc 3) has-ns) (let-view ([a2 (slice-at args 2)]) (rich-val-to-text a2)) (sql-null-cell))]
             [vals (vec-new #:types (SqlResultCell))])
        (let-view ([(sp slen) (sql-cell-bytes sv)]
                   [(nsp nslen) (sql-cell-bytes nsv)])
          (when (> slen 0)
            (if (= (field a1 tag) RT_NULL)
                ;; NULL delimiter splits into individual UTF-8 characters
                (loop ([p : u64 0]) #:invariant (<= p slen)
                  (when (< p slen)
                    (let* ([npc (sql-utf8-next sp slen p slen)]
                           [clen (- npc p)])
                      (let-view ([sub (sub-slice sp p clen)])
                        (if (and has-ns (rich-slice-eq-exact? sub clen nsp nslen))
                            (vec-push! vals (sql-null-cell))
                            (vec-push! vals (sql-result-copy RT_TEXT SUBTYPE_NONE sub clen))))
                      (recur npc))))
                (let ([dv (rich-val-to-text a1)])
                  (let-view ([(dp dlen) (sql-cell-bytes dv)])
                    (if (= dlen 0)
                        (if (and has-ns (rich-slice-eq-exact? sp slen nsp nslen))
                            (vec-push! vals (sql-null-cell))
                            (vec-push! vals (sql-result-copy RT_TEXT SUBTYPE_NONE sp slen)))
                        (let ([final-start
                               (loop ([p : u64 0] [start : u64 0]) #:invariant (and (<= start slen) (<= p slen))
                                 (if (<= dlen (- slen p))
                                     (let ([hit (let-view ([win (sub-slice sp p dlen)])
                                                  (rich-slice-eq-exact? win dlen dp dlen))])
                                       (if hit
                                           (let ([tok-len (min (if (>= p start) (- p start) 0)
                                                               (- slen start))])
                                             (let-view ([sub (sub-slice sp start tok-len)])
                                               (if (and has-ns (rich-slice-eq-exact? sub tok-len nsp nslen))
                                                   (vec-push! vals (sql-null-cell))
                                                   (vec-push! vals (sql-result-copy RT_TEXT SUBTYPE_NONE sub tok-len))))
                                             (let ([next-p (min (+ p dlen) slen)])
                                               (recur next-p next-p)))
                                           (recur (min (+ p 1) slen) start)))
                                     start))])
                          (let* ([fs (min final-start slen)]
                                 [rem-len (- slen fs)])
                            (let-view ([sub (sub-slice sp fs rem-len)])
                              (if (and has-ns (rich-slice-eq-exact? sub rem-len nsp nslen))
                                  (vec-push! vals (sql-null-cell))
                                  (vec-push! vals (sql-result-copy RT_TEXT SUBTYPE_NONE sub rem-len))))))))))))
        (mut-set! out (rich-array-pack-vec ELEM_TEXT vals))
        (return 1))))
  0))
