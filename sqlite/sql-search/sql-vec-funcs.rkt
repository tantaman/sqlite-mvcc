#lang bedrock

;; Pure Vector SQL scalar functions, metric parser, and VecCacheHit sort/lookup
;; (`sqlite/sql-vec-funcs.rkt`).
;;
;; Migrated from `sqlite/engine/vec.brk` into 0-unsafe `#lang bedrock`,
;; calling `sqlite/vec.rkt` directly without C-ABI buffer-sizing roundtrips.

(require bedrock/std/vec
         bedrock/std/bytes-sugar
         "../common/bytes.rkt"
         "../common/decimal.rkt"
         "../common/sql-cell.rkt"
         "../common/sql-text.rkt"
         "../common/ext-syntax.rkt"
         "../json/ext-values.rkt"
         "../search/vec.rkt")

(provide VecCacheHit
         vec-hits-sort-by-rowid!
         vec-hits-sort-by-dist!
         vec-hits-lookup-rowid
         vec-parse-metric-arg
         vec-eval-pure-2-fast!
         vec-eval-pure-func!)

(define-const VF_INT : i32 1)
(define-const VF_FLOAT : i32 2)
(define-const VF_TEXT : i32 3)
(define-const VF_BLOB : i32 4)
(define-const VF_NULL : i32 5)

;; Exact C ABI match for `VecCacheHit` (and `FtsCacheHit`) in `sqlite/engine/types.brk`.
(define-struct VecCacheHit #:layout c
  [rowid : i64]
  [dist  : f64]
  [rank  : i64])

;; ============================================================================
;; In-place Heapsort & Binary Search on `VecCacheHit` / `FtsCacheHit` arrays
;; ============================================================================

(define-fn (vec-hit-swap! [arr : (Mut (Slice VecCacheHit n))] [n : u64]
                          [i : u64] [j : u64]) -> Unit #:inline always
  #:requires (and (< i n) (< j n))
  (let ([ti (slice-ref arr i)]
        [tj (slice-ref arr j)])
    (slice-set! arr i tj)
    (slice-set! arr j ti)))

(define-fn (vec-hits-sift-by-rowid! [arr : (Mut (Slice VecCacheHit n))] [n : u64]
                                    [start : u64] [end : u64]) -> Unit
  #:requires (and (<= start end) (<= end n))
  (loop ([root : u64 start]) #:invariant (<= root end)
    (when (and (<= root (shr end 1)) (< (+ (* root 2) 1) end))
      (let* ([left (+ (* root 2) 1)]
             [right (+ left 1)]
             [r-root (field (slice-ref arr root) rowid)]
             [r-left (field (slice-ref arr left) rowid)]
             [b1 (if (> r-left r-root) left root)]
             [r-b1 (if (> r-left r-root) r-left r-root)]
             [best (if (and (< right end) (> (field (slice-ref arr right) rowid) r-b1))
                       right
                       b1)])
        (when (and (!= best root) (< root n) (< best n))
          (vec-hit-swap! arr n root best)
          (recur best))))))

(define-fn (vec-hits-sort-by-rowid! [arr : (Mut (Slice VecCacheHit n))] [n : u64]) -> Unit
  (when (<= n 1) (return))
  (loop ([i : u64 (shr n 1)]) #:invariant (<= i n)
    (when (> i 0)
      (let ([j (- i 1)])
        (vec-hits-sift-by-rowid! arr n j n)
        (recur j))))
  (loop ([end : u64 n]) #:invariant (<= end n)
    (when (> end 1)
      (let ([e (- end 1)])
        (vec-hit-swap! arr n 0 e)
        (vec-hits-sift-by-rowid! arr n 0 e)
        (recur e)))))

(define-fn (vec-hit-after? [a : VecCacheHit] [b : VecCacheHit]) -> bool #:inline always
  (or (f> (field a dist) (field b dist))
      (and (f= (field a dist) (field b dist))
           (> (field a rowid) (field b rowid)))))

(define-fn (vec-hits-sift-by-dist! [arr : (Mut (Slice VecCacheHit n))] [n : u64]
                                   [start : u64] [end : u64]) -> Unit
  #:requires (and (<= start end) (<= end n))
  (loop ([root : u64 start]) #:invariant (<= root end)
    (when (and (<= root (shr end 1)) (< (+ (* root 2) 1) end))
      (let* ([left (+ (* root 2) 1)]
             [right (+ left 1)]
             [h-root (slice-ref arr root)]
             [h-left (slice-ref arr left)]
             [left-wins (vec-hit-after? h-left h-root)]
             [b1 (if left-wins left root)]
             [h-b1 (if left-wins h-left h-root)]
             [best (if (and (< right end) (vec-hit-after? (slice-ref arr right) h-b1))
                       right
                       b1)])
        (when (and (!= best root) (< root n) (< best n))
          (vec-hit-swap! arr n root best)
          (recur best))))))

(define-fn (vec-hits-sort-by-dist! [arr : (Mut (Slice VecCacheHit n))] [n : u64]) -> Unit
  (when (<= n 1) (return))
  (loop ([i : u64 (shr n 1)]) #:invariant (<= i n)
    (when (> i 0)
      (let ([j (- i 1)])
        (vec-hits-sift-by-dist! arr n j n)
        (recur j))))
  (loop ([end : u64 n]) #:invariant (<= end n)
    (when (> end 1)
      (let ([e (- end 1)])
        (vec-hit-swap! arr n 0 e)
        (vec-hits-sift-by-dist! arr n 0 e)
        (recur e)))))

;; Binary search `arr[0..n)` sorted ascending by `rowid`. Returns index >= 0 or -1.
(define-fn (vec-hits-lookup-rowid [arr : (Ref (Slice VecCacheHit n))] [n : u64]
                                  [rowid : i64]) -> i64
  (when (= n 0) (return -1))
  (loop ([lo : u64 0] [hi : u64 n]) #:invariant (and (<= lo hi) (<= hi n))
    (if (>= lo hi)
        -1
        (let* ([mid (+ lo (shr (- hi lo) 1))]
               [mr (field (slice-ref arr mid) rowid)])
          (cond
            [(= mr rowid) (sext i64 mid)]
            [(< mr rowid) (recur (+ mid 1) hi)]
            [else         (recur lo mid)])))))

;; ============================================================================
;; Scalar Function Helpers
;; ============================================================================

(define-fn (vf-eq-ci? [s : (Ref (Slice u8 n))] [n : u64] [lit : (Ref Bytes)]) -> bool #:inline always
  (let-view ([(lb ln) (bytes-slice lit)])
    (and (= n ln)
         (let-view ([sa (sub-slice s 0 n)] [sb (sub-slice lb 0 n)])
           (= (slice-cmp-nocase sa sb n) 0)))))

(define-fn (vf-cell-int [x : i64]) -> SqlResultCell #:inline always
  (SqlResultCell VF_INT #f 0 #f (ValNum #:i x)
                 (vec-into-boxed-slice (vec-new #:types (u8)))))

(define-fn (vf-cell-real [d : f64]) -> SqlResultCell #:inline always
  (if (f-nan? d)
      (sql-null-cell)
      (SqlResultCell VF_FLOAT #f 0 #f (ValNum #:f d)
                     (vec-into-boxed-slice (vec-new #:types (u8))))))

(define-fn (vf-cell-bytes [tag : i32] [b : (Mut Bytes)]) -> SqlResultCell
  (sql-result-buffer tag 0 (replace-field! b data (vec-new #:types (u8)))))

(define-fn (vf-err! [err : (Mut (Slice u8 cap))] [cap : u64] [msg : (Ref Bytes)]) -> i32
  (ext-error! err cap msg))

(define-fn (vf-err-fn! [err : (Mut (Slice u8 cap))] [cap : u64]
                       [pfx : (Ref Bytes)] [fn-name : (Ref (Slice u8 flen))] [flen : u64]
                       [sfx : (Ref Bytes)]) -> i32
  (let ([msg (bytes-with-cap (+ (+ (bytes-len pfx) flen) (bytes-len sfx)))])
    (bytes-append! msg pfx)
    (when (> flen 0) (bytes-append-slice! msg fn-name flen))
    (bytes-append! msg sfx)
    (ext-error! err cap msg)))

(define-fn (vec-parse-metric-arg [v : (Ref SqlResultCell)] [def-m : u8]) -> u8
  (when (= (field v tag) VF_NULL) (return def-m))
  (when (= (field v tag) VF_TEXT)
    (let-view ([(s n) (sql-cell-bytes v)])
      (return
        (slice-match-ci s n
          ["cosine"    VEC_METRIC_COSINE]
          ["l2"        VEC_METRIC_L2]
          ["euclidean" VEC_METRIC_L2]
          ["dot"       VEC_METRIC_DOT]
          ["ip"        VEC_METRIC_DOT]
          ["hamming"   VEC_METRIC_HAMMING]
          [else        def-m]))))
  def-m)

;; Extract raw packed LE f32 bytes into `out`.
;; Returns 0 if NULL, 1 if valid f32 extracted, -1 if invalid.
(define-fn (vec-extract-f32-bytes! [v : (Ref SqlResultCell)] [out : (Mut Bytes)]) -> i32
  (let ([tag (field v tag)])
    (cond
      [(= tag VF_NULL) 0]
      [(= tag VF_BLOB)
       (let-view ([(s n) (sql-cell-bytes v)])
         (if (or (= n 0) (!= (bitand n 3) 0))
             -1
             (begin
               (bytes-clear! out)
               (bytes-append-slice! out s n)
               1)))]
      [(= tag VF_TEXT)
       (let-view ([(s n) (sql-cell-bytes v)])
         (if (= n 0)
             -1
             (let ([pr (vec-parse-json s n)])
               (if (not (field pr ok))
                   -1
                   (let-view ([b (field pr blob)])
                     (let ([blen (bytes-len b)])
                       (if (or (= blen 0) (!= (bitand blen 3) 0))
                           -1
                           (begin
                             (bytes-clear! out)
                             (bytes-append! out b)
                             1))))))))]
      [else -1])))

(define-fn (vec-pure-fn-id [fn-name : (Ref (Slice u8 fn-len))] [fn-len : u64]) -> i32
  (slice-match-ci fn-name fn-len
    ["vec_f32"              1]
    ["vec_to_json"          2]
    ["vec_dims"             3]
    ["vec_norm"             4]
    ["vec_normalize"        5]
    ["vec_f16"              6]
    ["vec_sq8"              7]
    ["vec_bit"              8]
    ["vec_from_f16"         9]
    ["vec_from_sq8"        10]
    ["vec_dot"             11]
    ["vec_distance_cosine" 12]
    ["vec_distance_l2"     13]
    ["vec_distance_dot"    14]
    ["vec_distance_hamming" 15]
    ["vec_distance_sq8"    16]
    ["vec_distance_bit"    17]
    [else                   0]))

;; Zero-copy fast path for 2-arg raw-BLOB pairwise f32 distance/dot functions.
;; Returns 1 if handled directly without allocations, 0 to fall back to general evaluator.
(define-fn (vec-eval-pure-2-fast! [fn-name : (Ref (Slice u8 fn-len))] [fn-len : u64]
                                  [a0 : (Ref SqlResultCell)] [a1 : (Ref SqlResultCell)]
                                  [out : (Mut SqlResultCell)]) -> i32
  (when (< fn-len 7) (return 0))
  (let ([fid (slice-match-ci fn-name fn-len
               ["vec_dot"             11]
               ["vec_distance_cosine" 12]
               ["vec_distance_l2"     13]
               ["vec_distance_dot"    14]
               [else                   0])])
    (when (= fid 0) (return 0))
    (let ([t0 (field a0 tag)] [t1 (field a1 tag)])
      (when (or (= t0 VF_NULL) (= t1 VF_NULL))
        (mut-set! out (sql-null-cell))
        (return 1))
      (when (and (= t0 VF_BLOB) (= t1 VF_BLOB))
        (let-view ([(pa na) (sql-cell-bytes a0)]
                   [(pb nb) (sql-cell-bytes a1)])
          (when (and (> na 0) (= (bitand na 3) 0) (= na nb))
            (let ([d (switch fid
                       [11 (vec-f32-dot pa na pb nb)]
                       [13 (vec-f32-dist pa na pb nb VEC_METRIC_L2)]
                       [14 (vec-f32-dist pa na pb nb VEC_METRIC_DOT)]
                       [else (vec-f32-dist pa na pb nb VEC_METRIC_COSINE)])])
              (mut-set! out (vf-cell-real d))
              (return 1)))))
      0)))

;; ============================================================================
;; Pure Vector SQL Scalar Function Evaluator
;;
;; Returns: 0 = not a pure vector scalar function (fall through to vec_match/rank/distance),
;;          1 = handled OK (`*out` populated),
;;         -1 = error (NUL-terminated message in `err`).
;; ============================================================================

(define-fn (vec-eval-pure-func! [fn-name : (Ref (Slice u8 fn-len))] [fn-len : u64]
                                [args : (Ref (Slice SqlResultCell argc))] [argc : u64]
                                [out : (Mut SqlResultCell)]
                                [err : (Mut (Slice u8 ecap))] [ecap : u64]) -> i32
  (when (= fn-len 0) (return 0))
  (let ([fid (vec-pure-fn-id fn-name fn-len)])
    (when (= fid 0) (return 0))

    ;; 1. `vec_f32(x)` -> packed LE f32 BLOB
    (when (= fid 1)
      (when (!= argc 1)
        (return (vf-err! err ecap (bytes-lit "vec_f32() requires 1 argument"))))
      (let ([vb (bytes-empty)])
        (let ([ex (let-view ([a0 (slice-at args 0)]) (vec-extract-f32-bytes! a0 vb))])
          (when (= ex 0) (mut-set! out (sql-null-cell)) (return 1))
          (when (< ex 0) (return (vf-err! err ecap (bytes-lit "invalid vector literal for vec_f32()"))))
          (mut-set! out (vf-cell-bytes VF_BLOB vb))
          (return 1))))

    ;; 2. `vec_to_json(v)` -> JSON array TEXT
    (when (= fid 2)
      (when (!= argc 1)
        (return (vf-err! err ecap (bytes-lit "vec_to_json() requires 1 argument"))))
      (let ([vb (bytes-empty)])
        (let ([ex (let-view ([a0 (slice-at args 0)]) (vec-extract-f32-bytes! a0 vb))])
          (when (= ex 0) (mut-set! out (sql-null-cell)) (return 1))
          (when (< ex 0) (return (vf-err! err ecap (bytes-lit "invalid vector for vec_to_json()"))))
          (let ([js (let-view ([(s n) (bytes-slice vb)]) (vec-format-json s n))])
            (mut-set! out (vf-cell-bytes VF_TEXT js))
            (return 1)))))

    ;; 3. `vec_dims(v)` -> dimension count (INTEGER)
    (when (= fid 3)
      (when (!= argc 1)
        (return (vf-err! err ecap (bytes-lit "vec_dims() requires 1 argument"))))
      (let-view ([a0 (slice-at args 0)])
        (when (= (field a0 tag) VF_NULL) (mut-set! out (sql-null-cell)) (return 1))
        (when (= (field a0 tag) VF_BLOB)
          (let-view ([(s n) (sql-cell-bytes a0)])
            (when (and (> n 0) (= (bitand n 3) 0))
              (mut-set! out (vf-cell-int (vec-f32-dims n)))
              (return 1))))
        (let ([vb (bytes-empty)])
          (let ([ex (vec-extract-f32-bytes! a0 vb)])
            (when (= ex 0) (mut-set! out (sql-null-cell)) (return 1))
            (when (< ex 0) (return (vf-err! err ecap (bytes-lit "invalid vector for vec_dims()"))))
            (mut-set! out (vf-cell-int (vec-f32-dims (bytes-len vb))))
            (return 1)))))

    ;; 4. `vec_norm(v)` -> L2 norm (REAL)
    (when (= fid 4)
      (when (!= argc 1)
        (return (vf-err! err ecap (bytes-lit "vec_norm() requires 1 argument"))))
      (let-view ([a0 (slice-at args 0)])
        (when (= (field a0 tag) VF_NULL) (mut-set! out (sql-null-cell)) (return 1))
        (when (= (field a0 tag) VF_BLOB)
          (let-view ([(s n) (sql-cell-bytes a0)])
            (when (and (> n 0) (= (bitand n 3) 0))
              (mut-set! out (vf-cell-real (vec-f32-norm s n)))
              (return 1))))
        (let ([vb (bytes-empty)])
          (let ([ex (vec-extract-f32-bytes! a0 vb)])
            (when (= ex 0) (mut-set! out (sql-null-cell)) (return 1))
            (when (< ex 0) (return (vf-err! err ecap (bytes-lit "invalid vector for vec_norm()"))))
            (let ([nm (let-view ([(s n) (bytes-slice vb)]) (vec-f32-norm s n))])
              (mut-set! out (vf-cell-real nm))
              (return 1))))))

    ;; 5. `vec_normalize(v)` -> L2-normalized f32 BLOB
    (when (= fid 5)
      (when (!= argc 1)
        (return (vf-err! err ecap (bytes-lit "vec_normalize() requires 1 argument"))))
      (let ([vb (bytes-empty)])
        (let ([ex (let-view ([a0 (slice-at args 0)]) (vec-extract-f32-bytes! a0 vb))])
          (when (= ex 0) (mut-set! out (sql-null-cell)) (return 1))
          (when (< ex 0) (return (vf-err! err ecap (bytes-lit "invalid vector for vec_normalize()"))))
          (let ([res (let-view ([(s n) (bytes-slice vb)]) (vec-f32-normalize s n))])
            (mut-set! out (vf-cell-bytes VF_BLOB res))
            (return 1)))))

    ;; 6. Quantization encoders: `vec_f16(v)`, `vec_sq8(v)`, `vec_bit(v)`
    (when (and (>= fid 6) (<= fid 8))
      (when (!= argc 1)
        (return (vf-err-fn! err ecap (bytes-lit "") fn-name fn-len (bytes-lit "() requires 1 argument"))))
      (let ([vb (bytes-empty)])
        (let ([ex (let-view ([a0 (slice-at args 0)]) (vec-extract-f32-bytes! a0 vb))])
          (when (= ex 0) (mut-set! out (sql-null-cell)) (return 1))
          (when (< ex 0)
            (return (vf-err-fn! err ecap (bytes-lit "invalid vector for ") fn-name fn-len (bytes-lit "()"))))
          (let ([res (let-view ([(s n) (bytes-slice vb)])
                       (cond
                         [(= fid 6) (vec-f16-encode s n)]
                         [(= fid 7) (vec-sq8-encode s n)]
                         [else      (vec-bit-encode s n)]))])
            (mut-set! out (vf-cell-bytes VF_BLOB res))
            (return 1)))))

    ;; 7. Quantization decoders: `vec_from_f16(b)`, `vec_from_sq8(b)`
    (when (or (= fid 9) (= fid 10))
      (when (!= argc 1)
        (return (vf-err-fn! err ecap (bytes-lit "") fn-name fn-len (bytes-lit "() requires 1 argument"))))
      (let-view ([a0 (slice-at args 0)])
        (when (= (field a0 tag) VF_NULL) (mut-set! out (sql-null-cell)) (return 1))
        (when (!= (field a0 tag) VF_BLOB)
          (return (vf-err-fn! err ecap (bytes-lit "invalid quantized blob for ") fn-name fn-len (bytes-lit "()"))))
        (let-view ([(s n) (sql-cell-bytes a0)])
          (when (= n 0)
            (return (vf-err-fn! err ecap (bytes-lit "invalid quantized blob for ") fn-name fn-len (bytes-lit "()"))))
          (let ([res (if (= fid 9) (vec-f16-decode s n) (vec-sq8-decode s n))])
            (when (= (bytes-len res) 0)
              (return (vf-err-fn! err ecap (bytes-lit "invalid quantized blob for ") fn-name fn-len (bytes-lit "()"))))
            (mut-set! out (vf-cell-bytes VF_BLOB res))
            (return 1)))))

    ;; 8. Pairwise f32 functions: `vec_dot`, `vec_distance_cosine`, `vec_distance_l2`, `vec_distance_dot`
    (when (and (>= fid 11) (<= fid 14))
      (when (!= argc 2)
        (return (vf-err-fn! err ecap (bytes-lit "") fn-name fn-len (bytes-lit "() requires 2 arguments"))))
      (let-view ([a0 (slice-at args 0)] [a1 (slice-at args 1)])
        (when (and (= (field a0 tag) VF_BLOB) (= (field a1 tag) VF_BLOB))
          (let-view ([(pa na) (sql-cell-bytes a0)] [(pb nb) (sql-cell-bytes a1)])
            (when (and (> na 0) (= (bitand na 3) 0) (= na nb))
              (let ([d (switch fid
                         [11 (vec-f32-dot pa na pb nb)]
                         [13 (vec-f32-dist pa na pb nb VEC_METRIC_L2)]
                         [14 (vec-f32-dist pa na pb nb VEC_METRIC_DOT)]
                         [else (vec-f32-dist pa na pb nb VEC_METRIC_COSINE)])])
                (mut-set! out (vf-cell-real d))
                (return 1))))))
      (let ([ab (bytes-empty)]
            [bb (bytes-empty)])
        (let ([ea (let-view ([a0 (slice-at args 0)]) (vec-extract-f32-bytes! a0 ab))]
              [eb (let-view ([a1 (slice-at args 1)]) (vec-extract-f32-bytes! a1 bb))])
          (when (or (= ea 0) (= eb 0)) (mut-set! out (sql-null-cell)) (return 1))
          (when (or (< ea 0) (< eb 0))
            (return (vf-err-fn! err ecap (bytes-lit "invalid vector argument for ") fn-name fn-len (bytes-lit "()"))))
          (let ([alen (bytes-len ab)]
                [blen (bytes-len bb)])
            (when (!= alen blen)
              (let ([msg (bytes-lit "vector dimension mismatch in ")])
                (bytes-append-slice! msg fn-name fn-len)
                (put-lit! msg "(): ")
                (ext-uint! msg (shr alen 2) 1)
                (put-lit! msg " vs ")
                (ext-uint! msg (shr blen 2) 1)
                (return (vf-err! err ecap msg))))
            (let ([d (let-view ([(as an) (bytes-slice ab)]
                                [(bs bn) (bytes-slice bb)])
                       (switch fid
                         [11 (vec-f32-dot as an bs bn)]
                         [13 (vec-f32-dist as an bs bn VEC_METRIC_L2)]
                         [14 (vec-f32-dist as an bs bn VEC_METRIC_DOT)]
                         [else (vec-f32-dist as an bs bn VEC_METRIC_COSINE)]))])
              (mut-set! out (vf-cell-real d))
              (return 1))))))

    ;; 9. `vec_distance_hamming(a, b)` -> exact bit Hamming distance across raw BLOBs
    (when (= fid 15)
      (when (!= argc 2)
        (return (vf-err! err ecap (bytes-lit "vec_distance_hamming() requires 2 arguments"))))
      (let-view ([a0 (slice-at args 0)]
                 [a1 (slice-at args 1)])
        (when (or (= (field a0 tag) VF_NULL) (= (field a1 tag) VF_NULL))
          (mut-set! out (sql-null-cell))
          (return 1))
        (when (or (!= (field a0 tag) VF_BLOB) (!= (field a1 tag) VF_BLOB))
          (return (vf-err! err ecap (bytes-lit "vec_distance_hamming() requires equal-length BLOBs"))))
        (let-view ([(pa na) (sql-cell-bytes a0)]
                   [(pb nb) (sql-cell-bytes a1)])
          (when (!= na nb)
            (return (vf-err! err ecap (bytes-lit "vec_distance_hamming() requires equal-length BLOBs"))))
          (let ([d (if (= na 0) 0.0 (vec-f32-dist pa na pb nb VEC_METRIC_HAMMING))])
            (mut-set! out (vf-cell-int (f64->i64 d)))
            (return 1)))))

    ;; 10. Quantized distance functions: `vec_distance_sq8(a, b [, metric])` / `vec_distance_bit(a, b [, metric])`
    (when (or (= fid 16) (= fid 17))
      (when (or (< argc 2) (> argc 3))
        (return (vf-err-fn! err ecap (bytes-lit "") fn-name fn-len (bytes-lit "() requires 2 or 3 arguments"))))
      (let-view ([a0 (slice-at args 0)]
                 [a1 (slice-at args 1)])
        (when (or (= (field a0 tag) VF_NULL) (= (field a1 tag) VF_NULL))
          (mut-set! out (sql-null-cell))
          (return 1))
        (when (or (!= (field a0 tag) VF_BLOB) (!= (field a1 tag) VF_BLOB))
          (return (vf-err-fn! err ecap (bytes-lit "") fn-name fn-len (bytes-lit "() requires matching quantized vector BLOBs"))))
        (let-view ([(pa na) (sql-cell-bytes a0)]
                   [(pb nb) (sql-cell-bytes a1)])
          (when (or (<= na 16) (!= na nb))
            (return (vf-err-fn! err ecap (bytes-lit "") fn-name fn-len (bytes-lit "() requires matching quantized vector BLOBs"))))
          (let* ([m (if (= argc 3)
                        (let-view ([a2 (slice-at args 2)])
                          (vec-parse-metric-arg a2 VEC_METRIC_COSINE))
                        VEC_METRIC_COSINE)]
                 [d (if (= fid 16)
                        (vec-sq8-dist pa na pb nb m)
                        (vec-bit-dist pa na pb nb m))])
            (mut-set! out (vf-cell-real d))
            (return 1)))))

    0))
