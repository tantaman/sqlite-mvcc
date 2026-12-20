#lang bedrock

;; Compact catalog facts for index selection and streaming compilation.
;; All schema pointers remain in the adapter. In particular, a default
;; value's storage class is enough to decide whether a key is lossless.
(require bedrock/std/vec "../runtime/sql-rows.rkt" "../grammar/sql-parser-ast.rkt" "../runtime/volcano-expr.rkt")
(provide SqlIndexColumn sql-column-lossless? sql-index-coverage sql-index-coverage-pk
         sql-plan-add-column! sql-plan-add-column-sub! sql-plan-set-index!)

(define-struct SqlIndexColumn #:layout c
  [col : i32] [aff : u8] [coll : u8] [desc : bool] [default-tag : u8])

;; BINARY keys preserve these three affinities, except for a default
;; whose representation would be changed by applying the column affinity.
(define-fn (sql-column-lossless? [c : SqlIndexColumn]) -> bool #:inline always
  (let ([a (field c aff)] [tag (zext i32 (field c default-tag))])
    (and (>= (field c col) 0) (< (field c col) 64) (= (field c coll) COLL_BINARY)
         (cond [(= a AFF_INTEGER) (!= tag (BV_TAG_FLOAT))]
               [(= a AFF_REAL) (!= tag (BV_TAG_INT))]
               [(= a AFF_TEXT) (and (!= tag (BV_TAG_INT)) (!= tag (BV_TAG_FLOAT)))]
               [else #f]))))

;; Return all the bits a scan may satisfy without reading the table.
;; Bits beyond its width are don't-cares, including the all-columns
;; sentinel. Repeated columns use their first key, as in covering decode.
(define-fn (sql-index-coverage [cols : (Ref (Slice SqlIndexColumn n))] [n : u64]
                               [width : i32] [pk : i32]) -> u64
  (when (or (> n 16) (< width 0) (> width 64)) (return 0))
  (let* ([one : u64 1]
         [outside : u64 (if (= width 64) 0 (bitnot (- (shl one (zext u64 width)) 1)))]
         [rowid : u64 (if (and (>= pk 0) (< pk width)) (shl one (zext u64 pk)) 0)])
    (loop ([i : u64 0] [seen : u64 0] [mask : u64 (bitor outside rowid)])
      (if (< i n)
          (let* ([c (slice-ref cols i)] [ci (field c col)]
                 [bit : u64 (if (and (>= ci 0) (< ci width)) (shl one (zext u64 ci)) 0)])
            (recur (+! i 1) (bitor seen bit)
                   (if (and (= (bitand seen bit) 0) (sql-column-lossless? c))
                       (bitor mask bit) mask)))
          mask))))

;; Store the actual default values only in the executable plan. Lazy
;; materialization keeps the common all-NULL default vector allocation-free.
(define-fn (sql-plan-add-column-sub! [tm : (Mut BvTableMeta)] [aff : u8] [coll : u8]
                                     [tag : i32] [subtype : u8] [i : i64] [f : f64]
                                     [data : (Ref (Slice u8 n))] [n : u64]) -> bool
  (let ([j (zext u64 (field tm ncols))])
    (when (or (>= j 64) (> n #xffffffff)) (return #f))
    (with-view #:mut ([affs tm -> col-affs] [colls tm -> col-colls])
      (array-set! affs j aff)
      (array-set! colls j coll))
    (let ([first (not (field tm has-defaults))])
      (when (or (not first) (!= tag (BV_TAG_NULL)))
        (set-field! tm has-defaults #t)
        (with-view #:mut ([cells tm -> def-cells] [slab tm -> def-slab])
          (when first
            (for-index ([_k j]) (vec-push! cells (bv-cell-null))))
          (let ([cell (sql-copy-cell! slab tag i f data n)])
            (set-field! cell subtype subtype)
            (vec-push! cells cell)))))
    (set-field! tm ncols (trunc u32 (+! j 1)))
    #t))

(define-fn (sql-plan-add-column! [tm : (Mut BvTableMeta)] [aff : u8] [coll : u8]
                               [tag : i32] [i : i64] [f : f64]
                               [data : (Ref (Slice u8 n))] [n : u64]) -> bool
  (sql-plan-add-column-sub! tm aff coll tag 0 i f data n))

(define-fn (sql-index-coverage-pk [cols : (Ref (Slice SqlIndexColumn n))] [n : u64]
                                  [pk-cols : (Ref (Slice SqlIndexColumn npk))] [npk : u64]
                                  [width : i32] [pk : i32]) -> u64
  (when (or (> n 16) (> npk 16) (< width 0) (> width 64)) (return 0))
  (let* ([one : u64 1]
         [outside : u64 (if (= width 64) 0 (bitnot (- (shl one (zext u64 width)) 1)))]
         [rowid : u64 (if (and (>= pk 0) (< pk width)) (shl one (zext u64 pk)) 0)])
    (var [seen : u64 0])
    (var [mask : u64 (bitor outside rowid)])
    (for-index ([i n])
      (let* ([c (slice-ref cols i)] [ci (field c col)]
             [bit : u64 (if (and (>= ci 0) (< ci width)) (shl one (zext u64 ci)) 0)])
        (when (and (= (bitand seen bit) 0) (sql-column-lossless? c))
          (set! mask (bitor mask bit)))
        (set! seen (bitor seen bit))))
    (for-index ([k npk])
      (let* ([c (slice-ref pk-cols k)] [ci (field c col)]
             [bit : u64 (if (and (>= ci 0) (< ci width)) (shl one (zext u64 ci)) 0)])
        (when (and (= (bitand seen bit) 0) (sql-column-lossless? c))
          (set! mask (bitor mask bit)))
        (set! seen (bitor seen bit))))
    mask))

(define-fn (sql-plan-set-index! [tm : (Ref BvTableMeta)] [im : (Mut BvIdxMeta)]
                               [id : i32] [cols : (Ref (Slice SqlIndexColumn n))] [n : u64]) -> bool
  (let ([width (zext i32 (field tm ncols))])
    (when (or (< id 0) (<= width 0) (= n 0) (> n 16)) (return #f))
    (let* ([without (field tm without-rowid)]
           [cid (field tm clustered-idx-id)]
           [is-cpk (and without (>= cid 0) (= id cid))])
      (set-field! im index-id (zext u32 id))
      (set-field! im ncols (trunc u32 n))
      (set-field! im without-rowid without)
      (set-field! im is-clustered-pk is-cpk)
      (set-field! im clustered-idx-id cid)
      (set-field! im n-pk-cols 0)
      (if is-cpk
          (set-field! im coverage 0)
          (if without
              (let ([npk (min (zext u64 (field tm n-pk-cols)) 16)]
                    [pcols (array-repeat (SqlIndexColumn -1 0 0 #f 0) 16)])
                (set-field! im n-pk-cols (trunc u32 npk))
                (for-index ([k npk])
                  (let* ([ci (array-ref (field tm pk-cols) k)]
                         [aff (if (and (>= ci 0) (< ci 64))
                                  (array-ref (field tm col-affs) (zext u64 ci)) 0)]
                         [coll (array-ref (field tm pk-colls) k)]
                         [d (!= (array-ref (field tm pk-desc) k) 0)]
                         [dtag : u8
                               (if (and (field tm has-defaults) (>= ci 0))
                                   (with-view ([defs tm -> def-cells])
                                     (vec-with-ref defs (zext u64 ci)
                                       (lambda (dc) (trunc u8 (field dc tag))) (trunc u8 0)))
                                   (trunc u8 0))])
                    (with-view #:mut ([pi im -> pk-cols] [pa im -> pk-affs] [pd im -> pk-desc])
                      (array-set! pi k ci)
                      (array-set! pa k aff)
                      (array-set! pd k (if d 1 0)))
                    (array-set! pcols k (SqlIndexColumn ci aff coll d dtag))))
                (let-view ([all (array-slice pcols)] [ps (sub-slice all 0 npk)])
                  (set-field! im coverage (sql-index-coverage-pk cols n ps npk width -1))))
              (set-field! im coverage (sql-index-coverage cols n width (field tm int-pk-col)))))
      (for-index ([k n])
        (let ([col (slice-ref cols k)])
          (when (>= (field col coll) 3) (return #f))
          (with-view #:mut ([ids im -> col-idxs] [affs im -> col-affs]
                            [colls im -> colls] [desc im -> desc])
            (array-set! ids k (field col col))
            (array-set! affs k (field col aff))
            (array-set! colls k (field col coll))
            (array-set! desc k (if (field col desc) 1 0)))))
      #t)))
