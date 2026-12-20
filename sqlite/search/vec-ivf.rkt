#lang bedrock

;; 0-Unsafe, Z3-Verified CoW IVF-SQ8 / IVF-RaBitQ Approximate Vector Index (`sqlite/vec-ivf.rkt`).
;;
;; Format-5 `IndexSlot` (`(Shared KBNode)`) key namespace (zero on-disk format changes):
;;   - `0x10 | be32(chunk_id)`                  -> 16B header + LE `f32` centroids (<= 3.5 KiB chunks)
;;   - `0x11 | be32(cid) | ordered_be64(rowid)` -> incremental cluster entry (or 0-byte tombstone for `0x12`)
;;   - `0x12 | be32(cid) | be32(block_id)`      -> packed contiguous block (<= 3.5 KiB) of `[rowid:i64][len:u32][code]`
;;   - `0x13 | ordered_be64(rowid)`             -> `rowid` slot = `(cid << 1) | packed_bit` (reverse map)
;;   - `0x14 | ordered_be64(rowid)`             -> unclustered delta tier (pre-training inserts; exact scanned)
;;
;; Properties:
;;   - 100% safe Bedrock, zero `libm`, native + wasm32/wasm64 verified by Z3
;;   - Zero shared-counter contention: disjoint concurrent writers write disjoint keys -> 0 SSI conflicts
;;   - Deterministic k-means++ initialization + spherical/Euclidean Lloyd centroid trainer
;;   - Zero-copy SIMD scoring directly over packed `0x12` cluster blocks
;;   - Parallel S3/R2 cluster prefetch via `kbtree-prefetch-range-cached` (2-pass pipelining)

(require bedrock/std/vec
         bedrock/std/hashmap
         "../common/bytes.rkt"
         "../storage/kbtree.rkt"
         "../storage/mvcc.rkt"
         "vec.rkt")

(provide VEC_TAG_CENTROIDS
         VEC_TAG_CLUSTER_INC
         VEC_TAG_CLUSTER_BLK
         VEC_TAG_REVMAP
         VEC_IVF_MAGIC
         IvfCentroids
         IvfBuilder
         IvfStats
         ivf-builder-new
         ivf-builder-add!
         ivf-builder-finish-tx!
         ivf-builder-finish-kbtree
         vec-ivf-tx-insert!
         vec-ivf-tx-delete!
         vec-search-ivf-kbtree
         vec-search-ivf-tx
         vec-search-ivf-engine
         vec-ivf-stats-tx
         vec-ivf-stats-engine)

;; ============================================================================
;; Constants & Data Structures
;; ============================================================================

(define-const VEC_TAG_CENTROIDS   : u8 #x10)
(define-const VEC_TAG_CLUSTER_INC : u8 #x11)
(define-const VEC_TAG_CLUSTER_BLK : u8 #x12)
(define-const VEC_TAG_REVMAP      : u8 #x13)
(define-const VEC_IVF_MAGIC       : u32 #x56495646) ;; "VIVF"
(define-const VEC_IVF_CHUNK_MAX   : u64 3584)

(define-struct IvfCentroids #:layout c
  [valid   : bool]
  [metric  : u8]
  [quant   : u8]
  [dims    : u32]
  [n-lists : u32]
  [data    : Bytes]) ;; `n-lists * dims * 4` raw LE f32 bytes

(define-struct IvfBuilder #:layout c
  [dims      : u32]
  [req-lists : u32]
  [metric    : u8]
  [quant     : u8]
  [rowids    : (Vec i64)]
  [raw-vecs  : Bytes]) ;; flat contiguous arena: `count * dims * 4` bytes

(define-struct IvfStats #:layout c
  [n-centroids : u32]
  [n-clustered : u64]
  [n-delta     : u64])

;; ============================================================================
;; 1. Key Codecs (`0x10` .. `0x14`) & Hash Helpers
;; ============================================================================

(define-fn (ivf-hash-i64 [k : (Ref i64)]) -> u64
  #:inline always
  (let* ([x0 (zext u64 (deref k))]
         [x1 (* (bitxor x0 (shr x0 30)) #xBF58476D1CE4E5B9)]
         [x2 (* (bitxor x1 (shr x1 27)) #x94D049BB133111EB)])
    (bitxor x2 (shr x2 31))))

(define-fn (ivf-eq-i64 [a : (Ref i64)] [b : (Ref i64)]) -> bool
  #:inline always
  (= (deref a) (deref b)))

(define-fn (ivf-make-centroid-key [chunk-id : u32]) -> Bytes
  (let ([out (bytes-with-cap 5)])
    (bytes-push! out VEC_TAG_CENTROIDS)
    (bytes-push-be-u32! out chunk-id)
    out))

(define-fn (ivf-make-centroid-lo) -> Bytes
  (bytes-from-u8 VEC_TAG_CENTROIDS))

(define-fn (ivf-make-centroid-hi) -> Bytes
  (bytes-from-u8 (+ VEC_TAG_CENTROIDS 1)))

(define-fn (ivf-make-inc-key [cid : u32] [rowid : i64]) -> Bytes
  (let ([out (bytes-with-cap 13)])
    (bytes-push! out VEC_TAG_CLUSTER_INC)
    (bytes-push-be-u32! out cid)
    (bytes-push-be-u64! out (vec-order-rowid rowid))
    out))

(define-fn (ivf-make-inc-lo [cid : u32]) -> Bytes
  (let ([out (bytes-with-cap 5)])
    (bytes-push! out VEC_TAG_CLUSTER_INC)
    (bytes-push-be-u32! out cid)
    out))

(define-fn (ivf-make-inc-hi [cid : u32]) -> Bytes
  (let ([out (bytes-with-cap 13)])
    (bytes-push! out VEC_TAG_CLUSTER_INC)
    (bytes-push-be-u32! out cid)
    (bytes-push-be-u64! out #xFFFFFFFFFFFFFFFF)
    out))

(define-fn (ivf-make-blk-key [cid : u32] [blk-id : u32]) -> Bytes
  (let ([out (bytes-with-cap 9)])
    (bytes-push! out VEC_TAG_CLUSTER_BLK)
    (bytes-push-be-u32! out cid)
    (bytes-push-be-u32! out blk-id)
    out))

(define-fn (ivf-make-blk-lo [cid : u32]) -> Bytes
  (let ([out (bytes-with-cap 5)])
    (bytes-push! out VEC_TAG_CLUSTER_BLK)
    (bytes-push-be-u32! out cid)
    out))

(define-fn (ivf-make-blk-hi [cid : u32]) -> Bytes
  (let ([out (bytes-with-cap 9)])
    (bytes-push! out VEC_TAG_CLUSTER_BLK)
    (bytes-push-be-u32! out cid)
    (bytes-push-be-u32! out #xFFFFFFFF)
    out))

(define-fn (ivf-make-rev-key [rowid : i64]) -> Bytes
  (let ([out (bytes-with-cap 9)])
    (bytes-push! out VEC_TAG_REVMAP)
    (bytes-push-be-u64! out (vec-order-rowid rowid))
    out))

(define-fn (ivf-make-rev-lo) -> Bytes
  (bytes-from-u8 VEC_TAG_REVMAP))

(define-fn (ivf-make-rev-hi) -> Bytes
  (bytes-from-u8 (+ VEC_TAG_REVMAP 1)))

(define-fn (ivf-make-delta-lo) -> Bytes
  (bytes-from-u8 VEC_TAG_DELTA))

(define-fn (ivf-make-delta-hi) -> Bytes
  (bytes-from-u8 (+ VEC_TAG_DELTA 1)))

;; ============================================================================
;; 2. Centroid Serialization, Loading & Routing
;; ============================================================================

(define-fn (ivf-centroids-empty) -> IvfCentroids
  (IvfCentroids #f 0 0 0 0 (bytes-empty)))

;; Pack `[16B header][centroid f32 bytes]` into a single `Bytes` blob.
(define-fn (ivf-encode-centroid-blob [ct : (Ref IvfCentroids)]) -> Bytes
  (let* ([dlen (with-view ([d (field ct data)]) (bytes-len d))]
         [out  (bytes-with-cap (+ 16 dlen))])
    (bytes-push-le-u32! out VEC_IVF_MAGIC)
    (bytes-push-le-u32! out (field ct dims))
    (bytes-push-le-u32! out (field ct n-lists))
    (bytes-push! out (field ct metric))
    (bytes-push! out (field ct quant))
    (bytes-push! out 0)
    (bytes-push! out 0)
    (with-view ([d (field ct data)])
      (bytes-append! out d))
    out))

(define-fn (ivf-decode-centroid-blob [raw : (Ref Bytes)]) -> IvfCentroids
  (bytes-with-slice #:types (IvfCentroids) raw
    (lambda ([s : (Ref (Slice u8 n))] [n : u64])
      (if (< n 16)
          (ivf-centroids-empty)
          (let* ([magic  (load-le u32 s 0)]
                 [dims   (load-le u32 s 4)]
                 [nlists (load-le u32 s 8)]
                 [metric (slice-ref s 12)]
                 [quant  (slice-ref s 13)]
                 [expect (* (* (zext u64 nlists) (zext u64 dims)) 4)])
            (if (or (!= magic VEC_IVF_MAGIC)
                    (= dims 0)
                    (= nlists 0)
                    (!= (- n 16) expect))
                (ivf-centroids-empty)
                (let ([data (bytes-sub-copy raw 16 expect)])
                  (IvfCentroids #t metric quant dims nlists data))))))))

(define-fn (ivf-load-centroids-kbtree [tree : (Ref (Shared KBNode))]) -> IvfCentroids
  (let ([lo  (ivf-make-centroid-lo)]
        [hi  (ivf-make-centroid-hi)]
        [buf (bytes-empty)])
    (handle
      (kbtree-scan-range tree lo hi)
      [(KTrackRange _l _h) (void)]
      [(KEmitKv _k _rid val)
       (when (> (bytes-len val) 0)
         (bytes-append! buf val))])
    (ivf-decode-centroid-blob buf)))

(define-fn (ivf-load-centroids-tx [tx : (Mut TxState)] [index-id : u32]) -> IvfCentroids
  #:effects (TableNotFound)
  (let ([lo  (ivf-make-centroid-lo)]
        [hi  (ivf-make-centroid-hi)]
        [buf (bytes-empty)])
    (handle
      (tx-idx-scan-range tx index-id lo hi)
      [(KEmitKv _k _rid val)
       (when (> (bytes-len val) 0)
         (bytes-append! buf val))])
    (ivf-decode-centroid-blob buf)))

(define-fn (ivf-load-centroids-engine [eng : (Ref DbEngine)] [index-id : u32]) -> IvfCentroids
  #:effects (TableNotFound)
  (let ([lo  (ivf-make-centroid-lo)]
        [hi  (ivf-make-centroid-hi)]
        [buf (bytes-empty)])
    (handle
      (db-engine-idx-scan-range-fast eng index-id lo hi)
      [(KEmitKv _k _rid val)
       (when (> (bytes-len val) 0)
         (bytes-append! buf val))])
    (ivf-decode-centroid-blob buf)))

;; Find the single nearest centroid ID for raw LE `f32` slice `q` (`dims * 4` bytes).
(define-fn (ivf-nearest-centroid-slice [ct : (Ref IvfCentroids)]
                                       [q : (Ref (Slice u8 qn))] [qn : u64]) -> u32
  (let* ([dims   (zext u64 (field ct dims))]
         [nlists (zext u64 (field ct n-lists))]
         [stride (* dims 4)]
         [metric (field ct metric)])
    (if (or (= dims 0) (= nlists 0) (< qn stride))
        0
        (with-view ([cd (field ct data)])
          (bytes-with-slice #:types (u32) cd
            (lambda ([cs : (Ref (Slice u8 cn))] [cn : u64])
              (let ([max-c (min nlists (if (> stride 0) (/ cn stride) 0))])
                (if (= max-c 0)
                    0
                    (loop ([c : u64 0] [best-c : u64 0] [best-d : f64 1.0e308])
                          #:invariant (<= c max-c)
                      (if (< c max-c)
                          (let* ([off (* c stride)]
                                 [d   (if (and (<= off cn) (>= (- cn off) stride))
                                          (let-view ([cv (sub-slice cs off stride)])
                                            (vec-f32-dist q qn cv stride metric))
                                          1.0e308)])
                            (if (f< d best-d)
                                (recur (+ c 1) c d)
                                (recur (+ c 1) best-c best-d)))
                          (trunc u32 best-c)))))))))))

;; Select top `nprobe` closest centroid IDs (ordered closest-first) using `VecHit` max-heap.
(define-fn (ivf-top-nprobe-centroids [ct : (Ref IvfCentroids)]
                                     [q : (Ref Bytes)]
                                     [nprobe : u64]) -> (Vec u32)
  (let* ([dims   (zext u64 (field ct dims))]
         [nlists (zext u64 (field ct n-lists))]
         [stride (* dims 4)]
         [metric (field ct metric)]
         [np     (min nprobe nlists)])
    (if (or (= dims 0) (= np 0) (< (bytes-len q) stride))
        (vec-new #:types (u32))
        (let ([heap (vec-with-cap #:types (VecHit) np)])
          (bytes-with-slice #:types (Unit) q
            (lambda ([qs : (Ref (Slice u8 qn))] [qn : u64])
              (with-view ([cd (field ct data)])
                (bytes-with-slice #:types (Unit) cd
                  (lambda ([cs : (Ref (Slice u8 cn))] [cn : u64])
                    (let ([max-c (min nlists (if (> stride 0) (/ cn stride) 0))])
                      (loop ([c : u64 0]) #:invariant (<= c max-c)
                        (when (< c max-c)
                          (let ([off (* c stride)])
                            (when (and (<= off cn) (>= (- cn off) stride))
                              (let ([d (let-view ([cv (sub-slice cs off stride)])
                                         (vec-f32-dist qs qn cv stride metric))])
                                (vec-heap-push! heap np (zext i64 c) d))))
                          (recur (+ c 1))))))))))
          (vec-heap-sort-asc! heap)
          (let* ([m   (vec-len heap)]
                 [out (vec-with-cap #:types (u32) m)])
            (vec-with-slice #:types (VecHit Unit) heap
              (lambda ([hs : (Ref (Slice VecHit hn))] [hn : u64])
                (loop ([i : u64 0]) #:invariant (<= i hn)
                  (when (< i hn)
                    (let ([cid (with-view ([h hs -> (slice-at i)]) (trunc u32 (field h rowid)))])
                      (vec-push! out cid))
                    (recur (+ i 1))))))
            out)))))

(define-fn (ivf-default-nprobe [n-lists : u32] [req-nprobe : u32]) -> u64
  (let ([nl (zext u64 n-lists)])
    (cond
      [(= nl 0) 0]
      [(> req-nprobe 0) (min (zext u64 req-nprobe) nl)]
      [else
       (let* ([sq (f64->u64 (f+ (vec-sqrt (u64->f64 nl)) 0.999999))]
              [np (if (> sq 8) sq 8)])
         (min np nl))])))

;; ============================================================================
;; 3. Deterministic K-Means++ & Lloyd Centroid Trainer (0-Unsafe, Freestanding)
;; ============================================================================

(define-fn (ivf-xorshift64 [state : u64]) -> u64
  #:inline always
  (let* ([x1 (bitxor state (shl state 13))]
         [x2 (bitxor x1 (shr x1 7))]
         [x3 (bitxor x2 (shl x2 17))])
    (if (= x3 0) #x9E3779B97F4A7C15 x3)))

;; Squared Euclidean distance between two `f32` slices of equal length `stride` (`dims * 4`).
(define-fn (ivf-f32-l2-sq [a : (Ref (Slice u8 na))] [na : u64]
                          [b : (Ref (Slice u8 nb))] [nb : u64]) -> f64
  (let ([nbytes (min na nb)]
        [vz     (simd-splat (Simd f64 4) 0.0)])
    (loop ([off : u64 0] [vacc : (Simd f64 4) vz]) #:invariant (<= off nbytes)
      (if (>= (- nbytes off) 16)
          (let* ([va   (simd-make (Simd f64 4)
                         (vec-f32-bits->f64 (load-le u32 a off))
                         (vec-f32-bits->f64 (load-le u32 a (+ off 4)))
                         (vec-f32-bits->f64 (load-le u32 a (+ off 8)))
                         (vec-f32-bits->f64 (load-le u32 a (+ off 12))))]
                 [vb   (simd-make (Simd f64 4)
                         (vec-f32-bits->f64 (load-le u32 b off))
                         (vec-f32-bits->f64 (load-le u32 b (+ off 4)))
                         (vec-f32-bits->f64 (load-le u32 b (+ off 8)))
                         (vec-f32-bits->f64 (load-le u32 b (+ off 12))))]
                 [diff (simd-sub va vb)])
            (recur (+ off 16) (simd-add vacc (simd-mul diff diff))))
          (let ([base (f+ (f+ (simd-extract vacc 0) (simd-extract vacc 1))
                          (f+ (simd-extract vacc 2) (simd-extract vacc 3)))])
            (loop ([j : u64 off] [acc : f64 base]) #:invariant (<= j nbytes)
              (if (>= (- nbytes j) 4)
                  (let ([diff (f- (vec-f32-bits->f64 (load-le u32 a j))
                                  (vec-f32-bits->f64 (load-le u32 b j)))])
                    (recur (+ j 4) (f+ acc (f* diff diff))))
                  acc)))))))

;; Copy one `f32` vector of length `stride` from `src[src-off..]` to `dst[dst-off..]`,
;; optionally L2-normalizing if `norm?` is `#t`.
(define-fn (ivf-copy-vec! [dst : (Mut Bytes)] [dst-off : u64]
                          [src : (Ref Bytes)] [src-off : u64]
                          [dims : u64] [norm? : bool]) -> Unit
  (when (and (> dims 0) (<= dims 65536))
    (let ([stride (* dims 4)])
      (bytes-with-slice #:types (Unit) src
        (lambda ([ss : (Ref (Slice u8 sn))] [sn : u64])
          (when (and (<= src-off sn) (>= (- sn src-off) stride))
            (let-view ([src-sub (sub-slice ss src-off stride)])
              (let ([inv (if norm?
                             (let* ([nsq (loop ([bo : u64 0] [acc : f64 0.0]) #:invariant (<= bo stride)
                                           (if (>= (- stride bo) 4)
                                               (let ([v (vec-finite-f64 (vec-f32-bits->f64 (load-le u32 src-sub bo)))])
                                                 (recur (+ bo 4) (f+ acc (f* v v))))
                                               acc))]
                                    [nm  (vec-sqrt nsq)])
                               (if (and (vec-f64-finite? nm) (f> nm 0.0)) (f/ 1.0 nm) 0.0))
                             1.0)])
                (bytes-with-mut-slice #:types (Unit) dst
                  (lambda ([ds : (Mut (Slice u8 dn))] [dn : u64])
                    (when (and (<= dst-off dn) (>= (- dn dst-off) stride))
                      (let-view #:mut ([dst-sub (sub-slice ds dst-off stride)])
                        (loop ([bo : u64 0]) #:invariant (<= bo stride)
                          (when (>= (- stride bo) 4)
                            (let ([v (vec-finite-f64 (vec-f32-bits->f64 (load-le u32 src-sub bo)))])
                              (store-le! u32 dst-sub bo
                                         (vec-f64->f32-bits (if norm? (f* v inv) v))))
                            (recur (+ bo 4))))))))))))))))

(define-fn (ivf-auto-lists [n : u64] [req : u32]) -> u32
  (cond
    [(= n 0) 0]
    [(> req 0)
     (let ([cl (min (zext u64 req) n)])
       (trunc u32 (min cl 4096)))]
    [else
     (let* ([sq  (f64->u64 (f+ (vec-sqrt (u64->f64 n)) 0.999999))]
            [cl1 (if (< sq 1) 1 sq)]
            [cl2 (min cl1 n)])
       (trunc u32 (min cl2 1024)))]))

(define-fn (ivf-builder-new [dims : u32] [req-lists : u32]
                            [metric : u8] [quant : u8]) -> IvfBuilder
  (IvfBuilder dims req-lists metric quant (vec-new #:types (i64)) (bytes-empty)))

;; Append a row's raw LE `f32` vector (`dims * 4` bytes) to the builder.
(define-fn (ivf-builder-add! [b : (Mut IvfBuilder)] [rowid : i64]
                             [raw-f32 : (Ref Bytes)]) -> bool
  (let ([expect (* (zext u64 (field b dims)) 4)])
    (if (or (= (field b dims) 0) (!= (bytes-len raw-f32) expect))
        #f
        (begin
          (with-view #:mut ([rids (field b rowids)]) (vec-push! rids rowid))
          (with-view #:mut ([rv   (field b raw-vecs)]) (bytes-append! rv raw-f32))
          #t))))

;; Train `n-lists` centroids from `b` via deterministic k-means++ + 10 Lloyd iterations.
(define-fn (ivf-train-centroids [b : (Ref IvfBuilder)]) -> IvfCentroids
  (let* ([n      (with-view ([rids (field b rowids)]) (vec-len rids))]
         [dims   (zext u64 (field b dims))]
         [stride (* dims 4)]
         [metric (field b metric)]
         [quant  (field b quant)]
         [norm?  (= metric VEC_METRIC_COSINE)]
         [nl32   (ivf-auto-lists n (field b req-lists))]
         [nl     (zext u64 nl32)])
    (if (or (= n 0) (= dims 0) (= nl 0))
        (ivf-centroids-empty)
        ;; 1. Build deterministic strided training sample (at most max(nl*32, 2048) vectors)
        (let* ([cap-t     (max (* nl 32) 2048)]
               [ntrain    (min n cap-t)]
               [train-buf (bytes-zeroed (* ntrain stride))]
               [cents     (bytes-zeroed (* nl stride))])
          (with-view ([all-v (field b raw-vecs)])
            (loop ([s : u64 0]) #:invariant (<= s ntrain)
              (when (< s ntrain)
                (let ([src-idx (/ (* s n) ntrain)])
                  (ivf-copy-vec! train-buf (* s stride) all-v (* src-idx stride) dims norm?))
                (recur (+ s 1)))))
          ;; 2. Deterministic k-means++ seeding
          (let ([min-d2 (vec-with-cap #:types (f64) ntrain)])
            (loop ([s : u64 0]) #:invariant (<= s ntrain)
              (when (< s ntrain)
                (vec-push! min-d2 1.0e308)
                (recur (+ s 1))))
            ;; Centroid 0 = training sample 0
            (ivf-copy-vec! cents 0 train-buf 0 dims #f)
            (var [rng : u64 #x9E3779B97F4A7C15])
            (loop ([c : u64 1]) #:invariant (<= c nl)
              (when (< c nl)
                ;; Update min_d2 against centroid `c - 1`
                (let* ([prev-off (* (- c 1) stride)]
                       [tot-d2 : f64
                       (bytes-with-slice #:types (f64) train-buf
                         (lambda ([ts : (Ref (Slice u8 tn))] [tn : u64])
                           (bytes-with-slice #:types (f64) cents
                             (lambda ([cs : (Ref (Slice u8 cn))] [cn : u64])
                               (vec-with-mut-slice #:types (f64 f64) min-d2
                                 (lambda ([ds : (Mut (Slice f64 dn))] [dn : u64])
                                   (let ([lim (min ntrain dn)])
                                     (loop ([s : u64 0] [sum : f64 0.0]) #:invariant (<= s lim)
                                       (if (< s lim)
                                           (let* ([soff (* s stride)]
                                                  [oldd (slice-ref ds s)]
                                                  [d2   (if (and (<= soff tn) (>= (- tn soff) stride)
                                                                 (<= prev-off cn) (>= (- cn prev-off) stride))
                                                            (let-view ([tv (sub-slice ts soff stride)]
                                                                       [cv (sub-slice cs prev-off stride)])
                                                              (ivf-f32-l2-sq tv stride cv stride))
                                                            oldd)]
                                                  [nd   (if (f< d2 oldd) d2 oldd)])
                                             (slice-set! ds s nd)
                                             (recur (+ s 1) (f+ sum nd)))
                                           sum)))))))))])
                  ;; Draw next centroid proportional to D^2
                  (set! rng (ivf-xorshift64 rng))
                  (let* ([u01    (f/ (u64->f64 (shr rng 11)) 9007199254740992.0)]
                         [target (f* u01 tot-d2)]
                         [pick : u64
                          (if (or (not (vec-f64-finite? tot-d2)) (f<= tot-d2 0.0))
                              (rem c ntrain)
                              (vec-with-slice #:types (f64 u64) min-d2
                                (lambda ([ds : (Ref (Slice f64 dn))] [dn : u64])
                                  (let ([lim (min ntrain dn)])
                                    (loop ([s : u64 0] [acc : f64 0.0]) #:invariant (<= s lim)
                                      (if (< s lim)
                                          (let ([a2 (f+ acc (slice-ref ds s))])
                                            (if (f>= a2 target) s (recur (+ s 1) a2)))
                                          (if (> lim 0) (- lim 1) 0)))))))])
                    (ivf-copy-vec! cents (* c stride) train-buf (* pick stride) dims #f)))
                (recur (+ c 1))))

            ;; 3. Lloyd iterations (up to 10 iterations, early exit on convergence)
            (let ([assign (vec-with-cap #:types (u32) ntrain)]
                  [adist  (vec-with-cap #:types (f64) ntrain)]
                  [counts (vec-with-cap #:types (u64) nl)]
                  [sums   (vec-with-cap #:types (f64) (* nl dims))])
              (loop ([s : u64 0]) #:invariant (<= s ntrain)
                (when (< s ntrain)
                  (vec-push! assign #xFFFFFFFF)
                  (vec-push! adist 0.0)
                  (recur (+ s 1))))
              (loop ([c : u64 0]) #:invariant (<= c nl)
                (when (< c nl)
                  (vec-push! counts 0)
                  (recur (+ c 1))))
              (let ([tot-f (* nl dims)])
                (loop ([k : u64 0]) #:invariant (<= k tot-f)
                  (when (< k tot-f)
                    (vec-push! sums 0.0)
                    (recur (+ k 1)))))

              (loop ([iter : u64 0]) #:invariant (<= iter 10)
                (when (< iter 10)
                  ;; E-step: assign each sample to nearest centroid
                  (let ([changed : u64
                         (bytes-with-slice #:types (u64) train-buf
                           (lambda ([ts : (Ref (Slice u8 tn))] [tn : u64])
                             (bytes-with-slice #:types (u64) cents
                               (lambda ([cs : (Ref (Slice u8 cn))] [cn : u64])
                                 (vec-with-mut-slice #:types (u32 u64) assign
                                   (lambda ([as : (Mut (Slice u32 an))] [an : u64])
                                     (vec-with-mut-slice #:types (f64 u64) adist
                                       (lambda ([ds : (Mut (Slice f64 dn))] [dn : u64])
                                         (let ([lim (min ntrain (min an dn))])
                                           (loop ([s : u64 0] [ch : u64 0]) #:invariant (<= s lim)
                                             (if (< s lim)
                                                 (let ([soff (* s stride)])
                                                   (if (and (<= soff tn) (>= (- tn soff) stride))
                                                       (let-view ([tv (sub-slice ts soff stride)])
                                                         (var [bc : u64 0])
                                                         (var [bd : f64 1.0e308])
                                                         (loop ([c : u64 0]) #:invariant (<= c nl)
                                                           (when (< c nl)
                                                             (let ([coff (* c stride)])
                                                               (when (and (<= coff cn) (>= (- cn coff) stride))
                                                                 (let ([d (let-view ([cv (sub-slice cs coff stride)])
                                                                            (ivf-f32-l2-sq tv stride cv stride))])
                                                                   (when (f< d bd)
                                                                     (set! bd d)
                                                                     (set! bc c)))))
                                                             (recur (+ c 1))))
                                                         (let* ([old-a (slice-ref as s)]
                                                                [bc32  (trunc u32 bc)]
                                                                [ch2   (if (!= old-a bc32) (+ ch 1) ch)])
                                                           (slice-set! as s bc32)
                                                           (slice-set! ds s bd)
                                                           (recur (+ s 1) ch2)))
                                                       (recur (+ s 1) ch)))
                                                 ch)))))))))))])
                    ;; Zero sums & counts
                    (vec-with-mut-slice #:types (u64 Unit) counts
                      (lambda ([ks : (Mut (Slice u64 kn))] [kn : u64])
                        (loop ([c : u64 0]) #:invariant (<= c kn)
                          (when (< c kn) (slice-set! ks c 0) (recur (+ c 1))))))
                    (vec-with-mut-slice #:types (f64 Unit) sums
                      (lambda ([ss : (Mut (Slice f64 sn))] [sn : u64])
                        (loop ([k : u64 0]) #:invariant (<= k sn)
                          (when (< k sn) (slice-set! ss k 0.0) (recur (+ k 1))))))
                    ;; M-step accumulate
                    (bytes-with-slice #:types (Unit) train-buf
                      (lambda ([ts : (Ref (Slice u8 tn))] [tn : u64])
                        (vec-with-slice #:types (u32 Unit) assign
                          (lambda ([as : (Ref (Slice u32 an))] [an : u64])
                            (vec-with-mut-slice #:types (u64 Unit) counts
                              (lambda ([ks : (Mut (Slice u64 kn))] [kn : u64])
                                (vec-with-mut-slice #:types (f64 Unit) sums
                                  (lambda ([ss : (Mut (Slice f64 sn))] [sn : u64])
                                    (let ([lim (min ntrain an)])
                                      (loop ([s : u64 0]) #:invariant (<= s lim)
                                        (when (< s lim)
                                          (let ([cid  (zext u64 (slice-ref as s))]
                                                [soff (* s stride)])
                                            (when (and (< cid kn)
                                                       (<= soff tn) (>= (- tn soff) stride))
                                              (slice-set! ks cid (+ (slice-ref ks cid) 1))
                                              (let ([base (* cid dims)])
                                                (when (and (<= base sn) (>= (- sn base) dims))
                                                  (let-view ([t-sub (sub-slice ts soff stride)])
                                                    (let-view #:mut ([s-sub (sub-slice ss base dims)])
                                                      (loop ([d : u64 0] [bo : u64 0])
                                                            #:invariant (and (<= d dims) (<= bo stride))
                                                        (when (and (< d dims) (>= (- stride bo) 4))
                                                          (let ([v (vec-f32-bits->f64 (load-le u32 t-sub bo))])
                                                            (slice-set! s-sub d (f+ (slice-ref s-sub d) v)))
                                                          (recur (+ d 1) (+ bo 4))))))))))
                                          (recur (+ s 1)))))))))))))
                    ;; M-step write new centroids (+ empty-cluster recovery + optional cosine normalization)
                    (loop ([c : u64 0]) #:invariant (<= c nl)
                      (when (< c nl)
                        (let ([cnt (vec-with-ref #:types (u64 u64) counts c (lambda ([r : (Ref u64)]) (deref r)) 0)])
                          (if (= cnt 0)
                              ;; Re-seed empty cluster to farthest training sample
                              (let ([far-s : u64
                                     (vec-with-mut-slice #:types (f64 u64) adist
                                       (lambda ([ds : (Mut (Slice f64 dn))] [dn : u64])
                                         (let ([lim (min ntrain dn)])
                                           (var [bi : u64 0])
                                           (var [bd : f64 -1.0])
                                           (loop ([s : u64 0]) #:invariant (<= s lim)
                                             (when (< s lim)
                                               (let ([d (slice-ref ds s)])
                                                 (when (f> d bd) (set! bd d) (set! bi s)))
                                               (recur (+ s 1))))
                                           (let ([pick (if (< bi lim) bi 0)])
                                             (when (< pick lim) (slice-set! ds pick 0.0))
                                             pick))))])
                                (ivf-copy-vec! cents (* c stride) train-buf (* far-s stride) dims #f))
                              (let ([inv-cnt (f/ 1.0 (u64->f64 cnt))]
                                    [base    (* c dims)]
                                    [coff    (* c stride)])
                                (vec-with-slice #:types (f64 Unit) sums
                                  (lambda ([ss : (Ref (Slice f64 sn))] [sn : u64])
                                    (bytes-with-mut-slice #:types (Unit) cents
                                      (lambda ([cs : (Mut (Slice u8 cn))] [cn : u64])
                                        (when (and (<= base sn) (>= (- sn base) dims)
                                                   (<= coff cn) (>= (- cn coff) stride))
                                          (let-view ([s-sub (sub-slice ss base dims)])
                                            (let-view #:mut ([c-sub (sub-slice cs coff stride)])
                                              (let ([nsq : f64
                                                     (loop ([d : u64 0] [bo : u64 0] [acc : f64 0.0])
                                                           #:invariant (and (<= d dims) (<= bo stride))
                                                       (if (and (< d dims) (>= (- stride bo) 4))
                                                           (let ([v (f* (slice-ref s-sub d) inv-cnt)])
                                                             (store-le! u32 c-sub bo (vec-f64->f32-bits v))
                                                             (recur (+ d 1) (+ bo 4) (f+ acc (f* v v))))
                                                           acc))])
                                                (when (and norm? (f> nsq 0.0))
                                                  (let ([inv-n (f/ 1.0 (vec-sqrt nsq))])
                                                    (loop ([bo : u64 0]) #:invariant (<= bo stride)
                                                      (when (>= (- stride bo) 4)
                                                        (let ([v (vec-f32-bits->f64 (load-le u32 c-sub bo))])
                                                          (store-le! u32 c-sub bo (vec-f64->f32-bits (f* v inv-n))))
                                                        (recur (+ bo 4)))))))))))))))))
                        (recur (+ c 1))))
                    (when (> changed 0)
                      (recur (+ iter 1)))))))
            (IvfCentroids #t metric quant (field b dims) nl32 cents))))))

;; ============================================================================
;; 4. Bulk Index Construction (`0x10` Centroids + `0x12` Packed Blocks + `0x13` RevMap)
;; ============================================================================

;; Append `[rowid:i64 LE][code_len:u32 LE][code bytes]` to a cluster's packed block buffer.
(define-fn (ivf-block-append! [blk : (Mut Bytes)] [rowid : i64] [code : (Ref Bytes)]) -> Unit
  (bytes-push-le-u64! blk (zext u64 rowid))
  (bytes-push-le-u32! blk (trunc u32 (bytes-len code)))
  (bytes-append! blk code))

;; Write trained centroids + packed `0x12` cluster blocks + `0x13` reverse map into `tx`.
(define-fn (ivf-builder-finish-tx! [tx : (Mut TxState)] [index-id : u32]
                                   [b : (Ref IvfBuilder)]) -> Unit
  #:effects (Conflict)
  (let* ([n      (with-view ([rids (field b rowids)]) (vec-len rids))]
         [dims   (zext u64 (field b dims))]
         [stride (* dims 4)]
         [quant  (field b quant)])
    (when (and (> n 0) (> dims 0))
      (let ([ct (ivf-train-centroids b)])
        (when (field ct valid)
          ;; 1. Write centroid chunks `0x10 | be32(chunk_id)` (<= 3.5 KiB each)
          (let* ([cblob (ivf-encode-centroid-blob ct)]
                 [clen  (bytes-len cblob)])
            (loop ([off : u64 0] [cid : u64 0]) #:invariant (<= off clen)
              (when (< off clen)
                (let* ([take  (min (- clen off) VEC_IVF_CHUNK_MAX)]
                       [chunk (bytes-sub-copy cblob off take)])
                  (tx-idx-put-val tx index-id (ivf-make-centroid-key (trunc u32 cid)) 0 chunk)
                  (recur (+ off take) (+ cid 1))))))
          ;; 2. Stream all N vectors into per-cluster `0x12` packed blocks + `0x13` revmap
          (let* ([nl       (zext u64 (field ct n-lists))]
                 [blk-bufs (vec-with-cap #:types (Bytes) nl)]
                 [blk-cnts (vec-with-cap #:types (u32) nl)]
                 [blk-ids  (vec-with-cap #:types (u32) nl)])
            (loop ([c : u64 0]) #:invariant (<= c nl)
              (when (< c nl)
                (vec-push! blk-bufs (bytes-empty))
                (vec-push! blk-cnts 0)
                (vec-push! blk-ids 0)
                (recur (+ c 1))))
            (loop ([i : u64 0]) #:invariant (<= i n)
              (when (< i n)
                (let* ([rid  (with-view ([rids (field b rowids)])
                               (vec-with-ref #:types (i64 i64) rids i (lambda ([r : (Ref i64)]) (deref r)) 0))]
                       [voff (* i stride)]
                       [raw  (with-view ([rv (field b raw-vecs)])
                               (bytes-sub-copy rv voff stride))]
                       [cid  (bytes-with-slice #:types (u32) raw
                               (lambda ([rs : (Ref (Slice u8 rn))] [rn : u64])
                                 (ivf-nearest-centroid-slice ct rs rn)))]
                       [cu   (zext u64 cid)]
                       [code (vec-encode-for-quant raw quant)]
                       [need (+ 12 (bytes-len code))])
                  (when (< cu nl)
                    ;; Flush block if full
                    (let ([cur-cnt (vec-with-ref #:types (u32 u32) blk-cnts cu
                                     (lambda ([r : (Ref u32)]) (deref r)) 0)]
                          [cur-len (vec-with-ref #:types (Bytes u64) blk-bufs cu
                                     (lambda ([bb : (Ref Bytes)]) (bytes-len bb)) 0)])
                      (when (and (> cur-cnt 0) (> (+ cur-len need) VEC_IVF_CHUNK_MAX))
                        (let ([bid (vec-with-ref #:types (u32 u32) blk-ids cu
                                     (lambda ([r : (Ref u32)]) (deref r)) 0)]
                              [pay (vec-with-ref #:types (Bytes Bytes) blk-bufs cu
                                     (lambda ([bb : (Ref Bytes)]) (bytes-clone bb)) (bytes-empty))])
                          (tx-idx-put-val tx index-id (ivf-make-blk-key cid bid) (zext i64 cur-cnt) pay)
                          (vec-with-mut #:types (Bytes Unit) blk-bufs cu
                            (lambda ([bb : (Mut Bytes)]) (bytes-clear! bb)) (void))
                          (vec-with-mut #:types (u32 Unit) blk-cnts cu
                            (lambda ([r : (Mut u32)]) (mut-set! r 0)) (void))
                          (vec-with-mut #:types (u32 Unit) blk-ids cu
                            (lambda ([r : (Mut u32)]) (mut-set! r (+ bid 1))) (void)))))
                    ;; Append entry to active block & write reverse map (`packed_bit = 1`)
                    (vec-with-mut #:types (Bytes Unit) blk-bufs cu
                      (lambda ([bb : (Mut Bytes)]) (ivf-block-append! bb rid code)) (void))
                    (vec-with-mut #:types (u32 Unit) blk-cnts cu
                      (lambda ([r : (Mut u32)]) (mut-set! r (+ (deref r) 1))) (void))
                    (tx-idx-put tx index-id (ivf-make-rev-key rid)
                                (zext i64 (bitor (shl cu 1) 1)))))
                (recur (+ i 1))))
            ;; Flush remaining non-empty blocks
            (loop ([c : u64 0]) #:invariant (<= c nl)
              (when (< c nl)
                (let ([cur-cnt (vec-with-ref #:types (u32 u32) blk-cnts c
                                 (lambda ([r : (Ref u32)]) (deref r)) 0)])
                  (when (> cur-cnt 0)
                    (let ([bid (vec-with-ref #:types (u32 u32) blk-ids c
                                 (lambda ([r : (Ref u32)]) (deref r)) 0)]
                          [pay (vec-with-ref #:types (Bytes Bytes) blk-bufs c
                                 (lambda ([bb : (Ref Bytes)]) (bytes-clone bb)) (bytes-empty))])
                      (tx-idx-put-val tx index-id (ivf-make-blk-key (trunc u32 c) bid)
                                      (zext i64 cur-cnt) pay))))
                (recur (+ c 1))))))))))

;; In-memory `kbtree` builder (for standalone kernel unit tests without `DbEngine`).
(define-struct IvfTreeAcc #:layout c
  [tree : (Shared KBNode)])

(define-fn (ivf-tree-put! [acc : (Mut IvfTreeAcc)] [k : (Ref Bytes)]
                          [rid : i64] [val : (Ref Bytes)]) -> Unit
  (let ([nt (with-view ([tr (field acc tree)]) (kbtree-put-ref tr k rid val 1))])
    (set-field! acc tree nt)))

(define-fn (ivf-builder-finish-kbtree [b : (Ref IvfBuilder)]) -> (Shared KBNode)
  (let ([acc (IvfTreeAcc (kbtree-empty-with-ver 1))]
        [eb  (bytes-empty)]
        [n   (with-view ([rids (field b rowids)]) (vec-len rids))]
        [dims (zext u64 (field b dims))]
        [quant (field b quant)])
    (let ([stride (* dims 4)])
      (when (and (> n 0) (> dims 0))
        (let ([ct (ivf-train-centroids b)])
          (when (field ct valid)
            (let* ([cblob (ivf-encode-centroid-blob ct)]
                   [clen  (bytes-len cblob)])
              (loop ([off : u64 0] [cid : u64 0]) #:invariant (<= off clen)
                (when (< off clen)
                  (let* ([take  (min (- clen off) VEC_IVF_CHUNK_MAX)]
                         [chunk (bytes-sub-copy cblob off take)]
                         [ck    (ivf-make-centroid-key (trunc u32 cid))])
                    (ivf-tree-put! acc ck 0 chunk)
                    (recur (+ off take) (+ cid 1))))))
            (let* ([nl       (zext u64 (field ct n-lists))]
                   [blk-bufs (vec-with-cap #:types (Bytes) nl)]
                   [blk-cnts (vec-with-cap #:types (u32) nl)]
                   [blk-ids  (vec-with-cap #:types (u32) nl)])
              (loop ([c : u64 0]) #:invariant (<= c nl)
                (when (< c nl)
                  (vec-push! blk-bufs (bytes-empty))
                  (vec-push! blk-cnts 0)
                  (vec-push! blk-ids 0)
                  (recur (+ c 1))))
              (loop ([i : u64 0]) #:invariant (<= i n)
                (when (< i n)
                  (let* ([rid  (with-view ([rids (field b rowids)])
                                 (vec-with-ref #:types (i64 i64) rids i (lambda ([r : (Ref i64)]) (deref r)) 0))]
                         [raw  (with-view ([rv (field b raw-vecs)])
                                 (bytes-sub-copy rv (* i stride) stride))]
                         [cid  (bytes-with-slice #:types (u32) raw
                                 (lambda ([rs : (Ref (Slice u8 rn))] [rn : u64])
                                   (ivf-nearest-centroid-slice ct rs rn)))]
                         [cu   (zext u64 cid)]
                         [code (vec-encode-for-quant raw quant)]
                         [need (+ 12 (bytes-len code))])
                    (when (< cu nl)
                      (let ([cur-cnt (vec-with-ref #:types (u32 u32) blk-cnts cu
                                       (lambda ([r : (Ref u32)]) (deref r)) 0)]
                            [cur-len (vec-with-ref #:types (Bytes u64) blk-bufs cu
                                       (lambda ([bb : (Ref Bytes)]) (bytes-len bb)) 0)])
                        (when (and (> cur-cnt 0) (> (+ cur-len need) VEC_IVF_CHUNK_MAX))
                          (let* ([bid (vec-with-ref #:types (u32 u32) blk-ids cu
                                        (lambda ([r : (Ref u32)]) (deref r)) 0)]
                                 [pay (vec-with-ref #:types (Bytes Bytes) blk-bufs cu
                                        (lambda ([bb : (Ref Bytes)]) (bytes-clone bb)) (bytes-empty))]
                                 [bk  (ivf-make-blk-key cid bid)])
                            (ivf-tree-put! acc bk (zext i64 cur-cnt) pay)
                            (vec-with-mut #:types (Bytes Unit) blk-bufs cu
                              (lambda ([bb : (Mut Bytes)]) (bytes-clear! bb)) (void))
                            (vec-with-mut #:types (u32 Unit) blk-cnts cu
                              (lambda ([r : (Mut u32)]) (mut-set! r 0)) (void))
                            (vec-with-mut #:types (u32 Unit) blk-ids cu
                              (lambda ([r : (Mut u32)]) (mut-set! r (+ bid 1))) (void)))))
                      (vec-with-mut #:types (Bytes Unit) blk-bufs cu
                        (lambda ([bb : (Mut Bytes)]) (ivf-block-append! bb rid code)) (void))
                      (vec-with-mut #:types (u32 Unit) blk-cnts cu
                        (lambda ([r : (Mut u32)]) (mut-set! r (+ (deref r) 1))) (void))
                      (let ([rk (ivf-make-rev-key rid)])
                        (ivf-tree-put! acc rk (zext i64 (bitor (shl cu 1) 1)) eb))))
                  (recur (+ i 1))))
              (loop ([c : u64 0]) #:invariant (<= c nl)
                (when (< c nl)
                  (let ([cur-cnt (vec-with-ref #:types (u32 u32) blk-cnts c
                                   (lambda ([r : (Ref u32)]) (deref r)) 0)])
                    (when (> cur-cnt 0)
                      (let* ([bid (vec-with-ref #:types (u32 u32) blk-ids c
                                    (lambda ([r : (Ref u32)]) (deref r)) 0)]
                             [pay (vec-with-ref #:types (Bytes Bytes) blk-bufs c
                                    (lambda ([bb : (Ref Bytes)]) (bytes-clone bb)) (bytes-empty))]
                             [bk  (ivf-make-blk-key (trunc u32 c) bid)])
                        (ivf-tree-put! acc bk (zext i64 cur-cnt) pay))))
                  (recur (+ c 1)))))))))
    (let-view ([tr (field acc tree)]) (shared-clone tr))))

;; ============================================================================
;; 5. Incremental Transactional DML (`vec-ivf-tx-insert!` / `vec-ivf-tx-delete!`)
;; ============================================================================

;; Insert/update a row's vector into an IVF index inside an active MVCC transaction.
;; If centroids exist (`0x10`), routes to nearest cluster `0x11 | cid | rowid` + `0x13` revmap;
;; otherwise writes to the unclustered `0x14` delta tier (zero lock/counter contention!).
(define-fn (vec-ivf-tx-insert! [tx : (Mut TxState)]
                               [index-id : u32]
                               [rowid : i64]
                               [raw-f32 : (Ref Bytes)]
                               [dims : u32]
                               [quant : u8]) -> bool
  #:effects (Conflict)
  (let ([expect (* (zext u64 dims) 4)])
    (if (or (= dims 0) (!= (bytes-len raw-f32) expect))
        #f
        (let ([ct (handle (ivf-load-centroids-tx tx index-id)
                    [(TableNotFound) (ivf-centroids-empty)])])
          (if (not (field ct valid))
              ;; Untrained index: store in `0x14` delta tier
              (let ([enc (vec-encode-for-quant raw-f32 quant)])
                (tx-idx-put-val tx index-id (vec-make-delta-key rowid) rowid enc)
                #t)
              ;; Trained index: route to nearest centroid `cid`
              (let* ([cid     (bytes-with-slice #:types (u32) raw-f32
                                (lambda ([rs : (Ref (Slice u8 rn))] [rn : u64])
                                  (ivf-nearest-centroid-slice ct rs rn)))]
                     [inc-key (ivf-make-inc-key cid rowid)]
                     ;; Check whether a `0x11` tombstone exists for this `(cid, rowid)` (from a deleted `0x12` row)
                     [probe   (handle (tx-idx-first-in-range tx index-id inc-key inc-key)
                                [(TableNotFound) (KNoEntry)])]
                     [packed-bit : u64
                      (match probe
                        [(KNoEntry) 0]
                        [(KSomeEntry _r fk) (if (bytes-eq fk inc-key) 1 0)])]
                     [enc     (vec-encode-for-quant raw-f32 (field ct quant))])
                (tx-idx-put-val tx index-id inc-key rowid enc)
                (tx-idx-put tx index-id (ivf-make-rev-key rowid)
                            (zext i64 (bitor (shl (zext u64 cid) 1) packed-bit)))
                #t))))))

;; Delete a row's vector from an IVF index (handles `0x14` delta, `0x11` inc, and `0x12` packed tombstones).
(define-fn (vec-ivf-tx-delete! [tx : (Mut TxState)]
                               [index-id : u32]
                               [rowid : i64]) -> Unit
  #:effects (Conflict)
  ;; Remove any unclustered `0x14` delta entry
  (tx-idx-delete tx index-id (vec-make-delta-key rowid))
  ;; Check `0x13` reverse map for clustered entry
  (let* ([rev-key (ivf-make-rev-key rowid)]
         [probe   (handle (tx-idx-first-in-range tx index-id rev-key rev-key)
                    [(TableNotFound) (KNoEntry)])])
    (match probe
      [(KNoEntry) (void)]
      [(KSomeEntry rval fk)
       (when (bytes-eq fk rev-key)
         (let* ([u       (zext u64 rval)]
                [cid     (trunc u32 (shr u 1))]
                [packed? (= (bitand u 1) 1)]
                [inc-key (ivf-make-inc-key cid rowid)])
           (tx-idx-delete tx index-id rev-key)
           (if packed?
               ;; Suppress packed `0x12` copy with a 0-byte tombstone in `0x11` (zero block rewrite!)
               (tx-idx-put-val tx index-id inc-key rowid (bytes-empty))
               (tx-idx-delete tx index-id inc-key))))])))

;; ============================================================================
;; 6. Zero-Copy Packed Block Scanner & Parallel-Prefetch IVF Search
;; ============================================================================

;; Score all `[rowid:i64][code_len:u32][code]` entries inside a `0x12` packed block with zero allocations.
(define-fn (ivf-score-packed-block! [heap : (Mut (Vec VecHit))]
                                    [k : u64]
                                    [qenc : (Ref Bytes)]
                                    [blk : (Ref Bytes)]
                                    [metric : u8]
                                    [quant : u8]
                                    [overrides : (Ref (HashMap i64 u8))]
                                    [has-ov : bool]) -> Unit
  (bytes-with-slice #:types (Unit) qenc
    (lambda ([qs : (Ref (Slice u8 qn))] [qn : u64])
      (bytes-with-slice #:types (Unit) blk
        (lambda ([bs : (Ref (Slice u8 bn))] [bn : u64])
          (loop ([off : u64 0]) #:invariant (<= off bn)
            (when (>= (- bn off) 12)
              (let* ([rid  (zext i64 (load-le u64 bs off))]
                     [clen (zext u64 (load-le u32 bs (+ off 8)))]
                     [coff (+ off 12)])
                (when (and (> clen 0) (<= coff bn) (<= clen (- bn coff)))
                  (let ([next-off (+ coff clen)])
                    (when (<= next-off bn)
                      (let ([skip (and has-ov
                                       (hashmap-contains? overrides rid ivf-hash-i64 ivf-eq-i64))])
                        (unless skip
                          (let ([d (let-view ([cs (sub-slice bs coff clen)])
                                     (vec-encoded-dist-slices qs qn cs clen metric quant))])
                            (vec-heap-push! heap k rid d))))
                      (recur next-off))))))))))))

;; Helper: insert `rid` into per-cluster `overrides` map.
(define-fn (ivf-override-add! [ov : (Mut (HashMap i64 u8))] [rid : i64]) -> Unit
  (let ([one : u8 1])
    (let ([_ins (hashmap-insert! ov rid one ivf-hash-i64 ivf-eq-i64)])
      (void))))

;; Helper: prefetch `[0x11|cid]` and `[0x12|cid]` for `cids[start..n)` on `DbEngine`.
(define-fn (ivf-prefetch-clusters-engine! [eng : (Ref DbEngine)] [index-id : u32]
                                          [cids : (Ref (Vec u32))] [start : u64]) -> Unit
  (vec-with-slice #:types (u32 Unit) cids
    (lambda ([cs : (Ref (Slice u32 n))] [n : u64])
      (when (< start n)
        (loop ([i : u64 start]) #:invariant (<= i n)
          (when (< i n)
            (let ([cid (slice-ref cs i)])
              (let ([ilo (ivf-make-inc-lo cid)] [ihi (ivf-make-inc-hi cid)]
                    [blo (ivf-make-blk-lo cid)] [bhi (ivf-make-blk-hi cid)])
                (db-engine-idx-prefetch-range! eng index-id ilo ihi)
                (db-engine-idx-prefetch-range! eng index-id blo bhi)))
            (recur (+ i 1))))))))

;; Helper: prefetch `[0x11|cid]` and `[0x12|cid]` for `cids[start..n)` on `TxState`.
(define-fn (ivf-prefetch-clusters-tx! [tx : (Ref TxState)] [index-id : u32]
                                      [cids : (Ref (Vec u32))] [start : u64]) -> Unit
  (vec-with-slice #:types (u32 Unit) cids
    (lambda ([cs : (Ref (Slice u32 n))] [n : u64])
      (when (< start n)
        (loop ([i : u64 start]) #:invariant (<= i n)
          (when (< i n)
            (let ([cid (slice-ref cs i)])
              (let ([ilo (ivf-make-inc-lo cid)] [ihi (ivf-make-inc-hi cid)]
                    [blo (ivf-make-blk-lo cid)] [bhi (ivf-make-blk-hi cid)])
                (tx-idx-prefetch-range! tx index-id ilo ihi)
                (tx-idx-prefetch-range! tx index-id blo bhi)))
            (recur (+ i 1))))))))

;; In-memory `kbtree` IVF search (for standalone kernel unit tests).
(define-fn (vec-search-ivf-kbtree [tree : (Ref (Shared KBNode))]
                                  [query-f32 : (Ref Bytes)]
                                  [dims : u32]
                                  [metric : u8]
                                  [quant : u8]
                                  [k : u64]
                                  [req-nprobe : u32]) -> VecResult
  (let ([expect (* (zext u64 dims) 4)])
    (if (or (= dims 0) (= k 0) (!= (bytes-len query-f32) expect))
        (VecResult (vec-new #:types (VecHit)))
        (let* ([ct   (ivf-load-centroids-kbtree tree)]
               [qeff (if (field ct valid) (field ct quant) quant)]
               [qenc (vec-encode-for-quant query-f32 qeff)]
               [heap (vec-with-cap #:types (VecHit) k)])
          (when (field ct valid)
            (let* ([np   (ivf-default-nprobe (field ct n-lists) req-nprobe)]
                   [cids (ivf-top-nprobe-centroids ct query-f32 np)]
                   [nc   (vec-len cids)])
              (loop ([ci : u64 0]) #:invariant (<= ci nc)
                (when (< ci nc)
                  (let* ([cid (vec-with-ref #:types (u32 u32) cids ci (lambda ([r : (Ref u32)]) (deref r)) 0)]
                         [ov  (hashmap-new #:types (i64 u8))]
                         [ilo (ivf-make-inc-lo cid)]
                         [ihi (ivf-make-inc-hi cid)]
                         [blo (ivf-make-blk-lo cid)]
                         [bhi (ivf-make-blk-hi cid)])
                    (handle
                      (kbtree-scan-range tree ilo ihi)
                      [(KTrackRange _l _h) (void)]
                      [(KEmitKv _k rid val)
                       (ivf-override-add! ov rid)
                       (when (> (bytes-len val) 0)
                         (vec-heap-push! heap k rid (vec-encoded-dist qenc val metric qeff)))])
                    (let ([has-ov (> (hashmap-len ov) 0)])
                      (handle
                        (kbtree-scan-range tree blo bhi)
                        [(KTrackRange _l _h) (void)]
                        [(KEmitKv _k _cnt blk)
                         (when (> (bytes-len blk) 0)
                           (ivf-score-packed-block! heap k qenc blk metric qeff ov has-ov))])))
                  (recur (+ ci 1))))))
          ;; Always scan `0x14` delta tier
          (let ([dlo (ivf-make-delta-lo)] [dhi (ivf-make-delta-hi)])
            (handle
              (kbtree-scan-range tree dlo dhi)
              [(KTrackRange _l _h) (void)]
              [(KEmitKv _k rid val)
               (when (> (bytes-len val) 0)
                 (vec-heap-push! heap k rid (vec-encoded-dist qenc val metric qeff)))]))
          (vec-heap-sort-asc! heap)
          (VecResult heap)))))

;; Transactional IVF search (with 2-pass parallel S3/R2 cluster prefetch + MVCC visibility).
(define-fn (vec-search-ivf-tx [tx : (Mut TxState)]
                              [index-id : u32]
                              [query-f32 : (Ref Bytes)]
                              [dims : u32]
                              [metric : u8]
                              [quant : u8]
                              [k : u64]
                              [req-nprobe : u32]) -> VecResult
  #:effects (TableNotFound)
  (let ([expect (* (zext u64 dims) 4)])
    (if (or (= dims 0) (= k 0) (!= (bytes-len query-f32) expect))
        (VecResult (vec-new #:types (VecHit)))
        (let* ([ct   (ivf-load-centroids-tx tx index-id)]
               [qeff (if (field ct valid) (field ct quant) quant)]
               [qenc (vec-encode-for-quant query-f32 qeff)]
               [heap (vec-with-cap #:types (VecHit) k)]
               [dlo  (ivf-make-delta-lo)]
               [dhi  (ivf-make-delta-hi)])
          (when (field ct valid)
            (let* ([np   (ivf-default-nprobe (field ct n-lists) req-nprobe)]
                   [cids (ivf-top-nprobe-centroids ct query-f32 np)]
                   [nc   (vec-len cids)])
              ;; Pass 1: fire parallel S3/R2 Range GETs for all `nprobe` clusters + delta tier
              (ivf-prefetch-clusters-tx! tx index-id cids 0)
              (tx-idx-prefetch-range! tx index-id dlo dhi)
              (loop ([ci : u64 0]) #:invariant (<= ci nc)
                (when (< ci nc)
                  (let* ([cid (vec-with-ref #:types (u32 u32) cids ci (lambda ([r : (Ref u32)]) (deref r)) 0)]
                         [ov  (hashmap-new #:types (i64 u8))]
                         [ilo (ivf-make-inc-lo cid)]
                         [ihi (ivf-make-inc-hi cid)]
                         [blo (ivf-make-blk-lo cid)]
                         [bhi (ivf-make-blk-hi cid)])
                    (handle
                      (tx-idx-scan-range tx index-id ilo ihi)
                      [(KEmitKv _k rid val)
                       (ivf-override-add! ov rid)
                       (when (> (bytes-len val) 0)
                         (vec-heap-push! heap k rid (vec-encoded-dist qenc val metric qeff)))])
                    (let ([has-ov (> (hashmap-len ov) 0)])
                      (handle
                        (tx-idx-scan-range tx index-id blo bhi)
                        [(KEmitKv _k _cnt blk)
                         (when (> (bytes-len blk) 0)
                           (ivf-score-packed-block! heap k qenc blk metric qeff ov has-ov))]))
                    ;; Pass 2: after cluster 0 warms cold internal KBNodes, re-prefetch remaining clusters!
                    (when (and (= ci 0) (> nc 1))
                      (ivf-prefetch-clusters-tx! tx index-id cids 1)))
                  (recur (+ ci 1))))))
          ;; Scan `0x14` unclustered delta tier
          (handle
            (tx-idx-scan-range tx index-id dlo dhi)
            [(KEmitKv _k rid val)
             (when (> (bytes-len val) 0)
               (vec-heap-push! heap k rid (vec-encoded-dist qenc val metric qeff)))])
          (vec-heap-sort-asc! heap)
          (VecResult heap)))))

;; Fast-path read-only autocommit IVF search over `DbEngine` snapshot with parallel S3/R2 cluster prefetch.
(define-fn (vec-search-ivf-engine [eng : (Ref DbEngine)]
                                  [index-id : u32]
                                  [query-f32 : (Ref Bytes)]
                                  [dims : u32]
                                  [metric : u8]
                                  [quant : u8]
                                  [k : u64]
                                  [req-nprobe : u32]) -> VecResult
  #:effects (TableNotFound)
  (let ([expect (* (zext u64 dims) 4)])
    (if (or (= dims 0) (= k 0) (!= (bytes-len query-f32) expect))
        (VecResult (vec-new #:types (VecHit)))
        (let* ([ct   (ivf-load-centroids-engine eng index-id)]
               [qeff (if (field ct valid) (field ct quant) quant)]
               [qenc (vec-encode-for-quant query-f32 qeff)]
               [heap (vec-with-cap #:types (VecHit) k)]
               [dlo  (ivf-make-delta-lo)]
               [dhi  (ivf-make-delta-hi)])
          (when (field ct valid)
            (let* ([np   (ivf-default-nprobe (field ct n-lists) req-nprobe)]
                   [cids (ivf-top-nprobe-centroids ct query-f32 np)]
                   [nc   (vec-len cids)])
              ;; Pass 1: fire parallel S3/R2 Range GETs for all `nprobe` clusters + delta tier
              (ivf-prefetch-clusters-engine! eng index-id cids 0)
              (db-engine-idx-prefetch-range! eng index-id dlo dhi)
              (loop ([ci : u64 0]) #:invariant (<= ci nc)
                (when (< ci nc)
                  (let* ([cid (vec-with-ref #:types (u32 u32) cids ci (lambda ([r : (Ref u32)]) (deref r)) 0)]
                         [ov  (hashmap-new #:types (i64 u8))]
                         [ilo (ivf-make-inc-lo cid)]
                         [ihi (ivf-make-inc-hi cid)]
                         [blo (ivf-make-blk-lo cid)]
                         [bhi (ivf-make-blk-hi cid)])
                    (handle
                      (db-engine-idx-scan-range-fast eng index-id ilo ihi)
                      [(KEmitKv _k rid val)
                       (ivf-override-add! ov rid)
                       (when (> (bytes-len val) 0)
                         (vec-heap-push! heap k rid (vec-encoded-dist qenc val metric qeff)))])
                    (let ([has-ov (> (hashmap-len ov) 0)])
                      (handle
                        (db-engine-idx-scan-range-fast eng index-id blo bhi)
                        [(KEmitKv _k _cnt blk)
                         (when (> (bytes-len blk) 0)
                           (ivf-score-packed-block! heap k qenc blk metric qeff ov has-ov))]))
                    ;; Pass 2: re-prefetch remaining clusters once internal KBNodes are warm
                    (when (and (= ci 0) (> nc 1))
                      (ivf-prefetch-clusters-engine! eng index-id cids 1)))
                  (recur (+ ci 1))))))
          ;; Scan `0x14` unclustered delta tier
          (handle
            (db-engine-idx-scan-range-fast eng index-id dlo dhi)
            [(KEmitKv _k rid val)
             (when (> (bytes-len val) 0)
               (vec-heap-push! heap k rid (vec-encoded-dist qenc val metric qeff)))])
          (vec-heap-sort-asc! heap)
          (VecResult heap)))))

;; ============================================================================
;; 7. O(log N) Index Introspection Stats (`PRAGMA vec_info`)
;; ============================================================================

(define-fn (vec-ivf-stats-tx [tx : (Mut TxState)] [index-id : u32]) -> IvfStats
  (let* ([ct   (handle (ivf-load-centroids-tx tx index-id)
                 [(TableNotFound) (ivf-centroids-empty)])]
         [nc   (if (field ct valid) (field ct n-lists) 0)]
         [rlo  (ivf-make-rev-lo)]
         [rhi  (ivf-make-rev-hi)]
         [dlo  (ivf-make-delta-lo)]
         [dhi  (ivf-make-delta-hi)]
         [ncl  (let ([c (tx-idx-range-count-plan tx index-id rlo rhi)]) (if (> c 0) (zext u64 c) 0))]
         [ndel (let ([c (tx-idx-range-count-plan tx index-id dlo dhi)]) (if (> c 0) (zext u64 c) 0))])
    (IvfStats nc ncl ndel)))

(define-fn (vec-ivf-stats-engine [eng : (Ref DbEngine)] [index-id : u32]) -> IvfStats
  (let* ([ct   (handle (ivf-load-centroids-engine eng index-id)
                 [(TableNotFound) (ivf-centroids-empty)])]
         [nc   (if (field ct valid) (field ct n-lists) 0)]
         [rlo  (ivf-make-rev-lo)]
         [rhi  (ivf-make-rev-hi)]
         [dlo  (ivf-make-delta-lo)]
         [dhi  (ivf-make-delta-hi)]
         [ncl  (let ([c (db-engine-idx-range-count-fast eng index-id rlo rhi)]) (if (> c 0) (zext u64 c) 0))]
         [ndel (let ([c (db-engine-idx-range-count-fast eng index-id dlo dhi)]) (if (> c 0) (zext u64 c) 0))])
    (IvfStats nc ncl ndel)))

;; ============================================================================
;; 8. Built-In Kernel Unit Tests (`bedrockc test sqlite/vec-ivf.rkt`)
;; ============================================================================

(define-fn (ivf-test-make-vec [dims : u64] [cluster : u64] [jitter : u64]) -> Bytes
  (let ([out (bytes-with-cap (* dims 4))])
    (loop ([d : u64 0]) #:invariant (<= d dims)
      (when (< d dims)
        (let* ([base (if (= (rem d 4) (rem cluster 4)) 2.0 -0.2)]
               [jit  (f* (u64->f64 (rem (+ (* jitter 7) (* d 3)) 11)) 0.01)])
          (bytes-push-le-u32! out (vec-f64->f32-bits (f+ base jit))))
        (recur (+ d 1))))
    out))

(define-test vec-ivf-kmeans-and-search-test
  ;; 80 vectors in 4 well-separated 32-dim clusters -> train 4 lists, SQ8, probe 2 -> exact recall!
  (let ([b (ivf-builder-new 32 4 VEC_METRIC_COSINE VEC_QUANT_SQ8)])
    (loop ([i : u64 0]) #:invariant (<= i 80)
      (when (< i 80)
        (let ([v (ivf-test-make-vec 32 (rem i 4) i)])
          (let ([_ok (ivf-builder-add! b (zext i64 (+ i 1)) v)]) (void)))
        (recur (+ i 1))))
    (let* ([tree (ivf-builder-finish-kbtree b)]
           [ct   (ivf-load-centroids-kbtree tree)]
           [q    (ivf-test-make-vec 32 2 10)] ;; exact match for i=10 -> rowid=11
           [res  (vec-search-ivf-kbtree tree q 32 VEC_METRIC_COSINE VEC_QUANT_SQ8 5 2)])
      (let-view ([hs (field res hits)])
        (and (field ct valid)
             (= (field ct n-lists) 4)
             (= (vec-len hs) 5)
             (= (vec-with-ref #:types (VecHit i64) hs 0 (lambda ([h : (Ref VecHit)]) (field h rowid)) -1) 11))))))
