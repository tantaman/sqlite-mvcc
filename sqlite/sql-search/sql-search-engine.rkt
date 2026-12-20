#lang bedrock

;; 0-Unsafe, Z3-Verified FTS, Vector & Hybrid Search Execution & Caching Engine
;; (`sqlite/sql-search-engine.rkt`).
;;
;; Migrated from `sqlite/engine/fts.brk` and `sqlite/engine/vec.brk`. Implements:
;;   - Unified owned per-query `SqlSearchCache` (FTS + Vector hit caches, O(log N) rowid lookup)
;;   - FTS & Vector DML row maintenance (`sql-fts-row-*`, `sql-vec-row-*`)
;;   - FTS search + candidate row fetch + phrase verification + caching
;;   - Vector flat/IVF search + 2-pass parallel-prefetched Stage-2 exact `f32` reranking + caching
;;   - Relational pre-filter exact vector scoring & zero-copy row transfer
;;   - Hybrid OR-union rowid deduplication

(require bedrock/std/vec
         bedrock/std/bytes-sugar
         "../common/bytes.rkt"
         "../storage/btree.rkt"
         "../common/decimal.rkt"
         "../storage/mvcc.rkt"
         "../search/fts.rkt"
         "../search/vec.rkt"
         "../search/vec-ivf.rkt"
         "../common/sql-cell.rkt"
         "../sql-core/sql-results.rkt"
         "../sql-core/sql-index.rkt"
         "../sql-core/sql-table.rkt"
         "../sql-core/sql-catalog.rkt"
         "../grammar/sql-parser-ast.rkt"
         "sql-vec-funcs.rkt"
         "../runtime/volcano-expr.rkt"
         "../json/ext-values.rkt"
         (only-in "../storage/storage-io.rkt" sqlite_io_peek_page_err))

(provide SqlSearchCache
         SqlVecHitList
         SqlRowidList
         sql-search-cache-new
         sql-search-cat-find-index
         sql-fts-row-tx-op!
         sql-fts-row-build-add!
         sql-vec-extract-f32-bytes!
         sql-vec-row-tx-insert!
         sql-vec-row-tx-delete!
         sql-vec-row-ivf-add!
         sql-fts-run-and-cache-tx!
         sql-fts-run-and-cache-eng!
         sql-fts-slot-lookup
         sql-fts-slot-rids
         sql-vec-search-raw-tx!
         sql-vec-search-raw-eng!
         sql-vec-run-and-cache-tx!
         sql-vec-run-and-cache-eng!
         sql-vec-cache-put-hits!
         sql-vec-slot-lookup
         sql-vec-slot-rids
         sql-vec-find-any-k-lookup
         sql-vec-exact-row-dist-tx!
         sql-vec-exact-row-dist-eng!
         sql-vec-prefilter-score-and-transfer!
         sql-search-hybrid-union-rids
         sql-vec-hitlist-new)

;; ============================================================================
;; Constants & Data Structures
;; ============================================================================

(define-const SE_OK      : i32 0)
(define-const SE_ERROR   : i32 1)
(define-const SE_CORRUPT : i32 11)
(define-const SE_IOERR   : i32 -2)

(define-const SE_IDX_FTS      : u8 1)
(define-const SE_IDX_VEC_FLAT : u8 2)
(define-const SE_IDX_VEC_IVF  : u8 3)

(define-const SE_QUANT_SQ8 : u8 2)
(define-const SE_QUANT_BIT : u8 3)

(define-struct FtsCacheSlot #:layout c
  [sdb-tag  : u64]
  [index-id : i32]
  [query    : Bytes]
  [k1       : f64]
  [b        : f64]
  [limit    : u64]
  [hits     : (Vec VecCacheHit)]
  [by-rowid : (Vec VecCacheHit)])

(define-struct VecCacheSlot #:layout c
  [sdb-tag  : u64]
  [index-id : i32]
  [nprobe   : u32]
  [k        : u64]
  [query    : Bytes]
  [hits     : (Vec VecCacheHit)]
  [by-rowid : (Vec VecCacheHit)])

(define-struct SqlSearchCache #:layout c
  [fts : (Vec FtsCacheSlot)]
  [vec : (Vec VecCacheSlot)])

(define-struct SqlVecHitList #:layout c
  [hits : (Vec VecCacheHit)])

(define-struct SqlRowidList #:layout c
  [rids : (Vec i64)])

(define-fn (sql-search-cache-new) -> SqlSearchCache
  (SqlSearchCache (vec-new #:types (FtsCacheSlot))
                  (vec-new #:types (VecCacheSlot))))

(define-fn (sql-vec-hitlist-new [cap : u64]) -> SqlVecHitList
  (SqlVecHitList (vec-with-cap #:types (VecCacheHit) cap)))

;; ============================================================================
;; Small Internal Helpers
;; ============================================================================

(define-fn (se-cstr-len [b : (Ref Bytes)]) -> u64
  (let-view ([(s n) (bytes-slice b)])
    (loop ([i : u64 0]) #:invariant (<= i n)
      (if (and (< i n) (!= (slice-ref s i) 0))
          (recur (+! i 1))
          i))))

(define-fn (se-write-err! [err : (Mut (Slice u8 cap))] [cap : u64]
                          [msg : (Ref Bytes)]) -> Unit
  (when (> cap 0)
    (let-view ([(s n) (bytes-slice msg)])
      (let ([take (min n (- cap 1))])
        (slice-copy! err 0 s 0 take)
        (slice-set! err take 0)))))

(define-fn (se-bytes-eq-slice? [b : (Ref Bytes)] [s : (Ref (Slice u8 n))] [n : u64]) -> bool
  (let-view ([(bs bn) (bytes-slice b)])
    (and (= bn n) (or (= n 0) (slice-equal? bs 0 s 0 n)))))

(define-fn (se-clone-hits-sorted-by-rowid [hits : (Ref (Vec VecCacheHit))]) -> (Vec VecCacheHit)
  (let-view ([(s n) (vec-slice hits)])
    (let ([out (vec-with-cap #:types (VecCacheHit) n)])
      (for-index ([i n])
        (vec-push! out (slice-ref s i)))
      (when (> n 1)
        (let-view #:mut ([(ms mn) (vec-mut-slice out)])
          (vec-hits-sort-by-rowid! ms mn)))
      out)))

(define-fn (se-lookup-in-vec [by-rid : (Ref (Vec VecCacheHit))] [rowid : i64]
                             [out-val : (Mut f64)] [out-rank : (Mut i64)]) -> bool
  (let-view ([(s n) (vec-slice by-rid)])
    (if (= n 0)
        #f
        (let ([idx (vec-hits-lookup-rowid s n rowid)])
          (if (and (>= idx 0) (< (zext u64 idx) n))
              (let ([h (slice-ref s (zext u64 idx))])
                (mut-set! out-val (field h dist))
                (mut-set! out-rank (field h rank))
                #t)
              #f)))))

(define-fn (se-extract-rids [hits : (Ref (Vec VecCacheHit))]) -> SqlRowidList
  (let-view ([(s n) (vec-slice hits)])
    (let ([out (vec-with-cap #:types (i64) n)])
      (for-index ([i n])
        (vec-push! out (field (slice-ref s i) rowid)))
      (SqlRowidList out))))

(define-fn (se-tx-fetch-row [tx : (Mut TxState)] [tid : u32] [rid : i64]) -> OptBytes
  (handle
    (tx-get tx tid rid)
    [(TableNotFound) (NoBytes)]))

(define-fn (se-eng-fetch-row [eng : (Ref DbEngine)] [tid : u32] [rid : i64]) -> OptBytes
  (handle
    (db-engine-get-untracked eng tid rid)
    [(TableNotFound) (NoBytes)]))

;; ============================================================================
;; 1. Catalog Index Lookup & FTS / Vector DML Maintenance
;; ============================================================================

;; Find matching FTS (`is-vec == #f`) or Vector (`is-vec == #t`) index in `SqlIndexes`.
(define-fn (sql-search-cat-find-index [indexes : (Ref SqlIndexes)]
                                      [name : (Ref (Slice u8 nlen))] [nlen : u64]
                                      [is-vec : bool]) -> i32
  (with-view ([items indexes -> entries])
    (schema-find items
      (lambda (im)
        (let ([k (field im index-kind)])
          (and (>= (field im engine-idx-id) 0)
               (if is-vec
                   (or (= k SE_IDX_VEC_FLAT) (= k SE_IDX_VEC_IVF))
                   (= k SE_IDX_FTS))
               (with-view ([nm im -> name]) (schema-identifier=? nm name nlen))))))))

(define-fn (fts-build-doc-from-cells [im : (Ref SqlIndex)]
                                     [row : (Ref (Slice SqlResultCell nc))] [nc : u64]) -> FtsDocPostings
  (var [b : FtsDocBuilder (fts-doc-builder-new (field im fts-stemmer))])
  (let ([n-cols (min (zext u64 (if (> (field im ncols) 0) (field im ncols) 0)) 16)]
        [cidxs  (field im col-idxs)])
    (loop ([k : u64 0]) #:invariant (and (<= k n-cols) (<= n-cols 16))
      (when (< k n-cols)
        (let ([ci (array-ref cidxs k)])
          (when (and (>= ci 0) (< (zext u64 ci) nc))
            (let-view ([v (slice-at row (zext u64 ci))])
              (let ([tag (field v tag)])
                (cond
                  [(= tag 3)
                   (let-view ([(s ln) (sql-cell-bytes v)])
                     (when (> ln 0) (fts-doc-builder-add-col! b (trunc u8 k) s ln)))]
                  [(= tag 1)
                   (var [tmp : (Array u8 32) (array-repeat (trunc u8 0) 32)])
                   (let ([ln (let-view #:mut ([dst (array-slice tmp)])
                               (decimal-format-int! (field v i) dst 32))])
                     (when (and (> ln 0) (<= ln 32))
                       (let-view ([all (array-slice tmp)] [sub (sub-slice all 0 ln)])
                         (fts-doc-builder-add-col! b (trunc u8 k) sub ln))))]
                  [(= tag 2)
                   (var [tmp : (Array u8 64) (array-repeat (trunc u8 0) 64)])
                   (let ([ln (let-view #:mut ([dst (array-slice tmp)])
                               (decimal-format-real! (field v f) dst 64 #f))])
                     (when (and (> ln 0) (<= ln 64))
                       (let-view ([all (array-slice tmp)] [sub (sub-slice all 0 ln)])
                         (fts-doc-builder-add-col! b (trunc u8 k) sub ln))))])))))
        (recur (+! k 1)))))
  (fts-doc-builder-finish b))

(define-fn (sql-fts-row-tx-op! [tx : (Mut TxState)] [im : (Ref SqlIndex)]
                               [row : (Ref (Slice SqlResultCell nc))] [nc : u64]
                               [rowid : i64] [is-del : bool]) -> i32
  (let ([doc (fts-build-doc-from-cells im row nc)]
        [iid (zext u32 (if (>= (field im engine-idx-id) 0) (field im engine-idx-id) 0))])
    (handle
      (begin
        (if is-del
            (fts-tx-delete-doc! tx iid rowid doc)
            (fts-tx-insert-doc! tx iid rowid doc))
        0)
      [(Conflict) -1])))

(define-fn (sql-fts-row-build-add! [build : (Mut IndexBuild)] [im : (Ref SqlIndex)]
                                   [row : (Ref (Slice SqlResultCell nc))] [nc : u64]
                                   [rowid : i64]) -> i32
  (let ([doc (fts-build-doc-from-cells im row nc)])
    (if (fts-build-add-doc! build rowid doc) 0 -1)))

;; Extract raw LE f32 bytes from `SqlResultCell` (BLOB or JSON TEXT).
;; Returns: 0 if NULL, 1 if valid f32 extracted into `out`, -1 if invalid.
(define-fn (sql-vec-extract-f32-bytes! [v : (Ref SqlResultCell)] [out : (Mut Bytes)]) -> i32
  (bytes-clear! out)
  (let ([tag (field v tag)])
    (cond
      [(= tag 5) 0]
      [(= tag 4)
       (let-view ([(s n) (sql-cell-bytes v)])
         (if (or (= n 0) (!= (bitand n 3) 0))
             -1
             (begin (bytes-append-slice! out s n) 1)))]
      [(= tag 3)
       (let-view ([(s n) (sql-cell-bytes v)])
         (if (= n 0)
             -1
             (let ([pr (vec-parse-json s n)])
               (if (not (field pr ok))
                   -1
                   (with-view ([b pr -> blob])
                     (let ([bl (bytes-len b)])
                       (if (or (= bl 0) (!= (bitand bl 3) 0))
                           -1
                           (begin (bytes-append! out b) 1))))))))]
      [else -1])))

(define-fn (sql-vec-row-tx-insert! [tx : (Mut TxState)] [im : (Ref SqlIndex)]
                                   [row : (Ref (Slice SqlResultCell nc))] [nc : u64]
                                   [rowid : i64]) -> i32
  (let ([ci (array-ref (field im col-idxs) 0)])
    (when (or (< ci 0) (>= (zext u64 ci) nc)) (return 0))
    (var [vb : Bytes (bytes-empty)])
    (let ([ex (let-view ([c (slice-at row (zext u64 ci))])
                (sql-vec-extract-f32-bytes! c vb))])
      (when (= ex 0) (return 0))
      (when (< ex 0) (return -2))
      (let ([iid (zext u32 (if (>= (field im engine-idx-id) 0) (field im engine-idx-id) 0))])
        (handle
          (if (= (field im index-kind) SE_IDX_VEC_IVF)
              (if (vec-ivf-tx-insert! tx iid rowid vb (field im vec-dims) (field im vec-quant)) 0 -2)
              (if (vec-tx-insert-flat! tx iid rowid vb (field im vec-dims) (field im vec-quant)) 0 -2))
          [(Conflict) -1])))))

(define-fn (sql-vec-row-tx-delete! [tx : (Mut TxState)] [im : (Ref SqlIndex)]
                                   [rowid : i64]) -> i32
  (let ([iid (zext u32 (if (>= (field im engine-idx-id) 0) (field im engine-idx-id) 0))])
    (handle
      (begin
        (if (= (field im index-kind) SE_IDX_VEC_IVF)
            (vec-ivf-tx-delete! tx iid rowid)
            (vec-tx-delete-flat! tx iid rowid))
        0)
      [(Conflict) -1])))

(define-fn (sql-vec-row-ivf-add! [b : (Mut IvfBuilder)] [im : (Ref SqlIndex)]
                                 [row : (Ref (Slice SqlResultCell nc))] [nc : u64]
                                 [rowid : i64]) -> i32
  (let ([ci (array-ref (field im col-idxs) 0)])
    (when (or (< ci 0) (>= (zext u64 ci) nc)) (return 0))
    (var [vb : Bytes (bytes-empty)])
    (let ([ex (let-view ([c (slice-at row (zext u64 ci))])
                (sql-vec-extract-f32-bytes! c vb))])
      (when (= ex 0) (return 0))
      (when (< ex 0) (return -2))
      (if (ivf-builder-add! b rowid vb) 0 -2))))

;; ============================================================================
;; 2. FTS Search, Candidate Phrase Verification & Caching
;; ============================================================================

(define-fn (fts-collect-col-names [im : (Ref SqlIndex)]) -> (Vec Bytes)
  (let ([out (vec-new #:types (Bytes))]
        [n-cols (zext u64 (if (> (field im ncols) 0) (field im ncols) 0))])
    (with-view ([cs im -> cols])
      (let-view ([(xs n) (vec-slice cs)])
        (for-index ([k n-cols])
          (if (< k n)
              (let-view ([cn (slice-at xs k)])
                (let ([clen (se-cstr-len cn)])
                  (let-view ([(s m) (bytes-slice cn)])
                    (let ([take (min clen m)])
                      (let-view ([sub (sub-slice s 0 take)])
                        (vec-push! out (bytes-from-slice sub take)))))))
              (vec-push! out (bytes-empty))))))
    out))

(define-fn (fts-build-opts-from-im [im : (Ref SqlIndex)] [k1 : f64] [b : f64]
                                   [limit : u64]) -> FtsSearchOpts
  (var [opts : FtsSearchOpts (fts-search-opts-default (field im fts-stemmer) limit)])
  (when (f> k1 0.0) (set-field! opts k1 k1))
  (when (and (f>= b 0.0) (f<= b 1.0)) (set-field! opts b b))
  (let ([nw (min (zext u64 (field im fts-n-weights)) 16)]
        [imw (field im fts-weights)])
    (when (> nw 0)
      (set-field! opts n-weights (trunc u8 nw))
      (with-view #:mut ([ws (field opts weights)])
        (loop ([i : u64 0]) #:invariant (and (<= i nw) (<= nw 16))
          (when (< i nw)
            (array-set! ws i (array-ref imw i))
            (recur (+! i 1)))))))
  opts)

;; Verify all phrases on one raw table record `raw[0..rlen)`.
;; Returns: 1 = all phrases matched, 0 = not matched, -1 = corrupt record.
(define-fn (fts-verify-record-phrases [tm : (Ref SqlTable)] [im : (Ref SqlIndex)]
                                      [q : (Ref FtsQuery)] [phrases : (Ref (Vec FtsPhraseCheck))]
                                      [rowid : i64] [col-mask : u64]
                                      [raw : (Ref (Slice u8 rlen))] [rlen : u64]) -> i32
  (let ([nc-i (field (field tm layout) ncols)]
        [pk   (field (field tm layout) int-pk-col)])
    (when (or (< nc-i 0) (> nc-i 64)) (return -1))
    (let ([nc (zext u64 nc-i)])
      (var [cells : (Array BvCell 64) (array-repeat (bv-cell-null) 64)])
      (var [slab : Bytes (bytes-empty)])
      (var [info : RecordInfo (RecordInfo -1 0 0 0 -1)])
      (let ([end (let-view #:mut ([cs (array-slice cells)])
                   (let-view #:mut ([dst (sub-slice cs 0 nc)])
                     (bv-decode-record! raw rlen rowid pk col-mask 0 #f slab dst nc info)))])
        (when (> end nc) (return -1))
        (let ([im-ncols (min (zext u64 (if (> (field im ncols) 0) (field im ncols) 0)) 16)]
              [cidxs    (field im col-idxs)]
              [stemmer  (field im fts-stemmer)])
          (with-view ([tcols tm -> cols] [pterms q -> phrase-terms])
            (let-view ([(tcs tcn) (vec-slice tcols)]
                       [(ps pn)   (vec-slice phrases)]
                       [cs        (array-slice cells)])
              (var [all-ok : bool #t])
              (for-index ([pi pn])
                (when all-ok
                  (let* ([pc (slice-ref ps pi)]
                         [cf (field pc col-filter)]
                         [pstart (field pc start)]
                         [plen   (field pc len)])
                    (var [pmatch : bool #f])
                    (if (and (>= cf 0) (< (zext u64 cf) im-ncols))
                        (let ([ci (array-ref cidxs (zext u64 cf))])
                          (when (and (>= ci 0) (< (zext u64 ci) nc))
                            (let ([u (zext u64 ci)])
                              (if (< u end)
                                  (let ([bc (slice-ref cs u)])
                                    (when (= (field bc tag) 3)
                                      (let ([off (field bc off)] [ln (field bc len)])
                                        (when (and (> ln 0) (<= off rlen) (<= ln (- rlen off)))
                                          (let-view ([sub (sub-slice raw off ln)])
                                            (set! pmatch (fts-text-matches-phrase? sub ln pterms pstart plen stemmer)))))))
                                  (when (< u tcn)
                                    (let-view ([cm (slice-at tcs u)])
                                      (when (and (field cm has-default) (= (field (field cm default-val) tag) 3))
                                        (with-view ([dv cm -> default-val])
                                          (let-view ([(ds dn) (sql-cell-bytes dv)])
                                            (when (> dn 0)
                                              (set! pmatch (fts-text-matches-phrase? ds dn pterms pstart plen stemmer))))))))))))
                        (when (= cf -1)
                          (loop ([k : u64 0]) #:invariant (and (<= k im-ncols) (<= im-ncols 16))
                            (when (and (< k im-ncols) (not pmatch))
                              (let ([ci (array-ref cidxs k)])
                                (when (and (>= ci 0) (< (zext u64 ci) nc))
                                  (let ([u (zext u64 ci)])
                                    (if (< u end)
                                        (let ([bc (slice-ref cs u)])
                                          (when (= (field bc tag) 3)
                                            (let ([off (field bc off)] [ln (field bc len)])
                                              (when (and (> ln 0) (<= off rlen) (<= ln (- rlen off)))
                                                (let-view ([sub (sub-slice raw off ln)])
                                                  (set! pmatch (fts-text-matches-phrase? sub ln pterms pstart plen stemmer)))))))
                                        (when (< u tcn)
                                          (let-view ([cm (slice-at tcs u)])
                                            (when (and (field cm has-default) (= (field (field cm default-val) tag) 3))
                                              (with-view ([dv cm -> default-val])
                                                (let-view ([(ds dn) (sql-cell-bytes dv)])
                                                  (when (> dn 0)
                                                    (set! pmatch (fts-text-matches-phrase? ds dn pterms pstart plen stemmer))))))))))))
                              (recur (+! k 1))))))
                    (when (not pmatch) (set! all-ok #f)))))
              (if all-ok 1 0))))))))

(define-fn (fts-cache-find [cache : (Ref SqlSearchCache)] [sdb-tag : u64] [idx-id : i32]
                           [q : (Ref (Slice u8 qlen))] [qlen : u64]
                           [k1 : f64] [b : f64] [req-limit : u64] [reuse-limited : bool]) -> i64
  (with-view ([fs cache -> fts])
    (let-view ([(xs n) (vec-slice fs)])
      (loop ([i : u64 0]) #:invariant (<= i n)
        (if (>= i n)
            -1
            (let ([hit (let-view ([ce (slice-at xs i)])
                         (and (= (field ce sdb-tag) sdb-tag)
                              (= (field ce index-id) idx-id)
                              (f= (field ce k1) k1)
                              (f= (field ce b) b)
                              (or (= (field ce limit) req-limit)
                                  (and reuse-limited (= req-limit 0)))
                              (with-view ([cq ce -> query]) (se-bytes-eq-slice? cq q qlen))))])
              (if hit (zext i64 i) (recur (+! i 1)))))))))

(define-effect (SeFetchRow [tid : u32] [rid : i64]) -> OptBytes #:call)
(define-effect (SePrefetch [tid : u32] [rids : (Ref (Vec i64))]) -> Unit #:call)
(define-effect (SeRunFts [q : (Ref FtsQuery)] [opts : (Ref FtsSearchOpts)]) -> FtsSearchResult #:call)
(define-effect (SeRunVec [qb : (Ref Bytes)] [cand-k : u64]) -> VecResult #:call)

(define-fn (fts-run-and-cache-core! [cache : (Mut SqlSearchCache)] [sdb-tag : u64]
                                    [im : (Ref SqlIndex)] [tm : (Ref SqlTable)]
                                    [has-tm : bool] [tid : u32]
                                    [q-str : (Ref (Slice u8 qlen))] [qlen : u64]
                                    [k1 : f64] [b : f64]
                                    [req-limit : u64] [reuse-limited : bool]
                                    [out-slot : (Mut i64)]
                                    [err : (Mut (Slice u8 ecap))] [ecap : u64]) -> i32
  #:effects (SeRunFts SeFetchRow)
  (mut-set! out-slot -1)
  (let* ([idx-id (field im engine-idx-id)]
         [cached (fts-cache-find cache sdb-tag idx-id q-str qlen k1 b req-limit reuse-limited)])
    (when (>= cached 0)
      (mut-set! out-slot cached)
      (return SE_OK))
    (let* ([cols (fts-collect-col-names im)]
           [opts (fts-build-opts-from-im im k1 b req-limit)]
           [fq   (if (= qlen 0)
                     (FtsQuery (vec-new #:types (FtsQNode)) (vec-new #:types (Bytes)) -1 #f)
                     (fts-parse-query q-str qlen cols (field im fts-stemmer)))]
           [res  (perform SeRunFts fq opts)])
      (when (!= (sqlite_io_peek_page_err) 0) (return SE_IOERR))
      (let ([n-phrases (with-view ([ps res -> phrases]) (vec-len ps))]
            [raw-n     (with-view ([hs res -> hits]) (vec-len hs))])
        (var [col-mask : u64 0])
        (when (and (> n-phrases 0) has-tm)
          (let ([im-nc (min (zext u64 (if (> (field im ncols) 0) (field im ncols) 0)) 16)]
                [cidxs (field im col-idxs)])
            (loop ([k : u64 0]) #:invariant (and (<= k im-nc) (<= im-nc 16))
              (when (< k im-nc)
                (let ([ci (array-ref cidxs k)])
                  (when (and (>= ci 0) (< ci 64))
                    (set! col-mask (bitor col-mask (shl (zext u64 1) (zext u64 ci))))))
                (recur (+! k 1))))))
        (var [hits : (Vec VecCacheHit) (vec-with-cap #:types (VecCacheHit) raw-n)])
        (var [kept : u64 0])
        (var [stop : bool #f])
        (with-view ([rhs res -> hits] [phs res -> phrases])
          (let-view ([(xs rn) (vec-slice rhs)])
            (loop ([i : u64 0]) #:invariant (<= i rn)
              (when (and (< i rn) (not stop))
                (let* ([rh (slice-ref xs i)]
                       [rid (field rh rowid)]
                       [sc  (field rh score)])
                  (var [keep : i32 1])
                  (when (and (> n-phrases 0) has-tm)
                    (match (perform SeFetchRow tid rid)
                      [(NoBytes)
                       (when (!= (sqlite_io_peek_page_err) 0) (return SE_IOERR))
                       (set! keep 0)]
                      [(SomeBytes rb)
                       (when (!= (sqlite_io_peek_page_err) 0) (return SE_IOERR))
                       (let ([vrc (let-view ([(rs rl) (bytes-slice rb)])
                                    (fts-verify-record-phrases tm im fq phs rid col-mask rs rl))])
                         (when (< vrc 0)
                           (let ([m (bytes-lit "corrupt record")]) (se-write-err! err ecap m))
                           (return SE_CORRUPT))
                         (set! keep vrc))]))
                  (when (!= keep 0)
                    (set! kept (+ kept 1))
                    (vec-push! hits (VecCacheHit rid sc (zext i64 kept)))
                    (when (and (> req-limit 0) (> n-phrases 0) (>= kept req-limit))
                      (set! stop #t))))
                (recur (+! i 1))))))
        (let* ([by-rid (se-clone-hits-sorted-by-rowid hits)]
               [qb     (bytes-from-slice q-str qlen)]
               [slot   (with-view ([fs cache -> fts]) (vec-len fs))])
          (with-view #:mut ([fs cache -> fts])
            (vec-push! fs (FtsCacheSlot sdb-tag idx-id qb k1 b req-limit hits by-rid)))
          (mut-set! out-slot (zext i64 slot))
          SE_OK)))))

(define-fn (sql-fts-run-and-cache-tx! [cache : (Mut SqlSearchCache)] [sdb-tag : u64]
                                      [tx : (Mut TxState)] [im : (Ref SqlIndex)]
                                      [tm : (Ref SqlTable)] [has-tm : bool] [tid : u32]
                                      [q : (Ref (Slice u8 qlen))] [qlen : u64]
                                      [k1 : f64] [b : f64]
                                      [req-limit : u64] [reuse-limited : bool]
                                      [out-slot : (Mut i64)]
                                      [err : (Mut (Slice u8 ecap))] [ecap : u64]) -> i32
  (let ([iid (zext u32 (if (>= (field im engine-idx-id) 0) (field im engine-idx-id) 0))])
    (handle
      (fts-run-and-cache-core! cache sdb-tag im tm has-tm tid q qlen k1 b req-limit reuse-limited
                               out-slot err ecap)
      [(SeRunFts fq opts) (fts-search-tx tx iid fq opts)]
      [(SeFetchRow t r)   (se-tx-fetch-row tx t r)])))

(define-fn (sql-fts-run-and-cache-eng! [cache : (Mut SqlSearchCache)] [sdb-tag : u64]
                                       [eng : (Ref DbEngine)] [im : (Ref SqlIndex)]
                                       [tm : (Ref SqlTable)] [has-tm : bool] [tid : u32]
                                       [q : (Ref (Slice u8 qlen))] [qlen : u64]
                                       [k1 : f64] [b : f64]
                                       [req-limit : u64] [reuse-limited : bool]
                                       [out-slot : (Mut i64)]
                                       [err : (Mut (Slice u8 ecap))] [ecap : u64]) -> i32
  (let ([iid (zext u32 (if (>= (field im engine-idx-id) 0) (field im engine-idx-id) 0))])
    (handle
      (fts-run-and-cache-core! cache sdb-tag im tm has-tm tid q qlen k1 b req-limit reuse-limited
                               out-slot err ecap)
      [(SeRunFts fq opts) (fts-search-engine eng iid fq opts)]
      [(SeFetchRow t r)   (se-eng-fetch-row eng t r)])))

(define-fn (sql-fts-slot-lookup [cache : (Ref SqlSearchCache)] [slot : i64] [rowid : i64]
                                [out-score : (Mut f64)] [out-rank : (Mut i64)]) -> bool
  (when (< slot 0) (return #f))
  (let ([u (zext u64 slot)])
    (with-view ([fs cache -> fts])
      (let-view ([(xs n) (vec-slice fs)])
        (if (< u n)
            (let-view ([ce (slice-at xs u)])
              (with-view ([br ce -> by-rowid])
                (se-lookup-in-vec br rowid out-score out-rank)))
            #f)))))

(define-fn (sql-fts-slot-rids [cache : (Ref SqlSearchCache)] [slot : i64]) -> SqlRowidList
  (when (< slot 0) (return (SqlRowidList (vec-new #:types (i64)))))
  (let ([u (zext u64 slot)])
    (with-view ([fs cache -> fts])
      (let-view ([(xs n) (vec-slice fs)])
        (if (< u n)
            (let-view ([ce (slice-at xs u)])
              (with-view ([hs ce -> hits]) (se-extract-rids hs)))
            (SqlRowidList (vec-new #:types (i64))))))))

;; ============================================================================
;; 3. Vector Exact Row Distance, 2-Stage Reranking & Caching
;; ============================================================================

;; Decode `im.col-idxs[0]` from raw record and compute exact `f32` vector distance.
;; Returns: 1 = computed, 0 = NULL/absent/wrong-len, -1 = corrupt record.
(define-fn (vec-exact-record-dist [tm : (Ref SqlTable)] [im : (Ref SqlIndex)]
                                  [rowid : i64]
                                  [q : (Ref (Slice u8 qlen))] [qlen : u64]
                                  [col-mask : u64]
                                  [raw : (Ref (Slice u8 rlen))] [rlen : u64]
                                  [out-dist : (Mut f64)]) -> i32
  (let ([nc-i (field (field tm layout) ncols)]
        [pk   (field (field tm layout) int-pk-col)]
        [ci   (array-ref (field im col-idxs) 0)])
    (when (or (< nc-i 0) (> nc-i 64)) (return -1))
    (let ([nc (zext u64 nc-i)])
      (var [cells : (Array BvCell 64) (array-repeat (bv-cell-null) 64)])
      (var [slab : Bytes (bytes-empty)])
      (var [info : RecordInfo (RecordInfo -1 0 0 0 -1)])
      (let ([end (let-view #:mut ([cs (array-slice cells)])
                   (let-view #:mut ([dst (sub-slice cs 0 nc)])
                     (bv-decode-record! raw rlen rowid pk col-mask 0 #f slab dst nc info)))])
        (when (> end nc) (return -1))
        (when (or (< ci 0) (>= (zext u64 ci) nc)) (return 0))
        (let ([u (zext u64 ci)])
          (if (< u end)
              (let ([bc (let-view ([cs (array-slice cells)]) (slice-ref cs u))])
                (let ([tag (field bc tag)] [off (field bc off)] [ln (field bc len)])
                  (cond
                    [(and (= tag 4) (= ln qlen) (> ln 0) (<= off rlen) (<= ln (- rlen off)))
                     (let-view ([vp (sub-slice raw off ln)])
                       (mut-set! out-dist (vec-f32-dist q qlen vp ln (field im vec-metric)))
                       1)]
                    [(and (= tag 3) (> ln 0) (<= off rlen) (<= ln (- rlen off)))
                     (let ([pr (let-view ([sp (sub-slice raw off ln)]) (vec-parse-json sp ln))])
                       (if (not (field pr ok))
                           0
                           (with-view ([vb pr -> blob])
                             (let-view ([(vp vl) (bytes-slice vb)])
                               (if (= vl qlen)
                                   (begin
                                     (mut-set! out-dist (vec-f32-dist q qlen vp vl (field im vec-metric)))
                                     1)
                                   0)))))]
                    [else 0])))
              (with-view ([tcols tm -> cols])
                (let-view ([(tcs tcn) (vec-slice tcols)])
                  (if (< u tcn)
                      (let-view ([cm (slice-at tcs u)])
                        (if (not (field cm has-default))
                            0
                            (begin
                              (var [vb : Bytes (bytes-empty)])
                              (let ([ex (with-view ([dv cm -> default-val])
                                          (sql-vec-extract-f32-bytes! dv vb))])
                                (if (and (= ex 1) (= (bytes-len vb) qlen))
                                    (let-view ([(vp vl) (bytes-slice vb)])
                                      (mut-set! out-dist (vec-f32-dist q qlen vp vl (field im vec-metric)))
                                      1)
                                    0)))))
                      0)))))))))

(define-fn (vec-exact-row-dist-core! [tm : (Ref SqlTable)] [im : (Ref SqlIndex)]
                                     [tid : u32] [rowid : i64]
                                     [q : (Ref (Slice u8 qlen))] [qlen : u64]
                                     [col-mask : u64]
                                     [out-dist : (Mut f64)]
                                     [err : (Mut (Slice u8 ecap))] [ecap : u64]) -> i32
  #:effects (SeFetchRow)
  (match (perform SeFetchRow tid rowid)
    [(NoBytes)
     (if (!= (sqlite_io_peek_page_err) 0) SE_IOERR 0)]
    [(SomeBytes rb)
     (when (!= (sqlite_io_peek_page_err) 0) (return SE_IOERR))
     (let ([rc (let-view ([(rs rl) (bytes-slice rb)])
                 (vec-exact-record-dist tm im rowid q qlen col-mask rs rl out-dist))])
       (when (< rc 0)
         (let ([m (bytes-lit "corrupt record")]) (se-write-err! err ecap m))
         (return SE_CORRUPT))
       rc)]))

(define-fn (sql-vec-exact-row-dist-tx! [tx : (Mut TxState)] [tm : (Ref SqlTable)]
                                       [im : (Ref SqlIndex)] [tid : u32] [rowid : i64]
                                       [q : (Ref (Slice u8 qlen))] [qlen : u64]
                                       [out-dist : (Mut f64)]
                                       [err : (Mut (Slice u8 ecap))] [ecap : u64]) -> i32
  (let* ([ci (array-ref (field im col-idxs) 0)]
         [cmask (if (and (>= ci 0) (< ci 64)) (shl (zext u64 1) (zext u64 ci)) 0)])
    (handle
      (vec-exact-row-dist-core! tm im tid rowid q qlen cmask out-dist err ecap)
      [(SeFetchRow t r) (se-tx-fetch-row tx t r)])))

(define-fn (sql-vec-exact-row-dist-eng! [eng : (Ref DbEngine)] [tm : (Ref SqlTable)]
                                        [im : (Ref SqlIndex)] [tid : u32] [rowid : i64]
                                        [q : (Ref (Slice u8 qlen))] [qlen : u64]
                                        [out-dist : (Mut f64)]
                                        [err : (Mut (Slice u8 ecap))] [ecap : u64]) -> i32
  (let* ([ci (array-ref (field im col-idxs) 0)]
         [cmask (if (and (>= ci 0) (< ci 64)) (shl (zext u64 1) (zext u64 ci)) 0)])
    (handle
      (vec-exact-row-dist-core! tm im tid rowid q qlen cmask out-dist err ecap)
      [(SeFetchRow t r) (se-eng-fetch-row eng t r)])))

(define-fn (vec-format-dim-err! [dims : u32] [qlen : u64]
                                [err : (Mut (Slice u8 ecap))] [ecap : u64]) -> Unit
  (let ([m (bytes-lit "vector query dimension mismatch: expected ")])
    (ext-uint! m (zext u64 dims) 1)
    (bytes-append-lit! m " dims, got ")
    (ext-uint! m (shr qlen 2) 1)
    (se-write-err! err ecap m)))

(define-fn (vec-search-raw-core! [im : (Ref SqlIndex)] [tm : (Ref SqlTable)]
                                 [has-tm : bool] [tid : u32]
                                 [q : (Ref (Slice u8 qlen))] [qlen : u64]
                                 [k : u64] [eff-np : u32]
                                 [out-rc : (Mut i32)]
                                 [err : (Mut (Slice u8 ecap))] [ecap : u64]) -> SqlVecHitList
  #:effects (SeRunVec SePrefetch SeFetchRow)
  (mut-set! out-rc SE_OK)
  (let ([expect-bytes (* (zext u64 (field im vec-dims)) 4)])
    (when (!= qlen expect-bytes)
      (vec-format-dim-err! (field im vec-dims) qlen err ecap)
      (mut-set! out-rc SE_ERROR)
      (return (SqlVecHitList (vec-new #:types (VecCacheHit)))))
    (when (= k 0)
      (return (SqlVecHitList (vec-new #:types (VecCacheHit)))))
    (let* ([quant (field im vec-quant)]
           [do-rerank (and has-tm (or (= quant SE_QUANT_SQ8) (= quant SE_QUANT_BIT)))]
           [cand-k (if do-rerank
                       (let* ([mult : u64 (if (= quant SE_QUANT_BIT) 16 4)]
                              [ov   (if (> k 100000) 100000 (* k mult))])
                         (min (max ov 32) 100000))
                       k)]
           [qb  (bytes-from-slice q qlen)]
           [res (perform SeRunVec qb cand-k)])
      (when (!= (sqlite_io_peek_page_err) 0)
        (mut-set! out-rc SE_IOERR)
        (return (SqlVecHitList (vec-new #:types (VecCacheHit)))))
      (let ([raw-n (with-view ([hs res -> hits]) (vec-len hs))])
        (when (= raw-n 0)
          (return (SqlVecHitList (vec-new #:types (VecCacheHit)))))
        ;; Pass 1 parallel prefetch
        (when (and do-rerank has-tm (> raw-n 1))
          (let ([crids (vec-with-cap #:types (i64) raw-n)])
            (with-view ([hs res -> hits])
              (let-view ([(xs rn) (vec-slice hs)])
                (for-index ([i rn]) (vec-push! crids (field (slice-ref xs i) rowid)))))
            (perform SePrefetch tid crids)))
        (let* ([ci (array-ref (field im col-idxs) 0)]
               [col-mask (if (and do-rerank has-tm (>= ci 0) (< ci 64))
                             (shl (zext u64 1) (zext u64 ci))
                             0)])
          (var [hits : (Vec VecCacheHit) (vec-with-cap #:types (VecCacheHit) raw-n)])
          (with-view ([hs res -> hits])
            (let-view ([(xs rn) (vec-slice hs)])
              (for-index ([i rn])
                (let* ([rh (slice-ref xs i)]
                       [rid (field rh rowid)])
                  (var [dist : f64 (field rh dist)])
                  (when (and do-rerank has-tm)
                    (var [edist : f64 dist])
                    (let ([rrc (vec-exact-row-dist-core! tm im tid rid q qlen col-mask edist err ecap)])
                      (when (or (= rrc SE_IOERR) (= rrc SE_CORRUPT))
                        (mut-set! out-rc rrc)
                        (return (SqlVecHitList (vec-new #:types (VecCacheHit)))))
                      (when (= rrc 1) (set! dist edist)))
                    ;; Pass 2 prefetch after row 0 warms cold internal B-tree nodes
                    (when (and (= i 0) (> rn 1))
                      (let ([rest (vec-with-cap #:types (i64) (- rn 1))])
                        (loop ([j : u64 1]) #:invariant (<= j rn)
                          (when (< j rn)
                            (vec-push! rest (field (slice-ref xs j) rowid))
                            (recur (+! j 1))))
                        (perform SePrefetch tid rest))))
                  (vec-push! hits (VecCacheHit rid dist 0))))))
          (when (and do-rerank (> (vec-len hits) 1))
            (let-view #:mut ([(ms mn) (vec-mut-slice hits)])
              (vec-hits-sort-by-dist! ms mn)))
          (when (> (vec-len hits) k)
            (vec-truncate! hits k))
          (SqlVecHitList hits))))))

(define-fn (sql-vec-search-raw-tx! [tx : (Mut TxState)] [im : (Ref SqlIndex)]
                                   [tm : (Ref SqlTable)] [has-tm : bool] [tid : u32]
                                   [q : (Ref (Slice u8 qlen))] [qlen : u64]
                                   [k : u64] [eff-np : u32]
                                   [out-rc : (Mut i32)]
                                   [err : (Mut (Slice u8 ecap))] [ecap : u64]) -> SqlVecHitList
  (let ([iid (zext u32 (if (>= (field im engine-idx-id) 0) (field im engine-idx-id) 0))]
        [is-ivf (= (field im index-kind) SE_IDX_VEC_IVF)]
        [dims (field im vec-dims)] [metric (field im vec-metric)] [quant (field im vec-quant)])
    (handle
      (vec-search-raw-core! im tm has-tm tid q qlen k eff-np out-rc err ecap)
      [(SeRunVec qb ck)
       (handle
         (if is-ivf
             (vec-search-ivf-tx tx iid qb dims metric quant ck eff-np)
             (vec-search-flat-tx tx iid qb dims metric quant ck))
         [(TableNotFound) (VecResult (vec-new #:types (VecHit)))])]
      [(SePrefetch t rids) (tx-prefetch-rowids! tx t rids)]
      [(SeFetchRow t r)    (se-tx-fetch-row tx t r)])))

(define-fn (sql-vec-search-raw-eng! [eng : (Ref DbEngine)] [im : (Ref SqlIndex)]
                                    [tm : (Ref SqlTable)] [has-tm : bool] [tid : u32]
                                    [q : (Ref (Slice u8 qlen))] [qlen : u64]
                                    [k : u64] [eff-np : u32]
                                    [out-rc : (Mut i32)]
                                    [err : (Mut (Slice u8 ecap))] [ecap : u64]) -> SqlVecHitList
  (let ([iid (zext u32 (if (>= (field im engine-idx-id) 0) (field im engine-idx-id) 0))]
        [is-ivf (= (field im index-kind) SE_IDX_VEC_IVF)]
        [dims (field im vec-dims)] [metric (field im vec-metric)] [quant (field im vec-quant)])
    (handle
      (vec-search-raw-core! im tm has-tm tid q qlen k eff-np out-rc err ecap)
      [(SeRunVec qb ck)
       (handle
         (if is-ivf
             (vec-search-ivf-engine eng iid qb dims metric quant ck eff-np)
             (vec-search-flat-engine eng iid qb dims metric quant ck))
         [(TableNotFound) (VecResult (vec-new #:types (VecHit)))])]
      [(SePrefetch t rids) (db-engine-prefetch-rowids! eng t rids)]
      [(SeFetchRow t r)    (se-eng-fetch-row eng t r)])))

(define-fn (vec-cache-find [cache : (Ref SqlSearchCache)] [sdb-tag : u64] [idx-id : i32]
                           [eff-np : u32] [k : u64]
                           [q : (Ref (Slice u8 qlen))] [qlen : u64]) -> i64
  (with-view ([vs cache -> vec])
    (let-view ([(xs n) (vec-slice vs)])
      (loop ([i : u64 0]) #:invariant (<= i n)
        (if (>= i n)
            -1
            (let ([hit (let-view ([ce (slice-at xs i)])
                         (and (= (field ce sdb-tag) sdb-tag)
                              (= (field ce index-id) idx-id)
                              (= (field ce nprobe) eff-np)
                              (= (field ce k) k)
                              (with-view ([cq ce -> query]) (se-bytes-eq-slice? cq q qlen))))])
              (if hit (zext i64 i) (recur (+! i 1)))))))))

(define-fn (sql-vec-cache-put-hits! [cache : (Mut SqlSearchCache)] [sdb-tag : u64]
                                    [idx-id : i32] [eff-np : u32] [k : u64]
                                    [q : (Ref (Slice u8 qlen))] [qlen : u64]
                                    [hits : (Vec VecCacheHit)]) -> i64
  (let-view #:mut ([(ms mn) (vec-mut-slice hits)])
    (for-index ([i mn])
      (let ([h (slice-ref ms i)])
        (slice-set! ms i (VecCacheHit (field h rowid) (field h dist) (zext i64 (+ i 1)))))))
  (let ([by-rid (se-clone-hits-sorted-by-rowid hits)]
        [existing (vec-cache-find cache sdb-tag idx-id eff-np k q qlen)])
    (if (>= existing 0)
        (let ([u (zext u64 existing)])
          (with-view #:mut ([vs cache -> vec])
            (let-view #:mut ([(xs n) (vec-mut-slice vs)])
              (when (< u n)
                (let-view #:mut ([ce (slice-at xs u)])
                  (set-field! ce hits hits)
                  (set-field! ce by-rowid by-rid)))))
          existing)
        (let ([qb (bytes-from-slice q qlen)]
              [slot (with-view ([vs cache -> vec]) (vec-len vs))])
          (with-view #:mut ([vs cache -> vec])
            (vec-push! vs (VecCacheSlot sdb-tag idx-id eff-np k qb hits by-rid)))
          (zext i64 slot)))))

(define-fn (vec-eff-nprobe [im : (Ref SqlIndex)] [req-np : u32]) -> u32
  (if (= (field im index-kind) SE_IDX_VEC_IVF)
      (if (> req-np 0) req-np (field im vec-nprobe))
      0))

(define-fn (sql-vec-run-and-cache-tx! [cache : (Mut SqlSearchCache)] [sdb-tag : u64]
                                      [tx : (Mut TxState)] [im : (Ref SqlIndex)]
                                      [tm : (Ref SqlTable)] [has-tm : bool] [tid : u32]
                                      [q : (Ref (Slice u8 qlen))] [qlen : u64]
                                      [k : u64] [req-np : u32]
                                      [out-slot : (Mut i64)]
                                      [err : (Mut (Slice u8 ecap))] [ecap : u64]) -> i32
  (mut-set! out-slot -1)
  (let* ([eff-np (vec-eff-nprobe im req-np)]
         [idx-id (field im engine-idx-id)]
         [cached (vec-cache-find cache sdb-tag idx-id eff-np k q qlen)])
    (when (>= cached 0)
      (mut-set! out-slot cached)
      (return SE_OK))
    (var [rc : i32 SE_OK])
    (var [hl : SqlVecHitList
           (sql-vec-search-raw-tx! tx im tm has-tm tid q qlen k eff-np rc err ecap)])
    (when (!= rc SE_OK) (return rc))
    (let ([hs (replace-field! hl hits (vec-new #:types (VecCacheHit)))])
      (mut-set! out-slot (sql-vec-cache-put-hits! cache sdb-tag idx-id eff-np k q qlen hs))
      SE_OK)))

(define-fn (sql-vec-run-and-cache-eng! [cache : (Mut SqlSearchCache)] [sdb-tag : u64]
                                       [eng : (Ref DbEngine)] [im : (Ref SqlIndex)]
                                       [tm : (Ref SqlTable)] [has-tm : bool] [tid : u32]
                                       [q : (Ref (Slice u8 qlen))] [qlen : u64]
                                       [k : u64] [req-np : u32]
                                       [out-slot : (Mut i64)]
                                       [err : (Mut (Slice u8 ecap))] [ecap : u64]) -> i32
  (mut-set! out-slot -1)
  (let* ([eff-np (vec-eff-nprobe im req-np)]
         [idx-id (field im engine-idx-id)]
         [cached (vec-cache-find cache sdb-tag idx-id eff-np k q qlen)])
    (when (>= cached 0)
      (mut-set! out-slot cached)
      (return SE_OK))
    (var [rc : i32 SE_OK])
    (var [hl : SqlVecHitList
           (sql-vec-search-raw-eng! eng im tm has-tm tid q qlen k eff-np rc err ecap)])
    (when (!= rc SE_OK) (return rc))
    (let ([hs (replace-field! hl hits (vec-new #:types (VecCacheHit)))])
      (mut-set! out-slot (sql-vec-cache-put-hits! cache sdb-tag idx-id eff-np k q qlen hs))
      SE_OK)))

(define-fn (sql-vec-slot-lookup [cache : (Ref SqlSearchCache)] [slot : i64] [rowid : i64]
                                [out-dist : (Mut f64)] [out-rank : (Mut i64)]) -> bool
  (when (< slot 0) (return #f))
  (let ([u (zext u64 slot)])
    (with-view ([vs cache -> vec])
      (let-view ([(xs n) (vec-slice vs)])
        (if (< u n)
            (let-view ([ce (slice-at xs u)])
              (with-view ([br ce -> by-rowid])
                (se-lookup-in-vec br rowid out-dist out-rank)))
            #f)))))

(define-fn (sql-vec-slot-rids [cache : (Ref SqlSearchCache)] [slot : i64]) -> SqlRowidList
  (when (< slot 0) (return (SqlRowidList (vec-new #:types (i64)))))
  (let ([u (zext u64 slot)])
    (with-view ([vs cache -> vec])
      (let-view ([(xs n) (vec-slice vs)])
        (if (< u n)
            (let-view ([ce (slice-at xs u)])
              (with-view ([hs ce -> hits]) (se-extract-rids hs)))
            (SqlRowidList (vec-new #:types (i64))))))))

(define-fn (sql-vec-find-any-k-lookup [cache : (Ref SqlSearchCache)] [sdb-tag : u64]
                                      [idx-id : i32] [q : (Ref (Slice u8 qlen))] [qlen : u64]
                                      [rowid : i64] [out-dist : (Mut f64)]) -> bool
  (with-view ([vs cache -> vec])
    (let-view ([(xs n) (vec-slice vs)])
      (loop ([i : u64 0]) #:invariant (<= i n)
        (if (>= i n)
            #f
            (let ([hit (let-view ([ce (slice-at xs i)])
                         (and (= (field ce sdb-tag) sdb-tag)
                              (= (field ce index-id) idx-id)
                              (with-view ([cq ce -> query]) (se-bytes-eq-slice? cq q qlen))))])
              (if hit
                  (let-view ([ce (slice-at xs i)])
                    (var [dr : i64 0])
                    (with-view ([br ce -> by-rowid])
                      (se-lookup-in-vec br rowid out-dist dr)))
                  (recur (+! i 1)))))))))

;; ============================================================================
;; 4. Relational Pre-Filter Exact Scoring & Hybrid OR-Union Deduplication
;; ============================================================================

;; Score exact `f32` vector distances across `rel-rows`, cache top-K in `cache`,
;; and transfer surviving rows matching `vec OR fts` into `out-rows` (zero Val deep-copy!).
(define-fn (sql-vec-prefilter-score-and-transfer! [cache : (Mut SqlSearchCache)]
                                                  [sdb-tag : u64]
                                                  [im : (Ref SqlIndex)]
                                                  [q : (Ref (Slice u8 qlen))] [qlen : u64]
                                                  [k : u64] [req-np : u32]
                                                  [vec-active : bool]
                                                  [fts-slot : i64]
                                                  [rel-rows : (Mut SqlResultRows)]
                                                  [out-rows : (Mut SqlResultRows)]) -> Unit
  (let ([vci (array-ref (field im col-idxs) 0)]
        [nrows (with-view ([rs rel-rows -> rows]) (vec-len rs))])
    (var [vslot : i64 -1])
    (when (and vec-active (> nrows 0) (>= vci 0))
      (let ([ucol (zext u64 vci)])
        (var [scored : (Vec VecCacheHit) (vec-with-cap #:types (VecCacheHit) nrows)])
        (var [vb : Bytes (bytes-empty)])
        (with-view ([rs rel-rows -> rows])
          (let-view ([(rx rn) (vec-slice rs)])
            (for-index ([r rn])
              (let-view ([row (slice-at rx r)])
                (with-view ([vals row -> values])
                  (let-view ([(cs nc) (boxed-slice-view vals)])
                    (when (< ucol nc)
                      (let-view ([cell (slice-at cs ucol)])
                        (let ([ex (sql-vec-extract-f32-bytes! cell vb)])
                          (when (and (= ex 1) (= (bytes-len vb) qlen))
                            (let ([d (let-view ([(vp vl) (bytes-slice vb)])
                                       (vec-f32-dist q qlen vp vl (field im vec-metric)))])
                              (vec-push! scored (VecCacheHit (field row rowid) d 0)))))))))))))
        (when (> (vec-len scored) 1)
          (let-view #:mut ([(ms mn) (vec-mut-slice scored)])
            (vec-hits-sort-by-dist! ms mn)))
        (when (> (vec-len scored) k)
          (vec-truncate! scored k))
        (let ([eff-np (vec-eff-nprobe im req-np)])
          (set! vslot
            (sql-vec-cache-put-hits! cache sdb-tag (field im engine-idx-id) eff-np k q qlen scored)))))
    ;; Move surviving rows from `rel-rows` to `out-rows`
    (var [src-vec : (Vec SqlResultRow) (replace-field! rel-rows rows (vec-new #:types (SqlResultRow)))])
    (let ([total (vec-len src-vec)])
      (var [tmp-rev : (Vec SqlResultRow) (vec-new #:types (SqlResultRow))])
      (loop ()
        (match (vec-pop! src-vec)
          [(VecNone) (void)]
          [(VecSome row)
           (let ([rid (field row rowid)])
             (var [dd : f64 0.0])
             (var [dr : i64 0])
             (let ([in-vec (and (>= vslot 0) (sql-vec-slot-lookup cache vslot rid dd dr))]
                   [in-fts (and (>= fts-slot 0) (sql-fts-slot-lookup cache fts-slot rid dd dr))])
               (when (or in-vec in-fts)
                 (vec-push! tmp-rev row))))
           (recur)]))
      (ignore total)
      (loop ()
        (match (vec-pop! tmp-rev)
          [(VecNone) (void)]
          [(VecSome row)
           (var [rm : SqlResultRow row])
           (sql-results-push! out-rows rm)
           (recur)])))))

;; Build deduplicated union of FTS rowids + Vector rowids.
(define-fn (sql-search-hybrid-union-rids [cache : (Ref SqlSearchCache)]
                                         [fts-slot : i64] [vec-slot : i64]) -> SqlRowidList
  (let ([out (vec-new #:types (i64))])
    (when (>= fts-slot 0)
      (let ([u (zext u64 fts-slot)])
        (with-view ([fs cache -> fts])
          (let-view ([(xs n) (vec-slice fs)])
            (when (< u n)
              (let-view ([ce (slice-at xs u)])
                (with-view ([hs ce -> hits])
                  (let-view ([(hx hn) (vec-slice hs)])
                    (for-index ([i hn])
                      (vec-push! out (field (slice-ref hx i) rowid)))))))))))
    (when (>= vec-slot 0)
      (let ([u (zext u64 vec-slot)])
        (with-view ([vs cache -> vec])
          (let-view ([(xs n) (vec-slice vs)])
            (when (< u n)
              (let-view ([ce (slice-at xs u)])
                (with-view ([hs ce -> hits])
                  (let-view ([(hx hn) (vec-slice hs)])
                    (for-index ([i hn])
                      (let ([rid (field (slice-ref hx i) rowid)])
                        (var [dd : f64 0.0])
                        (var [dr : i64 0])
                        (unless (sql-fts-slot-lookup cache fts-slot rid dd dr)
                          (vec-push! out rid))))))))))))
    (SqlRowidList out)))
