#lang bedrock

;; 0-Unsafe, Z3-Verified Engine-Facing Async S3 / Object-Storage Runtime (`sqlite/s3-runtime.rkt`).
;;
;; Migrates ALL of Section 8 of `sqlite/s3_store.c` (~2,070 LOC of handle table,
;; key formatting, single-flight coalescing, ring/disk cache orchestration,
;; adaptive readahead dispatch, deferred GC queue, branch/snapshot ref routing,
;; URI/env config builder, and stats) into 100% safe `#lang bedrock`:
;;   - 16-way sharded `OnceBox` handle table with per-shard drain `Condvar`
;;   - Direct embedded `S3StoreCache` (`sqlite/s3-cache.rkt`) with zero FFI hops
;;   - Zero raw `ObjStore *` or `ObjReq *` pointers across threads
;;   - Zero `unsafe`, zero `import-c` (all POSIX disk I/O & C vtable calls are effects)

(require bedrock/std/vec
         bedrock/std/hashmap
         bedrock/std/sync
         bedrock/std/once
         bedrock/std/bytes-sugar
         "../common/bytes.rkt"
         "s3-http.rkt"
         "s3-cache.rkt"
         "s3-mem.rkt"
         "s3-registry.rkt")

(provide OBJ_DEFAULT_CHUNKPAGES
         OBJ_MAX_CHUNKPAGES
         OBJ_RA_MAX_WINDOW
         ObjStats
         ObjCsprngU64
         ObjGetenv
         ObjMkdirP
         ObjDiskRead
         ObjDiskWriteAtomic
         ObjDiskUnlink
         ObjDiskUnlinkPrefix
         ObjDiskScanExisting
         ObjVtableGetRange
         ObjVtableGetHead
         ObjVtablePutCas
         ObjVtableDelete
         ObjMemOpsPtr
         s3-obj-open-custom!
         s3-obj-open-uri!
         s3-obj-close!
         s3-obj-req-complete!
         s3-obj-begin-read-page!
         s3-obj-prefetch-page!
         s3-obj-begin-put-seg!
         s3-obj-begin-get-head-cond!
         s3-obj-begin-cas-head!
         s3-obj-begin-delete-seg!
         s3-obj-begin-get-meta!
         s3-obj-begin-cas-meta!
         s3-obj-begin-delete-meta!
         s3-obj-set-ref-info!
         s3-obj-get-ref-info!
         s3-obj-set-head-rel-key!
         s3-obj-defer-gc-seg!
         s3-obj-deferred-gc-count
         s3-obj-ops
         s3-obj-take-deferred-gc-seg!
         s3-obj-peek-deferred-gc-seg
         s3-obj-seg-salt
         s3-obj-evict-page-cache!
         s3-obj-get-stats)

;; ============================================================================
;; Constants & Effects
;; ============================================================================

(define-const OBJ_DEFAULT_CHUNKPAGES : u64 16)
(define-const OBJ_MAX_CHUNKPAGES     : u64 256)
(define-const OBJ_RA_MAX_WINDOW      : u64 12)
(define-const OBJ_MAX_SEG_PAGES      : u64 65536)
(define-const OBJ_MAX_PUT_CACHE_LEN  : u64 67108864) ;; 64 MiB
(define-const STORE_SHARDS           : u64 16)

(define-effect (ObjCsprngU64) -> u64 #:call)
(define-effect (ObjGetenv [name : (Ref (Slice u8 nlen))] [nlen : u64]
                          [out : (Mut Bytes)]) -> bool #:call)
(define-effect (ObjMkdirP [path : (Ref (Slice u8 plen))] [plen : u64]) -> bool #:call)
(define-effect (ObjDiskRead [path : (Ref (Slice u8 plen))] [plen : u64]
                            [max-len : u64] [out : (Mut Bytes)]) -> bool #:call)
(define-effect (ObjDiskWriteAtomic [dir : (Ref (Slice u8 dlen))] [dlen : u64]
                                   [fname : (Ref (Slice u8 flen))] [flen : u64]
                                   [data : (Ref (Slice u8 n))] [n : u64]) -> bool #:call)
(define-effect (ObjDiskUnlink [path : (Ref (Slice u8 plen))] [plen : u64]) -> Unit #:call)
(define-effect (ObjDiskUnlinkPrefix [dir : (Ref (Slice u8 dlen))] [dlen : u64]
                                    [pref : (Ref (Slice u8 plen))] [plen : u64]) -> Unit #:call)
(define-effect (ObjDiskScanExisting [dir : (Ref (Slice u8 dlen))] [dlen : u64]
                                    [out-names : (Mut (Vec Bytes))]
                                    [out-sizes : (Mut (Vec u64))]) -> Unit #:call)
(define-effect (ObjVtableGetRange [ops : u64] [ops-ctx : u64]
                                  [key : (Ref (Slice u8 klen))] [klen : u64]
                                  [off : u64] [len : u64] [req-id : u64]) -> i32 #:call)
(define-effect (ObjVtableGetHead [ops : u64] [ops-ctx : u64]
                                 [key : (Ref (Slice u8 klen))] [klen : u64]
                                 [has-inm : bool]
                                 [inm : (Ref (Slice u8 ilen))] [ilen : u64]
                                 [req-id : u64]) -> i32 #:call)
(define-effect (ObjVtablePutCas [ops : u64] [ops-ctx : u64]
                                [key : (Ref (Slice u8 klen))] [klen : u64]
                                [has-im : bool]
                                [im : (Ref (Slice u8 ilen))] [ilen : u64]
                                [data : (Ref (Slice u8 dlen))] [dlen : u64]
                                [req-id : u64]) -> i32 #:call)
(define-effect (ObjVtableDelete [ops : u64] [ops-ctx : u64]
                                [key : (Ref (Slice u8 klen))] [klen : u64]
                                [req-id : u64]) -> i32 #:call)
(define-effect (ObjMemOpsPtr) -> u64 #:call)

;; ============================================================================
;; Data Structures
;; ============================================================================

;; Matches `sqlite_obj_stats_t` in `sqlite/s3_store.h` field-for-field.
(define-struct ObjStats #:layout c
  [gets            : u64]
  [puts            : u64]
  [cas-puts        : u64]
  [cas-conflicts   : u64]
  [deletes         : u64]
  [disk-cache-hits : u64]
  [ring-cache-hits : u64]
  [coalesced-hits  : u64]
  [prefetches      : u64]
  [bytes-read      : u64]
  [bytes-written   : u64]
  [peak-in-flight  : u64])

(define-fn (obj-stats-zero) -> ObjStats
  (ObjStats 0 0 0 0 0 0 0 0 0 0 0 0))

(define-struct ObjDeferredSeg #:layout c
  [seg-id     : u64]
  [retired-at : u64])

(define-struct ObjStore #:layout c
  [handle             : i64]
  [prefix             : Bytes]
  [prefix-hash        : u64]
  [seg-salt           : u64]
  [ops                : u64]
  [ops-ctx            : u64]
  [take-ownership     : bool]
  [shared-client-id   : u64]
  [chunk-pages        : u64]
  [disk-cache-enabled : bool]
  [cache-dir          : Bytes]
  [disk-budget-bytes  : u64]
  [closing            : bool]
  [handle-refs        : u64]
  [in-flight-ops      : u64]
  [head-rel-key       : Bytes]
  [ref-name           : Bytes]
  [ref-kind           : i32]
  [stats              : ObjStats]
  [cache              : S3StoreCache]
  [deferred-gc        : (Vec ObjDeferredSeg)])

(define-struct StoreShard #:layout c
  [mu       : (Mutex (HashMap i64 ObjStore))]
  [drain-cv : Condvar])

(define-struct StoreTable #:layout c
  [shards : (Vec StoreShard)])

;; Snapshot of immutable store metadata needed outside locks (disk I/O / backend call).
(define-struct StoreDiskCfg #:layout c
  [enabled      : bool]
  [cache-dir    : Bytes]
  [prefix-hash  : u64]
  [chunk-pages  : u64]
  [budget-bytes : u64])

(define-static G_STORE_TABLE   : (OnceBox StoreTable))
(define-static G_NEXT_HANDLE   : AtomicU64 1)

(define-fn (store-init-table) -> StoreTable
  (let ([shards (vec-with-cap #:types (StoreShard) STORE_SHARDS)])
    (loop ([i : u64 0]) #:invariant (<= i STORE_SHARDS)
      (when (< i STORE_SHARDS)
        (vec-push! shards (StoreShard (mutex-new (hashmap-new #:types (i64 ObjStore)))
                                      (condvar-new)))
        (recur (+ i 1))))
    (StoreTable shards)))

(define-fn (store-alloc-handle!) -> i64
  (let-view ([a (static-ref G_NEXT_HANDLE)])
    (let ([h (atomic-fetch-add! a 1 #:order relaxed)])
      (zext i64 (if (= h 0) (atomic-fetch-add! a 1 #:order relaxed) h)))))

(define-fn (store-shard-idx [handle : i64]) -> u64 #:inline always
  (bitand (zext u64 handle) (- STORE_SHARDS 1)))

;; ============================================================================
;; Pure Formatting, Hashing & Helper Utilities
;; ============================================================================

(define-fn (clamp-chunk-pages [cp : u64]) -> u64
  #:inline always
  #:ensures (and (>= result 1) (<= result OBJ_MAX_CHUNKPAGES))
  (cond
    [(= cp 0) 1]
    [(> cp OBJ_MAX_CHUNKPAGES) OBJ_MAX_CHUNKPAGES]
    [else cp]))

(define-fn (s3-fnv1a-slice [s : (Ref (Slice u8 n))] [n : u64]) -> u64
  (loop ([i : u64 0] [h : u64 #xcbf29ce484222325]) #:invariant (<= i n)
    (if (< i n)
        (let ([h1 (* (bitxor h (zext u64 (slice-ref s i))) #x100000001b3)])
          (recur (+ i 1) h1))
        h)))

(define-fn (lower-hex-nibble [v : u64]) -> u8 #:inline always
  (let ([d (bitand v 15)])
    (trunc u8 (if (< d 10) (+ 48 d) (+ 87 d)))))

;; Append lower-case hex of `val` with at least `min-digits` (up to 16).
(define-fn (append-lower-hex-min! [b : (Mut Bytes)] [val : u64] [min-digits : u64]) -> Unit
  (let* ([floor-nib : u64 (cond [(= min-digits 0) 0] [(> min-digits 16) 15] [else (- min-digits 1)])]
         [top0 : u64
          (loop ([k : u64 15]) #:invariant (<= k 15)
            (cond
              [(<= k floor-nib) floor-nib]
              [(!= (bitand (shr val (* k 4)) 15) 0) k]
              [else (recur (- k 1))]))]
         [top : u64 (if (> top0 15) 15 top0)]
         [digits (+ top 1)])
    (loop ([i : u64 0]) #:invariant (<= i digits)
      (when (< i digits)
        (let ([shift (* (- top i) 4)])
          (bytes-push! b (lower-hex-nibble (shr val shift))))
        (recur (+ i 1))))))

(define-fn (format-seg-key [prefix : (Ref Bytes)] [seg-id : u64]) -> Bytes
  (let ([plen (bytes-len prefix)]
        [out (bytes-with-cap (+ (bytes-len prefix) 32))])
    (when (> plen 0)
      (bytes-append! out prefix)
      (bytes-push! out 47)) ;; '/'
    (bytes-append-lit! out "seg/")
    (append-lower-hex-min! out seg-id 16)
    (bytes-append-lit! out ".cow")
    out))

(define-fn (format-meta-key-slice [prefix : (Ref Bytes)]
                                  [rel : (Ref (Slice u8 rlen))] [rlen : u64]) -> Bytes
  (let ([plen (bytes-len prefix)]
        [out (bytes-with-cap (+ (bytes-len prefix) (+ rlen 2)))])
    (when (> plen 0)
      (bytes-append! out prefix)
      (bytes-push! out 47))
    (when (> rlen 0)
      (bytes-append-slice! out rel rlen))
    out))

(define-fn (format-head-key [prefix : (Ref Bytes)] [head-rel : (Ref Bytes)]) -> Bytes
  (if (> (bytes-len head-rel) 0)
      (let-view ([(rs rl) (bytes-slice head-rel)])
        (format-meta-key-slice prefix rs rl))
      (let-view ([rs (slice-lit "meta/head")])
        (format-meta-key-slice prefix rs 9))))

(define-fn (format-disk-filename [prefix-hash : u64] [seg-id : u64]
                                 [chunk-idx : u64] [chunk-pages : u64]) -> Bytes
  (let ([out (bytes-with-cap 64)])
    (append-lower-hex-min! out prefix-hash 16)
    (bytes-push! out 95) ;; '_'
    (append-lower-hex-min! out seg-id 16)
    (bytes-push! out 95)
    (append-lower-hex-min! out chunk-idx 8)
    (bytes-push! out 95)
    (bytes-append-u64-text! out chunk-pages)
    (bytes-append-lit! out ".chk")
    out))

(define-fn (format-disk-seg-prefix [prefix-hash : u64] [seg-id : u64]) -> Bytes
  (let ([out (bytes-with-cap 40)])
    (append-lower-hex-min! out prefix-hash 16)
    (bytes-push! out 95)
    (append-lower-hex-min! out seg-id 16)
    (bytes-push! out 95)
    out))

(define-fn (format-disk-path [cache-dir : (Ref Bytes)] [fname : (Ref Bytes)]) -> Bytes
  (let ([out (bytes-with-cap (+ (bytes-len cache-dir) (+ (bytes-len fname) 2)))])
    (bytes-append! out cache-dir)
    (bytes-push! out 47)
    (bytes-append! out fname)
    out))

(define-fn (strip-slashes [s : (Ref (Slice u8 n))] [n : u64]) -> Bytes
  (let* ([start0 (loop ([i : u64 0]) #:invariant (<= i n)
                   (if (and (< i n) (= (slice-ref s i) 47))
                       (recur (+ i 1))
                       i))]
         [start (if (> start0 n) n start0)]
         [end0 (loop ([j : u64 n]) #:invariant (and (>= j start) (<= j n))
                 (if (and (> j start) (= (slice-ref s (- j 1)) 47))
                     (recur (- j 1))
                     j))]
         [end (if (< end0 start) start (if (> end0 n) n end0))]
         [len (- end start)])
    (if (or (= len 0) (> start n) (> len (- n start)))
        (bytes-empty)
        (let-view ([sub (sub-slice s start len)])
          (bytes-from-slice sub len)))))

(define-fn (strip-trailing-slashes-keep-root [s : (Ref (Slice u8 n))] [n : u64]) -> Bytes
  (let* ([end0 (loop ([j : u64 n]) #:invariant (<= j n)
                 (if (and (> j 1) (= (slice-ref s (- j 1)) 47))
                     (recur (- j 1))
                     j))]
         [end (if (> end0 n) n end0)])
    (if (= end 0)
        (bytes-empty)
        (let-view ([sub (sub-slice s 0 end)])
          (bytes-from-slice sub end)))))

(define-fn (bytes-contains-byte? [b : (Ref Bytes)] [needle : u8]) -> bool
  (let-view ([(s n) (bytes-slice b)])
    (loop ([i : u64 0]) #:invariant (<= i n)
      (cond
        [(>= i n) #f]
        [(= (slice-ref s i) needle) #t]
        [else (recur (+ i 1))]))))

;; ============================================================================
;; Handle Acquire / Release & Disk Cache Helpers
;; ============================================================================

(define-fn (store-acquire-ref! [handle : i64]) -> bool
  (when (<= handle 0) (return #f))
  (var [ok : bool #f])
  (let-view ([tbl (once-box-get-or-init (static-ref G_STORE_TABLE) store-init-table)])
    (let ([sidx (store-shard-idx handle)])
      (with-view ([shards tbl -> shards])
        (vec-with-ref #:types (StoreShard Unit) shards sidx
          (lambda ([sh : (Ref StoreShard)])
            (with-view ([mu sh -> mu])
              (let-view ([m (mutex-lock-view mu)])
                (hashmap-with-mut #:types (i64 ObjStore Unit) m handle hash-i64 eq-i64
                  (lambda ([s : (Mut ObjStore)])
                    (unless (field s closing)
                      (set-field! s handle-refs (+ (field s handle-refs) 1))
                      (set! ok #t)))
                  (void)))))
          (void)))))
  ok)

(define-fn (store-release-ref! [handle : i64]) -> Unit
  (when (<= handle 0) (return (void)))
  (let-view ([tbl (once-box-get-or-init (static-ref G_STORE_TABLE) store-init-table)])
    (let ([sidx (store-shard-idx handle)])
      (with-view ([shards tbl -> shards])
        (vec-with-ref #:types (StoreShard Unit) shards sidx
          (lambda ([sh : (Ref StoreShard)])
            (with-view ([mu sh -> mu] [cv sh -> drain-cv])
              (var [bcast : bool #f])
              (let-view ([m (mutex-lock-view mu)])
                (hashmap-with-mut #:types (i64 ObjStore Unit) m handle hash-i64 eq-i64
                  (lambda ([s : (Mut ObjStore)])
                    (let ([hr (field s handle-refs)])
                      (when (> hr 0) (set-field! s handle-refs (- hr 1))))
                    (when (and (field s closing)
                               (= (field s handle-refs) 0)
                               (= (field s in-flight-ops) 0))
                      (set! bcast #t)))
                  (void)))
              (when bcast (condvar-broadcast! cv))))
          (void))))))

(define-fn (store-dec-inflight! [handle : i64]) -> Unit
  (when (<= handle 0) (return (void)))
  (let-view ([tbl (once-box-get-or-init (static-ref G_STORE_TABLE) store-init-table)])
    (let ([sidx (store-shard-idx handle)])
      (with-view ([shards tbl -> shards])
        (vec-with-ref #:types (StoreShard Unit) shards sidx
          (lambda ([sh : (Ref StoreShard)])
            (with-view ([mu sh -> mu] [cv sh -> drain-cv])
              (var [bcast : bool #f])
              (let-view ([m (mutex-lock-view mu)])
                (hashmap-with-mut #:types (i64 ObjStore Unit) m handle hash-i64 eq-i64
                  (lambda ([s : (Mut ObjStore)])
                    (let ([inf (field s in-flight-ops)])
                      (when (> inf 0) (set-field! s in-flight-ops (- inf 1))))
                    (when (and (field s closing)
                               (= (field s handle-refs) 0)
                               (= (field s in-flight-ops) 0))
                      (set! bcast #t)))
                  (void)))
              (when bcast (condvar-broadcast! cv))))
          (void))))))

(define-fn (store-get-disk-cfg [handle : i64]) -> StoreDiskCfg
  (var [cfg : StoreDiskCfg (StoreDiskCfg #f (bytes-empty) 0 OBJ_DEFAULT_CHUNKPAGES 0)])
  (when (<= handle 0) (return cfg))
  (let-view ([tbl (once-box-get-or-init (static-ref G_STORE_TABLE) store-init-table)])
    (let ([sidx (store-shard-idx handle)])
      (with-view ([shards tbl -> shards])
        (vec-with-ref #:types (StoreShard Unit) shards sidx
          (lambda ([sh : (Ref StoreShard)])
            (with-view ([mu sh -> mu])
              (let-view ([m (mutex-lock-view mu)])
                (hashmap-with-ref #:types (i64 ObjStore Unit) m handle hash-i64 eq-i64
                  (lambda ([s : (Ref ObjStore)])
                    (let ([en (field s disk-cache-enabled)])
                      (set! cfg (StoreDiskCfg
                                  en
                                  (if en (with-view ([cd s -> cache-dir]) (bytes-clone cd)) (bytes-empty))
                                  (field s prefix-hash)
                                  (field s chunk-pages)
                                  (field s disk-budget-bytes)))))
                  (void)))))
          (void)))))
  cfg)

(define-fn (disk-record-and-evict! [hid : i64] [cache-dir : (Ref Bytes)]
                                   [fname : (Ref Bytes)] [size : u64]) -> Unit
  #:effects (ObjDiskUnlink)
  (var [to-unlink : (Vec Bytes) (vec-new #:types (Bytes))])
  (let-view ([tbl (once-box-get-or-init (static-ref G_STORE_TABLE) store-init-table)])
    (let ([sidx (store-shard-idx hid)])
      (with-view ([shards tbl -> shards])
        (vec-with-ref #:types (StoreShard Unit) shards sidx
          (lambda ([sh : (Ref StoreShard)])
            (with-view ([mu sh -> mu])
              (let-view ([m (mutex-lock-view mu)])
                (hashmap-with-mut #:types (i64 ObjStore Unit) m hid hash-i64 eq-i64
                  (lambda ([s : (Mut ObjStore)])
                    (when (field s disk-cache-enabled)
                      (with-view #:mut ([c s -> cache])
                        (let ([ev-cnt (let-view ([(fs fl) (bytes-slice fname)])
                                        (s3-cache-disk-record-and-evict! c fs fl size))])
                          (when (> ev-cnt 0)
                            (var [ev-buf : (Array u8 256) (array-repeat (trunc u8 0) 256)])
                            (loop ()
                              (let ([elen (let-view #:mut ([es (array-slice ev-buf)])
                                            (s3-cache-disk-pop-evicted! c es 256))])
                                (when (and (> elen 0) (<= elen 256))
                                  (let ([ev-name (let-view ([es (array-slice ev-buf)])
                                                   (let-view ([sub (sub-slice es 0 elen)])
                                                     (bytes-from-slice sub elen)))])
                                    (vec-push! to-unlink (format-disk-path cache-dir ev-name)))
                                  (recur)))))))))
                  (void)))))
          (void)))))
  (let ([n (vec-len to-unlink)])
    (loop ([i : u64 0]) #:invariant (<= i n)
      (when (< i n)
        (handle
          (let-view ([p (vec-at to-unlink i)])
            (let-view ([(ps pl) (bytes-slice p)])
              (perform ObjDiskUnlink ps pl)))
          [(VecOutOfBounds) (void)])
        (recur (+ i 1))))))

(define-fn (disk-write-chunk! [handle : i64] [cfg : (Ref StoreDiskCfg)]
                              [seg-id : u64] [chunk-idx : u64]
                              [data : (Ref (Slice u8 dlen))] [dlen : u64]) -> Unit
  #:effects (ObjDiskWriteAtomic ObjDiskUnlink)
  (when (or (not (field cfg enabled)) (= dlen 0) (> dlen (field cfg budget-bytes)))
    (return (void)))
  (let ([fname (format-disk-filename (field cfg prefix-hash) seg-id chunk-idx (field cfg chunk-pages))])
    (with-view ([cdir cfg -> cache-dir])
      (let ([wrote (let-view ([(ds dl) (bytes-slice cdir)]
                              [(fs fl) (bytes-slice fname)])
                     (perform ObjDiskWriteAtomic ds dl fs fl data dlen))])
        (when wrote
          (disk-record-and-evict! handle cdir fname dlen))))))

(define-fn (disk-read-chunk! [handle : i64] [cfg : (Ref StoreDiskCfg)]
                             [seg-id : u64] [chunk-idx : u64]
                             [out-data : (Mut Bytes)]) -> bool
  #:effects (ObjDiskRead)
  (when (not (field cfg enabled)) (return #f))
  (let* ([fname (format-disk-filename (field cfg prefix-hash) seg-id chunk-idx (field cfg chunk-pages))]
         [fpath (with-view ([cdir cfg -> cache-dir]) (format-disk-path cdir fname))]
         [max-len (* (field cfg chunk-pages) OBJ_PAGE_SIZE)]
         [ok (let-view ([(ps pl) (bytes-slice fpath)])
               (perform ObjDiskRead ps pl max-len out-data))])
    (unless ok (return #f))
    ;; Touch MRU position in disk LRU index under store shard lock
    (let-view ([tbl (once-box-get-or-init (static-ref G_STORE_TABLE) store-init-table)])
      (let ([sidx (store-shard-idx handle)])
        (with-view ([shards tbl -> shards])
          (vec-with-ref #:types (StoreShard Unit) shards sidx
            (lambda ([sh : (Ref StoreShard)])
              (with-view ([mu sh -> mu])
                (let-view ([m (mutex-lock-view mu)])
                  (hashmap-with-mut #:types (i64 ObjStore Unit) m handle hash-i64 eq-i64
                    (lambda ([s : (Mut ObjStore)])
                      (with-view #:mut ([c s -> cache])
                        (let-view ([(fs fl) (bytes-slice fname)])
                          (s3-cache-disk-touch! c fs fl))))
                    (void)))))
            (void)))))
    #t))

;; ============================================================================
;; Unified Async Backend Completion Handler
;; ============================================================================

(define-fn (s3-obj-req-complete! [req-id : u64] [status-in : i32]
                                 [data : (Ref (Slice u8 dlen))] [dlen : u64]
                                 [etag : (Ref (Slice u8 elen))] [elen : u64]) -> Unit
  #:effects (ObjDiskWriteAtomic ObjDiskUnlink ObjDiskUnlinkPrefix ReqInvokeWake)
  (let ([info (s3-req-begin-complete! req-id)])
    (unless (field info found) (return (void)))
    (let* ([handle (field info store-handle)]
           [kind (field info kind)]
           [seg-id (field info seg-id)]
           [chunk-idx (field info chunk-idx)]
           [chunk-pages (field info chunk-pages)]
           [req-write-len (field info req-write-len)]
           [status status-in]
           [resp-data : Bytes
            (if (and (= status S3_OBJ_OK)
                     (or (= kind REQ_READ_CHUNK) (= kind REQ_GET_HEAD))
                     (> dlen 0))
                (bytes-from-slice data dlen)
                (bytes-empty))]
           [resp-len (bytes-len resp-data)]
           [resp-etag : Bytes
            (if (and (= status S3_OBJ_OK) (> elen 0))
                (let ([ec (if (< elen OBJ_MAX_ETAG_LEN) elen OBJ_MAX_ETAG_LEN)])
                  (let-view ([sub (sub-slice etag 0 ec)])
                    (bytes-from-slice sub ec)))
                (bytes-empty))]
           [dcfg (store-get-disk-cfg handle)])

      ;; 1. Warm Tier-2 disk cache OUTSIDE locks
      (cond
        [(and (= status S3_OBJ_OK) (= kind REQ_READ_CHUNK) (> resp-len 0))
         (let-view ([(rs rl) (bytes-slice resp-data)])
           (disk-write-chunk! handle dcfg seg-id chunk-idx rs rl))]
        [(and (= status S3_OBJ_OK) (= kind REQ_PUT_SEG))
         (with-view ([pd info -> put-data])
           (let ([plen (bytes-len pd)])
             (when (> plen 0)
               (let* ([cp (clamp-chunk-pages (field dcfg chunk-pages))]
                      [cbytes (* cp OBJ_PAGE_SIZE)]
                      [nchunks (/ (+ plen (- cbytes 1)) cbytes)])
                 (let-view ([(ps pl) (bytes-slice pd)])
                   (loop ([ci : u64 0]) #:invariant (<= ci nchunks)
                     (when (< ci nchunks)
                       (let ([off (* ci cbytes)])
                         (when (< off pl)
                           (let* ([rem (- pl off)]
                                  [clen (if (> rem cbytes) cbytes rem)])
                             (let-view ([sub (sub-slice ps off clen)])
                               (disk-write-chunk! handle dcfg seg-id ci sub clen)))))
                       (recur (+ ci 1)))))))))])

      ;; 2. Update store ring cache, single-flight map & stats under store shard lock
      (let-view ([tbl (once-box-get-or-init (static-ref G_STORE_TABLE) store-init-table)])
        (let ([sidx (store-shard-idx handle)])
          (with-view ([shards tbl -> shards])
            (vec-with-ref #:types (StoreShard Unit) shards sidx
              (lambda ([sh : (Ref StoreShard)])
                (with-view ([mu sh -> mu])
                  (let-view ([m (mutex-lock-view mu)])
                    (hashmap-with-mut #:types (i64 ObjStore Unit) m handle hash-i64 eq-i64
                      (lambda ([s : (Mut ObjStore)])
                        (cond
                          [(= kind REQ_READ_CHUNK)
                           (if (and (= status S3_OBJ_OK) (> resp-len 0))
                               (begin
                                 (with-view #:mut ([c s -> cache])
                                   (let-view ([(rs rl) (bytes-slice resp-data)])
                                     (s3-cache-ring-put! c seg-id chunk-idx rs rl)))
                                 (with-view #:mut ([st s -> stats])
                                   (set-field! st bytes-read (+ (field st bytes-read) resp-len)))
                                 (when (< resp-len (* chunk-pages OBJ_PAGE_SIZE))
                                   (with-view #:mut ([c s -> cache])
                                     (s3-cache-ra-note-eof! c seg-id chunk-idx))))
                               (when (and (!= status S3_OBJ_OK) (> chunk-idx 0))
                                 (with-view #:mut ([c s -> cache])
                                   (s3-cache-ra-note-eof! c seg-id (- chunk-idx 1)))))
                           (with-view #:mut ([c s -> cache])
                             (s3-cache-sf-remove-if! c seg-id chunk-idx req-id))]
                          [(= kind REQ_GET_HEAD)
                           (when (= status S3_OBJ_OK)
                             (with-view #:mut ([st s -> stats])
                               (set-field! st bytes-read (+ (field st bytes-read) resp-len))))]
                          [(= kind REQ_PUT_SEG)
                           (cond
                             [(= status S3_OBJ_OK)
                              (with-view ([pd info -> put-data])
                                (let ([plen (bytes-len pd)])
                                  (when (> plen 0)
                                    (let* ([cp (clamp-chunk-pages (field s chunk-pages))]
                                           [cbytes (* cp OBJ_PAGE_SIZE)]
                                           [nchunks (/ (+ plen (- cbytes 1)) cbytes)])
                                      (let-view ([(ps pl) (bytes-slice pd)])
                                        (loop ([ci : u64 0]) #:invariant (<= ci nchunks)
                                          (when (< ci nchunks)
                                            (let ([off (* ci cbytes)])
                                              (when (< off pl)
                                                (let* ([rem (- pl off)]
                                                       [clen (if (> rem cbytes) cbytes rem)])
                                                  (let-view ([sub (sub-slice ps off clen)])
                                                    (with-view #:mut ([c s -> cache])
                                                      (s3-cache-ring-put! c seg-id ci sub clen))))))
                                            (recur (+ ci 1)))))
                                      (when (> nchunks 0)
                                        (with-view #:mut ([c s -> cache])
                                          (s3-cache-ra-note-eof! c seg-id (- nchunks 1))))
                                      (with-view #:mut ([st s -> stats])
                                        (set-field! st bytes-written (+ (field st bytes-written) plen)))))))]
                             [(= status S3_OBJ_CAS_CONFLICT)
                              (with-view #:mut ([st s -> stats])
                                (set-field! st cas-conflicts (+ (field st cas-conflicts) 1)))])]
                          [(= kind REQ_CAS_HEAD)
                           (cond
                             [(= status S3_OBJ_OK)
                              (with-view #:mut ([st s -> stats])
                                (set-field! st bytes-written (+ (field st bytes-written) req-write-len)))]
                             [(= status S3_OBJ_CAS_CONFLICT)
                              (with-view #:mut ([st s -> stats])
                                (set-field! st cas-conflicts (+ (field st cas-conflicts) 1)))])]
                          [(= kind REQ_DELETE_SEG)
                           (when (= status S3_OBJ_OK)
                             (with-view #:mut ([c s -> cache])
                               (s3-cache-ring-evict-seg! c seg-id)))]))
                      (void)))))
              (void)))))

      ;; 3. Unlink deleted segment's disk cache chunks OUTSIDE locks
      (when (and (= kind REQ_DELETE_SEG) (= status S3_OBJ_OK) (field dcfg enabled))
        (let ([pref (format-disk-seg-prefix (field dcfg prefix-hash) seg-id)])
          (with-view ([cdir dcfg -> cache-dir])
            (let-view ([(ds dl) (bytes-slice cdir)]
                       [(ps pl) (bytes-slice pref)])
              (perform ObjDiskUnlinkPrefix ds dl ps pl)))))

      ;; 4. Publish completion on ObjReq and wake waiters OUTSIDE all locks
      (s3-req-publish-complete! req-id status resp-data resp-etag)

      ;; 5. Mark in-flight op drained on store
      (store-dec-inflight! handle))))

;; ============================================================================
;; Open / Close / URI Open
;; ============================================================================

(define-fn (obj-open-scoped! [prefix : (Ref (Slice u8 plen))] [plen : u64]
                             [has-scope : bool]
                             [scope-key : (Ref (Slice u8 slen))] [slen : u64]
                             [ops : u64] [ops-ctx : u64]
                             [take-ownership : bool] [shared-client-id : u64]
                             [cache-dir-in : (Ref (Slice u8 clen))] [clen : u64]
                             [cache-mb : u64] [chunk-pages-in : u64]) -> i64
  #:effects (ObjCsprngU64 ObjMkdirP ObjDiskScanExisting ObjDiskUnlink S3DestroyBackendClient)
  (when (= ops 0)
    (cond
      [(!= shared-client-id 0) (s3-shared-client-release! shared-client-id)]
      [take-ownership (void)])
    (return (sext i64 S3_OBJ_ERR)))
  (let* ([pfx (if (> plen 0) (strip-slashes prefix plen) (bytes-empty))]
         [phash : u64
          (if (and has-scope (> slen 0))
              (s3-fnv1a-slice scope-key slen)
              (let ([h0 (let-view ([(ps pl) (bytes-slice pfx)]) (s3-fnv1a-slice ps pl))])
                (bitxor h0 (* ops #x9E3779B97F4A7C15))))]
         [salt (let ([r (perform ObjCsprngU64)]) (if (= r 0) 1 r))]
         [cp0 (if (= chunk-pages-in 0) OBJ_DEFAULT_CHUNKPAGES chunk-pages-in)]
         [cp (if (> cp0 OBJ_MAX_CHUNKPAGES) OBJ_MAX_CHUNKPAGES cp0)])
    (var [disk-en : bool #f])
    (var [cdir : Bytes (bytes-empty)])
    (var [budget : u64 0])
    (when (> clen 0)
      (let ([cd (strip-trailing-slashes-keep-root cache-dir-in clen)])
        (when (> (bytes-len cd) 0)
          (let ([mk-ok (let-view ([(cs cl) (bytes-slice cd)]) (perform ObjMkdirP cs cl))])
            (when mk-ok
              (let ([mb (if (= cache-mb 0) 64 cache-mb)])
                (set! cdir cd)
                (set! budget (* mb 1048576))
                (set! disk-en #t)))))))
    (let* ([cdir-copy (bytes-clone cdir)]
           [hid (store-alloc-handle!)]
           [store (ObjStore hid pfx phash salt ops ops-ctx take-ownership shared-client-id cp
                            disk-en cdir budget
                            #f 0 0
                            (bytes-lit "meta/head") (bytes-empty) 0
                            (obj-stats-zero)
                            (s3-cache-new cp budget)
                            (vec-new #:types (ObjDeferredSeg)))])
      (let-view ([tbl (once-box-get-or-init (static-ref G_STORE_TABLE) store-init-table)])
        (let ([sidx (store-shard-idx hid)])
          (with-view ([shards tbl -> shards])
            (handle
              (let-view ([sh (vec-at shards sidx)])
                (with-view ([mu sh -> mu])
                  (let-view ([m (mutex-lock-view mu)])
                    (let ([_ins (hashmap-insert! m hid store hash-i64 eq-i64)])
                      (void)))))
              [(VecOutOfBounds) (void)]))))
      (when disk-en
        (var [names : (Vec Bytes) (vec-new #:types (Bytes))])
        (var [sizes : (Vec u64) (vec-new #:types (u64))])
        (let-view ([(ds dl) (bytes-slice cdir-copy)])
          (perform ObjDiskScanExisting ds dl names sizes))
        (let ([n (let ([nl (vec-len names)] [sl (vec-len sizes)]) (if (< nl sl) nl sl))])
          (loop ([i : u64 0]) #:invariant (<= i n)
            (when (< i n)
              (let ([sz (vec-with-ref #:types (u64 u64) sizes i
                          (lambda ([r : (Ref u64)]) (deref r)) 0)])
                (handle
                  (let-view ([nm (vec-at names i)])
                    (disk-record-and-evict! hid cdir-copy nm sz))
                  [(VecOutOfBounds) (void)]))
              (recur (+ i 1))))))
      hid)))

(define-fn (s3-obj-open-custom! [prefix : (Ref (Slice u8 plen))] [plen : u64]
                                [ops : u64] [ops-ctx : u64]
                                [take-ownership : bool]
                                [cache-dir : (Ref (Slice u8 clen))] [clen : u64]
                                [cache-mb : u64] [chunk-pages : u64]) -> i64
  #:effects (ObjCsprngU64 ObjMkdirP ObjDiskScanExisting ObjDiskUnlink S3DestroyBackendClient)
  (let ([empty (bytes-empty)])
    (let-view ([(es el) (bytes-slice empty)])
      (obj-open-scoped! prefix plen #f es el ops ops-ctx take-ownership 0
                        cache-dir clen cache-mb chunk-pages))))

(define-fn (getenv-if-empty! [dst : (Mut Bytes)] [env-name : Bytes]) -> Unit
  #:effects (ObjGetenv)
  (when (= (bytes-len dst) 0)
    (let-view ([(ns nl) (bytes-slice env-name)])
      (let ([_ok (perform ObjGetenv ns nl dst)]) (void)))))

(define-fn (s3-obj-open-uri! [uri : (Ref (Slice u8 ulen))] [ulen : u64]) -> i64
  #:effects (ObjCsprngU64 ObjGetenv ObjMkdirP ObjDiskScanExisting ObjDiskUnlink
             ObjMemOpsPtr MemInstallAtexit S3CreateBackendClient S3DestroyBackendClient)
  (when (= ulen 0) (return (sext i64 S3_OBJ_ERR)))
  (let ([pu (s3-parse-open-uri uri ulen)])
    (when (= (field pu ok) 0) (return (sext i64 S3_OBJ_ERR)))
    (let ([is-mem (!= (field pu is-mem) 0)]
          [cache-mb (field pu cache-mb)]
          [chunk-pages (field pu chunk-pages)]
          [ps-set (!= (field pu path-style-set) 0)]
          [ps-val (field pu path-style)]
          [has-lat (!= (field pu has-latency) 0)]
          [lat-us (field pu latency-us)])
      (when is-mem
        (let ([mctx (with-view ([bkt pu -> bucket])
                      (let-view ([(bs bl) (bytes-slice bkt)])
                        (s3-mem-registry-open! bs bl has-lat lat-us)))])
          (when (= mctx 0) (return (sext i64 S3_OBJ_ERR)))
          (let ([mops (perform ObjMemOpsPtr)]
                [scope (bytes-with-cap 256)])
            (bytes-append-lit! scope "mem://")
            (with-view ([bkt pu -> bucket] [pfx pu -> prefix])
              (bytes-append! scope bkt)
              (bytes-push! scope 47)
              (bytes-append! scope pfx))
            (let ([h (with-view ([pfx pu -> prefix] [cdir pu -> cache-dir])
                       (let-view ([(ps pl) (bytes-slice pfx)]
                                  [(ss sl) (bytes-slice scope)]
                                  [(cs cl) (bytes-slice cdir)])
                         (obj-open-scoped! ps pl #t ss sl mops mctx #t 0
                                           cs cl cache-mb chunk-pages)))])
              (when (> h 0)
                (with-view ([sn pu -> snapshot] [br pu -> branch])
                  (cond
                    [(> (bytes-len sn) 0)
                     (let-view ([(ss sl) (bytes-slice sn)])
                       (let ([_r (s3-obj-set-ref-info! h 1 ss sl)]) (void)))]
                    [(> (bytes-len br) 0)
                     (let-view ([(bs bl) (bytes-slice br)])
                       (let ([_r (s3-obj-set-ref-info! h 0 bs bl)]) (void)))])))
              (return h)))))

      ;; Real S3 endpoint URI (`s3://...`)
      (var [endpoint : Bytes (with-view ([b pu -> endpoint]) (bytes-clone b))])
      (var [region   : Bytes (with-view ([b pu -> region]) (bytes-clone b))])
      (var [ak       : Bytes (with-view ([b pu -> access-key]) (bytes-clone b))])
      (var [sk       : Bytes (with-view ([b pu -> secret-key]) (bytes-clone b))])
      (var [st       : Bytes (with-view ([b pu -> session-token]) (bytes-clone b))])
      (getenv-if-empty! endpoint (bytes-lit "AWS_ENDPOINT_URL"))
      (getenv-if-empty! region (bytes-lit "AWS_REGION"))
      (getenv-if-empty! region (bytes-lit "AWS_DEFAULT_REGION"))
      (when (= (bytes-len region) 0)
        (bytes-append-lit! region "us-east-1"))
      (getenv-if-empty! ak (bytes-lit "AWS_ACCESS_KEY_ID"))
      (getenv-if-empty! sk (bytes-lit "AWS_SECRET_ACCESS_KEY"))
      (getenv-if-empty! st (bytes-lit "AWS_SESSION_TOKEN"))

      (var [is-https : i32 1])
      (var [port : i32 443])
      (var [path-style : i32 (if ps-set ps-val 0)])
      (var [host : Bytes (bytes-empty)])
      (var [base-path : Bytes (bytes-empty)])
      (if (> (bytes-len endpoint) 0)
          (let ([ep (let-view ([(es el) (bytes-slice endpoint)])
                      (s3-parse-endpoint-url es el))])
            (when (= (field ep ok) 0) (return (sext i64 S3_OBJ_ERR)))
            (set! is-https (field ep is-https))
            (set! port (field ep port))
            (set! path-style (if ps-set ps-val 1))
            (with-view ([eh ep -> host] [eb ep -> base-path])
              (set! host (bytes-clone eh))
              (set! base-path (bytes-clone eb))))
          (begin
            (bytes-append-lit! host "s3.")
            (bytes-append! host region)
            (bytes-append-lit! host ".amazonaws.com")))

      (when (= path-style 0)
        (let ([vhost (bytes-with-cap 256)])
          (with-view ([bkt pu -> bucket]) (bytes-append! vhost bkt))
          (bytes-push! vhost 46) ;; '.'
          (bytes-append! vhost host)
          (when (>= (bytes-len vhost) 256) (return (sext i64 S3_OBJ_ERR)))
          (set! host vhost)))

      (let ([std-port (or (and (!= is-https 0) (= port 443))
                          (and (= is-https 0) (= port 80)))]
            [is-ipv6 (bytes-contains-byte? host 58)] ;; ':'
            [host-hdr (bytes-with-cap 300)])
        (when is-ipv6 (bytes-push! host-hdr 91)) ;; '['
        (bytes-append! host-hdr host)
        (when is-ipv6 (bytes-push! host-hdr 93)) ;; ']'
        (unless std-port
          (bytes-push! host-hdr 58)
          (bytes-append-u64-text! host-hdr (zext u64 (if (< port 0) 0 port))))

        (let ([scope (bytes-with-cap 512)])
          (let ([sch (if (!= is-https 0) (bytes-lit "https://") (bytes-lit "http://"))])
            (bytes-append! scope sch))
          (bytes-append! scope host-hdr)
          (bytes-append! scope base-path)
          (bytes-push! scope 47)
          (with-view ([bkt pu -> bucket] [pfx pu -> prefix])
            (bytes-append! scope bkt)
            (bytes-push! scope 47)
            (bytes-append! scope pfx))

          (let ([ckey (S3ClientKey is-https path-style port
                                   host host-hdr base-path
                                   (with-view ([b pu -> bucket]) (bytes-clone b))
                                   region ak sk st)])
            (var [iops : u64 0])
            (var [ictx : u64 0])
            (let ([shared-id (s3-shared-client-open! ckey iops ictx)])
              (when (= shared-id 0) (return (sext i64 S3_OBJ_ERR)))
              (let ([h (with-view ([pfx pu -> prefix] [cdir pu -> cache-dir])
                         (let-view ([(ps pl) (bytes-slice pfx)]
                                    [(ss sl) (bytes-slice scope)]
                                    [(cs cl) (bytes-slice cdir)])
                           (obj-open-scoped! ps pl #t ss sl iops ictx #f shared-id
                                             cs cl cache-mb chunk-pages)))])
                (when (> h 0)
                  (with-view ([sn pu -> snapshot] [br pu -> branch])
                    (cond
                      [(> (bytes-len sn) 0)
                       (let-view ([(ss sl) (bytes-slice sn)])
                         (let ([_r (s3-obj-set-ref-info! h 1 ss sl)]) (void)))]
                      [(> (bytes-len br) 0)
                       (let-view ([(bs bl) (bytes-slice br)])
                         (let ([_r (s3-obj-set-ref-info! h 0 bs bl)]) (void)))])))
                h))))))))

(define-fn (s3-obj-close! [handle : i64]) -> Unit
  #:effects (S3DestroyBackendClient)
  (when (<= handle 0) (return (void)))
  (var [shared-id : u64 0])
  (var [take-own : bool #f])
  (var [d-ops : u64 0])
  (var [d-ctx : u64 0])
  (let-view ([tbl (once-box-get-or-init (static-ref G_STORE_TABLE) store-init-table)])
    (let ([sidx (store-shard-idx handle)])
      (with-view ([shards tbl -> shards])
        (vec-with-ref #:types (StoreShard Unit) shards sidx
          (lambda ([sh : (Ref StoreShard)])
            (with-view ([mu sh -> mu] [cv sh -> drain-cv])
              (let-view ([(m tok) (mutex-lock-cond-view mu)])
                (var [claimed : bool #f])
                (hashmap-with-mut #:types (i64 ObjStore Unit) m handle hash-i64 eq-i64
                  (lambda ([s : (Mut ObjStore)])
                    (unless (field s closing)
                      (set-field! s closing #t)
                      (set! claimed #t)))
                  (void))
                (when claimed
                  (loop ()
                    (let ([busy : bool
                           (hashmap-with-ref #:types (i64 ObjStore bool) m handle hash-i64 eq-i64
                             (lambda ([s : (Ref ObjStore)])
                               (or (> (field s handle-refs) 0)
                                   (> (field s in-flight-ops) 0)))
                             #f)])
                      (when busy
                        (condvar-wait! cv tok m)
                        (recur))))
                  (match (hashmap-remove! m handle hash-i64 eq-i64)
                    [(MapSome owned)
                     (set! shared-id (field owned shared-client-id))
                     (set! take-own (field owned take-ownership))
                     (set! d-ops (field owned ops))
                     (set! d-ctx (field owned ops-ctx))]
                    [(MapNone) (void)])))))
          (void)))))
  (cond
    [(!= shared-id 0) (s3-shared-client-release! shared-id)]
    [(and take-own (!= d-ops 0)) (perform S3DestroyBackendClient d-ops d-ctx)]))

;; ============================================================================
;; Read Page, Adaptive Sequential Readahead & Prefetch
;; ============================================================================

(define-fn (obj-prefetch-chunk-acquired! [handle : i64] [seg-id : u64] [chunk-idx : u64]) -> Unit
  #:effects (ObjDiskRead ObjDiskWriteAtomic ObjDiskUnlink ObjDiskUnlinkPrefix
             ObjVtableGetRange ReqInvokeWake)
  (let ([dcfg (store-get-disk-cfg handle)])
    (let* ([cp (clamp-chunk-pages (field dcfg chunk-pages))]
           [start-page (* chunk-idx cp)])
      (when (>= start-page OBJ_MAX_SEG_PAGES) (return (void)))

      ;; 1. Fast check: already closing / in ring / in single-flight
      (var [skip : bool #f])
      (let-view ([tbl (once-box-get-or-init (static-ref G_STORE_TABLE) store-init-table)])
        (let ([sidx (store-shard-idx handle)])
          (with-view ([shards tbl -> shards])
            (vec-with-ref #:types (StoreShard Unit) shards sidx
              (lambda ([sh : (Ref StoreShard)])
                (with-view ([mu sh -> mu])
                  (let-view ([m (mutex-lock-view mu)])
                    (set! skip
                      (hashmap-with-ref #:types (i64 ObjStore bool) m handle hash-i64 eq-i64
                        (lambda ([s : (Ref ObjStore)])
                          (or (field s closing)
                              (with-view ([c s -> cache])
                                (or (s3-cache-ring-contains? c seg-id chunk-idx)
                                    (!= (s3-cache-sf-find c seg-id chunk-idx) 0)))))
                        #t)))))
              (void)))))
      (when skip (return (void)))

      ;; 2. Check Tier-2 disk cache OUTSIDE lock
      (when (field dcfg enabled)
        (var [ddata : Bytes (bytes-empty)])
        (when (disk-read-chunk! handle dcfg seg-id chunk-idx ddata)
          (let ([dlen (bytes-len ddata)])
            (let-view ([tbl (once-box-get-or-init (static-ref G_STORE_TABLE) store-init-table)])
              (let ([sidx (store-shard-idx handle)])
                (with-view ([shards tbl -> shards])
                  (vec-with-ref #:types (StoreShard Unit) shards sidx
                    (lambda ([sh : (Ref StoreShard)])
                      (with-view ([mu sh -> mu])
                        (let-view ([m (mutex-lock-view mu)])
                          (hashmap-with-mut #:types (i64 ObjStore Unit) m handle hash-i64 eq-i64
                            (lambda ([s : (Mut ObjStore)])
                              (with-view #:mut ([c s -> cache])
                                (let-view ([(ds dl) (bytes-slice ddata)])
                                  (s3-cache-ring-put! c seg-id chunk-idx ds dl))
                                (when (< dlen (* cp OBJ_PAGE_SIZE))
                                  (s3-cache-ra-note-eof! c seg-id chunk-idx)))
                              (with-view #:mut ([st s -> stats])
                                (set-field! st disk-cache-hits (+ (field st disk-cache-hits) 1))))
                            (void)))))
                    (void))))))
          (return (void))))

      ;; 3. Re-check under lock and submit async Range GET
      (var [launched : bool #f])
      (var [rid : u64 0])
      (var [vops : u64 0])
      (var [vctx : u64 0])
      (var [key : Bytes (bytes-empty)])
      (let-view ([tbl (once-box-get-or-init (static-ref G_STORE_TABLE) store-init-table)])
        (let ([sidx (store-shard-idx handle)])
          (with-view ([shards tbl -> shards])
            (vec-with-ref #:types (StoreShard Unit) shards sidx
              (lambda ([sh : (Ref StoreShard)])
                (with-view ([mu sh -> mu])
                  (let-view ([m (mutex-lock-view mu)])
                    (hashmap-with-mut #:types (i64 ObjStore Unit) m handle hash-i64 eq-i64
                      (lambda ([s : (Mut ObjStore)])
                        (let ([already (or (field s closing)
                                           (with-view ([c s -> cache])
                                             (or (s3-cache-ring-contains? c seg-id chunk-idx)
                                                 (!= (s3-cache-sf-find c seg-id chunk-idx) 0))))])
                          (unless already
                            (let* ([id (s3-req-alloc-id!)]
                                   [req (s3-req-new id REQ_READ_CHUNK handle seg-id chunk-idx
                                                    start-page cp 0 (bytes-empty) 2)])
                              (with-view #:mut ([c s -> cache])
                                (s3-cache-sf-insert! c seg-id chunk-idx id))
                              (s3-req-insert! req)
                              (let ([inf (+ (field s in-flight-ops) 1)])
                                (set-field! s in-flight-ops inf)
                                (with-view #:mut ([st s -> stats])
                                  (when (> inf (field st peak-in-flight))
                                    (set-field! st peak-in-flight inf))
                                  (set-field! st gets (+ (field st gets) 1))
                                  (set-field! st prefetches (+ (field st prefetches) 1))))
                              (set! rid id)
                              (set! vops (field s ops))
                              (set! vctx (field s ops-ctx))
                              (set! key (with-view ([pfx s -> prefix]) (format-seg-key pfx seg-id)))
                              (set! launched #t)))))
                      (void)))))
              (void)))))
      (when launched
        (let ([rc (let-view ([(ks kl) (bytes-slice key)])
                    (perform ObjVtableGetRange vops vctx ks kl
                             (* start-page OBJ_PAGE_SIZE) (* cp OBJ_PAGE_SIZE) rid))])
          (when (!= rc S3_OBJ_OK)
            (let ([emp (bytes-empty)])
              (let-view ([(es el) (bytes-slice emp)])
                (s3-obj-req-complete! rid S3_OBJ_ERR es el es el))))
          ;; Drop temporary submit pin
          (s3-req-release! rid))))))

(define-fn (obj-dispatch-ra! [handle : i64] [seg-id : u64]
                             [chunks : (Ref (Array u64 12))] [n : u64]) -> Unit
  #:effects (ObjDiskRead ObjDiskWriteAtomic ObjDiskUnlink ObjDiskUnlinkPrefix
             ObjVtableGetRange ReqInvokeWake)
  (let ([cnt (if (> n OBJ_RA_MAX_WINDOW) OBJ_RA_MAX_WINDOW n)])
    (loop ([i : u64 0]) #:invariant (<= i cnt)
      (when (< i cnt)
        (let ([cidx (let-view ([cs (array-slice chunks)]) (slice-ref cs i))])
          (obj-prefetch-chunk-acquired! handle seg-id cidx))
        (recur (+ i 1))))))

(define-fn (s3-obj-begin-read-page! [handle : i64] [seg-id : u64] [page-idx : u64]
                                    [out-buf : (Mut (Slice u8 ocap))] [ocap : u64]
                                    [out-req-id : (Mut u64)]) -> i64
  #:effects (ObjDiskRead ObjDiskWriteAtomic ObjDiskUnlink ObjDiskUnlinkPrefix
             ObjVtableGetRange ReqInvokeWake)
  (mut-set! out-req-id 0)
  (unless (store-acquire-ref! handle)
    (return (sext i64 S3_OBJ_ERR)))

  (let* ([dcfg (store-get-disk-cfg handle)]
         [cp (clamp-chunk-pages (field dcfg chunk-pages))]
         [chunk-idx (/ page-idx cp)]
         [chunk-start-page (* chunk-idx cp)])
    (var [ra-chunks : (Array u64 12) (array-repeat (zext u64 0) 12)])
    (var [ra-n : u64 0])

    ;; 1. Fast path: ring cache or existing single-flight under store shard lock
    (var [hit-kind : i32 0]) ;; 0 = miss, 1 = ring hit, 2 = coalesced SF hit
    (var [hit-rn : i64 0])
    (var [hit-rid : u64 0])
    (let-view ([tbl (once-box-get-or-init (static-ref G_STORE_TABLE) store-init-table)])
      (let ([sidx (store-shard-idx handle)])
        (with-view ([shards tbl -> shards])
          (vec-with-ref #:types (StoreShard Unit) shards sidx
            (lambda ([sh : (Ref StoreShard)])
              (with-view ([mu sh -> mu])
                (let-view ([m (mutex-lock-view mu)])
                  (hashmap-with-mut #:types (i64 ObjStore Unit) m handle hash-i64 eq-i64
                    (lambda ([s : (Mut ObjStore)])
                      (let ([rn (with-view #:mut ([c s -> cache])
                                  (s3-cache-ring-get-page! c seg-id chunk-idx chunk-start-page
                                                           page-idx out-buf ocap))])
                        (if (!= rn -2)
                            (begin
                              (with-view #:mut ([st s -> stats])
                                (set-field! st ring-cache-hits (+ (field st ring-cache-hits) 1)))
                              (when (and (!= seg-id 0) (not (field s closing)))
                                (let ([inf (field s in-flight-ops)])
                                  (with-view #:mut ([c s -> cache])
                                    (set! ra-n (let-view #:mut ([ras (array-slice ra-chunks)])
                                                 (s3-cache-ra-plan! c seg-id chunk-idx inf ras 12))))))
                              (set! hit-kind 1)
                              (set! hit-rn rn))
                            (let ([existing (with-view ([c s -> cache])
                                              (s3-cache-sf-find c seg-id chunk-idx))])
                              (when (and (!= existing 0) (s3-req-inc-ref! existing))
                                (with-view #:mut ([st s -> stats])
                                  (set-field! st coalesced-hits (+ (field st coalesced-hits) 1)))
                                (when (and (!= seg-id 0) (not (field s closing)))
                                  (let ([inf (field s in-flight-ops)])
                                    (with-view #:mut ([c s -> cache])
                                      (set! ra-n (let-view #:mut ([ras (array-slice ra-chunks)])
                                                   (s3-cache-ra-plan! c seg-id chunk-idx inf ras 12))))))
                                (set! hit-kind 2)
                                (set! hit-rid existing))))))
                    (void)))))
            (void)))))
    (when (= hit-kind 1)
      (when (> ra-n 0) (obj-dispatch-ra! handle seg-id ra-chunks ra-n))
      (store-release-ref! handle)
      (mut-set! out-req-id 0)
      (return hit-rn))
    (when (= hit-kind 2)
      (when (> ra-n 0) (obj-dispatch-ra! handle seg-id ra-chunks ra-n))
      (store-release-ref! handle)
      (mut-set! out-req-id hit-rid)
      (return (sext i64 S3_OBJ_PENDING)))

    ;; 2. Tier-2 immutable local disk cache (checked outside store shard lock)
    (when (field dcfg enabled)
      (var [ddata : Bytes (bytes-empty)])
      (when (disk-read-chunk! handle dcfg seg-id chunk-idx ddata)
        (let* ([dlen (bytes-len ddata)]
               [n (let-view ([(ds dl) (bytes-slice ddata)])
                    (s3-req-extract-page! ds dl chunk-start-page page-idx out-buf ocap))])
          (let-view ([tbl (once-box-get-or-init (static-ref G_STORE_TABLE) store-init-table)])
            (let ([sidx (store-shard-idx handle)])
              (with-view ([shards tbl -> shards])
                (vec-with-ref #:types (StoreShard Unit) shards sidx
                  (lambda ([sh : (Ref StoreShard)])
                    (with-view ([mu sh -> mu])
                      (let-view ([m (mutex-lock-view mu)])
                        (hashmap-with-mut #:types (i64 ObjStore Unit) m handle hash-i64 eq-i64
                          (lambda ([s : (Mut ObjStore)])
                            (with-view #:mut ([c s -> cache])
                              (let-view ([(ds dl) (bytes-slice ddata)])
                                (s3-cache-ring-put! c seg-id chunk-idx ds dl))
                              (when (< dlen (* cp OBJ_PAGE_SIZE))
                                (s3-cache-ra-note-eof! c seg-id chunk-idx)))
                            (with-view #:mut ([st s -> stats])
                              (set-field! st disk-cache-hits (+ (field st disk-cache-hits) 1)))
                            (when (and (!= seg-id 0) (not (field s closing)))
                              (let ([inf (field s in-flight-ops)])
                                (with-view #:mut ([c s -> cache])
                                  (set! ra-n (let-view #:mut ([ras (array-slice ra-chunks)])
                                               (s3-cache-ra-plan! c seg-id chunk-idx inf ras 12)))))))
                          (void)))))
                  (void)))))
          (when (> ra-n 0) (obj-dispatch-ra! handle seg-id ra-chunks ra-n))
          (store-release-ref! handle)
          (mut-set! out-req-id 0)
          (return n))))

    ;; 3. Re-acquire store shard lock, re-check ring & single-flight, else launch Range GET
    (var [vops : u64 0])
    (var [vctx : u64 0])
    (var [key : Bytes (bytes-empty)])
    (let-view ([tbl (once-box-get-or-init (static-ref G_STORE_TABLE) store-init-table)])
      (let ([sidx (store-shard-idx handle)])
        (with-view ([shards tbl -> shards])
          (vec-with-ref #:types (StoreShard Unit) shards sidx
            (lambda ([sh : (Ref StoreShard)])
              (with-view ([mu sh -> mu])
                (let-view ([m (mutex-lock-view mu)])
                  (hashmap-with-mut #:types (i64 ObjStore Unit) m handle hash-i64 eq-i64
                    (lambda ([s : (Mut ObjStore)])
                      (let ([rn (with-view #:mut ([c s -> cache])
                                  (s3-cache-ring-get-page! c seg-id chunk-idx chunk-start-page
                                                           page-idx out-buf ocap))])
                        (if (!= rn -2)
                            (begin
                              (with-view #:mut ([st s -> stats])
                                (set-field! st ring-cache-hits (+ (field st ring-cache-hits) 1)))
                              (when (and (!= seg-id 0) (not (field s closing)))
                                (let ([inf (field s in-flight-ops)])
                                  (with-view #:mut ([c s -> cache])
                                    (set! ra-n (let-view #:mut ([ras (array-slice ra-chunks)])
                                                 (s3-cache-ra-plan! c seg-id chunk-idx inf ras 12))))))
                              (set! hit-kind 1)
                              (set! hit-rn rn))
                            (let ([existing (with-view ([c s -> cache])
                                              (s3-cache-sf-find c seg-id chunk-idx))])
                              (if (and (!= existing 0) (s3-req-inc-ref! existing))
                                  (begin
                                    (with-view #:mut ([st s -> stats])
                                      (set-field! st coalesced-hits (+ (field st coalesced-hits) 1)))
                                    (when (and (!= seg-id 0) (not (field s closing)))
                                      (let ([inf (field s in-flight-ops)])
                                        (with-view #:mut ([c s -> cache])
                                          (set! ra-n (let-view #:mut ([ras (array-slice ra-chunks)])
                                                       (s3-cache-ra-plan! c seg-id chunk-idx inf ras 12))))))
                                    (set! hit-kind 2)
                                    (set! hit-rid existing))
                                  (let* ([id (s3-req-alloc-id!)]
                                         [req (s3-req-new id REQ_READ_CHUNK handle seg-id chunk-idx
                                                          chunk-start-page cp 0 (bytes-empty) 2)])
                                    (with-view #:mut ([c s -> cache])
                                      (s3-cache-sf-insert! c seg-id chunk-idx id))
                                    (s3-req-insert! req)
                                    (let ([inf (+ (field s in-flight-ops) 1)])
                                      (set-field! s in-flight-ops inf)
                                      (with-view #:mut ([st s -> stats])
                                        (when (> inf (field st peak-in-flight))
                                          (set-field! st peak-in-flight inf))
                                        (set-field! st gets (+ (field st gets) 1))))
                                    (when (and (!= seg-id 0) (not (field s closing)))
                                      (let ([inf (field s in-flight-ops)])
                                        (with-view #:mut ([c s -> cache])
                                          (set! ra-n (let-view #:mut ([ras (array-slice ra-chunks)])
                                                       (s3-cache-ra-plan! c seg-id chunk-idx inf ras 12))))))
                                    (set! hit-kind 3)
                                    (set! hit-rid id)
                                    (set! vops (field s ops))
                                    (set! vctx (field s ops-ctx))
                                    (set! key (with-view ([pfx s -> prefix]) (format-seg-key pfx seg-id)))))))))
                    (void)))))
            (void)))))

    (when (= hit-kind 1)
      (when (> ra-n 0) (obj-dispatch-ra! handle seg-id ra-chunks ra-n))
      (store-release-ref! handle)
      (mut-set! out-req-id 0)
      (return hit-rn))
    (when (= hit-kind 2)
      (when (> ra-n 0) (obj-dispatch-ra! handle seg-id ra-chunks ra-n))
      (store-release-ref! handle)
      (mut-set! out-req-id hit-rid)
      (return (sext i64 S3_OBJ_PENDING)))
    (unless (= hit-kind 3)
      (store-release-ref! handle)
      (return (sext i64 S3_OBJ_ERR)))

    (let ([rc (let-view ([(ks kl) (bytes-slice key)])
                (perform ObjVtableGetRange vops vctx ks kl
                         (* chunk-start-page OBJ_PAGE_SIZE) (* cp OBJ_PAGE_SIZE) hit-rid))])
      (when (!= rc S3_OBJ_OK)
        (let ([emp (bytes-empty)])
          (let-view ([(es el) (bytes-slice emp)])
            (s3-obj-req-complete! hit-rid S3_OBJ_ERR es el es el)))
        (s3-req-release! hit-rid)
        (store-release-ref! handle)
        (mut-set! out-req-id 0)
        (return (sext i64 S3_OBJ_ERR)))
      (when (> ra-n 0) (obj-dispatch-ra! handle seg-id ra-chunks ra-n))
      (store-release-ref! handle)
      (mut-set! out-req-id hit-rid)
      (sext i64 S3_OBJ_PENDING))))

(define-fn (s3-obj-prefetch-page! [handle : i64] [seg-id : u64] [page-idx : u64]) -> Unit
  #:effects (ObjDiskRead ObjDiskWriteAtomic ObjDiskUnlink ObjDiskUnlinkPrefix
             ObjVtableGetRange ReqInvokeWake)
  (when (store-acquire-ref! handle)
    (let* ([dcfg (store-get-disk-cfg handle)]
           [cp (clamp-chunk-pages (field dcfg chunk-pages))])
      (obj-prefetch-chunk-acquired! handle seg-id (/ page-idx cp)))
    (store-release-ref! handle)))

;; ============================================================================
;; PUT Segment, GET Head/Meta, CAS Head/Meta, DELETE Segment/Meta
;; ============================================================================

;; Common submit helper for non-read ops: registers `ObjReq`, increments store
;; `in-flight-ops` & `stat-kind` (0=gets, 1=puts, 2=cas-puts, 3=deletes),
;; formats target key, and extracts `(ops, ops-ctx)`.
(define-fn (store-prepare-op! [handle : i64] [kind : i32] [stat-kind : i32]
                              [seg-id : u64] [req-write-len : u64] [put-data : Bytes]
                              [key-mode : i32] ;; 0=seg, 1=head, 2=meta-rel
                              [rel : (Ref (Slice u8 rlen))] [rlen : u64]
                              [out-ops : (Mut u64)] [out-ctx : (Mut u64)]
                              [out-key : (Mut Bytes)]) -> u64
  (let* ([rid (s3-req-alloc-id!)]
         [req (s3-req-new rid kind handle seg-id 0 0 0 req-write-len put-data 2)])
    (s3-req-insert! req)
    (var [ok : bool #f])
    (let-view ([tbl (once-box-get-or-init (static-ref G_STORE_TABLE) store-init-table)])
      (let ([sidx (store-shard-idx handle)])
        (with-view ([shards tbl -> shards])
          (vec-with-ref #:types (StoreShard Unit) shards sidx
            (lambda ([sh : (Ref StoreShard)])
              (with-view ([mu sh -> mu])
                (let-view ([m (mutex-lock-view mu)])
                  (hashmap-with-mut #:types (i64 ObjStore Unit) m handle hash-i64 eq-i64
                    (lambda ([s : (Mut ObjStore)])
                      (let ([inf (+ (field s in-flight-ops) 1)])
                        (set-field! s in-flight-ops inf)
                        (with-view #:mut ([st s -> stats])
                          (when (> inf (field st peak-in-flight))
                            (set-field! st peak-in-flight inf))
                          (cond
                            [(= stat-kind 0) (set-field! st gets (+ (field st gets) 1))]
                            [(= stat-kind 1) (set-field! st puts (+ (field st puts) 1))]
                            [(= stat-kind 2) (set-field! st cas-puts (+ (field st cas-puts) 1))]
                            [else            (set-field! st deletes (+ (field st deletes) 1))])))
                      (mut-set! out-ops (field s ops))
                      (mut-set! out-ctx (field s ops-ctx))
                      (cond
                        [(= key-mode 0)
                         (mut-set! out-key (with-view ([pfx s -> prefix]) (format-seg-key pfx seg-id)))]
                        [(= key-mode 1)
                         (mut-set! out-key (with-view ([pfx s -> prefix] [hr s -> head-rel-key])
                                             (format-head-key pfx hr)))]
                        [else
                         (mut-set! out-key (with-view ([pfx s -> prefix])
                                             (format-meta-key-slice pfx rel rlen)))])
                      (set! ok #t))
                    (void)))))
            (void)))))
    (if ok
        rid
        (begin
          (s3-req-release! rid)
          (s3-req-release! rid)
          0))))

(define-fn (s3-obj-begin-put-seg! [handle : i64] [seg-id : u64]
                                  [data : (Ref (Slice u8 dlen))] [dlen : u64]
                                  [out-req-id : (Mut u64)]) -> i64
  #:effects (ObjDiskWriteAtomic ObjDiskUnlink ObjDiskUnlinkPrefix ObjVtablePutCas ReqInvokeWake)
  (mut-set! out-req-id 0)
  (unless (store-acquire-ref! handle) (return (sext i64 S3_OBJ_ERR)))
  (let ([pd (if (and (> dlen 0) (<= dlen OBJ_MAX_PUT_CACHE_LEN))
                (bytes-from-slice data dlen)
                (bytes-empty))]
        [emp (bytes-empty)])
    (var [vops : u64 0])
    (var [vctx : u64 0])
    (var [key : Bytes (bytes-empty)])
    (let ([rid (let-view ([(es el) (bytes-slice emp)])
                 (store-prepare-op! handle REQ_PUT_SEG 1 seg-id dlen pd 0 es el vops vctx key))])
      (when (= rid 0)
        (store-release-ref! handle)
        (return (sext i64 S3_OBJ_ERR)))
      ;; Create-only segment PUT (`If-None-Match: *`)
      (let ([rc (let-view ([(ks kl) (bytes-slice key)]
                           [(es el) (bytes-slice emp)])
                  (perform ObjVtablePutCas vops vctx ks kl #f es el data dlen rid))])
        (when (!= rc S3_OBJ_OK)
          (let-view ([(es el) (bytes-slice emp)])
            (s3-obj-req-complete! rid S3_OBJ_ERR es el es el))
          (s3-req-release! rid)
          (store-release-ref! handle)
          (mut-set! out-req-id 0)
          (return (sext i64 S3_OBJ_ERR)))
        (store-release-ref! handle)
        (mut-set! out-req-id rid)
        (sext i64 S3_OBJ_PENDING)))))

(define-fn (s3-obj-begin-get-head-cond! [handle : i64]
                                        [has-inm : bool]
                                        [inm : (Ref (Slice u8 ilen))] [ilen : u64]
                                        [out-req-id : (Mut u64)]) -> i64
  #:effects (ObjDiskWriteAtomic ObjDiskUnlink ObjDiskUnlinkPrefix ObjVtableGetHead ReqInvokeWake)
  (mut-set! out-req-id 0)
  (unless (store-acquire-ref! handle) (return (sext i64 S3_OBJ_ERR)))
  (let ([emp (bytes-empty)])
    (var [vops : u64 0])
    (var [vctx : u64 0])
    (var [key : Bytes (bytes-empty)])
    (let ([rid (let-view ([(es el) (bytes-slice emp)])
                 (store-prepare-op! handle REQ_GET_HEAD 0 0 0 (bytes-empty) 1 es el vops vctx key))])
      (when (= rid 0)
        (store-release-ref! handle)
        (return (sext i64 S3_OBJ_ERR)))
      (let ([use-inm (and has-inm (> ilen 0))]
            [clamped (if (< ilen OBJ_MAX_ETAG_LEN) ilen OBJ_MAX_ETAG_LEN)])
        (let ([rc (let-view ([(ks kl) (bytes-slice key)])
                    (let-view ([inm-sub (sub-slice inm 0 clamped)])
                      (perform ObjVtableGetHead vops vctx ks kl use-inm inm-sub clamped rid)))])
          (when (!= rc S3_OBJ_OK)
            (let-view ([(es el) (bytes-slice emp)])
              (s3-obj-req-complete! rid S3_OBJ_ERR es el es el))
            (s3-req-release! rid)
            (store-release-ref! handle)
            (mut-set! out-req-id 0)
            (return (sext i64 S3_OBJ_ERR)))
          (store-release-ref! handle)
          (mut-set! out-req-id rid)
          (sext i64 S3_OBJ_PENDING))))))

(define-fn (s3-obj-begin-cas-head! [handle : i64]
                                   [has-im : bool]
                                   [im : (Ref (Slice u8 ilen))] [ilen : u64]
                                   [data : (Ref (Slice u8 dlen))] [dlen : u64]
                                   [out-req-id : (Mut u64)]) -> i64
  #:effects (ObjDiskWriteAtomic ObjDiskUnlink ObjDiskUnlinkPrefix ObjVtablePutCas ReqInvokeWake)
  (mut-set! out-req-id 0)
  (unless (store-acquire-ref! handle) (return (sext i64 S3_OBJ_ERR)))
  (let ([emp (bytes-empty)])
    (var [vops : u64 0])
    (var [vctx : u64 0])
    (var [key : Bytes (bytes-empty)])
    (let ([rid (let-view ([(es el) (bytes-slice emp)])
                 (store-prepare-op! handle REQ_CAS_HEAD 2 0 dlen (bytes-empty) 1 es el vops vctx key))])
      (when (= rid 0)
        (store-release-ref! handle)
        (return (sext i64 S3_OBJ_ERR)))
      (let ([rc (let-view ([(ks kl) (bytes-slice key)])
                  (perform ObjVtablePutCas vops vctx ks kl (and has-im (> ilen 0)) im ilen data dlen rid))])
        (when (!= rc S3_OBJ_OK)
          (let-view ([(es el) (bytes-slice emp)])
            (s3-obj-req-complete! rid S3_OBJ_ERR es el es el))
          (s3-req-release! rid)
          (store-release-ref! handle)
          (mut-set! out-req-id 0)
          (return (sext i64 S3_OBJ_ERR)))
        (store-release-ref! handle)
        (mut-set! out-req-id rid)
        (sext i64 S3_OBJ_PENDING)))))

(define-fn (s3-obj-begin-delete-seg! [handle : i64] [seg-id : u64]
                                     [out-req-id : (Mut u64)]) -> i64
  #:effects (ObjDiskWriteAtomic ObjDiskUnlink ObjDiskUnlinkPrefix ObjVtableDelete ReqInvokeWake)
  (mut-set! out-req-id 0)
  (unless (store-acquire-ref! handle) (return (sext i64 S3_OBJ_ERR)))
  (let ([emp (bytes-empty)])
    (var [vops : u64 0])
    (var [vctx : u64 0])
    (var [key : Bytes (bytes-empty)])
    (let ([rid (let-view ([(es el) (bytes-slice emp)])
                 (store-prepare-op! handle REQ_DELETE_SEG 3 seg-id 0 (bytes-empty) 0 es el vops vctx key))])
      (when (= rid 0)
        (store-release-ref! handle)
        (return (sext i64 S3_OBJ_ERR)))
      (let ([rc (let-view ([(ks kl) (bytes-slice key)])
                  (perform ObjVtableDelete vops vctx ks kl rid))])
        (when (!= rc S3_OBJ_OK)
          (let-view ([(es el) (bytes-slice emp)])
            (s3-obj-req-complete! rid S3_OBJ_ERR es el es el))
          (s3-req-release! rid)
          (store-release-ref! handle)
          (mut-set! out-req-id 0)
          (return (sext i64 S3_OBJ_ERR)))
        (store-release-ref! handle)
        (mut-set! out-req-id rid)
        (sext i64 S3_OBJ_PENDING)))))

(define-fn (s3-obj-begin-get-meta! [handle : i64]
                                   [rel-key : (Ref (Slice u8 rlen))] [rlen : u64]
                                   [out-req-id : (Mut u64)]) -> i64
  #:effects (ObjDiskWriteAtomic ObjDiskUnlink ObjDiskUnlinkPrefix ObjVtableGetHead ReqInvokeWake)
  (mut-set! out-req-id 0)
  (when (or (= rlen 0) (>= rlen 256)) (return (sext i64 S3_OBJ_ERR)))
  (unless (store-acquire-ref! handle) (return (sext i64 S3_OBJ_ERR)))
  (let ([emp (bytes-empty)])
    (var [vops : u64 0])
    (var [vctx : u64 0])
    (var [key : Bytes (bytes-empty)])
    (let ([rid (store-prepare-op! handle REQ_GET_HEAD 0 0 0 (bytes-empty) 2 rel-key rlen vops vctx key)])
      (when (= rid 0)
        (store-release-ref! handle)
        (return (sext i64 S3_OBJ_ERR)))
      (let ([rc (let-view ([(ks kl) (bytes-slice key)]
                           [(es el) (bytes-slice emp)])
                  (perform ObjVtableGetHead vops vctx ks kl #f es el rid))])
        (when (!= rc S3_OBJ_OK)
          (let-view ([(es el) (bytes-slice emp)])
            (s3-obj-req-complete! rid S3_OBJ_ERR es el es el))
          (s3-req-release! rid)
          (store-release-ref! handle)
          (mut-set! out-req-id 0)
          (return (sext i64 S3_OBJ_ERR)))
        (store-release-ref! handle)
        (mut-set! out-req-id rid)
        (sext i64 S3_OBJ_PENDING)))))

(define-fn (s3-obj-begin-cas-meta! [handle : i64]
                                   [rel-key : (Ref (Slice u8 rlen))] [rlen : u64]
                                   [has-im : bool]
                                   [im : (Ref (Slice u8 ilen))] [ilen : u64]
                                   [data : (Ref (Slice u8 dlen))] [dlen : u64]
                                   [out-req-id : (Mut u64)]) -> i64
  #:effects (ObjDiskWriteAtomic ObjDiskUnlink ObjDiskUnlinkPrefix ObjVtablePutCas ReqInvokeWake)
  (mut-set! out-req-id 0)
  (when (or (= rlen 0) (>= rlen 256)) (return (sext i64 S3_OBJ_ERR)))
  (unless (store-acquire-ref! handle) (return (sext i64 S3_OBJ_ERR)))
  (let ([emp (bytes-empty)])
    (var [vops : u64 0])
    (var [vctx : u64 0])
    (var [key : Bytes (bytes-empty)])
    (let ([rid (store-prepare-op! handle REQ_CAS_HEAD 2 0 dlen (bytes-empty) 2 rel-key rlen vops vctx key)])
      (when (= rid 0)
        (store-release-ref! handle)
        (return (sext i64 S3_OBJ_ERR)))
      (let ([rc (let-view ([(ks kl) (bytes-slice key)])
                  (perform ObjVtablePutCas vops vctx ks kl (and has-im (> ilen 0)) im ilen data dlen rid))])
        (when (!= rc S3_OBJ_OK)
          (let-view ([(es el) (bytes-slice emp)])
            (s3-obj-req-complete! rid S3_OBJ_ERR es el es el))
          (s3-req-release! rid)
          (store-release-ref! handle)
          (mut-set! out-req-id 0)
          (return (sext i64 S3_OBJ_ERR)))
        (store-release-ref! handle)
        (mut-set! out-req-id rid)
        (sext i64 S3_OBJ_PENDING)))))

(define-fn (s3-obj-begin-delete-meta! [handle : i64]
                                      [rel-key : (Ref (Slice u8 rlen))] [rlen : u64]
                                      [out-req-id : (Mut u64)]) -> i64
  #:effects (ObjDiskWriteAtomic ObjDiskUnlink ObjDiskUnlinkPrefix ObjVtableDelete ReqInvokeWake)
  (mut-set! out-req-id 0)
  (when (or (= rlen 0) (>= rlen 256)) (return (sext i64 S3_OBJ_ERR)))
  (unless (store-acquire-ref! handle) (return (sext i64 S3_OBJ_ERR)))
  (let ([emp (bytes-empty)])
    (var [vops : u64 0])
    (var [vctx : u64 0])
    (var [key : Bytes (bytes-empty)])
    (let ([rid (store-prepare-op! handle REQ_DELETE_META 3 0 0 (bytes-empty) 2 rel-key rlen vops vctx key)])
      (when (= rid 0)
        (store-release-ref! handle)
        (return (sext i64 S3_OBJ_ERR)))
      (let ([rc (let-view ([(ks kl) (bytes-slice key)])
                  (perform ObjVtableDelete vops vctx ks kl rid))])
        (when (!= rc S3_OBJ_OK)
          (let-view ([(es el) (bytes-slice emp)])
            (s3-obj-req-complete! rid S3_OBJ_ERR es el es el))
          (s3-req-release! rid)
          (store-release-ref! handle)
          (mut-set! out-req-id 0)
          (return (sext i64 S3_OBJ_ERR)))
        (store-release-ref! handle)
        (mut-set! out-req-id rid)
        (sext i64 S3_OBJ_PENDING)))))

;; ============================================================================
;; Ref Routing, Deferred GC Queue, Salt, Eviction & Stats
;; ============================================================================

(define-fn (s3-obj-set-ref-info! [handle : i64] [ref-kind : i32]
                                 [ref-name : (Ref (Slice u8 rlen))] [rlen : u64]) -> i32
  (unless (store-acquire-ref! handle) (return S3_OBJ_ERR))
  (var [copy : Bytes (if (> rlen 0) (bytes-from-slice ref-name rlen) (bytes-empty))])
  (let-view ([tbl (once-box-get-or-init (static-ref G_STORE_TABLE) store-init-table)])
    (let ([sidx (store-shard-idx handle)])
      (with-view ([shards tbl -> shards])
        (vec-with-ref #:types (StoreShard Unit) shards sidx
          (lambda ([sh : (Ref StoreShard)])
            (with-view ([mu sh -> mu])
              (let-view ([m (mutex-lock-view mu)])
                (hashmap-with-mut #:types (i64 ObjStore Unit) m handle hash-i64 eq-i64
                  (lambda ([s : (Mut ObjStore)])
                    (with-view #:mut ([rn s -> ref-name]) (swap! copy rn))
                    (set-field! s ref-kind (if (!= ref-kind 0) 1 0)))
                  (void)))))
          (void)))))
  (store-release-ref! handle)
  S3_OBJ_OK)

(define-fn (s3-obj-get-ref-info! [handle : i64]
                                 [out-ref-kind : (Mut i32)]
                                 [out-name : (Mut (Slice u8 cap))] [cap : u64]
                                 [out-len : (Mut u64)]) -> i32
  (mut-set! out-ref-kind 0)
  (mut-set! out-len 0)
  (when (> cap 0) (slice-set! out-name 0 0))
  (unless (store-acquire-ref! handle) (return S3_OBJ_ERR))
  (let-view ([tbl (once-box-get-or-init (static-ref G_STORE_TABLE) store-init-table)])
    (let ([sidx (store-shard-idx handle)])
      (with-view ([shards tbl -> shards])
        (vec-with-ref #:types (StoreShard Unit) shards sidx
          (lambda ([sh : (Ref StoreShard)])
            (with-view ([mu sh -> mu])
              (let-view ([m (mutex-lock-view mu)])
                (hashmap-with-ref #:types (i64 ObjStore Unit) m handle hash-i64 eq-i64
                  (lambda ([s : (Ref ObjStore)])
                    (mut-set! out-ref-kind (field s ref-kind))
                    (with-view ([rn s -> ref-name])
                      (let-view ([(ns nl) (bytes-slice rn)])
                        (mut-set! out-len nl)
                        (when (> cap 0)
                          (let ([cp (if (< nl cap) nl cap)])
                            (when (> cp 0) (slice-copy! out-name 0 ns 0 cp))
                            (when (< cp cap) (slice-set! out-name cp 0)))))))
                  (void)))))
          (void)))))
  (store-release-ref! handle)
  S3_OBJ_OK)

(define-fn (s3-obj-set-head-rel-key! [handle : i64]
                                     [rel-key : (Ref (Slice u8 rlen))] [rlen : u64]) -> i32
  (when (or (= rlen 0) (>= rlen 256)) (return S3_OBJ_ERR))
  (unless (store-acquire-ref! handle) (return S3_OBJ_ERR))
  (var [copy : Bytes (bytes-from-slice rel-key rlen)])
  (let-view ([tbl (once-box-get-or-init (static-ref G_STORE_TABLE) store-init-table)])
    (let ([sidx (store-shard-idx handle)])
      (with-view ([shards tbl -> shards])
        (vec-with-ref #:types (StoreShard Unit) shards sidx
          (lambda ([sh : (Ref StoreShard)])
            (with-view ([mu sh -> mu])
              (let-view ([m (mutex-lock-view mu)])
                (hashmap-with-mut #:types (i64 ObjStore Unit) m handle hash-i64 eq-i64
                  (lambda ([s : (Mut ObjStore)])
                    (with-view #:mut ([hr s -> head-rel-key]) (swap! copy hr)))
                  (void)))))
          (void)))))
  (store-release-ref! handle)
  S3_OBJ_OK)

(define-fn (s3-obj-defer-gc-seg! [handle : i64] [seg-id : u64] [retired-at : u64]) -> Unit
  (when (or (<= handle 0) (= seg-id 0)) (return (void)))
  (unless (store-acquire-ref! handle) (return (void)))
  (let-view ([tbl (once-box-get-or-init (static-ref G_STORE_TABLE) store-init-table)])
    (let ([sidx (store-shard-idx handle)])
      (with-view ([shards tbl -> shards])
        (vec-with-ref #:types (StoreShard Unit) shards sidx
          (lambda ([sh : (Ref StoreShard)])
            (with-view ([mu sh -> mu])
              (let-view ([m (mutex-lock-view mu)])
                (hashmap-with-mut #:types (i64 ObjStore Unit) m handle hash-i64 eq-i64
                  (lambda ([s : (Mut ObjStore)])
                    (with-view #:mut ([dq s -> deferred-gc])
                      (let ([n (vec-len dq)])
                        (var [found : bool #f])
                        (loop ([i : u64 0]) #:invariant (<= i n)
                          (when (and (< i n) (not found))
                            (vec-with-mut #:types (ObjDeferredSeg Unit) dq i
                              (lambda ([e : (Mut ObjDeferredSeg)])
                                (when (= (field e seg-id) seg-id)
                                  (set! found #t)
                                  (when (< retired-at (field e retired-at))
                                    (set-field! e retired-at retired-at))))
                              (void))
                            (recur (+ i 1))))
                        (unless found
                          (vec-push! dq (ObjDeferredSeg seg-id retired-at))))))
                  (void)))))
          (void)))))
  (store-release-ref! handle))

(define-fn (s3-obj-deferred-gc-count [handle : i64]) -> u64
  (when (<= handle 0) (return 0))
  (unless (store-acquire-ref! handle) (return 0))
  (var [cnt : u64 0])
  (let-view ([tbl (once-box-get-or-init (static-ref G_STORE_TABLE) store-init-table)])
    (let ([sidx (store-shard-idx handle)])
      (with-view ([shards tbl -> shards])
        (vec-with-ref #:types (StoreShard Unit) shards sidx
          (lambda ([sh : (Ref StoreShard)])
            (with-view ([mu sh -> mu])
              (let-view ([m (mutex-lock-view mu)])
                (hashmap-with-ref #:types (i64 ObjStore Unit) m handle hash-i64 eq-i64
                  (lambda ([s : (Ref ObjStore)])
                    (with-view ([dq s -> deferred-gc]) (set! cnt (vec-len dq))))
                  (void)))))
          (void)))))
  (store-release-ref! handle)
  cnt)

;; Backend vtable pointer of an open store (0 if the handle is closed).
(define-fn (s3-obj-ops [handle : i64]) -> u64
  (when (<= handle 0) (return 0))
  (unless (store-acquire-ref! handle) (return 0))
  (var [ops : u64 0])
  (let-view ([tbl (once-box-get-or-init (static-ref G_STORE_TABLE) store-init-table)])
    (let ([sidx (store-shard-idx handle)])
      (with-view ([shards tbl -> shards])
        (vec-with-ref #:types (StoreShard Unit) shards sidx
          (lambda ([sh : (Ref StoreShard)])
            (with-view ([mu sh -> mu])
              (let-view ([m (mutex-lock-view mu)])
                (hashmap-with-ref #:types (i64 ObjStore Unit) m handle hash-i64 eq-i64
                  (lambda ([s : (Ref ObjStore)])
                    (set! ops (field s ops)))
                  (void)))))
          (void)))))
  (store-release-ref! handle)
  ops)

(define-fn (s3-obj-take-deferred-gc-seg! [handle : i64] [max-retired-at : u64]) -> u64
  (when (<= handle 0) (return 0))
  (unless (store-acquire-ref! handle) (return 0))
  (var [sid : u64 0])
  (let-view ([tbl (once-box-get-or-init (static-ref G_STORE_TABLE) store-init-table)])
    (let ([sidx (store-shard-idx handle)])
      (with-view ([shards tbl -> shards])
        (vec-with-ref #:types (StoreShard Unit) shards sidx
          (lambda ([sh : (Ref StoreShard)])
            (with-view ([mu sh -> mu])
              (let-view ([m (mutex-lock-view mu)])
                (hashmap-with-mut #:types (i64 ObjStore Unit) m handle hash-i64 eq-i64
                  (lambda ([s : (Mut ObjStore)])
                    (with-view #:mut ([dq s -> deferred-gc])
                      (let ([n (vec-len dq)])
                        (loop ([i : u64 0]) #:invariant (<= i n)
                          (when (< i n)
                            (var [hit : bool #f])
                            (var [hsid : u64 0])
                            (vec-with-ref #:types (ObjDeferredSeg Unit) dq i
                              (lambda ([e : (Ref ObjDeferredSeg)])
                                (when (<= (field e retired-at) max-retired-at)
                                  (set! hit #t)
                                  (set! hsid (field e seg-id))))
                              (void))
                            (if hit
                                (begin
                                  (let ([_rm (vec-swap-remove! dq i)]) (void))
                                  (set! sid hsid))
                                (recur (+ i 1))))))))
                  (void)))))
          (void)))))
  (store-release-ref! handle)
  sid)

(define-fn (s3-obj-peek-deferred-gc-seg [handle : i64] [idx : u64]
                                        [out-retired-at : (Mut u64)]) -> u64
  (mut-set! out-retired-at 0)
  (when (<= handle 0) (return 0))
  (unless (store-acquire-ref! handle) (return 0))
  (var [sid : u64 0])
  (let-view ([tbl (once-box-get-or-init (static-ref G_STORE_TABLE) store-init-table)])
    (let ([sidx (store-shard-idx handle)])
      (with-view ([shards tbl -> shards])
        (vec-with-ref #:types (StoreShard Unit) shards sidx
          (lambda ([sh : (Ref StoreShard)])
            (with-view ([mu sh -> mu])
              (let-view ([m (mutex-lock-view mu)])
                (hashmap-with-ref #:types (i64 ObjStore Unit) m handle hash-i64 eq-i64
                  (lambda ([s : (Ref ObjStore)])
                    (with-view ([dq s -> deferred-gc])
                      (when (< idx (vec-len dq))
                        (vec-with-ref #:types (ObjDeferredSeg Unit) dq idx
                          (lambda ([e : (Ref ObjDeferredSeg)])
                            (set! sid (field e seg-id))
                            (mut-set! out-retired-at (field e retired-at)))
                          (void)))))
                  (void)))))
          (void)))))
  (store-release-ref! handle)
  sid)

(define-fn (s3-obj-seg-salt [handle : i64]) -> u64
  #:effects (ObjCsprngU64)
  (when (<= handle 0)
    (let ([r (perform ObjCsprngU64)]) (return (if (= r 0) 1 r))))
  (unless (store-acquire-ref! handle)
    (let ([r (perform ObjCsprngU64)]) (return (if (= r 0) 1 r))))
  (var [salt : u64 0])
  (let-view ([tbl (once-box-get-or-init (static-ref G_STORE_TABLE) store-init-table)])
    (let ([sidx (store-shard-idx handle)])
      (with-view ([shards tbl -> shards])
        (vec-with-ref #:types (StoreShard Unit) shards sidx
          (lambda ([sh : (Ref StoreShard)])
            (with-view ([mu sh -> mu])
              (let-view ([m (mutex-lock-view mu)])
                (hashmap-with-ref #:types (i64 ObjStore Unit) m handle hash-i64 eq-i64
                  (lambda ([s : (Ref ObjStore)]) (set! salt (field s seg-salt)))
                  (void)))))
          (void)))))
  (store-release-ref! handle)
  (if (= salt 0) 1 salt))

(define-fn (s3-obj-evict-page-cache! [handle : i64] [seg-id : u64] [page-idx : u64]) -> Unit
  #:effects (ObjDiskUnlink)
  (when (or (<= handle 0) (= seg-id 0)) (return (void)))
  (unless (store-acquire-ref! handle) (return (void)))
  (let* ([dcfg (store-get-disk-cfg handle)]
         [cp (clamp-chunk-pages (field dcfg chunk-pages))]
         [chunk-idx (/ page-idx cp)])
    (let-view ([tbl (once-box-get-or-init (static-ref G_STORE_TABLE) store-init-table)])
      (let ([sidx (store-shard-idx handle)])
        (with-view ([shards tbl -> shards])
          (vec-with-ref #:types (StoreShard Unit) shards sidx
            (lambda ([sh : (Ref StoreShard)])
              (with-view ([mu sh -> mu])
                (let-view ([m (mutex-lock-view mu)])
                  (hashmap-with-mut #:types (i64 ObjStore Unit) m handle hash-i64 eq-i64
                    (lambda ([s : (Mut ObjStore)])
                      (with-view #:mut ([c s -> cache]) (s3-cache-ring-evict-seg! c seg-id)))
                    (void)))))
            (void)))))
    (when (field dcfg enabled)
      (let* ([fname (format-disk-filename (field dcfg prefix-hash) seg-id chunk-idx cp)]
             [fpath (with-view ([cdir dcfg -> cache-dir]) (format-disk-path cdir fname))])
        (let-view ([(ps pl) (bytes-slice fpath)])
          (perform ObjDiskUnlink ps pl)))))
  (store-release-ref! handle))

(define-fn (s3-obj-get-stats [handle : i64]) -> ObjStats
  (var [out : ObjStats (obj-stats-zero)])
  (unless (store-acquire-ref! handle) (return out))
  (let-view ([tbl (once-box-get-or-init (static-ref G_STORE_TABLE) store-init-table)])
    (let ([sidx (store-shard-idx handle)])
      (with-view ([shards tbl -> shards])
        (vec-with-ref #:types (StoreShard Unit) shards sidx
          (lambda ([sh : (Ref StoreShard)])
            (with-view ([mu sh -> mu])
              (let-view ([m (mutex-lock-view mu)])
                (hashmap-with-ref #:types (i64 ObjStore Unit) m handle hash-i64 eq-i64
                  (lambda ([s : (Ref ObjStore)]) (set! out (field s stats)))
                  (void)))))
          (void)))))
  (store-release-ref! handle)
  out)
