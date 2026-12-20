#lang bedrock

;; 0-Unsafe, Z3-Verified S3 Cache, Single-Flight, Disk-Index & Readahead State Machine
;; (`sqlite/s3-cache.rkt`).
;;
;; Replaces all manual doubly-linked-list / hash-bucket pointer management in
;; `sqlite/s3_store.c` Section 8 with 100% safe `#lang bedrock`:
;;   - `S3RingCache`    : O(1) SwissTable-indexed LRU chunk cache (256 slots / 16 MiB cap)
;;                        with direct zero-intermediate-alloc 4 KiB page extraction
;;   - `S3SingleFlight` : O(1) SwissTable `(seg_id, chunk_idx) -> req_tag` coalescing map
;;   - `S3DiskIndex`    : O(1) SwissTable-indexed Tier-2 local disk-cache LRU index +
;;                        eviction filename queue (for C `unlink()` outside locks)
;;   - `S3Readahead`    : 16-slot adaptive sequential chunk stride predictor
;;   - `S3SyncCache`    : Thread-safe `(Mutex S3StoreCache)` via `bedrock/std/sync`
;;
;; ZERO unsafe code, ZERO `import-c`, automatic deterministic `#:drop`.

(require bedrock/std/vec
         bedrock/std/hashmap
         bedrock/std/sync
         "../common/bytes.rkt")

(provide S3StoreCache
         S3SyncCache
         s3-cache-new
         s3-sync-cache-new
         s3-cache-ring-contains?
         s3-cache-ring-get-page!
         s3-cache-ring-put!
         s3-cache-ring-evict-seg!
         s3-cache-ring-count
         s3-cache-ring-bytes
         s3-cache-sf-find
         s3-cache-sf-insert!
         s3-cache-sf-remove-if!
         s3-cache-disk-touch!
         s3-cache-disk-record-and-evict!
         s3-cache-disk-pop-evicted!
         s3-cache-disk-total-bytes
         s3-cache-ra-note-eof!
         s3-cache-ra-plan!)

;; ============================================================================
;; Constants & Composite Key
;; ============================================================================

(define-const S3_PAGE_SIZE       : u64 4096)
(define-const S3_RING_MAX_SLOTS  : u64 256)
(define-const S3_RING_MAX_BYTES  : u64 16777216) ;; 16 MiB
(define-const S3_RA_SLOTS        : u64 16)
(define-const S3_RA_MAX_WINDOW   : u32 12)
(define-const S3_RA_MAX_BYTES    : u64 2097152)  ;; 2 MiB
(define-const S3_RA_INFLIGHT_CAP : u64 48)
(define-const S3_MAX_SEG_PAGES   : u64 65536)
(define-const S3_NONE_IDX        : i64 -1)

(define-struct ChunkKey #:layout c
  [seg-id    : u64]
  [chunk-idx : u64])

(define-fn (hash-chunk-key [k : (Ref ChunkKey)]) -> u64
  #:inline always
  (let* ([a  (field k seg-id)]
         [b  (field k chunk-idx)]
         [h0 (* a #x9e3779b97f4a7c15)]
         [h1 (bitxor h0 (+ (+ (+ b #x9e3779b97f4a7c15) (shl h0 6)) (shr h0 2)))]
         [h2 (bitxor h1 (shr h1 33))]
         [h3 (* h2 #xff51afd7ed558ccd)])
    (bitxor h3 (shr h3 33))))

(define-fn (eq-chunk-key [a : (Ref ChunkKey)] [b : (Ref ChunkKey)]) -> bool
  #:inline always
  (and (= (field a seg-id) (field b seg-id))
       (= (field a chunk-idx) (field b chunk-idx))))

(define-fn (hash-bytes-key [b : (Ref Bytes)]) -> u64
  #:inline always
  (bytes-hash64 b))

(define-fn (eq-bytes-key [a : (Ref Bytes)] [b : (Ref Bytes)]) -> bool
  #:inline always
  (bytes-eq a b))

;; ============================================================================
;; 1. O(1) SwissTable-Indexed LRU Ring Cache (`S3RingCache`)
;; ============================================================================

(define-struct RingSlot #:layout c
  [alive     : bool]
  [seg-id    : u64]
  [chunk-idx : u64]
  [data      : Bytes]
  [prev      : i64]
  [next      : i64])

(define-struct S3RingCache #:layout c
  [slots       : (Vec RingSlot)]
  [free-list   : (Vec u64)]
  [index       : (HashMap ChunkKey u64)]
  [lru-head    : i64]
  [lru-tail    : i64]
  [count       : u64]
  [total-bytes : u64]
  [max-slots   : u64]
  [max-bytes   : u64])

(define-fn (ring-cache-new) -> S3RingCache
  (S3RingCache
    (vec-with-cap #:types (RingSlot) 64)
    (vec-new #:types (u64))
    (hashmap-with-cap #:types (ChunkKey u64) 64)
    S3_NONE_IDX S3_NONE_IDX
    0 0
    S3_RING_MAX_SLOTS S3_RING_MAX_BYTES))

(define-fn (ring-slot-get-prev [slots : (Ref (Vec RingSlot))] [idx : u64]) -> i64
  (vec-with-ref #:types (RingSlot i64) slots idx
    (lambda ([s : (Ref RingSlot)]) (field s prev))
    S3_NONE_IDX))

(define-fn (ring-slot-get-next [slots : (Ref (Vec RingSlot))] [idx : u64]) -> i64
  (vec-with-ref #:types (RingSlot i64) slots idx
    (lambda ([s : (Ref RingSlot)]) (field s next))
    S3_NONE_IDX))

(define-fn (ring-slot-set-prev! [slots : (Mut (Vec RingSlot))] [idx : u64] [p : i64]) -> Unit
  (vec-with-mut #:types (RingSlot Unit) slots idx
    (lambda ([s : (Mut RingSlot)]) (set-field! s prev p))
    (void)))

(define-fn (ring-slot-set-next! [slots : (Mut (Vec RingSlot))] [idx : u64] [n : i64]) -> Unit
  (vec-with-mut #:types (RingSlot Unit) slots idx
    (lambda ([s : (Mut RingSlot)]) (set-field! s next n))
    (void)))

(define-fn (ring-lru-unlink! [rc : (Mut S3RingCache)] [idx : u64]) -> Unit
  (let ([prev (with-view ([sl (field rc slots)]) (ring-slot-get-prev sl idx))]
        [next (with-view ([sl (field rc slots)]) (ring-slot-get-next sl idx))])
    (if (>= prev 0)
        (with-view #:mut ([sl (field rc slots)]) (ring-slot-set-next! sl (zext u64 prev) next))
        (set-field! rc lru-head next))
    (if (>= next 0)
        (with-view #:mut ([sl (field rc slots)]) (ring-slot-set-prev! sl (zext u64 next) prev))
        (set-field! rc lru-tail prev))
    (with-view #:mut ([sl (field rc slots)])
      (ring-slot-set-prev! sl idx S3_NONE_IDX)
      (ring-slot-set-next! sl idx S3_NONE_IDX))))

(define-fn (ring-lru-push-front! [rc : (Mut S3RingCache)] [idx : u64]) -> Unit
  (let ([old-head (field rc lru-head)]
        [idx-i64  (zext i64 idx)])
    (with-view #:mut ([sl (field rc slots)])
      (ring-slot-set-prev! sl idx S3_NONE_IDX)
      (ring-slot-set-next! sl idx old-head))
    (if (>= old-head 0)
        (with-view #:mut ([sl (field rc slots)])
          (ring-slot-set-prev! sl (zext u64 old-head) idx-i64))
        (set-field! rc lru-tail idx-i64))
    (set-field! rc lru-head idx-i64)))

(define-fn (ring-find-idx [rc : (Ref S3RingCache)] [seg-id : u64] [chunk-idx : u64]) -> i64
  (let ([ck (ChunkKey seg-id chunk-idx)])
    (with-view ([idx-map (field rc index)])
      (hashmap-with-ref #:types (ChunkKey u64 i64) idx-map ck
        hash-chunk-key eq-chunk-key
        (lambda ([slot-id : (Ref u64)]) (zext i64 (deref slot-id)))
        S3_NONE_IDX))))

(define-fn (ring-evict-slot! [rc : (Mut S3RingCache)] [idx : u64]) -> Unit
  (var [seg-id : u64 0])
  (var [chunk-idx : u64 0])
  (var [dlen : u64 0])
  (var [was-alive : bool #f])
  (with-view #:mut ([sl (field rc slots)])
    (vec-with-mut #:types (RingSlot Unit) sl idx
      (lambda ([s : (Mut RingSlot)])
        (when (field s alive)
          (set! was-alive #t)
          (set! seg-id (field s seg-id))
          (set! chunk-idx (field s chunk-idx))
          (set! dlen (with-view ([d (field s data)]) (bytes-len d)))
          (set-field! s alive #f)
          (with-view #:mut ([d (field s data)]) (bytes-clear! d))))
      (void)))
  (when was-alive
    (let ([ck (ChunkKey seg-id chunk-idx)])
      (with-view #:mut ([idx-map (field rc index)])
        (let ([_rm (hashmap-remove! idx-map ck hash-chunk-key eq-chunk-key)])
          (void))))
    (ring-lru-unlink! rc idx)
    (let ([cnt (field rc count)])
      (when (> cnt 0) (set-field! rc count (- cnt 1))))
    (let ([tb (field rc total-bytes)])
      (set-field! rc total-bytes (if (>= tb dlen) (- tb dlen) 0)))
    (with-view #:mut ([fl (field rc free-list)])
      (vec-push! fl idx))))

(define-fn (ring-extract-page-slice [chunk : (Ref (Slice u8 clen))] [clen : u64]
                                    [chunk-start-page : u64] [page-idx : u64]
                                    [out-buf : (Mut (Slice u8 ocap))] [ocap : u64]) -> i64
  (when (< page-idx chunk-start-page) (return -1))
  (let ([rel-pages (- page-idx chunk-start-page)])
    (when (>= rel-pages 1048576) (return -1))
    (let* ([rel-off (* rel-pages S3_PAGE_SIZE)]
           [want    (if (< ocap S3_PAGE_SIZE) ocap S3_PAGE_SIZE)])
      (if (>= rel-off clen)
          (begin
            (when (> want 0) (slice-fill! out-buf 0 want 0))
            0)
          (let* ([avail   (- clen rel-off)]
                 [to-copy (if (< avail want) avail want)])
            (when (> to-copy 0)
              (slice-copy! out-buf 0 chunk rel-off to-copy))
            (when (< to-copy want)
              (slice-fill! out-buf to-copy (- want to-copy) 0))
            (zext i64 to-copy))))))

;; Lookup `(seg-id, chunk-idx)` in ring cache. On hit, promotes to MRU, extracts
;; page `page-idx` into `out-buf`, and returns `>= 0` bytes copied.
;; On miss, returns `-2` (sentinel distinct from `-1` error).
(define-fn (ring-get-page! [rc : (Mut S3RingCache)]
                           [seg-id : u64] [chunk-idx : u64]
                           [chunk-start-page : u64] [page-idx : u64]
                           [out-buf : (Mut (Slice u8 ocap))] [ocap : u64]) -> i64
  (let ([found (ring-find-idx rc seg-id chunk-idx)])
    (if (< found 0)
        -2
        (let ([uidx (zext u64 found)])
          (when (!= (field rc lru-head) found)
            (ring-lru-unlink! rc uidx)
            (ring-lru-push-front! rc uidx))
          (with-view ([sl (field rc slots)])
            (vec-with-ref #:types (RingSlot i64) sl uidx
              (lambda ([s : (Ref RingSlot)])
                (with-view ([d (field s data)])
                  (bytes-with-slice d
                    (lambda ([ds : (Ref (Slice u8 dlen))] [dlen : u64])
                      (ring-extract-page-slice ds dlen chunk-start-page page-idx out-buf ocap)))))
              -1))))))

(define-fn (ring-put! [rc : (Mut S3RingCache)]
                      [seg-id : u64] [chunk-idx : u64]
                      [data : (Ref (Slice u8 dlen))] [dlen : u64]) -> Unit
  (when (or (= dlen 0) (> dlen (field rc max-bytes)))
    (return))
  (let ([existing (ring-find-idx rc seg-id chunk-idx)])
    (when (>= existing 0)
      (when (!= (field rc lru-head) existing)
        (let ([uidx (zext u64 existing)])
          (ring-lru-unlink! rc uidx)
          (ring-lru-push-front! rc uidx)))
      (return)))
  ;; Evict LRU entries until both slot and byte budgets fit `dlen`
  (while (and (>= (field rc lru-tail) 0)
              (or (>= (field rc count) (field rc max-slots))
                  (> (+ (field rc total-bytes) dlen) (field rc max-bytes))))
    (let ([victim (field rc lru-tail)])
      (when (>= victim 0)
        (ring-evict-slot! rc (zext u64 victim)))))
  ;; Allocate or reuse a slot
  (let* ([copy (bytes-from-slice data dlen)]
         [opt-free (with-view #:mut ([fl (field rc free-list)]) (vec-pop! fl))]
         [slot-idx : u64
           (match opt-free
             [(VecSome reuse-idx)
              (with-view #:mut ([sl (field rc slots)])
                (let ([_old (vec-replace! sl reuse-idx
                              (RingSlot #t seg-id chunk-idx copy S3_NONE_IDX S3_NONE_IDX))])
                  (void)))
              reuse-idx]
             [(VecNone)
              (let ([n (with-view ([sl (field rc slots)]) (vec-len sl))])
                (with-view #:mut ([sl (field rc slots)])
                  (vec-push! sl (RingSlot #t seg-id chunk-idx copy S3_NONE_IDX S3_NONE_IDX)))
                n)])])
    (let ([ck (ChunkKey seg-id chunk-idx)])
      (with-view #:mut ([idx-map (field rc index)])
        (let ([_prev (hashmap-insert-or-replace! idx-map ck slot-idx
                       hash-chunk-key eq-chunk-key)])
          (void))))
    (ring-lru-push-front! rc slot-idx)
    (set-field! rc count (+ (field rc count) 1))
    (set-field! rc total-bytes (+ (field rc total-bytes) dlen))))

(define-fn (ring-evict-seg! [rc : (Mut S3RingCache)] [seg-id : u64]) -> Unit
  (var [cur : i64 (field rc lru-head)])
  (while (>= cur 0)
    (let* ([uidx (zext u64 cur)]
           [nxt  (with-view ([sl (field rc slots)]) (ring-slot-get-next sl uidx))]
           [hit  (with-view ([sl (field rc slots)])
                   (vec-with-ref #:types (RingSlot bool) sl uidx
                     (lambda ([s : (Ref RingSlot)])
                       (and (field s alive) (= (field s seg-id) seg-id)))
                     #f))])
      (when hit (ring-evict-slot! rc uidx))
      (set! cur nxt))))

;; ============================================================================
;; 2. O(1) SwissTable Tier-2 Disk-Cache LRU Index (`S3DiskIndex`)
;; ============================================================================

(define-struct DiskSlot #:layout c
  [alive    : bool]
  [filename : Bytes]
  [size     : u64]
  [prev     : i64]
  [next     : i64])

(define-struct S3DiskIndex #:layout c
  [slots        : (Vec DiskSlot)]
  [free-list    : (Vec u64)]
  [index        : (HashMap Bytes u64)]
  [lru-head     : i64]
  [lru-tail     : i64]
  [total-bytes  : u64]
  [budget-bytes : u64]
  [evicted      : (Vec Bytes)])

(define-fn (disk-index-new [budget-bytes : u64]) -> S3DiskIndex
  (S3DiskIndex
    (vec-new #:types (DiskSlot))
    (vec-new #:types (u64))
    (hashmap-new #:types (Bytes u64))
    S3_NONE_IDX S3_NONE_IDX
    0 budget-bytes
    (vec-new #:types (Bytes))))

(define-fn (disk-slot-get-prev [slots : (Ref (Vec DiskSlot))] [idx : u64]) -> i64
  (vec-with-ref #:types (DiskSlot i64) slots idx
    (lambda ([s : (Ref DiskSlot)]) (field s prev))
    S3_NONE_IDX))

(define-fn (disk-slot-get-next [slots : (Ref (Vec DiskSlot))] [idx : u64]) -> i64
  (vec-with-ref #:types (DiskSlot i64) slots idx
    (lambda ([s : (Ref DiskSlot)]) (field s next))
    S3_NONE_IDX))

(define-fn (disk-slot-set-prev! [slots : (Mut (Vec DiskSlot))] [idx : u64] [p : i64]) -> Unit
  (vec-with-mut #:types (DiskSlot Unit) slots idx
    (lambda ([s : (Mut DiskSlot)]) (set-field! s prev p))
    (void)))

(define-fn (disk-slot-set-next! [slots : (Mut (Vec DiskSlot))] [idx : u64] [n : i64]) -> Unit
  (vec-with-mut #:types (DiskSlot Unit) slots idx
    (lambda ([s : (Mut DiskSlot)]) (set-field! s next n))
    (void)))

(define-fn (disk-lru-unlink! [di : (Mut S3DiskIndex)] [idx : u64]) -> Unit
  (let ([prev (with-view ([sl (field di slots)]) (disk-slot-get-prev sl idx))]
        [next (with-view ([sl (field di slots)]) (disk-slot-get-next sl idx))])
    (if (>= prev 0)
        (with-view #:mut ([sl (field di slots)]) (disk-slot-set-next! sl (zext u64 prev) next))
        (set-field! di lru-head next))
    (if (>= next 0)
        (with-view #:mut ([sl (field di slots)]) (disk-slot-set-prev! sl (zext u64 next) prev))
        (set-field! di lru-tail prev))
    (with-view #:mut ([sl (field di slots)])
      (disk-slot-set-prev! sl idx S3_NONE_IDX)
      (disk-slot-set-next! sl idx S3_NONE_IDX))))

(define-fn (disk-lru-push-front! [di : (Mut S3DiskIndex)] [idx : u64]) -> Unit
  (let ([old-head (field di lru-head)]
        [idx-i64  (zext i64 idx)])
    (with-view #:mut ([sl (field di slots)])
      (disk-slot-set-prev! sl idx S3_NONE_IDX)
      (disk-slot-set-next! sl idx old-head))
    (if (>= old-head 0)
        (with-view #:mut ([sl (field di slots)])
          (disk-slot-set-prev! sl (zext u64 old-head) idx-i64))
        (set-field! di lru-tail idx-i64))
    (set-field! di lru-head idx-i64)))

(define-fn (disk-find-idx [di : (Ref S3DiskIndex)] [fname : (Ref Bytes)]) -> i64
  (with-view ([idx-map (field di index)])
    (hashmap-with-ref #:types (Bytes u64 i64) idx-map fname
      hash-bytes-key eq-bytes-key
      (lambda ([slot-id : (Ref u64)]) (zext i64 (deref slot-id)))
      S3_NONE_IDX)))

(define-fn (disk-touch! [di : (Mut S3DiskIndex)]
                        [fname : (Ref (Slice u8 flen))] [flen : u64]) -> Unit
  (let* ([key (bytes-from-slice fname flen)]
         [found (disk-find-idx di key)])
    (when (and (>= found 0) (!= (field di lru-head) found))
      (let ([uidx (zext u64 found)])
        (disk-lru-unlink! di uidx)
        (disk-lru-push-front! di uidx)))))

;; Record/update `(fname, size)` and evict LRU entries exceeding `budget-bytes`
;; into `di.evicted`. Returns the number of evicted filenames queued for unlink.
(define-fn (disk-record-and-evict! [di : (Mut S3DiskIndex)]
                                   [fname : (Ref (Slice u8 flen))] [flen : u64]
                                   [size : u64]) -> u64
  (let* ([key (bytes-from-slice fname flen)]
         [existing (disk-find-idx di key)]
         [keep-idx : i64
           (if (>= existing 0)
               (let ([uidx (zext u64 existing)])
                 (var [old-sz : u64 0])
                 (with-view #:mut ([sl (field di slots)])
                   (vec-with-mut #:types (DiskSlot Unit) sl uidx
                     (lambda ([s : (Mut DiskSlot)])
                       (set! old-sz (field s size))
                       (set-field! s size size))
                     (void)))
                 (let ([tb (field di total-bytes)])
                   (set-field! di total-bytes (+ (if (>= tb old-sz) (- tb old-sz) 0) size)))
                 (disk-lru-unlink! di uidx)
                 (disk-lru-push-front! di uidx)
                 existing)
               (let* ([key-copy (bytes-clone key)]
                      [opt-free (with-view #:mut ([fl (field di free-list)]) (vec-pop! fl))]
                      [slot-idx : u64
                        (match opt-free
                          [(VecSome reuse-idx)
                           (with-view #:mut ([sl (field di slots)])
                             (let ([_old (vec-replace! sl reuse-idx
                                           (DiskSlot #t key-copy size S3_NONE_IDX S3_NONE_IDX))])
                               (void)))
                           reuse-idx]
                          [(VecNone)
                           (let ([n (with-view ([sl (field di slots)]) (vec-len sl))])
                             (with-view #:mut ([sl (field di slots)])
                               (vec-push! sl (DiskSlot #t key-copy size S3_NONE_IDX S3_NONE_IDX)))
                             n)])])
                 (with-view #:mut ([idx-map (field di index)])
                   (let ([_prev (hashmap-insert-or-replace! idx-map key slot-idx
                                  hash-bytes-key eq-bytes-key)])
                     (void)))
                 (disk-lru-push-front! di slot-idx)
                 (set-field! di total-bytes (+ (field di total-bytes) size))
                 (zext i64 slot-idx)))])
    ;; Evict LRU tail entries while over budget (never evicting `keep-idx`)
    (while (and (> (field di total-bytes) (field di budget-bytes))
                (>= (field di lru-tail) 0)
                (!= (field di lru-tail) keep-idx))
      (let ([victim (field di lru-tail)])
        (when (>= victim 0)
          (let ([vidx (zext u64 victim)])
            (var [vsz : u64 0])
            (let ([vname (bytes-empty)])
              (with-view #:mut ([sl (field di slots)])
                (vec-with-mut #:types (DiskSlot Unit) sl vidx
                  (lambda ([s : (Mut DiskSlot)])
                    (set! vsz (field s size))
                    (with-view ([fn (field s filename)])
                      (bytes-append! vname fn))
                    (set-field! s alive #f)
                    (with-view #:mut ([fn (field s filename)]) (bytes-clear! fn)))
                  (void)))
              (with-view #:mut ([idx-map (field di index)])
                (let ([_rm (hashmap-remove! idx-map vname hash-bytes-key eq-bytes-key)])
                  (void)))
              (disk-lru-unlink! di vidx)
              (let ([tb (field di total-bytes)])
                (set-field! di total-bytes (if (>= tb vsz) (- tb vsz) 0)))
              (with-view #:mut ([fl (field di free-list)]) (vec-push! fl vidx))
              (with-view #:mut ([ev (field di evicted)]) (vec-push! ev vname)))))))
    (with-view ([ev (field di evicted)]) (vec-len ev))))

;; Pop one evicted filename into `dst` (NUL-terminated). Returns length > 0 or 0 if empty.
(define-fn (disk-pop-evicted! [di : (Mut S3DiskIndex)]
                              [dst : (Mut (Slice u8 cap))] [cap : u64]) -> u64
  (when (= cap 0) (return 0))
  (let ([opt (with-view #:mut ([ev (field di evicted)]) (vec-pop! ev))])
    (match opt
      [(VecNone)
       (slice-set! dst 0 0)
       0]
      [(VecSome fname)
       (bytes-with-slice fname
         (lambda ([s : (Ref (Slice u8 slen))] [slen : u64])
           (let* ([max-c (- cap 1)]
                  [n (if (< slen max-c) slen max-c)])
             (when (> n 0) (slice-copy! dst 0 s 0 n))
             (slice-set! dst n 0)
             n)))])))

;; ============================================================================
;; 3. Adaptive 16-Slot Sequential Chunk Readahead Tracker (`S3Readahead`)
;; ============================================================================

(define-struct RaSlot #:layout c
  [seg-id         : u64]
  [last-chunk-idx : u64]
  [max-chunk      : u64]
  [direction      : i32]
  [streak         : u32])

(define-fn (ra-slot-empty) -> RaSlot
  (RaSlot 0 0 #xffffffffffffffff 0 0))

(define-struct S3Readahead #:layout c
  [slots      : (Array RaSlot 16)]
  [next-evict : u32])

(define-fn (ra-new) -> S3Readahead
  (S3Readahead
    (array-make (ra-slot-empty) (ra-slot-empty) (ra-slot-empty) (ra-slot-empty)
                (ra-slot-empty) (ra-slot-empty) (ra-slot-empty) (ra-slot-empty)
                (ra-slot-empty) (ra-slot-empty) (ra-slot-empty) (ra-slot-empty)
                (ra-slot-empty) (ra-slot-empty) (ra-slot-empty) (ra-slot-empty))
    0))

(define-fn (ra-find-slot [ra : (Ref S3Readahead)] [seg-id : u64]) -> i64
  (with-view ([sl (field ra slots)])
    (loop ([i : u64 0]) #:invariant (<= i S3_RA_SLOTS)
      (cond
        [(= i S3_RA_SLOTS) -1]
        [(= (with-view ([s (array-slice sl)])
              (with-view ([e (slice-at s i)]) (field e seg-id)))
            seg-id)
         (zext i64 i)]
        [else (recur (+ i 1))]))))

(define-fn (ra-alloc-slot! [ra : (Mut S3Readahead)]) -> u64
  #:ensures (< result 16)
  (let ([empty (ra-find-slot ra 0)])
    (if (and (>= empty 0) (< empty 16))
        (zext u64 empty)
        (let* ([ne (field ra next-evict)]
               [idx (zext u64 (bitand ne 15))])
          (set-field! ra next-evict (+ ne 1))
          idx))))

(define-fn (ra-note-eof! [ra : (Mut S3Readahead)] [seg-id : u64] [max-chunk : u64]) -> Unit
  (when (= seg-id 0) (return))
  (let ([found (ra-find-slot ra seg-id)])
    (if (and (>= found 0) (< found 16))
        (let ([uidx (zext u64 found)])
          (with-view #:mut ([sl (field ra slots)])
            (let ([cur-mc (with-view ([s (array-slice sl)])
                            (with-view ([e (slice-at s uidx)]) (field e max-chunk)))])
              (when (< max-chunk cur-mc)
                (let ([old (array-ref sl uidx)])
                  (array-set! sl uidx
                    (RaSlot (field old seg-id) (field old last-chunk-idx)
                            max-chunk (field old direction) (field old streak))))))))
        (let ([uidx (ra-alloc-slot! ra)])
          (with-view #:mut ([sl (field ra slots)])
            (array-set! sl uidx (RaSlot seg-id max-chunk max-chunk 0 0)))))))

;; ============================================================================
;; 4. Unified `S3StoreCache` & Thread-Safe `S3SyncCache`
;; ============================================================================

(define-struct S3StoreCache #:layout c
  [ring        : S3RingCache]
  [sf          : (HashMap ChunkKey u64)]
  [disk        : S3DiskIndex]
  [ra          : S3Readahead]
  [chunk-pages : u64])

(define-struct S3SyncCache #:layout c
  [inner : (Mutex S3StoreCache)])

(define-fn (s3-cache-new [chunk-pages : u64] [disk-budget-bytes : u64]) -> S3StoreCache
  (S3StoreCache
    (ring-cache-new)
    (hashmap-with-cap #:types (ChunkKey u64) 32)
    (disk-index-new disk-budget-bytes)
    (ra-new)
    (if (> chunk-pages 0) chunk-pages 16)))

(define-fn (s3-sync-cache-new [chunk-pages : u64] [disk-budget-bytes : u64]) -> S3SyncCache
  (S3SyncCache (mutex-new (s3-cache-new chunk-pages disk-budget-bytes))))

;; --- Ring Cache API ---

(define-fn (s3-cache-ring-contains? [c : (Ref S3StoreCache)]
                                    [seg-id : u64] [chunk-idx : u64]) -> bool
  (with-view ([rc (field c ring)])
    (>= (ring-find-idx rc seg-id chunk-idx) 0)))

(define-fn (s3-cache-ring-get-page! [c : (Mut S3StoreCache)]
                                    [seg-id : u64] [chunk-idx : u64]
                                    [chunk-start-page : u64] [page-idx : u64]
                                    [out-buf : (Mut (Slice u8 ocap))] [ocap : u64]) -> i64
  (with-view #:mut ([rc (field c ring)])
    (ring-get-page! rc seg-id chunk-idx chunk-start-page page-idx out-buf ocap)))

(define-fn (s3-cache-ring-put! [c : (Mut S3StoreCache)]
                               [seg-id : u64] [chunk-idx : u64]
                               [data : (Ref (Slice u8 dlen))] [dlen : u64]) -> Unit
  (with-view #:mut ([rc (field c ring)])
    (ring-put! rc seg-id chunk-idx data dlen)))

(define-fn (s3-cache-ring-evict-seg! [c : (Mut S3StoreCache)] [seg-id : u64]) -> Unit
  (with-view #:mut ([rc (field c ring)])
    (ring-evict-seg! rc seg-id)))

(define-fn (s3-cache-ring-count [c : (Ref S3StoreCache)]) -> u64
  (with-view ([rc (field c ring)]) (field rc count)))

(define-fn (s3-cache-ring-bytes [c : (Ref S3StoreCache)]) -> u64
  (with-view ([rc (field c ring)]) (field rc total-bytes)))

;; --- Single-Flight API ---

(define-fn (s3-cache-sf-find [c : (Ref S3StoreCache)]
                             [seg-id : u64] [chunk-idx : u64]) -> u64
  (let ([ck (ChunkKey seg-id chunk-idx)])
    (with-view ([sfm (field c sf)])
      (hashmap-with-ref #:types (ChunkKey u64 u64) sfm ck
        hash-chunk-key eq-chunk-key
        (lambda ([v : (Ref u64)]) (deref v))
        0))))

(define-fn (s3-cache-sf-insert! [c : (Mut S3StoreCache)]
                                [seg-id : u64] [chunk-idx : u64]
                                [req-tag : u64]) -> Unit
  (let ([ck (ChunkKey seg-id chunk-idx)])
    (with-view #:mut ([sfm (field c sf)])
      (let ([_prev (hashmap-insert-or-replace! sfm ck req-tag
                     hash-chunk-key eq-chunk-key)])
        (void)))))

(define-fn (s3-cache-sf-remove-if! [c : (Mut S3StoreCache)]
                                   [seg-id : u64] [chunk-idx : u64]
                                   [expected-tag : u64]) -> Unit
  (when (= (s3-cache-sf-find c seg-id chunk-idx) expected-tag)
    (let ([ck (ChunkKey seg-id chunk-idx)])
      (with-view #:mut ([sfm (field c sf)])
        (let ([_rm (hashmap-remove! sfm ck hash-chunk-key eq-chunk-key)])
          (void))))))

;; --- Disk Cache Index API ---

(define-fn (s3-cache-disk-touch! [c : (Mut S3StoreCache)]
                                 [fname : (Ref (Slice u8 flen))] [flen : u64]) -> Unit
  (with-view #:mut ([di (field c disk)])
    (disk-touch! di fname flen)))

(define-fn (s3-cache-disk-record-and-evict! [c : (Mut S3StoreCache)]
                                            [fname : (Ref (Slice u8 flen))] [flen : u64]
                                            [size : u64]) -> u64
  (with-view #:mut ([di (field c disk)])
    (disk-record-and-evict! di fname flen size)))

(define-fn (s3-cache-disk-pop-evicted! [c : (Mut S3StoreCache)]
                                       [dst : (Mut (Slice u8 cap))] [cap : u64]) -> u64
  (with-view #:mut ([di (field c disk)])
    (disk-pop-evicted! di dst cap)))

(define-fn (s3-cache-disk-total-bytes [c : (Ref S3StoreCache)]) -> u64
  (with-view ([di (field c disk)]) (field di total-bytes)))

;; --- Readahead Planner API ---

(define-fn (s3-cache-ra-note-eof! [c : (Mut S3StoreCache)]
                                  [seg-id : u64] [max-chunk : u64]) -> Unit
  (with-view #:mut ([ra (field c ra)])
    (ra-note-eof! ra seg-id max-chunk)))

;; Plan up to `cap` speculative readahead chunks into `out-chunks`, filtering out
;; chunks already present in `ring` or in-flight in `sf`. Returns number planned.
(define-fn (s3-cache-ra-plan! [c : (Mut S3StoreCache)]
                              [seg-id : u64] [chunk-idx : u64]
                              [in-flight-ops : u64]
                              [out-chunks : (Mut (Slice u64 cap))] [cap : u64]) -> u64
  (when (or (= seg-id 0) (= cap 0)) (return 0))
  (let ([found (with-view ([ra (field c ra)]) (ra-find-slot ra seg-id))])
    (when (or (< found 0) (>= found 16))
      (with-view #:mut ([ra (field c ra)])
        (let ([uidx (ra-alloc-slot! ra)])
          (with-view #:mut ([sl (field ra slots)])
            (array-set! sl uidx (RaSlot seg-id chunk-idx #xffffffffffffffff 0 0)))))
      (return 0))
    (let* ([uidx (zext u64 found)]
           [old  (with-view ([ra (field c ra)])
                   (with-view ([sl (field ra slots)]) (array-ref sl uidx)))]
           [last-ci (field old last-chunk-idx)]
           [max-ch  (field old max-chunk)]
           [old-dir (field old direction)]
           [old-str (field old streak)])
      (when (= chunk-idx last-ci) (return 0))
      (let ([step-dir : i32
              (cond
                [(= chunk-idx (+ last-ci 1)) 1]
                [(= last-ci (+ chunk-idx 1)) -1]
                [else 0])])
        (when (= step-dir 0)
          (with-view #:mut ([ra (field c ra)])
            (with-view #:mut ([sl (field ra slots)])
              (array-set! sl uidx (RaSlot seg-id chunk-idx max-ch 0 0))))
          (return 0))
        (let ([new-str : u32
                (if (= old-dir step-dir)
                    (if (< old-str 64) (+ old-str 1) 64)
                    1)])
          (with-view #:mut ([ra (field c ra)])
            (with-view #:mut ([sl (field ra slots)])
              (array-set! sl uidx (RaSlot seg-id chunk-idx max-ch step-dir new-str))))
          (when (>= in-flight-ops S3_RA_INFLIGHT_CAP) (return 0))
          (let* ([win0 : u32
                   (cond
                     [(= new-str 1) 2]
                     [(= new-str 2) 4]
                     [(= new-str 3) 8]
                     [else S3_RA_MAX_WINDOW])]
                 [cp    (field c chunk-pages)]
                 [cbytes (if (and (> cp 0) (<= cp 256)) (* cp S3_PAGE_SIZE) S3_PAGE_SIZE)]
                 [bcw0  (trunc u32 (/ S3_RA_MAX_BYTES cbytes))]
                 [bcw   (if (< bcw0 4) 4 bcw0)]
                 [win1  (if (> win0 bcw) bcw win0)]
                 [win-u64 (zext u64 win1)]
                 [win2  (if (> win-u64 cap) cap win-u64)]
                 [avail (- S3_RA_INFLIGHT_CAP in-flight-ops)]
                 [max-n (if (< win2 avail) win2 avail)])
            (var [n : u64 0])
            (loop ([i : u64 0]) #:invariant (<= i win2)
              (when (and (< i win2) (< n max-n) (< n cap))
                (let ([k (+ i 1)])
                  (if (> step-dir 0)
                      (let ([tc (+ chunk-idx k)])
                        (when (and (<= tc max-ch)
                                   (< tc 65536)
                                   (< (* tc cp) S3_MAX_SEG_PAGES))
                          (when (and (not (s3-cache-ring-contains? c seg-id tc))
                                     (= (s3-cache-sf-find c seg-id tc) 0))
                            (let ([cur-n n])
                              (when (< cur-n cap)
                                (slice-set! out-chunks cur-n tc)
                                (set! n (+ cur-n 1)))))
                          (recur (+ i 1))))
                      (when (>= chunk-idx k)
                        (let ([tc (- chunk-idx k)])
                          (when (and (not (s3-cache-ring-contains? c seg-id tc))
                                     (= (s3-cache-sf-find c seg-id tc) 0))
                            (let ([cur-n n])
                              (when (< cur-n cap)
                                (slice-set! out-chunks cur-n tc)
                                (set! n (+ cur-n 1)))))
                          (recur (+ i 1))))))))
            n))))))
