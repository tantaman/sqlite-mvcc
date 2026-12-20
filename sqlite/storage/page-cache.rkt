#lang bedrock

;; Audited Concurrent 4-Way Set-Associative Page Cache with Lock-Free Clock Eviction,
;; Configurable Heap-Backed Capacity, Version-Validated Cross-Process Lookup, and
;; Epoch-Based Reclamation (EBR) for Lang-maker MVCC SQLite.
;;
;; Safety Boundary:
;;   - This module is the ONLY page-cache file that imports `bedrock/unsafe`, solely
;;     for the audited `#:send` markers on `CachedPage`, `CacheSlot`, and `PageCache`
;;     (logged under `unsafe-send` in `--audit`; ZERO raw pointer arithmetic blocks).
;;   - Downstream storage/MVCC layers (`sqlite/btree.rkt`, `sqlite/mvcc.rkt`,
;;     `sqlite/kbtree.rkt`) remain 100% safe `#lang bedrock`, operating exclusively on
;;     `PageId` (`u64`) and immutable `(Shared CachedPage)` handles.
;;
;; Concurrency & Memory-Safety Design:
;;   - Geometry: heap-backed configurable power-of-two sets (`num-sets` in [4 .. 65536],
;;     4 ways per set => 16 .. 262,144 slots = 64 KiB .. 1 GiB), with one dedicated
;;     `AtomicU64` Clock hand per set in `clock-hands : (Vec AtomicU64)` for zero
;;     cross-set aliasing at any cache size. Default `(page-cache-new)` uses 4 sets
;;     (16 slots) for 100% compatibility with prototype eviction tests.
;;   - Wait-free hit path: readers enter `with-epoch`, probe the 4 ways via
;;     `epoch-load`, verify `valid && page-id == target && (expected-ver == 0 ||
;;     version == expected-ver)`, mark `ref-bit = 1` atomically on match, and `retain`
;;     the immutable `(Shared CachedPage)` — ZERO mutexes, ZERO shared LRU mutations.
;;   - Version-validated cross-process safety (`page-cache-get-ver`): if another OS
;;     process frees and recycles `page-id` at a newer commit version `expected-ver`,
;;     stale cached copies with an older version miss automatically, `pread` the fresh
;;     disk page, stamp `version = expected-ver`, atomically replace the stale way, and
;;     invalidate any duplicate stale ways in the 4-way set.
;;   - Eviction under EBR: misses and writes select an empty way or run a bounded
;;     8-step Clock sweep over the 4-way set, install the new `(Shared CachedPage)`
;;     via `atomic-shared-swap!`, and pass the displaced handle to `epoch-retire`.
;;     Concurrent readers pinned in `with-epoch` never observe use-after-free.
;;   - Non-null sentinel invariant: every slot always holds a valid `(Shared CachedPage)`
;;     pointer (empty slots hold a shared invalid sentinel with `valid = #f` and zero
;;     allocated buffer bytes), and `page-cache-drop` retires all `vec-len(slots)`
;;     slot handles and frees both backing vectors with zero leaks.

(require bedrock/std/vec
         bedrock/std/sys
         "../common/bytes.rkt"
         "storage-io.rkt")

(provide PageDiskIO
         PAGE_SIZE
         CACHE_SLOTS
         CACHE_SETS
         CACHE_WAYS
         CachedPage
         CacheSlot
         PageCache
         page-cache-new
         page-cache-new-with-sets
         page-cache-capacity
         page-cache-get
         page-cache-get-ver
         page-cache-put!
         page-cache-get-io
         page-cache-get-ver-io
         OptCachedPage NoCachedPage SomeCachedPage
         page-cache-probe-ver!
         page-cache-contains?
         page-cache-write-gen
         page-cache-fill-io
         page-cache-install-fetched!
         page-cache-install-verified!
         pread-page-4096-io
         page-cache-put-io!
         page-cache-put-owned-io!
         page-cache-invalidate!
         page-cache-evict-all!
         page-cache-read-byte
         page-cache-page-id
         page-cache-version
         page-cache-valid?
         page-cache-verified?
         page-cache-mark-verified!
         page-cache-copy-bytes
         page-cache-with-slice
         page-cache-hits
         page-cache-misses
         page-cache-evictions
         page-cache-writes
         page-cache-resident-count
         ;; Generic wait-free 4-way set-associative EBR NodeCache
         CachedNode
         NodeSlot
         OptNodeVal NoNodeVal SomeNodeVal
         NodeCache
         node-cache-new-with-sets
         node-cache-capacity
         node-cache-get
         node-cache-with-ref
         node-cache-put!
         node-cache-invalidate!
         node-cache-evict-all!
         node-cache-resident-count)

;; ============================================================================
;; Effects & Geometry Constants
;; ============================================================================

(define-effect PageDiskIO #:abort)

(define-fn (PAGE_SIZE) -> u64
  #:ensures (= result 4096)
  4096)

(define-fn (CACHE_SLOTS) -> u64
  #:ensures (= result 16)
  16)

(define-fn (CACHE_SETS) -> u64
  #:ensures (= result 4)
  4)

(define-fn (CACHE_WAYS) -> u64
  #:ensures (= result 4)
  4)

;; ============================================================================
;; Audited Concurrent Data Structures
;; ============================================================================

;; Immutable cached 4 KiB page frame (data is never mutated after `share`;
;; `verified` transitions monotonically 0 -> 1 once CRC32 passes on first load).
(define-struct CachedPage #:layout c
  [valid    : bool]
  [page-id  : u64]
  [version  : u64]
  [verified : AtomicU64]
  [data     : Bytes])

;; Single cache slot with atomic Clock reference bit and epoch-protected page pointer.
(define-struct CacheSlot #:layout c
  [ref-bit  : AtomicU64]
  [page-ptr : (AtomicPtr (Shared CachedPage))])

;; 128-byte cache-line-isolated counter stripe for lock-free sharded hit accounting.
(define-struct CacheCounterStripe #:layout c #:align 128
  [count : AtomicU64])

;; Wait-free scalable 4-way set-associative page cache (`num-sets * 4` heap-backed slots).
;; Hot counters sit on separate 128-byte cache lines from read-only geometry and from the
;; `writes` seqlock counter; `hit-stripes` shards hit increments across 16 cache lines.
;; Automatic drop on `(AtomicPtr (Shared CachedPage))` retires every slot via EBR.
(define-struct PageCache #:layout c #:align 128
  [num-sets    : u64]
  [set-mask    : u64]
  [slots       : (Vec CacheSlot)]
  [clock-hands : (Vec AtomicU64)]
  [misses      : AtomicU64 #:align 128]
  [evictions   : AtomicU64]
  [writes      : AtomicU64 #:align 128]
  [hit-stripes : (Array CacheCounterStripe 16) #:align 128])

;; Internal option union for hit probes.
(define-union OptCachedPage
  (NoCachedPage)
  (SomeCachedPage [page : (Shared CachedPage)]))

;; ============================================================================
;; Lifecycle, Geometry Normalization & Sentinel Helpers
;; ============================================================================

;; Normalize requested set count to a power of two in [4 .. 65536] via O(1) `clz`.
(define-fn (normalize-num-sets [req : u64]) -> u64
  #:ensures (and (>= result 4) (<= result 65536))
  (cond
    [(<= req 4) 4]
    [(>= req 65536) 65536]
    [else
     (let ([sh (- 64 (clz (- req 1)))])
       (if (>= sh 16)
           65536
           (let ([p (shl (zext u64 1) sh)])
             (if (< p 4) 4 p))))]))

;; Invalid sentinel page with zero heap byte allocation (`bytes-empty`).
(define-fn (empty-sentinel-page) -> (Shared CachedPage)
  (share (CachedPage #f 0 0 (atomic-u64-new 0) (bytes-empty))))

(define-fn (empty-cache-slot [sent : (Ref (Shared CachedPage))]) -> CacheSlot
  (CacheSlot (atomic-u64-new 0) (atomic-ptr-new (shared-clone sent))))

;; Construct a scalable heap-backed 4-way set-associative PageCache with `num-sets`
;; clamped to a power of two in [4 .. 65536] (`num-sets * 4` total 4 KiB slots).
(define-fn (page-cache-new-with-sets [num-sets : u64]) -> PageCache
  (let* ([n-sets      (normalize-num-sets num-sets)]
         [mask        (- n-sets 1)]
         [total-slots (* n-sets 4)]
         [sent        (empty-sentinel-page)]
         [slots       (vec-with-cap #:types (CacheSlot) total-slots)]
         [hands       (vec-with-cap #:types (AtomicU64) n-sets)])
    (for-index ([_i total-slots])
      (vec-push! slots (empty-cache-slot sent)))
    (for-index ([_s n-sets])
      (vec-push! hands (atomic-u64-new 0)))
    (PageCache n-sets
               mask
               slots
               hands
               (atomic-u64-new 0)
               (atomic-u64-new 0)
               (atomic-u64-new 0)
               (array-make (CacheCounterStripe (atomic-u64-new 0))
                           (CacheCounterStripe (atomic-u64-new 0))
                           (CacheCounterStripe (atomic-u64-new 0))
                           (CacheCounterStripe (atomic-u64-new 0))
                           (CacheCounterStripe (atomic-u64-new 0))
                           (CacheCounterStripe (atomic-u64-new 0))
                           (CacheCounterStripe (atomic-u64-new 0))
                           (CacheCounterStripe (atomic-u64-new 0))
                           (CacheCounterStripe (atomic-u64-new 0))
                           (CacheCounterStripe (atomic-u64-new 0))
                           (CacheCounterStripe (atomic-u64-new 0))
                           (CacheCounterStripe (atomic-u64-new 0))
                           (CacheCounterStripe (atomic-u64-new 0))
                           (CacheCounterStripe (atomic-u64-new 0))
                           (CacheCounterStripe (atomic-u64-new 0))
                           (CacheCounterStripe (atomic-u64-new 0))))))

;; Default 16-slot (4 sets x 4 ways) PageCache for backward compatibility.
(define-fn (page-cache-new) -> PageCache
  (page-cache-new-with-sets 4))

;; Total resident slot capacity (`num-sets * 4`).
(define-fn (page-cache-capacity [cache : (Ref PageCache)]) -> u64
  (let-view ([sv (field cache slots)])
    (vec-len sv)))

;; ============================================================================
;; Page-Sized Buffer & Positional Disk I/O Helpers
;; ============================================================================

(define-fn (atomic-inc! [a : (Ref AtomicU64)]) -> Unit
  (let ([_prev (atomic-fetch-add! a 1 #:order acq-rel)])
    (void)))

(define-fn (atomic-inc-relaxed! [a : (Ref AtomicU64)]) -> Unit
  (let ([_prev (atomic-fetch-add! a 1 #:order relaxed)])
    (void)))

;; Map `page-id` to its set index in [0 .. 65535].
;; Mixing bits [16..47] via XOR leaves every POSIX `page-id < 65536` bit-for-bit identical
;; while preventing set-0 conflict storms for object-mode `(seg_id << 16) | page_idx` IDs.
(define-fn (page-set-idx [cache : (Ref PageCache)] [page-id : u64]) -> u64
  #:ensures (<= result 65535)
  (let* ([mixed (bitxor page-id (bitxor (shr page-id 16) (shr page-id 32)))]
         [raw   (bitand mixed (field cache set-mask))]
         [s     (bitand raw 65535)])
    s))

;; Map `page-id` to the base slot index of its 4-way set: `set-idx * 4` in [0 .. 262140].
(define-fn (page-set-base [cache : (Ref PageCache)] [page-id : u64]) -> u64
  #:ensures (<= result 262140)
  (let ([idx (page-set-idx cache page-id)])
    (* idx 4)))

;; Allocate a zero-filled 4096-byte page buffer via bulk `slice-fill!` (`llvm.memset`).
(define-fn (bytes-zeroed-page) -> Bytes
  #:inline always
  (bytes-zeroed 4096))

;; Normalize any byte buffer to exact PAGE_SIZE (4096 bytes): zero-pad if short, truncate if long.
(define-fn (page-normalize-4096 [data : (Ref Bytes)]) -> Bytes
  (let ([n (bytes-len data)])
    (cond
      [(likely (= n 4096)) (bytes-clone data)]
      [(> n 4096) (bytes-substr data 0 4096)]
      [else
       (let ([out (bytes-with-cap 4096)])
         (bytes-append! out data)
         (bytes-append-zeros! out (- 4096 n))
         out)])))

;; Read a 4096-byte page at offset `page-id * 4096` via swappable `FsPread`, zero-filling short/EOF reads.
(define-fn (pread-page-4096-io [fd : i32] [page-id : u64]) -> Bytes
  #:effects (PageDiskIO FsPread)
  (when (> page-id #x000FFFFFFFFFFFFF)
    (perform PageDiskIO))
  (let* ([off (* page-id 4096)]
         ;; Every byte is written below (the read, then zeros past a short read).
         [buf (bytes-zeroed 4096)]
         [r : i64
            (bytes-with-mut-slice
              buf
              (lambda ([ms : (Mut (Slice u8 blen))] [blen : u64])
                (if (<= 4096 blen)
                    (let-view #:mut ([sub (sub-slice ms 0 4096)])
                      (perform FsPread fd sub 4096 off))
                    -1)))])
    (when (< r 0)
      (perform PageDiskIO))
    (let ([got (zext u64 r)])
      (when (< got 4096)
        (let ([_z : u64
               (bytes-with-mut-slice
                 buf
                 (lambda ([ms : (Mut (Slice u8 blen))] [blen : u64])
                   (if (<= got blen)
                       (begin (slice-fill-u8! ms blen got (- blen got) 0) 0)
                       0)))])
          (void))))
    buf))

;; ============================================================================
;; Wait-Free 4-Way Lookup, Bounded Per-Set Clock Victim Selection & Slot Swap
;; ============================================================================

;; Probe the 4-way set for `(page-id, expected-ver)` under one `with-epoch` pin.
;; Matches iff `pg.valid && pg.page-id == page-id && (expected-ver == 0 || pg.version == expected-ver)`.
;; If `record-hit?` is #t, increments `hits` and sets `ref-bit = 1` on match.
(define-fn (cache-probe-set-ver [cache : (Ref PageCache)]
                                [page-id : u64]
                                [expected-ver : u64]
                                [record-hit? : bool]) -> OptCachedPage
  (let ([set-base (page-set-base cache page-id)])
    (let-view ([sv (field cache slots)])
      (vec-with-slice #:types (CacheSlot OptCachedPage) sv
        (lambda ([sl : (Ref (Slice CacheSlot n))] [n : u64])
          (if (likely (<= (+ set-base 4) n))
              (begin
                (prefetch sl set-base)
                (with-epoch
                  (loop ([way : u64 0]) #:invariant (<= way 4)
                    (if (< way 4)
                        (let ([found
                               (with-view ([slot sl -> (slice-at (+! set-base way))])
                                 (let ([cur (epoch-load (field slot page-ptr))])
                                   (let ([matched
                                          (with-view ([pg cur -> shared-deref])
                                            (and (field pg valid)
                                                 (= (field pg page-id) page-id)
                                                 (or (= expected-ver 0)
                                                     (= (field pg version) expected-ver))))])
                                     (if matched
                                         (begin
                                           (when (= (atomic-load (field slot ref-bit) #:order relaxed) 0)
                                             (atomic-store! (field slot ref-bit) 1 #:order relaxed))
                                           (when record-hit?
                                             (let ([si (sqlite-thread-stripe)])
                                               (with-view ([st cache -> (field hit-stripes) array-slice (slice-at si)])
                                                 (atomic-inc-relaxed! (field st count)))))
                                           (SomeCachedPage (retain cur)))
                                         (NoCachedPage)))))])
                          (match found
                            [(SomeCachedPage p) (SomeCachedPage p)]
                            [(NoCachedPage)     (recur (+! way 1))]))
                        (NoCachedPage)))))
              (NoCachedPage)))))))

;; Find the first way (0..3) holding `page-id` (any version), or 4 if absent.
(define-fn (cache-slice-find-matching-way [sl : (Ref (Slice CacheSlot n))]
                                          [n : u64]
                                          [set-base : u64]
                                          [page-id : u64]) -> u64
  #:requires (and (<= set-base 262140) (<= (+ set-base 4) n))
  #:ensures (<= result 4)
  (with-epoch
    (loop ([way : u64 0]) #:invariant (<= way 4)
      (if (< way 4)
          (let ([matched
                 (with-view ([slot sl -> (slice-at (+ set-base way))])
                   (let ([cur (epoch-load (field slot page-ptr))])
                     (with-view ([pg cur -> shared-deref])
                       (and (field pg valid)
                            (= (field pg page-id) page-id)))))])
            (if matched
                way
                (recur (+ way 1))))
          4))))

;; Find the first invalid/empty way (0..3) in the 4-way set, or 4 if all 4 ways are occupied.
(define-fn (cache-slice-find-empty-way [sl : (Ref (Slice CacheSlot n))]
                                       [n : u64]
                                       [set-base : u64]) -> u64
  #:requires (and (<= set-base 262140) (<= (+ set-base 4) n))
  #:ensures (<= result 4)
  (with-epoch
    (loop ([way : u64 0]) #:invariant (<= way 4)
      (if (< way 4)
          (let ([empty?
                 (with-view ([slot sl -> (slice-at (+ set-base way))])
                   (let ([cur (epoch-load (field slot page-ptr))])
                     (with-view ([pg cur -> shared-deref])
                       (not (field pg valid)))))])
            (if empty?
                way
                (recur (+ way 1))))
          4))))

;; Atomically advance per-set Clock hand `clock-hands[set-idx]` by `delta`.
(define-fn (atomic-vec-fetch-add! [hv : (Ref (Vec AtomicU64))]
                                  [set-idx : u64]
                                  [delta : u64]) -> u64
  (vec-with-slice #:types (AtomicU64 u64) hv
    (lambda ([sl : (Ref (Slice AtomicU64 n))] [n : u64])
      (if (< set-idx n)
          (with-view ([hand sl -> (slice-at set-idx)])
            (atomic-fetch-add! hand delta #:order relaxed))
          0))))

;; Bounded wait-free Clock sweep over the 4 ways in `set-base .. set-base+3`.
(define-fn (cache-slice-select-clock-victim [sl : (Ref (Slice CacheSlot n))]
                                            [n : u64]
                                            [hv : (Ref (Vec AtomicU64))]
                                            [set-idx : u64]
                                            [set-base : u64]) -> u64
  #:requires (and (<= set-idx 65535) (<= set-base 262140) (<= (+ set-base 4) n))
  #:ensures (< result 4)
  (let* ([raw   (atomic-vec-fetch-add! hv set-idx 1)]
         [start (bitand raw 3)]
         [chosen
          (loop ([step : u64 0]) #:invariant (and (<= step 8) (< start 4))
            (if (< step 8)
                (let* ([way  (bitand (+ start step) 3)]
                       [idx  (+ set-base way)]
                       [rbit (with-view ([slot sl -> (slice-at idx)])
                               (atomic-load (field slot ref-bit) #:order relaxed))])
                  (if (= rbit 0)
                      (begin
                        (when (> step 0)
                          (let ([_adv (atomic-vec-fetch-add! hv set-idx step)])
                            (void)))
                        way)
                      (begin
                        (with-view ([slot sl -> (slice-at idx)])
                          (let ([_cleared (atomic-cas! (field slot ref-bit) 1 0 #:order relaxed)])
                            (void)))
                        (recur (+ step 1)))))
                start))])
    (bitand chosen 3)))

;; Atomically install `new-page` into `set-base + way`, updating ref-bit, eviction counter,
;; and retiring the displaced `(Shared CachedPage)` under EBR.
(define-fn (cache-slice-swap-into-way! [sl : (Ref (Slice CacheSlot n))]
                                       [n : u64]
                                       [ev : (Ref AtomicU64)]
                                       [set-base : u64]
                                       [way : u64]
                                       [page-id : u64]
                                       [new-page : (Ref (Shared CachedPage))]) -> Unit
  #:requires (and (<= set-base 262140) (< way 4) (<= (+ set-base 4) n))
  (let ([idx (+ set-base way)])
    (with-view ([slot sl -> (slice-at idx)])
      (let ([old (atomic-shared-swap! (field slot page-ptr) (shared-clone new-page))])
        (atomic-store! (field slot ref-bit) 1 #:order relaxed)
        (let ([evicted?
               (with-view ([op old -> shared-deref])
                 (and (field op valid)
                      (!= (field op page-id) page-id)))])
          (when evicted?
            (atomic-inc-relaxed! ev)))
        (epoch-retire old)))))

;; Clear any duplicate stale copy of `page-id` in other ways of the same 4-way set.
(define-fn (cache-slice-invalidate-other-ways! [sl : (Ref (Slice CacheSlot n))]
                                               [n : u64]
                                               [set-base : u64]
                                               [keep-way : u64]
                                               [page-id : u64]) -> Unit
  #:requires (and (<= set-base 262140) (< keep-way 4) (<= (+ set-base 4) n))
  (for-index ([way 4])
    (when (!= way keep-way)
      (let ([idx (+ set-base way)])
        (let ([dup?
               (with-epoch
                 (with-view ([slot sl -> (slice-at idx)])
                   (let ([cur (epoch-load (field slot page-ptr))])
                     (with-view ([pg cur -> shared-deref])
                       (and (field pg valid)
                            (= (field pg page-id) page-id))))))])
          (when dup?
            (with-view ([slot sl -> (slice-at idx)])
              (let ([old (atomic-shared-swap! (field slot page-ptr) (empty-sentinel-page))])
                (atomic-store! (field slot ref-bit) 0 #:order relaxed)
                (epoch-retire old)))))))))

;; Pick the existing matching way for `page-id`, else an empty way, else a Clock victim.
(define-fn (cache-slice-pick-write-way [sl : (Ref (Slice CacheSlot n))]
                                       [n : u64]
                                       [hv : (Ref (Vec AtomicU64))]
                                       [set-idx : u64]
                                       [set-base : u64]
                                       [page-id : u64]) -> u64
  #:requires (and (<= set-idx 65535) (<= set-base 262140) (<= (+ set-base 4) n))
  #:ensures (< result 4)
  (let ([hit-w (cache-slice-find-matching-way sl n set-base page-id)])
    (if (< hit-w 4)
        hit-w
        (let ([empty-w (cache-slice-find-empty-way sl n set-base)])
          (if (< empty-w 4)
              empty-w
              (let ([w (cache-slice-select-clock-victim sl n hv set-idx set-base)])
                w))))))

;; Install `new-pg` for `page-id` into its 4-way set in a single `vec-with-slice` pass.
(define-fn (cache-install-page! [cache : (Ref PageCache)]
                                [page-id : u64]
                                [new-pg : (Ref (Shared CachedPage))]) -> Unit
  (let* ([set-idx  (page-set-idx cache page-id)]
         [set-base (* set-idx 4)])
    (let-view ([sv (field cache slots)]
               [hv (field cache clock-hands)]
               [ev (field cache evictions)])
      (vec-with-slice #:types (CacheSlot Unit) sv
        (lambda ([sl : (Ref (Slice CacheSlot n))] [n : u64])
          (when (<= (+ set-base 4) n)
            (let ([target-w (cache-slice-pick-write-way sl n hv set-idx set-base page-id)])
              (cache-slice-swap-into-way! sl n ev set-base target-w page-id new-pg)
              (cache-slice-invalidate-other-ways! sl n set-base target-w page-id))))))))

;; ============================================================================
;; Public Concurrent Page Cache Operations (Ref PageCache — Zero Locks!)
;; ============================================================================

;; Split the accounted probe from I/O so a sequential reader can satisfy
;; a miss from its own verified buffer. Every lookup counts exactly once.
(define-fn (page-cache-probe-ver! [cache : (Ref PageCache)]
                                  [page-id : u64] [expected-ver : u64]) -> OptCachedPage
  (match (cache-probe-set-ver cache page-id expected-ver #t)
    [(SomeCachedPage p) (SomeCachedPage p)]
    [(NoCachedPage)
     (atomic-inc-relaxed! (field cache misses))
     (NoCachedPage)]))

;; Wait-free, zero-retain, zero-atomic-write residency check (for skipping redundant prefetches).
(define-fn (page-cache-contains? [cache : (Ref PageCache)] [page-id : u64]) -> bool
  (let* ([set-idx  (page-set-idx cache page-id)]
         [set-base (*! set-idx 4)])
    (let-view ([sv (field cache slots)])
      (vec-with-slice #:types (CacheSlot bool) sv
        (lambda ([sl : (Ref (Slice CacheSlot n))] [n : u64])
          (if (and (<= set-base 262140) (<= (+ set-base 4) n))
              (< (cache-slice-find-matching-way sl n set-base page-id) 4)
              #f))))))

(define-fn (page-cache-write-gen [cache : (Ref PageCache)]) -> u64
  (atomic-load (field cache writes)))

;; Install a freshly fetched (unverified) 4096-byte page buffer into `cache` if no
;; concurrent loader or write raced ahead of `w-before`. Used by async object storage
;; so `SuspendWait` happens outside `page-cache.rkt`.
(define-fn (page-cache-install-fetched! [cache : (Ref PageCache)]
                                        [page-id : u64]
                                        [expected-ver : u64]
                                        [w-before : u64]
                                        [buf : Bytes]) -> (Shared CachedPage)
  (let ([raced (cache-probe-set-ver cache page-id expected-ver #f)])
    (match raced
      [(SomeCachedPage existing) existing]
      [(NoCachedPage)
       (let ([new-pg  (share (CachedPage #t page-id expected-ver (atomic-u64-new 0) buf))]
             [w-after (atomic-load (field cache writes))])
         (when (= w-after w-before)
           (cache-install-page! cache page-id new-pg))
         new-pg)])))

;; Install an already-CRC32-verified 4096-byte page buffer into `cache` (e.g. after a
;; durable object-store segment PUT) without touching a POSIX fd.
(define-fn (page-cache-install-verified! [cache : (Ref PageCache)]
                                         [page-id : u64]
                                         [version : u64]
                                         [page-bytes : Bytes]) -> Unit
  (when (= (bytes-len page-bytes) 4096)
    (atomic-inc! (field cache writes))
    (let ([new-pg (share (CachedPage #t page-id version (atomic-u64-new 1) page-bytes))])
      (cache-install-page! cache page-id new-pg))))

(define-fn (page-cache-fill-io [cache : (Ref PageCache)] [fd : i32]
                               [page-id : u64] [expected-ver : u64]) -> (Shared CachedPage)
  #:effects (PageDiskIO FsPread)
  (let* ([w-before (atomic-load (field cache writes) #:order acquire)]
         [buf      (pread-page-4096-io fd page-id)])
    ;; Re-check whether a racing miss or `page-cache-put!` already installed
    ;; `(page-id, expected-ver)` while our `pread` was in flight.
    (let ([raced (cache-probe-set-ver cache page-id expected-ver #f)])
      (match raced
        [(SomeCachedPage existing) existing]
        [(NoCachedPage)
         (let ([new-pg  (share (CachedPage #t page-id expected-ver (atomic-u64-new 0) buf))]
               [w-after (atomic-load (field cache writes) #:order acquire)])
           ;; Only install into the shared cache if no concurrent local `page-cache-put!`
           ;; occurred while `pread` was in flight (prevents stale pre-write caching).
           (when (= w-after w-before)
             (cache-install-page! cache page-id new-pg))
           new-pg)]))))

;; Swappable `FsPread`-effectful lookup matching `(page-id, expected-ver)`.
(define-fn (page-cache-get-ver-io [cache : (Ref PageCache)]
                                  [fd : i32]
                                  [page-id : u64]
                                  [expected-ver : u64]) -> (Shared CachedPage)
  #:effects (PageDiskIO FsPread)
  (match (page-cache-probe-ver! cache page-id expected-ver)
    [(SomeCachedPage p) p]
    [(NoCachedPage) (page-cache-fill-io cache fd page-id expected-ver)]))

(define-fn (page-cache-get-io [cache : (Ref PageCache)]
                              [fd : i32]
                              [page-id : u64]) -> (Shared CachedPage)
  #:effects (PageDiskIO FsPread)
  (page-cache-get-ver-io cache fd page-id 0))

;; OS-bound lookup matching `(page-id, expected-ver)` via `sqlite_io_pread`.
(define-fn (page-cache-get-ver [cache : (Ref PageCache)]
                               [fd : i32]
                               [page-id : u64]
                               [expected-ver : u64]) -> (Shared CachedPage)
  #:effects (PageDiskIO)
  (handle
    (page-cache-get-ver-io cache fd page-id expected-ver)
    [(FsPread f buf n off) (sqlite_io_pread f buf n off)]))

;; Backward-compatible lookup matching any cached version (`expected-ver = 0`).
(define-fn (page-cache-get [cache : (Ref PageCache)]
                           [fd : i32]
                           [page-id : u64]) -> (Shared CachedPage)
  #:effects (PageDiskIO)
  (page-cache-get-ver cache fd page-id 0))

;; Swappable `FsPwrite`-effectful page write + immutable cache install.
(define-fn (page-cache-put-io! [cache : (Ref PageCache)]
                               [fd : i32]
                               [page-id : u64]
                               [version : u64]
                               [data : (Ref Bytes)]) -> Unit
  #:effects (PageDiskIO FsPwrite)
  (page-cache-put-owned-io! cache fd page-id version (page-normalize-4096 data)))

;; The pager already owns an exact-size frame. Transfer that same buffer to
;; the immutable cache entry after the write succeeds.
(define-fn (page-cache-put-owned-io! [cache : (Ref PageCache)]
                                     [fd : i32]
                                     [page-id : u64]
                                     [version : u64]
                                     [page-bytes : Bytes]) -> Unit
  #:effects (PageDiskIO FsPwrite)
  (when (or (> page-id #x000FFFFFFFFFFFFF) (!= (bytes-len page-bytes) 4096))
    (perform PageDiskIO))
  (let* ([off        (* page-id 4096)]
         [w : i64
            (bytes-with-slice
              page-bytes
              (lambda ([rs : (Ref (Slice u8 blen))] [blen : u64])
                (perform FsPwrite fd rs blen off)))])
    (when (or (< w 0) (!= (zext u64 w) 4096))
      (perform PageDiskIO))
    ;; Advance `writes` immediately after `pwrite` so concurrent miss loaders detect the write.
    (atomic-inc! (field cache writes))
    (let ([new-pg (share (CachedPage #t page-id version (atomic-u64-new 1) page-bytes))])
      (cache-install-page! cache page-id new-pg))))

;; Write a 4096-byte normalized page at `page-id * 4096` to `fd` and publish an immutable
;; `(Shared CachedPage)` into the 4-way set (updating in-place if resident, or evicting
;; a Clock victim under EBR).
(define-fn (page-cache-put! [cache : (Ref PageCache)]
                            [fd : i32]
                            [page-id : u64]
                            [version : u64]
                            [data : (Ref Bytes)]) -> Unit
  #:effects (PageDiskIO)
  (handle
    (page-cache-put-io! cache fd page-id version data)
    [(FsPwrite f buf n off) (sqlite_io_pwrite f buf n off)]))

;; Invalidate any resident way(s) matching `page-id`, replacing each with the invalid
;; sentinel via `atomic-shared-swap!` and retiring displaced handles via EBR.
(define-fn (page-cache-invalidate! [cache : (Ref PageCache)]
                                   [page-id : u64]) -> Unit
  (let ([set-base (page-set-base cache page-id)])
    (let-view ([sv (field cache slots)])
      (vec-with-slice #:types (CacheSlot Unit) sv
        (lambda ([sl : (Ref (Slice CacheSlot n))] [n : u64])
          (when (<= (+ set-base 4) n)
            (for-index ([way 4])
              (let ([idx (+ set-base way)])
                (let ([matched?
                       (with-epoch
                         (with-view ([slot sl -> (slice-at idx)])
                           (let ([cur (epoch-load (field slot page-ptr))])
                             (with-view ([pg cur -> shared-deref])
                               (and (field pg valid)
                                    (= (field pg page-id) page-id))))))])
                  (when matched?
                    (with-view ([slot sl -> (slice-at idx)])
                      (let ([old (atomic-shared-swap! (field slot page-ptr) (empty-sentinel-page))])
                        (atomic-store! (field slot ref-bit) 0 #:order relaxed)
                        (epoch-retire old)))))))))))))

;; Evict all resident pages, replacing every slot with an invalid sentinel and retiring
;; all displaced handles via EBR. Returns the number of valid pages evicted.
(define-fn (page-cache-evict-all! [cache : (Ref PageCache)]) -> u64
  (let ([sent (empty-sentinel-page)])
    (let-view ([sv (field cache slots)])
      (vec-with-slice #:types (CacheSlot u64) sv
        (lambda ([sl : (Ref (Slice CacheSlot n))] [n : u64])
          (loop ([i : u64 0] [count : u64 0]) #:invariant (and (<= i n) (<= count i))
            (if (< i n)
                (let ([evicted?
                       (with-view ([slot sl -> (slice-at i)])
                         (let ([old (atomic-shared-swap! (field slot page-ptr) (shared-clone sent))])
                           (atomic-store! (field slot ref-bit) 0 #:order relaxed)
                           (let ([was-valid (with-view ([op old -> shared-deref])
                                              (field op valid))])
                             (epoch-retire old)
                             was-valid)))])
                  (if evicted?
                      (begin
                        (atomic-inc-relaxed! (field cache evictions))
                        (recur (+ i 1) (+ count 1)))
                      (recur (+ i 1) count)))
                count)))))))

;; ============================================================================
;; Safe Read Helpers & Wait-Free Statistics Accessors
;; ============================================================================

(define-fn (page-cache-read-byte [page : (Ref (Shared CachedPage))] [offset : u64]) -> u8
  (with-view ([d page -> shared-deref data])
    (bytes-get d offset)))

(define-fn (page-cache-page-id [page : (Ref (Shared CachedPage))]) -> u64
  (with-view ([pg page -> shared-deref])
    (field pg page-id)))

(define-fn (page-cache-version [page : (Ref (Shared CachedPage))]) -> u64
  (with-view ([pg page -> shared-deref])
    (field pg version)))

(define-fn (page-cache-valid? [page : (Ref (Shared CachedPage))]) -> bool
  (with-view ([pg page -> shared-deref])
    (field pg valid)))

(define-fn (page-cache-verified? [page : (Ref (Shared CachedPage))]) -> bool
  (with-view ([pg page -> shared-deref])
    (!= (atomic-load (field pg verified) #:order relaxed) 0)))

(define-fn (page-cache-mark-verified! [page : (Ref (Shared CachedPage))]) -> Unit
  (with-view ([pg page -> shared-deref])
    (atomic-store! (field pg verified) 1 #:order relaxed)))

(define-fn (page-cache-copy-bytes [page : (Ref (Shared CachedPage))]) -> Bytes
  (with-view ([d page -> shared-deref data])
    (bytes-clone d)))

(define-fn (page-cache-with-slice #:forall (R)
                                  [page : (Ref (Shared CachedPage))]
                                  [k : (Fn ([s : (Ref (Slice u8 n))] [n : u64]) -> R)]) -> R
  (with-view ([d page -> shared-deref data])
    (bytes-with-slice d k)))

(define-fn (page-cache-hits [cache : (Ref PageCache)]) -> u64
  (let-view ([hs (array-slice (field cache hit-stripes))])
    (loop ([i : u64 0] [sum : u64 0]) #:invariant (<= i 16)
      (if (< i 16)
          (let ([c (with-view ([st hs -> (slice-at i)])
                     (atomic-load (field st count) #:order relaxed))])
            (recur (+! i 1) (+ sum c)))
          sum))))

(define-fn (page-cache-misses [cache : (Ref PageCache)]) -> u64
  (atomic-load (field cache misses) #:order relaxed))

(define-fn (page-cache-evictions [cache : (Ref PageCache)]) -> u64
  (atomic-load (field cache evictions) #:order relaxed))

(define-fn (page-cache-writes [cache : (Ref PageCache)]) -> u64
  (atomic-load (field cache writes) #:order acquire))

(define-fn (page-cache-resident-count [cache : (Ref PageCache)]) -> u64
  (let-view ([sv (field cache slots)])
    (vec-with-slice #:types (CacheSlot u64) sv
      (lambda ([sl : (Ref (Slice CacheSlot n))] [n : u64])
        (with-epoch
          (loop ([i : u64 0] [cnt : u64 0]) #:invariant (and (<= i n) (<= cnt i))
            (if (< i n)
                (let ([is-valid
                       (with-view ([slot sl -> (slice-at i)])
                         (let ([cur (epoch-load (field slot page-ptr))])
                           (with-view ([pg cur -> shared-deref])
                             (field pg valid))))])
                  (if is-valid
                      (recur (+ i 1) (+ cnt 1))
                      (recur (+ i 1) cnt)))
                cnt)))))))

;; ============================================================================
;; Generic Wait-Free 4-Way Set-Associative EBR Decoded-Node Cache (`NodeCache T`)
;; ============================================================================

;; Immutable cached decoded node (e.g. BNode or KBNode) keyed by `(pid, ver)`.
(define-struct CachedNode #:forall (T) #:layout c
  [valid : bool]
  [pid   : u64]
  [ver   : u64]
  [val   : (Shared T)])

;; Single decoded-node slot with atomic Clock reference bit and epoch-protected pointer.
(define-struct NodeSlot #:forall (T) #:layout c
  [ref-bit : AtomicU64]
  [ptr     : (AtomicPtr (Shared (CachedNode T)))])

;; Lookup option union returned by `node-cache-get`.
(define-union OptNodeVal #:forall (T)
  (NoNodeVal)
  (SomeNodeVal [val : (Shared T)]))

;; Wait-free scalable 4-way set-associative decoded-node cache (`num-sets * 4` slots).
;; Automatic drop on `(AtomicPtr (Shared (CachedNode T)))` retires every slot & sentinel via EBR.
(define-struct NodeCache #:forall (T) #:layout c
  [num-sets    : u64]
  [set-mask    : u64]
  [slots       : (Vec (NodeSlot T))]
  [clock-hands : (Vec AtomicU64)]
  [sentinel    : (AtomicPtr (Shared (CachedNode T)))])

(define-fn (empty-node-slot #:forall (T) [sent : (Ref (Shared (CachedNode T)))]) -> (NodeSlot T)
  (NodeSlot (atomic-u64-new 0) (atomic-ptr-new (shared-clone sent))))

;; Construct a bounded 4-way set-associative `(NodeCache T)` with `num-sets` in [4 .. 65536].
(define-fn (node-cache-new-with-sets #:forall (T)
                                     [num-sets : u64]
                                     [dummy-val : (Shared T)]) -> (NodeCache T)
  (let* ([n-sets      (normalize-num-sets num-sets)]
         [mask        (- n-sets 1)]
         [total-slots (* n-sets 4)]
         [sent        (share (CachedNode #f 0 0 dummy-val))]
         [slots       (vec-with-cap #:types ((NodeSlot T)) total-slots)]
         [hands       (vec-with-cap #:types (AtomicU64) n-sets)])
    (for-index ([_i total-slots])
      (vec-push! slots (empty-node-slot sent)))
    (for-index ([_s n-sets])
      (vec-push! hands (atomic-u64-new 0)))
    (NodeCache n-sets mask slots hands (atomic-ptr-new sent))))

(define-fn (node-cache-capacity #:forall (T) [nc : (Ref (NodeCache T))]) -> u64
  (let-view ([sv (field nc slots)])
    (vec-len sv)))

(define-fn (node-set-idx #:forall (T) [nc : (Ref (NodeCache T))] [pid : u64]) -> u64
  #:ensures (<= result 65535)
  (let* ([raw-pid (bitand pid #x000FFFFFFFFFFFFF)]
         [mixed   (bitxor raw-pid (bitxor (shr raw-pid 16) (shr raw-pid 32)))]
         [raw     (bitand mixed (field nc set-mask))]
         [s       (bitand raw 65535)])
    s))

(define-fn (node-set-base #:forall (T) [nc : (Ref (NodeCache T))] [pid : u64]) -> u64
  #:ensures (<= result 262140)
  (let ([idx (node-set-idx nc pid)])
    (* idx 4)))

(define-fn (node-clock-hand-fetch-add! #:forall (T)
                                       [nc : (Ref (NodeCache T))]
                                       [set-idx : u64]
                                       [delta : u64]) -> u64
  (let-view ([hv (field nc clock-hands)])
    (atomic-vec-fetch-add! hv set-idx delta)))

(define-fn (node-cached-match? #:forall (T)
                               [cur : (Ref (Shared (CachedNode T)))]
                               [pid : u64]
                               [expected-ver : u64]) -> bool
  #:inline always
  (with-view ([item cur -> shared-deref])
    (and (field item valid)
         (= (field item pid) pid)
         (= (field item ver) expected-ver))))

(define-fn (node-slot-mark-ref! #:forall (T) [slot : (Ref (NodeSlot T))]) -> Unit
  #:inline always
  (when (= (atomic-load (field slot ref-bit) #:order relaxed) 0)
    (atomic-store! (field slot ref-bit) 1 #:order relaxed)))

;; Zero-refcount wait-free 4-way EBR lookup for `(pid, expected-ver)`:
;; borrows `(Ref T)` directly inside `with-epoch` with ZERO `shared-clone`, ZERO atomic
;; `rc_inc`/`rc_dec`, ZERO heap allocations, and read-before-write `ref-bit`.
(define-fn (node-cache-with-ref #:forall (T R)
                                [nc : (Ref (NodeCache T))]
                                [pid : u64]
                                [expected-ver : u64]
                                [on-hit : (Fn #:no-suspend ([v : (Ref T)]) -> R)]
                                [on-miss : (Fn #:no-suspend () -> R)]) -> R
  (let ([set-base (node-set-base nc pid)])
    (let-view ([sv (field nc slots)])
      (vec-with-slice #:types ((NodeSlot T) R) sv
        (lambda ([sl : (Ref (Slice (NodeSlot T) n))] [n : u64])
          (if (likely (<= (+ set-base 4) n))
              (begin
                (prefetch sl set-base)
                (with-epoch
                  (with-view ([s0 sl -> (slice-at set-base)])
                    (let ([c0 (epoch-load (field s0 ptr))])
                      (if (node-cached-match? #:types (T) c0 pid expected-ver)
                          (begin
                            (node-slot-mark-ref! #:types (T) s0)
                            (with-view ([v c0 -> shared-deref val shared-deref])
                              (on-hit v)))
                          (with-view ([s1 sl -> (slice-at (+! set-base 1))])
                            (let ([c1 (epoch-load (field s1 ptr))])
                              (if (node-cached-match? #:types (T) c1 pid expected-ver)
                                  (begin
                                    (node-slot-mark-ref! #:types (T) s1)
                                    (with-view ([v c1 -> shared-deref val shared-deref])
                                      (on-hit v)))
                                  (with-view ([s2 sl -> (slice-at (+! set-base 2))])
                                    (let ([c2 (epoch-load (field s2 ptr))])
                                      (if (node-cached-match? #:types (T) c2 pid expected-ver)
                                          (begin
                                            (node-slot-mark-ref! #:types (T) s2)
                                            (with-view ([v c2 -> shared-deref val shared-deref])
                                              (on-hit v)))
                                          (with-view ([s3 sl -> (slice-at (+! set-base 3))])
                                            (let ([c3 (epoch-load (field s3 ptr))])
                                              (if (node-cached-match? #:types (T) c3 pid expected-ver)
                                                  (begin
                                                    (node-slot-mark-ref! #:types (T) s3)
                                                    (with-view ([v c3 -> shared-deref val shared-deref])
                                                      (on-hit v)))
                                                  (on-miss)))))))))))))))
              (on-miss)))))))

;; Wait-free 4-way lookup for `(pid, expected-ver)` — ZERO global counters, ZERO malloc,
;; ZERO cache-line bouncing on hot hits (read-before-write `ref-bit`).
(define-fn (node-cache-get #:forall (T)
                           [nc : (Ref (NodeCache T))]
                           [pid : u64]
                           [expected-ver : u64]) -> (OptNodeVal T)
  (let ([set-base (node-set-base nc pid)])
    (let-view ([sv (field nc slots)])
      (vec-with-slice #:types ((NodeSlot T) (OptNodeVal T)) sv
        (lambda ([sl : (Ref (Slice (NodeSlot T) n))] [n : u64])
          (if (likely (<= (+ set-base 4) n))
              (begin
                (prefetch sl set-base)
                (with-epoch
                  (loop ([way : u64 0]) #:invariant (<= way 4)
                    (if (< way 4)
                        (let ([found : (OptNodeVal T)
                               (with-view ([slot sl -> (slice-at (+! set-base way))])
                                 (let ([cur (epoch-load (field slot ptr))])
                                   (let ([matched
                                          (with-view ([item cur -> shared-deref])
                                            (and (field item valid)
                                                 (= (field item pid) pid)
                                                 (= (field item ver) expected-ver)))])
                                     (if matched
                                         (begin
                                           (when (= (atomic-load (field slot ref-bit) #:order relaxed) 0)
                                             (atomic-store! (field slot ref-bit) 1 #:order relaxed))
                                           (with-view ([v cur -> shared-deref val])
                                             (SomeNodeVal (shared-clone v))))
                                         (NoNodeVal)))))])
                          (match found
                            [(SomeNodeVal v) (SomeNodeVal v)]
                            [(NoNodeVal)     (recur (+! way 1))]))
                        (NoNodeVal)))))
              (NoNodeVal)))))))

(define-fn (node-slice-find-matching-way #:forall (T)
                                         [sl : (Ref (Slice (NodeSlot T) n))]
                                         [n : u64]
                                         [set-base : u64]
                                         [pid : u64]) -> u64
  #:requires (and (<= set-base 262140) (<= (+ set-base 4) n))
  #:ensures (<= result 4)
  (let ([raw-pid (bitand pid #x000FFFFFFFFFFFFF)])
    (with-epoch
      (loop ([way : u64 0]) #:invariant (<= way 4)
        (if (< way 4)
            (let ([matched
                   (with-view ([slot sl -> (slice-at (+ set-base way))])
                     (let ([cur (epoch-load (field slot ptr))])
                       (with-view ([item cur -> shared-deref])
                         (and (field item valid)
                              (= (bitand (field item pid) #x000FFFFFFFFFFFFF) raw-pid)))))])
              (if matched
                  way
                  (recur (+ way 1))))
            4)))))

(define-fn (node-slice-find-empty-way #:forall (T)
                                      [sl : (Ref (Slice (NodeSlot T) n))]
                                      [n : u64]
                                      [set-base : u64]) -> u64
  #:requires (and (<= set-base 262140) (<= (+ set-base 4) n))
  #:ensures (<= result 4)
  (with-epoch
    (loop ([way : u64 0]) #:invariant (<= way 4)
      (if (< way 4)
          (let ([empty?
                 (with-view ([slot sl -> (slice-at (+ set-base way))])
                   (let ([cur (epoch-load (field slot ptr))])
                     (with-view ([item cur -> shared-deref])
                       (not (field item valid)))))])
            (if empty?
                way
                (recur (+ way 1))))
          4))))

(define-fn (node-slice-select-clock-victim #:forall (T)
                                           [sl : (Ref (Slice (NodeSlot T) n))]
                                           [n : u64]
                                           [hv : (Ref (Vec AtomicU64))]
                                           [set-idx : u64]
                                           [set-base : u64]) -> u64
  #:requires (and (<= set-idx 65535) (<= set-base 262140) (<= (+ set-base 4) n))
  #:ensures (< result 4)
  (let* ([raw   (atomic-vec-fetch-add! hv set-idx 1)]
         [start (bitand raw 3)]
         [chosen
          (loop ([step : u64 0]) #:invariant (and (<= step 8) (< start 4))
            (if (< step 8)
                (let* ([way  (bitand (+ start step) 3)]
                       [idx  (+ set-base way)]
                       [rbit (with-view ([slot sl -> (slice-at idx)])
                               (atomic-load (field slot ref-bit) #:order relaxed))])
                  (if (= rbit 0)
                      (begin
                        (when (> step 0)
                          (let ([_adv (atomic-vec-fetch-add! hv set-idx step)])
                            (void)))
                        way)
                      (begin
                        (with-view ([slot sl -> (slice-at idx)])
                          (let ([_cleared (atomic-cas! (field slot ref-bit) 1 0 #:order relaxed)])
                            (void)))
                        (recur (+ step 1)))))
                start))])
    (bitand chosen 3)))

(define-fn (node-slice-swap-into-way! #:forall (T)
                                      [sl : (Ref (Slice (NodeSlot T) n))]
                                      [n : u64]
                                      [set-base : u64]
                                      [way : u64]
                                      [new-item : (Ref (Shared (CachedNode T)))]) -> Unit
  #:requires (and (<= set-base 262140) (< way 4) (<= (+ set-base 4) n))
  (let ([idx (+ set-base way)])
    (with-view ([slot sl -> (slice-at idx)])
      (let ([old (atomic-shared-swap! (field slot ptr) (shared-clone new-item))])
        (atomic-store! (field slot ref-bit) 1 #:order relaxed)
        (let ([was-sentinel (with-view ([o old -> shared-deref]) (not (field o valid)))])
          (if was-sentinel
              (node-drop-now old)
              (epoch-retire old)))))))

;; Release a displaced sentinel handle at once. Every invalid `CachedNode` in a slot is a
;; clone of `NodeCache.sentinel`, which holds its own reference until `node-cache-drop`, so
;; this drop never frees the sentinel and readers that still see it stay safe without EBR.
(define-fn (node-drop-now #:forall (T) [x : (Shared (CachedNode T))]) -> Unit
  (void))

(define-fn (node-slice-invalidate-other-ways! #:forall (T)
                                              [sl : (Ref (Slice (NodeSlot T) n))]
                                              [n : u64]
                                              [set-base : u64]
                                              [keep-way : u64]
                                              [pid : u64]
                                              [sent : (Ref (Shared (CachedNode T)))]) -> Unit
  #:requires (and (<= set-base 262140) (< keep-way 4) (<= (+ set-base 4) n))
  (let ([raw-pid (bitand pid #x000FFFFFFFFFFFFF)])
    (for-index ([way 4])
      (when (!= way keep-way)
        (let ([idx (+ set-base way)])
          (let ([dup?
                 (with-epoch
                   (with-view ([slot sl -> (slice-at idx)])
                     (let ([cur (epoch-load (field slot ptr))])
                       (with-view ([item cur -> shared-deref])
                         (and (field item valid)
                              (= (bitand (field item pid) #x000FFFFFFFFFFFFF) raw-pid))))))])
            (when dup?
              (with-view ([slot sl -> (slice-at idx)])
                (let ([old (atomic-shared-swap! (field slot ptr) (shared-clone sent))])
                  (atomic-store! (field slot ref-bit) 0 #:order relaxed)
                  (let ([was-sentinel (with-view ([o old -> shared-deref]) (not (field o valid)))])
                    (if was-sentinel
                        (node-drop-now old)
                        (epoch-retire old))))))))))))

(define-fn (node-slice-pick-write-way #:forall (T)
                                      [sl : (Ref (Slice (NodeSlot T) n))]
                                      [n : u64]
                                      [hv : (Ref (Vec AtomicU64))]
                                      [set-idx : u64]
                                      [set-base : u64]
                                      [pid : u64]) -> u64
  #:requires (and (<= set-idx 65535) (<= set-base 262140) (<= (+ set-base 4) n))
  #:ensures (< result 4)
  (let ([hit-w (node-slice-find-matching-way sl n set-base pid)])
    (if (< hit-w 4)
        hit-w
        (let ([empty-w (node-slice-find-empty-way sl n set-base)])
          (if (< empty-w 4)
              empty-w
              (let ([w (node-slice-select-clock-victim sl n hv set-idx set-base)])
                w))))))

;; Insert `(pid, ver, val)` into the 4-way set in a single `vec-with-slice` pass,
;; replacing matching `pid` in-place or evicting a bounded per-set Clock victim.
(define-fn (node-cache-put! #:forall (T)
                            [nc : (Ref (NodeCache T))]
                            [pid : u64]
                            [ver : u64]
                            [val : (Shared T)]) -> Unit
  (let* ([set-idx  (node-set-idx nc pid)]
         [set-base (* set-idx 4)]
         [new-item (share (CachedNode #t pid ver val))]
         [sent     (with-epoch (retain (epoch-load (field nc sentinel))))])
    (let-view ([sv (field nc slots)]
               [hv (field nc clock-hands)])
      (vec-with-slice #:types ((NodeSlot T) Unit) sv
        (lambda ([sl : (Ref (Slice (NodeSlot T) n))] [n : u64])
          (when (<= (+ set-base 4) n)
            (let ([target-w (node-slice-pick-write-way sl n hv set-idx set-base pid)])
              (node-slice-swap-into-way! sl n set-base target-w new-item)
              (node-slice-invalidate-other-ways! sl n set-base target-w pid sent))))))))

;; Evict any slot matching the untagged physical page ID of `pid` back to `sentinel`.
;; Wait-free and allocation-free on misses (only retains `sentinel` when a matching slot exists).
(define-fn (node-cache-invalidate! #:forall (T)
                                   [nc : (Ref (NodeCache T))]
                                   [pid : u64]) -> Unit
  (let ([set-base (node-set-base nc pid)]
        [raw-pid  (bitand pid #x000FFFFFFFFFFFFF)])
    (let-view ([sv (field nc slots)])
      (vec-with-slice #:types ((NodeSlot T) Unit) sv
        (lambda ([sl : (Ref (Slice (NodeSlot T) n))] [n : u64])
          (when (<= (+ set-base 4) n)
            (for-index ([way 4])
              (let ([idx (+ set-base way)])
                (let ([matched?
                       (with-epoch
                         (with-view ([slot sl -> (slice-at idx)])
                           (let ([cur (epoch-load (field slot ptr))])
                             (with-view ([item cur -> shared-deref])
                               (and (field item valid)
                                    (= (bitand (field item pid) #x000FFFFFFFFFFFFF) raw-pid))))))])
                  (when matched?
                    (let ([sent (with-epoch (retain (epoch-load (field nc sentinel))))])
                      (with-view ([slot sl -> (slice-at idx)])
                        (let ([old (atomic-shared-swap! (field slot ptr) sent)])
                          (atomic-store! (field slot ref-bit) 0 #:order relaxed)
                          (let ([was-sentinel (with-view ([o old -> shared-deref]) (not (field o valid)))])
                            (if was-sentinel
                                (node-drop-now old)
                                (epoch-retire old))))))))))))))))

;; Evict every slot back to `sentinel` and retire displaced handles under EBR.
(define-fn (node-cache-evict-all! #:forall (T) [nc : (Ref (NodeCache T))]) -> Unit
  (let ([sent (with-epoch (retain (epoch-load (field nc sentinel))))])
    (let-view ([sv (field nc slots)])
      (vec-with-slice #:types ((NodeSlot T) Unit) sv
        (lambda ([sl : (Ref (Slice (NodeSlot T) n))] [n : u64])
          (for-index ([i n])
            (let ([valid?
                   (with-epoch
                     (with-view ([slot sl -> (slice-at i)])
                       (let ([cur (epoch-load (field slot ptr))])
                         (with-view ([item cur -> shared-deref])
                           (field item valid)))))])
              (when valid?
                (with-view ([slot sl -> (slice-at i)])
                  (let ([old (atomic-shared-swap! (field slot ptr) (shared-clone sent))])
                    (atomic-store! (field slot ref-bit) 0 #:order relaxed)
                    (let ([was-sentinel (with-view ([o old -> shared-deref]) (not (field o valid)))])
                      (if was-sentinel
                          (node-drop-now old)
                          (epoch-retire old)))))))))))))

(define-fn (node-cache-resident-count #:forall (T) [nc : (Ref (NodeCache T))]) -> u64
  (let-view ([sv (field nc slots)])
    (vec-with-slice #:types ((NodeSlot T) u64) sv
      (lambda ([sl : (Ref (Slice (NodeSlot T) n))] [n : u64])
        (with-epoch
          (loop ([i : u64 0] [cnt : u64 0]) #:invariant (and (<= i n) (<= cnt i))
            (if (< i n)
                (let ([is-valid
                       (with-view ([slot sl -> (slice-at i)])
                         (let ([cur (epoch-load (field slot ptr))])
                           (with-view ([item cur -> shared-deref])
                             (field item valid))))])
                  (if is-valid
                      (recur (+ i 1) (+ cnt 1))
                      (recur (+ i 1) cnt)))
                cnt)))))))
