#lang bedrock

;; Multi-Level Counted Copy-on-Write B+Tree Keyed by Arbitrary `Bytes` (`kbtree.rkt`).
;;
;; 100% safe `#lang bedrock` module (zero unsafe blocks).
;;
;; Leaves hold up to 64 entries (`KBTREE_LEAF_ORDER`) and split early when their encoding
;; would overflow one 4 KiB page (`kleaf-fits-page?`); internal nodes hold up to 16 children /
;; 15 separators (`KBTREE_ORDER`, half-full threshold `KBTREE_MIN` = 8). Upgraded with
;; `bbtree`-inspired optimizations
;; and exact O(1) subtree counts (`subtree-count` + `child-counts`):
;;   - Per-node LCP prefix stripping (`prefix-len : u16`):
;;       * Leaves compute `LCP(keys[0], keys[count-1])` (when `count >= 2`, else `0`).
;;       * Internal nodes compute `LCP(sep-keys[0], sep-keys[count-2])` (when `count >= 3`, else `0`).
;;       * O(1) out-of-prefix early-out on lookup / lower-bound / routing.
;;   - Dense 8-byte big-endian inline key windows (`inline-keys` / `sep-inline`) at offset
;;     `prefix-len`, searched via a single-pass branchless count-search (`lo = count(<)`,
;;     `hi = count(<=)`): when `lo == hi`, zero heap `Bytes` reads are performed!
;;   - Dense 1-byte fingerprint tags (`key-tags : (Array u8 16)`, `bbtree` D36) in leaves
;;     to filter out exact-lookup misses within an 8-byte window tie before touching heap keys.
;;   - Tie resolution skips `prefix-len + 8` bytes via `bytes-cmp-from` whenever both keys
;;     have length >= `prefix-len + 8`, falling back to `prefix-len` when either key was
;;     zero-padded (100% exact even for embedded `0x00` bytes).
;;   - Packed contiguous leaf value arena (`val-payload : Bytes`, `val-offs`, `val-lens`):
;;     built in ONE `bytes-with-cap` buffer per CoW leaf creation via `bytes-append-sub!` /
;;     `bytes-append!` (16x fewer value allocations per leaf).
;;   - Pure Copy-on-Write: immutable `(Shared KBNode)` pages with O(1) snapshots.
;;   - Full delete underflow rebalancing (borrow from left/right sibling, merge with
;;     left/right sibling, internal-node rebalance, and single-child root collapse),
;;     preserving `max(old_left.max-ver, old_right.max-ver, ver)` so SSI delete tracking
;;     remains 100% sound.
;;   - Mandatory `KTrack` / `KTrackRange` / `KEmitKv` call effects and exact per-key /
;;     per-range SSI conflict checks (`kbtree-key-modified-since?`, `kbtree-range-modified-since?`)
;;     with O(1) unchanged-subtree skipping.

(require bedrock/std/vec
         (only-in "time-slice.rkt" time-slice-tick!)
         "../common/bytes.rkt"
         "../format/cow-format.rkt"
         "page-cache.rkt")

(provide KBTREE_ORDER
         KBTREE_MIN
         KBTREE_LEAF_ORDER
         KBTREE_LEAF_MIN
         KTrack
         KTrackRange
         KEmitKv
         KEmitValSpan
         KEmitKeySpan
         KEmitKvSpan
         KEmitKeyBlock
         KScanKeySpan
         KScanKvSpan
         LoadKBNode
         PeekKBNode
         PrefetchKBPage
         StoreKBPage
         RetireKBPage
         KOptEntry KNoEntry KSomeEntry
         KOptNode KNoNode KSomeNode
         kopt-node-clone
         KLeafNode
         KInternalNode
         KBNode KBLeaf KBInternal KBOnDisk
         KPutOutcome KPutSingle KPutSplit
         KBulkEntry
         KPackedItem
         KPackedKvItem
         kbtree-from-sorted-packed-kv
         kbtree-merge-rebuild-paged
         kbtree-merge-rebuild-kv-paged
         kbtree-empty
         kbtree-empty-with-ver
         kbtree-make-ondisk
         kbtree-disk-pid
         kbtree-disk-txid
         kleaf-clone-key
         kleaf-clone-val
         kinternal-clone-sep
         kbnode-count
         kbnode-max-ver
         kbnode-resolve
         kbnode-retire-if-disk!
         kbnode-from-cow-leaf
         kbnode-from-cow-internal
         kbtree-flush-dirty
         kbtree-retire-all!
         kbtree-is-empty?
         kbtree-max-ver
         kbtree-height
         kbtree-height-paged
         kbtree-count
         kbtree-leaf-count
         kbtree-leaf-count-paged
         kbtree-root-prefix-len
         kbtree-root-prefix-len-paged
         kbtree-max-leaf-prefix-len
         kbtree-max-leaf-prefix-len-paged
         kbtree-verify-invariants
         kbtree-verify-invariants-paged
         kbtree-has-key?
         kbtree-has-key-paged?
         kbtree-get
         kbtree-get-paged
         kbtree-get-untracked
         kbtree-get-untracked-paged
         kbtree-get-span
         kbtree-get-span-paged
         kbtree-get-span-untracked
         kbtree-get-span-untracked-paged
         kbtree-get-span-untracked-cow-fast
         kbtree-prefetch-key-cached
         kbtree-put
         kbtree-put-paged
         kbtree-put-ref
         kbtree-put-ref-paged
         kbtree-delete
         kbtree-delete-paged
         kbtree-scan-range
         kbtree-scan-range-paged
         kbtree-prefetch-range-cached
         kbtree-scan-range-span
         kbtree-scan-range-span-paged
         kbtree-scan-range-span-untracked
         kbtree-scan-range-span-untracked-paged
         kbtree-scan-range-span-untracked-cow-fast
         kbtree-scan-kv-span
         kbtree-scan-kv-span-paged
         kbtree-scan-kv-span-untracked
         kbtree-scan-kv-span-untracked-paged
         kbtree-scan-kv-span-untracked-cow-fast
         kbtree-scan-all-kv-span
         kbtree-scan-all-kv-span-paged
         kbtree-scan-all-kv-span-untracked
         kbtree-scan-all-kv-span-untracked-paged
         kbtree-scan-all-kv-span-untracked-cow-fast
         kbtree-scan-all
         kbtree-scan-all-paged
         kbtree-first-in-range
         kbtree-first-in-range-paged
         kbtree-first-in-range-cow-fast
         kbtree-rank-lt
         kbtree-rank-lt-paged
         kbtree-rank-le
         kbtree-rank-le-paged
         kbtree-count-range
         kbtree-count-range-paged
         kbtree-nth-span
         kbtree-nth-span-paged
         kbtree-nth-kv-span
         kbtree-nth-kv-span-paged
         kbtree-scan-range-offset-span
         kbtree-scan-range-offset-span-paged
         kbtree-scan-kv-offset-span
         kbtree-scan-kv-offset-span-paged
         kbtree-scan-all-kv-offset-span
         kbtree-scan-all-kv-offset-span-paged
         kbtree-scan-key-blocks-paged
         kbtree-scan-range-offset-desc-span
         kbtree-scan-range-offset-desc-span-paged
         kbtree-scan-kv-offset-desc-span
         kbtree-scan-kv-offset-desc-span-paged
         kbtree-scan-all-kv-offset-desc-span
         kbtree-scan-all-kv-offset-desc-span-paged
         kbtree-range-edge-span
         kbtree-range-edge-span-paged
         kbtree-range-edge-kv-span
         kbtree-range-edge-kv-span-paged
         kbtree-all-edge-kv-span
         kbtree-all-edge-kv-span-paged
         kbtree-from-sorted
         kbtree-from-sorted-packed
         kbtree-key-modified-since?
         kbtree-key-modified-since-paged?
         kbtree-range-modified-since?
         kbtree-range-modified-since-paged?
         KBTreeCursor
         kbtree-cursor-empty
         kbtree-cursor-open-paged
         kbtree-cursor-open
         kbtree-cursor-open-all-paged
         kbtree-cursor-open-all
         kbtree-cursor-reseek-paged!
         kbtree-cursor-reseek!
         kbtree-cursor-reseek-all-paged!
         kbtree-cursor-reseek-all!
         kbtree-cursor-valid?
         kbtree-cursor-leaf-node
         kbtree-cursor-leaf-gen
         kbtree-cursor-step-batch-paged!
         kbtree-cursor-step-batch!
         kbtree-cursor-step-kv-batch-paged!
         kbtree-cursor-step-kv-batch!
         kbtree-cursor-scan-paged!
         kbtree-cursor-scan!
         kbtree-cursor-scan-kv-paged!
         kbtree-cursor-scan-kv!)

;; ============================================================================
;; Constants & Effects
;; ============================================================================

(define-fn (KBTREE_ORDER) -> u64 16)
(define-fn (KBTREE_MIN)   -> u64 8)
;; Leaves: at most 64 entries. A leaf is underfull below 16 entries and 1 KiB of keys and
;; values (`kbnode-underfull?`); one with more than 16 can lend an entry to a sibling.
(define-fn (KBTREE_LEAF_ORDER) -> u64 64)
(define-fn (KBTREE_LEAF_MIN)   -> u64 16)

(define-effect (KTrack [key : (Ref Bytes)]) -> Unit #:call)
(define-effect (KTrackRange [lo : (Ref Bytes)] [hi : (Ref Bytes)]) -> Unit #:call)
(define-effect (KEmitKv [key : (Ref Bytes)] [rowid : i64] [val : (Ref Bytes)]) -> Unit #:call)
(define-effect (KEmitValSpan [vbuf : (Ref Bytes)] [voff : u64] [vlen : u64]) -> Unit #:call
  #:requires (and (<= voff (field (field vbuf data) len))
                  (<= vlen (- (field (field vbuf data) len) voff))))
(define-effect (KEmitKeySpan [kbuf : (Ref Bytes)] [koff : u64] [klen : u64] [rowid : i64]) -> Unit #:call
  #:requires (and (<= koff (field (field kbuf data) len))
                  (<= klen (- (field (field kbuf data) len) koff))))
(define-effect (KEmitKvSpan [kbuf : (Ref Bytes)] [koff : u64] [klen : u64]
                            [vbuf : (Ref Bytes)] [voff : u64] [vlen : u64]) -> Unit #:call
  #:requires (and (<= koff (field (field kbuf data) len))
                  (<= klen (- (field (field kbuf data) len) koff))
                  (<= voff (field (field vbuf data) len))
                  (<= vlen (- (field (field vbuf data) len) voff))))
(define-effect (KScanKeySpan [kbuf : (Ref Bytes)] [koff : u64] [klen : u64] [rowid : i64]) -> bool #:call
  #:requires (and (<= koff (field (field kbuf data) len))
                  (<= klen (- (field (field kbuf data) len) koff))))
(define-effect (KScanKvSpan [kbuf : (Ref Bytes)] [koff : u64] [klen : u64]
                            [vbuf : (Ref Bytes)] [voff : u64] [vlen : u64]) -> bool #:call
  #:requires (and (<= koff (field (field kbuf data) len))
                  (<= klen (- (field (field kbuf data) len) koff))
                  (<= voff (field (field vbuf data) len))
                  (<= vlen (- (field (field vbuf data) len) voff))))
(define-effect (LoadKBNode [pid : u64] [txid : u64]) -> (Shared KBNode) #:call)
(define-effect (PeekKBNode [pid : u64] [txid : u64]) -> KOptNode #:call)
(define-effect (PrefetchKBPage [pid : u64]) -> Unit #:call)
(define-effect (StoreKBPage [page-type : u8] [payload : (Ref Bytes)]) -> u64 #:call)
(define-effect (RetireKBPage [pid : u64]) -> Unit #:call)

;; ============================================================================
;; Data Structures (Leaves <= 64 Entries, Internal Order 16, bbtree-Style Layout)
;; ============================================================================

(define-union KOptEntry
  (KNoEntry)
  (KSomeEntry [rowid : i64] [val : Bytes]))

(define-union KOptNode
  (KNoNode)
  (KSomeNode [node : (Shared KBNode)]))

;; Compact 32-byte inline child slot inside `KInternalNode.children`: avoids allocating
;; 2.7 KiB `(Shared KBNode)` stubs for unloaded on-disk children (~17x RSS reduction on
;; cached internal pages, 0 heap allocations on internal decode, and 1 fewer pointer chase).
(define-union KBChild
  (KBChildNone)
  (KBChildNode [node : (Shared KBNode)])
  (KBChildDisk [pid : u64] [txid : u64] [max-ver : u64]))

;; Invariant: 0 <= count <= 64; a non-root leaf has count >= 1. Leaves split before their
;; encoding outgrows one page, so most hold fewer than 64 entries.
(define-struct KLeafNode #:layout c
  #:invariant (<= count 64)
  [count       : u64]
  [max-ver     : u64]
  [disk-pid    : u64]             ; 0 if dirty/in-memory; > 0 if loaded from on-disk CoW page
  [disk-txid   : u64]             ; 0 if dirty/in-memory; commit txid if loaded from disk
  [prefix-len  : u16]             ; LCP(key[0], key[count-1]) when count >= 2, else 0
  [inline-keys : (Array u64 64)]  ; dense 8-byte BE windows at offset `prefix-len`
  [key-tags    : (Array u8 64)]   ; dense 1-byte fingerprint tags (`bytes-sub-tag-u8`)
  [key-offs    : (Array u32 64)]  ; packed contiguous leaf key arena
  [key-lens    : (Array u32 64)]
  [rowids      : (Array i64 64)]
  [val-offs    : (Array u32 64)]  ; packed contiguous leaf value arena
  [val-lens    : (Array u32 64)]
  [vers        : (Array u64 64)]
  [key-payload : Bytes]
  [val-payload : Bytes])

;; Borrow the half-open interval [start,end) of one leaf for the duration
;; of a synchronous callback. The leaf owns its packed keys and rowids.
(define-effect (KEmitKeyBlock [leaf : (Ref KLeafNode)] [start : u64] [end : u64]) -> Unit #:call)

;; Bulk-loading input structs (owned entry for public API, packed POD item for zero-alloc MVCC)
(define-struct KBulkEntry #:layout c
  [key   : Bytes]
  [rowid : i64]
  [val   : Bytes])

(define-struct KPackedItem #:layout c
  [head  : u64]   ; 8-byte BE window at offset 0 for single-cycle sort comparisons
  [koff  : u32]
  [klen  : u32]
  [rowid : i64])

(define-struct KPackedKvItem #:layout c
  [head  : u64]   ; 8-byte BE window at offset 0 for single-cycle sort comparisons
  [koff  : u32]
  [klen  : u32]
  [voff  : u32]
  [vlen  : u32]
  [rowid : i64])

(define-struct KLevelItem #:layout c
  [first-key : Bytes]
  [node      : (Shared KBNode)])

;; Invariant:
;;   - Root internal: 2 <= count <= 16; non-root internal: 8 <= count <= 16
;;   - children[0..count-1] are KSomeNode
;;   - child-counts[i] == kbtree-count(children[i]) for every 0 <= i < count
;;   - subtree-count == sum_{i=0..count-1} child-counts[i]
;;   - sep[j] (in `sep-payload[sep-offs[j]..sep-offs[j]+sep-lens[j])`) separates
;;     children[j] (< sep[j]) and children[j+1] (>= sep[j])
;;   - prefix-len = min(65535, LCP(sep[0], sep[count-2])) when count >= 3, else 0
;;   - sep-inline[j] = bytes-sub-window-u64(sep-payload, sep-offs[j], sep-lens[j], prefix-len)
;;   - `sep-payload` is `(Shared Bytes)` so `kinternal-clone` (path-copying on non-splitting
;;     updates) does ZERO mallocs, ZERO memcpys, and ZERO frees!
(define-struct KInternalNode #:layout c
  #:invariant (<= count 16)
  [count         : u64]
  [subtree-count : u64]
  [max-ver       : u64]
  [disk-pid      : u64]              ; 0 if dirty/in-memory; > 0 if loaded from on-disk CoW page
  [disk-txid     : u64]              ; 0 if dirty/in-memory; commit txid if loaded from disk
  [prefix-len    : u16]              ; LCP(sep[0], sep[count-2]) when count >= 3, else 0
  [child-counts  : (Array u64 16)]   ; exact subtree count of each child[0..count-1]
  [sep-inline    : (Array u64 15)]   ; dense 8-byte BE windows at offset `prefix-len`
  [sep-offs      : (Array u32 15)]   ; packed contiguous separator arena offsets
  [sep-lens      : (Array u32 15)]   ; packed contiguous separator arena lengths
  [sep-payload   : (Shared Bytes)]   ; shared immutable packed separator arena
  [children      : (Array KBChild 16)])

(define-struct KVerifyRes #:layout c
  [height       : i64]
  [actual-count : u64])

(define-union KBNode
  (KBLeaf     [leaf : KLeafNode])
  (KBInternal [node : KInternalNode])
  (KBOnDisk   [pid : u64] [txid : u64] [count : u64] [max-ver : u64]))

(define-union KPutOutcome
  (KPutSingle [node : (Shared KBNode)])
  (KPutSplit  [left : (Shared KBNode)] [sep : Bytes] [right : (Shared KBNode)]))

(define-union KDelOutcome
  (KDelUnchanged)
  (KDelChanged [node : (Shared KBNode)]))

(define-union KRebalOutcome
  (KRebalNone)
  (KRebalPair   [left : (Shared KBNode)] [sep : Bytes] [right : (Shared KBNode)])
  (KRebalMerged [node : (Shared KBNode)]))

(define-struct KBTreeCursor #:layout c
  #:invariant (<= depth 24)
  [root         : (Shared KBNode)]
  [nodes        : (Array KOptNode 24)] ; resolved KBInternal at 0..depth-2, KBLeaf at depth-1
  [idxs         : (Array u64 24)]      ; child index at 0..depth-2, slot index at depth-1
  [depth        : u64]                 ; 0 = exhausted/empty; 1..24 = active leaf at depth-1
  [leaf-gen     : u64]                 ; bumped on every leaf change (for zero-copy pinning)
  [desc         : bool]                ; #f = ASC, #t = DESC
  [unbounded-hi : bool]                ; #t = [lo, +inf) (no upper bound comparison)
  [lo           : Bytes]               ; inclusive lower bound
  [hi           : Bytes])              ; inclusive upper bound (ignored when unbounded-hi=#t)

;; POD step descriptor returned from read-only cursor node inspections
(define-struct KCursorStep #:layout c
  [kind  : u8]
  [idx   : u64]
  [extra : u64])

;; POD result of emitting a batch slice from a pinned leaf
;;   status: 0 = paused in same leaf, 1 = reached leaf boundary, 2 = out-of-range/exhausted
(define-struct KLeafBatchRes #:layout c
  [emitted : u64]
  [next-i  : u64]
  [status  : u8])

;; ============================================================================
;; Low-Level Helpers & Packed Value Arena Primitives
;; ============================================================================

(define-fn (kmax-u64 [a : u64] [b : u64]) -> u64
  #:inline always
  (if (> a b) a b))

(define-fn (kmin-u64 [a : u64] [b : u64]) -> u64
  #:inline always
  #:ensures (and (<= result a) (<= result b) (or (= result a) (= result b)))
  (if (< a b) a b))

;; Leaf entry counts (`KBTREE_LEAF_ORDER`).
(define-fn (clamp64 [n : u64]) -> u64
  #:inline always
  #:ensures (<= result 64)
  (if (> n 64) 64 n))

;; `v` clamped into `[1 .. hi]`.
(define-fn (kclamp-1-to [v : u64] [hi : u64]) -> u64
  #:requires (>= hi 1)
  #:ensures (and (>= result 1) (<= result hi))
  (if (< v 1) 1 (if (> v hi) hi v)))

;; Branchless 0/1 comparison steps (compile to `icmp` + `zext i1 to i64` / ARM64 `cinc`).
(define-fn (u64-lt-step [a : u64] [b : u64]) -> u64
  #:inline always
  #:ensures (<= result 1)
  (if (< a b) 1 0))

(define-fn (u64-le-step [a : u64] [b : u64]) -> u64
  #:inline always
  #:ensures (<= result 1)
  (if (<= a b) 1 0))

;; 4-lane `(Simd u32 4)` range sum over `xs[start..end)` with unrolled 0..3 remainder.
(define-fn (ku32-slice-sum-range [xs : (Ref (Slice u32 m))] [m : u64]
                                 [start : u64] [end : u64]) -> u64
  #:inline always
  #:requires (and (<= start end) (<= end m))
  (let ([cnt (- end start)])
    (let-view ([sub (sub-slice xs start cnt)])
      (let ([vzero (simd-splat (Simd u32 4) 0)])
        (loop ([i : u64 0] [vacc : (Simd u32 4) vzero]) #:invariant (<= i cnt)
          (if (and (>= cnt 4) (<= i (- cnt 4)))
              (recur (+! i 4) (simd-add vacc (simd-load (Simd u32 4) sub i)))
              (let ([base (zext u64 (simd-reduce-add vacc))]
                    [rem  (- cnt i)])
                (cond
                  [(= rem 0) base]
                  [(= rem 1) (+ base (zext u64 (slice-ref sub i)))]
                  [(= rem 2) (+ (+ base (zext u64 (slice-ref sub i)))
                                (zext u64 (slice-ref sub (+! i 1))))]
                  [else      (+ (+ (+ base (zext u64 (slice-ref sub i)))
                                   (zext u64 (slice-ref sub (+! i 1))))
                                (zext u64 (slice-ref sub (+! i 2))))]))))))))

;; Copy `cnt` u32 offsets from `src` to `dst`, adding wrapping `delta`.
;; Uses `slice-copy!` (`llvm.memcpy`) when `delta == 0`, else 4-wide `(Simd u32 4)` `simd-add`.
(define-fn (kcopy-shifted-u32! [dst : (Mut (Slice u32 cnt))] [src : (Ref (Slice u32 cnt))]
                               [cnt : u64] [delta : u32]) -> Unit
  #:inline always
  (if (= delta 0)
      (slice-copy! dst 0 src 0 cnt)
      (let ([vdelta (simd-splat (Simd u32 4) delta)])
        (loop ([i : u64 0]) #:invariant (<= i cnt)
          (if (and (>= cnt 4) (<= i (- cnt 4)))
              (begin
                (simd-store! dst i (simd-add (simd-load (Simd u32 4) src i) vdelta))
                (recur (+! i 4)))
              (let ([rem (- cnt i)])
                (cond
                  [(= rem 0) (void)]
                  [(= rem 1)
                   (slice-set! dst i (+ (slice-ref src i) delta))]
                  [(= rem 2)
                   (slice-set! dst i (+ (slice-ref src i) delta))
                   (slice-set! dst (+! i 1) (+ (slice-ref src (+! i 1)) delta))]
                  [else
                   (slice-set! dst i (+ (slice-ref src i) delta))
                   (slice-set! dst (+! i 1) (+ (slice-ref src (+! i 1)) delta))
                   (slice-set! dst (+! i 2) (+ (slice-ref src (+! i 2)) delta))])))))))

;; Single-pass 4-lane `(Simd u64 4)` count-search over `xs[0..cnt)` (`cnt <= m <= 64`):
;; computes BOTH `lo = count(xs[i] < twin)` and `hi = count(xs[i] <= twin)` in one vector pass
;; with unrolled 0..3 remainder, returning packed `lo | (hi << 8)`.
(define-fn (u64-slice-count-lt-le [xs : (Ref (Slice u64 m))] [m : u64]
                                  [cnt : u64] [twin : u64]) -> u64
  #:inline always
  #:requires (and (<= cnt m) (<= cnt 64))
  (let ([vtwin (simd-splat (Simd u64 4) twin)]
        [vone  (simd-splat (Simd u64 4) 1)]
        [vzero (simd-splat (Simd u64 4) 0)])
    (loop ([i : u64 0] [vlo : (Simd u64 4) vzero] [vhi : (Simd u64 4) vzero])
      #:invariant (<= i cnt)
      (if (and (>= cnt 4) (<= i (- cnt 4)))
          (let* ([v   (simd-load (Simd u64 4) xs i)]
                 [slo (simd-select (simd-lt v vtwin) vone vzero)]
                 [shi (simd-select (simd-le v vtwin) vone vzero)])
            (recur (+! i 4) (simd-add vlo slo) (simd-add vhi shi)))
          (let ([blo (kmin-u64 (simd-reduce-add vlo) i)]
                [bhi (kmin-u64 (simd-reduce-add vhi) i)]
                [rem (- cnt i)])
            (cond
              [(= rem 0) (bitor blo (shl bhi 8))]
              [(= rem 1)
               (let* ([x0 (slice-ref xs i)]
                      [d0 (u64-lt-step x0 twin)]
                      [e0 (u64-le-step x0 twin)]
                      [lo (+! blo d0)]
                      [hi (+! bhi e0)])
                 (bitor lo (shl hi 8)))]
              [(= rem 2)
               (let* ([x0 (slice-ref xs i)]
                      [x1 (slice-ref xs (+! i 1))]
                      [d0 (u64-lt-step x0 twin)]
                      [d1 (u64-lt-step x1 twin)]
                      [e0 (u64-le-step x0 twin)]
                      [e1 (u64-le-step x1 twin)]
                      [lo (+! (+! blo d0) d1)]
                      [hi (+! (+! bhi e0) e1)])
                 (bitor lo (shl hi 8)))]
              [else
               (let* ([x0 (slice-ref xs i)]
                      [x1 (slice-ref xs (+! i 1))]
                      [x2 (slice-ref xs (+! i 2))]
                      [d0 (u64-lt-step x0 twin)]
                      [d1 (u64-lt-step x1 twin)]
                      [d2 (u64-lt-step x2 twin)]
                      [e0 (u64-le-step x0 twin)]
                      [e1 (u64-le-step x1 twin)]
                      [e2 (u64-le-step x2 twin)]
                      [lo (+! (+! (+! blo d0) d1) d2)]
                      [hi (+! (+! (+! bhi e0) e1) e2)])
                 (bitor lo (shl hi 8)))]))))))

;; Exact comparison when `a` and `b` already agree on `[0 .. plen)` AND tied on
;; `bytes-window-u64(..., plen)`:
;;   - When both have length >= `plen + 8`, bytes `[0 .. plen + 8)` are guaranteed
;;     identical with no zero-padding, so skip straight to `plen + 8`.
;;   - When either is shorter than `plen + 8`, zero-padding may have masked a length
;;     difference (e.g., "a" vs "a\0"), so compare from `plen`.
(define-fn (bytes-cmp-tied [a : (Ref Bytes)] [b : (Ref Bytes)] [plen : u64]) -> i32
  (let ([skip (+ plen 8)])
    (if (or (< (bytes-len a) skip) (< (bytes-len b) skip))
        (bytes-cmp-from a b plen)
        (bytes-cmp-from a b skip))))

(define-fn (empty-knodes-16) -> (Array KBChild 16)
  (array-make (KBChildNone) (KBChildNone) (KBChildNone) (KBChildNone)
              (KBChildNone) (KBChildNone) (KBChildNone) (KBChildNone)
              (KBChildNone) (KBChildNone) (KBChildNone) (KBChildNone)
              (KBChildNone) (KBChildNone) (KBChildNone) (KBChildNone)))

(define-fn (empty-knodes-24) -> (Array KOptNode 24)
  (array-make (KNoNode) (KNoNode) (KNoNode) (KNoNode)
              (KNoNode) (KNoNode) (KNoNode) (KNoNode)
              (KNoNode) (KNoNode) (KNoNode) (KNoNode)
              (KNoNode) (KNoNode) (KNoNode) (KNoNode)
              (KNoNode) (KNoNode) (KNoNode) (KNoNode)
              (KNoNode) (KNoNode) (KNoNode) (KNoNode)))

(define-fn (kleaf-empty-with-caps [kcap : u64] [vcap : u64]) -> KLeafNode
  (KLeafNode 0 0 0 0 0
             (array-repeat 0 64)
             (array-repeat 0 64)
             (array-repeat 0 64)
             (array-repeat 0 64)
             (array-repeat 0 64)
             (array-repeat 0 64)
             (array-repeat 0 64)
             (array-repeat 0 64)
             (bytes-with-cap kcap)
             (bytes-with-cap vcap)))

(define-fn (kleaf-empty) -> KLeafNode
  (kleaf-empty-with-caps 0 0))

(define-fn (kinternal-empty) -> KInternalNode
  (KInternalNode 0 0 0 0 0 0
                 (array-repeat 0 16)
                 (array-repeat 0 15)
                 (array-repeat 0 15)
                 (array-repeat 0 15)
                 (share (bytes-empty))
                 (empty-knodes-16)))

(define-fn (kopt-node-clone [on : (Ref KOptNode)]) -> KOptNode
  (match on
    [(KNoNode) (KNoNode)]
    [(KSomeNode sh) (KSomeNode (shared-clone sh))]))

(define-fn (kbchild-clone [c : (Ref KBChild)]) -> KBChild
  (match c
    [(KBChildNone) (KBChildNone)]
    [(KBChildNode sh) (KBChildNode (shared-clone sh))]
    [(KBChildDisk pid txid mv) (KBChildDisk pid txid mv)]))

(define-fn (kbchild-from-node [ch : (Shared KBNode)]) -> KBChild
  (let ([disk (with-view ([bn ch -> shared-deref])
                (match bn
                  [(KBOnDisk pid txid _cnt mv) (KBChildDisk pid txid mv)]
                  [_ (KBChildNone)]))])
    (match disk
      [(KBChildDisk pid txid mv) (KBChildDisk pid txid mv)]
      [_ (KBChildNode ch)])))

(define-fn (kleaf-get-key-off [leaf : (Ref KLeafNode)] [i : u64]) -> u64
  #:inline always
  #:requires (< i 64)
  (with-view ([ko leaf -> key-offs])
    (zext u64 (array-ref ko i))))

(define-fn (kleaf-get-key-len [leaf : (Ref KLeafNode)] [i : u64]) -> u64
  #:inline always
  #:requires (< i 64)
  (with-view ([kl leaf -> key-lens])
    (zext u64 (array-ref kl i))))

(define-fn (kleaf-sum-key-lens [leaf : (Ref KLeafNode)] [start : u64] [end : u64]) -> u64
  #:requires (and (<= start end) (<= end 64))
  (with-view ([kls leaf -> key-lens array-slice])
    (ku32-slice-sum-range kls 64 start end)))

(define-fn (kleaf-get-rowid [leaf : (Ref KLeafNode)] [i : u64]) -> i64
  #:inline always
  #:requires (< i 64)
  (with-view ([rs leaf -> rowids])
    (array-ref rs i)))

(define-fn (kleaf-get-ver [leaf : (Ref KLeafNode)] [i : u64]) -> u64
  #:inline always
  #:requires (< i 64)
  (with-view ([vs leaf -> vers])
    (array-ref vs i)))

(define-fn (kleaf-get-val-off [leaf : (Ref KLeafNode)] [i : u64]) -> u64
  #:inline always
  #:requires (< i 64)
  (with-view ([vo leaf -> val-offs])
    (zext u64 (array-ref vo i))))

(define-fn (kleaf-get-val-len [leaf : (Ref KLeafNode)] [i : u64]) -> u64
  #:inline always
  #:requires (< i 64)
  (with-view ([vl leaf -> val-lens])
    (zext u64 (array-ref vl i))))

(define-fn (kleaf-sum-val-lens [leaf : (Ref KLeafNode)] [start : u64] [end : u64]) -> u64
  #:requires (and (<= start end) (<= end 64))
  (with-view ([vls leaf -> val-lens array-slice])
    (ku32-slice-sum-range vls 64 start end)))

(define-fn (kleaf-clone-key [leaf : (Ref KLeafNode)] [i : u64]) -> Bytes
  #:requires (< i 64)
  (let ([off (kleaf-get-key-off leaf i)]
        [len (kleaf-get-key-len leaf i)])
    (with-view ([kp leaf -> key-payload])
      (bytes-sub-copy kp off len))))

(define-fn (kleaf-clone-val [leaf : (Ref KLeafNode)] [i : u64]) -> Bytes
  #:requires (< i 64)
  (let ([off (kleaf-get-val-off leaf i)]
        [len (kleaf-get-val-len leaf i)])
    (with-view ([vp leaf -> val-payload])
      (bytes-sub-copy vp off len))))

;; Zero-copy compare: `bytes-cmp(leaf.key[i], key)`.
(define-fn (kleaf-cmp-key [leaf : (Ref KLeafNode)] [i : u64] [key : (Ref Bytes)]) -> i32
  #:requires (< i 64)
  (let ([koff (kleaf-get-key-off leaf i)]
        [klen (kleaf-get-key-len leaf i)])
    (with-view ([kp leaf -> key-payload])
      (bytes-cmp-sub-vs-bytes kp koff klen key 0))))

;; Zero-copy tied compare after agreeing on `[0..plen)` and 8-byte window at `plen`.
(define-fn (kleaf-cmp-key-tied [leaf : (Ref KLeafNode)] [i : u64]
                               [target : (Ref Bytes)] [plen : u64]) -> i32
  #:requires (< i 64)
  (let* ([koff (kleaf-get-key-off leaf i)]
         [klen (kleaf-get-key-len leaf i)]
         [skip (+ plen 8)]
         [from (if (or (< klen skip) (< (bytes-len target) skip)) plen skip)])
    (with-view ([kp leaf -> key-payload])
      (bytes-cmp-sub-vs-bytes kp koff klen target from))))

;; Zero-copy compare: `bytes-cmp(leaf.key[i], leaf.key[j])`.
(define-fn (kleaf-cmp-keys [leaf : (Ref KLeafNode)] [i : u64] [j : u64]) -> i32
  #:requires (and (< i 64) (< j 64))
  (let ([o1 (kleaf-get-key-off leaf i)]
        [l1 (kleaf-get-key-len leaf i)]
        [o2 (kleaf-get-key-off leaf j)]
        [l2 (kleaf-get-key-len leaf j)])
    (with-view ([kp leaf -> key-payload])
      (bytes-cmp-sub-sub kp o1 l1 o2 l2))))

(define-fn (kleaf-lcp-keys [leaf : (Ref KLeafNode)] [i : u64] [j : u64]) -> u64
  #:requires (and (< i 64) (< j 64))
  (let ([o1 (kleaf-get-key-off leaf i)]
        [l1 (kleaf-get-key-len leaf i)]
        [o2 (kleaf-get-key-off leaf j)]
        [l2 (kleaf-get-key-len leaf j)])
    (with-view ([kp leaf -> key-payload])
      (bytes-sub-lcp kp o1 l1 o2 l2))))

(define-fn (kleaf-key-window [leaf : (Ref KLeafNode)] [i : u64] [off : u64]) -> u64
  #:requires (< i 64)
  (let ([koff (kleaf-get-key-off leaf i)]
        [klen (kleaf-get-key-len leaf i)])
    (with-view ([kp leaf -> key-payload])
      (bytes-sub-window-u64 kp koff klen off))))

(define-fn (kleaf-key-tag [leaf : (Ref KLeafNode)] [i : u64]) -> u8
  #:requires (< i 64)
  (let ([koff (kleaf-get-key-off leaf i)]
        [klen (kleaf-get-key-len leaf i)])
    (with-view ([kp leaf -> key-payload])
      (bytes-sub-tag-u8 kp koff klen))))

;; Append `key` into `dst.key-payload`, `val` into `dst.val-payload`, and populate slot `di`.
(define-fn (kleaf-set-entry! [dst : (Mut KLeafNode)] [di : u64]
                             [key : (Ref Bytes)] [rowid : i64]
                             [val : (Ref Bytes)] [ver : u64]) -> Unit
  #:requires (< di 64)
  (let ([koff (with-view ([kp dst -> key-payload]) (bytes-len kp))]
        [klen (bytes-len key)]
        [voff (with-view ([vp dst -> val-payload]) (bytes-len vp))]
        [vlen (bytes-len val)])
    (when (> klen 0)
      (with-view #:mut ([kp dst -> key-payload])
        (bytes-append! kp key)))
    (when (> vlen 0)
      (with-view #:mut ([vp dst -> val-payload])
        (bytes-append! vp val)))
    (with-view #:mut ([dko dst -> key-offs]) (array-set! dko di (trunc u32 koff)))
    (with-view #:mut ([dkl dst -> key-lens]) (array-set! dkl di (trunc u32 klen)))
    (with-view #:mut ([drs dst -> rowids])   (array-set! drs di rowid))
    (with-view #:mut ([dvo dst -> val-offs]) (array-set! dvo di (trunc u32 voff)))
    (with-view #:mut ([dvl dst -> val-lens]) (array-set! dvl di (trunc u32 vlen)))
    (with-view #:mut ([dvrs dst -> vers])    (array-set! dvrs di ver))))

;; Append key directly from a packed `arena[akoff..akoff+aklen)` (empty value) into slot `di`.
(define-fn (kleaf-set-packed-entry! [dst : (Mut KLeafNode)] [di : u64]
                                    [arena : (Ref Bytes)] [akoff : u64] [aklen : u64]
                                    [rowid : i64] [ver : u64]) -> Unit
  #:requires (< di 64)
  (let ([koff (with-view ([kp dst -> key-payload]) (bytes-len kp))]
        [voff (with-view ([vp dst -> val-payload]) (bytes-len vp))])
    (when (> aklen 0)
      (with-view #:mut ([kp dst -> key-payload])
        (bytes-append-sub! kp arena akoff aklen)))
    (let ([actual-klen (- (with-view ([kp dst -> key-payload]) (bytes-len kp)) koff)])
      (with-view #:mut ([dko dst -> key-offs]) (array-set! dko di (trunc u32 koff)))
      (with-view #:mut ([dkl dst -> key-lens]) (array-set! dkl di (trunc u32 actual-klen)))
      (with-view #:mut ([drs dst -> rowids])   (array-set! drs di rowid))
      (with-view #:mut ([dvo dst -> val-offs]) (array-set! dvo di (trunc u32 voff)))
      (with-view #:mut ([dvl dst -> val-lens]) (array-set! dvl di (trunc u32 0)))
      (with-view #:mut ([dvrs dst -> vers])    (array-set! dvrs di ver)))))

;; Copy single entry `si` from `src` into slot `di` of `dst` with ZERO intermediate allocations.
(define-fn (kleaf-copy-entry! [dst : (Mut KLeafNode)] [di : u64]
                              [src : (Ref KLeafNode)] [si : u64]) -> Unit
  #:inline never #:cold
  #:requires (and (< di 64) (< si 64))
  (let ([skoff (kleaf-get-key-off src si)]
        [sklen (kleaf-get-key-len src si)]
        [r     (kleaf-get-rowid src si)]
        [svoff (kleaf-get-val-off src si)]
        [svlen (kleaf-get-val-len src si)]
        [vr    (kleaf-get-ver src si)]
        [dkoff (with-view ([kp dst -> key-payload]) (bytes-len kp))]
        [dvoff (with-view ([vp dst -> val-payload]) (bytes-len vp))])
    (when (> sklen 0)
      (with-view ([skp src -> key-payload])
        (with-view #:mut ([dkp dst -> key-payload])
          (bytes-append-sub! dkp skp skoff sklen))))
    (when (> svlen 0)
      (with-view ([svp src -> val-payload])
        (with-view #:mut ([dvp dst -> val-payload])
          (bytes-append-sub! dvp svp svoff svlen))))
    (let ([aklen (- (with-view ([kp dst -> key-payload]) (bytes-len kp)) dkoff)]
          [avlen (- (with-view ([vp dst -> val-payload]) (bytes-len vp)) dvoff)])
      (with-view #:mut ([dko dst -> key-offs]) (array-set! dko di (trunc u32 dkoff)))
      (with-view #:mut ([dkl dst -> key-lens]) (array-set! dkl di (trunc u32 aklen)))
      (with-view #:mut ([drs dst -> rowids])   (array-set! drs di r))
      (with-view #:mut ([dvo dst -> val-offs]) (array-set! dvo di (trunc u32 dvoff)))
      (with-view #:mut ([dvl dst -> val-lens]) (array-set! dvl di (trunc u32 avlen)))
      (with-view #:mut ([dvrs dst -> vers])    (array-set! dvrs di vr)))))

(define-fn (kleaf-keys-contiguous? [src : (Ref KLeafNode)] [start : u64] [end : u64]) -> bool
  #:requires (and (<= start end) (<= end 64))
  (if (= start end)
      #t
      (with-view ([offs src -> key-offs array-slice]
                  [lens src -> key-lens array-slice]
                  [kp   src -> key-payload])
        (let ([base  (zext u64 (slice-ref offs start))]
              [kplen (bytes-len kp)])
          (loop ([i : u64 start] [expect : u64 base]) #:invariant (and (>= i start) (<= i end))
            (if (< i end)
                (let ([off (zext u64 (slice-ref offs i))]
                      [len (zext u64 (slice-ref lens i))])
                  (if (and (= off expect) (<= (+ off len) kplen))
                      (recur (+! i 1) (+ off len))
                      #f))
                #t))))))

(define-fn (kleaf-vals-contiguous? [src : (Ref KLeafNode)] [start : u64] [end : u64]) -> bool
  #:requires (and (<= start end) (<= end 64))
  (if (= start end)
      #t
      (with-view ([offs src -> val-offs array-slice]
                  [lens src -> val-lens array-slice]
                  [vp   src -> val-payload])
        (let ([base  (zext u64 (slice-ref offs start))]
              [vplen (bytes-len vp)])
          (loop ([i : u64 start] [expect : u64 base]) #:invariant (and (>= i start) (<= i end))
            (if (< i end)
                (let ([off (zext u64 (slice-ref offs i))]
                      [len (zext u64 (slice-ref lens i))])
                  (if (and (= off expect) (<= (+ off len) vplen))
                      (recur (+! i 1) (+ off len))
                      #f))
                #t))))))

;; Bulk-copy `cnt` entries from `src[src-start..src-start+cnt)` to `dst[dst-start..dst-start+cnt)`.
;; Uses ONE `bytes-append-sub!` per payload, `slice-copy!` (`llvm.memcpy`) for lens/rowids/vers,
;; and SIMD `kcopy-shifted-u32!` for key-offs and val-offs!
(define-fn (kleaf-copy-range! [dst : (Mut KLeafNode)] [dst-start : u64]
                              [src : (Ref KLeafNode)] [src-start : u64]
                              [cnt : u64]) -> Unit
  #:requires (and (<= dst-start 64)
                  (<= src-start 64)
                  (<= cnt (- 64 dst-start))
                  (<= cnt (- 64 src-start)))
  (when (> cnt 0)
    (let ([src-end (+! src-start cnt)])
      (if (likely (and (kleaf-keys-contiguous? src src-start src-end)
                       (kleaf-vals-contiguous? src src-start src-end)))
          (let* ([last-idx  (- src-end 1)]
                 [k-base    (kleaf-get-key-off src src-start)]
                 [k-end     (+ (kleaf-get-key-off src last-idx) (kleaf-get-key-len src last-idx))]
                 [k-total   (if (>= k-end k-base) (- k-end k-base) 0)]
                 [v-base    (kleaf-get-val-off src src-start)]
                 [v-end     (+ (kleaf-get-val-off src last-idx) (kleaf-get-val-len src last-idx))]
                 [v-total   (if (>= v-end v-base) (- v-end v-base) 0)]
                 [dst-kbase (with-view ([dkp dst -> key-payload]) (bytes-len dkp))]
                 [dst-vbase (with-view ([dvp dst -> val-payload]) (bytes-len dvp))]
                 [kdelta    (- (trunc u32 dst-kbase) (trunc u32 k-base))]
                 [vdelta    (- (trunc u32 dst-vbase) (trunc u32 v-base))])
            (when (> k-total 0)
              (with-view ([skp src -> key-payload])
                (with-view #:mut ([dkp dst -> key-payload])
                  (bytes-append-sub! dkp skp k-base k-total))))
            (when (> v-total 0)
              (with-view ([svp src -> val-payload])
                (with-view #:mut ([dvp dst -> val-payload])
                  (bytes-append-sub! dvp svp v-base v-total))))
            (with-view ([skl src -> key-lens array-slice])
              (with-view #:mut ([dkl dst -> key-lens array-slice])
                (slice-copy! dkl dst-start skl src-start cnt)))
            (with-view ([srs src -> rowids array-slice])
              (with-view #:mut ([drs dst -> rowids array-slice])
                (slice-copy! drs dst-start srs src-start cnt)))
            (with-view ([svl src -> val-lens array-slice])
              (with-view #:mut ([dvl dst -> val-lens array-slice])
                (slice-copy! dvl dst-start svl src-start cnt)))
            (with-view ([svs src -> vers array-slice])
              (with-view #:mut ([dvs dst -> vers array-slice])
                (slice-copy! dvs dst-start svs src-start cnt)))
            (with-view ([sko src -> key-offs array-slice])
              (with-view #:mut ([dko dst -> key-offs array-slice])
                (let-view ([ss (sub-slice sko src-start cnt)])
                  (let-view #:mut ([ds (sub-slice dko dst-start cnt)])
                    (kcopy-shifted-u32! ds ss cnt kdelta)))))
            (with-view ([svo src -> val-offs array-slice])
              (with-view #:mut ([dvo dst -> val-offs array-slice])
                (let-view ([ss (sub-slice svo src-start cnt)])
                  (let-view #:mut ([ds (sub-slice dvo dst-start cnt)])
                    (kcopy-shifted-u32! ds ss cnt vdelta))))))
          (loop ([i : u64 0]) #:invariant (<= i cnt)
            (when (< i cnt)
              (kleaf-copy-entry! dst (+! dst-start i) src (+! src-start i))
              (recur (+! i 1))))))))

;; Recompute `prefix-len`, `inline-keys[0..count-1]`, and `key-tags[0..count-1]`
;; after populating all entries of a newly-built CoW `KLeafNode`.
(define-fn (kleaf-finalize-index! [lf : (Mut KLeafNode)]) -> Unit
  (let ([n (field lf count)])
    (if (= n 0)
        (set-field! lf prefix-len 0)
        (let ([plen (if (>= n 2)
                        (kmin-u64 65535 (kleaf-lcp-keys lf 0 (- n 1)))
                        0)])
          (set-field! lf prefix-len (trunc u16 plen))
          (loop ([i : u64 0]) #:invariant (<= i n)
            (when (< i n)
              (let ([w (kleaf-key-window lf i plen)]
                    [t (kleaf-key-tag lf i)])
                (with-view #:mut ([iks lf -> inline-keys]) (array-set! iks i w))
                (with-view #:mut ([kts lf -> key-tags])    (array-set! kts i t)))
              (recur (+ i 1))))))))

(define-fn (kinternal-get-sep-off [node : (Ref KInternalNode)] [i : u64]) -> u64
  #:inline always
  #:requires (< i 15)
  (with-view ([so node -> sep-offs])
    (zext u64 (array-ref so i))))

(define-fn (kinternal-get-sep-len [node : (Ref KInternalNode)] [i : u64]) -> u64
  #:inline always
  #:requires (< i 15)
  (with-view ([sl node -> sep-lens])
    (zext u64 (array-ref sl i))))

(define-fn (kinternal-sum-sep-lens [node : (Ref KInternalNode)] [start : u64] [end : u64]) -> u64
  #:requires (and (<= start end) (<= end 15))
  (with-view ([sls node -> sep-lens array-slice])
    (ku32-slice-sum-range sls 15 start end)))

(define-fn (kinternal-clone-sep [node : (Ref KInternalNode)] [i : u64]) -> Bytes
  #:requires (< i 15)
  (let ([off (kinternal-get-sep-off node i)]
        [len (kinternal-get-sep-len node i)])
    (with-view ([sp node -> sep-payload shared-deref])
      (bytes-sub-copy sp off len))))

;; Zero-copy compare: `bytes-cmp(node.sep[i], key)`.
(define-fn (kinternal-cmp-sep [node : (Ref KInternalNode)] [i : u64] [key : (Ref Bytes)]) -> i32
  #:requires (< i 15)
  (let ([off (kinternal-get-sep-off node i)]
        [len (kinternal-get-sep-len node i)])
    (with-view ([sp node -> sep-payload shared-deref])
      (bytes-cmp-sub-vs-bytes sp off len key 0))))

;; Zero-copy tied compare after agreeing on `[0..plen)` and 8-byte window at `plen`.
(define-fn (kinternal-cmp-sep-tied [node : (Ref KInternalNode)] [i : u64]
                                   [target : (Ref Bytes)] [plen : u64]) -> i32
  #:requires (< i 15)
  (let* ([off  (kinternal-get-sep-off node i)]
         [len  (kinternal-get-sep-len node i)]
         [skip (+ plen 8)]
         [from (if (or (< len skip) (< (bytes-len target) skip)) plen skip)])
    (with-view ([sp node -> sep-payload shared-deref])
      (bytes-cmp-sub-vs-bytes sp off len target from))))

;; Zero-copy compare: `bytes-cmp(node.sep[i], node.sep[j])`.
(define-fn (kinternal-cmp-seps [node : (Ref KInternalNode)] [i : u64] [j : u64]) -> i32
  #:requires (and (< i 15) (< j 15))
  (let ([o1 (kinternal-get-sep-off node i)]
        [l1 (kinternal-get-sep-len node i)]
        [o2 (kinternal-get-sep-off node j)]
        [l2 (kinternal-get-sep-len node j)])
    (with-view ([sp node -> sep-payload shared-deref])
      (bytes-cmp-sub-sub sp o1 l1 o2 l2))))

(define-fn (kinternal-lcp-seps [node : (Ref KInternalNode)] [i : u64] [j : u64]) -> u64
  #:requires (and (< i 15) (< j 15))
  (let ([o1 (kinternal-get-sep-off node i)]
        [l1 (kinternal-get-sep-len node i)]
        [o2 (kinternal-get-sep-off node j)]
        [l2 (kinternal-get-sep-len node j)])
    (with-view ([sp node -> sep-payload shared-deref])
      (bytes-sub-lcp sp o1 l1 o2 l2))))

(define-fn (kinternal-sep-window [node : (Ref KInternalNode)] [i : u64] [off : u64]) -> u64
  #:requires (< i 15)
  (let ([soff (kinternal-get-sep-off node i)]
        [slen (kinternal-get-sep-len node i)])
    (with-view ([sp node -> sep-payload shared-deref])
      (bytes-sub-window-u64 sp soff slen off))))

;; Append separator `sep` into `sbuf` and record `(off, len)` at slot `di` of `dst`.
(define-fn (kinternal-set-sep-into! [dst : (Mut KInternalNode)] [sbuf : (Mut Bytes)]
                                    [di : u64] [sep : (Ref Bytes)]) -> Unit
  #:requires (< di 15)
  (let ([off (bytes-len sbuf)]
        [len (bytes-len sep)])
    (when (> len 0)
      (bytes-append! sbuf sep))
    (with-view #:mut ([dso dst -> sep-offs]) (array-set! dso di (trunc u32 off)))
    (with-view #:mut ([dsl dst -> sep-lens]) (array-set! dsl di (trunc u32 len)))))

;; Copy separator `si` from `src` directly into `sbuf` (ZERO intermediate `bytes-clone`!).
(define-fn (kinternal-copy-sep-into! [dst : (Mut KInternalNode)] [sbuf : (Mut Bytes)]
                                     [di : u64] [src : (Ref KInternalNode)] [si : u64]) -> Unit
  #:requires (and (< di 15) (< si 15))
  (let ([soff (kinternal-get-sep-off src si)]
        [slen (kinternal-get-sep-len src si)]
        [doff (bytes-len sbuf)])
    (when (> slen 0)
      (with-view ([ssp src -> sep-payload shared-deref])
        (bytes-append-sub! sbuf ssp soff slen)))
    (let ([alen (- (bytes-len sbuf) doff)])
      (with-view #:mut ([dso dst -> sep-offs]) (array-set! dso di (trunc u32 doff)))
      (with-view #:mut ([dsl dst -> sep-lens]) (array-set! dsl di (trunc u32 alen))))))

;; Append logical separator S[j] (j in 0..15) when inserting `sep-k` at `cidx` into full 16-child node.
(define-fn (logical-sep-copy-into-16! [dst : (Mut KInternalNode)] [sbuf : (Mut Bytes)] [di : u64]
                                      [node : (Ref KInternalNode)] [cidx : u64]
                                      [sep-k : (Ref Bytes)] [j : u64]) -> Unit
  #:requires (and (< di 15) (< cidx 16) (< j 16))
  (cond
    [(< j cidx) (kinternal-copy-sep-into! dst sbuf di node j)]
    [(= j cidx) (kinternal-set-sep-into! dst sbuf di sep-k)]
    [else       (kinternal-copy-sep-into! dst sbuf di node (- j 1))]))

;; ============================================================================
;; O(1) Paged CoW Metadata Helpers, Lazy Fault-In & Page Retirement Primitives
;; ============================================================================

(define-fn (kbtree-make-ondisk [pid : u64] [txid : u64] [count : u64] [max-ver : u64]) -> (Shared KBNode)
  (share (KBOnDisk pid txid count max-ver)))

(define-fn (kbtree-disk-pid [node : (Ref (Shared KBNode))]) -> u64
  (with-view ([bn node -> shared-deref])
    (match bn
      [(KBLeaf lf)          (field lf disk-pid)]
      [(KBInternal in)      (field in disk-pid)]
      [(KBOnDisk pid _ _ _) pid])))

(define-fn (kbtree-disk-txid [node : (Ref (Shared KBNode))]) -> u64
  (with-view ([bn node -> shared-deref])
    (match bn
      [(KBLeaf lf)           (field lf disk-txid)]
      [(KBInternal in)       (field in disk-txid)]
      [(KBOnDisk _ txid _ _) txid])))

(define-fn (kbnode-count [node : (Ref (Shared KBNode))]) -> u64
  (with-view ([bn node -> shared-deref])
    (match bn
      [(KBLeaf lf)          (field lf count)]
      [(KBInternal in)      (field in subtree-count)]
      [(KBOnDisk _ _ cnt _) cnt])))

(define-fn (kbnode-max-ver [node : (Ref (Shared KBNode))]) -> u64
  (with-view ([bn node -> shared-deref])
    (match bn
      [(KBLeaf lf)         (field lf max-ver)]
      [(KBInternal in)     (field in max-ver)]
      [(KBOnDisk _ _ _ mv) mv])))

(define-fn (kbnode-resolve [node : (Ref (Shared KBNode))]) -> (Shared KBNode)
  #:effects (LoadKBNode)
  (with-view ([bn node -> shared-deref])
    (match bn
      [(KBOnDisk pid txid _cnt _mv) (perform LoadKBNode pid txid)]
      [(KBLeaf _)                   (shared-clone node)]
      [(KBInternal _)               (shared-clone node)])))

(define-fn (kbnode-retire-if-disk! [node : (Ref (Shared KBNode))]) -> Unit
  #:effects (RetireKBPage)
  (let ([pid (kbtree-disk-pid node)])
    (when (> pid 0)
      (perform RetireKBPage pid))))

(define-fn (kinternal-set-child! [dst : (Mut KInternalNode)] [di : u64]
                                 [ch : (Shared KBNode)]) -> Unit
  #:requires (< di 16)
  (let ([cnt (kbnode-count ch)])
    (with-view #:mut ([dcc dst -> child-counts])
      (array-set! dcc di cnt))
    (with-view #:mut ([dcs dst -> children])
      (array-set! dcs di (kbchild-from-node ch)))))

(define-fn (kinternal-copy-child! [dst : (Mut KInternalNode)] [di : u64]
                                  [src : (Ref KInternalNode)] [si : u64]) -> Unit
  #:requires (and (< di 16) (< si 16))
  (let ([cnt (with-view ([scc src -> child-counts]) (array-ref scc si))]
        [ch  (with-view ([item src -> children array-slice (slice-at si)])
               (kbchild-clone item))])
    (with-view #:mut ([dcc dst -> child-counts])
      (array-set! dcc di cnt))
    (with-view #:mut ([dcs dst -> children])
      (array-set! dcs di ch))))

;; Replace an existing child at slot `di` in a cloned `KInternalNode`,
;; updating `child-counts[di]` and `subtree-count` in O(1) with ZERO sibling derefs.
(define-fn (kinternal-replace-child! [dst : (Mut KInternalNode)] [di : u64]
                                     [ch : (Shared KBNode)]) -> Unit
  #:requires (< di 16)
  (let ([old-cnt (with-view ([dcc dst -> child-counts]) (array-ref dcc di))]
        [new-cnt (kbnode-count ch)]
        [old-tot (field dst subtree-count)])
    (with-view #:mut ([dcc dst -> child-counts])
      (array-set! dcc di new-cnt))
    (with-view #:mut ([dcs dst -> children])
      (array-set! dcs di (kbchild-from-node ch)))
    (set-field! dst subtree-count
                (if (>= new-cnt old-cnt)
                    (+ old-tot (- new-cnt old-cnt))
                    (let ([diff (- old-cnt new-cnt)])
                      (if (>= old-tot diff) (- old-tot diff) 0))))))

(define-fn (kinternal-sum-child-counts [in : (Ref KInternalNode)] [end : u64]) -> u64
  #:requires (<= end 16)
  (with-view ([ccs in -> child-counts array-slice])
    (let ([vzero (simd-splat (Simd u64 4) 0)])
      (loop ([i : u64 0] [vacc : (Simd u64 4) vzero]) #:invariant (<= i end)
        (if (and (>= end 4) (<= i (- end 4)))
            (recur (+! i 4) (simd-add vacc (simd-load (Simd u64 4) ccs i)))
            (let ([base (simd-reduce-add vacc)]
                  [rem  (- end i)])
              (cond
                [(= rem 0) base]
                [(= rem 1) (+ base (slice-ref ccs i))]
                [(= rem 2) (+ (+ base (slice-ref ccs i)) (slice-ref ccs (+! i 1)))]
                [else      (+ (+ (+ base (slice-ref ccs i)) (slice-ref ccs (+! i 1)))
                              (slice-ref ccs (+! i 2)))])))))))

(define-fn (kinternal-recompute-subtree-count! [nd : (Mut KInternalNode)]) -> Unit
  (let* ([n   (field nd count)]
         [tot (kinternal-sum-child-counts nd n)])
    (set-field! nd subtree-count tot)))

;; Recompute `subtree-count`, `prefix-len`, and `sep-inline[0..count-2]`
;; after populating all children and `sep-payload`.
(define-fn (kinternal-finalize-index! [nd : (Mut KInternalNode)]) -> Unit
  (kinternal-recompute-subtree-count! nd)
  (let ([n (field nd count)])
    (if (<= n 1)
        (set-field! nd prefix-len 0)
        (let* ([nsep (- n 1)]
               [plen (if (>= nsep 2)
                         (kmin-u64 65535 (kinternal-lcp-seps nd 0 (- nsep 1)))
                         0)])
          (set-field! nd prefix-len (trunc u16 plen))
          (loop ([j : u64 0]) #:invariant (<= j nsep)
            (when (< j nsep)
              (let ([w (kinternal-sep-window nd j plen)])
                (with-view #:mut ([sis nd -> sep-inline]) (array-set! sis j w)))
              (recur (+! j 1))))))))

;; Clone children `[start .. end)` from `src` into `dst` (counts & sep arrays already copied).
(define-fn (kinternal-clone-children-range! [dst : (Mut KInternalNode)]
                                            [src : (Ref KInternalNode)]
                                            [start : u64] [end : u64]) -> Unit
  #:inline always
  #:requires (and (<= start end) (<= end 16))
  (with-view ([scs src -> children array-slice])
    (loop ([i : u64 start]) #:invariant (and (>= i start) (<= i end))
      (when (< i end)
        (let ([ch (with-view ([item scs -> (slice-at i)])
                    (kbchild-clone item))])
          (with-view #:mut ([dcs dst -> children])
            (array-set! dcs i ch)))
        (recur (+! i 1))))))

;; ZERO-MALLOC, ZERO-ZERO-INIT internal node clone: copies all POD arrays directly into
;; the struct and shares immutable `(Shared Bytes)` `sep-payload`!
(define-fn (kinternal-clone [src : (Ref KInternalNode)]) -> KInternalNode
  (let* ([n   (field src count)]
         [sp  (let-view ([p (field src sep-payload)]) (shared-clone p))]
         [dst (KInternalNode n
                             (field src subtree-count)
                             (field src max-ver)
                             0
                             0
                             (field src prefix-len)
                             (field src child-counts)
                             (field src sep-inline)
                             (field src sep-offs)
                             (field src sep-lens)
                             sp
                             (empty-knodes-16))])
    (kinternal-clone-children-range! dst src 0 n)
    dst))

;; Path-copy replacing child `cidx` without cloning+dropping the old `cidx` handle
;; (saves 2 atomic refcount RMWs per tree level) and updating `subtree-count` in O(1).
(define-fn (kinternal-clone-replace-child [in : (Ref KInternalNode)] [cidx : u64]
                                          [new-ch : (Shared KBNode)] [mv : u64]) -> (Shared KBNode)
  #:requires (< cidx 16)
  (let* ([n       (field in count)]
         [old-cnt (with-view ([scc in -> child-counts]) (array-ref scc cidx))]
         [new-cnt (kbnode-count new-ch)]
         [old-tot (field in subtree-count)]
         [new-tot (if (>= new-cnt old-cnt)
                      (+ old-tot (- new-cnt old-cnt))
                      (let ([diff (- old-cnt new-cnt)])
                        (if (>= old-tot diff) (- old-tot diff) 0)))]
         [sp      (let-view ([p (field in sep-payload)]) (shared-clone p))]
         [ni      (KInternalNode n
                                 new-tot
                                 mv
                                 0
                                 0
                                 (field in prefix-len)
                                 (field in child-counts)
                                 (field in sep-inline)
                                 (field in sep-offs)
                                 (field in sep-lens)
                                 sp
                                 (empty-knodes-16))])
    (if (< cidx n)
        (begin
          (kinternal-clone-children-range! ni in 0 cidx)
          (kinternal-clone-children-range! ni in (+! cidx 1) n))
        (kinternal-clone-children-range! ni in 0 n))
    (with-view #:mut ([dcc ni -> child-counts])
      (array-set! dcc cidx new-cnt))
    (with-view #:mut ([dcs ni -> children])
      (array-set! dcs cidx (kbchild-from-node new-ch)))
    (share (KBInternal ni))))

(define-fn (kbnode-entry-count [node : (Ref (Shared KBNode))]) -> u64
  (with-view ([bn node -> shared-deref])
    (match bn
      [(KBLeaf lf)        (field lf count)]
      [(KBInternal in)    (field in count)]
      [(KBOnDisk _ _ _ _) 0])))

;; ============================================================================
;; CoW Page Codec Converters, Dirty-Only Bottom-Up Flush & Full Tree Retirement
;; ============================================================================

(define-fn (kbnode-from-cow-leaf [d : CowKBLeafData] [pid : u64] [txid : u64]) -> (Shared KBNode)
  (let* ([cnt (field d count)]
         [kp  (replace-field! d key-payload (bytes-empty))]
         [vp  (replace-field! d val-payload (bytes-empty))]
         [lf  (KLeafNode cnt
                         (field d max-ver)
                         pid
                         txid
                         (field d prefix-len)
                         (array-repeat 0 64)
                         (array-repeat 0 64)
                         (field d key-offs)
                         (field d key-lens)
                         (field d rowids)
                         (field d val-offs)
                         (field d val-lens)
                         (field d vers)
                         kp
                         vp)])
    ;; Populate `inline-keys` + `key-tags` (+ consistent `prefix-len`) for full-speed lookup.
    (kleaf-finalize-index! lf)
    (share (KBLeaf lf))))

(define-fn (kbnode-from-cow-internal [d : CowKBInternalData] [pid : u64] [txid : u64]) -> (Shared KBNode)
  (let* ([cnt  (field d count)]
         [sp   (replace-field! d sep-payload (bytes-empty))]
         [nd   (KInternalNode cnt
                              (field d subtree-count)
                              (field d max-ver)
                              pid
                              txid
                              (field d prefix-len)
                              (field d child-counts)
                              (array-repeat 0 15)
                              (field d sep-offs)
                              (field d sep-lens)
                              (share sp)
                              (empty-knodes-16))])
    ;; Set EVERY child lazily to inline `KBChildDisk` (ZERO heap stubs, ZERO recursive faulting!).
    (with-view ([spid d -> child-pids]
                [stx  d -> child-txids]
                [smv  d -> child-max-vers])
      (loop ([i : u64 0]) #:invariant (<= i cnt)
        (when (< i cnt)
          (let ([cpid (array-ref spid i)]
                [ctx  (array-ref stx  i)]
                [cmv  (array-ref smv  i)])
            (with-view #:mut ([dcs nd -> children])
              (array-set! dcs i (KBChildDisk cpid ctx cmv))))
          (recur (+! i 1)))))
    ;; Populate `sep-inline` (+ consistent `prefix-len` & `subtree-count`) with ZERO child derefs!
    (kinternal-finalize-index! nd)
    (share (KBInternal nd))))

(define-fn (kleaf-to-cow-data [lf : (Ref KLeafNode)]) -> CowKBLeafData
  (let* ([cnt (field lf count)]
         [kp  (with-view ([p lf -> key-payload]) (bytes-clone p))]
         [vp  (with-view ([p lf -> val-payload]) (bytes-clone p))])
    (CowKBLeafData cnt
                   (field lf max-ver)
                   (field lf prefix-len)
                   (field lf key-offs)
                   (field lf key-lens)
                   (field lf rowids)
                   (field lf val-offs)
                   (field lf val-lens)
                   (field lf vers)
                   kp
                   vp)))

(define-fn (kbtree-flush-dirty [node : (Ref (Shared KBNode))] [commit-txid : u64]) -> (Shared KBNode)
  #:effects (StoreKBPage)
  (with-view ([bn node -> shared-deref])
    (match bn
      [(KBOnDisk _pid _txid _cnt _mv)
       (shared-clone node)]
      [(KBLeaf lf)
       (let ([cnt (field lf count)]
             [mv  (field lf max-ver)])
         (if (> (field lf disk-pid) 0)
             (share (KBOnDisk (field lf disk-pid) (field lf disk-txid) cnt mv))
             (let* ([data    (kleaf-to-cow-data lf)]
                    [encoded (cow-kbleaf-encode data)]
                    [new-pid (perform StoreKBPage (COW_PT_KBLEAF) encoded)])
               (share (KBOnDisk new-pid commit-txid cnt mv)))))]
      [(KBInternal in)
       (let ([mv (field in max-ver)])
         (if (> (field in disk-pid) 0)
             (share (KBOnDisk (field in disk-pid) (field in disk-txid) (field in subtree-count) mv))
             (let ([cnt (field in count)])
               (if (= cnt 0)
                   ;; Defensive: degenerate 0-child internal node flushes as empty leaf
                   (let* ([empty-lf (kleaf-empty)])
                     (set-field! empty-lf max-ver mv)
                     (let* ([data    (kleaf-to-cow-data empty-lf)]
                            [encoded (cow-kbleaf-encode data)]
                            [new-pid (perform StoreKBPage (COW_PT_KBLEAF) encoded)])
                       (share (KBOnDisk new-pid commit-txid 0 mv))))
                   (let* ([sp   (with-view ([p in -> sep-payload shared-deref]) (bytes-clone p))]
                          [data (CowKBInternalData cnt
                                                   0
                                                   mv
                                                   (field in prefix-len)
                                                   (field in sep-offs)
                                                   (field in sep-lens)
                                                   sp
                                                   (array-repeat 0 16)
                                                   (array-repeat 0 16)
                                                   (array-repeat 0 16)
                                                   (array-repeat 0 16))])
                     (let ([sub-tot
                            (with-view ([cs  in -> children array-slice]
                                        [ccs in -> child-counts])
                              (loop ([i : u64 0] [acc : u64 0]) #:invariant (<= i cnt)
                                (if (< i cnt)
                                    (let ([cc-out : u64
                                           (with-view ([slot cs -> (slice-at i)])
                                             (match slot
                                               [(KBChildDisk cpid ctx cmv)
                                                (let ([cc (array-ref ccs i)])
                                                  (with-view #:mut ([dcc  data -> child-counts])   (array-set! dcc  i cc))
                                                  (with-view #:mut ([dpid data -> child-pids])     (array-set! dpid i cpid))
                                                  (with-view #:mut ([dtx  data -> child-txids])    (array-set! dtx  i ctx))
                                                  (with-view #:mut ([dmv  data -> child-max-vers]) (array-set! dmv  i cmv))
                                                  cc)]
                                               [(KBChildNone)
                                                (let* ([flushed (kbtree-flush-dirty (kbtree-empty) commit-txid)]
                                                       [cpid    (kbtree-disk-pid flushed)]
                                                       [ctx     (kbtree-disk-txid flushed)]
                                                       [cc      (kbnode-count flushed)]
                                                       [cmv     (kbnode-max-ver flushed)])
                                                  (with-view #:mut ([dcc  data -> child-counts])   (array-set! dcc  i cc))
                                                  (with-view #:mut ([dpid data -> child-pids])     (array-set! dpid i cpid))
                                                  (with-view #:mut ([dtx  data -> child-txids])    (array-set! dtx  i ctx))
                                                  (with-view #:mut ([dmv  data -> child-max-vers]) (array-set! dmv  i cmv))
                                                  cc)]
                                               [(KBChildNode ch)
                                                (let* ([flushed (kbtree-flush-dirty ch commit-txid)]
                                                       [cpid    (kbtree-disk-pid flushed)]
                                                       [ctx     (kbtree-disk-txid flushed)]
                                                       [cc      (kbnode-count flushed)]
                                                       [cmv     (kbnode-max-ver flushed)])
                                                  (with-view #:mut ([dcc  data -> child-counts])   (array-set! dcc  i cc))
                                                  (with-view #:mut ([dpid data -> child-pids])     (array-set! dpid i cpid))
                                                  (with-view #:mut ([dtx  data -> child-txids])    (array-set! dtx  i ctx))
                                                  (with-view #:mut ([dmv  data -> child-max-vers]) (array-set! dmv  i cmv))
                                                  cc)]))])
                                      (recur (+ i 1) (+ acc cc-out)))
                                    acc)))])
                       (set-field! data subtree-count sub-tot)
                       (let* ([encoded (cow-kbinternal-encode data)]
                              [new-pid (perform StoreKBPage (COW_PT_KBINTERNAL) encoded)])
                         (share (KBOnDisk new-pid commit-txid sub-tot mv)))))))))])))

(define-fn (kbtree-retire-all-rec! [node : (Ref (Shared KBNode))] [fallback-pid : u64]) -> Unit
  #:effects (LoadKBNode RetireKBPage)
  (with-view ([bn node -> shared-deref])
    (match bn
      [(KBLeaf lf)
       (let ([p (if (> (field lf disk-pid) 0) (field lf disk-pid) fallback-pid)])
         (when (> p 0)
           (perform RetireKBPage p)))]
      [(KBInternal in)
       (let ([n (field in count)]
             [p (if (> (field in disk-pid) 0) (field in disk-pid) fallback-pid)])
         (with-view ([cs in -> children array-slice])
           (loop ([i : u64 0]) #:invariant (<= i n)
             (when (< i n)
               (with-view ([slot cs -> (slice-at i)])
                 (match slot
                   [(KBChildNone) (void)]
                   [(KBChildNode ch) (kbtree-retire-all-rec! ch 0)]
                   [(KBChildDisk pid txid _mv)
                    (when (> pid 0)
                      (if (not (cow-node-leaf? pid))
                          (let ([loaded (perform LoadKBNode pid txid)])
                            (kbtree-retire-all-rec! loaded pid))
                          (perform RetireKBPage pid)))]))
               (recur (+ i 1)))))
         (when (> p 0)
           (perform RetireKBPage p)))]
      [(KBOnDisk pid txid _cnt _mv)
       (if (and (= fallback-pid 0) (> pid 0) (not (cow-node-leaf? pid)))
           (let ([loaded (perform LoadKBNode pid txid)])
             (kbtree-retire-all-rec! loaded pid))
           (let ([p (if (> pid 0) pid fallback-pid)])
             (when (> p 0)
               (perform RetireKBPage p))))])))

(define-fn (kbtree-retire-all! [node : (Ref (Shared KBNode))]) -> Unit
  #:effects (LoadKBNode RetireKBPage)
  (kbtree-retire-all-rec! node 0))

;; ============================================================================
;; Prefix-Stripped + Inline-Key + Tag-Filtered Branchless Count-Search
;; ============================================================================

;; Find child index in [0, n-1] for `target` inside a KInternalNode with `1 <= n <= 16`.
;; Uses per-node LCP prefix early-out + single-pass `(Simd u64 4)` count-search over `sep-inline` +
;; prefix+8-skipping tie resolution via `kinternal-cmp-sep-tied`.
(define-fn (kinternal-find-child-n [nd : (Ref KInternalNode)] [n : u64] [target : (Ref Bytes)]) -> u64
  #:requires (and (> n 0) (<= n 16))
  #:ensures (< result n)
  (let ([nsep (- n 1)])
    (if (= nsep 0)
        0
        (let* ([plen (zext u64 (field nd prefix-len))]
               [pcmp (if (> plen 0)
                         (let ([s0off (kinternal-get-sep-off nd 0)]
                               [s0len (kinternal-get-sep-len nd 0)])
                           (with-view ([sp nd -> sep-payload shared-deref])
                             (bytes-cmp-prefix-sub target sp s0off s0len plen)))
                         0)])
          (cond
            [(< pcmp 0) 0]
            [(> pcmp 0) nsep]
            [else
             (let* ([twin   (bytes-window-u64 target plen)]
                    [packed (with-view ([sis nd -> sep-inline array-slice])
                              (u64-slice-count-lt-le sis 15 nsep twin))]
                    [lo     (kmin-u64 (bitand packed 255) nsep)]
                    [hi     (kmin-u64 (shr packed 8) nsep)])
               (if (< lo hi)
                   ;; Tie on 8-byte window in [lo .. hi): find first j with sep[j] > target
                   (loop ([j : u64 lo])
                     #:invariant (and (>= j lo) (<= j hi))
                     (if (< j hi)
                         (let ([c (kinternal-cmp-sep-tied nd j target plen)])
                           (if (> c 0)
                               j
                               (recur (+! j 1))))
                         hi))
                   ;; No tie (lo == hi): ZERO sep-payload reads!
                   lo))])))))

(define-fn (kinternal-find-child [nd : (Ref KInternalNode)] [target : (Ref Bytes)]) -> u64
  #:ensures (< result 16)
  (let ([n (field nd count)])
    (if (= n 0)
        0
        (let ([r (kinternal-find-child-n nd n target)])
          r))))

;; Lower-bound position in [0, n] for `target` inside a KLeafNode (`0 <= n <= 64`):
;; returns smallest `i <= n` such that `key[i] >= target` (or `n` if `target > all`).
;; Uses per-node LCP prefix early-out + single-pass `(Simd u64 4)` count-search over `inline-keys` +
;; prefix+8-skipping zero-copy tie resolution via `kleaf-cmp-key-tied`.
(define-fn (kleaf-find-pos-n [lf : (Ref KLeafNode)] [n : u64] [target : (Ref Bytes)]) -> u64
  #:requires (<= n 64)
  #:ensures (<= result n)
  (if (= n 0)
      0
      (let* ([plen (zext u64 (field lf prefix-len))]
             [pcmp (if (> plen 0)
                       (let ([k0off (kleaf-get-key-off lf 0)]
                             [k0len (kleaf-get-key-len lf 0)])
                         (with-view ([kp lf -> key-payload])
                           (bytes-cmp-prefix-sub target kp k0off k0len plen)))
                       0)])
        (cond
          [(< pcmp 0) 0]
          [(> pcmp 0) n]
          [else
           (let* ([twin   (bytes-window-u64 target plen)]
                  [packed (with-view ([iks lf -> inline-keys array-slice])
                            (u64-slice-count-lt-le iks 64 n twin))]
                  [lo     (kmin-u64 (bitand packed 255) n)]
                  [hi     (kmin-u64 (shr packed 8) n)])
             (if (< lo hi)
                 ;; Tie on 8-byte window in [lo .. hi): find first j with key[j] >= target
                 (loop ([j : u64 lo])
                   #:invariant (and (>= j lo) (<= j hi))
                   (if (< j hi)
                       (let ([c (kleaf-cmp-key-tied lf j target plen)])
                         (if (< c 0)
                             (recur (+! j 1))
                             j))
                       hi))
                 ;; No tie (lo == hi): ZERO key-payload reads!
                 lo))]))))

(define-fn (kleaf-find-pos [lf : (Ref KLeafNode)] [target : (Ref Bytes)]) -> u64
  #:ensures (<= result 64)
  (let* ([n (field lf count)]
         [r (kleaf-find-pos-n lf n target)])
    r))

;; Exact point lookup in KLeafNode: returns slot index in [0, n-1] or -1 on miss.
;; Fast paths:
;;   1. O(1) prefix-mismatch early-out (`pcmp != 0`) -> -1.
;;   2. 128-bit SIMD `(Simd u8 16)` tag filter over `key-tags[0..n-1]`, 16 tags per load:
;;      if no tag matches -> -1 (0 `inline-keys` loads, 0 `key-payload` reads!).
;;   3. For each matching tag slot via `ctz`, verify `inline-keys[j] == twin` before
;;      touching `key-payload` via `kleaf-cmp-key-tied`.
(define-fn (kleaf-lookup-exact-n [lf : (Ref KLeafNode)] [n : u64] [target : (Ref Bytes)]) -> i64
  #:requires (<= n 64)
  #:ensures (and (>= result -1) (< result 64))
  (if (= n 0)
      -1
      (let* ([plen (zext u64 (field lf prefix-len))]
             [pcmp (if (> plen 0)
                       (let ([k0off (kleaf-get-key-off lf 0)]
                             [k0len (kleaf-get-key-len lf 0)])
                         (with-view ([kp lf -> key-payload])
                           (bytes-cmp-prefix-sub target kp k0off k0len plen)))
                       0)])
        (if (!= pcmp 0)
            -1
            (let* ([ttag       (bytes-tag-u8 target)]
                   [vtag       (simd-splat (Simd u8 16) ttag)]
                   [valid-mask (if (>= n 64) #xFFFFFFFFFFFFFFFF (- (shl (zext u64 1) n) 1))]
                   [rawm       (with-view ([tags lf -> key-tags array-slice])
                                 (let ([q0 (simd-movemask (simd-eq (simd-load (Simd u8 16) tags 0) vtag))]
                                       [q1 (if (> n 16)
                                               (simd-movemask (simd-eq (simd-load (Simd u8 16) tags 16) vtag))
                                               0)]
                                       [q2 (if (> n 32)
                                               (simd-movemask (simd-eq (simd-load (Simd u8 16) tags 32) vtag))
                                               0)]
                                       [q3 (if (> n 48)
                                               (simd-movemask (simd-eq (simd-load (Simd u8 16) tags 48) vtag))
                                               0)])
                                   (bitor (bitor q0 (shl q1 16))
                                          (bitor (shl q2 32) (shl q3 48)))))]
                   [m0         (bitand rawm valid-mask)])
              (if (= m0 0)
                  -1
                  (let ([twin (bytes-window-u64 target plen)])
                    (with-view ([iks lf -> inline-keys])
                      (loop ([m : u64 m0])
                        (if (!= m 0)
                            (let* ([j  (kmin-u64 (ctz m) 63)]
                                   [ik (array-ref iks j)])
                              (cond
                                [(< ik twin) (recur (bitand m (- m 1)))]
                                [(> ik twin) -1]
                                [else
                                 (let ([c (kleaf-cmp-key-tied lf j target plen)])
                                   (cond
                                     [(= c 0) (zext i64 j)]
                                     [(> c 0) -1]
                                     [else    (recur (bitand m (- m 1)))]))]))
                            -1))))))))))

(define-fn (kleaf-lookup-exact [lf : (Ref KLeafNode)] [target : (Ref Bytes)]) -> i64
  #:ensures (and (>= result -1) (< result 64))
  (let* ([n (field lf count)]
         [r (kleaf-lookup-exact-n lf n target)])
    r))

;; ============================================================================
;; Public Construction, Introspection & Invariant Verification
;; ============================================================================

(define-fn (kbtree-empty) -> (Shared KBNode)
  (share (KBLeaf (kleaf-empty))))

(define-fn (kbtree-empty-with-ver [ver : u64]) -> (Shared KBNode)
  (let ([lf (kleaf-empty)])
    (set-field! lf max-ver ver)
    (share (KBLeaf lf))))

(define-fn (kbtree-is-empty? [root : (Ref (Shared KBNode))]) -> bool
  (= (kbnode-count root) 0))

(define-fn (kbtree-max-ver [root : (Ref (Shared KBNode))]) -> u64
  (kbnode-max-ver root))

(define-fn (kbnode-height-rec-paged [root : (Ref (Shared KBNode))] [allow-load : bool]) -> u64
  #:effects (LoadKBNode)
  (with-view ([bn root -> shared-deref])
    (match bn
      [(KBLeaf _) 1]
      [(KBInternal in)
       (let ([n (field in count)])
         (if (= n 0)
             1
             (with-view ([first-ch in -> children array-slice (slice-at 0)])
               (match first-ch
                 [(KBChildNone) 1]
                 [(KBChildNode ch) (+ 1 (kbnode-height-rec-paged ch #t))]
                 [(KBChildDisk pid txid _mv)
                  (if (> pid 0)
                      (let ([loaded (perform LoadKBNode pid txid)])
                        (+ 1 (kbnode-height-rec-paged loaded #f)))
                      1)]))))]
      [(KBOnDisk pid txid _cnt _mv)
       (if (and allow-load (> pid 0))
           (let ([loaded (perform LoadKBNode pid txid)])
             (kbnode-height-rec-paged loaded #f))
           1)])))

(define-fn (kbtree-height-paged [root : (Ref (Shared KBNode))]) -> u64
  #:effects (LoadKBNode)
  (kbnode-height-rec-paged root #t))

(define-fn (kbtree-height [root : (Ref (Shared KBNode))]) -> u64
  (handle
    (kbtree-height-paged root)
    [(LoadKBNode _p _t) (kbtree-empty)]))

(define-fn (kbtree-count [root : (Ref (Shared KBNode))]) -> u64
  (kbnode-count root))

(define-fn (kbnode-leaf-count-rec-paged [root : (Ref (Shared KBNode))] [allow-load : bool]) -> u64
  #:effects (LoadKBNode)
  (with-view ([bn root -> shared-deref])
    (match bn
      [(KBLeaf _) 1]
      [(KBInternal in)
       (let ([n (field in count)])
         (with-view ([cs in -> children array-slice])
           (loop ([i : u64 0] [acc : u64 0]) #:invariant (<= i n)
             (if (< i n)
                 (let ([sub : u64 (with-view ([slot cs -> (slice-at i)])
                                    (match slot
                                      [(KBChildNone) 0]
                                      [(KBChildNode ch) (kbnode-leaf-count-rec-paged ch #t)]
                                      [(KBChildDisk pid txid _mv)
                                       (if (> pid 0)
                                           (let ([loaded (perform LoadKBNode pid txid)])
                                             (kbnode-leaf-count-rec-paged loaded #f))
                                           0)]))])
                   (recur (+ i 1) (+ acc sub)))
                 acc))))]
      [(KBOnDisk pid txid _cnt _mv)
       (if (and allow-load (> pid 0))
           (let ([loaded (perform LoadKBNode pid txid)])
             (kbnode-leaf-count-rec-paged loaded #f))
           0)])))

(define-fn (kbtree-leaf-count-paged [root : (Ref (Shared KBNode))]) -> u64
  #:effects (LoadKBNode)
  (kbnode-leaf-count-rec-paged root #t))

(define-fn (kbtree-leaf-count [root : (Ref (Shared KBNode))]) -> u64
  (handle
    (kbtree-leaf-count-paged root)
    [(LoadKBNode _p _t) (kbtree-empty)]))

(define-fn (kbnode-root-prefix-len-rec-paged [root : (Ref (Shared KBNode))] [allow-load : bool]) -> u64
  #:effects (LoadKBNode)
  (with-view ([bn root -> shared-deref])
    (match bn
      [(KBLeaf lf)     (zext u64 (field lf prefix-len))]
      [(KBInternal in) (zext u64 (field in prefix-len))]
      [(KBOnDisk pid txid _cnt _mv)
       (if (and allow-load (> pid 0))
           (let ([loaded (perform LoadKBNode pid txid)])
             (kbnode-root-prefix-len-rec-paged loaded #f))
           0)])))

(define-fn (kbtree-root-prefix-len-paged [root : (Ref (Shared KBNode))]) -> u64
  #:effects (LoadKBNode)
  (kbnode-root-prefix-len-rec-paged root #t))

(define-fn (kbtree-root-prefix-len [root : (Ref (Shared KBNode))]) -> u64
  (handle
    (kbtree-root-prefix-len-paged root)
    [(LoadKBNode _p _t) (kbtree-empty)]))

(define-fn (kbnode-max-leaf-prefix-len-rec-paged [root : (Ref (Shared KBNode))] [allow-load : bool]) -> u64
  #:effects (LoadKBNode)
  (with-view ([bn root -> shared-deref])
    (match bn
      [(KBLeaf lf) (zext u64 (field lf prefix-len))]
      [(KBInternal in)
       (let ([n (field in count)])
         (with-view ([cs in -> children array-slice])
           (loop ([i : u64 0] [best : u64 0]) #:invariant (<= i n)
             (if (< i n)
                 (let ([sub : u64 (with-view ([slot cs -> (slice-at i)])
                                    (match slot
                                      [(KBChildNone) 0]
                                      [(KBChildNode ch) (kbnode-max-leaf-prefix-len-rec-paged ch #t)]
                                      [(KBChildDisk pid txid _mv)
                                       (if (> pid 0)
                                           (let ([loaded (perform LoadKBNode pid txid)])
                                             (kbnode-max-leaf-prefix-len-rec-paged loaded #f))
                                           0)]))])
                   (recur (+ i 1) (kmax-u64 best sub)))
                 best))))]
      [(KBOnDisk pid txid _cnt _mv)
       (if (and allow-load (> pid 0))
           (let ([loaded (perform LoadKBNode pid txid)])
             (kbnode-max-leaf-prefix-len-rec-paged loaded #f))
           0)])))

(define-fn (kbtree-max-leaf-prefix-len-paged [root : (Ref (Shared KBNode))]) -> u64
  #:effects (LoadKBNode)
  (kbnode-max-leaf-prefix-len-rec-paged root #t))

(define-fn (kbtree-max-leaf-prefix-len [root : (Ref (Shared KBNode))]) -> u64
  (handle
    (kbtree-max-leaf-prefix-len-paged root)
    [(LoadKBNode _p _t) (kbtree-empty)]))

(define-fn (kbnode-verify-rec-paged [root : (Ref (Shared KBNode))]
                                    [is-root : bool]
                                    [has-lo : bool] [lo-bound : (Ref Bytes)]
                                    [has-hi : bool] [hi-bound : (Ref Bytes)]
                                    [allow-load : bool]) -> KVerifyRes
  #:effects (LoadKBNode)
  (with-view ([bn root -> shared-deref])
    (match bn
      [(KBOnDisk pid txid cnt mv)
       (if (and allow-load (> pid 0))
           (let ([loaded (perform LoadKBNode pid txid)])
             (if (and (= (kbnode-count loaded) cnt)
                      (= (kbnode-max-ver loaded) mv)
                      (= (kbtree-disk-pid loaded) pid)
                      (= (kbtree-disk-txid loaded) txid))
                 (kbnode-verify-rec-paged loaded is-root has-lo lo-bound has-hi hi-bound #f)
                 (KVerifyRes -1 0)))
           (KVerifyRes -1 0))]
      [(KBLeaf lf)
       (let ([raw-n (field lf count)]
             [mv    (field lf max-ver)])
         (cond
           [(> raw-n 64) (KVerifyRes -1 0)]
           [(and (not is-root) (= raw-n 0)) (KVerifyRes -1 0)]
           [else
            (let* ([n        raw-n]
                   [plen     (zext u64 (field lf prefix-len))]
                   [exp-plen (if (>= n 2)
                                 (kmin-u64 65535 (kleaf-lcp-keys lf 0 (- n 1)))
                                 0)]
                   [kp-len   (with-view ([kp lf -> key-payload]) (bytes-len kp))]
                   [vp-len   (with-view ([vp lf -> val-payload]) (bytes-len vp))])
              (if (!= plen exp-plen)
                  (KVerifyRes -1 0)
                  (let ([ok
                         (with-view ([iks lf -> inline-keys]
                                     [kts lf -> key-tags])
                           (loop ([i : u64 0]) #:invariant (<= i n)
                             (if (< i n)
                                 (let ([v    (kleaf-get-ver lf i)]
                                       [ik   (array-ref iks i)]
                                       [kt   (array-ref kts i)]
                                       [koff (kleaf-get-key-off lf i)]
                                       [klen (kleaf-get-key-len lf i)]
                                       [voff (kleaf-get-val-off lf i)]
                                       [vlen (kleaf-get-val-len lf i)])
                                   (cond
                                     [(> v mv) #f]
                                     [(> (+ koff klen) kp-len) #f]
                                     [(and has-lo (< (kleaf-cmp-key lf i lo-bound) 0)) #f]
                                     [(and has-hi (>= (kleaf-cmp-key lf i hi-bound) 0)) #f]
                                     [(and (> i 0) (<= (kleaf-cmp-keys lf i (- i 1)) 0)) #f]
                                     [(!= ik (kleaf-key-window lf i plen)) #f]
                                     [(!= kt (kleaf-key-tag lf i)) #f]
                                     [(> (+ voff vlen) vp-len) #f]
                                     [else (recur (+ i 1))]))
                                 #t)))])
                    (if ok (KVerifyRes 1 n) (KVerifyRes -1 0)))))]))]
      [(KBInternal in)
       (let ([raw-n (field in count)]
             [mv    (field in max-ver)])
         (cond
           [(or (> raw-n 16) (< raw-n 2)) (KVerifyRes -1 0)]
           [(and (not is-root) (< raw-n 8)) (KVerifyRes -1 0)]
           [else
            (let* ([n        raw-n]
                   [scnt     (- n 1)]
                   [plen     (zext u64 (field in prefix-len))]
                   [exp-plen (if (>= scnt 2)
                                 (kmin-u64 65535 (kinternal-lcp-seps in 0 (- scnt 1)))
                                 0)]
                   [sp-len   (with-view ([sp in -> sep-payload shared-deref]) (bytes-len sp))])
              (if (!= plen exp-plen)
                  (KVerifyRes -1 0)
                  (let ([seps-ok
                         (with-view ([sis in -> sep-inline])
                           (loop ([s : u64 0]) #:invariant (<= s scnt)
                             (if (< s scnt)
                                 (let ([soff (kinternal-get-sep-off in s)]
                                       [slen (kinternal-get-sep-len in s)])
                                   (cond
                                     [(> (+ soff slen) sp-len) #f]
                                     [(and has-lo (< (kinternal-cmp-sep in s lo-bound) 0)) #f]
                                     [(and has-hi (>= (kinternal-cmp-sep in s hi-bound) 0)) #f]
                                     [(and (> s 0) (<= (kinternal-cmp-seps in s (- s 1)) 0)) #f]
                                     [(!= (array-ref sis s) (kinternal-sep-window in s plen)) #f]
                                     [else (recur (+ s 1))]))
                                 #t)))])
                    (if (not seps-ok)
                        (KVerifyRes -1 0)
                        (with-view ([cs  in -> children array-slice]
                                    [ccs in -> child-counts])
                          (let ([acc-res
                                 (loop ([j : u64 0] [exp-h : i64 0] [sum-cnt : u64 0])
                                   #:invariant (<= j n)
                                   (if (< j n)
                                       (let* ([c-has-lo  (if (> j 0) #t has-lo)]
                                              [c-lo      (if (> j 0)
                                                             (kinternal-clone-sep in (- j 1))
                                                             (bytes-clone lo-bound))]
                                              [c-has-hi  (if (< (+ j 1) n) #t has-hi)]
                                              [c-hi      (if (< (+ j 1) n)
                                                             (kinternal-clone-sep in j)
                                                             (bytes-clone hi-bound))]
                                              [stored-cc (array-ref ccs j)]
                                              [ch-res : KVerifyRes
                                               (with-view ([slot cs -> (slice-at j)])
                                                 (match slot
                                                   [(KBChildNone) (KVerifyRes -1 0)]
                                                   [(KBChildNode ch)
                                                    (if (> (kbnode-max-ver ch) mv)
                                                        (KVerifyRes -1 0)
                                                        (kbnode-verify-rec-paged ch #f c-has-lo c-lo c-has-hi c-hi #t))]
                                                   [(KBChildDisk pid txid cmv)
                                                    (if (or (> cmv mv) (= pid 0))
                                                        (KVerifyRes -1 0)
                                                        (let ([loaded (perform LoadKBNode pid txid)])
                                                          (if (and (= (kbnode-count loaded) stored-cc)
                                                                   (= (kbnode-max-ver loaded) cmv)
                                                                   (= (kbtree-disk-pid loaded) pid)
                                                                   (= (kbtree-disk-txid loaded) txid))
                                                              (kbnode-verify-rec-paged loaded #f c-has-lo c-lo c-has-hi c-hi #f)
                                                              (KVerifyRes -1 0))))]))]
                                              [ch-h      (field ch-res height)]
                                              [ch-c      (field ch-res actual-count)])
                                         (cond
                                           [(<= ch-h 0) (KVerifyRes -1 0)]
                                           [(and (> exp-h 0) (!= ch-h exp-h)) (KVerifyRes -1 0)]
                                           [(!= stored-cc ch-c) (KVerifyRes -1 0)]
                                           [else (recur (+ j 1) ch-h (+ sum-cnt stored-cc))]))
                                       (KVerifyRes exp-h sum-cnt)))])
                            (let ([child-h (field acc-res height)]
                                  [tot-cnt (field acc-res actual-count)])
                              (if (and (> child-h 0) (= (field in subtree-count) tot-cnt))
                                  (KVerifyRes (+ child-h 1) tot-cnt)
                                  (KVerifyRes -1 0)))))))))]))])))

(define-fn (kbtree-verify-invariants-paged [root : (Ref (Shared KBNode))]) -> bool
  #:effects (LoadKBNode)
  (let* ([eb  (bytes-empty)]
         [res (kbnode-verify-rec-paged root #t #f eb #f eb #t)])
    (> (field res height) 0)))

(define-fn (kbtree-verify-invariants [root : (Ref (Shared KBNode))]) -> bool
  (handle
    (kbtree-verify-invariants-paged root)
    [(LoadKBNode _p _t) (kbtree-empty)]))

;; ============================================================================
;; Point Lookup (With Mandatory `KTrack` Effect & Untracked Wrapper)
;; ============================================================================

(define-fn (kbnode-get-rec-paged [root : (Ref (Shared KBNode))] [key : (Ref Bytes)]
                                 [allow-load : bool]) -> KOptEntry
  #:effects (LoadKBNode)
  (loop ([cur : (Ref (Shared KBNode)) root] [can-load : bool allow-load])
    (with-view ([bn cur -> shared-deref])
      (match bn
        [(KBLeaf lf)
         (let ([idx (kleaf-lookup-exact lf key)])
           (if (>= idx 0)
               (let ([pos (zext u64 idx)])
                 (KSomeEntry (kleaf-get-rowid lf pos) (kleaf-clone-val lf pos)))
               (KNoEntry)))]
        [(KBInternal in)
         (let ([n (field in count)])
           (if (= n 0)
               (KNoEntry)
               (let ([cidx (kinternal-find-child-n in n key)])
                 (with-view ([slot in -> children array-slice (slice-at cidx)])
                   (match slot
                     [(KBChildNone) (KNoEntry)]
                     [(KBChildNode ch) (recur ch #t)]
                     [(KBChildDisk pid txid _mv)
                      (if (> pid 0)
                          (let ([loaded (perform LoadKBNode pid txid)])
                            (kbnode-get-rec-paged loaded key #f))
                          (KNoEntry))])))))]
        [(KBOnDisk pid txid _cnt _mv)
         (if (and can-load (> pid 0))
             (let ([loaded (perform LoadKBNode pid txid)])
               (kbnode-get-rec-paged loaded key #f))
             (KNoEntry))]))))

(define-fn (kbnode-has-key-rec-paged [root : (Ref (Shared KBNode))] [key : (Ref Bytes)]
                                     [allow-load : bool]) -> bool
  #:effects (LoadKBNode)
  (loop ([cur : (Ref (Shared KBNode)) root] [can-load : bool allow-load])
    (with-view ([bn cur -> shared-deref])
      (match bn
        [(KBLeaf lf)
         (>= (kleaf-lookup-exact lf key) 0)]
        [(KBInternal in)
         (let ([n (field in count)])
           (if (= n 0)
               #f
               (let ([cidx (kinternal-find-child-n in n key)])
                 (with-view ([slot in -> children array-slice (slice-at cidx)])
                   (match slot
                     [(KBChildNone) #f]
                     [(KBChildNode ch) (recur ch #t)]
                     [(KBChildDisk pid txid _mv)
                      (if (> pid 0)
                          (let ([loaded (perform LoadKBNode pid txid)])
                            (kbnode-has-key-rec-paged loaded key #f))
                          #f)])))))]
        [(KBOnDisk pid txid _cnt _mv)
         (if (and can-load (> pid 0))
             (let ([loaded (perform LoadKBNode pid txid)])
               (kbnode-has-key-rec-paged loaded key #f))
             #f)]))))

(define-fn (kbtree-has-key-paged? [root : (Ref (Shared KBNode))] [key : (Ref Bytes)]) -> bool
  #:effects (LoadKBNode)
  (kbnode-has-key-rec-paged root key #t))

(define-fn (kbtree-has-key? [root : (Ref (Shared KBNode))] [key : (Ref Bytes)]) -> bool
  (handle
    (kbtree-has-key-paged? root key)
    [(LoadKBNode _p _t) (kbtree-empty)]))

(define-fn (kbtree-get-paged [root : (Ref (Shared KBNode))] [key : (Ref Bytes)]) -> KOptEntry
  #:effects (KTrack LoadKBNode)
  (perform KTrack key)
  (kbnode-get-rec-paged root key #t))

(define-fn (kbtree-get-untracked-paged [root : (Ref (Shared KBNode))] [key : (Ref Bytes)]) -> KOptEntry
  #:effects (LoadKBNode)
  (handle
    (kbtree-get-paged root key)
    [(KTrack _k) (void)]))

(define-fn (kbtree-get [root : (Ref (Shared KBNode))] [key : (Ref Bytes)]) -> KOptEntry
  #:effects (KTrack)
  (handle
    (kbtree-get-paged root key)
    [(LoadKBNode _p _t) (kbtree-empty)]))

(define-fn (kbtree-get-untracked [root : (Ref (Shared KBNode))] [key : (Ref Bytes)]) -> KOptEntry
  (handle
    (kbtree-get root key)
    [(KTrack _k) (void)]))

;; Zero-copy point lookup emitting borrowed `(val-payload, voff, vlen)` via `KEmitValSpan`.
(define-fn (kbnode-get-span-rec-paged [root : (Ref (Shared KBNode))] [key : (Ref Bytes)]
                                      [allow-load : bool]) -> bool
  #:effects (KEmitValSpan LoadKBNode)
  (with-view ([bn root -> shared-deref])
    (match bn
      [(KBLeaf lf)
       (let ([idx (kleaf-lookup-exact lf key)])
         (if (>= idx 0)
             (let ([pos (zext u64 idx)])
               (with-view ([voffs lf -> val-offs array-slice]
                           [vlens lf -> val-lens array-slice]
                           [vp    lf -> val-payload])
                 (let* ([vplen    (bytes-len vp)]
                        [off      (zext u64 (slice-ref voffs pos))]
                        [len      (zext u64 (slice-ref vlens pos))]
                        [safe-off (kmin-u64 off vplen)]
                        [safe-len (kmin-u64 len (- vplen safe-off))])
                   (perform KEmitValSpan vp safe-off safe-len)
                   #t)))
             #f))]
      [(KBInternal in)
       (let ([n (field in count)])
         (if (= n 0)
             #f
             (let ([cidx (kinternal-find-child-n in n key)])
               (with-view ([slot in -> children array-slice (slice-at cidx)])
                 (match slot
                   [(KBChildNone) #f]
                   [(KBChildNode ch) (kbnode-get-span-rec-paged ch key #t)]
                   [(KBChildDisk pid txid _mv)
                    (if (> pid 0)
                        (let ([loaded (perform LoadKBNode pid txid)])
                          (kbnode-get-span-rec-paged loaded key #f))
                        #f)])))))]
      [(KBOnDisk pid txid _cnt _mv)
       (if (and allow-load (> pid 0))
           (let ([loaded (perform LoadKBNode pid txid)])
             (kbnode-get-span-rec-paged loaded key #f))
           #f)])))

(define-fn (kbtree-get-span-paged [root : (Ref (Shared KBNode))] [key : (Ref Bytes)]) -> bool
  #:effects (KTrack KEmitValSpan LoadKBNode)
  (perform KTrack key)
  (kbnode-get-span-rec-paged root key #t))

(define-fn (kbtree-get-span-untracked-paged [root : (Ref (Shared KBNode))] [key : (Ref Bytes)]) -> bool
  #:effects (KEmitValSpan LoadKBNode)
  (kbnode-get-span-rec-paged root key #t))

(define-fn (kbtree-get-span [root : (Ref (Shared KBNode))] [key : (Ref Bytes)]) -> bool
  #:effects (KTrack KEmitValSpan)
  (handle
    (kbtree-get-span-paged root key)
    [(LoadKBNode _p _t) (kbtree-empty)]))

(define-fn (kbtree-get-span-untracked [root : (Ref (Shared KBNode))] [key : (Ref Bytes)]) -> bool
  #:effects (KEmitValSpan)
  (handle
    (kbtree-get-span-untracked-paged root key)
    [(LoadKBNode _p _t) (kbtree-empty)]))

;; Zero-refcount EBR point lookup through `NodeCache KBNode`.
(define-fn (kbnode-get-span-cow-loaded [bn : (Ref KBNode)]
                                       [nc : (Ref (NodeCache KBNode))]
                                       [key : (Ref Bytes)]) -> bool
  #:effects (KEmitValSpan LoadKBNode)
  (match bn
    [(KBLeaf lf)
     (let ([idx (kleaf-lookup-exact lf key)])
       (if (>= idx 0)
           (let ([pos (zext u64 idx)])
             (with-view ([voffs lf -> val-offs array-slice]
                         [vlens lf -> val-lens array-slice]
                         [vp    lf -> val-payload])
               (let* ([vplen    (bytes-len vp)]
                      [off      (zext u64 (slice-ref voffs pos))]
                      [len      (zext u64 (slice-ref vlens pos))]
                      [safe-off (kmin-u64 off vplen)]
                      [safe-len (kmin-u64 len (- vplen safe-off))])
                 (perform KEmitValSpan vp safe-off safe-len)
                 #t)))
           #f))]
    [(KBInternal in)
     (let ([n (field in count)])
       (if (= n 0)
           #f
           (let ([cidx (kinternal-find-child-n in n key)])
             (with-view ([slot in -> children array-slice (slice-at cidx)])
               (match slot
                 [(KBChildNone) #f]
                 [(KBChildNode ch) (kbnode-get-span-cow-rec ch nc key)]
                 [(KBChildDisk pid txid _mv)
                  (if (> pid 0)
                      (kbnode-get-span-cow-disk pid txid nc key)
                      #f)])))))]
    [(KBOnDisk _p _t _c _m) #f]))

(define-fn (kbnode-get-span-cow-disk [pid : u64] [txid : u64]
                                     [nc : (Ref (NodeCache KBNode))]
                                     [key : (Ref Bytes)]) -> bool
  #:effects (KEmitValSpan LoadKBNode)
  (if (cow-node-single? pid)
      (node-cache-with-ref #:types (KBNode bool) nc pid txid
        (lambda ([bn : (Ref KBNode)])
          (kbnode-get-span-cow-loaded bn nc key))
        (lambda ()
          (let ([loaded (perform LoadKBNode pid txid)])
            (with-view ([lbn loaded -> shared-deref])
              (kbnode-get-span-cow-loaded lbn nc key)))))
      (let ([loaded (perform LoadKBNode pid txid)])
        (with-view ([lbn loaded -> shared-deref])
          (kbnode-get-span-cow-loaded lbn nc key)))))

(define-fn (kbnode-get-span-cow-rec [root : (Ref (Shared KBNode))]
                                    [nc : (Ref (NodeCache KBNode))]
                                    [key : (Ref Bytes)]) -> bool
  #:effects (KEmitValSpan LoadKBNode)
  (with-view ([bn root -> shared-deref])
    (match bn
      [(KBOnDisk pid txid _cnt _mv)
       (if (> pid 0)
           (kbnode-get-span-cow-disk pid txid nc key)
           #f)]
      [_ (kbnode-get-span-cow-loaded bn nc key)])))

(define-fn (kbtree-get-span-untracked-cow-fast [root : (Ref (Shared KBNode))]
                                               [nc : (Ref (NodeCache KBNode))]
                                               [key : (Ref Bytes)]) -> bool
  #:effects (KEmitValSpan LoadKBNode)
  (kbnode-get-span-cow-rec root nc key))

;; Non-blocking single-key prefetch (for secondary-index -> clustered PK batches on object storage).
(define-fn (kbnode-prefetch-key-rec [root : (Ref (Shared KBNode))] [key : (Ref Bytes)]
                                    [depth : u64]) -> Unit
  #:effects (PeekKBNode PrefetchKBPage)
  (when (< depth 16)
    (with-view ([bn root -> shared-deref])
      (match bn
        [(KBLeaf _lf) (void)]
        [(KBOnDisk pid txid _cnt _mv)
         (when (> pid 0)
           (match (perform PeekKBNode pid txid)
             [(KSomeNode cached) (kbnode-prefetch-key-rec cached key (+ depth 1))]
             [(KNoNode)          (perform PrefetchKBPage pid)]))]
        [(KBInternal in)
         (let ([n (field in count)])
           (when (> n 0)
             (let ([cidx (kinternal-find-child-n in n key)])
               (with-view ([slot in -> children array-slice (slice-at cidx)])
                 (match slot
                   [(KBChildNone) (void)]
                   [(KBChildNode ch) (kbnode-prefetch-key-rec ch key (+ depth 1))]
                   [(KBChildDisk pid txid _mv)
                    (when (> pid 0)
                      (match (perform PeekKBNode pid txid)
                        [(KSomeNode cached) (kbnode-prefetch-key-rec cached key (+ depth 1))]
                        [(KNoNode)          (perform PrefetchKBPage pid)]))])))))]))))

(define-fn (kbtree-prefetch-key-cached [root : (Ref (Shared KBNode))] [key : (Ref Bytes)]) -> Unit
  #:effects (PeekKBNode PrefetchKBPage)
  (kbnode-prefetch-key-rec root key 0))

;; ============================================================================
;; Copy-on-Write Insert / Update (`kbtree-put` / `kbtree-put-ref`) with Splits
;; ============================================================================

;; Whether a leaf of `cnt` entries with `kbytes` of keys and `vbytes` of values encodes
;; (`cow-kbleaf-encode`: 20 bytes + 24 per entry + payloads) into one page's 4064 bytes.
(define-fn (kleaf-fits-page? [kbytes : u64] [vbytes : u64] [cnt : u64]) -> bool
  #:inline always
  (and (<= cnt 64)
       (<= kbytes 4064)
       (<= vbytes 4064)
       (<= (+ 20 (+ (* cnt 24) (+ kbytes vbytes))) 4064)))

(define-fn (kleaf-put [lf : (Ref KLeafNode)] [key : (Ref Bytes)] [rowid : i64]
                      [val : (Ref Bytes)] [ver : u64]) -> KPutOutcome
  (let* ([n   (field lf count)]
         [pos (kleaf-find-pos-n lf n key)]
         [mv  (kmax-u64 (field lf max-ver) ver)])
    (cond
      ;; Case 1: Key already exists -> CoW packed update (splits if growing past one page!)
      [(and (< pos n) (= (kleaf-cmp-key lf pos key) 0))
       (let* ([after-start (+ pos 1)]
              [after-cnt   (- n after-start)]
              [kcap (+ (+ (kleaf-sum-key-lens lf 0 pos) (bytes-len key))
                       (kleaf-sum-key-lens lf after-start n))]
              [vcap (+ (+ (kleaf-sum-val-lens lf 0 pos) (bytes-len val))
                       (kleaf-sum-val-lens lf after-start n))])
         (if (or (<= n 1) (kleaf-fits-page? kcap vcap n))
             (let ([nl (kleaf-empty-with-caps kcap vcap)])
               (set-field! nl count n)
               (set-field! nl max-ver mv)
               (kleaf-copy-range! nl 0 lf 0 pos)
               (kleaf-set-entry! nl pos key rowid val ver)
               (kleaf-copy-range! nl after-start lf after-start after-cnt)
               (kleaf-finalize-index! nl)
               (KPutSingle (share (KBLeaf nl))))
             (let ([lc (shr n 1)])
               (if (< pos lc)
                   (let* ([lkcap (+ (+ (kleaf-sum-key-lens lf 0 pos) (bytes-len key))
                                    (kleaf-sum-key-lens lf after-start lc))]
                          [rkcap (kleaf-sum-key-lens lf lc n)]
                          [lvcap (+ (+ (kleaf-sum-val-lens lf 0 pos) (bytes-len val))
                                    (kleaf-sum-val-lens lf after-start lc))]
                          [rvcap (kleaf-sum-val-lens lf lc n)]
                          [left  (kleaf-empty-with-caps lkcap lvcap)]
                          [right (kleaf-empty-with-caps rkcap rvcap)]
                          [sep   (kleaf-clone-key lf lc)])
                     (set-field! left count lc)
                     (set-field! left max-ver mv)
                     (set-field! right count (- n lc))
                     (set-field! right max-ver mv)
                     (kleaf-copy-range! left 0 lf 0 pos)
                     (kleaf-set-entry! left pos key rowid val ver)
                     (kleaf-copy-range! left after-start lf after-start (- lc after-start))
                     (kleaf-copy-range! right 0 lf lc (- n lc))
                     (kleaf-finalize-index! left)
                     (kleaf-finalize-index! right)
                     (KPutSplit (share (KBLeaf left)) sep (share (KBLeaf right))))
                   (let* ([rpos  (- pos lc)]
                          [lkcap (kleaf-sum-key-lens lf 0 lc)]
                          [rkcap (+ (+ (kleaf-sum-key-lens lf lc pos) (bytes-len key))
                                    (kleaf-sum-key-lens lf after-start n))]
                          [lvcap (kleaf-sum-val-lens lf 0 lc)]
                          [rvcap (+ (+ (kleaf-sum-val-lens lf lc pos) (bytes-len val))
                                    (kleaf-sum-val-lens lf after-start n))]
                          [left  (kleaf-empty-with-caps lkcap lvcap)]
                          [right (kleaf-empty-with-caps rkcap rvcap)]
                          [sep   (kleaf-clone-key lf lc)])
                     (set-field! left count lc)
                     (set-field! left max-ver mv)
                     (set-field! right count (- n lc))
                     (set-field! right max-ver mv)
                     (kleaf-copy-range! left 0 lf 0 lc)
                     (kleaf-copy-range! right 0 lf lc rpos)
                     (kleaf-set-entry! right rpos key rowid val ver)
                     (kleaf-copy-range! right (+ rpos 1) lf after-start after-cnt)
                     (kleaf-finalize-index! left)
                     (kleaf-finalize-index! right)
                     (KPutSplit (share (KBLeaf left)) sep (share (KBLeaf right))))))))]

      ;; Case 2: The entry fits (an empty leaf always takes it) -> CoW packed insert in sorted order
      [(and (< n 64)
            (or (= n 0)
                (kleaf-fits-page? (+ (kleaf-sum-key-lens lf 0 n) (bytes-len key))
                                  (+ (kleaf-sum-val-lens lf 0 n) (bytes-len val))
                                  (+ n 1))))
       (let* ([kcap (+ (kleaf-sum-key-lens lf 0 n) (bytes-len key))]
              [vcap (+ (kleaf-sum-val-lens lf 0 n) (bytes-len val))]
              [nl   (kleaf-empty-with-caps kcap vcap)])
         (set-field! nl count (+ n 1))
         (set-field! nl max-ver mv)
         (kleaf-copy-range! nl 0 lf 0 pos)
         (kleaf-set-entry! nl pos key rowid val ver)
         (kleaf-copy-range! nl (+ pos 1) lf pos (- n pos))
         (kleaf-finalize-index! nl)
         (KPutSingle (share (KBLeaf nl))))]

      ;; Case 3: Full by count or bytes (`n >= 1`) -> split the `n + 1` entries into
      ;; `lc = (n + 1) / 2` (left) and `n + 1 - lc` (right).
      [else
       (let ([lc (shr (+ n 1) 1)])
         (if (< pos lc)
             ;; left = lf[0..pos) + new + lf[pos..lc-1), right = lf[lc-1..n)
             (let* ([lk    (- lc 1)]
                    [lkcap (+ (kleaf-sum-key-lens lf 0 lk) (bytes-len key))]
                    [rkcap (kleaf-sum-key-lens lf lk n)]
                    [lvcap (+ (kleaf-sum-val-lens lf 0 lk) (bytes-len val))]
                    [rvcap (kleaf-sum-val-lens lf lk n)]
                    [left  (kleaf-empty-with-caps lkcap lvcap)]
                    [right (kleaf-empty-with-caps rkcap rvcap)]
                    [sep   (kleaf-clone-key lf lk)])
               (set-field! left count lc)
               (set-field! left max-ver mv)
               (set-field! right count (- n lk))
               (set-field! right max-ver mv)
               (kleaf-copy-range! left 0 lf 0 pos)
               (kleaf-set-entry! left pos key rowid val ver)
               (kleaf-copy-range! left (+ pos 1) lf pos (- lk pos))
               (kleaf-copy-range! right 0 lf lk (- n lk))
               (kleaf-finalize-index! left)
               (kleaf-finalize-index! right)
               (KPutSplit (share (KBLeaf left)) sep (share (KBLeaf right))))
             ;; left = lf[0..lc), right = lf[lc..pos) + new + lf[pos..n)
             (let* ([rpos  (- pos lc)]
                    [lkcap (kleaf-sum-key-lens lf 0 lc)]
                    [rkcap (+ (kleaf-sum-key-lens lf lc n) (bytes-len key))]
                    [lvcap (kleaf-sum-val-lens lf 0 lc)]
                    [rvcap (+ (kleaf-sum-val-lens lf lc n) (bytes-len val))]
                    [left  (kleaf-empty-with-caps lkcap lvcap)]
                    [right (kleaf-empty-with-caps rkcap rvcap)]
                    [sep   (if (= rpos 0) (bytes-clone key) (kleaf-clone-key lf lc))])
               (set-field! left count lc)
               (set-field! left max-ver mv)
               (set-field! right count (- (+ n 1) lc))
               (set-field! right max-ver mv)
               (kleaf-copy-range! left 0 lf 0 lc)
               (kleaf-copy-range! right 0 lf lc rpos)
               (kleaf-set-entry! right rpos key rowid val ver)
               (kleaf-copy-range! right (+ rpos 1) lf pos (- n pos))
               (kleaf-finalize-index! left)
               (kleaf-finalize-index! right)
               (KPutSplit (share (KBLeaf left)) sep (share (KBLeaf right))))))])))

;; Clone logical separator S[j] (j in 0..15) when inserting `sep-k` at position `cidx`
;; into a full 16-child KInternalNode (which had 15 old separators).
(define-fn (logical-sep-clone-16 [node : (Ref KInternalNode)] [cidx : u64]
                                 [sep-k : (Ref Bytes)] [j : u64]) -> Bytes
  #:requires (and (< cidx 16) (< j 16))
  (cond
    [(< j cidx) (kinternal-clone-sep node j)]
    [(= j cidx) (bytes-clone sep-k)]
    [else       (kinternal-clone-sep node (- j 1))]))

(define-fn (kinternal-handle-split [node : (Ref KInternalNode)] [n : u64] [cidx : u64]
                                   [left-ch : (Shared KBNode)] [sep-k : Bytes]
                                   [right-ch : (Shared KBNode)] [mv : u64]) -> KPutOutcome
  #:requires (and (> n 0) (<= n 16) (< cidx n))
  (if (< n 16)
      ;; Fits without splitting (new count = n + 1 <= 16)
      (let* ([ni   (kinternal-empty)]
             [scap (+ (kinternal-sum-sep-lens node 0 (- n 1)) (bytes-len sep-k))]
             [sbuf (bytes-with-cap scap)])
        (set-field! ni count (+ n 1))
        (set-field! ni max-ver mv)
        ;; Separators 0..n-1: old[0..cidx-1], sep-k, old[cidx..n-2]
        (loop ([i : u64 0]) #:invariant (<= i cidx)
          (when (< i cidx)
            (kinternal-copy-sep-into! ni sbuf i node i)
            (recur (+ i 1))))
        (kinternal-set-sep-into! ni sbuf cidx sep-k)
        (loop ([i : u64 cidx]) #:invariant (and (>= i cidx) (< i n))
          (when (< (+ i 1) n)
            (kinternal-copy-sep-into! ni sbuf (+ i 1) node i)
            (recur (+ i 1))))
        (set-field! ni sep-payload (share sbuf))
        ;; Children 0..n: old[0..cidx-1], left-ch, right-ch, old[cidx+1..n-1]
        (loop ([i : u64 0]) #:invariant (<= i cidx)
          (when (< i cidx)
            (kinternal-copy-child! ni i node i)
            (recur (+ i 1))))
        (kinternal-set-child! ni cidx left-ch)
        (kinternal-set-child! ni (+ cidx 1) right-ch)
        (loop ([i : u64 (+ cidx 1)]) #:invariant (and (> i cidx) (<= i n))
          (when (< i n)
            (kinternal-copy-child! ni (+ i 1) node i)
            (recur (+ i 1))))
        (kinternal-finalize-index! ni)
        (KPutSingle (share (KBInternal ni))))

      ;; Full internal node (n == 16): 17 logical children C[0..16], 16 logical seps S[0..15]
      ;; Split into left (8 children C[0..7], seps S[0..6]), up-sep = S[7],
      ;; right (9 children C[8..16], seps S[8..15]).
      (let* ([lnode  (kinternal-empty)]
             [rnode  (kinternal-empty)]
             [up-sep (logical-sep-clone-16 node cidx sep-k 7)]
             [totcap (+ (kinternal-sum-sep-lens node 0 15) (bytes-len sep-k))]
             [lsbuf  (bytes-with-cap totcap)]
             [rsbuf  (bytes-with-cap totcap)])
        (set-field! lnode count 8)
        (set-field! lnode max-ver mv)
        (set-field! rnode count 9)
        (set-field! rnode max-ver mv)
        (loop ([j : u64 0]) #:invariant (<= j 7)
          (when (< j 7)
            (logical-sep-copy-into-16! lnode lsbuf j node cidx sep-k j)
            (recur (+ j 1))))
        (loop ([j : u64 0]) #:invariant (<= j 8)
          (when (< j 8)
            (logical-sep-copy-into-16! rnode rsbuf j node cidx sep-k (+ j 8))
            (recur (+ j 1))))
        (set-field! lnode sep-payload (share lsbuf))
        (set-field! rnode sep-payload (share rsbuf))
        (cond
          [(< cidx 7)
           (loop ([i : u64 0]) #:invariant (<= i cidx)
             (when (< i cidx)
               (kinternal-copy-child! lnode i node i)
               (recur (+ i 1))))
           (kinternal-set-child! lnode cidx left-ch)
           (kinternal-set-child! lnode (+ cidx 1) right-ch)
           (loop ([i : u64 (+ cidx 2)]) #:invariant (and (>= i (+ cidx 2)) (<= i 8))
             (when (< i 8)
               (kinternal-copy-child! lnode i node (- i 1))
               (recur (+ i 1))))
           (loop ([j : u64 0]) #:invariant (<= j 9)
             (when (< j 9)
               (kinternal-copy-child! rnode j node (+ j 7))
               (recur (+ j 1))))
           (kinternal-finalize-index! lnode)
           (kinternal-finalize-index! rnode)
           (KPutSplit (share (KBInternal lnode)) up-sep (share (KBInternal rnode)))]

          [(= cidx 7)
           (loop ([i : u64 0]) #:invariant (<= i 7)
             (when (< i 7)
               (kinternal-copy-child! lnode i node i)
               (recur (+ i 1))))
           (kinternal-set-child! lnode 7 left-ch)
           (kinternal-set-child! rnode 0 right-ch)
           (loop ([j : u64 1]) #:invariant (and (>= j 1) (<= j 9))
             (when (< j 9)
               (kinternal-copy-child! rnode j node (+ j 7))
               (recur (+ j 1))))
           (kinternal-finalize-index! lnode)
           (kinternal-finalize-index! rnode)
           (KPutSplit (share (KBInternal lnode)) up-sep (share (KBInternal rnode)))]

          [else
           ;; cidx in 8..15; rc = cidx - 8 in 0..7
           (let ([rc (- cidx 8)])
             (loop ([i : u64 0]) #:invariant (<= i 8)
               (when (< i 8)
                 (kinternal-copy-child! lnode i node i)
                 (recur (+ i 1))))
             (loop ([j : u64 0]) #:invariant (<= j rc)
               (when (< j rc)
                 (kinternal-copy-child! rnode j node (+ j 8))
                 (recur (+ j 1))))
             (kinternal-set-child! rnode rc left-ch)
             (kinternal-set-child! rnode (+ rc 1) right-ch)
             (loop ([j : u64 (+ rc 2)]) #:invariant (and (>= j (+ rc 2)) (<= j 9))
               (when (< j 9)
                 (kinternal-copy-child! rnode j node (+ j 7))
                 (recur (+ j 1))))
             (kinternal-finalize-index! lnode)
             (kinternal-finalize-index! rnode)
             (KPutSplit (share (KBInternal lnode)) up-sep (share (KBInternal rnode))))]))))

(define-fn (kbnode-put-rec-paged [root : (Ref (Shared KBNode))] [fallback-pid : u64]
                                 [key : (Ref Bytes)] [rowid : i64]
                                 [val : (Ref Bytes)] [ver : u64]) -> KPutOutcome
  #:effects (LoadKBNode RetireKBPage)
  (with-view ([bn root -> shared-deref])
    (match bn
      [(KBOnDisk pid txid _cnt _mv)
       (if (and (= fallback-pid 0) (> pid 0))
           (let ([loaded (perform LoadKBNode pid txid)])
             (kbnode-put-rec-paged loaded pid key rowid val ver))
           (let ([nl (kleaf-empty-with-caps (bytes-len key) (bytes-len val))]
                 [p  (if (> pid 0) pid fallback-pid)])
             (set-field! nl count 1)
             (set-field! nl max-ver ver)
             (kleaf-set-entry! nl 0 key rowid val ver)
             (kleaf-finalize-index! nl)
             (when (> p 0)
               (perform RetireKBPage p))
             (KPutSingle (share (KBLeaf nl)))))]
      [(KBLeaf lf)
       (let ([res (kleaf-put lf key rowid val ver)]
             [p   (if (> (field lf disk-pid) 0) (field lf disk-pid) fallback-pid)])
         (when (> p 0)
           (perform RetireKBPage p))
         res)]
      [(KBInternal in)
       (let ([n (field in count)]
             [p (if (> (field in disk-pid) 0) (field in disk-pid) fallback-pid)])
         (if (= n 0)
             (let ([nl (kleaf-empty-with-caps (bytes-len key) (bytes-len val))])
               (set-field! nl count 1)
               (set-field! nl max-ver ver)
               (kleaf-set-entry! nl 0 key rowid val ver)
               (kleaf-finalize-index! nl)
               (when (> p 0)
                 (perform RetireKBPage p))
               (KPutSingle (share (KBLeaf nl))))
             (let* ([cidx (kinternal-find-child-n in n key)]
                    [mv   (kmax-u64 (field in max-ver) ver)]
                    [outcome
                     (with-view ([slot in -> children array-slice (slice-at cidx)])
                       (match slot
                         [(KBChildNone)
                          (let ([nl (kleaf-empty-with-caps (bytes-len key) (bytes-len val))])
                            (set-field! nl count 1)
                            (set-field! nl max-ver ver)
                            (kleaf-set-entry! nl 0 key rowid val ver)
                            (kleaf-finalize-index! nl)
                            (KPutSingle (share (KBLeaf nl))))]
                         [(KBChildNode ch)
                          (kbnode-put-rec-paged ch 0 key rowid val ver)]
                         [(KBChildDisk pid txid _mv)
                          (if (> pid 0)
                              (let ([loaded (perform LoadKBNode pid txid)])
                                (kbnode-put-rec-paged loaded pid key rowid val ver))
                              (let ([nl (kleaf-empty-with-caps (bytes-len key) (bytes-len val))])
                                (set-field! nl count 1)
                                (set-field! nl max-ver ver)
                                (kleaf-set-entry! nl 0 key rowid val ver)
                                (kleaf-finalize-index! nl)
                                (KPutSingle (share (KBLeaf nl)))))]))])
               (when (> p 0)
                 (perform RetireKBPage p))
               (match outcome
                 [(KPutSingle new-ch)
                  (KPutSingle (kinternal-clone-replace-child in cidx new-ch mv))]
                 [(KPutSplit left-ch sep-k right-ch)
                  (kinternal-handle-split in n cidx left-ch sep-k right-ch mv)]))))])))

;; Zero-clone paged reference entrypoint (avoids cloning `key` on non-splitting puts!)
(define-fn (kbtree-put-ref-paged [root : (Ref (Shared KBNode))] [key : (Ref Bytes)] [rowid : i64]
                                 [val : (Ref Bytes)] [ver : u64]) -> (Shared KBNode)
  #:effects (LoadKBNode RetireKBPage)
  (let ([mv (kmax-u64 (kbnode-max-ver root) ver)])
    (match (kbnode-put-rec-paged root 0 key rowid val ver)
      [(KPutSingle new-node) new-node]
      [(KPutSplit left-ch sep-k right-ch)
       (let ([nr   (kinternal-empty)]
             [sbuf (bytes-with-cap (bytes-len sep-k))])
         (set-field! nr count 2)
         (set-field! nr max-ver mv)
         (kinternal-set-sep-into! nr sbuf 0 sep-k)
         (set-field! nr sep-payload (share sbuf))
         (kinternal-set-child! nr 0 left-ch)
         (kinternal-set-child! nr 1 right-ch)
         (kinternal-finalize-index! nr)
         (share (KBInternal nr)))])))

(define-fn (kbtree-put-paged [root : (Ref (Shared KBNode))] [key : Bytes] [rowid : i64]
                             [val : Bytes] [ver : u64]) -> (Shared KBNode)
  #:effects (LoadKBNode RetireKBPage)
  (kbtree-put-ref-paged root key rowid val ver))

;; In-memory wrappers (zero overhead when no `KBOnDisk` nodes exist!)
(define-fn (kbtree-put-ref [root : (Ref (Shared KBNode))] [key : (Ref Bytes)] [rowid : i64]
                           [val : (Ref Bytes)] [ver : u64]) -> (Shared KBNode)
  (handle
    (kbtree-put-ref-paged root key rowid val ver)
    [(LoadKBNode _p _t) (kbtree-empty)]
    [(RetireKBPage _p) (void)]))

(define-fn (kbtree-put [root : (Ref (Shared KBNode))] [key : Bytes] [rowid : i64]
                       [val : Bytes] [ver : u64]) -> (Shared KBNode)
  (kbtree-put-ref root key rowid val ver))

;; ============================================================================
;; Copy-on-Write Delete (`kbtree-delete`) with Underflow Rebalancing & Root Shrink
;; ============================================================================

(define-fn (kleaf-borrow-from-left [left : (Ref KLeafNode)] [right : (Ref KLeafNode)]
                                   [ver : u64]) -> KRebalOutcome
  (let ([lc (field left count)]
        [rc (field right count)])
    (if (and (> lc 16) (< rc 16))
        (let* ([new-lc  (- lc 1)]
               [rkcap   (+ (kleaf-get-key-len left new-lc) (kleaf-sum-key-lens right 0 rc))]
               [rvcap   (+ (kleaf-get-val-len left new-lc) (kleaf-sum-val-lens right 0 rc))])
          (if (not (kleaf-fits-page? rkcap rvcap (+ rc 1)))
              (KRebalNone)
              (let* ([mv-both (kmax-u64 (kmax-u64 (field left max-ver) (field right max-ver)) ver)]
                     [mv-left (kmax-u64 (field left max-ver) ver)]
                     [lkcap   (kleaf-sum-key-lens left 0 new-lc)]
                     [lvcap   (kleaf-sum-val-lens left 0 new-lc)]
                     [nl      (kleaf-empty-with-caps lkcap lvcap)]
                     [nr      (kleaf-empty-with-caps rkcap rvcap)]
                     [new-sep (kleaf-clone-key left new-lc)])
                (set-field! nl count new-lc)
                (set-field! nl max-ver mv-left)
                (kleaf-copy-range! nl 0 left 0 new-lc)
                (set-field! nr count (+ rc 1))
                (set-field! nr max-ver mv-both)
                (kleaf-copy-entry! nr 0 left new-lc)
                (kleaf-copy-range! nr 1 right 0 rc)
                (kleaf-finalize-index! nl)
                (kleaf-finalize-index! nr)
                (KRebalPair (share (KBLeaf nl)) new-sep (share (KBLeaf nr))))))
        (KRebalNone))))

(define-fn (kleaf-borrow-from-right [left : (Ref KLeafNode)] [right : (Ref KLeafNode)]
                                    [ver : u64]) -> KRebalOutcome
  (let ([lc (field left count)]
        [rc (field right count)])
    (if (and (< lc 16) (> rc 16))
        (let* ([lkcap    (+ (kleaf-sum-key-lens left 0 lc) (kleaf-get-key-len right 0))]
               [lvcap    (+ (kleaf-sum-val-lens left 0 lc) (kleaf-get-val-len right 0))])
          (if (not (kleaf-fits-page? lkcap lvcap (+ lc 1)))
              (KRebalNone)
              (let* ([mv-both  (kmax-u64 (kmax-u64 (field left max-ver) (field right max-ver)) ver)]
                     [mv-right (kmax-u64 (field right max-ver) ver)]
                     [new-rc   (- rc 1)]
                     [rkcap    (kleaf-sum-key-lens right 1 rc)]
                     [rvcap    (kleaf-sum-val-lens right 1 rc)]
                     [nl       (kleaf-empty-with-caps lkcap lvcap)]
                     [nr       (kleaf-empty-with-caps rkcap rvcap)]
                     [new-sep  (kleaf-clone-key right 1)])
                (set-field! nl count (+ lc 1))
                (set-field! nl max-ver mv-both)
                (kleaf-copy-range! nl 0 left 0 lc)
                (kleaf-copy-entry! nl lc right 0)
                (set-field! nr count new-rc)
                (set-field! nr max-ver mv-right)
                (kleaf-copy-range! nr 0 right 1 new-rc)
                (kleaf-finalize-index! nl)
                (kleaf-finalize-index! nr)
                (KRebalPair (share (KBLeaf nl)) new-sep (share (KBLeaf nr))))))
        (KRebalNone))))

;; Merges when the result has at most 64 entries and fits one page, or when either side
;; is empty (the merged leaf is then the other side).
(define-fn (kleaf-merge [left : (Ref KLeafNode)] [right : (Ref KLeafNode)]
                        [ver : u64]) -> KRebalOutcome
  (let* ([lc    (field left count)]
         [rc    (field right count)]
         [mkcap (+ (kleaf-sum-key-lens left 0 lc) (kleaf-sum-key-lens right 0 rc))]
         [mvcap (+ (kleaf-sum-val-lens left 0 lc) (kleaf-sum-val-lens right 0 rc))])
    (if (and (<= (+ lc rc) 64)
             (or (= lc 0) (= rc 0) (kleaf-fits-page? mkcap mvcap (+ lc rc))))
        (let* ([m     (kleaf-empty-with-caps mkcap mvcap)]
               [mv    (kmax-u64 (kmax-u64 (field left max-ver) (field right max-ver)) ver)])
          (set-field! m count (+ lc rc))
          (set-field! m max-ver mv)
          (kleaf-copy-range! m 0 left 0 lc)
          (kleaf-copy-range! m lc right 0 rc)
          (kleaf-finalize-index! m)
          (KRebalMerged (share (KBLeaf m))))
        (KRebalNone))))

(define-fn (kinternal-borrow-from-left [left : (Ref KInternalNode)] [psep : (Ref Bytes)]
                                       [right : (Ref KInternalNode)] [ver : u64]) -> KRebalOutcome
  (let ([lc (field left count)]
        [rc (field right count)])
    (if (and (> lc 8) (> rc 0) (< rc 8))
        (let* ([mv-both (kmax-u64 (kmax-u64 (field left max-ver) (field right max-ver)) ver)]
               [mv-left (kmax-u64 (field left max-ver) ver)]
               [nl      (kinternal-empty)]
               [nr      (kinternal-empty)]
               [new-lc  (- lc 1)]
               [nl-seps (- lc 2)]
               [r-seps  (- rc 1)]
               [up-sep  (kinternal-clone-sep left nl-seps)]
               [lsbuf   (bytes-with-cap (kinternal-sum-sep-lens left 0 nl-seps))]
               [rsbuf   (bytes-with-cap (+ (bytes-len psep) (kinternal-sum-sep-lens right 0 r-seps)))])
          (set-field! nl count new-lc)
          (set-field! nl max-ver mv-left)
          (loop ([i : u64 0]) #:invariant (<= i nl-seps)
            (when (< i nl-seps)
              (kinternal-copy-sep-into! nl lsbuf i left i)
              (recur (+ i 1))))
          (set-field! nl sep-payload (share lsbuf))
          (loop ([i : u64 0]) #:invariant (<= i new-lc)
            (when (< i new-lc)
              (kinternal-copy-child! nl i left i)
              (recur (+ i 1))))
          (set-field! nr count (+ rc 1))
          (set-field! nr max-ver mv-both)
          (kinternal-set-sep-into! nr rsbuf 0 psep)
          (loop ([i : u64 0]) #:invariant (<= i r-seps)
            (when (< i r-seps)
              (kinternal-copy-sep-into! nr rsbuf (+ i 1) right i)
              (recur (+ i 1))))
          (set-field! nr sep-payload (share rsbuf))
          (kinternal-copy-child! nr 0 left new-lc)
          (loop ([i : u64 0]) #:invariant (<= i rc)
            (when (< i rc)
              (kinternal-copy-child! nr (+ i 1) right i)
              (recur (+ i 1))))
          (kinternal-finalize-index! nl)
          (kinternal-finalize-index! nr)
          (KRebalPair (share (KBInternal nl)) up-sep (share (KBInternal nr))))
        (KRebalNone))))

(define-fn (kinternal-borrow-from-right [left : (Ref KInternalNode)] [psep : (Ref Bytes)]
                                        [right : (Ref KInternalNode)] [ver : u64]) -> KRebalOutcome
  (let ([lc (field left count)]
        [rc (field right count)])
    (if (and (> lc 0) (< lc 8) (> rc 8))
        (let* ([mv-both  (kmax-u64 (kmax-u64 (field left max-ver) (field right max-ver)) ver)]
               [mv-right (kmax-u64 (field right max-ver) ver)]
               [nl       (kinternal-empty)]
               [nr       (kinternal-empty)]
               [new-rc   (- rc 1)]
               [l-seps   (- lc 1)]
               [nr-seps  (- rc 2)]
               [up-sep   (kinternal-clone-sep right 0)]
               [lsbuf    (bytes-with-cap (+ (kinternal-sum-sep-lens left 0 l-seps) (bytes-len psep)))]
               [rsbuf    (bytes-with-cap (kinternal-sum-sep-lens right 1 (- rc 1)))])
          (set-field! nl count (+ lc 1))
          (set-field! nl max-ver mv-both)
          (loop ([i : u64 0]) #:invariant (<= i l-seps)
            (when (< i l-seps)
              (kinternal-copy-sep-into! nl lsbuf i left i)
              (recur (+ i 1))))
          (kinternal-set-sep-into! nl lsbuf l-seps psep)
          (set-field! nl sep-payload (share lsbuf))
          (loop ([i : u64 0]) #:invariant (<= i lc)
            (when (< i lc)
              (kinternal-copy-child! nl i left i)
              (recur (+ i 1))))
          (kinternal-copy-child! nl lc right 0)
          (set-field! nr count new-rc)
          (set-field! nr max-ver mv-right)
          (loop ([i : u64 0]) #:invariant (<= i nr-seps)
            (when (< i nr-seps)
              (kinternal-copy-sep-into! nr rsbuf i right (+ i 1))
              (recur (+ i 1))))
          (set-field! nr sep-payload (share rsbuf))
          (loop ([i : u64 0]) #:invariant (<= i new-rc)
            (when (< i new-rc)
              (kinternal-copy-child! nr i right (+ i 1))
              (recur (+ i 1))))
          (kinternal-finalize-index! nl)
          (kinternal-finalize-index! nr)
          (KRebalPair (share (KBInternal nl)) up-sep (share (KBInternal nr))))
        (KRebalNone))))

(define-fn (kinternal-merge [left : (Ref KInternalNode)] [psep : (Ref Bytes)]
                            [right : (Ref KInternalNode)] [ver : u64]) -> KRebalOutcome
  (let ([lc (field left count)]
        [rc (field right count)])
    (if (and (> lc 0) (> rc 0) (<= (+ lc rc) 16))
        (let* ([m      (kinternal-empty)]
               [mv     (kmax-u64 (kmax-u64 (field left max-ver) (field right max-ver)) ver)]
               [l-seps (- lc 1)]
               [r-seps (- rc 1)]
               [mcap   (+ (+ (kinternal-sum-sep-lens left 0 l-seps) (bytes-len psep))
                          (kinternal-sum-sep-lens right 0 r-seps))]
               [sbuf   (bytes-with-cap mcap)])
          (set-field! m count (+ lc rc))
          (set-field! m max-ver mv)
          (loop ([i : u64 0]) #:invariant (<= i l-seps)
            (when (< i l-seps)
              (kinternal-copy-sep-into! m sbuf i left i)
              (recur (+ i 1))))
          (kinternal-set-sep-into! m sbuf l-seps psep)
          (loop ([j : u64 0]) #:invariant (<= j r-seps)
            (when (< j r-seps)
              (kinternal-copy-sep-into! m sbuf (+ lc j) right j)
              (recur (+ j 1))))
          (set-field! m sep-payload (share sbuf))
          (loop ([i : u64 0]) #:invariant (<= i lc)
            (when (< i lc)
              (kinternal-copy-child! m i left i)
              (recur (+ i 1))))
          (loop ([j : u64 0]) #:invariant (<= j rc)
            (when (< j rc)
              (kinternal-copy-child! m (+ lc j) right j)
              (recur (+ j 1))))
          (kinternal-finalize-index! m)
          (KRebalMerged (share (KBInternal m))))
        (KRebalNone))))

(define-fn (kbnode-rebalance-pair [left : (Ref (Shared KBNode))]
                                  [psep : (Ref Bytes)]
                                  [right : (Ref (Shared KBNode))]
                                  [ver : u64]
                                  [mode : u8]) -> KRebalOutcome
  (with-view ([lb left  -> shared-deref]
              [rb right -> shared-deref])
    (match lb
      [(KBLeaf lf)
       (match rb
         [(KBLeaf rf)
          (cond
            [(= mode 0) (kleaf-borrow-from-left lf rf ver)]
            [(= mode 1) (kleaf-borrow-from-right lf rf ver)]
            [else       (kleaf-merge lf rf ver)])]
         [(KBInternal _)     (KRebalNone)]
         [(KBOnDisk _ _ _ _) (KRebalNone)])]
      [(KBInternal li)
       (match rb
         [(KBInternal ri)
          (cond
            [(= mode 0) (kinternal-borrow-from-left li psep ri ver)]
            [(= mode 1) (kinternal-borrow-from-right li psep ri ver)]
            [else       (kinternal-merge li psep ri ver)])]
         [(KBLeaf _)         (KRebalNone)]
         [(KBOnDisk _ _ _ _) (KRebalNone)])]
      [(KBOnDisk _ _ _ _) (KRebalNone)])))

(define-fn (kinternal-apply-borrow [node : (Ref KInternalNode)] [n : u64] [lidx : u64]
                                   [new-left : (Shared KBNode)] [new-sep : Bytes]
                                   [new-right : (Shared KBNode)] [ver : u64]) -> (Shared KBNode)
  #:requires (and (> n 1) (<= n 16) (< lidx (- n 1)))
  (let* ([ni   (kinternal-empty)]
         [scnt (- n 1)]
         [scap (+ (+ (kinternal-sum-sep-lens node 0 lidx) (bytes-len new-sep))
                  (kinternal-sum-sep-lens node (+ lidx 1) scnt))]
         [sbuf (bytes-with-cap scap)])
    (set-field! ni count n)
    (set-field! ni max-ver (kmax-u64 (field node max-ver) ver))
    (loop ([i : u64 0]) #:invariant (<= i lidx)
      (when (< i lidx)
        (kinternal-copy-sep-into! ni sbuf i node i)
        (recur (+ i 1))))
    (kinternal-set-sep-into! ni sbuf lidx new-sep)
    (loop ([i : u64 (+ lidx 1)]) #:invariant (and (> i lidx) (<= i scnt))
      (when (< i scnt)
        (kinternal-copy-sep-into! ni sbuf i node i)
        (recur (+ i 1))))
    (set-field! ni sep-payload (share sbuf))
    (loop ([i : u64 0]) #:invariant (<= i n)
      (when (< i n)
        (cond
          [(= i lidx)       (kinternal-set-child! ni i (shared-clone new-left))]
          [(= i (+ lidx 1)) (kinternal-set-child! ni i (shared-clone new-right))]
          [else             (kinternal-copy-child! ni i node i)])
        (recur (+ i 1))))
    (kinternal-finalize-index! ni)
    (share (KBInternal ni))))

(define-fn (kinternal-apply-merge [node : (Ref KInternalNode)] [n : u64] [lidx : u64]
                                  [merged : (Shared KBNode)] [ver : u64]) -> (Shared KBNode)
  #:requires (and (> n 1) (<= n 16) (< lidx (- n 1)))
  (let* ([ni   (kinternal-empty)]
         [scnt (- n 1)]
         [scap (+ (kinternal-sum-sep-lens node 0 lidx)
                  (kinternal-sum-sep-lens node (+ lidx 1) scnt))]
         [sbuf (bytes-with-cap scap)])
    (set-field! ni count (- n 1))
    (set-field! ni max-ver (kmax-u64 (field node max-ver) ver))
    (loop ([i : u64 0]) #:invariant (<= i lidx)
      (when (< i lidx)
        (kinternal-copy-sep-into! ni sbuf i node i)
        (recur (+ i 1))))
    (loop ([i : u64 lidx]) #:invariant (and (>= i lidx) (< i (- n 1)))
      (when (< (+ i 2) n)
        (kinternal-copy-sep-into! ni sbuf i node (+ i 1))
        (recur (+ i 1))))
    (set-field! ni sep-payload (share sbuf))
    (loop ([i : u64 0]) #:invariant (<= i lidx)
      (when (< i lidx)
        (kinternal-copy-child! ni i node i)
        (recur (+ i 1))))
    (kinternal-set-child! ni lidx merged)
    (loop ([i : u64 (+ lidx 1)]) #:invariant (and (> i lidx) (< i n))
      (when (< (+ i 1) n)
        (kinternal-copy-child! ni i node (+ i 1))
        (recur (+ i 1))))
    (kinternal-finalize-index! ni)
    (share (KBInternal ni))))

(define-fn (kopt-node-entry-count [on : (Ref KOptNode)]) -> u64
  (match on
    [(KNoNode) 0]
    [(KSomeNode ch) (kbnode-entry-count ch)]))

;; Whether `node` needs entries from a sibling after a delete: a leaf with fewer than
;; `KBTREE_LEAF_MIN` entries and under 1 KiB of keys and values, an internal node with
;; fewer than `KBTREE_MIN` children. An unloaded node counts as underfull.
(define-fn (kbnode-underfull? [node : (Ref (Shared KBNode))]) -> bool
  (with-view ([bn node -> shared-deref])
    (match bn
      [(KBLeaf lf)
       (let ([n (field lf count)])
         (and (< n 16)
              (< (+ (kleaf-sum-key-lens lf 0 n) (kleaf-sum-val-lens lf 0 n)) 1024)))]
      [(KBInternal in) (< (field in count) 8)]
      [(KBOnDisk _ _ _ _) #t])))

;; Whether the (resolved) sibling `on` can give one entry and stay at its minimum.
(define-fn (kopt-can-lend? [on : (Ref KOptNode)]) -> bool
  (match on
    [(KNoNode) #f]
    [(KSomeNode ch)
     (with-view ([bn ch -> shared-deref])
       (match bn
         [(KBLeaf lf)        (> (field lf count) 16)]
         [(KBInternal in)    (> (field in count) 8)]
         [(KBOnDisk _ _ _ _) #f]))]))

(define-fn (kopt-rebalance-with-left [lsib-opt : (Ref KOptNode)] [psep : (Ref Bytes)]
                                     [right : (Ref (Shared KBNode))] [ver : u64]
                                     [mode : u8]) -> KRebalOutcome
  (match lsib-opt
    [(KNoNode) (KRebalNone)]
    [(KSomeNode lmat) (kbnode-rebalance-pair lmat psep right ver mode)]))

(define-fn (kopt-rebalance-with-right [left : (Ref (Shared KBNode))] [psep : (Ref Bytes)]
                                      [rsib-opt : (Ref KOptNode)] [ver : u64]
                                      [mode : u8]) -> KRebalOutcome
  (match rsib-opt
    [(KNoNode) (KRebalNone)]
    [(KSomeNode rmat) (kbnode-rebalance-pair left psep rmat ver mode)]))

(define-fn (kinternal-rebalance-after-delete-paged [in : (Ref KInternalNode)] [n : u64] [cidx : u64]
                                                   [new-ch : (Shared KBNode)] [ver : u64]) -> (Shared KBNode)
  #:requires (and (> n 0) (<= n 16) (< cidx n))
  #:effects (LoadKBNode RetireKBPage)
  (let ([mv (kmax-u64 (field in max-ver) ver)])
    (if (or (not (kbnode-underfull? new-ch)) (<= n 1))
        (kinternal-clone-replace-child in cidx new-ch mv)
        ;; Underflow (and n >= 2): resolve left sibling (if cidx > 0) ONCE.
        (let* ([lsib-opt : KOptNode
                (if (> cidx 0)
                    (let ([lidx (- cidx 1)])
                      (with-view ([lslot in -> children array-slice (slice-at lidx)])
                        (match lslot
                          [(KBChildNone) (KNoNode)]
                          [(KBChildNode lsib) (KSomeNode (kbnode-resolve lsib))]
                          [(KBChildDisk pid txid _mv) (KSomeNode (perform LoadKBNode pid txid))])))
                    (KNoNode))])
          (if (and (> cidx 0) (kopt-can-lend? lsib-opt))
              ;; Case 1: Borrow from left sibling (no need to load right sibling!)
              (let* ([lidx (- cidx 1)]
                     [psep (kinternal-clone-sep in lidx)]
                     [reb  (kopt-rebalance-with-left lsib-opt psep new-ch ver 0)])
                (match reb
                  [(KRebalPair nl nsep nr)
                   (with-view ([lslot in -> children array-slice (slice-at lidx)])
                     (match lslot
                       [(KBChildNone) (void)]
                       [(KBChildNode lsib) (kbnode-retire-if-disk! lsib)]
                       [(KBChildDisk pid _txid _mv) (when (> pid 0) (perform RetireKBPage pid))]))
                   (kinternal-apply-borrow in n lidx nl nsep nr ver)]
                  [_
                   (kinternal-clone-replace-child in cidx new-ch mv)]))
              ;; Cannot borrow from left -> resolve right sibling (if exists) ONCE.
              (let* ([rsib-opt : KOptNode
                      (if (< (+ cidx 1) n)
                          (let ([ridx (+ cidx 1)])
                            (with-view ([rslot in -> children array-slice (slice-at ridx)])
                              (match rslot
                                [(KBChildNone) (KNoNode)]
                                [(KBChildNode rsib) (KSomeNode (kbnode-resolve rsib))]
                                [(KBChildDisk pid txid _mv) (KSomeNode (perform LoadKBNode pid txid))])))
                          (KNoNode))])
                (cond
                  ;; Case 2: Borrow from right sibling
                  [(and (< (+ cidx 1) n) (kopt-can-lend? rsib-opt))
                   (let* ([ridx (+ cidx 1)]
                          [psep (kinternal-clone-sep in cidx)]
                          [reb  (kopt-rebalance-with-right new-ch psep rsib-opt ver 1)])
                     (match reb
                       [(KRebalPair nl nsep nr)
                        (with-view ([rslot in -> children array-slice (slice-at ridx)])
                          (match rslot
                            [(KBChildNone) (void)]
                            [(KBChildNode rsib) (kbnode-retire-if-disk! rsib)]
                            [(KBChildDisk pid _txid _mv) (when (> pid 0) (perform RetireKBPage pid))]))
                        (kinternal-apply-borrow in n cidx nl nsep nr ver)]
                       [_
                        (kinternal-clone-replace-child in cidx new-ch mv)]))]

                  ;; Case 3: Merge with left sibling (reuses resolved `lsib-opt`)
                  [(> cidx 0)
                   (let* ([lidx (- cidx 1)]
                          [psep (kinternal-clone-sep in lidx)]
                          [reb  (kopt-rebalance-with-left lsib-opt psep new-ch ver 2)])
                     (match reb
                       [(KRebalMerged merged)
                        (with-view ([lslot in -> children array-slice (slice-at lidx)])
                          (match lslot
                            [(KBChildNone) (void)]
                            [(KBChildNode lsib) (kbnode-retire-if-disk! lsib)]
                            [(KBChildDisk pid _txid _mv) (when (> pid 0) (perform RetireKBPage pid))]))
                        (kinternal-apply-merge in n lidx merged ver)]
                       [_
                        (kinternal-clone-replace-child in cidx new-ch mv)]))]

                  ;; Case 4: cidx == 0 and n >= 2 -> Merge with right sibling (reuses `rsib-opt`)
                  [else
                   (let* ([ridx (+ cidx 1)]
                          [psep (kinternal-clone-sep in cidx)]
                          [reb  (kopt-rebalance-with-right new-ch psep rsib-opt ver 2)])
                     (match reb
                       [(KRebalMerged merged)
                        (with-view ([rslot in -> children array-slice (slice-at ridx)])
                          (match rslot
                            [(KBChildNone) (void)]
                            [(KBChildNode rsib) (kbnode-retire-if-disk! rsib)]
                            [(KBChildDisk pid _txid _mv) (when (> pid 0) (perform RetireKBPage pid))]))
                        (kinternal-apply-merge in n cidx merged ver)]
                       [_
                        (kinternal-clone-replace-child in cidx new-ch mv)]))])))))))

(define-fn (kbnode-delete-rec-paged [root : (Ref (Shared KBNode))] [fallback-pid : u64]
                                    [key : (Ref Bytes)] [ver : u64]) -> KDelOutcome
  #:effects (LoadKBNode RetireKBPage)
  (with-view ([bn root -> shared-deref])
    (match bn
      [(KBOnDisk pid txid _cnt _mv)
       (if (and (= fallback-pid 0) (> pid 0))
           (let ([loaded (perform LoadKBNode pid txid)])
             (kbnode-delete-rec-paged loaded pid key ver))
           (KDelUnchanged))]
      [(KBLeaf lf)
       (let* ([n   (field lf count)]
              [idx (kleaf-lookup-exact-n lf n key)])
         (if (and (>= idx 0) (< (zext u64 idx) n))
             (let* ([pos         (zext u64 idx)]
                    [after-start (+ pos 1)]
                    [after-cnt   (- n after-start)]
                    [kcap        (+ (kleaf-sum-key-lens lf 0 pos)
                                    (kleaf-sum-key-lens lf after-start n))]
                    [vcap        (+ (kleaf-sum-val-lens lf 0 pos)
                                    (kleaf-sum-val-lens lf after-start n))]
                    [nl          (kleaf-empty-with-caps kcap vcap)]
                    [p           (if (> (field lf disk-pid) 0) (field lf disk-pid) fallback-pid)])
               (set-field! nl count (- n 1))
               (set-field! nl max-ver (kmax-u64 (field lf max-ver) ver))
               (kleaf-copy-range! nl 0 lf 0 pos)
               (kleaf-copy-range! nl pos lf after-start after-cnt)
               (kleaf-finalize-index! nl)
               (when (> p 0)
                 (perform RetireKBPage p))
               (KDelChanged (share (KBLeaf nl))))
             (KDelUnchanged)))]
      [(KBInternal in)
       (let ([n (field in count)])
         (if (= n 0)
             (KDelUnchanged)
             (let* ([cidx (kinternal-find-child-n in n key)]
                    [res
                     (with-view ([slot in -> children array-slice (slice-at cidx)])
                       (match slot
                         [(KBChildNone) (KDelUnchanged)]
                         [(KBChildNode ch) (kbnode-delete-rec-paged ch 0 key ver)]
                         [(KBChildDisk pid txid _mv)
                          (if (> pid 0)
                              (let ([loaded (perform LoadKBNode pid txid)])
                                (kbnode-delete-rec-paged loaded pid key ver))
                              (KDelUnchanged))]))])
               (match res
                 [(KDelUnchanged) (KDelUnchanged)]
                 [(KDelChanged new-ch)
                  (let ([rebalanced (kinternal-rebalance-after-delete-paged in n cidx new-ch ver)]
                        [p          (if (> (field in disk-pid) 0) (field in disk-pid) fallback-pid)])
                    (when (> p 0)
                      (perform RetireKBPage p))
                    (KDelChanged rebalanced))]))))])))

(define-fn (kbtree-delete-paged [root : (Ref (Shared KBNode))] [key : (Ref Bytes)]
                                [ver : u64]) -> (Shared KBNode)
  #:effects (LoadKBNode RetireKBPage)
  (match (kbnode-delete-rec-paged root 0 key ver)
    [(KDelUnchanged) (shared-clone root)]
    [(KDelChanged new-root)
     (let ([collapsed
            (with-view ([bn new-root -> shared-deref])
              (match bn
                [(KBLeaf _) (KNoNode)]
                [(KBOnDisk _ _ _ _) (KNoNode)]
                [(KBInternal in)
                 (let ([n (field in count)])
                   (cond
                     [(= n 0) (KSomeNode (kbtree-empty))]
                     [(= n 1)
                      (with-view ([slot in -> children array-slice (slice-at 0)]
                                  [ccs  in -> child-counts])
                        (match slot
                          [(KBChildNone) (KNoNode)]
                          [(KBChildNode ch) (KSomeNode (shared-clone ch))]
                          [(KBChildDisk pid txid mv)
                           (KSomeNode (share (KBOnDisk pid txid (array-ref ccs 0) mv)))]))]
                     [else (KNoNode)]))]))])
       (match collapsed
         [(KNoNode) new-root]
         [(KSomeNode promoted) promoted]))]))

(define-fn (kbtree-delete [root : (Ref (Shared KBNode))] [key : (Ref Bytes)]
                          [ver : u64]) -> (Shared KBNode)
  (handle
    (kbtree-delete-paged root key ver)
    [(LoadKBNode _p _t) (kbtree-empty)]
    [(RetireKBPage _p) (void)]))

;; ============================================================================
;; Range & Full Scans (Sorted Lexicographic Order, KEmitKv & Zero-Copy KEmitKeySpan)
;; ============================================================================

(define-fn (kbnode-scan-range-rec-paged [root : (Ref (Shared KBNode))]
                                        [lo : (Ref Bytes)] [hi : (Ref Bytes)]
                                        [allow-load : bool]) -> Unit
  #:effects (KEmitKv LoadKBNode)
  (with-view ([bn root -> shared-deref])
    (match bn
      [(KBLeaf lf)
       (let* ([n     (field lf count)]
              [start (kleaf-find-pos-n lf n lo)])
         (loop ([i : u64 start]) #:invariant (<= i n)
           (when (< i n)
             (when (<= (kleaf-cmp-key lf i hi) 0)
               (let ([k (kleaf-clone-key lf i)]
                     [v (kleaf-clone-val lf i)])
                 (perform KEmitKv k (kleaf-get-rowid lf i) v))
               (recur (+ i 1))))))]
      [(KBInternal in)
       (let ([n (field in count)])
         (when (> n 0)
           (let ([c0 (kinternal-find-child-n in n lo)])
             (with-view ([cs in -> children array-slice])
               (loop ([j : u64 c0]) #:invariant (<= j n)
                 (when (< j n)
                   (let ([left-of-hi (or (= j 0) (<= (kinternal-cmp-sep in (- j 1) hi) 0))])
                     (when left-of-hi
                       (with-view ([slot cs -> (slice-at j)])
                         (match slot
                           [(KBChildNone) (void)]
                           [(KBChildNode ch) (kbnode-scan-range-rec-paged ch lo hi #t)]
                           [(KBChildDisk pid txid _mv)
                            (when (> pid 0)
                              (let ([loaded (perform LoadKBNode pid txid)])
                                (kbnode-scan-range-rec-paged loaded lo hi #f)))]))
                       (recur (+ j 1))))))))))]
      [(KBOnDisk pid txid _cnt _mv)
       (when (and allow-load (> pid 0))
         (let ([loaded (perform LoadKBNode pid txid)])
           (kbnode-scan-range-rec-paged loaded lo hi #f)))])))

(define-fn (kbnode-scan-all-rec-paged [root : (Ref (Shared KBNode))] [allow-load : bool]) -> Unit
  #:effects (KEmitKv LoadKBNode)
  (with-view ([bn root -> shared-deref])
    (match bn
      [(KBLeaf lf)
       (let ([n (field lf count)])
         (loop ([i : u64 0]) #:invariant (<= i n)
           (when (< i n)
             (let ([k (kleaf-clone-key lf i)]
                   [v (kleaf-clone-val lf i)])
               (perform KEmitKv k (kleaf-get-rowid lf i) v))
             (recur (+ i 1)))))]
      [(KBInternal in)
       (let ([n (field in count)])
         (with-view ([cs in -> children array-slice])
           (loop ([j : u64 0]) #:invariant (<= j n)
             (when (< j n)
               (with-view ([slot cs -> (slice-at j)])
                 (match slot
                   [(KBChildNone) (void)]
                   [(KBChildNode ch) (kbnode-scan-all-rec-paged ch #t)]
                   [(KBChildDisk pid txid _mv)
                    (when (> pid 0)
                      (let ([loaded (perform LoadKBNode pid txid)])
                        (kbnode-scan-all-rec-paged loaded #f)))]))
               (recur (+ j 1))))))]
      [(KBOnDisk pid txid _cnt _mv)
       (when (and allow-load (> pid 0))
         (let ([loaded (perform LoadKBNode pid txid)])
           (kbnode-scan-all-rec-paged loaded #f)))])))

(define-fn (kbtree-scan-range-paged [root : (Ref (Shared KBNode))]
                                    [lo : (Ref Bytes)] [hi : (Ref Bytes)]) -> Unit
  #:effects (KTrackRange KEmitKv LoadKBNode)
  (perform KTrackRange lo hi)
  (when (<= (bytes-cmp lo hi) 0)
    (kbnode-scan-range-rec-paged root lo hi #t)))

;; Non-blocking range prefetch (for object storage): walks cached `KBInternal` nodes
;; overlapping `[lo, hi]` via `PeekKBNode` and emits `PrefetchKBPage` on cold subtrees.
(define-fn (kbnode-prefetch-range-rec [root : (Ref (Shared KBNode))]
                                      [lo : (Ref Bytes)] [hi : (Ref Bytes)]
                                      [depth : u64]) -> Unit
  #:effects (PeekKBNode PrefetchKBPage)
  (when (< depth 16)
    (with-view ([bn root -> shared-deref])
      (match bn
        [(KBLeaf _lf) (void)]
        [(KBOnDisk pid txid _cnt _mv)
         (when (> pid 0)
           (match (perform PeekKBNode pid txid)
             [(KSomeNode cached) (kbnode-prefetch-range-rec cached lo hi (+ depth 1))]
             [(KNoNode)          (perform PrefetchKBPage pid)]))]
        [(KBInternal in)
         (let ([n (field in count)])
           (when (> n 0)
             (let ([c0 (min (kinternal-find-child-n in n lo) (- n 1))])
               (with-view ([cs in -> children array-slice])
                 (loop ([j : u64 c0]) #:invariant (<= j n)
                   (when (< j n)
                     (let ([left-of-hi (or (= j 0) (<= (kinternal-cmp-sep in (- j 1) hi) 0))])
                       (when left-of-hi
                         (with-view ([slot cs -> (slice-at j)])
                           (match slot
                             [(KBChildNone) (void)]
                             [(KBChildNode ch) (kbnode-prefetch-range-rec ch lo hi (+ depth 1))]
                             [(KBChildDisk pid txid _mv)
                              (when (> pid 0)
                                (match (perform PeekKBNode pid txid)
                                  [(KSomeNode cached) (kbnode-prefetch-range-rec cached lo hi (+ depth 1))]
                                  [(KNoNode)          (perform PrefetchKBPage pid)]))]))
                         (recur (+ j 1))))))))))]))))

(define-fn (kbtree-prefetch-range-cached [root : (Ref (Shared KBNode))]
                                         [lo : (Ref Bytes)] [hi : (Ref Bytes)]) -> Unit
  #:effects (PeekKBNode PrefetchKBPage)
  (when (<= (bytes-cmp lo hi) 0)
    (kbnode-prefetch-range-rec root lo hi 0)))

(define-fn (kbtree-scan-range [root : (Ref (Shared KBNode))]
                              [lo : (Ref Bytes)] [hi : (Ref Bytes)]) -> Unit
  #:effects (KTrackRange KEmitKv)
  (handle
    (kbtree-scan-range-paged root lo hi)
    [(LoadKBNode _p _t) (kbtree-empty)]))

;; Zero-copy span range scan: streams borrowed `(key-payload, koff, klen, rowid)`
;; with ZERO per-entry `bytes-clone` allocations!
(define-fn (kbnode-scan-range-span-rec-paged [root : (Ref (Shared KBNode))]
                                             [lo : (Ref Bytes)] [hi : (Ref Bytes)]
                                             [allow-load : bool]) -> Unit
  #:effects (KEmitKeySpan LoadKBNode)
  (with-view ([bn root -> shared-deref])
    (match bn
      [(KBLeaf lf)
       (let* ([n     (field lf count)]
              [start (kleaf-find-pos-n lf n lo)])
         (with-view ([koffs lf -> key-offs array-slice]
                     [klens lf -> key-lens array-slice]
                     [rids  lf -> rowids array-slice]
                     [kp    lf -> key-payload])
           (let ([kplen (bytes-len kp)])
             (loop ([i : u64 start]) #:invariant (<= i n)
               (when (< i n)
                 (when (<= (kleaf-cmp-key lf i hi) 0)
                   (let* ([off      (zext u64 (slice-ref koffs i))]
                          [len      (zext u64 (slice-ref klens i))]
                          [safe-off (if (<= off kplen) off kplen)]
                          [avail    (- kplen safe-off)]
                          [safe-len (if (<= len avail) len avail)])
                     (bytes-prefetch kp (+ safe-off 128))
                     (perform KEmitKeySpan kp safe-off safe-len (slice-ref rids i)))
                   (recur (+! i 1))))))))]
      [(KBInternal in)
       (let ([n (field in count)])
         (when (> n 0)
           (let ([c0 (kinternal-find-child-n in n lo)])
             (with-view ([cs in -> children array-slice])
               (loop ([j : u64 c0]) #:invariant (<= j n)
                 (when (< j n)
                   (let ([left-of-hi (or (= j 0) (<= (kinternal-cmp-sep in (- j 1) hi) 0))])
                     (when left-of-hi
                       (with-view ([slot cs -> (slice-at j)])
                         (match slot
                           [(KBChildNone) (void)]
                           [(KBChildNode ch) (kbnode-scan-range-span-rec-paged ch lo hi #t)]
                           [(KBChildDisk pid txid _mv)
                            (when (> pid 0)
                              (let ([loaded (perform LoadKBNode pid txid)])
                                (kbnode-scan-range-span-rec-paged loaded lo hi #f)))]))
                       (recur (+ j 1))))))))))]
      [(KBOnDisk pid txid _cnt _mv)
       (when (and allow-load (> pid 0))
         (let ([loaded (perform LoadKBNode pid txid)])
           (kbnode-scan-range-span-rec-paged loaded lo hi #f)))])))

(define-fn (kbtree-scan-range-span-paged [root : (Ref (Shared KBNode))]
                                         [lo : (Ref Bytes)] [hi : (Ref Bytes)]) -> Unit
  #:effects (KTrackRange KEmitKeySpan LoadKBNode)
  (perform KTrackRange lo hi)
  (when (<= (bytes-cmp lo hi) 0)
    (kbnode-scan-range-span-rec-paged root lo hi #t)))

(define-fn (kbtree-scan-range-span-untracked-paged [root : (Ref (Shared KBNode))]
                                                   [lo : (Ref Bytes)] [hi : (Ref Bytes)]) -> Unit
  #:effects (KEmitKeySpan LoadKBNode)
  (handle
    (kbtree-scan-range-span-paged root lo hi)
    [(KTrackRange _l _h) (void)]))

(define-fn (kbtree-scan-range-span [root : (Ref (Shared KBNode))]
                                   [lo : (Ref Bytes)] [hi : (Ref Bytes)]) -> Unit
  #:effects (KTrackRange KEmitKeySpan)
  (handle
    (kbtree-scan-range-span-paged root lo hi)
    [(LoadKBNode _p _t) (kbtree-empty)]))

(define-fn (kbtree-scan-range-span-untracked [root : (Ref (Shared KBNode))]
                                             [lo : (Ref Bytes)] [hi : (Ref Bytes)]) -> Unit
  #:effects (KEmitKeySpan)
  (handle
    (kbtree-scan-range-span root lo hi)
    [(KTrackRange _l _h) (void)]))

;; Zero-refcount EBR range scan through `NodeCache KBNode`: borrows decoded nodes
;; directly inside `with-epoch` with ZERO `shared-clone` / `rc_inc` / `rc_dec` on hits.
(define-fn (kbnode-scan-range-span-cow-loaded [bn : (Ref KBNode)]
                                              [nc : (Ref (NodeCache KBNode))]
                                              [lo : (Ref Bytes)] [hi : (Ref Bytes)]) -> Unit
  #:effects (KEmitKeySpan LoadKBNode)
  (match bn
    [(KBLeaf lf)
     (let* ([n     (field lf count)]
            [start (kleaf-find-pos-n lf n lo)])
       (with-view ([koffs lf -> key-offs array-slice]
                   [klens lf -> key-lens array-slice]
                   [rids  lf -> rowids array-slice]
                   [kp    lf -> key-payload])
         (let ([kplen (bytes-len kp)])
           (loop ([i : u64 start]) #:invariant (<= i n)
             (when (< i n)
               (when (<= (kleaf-cmp-key lf i hi) 0)
                 (let* ([off      (zext u64 (slice-ref koffs i))]
                        [len      (zext u64 (slice-ref klens i))]
                        [safe-off (if (<= off kplen) off kplen)]
                        [avail    (- kplen safe-off)]
                        [safe-len (if (<= len avail) len avail)])
                   (bytes-prefetch kp (+ safe-off 128))
                   (perform KEmitKeySpan kp safe-off safe-len (slice-ref rids i)))
                 (recur (+! i 1))))))))]
    [(KBInternal in)
     (let ([n (field in count)])
       (when (> n 0)
         (let ([c0 (kinternal-find-child-n in n lo)])
           (with-view ([cs in -> children array-slice])
             (loop ([j : u64 c0]) #:invariant (<= j n)
               (when (< j n)
                 (let ([left-of-hi (or (= j 0) (<= (kinternal-cmp-sep in (- j 1) hi) 0))])
                   (when left-of-hi
                     (with-view ([slot cs -> (slice-at j)])
                       (match slot
                         [(KBChildNone) (void)]
                         [(KBChildNode ch) (kbnode-scan-range-span-cow-rec ch nc lo hi)]
                         [(KBChildDisk pid txid _mv)
                          (when (> pid 0)
                            (kbnode-scan-range-span-cow-disk pid txid nc lo hi))]))
                     (recur (+ j 1))))))))))]
    [(KBOnDisk _p _t _c _m) (void)]))

(define-fn (kbnode-scan-range-span-cow-disk [pid : u64] [txid : u64]
                                            [nc : (Ref (NodeCache KBNode))]
                                            [lo : (Ref Bytes)] [hi : (Ref Bytes)]) -> Unit
  #:effects (KEmitKeySpan LoadKBNode)
  (if (cow-node-single? pid)
      (node-cache-with-ref #:types (KBNode Unit) nc pid txid
        (lambda ([bn : (Ref KBNode)])
          (kbnode-scan-range-span-cow-loaded bn nc lo hi))
        (lambda ()
          (let ([loaded (perform LoadKBNode pid txid)])
            (with-view ([lbn loaded -> shared-deref])
              (kbnode-scan-range-span-cow-loaded lbn nc lo hi)))))
      (let ([loaded (perform LoadKBNode pid txid)])
        (with-view ([lbn loaded -> shared-deref])
          (kbnode-scan-range-span-cow-loaded lbn nc lo hi)))))

(define-fn (kbnode-scan-range-span-cow-rec [root : (Ref (Shared KBNode))]
                                           [nc : (Ref (NodeCache KBNode))]
                                           [lo : (Ref Bytes)] [hi : (Ref Bytes)]) -> Unit
  #:effects (KEmitKeySpan LoadKBNode)
  (with-view ([bn root -> shared-deref])
    (match bn
      [(KBOnDisk pid txid _cnt _mv)
       (when (> pid 0)
         (kbnode-scan-range-span-cow-disk pid txid nc lo hi))]
      [_ (kbnode-scan-range-span-cow-loaded bn nc lo hi)])))

(define-fn (kbtree-scan-range-span-untracked-cow-fast [root : (Ref (Shared KBNode))]
                                                      [nc : (Ref (NodeCache KBNode))]
                                                      [lo : (Ref Bytes)] [hi : (Ref Bytes)]) -> Unit
  #:effects (KEmitKeySpan LoadKBNode)
  (when (<= (bytes-cmp lo hi) 0)
    (kbnode-scan-range-span-cow-rec root nc lo hi)))

;; Zero-copy key+val span range/full scan (for clustered WITHOUT ROWID tables).
(define-fn (kbnode-scan-kv-span-rec-paged [root : (Ref (Shared KBNode))]
                                          [lo : (Ref Bytes)] [hi : (Ref Bytes)]
                                          [unbounded-hi : bool]
                                          [allow-load : bool]) -> Unit
  #:effects (KEmitKvSpan LoadKBNode)
  (with-view ([bn root -> shared-deref])
    (match bn
      [(KBLeaf lf)
       (let* ([n     (field lf count)]
              [start (if (and unbounded-hi (= (bytes-len lo) 0)) 0 (kleaf-find-pos-n lf n lo))])
         (with-view ([koffs lf -> key-offs array-slice]
                     [klens lf -> key-lens array-slice]
                     [voffs lf -> val-offs array-slice]
                     [vlens lf -> val-lens array-slice]
                     [kp    lf -> key-payload]
                     [vp    lf -> val-payload])
           (let ([kplen (bytes-len kp)]
                 [vplen (bytes-len vp)])
             (loop ([i : u64 start]) #:invariant (<= i n)
               (when (< i n)
                 (when (or unbounded-hi (<= (kleaf-cmp-key lf i hi) 0))
                   (let* ([koff (kmin-u64 (zext u64 (slice-ref koffs i)) kplen)]
                          [klen (kmin-u64 (zext u64 (slice-ref klens i)) (- kplen koff))]
                          [voff (kmin-u64 (zext u64 (slice-ref voffs i)) vplen)]
                          [vlen (kmin-u64 (zext u64 (slice-ref vlens i)) (- vplen voff))])
                     (bytes-prefetch vp (+ voff 128))
                     (perform KEmitKvSpan kp koff klen vp voff vlen))
                   (recur (+! i 1))))))))]
      [(KBInternal in)
       (let ([n (field in count)])
         (when (> n 0)
           (let ([c0 (if (and unbounded-hi (= (bytes-len lo) 0)) 0 (kinternal-find-child-n in n lo))])
             (with-view ([cs in -> children array-slice])
               (loop ([j : u64 c0]) #:invariant (<= j n)
                 (when (< j n)
                   (let ([left-of-hi (or unbounded-hi (= j 0) (<= (kinternal-cmp-sep in (- j 1) hi) 0))])
                     (when left-of-hi
                       (with-view ([slot cs -> (slice-at j)])
                         (match slot
                           [(KBChildNone) (void)]
                           [(KBChildNode ch) (kbnode-scan-kv-span-rec-paged ch lo hi unbounded-hi #t)]
                           [(KBChildDisk pid txid _mv)
                            (when (> pid 0)
                              (let ([loaded (perform LoadKBNode pid txid)])
                                (kbnode-scan-kv-span-rec-paged loaded lo hi unbounded-hi #f)))]))
                       (recur (+ j 1))))))))))]
      [(KBOnDisk pid txid _cnt _mv)
       (when (and allow-load (> pid 0))
         (let ([loaded (perform LoadKBNode pid txid)])
           (kbnode-scan-kv-span-rec-paged loaded lo hi unbounded-hi #f)))])))

(define-fn (kbtree-scan-kv-span-paged [root : (Ref (Shared KBNode))]
                                      [lo : (Ref Bytes)] [hi : (Ref Bytes)]) -> Unit
  #:effects (KTrackRange KEmitKvSpan LoadKBNode)
  (perform KTrackRange lo hi)
  (when (<= (bytes-cmp lo hi) 0)
    (kbnode-scan-kv-span-rec-paged root lo hi #f #t)))

(define-fn (kbtree-scan-kv-span-untracked-paged [root : (Ref (Shared KBNode))]
                                                [lo : (Ref Bytes)] [hi : (Ref Bytes)]) -> Unit
  #:effects (KEmitKvSpan LoadKBNode)
  (when (<= (bytes-cmp lo hi) 0)
    (kbnode-scan-kv-span-rec-paged root lo hi #f #t)))

(define-fn (kbtree-scan-kv-span [root : (Ref (Shared KBNode))]
                                [lo : (Ref Bytes)] [hi : (Ref Bytes)]) -> Unit
  #:effects (KTrackRange KEmitKvSpan)
  (handle
    (kbtree-scan-kv-span-paged root lo hi)
    [(LoadKBNode _p _t) (kbtree-empty)]))

(define-fn (kbtree-scan-kv-span-untracked [root : (Ref (Shared KBNode))]
                                          [lo : (Ref Bytes)] [hi : (Ref Bytes)]) -> Unit
  #:effects (KEmitKvSpan)
  (handle
    (kbtree-scan-kv-span-untracked-paged root lo hi)
    [(LoadKBNode _p _t) (kbtree-empty)]))

(define-fn (kbtree-scan-all-kv-span-untracked-paged [root : (Ref (Shared KBNode))]) -> Unit
  #:effects (KEmitKvSpan LoadKBNode)
  (let ([empty (bytes-empty)])
    (kbnode-scan-kv-span-rec-paged root empty empty #t #t)))

(define-fn (kbtree-scan-all-kv-span-paged [root : (Ref (Shared KBNode))]) -> Unit
  #:effects (KTrackRange KEmitKvSpan LoadKBNode)
  (let ([empty (bytes-empty)])
    (perform KTrackRange empty empty)
    (kbnode-scan-kv-span-rec-paged root empty empty #t #t)))

(define-fn (kbtree-scan-all-kv-span [root : (Ref (Shared KBNode))]) -> Unit
  #:effects (KTrackRange KEmitKvSpan)
  (handle
    (kbtree-scan-all-kv-span-paged root)
    [(LoadKBNode _p _t) (kbtree-empty)]))

(define-fn (kbtree-scan-all-kv-span-untracked [root : (Ref (Shared KBNode))]) -> Unit
  #:effects (KEmitKvSpan)
  (handle
    (kbtree-scan-all-kv-span-untracked-paged root)
    [(LoadKBNode _p _t) (kbtree-empty)]))

(define-fn (kbnode-scan-kv-span-cow-loaded [bn : (Ref KBNode)]
                                           [nc : (Ref (NodeCache KBNode))]
                                           [lo : (Ref Bytes)] [hi : (Ref Bytes)]
                                           [unbounded-hi : bool]) -> Unit
  #:effects (KEmitKvSpan LoadKBNode)
  (match bn
    [(KBLeaf lf)
     (let* ([n     (field lf count)]
            [start (if (and unbounded-hi (= (bytes-len lo) 0)) 0 (kleaf-find-pos-n lf n lo))])
       (with-view ([koffs lf -> key-offs array-slice]
                   [klens lf -> key-lens array-slice]
                   [voffs lf -> val-offs array-slice]
                   [vlens lf -> val-lens array-slice]
                   [kp    lf -> key-payload]
                   [vp    lf -> val-payload])
         (let ([kplen (bytes-len kp)]
               [vplen (bytes-len vp)])
           (loop ([i : u64 start]) #:invariant (<= i n)
             (when (< i n)
               (when (or unbounded-hi (<= (kleaf-cmp-key lf i hi) 0))
                 (let* ([koff (kmin-u64 (zext u64 (slice-ref koffs i)) kplen)]
                        [klen (kmin-u64 (zext u64 (slice-ref klens i)) (- kplen koff))]
                        [voff (kmin-u64 (zext u64 (slice-ref voffs i)) vplen)]
                        [vlen (kmin-u64 (zext u64 (slice-ref vlens i)) (- vplen voff))])
                   (bytes-prefetch vp (+ voff 128))
                   (perform KEmitKvSpan kp koff klen vp voff vlen))
                 (recur (+! i 1))))))))]
    [(KBInternal in)
     (let ([n (field in count)])
       (when (> n 0)
         (let ([c0 (if (and unbounded-hi (= (bytes-len lo) 0)) 0 (kinternal-find-child-n in n lo))])
           (with-view ([cs in -> children array-slice])
             (loop ([j : u64 c0]) #:invariant (<= j n)
               (when (< j n)
                 (let ([left-of-hi (or unbounded-hi (= j 0) (<= (kinternal-cmp-sep in (- j 1) hi) 0))])
                   (when left-of-hi
                     (with-view ([slot cs -> (slice-at j)])
                       (match slot
                         [(KBChildNone) (void)]
                         [(KBChildNode ch) (kbnode-scan-kv-span-cow-rec ch nc lo hi unbounded-hi)]
                         [(KBChildDisk pid txid _mv)
                          (when (> pid 0)
                            (kbnode-scan-kv-span-cow-disk pid txid nc lo hi unbounded-hi))]))
                     (recur (+ j 1))))))))))]
    [(KBOnDisk _p _t _c _m) (void)]))

(define-fn (kbnode-scan-kv-span-cow-disk [pid : u64] [txid : u64]
                                         [nc : (Ref (NodeCache KBNode))]
                                         [lo : (Ref Bytes)] [hi : (Ref Bytes)]
                                         [unbounded-hi : bool]) -> Unit
  #:effects (KEmitKvSpan LoadKBNode)
  (if (cow-node-single? pid)
      (node-cache-with-ref #:types (KBNode Unit) nc pid txid
        (lambda ([bn : (Ref KBNode)])
          (kbnode-scan-kv-span-cow-loaded bn nc lo hi unbounded-hi))
        (lambda ()
          (let ([loaded (perform LoadKBNode pid txid)])
            (with-view ([lbn loaded -> shared-deref])
              (kbnode-scan-kv-span-cow-loaded lbn nc lo hi unbounded-hi)))))
      (let ([loaded (perform LoadKBNode pid txid)])
        (with-view ([lbn loaded -> shared-deref])
          (kbnode-scan-kv-span-cow-loaded lbn nc lo hi unbounded-hi)))))

(define-fn (kbnode-scan-kv-span-cow-rec [root : (Ref (Shared KBNode))]
                                        [nc : (Ref (NodeCache KBNode))]
                                        [lo : (Ref Bytes)] [hi : (Ref Bytes)]
                                        [unbounded-hi : bool]) -> Unit
  #:effects (KEmitKvSpan LoadKBNode)
  (with-view ([bn root -> shared-deref])
    (match bn
      [(KBOnDisk pid txid _cnt _mv)
       (when (> pid 0)
         (kbnode-scan-kv-span-cow-disk pid txid nc lo hi unbounded-hi))]
      [_ (kbnode-scan-kv-span-cow-loaded bn nc lo hi unbounded-hi)])))

(define-fn (kbtree-scan-kv-span-untracked-cow-fast [root : (Ref (Shared KBNode))]
                                                   [nc : (Ref (NodeCache KBNode))]
                                                   [lo : (Ref Bytes)] [hi : (Ref Bytes)]) -> Unit
  #:effects (KEmitKvSpan LoadKBNode)
  (when (<= (bytes-cmp lo hi) 0)
    (kbnode-scan-kv-span-cow-rec root nc lo hi #f)))

(define-fn (kbtree-scan-all-kv-span-untracked-cow-fast [root : (Ref (Shared KBNode))]
                                                       [nc : (Ref (NodeCache KBNode))]) -> Unit
  #:effects (KEmitKvSpan LoadKBNode)
  (let ([empty (bytes-empty)])
    (kbnode-scan-kv-span-cow-rec root nc empty empty #t)))

(define-fn (kbtree-scan-all-paged [root : (Ref (Shared KBNode))]) -> Unit
  #:effects (KTrackRange KEmitKv LoadKBNode)
  (let ([lo (bytes-empty)]
        [hi (bytes-with-cap 4)])
    (bytes-push! hi #xFF)
    (bytes-push! hi #xFF)
    (bytes-push! hi #xFF)
    (bytes-push! hi #xFF)
    (perform KTrackRange lo hi)
    (kbnode-scan-all-rec-paged root #t)))

(define-fn (kbtree-scan-all [root : (Ref (Shared KBNode))]) -> Unit
  #:effects (KTrackRange KEmitKv)
  (handle
    (kbtree-scan-all-paged root)
    [(LoadKBNode _p _t) (kbtree-empty)]))

;; Descend directly to `lo` in O(log N) and return the FIRST entry with `lo <= key <= hi`
;; as `(KSomeEntry rowid (bytes-clone key))` (note: the matched key is placed in the `val`
;; slot of `KOptEntry`), or `(KNoEntry)` if the range is empty. Stops immediately without
;; scanning subsequent entries.
(define-fn (kbnode-first-in-range-rec-paged [root : (Ref (Shared KBNode))]
                                            [lo : (Ref Bytes)] [hi : (Ref Bytes)]
                                            [allow-load : bool]) -> KOptEntry
  #:effects (LoadKBNode)
  (with-view ([bn root -> shared-deref])
    (match bn
      [(KBLeaf lf)
       (let* ([n     (field lf count)]
              [start (kleaf-find-pos-n lf n lo)])
         (if (and (< start n) (<= (kleaf-cmp-key lf start hi) 0))
             (KSomeEntry (kleaf-get-rowid lf start) (kleaf-clone-key lf start))
             (KNoEntry)))]
      [(KBInternal in)
       (let ([n (field in count)])
         (if (= n 0)
             (KNoEntry)
             (let ([c0 (kinternal-find-child-n in n lo)])
               (with-view ([cs in -> children array-slice])
                 (loop ([j : u64 c0]) #:invariant (<= j n)
                   (if (< j n)
                       (let ([left-of-hi (or (= j 0) (<= (kinternal-cmp-sep in (- j 1) hi) 0))])
                         (if left-of-hi
                             (let ([res
                                    (with-view ([slot cs -> (slice-at j)])
                                      (match slot
                                        [(KBChildNone) (KNoEntry)]
                                        [(KBChildNode ch) (kbnode-first-in-range-rec-paged ch lo hi #t)]
                                        [(KBChildDisk pid txid _mv)
                                         (if (> pid 0)
                                             (let ([loaded (perform LoadKBNode pid txid)])
                                               (kbnode-first-in-range-rec-paged loaded lo hi #f))
                                             (KNoEntry))]))])
                               (match res
                                 [(KSomeEntry rid k) (KSomeEntry rid k)]
                                 [(KNoEntry) (recur (+ j 1))]))
                             (KNoEntry)))
                       (KNoEntry)))))))]
      [(KBOnDisk pid txid _cnt _mv)
       (if (and allow-load (> pid 0))
           (let ([loaded (perform LoadKBNode pid txid)])
             (kbnode-first-in-range-rec-paged loaded lo hi #f))
           (KNoEntry))])))

(define-fn (kbtree-first-in-range-paged [node : (Ref (Shared KBNode))]
                                        [lo : (Ref Bytes)] [hi : (Ref Bytes)]) -> KOptEntry
  #:effects (LoadKBNode)
  (if (> (bytes-cmp lo hi) 0)
      (KNoEntry)
      (kbnode-first-in-range-rec-paged node lo hi #t)))

(define-fn (kbtree-first-in-range [node : (Ref (Shared KBNode))]
                                  [lo : (Ref Bytes)] [hi : (Ref Bytes)]) -> KOptEntry
  (handle
    (kbtree-first-in-range-paged node lo hi)
    [(LoadKBNode _p _t) (kbtree-empty)]))

;; Zero-refcount EBR first-in-range lookup through `NodeCache KBNode`.
(define-fn (kbnode-first-in-range-cow-loaded [bn : (Ref KBNode)]
                                             [nc : (Ref (NodeCache KBNode))]
                                             [lo : (Ref Bytes)] [hi : (Ref Bytes)]) -> KOptEntry
  #:effects (LoadKBNode)
  (match bn
    [(KBLeaf lf)
     (let* ([n     (field lf count)]
            [start (kleaf-find-pos-n lf n lo)])
       (if (and (< start n) (<= (kleaf-cmp-key lf start hi) 0))
           (KSomeEntry (kleaf-get-rowid lf start) (kleaf-clone-key lf start))
           (KNoEntry)))]
    [(KBInternal in)
     (let ([n (field in count)])
       (if (= n 0)
           (KNoEntry)
           (let ([c0 (kinternal-find-child-n in n lo)])
             (with-view ([cs in -> children array-slice])
               (loop ([j : u64 c0]) #:invariant (<= j n)
                 (if (< j n)
                     (let ([left-of-hi (or (= j 0) (<= (kinternal-cmp-sep in (- j 1) hi) 0))])
                       (if left-of-hi
                           (let ([res
                                  (with-view ([slot cs -> (slice-at j)])
                                    (match slot
                                      [(KBChildNone) (KNoEntry)]
                                      [(KBChildNode ch) (kbnode-first-in-range-cow-rec ch nc lo hi)]
                                      [(KBChildDisk pid txid _mv)
                                       (if (> pid 0)
                                           (kbnode-first-in-range-cow-disk pid txid nc lo hi)
                                           (KNoEntry))]))])
                             (match res
                               [(KSomeEntry rid k) (KSomeEntry rid k)]
                               [(KNoEntry) (recur (+ j 1))]))
                           (KNoEntry)))
                     (KNoEntry)))))))]
    [(KBOnDisk _p _t _c _m) (KNoEntry)]))

(define-fn (kbnode-first-in-range-cow-disk [pid : u64] [txid : u64]
                                           [nc : (Ref (NodeCache KBNode))]
                                           [lo : (Ref Bytes)] [hi : (Ref Bytes)]) -> KOptEntry
  #:effects (LoadKBNode)
  (if (cow-node-single? pid)
      (node-cache-with-ref #:types (KBNode KOptEntry) nc pid txid
        (lambda ([bn : (Ref KBNode)])
          (kbnode-first-in-range-cow-loaded bn nc lo hi))
        (lambda ()
          (let ([loaded (perform LoadKBNode pid txid)])
            (with-view ([lbn loaded -> shared-deref])
              (kbnode-first-in-range-cow-loaded lbn nc lo hi)))))
      (let ([loaded (perform LoadKBNode pid txid)])
        (with-view ([lbn loaded -> shared-deref])
          (kbnode-first-in-range-cow-loaded lbn nc lo hi)))))

(define-fn (kbnode-first-in-range-cow-rec [node : (Ref (Shared KBNode))]
                                          [nc : (Ref (NodeCache KBNode))]
                                          [lo : (Ref Bytes)] [hi : (Ref Bytes)]) -> KOptEntry
  #:effects (LoadKBNode)
  (with-view ([bn node -> shared-deref])
    (match bn
      [(KBOnDisk pid txid _cnt _mv)
       (if (> pid 0)
           (kbnode-first-in-range-cow-disk pid txid nc lo hi)
           (KNoEntry))]
      [_ (kbnode-first-in-range-cow-loaded bn nc lo hi)])))

(define-fn (kbtree-first-in-range-cow-fast [node : (Ref (Shared KBNode))]
                                           [nc : (Ref (NodeCache KBNode))]
                                           [lo : (Ref Bytes)] [hi : (Ref Bytes)]) -> KOptEntry
  #:effects (LoadKBNode)
  (if (> (bytes-cmp lo hi) 0)
      (KNoEntry)
      (kbnode-first-in-range-cow-rec node nc lo hi)))

;; ============================================================================
;; O(log N) Rank, Exact Range Count, k-th Element & Offset-Jumping Range Scan
;; ============================================================================

;; Exact count of entries in `node` whose key is strictly `< key` (ZERO sibling derefs!).
(define-fn (kbnode-rank-lt-rec-paged [node : (Ref (Shared KBNode))] [key : (Ref Bytes)]
                                     [allow-load : bool]) -> u64
  #:effects (LoadKBNode)
  (with-view ([bn node -> shared-deref])
    (match bn
      [(KBLeaf lf)
       (let ([n (field lf count)])
         (kleaf-find-pos-n lf n key))]
      [(KBInternal in)
       (let ([n (field in count)])
         (if (= n 0)
             0
             (let* ([ci   (kinternal-find-child-n in n key)]
                    [left (kinternal-sum-child-counts in ci)]
                    [sub : u64
                     (with-view ([slot in -> children array-slice (slice-at ci)])
                       (match slot
                         [(KBChildNone) 0]
                         [(KBChildNode ch) (kbnode-rank-lt-rec-paged ch key #t)]
                         [(KBChildDisk pid txid _mv)
                          (if (> pid 0)
                              (let ([loaded (perform LoadKBNode pid txid)])
                                (kbnode-rank-lt-rec-paged loaded key #f))
                              0)]))])
               (+ left sub))))]
      [(KBOnDisk pid txid _cnt _mv)
       (if (and allow-load (> pid 0))
           (let ([loaded (perform LoadKBNode pid txid)])
             (kbnode-rank-lt-rec-paged loaded key #f))
           0)])))

(define-fn (kbtree-rank-lt-paged [node : (Ref (Shared KBNode))] [key : (Ref Bytes)]) -> u64
  #:effects (LoadKBNode)
  (kbnode-rank-lt-rec-paged node key #t))

(define-fn (kbtree-rank-lt [node : (Ref (Shared KBNode))] [key : (Ref Bytes)]) -> u64
  (handle
    (kbtree-rank-lt-paged node key)
    [(LoadKBNode _p _t) (kbtree-empty)]))

;; Exact count of entries in `node` whose key is `<= key` (ZERO sibling derefs!).
(define-fn (kbnode-rank-le-rec-paged [node : (Ref (Shared KBNode))] [key : (Ref Bytes)]
                                     [allow-load : bool]) -> u64
  #:effects (LoadKBNode)
  (with-view ([bn node -> shared-deref])
    (match bn
      [(KBLeaf lf)
       (let* ([n   (field lf count)]
              [idx (kleaf-find-pos-n lf n key)])
         (if (and (< idx n) (= (kleaf-cmp-key lf idx key) 0))
             (+ idx 1)
             idx))]
      [(KBInternal in)
       (let ([n (field in count)])
         (if (= n 0)
             0
             (let* ([ci   (kinternal-find-child-n in n key)]
                    [left (kinternal-sum-child-counts in ci)]
                    [sub : u64
                     (with-view ([slot in -> children array-slice (slice-at ci)])
                       (match slot
                         [(KBChildNone) 0]
                         [(KBChildNode ch) (kbnode-rank-le-rec-paged ch key #t)]
                         [(KBChildDisk pid txid _mv)
                          (if (> pid 0)
                              (let ([loaded (perform LoadKBNode pid txid)])
                                (kbnode-rank-le-rec-paged loaded key #f))
                              0)]))])
               (+ left sub))))]
      [(KBOnDisk pid txid _cnt _mv)
       (if (and allow-load (> pid 0))
           (let ([loaded (perform LoadKBNode pid txid)])
             (kbnode-rank-le-rec-paged loaded key #f))
           0)])))

(define-fn (kbtree-rank-le-paged [node : (Ref (Shared KBNode))] [key : (Ref Bytes)]) -> u64
  #:effects (LoadKBNode)
  (kbnode-rank-le-rec-paged node key #t))

(define-fn (kbtree-rank-le [node : (Ref (Shared KBNode))] [key : (Ref Bytes)]) -> u64
  (handle
    (kbtree-rank-le-paged node key)
    [(LoadKBNode _p _t) (kbtree-empty)]))

;; Exact count of entries with `lo <= key <= hi` in O(log N).
(define-fn (kbtree-count-range-paged [node : (Ref (Shared KBNode))]
                                     [lo : (Ref Bytes)] [hi : (Ref Bytes)]) -> u64
  #:effects (LoadKBNode)
  (if (> (bytes-cmp lo hi) 0)
      0
      (let ([r-hi (kbtree-rank-le-paged node hi)]
            [r-lo (kbtree-rank-lt-paged node lo)])
        (if (>= r-hi r-lo) (- r-hi r-lo) 0))))

(define-fn (kbtree-count-range [node : (Ref (Shared KBNode))]
                               [lo : (Ref Bytes)] [hi : (Ref Bytes)]) -> u64
  (handle
    (kbtree-count-range-paged node lo hi)
    [(LoadKBNode _p _t) (kbtree-empty)]))

;; Descend via `child-counts` (ZERO sibling derefs!) and emit the 0-based `k`-th entry.
(define-fn (kbnode-nth-span-rec-paged [node : (Ref (Shared KBNode))] [k : u64]
                                      [allow-load : bool]) -> bool
  #:effects (KEmitKeySpan LoadKBNode)
  (with-view ([bn node -> shared-deref])
    (match bn
      [(KBLeaf lf)
       (let ([n (field lf count)])
         (if (>= k n)
             #f
             (with-view ([koffs lf -> key-offs array-slice]
                         [klens lf -> key-lens array-slice]
                         [rids  lf -> rowids array-slice]
                         [kp    lf -> key-payload])
               (let* ([kplen    (bytes-len kp)]
                      [off      (zext u64 (slice-ref koffs k))]
                      [len      (zext u64 (slice-ref klens k))]
                      [safe-off (if (<= off kplen) off kplen)]
                      [avail    (- kplen safe-off)]
                      [safe-len (if (<= len avail) len avail)])
                 (perform KEmitKeySpan kp safe-off safe-len (slice-ref rids k))
                 #t))))]
      [(KBInternal in)
       (let ([n (field in count)])
         (with-view ([ccs in -> child-counts]
                     [cs  in -> children array-slice])
           (loop ([i : u64 0] [rem : u64 k]) #:invariant (<= i n)
             (if (< i n)
                 (let ([cc (array-ref ccs i)])
                   (if (< rem cc)
                       (with-view ([slot cs -> (slice-at i)])
                         (match slot
                           [(KBChildNone) #f]
                           [(KBChildNode ch) (kbnode-nth-span-rec-paged ch rem #t)]
                           [(KBChildDisk pid txid _mv)
                            (if (> pid 0)
                                (let ([loaded (perform LoadKBNode pid txid)])
                                  (kbnode-nth-span-rec-paged loaded rem #f))
                                #f)]))
                       (recur (+ i 1) (- rem cc))))
                 #f))))]
      [(KBOnDisk pid txid _cnt _mv)
       (if (and allow-load (> pid 0))
           (let ([loaded (perform LoadKBNode pid txid)])
             (kbnode-nth-span-rec-paged loaded k #f))
           #f)])))

(define-fn (kbtree-nth-span-paged [node : (Ref (Shared KBNode))] [k : u64]) -> bool
  #:effects (KEmitKeySpan LoadKBNode)
  (if (>= k (kbnode-count node))
      #f
      (kbnode-nth-span-rec-paged node k #t)))

(define-fn (kbtree-nth-span [node : (Ref (Shared KBNode))] [k : u64]) -> bool
  #:effects (KEmitKeySpan)
  (handle
    (kbtree-nth-span-paged node k)
    [(LoadKBNode _p _t) (kbtree-empty)]))

(define-fn (kbnode-nth-kv-span-rec-paged [node : (Ref (Shared KBNode))] [k : u64]
                                         [allow-load : bool]) -> bool
  #:effects (KEmitKvSpan LoadKBNode)
  (with-view ([bn node -> shared-deref])
    (match bn
      [(KBLeaf lf)
       (let ([n (field lf count)])
         (if (>= k n)
             #f
             (with-view ([koffs lf -> key-offs array-slice]
                         [klens lf -> key-lens array-slice]
                         [voffs lf -> val-offs array-slice]
                         [vlens lf -> val-lens array-slice]
                         [kp    lf -> key-payload]
                         [vp    lf -> val-payload])
               (let* ([kplen (bytes-len kp)]
                      [vplen (bytes-len vp)]
                      [koff  (kmin-u64 (zext u64 (slice-ref koffs k)) kplen)]
                      [klen  (kmin-u64 (zext u64 (slice-ref klens k)) (- kplen koff))]
                      [voff  (kmin-u64 (zext u64 (slice-ref voffs k)) vplen)]
                      [vlen  (kmin-u64 (zext u64 (slice-ref vlens k)) (- vplen voff))])
                 (perform KEmitKvSpan kp koff klen vp voff vlen)
                 #t))))]
      [(KBInternal in)
       (let ([n (field in count)])
         (with-view ([ccs in -> child-counts]
                     [cs  in -> children array-slice])
           (loop ([i : u64 0] [rem : u64 k]) #:invariant (<= i n)
             (if (< i n)
                 (let ([cc (array-ref ccs i)])
                   (if (< rem cc)
                       (with-view ([slot cs -> (slice-at i)])
                         (match slot
                           [(KBChildNone) #f]
                           [(KBChildNode ch) (kbnode-nth-kv-span-rec-paged ch rem #t)]
                           [(KBChildDisk pid txid _mv)
                            (if (> pid 0)
                                (let ([loaded (perform LoadKBNode pid txid)])
                                  (kbnode-nth-kv-span-rec-paged loaded rem #f))
                                #f)]))
                       (recur (+ i 1) (- rem cc))))
                 #f))))]
      [(KBOnDisk pid txid _cnt _mv)
       (if (and allow-load (> pid 0))
           (let ([loaded (perform LoadKBNode pid txid)])
             (kbnode-nth-kv-span-rec-paged loaded k #f))
           #f)])))

(define-fn (kbtree-nth-kv-span-paged [node : (Ref (Shared KBNode))] [k : u64]) -> bool
  #:effects (KEmitKvSpan LoadKBNode)
  (if (>= k (kbnode-count node))
      #f
      (kbnode-nth-kv-span-rec-paged node k #t)))

(define-fn (kbtree-nth-kv-span [node : (Ref (Shared KBNode))] [k : u64]) -> bool
  #:effects (KEmitKvSpan)
  (handle
    (kbtree-nth-kv-span-paged node k)
    [(LoadKBNode _p _t) (kbtree-empty)]))

;; Emit up to `want` entries starting at 0-based rank `skip` in O(log N + want),
;; skipping entire subtrees with `cur-skip >= child-counts[ci]` without touching child pointers.
(define-fn (kbtree-emit-rank-slice-paged [node : (Ref (Shared KBNode))]
                                         [skip : u64] [want : u64]
                                         [allow-load : bool]) -> u64
  #:effects (KEmitKeyBlock LoadKBNode)
  (if (= want 0)
      0
      (with-view ([bn node -> shared-deref])
        (match bn
          [(KBLeaf lf)
           (let ([n (field lf count)])
             (if (>= skip n)
                 0
                 (let* ([avail (- n skip)]
                        [take  (kmin-u64 want avail)]
                        [end   (+ skip take)])
                   (perform KEmitKeyBlock lf skip end)
                   take)))]
          [(KBInternal in)
           (let ([n (field in count)])
             (with-view ([ccs in -> child-counts]
                         [cs  in -> children array-slice])
               (loop ([ci : u64 0] [cur-skip : u64 skip] [rem-want : u64 want])
                 #:invariant (and (<= ci n) (<= rem-want want))
                 (if (or (>= ci n) (= rem-want 0))
                     (- want rem-want)
                     (let ([cc (array-ref ccs ci)])
                       (if (>= cur-skip cc)
                           (recur (+ ci 1) (- cur-skip cc) rem-want)
                           (let ([got : u64
                                  (with-view ([slot cs -> (slice-at ci)])
                                    (match slot
                                      [(KBChildNone) 0]
                                      [(KBChildNode ch)
                                       (kbtree-emit-rank-slice-paged ch cur-skip rem-want #t)]
                                      [(KBChildDisk pid txid _mv)
                                       (if (> pid 0)
                                           (let ([loaded (perform LoadKBNode pid txid)])
                                             (kbtree-emit-rank-slice-paged loaded cur-skip rem-want #f))
                                           0)]))])
                             (if (> rem-want got)
                                 (recur (+ ci 1) 0 (- rem-want got))
                                 want))))))))]
          [(KBOnDisk pid txid _cnt _mv)
           (if (and allow-load (> pid 0))
               (let ([loaded (perform LoadKBNode pid txid)])
                 (kbtree-emit-rank-slice-paged loaded skip want #f))
               0)]))))

;; Emit entries with `lo <= key <= hi` in ascending byte order via `KEmitKeyBlock`,
;; skipping the first `offset` matches in O(log N) via `child-counts` and emitting at most `limit`.
(define-fn (kbtree-scan-key-blocks-paged [node : (Ref (Shared KBNode))]
                                         [lo : (Ref Bytes)] [hi : (Ref Bytes)]
                                         [offset : u64] [limit : u64]) -> u64
  #:effects (KEmitKeyBlock LoadKBNode)
  (if (or (> (bytes-cmp lo hi) 0) (= limit 0))
      0
      (let ([r-lo (kbtree-rank-lt-paged node lo)]
            [r-hi (kbtree-rank-le-paged node hi)])
        (if (<= r-hi r-lo)
            0
            (let ([range-cnt (- r-hi r-lo)])
              (if (>= offset range-cnt)
                  0
                  (let ([start-rank (+ r-lo offset)]
                        [to-emit    (kmin-u64 limit (- range-cnt offset))])
                    (kbtree-emit-rank-slice-paged node start-rank to-emit #t))))))))

(define-fn (kbtree-scan-range-offset-span-paged [node : (Ref (Shared KBNode))]
                                                [lo : (Ref Bytes)] [hi : (Ref Bytes)]
                                                [offset : u64] [limit : u64]) -> u64
  #:effects (KEmitKeySpan LoadKBNode)
  (handle
    (kbtree-scan-key-blocks-paged node lo hi offset limit)
    [(KEmitKeyBlock lf start end)
     (with-view ([koffs lf -> key-offs array-slice] [klens lf -> key-lens array-slice]
                 [rids lf -> rowids array-slice] [kp lf -> key-payload])
       (let ([kplen (bytes-len kp)] [n (clamp64 end)])
         (loop ([i : u64 start])
           (when (< i n)
             (let* ([off (kmin-u64 (zext u64 (slice-ref koffs i)) kplen)]
                    [len (kmin-u64 (zext u64 (slice-ref klens i)) (- kplen off))])
               (bytes-prefetch kp (+ off 128))
               (perform KEmitKeySpan kp off len (slice-ref rids i)))
             (recur (+! i 1))))))]))

(define-fn (kbtree-scan-range-offset-span [node : (Ref (Shared KBNode))]
                                          [lo : (Ref Bytes)] [hi : (Ref Bytes)]
                                          [offset : u64] [limit : u64]) -> u64
  #:effects (KEmitKeySpan)
  (handle
    (kbtree-scan-range-offset-span-paged node lo hi offset limit)
    [(LoadKBNode _p _t) (kbtree-empty)]))

(define-fn (kleaf-emit-block-kv-asc [lf : (Ref KLeafNode)] [start : u64] [end : u64]) -> Unit
  #:effects (KEmitKvSpan)
  (with-view ([koffs lf -> key-offs array-slice] [klens lf -> key-lens array-slice]
              [voffs lf -> val-offs array-slice] [vlens lf -> val-lens array-slice]
              [kp lf -> key-payload] [vp lf -> val-payload])
    (let ([kplen (bytes-len kp)] [vplen (bytes-len vp)] [n (clamp64 end)])
      (loop ([i : u64 start])
        (when (< i n)
          (let* ([koff (kmin-u64 (zext u64 (slice-ref koffs i)) kplen)]
                 [klen (kmin-u64 (zext u64 (slice-ref klens i)) (- kplen koff))]
                 [voff (kmin-u64 (zext u64 (slice-ref voffs i)) vplen)]
                 [vlen (kmin-u64 (zext u64 (slice-ref vlens i)) (- vplen voff))])
            (bytes-prefetch vp (+ voff 128))
            (perform KEmitKvSpan kp koff klen vp voff vlen))
          (recur (+! i 1)))))))

(define-fn (kbtree-scan-kv-offset-span-paged [node : (Ref (Shared KBNode))]
                                             [lo : (Ref Bytes)] [hi : (Ref Bytes)]
                                             [offset : u64] [limit : u64]) -> u64
  #:effects (KEmitKvSpan LoadKBNode)
  (handle
    (kbtree-scan-key-blocks-paged node lo hi offset limit)
    [(KEmitKeyBlock lf start end)
     (kleaf-emit-block-kv-asc lf start end)]))

(define-fn (kbtree-scan-kv-offset-span [node : (Ref (Shared KBNode))]
                                       [lo : (Ref Bytes)] [hi : (Ref Bytes)]
                                       [offset : u64] [limit : u64]) -> u64
  #:effects (KEmitKvSpan)
  (handle
    (kbtree-scan-kv-offset-span-paged node lo hi offset limit)
    [(LoadKBNode _p _t) (kbtree-empty)]))

(define-fn (kbtree-scan-all-kv-offset-span-paged [node : (Ref (Shared KBNode))]
                                                 [offset : u64] [limit : u64]) -> u64
  #:effects (KEmitKvSpan LoadKBNode)
  (let ([total (kbnode-count node)])
    (if (or (= limit 0) (>= offset total))
        0
        (let ([to-emit (kmin-u64 limit (- total offset))])
          (handle
            (kbtree-emit-rank-slice-paged node offset to-emit #t)
            [(KEmitKeyBlock lf start end)
             (kleaf-emit-block-kv-asc lf start end)])))))

(define-fn (kbtree-scan-all-kv-offset-span [node : (Ref (Shared KBNode))]
                                           [offset : u64] [limit : u64]) -> u64
  #:effects (KEmitKvSpan)
  (handle
    (kbtree-scan-all-kv-offset-span-paged node offset limit)
    [(LoadKBNode _p _t) (kbtree-empty)]))

;; Emit up to `want` entries in DESCENDING order starting at 0-based right-rank `skip-r`
;; (0 = rightmost/largest entry in `node`), navigating purely via `child-counts` in
;; O(log N + want) with ZERO dereferences of skipped subtrees.
(define-fn (kbtree-emit-rank-slice-from-right-paged [node : (Ref (Shared KBNode))]
                                                    [skip-r : u64] [want : u64]
                                                    [allow-load : bool]) -> u64
  #:effects (KEmitKeySpan LoadKBNode)
  (if (= want 0)
      0
      (with-view ([bn node -> shared-deref])
        (match bn
          [(KBLeaf lf)
           (let ([n (field lf count)])
             (if (>= skip-r n)
                 0
                 (let* ([avail    (- n skip-r)]
                        [take     (kmin-u64 want avail)]
                        [end-excl avail]
                        [start    (- end-excl take)])
                   (with-view ([koffs lf -> key-offs array-slice]
                               [klens lf -> key-lens array-slice]
                               [rids  lf -> rowids array-slice]
                               [kp    lf -> key-payload])
                     (let ([kplen (bytes-len kp)])
                       (loop ([cur : u64 end-excl]) #:invariant (and (>= cur start) (<= cur end-excl))
                         (when (> cur start)
                           (let* ([i        (- cur 1)]
                                  [off      (zext u64 (slice-ref koffs i))]
                                  [len      (zext u64 (slice-ref klens i))]
                                  [safe-off (if (<= off kplen) off kplen)]
                                  [avail-b  (- kplen safe-off)]
                                  [safe-len (if (<= len avail-b) len avail-b)])
                             (when (>= safe-off 128)
                               (bytes-prefetch kp (- safe-off 128)))
                             (perform KEmitKeySpan kp safe-off safe-len (slice-ref rids i))
                             (recur i))))))
                   take)))]
          [(KBInternal in)
           (let ([n (field in count)])
             (with-view ([ccs in -> child-counts]
                         [cs  in -> children array-slice])
               (loop ([rem-ch : u64 n] [cur-skip-r : u64 skip-r] [rem-want : u64 want])
                 #:invariant (and (<= rem-ch n) (<= rem-want want))
                 (if (or (= rem-ch 0) (= rem-want 0))
                     (- want rem-want)
                     (let* ([ci (- rem-ch 1)]
                            [cc (array-ref ccs ci)])
                       (if (>= cur-skip-r cc)
                           ;; O(1) skip of entire right subtree — ZERO child dereference!
                           (recur ci (- cur-skip-r cc) rem-want)
                           (let* ([avail (- cc cur-skip-r)]
                                  [take  (kmin-u64 rem-want avail)]
                                  [got : u64
                                   (with-view ([slot cs -> (slice-at ci)])
                                     (match slot
                                       [(KBChildNone) 0]
                                       [(KBChildNode ch)
                                        (kbtree-emit-rank-slice-from-right-paged ch cur-skip-r take #t)]
                                       [(KBChildDisk pid txid _mv)
                                        (if (> pid 0)
                                            (let ([loaded (perform LoadKBNode pid txid)])
                                              (kbtree-emit-rank-slice-from-right-paged loaded cur-skip-r take #f))
                                            0)]))])
                             (if (> rem-want got)
                                 (recur ci 0 (- rem-want got))
                                 want))))))))]
          [(KBOnDisk pid txid _cnt _mv)
           (if (and allow-load (> pid 0))
               (let ([loaded (perform LoadKBNode pid txid)])
                 (kbtree-emit-rank-slice-from-right-paged loaded skip-r want #f))
               0)]))))

;; Emit entries with `lo <= key <= hi` in DESCENDING byte order via `KEmitKeySpan`,
;; skipping the first `offset` highest matches in O(log N) via `child-counts` and emitting at most `limit`.
(define-fn (kbtree-scan-range-offset-desc-span-paged [node : (Ref (Shared KBNode))]
                                                     [lo : (Ref Bytes)] [hi : (Ref Bytes)]
                                                     [offset : u64] [limit : u64]) -> u64
  #:effects (KEmitKeySpan LoadKBNode)
  (if (or (> (bytes-cmp lo hi) 0) (= limit 0))
      0
      (let ([total (kbnode-count node)]
            [r-lo  (kbtree-rank-lt-paged node lo)]
            [r-hi  (kbtree-rank-le-paged node hi)])
        (if (<= r-hi r-lo)
            0
            (let ([range-cnt (- r-hi r-lo)])
              (if (>= offset range-cnt)
                  0
                  (let* ([right-tail (if (>= total r-hi) (- total r-hi) 0)]
                         [skip-r     (+ right-tail offset)]
                         [to-emit    (kmin-u64 limit (- range-cnt offset))])
                    (kbtree-emit-rank-slice-from-right-paged node skip-r to-emit #t))))))))

(define-fn (kbtree-scan-range-offset-desc-span [node : (Ref (Shared KBNode))]
                                               [lo : (Ref Bytes)] [hi : (Ref Bytes)]
                                               [offset : u64] [limit : u64]) -> u64
  #:effects (KEmitKeySpan)
  (handle
    (kbtree-scan-range-offset-desc-span-paged node lo hi offset limit)
    [(LoadKBNode _p _t) (kbtree-empty)]))

;; O(log N) range-edge lookup: emits either the smallest (`want-last = #f`, powers MIN & next-key-ge)
;; or largest (`want-last = #t`, powers MAX) entry with `lo <= key <= hi` via `KEmitKeySpan`.
;; Returns `#t` if an entry was found, `#f` if the range is empty.
(define-fn (kbtree-range-edge-span-paged [node : (Ref (Shared KBNode))]
                                         [lo : (Ref Bytes)] [hi : (Ref Bytes)]
                                         [want-last : bool]) -> bool
  #:effects (KEmitKeySpan LoadKBNode)
  (if (> (bytes-cmp lo hi) 0)
      #f
      (let ([r-lo (kbtree-rank-lt-paged node lo)]
            [r-hi (kbtree-rank-le-paged node hi)])
        (if (<= r-hi r-lo)
            #f
            (if want-last
                (kbtree-nth-span-paged node (- r-hi 1))
                (kbtree-nth-span-paged node r-lo))))))

(define-fn (kbtree-emit-rank-blocks-from-right-paged [node : (Ref (Shared KBNode))]
                                                     [skip-r : u64] [want : u64]
                                                     [allow-load : bool]) -> u64
  #:effects (KEmitKeyBlock LoadKBNode)
  (if (= want 0)
      0
      (with-view ([bn node -> shared-deref])
        (match bn
          [(KBLeaf lf)
           (let ([n (field lf count)])
             (if (>= skip-r n)
                 0
                 (let* ([avail    (- n skip-r)]
                        [take     (kmin-u64 want avail)]
                        [end-excl avail]
                        [start    (- end-excl take)])
                   (perform KEmitKeyBlock lf start end-excl)
                   take)))]
          [(KBInternal in)
           (let ([n (field in count)])
             (with-view ([ccs in -> child-counts]
                         [cs  in -> children array-slice])
               (loop ([rem-ch : u64 n] [cur-skip-r : u64 skip-r] [rem-want : u64 want])
                 #:invariant (and (<= rem-ch n) (<= rem-want want))
                 (if (or (= rem-ch 0) (= rem-want 0))
                     (- want rem-want)
                     (let* ([ci (- rem-ch 1)]
                            [cc (array-ref ccs ci)])
                       (if (>= cur-skip-r cc)
                           (recur ci (- cur-skip-r cc) rem-want)
                           (let* ([avail (- cc cur-skip-r)]
                                  [take  (kmin-u64 rem-want avail)]
                                  [got : u64
                                   (with-view ([slot cs -> (slice-at ci)])
                                     (match slot
                                       [(KBChildNone) 0]
                                       [(KBChildNode ch)
                                        (kbtree-emit-rank-blocks-from-right-paged ch cur-skip-r take #t)]
                                       [(KBChildDisk pid txid _mv)
                                        (if (> pid 0)
                                            (let ([loaded (perform LoadKBNode pid txid)])
                                              (kbtree-emit-rank-blocks-from-right-paged loaded cur-skip-r take #f))
                                            0)]))])
                             (if (> rem-want got)
                                 (recur ci 0 (- rem-want got))
                                 want))))))))]
          [(KBOnDisk pid txid _cnt _mv)
           (if (and allow-load (> pid 0))
               (let ([loaded (perform LoadKBNode pid txid)])
                 (kbtree-emit-rank-blocks-from-right-paged loaded skip-r want #f))
               0)]))))

(define-fn (kleaf-emit-block-kv-desc [lf : (Ref KLeafNode)] [start : u64] [end-excl : u64]) -> Unit
  #:effects (KEmitKvSpan)
  (with-view ([koffs lf -> key-offs array-slice] [klens lf -> key-lens array-slice]
              [voffs lf -> val-offs array-slice] [vlens lf -> val-lens array-slice]
              [kp lf -> key-payload] [vp lf -> val-payload])
    (let ([kplen (bytes-len kp)] [vplen (bytes-len vp)] [e (clamp64 end-excl)])
      (loop ([cur : u64 e]) #:invariant (<= cur e)
        (when (> cur start)
          (let* ([i    (- cur 1)]
                 [koff (kmin-u64 (zext u64 (slice-ref koffs i)) kplen)]
                 [klen (kmin-u64 (zext u64 (slice-ref klens i)) (- kplen koff))]
                 [voff (kmin-u64 (zext u64 (slice-ref voffs i)) vplen)]
                 [vlen (kmin-u64 (zext u64 (slice-ref vlens i)) (- vplen voff))])
            (when (>= voff 128) (bytes-prefetch vp (- voff 128)))
            (perform KEmitKvSpan kp koff klen vp voff vlen)
            (recur i)))))))

(define-fn (kbtree-scan-kv-offset-desc-span-paged [node : (Ref (Shared KBNode))]
                                                  [lo : (Ref Bytes)] [hi : (Ref Bytes)]
                                                  [offset : u64] [limit : u64]) -> u64
  #:effects (KEmitKvSpan LoadKBNode)
  (if (or (> (bytes-cmp lo hi) 0) (= limit 0))
      0
      (let ([total (kbnode-count node)]
            [r-lo  (kbtree-rank-lt-paged node lo)]
            [r-hi  (kbtree-rank-le-paged node hi)])
        (if (<= r-hi r-lo)
            0
            (let ([range-cnt (- r-hi r-lo)])
              (if (>= offset range-cnt)
                  0
                  (let* ([right-tail (if (>= total r-hi) (- total r-hi) 0)]
                         [skip-r     (+ right-tail offset)]
                         [to-emit    (kmin-u64 limit (- range-cnt offset))])
                    (handle
                      (kbtree-emit-rank-blocks-from-right-paged node skip-r to-emit #t)
                      [(KEmitKeyBlock lf start end-excl)
                       (kleaf-emit-block-kv-desc lf start end-excl)]))))))))

(define-fn (kbtree-scan-kv-offset-desc-span [node : (Ref (Shared KBNode))]
                                            [lo : (Ref Bytes)] [hi : (Ref Bytes)]
                                            [offset : u64] [limit : u64]) -> u64
  #:effects (KEmitKvSpan)
  (handle
    (kbtree-scan-kv-offset-desc-span-paged node lo hi offset limit)
    [(LoadKBNode _p _t) (kbtree-empty)]))

(define-fn (kbtree-scan-all-kv-offset-desc-span-paged [node : (Ref (Shared KBNode))]
                                                      [offset : u64] [limit : u64]) -> u64
  #:effects (KEmitKvSpan LoadKBNode)
  (let ([total (kbnode-count node)])
    (if (or (= limit 0) (>= offset total))
        0
        (let ([to-emit (kmin-u64 limit (- total offset))])
          (handle
            (kbtree-emit-rank-blocks-from-right-paged node offset to-emit #t)
            [(KEmitKeyBlock lf start end-excl)
             (kleaf-emit-block-kv-desc lf start end-excl)])))))

(define-fn (kbtree-scan-all-kv-offset-desc-span [node : (Ref (Shared KBNode))]
                                                [offset : u64] [limit : u64]) -> u64
  #:effects (KEmitKvSpan)
  (handle
    (kbtree-scan-all-kv-offset-desc-span-paged node offset limit)
    [(LoadKBNode _p _t) (kbtree-empty)]))

(define-fn (kbtree-range-edge-span [node : (Ref (Shared KBNode))]
                                   [lo : (Ref Bytes)] [hi : (Ref Bytes)]
                                   [want-last : bool]) -> bool
  #:effects (KEmitKeySpan)
  (handle
    (kbtree-range-edge-span-paged node lo hi want-last)
    [(LoadKBNode _p _t) (kbtree-empty)]))

(define-fn (kbtree-range-edge-kv-span-paged [node : (Ref (Shared KBNode))]
                                            [lo : (Ref Bytes)] [hi : (Ref Bytes)]
                                            [want-last : bool]) -> bool
  #:effects (KEmitKvSpan LoadKBNode)
  (if (> (bytes-cmp lo hi) 0)
      #f
      (let ([r-lo (kbtree-rank-lt-paged node lo)]
            [r-hi (kbtree-rank-le-paged node hi)])
        (if (<= r-hi r-lo)
            #f
            (if want-last
                (kbtree-nth-kv-span-paged node (- r-hi 1))
                (kbtree-nth-kv-span-paged node r-lo))))))

(define-fn (kbtree-range-edge-kv-span [node : (Ref (Shared KBNode))]
                                      [lo : (Ref Bytes)] [hi : (Ref Bytes)]
                                      [want-last : bool]) -> bool
  #:effects (KEmitKvSpan)
  (handle
    (kbtree-range-edge-kv-span-paged node lo hi want-last)
    [(LoadKBNode _p _t) (kbtree-empty)]))

(define-fn (kbtree-all-edge-kv-span-paged [node : (Ref (Shared KBNode))]
                                          [want-last : bool]) -> bool
  #:effects (KEmitKvSpan LoadKBNode)
  (let ([total (kbnode-count node)])
    (if (= total 0)
        #f
        (if want-last
            (kbtree-nth-kv-span-paged node (- total 1))
            (kbtree-nth-kv-span-paged node 0)))))

(define-fn (kbtree-all-edge-kv-span [node : (Ref (Shared KBNode))]
                                    [want-last : bool]) -> bool
  #:effects (KEmitKvSpan)
  (handle
    (kbtree-all-edge-kv-span-paged node want-last)
    [(LoadKBNode _p _t) (kbtree-empty)]))

;; ============================================================================
;; Per-Key & Per-Range SSI Conflict Detection (O(1) Unchanged Subtree Skip!)
;; ============================================================================

;; Classify `key` in `cur` relative to `snap-ver`:
;;   0 = definitely NOT modified (unchanged subtree max-ver <= snap-ver,
;;       or key present in `cur` with entry.ver <= snap-ver)
;;   1 = definitely modified (key present in `cur` with entry.ver > snap-ver)
;;   2 = leaf changed (max-ver > snap-ver) and key absent in `cur` (modified iff in `snap`)
;; Checks `(<= (kbnode-max-ver cur) snap-ver)` BEFORE calling `LoadKBNode` -> 0 faults on unchanged subtrees!
(define-fn (kbnode-key-status-in-cur-paged [cur : (Ref (Shared KBNode))]
                                           [snap-ver : u64] [key : (Ref Bytes)]
                                           [allow-load : bool]) -> i32
  #:effects (LoadKBNode)
  (if (<= (kbnode-max-ver cur) snap-ver)
      0
      (with-view ([bn cur -> shared-deref])
        (match bn
          [(KBLeaf lf)
           (let ([idx (kleaf-lookup-exact lf key)])
             (if (>= idx 0)
                 (if (> (kleaf-get-ver lf (zext u64 idx)) snap-ver) 1 0)
                 2))]
          [(KBInternal in)
           (let ([n (field in count)])
             (if (= n 0)
                 2
                 (let ([cidx (kinternal-find-child-n in n key)])
                   (with-view ([slot in -> children array-slice (slice-at cidx)])
                     (match slot
                       [(KBChildNone) 2]
                       [(KBChildNode ch) (kbnode-key-status-in-cur-paged ch snap-ver key #t)]
                       [(KBChildDisk pid txid cmv)
                        (if (<= cmv snap-ver)
                            0
                            (if (> pid 0)
                                (let ([loaded (perform LoadKBNode pid txid)])
                                  (kbnode-key-status-in-cur-paged loaded snap-ver key #f))
                                2))])))))]
          [(KBOnDisk pid txid _cnt _mv)
           (if (and allow-load (> pid 0))
               (let ([loaded (perform LoadKBNode pid txid)])
                 (kbnode-key-status-in-cur-paged loaded snap-ver key #f))
               2)]))))

(define-fn (kbtree-key-modified-since-paged? [snap : (Ref (Shared KBNode))]
                                             [cur  : (Ref (Shared KBNode))]
                                             [snap-ver : u64]
                                             [key  : (Ref Bytes)]) -> bool
  #:effects (LoadKBNode)
  (if (<= (kbnode-max-ver cur) snap-ver)
      #f
      (let ([st (kbnode-key-status-in-cur-paged cur snap-ver key #t)])
        (cond
          [(= st 1) #t]
          [(= st 2) (kbtree-has-key-paged? snap key)]
          [else     #f]))))

(define-fn (kbtree-key-modified-since? [snap : (Ref (Shared KBNode))]
                                       [cur  : (Ref (Shared KBNode))]
                                       [snap-ver : u64]
                                       [key  : (Ref Bytes)]) -> bool
  (handle
    (kbtree-key-modified-since-paged? snap cur snap-ver key)
    [(LoadKBNode _p _t) (kbtree-empty)]))

;; Classify range `[lo, hi]` in `cur` relative to `snap-ver`:
;;   0 = ALL subtrees overlapping `[lo, hi]` have `max-ver <= snap-ver` (0 faults on unchanged subtrees!)
;;   1 = at least one live key in `[lo, hi]` has `ver > snap-ver` (definite write conflict)
;;   2 = at least one leaf overlapping `[lo, hi]` has `max-ver > snap-ver`, no live write found
;;       (must check `snap` for a deleted key in `[lo, hi]`)
(define-fn (kbnode-range-cur-status-paged [cur : (Ref (Shared KBNode))] [snap-ver : u64]
                                          [lo : (Ref Bytes)] [hi : (Ref Bytes)]
                                          [allow-load : bool]) -> i32
  #:effects (LoadKBNode)
  (if (<= (kbnode-max-ver cur) snap-ver)
      0
      (with-view ([bn cur -> shared-deref])
        (match bn
          [(KBLeaf lf)
           (let* ([n     (field lf count)]
                  [start (kleaf-find-pos-n lf n lo)])
             (loop ([i : u64 start]) #:invariant (<= i n)
               (if (< i n)
                   (if (> (kleaf-cmp-key lf i hi) 0)
                       2
                       (if (> (kleaf-get-ver lf i) snap-ver)
                           1
                           (recur (+ i 1))))
                   2)))]
          [(KBInternal in)
           (let ([n (field in count)])
             (if (= n 0)
                 2
                 (let ([c0 (kinternal-find-child-n in n lo)])
                   (with-view ([cs in -> children array-slice])
                     (loop ([j : u64 c0] [st : i32 0]) #:invariant (<= j n)
                       (if (< j n)
                           (let ([left-of-hi (or (= j 0) (<= (kinternal-cmp-sep in (- j 1) hi) 0))])
                             (if left-of-hi
                                 (let ([cst : i32
                                        (with-view ([slot cs -> (slice-at j)])
                                          (match slot
                                            [(KBChildNone) 2]
                                            [(KBChildNode ch)
                                             (kbnode-range-cur-status-paged ch snap-ver lo hi #t)]
                                            [(KBChildDisk pid txid cmv)
                                             (if (<= cmv snap-ver)
                                                 0
                                                 (if (> pid 0)
                                                     (let ([loaded (perform LoadKBNode pid txid)])
                                                       (kbnode-range-cur-status-paged loaded snap-ver lo hi #f))
                                                     2))]))])
                                   (cond
                                     [(= cst 1) 1]
                                     [(= cst 2) (recur (+ j 1) 2)]
                                     [else      (recur (+ j 1) st)]))
                                 st))
                           st))))))]
          [(KBOnDisk pid txid _cnt _mv)
           (if (and allow-load (> pid 0))
               (let ([loaded (perform LoadKBNode pid txid)])
                 (kbnode-range-cur-status-paged loaded snap-ver lo hi #f))
               2)]))))

(define-fn (kbnode-range-has-delete-paged? [snap : (Ref (Shared KBNode))]
                                           [cur  : (Ref (Shared KBNode))]
                                           [snap-ver : u64]
                                           [lo : (Ref Bytes)] [hi : (Ref Bytes)]
                                           [allow-load : bool]) -> bool
  #:effects (LoadKBNode)
  (with-view ([bn snap -> shared-deref])
    (match bn
      [(KBLeaf lf)
       (let* ([n     (field lf count)]
              [start (kleaf-find-pos-n lf n lo)])
         (loop ([i : u64 start]) #:invariant (<= i n)
           (if (< i n)
               (if (> (kleaf-cmp-key lf i hi) 0)
                   #f
                   (let ([k (kleaf-clone-key lf i)])
                     (if (= (kbnode-key-status-in-cur-paged cur snap-ver k #t) 2)
                         #t
                         (recur (+ i 1)))))
               #f)))]
      [(KBInternal in)
       (let ([n (field in count)])
         (if (= n 0)
             #f
             (let ([c0 (kinternal-find-child-n in n lo)])
               (with-view ([cs in -> children array-slice])
                 (loop ([j : u64 c0]) #:invariant (<= j n)
                   (if (< j n)
                       (let ([left-of-hi (or (= j 0) (<= (kinternal-cmp-sep in (- j 1) hi) 0))])
                         (if left-of-hi
                             (let ([hit
                                    (with-view ([slot cs -> (slice-at j)])
                                      (match slot
                                        [(KBChildNone) #f]
                                        [(KBChildNode ch)
                                         (kbnode-range-has-delete-paged? ch cur snap-ver lo hi #t)]
                                        [(KBChildDisk pid txid _mv)
                                         (if (> pid 0)
                                             (let ([loaded (perform LoadKBNode pid txid)])
                                               (kbnode-range-has-delete-paged? loaded cur snap-ver lo hi #f))
                                             #f)]))])
                               (if hit #t (recur (+ j 1))))
                             #f))
                       #f))))))]
      [(KBOnDisk pid txid _cnt _mv)
       (if (and allow-load (> pid 0))
           (let ([loaded (perform LoadKBNode pid txid)])
             (kbnode-range-has-delete-paged? loaded cur snap-ver lo hi #f))
           #f)])))

(define-fn (kbtree-range-modified-since-paged? [snap : (Ref (Shared KBNode))]
                                               [cur  : (Ref (Shared KBNode))]
                                               [snap-ver : u64]
                                               [lo   : (Ref Bytes)]
                                               [hi   : (Ref Bytes)]) -> bool
  #:effects (LoadKBNode)
  (cond
    [(> (bytes-cmp lo hi) 0) #f]
    [(<= (kbnode-max-ver cur) snap-ver) #f]
    [else
     (let ([st (kbnode-range-cur-status-paged cur snap-ver lo hi #t)])
       (cond
         [(= st 0) #f]
         [(= st 1) #t]
         [else (kbnode-range-has-delete-paged? snap cur snap-ver lo hi #t)]))]))

(define-fn (kbtree-range-modified-since? [snap : (Ref (Shared KBNode))]
                                         [cur  : (Ref (Shared KBNode))]
                                         [snap-ver : u64]
                                         [lo   : (Ref Bytes)]
                                         [hi   : (Ref Bytes)]) -> bool
  (handle
    (kbtree-range-modified-since-paged? snap cur snap-ver lo hi)
    [(LoadKBNode _p _t) (kbtree-empty)]))

;; ============================================================================
;; Bottom-Up Sorted Bulk Loaders (`kbtree-from-sorted` & `kbtree-from-sorted-packed`)
;; ============================================================================

;; Balanced 16-way chunk size for `rem > 0`:
;;   - `rem <= 16`: single node of size `rem`
;;   - `16 < rem < 24`: split final `17..23` items into `floor(rem/2)` (`8..11`)
;;     and `ceil(rem/2)` (`9..12`) so EVERY non-root node satisfies `8 <= count <= 16`!
;;   - `rem >= 24`: full 16-entry node
(define-fn (kbulk-chunk-size [rem : u64]) -> u64
  #:requires (> rem 0)
  #:ensures (and (> result 0) (<= result 16) (<= result rem))
  (cond
    [(<= rem 16) rem]
    [(< rem 24)  (shr rem 1)]
    [else        16]))

;; Leaf sizes for the bulk loaders: the entries `[pos .. pos + result)` of the next leaf,
;; as many as fit one page (`kleaf-fits-page?`), at most 64 and at least 1.
(define-fn (kbulk-leaf-take [its : (Ref (Slice KBulkEntry n))] [n : u64] [pos : u64]) -> u64
  #:requires (< pos n)
  #:ensures (and (>= result 1) (<= result (- n pos)) (<= result 64))
  (let* ([lim (kmin-u64 (- n pos) 64)]
         [raw (loop ([j : u64 0] [kb : u64 0] [vb : u64 0]) #:invariant (<= j lim)
                (if (< j lim)
                    (let ([kl (with-view ([e  its -> (slice-at (+ pos j))]
                                          [ek e   -> (field key)])
                                (bytes-len ek))]
                          [vl (with-view ([e  its -> (slice-at (+ pos j))]
                                          [ev e   -> (field val)])
                                (bytes-len ev))])
                      (if (and (> j 0) (not (kleaf-fits-page? (+ kb kl) (+ vb vl) (+ j 1))))
                          j
                          (recur (+ j 1) (+ kb kl) (+ vb vl))))
                    j))]
         [res (kclamp-1-to raw lim)])
    res))

(define-fn (kbulk-leaf-take-packed [its : (Ref (Slice KPackedItem n))] [n : u64] [pos : u64]) -> u64
  #:requires (< pos n)
  #:ensures (and (>= result 1) (<= result (- n pos)) (<= result 64))
  (let* ([lim (kmin-u64 (- n pos) 64)]
         [raw (loop ([j : u64 0] [kb : u64 0]) #:invariant (<= j lim)
                (if (< j lim)
                    (let ([kl (with-view ([it its -> (slice-at (+ pos j))])
                                (zext u64 (field it klen)))])
                      (if (and (> j 0) (not (kleaf-fits-page? (+ kb kl) 0 (+ j 1))))
                          j
                          (recur (+ j 1) (+ kb kl))))
                    j))]
         [res (kclamp-1-to raw lim)])
    res))

(define-fn (kbtree-build-internal-level [children : (Ref (Vec KLevelItem))]
                                        [ver : u64]) -> (Vec KLevelItem)
  (vec-with-slice children
    (lambda ([cs : (Ref (Slice KLevelItem cn))] [cn : u64])
      (let ([parents (vec-with-cap #:types (KLevelItem) (+ (shr cn 4) 2))])
        (loop ([pos : u64 0]) #:invariant (<= pos cn)
          (when (< pos cn)
            (let* ([rem     (- cn pos)]
                   [take    (kbulk-chunk-size rem)]
                   [nd      (kinternal-empty)]
                   [scap    (loop ([j : u64 1] [acc : u64 0]) #:invariant (and (>= j 1) (<= j take))
                              (if (< j take)
                                  (let ([sl (with-view ([it cs -> (slice-at (+ pos j))]
                                                        [fk it -> (field first-key)])
                                              (bytes-len fk))])
                                    (recur (+ j 1) (+ acc sl)))
                                  acc))]
                   [sbuf    (bytes-with-cap scap)]
                   [first-k (with-view ([it cs -> (slice-at pos)]
                                        [fk it -> (field first-key)])
                              (bytes-clone fk))])
              (set-field! nd count take)
              (set-field! nd max-ver ver)
              (loop ([j : u64 0]) #:invariant (<= j take)
                (when (< j take)
                  (let ([ch (with-view ([it cs -> (slice-at (+ pos j))]
                                        [n  it -> (field node)])
                              (shared-clone n))])
                    (kinternal-set-child! nd j ch))
                  (when (> j 0)
                    (with-view ([it cs -> (slice-at (+ pos j))]
                                [fk it -> (field first-key)])
                      (kinternal-set-sep-into! nd sbuf (- j 1) fk)))
                  (recur (+ j 1))))
              (set-field! nd sep-payload (share sbuf))
              (kinternal-finalize-index! nd)
              (vec-push! parents (KLevelItem first-k (share (KBInternal nd))))
              (recur (+ pos take)))))
        parents))))

(define-fn (kbtree-collapse-levels [cur : (Vec KLevelItem)] [ver : u64]) -> (Shared KBNode)
  (let ([cn (vec-len cur)])
    (cond
      [(= cn 0) (kbtree-empty-with-ver ver)]
      [(= cn 1)
       (vec-with-slice cur
         (lambda ([cs : (Ref (Slice KLevelItem n))] [n : u64])
           (if (> n 0)
               (with-view ([it cs -> (slice-at 0)]
                           [nd it -> (field node)])
                 (shared-clone nd))
               (kbtree-empty-with-ver ver))))]
      [else
       (let ([next (kbtree-build-internal-level cur ver)])
         (kbtree-collapse-levels next ver))])))

;; Build a balanced, invariant-satisfying CoW KBNode from strictly ascending `entries`.
;; ZERO intermediate CoW splits or drops; packs each leaf's key & val arenas in ONE alloc.
(define-fn (kbtree-from-sorted [entries : (Ref (Vec KBulkEntry))] [ver : u64]) -> (Shared KBNode)
  (let ([leaves
         (vec-with-slice #:types (KBulkEntry (Vec KLevelItem)) entries
           (lambda ([es : (Ref (Slice KBulkEntry n))] [n : u64])
             (let ([out (vec-with-cap #:types (KLevelItem) (+ (shr n 4) 2))])
               (loop ([pos : u64 0]) #:invariant (<= pos n)
                 (when (< pos n)
                   (let* ([take (kbulk-leaf-take es n pos)]
                          [kcap (loop ([j : u64 0] [acc : u64 0]) #:invariant (<= j take)
                                  (if (< j take)
                                      (let ([kl (with-view ([e  es -> (slice-at (+ pos j))]
                                                            [ek e  -> (field key)])
                                                  (bytes-len ek))])
                                        (recur (+ j 1) (+ acc kl)))
                                      acc))]
                          [vcap (loop ([j : u64 0] [acc : u64 0]) #:invariant (<= j take)
                                  (if (< j take)
                                      (let ([vl (with-view ([e  es -> (slice-at (+ pos j))]
                                                            [ev e  -> (field val)])
                                                  (bytes-len ev))])
                                        (recur (+ j 1) (+ acc vl)))
                                      acc))]
                          [lf   (kleaf-empty-with-caps kcap vcap)])
                     (set-field! lf count take)
                     (set-field! lf max-ver ver)
                     (loop ([j : u64 0]) #:invariant (<= j take)
                       (when (< j take)
                         (with-view ([e  es -> (slice-at (+ pos j))]
                                     [ek e  -> (field key)]
                                     [ev e  -> (field val)])
                           (kleaf-set-entry! lf j ek (field e rowid) ev ver))
                         (recur (+ j 1))))
                     (kleaf-finalize-index! lf)
                     (let ([fk (kleaf-clone-key lf 0)])
                       (vec-push! out (KLevelItem fk (share (KBLeaf lf)))))
                     (recur (+ pos take)))))
               out)))])
    (kbtree-collapse-levels leaves ver)))

;; Zero-clone bottom-up bulk loader for secondary indexes (empty values):
;; reads sorted keys directly out of flat `arena` using 24-byte POD `KPackedItem`s!
(define-fn (kbtree-from-sorted-packed [arena : (Ref Bytes)]
                                      [items : (Ref (Vec KPackedItem))]
                                      [ver : u64]) -> (Shared KBNode)
  (let ([leaves
         (vec-with-slice #:types (KPackedItem (Vec KLevelItem)) items
           (lambda ([its : (Ref (Slice KPackedItem n))] [n : u64])
             (let ([out (vec-with-cap #:types (KLevelItem) (+ (shr n 4) 2))])
               (loop ([pos : u64 0]) #:invariant (<= pos n)
                 (when (< pos n)
                   (time-slice-tick!)
                   (let* ([take (kbulk-leaf-take-packed its n pos)]
                          [kcap (loop ([j : u64 0] [acc : u64 0]) #:invariant (<= j take)
                                  (if (< j take)
                                      (let ([kl (with-view ([it its -> (slice-at (+ pos j))])
                                                  (zext u64 (field it klen)))])
                                        (recur (+ j 1) (+ acc kl)))
                                      acc))]
                          [lf   (kleaf-empty-with-caps kcap 0)])
                     (set-field! lf count take)
                     (set-field! lf max-ver ver)
                     (loop ([j : u64 0]) #:invariant (<= j take)
                       (when (< j take)
                         (with-view ([it its -> (slice-at (+ pos j))])
                           (kleaf-set-packed-entry! lf j arena
                                                    (zext u64 (field it koff))
                                                    (zext u64 (field it klen))
                                                    (field it rowid)
                                                    ver))
                         (recur (+ j 1))))
                     (kleaf-finalize-index! lf)
                     (let ([fk (kleaf-clone-key lf 0)])
                       (vec-push! out (KLevelItem fk (share (KBLeaf lf)))))
                     (recur (+ pos take)))))
               out)))])
    (kbtree-collapse-levels leaves ver)))

;; ============================================================================
;; Merge Rebuild (`kbtree-merge-rebuild-paged`): one commit's large write batch
;; ============================================================================
;;
;; As `btree-merge-rebuild-paged`: the old entries in key order, the sorted writes merged
;; in, and a dense tree bulk-built. Old entries keep their versions and values; written
;; entries get `ver` and an empty value (as `index-chunk-apply-write-paged!` puts them).
;; Every rebuilt node has `max-ver = ver`.

;; The merge produces each packed leaf once, retaining only a directory of
;; completed leaves and a single open leaf for the next key.
(define-struct KMergeState #:layout c
  [leaves : (Vec KLevelItem)]
  [tail   : KLeafNode]
  [ver    : u64]
  [wi     : u64])   ; next write not yet merged

(define-struct KMergeDrain #:layout c
  [next : u64]
  [hit  : bool])

;; Slot `di` from key `karena[akoff ..+aklen)` and value `varena[avoff ..+avlen)`.
(define-fn (kleaf-set-arena-entry! [dst : (Mut KLeafNode)] [di : u64]
                                   [karena : (Ref Bytes)] [akoff : u64] [aklen : u64]
                                   [rowid : i64]
                                   [varena : (Ref Bytes)] [avoff : u64] [avlen : u64]
                                   [ver : u64]) -> Unit
  #:requires (< di 64)
  (let ([koff (with-view ([kp dst -> key-payload]) (bytes-len kp))]
        [voff (with-view ([vp dst -> val-payload]) (bytes-len vp))])
    (when (> aklen 0)
      (with-view #:mut ([kp dst -> key-payload])
        (bytes-append-sub! kp karena akoff aklen)))
    (when (> avlen 0)
      (with-view #:mut ([vp dst -> val-payload])
        (bytes-append-sub! vp varena avoff avlen)))
    (let ([actual-klen (- (with-view ([kp dst -> key-payload]) (bytes-len kp)) koff)]
          [actual-vlen (- (with-view ([vp dst -> val-payload]) (bytes-len vp)) voff)])
      (with-view #:mut ([dko dst -> key-offs]) (array-set! dko di (trunc u32 koff)))
      (with-view #:mut ([dkl dst -> key-lens]) (array-set! dkl di (trunc u32 actual-klen)))
      (with-view #:mut ([drs dst -> rowids])   (array-set! drs di rowid))
      (with-view #:mut ([dvo dst -> val-offs]) (array-set! dvo di (trunc u32 voff)))
      (with-view #:mut ([dvl dst -> val-lens]) (array-set! dvl di (trunc u32 actual-vlen)))
      (with-view #:mut ([dvrs dst -> vers])    (array-set! dvrs di ver)))))

(define-fn (kmerge-seal! [st : (Mut KMergeState)]) -> Unit
  (time-slice-tick!)
  (let ([lf (replace-field! st tail (kleaf-empty))])
    (when (> (field lf count) 0)
      (set-field! lf max-ver (field st ver))
      (kleaf-finalize-index! lf)
      (let ([fk (kleaf-clone-key lf 0)])
        (let-view #:mut ([out (field st leaves)])
          (vec-push! out (KLevelItem fk (share (KBLeaf lf)))))))))

(define-fn (kmerge-push! [st : (Mut KMergeState)]
                         [ksrc : (Ref Bytes)] [koff : u64] [klen : u64]
                         [rowid : i64]
                         [vsrc : (Ref Bytes)] [voff : u64] [vlen : u64]
                         [ver : u64]) -> Unit
  (when (with-view ([lf st -> tail] [kp lf -> key-payload] [vp lf -> val-payload])
          (and (> (field lf count) 0)
               (not (kleaf-fits-page? (+ (bytes-len kp) klen) (+ (bytes-len vp) vlen)
                                      (+ (field lf count) 1)))))
    (kmerge-seal! st))
  (let-view #:mut ([lf (field st tail)])
    (let ([i (field lf count)])
      (when (< i 64)
        (when (= i 0)
          (with-view #:mut ([kp lf -> key-payload] [vp lf -> val-payload])
            (bytes-reserve! kp (if (> klen 4064) klen (kmin-u64 (* klen 64) 2508)))
            (bytes-reserve! vp (if (> vlen 4064) vlen (kmin-u64 (* vlen 64) 2508)))))
        (kleaf-set-arena-entry! lf i ksrc koff klen rowid vsrc voff vlen ver)
        (set-field! lf count (+ i 1))))))

(define-fn (kmerge-emit-write! [st : (Mut KMergeState)] [warena : (Ref Bytes)]
                               [ws : (Ref (Slice KPackedItem wn))] [wn : u64]
                               [wdel : (Ref (Slice u8 dn))] [dn : u64]
                               [i : u64] [ver : u64]) -> Unit
  #:requires (< i wn)
  (let ([del (if (< i dn) (!= (slice-ref wdel i) 0) #f)])
    (unless del
      (with-view ([w ws -> (slice-at i)])
        (kmerge-push! st warena (zext u64 (field w koff)) (zext u64 (field w klen))
                      (field w rowid) warena 0 0 ver)))))

;; Emits the writes for keys below `kp[koff ..+klen)` (every remaining write when `all?`).
;; Returns #t when the next write is for that key, which it then consumes.
(define-fn (kmerge-drain! [st : (Mut KMergeState)] [warena : (Ref Bytes)]
                          [ws : (Ref (Slice KPackedItem wn))] [wn : u64]
                          [wdel : (Ref (Slice u8 dn))] [dn : u64]
                          [kp : (Ref Bytes)] [koff : u64] [klen : u64]
                          [all? : bool] [ver : u64]) -> bool
  (let* ([start (kmin-u64 (field st wi) wn)]
         [res
          (loop ([i : u64 start]) #:invariant (<= i wn)
            (if (< i wn)
                (let ([c (if all?
                             -1
                             (with-view ([w ws -> (slice-at i)])
                               (bytes-cmp-sub2 warena (zext u64 (field w koff)) (zext u64 (field w klen))
                                               kp koff klen)))])
                  (if (< c 0)
                      (begin
                        (kmerge-emit-write! st warena ws wn wdel dn i ver)
                        (recur (+ i 1)))
                      (if (= c 0)
                          (begin
                            (kmerge-emit-write! st warena ws wn wdel dn i ver)
                            (KMergeDrain (+ i 1) #t))
                          (KMergeDrain i #f))))
                (KMergeDrain i #f)))])
    (set-field! st wi (field res next))
    (field res hit)))

(define-fn (kmerge-visit-leaf! [lf : (Ref KLeafNode)] [st : (Mut KMergeState)]
                               [warena : (Ref Bytes)]
                               [ws : (Ref (Slice KPackedItem wn))] [wn : u64]
                               [wdel : (Ref (Slice u8 dn))] [dn : u64] [ver : u64]) -> Unit
  (let ([n (field lf count)])
    (with-view ([kp lf -> key-payload]
                [vp lf -> val-payload])
      (loop ([i : u64 0]) #:invariant (<= i n)
        (when (< i n)
          (let ([koff (kleaf-get-key-off lf i)]
                [klen (kleaf-get-key-len lf i)])
            (unless (kmerge-drain! st warena ws wn wdel dn kp koff klen #f ver)
              (kmerge-push! st kp koff klen (kleaf-get-rowid lf i)
                            vp (kleaf-get-val-off lf i) (kleaf-get-val-len lf i)
                            (kleaf-get-ver lf i))))
          (recur (+ i 1)))))))

(define-fn (kmerge-visit! [node : (Ref (Shared KBNode))] [st : (Mut KMergeState)]
                          [warena : (Ref Bytes)]
                          [ws : (Ref (Slice KPackedItem wn))] [wn : u64]
                          [wdel : (Ref (Slice u8 dn))] [dn : u64] [ver : u64]) -> Unit
  #:effects (LoadKBNode)
  (with-view ([bn node -> shared-deref])
    (match bn
      [(KBLeaf lf) (kmerge-visit-leaf! lf st warena ws wn wdel dn ver)]
      [(KBInternal in)
       (let ([n (field in count)])
         (with-view ([cs in -> children array-slice])
           (loop ([i : u64 0]) #:invariant (<= i n)
             (when (< i n)
               (with-view ([slot cs -> (slice-at i)])
                 (match slot
                   [(KBChildNone) (void)]
                   [(KBChildNode ch) (kmerge-visit! ch st warena ws wn wdel dn ver)]
                   [(KBChildDisk pid txid _mv)
                    (when (> pid 0)
                      (let ([loaded (perform LoadKBNode pid txid)])
                        (kmerge-visit! loaded st warena ws wn wdel dn ver)))]))
               (recur (+ i 1))))))]
      [(KBOnDisk pid txid _c _m)
       (let ([loaded (perform LoadKBNode pid txid)])
         (kmerge-visit! loaded st warena ws wn wdel dn ver))])))

;; `root` with the writes `ws` applied: `ws` ascending by key (`kbtree` order) with unique
;; keys in `warena`, `wdel[i] != 0` deleting `ws[i]`'s key. The caller retires the old pages.
(define-fn (kbtree-merge-rebuild-paged [root : (Ref (Shared KBNode))]
                                       [warena : (Ref Bytes)]
                                       [ws : (Ref (Vec KPackedItem))]
                                       [wdel : (Ref (Vec u8))]
                                       [est-items : u64]
                                       [ver : u64]) -> (Shared KBNode)
  #:effects (LoadKBNode)
  (let ([st (KMergeState (vec-with-cap #:types (KLevelItem) (+ (shr est-items 6) 2))
                         (kleaf-empty) ver 0)])
    (vec-with-slice #:types (KPackedItem Unit) ws
      (lambda ([wsl : (Ref (Slice KPackedItem wn))] [wn : u64])
        (vec-with-slice #:types (u8 Unit) wdel
          (lambda ([dsl : (Ref (Slice u8 dn))] [dn : u64])
            (kmerge-visit! root st warena wsl wn dsl dn ver)
            (let ([_rest (kmerge-drain! st warena wsl wn dsl dn warena 0 0 #t ver)])
              (void))))))
    (kmerge-seal! st)
    (kbtree-collapse-levels (replace-field! st leaves (vec-new #:types (KLevelItem))) ver)))

;; Value-aware packed bulk loader and merge-rebuild for clustered WITHOUT ROWID tables.
(define-fn (kbulk-leaf-take-packed-kv [its : (Ref (Slice KPackedKvItem n))] [n : u64] [pos : u64]) -> u64
  #:requires (< pos n)
  #:ensures (and (> result 0) (<= result 64) (<= result (- n pos)))
  (let ([limit (kmin-u64 64 (- n pos))])
    (loop ([take : u64 0] [kb : u64 0] [vb : u64 0]) #:invariant (<= take limit)
      (if (< take limit)
          (let ([kl (with-view ([it its -> (slice-at (+ pos take))]) (zext u64 (field it klen)))]
                [vl (with-view ([it its -> (slice-at (+ pos take))]) (zext u64 (field it vlen)))])
            (if (or (= take 0) (kleaf-fits-page? (+ kb kl) (+ vb vl) (+ take 1)))
                (recur (+ take 1) (+ kb kl) (+ vb vl))
                take))
          take))))

(define-fn (kbtree-from-sorted-packed-kv [karena : (Ref Bytes)]
                                         [varena : (Ref Bytes)]
                                         [items : (Ref (Vec KPackedKvItem))]
                                         [ver : u64]) -> (Shared KBNode)
  (let ([leaves
         (vec-with-slice #:types (KPackedKvItem (Vec KLevelItem)) items
           (lambda ([its : (Ref (Slice KPackedKvItem n))] [n : u64])
             (let ([out (vec-with-cap #:types (KLevelItem) (+ (shr n 4) 2))])
               (loop ([pos : u64 0]) #:invariant (<= pos n)
                 (when (< pos n)
                   (time-slice-tick!)
                   (let* ([take (kbulk-leaf-take-packed-kv its n pos)]
                          [kcap (loop ([j : u64 0] [acc : u64 0]) #:invariant (<= j take)
                                  (if (< j take)
                                      (let ([kl (with-view ([it its -> (slice-at (+ pos j))])
                                                  (zext u64 (field it klen)))])
                                        (recur (+ j 1) (+ acc kl)))
                                      acc))]
                          [vcap (loop ([j : u64 0] [acc : u64 0]) #:invariant (<= j take)
                                  (if (< j take)
                                      (let ([vl (with-view ([it its -> (slice-at (+ pos j))])
                                                  (zext u64 (field it vlen)))])
                                        (recur (+ j 1) (+ acc vl)))
                                      acc))]
                          [lf   (kleaf-empty-with-caps kcap vcap)])
                     (set-field! lf count take)
                     (set-field! lf max-ver ver)
                     (loop ([j : u64 0]) #:invariant (<= j take)
                       (when (< j take)
                         (with-view ([it its -> (slice-at (+ pos j))])
                           (kleaf-set-arena-entry! lf j
                                                   karena (zext u64 (field it koff)) (zext u64 (field it klen))
                                                   (field it rowid)
                                                   varena (zext u64 (field it voff)) (zext u64 (field it vlen))
                                                   ver))
                         (recur (+ j 1))))
                     (kleaf-finalize-index! lf)
                     (let ([fk (kleaf-clone-key lf 0)])
                       (vec-push! out (KLevelItem fk (share (KBLeaf lf)))))
                     (recur (+ pos take)))))
               out)))])
    (kbtree-collapse-levels leaves ver)))

(define-fn (kmerge-emit-write-kv! [st : (Mut KMergeState)]
                                  [karena : (Ref Bytes)] [varena : (Ref Bytes)]
                                  [ws : (Ref (Slice KPackedKvItem wn))] [wn : u64]
                                  [wdel : (Ref (Slice u8 dn))] [dn : u64]
                                  [i : u64] [ver : u64]) -> Unit
  #:requires (< i wn)
  (let ([del (if (< i dn) (!= (slice-ref wdel i) 0) #f)])
    (unless del
      (with-view ([w ws -> (slice-at i)])
        (kmerge-push! st karena (zext u64 (field w koff)) (zext u64 (field w klen))
                      (field w rowid)
                      varena (zext u64 (field w voff)) (zext u64 (field w vlen))
                      ver)))))

(define-fn (kmerge-drain-kv! [st : (Mut KMergeState)]
                             [karena : (Ref Bytes)] [varena : (Ref Bytes)]
                             [ws : (Ref (Slice KPackedKvItem wn))] [wn : u64]
                             [wdel : (Ref (Slice u8 dn))] [dn : u64]
                             [kp : (Ref Bytes)] [koff : u64] [klen : u64]
                             [all? : bool] [ver : u64]) -> bool
  (let* ([start (kmin-u64 (field st wi) wn)]
         [res
          (loop ([i : u64 start]) #:invariant (<= i wn)
            (if (< i wn)
                (let ([c (if all?
                             -1
                             (with-view ([w ws -> (slice-at i)])
                               (bytes-cmp-sub2 karena (zext u64 (field w koff)) (zext u64 (field w klen))
                                               kp koff klen)))])
                  (if (< c 0)
                      (begin
                        (kmerge-emit-write-kv! st karena varena ws wn wdel dn i ver)
                        (recur (+ i 1)))
                      (if (= c 0)
                          (begin
                            (kmerge-emit-write-kv! st karena varena ws wn wdel dn i ver)
                            (KMergeDrain (+ i 1) #t))
                          (KMergeDrain i #f))))
                (KMergeDrain i #f)))])
    (set-field! st wi (field res next))
    (field res hit)))

(define-fn (kmerge-visit-leaf-kv! [lf : (Ref KLeafNode)] [st : (Mut KMergeState)]
                                  [karena : (Ref Bytes)] [varena : (Ref Bytes)]
                                  [ws : (Ref (Slice KPackedKvItem wn))] [wn : u64]
                                  [wdel : (Ref (Slice u8 dn))] [dn : u64] [ver : u64]) -> Unit
  (let ([n (field lf count)])
    (with-view ([kp lf -> key-payload]
                [vp lf -> val-payload])
      (loop ([i : u64 0]) #:invariant (<= i n)
        (when (< i n)
          (let ([koff (kleaf-get-key-off lf i)]
                [klen (kleaf-get-key-len lf i)])
            (unless (kmerge-drain-kv! st karena varena ws wn wdel dn kp koff klen #f ver)
              (kmerge-push! st kp koff klen (kleaf-get-rowid lf i)
                            vp (kleaf-get-val-off lf i) (kleaf-get-val-len lf i)
                            (kleaf-get-ver lf i))))
          (recur (+ i 1)))))))

(define-fn (kmerge-visit-kv! [node : (Ref (Shared KBNode))] [st : (Mut KMergeState)]
                             [karena : (Ref Bytes)] [varena : (Ref Bytes)]
                             [ws : (Ref (Slice KPackedKvItem wn))] [wn : u64]
                             [wdel : (Ref (Slice u8 dn))] [dn : u64] [ver : u64]) -> Unit
  #:effects (LoadKBNode)
  (with-view ([bn node -> shared-deref])
    (match bn
      [(KBLeaf lf) (kmerge-visit-leaf-kv! lf st karena varena ws wn wdel dn ver)]
      [(KBInternal in)
       (let ([n (field in count)])
         (with-view ([cs in -> children array-slice])
           (loop ([i : u64 0]) #:invariant (<= i n)
             (when (< i n)
               (with-view ([slot cs -> (slice-at i)])
                 (match slot
                   [(KBChildNone) (void)]
                   [(KBChildNode ch) (kmerge-visit-kv! ch st karena varena ws wn wdel dn ver)]
                   [(KBChildDisk pid txid _mv)
                    (when (> pid 0)
                      (let ([loaded (perform LoadKBNode pid txid)])
                        (kmerge-visit-kv! loaded st karena varena ws wn wdel dn ver)))]))
               (recur (+ i 1))))))]
      [(KBOnDisk pid txid _c _m)
       (let ([loaded (perform LoadKBNode pid txid)])
         (kmerge-visit-kv! loaded st karena varena ws wn wdel dn ver))])))

(define-fn (kbtree-merge-rebuild-kv-paged [root : (Ref (Shared KBNode))]
                                          [karena : (Ref Bytes)]
                                          [varena : (Ref Bytes)]
                                          [ws : (Ref (Vec KPackedKvItem))]
                                          [wdel : (Ref (Vec u8))]
                                          [est-items : u64]
                                          [ver : u64]) -> (Shared KBNode)
  #:effects (LoadKBNode)
  (let ([st (KMergeState (vec-with-cap #:types (KLevelItem) (+ (shr est-items 6) 2))
                         (kleaf-empty) ver 0)])
    (vec-with-slice #:types (KPackedKvItem Unit) ws
      (lambda ([wsl : (Ref (Slice KPackedKvItem wn))] [wn : u64])
        (vec-with-slice #:types (u8 Unit) wdel
          (lambda ([dsl : (Ref (Slice u8 dn))] [dn : u64])
            (kmerge-visit-kv! root st karena varena wsl wn dsl dn ver)
            (let ([_rest (kmerge-drain-kv! st karena varena wsl wn dsl dn karena 0 0 #t ver)])
              (void))))))
    (kmerge-seal! st)
    (kbtree-collapse-levels (replace-field! st leaves (vec-new #:types (KLevelItem))) ver)))

;; ============================================================================
;; Stateful Pull Cursor (`KBTreeCursor`) — 0-Unsafe, O(1) Amortized Batch Pull
;; ============================================================================
;;
;; Strong cursor invariant:
;;   - Either `depth == 0` AND all `nodes[0..23]` are `(KNoNode)` (exhausted/empty),
;;   - Or `1 <= depth <= 24`, `nodes[0..depth-2]` hold resolved `KBInternal` nodes,
;;     `nodes[depth-1]` holds a resolved `KBLeaf` node, `nodes[depth..23]` are `(KNoNode)`,
;;     `idxs[0..depth-2]` hold valid child indices, `idxs[depth-1]` holds a valid leaf slot
;;     index `< lf.count`, and the key at `(lf, idxs[depth-1])` satisfies `lo <= key <= hi`.

(define-fn (kbnode-is-ondisk? [node : (Ref (Shared KBNode))]) -> bool
  (with-view ([bn node -> shared-deref])
    (match bn
      [(KBOnDisk _ _ _ _) #t]
      [(KBLeaf _)         #f]
      [(KBInternal _)     #f])))

;; Resolve `node` via `kbnode-resolve`, returning `(KNoNode)` if the resolved node is still
;; `KBOnDisk` so a faulty `LoadKBNode` handler can never infinite-loop.
(define-fn (kbnode-resolve-checked [node : (Ref (Shared KBNode))]) -> KOptNode
  #:effects (LoadKBNode)
  (let ([resolved (kbnode-resolve node)])
    (if (kbnode-is-ondisk? resolved)
        (KNoNode)
        (KSomeNode resolved))))

(define-fn (kbtree-cursor-empty) -> KBTreeCursor
  (KBTreeCursor (kbtree-empty)
                (empty-knodes-24)
                (array-repeat 0 24)
                0
                0
                #f
                #f
                (bytes-empty)
                (bytes-empty)))

(define-fn (kbtree-cursor-valid? [cur : (Ref KBTreeCursor)]) -> bool
  (> (field cur depth) 0))

(define-fn (kbtree-cursor-leaf-gen [cur : (Ref KBTreeCursor)]) -> u64
  (field cur leaf-gen))

(define-fn (kbtree-cursor-leaf-node [cur : (Ref KBTreeCursor)]) -> KOptNode
  (let ([d (field cur depth)])
    (if (and (> d 0) (<= d 24))
        (with-view ([slot cur -> nodes array-slice (slice-at (- d 1))])
          (kopt-node-clone slot))
        (KNoNode))))

(define-fn (kbtree-cursor-clear-from! [cur : (Mut KBTreeCursor)] [from : u64]) -> Unit
  #:requires (<= from 24)
  (with-view #:mut ([ns cur -> nodes])
    (loop ([i : u64 from]) #:invariant (and (>= i from) (<= i 24))
      (when (< i 24)
        (array-set! ns i (KNoNode))
        (recur (+ i 1))))))

(define-fn (kbtree-cursor-clear! [cur : (Mut KBTreeCursor)]) -> Unit
  (set-field! cur depth 0)
  (set-field! cur leaf-gen (+ (field cur leaf-gen) 1))
  (kbtree-cursor-clear-from! cur 0))

(define-fn (kcursor-get-idx [cur : (Ref KBTreeCursor)] [lvl : u64]) -> u64
  #:requires (< lvl 24)
  (with-view ([is cur -> idxs])
    (array-ref is lvl)))

(define-fn (kcursor-set-idx! [cur : (Mut KBTreeCursor)] [lvl : u64] [idx : u64]) -> Unit
  #:requires (< lvl 24)
  (with-view #:mut ([is cur -> idxs])
    (array-set! is lvl idx)))

(define-fn (kcursor-set-slot! [cur : (Mut KBTreeCursor)] [lvl : u64]
                              [node : (Shared KBNode)] [idx : u64]) -> Unit
  #:requires (< lvl 24)
  (with-view #:mut ([ns cur -> nodes])
    (array-set! ns lvl (KSomeNode node)))
  (with-view #:mut ([is cur -> idxs])
    (array-set! is lvl idx)))

;; Extract and resolve child `cidx` of the resolved `KBInternal` at `cur.nodes[lvl]`.
;; Closes the read `with-view` before returning the owned `KOptNode`.
(define-fn (kcursor-resolve-internal-child [cur : (Ref KBTreeCursor)]
                                           [lvl : u64] [cidx : u64]) -> KOptNode
  #:requires (and (< lvl 24) (< cidx 16))
  #:effects (LoadKBNode)
  (with-view ([slot cur -> nodes array-slice (slice-at lvl)])
    (match slot
      [(KNoNode) (KNoNode)]
      [(KSomeNode sh)
       (with-view ([bn sh -> shared-deref])
         (match bn
           [(KBInternal in)
            (let ([n (field in count)])
              (if (< cidx n)
                  (with-view ([cslot in -> children array-slice (slice-at cidx)])
                    (match cslot
                      [(KBChildNone) (KNoNode)]
                      [(KBChildNode ch) (kbnode-resolve-checked ch)]
                      [(KBChildDisk pid txid _mv)
                       (if (> pid 0)
                           (let ([loaded (perform LoadKBNode pid txid)])
                             (if (kbnode-is-ondisk? loaded)
                                 (KNoNode)
                                 (KSomeNode loaded)))
                           (KNoNode))]))
                  (KNoNode)))]
           [(KBLeaf _)         (KNoNode)]
           [(KBOnDisk _ _ _ _) (KNoNode)]))])))

;; Inspect `cur.nodes[lvl]` while descending to the leftmost (`to-right = #f`) or
;; rightmost (`to-right = #t`) entry, verifying range bound on arrival at a leaf.
;;   kind = 0: invalid/empty/out-of-range
;;   kind = 1: valid leaf (`idx` = 0 or `n - 1`)
;;   kind = 2: internal node (`idx` = 0 or `n - 1`)
(define-fn (kcursor-inspect-edge [cur : (Ref KBTreeCursor)] [lvl : u64]
                                 [to-right : bool]) -> KCursorStep
  #:requires (< lvl 24)
  (with-view ([slot cur -> nodes array-slice (slice-at lvl)]
              [lo   cur -> lo]
              [hi   cur -> hi])
    (match slot
      [(KNoNode) (KCursorStep 0 0 0)]
      [(KSomeNode sh)
       (with-view ([bn sh -> shared-deref])
         (match bn
           [(KBLeaf lf)
            (let ([n (field lf count)])
              (if (= n 0)
                  (KCursorStep 0 0 0)
                  (if to-right
                      (let ([last (- n 1)])
                        (if (>= (kleaf-cmp-key lf last lo) 0)
                            (KCursorStep 1 last n)
                            (KCursorStep 0 0 0)))
                      (if (or (field cur unbounded-hi) (<= (kleaf-cmp-key lf 0 hi) 0))
                          (KCursorStep 1 0 n)
                          (KCursorStep 0 0 0)))))]
           [(KBInternal in)
            (let ([n (field in count)])
              (if (= n 0)
                  (KCursorStep 0 0 0)
                  (let ([ci (if to-right (- n 1) 0)])
                    (KCursorStep 2 ci n))))]
           [(KBOnDisk _ _ _ _) (KCursorStep 0 0 0)]))])))

;; Descend from resolved node already placed at `cur.nodes[start-lvl]` to its
;; leftmost (`to-right = #f`) or rightmost (`to-right = #t`) leaf entry.
(define-fn (kcursor-descend-edge-paged! [cur : (Mut KBTreeCursor)] [start-lvl : u64]
                                        [to-right : bool]) -> Unit
  #:requires (< start-lvl 24)
  #:effects (LoadKBNode)
  (loop ([lvl : u64 start-lvl]) #:invariant (< lvl 24) #:decreases (- 24 lvl)
    (let* ([st   (kcursor-inspect-edge cur lvl to-right)]
           [kind (field st kind)]
           [idx  (field st idx)])
      (cond
        [(= kind 1)
         (kcursor-set-idx! cur lvl idx)
         (set-field! cur depth (+ lvl 1))
         (set-field! cur leaf-gen (+ (field cur leaf-gen) 1))
         (kbtree-cursor-clear-from! cur (+ lvl 1))]
        [(and (= kind 2) (< idx 16) (< (+ lvl 1) 24))
         (let ([next-opt (kcursor-resolve-internal-child cur lvl idx)])
           (match next-opt
             [(KNoNode)
              (kbtree-cursor-clear! cur)]
             [(KSomeNode ch)
              (kcursor-set-idx! cur lvl idx)
              (kcursor-set-slot! cur (+ lvl 1) ch 0)
              (recur (+ lvl 1))]))]
        [else
         (kbtree-cursor-clear! cur)]))))

;; Inspect ancestor `cur.nodes[lvl]` for a next (`is-desc = #f`) or previous (`is-desc = #t`)
;; sibling child, pruning immediately if the separator guarantees all keys are out of `[lo, hi]`.
;;   kind = 0: pruned by separator or invalid node -> exhausted
;;   kind = 1: no sibling at this level -> ascend to `lvl - 1`
;;   kind = 2: found sibling child at `idx` (`< 16`)
(define-fn (kcursor-check-parent-step [cur : (Ref KBTreeCursor)] [lvl : u64]
                                      [is-desc : bool]) -> KCursorStep
  #:requires (< lvl 24)
  (let ([cidx (kcursor-get-idx cur lvl)])
    (with-view ([slot cur -> nodes array-slice (slice-at lvl)]
                [lo   cur -> lo]
                [hi   cur -> hi])
      (match slot
        [(KNoNode) (KCursorStep 0 0 0)]
        [(KSomeNode sh)
         (with-view ([bn sh -> shared-deref])
           (match bn
             [(KBInternal in)
              (let ([n (field in count)])
                (if is-desc
                    (if (and (> cidx 0) (< cidx n))
                        (let ([sep-idx (- cidx 1)])
                          ;; All keys in `children[sep-idx]` are strictly `< sep[sep-idx]`.
                          (if (> (kinternal-cmp-sep in sep-idx lo) 0)
                              (KCursorStep 2 sep-idx n)
                              (KCursorStep 0 0 0)))
                        (if (= cidx 0)
                            (KCursorStep 1 0 n)
                            (KCursorStep 0 0 0)))
                    (if (and (> n 0) (< cidx (- n 1)))
                        ;; All keys in `children[cidx + 1]` are `>= sep[cidx]`.
                        (if (or (field cur unbounded-hi) (<= (kinternal-cmp-sep in cidx hi) 0))
                            (KCursorStep 2 (+ cidx 1) n)
                            (KCursorStep 0 0 0))
                        (KCursorStep 1 0 n))))]
             [(KBLeaf _)         (KCursorStep 0 0 0)]
             [(KBOnDisk _ _ _ _) (KCursorStep 0 0 0)]))]))))

;; Advance to slot 0 of the next leaf (`is-desc = #f`) or retreat to the last slot of the
;; previous leaf (`is-desc = #t`), or exhaust and clear `cur` if none remain in `[lo, hi]`.
(define-fn (kcursor-step-leaf-paged! [cur : (Mut KBTreeCursor)] [is-desc : bool]) -> Unit
  #:effects (LoadKBNode)
  (let ([d (field cur depth)])
    (if (or (<= d 1) (> d 24))
        (kbtree-cursor-clear! cur)
        (loop ([rem-lvls : u64 (- d 1)]) #:invariant (<= rem-lvls 23)
          (if (= rem-lvls 0)
              (kbtree-cursor-clear! cur)
              (let* ([lvl  (- rem-lvls 1)]
                     [st   (kcursor-check-parent-step cur lvl is-desc)]
                     [kind (field st kind)]
                     [nxt  (field st idx)])
                (cond
                  [(= kind 1)
                   (recur lvl)]
                  [(and (= kind 2) (< nxt 16))
                   (let ([next-opt (kcursor-resolve-internal-child cur lvl nxt)])
                     (match next-opt
                       [(KNoNode)
                        (kbtree-cursor-clear! cur)]
                       [(KSomeNode ch)
                        (kcursor-set-idx! cur lvl nxt)
                        (kcursor-set-slot! cur (+ lvl 1) ch 0)
                        (kcursor-descend-edge-paged! cur (+ lvl 1) is-desc)]))]
                  [else
                   (kbtree-cursor-clear! cur)])))))))

;; Inspect `cur.nodes[lvl]` while seeking `lo` (ASC `is-desc = #f`) or `hi` (DESC `is-desc = #t`).
;;   kind = 0: empty/out-of-range/invalid
;;   kind = 1: landed on valid in-range leaf slot `idx`
;;   kind = 2: internal node; descend into child `idx`
;;   kind = 3: landed in leaf with no key `>= lo` (ASC) or `<= hi` (DESC) — must step to
;;             adjacent leaf (handles stale separators after `kbtree-delete` on slot 0!)
(define-fn (kcursor-inspect-seek-bound [cur : (Ref KBTreeCursor)] [lvl : u64]
                                       [is-desc : bool]) -> KCursorStep
  #:requires (< lvl 24)
  (with-view ([slot cur -> nodes array-slice (slice-at lvl)]
              [lo   cur -> lo]
              [hi   cur -> hi])
    (match slot
      [(KNoNode) (KCursorStep 0 0 0)]
      [(KSomeNode sh)
       (with-view ([bn sh -> shared-deref])
         (match bn
           [(KBLeaf lf)
            (let ([n (field lf count)])
              (if (= n 0)
                  (KCursorStep 0 0 0)
                  (if is-desc
                      (if (field cur unbounded-hi)
                          (let ([last (- n 1)])
                            (if (>= (kleaf-cmp-key lf last lo) 0)
                                (KCursorStep 1 last n)
                                (KCursorStep 0 0 0)))
                          (let ([idx (kleaf-find-pos-n lf n hi)])
                            (cond
                              [(and (< idx n) (= (kleaf-cmp-key lf idx hi) 0))
                               (if (>= (kleaf-cmp-key lf idx lo) 0)
                                   (KCursorStep 1 idx n)
                                   (KCursorStep 0 0 0))]
                              [(> idx 0)
                               (let ([pos (- idx 1)])
                                 (if (>= (kleaf-cmp-key lf pos lo) 0)
                                     (KCursorStep 1 pos n)
                                     (KCursorStep 0 0 0)))]
                              [else
                               (KCursorStep 3 0 n)])))
                      (let ([pos (kleaf-find-pos-n lf n lo)])
                        (if (< pos n)
                            (if (or (field cur unbounded-hi) (<= (kleaf-cmp-key lf pos hi) 0))
                                (KCursorStep 1 pos n)
                                (KCursorStep 0 0 0))
                            (KCursorStep 3 n n))))))]
           [(KBInternal in)
            (let ([n (field in count)])
              (if (= n 0)
                  (KCursorStep 0 0 0)
                  (let ([ci (if is-desc
                                (if (field cur unbounded-hi) (- n 1) (kinternal-find-child-n in n hi))
                                (kinternal-find-child-n in n lo))])
                    (KCursorStep 2 ci n))))]
           [(KBOnDisk _ _ _ _) (KCursorStep 0 0 0)]))])))

(define-fn (kcursor-seek-bound-paged! [cur : (Mut KBTreeCursor)]
                                      [root : (Ref (Shared KBNode))]
                                      [is-desc : bool]) -> Unit
  #:effects (LoadKBNode)
  (let ([root-opt (kbnode-resolve-checked root)])
    (match root-opt
      [(KNoNode) (kbtree-cursor-clear! cur)]
      [(KSomeNode rsh)
       (kcursor-set-slot! cur 0 rsh 0)
       (loop ([lvl : u64 0]) #:invariant (< lvl 24) #:decreases (- 24 lvl)
         (let* ([st   (kcursor-inspect-seek-bound cur lvl is-desc)]
                [kind (field st kind)]
                [idx  (field st idx)])
           (cond
             [(= kind 1)
              (kcursor-set-idx! cur lvl idx)
              (set-field! cur depth (+ lvl 1))
              (set-field! cur leaf-gen (+ (field cur leaf-gen) 1))
              (kbtree-cursor-clear-from! cur (+ lvl 1))]
             [(= kind 3)
              (kcursor-set-idx! cur lvl idx)
              (set-field! cur depth (+ lvl 1))
              (set-field! cur leaf-gen (+ (field cur leaf-gen) 1))
              (kbtree-cursor-clear-from! cur (+ lvl 1))
              (kcursor-step-leaf-paged! cur is-desc)]
             [(and (= kind 2) (< idx 16) (< (+ lvl 1) 24))
              (let ([next-opt (kcursor-resolve-internal-child cur lvl idx)])
                (match next-opt
                  [(KNoNode)
                   (kbtree-cursor-clear! cur)]
                  [(KSomeNode ch)
                   (kcursor-set-idx! cur lvl idx)
                   (kcursor-set-slot! cur (+ lvl 1) ch 0)
                   (recur (+ lvl 1))]))]
             [else
              (kbtree-cursor-clear! cur)])))])))

;; Inspect `cur.nodes[lvl]` while descending to 0-based global rank `rem` via `child-counts`.
(define-fn (kcursor-inspect-seek-rank [cur : (Ref KBTreeCursor)] [lvl : u64]
                                      [rem : u64]) -> KCursorStep
  #:requires (< lvl 24)
  (with-view ([slot cur -> nodes array-slice (slice-at lvl)]
              [lo   cur -> lo]
              [hi   cur -> hi])
    (match slot
      [(KNoNode) (KCursorStep 0 0 0)]
      [(KSomeNode sh)
       (with-view ([bn sh -> shared-deref])
         (match bn
           [(KBLeaf lf)
            (let ([n (field lf count)])
              (if (and (< rem n)
                       (>= (kleaf-cmp-key lf rem lo) 0)
                       (or (field cur unbounded-hi) (<= (kleaf-cmp-key lf rem hi) 0)))
                  (KCursorStep 1 rem n)
                  (KCursorStep 0 0 0)))]
           [(KBInternal in)
            (let ([n (field in count)])
              (with-view ([ccs in -> child-counts])
                (loop ([i : u64 0] [r : u64 rem]) #:invariant (<= i n)
                  (if (< i n)
                      (let ([cc (array-ref ccs i)])
                        (if (< r cc)
                            (KCursorStep 2 i r)
                            (recur (+ i 1) (- r cc))))
                      (KCursorStep 0 0 0)))))]
           [(KBOnDisk _ _ _ _) (KCursorStep 0 0 0)]))])))

(define-fn (kcursor-seek-rank-paged! [cur : (Mut KBTreeCursor)]
                                     [root : (Ref (Shared KBNode))]
                                     [target-rank : u64]) -> Unit
  #:effects (LoadKBNode)
  (let ([root-opt (kbnode-resolve-checked root)])
    (match root-opt
      [(KNoNode) (kbtree-cursor-clear! cur)]
      [(KSomeNode rsh)
       (kcursor-set-slot! cur 0 rsh 0)
       (loop ([lvl : u64 0] [rem : u64 target-rank]) #:invariant (< lvl 24) #:decreases (- 24 lvl)
         (let* ([st       (kcursor-inspect-seek-rank cur lvl rem)]
                [kind     (field st kind)]
                [idx      (field st idx)]
                [next-rem (field st extra)])
           (cond
             [(= kind 1)
              (kcursor-set-idx! cur lvl idx)
              (set-field! cur depth (+ lvl 1))
              (set-field! cur leaf-gen (+ (field cur leaf-gen) 1))
              (kbtree-cursor-clear-from! cur (+ lvl 1))]
             [(and (= kind 2) (< idx 16) (< (+ lvl 1) 24))
              (let ([next-opt (kcursor-resolve-internal-child cur lvl idx)])
                (match next-opt
                  [(KNoNode)
                   (kbtree-cursor-clear! cur)]
                  [(KSomeNode ch)
                   (kcursor-set-idx! cur lvl idx)
                   (kcursor-set-slot! cur (+ lvl 1) ch 0)
                   (recur (+ lvl 1) next-rem)]))]
             [else
              (kbtree-cursor-clear! cur)])))])))

;; Position a freshly cleared cursor over `[lo, hi]` (or `[lo, +inf)` when `unbounded-hi=#t`)
;; with O(log N) `skip-offset`.
(define-fn (kcursor-position-paged! [cur : (Mut KBTreeCursor)]
                                    [root : (Ref (Shared KBNode))]
                                    [lo : (Ref Bytes)]
                                    [hi : (Ref Bytes)]
                                    [skip-offset : u64]
                                    [desc : bool]
                                    [unbounded-hi : bool]) -> Unit
  #:effects (LoadKBNode)
  (let ([total (kbnode-count root)])
    (when (and (or unbounded-hi (<= (bytes-cmp lo hi) 0)) (> total 0))
      (if (= skip-offset 0)
          (kcursor-seek-bound-paged! cur root desc)
          (when (< skip-offset total)
            (let ([r-lo (if (and unbounded-hi (= (bytes-len lo) 0)) 0 (kbtree-rank-lt-paged root lo))]
                  [r-hi (if unbounded-hi total (kbtree-rank-le-paged root hi))])
              (when (> r-hi r-lo)
                (let ([range-cnt (- r-hi r-lo)])
                  (when (< skip-offset range-cnt)
                    (let ([target-rank (if desc
                                           (- (- r-hi 1) skip-offset)
                                           (+ r-lo skip-offset))])
                      (kcursor-seek-rank-paged! cur root target-rank)))))))))))

(define-fn (kbtree-cursor-open-paged [root : (Ref (Shared KBNode))]
                                     [lo : (Ref Bytes)]
                                     [hi : (Ref Bytes)]
                                     [skip-offset : u64]
                                     [desc : bool]) -> KBTreeCursor
  #:effects (LoadKBNode)
  (let ([cur (KBTreeCursor (shared-clone root)
                           (empty-knodes-24)
                           (array-repeat 0 24)
                           0
                           0
                           desc
                           #f
                           (bytes-clone lo)
                           (bytes-clone hi))])
    (kcursor-position-paged! cur root lo hi skip-offset desc #f)
    cur))

(define-fn (kbtree-cursor-open [root : (Ref (Shared KBNode))]
                               [lo : (Ref Bytes)]
                               [hi : (Ref Bytes)]
                               [skip-offset : u64]
                               [desc : bool]) -> KBTreeCursor
  (handle
    (kbtree-cursor-open-paged root lo hi skip-offset desc)
    [(LoadKBNode _p _t) (kbtree-empty)]))

(define-fn (kbtree-cursor-open-all-paged [root : (Ref (Shared KBNode))]
                                         [skip-offset : u64]
                                         [desc : bool]) -> KBTreeCursor
  #:effects (LoadKBNode)
  (let ([empty (bytes-empty)]
        [cur (KBTreeCursor (shared-clone root)
                           (empty-knodes-24)
                           (array-repeat 0 24)
                           0
                           0
                           desc
                           #t
                           (bytes-empty)
                           (bytes-empty))])
    (kcursor-position-paged! cur root empty empty skip-offset desc #t)
    cur))

(define-fn (kbtree-cursor-open-all [root : (Ref (Shared KBNode))]
                                   [skip-offset : u64]
                                   [desc : bool]) -> KBTreeCursor
  (handle
    (kbtree-cursor-open-all-paged root skip-offset desc)
    [(LoadKBNode _p _t) (kbtree-empty)]))

(define-fn (kbtree-cursor-reseek-paged! [cur : (Mut KBTreeCursor)]
                                        [lo : (Ref Bytes)]
                                        [hi : (Ref Bytes)]
                                        [skip-offset : u64]
                                        [desc : bool]) -> Unit
  #:effects (LoadKBNode)
  (kbtree-cursor-clear! cur)
  (set-field! cur desc desc)
  (set-field! cur unbounded-hi #f)
  ;; Keep private copies of the bounds, reusing the cursor's capacity for
  ;; subsequent probes (in particular the inner side of an index join).
  (with-view #:mut ([l cur -> lo] [h cur -> hi])
    (bytes-clear! l)
    (bytes-append! l lo)
    (bytes-clear! h)
    (bytes-append! h hi))
  (let ([root-sh (with-view ([r cur -> root]) (shared-clone r))])
    (kcursor-position-paged! cur root-sh lo hi skip-offset desc #f)))

(define-fn (kbtree-cursor-reseek! [cur : (Mut KBTreeCursor)]
                                  [lo : (Ref Bytes)]
                                  [hi : (Ref Bytes)]
                                  [skip-offset : u64]
                                  [desc : bool]) -> Unit
  (handle
    (kbtree-cursor-reseek-paged! cur lo hi skip-offset desc)
    [(LoadKBNode _p _t) (kbtree-empty)]))

(define-fn (kbtree-cursor-reseek-all-paged! [cur : (Mut KBTreeCursor)]
                                            [skip-offset : u64]
                                            [desc : bool]) -> Unit
  #:effects (LoadKBNode)
  (kbtree-cursor-clear! cur)
  (set-field! cur desc desc)
  (set-field! cur unbounded-hi #t)
  (with-view #:mut ([l cur -> lo] [h cur -> hi])
    (bytes-clear! l)
    (bytes-clear! h))
  (let ([empty   (bytes-empty)]
        [root-sh (with-view ([r cur -> root]) (shared-clone r))])
    (kcursor-position-paged! cur root-sh empty empty skip-offset desc #t)))

(define-fn (kbtree-cursor-reseek-all! [cur : (Mut KBTreeCursor)]
                                      [skip-offset : u64]
                                      [desc : bool]) -> Unit
  (handle
    (kbtree-cursor-reseek-all-paged! cur skip-offset desc)
    [(LoadKBNode _p _t) (kbtree-empty)]))

;; Emit up to `rem-rows` ascending entries from the pinned leaf `cur.nodes[d - 1]`.
(define-fn (kcursor-emit-leaf-asc [cur : (Ref KBTreeCursor)] [d : u64]
                                  [rem-rows : u64]) -> KLeafBatchRes
  #:requires (and (> d 0) (<= d 24) (> rem-rows 0))
  #:effects (KEmitKeySpan)
  (let* ([leaf-lvl (- d 1)]
         [start-i  (kcursor-get-idx cur leaf-lvl)])
    (with-view ([slot cur -> nodes array-slice (slice-at leaf-lvl)]
                [hi   cur -> hi])
      (match slot
        [(KNoNode) (KLeafBatchRes 0 0 2)]
        [(KSomeNode sh)
         (with-view ([bn sh -> shared-deref])
           (match bn
             [(KBLeaf lf)
              (let ([n (field lf count)])
                (cond
                  [(= n 0) (KLeafBatchRes 0 0 2)]
                  [(>= start-i n) (KLeafBatchRes 0 n 1)]
                  [(or (field cur unbounded-hi) (<= (kleaf-cmp-key lf (- n 1) hi) 0))
                   ;; Fast path: entire leaf remainder is <= hi (0 per-key compares)
                   (let* ([avail (- n start-i)]
                          [take  (kmin-u64 rem-rows avail)]
                          [end   (+ start-i take)])
                     (with-view ([koffs lf -> key-offs array-slice]
                                 [klens lf -> key-lens array-slice]
                                 [rids  lf -> rowids array-slice]
                                 [kp    lf -> key-payload])
                       (let ([kplen (bytes-len kp)])
                         (loop ([i : u64 start-i]) #:invariant (and (>= i start-i) (<= i end))
                           (when (< i end)
                             (let* ([off      (zext u64 (slice-ref koffs i))]
                                    [len      (zext u64 (slice-ref klens i))]
                                    [safe-off (if (<= off kplen) off kplen)]
                                    [avail-b  (- kplen safe-off)]
                                    [safe-len (if (<= len avail-b) len avail-b)])
                               (perform KEmitKeySpan kp safe-off safe-len (slice-ref rids i)))
                             (recur (+ i 1))))))
                     (if (< end n)
                         (KLeafBatchRes take end 0)
                         (KLeafBatchRes take n 1)))]
                  [else
                   ;; Boundary leaf straddling hi
                   (with-view ([koffs lf -> key-offs array-slice]
                               [klens lf -> key-lens array-slice]
                               [rids  lf -> rowids array-slice]
                               [kp    lf -> key-payload])
                     (let ([kplen (bytes-len kp)])
                       (loop ([i : u64 start-i] [emitted : u64 0])
                         #:invariant (and (<= i n) (<= emitted rem-rows))
                         (cond
                           [(>= i n)
                            (KLeafBatchRes emitted n 1)]
                           [(> (kleaf-cmp-key lf i hi) 0)
                            (KLeafBatchRes emitted i 2)]
                           [(= emitted rem-rows)
                            (KLeafBatchRes emitted i 0)]
                           [else
                            (let* ([off      (zext u64 (slice-ref koffs i))]
                                   [len      (zext u64 (slice-ref klens i))]
                                   [safe-off (if (<= off kplen) off kplen)]
                                   [avail-b  (- kplen safe-off)]
                                   [safe-len (if (<= len avail-b) len avail-b)])
                              (perform KEmitKeySpan kp safe-off safe-len (slice-ref rids i))
                              (recur (+ i 1) (+ emitted 1)))]))))]))]
             [(KBInternal _)     (KLeafBatchRes 0 0 2)]
             [(KBOnDisk _ _ _ _) (KLeafBatchRes 0 0 2)]))]))))

;; Emit up to `rem-rows` descending entries from the pinned leaf `cur.nodes[d - 1]`.
(define-fn (kcursor-emit-leaf-desc [cur : (Ref KBTreeCursor)] [d : u64]
                                   [rem-rows : u64]) -> KLeafBatchRes
  #:requires (and (> d 0) (<= d 24) (> rem-rows 0))
  #:effects (KEmitKeySpan)
  (let* ([leaf-lvl (- d 1)]
         [start-i  (kcursor-get-idx cur leaf-lvl)])
    (with-view ([slot cur -> nodes array-slice (slice-at leaf-lvl)]
                [lo   cur -> lo])
      (match slot
        [(KNoNode) (KLeafBatchRes 0 0 2)]
        [(KSomeNode sh)
         (with-view ([bn sh -> shared-deref])
           (match bn
             [(KBLeaf lf)
              (let ([n (field lf count)])
                (cond
                  [(or (= n 0) (>= start-i n))
                   (KLeafBatchRes 0 0 2)]
                  [(>= (kleaf-cmp-key lf 0 lo) 0)
                   ;; Fast path: entire leaf prefix [0..start-i] is >= lo (0 per-key compares)
                   (let* ([cur-end (+ start-i 1)]
                          [take    (kmin-u64 rem-rows cur-end)]
                          [stop    (- cur-end take)])
                     (with-view ([koffs lf -> key-offs array-slice]
                                 [klens lf -> key-lens array-slice]
                                 [rids  lf -> rowids array-slice]
                                 [kp    lf -> key-payload])
                       (let ([kplen (bytes-len kp)])
                         (loop ([cur-pos : u64 cur-end])
                           #:invariant (and (>= cur-pos stop) (<= cur-pos cur-end))
                           (when (> cur-pos stop)
                             (let* ([i        (- cur-pos 1)]
                                    [off      (zext u64 (slice-ref koffs i))]
                                    [len      (zext u64 (slice-ref klens i))]
                                    [safe-off (if (<= off kplen) off kplen)]
                                    [avail-b  (- kplen safe-off)]
                                    [safe-len (if (<= len avail-b) len avail-b)])
                               (perform KEmitKeySpan kp safe-off safe-len (slice-ref rids i))
                               (recur i))))))
                     (if (> stop 0)
                         (KLeafBatchRes take (- stop 1) 0)
                         (KLeafBatchRes take 0 1)))]
                  [else
                   ;; Boundary leaf straddling lo
                   (with-view ([koffs lf -> key-offs array-slice]
                               [klens lf -> key-lens array-slice]
                               [rids  lf -> rowids array-slice]
                               [kp    lf -> key-payload])
                     (let ([kplen (bytes-len kp)])
                       (loop ([cur-pos : u64 (+ start-i 1)] [emitted : u64 0])
                         #:invariant (and (<= cur-pos n) (<= emitted rem-rows))
                         (cond
                           [(= cur-pos 0)
                            (KLeafBatchRes emitted 0 1)]
                           [(< (kleaf-cmp-key lf (- cur-pos 1) lo) 0)
                            (KLeafBatchRes emitted 0 2)]
                           [(= emitted rem-rows)
                            (KLeafBatchRes emitted (- cur-pos 1) 0)]
                           [else
                            (let* ([i        (- cur-pos 1)]
                                   [off      (zext u64 (slice-ref koffs i))]
                                   [len      (zext u64 (slice-ref klens i))]
                                   [safe-off (if (<= off kplen) off kplen)]
                                   [avail-b  (- kplen safe-off)]
                                   [safe-len (if (<= len avail-b) len avail-b)])
                              (perform KEmitKeySpan kp safe-off safe-len (slice-ref rids i))
                              (recur i (+ emitted 1)))]))))]))]
             [(KBInternal _)     (KLeafBatchRes 0 0 2)]
             [(KBOnDisk _ _ _ _) (KLeafBatchRes 0 0 2)]))]))))

(define-fn (kbtree-cursor-step-batch-paged! [cur : (Mut KBTreeCursor)] [max-rows : u64]) -> u64
  #:effects (KEmitKeySpan LoadKBNode)
  (if (= max-rows 0)
      0
      (let ([is-desc (field cur desc)])
        (loop ([total : u64 0]) #:invariant (<= total max-rows)
          (let ([d (field cur depth)])
            (if (or (= d 0) (> d 24) (>= total max-rows))
                total
                (let* ([rem       (- max-rows total)]
                       [res       (if is-desc
                                      (kcursor-emit-leaf-desc cur d rem)
                                      (kcursor-emit-leaf-asc cur d rem))]
                       [got       (field res emitted)]
                       [nxt       (field res next-i)]
                       [st        (field res status)]
                       [new-total (if (<= got rem) (+ total got) max-rows)])
                  (cond
                    [(= st 0)
                     (kcursor-set-idx! cur (- d 1) nxt)
                     new-total]
                    [(= st 2)
                     (kbtree-cursor-clear! cur)
                     new-total]
                    [else
                     (kcursor-step-leaf-paged! cur is-desc)
                     (if (and (< new-total max-rows) (> (field cur depth) 0))
                         (recur new-total)
                         new-total)]))))))))

(define-fn (kbtree-cursor-step-batch! [cur : (Mut KBTreeCursor)] [max-rows : u64]) -> u64
  #:effects (KEmitKeySpan)
  (handle
    (kbtree-cursor-step-batch-paged! cur max-rows)
    [(LoadKBNode _p _t) (kbtree-empty)]))

;; Early-stop secondary-index leaf scanners (`KScanKeySpan` returns #t to continue, #f to stop).
;; KLeafBatchRes.status: 0=stopped mid-leaf, 1=leaf end keep going, 2=out-of-range exhaust, 3=stopped at leaf end.
(define-fn (kcursor-scan-leaf-asc [cur : (Ref KBTreeCursor)] [d : u64]) -> KLeafBatchRes
  #:requires (and (> d 0) (<= d 24))
  #:effects (KScanKeySpan)
  (let* ([leaf-lvl (- d 1)]
         [start-i  (kcursor-get-idx cur leaf-lvl)])
    (with-view ([slot cur -> nodes array-slice (slice-at leaf-lvl)]
                [hi   cur -> hi])
      (match slot
        [(KNoNode) (KLeafBatchRes 0 0 2)]
        [(KSomeNode sh)
         (with-view ([bn sh -> shared-deref])
           (match bn
             [(KBLeaf lf)
              (let ([n (field lf count)])
                (cond
                  [(= n 0) (KLeafBatchRes 0 0 2)]
                  [(>= start-i n) (KLeafBatchRes 0 n 1)]
                  [(or (field cur unbounded-hi) (<= (kleaf-cmp-key lf (- n 1) hi) 0))
                   (with-view ([koffs lf -> key-offs array-slice]
                               [klens lf -> key-lens array-slice]
                               [rids  lf -> rowids array-slice]
                               [kp    lf -> key-payload])
                     (let ([kplen (bytes-len kp)])
                       (loop ([i : u64 start-i] [emitted : u64 0]) #:invariant (<= i n)
                         (if (< i n)
                             (let* ([off      (zext u64 (slice-ref koffs i))]
                                    [len      (zext u64 (slice-ref klens i))]
                                    [safe-off (if (<= off kplen) off kplen)]
                                    [avail-b  (- kplen safe-off)]
                                    [safe-len (if (<= len avail-b) len avail-b)]
                                    [cont     (perform KScanKeySpan kp safe-off safe-len (slice-ref rids i))]
                                    [ni       (+! i 1)]
                                    [ne       (+ emitted 1)])
                               (if cont
                                   (recur ni ne)
                                   (KLeafBatchRes ne ni 0)))
                             (KLeafBatchRes emitted n 1)))))]
                  [else
                   (with-view ([koffs lf -> key-offs array-slice]
                               [klens lf -> key-lens array-slice]
                               [rids  lf -> rowids array-slice]
                               [kp    lf -> key-payload])
                     (let ([kplen (bytes-len kp)])
                       (loop ([i : u64 start-i] [emitted : u64 0]) #:invariant (<= i n)
                         (cond
                           [(>= i n) (KLeafBatchRes emitted n 1)]
                           [(> (kleaf-cmp-key lf i hi) 0) (KLeafBatchRes emitted i 2)]
                           [else
                            (let* ([off      (zext u64 (slice-ref koffs i))]
                                   [len      (zext u64 (slice-ref klens i))]
                                   [safe-off (if (<= off kplen) off kplen)]
                                   [avail-b  (- kplen safe-off)]
                                   [safe-len (if (<= len avail-b) len avail-b)]
                                   [cont     (perform KScanKeySpan kp safe-off safe-len (slice-ref rids i))]
                                   [ni       (+! i 1)]
                                   [ne       (+ emitted 1)])
                              (if cont
                                  (recur ni ne)
                                  (KLeafBatchRes ne ni 0)))]))))]))]
             [(KBInternal _)     (KLeafBatchRes 0 0 2)]
             [(KBOnDisk _ _ _ _) (KLeafBatchRes 0 0 2)]))]))))

(define-fn (kcursor-scan-leaf-desc [cur : (Ref KBTreeCursor)] [d : u64]) -> KLeafBatchRes
  #:requires (and (> d 0) (<= d 24))
  #:effects (KScanKeySpan)
  (let* ([leaf-lvl (- d 1)]
         [start-i  (kcursor-get-idx cur leaf-lvl)])
    (with-view ([slot cur -> nodes array-slice (slice-at leaf-lvl)]
                [lo   cur -> lo])
      (match slot
        [(KNoNode) (KLeafBatchRes 0 0 2)]
        [(KSomeNode sh)
         (with-view ([bn sh -> shared-deref])
           (match bn
             [(KBLeaf lf)
              (let ([n (field lf count)])
                (cond
                  [(= n 0) (KLeafBatchRes 0 0 2)]
                  [(>= start-i n) (KLeafBatchRes 0 0 1)]
                  [(>= (kleaf-cmp-key lf 0 lo) 0)
                   (with-view ([koffs lf -> key-offs array-slice]
                               [klens lf -> key-lens array-slice]
                               [rids  lf -> rowids array-slice]
                               [kp    lf -> key-payload])
                     (let ([kplen (bytes-len kp)])
                       (loop ([cur-pos : u64 (+ start-i 1)] [emitted : u64 0]) #:invariant (<= cur-pos n)
                         (if (> cur-pos 0)
                             (let* ([i        (- cur-pos 1)]
                                    [off      (zext u64 (slice-ref koffs i))]
                                    [len      (zext u64 (slice-ref klens i))]
                                    [safe-off (if (<= off kplen) off kplen)]
                                    [avail-b  (- kplen safe-off)]
                                    [safe-len (if (<= len avail-b) len avail-b)]
                                    [cont     (perform KScanKeySpan kp safe-off safe-len (slice-ref rids i))]
                                    [ne       (+ emitted 1)])
                               (if cont
                                   (recur i ne)
                                   (if (> i 0)
                                       (KLeafBatchRes ne (- i 1) 0)
                                       (KLeafBatchRes ne 64 0))))
                             (KLeafBatchRes emitted 0 1)))))]
                  [else
                   (with-view ([koffs lf -> key-offs array-slice]
                               [klens lf -> key-lens array-slice]
                               [rids  lf -> rowids array-slice]
                               [kp    lf -> key-payload])
                     (let ([kplen (bytes-len kp)])
                       (loop ([cur-pos : u64 (+ start-i 1)] [emitted : u64 0]) #:invariant (<= cur-pos n)
                         (cond
                           [(= cur-pos 0) (KLeafBatchRes emitted 0 1)]
                           [(< (kleaf-cmp-key lf (- cur-pos 1) lo) 0) (KLeafBatchRes emitted 0 2)]
                           [else
                            (let* ([i        (- cur-pos 1)]
                                   [off      (zext u64 (slice-ref koffs i))]
                                   [len      (zext u64 (slice-ref klens i))]
                                   [safe-off (if (<= off kplen) off kplen)]
                                   [avail-b  (- kplen safe-off)]
                                   [safe-len (if (<= len avail-b) len avail-b)]
                                   [cont     (perform KScanKeySpan kp safe-off safe-len (slice-ref rids i))]
                                   [ne       (+ emitted 1)])
                              (if cont
                                  (recur i ne)
                                  (if (> i 0)
                                      (KLeafBatchRes ne (- i 1) 0)
                                      (KLeafBatchRes ne 64 0))))]))))]))]
             [(KBInternal _)     (KLeafBatchRes 0 0 2)]
             [(KBOnDisk _ _ _ _) (KLeafBatchRes 0 0 2)]))]))))

(define-fn (kbtree-cursor-scan-paged! [cur : (Mut KBTreeCursor)]) -> u64
  #:effects (KScanKeySpan LoadKBNode)
  (let ([is-desc (field cur desc)])
    (loop ([total : u64 0])
      (let ([d (field cur depth)])
        (if (or (= d 0) (> d 24))
            total
            (let* ([res       (if is-desc
                                  (kcursor-scan-leaf-desc cur d)
                                  (kcursor-scan-leaf-asc cur d))]
                   [got       (field res emitted)]
                   [nxt       (field res next-i)]
                   [st        (field res status)]
                   [new-total (+ total got)])
              (cond
                [(= st 0)
                 (kcursor-set-idx! cur (- d 1) nxt)
                 new-total]
                [(= st 2)
                 (kbtree-cursor-clear! cur)
                 new-total]
                [(= st 3)
                 (kcursor-step-leaf-paged! cur is-desc)
                 new-total]
                [else
                 (kcursor-step-leaf-paged! cur is-desc)
                 (if (> (field cur depth) 0)
                     (recur new-total)
                     new-total)])))))))

(define-fn (kbtree-cursor-scan! [cur : (Mut KBTreeCursor)]) -> u64
  #:effects (KScanKeySpan)
  (handle
    (kbtree-cursor-scan-paged! cur)
    [(LoadKBNode _p _t) (kbtree-empty)]))

;; Zero-copy KV batch & early-stop scan over `KBTreeCursor` (for clustered WITHOUT ROWID tables).
(define-fn (kcursor-emit-leaf-kv-asc [cur : (Ref KBTreeCursor)] [d : u64]
                                     [rem-rows : u64]) -> KLeafBatchRes
  #:requires (and (> d 0) (<= d 24) (> rem-rows 0))
  #:effects (KEmitKvSpan)
  (let* ([leaf-lvl (- d 1)]
         [start-i  (kcursor-get-idx cur leaf-lvl)])
    (with-view ([slot cur -> nodes array-slice (slice-at leaf-lvl)]
                [hi   cur -> hi])
      (match slot
        [(KNoNode) (KLeafBatchRes 0 0 2)]
        [(KSomeNode sh)
         (with-view ([bn sh -> shared-deref])
           (match bn
             [(KBLeaf lf)
              (let ([n (field lf count)])
                (cond
                  [(= n 0) (KLeafBatchRes 0 0 2)]
                  [(>= start-i n) (KLeafBatchRes 0 n 1)]
                  [(or (field cur unbounded-hi) (<= (kleaf-cmp-key lf (- n 1) hi) 0))
                   (let* ([avail (- n start-i)]
                          [take  (kmin-u64 rem-rows avail)]
                          [end   (+ start-i take)])
                     (with-view ([koffs lf -> key-offs array-slice]
                                 [klens lf -> key-lens array-slice]
                                 [voffs lf -> val-offs array-slice]
                                 [vlens lf -> val-lens array-slice]
                                 [kp    lf -> key-payload]
                                 [vp    lf -> val-payload])
                       (let ([kplen (bytes-len kp)] [vplen (bytes-len vp)])
                         (loop ([i : u64 start-i]) #:invariant (and (>= i start-i) (<= i end))
                           (when (< i end)
                             (let* ([koff (kmin-u64 (zext u64 (slice-ref koffs i)) kplen)]
                                    [klen (kmin-u64 (zext u64 (slice-ref klens i)) (- kplen koff))]
                                    [voff (kmin-u64 (zext u64 (slice-ref voffs i)) vplen)]
                                    [vlen (kmin-u64 (zext u64 (slice-ref vlens i)) (- vplen voff))])
                               (perform KEmitKvSpan kp koff klen vp voff vlen))
                             (recur (+ i 1))))))
                     (if (< end n)
                         (KLeafBatchRes take end 0)
                         (KLeafBatchRes take n 1)))]
                  [else
                   (with-view ([koffs lf -> key-offs array-slice]
                               [klens lf -> key-lens array-slice]
                               [voffs lf -> val-offs array-slice]
                               [vlens lf -> val-lens array-slice]
                               [kp    lf -> key-payload]
                               [vp    lf -> val-payload])
                     (let ([kplen (bytes-len kp)] [vplen (bytes-len vp)])
                       (loop ([i : u64 start-i] [emitted : u64 0])
                         #:invariant (and (<= i n) (<= emitted rem-rows))
                         (cond
                           [(>= i n) (KLeafBatchRes emitted n 1)]
                           [(> (kleaf-cmp-key lf i hi) 0) (KLeafBatchRes emitted i 2)]
                           [(= emitted rem-rows) (KLeafBatchRes emitted i 0)]
                           [else
                            (let* ([koff (kmin-u64 (zext u64 (slice-ref koffs i)) kplen)]
                                   [klen (kmin-u64 (zext u64 (slice-ref klens i)) (- kplen koff))]
                                   [voff (kmin-u64 (zext u64 (slice-ref voffs i)) vplen)]
                                   [vlen (kmin-u64 (zext u64 (slice-ref vlens i)) (- vplen voff))])
                              (perform KEmitKvSpan kp koff klen vp voff vlen)
                              (recur (+ i 1) (+ emitted 1)))]))))]))]
             [(KBInternal _)     (KLeafBatchRes 0 0 2)]
             [(KBOnDisk _ _ _ _) (KLeafBatchRes 0 0 2)]))]))))

(define-fn (kcursor-emit-leaf-kv-desc [cur : (Ref KBTreeCursor)] [d : u64]
                                      [rem-rows : u64]) -> KLeafBatchRes
  #:requires (and (> d 0) (<= d 24) (> rem-rows 0))
  #:effects (KEmitKvSpan)
  (let* ([leaf-lvl (- d 1)]
         [start-i  (kcursor-get-idx cur leaf-lvl)])
    (with-view ([slot cur -> nodes array-slice (slice-at leaf-lvl)]
                [lo   cur -> lo])
      (match slot
        [(KNoNode) (KLeafBatchRes 0 0 2)]
        [(KSomeNode sh)
         (with-view ([bn sh -> shared-deref])
           (match bn
             [(KBLeaf lf)
              (let ([n (field lf count)])
                (cond
                  [(= n 0) (KLeafBatchRes 0 0 2)]
                  [(>= start-i n) (KLeafBatchRes 0 0 1)]
                  [(>= (kleaf-cmp-key lf 0 lo) 0)
                   (let* ([cur-end (+ start-i 1)]
                          [take    (kmin-u64 rem-rows cur-end)]
                          [stop    (- cur-end take)])
                     (with-view ([koffs lf -> key-offs array-slice]
                                 [klens lf -> key-lens array-slice]
                                 [voffs lf -> val-offs array-slice]
                                 [vlens lf -> val-lens array-slice]
                                 [kp    lf -> key-payload]
                                 [vp    lf -> val-payload])
                       (let ([kplen (bytes-len kp)] [vplen (bytes-len vp)])
                         (loop ([cur-pos : u64 cur-end])
                           #:invariant (and (>= cur-pos stop) (<= cur-pos cur-end))
                           (when (> cur-pos stop)
                             (let* ([i    (- cur-pos 1)]
                                    [koff (kmin-u64 (zext u64 (slice-ref koffs i)) kplen)]
                                    [klen (kmin-u64 (zext u64 (slice-ref klens i)) (- kplen koff))]
                                    [voff (kmin-u64 (zext u64 (slice-ref voffs i)) vplen)]
                                    [vlen (kmin-u64 (zext u64 (slice-ref vlens i)) (- vplen voff))])
                               (perform KEmitKvSpan kp koff klen vp voff vlen)
                               (recur i))))))
                     (if (> stop 0)
                         (KLeafBatchRes take (- stop 1) 0)
                         (KLeafBatchRes take 0 1)))]
                  [else
                   (with-view ([koffs lf -> key-offs array-slice]
                               [klens lf -> key-lens array-slice]
                               [voffs lf -> val-offs array-slice]
                               [vlens lf -> val-lens array-slice]
                               [kp    lf -> key-payload]
                               [vp    lf -> val-payload])
                     (let ([kplen (bytes-len kp)] [vplen (bytes-len vp)])
                       (loop ([cur-pos : u64 (+ start-i 1)] [emitted : u64 0])
                         #:invariant (and (<= cur-pos n) (<= emitted rem-rows))
                         (cond
                           [(= cur-pos 0) (KLeafBatchRes emitted 0 1)]
                           [(< (kleaf-cmp-key lf (- cur-pos 1) lo) 0) (KLeafBatchRes emitted 0 2)]
                           [(= emitted rem-rows) (KLeafBatchRes emitted (- cur-pos 1) 0)]
                           [else
                            (let* ([i    (- cur-pos 1)]
                                   [koff (kmin-u64 (zext u64 (slice-ref koffs i)) kplen)]
                                   [klen (kmin-u64 (zext u64 (slice-ref klens i)) (- kplen koff))]
                                   [voff (kmin-u64 (zext u64 (slice-ref voffs i)) vplen)]
                                   [vlen (kmin-u64 (zext u64 (slice-ref vlens i)) (- vplen voff))])
                              (perform KEmitKvSpan kp koff klen vp voff vlen)
                              (recur i (+ emitted 1)))]))))]))]
             [(KBInternal _)     (KLeafBatchRes 0 0 2)]
             [(KBOnDisk _ _ _ _) (KLeafBatchRes 0 0 2)]))]))))

(define-fn (kbtree-cursor-step-kv-batch-paged! [cur : (Mut KBTreeCursor)] [max-rows : u64]) -> u64
  #:effects (KEmitKvSpan LoadKBNode)
  (if (= max-rows 0)
      0
      (let ([is-desc (field cur desc)])
        (loop ([total : u64 0]) #:invariant (<= total max-rows)
          (let ([d (field cur depth)])
            (if (or (= d 0) (> d 24) (>= total max-rows))
                total
                (let* ([rem       (- max-rows total)]
                       [res       (if is-desc
                                      (kcursor-emit-leaf-kv-desc cur d rem)
                                      (kcursor-emit-leaf-kv-asc cur d rem))]
                       [got       (field res emitted)]
                       [nxt       (field res next-i)]
                       [st        (field res status)]
                       [new-total (if (<= got rem) (+ total got) max-rows)])
                  (cond
                    [(= st 0)
                     (kcursor-set-idx! cur (- d 1) nxt)
                     new-total]
                    [(= st 2)
                     (kbtree-cursor-clear! cur)
                     new-total]
                    [else
                     (kcursor-step-leaf-paged! cur is-desc)
                     (if (and (< new-total max-rows) (> (field cur depth) 0))
                         (recur new-total)
                         new-total)]))))))))

(define-fn (kbtree-cursor-step-kv-batch! [cur : (Mut KBTreeCursor)] [max-rows : u64]) -> u64
  #:effects (KEmitKvSpan)
  (handle
    (kbtree-cursor-step-kv-batch-paged! cur max-rows)
    [(LoadKBNode _p _t) (kbtree-empty)]))

(define-fn (kcursor-scan-leaf-kv-asc [cur : (Ref KBTreeCursor)] [d : u64]) -> KLeafBatchRes
  #:requires (and (> d 0) (<= d 24))
  #:effects (KScanKvSpan)
  (let* ([leaf-lvl (- d 1)]
         [start-i  (kcursor-get-idx cur leaf-lvl)])
    (with-view ([slot cur -> nodes array-slice (slice-at leaf-lvl)]
                [hi   cur -> hi])
      (match slot
        [(KNoNode) (KLeafBatchRes 0 0 2)]
        [(KSomeNode sh)
         (with-view ([bn sh -> shared-deref])
           (match bn
             [(KBLeaf lf)
              (let ([n (field lf count)])
                (cond
                  [(= n 0) (KLeafBatchRes 0 0 2)]
                  [(>= start-i n) (KLeafBatchRes 0 n 1)]
                  [(or (field cur unbounded-hi) (<= (kleaf-cmp-key lf (- n 1) hi) 0))
                   (with-view ([koffs lf -> key-offs array-slice]
                               [klens lf -> key-lens array-slice]
                               [voffs lf -> val-offs array-slice]
                               [vlens lf -> val-lens array-slice]
                               [kp    lf -> key-payload]
                               [vp    lf -> val-payload])
                     (let ([kplen (bytes-len kp)] [vplen (bytes-len vp)])
                       (loop ([i : u64 start-i] [emitted : u64 0]) #:invariant (<= i n)
                         (if (< i n)
                             (let* ([koff (kmin-u64 (zext u64 (slice-ref koffs i)) kplen)]
                                    [klen (kmin-u64 (zext u64 (slice-ref klens i)) (- kplen koff))]
                                    [voff (kmin-u64 (zext u64 (slice-ref voffs i)) vplen)]
                                    [vlen (kmin-u64 (zext u64 (slice-ref vlens i)) (- vplen voff))]
                                    [cont (perform KScanKvSpan kp koff klen vp voff vlen)]
                                    [ni   (+! i 1)]
                                    [ne   (+ emitted 1)])
                               (if cont
                                   (recur ni ne)
                                   (KLeafBatchRes ne ni 0)))
                             (KLeafBatchRes emitted n 1)))))]
                  [else
                   (with-view ([koffs lf -> key-offs array-slice]
                               [klens lf -> key-lens array-slice]
                               [voffs lf -> val-offs array-slice]
                               [vlens lf -> val-lens array-slice]
                               [kp    lf -> key-payload]
                               [vp    lf -> val-payload])
                     (let ([kplen (bytes-len kp)] [vplen (bytes-len vp)])
                       (loop ([i : u64 start-i] [emitted : u64 0]) #:invariant (<= i n)
                         (cond
                           [(>= i n) (KLeafBatchRes emitted n 1)]
                           [(> (kleaf-cmp-key lf i hi) 0) (KLeafBatchRes emitted i 2)]
                           [else
                            (let* ([koff (kmin-u64 (zext u64 (slice-ref koffs i)) kplen)]
                                   [klen (kmin-u64 (zext u64 (slice-ref klens i)) (- kplen koff))]
                                   [voff (kmin-u64 (zext u64 (slice-ref voffs i)) vplen)]
                                   [vlen (kmin-u64 (zext u64 (slice-ref vlens i)) (- vplen voff))]
                                   [cont (perform KScanKvSpan kp koff klen vp voff vlen)]
                                   [ni   (+! i 1)]
                                   [ne   (+ emitted 1)])
                              (if cont
                                  (recur ni ne)
                                  (KLeafBatchRes ne ni 0)))]))))]))]
             [(KBInternal _)     (KLeafBatchRes 0 0 2)]
             [(KBOnDisk _ _ _ _) (KLeafBatchRes 0 0 2)]))]))))

(define-fn (kcursor-scan-leaf-kv-desc [cur : (Ref KBTreeCursor)] [d : u64]) -> KLeafBatchRes
  #:requires (and (> d 0) (<= d 24))
  #:effects (KScanKvSpan)
  (let* ([leaf-lvl (- d 1)]
         [start-i  (kcursor-get-idx cur leaf-lvl)])
    (with-view ([slot cur -> nodes array-slice (slice-at leaf-lvl)]
                [lo   cur -> lo])
      (match slot
        [(KNoNode) (KLeafBatchRes 0 0 2)]
        [(KSomeNode sh)
         (with-view ([bn sh -> shared-deref])
           (match bn
             [(KBLeaf lf)
              (let ([n (field lf count)])
                (cond
                  [(= n 0) (KLeafBatchRes 0 0 2)]
                  [(>= start-i n) (KLeafBatchRes 0 0 1)]
                  [(>= (kleaf-cmp-key lf 0 lo) 0)
                   (with-view ([koffs lf -> key-offs array-slice]
                               [klens lf -> key-lens array-slice]
                               [voffs lf -> val-offs array-slice]
                               [vlens lf -> val-lens array-slice]
                               [kp    lf -> key-payload]
                               [vp    lf -> val-payload])
                     (let ([kplen (bytes-len kp)] [vplen (bytes-len vp)])
                       (loop ([cur-pos : u64 (+ start-i 1)] [emitted : u64 0]) #:invariant (<= cur-pos n)
                         (if (> cur-pos 0)
                             (let* ([i    (- cur-pos 1)]
                                    [koff (kmin-u64 (zext u64 (slice-ref koffs i)) kplen)]
                                    [klen (kmin-u64 (zext u64 (slice-ref klens i)) (- kplen koff))]
                                    [voff (kmin-u64 (zext u64 (slice-ref voffs i)) vplen)]
                                    [vlen (kmin-u64 (zext u64 (slice-ref vlens i)) (- vplen voff))]
                                    [cont (perform KScanKvSpan kp koff klen vp voff vlen)]
                                    [ne   (+ emitted 1)])
                               (if cont
                                   (recur i ne)
                                   (if (> i 0)
                                       (KLeafBatchRes ne (- i 1) 0)
                                       (KLeafBatchRes ne 64 0))))
                             (KLeafBatchRes emitted 0 1)))))]
                  [else
                   (with-view ([koffs lf -> key-offs array-slice]
                               [klens lf -> key-lens array-slice]
                               [voffs lf -> val-offs array-slice]
                               [vlens lf -> val-lens array-slice]
                               [kp    lf -> key-payload]
                               [vp    lf -> val-payload])
                     (let ([kplen (bytes-len kp)] [vplen (bytes-len vp)])
                       (loop ([cur-pos : u64 (+ start-i 1)] [emitted : u64 0]) #:invariant (<= cur-pos n)
                         (cond
                           [(= cur-pos 0) (KLeafBatchRes emitted 0 1)]
                           [(< (kleaf-cmp-key lf (- cur-pos 1) lo) 0) (KLeafBatchRes emitted 0 2)]
                           [else
                            (let* ([i    (- cur-pos 1)]
                                   [koff (kmin-u64 (zext u64 (slice-ref koffs i)) kplen)]
                                   [klen (kmin-u64 (zext u64 (slice-ref klens i)) (- kplen koff))]
                                   [voff (kmin-u64 (zext u64 (slice-ref voffs i)) vplen)]
                                   [vlen (kmin-u64 (zext u64 (slice-ref vlens i)) (- vplen voff))]
                                   [cont (perform KScanKvSpan kp koff klen vp voff vlen)]
                                   [ne   (+ emitted 1)])
                              (if cont
                                  (recur i ne)
                                  (if (> i 0)
                                      (KLeafBatchRes ne (- i 1) 0)
                                      (KLeafBatchRes ne 64 0))))]))))]))]
             [(KBInternal _)     (KLeafBatchRes 0 0 2)]
             [(KBOnDisk _ _ _ _) (KLeafBatchRes 0 0 2)]))]))))

(define-fn (kbtree-cursor-scan-kv-paged! [cur : (Mut KBTreeCursor)]) -> u64
  #:effects (KScanKvSpan LoadKBNode)
  (let ([is-desc (field cur desc)])
    (loop ([total : u64 0])
      (let ([d (field cur depth)])
        (if (or (= d 0) (> d 24))
            total
            (let* ([res       (if is-desc
                                  (kcursor-scan-leaf-kv-desc cur d)
                                  (kcursor-scan-leaf-kv-asc cur d))]
                   [got       (field res emitted)]
                   [nxt       (field res next-i)]
                   [st        (field res status)]
                   [new-total (+ total got)])
              (cond
                [(= st 0)
                 (kcursor-set-idx! cur (- d 1) nxt)
                 new-total]
                [(= st 2)
                 (kbtree-cursor-clear! cur)
                 new-total]
                [(= st 3)
                 (kcursor-step-leaf-paged! cur is-desc)
                 new-total]
                [else
                 (kcursor-step-leaf-paged! cur is-desc)
                 (if (> (field cur depth) 0)
                     (recur new-total)
                     new-total)])))))))

(define-fn (kbtree-cursor-scan-kv! [cur : (Mut KBTreeCursor)]) -> u64
  #:effects (KScanKvSpan)
  (handle
    (kbtree-cursor-scan-kv-paged! cur)
    [(LoadKBNode _p _t) (kbtree-empty)]))
