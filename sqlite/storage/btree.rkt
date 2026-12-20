#lang bedrock

;; Multi-Level Counted Copy-on-Write B+Tree of Immutable `(Shared BNode)` Pages.
;;
;; Leaves hold up to 64 rows, split before their encoding outgrows one 4 KiB page
;; (`bleaf-fits-page?`). Internal nodes hold up to 32 children / 31 separators, with
;; half-full threshold BTREE_MIN = 16:
;;   - Arbitrary tree depth (height 1: up to 64 rows, height 2: up to 2,048,
;;     height 3: up to 65,536, height 4: >2,000,000 rows)
;;   - Counted internal pages (`subtree-count : u64`, `child-counts : (Array u64 32)`):
;;     O(1) `btree-count`, O(log N) `btree-rank-lt` / `btree-rank-le` / `btree-count-range`
;;     / `btree-nth-span` (ZERO sibling child dereferences), and O(log N + limit)
;;     offset-jumping `btree-scan-range-offset-span-untracked`.
;;   - Packed contiguous leaf payload arena (`val-offs : (Array u32 64)`,
;;     `val-lens : (Array u32 64)`, `payload : Bytes`): ONE pre-sized `bytes-with-cap`
;;     allocation per CoW leaf and ONE `free` on leaf drop (one malloc/free per leaf,
;;     zero holes, zero per-slot `bytes-clone` allocations).
;;   - Branchless count-search (`bbtree` Principle #2) inside `LeafNode` (`leaf-count-lt`)
;;     and `InternalNode` (`internal-find-child`): zero data-dependent exit branches,
;;     lowering to branchless ARM64 `cmp` + `cinc` / NEON vector compare.
;;   - Zero-copy span lookup & range scan entrypoints (`btree-get-span`,
;;     `btree-get-span-untracked`, `btree-scan-range-span`,
;;     `btree-scan-range-span-untracked`) emitting borrowed `(Ref Bytes, off, len)`
;;     spans directly from each leaf's packed payload buffer with ZERO heap allocations.
;;   - Pure Copy-on-Write: NEVER mutates an existing `(Shared BNode)`; snapshots are O(1)
;;     `shared-clone` / `retain` handles reclaimed automatically by atomic refcounts.
;;   - Real delete underflow rebalancing (borrow from left/right sibling, merge with
;;     left/right sibling, internal-node rebalance, and root collapse on single-child root),
;;     preserving `max(old_left.max-ver, old_right.max-ver, ver)` so SSI delete tracking
;;     remains 100% sound across all splits, borrows, merges, and root shrinks.
;;   - Mandatory `Track` / `TrackRange` call effects on reads & scans so the Bedrock
;;     specializer generates a zero-overhead read-only path AND an SSI-tracked path.
;;   - Per-key & per-range `max-ver` conflict detection with O(1) unchanged-subtree skipping
;;     and exact delete detection (zero false positives on disjoint keys in the same leaf).

;;   - Lazy on-disk paged CoW nodes (`BOnDisk`), compile-time-specialized `#:call`
;;     page fault-in (`LoadBNode`), dirty-only bottom-up flushing (`btree-flush-dirty` /
;;     `StoreBPage`), and exact replaced-page retirement (`RetireBPage`), while keeping
;;     zero overhead and 100% compatibility for in-memory (`:memory:`) callers.

(require bedrock/std/vec
         "../common/bytes.rkt"
         "../format/cow-format.rkt"
         "page-cache.rkt")

(provide BTREE_ORDER
         BTREE_LEAF_ORDER
         BTREE_LEAF_MIN
         BTREE_MIN
         Track
         TrackRange
         EmitKv
         EmitValSpan
         EmitKvSpan
         ScanKvSpan
         LoadBNode
         PeekBNode
         PrefetchBPage
         StoreBPage
         RetireBPage
         OptBytes NoBytes SomeBytes
         OptNode NoNode SomeNode
         LeafNode
         InternalNode
         BNode BLeaf BInternal BOnDisk
         PutOutcome PutSingle PutSplit
         BBulkEntry
         BPackedItem
         BMERGE_DELETE_LEN
         btree-merge-rebuild-paged
         leaf-val-copy
         leaf-count-lt
         internal-find-child
         bnode-count
         bnode-max-ver
         btree-disk-pid
         btree-disk-txid
         btree-make-ondisk
         bnode-resolve
         bnode-retire-if-disk!
         bnode-from-cow-leaf
         bnode-from-cow-internal
         btree-flush-dirty
         btree-retire-all!
         btree-empty
         btree-empty-with-ver
         btree-is-empty?
         btree-max-ver
         btree-height
         btree-height-paged
         btree-count
         btree-leaf-count
         btree-leaf-count-paged
         btree-verify-invariants
         btree-verify-invariants-paged
         btree-rank-lt
         btree-rank-lt-paged
         btree-rank-le
         btree-rank-le-paged
         btree-count-range
         btree-count-range-paged
         btree-nth-span
         btree-nth-span-paged
         btree-has-key?
         btree-has-key-paged?
         btree-get
         btree-get-paged
         btree-get-untracked
         btree-get-untracked-paged
         btree-get-span
         btree-get-span-paged
         btree-get-span-untracked
         btree-get-span-untracked-paged
         btree-get-span-untracked-cow-fast
         btree-put
         btree-put-paged
         btree-delete
         btree-delete-paged
         btree-scan-range
         btree-scan-range-paged
         btree-scan-all
         btree-scan-all-paged
         btree-scan-range-span
         btree-scan-range-span-paged
         btree-scan-range-span-untracked
         btree-scan-range-span-untracked-paged
         btree-scan-range-span-untracked-cow-fast
         btree-scan-range-span-untracked-prefetch-paged
         btree-prefetch-key-cached
         btree-scan-range-offset-span-untracked
         btree-scan-range-offset-span-untracked-paged
         btree-scan-range-offset-desc-span-untracked
         btree-scan-range-offset-desc-span-untracked-paged
         btree-range-edge-span-untracked
         btree-range-edge-span-untracked-paged
         btree-from-sorted
         btree-from-sorted-packed
         btree-key-modified-since?
         btree-key-modified-since-paged?
         btree-range-modified-since?
         btree-range-modified-since-paged?
         BTreeCursor
         btree-cursor-empty
         btree-cursor-open-paged
         btree-cursor-open
         btree-cursor-reseek-paged!
         btree-cursor-reseek!
         btree-cursor-valid?
         btree-cursor-step-batch-paged!
         btree-cursor-step-batch!
         btree-cursor-scan-paged!
         btree-cursor-scan!
         btree-cursor-leaf-gen
         btree-cursor-clone-leaf
         btree-cursor-prefetch-siblings!)

;; ============================================================================
;; Constants & Effects
;; ============================================================================

(define-fn (BTREE_ORDER) -> u64 32)
(define-fn (BTREE_MIN)   -> u64 16)
;; Leaves: at most 64 rows. A leaf is underfull below 16 rows and 1 KiB of values
;; (`bnode-underfull?`); one with more than 16 can lend a row to a sibling.
(define-fn (BTREE_LEAF_ORDER) -> u64 64)
(define-fn (BTREE_LEAF_MIN)   -> u64 16)

(define-effect (Track [key : i64]) -> Unit #:call)
(define-effect (TrackRange [lo : i64] [hi : i64]) -> Unit #:call)
(define-effect (EmitKv [key : i64] [val : (Ref Bytes)]) -> Unit #:call)
(define-effect (EmitValSpan [buf : (Ref Bytes)] [off : u64] [len : u64]) -> Unit #:call)
(define-effect (EmitKvSpan [key : i64] [buf : (Ref Bytes)] [off : u64] [len : u64]) -> Unit #:call)
(define-effect (ScanKvSpan [key : i64] [buf : (Ref Bytes)] [off : u64] [len : u64]) -> bool #:call)
(define-effect (LoadBNode [pid : u64] [txid : u64]) -> (Shared BNode) #:call)
(define-effect (PeekBNode [pid : u64] [txid : u64]) -> OptNode #:call)
(define-effect (PrefetchBPage [pid : u64]) -> Unit #:call)
(define-effect (StoreBPage [page-type : u8] [payload : (Ref Bytes)]) -> u64 #:call)
(define-effect (RetireBPage [pid : u64]) -> Unit #:call)

;; ============================================================================
;; Data Structures (leaves up to 64 rows; internal nodes order 32, half-full 16)
;; ============================================================================

(define-union OptBytes
  (NoBytes)
  (SomeBytes [val : Bytes]))

(define-union OptNode
  (NoNode)
  (SomeNode [node : (Shared BNode)]))

;; Compact 32-byte inline child slot inside `InternalNode.children`: avoids allocating
;; 1.6 KiB `(Shared BNode)` stubs for unloaded on-disk children (~33x RSS reduction on
;; cached internal pages, 0 heap allocations on internal decode, and 1 fewer pointer chase).
(define-union BChild
  (BChildNone)
  (BChildNode [node : (Shared BNode)])
  (BChildDisk [pid : u64] [txid : u64] [max-ver : u64]))

;; Packed contiguous slotted CoW leaf:
;;   - `keys[0..count-1]` strictly ascending
;;   - `disk-pid` / `disk-txid`: 0 for newly created/modified dirty nodes, > 0 when loaded from disk
;;   - Value for slot `i < count` lives at `payload[val-offs[i] .. val-offs[i] + val-lens[i])`
;;   - Every live slot satisfies `val-offs[i] + val-lens[i] <= bytes-len(payload)`
;; Invariant: 0 <= count <= 64; a non-root leaf has count >= 1. Leaves split before their
;; encoding outgrows one page (`bleaf-fits-page?`), so most hold fewer than 64 rows.
(define-struct LeafNode #:layout c
  [count     : u64]
  [max-ver   : u64]
  [disk-pid  : u64]
  [disk-txid : u64]
  [keys      : (Array i64 64)]
  [val-offs  : (Array u32 64)]
  [val-lens  : (Array u32 64)]
  [vers      : (Array u64 64)]
  [payload   : Bytes])

;; Invariant:
;;   - Root internal: 2 <= count <= 32; non-root internal: 16 <= count <= 32
;;   - `disk-pid` / `disk-txid`: 0 for newly created/modified dirty nodes, > 0 when loaded from disk
;;   - children[0..count-1] are BChildNode or BChildDisk
;;   - child-counts[i] == btree-count(children[i]) for all 0 <= i < count
;;   - subtree-count == sum_{i=0..count-1} child-counts[i]
;;   - sep-keys[j] separates children[j] (< sep-keys[j]) and children[j+1] (>= sep-keys[j])
;;   - key < sep-keys[j] routes left to children[<= j]; key >= sep-keys[j] routes right
(define-struct InternalNode #:layout c
  [count         : u64]
  [subtree-count : u64]
  [max-ver       : u64]
  [disk-pid      : u64]
  [disk-txid     : u64]
  [child-counts  : (Array u64 32)]
  [sep-keys      : (Array i64 31)]
  [children      : (Array BChild 32)])

(define-union BNode
  (BLeaf     [leaf : LeafNode])
  (BInternal [node : InternalNode])
  (BOnDisk   [pid : u64] [txid : u64] [count : u64] [max-ver : u64]))

(define-union PutOutcome
  (PutSingle [node : (Shared BNode)])
  (PutSplit  [left : (Shared BNode)] [sep : i64] [right : (Shared BNode)]))

(define-union DelOutcome
  (DelUnchanged)
  (DelChanged [node : (Shared BNode)]))

(define-union RebalOutcome
  (RebalNone)
  (RebalPair   [left : (Shared BNode)] [sep : i64] [right : (Shared BNode)])
  (RebalMerged [node : (Shared BNode)]))

;; Bulk-loading input structs (owned entry for public API, packed POD item for zero-alloc MVCC)
(define-struct BBulkEntry #:layout c
  [key : i64]
  [val : Bytes])

(define-struct BPackedItem #:layout c
  [key  : i64]
  [voff : u32]
  [vlen : u32])

(define-struct BLevelItem #:layout c
  [first-key : i64]
  [node      : (Shared BNode)])

(define-struct VerifyRes #:layout c
  [height : i64]
  [count  : u64])

;; ============================================================================
;; Low-Level Helpers
;; ============================================================================

(define-fn (max-u64 [a : u64] [b : u64]) -> u64
  #:inline always
  (if (> a b) a b))

(define-fn (min-u64 [a : u64] [b : u64]) -> u64
  #:inline always
  #:ensures (and (<= result a) (<= result b) (or (= result a) (= result b)))
  (if (< a b) a b))

(define-fn (clamp32 [n : u64]) -> u64
  #:inline always
  #:ensures (<= result 32)
  (if (> n 32) 32 n))

;; Leaf row counts (`BTREE_LEAF_ORDER`).
(define-fn (clamp64 [n : u64]) -> u64
  #:inline always
  #:ensures (<= result 64)
  (if (> n 64) 64 n))

;; `v` clamped into `[1 .. hi]`.
(define-fn (bclamp-1-to [v : u64] [hi : u64]) -> u64
  #:requires (>= hi 1)
  #:ensures (and (>= result 1) (<= result hi))
  (if (< v 1) 1 (if (> v hi) hi v)))

(define-fn (bool->u64 [b : bool]) -> u64
  #:inline always
  #:ensures (<= result 1)
  (if b 1 0))

(define-fn (empty-nodes-32) -> (Array BChild 32)
  (array-make (BChildNone) (BChildNone) (BChildNone) (BChildNone)
              (BChildNone) (BChildNone) (BChildNone) (BChildNone)
              (BChildNone) (BChildNone) (BChildNone) (BChildNone)
              (BChildNone) (BChildNone) (BChildNone) (BChildNone)
              (BChildNone) (BChildNone) (BChildNone) (BChildNone)
              (BChildNone) (BChildNone) (BChildNone) (BChildNone)
              (BChildNone) (BChildNone) (BChildNone) (BChildNone)
              (BChildNone) (BChildNone) (BChildNone) (BChildNone)))

(define-fn (leaf-empty) -> LeafNode
  (LeafNode 0 0 0 0
            (array-repeat 0 64)
            (array-repeat 0 64)
            (array-repeat 0 64)
            (array-repeat 0 64)
            (bytes-empty)))

(define-fn (leaf-empty-with-cap [cap : u64]) -> LeafNode
  (LeafNode 0 0 0 0
            (array-repeat 0 64)
            (array-repeat 0 64)
            (array-repeat 0 64)
            (array-repeat 0 64)
            (bytes-with-cap cap)))

(define-fn (internal-empty) -> InternalNode
  (InternalNode 0 0 0 0 0 (array-repeat 0 32) (array-repeat 0 31) (empty-nodes-32)))

(define-fn (opt-node-clone [on : (Ref OptNode)]) -> OptNode
  (match on
    [(NoNode) (NoNode)]
    [(SomeNode sh) (SomeNode (shared-clone sh))]))

(define-fn (bchild-clone [c : (Ref BChild)]) -> BChild
  (match c
    [(BChildNone) (BChildNone)]
    [(BChildNode sh) (BChildNode (shared-clone sh))]
    [(BChildDisk pid txid mv) (BChildDisk pid txid mv)]))

(define-fn (bchild-from-node [ch : (Shared BNode)]) -> BChild
  (let ([disk (with-view ([bn (shared-deref ch)])
                (match bn
                  [(BOnDisk pid txid _cnt mv) (BChildDisk pid txid mv)]
                  [_ (BChildNone)]))])
    (match disk
      [(BChildDisk pid txid mv) (BChildDisk pid txid mv)]
      [_ (BChildNode ch)])))

(define-fn (leaf-key-at [leaf : (Ref LeafNode)] [i : u64]) -> i64
  #:inline always
  #:requires (< i 64)
  (with-view ([ks leaf -> (field keys) array-slice])
    (slice-ref ks i)))

(define-fn (leaf-get-ver [leaf : (Ref LeafNode)] [i : u64]) -> u64
  #:inline always
  #:requires (< i 64)
  (with-view ([vs leaf -> (field vers) array-slice])
    (slice-ref vs i)))

(define-fn (leaf-get-off [leaf : (Ref LeafNode)] [i : u64]) -> u64
  #:inline always
  #:requires (< i 64)
  (with-view ([offs leaf -> (field val-offs) array-slice])
    (zext u64 (slice-ref offs i))))

(define-fn (leaf-get-len [leaf : (Ref LeafNode)] [i : u64]) -> u64
  #:inline always
  #:requires (< i 64)
  (with-view ([lens leaf -> (field val-lens) array-slice])
    (zext u64 (slice-ref lens i))))

;; Copy the packed payload slice for slot `idx` into a fresh owned `Bytes` (1 allocation).
(define-fn (leaf-val-copy [lf : (Ref LeafNode)] [idx : u64]) -> Bytes
  #:requires (< idx 64)
  (with-view ([offs lf -> (field val-offs) array-slice]
              [lens lf -> (field val-lens) array-slice]
              [p    (field lf payload)])
    (let* ([off  (zext u64 (slice-ref offs idx))]
           [len  (zext u64 (slice-ref lens idx))]
           [plen (bytes-len p)])
      (if (<= (+ off len) plen)
          (bytes-sub-copy p off len)
          (bytes-empty)))))

;; Exact total payload bytes of slots `[start .. end)` in `src` (for single-alloc `bytes-with-cap`).
;; Uses 4-lane `(Simd u32 4)` accumulation with unrolled 0..3 remainder.
(define-fn (leaf-range-payload-size [src : (Ref LeafNode)] [start : u64] [end : u64]) -> u64
  #:requires (and (<= start end) (<= end 64))
  (let ([cnt (- end start)])
    (with-view ([lens src -> (field val-lens) array-slice])
      (let-view ([sub (sub-slice lens start cnt)])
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
                                  (zext u64 (slice-ref sub (+! i 2))))])))))))))

;; Append new/updated entry `(key, val, ver)` at slot `di` in `dst`, packing `val` into `dst.payload`.
(define-fn (leaf-set-entry! [dst : (Mut LeafNode)] [di : u64]
                            [key : i64] [val : (Ref Bytes)] [ver : u64]) -> Unit
  #:requires (< di 64)
  (let ([off : u64 (with-view ([dp (field dst payload)]) (bytes-len dp))]
        [len : u64 (bytes-len val)])
    (with-view #:mut ([dp (field dst payload)])
      (bytes-append! dp val))
    (with-view #:mut ([dks   (field dst keys)])     (array-set! dks   di key))
    (with-view #:mut ([doffs (field dst val-offs)]) (array-set! doffs di (trunc u32 off)))
    (with-view #:mut ([dlens (field dst val-lens)]) (array-set! dlens di (trunc u32 len)))
    (with-view #:mut ([dvrs  (field dst vers)])     (array-set! dvrs  di ver))))

;; Append entry from flat `arena[avoff..avoff+avlen)` directly into `dst.payload` (zero alloc).
(define-fn (leaf-set-packed-entry! [dst : (Mut LeafNode)] [di : u64]
                                   [key : i64]
                                   [arena : (Ref Bytes)] [avoff : u64] [avlen : u64]
                                   [ver : u64]) -> Unit
  #:requires (< di 64)
  (let ([off : u64 (with-view ([dp (field dst payload)]) (bytes-len dp))])
    (when (> avlen 0)
      (with-view #:mut ([dp (field dst payload)])
        (bytes-append-sub! dp arena avoff avlen)))
    (let ([actual-len (- (with-view ([dp (field dst payload)]) (bytes-len dp)) off)])
      (with-view #:mut ([dks   (field dst keys)])     (array-set! dks   di key))
      (with-view #:mut ([doffs (field dst val-offs)]) (array-set! doffs di (trunc u32 off)))
      (with-view #:mut ([dlens (field dst val-lens)]) (array-set! dlens di (trunc u32 actual-len)))
      (with-view #:mut ([dvrs  (field dst vers)])     (array-set! dvrs  di ver)))))

;; Copy unchanged entry `src[si]` into `dst[di]` with ZERO intermediate `Bytes` allocations.
(define-fn (leaf-copy-entry! [dst : (Mut LeafNode)] [di : u64]
                             [src : (Ref LeafNode)] [si : u64]) -> Unit
  #:inline never #:cold
  #:requires (and (< di 64) (< si 64))
  (let* ([k    (leaf-key-at src si)]
         [vr   (leaf-get-ver src si)]
         [soff (leaf-get-off src si)]
         [slen (leaf-get-len src si)]
         [doff (with-view ([dp (field dst payload)]) (bytes-len dp))])
    (with-view ([sp (field src payload)])
      (when (<= (+ soff slen) (bytes-len sp))
        (with-view #:mut ([dp (field dst payload)])
          (bytes-append-sub! dp sp soff slen))))
    (let ([actual-len (- (with-view ([dp (field dst payload)]) (bytes-len dp)) doff)])
      (with-view #:mut ([dks   (field dst keys)])     (array-set! dks   di k))
      (with-view #:mut ([doffs (field dst val-offs)]) (array-set! doffs di (trunc u32 doff)))
      (with-view #:mut ([dlens (field dst val-lens)]) (array-set! dlens di (trunc u32 actual-len)))
      (with-view #:mut ([dvrs  (field dst vers)])     (array-set! dvrs  di vr)))))

(define-fn (leaf-vals-contiguous? [src : (Ref LeafNode)] [start : u64] [end : u64]) -> bool
  #:requires (and (<= start end) (<= end 64))
  (if (= start end)
      #t
      (with-view ([offs src -> (field val-offs) array-slice]
                  [lens src -> (field val-lens) array-slice]
                  [sp   (field src payload)])
        (let ([base (zext u64 (slice-ref offs start))]
              [plen (bytes-len sp)])
          (loop ([i : u64 start] [expect : u64 base]) #:invariant (and (>= i start) (<= i end))
            (if (< i end)
                (let ([off (zext u64 (slice-ref offs i))]
                      [len (zext u64 (slice-ref lens i))])
                  (if (and (= off expect) (<= (+ off len) plen))
                      (recur (+! i 1) (+ off len))
                      #f))
                #t))))))

;; Copy `cnt` u32 offsets from `src` to `dst`, adding wrapping `delta` to each element.
;; Uses `slice-copy!` (`llvm.memcpy`) when `delta == 0`, else 4-wide `(Simd u32 4)` `simd-add`.
(define-fn (copy-shifted-u32! [dst : (Mut (Slice u32 cnt))] [src : (Ref (Slice u32 cnt))]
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

;; Copy `cnt` entries from `src[src-start .. src-start+cnt)` to `dst[dst-start .. dst-start+cnt)`.
;; Uses ONE contiguous `bytes-append-sub!`, `slice-copy!` (`llvm.memcpy`) for keys/lens/vers,
;; and SIMD `copy-shifted-u32!` for val-offs!
(define-fn (leaf-copy-range! [dst : (Mut LeafNode)] [dst-start : u64]
                             [src : (Ref LeafNode)] [src-start : u64]
                             [cnt : u64]) -> Unit
  #:requires (and (<= dst-start 64)
                  (<= src-start 64)
                  (<= cnt (- 64 dst-start))
                  (<= cnt (- 64 src-start)))
  (when (> cnt 0)
    (let ([src-end (+! src-start cnt)])
      (if (likely (leaf-vals-contiguous? src src-start src-end))
          (let* ([v-base    (leaf-get-off src src-start)]
                 [last-idx  (- src-end 1)]
                 [last-end  (+ (leaf-get-off src last-idx) (leaf-get-len src last-idx))]
                 [v-total   (if (>= last-end v-base) (- last-end v-base) 0)]
                 [dst-vbase (with-view ([dp (field dst payload)]) (bytes-len dp))]
                 [delta     (- (trunc u32 dst-vbase) (trunc u32 v-base))])
            (when (> v-total 0)
              (with-view ([sp (field src payload)])
                (with-view #:mut ([dp (field dst payload)])
                  (bytes-append-sub! dp sp v-base v-total))))
            (with-view ([sks src -> (field keys) array-slice])
              (with-view #:mut ([dks dst -> (field keys) array-slice])
                (slice-copy! dks dst-start sks src-start cnt)))
            (with-view ([slens src -> (field val-lens) array-slice])
              (with-view #:mut ([dlens dst -> (field val-lens) array-slice])
                (slice-copy! dlens dst-start slens src-start cnt)))
            (with-view ([svers src -> (field vers) array-slice])
              (with-view #:mut ([dvers dst -> (field vers) array-slice])
                (slice-copy! dvers dst-start svers src-start cnt)))
            (with-view ([soffs src -> (field val-offs) array-slice])
              (with-view #:mut ([doffs dst -> (field val-offs) array-slice])
                (let-view ([ss (sub-slice soffs src-start cnt)])
                  (let-view #:mut ([ds (sub-slice doffs dst-start cnt)])
                    (copy-shifted-u32! ds ss cnt delta))))))
          (loop ([k : u64 0]) #:invariant (<= k cnt)
            (when (< k cnt)
              (leaf-copy-entry! dst (+! dst-start k) src (+! src-start k))
              (recur (+! k 1))))))))

(define-fn (leaf-single [key : i64] [val : (Ref Bytes)] [ver : u64]) -> LeafNode
  (let ([nl (leaf-empty-with-cap (bytes-len val))])
    (set-field! nl count 1)
    (set-field! nl max-ver ver)
    (leaf-set-entry! nl 0 key val ver)
    nl))

(define-fn (bnode-count [node : (Ref (Shared BNode))]) -> u64
  (with-view ([bn (shared-deref node)])
    (match bn
      [(BLeaf lf)           (clamp64 (field lf count))]
      [(BInternal in)       (field in subtree-count)]
      [(BOnDisk _p _t c _m) c])))

(define-fn (bnode-max-ver [node : (Ref (Shared BNode))]) -> u64
  (with-view ([bn (shared-deref node)])
    (match bn
      [(BLeaf lf)           (field lf max-ver)]
      [(BInternal in)       (field in max-ver)]
      [(BOnDisk _p _t _c m) m])))

(define-fn (btree-disk-pid [node : (Ref (Shared BNode))]) -> u64
  (with-view ([bn (shared-deref node)])
    (match bn
      [(BLeaf lf)           (field lf disk-pid)]
      [(BInternal in)       (field in disk-pid)]
      [(BOnDisk p _t _c _m) p])))

(define-fn (btree-disk-txid [node : (Ref (Shared BNode))]) -> u64
  (with-view ([bn (shared-deref node)])
    (match bn
      [(BLeaf lf)           (field lf disk-txid)]
      [(BInternal in)       (field in disk-txid)]
      [(BOnDisk _p t _c _m) t])))

(define-fn (btree-make-ondisk [pid : u64] [txid : u64] [count : u64] [max-ver : u64]) -> (Shared BNode)
  (share (BOnDisk pid txid count max-ver)))

(define-fn (bnode-resolve [node : (Ref (Shared BNode))]) -> (Shared BNode)
  #:effects (LoadBNode)
  (with-view ([bn (shared-deref node)])
    (match bn
      [(BOnDisk pid txid _cnt _mv) (perform LoadBNode pid txid)]
      [_ (shared-clone node)])))

(define-fn (bnode-retire-if-disk! [node : (Ref (Shared BNode))]) -> Unit
  #:effects (RetireBPage)
  (let ([pid (btree-disk-pid node)])
    (when (> pid 0)
      (perform RetireBPage pid))))

(define-fn (internal-get-sep [node : (Ref InternalNode)] [i : u64]) -> i64
  #:inline always
  #:requires (< i 31)
  (with-view ([ss node -> (field sep-keys) array-slice])
    (slice-ref ss i)))

(define-fn (internal-set-sep! [dst : (Mut InternalNode)] [di : u64] [sep : i64]) -> Unit
  #:inline always
  #:requires (< di 31)
  (with-view #:mut ([ds (field dst sep-keys)])
    (array-set! ds di sep)))

(define-fn (internal-get-child-subtree-count [node : (Ref InternalNode)] [i : u64]) -> u64
  #:inline always
  #:requires (< i 32)
  (with-view ([ccs node -> (field child-counts) array-slice])
    (slice-ref ccs i)))

;; 4-lane SIMD sum of `xs[0..cnt)` with unrolled 0..3 remainder.
(define-fn (u64-slice-sum-prefix [xs : (Ref (Slice u64 32))] [cnt : u64]) -> u64
  #:inline always
  #:requires (<= cnt 32)
  (let ([vzero (simd-splat (Simd u64 4) 0)])
    (loop ([i : u64 0] [vacc : (Simd u64 4) vzero]) #:invariant (<= i cnt)
      (if (and (>= cnt 4) (<= i (- cnt 4)))
          (recur (+! i 4) (simd-add vacc (simd-load (Simd u64 4) xs i)))
          (let ([base (simd-reduce-add vacc)]
                [rem  (- cnt i)])
            (cond
              [(= rem 0) base]
              [(= rem 1) (+ base (slice-ref xs i))]
              [(= rem 2) (+ (+ base (slice-ref xs i)) (slice-ref xs (+! i 1)))]
              [else      (+ (+ (+ base (slice-ref xs i)) (slice-ref xs (+! i 1)))
                            (slice-ref xs (+! i 2)))]))))))

(define-fn (internal-recompute-subtree-count! [dst : (Mut InternalNode)]) -> Unit
  (let* ([n (clamp32 (field dst count))]
         [total
          (with-view ([ccs dst -> (field child-counts) array-slice])
            (u64-slice-sum-prefix ccs n))])
    (set-field! dst subtree-count total)))

(define-fn (internal-prefix-count [node : (Ref InternalNode)] [ci : u64]) -> u64
  #:requires (<= ci 32)
  (with-view ([ccs node -> (field child-counts) array-slice])
    (u64-slice-sum-prefix ccs ci)))

(define-fn (internal-set-child! [dst : (Mut InternalNode)] [di : u64]
                                [ch : (Shared BNode)]) -> Unit
  #:requires (< di 32)
  (let ([cc (bnode-count ch)])
    (with-view #:mut ([dccs (field dst child-counts)])
      (array-set! dccs di cc))
    (with-view #:mut ([dcs (field dst children)])
      (array-set! dcs di (bchild-from-node ch)))))

(define-fn (internal-copy-child! [dst : (Mut InternalNode)] [di : u64]
                                 [src : (Ref InternalNode)] [si : u64]) -> Unit
  #:requires (and (< di 32) (< si 32))
  (let ([cc (internal-get-child-subtree-count src si)]
        [ch (with-view ([item src -> (field children) array-slice (slice-at si)])
              (bchild-clone item))])
    (with-view #:mut ([dccs (field dst child-counts)])
      (array-set! dccs di cc))
    (with-view #:mut ([dcs (field dst children)])
      (array-set! dcs di ch))))

;; Bulk copy `cnt` separator keys from `src[src-start..)` to `dst[dst-start..)`.
(define-fn (internal-copy-seps! [dst : (Mut InternalNode)] [dst-start : u64]
                                [src : (Ref InternalNode)] [src-start : u64]
                                [cnt : u64]) -> Unit
  #:inline always
  #:requires (and (<= dst-start 31)
                  (<= src-start 31)
                  (<= cnt (- 31 dst-start))
                  (<= cnt (- 31 src-start)))
  (when (> cnt 0)
    (with-view ([sss src -> (field sep-keys) array-slice])
      (with-view #:mut ([dss dst -> (field sep-keys) array-slice])
        (slice-copy! dss dst-start sss src-start cnt)))))

;; Clone children slots `[start .. end)` from `src` into `dst` (counts already copied).
(define-fn (internal-clone-children-range! [dst : (Mut InternalNode)]
                                           [src : (Ref InternalNode)]
                                           [start : u64] [end : u64]) -> Unit
  #:inline always
  #:requires (and (<= start end) (<= end 32))
  (with-view ([scs src -> (field children) array-slice])
    (loop ([i : u64 start]) #:invariant (and (>= i start) (<= i end))
      (when (< i end)
        (let ([ch (with-view ([item (slice-at scs i)])
                    (bchild-clone item))])
          (with-view #:mut ([dcs (field dst children)])
            (array-set! dcs i ch)))
        (recur (+! i 1))))))

(define-fn (internal-clone [src : (Ref InternalNode)]) -> InternalNode
  (let* ([n   (clamp32 (field src count))]
         [dst (InternalNode n
                            (field src subtree-count)
                            (field src max-ver)
                            0
                            0
                            (field src child-counts)
                            (field src sep-keys)
                            (empty-nodes-32))])
    (internal-clone-children-range! dst src 0 n)
    dst))

;; Path-copy replacing child `cidx` without cloning+dropping the old `cidx` handle
;; (saves 2 atomic refcount RMWs per tree level) and updating `subtree-count` in O(1).
(define-fn (internal-replace-child [in : (Ref InternalNode)] [cidx : u64]
                                   [new-ch : (Shared BNode)] [mv : u64]) -> (Shared BNode)
  #:requires (< cidx 32)
  (let* ([n       (clamp32 (field in count))]
         [old-cc  (internal-get-child-subtree-count in cidx)]
         [new-cc  (bnode-count new-ch)]
         [old-sub (field in subtree-count)]
         [ni      (InternalNode n
                                old-sub
                                mv
                                0
                                0
                                (field in child-counts)
                                (field in sep-keys)
                                (empty-nodes-32))])
    (if (< cidx n)
        (begin
          (internal-clone-children-range! ni in 0 cidx)
          (internal-clone-children-range! ni in (+! cidx 1) n))
        (internal-clone-children-range! ni in 0 n))
    (with-view #:mut ([dccs (field ni child-counts)])
      (array-set! dccs cidx new-cc))
    (with-view #:mut ([dcs (field ni children)])
      (array-set! dcs cidx (bchild-from-node new-ch)))
    (if (and (< cidx n) (likely (>= old-sub old-cc)))
        (set-field! ni subtree-count (+ (- old-sub old-cc) new-cc))
        (internal-recompute-subtree-count! ni))
    (share (BInternal ni))))

;; Whether `node` needs rows from a sibling after a delete: a leaf with fewer than
;; `BTREE_LEAF_MIN` rows and under 1 KiB of values, an internal node with fewer than
;; `BTREE_MIN` children. An unloaded node counts as underfull.
(define-fn (bnode-underfull? [node : (Ref (Shared BNode))]) -> bool
  (with-view ([bn (shared-deref node)])
    (match bn
      [(BLeaf lf)
       (let ([n (clamp64 (field lf count))])
         (and (< n 16) (< (leaf-range-payload-size lf 0 n) 1024)))]
      [(BInternal in)        (< (clamp32 (field in count)) 16)]
      [(BOnDisk _p _t _c _m) #t])))

(define-fn (bnode-entry-count-loaded [node : (Ref (Shared BNode))]) -> u64
  (with-view ([bn (shared-deref node)])
    (match bn
      [(BLeaf lf)           (clamp64 (field lf count))]
      [(BInternal in)       (clamp32 (field in count))]
      [(BOnDisk _p _t _c _m) 0])))

(define-fn (internal-resolve-child [in : (Ref InternalNode)] [idx : u64]) -> OptNode
  #:requires (< idx 32)
  #:effects (LoadBNode)
  (with-view ([slot in -> (field children) array-slice (slice-at idx)])
    (match slot
      [(BChildNone) (NoNode)]
      [(BChildNode ch) (SomeNode (bnode-resolve ch))]
      [(BChildDisk pid txid _mv) (SomeNode (perform LoadBNode pid txid))])))

(define-fn (internal-retire-child-if-disk! [in : (Ref InternalNode)] [idx : u64]) -> Unit
  #:requires (< idx 32)
  #:effects (RetireBPage)
  (with-view ([slot in -> (field children) array-slice (slice-at idx)])
    (match slot
      [(BChildNone) (void)]
      [(BChildNode ch) (bnode-retire-if-disk! ch)]
      [(BChildDisk pid _txid _mv)
       (when (> pid 0)
         (perform RetireBPage pid))])))

;; ============================================================================
;; On-Disk CoW Page Codecs <-> BNode Converters, Dirty-Only Flush & Retire All
;; ============================================================================

;; Materialize an immutable resident `BLeaf` from decoded `CowBLeafData` stamped with `(pid, txid)`.
(define-fn (bnode-from-cow-leaf [d : CowBLeafData] [pid : u64] [txid : u64]) -> (Shared BNode)
  (let ([p (replace-field! d payload (bytes-empty))])
    (share (BLeaf (LeafNode (field d count)
                            (field d max-ver)
                            pid
                            txid
                            (field d keys)
                            (field d val-offs)
                            (field d val-lens)
                            (field d vers)
                            p)))))

;; Materialize an immutable resident `BInternal` from decoded `CowBInternalData` stamped with
;; `(pid, txid)`. Every child is populated lazily as `BOnDisk` with ZERO recursive page faults.
(define-fn (bnode-from-cow-internal [d : CowBInternalData] [pid : u64] [txid : u64]) -> (Shared BNode)
  (let* ([cnt (clamp32 (field d count))]
         [in  (InternalNode cnt
                            (field d subtree-count)
                            (field d max-ver)
                            pid
                            txid
                            (field d child-counts)
                            (field d sep-keys)
                            (empty-nodes-32))])
    (with-view ([cpids  d -> (field child-pids) array-slice]
                [ctxids d -> (field child-txids) array-slice]
                [cmvers d -> (field child-max-vers) array-slice])
      (loop ([i : u64 0]) #:invariant (<= i cnt)
        (when (< i cnt)
          (with-view #:mut ([dcs (field in children)])
            (array-set! dcs i (BChildDisk (slice-ref cpids i)
                                          (slice-ref ctxids i)
                                          (slice-ref cmvers i))))
          (recur (+ i 1)))))
    (share (BInternal in))))

;; Bottom-up dirty-only CoW page flush:
;;   - `BOnDisk`: already flushed -> O(1) `shared-clone`, 0 writes.
;;   - `BLeaf` / `BInternal` with `disk-pid > 0`: already on disk -> dehydrates to `BOnDisk` in O(1).
;;   - Dirty (`disk-pid == 0`): recursively flushes dirty children, encodes via `cow-bleaf-encode`
;;     / `cow-binternal-encode`, persists via `StoreBPage`, returns dehydrated `BOnDisk`.
(define-fn (btree-flush-dirty [node : (Ref (Shared BNode))] [commit-txid : u64]) -> (Shared BNode)
  #:effects (StoreBPage)
  (with-view ([bn (shared-deref node)])
    (match bn
      [(BOnDisk _p _t _c _m)
       (shared-clone node)]
      [(BLeaf lf)
       (let ([dpid (field lf disk-pid)]
             [cnt  (clamp64 (field lf count))]
             [mv   (field lf max-ver)])
         (if (> dpid 0)
             (share (BOnDisk dpid (field lf disk-txid) cnt mv))
             (let* ([p    (with-view ([lp (field lf payload)]) (bytes-clone lp))]
                    [dat  (CowBLeafData cnt mv
                                        (field lf keys)
                                        (field lf val-offs)
                                        (field lf val-lens)
                                        (field lf vers)
                                        p)]
                    [enc  (cow-bleaf-encode dat)]
                    [npid (perform StoreBPage (COW_PT_BLEAF) enc)])
               (share (BOnDisk npid commit-txid cnt mv)))))]
      [(BInternal in)
       (let ([dpid   (field in disk-pid)]
             [subcnt (field in subtree-count)]
             [mv     (field in max-ver)])
         (if (> dpid 0)
             (share (BOnDisk dpid (field in disk-txid) subcnt mv))
             (let* ([cnt (clamp32 (field in count))]
                    [dat (CowBInternalData cnt subcnt mv
                                           (field in sep-keys)
                                           (array-repeat 0 32)
                                           (array-repeat 0 32)
                                           (array-repeat 0 32)
                                           (array-repeat 0 32))])
               (with-view ([cs in -> (field children) array-slice])
                 (loop ([i : u64 0]) #:invariant (<= i cnt)
                   (when (< i cnt)
                     (with-view ([slot (slice-at cs i)])
                       (match slot
                         [(BChildNone) (void)]
                         [(BChildDisk cpid ctxid cmv)
                          (let ([ccnt (internal-get-child-subtree-count in i)])
                            (with-view #:mut ([ccs  (field dat child-counts)])   (array-set! ccs  i ccnt))
                            (with-view #:mut ([pids (field dat child-pids)])     (array-set! pids i cpid))
                            (with-view #:mut ([txs  (field dat child-txids)])    (array-set! txs  i ctxid))
                            (with-view #:mut ([mvs  (field dat child-max-vers)]) (array-set! mvs  i cmv)))]
                         [(BChildNode ch)
                          (let* ([flushed (btree-flush-dirty ch commit-txid)]
                                 [ccnt    (btree-count flushed)]
                                 [cpid    (btree-disk-pid flushed)]
                                 [ctxid   (btree-disk-txid flushed)]
                                 [cmv     (btree-max-ver flushed)])
                            (with-view #:mut ([ccs  (field dat child-counts)])   (array-set! ccs  i ccnt))
                            (with-view #:mut ([pids (field dat child-pids)])     (array-set! pids i cpid))
                            (with-view #:mut ([txs  (field dat child-txids)])    (array-set! txs  i ctxid))
                            (with-view #:mut ([mvs  (field dat child-max-vers)]) (array-set! mvs  i cmv)))]))
                     (recur (+ i 1)))))
               (let* ([enc  (cow-binternal-encode dat)]
                      [npid (perform StoreBPage (COW_PT_BINTERNAL) enc)])
                 (share (BOnDisk npid commit-txid subcnt mv))))))])))

;; Retire EVERY on-disk page reachable from `node` (used by DROP TABLE / TRUNCATE).
;; Also recurses through dirty `BInternal` nodes (`disk-pid == 0`) to retire any on-disk subtrees.
(define-fn (btree-retire-all-children! [in : (Ref InternalNode)]) -> Unit
  #:effects (LoadBNode RetireBPage)
  (let ([n (clamp32 (field in count))])
    (with-view ([cs in -> (field children) array-slice])
      (loop ([i : u64 0]) #:invariant (<= i n)
        (when (< i n)
          (with-view ([slot (slice-at cs i)])
            (match slot
              [(BChildNone) (void)]
              [(BChildNode ch) (btree-retire-all! ch)]
              [(BChildDisk pid txid _mv)
               (when (> pid 0)
                 (unless (cow-node-leaf? pid)
                   (let ([loaded (perform LoadBNode pid txid)])
                     (with-view ([lbn (shared-deref loaded)])
                       (match lbn
                         [(BInternal cin) (btree-retire-all-children! cin)]
                         [_ (void)]))))
                 (perform RetireBPage pid))]))
          (recur (+ i 1)))))))

(define-fn (btree-retire-all! [node : (Ref (Shared BNode))]) -> Unit
  #:effects (LoadBNode RetireBPage)
  (with-view ([bn (shared-deref node)])
    (match bn
      [(BLeaf lf)
       (let ([pid (field lf disk-pid)])
         (when (> pid 0)
           (perform RetireBPage pid)))]
      [(BInternal in)
       (btree-retire-all-children! in)
       (let ([pid (field in disk-pid)])
         (when (> pid 0)
           (perform RetireBPage pid)))]
      [(BOnDisk pid txid _cnt _mv)
       (when (> pid 0)
         (unless (cow-node-leaf? pid)
           (let ([loaded (perform LoadBNode pid txid)])
             (with-view ([lbn (shared-deref loaded)])
               (match lbn
                 [(BInternal in) (btree-retire-all-children! in)]
                 [_ (void)]))))
         (perform RetireBPage pid))])))

;; ============================================================================
;; SIMD Branchless Count-Search (`bbtree` Principle #2)
;; ============================================================================

;; SIMD branchless count-search in `LeafNode`: counts how many keys in `[0 .. count)`
;; are strictly `< target`. Uses `(Simd i64 4)` vector accumulation + unrolled 0..3 tail
;; (eliminating LLVM auto-vectorized scalar tail epilogues) with Z3-proven slice bounds
;; and zero unsafe.
(define-fn (leaf-count-lt [lf : (Ref LeafNode)] [target : i64]) -> u64
  #:ensures (<= result 64)
  (let* ([n     (clamp64 (field lf count))]
         [vtgt  (simd-splat (Simd i64 4) target)]
         [vone  (simd-splat (Simd u64 4) 1)]
         [vzero (simd-splat (Simd u64 4) 0)])
    (with-view ([ks lf -> (field keys) array-slice])
      (loop ([i : u64 0] [vacc : (Simd u64 4) vzero]) #:invariant (<= i n)
        (if (and (>= n 4) (<= i (- n 4)))
            (let* ([v    (simd-load (Simd i64 4) ks i)]
                   [step (simd-select (simd-lt v vtgt) vone vzero)])
              (recur (+! i 4) (simd-add vacc step)))
            (let ([base (min-u64 (simd-reduce-add vacc) i)]
                  [rem  (- n i)])
              (cond
                [(= rem 0) base]
                [(= rem 1)
                 (let ([s0 (bool->u64 (< (slice-ref ks i) target))])
                   (+! base s0))]
                [(= rem 2)
                 (let ([s0 (bool->u64 (< (slice-ref ks i) target))]
                       [s1 (bool->u64 (< (slice-ref ks (+! i 1)) target))])
                   (+! (+! base s0) s1))]
                [else
                 (let ([s0 (bool->u64 (< (slice-ref ks i) target))]
                       [s1 (bool->u64 (< (slice-ref ks (+! i 1)) target))]
                       [s2 (bool->u64 (< (slice-ref ks (+! i 2)) target))])
                   (+! (+! (+! base s0) s1) s2))])))))))

;; SIMD branchless count-search in `LeafNode`: counts how many keys in `[0 .. count)`
;; are `<= target`. Zero data-dependent exit branches; unrolled 0..3 remainder.
(define-fn (leaf-count-le [lf : (Ref LeafNode)] [target : i64]) -> u64
  #:ensures (<= result 64)
  (let* ([n     (clamp64 (field lf count))]
         [vtgt  (simd-splat (Simd i64 4) target)]
         [vone  (simd-splat (Simd u64 4) 1)]
         [vzero (simd-splat (Simd u64 4) 0)])
    (with-view ([ks lf -> (field keys) array-slice])
      (loop ([i : u64 0] [vacc : (Simd u64 4) vzero]) #:invariant (<= i n)
        (if (and (>= n 4) (<= i (- n 4)))
            (let* ([v    (simd-load (Simd i64 4) ks i)]
                   [step (simd-select (simd-le v vtgt) vone vzero)])
              (recur (+! i 4) (simd-add vacc step)))
            (let ([base (min-u64 (simd-reduce-add vacc) i)]
                  [rem  (- n i)])
              (cond
                [(= rem 0) base]
                [(= rem 1)
                 (let ([s0 (bool->u64 (<= (slice-ref ks i) target))])
                   (+! base s0))]
                [(= rem 2)
                 (let ([s0 (bool->u64 (<= (slice-ref ks i) target))]
                       [s1 (bool->u64 (<= (slice-ref ks (+! i 1)) target))])
                   (+! (+! base s0) s1))]
                [else
                 (let ([s0 (bool->u64 (<= (slice-ref ks i) target))]
                       [s1 (bool->u64 (<= (slice-ref ks (+! i 1)) target))]
                       [s2 (bool->u64 (<= (slice-ref ks (+! i 2)) target))])
                   (+! (+! (+! base s0) s1) s2))])))))))

;; SIMD branchless count-search in `InternalNode`: counts how many separators in
;; `[0 .. count-1)` satisfy `sep[j] <= target`. Because `target < sep[j]` routes
;; left (`<= j`) and `target >= sep[j]` routes right (`> j`), the count equals the
;; exact child index in `[0 .. count-1]` with zero data-dependent exit branches.
(define-fn (internal-find-child [nd : (Ref InternalNode)] [target : i64]) -> u64
  #:ensures (< result 32)
  (let ([n (clamp32 (field nd count))])
    (if (<= n 1)
        0
        (let* ([scnt  (- n 1)]
               [vtgt  (simd-splat (Simd i64 4) target)]
               [vone  (simd-splat (Simd u64 4) 1)]
               [vzero (simd-splat (Simd u64 4) 0)])
          (with-view ([seps nd -> (field sep-keys) array-slice])
            (loop ([i : u64 0] [vacc : (Simd u64 4) vzero]) #:invariant (<= i scnt)
              (if (and (>= scnt 4) (<= i (- scnt 4)))
                  (let* ([v    (simd-load (Simd i64 4) seps i)]
                         [step (simd-select (simd-le v vtgt) vone vzero)])
                    (recur (+! i 4) (simd-add vacc step)))
                  (let ([base (min-u64 (simd-reduce-add vacc) i)]
                        [rem  (- scnt i)])
                    (cond
                      [(= rem 0) base]
                      [(= rem 1)
                       (let ([s0 (bool->u64 (<= (slice-ref seps i) target))])
                         (+! base s0))]
                      [(= rem 2)
                       (let ([s0 (bool->u64 (<= (slice-ref seps i) target))]
                             [s1 (bool->u64 (<= (slice-ref seps (+! i 1)) target))])
                         (+! (+! base s0) s1))]
                      [else
                       (let ([s0 (bool->u64 (<= (slice-ref seps i) target))]
                             [s1 (bool->u64 (<= (slice-ref seps (+! i 1)) target))]
                             [s2 (bool->u64 (<= (slice-ref seps (+! i 2)) target))])
                         (+! (+! (+! base s0) s1) s2))])))))))))

;; ============================================================================
;; Public Construction, Introspection & Invariant Verification
;; ============================================================================

(define-fn (btree-empty) -> (Shared BNode)
  (share (BLeaf (leaf-empty))))

(define-fn (btree-empty-with-ver [ver : u64]) -> (Shared BNode)
  (let ([lf (leaf-empty)])
    (set-field! lf max-ver ver)
    (share (BLeaf lf))))

(define-fn (btree-is-empty? [root : (Ref (Shared BNode))]) -> bool
  (= (bnode-count root) 0))

(define-fn (btree-max-ver [root : (Ref (Shared BNode))]) -> u64
  (bnode-max-ver root))

(define-fn (bnode-height-loaded [bn : (Ref BNode)]) -> u64
  #:effects (LoadBNode)
  (match bn
    [(BLeaf _) 1]
    [(BInternal in)
     (let ([n (clamp32 (field in count))])
       (if (= n 0)
           1
           (with-view ([first-ch in -> (field children) array-slice (slice-at 0)])
             (match first-ch
               [(BChildNone) 1]
               [(BChildNode ch) (+ 1 (btree-height-paged ch))]
               [(BChildDisk pid txid _mv)
                (let ([loaded (perform LoadBNode pid txid)])
                  (with-view ([lbn (shared-deref loaded)])
                    (+ 1 (bnode-height-loaded lbn))))]))))]
    [(BOnDisk _p _t _c _m) 1]))

(define-fn (btree-height-paged [root : (Ref (Shared BNode))]) -> u64
  #:effects (LoadBNode)
  (with-view ([bn (shared-deref root)])
    (match bn
      [(BOnDisk pid txid _cnt _mv)
       (let ([loaded (perform LoadBNode pid txid)])
         (with-view ([lbn (shared-deref loaded)])
           (bnode-height-loaded lbn)))]
      [_ (bnode-height-loaded bn)])))

(define-fn (btree-height [root : (Ref (Shared BNode))]) -> u64
  (handle
    (btree-height-paged root)
    [(LoadBNode _p _t) (btree-empty)]))

(define-fn (btree-count [root : (Ref (Shared BNode))]) -> u64
  (bnode-count root))

(define-fn (bnode-leaf-count-loaded [bn : (Ref BNode)]) -> u64
  #:effects (LoadBNode)
  (match bn
    [(BLeaf _) 1]
    [(BInternal in)
     (let ([n (clamp32 (field in count))])
       (with-view ([cs in -> (field children) array-slice])
         (loop ([i : u64 0] [acc : u64 0]) #:invariant (<= i n)
           (if (< i n)
               (let ([sub : u64 (with-view ([slot (slice-at cs i)])
                                  (match slot
                                    [(BChildNone) 0]
                                    [(BChildNode ch) (btree-leaf-count-paged ch)]
                                    [(BChildDisk pid txid _mv)
                                     (let ([loaded (perform LoadBNode pid txid)])
                                       (with-view ([lbn (shared-deref loaded)])
                                         (bnode-leaf-count-loaded lbn)))]))])
                 (recur (+ i 1) (+ acc sub)))
               acc))))]
    [(BOnDisk _p _t _c _m) 0]))

(define-fn (btree-leaf-count-paged [root : (Ref (Shared BNode))]) -> u64
  #:effects (LoadBNode)
  (with-view ([bn (shared-deref root)])
    (match bn
      [(BOnDisk pid txid _cnt _mv)
       (let ([loaded (perform LoadBNode pid txid)])
         (with-view ([lbn (shared-deref loaded)])
           (bnode-leaf-count-loaded lbn)))]
      [_ (bnode-leaf-count-loaded bn)])))

(define-fn (btree-leaf-count [root : (Ref (Shared BNode))]) -> u64
  (handle
    (btree-leaf-count-paged root)
    [(LoadBNode _p _t) (btree-empty)]))

;; Returns `(VerifyRes height actual-count)` with `height >= 1` if ALL B+Tree invariants hold,
;; or `(VerifyRes -1 0)` on any violation:
;;   - Strictly sorted keys inside every leaf
;;   - Packed leaf payload bounds: `val-offs[i] + val-lens[i] <= bytes-len(payload)` for all `i < count`
;;   - Global separator ordering (every key in child j is >= sep[j-1] and < sep[j])
;;   - Uniform depth across all root-to-leaf paths
;;   - Fill invariants: non-root leaf/internal count in [16, 32], root internal count in [2, 32]
;;   - Monotonic `max-ver`: node.max-ver >= child.max-ver / entry.ver
;;   - Counted invariants: `child-counts[i] == actual_count(children[i])` for all `0 <= i < count`
;;     AND `subtree-count == sum_{i=0..count-1} child-counts[i]`
;;   - On-disk stub consistency: `BOnDisk.count == actual_count` and `BOnDisk.max-ver == loaded.max-ver`
(define-fn (bnode-verify-loaded [bn : (Ref BNode)]
                                [is-root : bool]
                                [has-lo : bool] [lo-bound : i64]
                                [has-hi : bool] [hi-bound : i64]) -> VerifyRes
  #:effects (LoadBNode)
  (match bn
    [(BLeaf lf)
     (let ([raw-n (field lf count)]
           [mv    (field lf max-ver)])
       (cond
         [(> raw-n 64) (VerifyRes -1 0)]
         [(and (not is-root) (= raw-n 0)) (VerifyRes -1 0)]
         [else
          (let ([n    (clamp64 raw-n)]
                [plen (with-view ([p (field lf payload)]) (bytes-len p))])
            (let ([ok
                   (loop ([i : u64 0]) #:invariant (<= i n)
                     (if (< i n)
                         (let ([k   (leaf-key-at lf i)]
                               [v   (leaf-get-ver lf i)]
                               [off (leaf-get-off lf i)]
                               [len (leaf-get-len lf i)])
                           (cond
                             [(> v mv) #f]
                             [(> (+ off len) plen) #f]
                             [(and has-lo (< k lo-bound)) #f]
                             [(and has-hi (>= k hi-bound)) #f]
                             [(and (> i 0) (<= k (leaf-key-at lf (- i 1)))) #f]
                             [else (recur (+ i 1))]))
                         #t))])
              (if ok (VerifyRes 1 n) (VerifyRes -1 0))))]))]
    [(BInternal in)
     (let ([raw-n (field in count)]
           [mv    (field in max-ver)])
       (cond
         [(or (> raw-n 32) (< raw-n 2)) (VerifyRes -1 0)]
         [(and (not is-root) (< raw-n 16)) (VerifyRes -1 0)]
         [else
          (let ([n raw-n])
            ;; Verify separators are strictly sorted and within parent bounds
            (let ([scnt (- n 1)])
              (let ([seps-ok
                     (loop ([s : u64 0]) #:invariant (<= s scnt)
                       (if (< s scnt)
                           (let ([sk (internal-get-sep in s)])
                             (cond
                               [(and has-lo (< sk lo-bound)) #f]
                               [(and has-hi (>= sk hi-bound)) #f]
                               [(and (> s 0) (<= sk (internal-get-sep in (- s 1)))) #f]
                               [else (recur (+ s 1))]))
                           #t))])
                (if (not seps-ok)
                    (VerifyRes -1 0)
                    (with-view ([cs in -> (field children) array-slice])
                      (let ([res
                             (loop ([j : u64 0] [exp-h : i64 0] [sum-cnt : u64 0]) #:invariant (<= j n)
                               (if (< j n)
                                   (let* ([c-has-lo (if (> j 0) #t has-lo)]
                                          [c-lo     (if (> j 0) (internal-get-sep in (- j 1)) lo-bound)]
                                          [c-has-hi (if (< (+ j 1) n) #t has-hi)]
                                          [c-hi     (if (< (+ j 1) n) (internal-get-sep in j) hi-bound)]
                                          [cc-j     (internal-get-child-subtree-count in j)]
                                          [ch-res : VerifyRes
                                           (with-view ([slot (slice-at cs j)])
                                             (match slot
                                               [(BChildNone) (VerifyRes -1 0)]
                                               [(BChildNode ch)
                                                (if (> (btree-max-ver ch) mv)
                                                    (VerifyRes -1 0)
                                                    (bnode-verify-rec ch #f c-has-lo c-lo c-has-hi c-hi))]
                                               [(BChildDisk pid txid cmv)
                                                (if (> cmv mv)
                                                    (VerifyRes -1 0)
                                                    (let* ([loaded (perform LoadBNode pid txid)]
                                                           [vres   (with-view ([lbn (shared-deref loaded)])
                                                                     (bnode-verify-loaded lbn #f c-has-lo c-lo c-has-hi c-hi))])
                                                      (if (and (> (field vres height) 0)
                                                               (= (field vres count) cc-j)
                                                               (= (bnode-max-ver loaded) cmv))
                                                          vres
                                                          (VerifyRes -1 0))))]))]
                                          [ch-h (field ch-res height)]
                                          [ch-c (field ch-res count)])
                                     (cond
                                       [(<= ch-h 0) (VerifyRes -1 0)]
                                       [(and (> exp-h 0) (!= ch-h exp-h)) (VerifyRes -1 0)]
                                       [(!= cc-j ch-c) (VerifyRes -1 0)]
                                       [else (recur (+ j 1) ch-h (+ sum-cnt ch-c))]))
                                   (VerifyRes exp-h sum-cnt)))])
                        (let ([child-h (field res height)]
                              [total-c (field res count)])
                          (if (and (> child-h 0) (= (field in subtree-count) total-c))
                              (VerifyRes (+ child-h 1) total-c)
                              (VerifyRes -1 0)))))))))]))]
    [(BOnDisk _p _t _c _m) (VerifyRes -1 0)]))

(define-fn (bnode-verify-rec [root : (Ref (Shared BNode))]
                             [is-root : bool]
                             [has-lo : bool] [lo-bound : i64]
                             [has-hi : bool] [hi-bound : i64]) -> VerifyRes
  #:effects (LoadBNode)
  (with-view ([bn (shared-deref root)])
    (match bn
      [(BOnDisk pid txid cnt mv)
       (let* ([loaded (perform LoadBNode pid txid)]
              [res    (with-view ([lbn (shared-deref loaded)])
                        (bnode-verify-loaded lbn is-root has-lo lo-bound has-hi hi-bound))])
         (if (and (> (field res height) 0)
                  (= (field res count) cnt)
                  (= (bnode-max-ver loaded) mv))
             res
             (VerifyRes -1 0)))]
      [_ (bnode-verify-loaded bn is-root has-lo lo-bound has-hi hi-bound)])))

(define-fn (btree-verify-invariants-paged [root : (Ref (Shared BNode))]) -> bool
  #:effects (LoadBNode)
  (let ([res (bnode-verify-rec root #t #f 0 #f 0)])
    (> (field res height) 0)))

(define-fn (btree-verify-invariants [root : (Ref (Shared BNode))]) -> bool
  (handle
    (btree-verify-invariants-paged root)
    [(LoadBNode _p _t) (btree-empty)]))

;; ============================================================================
;; O(log N) Order-Statistic Queries (Rank, Range Count, k-th Element)
;; ============================================================================

(define-fn (bnode-rank-lt-loaded [bn : (Ref BNode)] [key : i64]) -> u64
  #:effects (LoadBNode)
  (match bn
    [(BLeaf lf)
     (leaf-count-lt lf key)]
    [(BInternal in)
     (let ([n (clamp32 (field in count))])
       (if (= n 0)
           0
           (let* ([ci     (min-u64 (internal-find-child in key) (- n 1))]
                  [prefix (internal-prefix-count in ci)]
                  [sub : u64 (with-view ([slot in -> (field children) array-slice (slice-at ci)])
                               (match slot
                                 [(BChildNone) 0]
                                 [(BChildNode ch) (btree-rank-lt-paged ch key)]
                                 [(BChildDisk pid txid _mv)
                                  (let ([loaded (perform LoadBNode pid txid)])
                                    (with-view ([lbn (shared-deref loaded)])
                                      (bnode-rank-lt-loaded lbn key)))]))])
             (+ prefix sub))))]
    [(BOnDisk _p _t _c _m) 0]))

;; Exact count of entries in `node` strictly `< key` (ZERO sibling child dereferences!).
(define-fn (btree-rank-lt-paged [node : (Ref (Shared BNode))] [key : i64]) -> u64
  #:effects (LoadBNode)
  (with-view ([bn (shared-deref node)])
    (match bn
      [(BOnDisk pid txid _cnt _mv)
       (let ([loaded (perform LoadBNode pid txid)])
         (with-view ([lbn (shared-deref loaded)])
           (bnode-rank-lt-loaded lbn key)))]
      [_ (bnode-rank-lt-loaded bn key)])))

(define-fn (btree-rank-lt [node : (Ref (Shared BNode))] [key : i64]) -> u64
  (handle
    (btree-rank-lt-paged node key)
    [(LoadBNode _p _t) (btree-empty)]))

(define-fn (bnode-rank-le-loaded [bn : (Ref BNode)] [key : i64]) -> u64
  #:effects (LoadBNode)
  (match bn
    [(BLeaf lf)
     (leaf-count-le lf key)]
    [(BInternal in)
     (let ([n (clamp32 (field in count))])
       (if (= n 0)
           0
           (let* ([ci     (min-u64 (internal-find-child in key) (- n 1))]
                  [prefix (internal-prefix-count in ci)]
                  [sub : u64 (with-view ([slot in -> (field children) array-slice (slice-at ci)])
                               (match slot
                                 [(BChildNone) 0]
                                 [(BChildNode ch) (btree-rank-le-paged ch key)]
                                 [(BChildDisk pid txid _mv)
                                  (let ([loaded (perform LoadBNode pid txid)])
                                    (with-view ([lbn (shared-deref loaded)])
                                      (bnode-rank-le-loaded lbn key)))]))])
             (+ prefix sub))))]
    [(BOnDisk _p _t _c _m) 0]))

;; Exact count of entries in `node` `<= key` (ZERO sibling child dereferences!).
(define-fn (btree-rank-le-paged [node : (Ref (Shared BNode))] [key : i64]) -> u64
  #:effects (LoadBNode)
  (with-view ([bn (shared-deref node)])
    (match bn
      [(BOnDisk pid txid _cnt _mv)
       (let ([loaded (perform LoadBNode pid txid)])
         (with-view ([lbn (shared-deref loaded)])
           (bnode-rank-le-loaded lbn key)))]
      [_ (bnode-rank-le-loaded bn key)])))

(define-fn (btree-rank-le [node : (Ref (Shared BNode))] [key : i64]) -> u64
  (handle
    (btree-rank-le-paged node key)
    [(LoadBNode _p _t) (btree-empty)]))

;; Exact count of entries with `lo <= key <= hi` in O(log N) (ZERO sibling child derefs!).
(define-fn (btree-count-range-paged [node : (Ref (Shared BNode))] [lo : i64] [hi : i64]) -> u64
  #:effects (LoadBNode)
  (if (< hi lo)
      0
      (let ([r-hi (btree-rank-le-paged node hi)]
            [r-lo (btree-rank-lt-paged node lo)])
        (if (>= r-hi r-lo)
            (- r-hi r-lo)
            0))))

(define-fn (btree-count-range [node : (Ref (Shared BNode))] [lo : i64] [hi : i64]) -> u64
  (handle
    (btree-count-range-paged node lo hi)
    [(LoadBNode _p _t) (btree-empty)]))

(define-fn (bnode-nth-span-loaded [bn : (Ref BNode)] [k : u64]) -> bool
  #:effects (EmitKvSpan LoadBNode)
  (match bn
    [(BLeaf lf)
     (let ([n (clamp64 (field lf count))])
       (if (< k n)
           (let ([key (leaf-key-at lf k)]
                 [off (leaf-get-off lf k)]
                 [len (leaf-get-len lf k)])
             (with-view ([p (field lf payload)])
               (let* ([plen     (bytes-len p)]
                      [safe-off (if (<= off plen) off plen)]
                      [avail    (- plen safe-off)]
                      [safe-len (if (<= len avail) len avail)])
                 (perform EmitKvSpan key p safe-off safe-len)))
             #t)
           #f))]
    [(BInternal in)
     (let ([n (clamp32 (field in count))])
       (with-view ([ccs in -> (field child-counts) array-slice]
                   [cs  in -> (field children) array-slice])
         (loop ([i : u64 0] [rem : u64 k]) #:invariant (<= i n)
           (if (< i n)
               (let ([cc (slice-ref ccs i)])
                 (if (< rem cc)
                     (with-view ([slot (slice-at cs i)])
                       (match slot
                         [(BChildNone) #f]
                         [(BChildNode ch) (bnode-nth-span-rec ch rem)]
                         [(BChildDisk pid txid _mv)
                          (let ([loaded (perform LoadBNode pid txid)])
                            (with-view ([lbn (shared-deref loaded)])
                              (bnode-nth-span-loaded lbn rem)))]))
                     (recur (+ i 1) (- rem cc))))
               #f))))]
    [(BOnDisk _p _t _c _m) #f]))

;; Internal recursive k-th element lookup via `child-counts` (ZERO sibling child derefs!).
(define-fn (bnode-nth-span-rec [node : (Ref (Shared BNode))] [k : u64]) -> bool
  #:effects (EmitKvSpan LoadBNode)
  (with-view ([bn (shared-deref node)])
    (match bn
      [(BOnDisk pid txid _cnt _mv)
       (let ([loaded (perform LoadBNode pid txid)])
         (with-view ([lbn (shared-deref loaded)])
           (bnode-nth-span-loaded lbn k)))]
      [_ (bnode-nth-span-loaded bn k)])))

;; Emit 0-based k-th entry `(key, payload, off, len)` via `EmitKvSpan` in O(log N).
;; Returns `#t` if `k < (btree-count node)`, `#f` otherwise (emitting nothing).
(define-fn (btree-nth-span-paged [node : (Ref (Shared BNode))] [k : u64]) -> bool
  #:effects (EmitKvSpan LoadBNode)
  (if (>= k (btree-count node))
      #f
      (bnode-nth-span-rec node k)))

(define-fn (btree-nth-span [node : (Ref (Shared BNode))] [k : u64]) -> bool
  #:effects (EmitKvSpan)
  (handle
    (btree-nth-span-paged node k)
    [(LoadBNode _p _t) (btree-empty)]))

;; ============================================================================
;; Point Lookup (Owned Copy & Zero-Copy Span, Tracked & Untracked)
;; ============================================================================

(define-fn (bnode-get-loaded [bn : (Ref BNode)] [key : i64]) -> OptBytes
  #:effects (LoadBNode)
  (loop ([cur : (Ref BNode) bn])
    (match cur
      [(BLeaf lf)
       (let* ([n   (clamp64 (field lf count))]
              [pos (leaf-count-lt lf key)])
         (if (and (< pos n) (= (leaf-key-at lf pos) key))
             (SomeBytes (leaf-val-copy lf pos))
             (NoBytes)))]
      [(BInternal in)
       (let ([n (clamp32 (field in count))])
         (if (= n 0)
             (NoBytes)
             (let ([cidx (internal-find-child in key)])
               (with-view ([slot in -> (field children) array-slice (slice-at cidx)])
                 (match slot
                   [(BChildNone) (NoBytes)]
                   [(BChildNode ch)
                    (with-view ([cbn (shared-deref ch)])
                      (match cbn
                        [(BOnDisk pid txid _cnt _mv)
                         (let ([loaded (perform LoadBNode pid txid)])
                           (with-view ([lbn (shared-deref loaded)])
                             (bnode-get-loaded lbn key)))]
                        [_ (recur cbn)]))]
                   [(BChildDisk pid txid _mv)
                    (let ([loaded (perform LoadBNode pid txid)])
                      (with-view ([lbn (shared-deref loaded)])
                        (bnode-get-loaded lbn key)))])))))]
      [(BOnDisk _p _t _c _m) (NoBytes)])))

(define-fn (bnode-get-rec [root : (Ref (Shared BNode))] [key : i64]) -> OptBytes
  #:effects (LoadBNode)
  (with-view ([bn (shared-deref root)])
    (match bn
      [(BOnDisk pid txid _cnt _mv)
       (let ([loaded (perform LoadBNode pid txid)])
         (with-view ([lbn (shared-deref loaded)])
           (bnode-get-loaded lbn key)))]
      [_ (bnode-get-loaded bn key)])))

(define-fn (bnode-has-key-loaded? [bn : (Ref BNode)] [key : i64]) -> bool
  #:effects (LoadBNode)
  (loop ([cur : (Ref BNode) bn])
    (match cur
      [(BLeaf lf)
       (let* ([n   (clamp64 (field lf count))]
              [pos (leaf-count-lt lf key)])
         (and (< pos n) (= (leaf-key-at lf pos) key)))]
      [(BInternal in)
       (let ([n (clamp32 (field in count))])
         (if (= n 0)
             #f
             (let ([cidx (internal-find-child in key)])
               (with-view ([slot in -> (field children) array-slice (slice-at cidx)])
                 (match slot
                   [(BChildNone) #f]
                   [(BChildNode ch)
                    (with-view ([cbn (shared-deref ch)])
                      (match cbn
                        [(BOnDisk pid txid _cnt _mv)
                         (let ([loaded (perform LoadBNode pid txid)])
                           (with-view ([lbn (shared-deref loaded)])
                             (bnode-has-key-loaded? lbn key)))]
                        [_ (recur cbn)]))]
                   [(BChildDisk pid txid _mv)
                    (let ([loaded (perform LoadBNode pid txid)])
                      (with-view ([lbn (shared-deref loaded)])
                        (bnode-has-key-loaded? lbn key)))])))))]
      [(BOnDisk _p _t _c _m) #f])))

(define-fn (btree-has-key-paged? [root : (Ref (Shared BNode))] [key : i64]) -> bool
  #:effects (LoadBNode)
  (with-view ([bn (shared-deref root)])
    (match bn
      [(BOnDisk pid txid _cnt _mv)
       (let ([loaded (perform LoadBNode pid txid)])
         (with-view ([lbn (shared-deref loaded)])
           (bnode-has-key-loaded? lbn key)))]
      [_ (bnode-has-key-loaded? bn key)])))

(define-fn (btree-has-key? [root : (Ref (Shared BNode))] [key : i64]) -> bool
  (handle
    (btree-has-key-paged? root key)
    [(LoadBNode _p _t) (btree-empty)]))

;; Performs `(perform Track key)` BEFORE descending so even misses are tracked for SSI.
(define-fn (btree-get-paged [root : (Ref (Shared BNode))] [key : i64]) -> OptBytes
  #:effects (Track LoadBNode)
  (perform Track key)
  (bnode-get-rec root key))

(define-fn (btree-get [root : (Ref (Shared BNode))] [key : i64]) -> OptBytes
  #:effects (Track)
  (handle
    (btree-get-paged root key)
    [(LoadBNode _p _t) (btree-empty)]))

;; Zero-overhead read-only lookup: Bedrock specializer eliminates the no-op Track call.
(define-fn (btree-get-untracked-paged [root : (Ref (Shared BNode))] [key : i64]) -> OptBytes
  #:effects (LoadBNode)
  (handle
    (btree-get-paged root key)
    [(Track _k) (void)]))

(define-fn (btree-get-untracked [root : (Ref (Shared BNode))] [key : i64]) -> OptBytes
  (handle
    (btree-get-untracked-paged root key)
    [(LoadBNode _p _t) (btree-empty)]))

(define-fn (bnode-get-span-loaded [bn : (Ref BNode)] [key : i64]) -> bool
  #:effects (EmitValSpan LoadBNode)
  (loop ([cur : (Ref BNode) bn])
    (match cur
      [(BLeaf lf)
       (let* ([n   (clamp64 (field lf count))]
              [pos (leaf-count-lt lf key)])
         (if (and (< pos n) (= (leaf-key-at lf pos) key))
             (let ([off (leaf-get-off lf pos)]
                   [len (leaf-get-len lf pos)])
               (with-view ([p (field lf payload)])
                 (let* ([plen     (bytes-len p)]
                        [safe-off (if (<= off plen) off plen)]
                        [avail    (- plen safe-off)]
                        [safe-len (if (<= len avail) len avail)])
                   (perform EmitValSpan p safe-off safe-len)))
               #t)
             #f))]
      [(BInternal in)
       (let ([n (clamp32 (field in count))])
         (if (= n 0)
             #f
             (let ([cidx (internal-find-child in key)])
               (with-view ([slot in -> (field children) array-slice (slice-at cidx)])
                 (match slot
                   [(BChildNone) #f]
                   [(BChildNode ch)
                    (with-view ([cbn (shared-deref ch)])
                      (match cbn
                        [(BOnDisk pid txid _cnt _mv)
                         (let ([loaded (perform LoadBNode pid txid)])
                           (with-view ([lbn (shared-deref loaded)])
                             (bnode-get-span-loaded lbn key)))]
                        [_ (recur cbn)]))]
                   [(BChildDisk pid txid _mv)
                    (let ([loaded (perform LoadBNode pid txid)])
                      (with-view ([lbn (shared-deref loaded)])
                        (bnode-get-span-loaded lbn key)))])))))]
      [(BOnDisk _p _t _c _m) #f])))

;; Zero-copy span lookup helper: borrows `(lf.payload, off, len)` directly with 0 heap allocations.
(define-fn (bnode-get-span-rec [root : (Ref (Shared BNode))] [key : i64]) -> bool
  #:effects (EmitValSpan LoadBNode)
  (with-view ([bn (shared-deref root)])
    (match bn
      [(BOnDisk pid txid _cnt _mv)
       (let ([loaded (perform LoadBNode pid txid)])
         (with-view ([lbn (shared-deref loaded)])
           (bnode-get-span-loaded lbn key)))]
      [_ (bnode-get-span-loaded bn key)])))

;; Zero-copy SSI-tracked point lookup: performs `Track`, emits `(payload, off, len)` via `EmitValSpan`.
(define-fn (btree-get-span-paged [root : (Ref (Shared BNode))] [key : i64]) -> bool
  #:effects (Track EmitValSpan LoadBNode)
  (perform Track key)
  (bnode-get-span-rec root key))

(define-fn (btree-get-span [root : (Ref (Shared BNode))] [key : i64]) -> bool
  #:effects (Track EmitValSpan)
  (handle
    (btree-get-span-paged root key)
    [(LoadBNode _p _t) (btree-empty)]))

;; Zero-copy, zero-tracking point lookup: 0 heap allocations, 0 tracking overhead.
(define-fn (btree-get-span-untracked-paged [root : (Ref (Shared BNode))] [key : i64]) -> bool
  #:effects (EmitValSpan LoadBNode)
  (handle
    (btree-get-span-paged root key)
    [(Track _k) (void)]))

(define-fn (btree-get-span-untracked [root : (Ref (Shared BNode))] [key : i64]) -> bool
  #:effects (EmitValSpan)
  (handle
    (btree-get-span-untracked-paged root key)
    [(LoadBNode _p _t) (btree-empty)]))

;; Step descriptor for iterative zero-refcount EBR point lookup (`btree-get-span-untracked-cow-fast`):
;;   tag 0 = key absent, tag 1 = found (`EmitValSpan` emitted inside EBR guard),
;;   tag 2 = descend to on-disk child `(next-pid, next-txid)`.
(define-struct BSpanStep #:layout c
  [tag       : u8]
  [next-pid  : u64]
  [next-txid : u64])

(define-fn (bnode-get-span-step [bn : (Ref BNode)] [key : i64]) -> BSpanStep
  #:effects (EmitValSpan LoadBNode)
  (loop ([cur : (Ref BNode) bn])
    (match cur
      [(BLeaf lf)
       (let* ([n   (clamp64 (field lf count))]
              [pos (leaf-count-lt lf key)])
         (if (and (< pos n) (= (leaf-key-at lf pos) key))
             (let ([off (leaf-get-off lf pos)]
                   [len (leaf-get-len lf pos)])
               (with-view ([p (field lf payload)])
                 (let* ([plen     (bytes-len p)]
                        [safe-off (if (<= off plen) off plen)]
                        [avail    (- plen safe-off)]
                        [safe-len (if (<= len avail) len avail)])
                   (perform EmitValSpan p safe-off safe-len)))
               (BSpanStep 1 0 0))
             (BSpanStep 0 0 0)))]
      [(BInternal in)
       (let ([n (clamp32 (field in count))])
         (if (= n 0)
             (BSpanStep 0 0 0)
             (let ([cidx (internal-find-child in key)])
               (with-view ([slot in -> (field children) array-slice (slice-at cidx)])
                 (match slot
                   [(BChildNone) (BSpanStep 0 0 0)]
                   [(BChildDisk pid txid _mv) (BSpanStep 2 pid txid)]
                   [(BChildNode ch)
                    (with-view ([cbn (shared-deref ch)])
                      (recur cbn))])))))]
      [(BOnDisk pid txid _c _m) (BSpanStep 2 pid txid)])))

;; Zero-refcount, zero-copy iterative EBR point lookup through `NodeCache BNode`.
;; Hot path performs ZERO `shared-clone`, ZERO `rc_inc`/`rc_dec`, and ZERO heap allocations!
(define-fn (btree-get-span-untracked-cow-fast [root : (Ref (Shared BNode))]
                                              [nc : (Ref (NodeCache BNode))]
                                              [key : i64]) -> bool
  #:effects (EmitValSpan LoadBNode)
  (let ([st0 (with-view ([bn (shared-deref root)])
               (bnode-get-span-step bn key))])
    (cond
      [(= (field st0 tag) 1) #t]
      [(= (field st0 tag) 0) #f]
      [else
       (loop ([pid : u64 (field st0 next-pid)]
              [txid : u64 (field st0 next-txid)]
              [depth : u64 0])
         #:invariant (<= depth 32)
         (if (>= depth 32)
             #f
             (let ([st : BSpanStep
                    (if (cow-node-single? pid)
                        (node-cache-with-ref #:types (BNode BSpanStep) nc pid txid
                          (lambda ([bn : (Ref BNode)])
                            (bnode-get-span-step bn key))
                          (lambda ()
                            (let ([loaded (perform LoadBNode pid txid)])
                              (with-view ([lbn (shared-deref loaded)])
                                (bnode-get-span-step lbn key)))))
                        (let ([loaded (perform LoadBNode pid txid)])
                          (with-view ([lbn (shared-deref loaded)])
                            (bnode-get-span-step lbn key))))])
               (cond
                 [(= (field st tag) 1) #t]
                 [(= (field st tag) 0) #f]
                 [else (recur (field st next-pid) (field st next-txid) (+! depth 1))]))))])))

;; ============================================================================
;; Copy-on-Write Insert / Update (`btree-put`) with Multi-Level Splits
;; ============================================================================

;; Whether a leaf of `cnt` rows with `vbytes` of values encodes (`cow-bleaf-encode`:
;; 14 bytes + 20 per row + values) into one page's 4064 bytes.
(define-fn (bleaf-fits-page? [vbytes : u64] [cnt : u64]) -> bool
  #:inline always
  (and (<= cnt 64)
       (<= vbytes 4064)
       (<= (+ 14 (+ (* cnt 20) vbytes)) 4064)))

(define-fn (leaf-put [lf : (Ref LeafNode)] [key : i64] [val : (Ref Bytes)] [ver : u64]) -> PutOutcome
  (let* ([n   (clamp64 (field lf count))]
         [pos (min-u64 (leaf-count-lt lf key) n)]
         [mv  (max-u64 (field lf max-ver) ver)])
    (cond
      ;; Case 1: Key already exists -> CoW packed rebuild (1 alloc, zero holes)
      [(and (< pos n) (= (leaf-key-at lf pos) key))
       (let* ([after-start (+ pos 1)]
              [after-cnt   (- n after-start)]
              [cap         (+ (+ (leaf-range-payload-size lf 0 pos) (bytes-len val))
                              (leaf-range-payload-size lf after-start n))]
              [nl          (leaf-empty-with-cap cap)])
         (set-field! nl count n)
         (set-field! nl max-ver mv)
         (leaf-copy-range! nl 0 lf 0 pos)
         (leaf-set-entry! nl pos key val ver)
         (leaf-copy-range! nl after-start lf after-start after-cnt)
         (PutSingle (share (BLeaf nl))))]

      ;; Case 2: The row fits (an empty leaf always takes it) -> CoW packed insert (1 alloc)
      [(and (< n 64)
            (or (= n 0)
                (bleaf-fits-page? (+ (leaf-range-payload-size lf 0 n) (bytes-len val)) (+ n 1))))
       (let* ([cap (+ (leaf-range-payload-size lf 0 n) (bytes-len val))]
              [nl  (leaf-empty-with-cap cap)])
         (set-field! nl count (+ n 1))
         (set-field! nl max-ver mv)
         (leaf-copy-range! nl 0 lf 0 pos)
         (leaf-set-entry! nl pos key val ver)
         (leaf-copy-range! nl (+ pos 1) lf pos (- n pos))
         (PutSingle (share (BLeaf nl))))]

      ;; Case 3: Full by count or bytes (`n >= 1`) -> split the `n + 1` rows into
      ;; `lc = (n + 1) / 2` (left) and `n + 1 - lc` (right).
      [else
       (let ([lc (shr (+ n 1) 1)])
         (if (< pos lc)
             ;; left = lf[0..pos) + new + lf[pos..lc-1), right = lf[lc-1..n)
             (let* ([lk    (- lc 1)]
                    [lcap  (+ (leaf-range-payload-size lf 0 lk) (bytes-len val))]
                    [rcap  (leaf-range-payload-size lf lk n)]
                    [left  (leaf-empty-with-cap lcap)]
                    [right (leaf-empty-with-cap rcap)]
                    [sep   (leaf-key-at lf lk)])
               (set-field! left count lc)
               (set-field! left max-ver mv)
               (set-field! right count (- n lk))
               (set-field! right max-ver mv)
               (leaf-copy-range! left 0 lf 0 pos)
               (leaf-set-entry! left pos key val ver)
               (leaf-copy-range! left (+ pos 1) lf pos (- lk pos))
               (leaf-copy-range! right 0 lf lk (- n lk))
               (PutSplit (share (BLeaf left)) sep (share (BLeaf right))))
             ;; left = lf[0..lc), right = lf[lc..pos) + new + lf[pos..n)
             (let* ([rpos  (- pos lc)]
                    [lcap  (leaf-range-payload-size lf 0 lc)]
                    [rcap  (+ (leaf-range-payload-size lf lc n) (bytes-len val))]
                    [left  (leaf-empty-with-cap lcap)]
                    [right (leaf-empty-with-cap rcap)]
                    [sep   (if (= rpos 0) key (leaf-key-at lf lc))])
               (set-field! left count lc)
               (set-field! left max-ver mv)
               (set-field! right count (- (+ n 1) lc))
               (set-field! right max-ver mv)
               (leaf-copy-range! left 0 lf 0 lc)
               (leaf-copy-range! right 0 lf lc rpos)
               (leaf-set-entry! right rpos key val ver)
               (leaf-copy-range! right (+ rpos 1) lf pos (- n pos))
               (PutSplit (share (BLeaf left)) sep (share (BLeaf right))))))])))

;; Logical separator S[j] (j in 0..31) when inserting `sep-k` at position `cidx`
;; into a full 32-child InternalNode (which had 31 old separators).
(define-fn (logical-sep-32 [node : (Ref InternalNode)] [cidx : u64] [sep-k : i64] [j : u64]) -> i64
  #:requires (and (< cidx 32) (< j 32))
  (cond
    [(< j cidx) (internal-get-sep node j)]
    [(= j cidx) sep-k]
    [else       (internal-get-sep node (- j 1))]))

(define-fn (internal-handle-split [node : (Ref InternalNode)] [n : u64] [cidx : u64]
                                  [left-ch : (Shared BNode)] [sep-k : i64] [right-ch : (Shared BNode)]
                                  [mv : u64]) -> PutOutcome
  #:requires (and (> n 0) (<= n 32) (< cidx n))
  (if (< n 32)
      ;; Fits in this internal node without splitting (new count = n + 1 <= 32)
      (let ([ni (internal-empty)])
        (set-field! ni count (+! n 1))
        (set-field! ni max-ver mv)
        ;; Separators 0..n-1: old[0..cidx-1], sep-k, old[cidx..n-2]
        (internal-copy-seps! ni 0 node 0 cidx)
        (internal-set-sep! ni cidx sep-k)
        (when (> (- n 1) cidx)
          (internal-copy-seps! ni (+! cidx 1) node cidx (- (- n 1) cidx)))
        ;; Children 0..n: old[0..cidx-1], left-ch, right-ch, old[cidx+1..n-1]
        (loop ([i : u64 0]) #:invariant (<= i cidx)
          (when (< i cidx)
            (internal-copy-child! ni i node i)
            (recur (+! i 1))))
        (internal-set-child! ni cidx left-ch)
        (internal-set-child! ni (+! cidx 1) right-ch)
        (loop ([i : u64 (+! cidx 1)]) #:invariant (and (> i cidx) (<= i n))
          (when (< i n)
            (internal-copy-child! ni (+! i 1) node i)
            (recur (+! i 1))))
        (internal-recompute-subtree-count! ni)
        (PutSingle (share (BInternal ni))))

      ;; Full internal node (n == 32): 33 logical children C[0..32], 32 logical seps S[0..31]
      ;; Split into left (16 children C[0..15], seps S[0..14]), up-sep = S[15],
      ;; right (17 children C[16..32], seps S[16..31]).
      (let ([lnode  (internal-empty)]
            [rnode  (internal-empty)]
            [up-sep (logical-sep-32 node cidx sep-k 15)])
        (set-field! lnode count 16)
        (set-field! lnode max-ver mv)
        (set-field! rnode count 17)
        (set-field! rnode max-ver mv)
        ;; Populate separators for lnode (S[0..14]) and rnode (S[16..31])
        (loop ([j : u64 0]) #:invariant (<= j 15)
          (when (< j 15)
            (internal-set-sep! lnode j (logical-sep-32 node cidx sep-k j))
            (recur (+ j 1))))
        (loop ([j : u64 0]) #:invariant (<= j 16)
          (when (< j 16)
            (internal-set-sep! rnode j (logical-sep-32 node cidx sep-k (+ j 16)))
            (recur (+ j 1))))
        ;; Populate children according to where cidx falls relative to the split boundary
        (cond
          [(< cidx 15)
           ;; Both left-ch (cidx) and right-ch (cidx+1) go into lnode
           (loop ([i : u64 0]) #:invariant (<= i cidx)
             (when (< i cidx)
               (internal-copy-child! lnode i node i)
               (recur (+ i 1))))
           (internal-set-child! lnode cidx left-ch)
           (internal-set-child! lnode (+ cidx 1) right-ch)
           (loop ([i : u64 (+ cidx 2)]) #:invariant (and (>= i (+ cidx 2)) (<= i 16))
             (when (< i 16)
               (internal-copy-child! lnode i node (- i 1))
               (recur (+ i 1))))
           ;; rnode[0..16] = old[15..31]
           (loop ([j : u64 0]) #:invariant (<= j 17)
             (when (< j 17)
               (internal-copy-child! rnode j node (+ j 15))
               (recur (+ j 1))))
           (internal-recompute-subtree-count! lnode)
           (internal-recompute-subtree-count! rnode)
           (PutSplit (share (BInternal lnode)) up-sep (share (BInternal rnode)))]

          [(= cidx 15)
           ;; left-ch goes to lnode[15], right-ch goes to rnode[0]
           (loop ([i : u64 0]) #:invariant (<= i 15)
             (when (< i 15)
               (internal-copy-child! lnode i node i)
               (recur (+ i 1))))
           (internal-set-child! lnode 15 left-ch)
           (internal-set-child! rnode 0 right-ch)
           ;; rnode[1..16] = old[16..31]
           (loop ([j : u64 1]) #:invariant (and (>= j 1) (<= j 17))
             (when (< j 17)
               (internal-copy-child! rnode j node (+ j 15))
               (recur (+ j 1))))
           (internal-recompute-subtree-count! lnode)
           (internal-recompute-subtree-count! rnode)
           (PutSplit (share (BInternal lnode)) up-sep (share (BInternal rnode)))]

          [else
           ;; cidx in 16..31; both left-ch and right-ch go into rnode at rc = cidx - 16
           (let ([rc (- cidx 16)])
             ;; lnode[0..15] = old[0..15]
             (loop ([i : u64 0]) #:invariant (<= i 16)
               (when (< i 16)
                 (internal-copy-child! lnode i node i)
                 (recur (+ i 1))))
             ;; rnode[0..rc-1] = old[16..16+rc-1]
             (loop ([j : u64 0]) #:invariant (<= j rc)
               (when (< j rc)
                 (internal-copy-child! rnode j node (+ j 16))
                 (recur (+ j 1))))
             (internal-set-child! rnode rc left-ch)
             (internal-set-child! rnode (+ rc 1) right-ch)
             ;; rnode[rc+2..16] = old[rc+17..31] = old[j+15]
             (loop ([j : u64 (+ rc 2)]) #:invariant (and (>= j (+ rc 2)) (<= j 17))
               (when (< j 17)
                 (internal-copy-child! rnode j node (+ j 15))
                 (recur (+ j 1))))
             (internal-recompute-subtree-count! lnode)
             (internal-recompute-subtree-count! rnode)
             (PutSplit (share (BInternal lnode)) up-sep (share (BInternal rnode))))]))))

(define-fn (bnode-put-loaded [bn : (Ref BNode)] [orig-pid : u64]
                             [key : i64] [val : (Ref Bytes)] [ver : u64]) -> PutOutcome
  #:effects (LoadBNode RetireBPage)
  (match bn
    [(BLeaf lf)
     (let ([out (leaf-put lf key val ver)])
       (when (> orig-pid 0)
         (perform RetireBPage orig-pid))
       out)]
    [(BInternal in)
     (let ([n (clamp32 (field in count))])
       (if (= n 0)
           ;; Defensive fallback if an empty internal node ever occurred
           (begin
             (when (> orig-pid 0)
               (perform RetireBPage orig-pid))
             (PutSingle (share (BLeaf (leaf-single key val ver)))))
           (let* ([cidx (min-u64 (internal-find-child in key) (- n 1))]
                  [mv   (max-u64 (field in max-ver) ver)]
                  [outcome
                   (with-view ([slot in -> (field children) array-slice (slice-at cidx)])
                     (match slot
                       [(BChildNone)
                        (PutSingle (share (BLeaf (leaf-single key val ver))))]
                       [(BChildNode ch)
                        (bnode-put-rec ch key val ver)]
                       [(BChildDisk pid txid _mv)
                        (let ([loaded (perform LoadBNode pid txid)])
                          (with-view ([lbn (shared-deref loaded)])
                            (bnode-put-loaded lbn pid key val ver)))]))])
             (let ([res
                    (match outcome
                      [(PutSingle new-ch)
                       (PutSingle (internal-replace-child in cidx new-ch mv))]
                      [(PutSplit left-ch sep-k right-ch)
                       (internal-handle-split in n cidx left-ch sep-k right-ch mv)])])
               (when (> orig-pid 0)
                 (perform RetireBPage orig-pid))
               res))))]
    [(BOnDisk p t c m)
     (PutSingle (share (BOnDisk p t c m)))]))

(define-fn (bnode-put-rec [root : (Ref (Shared BNode))] [key : i64] [val : (Ref Bytes)] [ver : u64]) -> PutOutcome
  #:effects (LoadBNode RetireBPage)
  (let ([orig-pid (btree-disk-pid root)])
    (with-view ([bn (shared-deref root)])
      (match bn
        [(BOnDisk pid txid _cnt _mv)
         (let ([loaded (perform LoadBNode pid txid)])
           (with-view ([lbn (shared-deref loaded)])
             (bnode-put-loaded lbn orig-pid key val ver)))]
        [_ (bnode-put-loaded bn orig-pid key val ver)]))))

(define-fn (btree-put-paged [root : (Ref (Shared BNode))] [key : i64] [val : Bytes] [ver : u64]) -> (Shared BNode)
  #:effects (LoadBNode RetireBPage)
  (let ([mv (max-u64 (btree-max-ver root) ver)])
    (match (bnode-put-rec root key val ver)
      [(PutSingle new-node) new-node]
      [(PutSplit left-ch sep-k right-ch)
       (let ([nr (internal-empty)])
         (set-field! nr count 2)
         (set-field! nr max-ver mv)
         (internal-set-sep! nr 0 sep-k)
         (internal-set-child! nr 0 left-ch)
         (internal-set-child! nr 1 right-ch)
         (internal-recompute-subtree-count! nr)
         (share (BInternal nr)))])))

(define-fn (btree-put [root : (Ref (Shared BNode))] [key : i64] [val : Bytes] [ver : u64]) -> (Shared BNode)
  (handle
    (btree-put-paged root key val ver)
    [(LoadBNode _p _t) (btree-empty)]
    [(RetireBPage _p) (void)]))

;; ============================================================================
;; Copy-on-Write Delete (`btree-delete`) with Underflow Rebalancing & Root Shrink
;; ============================================================================

;; Borrow 1 entry from left leaf (lc > 16) into right leaf (rc < 16).
;; SSI invariant: `nr.max-ver = max(left.max-ver, right.max-ver, ver)`.
(define-fn (leaf-borrow-from-left [left : (Ref LeafNode)] [right : (Ref LeafNode)] [ver : u64]) -> RebalOutcome
  (let ([lc (clamp64 (field left count))]
        [rc (clamp64 (field right count))])
    (if (and (> lc 16) (< rc 16))
        (let* ([mv-both (max-u64 (max-u64 (field left max-ver) (field right max-ver)) ver)]
               [mv-left (max-u64 (field left max-ver) ver)]
               [new-lc  (- lc 1)]
               [new-sep (leaf-key-at left new-lc)]
               [lcap    (leaf-range-payload-size left 0 new-lc)]
               [rcap    (+ (leaf-get-len left new-lc) (leaf-range-payload-size right 0 rc))]
               [nl      (leaf-empty-with-cap lcap)]
               [nr      (leaf-empty-with-cap rcap)])
          (set-field! nl count new-lc)
          (set-field! nl max-ver mv-left)
          (leaf-copy-range! nl 0 left 0 new-lc)
          (set-field! nr count (+ rc 1))
          (set-field! nr max-ver mv-both)
          (leaf-copy-entry! nr 0 left new-lc)
          (leaf-copy-range! nr 1 right 0 rc)
          (RebalPair (share (BLeaf nl)) new-sep (share (BLeaf nr))))
        (RebalNone))))

;; Borrow 1 entry from right leaf (rc > 16) into left leaf (lc < 16).
;; SSI invariant: `nl.max-ver = max(left.max-ver, right.max-ver, ver)`.
(define-fn (leaf-borrow-from-right [left : (Ref LeafNode)] [right : (Ref LeafNode)] [ver : u64]) -> RebalOutcome
  (let ([lc (clamp64 (field left count))]
        [rc (clamp64 (field right count))])
    (if (and (< lc 16) (> rc 16))
        (let* ([mv-both  (max-u64 (max-u64 (field left max-ver) (field right max-ver)) ver)]
               [mv-right (max-u64 (field right max-ver) ver)]
               [new-rc   (- rc 1)]
               [new-sep  (leaf-key-at right 1)]
               [lcap     (+ (leaf-range-payload-size left 0 lc) (leaf-get-len right 0))]
               [rcap     (leaf-range-payload-size right 1 rc)]
               [nl       (leaf-empty-with-cap lcap)]
               [nr       (leaf-empty-with-cap rcap)])
          (set-field! nl count (+ lc 1))
          (set-field! nl max-ver mv-both)
          (leaf-copy-range! nl 0 left 0 lc)
          (leaf-copy-entry! nl lc right 0)
          (set-field! nr count new-rc)
          (set-field! nr max-ver mv-right)
          (leaf-copy-range! nr 0 right 1 new-rc)
          (RebalPair (share (BLeaf nl)) new-sep (share (BLeaf nr))))
        (RebalNone))))

;; Merge two adjacent leaves into one packed leaf (1 alloc) when it holds at most 64 rows
;; and fits one page, or when either side is empty.
;; SSI invariant: `m.max-ver = max(left.max-ver, right.max-ver, ver)`.
(define-fn (leaf-merge [left : (Ref LeafNode)] [right : (Ref LeafNode)] [ver : u64]) -> RebalOutcome
  (let* ([lc   (clamp64 (field left count))]
         [rc   (clamp64 (field right count))]
         [mcap (+ (leaf-range-payload-size left 0 lc)
                  (leaf-range-payload-size right 0 rc))])
    (if (and (<= (+ lc rc) 64)
             (or (= lc 0) (= rc 0) (bleaf-fits-page? mcap (+ lc rc))))
        (let* ([m    (leaf-empty-with-cap mcap)]
               [mv   (max-u64 (max-u64 (field left max-ver) (field right max-ver)) ver)])
          (set-field! m count (+ lc rc))
          (set-field! m max-ver mv)
          (leaf-copy-range! m 0 left 0 lc)
          (leaf-copy-range! m lc right 0 rc)
          (RebalMerged (share (BLeaf m))))
        (RebalNone))))

;; Borrow 1 child from left internal sibling (`lc > 16`) into right internal sibling (`rc < 16`).
(define-fn (internal-borrow-from-left [left : (Ref InternalNode)] [psep : i64]
                                      [right : (Ref InternalNode)] [ver : u64]) -> RebalOutcome
  (let ([lc (clamp32 (field left count))]
        [rc (clamp32 (field right count))])
    (if (and (> lc 16) (> rc 0) (< rc 16))
        (let* ([mv-both (max-u64 (max-u64 (field left max-ver) (field right max-ver)) ver)]
               [mv-left (max-u64 (field left max-ver) ver)]
               [nl (internal-empty)]
               [nr (internal-empty)]
               [new-lc (- lc 1)]
               [nl-seps (- lc 2)]
               [up-sep (internal-get-sep left nl-seps)])
          (set-field! nl count new-lc)
          (set-field! nl max-ver mv-left)
          (internal-copy-seps! nl 0 left 0 nl-seps)
          (loop ([i : u64 0]) #:invariant (<= i new-lc)
            (when (< i new-lc)
              (internal-copy-child! nl i left i)
              (recur (+! i 1))))
          (set-field! nr count (+! rc 1))
          (set-field! nr max-ver mv-both)
          (internal-set-sep! nr 0 psep)
          (internal-copy-seps! nr 1 right 0 (- rc 1))
          (internal-copy-child! nr 0 left new-lc)
          (loop ([i : u64 0]) #:invariant (<= i rc)
            (when (< i rc)
              (internal-copy-child! nr (+! i 1) right i)
              (recur (+! i 1))))
          (internal-recompute-subtree-count! nl)
          (internal-recompute-subtree-count! nr)
          (RebalPair (share (BInternal nl)) up-sep (share (BInternal nr))))
        (RebalNone))))

;; Borrow 1 child from right internal sibling (`rc > 16`) into left internal sibling (`lc < 16`).
(define-fn (internal-borrow-from-right [left : (Ref InternalNode)] [psep : i64]
                                       [right : (Ref InternalNode)] [ver : u64]) -> RebalOutcome
  (let ([lc (clamp32 (field left count))]
        [rc (clamp32 (field right count))])
    (if (and (> lc 0) (< lc 16) (> rc 16))
        (let* ([mv-both  (max-u64 (max-u64 (field left max-ver) (field right max-ver)) ver)]
               [mv-right (max-u64 (field right max-ver) ver)]
               [nl (internal-empty)]
               [nr (internal-empty)]
               [new-rc (- rc 1)]
               [nr-seps (- rc 2)]
               [up-sep (internal-get-sep right 0)])
          (set-field! nl count (+! lc 1))
          (set-field! nl max-ver mv-both)
          (let ([l-seps (- lc 1)])
            (internal-copy-seps! nl 0 left 0 l-seps)
            (internal-set-sep! nl l-seps psep))
          (loop ([i : u64 0]) #:invariant (<= i lc)
            (when (< i lc)
              (internal-copy-child! nl i left i)
              (recur (+! i 1))))
          (internal-copy-child! nl lc right 0)
          (set-field! nr count new-rc)
          (set-field! nr max-ver mv-right)
          (internal-copy-seps! nr 0 right 1 nr-seps)
          (loop ([i : u64 0]) #:invariant (<= i new-rc)
            (when (< i new-rc)
              (internal-copy-child! nr i right (+! i 1))
              (recur (+! i 1))))
          (internal-recompute-subtree-count! nl)
          (internal-recompute-subtree-count! nr)
          (RebalPair (share (BInternal nl)) up-sep (share (BInternal nr))))
        (RebalNone))))

;; Merge two adjacent internal nodes (`lc + rc <= 32`) with parent separator `psep`.
(define-fn (internal-merge [left : (Ref InternalNode)] [psep : i64]
                           [right : (Ref InternalNode)] [ver : u64]) -> RebalOutcome
  (let ([lc (clamp32 (field left count))]
        [rc (clamp32 (field right count))])
    (if (and (> lc 0) (> rc 0) (<= (+ lc rc) 32))
        (let ([m  (internal-empty)]
              [mv (max-u64 (max-u64 (field left max-ver) (field right max-ver)) ver)]
              [l-seps (- lc 1)]
              [r-seps (- rc 1)])
          (set-field! m count (+! lc rc))
          (set-field! m max-ver mv)
          (internal-copy-seps! m 0 left 0 l-seps)
          (internal-set-sep! m l-seps psep)
          (internal-copy-seps! m lc right 0 r-seps)
          (loop ([i : u64 0]) #:invariant (<= i lc)
            (when (< i lc)
              (internal-copy-child! m i left i)
              (recur (+! i 1))))
          (loop ([j : u64 0]) #:invariant (<= j rc)
            (when (< j rc)
              (internal-copy-child! m (+! lc j) right j)
              (recur (+! j 1))))
          (internal-recompute-subtree-count! m)
          (RebalMerged (share (BInternal m))))
        (RebalNone))))

;; Dispatch borrow/merge over two already-resolved `(Ref (Shared BNode))` siblings of matching kind.
;; mode: 0 = borrow-from-left, 1 = borrow-from-right, 2 = merge.
(define-fn (bnode-rebalance-pair [left : (Ref (Shared BNode))]
                                 [psep : i64]
                                 [right : (Ref (Shared BNode))]
                                 [ver : u64]
                                 [mode : u8]) -> RebalOutcome
  (with-view ([lb (shared-deref left)]
              [rb (shared-deref right)])
    (match lb
      [(BLeaf lf)
       (match rb
         [(BLeaf rf)
          (cond
            [(= mode 0) (leaf-borrow-from-left lf rf ver)]
            [(= mode 1) (leaf-borrow-from-right lf rf ver)]
            [else       (leaf-merge lf rf ver)])]
         [_ (RebalNone)])]
      [(BInternal li)
       (match rb
         [(BInternal ri)
          (cond
            [(= mode 0) (internal-borrow-from-left li psep ri ver)]
            [(= mode 1) (internal-borrow-from-right li psep ri ver)]
            [else       (internal-merge li psep ri ver)])]
         [_ (RebalNone)])]
      [(BOnDisk _p _t _c _m) (RebalNone)])))

;; Replace children `lidx` and `lidx+1` and separator `lidx` in parent after a borrow.
(define-fn (internal-apply-borrow [node : (Ref InternalNode)] [n : u64] [lidx : u64]
                                  [new-left : (Shared BNode)] [new-sep : i64] [new-right : (Shared BNode)]
                                  [ver : u64]) -> (Shared BNode)
  #:requires (and (> n 1) (<= n 32) (< lidx (- n 1)))
  (let* ([nc (clamp32 (field node count))]
         [ni (InternalNode nc
                           (field node subtree-count)
                           (max-u64 (field node max-ver) ver)
                           0
                           0
                           (field node child-counts)
                           (field node sep-keys)
                           (empty-nodes-32))])
    (if (< (+! lidx 1) nc)
        (begin
          (internal-clone-children-range! ni node 0 lidx)
          (internal-clone-children-range! ni node (+! lidx 2) nc))
        (internal-clone-children-range! ni node 0 nc))
    (internal-set-child! ni lidx new-left)
    (internal-set-sep! ni lidx new-sep)
    (internal-set-child! ni (+! lidx 1) new-right)
    (internal-recompute-subtree-count! ni)
    (share (BInternal ni))))

;; Replace children `lidx` and `lidx+1` with single `merged` child and drop separator `lidx`.
(define-fn (internal-apply-merge [node : (Ref InternalNode)] [n : u64] [lidx : u64]
                                 [merged : (Shared BNode)] [ver : u64]) -> (Shared BNode)
  #:requires (and (> n 1) (<= n 32) (< lidx (- n 1)))
  (let ([ni (internal-empty)])
    (set-field! ni count (- n 1))
    (set-field! ni max-ver (max-u64 (field node max-ver) ver))
    ;; Separators: old[0..lidx-1], old[lidx+1..n-2]
    (internal-copy-seps! ni 0 node 0 lidx)
    (let ([start (+! lidx 1)] [end (- n 1)])
      (when (< start end)
        (internal-copy-seps! ni lidx node start (- end start))))
    ;; Children: old[0..lidx-1], merged, old[lidx+2..n-1]
    (loop ([i : u64 0]) #:invariant (<= i lidx)
      (when (< i lidx)
        (internal-copy-child! ni i node i)
        (recur (+! i 1))))
    (internal-set-child! ni lidx merged)
    (loop ([i : u64 (+! lidx 1)]) #:invariant (and (> i lidx) (< i n))
      (when (< (+! i 1) n)
        (internal-copy-child! ni i node (+! i 1))
        (recur (+! i 1))))
    (internal-recompute-subtree-count! ni)
    (share (BInternal ni))))

(define-fn (internal-try-merge-left [in : (Ref InternalNode)] [n : u64] [cidx : u64]
                                    [lsib : (Ref (Shared BNode))]
                                    [new-ch : (Shared BNode)] [ver : u64] [mv : u64]) -> (Shared BNode)
  #:requires (and (> n 1) (<= n 32) (> cidx 0) (< cidx n))
  #:effects (RetireBPage)
  (let* ([lidx (- cidx 1)]
         [psep (internal-get-sep in lidx)]
         [reb  (bnode-rebalance-pair lsib psep new-ch ver 2)])
    (match reb
      [(RebalMerged merged)
       (internal-retire-child-if-disk! in lidx)
       (internal-apply-merge in n lidx merged ver)]
      [_
       (internal-replace-child in cidx new-ch mv)])))

;; Handle child `cidx` after a delete updated it to `new-ch`.
;; If `new-ch` is underfull (< 16) and `n > 1`, borrows from left/right sibling (> 16)
;; or merges with left/right sibling (<= 16), preserving exact SSI `max-ver` and
;; retiring ONLY the actually borrowed/merged on-disk sibling.
(define-fn (internal-rebalance-after-delete [in : (Ref InternalNode)] [n : u64] [cidx : u64]
                                            [new-ch : (Shared BNode)] [ver : u64]) -> (Shared BNode)
  #:requires (and (> n 0) (<= n 32) (< cidx n))
  #:effects (LoadBNode RetireBPage)
  (let ([mv (max-u64 (field in max-ver) ver)])
    (if (or (not (bnode-underfull? new-ch)) (<= n 1))
        ;; No underflow (or defensive 1-child node): simple path-copy update
        (internal-replace-child in cidx new-ch mv)
        ;; Child `cidx` is underfull (< 16) and `n >= 2`
        (if (> cidx 0)
            (let* ([lidx (- cidx 1)]
                   [lopt (internal-resolve-child in lidx)])
              (match lopt
                [(NoNode)
                 (internal-replace-child in cidx new-ch mv)]
                [(SomeNode lsib)
                 (if (> (bnode-entry-count-loaded lsib) 16)
                     ;; Case 1: Borrow from left sibling
                     (let* ([psep (internal-get-sep in lidx)]
                            [reb  (bnode-rebalance-pair lsib psep new-ch ver 0)])
                       (match reb
                         [(RebalPair nl nsep nr)
                          (internal-retire-child-if-disk! in lidx)
                          (internal-apply-borrow in n lidx nl nsep nr ver)]
                         [_
                          (internal-replace-child in cidx new-ch mv)]))
                     ;; Cannot borrow from left -> try right sibling borrow if present, else merge left
                     (if (< (+ cidx 1) n)
                         (let* ([ridx (+ cidx 1)]
                                [ropt (internal-resolve-child in ridx)])
                           (match ropt
                             [(SomeNode rsib)
                              (if (> (bnode-entry-count-loaded rsib) 16)
                                  ;; Case 2: Borrow from right sibling
                                  (let* ([psep (internal-get-sep in cidx)]
                                         [reb  (bnode-rebalance-pair new-ch psep rsib ver 1)])
                                    (match reb
                                      [(RebalPair nl nsep nr)
                                       (internal-retire-child-if-disk! in ridx)
                                       (internal-apply-borrow in n cidx nl nsep nr ver)]
                                      [_
                                       (internal-replace-child in cidx new-ch mv)]))
                                  ;; Case 3: Merge with left sibling
                                  (internal-try-merge-left in n cidx lsib new-ch ver mv))]
                             [(NoNode)
                              (internal-try-merge-left in n cidx lsib new-ch ver mv)]))
                         ;; Case 3: No right sibling -> Merge with left sibling
                         (internal-try-merge-left in n cidx lsib new-ch ver mv)))]))
            ;; cidx == 0 and n >= 2 -> must borrow from or merge with right sibling (ridx = 1)
            (let* ([ridx (+ cidx 1)]
                   [ropt (internal-resolve-child in ridx)])
              (match ropt
                [(NoNode)
                 (internal-replace-child in cidx new-ch mv)]
                [(SomeNode rsib)
                 (let ([psep (internal-get-sep in cidx)])
                   (if (> (bnode-entry-count-loaded rsib) 16)
                       ;; Case 2: Borrow from right sibling
                       (let ([reb (bnode-rebalance-pair new-ch psep rsib ver 1)])
                         (match reb
                           [(RebalPair nl nsep nr)
                            (internal-retire-child-if-disk! in ridx)
                            (internal-apply-borrow in n cidx nl nsep nr ver)]
                           [_
                            (internal-replace-child in cidx new-ch mv)]))
                       ;; Case 4: Merge with right sibling
                       (let ([reb (bnode-rebalance-pair new-ch psep rsib ver 2)])
                         (match reb
                           [(RebalMerged merged)
                            (internal-retire-child-if-disk! in ridx)
                            (internal-apply-merge in n cidx merged ver)]
                           [_
                            (internal-replace-child in cidx new-ch mv)]))))]))))))

(define-fn (bnode-delete-loaded [bn : (Ref BNode)] [orig-pid : u64]
                                [key : i64] [ver : u64]) -> DelOutcome
  #:effects (LoadBNode RetireBPage)
  (match bn
    [(BLeaf lf)
     (let* ([n   (clamp64 (field lf count))]
            [pos (leaf-count-lt lf key)])
       (if (and (< pos n) (= (leaf-key-at lf pos) key))
           (let* ([after-start (+ pos 1)]
                  [after-cnt   (- n after-start)]
                  [cap         (+ (leaf-range-payload-size lf 0 pos)
                                  (leaf-range-payload-size lf after-start n))]
                  [nl          (leaf-empty-with-cap cap)])
             (set-field! nl count (- n 1))
             (set-field! nl max-ver (max-u64 (field lf max-ver) ver))
             (leaf-copy-range! nl 0 lf 0 pos)
             (leaf-copy-range! nl pos lf after-start after-cnt)
             (when (> orig-pid 0)
               (perform RetireBPage orig-pid))
             (DelChanged (share (BLeaf nl))))
           (DelUnchanged)))]
    [(BInternal in)
     (let ([n (clamp32 (field in count))])
       (if (= n 0)
           (DelUnchanged)
           (let* ([cidx (min-u64 (internal-find-child in key) (- n 1))]
                  [res
                   (with-view ([slot in -> (field children) array-slice (slice-at cidx)])
                     (match slot
                       [(BChildNone) (DelUnchanged)]
                       [(BChildNode ch) (bnode-delete-rec ch key ver)]
                       [(BChildDisk pid txid _mv)
                        (let ([loaded (perform LoadBNode pid txid)])
                          (with-view ([lbn (shared-deref loaded)])
                            (bnode-delete-loaded lbn pid key ver)))]))])
             (match res
               [(DelUnchanged) (DelUnchanged)]
               [(DelChanged new-ch)
                (let ([rebal (internal-rebalance-after-delete in n cidx new-ch ver)])
                  (when (> orig-pid 0)
                    (perform RetireBPage orig-pid))
                  (DelChanged rebal))]))))]
    [(BOnDisk _p _t _c _m) (DelUnchanged)]))

(define-fn (bnode-delete-rec [root : (Ref (Shared BNode))] [key : i64] [ver : u64]) -> DelOutcome
  #:effects (LoadBNode RetireBPage)
  (let ([orig-pid (btree-disk-pid root)])
    (with-view ([bn (shared-deref root)])
      (match bn
        [(BOnDisk pid txid _cnt _mv)
         (let ([loaded (perform LoadBNode pid txid)])
           (with-view ([lbn (shared-deref loaded)])
             (bnode-delete-loaded lbn orig-pid key ver)))]
        [_ (bnode-delete-loaded bn orig-pid key ver)]))))

(define-fn (btree-delete-paged [root : (Ref (Shared BNode))] [key : i64] [ver : u64]) -> (Shared BNode)
  #:effects (LoadBNode RetireBPage)
  (match (bnode-delete-rec root key ver)
    [(DelUnchanged) (shared-clone root)]
    [(DelChanged new-root)
     (let ([collapsed
            (with-view ([bn (shared-deref new-root)])
              (match bn
                [(BLeaf _) (NoNode)]
                [(BInternal in)
                 (let ([n (clamp32 (field in count))])
                   (cond
                     [(= n 0) (SomeNode (btree-empty))]
                     [(= n 1)
                      (with-view ([slot in -> (field children) array-slice (slice-at 0)])
                        (match slot
                          [(BChildNone) (NoNode)]
                          [(BChildNode ch) (SomeNode (shared-clone ch))]
                          [(BChildDisk pid txid mv)
                           (SomeNode (share (BOnDisk pid txid (internal-get-child-subtree-count in 0) mv)))]))]
                     [else (NoNode)]))]
                [(BOnDisk _p _t _c _m) (NoNode)]))])
       (match collapsed
         [(NoNode) new-root]
         [(SomeNode promoted) promoted]))]))

(define-fn (btree-delete [root : (Ref (Shared BNode))] [key : i64] [ver : u64]) -> (Shared BNode)
  (handle
    (btree-delete-paged root key ver)
    [(LoadBNode _p _t) (btree-empty)]
    [(RetireBPage _p) (void)]))

;; ============================================================================
;; Range & Full Scans (Sorted Order, Count-Search Start + Subtree Pruning)
;; ============================================================================

(define-fn (bnode-scan-range-loaded [bn : (Ref BNode)] [lo : i64] [hi : i64]) -> Unit
  #:effects (EmitKv LoadBNode)
  (match bn
    [(BLeaf lf)
     (let* ([n     (clamp64 (field lf count))]
            [start (min-u64 (leaf-count-lt lf lo) n)])
       (loop ([i : u64 start]) #:invariant (<= i n)
         (when (< i n)
           (let ([k (leaf-key-at lf i)])
             (when (<= k hi)
               (let ([v (leaf-val-copy lf i)])
                 (perform EmitKv k v))
               (recur (+ i 1)))))))]
    [(BInternal in)
     (let ([n (clamp32 (field in count))])
       (when (> n 0)
         (let ([c0 (min-u64 (internal-find-child in lo) (- n 1))])
           (with-view ([cs in -> (field children) array-slice])
             (loop ([j : u64 c0]) #:invariant (<= j n)
               (when (< j n)
                 (let ([left-of-hi (or (= j 0) (<= (internal-get-sep in (- j 1)) hi))])
                   (when left-of-hi
                     (with-view ([slot (slice-at cs j)])
                       (match slot
                         [(BChildNone) (void)]
                         [(BChildNode ch) (bnode-scan-range-rec ch lo hi)]
                         [(BChildDisk pid txid _mv)
                          (let ([loaded (perform LoadBNode pid txid)])
                            (with-view ([lbn (shared-deref loaded)])
                              (bnode-scan-range-loaded lbn lo hi)))]))
                     (recur (+ j 1))))))))))]
    [(BOnDisk _p _t _c _m) (void)]))

;; Legacy `EmitKv` range scan: emits owned-copied `Bytes` per row (backwards-compatible).
(define-fn (bnode-scan-range-rec [root : (Ref (Shared BNode))] [lo : i64] [hi : i64]) -> Unit
  #:effects (EmitKv LoadBNode)
  (with-view ([bn (shared-deref root)])
    (match bn
      [(BOnDisk pid txid _cnt _mv)
       (let ([loaded (perform LoadBNode pid txid)])
         (with-view ([lbn (shared-deref loaded)])
           (bnode-scan-range-loaded lbn lo hi)))]
      [_ (bnode-scan-range-loaded bn lo hi)])))

(define-fn (btree-scan-range-paged [root : (Ref (Shared BNode))] [lo : i64] [hi : i64]) -> Unit
  #:effects (TrackRange EmitKv LoadBNode)
  (perform TrackRange lo hi)
  (when (<= lo hi)
    (bnode-scan-range-rec root lo hi)))

(define-fn (btree-scan-range [root : (Ref (Shared BNode))] [lo : i64] [hi : i64]) -> Unit
  #:effects (TrackRange EmitKv)
  (handle
    (btree-scan-range-paged root lo hi)
    [(LoadBNode _p _t) (btree-empty)]))

(define-fn (btree-scan-all-paged [root : (Ref (Shared BNode))]) -> Unit
  #:effects (TrackRange EmitKv LoadBNode)
  (btree-scan-range-paged root -9223372036854775808 9223372036854775807))

(define-fn (btree-scan-all [root : (Ref (Shared BNode))]) -> Unit
  #:effects (TrackRange EmitKv)
  (handle
    (btree-scan-all-paged root)
    [(LoadBNode _p _t) (btree-empty)]))

(define-fn (bnode-scan-range-span-loaded [bn : (Ref BNode)] [lo : i64] [hi : i64]) -> Unit
  #:effects (EmitKvSpan LoadBNode)
  (match bn
    [(BLeaf lf)
     (let* ([n     (clamp64 (field lf count))]
            [start (min-u64 (leaf-count-lt lf lo) n)])
       (with-view ([ks   lf -> (field keys) array-slice]
                   [offs lf -> (field val-offs) array-slice]
                   [lens lf -> (field val-lens) array-slice]
                   [p    (field lf payload)])
         (let ([plen (bytes-len p)])
           (loop ([i : u64 start]) #:invariant (<= i n)
             (when (< i n)
               (let ([k (slice-ref ks i)])
                 (when (<= k hi)
                   (let* ([off      (zext u64 (slice-ref offs i))]
                          [len      (zext u64 (slice-ref lens i))]
                          [safe-off (if (<= off plen) off plen)]
                          [avail    (- plen safe-off)]
                          [safe-len (if (<= len avail) len avail)])
                     (bytes-prefetch p (+ safe-off 128))
                     (perform EmitKvSpan k p safe-off safe-len))
                   (recur (+! i 1)))))))))]
    [(BInternal in)
     (let ([n (clamp32 (field in count))])
       (when (> n 0)
         (let ([c0 (min-u64 (internal-find-child in lo) (- n 1))])
           (with-view ([cs in -> (field children) array-slice])
             (loop ([j : u64 c0]) #:invariant (<= j n)
               (when (< j n)
                 (let ([left-of-hi (or (= j 0) (<= (internal-get-sep in (- j 1)) hi))])
                   (when left-of-hi
                     (with-view ([slot (slice-at cs j)])
                       (match slot
                         [(BChildNone) (void)]
                         [(BChildNode ch) (bnode-scan-range-span-rec ch lo hi)]
                         [(BChildDisk pid txid _mv)
                          (let ([loaded (perform LoadBNode pid txid)])
                            (with-view ([lbn (shared-deref loaded)])
                              (bnode-scan-range-span-loaded lbn lo hi)))]))
                     (recur (+ j 1))))))))))]
    [(BOnDisk _p _t _c _m) (void)]))

;; Zero-copy span range scan: streams `(key, payload, off, len)` with ZERO per-row heap allocations.
(define-fn (bnode-scan-range-span-rec [root : (Ref (Shared BNode))] [lo : i64] [hi : i64]) -> Unit
  #:effects (EmitKvSpan LoadBNode)
  (with-view ([bn (shared-deref root)])
    (match bn
      [(BOnDisk pid txid _cnt _mv)
       (let ([loaded (perform LoadBNode pid txid)])
         (with-view ([lbn (shared-deref loaded)])
           (bnode-scan-range-span-loaded lbn lo hi)))]
      [_ (bnode-scan-range-span-loaded bn lo hi)])))

(define-fn (btree-scan-range-span-paged [root : (Ref (Shared BNode))] [lo : i64] [hi : i64]) -> Unit
  #:effects (TrackRange EmitKvSpan LoadBNode)
  (perform TrackRange lo hi)
  (when (<= lo hi)
    (bnode-scan-range-span-rec root lo hi)))

(define-fn (btree-scan-range-span [root : (Ref (Shared BNode))] [lo : i64] [hi : i64]) -> Unit
  #:effects (TrackRange EmitKvSpan)
  (handle
    (btree-scan-range-span-paged root lo hi)
    [(LoadBNode _p _t) (btree-empty)]))

(define-fn (btree-scan-range-span-untracked-paged [root : (Ref (Shared BNode))] [lo : i64] [hi : i64]) -> Unit
  #:effects (EmitKvSpan LoadBNode)
  (handle
    (btree-scan-range-span-paged root lo hi)
    [(TrackRange _lo _hi) (void)]))

;; Zero-refcount EBR range scan through `NodeCache BNode`: borrows decoded nodes directly
;; inside `with-epoch` without `shared-clone` / `rc_inc` / `rc_dec` on hot hits.
(define-fn (bnode-scan-range-span-cow-loaded [bn : (Ref BNode)]
                                             [nc : (Ref (NodeCache BNode))]
                                             [lo : i64] [hi : i64]) -> Unit
  #:effects (EmitKvSpan LoadBNode)
  (match bn
    [(BLeaf lf)
     (let* ([n     (clamp64 (field lf count))]
            [start (min-u64 (leaf-count-lt lf lo) n)])
       (with-view ([ks   lf -> (field keys) array-slice]
                   [offs lf -> (field val-offs) array-slice]
                   [lens lf -> (field val-lens) array-slice]
                   [p    (field lf payload)])
         (let ([plen (bytes-len p)])
           (loop ([i : u64 start]) #:invariant (<= i n)
             (when (< i n)
               (let ([k (slice-ref ks i)])
                 (when (<= k hi)
                   (let* ([off      (zext u64 (slice-ref offs i))]
                          [len      (zext u64 (slice-ref lens i))]
                          [safe-off (if (<= off plen) off plen)]
                          [avail    (- plen safe-off)]
                          [safe-len (if (<= len avail) len avail)])
                     (bytes-prefetch p (+ safe-off 128))
                     (perform EmitKvSpan k p safe-off safe-len))
                   (recur (+! i 1)))))))))]
    [(BInternal in)
     (let ([n (clamp32 (field in count))])
       (when (> n 0)
         (let ([c0 (min-u64 (internal-find-child in lo) (- n 1))])
           (with-view ([cs in -> (field children) array-slice])
             (loop ([j : u64 c0]) #:invariant (<= j n)
               (when (< j n)
                 (let ([left-of-hi (or (= j 0) (<= (internal-get-sep in (- j 1)) hi))])
                   (when left-of-hi
                     (with-view ([slot (slice-at cs j)])
                       (match slot
                         [(BChildNone) (void)]
                         [(BChildNode ch) (bnode-scan-range-span-cow-rec ch nc lo hi)]
                         [(BChildDisk pid txid _mv)
                          (bnode-scan-range-span-cow-disk pid txid nc lo hi)]))
                     (recur (+ j 1))))))))))]
    [(BOnDisk _p _t _c _m) (void)]))

(define-fn (bnode-scan-range-span-cow-disk [pid : u64] [txid : u64]
                                           [nc : (Ref (NodeCache BNode))]
                                           [lo : i64] [hi : i64]) -> Unit
  #:effects (EmitKvSpan LoadBNode)
  (if (cow-node-single? pid)
      (node-cache-with-ref #:types (BNode Unit) nc pid txid
        (lambda ([bn : (Ref BNode)])
          (bnode-scan-range-span-cow-loaded bn nc lo hi))
        (lambda ()
          (let ([loaded (perform LoadBNode pid txid)])
            (with-view ([lbn (shared-deref loaded)])
              (bnode-scan-range-span-cow-loaded lbn nc lo hi)))))
      (let ([loaded (perform LoadBNode pid txid)])
        (with-view ([lbn (shared-deref loaded)])
          (bnode-scan-range-span-cow-loaded lbn nc lo hi)))))

(define-fn (bnode-scan-range-span-cow-rec [root : (Ref (Shared BNode))]
                                          [nc : (Ref (NodeCache BNode))]
                                          [lo : i64] [hi : i64]) -> Unit
  #:effects (EmitKvSpan LoadBNode)
  (with-view ([bn (shared-deref root)])
    (match bn
      [(BOnDisk pid txid _cnt _mv)
       (bnode-scan-range-span-cow-disk pid txid nc lo hi)]
      [_ (bnode-scan-range-span-cow-loaded bn nc lo hi)])))

(define-fn (btree-scan-range-span-untracked-cow-fast [root : (Ref (Shared BNode))]
                                                     [nc : (Ref (NodeCache BNode))]
                                                     [lo : i64] [hi : i64]) -> Unit
  #:effects (EmitKvSpan LoadBNode)
  (when (<= lo hi)
    (bnode-scan-range-span-cow-rec root nc lo hi)))

;; Tree-aware prefetching range scan (for object storage): prefetches up to 8 upcoming
;; sibling `BOnDisk` children inside each `BInternal` before descending, accelerating
;; even fragmented multi-segment full/range scans (`SELECT SUM(...)`, etc.).
(define-fn (bnode-scan-range-span-prefetch-loaded [bn : (Ref BNode)] [lo : i64] [hi : i64]) -> Unit
  #:effects (EmitKvSpan LoadBNode PrefetchBPage)
  (match bn
    [(BLeaf lf)
     (let* ([n     (clamp64 (field lf count))]
            [start (min-u64 (leaf-count-lt lf lo) n)])
       (with-view ([ks   lf -> (field keys) array-slice]
                   [offs lf -> (field val-offs) array-slice]
                   [lens lf -> (field val-lens) array-slice]
                   [p    (field lf payload)])
         (let ([plen (bytes-len p)])
           (loop ([i : u64 start]) #:invariant (<= i n)
             (when (< i n)
               (let ([k (slice-ref ks i)])
                 (when (<= k hi)
                   (let* ([off      (zext u64 (slice-ref offs i))]
                          [len      (zext u64 (slice-ref lens i))]
                          [safe-off (if (<= off plen) off plen)]
                          [avail    (- plen safe-off)]
                          [safe-len (if (<= len avail) len avail)])
                     (bytes-prefetch p (+ safe-off 128))
                     (perform EmitKvSpan k p safe-off safe-len))
                   (recur (+! i 1)))))))))]
    [(BInternal in)
     (let ([n (clamp32 (field in count))])
       (when (> n 0)
         (let ([c0 (min-u64 (internal-find-child in lo) (- n 1))])
           (with-view ([cs in -> (field children) array-slice])
             (loop ([j : u64 c0]) #:invariant (<= j n)
               (when (< j n)
                 (let ([left-of-hi (or (= j 0) (<= (internal-get-sep in (- j 1)) hi))])
                   (when left-of-hi
                     ;; Prefetch up to 8 upcoming sibling `BOnDisk` children every 4th child
                     (when (or (= j c0) (= (bitand j 3) 0))
                       (loop ([k : u64 1]) #:invariant (and (>= k 1) (<= k 9))
                         (when (<= k 8)
                           (when (and (< j 32) (< (+ j k) n) (< (+ j k) 32))
                             (let ([idx (+ j k)])
                               (when (and (> idx 0) (< idx 32) (<= (internal-get-sep in (- idx 1)) hi))
                                 (with-view ([pslot (slice-at cs idx)])
                                   (match pslot
                                     [(BChildNone) (void)]
                                     [(BChildDisk pid _t _m) (perform PrefetchBPage pid)]
                                     [(BChildNode pch)
                                      (with-view ([pbn (shared-deref pch)])
                                        (match pbn
                                          [(BOnDisk pid _t _c _m) (perform PrefetchBPage pid)]
                                          [_ (void)]))])))))
                           (recur (+ k 1)))))
                     (with-view ([slot (slice-at cs j)])
                       (match slot
                         [(BChildNone) (void)]
                         [(BChildNode ch) (bnode-scan-range-span-prefetch-rec ch lo hi)]
                         [(BChildDisk pid txid _mv)
                          (let ([loaded (perform LoadBNode pid txid)])
                            (with-view ([lbn (shared-deref loaded)])
                              (bnode-scan-range-span-prefetch-loaded lbn lo hi)))]))
                     (recur (+ j 1))))))))))]
    [(BOnDisk _p _t _c _m) (void)]))

(define-fn (bnode-scan-range-span-prefetch-rec [root : (Ref (Shared BNode))] [lo : i64] [hi : i64]) -> Unit
  #:effects (EmitKvSpan LoadBNode PrefetchBPage)
  (with-view ([bn (shared-deref root)])
    (match bn
      [(BOnDisk pid txid _cnt _mv)
       (let ([loaded (perform LoadBNode pid txid)])
         (with-view ([lbn (shared-deref loaded)])
           (bnode-scan-range-span-prefetch-loaded lbn lo hi)))]
      [_ (bnode-scan-range-span-prefetch-loaded bn lo hi)])))

(define-fn (btree-scan-range-span-untracked-prefetch-paged [root : (Ref (Shared BNode))] [lo : i64] [hi : i64]) -> Unit
  #:effects (EmitKvSpan LoadBNode PrefetchBPage)
  (when (<= lo hi)
    (bnode-scan-range-span-prefetch-rec root lo hi)))

;; Non-blocking key prefetch: walks down cached `BInternal` nodes (via `PeekBNode`)
;; and emits `PrefetchBPage` on the first cold `BOnDisk` node along `key`'s search path.
(define-fn (btree-prefetch-key-cached [root : (Ref (Shared BNode))] [key : i64]) -> Unit
  #:effects (PeekBNode PrefetchBPage)
  (loop ([cur : (Shared BNode) (shared-clone root)] [depth : u64 0])
    #:invariant (<= depth 16)
    (when (< depth 16)
      (let ([next : OptNode
             (with-view ([bn (shared-deref cur)])
               (match bn
                 [(BLeaf _lf) (NoNode)]
                 [(BOnDisk pid txid _c _m)
                  (match (perform PeekBNode pid txid)
                    [(SomeNode cached) (SomeNode cached)]
                    [(NoNode)
                     (perform PrefetchBPage pid)
                     (NoNode)])]
                 [(BInternal in)
                  (let ([n (clamp32 (field in count))])
                    (if (= n 0)
                        (NoNode)
                        (let ([idx (min-u64 (internal-find-child in key) (- n 1))])
                          (with-view ([cs in -> (field children) array-slice]
                                      [slot cs -> (slice-at idx)])
                            (match slot
                              [(BChildNone) (NoNode)]
                              [(BChildNode ch) (SomeNode (shared-clone ch))]
                              [(BChildDisk pid txid _mv)
                               (match (perform PeekBNode pid txid)
                                 [(SomeNode cached) (SomeNode cached)]
                                 [(NoNode)
                                  (perform PrefetchBPage pid)
                                  (NoNode)])])))))]))])
        (match next
          [(NoNode) (void)]
          [(SomeNode nxt) (recur nxt (+ depth 1))])))))

(define-fn (btree-scan-range-span-untracked [root : (Ref (Shared BNode))] [lo : i64] [hi : i64]) -> Unit
  #:effects (EmitKvSpan)
  (handle
    (btree-scan-range-span-untracked-paged root lo hi)
    [(LoadBNode _p _t) (btree-empty)]))

(define-fn (bnode-emit-rank-slice-loaded [bn : (Ref BNode)] [skip : u64] [rem : u64]) -> u64
  #:effects (EmitKvSpan LoadBNode)
  (match bn
    [(BLeaf lf)
     (let ([n (clamp64 (field lf count))])
       (if (>= skip n)
           0
           (let* ([avail (- n skip)]
                  [take  (min-u64 rem avail)]
                  [end   (+ skip take)])
             (with-view ([ks   lf -> (field keys) array-slice]
                         [offs lf -> (field val-offs) array-slice]
                         [lens lf -> (field val-lens) array-slice]
                         [p    (field lf payload)])
               (let ([plen (bytes-len p)])
                 (loop ([i : u64 skip]) #:invariant (and (>= i skip) (<= i end))
                   (when (< i end)
                     (let* ([k        (slice-ref ks i)]
                            [off      (zext u64 (slice-ref offs i))]
                            [len      (zext u64 (slice-ref lens i))]
                            [safe-off (if (<= off plen) off plen)]
                            [pavail   (- plen safe-off)]
                            [safe-len (if (<= len pavail) len pavail)])
                       (bytes-prefetch p (+ safe-off 128))
                       (perform EmitKvSpan k p safe-off safe-len))
                     (recur (+! i 1))))))
             take)))]
    [(BInternal in)
     (let ([n (clamp32 (field in count))])
       (with-view ([ccs in -> (field child-counts) array-slice]
                   [cs  in -> (field children) array-slice])
         (loop ([ci : u64 0] [cur-skip : u64 skip] [cur-rem : u64 rem] [emitted : u64 0])
           #:invariant (<= ci n)
           (if (or (>= ci n) (= cur-rem 0))
               emitted
               (let ([cc (slice-ref ccs ci)])
                 (if (>= cur-skip cc)
                     ;; O(1) skip of entire subtree — ZERO child dereference!
                     (recur (+ ci 1) (- cur-skip cc) cur-rem emitted)
                     (let* ([avail (- cc cur-skip)]
                            [take  (min-u64 cur-rem avail)]
                            [got : u64 (with-view ([slot (slice-at cs ci)])
                                         (match slot
                                           [(BChildNone) 0]
                                           [(BChildNode ch)
                                            (btree-emit-rank-slice ch cur-skip take)]
                                           [(BChildDisk pid txid _mv)
                                            (let ([loaded (perform LoadBNode pid txid)])
                                              (with-view ([lbn (shared-deref loaded)])
                                                (bnode-emit-rank-slice-loaded lbn cur-skip take)))]))])
                       (recur (+ ci 1) 0 (- cur-rem take) (+ emitted got)))))))))]
    [(BOnDisk _p _t _c _m) 0]))

;; Emit `rem` entries starting at 0-based rank `skip` within `node`, navigating purely
;; via `child-counts` in O(log N + rem) with ZERO dereferences of skipped subtrees.
(define-fn (btree-emit-rank-slice [node : (Ref (Shared BNode))] [skip : u64] [rem : u64]) -> u64
  #:effects (EmitKvSpan LoadBNode)
  (if (= rem 0)
      0
      (with-view ([bn (shared-deref node)])
        (match bn
          [(BOnDisk pid txid _cnt _mv)
           (let ([loaded (perform LoadBNode pid txid)])
             (with-view ([lbn (shared-deref loaded)])
               (bnode-emit-rank-slice-loaded lbn skip rem)))]
          [_ (bnode-emit-rank-slice-loaded bn skip rem)]))))

;; O(log N + limit) offset-jumping zero-copy span range scan:
;;   - Emits entries with `lo <= key <= hi` in ascending key order
;;   - Skips the first `offset` matching entries in O(log N) via `child-counts`
;;   - Emits at most `limit` entries and returns the exact number of entries emitted
(define-fn (btree-scan-range-offset-span-untracked-paged [node : (Ref (Shared BNode))]
                                                         [lo : i64] [hi : i64]
                                                         [offset : u64] [limit : u64]) -> u64
  #:effects (EmitKvSpan LoadBNode)
  (if (or (< hi lo) (= limit 0))
      0
      (let ([r-lo     (btree-rank-lt-paged node lo)]
            [end-rank (btree-rank-le-paged node hi)])
        (if (<= end-rank r-lo)
            0
            (let ([range-cnt (- end-rank r-lo)])
              (if (>= offset range-cnt)
                  0
                  (let* ([start-rank (+ r-lo offset)]
                         [avail      (- range-cnt offset)]
                         [to-emit    (min-u64 limit avail)])
                    (btree-emit-rank-slice node start-rank to-emit))))))))

(define-fn (btree-scan-range-offset-span-untracked [node : (Ref (Shared BNode))]
                                                   [lo : i64] [hi : i64]
                                                   [offset : u64] [limit : u64]) -> u64
  #:effects (EmitKvSpan)
  (handle
    (btree-scan-range-offset-span-untracked-paged node lo hi offset limit)
    [(LoadBNode _p _t) (btree-empty)]))

(define-fn (bnode-emit-rank-slice-from-right-loaded [bn : (Ref BNode)] [skip-r : u64] [rem : u64]) -> u64
  #:effects (EmitKvSpan LoadBNode)
  (match bn
    [(BLeaf lf)
     (let ([n (clamp64 (field lf count))])
       (if (>= skip-r n)
           0
           (let* ([avail    (- n skip-r)]
                  [take     (min-u64 rem avail)]
                  [end-excl avail]
                  [start    (- end-excl take)])
             (with-view ([ks   lf -> (field keys) array-slice]
                         [offs lf -> (field val-offs) array-slice]
                         [lens lf -> (field val-lens) array-slice]
                         [p    (field lf payload)])
               (let ([plen (bytes-len p)])
                 (loop ([cur : u64 end-excl]) #:invariant (and (>= cur start) (<= cur end-excl))
                   (when (> cur start)
                     (let* ([i        (- cur 1)]
                            [k        (slice-ref ks i)]
                            [off      (zext u64 (slice-ref offs i))]
                            [len      (zext u64 (slice-ref lens i))]
                            [safe-off (if (<= off plen) off plen)]
                            [pavail   (- plen safe-off)]
                            [safe-len (if (<= len pavail) len pavail)])
                       (when (>= safe-off 128)
                         (bytes-prefetch p (- safe-off 128)))
                       (perform EmitKvSpan k p safe-off safe-len)
                       (recur i))))))
             take)))]
    [(BInternal in)
     (let ([n (clamp32 (field in count))])
       (with-view ([ccs in -> (field child-counts) array-slice]
                   [cs  in -> (field children) array-slice])
         (loop ([rem-ch : u64 n] [cur-skip-r : u64 skip-r] [cur-rem : u64 rem] [emitted : u64 0])
           #:invariant (<= rem-ch n)
           (if (or (= rem-ch 0) (= cur-rem 0))
               emitted
               (let* ([ci (- rem-ch 1)]
                      [cc (slice-ref ccs ci)])
                 (if (>= cur-skip-r cc)
                     ;; O(1) skip of entire right subtree — ZERO child dereference!
                     (recur ci (- cur-skip-r cc) cur-rem emitted)
                     (let* ([avail (- cc cur-skip-r)]
                            [take  (min-u64 cur-rem avail)]
                            [got : u64 (with-view ([slot (slice-at cs ci)])
                                         (match slot
                                           [(BChildNone) 0]
                                           [(BChildNode ch)
                                            (btree-emit-rank-slice-from-right ch cur-skip-r take)]
                                           [(BChildDisk pid txid _mv)
                                            (let ([loaded (perform LoadBNode pid txid)])
                                              (with-view ([lbn (shared-deref loaded)])
                                                (bnode-emit-rank-slice-from-right-loaded lbn cur-skip-r take)))]))])
                       (recur ci 0 (- cur-rem take) (+ emitted got)))))))))]
    [(BOnDisk _p _t _c _m) 0]))

;; Emit `rem` entries in DESCENDING key order starting at 0-based right-rank `skip-r`
;; (0 = rightmost/largest entry in `node`), navigating purely via `child-counts` in
;; O(log N + rem) with ZERO dereferences of skipped subtrees.
(define-fn (btree-emit-rank-slice-from-right [node : (Ref (Shared BNode))]
                                             [skip-r : u64] [rem : u64]) -> u64
  #:effects (EmitKvSpan LoadBNode)
  (if (= rem 0)
      0
      (with-view ([bn (shared-deref node)])
        (match bn
          [(BOnDisk pid txid _cnt _mv)
           (let ([loaded (perform LoadBNode pid txid)])
             (with-view ([lbn (shared-deref loaded)])
               (bnode-emit-rank-slice-from-right-loaded lbn skip-r rem)))]
          [_ (bnode-emit-rank-slice-from-right-loaded bn skip-r rem)]))))

;; O(log N + limit) descending offset-jumping zero-copy span range scan:
;;   - Emits entries with `lo <= key <= hi` in DESCENDING key order
;;   - Skips the first `offset` highest matching entries in O(log N) via `child-counts`
;;   - Emits at most `limit` entries and returns the exact number of entries emitted
(define-fn (btree-scan-range-offset-desc-span-untracked-paged [node : (Ref (Shared BNode))]
                                                              [lo : i64] [hi : i64]
                                                              [offset : u64] [limit : u64]) -> u64
  #:effects (EmitKvSpan LoadBNode)
  (if (or (< hi lo) (= limit 0))
      0
      (let ([total (btree-count node)]
            [r-lo  (btree-rank-lt-paged node lo)]
            [r-hi  (btree-rank-le-paged node hi)])
        (if (<= r-hi r-lo)
            0
            (let ([range-cnt (- r-hi r-lo)])
              (if (>= offset range-cnt)
                  0
                  (let* ([right-tail (if (>= total r-hi) (- total r-hi) 0)]
                         [skip-r     (+ right-tail offset)]
                         [avail      (- range-cnt offset)]
                         [to-emit    (min-u64 limit avail)])
                    (btree-emit-rank-slice-from-right node skip-r to-emit))))))))

(define-fn (btree-scan-range-offset-desc-span-untracked [node : (Ref (Shared BNode))]
                                                        [lo : i64] [hi : i64]
                                                        [offset : u64] [limit : u64]) -> u64
  #:effects (EmitKvSpan)
  (handle
    (btree-scan-range-offset-desc-span-untracked-paged node lo hi offset limit)
    [(LoadBNode _p _t) (btree-empty)]))

;; O(log N) range-edge lookup: emits either the smallest (`want-last = #f`) or
;; largest (`want-last = #t`) entry with `lo <= key <= hi` via `EmitKvSpan`.
;; Returns `#t` if an entry was found, `#f` if the range is empty.
(define-fn (btree-range-edge-span-untracked-paged [node : (Ref (Shared BNode))]
                                                  [lo : i64] [hi : i64]
                                                  [want-last : bool]) -> bool
  #:effects (EmitKvSpan LoadBNode)
  (if (< hi lo)
      #f
      (let ([r-lo (btree-rank-lt-paged node lo)]
            [r-hi (btree-rank-le-paged node hi)])
        (if (<= r-hi r-lo)
            #f
            (if want-last
                (btree-nth-span-paged node (- r-hi 1))
                (btree-nth-span-paged node r-lo))))))

(define-fn (btree-range-edge-span-untracked [node : (Ref (Shared BNode))]
                                            [lo : i64] [hi : i64]
                                            [want-last : bool]) -> bool
  #:effects (EmitKvSpan)
  (handle
    (btree-range-edge-span-untracked-paged node lo hi want-last)
    [(LoadBNode _p _t) (btree-empty)]))

;; ============================================================================
;; Per-Key & Per-Range SSI Conflict Detection (O(1) Unchanged Subtree Skip!)
;; ============================================================================

(define-fn (bnode-key-status-in-cur-loaded [bn : (Ref BNode)] [snap-ver : u64] [key : i64]) -> i32
  #:effects (LoadBNode)
  (match bn
    [(BLeaf lf)
     (if (<= (field lf max-ver) snap-ver)
         0
         (let* ([n   (clamp64 (field lf count))]
                [pos (leaf-count-lt lf key)])
           (if (and (< pos n) (= (leaf-key-at lf pos) key))
               (if (> (leaf-get-ver lf pos) snap-ver) 1 0)
               2)))]
    [(BInternal in)
     (if (<= (field in max-ver) snap-ver)
         0
         (let ([n (clamp32 (field in count))])
           (if (= n 0)
               2
               (let ([cidx (internal-find-child in key)])
                 (with-view ([slot in -> (field children) array-slice (slice-at cidx)])
                   (match slot
                     [(BChildNone) 2]
                     [(BChildNode ch) (bnode-key-status-in-cur ch snap-ver key)]
                     [(BChildDisk pid txid cmv)
                      (if (<= cmv snap-ver)
                          0
                          (let ([loaded (perform LoadBNode pid txid)])
                            (with-view ([lbn (shared-deref loaded)])
                              (bnode-key-status-in-cur-loaded lbn snap-ver key))))]))))))]
    [(BOnDisk _p _t _c _m) 0]))

;; Classify `key` in `cur` relative to `snap-ver`:
;;   0 = definitely NOT modified (hit unchanged subtree with max-ver <= snap-ver,
;;       or key is present in `cur` with entry.ver <= snap-ver) — ZERO LoadBNode on untouched BOnDisk!
;;   1 = definitely modified (key is present in `cur` with entry.ver > snap-ver)
;;   2 = leaf changed (max-ver > snap-ver) and key is absent in `cur` (modified iff in `snap`)
(define-fn (bnode-key-status-in-cur [cur : (Ref (Shared BNode))] [snap-ver : u64] [key : i64]) -> i32
  #:effects (LoadBNode)
  (if (<= (bnode-max-ver cur) snap-ver)
      0
      (with-view ([bn (shared-deref cur)])
        (match bn
          [(BOnDisk pid txid _cnt _mv)
           (let ([loaded (perform LoadBNode pid txid)])
             (with-view ([lbn (shared-deref loaded)])
               (bnode-key-status-in-cur-loaded lbn snap-ver key)))]
          [_ (bnode-key-status-in-cur-loaded bn snap-ver key)]))))

;; Exact per-key conflict check:
;;   - O(1) subtree skip whenever `max-ver <= snap-ver` (ZERO LoadBNode calls!)
;;   - Returns #f if a DIFFERENT key in the same leaf was modified (per-key, NOT per-page!)
;;   - Returns #t if `key` was inserted, updated, or deleted after `snap-ver`
(define-fn (btree-key-modified-since-paged? [snap : (Ref (Shared BNode))]
                                            [cur  : (Ref (Shared BNode))]
                                            [snap-ver : u64]
                                            [key  : i64]) -> bool
  #:effects (LoadBNode)
  (let ([st (bnode-key-status-in-cur cur snap-ver key)])
    (cond
      [(= st 1) #t]
      [(= st 2) (btree-has-key-paged? snap key)]
      [else     #f])))

(define-fn (btree-key-modified-since? [snap : (Ref (Shared BNode))]
                                      [cur  : (Ref (Shared BNode))]
                                      [snap-ver : u64]
                                      [key  : i64]) -> bool
  (handle
    (btree-key-modified-since-paged? snap cur snap-ver key)
    [(LoadBNode _p _t) (btree-empty)]))

;; Classify range `[lo, hi]` in `cur` relative to `snap-ver`:
;;   0 = EVERY overlapping subtree in `cur` has `max-ver <= snap-ver` (NO writes AND NO deletes!)
;;   1 = Found an entry in `cur` within `[lo, hi]` with `ver > snap-ver` (definite write/insert)
;;   2 = At least one overlapping leaf had `max-ver > snap-ver` (check `snap` for deletes)
;; Checks `max-ver <= snap-ver` BEFORE resolving `BOnDisk` -> ZERO `LoadBNode` on untouched subtrees!
(define-fn (bnode-range-cur-status-loaded [bn : (Ref BNode)] [snap-ver : u64]
                                          [lo : i64] [hi : i64]) -> i32
  #:effects (LoadBNode)
  (match bn
    [(BLeaf lf)
     (if (<= (field lf max-ver) snap-ver)
         0
         (let* ([n     (clamp64 (field lf count))]
                [start (min-u64 (leaf-count-lt lf lo) n)])
           (loop ([i : u64 start]) #:invariant (<= i n)
             (if (< i n)
                 (let ([k (leaf-key-at lf i)])
                   (if (> k hi)
                       2
                       (if (> (leaf-get-ver lf i) snap-ver)
                           1
                           (recur (+ i 1)))))
                 2))))]
    [(BInternal in)
     (if (<= (field in max-ver) snap-ver)
         0
         (let ([n (clamp32 (field in count))])
           (if (= n 0)
               2
               (let ([c0 (min-u64 (internal-find-child in lo) (- n 1))])
                 (with-view ([cs in -> (field children) array-slice])
                   (loop ([j : u64 c0] [st : i32 0]) #:invariant (<= j n)
                     (if (< j n)
                         (let ([left-of-hi (or (= j 0) (<= (internal-get-sep in (- j 1)) hi))])
                           (if left-of-hi
                               (let ([ch-st : i32
                                      (with-view ([slot (slice-at cs j)])
                                        (match slot
                                          [(BChildNone) 0]
                                          [(BChildNode ch)
                                           (bnode-range-cur-status ch snap-ver lo hi)]
                                          [(BChildDisk pid txid cmv)
                                           (if (<= cmv snap-ver)
                                               0
                                               (let ([loaded (perform LoadBNode pid txid)])
                                                 (with-view ([lbn (shared-deref loaded)])
                                                   (bnode-range-cur-status-loaded lbn snap-ver lo hi))))]))])
                                 (if (= ch-st 1)
                                     1
                                     (recur (+ j 1) (if (= ch-st 2) 2 st))))
                               st))
                         st)))))))]
    [(BOnDisk _p _t _c _m) 0]))

(define-fn (bnode-range-cur-status [cur : (Ref (Shared BNode))] [snap-ver : u64]
                                   [lo : i64] [hi : i64]) -> i32
  #:effects (LoadBNode)
  (if (<= (bnode-max-ver cur) snap-ver)
      0
      (with-view ([bn (shared-deref cur)])
        (match bn
          [(BOnDisk pid txid _cnt _mv)
           (let ([loaded (perform LoadBNode pid txid)])
             (with-view ([lbn (shared-deref loaded)])
               (bnode-range-cur-status-loaded lbn snap-ver lo hi)))]
          [_ (bnode-range-cur-status-loaded bn snap-ver lo hi)]))))

(define-fn (bnode-range-has-delete-loaded? [bn : (Ref BNode)]
                                           [cur : (Ref (Shared BNode))]
                                           [snap-ver : u64]
                                           [lo : i64] [hi : i64]) -> bool
  #:effects (LoadBNode)
  (match bn
    [(BLeaf lf)
     (let* ([n     (clamp64 (field lf count))]
            [start (min-u64 (leaf-count-lt lf lo) n)])
       (loop ([i : u64 start]) #:invariant (<= i n)
         (if (< i n)
             (let ([k (leaf-key-at lf i)])
               (if (> k hi)
                   #f
                   (if (= (bnode-key-status-in-cur cur snap-ver k) 2)
                       #t
                       (recur (+ i 1)))))
             #f)))]
    [(BInternal in)
     (let ([n (clamp32 (field in count))])
       (if (= n 0)
           #f
           (let ([c0 (min-u64 (internal-find-child in lo) (- n 1))])
             (with-view ([cs in -> (field children) array-slice])
               (loop ([j : u64 c0]) #:invariant (<= j n)
                 (if (< j n)
                     (let ([left-of-hi (or (= j 0) (<= (internal-get-sep in (- j 1)) hi))])
                       (if left-of-hi
                           (let ([hit
                                  (with-view ([slot (slice-at cs j)])
                                    (match slot
                                      [(BChildNone) #f]
                                      [(BChildNode ch)
                                       (bnode-range-has-delete? ch cur snap-ver lo hi)]
                                      [(BChildDisk pid txid _mv)
                                       (let ([loaded (perform LoadBNode pid txid)])
                                         (with-view ([lbn (shared-deref loaded)])
                                           (bnode-range-has-delete-loaded? lbn cur snap-ver lo hi)))]))])
                             (if hit #t (recur (+ j 1))))
                           #f))
                     #f))))))]
    [(BOnDisk _p _t _c _m) #f]))

;; Check if ANY entry in `snap` with `lo <= key <= hi` was deleted in `cur`.
(define-fn (bnode-range-has-delete? [snap : (Ref (Shared BNode))]
                                    [cur  : (Ref (Shared BNode))]
                                    [snap-ver : u64]
                                    [lo : i64] [hi : i64]) -> bool
  #:effects (LoadBNode)
  (with-view ([bn (shared-deref snap)])
    (match bn
      [(BOnDisk pid txid _cnt _mv)
       (let ([loaded (perform LoadBNode pid txid)])
         (with-view ([lbn (shared-deref loaded)])
           (bnode-range-has-delete-loaded? lbn cur snap-ver lo hi)))]
      [_ (bnode-range-has-delete-loaded? bn cur snap-ver lo hi)])))

;; Exact per-range conflict / phantom check:
;;   - O(1) skip when `cur.max-ver <= snap-ver` or `lo > hi` (ZERO LoadBNode calls!)
;;   - Skips untouched `BOnDisk` subtrees in O(1) without faulting `cur` or `snap`
;;   - Returns #t iff ANY key in `[lo, hi]` was inserted, updated, or deleted after `snap-ver`
(define-fn (btree-range-modified-since-paged? [snap : (Ref (Shared BNode))]
                                              [cur  : (Ref (Shared BNode))]
                                              [snap-ver : u64]
                                              [lo   : i64]
                                              [hi   : i64]) -> bool
  #:effects (LoadBNode)
  (if (or (> lo hi) (<= (btree-max-ver cur) snap-ver))
      #f
      (let ([st (bnode-range-cur-status cur snap-ver lo hi)])
        (cond
          [(= st 1) #t]
          [(= st 2) (bnode-range-has-delete? snap cur snap-ver lo hi)]
          [else     #f]))))

(define-fn (btree-range-modified-since? [snap : (Ref (Shared BNode))]
                                        [cur  : (Ref (Shared BNode))]
                                        [snap-ver : u64]
                                        [lo   : i64]
                                        [hi   : i64]) -> bool
  (handle
    (btree-range-modified-since-paged? snap cur snap-ver lo hi)
    [(LoadBNode _p _t) (btree-empty)]))

;; ============================================================================
;; Bottom-Up Sorted Bulk Loaders (`btree-from-sorted` & `btree-from-sorted-packed`)
;; ============================================================================

;; Balanced 32-way chunk size for `rem > 0`:
;;   - `rem <= 32`: single node of size `rem`
;;   - `32 < rem < 48`: split final `33..47` items into `floor(rem/2)` (`16..23`)
;;     and `ceil(rem/2)` (`17..24`) so EVERY non-root node satisfies `16 <= count <= 32`!
;;   - `rem >= 48`: full 32-entry node
(define-fn (bbulk-chunk-size [rem : u64]) -> u64
  #:requires (> rem 0)
  #:ensures (and (> result 0) (<= result 32) (<= result rem))
  (cond
    [(<= rem 32) rem]
    [(< rem 48)  (shr rem 1)]
    [else        32]))

;; Rows `[pos .. pos + result)` for the next bulk-built leaf: as many as fit one page
;; (`bleaf-fits-page?`), at most 64 and at least 1.
(define-fn (bbulk-leaf-take [its : (Ref (Slice BBulkEntry n))] [n : u64] [pos : u64]) -> u64
  #:requires (< pos n)
  #:ensures (and (>= result 1) (<= result (- n pos)) (<= result 64))
  (let* ([lim (min-u64 (- n pos) 64)]
         [raw (loop ([j : u64 0] [vb : u64 0]) #:invariant (<= j lim)
                (if (< j lim)
                    (let ([vl (with-view ([e  its -> (slice-at (+ pos j))]
                                      [ev e   -> (field val)])
                            (bytes-len ev))])
                      (if (and (> j 0) (not (bleaf-fits-page? (+ vb vl) (+ j 1))))
                          j
                          (recur (+ j 1) (+ vb vl))))
                    j))]
         [res (bclamp-1-to raw lim)])
    res))

;; As `bbulk-leaf-take`, for packed items.
(define-fn (bbulk-leaf-take-packed [its : (Ref (Slice BPackedItem n))] [n : u64] [pos : u64]) -> u64
  #:requires (< pos n)
  #:ensures (and (>= result 1) (<= result (- n pos)) (<= result 64))
  (let* ([lim (min-u64 (- n pos) 64)]
         [raw (loop ([j : u64 0] [vb : u64 0]) #:invariant (<= j lim)
                (if (< j lim)
                    (let ([vl (with-view ([it its -> (slice-at (+ pos j))])
                            (zext u64 (field it vlen)))])
                      (if (and (> j 0) (not (bleaf-fits-page? (+ vb vl) (+ j 1))))
                          j
                          (recur (+ j 1) (+ vb vl))))
                    j))]
         [res (bclamp-1-to raw lim)])
    res))

(define-fn (btree-build-internal-level [children : (Ref (Vec BLevelItem))]
                                       [ver : u64]) -> (Vec BLevelItem)
  (vec-with-slice children
    (lambda ([cs : (Ref (Slice BLevelItem cn))] [cn : u64])
      (let ([parents (vec-with-cap #:types (BLevelItem) (+ (shr cn 5) 2))])
        (loop ([pos : u64 0]) #:invariant (<= pos cn)
          (when (< pos cn)
            (let* ([rem     (- cn pos)]
                   [take    (bbulk-chunk-size rem)]
                   [nd      (internal-empty)]
                   [first-k (with-view ([it cs -> (slice-at pos)])
                              (field it first-key))])
              (set-field! nd count take)
              (set-field! nd max-ver ver)
              (loop ([j : u64 0]) #:invariant (<= j take)
                (when (< j take)
                  (let ([ch (with-view ([it cs -> (slice-at (+ pos j))]
                                        [n  it -> (field node)])
                              (shared-clone n))])
                    (internal-set-child! nd j ch))
                  (when (> j 0)
                    (let ([sep (with-view ([it cs -> (slice-at (+ pos j))])
                                 (field it first-key))])
                      (internal-set-sep! nd (- j 1) sep)))
                  (recur (+ j 1))))
              (internal-recompute-subtree-count! nd)
              (vec-push! parents (BLevelItem first-k (share (BInternal nd))))
              (recur (+ pos take)))))
        parents))))

(define-fn (btree-collapse-levels [cur : (Vec BLevelItem)] [ver : u64]) -> (Shared BNode)
  (let ([cn (vec-len cur)])
    (cond
      [(= cn 0) (btree-empty-with-ver ver)]
      [(= cn 1)
       (vec-with-slice cur
         (lambda ([cs : (Ref (Slice BLevelItem n))] [n : u64])
           (if (> n 0)
               (with-view ([it cs -> (slice-at 0)]
                           [nd it -> (field node)])
                 (shared-clone nd))
               (btree-empty-with-ver ver))))]
      [else
       (let ([next (btree-build-internal-level cur ver)])
         (btree-collapse-levels next ver))])))

;; Build a balanced, invariant-satisfying CoW BNode from strictly ascending `entries`.
;; ZERO intermediate CoW splits or drops; packs each leaf payload in ONE `bytes-with-cap` alloc.
(define-fn (btree-from-sorted [entries : (Ref (Vec BBulkEntry))] [ver : u64]) -> (Shared BNode)
  (let ([leaves
         (vec-with-slice #:types (BBulkEntry (Vec BLevelItem)) entries
           (lambda ([es : (Ref (Slice BBulkEntry n))] [n : u64])
             (let ([out (vec-with-cap #:types (BLevelItem) (+ (shr n 5) 2))])
               (loop ([pos : u64 0]) #:invariant (<= pos n)
                 (when (< pos n)
                   (let* ([take (bbulk-leaf-take es n pos)]
                          [cap  (loop ([j : u64 0] [acc : u64 0]) #:invariant (<= j take)
                                  (if (< j take)
                                      (let ([vl (with-view ([e  es -> (slice-at (+ pos j))]
                                                            [ev e  -> (field val)])
                                                  (bytes-len ev))])
                                        (recur (+ j 1) (+ acc vl)))
                                      acc))]
                          [lf   (leaf-empty-with-cap cap)])
                     (set-field! lf count take)
                     (set-field! lf max-ver ver)
                     (loop ([j : u64 0]) #:invariant (<= j take)
                       (when (< j take)
                         (with-view ([e  es -> (slice-at (+ pos j))]
                                     [ev e  -> (field val)])
                           (leaf-set-entry! lf j (field e key) ev ver))
                         (recur (+ j 1))))
                     (let ([fk (leaf-key-at lf 0)])
                       (vec-push! out (BLevelItem fk (share (BLeaf lf)))))
                     (recur (+ pos take)))))
               out)))])
    (btree-collapse-levels leaves ver)))

;; Zero-clone bottom-up bulk loader: reads sorted row payloads directly out of flat `arena`
;; using 16-byte POD `BPackedItem`s!
(define-fn (btree-from-sorted-packed [arena : (Ref Bytes)]
                                     [items : (Ref (Vec BPackedItem))]
                                     [ver : u64]) -> (Shared BNode)
  (let ([leaves
         (vec-with-slice #:types (BPackedItem (Vec BLevelItem)) items
           (lambda ([its : (Ref (Slice BPackedItem n))] [n : u64])
             (let ([out (vec-with-cap #:types (BLevelItem) (+ (shr n 5) 2))])
               (loop ([pos : u64 0]) #:invariant (<= pos n)
                 (when (< pos n)
                   (let* ([take (bbulk-leaf-take-packed its n pos)]
                          [cap  (loop ([j : u64 0] [acc : u64 0]) #:invariant (<= j take)
                                  (if (< j take)
                                      (let ([vl (with-view ([it its -> (slice-at (+ pos j))])
                                                  (zext u64 (field it vlen)))])
                                        (recur (+ j 1) (+ acc vl)))
                                      acc))]
                          [lf   (leaf-empty-with-cap cap)])
                     (set-field! lf count take)
                     (set-field! lf max-ver ver)
                     (loop ([j : u64 0]) #:invariant (<= j take)
                       (when (< j take)
                         (with-view ([it its -> (slice-at (+ pos j))])
                           (leaf-set-packed-entry! lf j (field it key) arena
                                                   (zext u64 (field it voff))
                                                   (zext u64 (field it vlen))
                                                   ver))
                         (recur (+ j 1))))
                     (let ([fk (leaf-key-at lf 0)])
                       (vec-push! out (BLevelItem fk (share (BLeaf lf)))))
                     (recur (+ pos take)))))
               out)))])
    (btree-collapse-levels leaves ver)))

;; ============================================================================
;; Merge Rebuild (`btree-merge-rebuild-paged`): one commit's large write batch
;; ============================================================================
;;
;; Applying W writes one path copy at a time copies ~height nodes per write. When W is a
;; good fraction of the tree, scanning the old entries in order, merging the sorted writes
;; in, and bulk-building a dense tree is cheaper. Old entries keep their versions; written
;; entries get `ver`. Every rebuilt node has `max-ver = ver`, so a range check from an
;; older snapshot always descends and then finds deletes by comparing the trees.

;; Append directly to the current leaf. A sealed leaf transfers its payload
;; to the next level, so temporary storage is proportional to the leaf count.
(define-struct BMergeState #:layout c
  [leaves : (Vec BLevelItem)]
  [tail   : LeafNode]
  [ver    : u64]
  [wi     : u64])   ; next write not yet merged

(define-struct BMergeDrain #:layout c
  [next : u64]
  [hit  : bool])

;; A write item (`BPackedItem`) with this `vlen` deletes its key.
(define-fn (BMERGE_DELETE_LEN) -> u32 #xFFFFFFFF)

(define-fn (bmerge-seal! [st : (Mut BMergeState)]) -> Unit
  (let ([lf (replace-field! st tail (leaf-empty))])
    (when (> (field lf count) 0)
      (set-field! lf max-ver (field st ver))
      (let ([fk (leaf-key-at lf 0)])
        (let-view #:mut ([out (field st leaves)])
          (vec-push! out (BLevelItem fk (share (BLeaf lf)))))))))

(define-fn (bmerge-push! [st : (Mut BMergeState)] [key : i64]
                         [src : (Ref Bytes)] [off : u64] [len : u64] [ver : u64]) -> Unit
  (when (with-view ([lf st -> tail] [p lf -> payload])
          (and (> (field lf count) 0)
               (not (bleaf-fits-page? (+ (bytes-len p) len) (+ (field lf count) 1)))))
    (bmerge-seal! st))
  (let-view #:mut ([lf (field st tail)])
    (let ([i (field lf count)])
      (when (< i 64)
        ;; Reserve for similarly sized entries, allowing a single overflow row.
        (when (= i 0)
          (let-view #:mut ([p (field lf payload)])
            (bytes-reserve! p (if (> len 4064) len (min-u64 (* len 64) 2770)))))
        (leaf-set-packed-entry! lf i key src off len ver)
        (set-field! lf count (+ i 1))))))

(define-fn (bmerge-emit-write! [st : (Mut BMergeState)] [warena : (Ref Bytes)]
                               [ws : (Ref (Slice BPackedItem wn))] [wn : u64]
                               [i : u64] [ver : u64]) -> Unit
  #:requires (< i wn)
  (with-view ([w ws -> (slice-at i)])
    (unless (= (field w vlen) (BMERGE_DELETE_LEN))
      (bmerge-push! st (field w key) warena (zext u64 (field w voff)) (zext u64 (field w vlen)) ver))))

;; Emits the writes for keys below `key` (every remaining write when `all?`). Returns #t when
;; the next write is for `key` itself, which it then consumes (emitting it unless it deletes):
;; the old entry for `key` is then superseded.
(define-fn (bmerge-drain! [st : (Mut BMergeState)] [warena : (Ref Bytes)]
                          [ws : (Ref (Slice BPackedItem wn))] [wn : u64]
                          [key : i64] [all? : bool] [ver : u64]) -> bool
  (let* ([start (min-u64 (field st wi) wn)]
         [res
          (loop ([i : u64 start]) #:invariant (<= i wn)
            (if (< i wn)
                (let ([wk (with-view ([w ws -> (slice-at i)]) (field w key))])
                  (if (or all? (< wk key))
                      (begin
                        (bmerge-emit-write! st warena ws wn i ver)
                        (recur (+ i 1)))
                      (if (= wk key)
                          (begin
                            (bmerge-emit-write! st warena ws wn i ver)
                            (BMergeDrain (+ i 1) #t))
                          (BMergeDrain i #f))))
                (BMergeDrain i #f)))])
    (set-field! st wi (field res next))
    (field res hit)))

(define-fn (bmerge-visit-leaf! [lf : (Ref LeafNode)] [st : (Mut BMergeState)]
                               [warena : (Ref Bytes)]
                               [ws : (Ref (Slice BPackedItem wn))] [wn : u64] [ver : u64]) -> Unit
  (let ([n (clamp64 (field lf count))])
    (with-view ([p (field lf payload)])
      (loop ([i : u64 0]) #:invariant (<= i n)
        (when (< i n)
          (let ([k (leaf-key-at lf i)])
            (unless (bmerge-drain! st warena ws wn k #f ver)
              (bmerge-push! st k p (leaf-get-off lf i) (leaf-get-len lf i) (leaf-get-ver lf i))))
          (recur (+ i 1)))))))

;; In-order merge of every entry under `node` with the writes.
(define-fn (bmerge-visit! [node : (Ref (Shared BNode))] [st : (Mut BMergeState)]
                          [warena : (Ref Bytes)]
                          [ws : (Ref (Slice BPackedItem wn))] [wn : u64] [ver : u64]) -> Unit
  #:effects (LoadBNode)
  (with-view ([bn (shared-deref node)])
    (match bn
      [(BLeaf lf) (bmerge-visit-leaf! lf st warena ws wn ver)]
      [(BInternal in)
       (let ([n (clamp32 (field in count))])
         (with-view ([cs in -> (field children) array-slice])
           (loop ([i : u64 0]) #:invariant (<= i n)
             (when (< i n)
               (with-view ([slot (slice-at cs i)])
                 (match slot
                   [(BChildNone) (void)]
                   [(BChildNode ch) (bmerge-visit! ch st warena ws wn ver)]
                   [(BChildDisk pid txid _mv)
                    (let ([loaded (perform LoadBNode pid txid)])
                      (bmerge-visit! loaded st warena ws wn ver))]))
               (recur (+ i 1))))))]
      [(BOnDisk pid txid _c _m)
       (let ([loaded (perform LoadBNode pid txid)])
         (bmerge-visit! loaded st warena ws wn ver))])))

;; `root` with the writes `ws` applied: `ws` ascending by key with unique keys, each value
;; at `warena[voff .. voff+vlen)` or `vlen = BMERGE_DELETE_LEN` to delete. `est-items` sizes
;; the merge buffers. The caller retires the old tree's pages.
(define-fn (btree-merge-rebuild-paged [root : (Ref (Shared BNode))]
                                      [warena : (Ref Bytes)]
                                      [ws : (Ref (Vec BPackedItem))]
                                      [est-items : u64]
                                      [ver : u64]) -> (Shared BNode)
  #:effects (LoadBNode)
  (let ([st (BMergeState (vec-with-cap #:types (BLevelItem) (+ (shr est-items 6) 2))
                         (leaf-empty) ver 0)])
    (vec-with-slice #:types (BPackedItem Unit) ws
      (lambda ([wsl : (Ref (Slice BPackedItem wn))] [wn : u64])
        (bmerge-visit! root st warena wsl wn ver)
        (let ([_rest (bmerge-drain! st warena wsl wn 0 #t ver)])
          (void))))
    (bmerge-seal! st)
    (btree-collapse-levels (replace-field! st leaves (vec-new #:types (BLevelItem))) ver)))

;; ============================================================================
;; Stateful Pull Cursor (`BTreeCursor`) — O(1) Amortized Batched Range Scans
;; ============================================================================

;; Order-32 min-fill-16 B+Tree has max height 16 for u64 counts, so 16 slots
;; can never overflow. Relies on automatic structural drop (no manual `#:drop`).
(define-struct BTreeCursor #:layout c
  [root  : (Shared BNode)]
  [nodes : (Array OptNode 16)] ; resolved BInternal at 0..depth-2, BLeaf at depth-1
  [idxs  : (Array u64 16)]     ; child index at 0..depth-2, slot index at depth-1
  [depth    : u64]             ; 0 = exhausted/empty; 1..16 = active leaf at depth-1
  [leaf-gen : u64]             ; bumped on every node-stack change (open/reseek/advance/clear)
  [desc     : bool]            ; #f = ASC, #t = DESC
  [lo       : i64]             ; inclusive lower bound
  [hi       : i64])            ; inclusive upper bound

;; POD inspection result when descending or checking an ancestor level.
(define-struct CursorInspect #:layout c
  [kind : u8]
  [idx  : u64]
  [aux  : u64])

;; POD result for scanning a pinned leaf in `btree-cursor-step-batch-paged!`.
;; status: 0 = paused mid-leaf at valid `next-pos` (hit max-rows budget),
;;         1 = reached leaf boundary (advance to next/prev leaf),
;;         2 = exceeded range bound (> hi / < lo) or invalid node (exhaust cursor).
(define-struct LeafStepRes #:layout c
  [emitted  : u64]
  [next-pos : u64]
  [status   : u8])

(define-fn (empty-nodes-16) -> (Array OptNode 16)
  (array-make (NoNode) (NoNode) (NoNode) (NoNode)
              (NoNode) (NoNode) (NoNode) (NoNode)
              (NoNode) (NoNode) (NoNode) (NoNode)
              (NoNode) (NoNode) (NoNode) (NoNode)))

(define-fn (bnode-is-ondisk? [node : (Ref (Shared BNode))]) -> bool
  (with-view ([bn (shared-deref node)])
    (match bn
      [(BOnDisk _p _t _c _m) #t]
      [_ #f])))

(define-fn (cursor-get-idx [cur : (Ref BTreeCursor)] [lvl : u64]) -> u64
  #:requires (< lvl 16)
  (with-view ([is cur -> (field idxs) array-slice])
    (slice-ref is lvl)))

(define-fn (cursor-set-idx! [cur : (Mut BTreeCursor)] [lvl : u64] [val : u64]) -> Unit
  #:requires (< lvl 16)
  (with-view #:mut ([is (field cur idxs)])
    (array-set! is lvl val)))

(define-fn (cursor-set-node! [cur : (Mut BTreeCursor)] [lvl : u64] [nd : OptNode]) -> Unit
  #:requires (< lvl 16)
  (set-field! cur leaf-gen (+ (field cur leaf-gen) 1))
  (with-view #:mut ([ns (field cur nodes)])
    (array-set! ns lvl nd)))

(define-fn (btree-cursor-clear! [cur : (Mut BTreeCursor)]) -> Unit
  (set-field! cur depth 0)
  (loop ([i : u64 0]) #:invariant (<= i 16)
    (when (< i 16)
      (cursor-set-node! cur i (NoNode))
      (recur (+ i 1)))))

(define-fn (cursor-resolve-root [cur : (Ref BTreeCursor)]) -> OptNode
  #:effects (LoadBNode)
  (let ([ch (with-view ([rt (field cur root)])
              (bnode-resolve rt))])
    (if (bnode-is-ondisk? ch)
        (NoNode)
        (SomeNode ch))))

(define-fn (cursor-resolve-child-at [cur : (Ref BTreeCursor)] [lvl : u64] [cidx : u64]) -> OptNode
  #:requires (and (< lvl 16) (< cidx 32))
  #:effects (LoadBNode)
  (let ([res
         (with-view ([slot cur -> (field nodes) array-slice (slice-at lvl)])
           (match slot
             [(NoNode) (NoNode)]
             [(SomeNode sh)
              (with-view ([bn (shared-deref sh)])
                (match bn
                  [(BInternal in) (internal-resolve-child in cidx)]
                  [_ (NoNode)]))]))])
    (match res
      [(NoNode) (NoNode)]
      [(SomeNode ch)
       (if (bnode-is-ondisk? ch)
           (NoNode)
           (SomeNode ch))])))

;; Inspect `cur.nodes[lvl]` when descending leftmost to slot 0 (ASC leaf advance).
;; kind: 0 = fail/out-of-range, 1 = valid leaf at slot 0, 2 = internal (child 0).
(define-fn (cursor-inspect-leftmost [cur : (Ref BTreeCursor)] [lvl : u64]) -> CursorInspect
  #:requires (< lvl 16)
  (let ([lo (field cur lo)]
        [hi (field cur hi)])
    (with-view ([slot cur -> (field nodes) array-slice (slice-at lvl)])
      (match slot
        [(NoNode) (CursorInspect 0 0 0)]
        [(SomeNode sh)
         (with-view ([bn (shared-deref sh)])
           (match bn
             [(BLeaf lf)
              (let ([n (clamp64 (field lf count))])
                (if (> n 0)
                    (let ([k (leaf-key-at lf 0)])
                      (if (and (>= k lo) (<= k hi))
                          (CursorInspect 1 0 0)
                          (CursorInspect 0 0 0)))
                    (CursorInspect 0 0 0)))]
             [(BInternal in)
              (let ([n (clamp32 (field in count))])
                (if (> n 0)
                    (CursorInspect 2 0 0)
                    (CursorInspect 0 0 0)))]
             [(BOnDisk _p _t _c _m) (CursorInspect 0 0 0)]))]))))

;; Inspect `cur.nodes[lvl]` when descending rightmost to last slot (DESC leaf advance).
;; kind: 0 = fail/out-of-range, 1 = valid leaf at slot n-1, 2 = internal (child n-1).
(define-fn (cursor-inspect-rightmost [cur : (Ref BTreeCursor)] [lvl : u64]) -> CursorInspect
  #:requires (< lvl 16)
  (let ([lo (field cur lo)]
        [hi (field cur hi)])
    (with-view ([slot cur -> (field nodes) array-slice (slice-at lvl)])
      (match slot
        [(NoNode) (CursorInspect 0 0 0)]
        [(SomeNode sh)
         (with-view ([bn (shared-deref sh)])
           (match bn
             [(BLeaf lf)
              (let ([n (clamp64 (field lf count))])
                (if (> n 0)
                    (let* ([last (- n 1)]
                           [k    (leaf-key-at lf last)])
                      (if (and (>= k lo) (<= k hi))
                          (CursorInspect 1 last 0)
                          (CursorInspect 0 0 0)))
                    (CursorInspect 0 0 0)))]
             [(BInternal in)
              (let ([n (clamp32 (field in count))])
                (if (> n 0)
                    (CursorInspect 2 (- n 1) 0)
                    (CursorInspect 0 0 0)))]
             [(BOnDisk _p _t _c _m) (CursorInspect 0 0 0)]))]))))

;; Inspect ancestor `cur.nodes[anc]` for ASC next-sibling step from `ci`.
;; kind: 0 = pruned/fail (clear cursor), 1 = pop to parent, 2 = step to child `idx`.
(define-fn (cursor-inspect-next-ancestor [cur : (Ref BTreeCursor)] [anc : u64] [ci : u64]) -> CursorInspect
  #:requires (< anc 16)
  (let ([hi (field cur hi)])
    (with-view ([slot cur -> (field nodes) array-slice (slice-at anc)])
      (match slot
        [(NoNode) (CursorInspect 0 0 0)]
        [(SomeNode sh)
         (with-view ([bn (shared-deref sh)])
           (match bn
             [(BInternal in)
              (let ([n (clamp32 (field in count))])
                (if (and (< ci 31) (< (+ ci 1) n))
                    (if (<= (internal-get-sep in ci) hi)
                        (CursorInspect 2 (+ ci 1) 0)
                        (CursorInspect 0 0 0))
                    (CursorInspect 1 0 0)))]
             [_ (CursorInspect 0 0 0)]))]))))

;; Inspect ancestor `cur.nodes[anc]` for DESC prev-sibling step from `ci`.
;; kind: 0 = pruned/fail (clear cursor), 1 = pop to parent, 2 = step to child `idx`.
(define-fn (cursor-inspect-prev-ancestor [cur : (Ref BTreeCursor)] [anc : u64] [ci : u64]) -> CursorInspect
  #:requires (< anc 16)
  (let ([lo (field cur lo)])
    (with-view ([slot cur -> (field nodes) array-slice (slice-at anc)])
      (match slot
        [(NoNode) (CursorInspect 0 0 0)]
        [(SomeNode sh)
         (with-view ([bn (shared-deref sh)])
           (match bn
             [(BInternal in)
              (let ([n (clamp32 (field in count))])
                (if (and (> ci 0) (< ci n))
                    (let ([prev-ci (- ci 1)])
                      (if (> (internal-get-sep in prev-ci) lo)
                          (CursorInspect 2 prev-ci 0)
                          (CursorInspect 0 0 0)))
                    (CursorInspect 1 0 0)))]
             [_ (CursorInspect 0 0 0)]))]))))

(define-fn (cursor-descend-leftmost-paged! [cur : (Mut BTreeCursor)] [start-lvl : u64]) -> Unit
  #:requires (< start-lvl 16)
  #:effects (LoadBNode)
  (loop ([lvl : u64 start-lvl]) #:invariant (< lvl 16)
    (let* ([info (cursor-inspect-leftmost cur lvl)]
           [kind (field info kind)])
      (cond
        [(= kind 1)
         (set-field! cur depth (+ lvl 1))
         (cursor-set-idx! cur lvl 0)]
        [(and (= kind 2) (< (+ lvl 1) 16))
         (cursor-set-idx! cur lvl 0)
         (let ([child-opt (cursor-resolve-child-at cur lvl 0)])
           (match child-opt
             [(NoNode) (btree-cursor-clear! cur)]
             [(SomeNode ch)
              (cursor-set-node! cur (+ lvl 1) (SomeNode ch))
              (recur (+ lvl 1))]))]
        [else
         (btree-cursor-clear! cur)]))))

(define-fn (cursor-descend-rightmost-paged! [cur : (Mut BTreeCursor)] [start-lvl : u64]) -> Unit
  #:requires (< start-lvl 16)
  #:effects (LoadBNode)
  (loop ([lvl : u64 start-lvl]) #:invariant (< lvl 16)
    (let* ([info (cursor-inspect-rightmost cur lvl)]
           [kind (field info kind)]
           [idx  (field info idx)])
      (cond
        [(= kind 1)
         (set-field! cur depth (+ lvl 1))
         (cursor-set-idx! cur lvl idx)]
        [(and (= kind 2) (< (+ lvl 1) 16) (< idx 32))
         (cursor-set-idx! cur lvl idx)
         (let ([child-opt (cursor-resolve-child-at cur lvl idx)])
           (match child-opt
             [(NoNode) (btree-cursor-clear! cur)]
             [(SomeNode ch)
              (cursor-set-node! cur (+ lvl 1) (SomeNode ch))
              (recur (+ lvl 1))]))]
        [else
         (btree-cursor-clear! cur)]))))

(define-fn (cursor-advance-next-leaf-paged! [cur : (Mut BTreeCursor)]) -> Unit
  #:effects (LoadBNode)
  (let ([d (field cur depth)])
    (if (or (<= d 1) (> d 16))
        (btree-cursor-clear! cur)
        (begin
          (cursor-set-node! cur (- d 1) (NoNode))
          (loop ([anc-rem : u64 (- d 1)]) #:invariant (< anc-rem 16)
            (if (= anc-rem 0)
                (btree-cursor-clear! cur)
                (let* ([anc  (- anc-rem 1)]
                       [ci   (cursor-get-idx cur anc)]
                       [info (cursor-inspect-next-ancestor cur anc ci)]
                       [kind (field info kind)]
                       [nci  (field info idx)])
                  (cond
                    [(= kind 1)
                     (cursor-set-node! cur anc (NoNode))
                     (recur anc)]
                    [(and (= kind 2) (< nci 32) (< (+ anc 1) 16))
                     (cursor-set-idx! cur anc nci)
                     (let ([child-opt (cursor-resolve-child-at cur anc nci)])
                       (match child-opt
                         [(NoNode) (btree-cursor-clear! cur)]
                         [(SomeNode ch)
                          (cursor-set-node! cur (+ anc 1) (SomeNode ch))
                          (cursor-descend-leftmost-paged! cur (+ anc 1))]))]
                    [else
                     (btree-cursor-clear! cur)]))))))))

(define-fn (cursor-advance-prev-leaf-paged! [cur : (Mut BTreeCursor)]) -> Unit
  #:effects (LoadBNode)
  (let ([d (field cur depth)])
    (if (or (<= d 1) (> d 16))
        (btree-cursor-clear! cur)
        (begin
          (cursor-set-node! cur (- d 1) (NoNode))
          (loop ([anc-rem : u64 (- d 1)]) #:invariant (< anc-rem 16)
            (if (= anc-rem 0)
                (btree-cursor-clear! cur)
                (let* ([anc  (- anc-rem 1)]
                       [ci   (cursor-get-idx cur anc)]
                       [info (cursor-inspect-prev-ancestor cur anc ci)]
                       [kind (field info kind)]
                       [pci  (field info idx)])
                  (cond
                    [(= kind 1)
                     (cursor-set-node! cur anc (NoNode))
                     (recur anc)]
                    [(and (= kind 2) (< pci 32) (< (+ anc 1) 16))
                     (cursor-set-idx! cur anc pci)
                     (let ([child-opt (cursor-resolve-child-at cur anc pci)])
                       (match child-opt
                         [(NoNode) (btree-cursor-clear! cur)]
                         [(SomeNode ch)
                          (cursor-set-node! cur (+ anc 1) (SomeNode ch))
                          (cursor-descend-rightmost-paged! cur (+ anc 1))]))]
                    [else
                     (btree-cursor-clear! cur)]))))))))

;; Inspect `cur.nodes[lvl]` for ASC `seek-ge(target)`.
;; kind: 0 = fail/out-of-range, 1 = leaf (aux=1 found at idx, aux=2 past-end -> advance next leaf),
;;       2 = internal (descend child idx).
(define-fn (cursor-inspect-seek-ge [cur : (Ref BTreeCursor)] [lvl : u64] [target : i64]) -> CursorInspect
  #:requires (< lvl 16)
  (let ([hi (field cur hi)])
    (with-view ([slot cur -> (field nodes) array-slice (slice-at lvl)])
      (match slot
        [(NoNode) (CursorInspect 0 0 0)]
        [(SomeNode sh)
         (with-view ([bn (shared-deref sh)])
           (match bn
             [(BLeaf lf)
              (let* ([n   (clamp64 (field lf count))]
                     [pos (min-u64 (leaf-count-lt lf target) n)])
                (if (< pos n)
                    (if (<= (leaf-key-at lf pos) hi)
                        (CursorInspect 1 pos 1)
                        (CursorInspect 0 0 0))
                    (CursorInspect 1 0 2)))]
             [(BInternal in)
              (let ([n (clamp32 (field in count))])
                (if (= n 0)
                    (CursorInspect 0 0 0)
                    (let ([cidx (min-u64 (internal-find-child in target) (- n 1))])
                      (CursorInspect 2 cidx n))))]
             [(BOnDisk _p _t _c _m) (CursorInspect 0 0 0)]))]))))

;; Inspect `cur.nodes[lvl]` for DESC `seek-le(target)`.
;; kind: 0 = fail/out-of-range, 1 = leaf (aux=1 found at idx, aux=2 before-start -> step prev leaf),
;;       2 = internal (descend child idx).
(define-fn (cursor-inspect-seek-le [cur : (Ref BTreeCursor)] [lvl : u64] [target : i64]) -> CursorInspect
  #:requires (< lvl 16)
  (let ([lo (field cur lo)])
    (with-view ([slot cur -> (field nodes) array-slice (slice-at lvl)])
      (match slot
        [(NoNode) (CursorInspect 0 0 0)]
        [(SomeNode sh)
         (with-view ([bn (shared-deref sh)])
           (match bn
             [(BLeaf lf)
              (let* ([n   (clamp64 (field lf count))]
                     [cnt (min-u64 (leaf-count-le lf target) n)])
                (if (> cnt 0)
                    (let ([pos (- cnt 1)])
                      (if (>= (leaf-key-at lf pos) lo)
                          (CursorInspect 1 pos 1)
                          (CursorInspect 0 0 0)))
                    (CursorInspect 1 0 2)))]
             [(BInternal in)
              (let ([n (clamp32 (field in count))])
                (if (= n 0)
                    (CursorInspect 0 0 0)
                    (let ([cidx (min-u64 (internal-find-child in target) (- n 1))])
                      (CursorInspect 2 cidx n))))]
             [(BOnDisk _p _t _c _m) (CursorInspect 0 0 0)]))]))))

;; Inspect `cur.nodes[lvl]` for 0-based global rank descent via `child-counts`.
;; kind: 0 = fail/out-of-range, 1 = valid leaf at slot `idx`, 2 = internal (child `idx`, new rem `aux`).
(define-fn (cursor-inspect-seek-rank [cur : (Ref BTreeCursor)] [lvl : u64] [rem : u64]) -> CursorInspect
  #:requires (< lvl 16)
  (let ([lo (field cur lo)]
        [hi (field cur hi)])
    (with-view ([slot cur -> (field nodes) array-slice (slice-at lvl)])
      (match slot
        [(NoNode) (CursorInspect 0 0 0)]
        [(SomeNode sh)
         (with-view ([bn (shared-deref sh)])
           (match bn
             [(BLeaf lf)
              (let ([n (clamp64 (field lf count))])
                (if (< rem n)
                    (let ([k (leaf-key-at lf rem)])
                      (if (and (>= k lo) (<= k hi))
                          (CursorInspect 1 rem 0)
                          (CursorInspect 0 0 0)))
                    (CursorInspect 0 0 0)))]
             [(BInternal in)
              (let ([n (clamp32 (field in count))])
                (with-view ([ccs in -> (field child-counts) array-slice])
                  (loop ([i : u64 0] [r : u64 rem]) #:invariant (<= i n)
                    (if (< i n)
                        (let ([cc (slice-ref ccs i)])
                          (if (< r cc)
                              (CursorInspect 2 i r)
                              (recur (+ i 1) (- r cc))))
                        (CursorInspect 0 0 0)))))]
             [(BOnDisk _p _t _c _m) (CursorInspect 0 0 0)]))]))))

(define-fn (cursor-seek-ge-paged! [cur : (Mut BTreeCursor)] [target : i64]) -> Unit
  #:effects (LoadBNode)
  (let ([root-opt (cursor-resolve-root cur)])
    (match root-opt
      [(NoNode) (btree-cursor-clear! cur)]
      [(SomeNode r0)
       (cursor-set-node! cur 0 (SomeNode r0))
       (loop ([lvl : u64 0]) #:invariant (< lvl 16)
         (let* ([info (cursor-inspect-seek-ge cur lvl target)]
                [kind (field info kind)]
                [idx  (field info idx)]
                [aux  (field info aux)])
           (cond
             [(and (= kind 1) (= aux 1))
              (set-field! cur depth (+ lvl 1))
              (cursor-set-idx! cur lvl idx)]
             [(and (= kind 1) (= aux 2))
              (set-field! cur depth (+ lvl 1))
              (cursor-advance-next-leaf-paged! cur)]
             [(and (= kind 2) (< idx 32) (< (+ lvl 1) 16))
              (cursor-set-idx! cur lvl idx)
              (let ([child-opt (cursor-resolve-child-at cur lvl idx)])
                (match child-opt
                  [(NoNode) (btree-cursor-clear! cur)]
                  [(SomeNode ch)
                   (cursor-set-node! cur (+ lvl 1) (SomeNode ch))
                   (recur (+ lvl 1))]))]
             [else
              (btree-cursor-clear! cur)])))])))

(define-fn (cursor-seek-le-paged! [cur : (Mut BTreeCursor)] [target : i64]) -> Unit
  #:effects (LoadBNode)
  (let ([root-opt (cursor-resolve-root cur)])
    (match root-opt
      [(NoNode) (btree-cursor-clear! cur)]
      [(SomeNode r0)
       (cursor-set-node! cur 0 (SomeNode r0))
       (loop ([lvl : u64 0]) #:invariant (< lvl 16)
         (let* ([info (cursor-inspect-seek-le cur lvl target)]
                [kind (field info kind)]
                [idx  (field info idx)]
                [aux  (field info aux)])
           (cond
             [(and (= kind 1) (= aux 1))
              (set-field! cur depth (+ lvl 1))
              (cursor-set-idx! cur lvl idx)]
             [(and (= kind 1) (= aux 2))
              (set-field! cur depth (+ lvl 1))
              (cursor-advance-prev-leaf-paged! cur)]
             [(and (= kind 2) (< idx 32) (< (+ lvl 1) 16))
              (cursor-set-idx! cur lvl idx)
              (let ([child-opt (cursor-resolve-child-at cur lvl idx)])
                (match child-opt
                  [(NoNode) (btree-cursor-clear! cur)]
                  [(SomeNode ch)
                   (cursor-set-node! cur (+ lvl 1) (SomeNode ch))
                   (recur (+ lvl 1))]))]
             [else
              (btree-cursor-clear! cur)])))])))

(define-fn (cursor-seek-rank-paged! [cur : (Mut BTreeCursor)] [target-rank : u64]) -> Unit
  #:effects (LoadBNode)
  (let ([root-opt (cursor-resolve-root cur)])
    (match root-opt
      [(NoNode) (btree-cursor-clear! cur)]
      [(SomeNode r0)
       (cursor-set-node! cur 0 (SomeNode r0))
       (loop ([lvl : u64 0] [rem : u64 target-rank]) #:invariant (< lvl 16)
         (let* ([info (cursor-inspect-seek-rank cur lvl rem)]
                [kind (field info kind)]
                [idx  (field info idx)]
                [aux  (field info aux)])
           (cond
             [(= kind 1)
              (set-field! cur depth (+ lvl 1))
              (cursor-set-idx! cur lvl idx)]
             [(and (= kind 2) (< idx 32) (< (+ lvl 1) 16))
              (cursor-set-idx! cur lvl idx)
              (let ([child-opt (cursor-resolve-child-at cur lvl idx)])
                (match child-opt
                  [(NoNode) (btree-cursor-clear! cur)]
                  [(SomeNode ch)
                   (cursor-set-node! cur (+ lvl 1) (SomeNode ch))
                   (recur (+ lvl 1) aux)]))]
             [else
              (btree-cursor-clear! cur)])))])))

(define-fn (leaf-step-asc [lf : (Ref LeafNode)] [start-pos : u64] [rem : u64] [hi : i64]) -> LeafStepRes
  #:requires (> rem 0)
  #:effects (EmitKvSpan)
  (let ([n (clamp64 (field lf count))])
    (if (>= start-pos n)
        (LeafStepRes 0 0 1)
        (with-view ([ks   lf -> (field keys) array-slice]
                    [offs lf -> (field val-offs) array-slice]
                    [lens lf -> (field val-lens) array-slice]
                    [p    (field lf payload)])
          (let ([plen (bytes-len p)])
            (loop ([pos : u64 start-pos] [got : u64 0])
              #:invariant (and (<= pos n) (<= got rem))
              (if (< pos n)
                  (let ([k (slice-ref ks pos)])
                    (if (> k hi)
                        (LeafStepRes got 0 2)
                        (if (= got rem)
                            (LeafStepRes got pos 0)
                            (let* ([off      (zext u64 (slice-ref offs pos))]
                                   [len      (zext u64 (slice-ref lens pos))]
                                   [safe-off (if (<= off plen) off plen)]
                                   [avail    (- plen safe-off)]
                                   [safe-len (if (<= len avail) len avail)])
                              (perform EmitKvSpan k p safe-off safe-len)
                              (recur (+ pos 1) (+ got 1))))))
                  (LeafStepRes got 0 1))))))))

(define-fn (leaf-step-desc [lf : (Ref LeafNode)] [start-pos : u64] [rem : u64] [lo : i64]) -> LeafStepRes
  #:requires (> rem 0)
  #:effects (EmitKvSpan)
  (let ([n (clamp64 (field lf count))])
    (if (>= start-pos n)
        (LeafStepRes 0 0 1)
        (with-view ([ks   lf -> (field keys) array-slice]
                    [offs lf -> (field val-offs) array-slice]
                    [lens lf -> (field val-lens) array-slice]
                    [p    (field lf payload)])
          (let ([plen (bytes-len p)])
            (loop ([cur-end : u64 (+ start-pos 1)] [got : u64 0])
              #:invariant (and (<= cur-end n) (<= got rem))
              (if (> cur-end 0)
                  (let* ([pos (- cur-end 1)]
                         [k   (slice-ref ks pos)])
                    (if (< k lo)
                        (LeafStepRes got 0 2)
                        (if (= got rem)
                            (LeafStepRes got pos 0)
                            (let* ([off      (zext u64 (slice-ref offs pos))]
                                   [len      (zext u64 (slice-ref lens pos))]
                                   [safe-off (if (<= off plen) off plen)]
                                   [avail    (- plen safe-off)]
                                   [safe-len (if (<= len avail) len avail)])
                              (perform EmitKvSpan k p safe-off safe-len)
                              (recur pos (+ got 1))))))
                  (LeafStepRes got 0 1))))))))

(define-fn (cursor-step-pinned-leaf [cur : (Ref BTreeCursor)] [leaf-lvl : u64]
                                    [start-pos : u64] [rem : u64]) -> LeafStepRes
  #:requires (and (< leaf-lvl 16) (> rem 0))
  #:effects (EmitKvSpan)
  (let ([is-desc (field cur desc)]
        [lo      (field cur lo)]
        [hi      (field cur hi)])
    (with-view ([slot cur -> (field nodes) array-slice (slice-at leaf-lvl)])
      (match slot
        [(NoNode) (LeafStepRes 0 0 2)]
        [(SomeNode sh)
         (with-view ([bn (shared-deref sh)])
           (match bn
             [(BLeaf lf)
              (if is-desc
                  (leaf-step-desc lf start-pos rem lo)
                  (leaf-step-asc lf start-pos rem hi))]
             [_ (LeafStepRes 0 0 2)]))]))))

(define-fn (btree-cursor-empty) -> BTreeCursor
  (BTreeCursor (btree-empty)
               (empty-nodes-16)
               (array-repeat 0 16)
               0
               0
               #f
               0
               -1))

(define-fn (btree-cursor-valid? [cur : (Ref BTreeCursor)]) -> bool
  (> (field cur depth) 0))

(define-fn (btree-cursor-leaf-gen [cur : (Ref BTreeCursor)]) -> u64 #:inline always
  (field cur leaf-gen))

(define-fn (btree-cursor-clone-leaf [cur : (Ref BTreeCursor)]) -> OptNode
  (let ([d (field cur depth)])
    (if (or (= d 0) (> d 16))
        (NoNode)
        (let ([leaf-lvl (- d 1)])
          (with-view ([slot cur -> (field nodes) array-slice (slice-at leaf-lvl)])
            (match slot
              [(SomeNode sh) (SomeNode (shared-clone sh))]
              [(NoNode) (NoNode)]))))))

;; Lookahead sibling prefetch for object-storage scans: inspect up to 8 upcoming
;; sibling children in the cursor's parent `BInternal` and emit `PrefetchBPage`
;; for any `BOnDisk` stubs so S3 range GETs overlap with leaf processing.
(define-fn (btree-cursor-prefetch-siblings! [cur : (Ref BTreeCursor)]) -> Unit
  #:effects (PrefetchBPage)
  (let ([d (field cur depth)])
    (when (and (>= d 2) (<= d 16))
      (let* ([plvl (- d 2)]
             [ci   (cursor-get-idx cur plvl)]
             [desc (field cur desc)])
        (with-view ([slot cur -> (field nodes) array-slice (slice-at plvl)])
          (match slot
            [(NoNode) (void)]
            [(SomeNode sh)
             (with-view ([bn (shared-deref sh)])
               (match bn
                 [(BInternal in)
                  (let ([cnt (if (<= (field in count) 32) (field in count) 32)])
                    (with-view ([ch-sl in -> (field children) array-slice])
                      (if desc
                          (loop ([k : u64 1]) #:invariant (<= k 9)
                            (when (<= k 8)
                              (when (and (>= ci k) (< (- ci k) cnt) (< (- ci k) 32))
                                (let ([idx (- ci k)])
                                  (with-view ([cslot ch-sl -> (slice-at idx)])
                                    (match cslot
                                      [(BChildNone) (void)]
                                      [(BChildDisk pid _t _m) (perform PrefetchBPage pid)]
                                      [(BChildNode csh)
                                       (with-view ([cbn (shared-deref csh)])
                                         (match cbn
                                           [(BOnDisk pid _t _c _m) (perform PrefetchBPage pid)]
                                           [_ (void)]))]))))
                              (recur (+ k 1))))
                          (loop ([k : u64 1]) #:invariant (<= k 9)
                            (when (<= k 8)
                              (when (and (< ci 32) (< (+ ci k) cnt) (< (+ ci k) 32))
                                (let ([idx (+ ci k)])
                                  (with-view ([cslot ch-sl -> (slice-at idx)])
                                    (match cslot
                                      [(BChildNone) (void)]
                                      [(BChildDisk pid _t _m) (perform PrefetchBPage pid)]
                                      [(BChildNode csh)
                                       (with-view ([cbn (shared-deref csh)])
                                         (match cbn
                                           [(BOnDisk pid _t _c _m) (perform PrefetchBPage pid)]
                                           [_ (void)]))]))))
                              (recur (+ k 1)))))))]
                 [_ (void)]))]))))))

;; Re-position an existing cursor on its pinned `cur.root` with zero tree cloning.
(define-fn (btree-cursor-reseek-paged! [cur : (Mut BTreeCursor)]
                                       [lo : i64] [hi : i64]
                                       [skip-offset : u64] [desc : bool]) -> Unit
  #:effects (LoadBNode)
  (btree-cursor-clear! cur)
  (set-field! cur desc desc)
  (set-field! cur lo lo)
  (set-field! cur hi hi)
  (when (<= lo hi)
    (let ([total (with-view ([rt (field cur root)]) (bnode-count rt))])
      (when (> total 0)
        (if (= skip-offset 0)
            (if desc
                (cursor-seek-le-paged! cur hi)
                (cursor-seek-ge-paged! cur lo))
            (let ([r-lo (with-view ([rt (field cur root)]) (btree-rank-lt-paged rt lo))]
                  [r-hi (with-view ([rt (field cur root)]) (btree-rank-le-paged rt hi))])
              (when (> r-hi r-lo)
                (let ([range-cnt (- r-hi r-lo)])
                  (when (< skip-offset range-cnt)
                    (let ([target-rank (if desc
                                           (- (- r-hi 1) skip-offset)
                                           (+ r-lo skip-offset))])
                      (cursor-seek-rank-paged! cur target-rank)))))))))))

(define-fn (btree-cursor-reseek! [cur : (Mut BTreeCursor)]
                                 [lo : i64] [hi : i64]
                                 [skip-offset : u64] [desc : bool]) -> Unit
  (handle
    (btree-cursor-reseek-paged! cur lo hi skip-offset desc)
    [(LoadBNode _p _t) (btree-empty)]))

(define-fn (btree-cursor-open-paged [root : (Ref (Shared BNode))]
                                    [lo : i64] [hi : i64]
                                    [skip-offset : u64] [desc : bool]) -> BTreeCursor
  #:effects (LoadBNode)
  (let ([cur (BTreeCursor (shared-clone root)
                          (empty-nodes-16)
                          (array-repeat 0 16)
                          0
                          1
                          desc
                          lo
                          hi)])
    (btree-cursor-reseek-paged! cur lo hi skip-offset desc)
    cur))

(define-fn (btree-cursor-open [root : (Ref (Shared BNode))]
                              [lo : i64] [hi : i64]
                              [skip-offset : u64] [desc : bool]) -> BTreeCursor
  (handle
    (btree-cursor-open-paged root lo hi skip-offset desc)
    [(LoadBNode _p _t) (btree-empty)]))

;; Emit up to `max-rows` rows via `EmitKvSpan` in O(1) amortized by scanning slots
;; directly within the pinned leaf before stepping via the ancestor stack on leaf boundaries.
(define-fn (btree-cursor-step-batch-paged! [cur : (Mut BTreeCursor)] [max-rows : u64]) -> u64
  #:effects (EmitKvSpan LoadBNode)
  (if (= max-rows 0)
      0
      (loop ([emitted : u64 0]) #:invariant (<= emitted max-rows)
        (let ([d (field cur depth)])
          (if (or (= d 0) (> d 16) (>= emitted max-rows))
              emitted
              (let* ([leaf-lvl  (- d 1)]
                     [start-pos (cursor-get-idx cur leaf-lvl)]
                     [rem       (- max-rows emitted)]
                     [step      (cursor-step-pinned-leaf cur leaf-lvl start-pos rem)]
                     [got       (min-u64 (field step emitted) rem)]
                     [next-pos  (field step next-pos)]
                     [st        (field step status)]
                     [new-emit  (+ emitted got)])
                (cond
                  [(= st 0)
                   (cursor-set-idx! cur leaf-lvl next-pos)
                   new-emit]
                  [(= st 1)
                   (if (field cur desc)
                       (cursor-advance-prev-leaf-paged! cur)
                       (cursor-advance-next-leaf-paged! cur))
                   (if (or (>= new-emit max-rows) (= (field cur depth) 0))
                       new-emit
                       (recur new-emit))]
                  [else
                   (btree-cursor-clear! cur)
                   new-emit])))))))

(define-fn (btree-cursor-step-batch! [cur : (Mut BTreeCursor)] [max-rows : u64]) -> u64
  #:effects (EmitKvSpan)
  (handle
    (btree-cursor-step-batch-paged! cur max-rows)
    [(LoadBNode _p _t) (btree-empty)]))

;; Early-stop leaf scanners for zero-copy fused Volcano scans (`ScanKvSpan` returns #t to continue, #f to stop).
;; LeafStepRes.status:
;;   0 = handler stopped mid-leaf at valid `next-pos`,
;;   1 = reached leaf boundary and handler wants more (advance leaf & continue),
;;   2 = exceeded range bound or invalid (exhaust cursor & stop),
;;   3 = handler stopped on the last slot of this leaf (advance leaf & stop).
(define-fn (leaf-scan-asc [lf : (Ref LeafNode)] [start-pos : u64] [hi : i64]) -> LeafStepRes
  #:effects (ScanKvSpan)
  (let ([n (clamp64 (field lf count))])
    (if (or (= n 0) (>= start-pos n))
        (LeafStepRes 0 0 1)
        (with-view ([ks   lf -> (field keys) array-slice]
                    [offs lf -> (field val-offs) array-slice]
                    [lens lf -> (field val-lens) array-slice]
                    [p    (field lf payload)])
          (let ([plen (bytes-len p)]
                [last-k (slice-ref ks (- n 1))])
            (if (<= last-k hi)
                ;; Fast path: entire leaf is <= hi (zero upper-bound checks per row)
                (loop ([pos : u64 start-pos] [got : u64 0]) #:invariant (<= pos n)
                  (if (< pos n)
                      (let* ([k        (slice-ref ks pos)]
                             [off      (zext u64 (slice-ref offs pos))]
                             [len      (zext u64 (slice-ref lens pos))]
                             [safe-off (if (<= off plen) off plen)]
                             [avail    (- plen safe-off)]
                             [safe-len (if (<= len avail) len avail)]
                             [cont     (perform ScanKvSpan k p safe-off safe-len)]
                             [npos     (+! pos 1)]
                             [ngot     (+ got 1)])
                        (if cont
                            (recur npos ngot)
                            (LeafStepRes ngot npos 0)))
                      (LeafStepRes got 0 1)))
                ;; Boundary leaf straddling hi
                (loop ([pos : u64 start-pos] [got : u64 0]) #:invariant (<= pos n)
                  (if (< pos n)
                      (let ([k (slice-ref ks pos)])
                        (if (> k hi)
                            (LeafStepRes got 0 2)
                            (let* ([off      (zext u64 (slice-ref offs pos))]
                                   [len      (zext u64 (slice-ref lens pos))]
                                   [safe-off (if (<= off plen) off plen)]
                                   [avail    (- plen safe-off)]
                                   [safe-len (if (<= len avail) len avail)]
                                   [cont     (perform ScanKvSpan k p safe-off safe-len)]
                                   [npos     (+! pos 1)]
                                   [ngot     (+ got 1)])
                              (if cont
                                  (recur npos ngot)
                                  (LeafStepRes ngot npos 0)))))
                      (LeafStepRes got 0 1)))))))))

(define-fn (leaf-scan-desc [lf : (Ref LeafNode)] [start-pos : u64] [lo : i64]) -> LeafStepRes
  #:effects (ScanKvSpan)
  (let ([n (clamp64 (field lf count))])
    (if (or (= n 0) (>= start-pos n))
        (LeafStepRes 0 0 1)
        (with-view ([ks   lf -> (field keys) array-slice]
                    [offs lf -> (field val-offs) array-slice]
                    [lens lf -> (field val-lens) array-slice]
                    [p    (field lf payload)])
          (let ([plen (bytes-len p)]
                [first-k (slice-ref ks 0)])
            (if (>= first-k lo)
                (loop ([cur-end : u64 (+ start-pos 1)] [got : u64 0]) #:invariant (<= cur-end n)
                  (if (> cur-end 0)
                      (let* ([pos      (- cur-end 1)]
                             [k        (slice-ref ks pos)]
                             [off      (zext u64 (slice-ref offs pos))]
                             [len      (zext u64 (slice-ref lens pos))]
                             [safe-off (if (<= off plen) off plen)]
                             [avail    (- plen safe-off)]
                             [safe-len (if (<= len avail) len avail)]
                             [cont     (perform ScanKvSpan k p safe-off safe-len)]
                             [ngot     (+ got 1)])
                        (if cont
                            (recur pos ngot)
                            (if (> pos 0)
                                (LeafStepRes ngot (- pos 1) 0)
                                (LeafStepRes ngot 64 0))))
                      (LeafStepRes got 0 1)))
                (loop ([cur-end : u64 (+ start-pos 1)] [got : u64 0]) #:invariant (<= cur-end n)
                  (if (> cur-end 0)
                      (let* ([pos (- cur-end 1)]
                             [k   (slice-ref ks pos)])
                        (if (< k lo)
                            (LeafStepRes got 0 2)
                            (let* ([off      (zext u64 (slice-ref offs pos))]
                                   [len      (zext u64 (slice-ref lens pos))]
                                   [safe-off (if (<= off plen) off plen)]
                                   [avail    (- plen safe-off)]
                                   [safe-len (if (<= len avail) len avail)]
                                   [cont     (perform ScanKvSpan k p safe-off safe-len)]
                                   [ngot     (+ got 1)])
                              (if cont
                                  (recur pos ngot)
                                  (if (> pos 0)
                                      (LeafStepRes ngot (- pos 1) 0)
                                      (LeafStepRes ngot 64 0))))))
                      (LeafStepRes got 0 1)))))))))

(define-fn (cursor-scan-pinned-leaf [cur : (Ref BTreeCursor)] [leaf-lvl : u64]
                                    [start-pos : u64]) -> LeafStepRes
  #:requires (< leaf-lvl 16)
  #:effects (ScanKvSpan)
  (let ([is-desc (field cur desc)]
        [lo      (field cur lo)]
        [hi      (field cur hi)])
    (with-view ([slot cur -> (field nodes) array-slice (slice-at leaf-lvl)])
      (match slot
        [(NoNode) (LeafStepRes 0 0 2)]
        [(SomeNode sh)
         (with-view ([bn (shared-deref sh)])
           (match bn
             [(BLeaf lf)
              (if is-desc
                  (leaf-scan-desc lf start-pos lo)
                  (leaf-scan-asc lf start-pos hi))]
             [_ (LeafStepRes 0 0 2)]))]))))

(define-fn (btree-cursor-scan-paged! [cur : (Mut BTreeCursor)]) -> u64
  #:effects (ScanKvSpan LoadBNode)
  (loop ([emitted : u64 0])
    (let ([d (field cur depth)])
      (if (or (= d 0) (> d 16))
          emitted
          (let* ([leaf-lvl  (- d 1)]
                 [start-pos (cursor-get-idx cur leaf-lvl)]
                 [step      (cursor-scan-pinned-leaf cur leaf-lvl start-pos)]
                 [got       (field step emitted)]
                 [next-pos  (field step next-pos)]
                 [st        (field step status)]
                 [new-emit  (+ emitted got)])
            (cond
              [(= st 0)
               (cursor-set-idx! cur leaf-lvl next-pos)
               new-emit]
              [(= st 1)
               (if (field cur desc)
                   (cursor-advance-prev-leaf-paged! cur)
                   (cursor-advance-next-leaf-paged! cur))
               (if (= (field cur depth) 0)
                   new-emit
                   (recur new-emit))]
              [(= st 3)
               (if (field cur desc)
                   (cursor-advance-prev-leaf-paged! cur)
                   (cursor-advance-next-leaf-paged! cur))
               new-emit]
              [else
               (btree-cursor-clear! cur)
               new-emit]))))))

(define-fn (btree-cursor-scan! [cur : (Mut BTreeCursor)]) -> u64
  #:effects (ScanKvSpan)
  (handle
    (btree-cursor-scan-paged! cur)
    [(LoadBNode _p _t) (btree-empty)]))
