# Bigger-Than-RAM Concurrent Page Cache & Epoch-Reclaimed Eviction Boundary

## 1. Problem Statement & Core Invariant

Today, Lang-maker MVCC SQLite stores every table (`sqlite/btree.rkt`) and secondary index (`sqlite/kbtree.rkt`) as an in-memory Copy-on-Write (CoW) tree of atomically refcounted `(Shared BNode)` / `(Shared KBNode)` values rooted at `DbEngine.root-ptr : (AtomicPtr (Shared DbRoot))` in `sqlite/mvcc.rkt`. While this gives wait-free `BEGIN`, lock-free snapshot isolation, and deterministic zero-leak reclamation, it embeds a hard scaling assumption: **the entire active database must fit in RAM** because every `TableSlot.tree` holds strong heap references down to every leaf page and `Bytes` payload.

To support databases **10x–100x larger than RAM** without sacrificing Lang-maker's verification guarantees, we enforce one non-negotiable architectural invariant:

> **Zero-Unsafe Storage Invariant:** Neither `sqlite/btree.rkt`, `sqlite/kbtree.rkt`, `sqlite/mvcc.rkt`, nor `sqlite/pager.rkt` may import a single line of `bedrock/unsafe`. All concurrent cache-slot management, `#:send` concurrency annotations, and future pointer-swizzling optimizations live exclusively inside one small, audited module: **`sqlite/page-cache.rkt`**.

Secondary invariants enforced by this design:

1. **Bounded Resident Memory:** At most `CACHE_SLOTS` 4 KiB page frames (`PAGE_SIZE = 4096`) reside in the cache at any time; cold pages are evicted and transparently reloaded from disk on demand.
2. **Wait-Free Reader Hit Path:** Cache hits acquire zero mutexes, perform zero heap allocations, and never mutate shared LRU lists.
3. **Memory-Safe Concurrent Eviction (RAM Tier):** Evicted `(Shared CachedPage)` frames are reclaimed exclusively through Bedrock's per-thread Epoch-Based Reclamation (`with-epoch` / `epoch-load` / `epoch-retire`), guaranteeing zero use-after-free and zero data races under ThreadSanitizer (TSan) and AddressSanitizer (ASan).
4. **Snapshot-Safe Disk Recycling (Disk Tier):** Superseded on-disk CoW `PageId`s are never overwritten while any active MVCC snapshot (`snap-ver`) or pre-checkpoint dual-header slot can still reach them.

---

## 2. Safe / Audited-Unsafe Architecture Boundary

```
+---------------------------------------------------------------------------+
| 100% SAFE `#lang bedrock` (ZERO `bedrock/unsafe`)                         |
|                                                                           |
|  sqlite/mvcc.rkt   — DbEngine, TxState, SSI, min-active-snapshot-ver      |
|  sqlite/btree.rkt  — CoW B+Tree over `BNodeRef` (Resident | OnDisk pid)   |
|  sqlite/kbtree.rkt — Secondary index CoW B+Tree over `KBNodeRef`          |
|  sqlite/pager.rkt  — Dual-header `DbFileHdr`, page allocator, FreedPage   |
|                                                                           |
|  Calls ONLY safe API:                                                     |
|    page-cache-get / page-cache-put! / page-cache-evict-all!               |
|    page-cache-with-slice / page-cache-read-byte / page-cache-page-id      |
|    Handles abort effect: `PageDiskIO`                                     |
+---------------------------------------------------------------------------+
                                    |
                   (Ref PageCache), PageId (u64),
                   immutable (Shared CachedPage)
                                    v
+---------------------------------------------------------------------------+
| AUDITED UNSAFE BOUNDARY (logged in `--audit`)                             |
|                                                                           |
|  sqlite/page-cache.rkt                                                    |
|    - Imports `bedrock/unsafe` ONLY for `#:send` on:                       |
|        `CachedPage`, `CacheSlot`, `PageCache`                             |
|    - ZERO raw `(unsafe ...)` pointer arithmetic blocks                    |
|    - Manages 4-way set-associative `(AtomicPtr (Shared CachedPage))`      |
|      slots, per-set Clock hands, `atomic-shared-swap!`, `epoch-retire`,   |
|      and leak-free `page-cache-drop`                                      |
|                                                                           |
|  sqlite/bytes.rkt and sqlite/storage-io.rkt                              |
|    - Owned `Bytes` and borrowed slices for `sqlite_io_pread/pwrite`        |
+---------------------------------------------------------------------------+
                                    |
                                    v
+---------------------------------------------------------------------------+
| OS / Virtual Disk I/O (`sqlite/c_mem.c` / `sqlite/model-shims.rkt`)       |
+---------------------------------------------------------------------------+
```

### Audit Surface Verification

Compiling a 100% safe caller against `sqlite/page-cache.rkt` with `./bin/lang-maker build ... --audit` produces an exact, minimal audit footprint for the page cache:

- **Unsafe Module:** `sqlite/page-cache.rkt` (imports `bedrock/unsafe`)
- **Trusted Sendable Structs (`#:send`):** `CachedPage`, `CacheSlot`, `PageCache` (3 entries)
- **Raw `unsafe` Blocks in `sqlite/page-cache.rkt`:** **0**

Every bounds check on set/way indexing (`set-base <= 12`, `way < 4`, `set-base + way < 16`), shift width (`shift <= 48 < 64`), byte-offset overflow (`page-id <= 0x000FFFFFFFFFFFFF`), and loop invariant is statically proven by Bedrock's Z3 `QF_BV` SMT checker at compile time.

### Safe Tree Representation (`PageRef` / `BNodeRef`)

Safe B+Tree modules interact with the page cache through a purely algebraic reference union:

```racket
(define-union BNodeRef
  (Resident [node : (Shared BNode)])     ;; materialized / pinned in RAM
  (OnDisk   [pid  : u64]                 ;; 4 KiB page ID on disk
            [max-ver : u64]))            ;; cached subtree max-ver for O(1) SSI skip!
```

Notice storing `max-ver` alongside `pid` in `OnDisk` preserves `sqlite/btree.rkt`'s O(1) unchanged-subtree skipping during SSI conflict validation **without even reading cold disk pages**!

---

## 3. Wait-Free Cache Hit Path

### 4-Way Set-Associative Geometry

`sqlite/page-cache.rkt` organizes `CACHE_SLOTS` resident slots as **`CACHE_SETS` sets × `CACHE_WAYS = 4` ways**:

- Prototype parameters: `PAGE_SIZE = 4096`, `CACHE_SETS = 4`, `CACHE_WAYS = 4`, `CACHE_SLOTS = 16` (small enough that 64–128 page tests exercise heavy eviction and reload).
- Production scaling: increase `CACHE_SETS` to any power of two (e.g., `16,384` sets × 4 ways = `65,536` slots = `256 MiB`). Set lookup, in-place write update, duplicate cleanup, and Clock eviction remain strictly **O(1)** (always probing 4 ways regardless of total cache capacity).
- Mapping: `set = page-id & (CACHE_SETS - 1)`, `set-base = set * 4`, candidate slots `set-base .. set-base + 3`.

### Non-Null Sentinel Invariant

Every `CacheSlot.page-ptr : (AtomicPtr (Shared CachedPage))` **always** holds a valid, refcounted `(Shared CachedPage)` pointer—never `NULL`. Empty slots point to a shared invalid sentinel `(CachedPage #f 0 0 (bytes-empty))` whose `Bytes` buffer allocates **0 heap bytes** (`ptr = NULL, len = 0, cap = 0`). This mirrors `DbEngine.root-ptr` in `sqlite/mvcc.rkt` and eliminates null-pointer checks on the hot path.

### Hit Path Execution (Zero Locks, Zero Shared LRU Lists)

```
page-cache-get(cache : Ref PageCache, fd : i32, page-id : u64):
  1. set-base := (page-id & 3) * 4
  2. Enter ONE `with-epoch` critical section (pins thread-local epoch slot)
  3. For way in 0..3:
       cur := epoch-load(slots[set-base + way].page-ptr)     // seq_cst load
       pg  := shared-deref(cur)
       if pg.valid && pg.page-id == page-id:
         atomic-store!(slots[set-base + way].ref-bit, 1)     // Clock mark
         atomic-fetch-add!(cache.hits, 1)
         return retain(cur)                                  // atomic rc++
  4. Exit `with-epoch` -> MISS
```

Why this scales linearly across cores:

- **No reader locks:** Multiple OS threads concurrently share `Ref PageCache`.
- **No global LRU lock or linked-list pointer chasing:** Traditional LRU caches mutate a global doubly-linked list on every read hit, turning read-only workloads into exclusive cache-line ping-pong. Here, a hit performs at most one local `ref-bit = 1` atomic store on the target slot (which can even be elided with a read-before-write check `if atomic-load(ref-bit) == 0` under read-heavy skew).
- **Immutable `CachedPage` payload:** Once wrapped in `(share (CachedPage ...))`, `valid`, `page-id`, `version`, and `data` are never mutated. Any thread holding a retained `(Shared CachedPage)` reads its 4096-byte buffer safely via `page-cache-with-slice` or `page-cache-read-byte` with zero synchronization.

---

## 4. Miss Loading, Race Suppression & Concurrent Clock Eviction under EBR

### Miss Loading & Concurrent Write/Miss Race Suppression

On a cache miss, `page-cache-get` executes without holding any lock during disk I/O:

1. Increment `cache.misses`.
2. Snapshot the write generation counter: `w-before := atomic-load(cache.writes)`.
3. Allocate a zero-filled 4096-byte `Bytes` buffer and invoke `sqlite_io_pread(fd, buf, 4096, page-id * 4096)`.
   - Bounds guard: reject `page-id > 0x000FFFFFFFFFFFFF` with `PageDiskIO` before computing `page-id * 4096`, statically preventing `u64` multiplication overflow.
   - Short/EOF reads leave trailing bytes zero-filled (brand-new pages read cleanly as zeroed 4 KiB pages); negative returns abort with `PageDiskIO`.
4. **Post-`pread` re-probe (duplicate & stale-clobber avoidance):** Probe the 4-way set again without incrementing `hits`. If another thread's concurrent miss or `page-cache-put!` already installed `page-id` while our `pread` was in flight, adopt `(retain cur)` and let our local buffer drop automatically.
5. **Write-epoch guard:** Re-read `w-after := atomic-load(cache.writes)`.
   - If `w-after == w-before`, install `(shared-clone new-pg)` into the chosen way and return `new-pg`.
   - If `w-after != w-before`, a `page-cache-put!` occurred concurrently while `pread` was in flight: return `new-pg` to this caller as a valid point-in-time read without risking inserting a pre-write disk image into the shared cache. (In pure CoW MVCC mode where live `PageId`s are strictly immutable until recycled, concurrent writes always target fresh `PageId`s, eliminating read/write overlap on the same `PageId` altogether.)
6. **In-place write publication (`page-cache-put!`):** Normalizes input to exact 4096 bytes (zero-pad if short, truncate if long), writes via `sqlite_io_pwrite`, advances `cache.writes`, updates the matching way in-place if `page-id` is already resident (or selects an empty/Clock victim way), and scans the remaining 3 ways in the set to invalidate any stale duplicate copy.

> **Future Single-Flight Extension:** At larger working sets under thundering-herd misses on the same cold `page-id`, a small per-set lock-free/striped in-flight table (keyed by `page-id`) can coalesce concurrent `pread` syscalls behind the exact same `page-cache-get` signature without changing any caller.

### Wait-Free Per-Set Clock Eviction (and Cross-Set Aliasing Pitfall)

When all 4 ways in a set are valid (`valid == #t`), eviction picks a victim using **bounded per-set Clock**:

- **Avoiding cross-set hand aliasing:** A naive single global `clock-hand` incremented by `1` per eviction aliases modulo `CACHE_WAYS` with `set = page-id & (CACHE_SETS - 1)` when `CACHE_SETS == CACHE_WAYS == 4`: sequential misses across sets 0, 1, 2, 3 advance the global counter by 4 between consecutive misses to set 0, causing set 0 to start every Clock sweep at the exact same way (`0`) and evict freshly loaded hot pages!
- **Per-set hands:** `sqlite/page-cache.rkt` packs **four independent 16-bit per-set Clock hands** into `PageCache.clock-hand : AtomicU64` (set `s` occupies bits `[16*s .. 16*s+15]`). On eviction in set `s`:
  1. Atomically claim a starting way: `raw := atomic-fetch-add!(clock-hand, 1 << (16*s))`, `start := (raw >> (16*s)) & 3`. (Two threads missing concurrently in the same set immediately claim disjoint starting ways.)
  2. Sweep up to `2 * CACHE_WAYS = 8` steps (`way = (start + step) & 3`):
     - If `atomic-load(slot.ref-bit) == 0`: advance set `s`'s hand by `step << (16*s)` so the next sweep resumes at `(victim + 1) & 3`, and return `way`.
     - Otherwise: give the hot page a second chance via `atomic-cas!(slot.ref-bit, 1, 0)` and advance `step + 1`.
  3. If all 4 ways remain continuously hot across 8 probes, force-evict `start`. The loop is strictly **O(1) wait-free** (at most 8 atomic ops, zero livelock).
- **SIEVE Evolution:** At larger set sizes (e.g., 8–16 ways or global sharded rings), replacing the Clock hand with **SIEVE** (keeping newly inserted objects at the tail while the eviction hand scans independently without re-inserting visited objects) keeps the exact same `ref-bit : AtomicU64` + EBR slot swap primitives while improving scan resistance.

### Why EBR (`epoch-retire`) Guarantees Memory Safety Without Reader Locks

Bedrock's C runtime (`bedrock/compiler/c-runtime.rkt`) provides a 256-slot cache-line-aligned per-thread epoch table (`BedrockEpochSlot`, 64-byte aligned) and real destructor callbacks (`@__bedrock_drop_*`):

```
Evictor thread (slot swap)                 Reader thread (hit probe)
--------------------------                 -------------------------
1. Construct new CachedPage + Bytes
2. old := atomic-shared-swap!(             A. bedrock_epoch_enter():
            slot.page-ptr, new)  [seq_cst]      pin tls_slot.epoch = global_epoch [seq_cst]
3. bedrock_epoch_retire(old, drop_fn):     B. cur := epoch-load(slot.page-ptr)    [seq_cst]
     ret_epoch := global_epoch++ [seq_cst] C. Read cur->valid, cur->page-id
     push (old, drop_fn, ret_epoch)        D. retain(cur)  // atomic rc++
4. Reclaim node iff                        E. bedrock_epoch_exit():
     ret_epoch < min(all tls_slot.epoch)        tls_slot.epoch = UINT64_MAX       [release]
```

**Happens-Before Safety Proof:** Because step 2 (`atomic-shared-swap!`), step 3 (`global_epoch++`), step A (`tls_slot.epoch = global_epoch`), and step B (`epoch-load`) are all sequentially consistent (`seq_cst`):

- **Case 1 (Reader loaded `old`):** Step B occurred before step 2, which occurred before step 3. Therefore step A pinned `tls_slot.epoch <= ret_epoch`. Until the reader executes step E (`bedrock_epoch_exit`), `min_pin <= tls_slot.epoch <= ret_epoch`, so `ret_epoch < min_pin` is **false** and `drop_fn(old)` cannot execute while the reader is inspecting `old` or executing `retain(old)`.
- **Case 2 (Reader called `retain(old)`):** Atomic refcount increments from `>= 1` to `>= 2` before step E. When `drop_fn(old)` eventually runs after step E, it decrements refcount (`acq_rel`) from `>= 2` to `>= 1` and does **not** free. Only when the reader drops its own owned `(Shared CachedPage)` does refcount hit `0` and run `bytes-drop` + `bedrock_free`.
- **Case 3 (Reader entered `with-epoch` after step 3):** Step A occurs after step 3, which occurs after step 2, so step B is guaranteed to observe `new` (or a later page), never `old`.

### Leak-Free Teardown (`page-cache-drop`)

When a `PageCache` is dropped (exclusive `Mut PageCache` ownership), `page-cache-drop` iterates over all `CACHE_SLOTS` slots, takes each slot's `(Shared CachedPage)` via `atomic-ptr-load`, and passes it to `epoch-retire`. Zero new allocations occur during drop, and once `bedrock_epoch_reclaim()` drains retired nodes, every `CachedPage` and 4 KiB `Bytes` buffer is reclaimed with **0 leaked bytes**.

---

## 5. CoW Writeback, Dual-Header Checkpointing & Epoch-Gated On-Disk Page Recycling

### Crash-Safe CoW Page Commit Protocol

Integrating `sqlite/page-cache.rkt` with `sqlite/pager.rkt` extends the existing LMDB-style alternating dual-header commit protocol from WAL frames to persistent CoW B+Tree pages:

1. **Copy-on-Write Page Allocation:** Committing a transaction (or a `CommitBatch` group commit) allocates fresh `PageId`s for every modified leaf/internal node along the root-to-leaf path, leaving all previously committed disk pages untouched.
2. **Serialize & Write New Pages:** Encode each new `BNode` / `KBNode` into a 4096-byte page frame (magic, page type, `page-id`, `commit-seq`, `max-ver`, entries, trailing CRC32 checksum). Write and cache each page via `page-cache-put!(cache, fd, new-pid, commit-seq, frame-bytes)`.
3. **Data Durability Barrier:** Call `sqlite_io_fsync(fd)` so every newly allocated CoW page is durable on stable storage before any root header points to it.
4. **Atomic Dual-Header Flip:** Write the updated `DbFileHdr` (carrying `txid = commit-seq`, `root-page-id`, `freelist-head-pid`, `next-page-id`, and header CRC32) into the **inactive** alternating header slot (`[0..4095]` or `[4096..8191]`), followed by a second `sqlite_io_fsync(fd)`. A power loss or torn write at any byte leaves the other header slot pointing to a 100% intact previous CoW tree.
5. **In-Memory Root Publish:** Atomically swap `DbEngine.root-ptr` via `atomic-shared-swap!` + `epoch-retire`.

### Crucial MVCC Durability Invariant: Two-Tier Reclamation

In-memory EBR (`epoch-retire`) and on-disk page recycling solve **different timescales** and must never be conflated:

| Tier | Resource Reclaimed | Protection Mechanism | Lifetime Bound |
| :--- | :--- | :--- | :--- |
| **Tier 1 (RAM)** | Evicted `(Shared CachedPage)` structs & 4 KiB `Bytes` buffers | Bedrock per-thread EBR (`with-epoch` / `epoch-retire`) | Nanoseconds–microseconds (single 4-way probe) |
| **Tier 2 (Disk)** | Superseded on-disk CoW `PageId`s | MVCC Snapshot Watermark + Epoch-Gated Free-Page List | Milliseconds–seconds (bounded by `max-snapshot-lag`) |

**Why Tier 2 Is Mandatory:** Suppose Transaction $T_1$ begins at `snap-ver = 10`, referencing on-disk page $P = 42$. Transaction $T_2$ commits at `commit-seq = 11`, superseding page $P = 42$ with $P' = 99$. Later, $P = 42$ is evicted from the RAM cache. If the allocator immediately overwrites disk offset `42 * 4096` for Transaction $T_3$ (`commit-seq = 12`), then when $T_1$ misses in the page cache and reloads `page-id = 42`, it reads $T_3$'s unrelated B+Tree node—**silently breaking Snapshot Isolation and corrupting tree traversal**. Similarly, overwriting a page still referenced by the *previous* dual-header slot before the new header slot is fsynced breaks crash recovery!

### Epoch-Gated Free-Page List Specification

Superseded CoW pages are recorded as immutable entries in an epoch-gated retirement queue (persisted in freelist pages linked from `DbFileHdr`):

```racket
(define-struct FreedPage #:layout c
  [page-id               : u64]
  [retired-at-commit-seq : u64])
```

Active readers track their `snap-ver` in a wait-free 256-slot active-snapshot table inside `DbEngine` (identical in layout to Bedrock's cache-line-aligned EBR slot table, with `UINT64_MAX` denoting an inactive slot). Define:

$$\text{min-active-snapshot-ver} = \min\Big(\{\text{slot}[i].\text{snap-ver} \mid i \in [0, 256)\} \cup \{\text{durable-header-txid}\}\Big)$$

**Strict Disk Recycling Invariant:** A `FreedPage` entry may be recycled for overwrite by the page allocator **if and only if**:

$$\text{retired-at-commit-seq} < \text{min-active-snapshot-ver}$$
$$\text{AND}\quad \text{retired-at-commit-seq} < \text{prev-durable-header-txid}$$

1. **Snapshot safety:** Every live MVCC reader has `snap-ver >= min-active-snapshot-ver > retired-at-commit-seq`, so no live snapshot can hold any `OnDisk(page-id)` reference to that page.
2. **Crash safety:** Both alternating dual-header slots have `txid > retired-at-commit-seq` (requiring at most one additional checkpoint flip after retirement), so even if a crash tears the newest header write, the fallback header does not reference the recycled page.
3. **Bounded disk bloat (`max-snapshot-lag`):** `DbEngine` already enforces `max-snapshot-lag` (`tx-is-stale?` in `sqlite/mvcc.rkt`). Rejecting or aborting transactions whose `current_commit_seq - snap_ver > max_snapshot_lag` places a strict upper bound on how long any `FreedPage` can be pinned, preventing unbounded file growth from idle readers.

---

## 6. Verification Results (Prototype)

The audited prototype in `sqlite/page-cache.rkt` has been verified across both Bedrock's pure Racket reference model and native ARM64 multi-threaded execution:

1. **Racket Model (`make-virtual-disk`, 28/28 assertions passed):**
   - Wrote 64 distinct 4096-byte pages (4x larger than the 16-slot cache) via `page-cache-put!`: `writes = 64`, `evictions = 48`, `resident = 16`.
   - Read all 64 pages back via `page-cache-get` with 100% byte-for-byte integrity across all 4096 bytes per page.
   - Primed and re-read a 12-page hot working set (`0..11`): **12/12 cache hits (`hits +12`, `misses +0`)**.
   - Verified `page-cache-evict-all!` (`evicted = 16`, `resident = 0`) followed by full 64-page reload (`misses +64`, 100% byte-for-byte integrity).
   - Verified EOF zero-fill, short-page zero-padding, long-page truncation, in-place resident updates (0 evictions), and `PageDiskIO` abort handling on invalid `fd`.
2. **Native ARM64 Multi-Threaded Stress Test (4 concurrent reader threads + 1 writer/evictor thread hammering 128 on-disk pages = 8x cache capacity over POSIX `pread`/`pwrite`):**
   - **Release:** 16,000 verified reads (`hits = 8,701`, `misses = 7,427`, `evictions = 7,642`, `writes = 728`), **0 corrupt/torn reads**, `epoch_retired == epoch_reclaimed == 7,980`.
   - **ThreadSanitizer (`--sanitize=thread`, 5 consecutive runs):** 80,000 verified reads, ~39,700 evictions, **0 data races**, **0 errors**.
   - **AddressSanitizer (`--sanitize=address`):** 16,000 verified reads, 7,463 evictions, **0 memory errors**.
   - **macOS Heap Leak Check (`/usr/bin/leaks --atExit`):** **`0 leaks for 0 total leaked bytes`** after `pc_free` + `bedrock_epoch_reclaim()`.

---

## 7. Incremental Integration Roadmap

| Milestone | Scope | Files Touched | Safety / Verification Gate |
| :--- | :--- | :--- | :--- |
| **M1 (Done)** | Standalone audited 4-way set-associative concurrent page cache + bounded per-set Clock + EBR reclamation | `sqlite/page-cache.rkt`, `sqlite/PAGE_CACHE_DESIGN.md` | Z3 `QF_BV` clean, Racket model (28/28), ARM64 TSan (0 races), ASan (0 errors), `leaks` (0 bytes), `--audit` (0 unsafe blocks in `page-cache.rkt`) |
| **M2** | Configurable/scalable cache capacity (heap-backed `CACHE_SETS` array or sharded `PageCacheShard`s up to GiB scale) + 64-byte cache-line padding on `CacheSlot` | `sqlite/page-cache.rkt` | Zero false sharing under 8-thread read benchmark; TSan + ASan + `leaks` clean |
| **M3** | Z3-verified 4 KiB B+Tree page codec (`encode-BNodePage` / `decode-BNodePage` + CRC32) and `BNodeRef` (`Resident \| OnDisk`) fault-in / eviction | `sqlite/format.rkt`, `sqlite/btree.rkt`, `sqlite/kbtree.rkt` | Zero `bedrock/unsafe` in `btree.rkt` / `kbtree.rkt`; round-trip + rebalance + SSI invariant tests with 16-slot cache |
| **M4** | CoW page-file allocator, `FreedPage` epoch-gated recycling, active-snapshot watermark table, and dual-header `root-page-id` atomic flip | `sqlite/pager.rkt`, `sqlite/mvcc.rkt` | Exhaustive `make-virtual-disk` torn-write crash tests + concurrent long-reader snapshot isolation test proving zero overwritten live pages |
| **M5** | Dirty-page group-commit batch writeback, scan-resistant admission / SIEVE policy, and bigger-than-RAM benchmark (e.g., 1 GiB DB in 64 MiB cache) | `sqlite/page-cache.rkt`, `sqlite/pager.rkt`, `tests/bench_mvcc.c` | Multi-threaded TSan/ASan/crash suite + throughput scaling report |
