#lang bedrock

;; 100% Safe `#lang bedrock` Multi-Process Copy-on-Write Page Store (`sqlite/cow-pager.rkt`).
;;
;; Zero unsafe imports: all POSIX / virtual-disk I/O and `.shm` coordination flow through
;; the audited `sqlite/storage-io.rkt` bindings, Z3-proven `sqlite/cow-format.rkt` 4 KiB page
;; codecs, and concurrent EBR-backed `sqlite/page-cache.rkt`.
;;
;; Architecture (Path B: LMDB-Style Shared On-Disk CoW Pages + `.shm` Reader Table):
;;   - Pages 0 & 1: Alternating Dual-Meta Header pages (`CowMetaHdr`, CRC32-verified).
;;     Crash or torn partial write on either slot falls back cleanly to the other valid slot.
;;   - Pages >= 2: Immutable 4 KiB CoW frames (`CowFrameHdr`, CRC32-verified) with transparent
;;     multi-page overflow chaining (`COW_PT_OVERFLOW`) for large rows, leaves, catalogs, and
;;     freelists.
;;   - Cross-Process Epoch-Gated Page Recycling (`CowPageAlloc`):
;;     Retired pages stamped with `retired-at = commit_txid` are ONLY eligible for reuse once
;;     `retired-at < min(sqlite_shm_min_reader_snap(shm, cur_txid), prev_txid)`, guaranteeing
;;     that neither any live reader across OS processes nor the alternating crash-recovery meta
;;     slot can ever observe an overwritten page.
;;   - Leak-Free RAII Guards: `CowIoGuard` (auto-closes `shm` + `fd` after `PageCache` drops)
;;     and `CowWriterLockGuard` (auto-unlocks `fcntl` + `pthread_mutex` writer lock on both
;;     normal exit and effect abort).

(require (for-syntax racket/base)
         bedrock/std/vec
         bedrock/std/sys
         "../common/bytes.rkt"
         "storage-io.rkt"
         "time-slice.rkt"
         "../format/format.rkt"
         "../format/cow-format.rkt"
         "../format/branch-format.rkt"
         "page-cache.rkt"
         "btree.rkt"
         "kbtree.rkt")

(provide DiskIO
         PageDiskIO
         Corrupt
         SqliteFormat
         CasConflict
         CowMetaAtoms
         with-sqlite-os-fs
         CowIoGuard
         CowWriterLockGuard
         cow-writer-lock-guard-new
         cow-writer-lock-unlock!
         CowPager
         cow-meta-atoms-load
         CowMetaSnapshot
         CowObjHeadSnap
         OptObjHead
         ObjHeadMissing
         ObjHeadNotModified
         ObjHeadFound
         CowObjHeadExport
         CowObjStats
         CowPageAlloc
         ;; Swappable `Fs*`-effectful API (works with `with-mem-file` or custom storage handlers)
         cow-pager-open-io
         cow-pager-close-io
         cow-pager-read-latest-meta-io
         cow-pager-read-chain-io
         cow-pager-collect-chain-pids-io!
         cow-alloc-begin-io
         cow-alloc-page-io!
         cow-pager-write-chain-io!
         cow-pager-write-chain-at-io!
         cow-pager-write-page-at-io!
         cow-pager-load-bnode-io
         cow-pager-load-kbnode-io
         cow-pager-load-catalog-io
         cow-pager-publish-meta-io!
         cow-pager-truncate-and-sync-io!
         ;; OS-bound lifecycle & dual-meta recovery
         cow-pager-open
         cow-pager-open-ex
         cow-pager-open-object-handle
         cow-pager-open-object-handle-ex
         cow-pager-open-object-uri
         cow-pager-is-object?
         cow-pager-read-only?
         cow-pager-current-meta-snapshot
         cow-pager-obj-handle
         cow-pager-head-etag
         cow-pager-set-head-etag!
         cow-etag-eq-normalized
         cow-pager-head-export
         cow-pager-decode-object-head
         cow-pager-obj-stats
         cow-pager-prefetch-page!
         cow-pager-read-latest-meta
         cow-pager-read-object-head
         cow-pager-read-object-head-if-changed
         cow-pager-sync-meta!
         cow-pager-sync-object-meta!
         ;; Wait-free multi-page chain read, retirement & allocation
         cow-pager-read-chain
         cow-pager-read-chain-obj
         cow-pager-collect-chain-pids!
         cow-alloc-begin
         cow-alloc-begin-object
         cow-alloc-begin-object-unique
         cow-alloc-sequential
         cow-alloc-page!
         cow-alloc-page-pager!
         cow-pager-stage-chain!
         cow-pager-stage-node!
         cow-pager-drain!
         cow-pager-flush-object-seg!
         cow-pager-write-chain!
         cow-pager-write-chain-at!
         cow-pager-write-page-at!
         ;; Node loading, catalog & durable dual-meta / object-CAS publication
         cow-pager-load-bnode
         cow-pager-load-bnode-posix
         cow-pager-load-bnode-obj
         cow-pager-peek-bnode
         cow-pager-peek-kbnode
         cow-pager-with-bnodes
         cow-pager-with-kbnodes
         cow-pager-with-caches
         cow-pager-load-kbnode
         cow-pager-load-kbnode-posix
         cow-pager-load-kbnode-obj
         cow-pager-load-catalog
         cow-pager-load-catalog-obj
         CowStagedMeta
         cow-pager-stage-meta!
         cow-pager-stage-meta-commit!
         cow-pager-try-stage-delta!
         cow-pager-finish-publish!
         cow-pager-publish-meta!
         cow-pager-publish-meta-commit!
         cow-pager-publish-object-meta!
         cow-pager-publish-object-meta-etag!
         cow-pager-cas-object-meta-only!
         cow-pager-apply-object-meta-locked!
         OptObjDeltaPub
         cow-pager-try-delta-object-cas!
         cow-pager-delete-object-seg!
         cow-pager-obj-pin-reader!
         cow-pager-obj-unpin-reader!
         cow-pager-obj-active-readers
         cow-pager-obj-defer-gc-seg!
         cow-pager-obj-deferred-gc-count
         cow-pager-has-remote-readers?
         cow-pager-obj-take-deferred-gc-seg!
         cow-pager-obj-peek-deferred-gc-seg
         cow-pager-try-delta!
         cow-pager-try-delta-object!
         cow-pager-cur-delta-len
         cow-pager-cur-delta-clone
         cow-pager-checkpoint!
         cow-pager-truncate-and-sync!
         cow-pager-add-recycled!
         cow-pager-set-sync-mode!
         cow-pager-get-sync-mode
         ;; Wait-free stats & cache management
         cow-pager-cache-hits
         cow-pager-cache-misses
         cow-pager-cache-evictions
         cow-pager-cache-resident
         cow-pager-cache-capacity
         cow-pager-pages-written
         cow-pager-pages-recycled
         cow-pager-fsync-count
         cow-pager-evict-all!
         cow-pager-set-cache-sets!
         cow-pager-try-lock-sync!
         cow-pager-unlock-sync!
         cow-pager-shm-handle
         cow-pager-txid
         cow-pager-synced-txid
         cow-pager-prev-txid
         cow-pager-active-slot
         cow-pager-next-page-id
         cow-pager-catalog-pid
         cow-pager-catalog-txid
         cow-pager-freelist-pid
         cow-pager-freelist-txid
         ;; Branching / generic meta-key & registry helpers
         OptObjMetaBytes
         ObjMetaMissing
         ObjMetaFound
         OptBranchReg
         NoBranchReg
         SomeBranchReg
         CowObjRefInfo
         cow-pager-get-ref-info
         cow-pager-set-ref-info!
         cow-pager-set-head-rel-key!
         cow-pager-get-meta-raw!
         cow-pager-cas-meta-raw!
         cow-pager-delete-meta-raw!
         cow-pager-get-head-at-rel-key!
         cow-pager-load-registry
         cow-pager-cas-registry!
         cow-pager-registry-retire-segs!
         cow-pager-load-seg-list-for-hdr)

(define-effect CasConflict #:abort)

;; Hygienic OS filesystem handler macro binding `bedrock/std/sys`'s `Fs*` effects
;; to the audited POSIX/virtual-disk C shims in `sqlite/storage-io.rkt`.
(define-syntax-rule (with-sqlite-os-fs body0 body ...)
  (handle (begin body0 body ...)
    [(FsOpen path plen)      (sqlite_io_open path plen)]
    [(FsClose fd)            (sqlite_io_close fd)]
    [(FsPread fd buf n off)  (sqlite_io_pread fd buf n off)]
    [(FsPwrite fd buf n off) (sqlite_io_pwrite fd buf n off)]
    [(FsFsync fd)            (sqlite_io_fsync fd)]
    [(FsSize fd)             (sqlite_io_size fd)]
    [(FsTruncate fd sz)      (sqlite_io_truncate fd sz)]))

;; ============================================================================
;; RAII Guards & Core Structs (100% Structurally `#:send`)
;; ============================================================================

;; Leaf RAII guard for file descriptor + SHM handle.
;; Declared BEFORE `cache : PageCache` in `CowPager` so reverse-order structural
;; drop tears down `PageCache` first and closes `shm` / `fd` second — leak-free
;; in both native LLVM and the Racket reference model!
;; Only auto-closes OS resources when `os-owned = #t` so `Fs*`-effect-backed pagers
;; (e.g. `with-mem-file`) never invoke POSIX `close()` on fake fds.
(define-struct CowIoGuard #:layout c #:drop cow-io-guard-drop
  [fd        : i32]
  [shm       : i64]
  [obj-store : i64]
  [is-open   : bool]
  [os-owned  : bool]
  ;; Non-zero when the newest meta slot was written without its durability fsync
  ;; (`PRAGMA synchronous=NORMAL`): the sync mode to flush it with when the file closes.
  [meta-unsynced : AtomicU64])

(define-fn (cow-io-guard-drop [g : (Mut CowIoGuard)]) -> Unit
  (when (and (field g is-open) (field g os-owned))
    (set-field! g is-open #f)
    (let ([o (field g obj-store)])
      (when (!= o 0)
        (sqlite_obj_close o)
        (set-field! g obj-store 0)))
    (let ([s (field g shm)])
      (when (!= s 0)
        (sqlite_shm_close s)
        (set-field! g shm 0)))
    (let ([f (field g fd)])
      (when (>= f 0)
        (let ([pending (atomic-load (field g meta-unsynced))])
          (when (!= pending 0)
            (let ([_s (sqlite_io_sync f (trunc i32 pending))]) (void))))
        (let ([_rc (sqlite_io_close f)])
          (void))
        (set-field! g fd -1)))))

;; Leaf RAII guard for cross-process + cross-thread writer lock (`sqlite_shm_lock_writer`).
(define-struct CowWriterLockGuard #:layout c #:drop cow-writer-lock-guard-drop
  [shm    : i64]
  [locked : bool])

(define-fn (cow-writer-lock-guard-new [shm : i64] [locked : bool]) -> CowWriterLockGuard
  (CowWriterLockGuard shm locked))

(define-fn (cow-writer-lock-unlock! [g : (Mut CowWriterLockGuard)]) -> Unit
  (when (and (field g locked) (!= (field g shm) 0))
    (set-field! g locked #f)
    (let ([_rc (sqlite_shm_unlock_writer (field g shm))])
      (void))))

(define-fn (cow-writer-lock-guard-drop [g : (Mut CowWriterLockGuard)]) -> Unit
  (cow-writer-lock-unlock! g))

;; Read-ahead is a hint for adjacent *misses*. A window can only serve reads
;; at its snapshot's page version. Each requested frame still goes through
;; the usual checksum, type and txid checks before decoding.
(define-struct CowWindow #:layout c
  [txid  : u64]
  [start : u64]
  [data  : Bytes])

(define-struct CowReadAhead #:layout c
  [next-pid : AtomicU64]
  [window   : (AtomicPtr (Shared CowWindow))])

(define-fn (cow-ahead-clear! [a : (Ref CowReadAhead)]) -> Unit
  (atomic-store! (field a next-pid) 0)
  (let ([old (atomic-shared-swap! (field a window) (share (CowWindow 0 0 (bytes-empty))))])
    (epoch-retire old)))

;; Bundled 4-way set-associative caches (raw 4 KiB pages + decoded BNode + decoded KBNode)
;; behind a single EBR-swappable `(AtomicPtr (Shared CowCaches))` so `PRAGMA cache_size`
;; resizes all three atomically and hot decoded-node hits do ZERO `retain(CowCaches)`.
(define-struct CowCaches #:layout c
  [pages   : PageCache]
  [bnodes  : (NodeCache BNode)]
  [kbnodes : (NodeCache KBNode)]
  [ahead   : CowReadAhead])

(define-fn (cow-caches-new [num-sets : u64]) -> (Shared CowCaches)
  (share (CowCaches (page-cache-new-with-sets num-sets)
                    (node-cache-new-with-sets num-sets (btree-empty))
                    (node-cache-new-with-sets num-sets (kbtree-empty))
                    (CowReadAhead (atomic-u64-new 0)
                                  (atomic-ptr-new (share (CowWindow 0 0 (bytes-empty))))))))

;; Shared on-disk Copy-on-Write Pager (structurally `#:send`).
;; Swap the immutable header and its delta as one unit. As with the page
;; caches, readers retain it inside an epoch before accessing owned bytes.
(define-struct CowMetaAtoms #:layout c
  [ptr : (AtomicPtr (Shared CowMetaHdr))])

(define-fn (cow-meta-hdr-copy [h : (Ref CowMetaHdr)]) -> CowMetaHdr
  (CowMetaHdr (field h txid) (field h prev-txid) (field h catalog-pid) (field h catalog-txid)
              (field h freelist-pid) (field h freelist-txid) (field h next-page-id)
              (field h next-rowid) (field h next-table-epoch) (field h next-index-epoch)
              (field h synced-txid)
              (let-view ([d (field h delta)]) (bytes-clone d))))

(define-fn (cow-meta-atoms-new [h : (Ref CowMetaHdr)]) -> CowMetaAtoms
  (CowMetaAtoms (atomic-ptr-new (share (cow-meta-hdr-copy h)))))

(define-fn (cow-meta-atoms-store! [a : (Ref CowMetaAtoms)] [h : (Ref CowMetaHdr)]) -> Unit
  (let ([old (atomic-shared-swap! (field a ptr) (share (cow-meta-hdr-copy h)))])
    (epoch-retire old)))

(define-fn (cow-meta-atoms-load [a : (Ref CowMetaAtoms)]) -> CowMetaHdr
  (let ([sh (with-epoch (let ([p (epoch-load (field a ptr))]) (retain p)))])
    (let-view ([h (shared-deref sh)]) (cow-meta-hdr-copy h))))

;; Atomic EBR-protected current object-store head manifest ETag (for optimistic CAS).
(define-struct CowEtagAtoms #:layout c
  [ptr : (AtomicPtr (Shared Bytes))])

(define-fn (cow-etag-atoms-new [etag : Bytes]) -> CowEtagAtoms
  (CowEtagAtoms (atomic-ptr-new (share etag))))

(define-fn (cow-etag-atoms-store! [a : (Ref CowEtagAtoms)] [etag : (Ref Bytes)]) -> Unit
  (let ([old (atomic-shared-swap! (field a ptr) (share (bytes-clone etag)))])
    (epoch-retire old)))

(define-fn (cow-etag-atoms-load [a : (Ref CowEtagAtoms)]) -> Bytes
  (let ([sh (with-epoch (let ([p (epoch-load (field a ptr))]) (retain p)))])
    (let-view ([b (shared-deref sh)]) (bytes-clone b))))

;; Object-store head snapshot (manifest + ETag).
(define-struct CowObjHeadSnap #:layout c
  [hdr    : CowMetaHdr]
  [anchor : CowMetaHdr]
  [etag   : Bytes])

(define-union OptObjHead
  (ObjHeadMissing)
  (ObjHeadNotModified)
  (ObjHeadFound [snap : CowObjHeadSnap]))

;; Consistent exported snapshot of an object-backed pager's current head (txid, etag, optional 4 KiB bytes).
(define-struct CowObjHeadExport #:layout c
  [valid      : bool]
  [txid       : u64]
  [etag       : Bytes]
  [head-bytes : Bytes])

;; Compare two ETags after stripping optional leading/trailing ASCII double quotes (`"` = 34).
;; Returns #f if either normalized ETag is empty.
(define-fn (cow-etag-eq-normalized [a : (Ref Bytes)] [b : (Ref Bytes)]) -> bool
  (bytes-with-slice #:types (bool) a
    (lambda ([sa : (Ref (Slice u8 na))] [na : u64])
      (bytes-with-slice #:types (bool) b
        (lambda ([sb : (Ref (Slice u8 nb))] [nb : u64])
          (let* ([a-q (and (>= na 2) (= (slice-ref sa 0) 34) (= (slice-ref sa (- na 1)) 34))]
                 [a0 : u64 (if a-q 1 0)]
                 [al : u64 (if a-q (- na 2) na)]
                 [b-q (and (>= nb 2) (= (slice-ref sb 0) 34) (= (slice-ref sb (- nb 1)) 34))]
                 [b0 : u64 (if b-q 1 0)]
                 [bl : u64 (if b-q (- nb 2) nb)])
            (if (or (= al 0) (!= al bl))
                #f
                (if (and (<= a0 na) (<= al (- na a0)) (<= b0 nb) (<= bl (- nb b0)))
                    (slice-equal? sa a0 sb b0 al)
                    #f))))))))

;; Object-storage statistics snapshot.
(define-struct CowObjStats #:layout c
  [valid          : bool]
  [gets           : u64]
  [puts           : u64]
  [cas-puts       : u64]
  [cas-conflicts  : u64]
  [deletes        : u64]
  [disk-hits      : u64]
  [ring-hits      : u64]
  [coalesced      : u64]
  [prefetches     : u64]
  [bytes-read     : u64]
  [bytes-written  : u64]
  [peak-in-flight : u64])

;; `cow-pager-drop` retires the live `(Shared CowCaches)` held by `caches-ptr` via EBR
;; BEFORE `io-guard` drops and closes `shm` / `fd` / `obj-store`.
(define-struct CowPager #:layout c #:drop cow-pager-drop #:align 128
  [fd             : i32]
  [shm            : i64]
  [obj-store      : i64]
  [io-guard       : CowIoGuard]
  [caches-ptr     : (AtomicPtr (Shared CowCaches))]
  [sync-lock      : AtomicU64 #:align 128]
  [txid           : AtomicU64]
  [prev-txid      : AtomicU64]
  [active-slot    : AtomicU64]
  [next-page-id   : AtomicU64]
  [catalog-pid    : AtomicU64]
  [catalog-txid   : AtomicU64]
  [freelist-pid   : AtomicU64]
  [freelist-txid  : AtomicU64]
  [fsync-count    : AtomicU64 #:align 128]
  [pages-written  : AtomicU64]
  [pages-recycled : AtomicU64]
  [sync-mode      : AtomicU64]
  [is-open        : bool]
  [read-only      : bool]
  ;; The current meta (all fields) and its anchor (see the meta layout in cow-format.rkt).
  ;; Commits reuse only pages retired before the anchor (`cow-alloc-begin-io`), so its tree
  ;; stays intact for recovery until a later meta names a newer anchor.
  [cur-meta       : CowMetaAtoms]
  [anc-meta       : CowMetaAtoms]
  [head-etag      : CowEtagAtoms]
  ;; Newest published txid known durable with all its pages, when there is no `.shm` (else
  ;; `sqlite_shm_durable_txid`, shared so that every writer picks the same meta slot; see
  ;; `cow-pager-durable`).
  [durable-txid   : AtomicU64]
  ;; `pages-written` at the last fsync: `synchronous=NORMAL` syncs again once the pages
  ;; written since then reach `COW_NORMAL_SYNC_PAGES`.
  [synced-written : AtomicU64]
  ;; Wait-free active reader / snapshot pin count for object-storage snapshot-safe GC.
  [obj-readers    : AtomicU64 #:align 128])

;; Checkpoint (`PRAGMA wal_checkpoint`, and close): if the newest meta is not self-anchored,
;; fsync (its pages are then durable) and write a self-anchored copy of it into the other slot,
;; then fsync. After a power loss the file then opens at this meta at least, and a file closed
;; this way opens without the recovery check, so a damaged page there is reported as
;; corruption instead of being taken for a commit cut short by a power loss. `.shm` keeps
;; naming the slot of the original, so the next commit overwrites the copy. #f on an I/O
;; error. Nothing to do without a real file and `.shm`, or under `synchronous=OFF`.
(define-fn (cow-pager-checkpoint! [cp : (Ref CowPager)]) -> bool
  (let ([fd    (field cp fd)]
        [shm   (field cp shm)]
        [mode  (trunc i32 (atomic-load (field cp sync-mode)))]
        [owned (let-view ([g (field cp io-guard)]) (and (field g is-open) (field g os-owned)))])
    (if (not (and (not (field cp read-only)) owned (>= fd 0) (!= shm 0) (> mode 0)))
        #t
        (let* ([lrc  (sqlite_shm_lock_writer shm)]
               [lock (CowWriterLockGuard shm (= lrc 0))])
          (if (!= lrc 0)
              #f
              (let ([ok : bool
                     (handle
                       (with-sqlite-os-fs
                         (let ([snap (cow-pread-latest-meta-io fd)])
                           (let-view ([h (field snap hdr)])
                             ;; Not a meta a dead writer left unpublished: the next writer
                             ;; replaces it.
                             (if (or (>= (field h synced-txid) (field h txid))
                                     (!= (field h txid) (sqlite_shm_commit_seq shm)))
                                 #t
                                 (if (!= (sqlite_io_sync fd mode) 0)
                                     #f
                                     (begin
                                       (cow-pager-note-durable! cp (field h txid))
                                       (let ([other : u64 (if (= (sqlite_shm_meta_slot shm) 0) 1 0)])
                                         (cow-pwrite-all-io! fd (cow-meta-encode h) (* other 4096))
                                         (if (!= (sqlite_io_sync fd mode) 0)
                                             #f
                                             (begin
                                               (let-view ([g (field cp io-guard)])
                                                 (atomic-store! (field g meta-unsynced) 0))
                                               #t)))))))))
                       [(DiskIO)  #f]
                       [(Corrupt) #f])])
                (cow-writer-lock-unlock! lock)
                ok))))))

;; On close, checkpoint, unless a simulated power loss (tests) abandoned the handle.
(define-fn (cow-pager-finalize-meta! [cp : (Ref CowPager)]) -> Unit
  (when (= (sqlite_io_sim_crashed) 0)
    (let ([_ok (cow-pager-checkpoint! cp)]) (void))))

(define-fn (cow-pager-drop [cp : (Mut CowPager)]) -> Unit
  (cow-pager-finalize-meta! cp)
  (let-view #:mut ([g (field cp io-guard)])
    (cow-io-guard-drop g)))

(define-fn (cow-pager-get-caches [cp : (Ref CowPager)]) -> (Shared CowCaches)
  (with-epoch
    (let ([c (epoch-load (field cp caches-ptr))])
      (retain c))))

;; Live wait-free EBR-safe cache resize (`PRAGMA cache_size`): resizes raw `PageCache`,
;; decoded `NodeCache BNode`, and decoded `NodeCache KBNode` together to `normalized_sets * 4`.
(define-fn (cow-pager-set-cache-sets! [cp : (Ref CowPager)] [num-sets : u64]) -> u64
  (let* ([nc  (cow-caches-new num-sets)]
         [cap (with-view ([cc nc -> shared-deref]
                          [pc cc -> (field pages)])
                (page-cache-capacity pc))]
         [old (atomic-shared-swap! (field cp caches-ptr) nc)])
    (epoch-retire old)
    cap))

;; Contention-safe spin+yield+backoff lock serializing cross-process metadata reloads
;; inside one process (ONLY acquired on the slow path when `shm_commit_seq > local_commit_seq`!).
;; Pure leaf lock: never nests with WRITER_LOCK / commit_exec_mu / ddl_mu.
(define-fn (cow-pager-try-lock-sync! [cp : (Ref CowPager)]) -> bool
  (loop ([spins : u64 0]) #:invariant (<= spins 100000)
    (if (< spins 100000)
        (if (atomic-cas! (field cp sync-lock) 0 1 #:order acquire)
            #t
            (begin
              (sqlite_os_backoff spins)
              (recur (+ spins 1))))
        #f)))

(define-fn (cow-pager-unlock-sync! [cp : (Ref CowPager)]) -> Unit
  (atomic-store! (field cp sync-lock) 0 #:order release))

;; Verified dual-meta snapshot returned by `cow-pager-read-latest-meta`.
(define-struct CowMetaSnapshot #:layout c
  [hdr         : CowMetaHdr]
  [active-slot : u64]
  [prev-txid   : u64]
  [anchor      : CowMetaHdr])

;; Transient commit-time epoch-gated page allocator (and packed segment buffer in object mode).
(define-struct CowPageAlloc #:layout c
  [reusable       : (Vec u64)]
  [kept-freelist  : (Vec CowFreedPage)]
  [next-pid       : u64]
  [recycled-count : u64]
  ;; Nonzero only for a contiguous relocation. Pending frames end at
  ;; pending-end (exclusive), independent of the allocation high water mark.
  [end-exclusive  : u64]
  [pending-end    : u64]
  [pending        : Bytes]
  [is-object      : bool]
  [obj-next-seq   : u64]
  [obj-seg-id     : u64]
  [obj-next-page  : u64]
  [obj-segs       : (Vec u64)]
  ;; V2 chunked persistent-queue freelist state (local-file mode only).
  [fl-recycle-ceil : u64]
  [fl-front-pid    : u64]
  [fl-front-txid   : u64]
  [fl-front-min    : u64]
  [fl-back-pid     : u64]
  [fl-back-txid    : u64]
  [fl-back-min     : u64]
  [fl-consumed     : (Vec u64)])

;; Internal option helper
(define-union OptMetaSlot
  (MetaInvalid)
  (MetaValid [hdr : CowMetaHdr] [anchor : CowMetaHdr]))

;; ============================================================================
;; Low-Level Helpers
;; ============================================================================

(define-fn (cow-min-u64 [a : u64] [b : u64]) -> u64
  #:ensures (and (<= result a) (<= result b))
  (if (< a b) a b))

(define-fn (cow-atomic-inc! [a : (Ref AtomicU64)]) -> Unit
  (let ([_prev (atomic-fetch-add! a 1 #:order relaxed)])
    (void)))

(define-fn (cow-bytes-zeroed-4096) -> Bytes
  #:inline always
  (bytes-zeroed 4096))

(define-fn (cow-pwrite-all-io! [fd : i32] [buf : (Ref Bytes)] [off : u64]) -> Unit
  #:effects (DiskIO FsPwrite)
  (let ([n (bytes-len buf)])
    (when (> n 0)
      (let ([w : i64
               (bytes-with-slice
                 buf
                 (lambda ([s : (Ref (Slice u8 slen))] [slen : u64])
                   (perform FsPwrite fd s slen off)))])
        (when (or (< w 0) (!= (zext u64 w) n))
          (perform DiskIO))))))

(define-fn (cow-pread-meta-slot-io [fd : i32] [slot : u64]) -> OptMetaSlot
  #:requires (<= slot 1)
  #:effects (DiskIO FsPread)
  (let* ([buf (cow-bytes-zeroed-4096)]
         [off (* slot 4096)]
         [r : i64
            (bytes-with-mut-slice
              buf
              (lambda ([ms : (Mut (Slice u8 blen))] [blen : u64])
                (if (<= 4096 blen)
                    (let-view #:mut ([sub (sub-slice ms 0 4096)])
                      (perform FsPread fd sub 4096 off))
                    -1)))])
    (when (< r 0)
      (perform DiskIO))
    (if (!= (zext u64 r) 4096)
        (MetaInvalid)
        (handle
          (MetaValid (cow-meta-decode buf) (cow-meta-decode-anchor buf))
          [(Corrupt) (MetaInvalid)]))))

;; Read dual meta slots from disk, ignoring any slot whose txid exceeds `max-txid`
;; (for example an unpublished meta left by a writer that crashed before `sqlite_shm_publish`).
(define-fn (cow-pread-latest-meta-capped-io [fd : i32] [max-txid : u64]) -> CowMetaSnapshot
  #:effects (DiskIO Corrupt FsPread)
  (let* ([s00 (cow-pread-meta-slot-io fd 0)]
         [s10 (cow-pread-meta-slot-io fd 1)]
         [s0  (match s00
                [(MetaValid h a) (if (<= (field h txid) max-txid) (MetaValid h a) (MetaInvalid))]
                [(MetaInvalid)   (MetaInvalid)])]
         [s1  (match s10
                [(MetaValid h a) (if (<= (field h txid) max-txid) (MetaValid h a) (MetaInvalid))]
                [(MetaInvalid)   (MetaInvalid)])])
    (match s0
      [(MetaValid h0 a0)
       (match s1
         [(MetaValid h1 a1)
          (if (or (> (field h0 txid) (field h1 txid))
                  (and (= (field h0 txid) (field h1 txid))
                       (>= (field h0 synced-txid) (field h1 synced-txid))))
              (CowMetaSnapshot h0 0 (field h1 txid) a0)
              (CowMetaSnapshot h1 1 (field h0 txid) a1))]
         [(MetaInvalid)
          (CowMetaSnapshot h0 0 0 a0)])]
      [(MetaInvalid)
       (match s1
         [(MetaValid h1 a1)
          (CowMetaSnapshot h1 1 0 a1)]
         [(MetaInvalid)
          (cow-pread-latest-meta-io fd)])])))

(define-fn (cow-pread-latest-meta-io [fd : i32]) -> CowMetaSnapshot
  #:effects (DiskIO Corrupt FsPread)
  (let ([s0 (cow-pread-meta-slot-io fd 0)]
        [s1 (cow-pread-meta-slot-io fd 1)])
    (match s0
      [(MetaValid h0 a0)
       (match s1
         [(MetaValid h1 a1)
          ;; Newest txid wins; between two copies of one meta, the self-anchored one (close).
          (if (or (> (field h0 txid) (field h1 txid))
                  (and (= (field h0 txid) (field h1 txid))
                       (>= (field h0 synced-txid) (field h1 synced-txid))))
              (CowMetaSnapshot h0 0 (field h1 txid) a0)
              (CowMetaSnapshot h1 1 (field h0 txid) a1))]
         [(MetaInvalid)
          (CowMetaSnapshot h0 0 0 a0)])]
      [(MetaInvalid)
       (match s1
         [(MetaValid h1 a1)
          (CowMetaSnapshot h1 1 0 a1)]
         [(MetaInvalid)
          (perform Corrupt)])])))

(define-fn (cow-vec-u64-get [v : (Ref (Vec u64))] [idx : u64]) -> u64
  (vec-with-slice v
    (lambda ([s : (Ref (Slice u64 n))] [n : u64])
      (if (< idx n)
          (slice-ref s idx)
          0))))

;; ============================================================================
;; 1. Open, Close, Dual-Meta Recovery & Metadata Sync
;; ============================================================================

;; ---------------------------------------------------------------------------
;; Recovery of a meta written without its fsync
;; ---------------------------------------------------------------------------

(define-fn (cow-clamp-children [n : u64] [cap : u64]) -> u64
  #:ensures (<= result cap)
  (if (> n cap) cap n))

;; Read and check (magic, CRC32, txid, type) every page of the subtree at `(pid, txid)` whose
;; txid is above `synced`; pages at or below it belong to the durable meta `synced` and are
;; skipped with their whole subtree (a CoW parent is always rewritten after its children).
(define-fn (cow-check-subtree-io! [cp : (Ref CowPager)]
                                  [pid : u64]
                                  [txid : u64]
                                  [synced : u64]
                                  [kb? : bool]
                                  [depth : u64]) -> Unit
  #:effects (PageDiskIO Corrupt FsPread)
  (when (and (>= pid 2) (> txid synced))
    (when (> depth 64)
      (perform Corrupt))
    (let* ([raw (bytes-empty)]
           [pt  (if kb?
                    (cow-pager-read-chain-into-io! cp pid txid (COW_PT_KBINTERNAL) (COW_PT_KBLEAF) raw)
                    (cow-pager-read-chain-into-io! cp pid txid (COW_PT_BINTERNAL) (COW_PT_BLEAF) raw))])
      (when (= pt (COW_PT_BINTERNAL))
        (let* ([d   (cow-binternal-decode raw)]
               [cnt (cow-clamp-children (field d count) 32)])
          (with-view ([cpids  d -> (field child-pids) array-slice]
                      [ctxids d -> (field child-txids) array-slice])
            (loop ([i : u64 0]) #:invariant (<= i cnt)
              (when (< i cnt)
                (cow-check-subtree-io! cp (slice-ref cpids i) (slice-ref ctxids i) synced #f (+ depth 1))
                (recur (+ i 1)))))))
      (when (= pt (COW_PT_KBINTERNAL))
        (let* ([d   (cow-kbinternal-decode raw)]
               [cnt (cow-clamp-children (field d count) 16)])
          (with-view ([cpids  d -> (field child-pids) array-slice]
                      [ctxids d -> (field child-txids) array-slice])
            (loop ([i : u64 0]) #:invariant (<= i cnt)
              (when (< i cnt)
                (cow-check-subtree-io! cp (slice-ref cpids i) (slice-ref ctxids i) synced #t (+ depth 1))
                (recur (+ i 1))))))))))

;; Verify every unsynced V2 freelist block (`txid > synced`) along `front` or `back`.
;; Block txids are strictly non-increasing along every immutable CoW link, so stopping
;; as soon as `txid <= synced` verifies 100% of unsynced blocks in O(unsynced blocks).
(define-fn (cow-check-freelist-v2-chain-io! [cp : (Ref CowPager)]
                                            [start-pid : u64]
                                            [start-txid : u64]
                                            [synced : u64]) -> Unit
  #:effects (PageDiskIO Corrupt FsPread)
  (loop ([pid : u64 start-pid] [txid : u64 start-txid] [steps : u64 0])
    #:invariant (<= steps 65536)
    (when (and (>= pid 2) (> txid synced))
      (when (>= steps 65536)
        (perform Corrupt))
      (let* ([raw (cow-pager-read-chain-io cp pid txid (COW_PT_FREELIST))]
             [blk (cow-freelist-v2-decode-block raw)])
        (recur (field blk next-pid) (field blk next-txid) (+ steps 1))))))

;; Check every page that meta `hdr` references with a txid above `synced`: the catalog and
;; freelist chains (including all unsynced V2 freelist blocks) and the changed part of every
;; table and index tree.
(define-fn (cow-check-unsynced-io! [cp : (Ref CowPager)]
                                   [hdr : (Ref CowMetaHdr)]
                                   [synced : u64]) -> Unit
  #:effects (PageDiskIO Corrupt FsPread)
  (let ([fl-pid  (field hdr freelist-pid)]
        [fl-txid (field hdr freelist-txid)])
    (when (and (>= fl-pid 2) (> fl-txid synced))
      (let ([raw (cow-pager-read-chain-io cp fl-pid fl-txid (COW_PT_FREELIST))])
        (when (cow-freelist-is-v2? raw)
          (let ([root (cow-freelist-v2-decode-root raw)])
            (cow-check-freelist-v2-chain-io! cp (field root front-pid) (field root front-txid) synced)
            (cow-check-freelist-v2-chain-io! cp (field root back-pid) (field root back-txid) synced))))))
  (let ([cat (cow-pager-load-catalog-io cp (field hdr catalog-pid) (field hdr catalog-txid))])
    (with-view ([ts cat -> (field tables)])
      (vec-with-slice #:types (CowCatalogTable Unit) ts
        (lambda ([s : (Ref (Slice CowCatalogTable n))] [n : u64])
          (for-index ([i n])
            (with-view ([t s -> (slice-at i)])
              (cow-check-subtree-io! cp (field t root-pid) (field t root-txid) synced #f 0))))))
    (with-view ([xs cat -> (field indexes)])
      (vec-with-slice #:types (CowCatalogIndex Unit) xs
        (lambda ([s : (Ref (Slice CowCatalogIndex n))] [n : u64])
          (for-index ([i n])
            (with-view ([x s -> (slice-at i)])
              (cow-check-subtree-io! cp (field x root-pid) (field x root-txid) synced #t 0))))))))

;; Pick the meta to open. The newest valid slot wins, as before, unless it is not self-anchored
;; (its commit had not fsynced its pages when it was written) and a page it references above
;; its anchor's txid did not reach the disk (power loss). Then the anchor, copied in that meta,
;; is written self-anchored over it and synced; its pages are durable and no commit
;; since has reused them (`cow-alloc-begin-io`). After a process crash the pages are in the OS
;; cache and the check passes, so no commit is lost; the file is then fsynced. Caller holds the
;; writer lock.
(define-fn (cow-recover-latest-meta-io [fd : i32] [read-only? : bool]) -> CowMetaSnapshot
  #:effects (DiskIO Corrupt FsPread FsPwrite FsFsync)
  (let* ([snap   (cow-pread-latest-meta-io fd)]
         [synced (let-view ([h (field snap hdr)]) (field h synced-txid))]
         [txid   (let-view ([h (field snap hdr)]) (field h txid))])
    (if (>= synced txid)
        snap
        (let ([ok : bool
               (let ([tmp (let-view ([h (field snap hdr)])
                            (CowPager fd
                                      0
                                      0
                                      (CowIoGuard fd 0 0 #t #f (atomic-u64-new 0))
                                      (atomic-ptr-new (cow-caches-new 16))
                                      (atomic-u64-new 0)
                                      (atomic-u64-new txid)
                                      (atomic-u64-new 0)
                                      (atomic-u64-new 0)
                                      (atomic-u64-new 2)
                                      (atomic-u64-new 0)
                                      (atomic-u64-new 0)
                                      (atomic-u64-new 0)
                                      (atomic-u64-new 0)
                                      (atomic-u64-new 0)
                                      (atomic-u64-new 0)
                                      (atomic-u64-new 0)
                                      (atomic-u64-new 0)
                                      #t
                                      #t
                                      (cow-meta-atoms-new h)
                                      (cow-meta-atoms-new h)
                                      (cow-etag-atoms-new (bytes-empty))
                                      (atomic-u64-new 0)
                                      (atomic-u64-new 0)
                                      (atomic-u64-new 0)))])
                 (handle
                   (let-view ([h (field snap hdr)])
                     (cow-check-unsynced-io! tmp h synced)
                     #t)
                   [(Corrupt)    #f]
                   [(PageDiskIO) (perform DiskIO)]))])
          (if ok
              (begin
                (when (not read-only?)
                  (when (< (perform FsFsync fd) 0)
                    (perform DiskIO)))
                snap)
              (if read-only?
                  ;; Read-only open on an unsynced meta whose pages did not reach disk:
                  ;; fall back to the durable anchor purely in memory with ZERO writes/fsyncs.
                  (let* ([anc        (let-view ([a (field snap anchor)]) (cow-meta-hdr-copy a))]
                         [anc2       (cow-meta-hdr-copy anc)]
                         [other-slot : u64 (if (= (field snap active-slot) 0) 1 0)])
                    (when (< (field anc next-page-id) 2)
                      (perform Corrupt))
                    (CowMetaSnapshot anc other-slot (field snap prev-txid) anc2))
                  ;; Only the bad meta's slot: the other one holds a valid meta at least as old as
                  ;; the anchor, and stays valid if power is lost again during this write.
                  (let ([bytes (let-view ([a (field snap anchor)]) (cow-meta-encode a))])
                    (cow-pwrite-all-io! fd bytes (* (field snap active-slot) 4096))
                    (when (< (perform FsFsync fd) 0)
                      (perform DiskIO))
                    (cow-pread-latest-meta-io fd))))))))

(define-fn (cow-check-not-sqlite-io! [fd : i32]) -> Unit
  #:effects (DiskIO SqliteFormat FsPread)
  (let* ([buf (bytes-zeroed 48)]
         [r : i64
            (bytes-with-mut-slice
              buf
              (lambda ([ms : (Mut (Slice u8 blen))] [blen : u64])
                (if (<= 48 blen)
                    (let-view #:mut ([sub (sub-slice ms 0 48)])
                      (perform FsPread fd sub 48 0))
                    -1)))])
    (when (< r 0)
      (perform DiskIO))
    (let ([nread (zext u64 r)])
      (when (bytes-with-slice
              buf
              (lambda ([s : (Ref (Slice u8 blen))] [blen : u64])
                (let ([n (cow-min-u64 nread blen)])
                  (let-view ([sub (sub-slice s 0 n)])
                    (cow-is-sqlite-header? sub n)))))
        (perform SqliteFormat)))))

(define-fn (cow-pager-open-io [path : (Ref Bytes)] [cache-sets : u64]) -> CowPager
  #:effects (DiskIO Corrupt SqliteFormat FsOpen FsClose FsPread FsPwrite FsFsync FsSize)
  (let ([fd : i32
            (bytes-with-slice
              path
              (lambda ([ps : (Ref (Slice u8 plen))] [plen : u64])
                (perform FsOpen ps plen)))])
    (when (< fd 0)
      (perform DiskIO))
    (handle
      (let ([fsize (perform FsSize fd)])
        (when (< fsize 0)
          (perform DiskIO))
        (if (= fsize 0)
            (let* ([hdr0       (CowMetaHdr 0 0 0 0 0 0 2 1 1 1 0 (bytes-empty))]
                   [meta-bytes (cow-meta-encode hdr0)])
              (cow-pwrite-all-io! fd meta-bytes 0)
              (cow-pwrite-all-io! fd meta-bytes 4096)
              (when (< (perform FsFsync fd) 0)
                (perform DiskIO))
              (CowPager fd
                        0
                        0
                        (CowIoGuard fd 0 0 #t #f (atomic-u64-new 0))
                        (atomic-ptr-new (cow-caches-new cache-sets))
                        (atomic-u64-new 0)
                        (atomic-u64-new 0)
                        (atomic-u64-new 0)
                        (atomic-u64-new 0)
                        (atomic-u64-new 2)
                        (atomic-u64-new 0)
                        (atomic-u64-new 0)
                        (atomic-u64-new 0)
                        (atomic-u64-new 0)
                        (atomic-u64-new 1)
                        (atomic-u64-new 2)
                        (atomic-u64-new 0)
                        (atomic-u64-new 1)
                        #t
                        #f
                        (cow-meta-atoms-new hdr0)
                        (cow-meta-atoms-new hdr0)
                        (cow-etag-atoms-new (bytes-empty))
                        (atomic-u64-new 0)
                        (atomic-u64-new 0)
                        (atomic-u64-new 0)))
            (let* ([_chk      (cow-check-not-sqlite-io! fd)]
                   [snap      (cow-recover-latest-meta-io fd #f)]
                   [anc       (let-view ([a (field snap anchor)]) (cow-meta-hdr-copy a))]
                   [hdr       (let-view ([h (field snap hdr)]) (cow-meta-hdr-copy h))]
                   [act-slot  (field snap active-slot)]
                   [prev-tx   (field snap prev-txid)]
                   [txid      (field hdr txid)]
                   [next-pid0 (field hdr next-page-id)]
                   [next-pid  (if (< next-pid0 2) 2 next-pid0)]
                   [cat-pid   (field hdr catalog-pid)]
                   [cat-txid  (field hdr catalog-txid)]
                   [fl-pid    (field hdr freelist-pid)]
                   [fl-txid   (field hdr freelist-txid)])
              (CowPager fd
                        0
                        0
                        (CowIoGuard fd 0 0 #t #f (atomic-u64-new 0))
                        (atomic-ptr-new (cow-caches-new cache-sets))
                        (atomic-u64-new 0)
                        (atomic-u64-new txid)
                        (atomic-u64-new prev-tx)
                        (atomic-u64-new act-slot)
                        (atomic-u64-new next-pid)
                        (atomic-u64-new cat-pid)
                        (atomic-u64-new cat-txid)
                        (atomic-u64-new fl-pid)
                        (atomic-u64-new fl-txid)
                        (atomic-u64-new 0)
                        (atomic-u64-new 0)
                        (atomic-u64-new 0)
                        (atomic-u64-new 1)
                        #t
                        #f
                        (cow-meta-atoms-new hdr)
                        (cow-meta-atoms-new anc)
                        (cow-etag-atoms-new (bytes-empty))
                        (atomic-u64-new txid)
                        (atomic-u64-new 0)
                        (atomic-u64-new 0)))))
      [(DiskIO)
       (let ([_c (perform FsClose fd)])
         (perform DiskIO))]
      [(Corrupt)
       (let ([_c (perform FsClose fd)])
         (perform Corrupt))]
      [(SqliteFormat)
       (let ([_c (perform FsClose fd)])
         (perform SqliteFormat))])))

(define-fn (cow-pager-close-io [cp : (Mut CowPager)]) -> Unit
  #:effects (FsClose)
  (let ([open? (let-view ([g (field cp io-guard)]) (field g is-open))])
    (when open?
      (let ([f (field cp fd)])
        (let-view #:mut ([g (field cp io-guard)])
          (set-field! g is-open #f)
          (set-field! g fd -1))
        (set-field! cp fd -1)
        (set-field! cp is-open #f)
        (when (>= f 0)
          (let ([_rc (perform FsClose f)])
            (void)))))))

(define-fn (cow-pager-open-ex [path : (Ref Bytes)] [cache-sets : u64] [read-only? : bool]) -> CowPager
  #:effects (DiskIO Corrupt SqliteFormat)
  (when (sqlite-file-format? path)
    (perform SqliteFormat))
  (let ([fd (sqlite-open-file path read-only?)])
    (when (< fd 0)
      (perform DiskIO))
    (let ([io-guard (CowIoGuard fd 0 0 #t #t (atomic-u64-new 0))])
      (let ([shm (sqlite-open-shm path read-only?)])
        (when (and (not read-only?) (= shm 0))
          (perform DiskIO))
        (set-field! io-guard shm shm)
        (let ([locked?
               (if (!= shm 0)
                   (let ([lrc (sqlite_shm_lock_writer shm)])
                     (when (< lrc 0)
                       (perform DiskIO))
                     #t)
                   #f)])
          (let ([wlock (CowWriterLockGuard shm locked?)]
                [fsize (sqlite_io_file_size fd)])
            (when (< fsize 0)
              (perform DiskIO))
            (if (= fsize 0)
                (if read-only?
                    ;; Existing empty 0-byte file opened read-only: NEVER write, sync, or touch SHM.
                    (let ([hdr0 (CowMetaHdr 0 0 0 0 0 0 2 1 1 1 0 (bytes-empty))])
                      (cow-writer-lock-unlock! wlock)
                      (CowPager fd
                                shm
                                0
                                io-guard
                                (atomic-ptr-new (cow-caches-new cache-sets))
                                (atomic-u64-new 0)
                                (atomic-u64-new 0)
                                (atomic-u64-new 0)
                                (atomic-u64-new 0)
                                (atomic-u64-new 2)
                                (atomic-u64-new 0)
                                (atomic-u64-new 0)
                                (atomic-u64-new 0)
                                (atomic-u64-new 0)
                                (atomic-u64-new 0)
                                (atomic-u64-new 0)
                                (atomic-u64-new 0)
                                (atomic-u64-new 1)
                                #t
                                #t
                                (cow-meta-atoms-new hdr0)
                                (cow-meta-atoms-new hdr0)
                                (cow-etag-atoms-new (bytes-empty))
                                (atomic-u64-new 0)
                                (atomic-u64-new 0)
                                (atomic-u64-new 0)))
                    ;; Brand-new file: initialize both meta slots 0 & 1 with txid=0 and fsync.
                    (let* ([hdr0       (CowMetaHdr 0 0 0 0 0 0 2 1 1 1 0 (bytes-empty))]
                           [meta-bytes (cow-meta-encode hdr0)])
                      (with-sqlite-os-fs
                        (cow-pwrite-all-io! fd meta-bytes 0)
                        (cow-pwrite-all-io! fd meta-bytes 4096))
                      (when (< (sqlite_io_sync fd 2) 0)
                        (perform DiskIO))
                      (when (< (sqlite-sync-dir path) 0)
                        (perform DiskIO))
                      (when (!= shm 0)
                        (sqlite_shm_sync_from_meta shm 0 0 1 1 1))
                      (cow-writer-lock-unlock! wlock)
                      (CowPager fd
                                shm
                                0
                                io-guard
                                (atomic-ptr-new (cow-caches-new cache-sets))
                                (atomic-u64-new 0)
                                (atomic-u64-new 0)
                                (atomic-u64-new 0)
                                (atomic-u64-new 0)
                                (atomic-u64-new 2)
                                (atomic-u64-new 0)
                                (atomic-u64-new 0)
                                (atomic-u64-new 0)
                                (atomic-u64-new 0)
                                (atomic-u64-new 1)
                                (atomic-u64-new 2)
                                (atomic-u64-new 0)
                                (atomic-u64-new 1)
                                #t
                                #f
                                (cow-meta-atoms-new hdr0)
                                (cow-meta-atoms-new hdr0)
                                (cow-etag-atoms-new (bytes-empty))
                                (atomic-u64-new 0)
                                (atomic-u64-new 0)
                                (atomic-u64-new 0))))
                ;; Existing file: validate meta slots 0 & 1 and select latest valid slot.
                (let* ([_chk      (with-sqlite-os-fs (cow-check-not-sqlite-io! fd))]
                       [snap      (with-sqlite-os-fs (cow-recover-latest-meta-io fd read-only?))]
                       [anc       (let-view ([a (field snap anchor)]) (cow-meta-hdr-copy a))]
                       [hdr       (let-view ([h (field snap hdr)]) (cow-meta-hdr-copy h))]
                       [act-slot  (field snap active-slot)]
                       [prev-tx   (field snap prev-txid)]
                       [txid      (field hdr txid)]
                       [next-pid0 (field hdr next-page-id)]
                       [next-pid  (if (< next-pid0 2) 2 next-pid0)]
                       [cat-pid   (field hdr catalog-pid)]
                       [cat-txid  (field hdr catalog-txid)]
                       [fl-pid    (field hdr freelist-pid)]
                       [fl-txid   (field hdr freelist-txid)]
                       [dur-txid  (if read-only? (field hdr synced-txid) txid)])
                  (when (!= shm 0)
                    (sqlite_shm_sync_from_meta shm
                                               txid
                                               act-slot
                                               (field hdr next-rowid)
                                               (field hdr next-table-epoch)
                                               (field hdr next-index-epoch))
                    ;; Only mark durable if RW recovery synced it or the opened meta is already self-anchored.
                    (when (or (not read-only?) (>= (field hdr synced-txid) txid))
                      (sqlite_shm_note_durable shm txid))
                    ;; Publish it for other processes, unless `.shm` names a newer commit: a
                    ;; published meta is on disk first, so with the writer lock held that means
                    ;; the file went back (a stale `.shm` that other handles keep from being
                    ;; reset). Drop the published copy then; readers read the slots, as before.
                    (if (= (sqlite_shm_commit_seq shm) txid)
                        (let ([mb (cow-meta-encode-anchored hdr anc)])
                          (sqlite-publish-meta shm mb))
                        (sqlite_shm_forget_meta shm)))
                  (cow-writer-lock-unlock! wlock)
                  (CowPager fd
                            shm
                            0
                            io-guard
                            (atomic-ptr-new (cow-caches-new cache-sets))
                            (atomic-u64-new 0)
                            (atomic-u64-new txid)
                            (atomic-u64-new prev-tx)
                            (atomic-u64-new act-slot)
                            (atomic-u64-new next-pid)
                            (atomic-u64-new cat-pid)
                            (atomic-u64-new cat-txid)
                            (atomic-u64-new fl-pid)
                            (atomic-u64-new fl-txid)
                            (atomic-u64-new 0)
                            (atomic-u64-new 0)
                            (atomic-u64-new 0)
                            (atomic-u64-new 1)
                            #t
                            read-only?
                            (cow-meta-atoms-new hdr)
                            (cow-meta-atoms-new anc)
                            (cow-etag-atoms-new (bytes-empty))
                            (atomic-u64-new dur-txid)
                            (atomic-u64-new 0)
                            (atomic-u64-new 0))))))))))

(define-fn (cow-pager-open [path : (Ref Bytes)] [cache-sets : u64]) -> CowPager
  #:effects (DiskIO Corrupt SqliteFormat)
  (cow-pager-open-ex path cache-sets #f))

(define-fn (cow-pager-read-only? [cp : (Ref CowPager)]) -> bool
  (field cp read-only))

(define-fn (cow-pager-current-meta-snapshot [cp : (Ref CowPager)]) -> CowMetaSnapshot
  (let ([hdr (let-view ([cm (field cp cur-meta)]) (cow-meta-atoms-load cm))]
        [anc (let-view ([am (field cp anc-meta)]) (cow-meta-atoms-load am))])
    (CowMetaSnapshot hdr
                     (atomic-load (field cp active-slot))
                     (atomic-load (field cp prev-txid))
                     anc)))

;; The newest published meta. With a `.shm`, the copy its last commit published there: never a
;; meta slot a writer is rewriting in place (`synchronous=NORMAL`), nor a meta a writer that
;; died before publishing left in a slot, whose pages the next writer reuses. Else (or if none
;; is published, see `cow-pager-open`), the newest valid meta slot, read via `FsPread`.
(define-fn (cow-pager-read-latest-meta-io [cp : (Ref CowPager)]) -> CowMetaSnapshot
  #:effects (DiskIO Corrupt FsPread)
  (let* ([fd  (field cp fd)]
         [shm (field cp shm)]
         [buf (bytes-zeroed 4096)])
    (if (!= shm 0)
        (if (= (sqlite-read-meta shm buf) 0)
            (let* ([h       (cow-meta-decode buf)]
                   [a       (cow-meta-decode-anchor buf)]
                   [pub-seq (sqlite_shm_commit_seq shm)])
              (if (<= (field h txid) pub-seq)
                  (let* ([pv   (field h prev-txid)]
                         [slot : u64 (if (= (sqlite_shm_meta_slot shm) 0) 0 1)])
                    (CowMetaSnapshot h slot pv a))
                  (cow-pread-latest-meta-capped-io fd pub-seq)))
            (cow-pread-latest-meta-capped-io fd (sqlite_shm_commit_seq shm)))
        (cow-pread-latest-meta-io fd))))

;; Directly `pread` pages 0 & 1 from disk (bypassing cache so cross-process commits are always visible).
(define-fn (cow-pager-read-latest-meta [cp : (Ref CowPager)]) -> CowMetaSnapshot
  #:effects (DiskIO Corrupt)
  (with-sqlite-os-fs
    (cow-pager-read-latest-meta-io cp)))

;; Synchronize local `CowPager` atomics from a verified cross-process `CowMetaSnapshot`.
(define-fn (cow-pager-sync-meta! [cp : (Ref CowPager)] [snap : (Ref CowMetaSnapshot)]) -> Unit
  (with-view ([hdr (field snap hdr)])
    (let* ([np0 (field hdr next-page-id)]
           [np  (if (< np0 2) 2 np0)])
      (atomic-store! (field cp active-slot) (field snap active-slot))
      (atomic-store! (field cp prev-txid) (field snap prev-txid))
      (atomic-store! (field cp next-page-id) np)
      (atomic-store! (field cp catalog-pid) (field hdr catalog-pid))
      (atomic-store! (field cp catalog-txid) (field hdr catalog-txid))
      (atomic-store! (field cp freelist-pid) (field hdr freelist-pid))
      (atomic-store! (field cp freelist-txid) (field hdr freelist-txid))
      (let-view ([cm (field cp cur-meta)])
        (cow-meta-atoms-store! cm hdr))
      (with-view ([a (field snap anchor)])
        (let-view ([am (field cp anc-meta)])
          (cow-meta-atoms-store! am a)))
      (atomic-store! (field cp txid) (field hdr txid)))))

;; ============================================================================
;; 2. Wait-Free Multi-Page Chain Read, Retirement & Epoch-Gated Allocation
;; ============================================================================

;; Parse a cached 4 KiB frame header without yet marking `verified = 1`: runs full
;; CRC32 verification on first disk load (`verified == 0`) and skips redundant CRC32
;; on verified RAM hits (`verified == 1`). Callers mark `verified = 1` ONLY after
;; validating `page-type` and `txid`, and invalidate corrupt pages from `PageCache`.
(define-fn (cow-parse-cached-frame-hdr-raw [pg : (Ref (Shared CachedPage))]) -> CowFrameHdr
  #:effects (Corrupt)
  (if (page-cache-verified? pg)
      (with-view ([d pg -> shared-deref data])
        (cow-frame-parse-header-verified d))
      (with-view ([d pg -> shared-deref data])
        (cow-frame-parse-header d))))

(define-fn (cow-parse-cached-frame-hdr [pg : (Ref (Shared CachedPage))]) -> CowFrameHdr
  #:effects (Corrupt)
  (let ([hdr (cow-parse-cached-frame-hdr-raw pg)])
    (unless (page-cache-verified? pg)
      (page-cache-mark-verified! pg))
    hdr))

;; Verify the head and any overflow pages through the versioned page cache.
;; The common single-page case lends the frame payload directly to the decoder.
;; Overflow chains are assembled into a contiguous buffer before decoding.
(define-fn (cow-pager-with-chain-io #:forall (R)
                                    [cp : (Ref CowPager)]
                                    [head-ref : u64]
                                    [expected-ver : u64]
                                    [type1 : u8]
                                    [type2 : u8]
                                    [k : (Fn ([pt : u8] [s : (Ref (Slice u8 n))] [n : u64]) -> R)]) -> R
  #:effects (PageDiskIO Corrupt FsPread)
  (let* ([node? (!= type1 type2)]
         [pid (cow-node-pid head-ref)]
         [fd (field cp fd)]
         [caches (cow-pager-get-caches cp)])
    (when (or (< pid 2) (and (not node?) (!= pid head-ref)))
      (perform Corrupt))
    (with-view ([cc caches -> shared-deref] [a cc -> ahead] [c cc -> pages])
      (match (page-cache-probe-ver! c pid expected-ver)
        [(SomeCachedPage pg)
         (cow-with-cached-frames-io #:types (R) c fd pg head-ref expected-ver type1 type2 k)]
        [(NoCachedPage)
         (let ([win (if (and node? (cow-node-single? head-ref) (> expected-ver 0)
                             (>= (page-cache-capacity c) 128))
                        (cow-prefetch-io cp a pid expected-ver)
                        (NoWindow))])
           (match win
             [(SomeWindow w) (cow-with-window #:types (R) w head-ref expected-ver type1 type2 k)]
             [(NoWindow)
              (let ([pg (page-cache-fill-io c fd pid expected-ver)])
                (cow-with-cached-frames-io #:types (R) c fd pg head-ref expected-ver type1 type2 k))]))]))))

(define-fn (cow-with-cached-frames-io #:forall (R)
                                      [c : (Ref PageCache)] [fd : i32] [pg0 : (Ref (Shared CachedPage))]
                                      [head-ref : u64] [expected-ver : u64] [type1 : u8] [type2 : u8]
                                      [k : (Fn ([pt : u8] [s : (Ref (Slice u8 n))] [n : u64]) -> R)]) -> R
  #:effects (PageDiskIO Corrupt FsPread)
  (let* ([node? (!= type1 type2)]
         [head-pid (cow-node-pid head-ref)]
         [hdr0      (handle
                      (cow-parse-cached-frame-hdr-raw pg0)
                      [(Corrupt)
                       (page-cache-invalidate! c head-pid)
                       (perform Corrupt)])]
         [pt0       (field hdr0 page-type)])
    (when (or (and (!= pt0 type1) (!= pt0 type2))
              (and node? (!= head-ref (cow-node-ref head-pid pt0 (= (field hdr0 next-pid) 0))))
              (and (> expected-ver 0) (!= (field hdr0 txid) expected-ver)))
      (page-cache-invalidate! c head-pid)
      (perform Corrupt))
    (unless (page-cache-verified? pg0)
      (page-cache-mark-verified! pg0))
    (let ([plen0 (zext u64 (field hdr0 payload-len))]
          [npid0 (field hdr0 next-pid)])
      (if (= npid0 0)
          (page-cache-with-slice #:types (R) pg0
            (lambda ([s : (Ref (Slice u8 n))] [n : u64])
              (unless (and (>= n 28) (<= plen0 (- n 28)))
                (perform Corrupt))
              (let-view ([payload (sub-slice s 28 plen0)])
                (k pt0 payload plen0))))
          (let ([out (bytes-with-cap 8192)])
            (with-view ([d pg0 -> shared-deref data])
              (cow-frame-append-payload! out d hdr0))
            (loop ([cur-pid : u64 npid0] [steps : u64 0]) #:invariant (<= steps 65536)
              (when (!= cur-pid 0)
                (when (>= steps 65536)
                  (perform Corrupt))
                (when (< cur-pid 2)
                  (perform Corrupt))
                (let* ([pg  (page-cache-get-ver-io c fd cur-pid expected-ver)]
                       [hdr (handle
                              (cow-parse-cached-frame-hdr-raw pg)
                              [(Corrupt)
                               (page-cache-invalidate! c cur-pid)
                               (perform Corrupt)])])
                  (when (or (!= (field hdr page-type) (COW_PT_OVERFLOW))
                            (and (> expected-ver 0) (!= (field hdr txid) expected-ver)))
                    (page-cache-invalidate! c cur-pid)
                    (perform Corrupt))
                  (unless (page-cache-verified? pg)
                    (page-cache-mark-verified! pg))
                  (with-view ([d pg -> shared-deref data])
                    (cow-frame-append-payload! out d hdr))
                  (recur (field hdr next-pid) (+ steps 1)))))
            (bytes-with-slice #:types (R) out
              (lambda ([s : (Ref (Slice u8 n))] [n : u64])
                (k pt0 s n))))))))

(define-fn (cow-pager-read-chain-into-io! [cp : (Ref CowPager)]
                                          [head-pid : u64]
                                          [expected-ver : u64]
                                          [type1 : u8]
                                          [type2 : u8]
                                          [out : (Mut Bytes)]) -> u8
  #:effects (PageDiskIO Corrupt FsPread)
  (cow-pager-with-chain-io #:types (u8) cp head-pid expected-ver type1 type2
    (lambda ([pt : u8] [s : (Ref (Slice u8 n))] [n : u64])
      (bytes-append-slice! out s n)
      pt)))

(define-fn (cow-pager-read-chain-io [cp : (Ref CowPager)]
                                    [head-pid : u64]
                                    [expected-ver : u64]
                                    [expected-type : u8]) -> Bytes
  #:effects (PageDiskIO Corrupt FsPread)
  (cow-pager-with-chain-io #:types (Bytes) cp head-pid expected-ver expected-type expected-type
    (lambda ([_pt : u8] [s : (Ref (Slice u8 n))] [n : u64])
      (bytes-from-slice s n))))

(define-fn (cow-pager-read-chain [cp : (Ref CowPager)]
                                 [head-pid : u64]
                                 [expected-ver : u64]
                                 [expected-type : u8]) -> Bytes
  #:effects (PageDiskIO Corrupt)
  (if (!= (field cp obj-store) 0)
      (cow-pager-read-chain-obj cp head-pid expected-ver expected-type)
      (with-sqlite-os-fs
        (cow-pager-read-chain-io cp head-pid expected-ver expected-type))))

;; Retirement runs under WRITER_LOCK. A previous reader can have cached
;; another incarnation of this pid, including an obsolete overflow link.
;; For an unversioned head read the current frame from disk. All subsequent
;; frames must be overflow pages at the head's version. On a bad link, leak
;; unverified space until VACUUM instead of freeing an unrelated live page.
(define-fn (cow-retired-frame-io [cp : (Ref CowPager)] [pid : u64] [ver : u64]) -> CowFrameHdr
  #:effects (FsPread)
  (handle
    (if (= ver 0)
        (let ([data (pread-page-4096-io (field cp fd) pid)])
          (cow-frame-parse-header data))
        (let* ([caches (cow-pager-get-caches cp)]
               [pg (with-view ([c caches -> shared-deref pages])
                     (page-cache-get-ver-io c (field cp fd) pid ver))])
          (handle (cow-parse-cached-frame-hdr pg)
            [(Corrupt)
             (with-view ([c caches -> shared-deref pages])
               (page-cache-invalidate! c pid))
             (perform Corrupt)])))
    [(PageDiskIO) (CowFrameHdr 0 0 0 0 0)]
    [(Corrupt)    (CowFrameHdr 0 0 0 0 0)]))

(define-fn (cow-pager-collect-chain-pids-io! [cp : (Ref CowPager)]
                                             [head-pid : u64]
                                             [out : (Mut (Vec u64))]) -> Unit
  #:effects (FsPread)
  (when (>= head-pid 2)
    (let ([version (cond [(= head-pid (cow-pager-catalog-pid cp)) (cow-pager-catalog-txid cp)]
                         [(= head-pid (cow-pager-freelist-pid cp)) (cow-pager-freelist-txid cp)]
                         [else 0])])
      (loop ([pid : u64 head-pid] [ver : u64 version] [steps : u64 0]) #:invariant (<= steps 65536)
        (when (and (>= pid 2) (< steps 65536))
          (let* ([hdr (cow-retired-frame-io cp pid ver)]
                 [txid (field hdr txid)]
                 [pt (field hdr page-type)])
            (when (and (> txid 0) (or (= ver 0) (= ver txid))
                       (if (= steps 0)
                           (and (> pt 0) (< pt (COW_PT_OVERFLOW)))
                           (= pt (COW_PT_OVERFLOW))))
              (vec-push! out pid)
              (recur (field hdr next-pid) txid (+ steps 1)))))))))

(define-fn (cow-pager-collect-chain-pids! [cp : (Ref CowPager)]
                                          [head-pid : u64]
                                          [out : (Mut (Vec u64))]) -> Unit
  (with-sqlite-os-fs
    (cow-pager-collect-chain-pids-io! cp head-pid out)))

;; Non-effectful helper so `vec-with-slice` on `CowFreedPage` specializes ONCE across all `DiskIO` handlers.
;; Entries with `retired-at == 0` are spare pages that already passed `< recycle-ceil` in a
;; previous commit and remain unconditionally reusable even if `recycle-ceil == 0`.
(define-fn (cow-alloc-partition-freelist! [entries : (Ref (Vec CowFreedPage))]
                                          [recycle-ceil : u64]
                                          [reusable : (Mut (Vec u64))]
                                          [kept : (Mut (Vec CowFreedPage))]) -> Unit
  (vec-with-slice #:types (CowFreedPage Unit) entries
    (lambda ([es : (Ref (Slice CowFreedPage n))] [n : u64])
      (for-index ([i n])
        (with-view ([e es -> (slice-at i)])
          (let ([pid (field e pid)]
                [ret (field e retired-at)])
            (when (>= pid 2)
              (if (or (= ret 0) (< ret recycle-ceil))
                  (vec-push! reusable pid)
                  (vec-push! kept (CowFreedPage pid ret))))))))))

(define-fn (cow-vec-u64-reverse! [v : (Mut (Vec u64))]) -> Unit
  (vec-with-mut-slice #:types (u64 Unit) v
    (lambda ([s : (Mut (Slice u64 n))] [n : u64])
      (let ([half (shr n 1)])
        (for-index ([i half])
          (let* ([j (-! (-! n i) 1)]
                 [p (slice-ref s i)])
            (slice-set! s i (slice-ref s j))
            (slice-set! s j p)))))))

(define-fn (cow-vec-u64-append-reversed! [dst : (Mut (Vec u64))] [src : (Ref (Vec u64))]) -> Unit
  (vec-with-slice #:types (u64 Unit) src
    (lambda ([s : (Ref (Slice u64 n))] [n : u64])
      (loop ([rem : u64 n]) #:invariant (<= rem n)
        (when (> rem 0)
          (let ([idx (-! rem 1)])
            (vec-push! dst (slice-ref s idx))
            (recur idx)))))))

(define-fn (cow-fl-chain-eligible? [pid : u64] [chain-min : u64] [recycle-ceil : u64]) -> bool
  #:inline always
  (and (>= pid 2)
       (or (= chain-min 0) (< chain-min recycle-ceil))))

(define-struct FlNextLink #:layout c
  [pid  : u64]
  [txid : u64])

;; Lazily refill `alloc.reusable` from V2 `front` (popping 1 block at a time in O(1))
;; or, if `front` has no eligible entries, reversing `back` in oldest-first order (O(1) amortized).
(define-fn (cow-alloc-refill-io! [cp : (Ref CowPager)] [alloc : (Mut CowPageAlloc)]) -> Unit
  #:effects (PageDiskIO FsPread)
  (let ([ceil (field alloc fl-recycle-ceil)])
    ;; 1. Pop from `front` until we get >= 1 reusable page or `front` is no longer eligible.
    (loop ([steps : u64 0]) #:invariant (<= steps 65536)
      (let ([rlen (let-view ([rv (field alloc reusable)]) (vec-len rv))]
            [fpid (field alloc fl-front-pid)]
            [fmin (field alloc fl-front-min)])
        (when (and (= rlen 0) (< steps 65536) (cow-fl-chain-eligible? fpid fmin ceil))
          (let ([ftx (field alloc fl-front-txid)])
            (handle
              (let* ([raw (cow-pager-read-chain-io cp fpid ftx (COW_PT_FREELIST))]
                     [blk (cow-freelist-v2-decode-block raw)]
                     [got (vec-new #:types (u64))])
                (let-view #:mut ([fc (field alloc fl-consumed)])
                  (vec-push! fc fpid))
                (set-field! alloc fl-front-pid (field blk next-pid))
                (set-field! alloc fl-front-txid (field blk next-txid))
                (set-field! alloc fl-front-min (field blk next-chain-min))
                (with-view ([es blk -> entries])
                  (let-view #:mut ([kf (field alloc kept-freelist)])
                    (cow-alloc-partition-freelist! es ceil got kf)))
                (let-view #:mut ([rv (field alloc reusable)])
                  (cow-vec-u64-append-reversed! rv got)))
              [(Corrupt)
               ;; Corrupt unverified block: stop walking front safely (leak until VACUUM).
               (set-field! alloc fl-front-pid 0)
               (set-field! alloc fl-front-txid 0)
               (set-field! alloc fl-front-min 0)])
            (recur (+ steps 1))))))
    ;; 2. If `reusable` is still empty and `back` has eligible entries, walk `back` and
    ;;    process blocks in reverse (oldest-first) order.
    (when (and (= (let-view ([rv (field alloc reusable)]) (vec-len rv)) 0)
               (cow-fl-chain-eligible? (field alloc fl-back-pid) (field alloc fl-back-min) ceil))
      (let ([blks (vec-new #:types (CowFreelistV2Block))]
            [start-pid (field alloc fl-back-pid)]
            [start-tx  (field alloc fl-back-txid)])
        (set-field! alloc fl-back-pid 0)
        (set-field! alloc fl-back-txid 0)
        (set-field! alloc fl-back-min 0)
        (loop ([bpid : u64 start-pid] [btx : u64 start-tx] [steps : u64 0])
          #:invariant (<= steps 65536)
          (when (and (>= bpid 2) (< steps 65536))
            (let ([next-pair
                   (handle
                     (let* ([raw (cow-pager-read-chain-io cp bpid btx (COW_PT_FREELIST))]
                            [blk (cow-freelist-v2-decode-block raw)]
                            [np  (field blk next-pid)]
                            [nt  (field blk next-txid)])
                       (let-view #:mut ([fc (field alloc fl-consumed)])
                         (vec-push! fc bpid))
                       (vec-push! blks blk)
                       (FlNextLink np nt))
                     [(Corrupt)
                      (FlNextLink 0 0)])])
              (recur (field next-pair pid) (field next-pair txid) (+ steps 1)))))
        (let ([got   (vec-new #:types (u64))]
              [nblks (vec-len blks)])
          (loop ([rem : u64 nblks]) #:invariant (<= rem nblks)
            (when (> rem 0)
              (match (vec-pop! blks)
                [(VecNone) (void)]
                [(VecSome blk)
                 (with-view ([es blk -> entries])
                   (let-view #:mut ([kf (field alloc kept-freelist)])
                     (cow-alloc-partition-freelist! es ceil got kf)))])
              (recur (- rem 1))))
          (let-view #:mut ([rv (field alloc reusable)])
            (cow-vec-u64-append-reversed! rv got)))))))

;; Begin a commit-time epoch-gated page allocator (caller MUST hold `WRITER_LOCK` when shared).
;; Partitions the on-disk freelist at `recycle-ceil = min(min_reader_snap, anchor)`, where the
;; anchor is the one the current meta names (`cp.anc-meta`). A page is listed as retired at
;; the first txid whose tree no longer uses it (for a freelist chain, the next physical flush,
;; see `cow-flush-freelist-v2!`), so reusing pages retired below the ceiling `c` keeps every tree
;; from `c - 1` on intact. After a power loss each slot holds a meta from `c - 1` on: the anchor
;; `c` was made durable by an fsync before a meta naming it was written, and that fsync also made
;; durable the metas written just before, `c - 1` and `c`; later metas name anchor `c` or newer.
;;
;; V2 chunked persistent-queue freelists read ONLY the 1-page V2 root here; sealed `front`/`back`
;; blocks are skipped in O(1) when pinned (`chain-min >= recycle-ceil`) and popped lazily when
;; reusable pages are actually needed. Legacy flat `COW_PT_FREELIST` chains are decoded and
;; upgraded seamlessly to V2 on the next physical commit.
(define-fn (cow-alloc-begin-io [cp : (Ref CowPager)]
                               [cur-txid : u64]
                               [prev-txid : u64]) -> CowPageAlloc
  #:effects (DiskIO FsPread)
  (let* ([fl-pid   (atomic-load (field cp freelist-pid))]
         [fl-txid  (atomic-load (field cp freelist-txid))]
         [np0      (atomic-load (field cp next-page-id))]
         [next-pid (if (< np0 2) 2 np0)]
         [shm      (field cp shm)]
         [min-reader (if (= shm 0) cur-txid (sqlite_shm_min_reader_snap shm cur-txid))]
         [anchor   (let-view ([am (field cp anc-meta)]) (field (cow-meta-atoms-load am) txid))]
         [_prev    prev-txid]
         [recycle-ceil (if (< min-reader anchor) min-reader anchor)]
         [alloc    (CowPageAlloc (vec-new #:types (u64))
                                 (vec-new #:types (CowFreedPage))
                                 next-pid 0 0 0 (bytes-empty) #f 0 0 0 (vec-new #:types (u64))
                                 recycle-ceil 0 0 0 0 0 0 (vec-new #:types (u64)))])
    (when (>= fl-pid 2)
      (handle
        (let ([raw (cow-pager-read-chain-io cp fl-pid fl-txid (COW_PT_FREELIST))])
          (if (cow-freelist-is-v2? raw)
              (let ([root (cow-freelist-v2-decode-root raw)])
                (let-view #:mut ([fc (field alloc fl-consumed)])
                  (vec-push! fc fl-pid))
                (set-field! alloc fl-front-pid (field root front-pid))
                (set-field! alloc fl-front-txid (field root front-txid))
                (set-field! alloc fl-front-min (field root front-chain-min))
                (set-field! alloc fl-back-pid (field root back-pid))
                (set-field! alloc fl-back-txid (field root back-txid))
                (set-field! alloc fl-back-min (field root back-chain-min))
                (with-view ([es root -> entries])
                  (let-view #:mut ([rv (field alloc reusable)]
                                   [kf (field alloc kept-freelist)])
                    (cow-alloc-partition-freelist! es recycle-ceil rv kf))))
              (let ([entries (cow-freelist-decode raw)])
                (let-view #:mut ([fc (field alloc fl-consumed)])
                  (cow-pager-collect-chain-pids-io! cp fl-pid fc))
                (let-view #:mut ([rv (field alloc reusable)]
                                 [kf (field alloc kept-freelist)])
                  (cow-alloc-partition-freelist! entries recycle-ceil rv kf)))))
        [(PageDiskIO) (perform DiskIO)]
        [(Corrupt)    (void)]))
    ;; A tree walk retires its pages in flush order. Pop them in that same
    ;; order so a later bulk load can reuse the original contiguous runs.
    (let-view #:mut ([rv (field alloc reusable)])
      (cow-vec-u64-reverse! rv))
    ;; If inline root entries yielded no reusable pages, refill 1 eligible block (or reverse back).
    (when (and (= (let-view ([rv (field alloc reusable)]) (vec-len rv)) 0)
               (or (cow-fl-chain-eligible? (field alloc fl-front-pid) (field alloc fl-front-min) recycle-ceil)
                   (cow-fl-chain-eligible? (field alloc fl-back-pid) (field alloc fl-back-min) recycle-ceil)))
      (handle
        (cow-alloc-refill-io! cp alloc)
        [(PageDiskIO) (perform DiskIO)]))
    alloc))

;; A VACUUM pass owns a contiguous, disjoint interval. Bound the second pass
;; by the start of the active copy, checking before any overlapping write.
(define-fn (cow-alloc-sequential [start : u64] [limit : u64]) -> CowPageAlloc
  (CowPageAlloc (vec-new #:types (u64)) (vec-new #:types (CowFreedPage))
                start 0 (if (= limit 0) #x8000000000000 (cow-min-u64 limit #x8000000000000))
                0 (bytes-with-cap 262144) #f 0 0 0 (vec-new #:types (u64))
                0 0 0 0 0 0 0 (vec-new #:types (u64))))

(define-fn (cow-mix36 [seed : u64]) -> u64
  #:ensures (<= result #x0000000FFFFFFFFF)
  (let* ([h1 (* (bitxor seed (shr seed 30)) #xBF58476D1CE4E5B9)]
         [h2 (* (bitxor h1 (shr h1 27)) #x94D049BB133111EB)]
         [h3 (bitxor h2 (shr h2 31))])
    (bitand h3 #x0000000FFFFFFFFF)))

;; Generate a collision-resistant 36-bit segment ID in `[1 .. 2^36-1]`.
;; Uses per-handle CSPRNG salt (`sqlite_obj_seg_salt`, OS CSPRNG across independent processes
;; and machines) combined with monotonic per-handle counter and commit seq via SplitMix64.
(define-fn (cow-make-obj-seg-id [cp : (Ref CowPager)] [seq : u64]) -> u64
  #:ensures (and (>= result 1) (<= result #x0000000FFFFFFFFF))
  (let* ([salt (sqlite_obj_seg_salt (field cp obj-store))]
         [step (atomic-fetch-add! (field cp synced-written) 1)]
         [raw  (cow-mix36 (bitxor salt
                                  (bitxor (* (+ step 1) #x9E3779B97F4A7C15)
                                          (* (+ seq 1) #xD1B54A32D192ED03))))])
    (if (= raw 0) 1 raw)))

(define-fn (cow-seg-list-contains? [segs : (Ref (Vec CowFreedPage))] [sid : u64]) -> bool
  (vec-with-slice #:types (CowFreedPage bool) segs
    (lambda ([es : (Ref (Slice CowFreedPage n))] [n : u64])
      (loop ([i : u64 0]) #:invariant (<= i n)
        (if (< i n)
            (if (= (with-view ([e es -> (slice-at i)]) (field e pid)) sid)
                #t
                (recur (+ i 1)))
            #f)))))

;; Begin an object-storage packed-segment allocator starting at sequence `next-seq` (>= 1).
;; All frames written during the commit pack into `alloc.pending` for ONE single S3 PUT.
(define-fn (cow-alloc-begin-object [cp : (Ref CowPager)] [next-seq : u64]) -> CowPageAlloc
  (let* ([sq  (if (= next-seq 0) 1 next-seq)]
         [sid (cow-make-obj-seg-id cp sq)])
    (CowPageAlloc (vec-new #:types (u64)) (vec-new #:types (CowFreedPage))
                  0 0 0 0 (bytes-with-cap 65536) #t sq sid 0 (vec-new #:types (u64))
                  0 0 0 0 0 0 0 (vec-new #:types (u64)))))

;; Same as `cow-alloc-begin-object`, ensuring the initial `seg_id` does not collide with
;; any existing segment recorded in `existing-segs`.
(define-fn (cow-alloc-begin-object-unique [cp : (Ref CowPager)]
                                          [next-seq : u64]
                                          [existing-segs : (Ref (Vec CowFreedPage))]) -> CowPageAlloc
  (let* ([sq  (if (= next-seq 0) 1 next-seq)]
         [sid (loop ([try : u64 0]) #:invariant (<= try 16)
                (let ([cand (cow-make-obj-seg-id cp (+ sq try))])
                  (if (or (>= try 15) (not (cow-seg-list-contains? existing-segs cand)))
                      cand
                      (recur (+ try 1)))))])
    (CowPageAlloc (vec-new #:types (u64)) (vec-new #:types (CowFreedPage))
                  0 0 0 0 (bytes-with-cap 65536) #t sq sid 0 (vec-new #:types (u64))
                  0 0 0 0 0 0 0 (vec-new #:types (u64)))))

(define-fn (cow-alloc-begin [cp : (Ref CowPager)]
                            [cur-txid : u64]
                            [prev-txid : u64]) -> CowPageAlloc
  #:effects (DiskIO)
  (with-sqlite-os-fs
    (cow-alloc-begin-io cp cur-txid prev-txid)))

;; Allocate one 4 KiB page ID: pops from `reusable` if non-empty, else bumps `next-pid`.
(define-fn (cow-alloc-page! [a : (Mut CowPageAlloc)]) -> u64
  (let ([popped (let-view #:mut ([rv (field a reusable)]) (vec-pop! rv))])
    (match popped
      [(VecSome pid)
       (set-field! a recycled-count (+ (field a recycled-count) 1))
       pid]
      [(VecNone)
       (let ([pid (field a next-pid)])
         (set-field! a next-pid (+ pid 1))
         pid)])))

;; Allocate one 4 KiB page ID, lazily refilling from V2 `front`/`back` freelist blocks if needed.
(define-fn (cow-alloc-page-io! [cp : (Ref CowPager)] [a : (Mut CowPageAlloc)]) -> u64
  #:effects (PageDiskIO FsPread)
  (when (and (not (field a is-object))
             (= (let-view ([rv (field a reusable)]) (vec-len rv)) 0))
    (let ([ceil (field a fl-recycle-ceil)])
      (when (or (cow-fl-chain-eligible? (field a fl-front-pid) (field a fl-front-min) ceil)
                (cow-fl-chain-eligible? (field a fl-back-pid) (field a fl-back-min) ceil))
        (cow-alloc-refill-io! cp a))))
  (cow-alloc-page! a))

(define-fn (cow-alloc-page-pager! [cp : (Ref CowPager)] [a : (Mut CowPageAlloc)]) -> u64
  #:effects (PageDiskIO)
  (when (and (not (field a is-object))
             (= (let-view ([rv (field a reusable)]) (vec-len rv)) 0))
    (let ([ceil (field a fl-recycle-ceil)])
      (when (or (cow-fl-chain-eligible? (field a fl-front-pid) (field a fl-front-min) ceil)
                (cow-fl-chain-eligible? (field a fl-back-pid) (field a fl-back-min) ceil))
        (with-sqlite-os-fs
          (cow-alloc-refill-io! cp a)))))
  (cow-alloc-page! a))

;; Write an arbitrary-length payload as a CRC32-verified 1-or-more-page CoW chain via `FsPwrite`,
;; populating both backing store and `PageCache`, returning the head `PageId`.
(define-fn (cow-pager-write-chain-io! [cp : (Ref CowPager)]
                                      [alloc : (Mut CowPageAlloc)]
                                      [page-type : u8]
                                      [txid : u64]
                                      [payload : (Ref Bytes)]) -> u64
  #:effects (PageDiskIO FsPread FsPwrite)
  (when (field cp read-only)
    (perform PageDiskIO))
  (let ([plen (bytes-len payload)])
    (if (<= plen 4064)
        (let* ([pid   (cow-alloc-page-io! cp alloc)]
               [frame (cow-frame-pack-page page-type txid 0 payload 0 plen)]
               [cc-sh (cow-pager-get-caches cp)])
          (with-view ([cc cc-sh -> shared-deref]
                      [c  cc -> (field pages)]
                      [bn cc -> (field bnodes)]
                      [kn cc -> (field kbnodes)])
            (page-cache-put-owned-io! c (field cp fd) pid txid frame)
            (node-cache-invalidate! bn pid)
            (node-cache-invalidate! kn pid))
          (cow-atomic-inc! (field cp pages-written))
          pid)
        (let* ([npages (cow-frame-pages-needed plen)]
               [pids   (vec-with-cap #:types (u64) npages)])
          (for-index ([_k npages])
            (vec-push! pids (cow-alloc-page-io! cp alloc)))
          (cow-pager-write-chain-at-io! cp pids page-type txid payload)))))

;; Write a single-frame (`<= 4064` B) payload at caller-chosen page `pid` with zero Vec allocation.
(define-fn (cow-pager-write-page-at-io! [cp : (Ref CowPager)]
                                        [pid : u64]
                                        [page-type : u8]
                                        [txid : u64]
                                        [payload : (Ref Bytes)]) -> Unit
  #:effects (PageDiskIO FsPwrite)
  (let ([plen (bytes-len payload)])
    (when (or (field cp read-only) (< pid 2) (> plen 4064))
      (perform PageDiskIO))
    (let* ([frame (cow-frame-pack-page page-type txid 0 payload 0 plen)]
           [cc-sh (cow-pager-get-caches cp)])
      (with-view ([cc cc-sh -> shared-deref]
                  [c  cc -> (field pages)]
                  [bn cc -> (field bnodes)]
                  [kn cc -> (field kbnodes)])
        (page-cache-put-owned-io! c (field cp fd) pid txid frame)
        (node-cache-invalidate! bn pid)
        (node-cache-invalidate! kn pid))
      (cow-atomic-inc! (field cp pages-written)))))

;; Write `payload` as a chain on the caller-chosen pages `pids` (one page per 4064-byte chunk:
;; `(vec-len pids)` must equal `(cow-frame-pages-needed (bytes-len payload))`), returning the head.
(define-fn (cow-pager-write-chain-at-io! [cp : (Ref CowPager)]
                                         [pids : (Ref (Vec u64))]
                                         [page-type : u8]
                                         [txid : u64]
                                         [payload : (Ref Bytes)]) -> u64
  #:effects (PageDiskIO FsPwrite)
  (when (field cp read-only)
    (perform PageDiskIO))
  (let* ([plen      (bytes-len payload)]
         [npages    (cow-frame-pages-needed plen)]
         [fd        (field cp fd)]
         [caches-sh (cow-pager-get-caches cp)])
    (when (!= (vec-len pids) npages)
      (perform PageDiskIO))
    (loop ([k : u64 0] [off : u64 0]) #:invariant (and (<= k npages) (<= off plen))
      (when (< k npages)
        (let* ([rem       (- plen off)]
               [chunk-len (cow-min-u64 rem 4064)]
               [pt        (if (= k 0) page-type (COW_PT_OVERFLOW))]
               [cur-pid   (cow-vec-u64-get pids k)]
               [next-pid  (if (< (+ k 1) npages) (cow-vec-u64-get pids (+ k 1)) 0)]
               [frame     (cow-frame-pack-page pt txid next-pid payload off chunk-len)])
          (with-view ([cc caches-sh -> shared-deref]
                      [c  cc -> (field pages)]
                      [bn cc -> (field bnodes)]
                      [kn cc -> (field kbnodes)])
            (page-cache-put-owned-io! c fd cur-pid txid frame)
            (node-cache-invalidate! bn cur-pid)
            (node-cache-invalidate! kn cur-pid))
          (cow-atomic-inc! (field cp pages-written))
          (recur (+ k 1) (+ off chunk-len)))))
    (cow-vec-u64-get pids 0)))

;; Upload packed object segment `seg-id` from `alloc.pending` via async PUT + `SuspendWait`.
;; Optionally warms `PageCache` for small segments (`<= 64` pages) so hot reads hit RAM immediately.
(define-fn (cow-pager-flush-object-seg! [cp : (Ref CowPager)]
                                        [alloc : (Mut CowPageAlloc)]
                                        [txid : u64]) -> u64
  #:effects (DiskIO CasConflict)
  (let ([npages (let-view ([buf (field alloc pending)]) (/ (bytes-len buf) 4096))])
    (when (> npages 0)
      (let ([seg-id (field alloc obj-seg-id)])
        (when (or (= seg-id 0) (> seg-id #x0000000FFFFFFFFF))
          (perform DiskIO))
        (let-view ([buf (field alloc pending)])
          (cow-obj-put-seg! cp seg-id buf))
        ;; Warm PageCache for small/medium commits so follow-up reads skip even the ring/disk cache.
        (when (and (<= npages 64) (< npages 65536))
          (let ([caches-sh (cow-pager-get-caches cp)])
            (with-view ([cc caches-sh -> shared-deref]
                        [c  cc -> (field pages)]
                        [buf (field alloc pending)])
              (let ([blen (bytes-len buf)])
                (loop ([k : u64 0]) #:invariant (<= k npages)
                  (when (< k npages)
                    (let ([off (*! k 4096)])
                      (when (and (<= off blen) (<= 4096 (- blen off)))
                        (let ([frame (bytes-substr buf off 4096)]
                              [pid   (obj-make-pid seg-id k)])
                          (page-cache-install-verified! c pid txid frame))))
                    (recur (+! k 1))))))))
        (let ([_w (atomic-fetch-add! (field cp pages-written) npages)])
          (void))
        (let-view #:mut ([segs (field alloc obj-segs)])
          (vec-push! segs seg-id))
        (let-view #:mut ([buf (field alloc pending)])
          (bytes-clear! buf))
        (let* ([next-sq (+ (field alloc obj-next-seq) 1)]
               [next-sid (cow-make-obj-seg-id cp next-sq)])
          (set-field! alloc obj-next-seq next-sq)
          (set-field! alloc obj-seg-id next-sid)
          (set-field! alloc obj-next-page 0))))
    (field alloc obj-next-seq)))

;; Pack an arbitrary-length payload into `alloc.pending` for object storage, spilling to a new
;; segment automatically if the current segment would exceed 65,536 pages (256 MiB).
(define-fn (cow-pager-stage-chain-object! [cp : (Ref CowPager)]
                                          [alloc : (Mut CowPageAlloc)]
                                          [page-type : u8]
                                          [txid : u64]
                                          [payload : (Ref Bytes)]) -> u64
  #:effects (PageDiskIO)
  (let ([np (cow-frame-pages-needed (bytes-len payload))])
    (when (or (= np 0) (>= np 65536))
      (perform PageDiskIO))
    (when (> (+ (field alloc obj-next-page) np) 65536)
      (handle
        (let ([_ns (cow-pager-flush-object-seg! cp alloc txid)]) (void))
        [(DiskIO) (perform PageDiskIO)]
        [(CasConflict) (perform PageDiskIO)]))
    (let ([seg-id (field alloc obj-seg-id)]
          [base   (field alloc obj-next-page)])
      (when (or (= seg-id 0) (> seg-id #x0000000FFFFFFFFF) (>= base 65536) (> (+ base np) 65536))
        (perform PageDiskIO))
      (let ([head (obj-make-pid seg-id base)])
        (loop ([k : u64 0]) #:invariant (<= k np)
          (when (< k np)
            (time-slice-tick!)
            (let* ([pt  (if (= k 0) page-type (COW_PT_OVERFLOW))]
                   [nxt (if (< (+ k 1) np)
                            (let ([np-idx (+ base (+ k 1))])
                              (if (< np-idx 65536) (obj-make-pid seg-id np-idx) 0))
                            0)])
              (let-view #:mut ([buf (field alloc pending)])
                (cow-frame-append-page! buf pt txid nxt payload (* k 4064) 4064))
              (recur (+! k 1)))))
        (set-field! alloc obj-next-page (+ base np))
        head))))

(define-fn (cow-pager-write-chain! [cp : (Ref CowPager)]
                                   [alloc : (Mut CowPageAlloc)]
                                   [page-type : u8]
                                   [txid : u64]
                                   [payload : (Ref Bytes)]) -> u64
  #:effects (PageDiskIO)
  (if (field alloc is-object)
      (cow-pager-stage-chain-object! cp alloc page-type txid payload)
      (with-sqlite-os-fs
        (cow-pager-write-chain-io! cp alloc page-type txid payload))))

(define-fn (cow-pager-write-chain-at! [cp : (Ref CowPager)]
                                      [pids : (Ref (Vec u64))]
                                      [page-type : u8]
                                      [txid : u64]
                                      [payload : (Ref Bytes)]) -> u64
  #:effects (PageDiskIO)
  (with-sqlite-os-fs
    (cow-pager-write-chain-at-io! cp pids page-type txid payload)))

(define-fn (cow-pager-write-page-at! [cp : (Ref CowPager)]
                                     [pid : u64]
                                     [page-type : u8]
                                     [txid : u64]
                                     [payload : (Ref Bytes)]) -> Unit
  #:effects (PageDiskIO)
  (with-sqlite-os-fs
    (cow-pager-write-page-at-io! cp pid page-type txid payload)))

;; Flush a contiguous run of individually checksummed frames. It can be a
;; new append, a run of epoch-safe recycled pages, or a VACUUM relocation.
;; Keep streaming writes out of the cache to avoid displacing hot pages.
;; No-op in object mode (`cow-pager-flush-object-seg!` uploads the whole commit as ONE PUT).
(define-fn (cow-pager-drain! [cp : (Ref CowPager)] [alloc : (Mut CowPageAlloc)]) -> Unit
  #:effects (PageDiskIO)
  (when (field cp read-only)
    (perform PageDiskIO))
  (unless (field alloc is-object)
    (let ([end (field alloc pending-end)])
      (let-view #:mut ([buf (field alloc pending)])
        (let ([npages (/ (bytes-len buf) 4096)])
          (when (> npages 0)
            (when (or (> end #x8000000000000) (> npages end) (< (- end npages) 2))
              (perform PageDiskIO))
            (let ([start (-! end npages)])
              (handle
                (with-sqlite-os-fs
                  (cow-pwrite-all-io! (field cp fd) buf (*! start 4096)))
                [(DiskIO) (perform PageDiskIO)])
              (let ([cc-sh (cow-pager-get-caches cp)])
                (with-view ([cc cc-sh -> shared-deref]
                            [bn cc -> (field bnodes)]
                            [kn cc -> (field kbnodes)])
                  (for-index ([k npages])
                    (let ([p (+ start k)])
                      (node-cache-invalidate! bn p)
                      (node-cache-invalidate! kn p))))))
            (let ([_w (atomic-fetch-add! (field cp pages-written) npages #:order relaxed)])
              (bytes-clear! buf))))))))

;; Keep short commits on the direct write-through path. On larger commits
;; and VACUUM, pack up to 64 adjacent frames. Use the real allocated pid for
;; every link, even when a chain straddles a gap or a batch boundary.
(define-fn (cow-pager-stage-chain! [cp : (Ref CowPager)]
                                   [alloc : (Mut CowPageAlloc)]
                                   [page-type : u8]
                                   [txid : u64]
                                   [payload : (Ref Bytes)]) -> u64
  #:effects (PageDiskIO)
  (if (field alloc is-object)
      (cow-pager-stage-chain-object! cp alloc page-type txid payload)
      (let ([limit (field alloc end-exclusive)]
            [start (field alloc next-pid)])
        (if (and (= limit 0) (< (field alloc recycled-count) 8)
                 (< start (+ (cow-pager-next-page-id cp) 8)))
            (cow-pager-write-chain! cp alloc page-type txid payload)
            (let ([np (cow-frame-pages-needed (bytes-len payload))])
              ;; VACUUM owns a disjoint interval. Check the complete chain before
              ;; the first allocation, so a failed relocation cannot cross it.
              (when (and (!= limit 0) (or (< start 2) (> start limit) (> np (- limit start))))
                (perform PageDiskIO))
              (let ([head (cow-alloc-page-pager! cp alloc)])
                (loop ([k : u64 0] [pid : u64 head]) #:invariant (<= k np)
                  (when (< k np)
                    (when (or (< pid 2) (>= pid #x8000000000000))
                      (perform PageDiskIO))
                    (unless (= pid (field alloc pending-end))
                      (cow-pager-drain! cp alloc))
                    (let* ([pt  (if (= k 0) page-type (COW_PT_OVERFLOW))]
                           [nxt (if (< (+ k 1) np) (cow-alloc-page-pager! cp alloc) 0)])
                      (let-view #:mut ([buf (field alloc pending)])
                        (cow-frame-append-page! buf pt txid nxt payload (* k 4064) 4064))
                      (set-field! alloc pending-end (+! pid 1))
                      (when (let-view ([buf (field alloc pending)]) (>= (bytes-len buf) 262144))
                        (cow-pager-drain! cp alloc))
                      (recur (+! k 1) nxt))))
                head))))))

;; Return a tree reference. The physical writer and cache use raw pids.
(define-fn (cow-pager-stage-node! [cp : (Ref CowPager)] [alloc : (Mut CowPageAlloc)]
                                  [pt : u8] [txid : u64] [data : (Ref Bytes)]) -> u64
  #:effects (PageDiskIO)
  (let ([pid (cow-pager-stage-chain! cp alloc pt txid data)])
    (cow-node-ref pid pt (<= (bytes-len data) 4064))))

;; ============================================================================
;; 3. Node Loading, Catalog Loading & Durable Dual-Meta Commit Publication
;; ============================================================================

(define-union OptCowWindow
  (NoWindow)
  (SomeWindow [buf : (Shared CowWindow)]))

;; Only consecutive misses for single-frame nodes initiate read-ahead.
;; Retain the buffer before leaving the epoch, never hold an epoch across
;; I/O, and only request frames below the pager's published high water mark.
(define-fn (cow-prefetch-io [cp : (Ref CowPager)] [a : (Ref CowReadAhead)]
                            [pid : u64] [txid : u64]) -> OptCowWindow
  #:effects (FsPread)
  #:requires (<= pid #x000FFFFFFFFFFFFF)
  (let ([hit
         (with-epoch
           (let ([p (epoch-load (field a window))])
             (with-view ([w p -> shared-deref] [buf w -> data])
               (if (and (= txid (field w txid)) (>= pid (field w start))
                        (< (- pid (field w start)) (/ (bytes-len buf) 4096)))
                   (SomeWindow (retain p))
                   (NoWindow)))))])
    (match hit
      [(SomeWindow p) (SomeWindow p)]
      [(NoWindow)
       (let* ([seq? (= (atomic-load (field a next-pid) #:order relaxed) pid)]
              [end (cow-pager-next-page-id cp)]
              [rem (if (< pid end) (- end pid) 0)])
         (atomic-store! (field a next-pid) (+! pid 1) #:order relaxed)
         (if (and seq? (>= rem 2) (< pid #x0007FFFFFFFFFFF8))
             (let ([n (cow-min-u64 rem 7)])
               (cow-fill-window-io a (field cp fd) pid txid n))
             (NoWindow)))])))

(define-fn (cow-fill-window-io [a : (Ref CowReadAhead)] [fd : i32]
                               [pid : u64] [txid : u64] [count : u64]) -> OptCowWindow
  #:effects (FsPread)
  #:requires (and (<= pid #x000FFFFFFFFFFFFF) (<= count 7))
  (let* ([size (*! 4096 count)]
         [buf (bytes-zeroed size)]
         [got (bytes-with-mut-slice #:types (i64) buf
                (lambda ([s : (Mut (Slice u8 n))] [n : u64])
                  (perform FsPread fd s n (*! 4096 pid))))])
    ;; If speculative I/O was short, retry only the requested page via the
    ;; normal cache path. Never expose bytes that the read did not fill.
    (if (or (< got 0) (!= (zext u64 got) size))
        (NoWindow)
        (let* ([p (share (CowWindow txid pid buf))]
               [old (atomic-shared-swap! (field a window) (shared-clone p))])
          (epoch-retire old)
          (atomic-store! (field a next-pid) (+! pid count) #:order relaxed)
          (SomeWindow p)))))

;; Lend a checked frame directly to the node decoder. The decoded node is
;; cached as usual. Installing a second copy of a streaming page in the raw
;; page cache would evict hot random-access pages.
(define-fn (cow-with-window #:forall (R)
                            [p : (Ref (Shared CowWindow))] [r : u64] [txid : u64]
                            [leaf : u8] [internal : u8]
                            [k : (Fn ([pt : u8] [s : (Ref (Slice u8 n))] [n : u64]) -> R)]) -> R
  #:effects (Corrupt)
  (let ([pid (cow-node-pid r)])
    (with-view ([w p -> shared-deref] [buf w -> data])
      (let* ([start (field w start)]
             [delta (if (>= pid start) (-! pid start) (perform Corrupt))]
             [off (if (< delta 7) (*! 4096 delta) (perform Corrupt))]
             [crc (bytes-crc32-range buf off 4092)])
        (bytes-with-slice #:types (R) buf
          (lambda ([s : (Ref (Slice u8 n))] [n : u64])
            (unless (and (<= off n) (<= 4096 (- n off)))
              (perform Corrupt))
            (with-view ([frame (sub-slice s off 4096)])
              (let* ([hdr (cow-frame-parse-header-slice frame 4096 crc)]
                     [pt (field hdr page-type)]
                     [len (zext u64 (field hdr payload-len))])
                (unless (and (= txid (field hdr txid)) (= 0 (field hdr next-pid))
                             (or (= pt leaf) (= pt internal))
                             (= r (cow-node-ref pid pt #t)) (<= len 4064))
                  (perform Corrupt))
                (let-view ([payload (sub-slice frame 28 len)])
                  (k pt payload len))))))))))

;; Load & materialize a primary B+Tree node (`BLeaf` or lazy `BInternal`) from `(pid, txid)`.
;; Fast path hits `CowCaches.bnodes` under `with-epoch` with ZERO `retain(CowCaches)`,
;; ZERO `malloc`, ZERO decode, and ZERO `free`!
(define-fn (cow-pager-load-bnode-io [cp : (Ref CowPager)]
                                    [pid : u64]
                                    [txid : u64]) -> (Shared BNode)
  #:effects (PageDiskIO Corrupt FsPread)
  (let* ([cacheable? (cow-node-single? pid)]
         [hit : (OptNodeVal BNode)
              (if cacheable?
                  (with-epoch
                    (let ([cc-ref (epoch-load (field cp caches-ptr))])
                      (with-view ([cc cc-ref -> shared-deref]
                                  [bn cc -> (field bnodes)])
                        (node-cache-get bn pid txid))))
                  (NoNodeVal))])
    (match hit
      [(SomeNodeVal node) node]
      [(NoNodeVal)
       (let ([node (handle
                      (cow-pager-with-chain-io #:types ((Shared BNode)) cp pid txid
                        (COW_PT_BLEAF) (COW_PT_BINTERNAL)
                        (lambda ([pt : u8] [s : (Ref (Slice u8 n))] [n : u64])
                          (if (= pt (COW_PT_BLEAF))
                              (bnode-from-cow-leaf (cow-bleaf-decode-slice s n) pid txid)
                              (bnode-from-cow-internal (cow-binternal-decode-slice s n) pid txid))))
                      [(Corrupt)
                       (let ([caches-sh (cow-pager-get-caches cp)])
                         (with-view ([cc caches-sh -> shared-deref]
                                     [c  cc -> (field pages)]
                                     [bn cc -> (field bnodes)]
                                     [kn cc -> (field kbnodes)]
                                     [a  cc -> ahead])
                           (cow-ahead-clear! a)
                           (page-cache-invalidate! c (cow-node-pid pid))
                           (node-cache-invalidate! bn pid)
                           (node-cache-invalidate! kn pid)))
                       (perform Corrupt)])])
         (with-epoch
           (let ([cc-ref (epoch-load (field cp caches-ptr))])
             (with-view ([cc cc-ref -> shared-deref]
                         [bn cc -> (field bnodes)]
                         [kn cc -> (field kbnodes)])
               (node-cache-invalidate! kn pid)
               (if cacheable?
                   (node-cache-put! bn pid txid (shared-clone node))
                   (node-cache-invalidate! bn pid)))))
         node)])))

(define-view (cow-pager-with-bnodes [cp : (Ref CowPager)])
  -> ([bn : (Ref (NodeCache BNode))])
  #:no-suspend
  (with-epoch
    (let ([cc-ref (epoch-load (field cp caches-ptr))])
      (with-view ([cc cc-ref -> shared-deref]
                  [bn cc -> (field bnodes)])
        (yield bn)))))

(define-view (cow-pager-with-kbnodes [cp : (Ref CowPager)])
  -> ([kn : (Ref (NodeCache KBNode))])
  #:no-suspend
  (with-epoch
    (let ([cc-ref (epoch-load (field cp caches-ptr))])
      (with-view ([cc cc-ref -> shared-deref]
                  [kn cc -> (field kbnodes)])
        (yield kn)))))

(define-view (cow-pager-with-caches [cp : (Ref CowPager)])
  -> ([bn : (Ref (NodeCache BNode))] [kn : (Ref (NodeCache KBNode))])
  #:no-suspend
  (with-epoch
    (let ([cc-ref (epoch-load (field cp caches-ptr))])
      (with-view ([cc cc-ref -> shared-deref]
                  [bn cc -> (field bnodes)]
                  [kn cc -> (field kbnodes)])
        (yield bn kn)))))

(define-fn (cow-pager-load-bnode-posix [cp : (Ref CowPager)]
                                       [pid : u64]
                                       [txid : u64]) -> (Shared BNode)
  #:effects (PageDiskIO Corrupt)
  (with-sqlite-os-fs
    (cow-pager-load-bnode-io cp pid txid)))

(define-fn (cow-pager-load-bnode [cp : (Ref CowPager)]
                                 [pid : u64]
                                 [txid : u64]) -> (Shared BNode)
  #:effects (PageDiskIO Corrupt)
  (if (!= (field cp obj-store) 0)
      (cow-pager-load-bnode-obj cp pid txid)
      (cow-pager-load-bnode-posix cp pid txid)))

;; Load & materialize a secondary KB+Tree node (`KBLeaf` or lazy `KBInternal`) from `(pid, txid)`.
;; Fast path hits `CowCaches.kbnodes` under `with-epoch` with ZERO `retain(CowCaches)`!
(define-fn (cow-pager-load-kbnode-io [cp : (Ref CowPager)]
                                     [pid : u64]
                                     [txid : u64]) -> (Shared KBNode)
  #:effects (PageDiskIO Corrupt FsPread)
  (let* ([cacheable? (cow-node-single? pid)]
         [hit : (OptNodeVal KBNode)
              (if cacheable?
                  (with-epoch
                    (let ([cc-ref (epoch-load (field cp caches-ptr))])
                      (with-view ([cc cc-ref -> shared-deref]
                                  [kn cc -> (field kbnodes)])
                        (node-cache-get kn pid txid))))
                  (NoNodeVal))])
    (match hit
      [(SomeNodeVal node) node]
      [(NoNodeVal)
       (let ([node (handle
                      (cow-pager-with-chain-io #:types ((Shared KBNode)) cp pid txid
                        (COW_PT_KBLEAF) (COW_PT_KBINTERNAL)
                        (lambda ([pt : u8] [s : (Ref (Slice u8 n))] [n : u64])
                          (if (= pt (COW_PT_KBLEAF))
                              (kbnode-from-cow-leaf (cow-kbleaf-decode-slice s n) pid txid)
                              (kbnode-from-cow-internal (cow-kbinternal-decode-slice s n) pid txid))))
                      [(Corrupt)
                       (let ([caches-sh (cow-pager-get-caches cp)])
                         (with-view ([cc caches-sh -> shared-deref]
                                     [c  cc -> (field pages)]
                                     [bn cc -> (field bnodes)]
                                     [kn cc -> (field kbnodes)]
                                     [a  cc -> ahead])
                           (cow-ahead-clear! a)
                           (page-cache-invalidate! c (cow-node-pid pid))
                           (node-cache-invalidate! bn pid)
                           (node-cache-invalidate! kn pid)))
                       (perform Corrupt)])])
         (with-epoch
           (let ([cc-ref (epoch-load (field cp caches-ptr))])
             (with-view ([cc cc-ref -> shared-deref]
                         [bn cc -> (field bnodes)]
                         [kn cc -> (field kbnodes)])
               (node-cache-invalidate! bn pid)
               (if cacheable?
                   (node-cache-put! kn pid txid (shared-clone node))
                   (node-cache-invalidate! kn pid)))))
         node)])))

(define-fn (cow-pager-load-kbnode-posix [cp : (Ref CowPager)]
                                        [pid : u64]
                                        [txid : u64]) -> (Shared KBNode)
  #:effects (PageDiskIO Corrupt)
  (with-sqlite-os-fs
    (cow-pager-load-kbnode-io cp pid txid)))

(define-fn (cow-pager-load-kbnode [cp : (Ref CowPager)]
                                  [pid : u64]
                                  [txid : u64]) -> (Shared KBNode)
  #:effects (PageDiskIO Corrupt)
  (if (!= (field cp obj-store) 0)
      (cow-pager-load-kbnode-obj cp pid txid)
      (cow-pager-load-kbnode-posix cp pid txid)))

;; Load `CowCatalogData` from `(cat-pid, cat-txid)` (returns empty catalog when `cat-pid < 2`).
(define-fn (cow-pager-load-catalog-io [cp : (Ref CowPager)]
                                      [cat-pid : u64]
                                      [cat-txid : u64]) -> CowCatalogData
  #:effects (PageDiskIO Corrupt FsPread)
  (if (< cat-pid 2)
      (CowCatalogData 0 0 (vec-new #:types (CowCatalogTable)) (vec-new #:types (CowCatalogIndex)))
      (let ([raw (cow-pager-read-chain-io cp cat-pid cat-txid (COW_PT_CATALOG))])
        (cow-catalog-decode raw))))

(define-fn (cow-pager-load-catalog [cp : (Ref CowPager)]
                                   [cat-pid : u64]
                                   [cat-txid : u64]) -> CowCatalogData
  #:effects (PageDiskIO Corrupt)
  (if (!= (field cp obj-store) 0)
      (cow-pager-load-catalog-obj cp cat-pid cat-txid)
      (with-sqlite-os-fs
        (cow-pager-load-catalog-io cp cat-pid cat-txid))))

;; `synchronous=NORMAL` fsyncs once the pages written since the last fsync reach this count
;; (compare SQLite's WAL auto-checkpoint at 1000 pages). Until then, pages freed by those
;; commits are not reused, so the file and the freelist (rewritten by every commit) can grow by
;; about this many pages; 256 keeps the freelist chain to a page or two.
(define-fn (COW_NORMAL_SYNC_PAGES) -> u64
  256)

;; Newest published txid known durable with its pages: an fsync followed its writes.
(define-fn (cow-pager-durable [cp : (Ref CowPager)]) -> u64
  (let ([shm (field cp shm)])
    (if (= shm 0)
        (atomic-load (field cp durable-txid))
        (sqlite_shm_durable_txid shm))))

;; After an fsync: `txid` (published) is durable.
(define-fn (cow-pager-note-durable! [cp : (Ref CowPager)] [txid : u64]) -> Unit
  (when (> txid (atomic-load (field cp durable-txid)))
    (atomic-store! (field cp durable-txid) txid))
  (let ([shm (field cp shm)])
    (when (!= shm 0)
      (sqlite_shm_note_durable shm txid))))

;; Swappable `Fs*`-effectful dual-meta commit publication. The pages of the commit are already
;; written. Each meta carries an anchor (cow-format.rkt), a meta known durable with its pages.
;; When the current meta is durable it is the anchor, and the new meta goes to the other slot.
;; Otherwise the new meta names the current meta's anchor, which the other slot holds, and
;; replaces the current meta in its slot (other processes load published metas from `.shm`,
;; never from a slot, see `cow-pager-read-latest-meta-io`).
;;
;; Durable form (`relaxed?` = #f; VACUUM, tests): fsync, write the meta self-anchored, fsync.
;; Commit form (`relaxed?` = #t), by `PRAGMA synchronous`:
;;   FULL/EXTRA (2, 3): write the meta, then ONE fsync. If power is lost before it completes,
;;     open finds the missing pages and restores the anchor.
;;   NORMAL (1): no fsync, like SQLite's WAL + NORMAL: a power loss can undo the commits since
;;     the last fsync, never corrupt. One fsync before the meta write once
;;     `COW_NORMAL_SYNC_PAGES` pages are unsynced, and one at close.
;;   OFF (0): no fsync at all.
;; The anchor is the current meta when it is known durable (`cow-pager-durable`), else the
;; current meta's own anchor. That state is shared through `.shm` and only names published
;; txids, so a writer that dies after its meta write, before publishing, made the same slot
;; choice as the next writer, whose meta then replaces the dead one.
;; Staged dual-meta publication: disk write + optional fsync succeeded, ready to publish
;; to in-memory `CowPager` and `.shm` AFTER the caller swaps `DbEngine.root-ptr`.
(define-struct CowStagedMeta #:layout c
  [ok         : bool]
  [next-slot  : u64]
  [post-sync  : bool]
  [hdr        : CowMetaHdr]
  [anc        : CowMetaHdr]
  [meta-bytes : Bytes])

(define-fn (cow-staged-meta-empty) -> CowStagedMeta
  (let ([z (CowMetaHdr 0 0 0 0 0 0 0 0 0 0 0 (bytes-empty))])
    (CowStagedMeta #f 0 #f (cow-meta-hdr-copy z) z (bytes-empty))))

;; Infallible second half of dual-meta publication: updates `CowPager` metadata and
;; publishes to `.shm`. Call ONLY AFTER swapping `DbEngine.root-ptr` so same-process
;; readers never observe `shm.commit_seq > db-engine-commit-seq(eng)`.
(define-fn (cow-pager-finish-publish! [cp : (Ref CowPager)]
                                      [staged : (Ref CowStagedMeta)]) -> Unit
  (when (field staged ok)
    (let ([mode (atomic-load (field cp sync-mode))]
          [next-slot (field staged next-slot)]
          [post-sync (field staged post-sync)])
      (with-view ([new-hdr (field staged hdr)]
                  [anc     (field staged anc)]
                  [mb      (field staged meta-bytes)])
        (let ([new-txid (field new-hdr txid)])
          (let-view ([am (field cp anc-meta)])
            (cow-meta-atoms-store! am anc))
          (let-view ([cm (field cp cur-meta)])
            (cow-meta-atoms-store! cm new-hdr))
          (atomic-store! (field cp active-slot) next-slot)
          (atomic-store! (field cp prev-txid) (field new-hdr prev-txid))
          (atomic-store! (field cp next-page-id) (field new-hdr next-page-id))
          (atomic-store! (field cp catalog-pid) (field new-hdr catalog-pid))
          (atomic-store! (field cp catalog-txid) (field new-hdr catalog-txid))
          (atomic-store! (field cp freelist-pid) (field new-hdr freelist-pid))
          (atomic-store! (field cp freelist-txid) (field new-hdr freelist-txid))
          (atomic-store! (field cp txid) new-txid)
          (let ([s (field cp shm)])
            (when (!= s 0)
              ;; Other processes load the published meta from `.shm` (see
              ;; `cow-pager-read-latest-meta-io`), including the delta and checksum.
              (sqlite-publish-meta s mb)
              (sqlite_shm_publish s
                                  new-txid
                                  next-slot
                                  (field new-hdr next-rowid)
                                  (field new-hdr next-table-epoch)
                                  (field new-hdr next-index-epoch))))
          ;; Only once published and actually fsynced (never in synchronous=OFF mode 0).
          (when (and post-sync (!= mode 0))
            (cow-pager-note-durable! cp new-txid)))))))

;; Fallible first half of dual-meta publication: writes + syncs alternating meta page on disk
;; without yet updating `cp.txid` or `.shm`.
(define-fn (cow-pager-stage-meta-io! [cp : (Ref CowPager)]
                                     [new-hdr : (Ref CowMetaHdr)]
                                     [relaxed? : bool]) -> CowStagedMeta
  #:effects (DiskIO FsPwrite FsFsync)
  (when (field cp read-only)
    (perform DiskIO))
  (let* ([fd       (field cp fd)]
         [mode     (atomic-load (field cp sync-mode))]
         [cur      (atomic-load (field cp txid))]
         [written  (atomic-load (field cp pages-written))]
         [unsynced (- written (cow-min-u64 written (atomic-load (field cp synced-written))))]
         [pre-sync (or (not relaxed?)
                       (and (= mode 1) (>= unsynced (COW_NORMAL_SYNC_PAGES))))])
    (when pre-sync
      (when (< (perform FsFsync fd) 0)
        (perform DiskIO))
      (when (!= mode 0)
        (cow-atomic-inc! (field cp fsync-count)))
      (cow-pager-note-durable! cp cur)
      (atomic-store! (field cp synced-written) written))
    (let* ([shm        (field cp shm)]
           ;; The published slot, which every writer agrees on (a close may have copied the
           ;; current meta into the other slot, see `cow-pager-finalize-meta!`).
           [cur-slot   : u64 (if (= shm 0)
                                 (atomic-load (field cp active-slot))
                                 (if (= (sqlite_shm_meta_slot shm) 0) 0 1))]
           ;; Durable after the fsync above, whatever `.shm` says (it may be gone).
           [cur-ok     (or pre-sync (>= (cow-pager-durable cp) cur))]
           ;; The other slot holds the anchor while the current meta is not durable: write in
           ;; place then, so one slot always holds a durable meta (two unsynced writes to
           ;; both slots could both be torn by a power loss).
           [next-slot  : u64 (if cur-ok (if (= cur-slot 0) 1 0) cur-slot)]
           [anc : CowMetaHdr
                (if (not relaxed?)
                    (cow-meta-hdr-copy new-hdr)
                    (if cur-ok
                        (let-view ([cm (field cp cur-meta)]) (cow-meta-atoms-load cm))
                        (let-view ([am (field cp anc-meta)]) (cow-meta-atoms-load am))))]
           [meta-bytes (cow-meta-encode-anchored new-hdr anc)]
           [post-sync  (or (not relaxed?) (!= mode 1))])
      (when (!= (bytes-len meta-bytes) 4096) (perform DiskIO))
      (cow-pwrite-all-io! fd meta-bytes (* next-slot 4096))
      (if post-sync
          (begin
            (when (< (perform FsFsync fd) 0)
              ;; Best-effort invalidate/restore the uncommitted meta slot before failing
              ;; so another process or reopen cannot recover a rolled-back commit from page cache.
              (let ([revert-bytes
                     (if (= next-slot cur-slot)
                         (let ([prev-cur (let-view ([cm (field cp cur-meta)])
                                           (cow-meta-atoms-load cm))])
                           (cow-meta-encode-anchored prev-cur anc))
                         (cow-bytes-zeroed-4096))])
                (handle
                  (cow-pwrite-all-io! fd revert-bytes (* next-slot 4096))
                  [(DiskIO) (void)]))
              (perform DiskIO))
            (when (!= mode 0)
              (cow-atomic-inc! (field cp fsync-count)))
            (atomic-store! (field cp synced-written) (atomic-load (field cp pages-written)))
            (let-view ([g (field cp io-guard)])
              (atomic-store! (field g meta-unsynced) 0)))
          (let-view ([g (field cp io-guard)])
            (atomic-store! (field g meta-unsynced) mode)))
      (CowStagedMeta #t next-slot post-sync (cow-meta-hdr-copy new-hdr) anc meta-bytes))))

(define-fn (cow-pager-publish-meta-io! [cp : (Ref CowPager)]
                                       [new-hdr : (Ref CowMetaHdr)]
                                       [relaxed? : bool]) -> Unit
  #:effects (DiskIO FsPwrite FsFsync)
  (let ([staged (cow-pager-stage-meta-io! cp new-hdr relaxed?)])
    (cow-pager-finish-publish! cp staged)))

(define-fn (cow-pager-stage-meta! [cp : (Ref CowPager)]
                                  [new-hdr : (Ref CowMetaHdr)]) -> CowStagedMeta
  #:effects (DiskIO)
  (let ([mode (trunc i32 (atomic-load (field cp sync-mode)))])
    (handle
      (cow-pager-stage-meta-io! cp new-hdr #f)
      [(FsPwrite f buf n off) (sqlite_io_pwrite f buf n off)]
      [(FsFsync f)            (sqlite_io_sync f mode)])))

(define-fn (cow-pager-stage-meta-commit! [cp : (Ref CowPager)]
                                         [new-hdr : (Ref CowMetaHdr)]) -> CowStagedMeta
  #:effects (DiskIO)
  (let ([mode (trunc i32 (atomic-load (field cp sync-mode)))])
    (handle
      (cow-pager-stage-meta-io! cp new-hdr #t)
      [(FsPwrite f buf n off) (sqlite_io_pwrite f buf n off)]
      [(FsFsync f)            (sqlite_io_sync f mode)])))

;; Two-barrier LMDB dual-meta commit publication (caller MUST hold `WRITER_LOCK`).
(define-fn (cow-pager-publish-meta! [cp : (Ref CowPager)]
                                    [new-hdr : (Ref CowMetaHdr)]) -> Unit
  #:effects (DiskIO)
  (let ([staged (cow-pager-stage-meta! cp new-hdr)])
    (cow-pager-finish-publish! cp staged)))

;; Ordinary commit publication: as `cow-pager-publish-meta!`, but under `synchronous=NORMAL`
;; the new meta is not fsynced (see `cow-pager-publish-meta-io!`). Only for a commit that
;; allocated its pages with `cow-alloc-begin`; VACUUM keeps the fully durable form, because
;; it rewrites pages that the previous meta still references.
(define-fn (cow-pager-publish-meta-commit! [cp : (Ref CowPager)]
                                           [new-hdr : (Ref CowMetaHdr)]) -> Unit
  #:effects (DiskIO)
  (let ([staged (cow-pager-stage-meta-commit! cp new-hdr)])
    (cow-pager-finish-publish! cp staged)))

;; Stage a delta append on disk without yet publishing `cp.txid` or `.shm`.
(define-fn (cow-pager-try-stage-delta! [cp : (Ref CowPager)] [batch : (Ref CowDelta)]
                                       [ver : u64] [next-rowid : u64]
                                       [next-table : u64] [next-index : u64]) -> CowStagedMeta
  #:effects (DiskIO)
  (if (or (cow-pager-is-object? cp) (not (field batch enabled)) (!= (cow-pager-get-sync-mode cp) 1))
      (cow-staged-meta-empty)
      (let* ([h (let-view ([cm (field cp cur-meta)]) (cow-meta-atoms-load cm))]
             [old (let-view ([d (field h delta)]) (bytes-len d))]
             [len (let-view ([b (field batch data)]) (bytes-len b))])
        (if (or (= len 0) (> (+ old len) (COW_DELTA_CAP)))
            (cow-staged-meta-empty)
            (begin
              (let-view ([b (field batch data)])
                (let-view #:mut ([d (field h delta)]) (bytes-append! d b)))
              (set-field! h prev-txid (field h txid))
              (set-field! h txid ver)
              (set-field! h next-rowid next-rowid)
              (set-field! h next-table-epoch next-table)
              (set-field! h next-index-epoch next-index)
              (let ([staged (cow-pager-stage-meta-commit! cp h)])
                ;; Count the single page as write traffic toward the NORMAL
                ;; sync threshold, even if the file never needs to grow.
                (cow-atomic-inc! (field cp pages-written))
                staged))))))

;; With the writer lock held, append one complete batch to the previous
;; meta's delta. Its catalog, freelist and allocator remain unchanged. A
;; failed pwrite must leave both the old header and its log intact in memory.
(define-fn (cow-pager-try-delta! [cp : (Ref CowPager)] [batch : (Ref CowDelta)]
                                [ver : u64] [next-rowid : u64]
                                [next-table : u64] [next-index : u64]) -> bool
  #:effects (DiskIO)
  (let ([staged (cow-pager-try-stage-delta! cp batch ver next-rowid next-table next-index)])
    (if (field staged ok)
        (begin
          (cow-pager-finish-publish! cp staged)
          #t)
        #f)))

;; Swappable `Fs*`-effectful file truncate + sync to `num-pages * 4096` bytes.
(define-fn (cow-pager-truncate-and-sync-io! [cp : (Ref CowPager)] [num-pages : u64]) -> Unit
  #:effects (DiskIO FsTruncate FsFsync)
  (when (field cp read-only)
    (perform DiskIO))
  (when (or (< num-pages 2) (> num-pages #x000FFFFFFFFFFFFF))
    (perform DiskIO))
  (let ([fd   (field cp fd)]
        [mode (atomic-load (field cp sync-mode))])
    (when (< (perform FsTruncate fd (* num-pages 4096)) 0)
      (perform DiskIO))
    (when (< (perform FsFsync fd) 0)
      (perform DiskIO))
    (when (!= mode 0)
      (cow-atomic-inc! (field cp fsync-count)))))

;; Truncate DB file to `num-pages * 4096` bytes and sync according to `cp.sync-mode`.
;; Caller MUST hold `WRITER_LOCK` and ensure BOTH dual-meta slots point strictly inside `[2 .. num-pages)`.
(define-fn (cow-pager-truncate-and-sync! [cp : (Ref CowPager)] [num-pages : u64]) -> Unit
  #:effects (DiskIO)
  (let ([mode (trunc i32 (atomic-load (field cp sync-mode)))])
    (handle
      (cow-pager-truncate-and-sync-io! cp num-pages)
      [(FsTruncate f sz) (sqlite_io_truncate f sz)]
      [(FsFsync f)       (sqlite_io_sync f mode)])))

(define-fn (cow-pager-set-sync-mode! [cp : (Ref CowPager)] [mode : u64]) -> Unit
  (let ([m : u64 (if (> mode 3) 3 mode)])
    (atomic-store! (field cp sync-mode) m #:order relaxed)))

(define-fn (cow-pager-get-sync-mode [cp : (Ref CowPager)]) -> u64
  (atomic-load (field cp sync-mode) #:order relaxed))

(define-fn (cow-pager-add-recycled! [cp : (Ref CowPager)] [n : u64]) -> Unit
  (when (> n 0)
    (let ([_prev (atomic-fetch-add! (field cp pages-recycled) n #:order relaxed)])
      (void))))

;; ============================================================================
;; 4. Wait-Free Stats & Cache Control Accessors
;; ============================================================================

(define-fn (cow-pager-cache-hits [cp : (Ref CowPager)]) -> u64
  (let ([caches-sh (cow-pager-get-caches cp)])
    (with-view ([cc caches-sh -> shared-deref]
                [c  cc -> (field pages)])
      (page-cache-hits c))))

(define-fn (cow-pager-cache-misses [cp : (Ref CowPager)]) -> u64
  (let ([caches-sh (cow-pager-get-caches cp)])
    (with-view ([cc caches-sh -> shared-deref]
                [c  cc -> (field pages)])
      (page-cache-misses c))))

(define-fn (cow-pager-cache-evictions [cp : (Ref CowPager)]) -> u64
  (let ([caches-sh (cow-pager-get-caches cp)])
    (with-view ([cc caches-sh -> shared-deref]
                [c  cc -> (field pages)])
      (page-cache-evictions c))))

(define-fn (cow-pager-cache-resident [cp : (Ref CowPager)]) -> u64
  (let ([caches-sh (cow-pager-get-caches cp)])
    (with-view ([cc caches-sh -> shared-deref]
                [c  cc -> (field pages)])
      (page-cache-resident-count c))))

(define-fn (cow-pager-cache-capacity [cp : (Ref CowPager)]) -> u64
  (let ([caches-sh (cow-pager-get-caches cp)])
    (with-view ([cc caches-sh -> shared-deref]
                [c  cc -> (field pages)])
      (page-cache-capacity c))))

(define-fn (cow-pager-pages-written [cp : (Ref CowPager)]) -> u64
  (atomic-load (field cp pages-written) #:order relaxed))

(define-fn (cow-pager-pages-recycled [cp : (Ref CowPager)]) -> u64
  (atomic-load (field cp pages-recycled) #:order relaxed))

(define-fn (cow-pager-fsync-count [cp : (Ref CowPager)]) -> u64
  (atomic-load (field cp fsync-count) #:order relaxed))

(define-fn (cow-pager-evict-all! [cp : (Ref CowPager)]) -> u64
  (let ([caches-sh (cow-pager-get-caches cp)])
    (with-view ([cc caches-sh -> shared-deref]
                [c  cc -> (field pages)]
                [bn cc -> (field bnodes)]
                [kn cc -> (field kbnodes)]
                [a cc -> ahead])
      (cow-ahead-clear! a)
      (node-cache-evict-all! bn)
      (node-cache-evict-all! kn)
      (page-cache-evict-all! c))))

(define-fn (cow-pager-shm-handle [cp : (Ref CowPager)]) -> i64
  (field cp shm))

(define-fn (cow-pager-txid [cp : (Ref CowPager)]) -> u64
  (atomic-load (field cp txid)))

(define-fn (cow-pager-synced-txid [cp : (Ref CowPager)]) -> u64
  (cow-pager-durable cp))

(define-fn (cow-pager-prev-txid [cp : (Ref CowPager)]) -> u64
  (atomic-load (field cp prev-txid)))

(define-fn (cow-pager-active-slot [cp : (Ref CowPager)]) -> u64
  (atomic-load (field cp active-slot)))

(define-fn (cow-pager-next-page-id [cp : (Ref CowPager)]) -> u64
  (atomic-load (field cp next-page-id)))

(define-fn (cow-pager-catalog-pid [cp : (Ref CowPager)]) -> u64
  (atomic-load (field cp catalog-pid)))

(define-fn (cow-pager-catalog-txid [cp : (Ref CowPager)]) -> u64
  (atomic-load (field cp catalog-txid)))

(define-fn (cow-pager-freelist-pid [cp : (Ref CowPager)]) -> u64
  (atomic-load (field cp freelist-pid)))

(define-fn (cow-pager-freelist-txid [cp : (Ref CowPager)]) -> u64
  (atomic-load (field cp freelist-txid)))

;; ============================================================================
;; 5. Optional Async Object-Storage / S3 CoW Backend (Zero Unsafe, SuspendWait)
;; ============================================================================

(define-fn (cow-pager-is-object? [cp : (Ref CowPager)]) -> bool
  (!= (field cp obj-store) 0))

(define-fn (cow-pager-obj-handle [cp : (Ref CowPager)]) -> i64
  (field cp obj-store))

(define-fn (cow-pager-head-etag [cp : (Ref CowPager)]) -> Bytes
  (let-view ([ea (field cp head-etag)])
    (cow-etag-atoms-load ea)))

(define-fn (cow-pager-set-head-etag! [cp : (Ref CowPager)] [etag : (Ref Bytes)]) -> Unit
  (let-view ([ea (field cp head-etag)])
    (cow-etag-atoms-store! ea etag)))

;; Fire-and-forget asynchronous prefetch for a 52-bit object page ref (no-op for POSIX).
;; Performs a wait-free, zero-retain `PageCache` check first so warm-RAM scans never touch
;; `s3_store.c` mutexes!
(define-fn (cow-pager-prefetch-page! [cp : (Ref CowPager)] [node-ref : u64]) -> Unit
  (let ([obj (field cp obj-store)])
    (when (!= obj 0)
      (let ([pid (cow-node-pid node-ref)])
        (when (>= pid 65536)
          (let ([resident
                 (with-epoch
                   (let ([cc-ref (epoch-load (field cp caches-ptr))])
                     (with-view ([cc cc-ref -> shared-deref]
                                 [c  cc -> (field pages)])
                       (page-cache-contains? c pid))))])
            (unless resident
              (sqlite_obj_prefetch_page obj (obj-pid-seg pid) (obj-pid-page pid)))))))))

(define-fn (cow-pager-obj-stats [cp : (Ref CowPager)]) -> CowObjStats
  (let ([obj (field cp obj-store)])
    (if (= obj 0)
        (CowObjStats #f 0 0 0 0 0 0 0 0 0 0 0 0)
        (var ([gets     : u64 0]
              [puts     : u64 0]
              [cas-puts : u64 0]
              [cas-conf : u64 0]
              [deletes  : u64 0]
              [dhits    : u64 0]
              [rhits    : u64 0]
              [coal     : u64 0]
              [pref     : u64 0]
              [bread    : u64 0]
              [bwrit    : u64 0]
              [peak     : u64 0])
          (sqlite_obj_get_stats_raw obj gets puts cas-puts cas-conf deletes
                                    dhits rhits coal pref bread bwrit peak)
          (CowObjStats #t gets puts cas-puts cas-conf deletes
                       dhits rhits coal pref bread bwrit peak)))))

(define-fn (cow-zero-tail-4096! [buf : (Mut Bytes)] [got : u64]) -> Unit
  (when (< got 4096)
    (let ([_z : u64
           (bytes-with-mut-slice #:types (u64) buf
             (lambda ([ms : (Mut (Slice u8 blen))] [blen : u64])
               (if (<= got blen)
                   (begin (slice-fill-u8! ms blen got (- blen got) 0) 0)
                   0)))])
      (void))))

;; Async 4 KiB page read from object storage, suspending the fiber via `SuspendWait` on S3 miss.
;; NEVER called inside `with-epoch` (statically verified by Bedrock's effect checker).
(define-fn (cow-obj-read-page-uncached [obj : i64] [pid : u64]) -> Bytes
  #:effects (PageDiskIO)
  (let ([seg (obj-pid-seg pid)]
        [pg  (obj-pid-page pid)])
    (when (or (= obj 0) (= seg 0))
      (perform PageDiskIO))
    (let ([buf (bytes-zeroed 4096)])
      (var ([req-id : u64 0])
        (let ([rc : i64
               (bytes-with-mut-slice #:types (i64) buf
                 (lambda ([ms : (Mut (Slice u8 blen))] [blen : u64])
                   (if (<= 4096 blen)
                       (let-view #:mut ([sub (sub-slice ms 0 4096)])
                         (sqlite_obj_begin_read_page obj seg pg sub 4096 req-id))
                       -1)))])
          (cond
            [(>= rc 0)
             (cow-zero-tail-4096! buf (zext u64 rc))
             buf]
            [(= rc -100)
             (let ([_w (perform SuspendWait req-id)])
               (void))
             (let ([frc : i64
                    (bytes-with-mut-slice #:types (i64) buf
                      (lambda ([ms : (Mut (Slice u8 blen))] [blen : u64])
                        (if (<= 4096 blen)
                            (let-view #:mut ([sub (sub-slice ms 0 4096)])
                              (sqlite_obj_finish_read_page obj req-id pg sub 4096))
                            -1)))])
               (when (< frc 0)
                 (perform PageDiskIO))
               (cow-zero-tail-4096! buf (zext u64 frc))
               buf)]
            [else
             (perform PageDiskIO)]))))))

;; Probe `PageCache`, falling back to async single-flight object storage GET + `SuspendWait`.
(define-fn (cow-pager-read-page-obj [c : (Ref PageCache)]
                                    [obj : i64]
                                    [pid : u64]
                                    [expected-ver : u64]) -> (Shared CachedPage)
  #:effects (PageDiskIO)
  (match (page-cache-probe-ver! c pid expected-ver)
    [(SomeCachedPage pg) pg]
    [(NoCachedPage)
     (let* ([w-before (page-cache-write-gen c)]
            [buf      (cow-obj-read-page-uncached obj pid)])
       (page-cache-install-fetched! c pid expected-ver w-before buf))]))

(define-fn (cow-with-cached-frames-obj #:forall (R)
                                       [c : (Ref PageCache)] [obj : i64] [pg0 : (Ref (Shared CachedPage))]
                                       [head-ref : u64] [expected-ver : u64] [type1 : u8] [type2 : u8]
                                       [k : (Fn ([pt : u8] [s : (Ref (Slice u8 n))] [n : u64]) -> R)]) -> R
  #:effects (PageDiskIO Corrupt)
  (let* ([node?    (!= type1 type2)]
         [head-pid (cow-node-pid head-ref)]
         [hdr0     (handle
                     (cow-parse-cached-frame-hdr-raw pg0)
                     [(Corrupt)
                      (page-cache-invalidate! c head-pid)
                      (perform Corrupt)])]
         [pt0      (field hdr0 page-type)])
    (when (or (and (!= pt0 type1) (!= pt0 type2))
              (and node? (!= head-ref (cow-node-ref head-pid pt0 (= (field hdr0 next-pid) 0))))
              (and (> expected-ver 0) (!= (field hdr0 txid) expected-ver)))
      (page-cache-invalidate! c head-pid)
      (perform Corrupt))
    (unless (page-cache-verified? pg0)
      (page-cache-mark-verified! pg0))
    (let ([plen0 (zext u64 (field hdr0 payload-len))]
          [npid0 (field hdr0 next-pid)])
      (if (= npid0 0)
          (page-cache-with-slice #:types (R) pg0
            (lambda ([s : (Ref (Slice u8 n))] [n : u64])
              (unless (and (>= n 28) (<= plen0 (- n 28)))
                (perform Corrupt))
              (let-view ([payload (sub-slice s 28 plen0)])
                (k pt0 payload plen0))))
          (let ([out (bytes-with-cap 8192)])
            (with-view ([d pg0 -> shared-deref data])
              (cow-frame-append-payload! out d hdr0))
            (loop ([cur-pid : u64 npid0] [steps : u64 0]) #:invariant (<= steps 65536)
              (when (!= cur-pid 0)
                (when (or (>= steps 65536) (< cur-pid 2))
                  (perform Corrupt))
                (let* ([pg  (cow-pager-read-page-obj c obj cur-pid expected-ver)]
                       [hdr (handle
                              (cow-parse-cached-frame-hdr-raw pg)
                              [(Corrupt)
                               (page-cache-invalidate! c cur-pid)
                               (sqlite_obj_evict_page_cache obj (obj-pid-seg cur-pid) (obj-pid-page cur-pid))
                               (perform Corrupt)])])
                  (when (or (!= (field hdr page-type) (COW_PT_OVERFLOW))
                            (and (> expected-ver 0) (!= (field hdr txid) expected-ver)))
                    (page-cache-invalidate! c cur-pid)
                    (sqlite_obj_evict_page_cache obj (obj-pid-seg cur-pid) (obj-pid-page cur-pid))
                    (perform Corrupt))
                  (unless (page-cache-verified? pg)
                    (page-cache-mark-verified! pg))
                  (with-view ([d pg -> shared-deref data])
                    (cow-frame-append-payload! out d hdr))
                  (recur (field hdr next-pid) (+ steps 1)))))
            (bytes-with-slice #:types (R) out
              (lambda ([s : (Ref (Slice u8 n))] [n : u64])
                (k pt0 s n))))))))

(define-fn (cow-pager-with-chain-obj #:forall (R)
                                     [cp : (Ref CowPager)]
                                     [head-ref : u64]
                                     [expected-ver : u64]
                                     [type1 : u8]
                                     [type2 : u8]
                                     [k : (Fn ([pt : u8] [s : (Ref (Slice u8 n))] [n : u64]) -> R)]) -> R
  #:effects (PageDiskIO Corrupt)
  (let* ([node?  (!= type1 type2)]
         [pid    (cow-node-pid head-ref)]
         [obj    (field cp obj-store)]
         [caches (cow-pager-get-caches cp)])
    (when (or (< pid 2) (= obj 0) (and (not node?) (!= pid head-ref)))
      (perform Corrupt))
    (with-view ([cc caches -> shared-deref] [c cc -> pages])
      (handle
        (let ([pg (cow-pager-read-page-obj c obj pid expected-ver)])
          (cow-with-cached-frames-obj #:types (R) c obj pg head-ref expected-ver type1 type2 k))
        [(Corrupt)
         ;; Self-heal from corrupted Tier-2 disk cache or ring cache: evict RAM + disk chunk
         ;; and retry once directly from object storage before surfacing SQLITE_CORRUPT.
         (page-cache-invalidate! c pid)
         (sqlite_obj_evict_page_cache obj (obj-pid-seg pid) (obj-pid-page pid))
         (let ([pg2 (cow-pager-read-page-obj c obj pid expected-ver)])
           (cow-with-cached-frames-obj #:types (R) c obj pg2 head-ref expected-ver type1 type2 k))]))))

(define-fn (cow-pager-read-chain-obj [cp : (Ref CowPager)]
                                     [head-pid : u64]
                                     [expected-ver : u64]
                                     [expected-type : u8]) -> Bytes
  #:effects (PageDiskIO Corrupt)
  (cow-pager-with-chain-obj #:types (Bytes) cp head-pid expected-ver expected-type expected-type
    (lambda ([_pt : u8] [s : (Ref (Slice u8 n))] [n : u64])
      (bytes-from-slice s n))))

(define-fn (cow-pager-load-bnode-obj [cp : (Ref CowPager)]
                                     [pid : u64]
                                     [txid : u64]) -> (Shared BNode)
  #:effects (PageDiskIO Corrupt)
  (time-slice-tick!)
  (let* ([cacheable? (cow-node-single? pid)]
         [hit : (OptNodeVal BNode)
              (if cacheable?
                  (with-epoch
                    (let ([cc-ref (epoch-load (field cp caches-ptr))])
                      (with-view ([cc cc-ref -> shared-deref]
                                  [bn cc -> (field bnodes)])
                        (node-cache-get bn pid txid))))
                  (NoNodeVal))])
    (match hit
      [(SomeNodeVal node) node]
      [(NoNodeVal)
       (let ([node (handle
                      (cow-pager-with-chain-obj #:types ((Shared BNode)) cp pid txid
                        (COW_PT_BLEAF) (COW_PT_BINTERNAL)
                        (lambda ([pt : u8] [s : (Ref (Slice u8 n))] [n : u64])
                          (if (= pt (COW_PT_BLEAF))
                              (bnode-from-cow-leaf (cow-bleaf-decode-slice s n) pid txid)
                              (bnode-from-cow-internal (cow-binternal-decode-slice s n) pid txid))))
                      [(Corrupt)
                       (let ([caches-sh (cow-pager-get-caches cp)])
                         (with-view ([cc caches-sh -> shared-deref]
                                     [c  cc -> (field pages)]
                                     [bn cc -> (field bnodes)]
                                     [kn cc -> (field kbnodes)])
                           (page-cache-invalidate! c (cow-node-pid pid))
                           (node-cache-invalidate! bn pid)
                           (node-cache-invalidate! kn pid)))
                       (perform Corrupt)])])
         (with-epoch
           (let ([cc-ref (epoch-load (field cp caches-ptr))])
             (with-view ([cc cc-ref -> shared-deref]
                         [bn cc -> (field bnodes)]
                         [kn cc -> (field kbnodes)])
               (node-cache-invalidate! kn pid)
               (if cacheable?
                   (node-cache-put! bn pid txid (shared-clone node))
                   (node-cache-invalidate! bn pid)))))
         node)])))

;; Wait-free cache-only probe of decoded B+Tree node cache (ZERO I/O, ZERO SuspendWait).
(define-fn (cow-pager-peek-bnode [cp : (Ref CowPager)]
                                 [pid : u64]
                                 [txid : u64]) -> OptNode
  #:no-suspend
  (if (cow-node-single? pid)
      (let ([hit (with-epoch
                   (let ([cc-ref (epoch-load (field cp caches-ptr))])
                     (with-view ([cc cc-ref -> shared-deref]
                                 [bn cc -> (field bnodes)])
                       (node-cache-get bn pid txid))))])
        (match hit
          [(SomeNodeVal node) (SomeNode node)]
          [(NoNodeVal)        (NoNode)]))
      (NoNode)))

;; Wait-free cache-only probe of decoded KBTree node cache (ZERO I/O, ZERO SuspendWait).
(define-fn (cow-pager-peek-kbnode [cp : (Ref CowPager)]
                                  [pid : u64]
                                  [txid : u64]) -> KOptNode
  #:no-suspend
  (if (cow-node-single? pid)
      (let ([hit (with-epoch
                   (let ([cc-ref (epoch-load (field cp caches-ptr))])
                     (with-view ([cc cc-ref -> shared-deref]
                                 [kn cc -> (field kbnodes)])
                       (node-cache-get kn pid txid))))])
        (match hit
          [(SomeNodeVal node) (KSomeNode node)]
          [(NoNodeVal)        (KNoNode)]))
      (KNoNode)))

(define-fn (cow-pager-load-kbnode-obj [cp : (Ref CowPager)]
                                      [pid : u64]
                                      [txid : u64]) -> (Shared KBNode)
  #:effects (PageDiskIO Corrupt)
  (time-slice-tick!)
  (let* ([cacheable? (cow-node-single? pid)]
         [hit : (OptNodeVal KBNode)
              (if cacheable?
                  (with-epoch
                    (let ([cc-ref (epoch-load (field cp caches-ptr))])
                      (with-view ([cc cc-ref -> shared-deref]
                                  [kn cc -> (field kbnodes)])
                        (node-cache-get kn pid txid))))
                  (NoNodeVal))])
    (match hit
      [(SomeNodeVal node) node]
      [(NoNodeVal)
       (let ([node (handle
                      (cow-pager-with-chain-obj #:types ((Shared KBNode)) cp pid txid
                        (COW_PT_KBLEAF) (COW_PT_KBINTERNAL)
                        (lambda ([pt : u8] [s : (Ref (Slice u8 n))] [n : u64])
                          (if (= pt (COW_PT_KBLEAF))
                              (kbnode-from-cow-leaf (cow-kbleaf-decode-slice s n) pid txid)
                              (kbnode-from-cow-internal (cow-kbinternal-decode-slice s n) pid txid))))
                      [(Corrupt)
                       (let ([caches-sh (cow-pager-get-caches cp)])
                         (with-view ([cc caches-sh -> shared-deref]
                                     [c  cc -> (field pages)]
                                     [bn cc -> (field bnodes)]
                                     [kn cc -> (field kbnodes)])
                           (page-cache-invalidate! c (cow-node-pid pid))
                           (node-cache-invalidate! bn pid)
                           (node-cache-invalidate! kn pid)))
                       (perform Corrupt)])])
         (with-epoch
           (let ([cc-ref (epoch-load (field cp caches-ptr))])
             (with-view ([cc cc-ref -> shared-deref]
                         [bn cc -> (field bnodes)]
                         [kn cc -> (field kbnodes)])
               (node-cache-invalidate! bn pid)
               (if cacheable?
                   (node-cache-put! kn pid txid (shared-clone node))
                   (node-cache-invalidate! kn pid)))))
         node)])))

(define-fn (cow-pager-load-catalog-obj [cp : (Ref CowPager)]
                                       [cat-pid : u64]
                                       [cat-txid : u64]) -> CowCatalogData
  #:effects (PageDiskIO Corrupt)
  (if (< cat-pid 2)
      (CowCatalogData 0 0 (vec-new #:types (CowCatalogTable)) (vec-new #:types (CowCatalogIndex)))
      (let ([raw (cow-pager-read-chain-obj cp cat-pid cat-txid (COW_PT_CATALOG))])
        (cow-catalog-decode raw))))

;; Fetch `meta/head` from object storage with optional `If-None-Match` ETag, returning
;; `(ObjHeadNotModified)` on HTTP 304 and `(ObjHeadMissing)` on HTTP 404.
(define-fn (cow-obj-wait-get-head-cond! [obj : i64] [inm-etag : (Ref Bytes)]) -> OptObjHead
  #:effects (DiskIO Corrupt)
  (when (= obj 0)
    (perform DiskIO))
  (var ([req-id : u64 0])
    (let ([brc (sqlite-obj-begin-get-head-cond obj inm-etag req-id)])
      (when (and (< brc 0) (!= brc -100))
        (perform DiskIO))
      (when (= brc -100)
        (let ([_w (perform SuspendWait req-id)]) (void)))
      (let ([data-buf (bytes-zeroed 4096)]
            [etag-buf (bytes-zeroed 256)])
        (var ([etag-len : u64 0])
          (let ([frc : i64
                 (bytes-with-mut-slice #:types (i64) data-buf
                   (lambda ([ds : (Mut (Slice u8 dcap))] [dcap : u64])
                     (bytes-with-mut-slice #:types (i64) etag-buf
                       (lambda ([es : (Mut (Slice u8 ecap))] [ecap : u64])
                         (sqlite_obj_finish_get_head obj req-id ds dcap es ecap etag-len)))))])
            (cond
              [(= frc -4) (ObjHeadNotModified)]
              [(= frc -3) (ObjHeadMissing)]
              [(< frc 0)  (perform DiskIO)]
              [(!= (zext u64 frc) 4096) (perform Corrupt)]
              [else
               (bytes-truncate! etag-buf (cow-min-u64 etag-len 256))
               (let ([hdr (cow-meta-decode data-buf)]
                     [anc (cow-meta-decode-anchor data-buf)])
                 (ObjHeadFound (CowObjHeadSnap hdr anc etag-buf)))])))))))

;; Fetch `meta/head` unconditionally from object storage, returning `(ObjHeadMissing)` on HTTP 404.
(define-fn (cow-obj-wait-get-head! [obj : i64]) -> OptObjHead
  #:effects (DiskIO Corrupt)
  (let ([empty (bytes-empty)])
    (cow-obj-wait-get-head-cond! obj empty)))

;; Async immutable segment PUT (`seg/<seg_id>.cow`, `If-None-Match: *`), suspending via `SuspendWait`.
;; Raises `CasConflict` on HTTP 412 (`-2`, cross-branch seg_id collision) so caller retries with a fresh ID.
(define-fn (cow-obj-put-seg! [cp : (Ref CowPager)] [seg-id : u64] [data : (Ref Bytes)]) -> Unit
  #:effects (DiskIO CasConflict)
  (let ([obj (field cp obj-store)])
    (when (or (= obj 0) (= seg-id 0))
      (perform DiskIO))
    (var ([req-id : u64 0])
      (let ([brc (sqlite-obj-begin-put-seg obj seg-id data req-id)])
        (when (and (< brc 0) (!= brc -100))
          (perform DiskIO))
        (when (= brc -100)
          (let ([_w (perform SuspendWait req-id)]) (void)))
        (let ([frc (sqlite_obj_finish_op obj req-id)])
          (cond
            [(= frc -2) (perform CasConflict)]
            [(< frc 0)  (perform DiskIO)]
            [else       (void)]))))))

;; Async conditional PUT on `meta/head`. Empty `exp-etag` uses `If-None-Match: *`.
;; Raises `CasConflict` on 412 (`-2`), `DiskIO` on any other error; returns new ETag.
(define-fn (cow-obj-cas-head! [obj : i64]
                              [exp-etag : (Ref Bytes)]
                              [meta-bytes : (Ref Bytes)]) -> Bytes
  #:effects (DiskIO CasConflict)
  (when (= obj 0)
    (perform DiskIO))
  (var ([req-id : u64 0])
    (let ([brc (sqlite-obj-begin-cas-head obj exp-etag meta-bytes req-id)])
      (when (and (< brc 0) (!= brc -100))
        (perform DiskIO))
      (when (= brc -100)
        (let ([_w (perform SuspendWait req-id)]) (void)))
      (let ([out-etag (bytes-zeroed 256)])
        (let ([frc : i64
               (bytes-with-mut-slice #:types (i64) out-etag
                 (lambda ([es : (Mut (Slice u8 ecap))] [ecap : u64])
                   (sqlite_obj_finish_cas_head obj req-id es ecap)))])
          (cond
            [(= frc -2) (perform CasConflict)]
            [(< frc 0)  (perform DiskIO)]
            [else
             (bytes-truncate! out-etag (cow-min-u64 (zext u64 frc) 256))
             out-etag]))))))

;; Async segment DELETE (`seg/<seg_id>.cow`), returning `#t` on success or already-absent (404).
(define-fn (cow-pager-delete-object-seg! [cp : (Ref CowPager)] [seg-id : u64]) -> bool
  (let ([obj (field cp obj-store)])
    (if (or (= obj 0) (= seg-id 0))
        #f
        (var ([req-id : u64 0])
          (let ([brc (sqlite_obj_begin_delete_seg obj seg-id req-id)])
            (cond
              [(and (< brc 0) (!= brc -100)) #f]
              [else
               (when (= brc -100)
                 (let ([_w (perform SuspendWait req-id)]) (void)))
               (let ([frc (sqlite_obj_finish_op obj req-id)])
                 (or (>= frc 0) (= frc -3)))]))))))

;; Wait-free reader pinning for object-storage snapshot-safe GC (Dekker seq-cst handshake
;; with `db-engine-publish-root!` + `db-engine-gc-objects-inner!`).
(define-fn (cow-pager-obj-pin-reader! [cp : (Ref CowPager)]) -> Unit
  #:inline always
  (let ([_p (atomic-fetch-add! (field cp obj-readers) 1 #:order seq-cst)])
    (void)))

(define-fn (cow-pager-obj-unpin-reader! [cp : (Ref CowPager)]) -> Unit
  #:inline always
  (let ([_p (atomic-fetch-sub! (field cp obj-readers) 1 #:order release)])
    (void)))

(define-fn (cow-pager-obj-active-readers [cp : (Ref CowPager)]) -> u64
  #:inline always
  (atomic-load (field cp obj-readers) #:order seq-cst))

(define-fn (cow-pager-obj-defer-gc-seg! [cp : (Ref CowPager)] [seg-id : u64] [retired-at : u64]) -> Unit
  (let ([obj (field cp obj-store)])
    (when (and (!= obj 0) (> seg-id 0))
      (sqlite_obj_defer_gc_seg obj seg-id retired-at))))

(define-fn (cow-pager-obj-deferred-gc-count [cp : (Ref CowPager)]) -> u64
  (let ([obj (field cp obj-store)])
    (if (= obj 0) 0 (sqlite_obj_deferred_gc_count obj))))

;; True when engines on other nodes may hold snapshots this one cannot see (Raft followers).
(define-fn (cow-pager-has-remote-readers? [cp : (Ref CowPager)]) -> bool
  (let ([obj (field cp obj-store)])
    (and (!= obj 0) (!= (sqlite_obj_has_remote_readers obj) 0))))

(define-fn (cow-pager-obj-take-deferred-gc-seg! [cp : (Ref CowPager)] [max-retired-at : u64]) -> u64
  (let ([obj (field cp obj-store)])
    (if (= obj 0) 0 (sqlite_obj_take_deferred_gc_seg obj max-retired-at))))

(define-fn (cow-pager-obj-peek-deferred-gc-seg [cp : (Ref CowPager)] [idx : u64]
                                               [out-ret : (Mut u64)]) -> u64
  (let ([obj (field cp obj-store)])
    (if (= obj 0)
        (begin (mut-set! out-ret 0) 0)
        (sqlite_obj_peek_deferred_gc_seg obj idx out-ret))))

;; ============================================================================
;; Generic Meta-Key & Branch/Snapshot Registry Helpers
;; ============================================================================

(define-union OptObjMetaBytes
  (ObjMetaMissing)
  (ObjMetaFound [data : Bytes] [etag : Bytes]))

(define-union OptBranchReg
  (NoBranchReg)
  (SomeBranchReg [reg : BranchRegistry] [etag : Bytes]))

(define-struct CowObjRefInfo #:layout c
  [ref-kind : i32]
  [ref-name : Bytes])

(define-fn (cow-obj-get-ref-info [obj : i64]) -> CowObjRefInfo
  (if (= obj 0)
      (CowObjRefInfo 0 (bytes-empty))
      (let ([buf (bytes-zeroed 256)])
        (var ([rk : i32 0])
          (var ([rl : u64 0])
            (let ([rc : i32
                   (bytes-with-mut-slice #:types (i32) buf
                     (lambda ([s : (Mut (Slice u8 cap))] [cap : u64])
                       (sqlite_obj_get_ref_info obj rk s cap rl)))])
              (if (< rc 0)
                  (CowObjRefInfo 0 (bytes-empty))
                  (begin
                    (bytes-truncate! buf (cow-min-u64 rl 256))
                    (CowObjRefInfo rk buf)))))))))

(define-fn (cow-pager-get-ref-info [cp : (Ref CowPager)]) -> CowObjRefInfo
  (cow-obj-get-ref-info (field cp obj-store)))

(define-fn (cow-pager-set-ref-info! [cp : (Ref CowPager)] [ref-kind : i32] [ref-name : (Ref Bytes)]) -> bool
  (let ([obj (field cp obj-store)])
    (if (= obj 0)
        #f
        (= (sqlite-obj-set-ref-info obj ref-kind ref-name) 0))))

(define-fn (cow-pager-set-head-rel-key! [cp : (Ref CowPager)] [rel-key : (Ref Bytes)]) -> bool
  (let ([obj (field cp obj-store)])
    (if (= obj 0)
        #f
        (= (sqlite-obj-set-head-rel-key obj rel-key) 0))))

;; Fetch arbitrary `<prefix>/<rel-key>` meta object (up to 16 MiB) + ETag.
(define-fn (cow-obj-get-meta-raw! [obj : i64] [rel-key : (Ref Bytes)]) -> OptObjMetaBytes
  #:effects (DiskIO Corrupt)
  (when (= obj 0)
    (perform DiskIO))
  (var ([req-id : u64 0])
    (let ([brc (sqlite-obj-begin-get-meta obj rel-key req-id)])
      (when (and (< brc 0) (!= brc -100))
        (perform DiskIO))
      (when (= brc -100)
        (let ([_w (perform SuspendWait req-id)]) (void)))
      (let ([plen (sqlite_obj_peek_req_len obj req-id)])
        (cond
          [(= plen -3)
           (let ([d1 (bytes-zeroed 1)] [e1 (bytes-zeroed 1)])
             (var ([el : u64 0])
               (let ([_fr (bytes-with-mut-slice #:types (i64) d1
                            (lambda ([ds : (Mut (Slice u8 dcap))] [dcap : u64])
                              (bytes-with-mut-slice #:types (i64) e1
                                (lambda ([es : (Mut (Slice u8 ecap))] [ecap : u64])
                                  (sqlite_obj_finish_get_meta obj req-id ds dcap es ecap el)))))])
                 (void))))
           (ObjMetaMissing)]
          [(< plen 0)
           (let ([d1 (bytes-zeroed 1)] [e1 (bytes-zeroed 1)])
             (var ([el : u64 0])
               (let ([_fr (bytes-with-mut-slice #:types (i64) d1
                            (lambda ([ds : (Mut (Slice u8 dcap))] [dcap : u64])
                              (bytes-with-mut-slice #:types (i64) e1
                                (lambda ([es : (Mut (Slice u8 ecap))] [ecap : u64])
                                  (sqlite_obj_finish_get_meta obj req-id ds dcap es ecap el)))))])
                 (void))))
           (perform DiskIO)]
          [(> (zext u64 plen) 16777216)
           (let ([d1 (bytes-zeroed 1)] [e1 (bytes-zeroed 1)])
             (var ([el : u64 0])
               (let ([_fr (bytes-with-mut-slice #:types (i64) d1
                            (lambda ([ds : (Mut (Slice u8 dcap))] [dcap : u64])
                              (bytes-with-mut-slice #:types (i64) e1
                                (lambda ([es : (Mut (Slice u8 ecap))] [ecap : u64])
                                  (sqlite_obj_finish_get_meta obj req-id ds dcap es ecap el)))))])
                 (void))))
           (perform Corrupt)]
          [else
           (let* ([dlen     (zext u64 plen)]
                  [alloc-n  (if (= dlen 0) 1 dlen)]
                  [data-buf (bytes-zeroed alloc-n)]
                  [etag-buf (bytes-zeroed 256)])
             (var ([etag-len : u64 0])
               (let ([frc : i64
                      (bytes-with-mut-slice #:types (i64) data-buf
                        (lambda ([ds : (Mut (Slice u8 dcap))] [dcap : u64])
                          (bytes-with-mut-slice #:types (i64) etag-buf
                            (lambda ([es : (Mut (Slice u8 ecap))] [ecap : u64])
                              (sqlite_obj_finish_get_meta obj req-id ds dcap es ecap etag-len)))))])
                 (cond
                   [(= frc -3) (ObjMetaMissing)]
                   [(< frc 0)  (perform DiskIO)]
                   [else
                    (bytes-truncate! data-buf (cow-min-u64 (zext u64 frc) alloc-n))
                    (bytes-truncate! etag-buf (cow-min-u64 etag-len 256))
                    (ObjMetaFound data-buf etag-buf)]))))])))))

(define-fn (cow-pager-get-meta-raw! [cp : (Ref CowPager)] [rel-key : (Ref Bytes)]) -> OptObjMetaBytes
  #:effects (DiskIO Corrupt)
  (cow-obj-get-meta-raw! (field cp obj-store) rel-key))

(define-fn (cow-obj-cas-meta-raw! [obj : i64]
                                  [rel-key : (Ref Bytes)]
                                  [exp-etag : (Ref Bytes)]
                                  [data : (Ref Bytes)]) -> Bytes
  #:effects (DiskIO CasConflict)
  (when (= obj 0)
    (perform DiskIO))
  (var ([req-id : u64 0])
    (let ([brc (sqlite-obj-begin-cas-meta obj rel-key exp-etag data req-id)])
      (when (and (< brc 0) (!= brc -100))
        (perform DiskIO))
      (when (= brc -100)
        (let ([_w (perform SuspendWait req-id)]) (void)))
      (let ([out-etag (bytes-zeroed 256)])
        (let ([frc : i64
               (bytes-with-mut-slice #:types (i64) out-etag
                 (lambda ([es : (Mut (Slice u8 ecap))] [ecap : u64])
                   (sqlite_obj_finish_cas_head obj req-id es ecap)))])
          (cond
            [(= frc -2) (perform CasConflict)]
            [(< frc 0)  (perform DiskIO)]
            [else
             (bytes-truncate! out-etag (cow-min-u64 (zext u64 frc) 256))
             out-etag]))))))

(define-fn (cow-pager-cas-meta-raw! [cp : (Ref CowPager)]
                                    [rel-key : (Ref Bytes)]
                                    [exp-etag : (Ref Bytes)]
                                    [data : (Ref Bytes)]) -> Bytes
  #:effects (DiskIO CasConflict)
  (cow-obj-cas-meta-raw! (field cp obj-store) rel-key exp-etag data))

(define-fn (cow-obj-delete-meta-raw! [obj : i64] [rel-key : (Ref Bytes)]) -> bool
  (if (= obj 0)
      #f
      (var ([req-id : u64 0])
        (let ([brc (sqlite-obj-begin-delete-meta obj rel-key req-id)])
          (cond
            [(and (< brc 0) (!= brc -100)) #f]
            [else
             (when (= brc -100)
               (let ([_w (perform SuspendWait req-id)]) (void)))
             (let ([frc (sqlite_obj_finish_op obj req-id)])
               (or (>= frc 0) (= frc -3)))])))))

(define-fn (cow-pager-delete-meta-raw! [cp : (Ref CowPager)] [rel-key : (Ref Bytes)]) -> bool
  (cow-obj-delete-meta-raw! (field cp obj-store) rel-key))

(define-fn (cow-pager-get-head-at-rel-key! [cp : (Ref CowPager)] [rel-key : (Ref Bytes)]) -> OptObjHead
  #:effects (DiskIO Corrupt)
  (match (cow-pager-get-meta-raw! cp rel-key)
    [(ObjMetaMissing) (ObjHeadMissing)]
    [(ObjMetaFound data etag)
     (when (!= (bytes-len data) 4096)
       (perform Corrupt))
     (let ([hdr (cow-meta-decode data)]
           [anc (cow-meta-decode-anchor data)])
       (ObjHeadFound (CowObjHeadSnap hdr anc etag)))]))

(define-fn (cow-obj-load-registry [obj : i64]) -> OptBranchReg
  #:effects (DiskIO Corrupt)
  (let ([rkey (branch-format-registry-rel-key)])
    (match (cow-obj-get-meta-raw! obj rkey)
      [(ObjMetaMissing) (NoBranchReg)]
      [(ObjMetaFound data etag)
       (let ([reg (branch-registry-decode data)])
         (SomeBranchReg reg etag))])))

(define-fn (cow-pager-load-registry [cp : (Ref CowPager)]) -> OptBranchReg
  #:effects (DiskIO Corrupt)
  (cow-obj-load-registry (field cp obj-store)))

(define-fn (cow-pager-cas-registry! [cp : (Ref CowPager)]
                                    [reg : (Ref BranchRegistry)]
                                    [exp-etag : (Ref Bytes)]) -> Bytes
  #:effects (DiskIO CasConflict)
  (let ([rkey (branch-format-registry-rel-key)]
        [data (branch-registry-encode reg)])
    (cow-pager-cas-meta-raw! cp rkey exp-etag data)))

;; Add `segs` to `reg` as retired at `now-ms` and CAS it over `etag` (empty `etag` = create).
;; Returns `#f` on a CAS conflict.
(define-fn (cow-pager-registry-try-retire! [cp : (Ref CowPager)]
                                           [reg : (Mut BranchRegistry)]
                                           [etag : (Ref Bytes)]
                                           [segs : (Ref (Vec u64))]
                                           [now-ms : u64]) -> bool
  #:effects (DiskIO)
  (vec-with-slice #:types (u64 Unit) segs
    (lambda ([s : (Ref (Slice u64 slen))] [slen : u64])
      (for-index ([i slen])
        (branch-registry-add-retired-seg! reg (slice-ref s i) now-ms))))
  (set-field! reg gen (+ (field reg gen) 1))
  (handle
    (let ([_ne (cow-pager-cas-registry! cp reg etag)]) #t)
    [(CasConflict) #f]))

;; Append retired segment IDs to `meta/registry` under ETag CAS retry. A missing registry is
;; created only when the store has remote readers; otherwise it means a single-branch database.
;; Returns `#t` if the segments are accounted for (caller must NOT delete inline!), or `#f` if
;; there is no registry.
(define-fn (cow-pager-registry-retire-segs! [cp : (Ref CowPager)]
                                            [segs : (Ref (Vec u64))]) -> bool
  #:effects (DiskIO Corrupt)
  (let ([now-ms (sqlite_obj_wall_ms)]
        [n      (vec-len segs)])
    (loop ([attempt : u64 0]) #:invariant (<= attempt 16)
      (match (cow-pager-load-registry cp)
        [(NoBranchReg)
         (cond
           [(not (cow-pager-has-remote-readers? cp)) #f]
           [(= n 0) #t]
           [else
            (let ([reg (branch-registry-empty)] [no-etag (bytes-empty)])
              (cond
                [(cow-pager-registry-try-retire! cp reg no-etag segs now-ms) #t]
                [(< attempt 15) (recur (+ attempt 1))]
                [else (perform DiskIO)]))])]
        [(SomeBranchReg reg etag)
         (cond
           [(= n 0) #t]
           [(cow-pager-registry-try-retire! cp reg etag segs now-ms) #t]
           [(< attempt 15) (recur (+ attempt 1))]
           [else (perform DiskIO)])]))))

;; Load the segment directory (`COW_PT_FREELIST`) referenced by an arbitrary `CowMetaHdr`.
(define-fn (cow-pager-load-seg-list-for-hdr [cp : (Ref CowPager)] [hdr : (Ref CowMetaHdr)]) -> (Vec CowFreedPage)
  #:effects (DiskIO Corrupt)
  (let ([fl-pid  (field hdr freelist-pid)]
        [fl-txid (field hdr freelist-txid)])
    (if (< fl-pid 2)
        (vec-new #:types (CowFreedPage))
        (let ([raw (handle
                     (cow-pager-read-chain-obj cp fl-pid fl-txid (COW_PT_FREELIST))
                     [(PageDiskIO) (perform DiskIO)])])
          (cow-freelist-decode raw)))))

(define-fn (cow-pager-make-object [obj-handle : i64]
                                  [io-guard : CowIoGuard]
                                  [cache-sets : u64]
                                  [hdr : (Ref CowMetaHdr)]
                                  [anc : (Ref CowMetaHdr)]
                                  [etag : Bytes]
                                  [read-only? : bool]) -> CowPager
  (let* ([txid      (field hdr txid)]
         [prev-tx   (field hdr prev-txid)]
         [next-seq0 (field hdr next-page-id)]
         [next-seq  (if (< next-seq0 2) 2 next-seq0)]
         [cat-pid   (field hdr catalog-pid)]
         [cat-txid  (field hdr catalog-txid)]
         [fl-pid    (field hdr freelist-pid)]
         [fl-txid   (field hdr freelist-txid)])
    (CowPager -1
              0
              obj-handle
              io-guard
              (atomic-ptr-new (cow-caches-new cache-sets))
              (atomic-u64-new 0)
              (atomic-u64-new txid)
              (atomic-u64-new prev-tx)
              (atomic-u64-new 0)
              (atomic-u64-new next-seq)
              (atomic-u64-new cat-pid)
              (atomic-u64-new cat-txid)
              (atomic-u64-new fl-pid)
              (atomic-u64-new fl-txid)
              (atomic-u64-new 0)
              (atomic-u64-new 0)
              (atomic-u64-new 0)
              (atomic-u64-new 1)
              #t
              read-only?
              (cow-meta-atoms-new hdr)
              (cow-meta-atoms-new anc)
              (cow-etag-atoms-new etag)
              (atomic-u64-new txid)
              (atomic-u64-new 0)
              (atomic-u64-new 0))))

;; Open or initialize a `CowPager` over a pre-opened `sqlite_obj_*` handle (takes ownership).
;; Default (`main`, ref-kind=0) opens `meta/head` with zero registry GETs (creating an empty DB on 404
;; only when `allow-create?` is `#t`).
;; Named branches (`?branch=name`) and snapshots (`?snapshot=name`) resolve their `head_uid`/`snap_uid`
;; via `meta/registry`, failing cleanly with `DiskIO` if unregistered; snapshots open read-only.
(define-fn (cow-pager-open-object-handle-ex [obj-handle : i64] [cache-sets : u64]
                                            [allow-create? : bool]) -> CowPager
  #:effects (DiskIO Corrupt)
  (when (= obj-handle 0)
    (perform DiskIO))
  (let* ([io-guard (CowIoGuard -1 0 obj-handle #t #t (atomic-u64-new 0))]
         [rinfo    (cow-obj-get-ref-info obj-handle)]
         [rkind    (field rinfo ref-kind)]
         [is-main? (and (= rkind (DB_REF_BRANCH))
                        (with-view ([rn rinfo -> ref-name]) (branch-is-main? rn)))])
    (if is-main?
        (match (cow-obj-wait-get-head! obj-handle)
          [(ObjHeadFound snap)
           (let ([hdr  (let-view ([h (field snap hdr)]) (cow-meta-hdr-copy h))]
                 [anc  (let-view ([a (field snap anchor)]) (cow-meta-hdr-copy a))]
                 [etag (let-view ([e (field snap etag)]) (bytes-clone e))])
             (cow-pager-make-object obj-handle io-guard cache-sets hdr anc etag #f))]
          [(ObjHeadNotModified) (perform DiskIO)]
          [(ObjHeadMissing)
           (when (not allow-create?)
             (perform DiskIO))
           ;; Empty bucket/prefix: create initial `txid=0, next-seq=2` manifest via `If-None-Match: *`
           ;; (`cow-meta-decode` requires `next-page-id >= 2`).
           (let* ([hdr0       (CowMetaHdr 0 0 0 0 0 0 2 1 1 1 0 (bytes-empty))]
                  [meta-bytes (cow-meta-encode hdr0)]
                  [empty-etag (bytes-empty)])
             (handle
               (let ([new-etag (cow-obj-cas-head! obj-handle empty-etag meta-bytes)])
                 (cow-pager-make-object obj-handle io-guard cache-sets hdr0 hdr0 new-etag #f))
               [(CasConflict)
                ;; Another node initialized the bucket concurrently — reload its winner manifest.
                (match (cow-obj-wait-get-head! obj-handle)
                  [(ObjHeadFound snap)
                   (let ([hdr  (let-view ([h (field snap hdr)]) (cow-meta-hdr-copy h))]
                         [anc  (let-view ([a (field snap anchor)]) (cow-meta-hdr-copy a))]
                         [etag (let-view ([e (field snap etag)]) (bytes-clone e))])
                     (cow-pager-make-object obj-handle io-guard cache-sets hdr anc etag #f))]
                  [(ObjHeadNotModified) (perform DiskIO)]
                  [(ObjHeadMissing) (perform DiskIO)])]))])
        ;; Named branch or immutable snapshot: resolve via `meta/registry`.
        (begin
          (when (not (with-view ([rn rinfo -> ref-name]) (branch-valid-ref-name? rn)))
            (perform DiskIO))
          (match (cow-obj-load-registry obj-handle)
            [(NoBranchReg) (perform DiskIO)]
            [(SomeBranchReg reg _reg-etag)
             (let* ([is-snap? (= rkind (DB_REF_SNAPSHOT))]
                    [uid : u64
                     (with-view ([rn rinfo -> ref-name])
                       (if is-snap?
                           (branch-registry-find-snap-uid reg rn)
                           (branch-registry-find-branch-uid reg rn)))])
               (when (= uid 0)
                 (perform DiskIO))
               (let ([rel (if is-snap?
                              (branch-format-snap-rel-key uid)
                              (branch-format-head-rel-key uid))])
                 (when (!= (sqlite-obj-set-head-rel-key obj-handle rel) 0)
                   (perform DiskIO))
                 (match (cow-obj-wait-get-head! obj-handle)
                   [(ObjHeadFound snap)
                    (let ([hdr  (let-view ([h (field snap hdr)]) (cow-meta-hdr-copy h))]
                          [anc  (let-view ([a (field snap anchor)]) (cow-meta-hdr-copy a))]
                          [etag (let-view ([e (field snap etag)]) (bytes-clone e))])
                      (cow-pager-make-object obj-handle io-guard cache-sets hdr anc etag is-snap?))]
                   [(ObjHeadNotModified) (perform DiskIO)]
                   [(ObjHeadMissing)     (perform DiskIO)])))])))))

(define-fn (cow-pager-open-object-handle [obj-handle : i64] [cache-sets : u64]) -> CowPager
  #:effects (DiskIO Corrupt)
  (cow-pager-open-object-handle-ex obj-handle cache-sets #t))

;; Open or initialize a `CowPager` from an `s3://...` or `mem://...` URI.
(define-fn (cow-pager-open-object-uri [uri : (Ref Bytes)] [cache-sets : u64]) -> CowPager
  #:effects (DiskIO Corrupt)
  (let ([h (sqlite-obj-open-uri uri)])
    (when (<= h 0)
      (perform DiskIO))
    (cow-pager-open-object-handle h cache-sets)))

;; Decode and verify (magic, format version, CRC32) an externally pushed 4096-byte `meta/head`.
(define-fn (cow-pager-decode-object-head [data : (Ref Bytes)] [etag : (Ref Bytes)]) -> CowObjHeadSnap
  #:effects (Corrupt)
  (when (!= (bytes-len data) 4096)
    (perform Corrupt))
  (let ([hdr (cow-meta-decode data)]
        [anc (cow-meta-decode-anchor data)])
    (CowObjHeadSnap hdr anc (bytes-clone etag))))

;; Lock-free consistent snapshot of an object-backed pager's current `(txid, etag, optional 4 KiB head)`.
;; Relies on the publish order `cur-meta` -> `head-etag` -> `txid` in publish/sync.
(define-fn (cow-pager-head-export [cp : (Ref CowPager)] [include-bytes? : bool]) -> CowObjHeadExport
  (if (not (cow-pager-is-object? cp))
      (CowObjHeadExport #f 0 (bytes-empty) (bytes-empty))
      (loop ([attempt : u64 0]) #:invariant (<= attempt 8)
        (let* ([tx0  (atomic-load (field cp txid))]
               [etag (cow-pager-head-etag cp)]
               [hdr  (let-view ([cm (field cp cur-meta)]) (cow-meta-atoms-load cm))]
               [tx1  (atomic-load (field cp txid))])
          (if (or (and (= tx0 tx1) (= (field hdr txid) tx0))
                  (>= attempt 7))
              (let ([hb (if include-bytes? (cow-meta-encode hdr) (bytes-empty))])
                (CowObjHeadExport #t (field hdr txid) etag hb))
              (recur (+ attempt 1)))))))

;; Fetch latest remote `meta/head` manifest + ETag from object storage.
(define-fn (cow-pager-read-object-head [cp : (Ref CowPager)]) -> CowObjHeadSnap
  #:effects (DiskIO Corrupt)
  (match (cow-obj-wait-get-head! (field cp obj-store))
    [(ObjHeadFound snap) snap]
    [(ObjHeadNotModified) (perform DiskIO)]
    [(ObjHeadMissing) (perform DiskIO)]))

;; Conditionally fetch remote `meta/head` using `If-None-Match: <current-etag>`.
;; Returns `(ObjHeadNotModified)` on HTTP 304 (0 body bytes downloaded) or `(ObjHeadFound snap)`.
(define-fn (cow-pager-read-object-head-if-changed [cp : (Ref CowPager)]) -> OptObjHead
  #:effects (DiskIO Corrupt)
  (let ([cur-etag (cow-pager-head-etag cp)])
    (match (cow-obj-wait-get-head-cond! (field cp obj-store) cur-etag)
      [(ObjHeadMissing) (perform DiskIO)]
      [(ObjHeadNotModified) (ObjHeadNotModified)]
      [(ObjHeadFound snap) (ObjHeadFound snap)])))

;; Update local `CowPager` metadata atomics + ETag from a verified remote `CowObjHeadSnap`.
(define-fn (cow-pager-sync-object-meta! [cp : (Ref CowPager)] [snap : (Ref CowObjHeadSnap)]) -> Unit
  (with-view ([hdr  (field snap hdr)]
              [anc  (field snap anchor)]
              [etag (field snap etag)])
    (let* ([ns0 (field hdr next-page-id)]
           [ns  (if (< ns0 2) 2 ns0)])
      (atomic-store! (field cp active-slot) 0)
      (atomic-store! (field cp prev-txid) (field hdr prev-txid))
      (atomic-store! (field cp next-page-id) ns)
      (atomic-store! (field cp catalog-pid) (field hdr catalog-pid))
      (atomic-store! (field cp catalog-txid) (field hdr catalog-txid))
      (atomic-store! (field cp freelist-pid) (field hdr freelist-pid))
      (atomic-store! (field cp freelist-txid) (field hdr freelist-txid))
      (let-view ([cm (field cp cur-meta)])
        (cow-meta-atoms-store! cm hdr))
      (let-view ([am (field cp anc-meta)])
        (cow-meta-atoms-store! am anc))
      (cow-pager-set-head-etag! cp etag)
      (atomic-store! (field cp txid) (field hdr txid))
      (cow-pager-note-durable! cp (field hdr txid)))))

;; Perform ONLY the conditional S3 `PUT meta/head` (`If-Match: exp-etag`) and return the
;; winning `new-etag` without mutating `cp` yet. Callers install `(new-hdr, new-etag, new-root)`
;; atomically under `cp.sync-lock` via `cow-pager-apply-object-meta-locked!`.
(define-fn (cow-pager-cas-object-meta-only! [cp : (Ref CowPager)]
                                            [new-hdr : (Ref CowMetaHdr)]
                                            [exp-etag : (Ref Bytes)]) -> Bytes
  #:effects (DiskIO CasConflict)
  (let ([meta-bytes (cow-meta-encode new-hdr)])
    (cow-obj-cas-head! (field cp obj-store) exp-etag meta-bytes)))

;; Apply a published `(new-hdr, new-etag)` to `cp` atomics. Caller MUST hold `cp.sync-lock`
;; (or be the sole owner during open) and verify monotonicity against `cp.txid`.
(define-fn (cow-pager-apply-object-meta-locked! [cp : (Ref CowPager)]
                                                [new-hdr : (Ref CowMetaHdr)]
                                                [new-etag : (Ref Bytes)]) -> Unit
  (let* ([ns0 (field new-hdr next-page-id)]
         [ns  (if (< ns0 2) 2 ns0)])
    (let-view ([am (field cp anc-meta)])
      (cow-meta-atoms-store! am new-hdr))
    (let-view ([cm (field cp cur-meta)])
      (cow-meta-atoms-store! cm new-hdr))
    (cow-pager-set-head-etag! cp new-etag)
    (atomic-store! (field cp active-slot) 0)
    (atomic-store! (field cp prev-txid) (field new-hdr prev-txid))
    (atomic-store! (field cp next-page-id) ns)
    (atomic-store! (field cp catalog-pid) (field new-hdr catalog-pid))
    (atomic-store! (field cp catalog-txid) (field new-hdr catalog-txid))
    (atomic-store! (field cp freelist-pid) (field new-hdr freelist-pid))
    (atomic-store! (field cp freelist-txid) (field new-hdr freelist-txid))
    (atomic-store! (field cp txid) (field new-hdr txid))
    (cow-pager-note-durable! cp (field new-hdr txid))))

;; Publish a new manifest to `meta/head` using an explicit `exp-etag` (`If-Match`).
;; Capturing `exp-etag` BEFORE building `new-root` guarantees zero lost updates even when
;; multiple fibers on the same engine commit concurrently without holding `commit-exec-mu`.
(define-fn (cow-pager-publish-object-meta-etag! [cp : (Ref CowPager)]
                                                [new-hdr : (Ref CowMetaHdr)]
                                                [exp-etag : (Ref Bytes)]) -> Unit
  #:effects (DiskIO CasConflict)
  (let ([new-etag (cow-pager-cas-object-meta-only! cp new-hdr exp-etag)])
    (if (cow-pager-try-lock-sync! cp)
        (begin
          (when (> (field new-hdr txid) (cow-pager-txid cp))
            (cow-pager-apply-object-meta-locked! cp new-hdr new-etag))
          (cow-pager-unlock-sync! cp))
        (when (> (field new-hdr txid) (cow-pager-txid cp))
          (cow-pager-apply-object-meta-locked! cp new-hdr new-etag)))))

;; Publish a new manifest to `meta/head` using the pager's current `head-etag`.
(define-fn (cow-pager-publish-object-meta! [cp : (Ref CowPager)]
                                           [new-hdr : (Ref CowMetaHdr)]) -> Unit
  #:effects (DiskIO CasConflict)
  (let ([exp-etag (cow-pager-head-etag cp)])
    (cow-pager-publish-object-meta-etag! cp new-hdr exp-etag)))

(define-union OptObjDeltaPub
  (NoObjDelta)
  (SomeObjDelta [hdr : CowMetaHdr] [etag : Bytes]))

;; Try to CAS-publish an inline delta on S3 WITHOUT mutating `cp` atomics yet, returning
;; `(SomeObjDelta hdr new-etag)` so the caller can atomically install `(hdr, new-etag, new-root)`
;; together under `cp.sync-lock`.
(define-fn (cow-pager-try-delta-object-cas! [cp : (Ref CowPager)]
                                            [batch : (Ref CowDelta)]
                                            [base-ver : u64]
                                            [ver : u64]
                                            [next-rowid : u64]
                                            [next-table : u64]
                                            [next-index : u64]
                                            [exp-etag : (Ref Bytes)]) -> OptObjDeltaPub
  #:effects (DiskIO CasConflict)
  (if (or (not (cow-pager-is-object? cp))
          (not (field batch enabled)))
      (NoObjDelta)
      (let* ([h   (let-view ([cm (field cp cur-meta)]) (cow-meta-atoms-load cm))]
             [old (let-view ([d (field h delta)]) (bytes-len d))]
             [len (let-view ([b (field batch data)]) (bytes-len b))])
        (if (or (!= (field h txid) base-ver)
                (= len 0)
                (> (+ old len) (COW_DELTA_CAP)))
            (NoObjDelta)
            (begin
              (let-view ([b (field batch data)])
                (let-view #:mut ([d (field h delta)]) (bytes-append! d b)))
              (set-field! h prev-txid (field h txid))
              (set-field! h txid ver)
              (set-field! h synced-txid ver)
              (set-field! h next-rowid next-rowid)
              (set-field! h next-table-epoch next-table)
              (set-field! h next-index-epoch next-index)
              (let ([new-etag (cow-pager-cas-object-meta-only! cp h exp-etag)])
                (SomeObjDelta h new-etag)))))))

;; Return the byte length of the current inline `CowMetaHdr.delta` buffer.
(define-fn (cow-pager-cur-delta-len [cp : (Ref CowPager)]) -> u64
  (let ([h (let-view ([cm (field cp cur-meta)]) (cow-meta-atoms-load cm))])
    (let-view ([d (field h delta)]) (bytes-len d))))

;; Clone the current inline `CowMetaHdr.delta` buffer.
(define-fn (cow-pager-cur-delta-clone [cp : (Ref CowPager)]) -> Bytes
  (let ([h (let-view ([cm (field cp cur-meta)]) (cow-meta-atoms-load cm))])
    (let-view ([d (field h delta)]) (bytes-clone d))))

;; Try to publish one small object-storage commit (or coalesced group-commit batch) inline
;; inside `meta/head`'s CRC32-protected `CowMetaHdr.delta` buffer (`COW_DELTA_CAP` = 1960 B).
;;
;; Cuts small-commit S3 traffic in half: 1 conditional `PUT meta/head`, 0 segment `PUT`s!
;; Unlike POSIX `cow-pager-try-delta!` (NORMAL-only), S3 `PUT meta/head` is already durable,
;; so inline delta is safe at ALL sync modes. When the accumulated delta would exceed
;; `COW_DELTA_CAP`, returns `#f` and the caller auto-folds all dirty CoW pages into 1 packed
;; segment `PUT` + 1 `CAS PUT meta/head` with an empty delta.
(define-fn (cow-pager-try-delta-object! [cp : (Ref CowPager)]
                                        [batch : (Ref CowDelta)]
                                        [base-ver : u64]
                                        [ver : u64]
                                        [next-rowid : u64]
                                        [next-table : u64]
                                        [next-index : u64]
                                        [exp-etag : (Ref Bytes)]) -> bool
  #:effects (DiskIO CasConflict)
  (if (or (not (cow-pager-is-object? cp))
          (not (field batch enabled)))
      #f
      (let* ([h   (let-view ([cm (field cp cur-meta)]) (cow-meta-atoms-load cm))]
             [old (let-view ([d (field h delta)]) (bytes-len d))]
             [len (let-view ([b (field batch data)]) (bytes-len b))])
        (if (or (!= (field h txid) base-ver)
                (= len 0)
                (> (+ old len) (COW_DELTA_CAP)))
            #f
            (begin
              (let-view ([b (field batch data)])
                (let-view #:mut ([d (field h delta)]) (bytes-append! d b)))
              (set-field! h prev-txid (field h txid))
              (set-field! h txid ver)
              (set-field! h synced-txid ver)
              (set-field! h next-rowid next-rowid)
              (set-field! h next-table-epoch next-table)
              (set-field! h next-index-epoch next-index)
              (cow-pager-publish-object-meta-etag! cp h exp-etag)
              #t)))))
