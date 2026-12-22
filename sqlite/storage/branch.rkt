#lang bedrock

;; 0-Unsafe, Z3-Proven Object-Storage Persistent Branching, Immutable Snapshots,
;; Streaming O(Changed-Pages) Structural CoW Diff, and Branch-Safe Two-Phase GC Sweep.
;;
;; All operations work over `db_object_store_ops` without requiring `ListObjectsV2`:
;;   - Branches (`meta/heads/<uid>`, plus implicit `"main"` at `meta/head`)
;;   - Immutable snapshots (`meta/snaps/<uid>`)
;;   - Branch registry (`meta/registry`, magic `"LMRG"`, CRC32-verified)
;;   - Monotonic `reset` / `promote` (bumps `txid` & schema epochs; copies 0 data pages)
;;   - Key-interval-aligned CoW B+Tree diff (skips shared `(pid, txid)` subtrees in O(1))
;;   - Two-phase grace-TTL segment & head sweep across all live branches & snapshots.

(require bedrock/std/vec
         bedrock/std/hashmap
         bedrock/std/sync
         bedrock/std/bytes-sugar
         "../common/bytes.rkt"
         "storage-io.rkt"
         "../format/format.rkt"
         "../format/cow-format.rkt"
         "../format/branch-format.rkt"
         "btree.rkt"
         "kbtree.rkt"
         "cow-pager.rkt"
         "mvcc.rkt"
         "../format/repl-format.rkt")

(provide BR_OK
         BR_ERR
         BR_CONFLICT
         BR_NOT_FOUND
         BR_EXISTS
         BR_INVALID
         BR_CORRUPT
         DIFF_TABLE_ADD
         DIFF_TABLE_DROP
         DIFF_TABLE_SCHEMA
         DIFF_INDEX_ADD
         DIFF_INDEX_DROP
         DIFF_ROW_INSERT
         DIFF_ROW_DELETE
         DIFF_ROW_UPDATE
         DiffEntry
         DiffResult
         DiffTableMeta
         RefEmitRow
         RefView
         SweepStats
         db-engine-branch-create!
         db-engine-branch-create-ex!
         db-engine-branch-delete!
         db-engine-branch-reset!
         db-engine-branch-promote!
         db-engine-branch-switch!
         db-engine-branch-current
         db-engine-branch-update-base!
         db-engine-snapshot-create!
         db-engine-snapshot-delete!
         db-engine-load-registry-copy
         db-engine-sweep-objects!
         db-engine-sweep-after-gc!
         db-engine-diff-refs
         db-engine-diff-branch-from-base
         db-engine-diff-target-from-branch-base
         db-engine-open-ref-view
         ref-view-scan-table!)

;; ============================================================================
;; Status & Diff Constants
;; ============================================================================

(define-fn (BR_OK)        -> i32  0)
(define-fn (BR_ERR)       -> i32 -1)
(define-fn (BR_CONFLICT)  -> i32 -2)
(define-fn (BR_NOT_FOUND) -> i32 -3)
(define-fn (BR_EXISTS)    -> i32 -4)
(define-fn (BR_INVALID)   -> i32 -5)
(define-fn (BR_CORRUPT)   -> i32 -6)

(define-fn (DIFF_TABLE_ADD)    -> i32 1)
(define-fn (DIFF_TABLE_DROP)   -> i32 2)
(define-fn (DIFF_TABLE_SCHEMA) -> i32 3)
(define-fn (DIFF_INDEX_ADD)    -> i32 4)
(define-fn (DIFF_INDEX_DROP)   -> i32 5)
(define-fn (DIFF_ROW_INSERT)   -> i32 6)
(define-fn (DIFF_ROW_DELETE)   -> i32 7)
(define-fn (DIFF_ROW_UPDATE)   -> i32 8)

;; ============================================================================
;; Result Structs
;; ============================================================================

(define-struct DiffEntry #:layout c
  [kind       : i32]
  [table-id   : u32]
  [rowid      : i64]
  [name       : Bytes]
  [old-bytes  : Bytes]
  [new-bytes  : Bytes]
  [pk-bytes   : Bytes])

(define-struct DiffResult #:layout c
  [rc              : i32]
  [subtrees-pruned : u64]
  [pages-loaded    : u64]
  [entries         : (Vec DiffEntry)])

(define-struct SweepStats #:layout c
  [rc                : i32]
  [branches-scanned  : u64]
  [snapshots-scanned : u64]
  [live-segs         : u64]
  [segs-deleted      : u64]
  [heads-deleted     : u64]
  [segs-kept-grace   : u64]
  [segs-dropped-live : u64])

;; ============================================================================
;; Internal Helpers
;; ============================================================================

(define-union OptRefKey
  (NoRefKey)
  (SomeRefKey [rel-key : Bytes] [uid : u64] [canon-name : Bytes]))

(define-fn (br-max-u64 [a : u64] [b : u64]) -> u64
  #:inline always
  (if (> a b) a b))

(define-fn (br-resolve-ref [reg : (Ref BranchRegistry)]
                           [ref-kind : i32]
                           [ref-name : (Ref Bytes)]) -> OptRefKey
  (if (= ref-kind (DB_REF_SNAPSHOT))
      (if (not (branch-valid-ref-name? ref-name))
          (NoRefKey)
          (let ([uid (branch-registry-find-snap-uid reg ref-name)])
            (if (= uid 0)
                (NoRefKey)
                (SomeRefKey (branch-format-snap-rel-key uid) uid (bytes-clone ref-name)))))
      (if (branch-is-main? ref-name)
          (SomeRefKey (bytes-lit #"meta/head") 0 (bytes-lit #"main"))
          (if (not (branch-valid-ref-name? ref-name))
              (NoRefKey)
              (let ([uid (branch-registry-find-branch-uid reg ref-name)])
                (if (= uid 0)
                    (NoRefKey)
                    (SomeRefKey (branch-format-head-rel-key uid) uid (bytes-clone ref-name))))))))

(define-fn (br-uid-in-registry? [reg : (Ref BranchRegistry)] [uid : u64]) -> bool
  (let ([in-b (with-view ([bs reg -> branches])
                (vec-with-slice #:types (BranchEntry bool) bs
                  (lambda ([s : (Ref (Slice BranchEntry n))] [n : u64])
                    (loop ([i : u64 0]) #:invariant (<= i n)
                      (cond
                        [(= i n) #f]
                        [(with-view ([e s -> (slice-at i)])
                           (or (= (field e head-uid) uid)
                               (= (field e base-uid) uid)))
                         #t]
                        [else (recur (+ i 1))])))))])
    (if in-b
        #t
        (with-view ([ss reg -> snapshots])
          (vec-with-slice #:types (SnapshotEntry bool) ss
            (lambda ([s : (Ref (Slice SnapshotEntry n))] [n : u64])
              (loop ([i : u64 0]) #:invariant (<= i n)
                (cond
                  [(= i n) #f]
                  [(= (with-view ([e s -> (slice-at i)]) (field e snap-uid)) uid) #t]
                  [else (recur (+ i 1))]))))))))

(define-fn (br-alloc-uid [reg : (Ref BranchRegistry)]) -> u64
  (loop ([try : u64 0]) #:invariant (<= try 16)
    (let ([cand (sqlite_obj_rand_u64)])
      (if (or (>= try 15) (and (!= cand 0) (not (br-uid-in-registry? reg cand))))
          (if (= cand 0) 1 cand)
          (recur (+ try 1))))))

(define-fn (br-load-reg-or-empty [cp : (Ref CowPager)]
                                 [out-etag : (Mut Bytes)]) -> BranchRegistry
  #:effects (DiskIO Corrupt SuspendWait)
  (match (cow-pager-load-registry cp)
    [(NoBranchReg)
     (bytes-clear! out-etag)
     (branch-registry-empty)]
    [(SomeBranchReg reg etag)
     (bytes-clear! out-etag)
     (bytes-append! out-etag etag)
     reg]))

(define-fn (br-u64set-insert! [m : (Mut (HashMap u64 u64))] [k : u64]) -> Unit
  (let ([one : u64 1])
    (let ([_ins (hashmap-insert! m k one
                  (lambda ([x : (Ref u64)]) (hash-u64 x))
                  (lambda ([a : (Ref u64)] [b : (Ref u64)]) (eq-u64 a b)))])
      (void))))

(define-fn (br-u64set-contains? [m : (Ref (HashMap u64 u64))] [k : u64]) -> bool
  (hashmap-contains? m k
    (lambda ([x : (Ref u64)]) (hash-u64 x))
    (lambda ([a : (Ref u64)] [b : (Ref u64)]) (eq-u64 a b))))

(define-fn (br-seg-list-to-map! [segs : (Ref (Vec CowFreedPage))]
                                [live : (Mut (HashMap u64 u64))]) -> Unit
  (vec-with-slice #:types (CowFreedPage Unit) segs
    (lambda ([s : (Ref (Slice CowFreedPage n))] [n : u64])
      (for-index ([i n])
        (let ([sid (with-view ([e s -> (slice-at i)]) (field e pid))])
          (when (> sid 0)
            (br-u64set-insert! live sid)))))))

(define-fn (br-retire-seg-list! [reg : (Mut BranchRegistry)]
                                [segs : (Ref (Vec CowFreedPage))]
                                [now-ms : u64]) -> Unit
  (vec-with-slice #:types (CowFreedPage Unit) segs
    (lambda ([s : (Ref (Slice CowFreedPage n))] [n : u64])
      (for-index ([i n])
        (let ([sid (with-view ([e s -> (slice-at i)]) (field e pid))])
          (when (> sid 0)
            (branch-registry-add-retired-seg! reg sid now-ms)))))))

(define-fn (br-retire-seg-diff! [target-segs : (Ref (Vec CowFreedPage))]
                                [keep-segs : (Ref (Vec CowFreedPage))]
                                [out : (Mut (Vec u64))]) -> Unit
  (let ([keep-map (hashmap-new #:types (u64 u64))])
    (br-seg-list-to-map! keep-segs keep-map)
    (vec-with-slice #:types (CowFreedPage Unit) target-segs
      (lambda ([s : (Ref (Slice CowFreedPage n))] [n : u64])
        (for-index ([i n])
          (let ([sid (with-view ([e s -> (slice-at i)]) (field e pid))])
            (when (and (> sid 0) (not (br-u64set-contains? keep-map sid)))
              (vec-push! out sid))))))))

;; Filter helpers to remove one entry by index from Vecs (preserving order).
(define-fn (br-branches-remove-idx [src : (Ref (Vec BranchEntry))] [drop-i : u64]) -> (Vec BranchEntry)
  (let* ([n   (vec-len src)]
         [out (vec-with-cap #:types (BranchEntry) (if (> n 0) (- n 1) 0))])
    (vec-with-slice #:types (BranchEntry Unit) src
      (lambda ([s : (Ref (Slice BranchEntry slen))] [slen : u64])
        (for-index ([i slen])
          (when (!= i drop-i)
            (let-view ([e (slice-at s i)])
              (with-view ([nm e -> name] [pn e -> parent-name])
                (vec-push! out (BranchEntry (bytes-clone nm)
                                            (field e head-uid)
                                            (bytes-clone pn)
                                            (field e parent-is-snap)
                                            (field e fork-txid)
                                            (field e created-at-ms)
                                            (field e base-uid)
                                            (field e expires-at-ms)))))))))
    out))

(define-fn (br-snaps-remove-idx [src : (Ref (Vec SnapshotEntry))] [drop-i : u64]) -> (Vec SnapshotEntry)
  (let* ([n   (vec-len src)]
         [out (vec-with-cap #:types (SnapshotEntry) (if (> n 0) (- n 1) 0))])
    (vec-with-slice #:types (SnapshotEntry Unit) src
      (lambda ([s : (Ref (Slice SnapshotEntry slen))] [slen : u64])
        (for-index ([i slen])
          (when (!= i drop-i)
            (let-view ([e (slice-at s i)])
              (with-view ([nm e -> name] [sb e -> source-branch])
                (vec-push! out (SnapshotEntry (bytes-clone nm)
                                              (field e snap-uid)
                                              (bytes-clone sb)
                                              (field e txid)
                                              (field e created-at-ms)))))))))
    out))

;; ============================================================================
;; 1. Branch & Snapshot Creation
;; ============================================================================

(define-fn (br-delete-meta-retry! [cp : (Ref CowPager)] [rel : (Ref Bytes)]) -> Unit
  #:effects (SuspendWait)
  (loop ([i : u64 0]) #:invariant (<= i 3)
    (when (< i 3)
      (when (not (cow-pager-delete-meta-raw! cp rel))
        (recur (+ i 1))))))

(define-fn (br-alloc-uid-ne [reg : (Ref BranchRegistry)] [avoid : u64]) -> u64
  (loop ([try : u64 0]) #:invariant (<= try 16)
    (let ([cand (sqlite_obj_rand_u64)])
      (if (or (>= try 15) (and (!= cand 0) (!= cand avoid) (not (br-uid-in-registry? reg cand))))
          (if (or (= cand 0) (= cand avoid)) (+ avoid 1) cand)
          (recur (+ try 1))))))

(define-fn (branch-create-inner! [cp : (Ref CowPager)]
                                 [new-name : (Ref Bytes)]
                                 [src-kind0 : i32]
                                 [src-name0 : (Ref Bytes)]
                                 [expires-at-ms : u64]) -> i32
  #:effects (SuspendWait)
  (when (or (not (branch-valid-ref-name? new-name))
            (branch-is-main? new-name))
    (return (BR_INVALID)))
  (let* ([use-cur?  (and (= src-kind0 (DB_REF_BRANCH)) (= (bytes-len src-name0) 0))]
         [cur-info  (if use-cur? (cow-pager-get-ref-info cp) (CowObjRefInfo src-kind0 (bytes-clone src-name0)))]
         [src-kind  (field cur-info ref-kind)]
         [src-name  (with-view ([rn cur-info -> ref-name]) (bytes-clone rn))])
    (handle
      (loop ([attempt : u64 0]) #:invariant (<= attempt 16)
        (if (>= attempt 16)
            (BR_CONFLICT)
            (let ([t0 (sqlite_obj_mono_ms)]
                  [reg-etag (bytes-empty)])
              (let ([reg (br-load-reg-or-empty cp reg-etag)])
                (if (>= (branch-registry-find-branch-idx reg new-name) 0)
                    (BR_EXISTS)
                    (match (br-resolve-ref reg src-kind src-name)
                      [(NoRefKey) (BR_NOT_FOUND)]
                      [(SomeRefKey src-rel _src-uid src-canon)
                       (match (cow-pager-get-meta-raw! cp src-rel)
                         [(ObjMetaMissing) (BR_NOT_FOUND)]
                         [(ObjMetaFound head-bytes _src-etag)
                          (when (!= (bytes-len head-bytes) 4096)
                            (perform Corrupt))
                          (let* ([src-hdr  (cow-meta-decode head-bytes)]
                                 [src-txid (field src-hdr txid)]
                                 [head-uid (br-alloc-uid reg)]
                                 [base-uid (br-alloc-uid-ne reg head-uid)]
                                 [dst-rel  (branch-format-head-rel-key head-uid)]
                                 [base-rel (branch-format-snap-rel-key base-uid)]
                                 [empty-et (bytes-empty)]
                                 [put-rc : i32
                                  (handle
                                    (let ([_e1 (cow-pager-cas-meta-raw! cp dst-rel empty-et head-bytes)])
                                      (handle
                                        (let ([_e2 (cow-pager-cas-meta-raw! cp base-rel empty-et head-bytes)])
                                          0)
                                        [(CasConflict) 1]
                                        [(DiskIO)      2]))
                                    [(CasConflict) 1]
                                    [(DiskIO)     -1])])
                            (cond
                              [(= put-rc -1) (BR_ERR)]
                              [(= put-rc 2)
                               (br-delete-meta-retry! cp dst-rel)
                               (BR_ERR)]
                              [(= put-rc 1)
                               (br-delete-meta-retry! cp dst-rel)
                               (br-delete-meta-retry! cp base-rel)
                               (recur (+ attempt 1))]
                              [else
                               (let* ([grace   (field reg grace-ttl-ms)]
                                      [t1      (sqlite_obj_mono_ms)]
                                      [elapsed (if (>= t1 t0) (- t1 t0) 0)]
                                      [stalled (and (> grace 0) (>= elapsed (/ grace 2)))])
                                 (if stalled
                                     (begin
                                       (let ([_d1 (cow-pager-delete-meta-raw! cp dst-rel)]
                                             [_d2 (cow-pager-delete-meta-raw! cp base-rel)]) (void))
                                       (recur (+ attempt 1)))
                                     (let ([wall-ms (sqlite_obj_wall_ms)]
                                           [pis     (trunc u8 (if (= src-kind (DB_REF_SNAPSHOT)) 1 0))])
                                       (with-view #:mut ([bs reg -> branches])
                                         (vec-push! bs (BranchEntry (bytes-clone new-name)
                                                                    head-uid
                                                                    (bytes-clone src-canon)
                                                                    pis
                                                                    src-txid
                                                                    wall-ms
                                                                    base-uid
                                                                    expires-at-ms)))
                                       (set-field! reg gen (+ (field reg gen) 1))
                                       (let ([cas-rc : i32
                                              (handle
                                                (let ([_ne (cow-pager-cas-registry! cp reg reg-etag)]) 0)
                                                [(CasConflict) 1]
                                                [(DiskIO)     -1])])
                                         (cond
                                           [(= cas-rc 0) (BR_OK)]
                                           [(= cas-rc 1)
                                            (br-delete-meta-retry! cp dst-rel)
                                            (br-delete-meta-retry! cp base-rel)
                                            (recur (+ attempt 1))]
                                           [else
                                            (let ([landed? : bool
                                                   (handle
                                                     (match (cow-pager-load-registry cp)
                                                       [(NoBranchReg) #f]
                                                       [(SomeBranchReg chk _ce)
                                                        (= (branch-registry-find-branch-uid chk new-name) head-uid)])
                                                     [(DiskIO)  #t]
                                                     [(Corrupt) #t])])
                                              (if landed?
                                                  (BR_ERR)
                                                  (begin
                                                    (br-delete-meta-retry! cp dst-rel)
                                                    (br-delete-meta-retry! cp base-rel)
                                                    (BR_ERR))))])))))]))])]))))))
      [(DiskIO)  (BR_ERR)]
      [(Corrupt) (BR_CORRUPT)])))

(define-fn (db-engine-branch-create-ex! [eng : (Ref DbEngine)]
                                        [new-name : (Ref Bytes)]
                                        [src-kind : i32]
                                        [src-name : (Ref Bytes)]
                                        [expires-at-ms : u64]) -> i32
  (match (let-view ([cv (field eng cow-pager)]) (cow-vec-opt cv))
    [(NoCowPager)
     (local-branch-create-ex! eng new-name src-kind src-name expires-at-ms)]
    [(SomeCowPager cp-sh)
     (let-view ([cp (shared-deref cp-sh)])
       (if (not (cow-pager-is-object? cp))
           (local-branch-create-ex! eng new-name src-kind src-name expires-at-ms)
           (handle
             (branch-create-inner! cp new-name src-kind src-name expires-at-ms)
             [(SuspendWait _tok) 0])))]))

(define-fn (db-engine-branch-create! [eng : (Ref DbEngine)]
                                     [new-name : (Ref Bytes)]
                                     [src-kind : i32]
                                     [src-name : (Ref Bytes)]) -> i32
  (db-engine-branch-create-ex! eng new-name src-kind src-name 0))

(define-fn (snapshot-create-inner! [cp : (Ref CowPager)]
                                   [snap-name : (Ref Bytes)]
                                   [src-branch0 : (Ref Bytes)]) -> i32
  #:effects (SuspendWait)
  (when (not (branch-valid-ref-name? snap-name))
    (return (BR_INVALID)))
  (let* ([use-cur?  (= (bytes-len src-branch0) 0)]
         [cur-info  (if use-cur? (cow-pager-get-ref-info cp) (CowObjRefInfo (DB_REF_BRANCH) (bytes-clone src-branch0)))]
         [src-kind  (field cur-info ref-kind)]
         [src-name  (with-view ([rn cur-info -> ref-name]) (bytes-clone rn))])
    (handle
      (loop ([attempt : u64 0]) #:invariant (<= attempt 16)
        (if (>= attempt 16)
            (BR_CONFLICT)
            (let ([t0 (sqlite_obj_mono_ms)]
                  [reg-etag (bytes-empty)])
              (let ([reg (br-load-reg-or-empty cp reg-etag)])
                (if (>= (branch-registry-find-snap-idx reg snap-name) 0)
                    (BR_EXISTS)
                    (match (br-resolve-ref reg src-kind src-name)
                      [(NoRefKey) (BR_NOT_FOUND)]
                      [(SomeRefKey src-rel _src-uid src-canon)
                       (match (cow-pager-get-meta-raw! cp src-rel)
                         [(ObjMetaMissing) (BR_NOT_FOUND)]
                         [(ObjMetaFound head-bytes _src-etag)
                          (when (!= (bytes-len head-bytes) 4096)
                            (perform Corrupt))
                          (let* ([src-hdr  (cow-meta-decode head-bytes)]
                                 [src-txid (field src-hdr txid)]
                                 [snap-uid (br-alloc-uid reg)]
                                 [dst-rel  (branch-format-snap-rel-key snap-uid)]
                                 [empty-et (bytes-empty)]
                                 [put-ok : bool
                                  (handle
                                    (let ([_e (cow-pager-cas-meta-raw! cp dst-rel empty-et head-bytes)]) #t)
                                    [(CasConflict) #f])])
                            (if (not put-ok)
                                (recur (+ attempt 1))
                                (let* ([grace   (field reg grace-ttl-ms)]
                                       [t1      (sqlite_obj_mono_ms)]
                                       [elapsed (if (>= t1 t0) (- t1 t0) 0)]
                                       [stalled (and (> grace 0) (>= elapsed (/ grace 2)))])
                                  (if stalled
                                      (begin
                                        (let ([_d (cow-pager-delete-meta-raw! cp dst-rel)]) (void))
                                        (recur (+ attempt 1)))
                                      (let ([wall-ms (sqlite_obj_wall_ms)])
                                        (with-view #:mut ([ss reg -> snapshots])
                                          (vec-push! ss (SnapshotEntry (bytes-clone snap-name)
                                                                       snap-uid
                                                                       (bytes-clone src-canon)
                                                                       src-txid
                                                                       wall-ms)))
                                        (set-field! reg gen (+ (field reg gen) 1))
                                        (let ([cas-rc : i32
                                               (handle
                                                 (let ([_ne (cow-pager-cas-registry! cp reg reg-etag)]) 0)
                                                 [(CasConflict) 1]
                                                 [(DiskIO)     -1])])
                                          (cond
                                            [(= cas-rc 0) (BR_OK)]
                                            [(= cas-rc 1)
                                             (br-delete-meta-retry! cp dst-rel)
                                             (recur (+ attempt 1))]
                                            [else
                                             (let ([landed? : bool
                                                    (handle
                                                      (match (cow-pager-load-registry cp)
                                                        [(NoBranchReg) #f]
                                                        [(SomeBranchReg chk _ce)
                                                         (= (branch-registry-find-snap-uid chk snap-name) snap-uid)])
                                                      [(DiskIO)  #t]
                                                      [(Corrupt) #t])])
                                               (if landed?
                                                   (BR_ERR)
                                                   (begin
                                                     (br-delete-meta-retry! cp dst-rel)
                                                     (BR_ERR))))])))))))])]))))))
      [(DiskIO)  (BR_ERR)]
      [(Corrupt) (BR_CORRUPT)])))

(define-fn (db-engine-snapshot-create! [eng : (Ref DbEngine)]
                                       [snap-name : (Ref Bytes)]
                                       [src-branch : (Ref Bytes)]) -> i32
  (match (let-view ([cv (field eng cow-pager)]) (cow-vec-opt cv))
    [(NoCowPager)
     (local-snapshot-create! eng snap-name src-branch)]
    [(SomeCowPager cp-sh)
     (let-view ([cp (shared-deref cp-sh)])
       (if (not (cow-pager-is-object? cp))
           (local-snapshot-create! eng snap-name src-branch)
           (handle
             (snapshot-create-inner! cp snap-name src-branch)
             [(SuspendWait _tok) 0])))]))

;; ============================================================================
;; 2. Branch & Snapshot Deletion (Queues Segments & Head for Grace-TTL Sweep)
;; ============================================================================

(define-fn (branch-delete-inner! [cp : (Ref CowPager)] [name : (Ref Bytes)]) -> i32
  #:effects (SuspendWait)
  (when (or (not (branch-valid-ref-name? name))
            (branch-is-main? name))
    (return (BR_INVALID)))
  (handle
    (loop ([attempt : u64 0]) #:invariant (<= attempt 16)
      (if (>= attempt 16)
          (BR_CONFLICT)
          (match (cow-pager-load-registry cp)
            [(NoBranchReg) (BR_NOT_FOUND)]
            [(SomeBranchReg reg reg-etag)
             (let ([idx (branch-registry-find-branch-idx reg name)])
               (if (< idx 0)
                   (BR_NOT_FOUND)
                   (let* ([uid      (branch-registry-find-branch-uid reg name)]
                          [buid     (branch-registry-find-branch-base-uid reg name)]
                          [rel      (branch-format-head-rel-key uid)]
                          [now-ms   (sqlite_obj_wall_ms)]
                          [segs : (Vec CowFreedPage)
                           (handle
                             (match (cow-pager-get-head-at-rel-key! cp rel)
                               [(ObjHeadFound snap)
                                (with-view ([h (field snap hdr)])
                                  (cow-pager-load-seg-list-for-hdr cp h))]
                               [(ObjHeadMissing)     (vec-new #:types (CowFreedPage))]
                               [(ObjHeadNotModified) (vec-new #:types (CowFreedPage))])
                             [(Corrupt) (vec-new #:types (CowFreedPage))])]
                          [bsegs : (Vec CowFreedPage)
                           (if (> buid 0)
                               (let ([brel (branch-format-snap-rel-key buid)])
                                 (handle
                                   (match (cow-pager-get-head-at-rel-key! cp brel)
                                     [(ObjHeadFound snap)
                                      (with-view ([h (field snap hdr)])
                                        (cow-pager-load-seg-list-for-hdr cp h))]
                                     [(ObjHeadMissing)     (vec-new #:types (CowFreedPage))]
                                     [(ObjHeadNotModified) (vec-new #:types (CowFreedPage))])
                                   [(Corrupt) (vec-new #:types (CowFreedPage))]))
                               (vec-new #:types (CowFreedPage)))]
                          [new-bs  (with-view ([bs reg -> branches])
                                     (br-branches-remove-idx bs (zext u64 idx)))])
                     (set-field! reg branches new-bs)
                     (br-retire-seg-list! reg segs now-ms)
                     (br-retire-seg-list! reg bsegs now-ms)
                     (branch-registry-add-retired-head! reg (RETIRED_HEAD_BRANCH) uid now-ms)
                     (when (> buid 0)
                       (branch-registry-add-retired-head! reg (RETIRED_HEAD_BASE) buid now-ms))
                     (set-field! reg gen (+ (field reg gen) 1))
                     (let ([cas-ok : bool
                            (handle
                              (let ([_ne (cow-pager-cas-registry! cp reg reg-etag)]) #t)
                              [(CasConflict) #f])])
                       (if cas-ok
                           (BR_OK)
                           (recur (+ attempt 1)))))))])))
    [(DiskIO)  (BR_ERR)]
    [(Corrupt) (BR_CORRUPT)]))

(define-fn (db-engine-branch-delete! [eng : (Ref DbEngine)] [name : (Ref Bytes)]) -> i32
  (match (let-view ([cv (field eng cow-pager)]) (cow-vec-opt cv))
    [(NoCowPager)
     (local-branch-delete! eng name)]
    [(SomeCowPager cp-sh)
     (let-view ([cp (shared-deref cp-sh)])
       (if (not (cow-pager-is-object? cp))
           (local-branch-delete! eng name)
           (handle
             (branch-delete-inner! cp name)
             [(SuspendWait _tok) 0])))]))

(define-fn (snapshot-delete-inner! [cp : (Ref CowPager)] [name : (Ref Bytes)]) -> i32
  #:effects (SuspendWait)
  (when (not (branch-valid-ref-name? name))
    (return (BR_INVALID)))
  (handle
    (loop ([attempt : u64 0]) #:invariant (<= attempt 16)
      (if (>= attempt 16)
          (BR_CONFLICT)
          (match (cow-pager-load-registry cp)
            [(NoBranchReg) (BR_NOT_FOUND)]
            [(SomeBranchReg reg reg-etag)
             (let ([idx (branch-registry-find-snap-idx reg name)])
               (if (< idx 0)
                   (BR_NOT_FOUND)
                   (let* ([uid     (branch-registry-find-snap-uid reg name)]
                          [rel     (branch-format-snap-rel-key uid)]
                          [now-ms  (sqlite_obj_wall_ms)]
                          [segs : (Vec CowFreedPage)
                           (handle
                             (match (cow-pager-get-head-at-rel-key! cp rel)
                               [(ObjHeadFound snap)
                                (with-view ([h (field snap hdr)])
                                  (cow-pager-load-seg-list-for-hdr cp h))]
                               [(ObjHeadMissing)     (vec-new #:types (CowFreedPage))]
                               [(ObjHeadNotModified) (vec-new #:types (CowFreedPage))])
                             [(Corrupt) (vec-new #:types (CowFreedPage))])]
                          [new-ss  (with-view ([ss reg -> snapshots])
                                     (br-snaps-remove-idx ss (zext u64 idx)))])
                     (set-field! reg snapshots new-ss)
                     (br-retire-seg-list! reg segs now-ms)
                     (branch-registry-add-retired-head! reg (RETIRED_HEAD_SNAPSHOT) uid now-ms)
                     (set-field! reg gen (+ (field reg gen) 1))
                     (let ([cas-ok : bool
                            (handle
                              (let ([_ne (cow-pager-cas-registry! cp reg reg-etag)]) #t)
                              [(CasConflict) #f])])
                       (if cas-ok
                           (BR_OK)
                           (recur (+ attempt 1)))))))])))
    [(DiskIO)  (BR_ERR)]
    [(Corrupt) (BR_CORRUPT)]))

(define-fn (db-engine-snapshot-delete! [eng : (Ref DbEngine)] [name : (Ref Bytes)]) -> i32
  (match (let-view ([cv (field eng cow-pager)]) (cow-vec-opt cv))
    [(NoCowPager)
     (local-snapshot-delete! eng name)]
    [(SomeCowPager cp-sh)
     (let-view ([cp (shared-deref cp-sh)])
       (if (not (cow-pager-is-object? cp))
           (local-snapshot-delete! eng name)
           (handle
             (snapshot-delete-inner! cp name)
             [(SuspendWait _tok) 0])))]))

;; ============================================================================
;; 3. Registry Inspection (for List Branches / Snapshots & PRAGMAs)
;; ============================================================================

(define-fn (db-engine-load-registry-copy [eng : (Ref DbEngine)] [out-rc : (Mut i32)]) -> BranchRegistry
  (match (let-view ([cv (field eng cow-pager)]) (cow-vec-opt cv))
    [(NoCowPager)
     (mut-set! out-rc (BR_OK))
     (local-load-registry-copy eng)]
    [(SomeCowPager cp-sh)
     (let-view ([cp (shared-deref cp-sh)])
       (if (not (cow-pager-is-object? cp))
           (begin
             (mut-set! out-rc (BR_OK))
             (local-load-registry-copy eng))
           (handle
             (handle
               (match (cow-pager-load-registry cp)
                 [(NoBranchReg)
                  (mut-set! out-rc (BR_OK))
                  (branch-registry-empty)]
                 [(SomeBranchReg reg _etag)
                  (mut-set! out-rc (BR_OK))
                  reg])
               [(SuspendWait _tok) 0])
             [(DiskIO)
              (mut-set! out-rc (BR_ERR))
              (branch-registry-empty)]
             [(Corrupt)
              (mut-set! out-rc (BR_CORRUPT))
              (branch-registry-empty)])))]))

;; ============================================================================
;; 4. Monotonic Branch Reset & Promote (Zero Data Pages Copied, SSI-Safe)
;; ============================================================================

;; Bump every active table's `table-epoch` strictly above `cur-ep`, returning the new `next-table-epoch`.
(define-fn (br-bump-table-epochs! [ch : (Mut TableChunk)] [cur-ep : u64]) -> u64
  (var [ep : u64 cur-ep])
  (let-view #:mut ([slots (field ch slots)])
    (for-index ([i 16])
      (with-view #:mut ([sl slots -> array-slice (slice-at i)])
        (when (field sl active)
          (set! ep (+ ep 1))
          (set-field! sl table-epoch ep)))))
  (let-view #:mut ([nx (field ch next)])
    (match nx
      [(NoTableChunk) ep]
      [(SomeTableChunk nbox)
       (let-view #:mut ([nch (box-deref nbox)])
         (br-bump-table-epochs! nch ep))])))

;; Bump every active index's `index-epoch` strictly above `cur-ep`, returning the new `next-index-epoch`.
(define-fn (br-bump-index-epochs! [ch : (Mut IndexChunk)] [cur-ep : u64]) -> u64
  (var [ep : u64 cur-ep])
  (let-view #:mut ([slots (field ch slots)])
    (for-index ([i 16])
      (with-view #:mut ([sl slots -> array-slice (slice-at i)])
        (when (field sl active)
          (set! ep (+ ep 1))
          (set-field! sl index-epoch ep)))))
  (let-view #:mut ([nx (field ch next)])
    (match nx
      [(NoIndexChunk) ep]
      [(SomeIndexChunk nbox)
       (let-view #:mut ([nch (box-deref nbox)])
         (br-bump-index-epochs! nch ep))])))

(define-fn (br-check-fast-forward [reg : (Ref BranchRegistry)]
                                  [src-name : (Ref Bytes)]
                                  [target-canon : (Ref Bytes)]
                                  [target-txid : u64]) -> bool
  (with-view ([bs reg -> branches])
    (vec-with-slice #:types (BranchEntry bool) bs
      (lambda ([s : (Ref (Slice BranchEntry n))] [n : u64])
        (loop ([i : u64 0]) #:invariant (<= i n)
          (cond
            [(= i n) #f]
            [(with-view ([e s -> (slice-at i)] [en e -> name])
               (bytes-eq en src-name))
             (with-view ([e s -> (slice-at i)] [pn e -> parent-name])
               (and (= (field e parent-is-snap) 0)
                    (bytes-eq pn target-canon)
                    (= (field e fork-txid) target-txid)))]
            [else (recur (+ i 1))]))))))

(define-fn (br-update-branch-fork-txid! [cp : (Ref CowPager)]
                                        [src-name : (Ref Bytes)]
                                        [target-canon : (Ref Bytes)]
                                        [new-fork-txid : u64]) -> Unit
  #:effects (SuspendWait)
  (handle
    (loop ([attempt : u64 0]) #:invariant (<= attempt 8)
      (when (< attempt 8)
        (match (cow-pager-load-registry cp)
          [(NoBranchReg) (void)]
          [(SomeBranchReg reg reg-etag)
           (let ([changed : bool
                  (with-view #:mut ([bs reg -> branches])
                    (vec-with-mut-slice #:types (BranchEntry bool) bs
                      (lambda ([s : (Mut (Slice BranchEntry n))] [n : u64])
                        (loop ([i : u64 0]) #:invariant (<= i n)
                          (cond
                            [(= i n) #f]
                            [(with-view ([e s -> (slice-at i)] [en e -> name] [pn e -> parent-name])
                               (and (bytes-eq en src-name)
                                    (= (field e parent-is-snap) 0)
                                    (bytes-eq pn target-canon)))
                             (with-view #:mut ([e s -> (slice-at i)])
                               (set-field! e fork-txid new-fork-txid))
                             #t]
                            [else (recur (+ i 1))])))))])
             (when changed
               (set-field! reg gen (+ (field reg gen) 1))
               (let ([ok : bool
                      (handle
                        (let ([_ne (cow-pager-cas-registry! cp reg reg-etag)]) #t)
                        [(CasConflict) #f])])
                 (when (not ok)
                   (recur (+ attempt 1))))))])))
    [(DiskIO)  (void)]
    [(Corrupt) (void)]))

(define-struct BrFlag #:layout c
  [val : bool])

(define-fn (branch-reset-or-promote-inner! [eng : (Ref DbEngine)]
                                           [cp : (Ref CowPager)]
                                           [target-name0 : (Ref Bytes)]
                                           [src-kind : i32]
                                           [src-name : (Ref Bytes)]
                                           [is-promote? : bool]
                                           [force? : bool]) -> i32
  #:effects (SuspendWait)
  (let* ([target-empty? (= (bytes-len target-name0) 0)]
         [target-name   (if target-empty? (bytes-lit #"main") (bytes-clone target-name0))])
    (when (and (not (branch-is-main? target-name))
               (not (branch-valid-ref-name? target-name)))
      (return (BR_INVALID)))
    (handle
      (loop ([attempt : u64 0]) #:invariant (<= attempt 16)
        (if (>= attempt 16)
            (BR_CONFLICT)
            (let ([reg-etag (bytes-empty)])
              (let ([reg (br-load-reg-or-empty cp reg-etag)])
                (match (br-resolve-ref reg (DB_REF_BRANCH) target-name)
                  [(NoRefKey) (BR_NOT_FOUND)]
                  [(SomeRefKey tgt-rel _tgt-uid tgt-canon)
                   (match (br-resolve-ref reg src-kind src-name)
                     [(NoRefKey) (BR_NOT_FOUND)]
                     [(SomeRefKey src-rel _src-uid src-canon)
                      (if (bytes-eq tgt-rel src-rel)
                          (BR_OK)
                          (match (cow-pager-get-head-at-rel-key! cp tgt-rel)
                            [(ObjHeadMissing)     (BR_NOT_FOUND)]
                            [(ObjHeadNotModified) (BR_ERR)]
                            [(ObjHeadFound tgt-snap)
                             (match (cow-pager-get-head-at-rel-key! cp src-rel)
                               [(ObjHeadMissing)     (BR_NOT_FOUND)]
                               [(ObjHeadNotModified) (BR_ERR)]
                               [(ObjHeadFound src-snap)
                                (let ([tgt-txid (with-view ([th (field tgt-snap hdr)]) (field th txid))])
                                  (if (and is-promote? (not force?)
                                           (or (!= src-kind (DB_REF_BRANCH))
                                               (not (br-check-fast-forward reg src-canon tgt-canon tgt-txid))))
                                      (BR_CONFLICT)
                                      (let* ([src-cat : CowCatalogData
                                              (with-view ([sh (field src-snap hdr)])
                                                (handle
                                                  (cow-pager-load-catalog-obj cp (field sh catalog-pid) (field sh catalog-txid))
                                                  [(PageDiskIO) (perform DiskIO)]))]
                                             [src-segs (with-view ([sh (field src-snap hdr)])
                                                         (cow-pager-load-seg-list-for-hdr cp sh))]
                                             [tgt-segs (with-view ([th (field tgt-snap hdr)])
                                                         (cow-pager-load-seg-list-for-hdr cp th))]
                                             [src-root (with-view ([sh (field src-snap hdr)])
                                                         (db-root-from-cow-catalog cp sh src-cat))]
                                             [new-txid (+ (br-max-u64 tgt-txid
                                                                      (with-view ([sh (field src-snap hdr)]) (field sh txid)))
                                                          1)]
                                             [new-rid  (br-max-u64 (with-view ([th (field tgt-snap hdr)]) (field th next-rowid))
                                                                   (with-view ([sh (field src-snap hdr)]) (field sh next-rowid)))]
                                             [base-tep (br-max-u64 (with-view ([th (field tgt-snap hdr)]) (field th next-table-epoch))
                                                                   (with-view ([sh (field src-snap hdr)]) (field sh next-table-epoch)))]
                                             [base-iep (br-max-u64 (with-view ([th (field tgt-snap hdr)]) (field th next-index-epoch))
                                                                   (with-view ([sh (field src-snap hdr)]) (field sh next-index-epoch)))]
                                             [base-seq (br-max-u64 (with-view ([th (field tgt-snap hdr)]) (field th next-page-id))
                                                                   (with-view ([sh (field src-snap hdr)]) (field sh next-page-id)))]
                                             [dst      (db-root-clone-struct src-root new-txid new-rid)]
                                             [next-tep (+ (let-view #:mut ([tc (field dst tables)])
                                                            (br-bump-table-epochs! tc base-tep))
                                                          1)]
                                             [next-iep (+ (let-view #:mut ([ic (field dst indexes)])
                                                            (br-bump-index-epochs! ic base-iep))
                                                          1)]
                                             [alloc    (cow-alloc-begin-object-unique cp base-seq src-segs)]
                                             [cat-tabs (vec-new #:types (CowCatalogTable))]
                                             [cat-idxs (vec-new #:types (CowCatalogIndex))]
                                             [meta-st  (BrFlag #f)])
                                        (let ([pub-rc : i32
                                               (handle
                                                 (begin
                                                   (db-root-sync-repl-schemas-for-epoch-bump! cp src-root dst new-txid)
                                                   (let-view #:mut ([tc (field dst tables)])
                                                     (table-chunk-flush-cow! tc cp alloc new-txid cat-tabs))
                                                   (let-view #:mut ([ic (field dst indexes)])
                                                     (index-chunk-flush-cow! ic cp alloc new-txid cat-idxs))
                                                   (let* ([tcnt        (trunc u32 (vec-len cat-tabs))]
                                                          [icnt        (trunc u32 (vec-len cat-idxs))]
                                                          [cat-data    (CowCatalogData tcnt icnt cat-tabs cat-idxs)]
                                                          [cat-bytes   (cow-catalog-encode cat-data)]
                                                          [new-cat-pid (handle
                                                                         (cow-pager-write-chain! cp alloc (COW_PT_CATALOG) new-txid cat-bytes)
                                                                         [(PageDiskIO) (perform DiskIO)])])
                                                     (cow-obj-append-active-segs! alloc src-segs)
                                                     (let* ([fl-bytes   (cow-freelist-encode src-segs)]
                                                            [new-fl-pid (handle
                                                                          (cow-pager-write-chain! cp alloc (COW_PT_FREELIST) new-txid fl-bytes)
                                                                          [(PageDiskIO) (perform DiskIO)])]
                                                            [next-seq   (cow-pager-flush-object-seg! cp alloc new-txid)]
                                                            [new-hdr    (CowMetaHdr new-txid
                                                                                    tgt-txid
                                                                                    new-cat-pid
                                                                                    new-txid
                                                                                    new-fl-pid
                                                                                    new-txid
                                                                                    next-seq
                                                                                    new-rid
                                                                                    next-tep
                                                                                    next-iep
                                                                                    new-txid (bytes-empty))]
                                                            [meta-bytes (cow-meta-encode new-hdr)])
                                                       (set-field! meta-st val #t)
                                                       (let ([_new-etag (with-view ([te (field tgt-snap etag)])
                                                                          (cow-pager-cas-meta-raw! cp tgt-rel te meta-bytes))])
                                                         0))))
                                                 [(CasConflict)
                                                  (let-view ([orphans (field alloc obj-segs)])
                                                    (let ([_d (cow-obj-delete-segs! cp orphans 0)]) (void)))
                                                  1]
                                                 [(DiskIO)
                                                  (let-view ([orphans (field alloc obj-segs)])
                                                    (if (field meta-st val)
                                                        (cow-obj-defer-segs! cp orphans (if (> tgt-txid 0) tgt-txid 1))
                                                        (let ([_d (cow-obj-delete-segs! cp orphans 0)]) (void))))
                                                  -1])])
                                          (cond
                                            [(= pub-rc 1) (recur (+ attempt 1))]
                                            [(< pub-rc 0) (BR_ERR)]
                                            [else
                                             ;; Queue target's displaced segments into meta/registry (re-defer on transient DiskIO).
                                             (let ([displaced (vec-new #:types (u64))])
                                               (br-retire-seg-diff! tgt-segs src-segs displaced)
                                               (when (> (vec-len displaced) 0)
                                                 (let ([qok : bool
                                                        (handle
                                                          (cow-pager-registry-retire-segs! cp displaced)
                                                          [(DiskIO)  #f]
                                                          [(Corrupt) #f])])
                                                   (when (not qok)
                                                     (cow-obj-defer-segs! cp displaced 1)))))
                                             (when (and is-promote? (= src-kind (DB_REF_BRANCH)))
                                               (br-update-branch-fork-txid! cp src-canon tgt-canon new-txid))
                                             ;; Refresh local engine if it is currently open on `target`.
                                             (let* ([cur-info (cow-pager-get-ref-info cp)]
                                                    [same-tgt (and (= (field cur-info ref-kind) (DB_REF_BRANCH))
                                                                   (with-view ([rn cur-info -> ref-name])
                                                                     (if (branch-is-main? rn)
                                                                         (branch-is-main? tgt-canon)
                                                                         (bytes-eq rn tgt-canon))))])
                                               (when same-tgt
                                                 (let ([_sy (db-engine-sync-remote-ex! eng)]) (void))))
                                             (BR_OK)])))))])]))])])))))
      [(DiskIO)  (BR_ERR)]
      [(Corrupt) (BR_CORRUPT)])))

(define-fn (db-engine-branch-reset! [eng : (Ref DbEngine)]
                                    [target-branch : (Ref Bytes)]
                                    [src-kind : i32]
                                    [src-name : (Ref Bytes)]) -> i32
  (match (let-view ([cv (field eng cow-pager)]) (cow-vec-opt cv))
    [(NoCowPager)
     (local-branch-reset-or-promote! eng target-branch src-kind src-name #f #t)]
    [(SomeCowPager cp-sh)
     (let-view ([cp (shared-deref cp-sh)])
       (if (not (cow-pager-is-object? cp))
           (local-branch-reset-or-promote! eng target-branch src-kind src-name #f #t)
           (handle
             (branch-reset-or-promote-inner! eng cp target-branch src-kind src-name #f #t)
             [(SuspendWait _tok) 0])))]))

(define-fn (db-engine-branch-promote! [eng : (Ref DbEngine)]
                                      [src-branch : (Ref Bytes)]
                                      [target-branch : (Ref Bytes)]
                                      [force? : bool]) -> i32
  (match (let-view ([cv (field eng cow-pager)]) (cow-vec-opt cv))
    [(NoCowPager)
     (local-branch-reset-or-promote! eng target-branch (DB_REF_BRANCH) src-branch #t force?)]
    [(SomeCowPager cp-sh)
     (let-view ([cp (shared-deref cp-sh)])
       (if (not (cow-pager-is-object? cp))
           (local-branch-reset-or-promote! eng target-branch (DB_REF_BRANCH) src-branch #t force?)
           (handle
             (branch-reset-or-promote-inner! eng cp target-branch (DB_REF_BRANCH) src-branch #t force?)
             [(SuspendWait _tok) 0])))]))

;; ============================================================================
;; 5. Branch-Safe Two-Phase Segment & Head Sweep
;; ============================================================================

(define-fn (br-head-is-live? [reg : (Ref BranchRegistry)] [kind : u8] [uid : u64]) -> bool
  (cond
    [(= kind (RETIRED_HEAD_BRANCH))
     (with-view ([bs reg -> branches])
       (vec-with-slice #:types (BranchEntry bool) bs
         (lambda ([s : (Ref (Slice BranchEntry n))] [n : u64])
           (loop ([i : u64 0]) #:invariant (<= i n)
             (cond
               [(= i n) #f]
               [(= (with-view ([e s -> (slice-at i)]) (field e head-uid)) uid) #t]
               [else (recur (+ i 1))])))))]
    [(= kind (RETIRED_HEAD_BASE))
     (with-view ([bs reg -> branches])
       (vec-with-slice #:types (BranchEntry bool) bs
         (lambda ([s : (Ref (Slice BranchEntry n))] [n : u64])
           (loop ([i : u64 0]) #:invariant (<= i n)
             (cond
               [(= i n) #f]
               [(= (with-view ([e s -> (slice-at i)]) (field e base-uid)) uid) #t]
               [else (recur (+ i 1))])))))]
    [else
     (with-view ([ss reg -> snapshots])
       (vec-with-slice #:types (SnapshotEntry bool) ss
         (lambda ([s : (Ref (Slice SnapshotEntry n))] [n : u64])
           (loop ([i : u64 0]) #:invariant (<= i n)
             (cond
               [(= i n) #f]
               [(= (with-view ([e s -> (slice-at i)]) (field e snap-uid)) uid) #t]
               [else (recur (+ i 1))])))))]))

(define-fn (br-scan-head-live-segs! [cp : (Ref CowPager)]
                                    [rel : (Ref Bytes)]
                                    [live : (Mut (HashMap u64 u64))]) -> bool
  #:effects (DiskIO Corrupt SuspendWait)
  (match (cow-pager-get-head-at-rel-key! cp rel)
    [(ObjHeadFound snap)
     (let ([segs (with-view ([h (field snap hdr)])
                   (cow-pager-load-seg-list-for-hdr cp h))])
       (br-seg-list-to-map! segs live)
       #t)]
    [(ObjHeadMissing)     #f]
    [(ObjHeadNotModified) #f]))

(define-fn (sweep-objects-inner! [cp : (Ref CowPager)]
                                 [grace-override : i64]) -> SweepStats
  #:effects (SuspendWait)
  (handle
    (loop ([attempt : u64 0]) #:invariant (<= attempt 16)
      (if (>= attempt 16)
          (SweepStats (BR_CONFLICT) 0 0 0 0 0 0 0)
          (match (cow-pager-load-registry cp)
            [(NoBranchReg)
             (SweepStats (BR_OK) 0 0 0 0 0 0 0)]
            [(SomeBranchReg reg reg-etag)
             (let* ([eff-grace (if (< grace-override 0)
                                   (field reg grace-ttl-ms)
                                   (zext u64 grace-override))]
                    [now-ms    (sqlite_obj_wall_ms)]
                    [live      (hashmap-new #:types (u64 u64))])
               (var [b-scanned : u64 0])
               (var [s-scanned : u64 0])
               (var [reaped-exp : u64 0])
               ;; 0. Auto-reap TTL-expired branches (`expires-at-ms > 0 && now-ms >= expires-at-ms`)
               (let ([kept-bs (vec-new #:types (BranchEntry))]
                     [nb0     (with-view ([bs reg -> branches]) (vec-len bs))])
                 (loop ([i : u64 0]) #:invariant (<= i nb0)
                   (when (< i nb0)
                     (let ([exp-ms (with-view ([bs reg -> branches])
                                     (vec-with-slice #:types (BranchEntry u64) bs
                                       (lambda ([s : (Ref (Slice BranchEntry n))] [n : u64])
                                         (if (< i n) (with-view ([e s -> (slice-at i)]) (field e expires-at-ms)) 0))))]
                           [uid    (with-view ([bs reg -> branches])
                                     (vec-with-slice #:types (BranchEntry u64) bs
                                       (lambda ([s : (Ref (Slice BranchEntry n))] [n : u64])
                                         (if (< i n) (with-view ([e s -> (slice-at i)]) (field e head-uid)) 0))))]
                           [buid   (with-view ([bs reg -> branches])
                                     (vec-with-slice #:types (BranchEntry u64) bs
                                       (lambda ([s : (Ref (Slice BranchEntry n))] [n : u64])
                                         (if (< i n) (with-view ([e s -> (slice-at i)]) (field e base-uid)) 0))))])
                       (if (and (> exp-ms 0) (>= now-ms exp-ms))
                           (begin
                             (set! reaped-exp (+ reaped-exp 1))
                             (when (> uid 0)
                               (let* ([rel  (branch-format-head-rel-key uid)]
                                      [segs : (Vec CowFreedPage)
                                       (handle
                                         (match (cow-pager-get-head-at-rel-key! cp rel)
                                           [(ObjHeadFound snap)
                                            (with-view ([h (field snap hdr)])
                                              (cow-pager-load-seg-list-for-hdr cp h))]
                                           [(ObjHeadMissing)     (vec-new #:types (CowFreedPage))]
                                           [(ObjHeadNotModified) (vec-new #:types (CowFreedPage))])
                                         [(Corrupt) (vec-new #:types (CowFreedPage))])])
                                 (br-retire-seg-list! reg segs now-ms)
                                 (branch-registry-add-retired-head! reg (RETIRED_HEAD_BRANCH) uid now-ms)))
                             (when (> buid 0)
                               (let* ([brel  (branch-format-snap-rel-key buid)]
                                      [bsegs : (Vec CowFreedPage)
                                       (handle
                                         (match (cow-pager-get-head-at-rel-key! cp brel)
                                           [(ObjHeadFound snap)
                                            (with-view ([h (field snap hdr)])
                                              (cow-pager-load-seg-list-for-hdr cp h))]
                                           [(ObjHeadMissing)     (vec-new #:types (CowFreedPage))]
                                           [(ObjHeadNotModified) (vec-new #:types (CowFreedPage))])
                                         [(Corrupt) (vec-new #:types (CowFreedPage))])])
                                 (br-retire-seg-list! reg bsegs now-ms)
                                 (branch-registry-add-retired-head! reg (RETIRED_HEAD_BASE) buid now-ms))))
                           (with-view ([bs reg -> branches])
                             (vec-with-slice #:types (BranchEntry Unit) bs
                               (lambda ([s : (Ref (Slice BranchEntry n))] [n : u64])
                                 (when (< i n)
                                   (let-view ([e (slice-at s i)])
                                     (with-view ([nm e -> name] [pn e -> parent-name])
                                       (vec-push! kept-bs (BranchEntry (bytes-clone nm)
                                                                       (field e head-uid)
                                                                       (bytes-clone pn)
                                                                       (field e parent-is-snap)
                                                                       (field e fork-txid)
                                                                       (field e created-at-ms)
                                                                       (field e base-uid)
                                                                       (field e expires-at-ms)))))))))))
                     (recur (+ i 1))))
                 (when (> reaped-exp 0)
                   (set-field! reg branches kept-bs)))
               ;; 1. Scan "main" head
               (let ([main-rel (bytes-lit #"meta/head")])
                 (when (br-scan-head-live-segs! cp main-rel live)
                   (set! b-scanned (+ b-scanned 1))))
               ;; 2. Scan all registered branches & their merge-base manifests (fail-closed on missing head!)
               (let ([nb (with-view ([bs reg -> branches]) (vec-len bs))])
                 (loop ([i : u64 0]) #:invariant (<= i nb)
                   (when (< i nb)
                     (let* ([uid  (with-view ([bs reg -> branches])
                                    (vec-with-slice #:types (BranchEntry u64) bs
                                      (lambda ([s : (Ref (Slice BranchEntry n))] [n : u64])
                                        (if (< i n) (with-view ([e s -> (slice-at i)]) (field e head-uid)) 0))))]
                            [buid (with-view ([bs reg -> branches])
                                    (vec-with-slice #:types (BranchEntry u64) bs
                                      (lambda ([s : (Ref (Slice BranchEntry n))] [n : u64])
                                        (if (< i n) (with-view ([e s -> (slice-at i)]) (field e base-uid)) 0))))]
                            [rel  (branch-format-head-rel-key uid)])
                       (when (> uid 0)
                         (if (br-scan-head-live-segs! cp rel live)
                             (set! b-scanned (+ b-scanned 1))
                             (perform Corrupt)))
                       (when (> buid 0)
                         (let ([brel (branch-format-snap-rel-key buid)])
                           (let ([_ok (br-scan-head-live-segs! cp brel live)]) (void)))))
                     (recur (+ i 1)))))
               ;; 3. Scan all registered snapshots (fail-closed on missing head!)
               (let ([ns (with-view ([ss reg -> snapshots]) (vec-len ss))])
                 (loop ([i : u64 0]) #:invariant (<= i ns)
                   (when (< i ns)
                     (let* ([uid (with-view ([ss reg -> snapshots])
                                   (vec-with-slice #:types (SnapshotEntry u64) ss
                                     (lambda ([s : (Ref (Slice SnapshotEntry n))] [n : u64])
                                       (if (< i n) (with-view ([e s -> (slice-at i)]) (field e snap-uid)) 0))))]
                            [rel (branch-format-snap-rel-key uid)])
                       (when (> uid 0)
                         (if (br-scan-head-live-segs! cp rel live)
                             (set! s-scanned (+ s-scanned 1))
                             (perform Corrupt))))
                     (recur (+ i 1)))))
               ;; 4. Partition retired segments
               (let ([segs-del  (vec-new #:types (RetiredSegEntry))]
                     [new-rsegs (vec-new #:types (RetiredSegEntry))]
                     [heads-del (vec-new #:types (RetiredHeadEntry))]
                     [new-rheads (vec-new #:types (RetiredHeadEntry))])
                 (var [kept-grace : u64 0])
                 (var [drop-live  : u64 0])
                 (with-view ([rs reg -> retired-segs])
                   (vec-with-slice #:types (RetiredSegEntry Unit) rs
                     (lambda ([s : (Ref (Slice RetiredSegEntry n))] [n : u64])
                       (for-index ([i n])
                         (let-view ([e (slice-at s i)])
                           (let ([sid (field e seg-id)]
                                 [rat (field e retired-at-ms)])
                             (cond
                               [(br-u64set-contains? live sid)
                                (set! drop-live (+ drop-live 1))]
                               [(or (= eff-grace 0)
                                    (and (>= now-ms rat) (>= (- now-ms rat) eff-grace)))
                                (vec-push! segs-del (RetiredSegEntry sid rat))]
                               [else
                                (set! kept-grace (+ kept-grace 1))
                                (vec-push! new-rsegs (RetiredSegEntry sid rat))])))))))
                 ;; 5. Partition retired heads
                 (with-view ([hs reg -> retired-heads])
                   (vec-with-slice #:types (RetiredHeadEntry Unit) hs
                     (lambda ([s : (Ref (Slice RetiredHeadEntry n))] [n : u64])
                       (for-index ([i n])
                         (let-view ([e (slice-at s i)])
                           (let ([knd (field e kind)]
                                 [uid (field e uid)]
                                 [rat (field e retired-at-ms)])
                             (cond
                               [(br-head-is-live? reg knd uid) (void)]
                               [(or (= eff-grace 0)
                                    (and (>= now-ms rat) (>= (- now-ms rat) eff-grace)))
                                (vec-push! heads-del (RetiredHeadEntry knd uid rat))]
                               [else
                                (vec-push! new-rheads (RetiredHeadEntry knd uid rat))])))))))
                 (let ([nd-seg  (vec-len segs-del)]
                       [nd-head (vec-len heads-del)]
                       [live-n  (hashmap-len live)])
                   (if (and (= nd-seg 0) (= nd-head 0) (= drop-live 0) (= reaped-exp 0))
                       (SweepStats (BR_OK) b-scanned s-scanned live-n 0 0 kept-grace 0)
                       (begin
                         ;; Physically DELETE unreachable expired segments & heads FIRST, keeping any
                         ;; failed DELETEs in `new-rsegs`/`new-rheads` so transient errors or crashes
                         ;; never orphan objects (S3 DELETE is idempotent across CAS retries).
                         (var [del-s : u64 0])
                         (loop ([i : u64 0]) #:invariant (<= i nd-seg)
                           (when (< i nd-seg)
                             (let ([sid (vec-with-slice #:types (RetiredSegEntry u64) segs-del
                                          (lambda ([s : (Ref (Slice RetiredSegEntry n))] [n : u64])
                                            (if (< i n) (with-view ([e s -> (slice-at i)]) (field e seg-id)) 0)))]
                                   [rat (vec-with-slice #:types (RetiredSegEntry u64) segs-del
                                          (lambda ([s : (Ref (Slice RetiredSegEntry n))] [n : u64])
                                            (if (< i n) (with-view ([e s -> (slice-at i)]) (field e retired-at-ms)) 0)))])
                               (when (> sid 0)
                                 (if (cow-pager-delete-object-seg! cp sid)
                                     (set! del-s (+ del-s 1))
                                     (vec-push! new-rsegs (RetiredSegEntry sid rat)))))
                             (recur (+ i 1))))
                         (var [del-h : u64 0])
                         (var [del-b : u64 0])
                         (loop ([j : u64 0]) #:invariant (<= j nd-head)
                           (when (< j nd-head)
                             (let* ([knd (vec-with-slice #:types (RetiredHeadEntry u8) heads-del
                                           (lambda ([s : (Ref (Slice RetiredHeadEntry n))] [n : u64])
                                             (if (< j n) (with-view ([e s -> (slice-at j)]) (field e kind)) (trunc u8 0))))]
                                    [uid (vec-with-slice #:types (RetiredHeadEntry u64) heads-del
                                           (lambda ([s : (Ref (Slice RetiredHeadEntry n))] [n : u64])
                                             (if (< j n) (with-view ([e s -> (slice-at j)]) (field e uid)) 0)))]
                                    [rat (vec-with-slice #:types (RetiredHeadEntry u64) heads-del
                                           (lambda ([s : (Ref (Slice RetiredHeadEntry n))] [n : u64])
                                             (if (< j n) (with-view ([e s -> (slice-at j)]) (field e retired-at-ms)) 0)))]
                                    [rel (if (or (= knd (RETIRED_HEAD_SNAPSHOT)) (= knd (RETIRED_HEAD_BASE)))
                                             (branch-format-snap-rel-key uid)
                                             (branch-format-head-rel-key uid))])
                               (when (> uid 0)
                                 (if (cow-pager-delete-meta-raw! cp rel)
                                     (if (= knd (RETIRED_HEAD_BASE))
                                         (set! del-b (+ del-b 1))
                                         (set! del-h (+ del-h 1)))
                                     (vec-push! new-rheads (RetiredHeadEntry knd uid rat)))))
                             (recur (+ j 1))))
                         (if (and (= del-s 0) (= del-h 0) (= del-b 0) (= drop-live 0) (= reaped-exp 0))
                             (SweepStats (BR_OK) b-scanned s-scanned live-n 0 0 kept-grace 0)
                             (begin
                               (set-field! reg retired-segs new-rsegs)
                               (set-field! reg retired-heads new-rheads)
                               (set-field! reg gen (+ (field reg gen) 1))
                               (let ([cas-ok : bool
                                      (handle
                                        (let ([_ne (cow-pager-cas-registry! cp reg reg-etag)]) #t)
                                        [(CasConflict) #f])])
                                 (if (not cas-ok)
                                     (recur (+ attempt 1))
                                     (SweepStats (BR_OK) b-scanned s-scanned live-n del-s del-h kept-grace drop-live))))))))))]) ))
    [(DiskIO)  (SweepStats (BR_ERR) 0 0 0 0 0 0 0)]
    [(Corrupt) (SweepStats (BR_CORRUPT) 0 0 0 0 0 0 0)]))

(define-fn (db-engine-sweep-objects! [eng : (Ref DbEngine)] [grace-override : i64]) -> SweepStats
  (match (let-view ([cv (field eng cow-pager)]) (cow-vec-opt cv))
    [(NoCowPager) (local-sweep! eng)]
    [(SomeCowPager cp-sh)
     (let-view ([cp (shared-deref cp-sh)])
       (if (not (cow-pager-is-object? cp))
           (local-sweep! eng)
           (handle
             (sweep-objects-inner! cp grace-override)
             [(SuspendWait _tok) 0])))]))

;; Run after a GC/VACUUM. On a store with remote readers that GC only retires segments, so this
;; deletes what earlier GCs retired longer than the registry's grace period ago; otherwise nothing
;; would reclaim them on a database that never calls sweep. Skipped while this engine has open
;; snapshots, because sweep does not check for local readers. Errors are left to the next GC.
(define-fn (db-engine-sweep-after-gc! [eng : (Ref DbEngine)] [extra-active-snaps : u64]) -> Unit
  (match (let-view ([cv (field eng cow-pager)]) (cow-vec-opt cv))
    [(NoCowPager) (void)]
    [(SomeCowPager cp-sh)
     (let-view ([cp (shared-deref cp-sh)])
       (when (and (cow-pager-is-object? cp)
                  (cow-pager-has-remote-readers? cp)
                  (not (cow-obj-has-active-readers? eng cp extra-active-snaps)))
         (let ([_st (db-engine-sweep-objects! eng -1)]) (void))))]))

;; ============================================================================
;; 5B. Branch Switching (`USE BRANCH`), Merge-Base Update & Local Branching
;; ============================================================================

(define-fn (branch-switch-object-inner! [eng : (Ref DbEngine)]
                                        [cp : (Ref CowPager)]
                                        [name : (Ref Bytes)]) -> i32
  #:effects (SuspendWait)
  (when (cow-pager-read-only? cp)
    (return (BR_CONFLICT)))
  (when (and (not (branch-is-main? name)) (not (branch-valid-ref-name? name)))
    (return (BR_INVALID)))
  (handle
    (let ([reg-etag (bytes-empty)])
      (let ([reg (br-load-reg-or-empty cp reg-etag)])
        (match (br-resolve-ref reg (DB_REF_BRANCH) name)
          [(NoRefKey) (BR_NOT_FOUND)]
          [(SomeRefKey rel _uid canon)
           (match (cow-pager-get-head-at-rel-key! cp rel)
             [(ObjHeadMissing)     (BR_NOT_FOUND)]
             [(ObjHeadNotModified) (BR_ERR)]
             [(ObjHeadFound snap)
              (if (and (cow-pager-set-head-rel-key! cp rel)
                       (cow-pager-set-ref-info! cp (DB_REF_BRANCH) canon)
                       (db-engine-switch-object-snap! eng cp snap))
                  (BR_OK)
                  (BR_ERR))])])))
    [(DiskIO)  (BR_ERR)]
    [(Corrupt) (BR_CORRUPT)]))

;; Advance a branch's merge base (`base-uid` + `fork-txid`) to `target`'s current head after 3-way merge.
(define-fn (branch-update-base-object-inner! [cp : (Ref CowPager)]
                                             [branch-name : (Ref Bytes)]
                                             [target-name0 : (Ref Bytes)]) -> i32
  #:effects (SuspendWait)
  (when (or (not (branch-valid-ref-name? branch-name)) (branch-is-main? branch-name))
    (return (BR_INVALID)))
  (let ([target-name (if (= (bytes-len target-name0) 0) (bytes-lit #"main") (bytes-clone target-name0))])
    (handle
      (loop ([attempt : u64 0]) #:invariant (<= attempt 16)
        (if (>= attempt 16)
            (BR_CONFLICT)
            (let ([reg-etag (bytes-empty)])
              (let ([reg (br-load-reg-or-empty cp reg-etag)])
                (let ([bidx (branch-registry-find-branch-idx reg branch-name)])
                  (if (< bidx 0)
                      (BR_NOT_FOUND)
                      (match (br-resolve-ref reg (DB_REF_BRANCH) target-name)
                        [(NoRefKey) (BR_NOT_FOUND)]
                        [(SomeRefKey tgt-rel _tuid _tcanon)
                         (match (cow-pager-get-meta-raw! cp tgt-rel)
                           [(ObjMetaMissing) (BR_NOT_FOUND)]
                           [(ObjMetaFound head-bytes _et)
                            (when (!= (bytes-len head-bytes) 4096) (perform Corrupt))
                            (let* ([hdr      (cow-meta-decode head-bytes)]
                                   [new-txid (field hdr txid)]
                                   [new-buid (br-alloc-uid reg)]
                                   [new-brel (branch-format-snap-rel-key new-buid)]
                                   [empty-et (bytes-empty)]
                                   [put-ok : bool
                                    (handle
                                      (let ([_e (cow-pager-cas-meta-raw! cp new-brel empty-et head-bytes)]) #t)
                                      [(CasConflict) #f])])
                              (if (not put-ok)
                                  (recur (+ attempt 1))
                                  (let ([old-buid (branch-registry-find-branch-base-uid reg branch-name)]
                                        [now-ms   (sqlite_obj_wall_ms)])
                                    (with-view #:mut ([bs reg -> branches])
                                      (vec-with-mut-slice #:types (BranchEntry Unit) bs
                                        (lambda ([s : (Mut (Slice BranchEntry n))] [n : u64])
                                          (let ([bi (zext u64 bidx)])
                                            (when (< bi n)
                                              (with-view #:mut ([e s -> (slice-at bi)])
                                                (set-field! e base-uid new-buid)
                                                (set-field! e fork-txid new-txid)))))))
                                    (when (> old-buid 0)
                                      (branch-registry-add-retired-head! reg (RETIRED_HEAD_BASE) old-buid now-ms))
                                    (set-field! reg gen (+ (field reg gen) 1))
                                    (let ([cas-ok : bool
                                           (handle
                                             (let ([_ne (cow-pager-cas-registry! cp reg reg-etag)]) #t)
                                             [(CasConflict) #f])])
                                      (if cas-ok
                                          (BR_OK)
                                          (begin
                                            (br-delete-meta-retry! cp new-brel)
                                            (recur (+ attempt 1))))))))])])))))))
      [(DiskIO)  (BR_ERR)]
      [(Corrupt) (BR_CORRUPT)])))

;; --- Local Branching (`:memory:` and POSIX disk / OPFS) ---

(define-fn (local-find-branch-idx [bs : (Ref (Vec LocalBranchEntry))] [name : (Ref Bytes)]) -> i64
  (vec-with-slice #:types (LocalBranchEntry i64) bs
    (lambda ([s : (Ref (Slice LocalBranchEntry n))] [n : u64])
      (loop ([i : u64 0]) #:invariant (<= i n)
        (cond
          [(= i n) -1]
          [(with-view ([e s -> (slice-at i)] [en e -> name]) (bytes-eq en name))
           (zext i64 i)]
          [else (recur (+ i 1))])))))

(define-fn (local-find-snap-idx [ss : (Ref (Vec LocalSnapshotEntry))] [name : (Ref Bytes)]) -> i64
  (vec-with-slice #:types (LocalSnapshotEntry i64) ss
    (lambda ([s : (Ref (Slice LocalSnapshotEntry n))] [n : u64])
      (loop ([i : u64 0]) #:invariant (<= i n)
        (cond
          [(= i n) -1]
          [(with-view ([e s -> (slice-at i)] [en e -> name]) (bytes-eq en name))
           (zext i64 i)]
          [else (recur (+ i 1))])))))

(define-fn (local-branches-remove-idx [src : (Ref (Vec LocalBranchEntry))] [drop-i : u64]) -> (Vec LocalBranchEntry)
  (let* ([n   (vec-len src)]
         [out (vec-with-cap #:types (LocalBranchEntry) (if (> n 0) (- n 1) 0))])
    (vec-with-slice #:types (LocalBranchEntry Unit) src
      (lambda ([s : (Ref (Slice LocalBranchEntry slen))] [slen : u64])
        (for-index ([i slen])
          (when (!= i drop-i)
            (let-view ([e (slice-at s i)])
              (with-view ([nm e -> name] [rt e -> root] [br e -> base-root] [pn e -> parent-name])
                (vec-push! out (LocalBranchEntry (bytes-clone nm)
                                                 (shared-clone rt)
                                                 (shared-clone br)
                                                 (bytes-clone pn)
                                                 (field e parent-is-snap)
                                                 (field e fork-txid)
                                                 (field e created-at-ms)
                                                 (field e expires-at-ms)))))))))
    out))

(define-fn (local-snaps-remove-idx [src : (Ref (Vec LocalSnapshotEntry))] [drop-i : u64]) -> (Vec LocalSnapshotEntry)
  (let* ([n   (vec-len src)]
         [out (vec-with-cap #:types (LocalSnapshotEntry) (if (> n 0) (- n 1) 0))])
    (vec-with-slice #:types (LocalSnapshotEntry Unit) src
      (lambda ([s : (Ref (Slice LocalSnapshotEntry slen))] [slen : u64])
        (for-index ([i slen])
          (when (!= i drop-i)
            (let-view ([e (slice-at s i)])
              (with-view ([nm e -> name] [rt e -> root] [sb e -> source-branch])
                (vec-push! out (LocalSnapshotEntry (bytes-clone nm)
                                                   (shared-clone rt)
                                                   (bytes-clone sb)
                                                   (field e txid)
                                                   (field e created-at-ms)))))))))
    out))

;; Pin `.shm` at `txid` on POSIX disk while any local branch/snapshot exists so no on-disk
;; page referenced by a local branch or snapshot can ever be recycled by commits on `main`.
(define-fn (local-ensure-shm-pin! [eng : (Ref DbEngine)] [st : (Mut LocalBranchStore)] [txid : u64]) -> Unit
  (match (let-view ([cv (field eng cow-pager)]) (cow-vec-opt cv))
    [(NoCowPager) (void)]
    [(SomeCowPager cp-sh)
     (let ([shm (let-view ([cp (shared-deref cp-sh)])
                  (if (cow-pager-is-object? cp) 0 (cow-pager-shm-handle cp)))])
       (when (!= shm 0)
         (let ([cur-slot (with-view ([p st -> shm-pin]) (field p shm-slot))])
           (when (< cur-slot 0)
             (let* ([pin-v (if (> txid 0) txid 1)]
                    [slot  (sqlite_shm_pin_reader shm pin-v)])
               (when (>= slot 0)
                 (set-field! st shm-pin (tx-shm-pin-posix shm slot))
                 (set-field! st pinned-txid pin-v)))))))]))

(define-fn (local-maybe-release-shm-pin! [st : (Mut LocalBranchStore)]) -> Unit
  (let ([nb (with-view ([bs st -> branches]) (vec-len bs))]
        [ns (with-view ([ss st -> snapshots]) (vec-len ss))])
    (when (and (= nb 0) (= ns 0))
      (set-field! st shm-pin (tx-shm-pin-empty))
      (set-field! st pinned-txid 0))))

;; Sync `eng.root-ptr` back into the currently active slot of `st`.
(define-fn (local-sync-cur-root! [eng : (Ref DbEngine)] [st : (Mut LocalBranchStore)]) -> Unit
  (let ([live (db-engine-snapshot-clone eng)]
        [on-main (with-view ([cb st -> current-branch]) (branch-is-main? cb))])
    (if on-main
        (set-field! st main-root (SomeDbRoot live))
        (let ([bidx (with-view ([bs st -> branches] [cb st -> current-branch])
                      (local-find-branch-idx bs cb))])
          (when (>= bidx 0)
            (let ([bi (zext u64 bidx)])
              (with-view #:mut ([bs st -> branches])
                (vec-with-mut-slice #:types (LocalBranchEntry Unit) bs
                  (lambda ([s : (Mut (Slice LocalBranchEntry n))] [n : u64])
                    (when (< bi n)
                      (with-view #:mut ([e s -> (slice-at bi)])
                        (set-field! e root (shared-clone live)))))))))))))

(define-fn (local-resolve-root-locked [eng : (Ref DbEngine)]
                                      [st : (Mut LocalBranchStore)]
                                      [ref-kind : i32]
                                      [ref-name : (Ref Bytes)]) -> OptDbRoot
  (local-sync-cur-root! eng st)
  (if (= ref-kind (DB_REF_SNAPSHOT))
      (let ([sidx (with-view ([ss st -> snapshots]) (local-find-snap-idx ss ref-name))])
        (if (< sidx 0)
            (NoDbRoot)
            (let ([si (zext u64 sidx)])
              (with-view ([ss st -> snapshots])
                (vec-with-slice #:types (LocalSnapshotEntry OptDbRoot) ss
                  (lambda ([s : (Ref (Slice LocalSnapshotEntry n))] [n : u64])
                    (if (< si n)
                        (with-view ([e s -> (slice-at si)] [rt e -> root])
                          (SomeDbRoot (shared-clone rt)))
                        (NoDbRoot))))))))
      (if (branch-is-main? ref-name)
          (with-view ([mr st -> main-root])
            (match mr
              [(NoDbRoot)     (SomeDbRoot (db-engine-snapshot-clone eng))]
              [(SomeDbRoot r) (SomeDbRoot (shared-clone r))]))
          (let ([bidx (with-view ([bs st -> branches]) (local-find-branch-idx bs ref-name))])
            (if (< bidx 0)
                (NoDbRoot)
                (let ([bi (zext u64 bidx)])
                  (with-view ([bs st -> branches])
                    (vec-with-slice #:types (LocalBranchEntry OptDbRoot) bs
                      (lambda ([s : (Ref (Slice LocalBranchEntry n))] [n : u64])
                        (if (< bi n)
                            (with-view ([e s -> (slice-at bi)] [rt e -> root])
                              (SomeDbRoot (shared-clone rt)))
                            (NoDbRoot)))))))))))

(define-fn (local-branch-create-ex! [eng : (Ref DbEngine)]
                                    [new-name : (Ref Bytes)]
                                    [src-kind : i32]
                                    [src-name0 : (Ref Bytes)]
                                    [expires-at-ms : u64]) -> i32
  (when (or (not (branch-valid-ref-name? new-name)) (branch-is-main? new-name))
    (return (BR_INVALID)))
  (with-view ([st (mutex-lock-view (field eng local-branches))])
    (if (>= (with-view ([bs st -> branches]) (local-find-branch-idx bs new-name)) 0)
        (BR_EXISTS)
        (let* ([use-cur?  (and (= src-kind (DB_REF_BRANCH)) (= (bytes-len src-name0) 0))]
               [src-name  (if use-cur?
                              (with-view ([cb st -> current-branch]) (bytes-clone cb))
                              (if (and (= src-kind (DB_REF_BRANCH)) (branch-is-main? src-name0))
                                  (bytes-lit #"main")
                                  (bytes-clone src-name0)))]
               [src-opt   (local-resolve-root-locked eng st src-kind src-name)])
          (match src-opt
            [(NoDbRoot) (BR_NOT_FOUND)]
            [(SomeDbRoot sr)
             (let ([txid (db-root-commit-seq sr)]
                   [now  (sqlite_obj_wall_ms)]
                   [pis  (trunc u8 (if (= src-kind (DB_REF_SNAPSHOT)) 1 0))])
               (local-ensure-shm-pin! eng st txid)
               (with-view #:mut ([bs st -> branches])
                 (vec-push! bs (LocalBranchEntry (bytes-clone new-name)
                                                 (shared-clone sr)
                                                 sr
                                                 src-name
                                                 pis
                                                 txid
                                                 now
                                                 expires-at-ms)))
               (BR_OK))])))))

(define-fn (local-snapshot-create! [eng : (Ref DbEngine)]
                                   [snap-name : (Ref Bytes)]
                                   [src-branch0 : (Ref Bytes)]) -> i32
  (when (not (branch-valid-ref-name? snap-name))
    (return (BR_INVALID)))
  (with-view ([st (mutex-lock-view (field eng local-branches))])
    (if (>= (with-view ([ss st -> snapshots]) (local-find-snap-idx ss snap-name)) 0)
        (BR_EXISTS)
        (let* ([use-cur?  (= (bytes-len src-branch0) 0)]
               [src-name  (if use-cur?
                              (with-view ([cb st -> current-branch]) (bytes-clone cb))
                              (if (branch-is-main? src-branch0)
                                  (bytes-lit #"main")
                                  (bytes-clone src-branch0)))]
               [src-opt   (local-resolve-root-locked eng st (DB_REF_BRANCH) src-name)])
          (match src-opt
            [(NoDbRoot) (BR_NOT_FOUND)]
            [(SomeDbRoot sr)
             (let ([txid (db-root-commit-seq sr)]
                   [now  (sqlite_obj_wall_ms)])
               (local-ensure-shm-pin! eng st txid)
               (with-view #:mut ([ss st -> snapshots])
                 (vec-push! ss (LocalSnapshotEntry (bytes-clone snap-name)
                                                   sr
                                                   src-name
                                                   txid
                                                   now)))
               (BR_OK))])))))

(define-fn (local-branch-delete! [eng : (Ref DbEngine)] [name : (Ref Bytes)]) -> i32
  (when (or (not (branch-valid-ref-name? name)) (branch-is-main? name))
    (return (BR_INVALID)))
  (with-view ([st (mutex-lock-view (field eng local-branches))])
    (if (with-view ([cb st -> current-branch]) (bytes-eq cb name))
        (BR_CONFLICT)
        (let ([bidx (with-view ([bs st -> branches]) (local-find-branch-idx bs name))])
          (if (< bidx 0)
              (BR_NOT_FOUND)
              (let ([new-bs (with-view ([bs st -> branches]) (local-branches-remove-idx bs (zext u64 bidx)))])
                (set-field! st branches new-bs)
                (local-maybe-release-shm-pin! st)
                (BR_OK)))))))

(define-fn (local-snapshot-delete! [eng : (Ref DbEngine)] [name : (Ref Bytes)]) -> i32
  (when (not (branch-valid-ref-name? name))
    (return (BR_INVALID)))
  (with-view ([st (mutex-lock-view (field eng local-branches))])
    (let ([sidx (with-view ([ss st -> snapshots]) (local-find-snap-idx ss name))])
      (if (< sidx 0)
          (BR_NOT_FOUND)
          (let ([new-ss (with-view ([ss st -> snapshots]) (local-snaps-remove-idx ss (zext u64 sidx)))])
            (set-field! st snapshots new-ss)
            (local-maybe-release-shm-pin! st)
            (BR_OK))))))

(define-fn (local-branch-switch! [eng : (Ref DbEngine)] [name0 : (Ref Bytes)]) -> i32
  (let* ([to-main? (branch-is-main? name0)]
         [name     (if to-main? (bytes-lit #"main") (bytes-clone name0))])
    (when (and (not to-main?) (not (branch-valid-ref-name? name)))
      (return (BR_INVALID)))
    (var [need-sync-main : bool #f])
    (let ([rc : i32
           (with-view ([st (mutex-lock-view (field eng local-branches))])
             (let ([same? (with-view ([cb st -> current-branch]) (bytes-eq cb name))])
               (if same?
                   (BR_OK)
                   (begin
                     (local-sync-cur-root! eng st)
                     (if to-main?
                         (let ([mopt (with-view ([mr st -> main-root])
                                       (match mr
                                         [(NoDbRoot)     (NoDbRoot)]
                                         [(SomeDbRoot r) (SomeDbRoot (shared-clone r))]))])
                           (set-field! st current-branch (bytes-lit #"main"))
                           (db-engine-set-local-branch-active! eng #f)
                           (match mopt
                             [(NoDbRoot)     (void)]
                             [(SomeDbRoot r) (db-engine-publish-root! eng r)])
                           (set! need-sync-main #t)
                           (BR_OK))
                         (let ([bidx (with-view ([bs st -> branches]) (local-find-branch-idx bs name))])
                           (if (< bidx 0)
                               (BR_NOT_FOUND)
                               (let ([bi (zext u64 bidx)])
                                 (let ([ropt (with-view ([bs st -> branches])
                                               (vec-with-slice #:types (LocalBranchEntry OptDbRoot) bs
                                                 (lambda ([s : (Ref (Slice LocalBranchEntry n))] [n : u64])
                                                   (if (< bi n)
                                                       (with-view ([e s -> (slice-at bi)] [rt e -> root])
                                                         (SomeDbRoot (shared-clone rt)))
                                                       (NoDbRoot)))))])
                                   (match ropt
                                     [(NoDbRoot) (BR_NOT_FOUND)]
                                     [(SomeDbRoot r)
                                      (set-field! st current-branch (bytes-clone name))
                                      (db-engine-set-local-branch-active! eng #t)
                                      (db-engine-publish-root! eng r)
                                      (BR_OK)]))))))))))])
      (when (and (= rc (BR_OK)) need-sync-main)
        (let ([_sy (db-engine-sync-cow! eng)]) (void)))
      rc)))

(define-fn (local-branch-current [eng : (Ref DbEngine)]) -> Bytes
  (with-view ([st (mutex-lock-view (field eng local-branches))])
    (with-view ([cb st -> current-branch]) (bytes-clone cb))))

(define-fn (local-branch-reset-or-promote! [eng : (Ref DbEngine)]
                                           [target-name0 : (Ref Bytes)]
                                           [src-kind : i32]
                                           [src-name : (Ref Bytes)]
                                           [is-promote? : bool]
                                           [force? : bool]) -> i32
  (let* ([tgt-main?   (branch-is-main? target-name0)]
         [target-name (if tgt-main? (bytes-lit #"main") (bytes-clone target-name0))])
    (when (and (not tgt-main?) (not (branch-valid-ref-name? target-name)))
      (return (BR_INVALID)))
    (var [posix-flush-root : OptDbRoot (NoDbRoot)])
    (var [was-on-scratch   : bool #f])
    (var [scratch-root     : OptDbRoot (NoDbRoot)])
    (let ([rc : i32
           (with-view ([st (mutex-lock-view (field eng local-branches))])
             (local-sync-cur-root! eng st)
             (let ([tgt-opt (local-resolve-root-locked eng st (DB_REF_BRANCH) target-name)])
               (match tgt-opt
                 [(NoDbRoot) (BR_NOT_FOUND)]
                 [(SomeDbRoot tgt-root)
                  (let ([src-opt (local-resolve-root-locked eng st src-kind src-name)])
                    (match src-opt
                      [(NoDbRoot) (BR_NOT_FOUND)]
                      [(SomeDbRoot src-root)
                       (let* ([tgt-txid (db-root-commit-seq tgt-root)]
                              [ff-ok : bool
                               (if (or (not is-promote?) force?)
                                   #t
                                   (if (!= src-kind (DB_REF_BRANCH))
                                       #f
                                       (let ([sidx (with-view ([bs st -> branches]) (local-find-branch-idx bs src-name))])
                                         (if (< sidx 0)
                                             #f
                                             (let ([si (zext u64 sidx)])
                                               (with-view ([bs st -> branches])
                                                 (vec-with-slice #:types (LocalBranchEntry bool) bs
                                                   (lambda ([s : (Ref (Slice LocalBranchEntry n))] [n : u64])
                                                     (if (< si n)
                                                         (with-view ([e s -> (slice-at si)] [pn e -> parent-name])
                                                           (and (= (field e parent-is-snap) 0)
                                                                (bytes-eq pn target-name)
                                                                (= (field e fork-txid) tgt-txid)))
                                                         #f)))))))))])
                         (if (not ff-ok)
                             (BR_CONFLICT)
                             (let ([cur-is-tgt (with-view ([cb st -> current-branch]) (bytes-eq cb target-name))])
                               (if (and tgt-main? (db-engine-is-cow? eng) (not (db-engine-is-object? eng)))
                                   ;; Defer durable POSIX disk publish until after releasing `local-branches` mutex
                                   (begin
                                     (set! posix-flush-root (SomeDbRoot (shared-clone src-root)))
                                     (when (not cur-is-tgt)
                                       (set! was-on-scratch #t)
                                       (set! scratch-root (SomeDbRoot (db-engine-snapshot-clone eng))))
                                     (BR_OK))
                                   (begin
                                     (if tgt-main?
                                         (set-field! st main-root (SomeDbRoot (shared-clone src-root)))
                                         (let ([tidx (with-view ([bs st -> branches]) (local-find-branch-idx bs target-name))])
                                           (when (>= tidx 0)
                                             (let ([ti (zext u64 tidx)])
                                               (with-view #:mut ([bs st -> branches])
                                                 (vec-with-mut-slice #:types (LocalBranchEntry Unit) bs
                                                   (lambda ([s : (Mut (Slice LocalBranchEntry n))] [n : u64])
                                                     (when (< ti n)
                                                       (with-view #:mut ([e s -> (slice-at ti)])
                                                         (set-field! e root (shared-clone src-root)))))))))))
                                     (when cur-is-tgt
                                       (db-engine-publish-root! eng (shared-clone src-root)))
                                     (when (and is-promote? (= src-kind (DB_REF_BRANCH)))
                                       (let ([sidx (with-view ([bs st -> branches]) (local-find-branch-idx bs src-name))]
                                             [ntx  (db-root-commit-seq src-root)])
                                         (when (>= sidx 0)
                                           (let ([si (zext u64 sidx)])
                                             (with-view #:mut ([bs st -> branches])
                                               (vec-with-mut-slice #:types (LocalBranchEntry Unit) bs
                                                 (lambda ([s : (Mut (Slice LocalBranchEntry n))] [n : u64])
                                                   (when (< si n)
                                                     (with-view #:mut ([e s -> (slice-at si)])
                                                       (set-field! e base-root (shared-clone src-root))
                                                       (set-field! e fork-txid ntx))))))))))
                                     (BR_OK))))))]))])))])
      (when (!= rc (BR_OK)) (return rc))
      (match posix-flush-root
        [(NoDbRoot) (BR_OK)]
        [(SomeDbRoot pfr)
         (when was-on-scratch
           (db-engine-set-local-branch-active! eng #f))
         (let ([ok (db-engine-posix-publish-root! eng pfr)])
           (let ([new-main (db-engine-snapshot-clone eng)])
             (when was-on-scratch
               (db-engine-set-local-branch-active! eng #t)
               (match scratch-root
                 [(NoDbRoot) (void)]
                 [(SomeDbRoot sr) (db-engine-publish-root! eng sr)]))
             (if (not ok)
                 (BR_ERR)
                 (begin
                   (with-view ([st (mutex-lock-view (field eng local-branches))])
                     (set-field! st main-root (SomeDbRoot (shared-clone new-main)))
                     (when (and is-promote? (= src-kind (DB_REF_BRANCH)))
                       (let ([sidx (with-view ([bs st -> branches]) (local-find-branch-idx bs src-name))]
                             [ntx  (db-root-commit-seq new-main)])
                         (when (>= sidx 0)
                           (let ([si (zext u64 sidx)])
                             (with-view #:mut ([bs st -> branches])
                               (vec-with-mut-slice #:types (LocalBranchEntry Unit) bs
                                 (lambda ([s : (Mut (Slice LocalBranchEntry n))] [n : u64])
                                   (when (< si n)
                                     (with-view #:mut ([e s -> (slice-at si)])
                                       (set-field! e base-root (shared-clone new-main))
                                       (set-field! e fork-txid ntx)))))))))))
                   (BR_OK)))))]) )))

(define-fn (local-branch-update-base! [eng : (Ref DbEngine)]
                                      [src-branch : (Ref Bytes)]
                                      [target-branch0 : (Ref Bytes)]) -> i32
  (let ([target-branch (if (branch-is-main? target-branch0) (bytes-lit #"main") (bytes-clone target-branch0))])
    (with-view ([st (mutex-lock-view (field eng local-branches))])
      (let ([tgt-opt (local-resolve-root-locked eng st (DB_REF_BRANCH) target-branch)])
        (match tgt-opt
          [(NoDbRoot) (BR_NOT_FOUND)]
          [(SomeDbRoot tgt-root)
           (let ([sidx (with-view ([bs st -> branches]) (local-find-branch-idx bs src-branch))])
             (if (< sidx 0)
                 (BR_NOT_FOUND)
                 (let ([si (zext u64 sidx)]
                       [ntx (db-root-commit-seq tgt-root)])
                   (with-view #:mut ([bs st -> branches])
                     (vec-with-mut-slice #:types (LocalBranchEntry Unit) bs
                       (lambda ([s : (Mut (Slice LocalBranchEntry n))] [n : u64])
                         (when (< si n)
                           (with-view #:mut ([e s -> (slice-at si)])
                             (set-field! e base-root (shared-clone tgt-root))
                             (set-field! e fork-txid ntx))))))
                   (BR_OK))))])))))

(define-fn (local-load-registry-copy [eng : (Ref DbEngine)]) -> BranchRegistry
  (let ([reg (branch-registry-empty)])
    (with-view ([st (mutex-lock-view (field eng local-branches))])
      (with-view ([lbs st -> branches])
        (vec-with-slice #:types (LocalBranchEntry Unit) lbs
          (lambda ([s : (Ref (Slice LocalBranchEntry n))] [n : u64])
            (for-index ([i n])
              (let-view ([e (slice-at s i)])
                (with-view ([nm e -> name] [pn e -> parent-name])
                  (with-view #:mut ([rbs reg -> branches])
                    (vec-push! rbs (BranchEntry (bytes-clone nm)
                                                (+ i 1)
                                                (bytes-clone pn)
                                                (field e parent-is-snap)
                                                (field e fork-txid)
                                                (field e created-at-ms)
                                                0
                                                (field e expires-at-ms))))))))))
      (with-view ([lss st -> snapshots])
        (vec-with-slice #:types (LocalSnapshotEntry Unit) lss
          (lambda ([s : (Ref (Slice LocalSnapshotEntry n))] [n : u64])
            (for-index ([i n])
              (let-view ([e (slice-at s i)])
                (with-view ([nm e -> name] [sb e -> source-branch])
                  (with-view #:mut ([rss reg -> snapshots])
                    (vec-push! rss (SnapshotEntry (bytes-clone nm)
                                                  (+ i 1)
                                                  (bytes-clone sb)
                                                  (field e txid)
                                                  (field e created-at-ms)))))))))))
    reg))

(define-fn (local-sweep! [eng : (Ref DbEngine)]) -> SweepStats
  (let ([now-ms (sqlite_obj_wall_ms)])
    (var [b-scanned : u64 1])
    (var [s-scanned : u64 0])
    (var [reaped    : u64 0])
    (with-view ([st (mutex-lock-view (field eng local-branches))])
      (let ([kept (vec-new #:types (LocalBranchEntry))]
            [cur  (with-view ([cb st -> current-branch]) (bytes-clone cb))])
        (with-view ([bs st -> branches])
          (vec-with-slice #:types (LocalBranchEntry Unit) bs
            (lambda ([s : (Ref (Slice LocalBranchEntry n))] [n : u64])
              (for-index ([i n])
                (let-view ([e (slice-at s i)])
                  (let ([exp (field e expires-at-ms)]
                        [is-cur (with-view ([nm e -> name]) (bytes-eq nm cur))])
                    (if (and (not is-cur) (> exp 0) (>= now-ms exp))
                        (set! reaped (+ reaped 1))
                        (begin
                          (set! b-scanned (+ b-scanned 1))
                          (with-view ([nm e -> name] [rt e -> root] [br e -> base-root] [pn e -> parent-name])
                            (vec-push! kept (LocalBranchEntry (bytes-clone nm)
                                                              (shared-clone rt)
                                                              (shared-clone br)
                                                              (bytes-clone pn)
                                                              (field e parent-is-snap)
                                                              (field e fork-txid)
                                                              (field e created-at-ms)
                                                              (field e expires-at-ms))))))))))))
        (when (> reaped 0)
          (set-field! st branches kept)
          (local-maybe-release-shm-pin! st)))
      (set! s-scanned (with-view ([ss st -> snapshots]) (vec-len ss))))
    (SweepStats (BR_OK) b-scanned s-scanned 0 0 reaped 0 0)))

;; Public universal dispatchers for `USE BRANCH`, current branch name, and merge-base update.
(define-fn (db-engine-branch-switch! [eng : (Ref DbEngine)] [name : (Ref Bytes)]) -> i32
  (match (let-view ([cv (field eng cow-pager)]) (cow-vec-opt cv))
    [(NoCowPager) (local-branch-switch! eng name)]
    [(SomeCowPager cp-sh)
     (let-view ([cp (shared-deref cp-sh)])
       (if (not (cow-pager-is-object? cp))
           (local-branch-switch! eng name)
           (handle
             (branch-switch-object-inner! eng cp name)
             [(SuspendWait _tok) 0])))]))

(define-fn (db-engine-branch-current [eng : (Ref DbEngine)]) -> Bytes
  (match (let-view ([cv (field eng cow-pager)]) (cow-vec-opt cv))
    [(NoCowPager) (local-branch-current eng)]
    [(SomeCowPager cp-sh)
     (let-view ([cp (shared-deref cp-sh)])
       (if (not (cow-pager-is-object? cp))
           (local-branch-current eng)
           (let ([info (cow-pager-get-ref-info cp)])
             (with-view ([rn info -> ref-name])
               (if (branch-is-main? rn)
                   (bytes-lit #"main")
                   (bytes-clone rn))))))]))

(define-fn (db-engine-branch-update-base! [eng : (Ref DbEngine)]
                                          [src-branch : (Ref Bytes)]
                                          [target-branch : (Ref Bytes)]) -> i32
  (match (let-view ([cv (field eng cow-pager)]) (cow-vec-opt cv))
    [(NoCowPager) (local-branch-update-base! eng src-branch target-branch)]
    [(SomeCowPager cp-sh)
     (let-view ([cp (shared-deref cp-sh)])
       (if (not (cow-pager-is-object? cp))
           (local-branch-update-base! eng src-branch target-branch)
           (handle
             (branch-update-base-object-inner! cp src-branch target-branch)
             [(SuspendWait _tok) 0])))]))

;; ============================================================================
;; 6. Streaming O(Changed-Pages) Structural CoW B+Tree Diff
;; ============================================================================

(define-struct DiffFrame #:layout c
  [node     : (Shared BNode)]
  [has-lo   : bool]
  [lo       : i64]
  [has-hi   : bool]
  [hi       : i64]
  [leaf-idx : u64])

(define-struct DiffCounters #:layout c
  [pruned : u64]
  [loaded : u64])

(define-fn (diff-bnode-same-disk? [a : (Ref (Shared BNode))] [b : (Ref (Shared BNode))]) -> bool
  (let ([pa (btree-disk-pid a)]
        [pb (btree-disk-pid b)])
    (and (> pa 0)
         (= pa pb)
         (= (btree-disk-txid a) (btree-disk-txid b)))))

(define-fn (diff-resolve-node [cv : (Ref (Vec (Shared CowPager)))]
                              [node : (Ref (Shared BNode))]
                              [ctrs : (Mut DiffCounters)]) -> (Shared BNode)
  #:effects (DiskIO Corrupt SuspendWait)
  (let-view ([bn (shared-deref node)])
    (match bn
      [(BOnDisk pid txid _cnt _mver)
       (set-field! ctrs loaded (+ (field ctrs loaded) 1))
       (match (cow-vec-opt cv)
         [(NoCowPager) (perform Corrupt)]
         [(SomeCowPager cp-sh)
          (let-view ([cp (shared-deref cp-sh)])
            (if (cow-pager-is-object? cp)
                (handle
                  (cow-pager-load-bnode-obj cp pid txid)
                  [(PageDiskIO) (perform DiskIO)])
                (handle
                  (cow-pager-load-bnode-posix cp pid txid)
                  [(PageDiskIO) (perform DiskIO)])))])]
      [(BLeaf _lf)    (shared-clone node)]
      [(BInternal _n) (shared-clone node)])))

(define-fn (diff-is-internal? [node : (Ref (Shared BNode))]) -> bool
  (let-view ([bn (shared-deref node)])
    (match bn
      [(BInternal _n) #t]
      [(BLeaf _lf)    #f]
      [(BOnDisk _p _t _c _m) #f])))

;; Push children of `BInternal` in reverse order onto `stack` so smallest-key child is on top!
(define-fn (diff-push-internal-children! [stack : (Mut (Vec DiffFrame))]
                                         [node : (Ref (Shared BNode))]
                                         [parent-has-lo : bool] [parent-lo : i64]
                                         [parent-has-hi : bool] [parent-hi : i64]) -> Unit
  (let-view ([bn (shared-deref node)])
    (match bn
      [(BInternal in)
       (let ([cnt (field in count)])
         (when (and (> cnt 0) (<= cnt 32))
           (with-view ([seps  in -> sep-keys]
                       [ccnts in -> child-counts]
                       [chs   in -> children])
             (loop ([rem : u64 cnt]) #:invariant (<= rem cnt)
               (when (> rem 0)
                 (let* ([i   (- rem 1)]
                        [hlo (if (= i 0) parent-has-lo #t)]
                        [lo  (if (= i 0) parent-lo (array-ref seps (- i 1)))]
                        [hhi (if (= (+ i 1) cnt) parent-has-hi #t)]
                        [hi  (if (= (+ i 1) cnt) parent-hi (array-ref seps i))])
                   (with-view ([ch chs -> array-slice (slice-at i)])
                     (match ch
                       [(BChildNone) (void)]
                       [(BChildNode child)
                        (vec-push! stack (DiffFrame (shared-clone child) hlo lo hhi hi 0))]
                       [(BChildDisk pid txid mv)
                        (vec-push! stack (DiffFrame (share (BOnDisk pid txid (array-ref ccnts i) mv)) hlo lo hhi hi 0))])))
                 (recur (- rem 1)))))))]
      [(BLeaf _lf) (void)]
      [(BOnDisk _p _t _c _m) (void)])))

;; Drain an entire subtree (starting at `start-idx` if already a partially consumed leaf)
;; as pure inserts (`is-insert? = #t`) or pure deletes (`is-insert? = #f`).
(define-fn (diff-drain-subtree! [cv : (Ref (Vec (Shared CowPager)))]
                                [root : (Shared BNode)]
                                [start-idx : u64]
                                [tid : u32]
                                [tname : (Ref Bytes)]
                                [is-insert? : bool]
                                [ctrs : (Mut DiffCounters)]
                                [out : (Mut (Vec DiffEntry))]) -> Unit
  #:effects (DiskIO Corrupt SuspendWait)
  (let ([st (vec-new #:types (DiffFrame))])
    (vec-push! st (DiffFrame root #f 0 #f 0 start-idx))
    (loop ()
      (match (vec-pop! st)
        [(VecNone) (void)]
        [(VecSome fr)
         (let ([res (with-view ([nd fr -> node]) (diff-resolve-node cv nd ctrs))]
               [sidx (field fr leaf-idx)])
           (let-view ([rv (shared-deref res)])
             (match rv
               [(BLeaf lf)
                (let ([cnt (field lf count)])
                  (when (and (<= cnt 64) (<= sidx cnt))
                    (with-view ([ks lf -> keys])
                      (loop ([i : u64 sidx]) #:invariant (<= i cnt)
                        (when (< i cnt)
                          (let ([k (array-ref ks i)]
                                [v (leaf-val-copy lf i)])
                            (if is-insert?
                                (vec-push! out (DiffEntry (DIFF_ROW_INSERT) tid k (bytes-clone tname) (bytes-empty) v (bytes-empty)))
                                (vec-push! out (DiffEntry (DIFF_ROW_DELETE) tid k (bytes-clone tname) v (bytes-empty) (bytes-empty)))))
                          (recur (+ i 1)))))))]
               [(BInternal _in)
                (diff-push-internal-children! st res #f 0 #f 0)]
               [(BOnDisk _p _t _c _m) (void)])))
         (recur)]))))

;; Compare two leaf values at slots `ia` and `ib` without copying unless they differ.
(define-fn (diff-leaf-vals-eq? [la : (Ref LeafNode)] [ia : u64]
                               [lb : (Ref LeafNode)] [ib : u64]) -> bool
  #:requires (and (< ia 64) (< ib 64))
  (let* ([oa (zext u64 (with-view ([os la -> val-offs]) (array-ref os ia)))]
         [na (zext u64 (with-view ([ls la -> val-lens]) (array-ref ls ia)))]
         [ob (zext u64 (with-view ([os lb -> val-offs]) (array-ref os ib)))]
         [nb (zext u64 (with-view ([ls lb -> val-lens]) (array-ref ls ib)))])
    (if (!= na nb)
        #f
        (if (= na 0)
            #t
            (with-view ([pa la -> payload]
                        [pb lb -> payload])
              (= (bytes-cmp-sub2 pa oa na pb ob nb) 0))))))

;; Merge two resolved `BLeaf` frames from `(idx-a, idx-b)` until at least one leaf finishes.
;; Returns `(PairU64 next-idx-a next-idx-b)` encoded as a 2-field struct so the caller can push
;; back whichever leaf still has unconsumed tail keys!
(define-struct LeafMergePos #:layout c
  [ia : u64]
  [ib : u64]
  [cnt-a : u64]
  [cnt-b : u64]
  [next-lo-a : i64]
  [next-lo-b : i64])

(define-fn (diff-merge-leaves! [na : (Ref (Shared BNode))] [ia0 : u64]
                               [nb : (Ref (Shared BNode))] [ib0 : u64]
                               [tid : u32]
                               [tname : (Ref Bytes)]
                               [out : (Mut (Vec DiffEntry))]) -> LeafMergePos
  (let-view ([va (shared-deref na)])
    (match va
      [(BLeaf la)
       (let-view ([vb (shared-deref nb)])
         (match vb
           [(BLeaf lb)
            (let ([ca (field la count)]
                  [cb (field lb count)])
              (if (or (> ca 64) (> cb 64) (> ia0 ca) (> ib0 cb))
                  (LeafMergePos ca cb ca cb 0 0)
                  (with-view ([ksa la -> keys]
                              [ksb lb -> keys])
                    (loop ([ia : u64 ia0] [ib : u64 ib0]) #:invariant (and (<= ia ca) (<= ib cb))
                      (if (and (< ia ca) (< ib cb))
                          (let ([ka (array-ref ksa ia)]
                                [kb (array-ref ksb ib)])
                            (cond
                              [(< ka kb)
                               (let ([va-b (leaf-val-copy la ia)])
                                 (vec-push! out (DiffEntry (DIFF_ROW_DELETE) tid ka (bytes-clone tname) va-b (bytes-empty) (bytes-empty))))
                               (recur (+ ia 1) ib)]
                              [(> ka kb)
                               (let ([vb-b (leaf-val-copy lb ib)])
                                 (vec-push! out (DiffEntry (DIFF_ROW_INSERT) tid kb (bytes-clone tname) (bytes-empty) vb-b (bytes-empty))))
                               (recur ia (+ ib 1))]
                              [else
                               (when (not (diff-leaf-vals-eq? la ia lb ib))
                                 (let ([va-b (leaf-val-copy la ia)]
                                       [vb-b (leaf-val-copy lb ib)])
                                   (vec-push! out (DiffEntry (DIFF_ROW_UPDATE) tid ka (bytes-clone tname) va-b vb-b (bytes-empty)))))
                               (recur (+ ia 1) (+ ib 1))]))
                          (let ([nla (if (< ia ca) (array-ref ksa ia) 0)]
                                [nlb (if (< ib cb) (array-ref ksb ib) 0)])
                            (LeafMergePos ia ib ca cb nla nlb)))))))]
           [(BInternal _in) (LeafMergePos ia0 ib0 0 0 0 0)]
           [(BOnDisk _p _t _c _m) (LeafMergePos ia0 ib0 0 0 0 0)]))]
      [(BInternal _in) (LeafMergePos ia0 ib0 0 0 0 0)]
      [(BOnDisk _p _t _c _m) (LeafMergePos ia0 ib0 0 0 0 0)])))

;; Key-interval-aligned dual-stack CoW B+Tree diff:
;; Skips identical `(disk-pid, disk-txid)` subtrees at ANY depth/height in O(1) without I/O.
(define-fn (diff-btrees! [cv : (Ref (Vec (Shared CowPager)))]
                         [root-a : (Shared BNode)]
                         [root-b : (Shared BNode)]
                         [tid : u32]
                         [tname : (Ref Bytes)]
                         [ctrs : (Mut DiffCounters)]
                         [out : (Mut (Vec DiffEntry))]) -> Unit
  #:effects (DiskIO Corrupt SuspendWait)
  (when (diff-bnode-same-disk? root-a root-b)
    (set-field! ctrs pruned (+ (field ctrs pruned) 1))
    (return (void)))
  (let ([sa (vec-new #:types (DiffFrame))]
        [sb (vec-new #:types (DiffFrame))])
    (vec-push! sa (DiffFrame root-a #f 0 #f 0 0))
    (vec-push! sb (DiffFrame root-b #f 0 #f 0 0))
    (loop ()
      (let ([na (vec-len sa)]
            [nb (vec-len sb)])
        (cond
          [(and (= na 0) (= nb 0)) (void)]
          [(= na 0)
           (match (vec-pop! sb)
             [(VecNone) (void)]
             [(VecSome fb)
              (let ([nd (with-view ([n fb -> node]) (shared-clone n))]
                    [si (field fb leaf-idx)])
                (diff-drain-subtree! cv nd si tid tname #t ctrs out))
              (recur)])]
          [(= nb 0)
           (match (vec-pop! sa)
             [(VecNone) (void)]
             [(VecSome fa)
              (let ([nd (with-view ([n fa -> node]) (shared-clone n))]
                    [si (field fa leaf-idx)])
                (diff-drain-subtree! cv nd si tid tname #f ctrs out))
              (recur)])]
          [else
           (match (vec-pop! sa)
             [(VecNone) (void)]
             [(VecSome fa)
              (match (vec-pop! sb)
                [(VecNone) (void)]
                [(VecSome fb)
                 (let ([same? (and (= (field fa leaf-idx) 0)
                                   (= (field fb leaf-idx) 0)
                                   (with-view ([an fa -> node] [bn fb -> node])
                                     (diff-bnode-same-disk? an bn)))]
                       [a-before-b (and (field fa has-hi) (field fb has-lo) (<= (field fa hi) (field fb lo)))]
                       [b-before-a (and (field fb has-hi) (field fa has-lo) (<= (field fb hi) (field fa lo)))])
                   (cond
                     [same?
                      (set-field! ctrs pruned (+ (field ctrs pruned) 1))
                      (recur)]
                     [a-before-b
                      (vec-push! sb fb)
                      (let ([nd (with-view ([n fa -> node]) (shared-clone n))]
                            [si (field fa leaf-idx)])
                        (diff-drain-subtree! cv nd si tid tname #f ctrs out))
                      (recur)]
                     [b-before-a
                      (vec-push! sa fa)
                      (let ([nd (with-view ([n fb -> node]) (shared-clone n))]
                            [si (field fb leaf-idx)])
                        (diff-drain-subtree! cv nd si tid tname #t ctrs out))
                      (recur)]
                     [else
                      (let* ([ra (with-view ([an fa -> node]) (diff-resolve-node cv an ctrs))]
                             [rb (with-view ([bn fb -> node]) (diff-resolve-node cv bn ctrs))]
                             [ia? (diff-is-internal? ra)]
                             [ib? (diff-is-internal? rb)])
                        (cond
                          [(and ia? (not ib?))
                           (diff-push-internal-children! sa ra (field fa has-lo) (field fa lo) (field fa has-hi) (field fa hi))
                           (vec-push! sb (DiffFrame rb (field fb has-lo) (field fb lo) (field fb has-hi) (field fb hi) (field fb leaf-idx)))
                           (recur)]
                          [(and ib? (not ia?))
                           (vec-push! sa (DiffFrame ra (field fa has-lo) (field fa lo) (field fa has-hi) (field fa hi) (field fa leaf-idx)))
                           (diff-push-internal-children! sb rb (field fb has-lo) (field fb lo) (field fb has-hi) (field fb hi))
                           (recur)]
                          [(and ia? ib?)
                           ;; Align subtrees even across differing heights by expanding the wider upper bound.
                           (let ([b-wider (and (field fa has-hi)
                                               (or (not (field fb has-hi)) (< (field fa hi) (field fb hi))))]
                                 [a-wider (and (field fb has-hi)
                                               (or (not (field fa has-hi)) (< (field fb hi) (field fa hi))))])
                             (cond
                               [b-wider
                                (vec-push! sa (DiffFrame ra (field fa has-lo) (field fa lo) (field fa has-hi) (field fa hi) 0))
                                (diff-push-internal-children! sb rb (field fb has-lo) (field fb lo) (field fb has-hi) (field fb hi))]
                               [a-wider
                                (diff-push-internal-children! sa ra (field fa has-lo) (field fa lo) (field fa has-hi) (field fa hi))
                                (vec-push! sb (DiffFrame rb (field fb has-lo) (field fb lo) (field fb has-hi) (field fb hi) 0))]
                               [else
                                (diff-push-internal-children! sa ra (field fa has-lo) (field fa lo) (field fa has-hi) (field fa hi))
                                (diff-push-internal-children! sb rb (field fb has-lo) (field fb lo) (field fb has-hi) (field fb hi))]))
                           (recur)]
                          [else
                           ;; Both leaves: merge from current leaf indices; push back whichever still has tail rows.
                           (let ([pos (diff-merge-leaves! ra (field fa leaf-idx) rb (field fb leaf-idx) tid tname out)])
                             (when (< (field pos ia) (field pos cnt-a))
                               (vec-push! sa (DiffFrame ra #t (field pos next-lo-a) (field fa has-hi) (field fa hi) (field pos ia))))
                             (when (< (field pos ib) (field pos cnt-b))
                               (vec-push! sb (DiffFrame rb #t (field pos next-lo-b) (field fb has-hi) (field fb hi) (field pos ib)))))
                           (recur)]))]))])])])))))

;; ============================================================================
;; 6b. Streaming O(Changed-Pages) Structural CoW KB+Tree Diff (WITHOUT ROWID)
;; ============================================================================

(define-struct KDiffFrame #:layout c
  [node     : (Shared KBNode)]
  [has-lo   : bool]
  [lo       : Bytes]
  [has-hi   : bool]
  [hi       : Bytes]
  [leaf-idx : u64])

(define-fn (diff-kbnode-same-disk? [a : (Ref (Shared KBNode))] [b : (Ref (Shared KBNode))]) -> bool
  (let ([pa (kbtree-disk-pid a)]
        [pb (kbtree-disk-pid b)])
    (and (> pa 0)
         (= pa pb)
         (= (kbtree-disk-txid a) (kbtree-disk-txid b)))))

(define-fn (diff-resolve-knode [cv : (Ref (Vec (Shared CowPager)))]
                               [node : (Ref (Shared KBNode))]
                               [ctrs : (Mut DiffCounters)]) -> (Shared KBNode)
  #:effects (DiskIO Corrupt SuspendWait)
  (let-view ([bn (shared-deref node)])
    (match bn
      [(KBOnDisk pid txid _cnt _mver)
       (set-field! ctrs loaded (+ (field ctrs loaded) 1))
       (match (cow-vec-opt cv)
         [(NoCowPager) (perform Corrupt)]
         [(SomeCowPager cp-sh)
          (let-view ([cp (shared-deref cp-sh)])
            (if (cow-pager-is-object? cp)
                (handle
                  (cow-pager-load-kbnode-obj cp pid txid)
                  [(PageDiskIO) (perform DiskIO)])
                (handle
                  (cow-pager-load-kbnode-posix cp pid txid)
                  [(PageDiskIO) (perform DiskIO)])))])]
      [(KBLeaf _lf)    (shared-clone node)]
      [(KBInternal _n) (shared-clone node)])))

(define-fn (diff-knode-is-internal? [node : (Ref (Shared KBNode))]) -> bool
  (let-view ([bn (shared-deref node)])
    (match bn
      [(KBInternal _n) #t]
      [(KBLeaf _lf)    #f]
      [(KBOnDisk _p _t _c _m) #f])))

(define-fn (diff-push-kinternal-children! [stack : (Mut (Vec KDiffFrame))]
                                          [node : (Ref (Shared KBNode))]
                                          [parent-has-lo : bool] [parent-lo : (Ref Bytes)]
                                          [parent-has-hi : bool] [parent-hi : (Ref Bytes)]) -> Unit
  (let-view ([bn (shared-deref node)])
    (match bn
      [(KBInternal in)
       (let ([cnt (field in count)])
         (when (and (> cnt 0) (<= cnt 16))
           (with-view ([ccnts in -> child-counts]
                       [chs   in -> children])
             (loop ([rem : u64 cnt]) #:invariant (<= rem cnt)
               (when (> rem 0)
                 (let* ([i   (- rem 1)]
                        [hlo (if (= i 0) parent-has-lo #t)]
                        [lo  (if (= i 0)
                                 (if parent-has-lo (bytes-clone parent-lo) (bytes-empty))
                                 (kinternal-clone-sep in (- i 1)))]
                        [hhi (if (= (+ i 1) cnt) parent-has-hi #t)]
                        [hi  (if (= (+ i 1) cnt)
                                 (if parent-has-hi (bytes-clone parent-hi) (bytes-empty))
                                 (kinternal-clone-sep in i))])
                   (with-view ([ch chs -> array-slice (slice-at i)])
                     (match ch
                       [(KBChildNone) (void)]
                       [(KBChildNode child)
                        (vec-push! stack (KDiffFrame (shared-clone child) hlo lo hhi hi 0))]
                       [(KBChildDisk pid txid mv)
                        (vec-push! stack (KDiffFrame (share (KBOnDisk pid txid (array-ref ccnts i) mv)) hlo lo hhi hi 0))])))
                 (recur (- rem 1)))))))]
      [(KBLeaf _lf) (void)]
      [(KBOnDisk _p _t _c _m) (void)])))

(define-fn (diff-drain-ksubtree! [cv : (Ref (Vec (Shared CowPager)))]
                                 [root : (Shared KBNode)]
                                 [start-idx : u64]
                                 [tid : u32]
                                 [tname : (Ref Bytes)]
                                 [is-insert? : bool]
                                 [ctrs : (Mut DiffCounters)]
                                 [out : (Mut (Vec DiffEntry))]) -> Unit
  #:effects (DiskIO Corrupt SuspendWait)
  (let ([st (vec-new #:types (KDiffFrame))])
    (vec-push! st (KDiffFrame root #f (bytes-empty) #f (bytes-empty) start-idx))
    (loop ()
      (match (vec-pop! st)
        [(VecNone) (void)]
        [(VecSome fr)
         (let ([res  (with-view ([nd fr -> node]) (diff-resolve-knode cv nd ctrs))]
               [sidx (field fr leaf-idx)])
           (let-view ([rv (shared-deref res)])
             (match rv
               [(KBLeaf lf)
                (let ([cnt (field lf count)])
                  (when (and (<= cnt 64) (<= sidx cnt))
                    (loop ([i : u64 sidx]) #:invariant (<= i cnt)
                      (when (< i cnt)
                        (let ([k (kleaf-clone-key lf i)]
                              [v (kleaf-clone-val lf i)])
                          (if is-insert?
                              (vec-push! out (DiffEntry (DIFF_ROW_INSERT) tid 0 (bytes-clone tname) (bytes-empty) v k))
                              (vec-push! out (DiffEntry (DIFF_ROW_DELETE) tid 0 (bytes-clone tname) v (bytes-empty) k))))
                        (recur (+ i 1))))))]
               [(KBInternal _in)
                (let ([eb (bytes-empty)])
                  (diff-push-kinternal-children! st res #f eb #f eb))]
               [(KBOnDisk _p _t _c _m) (void)])))
         (recur)]))))

(define-fn (diff-kleaf-keys-cmp [la : (Ref KLeafNode)] [ia : u64]
                                [lb : (Ref KLeafNode)] [ib : u64]) -> i32
  #:requires (and (< ia 64) (< ib 64))
  (let* ([oa (zext u64 (with-view ([os la -> key-offs]) (array-ref os ia)))]
         [na (zext u64 (with-view ([ls la -> key-lens]) (array-ref ls ia)))]
         [ob (zext u64 (with-view ([os lb -> key-offs]) (array-ref os ib)))]
         [nb (zext u64 (with-view ([ls lb -> key-lens]) (array-ref ls ib)))])
    (with-view ([pa la -> key-payload]
                [pb lb -> key-payload])
      (bytes-cmp-sub2 pa oa na pb ob nb))))

(define-fn (diff-kleaf-vals-eq? [la : (Ref KLeafNode)] [ia : u64]
                                [lb : (Ref KLeafNode)] [ib : u64]) -> bool
  #:requires (and (< ia 64) (< ib 64))
  (let* ([oa (zext u64 (with-view ([os la -> val-offs]) (array-ref os ia)))]
         [na (zext u64 (with-view ([ls la -> val-lens]) (array-ref ls ia)))]
         [ob (zext u64 (with-view ([os lb -> val-offs]) (array-ref os ib)))]
         [nb (zext u64 (with-view ([ls lb -> val-lens]) (array-ref ls ib)))])
    (if (!= na nb)
        #f
        (if (= na 0)
            #t
            (with-view ([pa la -> val-payload]
                        [pb lb -> val-payload])
              (= (bytes-cmp-sub2 pa oa na pb ob nb) 0))))))

(define-struct KLeafMergePos #:layout c
  [ia        : u64]
  [ib        : u64]
  [cnt-a     : u64]
  [cnt-b     : u64]
  [next-lo-a : Bytes]
  [next-lo-b : Bytes])

(define-fn (diff-merge-kleaves! [na : (Ref (Shared KBNode))] [ia0 : u64]
                                [nb : (Ref (Shared KBNode))] [ib0 : u64]
                                [tid : u32]
                                [tname : (Ref Bytes)]
                                [out : (Mut (Vec DiffEntry))]) -> KLeafMergePos
  (let-view ([va (shared-deref na)])
    (match va
      [(KBLeaf la)
       (let-view ([vb (shared-deref nb)])
         (match vb
           [(KBLeaf lb)
            (let ([ca (field la count)]
                  [cb (field lb count)])
              (if (or (> ca 64) (> cb 64) (> ia0 ca) (> ib0 cb))
                  (KLeafMergePos ca cb ca cb (bytes-empty) (bytes-empty))
                  (loop ([ia : u64 ia0] [ib : u64 ib0]) #:invariant (and (<= ia ca) (<= ib cb))
                    (if (and (< ia ca) (< ib cb))
                        (let ([c (diff-kleaf-keys-cmp la ia lb ib)])
                          (cond
                            [(< c 0)
                             (let ([ka   (kleaf-clone-key la ia)]
                                   [va-b (kleaf-clone-val la ia)])
                               (vec-push! out (DiffEntry (DIFF_ROW_DELETE) tid 0 (bytes-clone tname) va-b (bytes-empty) ka)))
                             (recur (+ ia 1) ib)]
                            [(> c 0)
                             (let ([kb   (kleaf-clone-key lb ib)]
                                   [vb-b (kleaf-clone-val lb ib)])
                               (vec-push! out (DiffEntry (DIFF_ROW_INSERT) tid 0 (bytes-clone tname) (bytes-empty) vb-b kb)))
                             (recur ia (+ ib 1))]
                            [else
                             (when (not (diff-kleaf-vals-eq? la ia lb ib))
                               (let ([ka   (kleaf-clone-key la ia)]
                                     [va-b (kleaf-clone-val la ia)]
                                     [vb-b (kleaf-clone-val lb ib)])
                                 (vec-push! out (DiffEntry (DIFF_ROW_UPDATE) tid 0 (bytes-clone tname) va-b vb-b ka))))
                             (recur (+ ia 1) (+ ib 1))]))
                        (let ([nla (if (< ia ca) (kleaf-clone-key la ia) (bytes-empty))]
                              [nlb (if (< ib cb) (kleaf-clone-key lb ib) (bytes-empty))])
                          (KLeafMergePos ia ib ca cb nla nlb))))))]
           [(KBInternal _in) (KLeafMergePos ia0 ib0 0 0 (bytes-empty) (bytes-empty))]
           [(KBOnDisk _p _t _c _m) (KLeafMergePos ia0 ib0 0 0 (bytes-empty) (bytes-empty))]))]
      [(KBInternal _in) (KLeafMergePos ia0 ib0 0 0 (bytes-empty) (bytes-empty))]
      [(KBOnDisk _p _t _c _m) (KLeafMergePos ia0 ib0 0 0 (bytes-empty) (bytes-empty))])))

(define-fn (diff-kbtrees! [cv : (Ref (Vec (Shared CowPager)))]
                          [root-a : (Shared KBNode)]
                          [root-b : (Shared KBNode)]
                          [tid : u32]
                          [tname : (Ref Bytes)]
                          [ctrs : (Mut DiffCounters)]
                          [out : (Mut (Vec DiffEntry))]) -> Unit
  #:effects (DiskIO Corrupt SuspendWait)
  (when (diff-kbnode-same-disk? root-a root-b)
    (set-field! ctrs pruned (+ (field ctrs pruned) 1))
    (return (void)))
  (let ([sa (vec-new #:types (KDiffFrame))]
        [sb (vec-new #:types (KDiffFrame))])
    (vec-push! sa (KDiffFrame root-a #f (bytes-empty) #f (bytes-empty) 0))
    (vec-push! sb (KDiffFrame root-b #f (bytes-empty) #f (bytes-empty) 0))
    (loop ()
      (let ([na (vec-len sa)]
            [nb (vec-len sb)])
        (cond
          [(and (= na 0) (= nb 0)) (void)]
          [(= na 0)
           (match (vec-pop! sb)
             [(VecNone) (void)]
             [(VecSome fb)
              (let ([nd (with-view ([n fb -> node]) (shared-clone n))]
                    [si (field fb leaf-idx)])
                (diff-drain-ksubtree! cv nd si tid tname #t ctrs out))
              (recur)])]
          [(= nb 0)
           (match (vec-pop! sa)
             [(VecNone) (void)]
             [(VecSome fa)
              (let ([nd (with-view ([n fa -> node]) (shared-clone n))]
                    [si (field fa leaf-idx)])
                (diff-drain-ksubtree! cv nd si tid tname #f ctrs out))
              (recur)])]
          [else
           (match (vec-pop! sa)
             [(VecNone) (void)]
             [(VecSome fa)
              (match (vec-pop! sb)
                [(VecNone) (void)]
                [(VecSome fb)
                 (let ([same? (and (= (field fa leaf-idx) 0)
                                   (= (field fb leaf-idx) 0)
                                   (with-view ([an fa -> node] [bn fb -> node])
                                     (diff-kbnode-same-disk? an bn)))]
                       [a-before-b (and (field fa has-hi) (field fb has-lo)
                                        (with-view ([ahi fa -> hi] [blo fb -> lo])
                                          (<= (bytes-cmp ahi blo) 0)))]
                       [b-before-a (and (field fb has-hi) (field fa has-lo)
                                        (with-view ([bhi fb -> hi] [alo fa -> lo])
                                          (<= (bytes-cmp bhi alo) 0)))])
                   (cond
                     [same?
                      (set-field! ctrs pruned (+ (field ctrs pruned) 1))
                      (recur)]
                     [a-before-b
                      (vec-push! sb fb)
                      (let ([nd (with-view ([n fa -> node]) (shared-clone n))]
                            [si (field fa leaf-idx)])
                        (diff-drain-ksubtree! cv nd si tid tname #f ctrs out))
                      (recur)]
                     [b-before-a
                      (vec-push! sa fa)
                      (let ([nd (with-view ([n fb -> node]) (shared-clone n))]
                            [si (field fb leaf-idx)])
                        (diff-drain-ksubtree! cv nd si tid tname #t ctrs out))
                      (recur)]
                     [else
                      (let* ([ra (with-view ([an fa -> node]) (diff-resolve-knode cv an ctrs))]
                             [rb (with-view ([bn fb -> node]) (diff-resolve-knode cv bn ctrs))]
                             [ia? (diff-knode-is-internal? ra)]
                             [ib? (diff-knode-is-internal? rb)])
                        (cond
                          [(and ia? (not ib?))
                           (with-view ([alo fa -> lo] [ahi fa -> hi])
                             (diff-push-kinternal-children! sa ra (field fa has-lo) alo (field fa has-hi) ahi))
                           (vec-push! sb (KDiffFrame rb (field fb has-lo)
                                                     (with-view ([blo fb -> lo]) (bytes-clone blo))
                                                     (field fb has-hi)
                                                     (with-view ([bhi fb -> hi]) (bytes-clone bhi))
                                                     (field fb leaf-idx)))
                           (recur)]
                          [(and ib? (not ia?))
                           (vec-push! sa (KDiffFrame ra (field fa has-lo)
                                                     (with-view ([alo fa -> lo]) (bytes-clone alo))
                                                     (field fa has-hi)
                                                     (with-view ([ahi fa -> hi]) (bytes-clone ahi))
                                                     (field fa leaf-idx)))
                           (with-view ([blo fb -> lo] [bhi fb -> hi])
                             (diff-push-kinternal-children! sb rb (field fb has-lo) blo (field fb has-hi) bhi))
                           (recur)]
                          [(and ia? ib?)
                           (let ([b-wider (and (field fa has-hi)
                                               (or (not (field fb has-hi))
                                                   (with-view ([ahi fa -> hi] [bhi fb -> hi])
                                                     (< (bytes-cmp ahi bhi) 0))))]
                                 [a-wider (and (field fb has-hi)
                                               (or (not (field fa has-hi))
                                                   (with-view ([bhi fb -> hi] [ahi fa -> hi])
                                                     (< (bytes-cmp bhi ahi) 0))))])
                             (cond
                               [b-wider
                                (vec-push! sa (KDiffFrame ra (field fa has-lo)
                                                          (with-view ([alo fa -> lo]) (bytes-clone alo))
                                                          (field fa has-hi)
                                                          (with-view ([ahi fa -> hi]) (bytes-clone ahi))
                                                          0))
                                (with-view ([blo fb -> lo] [bhi fb -> hi])
                                  (diff-push-kinternal-children! sb rb (field fb has-lo) blo (field fb has-hi) bhi))]
                               [a-wider
                                (with-view ([alo fa -> lo] [ahi fa -> hi])
                                  (diff-push-kinternal-children! sa ra (field fa has-lo) alo (field fa has-hi) ahi))
                                (vec-push! sb (KDiffFrame rb (field fb has-lo)
                                                          (with-view ([blo fb -> lo]) (bytes-clone blo))
                                                          (field fb has-hi)
                                                          (with-view ([bhi fb -> hi]) (bytes-clone bhi))
                                                          0))]
                               [else
                                (with-view ([alo fa -> lo] [ahi fa -> hi])
                                  (diff-push-kinternal-children! sa ra (field fa has-lo) alo (field fa has-hi) ahi))
                                (with-view ([blo fb -> lo] [bhi fb -> hi])
                                  (diff-push-kinternal-children! sb rb (field fb has-lo) blo (field fb has-hi) bhi))]))
                           (recur)]
                          [else
                           (let ([pos (diff-merge-kleaves! ra (field fa leaf-idx) rb (field fb leaf-idx) tid tname out)])
                             (when (< (field pos ia) (field pos cnt-a))
                               (vec-push! sa (KDiffFrame ra #t
                                                         (with-view ([nla pos -> next-lo-a]) (bytes-clone nla))
                                                         (field fa has-hi)
                                                         (with-view ([ahi fa -> hi]) (bytes-clone ahi))
                                                         (field pos ia))))
                             (when (< (field pos ib) (field pos cnt-b))
                               (vec-push! sb (KDiffFrame rb #t
                                                         (with-view ([nlb pos -> next-lo-b]) (bytes-clone nlb))
                                                         (field fb has-hi)
                                                         (with-view ([bhi fb -> hi]) (bytes-clone bhi))
                                                         (field pos ib)))))
                           (recur)]))]))])])])))))

;; Collect active tables / indexes from a `DbRoot` into flat vectors for O(T^2) small-catalog matching.
(define-struct DiffTableMeta #:layout c
  [tid          : u32]
  [name         : Bytes]
  [schema       : Bytes]
  [tree         : (Shared BNode)]
  [is-clustered : bool]
  [ktree        : (Shared KBNode)])

(define-struct DiffIndexMeta #:layout c
  [iid  : u32]
  [name : Bytes]
  [sql  : Bytes])

(define-fn (diff-find-clustered-ktree [ich : (Ref IndexChunk)] [tid : u32]) -> KOptNode
  (var [found : KOptNode (KNoNode)])
  (with-view ([slots ich -> slots])
    (for-index ([i 16])
      (with-view ([sl slots -> array-slice (slice-at i)])
        (when (and (field sl active)
                   (= (field sl table-id) tid)
                   (!= (bitand (field sl flags) (COW_IDX_FLAG_CLUSTERED_PK)) 0))
          (with-view ([kt sl -> tree])
            (set! found (KSomeNode (shared-clone kt))))))))
  (match found
    [(KSomeNode kt) (KSomeNode kt)]
    [(KNoNode)
     (let-view ([nx (field ich next)])
       (match nx
         [(NoIndexChunk) (KNoNode)]
         [(SomeIndexChunk nbox)
          (with-view ([nch nbox -> box-deref])
            (diff-find-clustered-ktree nch tid))]))]))

(define-fn (diff-collect-tables! [ch : (Ref TableChunk)] [ich : (Ref IndexChunk)]
                                 [out : (Mut (Vec DiffTableMeta))]) -> Unit
  (with-view ([slots ch -> slots])
    (for-index ([i 16])
      (with-view ([sl slots -> array-slice (slice-at i)])
        (when (field sl active)
          (with-view ([nm sl -> name] [sb sl -> schema-blob] [tr sl -> tree])
            (unless (repl-is-internal-name? nm)
              (let ([tid (field sl table-id)])
                (match (diff-find-clustered-ktree ich tid)
                  [(KSomeNode kt)
                   (vec-push! out (DiffTableMeta tid (bytes-clone nm) (bytes-clone sb)
                                                 (shared-clone tr) #t kt))]
                  [(KNoNode)
                   (vec-push! out (DiffTableMeta tid (bytes-clone nm) (bytes-clone sb)
                                                 (shared-clone tr) #f (kbtree-empty)))]))))))))
  (let-view ([nx (field ch next)])
    (match nx
      [(NoTableChunk) (void)]
      [(SomeTableChunk nbox)
       (with-view ([nch nbox -> box-deref])
         (diff-collect-tables! nch ich out))])))

(define-fn (diff-collect-indexes! [ch : (Ref IndexChunk)] [out : (Mut (Vec DiffIndexMeta))]) -> Unit
  (with-view ([slots ch -> slots])
    (for-index ([i 16])
      (with-view ([sl slots -> array-slice (slice-at i)])
        (when (field sl active)
          (with-view ([nm sl -> name] [sq sl -> sql])
            (vec-push! out (DiffIndexMeta (field sl index-id)
                                          (bytes-clone nm)
                                          (bytes-clone sq))))))))
  (let-view ([nx (field ch next)])
    (match nx
      [(NoIndexChunk) (void)]
      [(SomeIndexChunk nbox)
       (with-view ([nch nbox -> box-deref])
         (diff-collect-indexes! nch out))])))

(define-fn (diff-find-table-idx [ts : (Ref (Vec DiffTableMeta))] [name : (Ref Bytes)]) -> i64
  (vec-with-slice #:types (DiffTableMeta i64) ts
    (lambda ([s : (Ref (Slice DiffTableMeta n))] [n : u64])
      (loop ([i : u64 0]) #:invariant (<= i n)
        (cond
          [(= i n) -1]
          [(with-view ([e s -> (slice-at i)] [en e -> name]) (bytes-eq en name))
           (zext i64 i)]
          [else (recur (+ i 1))])))))

(define-fn (diff-find-index-idx [is : (Ref (Vec DiffIndexMeta))] [name : (Ref Bytes)]) -> i64
  (vec-with-slice #:types (DiffIndexMeta i64) is
    (lambda ([s : (Ref (Slice DiffIndexMeta n))] [n : u64])
      (loop ([i : u64 0]) #:invariant (<= i n)
        (cond
          [(= i n) -1]
          [(with-view ([e s -> (slice-at i)] [en e -> name]) (bytes-eq en name))
           (zext i64 i)]
          [else (recur (+ i 1))])))))

(define-fn (diff-load-root-at-rel! [cp : (Ref CowPager)] [rel : (Ref Bytes)]) -> (Shared DbRoot)
  #:effects (DiskIO Corrupt SuspendWait)
  (match (cow-pager-get-head-at-rel-key! cp rel)
    [(ObjHeadMissing)     (perform DiskIO)]
    [(ObjHeadNotModified) (perform DiskIO)]
    [(ObjHeadFound snap)
     (with-view ([h (field snap hdr)])
       (let ([cat (handle
                    (cow-pager-load-catalog-obj cp (field h catalog-pid) (field h catalog-txid))
                    [(PageDiskIO) (perform DiskIO)])])
         (db-root-from-cow-catalog cp h cat)))]))

;; Universal structural CoW diff between any two `(Shared DbRoot)` snapshots.
(define-fn (diff-roots! [cv : (Ref (Vec (Shared CowPager)))]
                        [root-a : (Ref (Shared DbRoot))]
                        [root-b : (Ref (Shared DbRoot))]
                        [include-add-drop-rows? : bool]) -> DiffResult
  #:effects (DiskIO Corrupt SuspendWait)
  (let ([entries (vec-new #:types (DiffEntry))]
        [ctrs    (DiffCounters 0 0)]
        [tabs-a  (vec-new #:types (DiffTableMeta))]
        [tabs-b  (vec-new #:types (DiffTableMeta))]
        [idxs-a  (vec-new #:types (DiffIndexMeta))]
        [idxs-b  (vec-new #:types (DiffIndexMeta))])
    (with-view ([ta root-a -> shared-deref tables]
                [ia root-a -> shared-deref indexes]
                [tb root-b -> shared-deref tables]
                [ib root-b -> shared-deref indexes])
      (diff-collect-tables! ta ia tabs-a)
      (diff-collect-indexes! ia idxs-a)
      (diff-collect-tables! tb ib tabs-b)
      (diff-collect-indexes! ib idxs-b))
    ;; 1. Tables in A (dropped or modified)
    (let ([na (vec-len tabs-a)])
      (loop ([i : u64 0]) #:invariant (<= i na)
        (when (< i na)
          (let ([tname (vec-with-slice #:types (DiffTableMeta Bytes) tabs-a
                         (lambda ([s : (Ref (Slice DiffTableMeta n))] [n : u64])
                           (if (< i n) (with-view ([e s -> (slice-at i)] [nm e -> name]) (bytes-clone nm)) (bytes-empty))))]
                [tida  (vec-with-slice #:types (DiffTableMeta u32) tabs-a
                         (lambda ([s : (Ref (Slice DiffTableMeta n))] [n : u64])
                           (if (< i n) (with-view ([e s -> (slice-at i)]) (field e tid)) (trunc u32 0))))]
                [sba   (vec-with-slice #:types (DiffTableMeta Bytes) tabs-a
                         (lambda ([s : (Ref (Slice DiffTableMeta n))] [n : u64])
                           (if (< i n) (with-view ([e s -> (slice-at i)] [sb e -> schema]) (bytes-clone sb)) (bytes-empty))))]
                [tra   (vec-with-slice #:types (DiffTableMeta (Shared BNode)) tabs-a
                         (lambda ([s : (Ref (Slice DiffTableMeta n))] [n : u64])
                           (if (< i n) (with-view ([e s -> (slice-at i)] [tr e -> tree]) (shared-clone tr)) (btree-empty))))]
                [clua  (vec-with-slice #:types (DiffTableMeta bool) tabs-a
                         (lambda ([s : (Ref (Slice DiffTableMeta n))] [n : u64])
                           (if (< i n) (with-view ([e s -> (slice-at i)]) (field e is-clustered)) #f)))]
                [ktra  (vec-with-slice #:types (DiffTableMeta (Shared KBNode)) tabs-a
                         (lambda ([s : (Ref (Slice DiffTableMeta n))] [n : u64])
                           (if (< i n) (with-view ([e s -> (slice-at i)] [kt e -> ktree]) (shared-clone kt)) (kbtree-empty))))])
            (let ([j (diff-find-table-idx tabs-b tname)])
              (if (< j 0)
                  (begin
                    (vec-push! entries (DiffEntry (DIFF_TABLE_DROP) tida 0 (bytes-clone tname) sba (bytes-empty) (bytes-empty)))
                    (when include-add-drop-rows?
                      (if clua
                          (diff-drain-ksubtree! cv ktra 0 tida tname #f ctrs entries)
                          (diff-drain-subtree! cv tra 0 tida tname #f ctrs entries))))
                  (let* ([ju   (zext u64 j)]
                         [tidb (vec-with-slice #:types (DiffTableMeta u32) tabs-b
                                 (lambda ([s : (Ref (Slice DiffTableMeta n))] [n : u64])
                                   (if (< ju n) (with-view ([e s -> (slice-at ju)]) (field e tid)) (trunc u32 0))))]
                         [sbb  (vec-with-slice #:types (DiffTableMeta Bytes) tabs-b
                                 (lambda ([s : (Ref (Slice DiffTableMeta n))] [n : u64])
                                   (if (< ju n) (with-view ([e s -> (slice-at ju)] [sb e -> schema]) (bytes-clone sb)) (bytes-empty))))]
                         [trb  (vec-with-slice #:types (DiffTableMeta (Shared BNode)) tabs-b
                                 (lambda ([s : (Ref (Slice DiffTableMeta n))] [n : u64])
                                   (if (< ju n) (with-view ([e s -> (slice-at ju)] [tr e -> tree]) (shared-clone tr)) (btree-empty))))]
                         [club (vec-with-slice #:types (DiffTableMeta bool) tabs-b
                                 (lambda ([s : (Ref (Slice DiffTableMeta n))] [n : u64])
                                   (if (< ju n) (with-view ([e s -> (slice-at ju)]) (field e is-clustered)) #f)))]
                         [ktrb (vec-with-slice #:types (DiffTableMeta (Shared KBNode)) tabs-b
                                 (lambda ([s : (Ref (Slice DiffTableMeta n))] [n : u64])
                                   (if (< ju n) (with-view ([e s -> (slice-at ju)] [kt e -> ktree]) (shared-clone kt)) (kbtree-empty))))])
                    (when (not (bytes-eq sba sbb))
                      (vec-push! entries (DiffEntry (DIFF_TABLE_SCHEMA) tidb 0 (bytes-clone tname) sba sbb (bytes-empty))))
                    (cond
                      [(and clua club) (diff-kbtrees! cv ktra ktrb tidb tname ctrs entries)]
                      [(and (not clua) (not club)) (diff-btrees! cv tra trb tidb tname ctrs entries)]
                      [else
                       (if clua
                           (diff-drain-ksubtree! cv ktra 0 tida tname #f ctrs entries)
                           (diff-drain-subtree! cv tra 0 tida tname #f ctrs entries))
                       (if club
                           (diff-drain-ksubtree! cv ktrb 0 tidb tname #t ctrs entries)
                           (diff-drain-subtree! cv trb 0 tidb tname #t ctrs entries))])))))
          (recur (+ i 1)))))
    ;; 2. Tables only in B (added)
    (let ([nb (vec-len tabs-b)])
      (loop ([j : u64 0]) #:invariant (<= j nb)
        (when (< j nb)
          (let ([tname (vec-with-slice #:types (DiffTableMeta Bytes) tabs-b
                         (lambda ([s : (Ref (Slice DiffTableMeta n))] [n : u64])
                           (if (< j n) (with-view ([e s -> (slice-at j)] [nm e -> name]) (bytes-clone nm)) (bytes-empty))))]
                [tidb  (vec-with-slice #:types (DiffTableMeta u32) tabs-b
                         (lambda ([s : (Ref (Slice DiffTableMeta n))] [n : u64])
                           (if (< j n) (with-view ([e s -> (slice-at j)]) (field e tid)) (trunc u32 0))))]
                [sbb   (vec-with-slice #:types (DiffTableMeta Bytes) tabs-b
                         (lambda ([s : (Ref (Slice DiffTableMeta n))] [n : u64])
                           (if (< j n) (with-view ([e s -> (slice-at j)] [sb e -> schema]) (bytes-clone sb)) (bytes-empty))))]
                [trb   (vec-with-slice #:types (DiffTableMeta (Shared BNode)) tabs-b
                         (lambda ([s : (Ref (Slice DiffTableMeta n))] [n : u64])
                           (if (< j n) (with-view ([e s -> (slice-at j)] [tr e -> tree]) (shared-clone tr)) (btree-empty))))]
                [club  (vec-with-slice #:types (DiffTableMeta bool) tabs-b
                         (lambda ([s : (Ref (Slice DiffTableMeta n))] [n : u64])
                           (if (< j n) (with-view ([e s -> (slice-at j)]) (field e is-clustered)) #f)))]
                [ktrb  (vec-with-slice #:types (DiffTableMeta (Shared KBNode)) tabs-b
                         (lambda ([s : (Ref (Slice DiffTableMeta n))] [n : u64])
                           (if (< j n) (with-view ([e s -> (slice-at j)] [kt e -> ktree]) (shared-clone kt)) (kbtree-empty))))])
            (when (< (diff-find-table-idx tabs-a tname) 0)
              (vec-push! entries (DiffEntry (DIFF_TABLE_ADD) tidb 0 (bytes-clone tname) (bytes-empty) sbb (bytes-empty)))
              (when include-add-drop-rows?
                (if club
                    (diff-drain-ksubtree! cv ktrb 0 tidb tname #t ctrs entries)
                    (diff-drain-subtree! cv trb 0 tidb tname #t ctrs entries)))))
          (recur (+ j 1)))))
    ;; 3. Index additions & drops
    (let ([nia (vec-len idxs-a)])
      (loop ([i : u64 0]) #:invariant (<= i nia)
        (when (< i nia)
          (let ([iname (vec-with-slice #:types (DiffIndexMeta Bytes) idxs-a
                         (lambda ([s : (Ref (Slice DiffIndexMeta n))] [n : u64])
                           (if (< i n) (with-view ([e s -> (slice-at i)] [nm e -> name]) (bytes-clone nm)) (bytes-empty))))]
                [iida  (vec-with-slice #:types (DiffIndexMeta u32) idxs-a
                         (lambda ([s : (Ref (Slice DiffIndexMeta n))] [n : u64])
                           (if (< i n) (with-view ([e s -> (slice-at i)]) (field e iid)) (trunc u32 0))))]
                [sqla  (vec-with-slice #:types (DiffIndexMeta Bytes) idxs-a
                         (lambda ([s : (Ref (Slice DiffIndexMeta n))] [n : u64])
                           (if (< i n) (with-view ([e s -> (slice-at i)] [sq e -> sql]) (bytes-clone sq)) (bytes-empty))))])
            (when (< (diff-find-index-idx idxs-b iname) 0)
              (vec-push! entries (DiffEntry (DIFF_INDEX_DROP) iida 0 iname sqla (bytes-empty) (bytes-empty)))))
          (recur (+ i 1)))))
    (let ([nib (vec-len idxs-b)])
      (loop ([j : u64 0]) #:invariant (<= j nib)
        (when (< j nib)
          (let ([iname (vec-with-slice #:types (DiffIndexMeta Bytes) idxs-b
                         (lambda ([s : (Ref (Slice DiffIndexMeta n))] [n : u64])
                           (if (< j n) (with-view ([e s -> (slice-at j)] [nm e -> name]) (bytes-clone nm)) (bytes-empty))))]
                [iidb  (vec-with-slice #:types (DiffIndexMeta u32) idxs-b
                         (lambda ([s : (Ref (Slice DiffIndexMeta n))] [n : u64])
                           (if (< j n) (with-view ([e s -> (slice-at j)]) (field e iid)) (trunc u32 0))))]
                [sqlb  (vec-with-slice #:types (DiffIndexMeta Bytes) idxs-b
                         (lambda ([s : (Ref (Slice DiffIndexMeta n))] [n : u64])
                           (if (< j n) (with-view ([e s -> (slice-at j)] [sq e -> sql]) (bytes-clone sq)) (bytes-empty))))])
            (when (< (diff-find-index-idx idxs-a iname) 0)
              (vec-push! entries (DiffEntry (DIFF_INDEX_ADD) iidb 0 iname (bytes-empty) sqlb (bytes-empty)))))
          (recur (+ j 1)))))
    (DiffResult (BR_OK) (field ctrs pruned) (field ctrs loaded) entries)))

(define-fn (diff-refs-inner! [cv : (Ref (Vec (Shared CowPager)))]
                             [cp : (Ref CowPager)]
                             [a-kind : i32] [a-name : (Ref Bytes)]
                             [b-kind : i32] [b-name : (Ref Bytes)]
                             [include-add-drop-rows? : bool]) -> DiffResult
  #:effects (SuspendWait)
  (handle
    (let ([reg-etag (bytes-empty)])
      (let ([reg (br-load-reg-or-empty cp reg-etag)])
        (match (br-resolve-ref reg a-kind a-name)
          [(NoRefKey) (DiffResult (BR_NOT_FOUND) 0 0 (vec-new #:types (DiffEntry)))]
          [(SomeRefKey rel-a _uid-a _ca)
           (match (br-resolve-ref reg b-kind b-name)
             [(NoRefKey) (DiffResult (BR_NOT_FOUND) 0 0 (vec-new #:types (DiffEntry)))]
             [(SomeRefKey rel-b _uid-b _cb)
              (if (bytes-eq rel-a rel-b)
                  (DiffResult (BR_OK) 0 0 (vec-new #:types (DiffEntry)))
                  (let* ([root-a (diff-load-root-at-rel! cp rel-a)]
                         [root-b (diff-load-root-at-rel! cp rel-b)])
                    (diff-roots! cv root-a root-b include-add-drop-rows?)))])])))
    [(DiskIO)  (DiffResult (BR_ERR) 0 0 (vec-new #:types (DiffEntry)))]
    [(Corrupt) (DiffResult (BR_CORRUPT) 0 0 (vec-new #:types (DiffEntry)))]))

(define-fn (db-engine-diff-refs [eng : (Ref DbEngine)]
                                [a-kind : i32] [a-name : (Ref Bytes)]
                                [b-kind : i32] [b-name : (Ref Bytes)]
                                [include-add-drop-rows? : bool]) -> DiffResult
  (with-view ([cv eng -> cow-pager])
    (match (cow-vec-opt cv)
      [(SomeCowPager cp-sh)
       (let-view ([cp (shared-deref cp-sh)])
         (if (cow-pager-is-object? cp)
             (handle
               (diff-refs-inner! cv cp a-kind a-name b-kind b-name include-add-drop-rows?)
               [(SuspendWait _tok) 0])
             (begin
               (var [ra-opt : OptDbRoot (NoDbRoot)])
               (var [rb-opt : OptDbRoot (NoDbRoot)])
               (with-view ([st (mutex-lock-view (field eng local-branches))])
                 (set! ra-opt (local-resolve-root-locked eng st a-kind a-name))
                 (set! rb-opt (local-resolve-root-locked eng st b-kind b-name)))
               (match ra-opt
                 [(NoDbRoot) (DiffResult (BR_NOT_FOUND) 0 0 (vec-new #:types (DiffEntry)))]
                 [(SomeDbRoot ra)
                  (match rb-opt
                    [(NoDbRoot) (DiffResult (BR_NOT_FOUND) 0 0 (vec-new #:types (DiffEntry)))]
                    [(SomeDbRoot rb)
                     (handle
                       (handle
                         (diff-roots! cv ra rb include-add-drop-rows?)
                         [(SuspendWait _tok) 0])
                       [(DiskIO)  (DiffResult (BR_ERR) 0 0 (vec-new #:types (DiffEntry)))]
                       [(Corrupt) (DiffResult (BR_CORRUPT) 0 0 (vec-new #:types (DiffEntry)))])])]))))]
      [(NoCowPager)
       (var [ra-opt : OptDbRoot (NoDbRoot)])
       (var [rb-opt : OptDbRoot (NoDbRoot)])
       (with-view ([st (mutex-lock-view (field eng local-branches))])
         (set! ra-opt (local-resolve-root-locked eng st a-kind a-name))
         (set! rb-opt (local-resolve-root-locked eng st b-kind b-name)))
       (match ra-opt
         [(NoDbRoot) (DiffResult (BR_NOT_FOUND) 0 0 (vec-new #:types (DiffEntry)))]
         [(SomeDbRoot ra)
          (match rb-opt
            [(NoDbRoot) (DiffResult (BR_NOT_FOUND) 0 0 (vec-new #:types (DiffEntry)))]
            [(SomeDbRoot rb)
             (handle
               (handle
                 (diff-roots! cv ra rb include-add-drop-rows?)
                 [(SuspendWait _tok) 0])
               [(DiskIO)  (DiffResult (BR_ERR) 0 0 (vec-new #:types (DiffEntry)))]
               [(Corrupt) (DiffResult (BR_CORRUPT) 0 0 (vec-new #:types (DiffEntry)))])])])])))

;; Diff a branch's pinned merge-base against its own head (`base -> src`), for 3-way MERGE BRANCH.
(define-fn (db-engine-diff-branch-from-base [eng : (Ref DbEngine)]
                                            [src-branch : (Ref Bytes)]
                                            [include-add-drop-rows? : bool]) -> DiffResult
  (when (or (branch-is-main? src-branch) (not (branch-valid-ref-name? src-branch)))
    (return (DiffResult (BR_INVALID) 0 0 (vec-new #:types (DiffEntry)))))
  (with-view ([cv eng -> cow-pager])
    (let ([is-obj : bool
           (match (cow-vec-opt cv)
             [(NoCowPager) #f]
             [(SomeCowPager cp-sh) (let-view ([cp (shared-deref cp-sh)]) (cow-pager-is-object? cp))])])
      (if is-obj
          (match (cow-vec-opt cv)
            [(NoCowPager) (DiffResult (BR_ERR) 0 0 (vec-new #:types (DiffEntry)))]
            [(SomeCowPager cp-sh)
             (let-view ([cp (shared-deref cp-sh)])
               (handle
                 (handle
                   (let ([reg-etag (bytes-empty)])
                     (let ([reg (br-load-reg-or-empty cp reg-etag)])
                       (let ([huid (branch-registry-find-branch-uid reg src-branch)]
                             [buid (branch-registry-find-branch-base-uid reg src-branch)])
                         (cond
                           [(= huid 0) (DiffResult (BR_NOT_FOUND) 0 0 (vec-new #:types (DiffEntry)))]
                           [(= buid 0) (DiffResult (BR_ERR) 0 0 (vec-new #:types (DiffEntry)))]
                           [else
                            (let* ([brel   (branch-format-snap-rel-key buid)]
                                   [hrel   (branch-format-head-rel-key huid)]
                                   [root-a (diff-load-root-at-rel! cp brel)]
                                   [root-b (diff-load-root-at-rel! cp hrel)])
                              (diff-roots! cv root-a root-b include-add-drop-rows?))]))))
                   [(SuspendWait _tok) 0])
                 [(DiskIO)  (DiffResult (BR_ERR) 0 0 (vec-new #:types (DiffEntry)))]
                 [(Corrupt) (DiffResult (BR_CORRUPT) 0 0 (vec-new #:types (DiffEntry)))]))])
          (begin
            (var [base-opt : OptDbRoot (NoDbRoot)])
            (var [head-opt : OptDbRoot (NoDbRoot)])
            (with-view ([st (mutex-lock-view (field eng local-branches))])
              (local-sync-cur-root! eng st)
              (let ([bidx (with-view ([bs st -> branches]) (local-find-branch-idx bs src-branch))])
                (when (>= bidx 0)
                  (let ([bi (zext u64 bidx)])
                    (with-view ([bs st -> branches])
                      (vec-with-slice #:types (LocalBranchEntry Unit) bs
                        (lambda ([s : (Ref (Slice LocalBranchEntry n))] [n : u64])
                          (when (< bi n)
                            (with-view ([e s -> (slice-at bi)] [br e -> base-root] [rt e -> root])
                              (set! base-opt (SomeDbRoot (shared-clone br)))
                              (set! head-opt (SomeDbRoot (shared-clone rt))))))))))))
            (match base-opt
              [(NoDbRoot) (DiffResult (BR_NOT_FOUND) 0 0 (vec-new #:types (DiffEntry)))]
              [(SomeDbRoot ra)
               (match head-opt
                 [(NoDbRoot) (DiffResult (BR_NOT_FOUND) 0 0 (vec-new #:types (DiffEntry)))]
                 [(SomeDbRoot rb)
                  (handle
                    (handle
                      (diff-roots! cv ra rb include-add-drop-rows?)
                      [(SuspendWait _tok) 0])
                    [(DiskIO)  (DiffResult (BR_ERR) 0 0 (vec-new #:types (DiffEntry)))]
                    [(Corrupt) (DiffResult (BR_CORRUPT) 0 0 (vec-new #:types (DiffEntry)))])])]))))))

;; Diff `src-branch`'s pinned merge-base against `target-branch`'s head (`base -> target`), for 3-way MERGE BRANCH.
(define-fn (db-engine-diff-target-from-branch-base [eng : (Ref DbEngine)]
                                                   [src-branch : (Ref Bytes)]
                                                   [target-branch0 : (Ref Bytes)]
                                                   [include-add-drop-rows? : bool]) -> DiffResult
  (when (or (branch-is-main? src-branch) (not (branch-valid-ref-name? src-branch)))
    (return (DiffResult (BR_INVALID) 0 0 (vec-new #:types (DiffEntry)))))
  (let ([target-branch (if (branch-is-main? target-branch0) (bytes-lit #"main") (bytes-clone target-branch0))])
    (with-view ([cv eng -> cow-pager])
      (let ([is-obj : bool
             (match (cow-vec-opt cv)
               [(NoCowPager) #f]
               [(SomeCowPager cp-sh) (let-view ([cp (shared-deref cp-sh)]) (cow-pager-is-object? cp))])])
        (if is-obj
            (match (cow-vec-opt cv)
              [(NoCowPager) (DiffResult (BR_ERR) 0 0 (vec-new #:types (DiffEntry)))]
              [(SomeCowPager cp-sh)
               (let-view ([cp (shared-deref cp-sh)])
                 (handle
                   (handle
                     (let ([reg-etag (bytes-empty)])
                       (let ([reg (br-load-reg-or-empty cp reg-etag)])
                         (let ([buid (branch-registry-find-branch-base-uid reg src-branch)])
                           (if (= buid 0)
                               (if (= (branch-registry-find-branch-uid reg src-branch) 0)
                                   (DiffResult (BR_NOT_FOUND) 0 0 (vec-new #:types (DiffEntry)))
                                   (DiffResult (BR_ERR) 0 0 (vec-new #:types (DiffEntry))))
                               (match (br-resolve-ref reg (DB_REF_BRANCH) target-branch)
                                 [(NoRefKey) (DiffResult (BR_NOT_FOUND) 0 0 (vec-new #:types (DiffEntry)))]
                                 [(SomeRefKey trel _tuid _tc)
                                  (let* ([brel   (branch-format-snap-rel-key buid)]
                                         [root-a (diff-load-root-at-rel! cp brel)]
                                         [root-b (diff-load-root-at-rel! cp trel)])
                                    (diff-roots! cv root-a root-b include-add-drop-rows?))])))))
                     [(SuspendWait _tok) 0])
                   [(DiskIO)  (DiffResult (BR_ERR) 0 0 (vec-new #:types (DiffEntry)))]
                   [(Corrupt) (DiffResult (BR_CORRUPT) 0 0 (vec-new #:types (DiffEntry)))]))])
            (begin
              (var [base-opt : OptDbRoot (NoDbRoot)])
              (var [tgt-opt  : OptDbRoot (NoDbRoot)])
              (with-view ([st (mutex-lock-view (field eng local-branches))])
                (local-sync-cur-root! eng st)
                (let ([bidx (with-view ([bs st -> branches]) (local-find-branch-idx bs src-branch))])
                  (when (>= bidx 0)
                    (let ([bi (zext u64 bidx)])
                      (with-view ([bs st -> branches])
                        (vec-with-slice #:types (LocalBranchEntry Unit) bs
                          (lambda ([s : (Ref (Slice LocalBranchEntry n))] [n : u64])
                            (when (< bi n)
                              (with-view ([e s -> (slice-at bi)] [br e -> base-root])
                                (set! base-opt (SomeDbRoot (shared-clone br)))))))))))
                (set! tgt-opt (local-resolve-root-locked eng st (DB_REF_BRANCH) target-branch)))
              (match base-opt
                [(NoDbRoot) (DiffResult (BR_NOT_FOUND) 0 0 (vec-new #:types (DiffEntry)))]
                [(SomeDbRoot ra)
                 (match tgt-opt
                   [(NoDbRoot) (DiffResult (BR_NOT_FOUND) 0 0 (vec-new #:types (DiffEntry)))]
                   [(SomeDbRoot rb)
                    (handle
                      (handle
                        (diff-roots! cv ra rb include-add-drop-rows?)
                        [(SuspendWait _tok) 0])
                      [(DiskIO)  (DiffResult (BR_ERR) 0 0 (vec-new #:types (DiffEntry)))]
                      [(Corrupt) (DiffResult (BR_CORRUPT) 0 0 (vec-new #:types (DiffEntry)))])])])))))))

;; ============================================================================
;; 7. Read-Only Time-Travel `RefView` (for `SELECT ... FROM t AS OF BRANCH/SNAPSHOT`)
;; ============================================================================

(define-effect (RefEmitRow [rowid : i64] [val : (Ref Bytes)]) -> Unit #:call)

(define-struct RefView #:layout c
  [rc     : i32]
  [root   : (Shared DbRoot)]
  [cv     : (Vec (Shared CowPager))]
  [tables : (Vec DiffTableMeta)])

(define-fn (cow-vec-clone [cv : (Ref (Vec (Shared CowPager)))]) -> (Vec (Shared CowPager))
  (match (cow-vec-opt cv)
    [(NoCowPager)         (vec-new #:types ((Shared CowPager)))]
    [(SomeCowPager cp-sh)
     (let ([out (vec-with-cap #:types ((Shared CowPager)) 1)])
       (vec-push! out (shared-clone cp-sh))
       out)]))

(define-fn (db-engine-open-ref-view [eng : (Ref DbEngine)]
                                    [ref-kind : i32]
                                    [ref-name : (Ref Bytes)]) -> RefView
  (with-view ([cv eng -> cow-pager])
    (let ([is-obj : bool
           (match (cow-vec-opt cv)
             [(NoCowPager) #f]
             [(SomeCowPager cp-sh) (let-view ([cp (shared-deref cp-sh)]) (cow-pager-is-object? cp))])])
      (var [rc-val : i32 (BR_OK)])
      (var [ropt   : OptDbRoot (NoDbRoot)])
      (if is-obj
          (match (cow-vec-opt cv)
            [(NoCowPager) (set! rc-val (BR_ERR))]
            [(SomeCowPager cp-sh)
             (let-view ([cp (shared-deref cp-sh)])
               (handle
                 (handle
                   (let ([reg-etag (bytes-empty)])
                     (let ([reg (br-load-reg-or-empty cp reg-etag)])
                       (match (br-resolve-ref reg ref-kind ref-name)
                         [(NoRefKey) (set! rc-val (BR_NOT_FOUND))]
                         [(SomeRefKey rel _uid _c)
                          (set! ropt (SomeDbRoot (diff-load-root-at-rel! cp rel)))])))
                   [(SuspendWait _tok) 0])
                 [(DiskIO)  (set! rc-val (BR_ERR))]
                 [(Corrupt) (set! rc-val (BR_CORRUPT))]))])
          (with-view ([st (mutex-lock-view (field eng local-branches))])
            (let ([r (local-resolve-root-locked eng st ref-kind ref-name)])
              (match r
                [(NoDbRoot)     (set! rc-val (BR_NOT_FOUND))]
                [(SomeDbRoot d) (set! ropt (SomeDbRoot d))]))))
      (match ropt
        [(NoDbRoot) (RefView (if (= rc-val (BR_OK)) (BR_NOT_FOUND) rc-val)
                             (db-root-empty)
                             (vec-new #:types ((Shared CowPager)))
                             (vec-new #:types (DiffTableMeta)))]
        [(SomeDbRoot rt)
         (let ([tabs (vec-new #:types (DiffTableMeta))])
           (with-view ([tc rt -> shared-deref tables]
                       [ic rt -> shared-deref indexes])
             (diff-collect-tables! tc ic tabs))
           (RefView (BR_OK) rt (cow-vec-clone cv) tabs))]))))

(define-fn (ref-view-scan-table! [rv : (Ref RefView)] [table-idx : u64]) -> i32
  #:effects (RefEmitRow)
  (let ([found : bool
         (with-view ([ts rv -> tables]) (< table-idx (vec-len ts)))]
        [is-clu : bool
         (with-view ([ts rv -> tables])
           (vec-with-slice #:types (DiffTableMeta bool) ts
             (lambda ([s : (Ref (Slice DiffTableMeta n))] [n : u64])
               (if (< table-idx n)
                   (with-view ([e s -> (slice-at table-idx)]) (field e is-clustered))
                   #f))))])
    (unless found (return (BR_NOT_FOUND)))
    (if is-clu
        (let ([kroot : (Shared KBNode)
               (with-view ([ts rv -> tables])
                 (vec-with-slice #:types (DiffTableMeta (Shared KBNode)) ts
                   (lambda ([s : (Ref (Slice DiffTableMeta n))] [n : u64])
                     (if (< table-idx n)
                         (with-view ([e s -> (slice-at table-idx)] [kt e -> ktree]) (shared-clone kt))
                         (kbtree-empty)))))])
          (with-view ([cv rv -> cv])
            (let ([ctrs (DiffCounters 0 0)]
                  [st   (vec-new #:types (KDiffFrame))])
              (vec-push! st (KDiffFrame kroot #f (bytes-empty) #f (bytes-empty) 0))
              (handle
                (handle
                  (begin
                    (loop ()
                      (match (vec-pop! st)
                        [(VecNone) (void)]
                        [(VecSome fr)
                         (let ([res (with-view ([nd fr -> node]) (diff-resolve-knode cv nd ctrs))])
                           (let-view ([rn (shared-deref res)])
                             (match rn
                               [(KBLeaf lf)
                                (let ([cnt (field lf count)])
                                  (when (<= cnt 64)
                                    (loop ([i : u64 0]) #:invariant (<= i cnt)
                                      (when (< i cnt)
                                        (let ([v (kleaf-clone-val lf i)])
                                          (perform RefEmitRow 0 v))
                                        (recur (+ i 1))))))]
                               [(KBInternal _in)
                                (let ([eb (bytes-empty)])
                                  (diff-push-kinternal-children! st res #f eb #f eb))]
                               [(KBOnDisk _p _t _c _m) (void)])))
                         (recur)]))
                    (BR_OK))
                  [(SuspendWait _tok) 0])
                [(DiskIO)  (BR_ERR)]
                [(Corrupt) (BR_CORRUPT)]))))
        (let ([root : (Shared BNode)
               (with-view ([ts rv -> tables])
                 (vec-with-slice #:types (DiffTableMeta (Shared BNode)) ts
                   (lambda ([s : (Ref (Slice DiffTableMeta n))] [n : u64])
                     (if (< table-idx n)
                         (with-view ([e s -> (slice-at table-idx)] [tr e -> tree]) (shared-clone tr))
                         (btree-empty)))))])
          (with-view ([cv rv -> cv])
            (let ([ctrs (DiffCounters 0 0)]
                  [st   (vec-new #:types (DiffFrame))])
              (vec-push! st (DiffFrame root #f 0 #f 0 0))
              (handle
                (handle
                  (begin
                    (loop ()
                      (match (vec-pop! st)
                        [(VecNone) (void)]
                        [(VecSome fr)
                         (let ([res (with-view ([nd fr -> node]) (diff-resolve-node cv nd ctrs))])
                           (let-view ([rn (shared-deref res)])
                             (match rn
                               [(BLeaf lf)
                                (let ([cnt (field lf count)])
                                  (when (<= cnt 64)
                                    (with-view ([ks lf -> keys])
                                      (loop ([i : u64 0]) #:invariant (<= i cnt)
                                        (when (< i cnt)
                                          (let ([k (array-ref ks i)]
                                                [v (leaf-val-copy lf i)])
                                            (perform RefEmitRow k v))
                                          (recur (+ i 1)))))))]
                               [(BInternal _in)
                                (diff-push-internal-children! st res #f 0 #f 0)]
                               [(BOnDisk _p _t _c _m) (void)])))
                         (recur)]))
                    (BR_OK))
                  [(SuspendWait _tok) 0])
                [(DiskIO)  (BR_ERR)]
                [(Corrupt) (BR_CORRUPT)])))))))
