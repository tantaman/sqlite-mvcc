#lang bedrock

;; 0-Unsafe Shared Database, Catalog Snapshot, Group-Commit, COW Sync &
;; Object-Storage Lifecycle Engine (`sqlite/rt-shared-db.rkt`).
;;
;; Replaces `sqlite/engine/catalog.brk` and the catalog/COW/index-population
;; core of `sqlite/engine/index.brk` with 100% 0-`unsafe`, Z3-verified Bedrock.

(require (for-syntax racket/base)
         bedrock/std/vec
         bedrock/std/cstring
         bedrock/std/optional-box
         bedrock/std/once
         bedrock/std/sync
         bedrock/std/fiber
         bedrock/std/bytes-sugar
         "../common/bytes.rkt"
         "../storage/mvcc.rkt"
         (only-in "../storage/branch.rkt" db-engine-sweep-after-gc!)
         "../storage/storage-io.rkt"
         "../storage/time-slice.rkt"
         "../common/sql-text.rkt"
         "../common/sql-cell.rkt"
         "../sql-core/sql-table.rkt"
         "../sql-core/sql-index.rkt"
         "../sql-core/sql-catalog.rkt"
         "../sql-core/sql-enums.rkt"
         "../sql-core/sql-collation.rkt"
         (only-in "../sql-core/sql-rich-types.rkt"
                  RichEnumLookup RichEnumFindByName RichEnumGetInfo rich-coerce-col-val!)
         "../sql-core/sql-prepare.rkt"
         "../sql-write/sql-reopen.rkt"
         "../sql-rows/sql-schema.rkt"
         "../sql-exec/sql-control-plane.rkt"
         "../sql-branch/sql-branch-api.rkt"
         "../s3/s3-http.rkt"
         (only-in "../grammar/sql-parser-ast.rkt" IDX_KIND_BTREE)
         "rt-ffi.rkt"
         "rt-types.rkt")

(provide
  ;; Manual lock helpers
  rt-manual-lock-new
  rt-manual-lock!
  rt-manual-unlock!

  ;; Catalog & TableMeta helpers
  rt-bytes-cstr-len
  rt-catalog-new-empty
  rt-catalog-clone
  rt-catalog-set-table!
  rt-catalog-find-table
  rt-catalog-find-table-slot
  rt-catalog-find-table-id
  rt-catalog-table-at
  rt-catalog-table-count
  rt-catalog-find-index-slot
  rt-catalog-table-has-index?
  rt-catalog-find-trigger-slot
  rt-catalog-find-view-slot
  rt-table-find-col
  rt-table-bind-enums!
  rt-parse-table-schema
  rt-parse-table-schema-cat
  rt-parse-index-schema
  rt-coerce-rich-col-val!
  rt-stage-populated-index!

  ;; Active snapshot stripes & page errors & Engine tx lifecycle
  rt-sdb-snap-inc!
  rt-sdb-snap-dec!
  rt-sdb-active-snapshots
  rt-page-err-to-rc
  rt-page-err-to-msg
  rt-take-tx-begin-err
  rt-engine-tx-begin!
  rt-engine-tx-free!

  ;; Dekker publish_seq & lane/flush locks
  rt-sdb-lane-lock!
  rt-sdb-lane-unlock!
  rt-commit-exec-lock!
  rt-ddl-exec-lock!
  rt-commit-exec-unlock!
  rt-sdb-obj-flush-lock!
  rt-sdb-obj-flush-unlock!

  ;; Catalog rebuild, publication & CoW sync
  rt-rebuild-catalog-from-cow-engine!
  rt-sdb-publish-catalog!
  rt-sdb-force-reload-catalog!
  rt-sdb-sync-catalog-after-change!
  rt-sdb-sync-cow-if-needed!

  ;; SharedDb registry, acquire, open-object, retain, release
  rt-registry-shutdown!
  rt-is-object-uri?
  rt-sdb-acquire-ex!
  rt-sdb-acquire!
  rt-sdb-open-object-custom-ex!
  rt-sdb-retain
  rt-sdb-release!

  ;; Object remote sync, notifications, commit policy, group commit, checkpoint, GC
  rt-sdb-fire-head-notify!
  rt-sdb-note-local-publish!
  rt-sdb-finish-remote-sync!
  rt-sdb-sync-object-remote!
  rt-sdb-sync-object-if-stale!
  rt-sdb-set-sync-policy!
  rt-sdb-notify-etag!
  rt-sdb-apply-remote-head!
  rt-sdb-flush-object-ex!
  rt-sdb-flush-object!
  rt-sdb-wake-flusher!
  rt-sdb-set-commit-policy!
  rt-sdb-commit-tx!
  rt-sdb-checkpoint!
  rt-sdb-gc-objects!
  rt-ic-open-snapshot!)

;; ============================================================================
;; Global Statics & Thread-Local Snapshot Stripes
;; ============================================================================

(define-static RT_DB_REGISTRY : (OnceBox (Mutex RtDbRegistry)))
(define-static RT_NEXT_SNAP_STRIPE : AtomicU64 0)
(define-static RT_NEXT_CAT_ID : AtomicU64 1)
(define-static RT_NEXT_SDB_ID : AtomicU64 1)

(define-thread-local RT_TL_SNAP_STRIPE : u32 0)
(define-thread-local RT_TL_SNAP_STRIPE_INIT : bool #f)

(define-fn (rt-next-cat-id) -> u64 #:inline always
  (let-view ([a (static-ref RT_NEXT_CAT_ID)])
    (atomic-fetch-add! a 1 #:order relaxed)))

(define-fn (rt-next-sdb-id) -> u64 #:inline always
  (let-view ([a (static-ref RT_NEXT_SDB_ID)])
    (atomic-fetch-add! a 1 #:order relaxed)))

(define-fn (rt-init-registry) -> (Mutex RtDbRegistry)
  (mutex-new (RtDbRegistry (vec-new #:types (RtDbRegEntry))
                           (vec-new #:types (CString))
                           (vec-new #:types (u64)))))

;; ============================================================================
;; 0-Unsafe Manual Lock (Mutex + Condvar)
;; A waiter blocks its thread, so the holder's statement does not take turns.
;; ============================================================================

(define-fn (rt-manual-lock-new) -> RtManualLock
  (RtManualLock (mutex-new #f) (condvar-new)))

(define-fn (rt-manual-lock! [lk : (Ref RtManualLock)]) -> Unit
  (with-view ([mu lk -> mu] [cv lk -> cv])
    (let-view ([(locked tok) (mutex-lock-cond-view mu)])
      (loop ()
        (when (deref locked)
          (condvar-wait! cv tok locked)
          (recur)))
      (mut-set! locked #t)))
  (time-slice-hold!))

(define-fn (rt-manual-unlock! [lk : (Ref RtManualLock)]) -> Unit
  (with-view ([mu lk -> mu] [cv lk -> cv])
    (let-view ([locked (mutex-lock-view mu)])
      (mut-set! locked #f))
    (condvar-signal! cv))
  (time-slice-release!))

;; ============================================================================
;; Rich Coercion & Table/Catalog/Index Helpers
;; ============================================================================

(define-fn (rt-bytes-cstr-len [b : (Ref Bytes)]) -> u64
  (let-view ([(s n) (bytes-slice b)])
    (if (and (> n 0) (= (slice-ref s (- n 1)) 0))
        (- n 1)
        n)))

(define-fn (rt-coerce-rich-col-val! [enums : (Ref SqlEnums)]
                                    [cm : (Ref SqlField)]
                                    [v : (Ref SqlResultCell)]
                                    [out : (Mut SqlResultCell)]
                                    [err : (Mut (Slice u8 ecap))] [ecap : u64]) -> i32
  (mut-set! out (sql-null-cell))
  (let ([cn-len (with-view ([nm cm -> name]) (rt-bytes-cstr-len nm))]
        [en-len (with-view ([en cm -> enum-type-name]) (rt-bytes-cstr-len en))])
    (let ([rc
           (with-view ([cn cm -> name] [en cm -> enum-type-name])
             (let-view ([(cs cl) (bytes-slice cn)] [(es el) (bytes-slice en)])
               (let ([c-take (min cn-len cl)] [e-take (min en-len el)])
                 (let-view ([csub (sub-slice cs 0 c-take)] [esub (sub-slice es 0 e-take)])
                   (handle
                     (rich-coerce-col-val! (field cm rich-type) (field cm elem-rich-type)
                                           (field cm enum-type-id)
                                           csub c-take esub e-take
                                           v out err ecap)
                     [(RichEnumLookup tid lbl ln)
                      (sql-enums-rich-lookup enums tid lbl ln)]
                     [(RichEnumFindByName nm nn)
                      (sql-enums-rich-find-by-name enums nm nn)]
                     [(RichEnumGetInfo tid idx out-b)
                      (sql-enums-rich-get-info enums tid idx out-b)])))))])
      (if (= rc 1)
          (begin
            (mut-set! out (sql-cp-apply-column-affinity v (field cm affinity)))
            RT_SQLITE_OK)
          rc))))

(define-fn (rt-catalog-new-empty) -> RtCatalogSnap
  (RtCatalogSnap (rt-next-cat-id)
                 (vec-new #:types (OptTableMeta))
                 (sql-schema-indexes-new)
                 (sql-definitions-new)
                 (sql-definitions-new)
                 (sql-enums-new)))

(define-fn (rt-catalog-clone [src : (Ref RtCatalogSnap)] [min-cap : i32]) -> RtCatalogSnap
  (let* ([src-len (with-view ([ts src -> tables]) (vec-len ts))]
         [req-cap (if (> min-cap 0) (zext u64 min-cap) 0)]
         [cap (max src-len req-cap)]
         [dst-tables (vec-with-cap #:types (OptTableMeta) cap)])
    (with-view ([ts src -> tables])
      (for-index ([i cap])
        (if (< i src-len)
            (vec-push! dst-tables
              (vec-with-ref ts i
                (lambda ([slot : (Ref OptTableMeta)])
                  (match slot
                    [(TmNone) (TmNone)]
                    [(TmSome sh) (TmSome (shared-clone sh))]))
                (TmNone)))
            (vec-push! dst-tables (TmNone)))))
    (var [idxs : SqlIndexes (sql-schema-indexes-new)])
    (var [trigs : SqlDefinitions (sql-definitions-new)])
    (var [views : SqlDefinitions (sql-definitions-new)])
    (var [enums : SqlEnums (sql-enums-new)])
    (with-view ([si src -> indexes]) (sql-schema-indexes-copy! idxs si))
    (with-view ([st src -> triggers]) (sql-definitions-copy! trigs st))
    (with-view ([sv src -> views]) (sql-definitions-copy! views sv))
    (with-view ([se src -> enums]) (sql-enums-copy! enums se))
    (RtCatalogSnap (rt-next-cat-id) dst-tables idxs trigs views enums)))

(define-fn (rt-catalog-set-table! [cat : (Mut RtCatalogSnap)] [tid : i32]
                                  [tm-opt : OptTableMeta]) -> Unit
  (when (< tid 0) (return))
  (let ([idx (zext u64 tid)])
    (with-view #:mut ([ts cat -> tables])
      (loop ()
        (when (<= (vec-len ts) idx)
          (vec-push! ts (TmNone))
          (recur)))
      (let-view ([(xs n) (vec-mut-slice ts)])
        (when (< idx n)
          (let-view #:mut ([slot (slice-at xs idx)])
            (mut-set! slot tm-opt)))))))

(define-fn (rt-catalog-table-count [cat : (Ref RtCatalogSnap)]) -> i32 #:inline always
  (trunc i32 (with-view ([ts cat -> tables]) (vec-len ts))))

(define-fn (rt-catalog-table-at [cat : (Ref RtCatalogSnap)] [tid : i32]) -> OptTableMeta
  (when (< tid 0) (return (TmNone)))
  (let ([idx (zext u64 tid)])
    (with-view ([ts cat -> tables])
      (vec-with-ref ts idx
        (lambda ([slot : (Ref OptTableMeta)])
          (match slot
            [(TmNone) (TmNone)]
            [(TmSome sh) (TmSome (shared-clone sh))]))
        (TmNone)))))

(define-fn (rt-catalog-find-table [cat : (Ref RtCatalogSnap)]
                                  [name : (Ref (Slice u8 n))] [n : u64]) -> OptTableMeta
  (with-view ([ts cat -> tables])
    (let ([cnt (vec-len ts)])
      (loop ([i : u64 0]) #:invariant (<= i cnt)
        (if (>= i cnt)
            (TmNone)
            (let ([hit : OptTableMeta
                   (vec-with-ref ts i
                     (lambda ([slot : (Ref OptTableMeta)])
                       (match slot
                         [(TmNone) (TmNone)]
                         [(TmSome sh)
                          (let ([eq? (let-view ([tm (shared-deref sh)])
                                       (with-view ([owner tm -> owner])
                                         (with-view ([tn owner -> name])
                                           (schema-identifier=? tn name n))))])
                            (if eq? (TmSome (shared-clone sh)) (TmNone)))]))
                     (TmNone))])
              (match hit
                [(TmNone) (recur (+! i 1))]
                [(TmSome sh) (TmSome sh)])))))))

(define-fn (rt-catalog-find-table-slot [cat : (Ref RtCatalogSnap)]
                                       [name : (Ref (Slice u8 n))] [n : u64]) -> i32
  (with-view ([ts cat -> tables])
    (let-view ([(xs cnt) (vec-slice ts)])
      (loop ([i : u64 0]) #:invariant (<= i cnt)
        (if (>= i cnt)
            -1
            (let ([eq? (let-view ([slot (slice-at xs i)])
                         (match slot
                           [(TmNone) #f]
                           [(TmSome sh)
                            (let-view ([tm (shared-deref sh)])
                              (with-view ([owner tm -> owner])
                                (with-view ([tn owner -> name])
                                  (schema-identifier=? tn name n))))]))])
              (if eq? (trunc i32 i) (recur (+! i 1)))))))))

(define-fn (rt-catalog-find-table-id [cat : (Ref RtCatalogSnap)]
                                     [name : (Ref (Slice u8 n))] [n : u64]) -> i32
  (let ([slot (rt-catalog-find-table-slot cat name n)])
    (if (< slot 0)
        -1
        (let ([idx (zext u64 slot)])
          (with-view ([ts cat -> tables])
            (let-view ([(xs cnt) (vec-slice ts)])
              (if (< idx cnt)
                  (let-view ([s (slice-at xs idx)])
                    (match s
                      [(TmNone) -1]
                      [(TmSome sh) (let-view ([tm (shared-deref sh)]) (field tm table-id))]))
                  -1)))))))

(define-fn (rt-catalog-find-index-slot [cat : (Ref RtCatalogSnap)]
                                       [name : (Ref (Slice u8 n))] [n : u64]) -> i32
  (with-view ([idxs cat -> indexes])
    (sql-index-find idxs name n)))

(define-fn (rt-catalog-table-has-index? [cat : (Ref RtCatalogSnap)] [t : (Ref SqlTable)]
                                        [name : (Ref (Slice u8 n))] [n : u64]) -> bool
  (with-view ([idxs cat -> indexes])
    (sql-index-on-table? idxs t name n)))

(define-fn (rt-catalog-find-trigger-slot [cat : (Ref RtCatalogSnap)]
                                         [name : (Ref (Slice u8 n))] [n : u64]) -> i32
  (with-view ([trigs cat -> triggers])
    (sql-definition-find trigs name n)))

(define-fn (rt-catalog-find-view-slot [cat : (Ref RtCatalogSnap)]
                                      [name : (Ref (Slice u8 n))] [n : u64]) -> i32
  (with-view ([views cat -> views])
    (sql-definition-find views name n)))

(define-fn (rt-table-find-col [t : (Ref SqlTable)]
                              [name : (Ref (Slice u8 n))] [n : u64]) -> i32
  (sql-table-column t name n))

(define-fn (rt-table-bind-enums! [t : (Mut SqlTable)] [enums : (Ref SqlEnums)]
                                 [has-cat : bool]
                                 [err : (Mut (Slice u8 ecap))] [ecap : u64]) -> i32
  (sql-table-bind-enums! t enums has-cat err ecap))

(define-fn (rt-parse-table-schema [table-id : i32]
                                  [sql : (Ref (Slice u8 n))] [n : u64]
                                  [err : (Mut (Slice u8 ecap))] [ecap : u64]) -> (OptionalBox RtTableMeta)
  (var [t-val : (OptionalBox SqlTable) (sql-prepare-table! sql n err ecap)])
  (when (box-empty? t-val)
    (return (box-empty #:types (RtTableMeta))))
  (let-view ([(ts tn) (optional-box-mut-view t-val)])
    (when (= tn 0) (return (box-empty #:types (RtTableMeta))))
    (let-view #:mut ([t (slice-at ts 0)])
      (when (field t has-rich-cols)
        (let ([emp-enums (sql-enums-new)]
              [ncols (with-view ([cs t -> cols]) (vec-len cs))])
          (for-index ([i ncols])
            (var [do-coerce : bool #f])
            (var [conv : SqlResultCell (sql-null-cell)])
            (var [derr : (Array u8 128) (array-repeat (trunc u8 0) 128)])
            (with-view ([cs t -> cols])
              (vec-with-ref cs i
                (lambda ([cm : (Ref SqlField)])
                  (when (and (field cm has-default)
                             (with-view ([de cm -> default-expr]) (box-empty? de))
                             (!= (field cm rich-type) 0)
                             (!= (field (field cm default-val) tag) RT_SQLITE_NULL))
                    (let ([crc (with-view ([dv cm -> default-val])
                                 (let-view #:mut ([dbuf (array-slice derr)])
                                   (rt-coerce-rich-col-val! emp-enums cm dv conv dbuf 128)))])
                      (when (= crc RT_SQLITE_OK)
                        (set! do-coerce #t))))
                  (void))
                (void)))
            (when do-coerce
              (sql-table-set-col-default! t i conv)))))))
  ;; Move SqlTable out of OptionalBox into RtTableMeta
  ;; (We construct via a tiny swap since OptionalBox doesn't have box-take.)
  (var [out : (OptionalBox RtTableMeta) (box-empty #:types (RtTableMeta))])
  (let-view ([(ts tn) (optional-box-mut-view t-val)])
    (when (> tn 0)
      (let-view #:mut ([t (slice-at ts 0)])
        (let ([empty-layout (field t layout)])
          (let ([moved-t (SqlTable (replace-field! t name (bytes-empty))
                                   (replace-field! t lower-name (bytes-empty))
                                   (replace-field! t sql (bytes-empty))
                                   (replace-field! t cols (vec-new #:types (SqlField)))
                                   (replace-field! t checks (vec-new #:types (SqlCheck)))
                                   (replace-field! t fks (vec-new #:types (SqlForeignKey)))
                                   empty-layout
                                   (field t has-custom)
                                   (field t has-rich-cols))])
            (set! out (box-present (RtTableMeta table-id -1 moved-t))))))))
  out)

(define-fn (rt-parse-table-schema-cat [table-id : i32]
                                      [sql : (Ref (Slice u8 n))] [n : u64]
                                      [enums : (Ref SqlEnums)] [has-cat : bool]
                                      [err : (Mut (Slice u8 ecap))] [ecap : u64]) -> (OptionalBox RtTableMeta)
  (var [tm-box : (OptionalBox RtTableMeta) (rt-parse-table-schema table-id sql n err ecap)])
  (when (box-empty? tm-box) (return tm-box))
  (var [brc : i32 RT_SQLITE_OK])
  (let-view ([(xs xn) (optional-box-mut-view tm-box)])
    (when (> xn 0)
      (let-view #:mut ([tm (slice-at xs 0)])
        (with-view #:mut ([t tm -> owner])
          (set! brc (rt-table-bind-enums! t enums has-cat err ecap))))))
  (if (= brc RT_SQLITE_OK)
      tm-box
      (box-empty #:types (RtTableMeta))))

(define-fn (rt-parse-index-schema [sql : (Ref (Slice u8 n))] [n : u64]
                                  [err : (Mut (Slice u8 ecap))] [ecap : u64]) -> (OptionalBox SqlIndex)
  (let ([im (sql-index-parse sql n err ecap)])
    (if (= (field im ncols) 0)
        (box-empty #:types (SqlIndex))
        (box-present im))))

(define-fn (rt-stage-populated-index! [eng : (Ref DbEngine)] [tx : (Mut TxState)]
                                      [tid : u32] [t : (Ref SqlTable)] [im : (Mut SqlIndex)]
                                      [colls : (Ref SqlCollations)]) -> i32
  #:effects (WriteInterrupted SqlCollate)
  (if (!= (field im index-kind) IDX_KIND_BTREE)
      (sql-cp-stage-non-btree-index! eng tx tid t im)
      (sql-schema-populate! eng tx tid t im colls)))

;; ============================================================================
;; Active Snapshot Stripes, Page Errors & Engine Transaction Lifecycle
;; ============================================================================

(define-fn (rt-current-thread-snap-stripe) -> u8
  (unless (tls-get RT_TL_SNAP_STRIPE_INIT)
    (let ([s (let-view ([a (static-ref RT_NEXT_SNAP_STRIPE)])
               (trunc u32 (bitand (atomic-fetch-add! a 1 #:order relaxed) 15)))])
      (tls-set! RT_TL_SNAP_STRIPE s)
      (tls-set! RT_TL_SNAP_STRIPE_INIT #t)))
  (trunc u8 (tls-get RT_TL_SNAP_STRIPE)))

(define-fn (rt-sdb-snap-inc! [sdb : (Ref RtSharedDb)] [out-stripe : (Mut u8)]) -> Unit
  (let ([s (rt-current-thread-snap-stripe)])
    (mut-set! out-stripe s)
    (let ([idx (zext u64 (bitand s 15))])
      (with-view ([stripes sdb -> active-snap-stripes])
        (let-view ([arr (array-slice stripes)])
          (let-view ([st (slice-at arr idx)])
            (with-view ([cnt st -> count])
              (ignore (atomic-fetch-add! cnt 1 #:order relaxed)))))))))

(define-fn (rt-sdb-snap-dec! [sdb : (Ref RtSharedDb)] [stripe : u8]) -> Unit
  (let ([idx (zext u64 (bitand stripe 15))])
    (with-view ([stripes sdb -> active-snap-stripes])
      (let-view ([arr (array-slice stripes)])
        (let-view ([st (slice-at arr idx)])
          (with-view ([cnt st -> count])
            (ignore (atomic-fetch-sub! cnt 1 #:order relaxed))))))))

(define-fn (rt-sdb-active-snapshots [sdb : (Ref RtSharedDb)]) -> u64
  (var [sum : i64 0])
  (with-view ([stripes sdb -> active-snap-stripes])
    (let-view ([arr (array-slice stripes)])
      (for-index ([i 16])
        (let-view ([st (slice-at arr i)])
          (with-view ([cnt st -> count])
            (set! sum (+ sum (trunc i64 (atomic-load cnt #:order relaxed)))))))))
  (if (> sum 0) (zext u64 sum) 0))

(define-fn (rt-page-err-to-rc [perr : i32]) -> i32
  (cond
    [(= perr 1) RT_SQLITE_CORRUPT]
    [(= perr 3) RT_SQLITE_BUSY]
    [else RT_SQLITE_IOERR_READ]))

(define-fn (rt-page-err-to-msg [perr : i32]) -> Bytes
  (cond
    [(= perr 1) (bytes-lit "database disk image is malformed")]
    [(= perr 3) (bytes-lit "database is busy (reader table full)")]
    [else (bytes-lit "disk I/O error")]))

(define-fn (rt-take-tx-begin-err [out-msg : (Mut Bytes)]) -> i32
  (let* ([raw (sqlite_io_take_page_err)]
         [perr (if (= raw 0) 3 raw)])
    (mut-set! out-msg (rt-page-err-to-msg perr))
    (rt-page-err-to-rc perr)))

(define-fn (rt-engine-tx-begin! [sdb : (Ref RtSharedDb)] [read-only? : bool]
                                [out-stripe : (Mut u8)]) -> (OptionalBox TxState)
  (let ([tx (with-view ([eng sdb -> engine])
              (tx-begin eng read-only?))])
    (if (not (tx-shm-pin-ok? tx))
        (box-empty #:types (TxState))
        (begin
          (rt-sdb-snap-inc! sdb out-stripe)
          (box-present tx)))))

(define-fn (rt-engine-tx-free! [sdb : (Ref RtSharedDb)]
                               [tx-slot : (Mut (OptionalBox TxState))]
                               [stripe : u8]) -> Unit
  (when (not (box-empty? tx-slot))
    (let-view #:mut ([(xs n) (optional-box-mut-view tx-slot)])
      (when (> n 0)
        (let-view #:mut ([tx (slice-at xs 0)]) (tx-drop-writes! tx))))
    (mut-set! tx-slot (box-empty #:types (TxState)))
    (rt-sdb-snap-dec! sdb stripe)))

;; ============================================================================
;; Fiber-Aware Waiter Locks & Dekker `publish-seq` Lane Protocol
;; ============================================================================

(define-fn (rt-obj-wake-waiters! [toks : (Mut (Vec u64))]) -> Unit
  (loop ()
    (match (vec-pop! toks)
      [(VecSome tok)
       (when (!= tok 0) (rt-obj-barrier-complete! tok 0))
       (recur)]
      [(VecNone) (void)])))

;; Waits a moment for something that wakes nobody. Other fibers of the thread go on.
(define-fn (rt-obj-nap!) -> Unit
  (let ([tok (if (fiber-in-fiber?) (rt-obj-timer-create 1) 0)])
    (if (!= tok 0)
        (begin
          (ignore (fiber-park! tok))
          (rt-obj-barrier-release! tok))
        (rt-nanosleep-us! 200))))

;; Takes the lane for `who` if it is free and not the others' turn.
(define-fn (rt-lane-claim! [q : (Mut RtCommitQueue)] [who : i32]) -> bool
  (if (or (field q leader-active)
          (and (!= (field q turn) RT_LANE_ANY)
               (!= (field q turn) who)
               (< (sqlite_obj_mono_ms) (field q turn-end-ms))))
      #f
      (begin
        (set-field! q leader-active #t)
        (set-field! q turn RT_LANE_ANY)
        #t)))

(define-fn (rt-sdb-obj-lane-lock! [sdb : (Ref RtSharedDb)]) -> Unit
  (loop ()
    (var [acquired : bool #f])
    (var [wait-tok : u64 0])
    (with-view ([qmu sdb -> commit-q])
      (let-view ([q (mutex-lock-view qmu)])
        (if (rt-lane-claim! q RT_LANE_OTHERS)
            (set! acquired #t)
            (when (field q leader-active)
              (let ([tok (rt-obj-barrier-create)])
                (set! wait-tok tok)
                (when (!= tok 0)
                  (with-view #:mut ([lw q -> lane-waiters])
                    (vec-push! lw tok))))))))
    (when acquired (return))
    (if (!= wait-tok 0)
        (begin
          (ignore (fiber-park! wait-tok))
          (rt-obj-barrier-release! wait-tok))
        (rt-obj-nap!))
    (recur)))

(define-fn (rt-sdb-obj-flush-lock! [sdb : (Ref RtSharedDb)]) -> Unit
  (loop ()
    (var [acquired : bool #f])
    (var [wait-tok : u64 0])
    (with-view ([qmu sdb -> commit-q])
      (let-view ([q (mutex-lock-view qmu)])
        (if (not (field q flush-active))
            (begin
              (set-field! q flush-active #t)
              (set! acquired #t))
            (let ([tok (rt-obj-barrier-create)])
              (set! wait-tok tok)
              (when (!= tok 0)
                (with-view #:mut ([fw q -> flush-waiters])
                  (vec-push! fw tok)))))))
    (when acquired (return))
    (if (!= wait-tok 0)
        (begin
          (ignore (fiber-park! wait-tok))
          (rt-obj-barrier-release! wait-tok))
        (rt-nanosleep-us! 200))
    (recur)))

(define-fn (rt-sdb-obj-flush-unlock! [sdb : (Ref RtSharedDb)]) -> Unit
  (var [wakes : (Vec u64) (vec-new #:types (u64))])
  (with-view ([qmu sdb -> commit-q])
    (let-view ([q (mutex-lock-view qmu)])
      (set-field! q flush-active #f)
      (set! wakes (replace-field! q flush-waiters (vec-new #:types (u64))))))
  (rt-obj-wake-waiters! wakes))

;; ============================================================================
;; Catalog Rebuild, Publication & CoW / Remote Sync
;; ============================================================================

;; Internal helper that builds a fresh `RtCatalogSnap` from `sdb.engine` (without
;; locking `ddl-state`) and returns `(RtCatalogSnap, captured-schema-epoch)`.
(define-struct RebuiltCat
  [cat          : (Shared RtCatalogSnap)]
  [schema-epoch : u64])

(define-fn (rt-build-catalog-from-cow [eng : (Ref DbEngine)]) -> RebuiltCat
  (let ([se (db-engine-schema-epoch eng)])
    (var [reader : SqlReopen (sql-reopen eng)])
    (var [cat : RtCatalogSnap (rt-catalog-new-empty)])
    ;; Phase 1: Enums
    (with-view #:mut ([en cat -> enums])
      (sql-reopen-enums! reader en))
    ;; Phase 2 & 3: Tables, Triggers, Views, Autoindexes, & Enum Binding
    (var [err1 : (Array u8 1) (array-make 0)])
    (loop ()
      (var [tsql : Bytes (bytes-empty)])
      (let ([tid (with-view #:mut ([tr cat -> triggers] [vw cat -> views])
                   (sql-reopen-table! reader tr vw tsql))])
        (when (>= tid 0)
          (let ([tlen (rt-bytes-cstr-len tsql)])
            (var [tm-box : (OptionalBox RtTableMeta)
                  (let-view ([(s m) (bytes-slice tsql)])
                    (let ([take (min tlen m)])
                      (let-view ([sub (sub-slice s 0 take)])
                        (let-view #:mut ([eb (array-slice err1)])
                          (rt-parse-table-schema tid sub take eb 1)))))])
            (when (not (box-empty? tm-box))
              (let-view ([(xs xn) (optional-box-mut-view tm-box)])
                (when (> xn 0)
                  (let-view #:mut ([tm (slice-at xs 0)])
                    (with-view ([t tm -> owner])
                      (with-view #:mut ([idxs cat -> indexes])
                        (sql-reopen-autos! reader eng (zext u32 tid) t idxs)))
                    (when (and (!= (field (field (field tm owner) layout) without-rowid) 0)
                               (< (field tm clustered-idx-id) 0))
                      (let ([cid (with-view ([idxs cat -> indexes] [t tm -> owner])
                                   (sql-table-clustered-idx idxs t))])
                        (set-field! tm clustered-idx-id cid)))
                    (let ([has-en (> (with-view ([en cat -> enums]) (sql-enums-count en)) 0)])
                      (when has-en
                        (with-view ([en cat -> enums])
                          (with-view #:mut ([t tm -> owner])
                            (let-view #:mut ([eb (array-slice err1)])
                              (ignore (rt-table-bind-enums! t en #t eb 1)))))))
                    (let* ([empty-layout (field (field tm owner) layout)]
                           [moved-owner
                            (with-view #:mut ([t tm -> owner])
                              (SqlTable (replace-field! t name (bytes-empty))
                                        (replace-field! t lower-name (bytes-empty))
                                        (replace-field! t sql (bytes-empty))
                                        (replace-field! t cols (vec-new #:types (SqlField)))
                                        (replace-field! t checks (vec-new #:types (SqlCheck)))
                                        (replace-field! t fks (vec-new #:types (SqlForeignKey)))
                                        empty-layout
                                        (field t has-custom)
                                        (field t has-rich-cols)))]
                           [sh-tm (share (RtTableMeta (field tm table-id)
                                                      (field tm clustered-idx-id)
                                                      moved-owner))])
                      (rt-catalog-set-table! cat tid (TmSome sh-tm))))))))
          (recur))))
    ;; Phase 4: Explicit secondary indexes
    (loop ()
      (var [itid : i32 -1])
      (var [im : SqlIndex (sql-reopen-index! reader itid)])
      (when (>= (field im engine-idx-id) 0)
        (let ([tm-opt
               (let ([by-id (if (>= itid 0) (rt-catalog-table-at cat itid) (TmNone))])
                 (match by-id
                   [(TmSome sh) (TmSome sh)]
                   [(TmNone)
                    (with-view ([tn im -> tbl-name])
                      (let ([tnl (rt-bytes-cstr-len tn)])
                        (let-view ([(s m) (bytes-slice tn)])
                          (let ([take (min tnl m)])
                            (let-view ([sub (sub-slice s 0 take)])
                              (rt-catalog-find-table cat sub take))))))]))])
          (match tm-opt
            [(TmNone) (void)]
            [(TmSome sh)
             (let ([brc (let-view ([tm (shared-deref sh)])
                          (with-view ([t tm -> owner])
                            (let-view #:mut ([eb (array-slice err1)])
                              (sql-index-bind! im t eb 1))))])
               (when brc
                 (with-view #:mut ([idxs cat -> indexes])
                   (sql-index-put! idxs im))))]))
        (recur)))
    (RebuiltCat (share cat) se)))

;; Build a catalog from the engine and publish it. Reading pages may suspend,
;; so `ddl-state` is locked only to publish. Returns #f, having changed
;; nothing, if another catalog was published in the meantime: that one may
;; be older than the state that this call has to show.
(define-fn (rt-try-rebuild-catalog! [sdb : (Ref RtSharedDb)]) -> bool
  (let* ([gen (with-view ([cg sdb -> catalog-gen]) (atomic-load cg #:order acquire))]
         [rb (with-view ([eng sdb -> engine]) (rt-build-catalog-from-cow eng))]
         [sh-cat (shared-clone (field rb cat))]
         [se (field rb schema-epoch)])
    (with-view ([dmu sdb -> ddl-state])
      (let-view ([ds (mutex-lock-view dmu)])
        (if (!= gen (with-view ([cg sdb -> catalog-gen]) (atomic-load cg #:order acquire)))
            #f
            (let ([_old (replace-field! ds current-cat sh-cat)])
              ;; CRITICAL ordering: bump `catalog-gen` (release) BEFORE `last-schema-epoch` (release)!
              (with-view ([cg sdb -> catalog-gen])
                (ignore (atomic-fetch-add! cg 1 #:order release)))
              (with-view ([lse sdb -> last-schema-epoch])
                (atomic-store! lse se #:order release))
              #t))))))

;; Rebuild the catalog from `sdb.engine`, whatever its schema epoch.
(define-fn (rt-rebuild-catalog-from-cow-engine! [sdb : (Ref RtSharedDb)]) -> Unit
  (loop ()
    (unless (rt-try-rebuild-catalog! sdb) (recur))))

(define-fn (rt-sdb-publish-catalog! [sdb : (Ref RtSharedDb)]
                                    [new-cat : (Shared RtCatalogSnap)]) -> Unit
  (with-view ([dmu sdb -> ddl-state])
    (let-view ([ds (mutex-lock-view dmu)])
      (let ([_old (replace-field! ds current-cat new-cat)])
        (with-view ([cg sdb -> catalog-gen])
          (ignore (atomic-fetch-add! cg 1 #:order release)))
        (when (field sdb is-cow)
          (let ([se (with-view ([eng sdb -> engine]) (db-engine-schema-epoch eng))])
            (with-view ([lse sdb -> last-schema-epoch])
              (atomic-store! lse se #:order release))))))))

(define-fn (rt-sdb-force-reload-catalog! [sdb : (Ref RtSharedDb)]) -> Unit
  (rt-rebuild-catalog-from-cow-engine! sdb)
  (let ([cseq (with-view ([eng sdb -> engine]) (db-engine-commit-seq eng))])
    (with-view ([lcs sdb -> last-commit-seq])
      (atomic-store! lcs cseq #:order release)))
  (with-view ([ps sdb -> publish-seq])
    (ignore (atomic-fetch-add! ps 2 #:order seq-cst))))

(define-fn (rt-sdb-sync-catalog-after-change! [sdb : (Ref RtSharedDb)] [changed : i32]) -> Unit
  (let ([cur-cseq (with-view ([eng sdb -> engine]) (db-engine-commit-seq eng))]
        [last-cseq (with-view ([lcs sdb -> last-commit-seq]) (atomic-load lcs #:order acquire))]
        [cur-se (with-view ([eng sdb -> engine]) (db-engine-schema-epoch eng))]
        [last-se (with-view ([lse sdb -> last-schema-epoch]) (atomic-load lse #:order acquire))])
    (when (or (!= changed 0) (!= cur-cseq last-cseq) (!= cur-se last-se))
      (when (!= cur-cseq last-cseq)
        (with-view ([lcs sdb -> last-commit-seq])
          (atomic-store! lcs cur-cseq #:order release)))
      ;; +2 preserves odd/even Dekker parity while invalidating optimistic readers
      (with-view ([ps sdb -> publish-seq])
        (ignore (atomic-fetch-add! ps 2 #:order seq-cst)))
      (when (!= cur-se last-se)
        (loop ()
          (let ([se2 (with-view ([eng sdb -> engine]) (db-engine-schema-epoch eng))]
                [lse2 (with-view ([lse sdb -> last-schema-epoch]) (atomic-load lse #:order acquire))])
            (when (and (!= se2 lse2) (not (rt-try-rebuild-catalog! sdb)))
              (recur))))))))

(define-fn (rt-sdb-sync-cow-if-needed! [sdb : (Ref RtSharedDb)]) -> Unit
  (when (field sdb is-cow)
    (let ([changed : i32 (with-view ([eng sdb -> engine])
                           (if (db-engine-sync-cow! eng) 1 0))])
      (rt-sdb-sync-catalog-after-change! sdb changed))))

;; ============================================================================
;; Head Notifications, Remote Sync & Sync Policies
;; ============================================================================

(define-fn (rt-sdb-fire-head-notify! [sdb : (Ref RtSharedDb)] [is-remote? : bool]) -> Unit
  (when (not (field sdb is-object)) (return))
  (var [hook : RtHeadNotifyHook (rt-head-notify-null)])
  (with-view ([pmu sdb -> obj-policy])
    (let-view ([pol (mutex-lock-view pmu)])
      (set! hook (if is-remote? (field pol sync-cb) (field pol commit-cb)))))
  (when (not (rt-head-notify-present? hook)) (return))
  (let ([exp (with-view ([eng sdb -> engine]) (db-engine-head-export eng #t))])
    (when (not (field exp valid)) (return))
    (with-view ([et exp -> etag] [hb exp -> head-bytes])
      (let-view ([(es en) (bytes-slice et)] [(hs hn) (bytes-slice hb)])
        (rt-head-notify-call! hook (field exp txid) es en (min en 256) hs hn hn)))))

(define-fn (rt-sdb-fire-local-commit-notify! [sdb : (Ref RtSharedDb)] [txid : u64]) -> Unit
  (var [hook : RtHeadNotifyHook (rt-head-notify-null)])
  (with-view ([pmu sdb -> obj-policy])
    (let-view ([pol (mutex-lock-view pmu)])
      (set! hook (field pol commit-cb))))
  (when (not (rt-head-notify-present? hook)) (return))
  (let ([empty (bytes-empty)])
    (let-view ([(es en) (bytes-slice empty)])
      (rt-head-notify-call! hook txid es en 0 es en 0))))

(define-fn (rt-sdb-note-local-publish! [sdb : (Ref RtSharedDb)]) -> Unit
  (when (field sdb is-object)
    (with-view ([ls sdb -> obj-last-sync-ms])
      (atomic-store! ls (sqlite_obj_mono_ms) #:order release))
    (rt-sdb-fire-head-notify! sdb #f)))

(define-fn (rt-sdb-finish-remote-sync! [sdb : (Ref RtSharedDb)] [changed : i32]) -> Unit
  (when (field sdb is-object)
    (with-view ([ls sdb -> obj-last-sync-ms])
      (atomic-store! ls (sqlite_obj_mono_ms) #:order release)))
  (rt-sdb-sync-catalog-after-change! sdb changed)
  (when (and (field sdb is-object) (!= changed 0))
    (rt-sdb-fire-head-notify! sdb #t)))

(define-fn (rt-sdb-sync-object-remote! [sdb : (Ref RtSharedDb)]
                                       [out-updated : (Mut i32)]) -> i32
  (mut-set! out-updated 0)
  (if (not (field sdb is-object))
      (let ([changed : i32 (with-view ([eng sdb -> engine])
                             (if (db-engine-sync-cow! eng) 1 0))])
        (rt-sdb-finish-remote-sync! sdb changed)
        (mut-set! out-updated changed)
        RT_SQLITE_OK)
      (let ([rc (with-view ([eng sdb -> engine]) (db-engine-sync-remote-ex! eng))])
        (cond
          [(= rc -2) RT_SQLITE_CORRUPT]
          [(< rc 0)  RT_SQLITE_IOERR_READ]
          [else
           (rt-sdb-finish-remote-sync! sdb rc)
           (mut-set! out-updated (if (!= rc 0) 1 0))
           RT_SQLITE_OK]))))

(define-fn (rt-sdb-sync-object-if-stale! [sdb : (Ref RtSharedDb)]) -> i32
  (when (not (field sdb is-object)) (return RT_SQLITE_OK))
  (let ([max-stale (with-view ([ms sdb -> obj-max-stale-ms]) (atomic-load ms #:order acquire))])
    (when (= max-stale RT_DB_SYNC_STALE_DISABLED) (return RT_SQLITE_OK))
    (when (> max-stale 0)
      (let ([now (sqlite_obj_mono_ms)]
            [last (with-view ([ls sdb -> obj-last-sync-ms]) (atomic-load ls #:order acquire))])
        (when (and (>= now last) (< (- now last) max-stale))
          (return RT_SQLITE_OK))))
    (var [upd : i32 0])
    (rt-sdb-sync-object-remote! sdb upd)))

(define-fn (rt-sdb-bg-sync-cb [ctx : (Ptr u8)]) -> Unit
  (let-view ([(xs xn) (rt-opaque-view #:types (RtSharedDb) ctx)])
    (when (> xn 0)
      (let-view ([sdb (slice-at xs 0)])
        (when (field sdb is-object)
          (var [upd : i32 0])
          (ignore (rt-sdb-sync-object-remote! sdb upd)))))))

(define-fn (rt-sdb-set-sync-policy! [sdb-sh : (Ref (Shared RtSharedDb))]
                                    [sync-ms : u32] [max-stale-ms : u32]) -> i32
  (let-view ([sdb (shared-deref sdb-sh)])
    (when (not (field sdb is-object)) (return RT_SQLITE_OK))
    (var [cl-sync : u32 0])
    (var [cl-stale : u64 0])
    (sql-cp-clamp-sync-policy! sync-ms max-stale-ms cl-sync cl-stale)
    (var [stop-sy : RtBgHandle (rt-bg-null)])
    (with-view ([pmu sdb -> obj-policy])
      (let-view ([pol (mutex-lock-view pmu)])
        (with-view ([ms sdb -> obj-max-stale-ms])
          (atomic-store! ms cl-stale #:order release))
        (with-view ([sm sdb -> obj-sync-ms])
          (atomic-store! sm (zext u64 cl-sync) #:order release))
        (if (> cl-sync 0)
            (if (rt-bg-null? (field pol syncer))
                (set-field! pol syncer
                  (rt-bg-start (cfn-ref rt-sdb-bg-sync-cb)
                               (rt-shared-opaque-ptr sdb-sh)
                               cl-sync))
                (rt-bg-set-interval! (field pol syncer) cl-sync))
            (begin
              ;; Detach handle BEFORE unlocking obj-policy to avoid deadlock on pthread_join!
              (set! stop-sy (field pol syncer))
              (set-field! pol syncer (rt-bg-null))))))
    (when (not (rt-bg-null? stop-sy))
      (rt-bg-stop! stop-sy))
    RT_SQLITE_OK))

(define-fn (rt-sdb-notify-etag! [sdb : (Ref RtSharedDb)]
                                [etag : (Ref (Slice u8 en))] [en : u64]
                                [out-updated : (Mut i32)]) -> i32
  (mut-set! out-updated 0)
  (when (not (field sdb is-object)) (return RT_SQLITE_OK))
  (when (> en 0)
    (let ([eb (bytes-from-slice etag en)])
      (when (with-view ([eng sdb -> engine]) (db-engine-etag-matches? eng eb))
        (with-view ([ls sdb -> obj-last-sync-ms])
          (atomic-store! ls (sqlite_obj_mono_ms) #:order release))
        (return RT_SQLITE_OK))))
  (rt-sdb-sync-object-remote! sdb out-updated))

(define-fn (rt-sdb-apply-remote-head! [sdb : (Ref RtSharedDb)]
                                      [head : (Ref (Slice u8 hn))] [hn : u64]
                                      [etag : (Ref (Slice u8 en))] [en : u64]
                                      [out-updated : (Mut i32)]) -> i32
  (mut-set! out-updated 0)
  (when (not (field sdb is-object)) (return RT_SQLITE_OK))
  (when (!= hn 4096) (return RT_SQLITE_CORRUPT))
  (let* ([hb (bytes-from-slice head hn)]
         [eb (if (> en 0) (bytes-from-slice etag en) (bytes-empty))]
         [rc (with-view ([eng sdb -> engine]) (db-engine-apply-remote-head! eng hb eb))])
    (cond
      [(= rc -2) RT_SQLITE_CORRUPT]
      [(< rc 0)  RT_SQLITE_IOERR_READ]
      [else
       (rt-sdb-finish-remote-sync! sdb rc)
       (mut-set! out-updated (if (!= rc 0) 1 0))
       RT_SQLITE_OK])))

;; ============================================================================
;; Object Flusher, Group Commit Leader, Commit Policy & Checkpoint
;; ============================================================================

(define-fn (rt-sdb-wake-flusher! [sdb : (Ref RtSharedDb)]) -> Unit
  (with-view ([pmu sdb -> obj-policy])
    (let-view ([pol (mutex-lock-view pmu)])
      (when (not (rt-bg-null? (field pol flusher)))
        (rt-bg-wake! (field pol flusher))))))

;; 0-unsafe object-storage flush state machine (64 passes, staged dehydration
;; with atomic `commit-q` RAII lock around `db-engine-flush-object-install!`).
(define-fn (rt-sdb-flush-object-ex! [sdb : (Ref RtSharedDb)]
                                    [drain-all? : bool] [holds-lane? : bool]) -> i32
  (when (not (field sdb is-object)) (return RT_SQLITE_OK))
  (rt-sdb-obj-flush-lock! sdb)
  (var [any-flushed : bool #f])
  (var [rc : i32 RT_SQLITE_OK])
  (loop ([pass : i32 0])
    (when (< pass 64)
      (let ([dirty-before (with-view ([dc sdb -> obj-dirty-commits]) (atomic-load dc #:order acquire))]
            [cseq (with-view ([eng sdb -> engine]) (db-engine-commit-seq eng))]
            [ftx  (with-view ([eng sdb -> engine]) (db-engine-cow-flushed-txid eng))])
        (if (<= cseq ftx)
            (when (> dirty-before 0)
              (with-view ([dc sdb -> obj-dirty-commits])
                (ignore (atomic-fetch-sub! dc dirty-before #:order acq-rel))))
            (let* ([staged (with-view ([eng sdb -> engine]) (db-engine-flush-object-stage! eng))]
                   [st (field staged status)]
                   [snap-ver (field staged snap-ver)])
              (cond
                [(= st 1)
                 (set! any-flushed #t)
                 (with-view ([qmu sdb -> commit-q])
                   (let-view ([q (mutex-lock-view qmu)])
                     (when (and (or holds-lane? (not (field q leader-active)))
                                (= (with-view ([eng sdb -> engine]) (db-engine-commit-seq eng)) snap-ver))
                       (with-view ([eng sdb -> engine])
                         (db-engine-flush-object-install! eng staged)))))
                 (when (> dirty-before 0)
                   (with-view ([dc sdb -> obj-dirty-commits])
                     (ignore (atomic-fetch-sub! dc dirty-before #:order acq-rel))))
                 (when drain-all? (recur (+ pass 1)))]
                [(= st 0)
                 (when (> dirty-before 0)
                   (with-view ([dc sdb -> obj-dirty-commits])
                     (ignore (atomic-fetch-sub! dc dirty-before #:order acq-rel))))]
                [(= st -2)
                 (var [ftx2 : u64 (with-view ([eng sdb -> engine]) (db-engine-cow-flushed-txid eng))])
                 (when (not holds-lane?)
                   (loop ([waits : i32 0])
                     (when (and (= ftx2 ftx) (< waits 2500))
                       (let ([busy (with-view ([qmu sdb -> commit-q])
                                     (let-view ([q (mutex-lock-view qmu)])
                                       (and (field q leader-active)
                                            (with-view ([fw q -> flush-waiters])
                                              (= (vec-len fw) 0)))))])
                         (when busy
                           (rt-obj-nap!)
                           (set! ftx2 (with-view ([eng sdb -> engine]) (db-engine-cow-flushed-txid eng)))
                           (recur (+ waits 1))))))
                   ;; The leader may have published just before it freed the lane.
                   (set! ftx2 (with-view ([eng sdb -> engine]) (db-engine-cow-flushed-txid eng))))
                 (if (> ftx2 ftx)
                     (recur (+ pass 1))
                     (set! rc RT_SQLITE_BUSY_SNAPSHOT))]
                [else (set! rc RT_SQLITE_IOERR_WRITE)]))))))
  (rt-sdb-obj-flush-unlock! sdb)
  (when any-flushed
    (rt-sdb-note-local-publish! sdb))
  rc)

(define-fn (rt-sdb-flush-object! [sdb : (Ref RtSharedDb)] [drain-all? : bool]) -> i32
  (rt-sdb-flush-object-ex! sdb drain-all? #f))

(define-fn (rt-sdb-bg-flush-cb [ctx : (Ptr u8)]) -> Unit
  (let-view ([(xs xn) (rt-opaque-view #:types (RtSharedDb) ctx)])
    (when (> xn 0)
      (let-view ([sdb (slice-at xs 0)])
        (when (field sdb is-object)
          (ignore (rt-sdb-flush-object! sdb #f)))))))

;; Applying a transaction reads pages and may suspend, so the leader takes the
;; transaction out of its slot instead of holding the slot's mutex. The slot's
;; owner leaves it alone until `done`.
(define-fn (rt-commit-slot-take-tx! [sl : (Ref RtCommitSlot)]) -> (OptionalBox TxState)
  (with-view ([smu sl -> mu])
    (let-view ([inner (mutex-lock-view smu)])
      (replace-field! inner tx (box-empty #:types (TxState))))))

(define-fn (rt-commit-slot-put-tx! [sl : (Ref RtCommitSlot)] [tx : (OptionalBox TxState)]) -> Unit
  (with-view ([smu sl -> mu])
    (let-view ([inner (mutex-lock-view smu)])
      (set-field! inner tx tx))))

(define-fn (rt-commit-slot-set-status! [sl : (Ref RtCommitSlot)] [st : i32]) -> Unit
  (with-view ([smu sl -> mu])
    (let-view ([inner (mutex-lock-view smu)])
      (set-field! inner status st))))

;; Helper: apply every `RtCommitSlot` in `batch-slots` to `batch` (`CpBatchOp` op 0 / 1).
(define-fn (rt-apply-batch-slots! [eng : (Ref DbEngine)]
                                  [slots : (Ref (Vec (Shared RtCommitSlot)))]
                                  [op : i32] [batch : (Mut CommitBatch)] [arg : i32]) -> u64
  (let-view ([(xs n) (vec-slice slots)])
    (cond
      [(= op 0)
       (for-index ([i n])
         (let-view ([sh (slice-at xs i)] [sl (shared-deref sh)])
           (with-view ([smu sl -> mu])
             (let-view ([inner (mutex-lock-view smu)])
               (when (or (= arg RT_SQLITE_OK) (= (field inner status) RT_SQLITE_OK))
                 (set-field! inner status arg))))))
       0]
      [(= op 1)
       (var [dirty-added : u64 0])
       (for-index ([i n])
         (let-view ([sh (slice-at xs i)] [sl (shared-deref sh)])
           (var [txopt : (OptionalBox TxState) (rt-commit-slot-take-tx! sl)])
           (let-view ([(txs txn) (optional-box-mut-view txopt)])
             (when (> txn 0)
               (let-view #:mut ([tx (slice-at txs 0)])
                 (let* ([arc (db-batch-try-apply-status! eng batch tx)]
                        [st : i32 (cond [(= arc 0) RT_SQLITE_OK]
                                        [(= arc 3) RT_SQLITE_CORRUPT]
                                        [(= arc 2) RT_SQLITE_IOERR_READ]
                                        [else RT_SQLITE_BUSY_SNAPSHOT])])
                   (rt-commit-slot-set-status! sl st)
                   (when (and (= arg 1) (= arc 0)
                              (or (> (tx-write-count tx) 0)
                                  (> (tx-idx-write-count tx) 0)
                                  (> (tx-trunc-count tx) 0)))
                     (set! dirty-added (+ dirty-added 1)))))))
           (rt-commit-slot-put-tx! sl txopt)))
       dirty-added]
      [else 0])))

(define-fn (rt-commit-side-op! [sdb : (Ref RtSharedDb)]
                               [slots : (Ref (Vec (Shared RtCommitSlot)))]
                               [eng : (Ref DbEngine)] [op : i32] [arg : u64]
                               [out-ver : (Mut u64)]) -> i32
  (cond
    [(= op 0) (rt-errno-clear!) 0]
    [(= op 1) (if (rt-errno-is-enospc?) 1 0)]
    [(= op 2)
     (let ([prev (with-view ([dc sdb -> obj-dirty-commits])
                   (atomic-fetch-add! dc arg #:order acq-rel))]
           [md (with-view ([mc sdb -> obj-flush-max-commits])
                 (atomic-load mc #:order acquire))])
       (when (and (> md 0) (>= (+ prev arg) md))
         (rt-sdb-wake-flusher! sdb)))
     0]
    [(= op 3) (rt-sdb-note-local-publish! sdb) 0]
    [(= op 4) (rt-sdb-finish-remote-sync! sdb (trunc i32 arg)) 0]
    [(= op 5)
     ;; Single-tx CoW fast path on `slots[0]`
     (var [crc : i32 0])
     (let-view ([(xs n) (vec-slice slots)])
       (when (> n 0)
         (let-view ([sh (slice-at xs 0)] [sl (shared-deref sh)])
           (var [txopt : (OptionalBox TxState) (rt-commit-slot-take-tx! sl)])
           (let-view ([(txs txn) (optional-box-view txopt)])
             (when (> txn 0)
               (let-view ([tx (slice-at txs 0)])
                 (set! crc
                   (handle
                     (let ([nv (db-engine-commit-cow eng tx)])
                       (mut-set! out-ver nv)
                       0)
                     [(Conflict) 1]
                     [(DiskIO) -1]))
                 (rt-commit-slot-set-status! sl
                   (if (= crc 1) RT_SQLITE_BUSY_SNAPSHOT RT_SQLITE_OK)))))
           (rt-commit-slot-put-tx! sl txopt))))
     crc]
    [else 0]))

;; A leader goes on with commits that arrived meanwhile only until the millisecond
;; clock ticks. Its own client gets no answer before it stops, and there may always
;; be more commits. Fast commits still share a leader.
(define-fn (rt-commit-leader-goes-on? [start-ms : u64]) -> bool #:inline always
  (= (sqlite_obj_mono_ms) start-ms))

;; Commits everything queued. The caller holds the lane, and frees it afterwards.
(define-fn (rt-sdb-commit-queued-objects! [sdb : (Ref RtSharedDb)]) -> Unit
  (var [start-ms : u64 (sqlite_obj_mono_ms)])
  (loop ()
    ;; Tier-2 linger when flush_ms == 0, linger_ms > 0, and queue has a single request
    (let ([flush-ms0 (with-view ([fm sdb -> obj-flush-ms]) (atomic-load fm #:order acquire))]
          [linger-ms (with-view ([lm sdb -> obj-linger-ms]) (atomic-load lm #:order acquire))])
      (when (and (= flush-ms0 0) (> linger-ms 0))
        (let ([only-one (with-view ([qmu sdb -> commit-q])
                          (let-view ([q (mutex-lock-view qmu)])
                            (with-view ([qu q -> queue]) (= (vec-len qu) 1))))])
          (when only-one
            (let ([ttok (rt-obj-timer-create linger-ms)])
              (when (!= ttok 0)
                (ignore (fiber-park! ttok))
                (rt-obj-barrier-release! ttok)))))))
    ;; Steal entire queued batch
    (var [batch-slots : (Vec (Shared RtCommitSlot)) (vec-new #:types ((Shared RtCommitSlot)))])
    (with-view ([qmu sdb -> commit-q])
      (let-view ([q (mutex-lock-view qmu)])
        (set! batch-slots (replace-field! q queue (vec-new #:types ((Shared RtCommitSlot)))))))
    (let ([batch-len (vec-len batch-slots)])
      (when (> batch-len 0)
        (let ([flush-ms (with-view ([fm sdb -> obj-flush-ms]) (atomic-load fm #:order acquire))])
          (var [batch-new-ver : u64 0])
          (var [io-err-rc : i32 RT_SQLITE_OK])
          (with-view ([eng sdb -> engine])
            (handle
              (sql-cp-object-commit-batch! eng flush-ms batch-new-ver io-err-rc)
              [(CpBatchOp _e op b arg _ov)
               (rt-apply-batch-slots! eng batch-slots op b arg)]
              [(CpCommitSideOp _e op arg ov)
               (rt-commit-side-op! sdb batch-slots eng op arg ov)]))
          (when (!= (with-view ([eng sdb -> engine]) (db-engine-schema-epoch eng))
                    (with-view ([lse sdb -> last-schema-epoch]) (atomic-load lse #:order acquire)))
            (rt-sdb-sync-cow-if-needed! sdb))
          ;; Complete & wake every waiter in batch-slots
          (let-view ([(xs n) (vec-slice batch-slots)])
            (for-index ([i n])
              (let-view ([sh (slice-at xs i)] [sl (shared-deref sh)])
                (with-view ([smu sl -> mu] [w sl -> wait])
                  (let-view ([inner (mutex-lock-view smu)])
                    (when (and (!= io-err-rc RT_SQLITE_OK) (= (field inner status) RT_SQLITE_OK))
                      (set-field! inner status io-err-rc))
                    (set-field! inner new-ver batch-new-ver))
                  (rt-obj-barrier-complete! (atomic-swap! w RT_COMMIT_DONE #:order acq-rel) 0))))))))
    (when (and (with-view ([qmu sdb -> commit-q])
                 (let-view ([q (mutex-lock-view qmu)])
                   (with-view ([qu q -> queue]) (> (vec-len qu) 0))))
               (rt-commit-leader-goes-on? start-ms))
      (recur))))

;; Frees the lane that `who` held and wakes everyone who waits for it, queued commits
;; included. Whoever runs first takes it, the other side having the first turn. A commit
;; that takes it commits the whole queue.
;; Handing the lane to one waiter could deadlock: a fiber cannot run while its
;; thread is blocked, and the thread may be blocked waiting for this lane.
(define-fn (rt-sdb-obj-lane-unlock! [sdb : (Ref RtSharedDb)] [who : i32]) -> Unit
  (var [wakes : (Vec u64) (vec-new #:types (u64))])
  (var [queued : (Vec (Shared RtCommitSlot)) (vec-new #:types ((Shared RtCommitSlot)))])
  (with-view ([qmu sdb -> commit-q])
    (let-view ([q (mutex-lock-view qmu)])
      (set-field! q leader-active #f)
      (set! wakes (replace-field! q lane-waiters (vec-new #:types (u64))))
      (with-view ([qu q -> queue])
        (let-view ([(xs n) (vec-slice qu)])
          (for-index ([i n])
            (let-view ([sh (slice-at xs i)])
              (vec-push! queued (shared-clone sh))))))
      (set-field! q turn
        (cond
          [(and (= who RT_LANE_COMMITS) (> (vec-len wakes) 0)) RT_LANE_OTHERS]
          [(and (= who RT_LANE_OTHERS) (> (vec-len queued) 0)) RT_LANE_COMMITS]
          [else RT_LANE_ANY]))
      (when (!= (field q turn) RT_LANE_ANY)
        (set-field! q turn-end-ms (+ (sqlite_obj_mono_ms) RT_LANE_TURN_MS)))))
  (let-view ([(xs n) (vec-slice queued)])
    (for-index ([i n])
      (let-view ([sh (slice-at xs i)] [sl (shared-deref sh)])
        (with-view ([w sl -> wait])
          (let ([tok (atomic-load w #:order acquire)])
            (when (!= tok RT_COMMIT_DONE)
              (vec-push! wakes tok)))))))
  (rt-obj-wake-waiters! wakes))

(define-fn (rt-sdb-lane-lock! [sdb : (Ref RtSharedDb)]) -> Unit
  (if (field sdb is-object)
      (rt-sdb-obj-lane-lock! sdb)
      (with-view ([lk sdb -> commit-exec-mu]) (rt-manual-lock! lk))))

(define-fn (rt-sdb-lane-unlock! [sdb : (Ref RtSharedDb)]) -> Unit
  (if (field sdb is-object)
      (rt-sdb-obj-lane-unlock! sdb RT_LANE_OTHERS)
      (with-view ([lk sdb -> commit-exec-mu]) (rt-manual-unlock! lk))))

(define-fn (rt-commit-exec-lock! [sdb : (Ref RtSharedDb)]) -> Unit
  (rt-sdb-lane-lock! sdb)
  (with-view ([ps sdb -> publish-seq])
    (ignore (atomic-fetch-add! ps 1 #:order seq-cst))))

(define-fn (rt-ddl-exec-lock! [sdb : (Ref RtSharedDb)]) -> Unit
  (rt-commit-exec-lock! sdb)
  (with-view ([pd sdb -> publishing-ddl])
    (atomic-store! pd 1 #:order release)))

(define-fn (rt-commit-exec-unlock! [sdb : (Ref RtSharedDb)]) -> Unit
  (with-view ([pd sdb -> publishing-ddl])
    (atomic-store! pd 0 #:order release))
  (with-view ([ps sdb -> publish-seq])
    (ignore (atomic-fetch-add! ps 1 #:order seq-cst)))
  (rt-sdb-lane-unlock! sdb))

(define-fn (rt-sdb-set-commit-policy! [sdb-sh : (Ref (Shared RtSharedDb))]
                                      [linger-ms : u32] [flush-ms : u32]
                                      [flush-max-commits : u32]) -> i32
  (let-view ([sdb (shared-deref sdb-sh)])
    (when (not (field sdb is-object)) (return RT_SQLITE_OK))
    (var [cl-linger : u32 0])
    (var [cl-flush : u32 0])
    (var [cl-max : u32 0])
    (sql-cp-clamp-commit-policy! linger-ms flush-ms flush-max-commits cl-linger cl-flush cl-max)
    (if (> cl-flush 0)
        (begin
          (with-view ([pmu sdb -> obj-policy])
            (let-view ([pol (mutex-lock-view pmu)])
              (with-view ([lm sdb -> obj-linger-ms])
                (atomic-store! lm (zext u64 cl-linger) #:order release))
              (with-view ([mc sdb -> obj-flush-max-commits])
                (atomic-store! mc (zext u64 cl-max) #:order release))
              (with-view ([fm sdb -> obj-flush-ms])
                (atomic-store! fm (zext u64 cl-flush) #:order release))
              (if (rt-bg-null? (field pol flusher))
                  (set-field! pol flusher
                    (rt-bg-start (cfn-ref rt-sdb-bg-flush-cb)
                                 (rt-shared-opaque-ptr sdb-sh)
                                 cl-flush))
                  (rt-bg-set-interval! (field pol flusher) cl-flush))))
          RT_SQLITE_OK)
        (begin
          ;; Transition to durable mode (`flush_ms == 0`):
          ;; Detach flusher under obj-policy, unlock, stop it, take exclusive lane,
          ;; flush with holds-lane=#t, flip obj-flush-ms=0 only on OK, restart on failure!
          (var [prev-flush-ms : u64 0])
          (var [stop-fl : RtBgHandle (rt-bg-null)])
          (with-view ([pmu sdb -> obj-policy])
            (let-view ([pol (mutex-lock-view pmu)])
              (with-view ([lm sdb -> obj-linger-ms])
                (atomic-store! lm (zext u64 cl-linger) #:order release))
              (with-view ([mc sdb -> obj-flush-max-commits])
                (atomic-store! mc (zext u64 cl-max) #:order release))
              (set! prev-flush-ms (with-view ([fm sdb -> obj-flush-ms])
                                    (atomic-load fm #:order acquire)))
              (set! stop-fl (field pol flusher))
              (set-field! pol flusher (rt-bg-null))))
          (when (not (rt-bg-null? stop-fl))
            (rt-bg-stop! stop-fl))
          (rt-sdb-obj-lane-lock! sdb)
          (let ([frc (rt-sdb-flush-object-ex! sdb #t #t)])
            (when (= frc RT_SQLITE_OK)
              (with-view ([fm sdb -> obj-flush-ms])
                (atomic-store! fm 0 #:order release)))
            (rt-sdb-obj-lane-unlock! sdb RT_LANE_OTHERS)
            (when (and (!= frc RT_SQLITE_OK) (> prev-flush-ms 0))
              (with-view ([pmu sdb -> obj-policy])
                (let-view ([pol (mutex-lock-view pmu)])
                  (when (and (rt-bg-null? (field pol flusher))
                             (> (with-view ([fm sdb -> obj-flush-ms])
                                  (atomic-load fm #:order acquire)) 0))
                    (set-field! pol flusher
                      (rt-bg-start (cfn-ref rt-sdb-bg-flush-cb)
                                   (rt-shared-opaque-ptr sdb-sh)
                                   (trunc u32 prev-flush-ms)))))))
            frc)))))

;; The result of a finished commit. Its transaction goes back to the submitter.
(define-fn (rt-commit-slot-take! [inner : (Mut RtCommitSlotInner)]
                                 [tx-slot : (Mut (OptionalBox TxState))]
                                 [out-ver : (Mut u64)]) -> i32
  (mut-set! out-ver (field inner new-ver))
  (mut-set! tx-slot (replace-field! inner tx (box-empty #:types (TxState))))
  (field inner status))

(define-fn (rt-commit-done? [slot : (Ref (Shared RtCommitSlot))]) -> bool #:inline always
  (let-view ([sl (shared-deref slot)])
    (with-view ([w sl -> wait])
      (= (atomic-load w #:order acquire) RT_COMMIT_DONE))))

(define-fn (rt-sdb-commit-tx-object! [sdb : (Ref RtSharedDb)]
                                     [tx-slot : (Mut (OptionalBox TxState))]
                                     [out-ver : (Mut u64)]) -> i32
  (let ([first-tok (rt-obj-barrier-create)])
    (when (= first-tok 0) (return RT_SQLITE_NOMEM))
    (var [moved-tx : (OptionalBox TxState) (box-empty #:types (TxState))])
    (swap! moved-tx tx-slot)
    (let ([slot (share (RtCommitSlot (mutex-new (RtCommitSlotInner moved-tx RT_SQLITE_OK 0 #f #f))
                                     (condvar-new)
                                     (atomic-u64-new first-tok)))])
      (with-view ([qmu sdb -> commit-q])
        (let-view ([q (mutex-lock-view qmu)])
          (with-view #:mut ([qu q -> queue])
            (vec-push! qu (shared-clone slot)))))
      ;; `tok` is in `wait` before the lane is tried, so whoever frees the lane after
      ;; a failed try sees it.
      (loop ([tok : u64 first-tok])
        (if (rt-commit-done? slot)
            (rt-obj-barrier-release! tok)
            (begin
              (var [claimed : bool #f])
              (var [busy : bool #f])
              (with-view ([qmu sdb -> commit-q])
                (let-view ([q (mutex-lock-view qmu)])
                  (set! claimed (rt-lane-claim! q RT_LANE_COMMITS))
                  (set! busy (field q leader-active))))
              (cond
                [claimed
                 ;; The last leader may have finished this commit before it freed the lane.
                 (unless (rt-commit-done? slot)
                   (rt-sdb-commit-queued-objects! sdb))
                 (rt-sdb-obj-lane-unlock! sdb RT_LANE_COMMITS)
                 (recur tok)]
                [(not busy)
                 ;; It is the others' turn. If they do not take it, nobody wakes this commit.
                 (rt-obj-nap!)
                 (recur tok)]
                [else
                 (ignore (fiber-park! tok))
                 (if (rt-commit-done? slot)
                     (recur tok)
                     (let* ([next (rt-obj-barrier-create)]
                            [armed (let-view ([sl (shared-deref slot)])
                                     (with-view ([w sl -> wait])
                                       (atomic-cas! w tok next #:order acq-rel)))])
                       (unless armed
                         (rt-obj-barrier-complete! next 0))
                       (rt-obj-barrier-release! tok)
                       (recur next)))]))))
      ;; Extract result and return ownership of TxState back into `tx-slot`
      (var [rc : i32 RT_SQLITE_OK])
      (let-view ([sl (shared-deref slot)])
        (with-view ([smu sl -> mu])
          (let-view ([inner (mutex-lock-view smu)])
            (set! rc (rt-commit-slot-take! inner tx-slot out-ver)))))
      rc)))

(define-fn (rt-sdb-wake-local-committer! [sdb : (Ref RtSharedDb)]) -> Unit
  (with-view ([pmu sdb -> obj-policy])
    (let-view ([pol (mutex-lock-view pmu)])
      (rt-bg-wake! (field pol local-committer)))))

;; Commits the batches queued on local storage, locking `commit-q` once per batch and
;; completing each follower (either via async fiber barrier `wait != 0` or condvar `cv`).
;; When `is-bg?` is `#t` (background local committer thread), keeps draining until the
;; queue is empty. When `is-bg?` is `#f` (inline OS-thread leader), stops after the
;; millisecond clock ticks and hands off leadership to a queued sync follower (or wakes
;; the background committer if the next queued commit is an async fiber).
(define-fn (rt-sdb-drain-local-commit-queue! [sdb : (Ref RtSharedDb)]
                                             [self-id : u64]
                                             [start-ms : u64]
                                             [is-bg? : bool]) -> Unit
  (loop ([self-queued : bool (!= self-id 0)])
    (var [batch-slots : (Vec (Shared RtCommitSlot)) (vec-new #:types ((Shared RtCommitSlot)))])
    (var [has-batch : bool #f])
    (var [heir : (Vec (Shared RtCommitSlot)) (vec-new #:types ((Shared RtCommitSlot)))])
    (var [wake-bg : bool #f])
    (with-view ([qmu sdb -> commit-q])
      (let-view ([q (mutex-lock-view qmu)])
        (cond
          [(with-view ([qu q -> queue]) (= (vec-len qu) 0))
           (set-field! q leader-active #f)
           (with-view ([ca sdb -> commit-active])
             (atomic-store! ca 0 #:order release))]
          [(or is-bg? self-queued (rt-commit-leader-goes-on? start-ms))
           (set! batch-slots (replace-field! q queue (vec-new #:types ((Shared RtCommitSlot)))))
           (set! has-batch #t)]
          [else
           (with-view ([qu q -> queue])
             (let-view ([(xs n) (vec-slice qu)])
               (when (> n 0)
                 (let-view ([sh (slice-at xs 0)] [sl (shared-deref sh)])
                   (let ([wtok (with-view ([w sl -> wait]) (atomic-load w #:order acquire))])
                     (if (= wtok 0)
                         (vec-push! heir (shared-clone sh))
                         (begin
                           ;; Next queued commit is an async fiber parked on its barrier:
                           ;; release leadership and wake the dedicated background committer.
                           (set-field! q leader-active #f)
                           (with-view ([ca sdb -> commit-active])
                             (atomic-store! ca 0 #:order release))
                           (set! wake-bg #t))))))))])))
    (when wake-bg
      (rt-sdb-wake-local-committer! sdb))
    (let-view ([(hs hn) (vec-slice heir)])
      (when (> hn 0)
        (let-view ([sh (slice-at hs 0)] [sl (shared-deref sh)])
          (with-view ([smu sl -> mu] [scv sl -> cv])
            (let-view ([inner (mutex-lock-view smu)])
              (set-field! inner lead #t))
            (condvar-signal! scv)))))
    (when has-batch
      (let ([bn (vec-len batch-slots)])
        (when (> bn 0)
          (var [batch-new-ver : u64 0])
          (var [io-err-rc : i32 RT_SQLITE_OK])
          (rt-commit-exec-lock! sdb)
          (with-view ([eng sdb -> engine])
            (handle
              (sql-cp-local-commit-batch! eng (field sdb is-cow) (= bn 1) batch-new-ver io-err-rc)
              [(CpBatchOp _e op b arg _ov)
               (rt-apply-batch-slots! eng batch-slots op b arg)]
              [(CpCommitSideOp _e op arg ov)
               (rt-commit-side-op! sdb batch-slots eng op arg ov)]))
          (rt-commit-exec-unlock! sdb)
          (when (and (field sdb is-cow)
                     (!= (with-view ([eng sdb -> engine]) (db-engine-schema-epoch eng))
                         (with-view ([lse sdb -> last-schema-epoch]) (atomic-load lse #:order acquire))))
            (rt-sdb-sync-cow-if-needed! sdb))
          (when (and (= io-err-rc RT_SQLITE_OK) (> batch-new-ver 0))
            (rt-sdb-fire-local-commit-notify! sdb batch-new-ver))
          (let-view ([(xs n) (vec-slice batch-slots)])
            (for-index ([i n])
              (let-view ([sh (slice-at xs i)] [sl (shared-deref sh)])
                (let ([is-self (= (rt-ref-id sl) self-id)]
                      [wtok (with-view ([w sl -> wait]) (atomic-load w #:order acquire))])
                  (with-view ([smu sl -> mu])
                    (let-view ([inner (mutex-lock-view smu)])
                      (when (and (!= io-err-rc RT_SQLITE_OK) (= (field inner status) RT_SQLITE_OK))
                        (set-field! inner status io-err-rc))
                      (set-field! inner new-ver batch-new-ver)
                      (set-field! inner done #t)))
                  (if (!= wtok 0)
                      (rt-obj-barrier-complete! wtok 0)
                      (unless is-self
                        (with-view ([scv sl -> cv])
                          (condvar-signal! scv))))))))))
      (recur #f))))

(define-fn (rt-sdb-bg-local-commit-cb [ctx : (Ptr u8)]) -> Unit
  (let-view ([(xs xn) (rt-opaque-view #:types (RtSharedDb) ctx)])
    (when (> xn 0)
      (let-view ([sdb (slice-at xs 0)])
        (var [claimed : bool #f])
        (with-view ([qmu sdb -> commit-q])
          (let-view ([q (mutex-lock-view qmu)])
            (when (and (not (field q leader-active))
                       (with-view ([qu q -> queue]) (> (vec-len qu) 0)))
              (set-field! q leader-active #t)
              (with-view ([ca sdb -> commit-active])
                (atomic-store! ca 1 #:order release))
              (set! claimed #t))))
        (when claimed
          (rt-sdb-drain-local-commit-queue! sdb 0 (sqlite_obj_mono_ms) #t))))))

(define-fn (rt-sdb-ensure-local-committer! [sdb : (Ref RtSharedDb)]) -> bool
  (when (!= (with-view ([r sdb -> local-committer-ready]) (atomic-load r #:order acquire)) 0)
    (return #t))
  (var [ok : bool #f])
  (with-view ([pmu sdb -> obj-policy])
    (let-view ([pol (mutex-lock-view pmu)])
      (if (rt-bg-null? (field pol local-committer))
          (let ([h (rt-bg-start (cfn-ref rt-sdb-bg-local-commit-cb)
                                (rt-ref-opaque-ptr sdb)
                                60000)])
            (when (not (rt-bg-null? h))
              (set-field! pol local-committer h)
              (with-view ([r sdb -> local-committer-ready])
                (atomic-store! r 1 #:order release))
              (set! ok #t)))
          (set! ok #t))))
  ok)

;; Async fiber commit for local CoW files in `synchronous=FULL` / `EXTRA`:
;; enqueues into `commit-q`, wakes the lazy background committer thread, and parks
;; the fiber on its barrier token so reactor workers never block inside `fsync`
;; and hundreds of concurrent clients coalesce into one group-commit `fsync` batch.
(define-fn (rt-sdb-commit-tx-local-async! [sdb : (Ref RtSharedDb)]
                                          [tx-slot : (Mut (OptionalBox TxState))]
                                          [out-ver : (Mut u64)]) -> i32
  (let ([tok (rt-obj-barrier-create)])
    (when (= tok 0) (return RT_SQLITE_NOMEM))
    (var [moved-tx : (OptionalBox TxState) (box-empty #:types (TxState))])
    (swap! moved-tx tx-slot)
    (let ([slot (share (RtCommitSlot (mutex-new (RtCommitSlotInner moved-tx RT_SQLITE_OK 0 #f #f))
                                     (condvar-new)
                                     (atomic-u64-new tok)))])
      (var [need-wake : bool #f])
      (with-view ([qmu sdb -> commit-q])
        (let-view ([q (mutex-lock-view qmu)])
          (with-view #:mut ([qu q -> queue])
            (vec-push! qu (shared-clone slot)))
          (when (not (field q leader-active))
            (set! need-wake #t))))
      (when need-wake
        (rt-sdb-wake-local-committer! sdb))
      (ignore (fiber-park! tok))
      (rt-obj-barrier-release! tok)
      (var [rc : i32 RT_SQLITE_OK])
      (let-view ([sl (shared-deref slot)])
        (with-view ([smu sl -> mu])
          (let-view ([inner (mutex-lock-view smu)])
            (set! rc (rt-commit-slot-take! inner tx-slot out-ver)))))
      rc)))

(define-fn (rt-sdb-commit-local-direct! [sdb : (Ref RtSharedDb)]
                                        [tx-slot : (Mut (OptionalBox TxState))]
                                        [out-ver : (Mut u64)]) -> i32
  (var [rc : i32 RT_SQLITE_OK])
  (var [new-ver : u64 0])
  (rt-commit-exec-lock! sdb)
  (rt-errno-clear!)
  (sqlite_io_set_page_err 0)
  (if (field sdb is-cow)
      (let-view ([(txs txn) (optional-box-view tx-slot)])
        (when (> txn 0)
          (let-view ([tx (slice-at txs 0)])
            (let ([r : i32
                   (with-view ([eng sdb -> engine])
                     (handle
                       (let ([nv (db-engine-commit-cow eng tx)])
                         (set! new-ver nv)
                         0)
                       [(Conflict) 1]
                       [(DiskIO) -1]))])
              (cond
                [(= r 1) (set! rc RT_SQLITE_BUSY_SNAPSHOT)]
                [(< r 0)
                 (let ([perr (sqlite_io_take_page_err)]
                       [enospc (rt-errno-is-enospc?)])
                   (set! rc (cond
                              [(= perr 1) RT_SQLITE_CORRUPT]
                              [(= perr 3) RT_SQLITE_BUSY]
                              [enospc RT_SQLITE_FULL]
                              [else RT_SQLITE_IOERR_WRITE])))]
                [else (void)])))))
      (with-view ([eng sdb -> engine])
        (var [batch : CommitBatch (db-batch-begin-mem eng)])
        (let-view ([(txs txn) (optional-box-mut-view tx-slot)])
          (when (> txn 0)
            (let-view #:mut ([tx (slice-at txs 0)])
              (let ([arc (db-batch-try-apply-status! eng batch tx)])
                (set! rc (cond
                           [(= arc 0) RT_SQLITE_OK]
                           [(= arc 3) RT_SQLITE_CORRUPT]
                           [(= arc 2) RT_SQLITE_IOERR_READ]
                           [else RT_SQLITE_BUSY_SNAPSHOT]))))))
        (set! new-ver (db-batch-publish! eng batch))))
  (rt-commit-exec-unlock! sdb)
  (when (and (field sdb is-cow)
             (!= (with-view ([eng sdb -> engine]) (db-engine-schema-epoch eng))
                 (with-view ([lse sdb -> last-schema-epoch]) (atomic-load lse #:order acquire))))
    (rt-sdb-sync-cow-if-needed! sdb))
  (when (and (= rc RT_SQLITE_OK) (> new-ver 0))
    (rt-sdb-fire-local-commit-notify! sdb new-ver))
  (mut-set! out-ver new-ver)
  rc)

(define-fn (rt-sdb-commit-tx! [sdb : (Ref RtSharedDb)]
                              [tx-slot : (Mut (OptionalBox TxState))]
                              [out-ver : (Mut u64)]) -> i32
  (when (box-empty? tx-slot) (return RT_SQLITE_MISUSE))
  (when (rt-obj-has-misses?) (return RT_SQLITE_IOERR_READ))
  ;; Read-only non-stale fast path
  (var [ro-fast : bool #f])
  (var [ro-ver : u64 0])
  (let-view ([(txs txn) (optional-box-view tx-slot)])
    (when (> txn 0)
      (let-view ([tx (slice-at txs 0)])
        (when (and (field tx read-only)
                   (not (with-view ([eng sdb -> engine]) (tx-is-stale? eng tx))))
          (set! ro-fast #t)
          (set! ro-ver (field tx snap-ver))))))
  (when ro-fast
    (mut-set! out-ver ro-ver)
    (return RT_SQLITE_OK))
  (when (field sdb is-object)
    (return (rt-sdb-commit-tx-object! sdb tx-slot out-ver)))
  ;; Local CoW `synchronous=FULL`/`EXTRA` inside an async fiber: offload fsync to the
  ;; lazy background committer thread and park the fiber so reactor workers stay free
  ;; and concurrent clients coalesce into one group-commit `fsync` batch.
  (when (and (field sdb is-cow)
             (>= (with-view ([eng sdb -> engine]) (db-engine-get-sync-mode eng)) 2)
             (fiber-in-fiber?))
    (when (rt-sdb-ensure-local-committer! sdb)
      (return (rt-sdb-commit-tx-local-async! sdb tx-slot out-ver))))
  ;; Local / CoW group commit via Mutex + Condvar. Followers block their thread
  ;; until the leader is done, so nobody pauses here.
  (time-slice-hold!)
  ;; Direct uncontended leader fast path: only probe when no leader is active,
  ;; claiming leadership without allocating a heap `RtCommitSlot` or `Vec`.
  (when (= (with-view ([ca sdb -> commit-active]) (atomic-load ca #:order relaxed)) 0)
    (var [became-leader : bool #f])
    (with-view ([qmu sdb -> commit-q])
      (let-view ([q (mutex-lock-view qmu)])
        (when (and (not (field q leader-active))
                   (with-view ([qu q -> queue]) (= (vec-len qu) 0)))
          (set-field! q leader-active #t)
          (with-view ([ca sdb -> commit-active])
            (atomic-store! ca 1 #:order release))
          (set! became-leader #t))))
    (when became-leader
      (let* ([start-ms (sqlite_obj_mono_ms)]
             [rc (rt-sdb-commit-local-direct! sdb tx-slot out-ver)])
        (rt-sdb-drain-local-commit-queue! sdb 0 start-ms #f)
        (time-slice-release!)
        (return rc))))
  ;; Contended path: enqueue slot with a single `commit-q` lock acquisition.
  (var [moved-tx : (OptionalBox TxState) (box-empty #:types (TxState))])
  (swap! moved-tx tx-slot)
  (let* ([slot (share (RtCommitSlot (mutex-new (RtCommitSlotInner moved-tx RT_SQLITE_OK 0 #f #f))
                                    (condvar-new)
                                    (atomic-u64-new 0)))]
         [self-id (let-view ([sl (shared-deref slot)]) (rt-ref-id sl))])
    (var [is-leader : bool #f])
    (with-view ([qmu sdb -> commit-q])
      (let-view ([q (mutex-lock-view qmu)])
        (with-view #:mut ([qu q -> queue])
          (vec-push! qu (shared-clone slot)))
        (when (not (field q leader-active))
          (set-field! q leader-active #t)
          (with-view ([ca sdb -> commit-active])
            (atomic-store! ca 1 #:order release))
          (set! is-leader #t))))
    (var [rc : i32 RT_SQLITE_OK])
    (let-view ([sl (shared-deref slot)])
      (with-view ([smu sl -> mu] [scv sl -> cv])
        ;; Follower waits on its own slot condvar until it is committed or made leader,
        ;; and extracts the result under the same lock.
        (unless is-leader
          (let-view ([(inner tok) (mutex-lock-cond-view smu)])
            (loop ()
              (when (not (or (field inner done) (field inner lead)))
                (condvar-wait! scv tok inner)
                (recur)))
            (if (field inner done)
                (set! rc (rt-commit-slot-take! inner tx-slot out-ver))
                (set! is-leader #t))))
        (when is-leader
          (rt-sdb-drain-local-commit-queue! sdb self-id (sqlite_obj_mono_ms) #f)
          (let-view ([inner (mutex-lock-view smu)])
            (set! rc (rt-commit-slot-take! inner tx-slot out-ver))))))
    (time-slice-release!)
    rc))

(define-fn (rt-sdb-checkpoint! [sdb : (Ref RtSharedDb)]
                               [out-frames : (Mut u64)]) -> i32
  (mut-set! out-frames 0)
  (when (not (field sdb is-cow)) (return RT_SQLITE_OK))
  (when (field sdb is-object)
    (let ([frc (rt-sdb-flush-object! sdb #t)])
      (when (= frc RT_SQLITE_OK)
        (with-view ([cc sdb -> cow-checkpoints])
          (ignore (atomic-fetch-add! cc 1 #:order release))))
      (return frc)))
  (with-view ([lk sdb -> commit-exec-mu]) (rt-manual-lock! lk))
  (let ([base (with-view ([wb sdb -> cow-ckpt-written-base]) (atomic-load wb #:order acquire))])
    (var [written : u64 0])
    (var [delta : u64 0])
    (let ([rc (with-view ([eng sdb -> engine])
                (sql-cp-checkpoint-cow! eng base written delta))])
      (when (= rc RT_SQLITE_OK)
        (with-view ([wb sdb -> cow-ckpt-written-base])
          (atomic-store! wb written #:order release))
        (with-view ([cc sdb -> cow-checkpoints])
          (ignore (atomic-fetch-add! cc 1 #:order release))))
      (with-view ([lk sdb -> commit-exec-mu]) (rt-manual-unlock! lk))
      (when (= rc RT_SQLITE_OK) (mut-set! out-frames delta))
      rc)))

(define-fn (rt-sdb-gc-objects! [sdb : (Ref RtSharedDb)]
                               [compact : i32] [min-keep-txid : u64]) -> i64
  (rt-commit-exec-lock! sdb)
  (var [before-ftx : u64 0])
  (when (field sdb is-object)
    (ignore (rt-sdb-flush-object-ex! sdb #t #t))
    (rt-sdb-obj-flush-lock! sdb)
    (set! before-ftx (with-view ([eng sdb -> engine]) (db-engine-cow-flushed-txid eng))))
  (let* ([active (rt-sdb-active-snapshots sdb)]
         [deleted (with-view ([eng sdb -> engine])
                    (db-engine-gc-objects-ex! eng (!= compact 0) min-keep-txid active))]
         [after-ftx (if (field sdb is-object)
                        (with-view ([eng sdb -> engine]) (db-engine-cow-flushed-txid eng))
                        0)])
    (when (field sdb is-object) (rt-sdb-obj-flush-unlock! sdb))
    (rt-commit-exec-unlock! sdb)
    (when (field sdb is-object)
      (rt-sdb-finish-remote-sync! sdb 0)
      (when (and (>= deleted 0) (> after-ftx before-ftx))
        (rt-sdb-note-local-publish! sdb))
      (when (>= deleted 0)
        (with-view ([eng sdb -> engine])
          (db-engine-sweep-after-gc! eng (rt-sdb-active-snapshots sdb)))))
    deleted))

;; ============================================================================
;; SharedDb Allocation, Registry Acquire, Custom Object Open, Retain & Release
;; ============================================================================

(define-fn (rt-is-object-uri? [path : (Ref (Slice u8 n))] [n : u64]) -> bool
  (cond
    [(and (>= n 5)
          (= (slice-ref path 0) 115) ;; 's'
          (= (slice-ref path 1) 51)  ;; '3'
          (= (slice-ref path 2) 58)  ;; ':'
          (= (slice-ref path 3) 47)  ;; '/'
          (= (slice-ref path 4) 47)) ;; '/'
     #t]
    [(and (>= n 5)
          (= (slice-ref path 0) 103) ;; 'g'
          (= (slice-ref path 1) 115) ;; 's'
          (= (slice-ref path 2) 58)  ;; ':'
          (= (slice-ref path 3) 47)  ;; '/'
          (= (slice-ref path 4) 47)) ;; '/'
     #t]
    [(and (>= n 6)
          (= (slice-ref path 0) 109) ;; 'm'
          (= (slice-ref path 1) 101) ;; 'e'
          (= (slice-ref path 2) 109) ;; 'm'
          (= (slice-ref path 3) 58)  ;; ':'
          (= (slice-ref path 4) 47)  ;; '/'
          (= (slice-ref path 5) 47)) ;; '/'
     #t]
    [else #f]))

(define-fn (rt-make-active-stripe) -> ActiveSnapStripe
  (ActiveSnapStripe (atomic-u64-new 0) (array-repeat (zext u64 0) 15)))

(define-fn (rt-sdb-alloc [canon : CString] [reg-key : CString]
                         [eng : DbEngine] [is-cow? : bool]
                         [is-obj? : bool] [is-ro? : bool]) -> (Shared RtSharedDb)
  (let ([stripes : (Array ActiveSnapStripe 16)
         (array-make (rt-make-active-stripe) (rt-make-active-stripe)
                     (rt-make-active-stripe) (rt-make-active-stripe)
                     (rt-make-active-stripe) (rt-make-active-stripe)
                     (rt-make-active-stripe) (rt-make-active-stripe)
                     (rt-make-active-stripe) (rt-make-active-stripe)
                     (rt-make-active-stripe) (rt-make-active-stripe)
                     (rt-make-active-stripe) (rt-make-active-stripe)
                     (rt-make-active-stripe) (rt-make-active-stripe))]
        [now-ms : u64 (if is-obj? (sqlite_obj_mono_ms) 0)])
    (share
      (RtSharedDb (rt-next-sdb-id)
                  stripes
                  (atomic-u64-new 0)
                  (atomic-u64-new 0)
                  canon
                  reg-key
                  (atomic-u64-new 1)
                  (mutex-new (RtDdlState (share (rt-catalog-new-empty))))
                  (atomic-u64-new 1)
                  (mutex-new (RtCommitQueue (vec-new #:types ((Shared RtCommitSlot)))
                                            #f RT_LANE_ANY 0 (vec-new #:types (u64))
                                            #f (vec-new #:types (u64))))
                  (atomic-u64-new 0)
                  (rt-manual-lock-new)
                  eng
                  is-cow?
                  is-obj?
                  is-ro?
                  (atomic-u64-new 0)
                  (atomic-u64-new 0)
                  (atomic-u64-new 0)
                  (atomic-u64-new 0)
                  (atomic-u64-new 0)
                  (atomic-u64-new 0)
                  (atomic-u64-new 0)
                  (atomic-u64-new 0)
                  (atomic-u64-new 0)
                  (mutex-new (RtObjPolicy (rt-bg-null) (rt-bg-null) (rt-bg-null)
                                          (rt-head-notify-null) (rt-head-notify-null)))
                  (atomic-u64-new 0)
                  (atomic-u64-new 0)
                  (atomic-u64-new RT_DB_SYNC_STALE_DISABLED)
                  (atomic-u64-new now-ms)))))

(define-fn (rt-cstr-eq-cstring? [a : (Ref CString)] [b : (Ref CString)]) -> bool
  (cond
    [(and (cstring-null? a) (cstring-null? b)) #t]
    [(or (cstring-null? a) (cstring-null? b)) #f]
    [else
     (let-view ([(sa na) (cstring-view a)] [(sb nb) (cstring-view b)])
       (and (= na nb) (slice-equal? sa 0 sb 0 na)))]))

;; Finds an open database in the registry and takes a reference to it. A
;; read-only one is used only if `want-ro` and no writable one is there.
(define-fn (rt-registry-find! [reg : (Mut RtDbRegistry)] [key : (Ref CString)] [want-ro : bool]
                              [out-sdb : (Mut OptSharedDb)]) -> bool
  (var [ro-idx : u64 #xffffffffffffffff])
  (var [hit-idx : u64 #xffffffffffffffff])
  (with-view ([es reg -> entries])
    (let ([cnt (vec-len es)])
      (loop ([i : u64 0]) #:invariant (<= i cnt)
        (when (< i cnt)
          (let ([matched
                 (vec-with-ref es i
                   (lambda ([e : (Ref RtDbRegEntry)])
                     (let-view ([sdb (shared-deref (field e sdb))])
                       (with-view ([rk sdb -> registry-key])
                         (if (rt-cstr-eq-cstring? rk key)
                             (if (field sdb is-readonly) 2 1)
                             0))))
                   0)])
            (cond
              [(= matched 1) (set! hit-idx i)]
              [(and (= matched 2) (= ro-idx #xffffffffffffffff))
               (set! ro-idx i)
               (recur (+! i 1))]
              [else (recur (+! i 1))]))))))
  (var [found : bool #f])
  (let ([chosen (if (!= hit-idx #xffffffffffffffff)
                    hit-idx
                    (if want-ro ro-idx #xffffffffffffffff))])
    (with-view #:mut ([es reg -> entries])
      (let-view ([(xs xn) (vec-mut-slice es)])
        (when (< chosen xn)
          (let-view #:mut ([e (slice-at xs chosen)])
            (set-field! e refcount (+ (field e refcount) 1))
            (mut-set! out-sdb (SdbSome (shared-clone (field e sdb))))
            (set! found #t))))))
  found)

;; Frees the registry if no database is in it. No other thread may use the
;; library at the same time.
(define-fn (rt-registry-shutdown!) -> Unit
  (when (once-box-with-ref #:types ((Mutex RtDbRegistry) bool) (static-ref RT_DB_REGISTRY)
          (lambda ([mu : (Ref (Mutex RtDbRegistry))])
            (let-view ([reg (mutex-lock-view mu)])
              (with-view ([es reg -> entries] [os reg -> opening])
                (and (= (vec-len es) 0) (= (vec-len os) 0)))))
          #f)
    (rt-once-box-free! (static-ref RT_DB_REGISTRY))))

(define-fn (rt-registry-opening-idx [reg : (Ref RtDbRegistry)] [key : (Ref CString)]) -> i64
  (var [at : i64 -1])
  (with-view ([os reg -> opening])
    (let-view ([(xs n) (vec-slice os)])
      (for-index ([i n])
        (let-view ([k (slice-at xs i)])
          (when (rt-cstr-eq-cstring? k key) (set! at (zext i64 i)))))))
  at)

;; Returns #t with a reference to the database that is registered under `key`,
;; or #f: then the caller opens it, without the registry's mutex because that
;; may suspend, and ends with `rt-registry-finish-open!`. Waits while another
;; connection opens the same key.
(define-fn (rt-registry-find-or-claim! [reg-mu : (Ref (Mutex RtDbRegistry))]
                                       [key : (Ref CString)] [want-ro : bool]
                                       [out-sdb : (Mut OptSharedDb)]) -> bool
  (loop ()
    (var [state : i32 0]) ; 1 = found, 2 = claimed
    (var [wait-tok : u64 0])
    (let-view ([reg (mutex-lock-view reg-mu)])
      (cond
        [(rt-registry-find! reg key want-ro out-sdb) (set! state 1)]
        [(< (rt-registry-opening-idx reg key) 0)
         (with-view #:mut ([os reg -> opening]) (vec-push! os (cstring-clone key)))
         (set! state 2)]
        [else
         (set! wait-tok (rt-obj-barrier-create))
         (when (!= wait-tok 0)
           (with-view #:mut ([ws reg -> open-waiters]) (vec-push! ws wait-tok)))]))
    (when (!= state 0) (return (= state 1)))
    (if (!= wait-tok 0)
        (begin
          (ignore (fiber-park! wait-tok))
          (rt-obj-barrier-release! wait-tok))
        (rt-nanosleep-us! 200))
    (recur)))

;; Registers what the claim opened, if anything, and wakes those who wait.
(define-fn (rt-registry-finish-open! [reg-mu : (Ref (Mutex RtDbRegistry))]
                                     [key : (Ref CString)] [opened : (Ref OptSharedDb)]) -> Unit
  (var [wakes : (Vec u64) (vec-new #:types (u64))])
  (let-view ([reg (mutex-lock-view reg-mu)])
    (match opened
      [(SdbSome sh)
       (with-view #:mut ([es reg -> entries])
         (vec-push! es (RtDbRegEntry (shared-clone sh) 1)))]
      [(SdbNone) (void)])
    (let ([at (rt-registry-opening-idx reg key)])
      (when (>= at 0)
        (with-view #:mut ([os reg -> opening])
          (ignore (vec-swap-remove! os (zext u64 at))))))
    (set! wakes (replace-field! reg open-waiters (vec-new #:types (u64)))))
  (rt-obj-wake-waiters! wakes))

;; Opens a database that is not in the registry, with its catalog, its commit
;; and its sync policy. Sets `out-sdb` only if it returns RT_SQLITE_OK.
(define-fn (rt-sdb-open-new! [path : (Ref (Slice u8 n))] [n : u64]
                             [canon : CString] [reg-key : CString]
                             [is-obj : bool] [is-mem : bool] [want-ro : bool]
                             [allow-create : bool]
                             [out-sdb : (Mut OptSharedDb)]) -> i32
  (var [open-rc : i32 RT_SQLITE_OK])
  (var [eng-opt : (OptionalBox DbEngine) (box-empty #:types (DbEngine))])
  (if is-mem
      (set! eng-opt (box-present (db-engine-new)))
      (let ([cache-sets (rt-env-cache-sets)])
        (if is-obj
            (let ([uri-b (bytes-from-slice path n)])
              (handle
                (set! eng-opt (box-present (db-engine-open-object-uri-ex uri-b cache-sets allow-create)))
                [(DiskIO)  (set! open-rc RT_SQLITE_CANTOPEN)]
                [(Corrupt) (set! open-rc RT_SQLITE_CORRUPT)]))
            (let ([path-b (if (not (cstring-null? canon))
                              (let-view ([(cs cn) (cstring-view canon)])
                                (bytes-from-slice cs cn))
                              (bytes-from-slice path n))])
              (handle
                (set! eng-opt (box-present (db-engine-open-cow-ex path-b cache-sets want-ro)))
                [(DiskIO)       (set! open-rc RT_SQLITE_CANTOPEN)]
                [(Corrupt)      (set! open-rc RT_SQLITE_CORRUPT)]
                [(SqliteFormat) (set! open-rc RT_SQLITE_NOTADB)])))))
  (when (or (!= open-rc RT_SQLITE_OK) (box-empty? eng-opt))
    (return (if (!= open-rc RT_SQLITE_OK) open-rc RT_SQLITE_CANTOPEN)))
  ;; Extract DbEngine out of OptionalBox into RtSharedDb
  (let-view ([(es en) (optional-box-mut-view eng-opt)])
    (when (= en 0) (return RT_SQLITE_CANTOPEN))
    (let-view #:mut ([e0 (slice-at es 0)])
      (let* ([is-cow (not is-mem)]
             [eng-ro (if is-cow (db-engine-cow-read-only? e0) #f)]
             [is-ro (or eng-ro (and (not is-obj) (not is-mem) want-ro))])
        (var [moved-eng : DbEngine (db-engine-new)])
        (swap! moved-eng e0)
        (let ([sdb-sh (rt-sdb-alloc canon reg-key moved-eng is-cow is-obj is-ro)])
          (when is-cow
            (let-view ([sdb (shared-deref sdb-sh)])
              (rt-rebuild-catalog-from-cow-engine! sdb)
              (with-view ([eng sdb -> engine])
                (db-engine-reset-stats! eng))))
          (when is-obj
            (let ([cp (s3-parse-uri-commit-policy path n)])
              (when (or (> (field cp linger-ms) 0)
                        (> (field cp flush-ms) 0)
                        (> (field cp flush-max-commits) 0))
                (ignore (rt-sdb-set-commit-policy! sdb-sh
                          (field cp linger-ms) (field cp flush-ms)
                          (field cp flush-max-commits)))))
            (let ([sp (s3-parse-uri-sync-policy path n)])
              (when (or (> (field sp sync-ms) 0)
                        (!= (zext u64 (field sp max-stale-ms)) RT_DB_SYNC_STALE_DISABLED))
                (ignore (rt-sdb-set-sync-policy! sdb-sh
                          (field sp sync-ms) (field sp max-stale-ms))))))
          (mut-set! out-sdb (SdbSome sdb-sh))
          RT_SQLITE_OK)))))

(define-fn (rt-sdb-acquire-ex! [path : (Ref (Slice u8 n))] [n : u64]
                               [flags : i32] [shared-mem? : bool]
                               [out-sdb : (Mut OptSharedDb)]) -> i32
  (mut-set! out-sdb (SdbNone))
  (let* ([is-obj (rt-is-object-uri? path n)]
         [is-mem-lit (and (= n 8)
                          (= (slice-ref path 0) 58)  (= (slice-ref path 1) 109)
                          (= (slice-ref path 2) 101) (= (slice-ref path 3) 109)
                          (= (slice-ref path 4) 111) (= (slice-ref path 5) 114)
                          (= (slice-ref path 6) 121) (= (slice-ref path 7) 58))]
         [is-mem (and (not is-obj)
                      (or (= n 0) is-mem-lit
                          (!= (bitand flags RT_SQLITE_OPEN_MEMORY) 0)))]
         [want-ro (!= (bitand flags RT_SQLITE_OPEN_READONLY) 0)]
         [allow-create (!= (bitand flags RT_SQLITE_OPEN_CREATE) 0)]
         [canon : CString
          (cond
            [is-obj (cstring-copy path n)]
            [(not is-mem) (rt-canonicalize-path path n)]
            [else (cstring-null)])]
         [reg-key : CString
          (cond
            [is-obj
             (if (!= (bitand flags RT_SQLITE_OPEN_PRIVATECACHE) 0)
                 (cstring-null)
                 (cstring-clone canon))]
            [(not (cstring-null? canon)) (cstring-clone canon)]
            [(and is-mem shared-mem? (> n 0))
             (let ([kb (bytes-empty)])
               (bytes-push! kb 1)
               (bytes-append-lit! kb "mem:")
               (bytes-append-slice! kb path n)
               (let-view ([(ks kn) (bytes-slice kb)])
                 (cstring-copy ks kn)))]
            [else (cstring-null)])])
    (when is-obj (rt-ensure-object-runtime-hooks!))
    (when (cstring-null? reg-key)
      (return (rt-sdb-open-new! path n canon reg-key is-obj is-mem want-ro allow-create out-sdb)))
    (let-view ([reg-mu (once-box-get-or-init (static-ref RT_DB_REGISTRY) rt-init-registry)])
      (if (rt-registry-find-or-claim! reg-mu reg-key want-ro out-sdb)
          RT_SQLITE_OK
          (let ([rc (rt-sdb-open-new! path n canon (cstring-clone reg-key) is-obj is-mem want-ro allow-create out-sdb)])
            (rt-registry-finish-open! reg-mu reg-key out-sdb)
            rc)))))

(define-fn (rt-sdb-acquire! [path : (Ref (Slice u8 n))] [n : u64]
                            [flags : i32] [out-sdb : (Mut OptSharedDb)]) -> i32
  (rt-sdb-acquire-ex! path n flags #f out-sdb))

(define-fn (rt-sdb-open-object-custom-ex! [prefix : (Ptr u8)] [ops : (Ptr u8)] [ops-ctx : (Ptr u8)]
                                          [take-ownership : i32] [cache-dir : (Ptr u8)]
                                          [cache-mb : u64] [chunk-pages : u64]
                                          [ref-kind : i32] [ref-name : (Ptr u8)]
                                          [allow-create : bool]
                                          [out-sdb : (Mut OptSharedDb)]) -> i32
  (mut-set! out-sdb (SdbNone))
  (rt-ensure-object-runtime-hooks!)
  (let* ([plen (rt-cstr-len prefix)]
         [cdlen (rt-cstr-len cache-dir)]
         [obj-h (rt-obj-open-custom prefix plen ops ops-ctx take-ownership
                                    cache-dir cdlen cache-mb chunk-pages)])
    (when (<= obj-h 0) (return RT_SQLITE_CANTOPEN))
    (let ([rnlen (rt-cstr-len ref-name)])
      (when (or (!= ref-kind 0) (> rnlen 0))
        (let ([rnb (rt-cstr-to-bytes ref-name)])
          (when (!= (sqlite-obj-set-ref-info obj-h ref-kind rnb) 0)
            (sqlite_obj_close obj-h)
            (return RT_SQLITE_CANTOPEN)))))
    (var [open-rc : i32 RT_SQLITE_OK])
    (var [eng-opt : (OptionalBox DbEngine) (box-empty #:types (DbEngine))])
    (handle
      (set! eng-opt (box-present (db-engine-open-object-handle-ex obj-h (rt-env-cache-sets) allow-create)))
      [(DiskIO)  (set! open-rc RT_SQLITE_CANTOPEN)]
      [(Corrupt) (set! open-rc RT_SQLITE_CORRUPT)])
    (when (or (!= open-rc RT_SQLITE_OK) (box-empty? eng-opt))
      (set! eng-opt (box-empty #:types (DbEngine)))
      (rt-epoch-reclaim!)
      (rt-epoch-reclaim!)
      (return (if (!= open-rc RT_SQLITE_OK) open-rc RT_SQLITE_CANTOPEN)))
    (let-view ([(es en) (optional-box-mut-view eng-opt)])
      (when (= en 0) (return RT_SQLITE_CANTOPEN))
      (let-view #:mut ([e0 (slice-at es 0)])
        (let ([is-ro (db-engine-cow-read-only? e0)])
          (var [moved-eng : DbEngine (db-engine-new)])
          (swap! moved-eng e0)
          (let* ([canon (if (not (rt-ptr-null? prefix))
                            (rt-cstr-to-cstring prefix)
                            (let ([d (bytes-lit "object://")])
                              (let-view ([(ds dn) (bytes-slice d)]) (cstring-copy ds dn))))]
                 [sdb-sh (rt-sdb-alloc canon (cstring-null) moved-eng #t #t is-ro)])
            (let-view ([sdb (shared-deref sdb-sh)])
              (rt-rebuild-catalog-from-cow-engine! sdb)
              (with-view ([eng sdb -> engine]) (db-engine-reset-stats! eng)))
            (mut-set! out-sdb (SdbSome sdb-sh))
            RT_SQLITE_OK))))))

(define-fn (rt-sdb-retain [sdb-sh : (Ref (Shared RtSharedDb))]) -> (Shared RtSharedDb)
  (let ([has-reg (let-view ([sdb (shared-deref sdb-sh)])
                   (with-view ([rk sdb -> registry-key]) (not (cstring-null? rk))))]
        [sid (let-view ([sdb (shared-deref sdb-sh)]) (field sdb id))])
    (if (not has-reg)
        (begin
          (let-view ([sdb (shared-deref sdb-sh)])
            (with-view ([ur sdb -> unreg-refs])
              (ignore (atomic-fetch-add! ur 1 #:order relaxed))))
          (shared-clone sdb-sh))
        (begin
          (let-view ([reg-mu (once-box-get-or-init (static-ref RT_DB_REGISTRY) rt-init-registry)])
            (let-view ([reg (mutex-lock-view reg-mu)])
              (with-view #:mut ([es reg -> entries])
                (let-view ([(xs n) (vec-mut-slice es)])
                  (for-index ([i n])
                    (let-view #:mut ([e (slice-at xs i)])
                      (let ([eid (let-view ([s (shared-deref (field e sdb))]) (field s id))])
                        (when (= eid sid)
                          (set-field! e refcount (+ (field e refcount) 1))))))))))
          (shared-clone sdb-sh)))))

(define-fn (rt-sdb-shutdown-final! [sdb : (Ref RtSharedDb)]) -> Unit
  (var [stop-sy : RtBgHandle (rt-bg-null)])
  (var [stop-fl : RtBgHandle (rt-bg-null)])
  (var [stop-lc : RtBgHandle (rt-bg-null)])
  (with-view ([pmu sdb -> obj-policy])
    (let-view ([pol (mutex-lock-view pmu)])
      (set! stop-sy (field pol syncer))
      (set-field! pol syncer (rt-bg-null))
      (set! stop-fl (field pol flusher))
      (set-field! pol flusher (rt-bg-null))
      (set! stop-lc (field pol local-committer))
      (set-field! pol local-committer (rt-bg-null))))
  (with-view ([r sdb -> local-committer-ready])
    (atomic-store! r 0 #:order release))
  (when (not (rt-bg-null? stop-sy)) (rt-bg-stop! stop-sy))
  (when (not (rt-bg-null? stop-fl)) (rt-bg-stop! stop-fl))
  (when (not (rt-bg-null? stop-lc)) (rt-bg-stop! stop-lc))
  (when (field sdb is-object)
    (ignore (rt-sdb-flush-object! sdb #t))))

(define-fn (rt-drop-sdb! [_s : (Shared RtSharedDb)]) -> Unit
  (void))

(define-fn (rt-sdb-release! [sdb-sh : (Shared RtSharedDb)]) -> Unit
  (let ([has-reg (let-view ([sdb (shared-deref sdb-sh)])
                   (with-view ([rk sdb -> registry-key]) (not (cstring-null? rk))))]
        [sid (let-view ([sdb (shared-deref sdb-sh)]) (field sdb id))])
    (var [is-last : bool #f])
    (if (not has-reg)
        (let-view ([sdb (shared-deref sdb-sh)])
          (with-view ([ur sdb -> unreg-refs])
            (when (= (atomic-fetch-sub! ur 1 #:order acq-rel) 1)
              (set! is-last #t))))
        (let-view ([reg-mu (once-box-get-or-init (static-ref RT_DB_REGISTRY) rt-init-registry)])
          (let-view ([reg (mutex-lock-view reg-mu)])
            (var [rm-idx : u64 #xffffffffffffffff])
            (with-view #:mut ([es reg -> entries])
              (let-view ([(xs n) (vec-mut-slice es)])
                (for-index ([i n])
                  (let-view #:mut ([e (slice-at xs i)])
                    (let ([eid (let-view ([s (shared-deref (field e sdb))]) (field s id))])
                      (when (= eid sid)
                        (let ([rc1 (- (field e refcount) 1)])
                          (set-field! e refcount rc1)
                          (when (<= rc1 0)
                            (set! rm-idx i))))))))
              (when (!= rm-idx #xffffffffffffffff)
                (ignore (vec-swap-remove! es rm-idx))
                (set! is-last #t))))))
    (when is-last
      (let-view ([sdb (shared-deref sdb-sh)])
        (rt-sdb-shutdown-final! sdb))
      ;; Drop the final `(Shared RtSharedDb)` BEFORE running EBR reclamation twice.
      (rt-drop-sdb! sdb-sh)
      (rt-epoch-reclaim!)
      (rt-epoch-reclaim!))))

;; ============================================================================
;; Paired Catalog + MVCC Root Snapshot Protocol (`ic-open-snapshot`)
;; ============================================================================

;; Used by integrity_check, online backup, and logical replication snapshots.
;; Retries up to 8 times (0..2 lock-free, 3..7 under lane lock) until `publish-seq`
;; is even and unchanged and `tx-schema-epoch == last-schema-epoch`.
(define-fn (rt-ic-open-snapshot! [sdb : (Ref RtSharedDb)]
                                 [out-cat : (Mut OptCatalogSnap)]
                                 [out-stripe : (Mut u8)]) -> (OptionalBox TxState)
  (mut-set! out-cat (CatNone))
  (mut-set! out-stripe 0)
  (loop ([attempt : i32 0])
    (when (>= attempt 8) (return (box-empty #:types (TxState))))
    (let ([locked (>= attempt 3)])
      (when locked (rt-sdb-lane-lock! sdb))
      (rt-sdb-sync-cow-if-needed! sdb)
      (let ([seq1 (with-view ([ps sdb -> publish-seq]) (atomic-load ps #:order acquire))])
        (if (!= (bitand seq1 1) 0)
            (begin
              (when locked (rt-sdb-lane-unlock! sdb))
              (recur (+ attempt 1)))
            (begin
              (var [st : u8 0])
              (var [tx-opt : (OptionalBox TxState) (rt-engine-tx-begin! sdb #t st)])
              (when (box-empty? tx-opt)
                (when locked (rt-sdb-lane-unlock! sdb))
                (return (box-empty #:types (TxState))))
              (var [ok : bool #f])
              (var [cat-out : OptCatalogSnap (CatNone)])
              (with-view ([dmu sdb -> ddl-state])
                (let-view ([ds (mutex-lock-view dmu)])
                  (let* ([seq2 (with-view ([ps sdb -> publish-seq]) (atomic-load ps #:order acquire))]
                         [se-ok (if (not (field sdb is-cow))
                                    #t
                                    (= (with-view ([eng sdb -> engine]) (db-engine-schema-epoch eng))
                                       (with-view ([l sdb -> last-schema-epoch])
                                         (atomic-load l #:order acquire))))])
                    (when (and (= seq1 seq2) se-ok)
                      (set! cat-out (CatSome (shared-clone (field ds current-cat))))
                      (set! ok #t)))))
              (when locked (rt-sdb-lane-unlock! sdb))
              (if ok
                  (begin
                    (mut-set! out-cat cat-out)
                    (mut-set! out-stripe st)
                    tx-opt)
                  (begin
                    (rt-engine-tx-free! sdb tx-opt st)
                    (recur (+ attempt 1))))))))))
