#lang bedrock

;; Zero-unsafe, Z3-verified Write-Back Object Tier State Machine (`raft/tier.rkt`).
;;
;; Sits underneath `sqlite-mvcc`'s `db_object_store_ops` vtable and above S3/R2:
;;   - Applies committed Raft entries (`OP_PUT_OBJ`, `OP_CAS_OBJ`, `OP_DEL_OBJ`,
;;     `OP_S3_CHECKPOINT`, `OP_NOOP`) deterministically into a SwissTable HashMap
;;     of hot `sqlite-mvcc` objects.
;;   - Separates cluster-visible `hot_etag` ("r-<term>-<index>" or seeded S3 ETag)
;;     from upstream `s3_etag`, so background S3 flushes never invalidate
;;     `sqlite-mvcc`'s in-memory ETag state.
;;   - Builds strictly 4-phase S3 Flush Plans:
;;       Phase 1: immutable `seg/*.cow` and `meta/snaps/*` (If-None-Match: *)
;;       Phase 2: `meta/heads/*` branch manifests (before registry references them)
;;       Phase 3: `meta/head` & `meta/registry` (If-Match: s3_etag / create-only)
;;       Phase 4: deferred `DELETE`s (only after manifests no longer point to them)
;;   - Evicts clean immutable segments once `OP_S3_CHECKPOINT` commits, bounding
;;     memory & Raft WAL size to the unflushed cadence window.

(require bedrock/std/vec
         bedrock/std/hashmap
         "../sqlite/common/bytes.rkt"
         "types.rkt"
         "codec.rkt")

(provide
  TSTATE_PRESENT
  TSTATE_DELETED
  TSTATE_META_ONLY
  LOOKUP_MISS
  LOOKUP_HIT
  LOOKUP_DELETED
  LOOKUP_META_ONLY
  TierObj
  TierState
  TierLookup
  FlushPlan
  tier-state-new
  tier-last-applied
  tier-last-applied-term
  tier-s3-flushed-index
  tier-dirty-count
  tier-dirty-bytes
  tier-object-count
  tier-etag-eq-normalized
  tier-make-hot-etag
  tier-apply-entry!
  tier-install-s3-snapshot!
  tier-lookup
  tier-has-key?
  tier-cache-cold-meta!
  tier-cache-cold-meta-checked!
  tier-build-flush-plan
  tier-build-checkpoint-payload)

(define-const TSTATE_PRESENT   : u8 1)
(define-const TSTATE_DELETED   : u8 2)
(define-const TSTATE_META_ONLY : u8 3)

(define-const LOOKUP_MISS      : u8 0)
(define-const LOOKUP_HIT       : u8 1)
(define-const LOOKUP_DELETED   : u8 2)
(define-const LOOKUP_META_ONLY : u8 3)

(define-struct TierObj
  [key-kind  : u8]
  [state     : u8]
  [dirty     : u8]
  [s3-exists : u8]
  [mod-index : u64]
  [hot-etag  : Bytes]
  [s3-etag   : Bytes]
  [data      : Bytes])

(define-struct TierState
  [objects           : (HashMap Bytes TierObj)]
  [last-applied      : u64]
  [last-applied-term : u64]
  [s3-flushed-index  : u64])

(define-struct TierLookup
  [kind     : u8]
  [hot-etag : Bytes]
  [data     : Bytes])

(define-struct FlushPlan
  [target-index : u64]
  [target-term  : u64]
  [items        : (Vec FlushItem)]
  [base-metas   : (Vec MetaEtagPair)])

;; ============================================================================
;; ETag Helpers
;; ============================================================================

;; Compare ETags allowing one optional surrounding `"` pair on either side
;; (matches `cow-etag-eq-normalized` in `sqlite/cow-pager.rkt`).
(define-fn (tier-etag-eq-normalized [a : (Ref Bytes)] [b : (Ref Bytes)]) -> bool
  (let-view ([(sa na) (bytes-slice a)])
    (let-view ([(sb nb) (bytes-slice b)])
      (let* ([a-quoted (and (>= na 2) (= (slice-ref sa 0) 34) (= (slice-ref sa (- na 1)) 34))]
             [b-quoted (and (>= nb 2) (= (slice-ref sb 0) 34) (= (slice-ref sb (- nb 1)) 34))]
             [ao : u64 (if a-quoted 1 0)]
             [al : u64 (if a-quoted (- na 2) na)]
             [bo : u64 (if b-quoted 1 0)]
             [bl : u64 (if b-quoted (- nb 2) nb)])
        (cond
          [(!= al bl) #f]
          [(= al 0) #t]
          [(and (<= ao na) (>= (- na ao) al) (<= bo nb) (>= (- nb bo) al))
           (slice-equal? sa ao sb bo al)]
          [else #f])))))

(define-fn (push-u64-dec! [dst : (Mut Bytes)] [val : u64]) -> Unit
  (if (= val 0)
      (bytes-push! dst (trunc u8 48))
      (let ([tmp (bytes-with-cap 20)])
        (loop ([v : u64 val])
          (when (> v 0)
            (let ([d (trunc u8 (+ 48 (rem v 10)))])
              (bytes-push! tmp d)
              (recur (/ v 10)))))
        (let ([n (bytes-len tmp)])
          (loop ([i : u64 n]) #:invariant (<= i n)
            (when (> i 0)
              (let ([prev (- i 1)])
                (bytes-push! dst (bytes-get tmp prev))
                (recur prev))))))))

;; Deterministic cluster-visible hot ETag: "r-<term>-<index>" (1..44 ASCII bytes).
(define-fn (tier-make-hot-etag [term : u64] [index : u64]) -> Bytes
  (let ([b (bytes-with-cap 32)])
    (bytes-push! b (trunc u8 114)) ;; 'r'
    (bytes-push! b (trunc u8 45))  ;; '-'
    (push-u64-dec! b term)
    (bytes-push! b (trunc u8 45))  ;; '-'
    (push-u64-dec! b index)
    b))

;; ============================================================================
;; Construction & Stats
;; ============================================================================

(define-fn (tier-state-new) -> TierState
  (TierState (hashmap-new #:types (Bytes TierObj)) 0 0 0))

(define-fn (tier-last-applied [t : (Ref TierState)]) -> u64 (field t last-applied))
(define-fn (tier-last-applied-term [t : (Ref TierState)]) -> u64 (field t last-applied-term))
(define-fn (tier-s3-flushed-index [t : (Ref TierState)]) -> u64 (field t s3-flushed-index))

(define-fn (tier-object-count [t : (Ref TierState)]) -> u64
  (let-view ([m (field t objects)])
    (hashmap-len m)))

(define-fn (tier-dirty-count [t : (Ref TierState)]) -> u64
  (var [cnt : u64 0])
  (let-view ([m (field t objects)])
    (hashmap-for-each m
      (lambda ([_k : (Ref Bytes)] [v : (Ref TierObj)])
        (when (= (field v dirty) 1)
          (set! cnt (+ cnt 1)))
        (void))))
  cnt)

(define-fn (tier-dirty-bytes [t : (Ref TierState)]) -> u64
  (var [total : u64 0])
  (let-view ([m (field t objects)])
    (hashmap-for-each m
      (lambda ([_k : (Ref Bytes)] [v : (Ref TierObj)])
        (when (= (field v dirty) 1)
          (set! total (+ total (bytes-len (field v data)))))
        (void))))
  total)

(define-fn (tier-has-key? [t : (Ref TierState)] [key : (Ref Bytes)]) -> bool
  (let-view ([m (field t objects)])
    (hashmap-contains? m key bytes-hash64 bytes-eq)))

;; ============================================================================
;; Read Lookups & Cold Meta Cache Population
;; ============================================================================

(define-fn (tier-lookup [t : (Ref TierState)] [key : (Ref Bytes)]) -> TierLookup
  (let-view ([m (field t objects)])
    (hashmap-with-ref #:types (Bytes TierObj TierLookup) m key bytes-hash64 bytes-eq
      (lambda ([v : (Ref TierObj)])
        (let ([st (field v state)])
          (cond
            [(= st TSTATE_PRESENT)
             (TierLookup LOOKUP_HIT
                         (bytes-clone (field v hot-etag))
                         (bytes-clone (field v data)))]
            [(= st TSTATE_DELETED)
             (TierLookup LOOKUP_DELETED (bytes-empty) (bytes-empty))]
            [else
             (TierLookup LOOKUP_META_ONLY
                         (bytes-clone (field v hot-etag))
                         (bytes-empty))])))
      (TierLookup LOOKUP_MISS (bytes-empty) (bytes-empty)))))

;; Populate the body of a `TSTATE_META_ONLY` entry after fetching its bytes from S3.
;; Legacy unchecked helper kept for internal tests.
(define-fn (tier-cache-cold-meta! [t : (Mut TierState)]
                                  [key : (Ref Bytes)]
                                  [data : (Ref Bytes)]) -> bool
  (let-view #:mut ([m (field t objects)])
    (hashmap-with-mut #:types (Bytes TierObj bool) m key bytes-hash64 bytes-eq
      (lambda ([v : (Mut TierObj)])
        (if (= (field v state) TSTATE_META_ONLY)
            (begin
              (set-field! v data (bytes-clone data))
              (set-field! v state TSTATE_PRESENT)
              #t)
            #f))
      #f)))

;; TOCTOU-safe cold-meta cache population:
;;   - If key is still TSTATE_META_ONLY: verify fetched `s3-etag` matches tracked `v.s3-etag`
;;     before caching & returning LOOKUP_HIT with `(v.hot-etag, data)`. On ETag mismatch
;;     (S3 moved ahead while GET was in flight), return LOOKUP_MISS without poisoning cache.
;;   - If key already moved to TSTATE_PRESENT concurrently: return fresh `(v.hot-etag, v.data)`.
;;   - If key was deleted concurrently: return LOOKUP_DELETED.
(define-fn (tier-cache-cold-meta-checked! [t : (Mut TierState)]
                                          [key : (Ref Bytes)]
                                          [s3-etag : (Ref Bytes)]
                                          [data : (Ref Bytes)]) -> TierLookup
  (let-view #:mut ([m (field t objects)])
    (hashmap-with-mut #:types (Bytes TierObj TierLookup) m key bytes-hash64 bytes-eq
      (lambda ([v : (Mut TierObj)])
        (let ([st (field v state)])
          (cond
            [(= st TSTATE_PRESENT)
             (TierLookup LOOKUP_HIT
                         (bytes-clone (field v hot-etag))
                         (bytes-clone (field v data)))]
            [(= st TSTATE_DELETED)
             (TierLookup LOOKUP_DELETED (bytes-empty) (bytes-empty))]
            [else
             ;; TSTATE_META_ONLY: verify S3 ETag matches before trusting fetched bytes!
             (let ([etag-ok (and (> (bytes-len s3-etag) 0)
                                 (> (bytes-len (field v s3-etag)) 0)
                                 (tier-etag-eq-normalized (field v s3-etag) s3-etag))])
               (if etag-ok
                   (begin
                     (set-field! v data (bytes-clone data))
                     (set-field! v state TSTATE_PRESENT)
                     (TierLookup LOOKUP_HIT
                                 (bytes-clone (field v hot-etag))
                                 (bytes-clone data)))
                   (TierLookup LOOKUP_MISS (bytes-empty) (bytes-empty))))])))
      (TierLookup LOOKUP_MISS (bytes-empty) (bytes-empty)))))

;; ============================================================================
;; Applying Checkpoint & S3 Snapshot Install
;; ============================================================================

(define-fn (apply-checkpoint-internal! [t : (Mut TierState)]
                                       [cp : (Ref CheckpointPayload)]) -> Unit
  (let ([fidx (field cp flushed-index)])
    (when (> fidx (field t s3-flushed-index))
      (set-field! t s3-flushed-index fidx))
    ;; 1. Update known S3 ETags for flushed mutable meta keys (or restore as META_ONLY if absent)
    (let-view ([metas (field cp metas)])
      (let-view ([(ms mn) (vec-slice metas)])
        (loop ([i : u64 0]) #:invariant (<= i mn)
          (when (< i mn)
            (let-view ([p (slice-at ms i)])
              (let-view ([pk (field p key)])
                (let ([updated : bool
                        (let-view #:mut ([m (field t objects)])
                          (hashmap-with-mut #:types (Bytes TierObj bool) m pk bytes-hash64 bytes-eq
                            (lambda ([v : (Mut TierObj)])
                              (set-field! v s3-exists (field p exists))
                              (set-field! v s3-etag (bytes-clone (field p s3-etag)))
                              #t)
                            #f))])
                  (when (and (not updated) (= (field p exists) 1))
                    (let* ([k (bytes-clone pk)]
                           [kk (classify-object-key k)]
                           [obj (TierObj kk
                                         TSTATE_META_ONLY
                                         (trunc u8 0)
                                         (trunc u8 1)
                                         fidx
                                         (bytes-clone (field p hot-etag))
                                         (bytes-clone (field p s3-etag))
                                         (bytes-empty))])
                      (let-view #:mut ([m (field t objects)])
                        (ignore (hashmap-insert! m k obj bytes-hash64 bytes-eq))))))))
            (recur (+! i 1))))))
    ;; 2. Collect keys whose last modification <= fidx for eviction / clean marking
    (let ([to-remove (vec-new #:types (Bytes))]
          [to-clean  (vec-new #:types (Bytes))])
      (let-view ([m (field t objects)])
        (hashmap-for-each m
          (lambda ([k : (Ref Bytes)] [v : (Ref TierObj)])
            (when (<= (field v mod-index) fidx)
              (let ([st (field v state)]
                    [kk (field v key-kind)])
                (cond
                  [(= st TSTATE_DELETED)
                   ;; S3 delete succeeded -> drop tombstone
                   (vec-push! to-remove (bytes-clone k))]
                  [(key-is-immutable? kk)
                   ;; Immutable segment/snap is now durable in S3 -> evict from hot RAM!
                   (vec-push! to-remove (bytes-clone k))]
                  [else
                   ;; Mutable meta/head, meta/heads/*, meta/registry -> mark clean, keep cached
                   (when (= (field v dirty) 1)
                     (vec-push! to-clean (bytes-clone k)))])))
            (void))))
      (let-view ([(rs rn) (vec-slice to-remove)])
        (loop ([i : u64 0]) #:invariant (<= i rn)
          (when (< i rn)
            (let-view ([rk (slice-at rs i)])
              (let-view #:mut ([m (field t objects)])
                (ignore (hashmap-remove! m rk bytes-hash64 bytes-eq))))
            (recur (+! i 1)))))
      (let-view ([(cs cn) (vec-slice to-clean)])
        (loop ([i : u64 0]) #:invariant (<= i cn)
          (when (< i cn)
            (let-view ([ck (slice-at cs i)])
              (let-view #:mut ([m (field t objects)])
                (ignore
                  (hashmap-with-mut #:types (Bytes TierObj bool) m ck bytes-hash64 bytes-eq
                    (lambda ([v : (Mut TierObj)])
                      (when (<= (field v mod-index) fidx)
                        (set-field! v dirty (trunc u8 0))
                        (set-field! v s3-exists (trunc u8 1)))
                      #t)
                    #f))))
            (recur (+! i 1))))))))

;; Install a lightweight S3 snapshot on a lagging follower (`MSG_INSTALL_S3_SNAP`).
;; Resets hot objects to clean `TSTATE_META_ONLY` descriptors backed by S3.
(define-fn (tier-install-s3-snapshot! [t : (Mut TierState)]
                                      [snap-index : u64]
                                      [snap-term : u64]
                                      [cp : (Ref CheckpointPayload)]) -> Unit
  (let-view #:mut ([m (field t objects)])
    (hashmap-clear! m))
  (set-field! t last-applied snap-index)
  (set-field! t last-applied-term snap-term)
  (let ([fidx (max snap-index (field cp flushed-index))])
    (set-field! t s3-flushed-index fidx))
  (let-view ([metas (field cp metas)])
    (let-view ([(ms mn) (vec-slice metas)])
      (loop ([i : u64 0]) #:invariant (<= i mn)
        (when (< i mn)
          (let-view ([p (slice-at ms i)])
            (when (= (field p exists) 1)
              (let* ([k (bytes-clone (field p key))]
                     [kk (classify-object-key k)]
                     [obj (TierObj kk
                                   TSTATE_META_ONLY
                                   (trunc u8 0)
                                   (trunc u8 1)
                                   snap-index
                                   (bytes-clone (field p hot-etag))
                                   (bytes-clone (field p s3-etag))
                                   (bytes-empty))])
                (let-view #:mut ([m (field t objects)])
                  (ignore (hashmap-insert! m k obj bytes-hash64 bytes-eq))))))
          (recur (+! i 1)))))))

;; ============================================================================
;; Applying Committed Raft Entries
;; ============================================================================

;; Small helper struct for inspecting existing entry status before mutating HashMap.
(define-struct PreCheck
  [found     : u8]
  [state     : u8]
  [s3-exists : u8]
  [hot-etag  : Bytes]
  [s3-etag   : Bytes])

(define-fn (inspect-existing [t : (Ref TierState)] [key : (Ref Bytes)]) -> PreCheck
  (let-view ([m (field t objects)])
    (hashmap-with-ref #:types (Bytes TierObj PreCheck) m key bytes-hash64 bytes-eq
      (lambda ([v : (Ref TierObj)])
        (PreCheck (trunc u8 1)
                  (field v state)
                  (field v s3-exists)
                  (bytes-clone (field v hot-etag))
                  (bytes-clone (field v s3-etag))))
      (PreCheck (trunc u8 0) (trunc u8 0) (trunc u8 0) (bytes-empty) (bytes-empty)))))

(define-fn (tier-apply-entry! [t : (Mut TierState)] [e : (Ref RaftLogEntry)]) -> RaftApplyResult
  (let ([idx    (field e index)]
        [term   (field e term)]
        [op     (field e op)]
        [flags  (field e flags)]
        [req-id (field e req-id)])
    ;; Idempotently ignore already-applied indices
    (when (<= idx (field t last-applied))
      (return (RaftApplyResult OBJ_OK req-id idx op (trunc u8 0) (bytes-empty) (bytes-empty))))
    (set-field! t last-applied idx)
    (set-field! t last-applied-term term)

    (cond
      [(= op OP_NOOP)
       (RaftApplyResult OBJ_OK req-id idx OP_NOOP (trunc u8 0) (bytes-empty) (bytes-empty))]

      [(= op OP_PUT_OBJ)
       (let* ([create-only (!= (bitand flags (trunc u8 1)) 0)]
              [base-s3-ex  (if (!= (bitand flags (trunc u8 2)) 0) (trunc u8 1) (trunc u8 0))]
              [pc (inspect-existing t (field e key))])
         (when create-only
           (let ([already-live (if (= (field pc found) 1)
                                   (!= (field pc state) TSTATE_DELETED)
                                   (= base-s3-ex 1))])
             (when already-live
               (return (RaftApplyResult OBJ_CAS_CONFLICT req-id idx OP_PUT_OBJ (trunc u8 0)
                                        (bytes-clone (field e key)) (bytes-empty))))))
         (let* ([k (bytes-clone (field e key))]
                [kk (classify-object-key k)]
                [new-etag (tier-make-hot-etag term idx)]
                [s3-ex (if (= (field pc found) 1) (field pc s3-exists) base-s3-ex)]
                [s3-et (if (= (field pc found) 1)
                           (bytes-clone (field pc s3-etag))
                           (bytes-clone (field e base-s3-etag)))]
                [obj (TierObj kk TSTATE_PRESENT (trunc u8 1) s3-ex idx
                              (bytes-clone new-etag) s3-et (bytes-clone (field e data)))]
                [notify (if (= kk OBJ_KIND_MAIN_HEAD) (trunc u8 1) (trunc u8 0))])
           (let-view #:mut ([m (field t objects)])
             (ignore (hashmap-insert! m k obj bytes-hash64 bytes-eq)))
           (RaftApplyResult OBJ_OK req-id idx OP_PUT_OBJ notify
                            (bytes-clone (field e key)) new-etag)))]

      [(= op OP_CAS_OBJ)
       (let* ([want-create (= (bytes-len (field e expected-etag)) 0)]
              [base-s3-ex  (if (!= (bitand flags (trunc u8 1)) 0) (trunc u8 1) (trunc u8 0))]
              [pc (inspect-existing t (field e key))]
              [cas-ok : bool
                (if (= (field pc found) 1)
                    (if want-create
                        (= (field pc state) TSTATE_DELETED)
                        (and (!= (field pc state) TSTATE_DELETED)
                             (tier-etag-eq-normalized (field pc hot-etag) (field e expected-etag))))
                    (if want-create
                        (= base-s3-ex 0)
                        (and (= base-s3-ex 1)
                             (tier-etag-eq-normalized (field e base-s3-etag) (field e expected-etag)))))])
         (unless cas-ok
           (return (RaftApplyResult OBJ_CAS_CONFLICT req-id idx OP_CAS_OBJ (trunc u8 0)
                                    (bytes-clone (field e key)) (bytes-empty))))
         (let* ([k (bytes-clone (field e key))]
                [kk (classify-object-key k)]
                [new-etag (tier-make-hot-etag term idx)]
                [s3-ex (if (= (field pc found) 1) (field pc s3-exists) base-s3-ex)]
                [s3-et (if (= (field pc found) 1)
                           (bytes-clone (field pc s3-etag))
                           (bytes-clone (field e base-s3-etag)))]
                [obj (TierObj kk TSTATE_PRESENT (trunc u8 1) s3-ex idx
                              (bytes-clone new-etag) s3-et (bytes-clone (field e data)))]
                [notify (if (= kk OBJ_KIND_MAIN_HEAD) (trunc u8 1) (trunc u8 0))])
           (let-view #:mut ([m (field t objects)])
             (ignore (hashmap-insert! m k obj bytes-hash64 bytes-eq)))
           (RaftApplyResult OBJ_OK req-id idx OP_CAS_OBJ notify
                            (bytes-clone (field e key)) new-etag)))]

      [(= op OP_DEL_OBJ)
       (let* ([base-s3-ex (if (!= (bitand flags (trunc u8 1)) 0) (trunc u8 1) (trunc u8 0))]
              [pc (inspect-existing t (field e key))])
         (cond
           [(and (= (field pc found) 1) (= (field pc s3-exists) 0))
            ;; Object was never flushed to S3 -> simply remove it (no S3 PUT or DELETE needed)
            (let-view #:mut ([m (field t objects)])
              (ignore (hashmap-remove! m (field e key) bytes-hash64 bytes-eq)))]
           [(or (and (= (field pc found) 1) (= (field pc s3-exists) 1))
                (and (= (field pc found) 0) (= base-s3-ex 1)))
            ;; Object exists in S3 -> record tombstone so Phase 4 deletes it after manifests update
            (let* ([k (bytes-clone (field e key))]
                   [kk (classify-object-key k)]
                   [obj (TierObj kk TSTATE_DELETED (trunc u8 1) (trunc u8 1) idx
                                 (bytes-empty) (bytes-empty) (bytes-empty))])
              (let-view #:mut ([m (field t objects)])
                (ignore (hashmap-insert! m k obj bytes-hash64 bytes-eq))))]
           [else (void)])
         (RaftApplyResult OBJ_OK req-id idx OP_DEL_OBJ (trunc u8 0)
                          (bytes-clone (field e key)) (bytes-empty)))]

      [(= op OP_S3_CHECKPOINT)
       (let ([ok (handle
                   (let-view ([(ds dn) (bytes-slice (field e data))])
                     (let ([cp (decode-checkpoint-payload ds dn)])
                       (apply-checkpoint-internal! t cp)
                       #t))
                   [(BadFrame) #f])])
         (RaftApplyResult (if ok OBJ_OK OBJ_ERR) req-id idx OP_S3_CHECKPOINT
                          (trunc u8 0) (bytes-empty) (bytes-empty)))]

      [(= op OP_CONFIG)
       (RaftApplyResult OBJ_OK req-id idx OP_CONFIG (trunc u8 0) (bytes-empty) (bytes-empty))]

      [else
       (RaftApplyResult OBJ_ERR req-id idx op (trunc u8 0) (bytes-empty) (bytes-empty))])))

;; ============================================================================
;; 4-Phase Ordered S3 Flush Plan & Checkpoint Builder
;; ============================================================================

(define-fn (append-flush-vec! [dst : (Mut (Vec FlushItem))] [src : (Ref (Vec FlushItem))]) -> Unit
  (let-view ([(s n) (vec-slice src)])
    (loop ([i : u64 0]) #:invariant (<= i n)
      (when (< i n)
        (let-view ([it (slice-at s i)])
          (vec-push! dst (flush-item-clone it)))
        (recur (+! i 1))))))

;; Build a strictly ordered 4-phase S3 flush plan for all dirty objects <= last_applied:
;;   Phase 1: Immutable data (`seg/*.cow`, `meta/snaps/*`, other) via create-only PUT
;;   Phase 2: Branch manifests (`meta/heads/*`) via CAS PUT
;;   Phase 3: Main manifest (`meta/head`) & `meta/registry` via CAS PUT
;;   Phase 4: Tombstone `DELETE`s (only after all manifests stop referencing them)
;;
;; Also snapshots clean mutable meta descriptors (`base-metas`) AT `target-idx` so
;; `tier-build-checkpoint-payload` never leaks post-`target-idx` hot_etags if concurrent
;; writes land while the S3 upload is in flight!
(define-fn (tier-build-flush-plan [t : (Ref TierState)]) -> FlushPlan
  (let ([p1 (vec-new #:types (FlushItem))]
        [p2 (vec-new #:types (FlushItem))]
        [p3 (vec-new #:types (FlushItem))]
        [p4 (vec-new #:types (FlushItem))]
        [base-metas (vec-new #:types (MetaEtagPair))]
        [target-idx (field t last-applied)]
        [target-trm (field t last-applied-term)])
    (let-view ([m (field t objects)])
      (hashmap-for-each m
        (lambda ([k : (Ref Bytes)] [v : (Ref TierObj)])
          (let ([st (field v state)]
                [kk (field v key-kind)])
            ;; Snapshot clean, live S3-backed mutable meta keys at target-idx
            (when (and (key-is-mutable-meta? kk)
                       (!= st TSTATE_DELETED)
                       (= (field v dirty) 0)
                       (= (field v s3-exists) 1)
                       (<= (field v mod-index) target-idx))
              (vec-push! base-metas
                (MetaEtagPair (bytes-clone k)
                              (bytes-clone (field v hot-etag))
                              (bytes-clone (field v s3-etag))
                              (trunc u8 1))))
            (when (and (= (field v dirty) 1) (<= (field v mod-index) target-idx))
              (cond
                [(and (= st TSTATE_DELETED) (= (field v s3-exists) 1))
                 (vec-push! p4 (FlushItem (trunc u8 4) FLUSH_ACT_DELETE kk (trunc u8 1)
                                          (field v mod-index)
                                          (bytes-clone k)
                                          (bytes-clone (field v s3-etag))
                                          (bytes-empty)
                                          (bytes-empty)))]
                [(= st TSTATE_PRESENT)
                 (cond
                   [(or (= kk OBJ_KIND_SEGMENT) (= kk OBJ_KIND_SNAP) (= kk OBJ_KIND_OTHER))
                    (vec-push! p1 (FlushItem (trunc u8 1) FLUSH_ACT_PUT_CREATE kk
                                             (field v s3-exists)
                                             (field v mod-index)
                                             (bytes-clone k)
                                             (bytes-clone (field v s3-etag))
                                             (bytes-clone (field v hot-etag))
                                             (bytes-clone (field v data))))]
                   [(= kk OBJ_KIND_BRANCH_HEAD)
                    (vec-push! p2 (FlushItem (trunc u8 2) FLUSH_ACT_PUT_CAS kk
                                             (field v s3-exists)
                                             (field v mod-index)
                                             (bytes-clone k)
                                             (bytes-clone (field v s3-etag))
                                             (bytes-clone (field v hot-etag))
                                             (bytes-clone (field v data))))]
                   [else
                    ;; OBJ_KIND_MAIN_HEAD or OBJ_KIND_REGISTRY
                    (vec-push! p3 (FlushItem (trunc u8 3) FLUSH_ACT_PUT_CAS kk
                                             (field v s3-exists)
                                             (field v mod-index)
                                             (bytes-clone k)
                                             (bytes-clone (field v s3-etag))
                                             (bytes-clone (field v hot-etag))
                                             (bytes-clone (field v data))))])]
                [else (void)])))
          (void))))
    (let ([all (vec-with-cap #:types (FlushItem)
                 (+ (+ (vec-len p1) (vec-len p2)) (+ (vec-len p3) (vec-len p4))))])
      (append-flush-vec! all p1)
      (append-flush-vec! all p2)
      (append-flush-vec! all p3)
      (append-flush-vec! all p4)
      (FlushPlan target-idx target-trm all base-metas))))

;; Build a `CheckpointPayload` strictly from `plan` (as of `plan.target-index`) +
;; `updated` S3 ETags from this flush — NEVER touching post-flush live `TierState`!
(define-fn (tier-build-checkpoint-payload [plan : (Ref FlushPlan)]
                                          [updated : (Ref (Vec MetaEtagPair))]) -> CheckpointPayload
  (let ([out (vec-new #:types (MetaEtagPair))])
    ;; First copy all explicitly updated meta pairs from this flush
    (let-view ([(us un) (vec-slice updated)])
      (loop ([i : u64 0]) #:invariant (<= i un)
        (when (< i un)
          (let-view ([u (slice-at us i)])
            (vec-push! out (meta-etag-pair-clone u)))
          (recur (+! i 1)))))
    ;; Carry forward clean mutable meta keys snapshotted in `plan.base-metas` at `target-index`
    (let-view ([bm (field plan base-metas)])
      (let-view ([(bs bn) (vec-slice bm)])
        (loop ([i : u64 0]) #:invariant (<= i bn)
          (when (< i bn)
            (let-view ([p (slice-at bs i)])
              (let ([already : bool
                      (let-view ([(us un) (vec-slice updated)])
                        (loop ([j : u64 0]) #:invariant (<= j un)
                          (if (< j un)
                              (let-view ([u (slice-at us j)])
                                (if (bytes-eq (field p key) (field u key))
                                    #t
                                    (recur (+! j 1))))
                              #f)))])
                (unless already
                  (vec-push! out (meta-etag-pair-clone p)))))
            (recur (+! i 1))))))
    (CheckpointPayload (field plan target-index)
                       (field plan target-term)
                       out
                       (bytes-empty)
                       (vec-new #:types (RaftMember)))))

;; ============================================================================
;; Unit Tests (`bedrockc test raft/tier.rkt`)
;; ============================================================================

(define-fn (test-mk-bytes [arr : (Ref (Array u8 16))] [n : u64]) -> Bytes
  #:requires (<= n 16)
  (let ([b (bytes-with-cap n)])
    (loop ([i : u64 0]) #:invariant (<= i n)
      (when (< i n)
        (bytes-push! b (array-ref arr i))
        (recur (+! i 1))))
    b))

(define-test test-tier-cas-flush-order-and-eviction
  (var [ts : TierState (tier-state-new)])
  (let* ([kseg-arr  : (Array u8 16) (array-make 115 101 103 47 48 49 46 99 111 119 0 0 0 0 0 0)] ;; "seg/01.cow"
         [khead-arr : (Array u8 16) (array-make 109 101 116 97 47 104 101 97 100 0 0 0 0 0 0 0)]  ;; "meta/head"
         [kbr-arr   : (Array u8 16) (array-make 109 101 116 97 47 104 101 97 100 115 47 97 0 0 0 0)] ;; "meta/heads/a"
         [kseg  (test-mk-bytes kseg-arr 10)]
         [khead (test-mk-bytes khead-arr 9)]
         [kbr   (test-mk-bytes kbr-arr 12)]
         [d1    (bytes-from-u8 (trunc u8 1))]
         [d2    (bytes-from-u8 (trunc u8 2))]
         [d3    (bytes-from-u8 (trunc u8 3))])
    ;; 1. Apply segment create, branch head create, main head create, then main head CAS update (coalescing!)
    (let* ([e1 (raft-entry-new 1 1 OP_CAS_OBJ (trunc u8 0) 1 (bytes-clone kseg) (bytes-empty) (bytes-empty) (bytes-clone d1))]
           [r1 (tier-apply-entry! ts e1)]
           ;; Duplicate create on segment -> CAS_CONFLICT!
           [e1b (raft-entry-new 2 1 OP_CAS_OBJ (trunc u8 0) 2 (bytes-clone kseg) (bytes-empty) (bytes-empty) (bytes-clone d1))]
           [r1b (tier-apply-entry! ts e1b)]
           ;; Branch head create
           [e2 (raft-entry-new 3 1 OP_CAS_OBJ (trunc u8 0) 3 (bytes-clone kbr) (bytes-empty) (bytes-empty) (bytes-clone d2))]
           [r2 (tier-apply-entry! ts e2)]
           ;; Main head create
           [e3 (raft-entry-new 4 1 OP_CAS_OBJ (trunc u8 0) 4 (bytes-clone khead) (bytes-empty) (bytes-empty) (bytes-clone d2))]
           [r3 (tier-apply-entry! ts e3)]
           ;; Main head CAS with WRONG etag -> CAS_CONFLICT
           [e4bad (raft-entry-new 5 1 OP_CAS_OBJ (trunc u8 0) 5 (bytes-clone khead) (bytes-from-u8 (trunc u8 88)) (bytes-empty) (bytes-clone d3))]
           [r4bad (tier-apply-entry! ts e4bad)]
           ;; Main head CAS with RIGHT etag from r3 -> OK (coalesces over e3!)
           [e4 (raft-entry-new 6 1 OP_CAS_OBJ (trunc u8 0) 6 (bytes-clone khead) (bytes-clone (field r3 new-etag)) (bytes-empty) (bytes-clone d3))]
           [r4 (tier-apply-entry! ts e4)])
      ;; 2. Verify flush plan strictly orders: Phase 1 (seg) -> Phase 2 (meta/heads/a) -> Phase 3 (meta/head)
      (let ([plan (tier-build-flush-plan ts)])
        (let ([plan-ok : bool
                (let-view ([its (field plan items)])
                  (let-view ([(s n) (vec-slice its)])
                    (if (!= n 3)
                        #f
                        (let ([ph0 (let-view ([x (slice-at s 0)]) (field x phase))]
                              [ph1 (let-view ([x (slice-at s 1)]) (field x phase))]
                              [ph2 (let-view ([x (slice-at s 2)]) (field x phase))])
                          (and (= ph0 1) (= ph1 2) (= ph2 3))))))])
          ;; 3. Apply OP_S3_CHECKPOINT through index 6 -> segment evicted, meta/head clean & retained!
          (let ([upd (vec-new #:types (MetaEtagPair))])
            (vec-push! upd (MetaEtagPair (bytes-clone khead)
                                         (bytes-clone (field r4 new-etag))
                                         (bytes-from-u8 (trunc u8 90))
                                         (trunc u8 1)))
            (let* ([cp (tier-build-checkpoint-payload plan upd)]
                   [cp-bytes (encode-checkpoint-payload cp)]
                   [e5 (raft-entry-new 7 1 OP_S3_CHECKPOINT (trunc u8 0) 7 (bytes-empty) (bytes-empty) (bytes-empty) cp-bytes)]
                   [r5 (tier-apply-entry! ts e5)]
                   [lu-seg  (tier-lookup ts kseg)]
                   [lu-head (tier-lookup ts khead)])
              (and (= (field r1 status) OBJ_OK)
                   (= (field r1b status) OBJ_CAS_CONFLICT)
                   (= (field r2 status) OBJ_OK)
                   (= (field r3 status) OBJ_OK)
                   (= (field r3 head-notify) 1)
                   (= (field r4bad status) OBJ_CAS_CONFLICT)
                   (= (field r4 status) OBJ_OK)
                   plan-ok
                   (= (field r5 status) OBJ_OK)
                   (= (field lu-seg kind) LOOKUP_MISS)   ;; immutable segment evicted after S3 flush!
                   (= (field lu-head kind) LOOKUP_HIT)   ;; mutable meta/head retained cleanly!
                   (= (tier-dirty-count ts) 0)))))))))

;; Regression test for Bug #1: concurrent mutation to a clean branch head while an S3 flush
;; is in flight MUST NOT leak the post-target_idx hot_etag into the target_idx checkpoint!
(define-test test-tier-concurrent-branch-write-checkpoint-no-skew
  (var [leader : TierState (tier-state-new)])
  (var [follower : TierState (tier-state-new)])
  (let* ([khead-arr : (Array u8 16) (array-make 109 101 116 97 47 104 101 97 100 0 0 0 0 0 0 0)]   ;; "meta/head"
         [kbr-arr   : (Array u8 16) (array-make 109 101 116 97 47 104 101 97 100 115 47 97 0 0 0 0)] ;; "meta/heads/a"
         [khead (test-mk-bytes khead-arr 9)]
         [kbr   (test-mk-bytes kbr-arr 12)]
         [d1    (bytes-from-u8 (trunc u8 1))]
         [d2    (bytes-from-u8 (trunc u8 2))]
         [d3    (bytes-from-u8 (trunc u8 3))])
    ;; Index 1: create meta/heads/a -> flush & checkpoint at index 1 (s3_exists=1, clean)
    (let* ([e1 (raft-entry-new 1 1 OP_CAS_OBJ (trunc u8 0) 1 (bytes-clone kbr) (bytes-empty) (bytes-empty) (bytes-clone d1))]
           [r1 (tier-apply-entry! leader e1)]
           [plan1 (tier-build-flush-plan leader)]
           [upd1 (vec-new #:types (MetaEtagPair))])
      (vec-push! upd1 (MetaEtagPair (bytes-clone kbr) (bytes-clone (field r1 new-etag)) (bytes-from-u8 (trunc u8 66)) (trunc u8 1)))
      (let* ([cp1 (tier-build-checkpoint-payload plan1 upd1)]
             [e2 (raft-entry-new 2 1 OP_S3_CHECKPOINT (trunc u8 0) 2 (bytes-empty) (bytes-empty) (bytes-empty) (encode-checkpoint-payload cp1))]
             [_r2 (tier-apply-entry! leader e2)]
             ;; Index 3: mutate meta/head, build FlushPlan at target_idx = 3 (meta/heads/a is clean at r-1-1)
             [e3 (raft-entry-new 3 1 OP_CAS_OBJ (trunc u8 0) 3 (bytes-clone khead) (bytes-empty) (bytes-empty) (bytes-clone d2))]
             [r3 (tier-apply-entry! leader e3)]
             [plan2 (tier-build-flush-plan leader)]
             ;; Index 4 (WHILE flush2 IS IN FLIGHT!): CAS meta/heads/a from r-1-1 -> r-1-4!
             [e4 (raft-entry-new 4 1 OP_CAS_OBJ (trunc u8 0) 4 (bytes-clone kbr) (bytes-clone (field r1 new-etag)) (bytes-empty) (bytes-clone d3))]
             [r4 (tier-apply-entry! leader e4)]
             ;; Flush2 finishes and builds CheckpointPayload for target_idx = 3
             [upd2 (vec-new #:types (MetaEtagPair))])
        (vec-push! upd2 (MetaEtagPair (bytes-clone khead) (bytes-clone (field r3 new-etag)) (bytes-from-u8 (trunc u8 67)) (trunc u8 1)))
        (let ([cp2 (tier-build-checkpoint-payload plan2 upd2)])
          ;; Lagging follower installs S3 snapshot at snap_index = 3, then replays index 4!
          (tier-install-s3-snapshot! follower 3 1 cp2)
          (let ([rf4 (tier-apply-entry! follower e4)])
            (and (= (field r4 status) OBJ_OK)
                 (= (field rf4 status) OBJ_OK)
                 (bytes-eq (field r4 new-etag) (field rf4 new-etag)))))))))

;; Regression test for Bug #2: TOCTOU S3 ETag verification on TSTATE_META_ONLY cold fetch.
(define-test test-tier-cold-meta-etag-check
  (var [ts : TierState (tier-state-new)])
  (let* ([khead-arr : (Array u8 16) (array-make 109 101 116 97 47 104 101 97 100 0 0 0 0 0 0 0)]
         [khead (test-mk-bytes khead-arr 9)]
         [cp (checkpoint-payload-new 5 1)])
    (let-view #:mut ([ms (field cp metas)])
      (vec-push! ms (MetaEtagPair (bytes-clone khead)
                                  (bytes-from-u8 (trunc u8 104)) ;; hot="h"
                                  (bytes-from-u8 (trunc u8 83))  ;; s3="S"
                                  (trunc u8 1))))
    (tier-install-s3-snapshot! ts 5 1 cp)
    ;; 1. Mismatched S3 ETag ("X") MUST be rejected (LOOKUP_MISS) without poisoning TSTATE_META_ONLY!
    (let* ([bad-lu (tier-cache-cold-meta-checked! ts khead (bytes-from-u8 (trunc u8 88)) (bytes-from-u8 (trunc u8 9)))]
           ;; 2. Matching S3 ETag ("S") caches body & returns LOOKUP_HIT with hot-etag "h"
           [ok-lu  (tier-cache-cold-meta-checked! ts khead (bytes-from-u8 (trunc u8 83)) (bytes-from-u8 (trunc u8 7)))]
           ;; 3. Once TSTATE_PRESENT, another late cold fetch returns the live cached body (7), not stale (99)
           [late-lu (tier-cache-cold-meta-checked! ts khead (bytes-from-u8 (trunc u8 88)) (bytes-from-u8 (trunc u8 99)))])
      (and (= (field bad-lu kind) LOOKUP_MISS)
           (= (field ok-lu kind) LOOKUP_HIT)
           (= (bytes-get (field ok-lu hot-etag) 0) 104)
           (= (bytes-get (field ok-lu data) 0) 7)
           (= (field late-lu kind) LOOKUP_HIT)
           (= (bytes-get (field late-lu data) 0) 7)))))
