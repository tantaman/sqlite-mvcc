#lang bedrock

;; Deterministic Simulation Testing (DST) Suite for Bedrock MVCC/SSI Storage &
;; CoW Dual-Meta Power-Loss Durability (`tests/dst-mvcc.rkt`).
;;
;; 100% pure `#lang bedrock`:
;;   - ZERO `bedrock/unsafe`
;;   - ZERO Racket (`define-syntax-rule` only)
;;   - Statically verified deterministic (`define-dst`)
;;   - Zero ASan errors / leaks (`--sanitize=address`)
;;
;; Drives REAL production SQLite storage & format kernel modules:
;;   1. `dst-mvcc-ssi-strict-serializability`:
;;      - Drives `sqlite/storage/btree` (Counted CoW `(Shared BNode)` snapshots,
;;        mandatory `Track` read-tracking effect, `btree-get`, `btree-put`,
;;        `btree-delete`, exact `btree-key-modified-since?`, `btree-verify-invariants`)
;;        + `sqlite/storage/kbtree` (CoW secondary `(Shared KBNode)` index,
;;        mandatory `KTrackRange` + `KEmitKv` range scans, exact
;;        `kbtree-range-modified-since?`, `kbtree-verify-invariants`)
;;        + `sqlite/format/log-index` (O(1) private write-set & read-key dedup).
;;      - Schedules 4 concurrent interleaved clients executing multi-step bank
;;        transfers, balance range audits, point reads, auxiliary key
;;        upserts/deletes, SSI commits, and explicit aborts.
;;      - Verifies strict serializability + exact final state via
;;        `bedrock/std/oracle` (`SerHistory` + `ser-check-strict-final == SER_OK`)
;;        and conservation of total money (`sum == 400`) on EVERY audit & final state.
;;   2. `dst-cow-simdisk-power-loss-recovery`:
;;      - Drives `sqlite/format/cow-format` (4 KiB CRC32 Dual-Meta `"LMCM"`
;;        headers on Pages 0 & 1 + `"LMCP"` 4 KiB CRC32 page frames + `CowBLeafData` /
;;        `CowBInternalData`) + `sqlite/storage/btree` (`btree-flush-dirty`,
;;        `btree-put`, `btree-delete`, `btree-verify-invariants`) directly over
;;        `bedrock/std/dst`'s `with-sim-disk-fs` (`SimDisk` handling
;;        `bedrock/std/sys` `Fs*` effects).
;;      - Injects sudden `sim-disk-crash!` power loss (with 512B sector tearing &
;;        out-of-order unflushed writeback) both mid-data-flush and mid-meta-write,
;;        recording every acknowledged op + crash-indeterminate op into
;;        `bedrock/std/oracle`'s `LinHistory` and asserting
;;        `lin-check-kv == LIN_OK` + zero durable commit loss + zero B+Tree corruption!

(require bedrock/std/prop
         bedrock/std/dst
         bedrock/std/oracle
         bedrock/std/sys
         bedrock/std/vec
         sqlite/common/bytes
         sqlite/format/log-index
         sqlite/format/cow-format
         sqlite/storage/btree
         sqlite/storage/kbtree)

;; ============================================================================
;; Hygienic Native DST Helpers (Zero Racket, Zero Unsafe)
;; ============================================================================

(define-syntax-rule (dst-check-always! cond-expr label)
  (let-view ([(s n) (slice-lit label)])
    (dst-always! cond-expr s n)))

(define-syntax-rule (dst-mark-sometimes! cond-expr label)
  (let-view ([(s n) (slice-lit label)])
    (dst-sometimes! cond-expr s n)))

(define-syntax-rule (dst-reg-sometimes! label)
  (let-view ([(s n) (slice-lit label)])
    (dst-expect-sometimes! s n)))

(define-syntax-rule (dst-log-event! ts-ns node label a b)
  (let-view ([(s n) (slice-lit label)])
    (dst-event! ts-ns node s n a b)))

(define-fn (encode-i64-bytes [v : i64]) -> Bytes
  (let ([b (bytes-with-cap 8)])
    (bytes-push-be-i64! b v)
    b))

;; Order-preserving 8-byte key encoding for positive `i64` keys `1..10`.
(define-fn (encode-pos-key-bytes [k : i64]) -> Bytes
  (let ([b (bytes-with-cap 8)])
    (bytes-push-be-u64! b (zext u64 k))
    b))

;; 512-byte padded row payload for CoW disk tests so >= 8 keys force real
;; 4 KiB leaf splits into multi-level `BInternal` + `BLeaf` CoW page trees!
(define-fn (encode-i64-padded-512 [v : i64]) -> Bytes
  (let ([b (bytes-with-cap 512)])
    (bytes-push-be-i64! b v)
    (bytes-append-zeros! b 504)
    b))

(define-fn (decode-i64-bytes [b : (Ref Bytes)]) -> i64
  (bytes-with-slice #:types (i64) b
    (lambda ([s : (Ref (Slice u8 n))] [n : u64])
      (if (>= n 8) (load-be i64 s 0) 0))))

;; ============================================================================
;; Part 1: Real CoW B+Tree + KB+Tree + LogIndex MVCC/SSI Strict Serializability DST
;; ============================================================================

(define-const ACCT_COUNT     : i64 4)
(define-const INITIAL_BAL    : i64 100)
(define-const INITIAL_SUM    : i64 400)
(define-const AUX_KEY        : i64 5)
(define-const ABSENT_VAL     : i64 -1)

(define-struct MvccWrite #:layout c
  [key      : i64]
  [val      : i64]
  [deleted? : bool])

(define-struct MvccKRange
  [lo : Bytes]
  [hi : Bytes])

(define-struct MvccOptVal #:layout c
  [found? : bool]
  [val    : i64])

(define-struct MvccTx
  [active?       : bool]
  [ser-tx-id     : u64]
  [snap-ver      : u64]
  [snapshot      : (Shared BNode)]
  [idx-snapshot  : (Shared KBNode)]
  [writes        : (Vec MvccWrite)]
  [write-idx     : LogIndex]
  [read-keys     : (Vec i64)]
  [read-key-idx  : LogIndex]
  [read-ranges   : (Vec MvccKRange)]
  [pending-xfer? : bool]
  [xfer-src      : i64]
  [xfer-dst      : i64]
  [xfer-src-bal  : i64]
  [xfer-dst-bal  : i64])

(define-struct MvccEngine
  [root            : (Shared BNode)]
  [idx-root        : (Shared KBNode)]
  [commit-seq      : u64]
  [total-commits   : u64]
  [total-conflicts : u64]
  [range-conflicts : u64]
  [explicit-aborts : u64]
  [saw-delete?     : bool]
  [saw-reinsert?   : bool])

(define-fn (mvcc-tx-empty) -> MvccTx
  (MvccTx #f 0 0 (btree-empty) (kbtree-empty)
          (vec-new #:types (MvccWrite)) (log-index-new)
          (vec-new #:types (i64)) (log-index-new)
          (vec-new #:types (MvccKRange))
          #f 1 2 0 0))

(define-fn (mvcc-engine-init) -> MvccEngine
  (var [r  : (Shared BNode)  (btree-empty)])
  (var [kr : (Shared KBNode) (kbtree-empty)])
  (for-index ([i 4])
    (let ([k (+ (zext i64 i) 1)])
      (set! r  (btree-put r k (encode-i64-bytes INITIAL_BAL) 1))
      (set! kr (kbtree-put kr (encode-pos-key-bytes k) k (encode-i64-bytes INITIAL_BAL) 1))))
  (MvccEngine r kr 1 0 0 0 0 #f #f))

(define-fn (mvcc-tx-begin! [eng : (Ref MvccEngine)]
                           [hist : (Mut SerHistory)]
                           [ts : u64]) -> MvccTx
  (let ([stx   (ser-tx-begin! hist ts)]
        [snap  (shared-clone (field eng root))]
        [isnap (shared-clone (field eng idx-root))]
        [sver  (field eng commit-seq)])
    (MvccTx #t stx sver snap isnap
            (vec-new #:types (MvccWrite)) (log-index-new)
            (vec-new #:types (i64)) (log-index-new)
            (vec-new #:types (MvccKRange))
            #f 1 2 0 0)))

(define-fn (mvcc-tx-record-read-key! [tx : (Mut MvccTx)] [key : i64]) -> Unit
  (let ([h (zext u64 key)])
    (let ([found-pos
           (let-view ([rks (field tx read-keys)]
                      [rki (field tx read-key-idx)])
             (log-index-find rki h
               (lambda ([pos : u64])
                 (let-view ([(s n) (vec-slice rks)])
                   (and (< pos n) (= (slice-ref s pos) key))))))])
      (when (< found-pos 0)
        (let ([new-pos (let-view ([rks (field tx read-keys)]) (vec-len rks))])
          (let-view #:mut ([rks (field tx read-keys)])
            (vec-push! rks key))
          (let-view ([rks (field tx read-keys)])
            (let-view #:mut ([rki (field tx read-key-idx)])
              (let ([_prev (log-index-set! rki h new-pos #t
                             (lambda ([pos : u64])
                               (let-view ([(s n) (vec-slice rks)])
                                 (and (< pos n) (= (slice-ref s pos) key)))))])
                (void)))))))))

;; Point read merging O(1) `LogIndex` private write-set over `btree-get` with `Track`.
(define-fn (mvcc-tx-get! [tx : (Mut MvccTx)]
                         [hist : (Mut SerHistory)]
                         [key : i64]) -> MvccOptVal
  (let ([h (zext u64 key)])
    (let ([wpos
           (let-view ([ws (field tx writes)]
                      [wi (field tx write-idx)])
             (log-index-find wi h
               (lambda ([pos : u64])
                 (let-view ([(s n) (vec-slice ws)])
                   (if (< pos n)
                       (let-view ([w (slice-at s pos)]) (= (field w key) key))
                       #f)))))])
      (let ([res : MvccOptVal
             (if (>= wpos 0)
                 (let ([upos (sext u64 wpos)])
                   (let-view ([ws (field tx writes)])
                     (let-view ([(s n) (vec-slice ws)])
                       (if (< upos n)
                           (let-view ([w (slice-at s upos)])
                             (if (field w deleted?)
                                 (MvccOptVal #f ABSENT_VAL)
                                 (MvccOptVal #t (field w val))))
                           (MvccOptVal #f ABSENT_VAL)))))
                 (begin
                   (var [tracked? : bool #f])
                   (var [tracked-k : i64 key])
                   (let ([got
                          (let-view ([snap (field tx snapshot)])
                            (handle
                              (btree-get snap key)
                              [(Track tk)
                               (set! tracked? #t)
                               (set! tracked-k tk)]))])
                     (when tracked?
                       (mvcc-tx-record-read-key! tx tracked-k))
                     (match got
                       [(NoBytes) (MvccOptVal #f ABSENT_VAL)]
                       [(SomeBytes bs) (MvccOptVal #t (decode-i64-bytes bs))]))))])
        (ser-tx-read! hist (field tx ser-tx-id) key (if (field res found?) (field res val) ABSENT_VAL))
        res))))

;; Append write or delete into O(1) `LogIndex`-indexed private write-set.
(define-fn (mvcc-tx-write! [tx : (Mut MvccTx)]
                           [hist : (Mut SerHistory)]
                           [key : i64]
                           [val : i64]
                           [deleted? : bool]) -> Unit
  (let ([h (zext u64 key)]
        [new-pos (let-view ([ws (field tx writes)]) (vec-len ws))])
    (let-view #:mut ([ws (field tx writes)])
      (vec-push! ws (MvccWrite key (if deleted? ABSENT_VAL val) deleted?)))
    (let-view ([ws (field tx writes)])
      (let-view #:mut ([wi (field tx write-idx)])
        (let ([_prev (log-index-set! wi h new-pos #t
                       (lambda ([pos : u64])
                         (let-view ([(s n) (vec-slice ws)])
                           (if (< pos n)
                               (let-view ([w (slice-at s pos)]) (= (field w key) key))
                               #f))))])
          (void))))
    (ser-tx-write! hist (field tx ser-tx-id) key (if deleted? ABSENT_VAL val))))

;; Range audit across keys `[1..5]` via real `kbtree-scan-range` (`KTrackRange` + `KEmitKv`),
;; merged with private write-set. Returns `#t` iff accounts `1..4` strictly conserve `INITIAL_SUM`.
(define-fn (mvcc-tx-audit-range! [tx : (Mut MvccTx)]
                                 [hist : (Mut SerHistory)]) -> bool
  (let ([vals : (Array i64 6) (array-repeat ABSENT_VAL 6)]
        [lo-b (encode-pos-key-bytes 1)]
        [hi-b (encode-pos-key-bytes 5)])
    (var [got-range? : bool #f])
    (var [r-lo : Bytes (bytes-empty)])
    (var [r-hi : Bytes (bytes-empty)])
    (let-view ([isnap (field tx idx-snapshot)])
      (handle
        (kbtree-scan-range isnap lo-b hi-b)
        [(KTrackRange lo hi)
         (set! got-range? #t)
         (set! r-lo (bytes-clone lo))
         (set! r-hi (bytes-clone hi))]
        [(KEmitKv _kb rowid vref)
         (when (and (>= rowid 1) (<= rowid 5))
           (array-set! vals (sext u64 rowid) (decode-i64-bytes vref)))]))
    (when got-range?
      (let-view #:mut ([rrs (field tx read-ranges)])
        (vec-push! rrs (MvccKRange r-lo r-hi))))
    ;; Overlay private writes in order
    (let-view ([ws (field tx writes)])
      (let-view ([(s n) (vec-slice ws)])
        (for-index ([i n])
          (let-view ([w (slice-at s i)])
            (let ([k (field w key)])
              (when (and (>= k 1) (<= k 5))
                (array-set! vals (sext u64 k)
                            (if (field w deleted?) ABSENT_VAL (field w val)))))))))
    ;; Record every scanned key `1..5` into `SerHistory`
    (for-index ([k 5])
      (let ([key (+ (zext i64 k) 1)])
        (ser-tx-read! hist (field tx ser-tx-id) key (array-ref vals (+ k 1)))))
    ;; Verify strict conservation of total money across accounts 1..4
    (let ([s (+ (+ (array-ref vals 1) (array-ref vals 2))
                (+ (array-ref vals 3) (array-ref vals 4)))])
      (and (= s INITIAL_SUM)
           (>= (array-ref vals 1) 0)
           (>= (array-ref vals 2) 0)
           (>= (array-ref vals 3) 0)
           (>= (array-ref vals 4) 0)))))

;; Serializable Snapshot Isolation (SSI) validation & atomic CoW B+Tree + KB+Tree publication.
;; Returns: 1 = committed, 0 = SSI conflict (aborted), -1 = tree invariant error.
(define-fn (mvcc-tx-commit! [eng : (Mut MvccEngine)]
                            [tx : (Mut MvccTx)]
                            [hist : (Mut SerHistory)]
                            [ts : u64]
                            [cid : u64]) -> i32
  (let ([wlen (let-view ([ws (field tx writes)]) (vec-len ws))])
    (if (= wlen 0)
        ;; Read-only transaction: snapshot at `start-t` is inherently strictly serializable!
        (begin
          (ser-tx-commit! hist (field tx ser-tx-id) ts)
          (set-field! eng total-commits (+ (field eng total-commits) 1))
          (set-field! tx active? #f)
          (dst-log-event! (* ts 1000000) cid "COMMIT" (zext i64 (field tx ser-tx-id)) 0)
          1)
        ;; Read-write transaction: check point reads, KB+Tree range scans, AND write-write conflicts!
        (let ([sver (field tx snap-ver)])
          (var [conflict? : bool #f])
          (var [range-hit? : bool #f])

          ;; 1. Point-read SSI validation via real `btree-key-modified-since?`
          (let-view ([rks (field tx read-keys)]
                     [snap (field tx snapshot)]
                     [cur (field eng root)])
            (let-view ([(s n) (vec-slice rks)])
              (loop ([i : u64 0]) #:invariant (<= i n)
                (when (and (not conflict?) (< i n))
                  (let ([k (slice-ref s i)])
                    (when (btree-key-modified-since? snap cur sver k)
                      (set! conflict? #t)))
                  (recur (+! i 1))))))

          ;; 2. Range-scan SSI validation via real `kbtree-range-modified-since?`
          (unless conflict?
            (let-view ([rrs (field tx read-ranges)]
                       [isnap (field tx idx-snapshot)]
                       [icur (field eng idx-root)])
              (let-view ([(s n) (vec-slice rrs)])
                (loop ([i : u64 0]) #:invariant (<= i n)
                  (when (and (not conflict?) (< i n))
                    (let-view ([rr (slice-at s i)])
                      (when (kbtree-range-modified-since? isnap icur sver (field rr lo) (field rr hi))
                        (set! conflict? #t)
                        (set! range-hit? #t)))
                    (recur (+! i 1)))))))

          ;; 3. Write-write SSI validation via real `btree-key-modified-since?`
          (unless conflict?
            (let-view ([ws (field tx writes)]
                       [snap (field tx snapshot)]
                       [cur (field eng root)])
              (let-view ([(s n) (vec-slice ws)])
                (loop ([i : u64 0]) #:invariant (<= i n)
                  (when (and (not conflict?) (< i n))
                    (let ([k (let-view ([w (slice-at s i)]) (field w key))])
                      (when (btree-key-modified-since? snap cur sver k)
                        (set! conflict? #t)))
                    (recur (+! i 1)))))))

          (if conflict?
              (begin
                (ser-tx-abort! hist (field tx ser-tx-id))
                (set-field! eng total-conflicts (+ (field eng total-conflicts) 1))
                (when range-hit?
                  (set-field! eng range-conflicts (+ (field eng range-conflicts) 1)))
                (set-field! tx active? #f)
                (dst-log-event! (* ts 1000000) cid "CONFLICT" (zext i64 (field tx ser-tx-id)) (if range-hit? 1 0))
                0)
              (let ([new-ver (+ (field eng commit-seq) 1)])
                (var [next-root : (Shared BNode)  (shared-clone (field eng root))])
                (var [next-idx  : (Shared KBNode) (shared-clone (field eng idx-root))])
                (let-view ([ws (field tx writes)])
                  (let-view ([(s n) (vec-slice ws)])
                    (for-index ([i n])
                      (let-view ([w (slice-at s i)])
                        (let ([k  (field w key)]
                              [v  (field w val)]
                              [d  (field w deleted?)]
                              [kb (encode-pos-key-bytes (field w key))])
                          (if d
                              (begin
                                (set! next-root (btree-delete next-root k new-ver))
                                (set! next-idx  (kbtree-delete next-idx kb new-ver))
                                (set-field! eng saw-delete? #t))
                              (begin
                                (when (and (= k AUX_KEY) (field eng saw-delete?))
                                  (set-field! eng saw-reinsert? #t))
                                (set! next-root (btree-put next-root k (encode-i64-bytes v) new-ver))
                                (set! next-idx  (kbtree-put next-idx kb k (encode-i64-bytes v) new-ver)))))))))
                (let ([inv-ok (and (btree-verify-invariants next-root)
                                   (kbtree-verify-invariants next-idx))])
                  (set-field! eng root next-root)
                  (set-field! eng idx-root next-idx)
                  (set-field! eng commit-seq new-ver)
                  (set-field! eng total-commits (+ (field eng total-commits) 1))
                  (ser-tx-commit! hist (field tx ser-tx-id) ts)
                  (set-field! tx active? #f)
                  (dst-log-event! (* ts 1000000) cid "COMMIT" (zext i64 (field tx ser-tx-id)) (zext i64 new-ver))
                  (if inv-ok 1 -1))))))))

(define-dst (dst-mvcc-ssi-strict-serializability [t : (Mut Tape)])
  (dst-reg-sometimes! "mvcc-tx-committed")
  (dst-reg-sometimes! "mvcc-ssi-conflict")
  (dst-reg-sometimes! "mvcc-range-scan-conflict")
  (dst-reg-sometimes! "mvcc-explicit-abort")
  (dst-reg-sometimes! "mvcc-delete-and-reinsert")

  (var [eng  : MvccEngine (mvcc-engine-init)])
  (var [hist : SerHistory (ser-history-new ABSENT_VAL)])
  (for-index ([i 4])
    (ser-set-initial! hist (+ (zext i64 i) 1) INITIAL_BAL))

  (var [clients : (Vec MvccTx) (vec-with-cap #:types (MvccTx) 4)])
  (for-index ([_i 4])
    (vec-push! clients (mvcc-tx-empty)))

  (var [clock     : u64 1])
  (var [all-ok?   : bool #t])
  (var [audit-ok? : bool #t])
  (var [btree-ok? : bool #t])

  ;; Interleaved 4-client workload (span-grouped for ddmin shrinking!)
  (loop ([step : u64 0]) #:invariant (<= step 44)
    (when (and (< step 44) all-ok? (not (tape-is-overrun? t)))
      (let ([span (prop-span-begin! t)]
            [cid  (prop-range-u64 t 0 3)]
            [act  (prop-choice t 10)]
            [k1   (prop-range-i64 t 1 4)]
            [k2   (prop-range-i64 t 1 4)]
            [amt  (prop-range-i64 t 1 35)]
            [auxv (prop-range-i64 t 1 500)])
        (prop-span-end! t span)
        (let ([is-active
               (let-view ([(s n) (vec-slice clients)])
                 (if (< cid n)
                     (let-view ([tx (slice-at s cid)]) (field tx active?))
                     #f))])
          (if (not is-active)
              ;; Begin a new snapshot transaction on client `cid`
              (begin
                (set! clock (+ clock 1))
                (let ([new-tx (mvcc-tx-begin! eng hist clock)])
                  (dst-log-event! (* clock 1000000) cid "BEGIN" (zext i64 (field new-tx ser-tx-id)) (zext i64 (field new-tx snap-ver)))
                  (let ([_old (vec-replace! clients cid new-tx)])
                    (void))))
              ;; Drive an interleaved step on active transaction `cid`
              (let-view ([(s n) (vec-mut-slice clients)])
                (when (< cid n)
                  (let-view #:mut ([tx (slice-at s cid)])
                    (cond
                      ;; Step A (20%): Complete pending 2-phase transfer OR start phase-1 reads
                      [(< act 2)
                       (if (field tx pending-xfer?)
                           (let ([src (field tx xfer-src)]
                                 [dst (field tx xfer-dst)]
                                 [sb  (field tx xfer-src-bal)]
                                 [db  (field tx xfer-dst-bal)])
                             (set-field! tx pending-xfer? #f)
                             (when (and (!= src dst) (>= sb amt))
                               (mvcc-tx-write! tx hist src (- sb amt) #f)
                               (mvcc-tx-write! tx hist dst (+ db amt) #f)))
                           (let ([dst (if (= k1 k2) (+ (rem k1 4) 1) k2)])
                             (let ([v1 (mvcc-tx-get! tx hist k1)]
                                   [v2 (mvcc-tx-get! tx hist dst)])
                               (when (and (field v1 found?) (field v2 found?))
                                 (set-field! tx pending-xfer? #t)
                                 (set-field! tx xfer-src k1)
                                 (set-field! tx xfer-dst dst)
                                 (set-field! tx xfer-src-bal (field v1 val))
                                 (set-field! tx xfer-dst-bal (field v2 val))))))]
                      ;; Step B (20%): Single-step read+transfer (only if no 2-phase transfer in progress on this client)
                      [(< act 4)
                       (unless (field tx pending-xfer?)
                         (let ([dst (if (= k1 k2) (+ (rem k1 4) 1) k2)])
                           (let ([v1 (mvcc-tx-get! tx hist k1)]
                                 [v2 (mvcc-tx-get! tx hist dst)])
                             (when (and (field v1 found?) (field v2 found?) (>= (field v1 val) amt))
                               (mvcc-tx-write! tx hist k1 (- (field v1 val) amt) #f)
                               (mvcc-tx-write! tx hist dst (+ (field v2 val) amt) #f)))))]
                      ;; Step C (10%): Secondary KB+Tree range audit (`KTrackRange` + conservation check)
                      [(= act 4)
                       (unless (mvcc-tx-audit-range! tx hist)
                         (set! audit-ok? #f))
                       ;; Write AUX_KEY after range audit so overlapping commits test `kbtree-range-modified-since?`!
                       (when (= (rem auxv 2) 0)
                         (mvcc-tx-write! tx hist AUX_KEY auxv #f))]
                      ;; Step D (10%): Auxiliary key 5 read + upsert / delete (exercises `btree-delete` SSI!)
                      [(= act 5)
                       (let ([cur5 (mvcc-tx-get! tx hist AUX_KEY)])
                         (if (field cur5 found?)
                             (mvcc-tx-write! tx hist AUX_KEY ABSENT_VAL #t)
                             (mvcc-tx-write! tx hist AUX_KEY auxv #f)))]
                      ;; Step E (30%): Attempt SSI commit!
                      [(< act 9)
                       (set! clock (+ clock 1))
                       (let ([rc (mvcc-tx-commit! eng tx hist clock cid)])
                         (when (< rc 0)
                           (set! btree-ok? #f)))]
                      ;; Step F (10%): Explicit abort!
                      [else
                       (ser-tx-abort! hist (field tx ser-tx-id))
                       (set-field! eng explicit-aborts (+ (field eng explicit-aborts) 1))
                       (set-field! tx active? #f)
                       (dst-log-event! (* clock 1000000) cid "ABORT" (zext i64 (field tx ser-tx-id)) 0)]))))))

        ;; Emit protocol coverage state hash & watermarks
        (var [active-mask : u64 0])
        (for-index ([c 4])
          (let ([a (let-view ([(s n) (vec-slice clients)])
                     (if (< c n) (let-view ([tx (slice-at s c)]) (field tx active?)) #f))])
            (when a (set! active-mask (bitor active-mask (shl (zext u64 1) c))))))
        (let ([sh (bitor active-mask
                         (bitor (shl (min (field eng total-commits) 7) 4)
                                (bitor (shl (min (field eng total-conflicts) 7) 7)
                                       (shl (min (field eng range-conflicts) 3) 10))))])
          (dst-state! 2 sh)
          (dst-maximize! 10 (field eng total-commits))
          (dst-maximize! 11 (field eng total-conflicts))
          (dst-maximize! 12 (field eng range-conflicts)))

        (unless (and audit-ok? btree-ok?)
          (set! all-ok? #f))
        (recur (+! step 1)))))

  ;; Cleanly finalize remaining active transactions
  (let-view ([(s n) (vec-mut-slice clients)])
    (for-index ([c n])
      (let-view #:mut ([tx (slice-at s c)])
        (when (field tx active?)
          (if (= (rem c 2) 0)
              (begin
                (set! clock (+ clock 1))
                (let ([rc (mvcc-tx-commit! eng tx hist clock c)])
                  (when (< rc 0)
                    (set! btree-ok? #f))))
              (begin
                (ser-tx-abort! hist (field tx ser-tx-id))
                (set-field! eng explicit-aborts (+ (field eng explicit-aborts) 1))
                (set-field! tx active? #f)))))))

  ;; Read exact final DB state from committed CoW B+Tree root
  (var [final-kvs : (Vec SerKv) (vec-with-cap #:types (SerKv) 5)])
  (var [final-sum : i64 0])
  (for-index ([i 5])
    (let* ([k (+ (zext i64 i) 1)]
           [got (let-view ([r (field eng root)]) (btree-get-untracked r k))]
           [v   (match got
                  [(NoBytes) ABSENT_VAL]
                  [(SomeBytes bs) (decode-i64-bytes bs)])])
      (vec-push! final-kvs (SerKv k v))
      (when (<= k ACCT_COUNT)
        (set! final-sum (+ final-sum v)))))

  ;; Verify strict serializability + exact final state match via `bedrock/std/oracle`!
  (let ([ser-res (ser-check-strict-final hist final-kvs 200000)]
        [final-tree-ok (and (let-view ([r (field eng root)]) (btree-verify-invariants r))
                            (let-view ([kr (field eng idx-root)]) (kbtree-verify-invariants kr)))])
    (let ([ok-ser   (dst-check-always! (= (field ser-res status) SER_OK) "mvcc-strict-serializability")]
          [ok-cons  (dst-check-always! (and audit-ok? (= final-sum INITIAL_SUM)) "mvcc-money-conservation")]
          [ok-btree (dst-check-always! (and btree-ok? final-tree-ok) "mvcc-btree-invariants")])
      ;; Antithesis vacuity guards
      (dst-mark-sometimes! (> (field eng total-commits) 0) "mvcc-tx-committed")
      (dst-mark-sometimes! (> (field eng total-conflicts) 0) "mvcc-ssi-conflict")
      (dst-mark-sometimes! (> (field eng range-conflicts) 0) "mvcc-range-scan-conflict")
      (dst-mark-sometimes! (> (field eng explicit-aborts) 0) "mvcc-explicit-abort")
      (dst-mark-sometimes! (and (field eng saw-delete?) (field eng saw-reinsert?)) "mvcc-delete-and-reinsert")
      (and all-ok? ok-ser ok-cons ok-btree))))

;; ============================================================================
;; Part 2: Real CoW 4 KiB Dual-Meta + B+Tree Power-Loss Durability DST
;;         over `with-sim-disk-fs` (`SimDisk`) & `LinHistory` (`lin-check-kv`)
;; ============================================================================

(define-const COW_CRASH_NONE           : u64 0)
(define-const COW_CRASH_BEFORE_DATA_FS : u64 1)
(define-const COW_CRASH_BEFORE_META_FS : u64 2)

(define-struct CowFsMetaOpt #:layout c
  [valid?       : bool]
  [txid         : u64]
  [root-pid     : u64]
  [root-txid    : u64]
  [row-count    : u64]
  [next-page-id : u64])

(define-struct CowKvPair #:layout c
  [key : i64]
  [val : i64]
  [ver : u64])

(define-struct CowRecoverOut
  [ok?           : bool]
  [txid          : u64]
  [root-pid      : u64]
  [next-page-id  : u64]
  [active-slot   : u64]
  [root          : (Shared BNode)]
  [btree-intact? : bool]
  [vals          : (Array i64 10)]
  [present       : (Array bool 10)])

;; Write an entire `Bytes` buffer via `FsPwrite`. Returns `#t` iff every byte wrote cleanly.
(define-fn (cow-fs-pwrite-all! [fd : i32] [buf : (Ref Bytes)] [off : u64]) -> bool
  #:effects (FsPwrite)
  (let ([n (bytes-len buf)])
    (if (= n 0)
        #t
        (let ([w (bytes-with-slice #:types (i64) buf
                   (lambda ([s : (Ref (Slice u8 sn))] [sn : u64])
                     (perform FsPwrite fd s sn off)))])
          (and (>= w 0) (= (zext u64 w) n))))))

;; Read one exact 4 KiB page at `pid * 4096` via `FsPread`.
(define-fn (cow-fs-pread-page [fd : i32] [pid : u64]) -> Bytes
  #:effects (FsPread Corrupt)
  (let ([buf (bytes-zeroed 4096)])
    (let ([r (bytes-with-mut-slice #:types (i64) buf
               (lambda ([ms : (Mut (Slice u8 bn))] [bn : u64])
                 (perform FsPread fd ms bn (* pid 4096))))])
      (when (!= r 4096)
        (perform Corrupt))
      buf)))

;; Write a payload as a chain of CRC32-verified 4 KiB `"LMCP"` CoW frames starting at
;; fresh `next-pid`, returning the first `pid` (or `0` on I/O error).
(define-fn (cow-fs-write-chain! [fd : i32]
                                [next-pid : (Mut u64)]
                                [page-type : u8]
                                [txid : u64]
                                [payload : (Ref Bytes)]) -> u64
  #:effects (FsPwrite)
  (let* ([plen  (bytes-len payload)]
         [np    (cow-frame-pages-needed plen)]
         [first (deref next-pid)])
    (mut-set! next-pid (+ first np))
    (var [ok? : bool #t])
    (loop ([i : u64 0]) #:invariant (<= i np)
      (when (and ok? (< i np))
        (let* ([pid   (+ first i)]
               [off   (* i 4064)]
               [rem   (if (<= off plen) (- plen off) 0)]
               [chunk (if (<= rem 4064) rem 4064)]
               [next  (if (< (+ i 1) np) (+ pid 1) 0)]
               [pt    (if (= i 0) page-type (COW_PT_OVERFLOW))]
               [frame (cow-frame-pack-page pt txid next payload off chunk)])
          (unless (cow-fs-pwrite-all! fd frame (* pid 4096))
            (set! ok? #f)))
        (recur (+! i 1))))
    (if ok? first 0)))

;; Read & CRC32-verify a `"LMCP"` CoW frame chain from `SimDisk`, returning `(page-type, payload)`.
(define-struct CowChainRead
  [page-type : u8]
  [payload   : Bytes])

(define-fn (cow-fs-read-chain [fd : i32]
                              [raw-pid : u64]
                              [expected-txid : u64]) -> CowChainRead
  #:effects (FsPread Corrupt)
  (let* ([pid0 (cow-node-pid raw-pid)]
         [p0   (cow-fs-pread-page fd pid0)]
         [h0   (cow-frame-parse-header p0)]
         [pt   (field h0 page-type)])
    (when (!= (field h0 txid) expected-txid)
      (perform Corrupt))
    (var [payload : Bytes (bytes-with-cap 4096)])
    (cow-frame-append-payload! payload p0 h0)
    (loop ([npid : u64 (field h0 next-pid)] [hops : u64 0]) #:invariant (<= hops 64)
      (when (> npid 0)
        (when (>= hops 64)
          (perform Corrupt))
        (let* ([op  (cow-fs-pread-page fd npid)]
               [oh  (cow-frame-parse-header op)])
          (when (or (!= (field oh page-type) (COW_PT_OVERFLOW))
                    (!= (field oh txid) expected-txid))
            (perform Corrupt))
          (cow-frame-append-payload! payload op oh)
          (recur (field oh next-pid) (+! hops 1)))))
    (CowChainRead pt payload)))

;; Recursively read, CRC32-verify, and collect every `(key, val, ver)` from an on-disk
;; CoW B+Tree rooted at `(pid, txid)`! Performs `Corrupt` on any bad CRC, bad txid,
;; broken overflow link, or unsorted key violation.
(define-fn (cow-fs-collect-subtree! [fd : i32]
                                    [pid : u64]
                                    [expected-txid : u64]
                                    [depth : u64]
                                    [out : (Mut (Vec CowKvPair))]) -> Unit
  #:effects (FsPread Corrupt)
  (when (> depth 16)
    (perform Corrupt))
  (let* ([ch (cow-fs-read-chain fd pid expected-txid)]
         [pt (field ch page-type)])
    (cond
      [(= pt (COW_PT_BLEAF))
       (let* ([lf  (cow-bleaf-decode (field ch payload))]
              [cnt (field lf count)])
         (when (> cnt 64)
           (perform Corrupt))
         (let ([plen (bytes-len (field lf payload))])
           (for-index ([i cnt])
             (when (< i 64)
               (let* ([k    (array-ref (field lf keys) i)]
                      [off  (zext u64 (array-ref (field lf val-offs) i))]
                      [vlen (zext u64 (array-ref (field lf val-lens) i))]
                      [ver  (array-ref (field lf vers) i)])
                 (when (or (> off plen) (> vlen (- plen off)) (< vlen 8))
                   (perform Corrupt))
                 (let ([v (bytes-with-slice #:types (i64) (field lf payload)
                            (lambda ([s : (Ref (Slice u8 sn))] [sn : u64])
                              (if (and (<= off sn) (<= 8 (- sn off)))
                                  (load-be i64 s off)
                                  0)))])
                   (vec-push! out (CowKvPair k v ver))))))))]
      [(= pt (COW_PT_BINTERNAL))
       (let* ([in  (cow-binternal-decode (field ch payload))]
              [cnt (field in count)])
         (when (or (< cnt 2) (> cnt 32))
           (perform Corrupt))
         (for-index ([i cnt])
           (when (< i 32)
             (let ([cpid  (array-ref (field in child-pids) i)]
                   [ctxid (array-ref (field in child-txids) i)])
               (cow-fs-collect-subtree! fd cpid ctxid (+ depth 1) out)))))]
      [else
       (perform Corrupt)])))

;; Direct cold point lookup on `SimDisk` (descending `"LMCP"` CoW pages via `FsPread` + CRC32).
(define-fn (cow-fs-point-lookup [fd : i32]
                                [pid : u64]
                                [expected-txid : u64]
                                [target-k : i64]
                                [depth : u64]) -> MvccOptVal
  #:effects (FsPread Corrupt)
  (when (> depth 16)
    (perform Corrupt))
  (let* ([ch (cow-fs-read-chain fd pid expected-txid)]
         [pt (field ch page-type)])
    (cond
      [(= pt (COW_PT_BLEAF))
       (let* ([lf   (cow-bleaf-decode (field ch payload))]
              [cnt  (field lf count)]
              [plen (bytes-len (field lf payload))])
         (when (> cnt 64)
           (perform Corrupt))
         (loop ([i : u64 0]) #:invariant (<= i cnt)
           (if (and (< i cnt) (< i 64))
               (if (= (array-ref (field lf keys) i) target-k)
                   (let* ([off  (zext u64 (array-ref (field lf val-offs) i))]
                          [vlen (zext u64 (array-ref (field lf val-lens) i))])
                     (when (or (> off plen) (> vlen (- plen off)) (< vlen 8))
                       (perform Corrupt))
                     (let ([v (bytes-with-slice #:types (i64) (field lf payload)
                                (lambda ([s : (Ref (Slice u8 sn))] [sn : u64])
                                  (if (and (<= off sn) (<= 8 (- sn off)))
                                      (load-be i64 s off)
                                      0)))])
                       (MvccOptVal #t v)))
                   (recur (+! i 1)))
               (MvccOptVal #f 0))))]
      [(= pt (COW_PT_BINTERNAL))
       (let* ([in  (cow-binternal-decode (field ch payload))]
              [cnt (field in count)])
         (when (or (< cnt 2) (> cnt 32))
           (perform Corrupt))
         ;; Find child `c` where `sep-keys[0..c-1] <= target-k < sep-keys[c]`
         (let ([child-i
                (loop ([i : u64 0]) #:invariant (<= i (- cnt 1))
                  (if (and (< i (- cnt 1)) (< i 31))
                      (if (< target-k (array-ref (field in sep-keys) i))
                          i
                          (recur (+! i 1)))
                      (- cnt 1)))])
           (if (< child-i 32)
               (cow-fs-point-lookup fd
                                    (array-ref (field in child-pids) child-i)
                                    (array-ref (field in child-txids) child-i)
                                    target-k
                                    (+ depth 1))
               (perform Corrupt))))]
      [else
       (perform Corrupt)])))

(define-fn (cow-fs-read-meta-slot [fd : i32] [slot : u64]) -> CowFsMetaOpt
  #:effects (FsPread)
  (handle
    (let* ([page (cow-fs-pread-page fd slot)]
           [hdr  (cow-meta-decode page)])
      (CowFsMetaOpt #t
                    (field hdr txid)
                    (field hdr catalog-pid)
                    (field hdr catalog-txid)
                    (field hdr next-rowid)
                    (field hdr next-page-id)))
    [(Corrupt) (CowFsMetaOpt #f 0 0 0 0 2)]))

;; Cold-boot recovery from `SimDisk`: checks Dual-Meta slots 0 & 1, selects the
;; highest valid CRC32 `txid`, recursively CRC32-verifies EVERY reachable `"LMCP"`
;; CoW page, checks exact key ordering & row count, rebuilds the resident CoW B+Tree,
;; and reads keys `1..10`!
(define-fn (cow-fs-recover-and-verify [fd : i32]) -> CowRecoverOut
  #:effects (FsPread)
  (let ([s0 (cow-fs-read-meta-slot fd 0)]
        [s1 (cow-fs-read-meta-slot fd 1)])
    (var [has-valid? : bool #f])
    (var [best-slot  : u64 0])
    (var [best       : CowFsMetaOpt (CowFsMetaOpt #f 0 0 0 0 2)])
    (cond
      [(and (field s0 valid?) (field s1 valid?))
       (set! has-valid? #t)
       (if (> (field s1 txid) (field s0 txid))
           (begin (set! best-slot 1) (set! best s1))
           (begin (set! best-slot 0) (set! best s0)))]
      [(field s0 valid?)
       (set! has-valid? #t)
       (set! best-slot 0)
       (set! best s0)]
      [(field s1 valid?)
       (set! has-valid? #t)
       (set! best-slot 1)
       (set! best s1)]
      [else (void)])

    (let ([vals : (Array i64 10) (array-repeat 0 10)]
          [pres : (Array bool 10) (array-repeat #f 10)])
      (if (not has-valid?)
          (CowRecoverOut #f 0 0 2 best-slot (btree-empty) #f vals pres)
          (let ([btxid (field best txid)]
                [rpid  (field best root-pid)]
                [rtxid (field best root-txid)]
                [rcnt  (field best row-count)]
                [bnext (field best next-page-id)])
            (var [kvs : (Vec CowKvPair) (vec-new #:types (CowKvPair))])
            (let ([collected?
                   (handle
                     (begin
                       (cow-fs-collect-subtree! fd rpid rtxid 0 kvs)
                       #t)
                     [(Corrupt) #f])])
              (if (or (not collected?) (!= (vec-len kvs) rcnt))
                  (CowRecoverOut #t btxid rpid bnext best-slot (btree-empty) #f vals pres)
                  (begin
                    (var [rebuilt  : (Shared BNode) (btree-empty)])
                    (var [sorted?  : bool #t])
                    (var [has-prev : bool #f])
                    (var [prev-k   : i64 0])
                    (let-view ([(ks kn) (vec-slice kvs)])
                      (for-index ([i kn])
                        (let-view ([kv (slice-at ks i)])
                          (let ([k (field kv key)]
                                [v (field kv val)]
                                [ver (field kv ver)])
                            (when (and has-prev (<= k prev-k))
                              (set! sorted? #f))
                            (set! has-prev #t)
                            (set! prev-k k)
                            (set! rebuilt (btree-put rebuilt k (encode-i64-padded-512 v) ver))
                            (when (and (>= k 1) (<= k 10))
                              (let ([idx (sext u64 (- k 1))])
                                (array-set! pres idx #t)
                                (array-set! vals idx v)))))))
                    (let ([intact? (and sorted? (btree-verify-invariants rebuilt))])
                      (CowRecoverOut #t btxid rpid bnext best-slot rebuilt intact? vals pres))))))))))

(define-struct CowWriteStepRes
  [status       : i32]   ;; 0 = durable commit, 1 = clean rollback (meta untouched), 2 = indeterminate (crash before meta fsync)
  [new-txid     : u64]
  [new-slot     : u64]
  [new-root-pid : u64]
  [new-next-pid : u64]
  [new-root     : (Shared BNode)])

(define-fn (cow-fs-do-write-step! [fd : i32]
                                  [cur-root : (Ref (Shared BNode))]
                                  [cur-txid : u64]
                                  [active-slot : u64]
                                  [cur-root-pid : u64]
                                  [start-next-pid : u64]
                                  [key : i64]
                                  [val : i64]
                                  [is-delete? : bool]
                                  [crash-mode : u64]) -> CowWriteStepRes
  #:effects (FsPwrite FsFsync)
  (var [npid    : u64 start-next-pid])
  (var [io-err? : bool #f])
  (let ([new-txid (+ cur-txid 1)])
    ;; 1. Apply CoW B+Tree mutation in memory (produces a brand-new immutable CoW tree!)
    (let ([mutated
           (if is-delete?
               (btree-delete cur-root key new-txid)
               (btree-put cur-root key (encode-i64-padded-512 val) new-txid))])
      ;; 2. Flush all dirty CoW nodes to fresh `pid >= start-next-pid` pages (`FsPwrite`)
      (let ([flushed
             (handle
               (btree-flush-dirty mutated new-txid)
               [(StoreBPage pt enc)
                (let ([p (cow-fs-write-chain! fd npid pt new-txid enc)])
                  (when (= p 0) (set! io-err? #t))
                  p)])])
        (cond
          ;; I/O error before touching either meta slot -> clean rollback!
          [io-err?
           (CowWriteStepRes 1 cur-txid active-slot cur-root-pid start-next-pid (shared-clone cur-root))]
          ;; Simulated power loss mid-data-flush (BEFORE Barrier 1 fsync & meta write)
          [(= crash-mode COW_CRASH_BEFORE_DATA_FS)
           (CowWriteStepRes 1 cur-txid active-slot cur-root-pid npid (shared-clone cur-root))]
          [else
           ;; Barrier 1: `FsFsync` all newly written CoW data pages!
           (if (< (perform FsFsync fd) 0)
               (CowWriteStepRes 1 cur-txid active-slot cur-root-pid start-next-pid (shared-clone cur-root))
               ;; Write new CRC32-verified Dual-Meta header into the ALTERNATE meta slot!
               (let* ([next-slot (if (= active-slot 0) 1 0)]
                      [rpid      (btree-disk-pid flushed)]
                      [rcnt      (btree-count mutated)]
                      [hdr       (CowMetaHdr new-txid cur-txid rpid new-txid 0 0 npid rcnt 1 1 new-txid (bytes-empty))]
                      [meta-pg   (cow-meta-encode hdr)]
                      [wrote-m?  (cow-fs-pwrite-all! fd meta-pg (* next-slot 4096))])
                 (if (or (not wrote-m?) (= crash-mode COW_CRASH_BEFORE_META_FS))
                     ;; Meta slot write is un-fsynced (or failed mid-write) -> INDETERMINATE across power loss!
                     (CowWriteStepRes 2 cur-txid active-slot cur-root-pid npid (shared-clone cur-root))
                     ;; Barrier 2: `FsFsync` alternate Dual-Meta slot -> commit is 100% durable!
                     (if (< (perform FsFsync fd) 0)
                         (CowWriteStepRes 2 cur-txid active-slot cur-root-pid npid (shared-clone cur-root))
                         (CowWriteStepRes 0 new-txid next-slot rpid npid mutated)))))])))))

(define-dst (dst-cow-simdisk-power-loss-recovery [t : (Mut Tape)])
  (dst-reg-sometimes! "cow-durable-commit")
  (dst-reg-sometimes! "cow-torn-write-recovered")
  (dst-reg-sometimes! "cow-dropped-write-recovered")
  (dst-reg-sometimes! "cow-post-crash-progress")

  ;; Swarm-varied `SimDisk` with guaranteed tearing potential so 512B torn writes occur regularly!
  (let* ([sp       (swarm-from-tape t)]
         [io-fail? (swarm-bit? sp SWARM_BIT_IO_FAIL)]
         [tpct     (max (field sp tear-pct) 55)]
         [dfaults  (SimDiskFaults (if io-fail? 4 0) (if io-fail? 4 0) tpct 30)])
    (var [disk : SimDisk (sim-disk-new dfaults)])
    (var [lin  : LinHistory (lin-history-new)])

    ;; 1. Bootstrap empty CoW database on `SimDisk` via `with-sim-disk-fs` (Pages 0, 1, 2)
    (var [cur-txid        : u64 1])
    (var [last-durable-tx : u64 1])
    (var [active-slot     : u64 0])
    (var [cur-root-pid    : u64 2])
    (var [next-pid        : u64 3])
    (var [cur-root        : (Shared BNode) (btree-empty)])
    (var [all-ok?         : bool #t])
    (var [clock           : u64 1])
    (var [durable-commits : u64 0])
    (var [crashes-done    : u64 0])
    (var [post-crash-coms : u64 0])

    ;; Temporarily disable write/fsync errors during clean bootstrap
    (sim-disk-set-faults! disk (SimDiskFaults 0 0 tpct 30))
    (let ([boot-ok
           (with-sim-disk-fs disk t
             (let ([fd (let-view ([(p pn) (slice-lit "test.cow")]) (perform FsOpen p pn))])
               (var [bp : u64 2])
               (let* ([empty-flushed
                       (handle
                         (btree-flush-dirty (btree-empty) 1)
                         [(StoreBPage pt enc)
                          (cow-fs-write-chain! fd bp pt 1 enc)])]
                      [rpid  (btree-disk-pid empty-flushed)]
                      [hdr   (CowMetaHdr 1 0 rpid 1 0 0 bp 0 1 1 1 (bytes-empty))]
                      [mpage (cow-meta-encode hdr)]
                      [w0    (cow-fs-pwrite-all! fd mpage 0)]
                      [w1    (cow-fs-pwrite-all! fd mpage 4096)]
                      [fs    (perform FsFsync fd)]
                      [_cl   (perform FsClose fd)])
                 (set! cur-root-pid rpid)
                 (set! next-pid bp)
                 (and w0 w1 (= fs 0)))))])
      (unless (dst-check-always! boot-ok "cow-bootstrap-ok")
        (set! all-ok? #f)))
    ;; Re-enable full swarm fault profile!
    (sim-disk-set-faults! disk dfaults)

    ;; 2. Interleaved CoW commits, cold on-disk reads, and sudden `sim-disk-crash!` power losses!
    (loop ([step : u64 0]) #:invariant (<= step 30)
      (when (and (< step 30) all-ok? (not (tape-is-overrun? t)))
        (let ([span (prop-span-begin! t)]
              [op   (prop-choice t 10)]
              [k    (prop-range-i64 t 1 10)]
              [v    (prop-range-i64 t 1 1000)]
              [cm   (prop-choice t 10)])
          (prop-span-end! t span)
          (cond
            ;; Cold point read directly from `SimDisk` via `"LMCP"` CoW pages + CRC32 (20%)
            [(< op 2)
             (let ([inv-t clock])
               (set! clock (+ clock 1))
               (var [r-found?   : bool #f])
               (var [r-val      : i64 0])
               (var [r-corrupt? : bool #f])
               (with-sim-disk-fs disk t
                 (let ([fd (let-view ([(p pn) (slice-lit "test.cow")]) (perform FsOpen p pn))])
                   (let ([got
                          (handle
                            (cow-fs-point-lookup fd cur-root-pid cur-txid k 0)
                            [(Corrupt)
                             (set! r-corrupt? #t)
                             (MvccOptVal #f 0)])])
                     (set! r-found? (field got found?))
                     (set! r-val (field got val)))
                   (let ([_cl (perform FsClose fd)]) (void))))
               (unless (dst-check-always! (not r-corrupt?) "cow-read-no-corrupt")
                 (set! all-ok? #f))
               (lin-record-read! lin 1 k r-found? r-val inv-t clock)
               (set! clock (+ clock 1)))]

            ;; CoW Put (60%) or CoW Delete (20%), with possible mid-flush or mid-meta power loss!
            [else
             (let* ([is-del?    (>= op 8)]
                    [crash-mode (cond
                                  [(< cm 2) COW_CRASH_BEFORE_DATA_FS]
                                  [(< cm 5) COW_CRASH_BEFORE_META_FS]
                                  [else     COW_CRASH_NONE])]
                    [inv-t      clock])
               (set! clock (+ clock 1))
               (let ([wres
                      (with-sim-disk-fs disk t
                        (let ([fd (let-view ([(p pn) (slice-lit "test.cow")]) (perform FsOpen p pn))])
                          (let ([r (cow-fs-do-write-step! fd cur-root cur-txid active-slot cur-root-pid next-pid
                                                          k v is-del? crash-mode)])
                            (let ([_cl (perform FsClose fd)]) (void))
                            r)))])
                 (let ([st (field wres status)])
                   (cond
                     ;; Durable commit succeeded!
                     [(= st 0)
                      (set! cur-txid (field wres new-txid))
                      (set! last-durable-tx (field wres new-txid))
                      (set! active-slot (field wres new-slot))
                      (set! cur-root-pid (field wres new-root-pid))
                      (set! next-pid (field wres new-next-pid))
                      (set! cur-root (let-view ([r (field wres new-root)]) (shared-clone r)))
                      (set! durable-commits (+ durable-commits 1))
                      (when (> crashes-done 0)
                        (set! post-crash-coms (+ post-crash-coms 1)))
                      (if is-del?
                          (lin-record-delete! lin 1 k inv-t clock)
                          (lin-record-write! lin 1 k v inv-t clock))
                      (set! clock (+ clock 1))
                      (dst-log-event! (* clock 1000000) 0 "COW_COMMIT" (zext i64 cur-txid) k)]

                     ;; Crash before data fsync OR clean I/O error rollback
                     [(= st 1)
                      (when (!= crash-mode COW_CRASH_NONE)
                        ;; Sudden power loss! Un-fsynced data pages may be torn or dropped.
                        (let ([_lost (sim-disk-crash! disk t)]) (void))
                        (set! crashes-done (+ crashes-done 1))
                        ;; Cold-boot recovery from `SimDisk`!
                        (let ([rec
                               (with-sim-disk-fs disk t
                                 (let ([fd (let-view ([(p pn) (slice-lit "test.cow")]) (perform FsOpen p pn))])
                                   (let ([r (cow-fs-recover-and-verify fd)])
                                     (let ([_cl (perform FsClose fd)]) (void))
                                     r)))])
                          (let ([ok-m (dst-check-always! (field rec ok?) "cow-dual-meta-valid-after-crash")]
                                [ok-d (dst-check-always! (>= (field rec txid) last-durable-tx)
                                                         "cow-no-durable-tx-lost")]
                                [ok-b (dst-check-always! (field rec btree-intact?)
                                                         "cow-recovered-btree-intact")])
                            (unless (and ok-m ok-d ok-b)
                              (set! all-ok? #f)))
                          (set! cur-txid (field rec txid))
                          (set! last-durable-tx (max last-durable-tx cur-txid))
                          (set! active-slot (field rec active-slot))
                          (set! cur-root-pid (field rec root-pid))
                          (set! next-pid (field rec next-page-id))
                          (set! cur-root (let-view ([r (field rec root)]) (shared-clone r)))
                          ;; Record post-crash reads into `LinHistory`!
                          (let ([r-inv clock])
                            (set! clock (+ clock 1))
                            (for-index ([i 10])
                              (lin-record-read! lin 2 (+ (zext i64 i) 1)
                                                (array-ref (field rec present) i)
                                                (array-ref (field rec vals) i)
                                                r-inv clock))
                            (set! clock (+ clock 1)))))]

                     ;; Crash before meta fsync (or meta fsync EIO): write is INDETERMINATE!
                     [else
                      (if is-del?
                          (lin-record-indeterminate! lin 1 LIN_OP_DELETE k 0 0 inv-t)
                          (lin-record-indeterminate! lin 1 LIN_OP_WRITE k v 0 inv-t))
                      (let ([_lost (sim-disk-crash! disk t)]) (void))
                      (set! crashes-done (+ crashes-done 1))
                      ;; Cold-boot recovery from `SimDisk`!
                      (let ([rec
                             (with-sim-disk-fs disk t
                               (let ([fd (let-view ([(p pn) (slice-lit "test.cow")]) (perform FsOpen p pn))])
                                 (let ([r (cow-fs-recover-and-verify fd)])
                                   (let ([_cl (perform FsClose fd)]) (void))
                                   r)))])
                        (let ([ok-m (dst-check-always! (field rec ok?) "cow-dual-meta-valid-after-crash")]
                              [ok-d (dst-check-always! (>= (field rec txid) last-durable-tx)
                                                       "cow-no-durable-tx-lost")]
                              [ok-b (dst-check-always! (field rec btree-intact?)
                                                       "cow-recovered-btree-intact")])
                          (unless (and ok-m ok-d ok-b)
                            (set! all-ok? #f)))
                        (set! cur-txid (field rec txid))
                        (set! last-durable-tx (max last-durable-tx cur-txid))
                        (set! active-slot (field rec active-slot))
                        (set! cur-root-pid (field rec root-pid))
                        (set! next-pid (field rec next-page-id))
                        (set! cur-root (let-view ([r (field rec root)]) (shared-clone r)))
                        ;; Record post-crash reads into `LinHistory`!
                        (let ([r-inv clock])
                          (set! clock (+ clock 1))
                          (for-index ([i 10])
                            (lin-record-read! lin 2 (+ (zext i64 i) 1)
                                              (array-ref (field rec present) i)
                                              (array-ref (field rec vals) i)
                                              r-inv clock))
                          (set! clock (+ clock 1))))]))))]))

          ;; Coverage guidance
          (let ([sh (bitor (min durable-commits 7)
                           (bitor (shl (min crashes-done 7) 3)
                                  (bitor (shl (if (> (sim-disk-torn-writes disk) 0) 1 0) 6)
                                         (bitor (shl (if (> (sim-disk-dropped-writes disk) 0) 1 0) 7)
                                                (shl (min (btree-height cur-root) 3) 8)))))])
            (dst-state! 3 sh)
            (dst-maximize! 20 durable-commits)
            (dst-maximize! 21 (sim-disk-torn-writes disk))
            (dst-maximize! 22 (sim-disk-crashes disk))
            (dst-maximize! 23 (btree-height cur-root)))
          (recur (+! step 1))))

    ;; 3. Final linearizability verification via Wing-Gong `lin-check-kv`!
    (let ([lin-res (lin-check-kv lin 200000)])
      (let ([ok-lin (dst-check-always! (= (field lin-res status) LIN_OK) "cow-power-loss-linearizability")])
        ;; Antithesis vacuity guards
        (dst-mark-sometimes! (> durable-commits 0) "cow-durable-commit")
        (dst-mark-sometimes! (> (sim-disk-torn-writes disk) 0) "cow-torn-write-recovered")
        (dst-mark-sometimes! (> (sim-disk-dropped-writes disk) 0) "cow-dropped-write-recovered")
        (dst-mark-sometimes! (> post-crash-coms 0) "cow-post-crash-progress")
        (and all-ok? ok-lin)))))
