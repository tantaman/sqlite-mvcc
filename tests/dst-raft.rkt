#lang bedrock

;; Deterministic Simulation Testing (DST) Suite for Bedrock Raft Consensus
;; (`raft/consensus.rkt` + `raft/codec.rkt` + `raft/types.rkt`).
;;
;; 100% pure `#lang bedrock`:
;;   - ZERO `bedrock/unsafe`
;;   - ZERO Racket (`define-syntax-rule` only)
;;   - Statically verified deterministic (`define-dst`)
;;
;; Drives real 3-node and 5-node `RaftNode` clusters over `SimCluster` + `SimNet`
;; + per-node crash-consistent `SimDisk` (alternating dual-slot CRC32 `vote.meta`
;; + crash-safe `raft.wal` with torn-tail truncation & `raft-node-load-vote!` +
;; `raft-node-replay-wal!` recovery) + Groce `SwarmProfile` fault regimes.
;;
;; Safety invariants checked on EVERY simulation step (`dst-always!`):
;;   1. Election Safety: at most one leader is EVER elected per term across the
;;      entire cluster history (including crashed/restarted nodes).
;;   2. Log Matching & State Machine Safety: any two alive nodes with entries at
;;      the same index & term (and all committed entries `<= min(commit_a, commit_b)`)
;;      are byte-for-byte identical in `(term, op, req-id, key, data)`.
;;   3. Commit Monotonicity & Crash Durability: once an index is committed on any
;;      node, NO node ever commits a different entry at that index; within a node
;;      generation `commit-index` never decreases; persisted `(term, voted-for)`
;;      never regresses across crashes & `SimDisk` restarts.
;;   4. WAL & RPC Codec Integrity: `wal-scan-bytes`, `raft-node-replay-wal!`, and
;;      `decode-rpc-frame` never observe corruption.
;;
;; Antithesis vacuity guards (`dst-sometimes!`) ensure every fault/recovery
;; scenario (elections, commits, crashes+restarts, partitions+heals, asymmetric
;; partitions, multi-term leadership) actually occurs across the test campaign.

(require bedrock/std/prop
         bedrock/std/dst
         bedrock/std/vec
         bedrock/std/option
         sqlite/common/bytes
         "../raft/types.rkt"
         "../raft/codec.rkt"
         "../raft/consensus.rkt")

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

(define-const VOTE_SLOT_SIZE : u64 512)
(define-const VOTE_FRAME_LEN : u64 44)
(define-const WAL_START_OFF  : u64 4096)

;; ============================================================================
;; Simulation State & Ghost Oracles
;; ============================================================================

;; Per-node durable disk layout & monotonicity tracker.
(define-struct NodeDiskMeta #:layout c
  [vote-slot           : u64]
  [wal-end             : u64]
  [persisted-term      : u64]
  [persisted-voted-for : u64]
  [max-commit-in-gen   : u64]
  [was-crashed?        : bool])

;; Historical record of the first entry committed at `index` anywhere in the cluster.
(define-struct CommittedRec
  [index  : u64]
  [term   : u64]
  [op     : u8]
  [req-id : u64]
  [key    : Bytes]
  [data   : Bytes])

;; Historical record of the unique leader observed in `term`.
(define-struct TermLeaderRec #:layout c
  [term      : u64]
  [leader-id : u64])

(define-struct VoteDecodeOpt #:layout c
  [valid? : bool]
  [state  : VoteDiskState])

(define-struct RaftSim
  [n                      : u64]
  [cluster                : SimCluster]
  [nodes                  : (Vec RaftNode)]
  [disk-meta              : (Vec NodeDiskMeta)]
  [committed-oracle       : (Vec CommittedRec)]
  [term-leaders           : (Vec TermLeaderRec)]
  [next-req-id            : u64]
  [saw-leader?            : bool]
  [saw-commit2?           : bool]
  [saw-crash-recover?     : bool]
  [saw-partition?         : bool]
  [saw-partition-healed?  : bool]
  [saw-asym-partition?    : bool]
  [currently-partitioned? : bool]
  [leader-changes         : u64]
  [last-leader-id         : u64]
  [max-term-seen          : u64]
  [max-commit-seen        : u64]
  [distinct-leader-terms  : u64]
  [all-ok?                : bool])

;; ============================================================================
;; Helpers: Member Vectors, Payload Encoding, Entry Equality
;; ============================================================================

(define-fn (make-u64-be-bytes [v : u64]) -> Bytes
  (let ([b (bytes-with-cap 8)])
    (bytes-push-be-u64! b v)
    b))

(define-fn (make-cluster-members [n : u64]) -> (Vec RaftMember)
  (let ([ms (vec-with-cap #:types (RaftMember) n)])
    (for-index ([i n])
      (vec-push! ms (raft-member-new (+ i 1) (trunc u8 1)
                                     (bytes-empty) (bytes-empty) (bytes-empty))))
    ms))

(define-fn (entries-match? [a : (Ref RaftLogEntry)] [b : (Ref RaftLogEntry)]) -> bool
  (and (= (field a index) (field b index))
       (= (field a term) (field b term))
       (= (field a op) (field b op))
       (= (field a req-id) (field b req-id))
       (bytes-eq (field a key) (field b key))
       (bytes-eq (field a data) (field b data))))

(define-fn (entry-matches-committed? [e : (Ref RaftLogEntry)] [c : (Ref CommittedRec)]) -> bool
  (and (= (field e index) (field c index))
       (= (field e term) (field c term))
       (= (field e op) (field c op))
       (= (field e req-id) (field c req-id))
       (bytes-eq (field e key) (field c key))
       (bytes-eq (field e data) (field c data))))

(define-fn (node-now-ms [cluster : (Ref SimCluster)] [idx : u64]) -> u64
  (/ (sim-cluster-node-now-ns cluster idx) 1000000))

;; ============================================================================
;; Per-Node Crash-Consistent `SimDisk` Persistence & Recovery
;; ============================================================================

;; Write `buf` to node `idx`'s `SimDisk` at `off` (no I/O error on Raft durable path).
(define-fn (disk-write-bytes! [cluster : (Mut SimCluster)]
                              [idx : u64]
                              [off : u64]
                              [buf : (Ref Bytes)]) -> u64
  (let ([blen (bytes-len buf)])
    (if (= blen 0)
        0
        (let ([written
               (sim-cluster-with-disk-mut #:types (i64) cluster idx
                 (lambda ([d : (Mut SimDisk)])
                   (bytes-with-slice #:types (i64) buf
                     (lambda ([s : (Ref (Slice u8 sn))] [sn : u64])
                       (sim-disk-pwrite-nofail! d s sn off))))
                 -1)])
          (if (>= written 0) (zext u64 written) 0)))))

(define-fn (disk-fsync-node! [cluster : (Mut SimCluster)] [idx : u64]) -> Unit
  (let ([_rc
         (sim-cluster-with-disk-mut #:types (i32) cluster idx
           (lambda ([d : (Mut SimDisk)])
             (sim-disk-fsync-nofail! d))
           -1)])
    (void)))

(define-fn (disk-read-vote-slot [d : (Ref SimDisk)] [slot : u64]) -> VoteDecodeOpt
  (let ([off (* slot VOTE_SLOT_SIZE)]
        [buf (bytes-zeroed VOTE_FRAME_LEN)])
    (let ([rd
           (bytes-with-mut-slice #:types (i64) buf
             (lambda ([ms : (Mut (Slice u8 bn))] [bn : u64])
               (sim-disk-pread d ms bn off)))])
      (if (!= rd (zext i64 VOTE_FRAME_LEN))
          (VoteDecodeOpt #f (VoteDiskState 0 0 0 0))
          (bytes-with-slice #:types (VoteDecodeOpt) buf
            (lambda ([s : (Ref (Slice u8 sn))] [sn : u64])
              (handle
                (VoteDecodeOpt #t (decode-vote-state s sn))
                [(BadFrame) (VoteDecodeOpt #f (VoteDiskState 0 0 0 0))])))))))

(define-fn (vote-state-newer? [a : (Ref VoteDiskState)] [b : (Ref VoteDiskState)]) -> bool
  (cond
    [(> (field a current-term) (field b current-term)) #t]
    [(< (field a current-term) (field b current-term)) #f]
    [(> (field a compact-index) (field b compact-index)) #t]
    [(< (field a compact-index) (field b compact-index)) #f]
    [else (and (!= (field a voted-for) 0) (= (field b voted-for) 0))]))

(define-fn (disk-read-latest-vote [d : (Ref SimDisk)]) -> VoteDecodeOpt
  (let ([s0 (disk-read-vote-slot d 0)]
        [s1 (disk-read-vote-slot d 1)])
    (cond
      [(and (field s0 valid?) (field s1 valid?))
       (let ([st0 (field s0 state)]
             [st1 (field s1 state)])
         (if (vote-state-newer? st1 st0)
             (VoteDecodeOpt #t st1)
             (VoteDecodeOpt #t st0)))]
      [(field s0 valid?) s0]
      [(field s1 valid?) s1]
      [else (VoteDecodeOpt #f (VoteDiskState 0 0 0 0))])))

;; Helpers for node persistence & action draining (clean, modular, low complexity).
(define-fn (raft-sim-append-wal-bytes! [sim : (Mut RaftSim)]
                                       [idx : u64]
                                       [payload : (Ref Bytes)]) -> Unit
  (let ([w-off : u64
         (let-view ([dm (field sim disk-meta)])
           (let-view ([(ms mn) (vec-slice dm)])
             (if (< idx mn)
                 (let-view ([m (slice-at ms idx)]) (field m wal-end))
                 WAL_START_OFF)))])
    (let ([w (let-view #:mut ([cl (field sim cluster)])
               (disk-write-bytes! cl idx w-off payload))])
      (let-view #:mut ([dm (field sim disk-meta)])
        (let-view ([(ms mn) (vec-mut-slice dm)])
          (when (< idx mn)
            (let-view #:mut ([m (slice-at ms idx)])
              (set-field! m wal-end (+ w-off w)))))))))

(define-fn (raft-sim-persist-vote-action! [sim : (Mut RaftSim)]
                                          [idx : u64]
                                          [term : u64]
                                          [vf : u64]
                                          [payload : (Ref Bytes)]) -> Unit
  (let ([next-slot : u64
         (let-view #:mut ([dm (field sim disk-meta)])
           (let-view ([(ms mn) (vec-mut-slice dm)])
             (if (< idx mn)
                 (let-view #:mut ([m (slice-at ms idx)])
                   (let ([nslot (if (= (field m vote-slot) 0) 1 0)])
                     (set-field! m vote-slot nslot)
                     (cond
                       [(> term (field m persisted-term))
                        (set-field! m persisted-term term)
                        (set-field! m persisted-voted-for vf)]
                       [(and (= term (field m persisted-term)) (!= vf 0))
                        (set-field! m persisted-voted-for vf)]
                       [else (void)])
                     nslot))
                 0)))])
    (let ([_w (let-view #:mut ([cl (field sim cluster)])
                (disk-write-bytes! cl idx (* next-slot VOTE_SLOT_SIZE) payload))])
      (void))))

(define-fn (raft-sim-persist-action! [sim : (Mut RaftSim)]
                                     [idx : u64]
                                     [now-ns : u64]
                                     [cur-term : u64]
                                     [a : (Ref RaftAction)]) -> bool
  (let ([kind (field a kind)])
    (cond
      [(= kind ACT_PERSIST_VOTE)
       (raft-sim-persist-vote-action! sim idx (field a arg0) (field a arg1) (field a payload))
       #t]
      [(or (= kind ACT_PERSIST_APPEND) (= kind ACT_PERSIST_TRUNCATE))
       (raft-sim-append-wal-bytes! sim idx (field a payload))
       #t]
      [(= kind ACT_PERSIST_COMPACT)
       (let ([cf (encode-wal-compact (field a arg0) (field a arg1))])
         (raft-sim-append-wal-bytes! sim idx cf))
       #t]
      [(= kind ACT_COMMIT_ADVANCED)
       (dst-log-event! now-ns (+ idx 1) "COMMIT" (zext i64 (field a arg0)) (zext i64 cur-term))
       #f]
      [else #f])))

;; Execute all outbound `RaftAction`s emitted by node `idx`:
;;   Phase 1: Persist vote / WAL / compact to `SimDisk` and `fsync` durably.
;;   Phase 2: Send all RPC frames through `SimNet` (only AFTER durable `fsync`!).
(define-fn (raft-sim-drain-node! [sim : (Mut RaftSim)]
                                 [tape : (Mut Tape)]
                                 [idx : u64]) -> Unit
  (let ([n (field sim n)])
    (when (< idx n)
      (let ([acts
             (let-view #:mut ([nds (field sim nodes)])
               (let-view ([(ns nn) (vec-mut-slice nds)])
                 (if (< idx nn)
                     (let-view #:mut ([nd (slice-at ns idx)])
                       (raft-node-drain-actions! nd))
                     (vec-new #:types (RaftAction)))))]
            [now-ns (let-view ([cl (field sim cluster)]) (sim-cluster-now-ns cl))]
            [cur-term
             (let-view ([nds (field sim nodes)])
               (let-view ([(ns nn) (vec-slice nds)])
                 (if (< idx nn)
                     (let-view ([nd (slice-at ns idx)]) (raft-node-term nd))
                     0)))])
        (let-view ([(as na) (vec-slice acts)])
          (when (> na 0)
            (var [needs-fsync? : bool #f])
            (for-index ([j na])
              (let-view ([a (slice-at as j)])
                (when (raft-sim-persist-action! sim idx now-ns cur-term a)
                  (set! needs-fsync? #t))))
            (when needs-fsync?
              (let-view #:mut ([cl (field sim cluster)])
                (disk-fsync-node! cl idx)))
            (for-index ([j na])
              (let-view ([a (slice-at as j)])
                (when (= (field a kind) ACT_SEND_RPC)
                  (let ([tid (field a target-id)])
                    (when (and (>= tid 1) (<= tid n))
                      (let-view ([(ps pn) (bytes-slice (field a payload))])
                        (let-view #:mut ([cl (field sim cluster)])
                          (let-view #:mut ([net (sim-cluster-net-mut-view cl)])
                            (let ([_ok (sim-net-send-slice! net tape now-ns idx (- tid 1) ps pn)])
                              (void))))))))))))))))

;; ============================================================================
;; Crash & Reboot Recovery (Using `SimDisk` + `raft-node-load-vote!` + `raft-node-replay-wal!`)
;; ============================================================================

(define-fn (raft-sim-crash-node! [sim : (Mut RaftSim)]
                                 [tape : (Mut Tape)]
                                 [idx : u64]) -> Unit
  (let ([n (field sim n)])
    (when (< idx n)
      (let ([alive? (let-view ([cl (field sim cluster)]) (sim-cluster-is-alive? cl idx))])
        (when alive?
          ;; Optionally append an un-fsynced idempotent `WalTruncate(last-log-index)` right
          ;; before power loss so `sim-disk-crash!` injects real torn/dropped crash tails
          ;; that `wal-scan-bytes` must cleanly recover on reboot!
          (when (prop-bool tape)
            (let ([last-idx
                   (let-view ([nds (field sim nodes)])
                     (let-view ([(ns nn) (vec-slice nds)])
                       (if (< idx nn)
                           (let-view ([nd (slice-at ns idx)]) (raft-node-last-log-index nd))
                           0)))]
                  [w-off
                   (let-view ([dm (field sim disk-meta)])
                     (let-view ([(ms mn) (vec-slice dm)])
                       (if (< idx mn)
                           (let-view ([m (slice-at ms idx)]) (field m wal-end))
                           WAL_START_OFF)))])
              (let ([tail-frame (encode-wal-truncate last-idx)])
                (let ([_w (let-view #:mut ([cl (field sim cluster)])
                            (disk-write-bytes! cl idx w-off tail-frame))])
                  (void)))))
          (let-view #:mut ([cl (field sim cluster)])
            (sim-cluster-crash-node! cl tape idx))
          (let-view #:mut ([dm (field sim disk-meta)])
            (let-view ([(ms mn) (vec-mut-slice dm)])
              (when (< idx mn)
                (let-view #:mut ([m (slice-at ms idx)])
                  (set-field! m max-commit-in-gen 0)
                  (set-field! m was-crashed? #t))))))))))

(define-fn (raft-sim-restart-node! [sim : (Mut RaftSim)]
                                   [tape : (Mut Tape)]
                                   [idx : u64]) -> Unit
  (let ([n (field sim n)])
    (when (< idx n)
      (let ([alive? (let-view ([cl (field sim cluster)]) (sim-cluster-is-alive? cl idx))])
        (unless alive?
          (let ([_gen (let-view #:mut ([cl (field sim cluster)])
                        (sim-cluster-restart-node! cl idx))]
                [now-ms (let-view ([cl (field sim cluster)]) (node-now-ms cl idx))]
                [fresh-seed (prop-u64 tape)])
            ;; 1. Read dual-slot `vote.meta` and `raft.wal` from post-crash `SimDisk`.
            (let ([vote-opt
                   (let-view ([cl (field sim cluster)])
                     (sim-cluster-with-disk #:types (VoteDecodeOpt) cl idx
                       (lambda ([d : (Ref SimDisk)])
                         (disk-read-latest-vote d))
                       (VoteDecodeOpt #f (VoteDiskState 0 0 0 0))))]
                  [wal-buf
                   (let-view ([cl (field sim cluster)])
                     (sim-cluster-with-disk #:types (Bytes) cl idx
                       (lambda ([d : (Ref SimDisk)])
                         (let ([dsz (sim-disk-size d)])
                           (if (<= dsz WAL_START_OFF)
                               (bytes-empty)
                               (let* ([wlen (- dsz WAL_START_OFF)]
                                      [buf  (bytes-zeroed wlen)])
                                 (let ([_rd
                                        (bytes-with-mut-slice #:types (i64) buf
                                          (lambda ([ms : (Mut (Slice u8 bn))] [bn : u64])
                                            (sim-disk-pread d ms bn WAL_START_OFF)))])
                                   buf)))))
                       (bytes-empty)))])
              ;; 2. Rebuild fresh `RaftNode` from recovered vote + WAL.
              (var [fresh-nd : RaftNode
                    (raft-node-new-with-members (+ idx 1) (make-cluster-members n)
                                                50 150 300 fresh-seed now-ms)])
              (when (field vote-opt valid?)
                (let ([vst (field vote-opt state)])
                  (raft-node-load-vote! fresh-nd vst)))

              (var [wal-ok?    : bool #t])
              (var [valid-end  : u64 WAL_START_OFF])
              (let ([wlen (bytes-len wal-buf)])
                (when (> wlen 0)
                  (let ([scan-ok
                         (bytes-with-slice #:types (bool) wal-buf
                           (lambda ([ws : (Ref (Slice u8 wn))] [wn : u64])
                             (handle
                               (let ([scan (wal-scan-bytes ws wn)])
                                 (set! valid-end (+ WAL_START_OFF (field scan valid-bytes)))
                                 (raft-node-replay-wal! fresh-nd scan))
                               [(BadFrame) #f])))])
                    (set! wal-ok? scan-ok))))

              (unless (dst-check-always! wal-ok? "raft-wal-recovery-valid")
                (set-field! sim all-ok? #f))

              ;; Truncate any torn WAL tail and persist clean WAL boundary.
              (let ([clean-end valid-end])
                (let-view #:mut ([cl (field sim cluster)])
                  (let ([_tr
                         (sim-cluster-with-disk-mut #:types (i32) cl idx
                           (lambda ([d : (Mut SimDisk)])
                             (let ([_t (sim-disk-truncate! d clean-end)])
                               (sim-disk-fsync-nofail! d)))
                           -1)])
                    (void)))
                (let-view #:mut ([dm (field sim disk-meta)])
                  (let-view ([(ms mn) (vec-mut-slice dm)])
                    (when (< idx mn)
                      (let-view #:mut ([m (slice-at ms idx)])
                        (set-field! m wal-end clean-end)
                        (set-field! m max-commit-in-gen (raft-node-commit-index fresh-nd)))))))

              ;; 3. Verify Crash Durability of persisted `(term, voted-for)`.
              (let ([p-term
                     (let-view ([dm (field sim disk-meta)])
                       (let-view ([(ms mn) (vec-slice dm)])
                         (if (< idx mn)
                             (let-view ([m (slice-at ms idx)]) (field m persisted-term))
                             0)))]
                    [p-vf
                     (let-view ([dm (field sim disk-meta)])
                       (let-view ([(ms mn) (vec-slice dm)])
                         (if (< idx mn)
                             (let-view ([m (slice-at ms idx)]) (field m persisted-voted-for))
                             0)))]
                    [r-term (raft-node-term fresh-nd)]
                    [r-vf   (raft-node-voted-for fresh-nd)])
                (let ([dur-ok
                       (and (>= r-term p-term)
                            (or (> r-term p-term)
                                (= p-vf 0)
                                (= r-vf p-vf)))])
                  (unless (dst-check-always! dur-ok "raft-vote-crash-durability")
                    (set-field! sim all-ok? #f))))

              ;; 4. Install recovered node into cluster.
              (let-view #:mut ([nds (field sim nodes)])
                (let ([_prev (vec-replace! nds idx fresh-nd)])
                  (void)))
              (set-field! sim saw-crash-recover? #t))))))))

;; ============================================================================
;; Safety Invariant & Ghost Oracle Verification (Checked on EVERY Step!)
;; ============================================================================

(define-fn (check-or-record-term-leader! [sim : (Mut RaftSim)]
                                         [term : u64]
                                         [leader-id : u64]) -> bool
  (var [found? : bool #f])
  (var [match? : bool #t])
  (let-view ([tls (field sim term-leaders)])
    (let-view ([(s n) (vec-slice tls)])
      (for-index ([i n])
        (let-view ([rec (slice-at s i)])
          (when (= (field rec term) term)
            (set! found? #t)
            (when (!= (field rec leader-id) leader-id)
              (set! match? #f)))))))
  (unless found?
    (let-view #:mut ([tls (field sim term-leaders)])
      (vec-push! tls (TermLeaderRec term leader-id)))
    (set-field! sim distinct-leader-terms (+ (field sim distinct-leader-terms) 1)))
  match?)

(define-fn (check-or-record-committed! [sim : (Mut RaftSim)]
                                       [e : (Ref RaftLogEntry)]) -> bool
  (let ([idx (field e index)])
    (var [found? : bool #f])
    (var [match? : bool #t])
    (let-view ([co (field sim committed-oracle)])
      (let-view ([(s n) (vec-slice co)])
        (for-index ([i n])
          (let-view ([rec (slice-at s i)])
            (when (= (field rec index) idx)
              (set! found? #t)
              (unless (entry-matches-committed? e rec)
                (set! match? #f)))))))
    (unless found?
      (let-view #:mut ([co (field sim committed-oracle)])
        (vec-push! co (CommittedRec idx
                                    (field e term)
                                    (field e op)
                                    (field e req-id)
                                    (bytes-clone (field e key))
                                    (bytes-clone (field e data))))))
    match?))

(define-struct NodeSnap #:layout c
  [role   : u8]
  [term   : u64]
  [vf     : u64]
  [commit : u64]
  [comp   : u64]
  [last   : u64])

(define-fn (raft-sim-node-snap [sim : (Ref RaftSim)] [idx : u64]) -> NodeSnap
  (let-view ([nds (field sim nodes)])
    (let-view ([(ns nn) (vec-slice nds)])
      (if (< idx nn)
          (let-view ([nd (slice-at ns idx)])
            (NodeSnap (raft-node-role nd)
                      (raft-node-term nd)
                      (raft-node-voted-for nd)
                      (raft-node-commit-index nd)
                      (raft-node-compact-index nd)
                      (raft-node-last-log-index nd)))
          (NodeSnap ROLE_FOLLOWER 0 0 0 0 0)))))

(define-fn (raft-sim-get-entry [sim : (Ref RaftSim)] [idx : u64] [log-idx : u64]
                               [out-found : (Mut u8)]) -> RaftLogEntry
  (let-view ([nds (field sim nodes)])
    (let-view ([(ns nn) (vec-slice nds)])
      (if (< idx nn)
          (let-view ([nd (slice-at ns idx)])
            (raft-node-get-entry-clone nd log-idx out-found))
          (begin
            (mut-set! out-found (trunc u8 0))
            (raft-entry-noop 0 0 0))))))

(define-struct PairCheckRes #:layout c
  [election-ok?      : bool]
  [state-machine-ok? : bool]
  [log-match-ok?     : bool])

(define-fn (raft-sim-check-pair [sim : (Ref RaftSim)] [a : u64] [b : u64]) -> PairCheckRes
  (let ([sa (raft-sim-node-snap sim a)]
        [sb (raft-sim-node-snap sim b)])
    (var [elec-ok? : bool (not (and (= (field sa role) ROLE_LEADER)
                                    (= (field sb role) ROLE_LEADER)
                                    (= (field sa term) (field sb term))))])
    (var [sm-ok?   : bool #t])
    (var [lm-ok?   : bool #t])

    ;; State Machine Safety on `1..=min(com-a, com-b)`
    (let ([min-com (min (field sa commit) (field sb commit))])
      (loop ([k : u64 1])
        (when (<= k min-com)
          (var [fa : u8 0])
          (var [fb : u8 0])
          (let ([ea (raft-sim-get-entry sim a k fa)]
                [eb (raft-sim-get-entry sim b k fb)])
            (when (and (= fa 1) (= fb 1))
              (unless (entries-match? ea eb)
                (set! sm-ok? #f))))
          (recur (+ k 1)))))

    ;; Log Matching Property: highest common index with equal term implies identical prefix
    (let ([min-last (min (field sa last) (field sb last))])
      (var [matched-hi : u64 0])
      (loop ([k : u64 min-last])
        (when (and (> k 0) (= matched-hi 0))
          (var [fa : u8 0])
          (var [fb : u8 0])
          (let ([ea (raft-sim-get-entry sim a k fa)]
                [eb (raft-sim-get-entry sim b k fb)])
            (when (and (= fa 1) (= fb 1) (= (field ea term) (field eb term)))
              (set! matched-hi k)))
          (recur (- k 1))))
      (let ([hi matched-hi])
        (when (> hi 0)
          (loop ([k : u64 1])
            (when (<= k hi)
              (var [fa : u8 0])
              (var [fb : u8 0])
              (let ([ea (raft-sim-get-entry sim a k fa)]
                    [eb (raft-sim-get-entry sim b k fb)])
                (when (and (= fa 1) (= fb 1))
                  (unless (entries-match? ea eb)
                    (set! lm-ok? #f))))
              (recur (+ k 1)))))))

    (PairCheckRes elec-ok? sm-ok? lm-ok?)))

(define-struct NodeCheckRes #:layout c
  [election-ok?      : bool]
  [state-machine-ok? : bool]
  [commit-mono-ok?   : bool]
  [vote-dur-ok?      : bool]
  [is-leader?        : bool]
  [term              : u64]
  [commit            : u64])

(define-fn (raft-sim-check-one-node! [sim : (Mut RaftSim)]
                                     [i : u64]
                                     [now-ns : u64]) -> NodeCheckRes
  (let ([snap   (raft-sim-node-snap sim i)]
        [selfid (+ i 1)])
    (var [elec-ok? : bool #t])
    (var [sm-ok?   : bool #t])
    (var [mono-ok? : bool #t])
    (var [vdur-ok? : bool #t])
    (let ([info-term   (field snap term)]
          [info-vf     (field snap vf)]
          [info-commit (field snap commit)]
          [info-comp   (field snap comp)]
          [is-leader?  (= (field snap role) ROLE_LEADER)])
      (when is-leader?
        (set-field! sim saw-leader? #t)
        (when (!= selfid (field sim last-leader-id))
          (set-field! sim last-leader-id selfid)
          (set-field! sim leader-changes (+ (field sim leader-changes) 1))
          (dst-log-event! now-ns selfid "ELECT" (zext i64 info-term) (zext i64 info-commit)))
        (unless (check-or-record-term-leader! sim info-term selfid)
          (set! elec-ok? #f)))

      (let-view #:mut ([dm (field sim disk-meta)])
        (let-view ([(ms mn) (vec-mut-slice dm)])
          (when (< i mn)
            (let-view #:mut ([m (slice-at ms i)])
              (when (< info-term (field m persisted-term))
                (set! vdur-ok? #f))
              (when (and (= info-term (field m persisted-term))
                         (!= (field m persisted-voted-for) 0)
                         (!= info-vf (field m persisted-voted-for)))
                (set! vdur-ok? #f))
              (if (< info-commit (field m max-commit-in-gen))
                  (set! mono-ok? #f)
                  (set-field! m max-commit-in-gen info-commit))))))

      (when (> info-commit info-comp)
        (loop ([k : u64 (+ info-comp 1)])
          (when (<= k info-commit)
            (var [found-e : u8 0])
            (let ([ent (raft-sim-get-entry sim i k found-e)])
              (if (= found-e 0)
                  (set! sm-ok? #f)
                  (begin
                    (when (and (= (field ent op) OP_PUT_OBJ) (>= k 2))
                      (set-field! sim saw-commit2? #t))
                    (unless (check-or-record-committed! sim ent)
                      (set! sm-ok? #f)))))
            (recur (+ k 1)))))

      (NodeCheckRes elec-ok? sm-ok? mono-ok? vdur-ok? is-leader? info-term info-commit))))

(define-fn (raft-sim-check-all-pairs [sim : (Ref RaftSim)]) -> PairCheckRes
  (let ([n (field sim n)])
    (var [elec-ok? : bool #t])
    (var [sm-ok?   : bool #t])
    (var [lm-ok?   : bool #t])
    (for-index ([a n])
      (when (let-view ([cl (field sim cluster)]) (sim-cluster-is-alive? cl a))
        (for-index ([b n])
          (when (and (> b a) (let-view ([cl (field sim cluster)]) (sim-cluster-is-alive? cl b)))
            (let ([pr (raft-sim-check-pair sim a b)])
              (unless (field pr election-ok?) (set! elec-ok? #f))
              (unless (field pr state-machine-ok?) (set! sm-ok? #f))
              (unless (field pr log-match-ok?) (set! lm-ok? #f)))))))
    (PairCheckRes elec-ok? sm-ok? lm-ok?)))

(define-fn (raft-sim-check-invariants! [sim : (Mut RaftSim)]) -> Unit
  (let ([n      (field sim n)]
        [now-ns (let-view ([cl (field sim cluster)]) (sim-cluster-now-ns cl))])
    (var [election-ok?      : bool #t])
    (var [state-machine-ok? : bool #t])
    (var [commit-mono-ok?   : bool #t])
    (var [vote-dur-ok?      : bool #t])
    (var [leader-cnt        : u64 0])
    (var [crashed-cnt       : u64 0])
    (var [min-term          : u64 #xFFFFFFFFFFFFFFFF])
    (var [max-term          : u64 0])
    (var [max-commit        : u64 0])

    ;; 1. Per-node checks
    (for-index ([i n])
      (if (not (let-view ([cl (field sim cluster)]) (sim-cluster-is-alive? cl i)))
          (set! crashed-cnt (+ crashed-cnt 1))
          (let ([nc (raft-sim-check-one-node! sim i now-ns)])
            (set! min-term (min min-term (field nc term)))
            (set! max-term (max max-term (field nc term)))
            (set! max-commit (max max-commit (field nc commit)))
            (when (field nc is-leader?) (set! leader-cnt (+ leader-cnt 1)))
            (set! election-ok? (and election-ok? (field nc election-ok?)))
            (set! state-machine-ok? (and state-machine-ok? (field nc state-machine-ok?)))
            (set! commit-mono-ok? (and commit-mono-ok? (field nc commit-mono-ok?)))
            (set! vote-dur-ok? (and vote-dur-ok? (field nc vote-dur-ok?))))))

    ;; 2. Pairwise checks across all alive node pairs `(a, b)`
    (let* ([pr     (raft-sim-check-all-pairs sim)]
           [el-ok  (and election-ok? (field pr election-ok?))]
           [sm-ok  (and state-machine-ok? (field pr state-machine-ok?))]
           [lm-ok  (field pr log-match-ok?)])
      ;; Record all `dst-always!` properties!
      (let ([ok1 (dst-check-always! el-ok "raft-election-safety")]
            [ok2 (dst-check-always! lm-ok "raft-log-matching")]
            [ok3 (dst-check-always! sm-ok "raft-state-machine-safety")]
            [ok4 (dst-check-always! commit-mono-ok? "raft-commit-monotonicity")]
            [ok5 (dst-check-always! vote-dur-ok? "raft-vote-durability")])
        (unless (and ok1 ok2 ok3 ok4 ok5)
          (set-field! sim all-ok? #f))))

    ;; Update watermarks & coverage-guided protocol state hash!
    (set-field! sim max-term-seen (max (field sim max-term-seen) max-term))
    (set-field! sim max-commit-seen (max (field sim max-commit-seen) max-commit))

    (let* ([safe-min-term (if (= min-term #xFFFFFFFFFFFFFFFF) 0 min-term)]
           [sh (bitor (min leader-cnt 3)
                      (bitor (shl (min safe-min-term 7) 2)
                             (bitor (shl (min max-term 7) 5)
                                    (bitor (shl (if (field sim currently-partitioned?) 1 0) 8)
                                           (bitor (shl (if (> crashed-cnt 0) 1 0) 9)
                                                  (shl (min max-commit 7) 10))))))])
      (dst-state! 1 sh)
      (dst-maximize! 1 (field sim max-term-seen))
      (dst-maximize! 2 (field sim max-commit-seen))
      (dst-maximize! 3 (field sim leader-changes)))))

;; ============================================================================
;; Simulation Tick, Packet Delivery & Client Proposal
;; ============================================================================

(define-fn (raft-sim-advance-and-deliver! [sim : (Mut RaftSim)]
                                          [tape : (Mut Tape)]
                                          [dt-ms : u64]
                                          [max-deliv : u64]) -> Unit
  (let ([n (field sim n)])
    ;; 1. Advance virtual clock
    (let ([now-ns (let-view #:mut ([cl (field sim cluster)])
                    (sim-cluster-advance-ns! cl (* dt-ms 1000000)))])
      ;; 2. Tick every alive node using its skewed virtual clock
      (for-index ([i n])
        (let ([alive? (let-view ([cl (field sim cluster)]) (sim-cluster-is-alive? cl i))])
          (when alive?
            (let ([nms (let-view ([cl (field sim cluster)]) (node-now-ms cl i))])
              (let-view #:mut ([nds (field sim nodes)])
                (let-view ([(ns nn) (vec-mut-slice nds)])
                  (when (< i nn)
                    (let-view #:mut ([nd (slice-at ns i)])
                      (raft-node-tick! nd nms)))))
              (raft-sim-drain-node! sim tape i)))))

      ;; 3. Deliver due packets in tape-controlled order (exercising reordering!)
      (loop ([d : u64 0]) #:invariant (<= d max-deliv)
        (when (< d max-deliv)
          (let ([pkt-opt
                 (let-view #:mut ([cl (field sim cluster)])
                   (let-view #:mut ([net (sim-cluster-net-mut-view cl)])
                     (sim-net-deliver-next! net tape now-ns)))])
            (match pkt-opt
              [(None) (void)]
              [(Some pkt)
               (let ([dst (sim-packet-to pkt)])
                 (when (< dst n)
                   (let ([alive? (let-view ([cl (field sim cluster)]) (sim-cluster-is-alive? cl dst))])
                     (when alive?
                       (let ([nms (let-view ([cl (field sim cluster)]) (node-now-ms cl dst))])
                         (let ([ok-step
                                (let-view ([(ps pn) (sim-packet-payload-slice pkt)])
                                  (handle
                                    (let ([env (decode-rpc-frame ps pn)])
                                      (let-view ([(bs bn) (bytes-slice (field env payload))])
                                        (let-view #:mut ([nds (field sim nodes)])
                                          (let-view ([(ns nn) (vec-mut-slice nds)])
                                            (if (< dst nn)
                                                (let-view #:mut ([nd (slice-at ns dst)])
                                                  (raft-node-step-rpc! nd (field env msg-type) bs bn nms))
                                                #f)))))
                                    [(BadFrame) #f]))])
                           (unless (dst-check-always! ok-step "raft-rpc-frame-valid")
                             (set-field! sim all-ok? #f))
                           (raft-sim-drain-node! sim tape dst)))))))
               (recur (+! d 1))]))))

      ;; 4. Check all safety invariants & report protocol coverage
      (raft-sim-check-invariants! sim))))

;; Find the first alive node that currently believes it is `ROLE_LEADER` (or `n` if none).
(define-fn (raft-sim-find-alive-leader [sim : (Ref RaftSim)]) -> u64
  (let ([n (field sim n)])
    (loop ([i : u64 0]) #:invariant (<= i n)
      (if (< i n)
          (let ([alive? (let-view ([cl (field sim cluster)]) (sim-cluster-is-alive? cl i))])
            (if alive?
                (let ([is-l
                       (let-view ([nds (field sim nodes)])
                         (let-view ([(ns nn) (vec-slice nds)])
                           (if (< i nn)
                               (let-view ([nd (slice-at ns i)]) (= (raft-node-role nd) ROLE_LEADER))
                               #f)))])
                  (if is-l i (recur (+! i 1))))
                (recur (+! i 1))))
          n))))

(define-fn (raft-sim-propose-on-leader! [sim : (Mut RaftSim)] [tape : (Mut Tape)]) -> bool
  (let ([n    (field sim n)]
        [lidx (raft-sim-find-alive-leader sim)])
    (if (>= lidx n)
        #f
        (let* ([req-id (field sim next-req-id)]
               [now-ns (let-view ([cl (field sim cluster)]) (sim-cluster-now-ns cl))]
               [nms    (let-view ([cl (field sim cluster)]) (node-now-ms cl lidx))]
               [term   (let-view ([nds (field sim nodes)])
                         (let-view ([(ns nn) (vec-slice nds)])
                           (if (< lidx nn)
                               (let-view ([nd (slice-at ns lidx)]) (raft-node-term nd))
                               0)))]
               [key    (make-u64-be-bytes req-id)]
               [val    (make-u64-be-bytes (+ (* req-id 1000) term))])
          (set-field! sim next-req-id (+ req-id 1))
          (let ([pidx
                 (let-view #:mut ([nds (field sim nodes)])
                   (let-view ([(ns nn) (vec-mut-slice nds)])
                     (if (< lidx nn)
                         (let-view #:mut ([nd (slice-at ns lidx)])
                           (raft-node-propose! nd OP_PUT_OBJ (trunc u8 1) req-id
                                               key (bytes-empty) (bytes-empty) val nms))
                         0)))])
            (when (> pidx 0)
              (dst-log-event! now-ns (+ lidx 1) "PROPOSE" (zext i64 req-id) (zext i64 pidx))
              (raft-sim-drain-node! sim tape lidx))
            (> pidx 0))))))

(define-fn (raft-sim-alive-count [sim : (Ref RaftSim)]) -> u64
  (let ([n (field sim n)])
    (var [cnt : u64 0])
    (for-index ([i n])
      (let ([a (let-view ([cl (field sim cluster)]) (sim-cluster-is-alive? cl i))])
        (when a (set! cnt (+ cnt 1)))))
    cnt))

(define-fn (raft-sim-new [n : u64]
                         [sp : (Ref SwarmProfile)]
                         [tape : (Mut Tape)]) -> RaftSim
  #:requires (and (>= n 3) (<= n 7))
  (var [cl : SimCluster (sim-cluster-from-swarm n sp tape)])
  ;; Start virtual clock at 100ms so even -50ms skewed nodes have strictly monotonic positive ms clocks.
  (let ([_t0 (sim-cluster-advance-ns! cl 100000000)])
    (void))
  (let ([nds (vec-with-cap #:types (RaftNode) n)]
        [dms (vec-with-cap #:types (NodeDiskMeta) n)])
    (for-index ([i n])
      (let ([nms  (node-now-ms cl i)]
            [seed (prop-u64 tape)])
        (vec-push! nds (raft-node-new-with-members (+ i 1) (make-cluster-members n)
                                                   50 150 300 seed nms))
        (vec-push! dms (NodeDiskMeta 0 WAL_START_OFF 0 0 0 #f))))
    (RaftSim n
             cl
             nds
             dms
             (vec-new #:types (CommittedRec))
             (vec-new #:types (TermLeaderRec))
             1
             #f
             #f
             #f
             #f
             #f
             #f
             #f
             0
             0
             0
             0
             0
             #t)))

(define-fn (raft-sim-heal-and-settle! [sim : (Mut RaftSim)]
                                      [tape : (Mut Tape)]
                                      [rounds : u64]) -> Unit
  (let ([n      (field sim n)]
        [now-ns (let-view ([cl (field sim cluster)]) (sim-cluster-now-ns cl))])
    ;; Heal all partitions and switch to clean network latency for settlement
    (let-view #:mut ([cl (field sim cluster)])
      (let-view #:mut ([net (sim-cluster-net-mut-view cl)])
        (sim-net-heal-all! net)
        (sim-net-set-faults! net (sim-net-faults-clean))))
    (when (field sim saw-partition?)
      (set-field! sim saw-partition-healed? #t))
    (set-field! sim currently-partitioned? #f)
    (dst-log-event! now-ns 0 "HEAL" 0 0)

    ;; Restart every crashed node cleanly from its post-crash `SimDisk`!
    (for-index ([i n])
      (raft-sim-restart-node! sim tape i))

    ;; Run quiet delivery rounds so healthy quorum elects a leader and replicates proposals
    (var [settled-proposed? : bool #f])
    (loop ([r : u64 0]) #:invariant (<= r rounds)
      (when (and (< r rounds) (field sim all-ok?))
        (raft-sim-advance-and-deliver! sim tape 30 48)
        (when (and (not settled-proposed?) (< (field sim max-commit-seen) 2))
          (when (raft-sim-propose-on-leader! sim tape)
            (set! settled-proposed? #t)))
        (recur (+! r 1))))))

;; ============================================================================
;; DST Suite 1: 3-Node Raft Cluster — Swarm Faults, Partitions, Crashes & WAL Recovery
;; ============================================================================

(define-dst (dst-raft-3node-faults-and-recovery [t : (Mut Tape)])
  (dst-reg-sometimes! "raft-leader-elected")
  (dst-reg-sometimes! "raft-entry-committed")
  (dst-reg-sometimes! "raft-node-crashed-and-recovered")
  (dst-reg-sometimes! "raft-partition-healed")

  (let ([sp (swarm-from-tape t)])
    (var [sim : RaftSim (raft-sim-new 3 sp t)])

    ;; Phase 1: Fault-injected simulation loop (span-grouped for ddmin shrinking!)
    (loop ([step : u64 0]) #:invariant (<= step 48)
      (when (and (< step 48) (field sim all-ok?) (not (tape-is-overrun? t)))
        (let ([span (prop-span-begin! t)]
              [dt   (prop-range-u64 t 20 65)]
              [act  (prop-choice t 10)]
              [v0   (prop-range-u64 t 0 2)]
              [v1   (prop-range-u64 t 0 2)])
          (prop-span-end! t span)
          (let ([now-ns (let-view ([cl (field sim cluster)]) (sim-cluster-now-ns cl))])
            (cond
              ;; Client proposals on leader (30%)
              [(< act 3)
               (let ([_p (raft-sim-propose-on-leader! sim t)])
                 (void))]
              ;; Isolate a node or cut asymmetric link (20%, gated by swarm profile)
              [(< act 5)
               (when (> (field sp partition-pct) 0)
                 (let-view #:mut ([cl (field sim cluster)])
                   (let-view #:mut ([net (sim-cluster-net-mut-view cl)])
                     (if (= act 3)
                         (sim-net-isolate! net v0)
                         (when (!= v0 v1)
                           (sim-net-partition! net v0 v1)))))
                 (set-field! sim saw-partition? #t)
                 (set-field! sim currently-partitioned? #t)
                 (dst-log-event! now-ns (+ v0 1) "PART" (zext i64 act) (zext i64 v1)))]
              ;; Heal network partition (10%)
              [(= act 5)
               (when (field sim currently-partitioned?)
                 (let-view #:mut ([cl (field sim cluster)])
                   (let-view #:mut ([net (sim-cluster-net-mut-view cl)])
                     (sim-net-heal-all! net)))
                 (set-field! sim currently-partitioned? #f)
                 (set-field! sim saw-partition-healed? #t)
                 (dst-log-event! now-ns 0 "HEAL" 1 0))]
              ;; Crash a random alive node (keeping >= 1 alive, gated by swarm profile)
              [(= act 6)
               (when (and (> (field sp crash-pct) 0) (> (raft-sim-alive-count sim) 1))
                 (raft-sim-crash-node! sim t v0))]
              ;; Restart a crashed node from its post-crash `SimDisk` (20%)
              [(< act 9)
               (raft-sim-restart-node! sim t v0)]
              ;; Quiet step (10%)
              [else (void)]))
          (raft-sim-advance-and-deliver! sim t dt 32)
          (recur (+! step 1)))))

    ;; Phase 2: Heal-and-settle so quorum elects a leader & commits entries
    (raft-sim-heal-and-settle! sim t 28)

    ;; Antithesis vacuity guards
    (dst-mark-sometimes! (field sim saw-leader?) "raft-leader-elected")
    (dst-mark-sometimes! (field sim saw-commit2?) "raft-entry-committed")
    (dst-mark-sometimes! (field sim saw-crash-recover?) "raft-node-crashed-and-recovered")
    (dst-mark-sometimes! (field sim saw-partition-healed?) "raft-partition-healed")

    (field sim all-ok?)))

;; ============================================================================
;; DST Suite 2: 5-Node Raft Cluster — Asymmetric Partitions & Multi-Term Quorum Safety
;; ============================================================================

(define-dst (dst-raft-5node-asymmetric-partitions [t : (Mut Tape)])
  (dst-reg-sometimes! "raft5-leader-elected")
  (dst-reg-sometimes! "raft5-asymmetric-partition")
  (dst-reg-sometimes! "raft5-multi-term-leadership")
  (dst-reg-sometimes! "raft5-quorum-commit")

  (let ([sp (swarm-from-tape t)])
    (var [sim : RaftSim (raft-sim-new 5 sp t)])

    ;; Phase 1: Aggressive asymmetric partitions, leader isolations, crashes & proposals
    (loop ([step : u64 0]) #:invariant (<= step 42)
      (when (and (< step 42) (field sim all-ok?) (not (tape-is-overrun? t)))
        (let ([span (prop-span-begin! t)]
              [dt   (prop-range-u64 t 25 75)]
              [act  (prop-choice t 10)]
              [v0   (prop-range-u64 t 0 4)]
              [v1   (prop-range-u64 t 0 4)])
          (prop-span-end! t span)
          (let ([now-ns (let-view ([cl (field sim cluster)]) (sim-cluster-now-ns cl))])
            (cond
              ;; Propose on leader (30%)
              [(< act 3)
               (let ([_p (raft-sim-propose-on-leader! sim t)])
                 (void))]
              ;; Asymmetric one-way partition between distinct nodes (20%)
              [(< act 5)
               (when (!= v0 v1)
                 (let-view #:mut ([cl (field sim cluster)])
                   (let-view #:mut ([net (sim-cluster-net-mut-view cl)])
                     (sim-net-partition! net v0 v1)))
                 (set-field! sim saw-partition? #t)
                 (set-field! sim saw-asym-partition? #t)
                 (set-field! sim currently-partitioned? #t)
                 (dst-log-event! now-ns (+ v0 1) "PART" 1 (zext i64 v1)))]
              ;; Isolate current leader to force real term change & re-election! (10%)
              [(= act 5)
               (let ([lidx (raft-sim-find-alive-leader sim)])
                 (when (< lidx 5)
                   (let-view #:mut ([cl (field sim cluster)])
                     (let-view #:mut ([net (sim-cluster-net-mut-view cl)])
                       (sim-net-isolate! net lidx)))
                   (set-field! sim saw-partition? #t)
                   (set-field! sim currently-partitioned? #t)
                   (dst-log-event! now-ns (+ lidx 1) "PART" 2 -1)))]
              ;; Split 2-vs-3 partition: {0,1} vs {2,3,4} (10%)
              [(= act 6)
               (let-view #:mut ([cl (field sim cluster)])
                 (let-view #:mut ([net (sim-cluster-net-mut-view cl)])
                   (for-index ([a 2])
                     (for-index ([b 3])
                       (sim-net-partition-both! net a (+ b 2))))))
               (set-field! sim saw-partition? #t)
               (set-field! sim currently-partitioned? #t)
               (dst-log-event! now-ns 0 "PART" 23 0)]
              ;; Crash a node (keeping >= 2 alive) (10%)
              [(= act 7)
               (when (and (> (field sp crash-pct) 0) (> (raft-sim-alive-count sim) 2))
                 (raft-sim-crash-node! sim t v0))]
              ;; Restart a crashed node (10%)
              [(= act 8)
               (raft-sim-restart-node! sim t v0)]
              ;; Heal network (10%)
              [else
               (when (field sim currently-partitioned?)
                 (let-view #:mut ([cl (field sim cluster)])
                   (let-view #:mut ([net (sim-cluster-net-mut-view cl)])
                     (sim-net-heal-all! net)))
                 (set-field! sim currently-partitioned? #f)
                 (set-field! sim saw-partition-healed? #t)
                 (dst-log-event! now-ns 0 "HEAL" 2 0))]))
          (raft-sim-advance-and-deliver! sim t dt 40)
          (recur (+! step 1)))))

    ;; Phase 2: Heal-and-settle across all 5 nodes
    (raft-sim-heal-and-settle! sim t 30)

    ;; Verify quorum commit count (>= 3 of 5 nodes committed >= 2)
    (var [quorum-committed-nodes : u64 0])
    (for-index ([i 5])
      (let ([ci (let-view ([nds (field sim nodes)])
                  (let-view ([(ns nn) (vec-slice nds)])
                    (if (< i nn)
                        (let-view ([nd (slice-at ns i)]) (raft-node-commit-index nd))
                        0)))])
        (when (>= ci 2)
          (set! quorum-committed-nodes (+ quorum-committed-nodes 1)))))

    ;; Antithesis vacuity guards
    (dst-mark-sometimes! (field sim saw-leader?) "raft5-leader-elected")
    (dst-mark-sometimes! (field sim saw-asym-partition?) "raft5-asymmetric-partition")
    (dst-mark-sometimes! (>= (field sim distinct-leader-terms) 2) "raft5-multi-term-leadership")
    (dst-mark-sometimes! (and (field sim saw-commit2?) (>= quorum-committed-nodes 3)) "raft5-quorum-commit")

    (field sim all-ok?)))
