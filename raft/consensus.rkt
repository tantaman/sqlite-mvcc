#lang bedrock

;; Zero-unsafe, Z3-verified Raft Consensus State Machine (`raft/consensus.rkt`).
;;
;; Pure deterministic event-driven kernel:
;;   - Driven by `raft-tick!`, `raft-step-rpc!`, `raft-propose!`, `raft-compact!`,
;;     and recovery hooks (`raft-load-vote!`, `raft-replay-wal!`).
;;   - Emits all side effects (RPC sends, atomic `vote.meta` writes, WAL appends,
;;     truncations, compactions, commit notifications, S3 snapshot installs) into
;;     an outbound `actions` queue (`RaftAction`), cleanly decoupled from POSIX I/O.
;;   - Because S3 holds the native `sqlite-mvcc` CoW database up through `compact-index`,
;;     `MSG_INSTALL_S3_SNAP` transfers zero database bytes — only the checkpoint
;;     watermark and mutable meta ETag map.

(require bedrock/std/vec
         "../sqlite/common/bytes.rkt"
         "types.rkt"
         "codec.rkt")

(provide
  RaftNode
  raft-node-new
  raft-node-new-with-members
  raft-node-role
  raft-node-term
  raft-node-voted-for
  raft-node-leader-id
  raft-node-self-id
  raft-node-commit-index
  raft-node-last-applied
  raft-node-compact-index
  raft-node-compact-term
  raft-node-last-log-index
  raft-node-last-log-term
  raft-node-log-len
  raft-node-member-count
  raft-node-voter-count
  raft-node-self-is-voter?
  raft-node-member-clone
  raft-node-members-at-index-clone
  raft-node-last-pinned-snap
  raft-node-set-last-applied!
  raft-node-set-last-checkpoint!
  raft-node-load-vote!
  raft-node-load-checkpoint!
  raft-node-replay-wal!
  raft-node-tick!
  raft-node-propose!
  raft-node-propose-noop!
  raft-node-propose-config!
  raft-node-read-index!
  raft-node-step-rpc!
  raft-node-compact!
  raft-node-get-entry-clone
  raft-node-encode-wal-range
  raft-node-action-count
  raft-node-drain-actions!)

(define-const MAX_APPEND_ENTRIES_PER_RPC : u64 64)
(define-const MAX_APPEND_BYTES_PER_RPC   : u64 1048576) ;; 1 MiB per AppendEntries batch

;; Entries sent to one peer but not yet acknowledged. Bounds how long a heartbeat can queue
;; behind bulk data, while leaving enough in flight to keep the link busy.
(define-const MAX_INFLIGHT_BYTES   : u64 8388608) ;; 8 MiB
(define-const MAX_INFLIGHT_ENTRIES : u64 1024)

(define-struct ReadIndexReq
  [req-id     : u64]
  [read-index : u64]
  [need-seq   : u64]
  [acks       : (Vec u8)])

(define-fn (read-index-req-clone [r : (Ref ReadIndexReq)]) -> ReadIndexReq
  (let-view ([as (field r acks)])
    (let-view ([(s n) (vec-slice as)])
      (let ([dst (vec-with-cap #:types (u8) n)])
        (loop ([i : u64 0]) #:invariant (<= i n)
          (when (< i n)
            (vec-push! dst (slice-ref s i))
            (recur (+! i 1))))
        (ReadIndexReq (field r req-id)
                      (field r read-index)
                      (field r need-seq)
                      dst)))))

(define-struct RaftNode
  [self-id              : u64]
  [members              : (Vec RaftMember)]
  [base-members         : (Vec RaftMember)]
  [config-index         : u64]
  [role                 : u8]
  [current-term         : u64]
  [voted-for            : u64]
  [leader-id            : u64]
  [compact-index        : u64]
  [compact-term         : u64]
  [log                  : (Vec RaftLogEntry)]
  [commit-index         : u64]
  [last-applied         : u64]
  [last-checkpoint      : CheckpointPayload]
  [heartbeat-ms         : u64]
  [election-min-ms      : u64]
  [election-max-ms      : u64]
  [last-contact-ms      : u64]
  [election-deadline-ms : u64]
  [last-heartbeat-ms    : u64]
  [rng-state            : u64]
  [pre-voting           : u8]
  [pre-votes-granted    : (Vec u8)]
  [votes-granted        : (Vec u8)]
  [next-index           : (Vec u64)]  ;; first entry not yet sent; may run ahead of acks
  [inflight-from        : (Vec u64)]  ;; first entry sent since the last ack or rewind
  [rewind-seq           : (Vec u64)]  ;; hb-seq at the last rewind; rejections up to it are stale
  [match-index          : (Vec u64)]
  [hb-seq               : u64]
  [pending-reads        : (Vec ReadIndexReq)]
  [actions              : (Vec RaftAction)])

;; ============================================================================
;; Deterministic PRNG (SplitMix64) & Dynamic Membership Helpers
;; ============================================================================

(define-fn (next-rand-u64! [n : (Mut RaftNode)]) -> u64
  (let* ([s (+ (field n rng-state) #x9e3779b97f4a7c15)]
         [z0 (bitxor s (shr s 30))]
         [z1 (* z0 #xbf58476d1ce4e5b9)]
         [z2 (bitxor z1 (shr z1 27))]
         [z3 (* z2 #x94d049bb133111eb)]
         [out (bitxor z3 (shr z3 31))])
    (set-field! n rng-state s)
    out))

(define-fn (reset-election-timer! [n : (Mut RaftNode)] [now-ms : u64]) -> Unit
  (let* ([lo (field n election-min-ms)]
         [hi (field n election-max-ms)]
         [span (if (> hi lo) (- hi lo) 1)]
         [r (next-rand-u64! n)]
         [jitter (rem r span)]
         [timeout (+ lo jitter)])
    (set-field! n last-contact-ms now-ms)
    (set-field! n election-deadline-ms (+ now-ms timeout))))

(define-fn (clone-member-vec [src : (Ref (Vec RaftMember))]) -> (Vec RaftMember)
  (let-view ([(s len) (vec-slice src)])
    (let ([dst (vec-with-cap #:types (RaftMember) len)])
      (loop ([i : u64 0]) #:invariant (<= i len)
        (when (< i len)
          (let-view ([m (slice-at s i)])
            (vec-push! dst (raft-member-clone m)))
          (recur (+! i 1))))
      dst)))

(define-fn (vec-voter-count [ms : (Ref (Vec RaftMember))]) -> u64
  (let-view ([(s len) (vec-slice ms)])
    (loop ([i : u64 0] [cnt : u64 0]) #:invariant (and (<= i len) (<= cnt i))
      (if (< i len)
          (let ([v (let-view ([m (slice-at s i)]) (field m is-voter))])
            (recur (+! i 1) (if (= v 1) (+! cnt 1) cnt)))
          cnt))))

(define-fn (vec-find-member-slot [ms : (Ref (Vec RaftMember))] [peer-id : u64]) -> i64
  (let-view ([(s len) (vec-slice ms)])
    (loop ([i : u64 0]) #:invariant (<= i len)
      (if (< i len)
          (let ([nid (let-view ([m (slice-at s i)]) (field m node-id))])
            (if (= nid peer-id)
                (zext i64 i)
                (recur (+! i 1))))
          -1))))

(define-fn (raft-node-member-count [n : (Ref RaftNode)]) -> u64
  (let-view ([ms (field n members)]) (vec-len ms)))

(define-fn (raft-node-voter-count [n : (Ref RaftNode)]) -> u64
  (let-view ([ms (field n members)]) (vec-voter-count ms)))

(define-fn (quorum-size [n : (Ref RaftNode)]) -> u64
  (let ([vc (raft-node-voter-count n)])
    (if (= vc 0) 1 (+ (/ vc 2) 1))))

(define-fn (find-peer-slot [n : (Ref RaftNode)] [peer-id : u64]) -> i64
  (let-view ([ms (field n members)])
    (vec-find-member-slot ms peer-id)))

(define-fn (member-id-at [n : (Ref RaftNode)] [slot : u64]) -> u64
  (let-view ([ms (field n members)])
    (let-view ([(s len) (vec-slice ms)])
      (if (< slot len)
          (let-view ([m (slice-at s slot)]) (field m node-id))
          0))))

(define-fn (member-is-voter-at? [n : (Ref RaftNode)] [slot : u64]) -> bool
  (let-view ([ms (field n members)])
    (let-view ([(s len) (vec-slice ms)])
      (if (< slot len)
          (let-view ([m (slice-at s slot)]) (= (field m is-voter) 1))
          #f))))

(define-fn (raft-node-self-is-voter? [n : (Ref RaftNode)]) -> bool
  (let ([slot (find-peer-slot n (field n self-id))])
    (if (>= slot 0)
        (member-is-voter-at? n (sext u64 slot))
        #f)))

(define-fn (raft-node-member-clone [n : (Ref RaftNode)] [slot : u64]
                                   [out-found : (Mut u8)]) -> RaftMember
  (let-view ([ms (field n members)])
    (let-view ([(s len) (vec-slice ms)])
      (if (< slot len)
          (begin
            (mut-set! out-found (trunc u8 1))
            (let-view ([m (slice-at s slot)]) (raft-member-clone m)))
          (begin
            (mut-set! out-found (trunc u8 0))
            (raft-member-new 0 (trunc u8 0) (bytes-empty) (bytes-empty) (bytes-empty)))))))

(define-fn (raft-node-last-pinned-snap [n : (Ref RaftNode)]) -> Bytes
  (bytes-clone (field (field n last-checkpoint) pinned-snap)))

;; Apply one validated Raft §4.1 single-server membership change onto `ms`.
;; Returns #t on success, #f if invalid (e.g. removing/demoting last voter or exceeding max members).
(define-fn (apply-config-change-to-vec! [ms : (Mut (Vec RaftMember))]
                                        [chg : (Ref ConfigChange)]) -> bool
  (let* ([kind (field chg kind)]
         [nid  (field (field chg member) node-id)]
         [slot (vec-find-member-slot ms nid)])
    (when (= nid 0)
      (return #f))
    (cond
      [(= kind CFG_ADD_LEARNER)
       (if (>= slot 0)
           (let ([uslot (sext u64 slot)])
             (let-view #:mut ([(s len) (vec-mut-slice ms)])
               (when (< uslot len)
                 (let-view #:mut ([m (slice-at s uslot)])
                   (when (> (bytes-len (field (field chg member) raft-addr)) 0)
                     (set-field! m raft-addr (bytes-clone (field (field chg member) raft-addr))))
                   (when (> (bytes-len (field (field chg member) http-url)) 0)
                     (set-field! m http-url (bytes-clone (field (field chg member) http-url))))
                   (when (> (bytes-len (field (field chg member) tls-pin)) 0)
                     (set-field! m tls-pin (bytes-clone (field (field chg member) tls-pin)))))))
             #t)
           (if (>= (vec-len ms) MAX_CLUSTER_MEMBERS)
               #f
               (begin
                 (vec-push! ms (RaftMember nid (trunc u8 0)
                                           (bytes-clone (field (field chg member) raft-addr))
                                           (bytes-clone (field (field chg member) http-url))
                                           (bytes-clone (field (field chg member) tls-pin))))
                 #t)))]
      [(= kind CFG_PROMOTE_VOTER)
       (if (>= slot 0)
           (let ([uslot (sext u64 slot)])
             (let-view #:mut ([(s len) (vec-mut-slice ms)])
               (when (< uslot len)
                 (let-view #:mut ([m (slice-at s uslot)])
                   (set-field! m is-voter (trunc u8 1))
                   (when (> (bytes-len (field (field chg member) raft-addr)) 0)
                     (set-field! m raft-addr (bytes-clone (field (field chg member) raft-addr))))
                   (when (> (bytes-len (field (field chg member) http-url)) 0)
                     (set-field! m http-url (bytes-clone (field (field chg member) http-url))))
                   (when (> (bytes-len (field (field chg member) tls-pin)) 0)
                     (set-field! m tls-pin (bytes-clone (field (field chg member) tls-pin)))))))
             #t)
           (if (>= (vec-len ms) MAX_CLUSTER_MEMBERS)
               #f
               (begin
                 (vec-push! ms (RaftMember nid (trunc u8 1)
                                           (bytes-clone (field (field chg member) raft-addr))
                                           (bytes-clone (field (field chg member) http-url))
                                           (bytes-clone (field (field chg member) tls-pin))))
                 #t)))]
      [(= kind CFG_DEMOTE_LEARNER)
       (if (< slot 0)
           #f
           (let ([uslot (sext u64 slot)]
                 [vc (vec-voter-count ms)])
             (let ([was-voter : bool
                     (let-view ([(s len) (vec-slice ms)])
                       (if (< uslot len)
                           (let-view ([m (slice-at s uslot)]) (= (field m is-voter) 1))
                           #f))])
               (if (and was-voter (<= vc 1))
                   #f
                   (begin
                     (let-view #:mut ([(s len) (vec-mut-slice ms)])
                       (when (< uslot len)
                         (let-view #:mut ([m (slice-at s uslot)])
                           (set-field! m is-voter (trunc u8 0)))))
                     #t)))))]
      [(= kind CFG_REMOVE_NODE)
       (if (< slot 0)
           #f
           (let ([uslot (sext u64 slot)]
                 [vc (vec-voter-count ms)])
             (let ([was-voter : bool
                     (let-view ([(s len) (vec-slice ms)])
                       (if (< uslot len)
                           (let-view ([m (slice-at s uslot)]) (= (field m is-voter) 1))
                           #f))])
               (if (and was-voter (<= vc 1))
                   #f
                   (let ([kept (vec-new #:types (RaftMember))])
                     (let-view ([(s len) (vec-slice ms)])
                       (loop ([i : u64 0]) #:invariant (<= i len)
                         (when (< i len)
                           (when (!= i uslot)
                             (let-view ([m (slice-at s i)])
                               (vec-push! kept (raft-member-clone m))))
                           (recur (+! i 1)))))
                     (let ([_old (vec-clear! ms)])
                       (let-view ([(ks kn) (vec-slice kept)])
                         (loop ([j : u64 0]) #:invariant (<= j kn)
                           (when (< j kn)
                             (let-view ([m (slice-at ks j)])
                               (vec-push! ms (raft-member-clone m)))
                             (recur (+! j 1))))))
                     #t)))))]
      [else #f])))

;; Compute exact membership vector at `max-index` (`base-members` + all OP_CONFIG entries <= max-index).
(define-fn (raft-node-members-at-index-clone [n : (Ref RaftNode)] [max-index : u64]) -> (Vec RaftMember)
  (let ([ms (clone-member-vec (field n base-members))])
    (let-view ([lg (field n log)])
      (let-view ([(s len) (vec-slice lg)])
        (loop ([i : u64 0]) #:invariant (<= i len)
          (when (< i len)
            (let-view ([e (slice-at s i)])
              (when (and (= (field e op) OP_CONFIG)
                         (<= (field e index) max-index))
                (let-view ([(ds dn) (bytes-slice (field e data))])
                  (ignore (handle
                            (let ([chg (decode-config-change ds dn)])
                              (apply-config-change-to-vec! ms chg))
                            [(BadFrame) #f])))))
            (recur (+! i 1))))))
    ms))

;; Recompute active `members`, `config-index`, and peer-indexed tracking vectors from
;; `base-members` + all `OP_CONFIG` entries in `n.log`. Preserves next/match/votes for
;; surviving peers and safely realigns `pending-reads` ack vectors.
(define-fn (recompute-membership! [n : (Mut RaftNode)] [emit-evt : bool]) -> Unit
  (let ([new-ms (clone-member-vec (field n base-members))])
    (var [last-cfg : u64 0])
    (let-view ([lg (field n log)])
      (let-view ([(s len) (vec-slice lg)])
        (loop ([i : u64 0]) #:invariant (<= i len)
          (when (< i len)
            (let-view ([e (slice-at s i)])
              (when (= (field e op) OP_CONFIG)
                (let-view ([(ds dn) (bytes-slice (field e data))])
                  (let ([ok (handle
                              (let ([chg (decode-config-change ds dn)])
                                (apply-config-change-to-vec! new-ms chg))
                              [(BadFrame) #f])])
                    (when ok
                      (set! last-cfg (field e index)))))))
            (recur (+! i 1))))))

    (let* ([new-cnt (vec-len new-ms)]
           [last-idx (raft-node-last-log-index n)]
           [self-id (field n self-id)]
           [new-pvotes (vec-with-cap #:types (u8) new-cnt)]
           [new-votes  (vec-with-cap #:types (u8) new-cnt)]
           [new-nexts  (vec-with-cap #:types (u64) new-cnt)]
           [new-flights (vec-with-cap #:types (u64) new-cnt)]
           [new-rewinds (vec-with-cap #:types (u64) new-cnt)]
           [new-matchs (vec-with-cap #:types (u64) new-cnt)])
      (loop ([i : u64 0]) #:invariant (<= i new-cnt)
        (when (< i new-cnt)
          (let* ([nid (let-view ([(ns nlen) (vec-slice new-ms)])
                        (if (< i nlen) (let-view ([m (slice-at ns i)]) (field m node-id)) 0))]
                 [oslot (find-peer-slot n nid)])
            (if (>= oslot 0)
                (let ([uos (sext u64 oslot)])
                  (vec-push! new-pvotes
                    (let-view ([pv (field n pre-votes-granted)])
                      (let-view ([(s len) (vec-slice pv)]) (if (< uos len) (slice-ref s uos) (trunc u8 0)))))
                  (vec-push! new-votes
                    (let-view ([vs (field n votes-granted)])
                      (let-view ([(s len) (vec-slice vs)]) (if (< uos len) (slice-ref s uos) (trunc u8 0)))))
                  (vec-push! new-nexts
                    (let-view ([nx (field n next-index)])
                      (let-view ([(s len) (vec-slice nx)]) (if (< uos len) (slice-ref s uos) (+ last-idx 1)))))
                  (vec-push! new-flights
                    (let-view ([fx (field n inflight-from)])
                      (let-view ([(s len) (vec-slice fx)]) (if (< uos len) (slice-ref s uos) (+ last-idx 1)))))
                  (vec-push! new-rewinds
                    (let-view ([rx (field n rewind-seq)])
                      (let-view ([(s len) (vec-slice rx)]) (if (< uos len) (slice-ref s uos) 0))))
                  (vec-push! new-matchs
                    (let-view ([mx (field n match-index)])
                      (let-view ([(s len) (vec-slice mx)]) (if (< uos len) (slice-ref s uos) 0)))))
                (begin
                  (vec-push! new-pvotes (trunc u8 0))
                  (vec-push! new-votes (trunc u8 0))
                  (vec-push! new-nexts 1)
                  (vec-push! new-flights 1)
                  (vec-push! new-rewinds 0)
                  (vec-push! new-matchs (if (= nid self-id) last-idx 0)))))
          (recur (+! i 1))))

      ;; Realign pending ReadIndex ack vectors to the new member slots
      (let ([old-pr (replace-field! n pending-reads (vec-new #:types (ReadIndexReq)))]
            [new-pr (vec-new #:types (ReadIndexReq))])
        (let-view ([(prs prn) (vec-slice old-pr)])
          (loop ([r-idx : u64 0]) #:invariant (<= r-idx prn)
            (when (< r-idx prn)
              (let-view ([r (slice-at prs r-idx)])
                (let ([nacks (vec-with-cap #:types (u8) new-cnt)])
                  (loop ([j : u64 0]) #:invariant (<= j new-cnt)
                    (when (< j new-cnt)
                      (let* ([nid (let-view ([(ns nlen) (vec-slice new-ms)])
                                    (if (< j nlen) (let-view ([m (slice-at ns j)]) (field m node-id)) 0))]
                             [oslot (find-peer-slot n nid)])
                        (if (>= oslot 0)
                            (let ([uos (sext u64 oslot)])
                              (vec-push! nacks
                                (let-view ([oa (field r acks)])
                                  (let-view ([(as al) (vec-slice oa)])
                                    (if (< uos al) (slice-ref as uos) (trunc u8 0))))))
                            (vec-push! nacks (if (= nid self-id) (trunc u8 1) (trunc u8 0)))))
                      (recur (+! j 1))))
                  (vec-push! new-pr (ReadIndexReq (field r req-id) (field r read-index) (field r need-seq) nacks))))
              (recur (+! r-idx 1)))))
        (set-field! n pending-reads new-pr))

      (set-field! n members new-ms)
      (set-field! n pre-votes-granted new-pvotes)
      (set-field! n votes-granted new-votes)
      (set-field! n next-index new-nexts)
      (set-field! n inflight-from new-flights)
      (set-field! n rewind-seq new-rewinds)
      (set-field! n match-index new-matchs)
      (set-field! n config-index last-cfg)
      (when emit-evt
        (emit-action! n (raft-action-config-changed last-cfg))))))

(define-fn (raft-node-last-log-index [n : (Ref RaftNode)]) -> u64
  (let ([len (let-view ([lg (field n log)]) (vec-len lg))])
    (+ (field n compact-index) len)))

(define-fn (raft-node-last-log-term [n : (Ref RaftNode)]) -> u64
  (let-view ([lg (field n log)])
    (let-view ([(s len) (vec-slice lg)])
      (if (= len 0)
          (field n compact-term)
          (let-view ([last (slice-at s (- len 1))])
            (field last term))))))

(define-fn (raft-node-log-len [n : (Ref RaftNode)]) -> u64
  (let-view ([lg (field n log)])
    (vec-len lg)))

(define-fn (log-term-at [n : (Ref RaftNode)] [idx : u64]) -> u64
  (let ([cidx (field n compact-index)])
    (cond
      [(= idx 0) 0]
      [(= idx cidx) (field n compact-term)]
      [(< idx cidx) 0]
      [else
       (let ([off (- idx (+ cidx 1))])
         (let-view ([lg (field n log)])
           (let-view ([(s len) (vec-slice lg)])
             (if (< off len)
                 (let-view ([e (slice-at s off)])
                   (field e term))
                 0))))])))

(define-fn (raft-node-get-entry-clone [n : (Ref RaftNode)] [idx : u64]
                                      [out-found : (Mut u8)]) -> RaftLogEntry
  (let ([cidx (field n compact-index)])
    (if (<= idx cidx)
        (begin
          (mut-set! out-found (trunc u8 0))
          (raft-entry-noop 0 0 0))
        (let ([off (- idx (+ cidx 1))])
          (let-view ([lg (field n log)])
            (let-view ([(s len) (vec-slice lg)])
              (if (< off len)
                  (begin
                    (mut-set! out-found (trunc u8 1))
                    (let-view ([e (slice-at s off)])
                      (raft-entry-clone e)))
                  (begin
                    (mut-set! out-found (trunc u8 0))
                    (raft-entry-noop 0 0 0)))))))))

(define-fn (emit-action! [n : (Mut RaftNode)] [act : RaftAction]) -> Unit
  (let-view #:mut ([acts (field n actions)])
    (vec-push! acts act)))

(define-fn (emit-persist-vote! [n : (Mut RaftNode)]) -> Unit
  (let* ([st (VoteDiskState (field n current-term)
                            (field n voted-for)
                            (field n compact-index)
                            (field n compact-term))]
         [buf (encode-vote-state st)])
    (emit-action! n (raft-action-persist-vote (field n current-term)
                                              (field n voted-for)
                                              buf))))

;; ============================================================================
;; Construction & Accessors
;; ============================================================================

(define-fn (raft-node-new-with-members [self-id : u64]
                                       [init-members : (Vec RaftMember)]
                                       [heartbeat-ms : u64]
                                       [election-min-ms : u64]
                                       [election-max-ms : u64]
                                       [seed : u64]
                                       [now-ms : u64]) -> RaftNode
  (let* ([np (vec-len init-members)]
         [base-ms (clone-member-vec init-members)]
         [pvotes (vec-with-cap #:types (u8) np)]
         [votes  (vec-with-cap #:types (u8) np)]
         [nexts  (vec-with-cap #:types (u64) np)]
         [flights (vec-with-cap #:types (u64) np)]
         [rewinds (vec-with-cap #:types (u64) np)]
         [matchs (vec-with-cap #:types (u64) np)])
    (loop ([i : u64 0]) #:invariant (<= i np)
      (when (< i np)
        (vec-push! pvotes (trunc u8 0))
        (vec-push! votes (trunc u8 0))
        (vec-push! nexts 1)
        (vec-push! flights 1)
        (vec-push! rewinds 0)
        (vec-push! matchs 0)
        (recur (+! i 1))))
    (let* ([hb (if (> heartbeat-ms 0) heartbeat-ms 50)]
           [emin (if (> election-min-ms hb) election-min-ms (* hb 3))]
           [emax (if (> election-max-ms emin) election-max-ms (* emin 2))]
           [mix (bitxor (* self-id #x517cc1b727220a95) seed)])
      (var [node : RaftNode
             (RaftNode self-id init-members base-ms 0 ROLE_FOLLOWER 0 0 0 0 0
                       (vec-new #:types (RaftLogEntry))
                       0 0 (checkpoint-payload-new 0 0)
                       hb emin emax now-ms (+ now-ms emin) now-ms mix
                       (trunc u8 0) pvotes votes nexts flights rewinds matchs 0
                       (vec-new #:types (ReadIndexReq))
                       (vec-new #:types (RaftAction)))])
      (reset-election-timer! node now-ms)
      node)))

(define-fn (raft-node-new [self-id : u64]
                          [peer-ids-in : (Ref (Slice u64 np))] [np : u64]
                          [heartbeat-ms : u64]
                          [election-min-ms : u64]
                          [election-max-ms : u64]
                          [seed : u64]
                          [now-ms : u64]) -> RaftNode
  (let ([ms (vec-with-cap #:types (RaftMember) np)])
    (loop ([i : u64 0]) #:invariant (<= i np)
      (when (< i np)
        (vec-push! ms (raft-member-new (slice-ref peer-ids-in i) (trunc u8 1)
                                       (bytes-empty) (bytes-empty) (bytes-empty)))
        (recur (+! i 1))))
    (raft-node-new-with-members self-id ms heartbeat-ms election-min-ms election-max-ms seed now-ms)))

(define-fn (raft-node-role [n : (Ref RaftNode)]) -> u8 (field n role))
(define-fn (raft-node-term [n : (Ref RaftNode)]) -> u64 (field n current-term))
(define-fn (raft-node-voted-for [n : (Ref RaftNode)]) -> u64 (field n voted-for))
(define-fn (raft-node-leader-id [n : (Ref RaftNode)]) -> u64 (field n leader-id))
(define-fn (raft-node-self-id [n : (Ref RaftNode)]) -> u64 (field n self-id))
(define-fn (raft-node-commit-index [n : (Ref RaftNode)]) -> u64 (field n commit-index))
(define-fn (raft-node-last-applied [n : (Ref RaftNode)]) -> u64 (field n last-applied))
(define-fn (raft-node-compact-index [n : (Ref RaftNode)]) -> u64 (field n compact-index))
(define-fn (raft-node-compact-term [n : (Ref RaftNode)]) -> u64 (field n compact-term))

(define-fn (raft-node-set-last-applied! [n : (Mut RaftNode)] [idx : u64]) -> Unit
  (when (> idx (field n last-applied))
    (set-field! n last-applied idx)))

(define-fn (raft-node-set-last-checkpoint! [n : (Mut RaftNode)]
                                           [cp : CheckpointPayload]) -> Unit
  (set-field! n last-checkpoint cp))

(define-fn (raft-node-action-count [n : (Ref RaftNode)]) -> u64
  (let-view ([acts (field n actions)])
    (vec-len acts)))

(define-fn (raft-node-drain-actions! [n : (Mut RaftNode)]) -> (Vec RaftAction)
  (replace-field! n actions (vec-new #:types (RaftAction))))

;; ============================================================================
;; Recovery from Disk (`vote.meta` + `raft.wal`)
;; ============================================================================

(define-fn (raft-node-load-vote! [n : (Mut RaftNode)] [st : (Ref VoteDiskState)]) -> Unit
  (set-field! n current-term (field st current-term))
  (set-field! n voted-for (field st voted-for))
  (set-field! n compact-index (field st compact-index))
  (set-field! n compact-term (field st compact-term))
  (when (< (field n commit-index) (field st compact-index))
    (set-field! n commit-index (field st compact-index)))
  (when (< (field n last-applied) (field st compact-index))
    (set-field! n last-applied (field st compact-index))))

;; Restore durable `checkpoint.meta` on startup (must be >= vote.meta's compact-index).
(define-fn (raft-node-load-checkpoint! [n : (Mut RaftNode)] [cp : (Ref CheckpointPayload)]) -> bool
  (let ([fidx  (field cp flushed-index)]
        [fterm (field cp flushed-term)]
        [cidx  (field n compact-index)])
    (when (< fidx cidx)
      (return #f))
    (set-field! n last-checkpoint (checkpoint-payload-clone cp))
    (let ([has-ms (> (let-view ([ms (field cp members)]) (vec-len ms)) 0)])
      (when has-ms
        (set-field! n base-members (clone-member-vec (field cp members)))))
    (when (> fidx cidx)
      (drop-log-prefix! n fidx fterm)
      (when (< (field n commit-index) fidx)
        (set-field! n commit-index fidx))
      (when (< (field n last-applied) fidx)
        (set-field! n last-applied fidx)))
    (when (> (let-view ([ms (field cp members)]) (vec-len ms)) 0)
      (recompute-membership! n #t))
    #t))

;; Drop entries <= new-cidx from in-memory log, preserving suffix > new-cidx.
(define-fn (drop-log-prefix! [n : (Mut RaftNode)] [new-cidx : u64] [new-cterm : u64]) -> Unit
  (let ([old-cidx (field n compact-index)])
    (when (> new-cidx old-cidx)
      ;; Swap the kept suffix to the front; the entries themselves are not copied.
      (let-view #:mut ([lg (field n log)])
        (let* ([len (vec-len lg)]
               [cut (min (- new-cidx old-cidx) len)])
          (loop ([i : u64 cut]) #:invariant (<= i len)
            (when (< i len)
              (ignore (vec-swap! lg (- i cut) i))
              (recur (+! i 1))))
          (vec-truncate! lg (- len cut))))
      (set-field! n compact-index new-cidx)
      (set-field! n compact-term new-cterm))))

;; Replay scanned WAL records into an empty (post-`load-vote!`) RaftNode.
;; Returns `#t` on valid monotonic log, `#f` if WAL contains an impossible gap.
(define-fn (raft-node-replay-wal! [n : (Mut RaftNode)] [scan : (Ref WalScanResult)]) -> bool
  (let-view ([recs (field scan records)])
    (let-view ([(s cnt) (vec-slice recs)])
      (loop ([i : u64 0]) #:invariant (<= i cnt)
        (if (< i cnt)
            (let ([step-ok
                    (let-view ([rec (slice-at s i)])
                      (match rec
                        [(WalEntry ent)
                         (let ([eidx (field ent index)]
                               [cidx (field n compact-index)]
                               [last (raft-node-last-log-index n)])
                           (cond
                             [(<= eidx cidx) #t]
                             [(<= eidx last)
                              ;; Overwrite overlapping suffix (possible if crash happened after truncate)
                              (let ([keep-len (- eidx (+ cidx 1))])
                                (let-view #:mut ([lg (field n log)])
                                  (vec-truncate! lg keep-len)
                                  (vec-push! lg (raft-entry-clone ent))))
                              #t]
                             [(= eidx (+ last 1))
                              (let-view #:mut ([lg (field n log)])
                                (vec-push! lg (raft-entry-clone ent)))
                              #t]
                             [else #f]))]
                        [(WalTruncate keep-through)
                         ;; Below the checkpoint, nothing recorded so far survives. (The entries the
                         ;; checkpoint covers stay in the file until the WAL is rewritten.)
                         (let* ([cidx (field n compact-index)]
                                [keep-len (- (max keep-through cidx) cidx)])
                           (let-view #:mut ([lg (field n log)])
                             (when (< keep-len (vec-len lg))
                               (vec-truncate! lg keep-len)))
                           #t)]
                        [(WalCompact new-cidx new-cterm)
                         (when (> new-cidx (field n compact-index))
                           (let ([new-base (raft-node-members-at-index-clone n new-cidx)])
                             (set-field! n base-members new-base))
                           (drop-log-prefix! n new-cidx new-cterm)
                           (when (< (field n commit-index) new-cidx)
                             (set-field! n commit-index new-cidx))
                           (when (< (field n last-applied) new-cidx)
                             (set-field! n last-applied new-cidx)))
                         #t]))])
              (if step-ok
                  (recur (+! i 1))
                  #f))
            (begin
              (recompute-membership! n #t)
              #t))))))

;; Encode retained log entries from index `from` on, stopping once `max-bytes` is reached (but
;; always at least one). `out-next` is the first index left out.
(define-fn (raft-node-encode-wal-range [n : (Ref RaftNode)] [from : u64] [max-bytes : u64]
                                       [out-next : (Mut u64)]) -> Bytes
  (let ([out (bytes-with-cap 4096)]
        [first (+ (field n compact-index) 1)])
    (let-view ([lg (field n log)])
      (let-view ([(s len) (vec-slice lg)])
        (let ([start (if (> from first) (min (- from first) len) 0)])
          (loop ([i : u64 start]) #:invariant (<= i len)
            (if (and (< i len) (< (bytes-len out) max-bytes))
                (begin
                  (let-view ([e (slice-at s i)])
                    (let ([f (encode-wal-entry e)])
                      (bytes-append! out f)))
                  (recur (+! i 1)))
                (mut-set! out-next (+ first i)))))))
    out))

;; ============================================================================
;; Term Transitions, Elections & Replication Helpers
;; ============================================================================

(define-fn (step-down! [n : (Mut RaftNode)] [new-term : u64] [now-ms : u64]) -> Unit
  (set-field! n current-term new-term)
  (set-field! n voted-for 0)
  (set-field! n role ROLE_FOLLOWER)
  (set-field! n leader-id 0)
  (set-field! n pre-voting (trunc u8 0))
  (set-field! n pending-reads (vec-new #:types (ReadIndexReq)))
  (reset-election-timer! n now-ms)
  (emit-persist-vote! n))

(define-fn (count-voter-flags [flags : (Ref (Vec u8))]
                              [mems : (Ref (Vec RaftMember))]) -> u64
  (let-view ([(fs fn) (vec-slice flags)])
    (let-view ([(ms mn) (vec-slice mems)])
      (let ([lim (min fn mn)])
        (loop ([i : u64 0] [cnt : u64 0]) #:invariant (and (<= i lim) (<= cnt i))
          (if (< i lim)
              (let ([is-v (let-view ([m (slice-at ms i)]) (= (field m is-voter) 1))])
                (recur (+! i 1) (if (and is-v (= (slice-ref fs i) 1)) (+! cnt 1) cnt)))
              cnt))))))

(define-fn (count-voter-matches [matchs : (Ref (Vec u64))]
                                [mems : (Ref (Vec RaftMember))]
                                [cand : u64]) -> u64
  (let-view ([(xs xn) (vec-slice matchs)])
    (let-view ([(ms mn) (vec-slice mems)])
      (let ([lim (min xn mn)])
        (loop ([i : u64 0] [cnt : u64 0]) #:invariant (and (<= i lim) (<= cnt i))
          (if (< i lim)
              (let ([is-v (let-view ([m (slice-at ms i)]) (= (field m is-voter) 1))])
                (recur (+! i 1) (if (and is-v (>= (slice-ref xs i) cand)) (+! cnt 1) cnt)))
              cnt))))))

(define-fn (try-resolve-reads! [n : (Mut RaftNode)]) -> Unit
  (when (!= (field n role) ROLE_LEADER)
    (set-field! n pending-reads (vec-new #:types (ReadIndexReq)))
    (return (void)))
  (let ([nreads (let-view ([pr (field n pending-reads)]) (vec-len pr))])
    (when (= nreads 0)
      (return (void)))
    (let ([q (quorum-size n)]
          [com (field n commit-index)]
          [old (replace-field! n pending-reads (vec-new #:types (ReadIndexReq)))]
          [keep (vec-new #:types (ReadIndexReq))])
      (let-view ([(rs rn) (vec-slice old)])
        (loop ([i : u64 0]) #:invariant (<= i rn)
          (when (< i rn)
            (let-view ([r (slice-at rs i)])
              (let ([acked (let-view ([mems (field n members)])
                             (count-voter-flags (field r acks) mems))])
                (if (and (>= acked q) (>= com (field r read-index)))
                    (emit-action! n (raft-action-read-ready (field r req-id) (field r read-index)))
                    (vec-push! keep (read-index-req-clone r)))))
            (recur (+! i 1)))))
      (set-field! n pending-reads keep))))

(define-fn (record-read-acks! [n : (Mut RaftNode)] [uslot : u64] [resp-seq : u64]) -> Unit
  (when (= resp-seq 0)
    (return (void)))
  (let-view #:mut ([pr (field n pending-reads)])
    (let-view #:mut ([(rs rn) (vec-mut-slice pr)])
      (loop ([i : u64 0]) #:invariant (<= i rn)
        (when (< i rn)
          (let-view #:mut ([r (slice-at rs i)])
            (when (>= resp-seq (field r need-seq))
              (let-view #:mut ([as (field r acks)])
                (ignore (vec-set! as uslot (trunc u8 1))))))
          (recur (+! i 1)))))))

(define-fn (peer-next-index [n : (Ref RaftNode)] [slot : u64]) -> u64
  (let-view ([ns (field n next-index)])
    (let-view ([(s len) (vec-slice ns)])
      (if (< slot len) (slice-ref s slot) 1))))

(define-fn (peer-inflight-from [n : (Ref RaftNode)] [slot : u64]) -> u64
  (let-view ([fs (field n inflight-from)])
    (let-view ([(s len) (vec-slice fs)])
      (if (< slot len) (slice-ref s slot) 1))))

(define-fn (set-peer-next-index! [n : (Mut RaftNode)] [slot : u64] [idx : u64]) -> Unit
  (let-view #:mut ([ns (field n next-index)])
    (ignore (vec-set! ns slot idx))))

;; Forget what is in flight to a peer and resume sending from `idx`. Everything in flight will be
;; rejected too; `hb-seq` moves on so those replies can be told from replies to what is sent next.
(define-fn (rewind-peer! [n : (Mut RaftNode)] [slot : u64] [idx : u64]) -> Unit
  (set-peer-next-index! n slot idx)
  (let-view #:mut ([fs (field n inflight-from)])
    (ignore (vec-set! fs slot idx)))
  (let ([seq (field n hb-seq)])
    (let-view #:mut ([rs (field n rewind-seq)])
      (ignore (vec-set! rs slot seq)))
    (set-field! n hb-seq (+ seq 1))))

(define-fn (peer-rewind-seq [n : (Ref RaftNode)] [slot : u64]) -> u64
  (let-view ([rs (field n rewind-seq)])
    (let-view ([(s len) (vec-slice rs)])
      (if (< slot len) (slice-ref s slot) 0))))

;; The peer holds everything through `idx`.
(define-fn (ack-peer! [n : (Mut RaftNode)] [slot : u64] [idx : u64]) -> Unit
  (let-view #:mut ([ms (field n match-index)])
    (let ([cur (let-view ([(s len) (vec-slice ms)])
                 (if (< slot len) (slice-ref s slot) 0))])
      (when (> idx cur)
        (ignore (vec-set! ms slot idx)))))
  (when (>= idx (peer-next-index n slot))
    (set-peer-next-index! n slot (+ idx 1)))
  (when (>= idx (peer-inflight-from n slot))
    (let-view #:mut ([fs (field n inflight-from)])
      (ignore (vec-set! fs slot (+ idx 1))))))

(define-fn (entry-wire-bytes [e : (Ref RaftLogEntry)]) -> u64
  (+ 64 (+ (bytes-len (field e key)) (bytes-len (field e data)))))

(define-fn (inflight-window-open? [n : (Ref RaftNode)] [slot : u64]) -> bool
  (let ([cidx (field n compact-index)]
        [from (peer-inflight-from n slot)]
        [next (peer-next-index n slot)])
    (cond
      [(<= next from) #t]
      [(>= (- next from) MAX_INFLIGHT_ENTRIES) #f]
      [else
       (let ([start (if (> from cidx) (- from (+ cidx 1)) 0)]
             [stop  (if (> next cidx) (- next (+ cidx 1)) 0)])
         (let-view ([lg (field n log)])
           (let-view ([(s len) (vec-slice lg)])
             (let ([lim (min stop len)])
               (if (> start lim)
                   #t
                   (loop ([i : u64 start] [acc : u64 0]) #:invariant (<= i lim)
                     (cond
                       [(>= acc MAX_INFLIGHT_BYTES) #f]
                       [(< i lim)
                        (let ([sz (let-view ([e (slice-at s i)]) (entry-wire-bytes e))])
                          (recur (+! i 1) (+ acc sz)))]
                       [else #t])))))))])))

;; Send one message to a peer: the next batch of unsent entries if the window allows, otherwise
;; an empty heartbeat if `must-send`. Returns #t if it sent entries.
;;
;; `next-index` advances as entries are sent, not when they are acknowledged. If they are lost,
;; the next heartbeat's `prev-log-index` is past the end of the peer's log; the peer rejects it
;; and `handle-append-entries-resp!` rewinds.
(define-fn (send-replication-to-slot! [n : (Mut RaftNode)] [slot : u64] [must-send : bool]) -> bool
  (let ([peer-id (member-id-at n slot)])
    (when (or (= peer-id 0) (= peer-id (field n self-id)))
      (return #f))
    (let ([ni (peer-next-index n slot)]
          [cidx (field n compact-index)])
      (when (<= ni cidx)
        ;; Follower is behind our S3 compaction watermark -> send lightweight S3 snapshot!
        (when must-send
          (let* ([cp (checkpoint-payload-clone (field n last-checkpoint))]
                 [msg (MsgInstallS3Snap (field n current-term)
                                        (field n self-id)
                                        cidx
                                        (field n compact-term)
                                        cp)]
                 [frame (encode-install-s3-snap msg)])
            (emit-action! n (raft-action-send peer-id frame))))
        (return #f))
      (let* ([prev-idx (- ni 1)]
             [prev-term (log-term-at n prev-idx)]
             [ents (vec-new #:types (RaftLogEntry))]
             [start-off (- ni (+ cidx 1))])
        (when (inflight-window-open? n slot)
          (let-view ([lg (field n log)])
            (let-view ([(s len) (vec-slice lg)])
              (when (< start-off len)
                (loop ([i : u64 start-off] [cnt : u64 0] [bytes-acc : u64 0])
                      #:invariant (<= i len)
                  (when (and (< i len) (< cnt MAX_APPEND_ENTRIES_PER_RPC))
                    (let-view ([e (slice-at s i)])
                      (let ([esz (entry-wire-bytes e)])
                        (when (or (= cnt 0) (<= (+ bytes-acc esz) MAX_APPEND_BYTES_PER_RPC))
                          (vec-push! ents (raft-entry-clone e))
                          (recur (+! i 1) (+! cnt 1) (+ bytes-acc esz)))))))))))
        (let ([nents (vec-len ents)])
          (when (or must-send (> nents 0))
            (let* ([msg (MsgAppendEntries (field n current-term)
                                          (field n self-id)
                                          prev-idx
                                          prev-term
                                          (field n commit-index)
                                          (field n hb-seq)
                                          ents)]
                   [frame (encode-append-entries msg)])
              (emit-action! n (raft-action-send peer-id frame))
              (set-peer-next-index! n slot (+ ni nents))))
          (> nents 0))))))

;; Send everything the peer's window has room for, and at least one message if `must-send`.
(define-fn (replicate-to-slot! [n : (Mut RaftNode)] [slot : u64] [must-send : bool]) -> Unit
  (when (send-replication-to-slot! n slot must-send)
    (loop ()
      (when (send-replication-to-slot! n slot #f)
        (recur)))))

(define-fn (broadcast-replication! [n : (Mut RaftNode)] [now-ms : u64]) -> Unit
  (set-field! n last-heartbeat-ms now-ms)
  (set-field! n hb-seq (+ (field n hb-seq) 1))
  (let ([np (raft-node-member-count n)])
    (loop ([i : u64 0]) #:invariant (<= i np)
      (when (< i np)
        (replicate-to-slot! n i #t)
        (recur (+! i 1))))))

;; Raft §4.2.2: once a configuration removing or demoting this leader commits,
;; broadcast the commit watermark once to remaining members and step down.
(define-fn (maybe-step-down-nonvoter-leader! [n : (Mut RaftNode)] [now-ms : u64]) -> Unit
  (when (and (= (field n role) ROLE_LEADER)
             (not (raft-node-self-is-voter? n))
             (>= (field n commit-index) (field n config-index)))
    (broadcast-replication! n now-ms)
    (set-field! n role ROLE_FOLLOWER)
    (set-field! n leader-id 0)
    (set-field! n pre-voting (trunc u8 0))
    (set-field! n pending-reads (vec-new #:types (ReadIndexReq)))
    (reset-election-timer! n now-ms)))

(define-fn (try-advance-leader-commit! [n : (Mut RaftNode)]) -> Unit
  (when (!= (field n role) ROLE_LEADER)
    (return (void)))
  (let* ([old-commit (field n commit-index)]
         [last-idx (raft-node-last-log-index n)]
         [cur-term (field n current-term)]
         [q (quorum-size n)])
    (when (<= last-idx old-commit)
      (return (void)))
    ;; Scan downwards from last-idx to find highest N in current-term with >= quorum voter matches
    (var [new-commit : u64 old-commit])
    (loop scan ([cand : u64 last-idx]) #:invariant (<= cand last-idx)
      (when (> cand old-commit)
        (if (= (log-term-at n cand) cur-term)
            (let ([matches (let-view ([ms (field n match-index)])
                             (let-view ([mems (field n members)])
                               (count-voter-matches ms mems cand)))])
              (if (>= matches q)
                  (set! new-commit cand)
                  (recur scan (- cand 1))))
            (recur scan (- cand 1)))))
    (let ([nc new-commit])
      (when (> nc old-commit)
        (set-field! n commit-index nc)
        (emit-action! n (raft-action-commit nc))
        (try-resolve-reads! n)))))

(define-fn (become-leader! [n : (Mut RaftNode)] [now-ms : u64]) -> Unit
  (when (not (raft-node-self-is-voter? n))
    (return (void)))
  (set-field! n role ROLE_LEADER)
  (set-field! n leader-id (field n self-id))
  (set-field! n pre-voting (trunc u8 0))
  (set-field! n last-contact-ms now-ms)
  (set-field! n last-heartbeat-ms now-ms)
  (set-field! n pending-reads (vec-new #:types (ReadIndexReq)))
  (let ([last-idx (raft-node-last-log-index n)]
        [self-id (field n self-id)]
        [np (raft-node-member-count n)])
    (loop ([i : u64 0]) #:invariant (<= i np)
      (when (< i np)
        (let ([pid (member-id-at n i)])
          (rewind-peer! n i (+ last-idx 1))
          (let-view #:mut ([ms (field n match-index)])
            (ignore (vec-set! ms i (if (= pid self-id) last-idx 0)))))
        (recur (+! i 1))))
    ;; Append leader no-op in current term (§5.4.2) so prior-term entries can commit
    (ignore (raft-node-propose-noop! n 0 now-ms))))

(define-fn (start-election! [n : (Mut RaftNode)] [now-ms : u64]) -> Unit
  (when (not (raft-node-self-is-voter? n))
    (return (void)))
  (let ([new-term (+ (field n current-term) 1)]
        [self-id (field n self-id)])
    (set-field! n current-term new-term)
    (set-field! n voted-for self-id)
    (set-field! n role ROLE_CANDIDATE)
    (set-field! n leader-id 0)
    (set-field! n pre-voting (trunc u8 0))
    (reset-election-timer! n now-ms)
    (let ([np (raft-node-member-count n)])
      (loop ([i : u64 0]) #:invariant (<= i np)
        (when (< i np)
          (let ([pid (member-id-at n i)])
            (let-view #:mut ([vs (field n votes-granted)])
              (ignore (vec-set! vs i (if (= pid self-id) (trunc u8 1) (trunc u8 0))))))
          (recur (+! i 1)))))
    (emit-persist-vote! n)
    (if (<= (quorum-size n) 1)
        (become-leader! n now-ms)
        (let* ([last-idx (raft-node-last-log-index n)]
               [last-trm (raft-node-last-log-term n)]
               [rv (MsgRequestVote new-term self-id last-idx last-trm)]
               [np (raft-node-member-count n)])
          (loop ([i : u64 0]) #:invariant (<= i np)
            (when (< i np)
              (let ([pid (member-id-at n i)]
                    [is-v (member-is-voter-at? n i)])
                (when (and is-v (!= pid 0) (!= pid self-id))
                  (emit-action! n (raft-action-send pid (encode-request-vote rv)))))
              (recur (+! i 1))))))))

;; Raft §9.6 PreVote: probe quorum before bumping current-term or writing vote.meta,
;; so a partitioned minority node never disrupts a healthy leader on reconnect.
(define-fn (start-pre-vote! [n : (Mut RaftNode)] [now-ms : u64]) -> Unit
  (when (not (raft-node-self-is-voter? n))
    (return (void)))
  (if (<= (quorum-size n) 1)
      (start-election! n now-ms)
      (let ([next-term (+ (field n current-term) 1)]
            [self-id (field n self-id)])
        (set-field! n role ROLE_FOLLOWER)
        (set-field! n leader-id 0)
        (set-field! n pre-voting (trunc u8 1))
        (reset-election-timer! n now-ms)
        (let ([np (raft-node-member-count n)])
          (loop ([i : u64 0]) #:invariant (<= i np)
            (when (< i np)
              (let ([pid (member-id-at n i)])
                (let-view #:mut ([pvs (field n pre-votes-granted)])
                  (ignore (vec-set! pvs i (if (= pid self-id) (trunc u8 1) (trunc u8 0))))))
              (recur (+! i 1)))))
        (let* ([last-idx (raft-node-last-log-index n)]
               [last-trm (raft-node-last-log-term n)]
               [pv (MsgRequestVote next-term self-id last-idx last-trm)]
               [np (raft-node-member-count n)])
          (loop ([i : u64 0]) #:invariant (<= i np)
            (when (< i np)
              (let ([pid (member-id-at n i)]
                    [is-v (member-is-voter-at? n i)])
                (when (and is-v (!= pid 0) (!= pid self-id))
                  (emit-action! n (raft-action-send pid (encode-pre-vote pv)))))
              (recur (+! i 1))))))))

;; ============================================================================
;; Public Event Entry Points
;; ============================================================================

;; Periodic timer tick (call every ~10-25ms from runtime loop).
(define-fn (raft-node-tick! [n : (Mut RaftNode)] [now-ms : u64]) -> Unit
  (let ([role (field n role)])
    (if (= role ROLE_LEADER)
        (begin
          (maybe-step-down-nonvoter-leader! n now-ms)
          (when (and (= (field n role) ROLE_LEADER)
                     (>= now-ms (field n last-heartbeat-ms))
                     (>= (- now-ms (field n last-heartbeat-ms)) (field n heartbeat-ms)))
            (broadcast-replication! n now-ms)))
        (when (and (raft-node-self-is-voter? n)
                   (>= now-ms (field n election-deadline-ms)))
          (start-pre-vote! n now-ms)))))

;; Append a proposal on the leader. Returns assigned Raft log index (> 0), or 0 if not leader.
(define-fn (raft-node-propose! [n : (Mut RaftNode)]
                               [op : u8] [flags : u8] [req-id : u64]
                               [key : Bytes] [expected-etag : Bytes]
                               [base-s3-etag : Bytes] [data : Bytes]
                               [now-ms : u64]) -> u64
  (when (or (!= (field n role) ROLE_LEADER)
            (not (raft-node-self-is-voter? n)))
    (return 0))
  (let* ([idx (+ (raft-node-last-log-index n) 1)]
         [term (field n current-term)]
         [ent (raft-entry-new idx term op flags req-id key expected-etag base-s3-etag data)]
         [wal-frame (encode-wal-entry ent)])
    (let-view #:mut ([lg (field n log)])
      (vec-push! lg ent))
    (let ([slot (find-peer-slot n (field n self-id))])
      (when (>= slot 0)
        (let ([uslot (sext u64 slot)])
          (let-view #:mut ([ms (field n match-index)])
            (ignore (vec-set! ms uslot idx)))
          (let-view #:mut ([ns (field n next-index)])
            (ignore (vec-set! ns uslot (+ idx 1)))))))
    (emit-action! n (raft-action-persist-append idx idx wal-frame))
    (try-advance-leader-commit! n)
    (broadcast-replication! n now-ms)
    idx))

(define-fn (raft-node-propose-noop! [n : (Mut RaftNode)] [req-id : u64] [now-ms : u64]) -> u64
  (raft-node-propose! n OP_NOOP (trunc u8 0) req-id
                      (bytes-empty) (bytes-empty) (bytes-empty) (bytes-empty)
                      now-ms))

;; Propose a Raft §4.1 single-server membership change on the leader.
;; Enforces at-most-one uncommitted config change and current-term commit barrier.
;; Returns assigned Raft log index (> 0) if accepted, or 0 if rejected.
(define-fn (raft-node-propose-config! [n : (Mut RaftNode)]
                                      [req-id : u64]
                                      [chg : (Ref ConfigChange)]
                                      [now-ms : u64]) -> u64
  (when (or (!= (field n role) ROLE_LEADER)
            (not (raft-node-self-is-voter? n)))
    (return 0))
  ;; Raft §4.1: at most one uncommitted configuration change at a time
  (when (> (field n config-index) (field n commit-index))
    (return 0))
  ;; Leader must have committed at least one entry in its current term first
  (when (!= (log-term-at n (field n commit-index)) (field n current-term))
    (return 0))
  ;; Validate against a clone of active membership before mutating log
  (var [trial : (Vec RaftMember) (clone-member-vec (field n members))])
  (when (not (apply-config-change-to-vec! trial chg))
    (return 0))
  (let* ([payload (encode-config-change chg)]
         [idx (+ (raft-node-last-log-index n) 1)]
         [term (field n current-term)]
         [ent (raft-entry-new idx term OP_CONFIG (trunc u8 0) req-id
                              (bytes-empty) (bytes-empty) (bytes-empty) payload)]
         [wal-frame (encode-wal-entry ent)])
    (let-view #:mut ([lg (field n log)])
      (vec-push! lg ent))
    ;; Raft §4.1: configuration takes effect immediately upon log append
    (recompute-membership! n #t)
    (let ([slot (find-peer-slot n (field n self-id))])
      (when (>= slot 0)
        (let ([uslot (sext u64 slot)])
          (let-view #:mut ([ms (field n match-index)])
            (ignore (vec-set! ms uslot idx)))
          (let-view #:mut ([ns (field n next-index)])
            (ignore (vec-set! ns uslot (+ idx 1)))))))
    (emit-action! n (raft-action-persist-append idx idx wal-frame))
    (try-advance-leader-commit! n)
    (maybe-step-down-nonvoter-leader! n now-ms)
    (when (= (field n role) ROLE_LEADER)
      (broadcast-replication! n now-ms))
    idx))

;; Raft §8 zero-WAL linearizable ReadIndex barrier:
;; Confirms leadership via one quorum heartbeat round without appending to `raft.wal`,
;; and ensures commit-index has reached at least one entry from the leader's current term.
;; Emits `ACT_READ_INDEX_READY(req-id, read-index)` once satisfied.
(define-fn (raft-node-read-index! [n : (Mut RaftNode)] [req-id : u64] [now-ms : u64]) -> bool
  (when (or (!= (field n role) ROLE_LEADER)
            (not (raft-node-self-is-voter? n)))
    (return #f))
  (let* ([cur-term (field n current-term)]
         [com (field n commit-index)]
         [ridx (if (= (log-term-at n com) cur-term) com (raft-node-last-log-index n))]
         [next-seq (+ (field n hb-seq) 1)]
         [self-id (field n self-id)]
         [np (raft-node-member-count n)]
         [acks (vec-with-cap #:types (u8) np)])
    (loop ([i : u64 0]) #:invariant (<= i np)
      (when (< i np)
        (let ([pid (member-id-at n i)])
          (vec-push! acks (if (= pid self-id) (trunc u8 1) (trunc u8 0))))
        (recur (+! i 1))))
    (let-view #:mut ([pr (field n pending-reads)])
      (vec-push! pr (ReadIndexReq req-id ridx next-seq acks)))
    (if (<= (quorum-size n) 1)
        (try-resolve-reads! n)
        (broadcast-replication! n now-ms))
    #t))

;; ============================================================================
;; Inbound RPC Handlers
;; ============================================================================

(define-fn (handle-pre-vote! [n : (Mut RaftNode)] [m : (Ref MsgRequestVote)] [now-ms : u64]) -> Unit
  ;; Never mutate current-term, voted-for, or election timers on PreVote!
  (let* ([mterm (field m term)]
         [cid   (field m candidate-id)]
         [cur-term (field n current-term)]
         [my-last-idx (raft-node-last-log-index n)]
         [my-last-trm (raft-node-last-log-term n)]
         [up-to-date (or (> (field m last-log-term) my-last-trm)
                         (and (= (field m last-log-term) my-last-trm)
                              (>= (field m last-log-index) my-last-idx)))]
         [leader-active (and (!= (field n leader-id) 0)
                             (>= now-ms (field n last-contact-ms))
                             (< (- now-ms (field n last-contact-ms)) (field n election-min-ms)))]
         [grant (and (raft-node-self-is-voter? n)
                     (not leader-active)
                     (>= mterm cur-term)
                     up-to-date)]
         [reply-term (if grant mterm (max mterm cur-term))]
         [resp (MsgRequestVoteResp reply-term (field n self-id)
                                   (if grant (trunc u8 1) (trunc u8 0)))])
    (emit-action! n (raft-action-send cid (encode-pre-vote-resp resp)))))

(define-fn (handle-pre-vote-resp! [n : (Mut RaftNode)] [m : (Ref MsgRequestVoteResp)] [now-ms : u64]) -> Unit
  (when (or (!= (field n pre-voting) 1)
            (!= (field m term) (+ (field n current-term) 1))
            (not (raft-node-self-is-voter? n)))
    (return (void)))
  (when (= (field m vote-granted) 1)
    (let ([slot (find-peer-slot n (field m from-id))])
      (when (>= slot 0)
        (let ([uslot (sext u64 slot)])
          (let-view #:mut ([pvs (field n pre-votes-granted)])
            (ignore (vec-set! pvs uslot (trunc u8 1)))))
        (let ([granted (let-view ([pvs (field n pre-votes-granted)])
                         (let-view ([mems (field n members)])
                           (count-voter-flags pvs mems)))])
          (when (>= granted (quorum-size n))
            (set-field! n pre-voting (trunc u8 0))
            (start-election! n now-ms)))))))

(define-fn (handle-request-vote! [n : (Mut RaftNode)] [m : (Ref MsgRequestVote)] [now-ms : u64]) -> Unit
  ;; Raft §4.2.3: ignore RequestVote if an active leader was heard within election-min-ms
  ;; (prevents disruptive removed servers from bumping the cluster's term).
  (let ([leader-active (and (!= (field n leader-id) 0)
                            (>= now-ms (field n last-contact-ms))
                            (< (- now-ms (field n last-contact-ms)) (field n election-min-ms)))])
    (when leader-active
      (return (void))))
  (let ([mterm (field m term)]
        [cid   (field m candidate-id)])
    (when (> mterm (field n current-term))
      (step-down! n mterm now-ms))
    (let* ([cur-term (field n current-term)]
           [vf (field n voted-for)]
           [my-last-idx (raft-node-last-log-index n)]
           [my-last-trm (raft-node-last-log-term n)]
           [up-to-date (or (> (field m last-log-term) my-last-trm)
                           (and (= (field m last-log-term) my-last-trm)
                                (>= (field m last-log-index) my-last-idx)))]
           [grant (and (raft-node-self-is-voter? n)
                       (= mterm cur-term)
                       (or (= vf 0) (= vf cid))
                       up-to-date)])
      (when grant
        (set-field! n voted-for cid)
        (reset-election-timer! n now-ms)
        (emit-persist-vote! n))
      (let ([resp (MsgRequestVoteResp cur-term (field n self-id)
                                      (if grant (trunc u8 1) (trunc u8 0)))])
        (emit-action! n (raft-action-send cid (encode-request-vote-resp resp)))))))

(define-fn (handle-request-vote-resp! [n : (Mut RaftNode)] [m : (Ref MsgRequestVoteResp)] [now-ms : u64]) -> Unit
  (let ([mterm (field m term)])
    (when (> mterm (field n current-term))
      (step-down! n mterm now-ms)
      (return (void)))
    (when (or (!= (field n role) ROLE_CANDIDATE)
              (!= mterm (field n current-term))
              (not (raft-node-self-is-voter? n)))
      (return (void)))
    (when (= (field m vote-granted) 1)
      (let ([slot (find-peer-slot n (field m from-id))])
        (when (>= slot 0)
          (let ([uslot (sext u64 slot)])
            (let-view #:mut ([vs (field n votes-granted)])
              (ignore (vec-set! vs uslot (trunc u8 1)))))
          (let ([granted (let-view ([vs (field n votes-granted)])
                           (let-view ([mems (field n members)])
                             (count-voter-flags vs mems)))])
            (when (>= granted (quorum-size n))
              (become-leader! n now-ms))))))))

(define-fn (handle-append-entries! [n : (Mut RaftNode)] [m : (Ref MsgAppendEntries)] [now-ms : u64]) -> Unit
  (let ([mterm (field m term)]
        [lid   (field m leader-id)]
        [hseq  (field m hb-seq)])
    (when (< mterm (field n current-term))
      (let ([resp (MsgAppendEntriesResp (field n current-term) (field n self-id) (trunc u8 0) 0 0 0 0)])
        (emit-action! n (raft-action-send lid (encode-append-entries-resp resp)))
        (return (void))))
    (when (> mterm (field n current-term))
      (step-down! n mterm now-ms))
    (when (!= (field n role) ROLE_FOLLOWER)
      (set-field! n role ROLE_FOLLOWER))
    (set-field! n pre-voting (trunc u8 0))
    (set-field! n leader-id lid)
    (reset-election-timer! n now-ms)

    (let ([prev-idx (field m prev-log-index)]
          [prev-trm (field m prev-log-term)]
          [cidx     (field n compact-index)]
          [last-idx (raft-node-last-log-index n)])
      ;; Case 1: prev-idx > our last-log-index -> ask leader to jump back to last-idx + 1
      (when (> prev-idx last-idx)
        (let ([resp (MsgAppendEntriesResp (field n current-term) (field n self-id)
                                          (trunc u8 0) 0 (+ last-idx 1) 0 hseq)])
          (emit-action! n (raft-action-send lid (encode-append-entries-resp resp)))
          (return (void))))

      ;; Case 2: prev-idx >= compact-index -> verify matching term
      (when (and (>= prev-idx cidx) (> prev-idx 0))
        (let ([my-term (log-term-at n prev-idx)])
          (when (!= my-term prev-trm)
            ;; Fast backtracking: locate first index of `my-term` in our retained log
            (let ([first-of-term : u64
                    (let-view ([lg (field n log)])
                      (let-view ([(s len) (vec-slice lg)])
                        (loop ([i : u64 0]) #:invariant (<= i len)
                          (if (< i len)
                              (let-view ([e (slice-at s i)])
                                (if (= (field e term) my-term)
                                    (field e index)
                                    (recur (+! i 1))))
                              (+ cidx 1)))))])
              (let ([resp (MsgAppendEntriesResp (field n current-term) (field n self-id)
                                                (trunc u8 0) 0 first-of-term my-term hseq)])
                (emit-action! n (raft-action-send lid (encode-append-entries-resp resp)))
                (return (void)))))))

      ;; Case 3: prev matches (or prev < cidx where overlapping prefix <= cidx is already committed).
      ;; Apply incoming entries, truncating on any term conflict.
      (let ([wal-batch (bytes-with-cap 256)]
            [nents (let-view ([in-ents (field m entries)]) (vec-len in-ents))])
        (var [first-app : u64 0])
        (var [last-app  : u64 0])
        (var [cfg-touched : u8 0])
        (let-view ([in-ents (field m entries)])
          (let-view ([(es cnt) (vec-slice in-ents)])
            (loop ([i : u64 0]) #:invariant (<= i cnt)
              (when (< i cnt)
                (let-view ([e (slice-at es i)])
                  (let ([eidx (field e index)]
                        [etrm (field e term)]
                        [cur-cidx (field n compact-index)]
                        [cur-last (raft-node-last-log-index n)])
                    (cond
                      [(<= eidx cur-cidx) (void)]
                      [(<= eidx cur-last)
                       (when (!= (log-term-at n eidx) etrm)
                         ;; Conflict at eidx -> truncate suffix >= eidx and append e
                         (set! cfg-touched (trunc u8 1))
                         (let ([keep-through (- eidx 1)]
                               [keep-len (- eidx (+ cur-cidx 1))])
                           (let-view #:mut ([lg (field n log)])
                             (vec-truncate! lg keep-len))
                           (emit-action! n (raft-action-persist-truncate
                                             keep-through
                                             (encode-wal-truncate keep-through)))
                           (let ([frame (encode-wal-entry e)])
                             (bytes-append! wal-batch frame))
                           (let-view #:mut ([lg (field n log)])
                             (vec-push! lg (raft-entry-clone e)))
                           (when (= first-app 0) (set! first-app eidx))
                           (set! last-app eidx)))]
                      [(= eidx (+ cur-last 1))
                       (when (= (field e op) OP_CONFIG)
                         (set! cfg-touched (trunc u8 1)))
                       (let ([frame (encode-wal-entry e)])
                         (bytes-append! wal-batch frame))
                       (let-view #:mut ([lg (field n log)])
                         (vec-push! lg (raft-entry-clone e)))
                       (when (= first-app 0) (set! first-app eidx))
                       (set! last-app eidx)]
                      [else (void)])))
                (recur (+! i 1))))))
        (let ([fa first-app]
              [la last-app])
          (when (> fa 0)
            (emit-action! n (raft-action-persist-append fa la wal-batch))))
        (when (= cfg-touched 1)
          (recompute-membership! n #t))

        ;; Raft Figure 2 Receiver Rule 5:
        ;; Only advance commit-index up to min(leader-commit, prev-log-index + len(entries))
        ;; (clamped by new-last), NEVER committing unverified trailing entries from old terms!
        (let* ([new-last (raft-node-last-log-index n)]
               [last-verified (+ prev-idx nents)]
               [lcom (field m leader-commit)]
               [target (min lcom (min last-verified new-last))])
          (when (> target (field n commit-index))
            (set-field! n commit-index target)
            (emit-action! n (raft-action-commit target)))
          (let ([resp (MsgAppendEntriesResp (field n current-term) (field n self-id)
                                            (trunc u8 1) (min last-verified new-last) 0 0 hseq)])
            (emit-action! n (raft-action-send lid (encode-append-entries-resp resp)))))))))

(define-fn (handle-append-entries-resp! [n : (Mut RaftNode)]
                                        [m : (Ref MsgAppendEntriesResp)]
                                        [now-ms : u64]) -> Unit
  (let ([mterm (field m term)])
    (when (> mterm (field n current-term))
      (step-down! n mterm now-ms)
      (return (void)))
    (when (or (!= (field n role) ROLE_LEADER)
              (!= mterm (field n current-term)))
      (return (void)))
    (let ([slot (find-peer-slot n (field m from-id))])
      (when (< slot 0)
        (return (void)))
      (let ([uslot (sext u64 slot)])
        ;; Any reply in current-term confirms peer contact + advances ReadIndex acks
        (set-field! n last-contact-ms now-ms)
        (record-read-acks! n uslot (field m hb-seq))
        (if (= (field m success) 1)
            (let ([mi (field m match-index)])
              (ack-peer! n uslot mi)
              (let ([old-com (field n commit-index)])
                (try-advance-leader-commit! n)
                (try-resolve-reads! n)
                (maybe-step-down-nonvoter-leader! n now-ms)
                (when (= (field n role) ROLE_LEADER)
                  (if (> (field n commit-index) old-com)
                      ;; Immediately broadcast updated commit index to followers
                      (broadcast-replication! n now-ms)
                      ;; The ack may have opened the peer's window
                      (replicate-to-slot! n uslot #f)))))
            ;; Rejection -> still resolve pending reads if quorum acked, then backtrack next-index
            (begin
              (try-resolve-reads! n)
              (when (<= (field m hb-seq) (peer-rewind-seq n uslot))
                (return (void)))
              (let* ([cterm (field m conflict-term)]
                     [cidx  (field m conflict-index)]
                     [new-ni : u64
                       (if (= cterm 0)
                           (if (> cidx 0) cidx 1)
                           ;; Find last entry in leader's log with term == cterm
                           (let ([found : u64
                                   (let-view ([lg (field n log)])
                                     (let-view ([(s len) (vec-slice lg)])
                                       (loop ([i : u64 len]) #:invariant (<= i len)
                                         (if (> i 0)
                                             (let ([prev (- i 1)])
                                               (let-view ([e (slice-at s prev)])
                                                 (if (= (field e term) cterm)
                                                     (field e index)
                                                     (recur prev))))
                                             0))))])
                             (if (> found 0)
                                 (+ found 1)
                                 (if (> cidx 0) cidx 1))))])
                (rewind-peer! n uslot new-ni)
                (replicate-to-slot! n uslot #t))))))))

(define-fn (handle-install-s3-snap! [n : (Mut RaftNode)]
                                    [m : (Ref MsgInstallS3Snap)]
                                    [now-ms : u64]) -> Unit
  (let ([mterm (field m term)]
        [lid   (field m leader-id)])
    (when (< mterm (field n current-term))
      (let ([resp (MsgInstallS3SnapResp (field n current-term) (field n self-id) (trunc u8 0) 0)])
        (emit-action! n (raft-action-send lid (encode-install-s3-snap-resp resp)))
        (return (void))))
    (when (> mterm (field n current-term))
      (step-down! n mterm now-ms))
    (set-field! n role ROLE_FOLLOWER)
    (set-field! n pre-voting (trunc u8 0))
    (set-field! n leader-id lid)
    (reset-election-timer! n now-ms)

    (let ([sidx  (field m snap-index)]
          [sterm (field m snap-term)])
      (when (or (<= sidx (field n compact-index))
                (<= sidx (field n commit-index)))
        (let ([resp (MsgInstallS3SnapResp (field n current-term) (field n self-id)
                                          (trunc u8 1) (field n commit-index))])
          (emit-action! n (raft-action-send lid (encode-install-s3-snap-resp resp)))
          (return (void))))
      ;; Keep suffix strictly > sidx only if our log matches (sidx, sterm); else clear log
      (let ([matches (and (<= sidx (raft-node-last-log-index n))
                          (= (log-term-at n sidx) sterm))])
        (if matches
            (drop-log-prefix! n sidx sterm)
            (begin
              (set-field! n log (vec-new #:types (RaftLogEntry)))
              (set-field! n compact-index sidx)
              (set-field! n compact-term sterm))))
      (when (< (field n commit-index) sidx)
        (set-field! n commit-index sidx))
      (when (< (field n last-applied) sidx)
        (set-field! n last-applied sidx))
      (let ([cp-copy (checkpoint-payload-clone (field m checkpoint))]
            [cp-file (encode-checkpoint-file (field m checkpoint))]
            [cp-bytes (encode-checkpoint-payload (field m checkpoint))])
        (when (> (let-view ([ms (field (field m checkpoint) members)]) (vec-len ms)) 0)
          (set-field! n base-members (clone-member-vec (field (field m checkpoint) members))))
        (recompute-membership! n #t)
        (set-field! n last-checkpoint cp-copy)
        ;; Strict crash-safe persistence order: checkpoint.meta -> vote.meta -> compact raft.wal
        (emit-action! n (raft-action-persist-checkpoint sidx sterm cp-file))
        (emit-persist-vote! n)
        (emit-action! n (raft-action-persist-compact sidx sterm))
        (emit-action! n (raft-action-snap-installed sidx sterm cp-bytes)))
      (let ([resp (MsgInstallS3SnapResp (field n current-term) (field n self-id)
                                        (trunc u8 1) sidx)])
        (emit-action! n (raft-action-send lid (encode-install-s3-snap-resp resp)))))))

(define-fn (handle-install-s3-snap-resp! [n : (Mut RaftNode)]
                                         [m : (Ref MsgInstallS3SnapResp)]
                                         [now-ms : u64]) -> Unit
  (let ([mterm (field m term)])
    (when (> mterm (field n current-term))
      (step-down! n mterm now-ms)
      (return (void)))
    (when (or (!= (field n role) ROLE_LEADER)
              (!= mterm (field n current-term)))
      (return (void)))
    (let ([slot (find-peer-slot n (field m from-id))])
      (when (< slot 0)
        (return (void)))
      (let ([uslot (sext u64 slot)])
        (when (= (field m success) 1)
          (let ([si (field m snap-index)])
            (ack-peer! n uslot si)
            (replicate-to-slot! n uslot #f)))))))

;; Dispatch one decoded RPC envelope (msg_type + payload) into the state machine.
;; Returns `#t` if decoded cleanly, `#f` on malformed payload.
(define-fn (raft-node-step-rpc! [n : (Mut RaftNode)]
                                [msg-type : u8]
                                [payload : (Ref (Slice u8 plen))] [plen : u64]
                                [now-ms : u64]) -> bool
  (handle
    (cond
      [(= msg-type MSG_REQUEST_VOTE)
       (let ([m (decode-request-vote payload plen)])
         (handle-request-vote! n m now-ms)
         #t)]
      [(= msg-type MSG_REQUEST_VOTE_RESP)
       (let ([m (decode-request-vote-resp payload plen)])
         (handle-request-vote-resp! n m now-ms)
         #t)]
      [(= msg-type MSG_APPEND_ENTRIES)
       (let ([m (decode-append-entries payload plen)])
         (handle-append-entries! n m now-ms)
         #t)]
      [(= msg-type MSG_APPEND_ENTRIES_RESP)
       (let ([m (decode-append-entries-resp payload plen)])
         (handle-append-entries-resp! n m now-ms)
         #t)]
      [(= msg-type MSG_INSTALL_S3_SNAP)
       (let ([m (decode-install-s3-snap payload plen)])
         (handle-install-s3-snap! n m now-ms)
         #t)]
      [(= msg-type MSG_INSTALL_S3_SNAP_RESP)
       (let ([m (decode-install-s3-snap-resp payload plen)])
         (handle-install-s3-snap-resp! n m now-ms)
         #t)]
      [(= msg-type MSG_PRE_VOTE)
       (let ([m (decode-pre-vote payload plen)])
         (handle-pre-vote! n m now-ms)
         #t)]
      [(= msg-type MSG_PRE_VOTE_RESP)
       (let ([m (decode-pre-vote-resp payload plen)])
         (handle-pre-vote-resp! n m now-ms)
         #t)]
      [else #f])
    [(BadFrame) #f]))

;; Compact Raft log through `snap-index` once S3 has durably persisted all objects <= snap-index.
;; Strict crash-safe persistence order:
;;   1. `ACT_PERSIST_CHECKPOINT` (atomic `checkpoint.meta`)
;;   2. `ACT_PERSIST_VOTE`       (atomic `vote.meta` with new `compact-index`)
;;   3. `ACT_PERSIST_COMPACT`    (atomic rewrite of `raft.wal` keeping only entries > snap-index)
(define-fn (raft-node-compact! [n : (Mut RaftNode)]
                               [snap-index : u64]
                               [cp : CheckpointPayload]) -> bool
  (when (or (<= snap-index (field n compact-index))
            (> snap-index (field n commit-index))
            (> snap-index (field n last-applied)))
    (return #f))
  (let ([sterm (log-term-at n snap-index)])
    (when (= sterm 0)
      (return #f))
    ;; Snapshot exact committed membership at `snap-index` into `base-members` and `checkpoint.meta`
    (let* ([committed-ms (raft-node-members-at-index-clone n snap-index)]
           [metas-copy (let-view ([ms (field cp metas)])
                         (let-view ([(s len) (vec-slice ms)])
                           (let ([dst (vec-with-cap #:types (MetaEtagPair) len)])
                             (loop ([i : u64 0]) #:invariant (<= i len)
                               (when (< i len)
                                 (let-view ([p (slice-at s i)])
                                   (vec-push! dst (meta-etag-pair-clone p)))
                                 (recur (+! i 1))))
                             dst)))]
           [cp-full (checkpoint-payload-new-full (field cp flushed-index)
                                                 (field cp flushed-term)
                                                 metas-copy
                                                 (bytes-clone (field cp pinned-snap))
                                                 (clone-member-vec committed-ms))])
      (set-field! n base-members committed-ms)
      (drop-log-prefix! n snap-index sterm)
      (let ([cp-file (encode-checkpoint-file cp-full)])
        (set-field! n last-checkpoint cp-full)
        (emit-action! n (raft-action-persist-checkpoint snap-index sterm cp-file))
        (emit-persist-vote! n)
        (emit-action! n (raft-action-persist-compact snap-index sterm))))
    #t))

;; ============================================================================
;; Deterministic Multi-Node Simulation Tests (`bedrockc test raft/consensus.rkt`)
;; ============================================================================

(define-fn (sim-deliver-all! [nodes : (Mut (Vec RaftNode))]
                             [blocked-id : u64]
                             [now-ms : u64]) -> Unit
  (loop round ([step : u64 0]) #:invariant (<= step 16)
    (when (< step 16)
      (let ([outbound (vec-new #:types (RaftAction))])
        (let-view #:mut ([(ns nn) (vec-mut-slice nodes)])
          (loop ([i : u64 0]) #:invariant (<= i nn)
            (when (< i nn)
              (let-view #:mut ([nd (slice-at ns i)])
                (let ([self-id (raft-node-self-id nd)]
                      [acts (raft-node-drain-actions! nd)])
                  (let-view ([(as na) (vec-slice acts)])
                    (loop ([j : u64 0]) #:invariant (<= j na)
                      (when (< j na)
                        (let-view ([a (slice-at as j)])
                          (when (and (= (field a kind) ACT_SEND_RPC)
                                     (!= self-id blocked-id)
                                     (!= (field a target-id) blocked-id))
                            (vec-push! outbound
                              (raft-action-send (field a target-id)
                                                (bytes-clone (field a payload))))))
                        (recur (+! j 1)))))))
              (recur (+! i 1)))))
        (let ([nout (vec-len outbound)])
          (when (> nout 0)
            (let-view ([(os on) (vec-slice outbound)])
              (loop ([k : u64 0]) #:invariant (<= k on)
                (when (< k on)
                  (let-view ([msg (slice-at os k)])
                    (let ([tid (field msg target-id)])
                      (let-view ([(fb flen) (bytes-slice (field msg payload))])
                        (let ([ok-env (handle
                                        (let ([env (decode-rpc-frame fb flen)])
                                          (let-view #:mut ([(ns nn) (vec-mut-slice nodes)])
                                            (loop ([m : u64 0]) #:invariant (<= m nn)
                                              (when (< m nn)
                                                (let-view #:mut ([nd (slice-at ns m)])
                                                  (when (= (raft-node-self-id nd) tid)
                                                    (let-view ([(ps pn) (bytes-slice (field env payload))])
                                                      (ignore (raft-node-step-rpc! nd (field env msg-type) ps pn now-ms)))))
                                                (recur (+! m 1)))))
                                          #t)
                                        [(BadFrame) #f])])
                          (ignore ok-env)))))
                  (recur (+! k 1)))))
            (recur round (+! step 1))))))))

(define-fn (sim-find-leader [nodes : (Ref (Vec RaftNode))]) -> u64
  (let-view ([(ns nn) (vec-slice nodes)])
    (loop ([i : u64 0] [found : u64 0] [cnt : u64 0]) #:invariant (and (<= i nn) (<= cnt i))
      (if (< i nn)
          (let-view ([nd (slice-at ns i)])
            (if (= (raft-node-role nd) ROLE_LEADER)
                (recur (+! i 1) (raft-node-self-id nd) (+! cnt 1))
                (recur (+! i 1) found cnt)))
          (if (= cnt 1) found 0)))))

(define-test test-raft-3node-election-commit-partition-compact
  (let ([peers : (Array u64 3) (array-make 1 2 3)]
        [nodes (vec-with-cap #:types (RaftNode) 3)])
    (let ([pv (vec-with-cap #:types (u64) 3)])
      (vec-push! pv 1)
      (vec-push! pv 2)
      (vec-push! pv 3)
      (let-view ([(ps pn) (vec-slice pv)])
        (vec-push! nodes (raft-node-new 1 ps pn 50 150 300 101 0))
        (vec-push! nodes (raft-node-new 2 ps pn 50 220 400 202 0))
        (vec-push! nodes (raft-node-new 3 ps pn 50 280 480 303 0))))

    ;; 1. Tick until one leader is elected
    (loop ([t : u64 0]) #:invariant (<= t 1025)
      (when (and (< t 1000) (= (sim-find-leader nodes) 0))
        (let-view #:mut ([(ns nn) (vec-mut-slice nodes)])
          (loop ([i : u64 0]) #:invariant (<= i nn)
            (when (< i nn)
              (let-view #:mut ([nd (slice-at ns i)])
                (raft-node-tick! nd t))
              (recur (+! i 1)))))
        (sim-deliver-all! nodes 0 t)
        (recur (+! t 25))))

    (let ([leader1 (sim-find-leader nodes)])
      (if (= leader1 0)
          #f
          (begin
            ;; 2. Propose 2 entries on leader1 and replicate
            (let-view #:mut ([(ns nn) (vec-mut-slice nodes)])
              (loop ([i : u64 0]) #:invariant (<= i nn)
                (when (< i nn)
                  (let-view #:mut ([nd (slice-at ns i)])
                    (when (= (raft-node-self-id nd) leader1)
                      (let ([k1 (bytes-from-u8 (trunc u8 65))]
                            [d1 (bytes-from-u8 (trunc u8 11))]
                            [k2 (bytes-from-u8 (trunc u8 66))]
                            [d2 (bytes-from-u8 (trunc u8 22))])
                        (ignore (raft-node-propose! nd OP_PUT_OBJ (trunc u8 1) 1 k1 (bytes-empty) (bytes-empty) d1 1050))
                        (ignore (raft-node-propose! nd OP_PUT_OBJ (trunc u8 1) 2 k2 (bytes-empty) (bytes-empty) d2 1050)))))
                  (recur (+! i 1)))))
            (sim-deliver-all! nodes 0 1050)
            ;; Verify all 3 nodes committed through index 3 (noop=1 + 2 puts)
            (let ([all-com : bool
                    (let-view ([(ns nn) (vec-slice nodes)])
                      (loop ([i : u64 0] [ok : bool #t]) #:invariant (<= i nn)
                        (if (< i nn)
                            (let-view ([nd (slice-at ns i)])
                              (recur (+! i 1) (and ok (>= (raft-node-commit-index nd) 3))))
                            ok)))])
              (if (not all-com)
                  #f
                  (begin
                    ;; 3. Partition leader1 -> remaining 2 nodes must elect a NEW leader!
                    (loop ([t : u64 1100]) #:invariant (<= t 2650)
                      (when (< t 2600)
                        (let-view #:mut ([(ns nn) (vec-mut-slice nodes)])
                          (loop ([i : u64 0]) #:invariant (<= i nn)
                            (when (< i nn)
                              (let-view #:mut ([nd (slice-at ns i)])
                                (raft-node-tick! nd t))
                              (recur (+! i 1)))))
                        (sim-deliver-all! nodes leader1 t)
                        (recur (+! t 50))))
                    ;; Find new leader among nodes != leader1
                    (let ([leader2 : u64
                            (let-view ([(ns nn) (vec-slice nodes)])
                              (loop ([i : u64 0] [f : u64 0]) #:invariant (<= i nn)
                                (if (< i nn)
                                    (let-view ([nd (slice-at ns i)])
                                      (if (and (= (raft-node-role nd) ROLE_LEADER)
                                               (!= (raft-node-self-id nd) leader1))
                                          (recur (+! i 1) (raft-node-self-id nd))
                                          (recur (+! i 1) f)))
                                    f)))])
                      (if (= leader2 0)
                          #f
                          (begin
                            ;; 4. Propose on leader2 while leader1 is partitioned, then compact leader2
                            (let-view #:mut ([(ns nn) (vec-mut-slice nodes)])
                              (loop ([i : u64 0]) #:invariant (<= i nn)
                                (when (< i nn)
                                  (let-view #:mut ([nd (slice-at ns i)])
                                    (when (= (raft-node-self-id nd) leader2)
                                      (ignore (raft-node-propose! nd OP_PUT_OBJ (trunc u8 1) 3
                                                                  (bytes-from-u8 (trunc u8 67))
                                                                  (bytes-empty) (bytes-empty)
                                                                  (bytes-from-u8 (trunc u8 33)) 2650))))
                                  (recur (+! i 1)))))
                            (sim-deliver-all! nodes leader1 2650)
                            ;; Compact leader2 at commit-index (so leader1 MUST catch up via MSG_INSTALL_S3_SNAP!)
                            (var [snap-target : u64 0])
                            (let-view #:mut ([(ns nn) (vec-mut-slice nodes)])
                              (loop ([i : u64 0]) #:invariant (<= i nn)
                                (when (< i nn)
                                  (let-view #:mut ([nd (slice-at ns i)])
                                    (when (= (raft-node-self-id nd) leader2)
                                      (let ([ci (raft-node-commit-index nd)])
                                        (raft-node-set-last-applied! nd ci)
                                        (let ([cp (checkpoint-payload-new ci (raft-node-term nd))])
                                          (ignore (raft-node-compact! nd ci cp)))
                                        (set! snap-target ci))))
                                  (recur (+! i 1)))))
                            ;; 5. Heal partition! leader1 must step down and install S3 snapshot!
                            (loop ([t : u64 2700]) #:invariant (<= t 3150)
                              (when (< t 3100)
                                (let-view #:mut ([(ns nn) (vec-mut-slice nodes)])
                                  (loop ([i : u64 0]) #:invariant (<= i nn)
                                    (when (< i nn)
                                      (let-view #:mut ([nd (slice-at ns i)])
                                        (raft-node-tick! nd t))
                                      (recur (+! i 1)))))
                                (sim-deliver-all! nodes 0 t)
                                (recur (+! t 50))))
                            (let ([target snap-target])
                              (let-view ([(ns nn) (vec-slice nodes)])
                                (loop ([i : u64 0] [ok : bool #t]) #:invariant (<= i nn)
                                  (if (< i nn)
                                      (let-view ([nd (slice-at ns i)])
                                        (let ([is-l1 (= (raft-node-self-id nd) leader1)])
                                          (recur (+! i 1)
                                                 (and ok
                                                      (>= (raft-node-commit-index nd) target)
                                                      (if is-l1
                                                          (and (= (raft-node-role nd) ROLE_FOLLOWER)
                                                               (= (raft-node-compact-index nd) target))
                                                          #t)))))
                                      ok)))))))))))))))

;; Regression test for Raft Figure 2 Rule 5:
;; A follower with uncommitted conflicting entries at indices 1..2 (term 1) receives a
;; delayed/empty AppendEntries(term=2, prev_log_index=0, entries=[], leader_commit=2).
;; It MUST NOT advance commit_index past `prev_log_index + len(entries)` = 0!
(define-test test-raft-reordered-ae-no-premature-commit
  (let ([pv (vec-with-cap #:types (u64) 3)])
    (vec-push! pv 1)
    (vec-push! pv 2)
    (vec-push! pv 3)
    (var [fol : RaftNode
           (let-view ([(ps pn) (vec-slice pv)])
             (raft-node-new 2 ps pn 50 150 300 42 0))])
    ;; Seed follower with two UNCOMMITTED entries (indices 1, 2, term 1)
    (let ([ents1 (vec-new #:types (RaftLogEntry))])
      (vec-push! ents1 (raft-entry-noop 1 1 1))
      (vec-push! ents1 (raft-entry-noop 2 1 2))
      (let ([ae1 (MsgAppendEntries 1 1 0 0 0 1 ents1)])
        (handle-append-entries! fol ae1 100)))
    (let ([c1 (raft-node-commit-index fol)]
          [l1 (raft-node-last-log-index fol)])
      ;; Now deliver delayed heartbeat from term-2 leader claiming leader_commit=2,
      ;; but only verifying up through prev_log_index=0 with 0 entries!
      (let ([ae2 (MsgAppendEntries 2 3 0 0 2 2 (vec-new #:types (RaftLogEntry)))])
        (handle-append-entries! fol ae2 150))
      (let ([c2 (raft-node-commit-index fol)])
        ;; Now deliver valid AppendEntries verifying entry 1 in term 2 -> commit advances to 1 (not 2!)
        (let ([ents3 (vec-new #:types (RaftLogEntry))])
          (vec-push! ents3 (raft-entry-noop 1 2 10))
          (let ([ae3 (MsgAppendEntries 2 3 0 0 2 3 ents3)])
            (handle-append-entries! fol ae3 200)))
        (let ([c3 (raft-node-commit-index fol)])
          (and (= c1 0)
               (= l1 2)
               (= c2 0)
               (= c3 1)))))))

;; Regression test for Raft §9.6 PreVote + §8 zero-WAL ReadIndex:
;;   1. Partition a follower for 2s -> when healed, its PreVote is rejected and the
;;      healthy leader's term & leadership are completely undisturbed!
;;   2. ReadIndex on healthy leader completes with ZERO log growth, and blocks when
;;      the leader is isolated from quorum.
(define-test test-raft-prevote-and-read-index
  (let ([nodes (vec-with-cap #:types (RaftNode) 3)]
        [pv (vec-with-cap #:types (u64) 3)])
    (vec-push! pv 1)
    (vec-push! pv 2)
    (vec-push! pv 3)
    (let-view ([(ps pn) (vec-slice pv)])
      (vec-push! nodes (raft-node-new 1 ps pn 50 150 300 101 0))
      (vec-push! nodes (raft-node-new 2 ps pn 50 220 400 202 0))
      (vec-push! nodes (raft-node-new 3 ps pn 50 280 480 303 0)))

    ;; 1. Elect initial leader
    (loop ([t : u64 0]) #:invariant (<= t 1225)
      (when (and (< t 1200) (= (sim-find-leader nodes) 0))
        (let-view #:mut ([(ns nn) (vec-mut-slice nodes)])
          (loop ([i : u64 0]) #:invariant (<= i nn)
            (when (< i nn)
              (let-view #:mut ([nd (slice-at ns i)])
                (raft-node-tick! nd t))
              (recur (+! i 1)))))
        (sim-deliver-all! nodes 0 t)
        (recur (+! t 25))))

    (let ([l1 (sim-find-leader nodes)])
      (if (= l1 0)
          #f
          (let ([follower-id : u64 (if (= l1 1) 2 1)]
                [term-before : u64
                  (let-view ([(ns nn) (vec-slice nodes)])
                    (loop ([i : u64 0] [tm : u64 0]) #:invariant (<= i nn)
                      (if (< i nn)
                          (let-view ([nd (slice-at ns i)])
                            (recur (+! i 1) (if (= (raft-node-self-id nd) l1) (raft-node-term nd) tm)))
                          tm)))]
                [log-before : u64
                  (let-view ([(ns nn) (vec-slice nodes)])
                    (loop ([i : u64 0] [ll : u64 0]) #:invariant (<= i nn)
                      (if (< i nn)
                          (let-view ([nd (slice-at ns i)])
                            (recur (+! i 1) (if (= (raft-node-self-id nd) l1) (raft-node-last-log-index nd) ll)))
                          ll)))])
            ;; 2. Partition `follower-id` for 1s while leader keeps heartbeating healthy quorum
            (loop ([t : u64 1250]) #:invariant (<= t 2300)
              (when (< t 2250)
                (let-view #:mut ([(ns nn) (vec-mut-slice nodes)])
                  (loop ([i : u64 0]) #:invariant (<= i nn)
                    (when (< i nn)
                      (let-view #:mut ([nd (slice-at ns i)])
                        (raft-node-tick! nd t))
                      (recur (+! i 1)))))
                (sim-deliver-all! nodes follower-id t)
                (recur (+! t 50))))

            ;; 3. Heal partition -> PreVote MUST NOT disrupt leader or bump term!
            (loop ([t : u64 2300]) #:invariant (<= t 2650)
              (when (< t 2600)
                (let-view #:mut ([(ns nn) (vec-mut-slice nodes)])
                  (loop ([i : u64 0]) #:invariant (<= i nn)
                    (when (< i nn)
                      (let-view #:mut ([nd (slice-at ns i)])
                        (raft-node-tick! nd t))
                      (recur (+! i 1)))))
                (sim-deliver-all! nodes 0 t)
                (recur (+! t 50))))

            (let ([l2 (sim-find-leader nodes)]
                  [term-after : u64
                    (let-view ([(ns nn) (vec-slice nodes)])
                      (loop ([i : u64 0] [tm : u64 0]) #:invariant (<= i nn)
                        (if (< i nn)
                            (let-view ([nd (slice-at ns i)])
                              (recur (+! i 1) (if (= (raft-node-self-id nd) l1) (raft-node-term nd) tm)))
                            tm)))])
              ;; 4. Run zero-WAL ReadIndex on healthy leader -> must emit ACT_READ_INDEX_READY
              (var [read-ready : u8 0])
              (let-view #:mut ([(ns nn) (vec-mut-slice nodes)])
                (loop ([i : u64 0]) #:invariant (<= i nn)
                  (when (< i nn)
                    (let-view #:mut ([nd (slice-at ns i)])
                      (when (= (raft-node-self-id nd) l1)
                        (ignore (raft-node-read-index! nd 777 2650))))
                    (recur (+! i 1)))))
              ;; Deliver round-trip & inspect actions on l1 manually
              (let ([outbound (vec-new #:types (RaftAction))])
                (let-view #:mut ([(ns nn) (vec-mut-slice nodes)])
                  (loop ([i : u64 0]) #:invariant (<= i nn)
                    (when (< i nn)
                      (let-view #:mut ([nd (slice-at ns i)])
                        (let ([acts (raft-node-drain-actions! nd)])
                          (let-view ([(as na) (vec-slice acts)])
                            (loop ([j : u64 0]) #:invariant (<= j na)
                              (when (< j na)
                                (let-view ([a (slice-at as j)])
                                  (when (= (field a kind) ACT_SEND_RPC)
                                    (vec-push! outbound (raft-action-send (field a target-id) (bytes-clone (field a payload))))))
                                (recur (+! j 1)))))))
                      (recur (+! i 1)))))
                ;; Deliver leader's heartbeats to followers
                (let-view ([(os on) (vec-slice outbound)])
                  (loop ([k : u64 0]) #:invariant (<= k on)
                    (when (< k on)
                      (let-view ([msg (slice-at os k)])
                        (let ([tid (field msg target-id)])
                          (let-view ([(fb flen) (bytes-slice (field msg payload))])
                            (ignore (handle
                                      (let ([env (decode-rpc-frame fb flen)])
                                        (let-view #:mut ([(ns nn) (vec-mut-slice nodes)])
                                          (loop ([m : u64 0]) #:invariant (<= m nn)
                                            (when (< m nn)
                                              (let-view #:mut ([nd (slice-at ns m)])
                                                (when (= (raft-node-self-id nd) tid)
                                                  (let-view ([(ps pn) (bytes-slice (field env payload))])
                                                    (ignore (raft-node-step-rpc! nd (field env msg-type) ps pn 2655)))))
                                              (recur (+! m 1)))))
                                        #t)
                                      [(BadFrame) #f])))))
                      (recur (+! k 1)))))
                ;; Deliver followers' replies back to leader and watch for ACT_READ_INDEX_READY(777)
                (let ([replies (vec-new #:types (RaftAction))])
                  (let-view #:mut ([(ns nn) (vec-mut-slice nodes)])
                    (loop ([i : u64 0]) #:invariant (<= i nn)
                      (when (< i nn)
                        (let-view #:mut ([nd (slice-at ns i)])
                          (let ([acts (raft-node-drain-actions! nd)])
                            (let-view ([(as na) (vec-slice acts)])
                              (loop ([j : u64 0]) #:invariant (<= j na)
                                (when (< j na)
                                  (let-view ([a (slice-at as j)])
                                    (when (= (field a kind) ACT_SEND_RPC)
                                      (vec-push! replies (raft-action-send (field a target-id) (bytes-clone (field a payload))))))
                                  (recur (+! j 1)))))))
                        (recur (+! i 1)))))
                  (let-view ([(os on) (vec-slice replies)])
                    (loop ([k : u64 0]) #:invariant (<= k on)
                      (when (< k on)
                        (let-view ([msg (slice-at os k)])
                          (let ([tid (field msg target-id)])
                            (let-view ([(fb flen) (bytes-slice (field msg payload))])
                              (ignore (handle
                                        (let ([env (decode-rpc-frame fb flen)])
                                          (let-view #:mut ([(ns nn) (vec-mut-slice nodes)])
                                            (loop ([m : u64 0]) #:invariant (<= m nn)
                                              (when (< m nn)
                                                (let-view #:mut ([nd (slice-at ns m)])
                                                  (when (= (raft-node-self-id nd) tid)
                                                    (let-view ([(ps pn) (bytes-slice (field env payload))])
                                                      (ignore (raft-node-step-rpc! nd (field env msg-type) ps pn 2660)))))
                                                (recur (+! m 1)))))
                                          #t)
                                        [(BadFrame) #f])))))
                        (recur (+! k 1)))))
                  (let-view #:mut ([(ns nn) (vec-mut-slice nodes)])
                    (loop ([i : u64 0]) #:invariant (<= i nn)
                      (when (< i nn)
                        (let-view #:mut ([nd (slice-at ns i)])
                          (when (= (raft-node-self-id nd) l1)
                            (let ([acts (raft-node-drain-actions! nd)])
                              (let-view ([(as na) (vec-slice acts)])
                                (loop ([j : u64 0]) #:invariant (<= j na)
                                  (when (< j na)
                                    (let-view ([a (slice-at as j)])
                                      (when (and (= (field a kind) ACT_READ_INDEX_READY)
                                                 (= (field a arg0) 777))
                                        (set! read-ready (trunc u8 1))))
                                    (recur (+! j 1))))))))
                        (recur (+! i 1)))))))
              (let ([log-after : u64
                      (let-view ([(ns nn) (vec-slice nodes)])
                        (loop ([i : u64 0] [ll : u64 0]) #:invariant (<= i nn)
                          (if (< i nn)
                              (let-view ([nd (slice-at ns i)])
                                (recur (+! i 1) (if (= (raft-node-self-id nd) l1) (raft-node-last-log-index nd) ll)))
                              ll)))])
                (and (= l2 l1)
                     (= term-after term-before)
                     (= read-ready 1)
                     (= log-after log-before)))))))))

;; Dynamic membership simulation test (Raft §4.1 + §4.2.1 Learners + §4.2.2 Leader Step-Down):
;;   1. 3-voter cluster elects leader1, writes + compacts log.
;;   2. Adds node 4 as non-voting learner -> learner catches up via MSG_INSTALL_S3_SNAP,
;;      keeps voter-count=3, and never starts elections even when isolated.
;;   3. Promotes node 4 to voter -> voter-count=4.
;;   4. Removes leader1 -> leader1 commits removal and steps down cleanly;
;;      remaining 3 voters (including node 4) elect leader2 != leader1 and commit a new write.
(define-test test-raft-dynamic-membership-learner-promote-remove
  (let ([nodes (vec-with-cap #:types (RaftNode) 4)]
        [pv (vec-with-cap #:types (u64) 3)])
    (vec-push! pv 1)
    (vec-push! pv 2)
    (vec-push! pv 3)
    (let-view ([(ps pn) (vec-slice pv)])
      (vec-push! nodes (raft-node-new 1 ps pn 50 150 300 101 0))
      (vec-push! nodes (raft-node-new 2 ps pn 50 220 400 202 0))
      (vec-push! nodes (raft-node-new 3 ps pn 50 280 480 303 0)))

    ;; 1. Elect initial leader
    (loop ([t : u64 0]) #:invariant (<= t 1225)
      (when (and (< t 1200) (= (sim-find-leader nodes) 0))
        (let-view #:mut ([(ns nn) (vec-mut-slice nodes)])
          (loop ([i : u64 0]) #:invariant (<= i nn)
            (when (< i nn)
              (let-view #:mut ([nd (slice-at ns i)])
                (raft-node-tick! nd t))
              (recur (+! i 1)))))
        (sim-deliver-all! nodes 0 t)
        (recur (+! t 25))))

    (let ([l1 (sim-find-leader nodes)])
      (if (= l1 0)
          #f
          (begin
            ;; Write & compact on l1 so learner 4 must catch up via MSG_INSTALL_S3_SNAP!
            (let-view #:mut ([(ns nn) (vec-mut-slice nodes)])
              (loop ([i : u64 0]) #:invariant (<= i nn)
                (when (< i nn)
                  (let-view #:mut ([nd (slice-at ns i)])
                    (when (= (raft-node-self-id nd) l1)
                      (ignore (raft-node-propose! nd OP_PUT_OBJ (trunc u8 1) 10
                                                  (bytes-from-u8 (trunc u8 65))
                                                  (bytes-empty) (bytes-empty)
                                                  (bytes-from-u8 (trunc u8 1)) 1250))))
                  (recur (+! i 1)))))
            (sim-deliver-all! nodes 0 1250)
            (let-view #:mut ([(ns nn) (vec-mut-slice nodes)])
              (loop ([i : u64 0]) #:invariant (<= i nn)
                (when (< i nn)
                  (let-view #:mut ([nd (slice-at ns i)])
                    (when (= (raft-node-self-id nd) l1)
                      (let ([ci (raft-node-commit-index nd)])
                        (raft-node-set-last-applied! nd ci)
                        (ignore (raft-node-compact! nd ci (checkpoint-payload-new ci (raft-node-term nd)))))))
                  (recur (+! i 1)))))

            ;; 2. Spin up node 4 as a learner with only itself initially, and propose CFG_ADD_LEARNER on l1
            (let ([m4 (vec-with-cap #:types (RaftMember) 1)])
              (vec-push! m4 (raft-member-new 4 (trunc u8 0)
                                             (bytes-from-u8 (trunc u8 52))
                                             (bytes-empty) (bytes-empty)))
              (vec-push! nodes (raft-node-new-with-members 4 m4 50 150 300 404 1300)))
            (var [add-idx : u64 0])
            (let-view #:mut ([(ns nn) (vec-mut-slice nodes)])
              (loop ([i : u64 0]) #:invariant (<= i nn)
                (when (< i nn)
                  (let-view #:mut ([nd (slice-at ns i)])
                    (when (= (raft-node-self-id nd) l1)
                      (let ([chg (ConfigChange CFG_ADD_LEARNER
                                   (raft-member-new 4 (trunc u8 0)
                                                    (bytes-from-u8 (trunc u8 52))
                                                    (bytes-empty) (bytes-empty)))])
                        (set! add-idx (raft-node-propose-config! nd 20 chg 1300)))))
                  (recur (+! i 1)))))
            (loop ([t : u64 1300]) #:invariant (<= t 1650)
              (when (< t 1600)
                (let-view #:mut ([(ns nn) (vec-mut-slice nodes)])
                  (loop ([i : u64 0]) #:invariant (<= i nn)
                    (when (< i nn)
                      (let-view #:mut ([nd (slice-at ns i)])
                        (raft-node-tick! nd t))
                      (recur (+! i 1)))))
                (sim-deliver-all! nodes 0 t)
                (recur (+! t 50))))

            ;; Check learner caught up, voter-count == 3, member-count == 4, and learner is non-voter
            (let ([learner-ok : bool
                    (let-view ([(ns nn) (vec-slice nodes)])
                      (loop ([i : u64 0] [ok : bool #t]) #:invariant (<= i nn)
                        (if (< i nn)
                            (let-view ([nd (slice-at ns i)])
                              (let ([is-n4 (= (raft-node-self-id nd) 4)])
                                (recur (+! i 1)
                                       (and ok
                                            (= (raft-node-member-count nd) 4)
                                            (= (raft-node-voter-count nd) 3)
                                            (>= (raft-node-commit-index nd) add-idx)
                                            (if is-n4 (not (raft-node-self-is-voter? nd)) #t)))))
                            ok)))]
                  [term-n4-before : u64
                    (let-view ([(ns nn) (vec-slice nodes)])
                      (loop ([i : u64 0] [tm : u64 0]) #:invariant (<= i nn)
                        (if (< i nn)
                            (let-view ([nd (slice-at ns i)])
                              (recur (+! i 1) (if (= (raft-node-self-id nd) 4) (raft-node-term nd) tm)))
                            tm)))])
              ;; Isolate learner 4 for 800ms -> learner MUST NOT bump term or start election!
              (loop ([t : u64 1650]) #:invariant (<= t 2500)
                (when (< t 2450)
                  (let-view #:mut ([(ns nn) (vec-mut-slice nodes)])
                    (loop ([i : u64 0]) #:invariant (<= i nn)
                      (when (< i nn)
                        (let-view #:mut ([nd (slice-at ns i)])
                          (raft-node-tick! nd t))
                        (recur (+! i 1)))))
                  (sim-deliver-all! nodes 4 t)
                  (recur (+! t 50))))
              (let ([term-n4-after : u64
                      (let-view ([(ns nn) (vec-slice nodes)])
                        (loop ([i : u64 0] [tm : u64 0]) #:invariant (<= i nn)
                          (if (< i nn)
                              (let-view ([nd (slice-at ns i)])
                                (recur (+! i 1) (if (= (raft-node-self-id nd) 4) (raft-node-term nd) tm)))
                              tm)))])
                ;; 3. Heal & promote node 4 to voter!
                (var [prom-idx : u64 0])
                (let-view #:mut ([(ns nn) (vec-mut-slice nodes)])
                  (loop ([i : u64 0]) #:invariant (<= i nn)
                    (when (< i nn)
                      (let-view #:mut ([nd (slice-at ns i)])
                        (when (= (raft-node-self-id nd) l1)
                          (let ([chg (ConfigChange CFG_PROMOTE_VOTER
                                       (raft-member-new 4 (trunc u8 1)
                                                        (bytes-empty) (bytes-empty) (bytes-empty)))])
                            (set! prom-idx (raft-node-propose-config! nd 21 chg 2500)))))
                      (recur (+! i 1)))))
                (loop ([t : u64 2500]) #:invariant (<= t 2850)
                  (when (< t 2800)
                    (let-view #:mut ([(ns nn) (vec-mut-slice nodes)])
                      (loop ([i : u64 0]) #:invariant (<= i nn)
                        (when (< i nn)
                          (let-view #:mut ([nd (slice-at ns i)])
                            (raft-node-tick! nd t))
                          (recur (+! i 1)))))
                    (sim-deliver-all! nodes 0 t)
                    (recur (+! t 50))))

                (let ([prom-ok : bool
                        (let-view ([(ns nn) (vec-slice nodes)])
                          (loop ([i : u64 0] [ok : bool #t]) #:invariant (<= i nn)
                            (if (< i nn)
                                (let-view ([nd (slice-at ns i)])
                                  (recur (+! i 1)
                                         (and ok
                                              (= (raft-node-voter-count nd) 4)
                                              (raft-node-self-is-voter? nd)
                                              (>= (raft-node-commit-index nd) prom-idx))))
                                ok)))])
                  ;; 4. Remove original leader l1 -> l1 commits removal & steps down, remaining 3 elect l2!
                  (var [rem-idx : u64 0])
                  (let-view #:mut ([(ns nn) (vec-mut-slice nodes)])
                    (loop ([i : u64 0]) #:invariant (<= i nn)
                      (when (< i nn)
                        (let-view #:mut ([nd (slice-at ns i)])
                          (when (= (raft-node-self-id nd) l1)
                            (let ([chg (ConfigChange CFG_REMOVE_NODE
                                         (raft-member-new l1 (trunc u8 0)
                                                          (bytes-empty) (bytes-empty) (bytes-empty)))])
                              (set! rem-idx (raft-node-propose-config! nd 22 chg 2850)))))
                        (recur (+! i 1)))))
                  (loop ([t : u64 2850]) #:invariant (<= t 4500)
                    (when (< t 4450)
                      (let-view #:mut ([(ns nn) (vec-mut-slice nodes)])
                        (loop ([i : u64 0]) #:invariant (<= i nn)
                          (when (< i nn)
                            (let-view #:mut ([nd (slice-at ns i)])
                              (raft-node-tick! nd t))
                            (recur (+! i 1)))))
                      (sim-deliver-all! nodes 0 t)
                      (recur (+! t 50))))

                  (let ([l2 (sim-find-leader nodes)]
                        [l1-stepped-down : bool
                          (let-view ([(ns nn) (vec-slice nodes)])
                            (loop ([i : u64 0] [ok : bool #f]) #:invariant (<= i nn)
                              (if (< i nn)
                                  (let-view ([nd (slice-at ns i)])
                                    (if (= (raft-node-self-id nd) l1)
                                        (recur (+! i 1) (and (= (raft-node-role nd) ROLE_FOLLOWER)
                                                             (not (raft-node-self-is-voter? nd))))
                                        (recur (+! i 1) ok)))
                                  ok)))])
                    (if (or (= l2 0) (= l2 l1))
                        #f
                        (begin
                          ;; Propose a write on l2 and verify remaining 3 voters commit it!
                          (var [w2-idx : u64 0])
                          (let-view #:mut ([(ns nn) (vec-mut-slice nodes)])
                            (loop ([i : u64 0]) #:invariant (<= i nn)
                              (when (< i nn)
                                (let-view #:mut ([nd (slice-at ns i)])
                                  (when (= (raft-node-self-id nd) l2)
                                    (set! w2-idx (raft-node-propose! nd OP_PUT_OBJ (trunc u8 1) 30
                                                                     (bytes-from-u8 (trunc u8 66))
                                                                     (bytes-empty) (bytes-empty)
                                                                     (bytes-from-u8 (trunc u8 2)) 4500))))
                                (recur (+! i 1)))))
                          (sim-deliver-all! nodes 0 4500)
                          (let ([final-ok : bool
                                  (let-view ([(ns nn) (vec-slice nodes)])
                                    (loop ([i : u64 0] [ok : bool #t]) #:invariant (<= i nn)
                                      (if (< i nn)
                                          (let-view ([nd (slice-at ns i)])
                                            (if (= (raft-node-self-id nd) l1)
                                                (recur (+! i 1) ok)
                                                (recur (+! i 1)
                                                       (and ok
                                                            (= (raft-node-member-count nd) 3)
                                                            (= (raft-node-voter-count nd) 3)
                                                            (>= (raft-node-commit-index nd) w2-idx)))))
                                          ok)))])
                            (and (> add-idx 0)
                                 (> prom-idx 0)
                                 (> rem-idx 0)
                                 (> w2-idx 0)
                                 learner-ok
                                 (= term-n4-after term-n4-before)
                                 prom-ok
                                 l1-stepped-down
                                 final-ok)))))))))))))

(define-struct SentStats
  [rpcs    : u64]   ;; AppendEntries sent to one peer
  [entries : u64]
  [largest : u64])  ;; entries' bytes in the largest one

;; Drain `n`'s actions and summarise the AppendEntries addressed to `peer`.
(define-fn (test-drain-sent! [n : (Mut RaftNode)] [peer : u64]) -> SentStats
  (var [rpcs : u64 0])
  (var [entries : u64 0])
  (var [largest : u64 0])
  (let ([acts (raft-node-drain-actions! n)])
    (let-view ([(as na) (vec-slice acts)])
      (loop ([j : u64 0]) #:invariant (<= j na)
        (when (< j na)
          (let-view ([a (slice-at as j)])
            (when (and (= (field a kind) ACT_SEND_RPC) (= (field a target-id) peer))
              (let-view ([(fb flen) (bytes-slice (field a payload))])
                (ignore
                  (handle
                    (let ([env (decode-rpc-frame fb flen)])
                      (when (= (field env msg-type) MSG_APPEND_ENTRIES)
                        (let-view ([(ps pn) (bytes-slice (field env payload))])
                          (let ([m (decode-append-entries ps pn)])
                            (set! rpcs (+ rpcs 1))
                            (set! largest (max largest pn))
                            (let-view ([es (field m entries)])
                              (set! entries (+ entries (vec-len es)))))))
                      #t)
                    [(BadFrame) #f])))))
          (recur (+! j 1))))))
  (SentStats rpcs entries largest))

(define-fn (test-propose-big! [n : (Mut RaftNode)] [now-ms : u64]) -> Unit
  (ignore (raft-node-propose! n OP_PUT_OBJ (trunc u8 0) 1 (bytes-from-u8 (trunc u8 65))
                              (bytes-empty) (bytes-empty) (bytes-zeroed UPLOAD_CHUNK_BYTES) now-ms)))

;; Peer 2 replies to the message sent `ago` heartbeat sequence numbers before the latest one.
(define-fn (test-ack! [n : (Mut RaftNode)] [ok : bool] [match : u64] [conflict : u64]
                      [ago : u64] [now-ms : u64]) -> Unit
  (let ([r (MsgAppendEntriesResp (raft-node-term n) 2 (if ok (trunc u8 1) (trunc u8 0)) match conflict 0
                                 (- (field n hb-seq) ago))])
    (handle-append-entries-resp! n r now-ms)))

;; A slow peer gets each entry once, at most ~MAX_INFLIGHT_BYTES ahead of its acks, and
;; heartbeats stay small. Entries lost in transit are re-sent after the peer rejects a heartbeat.
(define-test test-raft-inflight-window-and-loss-recovery
  (let ([pv (vec-with-cap #:types (u64) 3)])
    (vec-push! pv 1) (vec-push! pv 2) (vec-push! pv 3)
    (var [ld : RaftNode
           (let-view ([(ps pn) (vec-slice pv)])
             (raft-node-new 1 ps pn 50 150 300 42 0))])
    (start-election! ld 10)
    (become-leader! ld 10)                                 ;; appends no-op at index 1
    (let* ([s0 (test-drain-sent! ld 2)]
           [_a (test-ack! ld #t 1 0 0 11)]
           [_b (test-drain-sent! ld 2)]
           ;; 12 MiB proposed while peer 2 stays silent: 8 MiB go out, once
           [_c (loop ([i : u64 0]) #:invariant (<= i 12)
                 (when (< i 12)
                   (test-propose-big! ld 12)
                   (recur (+! i 1))))]
           [burst (test-drain-sent! ld 2)]
           ;; With the window full, heartbeats carry no entries
           [_d (raft-node-tick! ld 100)]
           [hb (test-drain-sent! ld 2)]
           ;; Each ack releases one more entry
           [_e (test-ack! ld #t 2 0 0 101)]
           [next (test-drain-sent! ld 2)]
           ;; The connection drops with 3.. in flight, and the peer rejects the next heartbeat
           [_f (test-ack! ld #f 0 3 0 102)]
           [resent (test-drain-sent! ld 2)]
           ;; It rejects everything else sent before the rewind as well: nothing more to send
           [_g (test-ack! ld #f 0 3 1 102)]
           [dup (test-drain-sent! ld 2)]
           [_h (test-ack! ld #t 13 0 0 103)]
           [done (test-drain-sent! ld 2)])
      (and (= (field s0 entries) 1)
           (= (field burst entries) 8)
           (< (field burst largest) (+ UPLOAD_CHUNK_BYTES 4096))
           (= (field hb rpcs) 1) (= (field hb entries) 0) (< (field hb largest) 256)
           (= (field next entries) 1)
           (= (field resent entries) 8)
           (= (field dup rpcs) 0)
           (= (field done entries) 0)
           (= (raft-node-commit-index ld) 13)))))

;; The WAL is rewritten some time after a checkpoint commits, so recovery can find records the
;; checkpoint has superseded. Entries of an abandoned branch must not come back with them.
(define-fn (test-push-wal-entries! [wal : (Mut Bytes)] [from : u64] [through : u64] [term : u64]) -> Unit
  (loop ([i : u64 from])
    (when (<= i through)
      (let* ([e (raft-entry-noop i term 0)]
             [f (encode-wal-entry e)])
        (bytes-append! wal f))
      (recur (+ i 1)))))

(define-fn (test-replayed-node [wal : (Ref Bytes)] [cidx : u64] [cterm : u64]) -> RaftNode
  (let ([pv (vec-with-cap #:types (u64) 1)])
    (vec-push! pv 1)
    (var [nd : RaftNode
           (let-view ([(ps pn) (vec-slice pv)])
             (raft-node-new 1 ps pn 50 150 300 42 0))])
    (set-field! nd compact-index cidx)
    (set-field! nd compact-term cterm)
    (let-view ([(ws wn) (bytes-slice wal)])
      (ignore (handle
                (let ([scan (wal-scan-bytes ws wn)])
                  (raft-node-replay-wal! nd scan))
                [(BadFrame) #f])))
    nd))

(define-test test-raft-replay-wal-not-yet-rewritten
  (var [wal : Bytes (bytes-empty)])
  (test-push-wal-entries! wal 1 30 1)
  (let ([t (encode-wal-truncate 10)]) (bytes-append! wal t))
  (test-push-wal-entries! wal 11 20 2)
  ;; Checkpoint at 20: term-1 entries 21..30 were truncated and must stay gone
  (let* ([at-cp (test-replayed-node wal 20 2)]
         [last-at-cp (raft-node-last-log-index at-cp)])
    (test-push-wal-entries! wal 21 25 2)
    (var [nd : RaftNode (test-replayed-node wal 20 2)])
    ;; Rewriting it piecewise yields the same log
    (var [next : u64 0])
    (var [fresh : Bytes (raft-node-encode-wal-range nd 21 1 next)])
    (let* ([one-step : u64 next]
           [rest (raft-node-encode-wal-range nd one-step 1000000 next)])
      (bytes-append! fresh rest)
      (let ([again (test-replayed-node fresh 20 2)])
        (and (= last-at-cp 20)
             (= (raft-node-last-log-index nd) 25)
             (= (log-term-at nd 21) 2)
             (= one-step 22)
             (= next 26)
             (= (raft-node-last-log-index again) 25)
             (= (log-term-at again 25) 2))))))
