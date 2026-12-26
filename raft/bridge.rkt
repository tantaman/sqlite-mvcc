#lang bedrock

;; Zero-Unsafe, Z3-Verified C-ABI Bridge for `mvcc-raft` (`raft/bridge.rkt`).
;;
;; Compiles with:
;;   ./bin/lang-maker build raft/bridge.rkt \
;;     -o build/raft_core.o --external-runtime --whole-program \
;;     --emit-h build/raft_core.h --audit build/raft_core.audit
;;
;; Links directly alongside `build/libsqlite_mvcc.a` (zero duplicate runtime symbols)
;; and `raft/runtime.c` + `raft/s3_http_client.c`.

(require bedrock/std/vec
         "../sqlite/common/bytes.rkt"
         "types.rkt"
         "codec.rkt"
         "consensus.rkt"
         "tier.rkt")

;; ============================================================================
;; Safe Slice <-> Bytes Helpers & Wrapper Structs
;; ============================================================================

(define-fn (slice-to-bytes [s : (Ref (Slice u8 len))] [len : u64]) -> Bytes
  (if (= len 0)
      (bytes-empty)
      (bytes-from-slice s len)))

(define-fn (copy-bytes-out [src : (Ref Bytes)]
                           [dst : (Mut (Slice u8 cap))] [cap : u64]) -> u64
  (let ([n (bytes-len src)])
    (when (> cap 0)
      (let ([take (min n cap)])
        (let-view ([(ss sn) (bytes-slice src)])
          (when (and (<= take sn) (<= take cap))
            (slice-copy! dst 0 ss 0 take)))))
    n))

(define-struct RaftActionBatch
  [items : (Vec RaftAction)])

(define-struct RaftApplyBatch
  [items : (Vec RaftApplyResult)])

(define-struct CheckpointBuilder
  [metas : (Vec MetaEtagPair)])

(define-struct BytesBox
  [buf : Bytes])

(define-struct MemberListBuilder
  [items : (Vec RaftMember)])

;; ============================================================================
;; 1. RaftNode Lifecycle, Persistence Recovery & Event Stepping
;; ============================================================================

(export-c (raft_br_members_new) -> (Box MemberListBuilder)
  (box-new (MemberListBuilder (vec-new #:types (RaftMember)))))

(export-c (raft_br_members_free [b : (Box MemberListBuilder)]) -> Unit
  (void))

(export-c (raft_br_members_push [b : (Mut MemberListBuilder)]
                                [node_id : u64] [is_voter : u8]
                                [raft_addr : (Ref (Slice u8 alen))] [alen : u64]
                                [http_url : (Ref (Slice u8 ulen))] [ulen : u64]
                                [tls_pin : (Ref (Slice u8 plen))] [plen : u64]) -> Unit
  (let-view #:mut ([its (field b items)])
    (vec-push! its (raft-member-new node_id is_voter
                                    (slice-to-bytes raft_addr alen)
                                    (slice-to-bytes http_url ulen)
                                    (slice-to-bytes tls_pin plen)))))

(export-c (raft_br_node_new_members [self_id : u64]
                                    [members : (Ref MemberListBuilder)]
                                    [hb_ms : u64] [emin_ms : u64] [emax_ms : u64]
                                    [seed : u64] [now_ms : u64]) -> (Box RaftNode)
  (let-view ([its (field members items)])
    (let-view ([(s len) (vec-slice its)])
      (let ([copy (vec-with-cap #:types (RaftMember) len)])
        (loop ([i : u64 0]) #:invariant (<= i len)
          (when (< i len)
            (let-view ([m (slice-at s i)])
              (vec-push! copy (raft-member-clone m)))
            (recur (+! i 1))))
        (box-new (raft-node-new-with-members self_id copy hb_ms emin_ms emax_ms seed now_ms))))))

(export-c (raft_br_node_new [self_id : u64]
                            [peer_ids : (Ref (Slice u64 np))] [np : u64]
                            [hb_ms : u64] [emin_ms : u64] [emax_ms : u64]
                            [seed : u64] [now_ms : u64]) -> (Box RaftNode)
  (box-new (raft-node-new self_id peer_ids np hb_ms emin_ms emax_ms seed now_ms)))

(export-c (raft_br_node_free [n : (Box RaftNode)]) -> Unit
  (void))

(export-c (raft_br_node_role [n : (Ref RaftNode)]) -> u8
  (raft-node-role n))

(export-c (raft_br_node_term [n : (Ref RaftNode)]) -> u64
  (raft-node-term n))

(export-c (raft_br_node_voted_for [n : (Ref RaftNode)]) -> u64
  (raft-node-voted-for n))

(export-c (raft_br_node_leader_id [n : (Ref RaftNode)]) -> u64
  (raft-node-leader-id n))

(export-c (raft_br_node_commit_index [n : (Ref RaftNode)]) -> u64
  (raft-node-commit-index n))

(export-c (raft_br_node_last_applied [n : (Ref RaftNode)]) -> u64
  (raft-node-last-applied n))

(export-c (raft_br_node_compact_index [n : (Ref RaftNode)]) -> u64
  (raft-node-compact-index n))

(export-c (raft_br_node_compact_term [n : (Ref RaftNode)]) -> u64
  (raft-node-compact-term n))

(export-c (raft_br_node_last_log_index [n : (Ref RaftNode)]) -> u64
  (raft-node-last-log-index n))

(export-c (raft_br_node_log_len [n : (Ref RaftNode)]) -> u64
  (raft-node-log-len n))

(export-c (raft_br_node_member_count [n : (Ref RaftNode)]) -> u64
  (raft-node-member-count n))

(export-c (raft_br_node_voter_count [n : (Ref RaftNode)]) -> u64
  (raft-node-voter-count n))

(export-c (raft_br_node_self_is_voter [n : (Ref RaftNode)]) -> i32
  (if (raft-node-self-is-voter? n) 1 0))

(export-c (raft_br_node_member_id [n : (Ref RaftNode)] [slot : u64]) -> u64
  (var [found : u8 0])
  (let ([m (raft-node-member-clone n slot found)])
    (if (= found 1) (field m node-id) 0)))

(export-c (raft_br_node_member_is_voter [n : (Ref RaftNode)] [slot : u64]) -> u8
  (var [found : u8 0])
  (let ([m (raft-node-member-clone n slot found)])
    (if (= found 1) (field m is-voter) (trunc u8 0))))

(export-c (raft_br_node_member_addr_copy [n : (Ref RaftNode)] [slot : u64]
                                         [dst : (Mut (Slice u8 cap))] [cap : u64]) -> u64
  (var [found : u8 0])
  (let ([m (raft-node-member-clone n slot found)])
    (if (= found 1) (copy-bytes-out (field m raft-addr) dst cap) 0)))

(export-c (raft_br_node_member_url_copy [n : (Ref RaftNode)] [slot : u64]
                                        [dst : (Mut (Slice u8 cap))] [cap : u64]) -> u64
  (var [found : u8 0])
  (let ([m (raft-node-member-clone n slot found)])
    (if (= found 1) (copy-bytes-out (field m http-url) dst cap) 0)))

(export-c (raft_br_node_member_pin_copy [n : (Ref RaftNode)] [slot : u64]
                                        [dst : (Mut (Slice u8 cap))] [cap : u64]) -> u64
  (var [found : u8 0])
  (let ([m (raft-node-member-clone n slot found)])
    (if (= found 1) (copy-bytes-out (field m tls-pin) dst cap) 0)))

(export-c (raft_br_node_last_pinned_snap_copy [n : (Ref RaftNode)]
                                              [dst : (Mut (Slice u8 cap))] [cap : u64]) -> u64
  (let ([p (raft-node-last-pinned-snap n)])
    (copy-bytes-out p dst cap)))

(export-c (raft_br_node_load_vote [n : (Mut RaftNode)]
                                  [buf : (Ref (Slice u8 len))] [len : u64]) -> i32
  (handle
    (let ([st (decode-vote-state buf len)])
      (raft-node-load-vote! n st)
      1)
    [(BadFrame) 0]))

(export-c (raft_br_node_load_checkpoint [n : (Mut RaftNode)]
                                        [t : (Mut TierState)]
                                        [buf : (Ref (Slice u8 len))] [len : u64]) -> i32
  (handle
    (let ([cp (decode-checkpoint-file buf len)])
      (if (raft-node-load-checkpoint! n cp)
          (begin
            (tier-install-s3-snapshot! t (field cp flushed-index) (field cp flushed-term) cp)
            1)
          0))
    [(BadFrame) 0]))

(export-c (raft_br_node_replay_wal [n : (Mut RaftNode)]
                                   [buf : (Ref (Slice u8 len))] [len : u64]
                                   [out_valid_bytes : (Mut u64)]
                                   [out_truncated_tail : (Mut u8)]) -> i32
  (handle
    (let ([scan (wal-scan-bytes buf len)])
      (mut-set! out_valid_bytes (field scan valid-bytes))
      (mut-set! out_truncated_tail (field scan truncated-tail))
      (if (raft-node-replay-wal! n scan) 1 0))
    [(BadFrame)
     (mut-set! out_valid_bytes 0)
     (mut-set! out_truncated_tail (trunc u8 0))
     0]))

(export-c (raft_br_node_tick [n : (Mut RaftNode)] [now_ms : u64]) -> Unit
  (raft-node-tick! n now_ms))

(export-c (raft_br_node_propose [n : (Mut RaftNode)]
                                [op : u8] [flags : u8] [req_id : u64]
                                [key : (Ref (Slice u8 klen))] [klen : u64]
                                [exp_etag : (Ref (Slice u8 elen))] [elen : u64]
                                [base_s3_etag : (Ref (Slice u8 blen))] [blen : u64]
                                [data : (Ref (Slice u8 dlen))] [dlen : u64]
                                [now_ms : u64]) -> u64
  (raft-node-propose! n op flags req_id
                      (slice-to-bytes key klen)
                      (slice-to-bytes exp_etag elen)
                      (slice-to-bytes base_s3_etag blen)
                      (slice-to-bytes data dlen)
                      now_ms))

(export-c (raft_br_node_propose_noop [n : (Mut RaftNode)]
                                     [req_id : u64] [now_ms : u64]) -> u64
  (raft-node-propose-noop! n req_id now_ms))

(export-c (raft_br_node_propose_config [n : (Mut RaftNode)]
                                       [req_id : u64]
                                       [kind : u8]
                                       [node_id : u64] [is_voter : u8]
                                       [raft_addr : (Ref (Slice u8 alen))] [alen : u64]
                                       [http_url : (Ref (Slice u8 ulen))] [ulen : u64]
                                       [tls_pin : (Ref (Slice u8 plen))] [plen : u64]
                                       [now_ms : u64]) -> u64
  (let ([chg (ConfigChange kind
               (raft-member-new node_id is_voter
                                (slice-to-bytes raft_addr alen)
                                (slice-to-bytes http_url ulen)
                                (slice-to-bytes tls_pin plen)))])
    (raft-node-propose-config! n req_id chg now_ms)))

(export-c (raft_br_node_read_index [n : (Mut RaftNode)]
                                   [req_id : u64] [now_ms : u64]) -> i32
  (if (raft-node-read-index! n req_id now_ms) 1 0))

(export-c (raft_br_node_step_rpc [n : (Mut RaftNode)]
                                 [msg_type : u8]
                                 [payload : (Ref (Slice u8 plen))] [plen : u64]
                                 [now_ms : u64]) -> i32
  (if (raft-node-step-rpc! n msg_type payload plen now_ms) 1 0))

(export-c (raft_br_node_encode_wal_range [n : (Ref RaftNode)] [from : u64] [max_bytes : u64]
                                         [out_next : (Mut u64)]) -> (Box BytesBox)
  (box-new (BytesBox (raft-node-encode-wal-range n from max_bytes out_next))))

(export-c (raft_br_bytes_free [b : (Box BytesBox)]) -> Unit
  (void))

(export-c (raft_br_bytes_len [b : (Ref BytesBox)]) -> u64
  (bytes-len (field b buf)))

(export-c (raft_br_bytes_copy [b : (Ref BytesBox)]
                              [dst : (Mut (Slice u8 cap))] [cap : u64]) -> u64
  (copy-bytes-out (field b buf) dst cap))

;; ============================================================================
;; 2. RaftActionBatch (Outbound Actions Queue)
;; ============================================================================

(export-c (raft_br_node_drain_actions [n : (Mut RaftNode)]) -> (Box RaftActionBatch)
  (box-new (RaftActionBatch (raft-node-drain-actions! n))))

(export-c (raft_br_actions_free [b : (Box RaftActionBatch)]) -> Unit
  (void))

(export-c (raft_br_actions_len [b : (Ref RaftActionBatch)]) -> u64
  (let-view ([its (field b items)])
    (vec-len its)))

(export-c (raft_br_actions_kind [b : (Ref RaftActionBatch)] [idx : u64]) -> u8
  (let-view ([its (field b items)])
    (let-view ([(s n) (vec-slice its)])
      (if (< idx n)
          (let-view ([a (slice-at s idx)]) (field a kind))
          (trunc u8 0)))))

(export-c (raft_br_actions_target [b : (Ref RaftActionBatch)] [idx : u64]) -> u64
  (let-view ([its (field b items)])
    (let-view ([(s n) (vec-slice its)])
      (if (< idx n)
          (let-view ([a (slice-at s idx)]) (field a target-id))
          0))))

(export-c (raft_br_actions_arg0 [b : (Ref RaftActionBatch)] [idx : u64]) -> u64
  (let-view ([its (field b items)])
    (let-view ([(s n) (vec-slice its)])
      (if (< idx n)
          (let-view ([a (slice-at s idx)]) (field a arg0))
          0))))

(export-c (raft_br_actions_arg1 [b : (Ref RaftActionBatch)] [idx : u64]) -> u64
  (let-view ([its (field b items)])
    (let-view ([(s n) (vec-slice its)])
      (if (< idx n)
          (let-view ([a (slice-at s idx)]) (field a arg1))
          0))))

(export-c (raft_br_actions_payload_len [b : (Ref RaftActionBatch)] [idx : u64]) -> u64
  (let-view ([its (field b items)])
    (let-view ([(s n) (vec-slice its)])
      (if (< idx n)
          (let-view ([a (slice-at s idx)]) (bytes-len (field a payload)))
          0))))

(export-c (raft_br_actions_copy_payload [b : (Ref RaftActionBatch)] [idx : u64]
                                        [dst : (Mut (Slice u8 cap))] [cap : u64]) -> u64
  (let-view ([its (field b items)])
    (let-view ([(s n) (vec-slice its)])
      (if (< idx n)
          (let-view ([a (slice-at s idx)]) (copy-bytes-out (field a payload) dst cap))
          0))))

;; ============================================================================
;; 3. Atomic Commit-Apply Loop (`node` -> `tier` + automatic S3 compaction)
;; ============================================================================

;; Object bytes applied per call. After a restart the whole log is applied, which must not hold
;; the node lock past an election timeout; the runtime calls again for the rest.
(define-const MAX_APPLY_BATCH_BYTES : u64 4194304) ;; 4 MiB

(define-fn (apply-committed-entries! [node : (Mut RaftNode)]
                                     [tier : (Mut TierState)]) -> RaftApplyBatch
  (let ([results (vec-new #:types (RaftApplyResult))]
        [target (raft-node-commit-index node)]
        [applied (raft-node-last-applied node)])
    (var [has-cp : u8 0])
    (var [last-cp-idx : u64 0])
    (var [last-cp : CheckpointPayload (checkpoint-payload-new 0 0)])
    (var [batch-bytes : u64 0])
    (when (< applied target)
      (let ([cnt (- target applied)])
        (loop ([i : u64 0]) #:invariant (<= i cnt)
          (when (and (< i cnt) (< batch-bytes MAX_APPLY_BATCH_BYTES))
            (let ([idx (+ applied (+! i 1))])
              (var [found : u8 0])
              (let ([ent (raft-node-get-entry-clone node idx found)])
                (when (= found 1)
                  (set! batch-bytes (+ batch-bytes (bytes-len (field ent data))))
                  (let ([res (tier-apply-entry! tier ent)])
                    (raft-node-set-last-applied! node idx)
                    (when (and (= (field ent op) OP_S3_CHECKPOINT)
                               (= (field res status) OBJ_OK))
                      (let ([ok-cp (handle
                                     (let-view ([(ds dn) (bytes-slice (field ent data))])
                                       (let ([cp (decode-checkpoint-payload ds dn)])
                                         (let ([fidx (field cp flushed-index)])
                                           (when (> fidx last-cp-idx)
                                             (set! last-cp-idx fidx)
                                             (set! last-cp cp)
                                             (set! has-cp (trunc u8 1))))
                                         #t))
                                     [(BadFrame) #f])])
                        (ignore ok-cp)))
                    (vec-push! results res)))))
            (recur (+! i 1))))))
    ;; Compact Raft log AFTER applying the batch so `vote.meta` + WAL purge match S3 watermark
    (let ([hcp has-cp]
          [cidx last-cp-idx])
      (when (and (= hcp 1) (> cidx (raft-node-compact-index node)))
        (ignore (raft-node-compact! node cidx last-cp))))
    (RaftApplyBatch results)))

(export-c (raft_br_node_apply_committed [node : (Mut RaftNode)]
                                        [tier : (Mut TierState)]) -> (Box RaftApplyBatch)
  (box-new (apply-committed-entries! node tier)))

(export-c (raft_br_apply_batch_free [b : (Box RaftApplyBatch)]) -> Unit
  (void))

(export-c (raft_br_apply_batch_len [b : (Ref RaftApplyBatch)]) -> u64
  (let-view ([its (field b items)])
    (vec-len its)))

(export-c (raft_br_apply_status [b : (Ref RaftApplyBatch)] [idx : u64]) -> i32
  (let-view ([its (field b items)])
    (let-view ([(s n) (vec-slice its)])
      (if (< idx n)
          (let-view ([r (slice-at s idx)]) (field r status))
          OBJ_ERR))))

(export-c (raft_br_apply_req_id [b : (Ref RaftApplyBatch)] [idx : u64]) -> u64
  (let-view ([its (field b items)])
    (let-view ([(s n) (vec-slice its)])
      (if (< idx n)
          (let-view ([r (slice-at s idx)]) (field r req-id))
          0))))

(export-c (raft_br_apply_index [b : (Ref RaftApplyBatch)] [idx : u64]) -> u64
  (let-view ([its (field b items)])
    (let-view ([(s n) (vec-slice its)])
      (if (< idx n)
          (let-view ([r (slice-at s idx)]) (field r index))
          0))))

(export-c (raft_br_apply_op [b : (Ref RaftApplyBatch)] [idx : u64]) -> u8
  (let-view ([its (field b items)])
    (let-view ([(s n) (vec-slice its)])
      (if (< idx n)
          (let-view ([r (slice-at s idx)]) (field r op))
          (trunc u8 0)))))

(export-c (raft_br_apply_head_notify [b : (Ref RaftApplyBatch)] [idx : u64]) -> u8
  (let-view ([its (field b items)])
    (let-view ([(s n) (vec-slice its)])
      (if (< idx n)
          (let-view ([r (slice-at s idx)]) (field r head-notify))
          (trunc u8 0)))))

(export-c (raft_br_apply_key_len [b : (Ref RaftApplyBatch)] [idx : u64]) -> u64
  (let-view ([its (field b items)])
    (let-view ([(s n) (vec-slice its)])
      (if (< idx n)
          (let-view ([r (slice-at s idx)]) (bytes-len (field r key)))
          0))))

(export-c (raft_br_apply_copy_key [b : (Ref RaftApplyBatch)] [idx : u64]
                                  [dst : (Mut (Slice u8 cap))] [cap : u64]) -> u64
  (let-view ([its (field b items)])
    (let-view ([(s n) (vec-slice its)])
      (if (< idx n)
          (let-view ([r (slice-at s idx)]) (copy-bytes-out (field r key) dst cap))
          0))))

(export-c (raft_br_apply_etag_len [b : (Ref RaftApplyBatch)] [idx : u64]) -> u64
  (let-view ([its (field b items)])
    (let-view ([(s n) (vec-slice its)])
      (if (< idx n)
          (let-view ([r (slice-at s idx)]) (bytes-len (field r new-etag)))
          0))))

(export-c (raft_br_apply_copy_etag [b : (Ref RaftApplyBatch)] [idx : u64]
                                   [dst : (Mut (Slice u8 cap))] [cap : u64]) -> u64
  (let-view ([its (field b items)])
    (let-view ([(s n) (vec-slice its)])
      (if (< idx n)
          (let-view ([r (slice-at s idx)]) (copy-bytes-out (field r new-etag) dst cap))
          0))))

;; ============================================================================
;; 4. TierState Lookup, Snapshot Install & Flush Plan Exports
;; ============================================================================

(export-c (raft_br_tier_new) -> (Box TierState)
  (box-new (tier-state-new)))

(export-c (raft_br_tier_free [t : (Box TierState)]) -> Unit
  (void))

(export-c (raft_br_tier_last_applied [t : (Ref TierState)]) -> u64
  (tier-last-applied t))

(export-c (raft_br_tier_s3_flushed_index [t : (Ref TierState)]) -> u64
  (tier-s3-flushed-index t))

(export-c (raft_br_tier_dirty_count [t : (Ref TierState)]) -> u64
  (tier-dirty-count t))

(export-c (raft_br_tier_dirty_bytes [t : (Ref TierState)]) -> u64
  (tier-dirty-bytes t))

(export-c (raft_br_tier_object_count [t : (Ref TierState)]) -> u64
  (tier-object-count t))

(export-c (raft_br_tier_has_key [t : (Ref TierState)]
                                [key : (Ref (Slice u8 klen))] [klen : u64]) -> i32
  (let ([bk (slice-to-bytes key klen)])
    (if (tier-has-key? t bk) 1 0)))

(export-c (raft_br_tier_lookup [t : (Ref TierState)]
                               [key : (Ref (Slice u8 klen))] [klen : u64]) -> (Box TierLookup)
  (let ([bk (slice-to-bytes key klen)])
    (box-new (tier-lookup t bk))))

;; Body holds only `[off, off+len)`, clamped to the end of the object.
(export-c (raft_br_tier_lookup_range [t : (Ref TierState)]
                                     [key : (Ref (Slice u8 klen))] [klen : u64]
                                     [off : u64] [len : u64]) -> (Box TierLookup)
  (let ([k (slice-to-bytes key klen)])
    (box-new (tier-lookup-range t k off len))))

(export-c (raft_br_tier_upload_open [t : (Ref TierState)]) -> i32
  (if (tier-upload-open? t) 1 0))

;; Copy up to `cap` bytes of `key` at `off` if it is still the version written at `mod_index`.
;; Returns the number of bytes copied (0 if the object has changed).
(export-c (raft_br_tier_copy_object_range [t : (Ref TierState)]
                                          [key : (Ref (Slice u8 klen))] [klen : u64]
                                          [mod_index : u64] [off : u64]
                                          [dst : (Mut (Slice u8 cap))] [cap : u64]) -> u64
  (let ([k (slice-to-bytes key klen)])
    (var [out : Bytes (bytes-empty)])
    (tier-append-object-range! t k mod_index off cap out)
    (copy-bytes-out out dst cap)))

(export-c (raft_br_lookup_free [lu : (Box TierLookup)]) -> Unit
  (void))

(export-c (raft_br_lookup_kind [lu : (Ref TierLookup)]) -> u8
  (field lu kind))

(export-c (raft_br_lookup_etag_len [lu : (Ref TierLookup)]) -> u64
  (bytes-len (field lu hot-etag)))

(export-c (raft_br_lookup_copy_etag [lu : (Ref TierLookup)]
                                    [dst : (Mut (Slice u8 cap))] [cap : u64]) -> u64
  (copy-bytes-out (field lu hot-etag) dst cap))

(export-c (raft_br_lookup_data_len [lu : (Ref TierLookup)]) -> u64
  (bytes-len (field lu data)))

(export-c (raft_br_lookup_copy_data [lu : (Ref TierLookup)]
                                    [dst : (Mut (Slice u8 cap))] [cap : u64]) -> u64
  (copy-bytes-out (field lu data) dst cap))

(export-c (raft_br_tier_cache_cold_meta [t : (Mut TierState)]
                                        [key : (Ref (Slice u8 klen))] [klen : u64]
                                        [data : (Ref (Slice u8 dlen))] [dlen : u64]) -> i32
  (let ([bk (slice-to-bytes key klen)]
        [bd (slice-to-bytes data dlen)])
    (if (tier-cache-cold-meta! t bk bd) 1 0)))

(export-c (raft_br_tier_cache_cold_meta_checked [t : (Mut TierState)]
                                                [key : (Ref (Slice u8 klen))] [klen : u64]
                                                [s3_etag : (Ref (Slice u8 selen))] [selen : u64]
                                                [data : (Ref (Slice u8 dlen))] [dlen : u64]) -> (Box TierLookup)
  (let ([bk (slice-to-bytes key klen)]
        [bs (slice-to-bytes s3_etag selen)]
        [bd (slice-to-bytes data dlen)])
    (box-new (tier-cache-cold-meta-checked! t bk bs bd))))

(export-c (raft_br_tier_evict_clean_prefix [t : (Mut TierState)]
                                           [prefix : (Ref (Slice u8 plen))] [plen : u64]) -> u64
  (let ([bp (slice-to-bytes prefix plen)])
    (tier-evict-clean-prefix! t bp)))

(export-c (raft_br_key_is_mutable_meta [key : (Ref (Slice u8 klen))] [klen : u64]) -> i32
  (let ([bk (slice-to-bytes key klen)])
    (if (key-is-mutable-meta? (classify-object-key bk)) 1 0)))

(export-c (raft_br_tier_install_s3_snap [t : (Mut TierState)]
                                        [snap_index : u64] [snap_term : u64]
                                        [cp_buf : (Ref (Slice u8 clen))] [clen : u64]) -> i32
  (handle
    (let ([cp (decode-checkpoint-payload cp_buf clen)])
      (tier-install-s3-snapshot! t snap_index snap_term cp)
      1)
    [(BadFrame) 0]))

;; Flush Plan
(export-c (raft_br_tier_build_flush_plan [t : (Ref TierState)]) -> (Box FlushPlan)
  (box-new (tier-build-flush-plan t)))

(export-c (raft_br_flush_plan_free [p : (Box FlushPlan)]) -> Unit
  (void))

(export-c (raft_br_flush_plan_target_index [p : (Ref FlushPlan)]) -> u64
  (field p target-index))

(export-c (raft_br_flush_plan_target_term [p : (Ref FlushPlan)]) -> u64
  (field p target-term))

(export-c (raft_br_flush_plan_len [p : (Ref FlushPlan)]) -> u64
  (let-view ([its (field p items)])
    (vec-len its)))

(export-c (raft_br_flush_item_phase [p : (Ref FlushPlan)] [idx : u64]) -> u8
  (let-view ([its (field p items)])
    (let-view ([(s n) (vec-slice its)])
      (if (< idx n) (let-view ([it (slice-at s idx)]) (field it phase)) (trunc u8 0)))))

(export-c (raft_br_flush_item_action [p : (Ref FlushPlan)] [idx : u64]) -> u8
  (let-view ([its (field p items)])
    (let-view ([(s n) (vec-slice its)])
      (if (< idx n) (let-view ([it (slice-at s idx)]) (field it action)) (trunc u8 0)))))

(export-c (raft_br_flush_item_key_kind [p : (Ref FlushPlan)] [idx : u64]) -> u8
  (let-view ([its (field p items)])
    (let-view ([(s n) (vec-slice its)])
      (if (< idx n) (let-view ([it (slice-at s idx)]) (field it key-kind)) (trunc u8 0)))))

(export-c (raft_br_flush_item_s3_exists [p : (Ref FlushPlan)] [idx : u64]) -> u8
  (let-view ([its (field p items)])
    (let-view ([(s n) (vec-slice its)])
      (if (< idx n) (let-view ([it (slice-at s idx)]) (field it s3-exists)) (trunc u8 0)))))

(export-c (raft_br_flush_item_key_len [p : (Ref FlushPlan)] [idx : u64]) -> u64
  (let-view ([its (field p items)])
    (let-view ([(s n) (vec-slice its)])
      (if (< idx n) (let-view ([it (slice-at s idx)]) (bytes-len (field it key))) 0))))

(export-c (raft_br_flush_item_copy_key [p : (Ref FlushPlan)] [idx : u64]
                                       [dst : (Mut (Slice u8 cap))] [cap : u64]) -> u64
  (let-view ([its (field p items)])
    (let-view ([(s n) (vec-slice its)])
      (if (< idx n) (let-view ([it (slice-at s idx)]) (copy-bytes-out (field it key) dst cap)) 0))))

(export-c (raft_br_flush_item_s3_etag_len [p : (Ref FlushPlan)] [idx : u64]) -> u64
  (let-view ([its (field p items)])
    (let-view ([(s n) (vec-slice its)])
      (if (< idx n) (let-view ([it (slice-at s idx)]) (bytes-len (field it expected-s3-etag))) 0))))

(export-c (raft_br_flush_item_copy_s3_etag [p : (Ref FlushPlan)] [idx : u64]
                                           [dst : (Mut (Slice u8 cap))] [cap : u64]) -> u64
  (let-view ([its (field p items)])
    (let-view ([(s n) (vec-slice its)])
      (if (< idx n) (let-view ([it (slice-at s idx)]) (copy-bytes-out (field it expected-s3-etag) dst cap)) 0))))

(export-c (raft_br_flush_item_hot_etag_len [p : (Ref FlushPlan)] [idx : u64]) -> u64
  (let-view ([its (field p items)])
    (let-view ([(s n) (vec-slice its)])
      (if (< idx n) (let-view ([it (slice-at s idx)]) (bytes-len (field it hot-etag))) 0))))

(export-c (raft_br_flush_item_copy_hot_etag [p : (Ref FlushPlan)] [idx : u64]
                                            [dst : (Mut (Slice u8 cap))] [cap : u64]) -> u64
  (let-view ([its (field p items)])
    (let-view ([(s n) (vec-slice its)])
      (if (< idx n) (let-view ([it (slice-at s idx)]) (copy-bytes-out (field it hot-etag) dst cap)) 0))))

(export-c (raft_br_flush_item_mod_index [p : (Ref FlushPlan)] [idx : u64]) -> u64
  (let-view ([its (field p items)])
    (let-view ([(s n) (vec-slice its)])
      (if (< idx n) (let-view ([it (slice-at s idx)]) (field it mod-index)) 0))))

;; > 0: the body is not in the plan; copy this many bytes with raft_br_tier_copy_object_range.
(export-c (raft_br_flush_item_deferred_len [p : (Ref FlushPlan)] [idx : u64]) -> u64
  (let-view ([its (field p items)])
    (let-view ([(s n) (vec-slice its)])
      (if (< idx n) (let-view ([it (slice-at s idx)]) (field it deferred-len)) 0))))

(export-c (raft_br_flush_item_data_len [p : (Ref FlushPlan)] [idx : u64]) -> u64
  (let-view ([its (field p items)])
    (let-view ([(s n) (vec-slice its)])
      (if (< idx n) (let-view ([it (slice-at s idx)]) (bytes-len (field it data))) 0))))

(export-c (raft_br_flush_item_copy_data [p : (Ref FlushPlan)] [idx : u64]
                                        [dst : (Mut (Slice u8 cap))] [cap : u64]) -> u64
  (let-view ([its (field p items)])
    (let-view ([(s n) (vec-slice its)])
      (if (< idx n) (let-view ([it (slice-at s idx)]) (copy-bytes-out (field it data) dst cap)) 0))))

;; Checkpoint Builder
(export-c (raft_br_cp_builder_new) -> (Box CheckpointBuilder)
  (box-new (CheckpointBuilder (vec-new #:types (MetaEtagPair)))))

(export-c (raft_br_cp_builder_free [b : (Box CheckpointBuilder)]) -> Unit
  (void))

(export-c (raft_br_cp_builder_add [b : (Mut CheckpointBuilder)]
                                  [key : (Ref (Slice u8 klen))] [klen : u64]
                                  [hot_etag : (Ref (Slice u8 hlen))] [hlen : u64]
                                  [s3_etag : (Ref (Slice u8 slen))] [slen : u64]
                                  [exists : u8]) -> Unit
  (let-view #:mut ([ms (field b metas)])
    (vec-push! ms (MetaEtagPair (slice-to-bytes key klen)
                                (slice-to-bytes hot_etag hlen)
                                (slice-to-bytes s3_etag slen)
                                exists))))

(export-c (raft_br_tier_encode_checkpoint [plan : (Ref FlushPlan)]
                                          [builder : (Ref CheckpointBuilder)]) -> (Box BytesBox)
  (let-view ([ms (field builder metas)])
    (let* ([cp (tier-build-checkpoint-payload plan ms)]
           [enc (encode-checkpoint-payload cp)])
      (box-new (BytesBox enc)))))

(export-c (raft_br_tier_encode_checkpoint_ex [node : (Ref RaftNode)]
                                             [plan : (Ref FlushPlan)]
                                             [builder : (Ref CheckpointBuilder)]
                                             [pinned_snap : (Ref (Slice u8 plen))] [plen : u64]) -> (Box BytesBox)
  (let-view ([ms (field builder metas)])
    (let* ([base-cp (tier-build-checkpoint-payload plan ms)]
           [metas-copy (let-view ([bm (field base-cp metas)])
                         (let-view ([(s n) (vec-slice bm)])
                           (let ([dst (vec-with-cap #:types (MetaEtagPair) n)])
                             (loop ([i : u64 0]) #:invariant (<= i n)
                               (when (< i n)
                                 (let-view ([p (slice-at s i)])
                                   (vec-push! dst (meta-etag-pair-clone p)))
                                 (recur (+! i 1))))
                             dst)))]
           [mems (raft-node-members-at-index-clone node (field plan target-index))]
           [cp (checkpoint-payload-new-full (field plan target-index)
                                            (field plan target-term)
                                            metas-copy
                                            (slice-to-bytes pinned_snap plen)
                                            mems)]
           [enc (encode-checkpoint-payload cp)])
      (box-new (BytesBox enc)))))

;; ============================================================================
;; 5. Incremental TCP RPC Framer & S3 412 Fencing Inspectors
;; ============================================================================

(export-c (raft_br_framer_new) -> (Box RpcFramer)
  (box-new (rpc-framer-new)))

(export-c (raft_br_framer_free [f : (Box RpcFramer)]) -> Unit
  (void))

(export-c (raft_br_framer_feed [f : (Mut RpcFramer)]
                               [data : (Ref (Slice u8 len))] [len : u64]) -> i32
  (handle
    (begin
      (rpc-framer-feed! f data len)
      1)
    [(BadFrame) 0]))

;; Returns a boxed RpcEnvelope; *out_status = 1 (valid frame), 0 (incomplete), -1 (corrupt).
(export-c (raft_br_framer_next [f : (Mut RpcFramer)] [out_status : (Mut i32)]) -> (Box RpcEnvelope)
  (handle
    (let ([env (rpc-framer-next! f)])
      (mut-set! out_status 1)
      (box-new env))
    [(IncompleteFrame)
     (mut-set! out_status 0)
     (box-new (RpcEnvelope (trunc u8 0) (bytes-empty)))]
    [(BadFrame)
     (mut-set! out_status -1)
     (box-new (RpcEnvelope (trunc u8 0) (bytes-empty)))]))

(export-c (raft_br_envelope_free [e : (Box RpcEnvelope)]) -> Unit
  (void))

(export-c (raft_br_envelope_type [e : (Ref RpcEnvelope)]) -> u8
  (field e msg-type))

(export-c (raft_br_envelope_len [e : (Ref RpcEnvelope)]) -> u64
  (bytes-len (field e payload)))

(export-c (raft_br_envelope_copy [e : (Ref RpcEnvelope)]
                                 [dst : (Mut (Slice u8 cap))] [cap : u64]) -> u64
  (copy-bytes-out (field e payload) dst cap))

(export-c (raft_br_inspect_lmcm_txid [data : (Ref (Slice u8 len))] [len : u64]
                                     [out_txid : (Mut u64)]) -> i32
  (handle
    (let ([txid (inspect-lmcm-txid data len)])
      (mut-set! out_txid txid)
      1)
    [(BadFrame)
     (mut-set! out_txid 0)
     0]))

(export-c (raft_br_inspect_lmrg_gen [data : (Ref (Slice u8 len))] [len : u64]
                                    [out_gen : (Mut u64)]) -> i32
  (handle
    (let ([gen (inspect-lmrg-gen data len)])
      (mut-set! out_gen gen)
      1)
    [(BadFrame)
     (mut-set! out_gen 0)
     0]))

(export-c (raft_br_etag_eq_normalized [a : (Ref (Slice u8 alen))] [alen : u64]
                                      [b : (Ref (Slice u8 blen))] [blen : u64]) -> i32
  (let ([ba (slice-to-bytes a alen)]
        [bb (slice-to-bytes b blen)])
    (if (tier-etag-eq-normalized ba bb) 1 0)))
