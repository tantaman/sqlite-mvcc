#lang bedrock

;; Zero-unsafe, Z3-verified binary codecs for `mvcc-raft` (`raft/codec.rkt`):
;;   1. Persistent vote/compaction state (`vote.meta`, "LRVT" v1 + IEEE CRC32)
;;   2. Local disk WAL frames (`raft.wal`, "LRWL" v1 + IEEE CRC32) & crash-safe scanner
;;   3. Peer-to-peer RPC wire frames ("LRPC" v1 + IEEE CRC32) & incremental TCP framer
;;   4. `OP_S3_CHECKPOINT` / `MSG_INSTALL_S3_SNAP` metadata payload codec
;;   5. Native `sqlite-mvcc` manifest ("LMCM") and registry ("LMRG") header inspectors
;;      (for strict fencing verification on S3 HTTP 412 CAS conflicts)

(require bedrock/std/vec
         "../sqlite/common/bytes.rkt"
         "../sqlite/common/crc32.rkt"
         "types.rkt")

(provide
  BadFrame
  IncompleteFrame
  ;; Vote persistence ("LRVT")
  encode-vote-state
  decode-vote-state
  ;; Checkpoint / S3 snapshot payload & durable checkpoint file ("LRCP")
  encode-checkpoint-payload
  decode-checkpoint-payload
  encode-checkpoint-file
  decode-checkpoint-file
  ;; Dynamic membership ConfigChange payload (`OP_CONFIG`)
  encode-member-into!
  decode-member-at!
  encode-config-change
  decode-config-change
  ;; Raft log entry codec
  encode-entry-into!
  decode-entry-at!
  ;; WAL frames ("LRWL") & recovery scanner
  WalRecord
  WalScanResult
  encode-wal-entry
  encode-wal-truncate
  encode-wal-compact
  wal-scan-bytes
  ;; RPC message structs & wire framing ("LRPC")
  MsgRequestVote
  MsgRequestVoteResp
  MsgAppendEntries
  MsgAppendEntriesResp
  MsgInstallS3Snap
  MsgInstallS3SnapResp
  RpcEnvelope
  RpcFramer
  rpc-framer-new
  rpc-framer-feed!
  rpc-framer-next!
  rpc-framer-buffered-len
  encode-rpc-frame
  decode-rpc-frame
  encode-request-vote
  decode-request-vote
  encode-request-vote-resp
  decode-request-vote-resp
  encode-pre-vote
  decode-pre-vote
  encode-pre-vote-resp
  decode-pre-vote-resp
  encode-append-entries
  decode-append-entries
  encode-append-entries-resp
  decode-append-entries-resp
  encode-install-s3-snap
  decode-install-s3-snap
  encode-install-s3-snap-resp
  decode-install-s3-snap-resp
  ;; Native sqlite-mvcc manifest / registry fencing inspectors
  inspect-lmcm-txid
  inspect-lmrg-gen)

(define-effect BadFrame #:abort)
(define-effect IncompleteFrame #:abort)

;; ============================================================================
;; Safe Big-Endian Slice Readers & CRC Helpers
;; ============================================================================

(define-fn (read-u8! [s : (Ref (Slice u8 n))] [n : u64] [pos : (Mut u64)]) -> u8
  #:effects (BadFrame)
  (let ([p (deref pos)])
    (when (or (> p n) (< (- n p) 1))
      (perform BadFrame))
    (let ([v (slice-ref s p)])
      (mut-set! pos (+! p 1))
      v)))

(define-fn (read-u16-be! [s : (Ref (Slice u8 n))] [n : u64] [pos : (Mut u64)]) -> u16
  #:effects (BadFrame)
  (let ([p (deref pos)])
    (when (or (> p n) (< (- n p) 2))
      (perform BadFrame))
    (let ([v (load-be u16 s p)])
      (mut-set! pos (+! p 2))
      v)))

(define-fn (read-u32-be! [s : (Ref (Slice u8 n))] [n : u64] [pos : (Mut u64)]) -> u32
  #:effects (BadFrame)
  (let ([p (deref pos)])
    (when (or (> p n) (< (- n p) 4))
      (perform BadFrame))
    (let ([v (load-be u32 s p)])
      (mut-set! pos (+! p 4))
      v)))

(define-fn (read-u64-be! [s : (Ref (Slice u8 n))] [n : u64] [pos : (Mut u64)]) -> u64
  #:effects (BadFrame)
  (let ([p (deref pos)])
    (when (or (> p n) (< (- n p) 8))
      (perform BadFrame))
    (let ([v (load-be u64 s p)])
      (mut-set! pos (+! p 8))
      v)))

(define-fn (read-bytes-n! [s : (Ref (Slice u8 n))] [n : u64]
                          [pos : (Mut u64)] [len : u64] [max-len : u64]) -> Bytes
  #:effects (BadFrame)
  (when (> len max-len)
    (perform BadFrame))
  (let ([p (deref pos)])
    (when (or (> p n) (< (- n p) len))
      (perform BadFrame))
    (if (= len 0)
        (bytes-empty)
        (let-view ([sub (sub-slice s p len)])
          (let ([out (bytes-from-slice sub len)])
            (mut-set! pos (+! p len))
            out)))))

(define-fn (append-crc32! [b : (Mut Bytes)]) -> Unit
  (let ([c (let-view ([(s n) (bytes-slice b)])
             (crc32-slice s n))])
    (bytes-push-be-u32! b c)))

(define-fn (check-trailing-crc32 [s : (Ref (Slice u8 n))] [n : u64]) -> bool
  (if (< n 4)
      #f
      (let* ([body-len (- n 4)]
             [want (load-be u32 s body-len)]
             [got (let-view ([sub (sub-slice s 0 body-len)])
                    (crc32-slice sub body-len))])
        (= got want))))

(define-fn (all-zeros-from? [s : (Ref (Slice u8 n))] [n : u64] [start : u64]) -> bool
  #:requires (<= start n)
  (loop ([i : u64 start]) #:invariant (<= i n)
    (if (< i n)
        (if (= (slice-ref s i) 0)
            (recur (+! i 1))
            #f)
        #t)))

;; ============================================================================
;; 1. Vote & Compaction Persistent State ("LRVT", 44 bytes)
;; ============================================================================

(define-fn (encode-vote-state [st : (Ref VoteDiskState)]) -> Bytes
  (let ([b (bytes-with-cap 44)])
    (bytes-push-be-u32! b MAGIC_VOTE)
    (bytes-push-be-u32! b (zext u32 PROTO_VERSION))
    (bytes-push-be-u64! b (field st current-term))
    (bytes-push-be-u64! b (field st voted-for))
    (bytes-push-be-u64! b (field st compact-index))
    (bytes-push-be-u64! b (field st compact-term))
    (append-crc32! b)
    b))

(define-fn (decode-vote-state [s : (Ref (Slice u8 n))] [n : u64]) -> VoteDiskState
  #:effects (BadFrame)
  (when (!= n 44)
    (perform BadFrame))
  (unless (check-trailing-crc32 s n)
    (perform BadFrame))
  (let ([magic (load-be u32 s 0)]
        [ver   (load-be u32 s 4)])
    (when (or (!= magic MAGIC_VOTE) (!= ver (zext u32 PROTO_VERSION)))
      (perform BadFrame))
    (VoteDiskState (load-be u64 s 8)
                   (load-be u64 s 16)
                   (load-be u64 s 24)
                   (load-be u64 s 32))))

;; ============================================================================
;; 1b. Dynamic Membership Member & ConfigChange Codecs
;; ============================================================================

(define-fn (encode-member-into! [b : (Mut Bytes)] [m : (Ref RaftMember)]) -> Unit
  (bytes-push-be-u64! b (field m node-id))
  (bytes-push! b (field m is-voter))
  (bytes-push-be-u16! b (trunc u16 (bytes-len (field m raft-addr))))
  (bytes-append! b (field m raft-addr))
  (bytes-push-be-u16! b (trunc u16 (bytes-len (field m http-url))))
  (bytes-append! b (field m http-url))
  (bytes-push-be-u16! b (trunc u16 (bytes-len (field m tls-pin))))
  (bytes-append! b (field m tls-pin)))

(define-fn (decode-member-at! [s : (Ref (Slice u8 n))] [n : u64] [pos : (Mut u64)]) -> RaftMember
  #:effects (BadFrame)
  (let* ([nid  (read-u64-be! s n pos)]
         [vot  (read-u8! s n pos)]
         [alen (zext u64 (read-u16-be! s n pos))]
         [addr (read-bytes-n! s n pos alen 512)]
         [ulen (zext u64 (read-u16-be! s n pos))]
         [url  (read-bytes-n! s n pos ulen 512)]
         [plen (zext u64 (read-u16-be! s n pos))]
         [pin  (read-bytes-n! s n pos plen 128)])
    (when (= nid 0)
      (perform BadFrame))
    (RaftMember nid (if (= vot 0) (trunc u8 0) (trunc u8 1)) addr url pin)))

(define-fn (encode-config-change [chg : (Ref ConfigChange)]) -> Bytes
  (let ([b (bytes-with-cap 96)])
    (bytes-push! b (trunc u8 1)) ;; config payload version
    (bytes-push! b (field chg kind))
    (encode-member-into! b (field chg member))
    b))

(define-fn (decode-config-change [s : (Ref (Slice u8 n))] [n : u64]) -> ConfigChange
  #:effects (BadFrame)
  (var [pos : u64 0])
  (let* ([ver  (read-u8! s n pos)]
         [kind (read-u8! s n pos)])
    (when (!= ver 1)
      (perform BadFrame))
    (when (or (< kind CFG_ADD_LEARNER) (> kind CFG_REMOVE_NODE))
      (perform BadFrame))
    (let ([m (decode-member-at! s n pos)])
      (when (!= (deref pos) n)
        (perform BadFrame))
      (ConfigChange kind m))))

;; ============================================================================
;; 2. Checkpoint / S3 Snapshot Metadata Payload
;; ============================================================================

(define-fn (encode-checkpoint-payload [cp : (Ref CheckpointPayload)]) -> Bytes
  (let-view ([metas (field cp metas)])
    (let-view ([(sl cnt) (vec-slice metas)])
      (let ([b (bytes-with-cap (+ 32 (* cnt 48)))])
        (bytes-push-be-u64! b (field cp flushed-index))
        (bytes-push-be-u64! b (field cp flushed-term))
        (bytes-push-be-u32! b (trunc u32 cnt))
        (loop ([i : u64 0]) #:invariant (<= i cnt)
          (when (< i cnt)
            (let-view ([p (slice-at sl i)])
              (bytes-push! b (field p exists))
              (let ([klen (bytes-len (field p key))]
                    [hlen (bytes-len (field p hot-etag))]
                    [slen (bytes-len (field p s3-etag))])
                (bytes-push-be-u32! b (trunc u32 klen))
                (bytes-append! b (field p key))
                (bytes-push-be-u16! b (trunc u16 hlen))
                (bytes-append! b (field p hot-etag))
                (bytes-push-be-u16! b (trunc u16 slen))
                (bytes-append! b (field p s3-etag))))
            (recur (+! i 1))))
        ;; Optional v2 trailing extension carrying pinned snapshot name & cluster membership
        (let ([has-pin (> (bytes-len (field cp pinned-snap)) 0)]
              [mcnt (let-view ([ms (field cp members)]) (vec-len ms))])
          (when (or has-pin (> mcnt 0))
            (bytes-push! b (trunc u8 1)) ;; ext tag = 1
            (bytes-push-be-u16! b (trunc u16 (bytes-len (field cp pinned-snap))))
            (bytes-append! b (field cp pinned-snap))
            (bytes-push-be-u32! b (trunc u32 mcnt))
            (let-view ([ms (field cp members)])
              (let-view ([(msl mn) (vec-slice ms)])
                (loop ([j : u64 0]) #:invariant (<= j mn)
                  (when (< j mn)
                    (let-view ([m (slice-at msl j)])
                      (encode-member-into! b m))
                    (recur (+! j 1))))))))
        b))))

(define-fn (decode-checkpoint-payload [s : (Ref (Slice u8 n))] [n : u64]) -> CheckpointPayload
  #:effects (BadFrame)
  (var [pos : u64 0])
  (let* ([fidx (read-u64-be! s n pos)]
         [fterm (read-u64-be! s n pos)]
         [cnt (zext u64 (read-u32-be! s n pos))])
    (when (> cnt MAX_CHECKPOINT_META)
      (perform BadFrame))
    (let ([metas (vec-with-cap #:types (MetaEtagPair) cnt)])
      (loop ([i : u64 0]) #:invariant (<= i cnt)
        (when (< i cnt)
          (let* ([ex   (read-u8! s n pos)]
                 [klen (zext u64 (read-u32-be! s n pos))]
                 [key  (read-bytes-n! s n pos klen MAX_KEY_BYTES)]
                 [hlen (zext u64 (read-u16-be! s n pos))]
                 [he   (read-bytes-n! s n pos hlen MAX_ETAG_BYTES)]
                 [slen (zext u64 (read-u16-be! s n pos))]
                 [se   (read-bytes-n! s n pos slen MAX_ETAG_BYTES)])
            (vec-push! metas (MetaEtagPair key he se ex)))
          (recur (+! i 1))))
      (var [pinned : Bytes (bytes-empty)])
      (let ([members (vec-new #:types (RaftMember))])
        (when (< (deref pos) n)
          (let ([ext-tag (read-u8! s n pos)])
            (when (!= ext-tag 1)
              (perform BadFrame))
            (let* ([plen (zext u64 (read-u16-be! s n pos))]
                   [pstr (read-bytes-n! s n pos plen 256)]
                   [mcnt (zext u64 (read-u32-be! s n pos))])
              (when (> mcnt MAX_CLUSTER_MEMBERS)
                (perform BadFrame))
              (set! pinned pstr)
              (loop ([j : u64 0]) #:invariant (<= j mcnt)
                (when (< j mcnt)
                  (vec-push! members (decode-member-at! s n pos))
                  (recur (+! j 1)))))))
        (let ([end-pos (deref pos)])
          (when (!= end-pos n)
            (perform BadFrame)))
        (CheckpointPayload fidx fterm metas pinned members)))))

;; Durable `checkpoint.meta` file ("LRCP" v1 + length + payload + IEEE CRC32).
(define-fn (encode-checkpoint-file [cp : (Ref CheckpointPayload)]) -> Bytes
  (let* ([body (encode-checkpoint-payload cp)]
         [plen (bytes-len body)]
         [b (bytes-with-cap (+ 20 plen))])
    (bytes-push-be-u32! b MAGIC_CHECKPOINT)
    (bytes-push-be-u32! b (zext u32 PROTO_VERSION))
    (bytes-push-be-u64! b plen)
    (bytes-append! b body)
    (append-crc32! b)
    b))

(define-fn (decode-checkpoint-file [s : (Ref (Slice u8 n))] [n : u64]) -> CheckpointPayload
  #:effects (BadFrame)
  (when (< n 20)
    (perform BadFrame))
  (unless (check-trailing-crc32 s n)
    (perform BadFrame))
  (let ([magic (load-be u32 s 0)]
        [ver   (load-be u32 s 4)]
        [plen  (load-be u64 s 8)])
    (when (or (!= magic MAGIC_CHECKPOINT)
              (!= ver (zext u32 PROTO_VERSION))
              (> plen MAX_RPC_FRAME_BYTES))
      (perform BadFrame))
    (when (!= n (+! 20 plen))
      (perform BadFrame))
    (let-view ([body (sub-slice s 16 plen)])
      (decode-checkpoint-payload body plen))))

;; ============================================================================
;; 3. Raft Log Entry Codec
;; ============================================================================

(define-fn (encode-entry-into! [b : (Mut Bytes)] [e : (Ref RaftLogEntry)]) -> Unit
  (bytes-push-be-u64! b (field e index))
  (bytes-push-be-u64! b (field e term))
  (bytes-push! b (field e op))
  (bytes-push! b (field e flags))
  (bytes-push-be-u64! b (field e req-id))
  (bytes-push-be-u32! b (trunc u32 (bytes-len (field e key))))
  (bytes-append! b (field e key))
  (bytes-push-be-u16! b (trunc u16 (bytes-len (field e expected-etag))))
  (bytes-append! b (field e expected-etag))
  (bytes-push-be-u16! b (trunc u16 (bytes-len (field e base-s3-etag))))
  (bytes-append! b (field e base-s3-etag))
  (bytes-push-be-u32! b (trunc u32 (bytes-len (field e data))))
  (bytes-append! b (field e data)))

(define-fn (decode-entry-at! [s : (Ref (Slice u8 n))] [n : u64]
                             [pos : (Mut u64)]) -> RaftLogEntry
  #:effects (BadFrame)
  (let* ([idx    (read-u64-be! s n pos)]
         [term   (read-u64-be! s n pos)]
         [op     (read-u8! s n pos)]
         [flags  (read-u8! s n pos)]
         [req-id (read-u64-be! s n pos)]
         [klen   (zext u64 (read-u32-be! s n pos))]
         [key    (read-bytes-n! s n pos klen MAX_KEY_BYTES)]
         [elen   (zext u64 (read-u16-be! s n pos))]
         [eetag  (read-bytes-n! s n pos elen MAX_ETAG_BYTES)]
         [blen   (zext u64 (read-u16-be! s n pos))]
         [betag  (read-bytes-n! s n pos blen MAX_ETAG_BYTES)]
         [dlen   (zext u64 (read-u32-be! s n pos))]
         [data   (read-bytes-n! s n pos dlen MAX_RPC_FRAME_BYTES)])
    (when (> op OP_UPLOAD_CHUNK)
      (perform BadFrame))
    (RaftLogEntry idx term op flags req-id key eetag betag data)))

;; ============================================================================
;; 4. Local Disk WAL Framing ("LRWL" v1) & Crash-Safe Recovery Scanner
;; ============================================================================
;;
;; Frame layout:
;;   [0..3]     MAGIC_WAL ("LRWL")
;;   [4]        PROTO_VERSION (1)
;;   [5]        rec_type (WAL_REC_ENTRY | WAL_REC_TRUNCATE | WAL_REC_COMPACT)
;;   [6..7]     reserved (0)
;;   [8..15]    payload_len (u64 BE)
;;   [16..16+L) payload
;;   [16+L..20+L) IEEE CRC32 over [0..16+L)

(define-union WalRecord
  (WalEntry    [entry : RaftLogEntry])
  (WalTruncate [keep-through : u64])
  (WalCompact  [compact-index : u64] [compact-term : u64]))

(define-struct WalScanResult
  [records        : (Vec WalRecord)]
  [valid-bytes    : u64]
  [truncated-tail : u8])

(define-fn (wrap-wal-frame [rec-type : u8] [payload : (Ref Bytes)]) -> Bytes
  (let* ([plen (bytes-len payload)]
         [b (bytes-with-cap (+ 20 plen))])
    (bytes-push-be-u32! b MAGIC_WAL)
    (bytes-push! b PROTO_VERSION)
    (bytes-push! b rec-type)
    (bytes-push-be-u16! b (trunc u16 0))
    (bytes-push-be-u64! b plen)
    (bytes-append! b payload)
    (append-crc32! b)
    b))

(define-fn (encode-wal-entry [e : (Ref RaftLogEntry)]) -> Bytes
  (let ([payload (bytes-with-cap (+ 48 (+ (bytes-len (field e key))
                                          (bytes-len (field e data)))))])
    (encode-entry-into! payload e)
    (wrap-wal-frame WAL_REC_ENTRY payload)))

(define-fn (encode-wal-truncate [keep-through : u64]) -> Bytes
  (let ([payload (bytes-with-cap 8)])
    (bytes-push-be-u64! payload keep-through)
    (wrap-wal-frame WAL_REC_TRUNCATE payload)))

(define-fn (encode-wal-compact [cidx : u64] [cterm : u64]) -> Bytes
  (let ([payload (bytes-with-cap 16)])
    (bytes-push-be-u64! payload cidx)
    (bytes-push-be-u64! payload cterm)
    (wrap-wal-frame WAL_REC_COMPACT payload)))

;; Scan an entire `raft.wal` image.
;;   - Truncates incomplete crash tails (< header, < full frame, or zero-filled tail).
;;   - Fails closed (`BadFrame`) on corrupt CRC, invalid magic/version, or malformed payload.
(define-fn (wal-scan-bytes [s : (Ref (Slice u8 n))] [n : u64]) -> WalScanResult
  #:effects (BadFrame)
  (let ([recs (vec-new #:types (WalRecord))])
    (var [valid-bytes : u64 0])
    (var [trunc-tail : u8 0])
    (loop scan ([off : u64 0]) #:invariant (<= off n)
      (let ([rem (- n off)])
        (cond
          [(= rem 0)
           (set! valid-bytes off)
           (set! trunc-tail (trunc u8 0))
           (void)]
          [(< rem 20)
           ;; Torn crash tail smaller than minimum frame
           (set! valid-bytes off)
           (set! trunc-tail (trunc u8 1))
           (void)]
          [else
           (let ([magic (load-be u32 s off)])
             (cond
               [(= magic 0)
                ;; Pre-allocated zero-filled crash tail?
                (if (all-zeros-from? s n off)
                    (begin
                      (set! valid-bytes off)
                      (set! trunc-tail (trunc u8 1))
                      (void))
                    (perform BadFrame))]
               [(!= magic MAGIC_WAL)
                (perform BadFrame)]
               [else
                (let* ([ver      (slice-ref s (+! off 4))]
                       [rec-type (slice-ref s (+! off 5))]
                       [plen     (load-be u64 s (+! off 8))])
                  (when (!= ver PROTO_VERSION)
                    (perform BadFrame))
                  (when (> plen MAX_RPC_FRAME_BYTES)
                    (perform BadFrame))
                  (let ([frame-len (+! 20 plen)])
                    (if (< rem frame-len)
                        ;; Partial frame at EOF from crash before fsync
                        (begin
                          (set! valid-bytes off)
                          (set! trunc-tail (trunc u8 1))
                          (void))
                        (begin
                          ;; Complete frame present on disk: CRC MUST validate (fail closed on corruption!)
                          (let-view ([frame (sub-slice s off frame-len)])
                            (unless (check-trailing-crc32 frame frame-len)
                              (perform BadFrame)))
                          (let-view ([body (sub-slice s (+! off 16) plen)])
                            (cond
                              [(= rec-type WAL_REC_ENTRY)
                               (var [p : u64 0])
                               (let ([ent (decode-entry-at! body plen p)])
                                 (let ([end-p (deref p)])
                                   (when (!= end-p plen)
                                     (perform BadFrame)))
                                 (vec-push! recs (WalEntry ent)))]
                              [(= rec-type WAL_REC_TRUNCATE)
                               (when (!= plen 8)
                                 (perform BadFrame))
                               (vec-push! recs (WalTruncate (load-be u64 body 0)))]
                              [(= rec-type WAL_REC_COMPACT)
                               (when (!= plen 16)
                                 (perform BadFrame))
                               (vec-push! recs (WalCompact (load-be u64 body 0)
                                                           (load-be u64 body 8)))]
                              [else (perform BadFrame)]))
                          (recur scan (+! off frame-len))))))]))])))
    (WalScanResult recs valid-bytes trunc-tail)))

;; ============================================================================
;; 5. Peer RPC Message Types & Wire Framing ("LRPC" v1)
;; ============================================================================

(define-struct MsgRequestVote #:layout c
  [term           : u64]
  [candidate-id   : u64]
  [last-log-index : u64]
  [last-log-term  : u64])

(define-struct MsgRequestVoteResp #:layout c
  [term         : u64]
  [from-id      : u64]
  [vote-granted : u8])

(define-struct MsgAppendEntries
  [term           : u64]
  [leader-id      : u64]
  [prev-log-index : u64]
  [prev-log-term  : u64]
  [leader-commit  : u64]
  [hb-seq         : u64]
  [entries        : (Vec RaftLogEntry)])

(define-struct MsgAppendEntriesResp #:layout c
  [term           : u64]
  [from-id        : u64]
  [success        : u8]
  [match-index    : u64]
  [conflict-index : u64]
  [conflict-term  : u64]
  [hb-seq         : u64])

(define-struct MsgInstallS3Snap
  [term       : u64]
  [leader-id  : u64]
  [snap-index : u64]
  [snap-term  : u64]
  [checkpoint : CheckpointPayload])

(define-struct MsgInstallS3SnapResp #:layout c
  [term       : u64]
  [from-id    : u64]
  [success    : u8]
  [snap-index : u64])

(define-struct RpcEnvelope
  [msg-type : u8]
  [payload  : Bytes])

;; Frame layout ("LRPC"):
;;   [0..3]    MAGIC_RPC ("LRPC")
;;   [4]       PROTO_VERSION (1)
;;   [5]       msg_type (1..6)
;;   [6..7]    reserved (0)
;;   [8..11]   payload_len (u32 BE, <= MAX_RPC_FRAME_BYTES)
;;   [12..12+L) payload
;;   [12+L..16+L) IEEE CRC32 over [0..12+L)

(define-fn (encode-rpc-frame [msg-type : u8] [payload : (Ref Bytes)]) -> Bytes
  (let* ([plen (bytes-len payload)]
         [b (bytes-with-cap (+ 16 plen))])
    (bytes-push-be-u32! b MAGIC_RPC)
    (bytes-push! b PROTO_VERSION)
    (bytes-push! b msg-type)
    (bytes-push-be-u16! b (trunc u16 0))
    (bytes-push-be-u32! b (trunc u32 plen))
    (bytes-append! b payload)
    (append-crc32! b)
    b))

(define-fn (decode-rpc-frame [s : (Ref (Slice u8 n))] [n : u64]) -> RpcEnvelope
  #:effects (BadFrame)
  (when (< n 16)
    (perform BadFrame))
  (let* ([magic (load-be u32 s 0)]
         [ver   (slice-ref s 4)]
         [mtype (slice-ref s 5)]
         [plen  (zext u64 (load-be u32 s 8))])
    (when (or (!= magic MAGIC_RPC)
              (!= ver PROTO_VERSION)
              (= mtype 0)
              (> mtype MSG_PRE_VOTE_RESP)
              (> plen MAX_RPC_FRAME_BYTES))
      (perform BadFrame))
    (when (!= n (+! 16 plen))
      (perform BadFrame))
    (unless (check-trailing-crc32 s n)
      (perform BadFrame))
    (let ([body (if (= plen 0)
                    (bytes-empty)
                    (let-view ([sub (sub-slice s 12 plen)])
                      (bytes-from-slice sub plen)))])
      (RpcEnvelope mtype body))))

;; Incremental TCP stream framer for peer connections.
(define-struct RpcFramer
  [buf : Bytes]
  [pos : u64])

(define-fn (rpc-framer-new) -> RpcFramer
  (RpcFramer (bytes-with-cap 4096) 0))

(define-fn (rpc-framer-buffered-len [f : (Ref RpcFramer)]) -> u64
  (let ([n (bytes-len (field f buf))]
        [p (field f pos)])
    (if (<= p n) (- n p) 0)))

(define-fn (rpc-framer-compact! [f : (Mut RpcFramer)]) -> Unit
  (let ([p (field f pos)]
        [n (bytes-len (field f buf))])
    (cond
      [(= p 0) (void)]
      [(>= p n)
       (let-view #:mut ([b (field f buf)])
         (bytes-clear! b))
       (set-field! f pos 0)]
      [(or (>= p 65536) (>= (* p 2) n))
       (let ([rem (- n p)])
         (let ([fresh (bytes-sub-copy (field f buf) p rem)])
           (set-field! f buf fresh)
           (set-field! f pos 0)))]
      [else (void)])))

(define-fn (rpc-framer-feed! [f : (Mut RpcFramer)]
                             [src : (Ref (Slice u8 slen))] [slen : u64]) -> Unit
  #:effects (BadFrame)
  (rpc-framer-compact! f)
  (let ([cur (rpc-framer-buffered-len f)])
    (when (or (> slen MAX_RPC_FRAME_BYTES)
              (> cur (+ MAX_RPC_FRAME_BYTES 65536)))
      (perform BadFrame))
    (when (> slen 0)
      (let-view #:mut ([b (field f buf)])
        (bytes-append-slice! b src slen)))))

(define-fn (rpc-framer-next! [f : (Mut RpcFramer)]) -> RpcEnvelope
  #:effects (BadFrame IncompleteFrame)
  (let* ([p (field f pos)]
         [n (bytes-len (field f buf))])
    (when (or (> p n) (< (- n p) 16))
      (perform IncompleteFrame))
    (let ([rem (- n p)])
      (let-view ([(s total) (bytes-slice (field f buf))])
        (when (or (> p total) (< (- total p) 16))
          (perform IncompleteFrame))
        (let* ([magic (load-be u32 s p)]
               [ver   (slice-ref s (+! p 4))]
               [mtype (slice-ref s (+! p 5))]
               [plen  (zext u64 (load-be u32 s (+! p 8)))])
          (when (or (!= magic MAGIC_RPC)
                    (!= ver PROTO_VERSION)
                    (= mtype 0)
                    (> mtype MSG_PRE_VOTE_RESP)
                    (> plen MAX_RPC_FRAME_BYTES))
            (perform BadFrame))
          (let ([flen (+! 16 plen)])
            (when (< (- total p) flen)
              (perform IncompleteFrame))
            (let-view ([frame (sub-slice s p flen)])
              (unless (check-trailing-crc32 frame flen)
                (perform BadFrame)))
            (let ([body (if (= plen 0)
                            (bytes-empty)
                            (let-view ([sub (sub-slice s (+! p 12) plen)])
                              (bytes-from-slice sub plen)))])
              (set-field! f pos (+! p flen))
              (RpcEnvelope mtype body))))))))

;; Per-message encode / decode

(define-fn (encode-request-vote [m : (Ref MsgRequestVote)]) -> Bytes
  (let ([p (bytes-with-cap 32)])
    (bytes-push-be-u64! p (field m term))
    (bytes-push-be-u64! p (field m candidate-id))
    (bytes-push-be-u64! p (field m last-log-index))
    (bytes-push-be-u64! p (field m last-log-term))
    (encode-rpc-frame MSG_REQUEST_VOTE p)))

(define-fn (decode-request-vote [s : (Ref (Slice u8 n))] [n : u64]) -> MsgRequestVote
  #:effects (BadFrame)
  (when (!= n 32)
    (perform BadFrame))
  (MsgRequestVote (load-be u64 s 0)
                  (load-be u64 s 8)
                  (load-be u64 s 16)
                  (load-be u64 s 24)))

(define-fn (encode-request-vote-resp [m : (Ref MsgRequestVoteResp)]) -> Bytes
  (let ([p (bytes-with-cap 17)])
    (bytes-push-be-u64! p (field m term))
    (bytes-push-be-u64! p (field m from-id))
    (bytes-push! p (field m vote-granted))
    (encode-rpc-frame MSG_REQUEST_VOTE_RESP p)))

(define-fn (decode-request-vote-resp [s : (Ref (Slice u8 n))] [n : u64]) -> MsgRequestVoteResp
  #:effects (BadFrame)
  (when (!= n 17)
    (perform BadFrame))
  (MsgRequestVoteResp (load-be u64 s 0)
                      (load-be u64 s 8)
                      (slice-ref s 16)))

(define-fn (encode-pre-vote [m : (Ref MsgRequestVote)]) -> Bytes
  (let ([p (bytes-with-cap 32)])
    (bytes-push-be-u64! p (field m term))
    (bytes-push-be-u64! p (field m candidate-id))
    (bytes-push-be-u64! p (field m last-log-index))
    (bytes-push-be-u64! p (field m last-log-term))
    (encode-rpc-frame MSG_PRE_VOTE p)))

(define-fn (decode-pre-vote [s : (Ref (Slice u8 n))] [n : u64]) -> MsgRequestVote
  #:effects (BadFrame)
  (decode-request-vote s n))

(define-fn (encode-pre-vote-resp [m : (Ref MsgRequestVoteResp)]) -> Bytes
  (let ([p (bytes-with-cap 17)])
    (bytes-push-be-u64! p (field m term))
    (bytes-push-be-u64! p (field m from-id))
    (bytes-push! p (field m vote-granted))
    (encode-rpc-frame MSG_PRE_VOTE_RESP p)))

(define-fn (decode-pre-vote-resp [s : (Ref (Slice u8 n))] [n : u64]) -> MsgRequestVoteResp
  #:effects (BadFrame)
  (decode-request-vote-resp s n))

(define-fn (encode-append-entries [m : (Ref MsgAppendEntries)]) -> Bytes
  (let-view ([ents (field m entries)])
    (let-view ([(sl cnt) (vec-slice ents)])
      (let ([p (bytes-with-cap (+ 52 (* cnt 64)))])
        (bytes-push-be-u64! p (field m term))
        (bytes-push-be-u64! p (field m leader-id))
        (bytes-push-be-u64! p (field m prev-log-index))
        (bytes-push-be-u64! p (field m prev-log-term))
        (bytes-push-be-u64! p (field m leader-commit))
        (bytes-push-be-u64! p (field m hb-seq))
        (bytes-push-be-u32! p (trunc u32 cnt))
        (loop ([i : u64 0]) #:invariant (<= i cnt)
          (when (< i cnt)
            (let-view ([e (slice-at sl i)])
              (encode-entry-into! p e))
            (recur (+! i 1))))
        (encode-rpc-frame MSG_APPEND_ENTRIES p)))))

(define-fn (decode-append-entries [s : (Ref (Slice u8 n))] [n : u64]) -> MsgAppendEntries
  #:effects (BadFrame)
  (var [pos : u64 0])
  (let* ([term     (read-u64-be! s n pos)]
         [leader   (read-u64-be! s n pos)]
         [prev-idx (read-u64-be! s n pos)]
         [prev-trm (read-u64-be! s n pos)]
         [lcommit  (read-u64-be! s n pos)]
         [hb-seq   (read-u64-be! s n pos)]
         [cnt      (zext u64 (read-u32-be! s n pos))])
    (when (> cnt 65536)
      (perform BadFrame))
    (let ([ents (vec-with-cap #:types (RaftLogEntry) cnt)])
      (loop ([i : u64 0]) #:invariant (<= i cnt)
        (when (< i cnt)
          (vec-push! ents (decode-entry-at! s n pos))
          (recur (+! i 1))))
      (let ([end-p (deref pos)])
        (when (!= end-p n)
          (perform BadFrame)))
      (MsgAppendEntries term leader prev-idx prev-trm lcommit hb-seq ents))))

(define-fn (encode-append-entries-resp [m : (Ref MsgAppendEntriesResp)]) -> Bytes
  (let ([p (bytes-with-cap 49)])
    (bytes-push-be-u64! p (field m term))
    (bytes-push-be-u64! p (field m from-id))
    (bytes-push! p (field m success))
    (bytes-push-be-u64! p (field m match-index))
    (bytes-push-be-u64! p (field m conflict-index))
    (bytes-push-be-u64! p (field m conflict-term))
    (bytes-push-be-u64! p (field m hb-seq))
    (encode-rpc-frame MSG_APPEND_ENTRIES_RESP p)))

(define-fn (decode-append-entries-resp [s : (Ref (Slice u8 n))] [n : u64]) -> MsgAppendEntriesResp
  #:effects (BadFrame)
  (when (!= n 49)
    (perform BadFrame))
  (MsgAppendEntriesResp (load-be u64 s 0)
                        (load-be u64 s 8)
                        (slice-ref s 16)
                        (load-be u64 s 17)
                        (load-be u64 s 25)
                        (load-be u64 s 33)
                        (load-be u64 s 41)))

(define-fn (encode-install-s3-snap [m : (Ref MsgInstallS3Snap)]) -> Bytes
  (let* ([cp-bytes (encode-checkpoint-payload (field m checkpoint))]
         [p (bytes-with-cap (+ 32 (bytes-len cp-bytes)))])
    (bytes-push-be-u64! p (field m term))
    (bytes-push-be-u64! p (field m leader-id))
    (bytes-push-be-u64! p (field m snap-index))
    (bytes-push-be-u64! p (field m snap-term))
    (bytes-append! p cp-bytes)
    (encode-rpc-frame MSG_INSTALL_S3_SNAP p)))

(define-fn (decode-install-s3-snap [s : (Ref (Slice u8 n))] [n : u64]) -> MsgInstallS3Snap
  #:effects (BadFrame)
  (when (< n 32)
    (perform BadFrame))
  (let* ([term   (load-be u64 s 0)]
         [leader (load-be u64 s 8)]
         [sidx   (load-be u64 s 16)]
         [sterm  (load-be u64 s 24)]
         [clen   (- n 32)]
         [cp (let-view ([sub (sub-slice s 32 clen)])
               (decode-checkpoint-payload sub clen))])
    (MsgInstallS3Snap term leader sidx sterm cp)))

(define-fn (encode-install-s3-snap-resp [m : (Ref MsgInstallS3SnapResp)]) -> Bytes
  (let ([p (bytes-with-cap 25)])
    (bytes-push-be-u64! p (field m term))
    (bytes-push-be-u64! p (field m from-id))
    (bytes-push! p (field m success))
    (bytes-push-be-u64! p (field m snap-index))
    (encode-rpc-frame MSG_INSTALL_S3_SNAP_RESP p)))

(define-fn (decode-install-s3-snap-resp [s : (Ref (Slice u8 n))] [n : u64]) -> MsgInstallS3SnapResp
  #:effects (BadFrame)
  (when (!= n 25)
    (perform BadFrame))
  (MsgInstallS3SnapResp (load-be u64 s 0)
                        (load-be u64 s 8)
                        (slice-ref s 16)
                        (load-be u64 s 17)))

;; ============================================================================
;; 6. Native `sqlite-mvcc` Manifest ("LMCM") & Registry ("LMRG") Inspectors
;; ============================================================================
;;
;; Used during S3 HTTP 412 CAS conflict resolution to safely inspect S3's live
;; `meta/head` txid (bytes [8..15]) and `meta/registry` gen (bytes [8..15])
;; before deciding whether to fence/step down or resume an interrupted flush.

(define-fn (inspect-lmcm-txid [s : (Ref (Slice u8 n))] [n : u64]) -> u64
  #:effects (BadFrame)
  (when (!= n 4096)
    (perform BadFrame))
  (unless (check-trailing-crc32 s n)
    (perform BadFrame))
  (let ([magic (load-be u32 s 0)]
        [ver   (load-be u32 s 4)])
    (when (or (!= magic MAGIC_LMCM) (!= ver 6))
      (perform BadFrame))
    (load-be u64 s 8)))

(define-fn (inspect-lmrg-gen [s : (Ref (Slice u8 n))] [n : u64]) -> u64
  #:effects (BadFrame)
  (when (< n 44)
    (perform BadFrame))
  (unless (check-trailing-crc32 s n)
    (perform BadFrame))
  (let ([magic (load-be u32 s 0)]
        [ver   (load-be u32 s 4)])
    (when (or (!= magic MAGIC_LMRG) (and (!= ver 1) (!= ver 2)))
      (perform BadFrame))
    (load-be u64 s 8)))

;; ============================================================================
;; Unit Tests (`lang-maker test raft/codec.rkt`)
;; ============================================================================

(define-test test-vote-roundtrip-and-corrupt
  (let* ([st (VoteDiskState 7 2 42 5)]
         [enc (encode-vote-state st)]
         [ok1 (handle
                (let-view ([(s n) (bytes-slice enc)])
                  (let ([dec (decode-vote-state s n)])
                    (and (= (field dec current-term) 7)
                         (= (field dec voted-for) 2)
                         (= (field dec compact-index) 42)
                         (= (field dec compact-term) 5))))
                [(BadFrame) #f])])
    ;; Flip one bit and verify CRC rejects it
    (bytes-set! enc 12 (bitxor (bytes-get enc 12) (trunc u8 1)))
    (let ([bad-rejected (handle
                          (let-view ([(s n) (bytes-slice enc)])
                            (ignore (decode-vote-state s n))
                            #f)
                          [(BadFrame) #t])])
      (and ok1 bad-rejected))))

(define-test test-wal-torn-tail-and-mid-corrupt
  (let* ([k (bytes-with-cap 4)]
         [d (bytes-with-cap 8)])
    (bytes-push-be-u32! k #x61626364)
    (bytes-push-be-u64! d #x0102030405060708)
    (let* ([e1 (raft-entry-new 1 1 OP_PUT_OBJ (trunc u8 1) 101 (bytes-clone k) (bytes-empty) (bytes-empty) (bytes-clone d))]
           [e2 (raft-entry-new 2 1 OP_CAS_OBJ (trunc u8 0) 102 k (bytes-empty) (bytes-empty) d)]
           [f1 (encode-wal-entry e1)]
           [f2 (encode-wal-entry e2)]
           [wal (bytes-with-cap 256)])
      (bytes-append! wal f1)
      (bytes-append! wal f2)
      ;; Append 7 torn bytes of a 3rd frame
      (bytes-push-be-u32! wal MAGIC_WAL)
      (bytes-push! wal PROTO_VERSION)
      (bytes-push! wal WAL_REC_ENTRY)
      (bytes-push! wal (trunc u8 0))
      (let ([ok-torn (handle
                       (let-view ([(s n) (bytes-slice wal)])
                         (let ([res (wal-scan-bytes s n)])
                           (and (= (vec-len (field res records)) 2)
                                (= (field res truncated-tail) 1)
                                (= (field res valid-bytes) (+ (bytes-len f1) (bytes-len f2))))))
                       [(BadFrame) #f])])
        ;; Corrupt a byte inside frame 1 -> must fail closed!
        (bytes-set! wal 20 (bitxor (bytes-get wal 20) (trunc u8 #xff)))
        (let ([ok-corrupt (handle
                            (let-view ([(s n) (bytes-slice wal)])
                              (ignore (wal-scan-bytes s n))
                              #f)
                            [(BadFrame) #t])])
          (and ok-torn ok-corrupt))))))

(define-test test-rpc-framer-streaming
  (let* ([rv (MsgRequestVote 3 2 10 2)]
         [f1 (encode-request-vote rv)]
         [ar (MsgAppendEntriesResp 3 2 (trunc u8 1) 10 0 0 77)]
         [f2 (encode-append-entries-resp ar)]
         [stream (bytes-with-cap 128)])
    (bytes-append! stream f1)
    (bytes-append! stream f2)
    (var [fr : RpcFramer (rpc-framer-new)])
    (let ([n (bytes-len stream)])
      ;; Feed byte by byte to exercise partial framing
      (let ([decoded : u64
              (loop ([i : u64 0] [cnt : u64 0]) #:invariant (<= i n)
                (if (< i n)
                    (let ([one (bytes-from-u8 (bytes-get stream i))])
                      (let ([ok-feed (handle
                                       (let-view ([(os on) (bytes-slice one)])
                                         (rpc-framer-feed! fr os on)
                                         #t)
                                       [(BadFrame) #f])])
                        (if (not ok-feed)
                            999
                            (let ([got (handle
                                         (let ([env (rpc-framer-next! fr)])
                                           (if (= (field env msg-type) MSG_REQUEST_VOTE)
                                               (let-view ([(ps pn) (bytes-slice (field env payload))])
                                                 (let ([m (decode-request-vote ps pn)])
                                                   (if (and (= (field m term) 3) (= (field m last-log-index) 10)) 1 99)))
                                               (let-view ([(ps pn) (bytes-slice (field env payload))])
                                                 (let ([m (decode-append-entries-resp ps pn)])
                                                   (if (and (= (field m from-id) 2) (= (field m match-index) 10) (= (field m hb-seq) 77)) 1 99)))))
                                         [(IncompleteFrame) 0]
                                         [(BadFrame) 99])])
                              (recur (+! i 1) (+ cnt (zext u64 got)))))))
                    cnt))])
        (= decoded 2)))))

(define-test test-checkpoint-file-roundtrip-and-corrupt
  (let ([cp (checkpoint-payload-new 15 3)])
    (let-view #:mut ([ms (field cp metas)])
      (vec-push! ms (MetaEtagPair (bytes-from-u8 (trunc u8 104))
                                  (bytes-from-u8 (trunc u8 114))
                                  (bytes-from-u8 (trunc u8 115))
                                  (trunc u8 1))))
    (let* ([enc (encode-checkpoint-file cp)]
           [ok1 (handle
                  (let-view ([(s n) (bytes-slice enc)])
                    (let ([dec (decode-checkpoint-file s n)])
                      (and (= (field dec flushed-index) 15)
                           (= (field dec flushed-term) 3)
                           (= (let-view ([dm (field dec metas)]) (vec-len dm)) 1))))
                  [(BadFrame) #f])])
      (bytes-set! enc 10 (bitxor (bytes-get enc 10) (trunc u8 1)))
      (let ([bad-rejected (handle
                            (let-view ([(s n) (bytes-slice enc)])
                              (ignore (decode-checkpoint-file s n))
                              #f)
                            [(BadFrame) #t])])
        (and ok1 bad-rejected)))))

(define-test test-config-and-checkpoint-v2-roundtrip
  (let* ([m1 (raft-member-new 1 (trunc u8 1) (bytes-from-u8 (trunc u8 65))
                              (bytes-from-u8 (trunc u8 66)) (bytes-from-u8 (trunc u8 67)))]
         [m2 (raft-member-new 4 (trunc u8 0) (bytes-from-u8 (trunc u8 68))
                              (bytes-empty) (bytes-empty))]
         [chg (ConfigChange CFG_ADD_LEARNER (raft-member-clone m2))]
         [cenc (encode-config-change chg)]
         [ok-chg (handle
                   (let-view ([(s n) (bytes-slice cenc)])
                     (let ([dec (decode-config-change s n)])
                       (and (= (field dec kind) CFG_ADD_LEARNER)
                            (= (field (field dec member) node-id) 4)
                            (= (field (field dec member) is-voter) 0)
                            (= (bytes-len (field (field dec member) raft-addr)) 1))))
                   [(BadFrame) #f])])
    (let ([mems (vec-with-cap #:types (RaftMember) 2)])
      (vec-push! mems m1)
      (vec-push! mems m2)
      (let* ([cp (checkpoint-payload-new-full 42 7 (vec-new #:types (MetaEtagPair))
                                              (bytes-from-u8 (trunc u8 80)) mems)]
             [enc (encode-checkpoint-file cp)]
             [ok-cp (handle
                      (let-view ([(s n) (bytes-slice enc)])
                        (let ([dec (decode-checkpoint-file s n)])
                          (and (= (field dec flushed-index) 42)
                               (= (field dec flushed-term) 7)
                               (= (bytes-len (field dec pinned-snap)) 1)
                               (= (let-view ([dm (field dec members)]) (vec-len dm)) 2))))
                      [(BadFrame) #f])])
        (and ok-chg ok-cp)))))
