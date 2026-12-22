#lang bedrock

;; Core constants, enums, and owned data structures for the zero-unsafe,
;; Z3-verified Raft write-back `db_object_store_ops` tier (`raft/types.rkt`).
;;
;; Architecture:
;;   - `sqlite-mvcc` opens a custom `db_object_store_ops` backed by this Raft cluster.
;;   - Native `sqlite-mvcc` objects (`seg/<16-hex>.cow`, `meta/head`, `meta/heads/*`,
;;     `meta/snaps/*`, `meta/registry`) replicate through Raft onto a quorum of local
;;     NVMe disks (`raft.wal` + `vote.meta`).
;;   - The leader flushes dirty objects to S3/R2 in 100% native `sqlite-mvcc` format
;;     on a cadence, commits `OP_S3_CHECKPOINT`, and compacts the Raft log because
;;     S3 *is* the durable snapshot.

(require bedrock/std/vec
         "../sqlite/common/bytes.rkt")

(provide
  ;; Raft roles
  ROLE_FOLLOWER
  ROLE_CANDIDATE
  ROLE_LEADER
  ;; Log command op kinds
  OP_NOOP
  OP_PUT_OBJ
  OP_CAS_OBJ
  OP_DEL_OBJ
  OP_S3_CHECKPOINT
  OP_CONFIG
  OP_UPLOAD_BEGIN
  OP_UPLOAD_CHUNK
  OP_FLAG_UPLOADED
  UPLOAD_CHUNK_BYTES
  MAX_UPLOAD_BYTES
  ;; Dynamic membership change kinds (Raft §4.1 single-server + learners)
  CFG_ADD_LEARNER
  CFG_PROMOTE_VOTER
  CFG_DEMOTE_LEARNER
  CFG_REMOVE_NODE
  MAX_CLUSTER_MEMBERS
  ;; Wire RPC message kinds
  MSG_REQUEST_VOTE
  MSG_REQUEST_VOTE_RESP
  MSG_APPEND_ENTRIES
  MSG_APPEND_ENTRIES_RESP
  MSG_INSTALL_S3_SNAP
  MSG_INSTALL_S3_SNAP_RESP
  MSG_PRE_VOTE
  MSG_PRE_VOTE_RESP
  ;; WAL record kinds
  WAL_REC_ENTRY
  WAL_REC_TRUNCATE
  WAL_REC_COMPACT
  ;; Magic constants & protocol limits
  MAGIC_WAL
  MAGIC_VOTE
  MAGIC_RPC
  MAGIC_CHECKPOINT
  MAGIC_LMCM
  MAGIC_LMRG
  PROTO_VERSION
  MAX_RPC_FRAME_BYTES
  MAX_KEY_BYTES
  MAX_ETAG_BYTES
  MAX_CHECKPOINT_META
  ;; Object status codes (matching `include/mvcc_sqlite.h`)
  OBJ_OK
  OBJ_ERR
  OBJ_CAS_CONFLICT
  OBJ_NOT_FOUND
  OBJ_NOT_MODIFIED
  ;; Object classification & flush phases
  OBJ_KIND_SEGMENT
  OBJ_KIND_SNAP
  OBJ_KIND_BRANCH_HEAD
  OBJ_KIND_MAIN_HEAD
  OBJ_KIND_REGISTRY
  OBJ_KIND_OTHER
  FLUSH_ACT_PUT_CREATE
  FLUSH_ACT_PUT_CAS
  FLUSH_ACT_DELETE
  ;; Raft runtime actions emitted by consensus step functions
  ACT_SEND_RPC
  ACT_PERSIST_VOTE
  ACT_PERSIST_CHECKPOINT
  ACT_PERSIST_APPEND
  ACT_PERSIST_TRUNCATE
  ACT_PERSIST_COMPACT
  ACT_COMMIT_ADVANCED
  ACT_S3_SNAP_INSTALLED
  ACT_READ_INDEX_READY
  ACT_CONFIG_CHANGED
  ;; Data structures
  RaftMember
  raft-member-new
  raft-member-clone
  ConfigChange
  config-change-clone
  MetaEtagPair
  meta-etag-pair-clone
  RaftLogEntry
  raft-entry-new
  raft-entry-noop
  raft-entry-clone
  VoteDiskState
  RaftAction
  raft-action-send
  raft-action-persist-vote
  raft-action-persist-checkpoint
  raft-action-persist-append
  raft-action-persist-truncate
  raft-action-persist-compact
  raft-action-commit
  raft-action-snap-installed
  raft-action-read-ready
  raft-action-config-changed
  RaftApplyResult
  FlushItem
  flush-item-clone
  CheckpointPayload
  checkpoint-payload-new
  checkpoint-payload-new-full
  checkpoint-payload-clone
  ;; Key classification helper
  classify-object-key
  key-is-immutable?
  key-is-mutable-meta?)

;; ============================================================================
;; Protocol Constants
;; ============================================================================

(define-const ROLE_FOLLOWER  : u8 0)
(define-const ROLE_CANDIDATE : u8 1)
(define-const ROLE_LEADER    : u8 2)

(define-const OP_NOOP          : u8 0)
(define-const OP_PUT_OBJ       : u8 1)
(define-const OP_CAS_OBJ       : u8 2)
(define-const OP_DEL_OBJ       : u8 3)
(define-const OP_S3_CHECKPOINT : u8 4)
(define-const OP_CONFIG        : u8 5)
(define-const OP_UPLOAD_BEGIN  : u8 6)
(define-const OP_UPLOAD_CHUNK  : u8 7)

;; Set in `flags` of an OP_PUT_OBJ / OP_CAS_OBJ whose body is the preceding upload.
(define-const OP_FLAG_UPLOADED : u8 8)

;; Objects larger than one chunk are split across log entries, so that no single WAL fsync or
;; RPC frame can outlast an election timeout (or exceed MAX_RPC_FRAME_BYTES).
(define-const UPLOAD_CHUNK_BYTES : u64 1048576)    ;; 1 MiB
(define-const MAX_UPLOAD_BYTES   : u64 5368709120) ;; 5 GiB, the S3 single-PUT limit

(define-const CFG_ADD_LEARNER    : u8 1)
(define-const CFG_PROMOTE_VOTER  : u8 2)
(define-const CFG_DEMOTE_LEARNER : u8 3)
(define-const CFG_REMOVE_NODE    : u8 4)
(define-const MAX_CLUSTER_MEMBERS : u64 64)

(define-const MSG_REQUEST_VOTE         : u8 1)
(define-const MSG_REQUEST_VOTE_RESP    : u8 2)
(define-const MSG_APPEND_ENTRIES       : u8 3)
(define-const MSG_APPEND_ENTRIES_RESP  : u8 4)
(define-const MSG_INSTALL_S3_SNAP      : u8 5)
(define-const MSG_INSTALL_S3_SNAP_RESP : u8 6)
(define-const MSG_PRE_VOTE             : u8 7)
(define-const MSG_PRE_VOTE_RESP        : u8 8)

(define-const WAL_REC_ENTRY    : u8 1)
(define-const WAL_REC_TRUNCATE : u8 2)
(define-const WAL_REC_COMPACT  : u8 3)

;; ASCII magic words (big-endian)
(define-const MAGIC_WAL        : u32 #x4C52574C) ;; "LRWL"
(define-const MAGIC_VOTE       : u32 #x4C525654) ;; "LRVT"
(define-const MAGIC_RPC        : u32 #x4C525043) ;; "LRPC"
(define-const MAGIC_CHECKPOINT : u32 #x4C524350) ;; "LRCP"
(define-const MAGIC_LMCM       : u32 #x4C4D434D) ;; "LMCM" (sqlite-mvcc head manifest)
(define-const MAGIC_LMRG       : u32 #x4C4D5247) ;; "LMRG" (sqlite-mvcc branch registry)

(define-const PROTO_VERSION       : u8  1)
(define-const MAX_RPC_FRAME_BYTES : u64 67108864) ;; 64 MiB max RPC frame
(define-const MAX_KEY_BYTES       : u64 4096)
(define-const MAX_ETAG_BYTES      : u64 255)
(define-const MAX_CHECKPOINT_META : u64 4096)

;; Exact status values from `include/mvcc_sqlite.h`
(define-const OBJ_OK           : i32  0)
(define-const OBJ_ERR          : i32 -1)
(define-const OBJ_CAS_CONFLICT : i32 -2)
(define-const OBJ_NOT_FOUND    : i32 -3)
(define-const OBJ_NOT_MODIFIED : i32 -4)

;; Key classes for strict S3 flush phase ordering:
;;   Phase 1: OBJ_KIND_SEGMENT, OBJ_KIND_SNAP, OBJ_KIND_OTHER (immutable data first)
;;   Phase 2a: OBJ_KIND_BRANCH_HEAD (branch manifests before registry)
;;   Phase 2b: OBJ_KIND_MAIN_HEAD, OBJ_KIND_REGISTRY (root manifests)
;;   Phase 3: deletes (only after all manifests stop referencing them)
(define-const OBJ_KIND_SEGMENT     : u8 0)
(define-const OBJ_KIND_SNAP        : u8 1)
(define-const OBJ_KIND_BRANCH_HEAD : u8 2)
(define-const OBJ_KIND_MAIN_HEAD   : u8 3)
(define-const OBJ_KIND_REGISTRY    : u8 4)
(define-const OBJ_KIND_OTHER       : u8 5)

(define-const FLUSH_ACT_PUT_CREATE : u8 1)
(define-const FLUSH_ACT_PUT_CAS    : u8 2)
(define-const FLUSH_ACT_DELETE     : u8 3)

;; Outbound actions emitted by RaftNode for the C runtime loop to execute
(define-const ACT_SEND_RPC          : u8 1)
(define-const ACT_PERSIST_VOTE      : u8 2)
(define-const ACT_PERSIST_APPEND    : u8 3)
(define-const ACT_PERSIST_TRUNCATE  : u8 4)
(define-const ACT_PERSIST_COMPACT   : u8 5)
(define-const ACT_COMMIT_ADVANCED   : u8 6)
(define-const ACT_S3_SNAP_INSTALLED : u8 7)
(define-const ACT_PERSIST_CHECKPOINT : u8 8)
(define-const ACT_READ_INDEX_READY   : u8 9)
(define-const ACT_CONFIG_CHANGED     : u8 10)

;; ============================================================================
;; Data Structures
;; ============================================================================

;; Cluster member descriptor replicated via OP_CONFIG and persisted in CheckpointPayload.
(define-struct RaftMember
  [node-id   : u64]
  [is-voter  : u8]     ;; 1 = voting member, 0 = non-voting learner
  [raft-addr : Bytes]  ;; e.g. "127.0.0.1:7004" or "[::1]:7004"
  [http-url  : Bytes]  ;; e.g. "http://127.0.0.1:8084"
  [tls-pin   : Bytes]) ;; optional 64-hex leaf DER SHA-256 pin

(define-fn (raft-member-new [node-id : u64] [is-voter : u8]
                            [raft-addr : Bytes] [http-url : Bytes] [tls-pin : Bytes]) -> RaftMember
  (RaftMember node-id is-voter raft-addr http-url tls-pin))

(define-fn (raft-member-clone [m : (Ref RaftMember)]) -> RaftMember
  (RaftMember (field m node-id)
              (field m is-voter)
              (bytes-clone (field m raft-addr))
              (bytes-clone (field m http-url))
              (bytes-clone (field m tls-pin))))

;; Single-server membership change payload carried in `OP_CONFIG` log entries.
(define-struct ConfigChange
  [kind   : u8]
  [member : RaftMember])

(define-fn (config-change-clone [c : (Ref ConfigChange)]) -> ConfigChange
  (ConfigChange (field c kind) (raft-member-clone (field c member))))

;; Tracks a mutable meta key's synchronized hot_etag & s3_etag across
;; checkpoints and S3 snapshot installs so ETags never drift.
(define-struct MetaEtagPair
  [key      : Bytes]
  [hot-etag : Bytes]
  [s3-etag  : Bytes]
  [exists   : u8])

(define-fn (meta-etag-pair-clone [p : (Ref MetaEtagPair)]) -> MetaEtagPair
  (MetaEtagPair (bytes-clone (field p key))
                (bytes-clone (field p hot-etag))
                (bytes-clone (field p s3-etag))
                (field p exists)))

;; One Raft log entry carrying a native `sqlite-mvcc` object mutation.
;;
;; Field semantics by `op`:
;;   OP_NOOP:
;;     key/data/expected-etag/base-s3-etag empty.
;;   OP_PUT_OBJ:
;;     key = full object key; data = object bytes;
;;     flags bit 0 = create_only (1 => If-None-Match: *, 0 => unconditional PUT).
;;   OP_CAS_OBJ:
;;     key = full object key; data = object bytes;
;;     expected-etag = expected hot_etag (empty => create-if-absent);
;;     flags bit 0 = base_s3_exists (used only if key not yet in TierState);
;;     base-s3-etag = observed S3 ETag when bootstrapping over a pre-existing S3 key.
;;   OP_DEL_OBJ:
;;     key = full object key; data empty.
;;   OP_S3_CHECKPOINT:
;;     key empty; data = encoded CheckpointPayload (flushed_index + MetaEtagPair[]).
;;   OP_UPLOAD_BEGIN:
;;     req-id = upload id; data = total body length (u64 BE). Replaces any open upload;
;;     a length of 0 just closes it (abort).
;;   OP_UPLOAD_CHUNK:
;;     req-id = upload id; data = next piece of the body.
;;   OP_PUT_OBJ / OP_CAS_OBJ with OP_FLAG_UPLOADED:
;;     req-id = upload id; data empty; the body is the completed upload. The object becomes
;;     visible only here, so an upload cut short by a crash leaves nothing behind.
(define-struct RaftLogEntry
  [index         : u64]
  [term          : u64]
  [op            : u8]
  [flags         : u8]
  [req-id        : u64]
  [key           : Bytes]
  [expected-etag : Bytes]
  [base-s3-etag  : Bytes]
  [data          : Bytes])

(define-fn (raft-entry-new [index : u64] [term : u64] [op : u8] [flags : u8]
                           [req-id : u64] [key : Bytes] [expected-etag : Bytes]
                           [base-s3-etag : Bytes] [data : Bytes]) -> RaftLogEntry
  (RaftLogEntry index term op flags req-id key expected-etag base-s3-etag data))

(define-fn (raft-entry-noop [index : u64] [term : u64] [req-id : u64]) -> RaftLogEntry
  (RaftLogEntry index term OP_NOOP (trunc u8 0) req-id
                (bytes-empty) (bytes-empty) (bytes-empty) (bytes-empty)))

(define-fn (raft-entry-clone [e : (Ref RaftLogEntry)]) -> RaftLogEntry
  (RaftLogEntry (field e index)
                (field e term)
                (field e op)
                (field e flags)
                (field e req-id)
                (bytes-clone (field e key))
                (bytes-clone (field e expected-etag))
                (bytes-clone (field e base-s3-etag))
                (bytes-clone (field e data))))

;; Persistent vote & compaction metadata saved atomically in `vote.meta`.
(define-struct VoteDiskState #:layout c
  [current-term  : u64]
  [voted-for     : u64]
  [compact-index : u64]
  [compact-term  : u64])

;; Action emitted by RaftNode into its outbound queue.
;;   ACT_SEND_RPC:          target-id = peer node id, payload = encoded LRPC frame
;;   ACT_PERSIST_VOTE:      arg0 = current_term, arg1 = voted_for, payload = encoded LRVT bytes
;;   ACT_PERSIST_APPEND:    arg0 = first_index, arg1 = last_index, payload = concatenated LRWL frames
;;   ACT_PERSIST_TRUNCATE:  arg0 = keep_through_index, payload = encoded LRWL truncate frame
;;   ACT_PERSIST_COMPACT:   arg0 = compact_index, arg1 = compact_term
;;   ACT_COMMIT_ADVANCED:   arg0 = new_commit_index
;;   ACT_S3_SNAP_INSTALLED: arg0 = snap_index, arg1 = snap_term, payload = encoded CheckpointPayload
(define-struct RaftAction
  [kind      : u8]
  [target-id : u64]
  [arg0      : u64]
  [arg1      : u64]
  [payload   : Bytes])

(define-fn (raft-action-send [peer-id : u64] [frame : Bytes]) -> RaftAction
  (RaftAction ACT_SEND_RPC peer-id 0 0 frame))

(define-fn (raft-action-persist-vote [term : u64] [voted-for : u64] [buf : Bytes]) -> RaftAction
  (RaftAction ACT_PERSIST_VOTE 0 term voted-for buf))

(define-fn (raft-action-persist-checkpoint [cidx : u64] [cterm : u64] [buf : Bytes]) -> RaftAction
  (RaftAction ACT_PERSIST_CHECKPOINT 0 cidx cterm buf))

(define-fn (raft-action-persist-append [first-idx : u64] [last-idx : u64] [wal-bytes : Bytes]) -> RaftAction
  (RaftAction ACT_PERSIST_APPEND 0 first-idx last-idx wal-bytes))

(define-fn (raft-action-persist-truncate [keep-through : u64] [wal-frame : Bytes]) -> RaftAction
  (RaftAction ACT_PERSIST_TRUNCATE 0 keep-through 0 wal-frame))

(define-fn (raft-action-persist-compact [cidx : u64] [cterm : u64]) -> RaftAction
  (RaftAction ACT_PERSIST_COMPACT 0 cidx cterm (bytes-empty)))

(define-fn (raft-action-commit [commit-idx : u64]) -> RaftAction
  (RaftAction ACT_COMMIT_ADVANCED 0 commit-idx 0 (bytes-empty)))

(define-fn (raft-action-snap-installed [sidx : u64] [sterm : u64] [cp-bytes : Bytes]) -> RaftAction
  (RaftAction ACT_S3_SNAP_INSTALLED 0 sidx sterm cp-bytes))

(define-fn (raft-action-read-ready [req-id : u64] [read-index : u64]) -> RaftAction
  (RaftAction ACT_READ_INDEX_READY 0 req-id read-index (bytes-empty)))

(define-fn (raft-action-config-changed [cfg-index : u64]) -> RaftAction
  (RaftAction ACT_CONFIG_CHANGED 0 cfg-index 0 (bytes-empty)))

;; Result of applying a single committed Raft entry to TierState.
(define-struct RaftApplyResult
  [status      : i32]
  [req-id      : u64]
  [index       : u64]
  [op          : u8]
  [head-notify : u8]  ;; 1 if main `meta/head` updated (notify attached follower engine)
  [key         : Bytes]
  [new-etag    : Bytes])

;; One ordered item in a background S3 flush plan.
(define-struct FlushItem
  [phase          : u8]   ;; 1 = immutable data, 2 = branch head, 3 = main head/registry, 4 = delete
  [action         : u8]   ;; FLUSH_ACT_*
  [key-kind       : u8]   ;; OBJ_KIND_*
  [s3-exists      : u8]   ;; 1 => use If-Match: expected-s3-etag; 0 => If-None-Match: *
  [mod-index      : u64]
  [key            : Bytes]
  [expected-s3-etag : Bytes]
  [hot-etag       : Bytes]
  [data           : Bytes]
  [deferred-len   : u64])  ;; > 0 => `data` is empty and this many bytes are still in the tier

(define-fn (flush-item-clone [it : (Ref FlushItem)]) -> FlushItem
  (FlushItem (field it phase)
             (field it action)
             (field it key-kind)
             (field it s3-exists)
             (field it mod-index)
             (bytes-clone (field it key))
             (bytes-clone (field it expected-s3-etag))
             (bytes-clone (field it hot-etag))
             (bytes-clone (field it data))
             (field it deferred-len)))

;; Payload carried by OP_S3_CHECKPOINT and MSG_INSTALL_S3_SNAP.
(define-struct CheckpointPayload
  [flushed-index : u64]
  [flushed-term  : u64]
  [metas         : (Vec MetaEtagPair)]
  [pinned-snap   : Bytes]
  [members       : (Vec RaftMember)])

(define-fn (checkpoint-payload-new [idx : u64] [term : u64]) -> CheckpointPayload
  (CheckpointPayload idx term (vec-new #:types (MetaEtagPair))
                     (bytes-empty) (vec-new #:types (RaftMember))))

(define-fn (checkpoint-payload-new-full [idx : u64] [term : u64]
                                        [metas : (Vec MetaEtagPair)]
                                        [pinned-snap : Bytes]
                                        [members : (Vec RaftMember)]) -> CheckpointPayload
  (CheckpointPayload idx term metas pinned-snap members))

(define-fn (checkpoint-payload-clone [cp : (Ref CheckpointPayload)]) -> CheckpointPayload
  (let ([dst-metas
          (let-view ([src (field cp metas)])
            (let-view ([(sl n) (vec-slice src)])
              (let ([dst (vec-with-cap #:types (MetaEtagPair) n)])
                (loop ([i : u64 0]) #:invariant (<= i n)
                  (when (< i n)
                    (let-view ([p (slice-at sl i)])
                      (vec-push! dst (meta-etag-pair-clone p)))
                    (recur (+! i 1))))
                dst)))]
        [dst-members
          (let-view ([ms (field cp members)])
            (let-view ([(sl n) (vec-slice ms)])
              (let ([dst (vec-with-cap #:types (RaftMember) n)])
                (loop ([i : u64 0]) #:invariant (<= i n)
                  (when (< i n)
                    (let-view ([m (slice-at sl i)])
                      (vec-push! dst (raft-member-clone m)))
                    (recur (+! i 1))))
                dst)))])
    (CheckpointPayload (field cp flushed-index)
                       (field cp flushed-term)
                       dst-metas
                       (bytes-clone (field cp pinned-snap))
                       dst-members)))

;; ============================================================================
;; Key Suffix / Pattern Classification (Zero-Unsafe, Z3-Verified)
;; ============================================================================

;; Check whether slice `k[0..n)` ends with `seg/<something>.cow` or equals `meta/head`,
;; `meta/registry`, `meta/heads/<uid>`, `meta/snaps/<uid>` (with optional `<prefix>/`).

(define-fn (slice-ends-with-4? [s : (Ref (Slice u8 n))] [n : u64]
                               [b0 : u8] [b1 : u8] [b2 : u8] [b3 : u8]) -> bool
  (if (< n 4)
      #f
      (let ([off (- n 4)])
        (and (= (slice-ref s off) b0)
             (= (slice-ref s (+! off 1)) b1)
             (= (slice-ref s (+! off 2)) b2)
             (= (slice-ref s (+! off 3)) b3)))))

;; Check whether slice `s[off..off+9)` equals "meta/head" (len 9)
(define-fn (match-meta-head-at? [s : (Ref (Slice u8 n))] [n : u64] [off : u64]) -> bool
  #:requires (and (<= off n) (>= (- n off) 9))
  (and (= (slice-ref s off) 109)           ;; 'm'
       (= (slice-ref s (+! off 1)) 101)    ;; 'e'
       (= (slice-ref s (+! off 2)) 116)    ;; 't'
       (= (slice-ref s (+! off 3)) 97)     ;; 'a'
       (= (slice-ref s (+! off 4)) 47)     ;; '/'
       (= (slice-ref s (+! off 5)) 104)    ;; 'h'
       (= (slice-ref s (+! off 6)) 101)    ;; 'e'
       (= (slice-ref s (+! off 7)) 97)     ;; 'a'
       (= (slice-ref s (+! off 8)) 100)))  ;; 'd'

;; Check whether slice `s[off..off+13)` equals "meta/registry" (len 13)
(define-fn (match-meta-registry-at? [s : (Ref (Slice u8 n))] [n : u64] [off : u64]) -> bool
  #:requires (and (<= off n) (>= (- n off) 13))
  (and (= (slice-ref s off) 109)           ;; 'm'
       (= (slice-ref s (+! off 1)) 101)    ;; 'e'
       (= (slice-ref s (+! off 2)) 116)    ;; 't'
       (= (slice-ref s (+! off 3)) 97)     ;; 'a'
       (= (slice-ref s (+! off 4)) 47)     ;; '/'
       (= (slice-ref s (+! off 5)) 114)    ;; 'r'
       (= (slice-ref s (+! off 6)) 101)    ;; 'e'
       (= (slice-ref s (+! off 7)) 103)    ;; 'g'
       (= (slice-ref s (+! off 8)) 105)    ;; 'i'
       (= (slice-ref s (+! off 9)) 115)    ;; 's'
       (= (slice-ref s (+! off 10)) 116)   ;; 't'
       (= (slice-ref s (+! off 11)) 114)   ;; 'r'
       (= (slice-ref s (+! off 12)) 121))) ;; 'y'

;; Check whether slice `s[off..off+11)` equals "meta/heads/" (len 11)
(define-fn (match-meta-heads-at? [s : (Ref (Slice u8 n))] [n : u64] [off : u64]) -> bool
  #:requires (and (<= off n) (>= (- n off) 11))
  (and (= (slice-ref s off) 109)           ;; 'm'
       (= (slice-ref s (+! off 1)) 101)    ;; 'e'
       (= (slice-ref s (+! off 2)) 116)    ;; 't'
       (= (slice-ref s (+! off 3)) 97)     ;; 'a'
       (= (slice-ref s (+! off 4)) 47)     ;; '/'
       (= (slice-ref s (+! off 5)) 104)    ;; 'h'
       (= (slice-ref s (+! off 6)) 101)    ;; 'e'
       (= (slice-ref s (+! off 7)) 97)     ;; 'a'
       (= (slice-ref s (+! off 8)) 100)    ;; 'd'
       (= (slice-ref s (+! off 9)) 115)    ;; 's'
       (= (slice-ref s (+! off 10)) 47)))  ;; '/'

;; Check whether slice `s[off..off+11)` equals "meta/snaps/" (len 11)
(define-fn (match-meta-snaps-at? [s : (Ref (Slice u8 n))] [n : u64] [off : u64]) -> bool
  #:requires (and (<= off n) (>= (- n off) 11))
  (and (= (slice-ref s off) 109)           ;; 'm'
       (= (slice-ref s (+! off 1)) 101)    ;; 'e'
       (= (slice-ref s (+! off 2)) 116)    ;; 't'
       (= (slice-ref s (+! off 3)) 97)     ;; 'a'
       (= (slice-ref s (+! off 4)) 47)     ;; '/'
       (= (slice-ref s (+! off 5)) 115)    ;; 's'
       (= (slice-ref s (+! off 6)) 110)    ;; 'n'
       (= (slice-ref s (+! off 7)) 97)     ;; 'a'
       (= (slice-ref s (+! off 8)) 112)    ;; 'p'
       (= (slice-ref s (+! off 9)) 115)    ;; 's'
       (= (slice-ref s (+! off 10)) 47)))  ;; '/'

;; Check whether `s[0..n)` has no '/' in `s[start..n)`.
(define-fn (no-slash-after? [s : (Ref (Slice u8 n))] [n : u64] [start : u64]) -> bool
  #:requires (<= start n)
  (loop ([i : u64 start]) #:invariant (<= i n)
    (if (< i n)
        (if (= (slice-ref s i) 47)
            #f
            (recur (+! i 1)))
        #t)))

;; Find the index of the second-to-last '/' + 1, or 0 if fewer than 2 slashes.
;; Wait: a simpler exact check for `<optional-prefix/>meta/heads/<uid>` is:
;; scan backwards for the last '/' (at `last_slash`), then verify there are >= 11
;; bytes ending at `last_slash + 1` matching "meta/heads/" (at offset 0 or preceded by '/').
(define-fn (find-last-slash [s : (Ref (Slice u8 n))] [n : u64]) -> i64
  (loop ([i : u64 n]) #:invariant (<= i n)
    (if (> i 0)
        (let ([prev (- i 1)])
          (if (= (slice-ref s prev) 47)
              (zext i64 prev)
              (recur prev)))
        -1)))

(define-fn (classify-object-key-slice [s : (Ref (Slice u8 n))] [n : u64]) -> u8
  ;; 1. Ends with ".cow" -> OBJ_KIND_SEGMENT
  (when (slice-ends-with-4? s n 46 99 111 119)
    (return OBJ_KIND_SEGMENT))
  ;; 2. Exact suffix "meta/head" (at offset 0 or immediately after '/')
  (when (>= n 9)
    (let ([off (- n 9)])
      (when (and (match-meta-head-at? s n off)
                 (or (= off 0) (= (slice-ref s (- off 1)) 47)))
        (return OBJ_KIND_MAIN_HEAD))))
  ;; 3. Exact suffix "meta/registry" (at offset 0 or immediately after '/')
  (when (>= n 13)
    (let ([off (- n 13)])
      (when (and (match-meta-registry-at? s n off)
                 (or (= off 0) (= (slice-ref s (- off 1)) 47)))
        (return OBJ_KIND_REGISTRY))))
  ;; 4. "<prefix/>meta/heads/<uid>" or "<prefix/>meta/snaps/<uid>"
  (let ([ls (find-last-slash s n)])
    (when (and (>= ls 10) (< (+ (sext u64 ls) 1) n))
      (let* ([after-slash (+ (sext u64 ls) 1)]
             [start (- after-slash 11)])
        (when (and (<= start n) (>= (- n start) 11)
                   (or (= start 0) (= (slice-ref s (- start 1)) 47)))
          (when (match-meta-heads-at? s n start)
            (return OBJ_KIND_BRANCH_HEAD))
          (when (match-meta-snaps-at? s n start)
            (return OBJ_KIND_SNAP))))))
  OBJ_KIND_OTHER)

(define-fn (classify-object-key [k : (Ref Bytes)]) -> u8
  (let-view ([(s n) (bytes-slice k)])
    (classify-object-key-slice s n)))

(define-fn (key-is-immutable? [kind : u8]) -> bool
  (or (= kind OBJ_KIND_SEGMENT)
      (= kind OBJ_KIND_SNAP)))

(define-fn (key-is-mutable-meta? [kind : u8]) -> bool
  (or (= kind OBJ_KIND_MAIN_HEAD)
      (= kind OBJ_KIND_BRANCH_HEAD)
      (= kind OBJ_KIND_REGISTRY)))

;; ============================================================================
;; Unit Tests (`lang-maker test raft/types.rkt`)
;; ============================================================================

(define-fn (make-test-key [arr : (Ref (Array u8 16))] [n : u64]) -> Bytes
  #:requires (<= n 16)
  (let ([b (bytes-with-cap n)])
    (loop ([i : u64 0]) #:invariant (<= i n)
      (when (< i n)
        (bytes-push! b (array-ref arr i))
        (recur (+! i 1))))
    b))

(define-test test-classify-object-keys
  (let* ([a1 : (Array u8 16) (array-make 109 101 116 97 47 104 101 97 100 0 0 0 0 0 0 0)]       ;; "meta/head"
         [k1 (make-test-key a1 9)]
         [a2 : (Array u8 16) (array-make 97 47 109 101 116 97 47 104 101 97 100 0 0 0 0 0)]     ;; "a/meta/head"
         [k2 (make-test-key a2 11)]
         [a3 : (Array u8 16) (array-make 115 101 103 47 48 49 46 99 111 119 0 0 0 0 0 0)]       ;; "seg/01.cow"
         [k3 (make-test-key a3 10)]
         [a4 : (Array u8 16) (array-make 109 101 116 97 47 114 101 103 105 115 116 114 121 0 0 0)] ;; "meta/registry"
         [k4 (make-test-key a4 13)]
         [a5 : (Array u8 16) (array-make 109 101 116 97 47 104 101 97 100 115 47 49 50 0 0 0)]  ;; "meta/heads/12"
         [k5 (make-test-key a5 13)]
         [a6 : (Array u8 16) (array-make 109 101 116 97 47 115 110 97 112 115 47 97 98 0 0 0)]  ;; "meta/snaps/ab"
         [k6 (make-test-key a6 13)])
    (and (= (classify-object-key k1) OBJ_KIND_MAIN_HEAD)
         (= (classify-object-key k2) OBJ_KIND_MAIN_HEAD)
         (= (classify-object-key k3) OBJ_KIND_SEGMENT)
         (= (classify-object-key k4) OBJ_KIND_REGISTRY)
         (= (classify-object-key k5) OBJ_KIND_BRANCH_HEAD)
         (= (classify-object-key k6) OBJ_KIND_SNAP)
         (key-is-immutable? OBJ_KIND_SEGMENT)
         (key-is-immutable? OBJ_KIND_SNAP)
         (key-is-mutable-meta? OBJ_KIND_MAIN_HEAD)
         (not (key-is-mutable-meta? OBJ_KIND_SEGMENT)))))
