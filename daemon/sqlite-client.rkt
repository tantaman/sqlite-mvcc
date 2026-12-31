#lang bedrock

;; Audited FFI Client Boundary for `sqlite-mvccd` (`daemon/sqlite-client.rkt`).
;;
;; Encapsulates ALL `import-c` calls to `libsqlite_mvcc` and the minimal POSIX
;; OS shims (`daemon/core.c`), plus the native `#lang bedrock` RW/RO SQL
;; authorizer and branch/snapshot/diff list callbacks (`CFn` + `cfn-ref`).
;;
;; Downstream `daemon/core.rkt`, `daemon/dispatch.rkt`, and `daemon/server_bridge.rkt`
;; require ZERO `bedrock/unsafe` and ZERO `import-c`!

(require bedrock/unsafe
         bedrock/std/vec
         bedrock/std/bytes-sugar
         "../sqlite/common/bytes.rkt")

(provide DSQL_OK
         DSQL_ERROR
         DSQL_NOMEM
         DSQL_READONLY
         DSQL_INTERRUPT
         DSQL_NOTFOUND
         DSQL_CANTOPEN
         DSQL_CONSTRAINT
         DSQL_AUTH
         DSQL_NOTADB
         DSQL_BUSY_SNAPSHOT
         DSQL_ROW
         DSQL_DONE
         DSQL_YIELD
         DSQL_CONFLICT
         DSQL_WAIT_IO
         DSQL_READ_ONLY
         DSQL_READ_WRITE
         DSQL_OPEN_READONLY
         DSQL_OPEN_READWRITE
         DSQL_OPEN_CREATE
         DSQL_TXN_NONE
         DSQL_TXN_READ
         DSQL_TXN_WRITE
         DSQL_TYPE_INTEGER
         DSQL_TYPE_FLOAT
         DSQL_TYPE_TEXT
         DSQL_TYPE_BLOB
         DSQL_TYPE_NULL
         DSQL_SUBTYPE_BOOL
         DSQL_SUBTYPE_UUID
         DSQL_SUBTYPE_JSON
         DSQL_SUBTYPE_JSONB
         DSQL_SUBTYPE_ARRAY
         DSQL_REF_BRANCH
         DSQL_REF_SNAPSHOT
         DSQL_PROMOTE_FAST_FORWARD
         DSQL_PROMOTE_FORCE
         DSQL_DIFF_DEFAULT
         DSQL_DIFF_INCLUDE_ADD_DROP_ROWS
         DSQL_DIFF_TABLE_ADD
         DSQL_DIFF_TABLE_DROP
         DSQL_DIFF_TABLE_SCHEMA
         DSQL_DIFF_INDEX_ADD
         DSQL_DIFF_INDEX_DROP
         DSQL_DIFF_ROW_INSERT
         DSQL_DIFF_ROW_DELETE
         DSQL_DIFF_ROW_UPDATE
         DSQL_SYNC_STALE_DISABLED
         DSqlEngine
         DSqlWorker
         DSqlConn
         DSqlStmt
         DbStats
         DbObjStats
         DbSweepStats
         DbDiffStats
         BranchRow
         SnapshotRow
         DiffRow
         RaftStatsRow
         RaftMemberRow
         PrepareRes
         dsql-os-now-ms
         dsql-os-default-workers
         dsql-os-fill-random
         dsql-os-file-exists?
         dsql-os-peek-disconnected?
         dsql-os-list-db-files
         dsql-engine-null
         dsql-engine-valid?
         dsql-engine-close-now!
         dsql-engine-open
         dsql-engine-open-raft
         dsql-engine-flush!
         dsql-engine-checkpoint!
         dsql-engine-sync-remote!
         dsql-engine-apply-remote-head!
         dsql-raft-is-leader?
         dsql-raft-is-healthy?
         dsql-raft-leader-id
         dsql-raft-term
         dsql-raft-last-applied
         dsql-raft-flush-s3!
         dsql-raft-read-barrier!
         dsql-raft-invalidate-prefix!
         dsql-raft-peer-url
         dsql-raft-get-stats
         dsql-raft-list-members
         dsql-raft-member-upsert!
         dsql-raft-member-remove!
         dsql-engine-set-max-snapshot-lag!
         dsql-engine-set-commit-policy!
         dsql-engine-set-sync-policy!
         dsql-engine-stats
         dsql-engine-obj-stats
         dsql-engine-sweep-objects!
         dsql-engine-branch-list
         dsql-engine-branch-create!
         dsql-engine-branch-delete!
         dsql-engine-branch-promote!
         dsql-engine-branch-reset!
         dsql-engine-snapshot-list
         dsql-engine-snapshot-create!
         dsql-engine-snapshot-delete!
         dsql-engine-diff
         dsql-worker-create-async
         dsql-worker-set-wake-raw!
         dsql-worker-poll!
         dsql-worker-next-ready-id!
         dsql-worker-ready-count
         dsql-conn-null
         dsql-conn-valid?
         dsql-conn-open
         dsql-conn-close-now!
         dsql-conn-raw-sqlite3
         dsql-interrupt-raw!
         dsql-conn-install-authorizer!
         dsql-conn-begin!
         dsql-conn-commit!
         dsql-conn-async-commit?
         dsql-conn-rollback!
         dsql-conn-errcode
         dsql-conn-errmsg
         dsql-conn-changes
         dsql-conn-last-insert-rowid
         dsql-conn-autocommit?
         dsql-conn-txn-state
         dsql-conn-cur-stmt-readonly?
         dsql-conn-cur-stmt-decltype
         dsql-conn-cur-stmt-param-idx
         dsql-stmt-null
         dsql-stmt-valid?
         dsql-stmt-close-now!
         dsql-stmt-raw-id
         dsql-prepare-at
         dsql-bind-null!
         dsql-bind-i64!
         dsql-bind-f64!
         dsql-bind-text!
         dsql-bind-blob!
         dsql-bind-bool!
         dsql-bind-uuid!
         dsql-bind-json!
         dsql-bind-array-json!
         dsql-step!
         dsql-col-count
         dsql-col-name
         dsql-col-type
         dsql-col-subtype
         dsql-col-i64
         dsql-col-f64
         dsql-col-text
         dsql-col-rich-text
         dsql-col-blob
         ExecLaneResp
         ExecBranchReq
         dsql-exec-lane-enabled?
         dsql-exec-lane-set-manifest-dir!
         dsql-exec-lane-register-manifest!
         dsql-exec-lane-list-manifests
         dsql-exec-lane-delete-manifest!
         dsql-exec-lane-req-is-tx
         dsql-exec-lane-req-branch
         dsql-exec-lane-exec!
         dsql-exec-lane-ivm-step!
         dsql-exec-lane-ivm-bind!
         dsql-exec-lane-ivm-events-seq
         dsql-exec-lane-ivm-events-json
         dsql-exec-lane-ivm-sub-register!
         dsql-exec-lane-ivm-sub-ready
         dsql-exec-lane-ivm-sub-poll!
         dsql-exec-lane-ivm-sub-remove!)

;; ============================================================================
;; Constants matching `include/mvcc_sqlite.h`
;; ============================================================================

(define-const DSQL_OK                : i32 0)
(define-const DSQL_ERROR             : i32 1)
(define-const DSQL_NOMEM             : i32 7)
(define-const DSQL_READONLY          : i32 8)
(define-const DSQL_INTERRUPT         : i32 9)
(define-const DSQL_NOTFOUND          : i32 12)
(define-const DSQL_CANTOPEN          : i32 14)
(define-const DSQL_CONSTRAINT        : i32 19)
(define-const DSQL_AUTH              : i32 23)
(define-const DSQL_NOTADB            : i32 26)
(define-const DSQL_BUSY_SNAPSHOT     : i32 517)
(define-const DSQL_ROW               : i32 100)
(define-const DSQL_DONE              : i32 101)
(define-const DSQL_YIELD             : i32 102)
(define-const DSQL_CONFLICT          : i32 103)
(define-const DSQL_WAIT_IO           : i32 104)

(define-const DSQL_READ_ONLY         : i32 0)
(define-const DSQL_READ_WRITE        : i32 1)

(define-const DSQL_OPEN_READONLY     : i32 #x00000001)
(define-const DSQL_OPEN_READWRITE    : i32 #x00000002)
(define-const DSQL_OPEN_CREATE       : i32 #x00000004)

(define-const DSQL_TXN_NONE          : i32 0)
(define-const DSQL_TXN_READ          : i32 1)
(define-const DSQL_TXN_WRITE         : i32 2)

(define-const DSQL_TYPE_INTEGER      : i32 1)
(define-const DSQL_TYPE_FLOAT        : i32 2)
(define-const DSQL_TYPE_TEXT         : i32 3)
(define-const DSQL_TYPE_BLOB         : i32 4)
(define-const DSQL_TYPE_NULL         : i32 5)

(define-const DSQL_SUBTYPE_BOOL      : u32 66)  ;; 'B'
(define-const DSQL_SUBTYPE_UUID      : u32 85)  ;; 'U'
(define-const DSQL_SUBTYPE_JSON      : u32 74)  ;; 'J'
(define-const DSQL_SUBTYPE_JSONB     : u32 98)  ;; 'b'
(define-const DSQL_SUBTYPE_ARRAY     : u32 65)  ;; 'A'

(define-const DSQL_REF_BRANCH        : i32 0)
(define-const DSQL_REF_SNAPSHOT      : i32 1)

(define-const DSQL_PROMOTE_FAST_FORWARD : i32 0)
(define-const DSQL_PROMOTE_FORCE        : i32 1)

(define-const DSQL_DIFF_DEFAULT               : i32 0)
(define-const DSQL_DIFF_INCLUDE_ADD_DROP_ROWS : i32 1)

(define-const DSQL_DIFF_TABLE_ADD    : i32 1)
(define-const DSQL_DIFF_TABLE_DROP   : i32 2)
(define-const DSQL_DIFF_TABLE_SCHEMA : i32 3)
(define-const DSQL_DIFF_INDEX_ADD    : i32 4)
(define-const DSQL_DIFF_INDEX_DROP   : i32 5)
(define-const DSQL_DIFF_ROW_INSERT   : i32 6)
(define-const DSQL_DIFF_ROW_DELETE   : i32 7)
(define-const DSQL_DIFF_ROW_UPDATE   : i32 8)

(define-const DSQL_SYNC_STALE_DISABLED : u32 #xFFFFFFFF)

;; Authorizer action codes
(define-const AUTH_DENY        : i32 1)
(define-const AUTH_PRAGMA      : i32 19)
(define-const AUTH_READ        : i32 20)
(define-const AUTH_SELECT      : i32 21)
(define-const AUTH_TRANSACTION : i32 22)
(define-const AUTH_ATTACH      : i32 24)
(define-const AUTH_DETACH      : i32 25)
(define-const AUTH_FUNCTION    : i32 31)
(define-const AUTH_RECURSIVE   : i32 33)
(define-const AUTH_MVCC_BRANCH : i32 1000)

;; ============================================================================
;; C-Layout Stats & Callback Structs
;; ============================================================================

(define-struct DbStats #:layout c
  [commits          : u64]
  [group-commits    : u64]
  [conflicts        : u64]
  [commit-seq       : u64]
  [active-snapshots : u64]
  [fsyncs           : u64]
  [checkpoints      : u64]
  [wal-bytes        : u64]
  [epoch-retired    : u64]
  [epoch-reclaimed  : u64]
  [max-snapshot-lag : u64])

(define-struct DbObjStats #:layout c
  [gets            : u64]
  [puts            : u64]
  [cas-puts        : u64]
  [cas-conflicts   : u64]
  [deletes         : u64]
  [disk-cache-hits : u64]
  [ring-cache-hits : u64]
  [coalesced-hits  : u64]
  [prefetches      : u64]
  [bytes-read      : u64]
  [bytes-written   : u64]
  [peak-in-flight  : u64])

(define-struct DbSweepStats #:layout c
  [branches-scanned  : u64]
  [snapshots-scanned : u64]
  [live-segs         : u64]
  [segs-deleted      : u64]
  [heads-deleted     : u64]
  [segs-kept-grace   : u64]
  [segs-dropped-live : u64])

(define-struct DbDiffStats #:layout c
  [entry-count     : u64]
  [subtrees-pruned : u64]
  [pages-loaded    : u64])

(define-struct DbBranchInfoC #:layout c
  [name               : (Ptr u8)]
  [parent             : (Ptr u8)]
  [parent-is-snapshot : i32]
  [fork-txid          : u64]
  [created-at-ms      : u64])

(define-struct DbSnapshotInfoC #:layout c
  [name          : (Ptr u8)]
  [source-branch : (Ptr u8)]
  [txid          : u64]
  [created-at-ms : u64])

(define-struct DbDiffEntryC #:layout c
  [kind      : i32]
  [table-id  : u32]
  [rowid     : i64]
  [name      : (Ptr u8)]
  [old-bytes : (Ptr u8)]
  [old-len   : u64]
  [new-bytes : (Ptr u8)]
  [new-len   : u64])

;; Safe owned row types returned to `daemon/core.rkt`
(define-struct BranchRow #:layout c
  [name               : Bytes]
  [parent             : Bytes]
  [parent-is-snapshot : bool]
  [fork-txid          : u64]
  [created-at-ms      : u64])

(define-struct SnapshotRow #:layout c
  [name          : Bytes]
  [source-branch : Bytes]
  [txid          : u64]
  [created-at-ms : u64])

(define-struct DiffRow #:layout c
  [kind      : i32]
  [table-id  : u32]
  [rowid     : i64]
  [name      : Bytes]
  [has-old?  : bool]
  [old-bytes : Bytes]
  [has-new?  : bool]
  [new-bytes : Bytes])

(define-struct DaemonRaftStatsC #:layout c
  [role              : u8]
  [self-is-voter     : u8]
  [tls-enabled       : u8]
  [pad0              : u8]
  [member-count      : u32]
  [voter-count       : u32]
  [pinned-snap-count : u32]
  [term              : u64]
  [leader-id         : u64]
  [commit-index      : u64]
  [last-applied      : u64]
  [s3-flushed-index  : u64]
  [dirty-objects     : u64]
  [dirty-bytes       : u64]
  [wal-bytes         : u64])

(define-struct DaemonRaftMemberC #:layout c
  [node-id       : u64]
  [is-voter      : u8]
  [raft-addr     : (Ptr u8)]
  [raft-addr-len : u64]
  [http-url      : (Ptr u8)]
  [http-url-len  : u64]
  [tls-pin       : (Ptr u8)]
  [tls-pin-len   : u64])

(define-struct RaftStatsRow #:layout c
  [role              : u8]
  [self-is-voter?    : bool]
  [tls-enabled?      : bool]
  [member-count      : u32]
  [voter-count       : u32]
  [pinned-snap-count : u32]
  [term              : u64]
  [leader-id         : u64]
  [commit-index      : u64]
  [last-applied      : u64]
  [s3-flushed-index  : u64]
  [dirty-objects     : u64]
  [dirty-bytes       : u64]
  [wal-bytes         : u64]
  [last-pinned-snap  : Bytes])

(define-struct RaftMemberRow #:layout c
  [node-id   : u64]
  [is-voter? : bool]
  [raft-addr : Bytes]
  [http-url  : Bytes]
  [tls-pin   : Bytes])

;; ============================================================================
;; C-ABI Imports (`libsqlite_mvcc` + Minimal OS Shims)
;; ============================================================================

(import-c (daemon_os_now_ms) -> u64)
(import-c (daemon_os_default_workers) -> u32)
(import-c (daemon_os_fill_random [dst : (Ptr u8)] [n : u64]) -> Unit)
(import-c (daemon_os_file_exists [path : (Ptr u8)] [len : u64]) -> i32)
(import-c (daemon_os_peek_disconnected [fd : i32]) -> i32)
(import-c (daemon_os_list_db_files
            [dir : (Ptr u8)] [dlen : u64]
            [cb  : (CFn ((Ptr u8) (Ptr u8) u64) -> Unit)]
            [ctx : (Ptr u8)]) -> Unit)

(import-c (db_engine_open [path : (Ptr u8)] [flags : i32] [out : (Ptr (Ptr u8))]) -> i32)
(import-c (db_engine_close [eng : (Ptr u8)]) -> i32)
(import-c (db_engine_flush [eng : (Ptr u8)]) -> i32)
(import-c (db_engine_checkpoint [eng : (Ptr u8)] [out_frames : (Ptr u64)]) -> i32)
(import-c (db_engine_sync_remote [eng : (Ptr u8)] [out_updated : (Ptr i32)]) -> i32)
(import-c (db_engine_apply_remote_head
            [eng : (Ptr u8)]
            [head_bytes : (Ptr u8)] [head_len : u64]
            [etag : (Ptr u8)] [etag_len : u64]
            [out_updated : (Ptr i32)]) -> i32)

(import-c (daemon_raft_open_engine
            [raft_ptr : u64]
            [prefix : (Ptr u8)] [prefix_len : u64]
            [cache_dir : (Ptr u8)] [cache_dir_len : u64]
            [cache_mb : u64]
            [ref_kind : i32]
            [ref_name : (Ptr u8)] [ref_name_len : u64]
            [open_flags : i32]
            [out_eng : (Ptr (Ptr u8))]) -> i32)
(import-c (daemon_raft_is_leader [raft_ptr : u64]) -> i32)
(import-c (daemon_raft_is_healthy [raft_ptr : u64]) -> i32)
(import-c (daemon_raft_leader_id [raft_ptr : u64]) -> u64)
(import-c (daemon_raft_term [raft_ptr : u64]) -> u64)
(import-c (daemon_raft_last_applied [raft_ptr : u64]) -> u64)
(import-c (daemon_raft_flush_s3 [raft_ptr : u64]) -> i32)
(import-c (daemon_raft_read_barrier [raft_ptr : u64] [timeout_ms : u32]) -> i32)
(import-c (daemon_raft_peer_url_copy
            [raft_ptr : u64] [node_id : u64]
            [dst : (Ptr u8)] [cap : u64]) -> i64)
(import-c (daemon_raft_get_stats_c
            [raft_ptr : u64]
            [out_stats : (Ptr DaemonRaftStatsC)]
            [snap_dst : (Ptr u8)] [snap_cap : u64]
            [out_snap_len : (Ptr u64)]) -> Unit)
(import-c (daemon_raft_list_members_c
            [raft_ptr : u64]
            [cb : (CFn ((Ptr u8) (Ptr DaemonRaftMemberC)) -> Unit)]
            [ud : (Ptr u8)]) -> Unit)
(import-c (daemon_raft_member_upsert_c
            [raft_ptr : u64] [role : i32] [node_id : u64]
            [host : (Ptr u8)] [host_len : u64] [port : u16]
            [http_url : (Ptr u8)] [http_url_len : u64]
            [tls_pin : (Ptr u8)] [tls_pin_len : u64]
            [timeout_ms : u32]) -> i32)
(import-c (daemon_raft_member_remove_c
            [raft_ptr : u64] [node_id : u64] [timeout_ms : u32]) -> i32)
(import-c (raft_node_invalidate_prefix_c
            [raft_ptr : u64] [prefix : (Ptr u8)] [prefix_len : u64]
            [timeout_ms : u32]) -> i32)
(import-c (db_engine_set_max_snapshot_lag [eng : (Ptr u8)] [max_lag : u64]) -> i32)
(import-c (db_engine_set_commit_policy [eng : (Ptr u8)] [linger_ms : u32]
                                       [flush_ms : u32] [flush_max_commits : u32]) -> i32)
(import-c (db_engine_set_sync_policy [eng : (Ptr u8)] [sync_ms : u32] [max_stale_ms : u32]) -> i32)
(import-c (db_engine_stats [eng : (Ptr u8)] [out_stats : (Ptr DbStats)]) -> i32)
(import-c (db_engine_obj_stats [eng : (Ptr u8)] [out_stats : (Ptr DbObjStats)]) -> i32)
(import-c (db_engine_sweep_objects [eng : (Ptr u8)] [grace_ttl_ms : i64]
                                   [out_stats : (Ptr DbSweepStats)]) -> i32)

(import-c (db_engine_branch_list
            [eng : (Ptr u8)]
            [cb  : (CFn ((Ptr u8) (Ptr DbBranchInfoC)) -> i32)]
            [ud  : (Ptr u8)]) -> i32)
(import-c (db_engine_branch_create [eng : (Ptr u8)] [name : (Ptr u8)]
                                   [src_kind : i32] [src_name : (Ptr u8)]) -> i32)
(import-c (db_engine_branch_delete [eng : (Ptr u8)] [name : (Ptr u8)]) -> i32)
(import-c (db_engine_branch_promote [eng : (Ptr u8)] [src : (Ptr u8)]
                                    [target : (Ptr u8)] [flags : i32]) -> i32)
(import-c (db_engine_branch_reset [eng : (Ptr u8)] [target : (Ptr u8)]
                                  [src_kind : i32] [src_name : (Ptr u8)]) -> i32)

(import-c (db_engine_snapshot_list
            [eng : (Ptr u8)]
            [cb  : (CFn ((Ptr u8) (Ptr DbSnapshotInfoC)) -> i32)]
            [ud  : (Ptr u8)]) -> i32)
(import-c (db_engine_snapshot_create [eng : (Ptr u8)] [name : (Ptr u8)]
                                     [src_branch : (Ptr u8)]) -> i32)
(import-c (db_engine_snapshot_delete [eng : (Ptr u8)] [name : (Ptr u8)]) -> i32)

(import-c (db_engine_diff
            [eng : (Ptr u8)]
            [a_kind : i32] [a_name : (Ptr u8)]
            [b_kind : i32] [b_name : (Ptr u8)]
            [flags : i32]
            [cb : (CFn ((Ptr u8) (Ptr DbDiffEntryC)) -> i32)]
            [ud : (Ptr u8)]
            [out_stats : (Ptr DbDiffStats)]) -> i32)

(import-c (db_worker_create_async [yield_quantum : u32] [fiber_stack_bytes : u64]) -> (Ptr u8))
(import-c (db_worker_set_time_slice [w : (Ptr u8)] [slice_us : u64]) -> Unit)
(import-c (db_worker_set_wake_cb [w : (Ptr u8)] [cb : (Ptr u8)] [ud : (Ptr u8)]) -> Unit)
(import-c (db_worker_destroy [w : (Ptr u8)]) -> Unit)
(import-c (db_worker_poll [w : (Ptr u8)] [timeout_ms : i32]) -> i32)
(import-c (db_worker_next_ready [w : (Ptr u8)]) -> (Ptr u8))
(import-c (db_worker_ready_count [w : (Ptr u8)]) -> u64)

(import-c (db_conn_open [eng : (Ptr u8)] [worker : (Ptr u8)] [out : (Ptr (Ptr u8))]) -> i32)
(import-c (db_conn_close [conn : (Ptr u8)]) -> i32)
(import-c (db_conn_sqlite3 [conn : (Ptr u8)]) -> (Ptr u8))
(import-c (db_begin [conn : (Ptr u8)] [mode : i32]) -> i32)
(import-c (db_commit [conn : (Ptr u8)]) -> i32)
(import-c (db_conn_is_async_commit [conn : (Ptr u8)]) -> i32)
(import-c (db_rollback [conn : (Ptr u8)]) -> i32)
(import-c (db_errmsg [conn : (Ptr u8)]) -> (Ptr u8))
(import-c (db_errcode [conn : (Ptr u8)]) -> i32)
(import-c (db_last_insert_rowid [conn : (Ptr u8)]) -> i64)
(import-c (db_changes [conn : (Ptr u8)]) -> i32)

(import-c (sqlite3_get_autocommit [db : (Ptr u8)]) -> i32)
(import-c (sqlite3_txn_state [db : (Ptr u8)] [zSchema : (Ptr u8)]) -> i32)
(import-c (sqlite3_interrupt [db : (Ptr u8)]) -> Unit)
(import-c (sqlite3_next_stmt [db : (Ptr u8)] [prev : (Ptr u8)]) -> (Ptr u8))
(import-c (sqlite3_column_decltype [stmt : (Ptr u8)] [col : i32]) -> (Ptr u8))
(import-c (sqlite3_bind_parameter_index [stmt : (Ptr u8)] [name : (Ptr u8)]) -> i32)
(import-c (sqlite3_stmt_readonly [stmt : (Ptr u8)]) -> i32)
(import-c (sqlite3_set_authorizer
            [db : (Ptr u8)]
            [cb : (CFn ((Ptr u8) i32 (Ptr u8) (Ptr u8) (Ptr u8) (Ptr u8)) -> i32)]
            [ud : (Ptr u8)]) -> i32)

(import-c (db_prepare [conn : (Ptr u8)] [sql : (Ptr u8)] [n_bytes : i32]
                      [out_stmt : (Ptr (Ptr u8))] [pz_tail : (Ptr (Ptr u8))]) -> i32)
(import-c (db_bind_null [stmt : (Ptr u8)] [idx : i32]) -> i32)
(import-c (db_bind_int64 [stmt : (Ptr u8)] [idx : i32] [val : i64]) -> i32)
(import-c (db_bind_double [stmt : (Ptr u8)] [idx : i32] [val : f64]) -> i32)
(import-c (db_bind_text [stmt : (Ptr u8)] [idx : i32] [val : (Ptr u8)] [n_bytes : i32]) -> i32)
(import-c (db_bind_blob [stmt : (Ptr u8)] [idx : i32] [val : (Ptr u8)] [n_bytes : i32]) -> i32)
(import-c (db_bind_bool [stmt : (Ptr u8)] [idx : i32] [val : i32]) -> i32)
(import-c (db_bind_uuid [stmt : (Ptr u8)] [idx : i32] [uuid16 : (Ptr u8)]) -> i32)
(import-c (db_bind_json [stmt : (Ptr u8)] [idx : i32] [json : (Ptr u8)] [n_bytes : i32]) -> i32)
(import-c (db_bind_array_json [stmt : (Ptr u8)] [idx : i32] [json : (Ptr u8)] [n_bytes : i32]) -> i32)
(import-c (db_step [stmt : (Ptr u8)]) -> i32)
(import-c (db_finalize [stmt : (Ptr u8)]) -> i32)

(import-c (db_column_count [stmt : (Ptr u8)]) -> i32)
(import-c (db_column_name [stmt : (Ptr u8)] [col : i32]) -> (Ptr u8))
(import-c (db_column_type [stmt : (Ptr u8)] [col : i32]) -> i32)
(import-c (db_column_subtype [stmt : (Ptr u8)] [col : i32]) -> u32)
(import-c (db_column_int64 [stmt : (Ptr u8)] [col : i32]) -> i64)
(import-c (db_column_double [stmt : (Ptr u8)] [col : i32]) -> f64)
(import-c (db_column_text [stmt : (Ptr u8)] [col : i32]) -> (Ptr u8))
(import-c (db_column_blob [stmt : (Ptr u8)] [col : i32]) -> (Ptr u8))
(import-c (db_column_bytes [stmt : (Ptr u8)] [col : i32]) -> i32)
(import-c (db_column_text_span [stmt : (Ptr u8)] [col : i32]
                               [out_ptr : (Ptr (Ptr u8))] [out_len : (Ptr u64)]) -> i32)

;; Colocated Execution Lane shims (`daemon/exec_lane.c` -> linked exec-lane plugin or stub)
(import-c (daemon_exec_lane_is_enabled_c) -> i32)
(import-c (daemon_exec_lane_set_manifest_dir_c [dir : (Ptr u8)] [dlen : u64]) -> i32)
(import-c (daemon_exec_lane_register_manifest_c
            [body : (Ptr u8)] [blen : u64]
            [out_ptr : (Ptr (Ptr u8))] [out_len : (Ptr u64)]) -> i32)
(import-c (daemon_exec_lane_list_manifests_c
            [out_ptr : (Ptr (Ptr u8))] [out_len : (Ptr u64)]) -> i32)
(import-c (daemon_exec_lane_delete_manifest_c
            [sha : (Ptr u8)] [slen : u64]
            [out_ptr : (Ptr (Ptr u8))] [out_len : (Ptr u64)]) -> i32)
(import-c (daemon_exec_lane_req_is_tx_c [body : (Ptr u8)] [blen : u64]) -> i32)
(import-c (daemon_exec_lane_req_branch_c
            [body : (Ptr u8)] [blen : u64]
            [dst : (Ptr u8)] [cap : u64]) -> i64)
(import-c (daemon_exec_lane_exec_c
            [eng : (Ptr u8)]
            [body : (Ptr u8)] [blen : u64]
            [readonly_token : i32]
            [stmt_timeout_ms : u64]
            [time_slice_us : u64]
            [out_exec_status : (Ptr i32)]
            [out_ptr : (Ptr (Ptr u8))] [out_len : (Ptr u64)]) -> i32)
(import-c (daemon_exec_lane_ivm_step_c
            [eng : (Ptr u8)]
            [body : (Ptr u8)] [blen : u64]
            [readonly_token : i32]
            [stmt_timeout_ms : u64]
            [time_slice_us : u64]
            [out_ptr : (Ptr (Ptr u8))] [out_len : (Ptr u64)]) -> i32)
(import-c (daemon_exec_lane_ivm_bind_c
            [eng : (Ptr u8)]
            [db : (Ptr u8)] [dlen : u64]
            [branch : (Ptr u8)] [blen : u64]
            [stmt_timeout_ms : u64]
            [time_slice_us : u64]
            [create_if_missing : i32]) -> Unit)
(import-c (daemon_exec_lane_ivm_events_seq_c) -> u64)
(import-c (daemon_exec_lane_ivm_events_json_c
            [after_seq : u64]
            [dst : (Ptr u8)] [cap : u64]) -> u64)
(import-c (daemon_exec_lane_ivm_sub_register_c
            [eng : (Ptr u8)]
            [body : (Ptr u8)] [blen : u64]
            [readonly_token : i32]
            [stmt_timeout_ms : u64]
            [time_slice_us : u64]
            [out_ptr : (Ptr (Ptr u8))] [out_len : (Ptr u64)]) -> i32)
(import-c (daemon_exec_lane_ivm_sub_ready_c [sub_id : (Ptr u8)] [slen : u64]) -> i32)
(import-c (daemon_exec_lane_ivm_sub_poll_c
            [sub_id : (Ptr u8)] [slen : u64]
            [out_ptr : (Ptr (Ptr u8))] [out_len : (Ptr u64)]) -> i32)
(import-c (daemon_exec_lane_ivm_sub_remove_c
            [sub_id : (Ptr u8)] [slen : u64]
            [out_ptr : (Ptr (Ptr u8))] [out_len : (Ptr u64)]) -> i32)
(import-c (daemon_exec_lane_free_c [ptr : (Ptr u8)] [len : u64]) -> Unit)
(import-c (daemon_exec_lane_evict_engine_c [eng : (Ptr u8)]) -> Unit)

;; ============================================================================
;; C-String / Raw-Buffer Helpers
;; ============================================================================

(define-fn (bytes-to-cstr [b : (Ref Bytes)]) -> Bytes
  (let* ([n (bytes-len b)]
         [out (bytes-with-cap (+ n 1))])
    (bytes-append! out b)
    (bytes-push! out 0)
    out))

(define-fn (cstr-len-raw [p : (Ptr u8)]) -> u64
  (unsafe
    (if (ptr-null? p)
        0
        (loop ([i : u64 0])
          (if (or (>= i 16777216) (= (ptr-read (ptr-add p i)) 0))
              i
              (recur (+ i 1)))))))

(define-fn (bytes-from-raw-len [p : (Ptr u8)] [len : u64]) -> Bytes
  (unsafe
    (if (or (ptr-null? p) (= len 0))
        (bytes-empty)
        (let ([s (slice-from-raw-parts p len)])
          (bytes-from-slice s len)))))

(define-fn (bytes-from-cstr-ptr [p : (Ptr u8)]) -> Bytes
  (let ([n (cstr-len-raw p)])
    (bytes-from-raw-len p n)))

;; ============================================================================
;; Native `#lang bedrock` SQL Authorizers (`CFn` + `cfn-ref`)
;; ============================================================================

;; What HTTP lets only an admin do to branches, as SQL. A read-write token may not.
(define-fn (admin-only-cstr? [name : (Ptr u8)]) -> bool
  (unsafe
    (when (ptr-null? name) (return #f))
    (let ([nlen (cstr-len-raw name)])
      (when (= nlen 0) (return #f))
      (let ([s (slice-from-raw-parts name nlen)])
        (slice-match-ci s nlen
          [("drop branch" "reset branch" "promote branch" "merge branch"
            "drop snapshot" "branch_sweep") #t]
          [else #f])))))

(define-fn (use-branch-cstr? [name : (Ptr u8)]) -> bool
  (unsafe
    (when (ptr-null? name) (return #f))
    (let ([nlen (cstr-len-raw name)])
      (when (= nlen 0) (return #f))
      (let ([s (slice-from-raw-parts name nlen)])
        (slice-match-ci s nlen ["use branch" #t] [else #f])))))

(define-fn (is-safe-ro-pragma-cstr? [name : (Ptr u8)] [arg : (Ptr u8)]) -> bool
  (unsafe
    (when (ptr-null? name) (return #f))
    (let ([nlen (cstr-len-raw name)])
      (when (= nlen 0) (return #f))
      (let ([s (slice-from-raw-parts name nlen)])
        ;; Safe read-only introspection pragmas (note: `database_list` is excluded
        ;; so remote non-admin tokens cannot inspect server file/URI topology).
        (when (slice-match-ci s nlen
                [("table_info" "table_xinfo" "index_list" "index_info" "index_xinfo"
                  "foreign_key_list" "foreign_key_check"
                  "mvcc_stats" "page_cache_stats"
                  "integrity_check" "quick_check"
                  "fts_info" "vec_info" "branches" "snapshots"
                  "table_list" "compile_options" "collation_list" "function_list") #t]
                [else #f])
          (return #t))
        ;; Value-query pragmas allowed only when reading (arg == NULL or empty)
        (when (and (not (ptr-null? arg)) (!= (ptr-read arg) 0))
          (return #f))
        (slice-match-ci s nlen
          [("page_size" "encoding" "user_version" "journal_mode"
            "synchronous" "fullfsync" "foreign_keys" "defer_foreign_keys"
            "cache_size" "busy_timeout" "sync_ms" "max_stale_ms"
            "case_sensitive_like" "ignore_check_constraints"
            "recursive_triggers" "temp_store" "query_only") #t]
          [else #f])))))

;; Safe allowlist of pragmas for non-admin read-write tokens: read-only
;; introspection/value queries (excluding `database_list`) plus harmless
;; per-session / schema-metadata settings. Engine-wide mutating pragmas
;; (`wal_checkpoint`, `synchronous`, `fullfsync`, `cache_size`, `shrink_memory`,
;; `sync_ms`, `max_stale_ms`, `branch_sweep`, `journal_mode`, `page_size`,
;; `fts_optimize`, `vec_compact`, `vec_rebuild`, `sync_remote`) are denied.
(define-fn (is-safe-rw-pragma-cstr? [name : (Ptr u8)] [arg : (Ptr u8)]) -> bool
  (when (is-safe-ro-pragma-cstr? name arg) (return #t))
  (unsafe
    (when (ptr-null? name) (return #f))
    (let ([nlen (cstr-len-raw name)])
      (when (= nlen 0) (return #f))
      (let ([s (slice-from-raw-parts name nlen)])
        (slice-match-ci s nlen
          [("foreign_keys" "defer_foreign_keys" "busy_timeout"
            "case_sensitive_like" "ignore_check_constraints"
            "recursive_triggers" "temp_store" "query_only"
            "user_version") #t]
          [else #f])))))

;; `USE BRANCH` moves everyone who shares the engine, and each request says its branch by itself.
(define-fn (daemon-admin-authorizer-cb [_ctx : (Ptr u8)] [action : i32]
                                       [a1 : (Ptr u8)] [_a2 : (Ptr u8)]
                                       [_dbn : (Ptr u8)] [_trig : (Ptr u8)]) -> i32
  (if (or (= action AUTH_ATTACH) (= action AUTH_DETACH)
          (and (= action AUTH_MVCC_BRANCH) (use-branch-cstr? a1)))
      AUTH_DENY
      DSQL_OK))

(define-fn (daemon-rw-authorizer-cb [ctx : (Ptr u8)] [action : i32]
                                    [a1 : (Ptr u8)] [a2 : (Ptr u8)]
                                    [dbn : (Ptr u8)] [trig : (Ptr u8)]) -> i32
  (cond
    [(and (= action AUTH_MVCC_BRANCH) (admin-only-cstr? a1)) AUTH_DENY]
    [(= action AUTH_PRAGMA) (if (is-safe-rw-pragma-cstr? a1 a2) DSQL_OK AUTH_DENY)]
    [else (daemon-admin-authorizer-cb ctx action a1 a2 dbn trig)]))

(define-fn (daemon-ro-authorizer-cb [_ctx : (Ptr u8)] [action : i32]
                                    [a1 : (Ptr u8)] [a2 : (Ptr u8)]
                                    [_dbn : (Ptr u8)] [_trig : (Ptr u8)]) -> i32
  (switch action
    [(AUTH_SELECT AUTH_READ AUTH_FUNCTION AUTH_RECURSIVE AUTH_TRANSACTION) DSQL_OK]
    [AUTH_PRAGMA (if (is-safe-ro-pragma-cstr? a1 a2) DSQL_OK AUTH_DENY)]
    [else AUTH_DENY]))

;; ============================================================================
;; RAII Handles (`DSqlEngine`, `DSqlWorker`, `DSqlConn`, `DSqlStmt`)
;; ============================================================================

(define-struct DSqlEngine #:layout c #:drop dsql-engine-drop #:send
  [ptr : (Ptr u8)])

(define-fn (dsql-engine-drop [e : (Mut DSqlEngine)]) -> Unit
  (unsafe
    (let ([p (field e ptr)])
      (set-field! e ptr (null-ptr u8))
      (unless (ptr-null? p)
        (daemon_exec_lane_evict_engine_c p)
        (let ([_rc (db_engine_close p)]) (void))))))

(define-fn (dsql-engine-null) -> DSqlEngine
  (unsafe (DSqlEngine (null-ptr u8))))

(define-fn (dsql-engine-valid? [e : (Ref DSqlEngine)]) -> bool
  (unsafe (not (ptr-null? (field e ptr)))))

(define-fn (dsql-engine-close-now! [e : (Mut DSqlEngine)]) -> Unit
  (dsql-engine-drop e))

(define-struct DSqlWorker #:layout c #:drop dsql-worker-drop #:send
  [ptr : (Ptr u8)])

(define-fn (dsql-worker-drop [w : (Mut DSqlWorker)]) -> Unit
  (unsafe
    (let ([p (field w ptr)])
      (set-field! w ptr (null-ptr u8))
      (unless (ptr-null? p)
        (db_worker_set_wake_cb p (null-ptr u8) (null-ptr u8))
        (db_worker_destroy p)))))

(define-struct DSqlConn #:layout c #:drop dsql-conn-drop #:send
  [ptr : (Ptr u8)])

(define-fn (dsql-conn-drop [c : (Mut DSqlConn)]) -> Unit
  (unsafe
    (let ([p (field c ptr)])
      (set-field! c ptr (null-ptr u8))
      (unless (ptr-null? p)
        (let ([_r1 (db_rollback p)]
              [_r2 (db_conn_close p)])
          (void))))))

(define-fn (dsql-conn-null) -> DSqlConn
  (unsafe (DSqlConn (null-ptr u8))))

(define-fn (dsql-conn-valid? [c : (Ref DSqlConn)]) -> bool
  (unsafe (not (ptr-null? (field c ptr)))))

(define-fn (dsql-conn-close-now! [c : (Mut DSqlConn)]) -> Unit
  (dsql-conn-drop c))

(define-struct DSqlStmt #:layout c #:drop dsql-stmt-drop
  [ptr : (Ptr u8)])

(define-fn (dsql-stmt-drop [s : (Mut DSqlStmt)]) -> Unit
  (unsafe
    (let ([p (field s ptr)])
      (set-field! s ptr (null-ptr u8))
      (unless (ptr-null? p)
        (let ([_rc (db_finalize p)]) (void))))))

(define-fn (dsql-stmt-null) -> DSqlStmt
  (unsafe (DSqlStmt (null-ptr u8))))

(define-fn (dsql-stmt-valid? [s : (Ref DSqlStmt)]) -> bool
  (unsafe (not (ptr-null? (field s ptr)))))

(define-fn (dsql-stmt-close-now! [s : (Mut DSqlStmt)]) -> Unit
  (dsql-stmt-drop s))

(define-fn (dsql-stmt-raw-id [s : (Ref DSqlStmt)]) -> u64
  (unsafe (ptr-to-int (field s ptr))))

;; ============================================================================
;; OS Shim Wrappers
;; ============================================================================

(define-fn (dsql-os-now-ms) -> u64
  (daemon_os_now_ms))

(define-fn (dsql-os-default-workers) -> u32
  (daemon_os_default_workers))

(define-fn (dsql-os-fill-random [n : u64]) -> Bytes
  (let ([out (bytes-zeroed n)])
    (when (> n 0)
      (unsafe
        (let-view ([(s slen) (bytes-mut-slice out)])
          (daemon_os_fill_random (slice-as-ptr s) slen))))
    out))

(define-fn (dsql-os-file-exists? [path : (Ref Bytes)]) -> bool
  (let ([cstr (bytes-to-cstr path)])
    (unsafe
      (let-view ([(s _n) (bytes-slice cstr)])
        (!= (daemon_os_file_exists (slice-as-ptr s) (bytes-len path)) 0)))))

(define-fn (dsql-os-peek-disconnected? [fd : i32]) -> bool
  (!= (daemon_os_peek_disconnected fd) 0))

(define-fn (list-db-files-cb [ctx : (Ptr u8)] [name : (Ptr u8)] [nlen : u64]) -> Unit
  (unsafe
    (unless (or (ptr-null? ctx) (ptr-null? name) (= nlen 0))
      (let ([s (slice-from-raw-parts (ptr-cast (Vec Bytes) ctx) 1)])
        (let-view #:mut ([out (slice-at s 0)])
          (vec-push! out (bytes-from-raw-len name nlen)))))))

(define-fn (dsql-os-list-db-files [dir : (Ref Bytes)]) -> (Vec Bytes)
  (var [out : (Vec Bytes) (vec-new #:types (Bytes))])
  (let ([cstr (bytes-to-cstr dir)])
    (unsafe
      (let-view ([(s _n) (bytes-slice cstr)])
        (daemon_os_list_db_files (slice-as-ptr s) (bytes-len dir)
                                 (cfn-ref list-db-files-cb)
                                 (ptr-cast u8 (mut-as-ptr out))))))
  out)

;; ============================================================================
;; Engine Operations
;; ============================================================================

(define-fn (dsql-engine-open [uri : (Ref Bytes)] [flags : i32] [out-rc : (Mut i32)]) -> DSqlEngine
  (let ([cstr (bytes-to-cstr uri)])
    (unsafe
      (var [raw : (Ptr u8) (null-ptr u8)])
      (let ([rc (let-view ([(s _n) (bytes-slice cstr)])
                  (db_engine_open (slice-as-ptr s) flags (mut-as-ptr raw)))])
        (mut-set! out-rc rc)
        (if (and (= rc DSQL_OK) (not (ptr-null? raw)))
            (DSqlEngine raw)
            (DSqlEngine (null-ptr u8)))))))

(define-fn (dsql-engine-open-raft [raft-ptr : u64]
                                  [prefix : (Ref Bytes)]
                                  [cache-dir : (Ref Bytes)]
                                  [cache-mb : u64]
                                  [ref-kind : i32]
                                  [ref-name : (Ref Bytes)]
                                  [flags : i32]
                                  [out-rc : (Mut i32)]) -> DSqlEngine
  (let ([cp (bytes-to-cstr prefix)]
        [cc (bytes-to-cstr cache-dir)]
        [cr (bytes-to-cstr ref-name)])
    (unsafe
      (var [raw : (Ptr u8) (null-ptr u8)])
      (let ([rc (let-view ([(sp _np) (bytes-slice cp)]
                           [(sc _nc) (bytes-slice cc)]
                           [(sr _nr) (bytes-slice cr)])
                  (daemon_raft_open_engine
                    raft-ptr
                    (slice-as-ptr sp) (bytes-len prefix)
                    (slice-as-ptr sc) (bytes-len cache-dir)
                    cache-mb ref-kind
                    (slice-as-ptr sr) (bytes-len ref-name)
                    flags (mut-as-ptr raw)))])
        (mut-set! out-rc rc)
        (if (and (= rc DSQL_OK) (not (ptr-null? raw)))
            (DSqlEngine raw)
            (DSqlEngine (null-ptr u8)))))))

(define-fn (dsql-engine-flush! [e : (Ref DSqlEngine)]) -> i32
  (unsafe
    (let ([p (field e ptr)])
      (if (ptr-null? p) DSQL_ERROR (db_engine_flush p)))))

(define-fn (dsql-engine-checkpoint! [e : (Ref DSqlEngine)] [out-frames : (Mut u64)]) -> i32
  (unsafe
    (let ([p (field e ptr)])
      (if (ptr-null? p)
          DSQL_ERROR
          (begin
            (var [fr : u64 0])
            (let ([rc (db_engine_checkpoint p (mut-as-ptr fr))])
              (mut-set! out-frames fr)
              rc))))))

(define-fn (dsql-engine-sync-remote! [e : (Ref DSqlEngine)] [out-updated : (Mut i32)]) -> i32
  (unsafe
    (let ([p (field e ptr)])
      (if (ptr-null? p)
          DSQL_ERROR
          (begin
            (var [upd : i32 0])
            (let ([rc (db_engine_sync_remote p (mut-as-ptr upd))])
              (mut-set! out-updated upd)
              rc))))))

(define-fn (dsql-engine-apply-remote-head! [e : (Ref DSqlEngine)]
                                           [head : (Ref Bytes)]
                                           [etag : (Ref Bytes)]
                                           [out-updated : (Mut i32)]) -> i32
  (let ([hl (bytes-len head)]
        [el (bytes-len etag)])
    (when (= hl 0) (return DSQL_OK))
    (unsafe
      (let ([p (field e ptr)])
        (if (ptr-null? p)
            DSQL_ERROR
            (begin
              (var [upd : i32 0])
              (let ([rc (let-view ([(sh _nh) (bytes-slice head)]
                                   [(se _ne) (bytes-slice etag)])
                          (db_engine_apply_remote_head
                            p (slice-as-ptr sh) hl
                            (if (> el 0) (slice-as-ptr se) (null-ptr u8)) el
                            (mut-as-ptr upd)))])
                (mut-set! out-updated upd)
                rc)))))))

(define-fn (dsql-raft-is-leader? [raft-ptr : u64]) -> bool
  (if (= raft-ptr 0) #f (!= (daemon_raft_is_leader raft-ptr) 0)))

(define-fn (dsql-raft-is-healthy? [raft-ptr : u64]) -> bool
  (if (= raft-ptr 0) #f (!= (daemon_raft_is_healthy raft-ptr) 0)))

(define-fn (dsql-raft-leader-id [raft-ptr : u64]) -> u64
  (if (= raft-ptr 0) 0 (daemon_raft_leader_id raft-ptr)))

(define-fn (dsql-raft-term [raft-ptr : u64]) -> u64
  (if (= raft-ptr 0) 0 (daemon_raft_term raft-ptr)))

(define-fn (dsql-raft-last-applied [raft-ptr : u64]) -> u64
  (if (= raft-ptr 0) 0 (daemon_raft_last_applied raft-ptr)))

(define-fn (dsql-raft-flush-s3! [raft-ptr : u64]) -> i32
  (if (= raft-ptr 0) -1 (daemon_raft_flush_s3 raft-ptr)))

(define-fn (dsql-raft-read-barrier! [raft-ptr : u64] [timeout-ms : u32]) -> i32
  (if (= raft-ptr 0) -1 (daemon_raft_read_barrier raft-ptr timeout-ms)))

(define-fn (dsql-raft-invalidate-prefix! [raft-ptr : u64] [prefix : (Ref Bytes)] [timeout-ms : u32]) -> i32
  (when (= raft-ptr 0) (return -1))
  (let ([plen (bytes-len prefix)])
    (unsafe
      (if (= plen 0)
          (raft_node_invalidate_prefix_c raft-ptr (null-ptr u8) 0 timeout-ms)
          (let-view ([(sl _sn) (bytes-slice prefix)])
            (raft_node_invalidate_prefix_c raft-ptr (slice-as-ptr sl) plen timeout-ms))))))

(define-fn (dsql-raft-peer-url [raft-ptr : u64] [node-id : u64]) -> Bytes
  (when (or (= raft-ptr 0) (= node-id 0))
    (return (bytes-empty)))
  (let ([buf (bytes-zeroed 256)])
    (var [got : i64 0])
    (unsafe
      (let-view ([(s slen) (bytes-mut-slice buf)])
        (set! got (daemon_raft_peer_url_copy raft-ptr node-id (slice-as-ptr s) slen))))
    (if (> got 0)
        (let ([g (zext u64 got)])
          (bytes-sub-copy buf 0 (if (<= g 256) g 256)))
        (bytes-empty))))

(define-fn (dsql-raft-get-stats [raft-ptr : u64]) -> RaftStatsRow
  (var [raw : DaemonRaftStatsC (DaemonRaftStatsC 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0)])
  (let ([sbuf (bytes-zeroed 128)])
    (var [slen : u64 0])
    (when (!= raft-ptr 0)
      (unsafe
        (let-view ([(s scap) (bytes-mut-slice sbuf)])
          (daemon_raft_get_stats_c raft-ptr (mut-as-ptr raw)
                                   (slice-as-ptr s) scap (mut-as-ptr slen)))))
    (let ([snap (if (> slen 0)
                    (bytes-sub-copy sbuf 0 (if (<= slen 128) slen 128))
                    (bytes-empty))])
      (RaftStatsRow (field raw role)
                    (!= (field raw self-is-voter) 0)
                    (!= (field raw tls-enabled) 0)
                    (field raw member-count)
                    (field raw voter-count)
                    (field raw pinned-snap-count)
                    (field raw term)
                    (field raw leader-id)
                    (field raw commit-index)
                    (field raw last-applied)
                    (field raw s3-flushed-index)
                    (field raw dirty-objects)
                    (field raw dirty-bytes)
                    (field raw wal-bytes)
                    snap))))

(define-fn (raft-member-list-cb [ud : (Ptr u8)] [info : (Ptr DaemonRaftMemberC)]) -> Unit
  (unsafe
    (when (or (ptr-null? ud) (ptr-null? info)) (return (void)))
    (let ([st (ptr-read info)]
          [s  (slice-from-raw-parts (ptr-cast (Vec RaftMemberRow) ud) 1)])
      (let-view #:mut ([out (slice-at s 0)])
        (vec-push! out (RaftMemberRow
                         (field st node-id)
                         (!= (field st is-voter) 0)
                         (bytes-from-raw-len (field st raft-addr) (field st raft-addr-len))
                         (bytes-from-raw-len (field st http-url)  (field st http-url-len))
                         (bytes-from-raw-len (field st tls-pin)   (field st tls-pin-len))))))))

(define-fn (dsql-raft-list-members [raft-ptr : u64]) -> (Vec RaftMemberRow)
  (var [out : (Vec RaftMemberRow) (vec-new #:types (RaftMemberRow))])
  (when (!= raft-ptr 0)
    (unsafe
      (daemon_raft_list_members_c raft-ptr (cfn-ref raft-member-list-cb)
                                  (ptr-cast u8 (mut-as-ptr out)))))
  out)

(define-fn (dsql-raft-member-upsert! [raft-ptr : u64] [role : i32] [node-id : u64]
                                     [host : (Ref Bytes)] [port : u16]
                                     [http-url : (Ref Bytes)] [tls-pin : (Ref Bytes)]
                                     [timeout-ms : u32]) -> i32
  (when (= raft-ptr 0) (return -1))
  (let ([ch (bytes-to-cstr host)]
        [cu (bytes-to-cstr http-url)]
        [cp (bytes-to-cstr tls-pin)])
    (unsafe
      (let-view ([(sh _nh) (bytes-slice ch)]
                 [(su _nu) (bytes-slice cu)]
                 [(sp _np) (bytes-slice cp)])
        (daemon_raft_member_upsert_c
          raft-ptr role node-id
          (slice-as-ptr sh) (bytes-len host) port
          (slice-as-ptr su) (bytes-len http-url)
          (slice-as-ptr sp) (bytes-len tls-pin)
          timeout-ms)))))

(define-fn (dsql-raft-member-remove! [raft-ptr : u64] [node-id : u64] [timeout-ms : u32]) -> i32
  (if (= raft-ptr 0) -1 (daemon_raft_member_remove_c raft-ptr node-id timeout-ms)))

(define-fn (dsql-engine-set-max-snapshot-lag! [e : (Ref DSqlEngine)] [max-lag : u64]) -> i32
  (unsafe
    (let ([p (field e ptr)])
      (if (ptr-null? p) DSQL_ERROR (db_engine_set_max_snapshot_lag p max-lag)))))

(define-fn (dsql-engine-set-commit-policy! [e : (Ref DSqlEngine)]
                                           [linger-ms : u32] [flush-ms : u32] [flush-max : u32]) -> i32
  (unsafe
    (let ([p (field e ptr)])
      (if (ptr-null? p) DSQL_ERROR (db_engine_set_commit_policy p linger-ms flush-ms flush-max)))))

(define-fn (dsql-engine-set-sync-policy! [e : (Ref DSqlEngine)]
                                         [sync-ms : u32] [max-stale-ms : u32]) -> i32
  (unsafe
    (let ([p (field e ptr)])
      (if (ptr-null? p) DSQL_ERROR (db_engine_set_sync_policy p sync-ms max-stale-ms)))))

(define-fn (dsql-engine-stats [e : (Ref DSqlEngine)] [out : (Mut DbStats)]) -> i32
  (unsafe
    (let ([p (field e ptr)])
      (if (ptr-null? p) DSQL_ERROR (db_engine_stats p (mut-as-ptr out))))))

(define-fn (dsql-engine-obj-stats [e : (Ref DSqlEngine)] [out : (Mut DbObjStats)]) -> i32
  (unsafe
    (let ([p (field e ptr)])
      (if (ptr-null? p) DSQL_ERROR (db_engine_obj_stats p (mut-as-ptr out))))))

(define-fn (dsql-engine-sweep-objects! [e : (Ref DSqlEngine)] [grace-ms : i64]
                                       [out : (Mut DbSweepStats)]) -> i32
  (unsafe
    (let ([p (field e ptr)])
      (if (ptr-null? p) DSQL_ERROR (db_engine_sweep_objects p grace-ms (mut-as-ptr out))))))

;; Branch & snapshot list callbacks
(define-fn (branch-list-cb [ud : (Ptr u8)] [info : (Ptr DbBranchInfoC)]) -> i32
  (unsafe
    (when (or (ptr-null? ud) (ptr-null? info)) (return 0))
    (let ([st (ptr-read info)]
          [s  (slice-from-raw-parts (ptr-cast (Vec BranchRow) ud) 1)])
      (let-view #:mut ([out (slice-at s 0)])
        (vec-push! out (BranchRow (bytes-from-cstr-ptr (field st name))
                                  (bytes-from-cstr-ptr (field st parent))
                                  (!= (field st parent-is-snapshot) 0)
                                  (field st fork-txid)
                                  (field st created-at-ms))))
      0)))

(define-fn (dsql-engine-branch-list [e : (Ref DSqlEngine)] [out : (Mut (Vec BranchRow))]) -> i32
  (unsafe
    (let ([p (field e ptr)])
      (if (ptr-null? p)
          DSQL_ERROR
          (db_engine_branch_list p (cfn-ref branch-list-cb) (ptr-cast u8 (mut-as-ptr out)))))))

(define-fn (dsql-engine-branch-create! [e : (Ref DSqlEngine)] [name : (Ref Bytes)]
                                       [src-kind : i32] [src-name : (Ref Bytes)]) -> i32
  (let ([cn (bytes-to-cstr name)]
        [cs (bytes-to-cstr src-name)])
    (unsafe
      (let ([p (field e ptr)])
        (if (ptr-null? p)
            DSQL_ERROR
            (let-view ([(sn _n1) (bytes-slice cn)]
                       [(ss _n2) (bytes-slice cs)])
              (db_engine_branch_create p (slice-as-ptr sn) src-kind
                                       (if (> (bytes-len src-name) 0)
                                           (slice-as-ptr ss)
                                           (null-ptr u8)))))))))

(define-fn (dsql-engine-branch-delete! [e : (Ref DSqlEngine)] [name : (Ref Bytes)]) -> i32
  (let ([cn (bytes-to-cstr name)])
    (unsafe
      (let ([p (field e ptr)])
        (if (ptr-null? p)
            DSQL_ERROR
            (let-view ([(sn _n) (bytes-slice cn)])
              (db_engine_branch_delete p (slice-as-ptr sn))))))))

(define-fn (dsql-engine-branch-promote! [e : (Ref DSqlEngine)] [src : (Ref Bytes)]
                                        [target : (Ref Bytes)] [flags : i32]) -> i32
  (let ([cs (bytes-to-cstr src)]
        [ct (bytes-to-cstr target)])
    (unsafe
      (let ([p (field e ptr)])
        (if (ptr-null? p)
            DSQL_ERROR
            (let-view ([(ss _n1) (bytes-slice cs)]
                       [(st _n2) (bytes-slice ct)])
              (db_engine_branch_promote p (slice-as-ptr ss) (slice-as-ptr st) flags)))))))

(define-fn (dsql-engine-branch-reset! [e : (Ref DSqlEngine)] [target : (Ref Bytes)]
                                      [src-kind : i32] [src-name : (Ref Bytes)]) -> i32
  (let ([ct (bytes-to-cstr target)]
        [cs (bytes-to-cstr src-name)])
    (unsafe
      (let ([p (field e ptr)])
        (if (ptr-null? p)
            DSQL_ERROR
            (let-view ([(st _n1) (bytes-slice ct)]
                       [(ss _n2) (bytes-slice cs)])
              (db_engine_branch_reset p (slice-as-ptr st) src-kind (slice-as-ptr ss))))))))

(define-fn (snapshot-list-cb [ud : (Ptr u8)] [info : (Ptr DbSnapshotInfoC)]) -> i32
  (unsafe
    (when (or (ptr-null? ud) (ptr-null? info)) (return 0))
    (let ([st (ptr-read info)]
          [s  (slice-from-raw-parts (ptr-cast (Vec SnapshotRow) ud) 1)])
      (let-view #:mut ([out (slice-at s 0)])
        (vec-push! out (SnapshotRow (bytes-from-cstr-ptr (field st name))
                                    (bytes-from-cstr-ptr (field st source-branch))
                                    (field st txid)
                                    (field st created-at-ms))))
      0)))

(define-fn (dsql-engine-snapshot-list [e : (Ref DSqlEngine)] [out : (Mut (Vec SnapshotRow))]) -> i32
  (unsafe
    (let ([p (field e ptr)])
      (if (ptr-null? p)
          DSQL_ERROR
          (db_engine_snapshot_list p (cfn-ref snapshot-list-cb) (ptr-cast u8 (mut-as-ptr out)))))))

(define-fn (dsql-engine-snapshot-create! [e : (Ref DSqlEngine)] [name : (Ref Bytes)]
                                         [src-branch : (Ref Bytes)]) -> i32
  (let ([cn (bytes-to-cstr name)]
        [cs (bytes-to-cstr src-branch)])
    (unsafe
      (let ([p (field e ptr)])
        (if (ptr-null? p)
            DSQL_ERROR
            (let-view ([(sn _n1) (bytes-slice cn)]
                       [(ss _n2) (bytes-slice cs)])
              (db_engine_snapshot_create p (slice-as-ptr sn)
                                         (if (> (bytes-len src-branch) 0)
                                             (slice-as-ptr ss)
                                             (null-ptr u8)))))))))

(define-fn (dsql-engine-snapshot-delete! [e : (Ref DSqlEngine)] [name : (Ref Bytes)]) -> i32
  (let ([cn (bytes-to-cstr name)])
    (unsafe
      (let ([p (field e ptr)])
        (if (ptr-null? p)
            DSQL_ERROR
            (let-view ([(sn _n) (bytes-slice cn)])
              (db_engine_snapshot_delete p (slice-as-ptr sn))))))))

(define-struct DiffCollectCtx #:layout c
  [rows      : (Vec DiffRow)]
  [byte-acc  : u64]
  [max-bytes : u64]
  [overflow? : bool])

(define-fn (diff-entry-cb [ud : (Ptr u8)] [entry : (Ptr DbDiffEntryC)]) -> i32
  (unsafe
    (when (or (ptr-null? ud) (ptr-null? entry)) (return 0))
    (let ([e (ptr-read entry)]
          [s (slice-from-raw-parts (ptr-cast DiffCollectCtx ud) 1)])
      (let-view #:mut ([ctx (slice-at s 0)])
        (let* ([has-old (and (not (ptr-null? (field e old-bytes))) (> (field e old-len) 0))]
               [has-new (and (not (ptr-null? (field e new-bytes))) (> (field e new-len) 0))]
               [est (+ (+ (if has-old (field e old-len) 0) (if has-new (field e new-len) 0)) 64)]
               [lim (field ctx max-bytes)])
          (when (and (> lim 0) (> (+ (field ctx byte-acc) est) lim))
            (set-field! ctx overflow? #t)
            (return 1))
          (set-field! ctx byte-acc (+ (field ctx byte-acc) est))
          (let-view #:mut ([rs (field ctx rows)])
            (vec-push! rs (DiffRow (field e kind)
                                   (field e table-id)
                                   (field e rowid)
                                   (bytes-from-cstr-ptr (field e name))
                                   has-old
                                   (if has-old (bytes-from-raw-len (field e old-bytes) (field e old-len)) (bytes-empty))
                                   has-new
                                   (if has-new (bytes-from-raw-len (field e new-bytes) (field e new-len)) (bytes-empty)))))
          0)))))

(define-fn (dsql-engine-diff [e : (Ref DSqlEngine)]
                             [from-kind : i32] [from-name : (Ref Bytes)]
                             [to-kind : i32] [to-name : (Ref Bytes)]
                             [flags : i32] [max-bytes : u64]
                             [out-rows : (Mut (Vec DiffRow))]
                             [out-stats : (Mut DbDiffStats)]
                             [out-overflow : (Mut bool)]) -> i32
  (let ([cf (bytes-to-cstr from-name)]
        [ct (bytes-to-cstr to-name)])
    (var [ctx : DiffCollectCtx (DiffCollectCtx (vec-new #:types (DiffRow)) 0 max-bytes #f)])
    (let ([rc (unsafe
                (let ([p (field e ptr)])
                  (if (ptr-null? p)
                      DSQL_ERROR
                      (let-view ([(sf _n1) (bytes-slice cf)]
                                 [(st _n2) (bytes-slice ct)])
                        (db_engine_diff p from-kind (slice-as-ptr sf)
                                        to-kind (slice-as-ptr st)
                                        flags
                                        (cfn-ref diff-entry-cb)
                                        (ptr-cast u8 (mut-as-ptr ctx))
                                        (mut-as-ptr out-stats))))))])
      (mut-set! out-overflow (field ctx overflow?))
      (let ([taken (replace-field! ctx rows (vec-new #:types (DiffRow)))])
        (mut-set! out-rows taken))
      rc)))

;; ============================================================================
;; Worker, Connection & Statement Operations
;; ============================================================================

(define-fn (dsql-worker-create-async [yield-quantum : u32] [stack-bytes : u64]
                                     [time-slice-us : u64]) -> DSqlWorker
  (unsafe
    (let ([p (db_worker_create_async yield-quantum stack-bytes)])
      (db_worker_set_time_slice p time-slice-us)
      (DSqlWorker p))))

(define-fn (dsql-worker-set-wake-raw! [w : (Ref DSqlWorker)] [cb-u64 : u64] [ctx-u64 : u64]) -> Unit
  (unsafe
    (let ([p (field w ptr)])
      (unless (ptr-null? p)
        (db_worker_set_wake_cb p (int-to-ptr u8 cb-u64) (int-to-ptr u8 ctx-u64))))))

(define-fn (dsql-worker-poll! [w : (Ref DSqlWorker)] [timeout-ms : i32]) -> i32
  (unsafe
    (let ([p (field w ptr)])
      (if (ptr-null? p) 0 (db_worker_poll p timeout-ms)))))

(define-fn (dsql-worker-next-ready-id! [w : (Ref DSqlWorker)]) -> u64
  (unsafe
    (let ([p (field w ptr)])
      (if (ptr-null? p) 0 (ptr-to-int (db_worker_next_ready p))))))

(define-fn (dsql-worker-ready-count [w : (Ref DSqlWorker)]) -> u64
  (unsafe
    (let ([p (field w ptr)])
      (if (ptr-null? p) 0 (db_worker_ready_count p)))))

(define-fn (dsql-conn-open [e : (Ref DSqlEngine)] [w : (Ref DSqlWorker)] [out-rc : (Mut i32)]) -> DSqlConn
  (unsafe
    (let ([ep (field e ptr)] [wp (field w ptr)])
      (if (ptr-null? ep)
          (begin (mut-set! out-rc DSQL_ERROR) (DSqlConn (null-ptr u8)))
          (begin
            (var [cp : (Ptr u8) (null-ptr u8)])
            (let ([rc (db_conn_open ep wp (mut-as-ptr cp))])
              (mut-set! out-rc rc)
              (if (and (= rc DSQL_OK) (not (ptr-null? cp)))
                  (DSqlConn cp)
                  (DSqlConn (null-ptr u8)))))))))

(define-fn (dsql-conn-raw-sqlite3 [c : (Ref DSqlConn)]) -> u64
  (unsafe
    (let ([p (field c ptr)])
      (if (ptr-null? p) 0 (ptr-to-int (db_conn_sqlite3 p))))))

(define-fn (dsql-interrupt-raw! [raw-db : u64]) -> Unit
  (unsafe
    (when (!= raw-db 0)
      (sqlite3_interrupt (int-to-ptr u8 raw-db)))))

(define-fn (dsql-conn-install-authorizer! [c : (Ref DSqlConn)] [readonly? : bool] [admin? : bool]) -> Unit
  (unsafe
    (let ([p (field c ptr)])
      (unless (ptr-null? p)
        (let ([raw (db_conn_sqlite3 p)])
          (unless (ptr-null? raw)
            (let ([_rc (sqlite3_set_authorizer raw
                         (cond
                           [readonly? (cfn-ref daemon-ro-authorizer-cb)]
                           [admin?    (cfn-ref daemon-admin-authorizer-cb)]
                           [else      (cfn-ref daemon-rw-authorizer-cb)])
                         (null-ptr u8))])
              (void))))))))

(define-fn (dsql-conn-begin! [c : (Ref DSqlConn)] [mode : i32]) -> i32
  (unsafe
    (let ([p (field c ptr)])
      (if (ptr-null? p) DSQL_ERROR (db_begin p mode)))))

(define-fn (dsql-conn-commit! [c : (Ref DSqlConn)]) -> i32
  (unsafe
    (let ([p (field c ptr)])
      (if (ptr-null? p) DSQL_ERROR (db_commit p)))))

(define-fn (dsql-conn-async-commit? [c : (Ref DSqlConn)]) -> bool
  (unsafe
    (let ([p (field c ptr)])
      (and (not (ptr-null? p)) (!= (db_conn_is_async_commit p) 0)))))

(define-fn (dsql-conn-rollback! [c : (Ref DSqlConn)]) -> i32
  (unsafe
    (let ([p (field c ptr)])
      (if (ptr-null? p) DSQL_ERROR (db_rollback p)))))

(define-fn (dsql-conn-errcode [c : (Ref DSqlConn)]) -> i32
  (unsafe
    (let ([p (field c ptr)])
      (if (ptr-null? p) DSQL_ERROR (db_errcode p)))))

(define-fn (dsql-conn-errmsg [c : (Ref DSqlConn)]) -> Bytes
  (unsafe
    (let ([p (field c ptr)])
      (if (ptr-null? p) (bytes-lit "error") (bytes-from-cstr-ptr (db_errmsg p))))))

(define-fn (dsql-conn-changes [c : (Ref DSqlConn)]) -> i64
  (unsafe
    (let ([p (field c ptr)])
      (if (ptr-null? p) 0 (sext i64 (db_changes p))))))

(define-fn (dsql-conn-last-insert-rowid [c : (Ref DSqlConn)]) -> i64
  (unsafe
    (let ([p (field c ptr)])
      (if (ptr-null? p) 0 (db_last_insert_rowid p)))))

(define-fn (dsql-conn-autocommit? [c : (Ref DSqlConn)]) -> bool
  (unsafe
    (let ([p (field c ptr)])
      (if (ptr-null? p)
          #t
          (let ([raw (db_conn_sqlite3 p)])
            (if (ptr-null? raw) #t (!= (sqlite3_get_autocommit raw) 0)))))))

(define-fn (dsql-conn-txn-state [c : (Ref DSqlConn)]) -> i32
  (let ([main-cstr (bytes-lit #"main\0")])
    (unsafe
      (let ([p (field c ptr)])
        (if (ptr-null? p)
            DSQL_TXN_NONE
            (let ([raw (db_conn_sqlite3 p)])
              (if (ptr-null? raw)
                  DSQL_TXN_NONE
                  (let-view ([(s _n) (bytes-slice main-cstr)])
                    (sqlite3_txn_state raw (slice-as-ptr s))))))))))

(define-fn (dsql-conn-cur-stmt-readonly? [c : (Ref DSqlConn)]) -> bool
  (unsafe
    (let ([p (field c ptr)])
      (if (ptr-null? p)
          #t
          (let ([raw (db_conn_sqlite3 p)])
            (if (ptr-null? raw)
                #t
                (let ([st (sqlite3_next_stmt raw (null-ptr u8))])
                  (if (ptr-null? st) #t (!= (sqlite3_stmt_readonly st) 0)))))))))

(define-fn (dsql-conn-cur-stmt-decltype [c : (Ref DSqlConn)] [col : i32] [has-out : (Mut bool)]) -> Bytes
  (unsafe
    (mut-set! has-out #f)
    (let ([p (field c ptr)])
      (if (ptr-null? p)
          (bytes-empty)
          (let ([raw (db_conn_sqlite3 p)])
            (if (ptr-null? raw)
                (bytes-empty)
                (let ([st (sqlite3_next_stmt raw (null-ptr u8))])
                  (if (ptr-null? st)
                      (bytes-empty)
                      (let ([dt (sqlite3_column_decltype st col)])
                        (if (ptr-null? dt)
                            (bytes-empty)
                            (begin
                              (mut-set! has-out #t)
                              (bytes-from-cstr-ptr dt))))))))))))

(define-fn (dsql-conn-cur-stmt-param-idx [c : (Ref DSqlConn)] [name : (Ref Bytes)]) -> i32
  (let ([cn (bytes-to-cstr name)])
    (unsafe
      (let ([p (field c ptr)])
        (if (ptr-null? p)
            0
            (let ([raw (db_conn_sqlite3 p)])
              (if (ptr-null? raw)
                  0
                  (let ([st (sqlite3_next_stmt raw (null-ptr u8))])
                    (if (ptr-null? st)
                        0
                        (let ([idx1 (let-view ([(s _n) (bytes-slice cn)])
                                      (sqlite3_bind_parameter_index st (slice-as-ptr s)))])
                          (if (> idx1 0)
                              idx1
                              (let ([pref (bytes-with-cap (+ (bytes-len name) 2))])
                                (bytes-push! pref 58) ;; ':'
                                (bytes-append! pref name)
                                (bytes-push! pref 0)
                                (let-view ([(ps _pn) (bytes-slice pref)])
                                  (sqlite3_bind_parameter_index st (slice-as-ptr ps)))))))))))))))

(define-struct PrepareRes #:layout c
  [rc       : i32]
  [next-off : u64]
  [stmt     : DSqlStmt])

;; Prepare SQL starting at byte offset `off` inside NUL-terminated `sql-cstr` (length `sql-len + 1`).
(define-fn (dsql-prepare-at [c : (Ref DSqlConn)] [sql-cstr : (Ref Bytes)]
                            [sql-len : u64] [off : u64]) -> PrepareRes
  (if (>= off sql-len)
      (PrepareRes DSQL_OK sql-len (dsql-stmt-null))
      (unsafe
        (let ([p (field c ptr)])
          (if (ptr-null? p)
              (PrepareRes DSQL_ERROR sql-len (dsql-stmt-null))
              (let-view ([(s slen) (bytes-slice sql-cstr)])
                (if (> off slen)
                    (PrepareRes DSQL_ERROR sql-len (dsql-stmt-null))
                    (begin
                      (var [sp : (Ptr u8) (null-ptr u8)])
                      (var [tp : (Ptr u8) (null-ptr u8)])
                      (let* ([base (slice-as-ptr s)]
                             [cur  (ptr-add base off)]
                             [rem  (- sql-len off)]
                             [rc   (db_prepare p cur (trunc i32 rem) (mut-as-ptr sp) (mut-as-ptr tp))]
                             [base-u (ptr-to-int base)]
                             [tail-u (ptr-to-int tp)]
                             [next-o (if (and (not (ptr-null? tp)) (>= tail-u base-u) (<= (- tail-u base-u) sql-len))
                                         (- tail-u base-u)
                                         sql-len)])
                        (PrepareRes rc next-o (DSqlStmt sp)))))))))))

(define-fn (dsql-bind-null! [s : (Ref DSqlStmt)] [idx : i32]) -> i32
  (unsafe
    (let ([p (field s ptr)])
      (if (ptr-null? p) DSQL_ERROR (db_bind_null p idx)))))

(define-fn (dsql-bind-i64! [s : (Ref DSqlStmt)] [idx : i32] [val : i64]) -> i32
  (unsafe
    (let ([p (field s ptr)])
      (if (ptr-null? p) DSQL_ERROR (db_bind_int64 p idx val)))))

(define-fn (dsql-bind-f64! [s : (Ref DSqlStmt)] [idx : i32] [val : f64]) -> i32
  (unsafe
    (let ([p (field s ptr)])
      (if (ptr-null? p) DSQL_ERROR (db_bind_double p idx val)))))

(define-fn (dsql-bind-text! [s : (Ref DSqlStmt)] [idx : i32] [val : (Ref Bytes)]) -> i32
  (let* ([n (bytes-len val)]
         [cstr (bytes-to-cstr val)])
    (unsafe
      (let ([p (field s ptr)])
        (if (ptr-null? p)
            DSQL_ERROR
            (let-view ([(sl _sn) (bytes-slice cstr)])
              (db_bind_text p idx (slice-as-ptr sl) (trunc i32 n))))))))

(define-fn (dsql-bind-blob! [s : (Ref DSqlStmt)] [idx : i32] [val : (Ref Bytes)]) -> i32
  (let* ([n (bytes-len val)]
         [cstr (bytes-to-cstr val)])
    (unsafe
      (let ([p (field s ptr)])
        (if (ptr-null? p)
            DSQL_ERROR
            (let-view ([(sl _sn) (bytes-slice cstr)])
              (db_bind_blob p idx (slice-as-ptr sl) (trunc i32 n))))))))

(define-fn (dsql-bind-bool! [s : (Ref DSqlStmt)] [idx : i32] [val : i32]) -> i32
  (unsafe
    (let ([p (field s ptr)])
      (if (ptr-null? p) DSQL_ERROR (db_bind_bool p idx val)))))

(define-fn (dsql-bind-uuid! [s : (Ref DSqlStmt)] [idx : i32] [raw16 : (Ref Bytes)]) -> i32
  (if (< (bytes-len raw16) 16)
      DSQL_ERROR
      (unsafe
        (let ([p (field s ptr)])
          (if (ptr-null? p)
              DSQL_ERROR
              (let-view ([(sl _sn) (bytes-slice raw16)])
                (db_bind_uuid p idx (slice-as-ptr sl))))))))

(define-fn (dsql-bind-json! [s : (Ref DSqlStmt)] [idx : i32] [val : (Ref Bytes)]) -> i32
  (let* ([n (bytes-len val)]
         [cstr (bytes-to-cstr val)])
    (unsafe
      (let ([p (field s ptr)])
        (if (ptr-null? p)
            DSQL_ERROR
            (let-view ([(sl _sn) (bytes-slice cstr)])
              (db_bind_json p idx (slice-as-ptr sl) (trunc i32 n))))))))

(define-fn (dsql-bind-array-json! [s : (Ref DSqlStmt)] [idx : i32] [val : (Ref Bytes)]) -> i32
  (let* ([n (bytes-len val)]
         [cstr (bytes-to-cstr val)])
    (unsafe
      (let ([p (field s ptr)])
        (if (ptr-null? p)
            DSQL_ERROR
            (let-view ([(sl _sn) (bytes-slice cstr)])
              (db_bind_array_json p idx (slice-as-ptr sl) (trunc i32 n))))))))

(define-fn (dsql-step! [s : (Ref DSqlStmt)]) -> i32
  (unsafe
    (let ([p (field s ptr)])
      (if (ptr-null? p) DSQL_ERROR (db_step p)))))

(define-fn (dsql-col-count [s : (Ref DSqlStmt)]) -> i32
  (unsafe
    (let ([p (field s ptr)])
      (if (ptr-null? p) 0 (db_column_count p)))))

(define-fn (dsql-col-name [s : (Ref DSqlStmt)] [col : i32]) -> Bytes
  (unsafe
    (let ([p (field s ptr)])
      (if (ptr-null? p) (bytes-empty) (bytes-from-cstr-ptr (db_column_name p col))))))

(define-fn (dsql-col-type [s : (Ref DSqlStmt)] [col : i32]) -> i32
  (unsafe
    (let ([p (field s ptr)])
      (if (ptr-null? p) DSQL_TYPE_NULL (db_column_type p col)))))

(define-fn (dsql-col-subtype [s : (Ref DSqlStmt)] [col : i32]) -> u32
  (unsafe
    (let ([p (field s ptr)])
      (if (ptr-null? p) 0 (db_column_subtype p col)))))

(define-fn (dsql-col-i64 [s : (Ref DSqlStmt)] [col : i32]) -> i64
  (unsafe
    (let ([p (field s ptr)])
      (if (ptr-null? p) 0 (db_column_int64 p col)))))

(define-fn (dsql-col-f64 [s : (Ref DSqlStmt)] [col : i32]) -> f64
  (unsafe
    (let ([p (field s ptr)])
      (if (ptr-null? p) 0.0 (db_column_double p col)))))

(define-fn (dsql-col-text [s : (Ref DSqlStmt)] [col : i32]) -> Bytes
  (unsafe
    (let ([p (field s ptr)])
      (if (ptr-null? p)
          (bytes-empty)
          (begin
            (var [sp : (Ptr u8) (null-ptr u8)])
            (var [slen : u64 0])
            (if (!= (db_column_text_span p col (mut-as-ptr sp) (mut-as-ptr slen)) 0)
                (bytes-from-raw-len sp slen)
                (let ([tp (db_column_text p col)]
                      [nb (db_column_bytes p col)])
                  (if (or (<= nb 0) (ptr-null? tp))
                      (bytes-empty)
                      (bytes-from-raw-len tp (zext u64 nb))))))))))

(define-fn (dsql-col-rich-text [s : (Ref DSqlStmt)] [col : i32]) -> Bytes
  (unsafe
    (let ([p (field s ptr)])
      (if (ptr-null? p)
          (bytes-empty)
          (begin
            (var [sp : (Ptr u8) (null-ptr u8)])
            (var [slen : u64 0])
            (if (!= (db_column_text_span p col (mut-as-ptr sp) (mut-as-ptr slen)) 0)
                (bytes-from-raw-len sp slen)
                (bytes-from-cstr-ptr (db_column_text p col))))))))

(define-fn (dsql-col-blob [s : (Ref DSqlStmt)] [col : i32]) -> Bytes
  (unsafe
    (let ([p (field s ptr)])
      (if (ptr-null? p)
          (bytes-empty)
          (let ([bp (db_column_blob p col)]
                [nb (db_column_bytes p col)])
            (if (or (<= nb 0) (ptr-null? bp))
                (bytes-empty)
                (bytes-from-raw-len bp (zext u64 nb))))))))

;; ============================================================================
;; Colocated Execution Lane Safe Wrappers
;; ============================================================================

(define-struct ExecLaneResp #:layout c
  [status      : i32]
  [exec-status : i32]
  [body        : Bytes])

(define-struct ExecBranchReq #:layout c
  [status : i32]
  [name   : Bytes])

(define-fn (dsql-exec-lane-enabled?) -> bool
  (unsafe (!= (daemon_exec_lane_is_enabled_c) 0)))

(define-fn (dsql-exec-lane-set-manifest-dir! [dir : (Ref Bytes)]) -> i32
  (let ([n (bytes-len dir)])
    (unsafe
      (if (= n 0)
          (daemon_exec_lane_set_manifest_dir_c (null-ptr u8) 0)
          (let-view ([(sl _sn) (bytes-slice dir)])
            (daemon_exec_lane_set_manifest_dir_c (slice-as-ptr sl) n))))))

(define-fn (exec-lane-copy-and-free [p : (Ptr u8)] [n : u64]) -> Bytes
  (unsafe
    (if (ptr-null? p)
        (bytes-empty)
        (let ([out (if (> n 0) (bytes-from-raw-len p n) (bytes-empty))])
          (daemon_exec_lane_free_c p n)
          out))))

(define-fn (dsql-exec-lane-register-manifest! [body : (Ref Bytes)]) -> ExecLaneResp
  (let ([n (bytes-len body)])
    (unsafe
      (var [rp : (Ptr u8) (null-ptr u8)])
      (var [rl : u64 0])
      (let ([st (if (= n 0)
                    (daemon_exec_lane_register_manifest_c (null-ptr u8) 0 (mut-as-ptr rp) (mut-as-ptr rl))
                    (let-view ([(sl _sn) (bytes-slice body)])
                      (daemon_exec_lane_register_manifest_c (slice-as-ptr sl) n (mut-as-ptr rp) (mut-as-ptr rl))))])
        (ExecLaneResp st st (exec-lane-copy-and-free rp rl))))))

(define-fn (dsql-exec-lane-list-manifests) -> ExecLaneResp
  (unsafe
    (var [rp : (Ptr u8) (null-ptr u8)])
    (var [rl : u64 0])
    (let ([st (daemon_exec_lane_list_manifests_c (mut-as-ptr rp) (mut-as-ptr rl))])
      (ExecLaneResp st st (exec-lane-copy-and-free rp rl)))))

(define-fn (dsql-exec-lane-delete-manifest! [sha : (Ref Bytes)]) -> ExecLaneResp
  (let ([n (bytes-len sha)])
    (unsafe
      (var [rp : (Ptr u8) (null-ptr u8)])
      (var [rl : u64 0])
      (let ([st (if (= n 0)
                    (daemon_exec_lane_delete_manifest_c (null-ptr u8) 0 (mut-as-ptr rp) (mut-as-ptr rl))
                    (let-view ([(sl _sn) (bytes-slice sha)])
                      (daemon_exec_lane_delete_manifest_c (slice-as-ptr sl) n (mut-as-ptr rp) (mut-as-ptr rl))))])
        (ExecLaneResp st st (exec-lane-copy-and-free rp rl))))))

(define-fn (dsql-exec-lane-req-is-tx [body : (Ref Bytes)]) -> i32
  (let ([n (bytes-len body)])
    (if (= n 0)
        -1
        (unsafe
          (let-view ([(sl _sn) (bytes-slice body)])
            (daemon_exec_lane_req_is_tx_c (slice-as-ptr sl) n))))))

(define-fn (dsql-exec-lane-req-branch [body : (Ref Bytes)]) -> ExecBranchReq
  (let ([n (bytes-len body)])
    (when (= n 0)
      (return (ExecBranchReq -2 (bytes-empty))))
    (let ([buf (bytes-zeroed 256)])
      (var [got : i64 -2])
      (unsafe
        (let-view ([(sl _sn) (bytes-slice body)]
                   [(dl dcap) (bytes-mut-slice buf)])
          (set! got (daemon_exec_lane_req_branch_c (slice-as-ptr sl) n (slice-as-ptr dl) dcap))))
      (cond
        [(= got -1) (ExecBranchReq -1 (bytes-empty))]
        [(or (< got 0) (> got 256)) (ExecBranchReq -2 (bytes-empty))]
        [else
         (let ([gl (zext u64 got)])
           (ExecBranchReq 0 (bytes-sub-copy buf 0 gl)))]))))

(define-fn (dsql-exec-lane-exec! [e : (Ref DSqlEngine)]
                                 [body : (Ref Bytes)]
                                 [readonly-token? : bool]
                                 [stmt-timeout-ms : u64]
                                 [time-slice-us : u64]) -> ExecLaneResp
  (let ([n (bytes-len body)]
        [ro : i32 (if readonly-token? 1 0)])
    (unsafe
      (let ([ep (field e ptr)])
        (if (ptr-null? ep)
            (ExecLaneResp 500 500 (bytes-lit "{\"ok\":false,\"status\":500,\"error_code\":\"E_INTERNAL\",\"body\":{\"error\":\"E_INTERNAL\",\"message\":\"engine unavailable\"}}"))
            (begin
              (var [est : i32 500])
              (var [rp : (Ptr u8) (null-ptr u8)])
              (var [rl : u64 0])
              (let ([st (if (= n 0)
                            (daemon_exec_lane_exec_c ep (null-ptr u8) 0 ro stmt-timeout-ms time-slice-us
                                                     (mut-as-ptr est) (mut-as-ptr rp) (mut-as-ptr rl))
                            (let-view ([(sl _sn) (bytes-slice body)])
                              (daemon_exec_lane_exec_c ep (slice-as-ptr sl) n ro stmt-timeout-ms time-slice-us
                                                       (mut-as-ptr est) (mut-as-ptr rp) (mut-as-ptr rl))))])
                (ExecLaneResp st est (exec-lane-copy-and-free rp rl)))))))))

(define-fn (dsql-exec-lane-ivm-step! [e : (Ref DSqlEngine)]
                                     [body : (Ref Bytes)]
                                     [readonly-token? : bool]
                                     [stmt-timeout-ms : u64]
                                     [time-slice-us : u64]) -> ExecLaneResp
  (let ([n (bytes-len body)]
        [ro : i32 (if readonly-token? 1 0)])
    (unsafe
      (let ([ep (field e ptr)])
        (if (ptr-null? ep)
            (ExecLaneResp 500 500 (bytes-lit "{\"ok\":false,\"status\":500,\"error_code\":\"E_INTERNAL\",\"message\":\"engine unavailable\"}"))
            (begin
              (var [rp : (Ptr u8) (null-ptr u8)])
              (var [rl : u64 0])
              (let ([st (if (= n 0)
                            (daemon_exec_lane_ivm_step_c ep (null-ptr u8) 0 ro stmt-timeout-ms time-slice-us
                                                         (mut-as-ptr rp) (mut-as-ptr rl))
                            (let-view ([(sl _sn) (bytes-slice body)])
                              (daemon_exec_lane_ivm_step_c ep (slice-as-ptr sl) n ro stmt-timeout-ms time-slice-us
                                                           (mut-as-ptr rp) (mut-as-ptr rl))))])
                (ExecLaneResp st st (exec-lane-copy-and-free rp rl)))))))))

(define-fn (dsql-exec-lane-ivm-bind! [e : (Ref DSqlEngine)]
                                     [db-name : (Ref Bytes)]
                                     [branch-name : (Ref Bytes)]
                                     [stmt-timeout-ms : u64]
                                     [time-slice-us : u64]
                                     [create-if-missing? : bool]) -> Unit
  (let ([dn (bytes-len db-name)]
        [bn (bytes-len branch-name)]
        [cr : i32 (if create-if-missing? 1 0)])
    (unsafe
      (let ([ep (field e ptr)])
        (unless (ptr-null? ep)
          (if (> dn 0)
              (let-view ([(dsl _dn) (bytes-slice db-name)])
                (if (> bn 0)
                    (let-view ([(bsl _bn) (bytes-slice branch-name)])
                      (daemon_exec_lane_ivm_bind_c ep (slice-as-ptr dsl) dn (slice-as-ptr bsl) bn
                                                   stmt-timeout-ms time-slice-us cr))
                    (daemon_exec_lane_ivm_bind_c ep (slice-as-ptr dsl) dn (null-ptr u8) 0
                                                 stmt-timeout-ms time-slice-us cr)))
              (if (> bn 0)
                  (let-view ([(bsl _bn) (bytes-slice branch-name)])
                    (daemon_exec_lane_ivm_bind_c ep (null-ptr u8) 0 (slice-as-ptr bsl) bn
                                                 stmt-timeout-ms time-slice-us cr))
                  (daemon_exec_lane_ivm_bind_c ep (null-ptr u8) 0 (null-ptr u8) 0
                                               stmt-timeout-ms time-slice-us cr))))))))

(define-fn (dsql-exec-lane-ivm-events-seq) -> u64
  (unsafe (daemon_exec_lane_ivm_events_seq_c)))

(define-fn (dsql-exec-lane-ivm-events-json [after-seq : u64]) -> Bytes
  (let ([buf (bytes-zeroed 65536)])
    (var [written : u64 0])
    (unsafe
      (let-view ([(dl dcap) (bytes-mut-slice buf)])
        (set! written (daemon_exec_lane_ivm_events_json_c after-seq (slice-as-ptr dl) dcap))))
    (let ([clamped (if (> written 65536) 65536 written)])
      (bytes-sub-copy buf 0 clamped))))

(define-fn (dsql-exec-lane-ivm-sub-register! [e : (Ref DSqlEngine)]
                                             [body : (Ref Bytes)]
                                             [readonly-token? : bool]
                                             [stmt-timeout-ms : u64]
                                             [time-slice-us : u64]) -> ExecLaneResp
  (let ([n (bytes-len body)]
        [ro : i32 (if readonly-token? 1 0)])
    (unsafe
      (let ([ep (field e ptr)])
        (if (ptr-null? ep)
            (ExecLaneResp 500 500 (bytes-lit "{\"error\":{\"code\":\"E_INTERNAL\",\"message\":\"engine unavailable\"}}"))
            (begin
              (var [rp : (Ptr u8) (null-ptr u8)])
              (var [rl : u64 0])
              (let ([st (if (= n 0)
                            (daemon_exec_lane_ivm_sub_register_c ep (null-ptr u8) 0 ro stmt-timeout-ms time-slice-us
                                                                 (mut-as-ptr rp) (mut-as-ptr rl))
                            (let-view ([(sl _sn) (bytes-slice body)])
                              (daemon_exec_lane_ivm_sub_register_c ep (slice-as-ptr sl) n ro stmt-timeout-ms time-slice-us
                                                                   (mut-as-ptr rp) (mut-as-ptr rl))))])
                (ExecLaneResp st st (exec-lane-copy-and-free rp rl)))))))))

(define-fn (dsql-exec-lane-ivm-sub-ready [sub-id : (Ref Bytes)]) -> i32
  (let ([n (bytes-len sub-id)])
    (if (= n 0)
        -1
        (unsafe
          (let-view ([(sl _sn) (bytes-slice sub-id)])
            (daemon_exec_lane_ivm_sub_ready_c (slice-as-ptr sl) n))))))

(define-fn (dsql-exec-lane-ivm-sub-poll! [sub-id : (Ref Bytes)]) -> ExecLaneResp
  (let ([n (bytes-len sub-id)])
    (unsafe
      (var [rp : (Ptr u8) (null-ptr u8)])
      (var [rl : u64 0])
      (let ([st (if (= n 0)
                    (daemon_exec_lane_ivm_sub_poll_c (null-ptr u8) 0 (mut-as-ptr rp) (mut-as-ptr rl))
                    (let-view ([(sl _sn) (bytes-slice sub-id)])
                      (daemon_exec_lane_ivm_sub_poll_c (slice-as-ptr sl) n (mut-as-ptr rp) (mut-as-ptr rl))))])
        (ExecLaneResp st st (exec-lane-copy-and-free rp rl))))))

(define-fn (dsql-exec-lane-ivm-sub-remove! [sub-id : (Ref Bytes)]) -> ExecLaneResp
  (let ([n (bytes-len sub-id)])
    (unsafe
      (var [rp : (Ptr u8) (null-ptr u8)])
      (var [rl : u64 0])
      (let ([st (if (= n 0)
                    (daemon_exec_lane_ivm_sub_remove_c (null-ptr u8) 0 (mut-as-ptr rp) (mut-as-ptr rl))
                    (let-view ([(sl _sn) (bytes-slice sub-id)])
                      (daemon_exec_lane_ivm_sub_remove_c (slice-as-ptr sl) n (mut-as-ptr rp) (mut-as-ptr rl))))])
        (ExecLaneResp st st (exec-lane-copy-and-free rp rl))))))
