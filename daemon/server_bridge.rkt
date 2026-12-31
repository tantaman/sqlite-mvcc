#lang bedrock

;; 0-Unsafe C-ABI Export Bridge for `sqlite-mvccd` (`daemon/server_bridge.rkt`).
;;
;; Compiles with `--external-runtime --whole-program --emit-h build/daemon_core_br.h
;; --audit build/daemon_core_br.audit` -> `build/daemon_core_br.o` and links into
;; `build/libsqlite_mvccd.a` alongside thin OS/Raft shims (`daemon/core.c`) and the
;; socket/poller/MPSC reactor (`daemon/http_server.c`).
;;
;; 0 unsafe blocks or C imports in this file, `daemon/core.rkt`, `daemon/dispatch.rkt`,
;; `daemon/http.rkt`, `daemon/json.rkt`, and `daemon/baton.rkt`!

(require bedrock/std/bytes-sugar
         "../sqlite/common/bytes.rkt"
         "../sqlite/s3/s3-crypto.rkt"
         "baton.rkt"
         "http.rkt"
         "json.rkt"
         "core.rkt"
         "dispatch.rkt"
         "sqlite-client.rkt")

;; ============================================================================
;; Opaque Handle Wrappers & Safe Slice Helpers
;; ============================================================================

(define-struct DaemonCoreHandle #:layout c
  [sh : (Shared DaemonCoreState)])

(define-struct WireBuf #:layout c
  [data : Bytes])

(define-fn (slice-to-bytes [s : (Ref (Slice u8 len))] [len : u64]) -> Bytes
  (if (= len 0)
      (bytes-empty)
      (bytes-from-slice s len)))

(define-fn (copy-bytes-out [src : (Ref Bytes)]
                           [dst : (Mut (Slice u8 cap))] [cap : u64]) -> u64
  (let* ([n (bytes-len src)]
         [take (if (< n cap) n cap)])
    (loop ([i : u64 0]) #:invariant (<= i take)
      (when (< i take)
        (slice-set! dst i (bytes-get src i))
        (recur (+ i 1))))
    take))

;; ============================================================================
;; 1. Configuration Builder
;; ============================================================================

(export-c (daemon_br_sha256 [data : (Ref (Slice u8 len))] [len : u64]
                            [out : (Mut (Slice u8 outlen))] [outlen : u64]) -> Unit
  (when (>= outlen 32)
    (let ([ctx (s3-sha256-ctx-new)])
      (s3-sha256-update! ctx data len)
      (s3-sha256-final-into! ctx out outlen))))

(export-c (daemon_br_cfg_new) -> (Box DaemonCoreCfg)
  (box-new (daemon-core-cfg-default)))

(export-c (daemon_br_cfg_free [cfg : (Box DaemonCoreCfg)]) -> Unit
  (let ([_drop cfg]) (void)))

;; field_id:
;;   0=single_db_uri, 1=single_db_alias, 2=data_dir, 3=s3_base_uri, 4=cache_dir,
;;   5=auth_token, 6=ro_token, 7=admin_token, 8=baton_secret, 9=base_url,
;;   10=raft_base_prefix
(export-c (daemon_br_cfg_set_str [cfg : (Mut DaemonCoreCfg)] [field_id : i32]
                                 [s : (Ref (Slice u8 len))] [len : u64]) -> Unit
  (let ([b (slice-to-bytes s len)])
    (switch field_id
      [0  (set-field! cfg single-db-uri b)]
      [1  (set-field! cfg single-db-alias b)]
      [2  (set-field! cfg data-dir b)]
      [3  (set-field! cfg s3-base-uri b)]
      [4  (set-field! cfg cache-dir b)]
      [5  (set-field! cfg auth-token b)]
      [6  (set-field! cfg ro-token b)]
      [7  (set-field! cfg admin-token b)]
      [8  (set-field! cfg baton-secret b)]
      [9  (set-field! cfg base-url b)]
      [10 (set-field! cfg raft-base-prefix b)]
      [else (void)])))

;; field_id:
;;   0=storage_mode, 1=auto_create_dbs, 2=quiet, 3=num_workers,
;;   4=linger_ms, 5=flush_ms, 6=flush_max_commits, 7=sync_ms, 8=max_stale_ms,
;;   9=max_conns, 10=max_sessions, 11=max_open_engines, 12=cache_mb,
;;   13=idle_tx_ms, 14=stmt_timeout_ms, 15=max_snapshot_lag, 16=engine_idle_ms,
;;   17=max_header_bytes, 18=max_body_bytes, 19=max_rows_per_stmt,
;;   20=max_response_bytes, 21=checkpoint_interval_ms, 22=sweep_interval_ms,
;;   23=raft_enabled, 24=raft_id, 25=raft_no_forward, 26=raft_ptr, 27=time_slice_us
(export-c (daemon_br_cfg_set_u64 [cfg : (Mut DaemonCoreCfg)] [field_id : i32] [val : u64]) -> Unit
  (switch field_id
    [0  (set-field! cfg storage-mode (trunc i32 val))]
    [1  (set-field! cfg auto-create-dbs? (!= val 0))]
    [2  (set-field! cfg quiet? (!= val 0))]
    [3  (set-field! cfg num-workers (trunc u32 val))]
    [4  (set-field! cfg linger-ms (trunc u32 val))]
    [5  (set-field! cfg flush-ms (trunc u32 val))]
    [6  (set-field! cfg flush-max-commits (trunc u32 val))]
    [7  (set-field! cfg sync-ms (trunc u32 val))]
    [8  (set-field! cfg max-stale-ms (trunc u32 val))]
    [9  (set-field! cfg max-conns (trunc u32 val))]
    [10 (set-field! cfg max-sessions (trunc u32 val))]
    [11 (set-field! cfg max-open-engines (trunc u32 val))]
    [12 (set-field! cfg cache-mb val)]
    [13 (set-field! cfg idle-tx-ms val)]
    [14 (set-field! cfg stmt-timeout-ms val)]
    [15 (set-field! cfg max-snapshot-lag val)]
    [16 (set-field! cfg engine-idle-ms val)]
    [17 (set-field! cfg max-header-bytes val)]
    [18 (set-field! cfg max-body-bytes val)]
    [19 (set-field! cfg max-rows-per-stmt val)]
    [20 (set-field! cfg max-response-bytes val)]
    [21 (set-field! cfg checkpoint-interval-ms val)]
    [22 (set-field! cfg sweep-interval-ms val)]
    [23 (set-field! cfg raft-enabled? (!= val 0))]
    [24 (set-field! cfg raft-id val)]
    [25 (set-field! cfg raft-no-forward? (!= val 0))]
    [26 (set-field! cfg raft-ptr val)]
    [27 (set-field! cfg time-slice-us val)]
    [else (void)]))

;; ============================================================================
;; 2. Core Lifecycle, Maintenance, Raft Callbacks & Metrics
;; ============================================================================

(export-c (daemon_br_core_new [cfg : (Box DaemonCoreCfg)]) -> (Box DaemonCoreHandle)
  (let ([c (box-unbox cfg)])
    (box-new (DaemonCoreHandle (daemon-core-state-new c)))))

(export-c (daemon_br_core_begin_shutdown [h : (Ref DaemonCoreHandle)]) -> Unit
  (let-view ([core (shared-deref (field h sh))])
    (daemon-core-begin-shutdown! core)))

(export-c (daemon_br_core_is_shutting_down [h : (Ref DaemonCoreHandle)]) -> i32
  (let-view ([core (shared-deref (field h sh))])
    (if (daemon-core-shutting-down? core) 1 0)))

(export-c (daemon_br_core_clear_registry [h : (Ref DaemonCoreHandle)]) -> Unit
  (let-view ([core (shared-deref (field h sh))])
    (daemon-core-clear-registry! core)))

(export-c (daemon_br_core_free [h : (Box DaemonCoreHandle)]) -> Unit
  (let ([_drop h]) (void)))

(export-c (daemon_br_core_num_workers [h : (Ref DaemonCoreHandle)]) -> u32
  (let-view ([core (shared-deref (field h sh))])
    (field (field core cfg) num-workers)))

(export-c (daemon_br_core_watchdog_tick [h : (Ref DaemonCoreHandle)]) -> Unit
  (let-view ([core (shared-deref (field h sh))])
    (daemon-core-watchdog-tick! core)))

(export-c (daemon_br_core_maintenance_tick [h : (Ref DaemonCoreHandle)]) -> Unit
  (let-view ([core (shared-deref (field h sh))])
    (daemon-registry-maintenance-tick! core)))

(export-c (daemon_br_core_on_raft_head [h : (Ref DaemonCoreHandle)]
                                       [key : (Ref (Slice u8 klen))] [klen : u64]
                                       [head : (Ref (Slice u8 hlen))] [hlen : u64]
                                       [etag : (Ref (Slice u8 elen))] [elen : u64]) -> Unit
  (let ([kb (slice-to-bytes key klen)]
        [hb (slice-to-bytes head hlen)]
        [eb (slice-to-bytes etag elen)])
    (let-view ([core (shared-deref (field h sh))])
      (daemon-core-on-raft-head! core kb hb eb))))

(export-c (daemon_br_core_on_raft_snap [h : (Ref DaemonCoreHandle)]) -> Unit
  (let-view ([core (shared-deref (field h sh))])
    (daemon-core-on-raft-snap! core)))

(export-c (daemon_br_core_on_raft_pin [h : (Ref DaemonCoreHandle)]
                                      [snap : (Ref (Slice u8 slen))] [slen : u64]) -> i32
  (let ([sb (slice-to-bytes snap slen)])
    (let-view ([core (shared-deref (field h sh))])
      (daemon-core-on-raft-pin! core sb))))

(export-c (daemon_br_core_on_raft_retire [h : (Ref DaemonCoreHandle)]
                                         [retain_count : u32]
                                         [grace_ms : i64]) -> i32
  (let-view ([core (shared-deref (field h sh))])
    (daemon-core-on-raft-retire! core retain_count grace_ms)))

;; metric_id:
;;   0=requests_total, 1=requests_in_flight, 2=errors_total, 3=conflicts_total,
;;   4=sessions_created, 5=sessions_active, 6=sessions_expired, 7=timeouts_total,
;;   8=interrupts_total, 9=engines_open, 10=engines_evicted, 11=bytes_in, 12=bytes_out,
;;   13=raft_forwarded_total, 14=raft_not_leader_total, 15=raft_ryw_waits_total
(export-c (daemon_br_core_metric_get [h : (Ref DaemonCoreHandle)] [metric_id : i32]) -> u64
  (let-view ([core (shared-deref (field h sh))])
    (let-view ([m (field core metrics)])
      (switch metric_id
        [0  (let-view ([a (field m requests-total)])        (atomic-load a #:order relaxed))]
        [1  (let-view ([a (field m requests-in-flight)])    (atomic-load a #:order relaxed))]
        [2  (let-view ([a (field m errors-total)])          (atomic-load a #:order relaxed))]
        [3  (let-view ([a (field m conflicts-total)])       (atomic-load a #:order relaxed))]
        [4  (let-view ([a (field m sessions-created)])      (atomic-load a #:order relaxed))]
        [5  (let-view ([a (field m sessions-active)])       (atomic-load a #:order relaxed))]
        [6  (let-view ([a (field m sessions-expired)])      (atomic-load a #:order relaxed))]
        [7  (let-view ([a (field m timeouts-total)])        (atomic-load a #:order relaxed))]
        [8  (let-view ([a (field m interrupts-total)])      (atomic-load a #:order relaxed))]
        [9  (let-view ([a (field m engines-open)])          (atomic-load a #:order relaxed))]
        [10 (let-view ([a (field m engines-evicted)])       (atomic-load a #:order relaxed))]
        [11 (let-view ([a (field m bytes-in)])              (atomic-load a #:order relaxed))]
        [12 (let-view ([a (field m bytes-out)])             (atomic-load a #:order relaxed))]
        [13 (let-view ([a (field m raft-forwarded-total)])  (atomic-load a #:order relaxed))]
        [14 (let-view ([a (field m raft-not-leader-total)]) (atomic-load a #:order relaxed))]
        [15 (let-view ([a (field m raft-ryw-waits-total)])  (atomic-load a #:order relaxed))]
        [else 0]))))

(export-c (daemon_br_core_metric_add [h : (Ref DaemonCoreHandle)] [metric_id : i32] [delta : u64]) -> Unit
  (let-view ([core (shared-deref (field h sh))])
    (let-view ([m (field core metrics)])
      (switch metric_id
        [0  (let-view ([a (field m requests-total)])        (atomic-fetch-add! a delta #:order relaxed) (void))]
        [1  (let-view ([a (field m requests-in-flight)])    (atomic-fetch-add! a delta #:order relaxed) (void))]
        [2  (let-view ([a (field m errors-total)])          (atomic-fetch-add! a delta #:order relaxed) (void))]
        [11 (let-view ([a (field m bytes-in)])              (atomic-fetch-add! a delta #:order relaxed) (void))]
        [12 (let-view ([a (field m bytes-out)])             (atomic-fetch-add! a delta #:order relaxed) (void))]
        [13 (let-view ([a (field m raft-forwarded-total)])  (atomic-fetch-add! a delta #:order relaxed) (void))]
        [14 (let-view ([a (field m raft-not-leader-total)]) (atomic-fetch-add! a delta #:order relaxed) (void))]
        [15 (let-view ([a (field m raft-ryw-waits-total)])  (atomic-fetch-add! a delta #:order relaxed) (void))]
        [else (void)]))))

(export-c (daemon_br_core_metric_sub [h : (Ref DaemonCoreHandle)] [metric_id : i32] [delta : u64]) -> Unit
  (let-view ([core (shared-deref (field h sh))])
    (let-view ([m (field core metrics)])
      (switch metric_id
        [1 (let-view ([a (field m requests-in-flight)]) (atomic-fetch-sub! a delta #:order relaxed) (void))]
        [else (void)]))))

;; ============================================================================
;; 3. Per-Core Worker & Async Pipeline Tasks
;; ============================================================================

(export-c (daemon_br_worker_new [h : (Ref DaemonCoreHandle)] [worker_id : u16]) -> (Box DaemonWorkerState)
  (let-view ([sh (field h sh)])
    (box-new (daemon-worker-state-new sh worker_id))))

(export-c (daemon_br_worker_free [w : (Box DaemonWorkerState)]) -> Unit
  (let ([_drop w]) (void)))

(export-c (daemon_br_worker_set_wake [w : (Mut DaemonWorkerState)]
                                     [cb_u64 : u64] [ctx_u64 : u64]) -> Unit
  (daemon-worker-set-wake! w cb_u64 ctx_u64))

(export-c (daemon_br_worker_ready_count [w : (Ref DaemonWorkerState)]) -> u64
  (daemon-worker-ready-count w))

(export-c (daemon_br_task_set_strong_verified [t : (Mut DaemonTask)]) -> Unit
  (set-field! t strong-barrier-verified? #t))

(export-c (daemon_br_worker_start_task [w : (Mut DaemonWorkerState)]
                                       [task : (Box DaemonTask)]
                                       [client_fd : i32]) -> i32
  (var [t : DaemonTask (box-unbox task)])
  (set-field! t client-fd client_fd)
  (if (daemon-worker-start-task! w t) 1 0))

(export-c (daemon_br_worker_pump_ready [w : (Mut DaemonWorkerState)]) -> i32
  (if (daemon-worker-pump-ready! w) 1 0))

(export-c (daemon_br_worker_cancel_req [w : (Mut DaemonWorkerState)] [req_id : u64]) -> Unit
  (daemon-worker-cancel-req! w req_id))

(export-c (daemon_br_worker_housekeeping [w : (Mut DaemonWorkerState)]) -> Unit
  (daemon-worker-housekeeping! w))

(export-c (daemon_br_worker_drain_all [w : (Mut DaemonWorkerState)]) -> Unit
  (daemon-worker-drain-all! w))

(export-c (daemon_br_worker_completed_count [w : (Ref DaemonWorkerState)]) -> u64
  (daemon-worker-completed-count w))

(export-c (daemon_br_worker_pop_completed [w : (Mut DaemonWorkerState)]) -> (Box CompletedTask)
  (var [ok : bool #f])
  (let ([ct (daemon-worker-pop-completed! w ok)])
    (box-new ct)))

(export-c (daemon_br_task_free [t : (Box DaemonTask)]) -> Unit
  (let ([_drop t]) (void)))

(export-c (daemon_br_completed_origin_worker [ct : (Ref CompletedTask)]) -> u16
  (field ct origin-worker))

(export-c (daemon_br_completed_conn_id [ct : (Ref CompletedTask)]) -> u64
  (field ct conn-id))

(export-c (daemon_br_completed_req_id [ct : (Ref CompletedTask)]) -> u64
  (field ct req-id))

(export-c (daemon_br_completed_needs_leader_forward [ct : (Ref CompletedTask)]) -> i32
  (if (field ct needs-leader-forward?) 1 0))

(export-c (daemon_br_completed_lost_leadership [ct : (Ref CompletedTask)]) -> i32
  (if (field ct lost-leadership?) 1 0))

(export-c (daemon_br_completed_raft_index [ct : (Ref CompletedTask)]) -> u64
  (field ct out-raft-index))

(export-c (daemon_br_completed_format_http [h : (Ref DaemonCoreHandle)]
                                           [ct : (Ref CompletedTask)]
                                           [keep_alive : i32]) -> (Box WireBuf)
  (let-view ([core (shared-deref (field h sh))])
    (let* ([raft-on (daemon-core-raft-enabled? core)]
           [wire (let-view ([b (field ct resp-json)])
                   (if (> (bytes-len b) 0)
                       (format-http-wire-resp-raft core (field ct http-status)
                                                   (bytes-lit "application/json")
                                                   b (!= keep_alive 0) #f #f
                                                   (field ct lost-leadership?) #f
                                                   raft-on (field ct out-raft-index))
                       (format-http-wire-resp-raft core (field ct http-status)
                                                   (bytes-lit "application/json")
                                                   (bytes-lit "{}") (!= keep_alive 0) #f #f
                                                   (field ct lost-leadership?) #f
                                                   raft-on (field ct out-raft-index))))])
      (box-new (WireBuf wire)))))

(export-c (daemon_br_completed_free [ct : (Box CompletedTask)]) -> Unit
  (let ([_drop ct]) (void)))

;; ============================================================================
;; 4. HTTP Request Parser, Dispatch & Wire Buffer Exports
;; ============================================================================

(export-c (daemon_br_wire_len [wb : (Ref WireBuf)]) -> u64
  (let-view ([d (field wb data)]) (bytes-len d)))

(export-c (daemon_br_wire_copy [wb : (Ref WireBuf)]
                               [dst : (Mut (Slice u8 cap))] [cap : u64]) -> u64
  (let-view ([d (field wb data)]) (copy-bytes-out d dst cap)))

(export-c (daemon_br_wire_free [wb : (Box WireBuf)]) -> Unit
  (let ([_drop wb]) (void)))

(export-c (daemon_br_http_req_new [max_hdr : u64] [max_body : u64]) -> (Box HttpReqParser)
  (box-new (http-req-new max_hdr max_body)))

(export-c (daemon_br_http_req_free [p : (Box HttpReqParser)]) -> Unit
  (let ([_drop p]) (void)))

(export-c (daemon_br_http_req_feed [p : (Mut HttpReqParser)]
                                   [data : (Ref (Slice u8 len))] [len : u64]) -> i32
  (http-req-feed! p data len))

(export-c (daemon_br_http_req_consumed [p : (Ref HttpReqParser)]) -> u64
  (field p last-consumed))

(export-c (daemon_br_http_req_err_status [p : (Ref HttpReqParser)]) -> i32
  (field p err-status))

(export-c (daemon_br_http_req_keep_alive [p : (Ref HttpReqParser)]) -> i32
  (field p keep-alive))

(export-c (daemon_br_dispatch_http [h : (Ref DaemonCoreHandle)]
                                   [parser : (Mut HttpReqParser)]
                                   [origin_wid : u16]
                                   [conn_id : u64]
                                   [req_id : u64]
                                   [keep_alive : i32]) -> (Box DispatchResult)
  (let-view ([core (shared-deref (field h sh))])
    (box-new (daemon-dispatch-http! core parser origin_wid conn_id req_id (!= keep_alive 0)))))

(export-c (daemon_br_dispatch_kind [dr : (Ref DispatchResult)]) -> i32
  (field dr kind))

(export-c (daemon_br_dispatch_keep_alive [dr : (Ref DispatchResult)]) -> i32
  (if (field dr keep-alive-out?) 1 0))

(export-c (daemon_br_dispatch_close_after [dr : (Ref DispatchResult)]) -> i32
  (if (field dr close-after?) 1 0))

(export-c (daemon_br_dispatch_is_head [dr : (Ref DispatchResult)]) -> i32
  (if (field dr is-head?) 1 0))

(export-c (daemon_br_dispatch_allow_forward [dr : (Ref DispatchResult)]) -> i32
  (if (field dr allow-forward?) 1 0))

(export-c (daemon_br_dispatch_has_fwd [dr : (Ref DispatchResult)]) -> i32
  (if (field dr has-fwd?) 1 0))

(export-c (daemon_br_dispatch_target_worker [dr : (Ref DispatchResult)]) -> u16
  (field dr target-worker-id))

(export-c (daemon_br_dispatch_min_raft_index [dr : (Ref DispatchResult)]) -> u64
  (field dr min-raft-index))

(export-c (daemon_br_dispatch_peer_url_len [dr : (Ref DispatchResult)]) -> u64
  (let-view ([u (field dr peer-url)]) (bytes-len u)))

(export-c (daemon_br_dispatch_peer_url_copy [dr : (Ref DispatchResult)]
                                            [dst : (Mut (Slice u8 cap))] [cap : u64]) -> u64
  (let-view ([u (field dr peer-url)]) (copy-bytes-out u dst cap)))

(export-c (daemon_br_dispatch_fwd_method [dr : (Ref DispatchResult)]) -> i32
  (field dr fwd-method))

(export-c (daemon_br_dispatch_fwd_consistency [dr : (Ref DispatchResult)]) -> i32
  (field dr fwd-consistency))

(export-c (daemon_br_dispatch_fwd_routing [dr : (Ref DispatchResult)]) -> i32
  (field dr fwd-routing))

(export-c (daemon_br_dispatch_fwd_hop [dr : (Ref DispatchResult)]) -> u64
  (field dr fwd-hop))

(export-c (daemon_br_dispatch_fwd_min_raft [dr : (Ref DispatchResult)]) -> u64
  (field dr fwd-min-raft))

(export-c (daemon_br_dispatch_fwd_target_len [dr : (Ref DispatchResult)]) -> u64
  (let-view ([b (field dr fwd-target)]) (bytes-len b)))

(export-c (daemon_br_dispatch_fwd_target_copy [dr : (Ref DispatchResult)]
                                              [dst : (Mut (Slice u8 cap))] [cap : u64]) -> u64
  (let-view ([b (field dr fwd-target)]) (copy-bytes-out b dst cap)))

(export-c (daemon_br_dispatch_fwd_bearer_len [dr : (Ref DispatchResult)]) -> u64
  (let-view ([b (field dr fwd-bearer)]) (bytes-len b)))

(export-c (daemon_br_dispatch_fwd_bearer_copy [dr : (Ref DispatchResult)]
                                              [dst : (Mut (Slice u8 cap))] [cap : u64]) -> u64
  (let-view ([b (field dr fwd-bearer)]) (copy-bytes-out b dst cap)))

(export-c (daemon_br_dispatch_fwd_body_len [dr : (Ref DispatchResult)]) -> u64
  (let-view ([b (field dr fwd-body)]) (bytes-len b)))

(export-c (daemon_br_dispatch_fwd_body_copy [dr : (Ref DispatchResult)]
                                            [dst : (Mut (Slice u8 cap))] [cap : u64]) -> u64
  (let-view ([b (field dr fwd-body)]) (copy-bytes-out b dst cap)))

(export-c (daemon_br_dispatch_wire_len [dr : (Ref DispatchResult)]) -> u64
  (let-view ([w (field dr wire-resp)]) (bytes-len w)))

(export-c (daemon_br_dispatch_wire_copy [dr : (Ref DispatchResult)]
                                        [dst : (Mut (Slice u8 cap))] [cap : u64]) -> u64
  (let-view ([w (field dr wire-resp)]) (copy-bytes-out w dst cap)))

(export-c (daemon_br_dispatch_exec_ref_kind [dr : (Ref DispatchResult)]) -> i32
  (field dr exec-ref-kind))

(export-c (daemon_br_dispatch_exec_consistency [dr : (Ref DispatchResult)]) -> i32
  (field dr exec-consistency))

(export-c (daemon_br_dispatch_exec_readonly [dr : (Ref DispatchResult)]) -> i32
  (if (field dr exec-readonly?) 1 0))

(export-c (daemon_br_dispatch_exec_is_tx [dr : (Ref DispatchResult)]) -> i32
  (if (field dr exec-is-tx?) 1 0))

(export-c (daemon_br_dispatch_exec_db_len [dr : (Ref DispatchResult)]) -> u64
  (let-view ([b (field dr exec-db-name)]) (bytes-len b)))

(export-c (daemon_br_dispatch_exec_db_copy [dr : (Ref DispatchResult)]
                                           [dst : (Mut (Slice u8 cap))] [cap : u64]) -> u64
  (let-view ([b (field dr exec-db-name)]) (copy-bytes-out b dst cap)))

(export-c (daemon_br_dispatch_exec_ref_len [dr : (Ref DispatchResult)]) -> u64
  (let-view ([b (field dr exec-ref-name)]) (bytes-len b)))

(export-c (daemon_br_dispatch_exec_ref_copy [dr : (Ref DispatchResult)]
                                            [dst : (Mut (Slice u8 cap))] [cap : u64]) -> u64
  (let-view ([b (field dr exec-ref-name)]) (copy-bytes-out b dst cap)))

(export-c (daemon_br_dispatch_exec_body_len [dr : (Ref DispatchResult)]) -> u64
  (let-view ([b (field dr exec-body)]) (bytes-len b)))

(export-c (daemon_br_dispatch_exec_body_copy [dr : (Ref DispatchResult)]
                                             [dst : (Mut (Slice u8 cap))] [cap : u64]) -> u64
  (let-view ([b (field dr exec-body)]) (copy-bytes-out b dst cap)))

(export-c (daemon_br_dispatch_ivm_after [dr : (Ref DispatchResult)]) -> u64
  (field dr ivm-after))

(export-c (daemon_br_dispatch_ivm_wait_ms [dr : (Ref DispatchResult)]) -> u64
  (field dr ivm-wait-ms))

(export-c (daemon_br_exec_lane [h : (Ref DaemonCoreHandle)]
                               [db : (Ref (Slice u8 dlen))] [dlen : u64]
                               [ref_kind : i32]
                               [ref : (Ref (Slice u8 rlen))] [rlen : u64]
                               [body : (Ref (Slice u8 blen))] [blen : u64]
                               [readonly : i32]
                               [force_sync : i32]
                               [out_meta : (Mut (Slice i32 mlen))] [mlen : u64]) -> (Box WireBuf)
  (let-view ([core (shared-deref (field h sh))])
    (let ([dbn  (slice-to-bytes db dlen)]
          [refn (slice-to-bytes ref rlen)]
          [bod  (slice-to-bytes body blen)])
      (var [out : BoundedBuf (bbuf-new 512 (field (field core cfg) max-response-bytes))])
      (var [lost : i32 0])
      (let ([st (daemon-handle-db-exec-ex core dbn ref_kind refn bod
                                          (!= readonly 0) (!= force_sync 0)
                                          out lost)])
        (when (>= mlen 1) (slice-set! out_meta 0 st))
        (when (>= mlen 2) (slice-set! out_meta 1 lost))
        (box-new (WireBuf (replace-field! out buf (bytes-empty))))))))

(export-c (daemon_br_dispatch_take_task [dr : (Mut DispatchResult)]) -> (Box DaemonTask)
  (let ([opt (replace-field! dr task (TaskNone))])
    (match opt
      [(TaskSome t) (box-new t)]
      [(TaskNone)
       ;; Unreachable when caller checks dispatch kind has a task.
       (let ([empty-pp (daemon-parse-pipeline-json (bytes-empty))]
             [bi (BatonInfo 0 0 0 0 0 0 0 0)])
         (box-new (DaemonTask 0 0 -1 0 0 empty-pp (bytes-empty) 0 (bytes-empty)
                              #f #f #f #f bi
                              CONSISTENCY_DEFAULT 0 #f #f #f #f #f
                              #f 0 #f 0 0 0 0 #f #f #f 0 0
                              (bytes-empty) 0 0 0 #f #f #f #f #f #t
                              500 (bbuf-new 0 0) (bytes-empty) #f 0
                              (dsql-stmt-null) (dsql-conn-null) (EngNone))))])))

(export-c (daemon_br_dispatch_free [dr : (Box DispatchResult)]) -> Unit
  (let ([_drop dr]) (void)))

(export-c (daemon_br_format_http_error [h : (Ref DaemonCoreHandle)]
                                       [status : i32]
                                       [code : (Ref (Slice u8 clen))] [clen : u64]
                                       [msg  : (Ref (Slice u8 mlen))] [mlen : u64]
                                       [keep_alive : i32]) -> (Box WireBuf)
  (let-view ([core (shared-deref (field h sh))])
    (let-view ([et (field (field core metrics) errors-total)])
      (atomic-fetch-add! et 1 #:order relaxed))
    (let ([cb (slice-to-bytes code clen)]
          [mb (slice-to-bytes msg mlen)])
      (box-new (WireBuf (format-http-wire-error-raft core status cb mb (!= keep_alive 0)))))))

(export-c (daemon_br_format_not_leader_json [h : (Ref DaemonCoreHandle)]
                                            [msg : (Ref (Slice u8 mlen))] [mlen : u64]) -> (Box WireBuf)
  (let-view ([core (shared-deref (field h sh))])
    (let ([mb (slice-to-bytes msg mlen)])
      (var [eb : BoundedBuf (bbuf-new 256 0)])
      (daemon-format-not-leader-json! core eb mb)
      (box-new (WireBuf (replace-field! eb buf (bytes-empty)))))))

(export-c (daemon_br_format_parse_error [h : (Ref DaemonCoreHandle)] [status : i32]) -> (Box WireBuf)
  (let ([st (if (< status 400) 400 status)])
    (let-view ([core (shared-deref (field h sh))])
      (let-view ([et (field (field core metrics) errors-total)])
        (atomic-fetch-add! et 1 #:order relaxed))
      (let ([reason (http-reason-phrase st)])
        (box-new (WireBuf (format-http-wire-error-raft core st (bytes-lit "HTTP_PARSE_ERROR") reason #f)))))))
