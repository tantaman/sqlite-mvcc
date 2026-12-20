#lang bedrock

;; 0-Unsafe C-ABI Export Bridge for `sqlite-mvccd` Protocol Kernel (`daemon/bridge.rkt`).
;;
;; Compiles with `--external-runtime --whole-program --emit-h build/daemon_proto.h
;; --audit build/daemon_proto.audit` -> `build/daemon_proto.o` and links directly
;; alongside `build/libsqlite_mvcc.a`.
;;
;; ZERO unsafe code, Z3-verified over every untrusted network byte, HTTP header,
;; chunked body, JSON payload, tagged value, Base64 blob, DB/branch name, and HMAC baton.

(require bedrock/std/vec
         "../sqlite/common/bytes.rkt"
         "baton.rkt"
         "http.rkt"
         "json.rkt")

;; ============================================================================
;; Safe Slice <-> Bytes Helpers
;; ============================================================================

(define-fn (slice-to-bytes [s : (Ref (Slice u8 len))] [len : u64]) -> Bytes
  (if (= len 0)
      (bytes-empty)
      (bytes-from-slice s len)))

(define-fn (copy-cstr-out [src : (Ref Bytes)]
                          [dst : (Mut (Slice u8 cap))] [cap : u64]) -> i64
  (let ([n (bytes-len src)])
    (when (> cap 0)
      (let ([take (if (< n (- cap 1)) n (- cap 1))])
        (loop ([i : u64 0]) #:invariant (<= i take)
          (when (< i take)
            (slice-set! dst i (bytes-get src i))
            (recur (+ i 1))))
        (slice-set! dst take (trunc u8 0))))
    (zext i64 n)))

(define-fn (copy-raw-out [src : (Ref Bytes)]
                         [dst : (Mut (Slice u8 cap))] [cap : u64]) -> i64
  (let ([n (bytes-len src)])
    (when (> cap 0)
      (let ([take (if (< n cap) n cap)])
        (loop ([i : u64 0]) #:invariant (<= i take)
          (when (< i take)
            (slice-set! dst i (bytes-get src i))
            (recur (+ i 1))))))
    (zext i64 n)))

;; ============================================================================
;; 1. Constant-Time Equality, Target Hash, Base64 & Signed Session Batons
;; ============================================================================

(export-c (daemon_ct_eq [a : (Ref (Slice u8 alen))] [alen : u64]
                        [b : (Ref (Slice u8 blen))] [blen : u64]) -> i32
  (if (daemon-ct-eq-slice a alen b blen) 1 0))

(export-c (daemon_target_hash [db : (Ref (Slice u8 dlen))] [dlen : u64]
                              [ref_kind : u8]
                              [ref : (Ref (Slice u8 rlen))] [rlen : u64]) -> u32
  (let ([bd (slice-to-bytes db dlen)]
        [br (slice-to-bytes ref rlen)])
    (daemon-target-hash bd ref_kind br)))

(export-c (daemon_b64_encode [src : (Ref (Slice u8 slen))] [slen : u64]
                             [dst : (Mut (Slice u8 cap))] [cap : u64]) -> i64
  (let* ([bs (slice-to-bytes src slen)]
         [enc (daemon-b64-encode bs)])
    (copy-cstr-out enc dst cap)))

(export-c (daemon_b64_decode [src : (Ref (Slice u8 slen))] [slen : u64]
                             [dst : (Mut (Slice u8 cap))] [cap : u64]) -> i64
  (let ([bs (slice-to-bytes src slen)])
    (handle
      (let ([dec (daemon-b64-decode bs)])
        (copy-raw-out dec dst cap))
      [(BadBase64) -1])))

(export-c (daemon_b64url_decode [src : (Ref (Slice u8 slen))] [slen : u64]
                                [dst : (Mut (Slice u8 cap))] [cap : u64]) -> i64
  (let ([bs (slice-to-bytes src slen)])
    (handle
      (let ([dec (daemon-b64url-decode bs)])
        (copy-cstr-out dec dst cap))
      [(BadBase64) -1])))

(export-c (daemon_hmac_sha256_verify [secret : (Ref (Slice u8 slen))] [slen : u64]
                                     [msg : (Ref (Slice u8 mlen))] [mlen : u64]
                                     [sig : (Ref (Slice u8 siglen))] [siglen : u64]) -> i32
  (let ([bs (slice-to-bytes secret slen)]
        [bm (slice-to-bytes msg mlen)]
        [bg (slice-to-bytes sig siglen)])
    (if (daemon-hmac-sha256-verify bs bm bg) 1 0)))

(export-c (daemon_baton_sign [secret : (Ref (Slice u8 slen))] [slen : u64]
                             [worker_id : u16] [flags : u8] [slot_id : u32]
                             [generation : u64] [seq : u64] [db_hash : u32]
                             [dst : (Mut (Slice u8 cap))] [cap : u64]) -> i64
  (let* ([sec (slice-to-bytes secret slen)]
         [info (BatonInfo worker_id flags 0 slot_id generation seq db_hash 0)]
         [tok (daemon-baton-sign sec info)])
    (copy-cstr-out tok dst cap)))

(export-c (daemon_baton_sign_node [secret : (Ref (Slice u8 slen))] [slen : u64]
                                  [worker_id : u16] [flags : u8] [slot_id : u32]
                                  [generation : u64] [seq : u64] [db_hash : u32]
                                  [node_id : u32]
                                  [dst : (Mut (Slice u8 cap))] [cap : u64]) -> i64
  (let* ([sec (slice-to-bytes secret slen)]
         [info (BatonInfo worker_id flags 0 slot_id generation seq db_hash node_id)]
         [tok (daemon-baton-sign sec info)])
    (copy-cstr-out tok dst cap)))

(export-c (daemon_baton_verify [secret : (Ref (Slice u8 slen))] [slen : u64]
                               [token : (Ref (Slice u8 tlen))] [tlen : u64]
                               [out_info : (Mut BatonInfo)]) -> i32
  (let ([sec (slice-to-bytes secret slen)]
        [tok (slice-to-bytes token tlen)])
    (handle
      (let ([info (daemon-baton-verify sec tok)])
        (mut-set! out_info info)
        1)
      [(BadBaton) 0])))

;; ============================================================================
;; 2. Incremental HTTP/1.1 Request Parser
;; ============================================================================

(export-c (daemon_http_req_new [max_hdr : u64] [max_body : u64]) -> (Box HttpReqParser)
  (box-new (http-req-new max_hdr max_body)))

(export-c (daemon_http_req_free [p : (Box HttpReqParser)]) -> Unit
  (let ([_drop p]) (void)))

(export-c (daemon_http_req_reset [p : (Mut HttpReqParser)]) -> Unit
  (http-req-reset! p))

(export-c (daemon_http_req_feed [p : (Mut HttpReqParser)]
                                [data : (Ref (Slice u8 n))] [n : u64]) -> i32
  (http-req-feed! p data n))

(export-c (daemon_http_req_consumed [p : (Ref HttpReqParser)]) -> u64
  (field p last-consumed))

(export-c (daemon_http_req_err_status [p : (Ref HttpReqParser)]) -> i32
  (field p err-status))

(export-c (daemon_http_req_method [p : (Ref HttpReqParser)]) -> i32
  (field p method))

(export-c (daemon_http_req_keep_alive [p : (Ref HttpReqParser)]) -> i32
  (field p keep-alive))

(export-c (daemon_http_req_consistency [p : (Ref HttpReqParser)]) -> i32
  (field p req-consistency))

(export-c (daemon_http_req_routing [p : (Ref HttpReqParser)]) -> i32
  (field p req-routing))

(export-c (daemon_http_req_hop [p : (Ref HttpReqParser)]) -> u64
  (field p req-hop))

(export-c (daemon_http_req_min_raft_index [p : (Ref HttpReqParser)]) -> u64
  (field p req-min-raft))

(export-c (daemon_http_req_target_copy [p : (Ref HttpReqParser)]
                                       [dst : (Mut (Slice u8 cap))] [cap : u64]) -> i64
  (copy-cstr-out (field p target) dst cap))

(export-c (daemon_http_req_bearer_copy [p : (Ref HttpReqParser)]
                                       [dst : (Mut (Slice u8 cap))] [cap : u64]) -> i64
  (let ([tok (http-req-extract-bearer (field p auth-header))])
    (copy-cstr-out tok dst cap)))

(export-c (daemon_http_req_body_len [p : (Ref HttpReqParser)]) -> u64
  (bytes-len (field p body)))

(export-c (daemon_http_req_body_copy [p : (Ref HttpReqParser)]
                                     [dst : (Mut (Slice u8 cap))] [cap : u64]) -> i64
  (copy-raw-out (field p body) dst cap))

;; ============================================================================
;; 3. Strict Route & DB Name Parser
;; ============================================================================

(export-c (daemon_valid_db_name [name : (Ref (Slice u8 nlen))] [nlen : u64]) -> i32
  (let ([bn (slice-to-bytes name nlen)])
    (if (daemon-valid-db-name? bn) 1 0)))

(export-c (daemon_route_parse [method : i32]
                              [target : (Ref (Slice u8 tlen))] [tlen : u64]) -> (Box DaemonRoute)
  (let ([bt (slice-to-bytes target tlen)])
    (box-new (daemon-parse-route method bt))))

(export-c (daemon_route_free [r : (Box DaemonRoute)]) -> Unit
  (let ([_drop r]) (void)))

(export-c (daemon_route_id [r : (Ref DaemonRoute)]) -> i32
  (field r route-id))

(export-c (daemon_route_ref_kind [r : (Ref DaemonRoute)]) -> i32
  (field r ref-kind))

(export-c (daemon_route_from_kind [r : (Ref DaemonRoute)]) -> i32
  (field r from-kind))

(export-c (daemon_route_to_kind [r : (Ref DaemonRoute)]) -> i32
  (field r to-kind))

(export-c (daemon_route_include_add_drop [r : (Ref DaemonRoute)]) -> i32
  (field r include-add-drop))

(export-c (daemon_route_has_grace_ms [r : (Ref DaemonRoute)]) -> i32
  (field r has-grace-ms))

(export-c (daemon_route_grace_ms [r : (Ref DaemonRoute)]) -> i64
  (field r grace-ms))

(export-c (daemon_route_ready_leader [r : (Ref DaemonRoute)]) -> i32
  (field r ready-leader))

(export-c (daemon_route_member_id [r : (Ref DaemonRoute)]) -> u64
  (field r member-id))

(export-c (daemon_route_db_copy [r : (Ref DaemonRoute)]
                                [dst : (Mut (Slice u8 cap))] [cap : u64]) -> i64
  (copy-cstr-out (field r db-name) dst cap))

(export-c (daemon_route_ref_copy [r : (Ref DaemonRoute)]
                                 [dst : (Mut (Slice u8 cap))] [cap : u64]) -> i64
  (copy-cstr-out (field r ref-name) dst cap))

(export-c (daemon_route_from_copy [r : (Ref DaemonRoute)]
                                  [dst : (Mut (Slice u8 cap))] [cap : u64]) -> i64
  (copy-cstr-out (field r from-name) dst cap))

(export-c (daemon_route_to_copy [r : (Ref DaemonRoute)]
                                [dst : (Mut (Slice u8 cap))] [cap : u64]) -> i64
  (copy-cstr-out (field r to-name) dst cap))

;; ============================================================================
;; 4. Pipeline & Execute JSON Parser
;; ============================================================================

(export-c (daemon_pipeline_parse [body : (Ref (Slice u8 blen))] [blen : u64]
                                 [is_execute : i32]) -> (Box ParsedPipeline)
  (let ([bb (slice-to-bytes body blen)])
    (box-new (if (!= is_execute 0)
                 (daemon-parse-execute-json bb)
                 (daemon-parse-pipeline-json bb)))))

(export-c (daemon_pipeline_free [p : (Box ParsedPipeline)]) -> Unit
  (let ([_drop p]) (void)))

(export-c (daemon_pipeline_ok [p : (Ref ParsedPipeline)]) -> i32
  (field p ok))

(export-c (daemon_pipeline_err_copy [p : (Ref ParsedPipeline)]
                                    [dst : (Mut (Slice u8 cap))] [cap : u64]) -> i64
  (copy-cstr-out (field p err-msg) dst cap))

(export-c (daemon_pipeline_has_baton [p : (Ref ParsedPipeline)]) -> i32
  (field p has-baton))

(export-c (daemon_pipeline_baton_copy [p : (Ref ParsedPipeline)]
                                      [dst : (Mut (Slice u8 cap))] [cap : u64]) -> i64
  (copy-cstr-out (field p baton) dst cap))

(export-c (daemon_pipeline_has_ref [p : (Ref ParsedPipeline)]) -> i32
  (field p has-ref))

(export-c (daemon_pipeline_ref_kind [p : (Ref ParsedPipeline)]) -> i32
  (field p ref-kind))

(export-c (daemon_pipeline_ref_copy [p : (Ref ParsedPipeline)]
                                    [dst : (Mut (Slice u8 cap))] [cap : u64]) -> i64
  (copy-cstr-out (field p ref-name) dst cap))

(export-c (daemon_pipeline_consistency [p : (Ref ParsedPipeline)]) -> i32
  (field p consistency))

(export-c (daemon_pipeline_min_raft_index [p : (Ref ParsedPipeline)]) -> u64
  (field p min-raft-index))

(export-c (daemon_pipeline_op_count [p : (Ref ParsedPipeline)]) -> u64
  (vec-len (field p ops)))

(export-c (daemon_pipeline_op_kind [p : (Ref ParsedPipeline)] [idx : u64]) -> i32
  (vec-with-ref #:types (DaemonOp i32) (field p ops) idx
    (lambda ([op : (Ref DaemonOp)]) (field op op-kind)) 0))

(export-c (daemon_pipeline_op_tx_mode [p : (Ref ParsedPipeline)] [idx : u64]) -> i32
  (vec-with-ref #:types (DaemonOp i32) (field p ops) idx
    (lambda ([op : (Ref DaemonOp)]) (field op tx-mode)) 1))

(export-c (daemon_pipeline_op_want_rows [p : (Ref ParsedPipeline)] [idx : u64]) -> i32
  (vec-with-ref #:types (DaemonOp i32) (field p ops) idx
    (lambda ([op : (Ref DaemonOp)]) (field op want-rows)) 1))

(export-c (daemon_pipeline_op_arg_start [p : (Ref ParsedPipeline)] [idx : u64]) -> u64
  (vec-with-ref #:types (DaemonOp u64) (field p ops) idx
    (lambda ([op : (Ref DaemonOp)]) (field op arg-start)) 0))

(export-c (daemon_pipeline_op_arg_count [p : (Ref ParsedPipeline)] [idx : u64]) -> u64
  (vec-with-ref #:types (DaemonOp u64) (field p ops) idx
    (lambda ([op : (Ref DaemonOp)]) (field op arg-count)) 0))

(export-c (daemon_pipeline_op_sql_copy [p : (Ref ParsedPipeline)] [idx : u64]
                                       [dst : (Mut (Slice u8 cap))] [cap : u64]) -> i64
  (vec-with-ref #:types (DaemonOp i64) (field p ops) idx
    (lambda ([op : (Ref DaemonOp)]) (copy-cstr-out (field op sql) dst cap)) 0))

(export-c (daemon_pipeline_arg_kind [p : (Ref ParsedPipeline)] [idx : u64]) -> i32
  (vec-with-ref #:types (DaemonArg i32) (field p args) idx
    (lambda ([a : (Ref DaemonArg)]) (field a kind)) 0))

(export-c (daemon_pipeline_arg_is_named [p : (Ref ParsedPipeline)] [idx : u64]) -> i32
  (vec-with-ref #:types (DaemonArg i32) (field p args) idx
    (lambda ([a : (Ref DaemonArg)]) (field a is-named)) 0))

(export-c (daemon_pipeline_arg_ival [p : (Ref ParsedPipeline)] [idx : u64]) -> i64
  (vec-with-ref #:types (DaemonArg i64) (field p args) idx
    (lambda ([a : (Ref DaemonArg)]) (field a ival)) 0))

(export-c (daemon_pipeline_arg_fval [p : (Ref ParsedPipeline)] [idx : u64]) -> f64
  (vec-with-ref #:types (DaemonArg f64) (field p args) idx
    (lambda ([a : (Ref DaemonArg)]) (field a fval)) 0.0))

(export-c (daemon_pipeline_arg_name_copy [p : (Ref ParsedPipeline)] [idx : u64]
                                         [dst : (Mut (Slice u8 cap))] [cap : u64]) -> i64
  (vec-with-ref #:types (DaemonArg i64) (field p args) idx
    (lambda ([a : (Ref DaemonArg)]) (copy-cstr-out (field a name) dst cap)) 0))

(export-c (daemon_pipeline_arg_data_len [p : (Ref ParsedPipeline)] [idx : u64]) -> u64
  (vec-with-ref #:types (DaemonArg u64) (field p args) idx
    (lambda ([a : (Ref DaemonArg)]) (bytes-len (field a data))) 0))

(export-c (daemon_pipeline_arg_data_copy [p : (Ref ParsedPipeline)] [idx : u64]
                                         [dst : (Mut (Slice u8 cap))] [cap : u64]) -> i64
  (vec-with-ref #:types (DaemonArg i64) (field p args) idx
    (lambda ([a : (Ref DaemonArg)]) (copy-raw-out (field a data) dst cap)) 0))

;; ============================================================================
;; 5. Admin JSON Request Parser
;; ============================================================================

(export-c (daemon_admin_parse [body : (Ref (Slice u8 blen))] [blen : u64]) -> (Box ParsedAdminReq)
  (let ([bb (slice-to-bytes body blen)])
    (box-new (daemon-parse-admin-json bb))))

(export-c (daemon_admin_free [a : (Box ParsedAdminReq)]) -> Unit
  (let ([_drop a]) (void)))

(export-c (daemon_admin_ok [a : (Ref ParsedAdminReq)]) -> i32
  (field a ok))

(export-c (daemon_admin_err_copy [a : (Ref ParsedAdminReq)]
                                 [dst : (Mut (Slice u8 cap))] [cap : u64]) -> i64
  (copy-cstr-out (field a err-msg) dst cap))

(export-c (daemon_admin_has_name [a : (Ref ParsedAdminReq)]) -> i32
  (field a has-name))

(export-c (daemon_admin_name_copy [a : (Ref ParsedAdminReq)]
                                  [dst : (Mut (Slice u8 cap))] [cap : u64]) -> i64
  (copy-cstr-out (field a name) dst cap))

(export-c (daemon_admin_has_from [a : (Ref ParsedAdminReq)]) -> i32
  (field a has-from))

(export-c (daemon_admin_from_kind [a : (Ref ParsedAdminReq)]) -> i32
  (field a from-kind))

(export-c (daemon_admin_from_copy [a : (Ref ParsedAdminReq)]
                                  [dst : (Mut (Slice u8 cap))] [cap : u64]) -> i64
  (copy-cstr-out (field a from-name) dst cap))

(export-c (daemon_admin_has_target [a : (Ref ParsedAdminReq)]) -> i32
  (field a has-target))

(export-c (daemon_admin_target_copy [a : (Ref ParsedAdminReq)]
                                    [dst : (Mut (Slice u8 cap))] [cap : u64]) -> i64
  (copy-cstr-out (field a target-name) dst cap))

(export-c (daemon_admin_force [a : (Ref ParsedAdminReq)]) -> i32
  (field a force))

(export-c (daemon_admin_has_grace_ms [a : (Ref ParsedAdminReq)]) -> i32
  (field a has-grace-ms))

(export-c (daemon_admin_grace_ms [a : (Ref ParsedAdminReq)]) -> i64
  (field a grace-ms))

;; ============================================================================
;; 5b. Cluster Member JSON Request Parser
;; ============================================================================

(export-c (daemon_member_parse [body : (Ref (Slice u8 blen))] [blen : u64]) -> (Box ParsedMemberReq)
  (let ([bb (slice-to-bytes body blen)])
    (box-new (daemon-parse-member-json bb))))

(export-c (daemon_member_free [m : (Box ParsedMemberReq)]) -> Unit
  (let ([_drop m]) (void)))

(export-c (daemon_member_ok [m : (Ref ParsedMemberReq)]) -> i32
  (field m ok))

(export-c (daemon_member_role [m : (Ref ParsedMemberReq)]) -> i32
  (field m role))

(export-c (daemon_member_node_id [m : (Ref ParsedMemberReq)]) -> u64
  (field m node-id))

(export-c (daemon_member_raft_addr_copy [m : (Ref ParsedMemberReq)]
                                        [dst : (Mut (Slice u8 cap))] [cap : u64]) -> i64
  (copy-cstr-out (field m raft-addr) dst cap))

(export-c (daemon_member_http_url_copy [m : (Ref ParsedMemberReq)]
                                       [dst : (Mut (Slice u8 cap))] [cap : u64]) -> i64
  (copy-cstr-out (field m http-url) dst cap))

(export-c (daemon_member_tls_pin_copy [m : (Ref ParsedMemberReq)]
                                      [dst : (Mut (Slice u8 cap))] [cap : u64]) -> i64
  (copy-cstr-out (field m tls-pin) dst cap))

(export-c (daemon_member_err_copy [m : (Ref ParsedMemberReq)]
                                  [dst : (Mut (Slice u8 cap))] [cap : u64]) -> i64
  (copy-cstr-out (field m err-msg) dst cap))

;; ============================================================================
;; 6. Safe JSON String Quoting & Tagged Value Formatting
;; ============================================================================

(export-c (daemon_json_quote [src : (Ref (Slice u8 slen))] [slen : u64]
                             [dst : (Mut (Slice u8 cap))] [cap : u64]) -> i64
  (let* ([bs (slice-to-bytes src slen)]
         [q (daemon-json-quote-bytes bs)])
    (copy-cstr-out q dst cap)))

(export-c (daemon_json_format_val [kind : i32] [ival : i64] [fval : f64]
                                  [data : (Ref (Slice u8 dlen))] [dlen : u64]
                                  [dst : (Mut (Slice u8 cap))] [cap : u64]) -> i64
  (let* ([bd (slice-to-bytes data dlen)]
         [q (daemon-json-format-tagged-val kind ival fval bd)])
    (copy-cstr-out q dst cap)))
