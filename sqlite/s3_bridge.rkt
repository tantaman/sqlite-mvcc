#lang bedrock

;; Separate C-ABI Entrypoint for S3 / Object-Storage Runtime (`sqlite/s3_bridge.rkt`).
;;
;; Compiled as a standalone `--external-runtime --whole-program` unit
;; (`build/s3_runtime.o` + `build/s3_runtime.h`) linked into `libsqlite_mvcc.{a,dylib}`
;; so `sqlite_core.o` and `sqlite_mvcc.wasm` stay completely free of S3 code.
;;
;; Exports:
;;   1. The 38 verified `bedrock_s3_*` protocol/SigV4/HTTP/URI/cache exports
;;      (moved out of `sqlite/core_bridge.rkt`)
;;   2. The `db_object_store_mem_*` simulated-latency in-memory object store API
;;   3. The `sqlite_obj_*` engine-facing async handle, single-flight, Tier-2 cache,
;;      shared client pool, sharded waiter/barrier registry, and timer APIs
;;
;; All business logic lives in 0-`unsafe` modules (`s3-crypto.rkt`, `s3-http.rkt`,
;; `s3-cache.rkt`, `s3-mem.rkt`, `s3-registry.rkt`, `s3-runtime.rkt`). This bridge
;; is the single audited FFI boundary connecting them to thin POSIX/poll/libcurl
;; C shims in `sqlite/s3_store.c`.

(require bedrock/unsafe
         bedrock/std/vec
         "common/bytes.rkt"
         "s3/s3-crypto.rkt"
         "s3/s3-http.rkt"
         "s3/s3-cache.rkt"
         "s3/s3-mem.rkt"
         "s3/s3-registry.rkt"
         "s3/s3-runtime.rkt")

;; ============================================================================
;; Thin C OS/Transport Shim Imports (`sqlite/s3_store.c`)
;; ============================================================================

(import-c (s3_os_mono_ns) -> u64)
(import-c (s3_os_csprng_u64) -> u64)
(import-c (s3_os_mem_ops_ptr) -> u64)
(import-c (s3_os_spawn_mem_timer [mem_id : u64]) -> u64)
(import-c (s3_os_join_thread [th : u64]) -> Unit)
(import-c (s3_os_mem_install_atexit) -> Unit)
(import-c (s3_os_invoke_complete_cb [cb_fn : u64] [cb_ctx : u64] [status : i32]
                                    [data : (Ptr u8)] [dlen : u64]
                                    [etag : (Ptr u8)] [elen : u64]) -> Unit)
(import-c (s3_os_invoke_wake_cb [cb_fn : u64] [cb_ctx : u64] [req_id : u64] [status : i64]) -> Unit)
(import-c (s3_os_spawn_obj_timer) -> u64)

(import-c (s3_os_create_s3_client
            [is_https : i32] [path_style : i32] [port : i32]
            [host : (Ptr u8)] [host_len : u64]
            [host_hdr : (Ptr u8)] [host_hdr_len : u64]
            [base_path : (Ptr u8)] [base_path_len : u64]
            [bucket : (Ptr u8)] [bucket_len : u64]
            [region : (Ptr u8)] [region_len : u64]
            [ak : (Ptr u8)] [ak_len : u64]
            [sk : (Ptr u8)] [sk_len : u64]
            [st : (Ptr u8)] [st_len : u64]
            [out_ops : (Mut u64)] [out_ctx : (Mut u64)]) -> i32)
(import-c (s3_os_create_gcs_client
            [is_https : i32] [port : i32] [force_curl : i32] [gcs_flags : i32]
            [host : (Ptr u8)] [host_len : u64]
            [host_hdr : (Ptr u8)] [host_hdr_len : u64]
            [base_path : (Ptr u8)] [base_path_len : u64]
            [bucket : (Ptr u8)] [bucket_len : u64]
            [region : (Ptr u8)] [region_len : u64]
            [ak : (Ptr u8)] [ak_len : u64]
            [sk : (Ptr u8)] [sk_len : u64]
            [gcs_auth : (Ptr u8)] [gcs_auth_len : u64]
            [gcs_tok : (Ptr u8)] [gcs_tok_len : u64]
            [gcs_tf : (Ptr u8)] [gcs_tf_len : u64]
            [gcs_proj : (Ptr u8)] [gcs_proj_len : u64]
            [gcs_adc : (Ptr u8)] [gcs_adc_len : u64]
            [gcs_meta : (Ptr u8)] [gcs_meta_len : u64]
            [out_ops : (Mut u64)] [out_ctx : (Mut u64)]) -> i32)
(import-c (s3_os_destroy_backend_client [ops : u64] [ctx : u64]) -> Unit)
(import-c (s3_os_validate_vtable [ops : u64]) -> i32)
(import-c (s3_os_vtable_has_remote_readers [ops : u64]) -> i32)

(import-c (s3_os_vtable_get_range [ops : u64] [ops_ctx : u64]
                                  [key : (Ptr u8)] [klen : u64]
                                  [off : u64] [len : u64] [req_id : u64]) -> i32)
(import-c (s3_os_vtable_get_head [ops : u64] [ops_ctx : u64]
                                 [key : (Ptr u8)] [klen : u64]
                                 [has_inm : i32] [inm : (Ptr u8)] [ilen : u64]
                                 [req_id : u64]) -> i32)
(import-c (s3_os_vtable_put_cas [ops : u64] [ops_ctx : u64]
                                [key : (Ptr u8)] [klen : u64]
                                [has_im : i32] [im : (Ptr u8)] [ilen : u64]
                                [data : (Ptr u8)] [dlen : u64] [req_id : u64]) -> i32)
(import-c (s3_os_vtable_delete [ops : u64] [ops_ctx : u64]
                               [key : (Ptr u8)] [klen : u64] [req_id : u64]) -> i32)

(import-c (s3_os_getenv [name : (Ptr u8)] [nlen : u64] [out : (Ptr u8)] [cap : u64]) -> u64)
(import-c (s3_os_mkdir_p [path : (Ptr u8)] [plen : u64]) -> i32)
(import-c (s3_os_disk_read [path : (Ptr u8)] [plen : u64] [max_len : u64]
                           [out_buf : (Mut (Ptr u8))] [out_len : (Mut u64)]) -> i32)
(import-c (s3_os_free_buf [p : (Ptr u8)]) -> Unit)
(import-c (s3_os_disk_write_atomic [dir : (Ptr u8)] [dlen : u64]
                                   [fname : (Ptr u8)] [flen : u64]
                                   [data : (Ptr u8)] [n : u64]) -> i32)
(import-c (s3_os_disk_unlink [path : (Ptr u8)] [plen : u64]) -> Unit)
(import-c (s3_os_disk_unlink_prefix [dir : (Ptr u8)] [dlen : u64]
                                    [pref : (Ptr u8)] [plen : u64]) -> Unit)
(import-c (s3_os_disk_scan_open [dir : (Ptr u8)] [dlen : u64]) -> u64)
(import-c (s3_os_disk_scan_count [sh : u64]) -> u64)
(import-c (s3_os_disk_scan_item [sh : u64] [idx : u64]
                                [out_name : (Ptr u8)] [cap : u64]
                                [out_size : (Mut u64)]) -> u64)
(import-c (s3_os_disk_scan_close [sh : u64]) -> Unit)

;; ============================================================================
;; Pointer/Slice & Effect Handler Helpers
;; ============================================================================

(define-fn (copy-bytes-cstr-trunc! [src : (Ref Bytes)]
                                   [dst : (Mut (Slice u8 cap))] [cap : u64]) -> u64
  (when (= cap 0) (return 0))
  (bytes-with-slice src
    (lambda ([s : (Ref (Slice u8 slen))] [slen : u64])
      (let* ([max-copy (- cap 1)]
             [n (if (< slen max-copy) slen max-copy)])
        (loop ([i : u64 0]) #:invariant (<= i n)
          (when (< i n)
            (slice-set! dst i (slice-ref s i))
            (recur (+ i 1))))
        (slice-set! dst n 0)
        n))))

(define-fn (br-invoke-complete-cb! [cb-fn : u64] [cb-ctx : u64] [status : i32]
                                   [data : (Ref (Slice u8 dlen))] [dlen : u64]
                                   [etag : (Ref (Slice u8 elen))] [elen : u64]) -> Unit
  (unsafe
    (s3_os_invoke_complete_cb cb-fn cb-ctx status
                              (if (> dlen 0) (slice-as-ptr data) (null-ptr u8)) dlen
                              (if (> elen 0) (slice-as-ptr etag) (null-ptr u8)) elen)))

(define-fn (br-create-backend-client! [key : (Ref S3ClientKey)]
                                      [out-ops : (Mut u64)]
                                      [out-ctx : (Mut u64)]) -> bool
  (unsafe
    (with-view ([h key -> host]
                [hh key -> host-hdr]
                [bp key -> base-path]
                [bk key -> bucket]
                [rg key -> region]
                [ak key -> access-key]
                [sk key -> secret-key]
                [st key -> session-token])
      (let-view ([(hs hl)   (bytes-slice h)]
                 [(hhs hhl) (bytes-slice hh)]
                 [(bps bpl) (bytes-slice bp)]
                 [(bks bkl) (bytes-slice bk)]
                 [(rgs rgl) (bytes-slice rg)]
                 [(aks akl) (bytes-slice ak)]
                 [(sks skl) (bytes-slice sk)]
                 [(sts stl) (bytes-slice st)])
        (if (= (field key scheme) URI_SCHEME_GCS)
            (with-view ([g  key -> gcs]
                        [ga g -> auth-mode]
                        [gt g -> bearer-token]
                        [gf g -> token-file]
                        [gp g -> user-project]
                        [gd g -> adc-path]
                        [gm g -> meta-host])
              (let-view ([(gas gal) (bytes-slice ga)]
                         [(gts gtl) (bytes-slice gt)]
                         [(gfs gfl) (bytes-slice gf)]
                         [(gps gpl) (bytes-slice gp)]
                         [(gds gdl) (bytes-slice gd)]
                         [(gms gml) (bytes-slice gm)])
                (= (s3_os_create_gcs_client
                     (field key is-https) (field key port) (field key force-curl) (field g gcs-flags)
                     (slice-as-ptr hs) hl
                     (slice-as-ptr hhs) hhl
                     (slice-as-ptr bps) bpl
                     (slice-as-ptr bks) bkl
                     (slice-as-ptr rgs) rgl
                     (slice-as-ptr aks) akl
                     (slice-as-ptr sks) skl
                     (slice-as-ptr gas) gal
                     (slice-as-ptr gts) gtl
                     (slice-as-ptr gfs) gfl
                     (slice-as-ptr gps) gpl
                     (slice-as-ptr gds) gdl
                     (slice-as-ptr gms) gml
                     out-ops out-ctx)
                   0)))
            (= (s3_os_create_s3_client
                 (field key is-https) (field key path-style) (field key port)
                 (slice-as-ptr hs) hl
                 (slice-as-ptr hhs) hhl
                 (slice-as-ptr bps) bpl
                 (slice-as-ptr bks) bkl
                 (slice-as-ptr rgs) rgl
                 (slice-as-ptr aks) akl
                 (slice-as-ptr sks) skl
                 (slice-as-ptr sts) stl
                 out-ops out-ctx)
               0))))))

(define-fn (br-getenv! [name : (Ref (Slice u8 nlen))] [nlen : u64] [out : (Mut Bytes)]) -> bool
  (var [buf : (Array u8 4096) (array-repeat (trunc u8 0) 4096)])
  (let ([got (unsafe
               (let-view #:mut ([bs (array-slice buf)])
                 (s3_os_getenv (slice-as-ptr name) nlen (slice-as-ptr bs) 4096)))])
    (if (and (> got 0) (<= got 4096))
        (begin
          (let-view ([bs (array-slice buf)])
            (let-view ([sub (sub-slice bs 0 got)])
              (bytes-append-slice! out sub got)))
          #t)
        #f)))

(define-fn (br-disk-read! [path : (Ref (Slice u8 plen))] [plen : u64]
                          [max-len : u64] [out : (Mut Bytes)]) -> bool
  (var [raw-p : (Ptr u8) (unsafe (null-ptr u8))])
  (var [raw-n : u64 0])
  (let ([ok (unsafe (s3_os_disk_read (slice-as-ptr path) plen max-len raw-p raw-n))])
    (when (or (= ok 0) (unsafe (ptr-null? raw-p)) (= raw-n 0))
      (unless (unsafe (ptr-null? raw-p))
        (s3_os_free_buf raw-p))
      (return #f))
    (unsafe
      (let* ([n raw-n]
             [sl (slice-from-raw-parts raw-p n)])
        (mut-set! out (bytes-from-slice sl n)))
      (s3_os_free_buf raw-p))
    #t))

(define-fn (br-disk-scan! [dir : (Ref (Slice u8 dlen))] [dlen : u64]
                          [out-names : (Mut (Vec Bytes))]
                          [out-sizes : (Mut (Vec u64))]) -> Unit
  (let ([sh (unsafe (s3_os_disk_scan_open (slice-as-ptr dir) dlen))])
    (when (= sh 0) (return (void)))
    (let ([cnt (s3_os_disk_scan_count sh)])
      (var [nbuf : (Array u8 256) (array-repeat (trunc u8 0) 256)])
      (loop ([i : u64 0]) #:invariant (<= i cnt)
        (when (< i cnt)
          (var [sz : u64 0])
          (let ([nlen (unsafe
                        (let-view #:mut ([ns (array-slice nbuf)])
                          (s3_os_disk_scan_item sh i (slice-as-ptr ns) 256 sz)))])
            (when (and (> nlen 0) (<= nlen 256))
              (let ([nm (let-view ([ns (array-slice nbuf)])
                          (let-view ([sub (sub-slice ns 0 nlen)])
                            (bytes-from-slice sub nlen)))])
                (vec-push! out-names nm)
                (vec-push! out-sizes sz))))
          (recur (+ i 1)))))
    (s3_os_disk_scan_close sh)))

;; ============================================================================
;; 1. S3 Protocol, SigV4, HTTP/1.1 Parser, URI Parser & Cache Exports (38 fns)
;; ============================================================================

(export-c (bedrock_s3_canonical_uri
            [base_path  : (Ref (Slice u8 bplen))] [bplen : u64]
            [bucket     : (Ref (Slice u8 bklen))] [bklen : u64]
            [path_style : i32]
            [key        : (Ref (Slice u8 klen))]  [klen  : u64]
            [out        : (Mut (Slice u8 ocap))]  [ocap  : u64]
            [out_len    : (Mut u64)]) -> i32
  (let* ([u (s3-build-canonical-uri-bytes base_path bplen bucket bklen (!= path_style 0) key klen)]
         [n (bytes-len u)])
    (if (or (= ocap 0) (> n (- ocap 1)))
        (begin
          (mut-set! out_len n)
          -1)
        (let ([written (copy-bytes-cstr-trunc! u out ocap)])
          (mut-set! out_len written)
          0))))

(export-c (bedrock_s3_sigv4_sign
            [method          : (Ref (Slice u8 mlen))]   [mlen   : u64]
            [canonical_uri   : (Ref (Slice u8 ulen))]   [ulen   : u64]
            [canonical_query : (Ref (Slice u8 qlen))]   [qlen   : u64]
            [host_hdr        : (Ref (Slice u8 hlen))]   [hlen   : u64]
            [region          : (Ref (Slice u8 rlen))]   [rlen   : u64]
            [access_key      : (Ref (Slice u8 aklen))]  [aklen  : u64]
            [secret_key      : (Ref (Slice u8 sklen))]  [sklen  : u64]
            [session_token   : (Ref (Slice u8 stlen))]  [stlen  : u64]
            [range_hdr       : (Ref (Slice u8 rglen))]  [rglen  : u64]
            [if_match        : (Ref (Slice u8 imlen))]  [imlen  : u64]
            [if_none_match   : (Ref (Slice u8 inmlen))] [inmlen : u64]
            [body            : (Ref (Slice u8 blen))]   [blen   : u64]
            [amz_date        : (Ref (Slice u8 dlen))]   [dlen   : u64]
            [out_payload_hex : (Mut (Slice u8 phcap))]  [phcap  : u64]
            [out_auth        : (Mut (Slice u8 acap))]   [acap   : u64]) -> i32
  (s3-sigv4-sign-into!
    method mlen canonical_uri ulen canonical_query qlen host_hdr hlen
    region rlen access_key aklen secret_key sklen session_token stlen
    range_hdr rglen if_match imlen if_none_match inmlen body blen
    amz_date dlen out_payload_hex phcap out_auth acap))

(export-c (bedrock_gcs_goog4_sign
            [method          : (Ref (Slice u8 mlen))]   [mlen   : u64]
            [canonical_uri   : (Ref (Slice u8 ulen))]   [ulen   : u64]
            [canonical_query : (Ref (Slice u8 qlen))]   [qlen   : u64]
            [host_hdr        : (Ref (Slice u8 hlen))]   [hlen   : u64]
            [region          : (Ref (Slice u8 rlen))]   [rlen   : u64]
            [access_key      : (Ref (Slice u8 aklen))]  [aklen  : u64]
            [secret_key      : (Ref (Slice u8 sklen))]  [sklen  : u64]
            [range_hdr       : (Ref (Slice u8 rglen))]  [rglen  : u64]
            [if_none_match   : (Ref (Slice u8 inmlen))] [inmlen : u64]
            [goog_gen_match  : (Ref (Slice u8 gmlen))]  [gmlen  : u64]
            [goog_user_proj  : (Ref (Slice u8 uplen))]  [uplen  : u64]
            [body            : (Ref (Slice u8 blen))]   [blen   : u64]
            [goog_date       : (Ref (Slice u8 dlen))]   [dlen   : u64]
            [out_payload_hex : (Mut (Slice u8 phcap))]  [phcap  : u64]
            [out_auth        : (Mut (Slice u8 acap))]   [acap   : u64]) -> i32
  (s3-goog4-sign-into!
    method mlen canonical_uri ulen canonical_query qlen host_hdr hlen
    region rlen access_key aklen secret_key sklen
    range_hdr rglen if_none_match inmlen goog_gen_match gmlen goog_user_proj uplen
    body blen goog_date dlen out_payload_hex phcap out_auth acap))

(export-c (bedrock_s3_http_resp_new) -> (Box S3HttpRespParser)
  (box-new (s3-http-resp-new)))

(export-c (bedrock_s3_http_resp_free [p : (Box S3HttpRespParser)]) -> Unit
  (void))

(export-c (bedrock_s3_http_resp_reset [p : (Mut S3HttpRespParser)]) -> Unit
  (s3-http-resp-reset! p))

(export-c (bedrock_s3_http_resp_feed [p : (Mut S3HttpRespParser)]
                                     [data : (Ref (Slice u8 len))] [len : u64]) -> i32
  (s3-http-resp-feed! p data len))

(export-c (bedrock_s3_http_resp_status [p : (Ref S3HttpRespParser)]) -> i64
  (s3-http-resp-status p))

(export-c (bedrock_s3_http_resp_conn_close [p : (Ref S3HttpRespParser)]) -> i32
  (s3-http-resp-conn-close p))

(export-c (bedrock_s3_http_resp_body_len [p : (Ref S3HttpRespParser)]) -> u64
  (s3-http-resp-body-len p))

(export-c (bedrock_s3_http_resp_copy_body [p : (Ref S3HttpRespParser)]
                                          [dst : (Mut (Slice u8 cap))] [cap : u64]) -> u64
  (s3-http-resp-copy-body p dst cap))

(export-c (bedrock_s3_http_resp_etag_len [p : (Ref S3HttpRespParser)]) -> u64
  (s3-http-resp-etag-len p))

(export-c (bedrock_s3_http_resp_copy_etag [p : (Ref S3HttpRespParser)]
                                          [dst : (Mut (Slice u8 cap))] [cap : u64]) -> u64
  (s3-http-resp-copy-etag p dst cap))

(export-c (bedrock_s3_http_resp_goog_gen_len [p : (Ref S3HttpRespParser)]) -> u64
  (s3-http-resp-goog-gen-len p))

(export-c (bedrock_s3_http_resp_copy_goog_gen [p : (Ref S3HttpRespParser)]
                                              [dst : (Mut (Slice u8 cap))] [cap : u64]) -> u64
  (s3-http-resp-copy-goog-gen p dst cap))

(export-c (bedrock_s3_http_resp_is_pristine [p : (Ref S3HttpRespParser)]) -> i32
  (s3-http-resp-is-pristine p))

(export-c (bedrock_s3_http_resp_eof_complete [p : (Ref S3HttpRespParser)]) -> i32
  (s3-http-resp-eof-complete p))

(export-c (bedrock_s3_http_resp_retry_after_ms [p : (Ref S3HttpRespParser)]) -> u64
  (s3-http-resp-retry-after-ms p))

(export-c (bedrock_s3_parse_endpoint_url
            [url           : (Ref (Slice u8 len))]    [len      : u64]
            [out_is_https  : (Mut i32)]
            [out_host      : (Mut (Slice u8 hcap))]   [hcap     : u64]
            [out_port      : (Mut i32)]
            [out_base_path : (Mut (Slice u8 bpcap))]  [bpcap    : u64]) -> i32
  (let ([ep (s3-parse-endpoint-url url len)])
    (if (= (field ep ok) 0)
        -1
        (let ([hlen (with-view ([hb (field ep host)]) (bytes-len hb))]
              [blen (with-view ([bb (field ep base-path)]) (bytes-len bb))])
          (if (or (= hcap 0) (>= hlen hcap) (= bpcap 0) (>= blen bpcap))
              -1
              (begin
                (mut-set! out_is_https (field ep is-https))
                (mut-set! out_port (field ep port))
                (with-view ([hb (field ep host)])
                  (copy-bytes-cstr-trunc! hb out_host hcap))
                (with-view ([bb (field ep base-path)])
                  (copy-bytes-cstr-trunc! bb out_base_path bpcap))
                0))))))

(export-c (bedrock_s3_parse_uri_sync_policy
            [uri              : (Ref (Slice u8 len))] [len : u64]
            [out_sync_ms      : (Mut u32)]
            [out_max_stale_ms : (Mut u32)]) -> Unit
  (let ([sp (s3-parse-uri-sync-policy uri len)])
    (mut-set! out_sync_ms (field sp sync-ms))
    (mut-set! out_max_stale_ms (field sp max-stale-ms))))

(export-c (bedrock_s3_parse_uri_commit_policy
            [uri                   : (Ref (Slice u8 len))] [len : u64]
            [out_linger_ms         : (Mut u32)]
            [out_flush_ms          : (Mut u32)]
            [out_flush_max_commits : (Mut u32)]) -> Unit
  (let ([cp (s3-parse-uri-commit-policy uri len)])
    (mut-set! out_linger_ms (field cp linger-ms))
    (mut-set! out_flush_ms (field cp flush-ms))
    (mut-set! out_flush_max_commits (field cp flush-max-commits))))

(export-c (bedrock_s3_uri_parse [uri : (Ref (Slice u8 len))] [len : u64]) -> (Box S3UriParsed)
  (box-new (s3-parse-open-uri uri len)))

(export-c (bedrock_s3_uri_free [u : (Box S3UriParsed)]) -> Unit
  (void))

(export-c (bedrock_s3_uri_ok [u : (Ref S3UriParsed)]) -> i32
  (field u ok))

(export-c (bedrock_s3_uri_is_mem [u : (Ref S3UriParsed)]) -> i32
  (field u is-mem))

(export-c (bedrock_s3_uri_scheme [u : (Ref S3UriParsed)]) -> i32
  (field u scheme))

(export-c (bedrock_s3_uri_copy_field [u : (Ref S3UriParsed)] [field_id : i32]
                                     [dst : (Mut (Slice u8 cap))] [cap : u64]) -> u64
  (cond
    [(= field_id 0)  (with-view ([b (field u bucket)])        (copy-bytes-cstr-trunc! b dst cap))]
    [(= field_id 1)  (with-view ([b (field u prefix)])        (copy-bytes-cstr-trunc! b dst cap))]
    [(= field_id 2)  (with-view ([b (field u endpoint)])      (copy-bytes-cstr-trunc! b dst cap))]
    [(= field_id 3)  (with-view ([b (field u region)])        (copy-bytes-cstr-trunc! b dst cap))]
    [(= field_id 4)  (with-view ([b (field u access-key)])    (copy-bytes-cstr-trunc! b dst cap))]
    [(= field_id 5)  (with-view ([b (field u secret-key)])    (copy-bytes-cstr-trunc! b dst cap))]
    [(= field_id 6)  (with-view ([b (field u session-token)]) (copy-bytes-cstr-trunc! b dst cap))]
    [(= field_id 7)  (with-view ([b (field u cache-dir)])     (copy-bytes-cstr-trunc! b dst cap))]
    [(= field_id 8)  (with-view ([b (field u branch)])        (copy-bytes-cstr-trunc! b dst cap))]
    [(= field_id 9)  (with-view ([b (field u snapshot)])      (copy-bytes-cstr-trunc! b dst cap))]
    [(= field_id 10) (with-view ([b (field u auth)])          (copy-bytes-cstr-trunc! b dst cap))]
    [(= field_id 11) (with-view ([b (field u bearer-token)])  (copy-bytes-cstr-trunc! b dst cap))]
    [(= field_id 12) (with-view ([b (field u token-file)])    (copy-bytes-cstr-trunc! b dst cap))]
    [(= field_id 13) (with-view ([b (field u user-project)])  (copy-bytes-cstr-trunc! b dst cap))]
    [else
     (when (> cap 0) (slice-set! dst 0 0))
     0]))

(export-c (bedrock_s3_uri_numbers [u : (Ref S3UriParsed)]
                                  [out_cache_mb    : (Mut u64)]
                                  [out_chunk_pages : (Mut u64)]
                                  [out_ps_set      : (Mut i32)]
                                  [out_ps          : (Mut i32)]
                                  [out_has_lat     : (Mut i32)]
                                  [out_lat_us      : (Mut u64)]) -> Unit
  (mut-set! out_cache_mb (field u cache-mb))
  (mut-set! out_chunk_pages (field u chunk-pages))
  (mut-set! out_ps_set (field u path-style-set))
  (mut-set! out_ps (field u path-style))
  (mut-set! out_has_lat (field u has-latency))
  (mut-set! out_lat_us (field u latency-us)))

(export-c (bedrock_s3_cache_new [chunk_pages : u64] [disk_budget_bytes : u64]) -> (Box S3StoreCache)
  (box-new (s3-cache-new chunk_pages disk_budget_bytes)))

(export-c (bedrock_s3_cache_free [c : (Box S3StoreCache)]) -> Unit
  (void))

(export-c (bedrock_s3_cache_ring_contains [c : (Ref S3StoreCache)]
                                          [seg_id : u64] [chunk_idx : u64]) -> i32
  (if (s3-cache-ring-contains? c seg_id chunk_idx) 1 0))

(export-c (bedrock_s3_cache_ring_get_page [c : (Mut S3StoreCache)]
                                          [seg_id : u64] [chunk_idx : u64]
                                          [chunk_start_page : u64] [page_idx : u64]
                                          [out_buf : (Mut (Slice u8 ocap))] [ocap : u64]) -> i64
  (s3-cache-ring-get-page! c seg_id chunk_idx chunk_start_page page_idx out_buf ocap))

(export-c (bedrock_s3_cache_ring_put [c : (Mut S3StoreCache)]
                                     [seg_id : u64] [chunk_idx : u64]
                                     [data : (Ref (Slice u8 dlen))] [dlen : u64]) -> Unit
  (s3-cache-ring-put! c seg_id chunk_idx data dlen))

(export-c (bedrock_s3_cache_ring_evict_seg [c : (Mut S3StoreCache)] [seg_id : u64]) -> Unit
  (s3-cache-ring-evict-seg! c seg_id))

(export-c (bedrock_s3_cache_sf_find [c : (Ref S3StoreCache)]
                                    [seg_id : u64] [chunk_idx : u64]) -> u64
  (s3-cache-sf-find c seg_id chunk_idx))

(export-c (bedrock_s3_cache_sf_insert [c : (Mut S3StoreCache)]
                                      [seg_id : u64] [chunk_idx : u64]
                                      [req_tag : u64]) -> Unit
  (s3-cache-sf-insert! c seg_id chunk_idx req_tag))

(export-c (bedrock_s3_cache_sf_remove_if [c : (Mut S3StoreCache)]
                                         [seg_id : u64] [chunk_idx : u64]
                                         [expected_tag : u64]) -> Unit
  (s3-cache-sf-remove-if! c seg_id chunk_idx expected_tag))

(export-c (bedrock_s3_cache_disk_touch [c : (Mut S3StoreCache)]
                                       [fname : (Ref (Slice u8 flen))] [flen : u64]) -> Unit
  (s3-cache-disk-touch! c fname flen))

(export-c (bedrock_s3_cache_disk_record_and_evict [c : (Mut S3StoreCache)]
                                                  [fname : (Ref (Slice u8 flen))] [flen : u64]
                                                  [size : u64]) -> u64
  (s3-cache-disk-record-and-evict! c fname flen size))

(export-c (bedrock_s3_cache_disk_pop_evicted [c : (Mut S3StoreCache)]
                                             [dst : (Mut (Slice u8 cap))] [cap : u64]) -> u64
  (s3-cache-disk-pop-evicted! c dst cap))

(export-c (bedrock_s3_cache_ra_note_eof [c : (Mut S3StoreCache)]
                                        [seg_id : u64] [max_chunk : u64]) -> Unit
  (s3-cache-ra-note-eof! c seg_id max_chunk))

(export-c (bedrock_s3_cache_ra_plan [c : (Mut S3StoreCache)]
                                    [seg_id : u64] [chunk_idx : u64]
                                    [in_flight_ops : u64]
                                    [out_chunks : (Mut (Slice u64 cap))] [cap : u64]) -> u64
  (s3-cache-ra-plan! c seg_id chunk_idx in_flight_ops out_chunks cap))

;; ============================================================================
;; 2. Simulated-Latency In-Memory Object Store Exports (`db_object_store_mem_*`)
;; ============================================================================

(export-c (db_object_store_mem_create [latency_us : u64] [out_ops : (Ptr u64)]) -> (Ptr u8)
  (let ([id (s3-mem-create! latency_us)])
    (when (= id 0) (return (unsafe (null-ptr u8))))
    (unsafe
      (unless (ptr-null? out_ops)
        (ptr-write! out_ops (s3_os_mem_ops_ptr)))
      (int-to-ptr u8 id))))

(export-c (db_object_store_mem_retain [mem_ctx : (Ptr u8)]) -> Unit
  (let ([id (unsafe (ptr-to-int mem_ctx))])
    (s3-mem-retain! id)))

(export-c (db_object_store_mem_destroy [mem_ctx : (Ptr u8)]) -> Unit
  (let ([id (unsafe (ptr-to-int mem_ctx))])
    (handle
      (s3-mem-destroy! id)
      [(MemJoinThread th) (s3_os_join_thread th)])))

(export-c (db_object_store_mem_set_latency [mem_ctx : (Ptr u8)] [latency_us : u64]) -> Unit
  (let ([id (unsafe (ptr-to-int mem_ctx))])
    (s3-mem-set-latency! id latency_us)))

(export-c (db_object_store_mem_inject_fail_next [mem_ctx : (Ptr u8)] [fail_after : i64]) -> Unit
  (let ([id (unsafe (ptr-to-int mem_ctx))])
    (s3-mem-inject-fail-next! id fail_after)))

(export-c (db_object_store_mem_get_stats [mem_ctx : (Ptr u8)] [out : (Ptr MemStats)]) -> Unit
  (unsafe
    (when (ptr-null? out) (return (void)))
    (let ([id (ptr-to-int mem_ctx)])
      (ptr-write! out (s3-mem-get-stats id)))))

(export-c (s3_br_mem_get_range [mem_ctx : (Ptr u8)]
                               [key : (Ptr u8)] [klen : u64]
                               [offset : u64] [length : u64]
                               [cb_fn : u64] [cb_ctx : u64]) -> i32
  (when (unsafe (ptr-null? key)) (return S3_OBJ_ERR))
  (let ([id (unsafe (ptr-to-int mem_ctx))])
    (var [dummy : u8 0])
    (unsafe
      (let ([ks (slice-from-raw-parts (if (> klen 0) key (mut-as-ptr dummy)) klen)])
        (handle
          (s3-mem-submit-get-range! id ks klen offset length cb_fn cb_ctx)
          [(MemMonoNs) (s3_os_mono_ns)]
          [(MemSpawnTimer mid) (s3_os_spawn_mem_timer mid)]
          [(MemInvokeCb cf cc st d dl e el) (br-invoke-complete-cb! cf cc st d dl e el)])))))

(export-c (s3_br_mem_get_head [mem_ctx : (Ptr u8)]
                              [key : (Ptr u8)] [klen : u64]
                              [inm : (Ptr u8)] [ilen : u64]
                              [cb_fn : u64] [cb_ctx : u64]) -> i32
  (when (unsafe (ptr-null? key)) (return S3_OBJ_ERR))
  (let* ([id (unsafe (ptr-to-int mem_ctx))]
         [has-inm (and (not (unsafe (ptr-null? inm))) (> ilen 0))]
         [il (if has-inm ilen 0)])
    (var [dummy : u8 0])
    (unsafe
      (let ([ks (slice-from-raw-parts (if (> klen 0) key (mut-as-ptr dummy)) klen)]
            [is (slice-from-raw-parts (if has-inm inm (mut-as-ptr dummy)) il)])
        (handle
          (s3-mem-submit-get-head! id ks klen has-inm is il cb_fn cb_ctx)
          [(MemMonoNs) (s3_os_mono_ns)]
          [(MemSpawnTimer mid) (s3_os_spawn_mem_timer mid)]
          [(MemInvokeCb cf cc st d dl e el) (br-invoke-complete-cb! cf cc st d dl e el)])))))

(export-c (s3_br_mem_put [mem_ctx : (Ptr u8)]
                         [key : (Ptr u8)] [klen : u64]
                         [data : (Ptr u8)] [dlen : u64]
                         [cb_fn : u64] [cb_ctx : u64]) -> i32
  (when (or (unsafe (ptr-null? key)) (and (> dlen 0) (unsafe (ptr-null? data))))
    (return S3_OBJ_ERR))
  (let ([id (unsafe (ptr-to-int mem_ctx))])
    (var [dummy : u8 0])
    (unsafe
      (let ([ks (slice-from-raw-parts (if (> klen 0) key (mut-as-ptr dummy)) klen)]
            [ds (slice-from-raw-parts (if (> dlen 0) data (mut-as-ptr dummy)) dlen)])
        (handle
          (s3-mem-submit-put! id ks klen ds dlen cb_fn cb_ctx)
          [(MemMonoNs) (s3_os_mono_ns)]
          [(MemSpawnTimer mid) (s3_os_spawn_mem_timer mid)]
          [(MemInvokeCb cf cc st d dl e el) (br-invoke-complete-cb! cf cc st d dl e el)])))))

(export-c (s3_br_mem_put_cas [mem_ctx : (Ptr u8)]
                             [key : (Ptr u8)] [klen : u64]
                             [im : (Ptr u8)] [ilen : u64]
                             [data : (Ptr u8)] [dlen : u64]
                             [cb_fn : u64] [cb_ctx : u64]) -> i32
  (when (or (unsafe (ptr-null? key)) (and (> dlen 0) (unsafe (ptr-null? data))))
    (return S3_OBJ_ERR))
  (let* ([id (unsafe (ptr-to-int mem_ctx))]
         [has-im (and (not (unsafe (ptr-null? im))) (> ilen 0))]
         [il (if has-im ilen 0)])
    (var [dummy : u8 0])
    (unsafe
      (let ([ks (slice-from-raw-parts (if (> klen 0) key (mut-as-ptr dummy)) klen)]
            [is (slice-from-raw-parts (if has-im im (mut-as-ptr dummy)) il)]
            [ds (slice-from-raw-parts (if (> dlen 0) data (mut-as-ptr dummy)) dlen)])
        (handle
          (s3-mem-submit-put-cas! id ks klen has-im is il ds dlen cb_fn cb_ctx)
          [(MemMonoNs) (s3_os_mono_ns)]
          [(MemSpawnTimer mid) (s3_os_spawn_mem_timer mid)]
          [(MemInvokeCb cf cc st d dl e el) (br-invoke-complete-cb! cf cc st d dl e el)])))))

(export-c (s3_br_mem_delete [mem_ctx : (Ptr u8)]
                            [key : (Ptr u8)] [klen : u64]
                            [cb_fn : u64] [cb_ctx : u64]) -> i32
  (when (unsafe (ptr-null? key)) (return S3_OBJ_ERR))
  (let ([id (unsafe (ptr-to-int mem_ctx))])
    (var [dummy : u8 0])
    (unsafe
      (let ([ks (slice-from-raw-parts (if (> klen 0) key (mut-as-ptr dummy)) klen)])
        (handle
          (s3-mem-submit-delete! id ks klen cb_fn cb_ctx)
          [(MemMonoNs) (s3_os_mono_ns)]
          [(MemSpawnTimer mid) (s3_os_spawn_mem_timer mid)]
          [(MemInvokeCb cf cc st d dl e el) (br-invoke-complete-cb! cf cc st d dl e el)])))))

(export-c (s3_br_mem_timer_loop [mem_id : u64]) -> Unit
  (handle
    (s3-mem-timer-loop! mem_id)
    [(MemMonoNs) (s3_os_mono_ns)]
    [(MemInvokeCb cf cc st d dl e el) (br-invoke-complete-cb! cf cc st d dl e el)]))

(export-c (s3_br_mem_registry_shutdown) -> Unit
  (handle
    (s3-mem-registry-shutdown!)
    [(MemJoinThread th) (s3_os_join_thread th)]))

;; ============================================================================
;; 3. Engine-Facing S3 Runtime, Waiter Registry, Barriers & Timers (`sqlite_obj_*`)
;; ============================================================================

(export-c (sqlite_obj_shared_client_count) -> u64
  (s3-shared-client-count))

(export-c (sqlite_obj_has_misses) -> i32
  0)

(export-c (sqlite_obj_clear_misses) -> Unit
  (void))

(export-c (s3_br_obj_req_complete [req_id : u64] [status : i32]
                                  [data : (Ptr u8)] [dlen : u64]
                                  [etag : (Ptr u8)] [elen : u64]) -> Unit
  (var [dummy : u8 0])
  (let ([dl (if (unsafe (ptr-null? data)) 0 dlen)]
        [el (if (unsafe (ptr-null? etag)) 0 elen)])
    (unsafe
      (let ([ds (slice-from-raw-parts (if (> dl 0) data (mut-as-ptr dummy)) dl)]
            [es (slice-from-raw-parts (if (> el 0) etag (mut-as-ptr dummy)) el)])
        (handle
          (s3-obj-req-complete! req_id status ds dl es el)
          [(ObjDiskWriteAtomic d dln f fln b bln)
           (!= (s3_os_disk_write_atomic (slice-as-ptr d) dln (slice-as-ptr f) fln
                                        (if (> bln 0) (slice-as-ptr b) (null-ptr u8)) bln) 0)]
          [(ObjDiskUnlink p pln) (s3_os_disk_unlink (slice-as-ptr p) pln)]
          [(ObjDiskUnlinkPrefix d dln p pln)
           (s3_os_disk_unlink_prefix (slice-as-ptr d) dln (slice-as-ptr p) pln)]
          [(ReqInvokeWake cf cc rid st) (s3_os_invoke_wake_cb cf cc rid st)])))))

(export-c (sqlite_obj_open_custom [prefix : (Ptr u8)] [prefix_len : u64]
                                  [ops : (Ptr u8)] [ops_ctx : (Ptr u8)]
                                  [take_ownership : i32]
                                  [cache_dir : (Ptr u8)] [cache_dir_len : u64]
                                  [cache_mb : u64] [chunk_pages : u64]) -> i64
  (let ([ops-u (unsafe (ptr-to-int ops))]
        [ctx-u (unsafe (ptr-to-int ops_ctx))]
        [own (!= take_ownership 0)])
    (when (= (s3_os_validate_vtable ops-u) 0)
      (when own (s3_os_destroy_backend_client ops-u ctx-u))
      (return (sext i64 S3_OBJ_ERR)))
    (var [dummy : u8 0])
    (let ([pl (if (unsafe (ptr-null? prefix)) 0 prefix_len)]
          [cl (if (unsafe (ptr-null? cache_dir)) 0 cache_dir_len)])
      (unsafe
        (let ([ps (slice-from-raw-parts (if (> pl 0) prefix (mut-as-ptr dummy)) pl)]
              [cs (slice-from-raw-parts (if (> cl 0) cache_dir (mut-as-ptr dummy)) cl)])
          (handle
            (s3-obj-open-custom! ps pl ops-u ctx-u own cs cl cache_mb chunk_pages)
            [(ObjCsprngU64) (s3_os_csprng_u64)]
            [(ObjMkdirP p pln) (= (s3_os_mkdir_p (slice-as-ptr p) pln) 0)]
            [(ObjDiskScanExisting d dln ns szs) (br-disk-scan! d dln ns szs)]
            [(ObjDiskUnlink p pln) (s3_os_disk_unlink (slice-as-ptr p) pln)]
            [(S3DestroyBackendClient o c) (s3_os_destroy_backend_client o c)]))))))

(export-c (sqlite_obj_open_uri [uri : (Ptr u8)] [uri_len : u64]) -> i64
  (when (or (unsafe (ptr-null? uri)) (= uri_len 0))
    (return (sext i64 S3_OBJ_ERR)))
  (unsafe
    (let ([us (slice-from-raw-parts uri uri_len)])
      (handle
        (s3-obj-open-uri! us uri_len)
        [(ObjCsprngU64) (s3_os_csprng_u64)]
        [(ObjGetenv nm nln out) (br-getenv! nm nln out)]
        [(ObjMkdirP p pln) (= (s3_os_mkdir_p (slice-as-ptr p) pln) 0)]
        [(ObjDiskScanExisting d dln ns szs) (br-disk-scan! d dln ns szs)]
        [(ObjDiskUnlink p pln) (s3_os_disk_unlink (slice-as-ptr p) pln)]
        [(ObjMemOpsPtr) (s3_os_mem_ops_ptr)]
        [(MemInstallAtexit) (s3_os_mem_install_atexit)]
        [(S3CreateBackendClient k oo oc) (br-create-backend-client! k oo oc)]
        [(S3DestroyBackendClient o c) (s3_os_destroy_backend_client o c)]))))

(export-c (sqlite_obj_close [hid : i64]) -> Unit
  (handle
    (s3-obj-close! hid)
    [(S3DestroyBackendClient o c) (s3_os_destroy_backend_client o c)]))

(export-c (sqlite_obj_begin_read_page [hid : i64] [seg_id : u64] [page_idx : u64]
                                      [out_buf : (Ptr u8)] [out_cap : u64]
                                      [out_req_id : (Ptr u64)]) -> i64
  (unsafe
    (unless (ptr-null? out_req_id) (ptr-write! out_req_id 0))
    (when (ptr-null? out_req_id) (return (sext i64 S3_OBJ_ERR))))
  (var [dummy : u8 0])
  (var [rid : u64 0])
  (let ([cap (if (unsafe (ptr-null? out_buf)) 0 out_cap)])
    (let ([rc (unsafe
                (let ([os (slice-from-raw-parts (if (> cap 0) out_buf (mut-as-ptr dummy)) cap)])
                  (handle
                    (s3-obj-begin-read-page! hid seg_id page_idx os cap rid)
                    [(ObjDiskRead p pln ml out) (br-disk-read! p pln ml out)]
                    [(ObjDiskWriteAtomic d dln f fln b bln)
                     (!= (s3_os_disk_write_atomic (slice-as-ptr d) dln (slice-as-ptr f) fln
                                                  (if (> bln 0) (slice-as-ptr b) (null-ptr u8)) bln) 0)]
                    [(ObjDiskUnlink p pln) (s3_os_disk_unlink (slice-as-ptr p) pln)]
                    [(ObjDiskUnlinkPrefix d dln p pln)
                     (s3_os_disk_unlink_prefix (slice-as-ptr d) dln (slice-as-ptr p) pln)]
                    [(ObjVtableGetRange o c k kl off ln r)
                     (s3_os_vtable_get_range o c (slice-as-ptr k) kl off ln r)]
                    [(ReqInvokeWake cf cc r st) (s3_os_invoke_wake_cb cf cc r st)])))])
      (unsafe (ptr-write! out_req_id rid))
      rc)))

(export-c (sqlite_obj_finish_read_page [hid : i64] [req_id : u64] [page_idx : u64]
                                       [out_buf : (Ptr u8)] [out_cap : u64]) -> i64
  (var [dummy : u8 0])
  (let ([cap (if (unsafe (ptr-null? out_buf)) 0 out_cap)])
    (unsafe
      (let ([os (slice-from-raw-parts (if (> cap 0) out_buf (mut-as-ptr dummy)) cap)])
        (s3-req-finish-read-page! req_id page_idx os cap)))))

(export-c (sqlite_obj_copy_window_from_req [hid : i64] [req_id : u64]
                                           [start_page : u64] [max_pages : u64]
                                           [out_buf : (Ptr u8)] [out_cap : u64]) -> i64
  (var [dummy : u8 0])
  (let ([cap (if (unsafe (ptr-null? out_buf)) 0 out_cap)])
    (unsafe
      (let ([os (slice-from-raw-parts (if (> cap 0) out_buf (mut-as-ptr dummy)) cap)])
        (s3-req-copy-window! req_id start_page max_pages os cap)))))

(export-c (sqlite_obj_prefetch_page [hid : i64] [seg_id : u64] [page_idx : u64]) -> Unit
  (handle
    (s3-obj-prefetch-page! hid seg_id page_idx)
    [(ObjDiskRead p pln ml out) (br-disk-read! p pln ml out)]
    [(ObjDiskWriteAtomic d dln f fln b bln)
     (unsafe (!= (s3_os_disk_write_atomic (slice-as-ptr d) dln (slice-as-ptr f) fln
                                          (if (> bln 0) (slice-as-ptr b) (null-ptr u8)) bln) 0))]
    [(ObjDiskUnlink p pln) (unsafe (s3_os_disk_unlink (slice-as-ptr p) pln))]
    [(ObjDiskUnlinkPrefix d dln p pln)
     (unsafe (s3_os_disk_unlink_prefix (slice-as-ptr d) dln (slice-as-ptr p) pln))]
    [(ObjVtableGetRange o c k kl off ln r)
     (unsafe (s3_os_vtable_get_range o c (slice-as-ptr k) kl off ln r))]
    [(ReqInvokeWake cf cc r st) (s3_os_invoke_wake_cb cf cc r st)]))

(export-c (sqlite_obj_begin_put_seg [hid : i64] [seg_id : u64]
                                    [data : (Ptr u8)] [len : u64]
                                    [out_req_id : (Ptr u64)]) -> i64
  (unsafe
    (unless (ptr-null? out_req_id) (ptr-write! out_req_id 0))
    (when (or (ptr-null? out_req_id) (and (> len 0) (ptr-null? data)))
      (return (sext i64 S3_OBJ_ERR))))
  (var [dummy : u8 0])
  (var [rid : u64 0])
  (let ([rc (unsafe
              (let ([ds (slice-from-raw-parts (if (> len 0) data (mut-as-ptr dummy)) len)])
                (handle
                  (s3-obj-begin-put-seg! hid seg_id ds len rid)
                  [(ObjDiskWriteAtomic d dln f fln b bln)
                   (!= (s3_os_disk_write_atomic (slice-as-ptr d) dln (slice-as-ptr f) fln
                                                (if (> bln 0) (slice-as-ptr b) (null-ptr u8)) bln) 0)]
                  [(ObjDiskUnlink p pln) (s3_os_disk_unlink (slice-as-ptr p) pln)]
                  [(ObjDiskUnlinkPrefix d dln p pln)
                   (s3_os_disk_unlink_prefix (slice-as-ptr d) dln (slice-as-ptr p) pln)]
                  [(ObjVtablePutCas o c k kl him im iln b bln r)
                   (s3_os_vtable_put_cas o c (slice-as-ptr k) kl (if him 1 0)
                                         (if him (slice-as-ptr im) (null-ptr u8)) iln
                                         (if (> bln 0) (slice-as-ptr b) (null-ptr u8)) bln r)]
                  [(ReqInvokeWake cf cc r st) (s3_os_invoke_wake_cb cf cc r st)])))])
    (unsafe (ptr-write! out_req_id rid))
    rc))

(export-c (sqlite_obj_finish_op [hid : i64] [req_id : u64]) -> i32
  (s3-req-finish-op! req_id))

(define-fn (br-begin-get-head-cond! [hid : i64]
                                    [if_none_match_etag : (Ptr u8)] [etag_len : u64]
                                    [out_req_id : (Ptr u64)]) -> i64
  (unsafe
    (unless (ptr-null? out_req_id) (ptr-write! out_req_id 0))
    (when (ptr-null? out_req_id) (return (sext i64 S3_OBJ_ERR))))
  (var [dummy : u8 0])
  (var [rid : u64 0])
  (let* ([has-inm (and (not (unsafe (ptr-null? if_none_match_etag))) (> etag_len 0))]
         [ilen (if has-inm etag_len 0)])
    (let ([rc (unsafe
                (let ([is (slice-from-raw-parts (if has-inm if_none_match_etag (mut-as-ptr dummy)) ilen)])
                  (handle
                    (s3-obj-begin-get-head-cond! hid has-inm is ilen rid)
                    [(ObjDiskWriteAtomic d dln f fln b bln)
                     (!= (s3_os_disk_write_atomic (slice-as-ptr d) dln (slice-as-ptr f) fln
                                                  (if (> bln 0) (slice-as-ptr b) (null-ptr u8)) bln) 0)]
                    [(ObjDiskUnlink p pln) (s3_os_disk_unlink (slice-as-ptr p) pln)]
                    [(ObjDiskUnlinkPrefix d dln p pln)
                     (s3_os_disk_unlink_prefix (slice-as-ptr d) dln (slice-as-ptr p) pln)]
                    [(ObjVtableGetHead o c k kl hi im il r)
                     (s3_os_vtable_get_head o c (slice-as-ptr k) kl (if hi 1 0)
                                            (if hi (slice-as-ptr im) (null-ptr u8)) il r)]
                    [(ReqInvokeWake cf cc r st) (s3_os_invoke_wake_cb cf cc r st)])))])
      (unsafe (ptr-write! out_req_id rid))
      rc)))

(export-c (sqlite_obj_begin_get_head_cond [hid : i64]
                                          [if_none_match_etag : (Ptr u8)] [etag_len : u64]
                                          [out_req_id : (Ptr u64)]) -> i64
  (br-begin-get-head-cond! hid if_none_match_etag etag_len out_req_id))

(export-c (sqlite_obj_begin_get_head [hid : i64] [out_req_id : (Ptr u64)]) -> i64
  (br-begin-get-head-cond! hid (unsafe (null-ptr u8)) 0 out_req_id))

(define-fn (br-finish-get-head! [req_id : u64]
                                [out_data : (Ptr u8)] [dcap : u64]
                                [out_etag : (Ptr u8)] [ecap : u64]
                                [out_etag_len : (Ptr u64)]) -> i64
  (var [dummy : u8 0])
  (var [elen : u64 0])
  (let ([dc (if (unsafe (ptr-null? out_data)) 0 dcap)]
        [ec (if (unsafe (ptr-null? out_etag)) 0 ecap)])
    (let ([rc (unsafe
                (let ([ds (slice-from-raw-parts (if (> dc 0) out_data (mut-as-ptr dummy)) dc)]
                      [es (slice-from-raw-parts (if (> ec 0) out_etag (mut-as-ptr dummy)) ec)])
                  (s3-req-finish-get-head! req_id ds dc es ec elen)))])
      (unsafe
        (unless (ptr-null? out_etag_len) (ptr-write! out_etag_len elen)))
      rc)))

(export-c (sqlite_obj_finish_get_head [hid : i64] [req_id : u64]
                                      [out_data : (Ptr u8)] [dcap : u64]
                                      [out_etag : (Ptr u8)] [ecap : u64]
                                      [out_etag_len : (Ptr u64)]) -> i64
  (br-finish-get-head! req_id out_data dcap out_etag ecap out_etag_len))

(export-c (sqlite_obj_begin_cas_head [hid : i64]
                                     [expected_etag : (Ptr u8)] [expected_etag_len : u64]
                                     [data : (Ptr u8)] [len : u64]
                                     [out_req_id : (Ptr u64)]) -> i64
  (unsafe
    (unless (ptr-null? out_req_id) (ptr-write! out_req_id 0))
    (when (or (ptr-null? out_req_id) (and (> len 0) (ptr-null? data)))
      (return (sext i64 S3_OBJ_ERR))))
  (var [dummy : u8 0])
  (var [rid : u64 0])
  (let ([has-im (and (not (unsafe (ptr-null? expected_etag))) (> expected_etag_len 0))]
        [ilen (if (and (not (unsafe (ptr-null? expected_etag))) (> expected_etag_len 0)) expected_etag_len 0)])
    (let ([rc (unsafe
                (let ([is (slice-from-raw-parts (if has-im expected_etag (mut-as-ptr dummy)) ilen)]
                      [ds (slice-from-raw-parts (if (> len 0) data (mut-as-ptr dummy)) len)])
                  (handle
                    (s3-obj-begin-cas-head! hid has-im is ilen ds len rid)
                    [(ObjDiskWriteAtomic d dln f fln b bln)
                     (!= (s3_os_disk_write_atomic (slice-as-ptr d) dln (slice-as-ptr f) fln
                                                  (if (> bln 0) (slice-as-ptr b) (null-ptr u8)) bln) 0)]
                    [(ObjDiskUnlink p pln) (s3_os_disk_unlink (slice-as-ptr p) pln)]
                    [(ObjDiskUnlinkPrefix d dln p pln)
                     (s3_os_disk_unlink_prefix (slice-as-ptr d) dln (slice-as-ptr p) pln)]
                    [(ObjVtablePutCas o c k kl him im iln b bln r)
                     (s3_os_vtable_put_cas o c (slice-as-ptr k) kl (if him 1 0)
                                           (if him (slice-as-ptr im) (null-ptr u8)) iln
                                           (if (> bln 0) (slice-as-ptr b) (null-ptr u8)) bln r)]
                    [(ReqInvokeWake cf cc r st) (s3_os_invoke_wake_cb cf cc r st)])))])
      (unsafe (ptr-write! out_req_id rid))
      rc)))

(export-c (sqlite_obj_finish_cas_head [hid : i64] [req_id : u64]
                                      [out_etag : (Ptr u8)] [ecap : u64]) -> i64
  (var [dummy : u8 0])
  (let ([ec (if (unsafe (ptr-null? out_etag)) 0 ecap)])
    (unsafe
      (let ([es (slice-from-raw-parts (if (> ec 0) out_etag (mut-as-ptr dummy)) ec)])
        (s3-req-finish-cas-head! req_id es ec)))))

(export-c (sqlite_obj_begin_delete_seg [hid : i64] [seg_id : u64]
                                       [out_req_id : (Ptr u64)]) -> i64
  (unsafe
    (unless (ptr-null? out_req_id) (ptr-write! out_req_id 0))
    (when (ptr-null? out_req_id) (return (sext i64 S3_OBJ_ERR))))
  (var [rid : u64 0])
  (let ([rc (handle
              (s3-obj-begin-delete-seg! hid seg_id rid)
              [(ObjDiskWriteAtomic d dln f fln b bln)
               (unsafe (!= (s3_os_disk_write_atomic (slice-as-ptr d) dln (slice-as-ptr f) fln
                                                    (if (> bln 0) (slice-as-ptr b) (null-ptr u8)) bln) 0))]
              [(ObjDiskUnlink p pln) (unsafe (s3_os_disk_unlink (slice-as-ptr p) pln))]
              [(ObjDiskUnlinkPrefix d dln p pln)
               (unsafe (s3_os_disk_unlink_prefix (slice-as-ptr d) dln (slice-as-ptr p) pln))]
              [(ObjVtableDelete o c k kl r)
               (unsafe (s3_os_vtable_delete o c (slice-as-ptr k) kl r))]
              [(ReqInvokeWake cf cc r st) (s3_os_invoke_wake_cb cf cc r st)])])
    (unsafe (ptr-write! out_req_id rid))
    rc))

(export-c (sqlite_obj_begin_get_meta [hid : i64]
                                     [rel_key : (Ptr u8)] [rel_len : u64]
                                     [out_req_id : (Ptr u64)]) -> i64
  (unsafe
    (unless (ptr-null? out_req_id) (ptr-write! out_req_id 0))
    (when (or (ptr-null? out_req_id) (ptr-null? rel_key) (= rel_len 0) (>= rel_len 256))
      (return (sext i64 S3_OBJ_ERR))))
  (var [rid : u64 0])
  (let ([rc (unsafe
              (let ([rs (slice-from-raw-parts rel_key rel_len)])
                (handle
                  (s3-obj-begin-get-meta! hid rs rel_len rid)
                  [(ObjDiskWriteAtomic d dln f fln b bln)
                   (!= (s3_os_disk_write_atomic (slice-as-ptr d) dln (slice-as-ptr f) fln
                                                (if (> bln 0) (slice-as-ptr b) (null-ptr u8)) bln) 0)]
                  [(ObjDiskUnlink p pln) (s3_os_disk_unlink (slice-as-ptr p) pln)]
                  [(ObjDiskUnlinkPrefix d dln p pln)
                   (s3_os_disk_unlink_prefix (slice-as-ptr d) dln (slice-as-ptr p) pln)]
                  [(ObjVtableGetHead o c k kl hi im il r)
                   (s3_os_vtable_get_head o c (slice-as-ptr k) kl (if hi 1 0)
                                          (if hi (slice-as-ptr im) (null-ptr u8)) il r)]
                  [(ReqInvokeWake cf cc r st) (s3_os_invoke_wake_cb cf cc r st)])))])
    (unsafe (ptr-write! out_req_id rid))
    rc))

(export-c (sqlite_obj_peek_req_len [hid : i64] [req_id : u64]) -> i64
  (s3-req-peek-len! req_id))

(export-c (sqlite_obj_finish_get_meta [hid : i64] [req_id : u64]
                                      [out_data : (Ptr u8)] [dcap : u64]
                                      [out_etag : (Ptr u8)] [ecap : u64]
                                      [out_etag_len : (Ptr u64)]) -> i64
  (br-finish-get-head! req_id out_data dcap out_etag ecap out_etag_len))

(export-c (sqlite_obj_begin_cas_meta [hid : i64]
                                     [rel_key : (Ptr u8)] [rel_len : u64]
                                     [expected_etag : (Ptr u8)] [expected_etag_len : u64]
                                     [data : (Ptr u8)] [len : u64]
                                     [out_req_id : (Ptr u64)]) -> i64
  (unsafe
    (unless (ptr-null? out_req_id) (ptr-write! out_req_id 0))
    (when (or (ptr-null? out_req_id) (ptr-null? rel_key) (= rel_len 0) (>= rel_len 256)
              (and (> len 0) (ptr-null? data)))
      (return (sext i64 S3_OBJ_ERR))))
  (var [dummy : u8 0])
  (var [rid : u64 0])
  (let ([has-im (and (not (unsafe (ptr-null? expected_etag))) (> expected_etag_len 0))]
        [ilen (if (and (not (unsafe (ptr-null? expected_etag))) (> expected_etag_len 0)) expected_etag_len 0)])
    (let ([rc (unsafe
                (let ([rs (slice-from-raw-parts rel_key rel_len)]
                      [is (slice-from-raw-parts (if has-im expected_etag (mut-as-ptr dummy)) ilen)]
                      [ds (slice-from-raw-parts (if (> len 0) data (mut-as-ptr dummy)) len)])
                  (handle
                    (s3-obj-begin-cas-meta! hid rs rel_len has-im is ilen ds len rid)
                    [(ObjDiskWriteAtomic d dln f fln b bln)
                     (!= (s3_os_disk_write_atomic (slice-as-ptr d) dln (slice-as-ptr f) fln
                                                  (if (> bln 0) (slice-as-ptr b) (null-ptr u8)) bln) 0)]
                    [(ObjDiskUnlink p pln) (s3_os_disk_unlink (slice-as-ptr p) pln)]
                    [(ObjDiskUnlinkPrefix d dln p pln)
                     (s3_os_disk_unlink_prefix (slice-as-ptr d) dln (slice-as-ptr p) pln)]
                    [(ObjVtablePutCas o c k kl him im iln b bln r)
                     (s3_os_vtable_put_cas o c (slice-as-ptr k) kl (if him 1 0)
                                           (if him (slice-as-ptr im) (null-ptr u8)) iln
                                           (if (> bln 0) (slice-as-ptr b) (null-ptr u8)) bln r)]
                    [(ReqInvokeWake cf cc r st) (s3_os_invoke_wake_cb cf cc r st)])))])
      (unsafe (ptr-write! out_req_id rid))
      rc)))

(export-c (sqlite_obj_begin_delete_meta [hid : i64]
                                        [rel_key : (Ptr u8)] [rel_len : u64]
                                        [out_req_id : (Ptr u64)]) -> i64
  (unsafe
    (unless (ptr-null? out_req_id) (ptr-write! out_req_id 0))
    (when (or (ptr-null? out_req_id) (ptr-null? rel_key) (= rel_len 0) (>= rel_len 256))
      (return (sext i64 S3_OBJ_ERR))))
  (var [rid : u64 0])
  (let ([rc (unsafe
              (let ([rs (slice-from-raw-parts rel_key rel_len)])
                (handle
                  (s3-obj-begin-delete-meta! hid rs rel_len rid)
                  [(ObjDiskWriteAtomic d dln f fln b bln)
                   (!= (s3_os_disk_write_atomic (slice-as-ptr d) dln (slice-as-ptr f) fln
                                                (if (> bln 0) (slice-as-ptr b) (null-ptr u8)) bln) 0)]
                  [(ObjDiskUnlink p pln) (s3_os_disk_unlink (slice-as-ptr p) pln)]
                  [(ObjDiskUnlinkPrefix d dln p pln)
                   (s3_os_disk_unlink_prefix (slice-as-ptr d) dln (slice-as-ptr p) pln)]
                  [(ObjVtableDelete o c k kl r) (s3_os_vtable_delete o c (slice-as-ptr k) kl r)]
                  [(ReqInvokeWake cf cc r st) (s3_os_invoke_wake_cb cf cc r st)])))])
    (unsafe (ptr-write! out_req_id rid))
    rc))

(export-c (sqlite_obj_defer_gc_seg [hid : i64] [seg_id : u64] [retired_at : u64]) -> Unit
  (s3-obj-defer-gc-seg! hid seg_id retired_at))

(export-c (sqlite_obj_deferred_gc_count [hid : i64]) -> u64
  (s3-obj-deferred-gc-count hid))

(export-c (sqlite_obj_has_remote_readers [hid : i64]) -> i32
  (s3_os_vtable_has_remote_readers (s3-obj-ops hid)))

(export-c (sqlite_obj_take_deferred_gc_seg [hid : i64] [max_retired_at : u64]) -> u64
  (s3-obj-take-deferred-gc-seg! hid max_retired_at))

(export-c (sqlite_obj_peek_deferred_gc_seg [hid : i64] [idx : u64]
                                           [out_retired_at : (Ptr u64)]) -> u64
  (var [ra : u64 0])
  (let ([sid (s3-obj-peek-deferred-gc-seg hid idx ra)])
    (unsafe (unless (ptr-null? out_retired_at) (ptr-write! out_retired_at ra)))
    sid))

(export-c (sqlite_obj_seg_salt [hid : i64]) -> u64
  (handle
    (s3-obj-seg-salt hid)
    [(ObjCsprngU64) (s3_os_csprng_u64)]))

(export-c (sqlite_obj_evict_page_cache [hid : i64] [seg_id : u64] [page_idx : u64]) -> Unit
  (handle
    (s3-obj-evict-page-cache! hid seg_id page_idx)
    [(ObjDiskUnlink p pln) (unsafe (s3_os_disk_unlink (slice-as-ptr p) pln))]))

(export-c (sqlite_obj_register_waiter [req_id : u64] [wake_cb : (Ptr u8)] [ctx : (Ptr u8)]) -> Unit
  (let ([cb-u (unsafe (ptr-to-int wake_cb))]
        [ctx-u (unsafe (ptr-to-int ctx))])
    (handle
      (s3-req-register-waiter! req_id cb-u ctx-u)
      [(ReqInvokeWake cf cc r st) (s3_os_invoke_wake_cb cf cc r st)])))

(export-c (sqlite_obj_wait_blocking [req_id : u64]) -> i64
  (s3-req-wait-blocking! req_id))

(export-c (sqlite_obj_req_is_ready [req_id : u64]) -> i32
  (s3-req-is-ready req_id))

(export-c (sqlite_obj_barrier_create) -> u64
  (s3-req-barrier-create! REQ_BARRIER))

(export-c (sqlite_obj_barrier_complete [req_id : u64] [status : i64]) -> Unit
  (handle
    (s3-req-barrier-complete! req_id status)
    [(ReqInvokeWake cf cc r st) (s3_os_invoke_wake_cb cf cc r st)]))

(export-c (sqlite_obj_barrier_release [req_id : u64]) -> Unit
  (s3-req-release! req_id))

(export-c (sqlite_obj_timer_create [delay_ms : u64]) -> u64
  (handle
    (s3-timer-create! delay_ms)
    [(ReqInvokeWake cf cc r st) (s3_os_invoke_wake_cb cf cc r st)]
    [(TimerMonoNs) (s3_os_mono_ns)]
    [(TimerSpawnThread) (s3_os_spawn_obj_timer)]))

(export-c (s3_br_timer_loop) -> Unit
  (handle
    (s3-timer-loop!)
    [(ReqInvokeWake cf cc r st) (s3_os_invoke_wake_cb cf cc r st)]
    [(TimerMonoNs) (s3_os_mono_ns)]))

(export-c (s3_br_timer_shutdown) -> Unit
  (handle
    (s3-timer-shutdown!)
    [(ReqInvokeWake cf cc r st) (s3_os_invoke_wake_cb cf cc r st)]
    [(TimerJoinThread th) (s3_os_join_thread th)]))

(export-c (sqlite_obj_set_ref_info [hid : i64] [ref_kind : i32]
                                   [ref_name : (Ptr u8)] [ref_len : u64]) -> i32
  (var [dummy : u8 0])
  (let ([rl (if (unsafe (ptr-null? ref_name)) 0 ref_len)])
    (unsafe
      (let ([rs (slice-from-raw-parts (if (> rl 0) ref_name (mut-as-ptr dummy)) rl)])
        (s3-obj-set-ref-info! hid ref_kind rs rl)))))

(export-c (sqlite_obj_get_ref_info [hid : i64] [out_ref_kind : (Ptr i32)]
                                   [out_name : (Ptr u8)] [cap : u64]
                                   [out_len : (Ptr u64)]) -> i32
  (var [dummy : u8 0])
  (var [rk : i32 0])
  (var [olen : u64 0])
  (let ([c (if (unsafe (ptr-null? out_name)) 0 cap)])
    (let ([rc (unsafe
                (let ([ns (slice-from-raw-parts (if (> c 0) out_name (mut-as-ptr dummy)) c)])
                  (s3-obj-get-ref-info! hid rk ns c olen)))])
      (unsafe
        (unless (ptr-null? out_ref_kind) (ptr-write! out_ref_kind rk))
        (unless (ptr-null? out_len) (ptr-write! out_len olen)))
      rc)))

(export-c (sqlite_obj_set_head_rel_key [hid : i64]
                                       [rel_key : (Ptr u8)] [rel_len : u64]) -> i32
  (when (or (unsafe (ptr-null? rel_key)) (= rel_len 0) (>= rel_len 256))
    (return S3_OBJ_ERR))
  (unsafe
    (let ([rs (slice-from-raw-parts rel_key rel_len)])
      (s3-obj-set-head-rel-key! hid rs rel_len))))

(export-c (sqlite_obj_parse_uri_sync_policy [uri : (Ptr u8)] [uri_len : u64]
                                            [out_sync_ms : (Ptr u32)]
                                            [out_max_stale_ms : (Ptr u32)]) -> Unit
  (var [sm : u32 0])
  (var [ms : u32 #xFFFFFFFF])
  (when (and (not (unsafe (ptr-null? uri))) (> uri_len 0))
    (let ([sp (unsafe
                (let ([us (slice-from-raw-parts uri uri_len)])
                  (s3-parse-uri-sync-policy us uri_len)))])
      (set! sm (field sp sync-ms))
      (set! ms (field sp max-stale-ms))))
  (unsafe
    (unless (ptr-null? out_sync_ms) (ptr-write! out_sync_ms sm))
    (unless (ptr-null? out_max_stale_ms) (ptr-write! out_max_stale_ms ms))))

(export-c (sqlite_obj_parse_uri_policy [uri : (Ptr u8)] [uri_len : u64]
                                       [out_linger_ms : (Ptr u32)]
                                       [out_flush_ms : (Ptr u32)]
                                       [out_flush_max_commits : (Ptr u32)]) -> Unit
  (var [lm : u32 0])
  (var [fm : u32 0])
  (var [fc : u32 0])
  (when (and (not (unsafe (ptr-null? uri))) (> uri_len 0))
    (let ([cp (unsafe
                (let ([us (slice-from-raw-parts uri uri_len)])
                  (s3-parse-uri-commit-policy us uri_len)))])
      (set! lm (field cp linger-ms))
      (set! fm (field cp flush-ms))
      (set! fc (field cp flush-max-commits))))
  (unsafe
    (unless (ptr-null? out_linger_ms) (ptr-write! out_linger_ms lm))
    (unless (ptr-null? out_flush_ms) (ptr-write! out_flush_ms fm))
    (unless (ptr-null? out_flush_max_commits) (ptr-write! out_flush_max_commits fc))))

(export-c (sqlite_obj_get_stats [hid : i64] [out : (Ptr ObjStats)]) -> Unit
  (unsafe
    (when (ptr-null? out) (return (void)))
    (ptr-write! out (s3-obj-get-stats hid))))

(export-c (sqlite_obj_get_stats_raw [hid : i64]
                                    [gets : (Ptr u64)] [puts : (Ptr u64)]
                                    [cas_puts : (Ptr u64)] [cas_conflicts : (Ptr u64)]
                                    [deletes : (Ptr u64)] [disk_hits : (Ptr u64)]
                                    [ring_hits : (Ptr u64)] [coalesced : (Ptr u64)]
                                    [prefetches : (Ptr u64)] [bytes_read : (Ptr u64)]
                                    [bytes_written : (Ptr u64)] [peak_in_flight : (Ptr u64)]) -> Unit
  (let ([st (s3-obj-get-stats hid)])
    (unsafe
      (unless (ptr-null? gets)           (ptr-write! gets           (field st gets)))
      (unless (ptr-null? puts)           (ptr-write! puts           (field st puts)))
      (unless (ptr-null? cas_puts)       (ptr-write! cas_puts       (field st cas-puts)))
      (unless (ptr-null? cas_conflicts)  (ptr-write! cas_conflicts  (field st cas-conflicts)))
      (unless (ptr-null? deletes)        (ptr-write! deletes        (field st deletes)))
      (unless (ptr-null? disk_hits)      (ptr-write! disk_hits      (field st disk-cache-hits)))
      (unless (ptr-null? ring_hits)      (ptr-write! ring_hits      (field st ring-cache-hits)))
      (unless (ptr-null? coalesced)      (ptr-write! coalesced      (field st coalesced-hits)))
      (unless (ptr-null? prefetches)     (ptr-write! prefetches     (field st prefetches)))
      (unless (ptr-null? bytes_read)     (ptr-write! bytes_read     (field st bytes-read)))
      (unless (ptr-null? bytes_written)  (ptr-write! bytes_written  (field st bytes-written)))
      (unless (ptr-null? peak_in_flight) (ptr-write! peak_in_flight (field st peak-in-flight))))))
