#lang bedrock/package

(package sqlite/s3
  (description "0-unsafe SigV4/SHA-256 cryptography, HTTP/1.1 client codec, disk block cache, in-memory store, registry, and S3 object-store runtime")
  (deps bedrock/std sqlite/common)
  (cone-excludes sqlite/json sqlite/format sqlite/grammar sqlite/storage sqlite/search sqlite/ext sqlite/runtime sqlite/sql-core sqlite/sql-rows sqlite/sql-search sqlite/sql-plan sqlite/sql-exec sqlite/sql-write sqlite/sql-branch sqlite/sql-repl sqlite/rt sqlite/ext-abi sqlite daemon)
  (unsafe none)
  (effects (allow VecOutOfBounds))
  (import-c none)
  (exports
    (from "s3-crypto.rkt"
      S3Sha256Ctx s3-sha256-ctx-new s3-sha256-update! s3-sha256-final-into! s3-sha256-bytes
      s3-hex-val s3-hex-lower-slice s3-hex-lower-bytes s3-hmac-sha256-bytes
      s3-build-canonical-uri-bytes s3-sigv4-sign-into! s3-goog4-sign-into!)
    (from "s3-http.rkt"
      URI_SCHEME_S3 URI_SCHEME_MEM URI_SCHEME_GCS
      (opaque S3HttpRespParser) s3-http-resp-new s3-http-resp-reset! s3-http-resp-feed!
      s3-http-resp-status s3-http-resp-conn-close s3-http-resp-body-len s3-http-resp-copy-body
      s3-http-resp-etag-len s3-http-resp-copy-etag
      s3-http-resp-goog-gen-len s3-http-resp-copy-goog-gen s3-http-resp-is-pristine
      s3-http-resp-eof-complete s3-http-resp-retry-after-ms s3-url-decode-bytes
      S3EndpointParsed s3-parse-endpoint-url S3UriParsed s3-valid-ref-name-slice?
      s3-parse-open-uri S3SyncPolicy s3-parse-uri-sync-policy S3CommitPolicy
      s3-parse-uri-commit-policy)
    (from "s3-cache.rkt"
      (opaque S3StoreCache) s3-cache-new s3-cache-ring-contains? s3-cache-ring-get-page!
      s3-cache-ring-put! s3-cache-ring-evict-seg! s3-cache-ring-count s3-cache-ring-bytes
      s3-cache-sf-find s3-cache-sf-insert! s3-cache-sf-remove-if! s3-cache-disk-touch!
      s3-cache-disk-record-and-evict! s3-cache-disk-pop-evicted! s3-cache-disk-total-bytes
      s3-cache-ra-note-eof! s3-cache-ra-plan!)
    (from "s3-runtime.rkt"
      ObjStats ObjCsprngU64 ObjGetenv ObjMkdirP ObjDiskRead ObjDiskWriteAtomic ObjDiskUnlink
      ObjDiskUnlinkPrefix ObjDiskScanExisting ObjVtableGetRange ObjVtableGetHead
      ObjVtablePutCas ObjVtableDelete ObjMemOpsPtr s3-obj-open-custom! s3-obj-open-uri!
      s3-obj-close! s3-obj-req-complete! s3-obj-begin-read-page! s3-obj-prefetch-page!
      s3-obj-begin-put-seg! s3-obj-begin-get-head-cond! s3-obj-begin-cas-head!
      s3-obj-begin-delete-seg! s3-obj-begin-get-meta! s3-obj-begin-cas-meta!
      s3-obj-begin-delete-meta! s3-obj-set-ref-info! s3-obj-get-ref-info!
      s3-obj-set-head-rel-key! s3-obj-defer-gc-seg! s3-obj-deferred-gc-count s3-obj-ops
      s3-obj-take-deferred-gc-seg! s3-obj-peek-deferred-gc-seg s3-obj-seg-salt
      s3-obj-evict-page-cache! s3-obj-get-stats))
  (entry "s3-cache.rkt"
    (opaque S3StoreCache) s3-cache-new s3-cache-ring-contains? s3-cache-ring-get-page!
    s3-cache-ring-put! s3-cache-ring-evict-seg! s3-cache-ring-count s3-cache-ring-bytes
    s3-cache-sf-find s3-cache-sf-insert! s3-cache-sf-remove-if! s3-cache-disk-touch!
    s3-cache-disk-record-and-evict! s3-cache-disk-pop-evicted! s3-cache-disk-total-bytes
    s3-cache-ra-note-eof! s3-cache-ra-plan!)
  (entry "s3-crypto.rkt"
    S3Sha256Ctx s3-sha256-ctx-new s3-sha256-update! s3-sha256-final-into! s3-sha256-bytes
    s3-hex-val s3-hex-lower-slice s3-hex-lower-bytes s3-hmac-sha256-bytes
    s3-build-canonical-uri-bytes s3-sigv4-sign-into! s3-goog4-sign-into!)
  (entry "s3-http.rkt"
    URI_SCHEME_S3 URI_SCHEME_MEM URI_SCHEME_GCS
    (opaque S3HttpRespParser) s3-http-resp-new s3-http-resp-reset! s3-http-resp-feed!
    s3-http-resp-status s3-http-resp-conn-close s3-http-resp-body-len s3-http-resp-copy-body
    s3-http-resp-etag-len s3-http-resp-copy-etag
    s3-http-resp-goog-gen-len s3-http-resp-copy-goog-gen s3-http-resp-is-pristine
    s3-http-resp-eof-complete s3-http-resp-retry-after-ms s3-url-decode-bytes S3EndpointParsed
    s3-parse-endpoint-url S3UriParsed s3-valid-ref-name-slice? s3-parse-open-uri S3SyncPolicy
    s3-parse-uri-sync-policy S3CommitPolicy s3-parse-uri-commit-policy)
  (entry "s3-mem.rkt"
    S3_OBJ_ERR MemStats MemMonoNs MemSpawnTimer MemJoinThread MemInstallAtexit MemInvokeCb
    s3-mem-create! s3-mem-retain! s3-mem-destroy! s3-mem-set-latency! s3-mem-inject-fail-next!
    s3-mem-get-stats s3-mem-submit-get-range! s3-mem-submit-get-head! s3-mem-submit-put!
    s3-mem-submit-put-cas! s3-mem-submit-delete! s3-mem-timer-loop! s3-mem-registry-shutdown!)
  (entry "s3-registry.rkt"
    REQ_BARRIER GcsClientOpts S3ClientKey S3CreateBackendClient S3DestroyBackendClient ReqInvokeWake
    TimerMonoNs TimerSpawnThread TimerJoinThread s3-shared-client-count s3-req-release!
    s3-req-register-waiter! s3-req-wait-blocking! s3-req-is-ready s3-req-peek-len!
    s3-req-barrier-create! s3-req-barrier-complete! s3-req-finish-op! s3-req-copy-window!
    s3-req-finish-read-page! s3-req-finish-get-head! s3-req-finish-cas-head! s3-timer-create!
    s3-timer-loop! s3-timer-shutdown!)
  (entry "s3-runtime.rkt"
    ObjStats ObjCsprngU64 ObjGetenv ObjMkdirP ObjDiskRead ObjDiskWriteAtomic ObjDiskUnlink
    ObjDiskUnlinkPrefix ObjDiskScanExisting ObjVtableGetRange ObjVtableGetHead ObjVtablePutCas
    ObjVtableDelete ObjMemOpsPtr s3-obj-open-custom! s3-obj-open-uri! s3-obj-close!
    s3-obj-req-complete! s3-obj-begin-read-page! s3-obj-prefetch-page! s3-obj-begin-put-seg!
    s3-obj-begin-get-head-cond! s3-obj-begin-cas-head! s3-obj-begin-delete-seg!
    s3-obj-begin-get-meta! s3-obj-begin-cas-meta! s3-obj-begin-delete-meta!
    s3-obj-set-ref-info! s3-obj-get-ref-info! s3-obj-set-head-rel-key! s3-obj-defer-gc-seg!
    s3-obj-deferred-gc-count s3-obj-ops s3-obj-take-deferred-gc-seg! s3-obj-peek-deferred-gc-seg
    s3-obj-seg-salt s3-obj-evict-page-cache! s3-obj-get-stats))
