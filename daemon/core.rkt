#lang bedrock

;; 0-Unsafe, Z3-Verified Protocol-Agnostic Session, Engine Registry, Worker Pool,
;; MVCC Guardrails & Admin/Branching Core for `sqlite-mvccd` (`daemon/core.rkt`).
;;
;; All business logic, concurrency coordination (Mutex / Shared / AtomicU64),
;; SQL pipeline execution state machine, baton session management, and
;; control-plane JSON handlers live here with 0 unsafe blocks or C imports.

(require bedrock/std/vec
         bedrock/std/hashmap
         bedrock/std/sync
         bedrock/std/bytes-sugar
         "../sqlite/common/bytes.rkt"
         "../sqlite/s3/s3-crypto.rkt"
         "baton.rkt"
         "http.rkt"
         "json.rkt"
         "sqlite-client.rkt")

(provide ROLE_NONE
         ROLE_READONLY
         ROLE_READWRITE
         ROLE_ADMIN
         STORAGE_SINGLE_DB
         STORAGE_DATA_DIR
         STORAGE_S3_PREFIX
         BoundedBuf
         bbuf-new
         bbuf-reset!
         bbuf-append-bytes!
         bbuf-push!
         bbuf-append-u64!
         bbuf-append-i64!
         bbuf-append-json-str!
         bbuf-append-tagged-val!
         daemon-format-error-json!
         DaemonCoreCfg
         daemon-core-cfg-default
         DaemonMetrics
         ManagedEngine
         OptEng
         EngNone
         EngSome
         EngineRegistry
         WatchdogSlot
         DaemonCoreState
         daemon-core-state-new
         daemon-core-begin-shutdown!
         daemon-core-shutting-down?
         daemon-core-clear-registry!
         daemon-core-raft-enabled?
         daemon-core-raft-ptr
         daemon-raft-role-str
         daemon-raft-peer-url
         daemon-raft-leader-url
         daemon-raft-self-url
         daemon-format-not-leader-json!
         daemon-core-on-raft-head!
         daemon-core-on-raft-snap!
         daemon-core-on-raft-pin!
         daemon-core-on-raft-retire!
         daemon-authenticate
         daemon-registry-evict-idle!
         daemon-registry-maintenance-tick!
         daemon-core-watchdog-tick!
         SessionSlot
         DaemonTask
         CompletedTask
         DaemonWorkerState
         daemon-task-create
         daemon-worker-state-new
         daemon-worker-set-wake!
         daemon-worker-ready-count
         daemon-worker-start-task!
         daemon-worker-pump-ready!
         daemon-worker-cancel-req!
         daemon-worker-housekeeping!
         daemon-worker-drain-all!
         daemon-worker-completed-count
         daemon-worker-pop-completed!
         daemon-handle-list-dbs
         daemon-handle-db-stats
         daemon-handle-checkpoint
         daemon-handle-sync
         daemon-handle-sweep
         daemon-handle-branch-list
         daemon-handle-branch-create
         daemon-handle-branch-delete
         daemon-handle-branch-promote
         daemon-handle-branch-reset
         daemon-handle-snapshot-list
         daemon-handle-snapshot-create
         daemon-handle-snapshot-delete
         daemon-handle-diff
         daemon-handle-metrics-prometheus
         daemon-handle-cluster-info
         daemon-handle-cluster-member-upsert
         daemon-handle-cluster-member-delete
         daemon-handle-manifests-upload
         daemon-handle-manifests-list
         daemon-handle-manifest-delete
         daemon-handle-db-exec
         daemon-handle-db-exec-ex
         daemon-handle-db-ivm-step
         daemon-handle-db-ivm-sub-register
         daemon-handle-ivm-sub-poll
         daemon-handle-ivm-sub-remove)

;; ============================================================================
;; Constants
;; ============================================================================

(define-const ROLE_NONE      : i32 0)
(define-const ROLE_READONLY  : i32 1)
(define-const ROLE_READWRITE : i32 2)
(define-const ROLE_ADMIN     : i32 3)

(define-const STORAGE_SINGLE_DB : i32 0)
(define-const STORAGE_DATA_DIR  : i32 1)
(define-const STORAGE_S3_PREFIX : i32 2)

;; ============================================================================
;; Bounded Growable Output Buffer (`BoundedBuf`)
;; ============================================================================

(define-struct BoundedBuf #:layout c
  [buf       : Bytes]
  [limit     : u64]
  [overflow? : bool])

(define-fn (bbuf-new [init-cap : u64] [limit : u64]) -> BoundedBuf
  (BoundedBuf (bytes-with-cap init-cap) limit #f))

(define-fn (bbuf-reset! [b : (Mut BoundedBuf)] [limit : u64]) -> Unit
  (let-view #:mut ([bs (field b buf)])
    (bytes-clear! bs))
  (set-field! b limit limit)
  (set-field! b overflow? #f))

(define-fn (bbuf-check-room! [b : (Mut BoundedBuf)] [extra : u64]) -> bool
  (when (field b overflow?) (return #f))
  (let ([lim (field b limit)]
        [cur (let-view ([bs (field b buf)]) (bytes-len bs))])
    (when (and (> lim 0) (or (> extra lim) (> cur (- lim extra))))
      (set-field! b overflow? #t)
      (return #f))
    #t))

(define-fn (bbuf-append-bytes! [b : (Mut BoundedBuf)] [src : (Ref Bytes)]) -> bool
  (let ([n (bytes-len src)])
    (when (= n 0) (return (not (field b overflow?))))
    (unless (bbuf-check-room! b n) (return #f))
    (let-view #:mut ([bs (field b buf)])
      (bytes-append! bs src))
    #t))

(define-fn (bbuf-push! [b : (Mut BoundedBuf)] [c : u8]) -> bool
  (unless (bbuf-check-room! b 1) (return #f))
  (let-view #:mut ([bs (field b buf)])
    (bytes-push! bs c))
  #t)

(define-fn (bbuf-append-u64! [b : (Mut BoundedBuf)] [v : u64]) -> bool
  (let ([txt (bytes-from-u64-text v)])
    (bbuf-append-bytes! b txt)))

(define-fn (bbuf-append-i64! [b : (Mut BoundedBuf)] [v : i64]) -> bool
  (let ([txt (bytes-from-i64-text v)])
    (bbuf-append-bytes! b txt)))

(define-fn (bbuf-append-json-str! [b : (Mut BoundedBuf)] [s : (Ref Bytes)]) -> bool
  (let ([q (daemon-json-quote-bytes s)])
    (bbuf-append-bytes! b q)))

(define-fn (bbuf-append-tagged-val! [b : (Mut BoundedBuf)] [kind : i32]
                                    [ival : i64] [fval : f64] [data : (Ref Bytes)]) -> bool
  (let ([v (daemon-json-format-tagged-val kind ival fval data)])
    (bbuf-append-bytes! b v)))

(define-fn (daemon-format-error-json! [out : (Mut BoundedBuf)]
                                      [code : (Ref Bytes)]
                                      [sqlite-code : i32]
                                      [msg : (Ref Bytes)]) -> Unit
  (bbuf-append-bytes! out (bytes-lit "{\"error\":{\"code\":"))
  (if (> (bytes-len code) 0)
      (bbuf-append-json-str! out code)
      (bbuf-append-bytes! out (bytes-lit "\"INTERNAL\"")))
  (when (!= sqlite-code 0)
    (bbuf-append-bytes! out (bytes-lit ",\"sqlite_code\":"))
    (bbuf-append-i64! out (sext i64 sqlite-code)))
  (bbuf-append-bytes! out (bytes-lit ",\"message\":"))
  (if (> (bytes-len msg) 0)
      (bbuf-append-json-str! out msg)
      (bbuf-append-bytes! out (bytes-lit "\"error\"")))
  (bbuf-append-bytes! out (bytes-lit "}}"))
  (void))

;; ============================================================================
;; Small Byte Helpers
;; ============================================================================

(define-fn (bytes-starts-with? [b : (Ref Bytes)] [pfx : (Ref Bytes)]) -> bool
  (let ([bn (bytes-len b)] [pn (bytes-len pfx)])
    (if (< bn pn)
        #f
        (loop ([i : u64 0]) #:invariant (<= i pn)
          (cond
            [(= i pn) #t]
            [(!= (bytes-get b i) (bytes-get pfx i)) #f]
            [else (recur (+ i 1))])))))

(define-fn (bytes-ends-with? [b : (Ref Bytes)] [sfx : (Ref Bytes)]) -> bool
  (let ([bn (bytes-len b)] [sn (bytes-len sfx)])
    (if (< bn sn)
        #f
        (let ([off (- bn sn)])
          (loop ([i : u64 0]) #:invariant (<= i sn)
            (cond
              [(= i sn) #t]
              [(!= (bytes-get b (+ off i)) (bytes-get sfx i)) #f]
              [else (recur (+ i 1))]))))))

(define-fn (bytes-find-u8 [b : (Ref Bytes)] [ch : u8]) -> i64
  (let ([n (bytes-len b)])
    (loop ([i : u64 0]) #:invariant (<= i n)
      (cond
        [(= i n) -1]
        [(= (bytes-get b i) ch) (zext i64 i)]
        [else (recur (+ i 1))]))))

(define-fn (bytes-contains-lit? [hay : (Ref Bytes)] [needle : (Ref Bytes)]) -> bool
  (let ([hn (bytes-len hay)] [nn (bytes-len needle)])
    (cond
      [(= nn 0) #t]
      [(> nn hn) #f]
      [else
       (let ([lim (- hn nn)])
         (loop ([i : u64 0]) #:invariant (<= i (+ lim 1))
           (if (> i lim)
               #f
               (let ([matched
                      (loop ([j : u64 0]) #:invariant (<= j nn)
                        (cond
                          [(= j nn) #t]
                          [(!= (bytes-get hay (+ i j)) (bytes-get needle j)) #f]
                          [else (recur (+ j 1))]))])
                 (if matched #t (recur (+ i 1)))))))])))

(define-fn (is-object-uri-bytes? [uri : (Ref Bytes)]) -> bool
  (or (bytes-starts-with? uri (bytes-lit "s3://"))
      (bytes-starts-with? uri (bytes-lit "gs://"))
      (bytes-starts-with? uri (bytes-lit "mem://"))))

;; ============================================================================
;; Configuration & Alias Derivation
;; ============================================================================

(define-struct DaemonCoreCfg #:layout c
  [storage-mode           : i32]
  [auto-create-dbs?       : bool]
  [quiet?                 : bool]
  [num-workers            : u32]
  [linger-ms              : u32]
  [flush-ms               : u32]
  [flush-max-commits      : u32]
  [sync-ms                : u32]
  [max-stale-ms           : u32]
  [max-conns              : u32]
  [max-sessions           : u32]
  [max-open-engines       : u32]
  [cache-mb               : u64]
  [idle-tx-ms             : u64]
  [stmt-timeout-ms        : u64]
  [max-snapshot-lag       : u64]
  [engine-idle-ms         : u64]
  [max-header-bytes       : u64]
  [max-body-bytes         : u64]
  [max-rows-per-stmt      : u64]
  [max-response-bytes     : u64]
  [checkpoint-interval-ms : u64]
  [sweep-interval-ms      : u64]
  [time-slice-us          : u64]
  [single-db-uri          : Bytes]
  [single-db-alias        : Bytes]
  [data-dir               : Bytes]
  [s3-base-uri            : Bytes]
  [cache-dir              : Bytes]
  [auth-token             : Bytes]
  [ro-token               : Bytes]
  [admin-token            : Bytes]
  [baton-secret           : Bytes]
  [base-url               : Bytes]
  [raft-enabled?          : bool]
  [raft-no-forward?       : bool]
  [raft-id                : u64]
  [raft-ptr               : u64]
  [raft-base-prefix       : Bytes])

(define-fn (daemon-core-cfg-default) -> DaemonCoreCfg
  (DaemonCoreCfg
    STORAGE_SINGLE_DB
    #t
    #f
    (dsql-os-default-workers)
    0 0 0 0 DSQL_SYNC_STALE_DISABLED
    1024 1024 64
    64
    30000 30000 0 300000
    16384 16777216 100000 33554432
    0 0 1000
    (bytes-empty) (bytes-empty) (bytes-empty) (bytes-empty) (bytes-empty)
    (bytes-empty) (bytes-empty) (bytes-empty) (bytes-empty) (bytes-empty)
    #f #f 0 0 (bytes-empty)))

(define-fn (derive-single-db-alias [uri : (Ref Bytes)]) -> Bytes
  (let ([un (bytes-len uri)])
    (when (= un 0) (return (bytes-empty)))
    (let* ([qpos (bytes-find-u8 uri 63)] ;; '?'
           [len0 : u64 (if (and (>= qpos 0) (< (zext u64 qpos) un)) (zext u64 qpos) un)]
           [len1 (loop ([l : u64 len0]) #:invariant (<= l un)
                   (if (and (> l 0) (= (bytes-get uri (- l 1)) 47)) ;; '/'
                       (recur (- l 1))
                       l))])
      (when (= len1 0) (return (bytes-empty)))
      (let* ([start (loop ([s : u64 len1]) #:invariant (<= s len1)
                      (if (and (> s 0) (!= (bytes-get uri (- s 1)) 47))
                          (recur (- s 1))
                          s))]
             [base (bytes-sub-copy uri start (- len1 start))]
             [bn   (bytes-len base)]
             [stem : Bytes
               (cond
                 [(and (> bn 3) (bytes-ends-with? base (bytes-lit ".db")))
                  (bytes-sub-copy base 0 (- bn 3))]
                 [(and (> bn 7) (bytes-ends-with? base (bytes-lit ".sqlite")))
                  (bytes-sub-copy base 0 (- bn 7))]
                 [(and (> bn 8) (bytes-ends-with? base (bytes-lit ".sqlite3")))
                  (bytes-sub-copy base 0 (- bn 8))]
                 [else base])])
        (if (and (> (bytes-len stem) 0) (<= (bytes-len stem) 64) (daemon-valid-db-name? stem))
            stem
            (bytes-empty))))))

;; ============================================================================
;; Atomic Metrics, Shared ManagedEngine, Registry, Watchdog & Core State
;; ============================================================================

(define-struct DaemonMetrics #:layout c
  [requests-total     : AtomicU64]
  [requests-in-flight : AtomicU64]
  [errors-total       : AtomicU64]
  [conflicts-total    : AtomicU64]
  [sessions-created   : AtomicU64]
  [sessions-active    : AtomicU64]
  [sessions-expired   : AtomicU64]
  [timeouts-total     : AtomicU64]
  [interrupts-total   : AtomicU64]
  [engines-open       : AtomicU64]
  [engines-evicted       : AtomicU64]
  [bytes-in              : AtomicU64]
  [bytes-out             : AtomicU64]
  [raft-forwarded-total  : AtomicU64]
  [raft-not-leader-total : AtomicU64]
  [raft-ryw-waits-total  : AtomicU64])

(define-fn (daemon-metrics-new) -> DaemonMetrics
  (DaemonMetrics
    (atomic-u64-new 0) (atomic-u64-new 0) (atomic-u64-new 0) (atomic-u64-new 0)
    (atomic-u64-new 0) (atomic-u64-new 0) (atomic-u64-new 0) (atomic-u64-new 0)
    (atomic-u64-new 0) (atomic-u64-new 0) (atomic-u64-new 0) (atomic-u64-new 0)
    (atomic-u64-new 0) (atomic-u64-new 0) (atomic-u64-new 0) (atomic-u64-new 0)))

(define-struct ManagedEngine #:layout c #:drop managed-engine-drop
  [db-name                : Bytes]
  [ref-kind               : i32]
  [is-object?             : bool]
  [is-raft?               : bool]
  [is-readonly?           : bool]
  [ref-name               : Bytes]
  [resolved-uri           : Bytes]
  [raft-prefix            : Bytes]
  [raft-head-key          : Bytes]
  [engine                 : DSqlEngine]
  [active-sessions        : AtomicU64]
  [last-used-ms           : AtomicU64]
  [last-checkpoint-ms     : AtomicU64]
  [last-sweep-ms          : AtomicU64]
  [last-synced-raft-index : AtomicU64]
  [last-synced-term       : AtomicU64])

(define-fn (managed-engine-drop [me : (Mut ManagedEngine)]) -> Unit
  (let-view #:mut ([e (field me engine)])
    (when (dsql-engine-valid? e)
      (when (and (field me is-object?) (not (field me is-readonly?)))
        (let ([_rc (dsql-engine-flush! e)]) (void)))
      (dsql-engine-close-now! e))))

(define-union OptEng
  (EngNone)
  (EngSome [val : (Shared ManagedEngine)]))

(define-struct EngineRegistry #:layout c
  [engines      : (Vec (Shared ManagedEngine))]
  [maint-cursor : u64])

(define-struct WatchdogSlot #:layout c
  [running-db          : u64]
  [running-fd          : i32]
  [timed-out?          : bool]
  [disconnected?       : bool]
  [running-deadline-ms : u64])

(define-struct DaemonCoreState #:layout c
  [cfg           : DaemonCoreCfg]
  [metrics       : DaemonMetrics]
  [start-time-ms : u64]
  [shutting-down : AtomicU64]
  [registry      : (Mutex EngineRegistry)]
  [watchdogs     : (Vec (Shared (Mutex WatchdogSlot)))])

(define-fn (daemon-core-state-new [cfg-in : DaemonCoreCfg]) -> (Shared DaemonCoreState)
  (var [cfg : DaemonCoreCfg cfg-in])
  (let ([nw0 (field cfg num-workers)])
    (when (= nw0 0) (set-field! cfg num-workers 1))
    (when (> (field cfg num-workers) 64) (set-field! cfg num-workers 64)))
  (when (= (let-view ([bs (field cfg baton-secret)]) (bytes-len bs)) 0)
    (let ([rnd (dsql-os-fill-random 32)])
      (set-field! cfg baton-secret rnd)))
  (when (and (= (field cfg storage-mode) STORAGE_SINGLE_DB)
             (= (let-view ([al (field cfg single-db-alias)]) (bytes-len al)) 0))
    (let ([derived (let-view ([u (field cfg single-db-uri)]) (derive-single-db-alias u))])
      (set-field! cfg single-db-alias derived)))
  ;; Configure on-disk exec manifest persistence under `<data-dir>/exec_manifests` or `<cache-dir>/exec_manifests`
  (let ([base-mdir (let-view ([dd (field cfg data-dir)] [cd (field cfg cache-dir)])
                     (cond
                       [(> (bytes-len dd) 0) (bytes-clone dd)]
                       [(> (bytes-len cd) 0) (bytes-clone cd)]
                       [else (bytes-empty)]))])
    (when (> (bytes-len base-mdir) 0)
      (let ([mdir (bytes-with-cap (+ (bytes-len base-mdir) 20))])
        (bytes-append! mdir base-mdir)
        (bytes-append-lit! mdir "/exec_manifests")
        (let ([_rc (dsql-exec-lane-set-manifest-dir! mdir)]) (void)))))
  (let ([nw (zext u64 (field cfg num-workers))]
        [wds (vec-new #:types ((Shared (Mutex WatchdogSlot))))])
    (for-index ([_i nw])
      (vec-push! wds (share (mutex-new (WatchdogSlot 0 -1 #f #f 0)))))
    (share
      (DaemonCoreState
        cfg
        (daemon-metrics-new)
        (dsql-os-now-ms)
        (atomic-u64-new 0)
        (mutex-new (EngineRegistry (vec-new #:types ((Shared ManagedEngine))) 0))
        wds))))

(define-fn (daemon-core-begin-shutdown! [core : (Ref DaemonCoreState)]) -> Unit
  (let-view ([sd (field core shutting-down)])
    (atomic-store! sd 1 #:order release)))

(define-fn (daemon-core-shutting-down? [core : (Ref DaemonCoreState)]) -> bool
  (let-view ([sd (field core shutting-down)])
    (!= (atomic-load sd #:order acquire) 0)))

(define-fn (daemon-core-clear-registry! [core : (Ref DaemonCoreState)]) -> Unit
  (var [to-drop : (Vec (Shared ManagedEngine)) (vec-new #:types ((Shared ManagedEngine)))])
  (with-view ([reg (mutex-lock-view (field core registry))])
    (let ([old (replace-field! reg engines (vec-new #:types ((Shared ManagedEngine))))])
      (set! to-drop old))
    (let-view ([eo (field (field core metrics) engines-open)])
      (atomic-store! eo 0 #:order relaxed)))
  ;; `to-drop` drops outside the mutex, flushing & closing every open engine cleanly.
  (void))

;; ============================================================================
;; Raft Cluster Topology Helpers, Sync & Multi-DB Notification Callbacks
;; ============================================================================

(define-fn (daemon-core-raft-enabled? [core : (Ref DaemonCoreState)]) -> bool
  (and (field (field core cfg) raft-enabled?)
       (!= (field (field core cfg) raft-ptr) 0)))

(define-fn (daemon-core-raft-ptr [core : (Ref DaemonCoreState)]) -> u64
  (if (field (field core cfg) raft-enabled?)
      (field (field core cfg) raft-ptr)
      0))

(define-fn (daemon-raft-role-str [core : (Ref DaemonCoreState)]) -> Bytes
  (if (not (daemon-core-raft-enabled? core))
      (bytes-lit "standalone")
      (let ([st (dsql-raft-get-stats (daemon-core-raft-ptr core))])
        (switch (field st role)
          [2 (bytes-lit "leader")]
          [1 (bytes-lit "candidate")]
          [else (bytes-lit "follower")]))))

(define-fn (daemon-raft-peer-url [core : (Ref DaemonCoreState)] [node-id : u64]) -> Bytes
  (if (or (not (daemon-core-raft-enabled? core)) (= node-id 0))
      (bytes-empty)
      (dsql-raft-peer-url (daemon-core-raft-ptr core) node-id)))

(define-fn (daemon-raft-leader-url [core : (Ref DaemonCoreState)]) -> Bytes
  (if (not (daemon-core-raft-enabled? core))
      (bytes-empty)
      (let ([lid (dsql-raft-leader-id (daemon-core-raft-ptr core))])
        (if (= lid 0) (bytes-empty) (daemon-raft-peer-url core lid)))))

(define-fn (daemon-raft-self-url [core : (Ref DaemonCoreState)]) -> Bytes
  (when (daemon-core-raft-enabled? core)
    (let ([u (daemon-raft-peer-url core (field (field core cfg) raft-id))])
      (when (> (bytes-len u) 0) (return u))))
  (let-view ([bu (field (field core cfg) base-url)])
    (bytes-clone bu)))

(define-fn (daemon-format-not-leader-json! [core : (Ref DaemonCoreState)]
                                           [out : (Mut BoundedBuf)]
                                           [msg : (Ref Bytes)]) -> Unit
  (let ([lurl (daemon-raft-leader-url core)]
        [lid  (if (daemon-core-raft-enabled? core)
                  (dsql-raft-leader-id (daemon-core-raft-ptr core))
                  0)])
    (bbuf-append-bytes! out (bytes-lit "{\"error\":{\"code\":\"NOT_LEADER\",\"message\":"))
    (if (> (bytes-len msg) 0)
        (bbuf-append-json-str! out msg)
        (bbuf-append-bytes! out (bytes-lit "\"node is not the Raft leader\"")))
    (when (!= lid 0)
      (bbuf-append-bytes! out (bytes-lit ",\"leader_id\":"))
      (bbuf-append-u64! out lid))
    (when (> (bytes-len lurl) 0)
      (bbuf-append-bytes! out (bytes-lit ",\"leader_url\":"))
      (bbuf-append-json-str! out lurl))
    (bbuf-append-bytes! out (bytes-lit "}}"))
    (void)))

(define-fn (sync-raft-engine-if-needed! [core : (Ref DaemonCoreState)]
                                        [sh : (Ref (Shared ManagedEngine))]
                                        [force? : bool]) -> Unit
  (when (not (daemon-core-raft-enabled? core)) (return (void)))
  (let ([rptr (daemon-core-raft-ptr core)])
    (let-view ([me (shared-deref sh)])
      (when (and (field me is-raft?) (not (field me is-readonly?)))
        (let ([cur-applied (dsql-raft-last-applied rptr)]
              [cur-term    (dsql-raft-term rptr)]
              [prev-idx    (let-view ([a (field me last-synced-raft-index)])
                             (atomic-load a #:order acquire))]
              [prev-term   (let-view ([a (field me last-synced-term)])
                             (atomic-load a #:order acquire))])
          (when (or force? (< prev-idx cur-applied) (!= prev-term cur-term))
            (var [upd : i32 0])
            (let ([rc (let-view ([e (field me engine)]) (dsql-engine-sync-remote! e upd))])
              (when (= rc DSQL_OK)
                (let-view ([ai (field me last-synced-raft-index)]
                           [at (field me last-synced-term)])
                  (atomic-store! ai cur-applied #:order release)
                  (atomic-store! at cur-term #:order release))))))))))

(define-fn (daemon-core-on-raft-head! [core : (Ref DaemonCoreState)]
                                      [key : (Ref Bytes)]
                                      [head-bytes : (Ref Bytes)]
                                      [etag : (Ref Bytes)]) -> Unit
  (when (or (= (bytes-len key) 0) (= (bytes-len head-bytes) 0)) (return (void)))
  (var [matches : (Vec (Shared ManagedEngine)) (vec-new #:types ((Shared ManagedEngine)))])
  (with-view ([reg (mutex-lock-view (field core registry))])
    (let ([n (let-view ([es (field reg engines)]) (vec-len es))])
      (for-index ([i n])
        (when (< (vec-len matches) 32)
          (let-view ([es (field reg engines)])
            (vec-with-ref #:types ((Shared ManagedEngine) Unit) es i
              (lambda ([sh : (Ref (Shared ManagedEngine))])
                (let ([hit (let-view ([me (shared-deref sh)])
                             (and (field me is-raft?)
                                  (let-view ([hk (field me raft-head-key)])
                                    (and (> (bytes-len hk) 0) (bytes-eq hk key)))))])
                  (when hit (vec-push! matches (shared-clone sh)))))
              (void)))))))
  (let ([mn (vec-len matches)])
    (for-index ([i mn])
      (vec-with-ref #:types ((Shared ManagedEngine) Unit) matches i
        (lambda ([sh : (Ref (Shared ManagedEngine))])
          (var [upd : i32 0])
          (let-view ([me (shared-deref sh)])
            (let-view ([e (field me engine)])
              (let ([_rc (dsql-engine-apply-remote-head! e head-bytes etag upd)]) (void)))))
        (void)))))

(define-fn (daemon-core-on-raft-snap! [core : (Ref DaemonCoreState)]) -> Unit
  (var [refs : (Vec (Shared ManagedEngine)) (vec-new #:types ((Shared ManagedEngine)))])
  (with-view ([reg (mutex-lock-view (field core registry))])
    (let ([n (let-view ([es (field reg engines)]) (vec-len es))])
      (for-index ([i n])
        (when (< (vec-len refs) 64)
          (let-view ([es (field reg engines)])
            (vec-with-ref #:types ((Shared ManagedEngine) Unit) es i
              (lambda ([sh : (Ref (Shared ManagedEngine))])
                (let ([ok (let-view ([me (shared-deref sh)])
                            (and (field me is-raft?) (not (field me is-readonly?))))])
                  (when ok (vec-push! refs (shared-clone sh)))))
              (void)))))))
  (let ([rn (vec-len refs)])
    (for-index ([i rn])
      (vec-with-ref #:types ((Shared ManagedEngine) Unit) refs i
        (lambda ([sh : (Ref (Shared ManagedEngine))])
          (var [upd : i32 0])
          (let-view ([me (shared-deref sh)])
            (let-view ([e (field me engine)])
              (let ([_rc (dsql-engine-sync-remote! e upd)]) (void)))))
        (void)))))

(define-fn (parse-u64-range [b : (Ref Bytes)] [start : u64] [end : u64] [out : (Mut u64)]) -> bool
  (let ([n (bytes-len b)])
    (when (or (> start end) (> end n) (= start end)) (return #f))
    (var [acc : u64 0])
    (loop ([i : u64 start]) #:invariant (and (>= i start) (<= i end))
      (if (= i end)
          (begin (mut-set! out acc) #t)
          (let ([c (bytes-get b i)])
            (if (or (< c 48) (> c 57))
                #f
                (let ([d (zext u64 (- c 48))])
                  (if (or (> acc 1844674407370955161)
                          (and (= acc 1844674407370955161) (> d 5)))
                      #f
                      (begin
                        (set! acc (+ (* acc 10) d))
                        (recur (+ i 1)))))))))))

(define-struct RaftPinItem #:layout c
  [name       : Bytes]
  [term       : u64]
  [idx        : u64]
  [created-ms : u64])

(define-fn (parse-raft-ckpt-name [name : (Ref Bytes)] [out-term : (Mut u64)] [out-idx : (Mut u64)]) -> bool
  (unless (bytes-starts-with? name (bytes-lit "raft-ckpt-")) (return #f))
  (let ([n (bytes-len name)])
    (when (<= n 12) (return #f))
    ;; Find '-' separator after offset 10
    (let ([dash (loop ([i : u64 10]) #:invariant (and (>= i 10) (<= i n))
                  (cond
                    [(= i n) n]
                    [(= (bytes-get name i) 45) i]
                    [else (recur (+ i 1))]))])
      (when (or (= dash 10) (>= (+ dash 1) n)) (return #f))
      (var [t : u64 0])
      (var [ix : u64 0])
      (if (and (parse-u64-range name 10 dash t)
               (parse-u64-range name (+ dash 1) n ix))
          (begin
            (mut-set! out-term t)
            (mut-set! out-idx ix)
            #t)
          #f))))

(define-fn (raft-pin-less? [a : (Ref RaftPinItem)] [b : (Ref RaftPinItem)]) -> bool
  (cond
    [(!= (field a term) (field b term)) (< (field a term) (field b term))]
    [(!= (field a idx) (field b idx))   (< (field a idx) (field b idx))]
    [(!= (field a created-ms) (field b created-ms)) (< (field a created-ms) (field b created-ms))]
    [else (< (let-view ([na (field a name)] [nb (field b name)]) (bytes-cmp na nb)) 0)]))

(define-fn (collect-raft-main-engines [core : (Ref DaemonCoreState)]) -> (Vec (Shared ManagedEngine))
  (var [refs : (Vec (Shared ManagedEngine)) (vec-new #:types ((Shared ManagedEngine)))])
  (with-view ([reg (mutex-lock-view (field core registry))])
    (let ([n (let-view ([es (field reg engines)]) (vec-len es))])
      (for-index ([i n])
        (when (< (vec-len refs) 64)
          (let-view ([es (field reg engines)])
            (vec-with-ref #:types ((Shared ManagedEngine) Unit) es i
              (lambda ([sh : (Ref (Shared ManagedEngine))])
                (let ([ok (let-view ([me (shared-deref sh)])
                            (and (field me is-raft?)
                                 (not (field me is-readonly?))
                                 (= (field me ref-kind) DSQL_REF_BRANCH)
                                 (let-view ([rn (field me ref-name)]) (bytes-eq rn (bytes-lit "main")))))])
                  (when ok (vec-push! refs (shared-clone sh)))))
              (void)))))))
  refs)

(define-fn (daemon-core-on-raft-pin! [core : (Ref DaemonCoreState)]
                                     [snap-name : (Ref Bytes)]) -> i32
  (when (or (= (bytes-len snap-name) 0) (daemon-core-shutting-down? core)) (return -1))
  (let ([refs (collect-raft-main-engines core)]
        [empty-b (bytes-empty)])
    (var [pinned-any : bool #f])
    (let ([rn (vec-len refs)])
      (for-index ([i rn])
        (vec-with-ref #:types ((Shared ManagedEngine) Unit) refs i
          (lambda ([sh : (Ref (Shared ManagedEngine))])
            (var [snaps : (Vec SnapshotRow) (vec-new #:types (SnapshotRow))])
            (let ([_lrc (let-view ([me (shared-deref sh)])
                          (let-view ([e (field me engine)]) (dsql-engine-snapshot-list e snaps)))])
              (var [found : bool #f])
              (let ([sn (vec-len snaps)])
                (for-index ([j sn])
                  (vec-with-ref #:types (SnapshotRow Unit) snaps j
                    (lambda ([sr : (Ref SnapshotRow)])
                      (when (let-view ([nm (field sr name)]) (bytes-eq nm snap-name))
                        (set! found #t)))
                    (void))))
              (if found
                  (set! pinned-any #t)
                  (let ([crc (let-view ([me (shared-deref sh)])
                               (let-view ([e (field me engine)])
                                 (dsql-engine-snapshot-create! e snap-name empty-b)))])
                    (when (= crc DSQL_OK) (set! pinned-any #t))))))
          (void))))
    (if pinned-any 0 -1)))

(define-fn (daemon-core-on-raft-retire! [core : (Ref DaemonCoreState)]
                                        [retain-count : u32]
                                        [grace-ms : i64]) -> i32
  (when (or (= retain-count 0) (daemon-core-shutting-down? core)) (return -1))
  (let ([refs (collect-raft-main-engines core)]
        [retain-u64 (zext u64 retain-count)])
    (var [max-live : i32 0])
    (let ([rn (vec-len refs)])
      (for-index ([i rn])
        (vec-with-ref #:types ((Shared ManagedEngine) Unit) refs i
          (lambda ([sh : (Ref (Shared ManagedEngine))])
            (var [snaps : (Vec SnapshotRow) (vec-new #:types (SnapshotRow))])
            (let ([_lrc (let-view ([me (shared-deref sh)])
                          (let-view ([e (field me engine)]) (dsql-engine-snapshot-list e snaps)))])
              (var [items : (Vec RaftPinItem) (vec-new #:types (RaftPinItem))])
              (let ([sn (vec-len snaps)])
                (for-index ([j sn])
                  (vec-with-ref #:types (SnapshotRow Unit) snaps j
                    (lambda ([sr : (Ref SnapshotRow)])
                      (var [t : u64 0])
                      (var [ix : u64 0])
                      (when (let-view ([nm (field sr name)]) (parse-raft-ckpt-name nm t ix))
                        (vec-push! items
                          (RaftPinItem (let-view ([nm (field sr name)]) (bytes-clone nm))
                                       t ix (field sr created-at-ms)))))
                    (void))))
              ;; Selection-extract oldest pins beyond retain_count
              (let ([cnt (vec-len items)])
                (var [deleted : u64 0])
                (when (> cnt retain-u64)
                  (let ([to-del (- cnt retain-u64)])
                    (for-index ([_k to-del])
                      (let ([cur-len (vec-len items)])
                        (when (> cur-len 0)
                          (var [best-idx : u64 0])
                          (var [best-item : RaftPinItem
                                 (vec-with-ref #:types (RaftPinItem RaftPinItem) items 0
                                   (lambda ([it : (Ref RaftPinItem)])
                                     (RaftPinItem (let-view ([nm (field it name)]) (bytes-clone nm))
                                                  (field it term) (field it idx) (field it created-ms)))
                                   (RaftPinItem (bytes-empty) 0 0 0))])
                          (for-index ([m cur-len])
                            (when (> m 0)
                              (let ([smaller (vec-with-ref #:types (RaftPinItem bool) items m
                                               (lambda ([it : (Ref RaftPinItem)])
                                                 (raft-pin-less? it best-item))
                                               #f)])
                                (when smaller
                                  (set! best-idx m)
                                  (set! best-item
                                    (vec-with-ref #:types (RaftPinItem RaftPinItem) items m
                                      (lambda ([it : (Ref RaftPinItem)])
                                        (RaftPinItem (let-view ([nm (field it name)]) (bytes-clone nm))
                                                     (field it term) (field it idx) (field it created-ms)))
                                      (RaftPinItem (bytes-empty) 0 0 0)))))))
                          (match (vec-swap-remove! items best-idx)
                            [(VecSome popped)
                             (let ([drc (let-view ([me (shared-deref sh)] [pnm (field popped name)])
                                          (let-view ([e (field me engine)])
                                            (dsql-engine-snapshot-delete! e pnm)))])
                               (when (= drc DSQL_OK) (set! deleted (+ deleted 1))))]
                            [(VecNone) (void)]))))))
                (when (> deleted 0)
                  (var [ss : DbSweepStats (DbSweepStats 0 0 0 0 0 0 0)])
                  (let-view ([me (shared-deref sh)])
                    (let-view ([e (field me engine)])
                      (let ([_src (dsql-engine-sweep-objects! e grace-ms ss)]) (void)))))
                (let ([live : i32 (trunc i32 (if (>= cnt deleted) (- cnt deleted) 0))])
                  (when (> live max-live) (set! max-live live))))))
          (void))))
    max-live))

;; ============================================================================
;; Constant-Time Bearer Authentication
;; ============================================================================

(define-fn (daemon-authenticate [core : (Ref DaemonCoreState)] [bearer : (Ref Bytes)]) -> i32
  (let-view ([cfg (field core cfg)])
    (let ([has-admin (> (let-view ([t (field cfg admin-token)]) (bytes-len t)) 0)]
          [has-auth  (> (let-view ([t (field cfg auth-token)])  (bytes-len t)) 0)]
          [has-ro    (> (let-view ([t (field cfg ro-token)])    (bytes-len t)) 0)])
      (when (and (not has-admin) (not has-auth) (not has-ro))
        (return ROLE_ADMIN))
      (when (= (bytes-len bearer) 0)
        (return ROLE_NONE))
      (when (and has-admin
                 (let-view ([t (field cfg admin-token)]) (daemon-ct-eq-bytes bearer t)))
        (return ROLE_ADMIN))
      (when (and has-auth
                 (let-view ([t (field cfg auth-token)]) (daemon-ct-eq-bytes bearer t)))
        (return (if has-admin ROLE_READWRITE ROLE_ADMIN)))
      (when (and has-ro
                 (let-view ([t (field cfg ro-token)]) (daemon-ct-eq-bytes bearer t)))
        (return ROLE_READONLY))
      ROLE_NONE)))

;; ============================================================================
;; Target URI Resolution & Thread-Safe Engine Registry
;; ============================================================================

(define-fn (normalize-ref-name [is-obj? : bool] [ref-kind : i32] [ref-in : (Ref Bytes)]) -> Bytes
  (cond
    [(= ref-kind DSQL_REF_SNAPSHOT) (bytes-clone ref-in)]
    [is-obj? (if (= (bytes-len ref-in) 0) (bytes-lit "main") (bytes-clone ref-in))]
    [else (bytes-empty)]))

(define-fn (append-query-kv! [uri : (Mut Bytes)] [has-q : (Mut bool)]
                             [key : (Ref Bytes)] [val : (Ref Bytes)]) -> Unit
  (bytes-push! uri (if (deref has-q) 38 63)) ;; '&' or '?'
  (bytes-append! uri key)
  (bytes-push! uri 61) ;; '='
  (bytes-append! uri val)
  (mut-set! has-q #t))

(define-struct ResolvedTarget #:layout c
  [ok?         : bool]
  [is-object?  : bool]
  [http-status : i32]
  [ref-kind    : i32]
  [canon-db    : Bytes]
  [canon-ref   : Bytes]
  [uri         : Bytes]
  [err-msg     : Bytes])

(define-fn (resolve-err [status : i32] [msg : Bytes]) -> ResolvedTarget
  (ResolvedTarget #f #f status DSQL_REF_BRANCH
                  (bytes-empty) (bytes-empty) (bytes-empty) msg))

(define-fn (resolve-target-uri [core : (Ref DaemonCoreState)]
                               [db-name : (Ref Bytes)]
                               [ref-kind : i32]
                               [ref-name : (Ref Bytes)]
                               [readonly-req? : bool]) -> ResolvedTarget
  (unless (daemon-valid-db-name? db-name)
    (return (resolve-err 400 (bytes-lit "invalid database name"))))
  (let-view ([cfg (field core cfg)])
    (let ([sm (field cfg storage-mode)])
      ;; 1. Single-DB Mode
      (when (= sm STORAGE_SINGLE_DB)
        (let ([ok-name (or (bytes-eq db-name (bytes-lit "default"))
                           (let-view ([al (field cfg single-db-alias)])
                             (and (> (bytes-len al) 0) (bytes-eq db-name al))))])
          (unless ok-name
            (let ([em (bytes-with-cap 96)])
              (bytes-append! em (bytes-lit "database '"))
              (bytes-append! em db-name)
              (bytes-append! em (bytes-lit "' not found"))
              (return (resolve-err 404 em)))))
        (let ([is-obj (let-view ([u (field cfg single-db-uri)]) (is-object-uri-bytes? u))])
          (unless is-obj
            (when (or (= ref-kind DSQL_REF_SNAPSHOT)
                      (and (> (bytes-len ref-name) 0)
                           (not (bytes-eq ref-name (bytes-lit "main")))))
              (return (resolve-err 400 (bytes-lit "branches and snapshots require an s3://, gs://, or mem:// backend"))))
            (return (ResolvedTarget #t #f 200 DSQL_REF_BRANCH
                                    (bytes-lit "default") (bytes-empty)
                                    (let-view ([u (field cfg single-db-uri)]) (bytes-clone u))
                                    (bytes-empty))))
          (let* ([cref (normalize-ref-name #t ref-kind ref-name)]
                 [out-u (let-view ([u (field cfg single-db-uri)]) (bytes-clone u))])
            (var [has-q : bool (>= (bytes-find-u8 out-u 63) 0)])
            (cond
              [(= ref-kind DSQL_REF_SNAPSHOT)
               (append-query-kv! out-u has-q (bytes-lit "snapshot") cref)]
              [(not (bytes-eq cref (bytes-lit "main")))
               (append-query-kv! out-u has-q (bytes-lit "branch") cref)]
              [else (void)])
            (let-view ([cdir (field cfg cache-dir)])
              (when (and (> (bytes-len cdir) 0)
                         (not (bytes-contains-lit? out-u (bytes-lit "cache_dir="))))
                (append-query-kv! out-u has-q (bytes-lit "cache_dir") cdir)
                (when (> (field cfg cache-mb) 0)
                  (let ([mb-txt (bytes-from-u64-text (field cfg cache-mb))])
                    (append-query-kv! out-u has-q (bytes-lit "cache_mb") mb-txt)))))
            (return (ResolvedTarget #t #t 200 ref-kind (bytes-lit "default") cref out-u (bytes-empty))))))

      ;; 2. Data-Dir Multi-DB Mode
      (when (= sm STORAGE_DATA_DIR)
        (when (or (= ref-kind DSQL_REF_SNAPSHOT)
                  (and (> (bytes-len ref-name) 0)
                       (not (bytes-eq ref-name (bytes-lit "main")))))
          (return (resolve-err 400 (bytes-lit "branches and snapshots require an s3://, gs://, or mem:// backend"))))
        (let ([path (bytes-with-cap 256)])
          (let-view ([dd (field cfg data-dir)]) (bytes-append! path dd))
          (bytes-push! path 47) ;; '/'
          (bytes-append! path db-name)
          (bytes-append! path (bytes-lit ".db"))
          (when (and (or readonly-req? (not (field cfg auto-create-dbs?)))
                     (not (dsql-os-file-exists? path)))
            (let ([em (bytes-with-cap 96)])
              (bytes-append! em (bytes-lit "database '"))
              (bytes-append! em db-name)
              (bytes-append! em (bytes-lit "' does not exist"))
              (return (resolve-err 404 em))))
          (return (ResolvedTarget #t #f 200 DSQL_REF_BRANCH
                                  (bytes-clone db-name) (bytes-empty) path (bytes-empty)))))

      ;; 3. S3-Prefix Multi-DB Mode
      (let* ([cref (normalize-ref-name #t ref-kind ref-name)]
             [out-u (bytes-with-cap 256)])
        (var [has-q : bool #f])
        (let-view ([base (field cfg s3-base-uri)])
          (let* ([bn (bytes-len base)]
                 [qpos (bytes-find-u8 base 63)]
                 [plen0 : u64 (if (and (>= qpos 0) (< (zext u64 qpos) bn)) (zext u64 qpos) bn)]
                 [plen (loop ([l : u64 plen0]) #:invariant (<= l bn)
                         (if (and (> l 0) (= (bytes-get base (- l 1)) 47))
                             (recur (- l 1))
                             l))])
            (bytes-append-sub! out-u base 0 plen)
            (bytes-push! out-u 47)
            (bytes-append! out-u db-name)
            (when (and (>= qpos 0) (< (+ (zext u64 qpos) 1) bn))
              (let ([qstart (+ (zext u64 qpos) 1)])
                (bytes-push! out-u 63)
                (bytes-append-sub! out-u base qstart (- bn qstart))
                (set! has-q #t)))))
        (cond
          [(= ref-kind DSQL_REF_SNAPSHOT)
           (append-query-kv! out-u has-q (bytes-lit "snapshot") cref)]
          [(not (bytes-eq cref (bytes-lit "main")))
           (append-query-kv! out-u has-q (bytes-lit "branch") cref)]
          [else (void)])
        (let-view ([cdir (field cfg cache-dir)])
          (when (and (> (bytes-len cdir) 0)
                     (not (bytes-contains-lit? out-u (bytes-lit "cache_dir="))))
            (append-query-kv! out-u has-q (bytes-lit "cache_dir") cdir)
            (when (> (field cfg cache-mb) 0)
              (let ([mb-txt (bytes-from-u64-text (field cfg cache-mb))])
                (append-query-kv! out-u has-q (bytes-lit "cache_mb") mb-txt)))))
        (ResolvedTarget #t #t 200 ref-kind (bytes-clone db-name) cref out-u (bytes-empty))))))

(define-fn (registry-find-idx [engines : (Ref (Vec (Shared ManagedEngine)))]
                              [canon-db : (Ref Bytes)] [ref-kind : i32] [canon-ref : (Ref Bytes)]) -> i64
  (let ([n (vec-len engines)])
    (loop ([i : u64 0]) #:invariant (<= i n)
      (if (= i n)
          -1
          (let ([hit (vec-with-ref #:types ((Shared ManagedEngine) bool) engines i
                       (lambda ([sh : (Ref (Shared ManagedEngine))])
                         (let-view ([me (shared-deref sh)])
                           (and (= (field me ref-kind) ref-kind)
                                (let-view ([dn (field me db-name)]) (bytes-eq dn canon-db))
                                (let-view ([rn (field me ref-name)]) (bytes-eq rn canon-ref)))))
                       #f)])
            (if hit (zext i64 i) (recur (+ i 1))))))))

(define-fn (registry-touch-engine! [sh : (Ref (Shared ManagedEngine))] [now : u64]) -> Unit
  (let-view ([me (shared-deref sh)])
    (let-view ([lu (field me last-used-ms)])
      (atomic-store! lu now #:order relaxed))))

(define-struct AcquireRes #:layout c
  [ok?         : bool]
  [http-status : i32]
  [eng         : OptEng]
  [err-msg     : Bytes])

(define-fn (acquire-err-code [st : i32]) -> Bytes
  (cond
    [(= st 404) (bytes-lit "NOT_FOUND")]
    [(= st 503) (bytes-lit "MAX_OPEN_ENGINES")]
    [(= st 500) (bytes-lit "INTERNAL")]
    [else (bytes-lit "BAD_REQUEST")]))

(define-fn (registry-find-evict-idx [engines : (Ref (Vec (Shared ManagedEngine)))]) -> i64
  (let ([cur-len (vec-len engines)])
    (var [best-idx : i64 -1])
    (var [best-ts  : u64 #xFFFFFFFFFFFFFFFF])
    (for-index ([i cur-len])
      (vec-with-ref #:types ((Shared ManagedEngine) Unit) engines i
        (lambda ([sh : (Ref (Shared ManagedEngine))])
          (when (= (shared-ref-count sh) 1)
            (let-view ([me (shared-deref sh)])
              (let ([as (let-view ([a (field me active-sessions)])
                          (atomic-load a #:order acquire))]
                    [lu (let-view ([l (field me last-used-ms)])
                          (atomic-load l #:order relaxed))])
                (when (and (= as 0) (or (< best-idx 0) (< lu best-ts)))
                  (set! best-idx (zext i64 i))
                  (set! best-ts lu))))))
        (void)))
    best-idx))

(define-fn (compute-raft-prefix [cfg : (Ref DaemonCoreCfg)] [canon-db : (Ref Bytes)]) -> Bytes
  (let-view ([rbp (field cfg raft-base-prefix)])
    (cond
      [(= (field cfg storage-mode) STORAGE_SINGLE_DB)
       (bytes-clone rbp)]
      [(> (bytes-len rbp) 0)
       (let ([p (bytes-with-cap (+ (+ (bytes-len rbp) (bytes-len canon-db)) 1))])
         (bytes-append! p rbp)
         (bytes-push! p 47)
         (bytes-append! p canon-db)
         p)]
      [else
       (bytes-clone canon-db)])))

(define-fn (daemon-registry-acquire-ex [core : (Ref DaemonCoreState)]
                                       [db-name : (Ref Bytes)]
                                       [ref-kind : i32]
                                       [ref-name : (Ref Bytes)]
                                       [readonly-req? : bool]
                                       [skip-raft-sync? : bool]) -> AcquireRes
  (let ([rt (resolve-target-uri core db-name ref-kind ref-name readonly-req?)])
    (unless (field rt ok?)
      (return (AcquireRes #f (field rt http-status) (EngNone)
                          (let-view ([em (field rt err-msg)]) (bytes-clone em)))))
    (let ([now (dsql-os-now-ms)]
          [canon-rk (field rt ref-kind)])
      ;; Fast path: hit in registry, or fail fast if at hard cap with no evictable idle engine
      (var [cap-full-fast : bool #f])
      (let ([cached : OptEng
              (with-view ([reg (mutex-lock-view (field core registry))])
                (let ([idx (let-view ([es (field reg engines)]
                                      [cdb (field rt canon-db)]
                                      [crf (field rt canon-ref)])
                             (registry-find-idx es cdb canon-rk crf))])
                  (if (>= idx 0)
                      (let-view ([es (field reg engines)])
                        (vec-with-ref #:types ((Shared ManagedEngine) OptEng) es (zext u64 idx)
                          (lambda ([sh : (Ref (Shared ManagedEngine))])
                            (registry-touch-engine! sh now)
                            (EngSome (shared-clone sh)))
                          (EngNone)))
                      (begin
                        (let ([max-open (zext u64 (field (field core cfg) max-open-engines))]
                              [cur-len  (let-view ([es (field reg engines)]) (vec-len es))])
                          (when (and (> max-open 0) (>= cur-len max-open))
                            (when (< (let-view ([es (field reg engines)]) (registry-find-evict-idx es)) 0)
                              (set! cap-full-fast #t))))
                        (EngNone)))))])
        (match cached
          [(EngSome hit)
           (unless skip-raft-sync?
             (sync-raft-engine-if-needed! core hit #f))
           (return (AcquireRes #t 200 (EngSome hit) (bytes-empty)))]
          [(EngNone) (void)]))
      (when cap-full-fast
        (return (AcquireRes #f 503 (EngNone) (bytes-lit "maximum open database engines reached"))))

      ;; Open engine outside lock so slow S3 metadata fetches don't block other DBs.
      ;; Honor `readonly-req?` and `--no-auto-create` in S3-prefix multi-DB mode so
      ;; read-only / disabled-auto-create requests never auto-create missing S3 databases.
      (let* ([s3-no-create? (and (= (field (field core cfg) storage-mode) STORAGE_S3_PREFIX)
                                 (or readonly-req?
                                     (not (field (field core cfg) auto-create-dbs?))))]
             [open-flags : i32 (cond
                                 [(= canon-rk DSQL_REF_SNAPSHOT) DSQL_OPEN_READONLY]
                                 [s3-no-create? DSQL_OPEN_READWRITE]
                                 [else (bitor DSQL_OPEN_READWRITE DSQL_OPEN_CREATE)])]
             [use-raft (and (daemon-core-raft-enabled? core) (field rt is-object?))])
        (var [raft-pfx : Bytes (bytes-empty)])
        (var [raft-hk  : Bytes (bytes-empty)])
        (var [rc : i32 DSQL_OK])
        (let ([eng (if use-raft
                       (begin
                         (let-view ([cfg (field core cfg)]
                                    [cdb (field rt canon-db)]
                                    [crf (field rt canon-ref)])
                           (set! raft-pfx (compute-raft-prefix cfg cdb))
                           (when (and (= canon-rk DSQL_REF_BRANCH) (bytes-eq crf (bytes-lit "main")))
                             (if (> (bytes-len raft-pfx) 0)
                                 (let ([hk (bytes-with-cap (+ (bytes-len raft-pfx) 10))])
                                   (bytes-append! hk raft-pfx)
                                   (bytes-append! hk (bytes-lit "/meta/head"))
                                   (set! raft-hk hk))
                                 (set! raft-hk (bytes-lit "meta/head"))))
                           (let-view ([cdir (field cfg cache-dir)])
                             (dsql-engine-open-raft (daemon-core-raft-ptr core)
                                                    raft-pfx cdir (field cfg cache-mb)
                                                    canon-rk crf open-flags rc))))
                       (let-view ([u (field rt uri)]) (dsql-engine-open u open-flags rc)))])
          (when (or (!= rc DSQL_OK) (not (dsql-engine-valid? eng)))
            (cond
              [(or (= rc DSQL_NOTFOUND) (= rc DSQL_CANTOPEN))
               (let ([em (bytes-with-cap 64)])
                 (bytes-append! em (bytes-lit "database or ref not found (rc="))
                 (bytes-append-i64-text! em (sext i64 rc))
                 (bytes-push! em 41)
                 (return (AcquireRes #f 404 (EngNone) em)))]
              [(= rc DSQL_NOTADB)
               (return (AcquireRes #f 400 (EngNone) (bytes-lit "file is not a valid MVCC SQLite database")))]
              [else
               (let ([em (bytes-with-cap 64)])
                 (bytes-append! em (bytes-lit "failed to open database engine (rc="))
                 (bytes-append-i64-text! em (sext i64 rc))
                 (bytes-push! em 41)
                 (return (AcquireRes #f 500 (EngNone) em)))]))

          ;; Apply daemon-level MVCC & S3 policies
          (let-view ([cfg (field core cfg)])
            (when (> (field cfg max-snapshot-lag) 0)
              (let ([_r (dsql-engine-set-max-snapshot-lag! eng (field cfg max-snapshot-lag))]) (void)))
            (when (field rt is-object?)
              (when (or (> (field cfg linger-ms) 0)
                        (> (field cfg flush-ms) 0)
                        (> (field cfg flush-max-commits) 0))
                (let ([_r (dsql-engine-set-commit-policy! eng (field cfg linger-ms)
                                                          (field cfg flush-ms)
                                                          (field cfg flush-max-commits))])
                  (void)))
              (when (or (> (field cfg sync-ms) 0)
                        (!= (field cfg max-stale-ms) DSQL_SYNC_STALE_DISABLED))
                (let ([_r (dsql-engine-set-sync-policy! eng (field cfg sync-ms) (field cfg max-stale-ms))])
                  (void)))))

          (let* ([now2 (dsql-os-now-ms)]
                 [init-ridx (if use-raft (dsql-raft-last-applied (daemon-core-raft-ptr core)) 0)]
                 [init-term (if use-raft (dsql-raft-term (daemon-core-raft-ptr core)) 0)]
                 [fresh (share (ManagedEngine
                                (let-view ([cdb (field rt canon-db)]) (bytes-clone cdb))
                                canon-rk
                                (field rt is-object?)
                                use-raft
                                (= canon-rk DSQL_REF_SNAPSHOT)
                                (let-view ([crf (field rt canon-ref)]) (bytes-clone crf))
                                (let-view ([u (field rt uri)]) (bytes-clone u))
                                raft-pfx
                                raft-hk
                                eng
                                (atomic-u64-new 0)
                                (atomic-u64-new now2)
                                (atomic-u64-new now2)
                                (atomic-u64-new now2)
                                (atomic-u64-new init-ridx)
                                (atomic-u64-new init-term)))])
            (var [evicted : (Vec (Shared ManagedEngine)) (vec-new #:types ((Shared ManagedEngine)))])
            (var [cap-exceeded : bool #f])
            (let ([winner : OptEng
                    (with-view ([reg (mutex-lock-view (field core registry))])
                      (let ([race-idx (let-view ([es (field reg engines)]
                                                 [cdb (field rt canon-db)]
                                                 [crf (field rt canon-ref)])
                                        (registry-find-idx es cdb canon-rk crf))])
                        (if (>= race-idx 0)
                            (let-view ([es (field reg engines)])
                              (vec-with-ref #:types ((Shared ManagedEngine) OptEng) es (zext u64 race-idx)
                                (lambda ([sh : (Ref (Shared ManagedEngine))])
                                  (registry-touch-engine! sh now2)
                                  (EngSome (shared-clone sh)))
                                (EngNone)))
                            (begin
                              ;; Evict LRU idle if at capacity; enforce max_open_engines as a hard cap.
                              (let ([max-open (zext u64 (field (field core cfg) max-open-engines))]
                                    [cur-len  (let-view ([es (field reg engines)]) (vec-len es))])
                                (when (and (> max-open 0) (>= cur-len max-open))
                                  (let ([best-idx (let-view ([es (field reg engines)])
                                                    (registry-find-evict-idx es))])
                                    (if (>= best-idx 0)
                                        (let ([bidx (zext u64 best-idx)])
                                          (let-view #:mut ([es (field reg engines)])
                                            (when (< bidx (vec-len es))
                                              (match (vec-swap-remove! es bidx)
                                                [(VecSome popped)
                                                 (vec-push! evicted popped)
                                                 (let-view ([ev (field (field core metrics) engines-evicted)])
                                                   (let ([_p (atomic-fetch-add! ev 1 #:order relaxed)]) (void)))]
                                                [(VecNone) (void)]))))
                                        (set! cap-exceeded #t)))))
                              (unless cap-exceeded
                                (let-view #:mut ([es (field reg engines)])
                                  (vec-push! es (shared-clone fresh)))
                                (let ([new-n (let-view ([es (field reg engines)]) (vec-len es))])
                                  (let-view ([eo (field (field core metrics) engines-open)])
                                    (atomic-store! eo new-n #:order relaxed))))
                              (EngNone)))))])
              ;; Lock released; `evicted` (and `fresh` if race won or cap exceeded) drop cleanly outside mutex!
              (match winner
                [(EngSome race-hit) (AcquireRes #t 200 (EngSome race-hit) (bytes-empty))]
                [(EngNone)
                 (if cap-exceeded
                     (AcquireRes #f 503 (EngNone) (bytes-lit "maximum open database engines reached"))
                     (AcquireRes #t 200 (EngSome fresh) (bytes-empty)))]))))))))

(define-fn (daemon-registry-acquire [core : (Ref DaemonCoreState)]
                                    [db-name : (Ref Bytes)]
                                    [ref-kind : i32]
                                    [ref-name : (Ref Bytes)]
                                    [readonly-req? : bool]) -> AcquireRes
  (let ([ar (daemon-registry-acquire-ex core db-name ref-kind ref-name readonly-req? #f)])
    (when (and (field ar ok?) (= ref-kind DSQL_REF_BRANCH) (not readonly-req?))
      (let-view ([opt (field ar eng)])
        (match opt
          [(EngSome sh)
           (let-view ([me (shared-deref sh)])
             (let-view ([e (field me engine)])
               (dsql-exec-lane-ivm-bind! e db-name ref-name
                                         (field (field core cfg) stmt-timeout-ms)
                                         (field (field core cfg) time-slice-us)
                                         #f)))]
          [(EngNone) (void)])))
    ar))

(define-fn (daemon-registry-evict-idle! [core : (Ref DaemonCoreState)]) -> Unit
  (let ([idle-ms (field (field core cfg) engine-idle-ms)])
    (when (= idle-ms 0) (return (void)))
    (let ([now (dsql-os-now-ms)])
      (var [evicted : (Vec (Shared ManagedEngine)) (vec-new #:types ((Shared ManagedEngine)))])
      (with-view ([reg (mutex-lock-view (field core registry))])
        (var [i : u64 0])
        (while (< i (let-view ([es (field reg engines)]) (vec-len es)))
          (let ([should-evict
                 (let-view ([es (field reg engines)])
                   (vec-with-ref #:types ((Shared ManagedEngine) bool) es i
                     (lambda ([sh : (Ref (Shared ManagedEngine))])
                       (if (!= (shared-ref-count sh) 1)
                           #f
                           (let-view ([me (shared-deref sh)])
                             (let ([as (let-view ([a (field me active-sessions)])
                                         (atomic-load a #:order acquire))]
                                   [lu (let-view ([l (field me last-used-ms)])
                                         (atomic-load l #:order relaxed))])
                               (and (= as 0) (>= now lu) (>= (- now lu) idle-ms))))))
                     #f))])
            (if should-evict
                (let ([idx i])
                  (let-view #:mut ([es (field reg engines)])
                    (when (< idx (vec-len es))
                      (match (vec-swap-remove! es idx)
                        [(VecSome popped)
                         (vec-push! evicted popped)
                         (let-view ([ev (field (field core metrics) engines-evicted)])
                           (let ([_p (atomic-fetch-add! ev 1 #:order relaxed)]) (void)))]
                        [(VecNone) (void)]))))
                (set! i (+ i 1)))))
        (let ([new-n (let-view ([es (field reg engines)]) (vec-len es))])
          (let-view ([eo (field (field core metrics) engines-open)])
            (atomic-store! eo new-n #:order relaxed))))
      ;; `evicted` drops here outside the lock
      (void))))

(define-fn (daemon-registry-maintenance-tick! [core : (Ref DaemonCoreState)]) -> Unit
  (daemon-registry-evict-idle! core)
  (let ([ckpt-ms  (field (field core cfg) checkpoint-interval-ms)]
        [sweep-ms (field (field core cfg) sweep-interval-ms)])
    (when (and (= ckpt-ms 0) (= sweep-ms 0)) (return (void)))
    (var [refs : (Vec (Shared ManagedEngine)) (vec-new #:types ((Shared ManagedEngine)))])
    (with-view ([reg (mutex-lock-view (field core registry))])
      (let ([n (let-view ([es (field reg engines)]) (vec-len es))])
        (when (> n 0)
          (let ([start (rem (field reg maint-cursor) n)])
            (var [scanned : u64 0])
            (while (and (< scanned n) (< (vec-len refs) 128))
              (let ([idx (rem (+ start scanned) n)])
                (let-view ([es (field reg engines)])
                  (vec-with-ref #:types ((Shared ManagedEngine) Unit) es idx
                    (lambda ([sh : (Ref (Shared ManagedEngine))])
                      (let ([rw (let-view ([me (shared-deref sh)]) (not (field me is-readonly?)))])
                        (when rw (vec-push! refs (shared-clone sh)))))
                    (void))))
              (set! scanned (+ scanned 1)))
            (set-field! reg maint-cursor (rem (+ start scanned) n))))))
    (let ([rn  (vec-len refs)]
          [now (dsql-os-now-ms)])
      (for-index ([i rn])
        (vec-with-ref #:types ((Shared ManagedEngine) Unit) refs i
          (lambda ([sh : (Ref (Shared ManagedEngine))])
            (let-view ([me (shared-deref sh)])
              (cond
                [(and (not (field me is-object?)) (> ckpt-ms 0))
                 (let ([last-c (let-view ([lc (field me last-checkpoint-ms)])
                                 (atomic-load lc #:order relaxed))])
                   (when (and (>= now last-c) (>= (- now last-c) ckpt-ms))
                     (var [frames : u64 0])
                     (let-view ([e (field me engine)])
                       (let ([_rc (dsql-engine-checkpoint! e frames)]) (void)))
                     (let-view ([lc (field me last-checkpoint-ms)])
                       (atomic-store! lc now #:order relaxed))))]
                [(and (field me is-object?) (> sweep-ms 0)
                      (= (field me ref-kind) DSQL_REF_BRANCH)
                      (let-view ([rn2 (field me ref-name)]) (bytes-eq rn2 (bytes-lit "main")))
                      (or (not (daemon-core-raft-enabled? core))
                          (dsql-raft-is-leader? (daemon-core-raft-ptr core))))
                 (let ([last-s (let-view ([ls (field me last-sweep-ms)])
                                 (atomic-load ls #:order relaxed))])
                   (when (and (>= now last-s) (>= (- now last-s) sweep-ms))
                     (var [ss : DbSweepStats (DbSweepStats 0 0 0 0 0 0 0)])
                     (let-view ([e (field me engine)])
                       (let ([_rc (dsql-engine-sweep-objects! e -1 ss)]) (void)))
                     (let-view ([ls (field me last-sweep-ms)])
                       (atomic-store! ls now #:order relaxed))))]
                [else (void)])))
          (void))))))

(define-fn (registry-find-cached [core : (Ref DaemonCoreState)]
                                 [canon-db : (Ref Bytes)] [ref-kind : i32] [ref-name : (Ref Bytes)]) -> OptEng
  (with-view ([reg (mutex-lock-view (field core registry))])
    (let ([idx (let-view ([es (field reg engines)])
                 (registry-find-idx es canon-db ref-kind ref-name))])
      (if (>= idx 0)
          (let-view ([es (field reg engines)])
            (vec-with-ref #:types ((Shared ManagedEngine) OptEng) es (zext u64 idx)
              (lambda ([sh : (Ref (Shared ManagedEngine))])
                (EngSome (shared-clone sh)))
              (EngNone)))
          (EngNone)))))

(define-fn (flush-cached-branch-if-open! [core : (Ref DaemonCoreState)]
                                         [canon-db : (Ref Bytes)]
                                         [branch-name : (Ref Bytes)]) -> Unit
  (when (= (bytes-len branch-name) 0) (return (void)))
  (match (registry-find-cached core canon-db DSQL_REF_BRANCH branch-name)
    [(EngSome sh)
     (let-view ([me (shared-deref sh)])
       (let-view ([e (field me engine)])
         (let ([_rc (dsql-engine-flush! e)]) (void))))
     (registry-touch-engine! sh (dsql-os-now-ms))]
    [(EngNone) (void)]))

(define-fn (sync-cached-ref-if-open! [core : (Ref DaemonCoreState)]
                                     [canon-db : (Ref Bytes)]
                                     [ref-kind : i32]
                                     [ref-name : (Ref Bytes)]) -> Unit
  (match (registry-find-cached core canon-db ref-kind ref-name)
    [(EngSome sh)
     (var [upd : i32 0])
     (let-view ([me (shared-deref sh)])
       (let-view ([e (field me engine)])
         (let ([_rc (dsql-engine-sync-remote! e upd)]) (void))))
     (registry-touch-engine! sh (dsql-os-now-ms))]
    [(EngNone) (void)]))

;; Returns #t if not open or cleanly evicted; #f if busy (in-flight or active sessions).
(define-fn (close-cached-ref-if-idle! [core : (Ref DaemonCoreState)]
                                      [canon-db : (Ref Bytes)]
                                      [ref-kind : i32]
                                      [ref-name : (Ref Bytes)]) -> bool
  (var [evicted : (Vec (Shared ManagedEngine)) (vec-new #:types ((Shared ManagedEngine)))])
  (let ([ok
         (with-view ([reg (mutex-lock-view (field core registry))])
           (let ([idx (let-view ([es (field reg engines)])
                        (registry-find-idx es canon-db ref-kind ref-name))])
             (if (< idx 0)
                 #t
                 (let ([uidx (zext u64 idx)])
                   (let ([busy (let-view ([es (field reg engines)])
                                 (vec-with-ref #:types ((Shared ManagedEngine) bool) es uidx
                                   (lambda ([sh : (Ref (Shared ManagedEngine))])
                                     (or (> (shared-ref-count sh) 1)
                                         (let-view ([me (shared-deref sh)])
                                           (> (let-view ([a (field me active-sessions)])
                                                (atomic-load a #:order acquire)) 0))))
                                   #t))])
                     (if busy
                         #f
                         (begin
                           (let-view #:mut ([es (field reg engines)])
                             (when (< uidx (vec-len es))
                               (match (vec-swap-remove! es uidx)
                                 [(VecSome popped) (vec-push! evicted popped)]
                                 [(VecNone) (void)])))
                           (let ([new-n (let-view ([es (field reg engines)]) (vec-len es))])
                             (let-view ([eo (field (field core metrics) engines-open)])
                               (atomic-store! eo new-n #:order relaxed)))
                           #t)))))))])
    ;; `evicted` drops cleanly outside the lock
    ok))

;; ============================================================================
;; Accept-Thread Watchdog Tick (Hard stmt_timeout_ms & Mid-Query RST)
;; ============================================================================

(define-fn (daemon-core-watchdog-tick! [core : (Ref DaemonCoreState)]) -> Unit
  (let ([now (dsql-os-now-ms)]
        [nw  (let-view ([wds (field core watchdogs)]) (vec-len wds))])
    (for-index ([i nw])
      (let-view ([wds (field core watchdogs)])
        (vec-with-ref #:types ((Shared (Mutex WatchdogSlot)) Unit) wds i
          (lambda ([sh : (Ref (Shared (Mutex WatchdogSlot)))])
            (let-view ([mu (shared-deref sh)])
              (with-view ([ws (mutex-lock-view mu)])
                (let ([rdb (field ws running-db)])
                  (when (!= rdb 0)
                    (let ([dl (field ws running-deadline-ms)]
                          [fd (field ws running-fd)])
                      (cond
                        [(and (> dl 0) (>= now dl))
                         (set-field! ws timed-out? #t)
                         (dsql-interrupt-raw! rdb)]
                        [(and (>= fd 0) (dsql-os-peek-disconnected? fd))
                         (set-field! ws disconnected? #t)
                         (dsql-interrupt-raw! rdb)]
                        [else (void)])))))))
          (void))))))

;; ============================================================================
;; Per-Worker Session Slots, Tasks & Completed Queue
;; ============================================================================

;; Field drop order: `conn` drops before `engine` so `db_conn_close` always
;; executes before `db_engine_close`.
(define-struct SessionSlot #:layout c
  [in-use?        : bool]
  [busy?          : bool]
  [flags          : u8]
  [slot-id        : u32]
  [ref-kind       : i32]
  [db-hash        : u32]
  [generation     : u64]
  [seq            : u64]
  [last-active-ms : u64]
  [db-name        : Bytes]
  [ref-name       : Bytes]
  [conn           : DSqlConn]
  [engine         : OptEng])

(define-fn (session-slot-empty [sid : u32]) -> SessionSlot
  (SessionSlot #f #f 0 sid DSQL_REF_BRANCH 0 0 0 0
               (bytes-empty) (bytes-empty) (dsql-conn-null) (EngNone)))

;; Field drop order: `cur-stmt` -> `conn` -> `engine`!
(define-struct DaemonTask #:layout c
  [origin-worker        : u16]
  [target-worker        : u16]
  [client-fd            : i32]
  [conn-id              : u64]
  [req-id               : u64]
  [parsed               : ParsedPipeline]
  [db-name              : Bytes]
  [ref-kind             : i32]
  [ref-name             : Bytes]
  [is-execute?               : bool]
  [readonly-enforced?        : bool]
  [admin?                    : bool]
  [has-baton?                : bool]
  [baton-info                : BatonInfo]
  ;; Raft consistency & speculative-RO routing state
  [consistency               : i32]
  [min-raft-index            : u64]
  [follower-speculative-ro?  : bool]
  [explicit-ro-begin?        : bool]
  [strong-barrier-verified?  : bool]
  [needs-leader-forward?     : bool]
  [lost-leadership?          : bool]
  ;; Execution state (touched only on owning worker)
  [has-session?         : bool]
  [session-slot-id      : u32]
  [owns-temp-conn?      : bool]
  [op-idx               : u64]
  [op-count             : u64]
  [cur-op-kind          : i32]
  [cur-begin-mode       : i32]
  [stmt-hdr-written?    : bool]
  [stmt-rows-open?      : bool]
  [stmt-want-rows?      : bool]
  [stmt-rows            : u64]
  [stmt-start-ms        : u64]
  [cur-sql-cstr         : Bytes]
  [cur-sql-len          : u64]
  [cur-sql-off          : u64]
  [cur-op-has-result    : u64]
  [any-error?           : bool]
  [any-conflict?        : bool]
  [any-readonly?        : bool]
  [any-timeout?         : bool]
  [interrupted?         : bool]
  [finished?            : bool]
  [http-status          : i32]
  [resp                 : BoundedBuf]
  [out-baton            : Bytes]
  [has-out-baton?       : bool]
  [out-raft-index       : u64]
  ;; RAII handles in strict reverse-dependency drop order:
  [cur-stmt             : DSqlStmt]
  [conn                 : DSqlConn]
  [engine               : OptEng])

(define-fn (daemon-task-create [core : (Ref DaemonCoreState)]
                               [origin-worker : u16]
                               [target-worker : u16]
                               [conn-id : u64]
                               [req-id : u64]
                               [parsed : ParsedPipeline]
                               [db-name : Bytes]
                               [ref-kind : i32]
                               [ref-name : Bytes]
                               [is-execute? : bool]
                               [readonly-enforced? : bool]
                               [admin? : bool]
                               [has-baton? : bool]
                               [baton-info : BatonInfo]) -> DaemonTask
  (let ([op-cnt (let-view ([ops (field parsed ops)]) (vec-len ops))]
        [max-resp (field (field core cfg) max-response-bytes)])
    (DaemonTask
      origin-worker target-worker -1 conn-id req-id
      parsed db-name ref-kind ref-name
      is-execute? readonly-enforced? admin? has-baton? baton-info
      CONSISTENCY_DEFAULT 0 #f #f #f #f #f
      #f 0 #f
      0 op-cnt OP_EXECUTE 0
      #f #f #t 0 0
      (bytes-empty) 0 0 0
      #f #f #f #f #f #f
      200 (bbuf-new 512 max-resp) (bytes-empty) #f 0
      (dsql-stmt-null) (dsql-conn-null) (EngNone))))

(define-struct CompletedTask #:layout c
  [origin-worker         : u16]
  [http-status           : i32]
  [conn-id               : u64]
  [req-id                : u64]
  [needs-leader-forward? : bool]
  [lost-leadership?      : bool]
  [out-raft-index        : u64]
  [resp-json             : Bytes])

;; Drop order: `active` & `slots` drop BEFORE `dbw` and `core`!
(define-struct DaemonWorkerState #:layout c
  [worker-id       : u16]
  [slot-cap        : u32]
  [next-generation : u64]
  [active          : (HashMap u64 DaemonTask)]
  [stmt-to-req     : (HashMap u64 u64)]
  [slots           : (Vec SessionSlot)]
  [free-slots      : (Vec u32)]
  [completed       : (Vec CompletedTask)]
  [watchdog        : (Shared (Mutex WatchdogSlot))]
  [dbw             : DSqlWorker]
  [core            : (Shared DaemonCoreState)])

(define-fn (daemon-worker-state-new [core-sh : (Ref (Shared DaemonCoreState))]
                                    [worker-id : u16]) -> DaemonWorkerState
  (let* ([max-s (let-view ([c (shared-deref core-sh)]) (field (field c cfg) max-sessions))]
         [init-cap : u64 (let ([m (zext u64 max-s)]) (if (< m 64) m 64))]
         [slots (vec-with-cap #:types (SessionSlot) init-cap)]
         [free-slots (vec-with-cap #:types (u32) init-cap)])
    (let ([wd (let-view ([c (shared-deref core-sh)])
                (let-view ([wds (field c watchdogs)])
                  (vec-with-ref #:types ((Shared (Mutex WatchdogSlot)) (Shared (Mutex WatchdogSlot)))
                    wds (zext u64 worker-id)
                    (lambda ([sh : (Ref (Shared (Mutex WatchdogSlot)))]) (shared-clone sh))
                    (share (mutex-new (WatchdogSlot 0 -1 #f #f 0))))))]
          ;; A daemon that restarts with the same baton secret must not hand out the batons it gave
          ;; before: an old one would then open another client's transaction.
          [gen (let ([rnd (dsql-os-fill-random 8)]) (shr (bytes-window-u64 rnd 0) 1))])
      (DaemonWorkerState
        worker-id max-s gen
        (hashmap-new #:types (u64 DaemonTask))
        (hashmap-new #:types (u64 u64))
        slots
        free-slots
        (vec-new #:types (CompletedTask))
        wd
        (let-view ([c (shared-deref core-sh)])
          (dsql-worker-create-async 16 0 (field (field c cfg) time-slice-us)))
        (shared-clone core-sh)))))

(define-fn (daemon-worker-set-wake! [w : (Mut DaemonWorkerState)] [cb-u64 : u64] [ctx-u64 : u64]) -> Unit
  (let-view ([dbw (field w dbw)])
    (dsql-worker-set-wake-raw! dbw cb-u64 ctx-u64)))

(define-fn (daemon-worker-ready-count [w : (Ref DaemonWorkerState)]) -> u64
  (let-view ([dbw (field w dbw)])
    (dsql-worker-ready-count dbw)))

(define-fn (daemon-worker-completed-count [w : (Ref DaemonWorkerState)]) -> u64
  (let-view ([cs (field w completed)]) (vec-len cs)))

(define-fn (daemon-worker-pop-completed! [w : (Mut DaemonWorkerState)]
                                         [out-ok : (Mut bool)]) -> CompletedTask
  (let-view #:mut ([cs (field w completed)])
    (if (= (vec-len cs) 0)
        (begin
          (mut-set! out-ok #f)
          (CompletedTask 0 200 0 0 #f #f 0 (bytes-empty)))
        (match (vec-swap-remove! cs 0)
          [(VecSome ct)
           (mut-set! out-ok #t)
           ct]
          [(VecNone)
           (mut-set! out-ok #f)
           (CompletedTask 0 200 0 0 #f #f 0 (bytes-empty))]))))

;; ============================================================================
;; Session Slot Helpers (Exclusively Accessed on Owning Worker Thread)
;; ============================================================================

(define-fn (worker-close-slot-at! [w : (Mut DaemonWorkerState)] [sid : u32] [expired? : bool]) -> Unit
  (let ([uid (zext u64 sid)])
    (var [was-in-use : bool #f])
    (let-view #:mut ([slots (field w slots)])
      (when (< uid (vec-len slots))
        (vec-with-mut #:types (SessionSlot Unit) slots uid
          (lambda ([s : (Mut SessionSlot)])
            (when (field s in-use?)
              (set! was-in-use #t)
              ;; Close conn BEFORE releasing engine!
              (let-view #:mut ([c (field s conn)])
                (dsql-conn-close-now! c))
              (let ([old-eng (replace-field! s engine (EngNone))])
                (match old-eng
                  [(EngSome sh)
                   (let-view ([me (shared-deref sh)])
                     (let-view ([a (field me active-sessions)])
                       (atomic-fetch-sub! a 1 #:order release)))
                   (registry-touch-engine! sh (dsql-os-now-ms))]
                  [(EngNone) (void)]))
              (set-field! s in-use? #f)
              (set-field! s busy? #f)))
          (void))))
    (when was-in-use
      (let-view #:mut ([fs (field w free-slots)])
        (vec-push! fs sid))
      (let-view ([core (shared-deref (field w core))])
        (let-view ([sa (field (field core metrics) sessions-active)])
          (atomic-fetch-sub! sa 1 #:order acq-rel))
        (when expired?
          (let-view ([se (field (field core metrics) sessions-expired)])
            (atomic-fetch-add! se 1 #:order relaxed)))))))

(define-fn (core-try-reserve-session! [core : (Ref DaemonCoreState)]) -> bool
  (let ([lim (zext u64 (field (field core cfg) max-sessions))])
    (let-view ([sa (field (field core metrics) sessions-active)])
      (loop ()
        (let ([cur (atomic-load sa #:order acquire)])
          (if (>= cur lim)
              #f
              (if (atomic-cas! sa cur (+ cur 1) #:order acq-rel)
                  #t
                  (recur))))))))

(define-fn (worker-alloc-slot-id! [w : (Mut DaemonWorkerState)]) -> i64
  (let ([reserved (let-view ([core (shared-deref (field w core))])
                    (core-try-reserve-session! core))])
    (unless reserved (return -1)))
  ;; O(1) pop from recycled free-slots stack first
  (var [reused : i64 -1])
  (let-view #:mut ([fs (field w free-slots)])
    (match (vec-pop! fs)
      [(VecSome sid) (set! reused (zext i64 sid))]
      [(VecNone) (void)]))
  (when (>= reused 0) (return reused))
  ;; Otherwise grow `w.slots` lazily by 1 (up to u32::MAX)
  (let ([idx (let-view ([slots (field w slots)]) (vec-len slots))])
    (when (>= idx 4294967295)
      (let-view ([core (shared-deref (field w core))])
        (let-view ([sa (field (field core metrics) sessions-active)])
          (atomic-fetch-sub! sa 1 #:order acq-rel)))
      (return -1))
    (let ([sid (trunc u32 idx)])
      (let-view #:mut ([slots (field w slots)])
        (vec-push! slots (session-slot-empty sid)))
      (zext i64 sid))))

;; ============================================================================
;; Async Pipeline Execution State Machine
;; ============================================================================

(define-fn (sqlite-rc-error-code [rc : i32] [is-conflict? : bool] [is-timeout? : bool]) -> Bytes
  (cond
    [(or is-conflict? (= rc DSQL_CONFLICT) (= rc DSQL_BUSY_SNAPSHOT)) (bytes-lit "CONFLICT")]
    [is-timeout? (bytes-lit "TIMEOUT")]
    [(= rc DSQL_INTERRUPT) (bytes-lit "INTERRUPTED")]
    [(= rc DSQL_READONLY) (bytes-lit "READONLY")]
    [(= rc DSQL_AUTH) (bytes-lit "FORBIDDEN")]
    [(= (bitand rc 255) DSQL_CONSTRAINT) (bytes-lit "CONSTRAINT")]
    [(= rc DSQL_NOMEM) (bytes-lit "NOMEM")]
    [(= rc DSQL_NOTFOUND) (bytes-lit "NOT_FOUND")]
    [else (bytes-lit "SQL_ERROR")]))

(define-fn (task-append-op-comma! [t : (Mut DaemonTask)]) -> Unit
  (when (> (field t cur-op-has-result) 0)
    (let-view #:mut ([r (field t resp)]) (bbuf-push! r 44))
    (void))
  (set-field! t cur-op-has-result (+ (field t cur-op-has-result) 1)))

(define-fn (task-append-op-error! [t : (Mut DaemonTask)]
                                  [code : (Ref Bytes)] [sqlite-code : i32] [msg : (Ref Bytes)]) -> Unit
  (task-append-op-comma! t)
  (let-view #:mut ([r (field t resp)])
    (bbuf-append-bytes! r (bytes-lit "{\"type\":\"error\",\"error\":{\"code\":"))
    (if (> (bytes-len code) 0)
        (bbuf-append-json-str! r code)
        (bbuf-append-bytes! r (bytes-lit "\"SQL_ERROR\"")))
    (when (!= sqlite-code 0)
      (bbuf-append-bytes! r (bytes-lit ",\"sqlite_code\":"))
      (bbuf-append-i64! r (sext i64 sqlite-code)))
    (bbuf-append-bytes! r (bytes-lit ",\"message\":"))
    (if (> (bytes-len msg) 0)
        (bbuf-append-json-str! r msg)
        (bbuf-append-bytes! r (bytes-lit "\"error\"")))
    (bbuf-append-bytes! r (bytes-lit "}}"))
    (void)))

(define-fn (task-push-completed! [w : (Mut DaemonWorkerState)] [t : (Mut DaemonTask)]) -> Unit
  (set-field! t finished? #t)
  (let ([body (let-view #:mut ([r (field t resp)])
                (replace-field! r buf (bytes-empty)))])
    (let-view #:mut ([cs (field w completed)])
      (vec-push! cs (CompletedTask (field t origin-worker)
                                   (field t http-status)
                                   (field t conn-id)
                                   (field t req-id)
                                   (field t needs-leader-forward?)
                                   (field t lost-leadership?)
                                   (field t out-raft-index)
                                   body)))))

;; Cleanly return `conn` back into `slots[sid]` (moving ownership via `replace-field!`).
(define-fn (worker-return-conn-to-slot! [w : (Mut DaemonWorkerState)]
                                        [sid : u32] [conn-in : DSqlConn]
                                        [rotate? : bool] [now : u64]) -> Unit
  (let ([uid (zext u64 sid)])
    (var [cbox : (Vec DSqlConn) (vec-new #:types (DSqlConn))])
    (vec-push! cbox conn-in)
    (let-view #:mut ([slots (field w slots)])
      (when (< uid (vec-len slots))
        (vec-with-mut #:types (SessionSlot Unit) slots uid
          (lambda ([s : (Mut SessionSlot)])
            (match (vec-swap-remove! cbox 0)
              [(VecSome c0) (set-field! s conn c0)]
              [(VecNone) (void)])
            (when rotate?
              (set-field! s seq (+ (field s seq) 1))
              (set-field! s last-active-ms now))
            (set-field! s busy? #f))
          (void))))))

(define-fn (task-finish-error-envelope! [w : (Mut DaemonWorkerState)] [t : (Mut DaemonTask)]
                                        [http-status : i32] [code : (Ref Bytes)]
                                        [sqlite-code : i32] [msg : (Ref Bytes)]) -> Unit
  (let-view #:mut ([st (field t cur-stmt)]) (dsql-stmt-close-now! st))
  (cond
    [(field t has-session?)
     (let ([c (replace-field! t conn (dsql-conn-null))])
       (worker-return-conn-to-slot! w (field t session-slot-id) c #f 0))]
    [(field t owns-temp-conn?)
     (let-view #:mut ([c (field t conn)]) (dsql-conn-close-now! c))
     (set-field! t owns-temp-conn? #f)
     (let ([old-e (replace-field! t engine (EngNone))])
       (match old-e
         [(EngSome sh) (registry-touch-engine! sh (dsql-os-now-ms))]
         [(EngNone) (void)]))]
    [else
     (let ([old-e (replace-field! t engine (EngNone))])
       (match old-e
         [(EngSome sh) (registry-touch-engine! sh (dsql-os-now-ms))]
         [(EngNone) (void)]))])
  (let-view #:mut ([r (field t resp)])
    (bbuf-reset! r 0)
    (daemon-format-error-json! r code sqlite-code msg))
  (set-field! t http-status http-status)
  (let-view ([core (shared-deref (field w core))])
    (let-view ([et (field (field core metrics) errors-total)])
      (atomic-fetch-add! et 1 #:order relaxed)))
  (task-push-completed! w t))

(define-fn (task-finish-pipeline! [w : (Mut DaemonWorkerState)] [t : (Mut DaemonTask)]
                                  [explicit-close? : bool]) -> Unit
  (let-view #:mut ([st (field t cur-stmt)]) (dsql-stmt-close-now! st))
  (let* ([in-txn (let-view ([c (field t conn)])
                   (and (dsql-conn-valid? c) (not (dsql-conn-autocommit? c))))]
         [txn-st0 (let-view ([c (field t conn)])
                    (if (dsql-conn-valid? c) (dsql-conn-txn-state c) DSQL_TXN_NONE))]
         [now (dsql-os-now-ms)]
         [shutting-down (let-view ([core (shared-deref (field w core))])
                          (daemon-core-shutting-down? core))]
         [resp-ovf (field (field t resp) overflow?)]
         [keep-session (and in-txn (not (field t interrupted?)) (not explicit-close?)
                            (not resp-ovf) (not shutting-down))])
    (var [txn-st : i32 txn-st0])

    ;; Speculative-RO execution on a Raft follower:
    ;;   - If a write was rejected as read-only (for an RW-authorized caller), OR
    ;;   - If an unclassified SQL BEGIN opened a new interactive tx without explicit read_only,
    ;; discard the side-effect-free speculative run and signal transparent leader forwarding.
    (when (and (field t follower-speculative-ro?)
               (or (field t any-readonly?)
                   (and keep-session (not (field t has-session?)) (not (field t explicit-ro-begin?)))))
      (cond
        [(field t has-session?)
         (let ([c (replace-field! t conn (dsql-conn-null))])
           (worker-return-conn-to-slot! w (field t session-slot-id) c #f 0))]
        [(field t owns-temp-conn?)
         (let-view #:mut ([c (field t conn)]) (dsql-conn-close-now! c))
         (set-field! t owns-temp-conn? #f)
         (let ([old-e (replace-field! t engine (EngNone))])
           (match old-e
             [(EngSome sh) (registry-touch-engine! sh now)]
             [(EngNone) (void)]))]
        [else
         (let ([old-e (replace-field! t engine (EngNone))])
           (match old-e
             [(EngSome sh) (registry-touch-engine! sh now)]
             [(EngNone) (void)]))])
      (set-field! t needs-leader-forward? #t)
      (task-push-completed! w t)
      (return (void)))

    (if keep-session
        (begin
          (if (not (field t has-session?))
              ;; Promote temporary connection to a pinned interactive SessionSlot
              (let ([free-sid (worker-alloc-slot-id! w)])
                (when (< free-sid 0)
                  (task-finish-error-envelope! w t 503 (bytes-lit "MAX_SESSIONS") 0
                                               (bytes-lit "maximum concurrent interactive sessions reached"))
                  (return (void)))
                (let* ([uid (zext u64 free-sid)]
                       [new-gen (+ (field w next-generation) 1)]
                       [flags : u8 (if (field t readonly-enforced?) BATON_FLAG_READONLY 0)]
                       [conn-mv (replace-field! t conn (dsql-conn-null))]
                       [eng-mv  (replace-field! t engine (EngNone))])
                  (set-field! w next-generation new-gen)
                  (set-field! t owns-temp-conn? #f)
                  (set-field! t has-session? #t)
                  (set-field! t session-slot-id (trunc u32 uid))
                  ;; Extract canonical metadata & increment active-sessions
                  (var [s-db : Bytes (bytes-empty)])
                  (var [s-rk : i32 DSQL_REF_BRANCH])
                  (var [s-rn : Bytes (bytes-empty)])
                  (var [ebox : (Vec OptEng) (vec-new #:types (OptEng))])
                  (match eng-mv
                    [(EngSome sh)
                     (let-view ([me (shared-deref sh)])
                       (set! s-db (let-view ([d (field me db-name)]) (bytes-clone d)))
                       (set! s-rk (field me ref-kind))
                       (set! s-rn (let-view ([r (field me ref-name)]) (bytes-clone r)))
                       (let-view ([as (field me active-sessions)])
                         (atomic-fetch-add! as 1 #:order release)))
                     (vec-push! ebox (EngSome sh))]
                    [(EngNone)
                     (vec-push! ebox (EngNone))])
                  (let ([dbh (daemon-target-hash s-db (trunc u8 s-rk) s-rn)])
                    (var [cbox : (Vec DSqlConn) (vec-new #:types (DSqlConn))])
                    (vec-push! cbox conn-mv)
                    (var [dbbox : (Vec Bytes) (vec-new #:types (Bytes))])
                    (vec-push! dbbox s-db)
                    (var [rnbox : (Vec Bytes) (vec-new #:types (Bytes))])
                    (vec-push! rnbox s-rn)
                    (let-view #:mut ([slots (field w slots)])
                      (when (< uid (vec-len slots))
                        (vec-with-mut #:types (SessionSlot Unit) slots uid
                          (lambda ([s : (Mut SessionSlot)])
                            (set-field! s in-use? #t)
                            (set-field! s busy? #f)
                            (set-field! s flags flags)
                            (set-field! s generation new-gen)
                            (set-field! s seq 1)
                            (set-field! s ref-kind s-rk)
                            (set-field! s db-hash dbh)
                            (set-field! s last-active-ms now)
                            (match (vec-swap-remove! dbbox 0) [(VecSome v) (set-field! s db-name v)] [(VecNone) (void)])
                            (match (vec-swap-remove! rnbox 0) [(VecSome v) (set-field! s ref-name v)] [(VecNone) (void)])
                            (match (vec-swap-remove! cbox 0)  [(VecSome v) (set-field! s conn v)] [(VecNone) (void)])
                            (match (vec-swap-remove! ebox 0)  [(VecSome v) (set-field! s engine v)] [(VecNone) (void)]))
                          (void))))
                    (let-view ([core (shared-deref (field w core))])
                      (let-view ([sc (field (field core metrics) sessions-created)])
                        (atomic-fetch-add! sc 1 #:order relaxed))
                      (let* ([raft-nid : u32 (if (daemon-core-raft-enabled? core)
                                                 (trunc u32 (field (field core cfg) raft-id))
                                                 0)]
                             [binfo (BatonInfo (field w worker-id) flags 0 (trunc u32 uid) new-gen 1 dbh raft-nid)])
                        (let ([tok (let-view ([sec (field (field core cfg) baton-secret)])
                                     (daemon-baton-sign sec binfo))])
                          (set-field! t out-baton tok)
                          (set-field! t has-out-baton? (> (bytes-len (field t out-baton)) 0))))))))
              ;; Rotate sequence counter on existing interactive session
              (let ([sid (field t session-slot-id)]
                    [conn-mv (replace-field! t conn (dsql-conn-null))])
                (worker-return-conn-to-slot! w sid conn-mv #t now)
                (let ([uid (zext u64 sid)])
                  (var [binfo : BatonInfo (BatonInfo (field w worker-id) 0 0 sid 0 0 0 0)])
                  (let ([raft-nid : u32 (let-view ([core (shared-deref (field w core))])
                                          (if (daemon-core-raft-enabled? core)
                                              (trunc u32 (field (field core cfg) raft-id))
                                              0))])
                    (let-view ([slots (field w slots)])
                      (when (< uid (vec-len slots))
                        (vec-with-ref #:types (SessionSlot Unit) slots uid
                          (lambda ([s : (Ref SessionSlot)])
                            (set! binfo (BatonInfo (field w worker-id) (field s flags) 0
                                                   (field s slot-id) (field s generation)
                                                   (field s seq) (field s db-hash) raft-nid)))
                          (void)))))
                  (let-view ([core (shared-deref (field w core))])
                    (let ([tok (let-view ([sec (field (field core cfg) baton-secret)])
                                 (daemon-baton-sign sec binfo))])
                      (set-field! t out-baton tok)
                      (set-field! t has-out-baton? (> (bytes-len (field t out-baton)) 0))))))))
        ;; Transaction ended, closed, or aborted — release resources cleanly
        (begin
          (cond
            [(field t has-session?)
             (let-view #:mut ([c (field t conn)]) (dsql-conn-close-now! c))
             (worker-close-slot-at! w (field t session-slot-id) #f)
             (set-field! t has-session? #f)]
            [(field t owns-temp-conn?)
             (let-view #:mut ([c (field t conn)]) (dsql-conn-close-now! c))
             (set-field! t owns-temp-conn? #f)
             (let ([old-e (replace-field! t engine (EngNone))])
               (match old-e
                 [(EngSome sh) (registry-touch-engine! sh now)]
                 [(EngNone) (void)]))]
            [else (void)])
          (set-field! t has-out-baton? #f)
          (set! txn-st DSQL_TXN_NONE)))

    (when (field (field t resp) overflow?)
      (let-view #:mut ([r (field t resp)])
        (bbuf-reset! r 0)
        (daemon-format-error-json! r (bytes-lit "LIMIT_EXCEEDED") 0
                                   (bytes-lit "response exceeded max_response_bytes limit")))
      (set-field! t http-status 422)
      (let-view ([core (shared-deref (field w core))])
        (let-view ([et (field (field core metrics) errors-total)])
          (atomic-fetch-add! et 1 #:order relaxed)))
      (task-push-completed! w t)
      (return (void)))

    ;; Leader stepped down while executing a write: return clean 503 NOT_LEADER
    (let ([stepped-down
           (let-view ([core (shared-deref (field w core))])
             (and (daemon-core-raft-enabled? core)
                  (field t any-error?)
                  (not (field t any-conflict?))
                  (not (field t any-timeout?))
                  (not (field t any-readonly?))
                  (not (field t readonly-enforced?))
                  (not (dsql-raft-is-leader? (daemon-core-raft-ptr core)))))])
      (when stepped-down
        (let-view ([core (shared-deref (field w core))])
          (let-view #:mut ([r (field t resp)])
            (bbuf-reset! r 0)
            (daemon-format-not-leader-json! core r (bytes-lit "leadership lost while executing write")))
          (set-field! t http-status 503)
          (set-field! t lost-leadership? #t)
          (set-field! t out-raft-index (dsql-raft-last-applied (daemon-core-raft-ptr core)))
          (let-view ([nl (field (field core metrics) raft-not-leader-total)]
                     [et (field (field core metrics) errors-total)])
            (atomic-fetch-add! nl 1 #:order relaxed)
            (atomic-fetch-add! et 1 #:order relaxed)))
        (task-push-completed! w t)
        (return (void))))

    ;; Close JSON envelope: ],"baton":...,"tx_state":...[,"raft_index":...]}
    (let-view ([core (shared-deref (field w core))])
      (let-view #:mut ([r (field t resp)])
        (bbuf-append-bytes! r (bytes-lit "],\"baton\":"))
        (if (field t has-out-baton?)
            (begin
              (let-view ([ob (field t out-baton)]) (bbuf-append-json-str! r ob))
              (bbuf-append-bytes! r (bytes-lit ",\"expires_in_ms\":"))
              (bbuf-append-u64! r (field (field core cfg) idle-tx-ms)))
            (bbuf-append-bytes! r (bytes-lit "null")))
        (let-view ([bu (field (field core cfg) base-url)])
          (when (> (bytes-len bu) 0)
            (bbuf-append-bytes! r (bytes-lit ",\"base_url\":"))
            (bbuf-append-json-str! r bu)))
        (bbuf-append-bytes! r (bytes-lit ",\"tx_state\":"))
        (cond
          [(= txn-st DSQL_TXN_WRITE) (bbuf-append-bytes! r (bytes-lit "\"write\""))]
          [(= txn-st DSQL_TXN_READ)  (bbuf-append-bytes! r (bytes-lit "\"read\""))]
          [else                      (bbuf-append-bytes! r (bytes-lit "\"none\""))])
        (when (daemon-core-raft-enabled? core)
          (let ([ridx (dsql-raft-last-applied (daemon-core-raft-ptr core))])
            (set-field! t out-raft-index ridx)
            (bbuf-append-bytes! r (bytes-lit ",\"raft_index\":"))
            (bbuf-append-u64! r ridx)))
        (bbuf-push! r 125)
        (void))
      (cond
        [(field (field t resp) overflow?)
         (let-view #:mut ([r (field t resp)])
           (bbuf-reset! r 0)
           (daemon-format-error-json! r (bytes-lit "LIMIT_EXCEEDED") 0
                                      (bytes-lit "response exceeded max_response_bytes limit")))
         (set-field! t http-status 422)
         (let-view ([et (field (field core metrics) errors-total)])
           (atomic-fetch-add! et 1 #:order relaxed)
           (void))]
        [(field t any-conflict?)
         (set-field! t http-status 409)
         (let-view ([ct (field (field core metrics) conflicts-total)]
                    [et (field (field core metrics) errors-total)])
           (atomic-fetch-add! ct 1 #:order relaxed)
           (atomic-fetch-add! et 1 #:order relaxed)
           (void))]
        [(field t any-timeout?)
         (set-field! t http-status 504)
         (let-view ([tt (field (field core metrics) timeouts-total)]
                    [et (field (field core metrics) errors-total)])
           (atomic-fetch-add! tt 1 #:order relaxed)
           (atomic-fetch-add! et 1 #:order relaxed)
           (void))]
        [(field t any-readonly?)
         (set-field! t http-status 403)
         (let-view ([et (field (field core metrics) errors-total)])
           (atomic-fetch-add! et 1 #:order relaxed)
           (void))]
        [(and (field t is-execute?) (field t any-error?))
         (set-field! t http-status 400)
         (let-view ([et (field (field core metrics) errors-total)])
           (atomic-fetch-add! et 1 #:order relaxed)
           (void))]
        [else
         (set-field! t http-status 200)
         (when (field t any-error?)
           (let-view ([et (field (field core metrics) errors-total)])
             (atomic-fetch-add! et 1 #:order relaxed)))]))
    (task-push-completed! w t)))

(define-fn (write-stmt-header! [t : (Mut DaemonTask)]) -> bool
  (task-append-op-comma! t)
  (let ([ncols (let-view ([st (field t cur-stmt)]) (dsql-col-count st))])
    (let-view #:mut ([r (field t resp)])
      (bbuf-append-bytes! r (bytes-lit "{\"type\":\"execute\",\"ok\":true,\"cols\":["))
      (var [c : i32 0])
      (while (< c ncols)
        (when (> c 0) (bbuf-push! r 44))
        (let ([cname (let-view ([st (field t cur-stmt)]) (dsql-col-name st c))])
          (var [has-dt : bool #f])
          (let ([dtype (let-view ([cn (field t conn)]) (dsql-conn-cur-stmt-decltype cn c has-dt))])
            (bbuf-append-bytes! r (bytes-lit "{\"name\":"))
            (bbuf-append-json-str! r cname)
            (bbuf-append-bytes! r (bytes-lit ",\"decltype\":"))
            (if has-dt
                (bbuf-append-json-str! r dtype)
                (bbuf-append-bytes! r (bytes-lit "null")))
            (bbuf-push! r 125)))
        (set! c (+ c 1)))
      (bbuf-append-bytes! r (bytes-lit "],\"rows\":["))
      (void))
    (set-field! t stmt-hdr-written? #t)
    (set-field! t stmt-rows-open? #t)
    (not (field (field t resp) overflow?))))

(define-fn (hex-val-u8 [c : u8]) -> i32 #:inline always
  (cond
    [(and (>= c 48) (<= c 57))  (zext i32 (- c 48))]
    [(and (>= c 97) (<= c 102)) (+ (zext i32 (- c 97)) 10)]
    [(and (>= c 65) (<= c 70))  (+ (zext i32 (- c 65)) 10)]
    [else -1]))

(define-fn (parse-uuid16-bytes [s : (Ref Bytes)] [out16 : (Mut Bytes)]) -> bool
  (bytes-clear! out16)
  (let ([n (bytes-len s)])
    (cond
      [(= n 32)
       (for-index ([i 16])
         (let ([h1 (hex-val-u8 (bytes-get s (* i 2)))]
               [h2 (hex-val-u8 (bytes-get s (+ (* i 2) 1)))])
           (when (or (< h1 0) (< h2 0)) (return #f))
           (bytes-push! out16 (bitor (shl (trunc u8 h1) 4) (trunc u8 h2)))))
       #t]
      [(= n 36)
       (when (or (!= (bytes-get s 8) 45) (!= (bytes-get s 13) 45)
                 (!= (bytes-get s 18) 45) (!= (bytes-get s 23) 45))
         (return #f))
       (var [pos : u64 0])
       (for-index ([_i 16])
         (let ([p0 (if (or (= pos 8) (= pos 13) (= pos 18) (= pos 23)) (+ pos 1) pos)])
           (when (> (+ p0 2) 36) (return #f))
           (let ([h1 (hex-val-u8 (bytes-get s p0))]
                 [h2 (hex-val-u8 (bytes-get s (+ p0 1)))])
             (when (or (< h1 0) (< h2 0)) (return #f))
             (bytes-push! out16 (bitor (shl (trunc u8 h1) 4) (trunc u8 h2)))
             (set! pos (+ p0 2)))))
       #t]
      [else #f])))

(define-fn (append-stmt-row! [t : (Mut DaemonTask)]) -> bool
  (let ([ncols (let-view ([st (field t cur-stmt)]) (dsql-col-count st))]
        [empty-b (bytes-empty)])
    (let-view #:mut ([r (field t resp)])
      (when (> (field t stmt-rows) 0) (bbuf-push! r 44))
      (bbuf-push! r 91) ;; '['
      (var [c : i32 0])
      (while (< c ncols)
        (when (> c 0) (bbuf-push! r 44))
        (let ([ctype (let-view ([st (field t cur-stmt)]) (dsql-col-type st c))]
              [csub  (let-view ([st (field t cur-stmt)]) (dsql-col-subtype st c))])
          (switch ctype
            [DSQL_TYPE_NULL
             (bbuf-append-tagged-val! r VAL_NULL 0 0.0 empty-b)]
            [DSQL_TYPE_INTEGER
             (let ([iv (let-view ([st (field t cur-stmt)]) (dsql-col-i64 st c))])
               (if (= csub DSQL_SUBTYPE_BOOL)
                   (bbuf-append-tagged-val! r VAL_BOOL (if (!= iv 0) 1 0) 0.0 empty-b)
                   (bbuf-append-tagged-val! r VAL_INTEGER iv 0.0 empty-b)))]
            [DSQL_TYPE_FLOAT
             (let ([fv (let-view ([st (field t cur-stmt)]) (dsql-col-f64 st c))])
               (bbuf-append-tagged-val! r VAL_FLOAT 0 fv empty-b))]
            [DSQL_TYPE_TEXT
             (let ([vk (if (= csub DSQL_SUBTYPE_JSON) VAL_JSON VAL_TEXT)]
                   [txt (let-view ([st (field t cur-stmt)]) (dsql-col-text st c))])
               (bbuf-append-tagged-val! r vk 0 0.0 txt))]
            [DSQL_TYPE_BLOB
             (if (or (= csub DSQL_SUBTYPE_UUID) (= csub DSQL_SUBTYPE_JSONB) (= csub DSQL_SUBTYPE_ARRAY))
                 (let ([vk (cond
                             [(= csub DSQL_SUBTYPE_UUID)  VAL_UUID]
                             [(= csub DSQL_SUBTYPE_ARRAY) VAL_ARRAY]
                             [else VAL_JSON])]
                       [txt (let-view ([st (field t cur-stmt)]) (dsql-col-rich-text st c))])
                   (bbuf-append-tagged-val! r vk 0 0.0 txt))
                 (let ([bl (let-view ([st (field t cur-stmt)]) (dsql-col-blob st c))])
                   (bbuf-append-tagged-val! r VAL_BLOB 0 0.0 bl)))]
            [else
             (bbuf-append-tagged-val! r VAL_NULL 0 0.0 empty-b)]))
        (set! c (+ c 1)))
      (bbuf-push! r 93) ;; ']'
      (void))
    (not (field (field t resp) overflow?))))

(define-fn (bind-op-args! [t : (Mut DaemonTask)] [op-idx : u64]) -> i32
  (var [astart : u64 0])
  (var [acount : u64 0])
  (let-view ([ops (field (field t parsed) ops)])
    (vec-with-ref #:types (DaemonOp Unit) ops op-idx
      (lambda ([op : (Ref DaemonOp)])
        (set! astart (field op arg-start))
        (set! acount (field op arg-count)))
      (void)))
  (when (= acount 0) (return DSQL_OK))
  (var [pos-idx : i32 1])
  (let ([n-args (let-view ([as (field (field t parsed) args)]) (vec-len as))])
    (for-index ([i acount])
      (let ([aidx (+ astart i)])
        (when (>= aidx n-args) (return DSQL_ERROR))
        (var [rc : i32 DSQL_OK])
        (let-view ([as (field (field t parsed) args)])
          (vec-with-ref #:types (DaemonArg Unit) as aidx
            (lambda ([arg : (Ref DaemonArg)])
              (let ([bidx : i32
                      (if (!= (field arg is-named) 0)
                          (let-view ([nm (field arg name)] [cn (field t conn)])
                            (dsql-conn-cur-stmt-param-idx cn nm))
                          (let ([cur pos-idx])
                            (set! pos-idx (+ pos-idx 1))
                            cur))])
                (if (<= bidx 0)
                    (set! rc DSQL_ERROR)
                    (let ([k (field arg kind)])
                      (let-view ([st (field t cur-stmt)])
                        (switch k
                          [VAL_NULL    (set! rc (dsql-bind-null! st bidx))]
                          [VAL_INTEGER (set! rc (dsql-bind-i64! st bidx (field arg ival)))]
                          [VAL_FLOAT   (set! rc (dsql-bind-f64! st bidx (field arg fval)))]
                          [VAL_TEXT    (let-view ([d (field arg data)]) (set! rc (dsql-bind-text! st bidx d)))]
                          [VAL_BLOB    (let-view ([d (field arg data)]) (set! rc (dsql-bind-blob! st bidx d)))]
                          [VAL_JSON    (let-view ([d (field arg data)]) (set! rc (dsql-bind-json! st bidx d)))]
                          [VAL_ARRAY   (let-view ([d (field arg data)]) (set! rc (dsql-bind-array-json! st bidx d)))]
                          [VAL_BOOL    (set! rc (dsql-bind-bool! st bidx (if (!= (field arg ival) 0) 1 0)))]
                          [VAL_UUID
                           (var [raw16 : Bytes (bytes-with-cap 16)])
                           (let ([ok (let-view ([d (field arg data)]) (parse-uuid16-bytes d raw16))])
                             (set! rc (if ok (dsql-bind-uuid! st bidx raw16) DSQL_ERROR)))]
                          [else (set! rc DSQL_ERROR)]))))))
            (void)))
        (when (!= rc DSQL_OK) (return rc)))))
  DSQL_OK)

(define-fn (has-non-ws-sql? [sql-cstr : (Ref Bytes)] [sql-len : u64] [off : u64]) -> bool
  (let ([lim (if (<= sql-len (bytes-len sql-cstr)) sql-len (bytes-len sql-cstr))])
    (if (>= off lim)
        #f
        (loop ([i : u64 off]) #:invariant (<= i lim)
          (if (= i lim)
              #f
              (let ([c (bytes-get sql-cstr i)])
                (if (or (= c 32) (= c 9) (= c 13) (= c 10) (= c 59) (= c 0))
                    (recur (+ i 1))
                    #t)))))))

(define-fn (task-is-object-db? [w : (Ref DaemonWorkerState)] [t : (Ref DaemonTask)]) -> bool
  (let-view ([e (field t engine)])
    (match e
      [(EngSome sh)
       (return (let-view ([me (shared-deref sh)]) (field me is-object?)))]
      [(EngNone) (void)]))
  (if (field t has-session?)
      (let ([uid (zext u64 (field t session-slot-id))])
        (let-view ([slots (field w slots)])
          (vec-with-ref #:types (SessionSlot bool) slots uid
            (lambda ([s : (Ref SessionSlot)])
              (let-view ([se (field s engine)])
                (match se
                  [(EngSome sh) (let-view ([me (shared-deref sh)]) (field me is-object?))]
                  [(EngNone) #f])))
            #f)))
      #f))

;; Pump `t` until it finishes (`finished? == #t`) or parks (`DB_WAIT_IO` / `DB_YIELD`).
;; Returns: 0 = finished, 1 = parked on DB_WAIT_IO, 2 = parked on DB_YIELD (caller should wake).
(define-fn (daemon-task-pump! [w : (Mut DaemonWorkerState)] [t : (Mut DaemonTask)]) -> i32
  (when (field t finished?) (return 0))
  (var [explicit-close : bool #f])
  (let ([timeout-ms (let-view ([core (shared-deref (field w core))]) (field (field core cfg) stmt-timeout-ms))]
        [max-rows   (let-view ([core (shared-deref (field w core))]) (field (field core cfg) max-rows-per-stmt))])
    (while (and (not (field t finished?)) (< (field t op-idx) (field t op-count)))
      ;; 1. Resume / step an active prepared statement
      (if (let-view ([st (field t cur-stmt)]) (dsql-stmt-valid? st))
          (begin
            (var [step-loop : bool #t])
            (while step-loop
              (cond
                [(field t interrupted?)
                 (let-view #:mut ([st (field t cur-stmt)]) (dsql-stmt-close-now! st))
                 (set-field! t any-error? #t)
                 (set-field! t op-idx (field t op-count))
                 (set! step-loop #f)]
                [else
                 (let ([now (dsql-os-now-ms)]
                       [s0  (field t stmt-start-ms)])
                   (if (and (> timeout-ms 0) (>= now s0) (>= (- now s0) timeout-ms))
                       (begin
                         (let ([rdb (let-view ([cn (field t conn)]) (dsql-conn-raw-sqlite3 cn))])
                           (dsql-interrupt-raw! rdb))
                         (let-view #:mut ([st (field t cur-stmt)]) (dsql-stmt-close-now! st))
                         (when (field t stmt-rows-open?)
                           (let-view #:mut ([r (field t resp)])
                             (let ([lim (field r limit)])
                               (bbuf-reset! r lim))
                             (bbuf-append-bytes! r (bytes-lit "{\"results\":[")))
                           (set-field! t cur-op-has-result 0)
                           (set-field! t stmt-rows-open? #f))
                         (task-append-op-error! t (bytes-lit "TIMEOUT") DSQL_INTERRUPT
                                                (bytes-lit "statement exceeded stmt_timeout_ms"))
                         (set-field! t any-timeout? #t)
                         (set-field! t any-error? #t)
                         (set-field! t op-idx (field t op-count))
                         (set! step-loop #f))
                       (let* ([raw-db (let-view ([cn (field t conn)]) (dsql-conn-raw-sqlite3 cn))]
                              [cfd (field t client-fd)]
                              [arm-wd (and (!= raw-db 0) (or (> timeout-ms 0) (>= cfd 0)))])
                         (when arm-wd
                           (let-view ([mu (shared-deref (field w watchdog))])
                             (with-view ([ws (mutex-lock-view mu)])
                               (set-field! ws running-db raw-db)
                               (set-field! ws running-fd cfd)
                               (set-field! ws running-deadline-ms (if (> timeout-ms 0) (+ s0 timeout-ms) 0))
                               (set-field! ws timed-out? #f)
                               (set-field! ws disconnected? #f))))
                         (let ([rc (let-view ([st (field t cur-stmt)]) (dsql-step! st))])
                           (var [wd-fired   : bool #f])
                           (var [disc-fired : bool #f])
                           (when arm-wd
                             (let-view ([mu (shared-deref (field w watchdog))])
                               (with-view ([ws (mutex-lock-view mu)])
                                 (set! wd-fired (field ws timed-out?))
                                 (set! disc-fired (field ws disconnected?))
                                 (set-field! ws running-db 0)
                                 (set-field! ws running-fd -1)
                                 (set-field! ws running-deadline-ms 0)
                                 (set-field! ws timed-out? #f)
                                 (set-field! ws disconnected? #f))))
                           (when disc-fired
                             (set-field! t interrupted? #t)
                             (let-view ([core (shared-deref (field w core))])
                               (let-view ([it (field (field core metrics) interrupts-total)])
                                 (atomic-fetch-add! it 1 #:order relaxed))))
                           (cond
                             [(or (= rc DSQL_WAIT_IO) (= rc DSQL_YIELD))
                              (return (if (= rc DSQL_YIELD) 2 1))]
                             [(= rc DSQL_ROW)
                              (var [row-ok : bool #t])
                              (unless (field t stmt-hdr-written?)
                                (unless (write-stmt-header! t)
                                  (let-view #:mut ([st (field t cur-stmt)]) (dsql-stmt-close-now! st))
                                  (set-field! t op-idx (field t op-count))
                                  (set! row-ok #f)
                                  (set! step-loop #f)))
                              (when (and row-ok (field t stmt-want-rows?))
                                (if (and (> max-rows 0) (>= (field t stmt-rows) max-rows))
                                    (begin
                                      (let-view #:mut ([st (field t cur-stmt)]) (dsql-stmt-close-now! st))
                                      (set-field! (field t resp) overflow? #t)
                                      (set-field! t op-idx (field t op-count))
                                      (set! row-ok #f)
                                      (set! step-loop #f))
                                    (unless (append-stmt-row! t)
                                      (let-view #:mut ([st (field t cur-stmt)]) (dsql-stmt-close-now! st))
                                      (set-field! t op-idx (field t op-count))
                                      (set! row-ok #f)
                                      (set! step-loop #f))))
                              (when row-ok
                                (set-field! t stmt-rows (+ (field t stmt-rows) 1)))]
                             [(= rc DSQL_DONE)
                              (cond
                                [(= (field t cur-op-kind) OP_BEGIN)
                                 (let-view #:mut ([st (field t cur-stmt)]) (dsql-stmt-close-now! st))
                                 (set-field! t cur-op-kind OP_EXECUTE)
                                 (task-append-op-comma! t)
                                 (let-view #:mut ([r (field t resp)])
                                   (bbuf-append-bytes! r (bytes-lit "{\"type\":\"begin\",\"ok\":true,\"mode\":"))
                                   (bbuf-append-bytes! r (if (!= (field t cur-begin-mode) 0)
                                                             (bytes-lit "\"read_write\"}")
                                                             (bytes-lit "\"read_only\"}")))
                                   (void))
                                 (set-field! t op-idx (+ (field t op-idx) 1))
                                 (set! step-loop #f)]
                                [(= (field t cur-op-kind) OP_COMMIT)
                                 (let-view #:mut ([st (field t cur-stmt)]) (dsql-stmt-close-now! st))
                                 (set-field! t cur-op-kind OP_EXECUTE)
                                 (task-append-op-comma! t)
                                 (let-view #:mut ([r (field t resp)])
                                   (bbuf-append-bytes! r (bytes-lit "{\"type\":\"commit\",\"ok\":true}"))
                                   (void))
                                 (set-field! t op-idx (+ (field t op-idx) 1))
                                 (set! step-loop #f)]
                                [else
                                 (let ([more (let-view ([cs (field t cur-sql-cstr)])
                                               (has-non-ws-sql? cs (field t cur-sql-len) (field t cur-sql-off)))])
                                   (if (not more)
                                       (begin
                                         (unless (field t stmt-hdr-written?)
                                           (write-stmt-header! t)
                                           (void))
                                         (let ([ch (let-view ([cn (field t conn)]) (dsql-conn-changes cn))]
                                               [lr (let-view ([cn (field t conn)]) (dsql-conn-last-insert-rowid cn))])
                                           (let-view #:mut ([r (field t resp)])
                                             (bbuf-append-bytes! r (bytes-lit "],\"affected_row_count\":"))
                                             (bbuf-append-i64! r ch)
                                             (bbuf-append-bytes! r (bytes-lit ",\"last_insert_rowid\":"))
                                             (bbuf-append-i64! r lr)
                                             (bbuf-push! r 125)
                                             (void)))
                                         (set-field! t stmt-rows-open? #f)
                                         (let-view #:mut ([st (field t cur-stmt)]) (dsql-stmt-close-now! st))
                                         (set-field! t cur-sql-cstr (bytes-empty))
                                         (set-field! t cur-sql-len 0)
                                         (set-field! t cur-sql-off 0)
                                         (set-field! t op-idx (+ (field t op-idx) 1))
                                         (set! step-loop #f))
                                       (begin
                                         (when (field t stmt-rows-open?)
                                           (let ([ch (let-view ([cn (field t conn)]) (dsql-conn-changes cn))]
                                                 [lr (let-view ([cn (field t conn)]) (dsql-conn-last-insert-rowid cn))])
                                             (let-view #:mut ([r (field t resp)])
                                               (bbuf-append-bytes! r (bytes-lit "],\"affected_row_count\":"))
                                               (bbuf-append-i64! r ch)
                                               (bbuf-append-bytes! r (bytes-lit ",\"last_insert_rowid\":"))
                                               (bbuf-append-i64! r lr)
                                               (bbuf-push! r 125)
                                               (void)))
                                           (set-field! t stmt-rows-open? #f))
                                         (let-view #:mut ([st (field t cur-stmt)]) (dsql-stmt-close-now! st))
                                         (var [pr : PrepareRes (let-view ([cn (field t conn)] [cs (field t cur-sql-cstr)])
                                                                 (dsql-prepare-at cn cs (field t cur-sql-len) (field t cur-sql-off)))])
                                           (set-field! t cur-sql-off (field pr next-off))
                                           (cond
                                             [(!= (field pr rc) DSQL_OK)
                                              (let* ([prc (field pr rc)]
                                                     [errc (let-view ([cn (field t conn)]) (dsql-conn-errcode cn))]
                                                     [emsg (let-view ([cn (field t conn)]) (dsql-conn-errmsg cn))]
                                                     [eff  (if (!= errc 0) errc prc)]
                                                     [is-auth (or (= prc DSQL_AUTH) (= errc DSQL_AUTH))]
                                                     [is-ro (or (= prc DSQL_READONLY) (= errc DSQL_READONLY)
                                                                (and is-auth (field t readonly-enforced?)))]
                                                     [ec : Bytes (cond [is-ro (bytes-lit "READONLY")]
                                                                       [is-auth (bytes-lit "FORBIDDEN")]
                                                                       [else (sqlite-rc-error-code eff #f #f)])])
                                                (task-append-op-error! t ec eff emsg)
                                                (set-field! t any-error? #t)
                                                (when (or is-ro is-auth) (set-field! t any-readonly? #t))
                                                (set-field! t op-idx (field t op-count))
                                                (set! step-loop #f))]
                                             [(not (let-view ([s2 (field pr stmt)]) (dsql-stmt-valid? s2)))
                                              (task-append-op-comma! t)
                                              (let-view #:mut ([r (field t resp)])
                                                (bbuf-append-bytes! r
                                                  (bytes-lit "{\"type\":\"execute\",\"ok\":true,\"cols\":[],\"rows\":[],\"affected_row_count\":0,\"last_insert_rowid\":0}"))
                                                (void))
                                              (set-field! t cur-sql-cstr (bytes-empty))
                                              (set-field! t cur-sql-len 0)
                                              (set-field! t cur-sql-off 0)
                                              (set-field! t op-idx (+ (field t op-idx) 1))
                                              (set! step-loop #f)]
                                             [else
                                              (set-field! t cur-stmt (replace-field! pr stmt (dsql-stmt-null)))
                                              (if (and (field t readonly-enforced?)
                                                       (not (let-view ([cn (field t conn)])
                                                              (dsql-conn-cur-stmt-readonly? cn))))
                                                  (begin
                                                    (let-view #:mut ([st (field t cur-stmt)]) (dsql-stmt-close-now! st))
                                                    (task-append-op-error! t (bytes-lit "READONLY") DSQL_READONLY
                                                                           (bytes-lit "write statement denied on read-only connection"))
                                                    (set-field! t any-readonly? #t)
                                                    (set-field! t any-error? #t)
                                                    (set-field! t op-idx (field t op-count))
                                                    (set! step-loop #f))
                                                  (begin
                                                    (set-field! t cur-op-kind OP_EXECUTE)
                                                    (set-field! t stmt-hdr-written? #f)
                                                    (set-field! t stmt-rows-open? #f)
                                                    (set-field! t stmt-rows 0)))]))))])]
                             [else
                              ;; Error from dsql-step!
                              (let* ([failed-kind (field t cur-op-kind)]
                                     [errc (let-view ([cn (field t conn)]) (dsql-conn-errcode cn))]
                                     [emsg (let-view ([cn (field t conn)]) (dsql-conn-errmsg cn))]
                                     [eff  (if (!= errc 0) errc rc)]
                                     [is-conflict (or (= rc DSQL_CONFLICT) (= errc DSQL_BUSY_SNAPSHOT))]
                                     [is-timeout  (or wd-fired
                                                      (and (or (= rc DSQL_INTERRUPT) (= errc DSQL_INTERRUPT))
                                                           (> timeout-ms 0)
                                                           (>= (dsql-os-now-ms) (+ s0 timeout-ms))))]
                                     [is-auth (or (= rc DSQL_AUTH) (= errc DSQL_AUTH))]
                                     [is-ro (or (= rc DSQL_READONLY) (= errc DSQL_READONLY)
                                                (and is-auth (field t readonly-enforced?)))])
                                (set-field! t cur-op-kind OP_EXECUTE)
                                (let-view #:mut ([st (field t cur-stmt)]) (dsql-stmt-close-now! st))
                                (when (field t stmt-rows-open?)
                                  (let-view #:mut ([r (field t resp)])
                                    (let ([lim (field r limit)])
                                      (bbuf-reset! r lim))
                                    (bbuf-append-bytes! r (bytes-lit "{\"results\":[")))
                                  (set-field! t cur-op-has-result 0)
                                  (set-field! t stmt-rows-open? #f))
                                (let ([ec : Bytes (cond [is-ro (bytes-lit "READONLY")]
                                                        [is-auth (bytes-lit "FORBIDDEN")]
                                                        [else (sqlite-rc-error-code eff is-conflict is-timeout)])]
                                      [sc (if is-conflict DSQL_BUSY_SNAPSHOT eff)]
                                      [em : Bytes (cond
                                                    [is-timeout  (bytes-lit "statement exceeded stmt_timeout_ms")]
                                                    [is-conflict (bytes-lit "database snapshot conflict (SSI)")]
                                                    [else emsg])])
                                  (task-append-op-error! t ec sc em))
                                (when (= failed-kind OP_COMMIT)
                                  (let-view ([cn (field t conn)])
                                    (let ([_r (dsql-conn-rollback! cn)]) (void))))
                                (set-field! t any-error? #t)
                                (when is-conflict (set-field! t any-conflict? #t))
                                (when is-timeout  (set-field! t any-timeout? #t))
                                (when (or is-ro is-auth) (set-field! t any-readonly? #t))
                                (set-field! t op-idx (field t op-count))
                                (set! step-loop #f))])))))])))

          ;; 2. Dispatch next pipeline operation
          (let ([oidx (field t op-idx)])
            (var [op-kind   : i32 0])
            (var [tx-mode   : i32 0])
            (var [want-rows : i32 1])
            (var [op-sql    : Bytes (bytes-empty)])
            (let-view ([ops (field (field t parsed) ops)])
              (vec-with-ref #:types (DaemonOp Unit) ops oidx
                (lambda ([op : (Ref DaemonOp)])
                  (set! op-kind (field op op-kind))
                  (set! tx-mode (field op tx-mode))
                  (set! want-rows (field op want-rows))
                  (when (= op-kind OP_EXECUTE)
                    (set! op-sql (let-view ([s (field op sql)]) (bytes-clone s)))))
                (void)))
            (switch op-kind
              [OP_BEGIN
               (cond
                 [(and (!= tx-mode DSQL_READ_ONLY) (field t readonly-enforced?))
                  (task-append-op-error! t (bytes-lit "READONLY") DSQL_READONLY
                                         (bytes-lit "cannot start read_write transaction on read-only connection"))
                  (set-field! t any-readonly? #t)
                  (set-field! t any-error? #t)
                  (set-field! t op-idx (field t op-count))]
                 [(task-is-object-db? w t)
                  (let* ([bsql (if (= tx-mode DSQL_READ_ONLY) (bytes-lit #"BEGIN READONLY\0") (bytes-lit #"BEGIN\0"))]
                         [blen : u64 (if (= tx-mode DSQL_READ_ONLY) 14 5)])
                    (var [pr : PrepareRes (let-view ([cn (field t conn)]) (dsql-prepare-at cn bsql blen 0))])
                    (if (or (!= (field pr rc) DSQL_OK) (not (let-view ([s (field pr stmt)]) (dsql-stmt-valid? s))))
                        (let* ([prc (field pr rc)]
                               [errc (let-view ([cn (field t conn)]) (dsql-conn-errcode cn))]
                               [emsg (let-view ([cn (field t conn)]) (dsql-conn-errmsg cn))]
                               [eff  (if (!= errc 0) errc prc)])
                          (let ([ec (sqlite-rc-error-code eff #f #f)])
                            (task-append-op-error! t ec eff emsg))
                          (set-field! t any-error? #t)
                          (when (or (= prc DSQL_READONLY) (= errc DSQL_READONLY))
                            (set-field! t any-readonly? #t))
                          (set-field! t op-idx (field t op-count)))
                        (begin
                          (set-field! t cur-stmt (replace-field! pr stmt (dsql-stmt-null)))
                          (set-field! t cur-op-kind OP_BEGIN)
                          (set-field! t cur-begin-mode tx-mode)
                          (set-field! t stmt-hdr-written? #f)
                          (set-field! t stmt-rows-open? #f)
                          (set-field! t stmt-want-rows? #f)
                          (set-field! t stmt-rows 0)
                          (set-field! t stmt-start-ms (dsql-os-now-ms)))))]
                 [else
                  (let ([rc (let-view ([cn (field t conn)])
                              (dsql-conn-begin! cn (if (!= tx-mode 0) DSQL_READ_WRITE DSQL_READ_ONLY)))])
                    (if (!= rc DSQL_OK)
                        (let* ([errc (let-view ([cn (field t conn)]) (dsql-conn-errcode cn))]
                               [emsg (let-view ([cn (field t conn)]) (dsql-conn-errmsg cn))]
                               [eff  (if (!= errc 0) errc rc)])
                          (let ([ec (sqlite-rc-error-code eff #f #f)])
                            (task-append-op-error! t ec eff emsg))
                          (set-field! t any-error? #t)
                          (when (= rc DSQL_READONLY) (set-field! t any-readonly? #t))
                          (set-field! t op-idx (field t op-count)))
                        (begin
                          (task-append-op-comma! t)
                          (let-view #:mut ([r (field t resp)])
                            (bbuf-append-bytes! r (bytes-lit "{\"type\":\"begin\",\"ok\":true,\"mode\":"))
                            (bbuf-append-bytes! r (if (!= tx-mode 0)
                                                      (bytes-lit "\"read_write\"}")
                                                      (bytes-lit "\"read_only\"}")))
                            (void))
                          (set-field! t op-idx (+ oidx 1)))))])]

              [OP_COMMIT
               (if (let-view ([cn (field t conn)]) (dsql-conn-async-commit? cn))
                   (begin
                     (var [pr : PrepareRes (let-view ([cn (field t conn)])
                                             (dsql-prepare-at cn (bytes-lit #"COMMIT\0") 6 0))])
                     (if (or (!= (field pr rc) DSQL_OK) (not (let-view ([s (field pr stmt)]) (dsql-stmt-valid? s))))
                         (let* ([prc (field pr rc)]
                                [errc (let-view ([cn (field t conn)]) (dsql-conn-errcode cn))]
                                [emsg (let-view ([cn (field t conn)]) (dsql-conn-errmsg cn))]
                                [eff  (if (!= errc 0) errc prc)])
                           (let ([ec (sqlite-rc-error-code eff #f #f)])
                             (task-append-op-error! t ec eff emsg))
                           (set-field! t any-error? #t)
                           (set-field! t op-idx (field t op-count)))
                         (begin
                           (set-field! t cur-stmt (replace-field! pr stmt (dsql-stmt-null)))
                           (set-field! t cur-op-kind OP_COMMIT)
                           (set-field! t stmt-hdr-written? #f)
                           (set-field! t stmt-rows-open? #f)
                           (set-field! t stmt-want-rows? #f)
                           (set-field! t stmt-rows 0)
                           (set-field! t stmt-start-ms (dsql-os-now-ms)))))
                   (let ([rc (let-view ([cn (field t conn)]) (dsql-conn-commit! cn))])
                     (cond
                       [(= rc DSQL_CONFLICT)
                        (task-append-op-error! t (bytes-lit "CONFLICT") DSQL_BUSY_SNAPSHOT
                                               (bytes-lit "database snapshot conflict (SSI)"))
                        (set-field! t any-conflict? #t)
                        (set-field! t any-error? #t)
                        (set-field! t op-idx (field t op-count))]
                       [(!= rc DSQL_OK)
                        (let* ([errc (let-view ([cn (field t conn)]) (dsql-conn-errcode cn))]
                               [emsg (let-view ([cn (field t conn)]) (dsql-conn-errmsg cn))]
                               [eff  (if (!= errc 0) errc rc)])
                          (let ([ec (sqlite-rc-error-code eff #f #f)])
                            (task-append-op-error! t ec eff emsg))
                          (set-field! t any-error? #t)
                          (set-field! t op-idx (field t op-count)))]
                       [else
                        (task-append-op-comma! t)
                        (let-view #:mut ([r (field t resp)])
                          (bbuf-append-bytes! r (bytes-lit "{\"type\":\"commit\",\"ok\":true}"))
                          (void))
                        (set-field! t op-idx (+ oidx 1))])))]

              [OP_ROLLBACK
               (let ([rc (let-view ([cn (field t conn)]) (dsql-conn-rollback! cn))])
                 (if (!= rc DSQL_OK)
                     (let* ([errc (let-view ([cn (field t conn)]) (dsql-conn-errcode cn))]
                            [emsg (let-view ([cn (field t conn)]) (dsql-conn-errmsg cn))]
                            [eff  (if (!= errc 0) errc rc)])
                       (let ([ec (sqlite-rc-error-code eff #f #f)])
                         (task-append-op-error! t ec eff emsg))
                       (set-field! t any-error? #t)
                       (set-field! t op-idx (field t op-count)))
                     (begin
                       (task-append-op-comma! t)
                       (let-view #:mut ([r (field t resp)])
                         (bbuf-append-bytes! r (bytes-lit "{\"type\":\"rollback\",\"ok\":true}"))
                         (void))
                       (set-field! t op-idx (+ oidx 1)))))]

              [OP_CLOSE
               (let-view ([cn (field t conn)])
                 (let ([_r (dsql-conn-rollback! cn)]) (void)))
               (set! explicit-close #t)
               (task-append-op-comma! t)
               (let-view #:mut ([r (field t resp)])
                 (bbuf-append-bytes! r (bytes-lit "{\"type\":\"close\",\"ok\":true}"))
                 (void))
               (set-field! t op-idx (+ oidx 1))]

              [OP_EXECUTE
               (let* ([slen (bytes-len op-sql)]
                      [cstr (bytes-with-cap (+ slen 1))])
                 (bytes-append! cstr op-sql)
                 (bytes-push! cstr 0)
                 (set-field! t cur-sql-cstr cstr)
                 (set-field! t cur-sql-len slen)
                 (set-field! t cur-sql-off 0)
                 (var [pr : PrepareRes (let-view ([cn (field t conn)] [cs (field t cur-sql-cstr)])
                                         (dsql-prepare-at cn cs slen 0))])
                 (set-field! t cur-sql-off (field pr next-off))
                 (cond
                     [(!= (field pr rc) DSQL_OK)
                      (let* ([prc (field pr rc)]
                             [errc (let-view ([cn (field t conn)]) (dsql-conn-errcode cn))]
                             [emsg (let-view ([cn (field t conn)]) (dsql-conn-errmsg cn))]
                             [eff  (if (!= errc 0) errc prc)]
                             [is-auth (or (= prc DSQL_AUTH) (= errc DSQL_AUTH))]
                             [is-ro (or (= prc DSQL_READONLY) (= errc DSQL_READONLY)
                                        (and is-auth (field t readonly-enforced?)))]
                             [ec : Bytes (cond [is-ro (bytes-lit "READONLY")]
                                               [is-auth (bytes-lit "FORBIDDEN")]
                                               [else (bytes-lit "SQL_ERROR")])])
                        (task-append-op-error! t ec eff emsg)
                        (set-field! t any-error? #t)
                        (when (or is-ro is-auth) (set-field! t any-readonly? #t))
                        (set-field! t op-idx (field t op-count)))]
                     [(not (let-view ([s (field pr stmt)]) (dsql-stmt-valid? s)))
                      (task-append-op-comma! t)
                      (let-view #:mut ([r (field t resp)])
                        (bbuf-append-bytes! r
                          (bytes-lit "{\"type\":\"execute\",\"ok\":true,\"cols\":[],\"rows\":[],\"affected_row_count\":0,\"last_insert_rowid\":0}"))
                        (void))
                      (set-field! t cur-sql-cstr (bytes-empty))
                      (set-field! t cur-sql-len 0)
                      (set-field! t cur-sql-off 0)
                      (set-field! t op-idx (+ oidx 1))]
                     [else
                      (set-field! t cur-stmt (replace-field! pr stmt (dsql-stmt-null)))
                      (if (and (field t readonly-enforced?)
                               (not (let-view ([cn (field t conn)]) (dsql-conn-cur-stmt-readonly? cn))))
                          (begin
                            (let-view #:mut ([st (field t cur-stmt)]) (dsql-stmt-close-now! st))
                            (task-append-op-error! t (bytes-lit "READONLY") DSQL_READONLY
                                                   (bytes-lit "write statement denied on read-only connection"))
                            (set-field! t any-readonly? #t)
                            (set-field! t any-error? #t)
                            (set-field! t op-idx (field t op-count)))
                          (let ([brc (bind-op-args! t oidx)])
                            (if (!= brc DSQL_OK)
                                (begin
                                  (let-view #:mut ([st (field t cur-stmt)]) (dsql-stmt-close-now! st))
                                  (task-append-op-error! t (bytes-lit "BAD_REQUEST") brc
                                                         (bytes-lit "failed to bind SQL statement argument"))
                                  (set-field! t any-error? #t)
                                  (set-field! t op-idx (field t op-count)))
                                (begin
                                  (set-field! t cur-op-kind OP_EXECUTE)
                                  (set-field! t stmt-hdr-written? #f)
                                  (set-field! t stmt-rows-open? #f)
                                  (set-field! t stmt-want-rows? (!= want-rows 0))
                                  (set-field! t stmt-rows 0)
                                  (set-field! t stmt-start-ms (dsql-os-now-ms))))))]))]

              [else
               (task-append-op-error! t (bytes-lit "BAD_REQUEST") 0
                                      (bytes-lit "unknown pipeline operation"))
               (set-field! t any-error? #t)
               (set-field! t op-idx (field t op-count))])))))
  (task-finish-pipeline! w t explicit-close)
  0)

;; Park a non-finished task in `w.active` and `w.stmt-to-req`.
(define-fn (worker-park-task! [w : (Mut DaemonWorkerState)] [t : DaemonTask]) -> Unit
  (let ([rid (field t req-id)]
        [sid (let-view ([st (field t cur-stmt)]) (dsql-stmt-raw-id st))])
    (when (!= sid 0)
      (let-view #:mut ([sm (field w stmt-to-req)])
        (hashmap-insert! sm sid rid hash-u64 eq-u64)))
    (let-view #:mut ([am (field w active)])
      (hashmap-insert! am rid t hash-u64 eq-u64)
      (void))))

;; Start executing `task` on owning worker `w`. Returns `#t` if caller should wake worker (DB_YIELD).
(define-fn (daemon-worker-start-task! [w : (Mut DaemonWorkerState)] [task-in : DaemonTask]) -> bool
  (var [t : DaemonTask task-in])
  (let ([down (let-view ([core (shared-deref (field w core))]) (daemon-core-shutting-down? core))])
    (when down
      (task-finish-error-envelope! w t 503 (bytes-lit "SHUTTING_DOWN") 0
                                   (bytes-lit "daemon is shutting down"))
      (return #f)))

  (if (field t has-baton?)
      (let ([sid (field (field t baton-info) slot-id)]
            [n-slots (let-view ([slots (field w slots)]) (vec-len slots))])
        (when (>= (zext u64 sid) n-slots)
          (task-finish-error-envelope! w t 410 (bytes-lit "SESSION_EXPIRED") 0
                                       (bytes-lit "session expired or invalid"))
          (return #f))
        (let ([uid (zext u64 sid)]
              [want-gen (field (field t baton-info) generation)]
              [want-seq (field (field t baton-info) seq)]
              [single-mode (= (let-view ([core (shared-deref (field w core))])
                                (field (field core cfg) storage-mode))
                              STORAGE_SINGLE_DB)])
          ;; Validate slot & check out its `conn`
          (var [err-code : i32 0]) ;; 0=ok, 1=expired, 2=mismatch, 3=busy, 4=stale
          (var [slot-flags : u8 0])
          (var [cbox : (Vec DSqlConn) (vec-new #:types (DSqlConn))])
          (var [slot-eng : OptEng (EngNone)])
          (let ([now (dsql-os-now-ms)])
            (let-view #:mut ([slots (field w slots)])
              (when (< uid (vec-len slots))
                (vec-with-mut #:types (SessionSlot Unit) slots uid
                  (lambda ([s : (Mut SessionSlot)])
                    (cond
                      [(or (not (field s in-use?)) (!= (field s generation) want-gen))
                       (set! err-code 1)]
                      [else
                       (let* ([is-obj (let-view ([se (field s engine)])
                                        (match se
                                          [(EngSome sh) (let-view ([me (shared-deref sh)]) (field me is-object?))]
                                          [(EngNone) #f]))]
                              [cdb (if single-mode
                                       (bytes-lit "default")
                                       (let-view ([dn (field t db-name)]) (bytes-clone dn)))]
                              [crf (let-view ([rn (field t ref-name)])
                                     (normalize-ref-name is-obj (field t ref-kind) rn))]
                              [wh  (daemon-target-hash cdb (trunc u8 (field t ref-kind)) crf)])
                         (cond
                           [(!= (field s db-hash) wh) (set! err-code 2)]
                           [(field s busy?)            (set! err-code 3)]
                           [(!= (field s seq) want-seq) (set! err-code 4)]
                           [else
                            (set-field! s busy? #t)
                            (set-field! s last-active-ms now)
                            (set! slot-flags (field s flags))
                            (let-view ([se (field s engine)])
                              (match se
                                [(EngSome sh) (set! slot-eng (EngSome (shared-clone sh)))]
                                [(EngNone) (void)]))
                            (vec-push! cbox (replace-field! s conn (dsql-conn-null)))]))]))
                  (void)))))
          (cond
            [(= err-code 1)
             (task-finish-error-envelope! w t 410 (bytes-lit "SESSION_EXPIRED") 0
                                          (bytes-lit "session expired or closed"))
             (return #f)]
            [(= err-code 2)
             (task-finish-error-envelope! w t 400 (bytes-lit "BATON_MISMATCH") 0
                                          (bytes-lit "baton does not match target database or branch"))
             (return #f)]
            [(= err-code 3)
             (task-finish-error-envelope! w t 409 (bytes-lit "SESSION_BUSY") 0
                                          (bytes-lit "another request is currently executing on this session"))
             (return #f)]
            [(= err-code 4)
             (task-finish-error-envelope! w t 409 (bytes-lit "STALE_BATON") 0
                                          (bytes-lit "baton sequence is stale or already consumed"))
             (return #f)]
            [else
             (set-field! t has-session? #t)
             (set-field! t session-slot-id sid)
             (set-field! t owns-temp-conn? #f)
             (match (vec-swap-remove! cbox 0)
               [(VecSome c0) (set-field! t conn c0)]
               [(VecNone) (void)])
             (when (!= (bitand slot-flags BATON_FLAG_READONLY) 0)
               (set-field! t readonly-enforced? #t))
             (match slot-eng
               [(EngSome sh)
                (let-view ([core (shared-deref (field w core))])
                  (sync-raft-engine-if-needed! core sh (field t strong-barrier-verified?)))]
               [(EngNone) (void)])])))
      ;; New temporary connection
      (begin
        (var [ar : AcquireRes (let-view ([core (shared-deref (field w core))]
                                         [dn (field t db-name)]
                                         [rn (field t ref-name)])
                                (daemon-registry-acquire core dn (field t ref-kind) rn (field t readonly-enforced?)))])
        (unless (field ar ok?)
          (when (and (field t follower-speculative-ro?)
                     (!= (field ar http-status) 400)
                     (!= (field ar http-status) 503))
            (set-field! t needs-leader-forward? #t)
            (task-push-completed! w t)
            (return #f))
          (let* ([st (field ar http-status)]
                 [code (acquire-err-code st)])
            (let-view ([em (field ar err-msg)])
              (task-finish-error-envelope! w t st code 0 em))
            (return #f)))
        (match (replace-field! ar eng (EngNone))
          [(EngSome sh)
           (let ([is-ro (let-view ([me (shared-deref sh)]) (field me is-readonly?))])
             (when is-ro
               (set-field! t readonly-enforced? #t)
               (set-field! t follower-speculative-ro? #f)))
           (let-view ([core (shared-deref (field w core))])
             (sync-raft-engine-if-needed! core sh
               (or (field t strong-barrier-verified?) (> (field t min-raft-index) 0))))
           (var [crc : i32 DSQL_OK])
           (let ([conn (let-view ([me (shared-deref sh)] [dbw (field w dbw)])
                         (let-view ([e (field me engine)])
                           (dsql-conn-open e dbw crc)))])
             (when (or (!= crc DSQL_OK) (not (dsql-conn-valid? conn)))
               (registry-touch-engine! sh (dsql-os-now-ms))
               (task-finish-error-envelope! w t 500 (bytes-lit "INTERNAL") crc
                                            (bytes-lit "failed to open connection"))
               (return #f))
             (dsql-conn-install-authorizer! conn (field t readonly-enforced?) (field t admin?))
             (set-field! t engine (EngSome sh))
             (set-field! t conn conn)
             (set-field! t owns-temp-conn? #t))]
          [(EngNone)
           (task-finish-error-envelope! w t 500 (bytes-lit "INTERNAL") 0
                                        (bytes-lit "failed to open engine"))
           (return #f)])))

  (let-view #:mut ([r (field t resp)])
    (bbuf-append-bytes! r (bytes-lit "{\"results\":[")))
  (let ([park (daemon-task-pump! w t)])
    (when (!= park 0)
      (worker-park-task! w t))
    (= park 2)))

;; Pump ready statements from `db_worker`. Returns `#t` if caller should wake worker.
(define-fn (daemon-worker-pump-ready! [w : (Mut DaemonWorkerState)]) -> bool
  (let-view ([dbw (field w dbw)])
    (let ([_p (dsql-worker-poll! dbw 0)]) (void)))
  ;; A statement that yields may have used its whole time slice, so also stop
  ;; for new requests when the millisecond is over.
  (var [budget : i32 256])
  (var [needs-wake : bool #f])
  (let ([start-ms (dsql-os-now-ms)])
    (while (and (> budget 0) (or (= budget 256) (= (dsql-os-now-ms) start-ms)))
      (let ([sid (let-view ([dbw (field w dbw)]) (dsql-worker-next-ready-id! dbw))])
        (if (= sid 0)
            (set! budget 0)
            (begin
              (set! budget (- budget 1))
              (let ([req-opt (let-view #:mut ([sm (field w stmt-to-req)])
                               (hashmap-remove! sm sid hash-u64 eq-u64))])
                (match req-opt
                  [(MapSome rid)
                   (let ([task-opt (let-view #:mut ([am (field w active)])
                                     (hashmap-remove! am rid hash-u64 eq-u64))])
                     (match task-opt
                       [(MapSome task-in)
                        (var [t : DaemonTask task-in])
                        (let ([park (daemon-task-pump! w t)])
                          (when (= park 2) (set! needs-wake #t))
                          (when (!= park 0)
                            (worker-park-task! w t)))]
                       [(MapNone) (void)]))]
                  [(MapNone) (void)])))))))
  (when (> (daemon-worker-ready-count w) 0)
    (set! needs-wake #t))
  needs-wake)

(define-fn (daemon-worker-cancel-req! [w : (Mut DaemonWorkerState)] [req-id : u64]) -> Unit
  (let ([task-opt (let-view #:mut ([am (field w active)])
                    (hashmap-remove! am req-id hash-u64 eq-u64))])
    (match task-opt
      [(MapSome task-in)
       (var [t : DaemonTask task-in])
       (let ([sid (let-view ([st (field t cur-stmt)]) (dsql-stmt-raw-id st))])
         (when (!= sid 0)
           (let-view #:mut ([sm (field w stmt-to-req)])
             (let ([_old (hashmap-remove! sm sid hash-u64 eq-u64)]) (void)))))
       (set-field! t interrupted? #t)
       (let ([rdb (let-view ([cn (field t conn)]) (dsql-conn-raw-sqlite3 cn))])
         (when (!= rdb 0)
           (dsql-interrupt-raw! rdb)
           (let-view ([core (shared-deref (field w core))])
             (let-view ([it (field (field core metrics) interrupts-total)])
               (atomic-fetch-add! it 1 #:order relaxed)))))
       (let ([park (daemon-task-pump! w t)])
         (when (!= park 0)
           (task-finish-error-envelope! w t 503 (bytes-lit "INTERRUPTED") DSQL_INTERRUPT
                                        (bytes-lit "request cancelled"))))]
      [(MapNone) (void)])))

(define-fn (daemon-worker-housekeeping! [w : (Mut DaemonWorkerState)]) -> Unit
  (let ([now      (dsql-os-now-ms)]
        [idle-ttl (let-view ([core (shared-deref (field w core))]) (field (field core cfg) idle-tx-ms))]
        [stmt-to  (let-view ([core (shared-deref (field w core))]) (field (field core cfg) stmt-timeout-ms))])
    ;; 1. Reap idle interactive sessions past idle_tx_ms
    (when (> idle-ttl 0)
      (let ([n (let-view ([slots (field w slots)]) (vec-len slots))])
        (for-index ([i n])
          (let ([expired (let-view ([slots (field w slots)])
                           (vec-with-ref #:types (SessionSlot bool) slots i
                             (lambda ([s : (Ref SessionSlot)])
                               (let ([la (field s last-active-ms)])
                                 (and (field s in-use?) (not (field s busy?))
                                      (>= now la) (>= (- now la) idle-ttl))))
                             #f))])
            (when expired
              (worker-close-slot-at! w (trunc u32 i) #t))))))

    ;; 2. Interrupt parked active tasks whose statement exceeded stmt_timeout_ms
    (when (> stmt-to 0)
      (var [timed-out : (Vec u64) (vec-new #:types (u64))])
      (let-view ([am (field w active)])
        (hashmap-for-each am
          (lambda ([k : (Ref u64)] [t : (Ref DaemonTask)])
            (let ([s0 (field t stmt-start-ms)])
              (when (and (let-view ([st (field t cur-stmt)]) (dsql-stmt-valid? st))
                         (>= now s0) (>= (- now s0) stmt-to))
                (vec-push! timed-out (deref k)))))))
      (let ([tn (vec-len timed-out)])
        (for-index ([i tn])
          (let ([rid (vec-with-ref #:types (u64 u64) timed-out i
                       (lambda ([r : (Ref u64)]) (deref r)) 0)])
            (let ([task-opt (let-view #:mut ([am (field w active)])
                              (hashmap-remove! am rid hash-u64 eq-u64))])
              (match task-opt
                [(MapSome task-in)
                 (var [t : DaemonTask task-in])
                 (let ([sid (let-view ([st (field t cur-stmt)]) (dsql-stmt-raw-id st))])
                   (when (!= sid 0)
                     (let-view #:mut ([sm (field w stmt-to-req)])
                       (let ([_o (hashmap-remove! sm sid hash-u64 eq-u64)]) (void)))))
                 (let ([rdb (let-view ([cn (field t conn)]) (dsql-conn-raw-sqlite3 cn))])
                   (dsql-interrupt-raw! rdb))
                 (let ([park (daemon-task-pump! w t)])
                   (when (!= park 0)
                     (worker-park-task! w t)))]
                [(MapNone) (void)]))))))))

(define-fn (daemon-worker-drain-all! [w : (Mut DaemonWorkerState)]) -> Unit
  (var [rids : (Vec u64) (vec-new #:types (u64))])
  (let-view ([am (field w active)])
    (hashmap-for-each am
      (lambda ([k : (Ref u64)] [_t : (Ref DaemonTask)])
        (vec-push! rids (deref k)))))
  (let ([rn (vec-len rids)])
    (for-index ([i rn])
      (let ([rid (vec-with-ref #:types (u64 u64) rids i
                   (lambda ([r : (Ref u64)]) (deref r)) 0)])
        (daemon-worker-cancel-req! w rid))))
  (let-view #:mut ([sm (field w stmt-to-req)])
    (hashmap-clear! sm))
  (let ([n (let-view ([slots (field w slots)]) (vec-len slots))])
    (for-index ([i n])
      (worker-close-slot-at! w (trunc u32 i) #f))))

;; ============================================================================
;; Control Plane / Admin / Branching / Snapshot / Diff / Metrics Handlers
;; ============================================================================

(define-fn (daemon-handle-list-dbs [core : (Ref DaemonCoreState)] [out : (Mut BoundedBuf)]) -> i32
  (let ([sm (field (field core cfg) storage-mode)])
    (bbuf-append-bytes! out (bytes-lit "{\"storage_mode\":"))
    (cond
      [(= sm STORAGE_SINGLE_DB) (bbuf-append-bytes! out (bytes-lit "\"single_db\""))]
      [(= sm STORAGE_DATA_DIR)  (bbuf-append-bytes! out (bytes-lit "\"data_dir\""))]
      [else                     (bbuf-append-bytes! out (bytes-lit "\"s3_prefix\""))])
    (bbuf-append-bytes! out (bytes-lit ",\"databases\":["))
    (var [first? : bool #t])
    (cond
      [(= sm STORAGE_SINGLE_DB)
       (bbuf-append-bytes! out (bytes-lit "{\"name\":\"default\""))
       (let-view ([al (field (field core cfg) single-db-alias)])
         (when (> (bytes-len al) 0)
           (bbuf-append-bytes! out (bytes-lit ",\"alias\":"))
           (bbuf-append-json-str! out al)))
       (bbuf-push! out 125)
       (set! first? #f)]
      [(= sm STORAGE_DATA_DIR)
       (let ([files (let-view ([dd (field (field core cfg) data-dir)]) (dsql-os-list-db-files dd))])
         (let ([fn-len (vec-len files)])
           (for-index ([i fn-len])
             (vec-with-ref #:types (Bytes Unit) files i
               (lambda ([name : (Ref Bytes)])
                 (let ([nl (bytes-len name)])
                   (when (and (> nl 3) (bytes-ends-with? name (bytes-lit ".db")))
                     (let ([stem (bytes-sub-copy name 0 (- nl 3))])
                       (when (daemon-valid-db-name? stem)
                         (unless first? (bbuf-push! out 44))
                         (bbuf-append-bytes! out (bytes-lit "{\"name\":"))
                         (bbuf-append-json-str! out stem)
                         (bbuf-push! out 125)
                         (set! first? #f))))))
               (void)))))]
      [else
       (with-view ([reg (mutex-lock-view (field core registry))])
         (let ([en (let-view ([es (field reg engines)]) (vec-len es))])
           (for-index ([i en])
             (let-view ([es (field reg engines)])
               (vec-with-ref #:types ((Shared ManagedEngine) Unit) es i
                 (lambda ([sh : (Ref (Shared ManagedEngine))])
                   (let-view ([me (shared-deref sh)])
                     (unless first? (bbuf-push! out 44))
                     (bbuf-append-bytes! out (bytes-lit "{\"name\":"))
                     (let-view ([dn (field me db-name)]) (bbuf-append-json-str! out dn))
                     (bbuf-append-bytes! out (bytes-lit ",\"ref_kind\":"))
                     (bbuf-append-bytes! out (if (= (field me ref-kind) DSQL_REF_SNAPSHOT)
                                                 (bytes-lit "\"snapshot\"")
                                                 (bytes-lit "\"branch\"")))
                     (bbuf-append-bytes! out (bytes-lit ",\"ref\":"))
                     (let-view ([rn (field me ref-name)]) (bbuf-append-json-str! out rn))
                     (bbuf-append-bytes! out (bytes-lit ",\"active_sessions\":"))
                     (let ([as (let-view ([a (field me active-sessions)]) (atomic-load a #:order relaxed))])
                       (bbuf-append-u64! out as))
                     (bbuf-push! out 125)
                     (set! first? #f)))
                 (void))))))])
    (bbuf-append-bytes! out (bytes-lit "]}"))
    200))

(define-fn (daemon-handle-db-stats [core : (Ref DaemonCoreState)]
                                   [db-name : (Ref Bytes)] [ref-kind : i32] [ref-name : (Ref Bytes)]
                                   [out : (Mut BoundedBuf)]) -> i32
  (begin (var [ar : AcquireRes (daemon-registry-acquire core db-name ref-kind ref-name #t)])
    (unless (field ar ok?)
      (let ([st (field ar http-status)])
        (let-view ([em (field ar err-msg)])
          (daemon-format-error-json! out (acquire-err-code st) 0 em))
        (return st)))
    (match (replace-field! ar eng (EngNone))
      [(EngSome sh)
       (var [ds : DbStats (DbStats 0 0 0 0 0 0 0 0 0 0 0)])
       (let-view ([me (shared-deref sh)])
         (let-view ([e (field me engine)])
           (let ([_r (dsql-engine-stats e ds)]) (void)))
         (bbuf-append-bytes! out (bytes-lit "{\"db\":"))
         (let-view ([dn (field me db-name)]) (bbuf-append-json-str! out dn))
         (bbuf-append-bytes! out (bytes-lit ",\"ref_kind\":"))
         (bbuf-append-bytes! out (if (= (field me ref-kind) DSQL_REF_SNAPSHOT)
                                     (bytes-lit "\"snapshot\"")
                                     (bytes-lit "\"branch\"")))
         (bbuf-append-bytes! out (bytes-lit ",\"ref\":"))
         (let-view ([rn (field me ref-name)])
           (if (> (bytes-len rn) 0)
               (bbuf-append-json-str! out rn)
               (bbuf-append-bytes! out (bytes-lit "\"main\""))))
         (bbuf-append-bytes! out (bytes-lit ",\"is_object\":"))
         (bbuf-append-bytes! out (if (field me is-object?) (bytes-lit "true") (bytes-lit "false")))
         (bbuf-append-bytes! out (bytes-lit ",\"commits\":"))         (bbuf-append-u64! out (field ds commits))
         (bbuf-append-bytes! out (bytes-lit ",\"group_commits\":"))   (bbuf-append-u64! out (field ds group-commits))
         (bbuf-append-bytes! out (bytes-lit ",\"conflicts\":"))       (bbuf-append-u64! out (field ds conflicts))
         (bbuf-append-bytes! out (bytes-lit ",\"commit_seq\":"))      (bbuf-append-u64! out (field ds commit-seq))
         (bbuf-append-bytes! out (bytes-lit ",\"active_snapshots\":"))(bbuf-append-u64! out (field ds active-snapshots))
         (bbuf-append-bytes! out (bytes-lit ",\"fsyncs\":"))          (bbuf-append-u64! out (field ds fsyncs))
         (bbuf-append-bytes! out (bytes-lit ",\"checkpoints\":"))     (bbuf-append-u64! out (field ds checkpoints))
         (bbuf-append-bytes! out (bytes-lit ",\"wal_bytes\":"))       (bbuf-append-u64! out (field ds wal-bytes))
         (bbuf-append-bytes! out (bytes-lit ",\"epoch_retired\":"))   (bbuf-append-u64! out (field ds epoch-retired))
         (bbuf-append-bytes! out (bytes-lit ",\"epoch_reclaimed\":")) (bbuf-append-u64! out (field ds epoch-reclaimed))
         (bbuf-append-bytes! out (bytes-lit ",\"max_snapshot_lag\":"))(bbuf-append-u64! out (field ds max-snapshot-lag))
         (when (field me is-object?)
           (var [os : DbObjStats (DbObjStats 0 0 0 0 0 0 0 0 0 0 0 0)])
           (let ([orc (let-view ([e (field me engine)]) (dsql-engine-obj-stats e os))])
             (when (= orc DSQL_OK)
               (bbuf-append-bytes! out (bytes-lit ",\"object_stats\":{\"gets\":"))
               (bbuf-append-u64! out (field os gets))
               (bbuf-append-bytes! out (bytes-lit ",\"puts\":"))           (bbuf-append-u64! out (field os puts))
               (bbuf-append-bytes! out (bytes-lit ",\"cas_puts\":"))       (bbuf-append-u64! out (field os cas-puts))
               (bbuf-append-bytes! out (bytes-lit ",\"cas_conflicts\":"))  (bbuf-append-u64! out (field os cas-conflicts))
               (bbuf-append-bytes! out (bytes-lit ",\"deletes\":"))        (bbuf-append-u64! out (field os deletes))
               (bbuf-append-bytes! out (bytes-lit ",\"disk_cache_hits\":"))(bbuf-append-u64! out (field os disk-cache-hits))
               (bbuf-append-bytes! out (bytes-lit ",\"ring_cache_hits\":"))(bbuf-append-u64! out (field os ring-cache-hits))
               (bbuf-append-bytes! out (bytes-lit ",\"coalesced_hits\":")) (bbuf-append-u64! out (field os coalesced-hits))
               (bbuf-append-bytes! out (bytes-lit ",\"bytes_read\":"))     (bbuf-append-u64! out (field os bytes-read))
               (bbuf-append-bytes! out (bytes-lit ",\"bytes_written\":"))  (bbuf-append-u64! out (field os bytes-written))
               (bbuf-push! out 125))))
         (bbuf-push! out 125))
       (registry-touch-engine! sh (dsql-os-now-ms))
       200]
      [(EngNone)
       (daemon-format-error-json! out (bytes-lit "INTERNAL") 0 (bytes-lit "engine unavailable"))
       500])))

(define-fn (daemon-handle-checkpoint [core : (Ref DaemonCoreState)]
                                     [db-name : (Ref Bytes)] [ref-kind : i32] [ref-name : (Ref Bytes)]
                                     [out : (Mut BoundedBuf)]) -> i32
  (begin (var [ar : AcquireRes (daemon-registry-acquire core db-name ref-kind ref-name #f)])
    (unless (field ar ok?)
      (let ([st (field ar http-status)])
        (let-view ([em (field ar err-msg)])
          (daemon-format-error-json! out (acquire-err-code st) 0 em))
        (return st)))
    (match (replace-field! ar eng (EngNone))
      [(EngSome sh)
       (var [frames : u64 0])
       (let ([is-raft-entry (let-view ([me (shared-deref sh)]) (field me is-raft?))]
             [rc (let-view ([me (shared-deref sh)])
                   (let-view ([e (field me engine)])
                     (if (field me is-object?)
                         (dsql-engine-flush! e)
                         (dsql-engine-checkpoint! e frames))))])
         (registry-touch-engine! sh (dsql-os-now-ms))
         (cond
           [(!= rc DSQL_OK)
            (daemon-format-error-json! out (bytes-lit "INTERNAL") rc (bytes-lit "checkpoint/flush failed"))
            500]
           [(and is-raft-entry (daemon-core-raft-enabled? core))
            (let ([rptr (daemon-core-raft-ptr core)])
              (if (!= (dsql-raft-flush-s3! rptr) 0)
                  (if (not (dsql-raft-is-leader? rptr))
                      (begin
                        (daemon-format-not-leader-json! core out (bytes-lit "only the Raft leader can flush to S3"))
                        503)
                      (begin
                        (daemon-format-error-json! out (bytes-lit "INTERNAL") 0 (bytes-lit "Raft S3 flush failed"))
                        500))
                  (let ([rs (dsql-raft-get-stats rptr)])
                    (bbuf-append-bytes! out (bytes-lit "{\"ok\":true,\"frames_written\":0,\"s3_flushed_index\":"))
                    (bbuf-append-u64! out (field rs s3-flushed-index))
                    (bbuf-push! out 125)
                    200)))]
           [else
            (bbuf-append-bytes! out (bytes-lit "{\"ok\":true,\"frames_written\":"))
            (bbuf-append-u64! out frames)
            (bbuf-push! out 125)
            200]))]
      [(EngNone) 500])))

(define-fn (daemon-handle-sync [core : (Ref DaemonCoreState)]
                               [db-name : (Ref Bytes)] [ref-kind : i32] [ref-name : (Ref Bytes)]
                               [out : (Mut BoundedBuf)]) -> i32
  (let ([rt (resolve-target-uri core db-name ref-kind ref-name #t)])
    (unless (field rt ok?)
      (let ([st (field rt http-status)])
        (let-view ([em (field rt err-msg)])
          (daemon-format-error-json! out (acquire-err-code st) 0 em))
        (return st)))
    (unless (field rt is-object?)
      (daemon-format-error-json! out (bytes-lit "BAD_REQUEST") 0
                                 (bytes-lit "sync is only supported on object-storage databases"))
      (return 400))
    ;; In Raft mode, evict stale clean `TierState` entries for `{db}/` across leader + followers
    ;; before syncing from S3 so cross-shard ping-pong rehydration never hits stale cached heads/ETags.
    (when (daemon-core-raft-enabled? core)
      (let ([rptr (daemon-core-raft-ptr core)])
        (unless (dsql-raft-is-leader? rptr)
          (daemon-format-not-leader-json! core out (bytes-lit "sync requires the Raft leader"))
          (return 503))
        (let ([raft-pfx (let-view ([cfg (field core cfg)] [cdb (field rt canon-db)])
                          (compute-raft-prefix cfg cdb))])
          (when (!= (dsql-raft-invalidate-prefix! rptr raft-pfx 5000) 0)
            (if (not (dsql-raft-is-leader? rptr))
                (begin
                  (daemon-format-not-leader-json! core out (bytes-lit "lost leadership during sync cache invalidation"))
                  (return 503))
                (begin
                  (daemon-format-error-json! out (bytes-lit "INTERNAL") 0
                                             (bytes-lit "failed to invalidate Raft cache before sync"))
                  (return 500))))))))
  (begin (var [ar : AcquireRes (daemon-registry-acquire-ex core db-name ref-kind ref-name #t #t)])
    (unless (field ar ok?)
      (let ([st (field ar http-status)])
        (let-view ([em (field ar err-msg)])
          (daemon-format-error-json! out (acquire-err-code st) 0 em))
        (return st)))
    (match (replace-field! ar eng (EngNone))
      [(EngSome sh)
       (let ([is-obj (let-view ([me (shared-deref sh)]) (field me is-object?))])
         (unless is-obj
           (registry-touch-engine! sh (dsql-os-now-ms))
           (daemon-format-error-json! out (bytes-lit "BAD_REQUEST") 0
                                      (bytes-lit "sync is only supported on object-storage databases"))
           (return 400)))
       (var [updated : i32 0])
       (let ([rc (let-view ([me (shared-deref sh)])
                   (let-view ([e (field me engine)])
                     (dsql-engine-sync-remote! e updated)))])
         (when (and (= rc DSQL_OK) (daemon-core-raft-enabled? core))
           (let ([rptr (daemon-core-raft-ptr core)])
             (let-view ([me (shared-deref sh)])
               (let-view ([ai (field me last-synced-raft-index)]
                          [at (field me last-synced-term)])
                 (atomic-store! ai (dsql-raft-last-applied rptr) #:order release)
                 (atomic-store! at (dsql-raft-term rptr) #:order release)))))
         (registry-touch-engine! sh (dsql-os-now-ms))
         (if (!= rc DSQL_OK)
             (begin
               (daemon-format-error-json! out (bytes-lit "INTERNAL") rc (bytes-lit "remote sync failed"))
               500)
             (begin
               (bbuf-append-bytes! out (bytes-lit "{\"ok\":true,\"updated\":"))
               (bbuf-append-bytes! out (if (!= updated 0) (bytes-lit "true}") (bytes-lit "false}")))
               200)))]
      [(EngNone) 500])))

(define-fn (daemon-handle-sweep [core : (Ref DaemonCoreState)]
                                [db-name : (Ref Bytes)] [has-grace? : bool] [grace-ms : i64]
                                [out : (Mut BoundedBuf)]) -> i32
  (begin (var [ar : AcquireRes (daemon-registry-acquire core db-name DSQL_REF_BRANCH (bytes-lit "main") #f)])
    (unless (field ar ok?)
      (let ([st (field ar http-status)])
        (let-view ([em (field ar err-msg)])
          (daemon-format-error-json! out (acquire-err-code st) 0 em))
        (return st)))
    (match (replace-field! ar eng (EngNone))
      [(EngSome sh)
       (let ([is-obj (let-view ([me (shared-deref sh)]) (field me is-object?))])
         (unless is-obj
           (registry-touch-engine! sh (dsql-os-now-ms))
           (daemon-format-error-json! out (bytes-lit "BAD_REQUEST") 0
                                      (bytes-lit "sweep is only supported on object-storage databases"))
           (return 400)))
       (var [ss : DbSweepStats (DbSweepStats 0 0 0 0 0 0 0)])
       (let ([rc (let-view ([me (shared-deref sh)])
                   (let-view ([e (field me engine)])
                     (dsql-engine-sweep-objects! e (if has-grace? grace-ms -1) ss)))])
         (registry-touch-engine! sh (dsql-os-now-ms))
         (if (!= rc DSQL_OK)
             (begin
               (daemon-format-error-json! out (bytes-lit "INTERNAL") rc (bytes-lit "object sweep failed"))
               500)
             (begin
               (bbuf-append-bytes! out (bytes-lit "{\"ok\":true,\"branches_scanned\":"))
               (bbuf-append-u64! out (field ss branches-scanned))
               (bbuf-append-bytes! out (bytes-lit ",\"snapshots_scanned\":")) (bbuf-append-u64! out (field ss snapshots-scanned))
               (bbuf-append-bytes! out (bytes-lit ",\"live_segs\":"))         (bbuf-append-u64! out (field ss live-segs))
               (bbuf-append-bytes! out (bytes-lit ",\"segs_deleted\":"))      (bbuf-append-u64! out (field ss segs-deleted))
               (bbuf-append-bytes! out (bytes-lit ",\"heads_deleted\":"))     (bbuf-append-u64! out (field ss heads-deleted))
               (bbuf-append-bytes! out (bytes-lit ",\"segs_kept_grace\":"))   (bbuf-append-u64! out (field ss segs-kept-grace))
               (bbuf-append-bytes! out (bytes-lit ",\"segs_dropped_live\":")) (bbuf-append-u64! out (field ss segs-dropped-live))
               (bbuf-push! out 125)
               200)))]
      [(EngNone) 500])))

(define-fn (daemon-handle-branch-list [core : (Ref DaemonCoreState)]
                                      [db-name : (Ref Bytes)] [out : (Mut BoundedBuf)]) -> i32
  (begin (var [ar : AcquireRes (daemon-registry-acquire core db-name DSQL_REF_BRANCH (bytes-lit "main") #t)])
    (unless (field ar ok?)
      (let ([st (field ar http-status)])
        (let-view ([em (field ar err-msg)])
          (daemon-format-error-json! out (acquire-err-code st) 0 em))
        (return st)))
    (match (replace-field! ar eng (EngNone))
      [(EngSome sh)
       (let ([is-obj (let-view ([me (shared-deref sh)]) (field me is-object?))])
         (unless is-obj
           (registry-touch-engine! sh (dsql-os-now-ms))
           (daemon-format-error-json! out (bytes-lit "BAD_REQUEST") 0
                                      (bytes-lit "branches require an object-storage database"))
           (return 400)))
       (var [rows : (Vec BranchRow) (vec-new #:types (BranchRow))])
       (let ([rc (let-view ([me (shared-deref sh)])
                   (let-view ([e (field me engine)]) (dsql-engine-branch-list e rows)))])
         (registry-touch-engine! sh (dsql-os-now-ms))
         (when (!= rc DSQL_OK)
           (bbuf-reset! out 0)
           (daemon-format-error-json! out (bytes-lit "INTERNAL") rc (bytes-lit "failed to list branches"))
           (return 500))
         (bbuf-append-bytes! out (bytes-lit "{\"branches\":["))
         (let ([rn (vec-len rows)])
           (for-index ([i rn])
             (when (> i 0) (bbuf-push! out 44))
             (vec-with-ref #:types (BranchRow Unit) rows i
               (lambda ([b : (Ref BranchRow)])
                 (bbuf-append-bytes! out (bytes-lit "{\"name\":"))
                 (let-view ([nm (field b name)]) (bbuf-append-json-str! out nm))
                 (bbuf-append-bytes! out (bytes-lit ",\"parent\":"))
                 (let-view ([pa (field b parent)])
                   (if (> (bytes-len pa) 0)
                       (bbuf-append-json-str! out pa)
                       (bbuf-append-bytes! out (bytes-lit "null"))))
                 (bbuf-append-bytes! out (bytes-lit ",\"parent_is_snapshot\":"))
                 (bbuf-append-bytes! out (if (field b parent-is-snapshot) (bytes-lit "true") (bytes-lit "false")))
                 (bbuf-append-bytes! out (bytes-lit ",\"fork_txid\":"))
                 (bbuf-append-u64! out (field b fork-txid))
                 (bbuf-append-bytes! out (bytes-lit ",\"created_at_ms\":"))
                 (bbuf-append-u64! out (field b created-at-ms))
                 (bbuf-push! out 125)
                 (void))
               (void))))
         (bbuf-append-bytes! out (bytes-lit "]}"))
         200)]
      [(EngNone) 500])))

(define-fn (daemon-handle-branch-create [core : (Ref DaemonCoreState)]
                                        [db-name : (Ref Bytes)]
                                        [req : (Ref ParsedAdminReq)]
                                        [out : (Mut BoundedBuf)]) -> i32
  (when (= (field req has-name) 0)
    (daemon-format-error-json! out (bytes-lit "BAD_REQUEST") 0 (bytes-lit "missing branch 'name'"))
    (return 400))
  (begin (var [ar : AcquireRes (daemon-registry-acquire core db-name DSQL_REF_BRANCH (bytes-lit "main") #f)])
    (unless (field ar ok?)
      (let ([st (field ar http-status)])
        (let-view ([em (field ar err-msg)])
          (daemon-format-error-json! out (acquire-err-code st) 0 em))
        (return st)))
    (match (replace-field! ar eng (EngNone))
      [(EngSome sh)
       (let ([is-obj (let-view ([me (shared-deref sh)]) (field me is-object?))]
             [cdb    (let-view ([me (shared-deref sh)]) (let-view ([d (field me db-name)]) (bytes-clone d)))])
         (unless is-obj
           (registry-touch-engine! sh (dsql-os-now-ms))
           (daemon-format-error-json! out (bytes-lit "BAD_REQUEST") 0
                                      (bytes-lit "branches require an object-storage database"))
           (return 400))
         (let ([from-kind (if (!= (field req has-from) 0) (field req from-kind) DSQL_REF_BRANCH)]
               [from-name (if (!= (field req has-from) 0)
                              (let-view ([fn (field req from-name)]) (bytes-clone fn))
                              (bytes-empty))])
           (if (and (= from-kind DSQL_REF_BRANCH)
                    (> (bytes-len from-name) 0)
                    (not (bytes-eq from-name (bytes-lit "main"))))
               (flush-cached-branch-if-open! core cdb from-name)
               (let-view ([me (shared-deref sh)])
                 (let-view ([e (field me engine)])
                   (let ([_r (dsql-engine-flush! e)]) (void)))))
           (let ([rc (let-view ([me (shared-deref sh)] [bn (field req name)])
                       (let-view ([e (field me engine)])
                         (dsql-engine-branch-create! e bn from-kind from-name)))])
             (registry-touch-engine! sh (dsql-os-now-ms))
             (cond
               [(or (= rc DSQL_CONFLICT) (= rc DSQL_CONSTRAINT))
                (daemon-format-error-json! out (bytes-lit "CONFLICT") rc (bytes-lit "branch already exists or conflict"))
                409]
               [(= rc DSQL_NOTFOUND)
                (daemon-format-error-json! out (bytes-lit "NOT_FOUND") rc (bytes-lit "source branch or snapshot not found"))
                404]
               [(!= rc DSQL_OK)
                (daemon-format-error-json! out (bytes-lit "BAD_REQUEST") rc (bytes-lit "failed to create branch"))
                400]
               [else
                (bbuf-append-bytes! out (bytes-lit "{\"ok\":true,\"branch\":"))
                (let-view ([bn (field req name)]) (bbuf-append-json-str! out bn))
                (bbuf-push! out 125)
                201]))))]
      [(EngNone) 500])))

(define-fn (daemon-handle-branch-delete [core : (Ref DaemonCoreState)]
                                        [db-name : (Ref Bytes)]
                                        [branch-name : (Ref Bytes)]
                                        [out : (Mut BoundedBuf)]) -> i32
  (when (or (= (bytes-len branch-name) 0) (bytes-eq branch-name (bytes-lit "main")))
    (daemon-format-error-json! out (bytes-lit "BAD_REQUEST") 0 (bytes-lit "cannot delete branch 'main'"))
    (return 400))
  (begin (var [ar : AcquireRes (daemon-registry-acquire core db-name DSQL_REF_BRANCH (bytes-lit "main") #f)])
    (unless (field ar ok?)
      (let ([st (field ar http-status)])
        (let-view ([em (field ar err-msg)])
          (daemon-format-error-json! out (acquire-err-code st) 0 em))
        (return st)))
    (match (replace-field! ar eng (EngNone))
      [(EngSome sh)
       (let ([is-obj (let-view ([me (shared-deref sh)]) (field me is-object?))]
             [cdb    (let-view ([me (shared-deref sh)]) (let-view ([d (field me db-name)]) (bytes-clone d)))])
         (unless is-obj
           (registry-touch-engine! sh (dsql-os-now-ms))
           (daemon-format-error-json! out (bytes-lit "BAD_REQUEST") 0
                                      (bytes-lit "branches require an object-storage database"))
           (return 400))
         (unless (close-cached-ref-if-idle! core cdb DSQL_REF_BRANCH branch-name)
           (registry-touch-engine! sh (dsql-os-now-ms))
           (daemon-format-error-json! out (bytes-lit "CONFLICT") 0
                                      (bytes-lit "branch has active sessions or in-flight requests"))
           (return 409))
         (let ([rc (let-view ([me (shared-deref sh)])
                     (let-view ([e (field me engine)])
                       (dsql-engine-branch-delete! e branch-name)))])
           (registry-touch-engine! sh (dsql-os-now-ms))
           (cond
             [(= rc DSQL_NOTFOUND)
              (daemon-format-error-json! out (bytes-lit "NOT_FOUND") rc (bytes-lit "branch not found"))
              404]
             [(!= rc DSQL_OK)
              (daemon-format-error-json! out (bytes-lit "BAD_REQUEST") rc (bytes-lit "failed to delete branch"))
              400]
             [else
              (bbuf-append-bytes! out (bytes-lit "{\"ok\":true,\"deleted\":"))
              (bbuf-append-json-str! out branch-name)
              (bbuf-push! out 125)
              200])))]
      [(EngNone) 500])))

(define-fn (daemon-handle-branch-promote [core : (Ref DaemonCoreState)]
                                         [db-name : (Ref Bytes)]
                                         [src-branch : (Ref Bytes)]
                                         [req : (Ref ParsedAdminReq)]
                                         [out : (Mut BoundedBuf)]) -> i32
  (let ([target : Bytes (if (!= (field req has-target) 0)
                            (let-view ([tn (field req target-name)]) (bytes-clone tn))
                            (bytes-lit "main"))]
        [flags : i32 (if (!= (field req force) 0) DSQL_PROMOTE_FORCE DSQL_PROMOTE_FAST_FORWARD)])
    (begin (var [ar : AcquireRes (daemon-registry-acquire core db-name DSQL_REF_BRANCH (bytes-lit "main") #f)])
      (unless (field ar ok?)
        (let ([st (field ar http-status)])
          (let-view ([em (field ar err-msg)])
            (daemon-format-error-json! out (if (= st 404) (bytes-lit "NOT_FOUND") (bytes-lit "BAD_REQUEST")) 0 em))
          (return st)))
      (match (replace-field! ar eng (EngNone))
        [(EngSome sh)
         (let ([is-obj (let-view ([me (shared-deref sh)]) (field me is-object?))]
               [cdb    (let-view ([me (shared-deref sh)]) (let-view ([d (field me db-name)]) (bytes-clone d)))])
           (unless is-obj
             (registry-touch-engine! sh (dsql-os-now-ms))
             (daemon-format-error-json! out (bytes-lit "BAD_REQUEST") 0
                                        (bytes-lit "branches require an object-storage database"))
             (return 400))
           (flush-cached-branch-if-open! core cdb src-branch)
           (let ([rc (let-view ([me (shared-deref sh)])
                       (let-view ([e (field me engine)])
                         (dsql-engine-branch-promote! e src-branch target flags)))])
             (when (= rc DSQL_OK)
               (var [upd : i32 0])
               (let-view ([me (shared-deref sh)])
                 (let-view ([e (field me engine)])
                   (let ([_r (dsql-engine-sync-remote! e upd)]) (void))))
               (unless (bytes-eq target (bytes-lit "main"))
                 (sync-cached-ref-if-open! core cdb DSQL_REF_BRANCH target)))
             (registry-touch-engine! sh (dsql-os-now-ms))
             (cond
               [(= rc DSQL_CONFLICT)
                (daemon-format-error-json! out (bytes-lit "CONFLICT") rc
                                           (bytes-lit "target branch diverged (pass force=true to overwrite)"))
                409]
               [(= rc DSQL_NOTFOUND)
                (daemon-format-error-json! out (bytes-lit "NOT_FOUND") rc (bytes-lit "branch not found"))
                404]
               [(!= rc DSQL_OK)
                (daemon-format-error-json! out (bytes-lit "BAD_REQUEST") rc (bytes-lit "failed to promote branch"))
                400]
               [else
                (bbuf-append-bytes! out (bytes-lit "{\"ok\":true,\"source\":"))
                (bbuf-append-json-str! out src-branch)
                (bbuf-append-bytes! out (bytes-lit ",\"target\":"))
                (bbuf-append-json-str! out target)
                (bbuf-push! out 125)
                200])))]
        [(EngNone) 500]))))

(define-fn (daemon-handle-branch-reset [core : (Ref DaemonCoreState)]
                                       [db-name : (Ref Bytes)]
                                       [target-branch : (Ref Bytes)]
                                       [req : (Ref ParsedAdminReq)]
                                       [out : (Mut BoundedBuf)]) -> i32
  (when (= (field req has-from) 0)
    (daemon-format-error-json! out (bytes-lit "BAD_REQUEST") 0
                               (bytes-lit "missing 'from' or 'from_snapshot' ref"))
    (return 400))
  (begin (var [ar : AcquireRes (daemon-registry-acquire core db-name DSQL_REF_BRANCH (bytes-lit "main") #f)])
    (unless (field ar ok?)
      (let ([st (field ar http-status)])
        (let-view ([em (field ar err-msg)])
          (daemon-format-error-json! out (acquire-err-code st) 0 em))
        (return st)))
    (match (replace-field! ar eng (EngNone))
      [(EngSome sh)
       (let ([is-obj (let-view ([me (shared-deref sh)]) (field me is-object?))]
             [cdb    (let-view ([me (shared-deref sh)]) (let-view ([d (field me db-name)]) (bytes-clone d)))])
         (unless is-obj
           (registry-touch-engine! sh (dsql-os-now-ms))
           (daemon-format-error-json! out (bytes-lit "BAD_REQUEST") 0
                                      (bytes-lit "branches require an object-storage database"))
           (return 400))
         (let ([rc (let-view ([me (shared-deref sh)] [fn (field req from-name)])
                     (let-view ([e (field me engine)])
                       (dsql-engine-branch-reset! e target-branch (field req from-kind) fn)))])
           (when (= rc DSQL_OK)
             (var [upd : i32 0])
             (let-view ([me (shared-deref sh)])
               (let-view ([e (field me engine)])
                 (let ([_r (dsql-engine-sync-remote! e upd)]) (void))))
             (unless (bytes-eq target-branch (bytes-lit "main"))
               (sync-cached-ref-if-open! core cdb DSQL_REF_BRANCH target-branch)))
           (registry-touch-engine! sh (dsql-os-now-ms))
           (cond
             [(= rc DSQL_NOTFOUND)
              (daemon-format-error-json! out (bytes-lit "NOT_FOUND") rc (bytes-lit "branch or source ref not found"))
              404]
             [(!= rc DSQL_OK)
              (daemon-format-error-json! out (bytes-lit "BAD_REQUEST") rc (bytes-lit "failed to reset branch"))
              400]
             [else
              (bbuf-append-bytes! out (bytes-lit "{\"ok\":true,\"branch\":"))
              (bbuf-append-json-str! out target-branch)
              (bbuf-append-bytes! out (bytes-lit ",\"reset_to\":"))
              (let-view ([fn (field req from-name)]) (bbuf-append-json-str! out fn))
              (bbuf-push! out 125)
              200])))]
      [(EngNone) 500])))

(define-fn (daemon-handle-snapshot-list [core : (Ref DaemonCoreState)]
                                        [db-name : (Ref Bytes)] [out : (Mut BoundedBuf)]) -> i32
  (begin (var [ar : AcquireRes (daemon-registry-acquire core db-name DSQL_REF_BRANCH (bytes-lit "main") #t)])
    (unless (field ar ok?)
      (let ([st (field ar http-status)])
        (let-view ([em (field ar err-msg)])
          (daemon-format-error-json! out (acquire-err-code st) 0 em))
        (return st)))
    (match (replace-field! ar eng (EngNone))
      [(EngSome sh)
       (let ([is-obj (let-view ([me (shared-deref sh)]) (field me is-object?))])
         (unless is-obj
           (registry-touch-engine! sh (dsql-os-now-ms))
           (daemon-format-error-json! out (bytes-lit "BAD_REQUEST") 0
                                      (bytes-lit "snapshots require an object-storage database"))
           (return 400)))
       (var [rows : (Vec SnapshotRow) (vec-new #:types (SnapshotRow))])
       (let ([rc (let-view ([me (shared-deref sh)])
                   (let-view ([e (field me engine)]) (dsql-engine-snapshot-list e rows)))])
         (registry-touch-engine! sh (dsql-os-now-ms))
         (when (!= rc DSQL_OK)
           (bbuf-reset! out 0)
           (daemon-format-error-json! out (bytes-lit "INTERNAL") rc (bytes-lit "failed to list snapshots"))
           (return 500))
         (bbuf-append-bytes! out (bytes-lit "{\"snapshots\":["))
         (let ([rn (vec-len rows)])
           (for-index ([i rn])
             (when (> i 0) (bbuf-push! out 44))
             (vec-with-ref #:types (SnapshotRow Unit) rows i
               (lambda ([s : (Ref SnapshotRow)])
                 (bbuf-append-bytes! out (bytes-lit "{\"name\":"))
                 (let-view ([nm (field s name)]) (bbuf-append-json-str! out nm))
                 (bbuf-append-bytes! out (bytes-lit ",\"source_branch\":"))
                 (let-view ([sb (field s source-branch)])
                   (if (> (bytes-len sb) 0)
                       (bbuf-append-json-str! out sb)
                       (bbuf-append-bytes! out (bytes-lit "\"main\""))))
                 (bbuf-append-bytes! out (bytes-lit ",\"txid\":"))
                 (bbuf-append-u64! out (field s txid))
                 (bbuf-append-bytes! out (bytes-lit ",\"created_at_ms\":"))
                 (bbuf-append-u64! out (field s created-at-ms))
                 (bbuf-push! out 125)
                 (void))
               (void))))
         (bbuf-append-bytes! out (bytes-lit "]}"))
         200)]
      [(EngNone) 500])))

(define-fn (daemon-handle-snapshot-create [core : (Ref DaemonCoreState)]
                                          [db-name : (Ref Bytes)]
                                          [req : (Ref ParsedAdminReq)]
                                          [out : (Mut BoundedBuf)]) -> i32
  (when (= (field req has-name) 0)
    (daemon-format-error-json! out (bytes-lit "BAD_REQUEST") 0 (bytes-lit "missing snapshot 'name'"))
    (return 400))
  (begin (var [ar : AcquireRes (daemon-registry-acquire core db-name DSQL_REF_BRANCH (bytes-lit "main") #f)])
    (unless (field ar ok?)
      (let ([st (field ar http-status)])
        (let-view ([em (field ar err-msg)])
          (daemon-format-error-json! out (acquire-err-code st) 0 em))
        (return st)))
    (match (replace-field! ar eng (EngNone))
      [(EngSome sh)
       (let ([is-obj (let-view ([me (shared-deref sh)]) (field me is-object?))]
             [cdb    (let-view ([me (shared-deref sh)]) (let-view ([d (field me db-name)]) (bytes-clone d)))])
         (unless is-obj
           (registry-touch-engine! sh (dsql-os-now-ms))
           (daemon-format-error-json! out (bytes-lit "BAD_REQUEST") 0
                                      (bytes-lit "snapshots require an object-storage database"))
           (return 400))
         (let ([src-br (if (!= (field req has-from) 0)
                           (let-view ([fn (field req from-name)]) (bytes-clone fn))
                           (bytes-empty))])
           (if (and (> (bytes-len src-br) 0) (not (bytes-eq src-br (bytes-lit "main"))))
               (flush-cached-branch-if-open! core cdb src-br)
               (let-view ([me (shared-deref sh)])
                 (let-view ([e (field me engine)])
                   (let ([_r (dsql-engine-flush! e)]) (void)))))
           (let ([rc (let-view ([me (shared-deref sh)] [sn (field req name)])
                       (let-view ([e (field me engine)])
                         (dsql-engine-snapshot-create! e sn src-br)))])
             (registry-touch-engine! sh (dsql-os-now-ms))
             (cond
               [(or (= rc DSQL_CONFLICT) (= rc DSQL_CONSTRAINT))
                (daemon-format-error-json! out (bytes-lit "CONFLICT") rc (bytes-lit "snapshot already exists"))
                409]
               [(= rc DSQL_NOTFOUND)
                (daemon-format-error-json! out (bytes-lit "NOT_FOUND") rc (bytes-lit "source branch not found"))
                404]
               [(!= rc DSQL_OK)
                (daemon-format-error-json! out (bytes-lit "BAD_REQUEST") rc (bytes-lit "failed to create snapshot"))
                400]
               [else
                (bbuf-append-bytes! out (bytes-lit "{\"ok\":true,\"snapshot\":"))
                (let-view ([sn (field req name)]) (bbuf-append-json-str! out sn))
                (bbuf-push! out 125)
                201]))))]
      [(EngNone) 500])))

(define-fn (daemon-handle-snapshot-delete [core : (Ref DaemonCoreState)]
                                          [db-name : (Ref Bytes)]
                                          [snap-name : (Ref Bytes)]
                                          [out : (Mut BoundedBuf)]) -> i32
  (when (= (bytes-len snap-name) 0)
    (daemon-format-error-json! out (bytes-lit "BAD_REQUEST") 0 (bytes-lit "missing snapshot name"))
    (return 400))
  (begin (var [ar : AcquireRes (daemon-registry-acquire core db-name DSQL_REF_BRANCH (bytes-lit "main") #f)])
    (unless (field ar ok?)
      (let ([st (field ar http-status)])
        (let-view ([em (field ar err-msg)])
          (daemon-format-error-json! out (acquire-err-code st) 0 em))
        (return st)))
    (match (replace-field! ar eng (EngNone))
      [(EngSome sh)
       (let ([is-obj (let-view ([me (shared-deref sh)]) (field me is-object?))]
             [cdb    (let-view ([me (shared-deref sh)]) (let-view ([d (field me db-name)]) (bytes-clone d)))])
         (unless is-obj
           (registry-touch-engine! sh (dsql-os-now-ms))
           (daemon-format-error-json! out (bytes-lit "BAD_REQUEST") 0
                                      (bytes-lit "snapshots require an object-storage database"))
           (return 400))
         (unless (close-cached-ref-if-idle! core cdb DSQL_REF_SNAPSHOT snap-name)
           (registry-touch-engine! sh (dsql-os-now-ms))
           (daemon-format-error-json! out (bytes-lit "CONFLICT") 0
                                      (bytes-lit "snapshot has active sessions or in-flight requests"))
           (return 409))
         (let ([rc (let-view ([me (shared-deref sh)])
                     (let-view ([e (field me engine)])
                       (dsql-engine-snapshot-delete! e snap-name)))])
           (registry-touch-engine! sh (dsql-os-now-ms))
           (cond
             [(= rc DSQL_NOTFOUND)
              (daemon-format-error-json! out (bytes-lit "NOT_FOUND") rc (bytes-lit "snapshot not found"))
              404]
             [(!= rc DSQL_OK)
              (daemon-format-error-json! out (bytes-lit "BAD_REQUEST") rc (bytes-lit "failed to delete snapshot"))
              400]
             [else
              (bbuf-append-bytes! out (bytes-lit "{\"ok\":true,\"deleted\":"))
              (bbuf-append-json-str! out snap-name)
              (bbuf-push! out 125)
              200])))]
      [(EngNone) 500])))

(define-fn (diff-kind-name [k : i32]) -> Bytes
  (switch k
    [DSQL_DIFF_TABLE_ADD    (bytes-lit "table_add")]
    [DSQL_DIFF_TABLE_DROP   (bytes-lit "table_drop")]
    [DSQL_DIFF_TABLE_SCHEMA (bytes-lit "table_schema")]
    [DSQL_DIFF_INDEX_ADD    (bytes-lit "index_add")]
    [DSQL_DIFF_INDEX_DROP   (bytes-lit "index_drop")]
    [DSQL_DIFF_ROW_INSERT   (bytes-lit "row_insert")]
    [DSQL_DIFF_ROW_DELETE   (bytes-lit "row_delete")]
    [DSQL_DIFF_ROW_UPDATE   (bytes-lit "row_update")]
    [else                   (bytes-lit "unknown")]))

(define-fn (append-b64-json-field! [out : (Mut BoundedBuf)] [has? : bool] [data : (Ref Bytes)]) -> Unit
  (if (or (not has?) (= (bytes-len data) 0))
      (begin (bbuf-append-bytes! out (bytes-lit "null")) (void))
      (let ([enc (daemon-b64-encode data)])
        (bbuf-push! out 34)
        (bbuf-append-bytes! out enc)
        (bbuf-push! out 34)
        (void))))

(define-fn (daemon-handle-diff [core : (Ref DaemonCoreState)]
                               [db-name : (Ref Bytes)]
                               [from-kind : i32] [from-name : (Ref Bytes)]
                               [to-kind : i32] [to-name : (Ref Bytes)]
                               [include-add-drop? : bool]
                               [out : (Mut BoundedBuf)]) -> i32
  (when (or (= (bytes-len from-name) 0) (= (bytes-len to-name) 0))
    (daemon-format-error-json! out (bytes-lit "BAD_REQUEST") 0
                               (bytes-lit "diff requires 'from' and 'to' query parameters"))
    (return 400))
  (begin (var [ar : AcquireRes (daemon-registry-acquire core db-name DSQL_REF_BRANCH (bytes-lit "main") #t)])
    (unless (field ar ok?)
      (let ([st (field ar http-status)])
        (let-view ([em (field ar err-msg)])
          (daemon-format-error-json! out (acquire-err-code st) 0 em))
        (return st)))
    (match (replace-field! ar eng (EngNone))
      [(EngSome sh)
       (let ([is-obj (let-view ([me (shared-deref sh)]) (field me is-object?))]
             [cdb    (let-view ([me (shared-deref sh)]) (let-view ([d (field me db-name)]) (bytes-clone d)))])
         (unless is-obj
           (registry-touch-engine! sh (dsql-os-now-ms))
           (daemon-format-error-json! out (bytes-lit "BAD_REQUEST") 0
                                      (bytes-lit "diff requires an object-storage database"))
           (return 400))
         (when (= from-kind DSQL_REF_BRANCH) (flush-cached-branch-if-open! core cdb from-name))
         (when (= to-kind DSQL_REF_BRANCH)   (flush-cached-branch-if-open! core cdb to-name))
         (var [rows : (Vec DiffRow) (vec-new #:types (DiffRow))])
         (var [ds : DbDiffStats (DbDiffStats 0 0 0)])
         (var [ovf : bool #f])
         (let ([flags (if include-add-drop? DSQL_DIFF_INCLUDE_ADD_DROP_ROWS DSQL_DIFF_DEFAULT)]
               [max-b (field (field core cfg) max-response-bytes)])
           (let ([rc (let-view ([me (shared-deref sh)])
                       (let-view ([e (field me engine)])
                         (dsql-engine-diff e from-kind from-name to-kind to-name flags max-b rows ds ovf)))])
             (registry-touch-engine! sh (dsql-os-now-ms))
             (when ovf
               (set-field! out overflow? #t)
               (return 422))
             (when (= rc DSQL_NOTFOUND)
               (bbuf-reset! out 0)
               (daemon-format-error-json! out (bytes-lit "NOT_FOUND") rc (bytes-lit "diff ref not found"))
               (return 404))
             (when (!= rc DSQL_OK)
               (bbuf-reset! out 0)
               (daemon-format-error-json! out (bytes-lit "INTERNAL") rc (bytes-lit "diff failed"))
               (return 500))
             (bbuf-append-bytes! out (bytes-lit "{\"entries\":["))
             (let ([rn (vec-len rows)])
               (for-index ([i rn])
                 (when (> i 0) (bbuf-push! out 44))
                 (vec-with-ref #:types (DiffRow Unit) rows i
                   (lambda ([d : (Ref DiffRow)])
                     (let ([kn (diff-kind-name (field d kind))])
                       (bbuf-append-bytes! out (bytes-lit "{\"kind\":"))
                       (bbuf-append-json-str! out kn)
                       (bbuf-append-bytes! out (bytes-lit ",\"table_id\":"))
                       (bbuf-append-u64! out (zext u64 (field d table-id)))
                       (bbuf-append-bytes! out (bytes-lit ",\"rowid\":"))
                       (bbuf-append-i64! out (field d rowid))
                       (bbuf-append-bytes! out (bytes-lit ",\"name\":"))
                       (let-view ([nm (field d name)]) (bbuf-append-json-str! out nm))
                       (if (<= (field d kind) DSQL_DIFF_INDEX_DROP)
                           (begin
                             (bbuf-append-bytes! out (bytes-lit ",\"old_sql\":"))
                             (let-view ([ob (field d old-bytes)])
                               (if (and (field d has-old?) (> (bytes-len ob) 0))
                                   (bbuf-append-json-str! out ob)
                                   (bbuf-append-bytes! out (bytes-lit "null"))))
                             (bbuf-append-bytes! out (bytes-lit ",\"new_sql\":"))
                             (let-view ([nb (field d new-bytes)])
                               (if (and (field d has-new?) (> (bytes-len nb) 0))
                                   (bbuf-append-json-str! out nb)
                                   (bbuf-append-bytes! out (bytes-lit "null"))))
                             (void))
                           (begin
                             (bbuf-append-bytes! out (bytes-lit ",\"old_record_base64\":"))
                             (let-view ([ob (field d old-bytes)])
                               (append-b64-json-field! out (field d has-old?) ob))
                             (bbuf-append-bytes! out (bytes-lit ",\"new_record_base64\":"))
                             (let-view ([nb (field d new-bytes)])
                               (append-b64-json-field! out (field d has-new?) nb))))
                       (bbuf-push! out 125)
                       (void)))
                   (void))))
             (bbuf-append-bytes! out (bytes-lit "],\"stats\":{\"entry_count\":"))
             (bbuf-append-u64! out (field ds entry-count))
             (bbuf-append-bytes! out (bytes-lit ",\"subtrees_pruned\":"))
             (bbuf-append-u64! out (field ds subtrees-pruned))
             (bbuf-append-bytes! out (bytes-lit ",\"pages_loaded\":"))
             (bbuf-append-u64! out (field ds pages-loaded))
             (bbuf-append-bytes! out (bytes-lit "}}"))
             200)))]
      [(EngNone) 500])))

(define-fn (append-prom-metric! [out : (Mut BoundedBuf)]
                                [hdr : (Ref Bytes)] [val : u64]) -> Unit
  (bbuf-append-bytes! out hdr)
  (bbuf-append-u64! out val)
  (bbuf-push! out 10)
  (void))

(define-fn (daemon-handle-metrics-prometheus [core : (Ref DaemonCoreState)] [out : (Mut BoundedBuf)]) -> i32
  (let-view ([m (field core metrics)])
    (append-prom-metric! out (bytes-lit "# TYPE sqlite_mvccd_requests_total counter\nsqlite_mvccd_requests_total ")
                         (let-view ([a (field m requests-total)]) (atomic-load a #:order relaxed)))
    (append-prom-metric! out (bytes-lit "# TYPE sqlite_mvccd_requests_in_flight gauge\nsqlite_mvccd_requests_in_flight ")
                         (let-view ([a (field m requests-in-flight)]) (atomic-load a #:order relaxed)))
    (append-prom-metric! out (bytes-lit "# TYPE sqlite_mvccd_errors_total counter\nsqlite_mvccd_errors_total ")
                         (let-view ([a (field m errors-total)]) (atomic-load a #:order relaxed)))
    (append-prom-metric! out (bytes-lit "# TYPE sqlite_mvccd_conflicts_total counter\nsqlite_mvccd_conflicts_total ")
                         (let-view ([a (field m conflicts-total)]) (atomic-load a #:order relaxed)))
    (append-prom-metric! out (bytes-lit "# TYPE sqlite_mvccd_sessions_created_total counter\nsqlite_mvccd_sessions_created_total ")
                         (let-view ([a (field m sessions-created)]) (atomic-load a #:order relaxed)))
    (append-prom-metric! out (bytes-lit "# TYPE sqlite_mvccd_sessions_active gauge\nsqlite_mvccd_sessions_active ")
                         (let-view ([a (field m sessions-active)]) (atomic-load a #:order relaxed)))
    (append-prom-metric! out (bytes-lit "# TYPE sqlite_mvccd_sessions_expired_total counter\nsqlite_mvccd_sessions_expired_total ")
                         (let-view ([a (field m sessions-expired)]) (atomic-load a #:order relaxed)))
    (append-prom-metric! out (bytes-lit "# TYPE sqlite_mvccd_timeouts_total counter\nsqlite_mvccd_timeouts_total ")
                         (let-view ([a (field m timeouts-total)]) (atomic-load a #:order relaxed)))
    (append-prom-metric! out (bytes-lit "# TYPE sqlite_mvccd_interrupts_total counter\nsqlite_mvccd_interrupts_total ")
                         (let-view ([a (field m interrupts-total)]) (atomic-load a #:order relaxed)))
    (append-prom-metric! out (bytes-lit "# TYPE sqlite_mvccd_engines_open gauge\nsqlite_mvccd_engines_open ")
                         (let-view ([a (field m engines-open)]) (atomic-load a #:order relaxed)))
    (append-prom-metric! out (bytes-lit "# TYPE sqlite_mvccd_engines_evicted_total counter\nsqlite_mvccd_engines_evicted_total ")
                         (let-view ([a (field m engines-evicted)]) (atomic-load a #:order relaxed)))
    (append-prom-metric! out (bytes-lit "# TYPE sqlite_mvccd_bytes_in_total counter\nsqlite_mvccd_bytes_in_total ")
                         (let-view ([a (field m bytes-in)]) (atomic-load a #:order relaxed)))
    (append-prom-metric! out (bytes-lit "# TYPE sqlite_mvccd_bytes_out_total counter\nsqlite_mvccd_bytes_out_total ")
                         (let-view ([a (field m bytes-out)]) (atomic-load a #:order relaxed)))
    (when (daemon-core-raft-enabled? core)
      (let ([rs (dsql-raft-get-stats (daemon-core-raft-ptr core))])
        (append-prom-metric! out (bytes-lit "# TYPE sqlite_mvccd_raft_forwarded_total counter\nsqlite_mvccd_raft_forwarded_total ")
                             (let-view ([a (field m raft-forwarded-total)]) (atomic-load a #:order relaxed)))
        (append-prom-metric! out (bytes-lit "# TYPE sqlite_mvccd_raft_not_leader_total counter\nsqlite_mvccd_raft_not_leader_total ")
                             (let-view ([a (field m raft-not-leader-total)]) (atomic-load a #:order relaxed)))
        (append-prom-metric! out (bytes-lit "# TYPE sqlite_mvccd_raft_ryw_waits_total counter\nsqlite_mvccd_raft_ryw_waits_total ")
                             (let-view ([a (field m raft-ryw-waits-total)]) (atomic-load a #:order relaxed)))
        (append-prom-metric! out (bytes-lit "# TYPE sqlite_mvccd_raft_role gauge\nsqlite_mvccd_raft_role ")
                             (zext u64 (field rs role)))
        (append-prom-metric! out (bytes-lit "# TYPE sqlite_mvccd_raft_term gauge\nsqlite_mvccd_raft_term ")
                             (field rs term))
        (append-prom-metric! out (bytes-lit "# TYPE sqlite_mvccd_raft_commit_index gauge\nsqlite_mvccd_raft_commit_index ")
                             (field rs commit-index))
        (append-prom-metric! out (bytes-lit "# TYPE sqlite_mvccd_raft_last_applied gauge\nsqlite_mvccd_raft_last_applied ")
                             (field rs last-applied))
        (append-prom-metric! out (bytes-lit "# TYPE sqlite_mvccd_raft_s3_flushed_index gauge\nsqlite_mvccd_raft_s3_flushed_index ")
                             (field rs s3-flushed-index))
        (append-prom-metric! out (bytes-lit "# TYPE sqlite_mvccd_raft_dirty_objects gauge\nsqlite_mvccd_raft_dirty_objects ")
                             (field rs dirty-objects)))))
  200)

(define-fn (daemon-handle-cluster-info [core : (Ref DaemonCoreState)] [out : (Mut BoundedBuf)]) -> i32
  (unless (daemon-core-raft-enabled? core)
    (bbuf-append-bytes! out (bytes-lit "{\"mode\":\"standalone\",\"role\":\"standalone\""))
    (let-view ([bu (field (field core cfg) base-url)])
      (when (> (bytes-len bu) 0)
        (bbuf-append-bytes! out (bytes-lit ",\"base_url\":"))
        (bbuf-append-json-str! out bu)))
    (bbuf-push! out 125)
    (return 200))

  (let* ([rptr (daemon-core-raft-ptr core)]
         [rs (dsql-raft-get-stats rptr)]
         [healthy (dsql-raft-is-healthy? rptr)]
         [role-str (switch (field rs role)
                     [2 (bytes-lit "leader")]
                     [1 (bytes-lit "candidate")]
                     [else (bytes-lit "follower")])]
         [lid (field rs leader-id)]
         [lurl (if (!= lid 0) (daemon-raft-peer-url core lid) (bytes-empty))]
         [surl (daemon-raft-self-url core)]
         [self-id (field (field core cfg) raft-id)])
    (bbuf-append-bytes! out (bytes-lit "{\"mode\":\"raft\",\"node_id\":"))
    (bbuf-append-u64! out self-id)
    (bbuf-append-bytes! out (bytes-lit ",\"role\":"))
    (bbuf-append-json-str! out role-str)
    (bbuf-append-bytes! out (bytes-lit ",\"healthy\":"))
    (bbuf-append-bytes! out (if healthy (bytes-lit "true") (bytes-lit "false")))
    (bbuf-append-bytes! out (bytes-lit ",\"term\":"))
    (bbuf-append-u64! out (field rs term))
    (bbuf-append-bytes! out (bytes-lit ",\"leader_id\":"))
    (if (!= lid 0) (bbuf-append-u64! out lid) (bbuf-append-bytes! out (bytes-lit "null")))
    (bbuf-append-bytes! out (bytes-lit ",\"leader_url\":"))
    (if (> (bytes-len lurl) 0) (bbuf-append-json-str! out lurl) (bbuf-append-bytes! out (bytes-lit "null")))
    (bbuf-append-bytes! out (bytes-lit ",\"self_url\":"))
    (if (> (bytes-len surl) 0) (bbuf-append-json-str! out surl) (bbuf-append-bytes! out (bytes-lit "null")))
    (bbuf-append-bytes! out (bytes-lit ",\"commit_index\":"))     (bbuf-append-u64! out (field rs commit-index))
    (bbuf-append-bytes! out (bytes-lit ",\"last_applied\":"))     (bbuf-append-u64! out (field rs last-applied))
    (bbuf-append-bytes! out (bytes-lit ",\"s3_flushed_index\":")) (bbuf-append-u64! out (field rs s3-flushed-index))
    (bbuf-append-bytes! out (bytes-lit ",\"dirty_objects\":"))    (bbuf-append-u64! out (field rs dirty-objects))
    (bbuf-append-bytes! out (bytes-lit ",\"dirty_bytes\":"))      (bbuf-append-u64! out (field rs dirty-bytes))
    (bbuf-append-bytes! out (bytes-lit ",\"wal_bytes\":"))        (bbuf-append-u64! out (field rs wal-bytes))
    (bbuf-append-bytes! out (bytes-lit ",\"forwarding_enabled\":"))
    (bbuf-append-bytes! out (if (field (field core cfg) raft-no-forward?) (bytes-lit "false") (bytes-lit "true")))
    (bbuf-append-bytes! out (bytes-lit ",\"member_count\":"))     (bbuf-append-u64! out (zext u64 (field rs member-count)))
    (bbuf-append-bytes! out (bytes-lit ",\"voter_count\":"))      (bbuf-append-u64! out (zext u64 (field rs voter-count)))
    (bbuf-append-bytes! out (bytes-lit ",\"self_is_voter\":"))
    (bbuf-append-bytes! out (if (field rs self-is-voter?) (bytes-lit "true") (bytes-lit "false")))
    (bbuf-append-bytes! out (bytes-lit ",\"tls_enabled\":"))
    (bbuf-append-bytes! out (if (field rs tls-enabled?) (bytes-lit "true") (bytes-lit "false")))
    (bbuf-append-bytes! out (bytes-lit ",\"last_pinned_snap\":"))
    (let-view ([lps (field rs last-pinned-snap)])
      (if (> (bytes-len lps) 0) (bbuf-append-json-str! out lps) (bbuf-append-bytes! out (bytes-lit "null"))))
    (bbuf-append-bytes! out (bytes-lit ",\"pinned_snap_count\":"))
    (bbuf-append-u64! out (zext u64 (field rs pinned-snap-count)))
    (bbuf-append-bytes! out (bytes-lit ",\"peers\":["))
    (let ([mems (dsql-raft-list-members rptr)])
      (let ([nm (vec-len mems)])
        (for-index ([i nm])
          (when (> i 0) (bbuf-push! out 44))
          (vec-with-ref #:types (RaftMemberRow Unit) mems i
            (lambda ([m : (Ref RaftMemberRow)])
              (bbuf-append-bytes! out (bytes-lit "{\"node_id\":"))
              (bbuf-append-u64! out (field m node-id))
              (bbuf-append-bytes! out (bytes-lit ",\"role\":"))
              (bbuf-append-bytes! out (if (field m is-voter?) (bytes-lit "\"voter\"") (bytes-lit "\"learner\"")))
              (bbuf-append-bytes! out (bytes-lit ",\"raft_addr\":"))
              (let-view ([ra (field m raft-addr)]) (bbuf-append-json-str! out ra))
              (bbuf-append-bytes! out (bytes-lit ",\"http_url\":"))
              (let-view ([hu (field m http-url)])
                (if (> (bytes-len hu) 0) (bbuf-append-json-str! out hu) (bbuf-append-bytes! out (bytes-lit "null"))))
              (bbuf-append-bytes! out (bytes-lit ",\"tls_pin\":"))
              (let-view ([tp (field m tls-pin)])
                (if (> (bytes-len tp) 0) (bbuf-append-json-str! out tp) (bbuf-append-bytes! out (bytes-lit "null"))))
              (bbuf-append-bytes! out (bytes-lit ",\"is_self\":"))
              (bbuf-append-bytes! out (if (= (field m node-id) self-id) (bytes-lit "true") (bytes-lit "false")))
              (bbuf-append-bytes! out (bytes-lit ",\"is_leader\":"))
              (bbuf-append-bytes! out (if (and (!= lid 0) (= (field m node-id) lid)) (bytes-lit "true") (bytes-lit "false")))
              (bbuf-push! out 125)
              (void))
            (void)))))
    (bbuf-append-bytes! out (bytes-lit "]}"))
    200))

(define-fn (split-raft-host-port-bytes [addr : (Ref Bytes)]
                                       [out-host : (Mut Bytes)]
                                       [out-port : (Mut u16)]) -> bool
  (let ([n (bytes-len addr)])
    (when (= n 0) (return #f))
    (var [p64 : u64 0])
    (if (= (bytes-get addr 0) 91) ;; '['
        (let ([rb (bytes-find-u8 addr 93)]) ;; ']'
          (when (or (<= rb 1) (>= (+ (zext u64 rb) 2) n)) (return #f))
          (let ([rbu (zext u64 rb)])
            (when (!= (bytes-get addr (+ rbu 1)) 58) (return #f)) ;; ':'
            (unless (parse-u64-range addr (+ rbu 2) n p64) (return #f))
            (when (or (= p64 0) (> p64 65535)) (return #f))
            (mut-set! out-host (bytes-sub-copy addr 1 (- rbu 1)))
            (mut-set! out-port (trunc u16 p64))
            #t))
        ;; Find last ':'
        (let ([col (loop ([i : u64 n]) #:invariant (<= i n)
                     (cond
                       [(= i 0) n]
                       [(= (bytes-get addr (- i 1)) 58) (- i 1)]
                       [else (recur (- i 1))]))])
          (when (or (= col 0) (>= (+ col 1) n)) (return #f))
          (unless (parse-u64-range addr (+ col 1) n p64) (return #f))
          (when (or (= p64 0) (> p64 65535)) (return #f))
          (mut-set! out-host (bytes-sub-copy addr 0 col))
          (mut-set! out-port (trunc u16 p64))
          #t))))

(define-fn (daemon-handle-cluster-member-upsert [core : (Ref DaemonCoreState)]
                                                [req : (Ref ParsedMemberReq)]
                                                [out : (Mut BoundedBuf)]) -> i32
  (unless (daemon-core-raft-enabled? core)
    (daemon-format-error-json! out (bytes-lit "BAD_REQUEST") 0
                               (bytes-lit "cluster membership API requires Raft mode"))
    (return 400))
  (when (= (field req ok) 0)
    (daemon-format-error-json! out (bytes-lit "BAD_REQUEST") 0 (bytes-lit "invalid member request"))
    (return 400))
  (let ([rptr (daemon-core-raft-ptr core)])
    (unless (dsql-raft-is-leader? rptr)
      (daemon-format-not-leader-json! core out (bytes-lit "membership changes require the Raft leader"))
      (return 503))
    (var [host : Bytes (bytes-empty)])
    (var [port : u16 0])
    (let-view ([ra (field req raft-addr)])
      (when (> (bytes-len ra) 0)
        (unless (split-raft-host-port-bytes ra host port)
          (daemon-format-error-json! out (bytes-lit "BAD_REQUEST") 0
                                     (bytes-lit "invalid raft_addr (expected host:port or [ipv6]:port)"))
          (return 400))))
    (let ([rc (let-view ([hu (field req http-url)] [tp (field req tls-pin)])
                (dsql-raft-member-upsert! rptr (field req role) (field req node-id)
                                          host port hu tp 5000))])
      (when (!= rc 0)
        (if (not (dsql-raft-is-leader? rptr))
            (begin
              (daemon-format-not-leader-json! core out (bytes-lit "lost leadership during membership change"))
              (return 503))
            (begin
              (daemon-format-error-json! out (bytes-lit "CONFLICT") 0
                                         (bytes-lit "membership change rejected (invalid transition or change in flight)"))
              (return 409))))
      (daemon-handle-cluster-info core out))))

(define-fn (daemon-handle-cluster-member-delete [core : (Ref DaemonCoreState)]
                                                [node-id : u64]
                                                [out : (Mut BoundedBuf)]) -> i32
  (unless (daemon-core-raft-enabled? core)
    (daemon-format-error-json! out (bytes-lit "BAD_REQUEST") 0
                               (bytes-lit "cluster membership API requires Raft mode"))
    (return 400))
  (when (= node-id 0)
    (daemon-format-error-json! out (bytes-lit "BAD_REQUEST") 0 (bytes-lit "invalid node_id"))
    (return 400))
  (let ([rptr (daemon-core-raft-ptr core)])
    (unless (dsql-raft-is-leader? rptr)
      (daemon-format-not-leader-json! core out (bytes-lit "membership removal requires the Raft leader"))
      (return 503))
    (when (!= (dsql-raft-member-remove! rptr node-id 5000) 0)
      (if (not (dsql-raft-is-leader? rptr))
          (begin
            (daemon-format-not-leader-json! core out (bytes-lit "lost leadership during membership removal"))
            (return 503))
          (begin
            (daemon-format-error-json! out (bytes-lit "CONFLICT") 0
                                       (bytes-lit "membership removal rejected (unknown node, last voter, or change in flight)"))
            (return 409))))
    (bbuf-append-bytes! out (bytes-lit "{\"ok\":true,\"removed_node_id\":"))
    (bbuf-append-u64! out node-id)
    (bbuf-push! out 125)
    200))

;; ============================================================================
;; Colocated Execution Lane Handlers (`/v1/manifests`, `/v1/dbs/{db}/exec`)
;; ============================================================================

(define-fn (append-exec-lane-resp! [resp : (Ref ExecLaneResp)] [out : (Mut BoundedBuf)]) -> i32
  (let ([st (field resp status)])
    (let-view ([rb (field resp body)])
      (if (> (bytes-len rb) 0)
          (begin (bbuf-append-bytes! out rb) (void))
          (daemon-format-error-json! out (bytes-lit "INTERNAL") 0
                                     (bytes-lit "colocated execution returned empty response"))))
    st))

(define-fn (daemon-handle-manifests-upload [body : (Ref Bytes)] [out : (Mut BoundedBuf)]) -> i32
  (let ([resp (dsql-exec-lane-register-manifest! body)])
    (append-exec-lane-resp! resp out)))

(define-fn (daemon-handle-manifests-list [out : (Mut BoundedBuf)]) -> i32
  (let ([resp (dsql-exec-lane-list-manifests)])
    (append-exec-lane-resp! resp out)))

(define-fn (daemon-handle-manifest-delete [sha : (Ref Bytes)] [out : (Mut BoundedBuf)]) -> i32
  (let ([resp (dsql-exec-lane-delete-manifest! sha)])
    (append-exec-lane-resp! resp out)))

(define-fn (daemon-handle-db-exec-ex [core : (Ref DaemonCoreState)]
                                     [db-name : (Ref Bytes)]
                                     [ref-kind : i32]
                                     [ref-name : (Ref Bytes)]
                                     [body : (Ref Bytes)]
                                     [readonly-token? : bool]
                                     [force-raft-sync? : bool]
                                     [out : (Mut BoundedBuf)]
                                     [out-lost-leadership : (Mut i32)]) -> i32
  (mut-set! out-lost-leadership 0)
  (let* ([is-tx (= (dsql-exec-lane-req-is-tx body) 1)]
         [eff-ro (or readonly-token? (not is-tx) (= ref-kind DSQL_REF_SNAPSHOT))])
    (begin (var [ar : AcquireRes (daemon-registry-acquire core db-name ref-kind ref-name eff-ro)])
      (unless (field ar ok?)
        (let ([st (field ar http-status)])
          (let-view ([em (field ar err-msg)])
            (daemon-format-error-json! out (acquire-err-code st) 0 em))
          (let-view ([et (field (field core metrics) errors-total)])
            (atomic-fetch-add! et 1 #:order relaxed))
          (return st)))
      (match (replace-field! ar eng (EngNone))
        [(EngSome sh)
         (when force-raft-sync?
           (sync-raft-engine-if-needed! core sh #t))
         (let ([timeout-ms (field (field core cfg) stmt-timeout-ms)]
               [slice-us   (field (field core cfg) time-slice-us)])
           (let ([resp (let-view ([me (shared-deref sh)])
                         (let-view ([e (field me engine)])
                           (dsql-exec-lane-exec! e body eff-ro timeout-ms slice-us)))])
             (registry-touch-engine! sh (dsql-os-now-ms))
             (let ([http-st (field resp status)]
                   [exec-st (field resp exec-status)])
               (when (and (daemon-core-raft-enabled? core)
                          is-tx
                          (not eff-ro)
                          (or (>= http-st 500) (>= exec-st 500))
                          (not (dsql-raft-is-leader? (daemon-core-raft-ptr core))))
                 (bbuf-reset! out 0)
                 (daemon-format-not-leader-json! core out
                   (bytes-lit "leadership lost while executing colocated transaction"))
                 (mut-set! out-lost-leadership 1)
                 (let-view ([nl (field (field core metrics) raft-not-leader-total)]
                            [et (field (field core metrics) errors-total)])
                   (atomic-fetch-add! nl 1 #:order relaxed)
                   (atomic-fetch-add! et 1 #:order relaxed))
                 (return 503))
               (let ([st (append-exec-lane-resp! resp out)])
                 (when (field out overflow?)
                   (bbuf-reset! out 0)
                   (daemon-format-error-json! out (bytes-lit "LIMIT_EXCEEDED") 0
                                              (bytes-lit "response exceeded limit"))
                   (let-view ([et (field (field core metrics) errors-total)])
                     (atomic-fetch-add! et 1 #:order relaxed))
                   (return 422))
                 (when (or (>= st 400) (>= exec-st 500))
                   (let-view ([et (field (field core metrics) errors-total)])
                     (atomic-fetch-add! et 1 #:order relaxed)))
                 st))))]
        [(EngNone)
         (daemon-format-error-json! out (bytes-lit "INTERNAL") 0 (bytes-lit "engine unavailable"))
         (let-view ([et (field (field core metrics) errors-total)])
           (atomic-fetch-add! et 1 #:order relaxed))
         500]))))
(define-fn (daemon-handle-db-exec [core : (Ref DaemonCoreState)]
                                  [db-name : (Ref Bytes)]
                                  [ref-kind : i32]
                                  [ref-name : (Ref Bytes)]
                                  [body : (Ref Bytes)]
                                  [readonly-token? : bool]
                                  [out : (Mut BoundedBuf)]) -> i32
  (var [lost : i32 0])
  (daemon-handle-db-exec-ex core db-name ref-kind ref-name body readonly-token? #f out lost))

(define-fn (daemon-handle-db-ivm-step [core : (Ref DaemonCoreState)]
                                      [db-name : (Ref Bytes)]
                                      [ref-kind : i32]
                                      [ref-name : (Ref Bytes)]
                                      [body : (Ref Bytes)]
                                      [readonly-token? : bool]
                                      [out : (Mut BoundedBuf)]) -> i32
  (let ([eff-ro (or readonly-token? (= ref-kind DSQL_REF_SNAPSHOT))])
    (begin (var [ar : AcquireRes (daemon-registry-acquire core db-name ref-kind ref-name eff-ro)])
      (unless (field ar ok?)
        (let ([st (field ar http-status)])
          (let-view ([em (field ar err-msg)])
            (daemon-format-error-json! out (acquire-err-code st) 0 em))
          (return st)))
      (match (replace-field! ar eng (EngNone))
        [(EngSome sh)
         (let ([timeout-ms (field (field core cfg) stmt-timeout-ms)]
               [slice-us   (field (field core cfg) time-slice-us)])
           (let ([resp (let-view ([me (shared-deref sh)])
                         (let-view ([e (field me engine)])
                           (when (= ref-kind DSQL_REF_BRANCH)
                             (dsql-exec-lane-ivm-bind! e db-name ref-name timeout-ms slice-us #t))
                           (dsql-exec-lane-ivm-step! e body eff-ro timeout-ms slice-us)))])
             (registry-touch-engine! sh (dsql-os-now-ms))
             (append-exec-lane-resp! resp out)))]
        [(EngNone)
         (daemon-format-error-json! out (bytes-lit "INTERNAL") 0 (bytes-lit "engine unavailable"))
         500]))))

(define-fn (daemon-handle-db-ivm-sub-register [core : (Ref DaemonCoreState)]
                                              [db-name : (Ref Bytes)]
                                              [ref-kind : i32]
                                              [ref-name : (Ref Bytes)]
                                              [body : (Ref Bytes)]
                                              [readonly-token? : bool]
                                              [out : (Mut BoundedBuf)]) -> i32
  (let ([eff-ro (or readonly-token? (= ref-kind DSQL_REF_SNAPSHOT))])
    (begin (var [ar : AcquireRes (daemon-registry-acquire core db-name ref-kind ref-name eff-ro)])
      (unless (field ar ok?)
        (let ([st (field ar http-status)])
          (let-view ([em (field ar err-msg)])
            (daemon-format-error-json! out (acquire-err-code st) 0 em))
          (return st)))
      (match (replace-field! ar eng (EngNone))
        [(EngSome sh)
         (let ([timeout-ms (field (field core cfg) stmt-timeout-ms)]
               [slice-us   (field (field core cfg) time-slice-us)])
           (let ([resp (let-view ([me (shared-deref sh)])
                         (let-view ([e (field me engine)])
                           (when (= ref-kind DSQL_REF_BRANCH)
                             (dsql-exec-lane-ivm-bind! e db-name ref-name timeout-ms slice-us #t))
                           (dsql-exec-lane-ivm-sub-register! e body eff-ro timeout-ms slice-us)))])
             (registry-touch-engine! sh (dsql-os-now-ms))
             (append-exec-lane-resp! resp out)))]
        [(EngNone)
         (daemon-format-error-json! out (bytes-lit "INTERNAL") 0 (bytes-lit "engine unavailable"))
         500]))))

(define-fn (daemon-handle-ivm-sub-poll [sub-id : (Ref Bytes)] [out : (Mut BoundedBuf)]) -> i32
  (let ([resp (dsql-exec-lane-ivm-sub-poll! sub-id)])
    (append-exec-lane-resp! resp out)))

(define-fn (daemon-handle-ivm-sub-remove [sub-id : (Ref Bytes)] [out : (Mut BoundedBuf)]) -> i32
  (let ([resp (dsql-exec-lane-ivm-sub-remove! sub-id)])
    (append-exec-lane-resp! resp out)))
