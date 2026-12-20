#lang bedrock

;; 0-Unsafe, Z3-Verified S3 Shared Client Pool, Sharded `ObjReq` Waiter Registry,
;; and Async Monotonic Timer Min-Heap (`sqlite/s3-registry.rkt`).
;;
;; Migrates Sections 6b and 7 of `sqlite/s3_store.c` (~790 LOC of manual hash
;; buckets, intrusive linked waiter lists, manual refcount/free logic, and
;; binary min-heap timer thread) into 100% safe `#lang bedrock`:
;;   1. Refcounted Shared S3 Client Pool (`s3-shared-client-*`)
;;   2. 64-Way Sharded `ObjReq` & Waiter Registry (`s3-req-*`, barriers, finishes)
;;   3. Lazy-Started Monotonic Timer Min-Heap (`s3-timer-*`)
;;
;; ZERO `unsafe`, ZERO `import-c` (OS callbacks/threads/clock are typed effects).

(require bedrock/std/vec
         bedrock/std/hashmap
         bedrock/std/sync
         bedrock/std/once
         "../common/bytes.rkt"
         "s3-mem.rkt")

(provide REQ_READ_CHUNK
         REQ_PUT_SEG
         REQ_GET_HEAD
         REQ_CAS_HEAD
         REQ_DELETE_SEG
         REQ_DELETE_META
         REQ_BARRIER
         REQ_TIMER
         OBJ_PAGE_SIZE
         OBJ_MAX_ETAG_LEN
         S3ClientKey
         S3CreateBackendClient
         S3DestroyBackendClient
         ReqInvokeWake
         TimerMonoNs
         TimerSpawnThread
         TimerJoinThread
         ObjReq
         ReqCompleteInfo
         s3-shared-client-open!
         s3-shared-client-release!
         s3-shared-client-count
         s3-req-alloc-id!
         s3-req-new
         s3-req-insert!
         s3-req-inc-ref!
         s3-req-release!
         s3-req-register-waiter!
         s3-req-wait-blocking!
         s3-req-is-ready
         s3-req-peek-len!
         s3-req-barrier-create!
         s3-req-barrier-complete!
         s3-req-begin-complete!
         s3-req-publish-complete!
         s3-req-extract-page!
         s3-req-finish-op!
         s3-req-copy-window!
         s3-req-finish-read-page!
         s3-req-finish-get-head!
         s3-req-finish-cas-head!
         s3-timer-create!
         s3-timer-loop!
         s3-timer-shutdown!)

;; ============================================================================
;; Constants & Effects
;; ============================================================================

(define-const REQ_READ_CHUNK   : i32 0)
(define-const REQ_PUT_SEG      : i32 1)
(define-const REQ_GET_HEAD     : i32 2)
(define-const REQ_CAS_HEAD     : i32 3)
(define-const REQ_DELETE_SEG   : i32 4)
(define-const REQ_DELETE_META  : i32 5)
(define-const REQ_BARRIER      : i32 6)
(define-const REQ_TIMER        : i32 7)

(define-const REQ_SHARDS       : u64 64)
(define-const OBJ_PAGE_SIZE    : u64 4096)
(define-const OBJ_MAX_ETAG_LEN : u64 255)
(define-const TIMER_MAX_SLEEP  : u64 3600000000000)

(define-struct S3ClientKey #:layout c
  [is-https      : i32]
  [path-style    : i32]
  [port          : i32]
  [host          : Bytes]
  [host-hdr      : Bytes]
  [base-path     : Bytes]
  [bucket        : Bytes]
  [region        : Bytes]
  [access-key    : Bytes]
  [secret-key    : Bytes]
  [session-token : Bytes])

(define-effect (S3CreateBackendClient [key : (Ref S3ClientKey)]
                                      [out-ops : (Mut u64)]
                                      [out-ctx : (Mut u64)]) -> bool #:call)
(define-effect (S3DestroyBackendClient [ops : u64] [ctx : u64]) -> Unit #:call)
(define-effect (ReqInvokeWake [cb-fn : u64] [cb-ctx : u64] [req-id : u64] [status : i64]) -> Unit #:call)
(define-effect (TimerMonoNs) -> u64 #:call)
(define-effect (TimerSpawnThread) -> u64 #:call)
(define-effect (TimerJoinThread [th : u64]) -> Unit #:call)

;; ============================================================================
;; Part A: Refcounted Shared S3 Client Pool
;; ============================================================================

(define-struct S3SharedClient #:layout c
  [id        : u64]
  [key       : S3ClientKey]
  [inner-ops : u64]
  [inner-ctx : u64]
  [refs      : u64])

(define-static G_SHARED_CLIENTS : (OnceBox (Mutex (Vec S3SharedClient))))
(define-static G_SHARED_NEXT_ID : AtomicU64 1)

(define-fn (shared-clients-init) -> (Mutex (Vec S3SharedClient))
  (mutex-new (vec-new #:types (S3SharedClient))))

(define-fn (shared-alloc-id!) -> u64
  (let-view ([a (static-ref G_SHARED_NEXT_ID)])
    (let ([id (atomic-fetch-add! a 1 #:order relaxed)])
      (if (= id 0) (atomic-fetch-add! a 1 #:order relaxed) id))))

(define-fn (s3-client-key-eq [a : (Ref S3ClientKey)] [b : (Ref S3ClientKey)]) -> bool
  (and (= (field a is-https) (field b is-https))
       (= (field a path-style) (field b path-style))
       (= (field a port) (field b port))
       (with-view ([x a -> host]          [y b -> host])          (bytes-eq x y))
       (with-view ([x a -> host-hdr]      [y b -> host-hdr])      (bytes-eq x y))
       (with-view ([x a -> base-path]     [y b -> base-path])     (bytes-eq x y))
       (with-view ([x a -> bucket]        [y b -> bucket])        (bytes-eq x y))
       (with-view ([x a -> region]        [y b -> region])        (bytes-eq x y))
       (with-view ([x a -> access-key]    [y b -> access-key])    (bytes-eq x y))
       (with-view ([x a -> secret-key]    [y b -> secret-key])    (bytes-eq x y))
       (with-view ([x a -> session-token] [y b -> session-token]) (bytes-eq x y))))

(define-fn (shared-find-and-retain-locked! [v : (Mut (Vec S3SharedClient))]
                                           [key : (Ref S3ClientKey)]
                                           [out-ops : (Mut u64)]
                                           [out-ctx : (Mut u64)]) -> u64
  (let ([n (vec-len v)])
    (loop ([i : u64 0]) #:invariant (<= i n)
      (when (< i n)
        (var [hit-id : u64 0])
        (vec-with-mut #:types (S3SharedClient Unit) v i
          (lambda ([c : (Mut S3SharedClient)])
            (with-view ([ck c -> key])
              (when (s3-client-key-eq ck key)
                (set-field! c refs (+ (field c refs) 1))
                (set! hit-id (field c id))
                (mut-set! out-ops (field c inner-ops))
                (mut-set! out-ctx (field c inner-ctx)))))
          (void))
        (when (!= hit-id 0) (return hit-id))
        (recur (+ i 1))))
    0))

(define-fn (s3-shared-client-open! [key : S3ClientKey]
                                   [out-ops : (Mut u64)]
                                   [out-ctx : (Mut u64)]) -> u64
  #:effects (S3CreateBackendClient S3DestroyBackendClient)
  (mut-set! out-ops 0)
  (mut-set! out-ctx 0)
  (let-view ([mu (once-box-get-or-init (static-ref G_SHARED_CLIENTS) shared-clients-init)])
    (let ([hit : u64
           (let-view ([v (mutex-lock-view mu)])
             (shared-find-and-retain-locked! v key out-ops out-ctx))])
      (when (!= hit 0) (return hit)))
    (var [iops : u64 0])
    (var [ictx : u64 0])
    (unless (perform S3CreateBackendClient key iops ictx)
      (return 0))
    (var [winner-id : u64 0])
    (var [dup-destroy : bool #f])
    (let-view ([v (mutex-lock-view mu)])
      (let ([hit (shared-find-and-retain-locked! v key out-ops out-ctx)])
        (if (!= hit 0)
            (begin
              (set! winner-id hit)
              (set! dup-destroy #t))
            (let ([nid (shared-alloc-id!)])
              (vec-push! v (S3SharedClient nid key iops ictx 1))
              (mut-set! out-ops iops)
              (mut-set! out-ctx ictx)
              (set! winner-id nid)))))
    (when dup-destroy
      (perform S3DestroyBackendClient iops ictx))
    winner-id))

(define-fn (s3-shared-client-release! [client-id : u64]) -> Unit
  #:effects (S3DestroyBackendClient)
  (when (= client-id 0) (return (void)))
  (var [do-free : bool #f])
  (var [d-ops : u64 0])
  (var [d-ctx : u64 0])
  (let-view ([mu (once-box-get-or-init (static-ref G_SHARED_CLIENTS) shared-clients-init)])
    (let-view ([v (mutex-lock-view mu)])
      (let ([n (vec-len v)])
        (loop ([i : u64 0]) #:invariant (<= i n)
          (when (< i n)
            (var [matched : bool #f])
            (var [zero-now : bool #f])
            (vec-with-mut #:types (S3SharedClient Unit) v i
              (lambda ([c : (Mut S3SharedClient)])
                (when (= (field c id) client-id)
                  (set! matched #t)
                  (let ([r (field c refs)])
                    (when (> r 0) (set-field! c refs (- r 1))))
                  (when (= (field c refs) 0)
                    (set! zero-now #t)
                    (set! d-ops (field c inner-ops))
                    (set! d-ctx (field c inner-ctx)))))
              (void))
            (if matched
                (when zero-now
                  (let ([_rm (vec-swap-remove! v i)])
                    (set! do-free #t)))
                (recur (+ i 1))))))))
  (when do-free
    (perform S3DestroyBackendClient d-ops d-ctx)))

(define-fn (s3-shared-client-count) -> u64
  (once-box-with-ref #:types ((Mutex (Vec S3SharedClient)) u64) (static-ref G_SHARED_CLIENTS)
    (lambda ([mu : (Ref (Mutex (Vec S3SharedClient)))])
      (let-view ([v (mutex-lock-view mu)])
        (vec-len v)))
    0))

;; ============================================================================
;; Part B: 64-Way Sharded `ObjReq` & Waiter Registry
;; ============================================================================

(define-struct WaiterEntry #:layout c
  [cb-fn  : u64]
  [cb-ctx : u64])

(define-struct ObjReq #:layout c
  [id               : u64]
  [kind             : i32]
  [store-handle     : i64]
  [seg-id           : u64]
  [chunk-idx        : u64]
  [chunk-start-page : u64]
  [chunk-pages      : u64]
  [req-write-len    : u64]
  [put-data         : Bytes]
  [backend-done     : bool]
  [status           : i32]
  [refs             : u32]
  [blocking-waiters : u32]
  [resp-data        : Bytes]
  [resp-etag        : Bytes]
  [waiters          : (Vec WaiterEntry)])

(define-struct ReqShard #:layout c
  [mu : (Mutex (HashMap u64 ObjReq))]
  [cv : Condvar])

(define-struct ReqTable #:layout c
  [shards : (Vec ReqShard)])

(define-struct ReqCompleteInfo #:layout c
  [found         : bool]
  [kind          : i32]
  [store-handle  : i64]
  [seg-id        : u64]
  [chunk-idx     : u64]
  [chunk-pages   : u64]
  [req-write-len : u64]
  [put-data      : Bytes])

(define-static G_REQ_TABLE   : (OnceBox ReqTable))
(define-static G_NEXT_REQ_ID : AtomicU64 1)

(define-fn (req-init-table) -> ReqTable
  (let ([shards (vec-with-cap #:types (ReqShard) REQ_SHARDS)])
    (loop ([i : u64 0]) #:invariant (<= i REQ_SHARDS)
      (when (< i REQ_SHARDS)
        (vec-push! shards (ReqShard (mutex-new (hashmap-new #:types (u64 ObjReq)))
                                    (condvar-new)))
        (recur (+ i 1))))
    (ReqTable shards)))

(define-fn (s3-req-alloc-id!) -> u64
  (let-view ([a (static-ref G_NEXT_REQ_ID)])
    (let ([rid (atomic-fetch-add! a 1 #:order relaxed)])
      (if (= rid 0) (atomic-fetch-add! a 1 #:order relaxed) rid))))

(define-fn (s3-req-new [id : u64] [kind : i32] [store-handle : i64]
                       [seg-id : u64] [chunk-idx : u64]
                       [chunk-start-page : u64] [chunk-pages : u64]
                       [req-write-len : u64] [put-data : Bytes] [refs : u32]) -> ObjReq
  (ObjReq id kind store-handle seg-id chunk-idx chunk-start-page chunk-pages
          req-write-len put-data #f 0 refs 0
          (bytes-empty) (bytes-empty) (vec-new #:types (WaiterEntry))))

(define-fn (s3-req-insert! [req : ObjReq]) -> Unit
  (let ([rid (field req id)]
        [sidx (bitand (field req id) (- REQ_SHARDS 1))])
    (let-view ([tbl (once-box-get-or-init (static-ref G_REQ_TABLE) req-init-table)])
      (with-view ([shards tbl -> shards])
        (handle
          (let-view ([sh (vec-at shards sidx)])
            (with-view ([mu sh -> mu])
              (let-view ([m (mutex-lock-view mu)])
                (let ([_ins (hashmap-insert! m rid req hash-u64 eq-u64)])
                  (void)))))
          [(VecOutOfBounds) (void)])))))

(define-fn (s3-req-inc-ref! [req-id : u64]) -> bool
  (when (= req-id 0) (return #f))
  (var [ok : bool #f])
  (let-view ([tbl (once-box-get-or-init (static-ref G_REQ_TABLE) req-init-table)])
    (let ([sidx (bitand req-id (- REQ_SHARDS 1))])
      (with-view ([shards tbl -> shards])
        (vec-with-ref #:types (ReqShard Unit) shards sidx
          (lambda ([sh : (Ref ReqShard)])
            (with-view ([mu sh -> mu])
              (let-view ([m (mutex-lock-view mu)])
                (hashmap-with-mut #:types (u64 ObjReq Unit) m req-id hash-u64 eq-u64
                  (lambda ([r : (Mut ObjReq)])
                    (set-field! r refs (+ (field r refs) 1))
                    (set! ok #t))
                  (void)))))
          (void)))))
  ok)

(define-fn (req-dec-ref-and-maybe-remove-locked! [m : (Mut (HashMap u64 ObjReq))]
                                                 [req-id : u64]) -> Unit
  (var [do-rm : bool #f])
  (hashmap-with-mut #:types (u64 ObjReq Unit) m req-id hash-u64 eq-u64
    (lambda ([r : (Mut ObjReq)])
      (let ([rc (field r refs)])
        (when (> rc 0) (set-field! r refs (- rc 1))))
      (when (= (field r refs) 0)
        (set! do-rm #t)))
    (void))
  (when do-rm
    (let ([_rm (hashmap-remove! m req-id hash-u64 eq-u64)])
      (void))))

(define-fn (s3-req-release! [req-id : u64]) -> Unit
  (when (= req-id 0) (return (void)))
  (let-view ([tbl (once-box-get-or-init (static-ref G_REQ_TABLE) req-init-table)])
    (let ([sidx (bitand req-id (- REQ_SHARDS 1))])
      (with-view ([shards tbl -> shards])
        (vec-with-ref #:types (ReqShard Unit) shards sidx
          (lambda ([sh : (Ref ReqShard)])
            (with-view ([mu sh -> mu])
              (let-view ([m (mutex-lock-view mu)])
                (req-dec-ref-and-maybe-remove-locked! m req-id))))
          (void))))))

(define-fn (req-wake-waiters! [waiters : (Ref (Vec WaiterEntry))] [req-id : u64] [st : i64]) -> Unit
  #:effects (ReqInvokeWake)
  (let ([n (vec-len waiters)])
    (loop ([i : u64 0]) #:invariant (<= i n)
      (when (< i n)
        (var [fn-ptr : u64 0])
        (var [ctx-ptr : u64 0])
        (vec-with-ref #:types (WaiterEntry Unit) waiters i
          (lambda ([w : (Ref WaiterEntry)])
            (set! fn-ptr (field w cb-fn))
            (set! ctx-ptr (field w cb-ctx)))
          (void))
        (when (!= fn-ptr 0)
          (perform ReqInvokeWake fn-ptr ctx-ptr req-id st))
        (recur (+ i 1))))))

(define-fn (s3-req-register-waiter! [req-id : u64] [cb-fn : u64] [cb-ctx : u64]) -> Unit
  #:effects (ReqInvokeWake)
  (when (= cb-fn 0) (return (void)))
  (when (= req-id 0)
    (perform ReqInvokeWake cb-fn cb-ctx req-id (sext i64 S3_OBJ_ERR))
    (return (void)))
  (var [ready : bool #f])
  (var [st : i64 (sext i64 S3_OBJ_ERR)])
  (let-view ([tbl (once-box-get-or-init (static-ref G_REQ_TABLE) req-init-table)])
    (let ([sidx (bitand req-id (- REQ_SHARDS 1))])
      (with-view ([shards tbl -> shards])
        (vec-with-ref #:types (ReqShard Unit) shards sidx
          (lambda ([sh : (Ref ReqShard)])
            (with-view ([mu sh -> mu])
              (let-view ([m (mutex-lock-view mu)])
                (var [found : bool #f])
                (hashmap-with-mut #:types (u64 ObjReq Unit) m req-id hash-u64 eq-u64
                  (lambda ([r : (Mut ObjReq)])
                    (set! found #t)
                    (if (field r backend-done)
                        (begin
                          (set! ready #t)
                          (set! st (sext i64 (field r status))))
                        (with-view #:mut ([ws r -> waiters])
                          (vec-push! ws (WaiterEntry cb-fn cb-ctx)))))
                  (void))
                (unless found
                  (set! ready #t)
                  (set! st (sext i64 S3_OBJ_ERR))))))
          (void)))))
  (when ready
    (perform ReqInvokeWake cb-fn cb-ctx req-id st)))

(define-fn (req-wait-until-done-locked! [m : (Mut (HashMap u64 ObjReq))]
                                        [cv : (Ref Condvar)]
                                        [tok : (Mut MutexLockToken)]
                                        [req-id : u64]
                                        [bump-ref : bool]) -> bool
  (var [found : bool #f])
  (var [done : bool #f])
  (hashmap-with-mut #:types (u64 ObjReq Unit) m req-id hash-u64 eq-u64
    (lambda ([r : (Mut ObjReq)])
      (set! found #t)
      (set! done (field r backend-done))
      (when (not done)
        (when bump-ref (set-field! r refs (+ (field r refs) 1)))
        (set-field! r blocking-waiters (+ (field r blocking-waiters) 1))))
    (void))
  (unless found (return #f))
  (when done (return #t))
  (loop ()
    (let ([is-done : bool
           (hashmap-with-ref #:types (u64 ObjReq bool) m req-id hash-u64 eq-u64
             (lambda ([r : (Ref ObjReq)]) (field r backend-done))
             #t)])
      (unless is-done
        (condvar-wait! cv tok m)
        (recur))))
  (hashmap-with-mut #:types (u64 ObjReq Unit) m req-id hash-u64 eq-u64
    (lambda ([r : (Mut ObjReq)])
      (let ([bw (field r blocking-waiters)])
        (when (> bw 0) (set-field! r blocking-waiters (- bw 1))))
      (when bump-ref
        (let ([rc (field r refs)])
          (when (> rc 0) (set-field! r refs (- rc 1))))))
    (void))
  #t)

(define-fn (s3-req-wait-blocking! [req-id : u64]) -> i64
  (when (= req-id 0) (return (sext i64 S3_OBJ_OK)))
  (var [st : i64 (sext i64 S3_OBJ_ERR)])
  (let-view ([tbl (once-box-get-or-init (static-ref G_REQ_TABLE) req-init-table)])
    (let ([sidx (bitand req-id (- REQ_SHARDS 1))])
      (with-view ([shards tbl -> shards])
        (vec-with-ref #:types (ReqShard Unit) shards sidx
          (lambda ([sh : (Ref ReqShard)])
            (with-view ([mu sh -> mu] [cv sh -> cv])
              (let-view ([(m tok) (mutex-lock-cond-view mu)])
                (when (req-wait-until-done-locked! m cv tok req-id #t)
                  (var [do-rm : bool #f])
                  (hashmap-with-ref #:types (u64 ObjReq Unit) m req-id hash-u64 eq-u64
                    (lambda ([r : (Ref ObjReq)])
                      (set! st (sext i64 (field r status)))
                      (when (= (field r refs) 0) (set! do-rm #t)))
                    (void))
                  (when do-rm
                    (let ([_rm (hashmap-remove! m req-id hash-u64 eq-u64)])
                      (void)))))))
          (void)))))
  st)

(define-fn (s3-req-is-ready [req-id : u64]) -> i32
  (when (= req-id 0) (return 1))
  (var [ready : i32 1])
  (let-view ([tbl (once-box-get-or-init (static-ref G_REQ_TABLE) req-init-table)])
    (let ([sidx (bitand req-id (- REQ_SHARDS 1))])
      (with-view ([shards tbl -> shards])
        (vec-with-ref #:types (ReqShard Unit) shards sidx
          (lambda ([sh : (Ref ReqShard)])
            (with-view ([mu sh -> mu])
              (let-view ([m (mutex-lock-view mu)])
                (set! ready
                  (hashmap-with-ref #:types (u64 ObjReq i32) m req-id hash-u64 eq-u64
                    (lambda ([r : (Ref ObjReq)]) (if (field r backend-done) 1 0))
                    1)))))
          (void)))))
  ready)

(define-fn (s3-req-peek-len! [req-id : u64]) -> i64
  (when (= req-id 0) (return (sext i64 S3_OBJ_ERR)))
  (var [ret : i64 (sext i64 S3_OBJ_ERR)])
  (let-view ([tbl (once-box-get-or-init (static-ref G_REQ_TABLE) req-init-table)])
    (let ([sidx (bitand req-id (- REQ_SHARDS 1))])
      (with-view ([shards tbl -> shards])
        (vec-with-ref #:types (ReqShard Unit) shards sidx
          (lambda ([sh : (Ref ReqShard)])
            (with-view ([mu sh -> mu] [cv sh -> cv])
              (let-view ([(m tok) (mutex-lock-cond-view mu)])
                (when (req-wait-until-done-locked! m cv tok req-id #f)
                  (hashmap-with-ref #:types (u64 ObjReq Unit) m req-id hash-u64 eq-u64
                    (lambda ([r : (Ref ObjReq)])
                      (if (= (field r status) S3_OBJ_OK)
                          (with-view ([d r -> resp-data])
                            (set! ret (zext i64 (bytes-len d))))
                          (set! ret (sext i64 (field r status)))))
                    (void))))))
          (void)))))
  ret)

(define-fn (s3-req-barrier-create! [kind : i32]) -> u64
  (let* ([rid (s3-req-alloc-id!)]
         [req (s3-req-new rid kind 0 0 0 0 0 0 (bytes-empty) 2)])
    (s3-req-insert! req)
    rid))

(define-fn (s3-req-barrier-complete! [req-id : u64] [status : i64]) -> Unit
  #:effects (ReqInvokeWake)
  (when (= req-id 0) (return (void)))
  (var [waiters : (Vec WaiterEntry) (vec-new #:types (WaiterEntry))])
  (var [need-wake : bool #f])
  (let-view ([tbl (once-box-get-or-init (static-ref G_REQ_TABLE) req-init-table)])
    (let ([sidx (bitand req-id (- REQ_SHARDS 1))])
      (with-view ([shards tbl -> shards])
        (vec-with-ref #:types (ReqShard Unit) shards sidx
          (lambda ([sh : (Ref ReqShard)])
            (with-view ([mu sh -> mu] [cv sh -> cv])
              (var [do-bcast : bool #f])
              (let-view ([m (mutex-lock-view mu)])
                (var [do-rm : bool #f])
                (hashmap-with-mut #:types (u64 ObjReq Unit) m req-id hash-u64 eq-u64
                  (lambda ([r : (Mut ObjReq)])
                    (unless (field r backend-done)
                      (set-field! r status (trunc i32 status))
                      (set-field! r backend-done #t)
                      (with-view #:mut ([ws r -> waiters])
                        (swap! waiters ws))
                      (set! need-wake #t)
                      (when (> (field r blocking-waiters) 0)
                        (set! do-bcast #t))
                      (let ([rc (field r refs)])
                        (when (> rc 0) (set-field! r refs (- rc 1))))
                      (when (= (field r refs) 0)
                        (set! do-rm #t))))
                  (void))
                (when do-rm
                  (let ([_rm (hashmap-remove! m req-id hash-u64 eq-u64)])
                    (void))))
              (when do-bcast
                (condvar-broadcast! cv))))
          (void)))))
  (when need-wake
    (req-wake-waiters! waiters req-id status)))

;; Extract store/chunk metadata and move `put-data` out of `ObjReq` before
;; warming disk/ring caches outside shard locks.
(define-fn (s3-req-begin-complete! [req-id : u64]) -> ReqCompleteInfo
  (var [info : ReqCompleteInfo (ReqCompleteInfo #f 0 0 0 0 0 0 (bytes-empty))])
  (when (= req-id 0) (return info))
  (let-view ([tbl (once-box-get-or-init (static-ref G_REQ_TABLE) req-init-table)])
    (let ([sidx (bitand req-id (- REQ_SHARDS 1))])
      (with-view ([shards tbl -> shards])
        (vec-with-ref #:types (ReqShard Unit) shards sidx
          (lambda ([sh : (Ref ReqShard)])
            (with-view ([mu sh -> mu])
              (let-view ([m (mutex-lock-view mu)])
                (hashmap-with-mut #:types (u64 ObjReq Unit) m req-id hash-u64 eq-u64
                  (lambda ([r : (Mut ObjReq)])
                    (var [pd : Bytes (bytes-empty)])
                    (with-view #:mut ([rpd r -> put-data])
                      (swap! pd rpd))
                    (set! info (ReqCompleteInfo
                                 #t
                                 (field r kind)
                                 (field r store-handle)
                                 (field r seg-id)
                                 (field r chunk-idx)
                                 (field r chunk-pages)
                                 (field r req-write-len)
                                 pd)))
                  (void)))))
          (void)))))
  info)

(define-fn (s3-req-publish-complete! [req-id : u64] [status : i32]
                                     [resp-data : Bytes] [resp-etag : Bytes]) -> Unit
  #:effects (ReqInvokeWake)
  (when (= req-id 0) (return (void)))
  (var [rd : Bytes resp-data])
  (var [re : Bytes resp-etag])
  (var [waiters : (Vec WaiterEntry) (vec-new #:types (WaiterEntry))])
  (var [need-wake : bool #f])
  (let-view ([tbl (once-box-get-or-init (static-ref G_REQ_TABLE) req-init-table)])
    (let ([sidx (bitand req-id (- REQ_SHARDS 1))])
      (with-view ([shards tbl -> shards])
        (vec-with-ref #:types (ReqShard Unit) shards sidx
          (lambda ([sh : (Ref ReqShard)])
            (with-view ([mu sh -> mu] [cv sh -> cv])
              (var [do-bcast : bool #f])
              (let-view ([m (mutex-lock-view mu)])
                (var [do-rm : bool #f])
                (hashmap-with-mut #:types (u64 ObjReq Unit) m req-id hash-u64 eq-u64
                  (lambda ([r : (Mut ObjReq)])
                    (with-view #:mut ([rrd r -> resp-data] [rre r -> resp-etag])
                      (swap! rd rrd)
                      (swap! re rre))
                    (set-field! r status status)
                    (set-field! r backend-done #t)
                    (with-view #:mut ([ws r -> waiters])
                      (swap! waiters ws))
                    (set! need-wake #t)
                    (when (> (field r blocking-waiters) 0)
                      (set! do-bcast #t))
                    (let ([rc (field r refs)])
                      (when (> rc 0) (set-field! r refs (- rc 1))))
                    (when (= (field r refs) 0)
                      (set! do-rm #t)))
                  (void))
                (when do-rm
                  (let ([_rm (hashmap-remove! m req-id hash-u64 eq-u64)])
                    (void))))
              (when do-bcast
                (condvar-broadcast! cv))))
          (void)))))
  (when need-wake
    (req-wake-waiters! waiters req-id (sext i64 status))))

;; ============================================================================
;; Page Extraction & Finish Operations
;; ============================================================================

(define-fn (s3-req-extract-page! [chunk : (Ref (Slice u8 clen))] [clen : u64]
                                 [chunk-start-page : u64] [page-idx : u64]
                                 [out-buf : (Mut (Slice u8 ocap))] [ocap : u64]) -> i64
  (when (< page-idx chunk-start-page)
    (return (sext i64 S3_OBJ_ERR)))
  (let* ([rel-pages (- page-idx chunk-start-page)]
         [want (if (< ocap OBJ_PAGE_SIZE) ocap OBJ_PAGE_SIZE)])
    (when (> rel-pages (/ #xFFFFFFFFFFFFFFFF OBJ_PAGE_SIZE))
      (when (> want 0) (slice-fill! out-buf 0 want 0))
      (return 0))
    (let ([rel-off (* rel-pages OBJ_PAGE_SIZE)])
      (when (>= rel-off clen)
        (when (> want 0) (slice-fill! out-buf 0 want 0))
        (return 0))
      (let* ([avail (- clen rel-off)]
             [to-copy (if (< avail want) avail want)])
        (when (> to-copy 0)
          (slice-copy! out-buf 0 chunk rel-off to-copy))
        (when (< to-copy want)
          (slice-fill! out-buf to-copy (- want to-copy) 0))
        (zext i64 to-copy)))))

(define-fn (s3-req-finish-op! [req-id : u64]) -> i32
  (when (= req-id 0) (return S3_OBJ_ERR))
  (var [st : i32 S3_OBJ_ERR])
  (let-view ([tbl (once-box-get-or-init (static-ref G_REQ_TABLE) req-init-table)])
    (let ([sidx (bitand req-id (- REQ_SHARDS 1))])
      (with-view ([shards tbl -> shards])
        (vec-with-ref #:types (ReqShard Unit) shards sidx
          (lambda ([sh : (Ref ReqShard)])
            (with-view ([mu sh -> mu] [cv sh -> cv])
              (let-view ([(m tok) (mutex-lock-cond-view mu)])
                (when (req-wait-until-done-locked! m cv tok req-id #f)
                  (hashmap-with-ref #:types (u64 ObjReq Unit) m req-id hash-u64 eq-u64
                    (lambda ([r : (Ref ObjReq)])
                      (set! st (field r status)))
                    (void))
                  (req-dec-ref-and-maybe-remove-locked! m req-id)))))
          (void)))))
  st)

(define-fn (s3-req-copy-window! [req-id : u64] [start-page : u64] [max-pages : u64]
                                [out-buf : (Mut (Slice u8 ocap))] [ocap : u64]) -> i64
  (when (= req-id 0) (return (sext i64 S3_OBJ_ERR)))
  (var [ret : i64 (sext i64 S3_OBJ_ERR)])
  (let-view ([tbl (once-box-get-or-init (static-ref G_REQ_TABLE) req-init-table)])
    (let ([sidx (bitand req-id (- REQ_SHARDS 1))])
      (with-view ([shards tbl -> shards])
        (vec-with-ref #:types (ReqShard Unit) shards sidx
          (lambda ([sh : (Ref ReqShard)])
            (with-view ([mu sh -> mu] [cv sh -> cv])
              (let-view ([(m tok) (mutex-lock-cond-view mu)])
                (when (req-wait-until-done-locked! m cv tok req-id #t)
                  (hashmap-with-ref #:types (u64 ObjReq Unit) m req-id hash-u64 eq-u64
                    (lambda ([r : (Ref ObjReq)])
                      (if (!= (field r status) S3_OBJ_OK)
                          (set! ret (sext i64 (field r status)))
                          (let ([csp (field r chunk-start-page)]
                                [cp  (field r chunk-pages)])
                            (if (or (< start-page csp) (>= (- start-page csp) cp))
                                (set! ret 0)
                                (let* ([rel-start (- start-page csp)]
                                       [chunk-rem (- cp rel-start)])
                                  (if (> rel-start (/ #xFFFFFFFFFFFFFFFF OBJ_PAGE_SIZE))
                                      (set! ret 0)
                                      (let ([rel-off (* rel-start OBJ_PAGE_SIZE)])
                                        (with-view ([d r -> resp-data])
                                          (let-view ([(ds dl) (bytes-slice d)])
                                            (if (>= rel-off dl)
                                                (set! ret 0)
                                                (let* ([avail-pages (/ (- dl rel-off) OBJ_PAGE_SIZE)]
                                                       [cap-pages   (/ ocap OBJ_PAGE_SIZE)]
                                                       [n1 (if (< avail-pages max-pages) avail-pages max-pages)]
                                                       [n2 (if (< chunk-rem n1) chunk-rem n1)]
                                                       [np (if (< cap-pages n2) cap-pages n2)]
                                                       [copy-bytes (* np OBJ_PAGE_SIZE)])
                                                  (when (and (> copy-bytes 0)
                                                             (<= copy-bytes ocap)
                                                             (<= copy-bytes (- dl rel-off)))
                                                    (slice-copy! out-buf 0 ds rel-off copy-bytes))
                                                  (set! ret (zext i64 copy-bytes)))))))))))))
                    (void))))))
          (void)))))
  ret)

(define-fn (s3-req-finish-read-page! [req-id : u64] [page-idx : u64]
                                     [out-buf : (Mut (Slice u8 ocap))] [ocap : u64]) -> i64
  (when (= req-id 0) (return (sext i64 S3_OBJ_ERR)))
  (var [ret : i64 (sext i64 S3_OBJ_ERR)])
  (let-view ([tbl (once-box-get-or-init (static-ref G_REQ_TABLE) req-init-table)])
    (let ([sidx (bitand req-id (- REQ_SHARDS 1))])
      (with-view ([shards tbl -> shards])
        (vec-with-ref #:types (ReqShard Unit) shards sidx
          (lambda ([sh : (Ref ReqShard)])
            (with-view ([mu sh -> mu] [cv sh -> cv])
              (let-view ([(m tok) (mutex-lock-cond-view mu)])
                (when (req-wait-until-done-locked! m cv tok req-id #f)
                  (hashmap-with-ref #:types (u64 ObjReq Unit) m req-id hash-u64 eq-u64
                    (lambda ([r : (Ref ObjReq)])
                      (if (!= (field r status) S3_OBJ_OK)
                          (set! ret (sext i64 (field r status)))
                          (with-view ([d r -> resp-data])
                            (let-view ([(ds dl) (bytes-slice d)])
                              (set! ret (s3-req-extract-page! ds dl (field r chunk-start-page)
                                                              page-idx out-buf ocap))))))
                    (void))
                  (req-dec-ref-and-maybe-remove-locked! m req-id)))))
          (void)))))
  ret)

(define-fn (s3-req-finish-get-head! [req-id : u64]
                                    [out-data : (Mut (Slice u8 dcap))] [dcap : u64]
                                    [out-etag : (Mut (Slice u8 ecap))] [ecap : u64]
                                    [out-etag-len : (Mut u64)]) -> i64
  (mut-set! out-etag-len 0)
  (when (= req-id 0) (return (sext i64 S3_OBJ_ERR)))
  (var [ret : i64 (sext i64 S3_OBJ_ERR)])
  (let-view ([tbl (once-box-get-or-init (static-ref G_REQ_TABLE) req-init-table)])
    (let ([sidx (bitand req-id (- REQ_SHARDS 1))])
      (with-view ([shards tbl -> shards])
        (vec-with-ref #:types (ReqShard Unit) shards sidx
          (lambda ([sh : (Ref ReqShard)])
            (with-view ([mu sh -> mu] [cv sh -> cv])
              (let-view ([(m tok) (mutex-lock-cond-view mu)])
                (when (req-wait-until-done-locked! m cv tok req-id #f)
                  (hashmap-with-ref #:types (u64 ObjReq Unit) m req-id hash-u64 eq-u64
                    (lambda ([r : (Ref ObjReq)])
                      (if (!= (field r status) S3_OBJ_OK)
                          (set! ret (sext i64 (field r status)))
                          (with-view ([d r -> resp-data] [e r -> resp-etag])
                            (let-view ([(ds dl) (bytes-slice d)]
                                       [(es el) (bytes-slice e)])
                              (if (> dl dcap)
                                  (set! ret (sext i64 S3_OBJ_ERR))
                                  (begin
                                    (when (> dl 0)
                                      (slice-copy! out-data 0 ds 0 dl))
                                    (let ([ecopy (if (> el ecap) ecap el)])
                                      (when (> ecopy 0)
                                        (slice-copy! out-etag 0 es 0 ecopy))
                                      (when (< ecopy ecap)
                                        (slice-set! out-etag ecopy 0))
                                      (mut-set! out-etag-len ecopy))
                                    (set! ret (zext i64 dl))))))))
                    (void))
                  (req-dec-ref-and-maybe-remove-locked! m req-id)))))
          (void)))))
  ret)

(define-fn (s3-req-finish-cas-head! [req-id : u64]
                                    [out-etag : (Mut (Slice u8 ecap))] [ecap : u64]) -> i64
  (when (= req-id 0) (return (sext i64 S3_OBJ_ERR)))
  (var [ret : i64 (sext i64 S3_OBJ_ERR)])
  (let-view ([tbl (once-box-get-or-init (static-ref G_REQ_TABLE) req-init-table)])
    (let ([sidx (bitand req-id (- REQ_SHARDS 1))])
      (with-view ([shards tbl -> shards])
        (vec-with-ref #:types (ReqShard Unit) shards sidx
          (lambda ([sh : (Ref ReqShard)])
            (with-view ([mu sh -> mu] [cv sh -> cv])
              (let-view ([(m tok) (mutex-lock-cond-view mu)])
                (when (req-wait-until-done-locked! m cv tok req-id #f)
                  (hashmap-with-ref #:types (u64 ObjReq Unit) m req-id hash-u64 eq-u64
                    (lambda ([r : (Ref ObjReq)])
                      (if (!= (field r status) S3_OBJ_OK)
                          (set! ret (sext i64 (field r status)))
                          (with-view ([e r -> resp-etag])
                            (let-view ([(es el) (bytes-slice e)])
                              (let ([ecopy (if (> el ecap) ecap el)])
                                (when (> ecopy 0)
                                  (slice-copy! out-etag 0 es 0 ecopy))
                                (when (< ecopy ecap)
                                  (slice-set! out-etag ecopy 0))
                                (set! ret (zext i64 ecopy)))))))
                    (void))
                  (req-dec-ref-and-maybe-remove-locked! m req-id)))))
          (void)))))
  ret)

;; ============================================================================
;; Part C: Lazy-Started Async Monotonic Timer Min-Heap
;; ============================================================================

(define-struct TimerEntry #:layout c
  [deadline-ns : u64]
  [seq         : u64]
  [req-id      : u64])

(define-struct TimerInner #:layout c
  [started       : bool]
  [thread-handle : u64]
  [stop          : bool]
  [next-seq      : u64]
  [heap          : (Vec TimerEntry)])

(define-struct TimerBox #:layout c
  [mu : (Mutex TimerInner)]
  [cv : Condvar])

(define-static G_TIMER : (OnceBox TimerBox))

(define-fn (timer-init-box) -> TimerBox
  (TimerBox (mutex-new (TimerInner #f 0 #f 0 (vec-new #:types (TimerEntry))))
            (condvar-new)))

(define-fn (timer-less-at [heap : (Ref (Vec TimerEntry))] [i : u64] [j : u64]) -> bool
  (let ([di (vec-with-ref #:types (TimerEntry u64) heap i
              (lambda ([a : (Ref TimerEntry)]) (field a deadline-ns)) 0)]
        [dj (vec-with-ref #:types (TimerEntry u64) heap j
              (lambda ([b : (Ref TimerEntry)]) (field b deadline-ns)) 0)])
    (if (!= di dj)
        (< di dj)
        (let ([si (vec-with-ref #:types (TimerEntry u64) heap i
                    (lambda ([a : (Ref TimerEntry)]) (field a seq)) 0)]
              [sj (vec-with-ref #:types (TimerEntry u64) heap j
                    (lambda ([b : (Ref TimerEntry)]) (field b seq)) 0)])
          (< si sj)))))

(define-fn (timer-peek-deadline [heap : (Ref (Vec TimerEntry))]) -> u64
  (vec-with-ref #:types (TimerEntry u64) heap 0
    (lambda ([a : (Ref TimerEntry)]) (field a deadline-ns))
    #xFFFFFFFFFFFFFFFF))

(define-fn (timer-heap-push! [heap : (Mut (Vec TimerEntry))] [e : TimerEntry]) -> Unit
  (vec-push! heap e)
  (let ([n (vec-len heap)])
    (when (> n 1)
      (loop ([idx : u64 (- n 1)]) #:invariant (< idx n)
        (when (> idx 0)
          (let ([parent (shr (- idx 1) 1)])
            (when (timer-less-at heap idx parent)
              (vec-swap! heap idx parent)
              (recur parent))))))))

(define-fn (timer-heap-pop! [heap : (Mut (Vec TimerEntry))]) -> (VecOpt TimerEntry)
  (let ([n (vec-len heap)])
    (when (= n 0) (return (VecNone #:types (TimerEntry))))
    (when (> n 1)
      (vec-swap! heap 0 (- n 1)))
    (let ([top (vec-pop! heap)]
          [rem (vec-len heap)])
      (when (> rem 1)
        (let ([half (shr rem 1)])
          (loop ([idx : u64 0]) #:invariant (< idx rem)
            (when (< idx half)
              (let* ([left (+ (* idx 2) 1)]
                     [right (+ left 1)]
                     [s1 (if (and (< left rem) (timer-less-at heap left idx)) left idx)]
                     [smallest (if (and (< right rem) (timer-less-at heap right s1)) right s1)])
                (when (!= smallest idx)
                  (vec-swap! heap idx smallest)
                  (recur smallest)))))))
      top)))

(define-fn (s3-timer-create! [delay-ms : u64]) -> u64
  #:effects (ReqInvokeWake TimerMonoNs TimerSpawnThread)
  (let ([req-id (s3-req-barrier-create! REQ_TIMER)])
    (when (= req-id 0) (return 0))
    (when (= delay-ms 0)
      (s3-req-barrier-complete! req-id (sext i64 S3_OBJ_OK))
      (return req-id))
    (let* ([now (perform TimerMonoNs)]
           [max-ms (/ (- #xFFFFFFFFFFFFFFFF now) 1000000)]
           [delay-ns (if (> delay-ms max-ms) (- #xFFFFFFFFFFFFFFFF now) (* delay-ms 1000000))]
           [deadline-ns (+ now delay-ns)])
      (var [need-signal : bool #f])
      (var [complete-now : bool #f])
      (var [complete-st : i64 (sext i64 S3_OBJ_OK)])
      (let-view ([tb (once-box-get-or-init (static-ref G_TIMER) timer-init-box)])
        (with-view ([mu tb -> mu] [cv tb -> cv])
          (let-view ([st (mutex-lock-view mu)])
            (if (field st stop)
                (begin
                  (set! complete-now #t)
                  (set! complete-st (sext i64 S3_OBJ_OK)))
                (begin
                  (var [ok : bool #t])
                  (unless (field st started)
                    (let ([th (perform TimerSpawnThread)])
                      (if (= th 0)
                          (set! ok #f)
                          (begin
                            (set-field! st thread-handle th)
                            (set-field! st started #t)))))
                  (if (not ok)
                      (begin
                        (set! complete-now #t)
                        (set! complete-st (sext i64 S3_OBJ_ERR)))
                      (let* ([seq (+ (field st next-seq) 1)]
                             [was-empty (with-view ([h st -> heap]) (= (vec-len h) 0))]
                             [prev-earliest (with-view ([h st -> heap])
                                              (if (= (vec-len h) 0)
                                                  #xFFFFFFFFFFFFFFFF
                                                  (timer-peek-deadline h)))])
                        (set-field! st next-seq seq)
                        (with-view #:mut ([h st -> heap])
                          (timer-heap-push! h (TimerEntry deadline-ns seq req-id)))
                        (when (or was-empty (< deadline-ns prev-earliest))
                          (set! need-signal #t)))))))
          (when need-signal
            (condvar-signal! cv))))
      (when complete-now
        (s3-req-barrier-complete! req-id complete-st))
      req-id)))

(define-fn (s3-timer-loop!) -> Unit
  #:effects (ReqInvokeWake TimerMonoNs)
  (let-view ([tb (once-box-get-or-init (static-ref G_TIMER) timer-init-box)])
    (with-view ([mu tb -> mu] [cv tb -> cv])
      (loop ()
        (var [done : bool #f])
        (var [due : (Vec u64) (vec-new #:types (u64))])
        (let-view ([(st tok) (mutex-lock-cond-view mu)])
          (loop ()
            (cond
              [(field st stop) (set! done #t)]
              [(= (with-view ([h st -> heap]) (vec-len h)) 0)
               (condvar-wait! cv tok st)
               (recur)]
              [else
               (let* ([now (perform TimerMonoNs)]
                      [earliest (with-view ([h st -> heap]) (timer-peek-deadline h))])
                 (if (> earliest now)
                     (let* ([diff (- earliest now)]
                            [capped (if (> diff TIMER_MAX_SLEEP) TIMER_MAX_SLEEP diff)]
                            [_w (condvar-timedwait-ns! cv tok st capped)])
                       (recur))
                     (loop ()
                       (let ([is-due (with-view ([h st -> heap])
                                       (and (> (vec-len h) 0)
                                            (<= (timer-peek-deadline h) now)))])
                         (when is-due
                           (match (with-view #:mut ([h st -> heap]) (timer-heap-pop! h))
                             [(VecSome e)
                              (vec-push! due (field e req-id))
                              (recur)]
                             [(VecNone) (void)]))))))])))
        (when done (return (void)))
        (let ([n (vec-len due)])
          (loop ([i : u64 0]) #:invariant (<= i n)
            (when (< i n)
              (let ([rid (vec-with-ref #:types (u64 u64) due i
                           (lambda ([r : (Ref u64)]) (deref r)) 0)])
                (s3-req-barrier-complete! rid (sext i64 S3_OBJ_OK)))
              (recur (+ i 1)))))
        (recur)))))

(define-fn (s3-timer-shutdown!) -> Unit
  #:effects (ReqInvokeWake TimerJoinThread)
  (var [th : u64 0])
  (var [rem : (Vec u64) (vec-new #:types (u64))])
  (let ([_ok (once-box-with-ref #:types (TimerBox bool) (static-ref G_TIMER)
               (lambda ([tb : (Ref TimerBox)])
                 (with-view ([mu tb -> mu] [cv tb -> cv])
                   (let-view ([st (mutex-lock-view mu)])
                     (set-field! st stop #t)
                     (when (field st started)
                       (set! th (field st thread-handle))
                       (set-field! st thread-handle 0)
                       (set-field! st started #f)))
                   (condvar-broadcast! cv))
                 #t)
               #f)])
    (when (!= th 0)
      (perform TimerJoinThread th))
    (let ([_ok2 (once-box-with-ref #:types (TimerBox bool) (static-ref G_TIMER)
                  (lambda ([tb : (Ref TimerBox)])
                    (with-view ([mu tb -> mu])
                      (let-view ([st (mutex-lock-view mu)])
                        (with-view #:mut ([h st -> heap])
                          (let ([n (vec-len h)])
                            (loop ([i : u64 0]) #:invariant (<= i n)
                              (when (< i n)
                                (vec-push! rem (vec-with-ref #:types (TimerEntry u64) h i
                                                 (lambda ([e : (Ref TimerEntry)]) (field e req-id)) 0))
                                (recur (+ i 1)))))
                          (vec-clear! h))))
                    #t)
                  #f)])
      (let ([n (vec-len rem)])
        (loop ([i : u64 0]) #:invariant (<= i n)
          (when (< i n)
            (let ([rid (vec-with-ref #:types (u64 u64) rem i
                         (lambda ([r : (Ref u64)]) (deref r)) 0)])
              (s3-req-barrier-complete! rid (sext i64 S3_OBJ_OK)))
            (recur (+ i 1))))))))
