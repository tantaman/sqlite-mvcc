#lang bedrock

;; Cooperative Per-Thread Worker & Stackful Async Fiber Scheduler
;; (`sqlite/sql-worker.rkt`).
;;
;; Migrated from `sqlite/engine/worker.brk` (`db_worker_*`, `db_step*`, `db_reset`,
;; `db_finalize`, `db_bind_*`, `db_column_*`). Dogfoods Bedrock's Wave 0 stdlib:
;;   - `bedrock/std/sync` (`Mutex`, `Condvar`, `MutexLockToken`) — replaces raw
;;     `pthread_mutex_t`/`pthread_cond_t` and deletes `sqlite_cond_timedwait_ms`
;;   - `bedrock/std/fiber` (`Fiber`, `fiber-new`, `fiber-reset!`, `fiber-resume!`) —
;;     replaces raw `bedrock_fiber_*` pointer arrays with RAII `(Vec Fiber)`
;;   - Nullable `(CFn ...)` (`cfn-null`, `cfn-null?`, `cfn-ref`, `cfn-call`)

(require (for-syntax racket/base)
         bedrock/unsafe
         bedrock/std/vec
         bedrock/std/sync
         bedrock/std/fiber
         bedrock/std/once
         "../storage/time-slice.rkt"
         "rt-ffi.rkt"
         (only-in "rt-shared-db.rkt" rt-registry-shutdown!)
         "rt-stmt.rkt")

(provide SqlWorker
         SqlWorkerStmt
         sql-worker-create
         sql-worker-create-async
         sql-worker-set-time-slice!
         sql-worker-set-wake-cb!
         sql-worker-destroy!
         sql-runtime-shutdown!
         sql-worker-tick!
         sql-worker-run!
         sql-worker-yield-count
         sql-worker-poll!
         sql-worker-next-ready!
         sql-worker-wait-count
         sql-worker-ready-count
         sql-worker-io-wait-count
         sql-worker-run-yield-vdbe!
         sql-wstmt-new
         sql-wstmt-bind-null
         sql-wstmt-bind-int64
         sql-wstmt-bind-double
         sql-wstmt-bind-text
         sql-wstmt-bind-blob
         sql-wstmt-bind-bool
         sql-wstmt-bind-uuid
         sql-wstmt-bind-json
         sql-wstmt-bind-array-json
         sql-wstmt-step!
         sql-wstmt-step-blocking!
         sql-wstmt-reset!
         sql-wstmt-finalize!
         sql-wstmt-column-count
         sql-wstmt-column-name
         sql-wstmt-column-type
         sql-wstmt-column-subtype
         sql-wstmt-column-bool
         sql-wstmt-column-uuid
         sql-wstmt-column-int64
         sql-wstmt-column-double
         sql-wstmt-column-text
         sql-wstmt-column-blob
         sql-wstmt-column-bytes
         sql-wstmt-column-text-span)

;; ============================================================================
;; Status Constants & External Runtime / Engine Hooks
;; ============================================================================

(define-const W_SQLITE_OK            : i32 0)
(define-const W_SQLITE_MISUSE        : i32 21)
(define-const W_SQLITE_ROW           : i32 100)
(define-const W_SQLITE_BUSY_SNAPSHOT : i32 517)
(define-const W_SQLITE_NULL          : i32 5)

(define-const W_DB_OK                : i32 0)
(define-const W_DB_MISUSE            : i32 21)
(define-const W_DB_ROW               : i32 100)
(define-const W_DB_YIELD             : i32 102)
(define-const W_DB_CONFLICT          : i32 103)
(define-const W_DB_WAIT_IO           : i32 104)

;; C runtime / s3_store async waiter & yield hook imports
(import-c (bedrock_set_yield_hook [cb : (CFn ((Ptr u8)) -> Unit)] [ctx : (Ptr u8)]) -> Unit)
(import-c (sqlite_obj_register_waiter [req-id : u64]
                                      [cb : (CFn ((Ptr u8) u64 i64) -> Unit)]
                                      [ctx : (Ptr u8)]) -> Unit)
(import-c (sqlite_obj_wait_blocking [req-id : u64]) -> i64)
(import-c (sqlite_obj_req_is_ready [req-id : u64]) -> i32)
(import-c (bedrock_set_wait_hook [cb : (CFn (u64 (Ptr u8)) -> i64)] [ctx : (Ptr u8)]) -> Unit)

;; ============================================================================
;; Data Structures (`SqlWorker` + `SqlWorkerStmt`)
;; ============================================================================

;; Wake-list & host callback state guarded by `SqlWorker.wake-mu`.
(define-struct WorkerWakeState
  [head   : (Ptr SqlWorkerStmt)]
  [tail   : (Ptr SqlWorkerStmt)]
  [cb     : (CFn ((Ptr u8)) -> Unit)]
  [cb-ctx : (Ptr u8)])

(define-struct SqlWorker #:layout c
  [yield-quantum     : u32]
  [yield-count       : u64]
  [ticks-executed    : u64]
  [q-head            : (Ptr SqlWorkerStmt)]
  [q-tail            : (Ptr SqlWorkerStmt)]
  [async-io          : bool]
  [fiber-stack-bytes : u64]
  [wake-mu           : (Mutex WorkerWakeState)]
  [wake-cv           : Condvar]
  [wait-count        : u64]
  [ready-count       : u64]
  [io-waits          : u64]
  [fiber-pool        : (Vec Fiber)]
  [time-slice-us     : u64]
  [id                : u64])

(define-struct SqlWorkerStmt #:layout c
  [ps               : (Ptr u8)]
  [worker           : (Ptr SqlWorker)]
  [is-object        : bool]
  [steps-since-yield : u32]
  [yield-resuming   : bool]
  [in-worker-queue  : bool]
  [queued-on        : (Ptr SqlWorker)]
  [q-prev           : (Ptr SqlWorkerStmt)]
  [q-next           : (Ptr SqlWorkerStmt)]
  [fiber            : (Vec Fiber)]
  [fiber-active     : bool]
  [fiber-rc-pending : bool]
  [fiber-rc         : i32]
  [fiber-budget     : u64]
  [fiber-has-budget : bool]
  [waiting-io       : bool]
  [wait-req-id      : u64]
  [wait-worker      : (Ptr SqlWorker)]
  [wake-status      : i64]
  [wake-next        : (Ptr SqlWorkerStmt)]
  [in-wake-list     : bool]
  [wait-done        : bool])

;; The worker whose fiber last stopped on this thread before its end, and the
;; IDs of all workers that still exist: another thread may have destroyed it.
(define-thread-local TL_WORKER : u64 0)
(define-thread-local TL_WORKER_ID : u64 0)
(define-static G_NEXT_WORKER_ID : AtomicU64)
(define-static G_LIVE_WORKERS : (OnceBox (Mutex (Vec u64))))

(define-fn (live-workers-init) -> (Mutex (Vec u64))
  (mutex-new (vec-new #:types (u64))))

;; Frees what the library keeps for the whole process, unless a database is
;; still open or a worker still exists. The tables of object storage stay. No
;; other thread may use the library at the same time.
(define-fn (sql-runtime-shutdown!) -> Unit
  (rt-registry-shutdown!)
  (when (once-box-with-ref #:types ((Mutex (Vec u64)) bool) (static-ref G_LIVE_WORKERS)
          (lambda ([mu : (Ref (Mutex (Vec u64)))])
            (let-view ([ids (mutex-lock-view mu)]) (= (vec-len ids) 0)))
          #f)
    (rt-once-box-free! (static-ref G_LIVE_WORKERS))))

(define-fn (live-worker-idx [ids : (Ref (Vec u64))] [id : u64]) -> i64
  (let-view ([(xs n) (vec-slice ids)])
    (loop ([i : u64 0]) #:invariant (<= i n)
      (cond
        [(>= i n) -1]
        [(= (slice-ref xs i) id) (zext i64 i)]
        [else (recur (+ i 1))]))))

(define-struct WorkerVdbeYieldCtx #:layout c
  [worker : (Ptr SqlWorker)]
  [yields : u64])

(define-syntax (with-ptr-ref stx)
  (syntax-case stx ()
    [(_ ([v p]) body ...)
     #'(let ([_s (slice-from-raw-parts p 1)])
         (let-view ([v (slice-at _s 0)]) body ...))]))

(define-syntax (with-ptr-mut stx)
  (syntax-case stx ()
    [(_ ([v p]) body ...)
     #'(let ([_s (slice-from-raw-parts p 1)])
         (let-view #:mut ([v (slice-at _s 0)]) body ...))]
    [(_ ([v1 p1] [v2 p2]) body ...)
     #'(let ([_s1 (slice-from-raw-parts p1 1)]
            [_s2 (slice-from-raw-parts p2 1)])
         (let-view #:mut ([v1 (slice-at _s1 0)]
                          [v2 (slice-at _s2 0)]) body ...))]))

(define-fn (sqlite-rc->db-rc [rc : i32]) -> i32 #:inline always
  (if (= rc W_SQLITE_BUSY_SNAPSHOT) W_DB_CONFLICT rc))

;; ============================================================================
;; Intrusive Ready Queue, Fiber Pool & Cross-Thread Wake Queue
;; ============================================================================

(define-fn (worker-unlink-stmt! [sp : (Ptr SqlWorkerStmt)]) -> Unit
  (unsafe
    (when (ptr-null? sp) (return))
    (with-ptr-mut ([st sp])
      (when (not (field st in-worker-queue)) (return))
      (let ([wp (field st queued-on)]
            [prev (field st q-prev)]
            [nxt (field st q-next)])
        (when (not (ptr-null? wp))
          (with-ptr-mut ([w wp])
            (if (not (ptr-null? prev))
                (with-ptr-mut ([p prev])
                  (set-field! p q-next nxt))
                (set-field! w q-head nxt))
            (if (not (ptr-null? nxt))
                (with-ptr-mut ([nx nxt])
                  (set-field! nx q-prev prev))
                (set-field! w q-tail prev))
            (when (> (field w ready-count) 0)
              (set-field! w ready-count (- (field w ready-count) 1)))))
        (set-field! st in-worker-queue #f)
        (set-field! st queued-on (null-ptr SqlWorker))
        (set-field! st q-prev (null-ptr SqlWorkerStmt))
        (set-field! st q-next (null-ptr SqlWorkerStmt))))))

(define-fn (worker-enqueue-stmt! [wp : (Ptr SqlWorker)] [sp : (Ptr SqlWorkerStmt)]) -> Unit
  (unsafe
    (when (or (ptr-null? wp) (ptr-null? sp)) (return))
    (worker-unlink-stmt! sp)
    (with-ptr-mut ([w wp] [st sp])
      (let ([tail (field w q-tail)])
        (set-field! st q-prev tail)
        (set-field! st q-next (null-ptr SqlWorkerStmt))
        (if (not (ptr-null? tail))
            (with-ptr-mut ([t tail])
              (set-field! t q-next sp))
            (set-field! w q-head sp))
        (set-field! w q-tail sp)
        (set-field! st in-worker-queue #t)
        (set-field! st queued-on wp)
        (set-field! w ready-count (+ (field w ready-count) 1))))))

(define-fn (stmt-fiber-entry [arg : (Ptr u8)]) -> Unit
  (unsafe
    (when (ptr-null? arg) (return))
    (let ([sp (ptr-cast SqlWorkerStmt arg)])
      (with-ptr-mut ([st sp])
        (when (ptr-null? (field st ps)) (return))
        (set-field! st fiber-rc
          (rt-stmt-step-ex! (rt-handle-from-ptr (field st ps)) (field st fiber-budget) (field st fiber-has-budget)))))))

;; Acquire a recycled or newly allocated `Fiber` into `st.fiber`. Returns `#t` if valid.
(define-fn (worker-acquire-fiber! [wp : (Ptr SqlWorker)] [sp : (Ptr SqlWorkerStmt)]) -> bool
  (unsafe
    (let ([stack-sz : u64
           (if (ptr-null? wp)
               262144
               (with-ptr-ref ([w wp])
                 (if (> (field w fiber-stack-bytes) 0) (field w fiber-stack-bytes) 262144)))])
      (var [got : bool #f])
      (when (not (ptr-null? wp))
        (with-ptr-mut ([w wp] [st sp])
          (with-view #:mut ([pool w -> fiber-pool] [sf st -> fiber])
            (match (vec-pop! pool)
              [(VecSome f0)
               (var [f : Fiber f0])
               (fiber-reset! f (cfn-ref stmt-fiber-entry) (ptr-cast u8 sp))
               (vec-clear! sf)
               (vec-push! sf f)
               (set! got #t)]
              [(VecNone) (void)]))))
      (when got (return #t))
      (let ([f (fiber-new (cfn-ref stmt-fiber-entry) (ptr-cast u8 sp) stack-sz)])
        (if (fiber-valid? f)
            (begin
              (with-ptr-mut ([st sp])
                (with-view #:mut ([sf st -> fiber])
                  (vec-clear! sf)
                  (vec-push! sf f)))
              #t)
            #f)))))

;; Move the finished `Fiber` out of `st.fiber` back into `w.fiber-pool` (up to 64 cached) or drop it.
(define-fn (worker-release-fiber! [wp : (Ptr SqlWorker)] [sp : (Ptr SqlWorkerStmt)]) -> Unit
  (unsafe
    (with-ptr-mut ([st sp])
      (with-view #:mut ([sf st -> fiber])
        (match (vec-pop! sf)
          [(VecSome f)
           (when (not (ptr-null? wp))
             (with-ptr-mut ([w wp])
               (with-view #:mut ([pool w -> fiber-pool])
                 (when (< (vec-len pool) 64)
                   (vec-push! pool f)
                   (return)))))]
          [(VecNone) (void)])))))

;; Invoked from s3_store.c completion thread (or inline) outside s3_store locks.
;; MUST invoke `cb` AFTER releasing `w.wake-mu` to prevent host callback deadlocks.
(define-fn (worker-io-wake-cb [ctx : (Ptr u8)] [req-id : u64] [status : i64]) -> Unit
  (unsafe
    (when (ptr-null? ctx) (return))
    (let ([sp (ptr-cast SqlWorkerStmt ctx)])
      (let ([wp (with-ptr-ref ([st sp]) (field st wait-worker))])
        (when (ptr-null? wp) (return))
        (var [wcb : (CFn ((Ptr u8)) -> Unit) (cfn-null (CFn ((Ptr u8)) -> Unit))])
        (var [wctx : (Ptr u8) (null-ptr u8)])
        (with-ptr-ref ([w wp])
          (with-view ([wmu w -> wake-mu] [wcv w -> wake-cv])
            (let-view #:mut ([wake (mutex-lock-view wmu)])
              (with-ptr-mut ([st sp])
                (set-field! st wake-status status)
                (set-field! st wait-done #t)
                (when (not (field st in-wake-list))
                  (set-field! st wake-next (null-ptr SqlWorkerStmt))
                  (let ([tail (field wake tail)])
                    (if (not (ptr-null? tail))
                        (with-ptr-mut ([t tail])
                          (set-field! t wake-next sp))
                        (set-field! wake head sp))
                    (set-field! wake tail sp)
                    (set-field! st in-wake-list #t))))
              (condvar-signal! wcv)
              (set! wcb (field wake cb))
              (set! wctx (field wake cb-ctx)))))
        (unless (cfn-null? wcb)
          (cfn-call wcb wctx))))))

(define-fn (worker-drain-wakes! [wp : (Ptr SqlWorker)]) -> Unit
  (unsafe
    (when (ptr-null? wp) (return))
    (var [list : (Ptr SqlWorkerStmt) (null-ptr SqlWorkerStmt)])
    (with-ptr-ref ([w wp])
      (with-view ([wmu w -> wake-mu])
        (let-view #:mut ([wake (mutex-lock-view wmu)])
          (set! list (field wake head))
          (set-field! wake head (null-ptr SqlWorkerStmt))
          (set-field! wake tail (null-ptr SqlWorkerStmt))
          (loop ([cur : (Ptr SqlWorkerStmt) list])
            (when (not (ptr-null? cur))
              (let ([nxt (with-ptr-mut ([c cur])
                           (set-field! c in-wake-list #f)
                           (field c wake-next))])
                (recur nxt)))))))
    (loop ([cur : (Ptr SqlWorkerStmt) list])
      (when (not (ptr-null? cur))
        (let* ([nxt (with-ptr-mut ([c cur])
                      (let ([nx (field c wake-next)])
                        (set-field! c wake-next (null-ptr SqlWorkerStmt))
                        nx))]
               [was-wait (with-ptr-mut ([c cur])
                           (if (field c waiting-io)
                               (begin
                                 (set-field! c waiting-io #f)
                                 (set-field! c wait-req-id 0)
                                 #t)
                               #f))])
          (when was-wait
            (with-ptr-mut ([w wp])
              (when (> (field w wait-count) 0)
                (set-field! w wait-count (- (field w wait-count) 1))))
            (worker-enqueue-stmt! wp cur))
          (recur nxt))))))

;; Remembers `wp` for `worker-blocking-wait-cb`.
(define-fn (worker-note-stopped-fiber! [wp : (Ptr SqlWorker)]) -> Unit
  (unsafe
    (tls-set! TL_WORKER (ptr-to-int wp))
    (tls-set! TL_WORKER_ID (with-ptr-ref ([w wp]) (field w id)))))

;; Queue `sp`, whose fiber has used up its time slice, behind the others.
(define-fn (worker-pause-stmt! [wp : (Ptr SqlWorker)] [sp : (Ptr SqlWorkerStmt)]) -> Unit
  (unsafe
    (worker-note-stopped-fiber! wp)
    (with-ptr-mut ([w wp] [st sp])
      (set-field! st wait-worker wp)
      (set-field! st wake-status 0)
      (set-field! w yield-count (+ (field w yield-count) 1)))
    (worker-enqueue-stmt! wp sp)))

;; Park `sp` onto `wp` for async wait token `wtok` and register wake callback.
(define-fn (worker-park-stmt-io! [wp : (Ptr SqlWorker)] [sp : (Ptr SqlWorkerStmt)]
                                 [wtok : u64]) -> Unit
  (unsafe
    (worker-note-stopped-fiber! wp)
    (with-ptr-mut ([w wp] [st sp])
      (set-field! st waiting-io #t)
      (set-field! st wait-req-id wtok)
      (set-field! st wait-worker wp)
      (with-view ([wmu w -> wake-mu])
        (let-view #:mut ([_wake (mutex-lock-view wmu)])
          (set-field! st wait-done #f)
          (set-field! st in-wake-list #f)
          (set-field! st wake-next (null-ptr SqlWorkerStmt))))
      (set-field! w wait-count (+ (field w wait-count) 1))
      (set-field! w io-waits (+ (field w io-waits) 1)))
    (sqlite_obj_register_waiter wtok (cfn-ref worker-io-wake-cb) (ptr-cast u8 sp))))

;; Wait on `w.wake-cv` while `wake.head == NULL` (and optionally `not st.wait-done`).
(define-fn (worker-wait-wake! [wp : (Ptr SqlWorker)] [check-sp : (Ptr SqlWorkerStmt)]
                              [timeout-ms : i32]) -> Unit
  (unsafe
    (when (= timeout-ms 0) (return))
    (with-ptr-ref ([w wp])
      (with-view ([wmu w -> wake-mu] [wcv w -> wake-cv])
        (let-view #:mut ([(wake tok) (mutex-lock-cond-view wmu)])
          (let ([should-wait
                 (and (ptr-null? (field wake head))
                      (or (ptr-null? check-sp)
                          (with-ptr-ref ([st check-sp])
                            (not (field st wait-done)))))])
            (when should-wait
              (if (< timeout-ms 0)
                  (condvar-wait! wcv tok wake)
                  (ignore (condvar-timedwait-ns! wcv tok wake
                                                 (* (zext u64 timeout-ms) 1000000)))))))))))

;; Advance one other ready fiber on `wp` (caching its completion result) so single-thread
;; leader/follower barriers never deadlock while draining or canceling a follower fiber.
(define-fn (worker-pump-other-fiber! [wp : (Ptr SqlWorker)] [skip : (Ptr SqlWorkerStmt)]) -> bool
  (unsafe
    (when (ptr-null? wp) (return #f))
    (let ([head (with-ptr-ref ([w wp]) (field w q-head))])
      (loop ([cur : (Ptr SqlWorkerStmt) head])
        (when (ptr-null? cur) (return #f))
        (let ([eligible (and (!= (ptr-to-int cur) (ptr-to-int skip))
                             (with-ptr-ref ([c cur])
                               (and (field c fiber-active)
                                    (with-view ([sf c -> fiber]) (> (vec-len sf) 0)))))])
          (if eligible
              (begin
                (worker-unlink-stmt! cur)
                (when (with-ptr-ref ([c cur]) (field c is-object))
                  (time-slice-begin! (with-ptr-ref ([w wp]) (field w time-slice-us))))
                (let ([res (with-ptr-mut ([c cur])
                             (let ([rval (field c wake-status)])
                               (with-view #:mut ([sf c -> fiber])
                                 (let-view #:mut ([(fs fn) (vec-mut-slice sf)])
                                   (if (> fn 0)
                                       (let-view #:mut ([f (slice-at fs 0)])
                                         (fiber-resume! f rval))
                                       (FiberResume #f 0))))))])
                  (time-slice-end!)
                  (if (field res parked)
                      (if (= (field res wait-token) TIME_SLICE_TOKEN)
                          (worker-pause-stmt! wp cur)
                          (worker-park-stmt-io! wp cur (field res wait-token)))
                      (begin
                        (worker-release-fiber! wp cur)
                        (with-ptr-mut ([c cur])
                          (set-field! c fiber-active #f)
                          (set-field! c wait-worker (null-ptr SqlWorker))
                          (set-field! c fiber-rc-pending #t))
                        (worker-enqueue-stmt! wp cur))))
                #t)
              (let ([nxt (with-ptr-ref ([c cur]) (field c q-next))])
                (recur nxt))))))))

;; Wait hook for code that waits outside a fiber, such as a commit that is not a
;; statement. What it waits for may be up to a fiber that stopped on this very
;; thread, so go on with those until the wait is over.
(define-fn (worker-blocking-wait-cb [req-id : u64] [_ctx : (Ptr u8)]) -> i64
  (unsafe
    (let ([wp (int-to-ptr SqlWorker (tls-get TL_WORKER))])
      (unless (ptr-null? wp)
        (let ([alive (let-view ([wmu (once-box-get-or-init (static-ref G_LIVE_WORKERS) live-workers-init)])
                       (let-view ([ids (mutex-lock-view wmu)])
                         (>= (live-worker-idx ids (tls-get TL_WORKER_ID)) 0)))])
          (if (not alive)
              (tls-set! TL_WORKER 0)
              (loop ()
                (when (= (sqlite_obj_req_is_ready req-id) 0)
                  (worker-drain-wakes! wp)
                  (let ([ran (worker-pump-other-fiber! wp (null-ptr SqlWorkerStmt))])
                    (when (or ran (with-ptr-ref ([w wp]) (> (field w wait-count) 0)))
                      (unless ran
                        (worker-wait-wake! wp (null-ptr SqlWorkerStmt) 1))
                      (recur))))))))))
  (sqlite_obj_wait_blocking req-id))

;; Wait until `sp.waiting-io` clears while pumping other ready fibers on `wp`.
(define-fn (worker-await-stmt-io! [wp : (Ptr SqlWorker)] [sp : (Ptr SqlWorkerStmt)]) -> Unit
  (unsafe
    (loop ()
      (let ([waiting (with-ptr-ref ([st sp]) (field st waiting-io))])
        (when waiting
          (worker-drain-wakes! wp)
          (let ([still (with-ptr-ref ([st sp]) (field st waiting-io))])
            (when still
              (unless (worker-pump-other-fiber! wp sp)
                (worker-wait-wake! wp sp 10))
              (recur))))))))

;; Ends the unfinished step of `sp` before a reset or a finalize, so that nothing on
;; the fiber's stack leaks and no completion callback can use `sp` after its end. The
;; step stops at its next interrupt check, and a write that it stops is undone. A
;; commit that has begun goes through.
(define-fn (stmt-cancel-parked-fiber! [sp : (Ptr SqlWorkerStmt)]) -> Unit
  (unsafe
    (when (ptr-null? sp) (return))
    (let ([wp (with-ptr-ref ([st sp]) (field st wait-worker))]
          [waiting (with-ptr-ref ([st sp]) (field st waiting-io))])
      (when (not (ptr-null? wp))
        (when waiting
          (worker-await-stmt-io! wp sp))
        ;; Unconditionally unlink `sp` from `wp.q-head` (including time-slice yields!)
        ;; before resuming, so `worker-blocking-wait-cb -> worker-pump-other-fiber!`
        ;; can never re-entrantly resume the fiber we are canceling.
        (worker-unlink-stmt! sp))
      (let ([active (with-ptr-ref ([st sp])
                      (and (field st fiber-active)
                           (with-view ([sf st -> fiber]) (> (vec-len sf) 0))))])
        (when active
          (var [rval : i64 (with-ptr-ref ([st sp])
                             (field st wake-status))])
          (let ([saved-ts (time-slice-save-and-clear!)])
            (rt-stmt-cancel-begin! (rt-handle-from-ptr (with-ptr-ref ([st sp]) (field st ps))))
            (loop ()
              (time-slice-end!)
              (let ([res (with-ptr-mut ([st sp])
                           (with-view #:mut ([sf st -> fiber])
                             (let-view #:mut ([(fs fn) (vec-mut-slice sf)])
                               (if (> fn 0)
                                   (let-view #:mut ([f (slice-at fs 0)])
                                     (fiber-resume! f rval))
                                   (FiberResume #f 0)))))])
                (when (field res parked)
                  (let ([wt (field res wait-token)])
                    (cond
                      [(= wt TIME_SLICE_TOKEN)
                       (set! rval 0)]
                      [(not (ptr-null? wp))
                       (worker-park-stmt-io! wp sp wt)
                       (worker-await-stmt-io! wp sp)
                       (worker-unlink-stmt! sp)
                       (set! rval (with-ptr-ref ([st sp])
                                    (field st wake-status)))]
                      [else
                       (set! rval (sqlite_obj_wait_blocking wt))]))
                  (recur))))
            (rt-stmt-cancel-end! (rt-handle-from-ptr (with-ptr-ref ([st sp]) (field st ps))))
            (time-slice-restore-end! saved-ts))
          (worker-release-fiber! wp sp)
          (with-ptr-mut ([st sp])
            (set-field! st fiber-active #f))))
      (worker-release-fiber! wp sp)
      (with-ptr-mut ([st sp])
        (set-field! st fiber-rc-pending #f)
        (set-field! st wait-worker (null-ptr SqlWorker))))))

;; ============================================================================
;; Worker Lifecycle, Polling, Ticking & Yield Benchmark
;; ============================================================================

(define-fn (worker-alloc-common [yield-quantum : u32] [async-io : bool]
                                [fiber-stack-bytes : u64]) -> (Ptr SqlWorker)
  (let ([yq : u32 (if (= yield-quantum 0) 16 yield-quantum)]
        [fs : u64 (if (= fiber-stack-bytes 0) 262144
                      (if (< fiber-stack-bytes 65536) 65536 fiber-stack-bytes))]
        [id : u64 (atomic-fetch-add! (static-ref G_NEXT_WORKER_ID) 1 #:order relaxed)])
    (unsafe
      (let ([p (ptr-alloc SqlWorker 1)])
        (ptr-write! p
          (SqlWorker yq 0 0 (null-ptr SqlWorkerStmt) (null-ptr SqlWorkerStmt)
                     async-io fs
                     (mutex-new (WorkerWakeState (null-ptr SqlWorkerStmt)
                                                 (null-ptr SqlWorkerStmt)
                                                 (cfn-null (CFn ((Ptr u8)) -> Unit))
                                                 (null-ptr u8)))
                     (condvar-new)
                     0 0 0
                     (vec-new #:types (Fiber))
                     0 id))
        (let-view ([wmu (once-box-get-or-init (static-ref G_LIVE_WORKERS) live-workers-init)])
          (let-view #:mut ([ids (mutex-lock-view wmu)])
            (vec-push! ids id)))
        p))))

(define-fn (sql-worker-create [yield-quantum : u32]) -> (Ptr SqlWorker)
  (worker-alloc-common yield-quantum #f 262144))

(define-fn (sql-worker-create-async [yield-quantum : u32] [fiber-stack-bytes : u64]) -> (Ptr SqlWorker)
  (rt-ensure-object-runtime-hooks!)
  (unsafe
    (bedrock_set_wait_hook (cfn-ref worker-blocking-wait-cb) (null-ptr u8)))
  (worker-alloc-common yield-quantum #t fiber-stack-bytes))

;; A statement on an object database that runs for longer than `us` microseconds
;; pauses, and its step returns `DB_YIELD`. 0, the default, lets it run to its
;; next row; 1 pauses it at every chance, for tests. The connection of a paused
;; statement must not be used for anything else until the statement goes on, is
;; reset or is finalized.
(define-fn (sql-worker-set-time-slice! [wp : (Ptr SqlWorker)] [us : u64]) -> Unit
  (unsafe
    (unless (ptr-null? wp)
      (with-ptr-mut ([w wp])
        (set-field! w time-slice-us us)))))

(define-fn (sql-worker-set-wake-cb! [wp : (Ptr SqlWorker)]
                                    [cb : (CFn ((Ptr u8)) -> Unit)]
                                    [user-data : (Ptr u8)]) -> Unit
  (unsafe
    (when (ptr-null? wp) (return))
    (with-ptr-ref ([w wp])
      (with-view ([wmu w -> wake-mu])
        (let-view #:mut ([wake (mutex-lock-view wmu)])
          (set-field! wake cb cb)
          (set-field! wake cb-ctx user-data))))))

(define-fn (sql-worker-destroy! [wp : (Ptr SqlWorker)]) -> Unit
  (unsafe
    (when (ptr-null? wp) (return))
    (loop ()
      (worker-drain-wakes! wp)
      (let ([wc (with-ptr-ref ([w wp]) (field w wait-count))])
        (when (> wc 0)
          (unless (worker-pump-other-fiber! wp (null-ptr SqlWorkerStmt))
            (worker-wait-wake! wp (null-ptr SqlWorkerStmt) 10))
          (recur))))
    (loop ()
      (let ([qst (with-ptr-ref ([w wp]) (field w q-head))])
        (when (not (ptr-null? qst))
          (worker-unlink-stmt! qst)
          (with-ptr-mut ([st qst])
            (when (= (ptr-to-int (field st wait-worker)) (ptr-to-int wp))
              (set-field! st wait-worker (null-ptr SqlWorker))))
          (recur))))
    (let ([id (with-ptr-ref ([w wp]) (field w id))])
      (let-view ([wmu (once-box-get-or-init (static-ref G_LIVE_WORKERS) live-workers-init)])
        (let-view #:mut ([ids (mutex-lock-view wmu)])
          (let ([at (live-worker-idx ids id)])
            (when (>= at 0)
              (ignore (vec-swap-remove! ids (zext u64 at))))))))
    (ptr-drop! wp)
    (ptr-free! wp)))

(define-fn (sql-worker-tick! [wp : (Ptr SqlWorker)]) -> i32
  (unsafe
    (when (ptr-null? wp) (return 0))
    (when (ptr-null? (with-ptr-ref ([w wp]) (field w q-head)))
      (worker-drain-wakes! wp))
    (let ([sp (with-ptr-ref ([w wp]) (field w q-head))])
      (when (ptr-null? sp) (return 0))
      (worker-unlink-stmt! sp)
      (with-ptr-mut ([st sp] [w wp])
        (set-field! st steps-since-yield 0)
        (set-field! w ticks-executed (+ (field w ticks-executed) 1)))
      1)))

(define-fn (sql-worker-run! [wp : (Ptr SqlWorker)] [max-ticks : u32]) -> i32
  (unsafe
    (when (ptr-null? wp) (return 0))
    (loop ([ran : u32 0])
      (if (or (= max-ticks 0) (< ran max-ticks))
          (if (!= (sql-worker-tick! wp) 0) (recur (+ ran 1)) (zext i32 ran))
          (zext i32 ran)))))

(define-fn (sql-worker-yield-count [wp : (Ptr SqlWorker)]) -> u64
  (unsafe
    (if (ptr-null? wp) 0
        (with-ptr-ref ([w wp]) (field w yield-count)))))

(define-fn (sql-worker-poll! [wp : (Ptr SqlWorker)] [timeout-ms : i32]) -> i32
  (unsafe
    (when (ptr-null? wp) (return 0))
    (worker-drain-wakes! wp)
    (let ([need-wait (with-ptr-ref ([w wp])
                       (and (= (field w ready-count) 0)
                            (> (field w wait-count) 0)
                            (!= timeout-ms 0)))])
      (when need-wait
        (worker-wait-wake! wp (null-ptr SqlWorkerStmt) timeout-ms)
        (worker-drain-wakes! wp)))
    (with-ptr-ref ([w wp])
      (trunc i32 (field w ready-count)))))

(define-fn (sql-worker-next-ready! [wp : (Ptr SqlWorker)]) -> (Ptr SqlWorkerStmt)
  (unsafe
    (when (ptr-null? wp) (return (null-ptr SqlWorkerStmt)))
    (when (ptr-null? (with-ptr-ref ([w wp]) (field w q-head)))
      (worker-drain-wakes! wp))
    (let ([sp (with-ptr-ref ([w wp]) (field w q-head))])
      (when (ptr-null? sp) (return (null-ptr SqlWorkerStmt)))
      (worker-unlink-stmt! sp)
      (with-ptr-mut ([st sp] [w wp])
        (set-field! st steps-since-yield 0)
        (set-field! w ticks-executed (+ (field w ticks-executed) 1)))
      sp)))

(define-fn (sql-worker-wait-count [wp : (Ptr SqlWorker)]) -> u64
  (unsafe
    (if (ptr-null? wp) 0
        (with-ptr-ref ([w wp]) (field w wait-count)))))

(define-fn (sql-worker-ready-count [wp : (Ptr SqlWorker)]) -> u64
  (unsafe
    (if (ptr-null? wp) 0
        (with-ptr-ref ([w wp]) (field w ready-count)))))

(define-fn (sql-worker-io-wait-count [wp : (Ptr SqlWorker)]) -> u64
  (unsafe
    (if (ptr-null? wp) 0
        (with-ptr-ref ([w wp]) (field w io-waits)))))

(define-fn (worker-vdbe-yield-hook [ctx : (Ptr u8)]) -> Unit
  (unsafe
    (when (ptr-null? ctx) (return))
    (let ([yp (ptr-cast WorkerVdbeYieldCtx ctx)])
      (with-ptr-mut ([yc yp])
        (set-field! yc yields (+ (field yc yields) 1))
        (let ([wp (field yc worker)])
          (when (not (ptr-null? wp))
            (with-ptr-mut ([w wp])
              (set-field! w yield-count (+ (field w yield-count) 1)))))))))

(define-fn (sql-worker-run-yield-vdbe! [wp : (Ptr SqlWorker)] [iterations : u64]
                                       [out-yields : (Ptr u64)]
                                       [run-sum : (Fn ([n : u64]) -> i64)]) -> i64
  (var [ctx : WorkerVdbeYieldCtx (WorkerVdbeYieldCtx wp 0)])
  (unsafe
    (bedrock_set_yield_hook (cfn-ref worker-vdbe-yield-hook) (ptr-cast u8 (mut-as-ptr ctx))))
  (let ([sum (run-sum iterations)])
    (unsafe
      (bedrock_set_yield_hook (cfn-null (CFn ((Ptr u8)) -> Unit)) (null-ptr u8))
      (when (not (ptr-null? out-yields))
        (ptr-write! out-yields (field ctx yields))))
    sum))

;; ============================================================================
;; Statement Lifecycle, Cooperative Stepping, Bind & Column Accessors
;; ============================================================================

(define-fn (sql-wstmt-new [ps : (Ptr u8)] [wp : (Ptr SqlWorker)]
                          [is-object : bool]) -> (Ptr SqlWorkerStmt)
  (unsafe
    (let ([p (ptr-alloc SqlWorkerStmt 1)])
      (ptr-write! p
        (SqlWorkerStmt ps wp is-object 0 #f #f
                       (null-ptr SqlWorker) (null-ptr SqlWorkerStmt) (null-ptr SqlWorkerStmt)
                       (vec-new #:types (Fiber))
                       #f #f 0 0 #f #f 0 (null-ptr SqlWorker) 0 (null-ptr SqlWorkerStmt) #f #f))
      p)))

(define-fn (sql-wstmt-step! [sp : (Ptr SqlWorkerStmt)]) -> i32
  (unsafe
    (when (ptr-null? sp) (return W_DB_MISUSE))
    (let ([ps (with-ptr-ref ([st sp]) (field st ps))]
          [wp (with-ptr-ref ([st sp]) (field st worker))])
      (when (ptr-null? ps) (return W_DB_MISUSE))
      ;; 1. Check in-flight async I/O wait
      (when (with-ptr-ref ([st sp]) (field st waiting-io))
        (let ([ww (with-ptr-ref ([st sp]) (field st wait-worker))])
          (when (not (ptr-null? ww)) (worker-drain-wakes! ww)))
        (when (with-ptr-ref ([st sp]) (field st waiting-io))
          (return W_DB_WAIT_IO)))
      (worker-unlink-stmt! sp)
      ;; 2. Deliver completion result cached by `worker-pump-other-fiber!`
      (when (with-ptr-ref ([st sp]) (field st fiber-rc-pending))
        (let ([prc (with-ptr-mut ([st sp])
                     (set-field! st fiber-rc-pending #f)
                     (field st fiber-rc))])
          (when (= prc W_DB_YIELD)
            (with-ptr-mut ([st sp])
              (set-field! st steps-since-yield 0)
              (set-field! st yield-resuming #f))
            (when (not (ptr-null? wp))
              (with-ptr-mut ([w wp])
                (set-field! w yield-count (+ (field w yield-count) 1)))
              (worker-enqueue-stmt! wp sp))
            (return W_DB_YIELD))
          (when (= prc W_SQLITE_ROW)
            (with-ptr-mut ([st sp])
              (set-field! st steps-since-yield (+ (field st steps-since-yield) 1)))
            (return W_DB_ROW))
          (return (sqlite-rc->db-rc prc))))
      (let* ([quantum : u32 (if (ptr-null? wp) 0
                                (with-ptr-ref ([w wp])
                                  (field w yield-quantum)))]
             [has-budget (> quantum 0)])
        (var [rc : i32 W_SQLITE_OK])
        (when (not (with-ptr-ref ([st sp]) (field st fiber-active)))
          (let ([resuming (with-ptr-ref ([st sp])
                            (field st yield-resuming))]
                [steps (with-ptr-ref ([st sp])
                         (field st steps-since-yield))])
            (when (and has-budget (not resuming) (rt-stmt-pre-yield! (rt-handle-from-ptr ps) steps quantum))
              (with-ptr-mut ([st sp] [w wp])
                (set-field! st steps-since-yield 0)
                (set-field! st yield-resuming #t)
                (set-field! w yield-count (+ (field w yield-count) 1)))
              (worker-enqueue-stmt! wp sp)
              (return W_DB_YIELD))
            (when resuming
              (with-ptr-mut ([st sp])
                (set-field! st yield-resuming #f))
              (rt-stmt-resume-row! (rt-handle-from-ptr ps))))
          (let* ([is-obj (with-ptr-ref ([st sp]) (field st is-object))]
                 [use-fiber (and (not (ptr-null? wp))
                                 (or is-obj
                                     (with-ptr-ref ([w wp])
                                       (field w async-io))))]
                 [budget : u64 (if has-budget (zext u64 quantum) 0)])
            (if (not use-fiber)
                (set! rc (rt-stmt-step-ex! (rt-handle-from-ptr ps) budget has-budget))
                (begin
                  (with-ptr-mut ([st sp])
                    (set-field! st fiber-budget budget)
                    (set-field! st fiber-has-budget has-budget)
                    (set-field! st fiber-rc 0)
                    (set-field! st wake-status 0))
                  (if (worker-acquire-fiber! wp sp)
                      (with-ptr-mut ([st sp])
                        (set-field! st fiber-active #t))
                      (set! rc (rt-stmt-step-ex! (rt-handle-from-ptr ps) budget has-budget)))))))
        (when (with-ptr-ref ([st sp]) (field st fiber-active))
          (when (and (not (ptr-null? wp)) (with-ptr-ref ([st sp]) (field st is-object)))
            (time-slice-begin! (with-ptr-ref ([w wp]) (field w time-slice-us))))
          (let ([res (with-ptr-mut ([st sp])
                       (let ([rval (field st wake-status)])
                         (with-view #:mut ([sf st -> fiber])
                           (let-view #:mut ([(fs fn) (vec-mut-slice sf)])
                             (if (> fn 0)
                                 (let-view #:mut ([f (slice-at fs 0)])
                                   (fiber-resume! f rval))
                                 (FiberResume #f 0))))))])
            (time-slice-end!)
            (when (field res parked)
              (when (= (field res wait-token) TIME_SLICE_TOKEN)
                (worker-pause-stmt! wp sp)
                (return W_DB_YIELD))
              (worker-park-stmt-io! wp sp (field res wait-token))
              (return W_DB_WAIT_IO))
            (worker-release-fiber! wp sp)
            (with-ptr-mut ([st sp])
              (set-field! st fiber-active #f)
              (set-field! st wait-worker (null-ptr SqlWorker))
              (set! rc (field st fiber-rc)))))
        (when (= rc W_DB_YIELD)
          (with-ptr-mut ([st sp])
            (set-field! st steps-since-yield 0)
            (set-field! st yield-resuming #f))
          (when (not (ptr-null? wp))
            (with-ptr-mut ([w wp])
              (set-field! w yield-count (+ (field w yield-count) 1)))
            (worker-enqueue-stmt! wp sp))
          (return W_DB_YIELD))
        (when (= rc W_SQLITE_ROW)
          (with-ptr-mut ([st sp])
            (set-field! st steps-since-yield (+ (field st steps-since-yield) 1)))
          (return W_DB_ROW))
        (sqlite-rc->db-rc rc)))))

(define-fn (sql-wstmt-step-blocking! [sp : (Ptr SqlWorkerStmt)]) -> i32
  (unsafe
    (when (ptr-null? sp) (return W_DB_MISUSE))
    (when (ptr-null? (with-ptr-ref ([st sp]) (field st ps)))
      (return W_DB_MISUSE))
    (loop ([rc : i32 W_DB_YIELD])
      (if (or (= rc W_DB_YIELD) (= rc W_DB_WAIT_IO))
          (begin
            (when (= rc W_DB_WAIT_IO)
              (let ([wp (with-ptr-ref ([st sp]) (field st worker))])
                (when (not (ptr-null? wp))
                  (ignore (sql-worker-poll! wp 50)))))
            (recur (sql-wstmt-step! sp)))
          rc))))

(define-fn (sql-wstmt-reset! [sp : (Ptr SqlWorkerStmt)]) -> i32
  (unsafe
    (when (ptr-null? sp) (return W_DB_MISUSE))
    (let ([ps (with-ptr-ref ([st sp]) (field st ps))])
      (when (ptr-null? ps) (return W_DB_MISUSE))
      (stmt-cancel-parked-fiber! sp)
      (worker-unlink-stmt! sp)
      (with-ptr-mut ([st sp])
        (set-field! st steps-since-yield 0)
        (set-field! st yield-resuming #f))
      (sqlite-rc->db-rc (rt-sqlite3-reset! (rt-handle-from-ptr ps))))))

(define-fn (sql-wstmt-finalize! [sp : (Ptr SqlWorkerStmt)]) -> i32
  (unsafe
    (when (ptr-null? sp) (return W_DB_OK))
    (stmt-cancel-parked-fiber! sp)
    (worker-unlink-stmt! sp)
    (let ([ps (with-ptr-ref ([st sp]) (field st ps))])
      (ignore (rt-sqlite3-finalize! (rt-handle-from-ptr ps))))
    (ptr-drop! sp)
    (ptr-free! sp)
    W_DB_OK))

;; Bind wrappers
(define-fn (wstmt-ps [sp : (Ptr SqlWorkerStmt)]) -> (Ptr u8) #:inline always
  (unsafe
    (if (ptr-null? sp) (null-ptr u8)
        (with-ptr-ref ([st sp]) (field st ps)))))

(define-fn (sql-wstmt-bind-null [sp : (Ptr SqlWorkerStmt)] [idx : i32]) -> i32
  (let ([ps (wstmt-ps sp)])
    (if (unsafe (ptr-null? ps)) W_DB_MISUSE (sqlite-rc->db-rc (rt-sqlite3-bind-null! (rt-handle-from-ptr ps) idx)))))

(define-fn (sql-wstmt-bind-int64 [sp : (Ptr SqlWorkerStmt)] [idx : i32] [val : i64]) -> i32
  (let ([ps (wstmt-ps sp)])
    (if (unsafe (ptr-null? ps)) W_DB_MISUSE (sqlite-rc->db-rc (rt-sqlite3-bind-int64! (rt-handle-from-ptr ps) idx val)))))

(define-fn (sql-wstmt-bind-double [sp : (Ptr SqlWorkerStmt)] [idx : i32] [val : f64]) -> i32
  (let ([ps (wstmt-ps sp)])
    (if (unsafe (ptr-null? ps)) W_DB_MISUSE (sqlite-rc->db-rc (rt-sqlite3-bind-double! (rt-handle-from-ptr ps) idx val)))))

(define-fn (sql-wstmt-bind-text [sp : (Ptr SqlWorkerStmt)] [idx : i32]
                                [val : (Ptr u8)] [n-bytes : i32]) -> i32
  (let ([ps (wstmt-ps sp)])
    (if (unsafe (ptr-null? ps)) W_DB_MISUSE
        (sqlite-rc->db-rc (rt-sqlite3-bind-text! (rt-handle-from-ptr ps) idx val n-bytes (cfn-null (CFn ((Ptr u8)) -> Unit)))))))

(define-fn (sql-wstmt-bind-blob [sp : (Ptr SqlWorkerStmt)] [idx : i32]
                                [val : (Ptr u8)] [n-bytes : i32]) -> i32
  (let ([ps (wstmt-ps sp)])
    (if (unsafe (ptr-null? ps)) W_DB_MISUSE
        (sqlite-rc->db-rc (rt-sqlite3-bind-blob! (rt-handle-from-ptr ps) idx val n-bytes (cfn-null (CFn ((Ptr u8)) -> Unit)))))))

(define-fn (sql-wstmt-bind-bool [sp : (Ptr SqlWorkerStmt)] [idx : i32] [val : i32]) -> i32
  (let ([ps (wstmt-ps sp)])
    (if (unsafe (ptr-null? ps)) W_DB_MISUSE (sqlite-rc->db-rc (rt-sqlite3-bind-bool! (rt-handle-from-ptr ps) idx val)))))

(define-fn (sql-wstmt-bind-uuid [sp : (Ptr SqlWorkerStmt)] [idx : i32] [uuid16 : (Ptr u8)]) -> i32
  (let ([ps (wstmt-ps sp)])
    (if (unsafe (ptr-null? ps)) W_DB_MISUSE (sqlite-rc->db-rc (rt-sqlite3-bind-uuid! (rt-handle-from-ptr ps) idx uuid16)))))

(define-fn (sql-wstmt-bind-json [sp : (Ptr SqlWorkerStmt)] [idx : i32]
                                [json : (Ptr u8)] [n-bytes : i32]) -> i32
  (let ([ps (wstmt-ps sp)])
    (if (unsafe (ptr-null? ps)) W_DB_MISUSE (sqlite-rc->db-rc (rt-sqlite3-bind-json! (rt-handle-from-ptr ps) idx json n-bytes)))))

(define-fn (sql-wstmt-bind-array-json [sp : (Ptr SqlWorkerStmt)] [idx : i32]
                                      [json : (Ptr u8)] [n-bytes : i32]) -> i32
  (let ([ps (wstmt-ps sp)])
    (if (unsafe (ptr-null? ps)) W_DB_MISUSE
        (sqlite-rc->db-rc (rt-sqlite3-bind-array-json! (rt-handle-from-ptr ps) idx json n-bytes)))))

;; Column accessors
(define-fn (sql-wstmt-column-count [sp : (Ptr SqlWorkerStmt)]) -> i32
  (let ([ps (wstmt-ps sp)]) (if (unsafe (ptr-null? ps)) 0 (rt-sqlite3-column-count (rt-handle-from-ptr ps)))))

(define-fn (sql-wstmt-column-name [sp : (Ptr SqlWorkerStmt)] [col : i32]) -> (Ptr u8)
  (let ([ps (wstmt-ps sp)]) (if (unsafe (ptr-null? ps)) (unsafe (null-ptr u8)) (rt-sqlite3-column-name (rt-handle-from-ptr ps) col))))

(define-fn (sql-wstmt-column-type [sp : (Ptr SqlWorkerStmt)] [col : i32]) -> i32
  (let ([ps (wstmt-ps sp)]) (if (unsafe (ptr-null? ps)) W_SQLITE_NULL (rt-sqlite3-column-type (rt-handle-from-ptr ps) col))))

(define-fn (sql-wstmt-column-subtype [sp : (Ptr SqlWorkerStmt)] [col : i32]) -> u32
  (let ([ps (wstmt-ps sp)]) (if (unsafe (ptr-null? ps)) 0 (rt-sqlite3-column-subtype (rt-handle-from-ptr ps) col))))

(define-fn (sql-wstmt-column-bool [sp : (Ptr SqlWorkerStmt)] [col : i32]) -> i32
  (let ([ps (wstmt-ps sp)]) (if (unsafe (ptr-null? ps)) 0 (rt-stmt-col-bool (rt-handle-from-ptr ps) col))))

(define-fn (sql-wstmt-column-uuid [sp : (Ptr SqlWorkerStmt)] [col : i32] [out16 : (Ptr u8)]) -> i32
  (let ([ps (wstmt-ps sp)])
    (if (unsafe (or (ptr-null? ps) (ptr-null? out16))) 0 (rt-stmt-col-uuid (rt-handle-from-ptr ps) col out16))))

(define-fn (sql-wstmt-column-int64 [sp : (Ptr SqlWorkerStmt)] [col : i32]) -> i64
  (let ([ps (wstmt-ps sp)]) (if (unsafe (ptr-null? ps)) 0 (rt-sqlite3-column-int64 (rt-handle-from-ptr ps) col))))

(define-fn (sql-wstmt-column-double [sp : (Ptr SqlWorkerStmt)] [col : i32]) -> f64
  (let ([ps (wstmt-ps sp)]) (if (unsafe (ptr-null? ps)) 0.0 (rt-sqlite3-column-double (rt-handle-from-ptr ps) col))))

(define-fn (sql-wstmt-column-text [sp : (Ptr SqlWorkerStmt)] [col : i32]) -> (Ptr u8)
  (let ([ps (wstmt-ps sp)]) (if (unsafe (ptr-null? ps)) (unsafe (null-ptr u8)) (rt-sqlite3-column-text! (rt-handle-from-ptr ps) col))))

(define-fn (sql-wstmt-column-blob [sp : (Ptr SqlWorkerStmt)] [col : i32]) -> (Ptr u8)
  (let ([ps (wstmt-ps sp)]) (if (unsafe (ptr-null? ps)) (unsafe (null-ptr u8)) (rt-sqlite3-column-blob! (rt-handle-from-ptr ps) col))))

(define-fn (sql-wstmt-column-bytes [sp : (Ptr SqlWorkerStmt)] [col : i32]) -> i32
  (let ([ps (wstmt-ps sp)]) (if (unsafe (ptr-null? ps)) 0 (rt-sqlite3-column-bytes! (rt-handle-from-ptr ps) col))))

(define-fn (sql-wstmt-column-text-span [sp : (Ptr SqlWorkerStmt)] [col : i32]
                                       [out-ptr : (Ptr (Ptr u8))] [out-len : (Ptr u64)]) -> i32
  (let ([ps (wstmt-ps sp)])
    (if (unsafe (ptr-null? ps))
        (begin
          (unsafe
            (when (not (ptr-null? out-ptr)) (ptr-write! out-ptr (null-ptr u8)))
            (when (not (ptr-null? out-len)) (ptr-write! out-len 0)))
          0)
        (rt-sqlite3-column-text-span! (rt-handle-from-ptr ps) col
                                      (unsafe (ptr-cast u8 out-ptr))
                                      (unsafe (ptr-cast u8 out-len))))))
