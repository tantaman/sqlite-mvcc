#lang bedrock

;; Safe Opt-In Thread Pool, Futures, Scoped Pool Tasks & Data Parallelism (`bedrock/std/pool`).
;;
;; Zero Racket (`was_expanded == #f`), zero `unsafe` for callers!
;; Encapsulates `bedrock/unsafe` strictly inside this module behind sound APIs:
;;
;;   1. `ThreadPool` & `PoolFuture<R>`:
;;      - Fixed-size pool of `OsThread` workers pulling jobs from an unbounded
;;        MPMC `Channel<PoolJob>` (`bedrock/std/channel`).
;;      - `thread-pool-new`, `thread-pool-default`, `thread-pool-size`,
;;        `thread-pool-shutdown!` (idempotent), automatic RAII `#:drop`.
;;      - `thread-pool-execute!` (`#:send #:static` fire-and-forget job).
;;      - `thread-pool-submit!`, `pool-future-wait`, `pool-future-is-ready?`
;;        (`PoolFuture<R>` backed by `(Shared (FutureState R))`, zero leaks even if dropped unread).
;;
;;   2. `PoolScope` (Scoped tasks reusing pool workers):
;;      - Non-`#:send` scope handle with `#:drop` barrier waiting for all spawned
;;        tasks before returning.
;;      - `thread-pool-scope`, `pool-scope-spawn!` (statically sound via `#:scoped-to`).
;;
;;   3. Z3-Checked Data Parallelism (0-`unsafe` for callers):
;;      - `par-for`            : parallel index-range chunking `[start, start+len)`
;;      - `par-for-chunks`     : parallel immutable `(Ref (Slice T clen))` chunking
;;      - `par-for-chunks-mut` : parallel disjoint `(Mut (Slice T clen))` chunking
;;      - `par-map`            : parallel slice-to-`(Vec U)` transform
;;      All four require `(> chunk-size 0)` (Z3-verified) and fast-path inline
;;      with zero synchronization overhead when `n <= chunk-size` or `workers <= 1`.

(require bedrock/unsafe
         bedrock/std/os
         bedrock/std/sync
         bedrock/std/channel
         bedrock/std/vec
         bedrock/std/option
         bedrock/std/result)

(provide ThreadPool
         PoolFuture
         PoolScope
         thread-pool-new
         thread-pool-default
         thread-pool-size
         thread-pool-shutdown!
         thread-pool-execute!
         thread-pool-submit!
         pool-future-wait
         pool-future-is-ready?
         thread-pool-scope
         pool-scope-spawn!
         par-for
         par-for-chunks
         par-for-chunks-mut
         par-map)

;; ============================================================================
;; 1. Job Queue Representation & Fixed-Size Worker Pool (`ThreadPool`)
;; ============================================================================

;; Type-erased heap-packed job executed by a pool worker thread.
(define-struct PoolJob #:layout c #:send
  [entry : (CFn ((Ptr u8)) -> Unit)]
  [ctx   : (Ptr u8)])

;; Fixed-size OS worker pool with deterministic RAII `#:drop` shutdown & join.
(define-struct ThreadPool #:layout c #:drop thread-pool-drop #:send
  [tx          : (Sender PoolJob)]
  [workers     : (Vec (OsThread Unit))]
  [num-workers : u64])

(define-fn (pool-worker-loop [rx : (Receiver PoolJob)]) -> Unit
  (loop ()
    (match (receiver-recv! rx)
      [(None) (void)]
      [(Some job)
       (let ([entry (field job entry)]
             [ctx   (field job ctx)])
         (unsafe
           (unless (cfn-null? entry)
             (cfn-call entry ctx))))
       (recur)])))

;; RAII drop: close the job queue so workers drain remaining tasks and exit,
;; then clear `workers` (running `os-thread-drop` to join every OS worker).
(define-fn (thread-pool-drop [pool : (Mut ThreadPool)]) -> Unit
  (sender-close! (field pool tx))
  (let-view #:mut ([ws (field pool workers)])
    (vec-clear! ws)))

(define-fn (thread-pool-new [num-workers : u64]) -> (Result ThreadPool OsError)
  #:requires (> num-workers 0)
  #:effects (OsThread)
  (let-view ([(tx rx) (chan-pair-split (channel-unbounded #:types (PoolJob)))])
    (let ([workers : (Vec (OsThread Unit)) (vec-with-cap #:types ((OsThread Unit)) num-workers)])
      (let ([err-opt
             (loop ([i : u64 0]) #:invariant (<= i num-workers)
               (if (< i num-workers)
                   (let ([w-rx (receiver-clone rx)])
                     (match (os-thread-spawn #:types ((Receiver PoolJob) Unit)
                                             w-rx
                                             (lambda ([r : (Receiver PoolJob)])
                                               (pool-worker-loop r)))
                       [(Ok th)
                        (vec-push! workers th)
                        (recur (+ i 1))]
                       [(Err e)
                        (Some e)]))
                   (None)))])
        (match err-opt
          [(Some e)
           (sender-close! tx)
           (vec-clear! workers)
           (Err e)]
          [(None)
           (Ok (ThreadPool tx workers num-workers))])))))

(define-fn (thread-pool-default) -> (Result ThreadPool OsError)
  #:effects (OsThread)
  (let* ([cpus (os-cpu-count)]
         [n    (if (> cpus 0) cpus 1)])
    (thread-pool-new n)))

(define-fn (thread-pool-size [pool : (Ref ThreadPool)]) -> u64
  (field pool num-workers))

;; Idempotent explicit shutdown: closes the job queue and joins every worker thread.
(define-fn (thread-pool-shutdown! [pool : (Mut ThreadPool)]) -> Unit
  #:effects (OsThread)
  (perform OsThread)
  (sender-close! (field pool tx))
  (let-view #:mut ([ws (field pool workers)])
    (loop ()
      (match (vec-pop! ws)
        [(VecNone) (void)]
        [(VecSome th)
         (let ([_r (os-thread-join th)])
           (void))
         (recur)]))))

;; Enqueue a fire-and-forget job taking owned `arg : A`.
;; Returns `#t` if enqueued, `#f` if the pool is already shut down (cleanly dropping `arg`).
(define-fn (thread-pool-execute! #:forall ([A #:send])
                                 [pool : (Ref ThreadPool)]
                                 [arg : A]
                                 [f : (Fn #:send #:static ([a : A]) -> Unit)]) -> bool
  (unsafe
    (let ([arg-ptr (ptr-alloc-uninit A 1)])
      (ptr-write! arg-ptr arg)
      (let ([ok
             (closure-pack-cfn
               (lambda ()
                 (let ([a (ptr-read arg-ptr)])
                   (ptr-free! arg-ptr)
                   (f a)))
               (lambda ([entry : (CFn ((Ptr u8)) -> Unit)] [ctx : (Ptr u8)])
                 (match (sender-send! (field pool tx) (PoolJob entry ctx))
                   [(Ok _u) (trunc i64 1)]
                   [(Err job)
                    (let ([c (field job ctx)])
                      (unless (ptr-null? c)
                        (ptr-free! c)))
                    (trunc i64 0)])))])
        (if (= ok 1)
            #t
            (begin
              (ptr-drop! arg-ptr)
              (ptr-free! arg-ptr)
              #f))))))

;; ============================================================================
;; 2. Typed Future (`PoolFuture<R>`) & `thread-pool-submit!`
;; ============================================================================

(define-union FutureSlot #:forall (R)
  (FuturePending)
  (FutureReady [val : R])
  (FutureTaken))

(define-struct FutureState #:forall (R) #:layout c
  [mu : (Mutex (FutureSlot R))]
  [cv : Condvar])

;; Handle to an asynchronous computation producing `R` on a `ThreadPool`.
;; Sendable iff `R` is `#:send`; dropping an unread future automatically frees `R`
;; once the worker finishes and drops its shared reference.
(define-struct PoolFuture #:forall (R) #:layout c #:send
  [state : (Shared (FutureState R))])

(define-fn (future-slot-is-pending? #:forall (R) [slot : (Ref (FutureSlot R))]) -> bool
  (match slot
    [(FuturePending) #t]
    [(FutureReady _v) #f]
    [(FutureTaken) #f]))

(define-fn (future-slot-take! #:forall (R) [slot : (Mut (FutureSlot R))]) -> (Option R)
  (if (future-slot-is-pending? slot)
      (None)
      (unsafe
        (let* ([p   (mut-as-ptr slot)]
               [old (ptr-read p)])
          (ptr-write! p (FutureTaken))
          (match old
            [(FutureReady v) (Some v)]
            [(FuturePending) (None)]
            [(FutureTaken)   (None)])))))

(define-fn (future-state-complete! #:forall (R)
                                   [st : (Ref (Shared (FutureState R)))]
                                   [val : R]) -> Unit
  (let-view ([fs (shared-deref st)])
    (let-view ([slot (mutex-lock-view (field fs mu))])
      (mut-set! slot (FutureReady val))
      (condvar-broadcast! (field fs cv)))))

(define-fn (thread-pool-submit! #:forall ([A #:send] [R #:send])
                                [pool : (Ref ThreadPool)]
                                [arg : A]
                                [f : (Fn #:send #:static ([a : A]) -> R)]) -> (Option (PoolFuture R))
  (unsafe
    (let* ([init : (FutureSlot R) (FuturePending)]
           [st-caller : (Shared (FutureState R))
            (share (FutureState (mutex-new init) (condvar-new)))]
           [st-worker : (Shared (FutureState R)) (shared-clone st-caller)]
           [arg-ptr (ptr-alloc-uninit A 1)]
           [st-ptr  (ptr-alloc-uninit (Shared (FutureState R)) 1)])
      (ptr-write! arg-ptr arg)
      (ptr-write! st-ptr st-worker)
      (let ([ok
             (closure-pack-cfn
               (lambda ()
                 (let ([a  (ptr-read arg-ptr)]
                       [st (ptr-read st-ptr)])
                   (ptr-free! arg-ptr)
                   (ptr-free! st-ptr)
                   (let ([res (f a)])
                     (future-state-complete! st res))))
               (lambda ([entry : (CFn ((Ptr u8)) -> Unit)] [ctx : (Ptr u8)])
                 (match (sender-send! (field pool tx) (PoolJob entry ctx))
                   [(Ok _u) (trunc i64 1)]
                   [(Err job)
                    (let ([c (field job ctx)])
                      (unless (ptr-null? c)
                        (ptr-free! c)))
                    (trunc i64 0)])))])
        (if (= ok 1)
            (Some (PoolFuture st-caller))
            (begin
              (ptr-drop! arg-ptr)
              (ptr-free! arg-ptr)
              (ptr-drop! st-ptr)
              (ptr-free! st-ptr)
              (None)))))))

(define-fn (pool-future-wait #:forall (R) [fut : (PoolFuture R)]) -> (Option R)
  (let-view ([fs (shared-deref (field fut state))])
    (let-view ([(slot tok) (mutex-lock-cond-view (field fs mu))])
      (loop ()
        (if (future-slot-is-pending? slot)
            (begin
              (condvar-wait! (field fs cv) tok slot)
              (recur))
            (future-slot-take! slot))))))

(define-fn (pool-future-is-ready? #:forall (R) [fut : (Ref (PoolFuture R))]) -> bool
  (let-view ([fs (shared-deref (field fut state))])
    (let-view ([slot (mutex-lock-view (field fs mu))])
      (not (future-slot-is-pending? slot)))))

;; ============================================================================
;; 3. Scoped Pool Tasks (`PoolScope` with `#:scoped-to`)
;; ============================================================================

(define-struct PoolScopeCounter #:layout c
  [mu : (Mutex u64)]
  [cv : Condvar])

;; Non-`#:send` (enforced by raw `(Ptr u8)` marker field) scoped task barrier.
;; `#:drop` blocks until every task spawned on this scope completes, guaranteeing
;; that outer borrowed data captured by `#:scoped-to` closures always outlives
;; every worker execution.
(define-struct PoolScope #:layout c #:drop pool-scope-drop
  [tx       : (Sender PoolJob)]
  [counter  : (Shared PoolScopeCounter)]
  [not-send : (Ptr u8)])

(define-fn (pool-scope-counter-inc! [ctr : (Ref (Shared PoolScopeCounter))]) -> Unit
  (let-view ([c (shared-deref ctr)])
    (let-view ([pending (mutex-lock-view (field c mu))])
      (mut-set! pending (+ (deref pending) 1)))))

(define-fn (pool-scope-counter-done! [ctr : (Ref (Shared PoolScopeCounter))]) -> Unit
  (let-view ([c (shared-deref ctr)])
    (let-view ([pending (mutex-lock-view (field c mu))])
      (let ([cur (deref pending)])
        (when (> cur 0)
          (let ([next (- cur 1)])
            (mut-set! pending next)
            (when (= next 0)
              (condvar-broadcast! (field c cv)))))))))

(define-fn (pool-scope-counter-wait! [ctr : (Ref (Shared PoolScopeCounter))]) -> Unit
  (let-view ([c (shared-deref ctr)])
    (let-view ([(pending tok) (mutex-lock-cond-view (field c mu))])
      (loop ()
        (when (> (deref pending) 0)
          (condvar-wait! (field c cv) tok pending)
          (recur))))))

(define-fn (pool-scope-drop [sc : (Mut PoolScope)]) -> Unit
  (pool-scope-counter-wait! (field sc counter)))

(define-fn (pool-scope-new-internal [pool : (Ref ThreadPool)]) -> PoolScope
  (unsafe
    (PoolScope (sender-clone (field pool tx))
               (share (PoolScopeCounter (mutex-new (trunc u64 0)) (condvar-new)))
               (null-ptr u8))))

(define-fn (thread-pool-scope #:forall ([R #:linear])
                              [pool : (Ref ThreadPool)]
                              [body : (Fn ([sc : (Mut PoolScope)]) -> R)]) -> R
  (let ([sc (pool-scope-new-internal pool)])
    (body sc)))

(define-fn (pool-scope-spawn! [sc : (Mut PoolScope)]
                              [f : (Fn #:send () -> Unit) #:scoped-to sc]) -> bool
  (if (sender-is-closed? (field sc tx))
      #f
      (unsafe
        (let* ([ctr-worker : (Shared PoolScopeCounter) (shared-clone (field sc counter))]
               [ctr-ptr    (ptr-alloc-uninit (Shared PoolScopeCounter) 1)])
          (ptr-write! ctr-ptr ctr-worker)
          (pool-scope-counter-inc! (field sc counter))
          (let ([ok
                 (closure-pack-cfn
                   (lambda ()
                     (let ([ctr (ptr-read ctr-ptr)])
                       (ptr-free! ctr-ptr)
                       (f)
                       (pool-scope-counter-done! ctr)))
                   (lambda ([entry : (CFn ((Ptr u8)) -> Unit)] [ctx : (Ptr u8)])
                     (match (sender-send! (field sc tx) (PoolJob entry ctx))
                       [(Ok _u) (trunc i64 1)]
                       [(Err job)
                        (let ([c (field job ctx)])
                          (unless (ptr-null? c)
                            (ptr-free! c)))
                        (trunc i64 0)])))])
            (if (= ok 1)
                #t
                (begin
                  (pool-scope-counter-done! (field sc counter))
                  (ptr-drop! ctr-ptr)
                  (ptr-free! ctr-ptr)
                  #f)))))))

;; ============================================================================
;; 4. Z3-Checked Data Parallelism (Zero `unsafe` for Callers!)
;; ============================================================================

;; Partition `[0, total)` into disjoint chunks `[start, start + len)` with
;; `len > 0` and `start + len <= total`, executing `f` across `pool` and waiting
;; until all chunks finish.
(define-fn (par-for [pool : (Ref ThreadPool)]
                    [total : u64]
                    [chunk-size : u64]
                    [f : (Fn #:send ([start : u64] [len : u64]) -> Unit)]) -> Unit
  #:requires (> chunk-size 0)
  (when (> total 0)
    (if (or (<= total chunk-size)
            (<= (field pool num-workers) 1)
            (sender-is-closed? (field pool tx)))
        (loop ([off : u64 0]) #:invariant (<= off total)
          (when (< off total)
            (let* ([rem  (- total off)]
                   [clen (if (< rem chunk-size) rem chunk-size)])
              (f off clen)
              (recur (+ off clen)))))
        (let ([sc (pool-scope-new-internal pool)])
          (loop ([off : u64 0]) #:invariant (<= off total)
            (when (< off total)
              (let* ([rem  (- total off)]
                     [clen (if (< rem chunk-size) rem chunk-size)])
                (unsafe
                  (let* ([ctr-worker : (Shared PoolScopeCounter) (shared-clone (field sc counter))]
                         [ctr-ptr    (ptr-alloc-uninit (Shared PoolScopeCounter) 1)])
                    (ptr-write! ctr-ptr ctr-worker)
                    (pool-scope-counter-inc! (field sc counter))
                    (let ([ok
                           (closure-pack-cfn
                             (lambda ()
                               (let ([ctr (ptr-read ctr-ptr)])
                                 (ptr-free! ctr-ptr)
                                 (f off clen)
                                 (pool-scope-counter-done! ctr)))
                             (lambda ([entry : (CFn ((Ptr u8)) -> Unit)] [ctx : (Ptr u8)])
                               (match (sender-send! (field sc tx) (PoolJob entry ctx))
                                 [(Ok _u) (trunc i64 1)]
                                 [(Err job)
                                  (let ([c (field job ctx)])
                                    (unless (ptr-null? c)
                                      (ptr-free! c)))
                                  (trunc i64 0)])))])
                      (when (= ok 0)
                        (pool-scope-counter-done! (field sc counter))
                        (ptr-drop! ctr-ptr)
                        (ptr-free! ctr-ptr)
                        (f off clen)))))
                (recur (+ off clen)))))))))

;; Split immutable `(Ref (Slice T n))` into disjoint `(Ref (Slice T clen))` chunks
;; and run `f(chunk-idx, chunk, clen)` across `pool`.
(define-fn (par-for-chunks #:forall ([T #:send])
                           [pool : (Ref ThreadPool)]
                           [s : (Ref (Slice T n))]
                           [n : u64]
                           [chunk-size : u64]
                           [f : (Fn #:send ([chunk-idx : u64] [chunk : (Ref (Slice T clen))] [clen : u64]) -> Unit)]) -> Unit
  #:requires (> chunk-size 0)
  (when (> n 0)
    (if (or (<= n chunk-size)
            (<= (field pool num-workers) 1)
            (sender-is-closed? (field pool tx)))
        (loop ([chunk-idx : u64 0] [off : u64 0])
          #:invariant (and (<= off n) (<= chunk-idx off))
          (when (< off n)
            (let* ([rem  (- n off)]
                   [clen (if (< rem chunk-size) rem chunk-size)])
              (let-view ([sub (sub-slice s off clen)])
                (f chunk-idx sub clen))
              (recur (+ chunk-idx 1) (+ off clen)))))
        (unsafe
          (let ([base (slice-as-ptr s)]
                [sc   (pool-scope-new-internal pool)])
            (loop ([chunk-idx : u64 0] [off : u64 0])
              #:invariant (and (<= off n) (<= chunk-idx off))
              (when (< off n)
                (let* ([rem        (- n off)]
                       [clen       (if (< rem chunk-size) rem chunk-size)]
                       [chunk-ptr  (ptr-add base off)]
                       [ctr-worker : (Shared PoolScopeCounter) (shared-clone (field sc counter))]
                       [ctr-ptr    (ptr-alloc-uninit (Shared PoolScopeCounter) 1)])
                  (ptr-write! ctr-ptr ctr-worker)
                  (pool-scope-counter-inc! (field sc counter))
                  (let ([ok
                         (closure-pack-cfn
                           (lambda ()
                             (let ([ctr (ptr-read ctr-ptr)])
                               (ptr-free! ctr-ptr)
                               (let ([chunk (slice-from-raw-parts chunk-ptr clen)])
                                 (f chunk-idx chunk clen))
                               (pool-scope-counter-done! ctr)))
                           (lambda ([entry : (CFn ((Ptr u8)) -> Unit)] [ctx : (Ptr u8)])
                             (match (sender-send! (field sc tx) (PoolJob entry ctx))
                               [(Ok _u) (trunc i64 1)]
                               [(Err job)
                                (let ([c (field job ctx)])
                                  (unless (ptr-null? c)
                                    (ptr-free! c)))
                                (trunc i64 0)])))])
                    (when (= ok 0)
                      (pool-scope-counter-done! (field sc counter))
                      (ptr-drop! ctr-ptr)
                      (ptr-free! ctr-ptr)
                      (let ([chunk (slice-from-raw-parts chunk-ptr clen)])
                        (f chunk-idx chunk clen))))
                  (recur (+ chunk-idx 1) (+ off clen))))))))))

;; Split mutable `(Mut (Slice T n))` into mathematically disjoint
;; `(Mut (Slice T clen))` sub-slices (`off = chunk-idx * chunk-size`,
;; `clen = min(chunk-size, n - off)`) and run `f(chunk-idx, chunk, clen)` in
;; parallel across `pool`. Because `f` is `#:send`, callers cannot mutably
;; capture outer state; each worker owns exclusive mutable access to its chunk.
(define-fn (par-for-chunks-mut #:forall ([T #:send])
                               [pool : (Ref ThreadPool)]
                               [s : (Mut (Slice T n))]
                               [n : u64]
                               [chunk-size : u64]
                               [f : (Fn #:send ([chunk-idx : u64] [chunk : (Mut (Slice T clen))] [clen : u64]) -> Unit)]) -> Unit
  #:requires (> chunk-size 0)
  (when (> n 0)
    (if (or (<= n chunk-size)
            (<= (field pool num-workers) 1)
            (sender-is-closed? (field pool tx)))
        (loop ([chunk-idx : u64 0] [off : u64 0])
          #:invariant (and (<= off n) (<= chunk-idx off))
          (when (< off n)
            (let* ([rem  (- n off)]
                   [clen (if (< rem chunk-size) rem chunk-size)])
              (let-view #:mut ([sub (sub-slice s off clen)])
                (f chunk-idx sub clen))
              (recur (+ chunk-idx 1) (+ off clen)))))
        (unsafe
          (let ([base (slice-as-ptr s)]
                [sc   (pool-scope-new-internal pool)])
            (loop ([chunk-idx : u64 0] [off : u64 0])
              #:invariant (and (<= off n) (<= chunk-idx off))
              (when (< off n)
                (let* ([rem        (- n off)]
                       [clen       (if (< rem chunk-size) rem chunk-size)]
                       [chunk-ptr  (ptr-add base off)]
                       [ctr-worker : (Shared PoolScopeCounter) (shared-clone (field sc counter))]
                       [ctr-ptr    (ptr-alloc-uninit (Shared PoolScopeCounter) 1)])
                  (ptr-write! ctr-ptr ctr-worker)
                  (pool-scope-counter-inc! (field sc counter))
                  (let ([ok
                         (closure-pack-cfn
                           (lambda ()
                             (let ([ctr (ptr-read ctr-ptr)])
                               (ptr-free! ctr-ptr)
                               (let ([chunk (slice-from-raw-parts chunk-ptr clen)])
                                 (f chunk-idx chunk clen))
                               (pool-scope-counter-done! ctr)))
                           (lambda ([entry : (CFn ((Ptr u8)) -> Unit)] [ctx : (Ptr u8)])
                             (match (sender-send! (field sc tx) (PoolJob entry ctx))
                               [(Ok _u) (trunc i64 1)]
                               [(Err job)
                                (let ([c (field job ctx)])
                                  (unless (ptr-null? c)
                                    (ptr-free! c)))
                                (trunc i64 0)])))])
                    (when (= ok 0)
                      (pool-scope-counter-done! (field sc counter))
                      (ptr-drop! ctr-ptr)
                      (ptr-free! ctr-ptr)
                      (let ([chunk (slice-from-raw-parts chunk-ptr clen)])
                        (f chunk-idx chunk clen))))
                  (recur (+ chunk-idx 1) (+ off clen))))))))))

;; Parallel slice transform producing an owned `(Vec U)` of length `n` in exact
;; input order. Works for both scalar `U` and heap-owned `#:send` resources
;; (e.g. `(Vec u64)`).
(define-fn (par-map #:forall ([T #:send] [U #:send])
                    [pool : (Ref ThreadPool)]
                    [s : (Ref (Slice T n))]
                    [n : u64]
                    [chunk-size : u64]
                    [f : (Fn #:send ([elem : (Ref T)]) -> U)]) -> (Vec U)
  #:requires (> chunk-size 0)
  (if (= n 0)
      (vec-new #:types (U))
      (if (or (<= n chunk-size)
              (<= (field pool num-workers) 1)
              (sender-is-closed? (field pool tx)))
          (let ([out : (Vec U) (vec-with-cap #:types (U) n)])
            (for-index ([i n])
              (let-view ([elem (slice-at s i)])
                (vec-push! out (f elem))))
            out)
          (unsafe
            (let ([in-base  (slice-as-ptr s)]
                  [out-base (ptr-alloc-uninit U n)])
              (let ([sc (pool-scope-new-internal pool)])
                (loop ([off : u64 0]) #:invariant (<= off n)
                  (when (< off n)
                    (let* ([rem        (- n off)]
                           [clen       (if (< rem chunk-size) rem chunk-size)]
                           [in-chunk   (ptr-add in-base off)]
                           [out-chunk  (ptr-add out-base off)]
                           [ctr-worker : (Shared PoolScopeCounter) (shared-clone (field sc counter))]
                           [ctr-ptr    (ptr-alloc-uninit (Shared PoolScopeCounter) 1)])
                      (ptr-write! ctr-ptr ctr-worker)
                      (pool-scope-counter-inc! (field sc counter))
                      (let ([ok
                             (closure-pack-cfn
                               (lambda ()
                                 (let ([ctr (ptr-read ctr-ptr)])
                                   (ptr-free! ctr-ptr)
                                   (let ([in-sl (slice-from-raw-parts in-chunk clen)])
                                     (for-index ([i clen])
                                       (let-view ([elem (slice-at in-sl i)])
                                         (ptr-write! (ptr-add out-chunk i) (f elem)))))
                                   (pool-scope-counter-done! ctr)))
                               (lambda ([entry : (CFn ((Ptr u8)) -> Unit)] [ctx : (Ptr u8)])
                                 (match (sender-send! (field sc tx) (PoolJob entry ctx))
                                   [(Ok _u) (trunc i64 1)]
                                   [(Err job)
                                    (let ([c (field job ctx)])
                                      (unless (ptr-null? c)
                                        (ptr-free! c)))
                                    (trunc i64 0)])))])
                        (when (= ok 0)
                          (pool-scope-counter-done! (field sc counter))
                          (ptr-drop! ctr-ptr)
                          (ptr-free! ctr-ptr)
                          (let ([in-sl (slice-from-raw-parts in-chunk clen)])
                            (for-index ([i clen])
                              (let-view ([elem (slice-at in-sl i)])
                                (ptr-write! (ptr-add out-chunk i) (f elem)))))))
                      (recur (+ off clen))))))
              (Vec out-base n n))))))
