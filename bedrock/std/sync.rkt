#lang bedrock

;; Safe OS Synchronization Primitives (`Mutex<T>`, `ReentrantMutex<T>`, `RwLock<T>`,
;; `Condvar`, `Semaphore`, `Barrier`, `Latch`, `WaitFlag`) (`bedrock/std/sync`).
;;
;; Encapsulates POSIX `pthread_mutex_t` / `PTHREAD_MUTEX_RECURSIVE` / `pthread_rwlock_t` /
;; `pthread_cond_t` (with single-threaded freestanding WASM stubs and multi-threaded
;; Racket reference-model shims) behind `bedrock/unsafe`, so all callers require ZERO `unsafe`:
;;   - `(Mutex T)` (`#:send` iff `T` is sendable, deterministic `#:drop`)
;;   - `mutex-new`, `mutex-lock-view`, `mutex-lock-cond-view`,
;;     `mutex-with-lock`, `mutex-with-lock-cond`, `mutex-try-with-lock`
;;   - `(ReentrantMutex T)` (`#:send` iff `T` is sendable, deterministic `#:drop`):
;;     reentrant recursive lock lending `(Ref T)` to arbitrary same-thread nesting depth,
;;     plus dynamically-checked non-overlapping `(Mut T)` access:
;;     `rmutex-new`, `rmutex-lock-view`, `rmutex-with-lock`, `rmutex-try-with-lock`,
;;     `rmutex-lock-mut-view`, `rmutex-with-mut`, `rmutex-try-with-mut`
;;   - `(RwLock T)` (`#:send` iff `T` is sendable, deterministic `#:drop`):
;;     multi-reader / exclusive-writer lock:
;;     `rwlock-new`, `rwlock-read-view`, `rwlock-write-view`,
;;     `rwlock-with-read`, `rwlock-with-write`, `rwlock-try-with-read`, `rwlock-try-with-write`
;;   - `Condvar` (`#:send`, deterministic `#:drop`):
;;     `condvar-new`, `condvar-wait!`, `condvar-timedwait-ns!`,
;;     `condvar-signal!`, `condvar-broadcast!`
;;   - 0-`unsafe` coordination primitives (structurally `#:send`, deterministic drop):
;;     - `Semaphore`: `semaphore-new`, `semaphore-acquire!`, `semaphore-try-acquire!`,
;;       `semaphore-acquire-timeout-ns!`, `semaphore-release!`, `semaphore-available`
;;     - `Barrier`: `barrier-new`, `barrier-wait!`, `barrier-parties`
;;     - `Latch`: `latch-new`, `latch-count-down!`, `latch-wait!`,
;;       `latch-wait-timeout-ns!`, `latch-is-ready?`, `latch-count`
;;     - `WaitFlag`: `wait-flag-new`, `wait-flag-set!`, `wait-flag-reset!`,
;;       `wait-flag-is-set?`, `wait-flag-wait!`, `wait-flag-wait-timeout-ns!`
;;
;; Code that holds a lock from here must not suspend: other fibers of the same thread
;; may want it, and would block the thread for ever. The lock views and the callbacks of
;; the `…-with-…` functions are `#:no-suspend`, so the compiler refuses it.
;;
;; Note: RAII lock tokens are intentionally NOT `#:send`, and their constructors are private
;; to this module — statically preventing `condvar-wait!` from ever being called without
;; holding a locked `Mutex`.

(require bedrock/unsafe)

(provide Mutex
         MutexLockToken
         ReentrantMutex
         RwLock
         Condvar
         mutex-new
         mutex-lock-view
         mutex-lock-cond-view
         mutex-with-lock
         mutex-with-lock-cond
         mutex-try-with-lock
         rmutex-new
         rmutex-lock-view
         rmutex-with-lock
         rmutex-try-with-lock
         rmutex-lock-mut-view
         rmutex-with-mut
         rmutex-try-with-mut
         rwlock-new
         rwlock-read-view
         rwlock-write-view
         rwlock-with-read
         rwlock-with-write
         rwlock-try-with-read
         rwlock-try-with-write
         condvar-new
         condvar-wait!
         condvar-timedwait-ns!
         condvar-signal!
         condvar-broadcast!
         Semaphore
         semaphore-new
         semaphore-acquire!
         semaphore-try-acquire!
         semaphore-acquire-timeout-ns!
         semaphore-release!
         semaphore-available
         Barrier
         barrier-new
         barrier-wait!
         barrier-parties
         Latch
         latch-new
         latch-count-down!
         latch-wait!
         latch-wait-timeout-ns!
         latch-is-ready?
         latch-count
         WaitFlag
         wait-flag-new
         wait-flag-set!
         wait-flag-reset!
         wait-flag-is-set?
         wait-flag-wait!
         wait-flag-wait-timeout-ns!)

(import-c (bedrock_mutex_new) -> i64)
(import-c (bedrock_mutex_free [h : i64]) -> Unit)
(import-c (bedrock_mutex_lock [h : i64]) -> Unit)
(import-c (bedrock_mutex_trylock [h : i64]) -> i32)
(import-c (bedrock_mutex_unlock [h : i64]) -> Unit)

(import-c (bedrock_rmutex_new) -> i64)
(import-c (bedrock_rmutex_free [h : i64]) -> Unit)
(import-c (bedrock_rmutex_lock [h : i64]) -> Unit)
(import-c (bedrock_rmutex_trylock [h : i64]) -> i32)
(import-c (bedrock_rmutex_unlock [h : i64]) -> Unit)

(import-c (bedrock_rwlock_new) -> i64)
(import-c (bedrock_rwlock_free [h : i64]) -> Unit)
(import-c (bedrock_rwlock_rdlock [h : i64]) -> Unit)
(import-c (bedrock_rwlock_tryrdlock [h : i64]) -> i32)
(import-c (bedrock_rwlock_wrlock [h : i64]) -> Unit)
(import-c (bedrock_rwlock_trywrlock [h : i64]) -> i32)
(import-c (bedrock_rwlock_unlock [h : i64]) -> Unit)

(import-c (bedrock_sync_trap [code : i32]) -> Never)

(import-c (bedrock_cond_new) -> i64)
(import-c (bedrock_cond_free [h : i64]) -> Unit)
(import-c (bedrock_cond_wait [cv : i64] [mu : i64] [barrier : (Ptr u8)]) -> Unit)
(import-c (bedrock_cond_timedwait_ns [cv : i64] [mu : i64] [timeout_ns : u64] [barrier : (Ptr u8)]) -> i32)
(import-c (bedrock_cond_signal [cv : i64]) -> Unit)
(import-c (bedrock_cond_broadcast [cv : i64]) -> Unit)

;; RAII unlock guard — NOT `#:send` (enforced by raw `(Ptr u8)` marker field), private constructor.
(define-struct MutexLockToken #:layout c #:drop mutex-lock-token-drop
  [raw      : i64]
  [not-send : (Ptr u8)])

(define-fn (mutex-lock-token-drop [tok : (Mut MutexLockToken)]) -> Unit
  (let ([h (field tok raw)])
    (when (!= h 0)
      (set-field! tok raw 0)
      (bedrock_mutex_unlock h))))

;; Mutual-exclusion cell owning a heap-allocated `T` so `(Ref (Mutex T))` can
;; safely lend `(Mut T)` while locked across threads.
(define-struct Mutex #:forall (T) #:layout c #:drop mutex-drop #:send
  [raw : i64]
  [val : (Ptr T)])

(define-fn (mutex-drop #:forall (T) [mu : (Mut (Mutex T))]) -> Unit
  (unsafe
    (let ([p (field mu val)]
          [h (field mu raw)])
      (set-field! mu val (null-ptr T))
      (set-field! mu raw 0)
      (unless (ptr-null? p)
        (ptr-drop! p)
        (ptr-free! p))
      (when (!= h 0)
        (bedrock_mutex_free h)))))

(define-fn (mutex-new #:forall (T) [val : T]) -> (Mutex T)
  (unsafe
    (let ([p (ptr-alloc T 1)]
          [h (bedrock_mutex_new)])
      (ptr-write! p val)
      (Mutex h p))))

(define-view (mutex-lock-view #:forall (T) [mu : (Ref (Mutex T))])
  -> [val : (Mut T)]
  #:no-suspend
  (unsafe
    (let ([h (field mu raw)])
      (bedrock_mutex_lock h)
      (let ([_tok (MutexLockToken h (null-ptr u8))]
            [s    (slice-from-raw-parts (field mu val) 1)])
        (let-view #:mut ([r (slice-at s 0)])
          (yield r))))))

(define-view (mutex-lock-cond-view #:forall (T) [mu : (Ref (Mutex T))])
  -> ([val : (Mut T)] [tok : (Mut MutexLockToken)])
  #:no-suspend
  (unsafe
    (let ([h (field mu raw)])
      (bedrock_mutex_lock h)
      (let ([t (MutexLockToken h (null-ptr u8))]
            [s (slice-from-raw-parts (field mu val) 1)])
        (let-view #:mut ([r (slice-at s 0)])
          (yield r t))))))

(define-fn (mutex-with-lock #:forall (T R)
                            [mu : (Ref (Mutex T))]
                            [f  : (Fn #:no-suspend ([val : (Mut T)]) -> R)]) -> R
  (unsafe
    (let ([h (field mu raw)])
      (bedrock_mutex_lock h)
      (let ([_tok (MutexLockToken h (null-ptr u8))]
            [s    (slice-from-raw-parts (field mu val) 1)])
        (let-view #:mut ([r (slice-at s 0)])
          (f r))))))

(define-fn (mutex-with-lock-cond #:forall (T R)
                                 [mu : (Ref (Mutex T))]
                                 [f  : (Fn #:no-suspend ([val : (Mut T)] [tok : (Mut MutexLockToken)]) -> R)]) -> R
  (unsafe
    (let ([h (field mu raw)])
      (bedrock_mutex_lock h)
      (let ([t (MutexLockToken h (null-ptr u8))]
            [s (slice-from-raw-parts (field mu val) 1)])
        (let-view #:mut ([r (slice-at s 0)])
          (f r t))))))

(define-fn (mutex-try-with-lock #:forall (T R)
                                [mu      : (Ref (Mutex T))]
                                [f       : (Fn #:no-suspend ([val : (Mut T)]) -> R)]
                                [default : R]) -> R
  (unsafe
    (let ([h (field mu raw)])
      (if (= (bedrock_mutex_trylock h) 0)
          default
          (let ([_tok (MutexLockToken h (null-ptr u8))]
                [s    (slice-from-raw-parts (field mu val) 1)])
            (let-view #:mut ([r (slice-at s 0)])
              (f r)))))))

;; Condition variable (`#:send`, deterministic `#:drop`).
(define-struct Condvar #:layout c #:drop condvar-drop #:send
  [raw : i64])

(define-fn (condvar-drop [cv : (Mut Condvar)]) -> Unit
  (let ([h (field cv raw)])
    (when (!= h 0)
      (set-field! cv raw 0)
      (bedrock_cond_free h))))

(define-fn (condvar-new) -> Condvar
  (Condvar (bedrock_cond_new)))

;; Wait on `cv` while atomically releasing the mutex represented by `tok`, re-acquiring
;; it before returning. Passing the guarded state `val : (Mut T)` establishes a sound
;; LLVM `noalias` dependency barrier so the optimizer never hoists loads of `val` across
;; the wait while another thread mutates it.
(define-fn (condvar-wait! #:forall (T)
                          [cv  : (Ref Condvar)]
                          [tok : (Mut MutexLockToken)]
                          [val : (Mut T)]) -> Unit
  (unsafe
    (bedrock_cond_wait (field cv raw) (field tok raw) (ptr-cast u8 (mut-as-ptr val)))))

;; Returns `#t` if signaled (or spurious wake), `#f` if timed out.
(define-fn (condvar-timedwait-ns! #:forall (T)
                                  [cv         : (Ref Condvar)]
                                  [tok        : (Mut MutexLockToken)]
                                  [val        : (Mut T)]
                                  [timeout-ns : u64]) -> bool
  (unsafe
    (!= (bedrock_cond_timedwait_ns (field cv raw) (field tok raw) timeout-ns
                                   (ptr-cast u8 (mut-as-ptr val)))
        0)))

(define-fn (condvar-signal! [cv : (Ref Condvar)]) -> Unit
  (bedrock_cond_signal (field cv raw)))

(define-fn (condvar-broadcast! [cv : (Ref Condvar)]) -> Unit
  (bedrock_cond_broadcast (field cv raw)))

;; ============================================================================
;; ReentrantMutex<T> — Recursive same-thread lock with sound borrow discipline
;; ============================================================================

;; Dynamically tracks active borrows while the recursive mutex is held by its owner
;; thread (protected by the mutex itself, so zero data races).
(define-struct RMutexState #:layout c
  [refs       : u64]
  [mut-active : u64])

(define-struct RMutexReadToken #:layout c #:drop rmutex-read-token-drop
  [raw   : i64]
  [state : (Ptr RMutexState)])

(define-fn (rmutex-read-token-drop [tok : (Mut RMutexReadToken)]) -> Unit
  (unsafe
    (let ([h  (field tok raw)]
          [sp (field tok state)])
      (when (!= h 0)
        (set-field! tok raw 0)
        (set-field! tok state (null-ptr RMutexState))
        (unless (ptr-null? sp)
          (let ([st (ptr-read sp)])
            (when (> (field st refs) 0)
              (ptr-write! sp (RMutexState (- (field st refs) 1) (field st mut-active))))))
        (bedrock_rmutex_unlock h)))))

(define-struct RMutexMutToken #:layout c #:drop rmutex-mut-token-drop
  [raw   : i64]
  [state : (Ptr RMutexState)])

(define-fn (rmutex-mut-token-drop [tok : (Mut RMutexMutToken)]) -> Unit
  (unsafe
    (let ([h  (field tok raw)]
          [sp (field tok state)])
      (when (!= h 0)
        (set-field! tok raw 0)
        (set-field! tok state (null-ptr RMutexState))
        (unless (ptr-null? sp)
          (ptr-write! sp (RMutexState 0 0)))
        (bedrock_rmutex_unlock h)))))

(define-struct ReentrantMutex #:forall (T) #:layout c #:drop rmutex-drop #:send
  [raw   : i64]
  [state : (Ptr RMutexState)]
  [val   : (Ptr T)])

(define-fn (rmutex-drop #:forall (T) [rm : (Mut (ReentrantMutex T))]) -> Unit
  (unsafe
    (let ([p  (field rm val)]
          [sp (field rm state)]
          [h  (field rm raw)])
      (set-field! rm val (null-ptr T))
      (set-field! rm state (null-ptr RMutexState))
      (set-field! rm raw 0)
      (unless (ptr-null? p)
        (ptr-drop! p)
        (ptr-free! p))
      (unless (ptr-null? sp)
        (ptr-free! sp))
      (when (!= h 0)
        (bedrock_rmutex_free h)))))

(define-fn (rmutex-new #:forall (T) [val : T]) -> (ReentrantMutex T)
  (unsafe
    (let ([p  (ptr-alloc T 1)]
          [sp (ptr-alloc RMutexState 1)]
          [h  (bedrock_rmutex_new)])
      (ptr-write! p val)
      (ptr-write! sp (RMutexState 0 0))
      (ReentrantMutex h sp p))))

(define-view (rmutex-lock-view #:forall (T) [rm : (Ref (ReentrantMutex T))])
  -> [val : (Ref T)]
  #:no-suspend
  (unsafe
    (let ([h  (field rm raw)]
          [sp (field rm state)])
      (bedrock_rmutex_lock h)
      (let ([st (ptr-read sp)])
        (when (!= (field st mut-active) 0)
          (bedrock_rmutex_unlock h)
          (bedrock_sync_trap 1))
        (ptr-write! sp (RMutexState (+ (field st refs) 1) 0))
        (let ([_tok (RMutexReadToken h sp)]
              [s    (slice-from-raw-parts (field rm val) 1)])
          (let-view ([r (slice-at s 0)])
            (yield r)))))))

(define-fn (rmutex-with-lock #:forall (T R)
                             [rm : (Ref (ReentrantMutex T))]
                             [f  : (Fn #:no-suspend ([val : (Ref T)]) -> R)]) -> R
  (unsafe
    (let ([h  (field rm raw)]
          [sp (field rm state)])
      (bedrock_rmutex_lock h)
      (let ([st (ptr-read sp)])
        (when (!= (field st mut-active) 0)
          (bedrock_rmutex_unlock h)
          (bedrock_sync_trap 1))
        (ptr-write! sp (RMutexState (+ (field st refs) 1) 0))
        (let ([_tok (RMutexReadToken h sp)]
              [s    (slice-from-raw-parts (field rm val) 1)])
          (let-view ([r (slice-at s 0)])
            (f r)))))))

(define-fn (rmutex-try-with-lock #:forall (T R)
                                 [rm      : (Ref (ReentrantMutex T))]
                                 [f       : (Fn #:no-suspend ([val : (Ref T)]) -> R)]
                                 [default : R]) -> R
  (unsafe
    (let ([h  (field rm raw)]
          [sp (field rm state)])
      (if (= (bedrock_rmutex_trylock h) 0)
          default
          (let ([st (ptr-read sp)])
            (if (!= (field st mut-active) 0)
                (begin
                  (bedrock_rmutex_unlock h)
                  default)
                (begin
                  (ptr-write! sp (RMutexState (+ (field st refs) 1) 0))
                  (let ([_tok (RMutexReadToken h sp)]
                        [s    (slice-from-raw-parts (field rm val) 1)])
                    (let-view ([r (slice-at s 0)])
                      (f r))))))))))

(define-view (rmutex-lock-mut-view #:forall (T) [rm : (Ref (ReentrantMutex T))])
  -> [val : (Mut T)]
  #:no-suspend
  (unsafe
    (let ([h  (field rm raw)]
          [sp (field rm state)])
      (bedrock_rmutex_lock h)
      (let ([st (ptr-read sp)])
        (when (or (!= (field st refs) 0) (!= (field st mut-active) 0))
          (bedrock_rmutex_unlock h)
          (bedrock_sync_trap 2))
        (ptr-write! sp (RMutexState 0 1))
        (let ([_tok (RMutexMutToken h sp)]
              [s    (slice-from-raw-parts (field rm val) 1)])
          (let-view #:mut ([r (slice-at s 0)])
            (yield r)))))))

(define-fn (rmutex-with-mut #:forall (T R)
                            [rm : (Ref (ReentrantMutex T))]
                            [f  : (Fn #:no-suspend ([val : (Mut T)]) -> R)]) -> R
  (unsafe
    (let ([h  (field rm raw)]
          [sp (field rm state)])
      (bedrock_rmutex_lock h)
      (let ([st (ptr-read sp)])
        (when (or (!= (field st refs) 0) (!= (field st mut-active) 0))
          (bedrock_rmutex_unlock h)
          (bedrock_sync_trap 2))
        (ptr-write! sp (RMutexState 0 1))
        (let ([_tok (RMutexMutToken h sp)]
              [s    (slice-from-raw-parts (field rm val) 1)])
          (let-view #:mut ([r (slice-at s 0)])
            (f r)))))))

(define-fn (rmutex-try-with-mut #:forall (T R)
                                [rm      : (Ref (ReentrantMutex T))]
                                [f       : (Fn #:no-suspend ([val : (Mut T)]) -> R)]
                                [default : R]) -> R
  (unsafe
    (let ([h  (field rm raw)]
          [sp (field rm state)])
      (if (= (bedrock_rmutex_trylock h) 0)
          default
          (let ([st (ptr-read sp)])
            (if (or (!= (field st refs) 0) (!= (field st mut-active) 0))
                (begin
                  (bedrock_rmutex_unlock h)
                  default)
                (begin
                  (ptr-write! sp (RMutexState 0 1))
                  (let ([_tok (RMutexMutToken h sp)]
                        [s    (slice-from-raw-parts (field rm val) 1)])
                    (let-view #:mut ([r (slice-at s 0)])
                      (f r))))))))))

;; ============================================================================
;; RwLock<T> — Multi-reader / exclusive-writer OS read-write lock
;; ============================================================================

;; RAII unlock guard — NOT `#:send` (enforced by raw `(Ptr u8)` marker field), private constructor.
(define-struct RwLockToken #:layout c #:drop rwlock-token-drop
  [raw      : i64]
  [not-send : (Ptr u8)])

(define-fn (rwlock-token-drop [tok : (Mut RwLockToken)]) -> Unit
  (let ([h (field tok raw)])
    (when (!= h 0)
      (set-field! tok raw 0)
      (bedrock_rwlock_unlock h))))

(define-struct RwLock #:forall (T) #:layout c #:drop rwlock-drop #:send
  [raw : i64]
  [val : (Ptr T)])

(define-fn (rwlock-drop #:forall (T) [rw : (Mut (RwLock T))]) -> Unit
  (unsafe
    (let ([p (field rw val)]
          [h (field rw raw)])
      (set-field! rw val (null-ptr T))
      (set-field! rw raw 0)
      (unless (ptr-null? p)
        (ptr-drop! p)
        (ptr-free! p))
      (when (!= h 0)
        (bedrock_rwlock_free h)))))

(define-fn (rwlock-new #:forall (T) [val : T]) -> (RwLock T)
  (unsafe
    (let ([p (ptr-alloc T 1)]
          [h (bedrock_rwlock_new)])
      (ptr-write! p val)
      (RwLock h p))))

(define-view (rwlock-read-view #:forall (T) [rw : (Ref (RwLock T))])
  -> [val : (Ref T)]
  #:no-suspend
  (unsafe
    (let ([h (field rw raw)])
      (bedrock_rwlock_rdlock h)
      (let ([_tok (RwLockToken h (null-ptr u8))]
            [s    (slice-from-raw-parts (field rw val) 1)])
        (let-view ([r (slice-at s 0)])
          (yield r))))))

(define-view (rwlock-write-view #:forall (T) [rw : (Ref (RwLock T))])
  -> [val : (Mut T)]
  #:no-suspend
  (unsafe
    (let ([h (field rw raw)])
      (bedrock_rwlock_wrlock h)
      (let ([_tok (RwLockToken h (null-ptr u8))]
            [s    (slice-from-raw-parts (field rw val) 1)])
        (let-view #:mut ([r (slice-at s 0)])
          (yield r))))))

(define-fn (rwlock-with-read #:forall (T R)
                             [rw : (Ref (RwLock T))]
                             [f  : (Fn #:no-suspend ([val : (Ref T)]) -> R)]) -> R
  (unsafe
    (let ([h (field rw raw)])
      (bedrock_rwlock_rdlock h)
      (let ([_tok (RwLockToken h (null-ptr u8))]
            [s    (slice-from-raw-parts (field rw val) 1)])
        (let-view ([r (slice-at s 0)])
          (f r))))))

(define-fn (rwlock-with-write #:forall (T R)
                              [rw : (Ref (RwLock T))]
                              [f  : (Fn #:no-suspend ([val : (Mut T)]) -> R)]) -> R
  (unsafe
    (let ([h (field rw raw)])
      (bedrock_rwlock_wrlock h)
      (let ([_tok (RwLockToken h (null-ptr u8))]
            [s    (slice-from-raw-parts (field rw val) 1)])
        (let-view #:mut ([r (slice-at s 0)])
          (f r))))))

(define-fn (rwlock-try-with-read #:forall (T R)
                                 [rw      : (Ref (RwLock T))]
                                 [f       : (Fn #:no-suspend ([val : (Ref T)]) -> R)]
                                 [default : R]) -> R
  (unsafe
    (let ([h (field rw raw)])
      (if (= (bedrock_rwlock_tryrdlock h) 0)
          default
          (let ([_tok (RwLockToken h (null-ptr u8))]
                [s    (slice-from-raw-parts (field rw val) 1)])
            (let-view ([r (slice-at s 0)])
              (f r)))))))

(define-fn (rwlock-try-with-write #:forall (T R)
                                  [rw      : (Ref (RwLock T))]
                                  [f       : (Fn #:no-suspend ([val : (Mut T)]) -> R)]
                                  [default : R]) -> R
  (unsafe
    (let ([h (field rw raw)])
      (if (= (bedrock_rwlock_trywrlock h) 0)
          default
          (let ([_tok (RwLockToken h (null-ptr u8))]
                [s    (slice-from-raw-parts (field rw val) 1)])
            (let-view #:mut ([r (slice-at s 0)])
              (f r)))))))

;; ============================================================================
;; 0-`unsafe` Coordination Primitives (`Semaphore`, `Barrier`, `Latch`, `WaitFlag`)
;; ============================================================================
;; Built purely on `Mutex`, `Condvar`, `MutexLockToken`, and safe lock views/combinators.
;; All four types are structurally `#:send` and deterministically dropped.

;; ----------------------------------------------------------------------------
;; Semaphore — Counting permit semaphore
;; ----------------------------------------------------------------------------

(define-struct Semaphore #:layout c
  [mu : (Mutex u64)]
  [cv : Condvar])

(define-fn (semaphore-new [initial : u64]) -> Semaphore
  (Semaphore (mutex-new initial) (condvar-new)))

(define-fn (semaphore-acquire! [s : (Ref Semaphore)]) -> Unit
  (let-view ([(cnt tok) (mutex-lock-cond-view (field s mu))])
    (loop ()
      (let ([cur (deref cnt)])
        (if (> cur 0)
            (mut-set! cnt (- cur 1))
            (begin
              (condvar-wait! (field s cv) tok cnt)
              (recur)))))))

(define-fn (semaphore-try-acquire! [s : (Ref Semaphore)]) -> bool
  (let-view ([cnt (mutex-lock-view (field s mu))])
    (let ([cur (deref cnt)])
      (if (> cur 0)
          (begin
            (mut-set! cnt (- cur 1))
            #t)
          #f))))

(define-fn (semaphore-acquire-timeout-ns! [s : (Ref Semaphore)] [timeout-ns : u64]) -> bool
  (if (= timeout-ns 0)
      (semaphore-try-acquire! s)
      (let-view ([(cnt tok) (mutex-lock-cond-view (field s mu))])
        (loop ()
          (let ([cur (deref cnt)])
            (if (> cur 0)
                (begin
                  (mut-set! cnt (- cur 1))
                  #t)
                (if (condvar-timedwait-ns! (field s cv) tok cnt timeout-ns)
                    (recur)
                    (let ([cur2 (deref cnt)])
                      (if (> cur2 0)
                          (begin
                            (mut-set! cnt (- cur2 1))
                            #t)
                          #f)))))))))

(define-fn (semaphore-release! [s : (Ref Semaphore)] [n : u64]) -> Unit
  (when (> n 0)
    (let-view ([cnt (mutex-lock-view (field s mu))])
      (let* ([cur  (deref cnt)]
             [sum  (+ cur n)]
             [next (if (< sum cur) #xffffffffffffffff sum)])
        (mut-set! cnt next)
        (if (> n 1)
            (condvar-broadcast! (field s cv))
            (condvar-signal! (field s cv)))))))

(define-fn (semaphore-available [s : (Ref Semaphore)]) -> u64
  (let-view ([cnt (mutex-lock-view (field s mu))])
    (deref cnt)))

;; ----------------------------------------------------------------------------
;; Barrier — Reusable N-party rendezvous barrier with generation counter
;; ----------------------------------------------------------------------------

(define-struct BarrierState #:layout c
  [arrived : u64]
  [gen     : u64])

(define-struct Barrier #:layout c
  [parties : u64]
  [mu      : (Mutex BarrierState)]
  [cv      : Condvar])

(define-fn (barrier-new [parties : u64]) -> Barrier
  #:requires (> parties 0)
  (Barrier parties (mutex-new (BarrierState 0 0)) (condvar-new)))

;; Blocks until `parties` threads arrive. Returns `#t` for the single leader
;; thread that completes the generation and `#f` for all other participants.
(define-fn (barrier-wait! [b : (Ref Barrier)]) -> bool
  (let ([parties (field b parties)])
    (let-view ([(st tok) (mutex-lock-cond-view (field b mu))])
      (let* ([my-gen       (field st gen)]
             [next-arrived (+ (field st arrived) 1)])
        (if (>= next-arrived parties)
            (begin
              (set-field! st arrived 0)
              (set-field! st gen (+ my-gen 1))
              (condvar-broadcast! (field b cv))
              #t)
            (begin
              (set-field! st arrived next-arrived)
              (loop ()
                (if (= (field st gen) my-gen)
                    (begin
                      (condvar-wait! (field b cv) tok st)
                      (recur))
                    #f))))))))

(define-fn (barrier-parties [b : (Ref Barrier)]) -> u64
  (field b parties))

;; ----------------------------------------------------------------------------
;; Latch — Single-use countdown latch
;; ----------------------------------------------------------------------------

(define-struct Latch #:layout c
  [mu : (Mutex u64)]
  [cv : Condvar])

(define-fn (latch-new [count : u64]) -> Latch
  (Latch (mutex-new count) (condvar-new)))

(define-fn (latch-count-down! [l : (Ref Latch)]) -> Unit
  (let-view ([cnt (mutex-lock-view (field l mu))])
    (let ([cur (deref cnt)])
      (when (> cur 0)
        (let ([next (- cur 1)])
          (mut-set! cnt next)
          (when (= next 0)
            (condvar-broadcast! (field l cv))))))))

(define-fn (latch-wait! [l : (Ref Latch)]) -> Unit
  (let-view ([(cnt tok) (mutex-lock-cond-view (field l mu))])
    (loop ()
      (when (> (deref cnt) 0)
        (condvar-wait! (field l cv) tok cnt)
        (recur)))))

(define-fn (latch-wait-timeout-ns! [l : (Ref Latch)] [timeout-ns : u64]) -> bool
  (if (= timeout-ns 0)
      (latch-is-ready? l)
      (let-view ([(cnt tok) (mutex-lock-cond-view (field l mu))])
        (loop ()
          (if (= (deref cnt) 0)
              #t
              (if (condvar-timedwait-ns! (field l cv) tok cnt timeout-ns)
                  (recur)
                  (= (deref cnt) 0)))))))

(define-fn (latch-is-ready? [l : (Ref Latch)]) -> bool
  (let-view ([cnt (mutex-lock-view (field l mu))])
    (= (deref cnt) 0)))

(define-fn (latch-count [l : (Ref Latch)]) -> u64
  (let-view ([cnt (mutex-lock-view (field l mu))])
    (deref cnt)))

;; ----------------------------------------------------------------------------
;; WaitFlag — Thread-safe resettable signal flag
;; ----------------------------------------------------------------------------

(define-struct WaitFlag #:layout c
  [mu : (Mutex bool)]
  [cv : Condvar])

(define-fn (wait-flag-new) -> WaitFlag
  (WaitFlag (mutex-new #f) (condvar-new)))

(define-fn (wait-flag-set! [f : (Ref WaitFlag)]) -> Unit
  (let-view ([flag (mutex-lock-view (field f mu))])
    (mut-set! flag #t)
    (condvar-broadcast! (field f cv))))

(define-fn (wait-flag-reset! [f : (Ref WaitFlag)]) -> Unit
  (let-view ([flag (mutex-lock-view (field f mu))])
    (mut-set! flag #f)))

(define-fn (wait-flag-is-set? [f : (Ref WaitFlag)]) -> bool
  (let-view ([flag (mutex-lock-view (field f mu))])
    (deref flag)))

(define-fn (wait-flag-wait! [f : (Ref WaitFlag)]) -> Unit
  (let-view ([(flag tok) (mutex-lock-cond-view (field f mu))])
    (loop ()
      (unless (deref flag)
        (condvar-wait! (field f cv) tok flag)
        (recur)))))

(define-fn (wait-flag-wait-timeout-ns! [f : (Ref WaitFlag)] [timeout-ns : u64]) -> bool
  (if (= timeout-ns 0)
      (wait-flag-is-set? f)
      (let-view ([(flag tok) (mutex-lock-cond-view (field f mu))])
        (loop ()
          (if (deref flag)
              #t
              (if (condvar-timedwait-ns! (field f cv) tok flag timeout-ns)
                  (recur)
                  (deref flag)))))))
