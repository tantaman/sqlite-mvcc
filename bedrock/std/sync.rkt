#lang bedrock

;; Safe OS Synchronization Primitives (`Mutex<T>` and `Condvar`) (`bedrock/std/sync`).
;;
;; Encapsulates POSIX `pthread_mutex_t` / `pthread_cond_t` (with single-threaded
;; freestanding WASM stubs and multi-threaded Racket reference-model shims) behind
;; `bedrock/unsafe`, so all callers require ZERO `unsafe`:
;;   - `(Mutex T)` (`#:send` iff `T` is sendable, deterministic `#:drop`)
;;   - `mutex-new`            : construct an owned `(Mutex T)` wrapping `val`
;;   - `mutex-lock-view`      : scoped `define-view` locking `mu` and lending `(Mut T)`;
;;                              unlocks deterministically via RAII `MutexLockToken` on
;;                              normal exit, early `return`, and `#:abort` effects
;;   - `mutex-lock-cond-view` : scoped `define-view` lending both `(Mut T)` and
;;                              `(Mut MutexLockToken)` for `Condvar` waiting
;;   - `mutex-with-lock`      : closure-based lock guard
;;   - `mutex-with-lock-cond` : closure-based lock guard with `MutexLockToken`
;;   - `mutex-try-with-lock`  : non-blocking trylock returning `default` if contended
;;   - `Condvar` (`#:send`, deterministic `#:drop`):
;;     `condvar-new`, `condvar-wait!`, `condvar-timedwait-ns!`,
;;     `condvar-signal!`, `condvar-broadcast!`
;;
;; Note: `MutexLockToken` is intentionally NOT `#:send`, and its constructor is private
;; to this module — statically preventing `condvar-wait!` from ever being called without
;; holding a locked `Mutex`.

(require bedrock/unsafe)

(provide Mutex
         MutexLockToken
         Condvar
         mutex-new
         mutex-lock-view
         mutex-lock-cond-view
         mutex-with-lock
         mutex-with-lock-cond
         mutex-try-with-lock
         condvar-new
         condvar-wait!
         condvar-timedwait-ns!
         condvar-signal!
         condvar-broadcast!)

(import-c (bedrock_mutex_new) -> i64)
(import-c (bedrock_mutex_free [h : i64]) -> Unit)
(import-c (bedrock_mutex_lock [h : i64]) -> Unit)
(import-c (bedrock_mutex_trylock [h : i64]) -> i32)
(import-c (bedrock_mutex_unlock [h : i64]) -> Unit)

(import-c (bedrock_cond_new) -> i64)
(import-c (bedrock_cond_free [h : i64]) -> Unit)
(import-c (bedrock_cond_wait [cv : i64] [mu : i64] [barrier : (Ptr u8)]) -> Unit)
(import-c (bedrock_cond_timedwait_ns [cv : i64] [mu : i64] [timeout_ns : u64] [barrier : (Ptr u8)]) -> i32)
(import-c (bedrock_cond_signal [cv : i64]) -> Unit)
(import-c (bedrock_cond_broadcast [cv : i64]) -> Unit)

;; RAII unlock guard — NOT `#:send`, private constructor.
(define-struct MutexLockToken #:layout c #:drop mutex-lock-token-drop
  [raw : i64])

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
  (unsafe
    (let ([h (field mu raw)])
      (bedrock_mutex_lock h)
      (let ([_tok (MutexLockToken h)]
            [s    (slice-from-raw-parts (field mu val) 1)])
        (let-view #:mut ([r (slice-at s 0)])
          (yield r))))))

(define-view (mutex-lock-cond-view #:forall (T) [mu : (Ref (Mutex T))])
  -> ([val : (Mut T)] [tok : (Mut MutexLockToken)])
  (unsafe
    (let ([h (field mu raw)])
      (bedrock_mutex_lock h)
      (let ([t (MutexLockToken h)]
            [s (slice-from-raw-parts (field mu val) 1)])
        (let-view #:mut ([r (slice-at s 0)])
          (yield r t))))))

(define-fn (mutex-with-lock #:forall (T R)
                            [mu : (Ref (Mutex T))]
                            [f  : (Fn ([val : (Mut T)]) -> R)]) -> R
  (unsafe
    (let ([h (field mu raw)])
      (bedrock_mutex_lock h)
      (let ([_tok (MutexLockToken h)]
            [s    (slice-from-raw-parts (field mu val) 1)])
        (let-view #:mut ([r (slice-at s 0)])
          (f r))))))

(define-fn (mutex-with-lock-cond #:forall (T R)
                                 [mu : (Ref (Mutex T))]
                                 [f  : (Fn ([val : (Mut T)] [tok : (Mut MutexLockToken)]) -> R)]) -> R
  (unsafe
    (let ([h (field mu raw)])
      (bedrock_mutex_lock h)
      (let ([t (MutexLockToken h)]
            [s (slice-from-raw-parts (field mu val) 1)])
        (let-view #:mut ([r (slice-at s 0)])
          (f r t))))))

(define-fn (mutex-try-with-lock #:forall (T R)
                                [mu      : (Ref (Mutex T))]
                                [f       : (Fn ([val : (Mut T)]) -> R)]
                                [default : R]) -> R
  (unsafe
    (let ([h (field mu raw)])
      (if (= (bedrock_mutex_trylock h) 0)
          default
          (let ([_tok (MutexLockToken h)]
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
