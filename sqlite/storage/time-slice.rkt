#lang bedrock

;; Time slices for statements that run on a fiber
;; (`sqlite/storage/time-slice`).
;;
;; A worker gives a statement a slice before it resumes the statement's fiber.
;; Code that can run for long calls `time-slice-check!` or `time-slice-tick!`.
;; Once the slice is used up, the check suspends the fiber with
;; `TIME_SLICE_TOKEN`: the worker then runs other statements and resumes this
;; one later.
;;
;; A check is a suspension like a wait for object storage, so the compiler
;; refuses it inside `with-epoch` and while a mutex is locked.

(require bedrock/std/fiber
         "storage-io.rkt")

(provide TIME_SLICE_TOKEN
         time-slice-begin!
         time-slice-end!
         time-slice-save-and-clear!
         time-slice-restore-end!
         time-slice-get-holds
         time-slice-get-held-end
         time-slice-restore-holds!
         time-slice-hold!
         time-slice-release!
         time-slice-check!
         time-slice-check-nth!
         time-slice-tick!
         time-slice-interrupted?)

(import-c (bedrock_os_clock_monotonic_ns) -> u64)

;; Request IDs count up from 1, so no request has this one.
(define-const TIME_SLICE_TOKEN : u64 #xffffffffffffffff)

;; When the slice of the running fiber ends, on the monotonic clock. 0: this
;; thread runs no statement that may pause. 1: pause at every check.
(define-thread-local TS_END : u64 0)
(define-thread-local TS_TICKS : u64 0)
;; Open `time-slice-hold!` calls, and the end of the slice that they set aside.
(define-thread-local TS_HOLDS : u64 0)
(define-thread-local TS_HELD_END : u64 0)

;; Starts a slice of `us` microseconds on this thread. 0 means that the
;; statement never pauses, and 1 that it pauses at every check, for tests.
;; While a hold is active (`TS_HOLDS > 0`), records the deadline in `TS_HELD_END`
;; so pausing remains suppressed until the matching `time-slice-release!`.
(define-fn (time-slice-begin! [us : u64]) -> Unit
  (let ([end (if (<= us 1)
                 us
                 (+ (bedrock_os_clock_monotonic_ns) (* us 1000)))])
    (if (> (tls-get TS_HOLDS) 0)
        (tls-set! TS_HELD_END end)
        (tls-set! TS_END end))))

(define-fn (time-slice-end!) -> Unit #:inline always
  (if (> (tls-get TS_HOLDS) 0)
      (tls-set! TS_HELD_END 0)
      (tls-set! TS_END 0)))

(define-fn (time-slice-save-and-clear!) -> u64
  (if (> (tls-get TS_HOLDS) 0)
      (let ([prev (tls-get TS_HELD_END)])
        (tls-set! TS_HELD_END 0)
        prev)
      (let ([prev (tls-get TS_END)])
        (tls-set! TS_END 0)
        prev)))

(define-fn (time-slice-restore-end! [prev : u64]) -> Unit
  (if (> (tls-get TS_HOLDS) 0)
      (tls-set! TS_HELD_END prev)
      (tls-set! TS_END prev)))

(define-fn (time-slice-get-holds) -> u64 #:inline always
  (tls-get TS_HOLDS))

(define-fn (time-slice-get-held-end) -> u64 #:inline always
  (tls-get TS_HELD_END))

(define-fn (time-slice-restore-holds! [holds : u64] [held-end : u64]) -> Unit #:inline always
  (tls-set! TS_HOLDS holds)
  (if (> holds 0)
      (let ([cur (tls-get TS_END)])
        (tls-set! TS_HELD_END (if (!= cur 0) cur held-end))
        (tls-set! TS_END 0))
      (tls-set! TS_HELD_END held-end)))

;; No check pauses until the matching `time-slice-release!`. For code that holds
;; a lock on which other code blocks the whole thread. The caller must not
;; suspend in between.
(define-fn (time-slice-hold!) -> Unit
  (let ([n (tls-get TS_HOLDS)])
    (when (= n 0)
      (tls-set! TS_HELD_END (tls-get TS_END))
      (tls-set! TS_END 0))
    (tls-set! TS_HOLDS (+ n 1))))

(define-fn (time-slice-release!) -> Unit
  (let ([n (tls-get TS_HOLDS)])
    (when (> n 0)
      (tls-set! TS_HOLDS (- n 1))
      (when (= n 1)
        (tls-set! TS_END (tls-get TS_HELD_END))))))

;; Pauses the running statement if its slice is used up. This reads the clock,
;; so call it once for many rows. Costs one thread-local load when no slice is
;; running.
(define-fn (time-slice-check!) -> Unit
  #:inline always
  (when (!= (tls-get TS_END) 0)
    (time-slice-check-clock!)))

;; `time-slice-check!` at every 256th value of a loop counter, for loops whose
;; steps take nanoseconds.
(define-fn (time-slice-check-nth! [i : u64]) -> Unit
  #:inline always
  (when (= (bitand i 255) 0) (time-slice-check!)))

(define-fn (time-slice-check-clock!) -> Unit
  #:inline never
  (let ([end (tls-get TS_END)])
    (when (or (= end 1) (>= (bedrock_os_clock_monotonic_ns) end))
      (tls-set! TS_END 0)
      (ignore (fiber-park! TIME_SLICE_TOKEN)))))

;; As `time-slice-check!`, for code that runs once for each row or page: only
;; one call in 32 reads the clock.
(define-fn (time-slice-tick!) -> Unit
  #:inline always
  (when (!= (tls-get TS_END) 0)
    (time-slice-tick-count!)))

(define-fn (time-slice-tick-count!) -> Unit
  #:inline never
  (let ([n (+ (tls-get TS_TICKS) 1)])
    (tls-set! TS_TICKS n)
    (when (or (= (bitand n 31) 0) (= (tls-get TS_END) 1))
      (time-slice-check-clock!))))

;; Pauses as `time-slice-check!` does, then tells whether the statement was
;; interrupted, also while it was paused. `ptr` is as in `sqlite-interrupted?`.
(define-fn (time-slice-interrupted? [ptr : (Ptr u8)]) -> bool
  #:inline always
  (time-slice-check!)
  (sqlite-interrupted? ptr))
