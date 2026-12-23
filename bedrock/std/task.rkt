#lang bedrock

;; Safe Cooperative Stackful Fiber Scheduler & Deterministic Concurrency
;; Simulator (`bedrock/std/task`).
;;
;; Encapsulates `bedrock/unsafe` and `bedrock/std/fiber` strictly inside this
;; module so callers require ZERO `unsafe` and ZERO Racket (`define-syntax-rule`
;; native macros only):
;;
;;   1. Composable Task Effects & Dual Handlers:
;;      - `TaskYield`   : () -> Unit          (#:call)
;;      - `TaskNowNs`   : () -> u64           (#:call)
;;      - `TaskSleepNs` : (ns : u64) -> Unit  (#:call)
;;      - `(with-os-tasks body ...)`          (maps to `bedrock/std/os`)
;;      - `(with-sim-tasks sched body ...)`   (maps to `SimSched` virtual time)
;;
;;   2. Deterministic Cooperative Fiber Scheduler (`SimSched`):
;;      - `sim-sched-new`, `sim-sched-with-stack`
;;      - `sim-spawn!`, `sim-spawn-arg!`
;;      - `sim-yield!`, `sim-now-ns`, `sim-sleep-ns!`, `sim-current-task`
;;      - `sim-run-rr!`        (deterministic round-robin)
;;      - `sim-run-seeded!`    (deterministic SplitMix64 PRNG interleaving)
;;      - `sim-run-with-tape!` (choice-sequence `Tape` for `define-test` shrinking & replay)
;;      - Automatic virtual clock advancement & deadlock detection (`SIM_DONE`,
;;        `SIM_DEADLOCK`, `SIM_STEP_LIMIT`, `SimStats`)
;;
;;   3. Cooperative Simulation Synchronization (0-`unsafe`, 100% deterministic):
;;      - `(SimChan T)`  : bounded (`cap > 0`) or unbounded (`cap == 0`) FIFO channel
;;      - `(SimMutex T)` : cooperative mutual-exclusion lock (supports yielding inside lock)

(require bedrock/unsafe
         bedrock/std/fiber
         bedrock/std/vec
         bedrock/std/option
         bedrock/std/result
         bedrock/std/os
         bedrock/std/sys
         bedrock/std/prop)

(provide
 ;; Composable task effects & dual handlers
 TaskYield
 TaskNowNs
 TaskSleepNs
 task-os-yield!
 task-os-now-ns
 task-os-sleep-ns!
 with-os-tasks
 with-sim-tasks

 ;; Simulation run status & statistics
 SIM_DONE
 SIM_DEADLOCK
 SIM_STEP_LIMIT
 SimStats

 ;; Cooperative stackful fiber scheduler
 SimSched
 sim-sched-new
 sim-sched-with-stack
 sim-spawn!
 sim-spawn-arg!
 sim-yield!
 sim-now-ns
 sim-sleep-ns!
 sim-current-task
 sim-run-rr!
 sim-run-seeded!
 sim-run-with-tape!

 ;; Cooperative bounded / unbounded FIFO channel
 SimChan
 sim-chan-new
 sim-chan-send!
 sim-chan-try-send!
 sim-chan-recv!
 sim-chan-try-recv!
 sim-chan-close!
 sim-chan-len
 sim-chan-is-closed?

 ;; Cooperative mutex
 SimMutex
 sim-mutex-new
 sim-mutex-with-lock
 sim-mutex-try-with-lock)

;; ============================================================================
;; 1. Composable Task Effects & OS Bridge Helpers
;; ============================================================================

(define-effect (TaskYield) -> Unit #:call)
(define-effect (TaskNowNs) -> u64 #:call)
(define-effect (TaskSleepNs [ns : u64]) -> Unit #:call)

(define-fn (task-os-yield!) -> Unit
  #:effects (OsClock)
  (let ([_r (os-sleep-ns 0)])
    (void)))

(define-fn (task-os-now-ns) -> u64
  #:effects (OsClock)
  (os-clock-monotonic-ns))

(define-fn (task-os-sleep-ns! [ns : u64]) -> Unit
  #:effects (OsClock)
  (let ([_r (os-sleep-ns ns)])
    (void)))

;; ============================================================================
;; 2. Scheduler Status, Statistics & Internal Representation
;; ============================================================================

(define-const SIM_DONE       : i32 0)
(define-const SIM_DEADLOCK   : i32 1)
(define-const SIM_STEP_LIMIT : i32 2)

;; Internal task states
(define-const TASK_RUNNABLE : i32 0)
(define-const TASK_SLEEPING : i32 1)
(define-const TASK_BLOCKED  : i32 2)
(define-const TASK_DONE     : i32 3)

;; Internal fiber park wait-token conventions:
;;   0   = voluntary yield (`sim-yield!`)
;;   1   = virtual sleep (`sim-sleep-ns!`, wake-ns stored on task slot)
;;   >=2 = blocked on cooperative wait-id (SimChan / SimMutex)
(define-const WAIT_YIELD : u64 0)
(define-const WAIT_SLEEP : u64 1)

(define-struct SimStats #:layout c
  [status    : i32]
  [steps     : u64]
  [yields    : u64]
  [now-ns    : u64]
  [completed : u64]
  [total     : u64])

(define-struct SimTask #:layout c
  [id       : u64]
  [fiber    : (Option Fiber)]
  [state    : i32]
  [started  : bool]
  [wake-ns  : u64]
  [wait-id  : u64]
  [wait-seq : u64]
  [env-ctx  : (Ptr u8)]
  [arg-ptr  : (Ptr u8)])

(define-struct SimSchedInner #:layout c
  [tasks         : (Vec SimTask)]
  [stack-bytes   : u64]
  [now-ns        : u64]
  [steps         : u64]
  [yields        : u64]
  [completed     : u64]
  [cur-task      : u64]
  [has-cur-task  : bool]
  [rr-cursor     : u64]
  [next-wait-id  : u64]
  [next-wait-seq : u64]
  [running       : bool]
  [tearing-down  : bool])

;; Single-threaded cooperative fiber scheduler handle (intentionally NOT `#:send`,
;; enforced by raw `(Ptr SimSchedInner)` field).
;;
;; Heap-allocating `SimSchedInner` gives a stable address so spawned fibers and
;; cooperative primitives (`SimChan`, `SimMutex`) can safely interact through
;; `(Ref SimSched)` without global mutable state.
(define-struct SimSched #:layout c #:drop sim-sched-drop
  [inner : (Ptr SimSchedInner)])

(define-union SimStepPrep
  (PrepDone)
  (PrepDeadlock)
  (PrepStepLimit)
  (PrepRunnable [count : u64]))

(define-fn (sim-task-take-fiber! [t : (Mut SimTask)]) -> (Option Fiber)
  (unsafe
    (let-view #:mut ([slot (field t fiber)])
      (let* ([p   (mut-as-ptr slot)]
             [old (ptr-read p)])
        (ptr-write! p (None))
        old))))

(define-fn (sim-task-put-fiber! [t : (Mut SimTask)] [f : Fiber]) -> Unit
  (unsafe
    (let-view #:mut ([slot (field t fiber)])
      (let ([p (mut-as-ptr slot)])
        (ptr-drop! p)
        (ptr-write! p (Some f))))))

(define-fn (sim-is-tearing-down? [sched : (Ref SimSched)]) -> bool
  (unsafe
    (let ([p (field sched inner)])
      (if (ptr-null? p)
          #t
          (let ([s (slice-from-raw-parts p 1)])
            (let-view ([st (slice-at s 0)])
              (field st tearing-down)))))))

(define-fn (sim-take-current-arg! #:forall (A) [sched : (Ref SimSched)]) -> A
  (unsafe
    (let ([p (field sched inner)])
      (let ([raw-ap
             (let ([s (slice-from-raw-parts p 1)])
               (let-view #:mut ([st (slice-at s 0)])
                 (let ([tid (field st cur-task)])
                   (let-view #:mut ([ts (field st tasks)])
                     (let-view ([(ts-sl n) (vec-mut-slice ts)])
                       (if (< tid n)
                           (let-view #:mut ([t (slice-at ts-sl tid)])
                             (let ([ap (field t arg-ptr)])
                               (set-field! t arg-ptr (null-ptr u8))
                               ap))
                           (null-ptr u8)))))))])
        (let* ([typed-ap (ptr-cast A raw-ap)]
               [val      (ptr-read typed-ap)])
          (ptr-free! typed-ap)
          val)))))

;; Clean teardown:
;; 1. Unstarted `sim-spawn!` fibers (no heap `arg-ptr`): free their unpacked
;;    `closure-pack-cfn` capture env (`env-ctx`) directly without resuming.
;; 2. Unstarted `sim-spawn-arg!` fibers (owning a typed heap `arg-ptr`):
;;    set `tearing-down = #t` and resume once so the trampoline frees `env-ctx`,
;;    moves `arg` out of `arg-ptr`, frees `arg-ptr`, skips user code, and runs
;;    full typed RAII `#:drop` on `arg`.
;; 3. Dropping `SimSchedInner` then drops `tasks : (Vec SimTask)`, calling
;;    `fiber-drop` (`bedrock_fiber_destroy`) on any remaining parked fibers.
(define-fn (sim-sched-drop [sched : (Mut SimSched)]) -> Unit
  (unsafe
    (let ([p (field sched inner)])
      (unless (ptr-null? p)
        (let ([total
               (let ([s (slice-from-raw-parts p 1)])
                 (let-view #:mut ([st (slice-at s 0)])
                   (set-field! st tearing-down #t)
                   (let-view ([ts (field st tasks)])
                     (vec-len ts))))])
          (for-index ([tid total])
            (let ([unstarted-opt : (Option Fiber)
                   (let ([s (slice-from-raw-parts p 1)])
                     (let-view #:mut ([st (slice-at s 0)])
                       (let ([fib-out : (Option Fiber)
                              (let-view #:mut ([ts (field st tasks)])
                                (let-view ([(ts-sl n) (vec-mut-slice ts)])
                                  (if (< tid n)
                                      (let-view #:mut ([t (slice-at ts-sl tid)])
                                        (if (not (field t started))
                                            (begin
                                              (set-field! t started #t)
                                              (set-field! t state TASK_DONE)
                                              (if (ptr-null? (field t arg-ptr))
                                                  ;; Plain `sim-spawn!`: free `env-ctx` directly.
                                                  (let ([ctx (field t env-ctx)])
                                                    (set-field! t env-ctx (null-ptr u8))
                                                    (unless (ptr-null? ctx)
                                                      (ptr-free! ctx))
                                                    (None))
                                                  ;; `sim-spawn-arg!`: resume once to run typed drop of `arg`.
                                                  (begin
                                                    (set-field! t env-ctx (null-ptr u8))
                                                    (sim-task-take-fiber! t))))
                                            (None)))
                                      (None))))])
                         (when (option-is-some? fib-out)
                           (set-field! st cur-task tid)
                           (set-field! st has-cur-task #t))
                         fib-out)))])
              (match unstarted-opt
                [(None) (void)]
                [(Some fib)
                 (when (fiber-valid? fib)
                   (let ([_res (fiber-resume! fib 0)])
                     (void)))
                 (let ([s (slice-from-raw-parts p 1)])
                   (let-view #:mut ([st (slice-at s 0)])
                     (set-field! st has-cur-task #f)))]))))
        (set-field! sched inner (null-ptr SimSchedInner))
        (ptr-drop! p)
        (ptr-free! p)))))

(define-fn (sim-sched-with-stack [stack-bytes : u64]) -> SimSched
  #:requires (>= stack-bytes 16384)
  (unsafe
    (let ([p (ptr-alloc-uninit SimSchedInner 1)])
      (ptr-write! p (SimSchedInner
                      (vec-new #:types (SimTask))
                      stack-bytes
                      0
                      0
                      0
                      0
                      0
                      #f
                      0
                      2
                      1
                      #f
                      #f))
      (SimSched p))))

(define-fn (sim-sched-new) -> SimSched
  (sim-sched-with-stack 131072))

;; ============================================================================
;; 3. Task Spawning, Yielding & Virtual Time
;; ============================================================================

(define-fn (sim-register-fiber! [p : (Ptr SimSchedInner)]
                                [entry : (CFn ((Ptr u8)) -> Unit)]
                                [ctx : (Ptr u8)]
                                [arg-ptr : (Ptr u8)]) -> i64
  (unsafe
    (let ([s (slice-from-raw-parts p 1)])
      (let-view #:mut ([st (slice-at s 0)])
        (let* ([stk (field st stack-bytes)]
               [fib (fiber-new entry ctx stk)])
          (if (not (fiber-valid? fib))
              -1
              (let-view #:mut ([ts (field st tasks)])
                (let ([tid (vec-len ts)])
                  (vec-push! ts (SimTask tid (Some fib) TASK_RUNNABLE #f 0 0 0 ctx arg-ptr))
                  (zext i64 tid)))))))))

;; NOTE: Pass `f` directly to `closure-pack-cfn` so no stack-local bindings from
;; `sim-spawn!` are captured by reference into the fiber environment.
(define-fn (sim-spawn! [sched : (Ref SimSched)]
                       [f : (Fn () -> Unit)]) -> u64
  (unsafe
    (let ([tid
           (closure-pack-cfn
             f
             (lambda ([entry : (CFn ((Ptr u8)) -> Unit)] [ctx : (Ptr u8)])
               (sim-register-fiber! (field sched inner) entry ctx (null-ptr u8))))])
      (if (< tid 0) 0 (zext u64 tid)))))

;; NOTE: `arg` is stored on the heap in `SimTask.arg-ptr` (NOT captured from a
;; stack local of `sim-spawn-arg!`), and the thunk only captures the caller's
;; live `sched : (Ref SimSched)` plus `f`'s caller captures.
(define-fn (sim-spawn-arg! #:forall (A)
                           [sched : (Ref SimSched)]
                           [arg : A]
                           [f : (Fn ([a : A]) -> Unit)]) -> u64
  (unsafe
    (let ([arg-ptr (ptr-alloc-uninit A 1)])
      (ptr-write! arg-ptr arg)
      (let ([tid
             (closure-pack-cfn
               (lambda ()
                 (let ([a (sim-take-current-arg! #:types (A) sched)])
                   (unless (sim-is-tearing-down? sched)
                     (f a))))
               (lambda ([entry : (CFn ((Ptr u8)) -> Unit)] [ctx : (Ptr u8)])
                 (sim-register-fiber! (field sched inner) entry ctx (ptr-cast u8 arg-ptr))))])
        (if (< tid 0)
            (begin
              (ptr-drop! arg-ptr)
              (ptr-free! arg-ptr)
              0)
            (zext u64 tid))))))

(define-fn (sim-yield! [sched : (Ref SimSched)]) -> Unit
  (unsafe
    (unless (ptr-null? (field sched inner))
      (when (fiber-in-fiber?)
        (let ([_rv (fiber-park! WAIT_YIELD)])
          (void))))))

(define-fn (sim-now-ns [sched : (Ref SimSched)]) -> u64
  (unsafe
    (let ([p (field sched inner)])
      (if (ptr-null? p)
          0
          (let ([s (slice-from-raw-parts p 1)])
            (let-view ([st (slice-at s 0)])
              (field st now-ns)))))))

(define-fn (sim-saturating-add-u64 [a : u64] [b : u64]) -> u64
  (if (> b (- #xFFFFFFFFFFFFFFFF a))
      #xFFFFFFFFFFFFFFFF
      (+ a b)))

(define-fn (sim-sleep-ns! [sched : (Ref SimSched)] [ns : u64]) -> Unit
  (if (= ns 0)
      (sim-yield! sched)
      (if (fiber-in-fiber?)
          (begin
            (unsafe
              (let ([p (field sched inner)])
                (unless (ptr-null? p)
                  (let ([s (slice-from-raw-parts p 1)])
                    (let-view #:mut ([st (slice-at s 0)])
                      (when (field st has-cur-task)
                        (let ([tid  (field st cur-task)]
                              [wake (sim-saturating-add-u64 (field st now-ns) ns)])
                          (let-view #:mut ([ts (field st tasks)])
                            (let ([_ok
                                   (vec-with-mut #:types (SimTask bool) ts tid
                                     (lambda ([t : (Mut SimTask)])
                                       (set-field! t wake-ns wake)
                                       #t)
                                     #f)])
                              (void))))))))))
            (let ([_rv (fiber-park! WAIT_SLEEP)])
              (void)))
          ;; Outside a fiber: advance virtual clock directly.
          (unsafe
            (let ([p (field sched inner)])
              (unless (ptr-null? p)
                (let ([s (slice-from-raw-parts p 1)])
                  (let-view #:mut ([st (slice-at s 0)])
                    (set-field! st now-ns
                                (sim-saturating-add-u64 (field st now-ns) ns))))))))))

(define-fn (sim-current-task [sched : (Ref SimSched)]) -> u64
  (unsafe
    (let ([p (field sched inner)])
      (if (ptr-null? p)
          0
          (let ([s (slice-from-raw-parts p 1)])
            (let-view ([st (slice-at s 0)])
              (if (field st has-cur-task)
                  (field st cur-task)
                  0)))))))

;; ============================================================================
;; 4. Internal Wait-ID Allocation & Waking
;; ============================================================================

(define-fn (sim-alloc-wait-id! [sched : (Ref SimSched)]) -> u64
  (unsafe
    (let ([p (field sched inner)])
      (let ([s (slice-from-raw-parts p 1)])
        (let-view #:mut ([st (slice-at s 0)])
          (let ([id (field st next-wait-id)])
            (set-field! st next-wait-id (+ id 1))
            id))))))

;; Wake the single longest-waiting task (smallest `wait-seq`, FIFO fairness)
;; blocked on `target-wait-id`.
(define-fn (sim-wake-one-raw! [p : (Ptr SimSchedInner)] [target-wait-id : u64]) -> Unit
  (when (>= target-wait-id 2)
    (unsafe
      (unless (ptr-null? p)
        (let ([s (slice-from-raw-parts p 1)])
          (let-view #:mut ([st (slice-at s 0)])
            (let-view #:mut ([ts (field st tasks)])
              (let ([n (vec-len ts)])
                (var ([found : bool #f])
                  (var ([best-idx : u64 0])
                    (var ([best-seq : u64 #xFFFFFFFFFFFFFFFF])
                      (for-index ([i n])
                        (let ([_u
                               (vec-with-ref #:types (SimTask Unit) ts i
                                 (lambda ([t : (Ref SimTask)])
                                   (when (and (= (field t state) TASK_BLOCKED)
                                              (= (field t wait-id) target-wait-id))
                                     (let ([sq (field t wait-seq)])
                                       (when (or (not found) (< sq best-seq))
                                         (set! found #t)
                                         (set! best-idx i)
                                         (set! best-seq sq)))))
                                 (void))])
                          (void)))
                      (when found
                        (let ([_ok
                               (vec-with-mut #:types (SimTask bool) ts best-idx
                                 (lambda ([t : (Mut SimTask)])
                                   (set-field! t state TASK_RUNNABLE)
                                   (set-field! t wait-id 0)
                                   #t)
                                 #f)])
                          (void))))))))))))))

;; Wake ALL tasks currently blocked on `target-wait-id`.
(define-fn (sim-wake-all-raw! [p : (Ptr SimSchedInner)] [target-wait-id : u64]) -> Unit
  (when (>= target-wait-id 2)
    (unsafe
      (unless (ptr-null? p)
        (let ([s (slice-from-raw-parts p 1)])
          (let-view #:mut ([st (slice-at s 0)])
            (let-view #:mut ([ts (field st tasks)])
              (let ([n (vec-len ts)])
                (for-index ([i n])
                  (let ([_ok
                         (vec-with-mut #:types (SimTask bool) ts i
                           (lambda ([t : (Mut SimTask)])
                             (when (and (= (field t state) TASK_BLOCKED)
                                        (= (field t wait-id) target-wait-id))
                               (set-field! t state TASK_RUNNABLE)
                               (set-field! t wait-id 0))
                             #t)
                           #f)])
                    (void)))))))))))

;; ============================================================================
;; 5. Deterministic Scheduler Drivers (RR, Seeded PRNG, Choice Tape)
;; ============================================================================

(define-fn (sim-snapshot-stats [p : (Ptr SimSchedInner)] [status : i32]) -> SimStats
  (unsafe
    (let ([s (slice-from-raw-parts p 1)])
      (let-view ([st (slice-at s 0)])
        (let ([total (let-view ([ts (field st tasks)]) (vec-len ts))])
          (SimStats status
                    (field st steps)
                    (field st yields)
                    (field st now-ns)
                    (field st completed)
                    total))))))

(define-fn (sim-count-runnable [ts : (Ref (Vec SimTask))]) -> u64
  (let ([n (vec-len ts)])
    (var ([cnt : u64 0])
      (for-index ([i n])
        (let ([is-r (vec-with-ref #:types (SimTask bool) ts i
                      (lambda ([t : (Ref SimTask)])
                        (= (field t state) TASK_RUNNABLE))
                      #f)])
          (when is-r
            (set! cnt (+ cnt 1)))))
      cnt)))

;; Advance virtual clock if no tasks are runnable but sleepers exist; detect
;; completion, deadlock, or step budget exhaustion.
(define-fn (sim-prepare-step! [p : (Ptr SimSchedInner)]
                              [run-steps : u64]
                              [max-steps : u64]) -> SimStepPrep
  (unsafe
    (let ([s (slice-from-raw-parts p 1)])
      (let-view #:mut ([st (slice-at s 0)])
        (let ([total (let-view ([ts (field st tasks)]) (vec-len ts))])
          (if (>= (field st completed) total)
              (PrepDone)
              (let ([rcnt (let-view ([ts (field st tasks)]) (sim-count-runnable ts))])
                (if (> rcnt 0)
                    (if (>= run-steps max-steps)
                        (PrepStepLimit)
                        (PrepRunnable rcnt))
                    ;; No runnable tasks: check sleepers and advance virtual clock.
                    (let ([wake-info
                           (let-view ([ts (field st tasks)])
                             (var ([has-slp : bool #f])
                               (var ([min-wk : u64 #xFFFFFFFFFFFFFFFF])
                                 (for-index ([i total])
                                   (let ([_u
                                          (vec-with-ref #:types (SimTask Unit) ts i
                                            (lambda ([t : (Ref SimTask)])
                                              (when (= (field t state) TASK_SLEEPING)
                                                (let ([wk (field t wake-ns)])
                                                  (when (or (not has-slp) (< wk min-wk))
                                                    (set! has-slp #t)
                                                    (set! min-wk wk)))))
                                            (void))])
                                     (void)))
                                 (if has-slp
                                     (Some min-wk)
                                     (None)))))])
                      (match wake-info
                        [(None) (PrepDeadlock)]
                        [(Some min-wk)
                         (when (> min-wk (field st now-ns))
                           (set-field! st now-ns min-wk))
                         (let ([now (field st now-ns)])
                           (let-view #:mut ([ts (field st tasks)])
                             (for-index ([i total])
                               (let ([_ok
                                      (vec-with-mut #:types (SimTask bool) ts i
                                        (lambda ([t : (Mut SimTask)])
                                          (when (and (= (field t state) TASK_SLEEPING)
                                                     (<= (field t wake-ns) now))
                                            (set-field! t state TASK_RUNNABLE))
                                          #t)
                                        #f)])
                                 (void)))))
                         (let ([rcnt2 (let-view ([ts (field st tasks)]) (sim-count-runnable ts))])
                           (if (= rcnt2 0)
                               (PrepDeadlock)
                               (if (>= run-steps max-steps)
                                   (PrepStepLimit)
                                   (PrepRunnable rcnt2))))]))))))))))

(define-fn (sim-pick-nth-runnable [p : (Ptr SimSchedInner)] [nth : u64]) -> u64
  (unsafe
    (let ([s (slice-from-raw-parts p 1)])
      (let-view ([st (slice-at s 0)])
        (let-view ([ts (field st tasks)])
          (let ([n (vec-len ts)])
            (var ([seen : u64 0])
              (var ([picked : u64 0])
                (var ([done : bool #f])
                  (for-index ([i n])
                    (unless done
                      (let ([is-r (vec-with-ref #:types (SimTask bool) ts i
                                    (lambda ([t : (Ref SimTask)])
                                      (= (field t state) TASK_RUNNABLE))
                                    #f)])
                        (when is-r
                          (if (= seen nth)
                              (begin
                                (set! picked i)
                                (set! done #t))
                              (set! seen (+ seen 1)))))))
                  picked)))))))))

(define-fn (sim-pick-rr-runnable! [p : (Ptr SimSchedInner)]) -> u64
  (unsafe
    (let ([s (slice-from-raw-parts p 1)])
      (let-view #:mut ([st (slice-at s 0)])
        (let ([total (let-view ([ts (field st tasks)]) (vec-len ts))])
          (if (= total 0)
              0
              (let ([start (if (< (field st rr-cursor) total)
                               (field st rr-cursor)
                               0)])
                (var ([picked : u64 0])
                  (var ([found : bool #f])
                    (let-view ([ts (field st tasks)])
                      (for-index ([k total])
                        (unless found
                          (let* ([sum (+ start k)]
                                 [idx (if (>= sum total) (- sum total) sum)]
                                 [is-r (vec-with-ref #:types (SimTask bool) ts idx
                                         (lambda ([t : (Ref SimTask)])
                                           (= (field t state) TASK_RUNNABLE))
                                         #f)])
                            (when is-r
                              (set! picked idx)
                              (set! found #t))))))
                    (let ([next-c (+ picked 1)])
                      (set-field! st rr-cursor (if (>= next-c total) 0 next-c)))
                    picked)))))))))

;; Execute one step of task `tid`.
;; IMPORTANT: `Fiber` is moved out of `tasks[tid]` before calling `fiber-resume!`
;; so NO borrow into `SimSchedInner` or `tasks` is held across fiber execution
;; (preventing aliasing and dangling pointers if the fiber calls `sim-spawn!`).
(define-fn (sim-exec-task! [p : (Ptr SimSchedInner)] [tid : u64]) -> Unit
  (unsafe
    (let ([cur-opt : (Option Fiber)
           (let ([s (slice-from-raw-parts p 1)])
             (let-view #:mut ([st (slice-at s 0)])
               (set-field! st cur-task tid)
               (set-field! st has-cur-task #t)
               (set-field! st steps (+ (field st steps) 1))
               (let-view #:mut ([ts (field st tasks)])
                 (let-view ([(ts-sl n) (vec-mut-slice ts)])
                   (if (< tid n)
                       (let-view #:mut ([t (slice-at ts-sl tid)])
                         (set-field! t started #t)
                         (set-field! t env-ctx (null-ptr u8))
                         (sim-task-take-fiber! t))
                       (None))))))])
      (match cur-opt
        [(None)
         (let ([s (slice-from-raw-parts p 1)])
           (let-view #:mut ([st (slice-at s 0)])
             (set-field! st has-cur-task #f)
             (set-field! st completed (+ (field st completed) 1))
             (let-view #:mut ([ts (field st tasks)])
               (let-view ([(ts-sl n) (vec-mut-slice ts)])
                 (when (< tid n)
                   (let-view #:mut ([t (slice-at ts-sl tid)])
                     (set-field! t state TASK_DONE)
                     (set-field! t wait-id 0)))))))]
        [(Some cur-fib)
         (let ([res (fiber-resume! cur-fib 0)])
           (if (field res parked)
               ;; Task parked: transfer fiber handle back to `tasks[tid]`.
               (let ([wtok (field res wait-token)])
                 (let ([s (slice-from-raw-parts p 1)])
                   (let-view #:mut ([st (slice-at s 0)])
                     (set-field! st has-cur-task #f)
                     (set-field! st yields (+ (field st yields) 1))
                     (let ([seq (if (>= wtok 2)
                                    (let ([sq (field st next-wait-seq)])
                                      (set-field! st next-wait-seq (+ sq 1))
                                      sq)
                                    0)])
                       (let-view #:mut ([ts (field st tasks)])
                         (let-view ([(ts-sl n) (vec-mut-slice ts)])
                           (when (< tid n)
                             (let-view #:mut ([t (slice-at ts-sl tid)])
                               (sim-task-put-fiber! t cur-fib)
                               (cond
                                 [(= wtok WAIT_YIELD)
                                  (set-field! t state TASK_RUNNABLE)
                                  (set-field! t wait-id 0)]
                                 [(= wtok WAIT_SLEEP)
                                  (set-field! t state TASK_SLEEPING)
                                  (set-field! t wait-id 0)]
                                 [else
                                  (set-field! t state TASK_BLOCKED)
                                  (set-field! t wait-id wtok)
                                  (set-field! t wait-seq seq)])))))))))
               ;; Task finished: mark DONE and let `cur-fib` drop immediately
               ;; (reclaiming its fiber stack right away!).
               (let ([s (slice-from-raw-parts p 1)])
                 (let-view #:mut ([st (slice-at s 0)])
                   (set-field! st has-cur-task #f)
                   (set-field! st completed (+ (field st completed) 1))
                   (let-view #:mut ([ts (field st tasks)])
                     (let-view ([(ts-sl n) (vec-mut-slice ts)])
                       (when (< tid n)
                         (let-view #:mut ([t (slice-at ts-sl tid)])
                           (set-field! t state TASK_DONE)
                           (set-field! t wait-id 0)))))))))]))))

(define-fn (sim-try-enter-run! [p : (Ptr SimSchedInner)]) -> bool
  (unsafe
    (let ([s (slice-from-raw-parts p 1)])
      (let-view #:mut ([st (slice-at s 0)])
        (if (field st running)
            #f
            (begin
              (set-field! st running #t)
              #t))))))

(define-fn (sim-leave-run! [p : (Ptr SimSchedInner)]) -> Unit
  (unsafe
    (let ([s (slice-from-raw-parts p 1)])
      (let-view #:mut ([st (slice-at s 0)])
        (set-field! st running #f)))))

;; Deterministic round-robin scheduler.
(define-fn (sim-run-rr! [sched : (Ref SimSched)] [max-steps : u64]) -> SimStats
  (unsafe
    (let ([p (field sched inner)])
      (if (or (ptr-null? p) (not (sim-try-enter-run! p)))
          (SimStats SIM_STEP_LIMIT 0 0 0 0 0)
          (let ([status
                 (loop ([run-steps : u64 0])
                   (match (sim-prepare-step! p run-steps max-steps)
                     [(PrepDone) SIM_DONE]
                     [(PrepDeadlock) SIM_DEADLOCK]
                     [(PrepStepLimit) SIM_STEP_LIMIT]
                     [(PrepRunnable _cnt)
                      (let ([tid (sim-pick-rr-runnable! p)])
                        (sim-exec-task! p tid)
                        (recur (+ run-steps 1)))]))])
            (sim-leave-run! p)
            (sim-snapshot-stats p status))))))

;; Deterministic SplitMix64 PRNG interleaving scheduler.
(define-fn (sim-run-seeded! [sched : (Ref SimSched)]
                            [seed : u64]
                            [max-steps : u64]) -> SimStats
  (unsafe
    (let ([p (field sched inner)])
      (if (or (ptr-null? p) (not (sim-try-enter-run! p)))
          (SimStats SIM_STEP_LIMIT 0 0 0 0 0)
          (let ([rng : SeededRng (seeded-rng-new seed)])
            (let ([status
                   (loop ([run-steps : u64 0])
                     (match (sim-prepare-step! p run-steps max-steps)
                       [(PrepDone) SIM_DONE]
                       [(PrepDeadlock) SIM_DEADLOCK]
                       [(PrepStepLimit) SIM_STEP_LIMIT]
                       [(PrepRunnable cnt)
                        (let* ([nth (if (<= cnt 1)
                                        0
                                        (rem (zext u64 (seeded-rng-next! rng)) cnt))]
                               [tid (sim-pick-nth-runnable p nth)])
                          (sim-exec-task! p tid)
                          (recur (+ run-steps 1)))]))])
              (sim-leave-run! p)
              (sim-snapshot-stats p status)))))))

;; Choice-sequence `Tape`-driven scheduler (integrates directly with
;; `bedrock/std/prop`'s shrinker and `--replay tape:<hex>`).
;; When `runnable-count == 1`, runs the sole runnable task without burning a
;; tape choice so shrunk interleaving tapes remain ultra-compact!
(define-fn (sim-run-with-tape! [sched : (Ref SimSched)]
                               [tape : (Mut Tape)]
                               [max-steps : u64]) -> SimStats
  (unsafe
    (let ([p (field sched inner)])
      (if (or (ptr-null? p) (not (sim-try-enter-run! p)))
          (SimStats SIM_STEP_LIMIT 0 0 0 0 0)
          (let ([status
                 (loop ([run-steps : u64 0])
                   (match (sim-prepare-step! p run-steps max-steps)
                     [(PrepDone) SIM_DONE]
                     [(PrepDeadlock) SIM_DEADLOCK]
                     [(PrepStepLimit) SIM_STEP_LIMIT]
                     [(PrepRunnable cnt)
                      (if (<= cnt 1)
                          (let ([tid (sim-pick-nth-runnable p 0)])
                            (sim-exec-task! p tid)
                            (recur (+ run-steps 1)))
                          (let ([nth (prop-range-u64 tape 0 (- cnt 1))])
                            (if (or (tape-is-overrun? tape) (tape-is-discarded? tape))
                                SIM_STEP_LIMIT
                                (let ([tid (sim-pick-nth-runnable p nth)])
                                  (sim-exec-task! p tid)
                                  (recur (+ run-steps 1))))))]))])
            (sim-leave-run! p)
            (sim-snapshot-stats p status))))))

;; ============================================================================
;; 6. Cooperative Simulation Channel (`SimChan<T>`)
;; ============================================================================

(define-struct SimChanInner #:forall (T) #:layout c
  [sched-inner  : (Ptr SimSchedInner)]
  [buf          : (Ptr T)]
  [buf-cap      : u64]
  [max-cap      : u64]
  [head         : u64]
  [len          : u64]
  [closed       : bool]
  [not-empty-id : u64]
  [not-full-id  : u64])

;; Cooperative FIFO channel (bounded when `cap > 0`, unbounded when `cap == 0`).
;; Intentionally NOT `#:send` (bound to single-threaded `SimSched`).
(define-struct SimChan #:forall (T) #:layout c #:drop sim-chan-drop
  [inner : (Ptr (SimChanInner T))])

(define-union SimSendStep #:forall (T)
  (SimSendOk [sched : (Ptr SimSchedInner)] [wake-id : u64])
  (SimSendFull [val : T] [wait-id : u64])
  (SimSendClosed [val : T]))

(define-union SimRecvStep #:forall (T)
  (SimRecvItem [val : T] [sched : (Ptr SimSchedInner)] [wake-id : u64])
  (SimRecvEmpty [wait-id : u64])
  (SimRecvClosed))

(define-fn (sim-chan-drop #:forall (T) [ch : (Mut (SimChan T))]) -> Unit
  (unsafe
    (let ([p (field ch inner)])
      (set-field! ch inner (null-ptr (SimChanInner T)))
      (unless (ptr-null? p)
        (let ([s (slice-from-raw-parts p 1)])
          (let-view #:mut ([st (slice-at s 0)])
            (let ([buf  (field st buf)]
                  [bcap (field st buf-cap)]
                  [head (field st head)]
                  [len  (field st len)])
              (set-field! st buf (null-ptr T))
              (set-field! st buf-cap 0)
              (set-field! st len 0)
              (unless (ptr-null? buf)
                (when (> bcap 0)
                  (for-index ([i len])
                    (let* ([sum (+ head i)]
                           [idx (if (>= sum bcap) (- sum bcap) sum)])
                      (ptr-drop! (ptr-add buf idx)))))
                (ptr-free! buf)))))
        (ptr-free! p)))))

(define-fn (sim-chan-new #:forall (T)
                         [sched : (Ref SimSched)]
                         [cap : u64]) -> (SimChan T)
  (let ([ne-id (sim-alloc-wait-id! sched)]
        [nf-id (sim-alloc-wait-id! sched)])
    (unsafe
      (let* ([buf (if (> cap 0)
                      (ptr-alloc-uninit T cap)
                      (null-ptr T))]
             [p   (ptr-alloc-uninit (SimChanInner T) 1)])
        (ptr-write! p (SimChanInner
                        (field sched inner)
                        buf
                        cap
                        cap
                        0
                        0
                        #f
                        ne-id
                        nf-id))
        (SimChan p)))))

(define-fn (sim-chan-grow-buf! #:forall (T) [st : (Mut (SimChanInner T))]) -> Unit
  (unsafe
    (let* ([old-buf (field st buf)]
           [old-cap (field st buf-cap)]
           [head    (field st head)]
           [len     (field st len)]
           [new-cap (if (= old-cap 0) 8 (* old-cap 2))]
           [new-buf (ptr-alloc-uninit T new-cap)])
      (when (and (not (ptr-null? old-buf)) (> old-cap 0))
        (for-index ([i len])
          (let* ([sum (+ head i)]
                 [idx (if (>= sum old-cap) (- sum old-cap) sum)]
                 [val (ptr-read (ptr-add old-buf idx))])
            (ptr-write! (ptr-add new-buf i) val)))
        (ptr-free! old-buf))
      (set-field! st buf new-buf)
      (set-field! st buf-cap new-cap)
      (set-field! st head 0))))

(define-fn (sim-chan-send-step! #:forall (T)
                                [ch : (Ref (SimChan T))]
                                [val : T]) -> (SimSendStep T)
  (unsafe
    (let ([p (field ch inner)])
      (if (ptr-null? p)
          (SimSendClosed val)
          (let ([s (slice-from-raw-parts p 1)])
            (let-view #:mut ([st (slice-at s 0)])
              (if (field st closed)
                  (SimSendClosed val)
                  (let ([mcap (field st max-cap)]
                        [len  (field st len)])
                    (if (and (> mcap 0) (>= len mcap))
                        (SimSendFull val (field st not-full-id))
                        (begin
                          (when (and (= mcap 0) (>= len (field st buf-cap)))
                            (sim-chan-grow-buf! st))
                          (let* ([bcap (field st buf-cap)]
                                 [head (field st head)]
                                 [sum  (+ head len)]
                                 [tail (if (>= sum bcap) (- sum bcap) sum)])
                            (ptr-write! (ptr-add (field st buf) tail) val)
                            (set-field! st len (+ len 1))
                            (SimSendOk (field st sched-inner)
                                       (field st not-empty-id)))))))))))))

(define-fn (sim-chan-try-send! #:forall (T)
                               [ch : (Ref (SimChan T))]
                               [val : T]) -> (Result Unit T)
  (match (sim-chan-send-step! ch val)
    [(SimSendOk sched-ptr wid)
     (sim-wake-one-raw! sched-ptr wid)
     (Ok (void))]
    [(SimSendFull v _wid) (Err v)]
    [(SimSendClosed v) (Err v)]))

(define-fn (sim-chan-send! #:forall (T)
                           [ch : (Ref (SimChan T))]
                           [val : T]) -> (Result Unit T)
  (loop ([v : T val])
    (match (sim-chan-send-step! ch v)
      [(SimSendOk sched-ptr wid)
       (sim-wake-one-raw! sched-ptr wid)
       (Ok (void))]
      [(SimSendClosed v2) (Err v2)]
      [(SimSendFull v2 wid)
       (if (fiber-in-fiber?)
           (begin
             (let ([_rv (fiber-park! wid)])
               (void))
             (recur v2))
           (Err v2))])))

(define-fn (sim-chan-recv-step! #:forall (T)
                                [ch : (Ref (SimChan T))]) -> (SimRecvStep T)
  (unsafe
    (let ([p (field ch inner)])
      (if (ptr-null? p)
          (SimRecvClosed)
          (let ([s (slice-from-raw-parts p 1)])
            (let-view #:mut ([st (slice-at s 0)])
              (let ([len (field st len)])
                (if (> len 0)
                    (let* ([bcap (field st buf-cap)]
                           [head (field st head)]
                           [val  (ptr-read (ptr-add (field st buf) head))]
                           [nh   (+ head 1)])
                      (set-field! st head (if (>= nh bcap) 0 nh))
                      (set-field! st len (- len 1))
                      (SimRecvItem val
                                   (field st sched-inner)
                                   (field st not-full-id)))
                    (if (field st closed)
                        (SimRecvClosed)
                        (SimRecvEmpty (field st not-empty-id)))))))))))

(define-fn (sim-chan-try-recv! #:forall (T)
                               [ch : (Ref (SimChan T))]) -> (Option T)
  (match (sim-chan-recv-step! ch)
    [(SimRecvItem val sched-ptr wid)
     (sim-wake-one-raw! sched-ptr wid)
     (Some val)]
    [(SimRecvEmpty _wid) (None)]
    [(SimRecvClosed) (None)]))

(define-fn (sim-chan-recv! #:forall (T)
                           [ch : (Ref (SimChan T))]) -> (Option T)
  (loop ()
    (match (sim-chan-recv-step! ch)
      [(SimRecvItem val sched-ptr wid)
       (sim-wake-one-raw! sched-ptr wid)
       (Some val)]
      [(SimRecvClosed) (None)]
      [(SimRecvEmpty wid)
       (if (fiber-in-fiber?)
           (begin
             (let ([_rv (fiber-park! wid)])
               (void))
             (recur))
           (None))])))

(define-fn (sim-chan-close! #:forall (T) [ch : (Ref (SimChan T))]) -> Unit
  (unsafe
    (let ([p (field ch inner)])
      (unless (ptr-null? p)
        (var ([sched-ptr : (Ptr SimSchedInner) (null-ptr SimSchedInner)])
          (var ([ne-id : u64 0])
            (var ([nf-id : u64 0])
              (let ([s (slice-from-raw-parts p 1)])
                (let-view #:mut ([st (slice-at s 0)])
                  (set-field! st closed #t)
                  (set! sched-ptr (field st sched-inner))
                  (set! ne-id (field st not-empty-id))
                  (set! nf-id (field st not-full-id))))
              (sim-wake-all-raw! sched-ptr ne-id)
              (sim-wake-all-raw! sched-ptr nf-id))))))))

(define-fn (sim-chan-len #:forall (T) [ch : (Ref (SimChan T))]) -> u64
  (unsafe
    (let ([p (field ch inner)])
      (if (ptr-null? p)
          0
          (let ([s (slice-from-raw-parts p 1)])
            (let-view ([st (slice-at s 0)])
              (field st len)))))))

(define-fn (sim-chan-is-closed? #:forall (T) [ch : (Ref (SimChan T))]) -> bool
  (unsafe
    (let ([p (field ch inner)])
      (if (ptr-null? p)
          #t
          (let ([s (slice-from-raw-parts p 1)])
            (let-view ([st (slice-at s 0)])
              (field st closed)))))))

;; ============================================================================
;; 7. Cooperative Simulation Mutex (`SimMutex<T>`)
;; ============================================================================

(define-struct SimMutexState #:layout c
  [sched-inner : (Ptr SimSchedInner)]
  [locked      : bool]
  [wait-id     : u64])

;; RAII unlock guard — unlocks and wakes the next waiting fiber even if the
;; lock body exits via an `#:abort` effect.
(define-struct SimMutexGuard #:layout c #:drop sim-mutex-guard-drop
  [state : (Ptr SimMutexState)])

(define-fn (sim-mutex-guard-drop [g : (Mut SimMutexGuard)]) -> Unit
  (unsafe
    (let ([sp (field g state)])
      (set-field! g state (null-ptr SimMutexState))
      (unless (ptr-null? sp)
        (var ([sched-ptr : (Ptr SimSchedInner) (null-ptr SimSchedInner)])
          (var ([wid : u64 0])
            (let ([s (slice-from-raw-parts sp 1)])
              (let-view #:mut ([st (slice-at s 0)])
                (set-field! st locked #f)
                (set! sched-ptr (field st sched-inner))
                (set! wid (field st wait-id))))
            (sim-wake-one-raw! sched-ptr wid)))))))

;; Cooperative mutual-exclusion cell owning a heap-allocated `T` so fibers
;; holding `(Ref (SimMutex T))` can acquire exclusive `(Mut T)` access and even
;; call `sim-yield!` while holding the lock.
(define-struct SimMutex #:forall (T) #:layout c #:drop sim-mutex-drop
  [state : (Ptr SimMutexState)]
  [val   : (Ptr T)])

(define-fn (sim-mutex-drop #:forall (T) [mu : (Mut (SimMutex T))]) -> Unit
  (unsafe
    (let ([vp (field mu val)]
          [sp (field mu state)])
      (set-field! mu val (null-ptr T))
      (set-field! mu state (null-ptr SimMutexState))
      (unless (ptr-null? vp)
        (ptr-drop! vp)
        (ptr-free! vp))
      (unless (ptr-null? sp)
        (ptr-free! sp)))))

(define-fn (sim-mutex-new #:forall (T)
                          [sched : (Ref SimSched)]
                          [val : T]) -> (SimMutex T)
  (let ([wid (sim-alloc-wait-id! sched)])
    (unsafe
      (let ([vp (ptr-alloc-uninit T 1)]
            [sp (ptr-alloc-uninit SimMutexState 1)])
        (ptr-write! vp val)
        (ptr-write! sp (SimMutexState (field sched inner) #f wid))
        (SimMutex sp vp)))))

;; Attempt non-blocking lock acquisition; returns 0 on success, or the wait-id
;; (`>= 2`) to park on if already locked.
(define-fn (sim-mutex-try-acquire-raw! [sp : (Ptr SimMutexState)]) -> u64
  (unsafe
    (let ([s (slice-from-raw-parts sp 1)])
      (let-view #:mut ([st (slice-at s 0)])
        (if (field st locked)
            (field st wait-id)
            (begin
              (set-field! st locked #t)
              0))))))

(define-fn (sim-mutex-with-lock #:forall (T R)
                                [mu : (Ref (SimMutex T))]
                                [f  : (Fn ([v : (Mut T)]) -> R)]) -> R
  (unsafe
    (let ([sp (field mu state)])
      (loop ()
        (let ([wid (sim-mutex-try-acquire-raw! sp)])
          (when (!= wid 0)
            (when (fiber-in-fiber?)
              (let ([_rv (fiber-park! wid)])
                (void))
              (recur)))))
      (let ([_guard (SimMutexGuard sp)]
            [vs     (slice-from-raw-parts (field mu val) 1)])
        (let-view #:mut ([r (slice-at vs 0)])
          (f r))))))

(define-fn (sim-mutex-try-with-lock #:forall (T R)
                                    [mu      : (Ref (SimMutex T))]
                                    [f       : (Fn ([v : (Mut T)]) -> R)]
                                    [default : R]) -> R
  (unsafe
    (let ([sp (field mu state)])
      (if (!= (sim-mutex-try-acquire-raw! sp) 0)
          default
          (let ([_guard (SimMutexGuard sp)]
                [vs     (slice-from-raw-parts (field mu val) 1)])
            (let-view #:mut ([r (slice-at vs 0)])
              (f r)))))))

;; ============================================================================
;; 8. Hygienic Native `define-syntax-rule` Handler Macros (Zero Racket!)
;; ============================================================================

(define-syntax-rule (with-os-tasks body0 body ...)
  (handle (begin body0 body ...)
    [(TaskYield)      (task-os-yield!)]
    [(TaskNowNs)      (task-os-now-ns)]
    [(TaskSleepNs ns) (task-os-sleep-ns! ns)]))

(define-syntax-rule (with-sim-tasks sched body0 body ...)
  (handle (begin body0 body ...)
    [(TaskYield)      (sim-yield! sched)]
    [(TaskNowNs)      (sim-now-ns sched)]
    [(TaskSleepNs ns) (sim-sleep-ns! sched ns)]))
