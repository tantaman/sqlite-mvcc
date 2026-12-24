#lang bedrock

;; Safe Stackful Cooperative Fiber Runtime Wrapper (`bedrock/std/fiber`).
;;
;; Encapsulates the Bedrock C runtime's stackful cooperative fiber scheduler
;; (`bedrock_fiber_*`, with ASan/TSan stack-switch instrumentation on native
;; ARM64/x86_64 and delimited-continuation semantics in the Racket reference
;; model) behind an owned RAII `Fiber` handle so callers require ZERO `unsafe`
;; for simple fibers and deterministic cleanup via `#:drop`:
;;   - `Fiber` (`#:drop`, `#:send`)
;;   - `FiberResume` (`parked : bool`, `wait-token : u64`)
;;   - `fiber-new` / `fiber-new-no-arg`
;;   - `fiber-reset!` / `fiber-reset-no-arg!`
;;   - `fiber-resume!`
;;   - `fiber-park!`
;;   - `fiber-in-fiber?`
;;   - `fiber-set-tls-hooks!`
;;   - `fiber-valid?`

(require bedrock/unsafe)

(provide Fiber
         FiberResume
         fiber-new
         fiber-new-no-arg
         fiber-reset!
         fiber-reset-no-arg!
         fiber-resume!
         fiber-park!
         fiber-in-fiber?
         fiber-set-tls-hooks!
         fiber-valid?)

(import-c (bedrock_fiber_create [fn : (CFn ((Ptr u8)) -> Unit)]
                                [arg : (Ptr u8)]
                                [stack-bytes : u64]) -> (Ptr u8))
(import-c (bedrock_fiber_reset [f : (Ptr u8)]
                               [fn : (CFn ((Ptr u8)) -> Unit)]
                               [arg : (Ptr u8)]) -> Unit)
(import-c (bedrock_fiber_destroy [f : (Ptr u8)]) -> Unit)
(import-c (bedrock_fiber_resume [f : (Ptr u8)]
                                [resume-val : i64]
                                [out-wait-tok : (Ptr u64)]) -> i32)
(import-c (bedrock_fiber_park [wait-token : u64]) -> i64 #:effects (SuspendWait))
(import-c (bedrock_fiber_in_fiber) -> i32)
(import-c (bedrock_fiber_set_tls_hooks [save-fn : (CFn ((Ptr u64)) -> Unit)]
                                       [restore-fn : (CFn ((Ptr u64)) -> Unit)]) -> Unit)

(define-struct FiberResume #:layout c
  [parked     : bool]
  [wait-token : u64])

(define-struct Fiber #:layout c #:drop fiber-drop #:send
  [raw : (Ptr u8)])

(define-fn (fiber-drop [f : (Mut Fiber)]) -> Unit
  (unsafe
    (let ([p (field f raw)])
      (set-field! f raw (null-ptr u8))
      (unless (ptr-null? p)
        (bedrock_fiber_destroy p)))))

(define-fn (fiber-new [entry : (CFn ((Ptr u8)) -> Unit)]
                      [arg : (Ptr u8)]
                      [stack-bytes : u64]) -> Fiber
  (Fiber (bedrock_fiber_create entry arg stack-bytes)))

(define-fn (fiber-new-no-arg [entry : (CFn ((Ptr u8)) -> Unit)]
                             [stack-bytes : u64]) -> Fiber
  (unsafe
    (Fiber (bedrock_fiber_create entry (null-ptr u8) stack-bytes))))

(define-fn (fiber-reset! [f : (Mut Fiber)]
                         [entry : (CFn ((Ptr u8)) -> Unit)]
                         [arg : (Ptr u8)]) -> Unit
  (unsafe
    (let ([p (field f raw)])
      (unless (ptr-null? p)
        (bedrock_fiber_reset p entry arg)))))

(define-fn (fiber-reset-no-arg! [f : (Mut Fiber)]
                                [entry : (CFn ((Ptr u8)) -> Unit)]) -> Unit
  (unsafe
    (let ([p (field f raw)])
      (unless (ptr-null? p)
        (bedrock_fiber_reset p entry (null-ptr u8))))))

(define-fn (fiber-resume! [f : (Mut Fiber)] [resume-val : i64]) -> FiberResume
  (unsafe
    (let ([p (field f raw)])
      (if (ptr-null? p)
          (FiberResume #f 0)
          (var ([wtok : u64 0])
            (let ([rc (bedrock_fiber_resume p resume-val (mut-as-ptr wtok))])
              (FiberResume (!= rc 0) wtok)))))))

(define-fn (fiber-park! [wait-token : u64]) -> i64
  (bedrock_fiber_park wait-token))

(define-fn (fiber-in-fiber?) -> bool
  (!= (bedrock_fiber_in_fiber) 0))

(define-fn (fiber-set-tls-hooks! [save-fn : (CFn ((Ptr u64)) -> Unit)]
                                 [restore-fn : (CFn ((Ptr u64)) -> Unit)]) -> Unit
  (bedrock_fiber_set_tls_hooks save-fn restore-fn))

(define-fn (fiber-valid? [f : (Ref Fiber)]) -> bool
  (unsafe
    (not (ptr-null? (field f raw)))))
