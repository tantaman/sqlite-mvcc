#lang racket/base

;; #lang actor — Cooperative Non-Reentrant Actor Surface Language over #lang bedrock.
;;
;; Re-exports all of #lang bedrock plus concise actor surface syntax:
;;   - `(yield)`                      -> `(perform Suspend)`
;;   - `(spawn ActorName init ...)`   -> `(actor-spawn ActorName init ...)`
;;   - `(send! actor Msg arg ...)`    -> `(actor-send! actor Msg arg ...)`
;;   - `(ask! actor Msg arg ...)`     -> `(actor-ask! actor Msg arg ...)`
;;
;; All actor declarations, handlers, message sendability, epoch-pinning
;; (no `yield`/`ask!`/`Suspend` inside `with-epoch`, `#:no-suspend`, or `#:drop`),
;; and non-recursive `Suspend` constraints are enforced by Bedrock's single
;; trusted kernel checker.
;; Suspension is colourless: functions, actor handlers, tests, and `export-c`
;; entry points may `yield` or `ask!` without declaring `#:effects (Suspend)` or
;; installing root `handle` wrappers, while `#:no-suspend` opts into a static
;; no-suspension guarantee. An actor's fields are reachable only through `self`
;; in its own handlers.
;;
;; Native code runs actors on the thread that spawned them, each handler to
;; completion: `send!` queues, `ask!` runs the target in place after the messages
;; already queued for it, and an `ask!` to an actor whose handler is running
;; aborts as a deadlock (see actor-runtime-c-source in bedrock/compiler/c-runtime.rkt).

(module impl racket/base
  (require (for-syntax racket/base)
           (only-in bedrock
                    perform Suspend
                    actor-spawn actor-send! actor-ask!))

  (provide yield spawn send! ask!)

  (define-syntax (yield stx)
    (syntax-case stx ()
      [(_)
       (syntax-property
        (syntax/loc stx (perform Suspend))
        'bedrock-context
        "actor cooperative `(yield)` suspension point")]
      [_
       (raise-syntax-error 'yield "expected `(yield)` with no arguments" stx)]))

  (define-syntax (spawn stx)
    (syntax-case stx ()
      [(_ actor-name init-expr ...)
       (identifier? #'actor-name)
       (syntax-property
        (syntax/loc stx (actor-spawn actor-name init-expr ...))
        'bedrock-context
        (format "actor `(spawn ~a ...)`" (syntax-e #'actor-name)))]
      [_
       (raise-syntax-error 'spawn "expected `(spawn ActorName init-expr ...)`" stx)]))

  (define-syntax (send! stx)
    (syntax-case stx ()
      [(_ actor-ref msg-name arg ...)
       (identifier? #'msg-name)
       (syntax-property
        (syntax/loc stx (actor-send! actor-ref msg-name arg ...))
        'bedrock-context
        (format "actor `(send! ... ~a ...)`" (syntax-e #'msg-name)))]
      [_
       (raise-syntax-error 'send! "expected `(send! actor-ref MsgName arg ...)`" stx)]))

  (define-syntax (ask! stx)
    (syntax-case stx ()
      [(_ actor-ref msg-name arg ...)
       (identifier? #'msg-name)
       (syntax-property
        (syntax/loc stx (actor-ask! actor-ref msg-name arg ...))
        'bedrock-context
        (format "actor `(ask! ... ~a ...)`" (syntax-e #'msg-name)))]
      [_
       (raise-syntax-error 'ask! "expected `(ask! actor-ref MsgName arg ...)`" stx)])))

(require (only-in bedrock
                  [#%module-begin br:#%module-begin]
                  [require br:require]
                  [provide br:provide]
                  [define-struct br:define-struct])
         (except-in bedrock #%module-begin require provide define-struct)
         'impl)

(provide (except-out (all-from-out bedrock)
                     br:#%module-begin br:require br:provide br:define-struct)
         (rename-out [br:#%module-begin #%module-begin]
                     [br:require require]
                     [br:provide provide]
                     [br:define-struct define-struct])
         yield
         spawn
         send!
         ask!)
