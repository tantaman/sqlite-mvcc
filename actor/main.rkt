#lang racket/base

;; #lang actor — Multi-Core Refcounted Non-Reentrant Actor Surface Language over #lang bedrock.
;;
;; Re-exports all of #lang bedrock plus concise actor surface syntax:
;;   - `(yield)`                                         -> `(perform Suspend)`
;;   - `(spawn ActorName init ...)`                      -> `(actor-spawn ActorName init ...)`
;;   - `(send! actor Msg arg ...)`                       -> `(actor-send! actor Msg arg ...)`
;;   - `(ask! actor Msg arg ...)`                        -> `(actor-ask! actor Msg arg ...)`
;;   - `(ask-or! actor Msg arg ... #:or fallback)`       -> `(actor-ask-or! actor Msg arg ... #:or fallback)`
;;   - `(ask-timeout-or! actor Msg arg ... #:timeout ns #:or fallback)`
;;                                                       -> `(actor-ask-timeout-or! actor Msg arg ... #:timeout ns #:or fallback)`
;;   - `(self-actor)`                                    -> `(actor-self)`
;;   - `(clone-actor actor)`                             -> `(actor-clone actor)`
;;   - `(stop! actor)`                                   -> `(actor-stop! actor)`
;;   - `(stopped? actor)`                                -> `(actor-is-stopped? actor)`
;;
;; All actor declarations, handlers, message & field sendability, refcounted lifecycle,
;; epoch-pinning (no `yield`/`ask!`/`Suspend` inside `with-epoch`, `#:no-suspend`, or `#:drop`),
;; and non-recursive `Suspend` constraints are enforced by Bedrock's single trusted kernel checker.

(module impl racket/base
  (require (for-syntax racket/base)
           (only-in bedrock
                    perform Suspend
                    actor-spawn actor-send! actor-ask!
                    actor-ask-or! actor-ask-timeout-or!
                    actor-clone actor-self actor-stop! actor-is-stopped?))

  (provide yield spawn send! ask! ask-or! ask-timeout-or!
           self-actor clone-actor stop! stopped?)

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
       (raise-syntax-error 'ask! "expected `(ask! actor-ref MsgName arg ...)`" stx)]))

  (define-syntax (ask-or! stx)
    (syntax-case stx ()
      [(_ actor-ref msg-name rest ...)
       (identifier? #'msg-name)
       (syntax-property
        (syntax/loc stx (actor-ask-or! actor-ref msg-name rest ...))
        'bedrock-context
        (format "actor `(ask-or! ... ~a ...)`" (syntax-e #'msg-name)))]
      [_
       (raise-syntax-error 'ask-or! "expected `(ask-or! actor-ref MsgName arg ... #:or fallback)`" stx)]))

  (define-syntax (ask-timeout-or! stx)
    (syntax-case stx ()
      [(_ actor-ref msg-name rest ...)
       (identifier? #'msg-name)
       (syntax-property
        (syntax/loc stx (actor-ask-timeout-or! actor-ref msg-name rest ...))
        'bedrock-context
        (format "actor `(ask-timeout-or! ... ~a ...)`" (syntax-e #'msg-name)))]
      [_
       (raise-syntax-error 'ask-timeout-or!
                           "expected `(ask-timeout-or! actor-ref MsgName arg ... #:timeout ns #:or fallback)`"
                           stx)]))

  (define-syntax (self-actor stx)
    (syntax-case stx ()
      [(_) (syntax/loc stx (actor-self))]
      [_ (raise-syntax-error 'self-actor "expected `(self-actor)` with no arguments" stx)]))

  (define-syntax (clone-actor stx)
    (syntax-case stx ()
      [(_ a) (syntax/loc stx (actor-clone a))]
      [_ (raise-syntax-error 'clone-actor "expected `(clone-actor actor)`" stx)]))

  (define-syntax (stop! stx)
    (syntax-case stx ()
      [(_ a) (syntax/loc stx (actor-stop! a))]
      [_ (raise-syntax-error 'stop! "expected `(stop! actor)`" stx)]))

  (define-syntax (stopped? stx)
    (syntax-case stx ()
      [(_ a) (syntax/loc stx (actor-is-stopped? a))]
      [_ (raise-syntax-error 'stopped? "expected `(stopped? actor)`" stx)])))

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
         ask!
         ask-or!
         ask-timeout-or!
         self-actor
         clone-actor
         stop!
         stopped?)
