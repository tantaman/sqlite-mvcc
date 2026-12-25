#lang bedrock

;; Safe Generic Option Type `(Option T)` for the Bedrock Standard Library.
;;
;; Requires ZERO `unsafe`, works with both copyable scalars and owned resources
;; (`Box`, `Vec`, structs with `#:drop`), and provides combinators plus scoped
;; borrow helpers.

(provide Option
         None
         Some
         option-is-some?
         option-is-none?
         option-unwrap-or
         option-unwrap-or-else
         option-map
         option-and-then
         option-with-ref
         option-with-mut
         option-as-ref
         option-as-mut
         option-clone
         option-eq?
         option-hash)

(define-union Option #:forall (T) #:derive (clone eq hash)
  (None)
  (Some [val : T]))

(define-fn (option-is-some? #:forall (T) [opt : (Ref (Option T))]) -> bool
  (match opt
    [(Some _v) #t]
    [(None) #f]))

(define-fn (option-is-none? #:forall (T) [opt : (Ref (Option T))]) -> bool
  (match opt
    [(Some _v) #f]
    [(None) #t]))

(define-fn (option-unwrap-or #:forall (T) [opt : (Option T)] [default : T]) -> T
  (match opt
    [(Some v) v]
    [(None) default]))

(define-fn (option-unwrap-or-else #:forall (T)
                                  [opt : (Option T)]
                                  [f : (Fn () -> T)]) -> T
  (match opt
    [(Some v) v]
    [(None) (f)]))

(define-fn (option-map #:forall (T U)
                       [opt : (Option T)]
                       [f : (Fn ([x : T]) -> U)]) -> (Option U)
  (match opt
    [(Some v) (Some (f v))]
    [(None) (None)]))

(define-fn (option-and-then #:forall (T U)
                            [opt : (Option T)]
                            [f : (Fn ([x : T]) -> (Option U))]) -> (Option U)
  (match opt
    [(Some v) (f v)]
    [(None) (None)]))

(define-fn (option-with-ref #:forall (T R)
                            [opt : (Ref (Option T))]
                            [f : (Fn ([v : (Ref T)]) -> R)]
                            [default : R]) -> R
  (match opt
    [(Some v) (f v)]
    [(None) default]))

(define-fn (option-with-mut #:forall (T R)
                            [opt : (Mut (Option T))]
                            [f : (Fn ([v : (Mut T)]) -> R)]
                            [default : R]) -> R
  (match opt
    [(Some v) (f v)]
    [(None) default]))

(define-fn (option-as-ref #:forall (T) [opt : (Ref (Option T))]) -> (Option (Ref T))
  #:from (opt)
  #:inline always
  (match opt
    [(Some v) (Some v)]
    [(None) (None)]))

(define-fn (option-as-mut #:forall (T) [opt : (Mut (Option T))]) -> (Option (Mut T))
  #:from (opt)
  #:inline always
  (match opt
    [(Some v) (Some v)]
    [(None) (None)]))
