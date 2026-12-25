#lang bedrock

;; Safe Generic Result Type `(Result T E)` for the Bedrock Standard Library.
;;
;; Requires ZERO `unsafe`, supports owned resources in both `Ok` and `Err`,
;; and provides standard value/error combinators.

(provide Result
         Ok
         Err
         result-is-ok?
         result-is-err?
         result-unwrap-or
         result-unwrap-or-else
         result-map
         result-map-err
         result-and-then
         result-clone
         result-eq?
         result-hash)

(define-union Result #:forall (T E) #:derive (clone eq hash)
  (Ok [val : T])
  (Err [err : E]))

(define-fn (result-is-ok? #:forall (T E) [r : (Ref (Result T E))]) -> bool
  (match r
    [(Ok _v) #t]
    [(Err _e) #f]))

(define-fn (result-is-err? #:forall (T E) [r : (Ref (Result T E))]) -> bool
  (match r
    [(Ok _v) #f]
    [(Err _e) #t]))

(define-fn (result-unwrap-or #:forall (T E) [r : (Result T E)] [default : T]) -> T
  (match r
    [(Ok v) v]
    [(Err _e) default]))

(define-fn (result-unwrap-or-else #:forall (T E)
                                  [r : (Result T E)]
                                  [f : (Fn ([e : E]) -> T)]) -> T
  (match r
    [(Ok v) v]
    [(Err e) (f e)]))

(define-fn (result-map #:forall (T U E)
                       [r : (Result T E)]
                       [f : (Fn ([x : T]) -> U)]) -> (Result U E)
  (match r
    [(Ok v) (Ok (f v))]
    [(Err e) (Err e)]))

(define-fn (result-map-err #:forall (T E F)
                           [r : (Result T E)]
                           [f : (Fn ([e : E]) -> F)]) -> (Result T F)
  (match r
    [(Ok v) (Ok v)]
    [(Err e) (Err (f e))]))

(define-fn (result-and-then #:forall (T U E)
                            [r : (Result T E)]
                            [f : (Fn ([x : T]) -> (Result U E))]) -> (Result U E)
  (match r
    [(Ok v) (f v)]
    [(Err e) (Err e)]))
