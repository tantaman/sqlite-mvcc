#lang bedrock

;; Safe Thread-Safe Once-Initialized Heap Cell `(OnceBox T)`.
;;
;; Encapsulates acquire/release atomic pointer publication (`AtomicPtr T`) with
;; automatic deterministic drop (`#:drop`) and sendability (`#:send` iff `T` is
;; sendable). Callers require ZERO `unsafe`:
;;   - `once-box-new`         : construct an empty `(OnceBox T)` without allocating
;;   - `once-box-is-init?`    : acquire-load check for initialization
;;   - `once-box-set!`        : attempt to initialize; losing racers cleanly drop `val`
;;   - `once-box-get-or-init` : `define-view` guaranteeing initialization & lending `(Ref T)`
;;   - `once-box-with-ref`    : borrow `(Ref T)` if initialized, else return `default`
;;   - `once-box-with-mut`    : exclusively borrow `(Mut T)` if initialized, else `default`

(require bedrock/unsafe
         bedrock/std/option)

(provide OnceBox
         once-box-new
         once-box-is-init?
         once-box-set!
         once-box-get-or-init
         once-box-with-ref
         once-box-with-mut
         once-box-as-ref
         once-box-as-mut)

(define-struct OnceBox #:forall (T) #:layout c #:drop once-box-drop #:send #:static-zero
  [ptr : (AtomicPtr T)])

(define-fn (once-box-drop #:forall (T) [cell : (Mut (OnceBox T))]) -> Unit
  (unsafe
    (let-view ([ap (field cell ptr)])
      (let ([p (atomic-ptr-swap! ap (null-ptr T) #:order acq-rel)])
        (unless (ptr-null? p)
          (ptr-drop! p)
          (ptr-free! p))))))

(define-fn (once-box-new #:forall (T)) -> (OnceBox T)
  (unsafe
    (OnceBox (atomic-ptr-new (null-ptr T)))))

(define-fn (once-box-is-init? #:forall (T) [cell : (Ref (OnceBox T))]) -> bool
  (unsafe
    (let-view ([ap (field cell ptr)])
      (not (ptr-null? (atomic-ptr-load ap #:order acquire))))))

;; Attempt to publish `val` into `cell`.
;; Returns `#t` if this call initialized `cell`, or `#f` (dropping `val`) if already initialized.
(define-fn (once-box-set! #:forall (T) [cell : (Ref (OnceBox T))] [val : T]) -> bool
  (unsafe
    (let-view ([ap (field cell ptr)])
      (if (not (ptr-null? (atomic-ptr-load ap #:order acquire)))
          #f
          (let ([cand (ptr-alloc T 1)])
            (ptr-write! cand val)
            (if (atomic-ptr-cas! ap (null-ptr T) cand #:order acq-rel)
                #t
                (begin
                  (ptr-drop! cand)
                  (ptr-free! cand)
                  #f)))))))

;; Scoped view guaranteeing `cell` is initialized and lending immutable `(Ref T)`.
;; Safe for concurrent initialization across threads: if two threads race, the loser
;; deterministically drops its duplicate value and reads the winner's published value.
(define-view (once-box-get-or-init #:forall (T)
                                   [cell : (Ref (OnceBox T))]
                                   [init : (Fn () -> T)])
  -> [val : (Ref T)]
  (unsafe
    (let ([p (let-view ([ap (field cell ptr)])
               (let ([p0 (atomic-ptr-load ap #:order acquire)])
                 (if (not (ptr-null? p0))
                     p0
                     (let ([cand (ptr-alloc T 1)])
                       (ptr-write! cand (init))
                       (if (atomic-ptr-cas! ap (null-ptr T) cand #:order acq-rel)
                           cand
                           (begin
                             (ptr-drop! cand)
                             (ptr-free! cand)
                             (atomic-ptr-load ap #:order acquire)))))))])
      (let ([s (slice-from-raw-parts p 1)])
        (let-view ([r (slice-at s 0)])
          (yield r))))))

;; Borrow `(Ref T)` if initialized, otherwise return `default` without initializing.
(define-fn (once-box-with-ref #:forall (T R)
                              [cell : (Ref (OnceBox T))]
                              [f : (Fn ([val : (Ref T)]) -> R)]
                              [default : R]) -> R
  (unsafe
    (let ([p (let-view ([ap (field cell ptr)])
               (atomic-ptr-load ap #:order acquire))])
      (if (ptr-null? p)
          default
          (let ([s (slice-from-raw-parts p 1)])
            (let-view ([r (slice-at s 0)])
              (f r)))))))

;; Exclusively borrow `(Mut T)` if initialized (requires `(Mut (OnceBox T))`), else `default`.
(define-fn (once-box-with-mut #:forall (T R)
                              [cell : (Mut (OnceBox T))]
                              [f : (Fn ([val : (Mut T)]) -> R)]
                              [default : R]) -> R
  (unsafe
    (let ([p (let-view ([ap (field cell ptr)])
               (atomic-ptr-load ap #:order acquire))])
      (if (ptr-null? p)
          default
          (let ([s (slice-from-raw-parts p 1)])
            (let-view #:mut ([r (slice-at s 0)])
              (f r)))))))

;; Non-CPS borrow of `(Ref T)` if initialized, else `(None)` (8-byte niche layout).
(define-fn (once-box-as-ref #:forall (T) [cell : (Ref (OnceBox T))]) -> (Option (Ref T))
  #:from (cell)
  #:inline always
  (unsafe
    (let ([p (let-view ([ap (field cell ptr)])
               (atomic-ptr-load ap #:order acquire))])
      (if (ptr-null? p)
          (None)
          (let ([s (slice-from-raw-parts p 1)])
            (let-view ([r (slice-at s 0)])
              (Some r)))))))

;; Non-CPS exclusive borrow of `(Mut T)` if initialized, else `(None)` (8-byte niche layout).
(define-fn (once-box-as-mut #:forall (T) [cell : (Mut (OnceBox T))]) -> (Option (Mut T))
  #:from (cell)
  #:inline always
  (unsafe
    (let ([p (let-view ([ap (field cell ptr)])
               (atomic-ptr-load ap #:order acquire))])
      (if (ptr-null? p)
          (None)
          (let ([s (slice-from-raw-parts p 1)])
            (let-view #:mut ([r (slice-at s 0)])
              (Some r)))))))
