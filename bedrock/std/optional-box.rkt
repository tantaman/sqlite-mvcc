#lang bedrock

;; Fixed, nullable ownership for recursive data and C-compatible layouts.
;; A present slot owns exactly one initialized element. Only this module
;; constructs slots. Borrowing is scoped, and no borrowed pointer can be
;; adopted by an owner.
(require bedrock/unsafe
         bedrock/std/option)

(provide OptionalBox box-empty box-present box-empty? box-with-ref box-with-mut
         box-as-ref box-as-mut
         optional-box-view optional-box-mut-view)

(define-struct OptionalBox #:forall (T) #:layout c #:drop optional-box-drop #:send
  [ptr : (Ptr T)])

(define-fn (box-empty #:forall (T)) -> (OptionalBox T)
  (unsafe (OptionalBox (null-ptr T))))

(define-fn (box-present #:forall (T) [value : T]) -> (OptionalBox T)
  (unsafe
    (let ([p (ptr-alloc-uninit T 1)])
      (ptr-write! p value)
      (OptionalBox p))))

(define-fn (box-empty? #:forall (T) [box : (Ref (OptionalBox T))]) -> bool
  (unsafe (ptr-null? (field box ptr))))

(define-fn (optional-box-drop #:forall (T) [box : (Mut (OptionalBox T))]) -> Unit
  (unsafe
    (let ([p (field box ptr)])
      (unless (ptr-null? p)
        (set-field! box ptr (null-ptr T))
        (ptr-drop! p)
        (ptr-free! p)))))

;; Lending a slice also permits effects inside the caller's let-view.
;; The empty case has length zero and cannot be dereferenced.
(define-view (optional-box-view #:forall (T) [box : (Ref (OptionalBox T))])
  -> ([s : (Ref (Slice T n))] [n : u64])
  (unsafe
    (let* ([p (field box ptr)] [n : u64 (if (ptr-null? p) 0 1)]
           [s (slice-from-raw-parts p n)])
      (yield s n))))

(define-view (optional-box-mut-view #:forall (T) [box : (Mut (OptionalBox T))])
  -> ([s : (Mut (Slice T n))] [n : u64])
  (unsafe
    (let* ([p (field box ptr)] [n : u64 (if (ptr-null? p) 0 1)]
           [s (slice-from-raw-parts p n)])
      (yield s n))))

(define-fn (box-with-ref #:forall (T R) [box : (Ref (OptionalBox T))]
                         [f : (Fn ([value : (Ref T)]) -> R)] [default : R]) -> R
  (unsafe
    (let ([p (field box ptr)])
      (if (ptr-null? p) default
          (let ([s (slice-from-raw-parts p 1)])
            (let-view ([elem (slice-at s 0)]) (f elem)))))))

(define-fn (box-with-mut #:forall (T R) [box : (Mut (OptionalBox T))]
                         [f : (Fn ([value : (Mut T)]) -> R)] [default : R]) -> R
  (unsafe
    (let ([p (field box ptr)])
      (if (ptr-null? p) default
          (let ([s (slice-from-raw-parts p 1)])
            (let-view #:mut ([elem (slice-at s 0)]) (f elem)))))))

(define-fn (box-as-ref #:forall (T) [box : (Ref (OptionalBox T))]) -> (Option (Ref T))
  #:from (box)
  #:inline always
  (unsafe
    (let ([p (field box ptr)])
      (if (ptr-null? p)
          (None)
          (let ([s (slice-from-raw-parts p 1)])
            (let-view ([elem (slice-at s 0)])
              (Some elem)))))))

(define-fn (box-as-mut #:forall (T) [box : (Mut (OptionalBox T))]) -> (Option (Mut T))
  #:from (box)
  #:inline always
  (unsafe
    (let ([p (field box ptr)])
      (if (ptr-null? p)
          (None)
          (let ([s (slice-from-raw-parts p 1)])
            (let-view #:mut ([elem (slice-at s 0)])
              (Some elem)))))))
