#lang bedrock

;; Safe Generic Growable Vector `(Vec T)` for the Bedrock Standard Library.
;;
;; All `bedrock/unsafe` operations (typed heap allocation, raw pointer indexing,
;; in-place resource destruction, and slice lending) are strictly encapsulated
;; inside this module. Callers require ZERO `unsafe` and get automatic `#:drop`
;; (including recursive destruction of owned elements), bounds-checked scoped
;; borrows (`vec-with-ref`, `vec-with-mut`, `vec-with-slice`, `vec-with-mut-slice`),
;; and move-safe extraction (`vec-pop!`, `vec-replace!`).

(require bedrock/unsafe)

(provide Vec
         BoxedSlice
         vec-into-boxed-slice
         boxed-slice-len
         boxed-slice-swap!
         boxed-slice-view
         boxed-slice-mut-view
         boxed-slice-at
         boxed-slice-at-mut
         VecOutOfBounds
         VecOpt
         VecNone
         VecSome
         vec-new
         vec-try-with-cap
         vec-try-zeroed-u8
         vec-try-zeroed-i64
         vec-with-cap
         vec-len
         vec-cap
         vec-is-empty
         vec-ensure-cap!
         vec-reserve!
         vec-push!
         vec-pop!
         vec-replace!
         vec-set!
         vec-swap!
         vec-clear!
         vec-truncate!
         vec-with-ref
         vec-with-mut
         vec-with-slice
         vec-with-mut-slice
         vec-slice
         vec-mut-slice
         vec-at
         vec-at-mut
         vec-repeat-u8
         vec-append-slice-u8!
         vec-append-repeat-u8!)

;; Effect aborted when `vec-at`, `vec-at-mut`, `boxed-slice-at`, or
;; `boxed-slice-at-mut` is given `idx >= len`.
(define-effect VecOutOfBounds #:abort)

;; Generic owned option returned by `vec-pop!` and `vec-replace!`.
(define-union VecOpt #:forall (T)
  (VecNone)
  (VecSome [val : T]))

;; Owned contiguous growable array of `T` with automatic `#:drop`.
(define-struct Vec #:forall (T) #:layout c #:drop vec-drop #:send
  [ptr : (Ptr T)]
  [len : u64]
  [cap : u64])

;; A fixed-length owner needs no capacity word. Conversion consumes
;; the Vec and keeps its allocation, including any unused capacity.
(define-struct BoxedSlice #:forall (T) #:layout c #:drop boxed-slice-drop #:send
  [ptr : (Ptr T)]
  [len : u64])

(define-fn (drop-buffer! #:forall (T) [p : (Ptr T)] [n : u64]) -> Unit
  #:inline always
  (unsafe
    (unless (ptr-null? p)
      (for-index ([i n]) (ptr-drop! (ptr-add p i)))
      (ptr-free! p))))

(define-fn (vec-drop #:forall (T) [v : (Mut (Vec T))]) -> Unit
  (unsafe
    (drop-buffer! (field v ptr) (field v len))
    (set-field! v ptr (null-ptr T))
    (set-field! v len 0)
    (set-field! v cap 0)))

(define-fn (boxed-slice-drop #:forall (T) [s : (Mut (BoxedSlice T))]) -> Unit
  (unsafe
    (drop-buffer! (field s ptr) (field s len))
    (set-field! s ptr (null-ptr T))
    (set-field! s len 0)))

(define-fn (vec-into-boxed-slice #:forall (T) [v : (Vec T)]) -> (BoxedSlice T)
  (unsafe
    (let* ([owned v] [p (field owned ptr)] [n (field owned len)])
      (set-field! owned ptr (null-ptr T))
      (set-field! owned len 0)
      (set-field! owned cap 0)
      (BoxedSlice p n))))

(define-fn (boxed-slice-len #:forall (T) [s : (Ref (BoxedSlice T))]) -> u64
  (field s len))

(define-view (boxed-slice-view #:forall (T) [v : (Ref (BoxedSlice T))])
  -> ([s : (Ref (Slice T n))] [n : u64])
  (unsafe
    (let* ([n (field v len)] [s (slice-from-raw-parts (field v ptr) n)])
      (yield s n))))

(define-view (boxed-slice-mut-view #:forall (T) [v : (Mut (BoxedSlice T))])
  -> ([s : (Mut (Slice T n))] [n : u64])
  (unsafe
    (let* ([n (field v len)] [s (slice-from-raw-parts (field v ptr) n)])
      (yield s n))))

(define-view (boxed-slice-at #:forall (T) [v : (Ref (BoxedSlice T))] [idx : u64])
  -> [elem : (Ref T)]
  #:effects (VecOutOfBounds)
  (let ([n (field v len)])
    (if (< idx n)
        (unsafe
          (let ([s (slice-from-raw-parts (field v ptr) n)])
            (let-view ([elem (slice-at s idx)])
              (yield elem))))
        (perform VecOutOfBounds))))

(define-view (boxed-slice-at-mut #:forall (T) [v : (Mut (BoxedSlice T))] [idx : u64])
  -> [elem : (Mut T)]
  #:effects (VecOutOfBounds)
  (let ([n (field v len)])
    (if (< idx n)
        (unsafe
          (let ([s (slice-from-raw-parts (field v ptr) n)])
            (let-view #:mut ([elem (slice-at s idx)])
              (yield elem))))
        (perform VecOutOfBounds))))

;; Construct an empty `(Vec T)` without allocating.
(define-fn (vec-new #:forall (T)) -> (Vec T)
  (unsafe
    (Vec (null-ptr T) 0 0)))

;; Construct an empty `(Vec T)` with pre-allocated capacity for `cap` elements.
(define-fn (vec-with-cap #:forall (T) [cap : u64]) -> (Vec T)
  (unsafe
    (if (= cap 0)
        (Vec (null-ptr T) 0 0)
        (Vec (ptr-alloc-uninit T cap) 0 cap))))

;; Optional work buffers can decline an allocation on size overflow or
;; allocator failure. Only expose initialized elements for types whose
;; all-zero bit pattern is a valid value.
(define-fn (vec-try-with-cap #:forall (Elem) [cap : u64]) -> (VecOpt (Vec Elem))
  (if (= cap 0)
      (VecSome (vec-new #:types (Elem)))
      (unsafe
        (let ([p (ptr-try-alloc Elem cap)])
          (if (ptr-null? p) (VecNone) (VecSome (Vec p 0 cap)))))))

(define-fn (vec-try-zeroed-u8 [n : u64]) -> (VecOpt (Vec u8))
  (if (= n 0)
      (VecSome (vec-new #:types (u8)))
      (unsafe
        (let ([p (ptr-try-alloc u8 n)])
          (if (ptr-null? p) (VecNone) (VecSome (Vec p n n)))))))

(define-fn (vec-try-zeroed-i64 [n : u64]) -> (VecOpt (Vec i64))
  (if (= n 0)
      (VecSome (vec-new #:types (i64)))
      (unsafe
        (let ([p (ptr-try-alloc i64 n)])
          (if (ptr-null? p) (VecNone) (VecSome (Vec p n n)))))))

;; Return current number of live elements.
(define-fn (vec-len #:forall (T) [v : (Ref (Vec T))]) -> u64
  (field v len))

;; Return current allocated element capacity.
(define-fn (vec-cap #:forall (T) [v : (Ref (Vec T))]) -> u64
  (field v cap))

;; Return `#t` iff the vector has length 0.
(define-fn (vec-is-empty #:forall (T) [v : (Ref (Vec T))]) -> bool
  (= (field v len) 0))

(define-fn (fill-u8-slice! [s : (Mut (Slice u8 n))] [n : u64] [v : u8]) -> Unit
  #:inline always
  (slice-fill! s 0 n v))

;; Construct a `(Vec u8)` of exact length `n`, bulk-filled with byte `v`.
;; Uses zeroed `ptr-alloc` (`calloc`) when `v == 0`, otherwise `ptr-alloc-uninit` + `slice-fill!` (`llvm.memset`).
(define-fn (vec-repeat-u8 [n : u64] [v : u8]) -> (Vec u8)
  (unsafe
    (if (= n 0)
        (Vec (null-ptr u8) 0 0)
        (if (= v 0)
            (Vec (ptr-alloc u8 n) n n)
            (let* ([p (ptr-alloc-uninit u8 n)]
                   [s (slice-from-raw-parts p n)])
              (fill-u8-slice! s n v)
              (Vec p n n))))))

;; Ensure capacity is at least `min-cap` total elements, growing geometrically (>= 2x).
(define-fn (vec-ensure-cap! #:forall (T) [v : (Mut (Vec T))] [min-cap : u64]) -> Unit
  #:inline never
  #:cold
  (let ([cur-cap (field v cap)])
    (when (> min-cap cur-cap)
      (let* ([doubled (if (= cur-cap 0) 8 (* cur-cap 2))]
             [safe-doubled (if (< doubled cur-cap) min-cap doubled)]
             [new-cap (if (> min-cap safe-doubled) min-cap safe-doubled)])
        (unsafe
          (let* ([old-p (field v ptr)]
                 [old-len (field v len)]
                 [new-p (if (ptr-null? old-p)
                            (ptr-alloc-uninit T new-cap)
                            (ptr-realloc! old-p old-len new-cap))])
            (set-field! v ptr new-p)
            (set-field! v cap new-cap)))))))

;; Ensure capacity for at least `additional` more elements beyond current `len`.
(define-fn (vec-reserve! #:forall (T) [v : (Mut (Vec T))] [additional : u64]) -> Unit
  (let ([cur-len (field v len)])
    (when (> additional 0)
      ;; Saturate impossible requests. The allocator rejects capacities
      ;; beyond the target's addressable range before doing arithmetic.
      (let* ([sum (+ cur-len additional)]
             [need (if (< sum cur-len) #xffffffffffffffff sum)])
        (when (unlikely (> need (field v cap)))
          (vec-ensure-cap! v need))))))

;; Private view for the two bulk initializers below. Only write to the
;; spare range, then publish its length after the borrow ends. No caller
;; can read uninitialized storage or observe a partially extended vector.
(define-view (vec-u8-storage [v : (Mut (Vec u8))])
  -> ([s : (Mut (Slice u8 cap))] [cap : u64])
  (unsafe
    (let* ([cap (field v cap)]
           [s (slice-from-raw-parts (field v ptr) cap)])
      (yield s cap))))

(define-fn (vec-append-slice-u8! [v : (Mut (Vec u8))]
                                 [src : (Ref (Slice u8 n))] [n : u64]) -> Unit
  (when (> n 0)
    (vec-reserve! v n)
    (let* ([off (vec-len v)]
           [end (let-view ([(dst cap) (vec-u8-storage v)])
                  (if (and (<= off cap) (<= n (- cap off)))
                      (begin (slice-copy! dst off src 0 n) (+! off n))
                      off))])
      (set-field! v len end))))

(define-fn (vec-append-repeat-u8! [v : (Mut (Vec u8))] [n : u64] [byte : u8]) -> Unit
  (when (> n 0)
    (vec-reserve! v n)
    (let* ([off (vec-len v)]
           [end (let-view ([(dst cap) (vec-u8-storage v)])
                  (if (and (<= off cap) (<= n (- cap off)))
                      (begin (slice-fill! dst off n byte) (+! off n))
                      off))])
      (set-field! v len end))))

;; Append `item` to the end of `v`, growing capacity geometrically if full.
(define-fn (vec-push! #:forall (T) [v : (Mut (Vec T))] [item : T]) -> Unit
  (let ([n (field v len)])
    (when (unlikely (>= n (field v cap)))
      (vec-ensure-cap! v (+ n 1)))
    (unsafe
      (ptr-write! (ptr-add (field v ptr) n) item)
      (set-field! v len (+ n 1)))))

;; Remove and return the last element of `v` as `(VecSome item)`, or `(VecNone)` if empty.
;; Moves the element out without double-dropping.
(define-fn (vec-pop! #:forall (T) [v : (Mut (Vec T))]) -> (VecOpt T)
  (let ([n (field v len)])
    (if (= n 0)
        (VecNone)
        (let ([last (- n 1)])
          (unsafe
            (let ([item (ptr-read (ptr-add (field v ptr) last))])
              (set-field! v len last)
              (VecSome item)))))))

;; Replace the element at `idx` with `item`, returning `(VecSome old)` if `idx < len`.
;; Returns `(VecNone)` (and drops `item`) if `idx` is out of bounds.
(define-fn (vec-replace! #:forall (T) [v : (Mut (Vec T))] [idx : u64] [item : T]) -> (VecOpt T)
  (if (< idx (field v len))
      (unsafe
        (let* ([slot (ptr-add (field v ptr) idx)]
               [old (ptr-read slot)])
          (ptr-write! slot item)
          (VecSome old)))
      (VecNone)))

;; Replace the element at `idx` with `item`, dropping the previous element in place.
;; Returns `#t` if `idx < len`, or `#f` (dropping `item`) if out of bounds.
(define-fn (vec-set! #:forall (T) [v : (Mut (Vec T))] [idx : u64] [item : T]) -> bool
  (if (< idx (field v len))
      (unsafe
        (let ([slot (ptr-add (field v ptr) idx)])
          (ptr-drop! slot)
          (ptr-write! slot item)
          #t))
      #f))

(define-fn (swap-elements! #:forall (T) [p : (Ptr T)] [n : u64] [i : u64] [j : u64]) -> bool
  #:inline always
  (if (and (< i n) (< j n))
      (begin
        (when (!= i j)
          (unsafe
            (let* ([pi (ptr-add p i)] [pj (ptr-add p j)] [tmp (ptr-read pi)])
              (ptr-write! pi (ptr-read pj))
              (ptr-write! pj tmp))))
        #t)
      #f))

;; Swap initialized elements without cloning or dropping either owner.
;; Invalid indices leave the buffer unchanged, including equal indices.
(define-fn (vec-swap! #:forall (T) [v : (Mut (Vec T))] [i : u64] [j : u64]) -> bool
  (unsafe (swap-elements! (field v ptr) (field v len) i j)))

(define-fn (boxed-slice-swap! #:forall (T) [v : (Mut (BoxedSlice T))] [i : u64] [j : u64]) -> bool
  (unsafe (swap-elements! (field v ptr) (field v len) i j)))

;; Drop all live elements `0..len-1` and reset `len` to 0 while preserving capacity.
(define-fn (vec-clear! #:forall (T) [v : (Mut (Vec T))]) -> Unit
  (let ([n (field v len)])
    (when (> n 0)
      (unsafe
        (let ([p (field v ptr)])
          (for-index ([i n])
            (ptr-drop! (ptr-add p i)))
          (set-field! v len 0))))))

;; Truncate vector to `new-len` (if `new-len < len`), dropping tail elements in place.
(define-fn (vec-truncate! #:forall (T) [v : (Mut (Vec T))] [new-len : u64]) -> Unit
  (let ([n (field v len)])
    (when (< new-len n)
      (unsafe
        (let ([p (field v ptr)])
          (loop ([i : u64 new-len]) #:invariant (<= i n)
            (when (< i n)
              (ptr-drop! (ptr-add p i))
              (recur (+ i 1))))
          (set-field! v len new-len))))))

;; Bounds-checked scoped immutable borrow of element `idx`.
;; Calls `(f elem)` if `idx < len`, otherwise returns `default`.
(define-fn (vec-with-ref #:forall (T R)
                         [v : (Ref (Vec T))]
                         [idx : u64]
                         [f : (Fn ([elem : (Ref T)]) -> R)]
                         [default : R]) -> R
  (let ([n (field v len)])
    (if (< idx n)
        (unsafe
          (let ([s (slice-from-raw-parts (field v ptr) n)])
            (let-view ([elem (slice-at s idx)])
              (f elem))))
        default)))

;; Bounds-checked scoped mutable borrow of element `idx`.
;; Calls `(f elem)` if `idx < len`, otherwise returns `default`.
(define-fn (vec-with-mut #:forall (T R)
                         [v : (Mut (Vec T))]
                         [idx : u64]
                         [f : (Fn ([elem : (Mut T)]) -> R)]
                         [default : R]) -> R
  (let ([n (field v len)])
    (if (< idx n)
        (unsafe
          (let ([s (slice-from-raw-parts (field v ptr) n)])
            (let-view #:mut ([elem (slice-at s idx)])
              (f elem))))
        default)))

;; Lend the live elements `0..len-1` as an immutable Z3-checked `(Ref (Slice T n))`.
(define-fn (vec-with-slice #:forall (T R)
                           [v : (Ref (Vec T))]
                           [f : (Fn ([s : (Ref (Slice T n))] [n : u64]) -> R)]) -> R
  (unsafe
    (let* ([n (field v len)]
           [s (slice-from-raw-parts (field v ptr) n)])
      (f s n))))

;; Lend the live elements `0..len-1` as a mutable Z3-checked `(Mut (Slice T n))`.
(define-fn (vec-with-mut-slice #:forall (T R)
                               [v : (Mut (Vec T))]
                               [f : (Fn ([s : (Mut (Slice T n))] [n : u64]) -> R)]) -> R
  (unsafe
    (let* ([n (field v len)]
           [s (slice-from-raw-parts (field v ptr) n)])
      (f s n))))

;; Scoped view versions for ergonomic `(let-view ([(s n) (vec-slice v)]) ...)` and `with-view`.
(define-view (vec-slice #:forall (T) [v : (Ref (Vec T))])
  -> ([s : (Ref (Slice T n))] [n : u64])
  (unsafe
    (let* ([n (field v len)]
           [s (slice-from-raw-parts (field v ptr) n)])
      (yield s n))))

(define-view (vec-mut-slice #:forall (T) [v : (Mut (Vec T))])
  -> ([s : (Mut (Slice T n))] [n : u64])
  (unsafe
    (let* ([n (field v len)]
           [s (slice-from-raw-parts (field v ptr) n)])
      (yield s n))))

(define-view (vec-at #:forall (T) [v : (Ref (Vec T))] [idx : u64])
  -> [elem : (Ref T)]
  #:effects (VecOutOfBounds)
  (let ([n (field v len)])
    (if (< idx n)
        (unsafe
          (let ([s (slice-from-raw-parts (field v ptr) n)])
            (let-view ([elem (slice-at s idx)])
              (yield elem))))
        (perform VecOutOfBounds))))

(define-view (vec-at-mut #:forall (T) [v : (Mut (Vec T))] [idx : u64])
  -> [elem : (Mut T)]
  #:effects (VecOutOfBounds)
  (let ([n (field v len)])
    (if (< idx n)
        (unsafe
          (let ([s (slice-from-raw-parts (field v ptr) n)])
            (let-view #:mut ([elem (slice-at s idx)])
              (yield elem))))
        (perform VecOutOfBounds))))
