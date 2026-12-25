#lang bedrock

;; Safe Generic Growable Vector `(Vec T)` for the Bedrock Standard Library.
;;
;; All `bedrock/unsafe` operations (typed heap allocation, raw pointer indexing,
;; in-place resource destruction, and slice lending) are strictly encapsulated
;; inside this module. Callers require ZERO `unsafe` and get automatic `#:drop`
;; (including recursive destruction of owned elements), bounds-checked scoped
;; borrows (`vec-with-ref`, `vec-with-mut`, `vec-with-slice`, `vec-with-mut-slice`),
;; and move-safe extraction (`vec-pop!`, `vec-replace!`).

(require bedrock/unsafe
         bedrock/std/option)

(provide Vec
         BoxedSlice
         boxed-slice-init
         vec-into-boxed-slice
         boxed-slice-len
         boxed-slice-swap!
         boxed-slice-view
         boxed-slice-mut-view
         boxed-slice-at
         boxed-slice-at-mut
         boxed-slice-get
         boxed-slice-get-mut
         VecOutOfBounds
         VecOpt
         VecNone
         VecSome
         vec-new
         vec-try-with-cap
         vec-try-zeroed-u8
         vec-try-zeroed-i32
         vec-try-zeroed-u32
         vec-try-zeroed-i64
         vec-try-zeroed-u64
         vec-zeroed-u8
         vec-zeroed-i32
         vec-zeroed-u32
         vec-zeroed-i64
         vec-zeroed-u64
         vec-init
         vec-with-cap
         vec-len
         vec-cap
         vec-is-empty
         vec-ensure-cap!
         vec-reserve!
         vec-push!
         vec-pop!
         vec-swap-remove!
         vec-retain!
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
         vec-get
         vec-get-mut
         vec-clone
         vec-eq?
         vec-hash
         vec-repeat-u8
         vec-append-slice-u8!
         vec-append-slice-u8-nul!
         vec-append-repeat-u8!
         CtrlBuckets
         ctrl-buckets-new
         ctrl-buckets-with-cap
         ctrl-buckets-cap
         ctrl-buckets-ctrl
         ctrl-buckets-prefetch
         ctrl-buckets-val-at
         ctrl-buckets-val-at-mut
         ctrl-buckets-val-get
         ctrl-buckets-val-get-mut
         ctrl-buckets-with-key
         ctrl-buckets-with-kv
         ctrl-buckets-with-kv-mut
         ctrl-buckets-insert!
         ctrl-buckets-replace!
         ctrl-buckets-remove!
         ctrl-buckets-move-to!
         ctrl-buckets-drain
         ctrl-buckets-clear!)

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

(define-fn (boxed-slice-init #:forall (T)
                             [n : u64]
                             [init : (Fn #:no-suspend ([i : u64]) -> T)]) -> (BoxedSlice T)
  #:ensures (= (field result len) n)
  (unsafe
    (if (= n 0)
        (BoxedSlice (null-ptr T) 0)
        (let ([p (ptr-alloc-uninit T n)])
          (for-index ([i n])
            (ptr-write! (ptr-add p i) (init i)))
          (BoxedSlice p n)))))

(define-fn (boxed-slice-len #:forall (T) [s : (Ref (BoxedSlice T))]) -> u64
  #:inline always
  #:ensures (= result (field s len))
  (field s len))

(define-view (boxed-slice-view #:forall (T) [v : (Ref (BoxedSlice T))])
  -> ([s : (Ref (Slice T n))] [n : u64])
  #:ensures (= n (field v len))
  (unsafe
    (let* ([n (field v len)] [s (slice-from-raw-parts (field v ptr) n)])
      (yield s n))))

(define-view (boxed-slice-mut-view #:forall (T) [v : (Mut (BoxedSlice T))])
  -> ([s : (Mut (Slice T n))] [n : u64])
  #:ensures (= n (field v len))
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
  #:inline always
  #:ensures (and (= (field result len) 0) (= (field result cap) cap))
  (unsafe
    (if (= cap 0)
        (Vec (null-ptr T) 0 0)
        (Vec (ptr-alloc-uninit T cap) 0 cap))))

;; Construct a `(Vec T)` of exact length `n`, initialized element-by-element via `init`
;; with zero per-element capacity checks.
(define-fn (vec-init #:forall (T)
                     [n : u64]
                     [init : (Fn #:no-suspend ([i : u64]) -> T)]) -> (Vec T)
  #:ensures (and (= (field result len) n) (= (field result cap) n))
  (unsafe
    (if (= n 0)
        (Vec (null-ptr T) 0 0)
        (let ([p (ptr-alloc-uninit T n)])
          (for-index ([i n])
            (ptr-write! (ptr-add p i) (init i)))
          (Vec p n n)))))

;; Allocate a zero-filled vector of length `n` via `calloc` (`ptr-alloc`).
(define-fn (vec-zeroed-u8 [n : u64]) -> (Vec u8)
  #:inline always
  #:ensures (and (= (field result len) n) (= (field result cap) n))
  (unsafe
    (if (= n 0)
        (Vec (null-ptr u8) 0 0)
        (Vec (ptr-alloc u8 n) n n))))

(define-fn (vec-zeroed-i32 [n : u64]) -> (Vec i32)
  #:inline always
  #:ensures (and (= (field result len) n) (= (field result cap) n))
  (unsafe
    (if (= n 0)
        (Vec (null-ptr i32) 0 0)
        (Vec (ptr-alloc i32 n) n n))))

(define-fn (vec-zeroed-u32 [n : u64]) -> (Vec u32)
  #:inline always
  #:ensures (and (= (field result len) n) (= (field result cap) n))
  (unsafe
    (if (= n 0)
        (Vec (null-ptr u32) 0 0)
        (Vec (ptr-alloc u32 n) n n))))

(define-fn (vec-zeroed-i64 [n : u64]) -> (Vec i64)
  #:inline always
  #:ensures (and (= (field result len) n) (= (field result cap) n))
  (unsafe
    (if (= n 0)
        (Vec (null-ptr i64) 0 0)
        (Vec (ptr-alloc i64 n) n n))))

(define-fn (vec-zeroed-u64 [n : u64]) -> (Vec u64)
  #:inline always
  #:ensures (and (= (field result len) n) (= (field result cap) n))
  (unsafe
    (if (= n 0)
        (Vec (null-ptr u64) 0 0)
        (Vec (ptr-alloc u64 n) n n))))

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

(define-fn (vec-try-zeroed-i32 [n : u64]) -> (VecOpt (Vec i32))
  (if (= n 0)
      (VecSome (vec-new #:types (i32)))
      (unsafe
        (let ([p (ptr-try-alloc i32 n)])
          (if (ptr-null? p) (VecNone) (VecSome (Vec p n n)))))))

(define-fn (vec-try-zeroed-u32 [n : u64]) -> (VecOpt (Vec u32))
  (if (= n 0)
      (VecSome (vec-new #:types (u32)))
      (unsafe
        (let ([p (ptr-try-alloc u32 n)])
          (if (ptr-null? p) (VecNone) (VecSome (Vec p n n)))))))

(define-fn (vec-try-zeroed-i64 [n : u64]) -> (VecOpt (Vec i64))
  (if (= n 0)
      (VecSome (vec-new #:types (i64)))
      (unsafe
        (let ([p (ptr-try-alloc i64 n)])
          (if (ptr-null? p) (VecNone) (VecSome (Vec p n n)))))))

(define-fn (vec-try-zeroed-u64 [n : u64]) -> (VecOpt (Vec u64))
  (if (= n 0)
      (VecSome (vec-new #:types (u64)))
      (unsafe
        (let ([p (ptr-try-alloc u64 n)])
          (if (ptr-null? p) (VecNone) (VecSome (Vec p n n)))))))

;; Return current number of live elements.
(define-fn (vec-len #:forall (T) [v : (Ref (Vec T))]) -> u64
  #:inline always
  #:ensures (= result (field v len))
  (field v len))

;; Return current allocated element capacity.
(define-fn (vec-cap #:forall (T) [v : (Ref (Vec T))]) -> u64
  #:inline always
  (field v cap))

;; Return `#t` iff the vector has length 0.
(define-fn (vec-is-empty #:forall (T) [v : (Ref (Vec T))]) -> bool
  #:inline always
  (= (field v len) 0))

(define-fn (fill-u8-slice! [s : (Mut (Slice u8 n))] [n : u64] [v : u8]) -> Unit
  #:inline always
  (slice-fill! s 0 n v))

;; Construct a `(Vec u8)` of exact length `n`, bulk-filled with byte `v`.
;; Uses zeroed `ptr-alloc` (`calloc`) when `v == 0`, otherwise `ptr-alloc-uninit` + `slice-fill!` (`llvm.memset`).
(define-fn (vec-repeat-u8 [n : u64] [v : u8]) -> (Vec u8)
  #:ensures (and (= (field result len) n) (= (field result cap) n))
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
  #:inline always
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

(define-fn (vec-append-slice-u8-nul! [v : (Mut (Vec u8))]
                                     [src : (Ref (Slice u8 n))] [n : u64]) -> u64
  #:inline always
  (let ([off (field v len)]
        [add (if (< n #xffffffffffffffff) (+! n 1) #xffffffffffffffff)])
    (vec-reserve! v add)
    (let ([end (let-view ([(dst cap) (vec-u8-storage v)])
                 (if (and (<= off cap) (< n (- cap off)))
                     (begin
                       (when (> n 0) (slice-copy! dst off src 0 n))
                       (slice-set! dst (+! off n) 0)
                       (+! (+! off n) 1))
                     off))])
      (set-field! v len end))
    off))

(define-fn (vec-append-repeat-u8! [v : (Mut (Vec u8))] [n : u64] [byte : u8]) -> Unit
  (when (> n 0)
    (vec-reserve! v n)
    (let* ([off (vec-len v)]
           [end (let-view ([(dst cap) (vec-u8-storage v)])
                  (if (and (<= off cap) (<= n (- cap off)))
                      (begin (slice-fill! dst off n byte) (+! off n))
                      off))])
      (set-field! v len end))))

;; Cold out-of-line buffer growth helper taking pointer/len/cap by value so callers
;; like `vec-push!` do not take the address of `v`, allowing LLVM SROA to keep
;; `ptr`/`len`/`cap` in scalar registers across tight push loops.
(define-fn (vec-grow-buf! #:forall (T) [old-p : (Ptr T)] [old-len : u64] [new-cap : u64]) -> (Ptr T)
  #:inline never
  #:cold
  (unsafe
    (if (ptr-null? old-p)
        (ptr-alloc-uninit T new-cap)
        (ptr-realloc! old-p old-len new-cap))))

;; Append `item` to the end of `v`, growing capacity geometrically if full.
(define-fn (vec-push! #:forall (T) [v : (Mut (Vec T))] [item : T]) -> Unit
  #:inline always
  (let ([n (field v len)]
        [c (field v cap)])
    (when (unlikely (>= n c))
      (let* ([min-cap (+ n 1)]
             [doubled (if (= c 0) 8 (* c 2))]
             [safe-doubled (if (< doubled c) min-cap doubled)]
             [new-cap (if (> min-cap safe-doubled) min-cap safe-doubled)]
             [new-p (vec-grow-buf! (field v ptr) n new-cap)])
        (set-field! v ptr new-p)
        (set-field! v cap new-cap)))
    (unsafe
      (ptr-write! (ptr-add (field v ptr) n) item)
      (set-field! v len (+ n 1)))))

;; Remove and return the last element of `v` as `(VecSome item)`, or `(VecNone)` if empty.
;; Moves the element out without double-dropping.
(define-fn (vec-pop! #:forall (T) [v : (Mut (Vec T))]) -> (VecOpt T)
  #:inline always
  (let ([n (field v len)])
    (if (= n 0)
        (VecNone)
        (let ([last (- n 1)])
          (unsafe
            (let ([item (ptr-read (ptr-add (field v ptr) last))])
              (set-field! v len last)
              (VecSome item)))))))

;; O(1) remove at `idx` by swapping the last element into `idx`, returning `(VecSome removed)`.
;; Returns `(VecNone)` if `idx >= len`.
(define-fn (vec-swap-remove! #:forall (T) [v : (Mut (Vec T))] [idx : u64]) -> (VecOpt T)
  (let ([n (field v len)])
    (if (< idx n)
        (let ([last (- n 1)])
          (when (< idx last)
            (vec-swap! v idx last))
          (vec-pop! v))
        (VecNone))))

;; Retain only elements for which `(pred elem)` returns `#t`, preserving order and
;; dropping removed elements in place.
(define-fn (vec-retain! #:forall (T)
                        [v : (Mut (Vec T))]
                        [pred : (Fn ([x : (Ref T)]) -> bool)]) -> Unit
  (let ([n (field v len)])
    (when (> n 0)
      (let ([final-w
             (loop ([i : u64 0] [w : u64 0]) #:invariant (and (<= w i) (<= i n))
               (if (< i n)
                   (let ([keep (vec-with-ref #:types (T bool) v i pred #f)])
                     (if keep
                         (begin
                           (when (< w i)
                             (vec-swap! v w i))
                           (recur (+! i 1) (+! w 1)))
                         (recur (+! i 1) w)))
                   w))])
        (vec-truncate! v final-w)))))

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
  #:inline always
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
  #:ensures (= n (field v len))
  (unsafe
    (let* ([n (field v len)]
           [s (slice-from-raw-parts (field v ptr) n)])
      (yield s n))))

(define-view (vec-mut-slice #:forall (T) [v : (Mut (Vec T))])
  -> ([s : (Mut (Slice T n))] [n : u64])
  #:ensures (= n (field v len))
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

;; Bounds-checked non-CPS immutable borrow of element `idx` (8-byte niche Option).
(define-fn (vec-get #:forall (T) [v : (Ref (Vec T))] [idx : u64]) -> (Option (Ref T))
  #:from (v)
  #:inline always
  (let ([n (field v len)])
    (if (< idx n)
        (unsafe
          (let ([s (slice-from-raw-parts (field v ptr) n)])
            (let-view ([elem (slice-at s idx)])
              (Some elem))))
        (None))))

;; Bounds-checked non-CPS mutable borrow of element `idx` (8-byte niche Option).
(define-fn (vec-get-mut #:forall (T) [v : (Mut (Vec T))] [idx : u64]) -> (Option (Mut T))
  #:from (v)
  #:inline always
  (let ([n (field v len)])
    (if (< idx n)
        (unsafe
          (let ([s (slice-from-raw-parts (field v ptr) n)])
            (let-view #:mut ([elem (slice-at s idx)])
              (Some elem))))
        (None))))

;; Bounds-checked non-CPS immutable borrow of BoxedSlice element `idx`.
(define-fn (boxed-slice-get #:forall (T) [v : (Ref (BoxedSlice T))] [idx : u64]) -> (Option (Ref T))
  #:from (v)
  #:inline always
  (let ([n (field v len)])
    (if (< idx n)
        (unsafe
          (let ([s (slice-from-raw-parts (field v ptr) n)])
            (let-view ([elem (slice-at s idx)])
              (Some elem))))
        (None))))

;; Bounds-checked non-CPS mutable borrow of BoxedSlice element `idx`.
(define-fn (boxed-slice-get-mut #:forall (T) [v : (Mut (BoxedSlice T))] [idx : u64]) -> (Option (Mut T))
  #:from (v)
  #:inline always
  (let ([n (field v len)])
    (if (< idx n)
        (unsafe
          (let ([s (slice-from-raw-parts (field v ptr) n)])
            (let-view #:mut ([elem (slice-at s idx)])
              (Some elem))))
        (None))))

;; Deep clone of `(Vec T)` given an element clone callback (compatible with `#:derive (clone)`).
(define-fn (vec-clone #:forall (T)
                      [v : (Ref (Vec T))]
                      [clone-elem : (Fn ([x : (Ref T)]) -> T)]) -> (Vec T)
  (let-view ([(s n) (vec-slice v)])
    (let ([out (vec-with-cap #:types (T) n)])
      (for-index ([i n])
        (let-view ([e (slice-at s i)])
          (vec-push! out (clone-elem e))))
      out)))

;; Structural equality on `(Vec T)` given an element equality callback (compatible with `#:derive (eq)`).
(define-fn (vec-eq? #:forall (T)
                    [a : (Ref (Vec T))]
                    [b : (Ref (Vec T))]
                    [eq-elem : (Fn ([x : (Ref T)] [y : (Ref T)]) -> bool)]) -> bool
  (let-view ([(sa na) (vec-slice a)]
             [(sb nb) (vec-slice b)])
    (if (!= na nb)
        #f
        (loop ([i : u64 0]) #:invariant (<= i na)
          (if (< i na)
              (let ([same (let-view ([ea (slice-at sa i)]
                                     [eb (slice-at sb i)])
                            (eq-elem ea eb))])
                (if same (recur (+! i 1)) #f))
              #t)))))

;; Structural 64-bit hash on `(Vec T)` given an element hash callback (compatible with `#:derive (hash)`).
(define-fn (vec-hash #:forall (T)
                     [v : (Ref (Vec T))]
                     [hash-elem : (Fn ([x : (Ref T)]) -> u64)]) -> u64
  (let-view ([(s n) (vec-slice v)])
    (let ([acc (loop ([i : u64 0] [h : u64 (bitxor #x517cc1b727220a95 n)]) #:invariant (<= i n)
                 (if (< i n)
                     (let ([eh (let-view ([e (slice-at s i)]) (hash-elem e))])
                       (recur (+! i 1) (rotr (* (bitxor h eh) #x9e3779b97f4a7c15) 27)))
                     h))])
      (rotr (* acc #xd1342543de82ef95) 32))))

;; ============================================================================
;; Control-Byte Indexed Uninitialized Bucket Table (`CtrlBuckets<K, V>`)
;; ============================================================================
;; Pairs a compact 3-word SwissTable control byte array (`ctrl` of exact length `cap`,
;; 16-byte aligned groups, ZERO mirror tail) with `cap` compact `(CtrlSlot K V)` slots
;; (`[key : (MaybeUninit K)] [val : (MaybeUninit V)]`) allocated in O(1) via
;; `ptr-alloc-uninit` (ZERO per-slot init loop, ZERO redundant tags!).
;; For `(CtrlBuckets u64 u64)`, each slot is exactly 16 bytes (4 buckets per cache line)
;; and `CtrlBuckets` itself is 24 bytes (3 scalar registers).
;;
;; Safety invariant maintained solely by this module:
;;   Both `key` and `val` in `data[i]` (`0 <= i < cap`) are initialized IFF `(>= ctrl[i] #x80)`.
;; All callers (such as `bedrock/std/hashmap`) stay 100% safe (ZERO `unsafe`).

(define-struct CtrlSlot #:forall (K V) #:layout c
  [key : (MaybeUninit K)]
  [val : (MaybeUninit V)])

(define-struct CtrlBuckets #:forall (K V) #:layout c #:drop ctrl-buckets-drop #:send
  [ctrl : (Ptr u8)]
  [data : (Ptr (CtrlSlot K V))]
  [cap  : u64])

(define-fn (ctrl-buckets-drop-live! #:forall (K V) [cb : (Mut (CtrlBuckets K V))]) -> Unit
  #:inline always
  (let ([cap (field cb cap)])
    (when (> cap 0)
      (unsafe
        (let ([cp (field cb ctrl)]
              [dp (field cb data)])
          (when (and (not (ptr-null? cp)) (not (ptr-null? dp)))
            (let ([cs  (slice-from-raw-parts cp cap)]
                  [ds  (slice-from-raw-parts dp cap)]
                  [v80 (simd-splat (Simd u8 16) #x80)])
              (loop ([base : u64 0]) #:invariant (<= base cap)
                (when (< base cap)
                  (if (and (>= cap 16) (<= base (- cap 16)))
                      (let* ([grp (simd-load (Simd u8 16) cs base)]
                             [occ (simd-movemask (simd-ge grp v80))])
                        (loop ([bm : u64 occ]) #:invariant (< bm 65536)
                          (when (!= bm 0)
                            (let* ([bit (ctz bm)]
                                   [idx (+! base bit)])
                              (let-view #:mut ([slot (slice-at ds idx)])
                                (let-view #:mut ([kmu (field slot key)]
                                                 [vmu (field slot val)])
                                  (maybe-uninit-drop-in-place! kmu)
                                  (maybe-uninit-drop-in-place! vmu))))
                            (recur (bitand bm (- bm 1)))))
                        (recur (+! base 16)))
                      (begin
                        (when (>= (slice-ref cs base) #x80)
                          (let-view #:mut ([slot (slice-at ds base)])
                            (let-view #:mut ([kmu (field slot key)]
                                             [vmu (field slot val)])
                              (maybe-uninit-drop-in-place! kmu)
                              (maybe-uninit-drop-in-place! vmu))))
                        (recur (+! base 1)))))))))))))

(define-fn (ctrl-buckets-drop #:forall (K V) [cb : (Mut (CtrlBuckets K V))]) -> Unit
  #:inline always
  (ctrl-buckets-drop-live! cb)
  (unsafe
    (let ([cp (field cb ctrl)]
          [dp (field cb data)])
      (unless (ptr-null? cp)
        (ptr-free! cp))
      (unless (ptr-null? dp)
        (ptr-free! dp))
      (set-field! cb ctrl (null-ptr u8))
      (set-field! cb data (null-ptr (CtrlSlot K V)))
      (set-field! cb cap 0))))

(define-fn (ctrl-buckets-new #:forall (K V)) -> (CtrlBuckets K V)
  #:inline always
  #:ensures (= (field result cap) 0)
  (unsafe
    (CtrlBuckets (null-ptr u8) (null-ptr (CtrlSlot K V)) 0)))

(define-fn (ctrl-buckets-with-cap #:forall (K V) [cap : u64]) -> (CtrlBuckets K V)
  #:ensures (= (field result cap) cap)
  (if (= cap 0)
      (ctrl-buckets-new #:types (K V))
      (unsafe
        (let ([ctrl (ptr-alloc u8 cap)]
              [data (ptr-alloc-uninit (CtrlSlot K V) cap)])
          (CtrlBuckets ctrl data cap)))))

(define-fn (ctrl-buckets-cap #:forall (K V) [cb : (Ref (CtrlBuckets K V))]) -> u64
  #:inline always
  #:ensures (= result (field cb cap))
  (field cb cap))

(define-view (ctrl-buckets-ctrl #:forall (K V) [cb : (Ref (CtrlBuckets K V))])
  -> ([cs : (Ref (Slice u8 clen))] [clen : u64])
  #:ensures (= clen (field cb cap))
  (unsafe
    (let* ([n  (field cb cap)]
           [cs (slice-from-raw-parts (field cb ctrl) n)])
      (yield cs n))))

(define-fn (ctrl-buckets-prefetch #:forall (K V) [cb : (Ref (CtrlBuckets K V))] [idx : u64]) -> Unit
  #:inline always
  (let ([cap (field cb cap)])
    (when (< idx cap)
      (unsafe
        (let ([ds (slice-from-raw-parts (field cb data) cap)])
          (prefetch ds idx))))))

(define-fn (ctrl-byte-at #:forall (K V) [cb : (Ref (CtrlBuckets K V))] [idx : u64]) -> u8
  #:inline always
  (let ([cap (field cb cap)])
    (if (< idx cap)
        (unsafe (ptr-read (ptr-add (field cb ctrl) idx)))
        0)))

(define-fn (ctrl-byte-set! #:forall (K V) [cb : (Mut (CtrlBuckets K V))] [idx : u64] [tag : u8]) -> Unit
  #:inline always
  (let ([cap (field cb cap)])
    (when (< idx cap)
      (unsafe (ptr-write! (ptr-add (field cb ctrl) idx) tag)))))

(define-view (ctrl-buckets-val-at #:forall (K V) [cb : (Ref (CtrlBuckets K V))] [idx : u64])
  -> [val : (Ref V)]
  #:effects (VecOutOfBounds)
  (let ([cap (field cb cap)])
    (if (and (< idx cap) (>= (ctrl-byte-at cb idx) #x80))
        (unsafe
          (let ([ds (slice-from-raw-parts (field cb data) cap)])
            (let-view ([slot (slice-at ds idx)]
                       [vmu  (field slot val)]
                       [v    (maybe-uninit-deref vmu)])
              (yield v))))
        (perform VecOutOfBounds))))

(define-view (ctrl-buckets-val-at-mut #:forall (K V) [cb : (Mut (CtrlBuckets K V))] [idx : u64])
  -> [val : (Mut V)]
  #:effects (VecOutOfBounds)
  (let ([cap (field cb cap)])
    (if (and (< idx cap) (>= (ctrl-byte-at cb idx) #x80))
        (unsafe
          (let ([ds (slice-from-raw-parts (field cb data) cap)])
            (let-view #:mut ([slot (slice-at ds idx)]
                             [vmu  (field slot val)]
                             [v    (maybe-uninit-deref vmu)])
              (yield v))))
        (perform VecOutOfBounds))))

(define-fn (ctrl-buckets-val-get #:forall (K V) [cb : (Ref (CtrlBuckets K V))] [idx : u64]) -> (Option (Ref V))
  #:from (cb)
  #:inline always
  (let ([cap (field cb cap)])
    (if (and (< idx cap) (>= (ctrl-byte-at cb idx) #x80))
        (unsafe
          (let ([ds (slice-from-raw-parts (field cb data) cap)])
            (let-view ([slot (slice-at ds idx)]
                       [vmu  (field slot val)]
                       [v    (maybe-uninit-deref vmu)])
              (Some v))))
        (None))))

(define-fn (ctrl-buckets-val-get-mut #:forall (K V) [cb : (Mut (CtrlBuckets K V))] [idx : u64]) -> (Option (Mut V))
  #:from (cb)
  #:inline always
  (let ([cap (field cb cap)])
    (if (and (< idx cap) (>= (ctrl-byte-at cb idx) #x80))
        (unsafe
          (let ([ds (slice-from-raw-parts (field cb data) cap)])
            (let-view #:mut ([slot (slice-at ds idx)]
                             [vmu  (field slot val)]
                             [v    (maybe-uninit-deref vmu)])
              (Some v))))
        (None))))

(define-fn (ctrl-buckets-with-key #:forall (K V R)
                                  [cb : (Ref (CtrlBuckets K V))]
                                  [idx : u64]
                                  [f : (Fn ([k : (Ref K)]) -> R)]
                                  [default : R]) -> R
  #:inline always
  (let ([cap (field cb cap)])
    (if (and (< idx cap) (>= (ctrl-byte-at cb idx) #x80))
        (unsafe
          (let ([ds (slice-from-raw-parts (field cb data) cap)])
            (let-view ([slot (slice-at ds idx)]
                       [kmu  (field slot key)]
                       [k    (maybe-uninit-deref kmu)])
              (f k))))
        default)))

(define-fn (ctrl-buckets-with-kv #:forall (K V R)
                                 [cb : (Ref (CtrlBuckets K V))]
                                 [idx : u64]
                                 [f : (Fn ([k : (Ref K)] [v : (Ref V)]) -> R)]
                                 [default : R]) -> R
  #:inline always
  (let ([cap (field cb cap)])
    (if (and (< idx cap) (>= (ctrl-byte-at cb idx) #x80))
        (unsafe
          (let ([ds (slice-from-raw-parts (field cb data) cap)])
            (let-view ([slot (slice-at ds idx)])
              (let-view ([kmu (field slot key)]
                         [k   (maybe-uninit-deref kmu)])
                (let-view ([vmu (field slot val)]
                           [v   (maybe-uninit-deref vmu)])
                  (f k v))))))
        default)))

;; Scoped `(Ref K, Mut V)` borrow of occupied slot `idx` (returns `default` if empty/OOB).
(define-fn (ctrl-buckets-with-kv-mut #:forall (K V R)
                                     [cb : (Mut (CtrlBuckets K V))]
                                     [idx : u64]
                                     [f : (Fn ([k : (Ref K)] [v : (Mut V)]) -> R)]
                                     [default : R]) -> R
  #:inline always
  (let ([cap (field cb cap)])
    (if (and (< idx cap) (>= (ctrl-byte-at cb idx) #x80))
        (unsafe
          (let ([ds (slice-from-raw-parts (field cb data) cap)])
            (let-view #:mut ([slot (slice-at ds idx)])
              (let-view ([kmu (field slot key)]
                         [k   (maybe-uninit-deref kmu)])
                (let-view #:mut ([vmu (field slot val)]
                                 [v   (maybe-uninit-deref vmu)])
                  (f k v))))))
        default)))

;; Write `(k, v)` into slot `idx` with occupied tag `h2 >= #x80` (dropping any prior live entry).
(define-fn (ctrl-buckets-insert! #:forall (K V)
                                 [cb : (Mut (CtrlBuckets K V))]
                                 [idx : u64]
                                 [h2 : u8]
                                 [k : K]
                                 [v : V]) -> bool
  #:inline always
  (let ([cap (field cb cap)])
    (if (and (< idx cap) (>= h2 #x80))
        (let ([was-occ (>= (ctrl-byte-at cb idx) #x80)])
          (ctrl-byte-set! cb idx h2)
          (unsafe
            (let ([ds (slice-from-raw-parts (field cb data) cap)])
              (let-view #:mut ([slot (slice-at ds idx)])
                (let-view #:mut ([kmu (field slot key)]
                                 [vmu (field slot val)])
                  (when was-occ
                    (maybe-uninit-drop-in-place! kmu)
                    (maybe-uninit-drop-in-place! vmu))
                  (maybe-uninit-write! kmu k)
                  (maybe-uninit-write! vmu v)))))
          #t)
        #f)))

;; Replace slot `idx` with `(k, v)` and tag `h2 >= #x80`, dropping the old key and returning `(VecSome old-v)`.
(define-fn (ctrl-buckets-replace! #:forall (K V)
                                  [cb : (Mut (CtrlBuckets K V))]
                                  [idx : u64]
                                  [h2 : u8]
                                  [k : K]
                                  [v : V]) -> (VecOpt V)
  #:inline always
  (let ([cap (field cb cap)])
    (if (and (< idx cap) (>= h2 #x80))
        (let ([was-occ (>= (ctrl-byte-at cb idx) #x80)])
          (ctrl-byte-set! cb idx h2)
          (unsafe
            (let ([ds (slice-from-raw-parts (field cb data) cap)])
              (let-view #:mut ([slot (slice-at ds idx)])
                (let-view #:mut ([kmu (field slot key)]
                                 [vmu (field slot val)])
                  (if was-occ
                      (begin
                        (maybe-uninit-drop-in-place! kmu)
                        (maybe-uninit-write! kmu k)
                        (let ([old-v (maybe-uninit-take! vmu)])
                          (maybe-uninit-write! vmu v)
                          (VecSome old-v)))
                      (begin
                        (maybe-uninit-write! kmu k)
                        (maybe-uninit-write! vmu v)
                        (VecNone))))))))
        (VecNone))))

;; Remove live entry at `idx` (dropping its key), set control byte to `new-ctrl < #x80`,
;; and return `(VecSome old-v)`.
(define-fn (ctrl-buckets-remove! #:forall (K V)
                                 [cb : (Mut (CtrlBuckets K V))]
                                 [idx : u64]
                                 [new-ctrl : u8]) -> (VecOpt V)
  #:inline always
  (let ([cap (field cb cap)])
    (if (and (< idx cap) (< new-ctrl #x80) (>= (ctrl-byte-at cb idx) #x80))
        (begin
          (ctrl-byte-set! cb idx new-ctrl)
          (unsafe
            (let ([ds (slice-from-raw-parts (field cb data) cap)])
              (let-view #:mut ([slot (slice-at ds idx)])
                (let-view #:mut ([kmu (field slot key)]
                                 [vmu (field slot val)])
                  (maybe-uninit-drop-in-place! kmu)
                  (VecSome (maybe-uninit-take! vmu)))))))
        (VecNone))))

;; Move live entry `(k, v)` from `src[src-idx]` into `dst[dst-idx]` with tag `h2 >= #x80`
;; (zero clones, zero drops; marks `src[src-idx]` as EMPTY `0x00`).
(define-fn (ctrl-buckets-move-to! #:forall (K V)
                                  [src : (Mut (CtrlBuckets K V))]
                                  [src-idx : u64]
                                  [dst : (Mut (CtrlBuckets K V))]
                                  [dst-idx : u64]
                                  [h2 : u8]) -> bool
  #:inline always
  (let ([scap (field src cap)]
        [dcap (field dst cap)])
    (if (and (< src-idx scap) (< dst-idx dcap) (>= h2 #x80)
             (>= (ctrl-byte-at src src-idx) #x80))
        (let ([dst-occ (>= (ctrl-byte-at dst dst-idx) #x80)])
          (ctrl-byte-set! src src-idx 0)
          (ctrl-byte-set! dst dst-idx h2)
          (unsafe
            (let ([sds (slice-from-raw-parts (field src data) scap)]
                  [dds (slice-from-raw-parts (field dst data) dcap)])
              (let-view #:mut ([sslot (slice-at sds src-idx)]
                               [dslot (slice-at dds dst-idx)])
                (let-view #:mut ([skmu (field sslot key)]
                                 [svmu (field sslot val)]
                                 [dkmu (field dslot key)]
                                 [dvmu (field dslot val)])
                  (when dst-occ
                    (maybe-uninit-drop-in-place! dkmu)
                    (maybe-uninit-drop-in-place! dvmu))
                  (maybe-uninit-write! dkmu (maybe-uninit-take! skmu))
                  (maybe-uninit-write! dvmu (maybe-uninit-take! svmu))))))
          #t)
        #f)))

;; Consume `cb`, invoking `(f k v)` on every live `(key, val)` pair via SIMD ctrl scan
;; (moving `k` and `v` out with zero clones, zero per-slot ctrl clears, and freeing
;; `ctrl` and `data` once at the end).
(define-fn (ctrl-buckets-drain #:forall (K V)
                               [cb : (CtrlBuckets K V)]
                               [f  : (Fn ([k : K] [v : V]) -> Unit)]) -> Unit
  #:inline always
  (var [owned cb])
  (let ([cap (field owned cap)])
    (when (> cap 0)
      (unsafe
        (let ([cp (field owned ctrl)]
              [dp (field owned data)])
          (set-field! owned ctrl (null-ptr u8))
          (set-field! owned data (null-ptr (CtrlSlot K V)))
          (set-field! owned cap 0)
          (when (and (not (ptr-null? cp)) (not (ptr-null? dp)))
            (let ([cs  (slice-from-raw-parts cp cap)]
                  [ds  (slice-from-raw-parts dp cap)]
                  [v80 (simd-splat (Simd u8 16) #x80)])
              (loop ([base : u64 0]) #:invariant (<= base cap)
                (when (< base cap)
                  (if (and (>= cap 16) (<= base (- cap 16)))
                      (let* ([grp (simd-load (Simd u8 16) cs base)]
                             [occ (simd-movemask (simd-ge grp v80))])
                        (loop ([bm : u64 occ]) #:invariant (< bm 65536)
                          (when (!= bm 0)
                            (let* ([bit (ctz bm)]
                                   [idx (+! base bit)])
                              (let-view #:mut ([slot (slice-at ds idx)])
                                (let-view #:mut ([kmu (field slot key)]
                                                 [vmu (field slot val)])
                                  (let ([k (maybe-uninit-take! kmu)]
                                        [v (maybe-uninit-take! vmu)])
                                    (f k v)))))
                            (recur (bitand bm (- bm 1)))))
                        (recur (+! base 16)))
                      (begin
                        (when (>= (slice-ref cs base) #x80)
                          (let-view #:mut ([slot (slice-at ds base)])
                            (let-view #:mut ([kmu (field slot key)]
                                             [vmu (field slot val)])
                              (let ([k (maybe-uninit-take! kmu)]
                                    [v (maybe-uninit-take! vmu)])
                                (f k v)))))
                        (recur (+! base 1))))))))
          (unless (ptr-null? cp) (ptr-free! cp))
          (unless (ptr-null? dp) (ptr-free! dp)))))))

;; Drop all occupied entries via SIMD ctrl scan and zero the control array.
(define-fn (ctrl-buckets-clear! #:forall (K V) [cb : (Mut (CtrlBuckets K V))]) -> Unit
  (let ([cap (field cb cap)])
    (when (> cap 0)
      (ctrl-buckets-drop-live! cb)
      (unsafe
        (let ([cp (field cb ctrl)])
          (unless (ptr-null? cp)
            (let ([cs (slice-from-raw-parts cp cap)])
              (slice-fill! cs 0 cap 0))))))))
