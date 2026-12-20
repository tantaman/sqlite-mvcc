#lang bedrock

;; Safe Generic SwissTable-Style SIMD Open-Addressing HashMap `(HashMap K V)`
;; for the Bedrock Standard Library.
;;
;; Built 100% safely (ZERO `bedrock/unsafe`!) on top of `CtrlBuckets` in `bedrock/std/vec`.
;;
;; Architecture:
;;   - Compact 1-byte-per-slot mirrored control array (`cap + 16` bytes) paired
;;     with uninitialized `(CtrlSlot K V)` (`[key : (MaybeUninit K)] [val : (MaybeUninit V)]`)
;;     storage (`CtrlBuckets`): O(1) table allocation (zero per-slot init loop),
;;     zero redundant slot tags, and 16-byte buckets for `(HashMap u64 u64)` (2x cache density).
;;   - Control byte encoding:
;;       0x00       = EMPTY   (zero-initialized via `calloc`)
;;       0x01       = DELETED (tombstone; bypassed to EMPTY when probe group has EMPTY)
;;       0x80..0xFF = FULL    (high bit 1 + 7-bit H2 fingerprint `(h >> 57) | 0x80`)
;;   - 16-way parallel `(Simd u8 16)` control probing (`simd-eq` + `simd-movemask`
;;     + `ctz`), triangular probing (`stride += 16`) at 87.5% max load factor,
;;     `prefetch` on candidate buckets and next probe groups, `clz` O(1) capacity
;;     rounding, SIMD `ctrl` scan on rehash/clear/for-each, and `#:cold #:inline never`
;;     rehash.
;;
;; Works for BOTH copyable keys/values (e.g. `u64`, `i64`) AND non-copyable owned
;; resource keys/values (e.g. `Bytes`, `(Box T)`, `(Vec T)`, structs with `#:drop`).

(require bedrock/std/vec)

(provide HashMap
         MapSlot
         SlotEmpty
         SlotTombstone
         SlotOccupied
         MapOpt
         MapNone
         MapSome
         hashmap-new
         hashmap-with-cap
         hashmap-len
         hashmap-cap
         hashmap-is-empty
         hashmap-clear!
         hashmap-insert!
         hashmap-insert-or-replace!
         hashmap-contains?
         hashmap-with-ref
         hashmap-with-mut
         hashmap-remove!
         hashmap-for-each
         hashmap-for-each-mut
         hashmap-retain!
         hash-u64
         eq-u64
         hash-i64
         eq-i64)

;; Retained for backward source compatibility with any external imports.
(define-union MapSlot #:forall (K V)
  (SlotEmpty)
  (SlotTombstone)
  (SlotOccupied [hash : u64] [key : K] [val : V]))

;; Generic owned option returned by `hashmap-remove!` and `hashmap-insert-or-replace!`.
(define-union MapOpt #:forall (V)
  (MapNone)
  (MapSome [val : V]))

;; Generic SwissTable-style open-addressing hash map (automatically dropped via
;; `buckets : (CtrlBuckets K V)`).
(define-struct HashMap #:forall (K V) #:layout c
  [buckets    : (CtrlBuckets K V)]
  [len        : u64]
  [tombstones : u64])

;; Internal result of SIMD probing for an insertion target.
;; kind: 0 = Empty slot, 1 = existing Occupied match, 2 = Tombstone slot to reuse
(define-struct ProbeResult #:layout c
  [kind : u8]
  [idx  : u64])

;; Private lexical abort effect used inside `hashmap-with-ref` / `hashmap-with-mut`
;; so `default : R` is never captured inside a closure (works for `R = Unit`, scalars,
;; AND owned resources like `Bytes` / `Box` with zero external effects!).
(define-effect MapMissing #:abort)

;; ============================================================================
;; Ready-to-Use Hash & Equality Helpers (`u64`, `i64`)
;; ============================================================================

;; SplitMix64 hash finalizer for `u64` keys.
(define-fn (hash-u64 [k : (Ref u64)]) -> u64
  #:inline always
  (let* ([x0 (+ (deref k) #x9E3779B97F4A7C15)]
         [x1 (* (bitxor x0 (shr x0 30)) #xBF58476D1CE4E5B9)]
         [x2 (* (bitxor x1 (shr x1 27)) #x94D049BB133111EB)])
    (bitxor x2 (shr x2 31))))

(define-fn (eq-u64 [a : (Ref u64)] [b : (Ref u64)]) -> bool
  #:inline always
  (= (deref a) (deref b)))

;; SplitMix64 hash finalizer for `i64` keys (bit-preserving cast to `u64`).
(define-fn (hash-i64 [k : (Ref i64)]) -> u64
  #:inline always
  (let ([u (zext u64 (deref k))])
    (hash-u64 u)))

(define-fn (eq-i64 [a : (Ref i64)] [b : (Ref i64)]) -> bool
  #:inline always
  (= (deref a) (deref b)))

;; ============================================================================
;; Internal SwissTable Control-Byte, Capacity & Triangular SIMD Probing Helpers
;; ============================================================================

;; Map full 64-bit hash to a 7-bit occupied tag in `0x80..0xFF` (disjoint from
;; `0x00` EMPTY and `0x01` DELETED).
(define-fn (ctrl-h2 [h : u64]) -> u8
  #:inline always
  (bitor #x80 (trunc u8 (shr h 57))))

;; Compute smallest power of two >= max(16, cap) in O(1) via `clz`.
(define-fn (next-pow2-cap [cap : u64]) -> u64
  #:ensures (and (>= result 16) (<= result #x8000000000000000))
  (cond
    [(<= cap 16) 16]
    [(>= cap #x8000000000000000) #x8000000000000000]
    [else
     (let* ([lz (clz (- cap 1))]
            [sh (- 64 lz)])
       (if (and (>= sh 4) (< sh 64))
           (shl (zext u64 1) sh)
           #x8000000000000000))]))

;; SIMD 16-way triangular probe of `buckets` for an occupied slot matching `(h, key)`.
;; Returns the matching bucket index `< cap`, or `cap` if not found.
(define-fn (hashmap-find-slot #:forall (K V)
                              [buckets : (Ref (CtrlBuckets K V))]
                              [h : u64]
                              [key : (Ref K)]
                              [eq-fn : (Fn ([a : (Ref K)] [b : (Ref K)]) -> bool)]) -> u64
  (let ([cap (ctrl-buckets-cap buckets)])
    (let-view ([(cs clen) (ctrl-buckets-ctrl buckets)])
      (if (likely (and (>= cap 16) (>= clen 16) (<= cap (- clen 16))))
          (let ([mask (- cap 1)]
                [vh2  (simd-splat (Simd u8 16) (ctrl-h2 h))]
                [vemp (simd-splat (Simd u8 16) 0)])
            (loop ([pos : u64 (bitand h mask)] [step : u64 0])
              #:invariant (and (<= step cap) (< pos cap))
              (if (likely (< step cap))
                  (let* ([grp   (simd-load (Simd u8 16) cs pos)]
                         [m-h2  (simd-movemask (simd-eq grp vh2))]
                         [found
                          (loop ([m : u64 m-h2]) #:invariant (< m 65536)
                            (if (!= m 0)
                                (let* ([bit  (ctz m)]
                                       [idx  (bitand (+ pos bit) mask)]
                                       [next (bitand m (- m 1))])
                                  (when (unlikely (!= next 0))
                                    (ctrl-buckets-prefetch buckets (bitand (+ pos (ctz next)) mask)))
                                  (let ([hit (ctrl-buckets-with-key #:types (K V bool)
                                               buckets idx
                                               (lambda ([ek : (Ref K)])
                                                 (eq-fn key ek))
                                               #f)])
                                    (if (likely hit)
                                        idx
                                        (recur next))))
                                cap))])
                    (if (< found cap)
                        found
                        (let ([m-emp (simd-movemask (simd-eq grp vemp))])
                          (if (likely (!= m-emp 0))
                              cap
                              (if (<= 16 (- cap step))
                                  (let* ([nstep (+! step 16)]
                                         [npos  (bitand (+ pos nstep) mask)])
                                    (prefetch cs npos)
                                    (recur npos nstep))
                                  cap)))))
                  cap)))
          cap))))

;; SIMD 16-way triangular probe of `buckets` (must have `cap >= 16`) for insertion of `(h, key)`.
;; Never stops at tombstones so existing keys later in the probe chain are always found.
(define-fn (hashmap-find-insert-slot #:forall (K V)
                                     [buckets : (Ref (CtrlBuckets K V))]
                                     [h : u64]
                                     [key : (Ref K)]
                                     [eq-fn : (Fn ([a : (Ref K)] [b : (Ref K)]) -> bool)]) -> ProbeResult
  (let ([cap (ctrl-buckets-cap buckets)])
    (let-view ([(cs clen) (ctrl-buckets-ctrl buckets)])
      (if (likely (and (>= cap 16) (>= clen 16) (<= cap (- clen 16))))
          (let ([mask (- cap 1)]
                [vh2  (simd-splat (Simd u8 16) (ctrl-h2 h))]
                [vemp (simd-splat (Simd u8 16) 0)]
                [vdel (simd-splat (Simd u8 16) 1)])
            (loop ([pos : u64 (bitand h mask)] [step : u64 0] [first-tomb : u64 cap])
              #:invariant (and (<= step cap) (< pos cap))
              (if (likely (< step cap))
                  (let* ([grp   (simd-load (Simd u8 16) cs pos)]
                         [m-h2  (simd-movemask (simd-eq grp vh2))]
                         [found
                          (loop ([m : u64 m-h2]) #:invariant (< m 65536)
                            (if (!= m 0)
                                (let* ([bit  (ctz m)]
                                       [idx  (bitand (+ pos bit) mask)]
                                       [next (bitand m (- m 1))])
                                  (when (unlikely (!= next 0))
                                    (ctrl-buckets-prefetch buckets (bitand (+ pos (ctz next)) mask)))
                                  (let ([hit (ctrl-buckets-with-key #:types (K V bool)
                                               buckets idx
                                               (lambda ([ek : (Ref K)])
                                                 (eq-fn key ek))
                                               #f)])
                                    (if hit
                                        idx
                                        (recur next))))
                                cap))])
                    (if (< found cap)
                        (ProbeResult 1 found)
                        (let ([m-emp (simd-movemask (simd-eq grp vemp))]
                              [m-del (simd-movemask (simd-eq grp vdel))])
                          (if (likely (!= m-emp 0))
                              (if (< first-tomb cap)
                                  (ProbeResult 2 first-tomb)
                                  (let ([ebit (ctz m-emp)])
                                    (if (and (unlikely (!= m-del 0)) (< (ctz m-del) ebit))
                                        (ProbeResult 2 (bitand (+ pos (ctz m-del)) mask))
                                        (ProbeResult 0 (bitand (+ pos ebit) mask)))))
                              (let ([nt (if (and (= first-tomb cap) (!= m-del 0))
                                            (bitand (+ pos (ctz m-del)) mask)
                                            first-tomb)])
                                (if (<= 16 (- cap step))
                                    (let* ([nstep (+! step 16)]
                                           [npos  (bitand (+ pos nstep) mask)])
                                      (prefetch cs npos)
                                      (recur npos nstep nt))
                                    (ProbeResult 2 nt)))))))
                  (ProbeResult 2 first-tomb))))
          (ProbeResult 0 0)))))

;; SIMD 16-way triangular search for the first `CTRL_EMPTY` slot in `buckets` (ZERO bucket reads!).
;; Used during rehash where all keys are known distinct and no tombstones exist.
(define-fn (hashmap-find-empty-slot #:forall (K V)
                                    [buckets : (Ref (CtrlBuckets K V))]
                                    [cap : u64]
                                    [h : u64]) -> u64
  (let-view ([(cs clen) (ctrl-buckets-ctrl buckets)])
    (if (likely (and (>= cap 16) (>= clen 16) (<= cap (- clen 16))))
        (let ([mask (- cap 1)]
              [vemp (simd-splat (Simd u8 16) 0)])
          (loop ([pos : u64 (bitand h mask)] [step : u64 0])
            #:invariant (and (<= step cap) (< pos cap))
            (if (likely (< step cap))
                (let* ([grp   (simd-load (Simd u8 16) cs pos)]
                       [m-emp (simd-movemask (simd-eq grp vemp))])
                  (if (likely (!= m-emp 0))
                      (bitand (+ pos (ctz m-emp)) mask)
                      (if (<= 16 (- cap step))
                          (let* ([nstep (+! step 16)]
                                 [npos  (bitand (+ pos nstep) mask)])
                            (recur npos nstep))
                          0)))
                0)))
        0)))

;; Determine whether deleting slot `idx` can safely clear to `EMPTY (0)` instead of
;; `DELETED (1)` (SwissTable / Abseil / hashbrown group-emptiness check).
(define-fn (hashmap-remove-ctrl-byte #:forall (K V)
                                     [buckets : (Ref (CtrlBuckets K V))]
                                     [cap : u64]
                                     [idx : u64]) -> u8
  #:inline always
  (let-view ([(cs clen) (ctrl-buckets-ctrl buckets)])
    (if (and (>= cap 16) (< idx cap) (>= clen 16) (<= cap (- clen 16)))
        (let* ([mask       (- cap 1)]
               [before-pos (bitand (- (+ idx cap) 16) mask)]
               [vemp       (simd-splat (Simd u8 16) 0)]
               [mb         (simd-movemask (simd-eq (simd-load (Simd u8 16) cs before-pos) vemp))]
               [ma         (simd-movemask (simd-eq (simd-load (Simd u8 16) cs idx) vemp))])
          (if (and (!= mb 0) (!= ma 0))
              (let ([lz (clz mb)])
                (if (and (>= lz 48) (< (+ (- lz 48) (ctz ma)) 16))
                    0
                    1))
              1))
        1)))

;; Rehash all live entries into a fresh power-of-two table of size `new-cap`,
;; scanning `ctrl` 16 bytes at a time via SIMD and moving owned keys/values
;; directly with zero cloning and zero tombstones.
(define-fn (hashmap-rehash! #:forall (K V)
                            [m : (Mut (HashMap K V))]
                            [new-cap : u64]
                            [hash-fn : (Fn ([k : (Ref K)]) -> u64)]) -> Unit
  #:inline never
  #:cold
  (let ([new-buckets (ctrl-buckets-with-cap #:types (K V) new-cap)])
    (let-view #:mut ([old-b (field m buckets)])
      (let ([old-cap (ctrl-buckets-cap old-b)])
        (loop ([base : u64 0]) #:invariant (<= base old-cap)
          (when (< base old-cap)
            (let ([occ (let-view ([(cs clen) (ctrl-buckets-ctrl old-b)])
                         (if (and (>= clen 16) (<= base (- clen 16)))
                             (let ([v80 (simd-splat (Simd u8 16) #x80)])
                               (simd-movemask (simd-ge (simd-load (Simd u8 16) cs base) v80)))
                             0))])
              (loop ([bm : u64 (bitand occ 65535)]) #:invariant (< bm 65536)
                (when (!= bm 0)
                  (let ([idx (+ base (ctz bm))])
                    (when (< idx old-cap)
                      (let* ([h (ctrl-buckets-with-key #:types (K V u64)
                                  old-b idx hash-fn 0)]
                             [dst (hashmap-find-empty-slot new-buckets new-cap h)])
                        (ctrl-buckets-move-to! old-b idx new-buckets dst (ctrl-h2 h))
                        (void))))
                  (recur (bitand bm (- bm 1)))))
              (when (<= 16 (- old-cap base))
                (recur (+! base 16))))))))
    (set-field! m buckets new-buckets)
    (set-field! m tombstones 0)))

;; ============================================================================
;; Public Safe HashMap API
;; ============================================================================

;; Construct an empty `(HashMap K V)` without allocating.
(define-fn (hashmap-new #:forall (K V)) -> (HashMap K V)
  (HashMap (ctrl-buckets-new #:types (K V)) 0 0))

;; Construct an empty `(HashMap K V)` with pre-allocated bucket capacity (power of two >= 16 if > 0).
(define-fn (hashmap-with-cap #:forall (K V) [cap : u64]) -> (HashMap K V)
  (if (= cap 0)
      (HashMap (ctrl-buckets-new #:types (K V)) 0 0)
      (let ([p2 (next-pow2-cap cap)])
        (HashMap (ctrl-buckets-with-cap #:types (K V) p2) 0 0))))

;; Return the number of live key-value entries.
(define-fn (hashmap-len #:forall (K V) [m : (Ref (HashMap K V))]) -> u64
  #:inline always
  (field m len))

;; Return the current bucket table capacity.
(define-fn (hashmap-cap #:forall (K V) [m : (Ref (HashMap K V))]) -> u64
  #:inline always
  (let-view ([b (field m buckets)])
    (ctrl-buckets-cap b)))

;; Return `#t` iff the map contains 0 entries.
(define-fn (hashmap-is-empty #:forall (K V) [m : (Ref (HashMap K V))]) -> bool
  #:inline always
  (= (field m len) 0))

;; Remove all entries (dropping only occupied keys/values via SIMD ctrl scan, then
;; bulk-zeroing `ctrl` with `slice-fill!`) while preserving bucket capacity.
(define-fn (hashmap-clear! #:forall (K V) [m : (Mut (HashMap K V))]) -> Unit
  (when (or (> (field m len) 0) (> (field m tombstones) 0))
    (let-view #:mut ([b (field m buckets)])
      (ctrl-buckets-clear! b)))
  (set-field! m len 0)
  (set-field! m tombstones 0))

;; Single-probe insert or replace: inserts `(key, val)` into `m`, returning
;; `(MapSome old-val)` if `key` already existed (dropping the replaced key cleanly)
;; or `(MapNone)` if newly inserted.
;; Automatically grows/rehashes at 87.5% load factor (`(len + tombstones) * 8 >= cap * 7`).
(define-fn (hashmap-insert-or-replace! #:forall (K V)
                                       [m : (Mut (HashMap K V))]
                                       [key : K]
                                       [val : V]
                                       [hash-fn : (Fn ([k : (Ref K)]) -> u64)]
                                       [eq-fn : (Fn ([a : (Ref K)] [b : (Ref K)]) -> bool)]) -> (MapOpt V)
  (let* ([cap0 (hashmap-cap m)]
         [used (+ (field m len) (field m tombstones))])
    (when (unlikely (or (= cap0 0) (>= (* used 8) (* cap0 7))))
      (let ([new-cap (cond
                       [(= cap0 0) 16]
                       [(>= (* (field m len) 8) (* cap0 5)) (* cap0 2)]
                       [else cap0])])
        (hashmap-rehash! m new-cap hash-fn))))
  (let ([h (hash-fn key)])
    (let ([pr (let-view ([b (field m buckets)])
                (hashmap-find-insert-slot b h key eq-fn))])
      (let ([kind (field pr kind)]
            [idx  (field pr idx)])
        (cond
          [(= kind 1)
           (let ([old-opt (let-view #:mut ([b (field m buckets)])
                            (ctrl-buckets-replace! b idx (ctrl-h2 h) key val))])
             (match old-opt
               [(VecSome old-v) (MapSome old-v)]
               [(VecNone) (MapNone)]))]
          [(= kind 2)
           (let-view #:mut ([b (field m buckets)])
             (ctrl-buckets-insert! b idx (ctrl-h2 h) key val))
           (set-field! m len (+ (field m len) 1))
           (set-field! m tombstones (- (field m tombstones) 1))
           (MapNone)]
          [else
           (let-view #:mut ([b (field m buckets)])
             (ctrl-buckets-insert! b idx (ctrl-h2 h) key val))
           (set-field! m len (+ (field m len) 1))
           (MapNone)])))))

;; Insert `(key, val)` into `m`.
;; Returns `#t` if a new key was inserted, or `#f` if an existing key was updated
;; (dropping the replaced key and value cleanly).
(define-fn (hashmap-insert! #:forall (K V)
                            [m : (Mut (HashMap K V))]
                            [key : K]
                            [val : V]
                            [hash-fn : (Fn ([k : (Ref K)]) -> u64)]
                            [eq-fn : (Fn ([a : (Ref K)] [b : (Ref K)]) -> bool)]) -> bool
  (match (hashmap-insert-or-replace! m key val hash-fn eq-fn)
    [(MapNone)   #t]
    [(MapSome _) #f]))

;; Return `#t` iff `key` is present in `m`.
(define-fn (hashmap-contains? #:forall (K V)
                              [m : (Ref (HashMap K V))]
                              [key : (Ref K)]
                              [hash-fn : (Fn ([k : (Ref K)]) -> u64)]
                              [eq-fn : (Fn ([a : (Ref K)] [b : (Ref K)]) -> bool)]) -> bool
  (let-view ([b (field m buckets)])
    (let ([cap (ctrl-buckets-cap b)])
      (if (= cap 0)
          #f
          (let ([idx (hashmap-find-slot b (hash-fn key) key eq-fn)])
            (< idx cap))))))

;; Scoped immutable lookup: if `key` is present, calls `(on-found val-ref)` and returns
;; its result; otherwise returns `default`.
(define-fn (hashmap-with-ref #:forall (K V R)
                             [m : (Ref (HashMap K V))]
                             [key : (Ref K)]
                             [hash-fn : (Fn ([k : (Ref K)]) -> u64)]
                             [eq-fn : (Fn ([a : (Ref K)] [b : (Ref K)]) -> bool)]
                             [on-found : (Fn ([v : (Ref V)]) -> R)]
                             [default : R]) -> R
  (handle
    (let-view ([b (field m buckets)])
      (let ([cap (ctrl-buckets-cap b)])
        (if (= cap 0)
            (perform MapMissing)
            (let ([idx (hashmap-find-slot b (hash-fn key) key eq-fn)])
              (if (< idx cap)
                  (let-view ([v (ctrl-buckets-val-at b idx)])
                    (on-found v))
                  (perform MapMissing))))))
    [(MapMissing) default]
    [(VecOutOfBounds) default]))

;; Scoped mutable lookup: if `key` is present, calls `(on-found val-mut)` and returns
;; its result; otherwise returns `default`.
(define-fn (hashmap-with-mut #:forall (K V R)
                             [m : (Mut (HashMap K V))]
                             [key : (Ref K)]
                             [hash-fn : (Fn ([k : (Ref K)]) -> u64)]
                             [eq-fn : (Fn ([a : (Ref K)] [b : (Ref K)]) -> bool)]
                             [on-found : (Fn ([v : (Mut V)]) -> R)]
                             [default : R]) -> R
  (handle
    (let-view #:mut ([b (field m buckets)])
      (let ([cap (ctrl-buckets-cap b)])
        (if (= cap 0)
            (perform MapMissing)
            (let ([idx (hashmap-find-slot b (hash-fn key) key eq-fn)])
              (if (< idx cap)
                  (let-view #:mut ([v (ctrl-buckets-val-at-mut b idx)])
                    (on-found v))
                  (perform MapMissing))))))
    [(MapMissing) default]
    [(VecOutOfBounds) default]))

;; Remove `key` from `m`, returning `(MapSome old-val)` if present (dropping the removed key)
;; or `(MapNone)` if absent. Clears directly to `EMPTY` when the 16-byte probe window
;; already contains an `EMPTY` byte, avoiding unnecessary tombstones.
(define-fn (hashmap-remove! #:forall (K V)
                            [m : (Mut (HashMap K V))]
                            [key : (Ref K)]
                            [hash-fn : (Fn ([k : (Ref K)]) -> u64)]
                            [eq-fn : (Fn ([a : (Ref K)] [b : (Ref K)]) -> bool)]) -> (MapOpt V)
  (let ([cap (hashmap-cap m)])
    (if (= cap 0)
        (MapNone)
        (let ([idx (let-view ([b (field m buckets)])
                     (hashmap-find-slot b (hash-fn key) key eq-fn))])
          (if (< idx cap)
              (let ([new-ctrl (let-view ([b (field m buckets)])
                                (hashmap-remove-ctrl-byte b cap idx))])
                (let ([old-opt (let-view #:mut ([b (field m buckets)])
                                 (ctrl-buckets-remove! b idx new-ctrl))])
                  (match old-opt
                    [(VecSome old-v)
                     (set-field! m len (- (field m len) 1))
                     (when (= new-ctrl 1)
                       (set-field! m tombstones (+ (field m tombstones) 1)))
                     (MapSome old-v)]
                    [(VecNone) (MapNone)])))
              (MapNone))))))

;; Invoke `(f k v)` on every live `(key, val)` pair in `m`, scanning compact `ctrl`
;; 16 bytes at a time via SIMD to skip empty/tombstone buckets in O(cap/16).
(define-fn (hashmap-for-each #:forall (K V)
                             [m : (Ref (HashMap K V))]
                             [f : (Fn ([k : (Ref K)] [v : (Ref V)]) -> Unit)]) -> Unit
  (when (> (field m len) 0)
    (let-view ([b (field m buckets)])
      (let ([cap (ctrl-buckets-cap b)])
        (let-view ([(cs clen) (ctrl-buckets-ctrl b)])
          (let ([v80 (simd-splat (Simd u8 16) #x80)])
            (loop ([base : u64 0]) #:invariant (<= base cap)
              (when (< base cap)
                (if (and (>= clen 16) (<= base (- clen 16)))
                    (let* ([grp (simd-load (Simd u8 16) cs base)]
                           [occ (simd-movemask (simd-ge grp v80))])
                      (loop ([bm : u64 (bitand occ 65535)]) #:invariant (< bm 65536)
                        (when (!= bm 0)
                          (let* ([bit  (ctz bm)]
                                 [idx  (+ base bit)]
                                 [next (bitand bm (- bm 1))])
                            (when (!= next 0)
                              (ctrl-buckets-prefetch b (+ base (ctz next))))
                            (when (< idx cap)
                              (ctrl-buckets-with-kv #:types (K V Unit)
                                b idx f (void)))
                            (recur next))))
                      (when (<= 16 (- cap base))
                        (recur (+! base 16))))
                    (begin
                      (ctrl-buckets-with-kv #:types (K V Unit)
                        b base f (void))
                      (recur (+! base 1))))))))))))

;; Invoke `(f k v-mut)` on every live `(key, val)` pair in `m` with mutable value access.
(define-fn (hashmap-for-each-mut #:forall (K V)
                                 [m : (Mut (HashMap K V))]
                                 [f : (Fn ([k : (Ref K)] [v : (Mut V)]) -> Unit)]) -> Unit
  (when (> (field m len) 0)
    (let-view #:mut ([b (field m buckets)])
      (let ([cap (ctrl-buckets-cap b)])
        (loop ([i : u64 0]) #:invariant (<= i cap)
          (when (< i cap)
            (ctrl-buckets-with-kv-mut #:types (K V Unit) b i f (void))
            (recur (+! i 1))))))))

;; Retain only entries where `(pred k v-mut)` returns `#t`, dropping removed entries in place.
(define-fn (hashmap-retain! #:forall (K V)
                            [m : (Mut (HashMap K V))]
                            [pred : (Fn ([k : (Ref K)] [v : (Mut V)]) -> bool)]) -> Unit
  (when (> (field m len) 0)
    (let ([cap (hashmap-cap m)])
      (loop ([i : u64 0]) #:invariant (<= i cap)
        (when (< i cap)
          (let ([drop-it
                 (let-view #:mut ([b (field m buckets)])
                   (ctrl-buckets-with-kv-mut #:types (K V bool) b i
                     (lambda ([k : (Ref K)] [v : (Mut V)])
                       (not (pred k v)))
                     #f))])
            (when drop-it
              (let ([new-ctrl (let-view ([b (field m buckets)])
                                (hashmap-remove-ctrl-byte b cap i))])
                (let ([old-opt (let-view #:mut ([b (field m buckets)])
                                 (ctrl-buckets-remove! b i new-ctrl))])
                  (match old-opt
                    [(VecSome _old)
                     (set-field! m len (- (field m len) 1))
                     (when (= new-ctrl 1)
                       (set-field! m tombstones (+ (field m tombstones) 1)))]
                    [(VecNone) (void)])))))
          (recur (+! i 1)))))))
