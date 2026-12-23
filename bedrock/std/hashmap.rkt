#lang bedrock

;; Safe Generic SwissTable-Style SIMD Open-Addressing HashMap `(HashMap K V)`
;; for the Bedrock Standard Library.
;;
;; Built 100% safely (ZERO `bedrock/unsafe`!) on top of `CtrlBuckets` in `bedrock/std/vec`.
;;
;; Architecture:
;;   - Compact 1-byte-per-slot aligned control array (`cap` bytes, 16-byte groups,
;;     zero mirror tail) paired with uninitialized `(CtrlSlot K V)` (`[key : (MaybeUninit K)]
;;     [val : (MaybeUninit V)]`) storage (`CtrlBuckets`): O(1) table allocation (zero
;;     per-slot init loop), zero redundant slot tags, 3-word register-sized `CtrlBuckets`,
;;     and 16-byte buckets for `(HashMap u64 u64)` (2x cache density).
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

(require bedrock/std/vec
         bedrock/std/option)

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
         hashmap-get
         hashmap-get-mut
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

;; Steele & Vigna spectral-optimal 64-bit multiplicative hash + rotate for `u64` keys
;; (single `mul` + `ror`, giving Knuth low-discrepancy Fibonacci bucketing for aligned groups).
(define-fn (hash-u64 [k : (Ref u64)]) -> u64
  #:inline always
  (rotr (* (deref k) #xd1342543de82ef95) 32))

(define-fn (eq-u64 [a : (Ref u64)] [b : (Ref u64)]) -> bool
  #:inline always
  (= (deref a) (deref b)))

;; Hash finalizer for `i64` keys (bit-preserving cast to `u64`).
(define-fn (hash-i64 [k : (Ref i64)]) -> u64
  #:inline always
  (let ([u (zext u64 (deref k))])
    (hash-u64 u)))

(define-fn (eq-i64 [a : (Ref i64)] [b : (Ref i64)]) -> bool
  #:inline always
  (= (deref a) (deref b)))

;; ============================================================================
;; Internal SwissTable Control-Byte, Capacity & Aligned-Group SIMD Probing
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

;; SIMD 16-way aligned-group triangular probe of `buckets` for an occupied slot matching `(h, key)`.
;; Returns the matching bucket index `< cap`, or `cap` if not found.
(define-fn (hashmap-find-slot #:forall (K V)
                              [buckets : (Ref (CtrlBuckets K V))]
                              [h : u64]
                              [key : (Ref K)]
                              [eq-fn : (Fn ([a : (Ref K)] [b : (Ref K)]) -> bool)]) -> u64
  #:inline always
  (let-view ([(cs cap) (ctrl-buckets-ctrl buckets)])
    (if (likely (>= cap 16))
        (let ([gmask (- cap 16)]
              [vh2   (simd-splat (Simd u8 16) (ctrl-h2 h))]
              [vemp  (simd-splat (Simd u8 16) 0)])
          (loop ([pos : u64 (bitand h gmask)] [step : u64 0])
            #:invariant (and (<= step cap) (<= pos (- cap 16)))
            (if (likely (< step cap))
                (let* ([grp   (simd-load (Simd u8 16) cs pos)]
                       [m-h2  (simd-movemask (simd-eq grp vh2))]
                       [found
                        (loop ([m : u64 m-h2]) #:invariant (< m 65536)
                          (if (!= m 0)
                              (let* ([bit  (ctz m)]
                                     [idx  (+! pos bit)]
                                     [next (bitand m (- m 1))])
                                (when (unlikely (!= next 0))
                                  (ctrl-buckets-prefetch buckets (+ pos (ctz next))))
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
                      (if (likely (simd-any (simd-eq grp vemp)))
                          cap
                          (if (<= 16 (- cap step))
                              (let* ([nstep (+! step 16)]
                                     [npos  (bitand (+ pos nstep) gmask)])
                                (prefetch cs npos)
                                (recur npos nstep))
                              cap))))
                cap)))
        cap)))

;; SIMD 16-way aligned-group triangular probe of `buckets` (must have `cap >= 16`) for insertion.
;; Never stops at tombstones so existing keys later in the probe chain are always found.
;; When `has-tombs` is `#f`, skips scanning for tombstone bytes on every probe step.
(define-fn (hashmap-find-insert-slot #:forall (K V)
                                     [buckets : (Ref (CtrlBuckets K V))]
                                     [h : u64]
                                     [key : (Ref K)]
                                     [eq-fn : (Fn ([a : (Ref K)] [b : (Ref K)]) -> bool)]
                                     [has-tombs : bool]) -> ProbeResult
  #:inline always
  (let-view ([(cs cap) (ctrl-buckets-ctrl buckets)])
    (if (likely (>= cap 16))
        (let ([gmask (- cap 16)]
              [vh2   (simd-splat (Simd u8 16) (ctrl-h2 h))]
              [vemp  (simd-splat (Simd u8 16) 0)]
              [vdel  (simd-splat (Simd u8 16) 1)])
          (loop ([pos : u64 (bitand h gmask)] [step : u64 0] [first-tomb : u64 cap])
            #:invariant (and (<= step cap) (<= pos (- cap 16)))
            (if (likely (< step cap))
                (let* ([grp   (simd-load (Simd u8 16) cs pos)]
                       [m-h2  (simd-movemask (simd-eq grp vh2))]
                       [found
                        (loop ([m : u64 m-h2]) #:invariant (< m 65536)
                          (if (!= m 0)
                              (let* ([bit  (ctz m)]
                                     [idx  (+! pos bit)]
                                     [next (bitand m (- m 1))])
                                (when (unlikely (!= next 0))
                                  (ctrl-buckets-prefetch buckets (+ pos (ctz next))))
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
                      (let ([m-emp (simd-movemask (simd-eq grp vemp))])
                        (if (likely (not has-tombs))
                            (if (likely (!= m-emp 0))
                                (ProbeResult 0 (+! pos (ctz m-emp)))
                                (if (<= 16 (- cap step))
                                    (let* ([nstep (+! step 16)]
                                           [npos  (bitand (+ pos nstep) gmask)])
                                      (prefetch cs npos)
                                      (recur npos nstep first-tomb))
                                    (ProbeResult 2 first-tomb)))
                            (let ([m-del (simd-movemask (simd-eq grp vdel))])
                              (if (likely (!= m-emp 0))
                                  (if (< first-tomb cap)
                                      (ProbeResult 2 first-tomb)
                                      (let ([ebit (ctz m-emp)])
                                        (if (and (unlikely (!= m-del 0)) (< (ctz m-del) ebit))
                                            (ProbeResult 2 (+! pos (ctz m-del)))
                                            (ProbeResult 0 (+! pos ebit)))))
                                  (let ([nt (if (and (= first-tomb cap) (!= m-del 0))
                                                (+! pos (ctz m-del))
                                                first-tomb)])
                                    (if (<= 16 (- cap step))
                                        (let* ([nstep (+! step 16)]
                                               [npos  (bitand (+ pos nstep) gmask)])
                                          (prefetch cs npos)
                                          (recur npos nstep nt))
                                        (ProbeResult 2 nt)))))))))
                (ProbeResult 2 first-tomb))))
        (ProbeResult 0 0))))

;; SIMD 16-way aligned-group triangular search for the first `CTRL_EMPTY` slot in `buckets`
;; (ZERO bucket reads!). Used during rehash where all keys are known distinct and no tombstones exist.
(define-fn (hashmap-find-empty-slot #:forall (K V)
                                    [buckets : (Ref (CtrlBuckets K V))]
                                    [h : u64]) -> u64
  #:inline always
  (let-view ([(cs cap) (ctrl-buckets-ctrl buckets)])
    (if (likely (>= cap 16))
        (let ([gmask (- cap 16)]
              [vemp  (simd-splat (Simd u8 16) 0)])
          (loop ([pos : u64 (bitand h gmask)] [step : u64 0])
            #:invariant (and (<= step cap) (<= pos (- cap 16)))
            (if (likely (< step cap))
                (let* ([grp   (simd-load (Simd u8 16) cs pos)]
                       [m-emp (simd-movemask (simd-eq grp vemp))])
                  (if (likely (!= m-emp 0))
                      (+! pos (ctz m-emp))
                      (if (<= 16 (- cap step))
                          (let* ([nstep (+! step 16)]
                                 [npos  (bitand (+ pos nstep) gmask)])
                            (recur npos nstep))
                          0)))
                0)))
        0)))

;; Determine whether deleting slot `idx` can safely clear to `EMPTY (0)` instead of
;; `DELETED (1)`. With aligned 16-byte groups, `idx` belongs to a single group `gpos`;
;; if that group already contains an `EMPTY` byte, no probe chain ever overflowed past it.
(define-fn (hashmap-remove-ctrl-byte #:forall (K V)
                                     [buckets : (Ref (CtrlBuckets K V))]
                                     [idx : u64]) -> u8
  #:inline always
  (let-view ([(cs cap) (ctrl-buckets-ctrl buckets)])
    (if (and (>= cap 16) (< idx cap))
        (let* ([gpos (bitand idx (- cap 16))]
               [vemp (simd-splat (Simd u8 16) 0)])
          (if (simd-any (simd-eq (simd-load (Simd u8 16) cs gpos) vemp))
              0
              1))
        1)))

;; Max occupied + tombstone slots before growing: 75% (`cap * 3 / 4`) below 262,144 slots
;; (keeping aligned 16-byte groups low-collision), 87.5% (`cap * 7 / 8`) at >= 262,144 slots.
(define-fn (hashmap-max-load [cap : u64]) -> u64
  #:inline always
  (if (>= cap 262144)
      (- cap (shr cap 3))
      (- cap (shr cap 2))))

;; Rehash all live entries from `old-b` into a fresh power-of-two table of size `new-cap`,
;; taking `old-b` by value (3 words) and returning the new `(CtrlBuckets K V)` by value
;; so callers never pass `&mut m` to a cold out-of-line call (preserving full SROA!).
(define-fn (hashmap-rehash-buckets #:forall (K V)
                                   [old-b : (CtrlBuckets K V)]
                                   [new-cap : u64]
                                   [hash-fn : (Fn ([k : (Ref K)]) -> u64)]) -> (CtrlBuckets K V)
  #:inline never
  #:cold
  (var [new-buckets (ctrl-buckets-with-cap #:types (K V) new-cap)])
  (ctrl-buckets-drain #:types (K V) old-b
    (lambda ([k : K] [v : V])
      (let* ([h   (hash-fn k)]
             [dst (hashmap-find-empty-slot new-buckets h)])
        (ctrl-buckets-insert! new-buckets dst (ctrl-h2 h) k v)
        (void))))
  new-buckets)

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
  #:inline always
  (let* ([cap0 (hashmap-cap m)]
         [used (+ (field m len) (field m tombstones))])
    (when (unlikely (>= used (hashmap-max-load cap0)))
      (let* ([new-cap (cond
                        [(= cap0 0) 16]
                        [(>= (* (field m len) 8) (* cap0 5))
                         (cond
                           [(= cap0 16) 32]
                           [(< cap0 65536) (* cap0 4)]
                           [else (* cap0 2)])]
                        [else cap0])]
             [old-b   (replace-field! m buckets (ctrl-buckets-new #:types (K V)))])
        (set-field! m buckets (hashmap-rehash-buckets old-b new-cap hash-fn))
        (set-field! m tombstones 0))))
  (let ([h (hash-fn key)]
        [has-tombs (> (field m tombstones) 0)])
    (let ([pr (let-view ([b (field m buckets)])
                (hashmap-find-insert-slot b h key eq-fn has-tombs))])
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
  #:inline always
  (match (hashmap-insert-or-replace! m key val hash-fn eq-fn)
    [(MapNone)   #t]
    [(MapSome _) #f]))

;; Return `#t` iff `key` is present in `m`.
(define-fn (hashmap-contains? #:forall (K V)
                              [m : (Ref (HashMap K V))]
                              [key : (Ref K)]
                              [hash-fn : (Fn ([k : (Ref K)]) -> u64)]
                              [eq-fn : (Fn ([a : (Ref K)] [b : (Ref K)]) -> bool)]) -> bool
  #:inline always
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
  #:inline always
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
  #:inline always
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

;; Non-CPS immutable lookup returning niche-optimized `(Option (Ref V))` borrowing only from `m`.
(define-fn (hashmap-get #:forall (K V)
                        [m : (Ref (HashMap K V))]
                        [key : (Ref K)]
                        [hash-fn : (Fn ([k : (Ref K)]) -> u64)]
                        [eq-fn : (Fn ([a : (Ref K)] [b : (Ref K)]) -> bool)]) -> (Option (Ref V))
  #:from (m)
  (let-view ([b (field m buckets)])
    (let ([cap (ctrl-buckets-cap b)])
      (if (= cap 0)
          (None)
          (let ([idx (hashmap-find-slot b (hash-fn key) key eq-fn)])
            (if (< idx cap)
                (ctrl-buckets-val-get b idx)
                (None)))))))

;; Non-CPS mutable lookup returning niche-optimized `(Option (Mut V))` borrowing only from `m`.
(define-fn (hashmap-get-mut #:forall (K V)
                            [m : (Mut (HashMap K V))]
                            [key : (Ref K)]
                            [hash-fn : (Fn ([k : (Ref K)]) -> u64)]
                            [eq-fn : (Fn ([a : (Ref K)] [b : (Ref K)]) -> bool)]) -> (Option (Mut V))
  #:from (m)
  (let-view #:mut ([b (field m buckets)])
    (let ([cap (ctrl-buckets-cap b)])
      (if (= cap 0)
          (None)
          (let ([idx (hashmap-find-slot b (hash-fn key) key eq-fn)])
            (if (< idx cap)
                (ctrl-buckets-val-get-mut b idx)
                (None)))))))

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
                                (hashmap-remove-ctrl-byte b idx))])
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
      (let-view ([(cs cap) (ctrl-buckets-ctrl b)])
        (let ([v80 (simd-splat (Simd u8 16) #x80)])
          (loop ([base : u64 0]) #:invariant (<= base cap)
            (when (< base cap)
              (if (<= 16 (- cap base))
                  (let* ([grp (simd-load (Simd u8 16) cs base)]
                         [occ (simd-movemask (simd-ge grp v80))])
                    (loop ([bm : u64 occ]) #:invariant (< bm 65536)
                      (when (!= bm 0)
                        (let* ([bit  (ctz bm)]
                               [idx  (+! base bit)]
                               [next (bitand bm (- bm 1))])
                          (when (!= next 0)
                            (ctrl-buckets-prefetch b (+ base (ctz next))))
                          (ctrl-buckets-with-kv #:types (K V Unit)
                            b idx f (void))
                          (recur next))))
                    (recur (+! base 16)))
                  (begin
                    (ctrl-buckets-with-kv #:types (K V Unit)
                      b base f (void))
                    (recur (+! base 1)))))))))))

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
                                (hashmap-remove-ctrl-byte b i))])
                (let ([old-opt (let-view #:mut ([b (field m buckets)])
                                 (ctrl-buckets-remove! b i new-ctrl))])
                  (match old-opt
                    [(VecSome _old)
                     (set-field! m len (- (field m len) 1))
                     (when (= new-ctrl 1)
                       (set-field! m tombstones (+ (field m tombstones) 1)))]
                    [(VecNone) (void)])))))
          (recur (+! i 1)))))))
