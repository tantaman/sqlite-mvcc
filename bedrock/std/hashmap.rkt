#lang bedrock

;; Safe Generic SwissTable-Style SIMD Open-Addressing HashMap `(HashMap K V)`
;; for the Bedrock Standard Library.
;;
;; Built 100% safely (ZERO `bedrock/unsafe`!) on top of `bedrock/std/vec`.
;;
;; Architecture:
;;   - Compact 1-byte-per-slot control array `ctrl : (Vec u8)` of length `cap + 16`
;;     (last 16 bytes mirror `[0..15]`) paired with `buckets : (Vec (MapSlot K V))`
;;     of power-of-two capacity `cap >= 16`.
;;   - Control byte encoding:
;;       0x00       = EMPTY   (zero-initialized via `slice-fill!` / `memset`)
;;       0x01       = DELETED (tombstone)
;;       0x80..0xFF = FULL    (high bit 1 + 7-bit H2 fingerprint `(h >> 57) | 0x80`)
;;   - 16-way parallel `(Simd u8 16)` control probing (`simd-eq` + `simd-movemask`
;;     + `ctz`), `prefetch` on candidate buckets and next probe groups, `clz` O(1)
;;     capacity rounding, `slice-fill!` bulk clear, `#:cold #:inline never` rehash,
;;     and single-probe `hashmap-insert-or-replace!`.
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
         hash-u64
         eq-u64
         hash-i64
         eq-i64)

;; 3-state open-addressing bucket slot.
(define-union MapSlot #:forall (K V)
  (SlotEmpty)
  (SlotTombstone)
  (SlotOccupied [hash : u64] [key : K] [val : V]))

;; Generic owned option returned by `hashmap-remove!` and `hashmap-insert-or-replace!`.
(define-union MapOpt #:forall (V)
  (MapNone)
  (MapSome [val : V]))

;; Generic SwissTable-style open-addressing hash map (automatically dropped via
;; `ctrl` and `buckets` structural drop).
(define-struct HashMap #:forall (K V) #:layout c
  [ctrl       : (Vec u8)]
  [buckets    : (Vec (MapSlot K V))]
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
;; Internal SwissTable Control-Byte, Capacity & SIMD Probing Helpers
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

;; Update control byte at `idx` and mirror `[0..15]` at `[cap..cap+15]`.
(define-fn (ctrl-set! [ctrl : (Mut (Vec u8))] [cap : u64] [idx : u64] [tag : u8]) -> Unit
  #:inline always
  (vec-with-mut-slice #:types (u8 Unit) ctrl
    (lambda ([cs : (Mut (Slice u8 clen))] [clen : u64])
      (when (< idx clen)
        (slice-set! cs idx tag))
      (when (and (< idx 16) (<= cap clen) (< idx (- clen cap)))
        (slice-set! cs (+! cap idx) tag)))))

;; Allocate a bucket vector of `n` `SlotEmpty` slots.
(define-fn (make-empty-buckets #:forall (K V) [n : u64]) -> (Vec (MapSlot K V))
  (let ([b (vec-with-cap #:types ((MapSlot K V)) n)])
    (for-index ([_i n])
      (vec-push! b (SlotEmpty #:types (K V))))
    b))

;; Allocate a zero-filled (`CTRL_EMPTY = 0x00`) mirrored control array of `cap + 16` bytes.
(define-fn (make-empty-ctrl [cap : u64]) -> (Vec u8)
  (vec-repeat-u8 (+ cap 16) 0))

;; SIMD 16-way probe of `(ctrl, buckets)` for an occupied slot matching `(h, key)`.
;; Returns the matching bucket index `< cap`, or `cap` if not found.
(define-fn (hashmap-find-slot #:forall (K V)
                              [ctrl : (Ref (Vec u8))]
                              [buckets : (Ref (Vec (MapSlot K V)))]
                              [h : u64]
                              [key : (Ref K)]
                              [eq-fn : (Fn ([a : (Ref K)] [b : (Ref K)]) -> bool)]) -> u64
  (vec-with-slice #:types (u8 u64) ctrl
    (lambda ([cs : (Ref (Slice u8 clen))] [clen : u64])
      (vec-with-slice #:types ((MapSlot K V) u64) buckets
        (lambda ([bs : (Ref (Slice (MapSlot K V) bn))] [bn : u64])
          (if (likely (and (>= bn 16) (>= clen 16) (<= bn (- clen 16))))
              (let ([mask (- bn 1)]
                    [vh2  (simd-splat (Simd u8 16) (ctrl-h2 h))]
                    [vemp (simd-splat (Simd u8 16) 0)])
                (loop ([step : u64 0]) #:invariant (<= step bn)
                  (if (likely (< step bn))
                      (let* ([pos   (bitand (+ h step) mask)]
                             [grp   (simd-load (Simd u8 16) cs pos)]
                             [m-h2  (simd-movemask (simd-eq grp vh2))]
                             [found
                              (loop ([m : u64 m-h2]) #:invariant (< m 65536)
                                (if (!= m 0)
                                    (let* ([bit  (ctz m)]
                                           [idx  (bitand (+ pos bit) mask)]
                                           [next (bitand m (- m 1))])
                                      (when (unlikely (!= next 0))
                                        (prefetch bs (bitand (+ pos (ctz next)) mask)))
                                      (let ([hit (let-view ([slot (slice-at bs idx)])
                                                   (match slot
                                                     [(SlotOccupied sh sk _sv)
                                                      (and (= sh h) (eq-fn key sk))]
                                                     [_ #f]))])
                                        (if (likely hit)
                                            idx
                                            (recur next))))
                                    bn))])
                        (if (< found bn)
                            found
                            (let ([m-emp (simd-movemask (simd-eq grp vemp))])
                              (if (likely (!= m-emp 0))
                                  bn
                                  (if (<= 16 (- bn step))
                                      (begin
                                        (prefetch cs (bitand (+ pos 16) mask))
                                        (recur (+! step 16)))
                                      bn)))))
                      bn)))
              bn))))))

;; SIMD 16-way probe of `(ctrl, buckets)` (must have `cap >= 16`) for insertion of `(h, key)`.
;; Never stops at tombstones so existing keys later in the probe chain are always found.
(define-fn (hashmap-find-insert-slot #:forall (K V)
                                     [ctrl : (Ref (Vec u8))]
                                     [buckets : (Ref (Vec (MapSlot K V)))]
                                     [h : u64]
                                     [key : (Ref K)]
                                     [eq-fn : (Fn ([a : (Ref K)] [b : (Ref K)]) -> bool)]) -> ProbeResult
  (vec-with-slice #:types (u8 ProbeResult) ctrl
    (lambda ([cs : (Ref (Slice u8 clen))] [clen : u64])
      (vec-with-slice #:types ((MapSlot K V) ProbeResult) buckets
        (lambda ([bs : (Ref (Slice (MapSlot K V) bn))] [bn : u64])
          (if (likely (and (>= bn 16) (>= clen 16) (<= bn (- clen 16))))
              (let ([mask (- bn 1)]
                    [vh2  (simd-splat (Simd u8 16) (ctrl-h2 h))]
                    [vemp (simd-splat (Simd u8 16) 0)]
                    [vdel (simd-splat (Simd u8 16) 1)])
                (loop ([step : u64 0] [first-tomb : u64 bn]) #:invariant (<= step bn)
                  (if (likely (< step bn))
                      (let* ([pos   (bitand (+ h step) mask)]
                             [grp   (simd-load (Simd u8 16) cs pos)]
                             [m-h2  (simd-movemask (simd-eq grp vh2))]
                             [found
                              (loop ([m : u64 m-h2]) #:invariant (< m 65536)
                                (if (!= m 0)
                                    (let* ([bit  (ctz m)]
                                           [idx  (bitand (+ pos bit) mask)]
                                           [next (bitand m (- m 1))])
                                      (when (unlikely (!= next 0))
                                        (prefetch bs (bitand (+ pos (ctz next)) mask)))
                                      (let ([hit (let-view ([slot (slice-at bs idx)])
                                                   (match slot
                                                     [(SlotOccupied sh sk _sv)
                                                      (and (= sh h) (eq-fn key sk))]
                                                     [_ #f]))])
                                        (if hit
                                            idx
                                            (recur next))))
                                    bn))])
                        (if (< found bn)
                            (ProbeResult 1 found)
                            (let ([m-emp (simd-movemask (simd-eq grp vemp))]
                                  [m-del (simd-movemask (simd-eq grp vdel))])
                              (if (likely (!= m-emp 0))
                                  (if (< first-tomb bn)
                                      (ProbeResult 2 first-tomb)
                                      (let ([ebit (ctz m-emp)])
                                        (if (and (unlikely (!= m-del 0)) (< (ctz m-del) ebit))
                                            (ProbeResult 2 (bitand (+ pos (ctz m-del)) mask))
                                            (ProbeResult 0 (bitand (+ pos ebit) mask)))))
                                  (let ([nt (if (and (= first-tomb bn) (!= m-del 0))
                                                (bitand (+ pos (ctz m-del)) mask)
                                                first-tomb)])
                                    (if (<= 16 (- bn step))
                                        (begin
                                          (prefetch cs (bitand (+ pos 16) mask))
                                          (recur (+! step 16) nt))
                                        (ProbeResult 2 nt)))))))
                      (ProbeResult 2 first-tomb))))
              (ProbeResult 0 0)))))))

;; SIMD 16-way search for the first `CTRL_EMPTY` slot in `ctrl` (ZERO bucket reads!).
;; Used during rehash where all keys are known distinct and no tombstones exist.
(define-fn (hashmap-find-empty-slot [ctrl : (Ref (Vec u8))]
                                    [cap : u64]
                                    [h : u64]) -> u64
  (vec-with-slice #:types (u8 u64) ctrl
    (lambda ([cs : (Ref (Slice u8 clen))] [clen : u64])
      (if (likely (and (>= cap 16) (>= clen 16) (<= cap (- clen 16))))
          (let ([mask (- cap 1)]
                [vemp (simd-splat (Simd u8 16) 0)])
            (loop ([step : u64 0]) #:invariant (<= step cap)
              (if (likely (< step cap))
                  (let* ([pos   (bitand (+ h step) mask)]
                         [grp   (simd-load (Simd u8 16) cs pos)]
                         [m-emp (simd-movemask (simd-eq grp vemp))])
                    (if (likely (!= m-emp 0))
                        (bitand (+ pos (ctz m-emp)) mask)
                        (if (<= 16 (- cap step))
                            (recur (+! step 16))
                            0)))
                  0)))
          0))))

;; Rehash all live entries into a fresh power-of-two table of size `new-cap`,
;; moving owned keys and values with zero cloning and clearing all tombstones.
(define-fn (hashmap-rehash! #:forall (K V)
                            [m : (Mut (HashMap K V))]
                            [new-cap : u64]) -> Unit
  #:inline never
  #:cold
  (let ([new-ctrl    (make-empty-ctrl new-cap)]
        [new-buckets (make-empty-buckets #:types (K V) new-cap)])
    (let-view #:mut ([old-b (field m buckets)])
      (let ([old-n (vec-len old-b)])
        (for-index ([_i old-n])
          (match (vec-pop! old-b)
            [(VecSome slot)
             (match slot
               [(SlotOccupied sh sk sv)
                (let ([dst (hashmap-find-empty-slot new-ctrl new-cap sh)])
                  (ctrl-set! new-ctrl new-cap dst (ctrl-h2 sh))
                  (vec-set! new-buckets dst (SlotOccupied sh sk sv))
                  (void))]
               [(SlotEmpty) (void)]
               [(SlotTombstone) (void)])]
            [(VecNone) (void)]))))
    (set-field! m ctrl new-ctrl)
    (set-field! m buckets new-buckets)
    (set-field! m tombstones 0)))

;; ============================================================================
;; Public Safe HashMap API
;; ============================================================================

;; Construct an empty `(HashMap K V)` without allocating.
(define-fn (hashmap-new #:forall (K V)) -> (HashMap K V)
  (HashMap (vec-new #:types (u8))
           (vec-new #:types ((MapSlot K V)))
           0
           0))

;; Construct an empty `(HashMap K V)` with pre-allocated bucket capacity (power of two >= 16 if > 0).
(define-fn (hashmap-with-cap #:forall (K V) [cap : u64]) -> (HashMap K V)
  (if (= cap 0)
      (HashMap (vec-new #:types (u8))
               (vec-new #:types ((MapSlot K V)))
               0
               0)
      (let ([p2 (next-pow2-cap cap)])
        (HashMap (make-empty-ctrl p2)
                 (make-empty-buckets #:types (K V) p2)
                 0
                 0))))

;; Return the number of live key-value entries.
(define-fn (hashmap-len #:forall (K V) [m : (Ref (HashMap K V))]) -> u64
  #:inline always
  (field m len))

;; Return the current bucket table capacity.
(define-fn (hashmap-cap #:forall (K V) [m : (Ref (HashMap K V))]) -> u64
  #:inline always
  (let-view ([b (field m buckets)])
    (vec-len b)))

;; Return `#t` iff the map contains 0 entries.
(define-fn (hashmap-is-empty #:forall (K V) [m : (Ref (HashMap K V))]) -> bool
  #:inline always
  (= (field m len) 0))

;; Remove all entries (dropping only occupied keys/values via SIMD ctrl scan, then
;; bulk-zeroing `ctrl` with `slice-fill!`) while preserving bucket capacity.
(define-fn (hashmap-clear! #:forall (K V) [m : (Mut (HashMap K V))]) -> Unit
  (let ([cap (hashmap-cap m)])
    (when (> cap 0)
      (when (> (field m len) 0)
        (let-view #:mut ([c (field m ctrl)]
                         [b (field m buckets)])
          (vec-with-mut-slice #:types (u8 Unit) c
            (lambda ([cs : (Mut (Slice u8 clen))] [clen : u64])
              (let ([v80 (simd-splat (Simd u8 16) #x80)])
                (loop ([base : u64 0]) #:invariant (<= base cap)
                  (when (< base cap)
                    (if (and (>= clen 16) (<= base (- clen 16)))
                        (let* ([grp (simd-load (Simd u8 16) cs base)]
                               [occ (simd-movemask (simd-ge grp v80))])
                          (loop ([bm : u64 occ]) #:invariant (< bm 65536)
                            (when (!= bm 0)
                              (let ([idx (+ base (ctz bm))])
                                (when (< idx cap)
                                  (vec-set! b idx (SlotEmpty #:types (K V)))
                                  (void)))
                              (recur (bitand bm (- bm 1)))))
                          (when (<= 16 (- cap base))
                            (recur (+! base 16))))
                        (begin
                          (vec-set! b base (SlotEmpty #:types (K V)))
                          (recur (+! base 1)))))))
              (slice-fill! cs 0 clen 0)))))
      (when (and (= (field m len) 0) (> (field m tombstones) 0))
        (let-view #:mut ([c (field m ctrl)])
          (vec-with-mut-slice #:types (u8 Unit) c
            (lambda ([cs : (Mut (Slice u8 clen))] [clen : u64])
              (slice-fill! cs 0 clen 0)))))))
  (set-field! m len 0)
  (set-field! m tombstones 0))

;; Single-probe insert or replace: inserts `(key, val)` into `m`, returning
;; `(MapSome old-val)` if `key` already existed (dropping the replaced key cleanly)
;; or `(MapNone)` if newly inserted.
;; Automatically grows/rehashes when `(len + tombstones) * 10 >= cap * 7`.
(define-fn (hashmap-insert-or-replace! #:forall (K V)
                                       [m : (Mut (HashMap K V))]
                                       [key : K]
                                       [val : V]
                                       [hash-fn : (Fn ([k : (Ref K)]) -> u64)]
                                       [eq-fn : (Fn ([a : (Ref K)] [b : (Ref K)]) -> bool)]) -> (MapOpt V)
  (let* ([cap0 (hashmap-cap m)]
         [used (+ (field m len) (field m tombstones))])
    (when (unlikely (or (= cap0 0) (>= (* used 10) (* cap0 7))))
      (let ([new-cap (cond
                       [(= cap0 0) 16]
                       [(>= (* (field m len) 10) (* cap0 5)) (* cap0 2)]
                       [else cap0])])
        (hashmap-rehash! m new-cap))))
  (let ([cap (hashmap-cap m)]
        [h   (hash-fn key)])
    (let ([pr (let-view ([c (field m ctrl)]
                         [b (field m buckets)])
                (hashmap-find-insert-slot c b h key eq-fn))])
      (let ([kind (field pr kind)]
            [idx  (field pr idx)])
        (cond
          [(= kind 1)
           (let ([old-opt (let-view #:mut ([b (field m buckets)])
                            (vec-replace! b idx (SlotOccupied h key val)))])
             (match old-opt
               [(VecSome old-slot)
                (match old-slot
                  [(SlotOccupied _oh _ok old-v) (MapSome old-v)]
                  [_ (MapNone)])]
               [(VecNone) (MapNone)]))]
          [(= kind 2)
           (let-view #:mut ([c (field m ctrl)]
                            [b (field m buckets)])
             (ctrl-set! c cap idx (ctrl-h2 h))
             (vec-set! b idx (SlotOccupied h key val)))
           (set-field! m len (+ (field m len) 1))
           (set-field! m tombstones (- (field m tombstones) 1))
           (MapNone)]
          [else
           (let-view #:mut ([c (field m ctrl)]
                            [b (field m buckets)])
             (ctrl-set! c cap idx (ctrl-h2 h))
             (vec-set! b idx (SlotOccupied h key val)))
           (set-field! m len (+ (field m len) 1))
           (MapNone)])))))

;; Insert `(key, val)` into `m`.
;; Returns `#t` if a new key was inserted, or `#f` if an existing key was updated
;; (dropping the replaced key and value cleanly).
;; Automatically grows/rehashes when `(len + tombstones) * 10 >= cap * 7`.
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
  (let-view ([c (field m ctrl)]
             [b (field m buckets)])
    (let ([cap (vec-len b)])
      (if (= cap 0)
          #f
          (let ([idx (hashmap-find-slot c b (hash-fn key) key eq-fn)])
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
    (let-view ([c (field m ctrl)]
               [b (field m buckets)])
      (let ([cap (vec-len b)])
        (if (= cap 0)
            (perform MapMissing)
            (let ([idx (hashmap-find-slot c b (hash-fn key) key eq-fn)])
              (vec-with-slice b
                (lambda ([s : (Ref (Slice (MapSlot K V) n))] [n : u64])
                  (if (< idx n)
                      (let-view ([slot (slice-at s idx)])
                        (match slot
                          [(SlotOccupied _h _k v) (on-found v)]
                          [_ (perform MapMissing)]))
                      (perform MapMissing))))))))
    [(MapMissing) default]))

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
      (let ([cap (vec-len b)])
        (if (= cap 0)
            (perform MapMissing)
            (let ([idx (let-view ([c (field m ctrl)])
                         (hashmap-find-slot c b (hash-fn key) key eq-fn))])
              (vec-with-mut-slice b
                (lambda ([s : (Mut (Slice (MapSlot K V) n))] [n : u64])
                  (if (< idx n)
                      (let-view #:mut ([slot (slice-at s idx)])
                        (match slot
                          [(SlotOccupied _h _k v) (on-found v)]
                          [_ (perform MapMissing)]))
                      (perform MapMissing))))))))
    [(MapMissing) default]))

;; Remove `key` from `m`, returning `(MapSome old-val)` if present (dropping the removed key)
;; or `(MapNone)` if absent.
(define-fn (hashmap-remove! #:forall (K V)
                            [m : (Mut (HashMap K V))]
                            [key : (Ref K)]
                            [hash-fn : (Fn ([k : (Ref K)]) -> u64)]
                            [eq-fn : (Fn ([a : (Ref K)] [b : (Ref K)]) -> bool)]) -> (MapOpt V)
  (let ([cap (hashmap-cap m)])
    (if (= cap 0)
        (MapNone)
        (let ([idx (let-view ([c (field m ctrl)]
                              [b (field m buckets)])
                     (hashmap-find-slot c b (hash-fn key) key eq-fn))])
          (if (< idx cap)
              (let ([old-opt (let-view #:mut ([c (field m ctrl)]
                                              [b (field m buckets)])
                               (ctrl-set! c cap idx 1)
                               (vec-replace! b idx (SlotTombstone #:types (K V))))])
                (match old-opt
                  [(VecSome old-slot)
                   (match old-slot
                     [(SlotOccupied _h _k old-v)
                      (set-field! m len (- (field m len) 1))
                      (set-field! m tombstones (+ (field m tombstones) 1))
                      (MapSome old-v)]
                     [_ (MapNone)])]
                  [(VecNone) (MapNone)]))
              (MapNone))))))

;; Invoke `(f k v)` on every live `(key, val)` pair in `m`, scanning compact `ctrl`
;; 16 bytes at a time via SIMD to skip empty/tombstone buckets in O(cap/16).
(define-fn (hashmap-for-each #:forall (K V)
                             [m : (Ref (HashMap K V))]
                             [f : (Fn ([k : (Ref K)] [v : (Ref V)]) -> Unit)]) -> Unit
  (when (> (field m len) 0)
    (let-view ([c (field m ctrl)]
               [b (field m buckets)])
      (vec-with-slice #:types (u8 Unit) c
        (lambda ([cs : (Ref (Slice u8 clen))] [clen : u64])
          (vec-with-slice #:types ((MapSlot K V) Unit) b
            (lambda ([bs : (Ref (Slice (MapSlot K V) n))] [n : u64])
              (let ([v80 (simd-splat (Simd u8 16) #x80)])
                (loop ([base : u64 0]) #:invariant (<= base n)
                  (when (< base n)
                    (if (and (>= clen 16) (<= base (- clen 16)))
                        (let* ([grp (simd-load (Simd u8 16) cs base)]
                               [occ (simd-movemask (simd-ge grp v80))])
                          (loop ([bm : u64 occ]) #:invariant (< bm 65536)
                            (when (!= bm 0)
                              (let* ([bit  (ctz bm)]
                                     [idx  (+ base bit)]
                                     [next (bitand bm (- bm 1))])
                                (when (!= next 0)
                                  (prefetch bs (+ base (ctz next))))
                                (when (< idx n)
                                  (let-view ([slot (slice-at bs idx)])
                                    (match slot
                                      [(SlotOccupied _h k v) (f k v)]
                                      [_ (void)])))
                                (recur next))))
                          (when (<= 16 (- n base))
                            (recur (+! base 16))))
                        (begin
                          (let-view ([slot (slice-at bs base)])
                            (match slot
                              [(SlotOccupied _h k v) (f k v)]
                              [_ (void)]))
                          (recur (+! base 1))))))))))))))
