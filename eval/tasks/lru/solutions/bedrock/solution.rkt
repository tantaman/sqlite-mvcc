#lang bedrock

;; Entries are node ids. Per-node data lives in parallel vectors (key, prev, next, value);
;; the nodes are linked into a doubly linked recency list (head = most recent) and found
;; through a HashMap from key to node id. Each value is an owned (Vec u8): replacing or
;; clearing it frees the old bytes, and freeing the cache drops everything it owns.
;; Freed node ids are reused through a free list.

(require bedrock/std/vec bedrock/std/hashmap)

(define-struct Lru #:layout c
  [capacity : u64]
  [bytes : u64]
  [index : (HashMap u64 u64)]
  [keys : (Vec u64)]
  [prev : (Vec u64)]
  [next : (Vec u64)]
  [vals : (Vec (Vec u8))]
  [free : (Vec u64)]
  [head : u64]
  [tail : u64])

(define-fn (nil) -> u64 #xFFFFFFFFFFFFFFFF)

(define-fn (min-u64 [a : u64] [b : u64]) -> u64
  #:ensures (and (<= result a) (<= result b))
  (if (< a b) a b))

(define-fn (mix [x : u64]) -> u64
  (let* ([a (* (bitxor x (shr x 32)) #xD6E8FEB86659FD93)]
         [b (* (bitxor a (shr a 32)) #xD6E8FEB86659FD93)])
    (bitxor b (shr b 32))))

(define-fn (key-hash [k : (Ref u64)]) -> u64 (mix (deref k)))
(define-fn (key-eq [a : (Ref u64)] [b : (Ref u64)]) -> bool (= (deref a) (deref b)))

;; ---- small vector helpers -------------------------------------------------------------

(define-fn (vget [v : (Ref (Vec u64))] [i : u64]) -> u64
  (vec-with-slice #:types (u64 u64) v
    (lambda ([s : (Ref (Slice u64 n))] [n : u64])
      (if (< i n) (slice-ref s i) (nil)))))

(define-fn (vset! [v : (Mut (Vec u64))] [i : u64] [x : u64]) -> Unit
  (let ([_ok (vec-set! v i x)]) (void)))

(define-fn (copy-bytes [val : (Ref (Slice u8 len))] [len : u64]) -> (Vec u8)
  (let ([v (vec-with-cap #:types (u8) len)])
    (for-index ([i len]) (vec-push! v (slice-ref val i)))
    v))

;; ---- recency list ---------------------------------------------------------------------

(define-fn (prev-of [c : (Mut Lru)] [i : u64]) -> u64 (let-view ([v (field c prev)]) (vget v i)))
(define-fn (next-of [c : (Mut Lru)] [i : u64]) -> u64 (let-view ([v (field c next)]) (vget v i)))
(define-fn (set-prev! [c : (Mut Lru)] [i : u64] [x : u64]) -> Unit (let-view #:mut ([v (field c prev)]) (vset! v i x)))
(define-fn (set-next! [c : (Mut Lru)] [i : u64] [x : u64]) -> Unit (let-view #:mut ([v (field c next)]) (vset! v i x)))

(define-fn (unlink! [c : (Mut Lru)] [i : u64]) -> Unit
  (let ([p (prev-of c i)] [n (next-of c i)])
    (if (= p (nil)) (set-field! c head n) (set-next! c p n))
    (if (= n (nil)) (set-field! c tail p) (set-prev! c n p))))

(define-fn (push-front! [c : (Mut Lru)] [i : u64]) -> Unit
  (let ([h (field c head)])
    (set-prev! c i (nil))
    (set-next! c i h)
    (if (= h (nil)) (set-field! c tail i) (set-prev! c h i))
    (set-field! c head i)))

;; ---- values and the index ---------------------------------------------------------------

(define-fn (val-len [c : (Mut Lru)] [i : u64]) -> u64
  (let-view ([vs (field c vals)])
    (vec-with-ref #:types ((Vec u8) u64) vs i (lambda ([e : (Ref (Vec u8))]) (vec-len e)) 0)))

(define-fn (lookup [c : (Mut Lru)] [key : u64]) -> u64
  (let-view ([m (field c index)])
    (hashmap-with-ref m key
      (lambda ([k : (Ref u64)]) (key-hash k)) (lambda ([a : (Ref u64)] [b : (Ref u64)]) (key-eq a b)) (lambda ([v : (Ref u64)]) (deref v)) (nil))))

;; Unlinks node i, removes its key, frees its value and puts the id on the free list.
(define-fn (drop-node! [c : (Mut Lru)] [i : u64]) -> Unit
  (unlink! c i)
  (let ([key (let-view ([ks (field c keys)]) (vget ks i))]
        [len (val-len c i)])
    (let-view #:mut ([m (field c index)])
      (let ([_rem (hashmap-remove! m key
      (lambda ([k : (Ref u64)]) (key-hash k)) (lambda ([a : (Ref u64)] [b : (Ref u64)]) (key-eq a b)))]) (void)))
    (let-view #:mut ([vs (field c vals)])
      (let ([_ok (vec-set! vs i (vec-new #:types (u8)))]) (void)))
    (set-field! c bytes (- (field c bytes) (min-u64 len (field c bytes))))
    (let-view #:mut ([fl (field c free)]) (vec-push! fl i))))

;; A node id for a new entry: a recycled one, or a fresh one at the end of the vectors.
(define-fn (alloc-node! [c : (Mut Lru)] [key : u64] [val : (Vec u8)]) -> u64
  (let ([reuse (let-view #:mut ([fl (field c free)])
                 (match (vec-pop! fl)
                   [(VecSome id) id]
                   [(VecNone) (nil)]))])
    (if (= reuse (nil))
        (let ([id (let-view ([ks (field c keys)]) (vec-len ks))])
          (let-view #:mut ([ks (field c keys)]) (vec-push! ks key))
          (let-view #:mut ([ps (field c prev)]) (vec-push! ps (nil)))
          (let-view #:mut ([ns (field c next)]) (vec-push! ns (nil)))
          (let-view #:mut ([vs (field c vals)]) (vec-push! vs val))
          id)
        (begin
          (let-view #:mut ([ks (field c keys)]) (vset! ks reuse key))
          (let-view #:mut ([vs (field c vals)]) (let ([_ok (vec-set! vs reuse val)]) (void)))
          reuse))))

(define-fn (evict! [c : (Mut Lru)]) -> i64
  (loop ([evicted : i64 0])
    (let ([t (field c tail)])
      (if (and (> (field c bytes) (field c capacity)) (!= t (nil)) (< evicted #x7FFFFFFFFFFFFFFF))
          (begin (drop-node! c t) (recur (+ evicted 1)))
          evicted))))

;; ---- API ----------------------------------------------------------------------------------

(export-c (lru_new [capacity : u64]) -> (Box Lru)
  (box-new (Lru capacity 0 (hashmap-new #:types (u64 u64))
                (vec-new #:types (u64)) (vec-new #:types (u64)) (vec-new #:types (u64))
                (vec-new #:types ((Vec u8))) (vec-new #:types (u64)) (nil) (nil))))

(export-c (lru_put [c : (Mut Lru)] [key : u64] [val : (Ref (Slice u8 len))] [len : u64]) -> i64
  (if (> len (field c capacity))
      -1
      (let ([copy (copy-bytes val len)]
            [id (lookup c key)])
        (if (= id (nil))
            (let ([fresh (alloc-node! c key copy)])
              (let-view #:mut ([m (field c index)])
                (let ([_ins (hashmap-insert! m key fresh
      (lambda ([k : (Ref u64)]) (key-hash k)) (lambda ([a : (Ref u64)] [b : (Ref u64)]) (key-eq a b)))]) (void)))
              (push-front! c fresh))
            (let ([old (val-len c id)])
              (let-view #:mut ([vs (field c vals)]) (let ([_ok (vec-set! vs id copy)]) (void)))
              (set-field! c bytes (- (field c bytes) (min-u64 old (field c bytes))))
              (unlink! c id)
              (push-front! c id)))
        (set-field! c bytes (+ (field c bytes) len))
        (evict! c))))

(export-c (lru_get [c : (Mut Lru)] [key : u64] [out : (Mut (Slice u8 cap))] [cap : u64]) -> i64
  (let ([id (lookup c key)])
    (if (= id (nil))
        -1
        (let ([len (let-view ([vs (field c vals)])
                     (vec-with-ref #:types ((Vec u8) u64) vs id
                       (lambda ([e : (Ref (Vec u8))])
                         (vec-with-slice #:types (u8 u64) e
                           (lambda ([s : (Ref (Slice u8 n))] [n : u64])
                             (let ([k (min-u64 n cap)])
                               (for-index ([j k])
                                 (slice-set! out j (slice-ref s j))))
                             n)))
                       0))])
          (when (!= (field c head) id)
            (unlink! c id)
            (push-front! c id))
          (if (< len #x8000000000000000) (zext i64 len) -1)))))

(export-c (lru_remove [c : (Mut Lru)] [key : u64]) -> bool
  (let ([id (lookup c key)])
    (if (= id (nil))
        #f
        (begin (drop-node! c id) #t))))

(export-c (lru_count [c : (Ref Lru)]) -> u64
  (let-view ([m (field c index)]) (hashmap-len m)))

(export-c (lru_bytes [c : (Ref Lru)]) -> u64
  (field c bytes))

(export-c (lru_free [c : (Box Lru)]) -> Unit
  (void))
