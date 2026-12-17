#lang bedrock

;; Lock-free fixed-capacity hash table with linear probing. The table has at least
;; 2 * max_keys slots and a key reserves capacity (reserved < max) before it claims a slot,
;; so the table is never more than half full. Key 0 marks an empty slot, so the key 0 lives
;; in its own cell. `present` counts inserted keys and only grows; `reserved` also counts
;; inserts in flight.

(require bedrock/std/vec)

(define-struct Counter #:layout c
  [keys : (Vec AtomicU64)]
  [counts : (Vec AtomicU64)]
  [max : u64]
  [reserved : AtomicU64]
  [present : AtomicU64]
  [zero-present : AtomicU64]
  [zero-count : AtomicU64])

(define-fn (mix [x : u64]) -> u64
  (let* ([a (* (bitxor x (shr x 32)) #xD6E8FEB86659FD93)]
         [b (* (bitxor a (shr a 32)) #xD6E8FEB86659FD93)])
    (bitxor b (shr b 32))))

(define-fn (atomics [n : u64]) -> (Vec AtomicU64)
  (let ([v (vec-with-cap #:types (AtomicU64) n)])
    (for-index ([_i n]) (vec-push! v (atomic-u64-new 0)))
    v))

;; The smallest power of two >= 16 and >= 2 * max.
(define-fn (table-size [max : u64]) -> u64
  (loop ([cap : u64 16])
    (if (and (< (shr cap 1) max) (< cap #x10000000000))
        (recur (* cap 2))
        cap)))

(define-fn (slot-load [s : (Ref (Slice AtomicU64 m))] [m : u64] [i : u64]) -> u64
  #:requires (< i m)
  (let-view ([cell (slice-at s i)]) (atomic-load cell)))

(define-fn (slot-cas [s : (Ref (Slice AtomicU64 m))] [m : u64] [i : u64] [old : u64] [new : u64]) -> bool
  #:requires (< i m)
  (let-view ([cell (slice-at s i)]) (atomic-cas! cell old new)))

(define-fn (bump [s : (Ref (Slice AtomicU64 m))] [m : u64] [i : u64]) -> Unit
  (when (< i m)
    (let-view ([cell (slice-at s i)])
      (atomic-fetch-add! cell 1)
      (void))))

;; Reserves room for one new key. Fails only when max keys are actually present: while the
;; reservations are used up by inserts still in flight, it waits for them to land or be
;; given back, so a key is never dropped while the counter has room.
(define-fn (reserve [c : (Ref Counter)]) -> bool
  (let ([max (field c max)])
    (loop ([r : u64 (atomic-load (field c reserved))])
      (if (< r max)
          (if (atomic-cas! (field c reserved) r (+ r 1))
              #t
              (recur (atomic-load (field c reserved))))
          (if (>= (atomic-load (field c present)) max)
              #f
              (recur (atomic-load (field c reserved))))))))

(define-fn (unreserve [c : (Ref Counter)]) -> Unit
  (atomic-fetch-sub! (field c reserved) 1)
  (void))

(define-fn (inserted [c : (Ref Counter)]) -> Unit
  (atomic-fetch-add! (field c present) 1)
  (void))

;; Counts one occurrence of the key 0; returns #f if it was dropped.
(define-fn (add-zero [c : (Ref Counter)]) -> bool
  (let ([counted (cond
                   [(= (atomic-load (field c zero-present)) 1) #t]
                   [(reserve c)
                    (if (atomic-cas! (field c zero-present) 0 1) (inserted c) (unreserve c))
                    #t]
                   [else (= (atomic-load (field c zero-present)) 1)])])
    (when counted
      (atomic-fetch-add! (field c zero-count) 1)
      (void))
    counted))

;; Counts one occurrence of k != 0; returns #f if it was dropped.
(define-fn (add-key [c : (Ref Counter)] [ks : (Ref (Slice AtomicU64 m))] [m : u64]
                    [cs : (Ref (Slice AtomicU64 m2))] [m2 : u64] [k : u64]) -> bool
  #:requires (> m 0)
  (let* ([mask (- m 1)] [h (mix k)] [start (bitand h mask)])
    (loop ([i : u64 start]) #:invariant (< i m)
      (let ([cur (slot-load ks m i)])
        (cond
          [(= cur k) (bump cs m2 i) #t]
          [(and (= cur 0) (reserve c))
           (if (slot-cas ks m i 0 k)
               (begin (inserted c) (bump cs m2 i) #t)
               (begin
                 (unreserve c)
                 (if (= (slot-load ks m i) k)
                     (begin (bump cs m2 i) #t)
                     (recur (bitand (+ i 1) mask)))))]
          [(= cur 0)
           ;; full: the key may have landed in this slot a moment ago
           (let ([again (slot-load ks m i)])
             (cond
               [(= again 0) #f]
               [(= again k) (bump cs m2 i) #t]
               [else (recur (bitand (+ i 1) mask))]))]
          [else (recur (bitand (+ i 1) mask))])))))

;; The slot holding k (k != 0), or m if k is absent.
(define-fn (find [ks : (Ref (Slice AtomicU64 m))] [m : u64] [k : u64]) -> u64
  #:requires (> m 0)
  #:ensures (<= result m)
  (let* ([mask (- m 1)] [h (mix k)] [start (bitand h mask)])
    (loop ([i : u64 start]) #:invariant (< i m)
      (let ([cur (slot-load ks m i)])
        (cond
          [(= cur k) i]
          [(= cur 0) m]
          [else (recur (bitand (+ i 1) mask))])))))

(export-c (counter_new [max_keys : u64]) -> (Box Counter)
  (let ([cap (table-size max_keys)])
    (box-new (Counter (atomics cap) (atomics cap) max_keys
                      (atomic-u64-new 0) (atomic-u64-new 0) (atomic-u64-new 0) (atomic-u64-new 0)))))

(export-c (counter_add [c : (Ref Counter)] [keys : (Ref (Slice u64 n))] [n : u64]) -> u64
  (let-view ([kv (field c keys)] [cv (field c counts)])
    (vec-with-slice #:types (AtomicU64 u64) kv
      (lambda ([ks : (Ref (Slice AtomicU64 m))] [m : u64])
        (vec-with-slice #:types (AtomicU64 u64) cv
          (lambda ([cs : (Ref (Slice AtomicU64 m2))] [m2 : u64])
            (if (> m 0)
                (loop ([i : u64 0] [dropped : u64 0]) #:invariant (and (<= i n) (<= dropped i))
                  (if (< i n)
                      (let* ([k (slice-ref keys i)]
                             [ok (if (= k 0) (add-zero c) (add-key c ks m cs m2 k))])
                        (if ok (recur (+ i 1) dropped) (recur (+ i 1) (+ dropped 1))))
                      dropped))
                0)))))))

(export-c (counter_get [c : (Ref Counter)] [key : u64]) -> u64
  (if (= key 0)
      (atomic-load (field c zero-count))
      (let-view ([kv (field c keys)] [cv (field c counts)])
        (vec-with-slice #:types (AtomicU64 u64) kv
          (lambda ([ks : (Ref (Slice AtomicU64 m))] [m : u64])
            (vec-with-slice #:types (AtomicU64 u64) cv
              (lambda ([cs : (Ref (Slice AtomicU64 m2))] [m2 : u64])
                (if (> m 0)
                    (let ([idx (find ks m key)])
                      (if (< idx m2) (slot-load cs m2 idx) 0))
                    0))))))))

(export-c (counter_distinct [c : (Ref Counter)]) -> u64
  (atomic-load (field c present)))

(export-c (counter_free [c : (Box Counter)]) -> Unit
  (void))
