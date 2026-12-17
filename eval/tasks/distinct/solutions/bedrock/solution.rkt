#lang bedrock

;; Counts distinct values with an open-addressing hash set (linear probing, load <= 1/2).
;; Key 0 marks an empty slot, so the value 0 is tracked separately.

(require bedrock/std/vec)

(define-struct Set #:layout c
  [keys : (Vec u64)]
  [used : u64])

;; Progress of one insertion run: the next input index and the new number of keys.
(define-struct Run #:layout c
  [next : u64]
  [used : u64]
  [zero : bool])

(define-fn (mix [x : u64]) -> u64
  (let* ([a (* (bitxor x (shr x 32)) #xD6E8FEB86659FD93)]
         [b (* (bitxor a (shr a 32)) #xD6E8FEB86659FD93)])
    (bitxor b (shr b 32))))

(define-fn (zeros [n : u64]) -> (Vec u64)
  (let ([v (vec-with-cap #:types (u64) n)])
    (for-index ([_i n]) (vec-push! v 0))
    v))

;; The slot holding v, or the empty slot where it belongs. The table is never full.
(define-fn (probe [s : (Ref (Slice u64 m))] [m : u64] [v : u64]) -> u64
  #:requires (> m 0)
  #:ensures (< result m)
  (let* ([mask (- m 1)] [h (mix v)] [start (bitand h mask)])
    (loop ([idx : u64 start]) #:invariant (< idx m)
      (let ([k (slice-ref s idx)])
        (if (or (= k v) (= k 0)) idx (recur (bitand (+ idx 1) mask)))))))

;; Inserts vals[start..n) until done or until the table holds `limit` keys.
(define-fn (insert-run [s : (Mut (Slice u64 m))] [m : u64]
                       [vals : (Ref (Slice u64 n))] [n : u64]
                       [start : u64] [used : u64] [limit : u64] [zero : bool]) -> Run
  #:requires (and (> m 0) (<= start n))
  (loop ([i : u64 start] [u : u64 used] [z : bool zero]) #:invariant (<= i n)
    (if (and (< i n) (< u limit))
        (let ([v (slice-ref vals i)])
          (if (= v 0)
              (recur (+ i 1) u #t)
              (let ([idx (probe s m v)])
                (if (= (slice-ref s idx) 0)
                    (begin (slice-set! s idx v) (recur (+ i 1) (+ u 1) z))
                    (recur (+ i 1) u z)))))
        (Run i u z))))

;; Moves every key of `old` into the empty table `s`; returns how many it moved.
(define-fn (rehash [old : (Ref (Slice u64 k))] [k : u64] [s : (Mut (Slice u64 m))] [m : u64]) -> u64
  #:requires (> m 0)
  (loop ([i : u64 0] [moved : u64 0]) #:invariant (<= i k)
    (if (< i k)
        (let ([v (slice-ref old i)])
          (if (= v 0)
              (recur (+ i 1) moved)
              (let ([idx (probe s m v)])
                (slice-set! s idx v)
                (recur (+ i 1) (+ moved 1)))))
        moved)))

(define-fn (grow! [t : (Mut Set)]) -> Unit
  (let* ([m (* (vec-len (field t keys)) 2)]
         [fresh (zeros m)])
    (let-view ([old (field t keys)])
      (vec-with-slice #:types (u64 u64) old
        (lambda ([os : (Ref (Slice u64 k))] [k : u64])
          (vec-with-mut-slice #:types (u64 u64) fresh
            (lambda ([s : (Mut (Slice u64 m2))] [m2 : u64])
              (if (> m2 0) (rehash os k s m2) 0))))))
    (set-field! t keys fresh)))

(export-c (count_distinct [vals : (Ref (Slice u64 n))] [n : u64]) -> u64
  (let ([t (Set (zeros 1024) 0)])
    (loop ([i : u64 0] [zero : bool #f]) #:invariant (<= i n)
      (if (< i n)
          (let* ([used (field t used)]
                 [r (let-view #:mut ([keys (field t keys)])
                      (vec-with-mut-slice #:types (u64 Run) keys
                        (lambda ([s : (Mut (Slice u64 m))] [m : u64])
                          (if (> m 0)
                              (insert-run s m vals n i used (shr m 1) zero)
                              (Run n used zero)))))]
                 [next (field r next)])
            (set-field! t used (field r used))
            (when (< next n) (grow! t))
            (if (<= next n) (recur next (field r zero)) (recur n (field r zero))))
          (+ (field t used) (if zero 1 0))))))
