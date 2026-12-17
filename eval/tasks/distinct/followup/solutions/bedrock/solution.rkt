#lang bedrock

;; Open-addressing hash table from value to occurrence count (linear probing, load <= 1/2),
;; shared by count_distinct and mode_u64. Slot j occupies two words: the key at 2j and its
;; count at 2j+1. Key 0 marks an empty slot, so occurrences of 0 are counted separately.

(require bedrock/std/vec)

(define-struct Table #:layout c
  [slots : (Vec u64)]
  [used : u64]
  [zeros : u64])

;; Progress of one counting run: the next input index, keys and zeros so far.
(define-struct Run #:layout c
  [next : u64]
  [used : u64]
  [zeros : u64])

(define-fn (mix [x : u64]) -> u64
  (let* ([a (* (bitxor x (shr x 32)) #xD6E8FEB86659FD93)]
         [b (* (bitxor a (shr a 32)) #xD6E8FEB86659FD93)])
    (bitxor b (shr b 32))))

(define-fn (zeros [n : u64]) -> (Vec u64)
  (let ([v (vec-with-cap #:types (u64) n)])
    (for-index ([_i n]) (vec-push! v 0))
    v))

;; The slot holding v, or the empty slot where it belongs. The table is never full.
(define-fn (probe [s : (Ref (Slice u64 mm))] [mm : u64] [v : u64]) -> u64
  #:requires (>= mm 2)
  #:ensures (< result (shr mm 1))
  (let* ([m (shr mm 1)] [mask (- m 1)] [h (mix v)] [start (bitand h mask)])
    (loop ([j : u64 start]) #:invariant (< j m)
      (let ([k (slice-ref s (* j 2))])
        (if (or (= k v) (= k 0)) j (recur (bitand (+ j 1) mask)))))))

;; Counts vals[start..n) until done or until the table holds `limit` keys.
(define-fn (count-run [s : (Mut (Slice u64 mm))] [mm : u64]
                      [vals : (Ref (Slice u64 n))] [n : u64]
                      [start : u64] [used : u64] [zs : u64] [limit : u64]) -> Run
  #:requires (and (>= mm 2) (<= start n))
  (loop ([i : u64 start] [u : u64 used] [z : u64 zs]) #:invariant (<= i n)
    (if (and (< i n) (< u limit))
        (let ([v (slice-ref vals i)])
          (if (= v 0)
              (recur (+ i 1) u (+ z 1))
              (let* ([j (probe s mm v)] [k (slice-ref s (* j 2))])
                (if (= k 0)
                    (begin
                      (slice-set! s (* j 2) v)
                      (slice-set! s (+ (* j 2) 1) 1)
                      (recur (+ i 1) (+ u 1) z))
                    (begin
                      (slice-set! s (+ (* j 2) 1) (+ (slice-ref s (+ (* j 2) 1)) 1))
                      (recur (+ i 1) u z))))))
        (Run i u z))))

;; Moves every (key, count) of `old` into the empty table `s`; returns how many it moved.
(define-fn (rehash [old : (Ref (Slice u64 kk))] [kk : u64] [s : (Mut (Slice u64 mm))] [mm : u64]) -> u64
  #:requires (>= mm 2)
  (let ([k (shr kk 1)])
    (loop ([i : u64 0] [moved : u64 0]) #:invariant (<= i k)
      (if (< i k)
          (let ([key (slice-ref old (* i 2))] [count (slice-ref old (+ (* i 2) 1))])
            (if (= key 0)
                (recur (+ i 1) moved)
                (let ([j (probe s mm key)])
                  (slice-set! s (* j 2) key)
                  (slice-set! s (+ (* j 2) 1) count)
                  (recur (+ i 1) (+ moved 1)))))
          moved))))

(define-fn (grow! [t : (Mut Table)]) -> Unit
  (let* ([mm (* (vec-len (field t slots)) 2)]
         [fresh (zeros mm)])
    (let-view ([old (field t slots)])
      (vec-with-slice #:types (u64 u64) old
        (lambda ([os : (Ref (Slice u64 kk))] [kk : u64])
          (vec-with-mut-slice #:types (u64 u64) fresh
            (lambda ([s : (Mut (Slice u64 m2))] [m2 : u64])
              (if (>= m2 2) (rehash os kk s m2) 0))))))
    (set-field! t slots fresh)))

;; Builds the table of occurrence counts of vals[0..n).
(define-fn (count-all [vals : (Ref (Slice u64 n))] [n : u64]) -> Table
  (let ([t (Table (zeros 2048) 0 0)])
    (loop ([i : u64 0]) #:invariant (<= i n)
      (if (< i n)
          (let* ([used (field t used)]
                 [zs (field t zeros)]
                 [r (let-view #:mut ([s (field t slots)])
                      (vec-with-mut-slice #:types (u64 Run) s
                        (lambda ([sl : (Mut (Slice u64 mm))] [mm : u64])
                          (if (>= mm 2)
                              (count-run sl mm vals n i used zs (shr mm 2))
                              (Run n used zs)))))]
                 [next (field r next)])
            (set-field! t used (field r used))
            (set-field! t zeros (field r zeros))
            (when (< next n) (grow! t))
            (if (<= next n) (recur next) (recur n)))
          (void)))
    t))

;; The key with the highest count (smallest key on ties), starting from 0 with count z.
(define-fn (best-key [s : (Ref (Slice u64 mm))] [mm : u64] [z : u64]) -> u64
  (let ([m (shr mm 1)])
    (loop ([j : u64 0] [best : u64 0] [best-count : u64 z]) #:invariant (<= j m)
      (if (< j m)
          (let ([k (slice-ref s (* j 2))] [c (slice-ref s (+ (* j 2) 1))])
            (if (and (!= k 0) (or (> c best-count) (and (= c best-count) (< k best))))
                (recur (+ j 1) k c)
                (recur (+ j 1) best best-count)))
          best))))

(export-c (count_distinct [vals : (Ref (Slice u64 n))] [n : u64]) -> u64
  (let ([t (count-all vals n)])
    (+ (field t used) (if (> (field t zeros) 0) 1 0))))

(export-c (mode_u64 [vals : (Ref (Slice u64 n))] [n : u64]) -> u64
  (let* ([t (count-all vals n)] [z (field t zeros)])
    (let-view ([s (field t slots)])
      (vec-with-slice #:types (u64 u64) s
        (lambda ([sl : (Ref (Slice u64 mm))] [mm : u64]) (best-key sl mm z))))))
