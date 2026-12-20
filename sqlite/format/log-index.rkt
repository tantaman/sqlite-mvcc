#lang bedrock

;; An open-addressed directory over an append-only transaction log. The log
;; owns all keys. A matching hash is only a candidate, checked against the
;; original entry by the caller. Zero denotes an unused slot, so every hash
;; (including zero) is usable. The log is private to one transaction.

(require bedrock/std/vec)
(provide LogIndex log-index-new log-index-find log-index-set! log-index-undo!)

(define-struct LogSlot #:layout c
  [hash : u64]
  [pos  : u64])  ; log position + 1

(define-struct LogIndex #:layout c
  [slots : (Vec LogSlot)]
  [count : u64])

(define-fn (log-index-new) -> LogIndex
  (LogIndex (vec-new #:types (LogSlot)) 0))

;; The capacity is a power of two, and growth leaves at least one hole.
(define-fn (bucket [h : u64] [n : u64]) -> u64
  #:inline always
  #:requires (> n 0)
  #:ensures (< result n)
  (bitand h (- n 1)))

(define-fn (probe [s : (Ref (Slice LogSlot n))] [n : u64] [h : u64]
                  [matches : (Fn ([i : u64]) -> bool)]) -> u64
  #:inline always
  #:requires (> n 0)
  #:ensures (< result n)
  (let ([start (bucket h n)])
    (loop ([i : u64 start]) #:invariant (< i n)
      (let ([slot (slice-ref s i)])
        (if (or (= (field slot pos) 0)
                (and (= (field slot hash) h) (matches (- (field slot pos) 1))))
            i
            (let ([next (bucket (+! i 1) n)]) (recur next)))))))

(define-fn (log-index-find [m : (Ref LogIndex)] [h : u64]
                           [matches : (Fn ([i : u64]) -> bool)]) -> i64
  (let-view ([slots (field m slots)])
    (vec-with-slice slots
      (lambda ([s : (Ref (Slice LogSlot n))] [n : u64])
        (if (= n 0)
            -1
            (let* ([i (probe s n h matches)] [slot (slice-ref s i)])
              (zext i64 (- (field slot pos) 1))))))))

(define-fn (grow! [m : (Mut LogIndex)]) -> Unit
  #:inline never
  (let* ([old (let-view ([v (field m slots)]) (vec-len v))]
         [cap (if (= old 0) 16 (* 2 old))]
         [v (vec-with-cap #:types (LogSlot) cap)])
    (for-index ([_i cap]) (vec-push! v (LogSlot 0 0)))
    (unless (= old 0)
      (let-view ([slots (field m slots)])
        (vec-with-slice #:types (LogSlot Unit) slots
          (lambda ([s : (Ref (Slice LogSlot len))] [len : u64])
            (vec-with-mut-slice #:types (LogSlot Unit) v
              (lambda ([dst : (Mut (Slice LogSlot n))] [n : u64])
                (when (> n 0)
                  (for-index ([i len])
                    (let ([slot (slice-ref s i)])
                      (when (!= (field slot pos) 0)
                        (let ([idx (probe dst n (field slot hash) (lambda ([_p : u64]) #f))])
                          (slice-set! dst idx slot))))))))))))
    (set-field! m slots v)))

;; Returns the prior position, or -1 on a new insertion. A read set keeps
;; its first entry; a write set moves the pointer and logs the old position.
(define-fn (log-index-set! [m : (Mut LogIndex)] [h : u64] [pos : u64] [replace : bool]
                           [matches : (Fn ([i : u64]) -> bool)]) -> i64
  (let ([cap (let-view ([v (field m slots)]) (vec-len v))])
    (when (unlikely (>= (* (field m count) 3) (* cap 2)))
      (grow! m)))
  (let ([prev : i64
         (let-view #:mut ([slots (field m slots)])
           (vec-with-mut-slice #:types (LogSlot i64) slots
             (lambda ([s : (Mut (Slice LogSlot n))] [n : u64])
               (if (= n 0)
                   -1
                   (let* ([i (probe s n h matches)]
                          [old (field (slice-ref s i) pos)])
                     (when (or replace (= old 0))
                       (slice-set! s i (LogSlot h (+ pos 1))))
                     (zext i64 (- old 1)))))))])
    (when (< prev 0) (set-field! m count (+ (field m count) 1)))
    prev))

;; Restore a shadowed entry, or erase the slot by shifting later entries
;; backwards when their probe sequence crosses the hole. This works after
;; growth has changed the slot order, without tombstones or rebuilding.
(define-fn (log-index-undo! [m : (Mut LogIndex)] [h : u64] [pos : u64] [prev : i64]) -> Unit
  (let-view #:mut ([slots (field m slots)])
    (vec-with-mut-slice #:types (LogSlot Unit) slots
      (lambda ([s : (Mut (Slice LogSlot n))] [n : u64])
        (when (> n 0)
          (let* ([i (probe s n h (lambda ([p : u64]) (= p pos)))]
                 [next (bucket (+! i 1) n)])
            (if (>= prev 0)
                (slice-set! s i (LogSlot h (+ (zext u64 prev) 1)))
                (loop ([hole : u64 i] [j : u64 next])
                  #:invariant (and (< hole n) (< j n))
                  (let ([slot (slice-ref s j)])
                    (if (= (field slot pos) 0)
                        (slice-set! s hole (LogSlot 0 0))
                        (let* ([next-j (bucket (+! j 1) n)]
                               [hash (field slot hash)]
                               [crosses (< (bucket (- hole hash) n) (bucket (- j hash) n))])
                          (if crosses
                              (begin (slice-set! s hole slot) (recur j next-j))
                              (recur hole next-j))))))))))))
  (when (< prev 0) (set-field! m count (- (field m count) 1))))
