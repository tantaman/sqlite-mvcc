#lang bedrock

;; Membership is three-valued. A NULL probe against an empty set is
;; false. A NULL on either side of a nonmatch gives UNKNOWN. Only the
;; non-NULL keys participate in lookups and index range planning.
(require bedrock/std/vec "../common/bytes.rkt" "../runtime/volcano-expr.rkt" "../runtime/sql-rows.rkt" "../runtime/sql-sets.rkt")

(provide SqlInSet sql-in-new sql-in-add! sql-in-test! sql-in-count
         SqlMembers sql-in-members
         SqlNumbers sql-numbers-new sql-numbers-add! sql-numbers-has? sql-numbers-has-int?
         sql-in-numbers! SqlProbes sql-probes-new sql-probes-add! sql-probes-import! sql-probes-finish!
         sql-probe-rowid sql-probe-bounds!)

(define-struct SqlInSet #:layout c
  [index : SqlRowSet] [left : u8] [right : u8] [has-null : bool])

(define-fn (sql-in-new [a : u8] [b : u8] [coll : u8] [hint : u64]) -> SqlInSet
  (SqlInSet (sql-rowset-one coll hint) (bv-comparison-affinity a b)
            (bv-comparison-affinity b a) #f))

(define-fn (sql-in-count [s : (Ref SqlInSet)]) -> u64
  (with-view ([idx s -> index]) (field idx count)))

(define-fn (sql-in-add! [s : (Mut SqlInSet)] [tag : i32] [i : i64] [f : f64]
                        [data : (Ref (Slice u8 n))] [n : u64]) -> Unit
  #:effects (SqlCollate)
  (if (= tag 5)
      (set-field! s has-null #t)
      (let ([aff (field s right)])
        (with-view #:mut ([idx s -> index])
          (sql-rowset-affinity-key! idx aff tag i f data n)
          (ignore (sql-rowset-finish! idx #t))))))

(define-fn (sql-in-test! [s : (Mut SqlInSet)] [negated : bool] [tag : i32] [i : i64] [f : f64]
                         [data : (Ref (Slice u8 n))] [n : u64]) -> i32
  #:effects (SqlCollate)
  (let ([missing (field s has-null)] [aff (field s left)])
    (when (= (sql-in-count s) 0) (return (if missing -1 (if negated 1 0))))
    (when (= tag 5) (return -1))
    (with-view #:mut ([idx s -> index])
      (sql-rowset-affinity-key! idx aff tag i f data n)
      (cond [(>= (sql-rowset-finish! idx #f) 0) (if negated 0 1)]
            [missing -1]
            [else (if negated 1 0)]))))

;; The members in comparison order, for a binary search. `left` converts a
;; probe the way the members were converted.
(define-struct SqlMembers #:layout c
  [keys : SqlKeys] [left : u8] [coll : u8] [has-null : bool])

(define-fn (sift-down! [xs : (Mut (Slice BvCell n))] [n : u64] [slab : (Ref Bytes)]
                       [root : u64] [end : u64] [coll : u8]) -> Unit
  (loop ([i : u64 root])
    (let ([l (+ (* i 2) 1)])
      (when (and (< i n) (< l end) (< l n))
        (let* ([r (+ l 1)]
               [big (if (and (< r end) (< r n)
                             (> (bv-cell-cmp (slice-ref xs r) (slice-ref xs l) coll slab slab slab slab) 0))
                        r l)])
          (when (and (< big n)
                     (> (bv-cell-cmp (slice-ref xs big) (slice-ref xs i) coll slab slab slab slab) 0))
            (let ([a (slice-ref xs i)])
              (slice-set! xs i (slice-ref xs big))
              (slice-set! xs big a))
            (recur big)))))))

;; The members are distinct, so the sort need not be stable.
(define-fn (sort-members! [xs : (Mut (Slice BvCell n))] [n : u64] [slab : (Ref Bytes)] [coll : u8]) -> Unit
  (for-index ([k (/ n 2)])
    (sift-down! xs n slab (- (- (/ n 2) 1) k) n coll))
  (for-index ([k n])
    (let ([end (- (- n 1) k)])
      (when (and (> end 0) (< end n) (> n 0))
        (let ([a (slice-ref xs 0)])
          (slice-set! xs 0 (slice-ref xs end))
          (slice-set! xs end a))
        (sift-down! xs n slab 0 end coll)))))

;; Copy a set out of the cache that owns it. Only built-in collations
;; have an order that the caller can search in.
(define-fn (sql-in-members [s : (Ref SqlInSet)]) -> SqlMembers
  (let ([keys (sql-keys-new (sql-in-count s))]
        [coll (with-view ([rules s -> index rules])
                (let-view ([(rs n) (vec-slice rules)])
                  (if (> n 0) (field (slice-ref rs 0) coll) (trunc u8 0))))])
    (with-view ([src s -> index values cells] [bytes s -> index values slab])
      (let-view ([(xs n) (vec-slice src)])
        (with-view #:mut ([cells keys -> cells] [slab keys -> slab])
          (bytes-append! slab bytes)
          (for-index ([i n]) (vec-push! cells (slice-ref xs i)))
          (let-view #:mut ([(ys m) (vec-mut-slice cells)])
            (sort-members! ys m slab coll)))))
    (SqlMembers keys (field s left) coll (field s has-null))))

;; The members a numeric column can equal. An INTEGER and a REAL of the same
;; value share one key. Numeric affinity was already applied to the members,
;; so any TEXT or BLOB left over only matters for whether the set is empty.
(define-struct SqlNumbers #:layout c
  [ints : SqlRowids] [reals : SqlRowids] [empty : bool] [has-null : bool])

(define-fn (sql-numbers-new) -> SqlNumbers
  (SqlNumbers (sql-rowids-new) (sql-rowids-new) #t #f))

(define-fn (sql-numbers-add! [s : (Mut SqlNumbers)] [tag : i32] [i : i64] [f : f64]) -> Unit
  (set-field! s empty #f)
  (cond
    [(or (= tag 5) (and (= tag 2) (f!= f f))) (set-field! s has-null #t)]
    [(or (= tag 1) (= tag 2))
     (let ([k (bv-exact-pk (BvCell tag 0 0 0 (bv-num-of tag i f) 0 0))])
       (if (field k ok)
           (with-view #:mut ([ints s -> ints]) (ignore (sql-rowids-insert! ints (field k val))))
           (with-view #:mut ([reals s -> reals])
             (ignore (sql-rowids-insert! reals (sext i64 (f64->bits f)))))))]
    [else (void)]))

(define-fn (sql-numbers-has? [s : (Ref SqlNumbers)] [v : BvCell]) -> bool #:inline always
  (let ([k (bv-exact-pk v)])
    (if (field k ok)
        (with-view ([ints s -> ints]) (sql-rowids-has? ints (field k val)))
        (with-view ([reals s -> reals]) (sql-rowids-has? reals (sext i64 (f64->bits (field v fval))))))))

(define-fn (sql-numbers-has-int? [s : (Ref SqlNumbers)] [v : i64]) -> bool #:inline always
  (with-view ([ints s -> ints]) (sql-rowids-has? ints v)))

(define-fn (sql-in-numbers! [s : (Ref SqlInSet)] [out : (Mut SqlNumbers)]) -> Unit
  (when (field s has-null) (sql-numbers-add! out 5 0 0.0))
  (with-view ([keys s -> index values cells])
    (let-view ([(xs n) (vec-slice keys)])
      (for-index ([i n])
        (let ([c (slice-ref xs i)])
          (sql-numbers-add! out (field c tag) (field c ival) (field c fval)))))))

;; Multi-seek plans own a bounded set of disjoint primary or secondary
;; probes. Both execution paths and conflict tracking read the same keys.
(define-struct SqlProbes #:layout c
  [keys : SqlKeys] [pk : bool] [coll : u8] [desc : bool])

(define-fn (sql-probes-new [pk : bool] [coll : u8] [desc : bool] [hint : u64]) -> SqlProbes
  (SqlProbes (sql-keys-new (min hint 256)) pk coll desc))

(define-fn (sql-probes-add! [p : (Mut SqlProbes)] [tag : i32] [i : i64] [f : f64]
                            [data : (Ref (Slice u8 n))] [n : u64] [aff : u8]) -> Unit
  (let ([pk (field p pk)] [c (BvCell tag 0 0 0 (bv-num-of tag i f) 0 n)])
    (with-view #:mut ([keys p -> keys])
      (cond
        [pk
         (let ([k (bv-value-to-exact-pk c 5 data n)])
           (when (field k ok)
             (sql-keys-push! keys 1 (field k val) 0.0 data n)))]
        [(and (= tag 3) (bv-aff-is-num? aff))
         (let ([v (bv-apply-numeric c aff data n)])
           (sql-keys-push! keys (field v tag) (field v ival) (field v fval) data n))]
        [(!= tag 5) (sql-keys-push! keys tag i f data n)]))))

(define-fn (sql-probes-import! [p : (Mut SqlProbes)] [s : (Ref SqlInSet)] [aff : u8]) -> Unit
  (with-view ([keys s -> index values cells] [slab s -> index values slab])
    (let-view ([(xs n) (vec-slice keys)])
      (bytes-with-slice #:types (Unit) slab
        (lambda ([data : (Ref (Slice u8 m))] [m : u64])
          (for-index ([i n])
            (let* ([c (slice-ref xs i)] [off (field c off)] [len (field c len)])
              (when (and (<= off m) (<= len (- m off)))
                (let-view ([value (sub-slice data off len)])
                  (sql-probes-add! p (field c tag) (field c ival) (field c fval) value len aff))))))))))

;; Preserve the first representative of each run. Sorting is always in SQL
;; comparison order. Only the serialized index bounds use descending order.
(define-fn (sort-probes! [xs : (Mut (Slice BvCell n))] [n : u64] [slab : (Ref Bytes)]
                         [rule : OrderRule]) -> u64
  #:effects (SqlCollate)
  (for-index ([i n])
    (let ([k (slice-ref xs i)])
      (loop ([j : u64 i]) #:invariant (<= j i)
        (if (and (> j 0) (> (sql-key-compare (slice-ref xs (- j 1)) slab k slab rule) 0))
            (begin
              (slice-set! xs j (slice-ref xs (- j 1)))
              (recur (-! j 1)))
            (slice-set! xs j k)))))
  (loop ([i : u64 0] [w : u64 0]) #:invariant (and (<= i n) (<= w i))
    (if (< i n)
        (let ([k (slice-ref xs i)])
          (if (and (> w 0) (= (sql-key-compare (slice-ref xs (- w 1)) slab k slab rule) 0))
              (recur (+! i 1) w)
              (begin (slice-set! xs w k) (recur (+! i 1) (+! w 1)))))
        w)))

(define-fn (sql-probes-finish! [p : (Mut SqlProbes)]) -> i32
  #:effects (SqlCollate)
  (let ([rule (OrderRule #f 0 (field p coll))])
    (with-view #:mut ([values p -> keys])
      (with-view #:mut ([keys values -> cells] [slab values -> slab])
        (if (> (vec-len keys) 256)
            -1
            (let ([count (let-view ([(xs n) (vec-mut-slice keys)])
                           (sort-probes! xs n slab rule))])
              (vec-truncate! keys count)
              (trunc i32 count)))))))

(define-fn (sql-probe-rowid [p : (Ref SqlProbes)] [pos : u64] [out : (Mut i64)]) -> bool
  (with-view ([keys p -> keys cells])
    (let-view ([(xs n) (vec-slice keys)])
      (and (field p pk) (< pos n)
           (begin (mut-set! out (field (slice-ref xs pos) ival)) #t)))))

;; A single owned byte string encodes both ends. The lower bound is a
;; prefix of the upper bound, whose last nine bytes are all FF.
(define-fn (sql-probe-bounds! [p : (Ref SqlProbes)] [pos : u64] [out : (Mut Bytes)]) -> u64
  (with-view ([keys p -> keys cells] [slab p -> keys slab])
    (let-view ([(xs n) (vec-slice keys)])
      (if (and (not (field p pk)) (< pos n))
          (begin
            (bytes-clear! out)
            (bv-key-encode-cell! out (slice-ref xs pos) (field p coll) (field p desc)
                                 slab slab slab slab)
            (let ([lo (bytes-len out)])
              (bv-key-append-ff9! out)
              lo))
          0))))
