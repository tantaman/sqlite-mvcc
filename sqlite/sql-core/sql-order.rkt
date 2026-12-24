#lang bedrock

;; ORDER BY, GROUP BY and window partitions use the same stable permutation.
;; Store values by offset so growing the byte slab cannot invalidate earlier
;; keys. The only external comparison is a connection's custom text collation.
(require bedrock/std/vec "../common/bytes.rkt" "../runtime/volcano-expr.rkt" "sql-window.rkt" "../runtime/sql-rows.rkt"
         (only-in "../storage/time-slice.rkt" time-slice-check! time-slice-check-nth! time-slice-tick!))

(provide SqlOrder SqlCheckInterrupt sql-order-new sql-order-rule! sql-order-key! sql-order-key-sub! sql-order!
         sql-order-output! sql-order-input! sql-order-column sql-order-coll
         sql-order-keep! sql-order-trim!
         OrderBinding SqlOrderCompare sql-order-moves-by sql-order-row-width
         SqlOrderMoves SqlRowSwap sql-order-moves sql-order-source sql-order-next!
         sql-window-order! sql-order-project!)

(define-effect (SqlCheckInterrupt) -> bool #:call)

(define-struct OrderBinding #:layout c [output : i32] [input : i32])

(define-struct SqlOrder #:layout c
  [bindings : (Vec OrderBinding)]
  [rules : (Vec OrderRule)]
  [values : SqlKeys] [row-width : u64])

(define-fn (sql-order-new [rows : u64] [cols : u64]) -> SqlOrder
  ;; Cap the initial reservation. Only appended values determine the shape.
  (SqlOrder (vec-new #:types (OrderBinding))
            (vec-with-cap #:types (OrderRule) (min cols 64))
            (sql-keys-new (*! (min rows 131072) (min cols 64))) 0))

(define-fn (sql-order-rule! [s : (Mut SqlOrder)] [desc : bool] [nulls : i32] [coll : u8]) -> Unit
  ;; All positional keys with built-in collations can compare the
  ;; materialized rows directly. Remember the minimum input width.
  (let* ([i (with-view ([rules s -> rules]) (vec-len rules))]
         [col (sql-order-column s i #f)] [width (field s row-width)])
    (set-field! s row-width
      (if (and (>= col 0) (<= coll 2) (or (= i 0) (> width 0)))
          (max width (+ (zext u64 col) 1))
          0)))
  (with-view #:mut ([rules s -> rules])
    (vec-push! rules (OrderRule desc nulls coll))))

(define-fn (sql-order-row-width [s : (Ref SqlOrder)]) -> u64
  (field s row-width))

(define-fn (sql-order-key-sub! [s : (Mut SqlOrder)] [tag : i32] [subtype : u8]
                               [i : i64] [f : f64]
                               [data : (Ref (Slice u8 n))] [n : u64]) -> Unit
  (set-field! s row-width 0)
  (with-view #:mut ([values s -> values])
    (sql-keys-push-sub! values tag subtype i f data n)))

(define-fn (sql-order-key! [s : (Mut SqlOrder)] [tag : i32] [i : i64] [f : f64]
                           [data : (Ref (Slice u8 n))] [n : u64]) -> Unit
  (sql-order-key-sub! s tag 0 i f data n))

;; ORDER BY can name a projected column by position, an input column
;; evaluated before a limited projection, or a general SQL expression.
;; Store the two column numbers separately so a failed early sort leaves
;; projection semantics intact.
(define-fn (sql-order-output! [s : (Mut SqlOrder)] [ordinal : i64] [cols : i32]) -> i32
  (let ([i (if (and (>= ordinal 1) (<= ordinal (sext i64 cols)))
               (trunc i32 (- ordinal 1)) -1)])
    (with-view #:mut ([bindings s -> bindings]) (vec-push! bindings (OrderBinding i -1)))
    i))

(define-fn (sql-order-input! [s : (Mut SqlOrder)] [key : u64] [column : i32] [cols : i32]) -> bool
  (when (or (< column 0) (>= column cols)) (return #f))
  (with-view #:mut ([bindings s -> bindings])
    (let-view ([(xs n) (vec-mut-slice bindings)])
      (and (< key n)
           (let-view #:mut ([binding (slice-at xs key)])
             (set-field! binding input column)
             #t)))))

(define-fn (sql-order-column [s : (Ref SqlOrder)] [key : u64] [early : bool]) -> i32
  (with-view ([bindings s -> bindings])
    (let-view ([(xs n) (vec-slice bindings)])
      (if (< key n)
          (let ([binding (slice-ref xs key)])
            (if early (field binding input) (field binding output)))
          -1))))

(define-fn (sql-order-coll [s : (Ref SqlOrder)] [key : u64]) -> u8
  (with-view ([rules s -> rules])
    (let-view ([(xs n) (vec-slice rules)])
      (if (< key n) (field (slice-ref xs key) coll) 0))))

;; DISTINCT compacts the result in input order. Copy the corresponding
;; keys toward the beginning without changing their offsets into the slab.
(define-fn (sql-order-keep! [s : (Mut SqlOrder)] [src : u64] [dst : u64]) -> bool
  (let ([width (with-view ([rules s -> rules]) (vec-len rules))])
    (with-view #:mut ([keys s -> values cells])
      (let-view ([(xs n) (vec-mut-slice keys)])
        (and (> width 0) (<= dst src) (< src (/ n width))
             (loop ([i : u64 0])
               (if (< i width)
                   (let ([a (+ (* src width) i)] [b (+ (* dst width) i)])
                     (and (< a n) (< b n)
                          (begin
                            (slice-set! xs b (slice-ref xs a))
                            (recur (+ i 1)))))
                   #t)))))))

(define-fn (sql-order-trim! [s : (Mut SqlOrder)] [rows : u64]) -> bool
  (let ([width (with-view ([rules s -> rules]) (vec-len rules))])
    (with-view #:mut ([keys s -> values cells])
      (let ([n (vec-len keys)])
        (and (> width 0) (= (rem n width) 0) (<= rows (/ n width))
             (begin (vec-truncate! keys (* rows width)) #t))))))

(define-fn (run-end [start : u64] [width : u64] [n : u64]) -> u64 #:inline always
  #:requires (<= start n)
  #:ensures (<= result n)
  (+! start (min width (- n start))))

;; Taking the left run on equality keeps ties in input order.
;; Both packed sort keys and checked result rows use this stable merge.
(define-effect (SqlOrderCompare [i : u64] [j : u64]) -> i32 #:call)

(define-fn (merge-runs! [src : (Ref (Slice u64 n))] [dst : (Mut (Slice u64 n))]
                        [n : u64] [width : u64]) -> bool
  #:effects (SqlOrderCompare SqlCheckInterrupt)
  (loop ([lo : u64 0]) #:invariant (<= lo n)
    (if (< lo n)
        (let* ([mid (run-end lo width n)]
               [hi (run-end mid width n)]
               [ok (loop ([i : u64 lo] [j : u64 mid] [k : u64 lo])
                     (if (< k hi)
                         (begin
                           (when (= (bitand k 255) 0)
                             (time-slice-check!)
                             (when (perform SqlCheckInterrupt) (return #f)))
                           (cond
                             [(and (< i mid)
                                   (or (>= j hi)
                                       (<= (perform SqlOrderCompare (slice-ref src i) (slice-ref src j)) 0)))
                              (slice-set! dst k (slice-ref src i))
                              (recur (+! i 1) j (+! k 1))]
                             [(< j hi)
                              (slice-set! dst k (slice-ref src j))
                              (recur i (+! j 1) (+! k 1))]
                             [else #t]))
                         #t))])
          (if ok (recur hi) #f))
        #t)))

(define-fn (permutation! [rules : (Ref (Slice OrderRule cols))] [cols : u64]
                         [keys : (Ref (Slice BvCell len))] [len : u64] [slab : (Ref Bytes)]
                         [out : (Mut (Slice u64 n))] [n : u64]) -> bool
  #:effects (SqlCollate SqlCheckInterrupt)
  (when (or (= cols 0) (!= (rem len cols) 0) (!= (/ len cols) n)) (return #f))
  (handle (sort-indices! out n)
    [(SqlOrderCompare i j) (sql-row-compare rules cols keys len slab i j 0 cols)]))

(define-fn (sort-indices! [out : (Mut (Slice u64 n))] [n : u64]) -> bool
  #:effects (SqlOrderCompare SqlCheckInterrupt)
  (for-index ([i n]) (slice-set! out i i))
  (var [ok : bool #t])
  (when (> n 1)
    (with-arena (arena)
      (let ([buf (arena-alloc-slice arena n (zext u64 0))])
        (let-view #:mut ([tmp (in-deref buf)])
          (loop ([width : u64 1] [flip : bool #f]) #:invariant (<= width n)
            (if (< width n)
                (let ([step-ok (if flip
                                   (merge-runs! tmp out n width)
                                   (merge-runs! out tmp n width))])
                  (if step-ok
                      (recur (run-end width width n) (not flip))
                      (set! ok #f)))
                (when flip (slice-copy! out 0 tmp 0 n))))))))
  ok)

(define-fn (sql-order! [s : (Ref SqlOrder)] [out : (Mut (Slice u64 n))] [n : u64]) -> bool
  #:effects (SqlCollate SqlCheckInterrupt)
  (with-view ([rs s -> rules] [ks s -> values cells] [slab s -> values slab])
    (let-view ([(rules cols) (vec-slice rs)] [(keys len) (vec-slice ks)])
      (permutation! rules cols keys len slab out n))))

;; Sorting materialized results moves whole rows within the checked owner.
;; Walk each cycle of the stable permutation exactly once. Its final
;; edge points back to the first destination and requires no swap.
(define-struct SqlOrderMoves #:layout c
  [positions : (Vec u64)] [first : u64] [current : u64] [valid : bool])
(define-struct SqlRowSwap #:layout c [a : u64] [b : u64])

(define-fn (sql-order-moves [s : (Ref SqlOrder)] [rows : u64]) -> SqlOrderMoves
  #:effects (SqlCollate SqlCheckInterrupt)
  (with-view ([rs s -> rules] [ks s -> values cells] [slab s -> values slab])
    (let-view ([(rules cols) (vec-slice rs)] [(keys len) (vec-slice ks)])
      (if (or (= cols 0) (!= (rem len cols) 0) (!= (/ len cols) rows))
          (SqlOrderMoves (vec-new #:types (u64)) 0 0 #f)
          (handle (sql-order-moves-by rows)
            [(SqlOrderCompare i j) (sql-row-compare rules cols keys len slab i j 0 cols)])))))

(define-fn (sql-order-moves-by [rows : u64]) -> SqlOrderMoves
  #:effects (SqlOrderCompare SqlCheckInterrupt)
  (let ([ids (vec-with-cap #:types (u64) rows)])
    (for-index ([i rows]) (vec-push! ids i))
    (let ([ok (let-view ([(xs n) (vec-mut-slice ids)]) (sort-indices! xs n))])
      (SqlOrderMoves ids 0 0 ok))))

;; Projection can read an input through this permutation, including a
;; shared CTE. Only expose source indices before cycle swaps consume it.
(define-fn (sql-order-source [moves : (Ref SqlOrderMoves)] [index : u64]) -> u64
  (with-view ([positions moves -> positions])
    (let-view ([(ids n) (vec-slice positions)])
      (if (and (field moves valid) (= (field moves first) 0)
               (= (field moves current) 0) (< index n))
          (slice-ref ids index)
          #xffffffffffffffff))))

(define-fn (sql-order-next! [moves : (Mut SqlOrderMoves)] [out : (Mut SqlRowSwap)]) -> i32
  (when (not (field moves valid)) (return -1))
  (let ([base (field moves first)] [current (field moves current)])
    (with-view #:mut ([positions moves -> positions] [head moves -> first] [next moves -> current])
      (let-view ([(ids n) (vec-mut-slice positions)])
        (loop ([first : u64 base] [i : u64 current])
          (cond
            [(= first n) (mut-set! head n) 0]
            [(or (>= i n) (> first i)) -1]
            [else
             (let ([j (slice-ref ids i)])
               (slice-set! ids i i)
               (cond [(= j first) (recur (+ first 1) (+ first 1))]
                     [(or (<= j first) (>= j n) (= j i)) -1]
                     [else
                      (mut-set! head first)
                      (mut-set! next j)
                      (mut-set! out (SqlRowSwap i j))
                      1]))]))))))

;; Mark one partition at a time. Compare with the first member of each run
;; so sort, partition and peer detection agree even for a user collation.
(define-fn (partition-end [rules : (Ref (Slice OrderRule cols))] [cols : u64]
                          [keys : (Ref (Slice BvCell len))] [len : u64] [slab : (Ref Bytes)]
                          [ids : (Ref (Slice u64 n))] [n : u64] [np : u64] [lo : u64]
                          [out-intr : (Mut bool)]) -> u64
  #:effects (SqlCollate SqlCheckInterrupt)
  #:requires (and (< lo n) (<= np cols))
  #:ensures (and (> result lo) (<= result n))
  (if (= np 0)
      n
      (let ([first (slice-ref ids lo)])
        (loop ([hi : u64 (+! lo 1)]) #:invariant (and (> hi lo) (<= hi n))
          (when (= (bitand hi 255) 0)
            (time-slice-check!)
            (when (perform SqlCheckInterrupt)
              (mut-set! out-intr #t)
              (return hi)))
          (if (and (< hi n) (= (sql-row-compare rules cols keys len slab first (slice-ref ids hi) 0 np) 0))
              (recur (+! hi 1))
              hi)))))

(define-fn (window-rows! [rules : (Ref (Slice OrderRule cols))] [cols : u64]
                         [keys : (Ref (Slice BvCell len))] [len : u64] [slab : (Ref Bytes)]
                         [ids : (Ref (Slice u64 n))] [n : u64] [np : u64]
                         [rows : (Mut (Slice SqlWindowRow n))]) -> bool
  #:effects (SqlCollate SqlCheckInterrupt)
  #:requires (<= np cols)
  (var [intr : bool #f])
  (loop ([lo : u64 0]) #:invariant (<= lo n)
    (when (and (< lo n) (not intr))
      (let ([hi (partition-end rules cols keys len slab ids n np lo intr)])
        (when (not intr)
          (loop ([i : u64 lo] [first : u64 (slice-ref ids lo)])
            (when (and (< i hi) (not intr))
              (time-slice-tick!)
              (if (and (= (bitand i 63) 0) (perform SqlCheckInterrupt))
                  (set! intr #t)
                  (let* ([id (slice-ref ids i)]
                         [peer (and (> i lo) (= (sql-row-compare rules cols keys len slab first id np cols) 0))]
                         [idx (+ (* id cols) np)]
                         [k (if (and (= (- cols np) 1) (not peer) (< idx len))
                                (slice-ref keys idx) (bv-cell-null))]
                         [tag (field k tag)]
                         [x (if (= tag 1) (i64->f64 (field k ival)) (field k fval))])
                    (slice-set! rows i (SqlWindowRow peer (or (= tag 1) (= tag 2)) #f 0 0 x 0 0 id hi))
                    (recur (+! i 1) (if peer first id)))))))
        (recur hi))))
  (not intr))

(define-fn (sql-window-order! [s : (Ref SqlOrder)] [np : u64]
                              [rows : (Mut (Slice SqlWindowRow n))] [n : u64]) -> bool
  #:effects (SqlCollate SqlCheckInterrupt)
  (with-view ([rs s -> rules] [ks s -> values cells] [slab s -> values slab])
    (let-view ([(rules cols) (vec-slice rs)] [(keys len) (vec-slice ks)])
      (cond
        [(or (> np cols) (and (= cols 0) (!= len 0))) #f]
        [(= cols 0)
         (for-index ([i n])
           (slice-set! rows i (SqlWindowRow (> i 0) #f #f 0 0 0.0 0 0 i n)))
         #t]
        [else
         (with-arena (a)
           (let ([buf (arena-alloc-slice a n (zext u64 0))])
             (let-view #:mut ([ids (in-deref buf)])
               (and (permutation! rules cols keys len slab ids n)
                    (window-rows! rules cols keys len slab ids n np rows)))))]))))

;; GROUP BY has already built a packed row for each distinct group. Gather
;; only the ORDER BY columns. Their byte offsets still refer to the group's
;; original slab, which is borrowed until the permutation is complete.
(define-fn (sql-order-project! [s : (Ref SqlOrder)] [values : (Ref SqlKeys)] [width : u64]
                               [map : (Ref (Slice i32 cols))] [cols : u64]
                               [out : (Mut (Slice u64 n))] [n : u64]) -> bool
  #:effects (SqlCollate SqlCheckInterrupt)
  (with-view ([rs s -> rules] [ks values -> cells] [slab values -> slab])
    (let-view ([(rules nr) (vec-slice rs)] [(keys len) (vec-slice ks)])
      (and (> width 0) (= nr cols) (= (rem len width) 0) (= (/ len width) n)
           (let ([selected (vec-new #:types (BvCell))])
             (for-index ([i n])
               (time-slice-tick!)
               (when (and (= (bitand i 63) 0) (perform SqlCheckInterrupt))
                 (return #f))
               (for-index ([j cols])
                 (let* ([col (zext u64 (slice-ref map j))] [pos (+ (* i width) col)])
                   (when (and (< col width) (< pos len))
                     (vec-push! selected (slice-ref keys pos))))))
             (let-view ([(xs m) (vec-slice selected)])
               (permutation! rules nr xs m slab out n)))))))
