#lang bedrock

;; Compact owned SQL values for materialized queries. Like the streaming
;; executor, use offsets into a single byte buffer, including for empty
;; strings and blobs. Each value survives the end of its input borrow.
(require bedrock/std/vec "../common/bytes.rkt" "volcano-expr.rkt")

(provide SqlKeys sql-keys-new sql-keys-len sql-keys-push! sql-keys-push-sub! sql-copy-cell!
         OrderRule sql-key-compare sql-keys-compare sql-row-compare SqlCollate)

(define-effect (SqlCollate [a : (Ref Bytes)] [ao : u64] [an : u64]
                           [b : (Ref Bytes)] [bo : u64] [bn : u64] [coll : u8]) -> i32 #:call)

(define-struct OrderRule #:layout c [desc : bool] [nulls : i32] [coll : u8])
(define-struct SqlKeys #:layout c [cells : (Vec BvCell)] [slab : Bytes])

(define-fn (sql-keys-new [hint : u64]) -> SqlKeys
  (SqlKeys (vec-with-cap #:types (BvCell) (min hint 131072)) (bytes-empty)))

(define-fn (sql-keys-len [row : (Ref SqlKeys)]) -> u64
  (with-view ([v row -> cells]) (vec-len v)))

(define-fn (sql-copy-cell! [slab : (Mut Bytes)] [tag : i32] [i : i64] [f : f64]
                           [data : (Ref (Slice u8 n))] [n : u64]) -> BvCell
  (cond [(= tag 1) (bv-cell-int i)]
        [(= tag 2) (bv-cell-real f)]
        [(= tag 3) (BvCell 3 0 0 0 (BvNum #:ival i) (bytes-append-slice-nul! slab data n) n)]
        [(= tag 4) (bv-cell-blob 0 (bytes-append-slice-nul! slab data n) n)]
        [else (bv-cell-null)]))

(define-fn (sql-keys-push-sub! [row : (Mut SqlKeys)] [tag : i32] [subtype : u8]
                               [i : i64] [f : f64]
                               [data : (Ref (Slice u8 n))] [n : u64]) -> Unit
  (with-view #:mut ([keys row -> cells] [slab row -> slab])
    (let ([cell (sql-copy-cell! slab tag i f data n)])
      (set-field! cell subtype subtype)
      (vec-push! keys cell))))

(define-fn (sql-keys-push! [row : (Mut SqlKeys)] [tag : i32] [i : i64] [f : f64]
                           [data : (Ref (Slice u8 n))] [n : u64]) -> Unit
  (sql-keys-push-sub! row tag 0 i f data n))

;; Slab 0 refers to the left row and slab 3 to the right row.
(define-fn (sql-key-compare [a : BvCell] [sa : (Ref Bytes)]
                            [b : BvCell] [sb : (Ref Bytes)] [rule : OrderRule]) -> i32
  #:effects (SqlCollate)
  (let ([ta (field a tag)] [tb (field b tag)] [coll (field rule coll)]
        [nulls (field rule nulls)] [desc (field rule desc)])
    (when (and (!= ta tb) (or (= ta 5) (= tb 5)))
      (when (= nulls 1) (return (if (= ta 5) -1 1)))
      (when (= nulls 2) (return (if (= ta 5) 1 -1))))
    (let ([c : i32
           (cond
             [(and (= ta 3) (= tb 3) (> coll 2))
              (perform SqlCollate sa (field a off) (field a len)
                                  sb (field b off) (field b len) coll)]
             [(and (= ta 1) (= tb 1))
              (let ([x (field a ival)] [y (field b ival)]) (cond [(< x y) -1] [(> x y) 1] [else 0]))]
             [else
              (let ([rhs (if (or (= tb 3) (= tb 4))
                             (BvCell tb 3 (field b subtype) 0 (field b num) (field b off) (field b len)) b)])
                (bv-cell-cmp a rhs coll sa sa sa sb))])])
      (if desc (- 0 c) c))))

(define-fn (sql-keys-compare [a : (Ref SqlKeys)] [b : (Ref SqlKeys)]
                             [rules : (Ref (Vec OrderRule))]) -> i32
  #:effects (SqlCollate)
  (with-view ([ka a -> cells] [sa a -> slab] [kb b -> cells] [sb b -> slab])
    (let-view ([(xs n) (vec-slice ka)] [(ys m) (vec-slice kb)] [(rs nr) (vec-slice rules)])
      (loop ([i : u64 0])
        (cond
          [(and (< i n) (< i m))
           (let* ([rule (if (< i nr) (slice-ref rs i) (OrderRule #f 0 0))]
                  [c (sql-key-compare (slice-ref xs i) sa (slice-ref ys i) sb rule)])
             (if (= c 0) (recur (+! i 1)) c))]
          [(< n m) -1] [(> n m) 1] [else 0])))))

;; Compare the half-open column range [start, end) of two rows. Sorting
;; uses all columns, partition and peer detection use disjoint ranges.
(define-fn (sql-row-compare [rules : (Ref (Slice OrderRule cols))] [cols : u64]
                       [keys : (Ref (Slice BvCell len))] [len : u64] [slab : (Ref Bytes)]
                       [a : u64] [b : u64] [start : u64] [end : u64]) -> i32
  #:effects (SqlCollate)
  #:requires (<= end cols)
  (let ([x (* a cols)] [y (* b cols)])
    (loop ([i : u64 start])
      (if (< i end)
          (let ([p (+ x i)] [q (+ y i)])
            (if (and (< p len) (< q len))
                (let ([c (sql-key-compare (slice-ref keys p) slab (slice-ref keys q) slab (slice-ref rules i))])
                  (if (= c 0) (recur (+! i 1)) c))
                0))
          0))))
