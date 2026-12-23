#lang bedrock

;; One owner per scan. The ABI borrows the owner for each row, so no
;; transient record/key buffer can survive a callback.
(require bedrock/std/vec bedrock/std/hashmap "../common/bytes.rkt" "../format/log-index.rkt"
         "volcano-expr.rkt" "sql-rows.rkt")

(provide SqlRowids sql-rowids-new sql-rowids-insert! sql-rowids-has?
         SqlUniqueKeys sql-unique-keys-new sql-duplicate-key!
         SqlBuckets sql-buckets-new sql-bucket-add! sql-bucket-next!
         SqlRowSet sql-rowset-new sql-rowset-rules sql-rowset-one sql-rowset-key! sql-rowset-finish!
         sql-rowset-affinity-key! sql-rowset-next! sql-rowset-append! sql-rowset-reset!
         sql-bulk-key!)

(define-struct SqlRowids #:layout c
  [seen : (HashMap i64 u8)])

(define-fn (sql-rowids-new) -> SqlRowids
  (SqlRowids (hashmap-new #:types (i64 u8))))

(define-fn (sql-rowids-insert! [set : (Mut SqlRowids)] [id : i64]) -> bool
  (with-view #:mut ([seen set -> seen])
    (let ([one : u8 1])
      (hashmap-insert! seen id one
        (lambda ([k : (Ref i64)]) (hash-i64 k))
        (lambda ([a : (Ref i64)] [b : (Ref i64)]) (eq-i64 a b))))))

(define-fn (sql-rowids-has? [set : (Ref SqlRowids)] [id : i64]) -> bool #:inline always
  (with-view ([seen set -> seen])
    (hashmap-contains? seen id
      (lambda ([k : (Ref i64)]) (hash-i64 k))
      (lambda ([a : (Ref i64)] [b : (Ref i64)]) (eq-i64 a b)))))

;; Use a packed log for UNIQUE keys. Its directory stores offsets so that
;; growing the log never invalidates a key. Prefixing each entry with the
;; index number lets integrity_check use a single owner for all indexes.
(define-struct SqlUniqueKeys #:layout c
  [directory : LogIndex]
  [keys : Bytes])

(define-fn (sql-unique-keys-new) -> SqlUniqueKeys
  (SqlUniqueKeys (log-index-new) (bytes-empty)))

(define-fn (sql-key-matches? [keys : (Ref Bytes)] [pos : u64] [idx : u32]
                             [key : (Ref (Slice u8 n))] [n : u64]) -> bool
  (bytes-with-slice #:types (bool) keys
    (lambda ([s : (Ref (Slice u8 len))] [len : u64])
      (and (<= pos len) (>= (- len pos) 12) (<= n (- (- len pos) 12))
           (= (load-be u32 s pos) idx)
           (= (load-be u64 s (+ pos 4)) n)
           (= (slice-cmp-collated s len (+ pos 12) n key n 0 n 0) 0)))))

(define-fn (sql-duplicate-key! [set : (Mut SqlUniqueKeys)] [idx : u32]
                               [key : (Ref (Slice u8 n))] [n : u64]) -> bool
  (with-view #:mut ([m set -> directory] [keys set -> keys])
    (let* ([h (bitxor (slice-hash64 key n) (* (zext u64 idx) #x9E3779B97F4A7C15))]
           [prev (log-index-set! m h (bytes-len keys) #f
                   (lambda ([pos : u64]) (sql-key-matches? keys pos idx key n)))])
      (when (< prev 0)
        (bytes-push-be-u32! keys idx)
        (bytes-push-be-u64! keys n)
        (bytes-append-slice! keys key n))
      (>= prev 0))))

;; The bounded bulk INSERT optimization is optional. Its caller can fall
;; back to ordinary probes if the two arrays could not be allocated.
;; Treat a failed insertion as a conflict. A failed lookup can never
;; authorize the fast REPLACE path, even with an invalid or full table.
(define-fn (sql-bulk-key! [tags : (Mut (Slice u8 cap))] [values : (Mut (Slice i64 cap))]
                          [cap : u64] [k : i32] [v : i64] [add? : bool]) -> bool
  (when (or (= cap 0) (!= (bitand cap (- cap 1)) 0) (< k 0) (>= k 64)) (return add?))
  (let* ([tag (trunc u8 (+ k 1))]
         [key (bitxor (zext u64 v) (shl (zext u64 tag) 56))]
         [mask (- cap 1)]
         [start (bitand (hash-u64 key) mask)])
    (loop ([i : u64 start] [left : u64 cap]) #:invariant (and (< i cap) (<= left cap))
      (cond
        [(= left 0) add?]
        [(= (slice-ref tags i) 0)
         (when add?
           (slice-set! tags i tag)
           (slice-set! values i v))
         #f]
        [(and (= (slice-ref tags i) tag) (= (slice-ref values i) v)) #t]
        [else (recur (bitand (+ i 1) mask) (-! left 1))]))))

;; Candidates for joins, grouping, DISTINCT, IN, compound and recursive
;; queries. Keep the caller's row ids separate from dense link positions.
;; The directory only stores the newest link per hash, so a resize cannot
;; change the order of duplicates. Equality and custom collations are
;; checked by the row owner for each candidate, including hash collisions.
(define-struct SqlRowLink #:layout c [row : u64] [prev : i64])
(define-struct SqlBuckets #:layout c
  [directory : LogIndex] [links : (Vec SqlRowLink)])

(define-fn (sql-buckets-new [hint : u64]) -> SqlBuckets
  (SqlBuckets (log-index-new) (vec-with-cap #:types (SqlRowLink) (min hint 65536))))

(define-fn (sql-bucket-add! [b : (Mut SqlBuckets)] [h : u64] [row : u64]) -> Unit
  (let* ([pos (with-view ([v b -> links]) (vec-len v))]
         [prev (with-view #:mut ([m b -> directory])
                 (log-index-set! m h pos #t (lambda ([_i : u64]) #t)))])
    (with-view #:mut ([v b -> links]) (vec-push! v (SqlRowLink row prev)))))

;; Cursor 0 starts a probe, positive values are one-based links, and
;; UINT64_MAX marks exhaustion. Each probe can be resumed independently.
(define-fn (sql-bucket-next! [b : (Ref SqlBuckets)] [h : u64] [cursor : (Mut u64)]) -> i64
  (let* ([cur (deref cursor)]
         [pos (if (= cur 0)
                  (with-view ([m b -> directory])
                    (log-index-find m h (lambda ([_i : u64]) #t)))
                  (zext i64 (- cur 1)))])
    (mut-set! cursor #xffffffffffffffff)
    (if (< pos 0)
        -1
        (with-view ([v b -> links])
          (vec-with-ref #:types (SqlRowLink i64) v (zext u64 pos)
            (lambda ([entry : (Ref SqlRowLink)])
              (let ([prev (field entry prev)])
                (when (>= prev 0) (mut-set! cursor (+ (zext u64 prev) 1)))
                (zext i64 (field entry row))))
            -1)))))

;; DISTINCT, UNION, GROUP BY and recursive CTEs build keys one column
;; at a time. The candidate is the uncommitted tail of the packed buffer.
;; Keep the tail on insertion and rewind it on a hit or a read-only probe.
(define-struct SqlRowSet #:layout c
  [rules : (Vec OrderRule)] [values : SqlKeys] [buckets : SqlBuckets]
  [count : u64] [base : u64] [mark : u64] [hash : u64])

(define-const ROW_HASH : u64 #x243f6a8885a308d3)

(define-fn (sql-rowset-rules [rules : (Vec OrderRule)] [hint : u64]) -> SqlRowSet
  (SqlRowSet rules (sql-keys-new (min hint 4096)) (sql-buckets-new hint) 0 0 0 ROW_HASH))

(define-fn (sql-rowset-new [colls : (Ref (Slice u8 n))] [n : u64] [hint : u64]) -> SqlRowSet
  (let ([rules (vec-with-cap #:types (OrderRule) n)])
    (for-index ([i n]) (vec-push! rules (OrderRule #f 0 (slice-ref colls i))))
    (sql-rowset-rules rules hint)))

(define-fn (sql-rowset-one [coll : u8] [hint : u64]) -> SqlRowSet
  (let ([rules (vec-new #:types (OrderRule))])
    (vec-push! rules (OrderRule #f 0 coll))
    (sql-rowset-rules rules hint)))

(define-fn (sql-rowset-key! [s : (Mut SqlRowSet)] [tag : i32] [i : i64] [f : f64]
                            [data : (Ref (Slice u8 n))] [n : u64]) -> Unit
  (let* ([p (with-view ([v s -> values]) (sql-keys-len v))]
         [idx (- p (field s base))]
         [coll (with-view ([rules s -> rules])
                 (let-view ([(rs nr) (vec-slice rules)])
                   (if (< idx nr) (field (slice-ref rs idx) coll) (trunc u8 0))))]
         [h (bv-hash-value tag i f data n coll)])
    (set-field! s hash (bv-hash-mix-step (bitxor (field s hash) h)))
    (with-view #:mut ([v s -> values])
      (sql-keys-push! v tag i f data n))))

;; Membership probes and join keys use the same conversions before hashing
;; and comparing. Numeric affinity retains text if it cannot be converted.
(define-fn (sql-rowset-affinity-key! [idx : (Mut SqlRowSet)] [aff : u8] [tag : i32] [i : i64] [f : f64]
                    [data : (Ref (Slice u8 n))] [n : u64]) -> Unit
  (cond
    [(not (bv-tag-needs-conv? tag aff)) (sql-rowset-key! idx tag i f data n)]
    [(= aff 1)
     (let ([text (if (= tag 1) (bytes-from-i64-text i) (bytes-from-f64-text f))])
       (bytes-with-slice #:types (Unit) text
         (lambda ([src : (Ref (Slice u8 m))] [m : u64])
           (sql-rowset-key! idx 3 0 0.0 src m))))]
    [else
     (let ([v (bv-apply-numeric (bv-cell-text 0 0 n) aff data n)])
       (sql-rowset-key! idx (field v tag) (field v ival) (field v fval) data n))]))

(define-fn (rowset-complete? [s : (Ref SqlRowSet)]) -> bool #:inline always
  (let ([len (with-view ([v s -> values]) (sql-keys-len v))]
        [width (with-view ([rules s -> rules]) (vec-len rules))]
        [base (field s base)])
    (and (<= base len) (= (- len base) width))))

(define-fn (sql-rowset-next! [s : (Ref SqlRowSet)] [cursor : (Mut u64)]) -> i64
  #:effects (SqlCollate)
  (unless (rowset-complete? s) (return -2))
  (with-view ([b s -> buckets] [rules s -> rules] [ks s -> values cells] [slab s -> values slab])
    (let-view ([(rs nr) (vec-slice rules)] [(keys len) (vec-slice ks)])
      (loop ()
        (let ([id (sql-bucket-next! b (field s hash) cursor)])
          (cond [(< id 0) -1]
                [(= 0 (sql-row-compare rs nr keys len slab (field s count) (zext u64 id) 0 nr)) id]
                [else (recur)]))))))

(define-fn (sql-rowset-reset! [s : (Mut SqlRowSet)]) -> Unit
  (let ([base (field s base)] [mark (field s mark)])
    (with-view #:mut ([values s -> values])
      (with-view #:mut ([keys values -> cells] [slab values -> slab])
        (vec-truncate! keys base)
        (bytes-truncate! slab mark))))
  (set-field! s hash ROW_HASH))

;; Hash joins preserve duplicates. A set instead checks for a hit first.
(define-fn (sql-rowset-append! [s : (Mut SqlRowSet)]) -> bool
  (unless (rowset-complete? s) (return #f))
  (let ([count (field s count)] [h (field s hash)]
        [len (with-view ([v s -> values]) (sql-keys-len v))]
        [end (with-view ([slab s -> values slab]) (bytes-len slab))])
    (with-view #:mut ([b s -> buckets]) (sql-bucket-add! b h count))
    (set-field! s count (+ count 1))
    (set-field! s base len)
    (set-field! s mark end)
    (set-field! s hash ROW_HASH)
    #t))

;; A nonnegative result is the first matching row index. A miss returns
;; -1 whether or not it was inserted. An incomplete candidate returns -2.
(define-fn (sql-rowset-finish! [s : (Mut SqlRowSet)] [insert : bool]) -> i64
  #:effects (SqlCollate)
  (var [cursor : u64 0])
  (let ([id (sql-rowset-next! s cursor)])
    (if (and insert (= id -1))
        (ignore (sql-rowset-append! s))
        (sql-rowset-reset! s))
    id))
