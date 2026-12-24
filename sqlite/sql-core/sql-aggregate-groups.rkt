#lang bedrock

;; Group keys map to dense accumulator rows. For ORDER BY on grouping
;; keys with a LIMIT, finalize in key order and stop once enough rows
;; have passed HAVING. A later SUM can overflow if finalized needlessly.
(require bedrock/std/vec "../common/bytes.rkt" "sql-aggregate.rkt"
         "sql-order.rkt" "../runtime/sql-rows.rkt" "../runtime/sql-sets.rkt")
(provide SqlGroups sql-groups-new sql-groups-rule! sql-groups-key! sql-groups-route!
         sql-groups-order! sql-groups-finish! sql-groups-at)

(define-struct SqlGroups #:layout c
  [keys : SqlRowSet] [order : SqlOrder] [columns : (Vec i32)]
  [positions : (Vec u64)] [count : u64] [stop : u64] [ready : bool])

(define-fn (group-keys [hint : u64]) -> SqlRowSet
  (let ([empty (bytes-empty)])
    (let-view ([(p n) (bytes-slice empty)]) (sql-rowset-new p n hint))))

(define-fn (sql-groups-new [hint : u64]) -> SqlGroups
  (SqlGroups (group-keys hint) (sql-order-new 0 0)
             (vec-new #:types (i32)) (vec-new #:types (u64)) 0 #xffffffffffffffff #f))

(define-fn (sql-groups-rule! [g : (Mut SqlGroups)] [coll : u8]) -> Unit
  (when (and (not (field g ready)) (= (field g count) 0))
    (with-view #:mut ([rules g -> keys rules])
      (vec-push! rules (OrderRule #f 0 coll)))))

(define-fn (sql-groups-key! [g : (Mut SqlGroups)] [tag : i32] [i : i64] [f : f64]
                            [data : (Ref (Slice u8 n))] [n : u64]) -> Unit
  (unless (field g ready)
    (with-view #:mut ([keys g -> keys])
      (sql-rowset-key! keys tag i f data n))))

(define-fn (group-width [g : (Ref SqlGroups)]) -> u64
  (with-view ([rules g -> keys rules]) (vec-len rules)))

(define-fn (group-count [s : (Ref SqlAggregates)]) -> u64
  (with-view ([rows s -> rows]) (vec-len rows)))

;; The first input becomes the representative, including for an
;; ungrouped aggregate, until sql-aggs-settle! replaces it. Do not allocate a hash entry for the empty key.
(define-fn (sql-groups-route! [g : (Mut SqlGroups)] [s : (Mut SqlAggregates)]
                              [row : u64]) -> u64
  #:effects (SqlCollate)
  (let ([n (field g count)])
    (when (or (field g ready) (!= n (group-count s))) (return #xffffffffffffffff))
    (let ([id : i64 (if (= (group-width g) 0)
                       (if (= n 0) -1 0)
                       (with-view #:mut ([keys g -> keys]) (sql-rowset-finish! keys #t)))])
      (cond [(= id -1)
             (sql-aggs-add-group! s row)
             (set-field! g count (group-count s))
             n]
            [(and (>= id 0) (< (zext u64 id) n)) (zext u64 id)]
            [else #xffffffffffffffff]))))

;; Resolve the fallback collation from the same rule used for hashing.
(define-fn (sql-groups-order! [g : (Mut SqlGroups)] [col : i32] [desc : bool] [nulls : i32]
                              [override : bool] [coll : u8]) -> bool
  (when (or (field g ready) (< col 0)) (return #f))
  (let* ([i (zext u64 col)]
         [fallback (with-view ([rules g -> keys rules])
                     (let-view ([(xs n) (vec-slice rules)])
                       (if (< i n) (field (slice-ref xs i) coll) (trunc u8 0))))])
    (when (>= i (group-width g)) (return #f))
    (with-view #:mut ([order g -> order] [columns g -> columns])
      (sql-order-rule! order desc nulls (if override coll fallback))
      (vec-push! columns col))
    #t))

(define-fn (sort-groups! [g : (Mut SqlGroups)]) -> bool
  #:effects (SqlCollate SqlCheckInterrupt)
  (let ([width (group-width g)] [n (field g count)])
    (when (or (= width 0) (!= n (field (field g keys) count))) (return #f))
    (with-view #:mut ([order g -> order] [keys g -> keys values]
                      [columns g -> columns] [positions g -> positions])
      (for-index ([i n]) (vec-push! positions i))
      (let-view ([(map cols) (vec-slice columns)] [(ids len) (vec-mut-slice positions)])
        (and (> cols 0) (= len n) (sql-order-project! order keys width map cols ids len))))))

(define-fn (sql-groups-finish! [g : (Mut SqlGroups)] [s : (Mut SqlAggregates)]
                               [limit : i64] [offset : i64]) -> bool
  #:effects (SqlCollate SqlCheckInterrupt)
  (when (or (field g ready) (!= (field g count) (group-count s))) (return #f))
  (when (and (= (field g count) 0) (= (group-width g) 0))
    (sql-aggs-add-group! s #xffffffffffffffff)
    (set-field! g count 1))
  (when (>= limit 0)
    (unless (sort-groups! g) (return #f))
    (let ([off (zext u64 (max offset 0))] [lim (zext u64 limit)])
      (when (<= off (- #xffffffffffffffff lim)) (set-field! g stop (+! off lim)))))
  ;; Release the hash table and key slab before materializing output.
  (set-field! g keys (group-keys 0))
  (set-field! g ready #t)
  #t)

(define-fn (sql-groups-at [g : (Ref SqlGroups)] [pos : u64] [emitted : u64]) -> u64
  (when (or (not (field g ready)) (>= pos (field g count)) (>= emitted (field g stop)))
    (return #xffffffffffffffff))
  (with-view ([positions g -> positions])
    (let-view ([(ids n) (vec-slice positions)])
      (cond [(= n 0) pos] [(< pos n) (slice-ref ids pos)] [else #xffffffffffffffff]))))
