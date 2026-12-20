#lang bedrock

;; Match an ORDER BY prefix and choose between equivalent index scans.
;; Callers bind catalog names and predicates, then carry only the winning
;; metadata pointer alongside these checked decisions.
(provide SqlIndexOrder sql-index-direction sql-order-full! sql-order-range! sql-order-selective?
         sql-order-prefer-table?)

;; Return -1 on a mismatch, 0 for forward and 1 for reverse traversal.
;; All columns must agree on one traversal direction. Prefix zero takes
;; precedence over the equality-constrained prefix. Before predicates
;; have been analyzed we can also check if any prefix could possibly fit.
(define-fn (sql-index-direction [ids : (Ref (Slice i32 n))] [dirs : (Ref (Slice bool n))]
                                [colls : (Ref (Slice u8 n))] [n : u64]
                                [cols : (Ref (Slice i32 m))] [desc : (Ref (Slice bool m))]
                                [wanted : (Ref (Slice u8 m))] [m : u64]
                                [equal : i32] [any-prefix : bool]) -> i32
  (when (or (> n 16) (= m 0) (> m n)) (return -1))
  (for-index ([start n])
    (when (and (<= start (- n m))
               (or (= start 0) any-prefix (and (> equal 0) (= start (zext u64 equal)))))
      (let ([reverse (!= (slice-ref dirs start) (slice-ref desc 0))])
        (var [ok : bool #t])
        (for-index ([i m])
          (let ([k (+ start i)] [id (slice-ref cols i)])
            (when (or (>= k n) (< id 0) (!= id (slice-ref ids k))
                      (!= (slice-ref wanted i) (slice-ref colls k))
                      (!= reverse (!= (slice-ref desc i) (slice-ref dirs k))))
              (set! ok #f))))
        (when ok (return (if reverse 1 0))))))
  -1)

;; A zero width denotes no current candidate.
(define-struct SqlIndexOrder #:layout c
  [width : i32] [rows : i64] [reverse : bool] [covering : bool] [unique : bool] [empty : bool])

;; Both plans prefer covering scans. A streaming fallback prioritizes
;; unique keys. A direct ordered projection prioritizes narrow keys and
;; forward traversal before breaking ties by uniqueness.
(define-fn (sql-order-full! [best : (Mut SqlIndexOrder)] [width : i32] [covering : bool]
                           [unique : bool] [reverse : bool] [prefer-unique : bool]) -> bool
  (when (or (<= width 0) (> width 16)) (return #f))
  (let ([take (cond [(= (field best width) 0) #t]
                    [(!= covering (field best covering)) covering]
                    [(and prefer-unique (!= unique (field best unique))) unique]
                    [(!= width (field best width)) (< width (field best width))]
                    [(!= reverse (field best reverse)) (not reverse)]
                    [else (and unique (not (field best unique)))])])
    (when take (mut-set! best (SqlIndexOrder width 0 reverse covering unique #f)))
    take))

;; Prefer an alternative access path when it reads less than one eighth
;; of the rows. Avoid overflowing an estimate near the signed 64-bit limit.
(define-fn (sql-order-selective? [estimate : i64] [rows : i64]) -> bool
  (and (> rows 0) (<= estimate (shr (- rows 1) 3))))

(define-fn (sql-order-range! [best : (Mut SqlIndexOrder)] [width : i32] [rows : i64]
                            [covering : bool] [empty : bool] [reverse : bool]
                            [guard : bool] [baseline : i64]) -> bool
  (when (or (<= width 0) (> width 16)
            (and guard (not empty) (sql-order-selective? baseline rows)))
    (return #f))
  (let ([take (cond [(= (field best width) 0) #t]
                    [(!= empty (field best empty)) empty]
                    [(!= rows (field best rows)) (< rows (field best rows))]
                    [(!= covering (field best covering)) covering]
                    [else (< width (field best width))])])
    (when take (mut-set! best (SqlIndexOrder width rows reverse covering #f empty)))
    take))

;; An unordered secondary scan with no offset or effective row limit
;; loses to a table scan above 4/5 coverage (covering) or 1/4 (fetching).
;; Compare to floor(4*rows/5) without multiplying large estimates.
(define-fn (sql-order-prefer-table? [rows : i64] [estimate : i64] [covering : bool]
                                    [offset : u64] [limit : u64]) -> bool
  (and (= offset 0) (>= rows 64) (>= estimate 0) (>= limit (zext u64 estimate))
       (> estimate (if covering (- (- rows 1) (/ (- rows 1) 5)) (shr rows 2)))))
