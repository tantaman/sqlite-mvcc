#lang bedrock

;; One invocation per sorted partition. Ties and source row positions
;; come from the checked sorter. All frame positions are partition-relative
;; half-open intervals. No ordering key or argument pointer crosses calls.
(require bedrock/std/vec bedrock/std/bytes-sugar "../common/bytes.rkt" "../runtime/funcs.rkt" "../grammar/sql-parser-ast.rkt")

(provide SqlWindowSpec SqlWindowRow sql-window-id sql-window! sql-window-offset?
         NTILE LAG LEAD NTH_VALUE W_NULL W_INTEGER W_REAL W_VALUE W_DEFAULT W_AGGREGATE)

(define-const ROW_NUMBER : u32 10)
(define-const RANK : u32 11)
(define-const DENSE_RANK : u32 12)
(define-const PERCENT_RANK : u32 13)
(define-const CUME_DIST : u32 14)
(define-const NTILE : u32 15)
(define-const LAG : u32 16)
(define-const LEAD : u32 17)
(define-const FIRST_VALUE : u32 18)
(define-const LAST_VALUE : u32 19)
(define-const NTH_VALUE : u32 20)

(define-fn (sql-window-id [name : (Ref Bytes)] [star : bool]) -> u32
  (bytes-match-ci name
    ["row_number" ROW_NUMBER] ["rank" RANK] ["dense_rank" DENSE_RANK]
    ["percent_rank" PERCENT_RANK] ["cume_dist" CUME_DIST] ["ntile" NTILE]
    ["lag" LAG] ["lead" LEAD] ["first_value" FIRST_VALUE]
    ["last_value" LAST_VALUE] ["nth_value" NTH_VALUE]
    [else (let ([id (sql-agg-id-from-name name)])
            (if (and star (= id (AGG_COUNT))) (AGG_COUNT_STAR) id))]))

(define-struct SqlWindowSpec #:layout c
  [func : u32] [argc : i32] [order : i32] [mode : i32]
  [start : i32] [end : i32] [desc : bool]
  [start-rows : i64] [end-rows : i64] [start-value : f64] [end-value : f64])

;; The input integer is the NTILE count or the offset of LAG, LEAD or
;; NTH_VALUE. The input real is the numeric ORDER BY key. Both are
;; consumed before their slots are reused for the result.
(define-struct SqlWindowRow #:layout c
  [peer : bool] [numeric : bool] [missing : bool] [action : i32]
  [integer : i64] [real : f64] [lo : u64] [hi : u64]
  [orig-r : u64] [part-end : u64])

(define-const W_NULL : i32 0)
(define-const W_INTEGER : i32 1)
(define-const W_REAL : i32 2)
(define-const W_VALUE : i32 3)
(define-const W_DEFAULT : i32 4)
(define-const W_AGGREGATE : i32 5)
(define-const W_ARITY : i32 6)
(define-const W_TILE_ERROR : i32 7)
(define-const W_OFFSET_ERROR : i32 8)
(define-const W_NTH_ERROR : i32 9)
(define-const W_RANGE_ERROR : i32 10)
(define-const W_UNKNOWN : i32 11)

(define-struct Peer #:layout c [lo : u64] [hi : u64] [numeric : bool] [key : f64])
(define-struct Bounds #:layout c [lo : u64] [hi : u64])

(define-fn (point [k : i32] [i : u64] [n : u64] [amt : i64] [after : bool]) -> u64
  #:ensures (<= result n)
  (let* ([off (min n (zext u64 amt))] [p (min n (+ i (if after 1 0)))])
    (cond [(= k WIN_BOUND_UNBOUNDED_PRECEDING) 0]
          [(= k WIN_BOUND_UNBOUNDED_FOLLOWING) n]
          [(= k WIN_BOUND_CURRENT_ROW) p]
          [(= k WIN_BOUND_PRECEDING) (if (>= p off) (- p off) 0)]
          [else (+! p (min off (- n p)))])))

(define-fn (rows-frame [spec : (Ref SqlWindowSpec)] [i : u64] [n : u64]) -> Bounds
  (let ([lo (point (field spec start) i n (field spec start-rows) #f)]
        [hi (point (field spec end) i n (field spec end-rows) #t)])
    (if (< lo hi) (Bounds lo hi) (Bounds 0 0))))

(define-fn (sql-window-offset? [kind : i32]) -> bool #:inline always
  (or (= kind WIN_BOUND_PRECEDING) (= kind WIN_BOUND_FOLLOWING)))

;; Numeric groups are contiguous in SQLite type order. Normalize descending
;; keys when building the groups so both searches use increasing order.
(define-fn (range-bound [groups : (Ref (Slice Peer ng))] [ng : u64] [from : u64] [to : u64]
                         [v : f64] [upper : bool]) -> u64
  #:ensures (<= result ng)
  (loop ([lo : u64 (min from ng)] [hi : u64 (min to ng)])
    #:invariant (and (<= lo ng) (<= hi ng))
    (if (>= lo hi)
        lo
        (let* ([mid (+! lo (shr (- hi lo) 1))] [k (field (slice-ref groups mid) key)])
          (if (if upper (f<= k v) (f< k v))
              (recur (+! mid 1) hi)
              (recur lo mid))))))

(define-fn (boundary [v : f64] [kind : i32] [off : f64]) -> f64
  (cond [(= kind WIN_BOUND_PRECEDING) (f- v off)]
        [(= kind WIN_BOUND_FOLLOWING) (f+ v off)]
        [else v]))

(define-fn (group-rows [groups : (Ref (Slice Peer ng))] [ng : u64] [lo : u64] [hi : u64]) -> Bounds
  (if (and (< lo hi) (<= hi ng))
      (Bounds (field (slice-ref groups lo) lo) (field (slice-ref groups (- hi 1)) hi))
      (Bounds 0 0)))

(define-fn (frame [spec : (Ref SqlWindowSpec)] [groups : (Ref (Slice Peer ng))] [ng : u64]
                  [from : u64] [to : u64] [g : u64] [i : u64] [n : u64]) -> Bounds
  #:requires (< g ng)
  (let ([mode (field spec mode)] [start (field spec start)] [end (field spec end)]
        [p (slice-ref groups g)])
    (cond
      [(= mode WIN_FRAME_NONE) (Bounds 0 (field p hi))]
      [(= mode WIN_FRAME_ROWS) (rows-frame spec i n)]
      [(or (= mode WIN_FRAME_GROUPS) (not (or (sql-window-offset? start) (sql-window-offset? end))))
       (let ([bounds (rows-frame spec g ng)])
         (group-rows groups ng (field bounds lo) (field bounds hi)))]
      ;; An offset only reaches numeric keys, and from a NULL, TEXT or BLOB key
      ;; it reaches just the peers. An unbounded side takes every row.
      [else
       (let* ([v (field p key)] [num (field p numeric)]
              [l (boundary v start (field spec start-value))]
              [h (boundary v end (field spec end-value))]
              [lo (cond [(= start WIN_BOUND_UNBOUNDED_PRECEDING) 0]
                        [num (range-bound groups ng from to l #f)]
                        [else g])]
              [hi (cond [(= end WIN_BOUND_UNBOUNDED_FOLLOWING) ng]
                        [num (range-bound groups ng from to h #t)]
                        [else (+ g 1)])])
         (group-rows groups ng lo hi))])))

(define-fn (tile [i : u64] [n : u64] [count : u64]) -> u64
  #:requires (and (> count 0) (< i n))
  (when (>= count n) (return (+! i 1)))
  (let* ([base (/ n count)] [extra (rem n count)]
         [large (+ base 1)] [prefix (* extra large)])
    (if (< i prefix)
        (+ (/ i (max large 1)) 1)
        (+ (+ extra (/ (- i prefix) (max base 1))) 1))))

(define-fn (position! [out : (Mut SqlWindowRow)] [i : u64]) -> i32 #:inline always
  (set-field! out integer (zext i64 i))
  W_VALUE)

(define-fn (window-row! [spec : (Ref SqlWindowSpec)] [groups : (Ref (Slice Peer ng))] [ng : u64]
                        [from : u64] [to : u64] [g : u64] [i : u64] [n : u64]
                        [out : (Mut SqlWindowRow)]) -> i32
  #:requires (and (< g ng) (< i n))
  (let ([fn (field spec func)] [argc (field spec argc)] [p (slice-ref groups g)]
        [arg (field out integer)] [missing (field out missing)])
    (cond
      [(= fn ROW_NUMBER) (set-field! out integer (zext i64 (+! i 1))) W_INTEGER]
      [(= fn RANK) (set-field! out integer (zext i64 (+ (field p lo) 1))) W_INTEGER]
      [(= fn DENSE_RANK) (set-field! out integer (zext i64 (+! g 1))) W_INTEGER]
      [(= fn PERCENT_RANK)
       (set-field! out real
         (if (<= n 1) 0.0 (f/ (i64->f64 (zext i64 (field p lo))) (i64->f64 (zext i64 (- n 1))))))
       W_REAL]
      [(= fn CUME_DIST)
       (set-field! out real (f/ (i64->f64 (zext i64 (field p hi))) (i64->f64 (zext i64 n))))
       W_REAL]
      [(= fn NTILE)
       (cond [(!= argc 1) W_ARITY] [missing W_NULL] [(<= arg 0) W_TILE_ERROR]
             [else
              (let ([count (zext u64 arg)])
                (when (= count 0) (return W_TILE_ERROR))
                (set-field! out integer (zext i64 (tile i n count))) W_INTEGER)])]
      [(or (= fn LAG) (= fn LEAD))
       (let ([off : u64 (if (>= argc 2) (zext u64 arg) 1)])
         (cond [(or (< argc 1) (> argc 3)) W_ARITY]
               [(and (>= argc 2) missing) W_NULL]
               [(and (>= argc 2) (< arg 0)) W_OFFSET_ERROR]
               [(and (= fn LEAD) (< off (- n i))) (position! out (+! i off))]
               [(and (= fn LAG) (<= off i)) (position! out (- i off))]
               [(= argc 3) W_DEFAULT]
               [else W_NULL]))]
      [(and (= (field spec mode) WIN_FRAME_RANGE) (!= (field spec order) 1)
            (or (sql-window-offset? (field spec start)) (sql-window-offset? (field spec end)))) W_RANGE_ERROR]
      [else
       (let* ([b (frame spec groups ng from to g i n)] [lo (field b lo)] [hi (field b hi)])
         (cond
           [(or (> hi n) (> lo hi)) W_RANGE_ERROR]
           [(or (= fn FIRST_VALUE) (= fn LAST_VALUE))
            (cond [(!= argc 1) W_ARITY] [(= lo hi) W_NULL]
                  [else (position! out (if (= fn FIRST_VALUE) lo (- hi 1)))])]
           [(= fn NTH_VALUE)
            (cond [(!= argc 2) W_ARITY] [missing W_NULL] [(<= arg 0) W_NTH_ERROR]
                  [(> (zext u64 arg) (- hi lo)) W_NULL]
                  [else (position! out (+ lo (- (zext u64 arg) 1)))])]
           [(or (and (>= fn (AGG_COUNT)) (<= fn (AGG_GROUP_CONCAT))) (= fn (AGG_ARRAY_AGG)))
            (set-field! out lo lo)
            (set-field! out hi hi)
            W_AGGREGATE]
           [else W_UNKNOWN]))])))

(define-fn (group-end [rows : (Ref (Slice SqlWindowRow n))] [n : u64] [first : u64]) -> u64
  #:requires (< first n)
  #:ensures (and (> result first) (<= result n))
  (loop ([i : u64 (+! first 1)]) #:invariant (and (> i first) (<= i n))
    (if (and (< i n) (field (slice-ref rows i) peer)) (recur (+! i 1)) i)))

(define-fn (sql-window! [spec : (Ref SqlWindowSpec)] [rows : (Mut (Slice SqlWindowRow n))]
                        [n : u64]) -> Unit
  (let ([groups (vec-new #:types (Peer))])
    (var [from : u64 n])
    (var [to : u64 0])
    (loop ([i : u64 0]) #:invariant (<= i n)
      (when (< i n)
        (let* ([r (slice-ref rows i)] [end (group-end rows n i)]
               [num (field r numeric)] [v (field r real)]
               [key (if (field spec desc) (f- 0.0 v) v)])
          (when num
            (when (= to 0) (set! from (vec-len groups)))
            (set! to (+ (vec-len groups) 1)))
          (vec-push! groups (Peer i end num key))
          (recur end))))
    (vec-with-slice #:types (Peer Unit) groups
      (lambda ([s : (Ref (Slice Peer ng))] [ng : u64])
        (for-index ([g ng])
          (let* ([p (slice-ref s g)] [end (min n (field p hi))])
            (loop ([i : u64 (min n (field p lo))]) #:invariant (<= i n)
              (when (< i end)
                (let* ([r (slice-ref rows i)] [act (window-row! spec s ng from to g i n r)])
                  (set-field! r action act)
                  (slice-set! rows i r))
                (recur (+! i 1))))))))))
