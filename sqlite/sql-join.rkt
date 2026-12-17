#lang bedrock

;; Join ordering uses cardinalities, costs and table masks. A step identifies
;; an index by its edge number, so catalog references stay with the caller.
(provide SCAN PK_LOOKUP INDEX_LOOKUP HASH_JOIN NESTED_LOOP
         SqlJoinSource SqlJoinEdge SqlJoinStep sql-order-joins! sql-stream-joins!
         SqlJoinPredicate SqlJoinTerms sql-join-push! sql-join-step!
         SqlJoinAccess SqlJoinAction sql-join-estimate! sql-join-action!)

(define-struct SqlJoinPredicate #:layout c
  [mask : u64] [lhs : u64] [rhs : u64] [target : i32] [slot : i32]
  [subquery : bool] [used : bool])

(define-struct SqlJoinTerms #:layout c
  [keys : (Array i32 16)] [swapped : (Array bool 16)]
  [count : i32] [driver : i32] [residual : i32] [pushed : i32])

(define-struct SqlJoinSource #:layout c
  [rows : i64] [filtered : i64] [scan-cost : f64] [stream : bool])

(define-struct SqlJoinAccess #:layout c
  [pk-rows : i64] [index-rows : i64] [probe-rows : i64] [union-rows : i64]
  [keys : i32] [branches : i32]
  [point : bool] [bounded : bool] [pk-covered : bool]
  [indexed : bool] [index-covered : bool] [forced : bool]
  [probed : bool] [probe-pk : bool] [unioned : bool] [union-covered : bool] [empty : bool])

(define-struct SqlJoinAction #:layout c
  [method : i32] [stream : bool] [build-right : bool])

(define-struct SqlJoinEdge #:layout c
  [dst : u64] [required : u64] [predicate : i32]
  [pk : bool] [unique : bool] [indexed : bool]
  [index-fanout : f64] [fanout : f64])

(define-struct SqlJoinStep #:layout c
  [table : u64] [method : i32] [edge : u64] [rows : f64] [cost : f64])

;; Match JoinMethod in engine/constants.brk.
(define-const SCAN : i32 0)
(define-const PK_LOOKUP : i32 1)
(define-const INDEX_LOOKUP : i32 2)
(define-const HASH_JOIN : i32 3)
(define-const NESTED_LOOP : i32 4)

(define-fn (table-bit [i : u64]) -> u64 #:inline always
  (if (< i 64) (shl 1 i) 0))

;; Place each single-table WHERE predicate in its scan and retain the
;; input order within that scan. In a chain containing LEFT JOIN, filters
;; on the nullable side or later inputs must see the null-extended rows.
;; A derived source may also be ineligible for predicate pushdown.
(define-fn (sql-join-push! [preds : (Mut (Slice SqlJoinPredicate n))] [n : u64]
                          [allowed : u64] [nullable : u64]
                          [counts : (Mut (Slice i32 nt))] [nt : u64]) -> Unit
  (for-index ([i nt]) (slice-set! counts i 0))
  (for-index ([i n])
    (let* ([p (slice-ref preds i)] [mask (field p mask)] [dst (if (= mask 0) 64 (ctz mask))])
      (set-field! p target -1)
      (set-field! p slot -1)
      (set-field! p used #f)
      (when (and (<= n #x7fffffff) (<= nt 64) (not (field p subquery))
                 (!= (bitand allowed mask) 0) (= (bitand mask (- mask 1)) 0)
                 (= (bitand nullable (bitor mask (- mask 1))) 0) (< dst nt))
        (let ([slot (slice-ref counts dst)])
          (set-field! p target (trunc i32 dst))
          (set-field! p slot slot)
          (set-field! p used #t)
          (slice-set! counts dst (+ slot 1))))
      (slice-set! preds i p))))

;; A key compares columns from the existing row to the new input. The
;; parser's operand order still determines collation and affinity.
(define-fn (step-key! [out : (Mut SqlJoinTerms)] [p : SqlJoinPredicate] [i : u64]
                     [joined : u64] [next : u64]) -> bool
  (let ([a (field p lhs)] [b (field p rhs)] [k (zext u64 (field out count))])
    (when (or (>= k 16) (field p subquery) (= a 0) (= b 0)) (return #f))
    (let ([swap (= a next)])
      (unless (if swap (= (bitand b joined) b)
                       (and (= b next) (= (bitand a joined) a)))
        (return #f))
      (with-view #:mut ([keys out -> keys] [swapped out -> swapped])
        (array-set! keys k (trunc i32 i))
        (array-set! swapped k swap))
      (set-field! out count (trunc i32 (+! k 1)))
      #t)))

;; Schedule newly bound terms once. Prefer the solver's driving edge
;; even when earlier equalities would otherwise fill the 16 key slots.
;; Excess keys remain predicates. A right-only ON condition may filter
;; the inner scan of a LEFT JOIN because the outer row is still emitted
;; on a miss. Other ON conditions must run before null extension.
(define-fn (sql-join-step! [preds : (Mut (Slice SqlJoinPredicate n))] [n : u64]
                          [joined : u64] [key-sources : u64] [candidate : i32] [preferred : i32]
                          [on : bool] [push-right : bool] [out : (Mut SqlJoinTerms)]) -> bool
  (mut-set! out (SqlJoinTerms (array-repeat 0 16) (array-repeat #f 16) 0 -1 0 0))
  (when (or (> n #x7fffffff) (< candidate 0) (>= candidate 64)) (return #f))
  (let* ([next (table-bit (zext u64 candidate))] [bound (bitor joined next)]
         ;; A materialized source moves out of its slot when consumed.
         ;; Its columns remain available for residuals on the joined row.
         [stable (bitand joined key-sources)] [driver (zext u64 preferred)])
    (when (!= (bitand joined next) 0) (return #f))
    (when (and (not on) (>= preferred 0) (< driver n))
      (let ([p (slice-ref preds driver)])
        (when (and (not (field p used)) (step-key! out p driver stable next))
          (set-field! p used #t)
          (set-field! out driver 0)
          (slice-set! preds driver p))))
    (for-index ([i n])
      (let* ([p (slice-ref preds i)] [mask (field p mask)]
             [ready (and (not (field p subquery)) (!= mask 0) (= (bitand mask bound) mask))])
        (set-field! p target -1)
        (set-field! p slot -1)
        (when (and (not (field p used)) (or on ready))
          (set-field! p used #t)
          (cond
            [(and on push-right ready (= mask next))
             (set-field! p target candidate)
             (set-field! p slot (field out pushed))
             (set-field! out pushed (+ (field out pushed) 1))]
            [(and ready (step-key! out p i stable next)) (void)]
            [else
             (set-field! p slot (field out residual))
             (set-field! out residual (+ (field out residual) 1))]))
        (slice-set! preds i p))))
  #t)

;; Cost and cardinality are separate. Even an index too wide to scan
;; can supply a useful estimate for a later join. A primary-key IN list
;; counts probes and cannot prove absence from its row estimate alone.
(define-fn (sql-join-estimate! [out : (Mut SqlJoinSource)] [rows : i64] [filters : i32]
                               [a : (Ref SqlJoinAccess)]) -> bool
  (mut-set! out (SqlJoinSource rows 0 0.0 #f))
  (let ([pk (field a pk-rows)] [idx (field a index-rows)]
        [probes (field a probe-rows)] [branches (field a union-rows)])
    (when (or (= rows 0) (field a empty)
              (and (or (field a point) (field a bounded)) (= pk 0))
              (and (field a indexed) (= idx 0))
              (and (field a probed) (not (field a probe-pk)) (= probes 0))
              (and (field a unioned) (= branches 0)))
      (return #f))
    (when (= filters 0)
      (mut-set! out (SqlJoinSource rows rows (i64->f64 rows) #t))
      (return #t))
    (when (field a point)
      (mut-set! out (SqlJoinSource rows pk 1.5 #f))
      (return #t))
    (var [estimate : i64 rows])
    (var [cost : f64 (i64->f64 rows)])
    (var [scan : bool #t])
    (var [covered : bool #f])
    (when (field a bounded)
      (set! estimate pk)
      (set! covered (field a pk-covered))
      (set! cost (f+ (i64->f64 pk) 1.0))
      (set! scan #f))
    (when (field a indexed)
      (when (< idx estimate)
        (set! estimate idx)
        (set! covered (field a index-covered)))
      (when (or (field a forced) (< rows 64) (<= idx (shr rows 2)))
        (let ([access (f+ (f* (i64->f64 idx) 1.8) 2.0)])
          (when (or scan (field a forced) (f< access cost))
            (set! cost access)
            (set! scan #f)))))
    (when (field a probed)
      (when (< probes estimate)
        (set! estimate probes)
        (set! covered (= filters 1)))
      (let* ([seeks (f* (i64->f64 (sext i64 (field a keys))) 2.0)]
             [access (if (field a probe-pk) seeks (f+ (f* (i64->f64 probes) 1.8) seeks))])
        (when (or scan (f< access cost))
          (set! cost access)
          (set! scan #f))))
    (when (field a unioned)
      (when (< branches estimate)
        (set! estimate branches)
        (set! covered (and (field a union-covered) (= filters 1))))
      (let* ([seeks (f* (i64->f64 (sext i64 (field a branches))) 2.0)]
             [access (f+ (f* (i64->f64 branches) 1.8) seeks)])
        (when (or scan (f< access cost))
          (set! cost access)
          (set! scan #f))))
    (cond [(= estimate rows) (set! estimate (if (< rows 4) 1 (shr rows 2)))]
          [(and (not covered) (> estimate 1)) (set! estimate (shr estimate 1))])
    (mut-set! out (SqlJoinSource rows estimate cost scan))
    #t))

;; Resolve the method after binding the driving edge. Materialized plans
;; know the actual outer cardinality and may switch an unforced index
;; lookup to a hash join. Streaming plans must preserve requested order.
(define-fn (sql-join-action! [out : (Mut SqlJoinAction)] [source : (Ref SqlJoinSource)]
                             [terms : (Ref SqlJoinTerms)] [method : i32] [base : bool]
                             [fanout : f64] [actual : u64] [estimate : f64] [ordered : bool]) -> Unit
  (let ([rows (field source rows)] [keys (field terms count)])
    (var [chosen : i32 method])
    (when (and (or (= method PK_LOOKUP) (= method INDEX_LOOKUP))
               (or (not base) (< (field terms driver) 0) (>= (field terms driver) keys)))
      (set! chosen HASH_JOIN))
    (when (and (= chosen INDEX_LOOKUP) (>= rows 256) (f>= fanout 0.0) (> actual 0))
      (let* ([outer (u64->f64 actual)] [probe (f* outer (f+ 2.5 (f* fanout 1.8)))]
             [hash (f* (f+ (i64->f64 rows) (f* outer 0.6)) 2.5)])
        (when (f> probe hash) (set! chosen HASH_JOIN))))
    (when (and (= chosen HASH_JOIN) (= keys 0)) (set! chosen NESTED_LOOP))
    (let ([stream (and (= chosen HASH_JOIN) base (field source stream)
                       (> actual 0) (> rows 0) (<= actual (zext u64 rows)))]
          [build-right (or ordered (f<= (i64->f64 (field source filtered)) estimate))])
      (mut-set! out (SqlJoinAction chosen stream build-right)))))

(define-fn (positive-rows [rows : i64]) -> f64 #:inline always
  (if (> rows 0) (i64->f64 rows) 1.0))

(define-fn (first-step [source : SqlJoinSource] [i : u64] [ne : u64]) -> SqlJoinStep
  (SqlJoinStep i SCAN ne (positive-rows (field source filtered)) (field source scan-cost)))

;; A reverse edge to a primary or single-column UNIQUE key can supply a
;; fanout estimate when there are no statistics for the forward edge.
(define-fn (effective-fanout [tables : (Ref (Slice SqlJoinSource nt))] [nt : u64]
                            [edges : (Ref (Slice SqlJoinEdge ne))] [ne : u64]
                            [edge : SqlJoinEdge]) -> f64
  (when (f> (field edge fanout) 0.0) (return (field edge fanout)))
  (let ([mask (field edge required)] [dst (field edge dst)])
    (when (and (!= mask 0) (= (bitand mask (- mask 1)) 0) (< dst nt))
      (let ([src (ctz mask)])
        (when (< src nt)
          (for-index ([i ne])
            (let ([rev (slice-ref edges i)])
              (when (and (= (field rev predicate) (field edge predicate))
                         (= (field rev dst) src) (field rev unique))
                (return (f/ (positive-rows (field (slice-ref tables dst) rows))
                            (positive-rows (field (slice-ref tables src) rows)))))))))))
  -1.0)

(define-fn (active-edge? [edge : SqlJoinEdge] [joined : u64] [dst : u64]) -> bool #:inline always
  (and (= (field edge dst) dst) (= (bitand (field edge required) (bitnot joined)) 0)))

;; Prefer joins connected to the current subset. Only start another
;; component when none of the remaining tables is reachable.
(define-fn (join-candidates [edges : (Ref (Slice SqlJoinEdge ne))] [ne : u64]
                           [joined : u64]) -> u64
  (var [neighbors : u64 0])
  (for-index ([i ne])
    (let ([edge (slice-ref edges i)])
      (when (= (bitand (field edge required) (bitnot joined)) 0)
        (set! neighbors (bitor neighbors (table-bit (field edge dst)))))))
  (let ([reachable (bitand neighbors (bitnot joined))])
    (if (= reachable 0) (bitnot joined) reachable)))

(define-fn (extra-selectivity [edges : (Ref (Slice SqlJoinEdge ne))] [ne : u64]
                             [joined : u64] [dst : u64] [rows : f64] [skip : i32]) -> f64
  (var [result : f64 1.0])
  (for-index ([i ne])
    (let ([edge (slice-ref edges i)])
      (when (and (active-edge? edge joined dst) (!= (field edge predicate) skip)
                 (f> (field edge fanout) 0.0))
        (let ([f (f/ (field edge fanout) rows)])
          (when (f< f 1.0) (set! result (f* result f)))))))
  result)

(define-fn (join-rows [r : f64] [limit : f64]) -> f64 #:inline always
  (let ([rows (if (f> r limit) limit r)])
    (if (f< rows 1.0) 1.0 rows)))

(define-fn (join-transition [source : SqlJoinSource] [edges : (Ref (Slice SqlJoinEdge ne))] [ne : u64]
                            [preds : (Ref (Slice u64 np))] [np : u64]
                            [joined : u64] [outer : f64] [dst : u64]) -> SqlJoinStep
  (let* ([rows (positive-rows (field source rows))]
         [est (positive-rows (field source filtered))]
         [ratio (if (> (field source rows) 0) (f/ (i64->f64 (field source filtered)) rows) 1.0)]
         [sel (cond [(f> ratio 1.0) 1.0] [(f< ratio 0.0) 0.0] [else ratio])]
         [cross (f* outer est)])
    ;; ne is the sentinel for an absent driving edge.
    (var [equi : bool #f])
    (var [unique : bool #f])
    (var [pk : u64 ne])
    (var [idx : u64 ne])
    (var [hash : u64 ne])
    (for-index ([i ne])
      (let ([edge (slice-ref edges i)] [ix idx] [hx hash])
        (when (active-edge? edge joined dst)
          (set! equi #t)
          (when (field edge unique) (set! unique #t))
          (when (and (field edge pk) (= pk ne)) (set! pk i))
          (when (and (field edge indexed)
                     (or (>= ix ne)
                         (f< (field edge index-fanout) (field (slice-ref edges ix) index-fanout))))
            (set! idx i))
          (when (and (f> (field edge fanout) 0.0)
                     (or (>= hx ne)
                         (f< (field edge fanout) (field (slice-ref edges hx) fanout))))
            (set! hash i)))))
    (unless equi
      (let* ([bit (table-bit dst)] [new-mask (bitor joined bit)]
             [cost (f+ (field source scan-cost) (f* cross 2.0))])
        (var [has-pred : bool #f])
        (for-index ([i np])
          (let ([mask (slice-ref preds i)])
            (when (and (!= (bitand mask bit) 0) (= (bitand mask (bitnot new-mask)) 0))
              (set! has-pred #t))))
        (return (SqlJoinStep dst NESTED_LOOP ne (join-rows (if has-pred (f* cross 0.5) cross) cross) cost))))
    ;; Pick the least expensive access path. Preserve PK, index, hash
    ;; precedence when two costs are equal.
    (let* ([ix idx]
           [probe (f* outer 0.6)]
           [hash-cost (if (field source stream)
                          (f+ probe (i64->f64 (field source rows)))
                          (f+ (f+ (field source scan-cost) (f* est 0.4)) probe))]
           [limit (if unique (f* outer sel) cross)])
      (var [method : i32 HASH_JOIN])
      (var [driving : u64 hash])
      (var [cost : f64 hash-cost])
      (when (< ix ne)
        (let ([c (f* outer (f+ 2.5 (f* (field (slice-ref edges ix) index-fanout) 1.8)))])
          (when (f<= c cost)
            (set! method INDEX_LOOKUP) (set! driving idx) (set! cost c))))
      (when (< pk ne)
        (let ([c (f* outer 1.5)])
          (when (f<= c cost)
            (set! method PK_LOOKUP) (set! driving pk) (set! cost c))))
      (let* ([chosen driving]
             [r (if (< chosen ne)
                   (let* ([edge (slice-ref edges chosen)]
                          [fan (cond [(= method PK_LOOKUP) 1.0]
                                     [(= method INDEX_LOOKUP) (field edge index-fanout)]
                                     [else (field edge fanout)])]
                          [extra (extra-selectivity edges ne joined dst rows (field edge predicate))])
                     (f* (f* (f* outer fan) sel) extra))
                   (if (f< outer est) outer est))])
        (SqlJoinStep dst method (if (= method HASH_JOIN) ne driving) (join-rows r limit) cost)))))

;; A DP entry describes the best plan ending at this subset, with a
;; back-pointer to the subset before the chosen table was joined.
(define-struct JoinNode #:layout c
  [cost : f64] [prev : u64] [step : SqlJoinStep])

(define-fn (exact-order! [tables : (Ref (Slice SqlJoinSource nt))] [nt : u64]
                         [edges : (Ref (Slice SqlJoinEdge ne))] [ne : u64]
                         [preds : (Ref (Slice u64 np))] [np : u64]
                         [out : (Mut (Slice SqlJoinStep nt))]) -> bool
  #:requires (and (> nt 0) (<= nt 10))
  (with-arena (a)
    (let* ([count : u64 (shl 1 nt)]
           [empty (JoinNode 0.0 0 (SqlJoinStep nt SCAN ne 1.0 0.0))]
           [buf (arena-alloc-slice a count empty)])
      (let-view #:mut ([dp (in-deref buf)])
        (for-index ([i nt])
          (let ([set (table-bit i)]
                [step (first-step (slice-ref tables i) i ne)])
            (when (< set count)
              (slice-set! dp set (JoinNode (field step cost) 0 step)))))
        (for-index ([set count])
          (let* ([node (slice-ref dp set)] [prev-step (field node step)])
            (when (< (field prev-step table) nt)
              (let ([candidates (join-candidates edges ne set)])
                (for-index ([i nt])
                  (let* ([bit (table-bit i)] [next (bitor set bit)])
                    (when (and (!= (bitand candidates bit) 0) (< next count))
                      (let* ([step (join-transition (slice-ref tables i) edges ne preds np
                                                    set (field prev-step rows) i)]
                             [cost (f+ (field node cost) (field step cost))]
                             [old (slice-ref dp next)])
                        (when (or (= (field (field old step) table) nt) (f< cost (field old cost)))
                          (slice-set! dp next (JoinNode cost set step)))))))))))
        (loop ([k : u64 nt] [cur : u64 (- count 1)]) #:invariant (<= k nt)
          (cond
            [(= k 0) (= cur 0)]
            [(or (= cur 0) (>= cur count)) #f]
            [else
             (let* ([node (slice-ref dp cur)] [step (field node step)])
               (when (>= (field step table) nt) (return #f))
               (slice-set! out (- k 1) step)
               (recur (-! k 1) (field node prev)))]))))))

;; For larger joins try all starts up to 24 tables, then eight small
;; inputs and four high-degree inputs. Ties use scan cost and input order.
(define-fn (greedy-start [tables : (Ref (Slice SqlJoinSource nt))] [nt : u64]
                         [degree : (Ref (Array u64 64))] [used : u64] [which : u64]) -> u64
  #:requires (<= nt 64)
  (when (<= nt 24) (return which))
  (var [best : u64 nt])
  (for-index ([i nt])
    (when (= (bitand used (table-bit i)) 0)
      (let ([j best])
        (if (or (>= j nt) (>= j 64))
            (set! best i)
            (let* ([x (slice-ref tables i)] [y (slice-ref tables j)]
                   [cheaper (f< (field x scan-cost) (field y scan-cost))])
              (if (< which 8)
                  (when (or (< (field x filtered) (field y filtered))
                            (and (= (field x filtered) (field y filtered)) cheaper))
                    (set! best i))
                  (when (or (> (array-ref degree i) (array-ref degree j))
                            (and (= (array-ref degree i) (array-ref degree j)) cheaper))
                    (set! best i))))))))
  best)

(define-fn (greedy-order! [tables : (Ref (Slice SqlJoinSource nt))] [nt : u64]
                          [edges : (Ref (Slice SqlJoinEdge ne))] [ne : u64]
                          [preds : (Ref (Slice u64 np))] [np : u64]
                          [out : (Mut (Slice SqlJoinStep nt))]) -> bool
  #:requires (and (> nt 0) (<= nt 64))
  (let* ([empty (SqlJoinStep nt SCAN ne 0.0 0.0)]
         [steps (array-repeat empty 64)]
         [degree (array-repeat (zext u64 0) 64)]
         [starts : u64 (if (<= nt 24) nt 12)])
    (for-index ([i ne])
      (let ([dst (field (slice-ref edges i) dst)])
        (when (< dst 64)
          (array-set! degree dst (+ (array-ref degree dst) 1)))))
    (var [best-cost : f64 0.0])
    (var [used : u64 0])
    (for-index ([which starts])
      (let ([first (greedy-start tables nt degree used which)])
        (when (>= first nt) (return #f))
        (set! used (bitor used (table-bit first)))
        (let ([scan (first-step (slice-ref tables first) first ne)])
          (array-set! steps 0 scan)
          (var [cost : f64 (field scan cost)])
          (var [rows : f64 (field scan rows)])
          (var [joined : u64 (table-bit first)])
          (for-index ([k nt])
            (when (and (> k 0) (or (= which 0) (f< cost best-cost)))
              (let ([candidates (join-candidates edges ne joined)])
                (var [best : SqlJoinStep empty])
                (for-index ([i nt])
                  (when (!= (bitand candidates (table-bit i)) 0)
                    (let ([step (join-transition (slice-ref tables i) edges ne preds np joined rows i)])
                      (when (or (= (field best table) nt) (f< (field step cost) (field best cost))
                                (and (f= (field step cost) (field best cost))
                                     (f< (field step rows) (field best rows))))
                        (set! best step)))))
                (when (>= (field best table) nt) (return #f))
                (array-set! steps k best)
                (set! cost (f+ cost (field best cost)))
                (set! joined (bitor joined (table-bit (field best table))))
                (set! rows (field best rows)))))
          (when (or (= which 0) (f< cost best-cost))
            (set! best-cost cost)
            (for-index ([k nt]) (slice-set! out k (array-ref steps k)))))))
    #t))

;; Resolve fanouts once and filter out predicates already pushed into a
;; single source or containing a subquery. Both solvers use the same graph.
(define-fn (sql-order-joins! [tables : (Ref (Slice SqlJoinSource nt))] [nt : u64]
                             [edges : (Mut (Slice SqlJoinEdge ne))] [ne : u64]
                             [terms : (Ref (Slice SqlJoinPredicate np))] [np : u64]
                             [out : (Mut (Slice SqlJoinStep nt))]) -> bool
  (when (or (= nt 0) (> nt 64) (> ne 256)) (return #f))
  (for-index ([i ne])
    (let ([edge (slice-ref edges i)])
      (when (>= (field edge dst) nt) (return #f))
      (when (f<= (field edge fanout) 0.0)
        (let ([fan (effective-fanout tables nt edges ne edge)])
          (set-field! edge fanout fan)
          (slice-set! edges i edge)))))
  (with-arena (a)
    (let ([buf (arena-alloc-slice a np (zext u64 0))])
      (let-view #:mut ([preds (in-deref buf)])
        (for-index ([i np])
          (let ([p (slice-ref terms i)])
            (unless (or (field p used) (field p subquery))
              (slice-set! preds i (field p mask)))))
        (if (<= nt 10)
            (exact-order! tables nt edges ne preds np out)
            (greedy-order! tables nt edges ne preds np out))))))

;; A streaming join may trade the minimum total cost for an ordered scan
;; or a cheaper first row. Reuse the directed edges of the ordinary plan.
;; An ordered scan ranks methods first, then cost. Without a fixed scan,
;; only chains of primary key lookups and small bounded index joins qualify.
(define-fn (stream-next [sources : (Ref (Slice SqlJoinSource nt))] [nt : u64]
                        [edges : (Ref (Slice SqlJoinEdge ne))] [ne : u64]
                        [placed : u64] [fixed : bool] [indexes : bool]
                        [nested : bool]) -> SqlJoinStep
  (var [best : SqlJoinStep (SqlJoinStep nt NESTED_LOOP ne 0.0 1e30)])
  (for-index ([i ne])
    (let* ([edge (slice-ref edges i)] [dst (field edge dst)])
      (when (and (< dst nt) (= (bitand placed (table-bit dst)) 0)
                 (active-edge? edge placed dst)
                 (or fixed (field edge pk) (and indexes (field edge indexed))))
        (let* ([rows (field (slice-ref sources dst) filtered)]
               [method (cond [(field edge pk) PK_LOOKUP]
                             [(field edge indexed) INDEX_LOOKUP]
                             [else HASH_JOIN])]
               [penalty (f* (i64->f64 rows) 0.000001)]
               [cost (cond [(not fixed) (f+ (if (= method PK_LOOKUP) 1.0 10.0) penalty)]
                           [(= method INDEX_LOOKUP) (f+ (field edge index-fanout) penalty)]
                           [else (positive-rows rows)])])
          ;; Preserve the original table order, then predicate order, on ties.
          (when (or (and fixed (< method (field best method)))
                    (and (or (not fixed) (= method (field best method)))
                         (or (f< cost (field best cost))
                             (and (f= cost (field best cost)) (< dst (field best table))))))
            (set! best (SqlJoinStep dst method i 0.0 cost)))))))
  ;; Only consider cartesian products if no equality is reachable.
  (when (and fixed (= (field best table) nt))
    (for-index ([dst nt])
      (let* ([rows (field (slice-ref sources dst) filtered)] [cost (positive-rows rows)])
        (when (and (= (bitand placed (table-bit dst)) 0) (or nested (<= rows 256))
                   (f< cost (field best cost)))
          (set! best (SqlJoinStep dst NESTED_LOOP ne 0.0 cost))))))
  best)

(define-fn (sql-stream-joins! [sources : (Ref (Slice SqlJoinSource nt))] [nt : u64]
                              [edges : (Ref (Slice SqlJoinEdge ne))] [ne : u64]
                              [base : (Ref (Slice SqlJoinStep nt))]
                              [driver : i32] [ordered : bool] [bounded : bool]
                              [offset : u64] [limit : u64]
                              [out : (Mut (Slice SqlJoinStep nt))]) -> bool
  (when (or (< nt 2) (> nt 64) (< driver -1)
            (and (>= driver 0) (>= (zext u64 driver) nt)))
    (return #f))
  (var [hash : bool #f])
  (var [nested : bool bounded])
  (for-index ([i nt])
    (when (> i 0)
      (let ([method (field (slice-ref base i) method)])
        (when (= method HASH_JOIN) (set! hash #t))
        (when (= method NESTED_LOOP) (set! nested #t)))))
  (when (and (< driver 0) (not hash)) (return #f))
  (for-index ([i ne])
    (when (>= (field (slice-ref edges i) dst) nt) (return #f)))
  (let* ([fixed (>= driver 0)]
         [indexes (and bounded (not ordered) (<= offset 500) (<= limit (- 500 offset)))]
         [steps (array-repeat (SqlJoinStep nt SCAN ne 0.0 0.0) 64)])
    (var [found : bool #f])
    (var [best : f64 0.0])
    (for-index ([start nt])
      (when (or (not fixed) (= start (zext u64 driver)))
        (let ([rows (positive-rows (field (slice-ref sources start) filtered))])
          (array-set! steps 0 (SqlJoinStep start SCAN ne rows 0.0))
          (var [placed : u64 (table-bit start)])
          (var [complete : bool #t])
          (var [score : f64 rows])
          (for-index ([k nt])
            (when (and (> k 0) complete)
              (let* ([step (stream-next sources nt edges ne placed fixed indexes nested)]
                     [dst (field step table)])
                (if (>= dst nt)
                    (set! complete #f)
                    (begin
                      (array-set! steps k (SqlJoinStep dst (field step method) (field step edge) rows 0.0))
                      (set! placed (bitor placed (table-bit dst)))
                      (set! score (f+ score (f* (field step cost) 100.0))))))))
          (when (and complete (or (not found) (f< score best)))
            (set! found #t)
            (set! best score)
            (for-index ([i nt]) (slice-set! out i (array-ref steps i)))))))
    found))
