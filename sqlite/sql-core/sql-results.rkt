#lang bedrock

;; Owned materialized rows, including prepared literals. Streaming
;; cursors lend storage instead. A cell's byte span has the same
;; layout as the SQL ABI value, with a terminator outside its logical length.
(require bedrock/std/vec "../common/sql-cell.rkt" (only-in bedrock/std/cstring CString) "sql-order.rkt" "../runtime/sql-sets.rkt"
         (only-in "../storage/time-slice.rkt" time-slice-check! time-slice-tick!)
         (only-in "../runtime/sql-rows.rkt" SqlCollate OrderRule)
         (only-in "../format/value.rkt" sql-cmp-fields)
         (only-in "../runtime/volcano-expr.rkt" BvCell))
(provide SqlResultColumn SqlResultCell SqlResultRow SqlResultRows sql-results-reserve! sql-results-drop!
         sql-null-cell sql-number-cell sql-cell-bytes sql-result-buffer sql-result-copy sql-result-zeros
         sql-result-row-new sql-result-row-drop! sql-result-probe! sql-result-rowset
         sql-results-distinct! sql-results-ordered-distinct! sql-results-filter!
         sql-results-append! sql-results-transfer! sql-results-recycle!
         sql-results-push! sql-results-alloc-row! sql-results-pop!
         sql-results-push-empty! sql-results-push-clone! sql-results-clone-all!
         sql-results-push-pair! sql-results-push-left-vals!
         sql-results-put! sql-results-take! sql-results-swap! sql-results-limit! sql-results-sort!)

(define-struct SqlResultColumn #:layout c
  [table : CString] [name : CString] [affinity : u8] [collation : u8]
  [rowid : bool] [hidden : bool])

(define-struct SqlResultRow #:layout c
  [values : (BoxedSlice SqlResultCell)] [rowid : i64] [has-rowid : bool])

(define-struct SqlResultRows #:layout c [rows : (Vec SqlResultRow)])

(define-fn (empty-result-values) -> (BoxedSlice SqlResultCell)
  (vec-into-boxed-slice (vec-new #:types (SqlResultCell))))

(define-fn (sql-number-cell [v : BvCell]) -> SqlResultCell #:inline always
  (SqlResultCell (field v tag) #f (field v subtype) #f (val-num-of (field v tag) (field v ival) (field v fval))
                 (vec-into-boxed-slice (vec-new #:types (u8)))))

;; Initialize every slot before lending the row to an expression evaluator.
;; A failed expression can release the whole row without counting writes.
(define-fn (sql-result-row-new [width : u64]) -> SqlResultRow
  (let ([cells (vec-with-cap #:types (SqlResultCell) width)])
    (for-index ([_i width]) (vec-push! cells (sql-null-cell)))
    (SqlResultRow (vec-into-boxed-slice cells) 0 #f)))

(define-fn (sql-result-row-drop! [row : (Mut SqlResultRow)]) -> Unit
  (mut-set! row (SqlResultRow (empty-result-values) 0 #f)))

(define-fn (sql-results-reserve! [s : (Mut SqlResultRows)] [capacity : u64]) -> Unit
  (with-view #:mut ([rows s -> rows]) (vec-ensure-cap! rows capacity)))

;; Releases the rows from `keep` on. Freeing many rows takes long, so other
;; statements can run in between.
(define-fn (drop-rows-from! [rows : (Mut (Vec SqlResultRow))] [keep : u64]) -> Unit
  (loop ()
    (let ([n (vec-len rows)])
      (when (> n keep)
        (vec-truncate! rows (if (> (- n keep) 1024) (- n 1024) keep))
        (time-slice-check!)
        (recur)))))

(define-fn (sql-results-drop! [s : (Mut SqlResultRows)]) -> Unit
  (with-view #:mut ([rows s -> rows]) (drop-rows-from! rows 0))
  (set-field! s rows (vec-new #:types (SqlResultRow))))

(define-fn (move-row! [row : (Mut SqlResultRow)] [keep-id : bool]) -> SqlResultRow
  (SqlResultRow (replace-field! row values (empty-result-values))
                (if keep-id (field row rowid) 0)
                (and keep-id (field row has-rowid))))

;; The common append path always adds one new descriptor.
(define-fn (sql-results-push! [s : (Mut SqlResultRows)] [row : (Mut SqlResultRow)]) -> Unit
  (with-view #:mut ([rows s -> rows]) (vec-push! rows (move-row! row #t))))

(define-fn (sql-results-alloc-row! [s : (Mut SqlResultRows)] [width : u64]
                                   [rowid : i64] [has-rowid : bool]) -> Unit
  (let ([cells (vec-with-cap #:types (SqlResultCell) width)])
    (for-index ([_i width]) (vec-push! cells (sql-null-cell)))
    (use-view #:mut [rows s -> rows])
    (vec-push! rows (SqlResultRow (vec-into-boxed-slice cells) rowid has-rowid))))

(define-fn (sql-results-pop! [s : (Mut SqlResultRows)]) -> Unit
  (use-view #:mut [rows s -> rows])
  (ignore (vec-pop! rows)))

(define-fn (clone-row [row : (Ref SqlResultRow)] [keep-id : bool]) -> SqlResultRow
  (use-view [values row -> values])
  (use-view [(vs width) (boxed-slice-view values)])
  (let ([cells (vec-with-cap #:types (SqlResultCell) width)])
    (for-index ([i width])
      (use-view [v (slice-at vs i)])
      (vec-push! cells (sql-cell-clone v)))
    (SqlResultRow (vec-into-boxed-slice cells)
                  (if keep-id (field row rowid) 0)
                  (and keep-id (field row has-rowid)))))

(define-fn (sql-results-push-empty! [s : (Mut SqlResultRows)]) -> Unit
  (use-view #:mut [rows s -> rows])
  (vec-push! rows (SqlResultRow (empty-result-values) 0 #f)))

(define-fn (sql-results-push-clone! [dst : (Mut SqlResultRows)] [src : (Ref SqlResultRows)]
                                    [slot : u64] [keep-id : bool]) -> bool
  (use-view [from src -> rows])
  (use-view [(xs n) (vec-slice from)])
  (when (>= slot n) (return #f))
  (let ([cloned (begin (use-view [row (slice-at xs slot)]) (clone-row row keep-id))])
    (use-view #:mut [to dst -> rows])
    (vec-push! to cloned)
    #t))

(define-fn (sql-results-clone-all! [dst : (Mut SqlResultRows)] [src : (Ref SqlResultRows)]) -> Unit
  (use-view [from src -> rows])
  (use-view [(xs n) (vec-slice from)])
  (use-view #:mut [to dst -> rows])
  (vec-reserve! to n)
  (for-index ([i n])
    (use-view [row (slice-at xs i)])
    (vec-push! to (clone-row row #t))))

(define-fn (skip-join-col? [skip : u64] [i : u64]) -> bool #:inline always
  (and (< i 64) (!= (bitand skip (shl 1 i)) 0)))

(define-fn (sql-results-push-pair! [dst : (Mut SqlResultRows)]
                                   [left : (Ref SqlResultRows)] [lr : u64]
                                   [right : (Ref SqlResultRows)] [rr : u64]
                                   [right-null : bool] [rnc : u64] [skip : u64]) -> bool
  (use-view [ls left -> rows] [rs right -> rows])
  (use-view [(lxs ln) (vec-slice ls)] [(rxs rn) (vec-slice rs)])
  (when (>= lr ln) (return #f))
  (when (and (not right-null) (>= rr rn)) (return #f))
  (use-view [lrow (slice-at lxs lr)])
  (use-view [lvals lrow -> values])
  (use-view [(lvs lw) (boxed-slice-view lvals)])
  (when (> rnc (- #xffffffffffffffff lw)) (return #f))
  (let ([cells (vec-with-cap #:types (SqlResultCell) (+ lw rnc))])
    (for-index ([i lw])
      (use-view [v (slice-at lvs i)])
      (vec-push! cells (sql-cell-clone v)))
    (if right-null
        (for-index ([k rnc])
          (when (not (skip-join-col? skip k))
            (vec-push! cells (sql-null-cell))))
        (begin
          (when (>= rr rn) (return #f))
          (use-view [rrow (slice-at rxs rr)])
          (use-view [rvals rrow -> values])
          (use-view [(rvs rw) (boxed-slice-view rvals)])
          (when (!= rw rnc) (return #f))
          (for-index ([k rw])
            (when (not (skip-join-col? skip k))
              (use-view [v (slice-at rvs k)])
              (vec-push! cells (sql-cell-clone v))))))
    (use-view #:mut [to dst -> rows])
    (vec-push! to (SqlResultRow (vec-into-boxed-slice cells) 0 #f))
    #t))

(define-fn (sql-results-push-left-vals! [dst : (Mut SqlResultRows)]
                                        [left : (Ref SqlResultRows)] [lr : u64]
                                        [rvals : (Ref (Slice SqlResultCell rnc))] [rnc : u64]) -> bool
  (use-view [ls left -> rows])
  (use-view [(lxs ln) (vec-slice ls)])
  (when (>= lr ln) (return #f))
  (use-view [lrow (slice-at lxs lr)])
  (use-view [lvals lrow -> values])
  (use-view [(lvs lw) (boxed-slice-view lvals)])
  (when (> rnc (- #xffffffffffffffff lw)) (return #f))
  (let ([cells (vec-with-cap #:types (SqlResultCell) (+ lw rnc))])
    (for-index ([i lw])
      (use-view [v (slice-at lvs i)])
      (vec-push! cells (sql-cell-clone v)))
    (for-index ([k rnc])
      (use-view [v (slice-at rvals k)])
      (vec-push! cells (sql-cell-clone v)))
    (use-view #:mut [to dst -> rows])
    (vec-push! to (SqlResultRow (vec-into-boxed-slice cells) 0 #f))
    #t))

;; Results append densely. Recursive CTE queues also recycle slots that
;; were vacated by a take. A failed insertion leaves its input untouched.
(define-fn (sql-results-put! [s : (Mut SqlResultRows)] [slot : u64] [row : (Mut SqlResultRow)]) -> bool
  (put-row! s slot row #t))

(define-fn (put-row! [s : (Mut SqlResultRows)] [slot : u64]
                     [row : (Mut SqlResultRow)] [keep-id : bool]) -> bool
  (let ([n (with-view ([rows s -> rows]) (vec-len rows))])
    (when (> slot n) (return #f))
    (let ([value (move-row! row keep-id)])
      (with-view #:mut ([rows s -> rows])
        (if (= slot n)
            (begin (vec-push! rows value) #t)
            (vec-set! rows slot value))))))

(define-fn (sql-results-take! [s : (Mut SqlResultRows)] [slot : u64]
                              [out : (Mut SqlResultRow)]) -> bool
  (with-view #:mut ([rows s -> rows])
    (match (vec-replace! rows slot (SqlResultRow (empty-result-values) 0 #f))
      [(VecSome row) (mut-set! out row) #t]
      [(VecNone) #f])))

;; Move a CTE row directly between a queue slot and the working set.
;; The source retains an empty slot even if the destination grows.
(define-fn (sql-results-transfer! [dst : (Mut SqlResultRows)] [to : u64]
                                  [src : (Mut SqlResultRows)] [from : u64]) -> bool
  (with-view #:mut ([rows src -> rows])
    (let-view ([(xs n) (vec-mut-slice rows)])
      (and (< from n)
           (let-view #:mut ([row (slice-at xs from)])
             (put-row! dst to row #f))))))

;; Move a suffix in order, dropping the skipped prefix and keeping
;; the source allocation available for the next recursive generation.
(define-fn (sql-results-append! [dst : (Mut SqlResultRows)] [src : (Mut SqlResultRows)]
                                [off : u64] [keep-id : bool]) -> bool
  (with-view #:mut ([to dst -> rows] [from src -> rows])
    (let ([n (vec-len from)])
      (and (<= off n)
           (<= (- n off) (- #xffffffffffffffff (vec-len to)))
           (begin
             (vec-reserve! to (- n off))
             (let-view ([(xs count) (vec-mut-slice from)])
               (for-index ([i count])
                 (when (>= i off)
                   (let-view #:mut ([row (slice-at xs i)])
                     (vec-push! to (move-row! row keep-id))))))
             (vec-clear! from)
             #t)))))

;; A prepared point read reuses its cell storage. Release every byte
;; allocation before returning the cleared row to the prepared statement.
(define-fn (sql-results-recycle! [s : (Mut SqlResultRows)] [out : (Mut SqlResultRow)]) -> bool
  (with-view #:mut ([rows s -> rows])
    (and (= (vec-len rows) 1)
         (match (vec-pop! rows)
           [(VecSome row)
            (with-view #:mut ([cells row -> values])
              (let-view ([(xs n) (boxed-slice-mut-view cells)])
                (for-index ([i n])
                  (let-view #:mut ([v (slice-at xs i)])
                    (mut-set! v (sql-null-cell))))))
            (mut-set! out row)
            #t]
           [(VecNone) #f]))))

(define-fn (sql-results-swap! [s : (Mut SqlResultRows)] [i : u64] [j : u64]) -> bool
  (with-view #:mut ([rows s -> rows]) (vec-swap! rows i j)))

;; Move the surviving interval to the front. Every discarded row still
;; occurs exactly once in the suffix, even when the ranges overlap.
(define-fn (sql-results-limit! [s : (Mut SqlResultRows)] [off : u64] [keep : u64]) -> bool
  (with-view #:mut ([rows s -> rows])
    (let ([n (vec-len rows)])
      (and (<= off n) (<= keep (- n off))
           (begin
             (when (> off 0)
               (for-index ([i keep]) (ignore (vec-swap! rows i (+ off i)))))
             (drop-rows-from! rows keep)
             #t)))))

;; Positional ORDER BY needs no second copy of the projected keys.
;; The sort borrows the rows until it finishes computing the permutation.
(define-fn (projected-compare [a : (Ref SqlResultCell)] [b : (Ref SqlResultCell)]
                              [rule : OrderRule]) -> i32
  (let ([ta (field a tag)] [tb (field b tag)] [nulls (field rule nulls)])
    (when (and (!= ta tb) (or (= ta 5) (= tb 5)))
      (when (= nulls 1) (return (if (= ta 5) -1 1)))
      (when (= nulls 2) (return (if (= ta 5) 1 -1))))
    (let ([c (compare-cells a b (field rule coll))])
      (if (field rule desc) (- 0 c) c))))

(define-fn (projected-row-compare [xs : (Ref (Slice SqlResultRow n))] [n : u64]
                                  [bindings : (Ref (Slice OrderBinding nb))] [nb : u64]
                                  [rules : (Ref (Slice OrderRule nr))] [nr : u64]
                                  [i : u64] [j : u64]) -> i32
  (if (and (< i n) (< j n))
      (let-view ([a (slice-at xs i)] [b (slice-at xs j)])
        (with-view ([av a -> values] [bv b -> values])
          (let-view ([(vs nv) (boxed-slice-view av)] [(ws nw) (boxed-slice-view bv)])
            (loop ([k : u64 0])
              (if (and (< k nb) (< k nr))
                  (let ([col (zext u64 (field (slice-ref bindings k) output))])
                    (if (and (< col nv) (< col nw))
                        (let ([c (let-view ([v (slice-at vs col)] [w (slice-at ws col)])
                                   (projected-compare v w (slice-ref rules k)))])
                          (if (= c 0) (recur (+ k 1)) c))
                        0))
                  0)))))
      0))

(define-fn (projected-moves [s : (Ref SqlResultRows)] [order : (Ref SqlOrder)]) -> SqlOrderMoves
  #:effects (SqlCheckInterrupt)
  (with-view ([rows s -> rows] [bs order -> bindings] [rs order -> rules])
    (let-view ([(xs n) (vec-slice rows)] [(bindings nb) (vec-slice bs)] [(rules nr) (vec-slice rs)])
      (let ([width (sql-order-row-width order)])
        (if (and (= nb nr)
                 (loop ([i : u64 0])
                   (or (>= i n)
                       (and (let-view ([row (slice-at xs i)])
                              (with-view ([vs row -> values]) (>= (boxed-slice-len vs) width)))
                            (recur (+ i 1))))))
            (handle (sql-order-moves-by n)
              [(SqlOrderCompare i j) (projected-row-compare xs n bindings nb rules nr i j)])
            (SqlOrderMoves (vec-new #:types (u64)) 0 0 #f))))))

(define-fn (sql-results-sort! [s : (Mut SqlResultRows)] [order : (Ref SqlOrder)]) -> bool
  #:effects (SqlCollate SqlCheckInterrupt)
  (let ([n (with-view ([rows s -> rows]) (vec-len rows))])
    (when (<= n 1) (return #t))
    (let ([moves (if (> (sql-order-row-width order) 0)
                     (projected-moves s order)
                     (sql-order-moves order n))]
          [pair (SqlRowSwap 0 0)])
      (loop ([step : u64 0])
        (time-slice-tick!)
        (when (and (= (bitand step 63) 0) (perform SqlCheckInterrupt))
          (return #f))
        (let ([rc (sql-order-next! moves pair)])
          (cond [(= rc 0) #t]
                [(< rc 0) #f]
                [(sql-results-swap! s (field pair a) (field pair b)) (recur (+ step 1))]
                [else #f]))))))

;; DISTINCT and compound queries borrow complete rows for key creation.
;; Each key is canonicalized by the same row set as GROUP BY and CTEs.
(define-fn (sql-result-probe! [keys : (Mut SqlRowSet)] [row : (Ref SqlResultRow)] [insert : bool]) -> i64
  #:effects (SqlCollate)
  (with-view ([values row -> values])
    (let-view ([(vs width) (boxed-slice-view values)])
      (for-index ([i width])
        (let-view ([v (slice-at vs i)])
          (with-view ([data v -> data])
            (let-view ([(bs size) (boxed-slice-view data)])
              (sql-rowset-key! keys (field v tag) (field v i) (field v f) bs size)))))
      (sql-rowset-finish! keys insert))))

(define-fn (probe-row! [keys : (Mut SqlRowSet)] [rows : (Ref (Vec SqlResultRow))]
                       [index : u64] [insert : bool]) -> i64
  #:effects (SqlCollate)
  (let-view ([(xs n) (vec-slice rows)])
    (if (< index n) (let-view ([row (slice-at xs index)]) (sql-result-probe! keys row insert)) -2)))

;; DISTINCT, UNION and compound filters all use the result schema on
;; the left. The hash path stores just the rules needed by its key set.
(define-fn (sql-result-rowset [cols : (Ref (Slice SqlResultColumn width))] [width : u64]
                          [hint : u64]) -> SqlRowSet
  (let ([rules (vec-with-cap #:types (OrderRule) width)])
    (for-index ([i width])
      (let-view ([col (slice-at cols i)])
        (vec-push! rules (OrderRule #f 0 (field col collation)))))
    (sql-rowset-rules rules hint)))

;; The set's insertion index is the row's final rank. UNION chooses the
;; last equal representative. SELECT DISTINCT retains the original row
;; and compacts any accompanying ORDER BY keys in lockstep.
(define-fn (distinct-rows! [rows : (Mut (Vec SqlResultRow))]
                           [cols : (Ref (Slice SqlResultColumn width))] [width : u64]
                           [keep-last : bool] [order : (Mut SqlOrder)] [ordered : bool]) -> bool
  #:effects (SqlCollate SqlCheckInterrupt)
  (let* ([n (vec-len rows)] [keys (sql-result-rowset cols width n)])
    (loop ([i : u64 0] [w : u64 0])
      (time-slice-tick!)
      (when (and (= (bitand i 63) 0) (perform SqlCheckInterrupt))
        (return #f))
      (if (< i n)
          (let ([id (probe-row! keys rows i #t)])
            (cond
              [(>= id 0)
               (and (or (not keep-last) (vec-swap! rows (zext u64 id) i))
                    (recur (+ i 1) w))]
              [(= id -1)
               (and (or (= w i)
                        (and (vec-swap! rows w i)
                             (or (not ordered) (sql-order-keep! order i w))))
                    (recur (+ i 1) (+ w 1)))]
              [else #f]))
          (and (or (not ordered) (sql-order-trim! order w))
               (begin (drop-rows-from! rows w) #t))))))

(define-fn (sql-results-distinct! [s : (Mut SqlResultRows)]
                                  [cols : (Ref (Slice SqlResultColumn width))] [width : u64]
                                  [keep-last : bool]) -> bool
  #:effects (SqlCollate SqlCheckInterrupt)
  (let ([empty (sql-order-new 0 0)])
    (with-view #:mut ([rows s -> rows])
      (distinct-rows! rows cols width keep-last empty #f))))

(define-fn (sql-results-ordered-distinct! [s : (Mut SqlResultRows)]
                                          [cols : (Ref (Slice SqlResultColumn width))] [width : u64]
                                          [order : (Mut SqlOrder)]) -> bool
  #:effects (SqlCollate SqlCheckInterrupt)
  (with-view #:mut ([rows s -> rows])
    (distinct-rows! rows cols width #f order (= (sql-order-row-width order) 0))))

;; Merge already ordered operands under built-in collations. The hash
;; path below handles unordered rows and application-defined collations.
(define-fn (compare-cells [a : (Ref SqlResultCell)] [b : (Ref SqlResultCell)] [coll : u8]) -> i32
  #:inline always
  (when (and (= (field a tag) 1) (= (field b tag) 1))
    (let ([x (field a i)] [y (field b i)])
      (return (cond [(< x y) -1] [(> x y) 1] [else 0]))))
  (when (and (= (field a tag) 3) (= (field b tag) 3)
             (= (field a subtype) 69) (= (field b subtype) 69))
    (let* ([ua (zext u64 (field a i))] [ub (zext u64 (field b i))]
           [ta (shr ua 32)] [tb (shr ub 32)])
      (when (and (!= ta 0) (= ta tb))
        (let ([oa (bitand ua #xFFFFFFFF)] [ob (bitand ub #xFFFFFFFF)])
          (return (cond [(< oa ob) -1] [(> oa ob) 1] [else 0]))))))
  (with-view ([ab a -> data] [bb b -> data])
    (let-view ([(xs n) (boxed-slice-view ab)] [(ys m) (boxed-slice-view bb)])
      (sql-cmp-fields (field a tag) (field a i) (field a f) xs n
                      (field b tag) (field b i) (field b f) ys m coll))))

(define-fn (compare-rows [left : (Ref (Vec SqlResultRow))] [i : u64]
                         [right : (Ref (Vec SqlResultRow))] [j : u64]
                         [cols : (Ref (Slice SqlResultColumn width))] [width : u64]) -> i32
  (let-view ([(xs n) (vec-slice left)] [(ys m) (vec-slice right)])
    (if (and (< i n) (< j m))
        (let-view ([a (slice-at xs i)] [b (slice-at ys j)])
          (with-view ([av a -> values] [bv b -> values])
            (let-view ([(vs na) (boxed-slice-view av)] [(ws nb) (boxed-slice-view bv)])
              (loop ([k : u64 0])
                (if (and (< k width) (< k na) (< k nb))
                    (let ([c (let-view ([v (slice-at vs k)] [w (slice-at ws k)]
                                          [col (slice-at cols k)])
                               (compare-cells v w (field col collation)))])
                      (if (= c 0) (recur (+ k 1)) c))
                    0)))))
        0)))

;; Return 1 if rows are ordered with matching width, 0 if unordered or
;; mismatched width, and -1 if interrupted.
(define-fn (ordered-rows? [rows : (Ref (Vec SqlResultRow))]
                          [cols : (Ref (Slice SqlResultColumn width))] [width : u64]) -> i32
  #:effects (SqlCheckInterrupt)
  (let-view ([(xs n) (vec-slice rows)])
    (loop ([i : u64 0])
      (time-slice-tick!)
      (when (and (= (bitand i 63) 0) (perform SqlCheckInterrupt))
        (return -1))
      (cond
        [(>= i n) 1]
        [(and (let-view ([row (slice-at xs i)])
                (with-view ([vs row -> values]) (= (boxed-slice-len vs) width)))
              (or (= i 0) (<= (compare-rows rows (- i 1) rows i cols width) 0)))
         (recur (+ i 1))]
        [else 0]))))

(define-fn (merge-rows! [left : (Mut (Vec SqlResultRow))] [right : (Ref (Vec SqlResultRow))]
                        [cols : (Ref (Slice SqlResultColumn width))] [width : u64] [keep-found : bool]) -> bool
  #:effects (SqlCheckInterrupt)
  (let ([n (vec-len left)] [m (vec-len right)])
    (loop ([i : u64 0] [j : u64 0] [w : u64 0] [step : u64 0])
      (time-slice-tick!)
      (when (and (= (bitand step 63) 0) (perform SqlCheckInterrupt))
        (return #f))
      (if (< i n)
          (let ([c (if (< j m) (compare-rows left i right j cols width) -1)])
            (cond
              [(> c 0) (recur i (+ j 1) w (+ step 1))]
              [(and (= (= c 0) keep-found)
                    (or (= w 0) (!= (compare-rows left (- w 1) left i cols width) 0)))
               (and (or (= w i) (vec-swap! left w i))
                    (recur (+ i 1) j (+ w 1) (+ step 1)))]
              [else (recur (+ i 1) j w (+ step 1))]))
          (begin (drop-rows-from! left w) #t)))))

(define-fn (hash-filter! [left : (Mut (Vec SqlResultRow))] [right : (Ref (Vec SqlResultRow))]
                         [cols : (Ref (Slice SqlResultColumn width))] [width : u64] [keep-found : bool]) -> bool
  #:effects (SqlCollate SqlCheckInterrupt)
  (let* ([n (vec-len left)] [m (vec-len right)] [keys (sql-result-rowset cols width m)])
    (for-index ([j m])
      (time-slice-tick!)
      (when (and (= (bitand j 63) 0) (perform SqlCheckInterrupt))
        (return #f))
      (when (< (probe-row! keys right j #t) -1) (return #f)))
    (loop ([i : u64 0] [w : u64 0])
      (time-slice-tick!)
      (when (and (= (bitand i 63) 0) (perform SqlCheckInterrupt))
        (return #f))
      (if (< i n)
          (let ([id (probe-row! keys left i #f)])
            (cond
              [(< id -1) #f]
              [(= (>= id 0) keep-found)
               (and (or (= w i) (vec-swap! left w i))
                    (recur (+ i 1) (+ w 1)))]
              [else (recur (+ i 1) w)]))
          (begin (drop-rows-from! left w) #t)))))

;; Return 1 for an ordered merge, 0 for a hash filter and -1 for invalid
;; row shapes or interrupt. The caller can omit a redundant ascending positional sort.
(define-fn (sql-results-filter! [dst : (Mut SqlResultRows)] [src : (Ref SqlResultRows)]
                                [cols : (Ref (Slice SqlResultColumn width))] [width : u64]
                                [keep-found : bool]) -> i32
  #:effects (SqlCollate SqlCheckInterrupt)
  (with-view #:mut ([left dst -> rows])
    (with-view ([right src -> rows])
      (let ([builtin-coll
             (loop ([i : u64 0])
               (or (>= i width)
                   (and (let-view ([col (slice-at cols i)]) (<= (field col collation) 2))
                        (recur (+ i 1)))))])
        (let ([ord (if builtin-coll
                       (let ([lo (ordered-rows? left cols width)])
                         (if (= lo 1) (ordered-rows? right cols width) lo))
                       0)])
          (cond
            [(< ord 0) -1]
            [(= ord 1) (if (merge-rows! left right cols width keep-found) 1 -1)]
            [(hash-filter! left right cols width keep-found)
             (let ([empty (sql-order-new 0 0)])
               (if (or (<= (vec-len left) 1)
                       (distinct-rows! left cols width #f empty #f)) 0 -1))]
            [else -1]))))))
