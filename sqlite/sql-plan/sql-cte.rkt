#lang bedrock

;; A recursive SELECT owns its pending rows and scheduler together. UNION
;; retains every key ever accepted, including rows discarded by OFFSET.
;; An ordered traversal exposes exactly one row to the recursive terms.
(require bedrock/std/vec bedrock/std/cstring bedrock/std/optional-box
         "../sql-core/sql-results.rkt" "../sql-core/sql-queue.rkt" "../runtime/sql-sets.rkt"
         (only-in "../sql-core/sql-tree.rkt" SqlCte SqlTerm SqlExpr)
         (only-in "../sql-core/sql-plan-expr.rkt" sql-integer?)
         (only-in "../common/sql-text.rkt" slice-cmp-nocase)
         (only-in "../sql-core/sql-result-columns.rkt" SqlResultColumns)
         (only-in "../runtime/sql-rows.rkt" SqlCollate OrderRule))
(provide CteEntry SqlCteScope sql-cte-scope sql-cte-begin! sql-cte-lookup sql-cte-publish!
         sql-cte-columns! sql-cte-rename!
         SqlRecursion sql-recursion-new sql-recursion-rule! sql-recursion-key!
         sql-recursion-accept! sql-recursion-push! sql-recursion-fifo!
         CteCollation CtePriority sql-recursion-enqueue!
         sql-cte-pair sql-cte-borrow! sql-recursion-project!
         sql-recursion-len sql-recursion-next! sql-recursion-finish! sql-recursion-bytes)

;; Entries stay at a fixed address while nested SELECTs use their views.
;; Only the active recursive entry can read itself before publication.
;; T is a non-owning descriptor used by the expression evaluator.
(define-struct CteEntry #:forall (T) #:layout c
  [name : CString] [cols : SqlResultColumns] [rows : SqlResultRows] [view : T])
(define-struct SqlCteScope #:forall (T) #:layout c
  [entries : (BoxedSlice (CteEntry T))] [done : u64] [active : bool] [recursive : bool])

(define-fn (sql-cte-scope #:forall (T)
             [defs : (Ref (Slice SqlCte n))] [n : u64] [empty : (Fn () -> T)]) -> (SqlCteScope T)
  (let ([entries (vec-with-cap #:types ((CteEntry T)) n)])
    (for-index ([i n])
      (let-view ([def (slice-at defs i)] [name (field def name)])
        (vec-push! entries
          (CteEntry (cstring-clone name)
                    (SqlResultColumns (vec-into-boxed-slice (vec-new #:types (SqlResultColumn))))
                    (SqlResultRows (vec-new #:types (SqlResultRow))) (empty)))))
    (SqlCteScope (vec-into-boxed-slice entries) 0 #f #f)))

(define-fn (sql-cte-begin! #:forall (T R) [scope : (Mut (SqlCteScope T))] [recursive : bool]
             [write : (Fn ([v : (Mut T)]) -> R)] [missing : (Fn () -> R)]) -> R
  (let ([next (field scope done)])
    (when (or (field scope active)
              (>= next (with-view ([xs scope -> entries]) (boxed-slice-len xs))))
      (return (missing)))
    (set-field! scope active #t)
    (set-field! scope recursive recursive)
    (with-view #:mut ([items scope -> entries])
      (let-view ([(xs n) (boxed-slice-mut-view items)])
        (if (< next n)
            (let-view #:mut ([slot (slice-at xs next)] [v (field slot view)]) (write v))
            (missing))))))

(define-fn (sql-cte-lookup #:forall (T R) [scope : (Ref (SqlCteScope T))]
             [name : (Ref (Slice u8 m))] [m : u64] [lend : (Fn ([v : (Ref T)]) -> R)]
             [missing : (Fn () -> R)]) -> R
  (let ([visible (+ (field scope done) (if (field scope recursive) 1 0))])
    (with-view ([items scope -> entries])
      (let-view ([(xs n) (boxed-slice-view items)])
        (loop ([end : u64 (min visible n)])
          (if (= end 0) (missing)
              (let ([i (- end 1)])
                (if (>= i n) (missing)
                    (let-view ([slot (slice-at xs i)] [key (field slot name)])
                      (if (let-view ([(s k) (cstring-view key)])
                            (and (= m k) (= (slice-cmp-nocase s name m) 0)))
                          (with-view ([v slot -> view]) (lend v))
                          (recur i)))))))))))

;; Take the owning columns and rows even after an evaluation error. A
;; scope drop then releases the entire materialized prefix together.
(define-fn (sql-cte-publish! #:forall (T)
             [scope : (Mut (SqlCteScope T))] [cols : (Mut SqlResultColumns)] [rows : (Mut SqlResultRows)]
             [view : (Fn ([c : (Ref SqlResultColumns)] [r : (Ref SqlResultRows)]) -> T)]) -> bool
  (unless (field scope active) (return #f))
  (let ([next (field scope done)])
    (unless
        (with-view #:mut ([items scope -> entries])
          (let-view ([(xs n) (boxed-slice-mut-view items)])
            (and (< next n)
                 (let-view #:mut ([slot (slice-at xs next)])
                   (set-field! slot view (view cols rows))
                   (set-field! slot cols
                     (SqlResultColumns (replace-field! cols values
                       (vec-into-boxed-slice (vec-new #:types (SqlResultColumn))))))
                   (set-field! slot rows
                     (SqlResultRows (replace-field! rows rows (vec-new #:types (SqlResultRow)))))
                   #t))))
      (return #f))
    (set-field! scope done (+ next 1))
    (set-field! scope active #f)
    (set-field! scope recursive #f)
    #t))

(define-fn (sql-cte-rename! [def : (Ref SqlCte)] [cols : (Mut (Slice SqlResultColumn n))] [n : u64])
  -> bool
  (with-view ([names def -> cols])
    (let-view ([(xs m) (boxed-slice-view names)])
      (or (= m 0)
          (and (= m n)
               (begin
                 (for-index ([i m])
                   (let-view ([name (slice-at xs i)])
                     (let-view #:mut ([c (slice-at cols i)])
                       (set-field! c name (cstring-clone name)))))
                 #t))))))

;; Recursive casts and comparisons use the seed affinity and collation.
;; The CTE introduces a fresh scope without hidden rowid columns.
(define-fn (sql-cte-columns! [def : (Ref SqlCte)] [dst : (Mut (Slice SqlResultColumn n))]
                             [src : (Ref (Slice SqlResultColumn n))] [n : u64]) -> bool
  (with-view ([names def -> cols])
    (let-view ([(xs m) (boxed-slice-view names)])
      (and (or (= m 0) (= m n))
           (begin
             (for-index ([i n])
               (let-view ([s (slice-at src i)] [name (field s name)])
                 (let ([key (if (< i m)
                                (let-view ([alias (slice-at xs i)]) (cstring-clone alias))
                                (let-view ([(p len) (cstring-view name)]) (cstring-copy p len)))])
                   (let-view #:mut ([d (slice-at dst i)])
                     (mut-set! d (SqlResultColumn (cstring-null) key (field s affinity)
                                                  (field s collation) #f #f))))))
             #t)))))

(define-struct SqlRecursion #:layout c
  [queue : SqlQueue] [store : SqlResultRows] [seen : SqlRowSet]
  [width : u64] [base : u64] [bytes : u64]
  [offset : u64] [stop : u64] [budget : u64]
  [taken : u64] [emitted : u64] [step : u64]
  [distinct : bool] [ordered : bool])

(define-const UNLIMITED : u64 #xffffffffffffffff)
(define-const MAX_LIMIT : u64 #x7fffffffffffffff)

(define-fn (sat-add [a : u64] [b : u64]) -> u64 #:inline always
  (if (> b (- UNLIMITED a)) UNLIMITED (+ a b)))

(define-fn (sql-recursion-new [cols : (Ref (Slice SqlResultColumn width))] [width : u64]
                              [hint : u64] [distinct : bool] [base : u64]
                              [limit : i64] [offset : i64] [budget : i64]) -> SqlRecursion
  (let* ([off (zext u64 (max offset 0))]
         [stop (if (< limit 0) UNLIMITED (min MAX_LIMIT (+ (zext u64 limit) off)))]
         [seen (if distinct (sql-result-rowset cols width hint)
                   (sql-rowset-rules (vec-new #:types (OrderRule)) 0))])
    (SqlRecursion (sql-queue-new) (SqlResultRows (vec-new #:types (SqlResultRow))) seen
                  width base 0 off stop (if (< budget 0) UNLIMITED (zext u64 budget))
                  0 0 0 distinct #f)))

(define-fn (sql-recursion-rule! [s : (Mut SqlRecursion)] [desc : bool] [nulls : i32]
                                [coll : u8]) -> Unit
  (set-field! s ordered #t)
  (with-view #:mut ([q s -> queue]) (sql-queue-rule! q desc nulls coll)))

(define-fn (sql-recursion-key! [s : (Mut SqlRecursion)] [tag : i32] [i : i64] [f : f64]
                               [data : (Ref (Slice u8 n))] [n : u64]) -> Unit
  (with-view #:mut ([q s -> queue]) (sql-queue-key! q tag i f data n)))

(define-fn (sql-recursion-len [s : (Ref SqlRecursion)]) -> u64
  (with-view ([q s -> queue]) (sql-queue-len q)))

(define-fn (sql-recursion-bytes [s : (Ref SqlRecursion)]) -> u64
  (field s bytes))

;; The ABI supplies the descriptor and value-array sizes. A present text
;; or blob owns its terminator outside the logical slice length.
(define-fn (row-bytes [row : (Ref SqlResultRow)] [base : u64]) -> u64
  (var [size : u64 base])
  (with-view ([values row -> values])
    (let-view ([(xs n) (boxed-slice-view values)])
      (for-index ([i n])
        (let-view ([v (slice-at xs i)])
          (when (and (or (= (field v tag) 3) (= (field v tag) 4)) (not (field v borrowed)))
            (with-view ([data v -> data])
              (set! size (sat-add size (sat-add (boxed-slice-len data) 1)))))))))
  size)

;; Probe while the input still owns its bytes. Duplicates require no
;; ORDER BY evaluation. A priority key error leaves the row at the source.
(define-fn (sql-recursion-accept! [s : (Mut SqlRecursion)] [row : (Ref SqlResultRow)]) -> i32
  #:effects (SqlCollate)
  (unless (= (field s width) (with-view ([xs row -> values]) (boxed-slice-len xs))) (return -1))
  (when (field s distinct)
    (let ([prior (with-view #:mut ([seen s -> seen]) (sql-result-probe! seen row #t))])
      (when (!= prior -1) (return (if (< prior -1) -1 0)))))
  (let ([bytes (row-bytes row (field s base))])
    (set-field! s bytes (sat-add (field s bytes) (if (field s distinct) (sat-add bytes bytes) bytes))))
  1)

(define-fn (sql-recursion-push! [s : (Mut SqlRecursion)] [row : (Mut SqlResultRow)]) -> bool
  #:effects (SqlCollate)
  (unless (= (field s width) (with-view ([xs row -> values]) (boxed-slice-len xs))) (return #f))
  (with-view #:mut ([q s -> queue] [store s -> store])
    (let ([slot (sql-queue-push! q)])
      (and (>= slot 0)
           (begin
             (set-field! row rowid 0)
             (set-field! row has-rowid #f)
             (sql-results-put! store (zext u64 slot) row))))))

;; Positional terms read the input directly. The evaluator is only
;; needed for computed terms, and can update its expression caches.
(define-effect (CteCollation [expr : (Mut SqlExpr)]) -> u8 #:call)
(define-effect (CtePriority [expr : (Mut SqlExpr)] [row : (Ref SqlResultRow)]
                            [first : bool] [out : (Mut SqlResultCell)]) -> bool #:call)

(define-fn (key-index [e : (Ref SqlExpr)] [width : u64]) -> u64
  (let ([pos (field (field e lit) i)])
    (if (and (sql-integer? e) (> pos 0) (<= (zext u64 pos) width))
        (- (zext u64 pos) 1) width)))

(define-fn (priority-rules! [s : (Mut SqlRecursion)] [terms : (Mut (Slice SqlTerm n))] [n : u64]
                            [cols : (Ref (Slice SqlResultColumn width))] [width : u64]) -> bool
  #:effects (CteCollation)
  (var [ok : bool #t])
  (for-index ([i n])
    (let-view #:mut ([term (slice-at terms i)])
      (let ([desc (field term desc)] [nulls (field term nulls-order)])
        (let-view #:mut ([slot (field term expr)] [(es m) (optional-box-mut-view slot)])
          (if (= m 0) (set! ok #f)
              (let-view #:mut ([e (slice-at es 0)])
                (let* ([j (key-index e width)]
                       [coll (if (< j width)
                                 (let-view ([col (slice-at cols j)]) (field col collation))
                                 (perform CteCollation e))])
                  (sql-recursion-rule! s desc nulls coll))))))))
  ok)

(define-fn (priority-key! [s : (Mut SqlRecursion)] [cell : (Ref SqlResultCell)]) -> Unit
  (let-view ([(data n) (sql-cell-bytes cell)])
    (sql-recursion-key! s (field cell tag) (field cell i) (field cell f) data n)))

(define-fn (indexed-key! [s : (Mut SqlRecursion)] [row : (Ref SqlResultRow)] [i : u64]) -> bool
  (with-view ([values row -> values])
    (let-view ([(cells width) (boxed-slice-view values)])
      (and (< i width) (let-view ([v (slice-at cells i)]) (priority-key! s v) #t)))))

(define-fn (enqueue-row! [s : (Mut SqlRecursion)] [row : (Mut SqlResultRow)]
                          [terms : (Mut (Slice SqlTerm n))] [n : u64]) -> i32
  #:effects (CtePriority SqlCollate)
  (let ([accept (sql-recursion-accept! s row)])
    (when (<= accept 0) (return accept)))
  (var [first : bool #t])
  (var [rc : i32 0])
  (for-index ([i n])
    (when (= rc 0)
      (let-view #:mut ([term (slice-at terms i)] [slot (field term expr)]
                       [(es m) (optional-box-mut-view slot)])
        (if (= m 0) (set! rc -1)
            (let-view #:mut ([e (slice-at es 0)])
              (let ([j (key-index e (field s width))])
                (if (< j (field s width))
                    (unless (indexed-key! s row j) (set! rc -1))
                    (let ([value (sql-null-cell)])
                      (if (perform CtePriority e row first value)
                          (priority-key! s value)
                          (set! rc 1))
                      (set! first #f)))))))))
  (if (or (!= rc 0) (sql-recursion-push! s row)) rc -1))

;; Consume a seed or one recursive SELECT result. A failed expression
;; stops evaluation immediately. Remaining rows, duplicate keys and
;; partially evaluated values all have an owner throughout the transfer.
(define-fn (sql-recursion-enqueue! [s : (Mut SqlRecursion)] [src : (Mut SqlResultRows)]
                                   [terms : (Mut (Slice SqlTerm n))] [n : u64]
                                   [cols : (Ref (Slice SqlResultColumn width))] [width : u64]
                                   [seed : bool]) -> i32
  #:effects (CteCollation CtePriority SqlCollate)
  (var [rc : i32 0])
  (if (or (!= width (field s width)) (and seed (not (priority-rules! s terms n cols width))))
      (set! rc -1)
      (with-view #:mut ([rows src -> rows])
        (let-view ([(xs count) (vec-mut-slice rows)])
          (for-index ([i count])
            (when (= rc 0)
              (let-view #:mut ([row (slice-at xs i)])
                (set! rc (enqueue-row! s row terms n))))))))
  (sql-results-drop! src)
  rc)

;; A row-local projection without a stopping condition can append directly
;; to the result, reading one complete generation at a time.
(define-fn (sql-recursion-fifo! [s : (Mut SqlRecursion)] [out : (Mut SqlResultRows)]) -> bool
  (and (not (field s ordered)) (= (field s offset) 0)
       (= (field s stop) UNLIMITED) (= (field s budget) UNLIMITED)
       (= (field s taken) 0) (= (field s step) 0)
       (with-view ([rows out -> rows]) (vec-is-empty rows))
       (begin
         (set-field! s queue (sql-queue-new))
         (mut-set! out (replace-field! s store (SqlResultRows (vec-new #:types (SqlResultRow)))))
         #t)))

(define-fn (take-rows! [s : (Mut SqlRecursion)] [work : (Mut SqlResultRows)] [take : u64]) -> bool
  #:effects (SqlCollate)
  (with-view #:mut ([q s -> queue] [store s -> store])
    (loop ([i : u64 0])
      (or (>= i take)
          (let ([slot (sql-queue-pop! q)])
            (and (>= slot 0) (sql-results-transfer! work i store (zext u64 slot))
                 (recur (+! i 1))))))))

;; 0 is exhausted, 1 feeds recursion, 2 emits the final batch without
;; recursing, and 3 requests a larger lazy materialization. Negative
;; status denotes a caller violating the step/finish protocol.
(define-fn (sql-recursion-next! [s : (Mut SqlRecursion)] [work : (Mut SqlResultRows)]
                                [batch : bool]) -> i32
  #:effects (SqlCollate)
  (when (or (!= (field s step) 0) (with-view ([rows work -> rows]) (not (vec-is-empty rows))))
    (return -1))
  (let ([pending (sql-recursion-len s)] [stop (field s stop)] [budget (field s budget)]
        [taken (field s taken)] [emitted (field s emitted)] [offset (field s offset)])
    (when (or (= pending 0) (>= taken stop)) (return 0))
    (when (>= emitted budget) (return 3))
    (let* ([count (if (and batch (not (field s ordered))) pending 1)]
           [skip (if (< taken offset) (- offset taken) 0)]
           [room (sat-add (- budget emitted) skip)]
           [take (min (min count room) (- stop taken))])
      (unless (take-rows! s work take) (return -1))
      (set-field! s step take)
      (if (= take (- stop taken)) 2 1))))

;; OFFSET suppresses output only. Its rows were still visible to the
;; recursive terms. UNION keeps their keys after releasing the values.
(define-fn (sql-recursion-finish! [s : (Mut SqlRecursion)] [work : (Mut SqlResultRows)]
                                  [out : (Mut SqlResultRows)]) -> bool
  (let* ([take (field s step)] [taken (field s taken)] [off (field s offset)]
         [skip (if (< taken off) (min take (- off taken)) 0)] [base (field s base)])
    (when (or (= take 0) (!= take (with-view ([rows work -> rows]) (vec-len rows)))) (return #f))
    (var [freed : u64 0])
    (when (> skip 0)
      (with-view ([rows work -> rows])
        (let-view ([(xs n) (vec-slice rows)])
          (for-index ([i (min n skip)])
            (let-view ([row (slice-at xs i)])
              (set! freed (sat-add freed (row-bytes row base))))))))
    (unless (sql-results-append! out work skip #f) (return #f))
    (let ([bytes (field s bytes)]) (set-field! s bytes (- bytes (min bytes freed))))
    (set-field! s taken (+ taken take))
    (set-field! s emitted (+ (field s emitted) (- take skip)))
    (set-field! s step 0)
    #t))

;; Scratch descriptors contain no owners. A borrowed pair is observed
;; only during the synchronous expression callback. The source rows keep
;; every string and blob alive until the callback returns.
(define-fn (sql-cte-pair #:forall (T) [n : u64] [empty : (Fn () -> T)]) -> (BoxedSlice T)
  (let ([values (vec-with-cap #:types (T) n)])
    (for-index ([_i n]) (vec-push! values (empty)))
    (vec-into-boxed-slice values)))

(define-fn (sql-cte-borrow! #:forall (T)
             [dst : (Mut (Slice T n))] [n : u64] [off : u64] [row : (Ref SqlResultRow)]
             [borrow : (Fn ([v : (Ref SqlResultCell)]) -> T)]) -> bool
  #:inline always
  (with-view ([values row -> values])
    (let-view ([(xs count) (boxed-slice-view values)])
      (and (<= off n) (<= count (- n off))
           (begin
             (for-index ([i count])
               (let-view ([v (slice-at xs i)])
                 (slice-set! dst (+ off i) (borrow v))))
             #t)))))

(define-fn (prepare-pair! #:forall (T)
             [pair : (Mut (Slice T cap))] [cap : u64] [width : u64] [left : (Ref SqlResultRow)]
             [cross : (Ref (Slice SqlResultRow n))] [n : u64] [j : u64]
             [borrow : (Fn ([v : (Ref SqlResultCell)]) -> T)]) -> bool
  #:inline always
  (and (= (with-view ([vs left -> values]) (boxed-slice-len vs)) width)
       (or (= cap 0)
           (and (>= cap width) (or (> j 0) (sql-cte-borrow! pair cap 0 left borrow))
                (< j n)
                (let-view ([r (slice-at cross j)])
                  (and (= (with-view ([vs r -> values]) (boxed-slice-len vs)) (- cap width))
                       (sql-cte-borrow! pair cap width r borrow)))))))

;; A skipped candidate leaves the NULL-initialized destination untouched.
;; A duplicate or error may own a partially or completely evaluated row.
(define-fn (prepare-output! [row : (Mut SqlResultRow)] [width : u64]) -> Unit
  (when (with-view ([values row -> values]) (= (boxed-slice-len values) 0))
    (mut-set! row (sql-result-row-new width))))

;; A nested SELECT can read the active recursive table while evaluating
;; a queued step. Keep it published, and only borrow it immutably. A
;; row-local FIFO projection can instead read its own accumulating output.
(define-view (projection-input [work : (Ref SqlResultRows)]
                                [input : (Ref (Slice SqlResultRow n))] [n : u64] [fifo : bool])
  -> ([rows : (Ref (Slice SqlResultRow count))] [count : u64])
  (if fifo
      (with-view ([items work -> rows])
        (let-view ([(xs m) (vec-slice items)]) (yield xs m)))
      (yield input n)))

;; Freeze each generation's upper bound. FIFO append can move the row
;; vector, so borrow the current input only for the projection callback.
;; Queued steps process one generation and leave the input intact.
(define-fn (sql-recursion-project! #:forall (T)
             [s : (Mut SqlRecursion)] [work : (Mut SqlResultRows)]
             [input : (Ref (Slice SqlResultRow len))] [len : u64]
             [cross : (Ref (Slice SqlResultRow n))] [n : u64]
             [pair : (Mut (Slice T cap))] [cap : u64] [fifo : bool] [limit : u64]
             [borrow : (Fn ([v : (Ref SqlResultCell)]) -> T)]
             [project : (Fn ([row : (Ref SqlResultRow)] [merged : (Ref (Slice T m))] [m : u64]
                              [checks : u64] [out : (Mut SqlResultRow)]) -> i32)]) -> i32
  #:effects (SqlCollate)
  (let ([width (field s width)] [right (if (= cap 0) 1 n)] [out (sql-result-row-new 0)])
    (when (or (field s ordered) (and fifo (= right 0)) (and (> cap 0) (< cap width)))
      (return 1))
    (var [first : u64 0])
    (var [end : u64 (if fifo (with-view ([rows work -> rows]) (vec-len rows)) len)])
    (while (< first end)
      (var [pairs : u64 0])
      (for-index ([i (- end first)])
        (for-index ([j right])
          (prepare-output! out width)
          (let* ([index (+ first i)]
                 [checks (zext u64 (if (and fifo (= pairs 0)) 2 (if (= (bitand pairs 63) 0) 1 0)))]
                 [rc (let-view ([(xs count) (projection-input work input len fifo)])
                       (if (< index count)
                           (let-view ([left (slice-at xs index)])
                             (if (prepare-pair! pair cap width left cross n j borrow)
                                 (project left pair cap checks out) -1))
                           -1))])
            (set! pairs (+ pairs 1))
            (when (< rc 0) (return 1))
            (when (> rc 0)
              (let ([accept (sql-recursion-accept! s out)])
                (cond [(< accept 0) (return 1)]
                      [(= accept 0) (sql-result-row-drop! out)]
                      [fifo (sql-results-push! work out)]
                      [(not (sql-recursion-push! s out)) (return 1)])))))
        ;; Preserve the per-left-row budget and interrupt cadence of
        ;; the unbatched queue when folding a direct pair into the FIFO.
        (when (and fifo (> cap 0))
          (when (> (field s bytes) limit) (return 7))
          (set! pairs 0)))
      (unless fifo (return 0))
      (when (> (field s bytes) limit) (return 7))
      (set! first end)
      (set! end (with-view ([rows work -> rows]) (vec-len rows))))
    0))
