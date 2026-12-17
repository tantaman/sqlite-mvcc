#lang bedrock

;; Construct executable Volcano operators directly. The catalog adapter
;; visits its tree in postorder. Completed children, compiled expressions,
;; metadata, probe keys and literal storage are all owned by this builder.
;; An unsupported operator drops the entire partial tree in one step.
(require bedrock/std/vec
         "bytes.rkt" "btree.rkt" "mvcc.rkt" "volcano-expr.rkt" "volcano.rkt"
         (only-in "sql-plan-columns.rkt" SqlJoinPair)
         "sql-plan-meta.rkt" (only-in "sql-parser-ast.rkt" EXPR_COL) "sql-compile.rkt" "sql-in.rkt" "sql-rows.rkt"
         (only-in "sql-sets.rkt" sql-unique-keys-new))

(provide SqlPlan sql-plan-new sql-plan-resolve! sql-plan-expr! sql-plan-retry! sql-plan-order-col!
         sql-plan-table! sql-plan-clustered! sql-plan-index! sql-plan-empty! sql-plan-point!
         sql-plan-scan! sql-plan-seek! sql-plan-probes! sql-plan-loose!
         sql-plan-values! sql-plan-value!
         sql-plan-filter! sql-plan-remap! sql-plan-output!
         SqlPlanFacts SqlPlanRoute SqlPlanLimits sql-plan-route! sql-plan-limits!
         sql-plan-union! sql-plan-finish! sql-plan-order!
         SqlHashRule sql-plan-nested! sql-plan-lookup! sql-plan-hash!
         sql-plan-aggregate!)

(define-struct SqlPlanNode #:layout c [node : BvNode] [width : u32] [depth : u32])
(define-struct SqlPrograms #:layout c
  [code : (Vec BvExprProg)] [mask : u64] [rowid : bool] [second : bool])

(define-struct SqlPlan #:layout c
  [stack : (Vec SqlPlanNode)] [scan-id : u32]
  [compiler : SqlCompiler] [preds : SqlPrograms] [outputs : SqlPrograms]
  [left : SqlPrograms] [right : SqlPrograms]
  [table : BvTableMeta] [index : BvIdxMeta] [unique : bool]
  [values : SqlKeys] [order : (Vec OrderRule)])

(define-fn (programs) -> SqlPrograms #:inline always
  (SqlPrograms (vec-new #:types (BvExprProg)) 0 #f #f))

(define-fn (sql-plan-new) -> SqlPlan
  (SqlPlan (vec-new #:types (SqlPlanNode)) 1 (sql-compiler-new)
           (programs) (programs) (programs) (programs)
           (bv-table-meta-empty) (bv-idx-meta-empty) #f (sql-keys-new 0)
           (vec-new #:types (OrderRule))))

(define-fn (add-program! [group : (Mut SqlPrograms)] [c : (Mut SqlCompiler)]) -> Unit
  (set-field! group mask (bitor (field group mask) (field c columns)))
  (when (field c rowid) (set-field! group rowid #t))
  (when (field c second) (set-field! group second #t))
  (with-view #:mut ([v group -> code]) (vec-push! v (sql-take-program! c))))

;; Operands 0 and 1 are predicates and outputs. The two remaining groups
;; hold independent inputs, e.g. left/right join keys or GROUP BY/aggregate
;; arguments. Moving a group leaves an empty one for the next operator.
(define-fn (sql-plan-expr! [p : (Mut SqlPlan)] [group : u8]) -> bool
  (with-view #:mut ([c p -> compiler] [preds p -> preds] [outputs p -> outputs]
                    [left p -> left] [right p -> right])
    (unless (sql-compile! c) (return #f))
    (cond [(= group 0) (add-program! preds c)]
          [(= group 1) (add-program! outputs c)]
          [(= group 2) (add-program! left c)]
          [(= group 3) (add-program! right c)]
          [else (return #f)])
    #t))

;; Map an output alias to an unprojected child slot. An expression
;; slot blocks the early Top-K optimization and triggers a clean retry.
(define-fn (mapped-col [cols : (Ref (Slice i32 n))] [n : u64] [i : i32]) -> i32
  (let ([j (zext u64 i)])
    (if (and (>= i 0) (< j n))
        (let ([dc (slice-ref cols j)]) (cond [(= dc -2) -1] [(>= dc 0) dc] [else -2]))
        -2)))

(define-fn (bound-col! [c : (Mut SqlCompiler)] [source : i32] [col : i32] [direct : bool]) -> bool
  (and (>= col -1)
       (sql-term! c (SqlExprTerm EXPR_COL source col #f #f #f direct 0 0 0 0 0 0))))

(define-fn (sql-plan-resolve! [p : (Mut SqlPlan)] [depth : i32] [col : i32] [split : i32]
                             [agg : bool] [cols : (Ref (Slice i32 n))] [n : u64]) -> bool
  (with-view #:mut ([c p -> compiler])
    (cond [agg (and (= depth 0) (>= col 0) (bound-col! c 1 col #f))]
          [(> n 0)
           (cond [(= depth 1) (bound-col! c 0 col #f)]
                 [(= depth 0) (bound-col! c 0 (mapped-col cols n col) #f)]
                 [else #f])]
          [(>= split 0)
           (and (= depth 0) (>= col 0)
                (if (< col split) (bound-col! c 0 col #f) (bound-col! c 1 (- col split) #f)))]
          [else (bound-col! c depth col #t)])))

(define-fn (sql-plan-order-col! [p : (Mut SqlPlan)] [i : i32]
                               [cols : (Ref (Slice i32 n))] [n : u64]) -> bool
  (let ([col (if (= n 0) i (mapped-col cols n i))])
    (with-view #:mut ([c p -> compiler] [left p -> left])
      (and (sql-direct-column! c col) (begin (add-program! left c) #t)))))

;; ORDER BY may first try to evaluate its keys directly on unprojected
;; input. A failed attempt owns no references into the child or catalog.
(define-fn (sql-plan-retry! [p : (Mut SqlPlan)]) -> Unit
  (set-field! p compiler (sql-compiler-new))
  (set-field! p left (programs)))

(define-fn (program-count [g : (Ref SqlPrograms)]) -> u64 #:inline always
  (with-view ([v g -> code]) (vec-len v)))

(define-fn (take-code! [g : (Mut SqlPrograms)]) -> (Vec BvExprProg) #:inline always
  (replace-field! g code (vec-new #:types (BvExprProg))))

(define-fn (child-count [p : (Ref SqlPlan)]) -> u64 #:inline always
  (with-view ([s p -> stack]) (vec-len s)))

(define-fn (push-node! [p : (Mut SqlPlan)] [node : BvNode] [width : u32] [depth : u32]) -> bool
  (when (or (> depth 64) (> width #x7fffffff)) (return #f))
  (with-view #:mut ([s p -> stack]) (vec-push! s (SqlPlanNode node width depth)))
  #t)

(define-fn (pop-node! [p : (Mut SqlPlan)]) -> SqlPlanNode
  (with-view #:mut ([s p -> stack])
    (match (vec-pop! s)
      [(VecSome ch) ch]
      [(VecNone) (SqlPlanNode (NEmpty (BvEmptyState 0)) 0 65)])))

(define-fn (take-node! [ch : (Mut SqlPlanNode)]) -> BvNode #:inline always
  (replace-field! ch node (NEmpty (BvEmptyState 0))))

(define-fn (sql-plan-table! [p : (Mut SqlPlan)] [id : i32] [pk : i32]) -> bool
  (when (or (< id 0) (< pk -1) (>= pk 64)) (return #f))
  (let ([tm (bv-table-meta-empty)])
    (set-field! tm table-id (zext u32 id))
    (set-field! tm int-pk-col pk)
    (set-field! p table tm))
  #t)

(define-fn (sql-plan-clustered! [p : (Mut SqlPlan)] [cid : i32]) -> Unit
  (with-view #:mut ([tm p -> table])
    (set-field! tm clustered-idx-id cid)))

(define-fn (sql-plan-index! [p : (Mut SqlPlan)] [id : i32] [unique : bool]
                           [cols : (Ref (Slice SqlIndexColumn n))] [n : u64]) -> bool
  (set-field! p unique (and unique (= n 1)))
  (with-view #:mut ([tm p -> table] [im p -> index])
    (sql-plan-set-index! tm im id cols n)))

(define-fn (valid-table? [tm : (Ref BvTableMeta)]) -> bool #:inline always
  (let ([pk (field tm int-pk-col)] [n (field tm ncols)])
    (and (> n 0) (<= n 64) (or (= pk -1) (and (>= pk 0) (< (zext u32 pk) n))))))

(define-fn (table! [p : (Mut SqlPlan)]) -> BvTableMeta #:inline always
  (replace-field! p table (bv-table-meta-empty)))

(define-fn (index! [p : (Mut SqlPlan)]) -> BvIdxMeta #:inline always
  (replace-field! p index (bv-idx-meta-empty)))

(define-fn (sql-plan-empty! [p : (Mut SqlPlan)] [width : i32]) -> bool
  (let ([n (zext u32 width)]) (push-node! p (NEmpty (BvEmptyState n)) n 0)))

(define-fn (sql-plan-point! [p : (Mut SqlPlan)] [pk : i64] [mask : u64]) -> bool
  (let* ([tm (table! p)] [width (field tm ncols)])
    (and (valid-table? tm)
         (push-node! p (NPkPoint (box-new (BvPkPointState tm pk mask #f))) width 0))))

(define-fn (sql-plan-scan! [p : (Mut SqlPlan)] [lo : i64] [hi : i64]
                          [skip : u64] [desc : bool] [mask : u64]) -> bool
  (let* ([tm (table! p)] [width (field tm ncols)] [without (field tm without-rowid)]
         [id (field p scan-id)])
    (when (or (not (valid-table? tm)) (= id #xffffffff)) (return #f))
    (set-field! p scan-id (+! id 1))
    (push-node! p
      (NTableScan (box-new
        (BvTableScanState tm id lo hi skip desc mask 0
                          #f (vec-new #:types (BvExprProg))
                          #f #f #t (vec-new #:types (i32)) (vec-new #:types (BvExprProg))
                          #f (and (not without) (> lo hi))
                          (tx-table-cursor-empty) (tx-index-cursor-empty) (bv-rowbuf-new 0))))
      width 0)))

(define-fn (sql-plan-seek! [p : (Mut SqlPlan)]
                          [lo : (Ref (Slice u8 nl))] [nl : u64]
                          [hi : (Ref (Slice u8 nh))] [nh : u64]
                          [skip : u64] [desc : bool] [cover : bool] [mask : u64]) -> bool
  (let* ([tm (table! p)] [im (index! p)] [width (field tm ncols)])
    (when (or (not (valid-table? tm)) (= (field im ncols) 0)) (return #f))
    (push-node! p
      (NIdxScan (box-new
        (BvIdxScanState tm im (bytes-from-slice lo nl) (bytes-from-slice hi nh)
                        skip desc cover mask 0
                        #f (vec-new #:types (BvExprProg))
                        #f #f #t (vec-new #:types (i32)) (vec-new #:types (BvExprProg))
                        #f #f #f (tx-index-cursor-empty) (bv-rowbuf-new 0))))
      width 0)))

(define-fn (sql-plan-probes! [p : (Mut SqlPlan)] [probes : (Ref SqlProbes)]
                            [or-scan : bool] [mask : u64]) -> bool
  (let* ([tm (table! p)] [im (index! p)] [width (field tm ncols)] [pk (field probes pk)]
         [n (with-view ([keys probes -> keys]) (sql-keys-len keys))]
         [cover (and (not pk) (or or-scan (covered? im mask)))])
    (when (or (not (valid-table? tm)) (> n 256) (!= pk (= (field im ncols) 0))) (return #f))
    (let ([ids (vec-with-cap #:types (i64) (if pk n 0))]
          [vals (vec-with-cap #:types (BvCell) (if pk 0 n))]
          [bytes (bytes-empty)])
      (with-view ([keys probes -> keys cells] [slab probes -> keys slab])
        (let-view ([(xs m) (vec-slice keys)])
          (for-index ([j m])
            (let ([c (slice-ref xs j)])
              (if pk (vec-push! ids (field c ival))
                  (vec-push! vals (bv-cell-materialize! c bytes slab slab slab slab)))))))
      (push-node! p
        (NInListScan (box-new
          (BvInListState tm im pk cover mask ids vals bytes
                         #f #t (vec-new #:types (i32)) (bv-rowbuf-new 0)
                         0 #f (NoNode) #f #f #f (tx-index-cursor-empty) (bytes-empty) (bytes-empty))))
        width 0))))

(define-fn (sql-plan-loose! [p : (Mut SqlPlan)] [col : i32] [aff : u8]
                           [desc : bool] [lossless : bool]) -> bool
  (let* ([tm (table! p)] [im (index! p)] [width (field tm ncols)] [hi (bytes-empty)])
    (when (or (not (valid-table? tm)) (= (field im ncols) 0) (< col 0) (>= (zext u32 col) width))
      (return #f))
    (bytes-push! hi #xff)
    (push-node! p
      (NLooseSkip (box-new
        (BvLooseSkipState tm im col aff desc lossless #f #f (bytes-empty) hi (bytes-empty)
                          (bv-rowbuf-new (if lossless 0 (zext u64 width))))))
      1 0)))

(define-fn (sql-plan-value! [p : (Mut SqlPlan)] [tag : i32] [i : i64] [f : f64]
                           [s : (Ref (Slice u8 n))] [n : u64]) -> bool
  (when (> n #xffffffff) (return #f))
  (with-view #:mut ([vs p -> values]) (sql-keys-push! vs tag i f s n))
  #t)

(define-fn (sql-plan-values! [p : (Mut SqlPlan)] [ncols : i32] [rows : u64]) -> bool
  (let* ([width (zext u32 ncols)] [nc (zext u64 width)] [vs (replace-field! p values (sql-keys-new 0))])
    (when (or (< ncols 0) (and (> nc 0) (> rows (/ #xffffffffffffffff nc)))
              (!= (* rows nc) (sql-keys-len vs)))
      (return #f))
    (let* ([cells (replace-field! vs cells (vec-new #:types (BvCell)))]
           [slab (replace-field! vs slab (bytes-empty))])
      (push-node! p (NConstRows (box-new (BvConstRowsState width rows 0 cells slab))) width 0))))

;; Wait until a scan has its final projection before checking index
;; coverage or widening the filter mask. Reading the integer primary key
;; is free. If decoding the filter already walks the whole needed record
;; header, capture the other cells in that pass as well.
(define-fn (decode-mask [tm : (Ref BvTableMeta)] [mask : u64] [preds : u64]) -> u64
  (let* ([pk (field tm int-pk-col)] [one : u64 1]
         [bit : u64 (if (and (>= pk 0) (< pk 64)) (shl one (zext u64 pk)) 0)]
         [fm (bitor preds (bitand mask bit))])
    (if (and (not (field tm has-defaults)) (!= mask 0) (!= mask #xffffffffffffffff)
             (!= fm 0) (>= (clz mask) (clz fm))) mask fm)))

(define-fn (covered? [im : (Ref BvIdxMeta)] [mask : u64]) -> bool #:inline always
  (= (bitand mask (field im coverage)) mask))

(define-fn (seal-scan! [node : (Mut BvNode)]) -> Unit
  (match node
    [(NTableScan b)
     (let-view #:mut ([s (box-deref b)])
       (when (field s has-filter)
         (let ([mask (field s col-mask)] [fm (field s filter-mask)])
           (set-field! s filter-mask (with-view ([tm s -> tm]) (decode-mask tm mask fm)))))
       (when (or (field s has-filter) (field s has-proj))
         (let ([n (with-view ([tm s -> tm]) (field tm ncols))])
           (set-field! s tmp-row (bv-rowbuf-new (zext u64 n))))))]
    [(NIdxScan b)
     (let-view #:mut ([s (box-deref b)])
       (let ([mask (field s col-mask)] [fm (field s filter-mask)])
         (when (field s is-covering)
           (set-field! s is-covering (with-view ([im s -> im]) (covered? im mask))))
         (when (field s has-filter)
           (set-field! s filter-mask (with-view ([tm s -> tm]) (decode-mask tm mask fm)))))
       (when (or (field s has-filter) (field s has-proj))
         (let ([n (with-view ([tm s -> tm]) (field tm ncols))])
           (set-field! s tmp-row (bv-rowbuf-new (zext u64 n))))))]
    [(NInListScan b)
     (let-view #:mut ([s (box-deref b)])
       (when (field s is-covering)
         (let ([mask (field s col-mask)])
           (set-field! s is-covering (with-view ([im s -> im]) (covered? im mask)))))
       (when (field s has-proj)
         (let ([n (with-view ([tm s -> tm]) (field tm ncols))])
           (set-field! s tmp-row (bv-rowbuf-new (zext u64 n))))))]
    [(NOrUnionScan b)
     (with-view #:mut ([branches b -> box-deref branches])
       (let-view ([(xs n) (vec-mut-slice branches)])
         (for-index ([j n])
           (let-view #:mut ([branch (slice-at xs j)]) (seal-scan! branch)))))]
    [_ (void)]))

(define-fn (seal! [ch : (Mut SqlPlanNode)]) -> BvNode
  (with-view #:mut ([node ch -> node]) (seal-scan! node))
  (take-node! ch))

(define-fn (fuse-filter! [node : (Mut BvNode)] [preds : (Mut SqlPrograms)]) -> bool
  (let ([mask (field preds mask)])
    (match node
      [(NTableScan b)
       (let-view #:mut ([s (box-deref b)])
         (if (or (field s has-filter) (field s has-proj)) #f
             (begin
               (set-field! s has-filter #t)
               (set-field! s preds (take-code! preds))
               (set-field! s col-mask (bitor (field s col-mask) mask))
               (set-field! s filter-mask mask)
               #t)))]
      [(NIdxScan b)
       (let-view #:mut ([s (box-deref b)])
         (if (or (field s has-filter) (field s has-proj)) #f
             (begin
               (set-field! s has-filter #t)
               (set-field! s preds (take-code! preds))
               (set-field! s col-mask (bitor (field s col-mask) mask))
               (set-field! s filter-mask mask)
               #t)))]
      [_ #f])))

(define-fn (sql-plan-filter! [p : (Mut SqlPlan)]) -> bool
  (let* ([ch (pop-node! p)] [w (field ch width)] [d (field ch depth)]
         [preds (replace-field! p preds (programs))])
    (when (or (> d 64) (= (program-count preds) 0)) (return #f))
    (if (with-view #:mut ([node ch -> node]) (fuse-filter! node preds))
        (push-node! p (take-node! ch) w d)
        (push-node! p (NFilter (box-new (BvFilterState (box-new (seal! ch)) (take-code! preds))))
                    w (+ d 1)))))

;; Direct column numbers are nonnegative. -2 is the child rowid and
;; -1 consumes the next compiled output expression.
(define-struct SqlMapping #:layout c [ok : bool] [identity : bool] [expressions : u64] [mask : u64])

(define-fn (mapping [cols : (Ref (Slice i32 n))] [n : u64] [width : u32]
                   [preserve : bool] [out : (Ref SqlPrograms)]) -> SqlMapping
  (let ([nexpr (program-count out)] [one : u64 1])
    (loop ([i : u64 0] [count : u64 0] [id : bool (and preserve (= n (zext u64 width)))]
           [mask : u64 (field out mask)])
      (if (< i n)
          (let ([col (slice-ref cols i)])
            (if (or (< col -2) (and (>= col 0) (>= (zext u32 col) width)))
                (SqlMapping #f #f 0 0)
                (recur (+! i 1) (if (= col -1) (+ count 1) count)
                       (and id (= (zext u64 col) i))
                       (cond [(< col 0) mask]
                             [(>= col 64) #xffffffffffffffff]
                             [else (bitor mask (shl one (zext u64 col)))]))))
          (SqlMapping (and (= count nexpr) (<= n #x7fffffff)) id count mask)))))

(define-fn (column-map [cols : (Ref (Slice i32 n))] [n : u64]) -> (Vec i32)
  (let ([v (vec-with-cap #:types (i32) n)])
    (for-index ([i n]) (vec-push! v (slice-ref cols i)))
    v))

(define-fn (project-code! [cols : (Ref (Slice i32 n))] [n : u64] [out : (Mut SqlPrograms)]) -> (Vec BvExprProg)
  (let ([count (program-count out)])
    (if (or (= count 0) (= count n)) (take-code! out)
        (let ([v (vec-with-cap #:types (BvExprProg) n)])
          (with-view #:mut ([src out -> code])
            (loop ([i : u64 0] [j : u64 0])
              (when (< i n)
                (if (= (slice-ref cols i) -1)
                    (match (vec-replace! src j (bv-expr-prog-empty))
                      [(VecSome prog) (vec-push! v prog) (recur (+! i 1) (+ j 1))]
                      [(VecNone) (void)])
                    (begin (vec-push! v (bv-expr-prog-empty)) (recur (+! i 1) j))))))
          v))))

(define-fn (supports-map? [node : (Ref BvNode)] [direct : bool]) -> bool
  (match node
    [(NTableScan b) (let-view ([s (box-deref b)]) (not (field s has-proj)))]
    [(NIdxScan b) (let-view ([s (box-deref b)]) (not (field s has-proj)))]
    [(NInListScan b) (let-view ([s (box-deref b)]) (and direct (not (field s has-proj))))]
    [_ #f]))

(define-fn (map-scan! [node : (Mut BvNode)] [cols : (Ref (Slice i32 n))] [n : u64]
                     [preserve : bool] [m : SqlMapping] [out : (Mut SqlPrograms)]) -> Unit
  (let ([mask (field m mask)] [expr (> (field m expressions) 0)])
    (match node
      [(NTableScan b)
       (let-view #:mut ([s (box-deref b)])
         (unless (field m identity)
           (set-field! s col-mask (bitand (field s col-mask) (bitor mask (field s filter-mask))))
           (set-field! s has-proj #t)
           (set-field! s has-expr-proj expr)
           (set-field! s proj-preserves-rowid preserve)
           (set-field! s proj-cols (column-map cols n))
           (when expr (set-field! s proj-progs (project-code! cols n out)))))]
      [(NIdxScan b)
       (let-view #:mut ([s (box-deref b)])
         (unless (field m identity)
           (set-field! s col-mask (bitand (field s col-mask) (bitor mask (field s filter-mask))))
           (set-field! s has-proj #t)
           (set-field! s has-expr-proj expr)
           (set-field! s proj-preserves-rowid preserve)
           (set-field! s proj-cols (column-map cols n))
           (when expr (set-field! s proj-progs (project-code! cols n out)))))]
      [(NInListScan b)
       (let-view #:mut ([s (box-deref b)])
         (set-field! s col-mask (bitand (field s col-mask) mask))
         (set-field! s has-proj #t)
         (set-field! s proj-preserves-rowid preserve)
         (set-field! s proj-cols (column-map cols n)))]
      [_ (void)])))

;; OR deduplicates by rowid, so every branch must keep it until the
;; union has emitted its result. A point branch needs an outer remap.
(define-fn (map-branches! [s : (Mut BvOrUnionState)] [cols : (Ref (Slice i32 n))] [n : u64]
                         [preserve : bool] [m : SqlMapping] [out : (Mut SqlPrograms)]) -> bool
  (let ([ok (with-view #:mut ([br s -> branches])
              (let-view ([(xs nb) (vec-mut-slice br)])
                (and (loop ([j : u64 0])
                       (or (= j nb)
                           (and (< j nb)
                                (let-view ([branch (slice-at xs j)]) (supports-map? branch #t))
                                (recur (+! j 1)))))
                     (begin
                       (for-index ([j nb])
                         (let-view #:mut ([branch (slice-at xs j)])
                           (map-scan! branch cols n #t m out)))
                       #t))))])
    (when ok
      (set-field! s ncols (trunc u32 n))
      (set-field! s clear-rowid (not preserve)))
    ok))

(define-fn (fuse-project! [node : (Mut BvNode)] [cols : (Ref (Slice i32 n))] [n : u64]
                         [preserve : bool] [m : SqlMapping] [out : (Mut SqlPrograms)]) -> bool
  (let ([direct (= (field m expressions) 0)])
    (if (supports-map? node direct)
        (begin (map-scan! node cols n preserve m out) #t)
        (match node
          [(NOrUnionScan b)
           (let-view #:mut ([s (box-deref b)])
             (and direct (map-branches! s cols n preserve m out)))]
          [_ #f]))))

(define-fn (sql-plan-project! [p : (Mut SqlPlan)] [cols : (Ref (Slice i32 n))] [n : u64]
                             [preserve : bool] [remap : bool]) -> bool
  (let* ([ch (pop-node! p)] [w (field ch width)] [d (field ch depth)]
         [out (replace-field! p outputs (programs))]
         [m (mapping cols n w preserve out)] [width (trunc u32 n)])
    (when (or (> d 64) (not (field m ok))) (return #f))
    (cond
      [(and (not remap) (> n 0)
            (with-view #:mut ([node ch -> node]) (fuse-project! node cols n preserve m out)))
       (push-node! p (take-node! ch) width d)]
      [(= (field m expressions) 0)
       (push-node! p
         (NRemapCols (box-new
           (BvRemapColsState (box-new (seal! ch)) (column-map cols n) (bv-rowbuf-new (zext u64 w)))))
         width (+ d 1))]
      [else
       (push-node! p
         (NProject (box-new
           (BvProjectState (box-new (seal! ch)) width (column-map cols n)
                           (project-code! cols n out) preserve (bv-rowbuf-new (zext u64 w)))))
         width (+ d 1))])))

(define-fn (sql-plan-remap! [p : (Mut SqlPlan)] [cols : (Ref (Slice i32 n))] [n : u64]
                           [preserve : bool]) -> bool
  (sql-plan-project! p cols n preserve #t))

(define-fn (sql-plan-limit! [p : (Mut SqlPlan)] [limit : u64] [offset : u64]) -> bool
  (let ([ch (pop-node! p)])
    (push-node! p (NLimitOffset (box-new
                   (BvLimitOffsetState (box-new (seal! ch)) offset offset limit limit)))
                (field ch width) (+ (field ch depth) 1))))

(define-fn (sql-plan-distinct! [p : (Mut SqlPlan)] [colls : (Ref (Slice u8 n))] [n : u64]) -> bool
  (let* ([ch (pop-node! p)] [w (field ch width)])
    (when (!= n (zext u64 w)) (return #f))
    (let ([cs (vec-with-cap #:types (u8) n)])
      (for-index ([i n])
        (let ([c (slice-ref colls i)])
          (when (>= c 3) (return #f))
          (vec-push! cs c)))
      (push-node! p
        (NDistinct (box-new
          (BvDistinctState (box-new (seal! ch)) w cs (vec-new #:types (BvCell)) (bytes-empty)
                           (vec-new #:types (u64)) (vec-new #:types (i64))
                           (vec-new #:types (i64)) 0 0 (array-repeat 0 32))))
        w (+ (field ch depth) 1)))))

(define-fn (branch-without-rowid? [node : (Ref BvNode)]) -> bool
  (match node
    [(NIdxScan b) (let-view ([s (box-deref b)]) (with-view ([tm s -> tm]) (field tm without-rowid)))]
    [(NInListScan b) (let-view ([s (box-deref b)]) (with-view ([tm s -> tm]) (field tm without-rowid)))]
    [(NTableScan b) (let-view ([s (box-deref b)]) (with-view ([tm s -> tm]) (field tm without-rowid)))]
    [_ #f]))

(define-fn (mark-branch-need-pk! [node : (Mut BvNode)]) -> Unit
  (match node
    [(NIdxScan b) (let-view #:mut ([s (box-deref b)]) (set-field! s need-pk #t))]
    [(NInListScan b) (let-view #:mut ([s (box-deref b)]) (set-field! s need-pk #t))]
    [_ (void)]))

(define-fn (sql-plan-union! [p : (Mut SqlPlan)] [width : i32] [count : u64] [or-scan : bool]) -> bool
  (when (or (< width 0) (> count (child-count p)) (and (not or-scan) (= count 0))) (return #f))
  (let ([w (zext u32 width)] [branches (vec-with-cap #:types (BvNode) count)])
    (var ([depth : u32 0] [without : bool #f])
      (for-index ([_i count])
        (let ([ch (pop-node! p)])
          (when (!= w (field ch width)) (return #f))
          (set! depth (max depth (field ch depth)))
          (when or-scan
            (when (with-view ([nd ch -> node]) (branch-without-rowid? nd))
              (set! without #t)))
          (vec-push! branches (if or-scan (take-node! ch) (seal! ch)))))
      (for-index ([i (shr count 1)])
        (ignore (vec-swap! branches i (- (- count 1) i))))
      (when (and or-scan without)
        (let-view ([(xs n) (vec-mut-slice branches)])
          (for-index ([i n])
            (let-view #:mut ([br (slice-at xs i)])
              (mark-branch-need-pk! br)))))
      (push-node! p
        (if or-scan
            (NOrUnionScan (box-new
              (BvOrUnionState w #f without branches 0 (vec-new #:types (i64)) (vec-new #:types (u8)) 0 0
                              (sql-unique-keys-new))))
            (NUnionAll (box-new (BvUnionAllState w branches 0))))
        w (+ depth 1)))))

(define-fn (sql-plan-finish! [p : (Mut SqlPlan)] [width : i32] [ok : (Mut bool)]) -> BvPlan
  (mut-set! ok #f)
  (let ([ch (pop-node! p)])
    (if (and (<= (field ch depth) 64) (= (child-count p) 0) (= (field ch width) (zext u32 width))
             (with-view ([ts p -> compiler terms]) (vec-is-empty ts))
             (with-view ([tm p -> table]) (= (field tm ncols) 0))
             (with-view ([im p -> index]) (= (field im ncols) 0))
             (with-view ([orders p -> order]) (vec-is-empty orders))
             (with-view ([rows p -> values]) (= (sql-keys-len rows) 0))
             (with-view ([g p -> preds]) (= (program-count g) 0))
             (with-view ([g p -> outputs]) (= (program-count g) 0))
             (with-view ([g p -> left]) (= (program-count g) 0))
             (with-view ([g p -> right]) (= (program-count g) 0)))
        (begin (mut-set! ok #t) (bv-new-plan (seal! ch) (field ch width)))
        (bv-new-plan (NEmpty (BvEmptyState 0)) 0))))

;; A single direct key can bypass the expression VM for Top-K, hash
;; probing, grouping and aggregate inputs.
(define-fn (direct-key [v : (Ref (Vec BvExprProg))] [i : u64]) -> i32
  (vec-with-ref #:types (BvExprProg i32) v i
    (lambda ([expr : (Ref BvExprProg)]) (bv-prog-single-col1 expr)) -1))

(define-fn (sql-plan-order! [p : (Mut SqlPlan)] [desc : bool] [nulls : i32] [coll : u8]) -> bool
  (when (or (>= coll 3) (< nulls 0) (> nulls 2)) (return #f))
  (with-view #:mut ([order p -> order]) (vec-push! order (OrderRule desc nulls coll)))
  #t)

;; The AST adapter supplies syntax facts once. A declined ungrouped
;; aggregate still goes to the dedicated COUNT/MIN/MAX and reduction paths.
(define-struct SqlPlanFacts #:layout c
  [sources : i32] [items : i32] [groups : i32] [ordering : i32]
  [values : bool] [distinct : bool] [filtered : bool] [having : bool]
  [limited : bool] [offset : bool] [compound : bool]
  [aggregate : bool] [window : bool] [custom : bool] [order-agg : bool] [outer : bool])

(define-struct SqlPlanRoute #:layout c
  [aggregate : bool] [ungrouped : bool] [outer : bool] [prefer-pk : bool]
  [probe-loose : bool] [probe-point : bool] [loose-group : bool])

(define-struct SqlPlanLimits #:layout c
  [limit : u64] [offset : u64] [active : bool] [topk : bool])

(define-fn (sql-plan-route! [f : (Ref SqlPlanFacts)] [out : (Mut SqlPlanRoute)]) -> bool
  (mut-set! out (SqlPlanRoute #f #f #f #f #f #f #f))
  (let ([ordered (> (field f ordering) 0)] [limited (field f limited)])
    (when (field f compound) (return (or (not ordered) limited)))
    (when (or (field f values) (< (field f sources) 1) (> (field f sources) 64)
              (<= (field f items) 0) (field f custom) (field f window) (field f order-agg))
      (return #f))
    (let* ([single (= (field f sources) 1)] [distinct (field f distinct)]
           [groups (field f groups)] [having (field f having)] [filtered (field f filtered)]
           [agg (or (> groups 0) having (field f aggregate))]
           [direct (and single agg (= groups 0) (not having) (not distinct) (not ordered))]
           [loose (and single (not distinct) (= groups 1) (not filtered) (not having))]
           [skip (and (<= (field f ordering) 1)
                      (or loose
                          (and single distinct (= groups 0) (= (field f items) 1)
                               (not filtered) (not having) (not limited) (not (field f offset)))))]
           [plain (and single (not ordered) (not agg))])
      (mut-set! out (SqlPlanRoute agg direct (field f outer) (and plain (not distinct))
                                  skip (and plain filtered) loose))
      (and (not direct) (or (not agg) (not ordered) limited)))))

;; A full sort may stream only when both LIMIT and OFFSET fit the heap.
(define-fn (sql-plan-topk? [limit : u64] [offset : u64]) -> bool
  (and (> limit 0) (<= limit 65536) (<= offset (- 65536 limit))))

;; Negative LIMIT is unbounded. Negative OFFSET is zero. A nonzero
;; offset alone still requires a slice even for an unbounded scan.
(define-fn (sql-plan-limits! [lim : i64] [off : i64] [out : (Mut SqlPlanLimits)]) -> bool
  (let ([limit : u64 (if (< lim 0) #xffffffffffffffff (zext u64 lim))]
        [offset : u64 (if (< off 0) 0 (zext u64 off))])
    (mut-set! out (SqlPlanLimits limit offset (or (>= lim 0) (> off 0))
                                 (sql-plan-topk? limit offset)))
    (!= lim 0)))

(define-fn (sql-plan-top! [p : (Mut SqlPlan)] [cols : (Ref (Slice i32 n))] [n : u64]
                         [preserve : bool] [keys-on-child : bool] [limit : u64] [offset : u64]) -> bool
  (let* ([ch (pop-node! p)] [w (field ch width)]
         [keys (replace-field! p left (programs))] [out (replace-field! p outputs (programs))]
         [rules (replace-field! p order (vec-new #:types (OrderRule)))]
         [k (vec-len rules)] [map (mapping cols n w preserve out)] [has (> n 0)])
    (when (or (not (sql-plan-topk? limit offset)) (> (field ch depth) 64) (not (field map ok)) (= k 0)
              (!= k (program-count keys)) (> k #x7fffffff))
      (return #f))
    (let* ([width (if has (trunc u32 n) w)]
           [cap (+ limit offset)]
           [ds (vec-with-cap #:types (u8) k)] [ns (vec-with-cap #:types (u8) k)]
           [cs (vec-with-cap #:types (u8) k)]
           [progs (take-code! keys)]
           [fast (if (and (= k 1) (or (not has) keys-on-child)) (direct-key progs 0) -1)]
           [first (let-view ([(xs m) (vec-slice rules)])
                    (for-index ([i m])
                      (let ([r (slice-ref xs i)])
                        (vec-push! ds (if (field r desc) (trunc u8 1) (trunc u8 0)))
                        (vec-push! ns (trunc u8 (field r nulls)))
                        (vec-push! cs (field r coll))))
                    (if (> m 0) (slice-ref xs 0) (OrderRule #f 0 0)))])
      (push-node! p
        (NTopK (box-new
          (BvTopKState (box-new (seal! ch)) has width (column-map cols n)
                       (project-code! cols n out) preserve (trunc u32 k) keys-on-child
                       fast (field first desc) (trunc u8 (field first nulls)) (field first coll)
                       progs ds ns cs offset limit cap
                       (vec-with-cap #:types (BvTopKEntry) (min cap 64)) 0 0 0 #f
                       (bv-rowbuf-new (zext u64 w)) (bv-rowbuf-new n) (bv-rowbuf-new k))))
        width (+ (field ch depth) 1)))))

;; Plan the output of a scan, join, aggregate or UNION ALL. DISTINCT
;; compares projected rows, so both sorting and slicing follow it. Other
;; inputs can defer expressions until after slicing or fuse them into Top-K.
(define-fn (sql-plan-output! [p : (Mut SqlPlan)] [cols : (Ref (Slice i32 n))] [n : u64]
                            [colls : (Ref (Slice u8 m))] [m : u64] [distinct : bool]
                            [preserve : bool] [keys-on-child : bool]
                            [limit : u64] [offset : u64]) -> bool
  (let ([sort (with-view ([rules p -> order]) (> (vec-len rules) 0))])
    (when (or (= (child-count p) 0) (and (not distinct) (!= m 0))
              (and keys-on-child (or distinct (not sort) (= n 0))))
      (return #f))
    (when distinct
      (when (and (> n 0) (not (sql-plan-project! p cols n preserve #f))) (return #f))
      (unless (sql-plan-distinct! p colls m) (return #f)))
    (cond
      [(and sort distinct)
       (let ([empty (vec-new #:types (i32))])
         (let-view ([(none k) (vec-slice empty)])
           (sql-plan-top! p none k #f #f limit offset)))]
      [sort (sql-plan-top! p cols n preserve keys-on-child limit offset)]
      [else
       (when (or (!= limit #xffffffffffffffff) (> offset 0))
         (unless (sql-plan-limit! p limit offset) (return #f)))
       (or distinct (= n 0) (sql-plan-project! p cols n preserve #f))])))

;; USING/NATURAL compares the selected column pairs and omits matched
;; right columns exactly once, even for repeated USING names.
(define-fn (sql-plan-nested! [p : (Mut SqlPlan)] [kind : u8]
                            [pairs : (Ref (Slice SqlJoinPair n))] [n : u64]) -> bool
  (let* ([right (pop-node! p)] [left (pop-node! p)]
         [lw (field left width)] [rw (field right width)]
         [depth (+ 1 (max (field left depth) (field right depth)))]
         [preds (replace-field! p preds (programs))])
    (when (or (> depth 64) (> rw 64) (> n 32)) (return #f))
    (let ([ml (vec-with-cap #:types (u32) n)] [mr (vec-with-cap #:types (u32) n)]
          [mc (vec-with-cap #:types (u8) n)] [one : u64 1])
      (var ([skip : u64 0])
        (for-index ([j n])
          (let* ([pair (slice-ref pairs j)] [l (zext u32 (field pair left))]
                 [r (zext u32 (field pair right))] [c (field pair coll)])
            (when (or (>= l lw) (>= r rw) (>= c 3)) (return #f))
            (vec-push! ml l)
            (vec-push! mr r)
            (vec-push! mc c)
            (set! skip (bitor skip (shl one (zext u64 r))))))
        (let ([w (- (+ lw rw) (trunc u32 (popcnt skip)))])
          (push-node! p
            (NNlj (box-new
              (BvNljState (box-new (seal! left)) (box-new (seal! right)) kind lw rw w
                          ml mr mc skip (take-code! preds)
                          (bv-rowbuf-new (zext u64 lw)) (bv-rowbuf-new (zext u64 rw))
                          #f #f #f #f)))
            w depth))))))

(define-fn (pop-program! [g : (Mut SqlPrograms)]) -> BvExprProg
  (with-view #:mut ([v g -> code])
    (match (vec-pop! v)
      [(VecSome prog) prog]
      [(VecNone) (bv-expr-prog-empty)])))

(define-fn (sql-plan-lookup! [p : (Mut SqlPlan)] [kind : u8] [pk : bool] [ci : i32]
                            [mask : u64] [aff-l : u8] [aff-r : u8]) -> bool
  (let* ([ch (pop-node! p)] [lw (field ch width)]
         [tm (table! p)] [im (index! p)] [rw (field tm ncols)]
         [key (replace-field! p left (programs))] [inner (replace-field! p right (programs))]
         [extras (replace-field! p preds (programs))])
    (when (or (> (field ch depth) 63) (not (valid-table? tm)) (!= pk (= (field im ncols) 0))
              (!= (program-count key) 1) (and (not pk) (>= (zext u32 ci) rw))) (return #f))
    (let* ([driver (pop-program! key)] [col (bv-prog-single-col1 driver)]
           [outer (box-new (seal! ch))] [pi (take-code! inner)] [ep (take-code! extras)]
           [lr (bv-rowbuf-new (zext u64 lw))] [rr (bv-rowbuf-new (zext u64 rw))]
           [unique (field p unique)])
      (push-node! p
        (if pk
            (NPkInlj (box-new
              (BvPkInljState outer kind tm mask lw rw driver col aff-l pi ep lr rr #f (NoNode) #f)))
            (let* ([one : u64 1]
                   [need (if (and (>= ci 0) (< ci 64)) (bitor mask (shl one (zext u64 ci))) mask)]
                   [cov (covered? im need)])
              (NIdxInlj (box-new
                (BvIdxInljState outer kind tm im ci cov unique #f 0 need lw rw
                                driver col aff-l aff-r pi ep #f #f (tx-index-cursor-empty)
                                (bytes-empty) (bytes-empty) lr rr #f #f #f)))))
        (+ lw rw) (+ (field ch depth) 1)))))

(define-struct SqlHashRule #:layout c
  [norm-l : u8] [norm-r : u8] [aff-l : u8] [aff-r : u8] [coll : u8])

(define-fn (sql-plan-hash! [p : (Mut SqlPlan)] [kind : u8] [build-right : bool]
                          [rules : (Ref (Slice SqlHashRule n))] [n : u64]) -> bool
  (let* ([right (pop-node! p)] [left (pop-node! p)]
         [lw (field left width)] [rw (field right width)]
         [depth (+ 1 (max (field left depth) (field right depth)))]
         [lhs (replace-field! p left (programs))] [rhs (replace-field! p right (programs))]
         [preds (replace-field! p preds (programs))])
    ;; Build rows are copied into a packed relation without rowids.
    (when (or (> depth 64) (= n 0) (> n 16) (!= n (program-count lhs)) (!= n (program-count rhs))
              (if build-right (field rhs rowid) (field lhs rowid)))
      (return #f))
    (let* ([nb (vec-with-cap #:types (u8) n)] [np (vec-with-cap #:types (u8) n)]
           [al (vec-with-cap #:types (u8) n)] [ar (vec-with-cap #:types (u8) n)]
           [coll (vec-with-cap #:types (u8) n)] [first (slice-ref rules 0)]
           [build (if build-right (take-code! rhs) (take-code! lhs))]
           [probe (if build-right (take-code! lhs) (take-code! rhs))]
           [fast (if (= n 1) (direct-key probe 0) -1)]
           [norm (if build-right (field first norm-l) (field first norm-r))]
           [bw (zext u64 (if build-right rw lw))] [pw (zext u64 (if build-right lw rw))])
      (for-index ([i n])
        (let ([r (slice-ref rules i)])
          (when (>= (field r coll) 3) (return #f))
          (vec-push! nb (if build-right (field r norm-r) (field r norm-l)))
          (vec-push! np (if build-right (field r norm-l) (field r norm-r)))
          (vec-push! al (field r aff-l))
          (vec-push! ar (field r aff-r))
          (vec-push! coll (field r coll))))
      (push-node! p
        (NHashJoin (box-new
          (BvHashJoinState (box-new (seal! left)) (box-new (seal! right)) kind build-right lw rw
                           (trunc u32 n) fast norm (field first aff-l) (field first aff-r)
                           (field first coll) build probe nb np al ar coll (take-code! preds)
                           (vec-new #:types (BvCell)) (bytes-empty) 0
                           (vec-new #:types (i64)) (vec-new #:types (i64))
                           (vec-new #:types (u64)) (vec-new #:types (BvCell))
                           (bytes-empty) 0 #f #f
                           (bv-rowbuf-new pw) (bv-rowbuf-new bw) (bv-rowbuf-new n)
                           #f #f 0 -1 #f #f)))
        (+ lw rw) depth))))

(define-fn (sql-plan-aggregate! [p : (Mut SqlPlan)]
                               [group : (Ref (Slice u8 ng))] [ng : u64]
                               [kinds : (Ref (Slice u8 na))] [colls : (Ref (Slice u8 na))] [na : u64]) -> bool
  (let* ([ch (pop-node! p)] [w (field ch width)]
         [g (replace-field! p left (programs))] [a (replace-field! p right (programs))]
         [h (replace-field! p preds (programs))] [out (replace-field! p outputs (programs))]
         [n (program-count out)] [has-having (= (program-count h) 1)]
         [rep (or (field h second) (field out second))])
    (when (or (> (field ch depth) 63) (> ng 64) (> na 64) (> n #x7fffffff)
              (!= ng (program-count g)) (> (program-count h) 1)) (return #f))
    (let* ([groups (take-code! g)] [args (take-code! a)]
           [gc (vec-with-cap #:types (u8) ng)] [ak (vec-with-cap #:types (u8) na)]
           [ac (vec-with-cap #:types (u8) na)] [fast (if (= ng 1) (direct-key groups 0) -1)]
           [values (vec-with-cap #:types (BvExprProg) na)] [cols (vec-with-cap #:types (i32) na)])
      (for-index ([i ng])
        (when (>= (slice-ref group i) 3) (return #f))
        (vec-push! gc (slice-ref group i)))
      (var ([j : u64 0])
        (for-index ([i na])
          (let ([kind (slice-ref kinds i)] [co (slice-ref colls i)])
            (when (or (> kind 6) (>= co 3)) (return #f))
            (vec-push! ak kind)
            (vec-push! ac co)
            (if (= kind 0)
                (begin (vec-push! cols (trunc i32 -1)) (vec-push! values (bv-expr-prog-empty)))
                (match (vec-replace! args j (bv-expr-prog-empty))
                  [(VecSome expr)
                   (vec-push! cols (bv-prog-single-col1 expr))
                   (vec-push! values expr)
                   (set! j (+ j 1))]
                  [(VecNone) (return #f)]))))
        (unless (= j (vec-len args)) (return #f)))
      (push-node! p
        (NAgg (box-new
          (BvAggState (box-new (seal! ch)) w (trunc u32 n) rep
                      (trunc u32 ng) groups gc fast (trunc u32 na) ak ac values cols
                      has-having (pop-program! h) (take-code! out) #f 0 0
                      (vec-new #:types (i64)) (vec-new #:types (i64)) (vec-new #:types (u64))
                      (vec-new #:types (BvCell)) (bytes-empty) (vec-new #:types (BvCell))
                      (vec-new #:types (BvAggSlot)) (bytes-empty) 0
                      (bv-rowbuf-new (zext u64 w)) (bv-rowbuf-new ng)
                      (bv-rowbuf-new (+ na ng)) (bv-rowbuf-new (if rep (zext u64 w) 0)))))
        (trunc u32 n) (+ (field ch depth) 1)))))
