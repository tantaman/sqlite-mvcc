#lang bedrock

;; Each candidate owns only the paths it will execute. A statically
;; impossible branch contributes no path, but remains in the syntactic
;; branch count used by EXPLAIN and the access cost model.
(require bedrock/std/vec bedrock/std/optional-box
         "../common/bytes.rkt" "../sql-core/sql-range.rkt" "../sql-core/sql-index.rkt" "../sql-core/sql-key-buffer.rkt"
         "sql-plan-predicate.rkt" "sql-plan-terms.rkt" "sql-plan-index.rkt" "sql-plan-probe.rkt"
         (only-in "../sql-core/sql-plan-expr.rkt" PlanHoisted ScanTerm sql-walk-terms!)
         (only-in "sql-plan-source.rkt" SourceOuterType)
         (only-in "../grammar/sql-lexer-safe.rkt" TOK_AND TOK_OR)
         (only-in "../grammar/sql-parser-ast.rkt" EXPR_BIN)
         (only-in "../sql-core/sql-tree.rkt" SqlExpr)
         (only-in "../runtime/sql-rows.rkt" SqlCollate)
         (only-in "../sql-core/sql-table.rkt" SqlTable)
         (only-in "../sql-rows/sql-bind.rkt" sql-compile-source!)
         (only-in "../sql-rows/sql-schema.rkt" sql-schema-plan!)
         (only-in "../sql-core/sql-plan.rkt" SqlPlan sql-plan-clustered! sql-plan-point! sql-plan-scan!
                  sql-plan-seek! sql-plan-union!))

(provide OrUnionPlan SqlOrBranch SqlOrInfo VisitBranch sql-or-plan sql-or-move! sql-or-search!
         sql-or-visit sql-or-info! sql-compile-or!)

(define-struct SqlOrBranch
  [mode : i32] [slot : i32] [id : i32] [rows : i64] [lo : i64] [hi : i64]
  [lower : Bytes] [upper : Bytes] [probes : InListPlan])

(define-struct OrUnionPlan #:layout c
  [total-est : i64] [table-rows : i64] [conj-idx : i32] [n-branches : i32]
  [all-branches-covered : bool] [paths : (OptionalBox (Vec SqlOrBranch))])

(define-struct SqlOrInfo #:layout c [rows : i64] [mode : i32] [slot : i32] [keys : i32])

(define-fn (no-paths) -> (OptionalBox (Vec SqlOrBranch))
  (box-empty #:types ((Vec SqlOrBranch))))

(define-fn (sql-or-plan [rows : i64]) -> OrUnionPlan
  (OrUnionPlan 0 rows -1 0 #f (no-paths)))

(define-fn (sql-or-move! [dst : (Mut OrUnionPlan)] [src : (Mut OrUnionPlan)]) -> Unit
  (mut-set! dst (OrUnionPlan (field src total-est) (field src table-rows)
                            (field src conj-idx) (field src n-branches) (field src all-branches-covered)
                            (replace-field! src paths (no-paths))))
  (mut-set! src (sql-or-plan 0)))

(define-fn (branch-terms! [branch : (Ref (OptionalBox SqlExpr))] [kinds : (Mut SqlScanKinds)]) -> i32
  (var [count : u64 0])
  (let ([status
         (handle (sql-walk-terms! branch TOK_AND 32 count)
           [(ScanTerm _i slot)
            (let-view ([(xs n) (optional-box-view slot)])
              (when (> n 0)
                (let-view ([e (slice-at xs 0)])
                  (sql-scan-term! kinds (field e kind) (field e op) (field e negated)))))
            1])])
    (if (= status 1) (trunc i32 count) 0)))

;; Prefer an exact PK point. Other selective bounds compete on the row
;; count and seek cost. A branch with no access path rejects the union.
(define-fn (choose-branch! [paths : (Mut (Vec SqlOrBranch))] [cost : (Mut SqlOrCost)]
                           [indexes : (Ref SqlIndexes)] [pk : (Ref PkRange)] [idx : SqlIndexChoice]
                           [inp : InListPlan] [low : (Ref SqlIndexKey)] [high : (Ref SqlIndexKey)]
                           [rows : i64] [n : i32]) -> bool
  (let* ([ic (field idx cost)] [pc (field inp cost)]
         [mode (sql-or-add-ex! cost pk rows (field ic rows) (field ic complete) (field ic clustered)
                               (field pc rows) (field pc pk) (field pc keys) n)]
         [est (field cost branch-rows)])
    (cond
      [(= mode SCAN_MODE_PK_POINT)
       (let ([key (field pk point-key)])
         (vec-push! paths (SqlOrBranch mode -1 -1 est key key (bytes-empty) (bytes-empty) (sql-probe-plan 0))))]
      [(= mode SCAN_MODE_PK_RANGE)
       (vec-push! paths (SqlOrBranch mode -1 -1 est (field pk lo) (field pk hi)
                                    (bytes-empty) (bytes-empty) (sql-probe-plan 0)))]
      [(= mode SCAN_MODE_SEC_IDX)
       (let* ([slot (field idx slot)]
              [id (sql-index-at indexes slot (lambda (im) (field im engine-idx-id)) -1)])
         (when (< id 0) (return #f))
         (vec-push! paths (SqlOrBranch mode slot id est 0 0 (index-key-bytes low) (index-key-bytes high)
                                      (sql-probe-plan 0))))]
      [(= mode SCAN_MODE_IN_LIST)
       (let ([slot (field inp slot)] [id (field inp engine-id)])
         (vec-push! paths (SqlOrBranch mode slot id est 0 0 (bytes-empty) (bytes-empty) inp)))]
      [else (return #f)])
    #t))

(define-fn (branch! [p : (Ref SqlPredicates)] [tm : (Ref SqlTable)] [indexes : (Ref SqlIndexes)]
                    [slot : (Ref (OptionalBox SqlExpr))] [rows : i64] [paths : (Mut (Vec SqlOrBranch))]
                    [cost : (Mut SqlOrCost)]) -> i32
  #:effects (PlanHoisted SourceOuterType BoundValue PrimaryInteger PrimaryRows
             ReadIndexSample IndexRows ProbeInfo ProbeImport SqlCollate)
  (let* ([kinds (SqlScanKinds #f #f #f)] [n (branch-terms! slot kinds)] [pk (sql-pk-new #t)]
         [flags (array-repeat #f 1)] [name (array-repeat (trunc u8 0) 1)])
    (when (<= n 0) (return 0))
    (let-view #:mut ([all (array-slice flags)] [none (sub-slice all 0 0)])
      (handle (sql-index-primary! p tm slot n rows (field kinds comparison) pk none 0)
        [(PredicateId id) id] [(TableRows) rows]))
    (when (field pk empty-range) (return 1))
    (let ([idx (sql-index-none)] [inp (sql-probe-plan rows)]
          [low (SqlIndexKey (array-repeat (trunc u8 0) 256) (bytes-empty) 0)]
          [high (SqlIndexKey (array-repeat (trunc u8 0) 256) (bytes-empty) 0)])
      (unless (field pk is-point)
        (let-view ([all (array-slice name)] [empty (sub-slice all 0 0)])
          (when (field kinds comparison)
            (let ([q (SqlIndexSearch n rows 0 #f #f #f #f)])
              (unless (handle (sql-index-choice! p indexes tm slot q empty 0 idx low high)
                        [(PredicateId id) id])
                (return -1)))
            (when (field idx empty) (return 1)))
          (when (field kinds probes)
            (unless (handle (sql-probe-search! p tm indexes slot #f #f empty 0 inp)
                      [(TableRows) rows])
              (return -1))
            (when (field inp empty-result) (return 1)))))
      (if (choose-branch! paths cost indexes pk idx inp low high rows n) 1 0))))

;; Count first. An oversized disjunction must decline without evaluating
;; any bound or invoking a scalar callback from the rejected candidate.
(define-fn (consider! [p : (Ref SqlPredicates)] [tm : (Ref SqlTable)] [indexes : (Ref SqlIndexes)]
                      [slot : (Ref (OptionalBox SqlExpr))] [pred : i32] [out : (Mut OrUnionPlan)]) -> bool
  #:effects (PlanHoisted SourceOuterType BoundValue PrimaryInteger PrimaryRows
             ReadIndexSample IndexRows ProbeInfo ProbeImport SqlCollate)
  (unless (let-view ([(xs n) (optional-box-view slot)])
            (and (> n 0) (let-view ([e (slice-at xs 0)])
                           (and (= (field e kind) EXPR_BIN) (= (field e op) TOK_OR)))))
    (return #t))
  (var [count : u64 0])
  (unless (and (= (handle (sql-walk-terms! slot TOK_OR 16 count) [(ScanTerm _i _child) 1]) 1)
               (>= count 2)) (return #t))
  (let* ([rows (field out table-rows)] [best (if (= (field out n-branches) 0) -1 (field out total-est))]
         [paths (vec-with-cap #:types (SqlOrBranch) count)] [cost (SqlOrCost 0 0 #t)]
         [rc (handle (sql-walk-terms! slot TOK_OR 16 count)
               [(ScanTerm _i child) (branch! p tm indexes child rows paths cost)])])
    (when (and (= rc 1) (sql-or-better? cost rows best))
      ;; Even zero estimated rows require an SSI read of every live path.
      (mut-set! out (OrUnionPlan (field cost total) rows pred (trunc i32 count)
                                 (field cost complete) (box-present paths))))
    (>= rc 0)))

(define-fn (sql-or-search! [p : (Ref SqlPredicates)] [tm : (Ref SqlTable)]
                           [indexes : (Ref SqlIndexes)] [out : (Mut OrUnionPlan)]) -> bool
  #:effects (PlanHoisted SourceOuterType BoundValue PrimaryInteger PrimaryRows TableRows
             ReadIndexSample IndexRows ProbeInfo ProbeImport SqlCollate)
  (let-view ([terms (field p terms)] [(slots n) (boxed-slice-view terms)])
    (let ([rows (if (> n 0) (perform TableRows) 0)])
      (mut-set! out (sql-or-plan rows))
      (loop ([i : u64 0])
        (cond [(or (>= i n) (> n #x7fffffff)) #t]
              [(let-view ([slot (slice-at slots i)]) (consider! p tm indexes slot (trunc i32 i) out))
               (recur (+! i 1))]
              [else (mut-set! out (sql-or-plan rows)) #f])))))

(define-effect (VisitBranch [branch : (Ref SqlOrBranch)]) -> bool #:call)

(define-fn (sql-or-visit [plan : (Ref OrUnionPlan)]) -> bool
  #:effects (VisitBranch)
  (let-view ([owner (field plan paths)] [(xs m) (optional-box-view owner)])
    (and (> m 0)
         (let-view ([v (slice-at xs 0)] [(paths n) (vec-slice v)])
           (loop ([i : u64 0])
             (or (>= i n)
                 (and (let-view ([path (slice-at paths i)]) (perform VisitBranch path))
                      (recur (+! i 1)))))))))

(define-fn (sql-or-info! [plan : (Ref OrUnionPlan)] [i : u64] [out : (Mut SqlOrInfo)]) -> bool
  (let-view ([owner (field plan paths)] [(xs n) (optional-box-view owner)])
    (and (> n 0)
         (let-view ([v (slice-at xs 0)])
           (vec-with-ref v i
             (lambda (path)
               (let ([keys (with-view ([cost path -> probes cost]) (field cost keys))])
                 (mut-set! out (SqlOrInfo (field path rows) (field path mode) (field path slot) keys))
                 #t))
             #f)))))

(define-fn (compile-branch! [plan : (Mut SqlPlan)] [tm : (Ref SqlTable)] [indexes : (Ref SqlIndexes)]
                            [path : (Ref SqlOrBranch)] [mask : u64]) -> bool
  (let ([mode (field path mode)])
    (cond
      [(= mode SCAN_MODE_PK_POINT) (sql-plan-point! plan (field path lo) mask)]
      [(= mode SCAN_MODE_PK_RANGE) (sql-plan-scan! plan (field path lo) (field path hi) 0 #f mask)]
      [(= mode SCAN_MODE_SEC_IDX)
       (and (sql-index-at indexes (field path slot)
              (lambda (im)
                (and (= (field im engine-idx-id) (field path id))
                     (sql-usable-index? tm im) (sql-schema-plan! plan tm im)))
              #f)
            (with-view ([lo path -> lower] [hi path -> upper])
              (let-view ([(xs n) (bytes-slice lo)] [(ys m) (bytes-slice hi)])
                (sql-plan-seek! plan xs n ys m 0 #f #t mask))))]
      [(= mode SCAN_MODE_IN_LIST)
       (with-view ([probes path -> probes]) (sql-compile-probes! plan tm indexes probes #t mask))]
      [else #f])))

(define-fn (sql-compile-or! [plan : (Mut SqlPlan)] [tm : (Ref SqlTable)] [indexes : (Ref SqlIndexes)]
                            [id : i32] [choice : (Ref OrUnionPlan)] [width : i32] [mask : u64]) -> bool
  (var [count : u64 0])
  (and (handle (sql-or-visit choice)
         [(VisitBranch path)
          (let ([i count])
            (and (< i 16)
                 (begin (set! count (+! i 1))
                        (and (sql-compile-source! plan id tm)
                             (begin
                               (when (!= (field (field tm layout) without-rowid) 0)
                                 (sql-plan-clustered! plan (sql-table-clustered-idx indexes tm)))
                               (compile-branch! plan tm indexes path mask))))))])
       (sql-plan-union! plan width count #t)))
