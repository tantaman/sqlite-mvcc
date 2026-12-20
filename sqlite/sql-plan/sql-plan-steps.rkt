#lang bedrock

;; Compile one left-deep join at a time. Only syntax ordinals cross the
;; boundary. The adapter borrows them while binding an operator and can
;; reuse its pointer scratch space immediately afterwards.
(require "../sql-core/sql-join.rkt" "sql-plan-graph.rkt" "sql-plan-join.rkt"
         "../sql-core/sql-plan-columns.rkt" (only-in "../sql-core/sql-plan.rkt" SqlPlanLimits)
         (only-in "../grammar/sql-parser-ast.rkt" JOIN_INNER JOIN_LEFT JOIN_CROSS))

(provide SqlJoinOperator sql-join-stream!
         JoinFacts JoinEstimate JoinMerge JoinPrimary JoinIndex JoinRows
         JoinCombine JoinRemap JoinFilter)

(define-struct SqlJoinOperator #:layout c
  [source : i32] [kind : i32] [method : i32] [slot : i32] [column : i32]
  [original : bool] [merged : bool] [build-right : bool] [skip : u64] [terms : SqlJoinTerms])

(define-effect (JoinFacts [first : u64] [scope : u64] [facts : (Mut (Slice SqlJoinPredicate n))]
                          [n : u64]) -> Unit #:call)
(define-effect (JoinEstimate [src : i32] [ids : (Ref (Slice i32 n))] [n : u64]
                             [out : (Mut SqlJoinSource)]) -> i32 #:call)
(define-effect (JoinMerge [src : i32] [out : (Mut SqlJoinLayout)]) -> Unit #:call)
(define-effect (JoinPrimary [src : i32] [key : i32] [swapped : bool]) -> bool #:call)
(define-effect (JoinIndex [src : i32] [key : i32] [swapped : bool] [merged : bool]
                          [lookup : (Mut SqlJoinLookup)]) -> i32 #:call)
(define-effect (JoinRows [src : i32]) -> i64 #:call)
(define-effect (JoinCombine [op : (Ref SqlJoinOperator)] [push : (Ref (Slice i32 n))] [n : u64]
                            [residual : (Ref (Slice i32 m))] [m : u64]) -> i32 #:call)
(define-effect (JoinRemap [columns : (Ref (Slice i32 n))] [n : u64]) -> Unit #:call)
(define-effect (JoinFilter [ids : (Ref (Slice i32 n))] [n : u64]) -> Unit #:call)

(define-fn (empty-terms) -> SqlJoinTerms #:inline always
  (SqlJoinTerms (array-repeat 0 16) (array-repeat #f 16) 0 -1 0 0))

;; WHERE terms are grouped once in source order. Reserve room for the
;; right-only ON terms after that source's WHERE entries. Those slots are
;; filled only if the step actually uses an equality join.
(define-fn (partition! [shape : (Ref SqlJoinShape)] [inputs : (Ref (Slice SqlJoinInput n))]
                       [n : u64] [preds : (Mut (Slice SqlJoinPredicate np))] [np : u64]
                       [ranges : (Mut (Slice JoinRange n))] [push : (Mut (Slice i32 m))] [m : u64]) -> bool
  #:requires (and (<= n 64) (<= np m) (<= m #x7fffffff))
  #:effects (JoinFacts)
  (perform JoinFacts 0 n preds np)
  (let ([sizes (array-repeat (trunc i32 0) 64)])
    (let-view #:mut ([all (array-slice sizes)] [counts (sub-slice all 0 n)])
      (sql-join-push! preds np (field shape allowed) (field shape nullable) counts n))
    (var [first : u64 np])
    (var [start : u64 0])
    (for-index ([i n])
      (let* ([input (slice-ref inputs i)] [on (zext u64 (field input on-count))]
             [count (zext u64 (array-ref sizes i))])
        (when (or (< (field input width) 0) (> first m) (> on (- m first))
                  (and (> on 0) (or (= i 0) (not (field shape outer))))
                  (> start m) (> count (- m start)) (> on (- (- m start) count)))
          (return #f))
        (slice-set! ranges i (JoinRange start count first on))
        (set! first (+ first on))
        (set! start (+ (+ start count) on))))
    (unless (= first m) (return #f))
    (for-index ([p np])
      (let ([term (slice-ref preds p)])
        (when (field term used)
          (let ([dst (zext u64 (field term target))] [slot (zext u64 (field term slot))])
            (when (>= dst n) (return #f))
            (let* ([r (slice-ref ranges dst)] [pos (+ (field r start) slot)])
              (when (or (>= slot (field r count)) (>= pos m)) (return #f))
              (slice-set! push pos (trunc i32 p)))))))
    #t))

;; Resolve cardinalities in FROM order. An empty input proves that an
;; inner join is empty. Outer chains never make this inference.
(define-fn (estimate! [ranges : (Ref (Slice JoinRange n))] [n : u64]
                      [ids : (Ref (Slice i32 m))] [m : u64]
                      [sources : (Mut (Slice SqlJoinSource n))]) -> i32
  #:effects (JoinEstimate)
  (for-index ([i n])
    (let* ([r (slice-ref ranges i)] [start (field r start)] [count (field r count)]
           [out (SqlJoinSource 0 0 0.0 #f)])
      (when (or (> start m) (> count (- m start))) (return -1))
      (let-view ([terms (sub-slice ids start count)])
        (let ([rc (perform JoinEstimate (trunc i32 i) terms count out)])
          (when (<= rc 0) (return rc))
          (slice-set! sources i out)))))
  1)

;; For explicit ON equalities the first usable secondary index wins.
;; For USING/NATURAL choose the smallest fanout, preserving ties. In both
;; cases check all primary key alternatives before probing any statistics.
(define-fn (lookup! [op : (Mut SqlJoinOperator)] [input : SqlJoinInput]) -> Unit
  #:effects (JoinPrimary JoinIndex)
  (unless (field input base) (return))
  (let* ([src (field op source)] [terms (field op terms)]
         [merged (field op merged)] [n (zext u64 (field terms count))])
    (when (or (= n 0) (> n 16)) (return))
    (unless merged
      (for-index ([k n])
        (let ([id (array-ref (field terms keys) k)] [swap (array-ref (field terms swapped) k)])
          (when (and (< (field terms driver) 0) (perform JoinPrimary src id swap))
            (set-field! terms driver (trunc i32 k))))))
    (when (>= (field terms driver) 0)
      (set-field! op method PK_LOOKUP)
      (set-field! op terms terms)
      (return))
    (when (field input not-indexed) (return))
    (var [fanout : f64 0.0])
    (for-index ([k n])
      (let* ([id (array-ref (field terms keys) k)] [swap (array-ref (field terms swapped) k)]
             [lookup (SqlJoinLookup -1 0 0 #f #f -1.0 0.0)]
             [slot (if (or merged (< (field op slot) 0))
                       (perform JoinIndex src id swap merged lookup) -1)])
        (when (and (>= slot 0) (field lookup sound) (> (field lookup width) 0)
                   (>= (field lookup column) 0) (< (field lookup column) (field input width))
                   (or (< (field op slot) 0) (f< (field lookup selected) fanout)))
          (set-field! op method INDEX_LOOKUP)
          (set-field! op slot slot)
          (set-field! op column (field lookup column))
          (set-field! terms driver (trunc i32 k))
          (set! fanout (field lookup selected)))))
    (set-field! op terms terms)))

(define-fn (merge! [op : (Mut SqlJoinOperator)] [input : SqlJoinInput]
                   [ordered : bool] [left-base : bool] [pushed : u64]) -> Unit
  #:effects (JoinMerge JoinIndex JoinPrimary JoinRows)
  (let* ([src (field op source)]
         [layout (SqlJoinLayout (array-repeat (SqlJoinPair 0 0 0 0 0) 32) 0 0 0 -1 -1 #f)])
    (perform JoinMerge src layout)
    (let ([n (zext u64 (field layout count))] [terms (empty-terms)] [pk (field layout pk-match)])
      (when (or (not (field layout fast)) (= n 0) (> n 16) (>= pk (field layout count))) (return))
      (set-field! terms count (field layout count))
      (set-field! terms driver pk)
      (for-index ([k n]) (array-set! (field terms keys) k (trunc i32 k)))
      (set-field! op terms terms)
      (set-field! op skip (field layout skip))
      (set-field! op merged #t)
      (set-field! op original #f)
      (set-field! op method HASH_JOIN)
      (lookup! op input)
      ;; Only the first non-LEFT hash join can build on the smaller left
      ;; table without changing output order or losing unmatched rows.
      (when (and (= (field op method) HASH_JOIN) (not ordered)
                 (!= (field input kind) JOIN_LEFT) (= src 1) left-base (= pushed 0))
        (let* ([lhs (perform JoinRows 0)] [rhs (perform JoinRows src)])
          (set-field! op build-right (>= lhs rhs)))))))

;; Bind an ON clause only after all earlier inputs have been consumed.
;; Without an equality key keep the original ON expression intact in the
;; nested loop. Its terms must run before the null-extended row is made.
(define-fn (outer! [op : (Mut SqlJoinOperator)] [input : SqlJoinInput] [joined : u64]
                   [ordered : bool] [left-base : bool] [r : JoinRange]
                   [facts : (Mut (Slice SqlJoinPredicate n))] [n : u64]) -> bool
  #:effects (JoinFacts JoinMerge JoinPrimary JoinIndex JoinRows)
  (let ([kind (field input kind)] [src (field op source)] [first (field r on-start)])
    (unless (or (= kind JOIN_INNER) (= kind JOIN_LEFT) (= kind JOIN_CROSS)) (return #t))
    (when (field input merged)
      (when (and (field input base) (= n 0))
        (merge! op input ordered left-base (field r count)))
      (return #t))
    (when (= n 0) (return #t))
    (perform JoinFacts first (+ (zext u64 src) 1) facts n)
    (let ([terms (empty-terms)])
      (unless (sql-join-step! facts n joined joined src -1 #t (field input base) terms) (return #f))
      (let ([nk (zext u64 (field terms count))])
        (when (= nk 0) (return #t))
        (when (> nk 16) (return #f))
        (for-index ([k nk])
          (let ([id (zext u64 (array-ref (field terms keys) k))])
            (when (or (>= id n) (> first #x7fffffff) (> id (- #x7fffffff first))) (return #f))
            (array-set! (field terms keys) k (trunc i32 (+ first id))))))
      (set-field! op terms terms)
      (set-field! op original #f)
      (set-field! op method HASH_JOIN)
      (lookup! op input)
      #t)))

(define-fn (inner! [op : (Mut SqlJoinOperator)] [input : SqlJoinInput] [joined : u64]
                   [bases : u64] [ordered : bool] [source : SqlJoinSource]
                   [step : SqlJoinPlanStep] [prev : f64]
                   [facts : (Mut (Slice SqlJoinPredicate n))] [n : u64]) -> bool
  (let ([terms (empty-terms)] [action (SqlJoinAction SCAN #f #f)])
    (unless (sql-join-step! facts n joined bases (field op source) (field step eq-conj-idx)
                            #f #f terms)
      (return #f))
    (sql-join-action! action source terms (field step method) (field input base)
                      -1.0 0 prev ordered)
    (set-field! op method (field action method))
    (set-field! op build-right (field action build-right))
    (set-field! op slot (field step index-slot))
    (set-field! op column (field step inlj-r-ci))
    (set-field! op terms terms)
    #t))

;; The ABI binds one step's push and residual ordinals in the same
;; scratch list. Check the combined span, including the WHERE prefix.
(define-fn (combine! [op : (Ref SqlJoinOperator)] [r : JoinRange] [first : u64]
                     [facts : (Ref (Slice SqlJoinPredicate n))] [n : u64]
                     [push : (Mut (Slice i32 m))] [m : u64] [residual : (Mut (Slice i32 m))]) -> i32
  #:effects (JoinCombine)
  (let* ([terms (field op terms)] [extra (zext u64 (field terms pushed))]
         [nr (zext u64 (field terms residual))] [prefix (field r count)] [start (field r start)])
    (when (or (> m #x7fffffff) (> start m) (> prefix m) (> extra (field r on-count))
              (> first m) (> n (- m first)))
      (return -2))
    (let ([np (+ prefix extra)])
      (when (or (> np (- m start)) (> nr m) (> nr (- m np))) (return -2))
      (when (or (> extra 0) (> nr 0))
        (for-index ([i n])
          (let ([term (slice-ref facts i)] [id (trunc i32 (+ first i))])
            (when (>= (field term slot) 0)
              (let ([s (zext u64 (field term slot))])
                (if (>= (field term target) 0)
                    (let ([pos (+ (+ start prefix) s)])
                      (when (or (>= s extra) (>= pos m)) (return -2))
                      (slice-set! push pos id))
                    (let ()
                      (when (or (>= s nr) (>= s m)) (return -2))
                      (slice-set! residual s id))))))))
      (let-view ([pushed (sub-slice push start np)] [rest (sub-slice residual 0 nr)])
        (perform JoinCombine op pushed np rest nr)))))

(define-fn (natural-remap! [left : i32] [width : i32] [skip : u64]) -> i32
  #:effects (JoinRemap)
  (when (< width 0) (return -1))
  (with-arena (a)
    (let* ([n (zext u64 width)] [mem (arena-alloc-slice a n (trunc i32 0))])
      (let-view #:mut ([map (in-deref mem)])
        (let* ([kept (sql-join-map! skip left map n)] [size (zext u64 kept)])
          (when (or (< kept 0) (> size n)) (return -1))
          (let-view ([columns (sub-slice map 0 size)]) (perform JoinRemap columns size))
          kept)))))

;; Reordering changes the physical column order but callers expect the
;; original FROM order. Capture widths before a derived input moves.
(define-fn (restore! [inputs : (Ref (Slice SqlJoinInput n))] [n : u64]
                     [steps : (Ref (Slice SqlJoinPlanStep n))] [width : i32]) -> bool
  #:requires (<= n 64)
  #:effects (JoinRemap)
  (when (< width 0) (return #f))
  (let ([ord (array-repeat (trunc i32 0) 64)] [sizes (array-repeat (trunc i32 0) 64)])
    (var [changed : bool #f])
    (for-index ([k n])
      (let* ([src (field (slice-ref steps k) tbl-idx)] [j (zext u64 src)])
        (when (>= j n) (return #f))
        (when (!= j k) (set! changed #t))
        (array-set! ord k src)
        (array-set! sizes k (field (slice-ref inputs j) width))))
    (unless changed (return #t))
    (with-arena (a)
      (let* ([m (zext u64 width)] [mem (arena-alloc-slice a m (trunc i32 0))])
        (let-view ([all (array-slice ord)] [order (sub-slice all 0 n)]
                   [counts (array-slice sizes)] [widths (sub-slice counts 0 n)])
          (let-view #:mut ([map (in-deref mem)])
            (unless (sql-restore-columns! order widths n map m) (return #f))
            (perform JoinRemap map m)
            #t))))))

(define-fn (steps! [shape : (Ref SqlJoinShape)] [inputs : (Ref (Slice SqlJoinInput n))] [n : u64]
                   [ranges : (Ref (Slice JoinRange n))] [sources : (Ref (Slice SqlJoinSource n))]
                   [steps : (Ref (Slice SqlJoinPlanStep n))] [ordered : bool]
                   [facts : (Mut (Slice SqlJoinPredicate m))] [m : u64] [np : u64]
                   [push : (Mut (Slice i32 m))] [residual : (Mut (Slice i32 m))]) -> i32
  #:requires (and (>= n 2) (<= n 64) (<= np m) (<= m #x7fffffff))
  #:effects (JoinFacts JoinMerge JoinPrimary JoinIndex JoinRows JoinCombine JoinRemap JoinFilter)
  (let ([fixed (field shape outer)] [left-base (field (slice-ref inputs 0) base)])
    (var [joined : u64 0])
    (var [width : i32 0])
    (for-index ([k n])
      (let* ([step (slice-ref steps k)] [src (if fixed (trunc i32 k) (field step tbl-idx))]
             [j (zext u64 src)])
        (when (>= j n) (return 0))
        (let* ([bit (shl (zext u64 1) j)] [input (slice-ref inputs j)] [r (slice-ref ranges j)])
          (when (!= (bitand joined bit) 0) (return 0))
          (if (= k 0)
              (set! width (field input width))
              (let* ([op (SqlJoinOperator src (if fixed (field input kind) JOIN_INNER)
                                          NESTED_LOOP -1 -1 fixed #f #t 0 (empty-terms))]
                     [first (if fixed (field r on-start) 0)] [len (if fixed (field r on-count) np)])
                (when (or (> first m) (> len (- m first))) (return 0))
                (let-view #:mut ([part (sub-slice facts first len)])
                  (unless (if fixed
                              (outer! op input joined ordered left-base r part len)
                              (inner! op input joined (field shape bases) ordered (slice-ref sources j)
                                      step (field (slice-ref steps (- k 1)) est-rows) part len))
                    (return 0))
                  (let ([next (combine! op r first part len push m residual)])
                    (when (< next 0) (return (if (= next -1) -1 0)))
                    (set! width (if (field op merged)
                                    (natural-remap! width next (field op skip)) next))
                    (when (< width 0) (return 0))))))
          (set! joined (bitor joined bit)))))
    (unless (or fixed (restore! inputs n steps width)) (return 0))
    ;; WHERE terms that must see the final row run after null extension
    ;; and removal of duplicate USING/NATURAL columns.
    (var [count : u64 0])
    (for-index ([p np])
      (unless (field (slice-ref facts p) used)
        (let ([k count])
          (when (>= k m) (return 0))
          (slice-set! residual k (trunc i32 p))
          (set! count (+! k 1)))))
    (let ([left count])
      (when (> left m) (return 0))
      (when (> left 0)
        (let-view ([rest (sub-slice residual 0 left)]) (perform JoinFilter rest left))))
    1))

;; 3 means a proven empty inner join. Other return codes follow
;; sql-join-open!. Every temporary slice dies before the plan is run.
(define-fn (sql-join-stream! [shape : (Ref SqlJoinShape)] [limits : (Ref SqlPlanLimits)]
                            [inputs : (Ref (Slice SqlJoinInput n))] [n : u64]
                            [np : u64] [m : u64]) -> i32
  #:effects (JoinFacts JoinEstimate JoinKey JoinProjection JoinOrder JoinScan JoinProjected
             JoinMerge JoinPrimary JoinIndex JoinRows JoinCombine JoinRemap JoinFilter)
  (when (or (< n 2) (> n 64) (> np m) (> m #x7fffffff)) (return 0))
  (with-arena (a)
    (let ([predicates (arena-alloc-slice a m (SqlJoinPredicate 0 0 0 -1 -1 #f #f))]
          [grouped (arena-alloc-slice a m (trunc i32 0))]
          [rest (arena-alloc-slice a m (trunc i32 0))]
          [offsets (arena-alloc-slice a n (JoinRange 0 0 0 0))]
          [tables (arena-alloc-slice a n (SqlJoinSource 0 0 0.0 #f))]
          [plan (arena-alloc-slice a n (SqlJoinPlanStep 0 SCAN -1 -1 -1 0.0))])
      (let-view #:mut ([facts (in-deref predicates)] [push (in-deref grouped)]
                       [residual (in-deref rest)] [ranges (in-deref offsets)]
                       [sources (in-deref tables)] [steps (in-deref plan)])
        (let-view #:mut ([preds (sub-slice facts 0 np)])
          (unless (partition! shape inputs n preds np ranges push m) (return 0)))
        (let ([rc (if (field shape outer) 1 (estimate! ranges n push m sources))])
          (when (< rc 0) (return -1))
          (let ([opened (let-view ([terms (sub-slice facts 0 np)])
                          (sql-join-open! shape limits (= rc 0) sources n terms np ranges push m steps))])
            (when (<= opened 0) (return opened))
            (when (= rc 0) (return 3))
            (let ([built (steps! shape inputs n ranges sources steps (= opened 2) facts m np push residual)])
              (if (> built 0) opened built))))))))
