#lang bedrock

;; Planning for grouped SELECTs and UNION ALL. Effects resolve only the
;; current syntax node or catalog entry. Numeric ordinals into another
;; list are validated here before the adapter can dereference them.
(require (only-in "../sql-core/sql-plan.rkt" SqlPlanRoute SqlPlanLimits)
         (only-in "../runtime/funcs.rkt" AGG_COUNT_STAR AGG_COUNT AGG_SUM AGG_TOTAL AGG_AVG AGG_MIN AGG_MAX))

(provide SqlSelectTerm SelectTerm
         SqlUnionBranch SqlUnionInput UnionStart UnionNext UnionStar UnionSource UnionWidth
         sql-plan-compound
         SqlGroupCall SqlGroupLayout GroupLoose GroupScope GroupMask GroupScan GroupJoin
         GroupProject GroupCollect GroupCall GroupBind GroupMatch sql-plan-groups!)

;; A literal position is one-based. Non-integers use position zero.
;; A GROUP BY integer outside the result width remains an expression.
(define-struct SqlSelectTerm #:layout c [position : i64] [missing : bool] [nested : bool])
(define-effect (SelectTerm [ordering : bool] [index : i32] [out : (Mut SqlSelectTerm)]) -> Unit #:call)

(define-fn (projected [position : i64] [width : i32]) -> i32 #:inline always
  (if (and (>= position 1) (<= position (sext i64 width))) (trunc i32 (- position 1)) -1))

(define-struct SqlUnionBranch #:layout c
  [values : bool] [width : i32] [items : i32] [sources : i32])
(define-struct SqlUnionInput #:layout c
  [base : bool] [merged : bool] [matches : bool] [schema : bool] [cte : bool])

(define-effect (UnionStart) -> i32 #:call)
(define-effect (UnionNext [out : (Mut SqlUnionBranch)]) -> bool #:call)
(define-effect (UnionStar [item : i32]) -> bool #:call)
(define-effect (UnionSource [item : i32] [source : i32] [out : (Mut SqlUnionInput)]) -> Unit #:call)
(define-effect (UnionWidth [source : i32]) -> i32 #:call)

;; Infer the width of an unopened branch. A qualified star can skip
;; unmatched tables. A merged or computed source needs the general
;; resolver even if its name would not match the qualifier.
(define-fn (branch-width [b : (Ref SqlUnionBranch)]) -> i32
  #:effects (UnionStar UnionSource UnionWidth)
  (when (field b values) (return (field b width)))
  (when (or (< (field b items) 0) (< (field b sources) 0)) (return -1))
  (let ([n (zext u64 (field b items))] [m (zext u64 (field b sources))])
    (var [total : i32 0])
    (for-index ([i n])
      (let ([item (trunc i32 i)])
        (if (perform UnionStar item)
            (begin
              (when (= m 0) (return -1))
              (for-index ([j m])
                (let ([src (trunc i32 j)] [f (SqlUnionInput #f #f #f #f #f)])
                  (perform UnionSource item src f)
                  (when (or (not (field f base)) (field f merged)) (return -1))
                  (when (field f matches)
                    (let ([w (cond [(field f schema) 5] [(field f cte) -1]
                                   [else (perform UnionWidth src)])])
                      (when (or (< w 0) (> w (- #x7fffffff total))) (return -1))
                      (set! total (+ total w)))))))
            (begin
              (when (= total #x7fffffff) (return -1))
              (set! total (+ total 1))))))
    total))

;; The first branch determines the result schema. Check every following
;; branch before the first row, even for LIMIT 1. Return -2 to report an
;; arity mismatch, -1 on evaluation failure, 0 to defer dynamic schemas.
(define-fn (sql-plan-compound [limits : (Ref SqlPlanLimits)] [ordering : i32]) -> i32
  #:effects (SelectTerm UnionStart UnionNext UnionStar UnionSource UnionWidth)
  (when (or (< ordering 0) (and (> ordering 0) (not (field limits topk)))) (return 0))
  (for-index ([i (zext u64 ordering)])
    (let ([term (SqlSelectTerm 0 #f #f)])
      (perform SelectTerm #t (trunc i32 i) term)
      (when (field term nested) (return 0))))
  (let ([first (perform UnionStart)] [branch (SqlUnionBranch #f 0 0 0)])
    (when (< first 0) (return -1))
    (while (perform UnionNext branch)
      (let ([width (branch-width branch)])
        (when (< width 0) (return 0))
        (when (!= width first) (return -2))))
    1))

(define-struct SqlGroupCall #:layout c
  [id : u32] [args : i32] [distinct : bool] [present : bool] [nested : bool] [coll : u8])

(define-struct SqlGroupLayout #:layout c
  [kinds : (Array u8 64)] [colls : (Array u8 64)] [groups : (Array u8 64)] [count : i32])

(define-effect (GroupLoose) -> bool #:call)
(define-effect (GroupScope) -> i32 #:call)
(define-effect (GroupMask [group : bool] [index : i32]) -> u64 #:call)
(define-effect (GroupScan [mask : u64]) -> i32 #:call)
(define-effect (GroupJoin [outer : bool]) -> i32 #:call)
(define-effect (GroupProject) -> i32 #:call)
(define-effect (GroupCollect [index : i32]) -> i32 #:call)
(define-effect (GroupCall [index : i32] [call : (Mut SqlGroupCall)]) -> Unit #:call)
(define-effect (GroupBind [group : i32] [projection : i32]) -> i32 #:call)
(define-effect (GroupMatch [order : i32] [projection : i32] [group : i32]) -> bool #:call)

;; GROUP BY reads SELECT, GROUP BY and HAVING columns. Scan predicates
;; contribute their own masks after access path selection. A negative
;; index denotes the single HAVING expression.
(define-fn (group-source [single : bool] [outer : bool] [items : u64] [groups : u64]) -> i32
  #:effects (GroupScope GroupMask GroupScan GroupJoin)
  (unless single (return (perform GroupJoin outer)))
  (let ([rc (perform GroupScope)]) (when (<= rc 0) (return rc)))
  (var [mask : u64 0])
  (for-index ([i items])
    (unless (= mask #xffffffffffffffff)
      (set! mask (bitor mask (perform GroupMask #f (trunc i32 i))))))
  (for-index ([g groups])
    (unless (= mask #xffffffffffffffff)
      (set! mask (bitor mask (perform GroupMask #t (trunc i32 g))))))
  (unless (= mask #xffffffffffffffff)
    (set! mask (bitor mask (perform GroupMask #t -1))))
  (perform GroupScan mask))

;; These codes are the input kinds consumed by the streaming aggregate.
;; COUNT(*) is the only supported call without an argument program.
(define-fn (group-kind [call : (Ref SqlGroupCall)]) -> i32
  (when (field call distinct) (return -1))
  (let ([id (field call id)])
    (when (= id (AGG_COUNT_STAR)) (return 0))
    (when (or (!= (field call args) 1) (not (field call present)) (field call nested)
              (>= (field call coll) 3))
      (return -1))
    (cond [(= id (AGG_COUNT)) 1] [(= id (AGG_SUM)) 2] [(= id (AGG_TOTAL)) 3]
          [(= id (AGG_AVG)) 4] [(= id (AGG_MIN)) 5] [(= id (AGG_MAX)) 6]
          [else -1])))

;; A sorted LIMIT over grouping keys may discard entire groups before
;; finalizing SUM. Leave that case to the materializing executor so that
;; an integer overflow in a discarded group cannot fail the query.
(define-fn (orders-by-group? [orders : u64] [width : i32] [groups : u64]) -> bool
  #:effects (SelectTerm GroupMatch)
  (for-index ([i orders])
    (let ([order (trunc i32 i)] [term (SqlSelectTerm 0 #f #f)])
      (perform SelectTerm #t order term)
      (let ([slot (projected (field term position) width)])
        (var [found : bool #f])
        (for-index ([g groups])
          (unless found (set! found (perform GroupMatch order slot (trunc i32 g)))))
        (unless found (return #f)))))
  #t)

(define-fn (sql-plan-groups! [route : (Ref SqlPlanRoute)] [limits : (Ref SqlPlanLimits)]
                             [single : bool] [items : i32] [groups : i32] [orders : i32]
                             [distinct : bool] [invalid-where : bool] [layout : (Mut SqlGroupLayout)]) -> i32
  #:effects (SelectTerm GroupLoose GroupScope GroupMask GroupScan GroupJoin GroupProject
             GroupCollect GroupCall GroupBind GroupMatch)
  (when (or (< groups 0) (> groups 64) (<= items 0) (< orders 0)) (return 0))
  (when (and (field route loose-group) (perform GroupLoose)) (return 0))
  (when (or invalid-where (and (> orders 0) (not (field limits topk)))) (return 0))
  (let ([ng (zext u64 groups)] [no (zext u64 orders)] [positions (array-repeat (sext i64 0) 64)])
    (for-index ([g ng])
      (let ([term (SqlSelectTerm 0 #f #f)])
        (perform SelectTerm #f (trunc i32 g) term)
        (when (or (field term missing) (field term nested)) (return 0))
        (array-set! positions g (field term position))))
    (for-index ([i no])
      (let ([term (SqlSelectTerm 0 #f #f)])
        (perform SelectTerm #t (trunc i32 i) term)
        (when (field term missing) (return 0))))
    (let ([rc (group-source single (field route outer) (zext u64 items) ng)])
      (when (<= rc 0) (return rc)))
    (let ([width (perform GroupProject)])
      (when (<= width 0) (return width))
      (for-index ([i (zext u64 width)])
        (when (< (perform GroupCollect (trunc i32 i)) 0) (return 0)))
      (let* ([count (perform GroupCollect -1)] [na (zext u64 count)])
        (when (> na 64) (return 0))
        (set-field! layout count count)
        (var [sum : bool #f])
        (with-view #:mut ([kinds layout -> kinds] [colls layout -> colls])
          (for-index ([a na])
            (let ([call (SqlGroupCall 0 0 #f #f #f 0)])
              (perform GroupCall (trunc i32 a) call)
              (let ([kind (group-kind call)])
                (when (< kind 0) (return 0))
                (when (= (field call id) (AGG_SUM)) (set! sum #t))
                (array-set! kinds a (trunc u8 kind))
                (array-set! colls a (if (= kind 0) 0 (field call coll)))))))
        (with-view #:mut ([keys layout -> groups])
          (for-index ([g ng])
            (let* ([slot (projected (array-ref positions g) width)]
                   [coll (perform GroupBind (trunc i32 g) slot)])
              (when (or (< coll 0) (>= coll 3)) (return 0))
              (array-set! keys g (trunc u8 coll)))))
        (when (and sum (> ng 0) (> no 0) (field limits active) (not distinct)
                   (orders-by-group? no width ng))
          (return 0))
        1))))
