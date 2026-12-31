#lang bedrock

;; Declarative SQLite Expression & Relational Query Plan Rewriter.
;;
;; Provides:
;;   1. `PlanExpr` (with `ExprAtom`) and `simplify-expr`:
;;      - Constant folding (Add, Sub, Mul, Eq, Lt)
;;      - SQL NULL propagation (Add, Sub, Mul, Eq, Lt, Not)
;;      - Algebraic identities (+0, -0, *1, *0, col==col, col-col)
;;      - SQL 3-valued boolean logic (AND/OR/NOT with True/False/Null)
;;   2. `RelPlan` (with `AtomPred`, `PlanPred`, `ScanNode`, `CorePlan`) and
;;      `optimize-plan`:
;;      - Redundant `TRUE` filter elimination
;;      - Dead `FALSE` filter & `LIMIT 0` elimination (`RPEmpty`)
;;      - Stacked filter combination (`Filter(Filter(s, p1), p2) -> Filter(s, p1 AND p2)`)
;;      - Join predicate pushdown to left and right scan inputs (both fresh & merging)
;;      - Nested `LIMIT` collapsing (`Limit(Limit(p, n1), n2) -> Limit(p, min(n1, n2))`)
;;   3. Fixpoint drivers `simplify-expr-fixpoint` and `optimize-plan-fixpoint`,
;;      plus `ExprAtom -> SqlVal` conversion for downstream planner/VM lowering.

(require "../common/bytes.rkt"
         "../format/value.rkt")

(provide
 ;; Expression IR
 ExprAtom EANull EAInt EABool EACol EABoolCol
 PlanExpr PEAtom PEAdd PESub PEMul PEEq PELt PEAnd PEOr PENot
 ;; Expression predicates & conversions
 atom-is-null?
 atom-is-nonnull-int?
 atom-is-int-or-null?
 atom-is-bool-or-null?
 atom-literal->sql-val
 ;; Expression rewrite pass & fixpoint
 simplify-expr
 simplify-expr-fixpoint
 ;; Relational plan IR
 AtomPred APTrue APFalse APColEqConst APColNeConst APColLtConst APColGtConst APColEqCol
 PlanPred PPTrue PPFalse PPAtom PPAnd2 PPAnd3
 ScanNode SNScan SNFilter
 CorePlan CPScan CPFilter CPJoin CPProject
 RelPlan  RPEmpty RPCore RPFilter RPLimit RPLimit2
 ;; Plan predicate & structural helpers
 scan-node-tbl
 atom-pred-refs-only-tbl?
 pred-refs-only-tbl?
 pred-can-combine?
 pred-combine
 ;; Relational plan rewrite pass & fixpoint
 optimize-plan
 optimize-plan-fixpoint)

;; ============================================================================
;; 1. Expression IR (`ExprAtom` & `PlanExpr`) + `simplify-expr`
;; ============================================================================

(define-union ExprAtom
  (EANull)
  (EAInt     [v : i64])
  (EABool    [v : bool])
  (EACol     [tbl : u32] [col : u32])
  (EABoolCol [tbl : u32] [col : u32]))

(define-union PlanExpr
  (PEAtom [a : ExprAtom])
  (PEAdd  [a : ExprAtom] [b : ExprAtom])
  (PESub  [a : ExprAtom] [b : ExprAtom])
  (PEMul  [a : ExprAtom] [b : ExprAtom])
  (PEEq   [a : ExprAtom] [b : ExprAtom])
  (PELt   [a : ExprAtom] [b : ExprAtom])
  (PEAnd  [a : ExprAtom] [b : ExprAtom])
  (PEOr   [a : ExprAtom] [b : ExprAtom])
  (PENot  [a : ExprAtom]))

(define-fn (atom-is-null? [a : ExprAtom]) -> bool
  (match a
    [(EANull) #t]
    [_ #f]))

(define-fn (atom-is-nonnull-int? [a : ExprAtom]) -> bool
  (match a
    [(EAInt _)   #t]
    [(EACol _ _) #t]
    [_ #f]))

(define-fn (atom-is-int-or-null? [a : ExprAtom]) -> bool
  (match a
    [(EANull)    #t]
    [(EAInt _)   #t]
    [(EACol _ _) #t]
    [_ #f]))

(define-fn (atom-is-bool-or-null? [a : ExprAtom]) -> bool
  (match a
    [(EANull)        #t]
    [(EABool _)      #t]
    [(EABoolCol _ _) #t]
    [_ #f]))

(define-fn (atom-literal->sql-val [a : ExprAtom]) -> SqlVal
  (match a
    [(EANull)        (SqlNull)]
    [(EAInt v)       (SqlInt v)]
    [(EABool b)      (SqlInt (if b 1 0))]
    [(EACol _ _)     (SqlNull)]
    [(EABoolCol _ _) (SqlNull)]))

(define-fn (simplify-expr [e : PlanExpr]) -> PlanExpr
  (match e
    [(PEAdd x y)
     (match x
       [(EANull) (PEAtom (EANull))]
       [(EAInt a)
        (match y
          [(EANull)  (PEAtom (EANull))]
          [(EAInt b) (PEAtom (EAInt (+ a b)))]
          [_ (if (and (= a 0) (atom-is-int-or-null? y)) (PEAtom y) e)])]
       [_
        (match y
          [(EANull)  (PEAtom (EANull))]
          [(EAInt b) (if (and (= b 0) (atom-is-int-or-null? x)) (PEAtom x) e)]
          [_ e])])]
    [(PESub x y)
     (match x
       [(EANull) (PEAtom (EANull))]
       [(EAInt a)
        (match y
          [(EANull)  (PEAtom (EANull))]
          [(EAInt b) (PEAtom (EAInt (- a b)))]
          [_ e])]
       [(EACol t1 c1)
        (match y
          [(EANull) (PEAtom (EANull))]
          [(EAInt b) (if (= b 0) (PEAtom x) e)]
          [(EACol t2 c2) (if (and (= t1 t2) (= c1 c2)) (PEAtom (EAInt 0)) e)]
          [_ e])]
       [_
        (match y
          [(EANull) (PEAtom (EANull))]
          [_ e])])]
    [(PEMul x y)
     (match x
       [(EANull) (PEAtom (EANull))]
       [(EAInt a)
        (match y
          [(EANull)  (PEAtom (EANull))]
          [(EAInt b) (PEAtom (EAInt (* a b)))]
          [_ (cond
               [(and (= a 1) (atom-is-int-or-null? y)) (PEAtom y)]
               [(and (= a 0) (atom-is-nonnull-int? y)) (PEAtom (EAInt 0))]
               [else e])])]
       [_
        (match y
          [(EANull) (PEAtom (EANull))]
          [(EAInt b)
           (cond
             [(and (= b 1) (atom-is-int-or-null? x)) (PEAtom x)]
             [(and (= b 0) (atom-is-nonnull-int? x)) (PEAtom (EAInt 0))]
             [else e])]
          [_ e])])]
    [(PEEq x y)
     (match x
       [(EANull) (PEAtom (EANull))]
       [(EAInt a)
        (match y
          [(EANull)  (PEAtom (EANull))]
          [(EAInt b) (PEAtom (EABool (= a b)))]
          [_ e])]
       [(EACol t1 c1)
        (match y
          [(EANull) (PEAtom (EANull))]
          [(EACol t2 c2) (if (and (= t1 t2) (= c1 c2)) (PEAtom (EABool #t)) e)]
          [_ e])]
       [_
        (match y
          [(EANull) (PEAtom (EANull))]
          [_ e])])]
    [(PELt x y)
     (match x
       [(EANull) (PEAtom (EANull))]
       [(EAInt a)
        (match y
          [(EANull)  (PEAtom (EANull))]
          [(EAInt b) (PEAtom (EABool (< a b)))]
          [_ e])]
       [_
        (match y
          [(EANull) (PEAtom (EANull))]
          [_ e])])]
    [(PEAnd x y)
     (match x
       [(EABool a)
        (if a
            (if (atom-is-bool-or-null? y) (PEAtom y) e)
            (PEAtom (EABool #f)))]
       [_
        (match y
          [(EABool b)
           (if b
               (if (atom-is-bool-or-null? x) (PEAtom x) e)
               (PEAtom (EABool #f)))]
          [_ e])])]
    [(PEOr x y)
     (match x
       [(EABool a)
        (if a
            (PEAtom (EABool #t))
            (if (atom-is-bool-or-null? y) (PEAtom y) e))]
       [_
        (match y
          [(EABool b)
           (if b
               (PEAtom (EABool #t))
               (if (atom-is-bool-or-null? x) (PEAtom x) e))]
          [_ e])])]
    [(PENot x)
     (match x
       [(EANull)   (PEAtom (EANull))]
       [(EABool b) (PEAtom (EABool (not b)))]
       [_ e])]
    [_ e]))

(define-fn (simplify-expr-fixpoint [e : PlanExpr]) -> PlanExpr
  (simplify-expr (simplify-expr e)))

;; ============================================================================
;; 2. Relational Algebra IR (`RelPlan`) & `optimize-plan`
;; ============================================================================

(define-union AtomPred
  (APTrue)
  (APFalse)
  (APColEqConst [tbl : u32] [col : u32] [val : i64])
  (APColNeConst [tbl : u32] [col : u32] [val : i64])
  (APColLtConst [tbl : u32] [col : u32] [val : i64])
  (APColGtConst [tbl : u32] [col : u32] [val : i64])
  (APColEqCol   [t1 : u32] [c1 : u32] [t2 : u32] [c2 : u32]))

(define-union PlanPred
  (PPTrue)
  (PPFalse)
  (PPAtom [a : AtomPred])
  (PPAnd2 [a : AtomPred] [b : AtomPred])
  (PPAnd3 [a : AtomPred] [b : AtomPred] [c : AtomPred]))

(define-union ScanNode
  (SNScan   [tbl : u32])
  (SNFilter [tbl : u32] [pred : PlanPred]))

(define-union CorePlan
  (CPScan    [tbl : u32])
  (CPFilter  [child : ScanNode] [pred : PlanPred])
  (CPJoin    [left : ScanNode] [right : ScanNode] [join-pred : AtomPred])
  (CPProject [child : ScanNode] [col0 : u32] [col1 : u32]))

(define-union RelPlan
  (RPEmpty)
  (RPCore   [core : CorePlan])
  (RPFilter [core : CorePlan] [pred : PlanPred])
  (RPLimit  [core : CorePlan] [limit : u64])
  (RPLimit2 [core : CorePlan] [inner-limit : u64] [outer-limit : u64]))

(define-fn (scan-node-tbl [sn : ScanNode]) -> u32
  (match sn
    [(SNScan t)     t]
    [(SNFilter t _) t]))

(define-fn (atom-pred-refs-only-tbl? [ap : AtomPred] [target : u32]) -> bool
  (match ap
    [(APTrue)              #t]
    [(APFalse)             #t]
    [(APColEqConst t _ _)  (= t target)]
    [(APColNeConst t _ _)  (= t target)]
    [(APColLtConst t _ _)  (= t target)]
    [(APColGtConst t _ _)  (= t target)]
    [(APColEqCol t1 _ t2 _) (and (= t1 target) (= t2 target))]))

(define-fn (pred-refs-only-tbl? [p : PlanPred] [target : u32]) -> bool
  (match p
    [(PPTrue)         #t]
    [(PPFalse)        #t]
    [(PPAtom a)       (atom-pred-refs-only-tbl? a target)]
    [(PPAnd2 a b)     (and (atom-pred-refs-only-tbl? a target)
                           (atom-pred-refs-only-tbl? b target))]
    [(PPAnd3 a b c)   (and (atom-pred-refs-only-tbl? a target)
                           (and (atom-pred-refs-only-tbl? b target)
                                (atom-pred-refs-only-tbl? c target)))]))

(define-fn (pred-arity [p : PlanPred]) -> u8
  (match p
    [(PPTrue)       0]
    [(PPFalse)      0]
    [(PPAtom _)     1]
    [(PPAnd2 _ _)   2]
    [(PPAnd3 _ _ _) 3]))

(define-fn (pred-can-combine? [p1 : PlanPred] [p2 : PlanPred]) -> bool
  (let ([n1 (pred-arity p1)]
        [n2 (pred-arity p2)])
    (<= (+ n1 n2) 3)))

(define-fn (pred-combine [p1 : PlanPred] [p2 : PlanPred]) -> PlanPred
  (match p1
    [(PPFalse) (PPFalse)]
    [(PPTrue)  p2]
    [(PPAtom a1)
     (match p2
       [(PPFalse)      (PPFalse)]
       [(PPTrue)       (PPAtom a1)]
       [(PPAtom b1)    (PPAnd2 a1 b1)]
       [(PPAnd2 b1 b2) (PPAnd3 a1 b1 b2)]
       [_              p1])]
    [(PPAnd2 a1 a2)
     (match p2
       [(PPFalse)   (PPFalse)]
       [(PPTrue)    (PPAnd2 a1 a2)]
       [(PPAtom b1) (PPAnd3 a1 a2 b1)]
       [_           p1])]
    [(PPAnd3 a1 a2 a3)
     (match p2
       [(PPFalse) (PPFalse)]
       [(PPTrue)  (PPAnd3 a1 a2 a3)]
       [_         p1])]))

(define-fn (optimize-plan [p : RelPlan]) -> RelPlan
  (match p
    [(RPFilter core pred)
     (match pred
       [(PPTrue)  (RPCore core)]
       [(PPFalse) (RPEmpty)]
       [_
        (match core
          [(CPFilter child p1)
           (if (pred-can-combine? p1 pred)
               (RPCore (CPFilter child (pred-combine p1 pred)))
               p)]
          [(CPJoin left right jp)
           (let ([lt (scan-node-tbl left)]
                 [rt (scan-node-tbl right)])
             (if (= lt rt)
                 p
                 (let ([can-left?
                        (and (pred-refs-only-tbl? pred lt)
                             (match left
                               [(SNScan _) #t]
                               [(SNFilter _ p1) (pred-can-combine? p1 pred)]))])
                   (if can-left?
                       (match left
                         [(SNScan t1)
                          (RPCore (CPJoin (SNFilter t1 pred) right jp))]
                         [(SNFilter t1 p1)
                          (RPCore (CPJoin (SNFilter t1 (pred-combine p1 pred)) right jp))])
                       (if (pred-refs-only-tbl? pred rt)
                           (match right
                             [(SNScan t2)
                              (RPCore (CPJoin left (SNFilter t2 pred) jp))]
                             [(SNFilter t2 p2)
                              (if (pred-can-combine? p2 pred)
                                  (RPCore (CPJoin left (SNFilter t2 (pred-combine p2 pred)) jp))
                                  p)])
                           p)))))]
          [(CPScan tbl)
           (RPCore (CPFilter (SNScan tbl) pred))]
          [_ p])])]
    [(RPCore core)
     (match core
       [(CPFilter child pred)
        (match pred
          [(PPFalse) (RPEmpty)]
          [(PPTrue)
           (match child
             [(SNScan tbl) (RPCore (CPScan tbl))]
             [(SNFilter tbl p1)
              (if (pred-can-combine? p1 pred)
                  (RPCore (CPFilter (SNScan tbl) (pred-combine p1 pred)))
                  p)])]
          [_
           (match child
             [(SNFilter tbl p1)
              (if (pred-can-combine? p1 pred)
                  (RPCore (CPFilter (SNScan tbl) (pred-combine p1 pred)))
                  p)]
             [_ p])])]
       [(CPJoin left right jp)
        (match left
          [(SNFilter t1 p1)
           (match p1
             [(PPTrue) (RPCore (CPJoin (SNScan t1) right jp))]
             [_
              (match right
                [(SNFilter t2 p2)
                 (match p2
                   [(PPTrue) (RPCore (CPJoin left (SNScan t2) jp))]
                   [_ p])]
                [_ p])])]
          [_
           (match right
             [(SNFilter t2 p2)
              (match p2
                [(PPTrue) (RPCore (CPJoin left (SNScan t2) jp))]
                [_ p])]
             [_ p])])]
       [_ p])]
    [(RPLimit core n)
     (if (= n 0) (RPEmpty) p)]
    [(RPLimit2 core n1 n2)
     (cond
       [(= n1 0) (RPEmpty)]
       [(= n2 0) (RPEmpty)]
       [else (RPLimit core (if (< n1 n2) n1 n2))])]
    [_ p]))

(define-fn (optimize-plan-fixpoint [p : RelPlan]) -> RelPlan
  (loop ([i : u64 0] [cur : RelPlan p]) #:invariant (<= i 6)
    (if (< i 6)
        (recur (+ i 1) (optimize-plan cur))
        cur)))
