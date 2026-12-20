#lang db/rewrite

;; Declarative SQLite Expression & Relational Query Plan Rewriter (`#lang db/rewrite`).
;;
;; Provides:
;;   1. `PlanExpr` (with `ExprAtom`) and `simplify-expr` (`define-rewrite-set`):
;;      - Constant folding (Add, Sub, Mul, Eq, Lt)
;;      - SQL NULL propagation (Add, Sub, Mul, Eq, Lt, Not)
;;      - Algebraic identities (+0, -0, *1, *0, col==col, col-col)
;;      - SQL 3-valued boolean logic (AND/OR/NOT with True/False/Null)
;;   2. `RelPlan` (with `AtomPred`, `PlanPred`, `ScanNode`, `CorePlan`) and
;;      `optimize-plan` (`define-rewrite-set`):
;;      - Redundant `TRUE` filter elimination
;;      - Dead `FALSE` filter & `LIMIT 0` elimination (`RPEmpty`)
;;      - Stacked filter combination (`Filter(Filter(s, p1), p2) -> Filter(s, p1 AND p2)`)
;;      - Join predicate pushdown to left and right scan inputs (both fresh & merging)
;;      - Nested `LIMIT` collapsing (`Limit(Limit(p, n1), n2) -> Limit(p, min(n1, n2))`)
;;   3. Fixpoint drivers `simplify-expr-fixpoint` and `optimize-plan-fixpoint`,
;;      plus `ExprAtom -> SqlVal` conversion for downstream planner/VM lowering.
;;
;; Every individual rule is automatically exported in `(submod sqlite/rewrite rewrite-tests)`
;; for randomized semantic equivalence testing via `run-rewrite-tests`.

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
 ;; Expression rewrite set & fixpoint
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
 ;; Relational plan rewrite set & fixpoint
 optimize-plan
 optimize-plan-fixpoint)

;; ============================================================================
;; 1. Expression IR (`ExprAtom` & `PlanExpr`) + `simplify-expr`
;; ============================================================================

;; Non-resource (Copy) atomic expression operands:
;;   - EANull:    SQL NULL
;;   - EAInt:     64-bit signed integer literal
;;   - EABool:    boolean literal (TRUE / FALSE)
;;   - EACol:     non-null integer column reference (tbl, col)
;;   - EABoolCol: boolean column reference (tbl, col)
(define-union ExprAtom
  (EANull)
  (EAInt     [v : i64])
  (EABool    [v : bool])
  (EACol     [tbl : u32] [col : u32])
  (EABoolCol [tbl : u32] [col : u32]))

;; Flat expression node for optimizer simplification passes.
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

;; Convert a constant `ExprAtom` directly into an owned `SqlVal` (for planner/VM).
(define-fn (atom-literal->sql-val [a : ExprAtom]) -> SqlVal
  (match a
    [(EANull)        (SqlNull)]
    [(EAInt v)       (SqlInt v)]
    [(EABool b)      (SqlInt (if b 1 0))]
    [(EACol _ _)     (SqlNull)]
    [(EABoolCol _ _) (SqlNull)]))

;; Declarative expression simplification rewrite set.
;; Every single rule is semantically sound even when tested in isolation!
(define-rewrite-set simplify-expr ([e : PlanExpr]) -> PlanExpr
  ;; --- NULL propagation ---
  (rule add-null-l (PEAdd (EANull) _) => (PEAtom (EANull)))
  (rule add-null-r (PEAdd _ (EANull)) => (PEAtom (EANull)))
  (rule sub-null-l (PESub (EANull) _) => (PEAtom (EANull)))
  (rule sub-null-r (PESub _ (EANull)) => (PEAtom (EANull)))
  (rule mul-null-l (PEMul (EANull) _) => (PEAtom (EANull)))
  (rule mul-null-r (PEMul _ (EANull)) => (PEAtom (EANull)))
  (rule eq-null-l  (PEEq  (EANull) _) => (PEAtom (EANull)))
  (rule eq-null-r  (PEEq  _ (EANull)) => (PEAtom (EANull)))
  (rule lt-null-l  (PELt  (EANull) _) => (PEAtom (EANull)))
  (rule lt-null-r  (PELt  _ (EANull)) => (PEAtom (EANull)))
  (rule not-null   (PENot (EANull))   => (PEAtom (EANull)))

  ;; --- Constant folding ---
  (rule fold-add (PEAdd (EAInt a) (EAInt b)) => (PEAtom (EAInt (+ a b))))
  (rule fold-sub (PESub (EAInt a) (EAInt b)) => (PEAtom (EAInt (- a b))))
  (rule fold-mul (PEMul (EAInt a) (EAInt b)) => (PEAtom (EAInt (* a b))))
  (rule fold-eq  (PEEq  (EAInt a) (EAInt b)) => (PEAtom (EABool (= a b))))
  (rule fold-lt  (PELt  (EAInt a) (EAInt b)) => (PEAtom (EABool (< a b))))

  ;; --- Algebraic identities ---
  (rule add-zero-r (PEAdd x (EAInt 0)) #:when (atom-is-int-or-null? x) => (PEAtom x))
  (rule add-zero-l (PEAdd (EAInt 0) x) #:when (atom-is-int-or-null? x) => (PEAtom x))
  (rule sub-zero-r (PESub x (EAInt 0)) #:when (atom-is-int-or-null? x) => (PEAtom x))
  (rule sub-self   (PESub (EACol t1 c1) (EACol t2 c2))
        #:when (and (= t1 t2) (= c1 c2))
        => (PEAtom (EAInt 0)))
  (rule eq-self    (PEEq (EACol t1 c1) (EACol t2 c2))
        #:when (and (= t1 t2) (= c1 c2))
        => (PEAtom (EABool #t)))
  (rule mul-one-r  (PEMul x (EAInt 1)) #:when (atom-is-int-or-null? x) => (PEAtom x))
  (rule mul-one-l  (PEMul (EAInt 1) x) #:when (atom-is-int-or-null? x) => (PEAtom x))
  (rule mul-zero-r (PEMul x (EAInt 0)) #:when (atom-is-nonnull-int? x) => (PEAtom (EAInt 0)))
  (rule mul-zero-l (PEMul (EAInt 0) x) #:when (atom-is-nonnull-int? x) => (PEAtom (EAInt 0)))

  ;; --- SQL 3-valued boolean logic ---
  (rule and-true-r  (PEAnd x (EABool #t)) #:when (atom-is-bool-or-null? x) => (PEAtom x))
  (rule and-true-l  (PEAnd (EABool #t) x) #:when (atom-is-bool-or-null? x) => (PEAtom x))
  (rule and-false-r (PEAnd _ (EABool #f)) => (PEAtom (EABool #f)))
  (rule and-false-l (PEAnd (EABool #f) _) => (PEAtom (EABool #f)))
  (rule or-false-r  (PEOr  x (EABool #f)) #:when (atom-is-bool-or-null? x) => (PEAtom x))
  (rule or-false-l  (PEOr  (EABool #f) x) #:when (atom-is-bool-or-null? x) => (PEAtom x))
  (rule or-true-r   (PEOr  _ (EABool #t)) => (PEAtom (EABool #t)))
  (rule or-true-l   (PEOr  (EABool #t) _) => (PEAtom (EABool #t)))
  (rule not-true    (PENot (EABool #t))   => (PEAtom (EABool #f)))
  (rule not-false   (PENot (EABool #f))   => (PEAtom (EABool #t))))

(define-fn (simplify-expr-fixpoint [e : PlanExpr]) -> PlanExpr
  (simplify-expr (simplify-expr e)))

;; ============================================================================
;; 2. Relational Algebra IR (`RelPlan`) & `optimize-plan`
;; ============================================================================

;; Atomic row predicate over table/column integer attributes.
(define-union AtomPred
  (APTrue)
  (APFalse)
  (APColEqConst [tbl : u32] [col : u32] [val : i64])
  (APColNeConst [tbl : u32] [col : u32] [val : i64])
  (APColLtConst [tbl : u32] [col : u32] [val : i64])
  (APColGtConst [tbl : u32] [col : u32] [val : i64])
  (APColEqCol   [t1 : u32] [c1 : u32] [t2 : u32] [c2 : u32]))

;; Bounded conjunction of up to 3 atomic predicates (zero heap allocation).
(define-union PlanPred
  (PPTrue)
  (PPFalse)
  (PPAtom [a : AtomPred])
  (PPAnd2 [a : AtomPred] [b : AtomPred])
  (PPAnd3 [a : AtomPred] [b : AtomPred] [c : AtomPred]))

;; Leaf relation node: base table scan or pushed-down filtered scan.
(define-union ScanNode
  (SNScan   [tbl : u32])
  (SNFilter [tbl : u32] [pred : PlanPred]))

;; Core relational operator node.
(define-union CorePlan
  (CPScan    [tbl : u32])
  (CPFilter  [child : ScanNode] [pred : PlanPred])
  (CPJoin    [left : ScanNode] [right : ScanNode] [join-pred : AtomPred])
  (CPProject [child : ScanNode] [col0 : u32] [col1 : u32]))

;; Top-level relational plan node.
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

;; Declarative relational plan optimizer rewrite set.
;; Every rule is independently tested for semantic preservation over random 2-table DBs!
(define-rewrite-set optimize-plan ([p : RelPlan]) -> RelPlan
  ;; --- Redundant TRUE filter elimination ---
  (rule drop-true-filter
        (RPFilter core (PPTrue))
        => (RPCore core))

  (rule drop-true-core-filter
        (RPCore (CPFilter (SNScan tbl) (PPTrue)))
        => (RPCore (CPScan tbl)))

  (rule drop-true-join-left
        (RPCore (CPJoin (SNFilter t1 (PPTrue)) right jp))
        => (RPCore (CPJoin (SNScan t1) right jp)))

  (rule drop-true-join-right
        (RPCore (CPJoin left (SNFilter t2 (PPTrue)) jp))
        => (RPCore (CPJoin left (SNScan t2) jp)))

  ;; --- Unsatisfiable FALSE filter & zero LIMIT elimination ---
  (rule filter-false
        (RPFilter _ (PPFalse))
        => (RPEmpty))

  (rule core-filter-false
        (RPCore (CPFilter _ (PPFalse)))
        => (RPEmpty))

  (rule limit-zero
        (RPLimit _ 0)
        => (RPEmpty))

  (rule limit2-zero-inner
        (RPLimit2 _ 0 _)
        => (RPEmpty))

  (rule limit2-zero-outer
        (RPLimit2 _ _ 0)
        => (RPEmpty))

  ;; --- Stacked filter combination ---
  (rule combine-stacked-filters
        (RPFilter (CPFilter child p1) p2)
        #:when (pred-can-combine? p1 p2)
        => (RPCore (CPFilter child (pred-combine p1 p2))))

  (rule combine-scan-filters
        (RPCore (CPFilter (SNFilter tbl p1) p2))
        #:when (pred-can-combine? p1 p2)
        => (RPCore (CPFilter (SNScan tbl) (pred-combine p1 p2))))

  ;; --- Predicate pushdown below inner join (left side) ---
  (rule pushdown-join-left
        (RPFilter (CPJoin (SNScan t1) right jp) pred)
        #:when (and (!= t1 (scan-node-tbl right))
                    (pred-refs-only-tbl? pred t1))
        => (RPCore (CPJoin (SNFilter t1 pred) right jp)))

  (rule pushdown-join-left-merge
        (RPFilter (CPJoin (SNFilter t1 p1) right jp) pred)
        #:when (and (!= t1 (scan-node-tbl right))
                    (and (pred-refs-only-tbl? pred t1)
                         (pred-can-combine? p1 pred)))
        => (RPCore (CPJoin (SNFilter t1 (pred-combine p1 pred)) right jp)))

  ;; --- Predicate pushdown below inner join (right side) ---
  (rule pushdown-join-right
        (RPFilter (CPJoin left (SNScan t2) jp) pred)
        #:when (and (!= (scan-node-tbl left) t2)
                    (pred-refs-only-tbl? pred t2))
        => (RPCore (CPJoin left (SNFilter t2 pred) jp)))

  (rule pushdown-join-right-merge
        (RPFilter (CPJoin left (SNFilter t2 p2) jp) pred)
        #:when (and (!= (scan-node-tbl left) t2)
                    (and (pred-refs-only-tbl? pred t2)
                         (pred-can-combine? p2 pred)))
        => (RPCore (CPJoin left (SNFilter t2 (pred-combine p2 pred)) jp)))

  ;; --- Collapse nested LIMITs ---
  (rule collapse-nested-limit
        (RPLimit2 core n1 n2)
        => (RPLimit core (if (< n1 n2) n1 n2)))

  ;; --- Normalize outer filter over base scan ---
  (rule normalize-scan-filter
        (RPFilter (CPScan tbl) pred)
        => (RPCore (CPFilter (SNScan tbl) pred))))

;; Bounded fixpoint driver (runs up to 6 rewrite rounds cleanly)
(define-fn (optimize-plan-fixpoint [p : RelPlan]) -> RelPlan
  (loop ([i : u64 0] [cur : RelPlan p]) #:invariant (<= i 6)
    (if (< i 6)
        (recur (+ i 1) (optimize-plan cur))
        cur)))
