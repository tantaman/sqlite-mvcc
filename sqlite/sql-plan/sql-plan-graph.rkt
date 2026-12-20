#lang bedrock

;; A directed edge describes an equality that can probe one FROM source.
;; The catalog adapter resolves its two operands against the current scope.
;; The graph and the plans made from it contain only numbers and flags.
(require bedrock/std/vec "../sql-core/sql-join.rkt" (only-in "../sql-core/sql-plan-columns.rkt" SqlJoinLookup))
(provide SqlJoinGraph SqlJoinKey SqlJoinPlanStep JoinKey
         sql-join-graph sql-join-solve! sql-join-alternative!)

(define-struct SqlJoinKey #:layout c
  [lookup : SqlJoinLookup] [slot : i32] [pk : bool])

(define-effect (JoinKey [predicate : i32] [dst : i32] [swapped : bool]
                        [key : (Mut SqlJoinKey)]) -> Unit #:call)

(define-struct SqlJoinPlanStep #:layout c
  [tbl-idx : i32] [method : i32] [eq-conj-idx : i32] [index-slot : i32]
  [inlj-r-ci : i32] [est-rows : f64])

(define-struct Binding [slot : i32] [column : i32])
(define-struct SqlJoinGraph #:layout c
  [edges : (Vec SqlJoinEdge)] [bindings : (Vec Binding)]
  [base : (Array SqlJoinStep 64)] [count : u64])

(define-fn (sql-join-graph) -> SqlJoinGraph
  (SqlJoinGraph (vec-new #:types (SqlJoinEdge)) (vec-new #:types (Binding))
                (array-repeat (SqlJoinStep 0 SCAN 0 0.0 0.0) 64) 0))

;; A composite expression can supply the probe value. Only a single
;; table on the other side can be a destination. Preserve predicate order
;; and try the original comparison before its reversal to break ties.
(define-fn (add-edge! [g : (Mut SqlJoinGraph)] [nt : u64] [predicate : i32] [swapped : bool]
                     [required : u64] [target : u64] [stream : bool]) -> bool
  #:effects (JoinKey)
  (when (or (= target 0) (!= (bitand target (- target 1)) 0)
            (and (not stream) (with-view ([es g -> edges]) (>= (vec-len es) 256))))
    (return #t))
  (let* ([dst (ctz target)] [key (SqlJoinKey (SqlJoinLookup -1 0 0 #f #f -1.0 0.0) -1 #f)])
    (when (>= dst nt) (return #f))
    (perform JoinKey predicate (trunc i32 dst) swapped key)
    (let* ([lookup (field key lookup)] [pk (field key pk)] [slot (field key slot)]
           [indexed (and (not pk) (>= slot 0))]
           [unique (or pk (and indexed (field lookup unique) (= (field lookup width) 1)))]
           [edge (SqlJoinEdge dst required predicate pk unique indexed (field lookup selected)
                              (if pk 1.0 (field lookup fanout)))])
      (when (and indexed (or (not (field lookup sound)) (<= (field lookup width) 0)
                             (< (field lookup column) 0)))
        (return #f))
      (with-view #:mut ([es g -> edges] [bs g -> bindings])
        (vec-push! es edge)
        (vec-push! bs (Binding slot (field lookup column))))
      #t)))

;; The cost solver sees a prefix of the graph. Its no-edge sentinel
;; can be a genuine edge number in a later streaming alternative.
(define-fn (bind-steps! [edges : (Ref (Slice SqlJoinEdge ne))] [ne : u64]
                       [bindings : (Ref (Slice Binding nb))] [nb : u64]
                       [steps : (Ref (Slice SqlJoinStep n))] [n : u64]
                       [out : (Mut (Slice SqlJoinPlanStep n))]) -> bool
  (for-index ([i n])
    (let* ([s (slice-ref steps i)] [dst (field s table)] [method (field s method)]
           [e (field s edge)] [idx (= method INDEX_LOOKUP)])
      (when (or (>= dst n) (and idx (or (>= e ne) (>= e nb)))) (return #f))
      (let* ([pred (if (< e ne) (field (slice-ref edges e) predicate) -1)]
             [b (if (and idx (< e nb)) (slice-ref bindings e) (Binding -1 -1))])
        (when (and idx (< (field b slot) 0)) (return #f))
        (slice-set! out i (SqlJoinPlanStep (trunc i32 dst) method pred (field b slot)
                                           (field b column) (field s rows))))))
  #t)

(define-fn (sql-join-solve! [g : (Mut SqlJoinGraph)] [stream : bool]
                           [sources : (Ref (Slice SqlJoinSource nt))] [nt : u64]
                           [terms : (Ref (Slice SqlJoinPredicate np))] [np : u64]
                           [out : (Mut (Slice SqlJoinPlanStep nt))]) -> bool
  #:effects (JoinKey)
  (when (or (= nt 0) (> nt 64) (> np #x7fffffff) (!= (field g count) 0)) (return #f))
  (for-index ([i np])
    (let* ([p (slice-ref terms i)] [a (field p lhs)] [b (field p rhs)] [ci (trunc i32 i)])
      (when (and (not (field p used)) (not (field p subquery))
                 (!= a 0) (!= b 0) (= (bitand a b) 0))
        (unless (and (add-edge! g nt ci #f a b stream) (add-edge! g nt ci #t b a stream))
          (return #f)))))
  (unless
    (with-view #:mut ([es g -> edges] [bs g -> bindings] [plan g -> base])
      (let-view #:mut ([(edges ne) (vec-mut-slice es)] [all (array-slice plan)]
                       [base (sub-slice all 0 nt)])
        (let ([m (min ne 256)])
          (let-view #:mut ([cost (sub-slice edges 0 m)])
            (and (sql-order-joins! sources nt cost m terms np base)
                 (let-view ([(bindings nb) (vec-slice bs)])
                   (bind-steps! cost m bindings nb base nt out)))))))
    (return #f))
  (set-field! g count nt)
  #t)

;; Try the requested order, or trade a hash build for cheap index probes.
;; Unsuccessful alternatives leave the original schedule untouched.
(define-fn (sql-join-alternative! [g : (Ref SqlJoinGraph)]
                                  [sources : (Ref (Slice SqlJoinSource nt))] [nt : u64]
                                  [driver : i32] [ordered : bool] [bounded : bool]
                                  [offset : u64] [limit : u64]
                                  [out : (Mut (Slice SqlJoinPlanStep nt))]) -> bool
  (when (or (!= (field g count) nt) (> nt 64) (< nt 2)) (return #f))
  (let ([candidate (array-repeat (SqlJoinStep 0 SCAN 0 0.0 0.0) 64)])
    (with-view ([es g -> edges] [bs g -> bindings] [plan g -> base])
      (let-view ([(edges ne) (vec-slice es)] [(bindings nb) (vec-slice bs)]
                 [all (array-slice plan)] [base (sub-slice all 0 nt)])
        (let-view #:mut ([scratch (array-slice candidate)] [steps (sub-slice scratch 0 nt)])
          (and (sql-stream-joins! sources nt edges ne base driver ordered bounded offset limit steps)
               (bind-steps! edges ne bindings nb steps nt out)))))))
