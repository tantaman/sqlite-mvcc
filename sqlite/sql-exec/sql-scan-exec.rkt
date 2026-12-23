#lang bedrock

;; 0-Unsafe, Z3-Verified Scan, Join-Prep, Pipeline, Semijoin, Direct & Ordered Helpers
;; (`sqlite/sql-scan-exec.rkt`).
;;
;; Migrates AST/planner/dispatch logic from `join.brk`, `index.brk`, `pipeline.brk`,
;; `direct.brk`, `ranges.brk`, and `projection.brk`.

(require bedrock/std/vec
         bedrock/std/cstring
         bedrock/std/optional-box
         bedrock/std/bytes-sugar
         "../common/bytes.rkt"
         "../storage/mvcc.rkt"
         "../runtime/volcano-expr.rkt"
         "../grammar/sql-lexer-safe.rkt"
         "../grammar/sql-parser-ast.rkt"
         "../common/sql-text.rkt"
         "../common/sql-cell.rkt"
         "../sql-core/sql-results.rkt"
         "../sql-core/sql-result-columns.rkt"
         "../sql-core/sql-table.rkt"
         "../sql-core/sql-index.rkt"
         "../sql-core/sql-collation.rkt"
         "../sql-core/sql-enums.rkt"
         "../sql-core/sql-functions.rkt"
         "../sql-core/sql-tree.rkt"
         "../sql-core/sql-scope.rkt"
         "../sql-rows/sql-bind.rkt"
         "../sql-core/sql-stats.rkt"
         "../sql-core/sql-key-buffer.rkt"
         "../sql-core/sql-range.rkt"
         "../sql-core/sql-join.rkt"
         "../sql-core/sql-join-scratch.rkt"
         "../sql-core/sql-plan-expr.rkt"
         "../sql-core/sql-plan-columns.rkt"
         "../sql-plan/sql-plan-source.rkt"
         "../sql-plan/sql-plan-index.rkt"
         "../sql-plan/sql-plan-graph.rkt"
         "../sql-plan/sql-plan-pipeline.rkt"
         "../sql-plan/sql-plan-base.rkt"
         "../sql-plan/sql-plan-ordered.rkt"
         "sql-exec-cache.rkt"
         "../sql-search/sql-search-engine.rkt"
         "../sql-core/sql-aggregate-expressions.rkt"
         (only-in "sql-agg-exec.rkt" sql-direct-scalar-local-key?)
         (only-in "../sql-plan/sql-volcano-plan.rkt" sql-volcano-schema-table?)
         (only-in "../sql-core/sql-rich-types.rkt"
                  SUBTYPE_ENUM RichEnumLookup RichEnumFindByName RichEnumGetInfo
                  rich-coerce-col-val!)
         "../sql-core/sql-stream.rkt")

(provide SeEquiKeyPlan
         SeExistsCheckOut
         RecordConjunct
         SeEvalExpr
         SeCheckInterrupt
         SeIdxStats
         SeReadError
         sql-se-collect-conjuncts!
         sql-se-collect-join-conjuncts!
         sql-se-attribute-index-func-mask!
         sql-se-join-predicate-facts!
         sql-se-join-split-where!
         sql-se-join-match-cols!
         sql-se-join-index-bounds!
         sql-se-find-join-index!
         sql-se-compute-equi-key-plan!
         sql-se-pipeline-prepare!
         sql-se-pipeline-remember!
         sql-se-pipeline-coerce-bounds!
         sql-se-exists-semijoin-check!
         sql-se-direct-single-eligible?
         sql-se-scalar-index-probe!
         sql-se-base-probe-est!
         sql-se-read-base-err-msg)

;; ============================================================================
;; Structs & Effects
;; ============================================================================

(define-struct SeEquiKeyPlan #:layout c
  [norm-l : u8]
  [norm-r : u8]
  [coll   : u8])

(define-struct SeExistsCheckOut #:layout c
  [ok        : bool]
  [ex-idx    : i32]
  [n-conj    : i32])

;; Conjunct collection callback (returns #f if capacity exceeded).
(define-effect (RecordConjunct [e : (Ref SqlExpr)]) -> bool #:call)
;; Evaluate an expression into `out` (returns #f on error).
(define-effect (SeEvalExpr [e : (Ref SqlExpr)] [out : (Mut SqlResultCell)]) -> bool #:call)
;; Check interrupt flag on ExecEnv.
(define-effect (SeCheckInterrupt) -> bool #:call)
;; Read index sample stats for pipeline cache estimation.
(define-effect (SeIdxStats [im : (Ref SqlIndex)] [out : (Mut IdxSampleStats)]) -> bool #:call)
;; Record a SQL error message on ExecEnv.
(define-effect (SeReadError [code : i32] [msg : (Ref (Slice u8 n))] [n : u64]) -> Unit #:call)

(define-const SE_SCAN_MODE_EMPTY    : i32 0)
(define-const SE_SCAN_MODE_PK_POINT : i32 1)
(define-const SE_SCAN_MODE_SEC_IDX  : i32 3)
(define-const SE_SCAN_MODE_FULL     : i32 6)
(define-const SE_INT64_MIN          : i64 -9223372036854775808)
(define-const SE_INT64_MAX          : i64 9223372036854775807)
(define-const SE_AFF_BLOB           : u8 0)
(define-const SE_AFF_NONE           : u8 5)
(define-const SE_COLL_RTRIM         : u8 2)
(define-const SE_JOIN_LEFT          : i32 2)
(define-const SE_SQLITE_TEXT        : i32 3)
(define-const SE_SQLITE_OK          : i32 0)

;; ============================================================================
;; Local Helpers (0 unsafe)
;; ============================================================================

(define-fn (se-bytes-cstr-len [b : (Ref Bytes)]) -> u64
  (let-view ([(s n) (bytes-slice b)])
    (loop ([i : u64 0]) #:invariant (<= i n)
      (if (and (< i n) (!= (slice-ref s i) 0)) (recur (+! i 1)) i))))

(define-fn (se-bytes-eq-cstr? [a : (Ref Bytes)] [b : (Ref Bytes)]) -> bool
  (let ([la (se-bytes-cstr-len a)] [lb (se-bytes-cstr-len b)])
    (when (!= la lb) (return #f))
    (let-view ([(sa na) (bytes-slice a)] [(sb nb) (bytes-slice b)])
      (and (<= la na) (<= lb nb)
           (loop ([i : u64 0]) #:invariant (<= i la)
             (if (< i la)
                 (if (= (slice-ref sa i) (slice-ref sb i)) (recur (+! i 1)) #f)
                 #t))))))

(define-fn (se-cstr-ci-eq-lit? [c : (Ref CString)] [lit : Bytes]) -> bool
  (if (cstring-null? c)
      #f
      (let-view ([(cs cn) (cstring-view c)] [(ls ln) (bytes-slice lit)])
        (and (= cn ln) (= (slice-cmp-nocase cs ls cn) 0)))))

(define-fn (se-is-search-func? [c : (Ref CString)]) -> bool
  (or (se-cstr-ci-eq-lit? c (bytes-lit "fts_match"))
      (se-cstr-ci-eq-lit? c (bytes-lit "fts_bm25"))
      (se-cstr-ci-eq-lit? c (bytes-lit "fts_rank"))
      (se-cstr-ci-eq-lit? c (bytes-lit "vec_match"))
      (se-cstr-ci-eq-lit? c (bytes-lit "vec_rank"))
      (se-cstr-ci-eq-lit? c (bytes-lit "vec_distance"))))

(define-fn (se-opt-has-agg-or-win? [ob : (Ref (OptionalBox SqlExpr))]) -> bool
  (let-view ([(xs n) (optional-box-view ob)])
    (and (> n 0)
         (let-view ([e (slice-at xs 0)])
           (or (field (field e facts) aggregate) (field (field e facts) window))))))

(define-fn (se-opt-has-subq? [ob : (Ref (OptionalBox SqlExpr))]) -> bool
  (let-view ([(xs n) (optional-box-view ob)])
    (and (> n 0)
         (let-view ([e (slice-at xs 0)])
           (field (field e facts) subquery)))))

;; ============================================================================
;; 1. Conjunct Collection
;; ============================================================================

(define-fn (collect-conj-opt! [ob : (Ref (OptionalBox SqlExpr))] [depth : i32]) -> bool
  #:effects (RecordConjunct)
  (let-view ([(xs n) (optional-box-view ob)])
    (if (= n 0)
        #t
        (let-view ([e (slice-at xs 0)])
          (sql-se-collect-conjuncts! e depth)))))

(define-fn (sql-se-collect-conjuncts! [e : (Ref SqlExpr)] [depth : i32]) -> bool
  #:effects (RecordConjunct)
  (when (and (< depth 256) (= (field e kind) EXPR_BIN) (= (field e op) TOK_AND))
    (return (and (collect-conj-opt! (field e a) (+ depth 1))
                 (collect-conj-opt! (field e b) (+ depth 1)))))
  (perform RecordConjunct e))

(define-fn (sql-se-collect-join-conjuncts! [c : (Ref SqlCore)]) -> bool
  #:effects (RecordConjunct)
  (unless (collect-conj-opt! (field c where-expr) 0) (return #f))
  (with-view ([fr c -> from])
    (let-view ([(fs nf) (boxed-slice-view fr)])
      (for-index ([i nf])
        (when (> i 0)
          (let-view ([fi (slice-at fs i)])
            (unless (collect-conj-opt! (field fi on-expr) 0) (return #f)))))))
  #t)

;; ============================================================================
;; 2. Join & Predicate Planning Helpers
;; ============================================================================

(define-fn (attr-idx-func-opt! [ob : (Ref (OptionalBox SqlExpr))]
                               [indexes : (Ref SqlIndexes)]
                               [srcs : (Ref (Slice SqlPlanSource nf))] [nf : u64]
                               [mask : (Mut u64)] [depth : i32]) -> Unit
  (let-view ([(xs n) (optional-box-view ob)])
    (when (> n 0)
      (let-view ([e (slice-at xs 0)])
        (attr-idx-func-inner! e indexes srcs nf mask (+ depth 1))))))

(define-fn (attr-idx-func-slice! [bs : (Ref (BoxedSlice (OptionalBox SqlExpr)))]
                                 [indexes : (Ref SqlIndexes)]
                                 [srcs : (Ref (Slice SqlPlanSource nf))] [nf : u64]
                                 [mask : (Mut u64)] [depth : i32]) -> Unit
  (let-view ([(xs n) (boxed-slice-view bs)])
    (for-index ([i n])
      (let-view ([ob (slice-at xs i)])
        (attr-idx-func-opt! ob indexes srcs nf mask depth)))))

(define-fn (attr-idx-func-inner! [e : (Ref SqlExpr)]
                                 [indexes : (Ref SqlIndexes)]
                                 [srcs : (Ref (Slice SqlPlanSource nf))] [nf : u64]
                                 [mask : (Mut u64)] [depth : i32]) -> Unit
  (when (> depth 128) (return))
  (when (and (= (field e kind) EXPR_FUNC)
             (with-view ([col e -> col]) (se-is-search-func? col)))
    (with-view ([args e -> args])
      (let-view ([(as na) (boxed-slice-view args)])
        (when (> na 0)
          (let-view ([a0b (slice-at as 0)])
            (let-view ([(a0s a0n) (optional-box-view a0b)])
              (when (> a0n 0)
                (let-view ([a0 (slice-at a0s 0)])
                  (when (and (= (field a0 kind) EXPR_LIT)
                             (= (field (field a0 lit) tag) SE_SQLITE_TEXT))
                    (with-view ([lv a0 -> lit])
                      (let-view ([(ls ln) (sql-cell-bytes lv)])
                        (when (> ln 0)
                          (let* ([s1 (sql-search-cat-find-index indexes ls ln #f)]
                                 [slot (if (>= s1 0) s1 (sql-search-cat-find-index indexes ls ln #t))])
                            (when (>= slot 0)
                              (sql-index-at indexes slot
                                (lambda (im)
                                  (with-view ([tl im -> tbl-lower])
                                    (let ([lim (min nf 64)])
                                      (for-index ([si lim])
                                        (let-view ([src (slice-at srcs si)])
                                          (with-view ([sch src -> schema])
                                            (let-view ([(ts tn) (optional-box-view sch)])
                                              (when (> tn 0)
                                                (let-view ([stm (slice-at ts 0)])
                                                  (with-view ([stl stm -> lower-name])
                                                    (when (se-bytes-eq-cstr? stl tl)
                                                      (mut-set! mask (bitor (deref mask) (shl (zext u64 1) si))))))))))))))
                                (void))))))))))))))))
  (attr-idx-func-opt! (field e a) indexes srcs nf mask depth)
  (attr-idx-func-opt! (field e b) indexes srcs nf mask depth)
  (attr-idx-func-opt! (field e c) indexes srcs nf mask depth)
  (attr-idx-func-slice! (field e args) indexes srcs nf mask depth)
  (attr-idx-func-slice! (field e whens) indexes srcs nf mask depth)
  (attr-idx-func-slice! (field e thens) indexes srcs nf mask depth)
  (with-view ([wb e -> win])
    (let-view ([(ws wn) (optional-box-view wb)])
      (when (> wn 0)
        (let-view ([w (slice-at ws 0)])
          (attr-idx-func-slice! (field w partition-by) indexes srcs nf mask depth)
          (with-view ([ob w -> order-by])
            (let-view ([(os on) (boxed-slice-view ob)])
              (for-index ([i on])
                (let-view ([oi (slice-at os i)])
                  (attr-idx-func-opt! (field oi expr) indexes srcs nf mask depth)))))
          (attr-idx-func-opt! (field w start-expr) indexes srcs nf mask depth)
          (attr-idx-func-opt! (field w end-expr) indexes srcs nf mask depth))))))

(define-fn (sql-se-attribute-index-func-mask! [e : (Ref SqlExpr)]
                                              [indexes : (Ref SqlIndexes)]
                                              [srcs : (Ref (Slice SqlPlanSource nf))] [nf : u64]
                                              [mask : (Mut u64)]) -> Unit
  (attr-idx-func-inner! e indexes srcs nf mask 0))

(define-fn (sql-se-join-predicate-facts! [sources : (Ref (Slice SqlPlanSource nf))] [nf : u64]
                                         [indexes : (Ref SqlIndexes)] [has-ix : bool]
                                         [terms : (Ref (Slice (OptionalBox SqlExpr) nt))] [nt : u64]
                                         [facts : (Mut (Slice SqlJoinPredicate nt))]) -> Unit
  #:effects (PlanHoisted PlanOuter)
  (when (= nt 0) (return))
  (sql-source-predicates! sources nf terms nt #f facts)
  (when has-ix
    (for-index ([i nt])
      (let-view ([tb (slice-at terms i)])
        (let-view ([(es en) (optional-box-view tb)])
          (when (> en 0)
            (let-view ([e (slice-at es 0)])
              (var [f : SqlJoinPredicate (slice-ref facts i)])
              (when (and (= (field e kind) EXPR_BIN) (= (field e op) TOK_EQ))
                (var [lm : u64 (field f lhs)])
                (var [rm : u64 (field f rhs)])
                (attr-idx-func-opt! (field e a) indexes sources nf lm 0)
                (attr-idx-func-opt! (field e b) indexes sources nf rm 0)
                (set-field! f lhs lm)
                (set-field! f rhs rm)
                (set-field! f mask (bitor (field f mask) (bitor lm rm))))
              (var [fm : u64 (field f mask)])
              (attr-idx-func-inner! e indexes sources nf fm 0)
              (set-field! f mask fm)
              (slice-set! facts i f))))))))

(define-fn (sql-se-join-split-where! #:forall (T P)
                                     [sources : (Ref (Slice SqlPlanSource nf))] [nf : u64]
                                     [from : (Ref (Slice SqlFrom nf))]
                                     [indexes : (Ref SqlIndexes)] [has-ix : bool]
                                     [terms : (Ref (Slice (OptionalBox SqlExpr) nt))]
                                     [all : (Ref (Slice T nt))] [nt : u64]
                                     [out : (Mut (SqlJoinPushes T P))]
                                     [rem : (Mut (SqlExprVec T))] [collect-rem : bool]
                                     [clone-t : (Fn ((Ref T)) -> T)]
                                     [make-t  : (Fn () -> T)]
                                     [make-p  : (Fn () -> P)]) -> u64
  #:effects (PlanHoisted PlanOuter)
  (when (= nt 0)
    (let ([emp-f (vec-new #:types (SqlJoinPredicate))])
      (let-view #:mut ([(fs fn) (vec-mut-slice emp-f)])
        (let ([emp-a (vec-new #:types (T))])
          (let-view ([(as an) (vec-slice emp-a)])
            (when (and (= fn 0) (= an 0))
              (ignore (sql-join-pushes-bind! fs as 0 nf 0 0 out rem #f clone-t make-t make-p)))))))
    (return 0))
  (var [facts-v : (Vec SqlJoinPredicate) (vec-with-cap #:types (SqlJoinPredicate) nt)])
  (for-index ([i nt])
    (vec-push! facts-v (SqlJoinPredicate 0 0 0 -1 -1 #f #f)))
  (var [allowed : u64 0])
  (var [nullable : u64 0])
  (let ([lim (min nf 64)])
    (for-index ([i lim])
      (let-view ([src (slice-at sources i)] [fi (slice-at from i)])
        (when (not (box-empty? (field src schema)))
          (set! allowed (bitor allowed (shl (zext u64 1) i))))
        (when (and (> i 0) (= (field fi join-kind) SE_JOIN_LEFT))
          (set! nullable (bitor nullable (shl (zext u64 1) i)))))))
  (let-view #:mut ([(fs fn) (vec-mut-slice facts-v)])
    (if (= fn nt)
        (begin
          (sql-se-join-predicate-facts! sources nf indexes has-ix terms nt fs)
          (sql-join-pushes-bind! fs all nt nf allowed nullable out rem collect-rem clone-t make-t make-p))
        0)))

(define-fn (add-join-cols! [jn : (Mut SqlJoinNames)]
                           [cols : (Ref (Slice SqlResultColumn n))] [n : u64]
                           [right : bool] [ignore-hidden : bool]) -> Unit
  (for-index ([i n])
    (let-view ([c (slice-at cols i)])
      (let ([skip-name (and ignore-hidden (field c hidden))])
        (with-view ([nm c -> name] [tb c -> table])
          (let ([has-n (and (not skip-name) (not (cstring-null? nm)))]
                [has-t (not (cstring-null? tb))])
            (let-view ([(ns nl) (cstring-view nm)] [(ts tl) (cstring-view tb)])
              (let ([nn (if has-n nl 0)] [tn (if has-t tl 0)])
                (let-view ([nsub (sub-slice ns 0 nn)] [tsub (sub-slice ts 0 tn)])
                  (sql-join-column! jn right nsub nn has-n tsub tn has-t
                    (field c affinity) (field c collation)))))))))))

(define-fn (sql-se-join-match-cols! [left : (Ref (Slice SqlResultColumn nl))] [nl : u64]
                                    [right : (Ref (Slice SqlResultColumn nr))] [nr : u64]
                                    [natural : bool]
                                    [using-cols : (Ref (Slice CString nu))] [nu : u64]
                                    [bounded : bool] [ignore-hidden : bool] [pk : i32]
                                    [out : (Mut SqlJoinLayout)]) -> Unit
  (when (and (not natural) (= nu 0))
    (mut-set! out (SqlJoinLayout (array-repeat (SqlJoinPair 0 0 0 0 0) 32) 0 0 0 -1 -1 #f))
    (return))
  (var [jn : SqlJoinNames (sql-join-names)])
  (add-join-cols! jn left nl #f ignore-hidden)
  (add-join-cols! jn right nr #t ignore-hidden)
  (unless natural
    (for-index ([u nu])
      (let-view ([uc (slice-at using-cols u)])
        (let-view ([(s n) (cstring-view uc)])
          (sql-join-using! jn s n)))))
  (sql-join-layout! jn natural bounded pk out))

(define-fn (sql-se-join-index-bounds! [lo : (Mut SqlIndexKey)] [hi : (Mut SqlIndexKey)]
                                      [v : (Ref SqlResultCell)]
                                      [left : u8] [right : u8] [coll : u8] [desc : bool]) -> bool
  (when (and (= (field v tag) SE_SQLITE_TEXT) (= (field v subtype) SUBTYPE_ENUM))
    (unless (and (index-key-enum! lo (field v i) desc)
                 (index-key-append-prefix! hi lo (field lo len))
                 (index-key-ff9! hi))
      (return #f))
    (return #t))
  (let-view ([(s n) (sql-cell-bytes v)])
    (sql-join-bounds! lo hi (field v tag) (field v i) (field v f) s n left right coll desc)))

(define-fn (sql-se-find-join-index! [colls : (Ref SqlCollations)]
                                    [indexes : (Ref SqlIndexes)]
                                    [sources : (Ref (Slice SqlPlanSource nf))] [nf : u64]
                                    [tm : (Ref SqlTable)] [label : (Ref CString)]
                                    [not-indexed : bool]
                                    [forced : bool] [idx-name : (Ref (Slice u8 inl))] [inl : u64]
                                    [el : (Ref SqlExpr)] [er : (Ref SqlExpr)]
                                    [right-first : bool] [cost : bool]
                                    [choice : (Mut SqlJoinLookup)]) -> i32
  #:effects (SourceOuterType ReadIndexSample)
  (set-field! choice fanout -1.0)
  (when not-indexed (return -1))
  (unless (sql-source-lookup! colls sources nf tm label el er right-first choice)
    (return -1))
  (sql-index-join! indexes tm forced idx-name inl cost choice))

;; `ScopeColBind` uses `lsc` for `el` and `rsc` for `er` via `SeEvalExpr`? No:
;; callers pass separate affinity/collation computation using `ScopeColBind` per side.
(define-fn (sql-se-compute-equi-key-plan! [aff-l : u8] [aff-r : u8]
                                          [coll-l : u8] [str-l : i32]
                                          [coll-r : u8] [str-r : i32]
                                          [swapped : bool]
                                          [out : (Mut SeEquiKeyPlan)]) -> Unit
  (let ([c (if swapped
               (if (>= str-r str-l) coll-r coll-l)
               (if (>= str-l str-r) coll-l coll-r))])
    (set-field! out coll c)
    (set-field! out norm-l (bv-comparison-affinity aff-l aff-r))
    (set-field! out norm-r (bv-comparison-affinity aff-r aff-l))))

;; ============================================================================
;; 3. Pipelined Index Joins (`pipeline.brk`)
;; ============================================================================

(define-fn (src-find-col-aff [sources : (Ref (Slice SqlPlanSource nf))] [nf : u64]
                             [e : (Ref SqlExpr)] [out-aff : (Mut u8)]) -> bool
  (unless (sql-column? e) (return #f))
  (for-index ([i nf])
    (let-view ([src (slice-at sources i)])
      (with-view ([al src -> alias] [sch src -> schema] [cols src -> columns])
        (when (or (cstring-null? (field e tbl)) (sql-name=? (field e tbl) al))
          (let-view ([(ts tn) (optional-box-view sch)])
            (if (> tn 0)
                (let-view ([tm (slice-at ts 0)])
                  (let ([ci (let-view ([(cs cn) (cstring-view (field e col))])
                              (sql-table-column tm cs cn))])
                    (when (>= ci 0)
                      (with-view ([tcols tm -> cols])
                        (mut-set! out-aff
                          (vec-with-ref tcols (zext u64 ci) (lambda (f) (field f affinity)) SE_AFF_BLOB)))
                      (return #t))))
                (let-view ([(cs cn) (boxed-slice-view cols)])
                  (for-index ([j cn])
                    (let-view ([col (slice-at cs j)])
                      (when (sql-name=? (field col name) (field e col))
                        (mut-set! out-aff (field col affinity))
                        (return #t)))))))))))
  #f)

(define-fn (pipeline-expr-aff [sources : (Ref (Slice SqlPlanSource nf))] [nf : u64]
                              [e : (Ref SqlExpr)] [has-outer : bool]) -> u8
  #:effects (ScopeColBind)
  (sql-cmp-column-affinity
    (handle (sql-expr-affinity e #t)
      [(ScopeColBind ce out-aff out-coll)
       (if (src-find-col-aff sources nf ce out-aff)
           #t
           (if has-outer
               (perform ScopeColBind ce out-aff out-coll)
               #f))])))

;; Eligibility + plan layout + item checks + column/driver binding for `try-exec-pipelined-inlj`.
(define-fn (sql-se-pipeline-prepare! #:forall (T)
                                     [udfs : (Ref (SqlFunctions T))]
                                     [tx-clean : bool]
                                     [c : (Ref SqlCore)]
                                     [sources : (Ref (Slice SqlPlanSource nf))] [nf : u64]
                                     [tids : (Ref (Slice i32 nf))]
                                     [steps : (Ref (Slice SqlJoinPlanStep nf))]
                                     [indexes : (Ref SqlIndexes)]
                                     [masks : (Ref (Slice u64 nf))]
                                     [preds : (Ref (Slice (OptionalBox SqlExpr) np))]
                                     [initial : (Ref (Slice SqlJoinPredicate np))] [np : u64]
                                     [n-order-by : i32] [has-limit : bool] [has-offset : bool]
                                     [early-stop : i32] [has-outer : bool]
                                     [plan : (Mut SqlPipeline)]) -> bool
  #:effects (ScopeColBind)
  (when (or (not tx-clean)
            (field c distinct)
            (> (with-view ([gb c -> group-by]) (boxed-slice-len gb)) 0)
            (not (box-empty? (field c having-expr)))
            (!= n-order-by 0) has-limit has-offset (!= early-stop 0)
            (< nf 2) (> nf 16) (= np 0) (> np 128))
    (return #f))
  (when (with-view ([es udfs -> entries]) (> (vec-len es) 0))
    (let ([emp-t (vec-new #:types (SqlTerm))])
      (let-view ([(os on) (vec-slice emp-t)])
        (when (sql-custom-aggregates? udfs c os on) (return #f)))))
  ;; Build SqlPipelineSource[16] & SqlPipelineLookup[16]
  (var [psrcs : (Array SqlPipelineSource 16) (array-repeat (SqlPipelineSource 0 0 0) 16)])
  (var [order : (Array SqlPipelineLookup 16) (array-repeat (SqlPipelineLookup 0 0 0 -1 -1 0 #f) 16)])
  (for-index ([i nf])
    (let-view ([src (slice-at sources i)])
      (with-view ([sch src -> schema])
        (let-view ([(ts tn) (optional-box-view sch)])
          (when (= tn 0) (return #f))
          (let-view ([tm (slice-at ts 0)])
            (let* ([w (field (field tm layout) ncols)]
                   [st (slice-ref steps i)]
                   [islot (field st index-slot)]
                   [iid (if (>= islot 0) (sql-index-at indexes islot (lambda (im) (field im engine-idx-id)) -1) -1)]
                   [coll (if (>= islot 0) (sql-index-at indexes islot (lambda (im) (array-ref (field im colls) 0)) (trunc u8 0)) (trunc u8 0))]
                   [desc (if (>= islot 0) (sql-index-at indexes islot (lambda (im) (array-ref (field im desc) 0)) #f) #f)])
              (array-set! psrcs i (SqlPipelineSource (slice-ref tids i) w (slice-ref masks i)))
              (array-set! order i (SqlPipelineLookup (field st tbl-idx) (field st method)
                                                     (field st eq-conj-idx) iid (field st inlj-r-ci)
                                                     coll desc))))))))
  (var [facts : (Array SqlJoinPredicate 128) (array-repeat (SqlJoinPredicate 0 0 0 -1 -1 #f #f) 128)])
  (for-index ([i np])
    (array-set! facts i (slice-ref initial i)))
  (let ([ni (with-view ([its c -> items]) (trunc i32 (boxed-slice-len its)))]
        [est0 (field (slice-ref steps 0) est-rows)])
    (let ([ok (let-view ([ps (array-slice psrcs)] [os (array-slice order)])
                (let-view ([psub (sub-slice ps 0 nf)] [osub (sub-slice os 0 nf)])
                  (let-view #:mut ([fs (array-slice facts)])
                    (let-view #:mut ([fsub (sub-slice fs 0 np)])
                      (sql-pipeline! psub osub nf fsub np ni est0 plan)))))])
      (unless ok (return #f))))
  ;; Validate items[0..plan.items]
  (let ([p-items (if (> (field plan items) 0) (zext u64 (field plan items)) 0)])
    (with-view ([its c -> items])
      (let-view ([(ixs nix) (boxed-slice-view its)])
        (when (> p-items nix) (return #f))
        (for-index ([i p-items])
          (let-view ([it (slice-at ixs i)])
            (when (or (field it is-star)
                      (box-empty? (field it expr))
                      (se-opt-has-subq? (field it expr))
                      (se-opt-has-agg-or-win? (field it expr)))
              (return #f)))))))
  ;; Bind step drivers & projection items onto `plan`
  (let ([p-cnt (if (> (field plan count) 0) (min (zext u64 (field plan count)) 16) 0)])
    (when (!= p-cnt nf) (return #f))
    (for-index ([sk p-cnt])
      (when (> sk 0)
        (let* ([st (with-view ([sts plan -> steps]) (array-ref sts sk))]
               [ki (array-ref (field (field st terms) keys) 0)]
               [sw (array-ref (field (field st terms) swapped) 0)]
               [src-i (field st source)]
               [col-i (field st column)])
          (when (or (< ki 0) (>= (zext u64 ki) np)) (return #f))
          (var [raff : u8 SE_AFF_NONE])
          (when (and (= (field st method) INDEX_LOOKUP)
                     (>= src-i 0) (< (zext u64 src-i) nf) (>= col-i 0))
            (let-view ([src (slice-at sources (zext u64 src-i))])
              (with-view ([sch src -> schema])
                (let-view ([(ts tn) (optional-box-view sch)])
                  (when (> tn 0)
                    (let-view ([tm (slice-at ts 0)])
                      (with-view ([tcols tm -> cols])
                        (set! raff
                          (sql-cmp-column-affinity
                            (vec-with-ref tcols (zext u64 col-i) (lambda (f) (field f affinity)) SE_AFF_BLOB))))))))))
          (let-view ([eqb (slice-at preds (zext u64 ki))])
            (let-view ([(eqs eqn) (optional-box-view eqb)])
              (when (= eqn 0) (return #f))
              (let-view ([eq (slice-at eqs 0)])
                (let ([bound
                       (if sw
                           (with-view ([eb eq -> b])
                             (let-view ([(bs bn) (optional-box-view eb)])
                               (if (> bn 0)
                                   (let-view ([e (slice-at bs 0)])
                                     (let ([laff (pipeline-expr-aff sources nf e has-outer)])
                                       (sql-source-pipeline! plan sources nf #t sk eb laff raff)))
                                   #f)))
                           (with-view ([ea eq -> a])
                             (let-view ([(as an) (optional-box-view ea)])
                               (if (> an 0)
                                   (let-view ([e (slice-at as 0)])
                                     (let ([laff (pipeline-expr-aff sources nf e has-outer)])
                                       (sql-source-pipeline! plan sources nf #t sk ea laff raff)))
                                   #f))))])
                  (unless bound (return #f)))))))))
    (let ([p-items (if (> (field plan items) 0) (zext u64 (field plan items)) 0)])
      (with-view ([its c -> items])
        (let-view ([(ixs nix) (boxed-slice-view its)])
          (when (> p-items nix) (return #f))
          (for-index ([i p-items])
            (let-view ([it (slice-at ixs i)])
              (unless (sql-source-pipeline! plan sources nf #f i (field it expr) SE_AFF_NONE SE_AFF_NONE)
                (return #f))))))))
  #t)

(define-fn (sql-se-pipeline-remember! [plan : (Mut SqlPipeline)]
                                      [tm : (Ref SqlTable)] [label : (Ref CString)]
                                      [im : (Ref SqlIndex)]
                                      [pred : (Ref SqlExpr)]
                                      [path : (Ref SqlBasePlan)]
                                      [n-first : i32] [cat-gen : u64] [seq : u64]) -> bool
  #:effects (SeIdxStats)
  (when (or (!= (field pred kind) EXPR_BIN) (!= (field pred op) TOK_EQ)) (return #f))
  (let ([im-col0 (array-ref (field im col-idxs) 0)])
    (var [col : i32 -1])
    (var [left : bool #f])
    (let ([a-match
           (with-view ([ea pred -> a])
             (let-view ([(as an) (optional-box-view ea)])
               (if (> an 0)
                   (let-view ([a0 (slice-at as 0)])
                     (let ([ci (sql-column-index tm label a0)])
                       (if (= ci im-col0) (begin (set! col ci) #t) #f)))
                   #f)))])
      (unless a-match
        (let ([b-match
               (with-view ([eb pred -> b])
                 (let-view ([(bs bn) (optional-box-view eb)])
                   (if (> bn 0)
                       (let-view ([b0 (slice-at bs 0)])
                         (let ([ci (sql-column-index tm label b0)])
                           (if (= ci im-col0) (begin (set! col ci) #t) #f)))
                       #f)))])
          (unless b-match (return #f))
          (set! left #t))))
    (when (or (< col 0) (>= col (field (field tm layout) ncols))) (return #f))
    (var [has-rhs : bool #f])
    (var [laff : u8 SE_AFF_NONE])
    (if left
        (with-view ([ea pred -> a])
          (let-view ([(as an) (optional-box-view ea)])
            (when (> an 0)
              (let-view ([rhs (slice-at as 0)])
                (set! has-rhs #t)
                (set! laff (sql-cmp-column-affinity
                             (handle (sql-expr-affinity rhs #f)
                               [(ScopeColBind ce oa oc) #f])))))))
        (with-view ([eb pred -> b])
          (let-view ([(bs bn) (optional-box-view eb)])
            (when (> bn 0)
              (let-view ([rhs (slice-at bs 0)])
                (set! has-rhs #t)
                (set! laff (sql-cmp-column-affinity
                             (handle (sql-expr-affinity rhs #f)
                               [(ScopeColBind ce oa oc) #f]))))))))
    (unless has-rhs (return #f))
    (let* ([uniq (and (field im is-unique) (= (field im ncols) 1))]
           [est (if uniq
                    (sext i64 0)
                    (begin
                      (var [stats : IdxSampleStats (IdxSampleStats #f 0 0 0 0)])
                      (if (perform SeIdxStats im stats)
                          (sql-stats-estimate stats (field (field path pk) table-rows) 1 1)
                          0)))]
           [raff (with-view ([tcols tm -> cols])
                   (sql-cmp-column-affinity
                     (vec-with-ref tcols (zext u64 col) (lambda (f) (field f affinity)) SE_AFF_BLOB)))]
           [cost (field (field path idx) cost)]
           [k (SqlPipelineCache cat-gen seq est (field cost equal) n-first
                                (field cost ranged) (field cost complete) uniq
                                (field im engine-idx-id) col (array-ref (field im colls) 0)
                                (array-ref (field im desc) 0) left laff raff)])
      (sql-pipeline-cache! plan k))))

;; Coerce rich column value (if rich) and build index bounds for `pipeline-equality`.
;; Returns: 1 = bounds ready, 0 = rich coercion rejected (no match, no error), -1 = key too large.
(define-fn (sql-se-pipeline-coerce-bounds! [tm : (Ref SqlTable)] [has-tm : bool]
                                           [col : i32] [left-aff : u8] [right-aff : u8]
                                           [coll : u8] [desc : bool]
                                           [v : (Ref SqlResultCell)]
                                           [lo : (Mut SqlIndexKey)] [hi : (Mut SqlIndexKey)]) -> i32
  #:effects (RichEnumLookup RichEnumFindByName RichEnumGetInfo)
  (when (and has-tm (>= col 0) (< col (field (field tm layout) ncols)))
    (let ([is-rich (with-view ([tcols tm -> cols])
                     (vec-with-ref tcols (zext u64 col)
                       (lambda (f) (!= (field f rich-type) RICH_NONE)) #f))])
      (when is-rich
        (var [coerced : SqlResultCell (sql-null-cell)])
        (var [dummy-e : (Array u8 1) (array-make 0)])
        (let ([crc (with-view ([tcols tm -> cols])
                     (vec-with-ref tcols (zext u64 col)
                       (lambda (f)
                         (let ([cnl (se-bytes-cstr-len (field f name))]
                               [enl (se-bytes-cstr-len (field f enum-type-name))])
                           (let-view ([(cns cnc) (bytes-slice (field f name))]
                                      [(ens enc) (bytes-slice (field f enum-type-name))])
                             (let ([tc (min cnl cnc)] [te (min enl enc)])
                               (let-view ([csub (sub-slice cns 0 tc)]
                                          [esub (sub-slice ens 0 te)])
                                 (let-view #:mut ([de (array-slice dummy-e)])
                                   (let-view #:mut ([ee (sub-slice de 0 0)])
                                     (rich-coerce-col-val! (field f rich-type) (field f elem-rich-type)
                                                           (field f enum-type-id) csub tc esub te
                                                           v coerced ee 0))))))))
                       1))])
          (when (!= crc SE_SQLITE_OK) (return 0))
          (return (if (sql-se-join-index-bounds! lo hi coerced SE_AFF_BLOB SE_AFF_BLOB coll desc) 1 -1))))))
  (if (sql-se-join-index-bounds! lo hi v left-aff right-aff coll desc) 1 -1))

;; ============================================================================
;; 4. EXISTS Semijoin, Direct Single-Table & Scalar-Index Probe (`direct.brk`)
;; ============================================================================

;; Validates all AST eligibility criteria for `try-exec-exists-semijoin`.
;; Returns `out.ok = #t` with `out.ex-idx` and `out.n-conj` when eligible.
(define-fn (sql-se-exists-semijoin-check! #:forall (T)
                                          [udfs : (Ref (SqlFunctions T))]
                                          [c : (Ref SqlCore)]
                                          [n-order-by : i32] [has-lim : bool] [has-off : bool]
                                          [early-stop : i32]
                                          [out : (Mut SeExistsCheckOut)]) -> bool
  (mut-set! out (SeExistsCheckOut #f -1 0))
  (when (with-view ([es udfs -> entries]) (> (vec-len es) 0))
    (let ([emp-t (vec-new #:types (SqlTerm))])
      (let-view ([(os on) (vec-slice emp-t)])
        (when (sql-custom-aggregates? udfs c os on) (return #f)))))
  (let ([nf (with-view ([fr c -> from]) (boxed-slice-len fr))]
        [ng (with-view ([gb c -> group-by]) (boxed-slice-len gb))]
        [ni (with-view ([its c -> items]) (boxed-slice-len its))])
    (when (or (!= nf 1) (field c distinct) (!= ng 0)
              (not (box-empty? (field c having-expr)))
              (!= n-order-by 0) has-lim has-off (!= early-stop 0)
              (box-empty? (field c where-expr)) (= ni 0) (> ni 32))
      (return #f)))
  ;; Outer FROM check
  (with-view ([fr c -> from])
    (let-view ([(fs nf) (boxed-slice-view fr)])
      (when (= nf 0) (return #f))
      (let-view ([fi (slice-at fs 0)])
        (when (or (not (box-empty? (field fi subq)))
                  (cstring-null? (field fi table-name))
                  (not (cstring-null? (field fi schema-name)))
                  (field fi is-tvf)
                  (!= (field fi as-of-kind) 0)
                  (sql-volcano-schema-table? (field fi table-name)))
          (return #f)))))
  ;; Walk WHERE conjuncts (up to 32): find exactly one non-negated EXPR_EXISTS with eligible subquery
  (var [n-conj : i32 0])
  (var [ex-idx : i32 -1])
  (var [sub-ok : bool #f])
  (let ([walk-ok
         (handle (collect-conj-opt! (field c where-expr) 0)
           [(RecordConjunct e)
            (let ([idx n-conj])
              (if (>= idx 32)
                  #f
                  (begin
                    (set! n-conj (+ idx 1))
                    (if (and (= (field e kind) EXPR_EXISTS)
                             (not (field e negated))
                             (= (with-view ([xs e -> args]) (boxed-slice-len xs)) 0)
                             (not (box-empty? (field e subq))))
                        (if (>= ex-idx 0)
                            #f
                            (begin
                              (set! ex-idx idx)
                              (with-view ([sb e -> subq])
                                (let-view ([(ss sn) (optional-box-view sb)])
                                  (when (> sn 0)
                                    (let-view ([sub (slice-at ss 0)])
                                      (let ([nctes (with-view ([ct sub -> ctes]) (boxed-slice-len ct))]
                                            [ncores (with-view ([cs sub -> cores]) (boxed-slice-len cs))])
                                        (when (and (= nctes 0) (= ncores 1))
                                          (with-view ([cs sub -> cores])
                                            (let-view ([(cxs cxn) (boxed-slice-view cs)])
                                              (when (> cxn 0)
                                                (let-view ([sc0 (slice-at cxs 0)])
                                                  (when (and (not (field sc0 is-values))
                                                             (= (with-view ([ifr sc0 -> from]) (boxed-slice-len ifr)) 1)
                                                             (not (box-empty? (field sc0 where-expr))))
                                                    (with-view ([ifr sc0 -> from])
                                                      (let-view ([(ifs ifn) (boxed-slice-view ifr)])
                                                        (when (> ifn 0)
                                                          (let-view ([ifi (slice-at ifs 0)])
                                                            (when (and (box-empty? (field ifi subq))
                                                                       (not (cstring-null? (field ifi table-name)))
                                                                       (not (field ifi not-indexed))
                                                                       (not (field ifi is-tvf))
                                                                       (= (field ifi as-of-kind) 0)
                                                                       (not (sql-volcano-schema-table? (field ifi table-name))))
                                                              (set! sub-ok #t)))))))))))))))))
                              sub-ok))
                        (not (field (field e facts) subquery))))))])])
    (when (or (not walk-ok) (= n-conj 0) (< ex-idx 0) (not sub-ok))
      (return #f))
    (mut-set! out (SeExistsCheckOut #t ex-idx n-conj))
    #t))

;; Validates all AST eligibility criteria for `try-exec-single-table-direct`.
(define-fn (sql-se-direct-single-eligible? #:forall (T)
                                           [udfs : (Ref (SqlFunctions T))]
                                           [c : (Ref SqlCore)]
                                           [n-order-by : i32] [has-lim : bool] [has-off : bool]
                                           [early-stop : i32] [single-db-bound : bool]
                                           [has-temp-or-att : bool]) -> bool
  (when (with-view ([es udfs -> entries]) (> (vec-len es) 0))
    (let ([emp-t (vec-new #:types (SqlTerm))])
      (let-view ([(os on) (vec-slice emp-t)])
        (when (sql-custom-aggregates? udfs c os on) (return #f)))))
  (let ([nf (with-view ([fr c -> from]) (boxed-slice-len fr))]
        [ng (with-view ([gb c -> group-by]) (boxed-slice-len gb))]
        [ni (with-view ([its c -> items]) (boxed-slice-len its))])
    (when (or (!= nf 1) (field c distinct) (!= ng 0)
              (not (box-empty? (field c having-expr)))
              (!= n-order-by 0) has-lim has-off (< early-stop 0)
              (= ni 0) (> ni 32))
      (return #f)))
  (when (and (not single-db-bound) has-temp-or-att) (return #f))
  (with-view ([fr c -> from])
    (let-view ([(fs nf) (boxed-slice-view fr)])
      (when (= nf 0) (return #f))
      (let-view ([fi (slice-at fs 0)])
        (not (or (not (box-empty? (field fi subq)))
                 (cstring-null? (field fi table-name))
                 (field fi is-tvf)
                 (!= (field fi as-of-kind) 0)
                 (and (not single-db-bound) (not (cstring-null? (field fi schema-name))))
                 (sql-volcano-schema-table? (field fi table-name))))))))

;; Full scalar-index probe logic (`scalar-index-probe` in `direct.brk`).
;; Returns scan mode (`SCAN_MODE_PK_POINT`, `SCAN_MODE_EMPTY`, or `SCAN_MODE_FULL`)
;; and sets `out-build-side` = 0 (none), 1 (`pred.a`), or 2 (`pred.b`) if building.
(define-fn (sql-se-scalar-index-probe! #:forall (P)
                                       [cache : (Mut (SqlExecCache P))]
                                       [colls : (Ref SqlCollations)]
                                       [tm : (Ref SqlTable)] [label : (Ref CString)]
                                       [pred : (Ref SqlExpr)]
                                       [pred-key : u64] [tm-key : u64]
                                       [a-key : u64] [b-key : u64]
                                       [direct-cols : (Ref (Slice i32 ni))] [ni : u64]
                                       [pkr : (Mut PkRange)]
                                       [out-build-side : (Mut i32)]
                                       [out-interrupted : (Mut bool)]) -> i32
  #:effects (PlanHoisted PlanOuter ScopeColBind SeEvalExpr SeCheckInterrupt)
  (mut-set! out-build-side 0)
  (mut-set! out-interrupted #f)
  (when (or (!= (field (field tm layout) without-rowid) 0)
            (!= (field pkr lo) SE_INT64_MIN)
            (!= (field pkr hi) SE_INT64_MAX)
            (!= (field pred kind) EXPR_BIN)
            (!= (field pred op) TOK_EQ))
    (return SE_SCAN_MODE_FULL))
  (for-index ([i ni])
    (when (= (slice-ref direct-cols i) -1) (return SE_SCAN_MODE_FULL)))
  (let ([swapped
         (with-view ([ea pred -> a])
           (let-view ([(as an) (optional-box-view ea)])
             (and (> an 0)
                  (let-view ([a0 (slice-at as 0)])
                    (and (= (field a0 kind) EXPR_COL)
                         (sql-scan-constant? tm label a0))))))])
    (with-view ([ea pred -> a] [eb pred -> b])
      (let-view ([(as an) (optional-box-view ea)] [(bs bn) (optional-box-view eb)])
        (when (or (= an 0) (= bn 0)) (return SE_SCAN_MODE_FULL))
        (let-view ([a0 (slice-at as 0)] [b0 (slice-at bs 0)])
          (let ([valid-pair
                 (if swapped
                     (and (= (field a0 kind) EXPR_COL)
                          (sql-scan-constant? tm label a0)
                          (sql-direct-scalar-local-key? b0 tm label))
                     (and (= (field b0 kind) EXPR_COL)
                          (sql-scan-constant? tm label b0)
                          (sql-direct-scalar-local-key? a0 tm label)))])
            (unless valid-pair (return SE_SCAN_MODE_FULL)))
          (var [sa : i32 0]) (var [sb : i32 0])
          (let* ([aff-a (sql-cmp-column-affinity (sql-expr-affinity a0 #t))]
                 [aff-b (sql-cmp-column-affinity (sql-expr-affinity b0 #t))]
                 [col-a (sql-expr-collation-strength colls a0 #t sa)]
                 [col-b (sql-expr-collation-strength colls b0 #t sb)]
                 [aff-in (if swapped aff-b aff-a)]
                 [aff-ot (if swapped aff-a aff-b)]
                 [coll (if (>= sa sb) col-a col-b)]
                 [norm-l (bv-comparison-affinity aff-in aff-ot)]
                 [norm-r (bv-comparison-affinity aff-ot aff-in)]
                 [inner-key (if swapped b-key a-key)])
            (when (> coll SE_COLL_RTRIM) (return SE_SCAN_MODE_FULL))
            (unless (sql-scalar-index-ready! cache pred-key tm-key inner-key norm-l coll)
              (return SE_SCAN_MODE_FULL))
            (var [v : SqlResultCell (sql-null-cell)])
            (let ([eval-ok (if swapped (perform SeEvalExpr a0 v) (perform SeEvalExpr b0 v))])
              (unless eval-ok (return SE_SCAN_MODE_FULL))
              (var [hit-rid : i64 0])
              (var [next-lo : i64 SE_INT64_MIN])
              (let ([rc (sql-scalar-index-probe! cache v norm-r hit-rid next-lo)])
                (when (= rc 1)
                  (set-field! pkr point-key hit-rid)
                  (return SE_SCAN_MODE_PK_POINT))
                (when (= rc 2)
                  (when (perform SeCheckInterrupt) (mut-set! out-interrupted #t))
                  (return SE_SCAN_MODE_EMPTY))
                (set-field! pkr lo next-lo)
                (when (= rc 3) (mut-set! out-build-side (if swapped 2 1)))
                SE_SCAN_MODE_FULL))))))))

;; ============================================================================
;; 5. Ranges & Base-Scan Helpers (`ranges.brk`)
;; ============================================================================

(define-fn (sql-se-base-probe-est! [path : (Ref SqlBasePlan)]
                                   [out-empty : (Mut bool)] [out-point : (Mut bool)]) -> i64
  (mut-set! out-empty (= (field path mode) SE_SCAN_MODE_EMPTY))
  (mut-set! out-point (field (field path pk) is-point))
  (var [est : i64 -1])
  (when (and (>= (field (field path idx) slot) 0) (>= (field (field (field path idx) cost) rows) 0))
    (set! est (field (field (field path idx) cost) rows)))
  (let ([pk (field path pk)])
    (when (and (or (field pk has-lo) (field pk has-hi))
               (>= (field pk est-rows) 0)
               (or (< est 0) (< (field pk est-rows) est)))
      (set! est (field pk est-rows))))
  est)

(define-fn (sql-se-read-base-err-msg [failed : i32]) -> Unit
  #:effects (SeReadError)
  (let ([lit (if (= failed SE_SCAN_MODE_PK_POINT)
                 (bytes-lit "table lookup error")
                 (if (= failed SE_SCAN_MODE_SEC_IDX)
                     (bytes-lit "index scan error")
                     (bytes-lit "table scan error")))])
    (let-view ([(s n) (bytes-slice lit)])
      (perform SeReadError 1 s n))))
