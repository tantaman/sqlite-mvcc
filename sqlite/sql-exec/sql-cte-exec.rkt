#lang bedrock

;; 0-Unsafe, Z3-Verified CTE, Recursive Queue & Compound SELECT Execution Engine
;; (`sqlite/sql-cte-exec.rkt`).
;;
;; Migrated from `sqlite/engine/cte.brk`:
;;   - `cte-eval-recursive` (`sql-cte-eval-recursive!`)
;;   - `cte-env-build` (`sql-cte-build-scope!`)
;;   - `cte-lazy-target` + `exec-select-stmt` (`sql-cte-exec-stmt!`)
;;   - `select-without-rowid-scan` + `exec-select-body` (`sql-cte-exec-body!`)

(require (for-syntax racket/base)
         bedrock/std/vec
         bedrock/std/cstring
         bedrock/std/optional-box
         (only-in bedrock/std/bytes-sugar bytes-lit bytes-append-lit!)
         "../common/bytes.rkt"
         "../common/sql-text.rkt"
         "../common/sql-cell.rkt"
         "../sql-core/sql-results.rkt"
         (only-in "../sql-core/sql-order.rkt" SqlCheckInterrupt)
         "../sql-core/sql-result-columns.rkt"
         "../sql-core/sql-tree.rkt"
         "../sql-core/sql-table.rkt"
         "../sql-core/sql-functions.rkt"
         (only-in "../sql-core/sql-aggregate-expressions.rkt" sql-has-aggregate?)
         "../sql-plan/sql-cte.rkt"
         "../sql-plan/sql-cte-plan.rkt"
         (only-in "../grammar/sql-parser-ast.rkt"
                  COMP_UNION COMP_UNION_ALL COMP_INTERSECT COMP_EXCEPT EXPR_LIT))

(provide CteSetError CteCheckInterrupt CteSetAllowHoist CteSetEarlyStop
         CteEvalLimitOffset CteExecCore CteSortCompound
         CteScopePush CteScopePop CteScopeBegin CteScopeSetView CteScopeClearView CteScopePublish
         CtePrepareDirect CteRunDirect CteDropDirect CteEnqueueScope
         sql-cte-eval-recursive!
         sql-cte-build-scope!
         sql-cte-exec-body!
         sql-cte-exec-stmt!)

(define-const CTE_OK        : i32 0)
(define-const CTE_ERROR     : i32 1)
(define-const CTE_NOMEM     : i32 7)
(define-const CTE_INTERRUPT : i32 9)
(define-const CTE_CORRUPT   : i32 11)
(define-const CTE_MEM_LIMIT : u64 1073741824) ;; 1 << 30 (1024 MiB)

;; Effects connecting pure 0-unsafe CTE/compound orchestration to the engine
(define-effect (CteSetError [code : i32] [msg : (Ref (Slice u8 n))] [n : u64]) -> Unit #:call)
(define-effect (CteCheckInterrupt) -> bool #:call)
(define-effect (CteSetAllowHoist [allow : bool]) -> bool #:call)
(define-effect (CteSetEarlyStop [val : i32]) -> i32 #:call)
(define-effect (CteEvalLimitOffset [q : (Ref SqlSelect)] [want-off : bool]
                                   [out-lim : (Mut i64)] [out-off : (Mut i64)]) -> i32 #:call)
(define-effect (CteExecCore [c : (Ref SqlCore)]
                            [has-order : bool] [order : (Ref (Slice SqlTerm on))] [on : u64]
                            [lim : (Ref (OptionalBox SqlExpr))]
                            [off : (Ref (OptionalBox SqlExpr))]
                            [out-cols : (Mut SqlResultColumns)]
                            [out-rows : (Mut SqlResultRows)]
                            [out-lim-app : (Mut bool)]) -> i32 #:call)
(define-effect (CteSortCompound [order : (Ref (Slice SqlTerm on))] [on : u64]
                                [cols : (Mut SqlResultColumns)]
                                [rows : (Mut SqlResultRows)]) -> i32 #:call)
(define-effect (CteScopePush [defs : (Ref (Slice SqlCte n))] [n : u64]) -> u64 #:call)
(define-effect (CteScopePop [tok : u64]) -> Unit #:call)
(define-effect (CteScopeBegin [tok : u64] [recursive : bool]) -> bool #:call)
(define-effect (CteScopeSetView [tok : u64] [cols : (Ref SqlResultColumns)]
                                [rows : (Ref SqlResultRows)]) -> Unit #:call)
(define-effect (CteScopeClearView [tok : u64]) -> Unit #:call)
(define-effect (CteScopePublish [tok : u64] [cols : (Mut SqlResultColumns)]
                                [rows : (Mut SqlResultRows)]) -> bool #:call)
(define-effect (CtePrepareDirect [tok : u64] [rec : (Ref SqlCore)]
                                 [out-ptok : (Mut u64)]
                                 [out-has-cross : (Mut bool)]
                                 [out-cross-nonempty : (Mut bool)]) -> bool #:call)
(define-effect (CteRunDirect [ptok : u64] [rec : (Ref SqlCore)]
                             [queue : (Mut SqlRecursion)] [fifo : bool]
                             [seed : (Mut SqlResultRows)]
                             [input : (Ref SqlResultRows)]) -> i32 #:call)
(define-effect (CteDropDirect [ptok : u64]) -> Unit #:call)
(define-effect (CteEnqueueScope [cols : (Ref SqlResultColumns)]
                                [queue : (Mut SqlRecursion)]
                                [rows : (Mut SqlResultRows)]
                                [terms : (Mut (Slice SqlTerm tn))] [tn : u64]
                                [src-cols : (Ref (Slice SqlResultColumn wn))] [wn : u64]
                                [seed : bool]) -> i32 #:call)

(define-fn (cte-empty-cols) -> SqlResultColumns #:inline always
  (SqlResultColumns (vec-into-boxed-slice (vec-new #:types (SqlResultColumn)))))

(define-fn (cte-empty-rows) -> SqlResultRows #:inline always
  (SqlResultRows (vec-new #:types (SqlResultRow))))

(define-fn (cte-err-lit! [code : i32] [msg : Bytes]) -> i32
  #:effects (CteSetError)
  (let-view ([(s n) (bytes-slice msg)])
    (perform CteSetError code s n))
  code)

(define-fn (cte-append-cstr! [dst : (Mut Bytes)] [cs : (Ref CString)]) -> Unit
  (unless (cstring-null? cs)
    (let-view ([(s n) (cstring-view cs)])
      (for-index ([i n]) (bytes-push! dst (slice-ref s i))))))

(define-fn (cte-append-i64! [dst : (Mut Bytes)] [v0 : i64]) -> Unit
  (var [v : u64 0])
  (if (< v0 0)
      (begin
        (bytes-push! dst 45)
        (set! v (if (= v0 -9223372036854775808) #x8000000000000000 (zext u64 (- 0 v0)))))
      (set! v (zext u64 v0)))
  (let ([digits : (Array u8 24) (array-repeat (trunc u8 0) 24)])
    (var [nd : u64 0])
    (loop ()
      (let ([pos nd])
        (when (and (< pos 24) (or (> v 0) (= pos 0)))
          (array-set! digits pos (trunc u8 (+ 48 (rem v 10))))
          (set! v (/ v 10))
          (set! nd (+ pos 1))
          (recur))))
    (let ([cnt nd])
      (loop ([i : u64 cnt]) #:invariant (<= i cnt)
        (when (> i 0)
          (let ([idx (-! i 1)])
            (when (< idx 24) (bytes-push! dst (array-ref digits idx)))
            (recur idx)))))))

(define-fn (cte-err-col-mismatch! [name : (Ref CString)] [got : u64] [want : u64]) -> i32
  #:effects (CteSetError)
  (let ([b (bytes-empty)])
    (bytes-append-lit! b "table ")
    (cte-append-cstr! b name)
    (bytes-append-lit! b " has ")
    (cte-append-i64! b (zext i64 got))
    (bytes-append-lit! b " values for ")
    (cte-append-i64! b (zext i64 want))
    (bytes-append-lit! b " columns")
    (cte-err-lit! CTE_ERROR b)))

(define-fn (cte-err-too-big! [name : (Ref CString)]) -> i32
  #:effects (CteSetError)
  (let ([b (bytes-empty)])
    (bytes-append-lit! b "out of memory: recursive CTE ")
    (cte-append-cstr! b name)
    (bytes-append-lit! b " is over ")
    (cte-append-i64! b (zext i64 (shr CTE_MEM_LIMIT 20)))
    (bytes-append-lit! b " MiB")
    (cte-err-lit! CTE_NOMEM b)))

(define-fn (cte-cstr-ci-eq? [a : (Ref CString)] [b : (Ref CString)]) -> bool
  (and (not (cstring-null? a)) (not (cstring-null? b))
       (let-view ([(sa na) (cstring-view a)] [(sb nb) (cstring-view b)])
         (and (= na nb) (= (slice-cmp-nocase sa sb na) 0)))))

;; Conservatively checks whether any subquery nested inside an expression or
;; SELECT references CTE `name` (used to skip `CteScopeSetView` cloning on
;; direct recursive steps like Sudoku whose `NOT EXISTS` only reads `digits`).
(define-fn (cte-opt-expr-subq-refs? [ob : (Ref (OptionalBox SqlExpr))] [name : (Ref CString)] [depth : i32]) -> bool
  (let-view ([(xs n) (optional-box-view ob)])
    (and (> n 0) (let-view ([e (slice-at xs 0)]) (cte-expr-subq-refs? e name depth)))))

(define-fn (cte-expr-subq-refs? [e : (Ref SqlExpr)] [name : (Ref CString)] [depth : i32]) -> bool
  (when (not (field (field e facts) subquery)) (return #f))
  (when (>= depth 16) (return #t))
  (let ([nd (+ depth 1)])
    (when (with-view ([sq e -> subq])
            (let-view ([(ss sn) (optional-box-view sq)])
              (and (> sn 0) (let-view ([s (slice-at ss 0)]) (cte-select-refs? s name nd)))))
      (return #t))
    (when (or (with-view ([a e -> a]) (cte-opt-expr-subq-refs? a name nd))
              (with-view ([b e -> b]) (cte-opt-expr-subq-refs? b name nd))
              (with-view ([c e -> c]) (cte-opt-expr-subq-refs? c name nd)))
      (return #t))
    (var [hit : bool #f])
    (with-view ([as e -> args])
      (let-view ([(xs n) (boxed-slice-view as)])
        (for-index ([i n])
          (when (not hit)
            (let-view ([a (slice-at xs i)]) (when (cte-opt-expr-subq-refs? a name nd) (set! hit #t)))))))
    (when hit (return #t))
    (with-view ([ws e -> whens] [ts e -> thens])
      (let-view ([(wxs wn) (boxed-slice-view ws)] [(txs tn) (boxed-slice-view ts)])
        (for-index ([i wn])
          (when (not hit)
            (let-view ([w (slice-at wxs i)]) (when (cte-opt-expr-subq-refs? w name nd) (set! hit #t)))))
        (for-index ([i tn])
          (when (not hit)
            (let-view ([t (slice-at txs i)]) (when (cte-opt-expr-subq-refs? t name nd) (set! hit #t)))))))
    hit))

(define-fn (cte-select-refs? [s : (Ref SqlSelect)] [name : (Ref CString)] [depth : i32]) -> bool
  (when (>= depth 16) (return #t))
  (let ([nd (+ depth 1)])
    (when (or (with-view ([cs s -> ctes]) (> (boxed-slice-len cs) 0))
              (with-view ([lo s -> limit-expr]) (cte-opt-expr-subq-refs? lo name nd))
              (with-view ([oo s -> offset-expr]) (cte-opt-expr-subq-refs? oo name nd)))
      (return #t))
    (var [hit : bool #f])
    (with-view ([ob s -> order-by])
      (let-view ([(os on) (boxed-slice-view ob)])
        (for-index ([i on])
          (when (not hit)
            (let-view ([o (slice-at os i)])
              (with-view ([ex o -> expr]) (when (cte-opt-expr-subq-refs? ex name nd) (set! hit #t))))))))
    (when hit (return #t))
    (with-view ([cs s -> cores])
      (let-view ([(cxs cn) (boxed-slice-view cs)])
        (for-index ([ci cn])
          (when (not hit)
            (let-view ([c (slice-at cxs ci)])
              (with-view ([fr c -> from])
                (let-view ([(fs fn) (boxed-slice-view fr)])
                  (for-index ([fi fn])
                    (when (not hit)
                      (let-view ([f (slice-at fs fi)])
                        (when (or (and (cstring-null? (field f schema-name))
                                       (cte-cstr-ci-eq? (field f table-name) name))
                                  (with-view ([sq f -> subq])
                                    (let-view ([(ss sn) (optional-box-view sq)])
                                      (and (> sn 0) (let-view ([s2 (slice-at ss 0)]) (cte-select-refs? s2 name nd)))))
                                  (with-view ([oe f -> on-expr]) (cte-opt-expr-subq-refs? oe name nd))
                                  (with-view ([te f -> tvf-expr]) (cte-opt-expr-subq-refs? te name nd)))
                          (set! hit #t)))))))
              (when (and (not hit) (cte-core-subq-refs? c name nd)) (set! hit #t)))))))
    hit))

(define-fn (cte-core-subq-refs? [c : (Ref SqlCore)] [name : (Ref CString)] [depth : i32]) -> bool
  (when (or (with-view ([we c -> where-expr]) (cte-opt-expr-subq-refs? we name depth))
            (with-view ([he c -> having-expr]) (cte-opt-expr-subq-refs? he name depth)))
    (return #t))
  (var [hit : bool #f])
  (with-view ([its c -> items])
    (let-view ([(is in) (boxed-slice-view its)])
      (for-index ([i in])
        (when (not hit)
          (let-view ([it (slice-at is i)])
            (with-view ([ex it -> expr]) (when (cte-opt-expr-subq-refs? ex name depth) (set! hit #t))))))))
  (when hit (return #t))
  (with-view ([gbs c -> group-by])
    (let-view ([(gs gn) (boxed-slice-view gbs)])
      (for-index ([i gn])
        (when (not hit)
          (let-view ([g (slice-at gs i)]) (when (cte-opt-expr-subq-refs? g name depth) (set! hit #t)))))))
  hit)

(define-fn (cte-exec-core-plain! [c : (Ref SqlCore)]
                                 [out-cols : (Mut SqlResultColumns)]
                                 [out-rows : (Mut SqlResultRows)]) -> i32
  #:effects (CteExecCore)
  (let ([emp-t (vec-new #:types (SqlTerm))]
        [emp-l (box-empty #:types (SqlExpr))]
        [emp-o (box-empty #:types (SqlExpr))])
    (var [unused-la : bool #f])
    (let-view ([(ts tn) (vec-slice emp-t)])
      (perform CteExecCore c #f ts tn emp-l emp-o out-cols out-rows unused-la))))

;; ============================================================================
;; 1. Recursive CTE Evaluation (`cte-eval-recursive`)
;; ============================================================================

(define-fn (cte-validate-rec-core! #:forall (T) [udfs : (Ref (SqlFunctions T))]
                                   [c : (Ref SqlCore)] [name : (Ref CString)]) -> i32
  #:effects (CteSetError)
  (when (or (> (with-view ([gb c -> group-by]) (boxed-slice-len gb)) 0)
            (not (box-empty? (field c having-expr))))
    (return (cte-err-lit! CTE_ERROR (bytes-lit "recursive aggregate queries not supported"))))
  (var [has-agg : bool #f])
  (var [has-win : bool #f])
  (with-view ([its c -> items])
    (let-view ([(is in) (boxed-slice-view its)])
      (for-index ([i in])
        (let-view ([it (slice-at is i)])
          (with-view ([ex it -> expr])
            (let-view ([(es en) (optional-box-view ex)])
              (when (> en 0)
                (let-view ([e (slice-at es 0)])
                  (when (sql-has-aggregate? udfs e) (set! has-agg #t))
                  (when (field (field e facts) window) (set! has-win #t))))))))))
  (when has-agg
    (return (cte-err-lit! CTE_ERROR (bytes-lit "recursive aggregate queries not supported"))))
  (when has-win
    (return (cte-err-lit! CTE_ERROR (bytes-lit "cannot use window functions in recursive queries"))))
  (when (cte-core-subq-refs? c name 0)
    (let ([b (bytes-empty)])
      (bytes-append-lit! b "multiple recursive references: ")
      (cte-append-cstr! b name)
      (return (cte-err-lit! CTE_ERROR b))))
  CTE_OK)

(define-fn (sql-cte-eval-recursive! #:forall (T)
                                    [udfs : (Ref (SqlFunctions T))]
                                    [scope-tok : u64]
                                    [cd : (Mut SqlCte)]
                                    [plan : (Mut SqlCtePlan)]
                                    [row-sz : u64] [val-sz : u64]
                                    [out-cols : (Mut SqlResultColumns)]
                                    [out-rows : (Mut SqlResultRows)]
                                    [budget : i64]
                                    [out-incomplete : (Mut bool)]) -> i32
  #:effects (CteSetError CteCheckInterrupt CteSetAllowHoist CteEvalLimitOffset CteExecCore
             CteScopeSetView CteScopeClearView CtePrepareDirect CteRunDirect CteDropDirect
             CteEnqueueScope SqlCollate)
  (unless (field plan valid)
    (let ([b (bytes-empty)])
      (bytes-append-lit! b "circular reference: ")
      (with-view ([nm cd -> name]) (cte-append-cstr! b nm))
      (return (cte-err-lit! CTE_ERROR b))))
  ;; Validate all recursive terms before executing seed/anchor queries
  (let ([first-v (field plan first)]
        [vname (with-view ([nm cd -> name]) (cstring-clone nm))])
    (var [vrc : i32 CTE_OK])
    (with-view ([qopt cd -> query])
      (let-view ([(qs qn) (optional-box-view qopt)])
        (when (> qn 0)
          (let-view ([q (slice-at qs 0)])
            (with-view ([cs q -> cores])
              (let-view ([(cxs cn) (boxed-slice-view cs)])
                (for-index ([ci cn])
                  (when (and (= vrc CTE_OK) (>= ci first-v))
                    (let-view ([c (slice-at cxs ci)])
                      (set! vrc (cte-validate-rec-core! udfs c vname)))))))))))
    (when (!= vrc CTE_OK) (return vrc)))
  (let ([saved-hoist (perform CteSetAllowHoist #f)])
    (var [rc : i32 CTE_OK])
    (var [init-cols : SqlResultColumns (cte-empty-cols)])
    (var [init-rows : SqlResultRows (cte-empty-rows)])
    (var [work-cols : SqlResultColumns (cte-empty-cols)])
    (var [work-rows : SqlResultRows (cte-empty-rows)])
    (var [ptok : u64 0])
    (var [has-direct : bool #f])
    (let ([first-idx (field plan first)]
          [cd-name (with-view ([nm cd -> name]) (cstring-clone nm))])
      ;; 1. Execute initial (non-recursive) selects before `first-idx`
      (var [has-q : bool #f])
      (with-view ([qopt cd -> query])
        (let-view ([(qs qn) (optional-box-view qopt)])
          (when (> qn 0)
            (set! has-q #t)
            (let-view ([q (slice-at qs 0)])
              (let ([ncores (with-view ([cs q -> cores]) (boxed-slice-len cs))])
                (let ([init-n (min first-idx ncores)])
                  (for-index ([ci init-n])
                    (when (= rc CTE_OK)
                      (var [pcols : SqlResultColumns (cte-empty-cols)])
                      (var [prows : SqlResultRows (cte-empty-rows)])
                      (let ([erc (with-view ([cs q -> cores])
                                   (let-view ([(cxs cn) (boxed-slice-view cs)])
                                     (if (< ci cn)
                                         (let-view ([c (slice-at cxs ci)])
                                           (cte-exec-core-plain! c pcols prows))
                                         CTE_ERROR)))])
                        (cond
                          [(!= erc CTE_OK) (set! rc erc)]
                          [(= ci 0)
                           (set! init-cols pcols)
                           (set! init-rows prows)]
                          [else
                           (let ([pn (with-view ([vs pcols -> values]) (boxed-slice-len vs))]
                                 [in (with-view ([vs init-cols -> values]) (boxed-slice-len vs))]
                                 [op (with-view ([cs q -> cores])
                                       (let-view ([(cxs cn) (boxed-slice-view cs)])
                                         (if (and (> ci 0) (< (-! ci 1) cn))
                                             (let-view ([prev (slice-at cxs (-! ci 1))])
                                               (field prev next-op))
                                             COMP_UNION_ALL)))])
                             (if (!= pn in)
                                 (set! rc (cte-err-lit! CTE_ERROR
                                            (bytes-lit "SELECTs to the left and right of UNION do not have the same number of result columns")))
                                 (cond
                                   [(or (= op COMP_UNION_ALL) (= op COMP_UNION))
                                    (if (not (sql-results-append! init-rows prows 0 #f))
                                        (set! rc CTE_CORRUPT)
                                        (when (and (= op COMP_UNION)
                                                   (> (with-view ([rs init-rows -> rows]) (vec-len rs)) 1))
                                          (var [intr : bool #f])
                                          (let ([dok (with-view ([vs init-cols -> values])
                                                       (let-view ([(cs cn) (boxed-slice-view vs)])
                                                         (handle (sql-results-distinct! init-rows cs cn #t)
                                                           [(SqlCheckInterrupt)
                                                            (if intr
                                                                #t
                                                                (let ([stop (perform CteCheckInterrupt)])
                                                                  (when stop (set! intr #t))
                                                                  stop))])))])
                                            (when (or intr (not dok)) (set! rc (if intr CTE_INTERRUPT CTE_CORRUPT))))))]
                                   [(or (= op COMP_INTERSECT) (= op COMP_EXCEPT))
                                    (var [intr : bool #f])
                                    (let ([frc (with-view ([vs init-cols -> values])
                                                 (let-view ([(cs cn) (boxed-slice-view vs)])
                                                   (handle (sql-results-filter! init-rows prows cs cn (= op COMP_INTERSECT))
                                                     [(SqlCheckInterrupt)
                                                      (if intr
                                                          #t
                                                          (let ([stop (perform CteCheckInterrupt)])
                                                            (when stop (set! intr #t))
                                                            stop))])))])
                                      (when (or intr (< frc 0)) (set! rc (if intr CTE_INTERRUPT CTE_CORRUPT))))]
                                   [else
                                    (unless (sql-results-append! init-rows prows 0 #f)
                                      (set! rc CTE_CORRUPT))])))]))))))))))
      (unless has-q
        (ignore (perform CteSetAllowHoist saved-hoist))
        (return CTE_ERROR))
      (when (= rc CTE_OK)
        (let ([ncols (with-view ([vs init-cols -> values]) (boxed-slice-len vs))]
              [cd-ncols (with-view ([cs cd -> cols]) (boxed-slice-len cs))])
          (if (and (> cd-ncols 0) (!= cd-ncols ncols))
              (set! rc (cte-err-col-mismatch! cd-name ncols cd-ncols))
              (begin
                (sql-columns-init! out-cols ncols)
                (sql-columns-init! work-cols ncols)
                (let ([ok1 (with-view #:mut ([ov out-cols -> values])
                             (with-view ([iv init-cols -> values])
                               (let-view #:mut ([(ds dn) (boxed-slice-mut-view ov)])
                                 (let-view ([(ss sn) (boxed-slice-view iv)])
                                   (and (= dn sn) (sql-cte-columns! cd ds ss dn))))))]
                      [ok2 (with-view #:mut ([wv work-cols -> values])
                             (with-view ([iv init-cols -> values])
                               (let-view #:mut ([(ds dn) (boxed-slice-mut-view wv)])
                                 (let-view ([(ss sn) (boxed-slice-view iv)])
                                   (and (= dn sn) (sql-cte-columns! cd ds ss dn))))))])
                  (unless (and ok1 ok2) (set! rc CTE_CORRUPT)))))))
      ;; 2 & 3. LIMIT/OFFSET, recursion queue, direct projection, generation loop
      (when (= rc CTE_OK)
        (with-view #:mut ([qopt cd -> query])
          (let-view #:mut ([(qs qn) (optional-box-mut-view qopt)])
            (when (> qn 0)
              (let-view #:mut ([q (slice-at qs 0)])
                (var [lim : i64 -1])
                (var [off : i64 0])
                (let ([has-l (not (box-empty? (field q limit-expr)))]
                      [has-o (not (box-empty? (field q offset-expr)))])
                  (when (or has-l has-o)
                    (let ([erc (perform CteEvalLimitOffset q has-o lim off)])
                      (when (!= erc CTE_OK) (set! rc erc))
                      (when (< lim 0) (set! lim -1))
                      (when (< off 0) (set! off 0)))))
                (when (= rc CTE_OK)
                  (let* ([ncols (with-view ([vs init-cols -> values]) (boxed-slice-len vs))]
                         [init-nr (with-view ([rs init-rows -> rows]) (vec-len rs))]
                         [base (+ (+ row-sz 16) (* ncols val-sz))])
                    (var [queue : SqlRecursion
                           (with-view ([iv init-cols -> values])
                             (let-view ([(is in) (boxed-slice-view iv)])
                               (sql-recursion-new is in init-nr (field plan dedup) base lim off budget)))])
                    (let ([erc (with-view #:mut ([ob q -> order-by])
                                 (with-view ([iv init-cols -> values])
                                   (let-view #:mut ([(ts tn) (boxed-slice-mut-view ob)])
                                     (let-view ([(is in) (boxed-slice-view iv)])
                                       (perform CteEnqueueScope out-cols queue init-rows ts tn is in #t)))))])
                      (cond
                        [(< erc 0) (set! rc CTE_CORRUPT)]
                        [(!= erc CTE_OK) (set! rc erc)]
                        [(> (sql-recursion-bytes queue) CTE_MEM_LIMIT)
                         (set! rc (cte-err-too-big! cd-name))]
                        [else
                         (sql-cte-step! udfs q plan)
                         (let ([batch (field plan batch)])
                           (var [has-cross : bool #f])
                           (var [cross-nonempty : bool #f])
                           (var [direct-need-view : bool #t])
                           (when (field plan direct)
                             (perform CteScopeSetView scope-tok out-cols out-rows)
                             (let ([ok-d (with-view ([cs q -> cores])
                                           (let-view ([(cxs cn) (boxed-slice-view cs)])
                                             (and (< first-idx cn)
                                                  (let-view ([frec (slice-at cxs first-idx)])
                                                    (set! direct-need-view
                                                      (and (not (field plan fifo))
                                                           (cte-core-subq-refs? frec cd-name 0)))
                                                    (perform CtePrepareDirect scope-tok frec ptok has-cross cross-nonempty)))))])
                               (set! has-direct ok-d))
                             (perform CteScopeClearView scope-tok))
                           ;; FIFO direct projection fast path vs main generation loop
                           (var [seed : SqlResultRows (cte-empty-rows)])
                           (if (and has-direct (field plan fifo) (or (not has-cross) cross-nonempty)
                                    (sql-recursion-fifo! queue seed))
                               (let ([emp-in (cte-empty-rows)])
                                 (let ([prc (with-view ([cs q -> cores])
                                              (let-view ([(cxs cn) (boxed-slice-view cs)])
                                                (if (< first-idx cn)
                                                    (let-view ([frec (slice-at cxs first-idx)])
                                                      (perform CteRunDirect ptok frec queue #t seed emp-in))
                                                    CTE_CORRUPT)))])
                                   (mut-set! out-rows seed)
                                   (if (= prc CTE_NOMEM)
                                       (set! rc (cte-err-too-big! cd-name))
                                       (set! rc prc))))
                               (loop ()
                               (when (and (= rc CTE_OK) (> (sql-recursion-len queue) 0))
                                 (if (perform CteCheckInterrupt)
                                     (set! rc CTE_INTERRUPT)
                                     (let ([action (sql-recursion-next! queue work-rows batch)])
                                       (cond
                                         [(< action 0) (set! rc CTE_CORRUPT)]
                                         [(= action 0) (void)]
                                         [(= action 3) (mut-set! out-incomplete #t)]
                                         [else
                                          (let ([limit-reached (= action 2)])
                                            (unless limit-reached
                                              ;; Expose `work` as the live recursive CTE table only when a general
                                              ;; recursive SELECT core runs OR a direct projection contains a nested
                                              ;; subquery that references `cd-name` itself.
                                              (let ([need-view (or (not has-direct) direct-need-view)])
                                                (when need-view (perform CteScopeSetView scope-tok work-cols work-rows))
                                                (if has-direct
                                                    (let ([prc (with-view ([cs q -> cores])
                                                                 (let-view ([(cxs cn) (boxed-slice-view cs)])
                                                                   (if (< first-idx cn)
                                                                       (let-view ([frec (slice-at cxs first-idx)])
                                                                         (perform CteRunDirect ptok frec queue #f seed work-rows))
                                                                       CTE_CORRUPT)))])
                                                      (when (!= prc CTE_OK)
                                                        (if (= prc CTE_NOMEM)
                                                            (set! rc (cte-err-too-big! cd-name))
                                                            (set! rc prc))))
                                                    (let ([ncores (with-view ([cs q -> cores]) (boxed-slice-len cs))])
                                                      (loop ([ci : u64 (min first-idx ncores)]) #:invariant (<= ci ncores)
                                                        (when (and (< ci ncores) (= rc CTE_OK))
                                                          (var [dcols : SqlResultColumns (cte-empty-cols)])
                                                          (var [drows : SqlResultRows (cte-empty-rows)])
                                                          (let ([drc (with-view ([cs q -> cores])
                                                                       (let-view ([(cxs cn) (boxed-slice-view cs)])
                                                                         (if (< ci cn)
                                                                             (let-view ([c (slice-at cxs ci)])
                                                                               (cte-exec-core-plain! c dcols drows))
                                                                             CTE_ERROR)))])
                                                            (cond
                                                              [(!= drc CTE_OK) (set! rc drc)]
                                                              [(!= (with-view ([vs dcols -> values]) (boxed-slice-len vs)) ncols)
                                                               (set! rc (cte-err-lit! CTE_ERROR
                                                                          (bytes-lit "SELECTs to the left and right of UNION do not have the same number of result columns")))]
                                                              [else
                                                               (let ([erc2 (with-view #:mut ([ob q -> order-by])
                                                                             (with-view ([dv dcols -> values])
                                                                               (let-view #:mut ([(ts tn) (boxed-slice-mut-view ob)])
                                                                                 (let-view ([(ds dn) (boxed-slice-view dv)])
                                                                                   (perform CteEnqueueScope out-cols queue drows ts tn ds dn #f)))))])
                                                                 (cond
                                                                   [(< erc2 0) (set! rc CTE_CORRUPT)]
                                                                   [(!= erc2 CTE_OK) (set! rc erc2)]
                                                                   [else (void)]))]))
                                                          (recur (+! ci 1))))))
                                                (when need-view (perform CteScopeClearView scope-tok))))
                                            (when (= rc CTE_OK)
                                              (if (not (sql-recursion-finish! queue work-rows out-rows))
                                                  (set! rc CTE_CORRUPT)
                                                  (unless limit-reached
                                                    (if (> (sql-recursion-bytes queue) CTE_MEM_LIMIT)
                                                        (set! rc (cte-err-too-big! cd-name))
                                                        (recur))))))])))))))])
                    )))))))))
    (when has-direct (perform CteDropDirect ptok))
    (ignore (perform CteSetAllowHoist saved-hoist))
    rc))

;; ============================================================================
;; 2. CTE Scope Builder (`cte-env-build`)
;; ============================================================================

(define-fn (sql-cte-build-scope! #:forall (T)
                                 [udfs : (Ref (SqlFunctions T))]
                                 [scope-tok : u64]
                                 [s : (Mut SqlSelect)]
                                 [has-lazy : bool] [lazy-name : (Ref CString)]
                                 [budget : i64]
                                 [row-sz : u64] [val-sz : u64]
                                 [out-incomplete : (Mut bool)]) -> i32
  #:effects (CteSetError CteCheckInterrupt CteSetAllowHoist CteSetEarlyStop
             CteEvalLimitOffset CteExecCore CteSortCompound
             CteScopePush CteScopePop CteScopeBegin CteScopeSetView CteScopeClearView CteScopePublish
             CtePrepareDirect CteRunDirect CteDropDirect CteEnqueueScope SqlCollate)
  (let ([n-ctes (with-view ([cs s -> ctes]) (boxed-slice-len cs))])
    (when (= n-ctes 0) (return CTE_OK))
    (let ([saved-esl (perform CteSetEarlyStop 0)])
      (var [rc : i32 CTE_OK])
      (with-view #:mut ([ctes s -> ctes])
        (let-view #:mut ([(ds dn) (boxed-slice-mut-view ctes)])
          (for-index ([i dn])
            (when (= rc CTE_OK)
              (let-view #:mut ([cd (slice-at ds i)])
                (var [plan : SqlCtePlan (SqlCtePlan 0 #f #f #f #f #f)])
                (let ([rec (sql-cte-plan! cd plan)])
                  (if (not (perform CteScopeBegin scope-tok rec))
                      (set! rc CTE_CORRUPT)
                      (begin
                        (var [cols : SqlResultColumns (cte-empty-cols)])
                        (var [rows : SqlResultRows (cte-empty-rows)])
                        (if rec
                            (let ([is-lazy (and has-lazy
                                                (with-view ([nm cd -> name])
                                                  (cte-cstr-ci-eq? lazy-name nm)))])
                              (set! rc (sql-cte-eval-recursive!
                                         udfs scope-tok cd plan row-sz val-sz
                                         cols rows (if is-lazy budget -1) out-incomplete)))
                            (begin
                              (with-view #:mut ([qopt cd -> query])
                                (let-view #:mut ([(qs qn) (optional-box-mut-view qopt)])
                                  (if (> qn 0)
                                      (let-view #:mut ([q (slice-at qs 0)])
                                        (set! rc (sql-cte-exec-stmt! udfs q row-sz val-sz cols rows)))
                                      (set! rc CTE_ERROR))))
                              (when (= rc CTE_OK)
                                (let ([ok-rn (with-view #:mut ([cv cols -> values])
                                               (let-view #:mut ([(cs cn) (boxed-slice-mut-view cv)])
                                                 (sql-cte-rename! cd cs cn)))])
                                  (unless ok-rn
                                    (let ([got (with-view ([cv cols -> values]) (boxed-slice-len cv))]
                                          [want (with-view ([cn cd -> cols]) (boxed-slice-len cn))])
                                      (with-view ([nm cd -> name])
                                        (set! rc (cte-err-col-mismatch! nm got want)))))))))
                        (unless (perform CteScopePublish scope-tok cols rows)
                          (set! rc CTE_CORRUPT))))))))))
      (ignore (perform CteSetEarlyStop saved-esl))
      rc)))

;; ============================================================================
;; 3. Compound Query, WITHOUT ROWID Order & LIMIT/OFFSET (`exec-select-body`)
;; ============================================================================

(define-fn (cte-order-matches-positional? [order : (Ref (Slice SqlTerm on))] [on : u64]
                                          [ncols : u64]) -> bool
  (loop ([i : u64 0]) #:invariant (<= i on)
    (if (< i on)
        (let-view ([o (slice-at order i)])
          (let ([ok (and (< i ncols)
                         (not (field o desc))
                         (!= (field o nulls-order) 2)
                         (with-view ([eopt o -> expr])
                           (let-view ([(es en) (optional-box-view eopt)])
                             (and (> en 0)
                                  (let-view ([e (slice-at es 0)])
                                    (and (= (field e kind) EXPR_LIT)
                                         (= (field (field e lit) tag) 1)
                                         (= (field (field (field e lit) num) i) (zext i64 (+ i 1)))))))))])
            (if ok (recur (+! i 1)) #f)))
        #t)))

(define-fn (cte-exec-body-inner! [s : (Ref SqlSelect)]
                                 [has-override : bool]
                                 [ov-order : (Ref (Slice SqlTerm oon))] [oon : u64]
                                 [out-cols : (Mut SqlResultColumns)]
                                 [out-rows : (Mut SqlResultRows)]) -> i32
  #:effects (CteSetError CteCheckInterrupt CteEvalLimitOffset CteExecCore CteSortCompound SqlCollate)
  (var [limit-applied : bool #f])
  (let ([ncores (with-view ([cs s -> cores]) (boxed-slice-len cs))])
    (when (= ncores 0) (return CTE_OK))
    (if (= ncores 1)
        ;; Single core
        (let ([erc (with-view ([cs s -> cores] [ob s -> order-by]
                               [lo s -> limit-expr] [oo s -> offset-expr])
                     (let-view ([(cxs cn) (boxed-slice-view cs)]
                                [(obs obn) (boxed-slice-view ob)])
                       (if (= cn 0) CTE_ERROR
                           (let-view ([c0 (slice-at cxs 0)])
                             (if has-override
                                 (perform CteExecCore c0 #t ov-order oon lo oo out-cols out-rows limit-applied)
                                 (perform CteExecCore c0 (> obn 0) obs obn lo oo out-cols out-rows limit-applied))))))])
          (when (!= erc CTE_OK)
            (sql-columns-drop! out-cols)
            (sql-results-drop! out-rows)
            (return erc)))
        ;; Compound query: UNION / UNION ALL / INTERSECT / EXCEPT
        (begin
          (let ([rc0 (with-view ([cs s -> cores])
                       (let-view ([(cxs cn) (boxed-slice-view cs)])
                         (if (= cn 0) CTE_ERROR
                             (let-view ([c0 (slice-at cxs 0)])
                               (cte-exec-core-plain! c0 out-cols out-rows)))))])
            (when (!= rc0 CTE_OK)
              (sql-columns-drop! out-cols)
              (sql-results-drop! out-rows)
              (return rc0)))
          (var [merged : bool #f])
          (let ([out-nc (with-view ([vs out-cols -> values]) (boxed-slice-len vs))])
            (for-index ([ci (- ncores 1)])
              (set! merged #f)
              (var [rcols : SqlResultColumns (cte-empty-cols)])
              (var [rrows : SqlResultRows (cte-empty-rows)])
              (var [op : i32 0])
              (let ([rrc (with-view ([cs s -> cores])
                           (let-view ([(cxs cn) (boxed-slice-view cs)])
                             (if (< (+ ci 1) cn)
                                 (let-view ([cur (slice-at cxs ci)] [nxt (slice-at cxs (+ ci 1))])
                                   (set! op (field cur next-op))
                                   (cte-exec-core-plain! nxt rcols rrows))
                                 CTE_ERROR)))])
                (when (!= rrc CTE_OK)
                  (sql-columns-drop! out-cols)
                  (sql-results-drop! out-rows)
                  (return rrc)))
              (let ([rnc (with-view ([vs rcols -> values]) (boxed-slice-len vs))])
                (when (!= rnc out-nc)
                  (sql-columns-drop! out-cols)
                  (sql-results-drop! out-rows)
                  (return (cte-err-lit! CTE_ERROR
                            (bytes-lit "SELECTs to the left and right of compound operator do not have the same number of result columns")))))
              (cond
                [(or (= op COMP_UNION_ALL) (= op COMP_UNION))
                 (unless (sql-results-append! out-rows rrows 0 #t)
                   (sql-columns-drop! out-cols) (sql-results-drop! out-rows) (return CTE_CORRUPT))
                 (when (and (= op COMP_UNION) (> (with-view ([rs out-rows -> rows]) (vec-len rs)) 1))
                   (var [intr : bool #f])
                   (let ([dok (with-view ([vs out-cols -> values])
                                (let-view ([(cs cn) (boxed-slice-view vs)])
                                  (handle (sql-results-distinct! out-rows cs cn #t)
                                    [(SqlCheckInterrupt)
                                     (if intr
                                         #t
                                         (let ([stop (perform CteCheckInterrupt)])
                                           (when stop (set! intr #t))
                                           stop))])))])
                     (when (or intr (not dok))
                       (sql-columns-drop! out-cols) (sql-results-drop! out-rows)
                       (return (if intr CTE_INTERRUPT CTE_CORRUPT)))))]
                [(or (= op COMP_INTERSECT) (= op COMP_EXCEPT))
                 (var [intr : bool #f])
                 (let ([frc (with-view ([vs out-cols -> values])
                              (let-view ([(cs cn) (boxed-slice-view vs)])
                                (handle (sql-results-filter! out-rows rrows cs cn (= op COMP_INTERSECT))
                                  [(SqlCheckInterrupt)
                                   (if intr
                                       #t
                                       (let ([stop (perform CteCheckInterrupt)])
                                         (when stop (set! intr #t))
                                         stop))])))])
                   (when (or intr (< frc 0))
                     (sql-columns-drop! out-cols) (sql-results-drop! out-rows)
                     (return (if intr CTE_INTERRUPT CTE_CORRUPT)))
                   (set! merged (= frc 1)))]
                [else (void)]))
            ;; Check if merged rows already satisfy an ascending positional ORDER BY prefix
            (let ([nrows (with-view ([rs out-rows -> rows]) (vec-len rs))])
              (when (> nrows 0)
                (if has-override
                    (begin
                      (when (and merged (> oon 0))
                        (set! merged (cte-order-matches-positional? ov-order oon out-nc)))
                      (when (and (not merged) (> oon 0))
                        (let ([src (perform CteSortCompound ov-order oon out-cols out-rows)])
                          (when (!= src CTE_OK)
                            (sql-columns-drop! out-cols) (sql-results-drop! out-rows) (return src)))))
                    (with-view ([ob s -> order-by])
                      (let-view ([(obs obn) (boxed-slice-view ob)])
                        (when (and merged (> obn 0))
                          (set! merged (cte-order-matches-positional? obs obn out-nc)))
                        (when (and (not merged) (> obn 0))
                          (let ([src (perform CteSortCompound obs obn out-cols out-rows)])
                            (when (!= src CTE_OK)
                              (sql-columns-drop! out-cols) (sql-results-drop! out-rows) (return src))))))))))))
    ;; Apply LIMIT / OFFSET
    (when (and (not (box-empty? (field s limit-expr))) (not limit-applied))
      (var [lim : i64 -1])
      (var [off : i64 0])
      (let ([erc (perform CteEvalLimitOffset s (not (box-empty? (field s offset-expr))) lim off)])
        (when (!= erc CTE_OK)
          (sql-columns-drop! out-cols)
          (sql-results-drop! out-rows)
          (return erc))
        (when (< off 0) (set! off 0))
        (let* ([nrows (with-view ([rs out-rows -> rows]) (vec-len rs))]
               [uoff (zext u64 off)]
               [start (if (> uoff nrows) nrows uoff)]
               [avail (- nrows start)]
               [keep (if (>= lim 0) (min avail (zext u64 lim)) avail)])
          (ignore (sql-results-limit! out-rows start keep)))))
    CTE_OK))

(define-fn (sql-cte-exec-body! [s : (Ref SqlSelect)]
                               [out-cols : (Mut SqlResultColumns)]
                               [out-rows : (Mut SqlResultRows)]) -> i32
  #:effects (CteSetError CteCheckInterrupt CteEvalLimitOffset CteExecCore CteSortCompound SqlCollate)
  (let ([emp (vec-new #:types (SqlTerm))])
    (let-view ([(ts tn) (vec-slice emp)])
      (cte-exec-body-inner! s #f ts tn out-cols out-rows))))

;; ============================================================================
;; 4. Top-Level `exec-select-stmt` with Lazy 4x Recursive CTE Retry
;; ============================================================================

(define-fn (sql-cte-exec-stmt! #:forall (T)
                               [udfs : (Ref (SqlFunctions T))]
                               [s : (Mut SqlSelect)]
                               [row-sz : u64] [val-sz : u64]
                               [out-cols : (Mut SqlResultColumns)]
                               [out-rows : (Mut SqlResultRows)]) -> i32
  #:effects (CteSetError CteCheckInterrupt CteSetAllowHoist CteSetEarlyStop
             CteEvalLimitOffset CteExecCore CteSortCompound
             CteScopePush CteScopePop CteScopeBegin CteScopeSetView CteScopeClearView CteScopePublish
             CtePrepareDirect CteRunDirect CteDropDirect CteEnqueueScope SqlCollate)
  (let ([n-ctes (with-view ([cs s -> ctes]) (boxed-slice-len cs))])
    (when (= n-ctes 0)
      (return (sql-cte-exec-body! s out-cols out-rows)))
    ;; Check lazy recursive CTE target
    (var [has-lazy : bool #f])
    (var [lazy-name : CString (cstring-null)])
    (var [lim : i64 -1])
    (var [budget : i64 -1])
    (when (sql-cte-lazy? udfs s)
      (var [off : i64 0])
      (let ([erc (perform CteEvalLimitOffset s (not (box-empty? (field s offset-expr))) lim off)])
        (when (!= erc CTE_OK) (return erc))
        (when (>= lim 0)
          (set! budget (sql-cte-budget lim off))
          (set! has-lazy #t)
          (with-view ([cs s -> ctes])
            (let-view ([(ds dn) (boxed-slice-view cs)])
              (when (> dn 0)
                (let-view ([last (slice-at ds (- dn 1))])
                  (with-view ([nm last -> name])
                    (set! lazy-name (cstring-clone nm))))))))))
    ;; Retry loop for lazy recursive CTEs (4x budget growth until LIMIT reached or exhausted)
    (loop ()
      (var [incomplete : bool #f])
      (let ([tok (with-view ([cs s -> ctes])
                   (let-view ([(ds dn) (boxed-slice-view cs)])
                     (perform CteScopePush ds dn)))])
        (var [rc : i32 (sql-cte-build-scope! udfs tok s has-lazy lazy-name budget row-sz val-sz incomplete)])
        (when (= rc CTE_OK)
          (set! rc (sql-cte-exec-body! s out-cols out-rows)))
        (perform CteScopePop tok)
        (when (!= rc CTE_OK)
          (sql-columns-drop! out-cols)
          (sql-results-drop! out-rows)
          (return rc))
        (let* ([nrows (with-view ([rs out-rows -> rows]) (vec-len rs))]
               [next-b (sql-cte-retry budget lim nrows incomplete)])
          (when (< next-b 0) (return CTE_OK))
          (set! budget next-b)
          (sql-columns-drop! out-cols)
          (sql-results-drop! out-rows)
          (recur))))))
