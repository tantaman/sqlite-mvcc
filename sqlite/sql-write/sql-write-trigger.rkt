#lang bedrock

;; A firing sequence pins immutable catalog definitions. Every expression
;; and statement has its own execution caches, including nested firings
;; of the very same trigger. Only the private trees cross the evaluator
;; boundary and the parser's scratch storage stays local to this sequence.
(require bedrock/std/optional-box bedrock/std/vec "../common/bytes.rkt"
         (only-in "../sql-core/sql-catalog.rkt" SqlDefinition SqlDefinitions)
         (only-in "../sql-core/sql-tree.rkt" SqlExpr SqlStatement SqlLiterals)
         (only-in "../grammar/sql-parser-ast.rkt" SqlAstArena sql-ast-arena-new)
         (only-in "../sql-core/sql-resolve.rkt" NoImplicitRowid)
         (only-in "../sql-core/sql-prepare.rkt" SqlPrepared SqlStatementInfo sql-prepare! sql-prepare-expression!))

(provide TriggerWhen TriggerStatement TriggerSyntax sql-run-triggers!)

(define-effect (TriggerWhen [expr : (Mut SqlExpr)] [pass : (Mut bool)]) -> i32 #:call)
(define-effect (TriggerStatement [stmt : (Mut SqlStatement)]) -> i32 #:call)
(define-effect (TriggerSyntax [tr : (Ref SqlDefinition)] [condition : bool]
                              [message : (Ref (Slice u8 n))] [n : u64]) -> i32 #:call)

(define-fn (trigger-condition! [a : (Mut SqlAstArena)] [tr : (Ref SqlDefinition)]
                               [sql : (Ref (Slice u8 n))] [n : u64] [pass : (Mut bool)]) -> i32
  #:effects (TriggerWhen TriggerSyntax)
  (let* ([err (array-repeat (trunc u8 0) 256)]
         [tree (let-view #:mut ([buf (array-slice err)])
                 (sql-prepare-expression! a sql n buf 256))])
    (let-view #:mut ([(xs count) (optional-box-mut-view tree)])
      (if (or (!= (array-ref err 0) 0) (= count 0))
          (let-view ([msg (array-slice err)]) (perform TriggerSyntax tr #t msg 256))
          (let-view #:mut ([e (slice-at xs 0)]) (perform TriggerWhen e pass))))))

;; Parse one statement at a time. A failing statement or RAISE(IGNORE)
;; stops the entire sequence before any later statement can execute.
(define-fn (trigger-body! [a : (Mut SqlAstArena)] [tr : (Ref SqlDefinition)]
                          [sql : (Ref (Slice u8 n))] [n : u64]) -> i32
  #:effects (TriggerStatement TriggerSyntax)
  (loop ([off : u64 0])
    (when (>= off n) (return 0))
    (let ([err (array-repeat (trunc u8 0) 256)]
          [parsed (SqlPrepared (box-empty #:types (SqlStatement)) (box-empty #:types (SqlLiterals))
                               0 0 0 (SqlStatementInfo #f 0 #f))])
      (let-view #:mut ([buf (array-slice err)])
        ;; Only public statements resolve implicit rowids at prepare time.
        (handle (sql-prepare! a sql n off #f parsed buf 256)
          [(NoImplicitRowid schema table col) #f]))
      (when (and (!= (field parsed eof) 0) (= (array-ref err 0) 0)) (return 0))
      (let* ([next (field parsed next)]
             [rc (with-view #:mut ([tree parsed -> statement])
                   (let-view #:mut ([(xs count) (optional-box-mut-view tree)])
                     (if (or (!= (array-ref err 0) 0) (= count 0) (<= next off) (> next n))
                         (let-view ([msg (array-slice err)]) (perform TriggerSyntax tr #f msg 256))
                         (let-view #:mut ([st (slice-at xs 0)]) (perform TriggerStatement st)))))])
        (if (= rc 0) (recur next) rc)))))

(define-fn (fire! [a : (Mut SqlAstArena)] [tr : (Ref SqlDefinition)]) -> i32
  #:effects (TriggerWhen TriggerStatement TriggerSyntax)
  (var [pass : bool #t])
  (let ([rc (with-view ([condition tr -> when-sql])
              (let-view ([(s n) (bytes-slice condition)])
                (if (<= n 1) 0
                    (let-view ([sql (sub-slice s 0 (- n 1))])
                      (trigger-condition! a tr sql (- n 1) pass)))))])
    (when (or (!= rc 0) (not pass)) (return rc)))
  (with-view ([body tr -> body-sql])
    (let-view ([(s n) (bytes-slice body)])
      (if (<= n 1) 0
          (let-view ([sql (sub-slice s 0 (- n 1))]) (trigger-body! a tr sql (- n 1)))))))

;; Temporary definitions were appended after persistent definitions.
;; Walk backwards for SQLite's reverse creation order.
(define-fn (sql-run-triggers! [matched : (Ref SqlDefinitions)]) -> i32
  #:effects (TriggerWhen TriggerStatement TriggerSyntax)
  (let ([scratch (box-new (sql-ast-arena-new))])
    (let-view #:mut ([a (box-deref scratch)])
      (with-view ([entries matched -> entries])
        (let-view ([(refs count) (vec-slice entries)])
          (loop ([end : u64 count]) #:invariant (<= end count)
            (if (= end 0) 0
                (let* ([i (- end 1)]
                       [rc (let-view ([entry (slice-at refs i)] [tr (shared-deref entry)])
                             (fire! a tr))])
                  (if (= rc 0) (recur i) rc)))))))))
