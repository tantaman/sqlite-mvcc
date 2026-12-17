#lang racket/base

;; #lang db/rewrite — Declarative Query & Expression Rewrite DSL over #lang bedrock.
;;
;; Replaces hand-written query rewrite passes (like SQLite's select.c / where.c
;; flattener & expression simplifiers) with declarative rules:
;;   - `define-rewrite-set`: compiles nested union/struct patterns + optional
;;     `#:when` guards into safe, exhaustive Bedrock `match` functions (one
;;     combined first-match function AND one isolated function per rule:
;;     `<set-name>--<rule-name>`).
;;   - Automatically emits `(module+ rewrite-tests (provide run-rewrite-tests ...))`
;;     which tests EVERY individual rule (plus the combined set) on N random
;;     inputs against a reference evaluator and reports exact failing rules!

(module impl racket/base
  (require racket/list
           (prefix-in m: racket/match)
           (for-syntax racket/base
                       racket/list
                       (prefix-in m: racket/match)
                       racket/set
                       racket/syntax)
           (only-in bedrock
                    [#%module-begin br:#%module-begin]
                    define-fn match field f=
                    -> :))

  (provide db-rewrite-module-begin
           define-rewrite-set
           (struct-out rewrite-rule-entry)
           (struct-out rewrite-test-report)
           (struct-out exn:fail:rewrite-test)
           run-rewrite-rules-driver)

  ;; ==========================================================================
  ;; Runtime Rewrite-Test Harness (used by generated `module+ rewrite-tests`)
  ;; ==========================================================================

  (struct rewrite-rule-entry (set-name rule-name rule-proc full-proc) #:transparent)
  (struct rewrite-test-report (total-rules total-trials rule-fire-counts) #:transparent)
  (struct exn:fail:rewrite-test exn:fail (set-name rule-name trial plan rewritten before after)
    #:transparent)

  (define (call-gen gen rng)
    (call-with-values
     (lambda () (gen rng))
     (lambda results
       (cond
         [(= (length results) 2) (values (car results) (cadr results))]
         [(and (= (length results) 1) (pair? (car results)))
          (define p (car results))
          (if (and (list? p) (= (length p) 2))
              (values (car p) (cadr p))
              (values (car p) (cdr p)))]
         [(= (length results) 1) (values (car results) #f)]
         [else
          (error 'run-rewrite-tests
                 "gen-plan-and-db must return (values plan db), (cons plan db), or plan")]))))

  (define (run-rewrite-rules-driver rules eval-plan gen-plan-and-db
                                    #:trials [trials 100]
                                    #:seed [seed 42]
                                    #:equal? [val-equal? equal?]
                                    #:check-full? [check-full? #t])
    (define prng (make-pseudo-random-generator))
    (define norm-seed (+ 1 (modulo (abs seed) (- (expt 2 31) 1))))
    (parameterize ([current-pseudo-random-generator prng])
      (random-seed norm-seed))

    (define fire-counts (make-hasheq))

    ;; Test every individual rule independently!
    (for ([entry (in-list rules)])
      (define sname (rewrite-rule-entry-set-name entry))
      (define rname (rewrite-rule-entry-rule-name entry))
      (define rproc (rewrite-rule-entry-rule-proc entry))
      (define fired 0)
      (parameterize ([current-pseudo-random-generator prng])
        (for ([t (in-range trials)])
          (define-values (plan db) (call-gen gen-plan-and-db prng))
          (define before (eval-plan plan db))
          (define rewritten (rproc plan))
          (define after (eval-plan rewritten db))
          (unless (equal? plan rewritten)
            (set! fired (+ fired 1)))
          (unless (val-equal? before after)
            (raise (exn:fail:rewrite-test
                    (format "rewrite rule `~a` (in `~a`) violated semantic equivalence on trial ~a: before=~v, after=~v (plan=~v -> rewritten=~v)"
                            rname sname t before after plan rewritten)
                    (current-continuation-marks)
                    sname rname t plan rewritten before after)))))
      (hash-set! fire-counts rname fired))

    ;; Also test each distinct combined rewrite-set function
    (when check-full?
      (define seen-sets (make-hasheq))
      (for ([entry (in-list rules)])
        (define sname (rewrite-rule-entry-set-name entry))
        (unless (hash-has-key? seen-sets sname)
          (hash-set! seen-sets sname #t)
          (define fproc (rewrite-rule-entry-full-proc entry))
          (parameterize ([current-pseudo-random-generator prng])
            (for ([t (in-range trials)])
              (define-values (plan db) (call-gen gen-plan-and-db prng))
              (define before (eval-plan plan db))
              (define rewritten (fproc plan))
              (define after (eval-plan rewritten db))
              (unless (val-equal? before after)
                (raise (exn:fail:rewrite-test
                        (format "combined rewrite set `~a` violated semantic equivalence on trial ~a: before=~v, after=~v"
                                sname t before after)
                        (current-continuation-marks)
                        sname sname t plan rewritten before after))))))))

    (rewrite-test-report (length rules)
                         trials
                         (for/hasheq ([(k v) (in-hash fire-counts)]) (values k v))))

  ;; ==========================================================================
  ;; Compile-time Frame & Nested Pattern Compiler
  ;; ==========================================================================

  (begin-for-syntax
    ;; Each frame: (rw-mod-frame key sets-box)
    ;; Each set record: (list set-name-id (listof (list rule-name-id rule-fn-id)))
    (struct rw-mod-frame (key sets-box))

    (define active-rw-frames (box '()))

    (define (enter-rw-frame! key)
      (set-box! active-rw-frames
                (cons (rw-mod-frame key (box '())) (unbox active-rw-frames))))

    (define (record-rw-set! set-rec)
      (define fs (unbox active-rw-frames))
      (when (pair? fs)
        (define b (rw-mod-frame-sets-box (car fs)))
        (set-box! b (append (unbox b) (list set-rec)))))

    (define (pop-rw-frame! key)
      (let loop ([fs (unbox active-rw-frames)])
        (cond
          [(null? fs)
           (error 'db-rewrite-finalize-mod "internal error: rewrite frame ~a not found" key)]
          [(eq? (rw-mod-frame-key (car fs)) key)
           (set-box! active-rw-frames (cdr fs))
           (car fs)]
          [else (loop (cdr fs))])))

    (define (kw=? stx kw)
      (and (syntax? stx) (eq? (syntax-e stx) kw)))

    (define (sym=? stx sym)
      (and (identifier? stx) (eq? (syntax-e stx) sym)))

    (define (param-name-id param-stx who)
      (define lst (syntax->list param-stx))
      (unless (and lst (= (length lst) 3) (identifier? (car lst)) (sym=? (cadr lst) ':))
        (raise-syntax-error who "expected parameter `[name : Type]`" param-stx))
      (car lst))

    ;; Parse one `(rule rule-name pat [#:when guard] => repl ...)`
    ;; Returns (list rule-name-id pat-stx guard-stx-or-#f repl-expr-stx)
    (define (parse-rule-stx rstx)
      (define lst (syntax->list rstx))
      (unless (and lst (>= (length lst) 5) (sym=? (car lst) 'rule) (identifier? (cadr lst)))
        (raise-syntax-error 'define-rewrite-set
                            "expected `(rule name pattern [#:when guard] => replacement ...)`"
                            rstx))
      (define rname (cadr lst))
      (define pat (caddr lst))
      (define rest0 (cdddr lst))
      (define-values (guard rest1)
        (if (and (>= (length rest0) 2) (kw=? (car rest0) '#:when))
            (values (cadr rest0) (cddr rest0))
            (values #f rest0)))
      (unless (and (>= (length rest1) 2) (sym=? (car rest1) '=>))
        (raise-syntax-error 'define-rewrite-set
                            "expected `=> replacement` in rewrite rule"
                            rstx))
      (define repl-exprs (cdr rest1))
      (define repl (if (= (length repl-exprs) 1)
                       (car repl-exprs)
                       #`(begin #,@repl-exprs)))
      (list rname pat guard repl))

    ;; Compile a nested pattern `pat` against identifier `scrut-id`!
    ;; `bound-set` : (set/c symbol?) of pattern variables already bound (for non-linear checks)
    ;; `succ-fn`   : (lambda (new-bound-set) -> syntax?) producing body when match succeeds
    ;; `fail-stx`  : syntax? evaluated when match fails
    (define (compile-pattern scrut-id pat bound-set succ-fn fail-stx)
      (define d (syntax-e pat))
      (cond
        ;; Wildcard `_`
        [(sym=? pat '_)
         (succ-fn bound-set)]

        ;; Exact integer literal
        [(exact-integer? d)
         #`(if (= #,scrut-id #,pat)
               #,(succ-fn bound-set)
               #,fail-stx)]

        ;; Float literal
        [(flonum? d)
         #`(if (f= #,scrut-id #,pat)
               #,(succ-fn bound-set)
               #,fail-stx)]

        ;; Boolean literal
        [(boolean? d)
         (if d
             #`(if #,scrut-id #,(succ-fn bound-set) #,fail-stx)
             #`(if #,scrut-id #,fail-stx #,(succ-fn bound-set)))]

        ;; Pattern variable
        [(identifier? pat)
         (define sym (syntax-e pat))
         (if (set-member? bound-set sym)
             ;; Non-linear pattern variable: check equality against first binding!
             #`(if (= #,scrut-id #,pat)
                   #,(succ-fn bound-set)
                   #,fail-stx)
             (if (bound-identifier=? scrut-id pat)
                 (succ-fn (set-add bound-set sym))
                 #`(let ([#,pat #,scrut-id])
                     #,(succ-fn (set-add bound-set sym)))))]

        ;; Compound pattern: `(struct StructName [f1 p1] ...)` OR `(VariantTag subpat ...)`
        [else
         (define lst (syntax->list pat))
         (unless (and lst (pair? lst) (identifier? (car lst)))
           (raise-syntax-error 'define-rewrite-set
                               "malformed rewrite pattern (expected wildcard, literal, variable, or `(Tag pat ...)`)"
                               pat))
         (define head (car lst))
         (define subpats (cdr lst))
         (cond
           [(sym=? head 'struct)
            ;; Struct pattern: (struct S [field1 pat1] [field2 pat2] ...)
            (unless (>= (length subpats) 1)
              (raise-syntax-error 'define-rewrite-set
                                  "expected `(struct TypeName [field pat] ...)`"
                                  pat))
            (define field-pats (cdr subpats))
            (define fitems
              (for/list ([fp (in-list field-pats)])
                (define fl (syntax->list fp))
                (unless (and fl (= (length fl) 2) (identifier? (car fl)))
                  (raise-syntax-error 'define-rewrite-set
                                      "expected struct field pattern `[field-name pat]`"
                                      fp))
                (cons (car fl) (cadr fl))))
            (let loop ([fs fitems] [bset bound-set])
              (cond
                [(null? fs) (succ-fn bset)]
                [else
                 (define fname (caar fs))
                 (define fpat (cdar fs))
                 (define tmp (generate-temporary fname))
                 #`(let ([#,tmp (field #,scrut-id #,fname)])
                     #,(compile-pattern tmp fpat bset
                                        (lambda (bset2) (loop (cdr fs) bset2))
                                        fail-stx))]))]
           [else
            ;; Tagged union variant pattern: `(Tag subpat ...)`
            ;; Pick arm binder IDs: reuse fresh variable identifiers directly; otherwise generate fresh temps.
            (define-values (arm-binders sub-checks final-init-bset)
              (for/fold ([binders '()] [checks '()] [bset bound-set])
                        ([sp (in-list subpats)])
                (cond
                  [(and (identifier? sp)
                        (not (sym=? sp '_))
                        (not (set-member? bset (syntax-e sp))))
                   (values (cons sp binders) checks (set-add bset (syntax-e sp)))]
                  [else
                   (define tmp (generate-temporary 'pat))
                   (values (cons tmp binders) (cons (cons tmp sp) checks) bset)])))
            (define ordered-binders (reverse arm-binders))
            (define ordered-checks (reverse sub-checks))
            (define arm-body
              (let loop ([cs ordered-checks] [bset final-init-bset])
                (cond
                  [(null? cs) (succ-fn bset)]
                  [else
                   (define tid (caar cs))
                   (define sp (cdar cs))
                   (compile-pattern tid sp bset
                                    (lambda (bset2) (loop (cdr cs) bset2))
                                    fail-stx)])))
            (syntax-property
             #`(match #,scrut-id
                 [(#,head #,@ordered-binders) #,arm-body]
                 [_ #,fail-stx])
             'bedrock-context
             (format "rewrite pattern `~a`" (syntax->datum pat)))])]))

    (define (compile-rule scrut-id rule fail-stx)
      (m:match-define (list rname pat guard repl) rule)
      (syntax-property
       (compile-pattern scrut-id pat (seteq)
                        (lambda (_bset)
                          (if guard
                              #`(if #,guard #,repl #,fail-stx)
                              repl))
                        fail-stx)
       'bedrock-context
       (format "rewrite rule `~a`" (syntax-e rname)))))

  ;; ==========================================================================
  ;; Module-Begin Wrapper (emits `(module+ rewrite-tests ...)`)
  ;; ==========================================================================

  (define-syntax (db-rewrite-enter-mod stx)
    (syntax-case stx ()
      [(_ key-id)
       (begin
         (enter-rw-frame! (syntax-e #'key-id))
         #'(begin))]))

  (define-syntax (db-rewrite-finalize-mod stx)
    (syntax-case stx ()
      [(_ key-id ctx-stx)
       (let* ([key (syntax-e #'key-id)]
              [frame (pop-rw-frame! key)]
              [sets (unbox (rw-mod-frame-sets-box frame))]
              [all-rules-id (datum->syntax #'ctx-stx 'all-rewrite-rules)]
              [run-tests-id (datum->syntax #'ctx-stx 'run-rewrite-tests)])
         (define set-defs
           (for/list ([srec (in-list sets)])
             (m:match-define (list set-id rule-pairs) srec)
             (define set-rules-id (format-id #'ctx-stx "~a-rules" (syntax-e set-id)))
             (define full-uid (syntax-local-introduce set-id))
             (define entry-stxs
               (for/list ([rp (in-list rule-pairs)])
                 (m:match-define (list rname-id rfn-id) rp)
                 #`(rewrite-rule-entry '#,(syntax-e set-id)
                                       '#,(syntax-e rname-id)
                                       #,(syntax-local-introduce rfn-id)
                                       #,full-uid)))
             (list set-rules-id #`(define #,set-rules-id (list #,@entry-stxs)))))
         (define set-rule-ids (map car set-defs))
         (define set-def-stxs (map cadr set-defs))
         #`(module+ rewrite-tests
             (provide #,run-tests-id #,all-rules-id #,@set-rule-ids
                      (struct-out rewrite-rule-entry)
                      (struct-out rewrite-test-report)
                      (struct-out exn:fail:rewrite-test))
             #,@set-def-stxs
             (define #,all-rules-id (append #,@set-rule-ids))
             (define (#,run-tests-id eval-plan gen-plan-and-db
                                     #:trials [trials 100]
                                     #:seed [seed 42]
                                     #:equal? [val-equal? equal?]
                                     #:rules [rules #,all-rules-id]
                                     #:check-full? [check-full? #t])
               (run-rewrite-rules-driver rules eval-plan gen-plan-and-db
                                         #:trials trials
                                         #:seed seed
                                         #:equal? val-equal?
                                         #:check-full? check-full?))))]))

  (define-syntax (db-rewrite-module-begin stx)
    (syntax-case stx ()
      [(_ form ...)
       (let ([key (gensym 'db-rewrite-mod)])
         (quasisyntax/loc stx
           (br:#%module-begin
            (db-rewrite-enter-mod #,key)
            form ...
            (db-rewrite-finalize-mod #,key #,stx))))]))

  ;; ==========================================================================
  ;; `define-rewrite-set` Macro
  ;; ==========================================================================

  (define-syntax (define-rewrite-set stx)
    (define lst (syntax->list stx))
    (unless (and lst (>= (length lst) 5) (identifier? (cadr lst)))
      (raise-syntax-error 'define-rewrite-set
                          "expected `(define-rewrite-set name ([e : Type] ...) -> RetType (rule ...) ...)`"
                          stx))
    (define set-name-id (cadr lst))
    (define params-stx (caddr lst))
    (define param-stxs (syntax->list params-stx))
    (unless (and param-stxs (pair? param-stxs))
      (raise-syntax-error 'define-rewrite-set
                          "parameter list must contain at least the scrutinee `[e : Type]`"
                          params-stx))
    (define param-ids (map (lambda (p) (param-name-id p 'define-rewrite-set)) param-stxs))
    (define scrut-id (car param-ids))

    (define-values (ret-stx after-ret)
      (if (and (>= (length (cdddr lst)) 2) (sym=? (cadddr lst) '->))
          (values (list-ref lst 4) (list-tail lst 5))
          (raise-syntax-error 'define-rewrite-set "expected `-> ReturnType`" stx)))

    ;; Optional #:effects, #:requires, #:default before (rule ...) forms
    (define-values (effects-stxs reqs-stxs default-stx rule-stxs)
      (let loop ([xs after-ret] [effs '()] [reqs '()] [dflt #f])
        (cond
          [(null? xs) (values effs (reverse reqs) dflt '())]
          [(kw=? (car xs) '#:effects)
           (when (null? (cdr xs)) (raise-syntax-error 'define-rewrite-set "#:effects requires a list" (car xs)))
           (define es (syntax->list (cadr xs)))
           (unless es (raise-syntax-error 'define-rewrite-set "#:effects requires a proper list" (cadr xs)))
           (loop (cddr xs) (append effs es) reqs dflt)]
          [(kw=? (car xs) '#:requires)
           (when (null? (cdr xs)) (raise-syntax-error 'define-rewrite-set "#:requires requires a predicate" (car xs)))
           (loop (cddr xs) effs (cons (cadr xs) reqs) dflt)]
          [(kw=? (car xs) '#:default)
           (when (null? (cdr xs)) (raise-syntax-error 'define-rewrite-set "#:default requires an expression" (car xs)))
           (loop (cddr xs) effs reqs (cadr xs))]
          [else (values effs (reverse reqs) dflt xs)])))

    (define parsed-rules (map parse-rule-stx rule-stxs))
    (define fallback-expr (or default-stx scrut-id))
    (define req-clauses (append-map (lambda (r) (list #'#:requires r)) reqs-stxs))

    ;; 1. Individual per-rule functions: `<set-name>--<rule-name>`
    (define-values (per-rule-defs rule-meta-pairs)
      (for/fold ([defs '()] [metas '()]) ([r (in-list parsed-rules)])
        (define rname-id (car r))
        (define rfn-id (format-id set-name-id "~a--~a" set-name-id rname-id #:source rname-id))
        (define body (compile-rule scrut-id r fallback-expr))
        (define fdef
          (quasisyntax/loc rname-id
            (define-fn (#,rfn-id #,@param-stxs) -> #,ret-stx
              #:effects (#,@effects-stxs)
              #,@req-clauses
              #,body)))
        (values (cons fdef defs)
                (cons (list (syntax-local-introduce rname-id)
                            (syntax-local-introduce rfn-id))
                      metas))))

    ;; Record in module rewrite frame for `(module+ rewrite-tests ...)`
    (record-rw-set! (list (syntax-local-introduce set-name-id) (reverse rule-meta-pairs)))

    ;; 2. Combined first-match rewrite function using O(N) tail-call chain (zero code blowup!)
    (define nrules (length parsed-rules))
    (define chain-defs
      (cond
        [(= nrules 0)
         (list (quasisyntax/loc stx
                 (define-fn (#,set-name-id #,@param-stxs) -> #,ret-stx
                   #:effects (#,@effects-stxs)
                   #,@req-clauses
                   #,fallback-expr)))]
        [(= nrules 1)
         (define rfn-id (format-id set-name-id "~a--~a" set-name-id (caar parsed-rules) #:source (caar parsed-rules)))
         (list (quasisyntax/loc stx
                 (define-fn (#,set-name-id #,@param-stxs) -> #,ret-stx
                   #:effects (#,@effects-stxs)
                   #,@req-clauses
                   (#,rfn-id #,@param-ids))))]
        [else
         (define step-ids
           (for/list ([i (in-range 1 (+ nrules 1))])
             (if (= i 1)
                 set-name-id
                 (format-id set-name-id "~a__try_~a" set-name-id i #:source set-name-id))))
         ;; Emit from last step down to step 1 so definitions are clean (Bedrock allows mutual/forward refs too)
         (for/list ([r (in-list parsed-rules)]
                    [sid (in-list step-ids)]
                    [idx (in-naturals 1)])
           (define next-fail
             (if (< idx nrules)
                 (let ([next-id (list-ref step-ids idx)])
                   #`(#,next-id #,@param-ids))
                 fallback-expr))
           (define body (compile-rule scrut-id r next-fail))
           (quasisyntax/loc stx
             (define-fn (#,sid #,@param-stxs) -> #,ret-stx
               #:effects (#,@effects-stxs)
               #,@req-clauses
               #,body)))]))

    #`(begin
        #,@(reverse per-rule-defs)
        #,@chain-defs)))

;; ============================================================================
;; Public `#lang db/rewrite` Exports
;; ============================================================================

(require (only-in bedrock
                  [#%module-begin br:#%module-begin]
                  [require br:require]
                  [provide br:provide]
                  [define-struct br:define-struct])
         (except-in bedrock #%module-begin require provide define-struct)
         'impl)

(provide (except-out (all-from-out bedrock)
                     br:#%module-begin br:require br:provide br:define-struct)
         (rename-out [db-rewrite-module-begin #%module-begin]
                     [br:require require]
                     [br:provide provide]
                     [br:define-struct define-struct])
         define-rewrite-set
         (struct-out rewrite-rule-entry)
         (struct-out rewrite-test-report)
         (struct-out exn:fail:rewrite-test))
