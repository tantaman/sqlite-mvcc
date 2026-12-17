#lang racket/base

;; #lang db/query — Fused Stream-Pipeline Query Surface Language.
;;
;; Untrusted macro layer over #lang bedrock:
;;   - (define-pipeline (name params ...) [-> ret] [#:effects (...)] body ...)
;;     Declares a query pipeline function (defaulting return type to `Unit`).
;;   - (scan rows n |> stage1 |> stage2 ...)
;;     Fuses an arbitrary chain of `filter`, `map`, `let-stage`, `for-each`,
;;     and `emit` stages at macro-expansion time into a SINGLE `for-index` loop
;;     over `(let-view ([row (slice-at rows i)]) ...)` with zero intermediate
;;     allocations and zero runtime bounds checks (`for-index` supplies `i < n`).

(require (for-syntax racket/base
                     racket/list
                     racket/syntax)
         (except-in bedrock #%module-begin require provide)
         (prefix-in br: (only-in bedrock #%module-begin require provide)))

(provide (except-out (all-from-out bedrock)
                     br:#%module-begin br:require br:provide)
         (rename-out [br:#%module-begin #%module-begin]
                     [br:require require]
                     [br:provide provide])
         define-pipeline
         scan
         \|>
         filter
         map
         let-stage
         emit)

;; ============================================================================
;; Pipeline Operator & Stage Stubs (expanded syntactically inside `scan`)
;; ============================================================================

(define-syntax (define-stage-stubs stx)
  (syntax-case stx ()
    [(_ name ...)
     #'(begin
         (define-syntax (name s)
           (raise-syntax-error 'name
                               "db/query pipeline form may only be used inside `scan`"
                               s))
         ...)]))

(define-stage-stubs \|> filter map let-stage emit)

;; ============================================================================
;; Compile-Time Helpers
;; ============================================================================

(begin-for-syntax
  (define (with-ctx-note stx note [loc-stx stx])
    (define relocated (datum->syntax stx (syntax-e stx) loc-stx stx))
    (define prev (syntax-property relocated 'bedrock-context))
    (define merged
      (cond [(list? prev) (cons note prev)]
            [(string? prev) (list note prev)]
            [else (list note)]))
    (syntax-property relocated 'bedrock-context merged))

  (define (pipe-tok? s)
    (and (identifier? s) (eq? (syntax-e s) '\|>)))

  ;; Parse `|> stage1 |> stage2 ...` into `(list stage1 stage2 ...)`
  (define (parse-pipeline-stages tail-stxs orig-stx)
    (let loop ([xs tail-stxs] [acc '()])
      (cond
        [(null? xs) (reverse acc)]
        [(pipe-tok? (car xs))
         (when (null? (cdr xs))
           (raise-syntax-error 'scan "expected pipeline stage after `|>`" orig-stx (car xs)))
         (when (pipe-tok? (cadr xs))
           (raise-syntax-error 'scan "unexpected consecutive `|>`" orig-stx (cadr xs)))
         (loop (cddr xs) (cons (cadr xs) acc))]
        [else
         (raise-syntax-error 'scan "expected `|>` before pipeline stage" orig-stx (car xs))])))

  ;; Peek at the first stage to see if it binds a single element variable so
  ;; `(let-view ([row (slice-at rows i)]) ...)` can use that exact variable directly!
  (define (first-stage-var stages)
    (if (null? stages)
        #f
        (let ([sl (syntax->list (car stages))])
          (and sl (>= (length sl) 2) (identifier? (car sl))
               (case (syntax-e (car sl))
                 [(filter for-each)
                  (define bs (syntax->list (cadr sl)))
                  (and bs (= (length bs) 1) (identifier? (car bs)) (car bs))]
                 [(map)
                  (define bs (syntax->list (cadr sl)))
                  (and bs (or (= (length bs) 1) (= (length bs) 2))
                       (identifier? (car bs)) (car bs))]
                 [else #f])))))

  (define (same-var? a b)
    (and (identifier? a) (identifier? b) (bound-identifier=? a b)))

  ;; Recursively fuse pipeline stages into nested kernel expressions
  (define (fuse-stages stages cur-var)
    (cond
      [(null? stages) #'(void)]
      [else
       (define stage (car stages))
       (define rest-stages (cdr stages))
       (define sl (syntax->list stage))
       (unless (and sl (pair? sl) (identifier? (car sl)))
         (raise-syntax-error 'scan "invalid pipeline stage" stage))
       (define head-sym (syntax-e (car sl)))
       (case head-sym
         [(filter)
          (unless (= (length sl) 3)
            (raise-syntax-error 'scan "expected `(filter (var) predicate)`" stage))
          (define bs (syntax->list (cadr sl)))
          (unless (and bs (= (length bs) 1) (identifier? (car bs)))
            (raise-syntax-error 'scan "`filter` expects a single variable `(var)`" (cadr sl)))
          (define var-id (car bs))
          (define pred-stx (caddr sl))
          (define inner (fuse-stages rest-stages (if (same-var? var-id cur-var) cur-var var-id)))
          (define when-stx
            (with-ctx-note
             #`(when #,pred-stx #,inner)
             (format "pipeline filter stage (~a)" (syntax-e var-id))
             stage))
          (if (same-var? var-id cur-var)
              when-stx
              #`(let ([#,var-id #,cur-var]) #,when-stx))]

         [(map)
          (unless (= (length sl) 3)
            (raise-syntax-error 'scan "expected `(map (in-var) expr)` or `(map (in-var out-var) expr)`" stage))
          (define bs (syntax->list (cadr sl)))
          (unless (and bs (or (= (length bs) 1) (= (length bs) 2)) (andmap identifier? bs))
            (raise-syntax-error 'scan "`map` expects `(in-var)` or `(in-var out-var)`" (cadr sl)))
          (define in-var (car bs))
          (define out-var (if (= (length bs) 2) (cadr bs) (generate-temporary 'mapped)))
          (define expr-stx (caddr sl))
          (define inner (fuse-stages rest-stages out-var))
          (define mapped-stx
            (with-ctx-note
             #`(let ([#,out-var #,expr-stx]) #,inner)
             (format "pipeline map stage (~a)" (syntax-e in-var))
             stage))
          (if (same-var? in-var cur-var)
              mapped-stx
              #`(let ([#,in-var #,cur-var]) #,mapped-stx))]

         [(let-stage)
          (unless (= (length sl) 3)
            (raise-syntax-error 'scan "expected `(let-stage (var) expr)`" stage))
          (define bs (syntax->list (cadr sl)))
          (unless (and bs (= (length bs) 1) (identifier? (car bs)))
            (raise-syntax-error 'scan "`let-stage` expects a single variable `(var)`" (cadr sl)))
          (define var-id (car bs))
          (define val-stx (caddr sl))
          (define inner (fuse-stages rest-stages cur-var))
          (with-ctx-note
           #`(let ([#,var-id #,val-stx]) #,inner)
           (format "pipeline let-stage (~a)" (syntax-e var-id))
           stage)]

         [(emit)
          (define perform-stx
            (cond
              [(= (length sl) 1)
               (define emit-id (datum->syntax stage 'Emit stage))
               (with-ctx-note
                #`(perform #,emit-id #,cur-var)
                "pipeline emit stage"
                stage)]
              [(= (length sl) 2)
               (unless (identifier? (cadr sl))
                 (raise-syntax-error 'scan "`(emit Eff)` expects an effect identifier" (cadr sl)))
               (with-ctx-note
                #`(perform #,(cadr sl) #,cur-var)
                (format "pipeline emit stage (~a)" (syntax-e (cadr sl)))
                stage)]
              [(= (length sl) 3)
               (unless (identifier? (cadr sl))
                 (raise-syntax-error 'scan "`(emit Eff expr)` expects an effect identifier" (cadr sl)))
               (with-ctx-note
                #`(perform #,(cadr sl) #,(caddr sl))
                (format "pipeline emit stage (~a)" (syntax-e (cadr sl)))
                stage)]
              [else
               (raise-syntax-error 'scan "expected `(emit)`, `(emit Eff)`, or `(emit Eff expr)`" stage)]))
          (if (null? rest-stages)
              perform-stx
              #`(begin #,perform-stx #,(fuse-stages rest-stages cur-var)))]

         [(for-each)
          (unless (>= (length sl) 3)
            (raise-syntax-error 'scan "expected `(for-each (var) body ...)`" stage))
          (define bs (syntax->list (cadr sl)))
          (unless (and bs (= (length bs) 1) (identifier? (car bs)))
            (raise-syntax-error 'scan "`for-each` expects a single variable `(var)`" (cadr sl)))
          (define var-id (car bs))
          (define body-stxs (cddr sl))
          (define action
            (if (null? rest-stages)
                #`(begin #,@body-stxs)
                #`(begin #,@body-stxs #,(fuse-stages rest-stages cur-var))))
          (if (same-var? var-id cur-var)
              action
              #`(let ([#,var-id #,cur-var]) #,action))]

         [else
          (raise-syntax-error 'scan
                              (format "unknown pipeline stage `~a` (expected filter, map, let-stage, emit, or for-each)"
                                      head-sym)
                              stage (car sl))])])))

;; ============================================================================
;; define-pipeline
;; ============================================================================

(define-syntax (define-pipeline stx)
  (define items (syntax->list stx))
  (unless (and items (>= (length items) 3))
    (raise-syntax-error 'define-pipeline
                        "expected `(define-pipeline (name params ...) [-> ret] [#:effects (...)] body ...)`"
                        stx))
  (define hdr-stx (cadr items))
  (define hdr (syntax->list hdr-stx))
  (unless (and hdr (pair? hdr) (identifier? (car hdr)))
    (raise-syntax-error 'define-pipeline "expected function header `(name params ...)`" hdr-stx))
  (define fn-name (syntax-e (car hdr)))

  (define-values (ret-stx clause-stxs body-stxs)
    (let loop ([xs (cddr items)] [ret #f] [clauses '()])
      (cond
        [(null? xs) (values ret (reverse clauses) '())]
        [(and (identifier? (car xs)) (eq? (syntax-e (car xs)) '->))
         (when (null? (cdr xs))
           (raise-syntax-error 'define-pipeline "`->` requires return type" stx (car xs)))
         (loop (cddr xs) (cadr xs) clauses)]
        [(memq (syntax-e (car xs)) '(#:effects #:requires #:ensures))
         (when (null? (cdr xs))
           (raise-syntax-error 'define-pipeline
                               (format "~a requires an argument" (syntax-e (car xs)))
                               stx (car xs)))
         (loop (cddr xs) ret (cons (cadr xs) (cons (car xs) clauses)))]
        [else
         (values ret (reverse clauses) xs)])))

  (when (null? body-stxs)
    (raise-syntax-error 'define-pipeline "empty body in define-pipeline" stx))

  (define final-ret (or ret-stx #'Unit))
  (with-ctx-note
   #`(define-fn #,hdr-stx -> #,final-ret
       #,@clause-stxs
       #,@body-stxs)
   (format "query pipeline ~a" fn-name)
   stx))

;; ============================================================================
;; scan (fused single-loop pipeline compiler)
;; ============================================================================

(define-syntax (scan stx)
  (define items (syntax->list stx))
  (unless (and items (>= (length items) 3))
    (raise-syntax-error 'scan
                        "expected `(scan rows n |> stage ...)`"
                        stx))
  (define rows-expr (cadr items))
  (define n-expr (caddr items))
  (define stages (parse-pipeline-stages (cdddr items) stx))
  (define i-id #'i)
  (define elem-var (or (first-stage-var stages) #'row))
  (define fused-body (fuse-stages stages elem-var))
  (define view-stx
    (with-ctx-note
     #`(slice-at #,rows-expr #,i-id)
     "pipeline scan slice element view"
     stx))
  (with-ctx-note
   #`(for-index ([#,i-id #,n-expr])
       (let-view ([#,elem-var #,view-stx])
         #,fused-body))
   "fused query pipeline scan loop"
   stx))
