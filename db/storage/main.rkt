#lang racket/base

;; #lang db/storage — Scoped Buffer-Pool Storage Surface Language.
;;
;; Untrusted macro layer over #lang bedrock + `db/storage/runtime.rkt`:
;;   - Re-exports `BufferPool` (and `PinnedPage`, `RawLatch`) from runtime.rkt
;;   - `define-scoped`: declares scoped resource-lending functions (default Unit
;;     return) and resolves element types for `(page-rows latch)` inside `let-lent`
;;   - `pin-page`: pins a page via `try-pin-page`, returning an owned `PinnedPage`
;;     resource (with #:drop -> `pool_unpin`) or aborting with `DiskIO`
;;   - `let-lent`: callback-based scoped lending sugar (`(let-lent ([(rows n) (page-rows latch)]) body ...)`)

(require (for-syntax racket/base
                     racket/list
                     racket/syntax)
         (except-in bedrock #%module-begin require provide)
         (prefix-in br: (only-in bedrock #%module-begin require provide))
         "runtime.rkt")

(provide (except-out (all-from-out bedrock)
                     br:#%module-begin br:require br:provide)
         (rename-out [br:#%module-begin #%module-begin]
                     [br:require require]
                     [br:provide provide])
         BufferPool
         PinnedPage
         RawLatch
         define-scoped
         pin-page
         let-lent
         page-rows)

;; ============================================================================
;; Stub for `page-rows` (used inside `let-lent`)
;; ============================================================================

(define-syntax (page-rows stx)
  (raise-syntax-error 'page-rows
                      "`page-rows` may only be used inside a `let-lent` binding"
                      stx))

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

  ;; Inspect a type syntax `(Ref (Slice ElemT _))` or `(Mut (Slice ElemT _))`
  ;; and return ElemT syntax if matched, else #f.
  (define (extract-slice-elem-from-param pstx)
    (define pl (syntax->list pstx))
    (define ty-stx
      (cond
        [(and pl (= (length pl) 3) (identifier? (cadr pl)) (eq? (syntax-e (cadr pl)) ':))
         (caddr pl)]
        [else pstx]))
    (define tl (syntax->list ty-stx))
    (and tl (= (length tl) 2)
         (identifier? (car tl))
         (memq (syntax-e (car tl)) '(Ref Mut))
         (let ([inner (syntax->list (cadr tl))])
           (and inner (= (length inner) 3)
                (identifier? (car inner))
                (eq? (syntax-e (car inner)) 'Slice)
                (cadr inner)))))

  ;; Search header parameter list for a `(Fn (...) -> _)` param containing a Slice,
  ;; returning its element type syntax (e.g., `#'Row`) or #f.
  (define (infer-scoped-elem-type hdr-items)
    (for/or ([item (in-list hdr-items)])
      (define pl (syntax->list item))
      (and pl (= (length pl) 3) (identifier? (cadr pl)) (eq? (syntax-e (cadr pl)) ':)
           (let ([fty (syntax->list (caddr pl))])
             (and fty (>= (length fty) 2)
                  (identifier? (car fty))
                  (eq? (syntax-e (car fty)) 'Fn)
                  (let ([fn-params (syntax->list (cadr fty))])
                    (and fn-params
                         (for/or ([fp (in-list fn-params)])
                           (extract-slice-elem-from-param fp)))))))))

  ;; Rewrite 1-arg `(page-rows latch)` inside `let-lent` bindings to
  ;; `(page-rows <elem-ty> latch)` so `let-lent` stays purely local & hygienic.
  (define (inject-page-rows-elem-type stx elem-ty)
    (cond
      [(not elem-ty) stx]
      [(syntax->list stx)
       => (lambda (xs)
            (cond
              [(and (pair? xs)
                    (identifier? (car xs))
                    (eq? (syntax-e (car xs)) 'let-lent)
                    (>= (length xs) 3)
                    (syntax->list (cadr xs)))
               (define new-binds
                 (for/list ([b (in-list (syntax->list (cadr xs)))])
                   (define bl (syntax->list b))
                   (if (and bl (= (length bl) 2))
                       (let ([rhs (syntax->list (cadr bl))])
                         (if (and rhs (= (length rhs) 2)
                                  (identifier? (car rhs))
                                  (eq? (syntax-e (car rhs)) 'page-rows))
                             (let ([new-rhs (datum->syntax (cadr bl)
                                                           (list (car rhs)
                                                                 elem-ty
                                                                 (inject-page-rows-elem-type (cadr rhs) elem-ty))
                                                           (cadr bl)
                                                           (cadr bl))])
                               (datum->syntax b (list (car bl) new-rhs) b b))
                             (datum->syntax b (list (car bl) (inject-page-rows-elem-type (cadr bl) elem-ty)) b b)))
                       (inject-page-rows-elem-type b elem-ty))))
               (define new-bind-list (datum->syntax (cadr xs) new-binds (cadr xs) (cadr xs)))
               (define new-body (map (lambda (e) (inject-page-rows-elem-type e elem-ty)) (cddr xs)))
               (datum->syntax stx (list* (car xs) new-bind-list new-body) stx stx)]
              [else
               (define new-xs (map (lambda (x) (inject-page-rows-elem-type x elem-ty)) xs))
               (datum->syntax stx new-xs stx stx)]))]
      [else stx])))

;; ============================================================================
;; define-scoped
;; ============================================================================

(define-syntax (define-scoped stx)
  (define items (syntax->list stx))
  (unless (and items (>= (length items) 3))
    (raise-syntax-error 'define-scoped
                        "expected `(define-scoped (name params ...) [-> ret] [#:effects (...)] body ...)`"
                        stx))
  (define hdr-stx (cadr items))
  (define hdr (syntax->list hdr-stx))
  (unless (and hdr (pair? hdr) (identifier? (car hdr)))
    (raise-syntax-error 'define-scoped "expected function header `(name params ...)`" hdr-stx))
  (define fn-name (syntax-e (car hdr)))
  (define elem-ty (infer-scoped-elem-type (cdr hdr)))

  ;; Separate optional `-> ret`, `#:effects`, `#:requires`, `#:ensures` from body exprs
  (define-values (ret-stx clause-stxs body-stxs)
    (let loop ([xs (cddr items)] [ret #f] [clauses '()])
      (cond
        [(null? xs) (values ret (reverse clauses) '())]
        [(and (identifier? (car xs)) (eq? (syntax-e (car xs)) '->))
         (when (null? (cdr xs))
           (raise-syntax-error 'define-scoped "`->` requires return type" stx (car xs)))
         (loop (cddr xs) (cadr xs) clauses)]
        [(memq (syntax-e (car xs)) '(#:effects #:requires #:ensures))
         (when (null? (cdr xs))
           (raise-syntax-error 'define-scoped (format "~a requires an argument" (syntax-e (car xs))) stx (car xs)))
         (loop (cddr xs) ret (cons (cadr xs) (cons (car xs) clauses)))]
        [else
         (values ret (reverse clauses) xs)])))

  (when (null? body-stxs)
    (raise-syntax-error 'define-scoped "empty body in define-scoped" stx))

  (define final-ret (or ret-stx #'Unit))
  (define rewritten-bodies
    (map (lambda (b) (inject-page-rows-elem-type b elem-ty)) body-stxs))

  (with-ctx-note
   #`(define-fn #,hdr-stx -> #,final-ret
       #,@clause-stxs
       #,@rewritten-bodies)
   (format "scoped storage function ~a" fn-name)
   stx))

;; ============================================================================
;; pin-page
;; ============================================================================

(define-syntax (pin-page stx)
  (syntax-case stx ()
    [(_ pool-expr pid-expr)
     (let ([disk-io-id (datum->syntax stx 'DiskIO stx)])
       (with-ctx-note
        #`(match (try-pin-page pool-expr pid-expr)
            [(PinOk p) p]
            [(PinErr) (perform #,disk-io-id)])
        "pinning page via (pin-page ...)"
        stx))]
    [(_ pool-expr pid-expr #:error err-eff)
     (identifier? #'err-eff)
     (with-ctx-note
      #`(match (try-pin-page pool-expr pid-expr)
          [(PinOk p) p]
          [(PinErr) (perform err-eff)])
      "pinning page via (pin-page ...)"
      stx)]
    [_
     (raise-syntax-error 'pin-page
                         "expected `(pin-page pool pid)` or `(pin-page pool pid #:error ErrEff)`"
                         stx)]))

;; ============================================================================
;; let-lent
;; ============================================================================

(define-syntax (let-lent stx)
  (define items (syntax->list stx))
  (unless (and items (>= (length items) 3))
    (raise-syntax-error 'let-lent
                        "expected `(let-lent ([(rows n) (page-rows latch)]) body ...)`"
                        stx))
  (define binds (syntax->list (cadr items)))
  (unless (and binds (pair? binds))
    (raise-syntax-error 'let-lent "expected non-empty binding list" (cadr items)))
  (define body-stxs (cddr items))

  ;; Desugar multiple bindings sequentially
  (if (> (length binds) 1)
      (datum->syntax stx
                     (list #'let-lent (list (car binds))
                           (datum->syntax stx (list* #'let-lent (cdr binds) body-stxs) stx))
                     stx)
      (let* ([b (car binds)]
             [bl (syntax->list b)])
        (unless (and bl (= (length bl) 2))
          (raise-syntax-error 'let-lent "expected binding `[(vars ...) (producer ...)]`" b))
        (define lhs (syntax->list (car bl)))
        (define rhs (syntax->list (cadr bl)))
        (unless (and lhs (pair? lhs))
          (raise-syntax-error 'let-lent "expected variable list on left-hand side of let-lent" (car bl)))
        (unless (and rhs (pair? rhs) (identifier? (car rhs)))
          (raise-syntax-error 'let-lent "expected producer call on right-hand side of let-lent" (cadr bl)))
        (cond
          ;; Specialized form: `[(rows n) (page-rows ElemT latch)]`
          [(eq? (syntax-e (car rhs)) 'page-rows)
           (unless (and (= (length lhs) 2) (identifier? (car lhs)) (identifier? (cadr lhs)))
             (raise-syntax-error 'let-lent "`page-rows` binds 2 identifiers: `[(rows n) (page-rows ...)]`" (car bl)))
           (unless (= (length rhs) 3)
             (raise-syntax-error 'let-lent
                                 "cannot infer element type for `page-rows`; use inside `define-scoped` or write `(page-rows ElemType latch)`"
                                 (cadr bl)))
           (define rows-id (car lhs))
           (define n-id (cadr lhs))
           (define elem-ty (cadr rhs))
           (define latch-expr (caddr rhs))
           (with-ctx-note
            #`(page-rows-typed #:types (#,elem-ty) #,latch-expr
                (lambda ([#,rows-id : (Ref (Slice #,elem-ty #,n-id))] [#,n-id : u64])
                  #,@body-stxs))
            (format "lent page slice (~a, ~a) from page-rows" (syntax-e rows-id) (syntax-e n-id))
            stx)]
          ;; General CPS form: `[([x : T] ...) (producer arg ...)]`
          [else
           (with-ctx-note
            #`(#,(car rhs) #,@(cdr rhs)
                (lambda (#,@lhs)
                  #,@body-stxs))
            (format "lent view from ~a" (syntax-e (car rhs)))
            stx)]))))
