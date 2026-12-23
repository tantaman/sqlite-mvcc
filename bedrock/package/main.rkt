#lang racket/base

;; #lang bedrock/package — Explicit Package Boundary, Dependencies & Exports for Bedrock.
;;
;; Placed in `<pkg-dir>/main.rkt`, declaring:
;;   (package <name>
;;     (description "...")                       ; optional
;;     (kind library | binary | root | abi)      ; optional (default: library)
;;     (deps <pkg-name> ...)                     ; explicit direct package dependencies
;;     (cone-excludes <pkg-name> ...)            ; optional transitive dependency exclusions
;;     (unsafe none | any | (allow "f.rkt" ...)) ; optional (default: none)
;;     (root "bridge.rkt")                       ; optional C-ABI / binary build root(s)
;;     (abi-root "engine.rkt")                   ; optional #lang bedrock/abi build root(s)
;;     (exports                                  ; optional root API (`(require <pkg-name>)`)
;;       (from "mod.rkt" sym (opaque T) (rename-out [orig pub]) ...))
;;     (entry "sub.rkt"                          ; optional public sub-entrypoint (`(require <pkg>/<subpath>)`)
;;       sym (opaque T) (rename-out [orig pub]) ...))
;;
;; In Racket, `#lang bedrock/package` expands `(exports ...)` into standard
;; `(require (only-in ...))` + `(provide ...)` so `(require <pkg-name>)` works
;; natively in Racket, the reference model, and test suites.
;;
;; All boundary enforcement (implicit directory ownership, private module blocking,
;; `deps` checking, package-level acyclicity, `cone-excludes`, `unsafe` policy,
;; explicit export filtering, and `(opaque T)` sealing) is enforced by `bedrockc`.

(require (prefix-in rkt: racket/base)
         (for-syntax racket/base
                     racket/list
                     racket/match
                     racket/syntax))

(provide (rkt:rename-out [package-module-begin #%module-begin])
         #%datum
         #%app
         #%top
         #%top-interaction
         package
         description
         kind
         deps
         cone-excludes
         unsafe
         effects
         import-c
         grant
         via
         none
         any
         allow
         root
         abi-root
         exports
         from
         entry
         opaque
         rename-out)

(define-syntax (define-pkg-stubs stx)
  (syntax-case stx ()
    [(_ name ...)
     #'(begin
         (define-syntax (name s)
           (raise-syntax-error 'name
                               "bedrock/package clause may only be used inside `#lang bedrock/package`"
                               s))
         ...)]))

(define-pkg-stubs
  package description kind deps cone-excludes unsafe effects import-c grant via none any allow
  root abi-root exports from entry opaque rename-out)

(begin-for-syntax
  ;; Parse export items in `(from "file.rkt" item ...)` into:
  ;;   (values req-only-in-items provide-items)
  ;; where each item is:
  ;;   - `sym`                     -> import `sym`, provide `sym`
  ;;   - `(opaque T)`              -> import `T`, provide `T`
  ;;   - `(rename-out [a b] ...)`  -> import `[a fresh]`, provide `[fresh b]`
  (define (parse-export-items ctx-stx items)
    (define req-specs '())
    (define prov-specs '())
    (for ([item (in-list items)])
      (define d (syntax->datum item))
      (cond
        [(symbol? d)
         (define id (datum->syntax ctx-stx d item))
         (set! req-specs (cons id req-specs))
         (set! prov-specs (cons id prov-specs))]
        [(and (list? d) (= (length d) 2) (eq? (car d) 'opaque) (symbol? (cadr d)))
         (define id (datum->syntax ctx-stx (cadr d) item))
         (set! req-specs (cons id req-specs))
         (set! prov-specs (cons id prov-specs))]
        [(and (list? d) (pair? d) (eq? (car d) 'rename-out))
         (for ([pair (in-list (cdr d))])
           (unless (and (list? pair) (= (length pair) 2)
                        (symbol? (car pair)) (symbol? (cadr pair)))
             (raise-syntax-error 'bedrock/package
                                 "rename-out expects [orig-name public-name] pairs"
                                 item))
           (define orig-id (datum->syntax ctx-stx (car pair) item))
           (define pub-id (datum->syntax ctx-stx (cadr pair) item))
           (define tmp-id (datum->syntax ctx-stx (gensym (car pair)) item))
           (set! req-specs (cons #`[#,orig-id #,tmp-id] req-specs))
           (set! prov-specs (cons #`(rkt:rename-out [#,tmp-id #,pub-id]) prov-specs)))]
        [else
         (raise-syntax-error 'bedrock/package
                             "expected exported symbol, (opaque Type), or (rename-out [orig pub] ...)"
                             item)]))
    (values (reverse req-specs) (reverse prov-specs)))

  (define (extract-exports-clauses ctx-stx pkg-form)
    (define parts (syntax->list pkg-form))
    (unless (and parts (>= (length parts) 2) (eq? (syntax->datum (car parts)) 'package))
      (raise-syntax-error 'bedrock/package
                          "expected a single `(package <name> clause ...)` form"
                          pkg-form))
    (define req-forms '())
    (define prov-forms '())
    (for ([clause (in-list (cddr parts))])
      (define cl (syntax->list clause))
      (when (and cl (pair? cl) (eq? (syntax->datum (car cl)) 'exports))
        (for ([sub (in-list (cdr cl))])
          (define sl (syntax->list sub))
          (unless (and sl (>= (length sl) 2)
                       (eq? (syntax->datum (car sl)) 'from)
                       (string? (syntax->datum (cadr sl))))
            (raise-syntax-error 'bedrock/package
                                "exports entry must be `(from \"file.rkt\" sym ...)`"
                                sub))
          (define rel-stx (cadr sl))
          (define-values (reqs provs) (parse-export-items ctx-stx (cddr sl)))
          (when (pair? reqs)
            (set! req-forms (cons #`(rkt:require (rkt:only-in #,rel-stx #,@reqs)) req-forms)))
          (when (pair? provs)
            (set! prov-forms (cons #`(rkt:provide #,@provs) prov-forms))))))
    (values (reverse req-forms) (reverse prov-forms))))

(define-syntax (package-module-begin stx)
  (syntax-case stx ()
    [(_ pkg-form)
     (let-values ([(req-forms prov-forms) (extract-exports-clauses #'pkg-form #'pkg-form)])
       (define pkg-datum (datum->syntax #f (syntax->datum #'pkg-form)))
       #`(rkt:#%plain-module-begin
          #,@req-forms
          #,@prov-forms
          (rkt:module bedrock-package-meta racket/base
            (provide package-spec)
            (define package-spec (quote #,pkg-datum)))))]
    [(_ forms ...)
     (raise-syntax-error 'bedrock/package
                         "expected exactly one `(package <name> ...)` declaration in `#lang bedrock/package`"
                         stx)]))
