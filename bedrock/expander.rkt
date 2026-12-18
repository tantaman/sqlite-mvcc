#lang racket/base

;; Module-Level Expander for #lang bedrock (and all surface languages built on it).
;;
;; Uses Racket's two-pass #%plain-module-begin expansion:
;;   1. `bedrock-module-begin` wraps the module body in:
;;        (#%plain-module-begin
;;          (bedrock-enter-mod KEY)
;;          form ...
;;          (bedrock-finalize-mod KEY ctx-stx))
;;   2. During Pass 1 of #%plain-module-begin, Racket runs all `require`s,
;;      `define-syntax`es, and surface-language top-level macros in order.
;;      Each kernel declaration form (`define-struct`, `define-union`,
;;      `define-effect`, `define-fn`, `export-c`, `import-c`, `define-actor`)
;;      records its syntax (with macro intro scope stripped via
;;      `syntax-local-introduce`) into the active module frame and expands to
;;      `(begin)`.
;;   3. `bedrock-finalize-mod` pops the frame, runs `parse-module-forms`
;;      (expanding expression-level surface macros and loading imported
;;      `bedrock-artifact` submodules), runs the 5-pass `check-module` gate,
;;      emits `(module bedrock-artifact racket/base ...)` containing the
;;      prefab `k-module-artifact`, and splices phase-0 reference model
;;      definitions from `emit-model-module-defs`.

(require (prefix-in rkt: racket/base)
         (for-syntax racket/base
                     racket/list
                     racket/match
                     "ast.rkt"
                     "bedrockc-bridge.rkt"
                     "expand-core-emit.rkt"
                     "model/emit-model.rkt"))

(provide bedrock-module-begin
         bedrock-require
         bedrock-provide
         define-struct
         define-union
         define-effect
         define-const
         define-enum
         define-static
         define-thread-local
         define-dispatch-table
         define-fn
         define-view
         export-c
         import-c
         define-actor
         define-test)

;; ============================================================================
;; Per-module compile-time frame stack (re-entrant & exception-safe)
;; ============================================================================

(begin-for-syntax
  ;; Each frame: (mod-frame key decls-box reqs-box provides-box)
  (struct mod-frame (key decls-box reqs-box provides-box))

  ;; Stack of active mod-frames (supports nested / on-demand `require` compilations!)
  (define active-frames (box '()))

  (define (enter-mod-frame! key)
    (set-box! active-frames
              (cons (mod-frame key (box '()) (box '()) (box '()))
                    (unbox active-frames))))

  (define (current-mod-frame who stx)
    (define fs (unbox active-frames))
    (when (null? fs)
      (raise-syntax-error who
                          "bedrock declaration may only be used at module top-level inside #lang bedrock"
                          stx))
    (car fs))

  (define (record-decl! who stx)
    (define f (current-mod-frame who stx))
    (define b (mod-frame-decls-box f))
    ;; Strip this declaration macro's own intro scope so identifiers retain user module scopes!
    (set-box! b (append (unbox b) (list (syntax-local-introduce stx)))))

  (define (record-req-stxs! stxs)
    (define fs (unbox active-frames))
    (when (pair? fs)
      (define b (mod-frame-reqs-box (car fs)))
      (set-box! b (append (unbox b) (map syntax-local-introduce stxs)))))

  (define (record-provide-stxs! stxs)
    (define fs (unbox active-frames))
    (when (pair? fs)
      (define b (mod-frame-provides-box (car fs)))
      (set-box! b (append (unbox b) (map syntax-local-introduce stxs)))))

  ;; Pop frame matching `key` (discarding any stale orphaned frames above it from failed compiles)
  (define (pop-mod-frame! key)
    (let loop ([fs (unbox active-frames)])
      (cond
        [(null? fs)
         (error 'bedrock-finalize-mod "internal error: module frame ~a not found" key)]
        [(eq? (mod-frame-key (car fs)) key)
         (set-box! active-frames (cdr fs))
         (car fs)]
        [else
         (loop (cdr fs))])))

  (define (extract-provided-names prov-stxs)
    (define has-all? #f)
    (define syms
      (for/fold ([acc '()]) ([ps (in-list prov-stxs)])
        (match (syntax->datum ps)
          [(? symbol? s) (cons s acc)]
          [(list 'all-defined-out) (set! has-all? #t) acc]
          [(list 'rename-out (list _ out) ...) (append (reverse out) acc)]
          [(list 'struct-out s) (cons s acc)]
          [_ acc])))
    (if has-all?
        'all
        (remove-duplicates (reverse syms))))

  (define (determine-mod-path ctx-stx)
    (define src (or (current-module-declare-source)
                    (and (syntax? ctx-stx) (syntax-source ctx-stx))))
    (cond
      [(path? src) (canonicalize-mod-path src)]
      [(and (string? src) (file-exists? src)) (canonicalize-mod-path src)]
      [else
       (define decl-name (current-module-declare-name))
       (cond
         [(resolved-module-path? decl-name)
          (define n (resolved-module-path-name decl-name))
          (cond [(path? n) (canonicalize-mod-path n)]
                [(symbol? n) (symbol->string n)]
                [else #f])]
         [else #f])])))

;; ============================================================================
;; Kernel Declaration Collector Macros
;; ============================================================================

(define-syntax (define-struct stx) (record-decl! 'define-struct stx) #'(rkt:begin))
(define-syntax (define-union stx)  (record-decl! 'define-union stx)  #'(rkt:begin))
(define-syntax (define-effect stx) (record-decl! 'define-effect stx) #'(rkt:begin))
(define-syntax (define-const stx)  (record-decl! 'define-const stx)  #'(rkt:begin))
(define-syntax (define-enum stx)
  (define lst (syntax->list stx))
  (unless (and lst (>= (length lst) 4))
    (raise-syntax-error 'define-enum "expected (define-enum [Name] : IntType item ...)" stx))
  (define-values (ty-stx item-stxs)
    (cond
      [(and (identifier? (cadr lst)) (eq? (syntax-e (cadr lst)) ':))
       (values (caddr lst) (cdddr lst))]
      [(and (>= (length lst) 5)
            (identifier? (cadr lst))
            (identifier? (caddr lst))
            (eq? (syntax-e (caddr lst)) ':))
       (values (cadddr lst) (cddddr lst))]
      [else
       (raise-syntax-error 'define-enum "expected (define-enum [Name] : IntType item ...)" stx)]))
  (when (null? item-stxs)
    (raise-syntax-error 'define-enum "define-enum requires at least one enumerator" stx))
  (define seen (make-hasheq))
  (define next-val 0)
  (define decls
    (for/list ([item (in-list item-stxs)])
      (define-values (id-stx val)
        (cond
          [(identifier? item)
           (values item next-val)]
          [(syntax->list item)
           => (lambda (pl)
                (unless (and (= (length pl) 2) (identifier? (car pl)))
                  (raise-syntax-error 'define-enum "entry must be NAME or [NAME int-literal]" stx item))
                (define vd (syntax->datum (cadr pl)))
                (define n
                  (cond
                    [(exact-integer? vd) vd]
                    [(and (list? vd) (= (length vd) 2) (eq? (car vd) '-) (exact-integer? (cadr vd)))
                     (- (cadr vd))]
                    [else
                     (raise-syntax-error 'define-enum "explicit enum value must be an integer literal" stx (cadr pl))]))
                (values (car pl) n))]
          [else
           (raise-syntax-error 'define-enum "invalid define-enum entry" stx item)]))
      (define sym (syntax-e id-stx))
      (when (hash-has-key? seen sym)
        (raise-syntax-error 'define-enum (format "duplicate define-enum member `~a`" sym) stx id-stx))
      (hash-set! seen sym #t)
      (set! next-val (+ val 1))
      (define val-stx (datum->syntax item val item))
      (define colon-stx (datum->syntax stx ': stx))
      (datum->syntax stx `(,#'define-const ,id-stx ,colon-stx ,ty-stx ,val-stx) item)))
  (datum->syntax stx `(,#'rkt:begin ,@decls) stx))
(define-syntax (define-dispatch-table stx) (record-decl! 'define-dispatch-table stx) #'(rkt:begin))
(define-syntax (define-static stx)         (record-decl! 'define-static stx)         #'(rkt:begin))
(define-syntax (define-thread-local stx)   (record-decl! 'define-thread-local stx)   #'(rkt:begin))
(define-syntax (define-fn stx)     (record-decl! 'define-fn stx)     #'(rkt:begin))
(define-syntax (define-view stx)   (record-decl! 'define-view stx)   #'(rkt:begin))
(define-syntax (export-c stx)      (record-decl! 'export-c stx)      #'(rkt:begin))
(define-syntax (import-c stx)      (record-decl! 'import-c stx)      #'(rkt:begin))
(define-syntax (define-actor stx)  (record-decl! 'define-actor stx)  #'(rkt:begin))
(define-syntax (define-test stx)   (record-decl! 'define-test stx)   #'(rkt:begin))

(define-syntax (bedrock-require stx)
  (syntax-case stx ()
    [(_ spec ...)
     (begin
       (record-req-stxs! (syntax->list #'(spec ...)))
       #'(rkt:require spec ...))]))

(define-syntax (bedrock-provide stx)
  (syntax-case stx ()
    [(_ spec ...)
     (begin
       (record-provide-stxs! (syntax->list #'(spec ...)))
       #'(rkt:provide spec ...))]))

;; ============================================================================
;; Module-Begin Entry & Finalization
;; ============================================================================

(define-syntax (bedrock-enter-mod stx)
  (syntax-case stx ()
    [(_ key-id)
     (begin
       (enter-mod-frame! (syntax-e #'key-id))
       #'(rkt:begin))]))

(define-syntax (bedrock-finalize-mod stx)
  (syntax-case stx ()
    [(_ key-id ctx-stx kernel-only?)
     (let* ([key (syntax-e #'key-id)]
            ;; Pop frame BEFORE parsing/checking so errors never corrupt stack!
            [frame (pop-mod-frame! key)]
            [decl-stxs (unbox (mod-frame-decls-box frame))]
            [req-stxs  (unbox (mod-frame-reqs-box frame))]
            [prov-stxs (unbox (mod-frame-provides-box frame))]
            [mod-path  (determine-mod-path #'ctx-stx)]
            [expand-only-target (getenv "BEDROCK_EXPAND_ONLY")])
       (cond
         [expand-only-target
          (define stx-src
            (let ([s (and (syntax? #'ctx-stx) (syntax-source #'ctx-stx))])
              (cond [(path? s) (canonicalize-mod-path s)]
                    [(and (string? s) (file-exists? s)) (canonicalize-mod-path s)]
                    [else mod-path])))
          (when (and (string? stx-src) (string=? stx-src expand-only-target))
            (expand-and-print-core-module! decl-stxs req-stxs prov-stxs stx-src))
          (define stub-defs
            (for/list ([id (in-list (collect-declared-ids decl-stxs))])
              #`(rkt:define #,(syntax-local-introduce id) #f)))
          #`(rkt:begin #,@stub-defs)]
         [else
          ;; 1. Expand all expression-level macros in-process to canonical `#lang bedrock` text
          (define core-str (expand-to-core-string decl-stxs req-stxs prov-stxs mod-path))
          (define local-ids-raw (collect-declared-id-map decl-stxs))

          ;; 2. Run the single trusted Rust checker (`bedrockc emit-artifact --stdin`)!
          (define artifact
            (bedrockc-emit-artifact-from-core core-str
                                              mod-path
                                              #:unknown-mode (current-unknown-mode)
                                              #:rlimit (current-rlimit)))

          ;; 3. Prepare local-ids-hash with finalize's intro scope pre-flipped so
          ;;    when finalize returns, every emitted phase-0 definition lands in
          ;;    the exact user module scope!
          (define local-ids-flipped
            (for/hasheq ([(sym id-stx) (in-hash local-ids-raw)])
              (values sym (syntax-local-introduce id-stx))))

          ;; 4. Emit phase-0 reference model definitions backed by bedrock/model/runtime
          (define model-defs
            (emit-model-module-defs artifact #'ctx-stx local-ids-flipped))

          ;; 5. Emit the serializable prefab k-module-artifact in a pure racket/base
          ;;    submodule so model/affected-test tools can inspect it without running phase-0 code!
          (define art-datum (datum->syntax #f artifact))
          #`(rkt:begin
              (rkt:module bedrock-artifact racket/base
                (provide artifact)
                (define artifact (quote #,art-datum)))
              #,@model-defs)]))]))

;; True for kernel declarations, `require`, `provide`, and `begin`s of them.
;; Only such modules get an interface hash: any other form (a macro
;; definition or use, `begin-for-syntax`, a submodule) could change what a
;; dependent's expansion sees without changing the artifact.
(begin-for-syntax
  (define (kernel-only-form? f)
    (syntax-case f ()
      [(head part ...)
       (identifier? #'head)
       (or (for/or ([k (in-list (list #'define-struct #'define-union #'define-effect
                                      #'define-const #'define-dispatch-table #'define-fn #'export-c #'import-c #'define-actor
                                      #'define-test #'bedrock-require #'bedrock-provide))])
             (free-identifier=? #'head k))
           (and (free-identifier=? #'head #'rkt:begin)
                (andmap kernel-only-form? (syntax->list #'(part ...)))))]
      [_ #f])))

(define-syntax (bedrock-module-begin stx)
  (syntax-case stx ()
    [(_ form ...)
     (let ([key (gensym 'bedrock-mod)]
           [kernel-only? (andmap kernel-only-form? (syntax->list #'(form ...)))])
       #`(rkt:#%plain-module-begin
          (bedrock-enter-mod #,key)
          form ...
          (bedrock-finalize-mod #,key #,stx #,kernel-only?)))]))
