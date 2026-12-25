#lang racket/base

;; Phase-1 Reference Model Emitter for #lang bedrock.
;;
;; Transforms a checked k-module-artifact? into a list of hygienic phase-0
;; Racket top-level definition syntax objects backed by bedrock/model/runtime.
;; Uses (for-template ...) so emitted code introduces zero runtime bindings
;; into the user module's lexical namespace.

(require racket/match
         racket/list
         racket/syntax
         "../ast.rkt"
         (for-template racket/base
                       "../polynomial.rkt"
                       "runtime.rkt"))

(provide emit-model-module-defs)

;; ============================================================================
;; Emission Context & Hygiene Helpers
;; ============================================================================

;; mod-path        : (or/c string? #f)
;; ctx-stx         : (or/c syntax? #f)
;; local-ids-hash  : (or/c hash? #f)
;; local-effects   : (hash/c symbol? d-effect?)
;; local-fn-modes  : (hash/c symbol? (listof symbol?))
;; local-drop-fns  : (hash/c symbol? (listof symbol?)) ; fn-name -> struct names it drops
(struct emit-ctx
  (mod-path ctx-stx local-ids-hash local-effects local-fn-modes local-drop-fns local-structs))

;; Lexical environment while emitting an expression:
;;   vars     : (hash/c symbol? identifier?)       ; local var -> fresh Racket id
;;   mut-vars : (hash/c symbol? #t)                ; local vars holding a br:mut cell
;;   var-tys  : (hash/c symbol? (or/c any/c #f))   ; local var -> bedrock type? (for t-fn modes)
;;   loops    : (listof (cons (or/c symbol? #f) identifier?)) ; innermost-first loop token stack
(struct lex-env (vars mut-vars var-tys loops))

(define empty-lex-env (lex-env (hasheq) (hasheq) (hasheq) '()))

(define (lex-bind lenv sym id #:mut? [mut? #f] #:ty [ty #f])
  (lex-env (hash-set (lex-env-vars lenv) sym id)
           (if mut?
               (hash-set (lex-env-mut-vars lenv) sym #t)
               (hash-remove (lex-env-mut-vars lenv) sym))
           (hash-set (lex-env-var-tys lenv) sym ty)
           (lex-env-loops lenv)))

(define (lex-push-loop lenv lbl tok-id [bmodes '()])
  (lex-env (lex-env-vars lenv)
           (lex-env-mut-vars lenv)
           (lex-env-var-tys lenv)
           (cons (list lbl tok-id bmodes) (lex-env-loops lenv))))

(define (lex-clear-loops lenv)
  (lex-env (lex-env-vars lenv)
           (lex-env-mut-vars lenv)
           (lex-env-var-tys lenv)
           '()))

(define (lex-find-loop-entry lenv lbl)
  (define ls (lex-env-loops lenv))
  (cond
    [(null? ls) #f]
    [lbl (assq lbl ls)]
    [else (car ls)]))

(define (lex-find-loop-tok lenv lbl)
  (define e (lex-find-loop-entry lenv lbl))
  (and e (cadr e)))

(define (lex-find-loop-modes lenv lbl)
  (define e (lex-find-loop-entry lenv lbl))
  (if e (caddr e) '()))

(define (top-id ectx sym)
  (define h (emit-ctx-local-ids-hash ectx))
  (or (and (hash? h) (hash-ref h sym #f))
      (datum->syntax (emit-ctx-ctx-stx ectx) sym)))

(define (fresh-id sym)
  (generate-temporary sym))

(define (quote-datum d)
  #`(quote #,(datum->syntax #f d)))

(define (local-ref? ref ectx)
  (define mp (k-ref-mod-path ref))
  (or (not mp)
      (equal? mp (emit-ctx-mod-path ectx))))

(define (suspend-ref? ref)
  (and (k-ref? ref)
       (not (k-ref-mod-path ref))
       (eq? (k-ref-name ref) 'Suspend)))

(define (suspend-wait-ref? ref)
  (and (k-ref? ref)
       (not (k-ref-mod-path ref))
       (eq? (k-ref-name ref) 'SuspendWait)))

;; ============================================================================
;; Main Entry Point
;; ============================================================================

;; (emit-model-module-defs artifact [ctx-stx #f] [local-ids-hash #f]) -> (listof syntax?)
(define (emit-model-module-defs artifact [ctx-stx #f] [local-ids-hash #f])
  (unless (k-module-artifact? artifact)
    (error 'emit-model-module-defs "expected k-module-artifact?, got: ~v" artifact))
  (define mod-path (k-module-artifact-mod-path artifact))
  (define effects (k-module-artifact-effects artifact))
  (define consts (k-module-artifact-consts artifact))
  (define globals (k-module-artifact-globals artifact))
  (define dispatch-tables (k-module-artifact-dispatch-tables artifact))
  (define structs (k-module-artifact-structs artifact))
  (define unions (k-module-artifact-unions artifact))
  (define imports-c (k-module-artifact-imports-c artifact))
  (define fns (k-module-artifact-fns artifact))
  (define exports-c (k-module-artifact-exports-c artifact))
  (define actors (k-module-artifact-actors artifact))
  (define tests (k-module-artifact-tests artifact))

  (define local-effects
    (for/hasheq ([eff (in-list effects)])
      (values (d-effect-name eff) eff)))

  (define local-fn-modes (make-hasheq))
  (for ([s (in-list structs)])
    (hash-set! local-fn-modes (d-struct-name s)
               (make-list (length (d-struct-fields s)) 'owned)))
  (for ([u (in-list unions)])
    (for ([v (in-list (d-union-variants u))])
      (hash-set! local-fn-modes (k-variant-tag v)
                 (make-list (length (k-variant-fields v)) 'owned))))
  (for ([ic (in-list imports-c)])
    (hash-set! local-fn-modes (d-import-c-name ic)
               (map k-param-mode (d-import-c-params ic))))
  (for ([f (in-list fns)])
    (hash-set! local-fn-modes (d-fn-name f)
               (map k-param-mode (d-fn-params f))))
  (for ([ec (in-list exports-c)])
    (hash-set! local-fn-modes (d-export-c-name ec)
               (map k-param-mode (d-export-c-params ec))))
  (for ([dt (in-list dispatch-tables)])
    (define entries (d-dispatch-table-entries dt))
    (when (pair? entries)
      (define e0 (car entries))
      (when (or (not (k-ref-mod-path e0))
                (equal? (k-ref-mod-path e0) mod-path))
        (define m0 (hash-ref local-fn-modes (k-ref-name e0) #f))
        (when m0
          (hash-set! local-fn-modes (d-dispatch-table-name dt) m0)))))

  (define local-drop-fns (make-hasheq))
  (for ([s (in-list structs)])
    (define dr (d-struct-drop-fn s))
    (when (and dr (or (not (k-ref-mod-path dr))
                      (equal? (k-ref-mod-path dr) mod-path)))
      (define fn-nm (k-ref-name dr))
      (hash-set! local-drop-fns fn-nm
                 (cons (d-struct-name s) (hash-ref local-drop-fns fn-nm '())))))

  (define local-structs
    (for/hasheq ([s (in-list structs)])
      (values (d-struct-name s) s)))

  (define ectx
    (emit-ctx mod-path ctx-stx local-ids-hash local-effects local-fn-modes local-drop-fns local-structs))

  (append
   (map (lambda (eff) (emit-effect-decl eff ectx)) effects)
   (append-map (lambda (s) (emit-struct-decl s ectx)) structs)
   (append-map (lambda (u) (emit-union-decl u ectx)) unions)
   (map (lambda (c) (emit-const-decl c ectx)) consts)
   (map (lambda (g) (emit-global-decl g ectx)) globals)
   (map (lambda (ic) (emit-import-c-decl ic ectx)) imports-c)
   (map (lambda (f) (emit-fn-decl f ectx)) fns)
   (map (lambda (dt) (emit-dispatch-table-decl dt ectx)) dispatch-tables)
   (map (lambda (ec) (emit-export-c-decl ec ectx)) exports-c)
   (map (lambda (a) (emit-actor-decl a ectx)) actors)
   (if (null? tests)
       '()
       (list (emit-tests-submodule tests ectx)))))

;; ============================================================================
;; Top-Level Declarations
;; ============================================================================

(define (emit-const-decl c ectx)
  (define cid (top-id ectx (d-const-name c)))
  (define init-stx (emit-expr (d-const-init c) empty-lex-env ectx))
  #`(define #,cid #,init-stx))

(define (emit-global-decl g ectx)
  (define gid (top-id ectx (d-global-name g)))
  (define init-stx (emit-expr (d-global-init g) empty-lex-env ectx))
  (if (eq? (d-global-scope g) 'thread-local)
      #`(define #,gid (make-thread-cell #,init-stx #f))
      #`(define #,gid #,init-stx)))

(define (emit-dispatch-table-decl dt ectx)
  (define dtid (top-id ectx (d-dispatch-table-name dt)))
  (define entry-stxs
    (for/list ([eref (in-list (d-dispatch-table-entries dt))])
      (if (local-ref? eref ectx)
          (top-id ectx (k-ref-name eref))
          #`(lambda args
              (apply br:call-imported
                     #,(quote-datum (k-ref-mod-path eref))
                     #,(quote-datum (k-ref-name eref))
                     args)))))
  #`(define #,dtid (vector #,@entry-stxs)))

(define (emit-effect-decl eff ectx)
  (define ename (d-effect-name eff))
  (define ekind (d-effect-kind eff))
  (define eid (top-id ectx ename))
  #`(define #,eid
      (br:make-effect-tag #,(quote-datum (emit-ctx-mod-path ectx))
                          #,(quote-datum ename)
                          #,(quote-datum ekind))))

(define (emit-struct-decl s ectx)
  (define sname (d-struct-name s))
  (define sid (top-id ectx sname))
  (cond
    [(eq? (d-struct-layout s) 'union)
     (define fspecs
       (for/list ([f (in-list (d-struct-fields s))])
         (list (k-field-name f) (type->cunion-spec (k-field-type f)))))
     (define fspec-id (fresh-id (string->symbol (format "~a-uspec" sname))))
     (define f-id (fresh-id 'ufield))
     (define v-id (fresh-id 'uval))
     (list
      #`(define #,fspec-id (make-immutable-hasheq '#,(datum->syntax #f fspecs)))
      #`(define (#,sid #,f-id #,v-id)
          (br:make-cunion #,(quote-datum sname) #,fspec-id #,f-id #,v-id)))]
    [else
     (define fnames (map k-field-name (d-struct-fields s)))
     (define fids (map fresh-id fnames))
     (define fmap-id (fresh-id (string->symbol (format "~a-fmap" sname))))
     (define fmap-pairs
       (append-map (lambda (fn i) (list (quote-datum fn) (quote-datum i)))
                   fnames
                   (range (length fnames))))
     (define drop-ref (d-struct-drop-fn s))
     (define drop-stx
       (cond
         [(not drop-ref) #'#f]
         [(local-ref? drop-ref ectx)
          (define v-id (fresh-id 'drop-val))
          #`(lambda (#,v-id) (#,(top-id ectx (k-ref-name drop-ref)) #,v-id))]
         [else
          (define v-id (fresh-id 'drop-val))
          #`(lambda (#,v-id)
              (br:call-imported #,(quote-datum (k-ref-mod-path drop-ref))
                                #,(quote-datum (k-ref-name drop-ref))
                                #,v-id))]))
     (list
      #`(define #,fmap-id (hasheq #,@fmap-pairs))
      #`(define (#,sid #,@fids)
          (br:make-struct #,(quote-datum sname)
                          #,(quote-datum fnames)
                          (vector #,@fids)
                          #,drop-stx
                          #,fmap-id)))]))

(define (type->cunion-spec ty)
  (match ty
    [(t-int w s?) (list 'int w s?)]
    [(t-f64) '(f64)]
    [(t-array elem len) (list 'array (type->cunion-spec elem) len)]
    [_ '(int 64 #f)]))

(define (emit-union-decl u ectx)
  (define uname (d-union-name u))
  (define uid (top-id ectx uname))
  (define variants (d-union-variants u))
  (define tags (map k-variant-tag variants))
  (cons
   #`(define #,uid
       (br:union-desc #,(quote-datum uname) #,(quote-datum tags)))
   (for/list ([v (in-list variants)])
     (define tag (k-variant-tag v))
     (define tid (top-id ectx tag))
     (define fnames (map k-field-name (k-variant-fields v)))
     (define fids (map fresh-id fnames))
     #`(define (#,tid #,@fids)
         (br:make-union #,(quote-datum uname)
                        #,(quote-datum tag)
                        #,(quote-datum fnames)
                        (vector #,@fids))))))

(define (emit-import-c-decl ic ectx)
  (define nm (d-import-c-name ic))
  (define c-nm (d-import-c-c-name ic))
  (define nid (top-id ectx nm))
  (define params (d-import-c-params ic))
  (define pids (map (lambda (p) (fresh-id (k-param-name p))) params))
  (define arg-stxs
    (for/list ([p (in-list params)]
               [pid (in-list pids)])
      (if (eq? (k-param-mode p) 'mut)
          pid
          #`(br:read-val #,pid))))
  #`(define (#,nid #,@pids)
      (br:invoke-c-import #,(quote-datum c-nm) (list #,@arg-stxs))))

;; Helper to check if a type is possibly a resource (without requiring full struct env)
(define (ty-maybe-resource? ty)
  (match ty
    [(t-box _) #t]
    [(t-shared _) #t]
    [(t-struct _ _) #t]
    [(t-union _ _) #t]
    [(t-array elem _) (ty-maybe-resource? elem)]
    [_ #f]))

;; Collect all variable names mentioned in k-drop nodes inside an expression
(define (collect-dropped-vars e [acc (hasheq)])
  (define (add-drops ds h)
    (for/fold ([m h]) ([d (in-list ds)])
      (hash-set m (k-drop-var-name d) #t)))
  (define (walk x h)
    (match x
      [(e-let bindings _ body drops _ _)
       (define h1 (for/fold ([m h]) ([b (in-list bindings)]) (walk (caddr b) m)))
       (walk body (add-drops drops h1))]
      [(e-if c t f _ _) (walk f (walk t (walk c h)))]
      [(e-begin es _ _) (for/fold ([m h]) ([ex (in-list es)]) (walk ex m))]
      [(e-call _ _ _ args _ _) (for/fold ([m h]) ([a (in-list args)]) (walk a m))]
      [(e-dispatch _ idx args _ _ _)
       (for/fold ([m (walk idx h)]) ([a (in-list args)]) (walk a m))]
      [(e-prim _ _ args _ _) (for/fold ([m h]) ([a (in-list args)]) (walk a m))]
      [(e-lambda _ body _ _ _) (walk body h)]
      [(e-struct-make _ _ fs _ _) (for/fold ([m h]) ([f (in-list fs)]) (walk f m))]
      [(e-destruct-struct _ _ _ _ tgt body drops _ _)
       (define h1 (walk tgt h))
       (define h2 (for/fold ([m h1]) ([d (in-list drops)]) (hash-set m (k-drop-var-name d) #t)))
       (walk body h2)]
      [(e-cunion-make _ _ _ v _ _) (walk v h)]
      [(e-field t _ _ _) (walk t h)]
      [(e-set-field t _ v _ _ _) (walk v (walk t h))]
      [(e-tls-set _ v _ _) (walk v h)]
      [(e-array-make es _ _) (for/fold ([m h]) ([ex (in-list es)]) (walk ex m))]
      [(e-array-repeat v _ _ _) (walk v h)]
      [(e-array-ref t i _ _) (walk i (walk t h))]
      [(e-array-set t i v _ _) (walk v (walk i (walk t h)))]
      [(e-slice-ref t i _ _) (walk i (walk t h))]
      [(e-slice-set t i v _ _) (walk v (walk i (walk t h)))]
      [(e-union-make _ _ _ fs _ _) (for/fold ([m h]) ([f (in-list fs)]) (walk f m))]
      [(e-match target _ arms _ _)
       (define h1 (walk target h))
       (for/fold ([m h1]) ([arm (in-list arms)])
         (walk (k-match-arm-body arm) (add-drops (k-match-arm-drops arm) m)))]
      [(e-switch target arms default _ _)
       (define h1 (walk target h))
       (define h2
         (for/fold ([m h1]) ([arm (in-list arms)])
           (walk (k-switch-arm-body arm) m)))
       (walk default h2)]
      [(e-let-view _ _ view body _ _)
       (define h1 (walk-view view h))
       (walk body h1)]
      [(e-let-view-call _ _ args _ _ _ body drops _ _)
       (define h1 (for/fold ([m h]) ([a (in-list args)]) (walk a m)))
       (walk body (add-drops drops h1))]
      [(e-for-index _ b body _ _) (walk body (walk b h))]
      [(e-loop _ bindings _ body _ _)
       (define h1 (for/fold ([m h]) ([b (in-list bindings)]) (walk (caddr b) m)))
       (walk body h1)]
      [(e-recur _ args _ _) (for/fold ([m h]) ([a (in-list args)]) (walk a m))]
      [(e-break _ ex _ _) (walk ex h)]
      [(e-return ex _ _) (walk ex h)]
      [(e-perform _ args _ _) (for/fold ([m h]) ([a (in-list args)]) (walk a m))]
      [(e-handle body clauses _ _)
       (define h1 (walk body h))
       (for/fold ([m h1]) ([c (in-list clauses)]) (walk (k-handle-clause-body c) m))]
      [(e-defer cl body _ _) (walk body (walk cl h))]
      [(e-unsafe body _ _) (walk body h)]
      [(e-with-arena _ body _ _) (walk body h)]
      [(e-with-epoch body _ _) (walk body h)]
      [(e-actor-spawn _ inits _ _) (for/fold ([m h]) ([a (in-list inits)]) (walk a m))]
      [(e-actor-send a _ args _ _) (for/fold ([m (walk a h)]) ([x (in-list args)]) (walk x m))]
      [(e-actor-ask a _ args _ _) (for/fold ([m (walk a h)]) ([x (in-list args)]) (walk x m))]
      [(e-actor-ask-or a _ args t fb _ _)
       (define h1 (for/fold ([m (walk a h)]) ([x (in-list args)]) (walk x m)))
       (define h2 (if t (walk t h1) h1))
       (walk fb h2)]
      [_ h]))
  (define (walk-view v h)
    (match v
      [(v-field t _) (walk t h)]
      [(v-slice-at t i) (walk i (walk t h))]
      [(v-sub-slice t s l) (walk l (walk s (walk t h)))]
      [(v-split-at t k) (walk k (walk t h))]
      [(v-array-slice t) (walk t h)]
      [(v-box-deref t) (walk t h)]
      [(v-shared-deref t) (walk t h)]
      [(v-in-deref t) (walk t h)]
      [(v-maybe-uninit-deref t) (walk t h)]
      [_ h]))
  (walk e acc))

;; Conservative check: could sym be moved/consumed anywhere inside expr?
;; (If #f, sym is only ignored or borrowed via field/let-view/etc.)
(define (var-possibly-moved? sym e)
  (define (direct-var? x)
    (and (e-var? x) (eq? (e-var-name x) sym)))
  (define (walk x in-consume?)
    (match x
      [(e-var nm _ _ _) (and in-consume? (eq? nm sym))]
      [(e-let bindings seq? body _ _ _)
       (or (for/or ([b (in-list bindings)])
             (walk (caddr b) #t))
           (and (not (member sym (map car bindings)))
                (walk body in-consume?)))]
      [(e-if c t f _ _)
       (or (walk c #f) (walk t in-consume?) (walk f in-consume?))]
      [(e-begin es _ _)
       (let loop ([xs es])
         (cond
           [(null? xs) #f]
           [(null? (cdr xs)) (walk (car xs) in-consume?)]
           [else (or (walk (car xs) #f) (loop (cdr xs)))]))]
      [(e-call _ _ _ args _ _)
       (for/or ([a (in-list args)]) (walk a #t))]
      [(e-dispatch _ idx args _ _ _)
       (or (walk idx #f)
           (for/or ([a (in-list args)]) (walk a #t)))]
      [(e-prim op _ args _ _)
       (cond
         [(memq op '(box-new box-unbox share epoch-retire arena-alloc mut-set! ptr-write! atomic-ptr-new maybe-uninit-new))
          (for/or ([a (in-list args)]) (walk a #t))]
         [(memq op '(atomic-ptr-store! atomic-ptr-swap! atomic-shared-swap! atomic-ptr-cas! maybe-uninit-write!))
          (for/or ([a (in-list args)] [i (in-naturals)]) (walk a (> i 0)))]
         [else
          (for/or ([a (in-list args)]) (walk a #f))])]
      [(e-lambda params body _ _ _)
       (and (not (member sym (map k-param-name params)))
            (walk body #t))]
      [(e-struct-make _ _ fs _ _) (for/or ([f (in-list fs)]) (walk f #t))]
      [(e-destruct-struct _ _ fields _ tgt body _ _ _)
       (or (walk tgt #t)
           (and (not (memq sym fields)) (walk body in-consume?)))]
      [(e-cunion-make _ _ _ v _ _) (walk v #t)]
      [(e-field t _ _ _) (walk t #f)]
      [(e-set-field t _ v _ _ _) (or (walk t #f) (walk v #t))]
      [(e-tls-set _ v _ _) (walk v #t)]
      [(e-array-make es _ _) (for/or ([ex (in-list es)]) (walk ex #t))]
      [(e-array-repeat v _ _ _) (walk v #t)]
      [(e-array-ref t i _ _) (or (walk t #f) (walk i #f))]
      [(e-array-set t i v _ _) (or (walk t #f) (walk i #f) (walk v #t))]
      [(e-slice-ref t i _ _) (or (walk t #f) (walk i #f))]
      [(e-slice-set t i v _ _) (or (walk t #f) (walk i #f) (walk v #t))]
      [(e-union-make _ _ _ fs _ _) (for/or ([f (in-list fs)]) (walk f #t))]
      [(e-match target mode arms _ _)
       (or (walk target (eq? mode 'owned))
           (for/or ([arm (in-list arms)])
             (and (not (member sym (k-match-arm-vars arm)))
                  (walk (k-match-arm-body arm) in-consume?))))]
      [(e-switch target arms default _ _)
       (or (walk target #f)
           (for/or ([arm (in-list arms)])
             (walk (k-switch-arm-body arm) in-consume?))
           (walk default in-consume?))]
      [(e-let-view _ names view body _ _)
       (and (not (member sym names))
            (walk body in-consume?))]
      [(e-let-view-call _ _ args names _ _ body _ _ _)
       (or (for/or ([a (in-list args)]) (walk a #t))
           (and (not (member sym names))
                (walk body in-consume?)))]
      [(e-for-index v b body _ _)
       (or (walk b #f) (and (not (eq? v sym)) (walk body #f)))]
      [(e-loop _ bindings _ body _ _)
       (or (for/or ([b (in-list bindings)]) (walk (caddr b) #t))
           (and (not (member sym (map car bindings)))
                (walk body in-consume?)))]
      [(e-recur _ args _ _) (for/or ([a (in-list args)]) (walk a #t))]
      [(e-break _ ex _ _) (walk ex #t)]
      [(e-return ex _ _) (walk ex #t)]
      [(e-perform _ args _ _) (for/or ([a (in-list args)]) (walk a #t))]
      [(e-handle body clauses _ _)
       (or (walk body in-consume?)
           (for/or ([c (in-list clauses)])
             (and (not (member sym (k-handle-clause-vars c)))
                  (walk (k-handle-clause-body c) in-consume?))))]
      [(e-defer cl body _ _) (or (walk cl #t) (walk body in-consume?))]
      [(e-unsafe body _ _) (walk body in-consume?)]
      [(e-with-arena rv body _ _) (and (not (eq? rv sym)) (walk body in-consume?))]
      [(e-with-epoch body _ _) (walk body in-consume?)]
      [(e-actor-spawn _ inits _ _) (for/or ([a (in-list inits)]) (walk a #t))]
      [(e-actor-send a _ args _ _) (or (walk a #f) (for/or ([x (in-list args)]) (walk x #t)))]
      [(e-actor-ask a _ args _ _) (or (walk a #f) (for/or ([x (in-list args)]) (walk x #t)))]
      [(e-actor-ask-or a _ args t fb _ _)
       (or (walk a #f)
           (for/or ([x (in-list args)]) (walk x #t))
           (and t (walk t #t))
           (walk fb #t))]
      [_ #f]))
  (walk e #t))

(define (ty-has-borrow? ty)
  (cond
    [(or (t-ref? ty) (t-mut? ty)) #t]
    [(t-union? ty) (for/or ([a (in-list (t-union-type-args ty))]) (ty-has-borrow? a))]
    [else #f]))

;; Emit function body with parameter mode bindings and optional param drops.
(define (emit-fn-body params body ectx #:fn-name [fn-name #f] #:ret-type [ret-type #f])
  (define raw-pids (map (lambda (p) (fresh-id (k-param-name p))) params))
  (define-values (bind-clauses lenv local-pids)
    (for/fold ([clauses '()] [env empty-lex-env] [lids '()])
              ([p (in-list params)]
               [raw-id (in-list raw-pids)])
      (define pname (k-param-name p))
      (define pmode (k-param-mode p))
      (define pty (k-param-type p))
      (define lid (fresh-id pname))
      (define init-stx
        (case pmode
          [(owned) #`(br:copy-if-plain (br:read-val #,raw-id))]
          [(ref)   raw-id]
          [(mut)   raw-id]
          [else    raw-id]))
      (values (cons #`[#,lid #,init-stx] clauses)
              (lex-bind env pname lid
                        #:mut? (and (eq? pmode 'mut) (not (t-slice? pty)))
                        #:ty pty)
              (cons lid lids))))
  (define ordered-clauses (reverse bind-clauses))
  (define ordered-lids (reverse local-pids))

  ;; Check for unmoved owned resource parameters that Pass 2 did not attach k-drops to
  (define dropped-set (collect-dropped-vars body))
  (define drop-target-structs (if fn-name (hash-ref (emit-ctx-local-drop-fns ectx) fn-name '()) '()))
  (define auto-drop-ids
    (reverse
     (for/list ([p (in-list params)]
                [lid (in-list ordered-lids)]
                #:when (and (eq? (k-param-mode p) 'owned)
                            (ty-maybe-resource? (k-param-type p))
                            (not (and (t-struct? (k-param-type p))
                                      (memq (k-ref-name (t-struct-ref (k-param-type p)))
                                            drop-target-structs)))
                            (not (hash-has-key? dropped-set (k-param-name p)))
                            (not (var-possibly-moved? (k-param-name p) body))))
       lid)))

  (define body-stx (emit-expr body lenv ectx))
  (define ret-stx
    (if (and ret-type (ty-has-borrow? ret-type))
        body-stx
        #`(br:copy-if-plain (br:read-val #,body-stx))))
  (define wrapped-body
    (let ([core
           (if (null? auto-drop-ids)
               ret-stx
               (let ([drop-exprs
                      (for/list ([id (in-list auto-drop-ids)])
                        #`(br:drop-local! #,id))])
                 #`(br:with-cleanup (lambda () #,@drop-exprs)
                                    (lambda () #,ret-stx))))])
      #`(br:with-return (lambda () #,core))))
  (values raw-pids
          (if (null? ordered-clauses)
              wrapped-body
              #`(let (#,@ordered-clauses) #,wrapped-body))))

(define (emit-fn-decl f ectx)
  (define fname (d-fn-name f))
  (define fid (top-id ectx fname))
  (define-values (raw-pids body-stx)
    (emit-fn-body (d-fn-params f) (d-fn-body f) ectx #:fn-name fname #:ret-type (d-fn-ret-type f)))
  (opaque-define fid raw-pids
                 #`(begin (br:note-reach! #,(reach-key ectx fname))
                          #,body-stx)))

(define (emit-export-c-decl ec ectx)
  (define ename (d-export-c-name ec))
  (define eid (top-id ectx ename))
  (define-values (raw-pids body-stx)
    (emit-fn-body (d-export-c-params ec) (d-export-c-body ec) ectx #:fn-name ename))
  (opaque-define eid raw-pids
                 #`(begin (br:note-reach! #,(reach-key ectx ename))
                          #,body-stx)))

;; Defines a function whose body other modules' compiled code never copies.
;; Racket CS inlines small procedures across modules; the `let` keeps this
;; definition from being recorded as inlinable, so a module that requires
;; this one compiles the same way whatever the body is. That is what lets
;; dependents skip recompiling after a body-only edit (bedrock/interface.rkt).
;; Calls still go straight to the procedure, and its name is unchanged.
(define (opaque-define id params body)
  #`(define #,id
      (let ()
        (lambda (#,@params)
          #,body))))

;; Literal key recorded on entry to a model function: '("<module path>" . name).
;; The module path is the artifact's mod-path, so the test runner can find the
;; function's checked body in that module's artifact.
(define (reach-key ectx name)
  (define mp (emit-ctx-mod-path ectx))
  (quote-datum (cons (if (path? mp) (path->string mp) (format "~a" mp)) name)))

(define (emit-tests-submodule tests ectx)
  (define entries
    (for/list ([t (in-list tests)])
      (define tname (d-test-name t))
      (define tbody (d-test-body t))
      (define is-bool? (t-bool? (expr-ty tbody)))
      (define-values (_pids body-stx)
        (emit-fn-body '() tbody ectx #:fn-name tname))
      (define run-stx
        (if is-bool?
            #`(if #,body-stx #t #f)
            #`(begin #,body-stx #t)))
      #`(cons #,(quote-datum tname) (lambda () #,run-stx))))
  #`(module* bedrock-tests #f
      (provide bedrock-tests)
      (define bedrock-tests (list #,@entries))))

(define (emit-actor-decl a ectx)
  (define aname (d-actor-name a))
  (define aid (top-id ectx aname))
  (define fields (d-actor-fields a))
  (define fnames (map k-field-name fields))
  (define handler-pairs
    (append-map
     (lambda (h)
       (define msg-name (d-actor-on-msg-name h))
       (define params (d-actor-on-params h))
       (define param-names (map k-param-name params))
       (define self-id (fresh-id 'self))
       (define raw-pids (map (lambda (p) (fresh-id (k-param-name p))) params))

       ;; Bind `self` (unless shadowed) and each actor field as a Mut view cell (unless shadowed)
       (define lenv0
         (if (memq 'self param-names)
             empty-lex-env
             (lex-bind empty-lex-env 'self self-id #:mut? #f #:ty (t-actor (k-ref (emit-ctx-mod-path ectx) aname)))))

       (define-values (field-clauses lenv1)
         (for/fold ([clauses '()] [env lenv0])
                   ([fld (in-list fields)])
           (define fn (k-field-name fld))
           (if (memq fn param-names)
               (values clauses env)
               (let ([fid (fresh-id fn)])
                 (values (cons #`[#,fid (br:field-view-mut #,self-id #,(quote-datum fn))] clauses)
                         (lex-bind env fn fid #:mut? #t #:ty (k-field-type fld)))))))

       (define-values (param-clauses lenv2)
         (for/fold ([clauses (reverse field-clauses)] [env lenv1])
                   ([p (in-list params)]
                    [raw-id (in-list raw-pids)])
           (define pname (k-param-name p))
           (define pmode (k-param-mode p))
           (define pty (k-param-type p))
           (define lid (fresh-id pname))
           (define init-stx
             (case pmode
               [(owned) #`(br:copy-if-plain (br:read-val #,raw-id))]
               [else    raw-id]))
           (values (append clauses (list #`[#,lid #,init-stx]))
                   (lex-bind env pname lid
                             #:mut? (and (eq? pmode 'mut) (not (t-slice? pty)))
                             #:ty pty))))

       (define body-stx (emit-expr (d-actor-on-body h) lenv2 ectx))
       (define ret-stx #`(br:with-return (lambda () (br:copy-if-plain (br:read-val #,body-stx)))))
       (define h-stx
         #`(lambda (#,self-id #,@raw-pids)
             #,(if (null? param-clauses)
                   ret-stx
                   #`(let (#,@param-clauses) #,ret-stx))))
       (list (quote-datum msg-name) h-stx))
     (d-actor-handlers a)))
  #`(define #,aid
      (br:actor-desc #,(quote-datum aname)
                     #,(quote-datum fnames)
                     (hasheq #,@handler-pairs))))

;; ============================================================================
;; Expression Emission
;; ============================================================================

;; Helper: prepare an argument expression given expected mode ('owned | 'ref | 'mut | 'unknown)
(define (emit-arg arg mode lenv ectx)
  (define arg-ty (expr-ty arg))
  (case mode
    [(owned)
     (if (and arg-ty (ty-has-borrow? arg-ty))
         (emit-expr arg lenv ectx)
         #`(br:copy-if-plain (br:read-val #,(emit-expr arg lenv ectx))))]
    [(ref)
     (if (t-slice? arg-ty)
         (emit-expr arg lenv ectx)
         #`(br:read-val #,(emit-expr arg lenv ectx)))]
    [(mut)
     (cond
       [(t-slice? arg-ty) (emit-expr arg lenv ectx)]
       [(e-var? arg)
        (define nm (e-var-name arg))
        (define vid (hash-ref (lex-env-vars lenv) nm #f))
        (cond
          [(not vid) (emit-expr arg lenv ectx)]
          [(hash-has-key? (lex-env-mut-vars lenv) nm) vid]
          [else
           (define v-id (fresh-id 'v))
           #`(br:mut (lambda () #,vid)
                     (lambda (#,v-id) (set! #,vid #,v-id)))])]
       [(e-field? arg)
        #`(br:field-view-mut #,(emit-expr (e-field-target arg) lenv ectx)
                             #,(quote-datum (e-field-field-name arg)))]
       [(and (e-prim? arg) (eq? (e-prim-op arg) 'box-deref))
        #`(br:box-deref #,(emit-expr (car (e-prim-args arg)) lenv ectx) #t)]
       [(and (e-prim? arg) (eq? (e-prim-op arg) 'in-deref))
        #`(br:in-deref #,(emit-expr (car (e-prim-args arg)) lenv ectx) #t)]
       [else (emit-expr arg lenv ectx)])]
    [else
     ;; Cross-module or unknown param modes: wrap local mutable non-slice/non-fn vars
     ;; and field/deref places in br:mut so Mut params mutate in-place while Ref/Owned unwrap transparently!
     (cond
       [(and (e-var? arg)
             (not (t-slice? arg-ty))
             (not (t-fn? arg-ty))
             (hash-has-key? (lex-env-vars lenv) (e-var-name arg))
             (not (hash-has-key? (lex-env-mut-vars lenv) (e-var-name arg))))
        (define vid (hash-ref (lex-env-vars lenv) (e-var-name arg)))
        (define v-id (fresh-id 'v))
        #`(br:mut (lambda () #,vid)
                  (lambda (#,v-id) (set! #,vid #,v-id)))]
       [(and (e-field? arg)
             (not (t-slice? arg-ty))
             (not (t-fn? arg-ty)))
        #`(br:field-view-mut #,(emit-expr (e-field-target arg) lenv ectx)
                             #,(quote-datum (e-field-field-name arg)))]
       [(and (e-prim? arg)
             (eq? (e-prim-op arg) 'box-deref)
             (not (t-slice? arg-ty))
             (not (t-fn? arg-ty)))
        #`(br:box-deref #,(emit-expr (car (e-prim-args arg)) lenv ectx) #t)]
       [(and (e-prim? arg)
             (eq? (e-prim-op arg) 'in-deref)
             (not (t-slice? arg-ty))
             (not (t-fn? arg-ty)))
        #`(br:in-deref #,(emit-expr (car (e-prim-args arg)) lenv ectx) #t)]
       [else (emit-expr arg lenv ectx)])]))

;; Helper: extract (values width signed?) from a t-int type (with fallback)
(define (extract-int-info ty [fallback-ty #f])
  (cond
    [(t-int? ty) (values (t-int-width ty) (t-int-signed? ty))]
    [(t-int? fallback-ty) (values (t-int-width fallback-ty) (t-int-signed? fallback-ty))]
    [else (values 64 #f)]))

(define (scalar-type->symbol ty)
  (cond
    [(t-int? ty)
     (string->symbol (format "~a~a" (if (t-int-signed? ty) "i" "u") (t-int-width ty)))]
    [(t-f64? ty) 'f64]
    [(t-bool? ty) 'bool]
    [(symbol? ty) ty]
    [else (error 'emit-model "unsupported scalar type for byte load/store: ~v" ty)]))

(define (model-int-literal val ty)
  (if (t-int? ty)
      (let* ([w (t-int-width ty)]
             [u (bitwise-bit-field val 0 w)])
        (if (and (t-int-signed? ty) (bitwise-bit-set? u (sub1 w)))
            (- u (arithmetic-shift 1 w))
            u))
      val))

(define (emit-expr e lenv ectx)
  (define ety (expr-ty e))
  (cond
    [(and (t-mut? ety)
          (or (e-var? e)
              (e-field? e)
              (and (e-prim? e) (memq (e-prim-op e) '(box-deref in-deref)))))
     (emit-arg (match e
                 [(e-var n r _ l) (e-var n r (t-mut-elem ety) l)]
                 [(e-field t fn _ l) (e-field t fn (t-mut-elem ety) l)]
                 [(e-prim op ta as _ l) (e-prim op ta as (t-mut-elem ety) l)])
               'mut lenv ectx)]
    [(and (t-ref? ety)
          (or (e-var? e)
              (e-field? e)
              (e-static-ref? e)
              (and (e-prim? e) (memq (e-prim-op e) '(box-deref shared-deref in-deref)))))
     (emit-arg (match e
                 [(e-var n r _ l) (e-var n r (t-ref-elem ety) l)]
                 [(e-field t fn _ l) (e-field t fn (t-ref-elem ety) l)]
                 [(e-static-ref gr _ l) (e-static-ref gr (t-ref-elem ety) l)]
                 [(e-prim op ta as _ l) (e-prim op ta as (t-ref-elem ety) l)])
               'ref lenv ectx)]
    [else
     (emit-expr-core e lenv ectx)]))

(define (emit-expr-core e lenv ectx)
  (match e
    [(e-var name ref _ _)
     (cond
       [(hash-ref (lex-env-vars lenv) name #f) => values]
       [(and ref (not (local-ref? ref ectx)))
        #`(br:get-imported #,(quote-datum (k-ref-mod-path ref))
                           #,(quote-datum (k-ref-name ref)))]
       [else
        (top-id ectx (if ref (k-ref-name ref) name))])]

    [(e-int val ty _) (quote-datum (model-int-literal val ty))]

    [(e-float val _ _)
     (quote-datum (real->double-flonum val))]

    [(e-bool val _ _)
     (quote-datum (and val #t))]

    [(e-unit _ _)
     #'(void)]

    [(e-static-ref gref _ _)
     (if (local-ref? gref ectx)
         (top-id ectx (k-ref-name gref))
         #`(br:get-imported #,(quote-datum (k-ref-mod-path gref))
                            #,(quote-datum (k-ref-name gref))))]

    [(e-tls-get gref _ _)
     (define cell-stx
       (if (local-ref? gref ectx)
           (top-id ectx (k-ref-name gref))
           #`(br:get-imported #,(quote-datum (k-ref-mod-path gref))
                              #,(quote-datum (k-ref-name gref)))))
     #`(br:copy-if-plain (thread-cell-ref #,cell-stx))]

    [(e-tls-set gref val _ _)
     (define cell-stx
       (if (local-ref? gref ectx)
           (top-id ectx (k-ref-name gref))
           #`(br:get-imported #,(quote-datum (k-ref-mod-path gref))
                              #,(quote-datum (k-ref-name gref)))))
     #`(thread-cell-set! #,cell-stx (br:copy-if-plain (br:read-val #,(emit-expr val lenv ectx))))]

    [(e-cfn-ref cref _ _)
     (if (local-ref? cref ectx)
         (top-id ectx (k-ref-name cref))
         #`(lambda args
             (apply br:call-imported
                    #,(quote-datum (k-ref-mod-path cref))
                    #,(quote-datum (k-ref-name cref))
                    args)))]

    ;; A typed literal table with one read cannot escape or be mutated.
    ;; As in Core IR, share its storage across calls. Keep the normal model
    ;; bounds check, including when the index comes from a mutable variable.
    [(e-let (list (list nm _ (e-array-make xs _ _))) seq?
            (e-array-ref (e-var target _ _ _) idx _ _) _ _ _)
     #:when (and (not (eq? seq? 'var))
                 (eq? target nm) (or (e-int? idx) (e-var? idx))
                 (andmap (lambda (x) (or (e-int? x) (e-float? x) (e-bool? x))) xs))
     (define data
       (for/vector ([x (in-list xs)])
         (match x
           [(e-int val ty _) (model-int-literal val ty)]
           [(e-float val _ _) (real->double-flonum val)]
           [(e-bool val _ _) (and val #t)])))
     #`(br:array-ref (br:array #,(quote-datum data) #f #f) #,(emit-expr idx lenv ectx))]

    [(e-let bindings sequential? body drops _ _)
     (emit-let bindings sequential? body drops lenv ectx)]

    [(e-if c t f _ _)
     #`(if (br:read-val #,(emit-expr c lenv ectx))
           #,(emit-expr t lenv ectx)
           #,(emit-expr f lenv ectx))]

    [(e-begin exprs _ _)
     (cond
       [(null? exprs) #'(void)]
       [(null? (cdr exprs)) (emit-expr (car exprs) lenv ectx)]
       [else #`(begin #,@(map (lambda (x) (emit-expr x lenv ectx)) exprs))])]

    [(e-call callee _ _ args _ _)
     (emit-call callee args lenv ectx)]

    [(e-dispatch tref idx args _ _ _)
     (define idx-stx (emit-expr idx lenv ectx))
     (define modes
       (if (local-ref? tref ectx)
           (or (hash-ref (emit-ctx-local-fn-modes ectx) (k-ref-name tref) #f)
               (make-list (length args) 'unknown))
           (make-list (length args) 'unknown)))
     (define arg-stxs
       (for/list ([a (in-list args)]
                  [m (in-list modes)])
         (emit-arg a m lenv ectx)))
     (define tbl-stx
       (if (local-ref? tref ectx)
           (top-id ectx (k-ref-name tref))
           #`(br:get-imported #,(quote-datum (k-ref-mod-path tref))
                              #,(quote-datum (k-ref-name tref)))))
     (define idx-id (fresh-id 'didx))
     #`(let ([#,idx-id #,idx-stx])
         ((vector-ref #,tbl-stx #,idx-id) #,@arg-stxs))]

    [(e-prim op type-arg args ty _)
     (emit-prim op type-arg args ty lenv ectx)]

    [(e-lambda params body _ _ _)
     (emit-lambda params body lenv ectx)]

    [(e-struct-make sref _ field-exprs _ _)
     (define arg-stxs (map (lambda (a) (emit-arg a 'owned lenv ectx)) field-exprs))
     (if (local-ref? sref ectx)
         #`(#,(top-id ectx (k-ref-name sref)) #,@arg-stxs)
         #`(br:call-imported #,(quote-datum (k-ref-mod-path sref))
                             #,(quote-datum (k-ref-name sref))
                             #,@arg-stxs))]

    [(e-destruct-struct _ _ fields field-types target body drops _ _)
     (define s-id (fresh-id 'dstruct))
     (define vals-id (fresh-id 'dvals))
     (define-values (bind-clauses body-env)
       (for/fold ([clauses '()] [env lenv])
                 ([f (in-list fields)]
                  [i (in-naturals)])
         (define fty (if (< i (length field-types)) (list-ref field-types i) #f))
         (define fid (fresh-id f))
         (values (cons #`[#,fid (br:copy-if-plain (vector-ref #,vals-id #,(quote-datum i)))] clauses)
                 (lex-bind env f fid #:mut? #f #:ty fty))))
     (define body-stx (emit-expr body body-env ectx))
     (define wrapped-body
       (if (null? drops)
           body-stx
           (let ([drop-exprs
                  (for/list ([d (in-list drops)])
                    (define nm (k-drop-var-name d))
                    (define vid (or (hash-ref (lex-env-vars body-env) nm #f)
                                    (top-id ectx nm)))
                    #`(br:drop-local! #,vid))])
             #`(br:with-cleanup (lambda () #,@drop-exprs)
                                (lambda () #,body-stx)))))
     #`(let* ([#,s-id (br:read-val #,(emit-expr target lenv ectx))]
              [#,vals-id (br:struct-values #,s-id)]
              #,@(reverse bind-clauses))
         #,wrapped-body)]

    [(e-cunion-make sref _ fname val-expr _ _)
     (define v-stx (emit-arg val-expr 'owned lenv ectx))
     (if (local-ref? sref ectx)
         #`(#,(top-id ectx (k-ref-name sref)) #,(quote-datum fname) #,v-stx)
         #`(br:call-imported #,(quote-datum (k-ref-mod-path sref))
                             #,(quote-datum (k-ref-name sref))
                             #,(quote-datum fname)
                             #,v-stx))]

    [(e-field target field-name _ _)
     #`(br:field-ref #,(emit-expr target lenv ectx) #,(quote-datum field-name))]

    [(e-set-field target field-name val return-old? _ _)
     #`(br:field-set! #,(emit-expr target lenv ectx)
                      #,(quote-datum field-name)
                      #,(emit-expr val lenv ectx)
                      #,return-old?)]

    [(e-array-make elem-exprs _ _)
     #`(br:make-array (list #,@(map (lambda (x) (emit-expr x lenv ectx)) elem-exprs)))]

    [(e-array-repeat val count _ _)
     (define cnt-stx
       (if (exact-nonnegative-integer? count)
           (quote-datum count)
           (emit-expr count lenv ectx)))
     #`(br:array-repeat #,(emit-expr val lenv ectx) #,cnt-stx)]

    [(e-array-ref target idx _ _)
     #`(br:array-ref #,(emit-expr target lenv ectx) #,(emit-expr idx lenv ectx))]

    [(e-array-set target idx val _ _)
     #`(br:array-set! #,(emit-expr target lenv ectx)
                      #,(emit-expr idx lenv ectx)
                      #,(emit-expr val lenv ectx))]

    [(e-slice-ref target idx _ _)
     #`(br:slice-ref #,(emit-expr target lenv ectx) #,(emit-expr idx lenv ectx))]

    [(e-slice-set target idx val _ _)
     #`(br:slice-set! #,(emit-expr target lenv ectx)
                      #,(emit-expr idx lenv ectx)
                      #,(emit-expr val lenv ectx))]

    [(e-union-make uref _ tag field-exprs _ _)
     (define has-borrow?
       (for/or ([a (in-list field-exprs)])
         (ty-has-borrow? (expr-ty a))))
     (define arg-stxs
       (map (lambda (a)
              (if (ty-has-borrow? (expr-ty a))
                  (emit-expr a lenv ectx)
                  (emit-arg a 'owned lenv ectx)))
            field-exprs))
     (cond
       [has-borrow?
        (define fnames
          (for/list ([i (in-range (length field-exprs))])
            (string->symbol (format "f~a" i))))
        #`(br:union #,(quote-datum (k-ref-name uref))
                    #,(quote-datum tag)
                    #,(quote-datum fnames)
                    (vector #,@arg-stxs)
                    #f
                    #f)]
       [(local-ref? uref ectx)
        #`(#,(top-id ectx tag) #,@arg-stxs)]
       [else
        #`(br:call-imported #,(quote-datum (k-ref-mod-path uref))
                            #,(quote-datum tag)
                            #,@arg-stxs)])]

    [(e-match target target-mode arms _ _)
     (emit-match target target-mode arms lenv ectx)]

    [(e-switch target arms default _ _)
     (emit-switch target arms default lenv ectx)]

    [(e-let-view mut? names view body _ _)
     (emit-let-view mut? names view body lenv ectx)]

    [(e-let-view-call callee _ args names var-modes var-types body drops _ _)
     (emit-let-view-call callee args names var-modes var-types body drops lenv ectx)]

    [(e-for-index var bound body _ _)
     (define n-id (fresh-id 'bound))
     (define loop-id (fresh-id 'for-loop))
     (define i-id (fresh-id var))
     (define body-env (lex-bind lenv var i-id #:mut? #f #:ty (or (expr-ty bound) ty-u64)))
     #`(let ([#,n-id (br:read-val #,(emit-expr bound lenv ectx))])
         (let #,loop-id ([#,i-id 0])
           (if (< #,i-id #,n-id)
               (begin
                 #,(emit-expr body body-env ectx)
                 (#,loop-id (+ #,i-id 1)))
               (void))))]

    [(e-return expr _ _)
     #`(br:do-return #,(emit-expr expr lenv ectx))]

    [(e-break label expr _ _)
     (define tok-id (lex-find-loop-tok lenv label))
     (unless tok-id
       (error 'emit-model "break outside of loop (label: ~v)" label))
     #`(br:do-break #,tok-id #,(emit-expr expr lenv ectx))]

    [(e-loop label bindings _ body _ _)
     (define tok-id (fresh-id (or label 'loop-tok)))
     (define-values (init-clauses loop-params loop-modes inner-env)
       (for/fold ([iclauses '()] [lparams '()] [lmodes '()] [env lenv])
                 ([b (in-list bindings)])
         (define bname (car b))
         (define bty (or (cadr b) (expr-ty (caddr b))))
         (define init-e (caddr b))
         (define bmode (if (= (length b) 4) (cadddr b) 'owned))
         (define tmp-id (fresh-id (string->symbol (format "~a-init" bname))))
         (define lid (fresh-id bname))
         (define init-stx
           (case bmode
             [(ref) (emit-arg init-e 'ref lenv ectx)]
             [(mut) (emit-arg init-e 'mut lenv ectx)]
             [else  #`(br:copy-if-plain (br:read-val #,(emit-expr init-e lenv ectx)))]))
         (values (cons #`[#,tmp-id #,init-stx] iclauses)
                 (cons lid lparams)
                 (cons bmode lmodes)
                 (lex-bind env bname lid #:mut? (eq? bmode 'mut) #:ty bty))))
     (define body-env (lex-push-loop inner-env label tok-id (reverse loop-modes)))
     (define init-ids (map (lambda (c) (car (syntax->list c))) (reverse init-clauses)))
     #`(let* (#,@(reverse init-clauses))
         (br:run-loop (list #,@init-ids)
                      (lambda (#,tok-id #,@(reverse loop-params))
                        #,(emit-expr body body-env ectx))))]

    [(e-recur label args _ _)
     (define tok-id (lex-find-loop-tok lenv label))
     (unless tok-id
       (error 'emit-model "recur/continue outside of loop (label: ~v)" label))
     (define bmodes (lex-find-loop-modes lenv label))
     (define arg-stxs
       (for/list ([a (in-list args)]
                  [idx (in-naturals)])
         (define m (if (< idx (length bmodes)) (list-ref bmodes idx) 'owned))
         (case m
           [(ref) (emit-arg a 'ref lenv ectx)]
           [(mut) (emit-arg a 'mut lenv ectx)]
           [else  (emit-expr a lenv ectx)])))
     #`(br:do-continue #,tok-id (list #,@arg-stxs))]

    [(e-perform eff-ref args ty _)
     (emit-perform eff-ref args ty lenv ectx)]

    [(e-handle body clauses _ _)
     (emit-handle body clauses lenv ectx)]

    [(e-defer cleanup body _ _)
     #`(br:with-cleanup (lambda () #,(emit-expr cleanup lenv ectx))
                        (lambda () #,(emit-expr body lenv ectx)))]

    [(e-assert pred _ _)
     (if (ip-runtime-evaluable? pred lenv)
         #`(unless #,(emit-ip pred lenv)
             (br:trap 'assertion-failed
                      #,(quote-datum (format "bedrock assertion failed: ~v" pred))))
         #'(void))]

    [(e-unsafe body _ _)
     (emit-expr body lenv ectx)]

    [(e-with-arena region-var body _ _)
     (define aid (fresh-id region-var))
     (define body-env (lex-bind lenv region-var aid #:mut? #f #:ty (t-arena region-var)))
     #`(br:with-arena #,(quote-datum region-var)
                      (lambda (#,aid)
                        #,(emit-expr body body-env ectx)))]

    [(e-with-epoch body _ _)
     #`(br:with-epoch (lambda () #,(emit-expr body lenv ectx)))]

    [(e-actor-spawn actor-ref init-exprs _ _)
     (define desc-stx
       (if (local-ref? actor-ref ectx)
           (top-id ectx (k-ref-name actor-ref))
           #`(br:get-imported #,(quote-datum (k-ref-mod-path actor-ref))
                              #,(quote-datum (k-ref-name actor-ref)))))
     (define init-stxs (map (lambda (x) (emit-arg x 'owned lenv ectx)) init-exprs))
     #`(br:actor-spawn! #,desc-stx (vector #,@init-stxs))]

    [(e-actor-send actor-expr msg-name args _ _)
     (define arg-stxs (map (lambda (x) (emit-arg x 'owned lenv ectx)) args))
     #`(br:actor-send! (br:read-val #,(emit-expr actor-expr lenv ectx))
                       #,(quote-datum msg-name)
                       #,@arg-stxs)]

    [(e-actor-ask actor-expr msg-name args _ _)
     (define arg-stxs (map (lambda (x) (emit-arg x 'owned lenv ectx)) args))
     #`(br:actor-ask! (br:read-val #,(emit-expr actor-expr lenv ectx))
                      #,(quote-datum msg-name)
                      #,@arg-stxs)]

    [(e-actor-ask-or actor-expr msg-name args timeout-expr fallback-expr _ _)
     (define arg-stxs (map (lambda (x) (emit-arg x 'owned lenv ectx)) args))
     (define fb-stx (emit-expr fallback-expr lenv ectx))
     (define call-stx
       #`(br:actor-ask-or! (br:read-val #,(emit-expr actor-expr lenv ectx))
                           #,(quote-datum msg-name)
                           (lambda () #,fb-stx)
                           #,@arg-stxs))
     (if timeout-expr
         #`(begin (void (br:read-val #,(emit-expr timeout-expr lenv ectx))) #,call-stx)
         call-stx)]

    [_ (error 'emit-model "unsupported kernel expression: ~v" e)]))

;; ============================================================================
;; Let with Reverse-Order Drops on Normal & Abort Exit
;; ============================================================================

(define (emit-let bindings sequential? body drops lenv ectx)
  ;; Count drop occurrences for variables bound by this let.
  ;; Remaining drops (not bound by this let) run around body in the exact order listed in drops.
  (define bound-names (map car bindings))
  (define own-drop-counts (make-hasheq))
  (define extra-drops
    (for/list ([d (in-list drops)]
               #:unless (and (memq (k-drop-var-name d) bound-names)
                             (begin
                               (hash-set! own-drop-counts
                                          (k-drop-var-name d)
                                          (+ 1 (hash-ref own-drop-counts (k-drop-var-name d) 0)))
                               #t)))
      d))

  (define (wrap-extra-drops body-stx body-env)
    (if (null? extra-drops)
        body-stx
        (let ([drop-calls
               (for/list ([d (in-list extra-drops)])
                 (define nm (k-drop-var-name d))
                 (define vid (or (hash-ref (lex-env-vars body-env) nm #f)
                                 (top-id ectx nm)))
                 #`(br:drop-local! #,vid))])
          #`(br:with-cleanup (lambda () #,@drop-calls)
                             (lambda () #,body-stx)))))

  (define is-var? (eq? sequential? 'var))
  (cond
    [sequential?
     ;; Sequential let* / var: bind one-by-one; each dropped binding installs its own cleanup
     ;; immediately after initialization so partial-init aborts clean up already-initialized vars!
     (define (build bs cur-env counts)
       (cond
         [(null? bs)
          (wrap-extra-drops (emit-expr body cur-env ectx) cur-env)]
         [else
          (define b (car bs))
          (define bname (car b))
          (define bty (or (cadr b) (expr-ty (caddr b))))
          (define init-e (caddr b))
          (define bid (fresh-id bname))
          (define init-stx
            (cond
              [is-var? #`(br:make-mut #,(emit-expr init-e cur-env ectx))]
              [(ty-has-borrow? bty) (emit-expr init-e cur-env ectx)]
              [else #`(br:copy-if-plain (br:read-val #,(emit-expr init-e cur-env ectx)))]))
          (define bind-mut?
            (cond
              [is-var? #t]
              [(t-mut? bty) (not (t-slice? (t-mut-elem bty)))]
              [else #f]))
          (define bind-ty
            (cond
              [(t-mut? bty) (t-mut-elem bty)]
              [(t-ref? bty) (t-ref-elem bty)]
              [else bty]))
          (define next-env (lex-bind cur-env bname bid #:mut? bind-mut? #:ty bind-ty))
          ;; If shadowing occurs within same let*, attach drop to the last occurrence
          ;; or decrement count if multiple drops exist for the same name.
          (define rem-same (count (lambda (x) (eq? (car x) bname)) (cdr bs)))
          (define cnt (hash-ref counts bname 0))
          (define drop-this? (> cnt rem-same))
          (define next-counts (if drop-this? (hash-set counts bname (- cnt 1)) counts))
          (define inner (build (cdr bs) next-env next-counts))
          (if drop-this?
              #`(let ([#,bid #,init-stx])
                  (br:with-cleanup (lambda () (br:drop-local! #,bid))
                                   (lambda () #,inner)))
              #`(let ([#,bid #,init-stx])
                  #,inner))]))
     (build bindings lenv (for/hasheq ([(k v) (in-hash own-drop-counts)]) (values k v)))]
    [else
     ;; Parallel let: all inits evaluate in OUTER lenv; bind temp ids sequentially so
     ;; if a later init aborts, earlier resource inits still get dropped!
     (define (build bs outer-env acc-binds counts)
       (cond
         [(null? bs)
          (define body-env
            (for/fold ([env outer-env]) ([ab (in-list (reverse acc-binds))])
              (define bty (caddr ab))
              (define bmut? (and (t-mut? bty) (not (t-slice? (t-mut-elem bty)))))
              (define inner-ty
                (cond
                  [(t-mut? bty) (t-mut-elem bty)]
                  [(t-ref? bty) (t-ref-elem bty)]
                  [else bty]))
              (lex-bind env (car ab) (cadr ab) #:mut? bmut? #:ty inner-ty)))
          (wrap-extra-drops (emit-expr body body-env ectx) body-env)]
         [else
          (define b (car bs))
          (define bname (car b))
          (define bty (or (cadr b) (expr-ty (caddr b))))
          (define init-e (caddr b))
          (define tid (fresh-id bname))
          (define init-stx
            (if (ty-has-borrow? bty)
                (emit-expr init-e outer-env ectx)
                #`(br:copy-if-plain (br:read-val #,(emit-expr init-e outer-env ectx)))))
          (define cnt (hash-ref counts bname 0))
          (define drop-this? (> cnt 0))
          (define next-counts (if drop-this? (hash-set counts bname (- cnt 1)) counts))
          (define inner (build (cdr bs) outer-env (cons (list bname tid bty) acc-binds) next-counts))
          (if drop-this?
              #`(let ([#,tid #,init-stx])
                  (br:with-cleanup (lambda () (br:drop-local! #,tid))
                                   (lambda () #,inner)))
              #`(let ([#,tid #,init-stx])
                  #,inner))]))
     (build bindings lenv '() (for/hasheq ([(k v) (in-hash own-drop-counts)]) (values k v)))]))

;; ============================================================================
;; Function Calls & Closures
;; ============================================================================

(define (emit-call callee args lenv ectx)
  (cond
    [(symbol? callee)
     ;; Local Fn closure (or fallback local top-level symbol)
     (define cid (or (hash-ref (lex-env-vars lenv) callee #f)
                     (top-id ectx callee)))
     (define cty (hash-ref (lex-env-var-tys lenv) callee #f))
     (define modes
       (cond
         [(t-fn? cty) (map k-param-mode (t-fn-params cty))]
         [(hash-ref (emit-ctx-local-fn-modes ectx) callee #f) => values]
         [else (make-list (length args) 'unknown)]))
     (define arg-stxs
       (for/list ([a (in-list args)]
                  [m (in-list modes)])
         (emit-arg a m lenv ectx)))
     #`((br:read-val #,cid) #,@arg-stxs)]

    [(k-ref? callee)
     (cond
       [(local-ref? callee ectx)
        (define nm (k-ref-name callee))
        (define modes
          (or (hash-ref (emit-ctx-local-fn-modes ectx) nm #f)
              (make-list (length args) 'unknown)))
        (define arg-stxs
          (for/list ([a (in-list args)]
                     [m (in-list modes)])
            (emit-arg a m lenv ectx)))
        #`(#,(top-id ectx nm) #,@arg-stxs)]
       [else
        (define arg-stxs
          (for/list ([a (in-list args)])
            (emit-arg a 'unknown lenv ectx)))
        #`(br:call-imported #,(quote-datum (k-ref-mod-path callee))
                            #,(quote-datum (k-ref-name callee))
                            #,@arg-stxs)])]

    [else
     (error 'emit-model "unsupported call callee: ~v" callee)]))

(define (emit-lambda params body lenv ectx)
  (define raw-pids (map (lambda (p) (fresh-id (k-param-name p))) params))
  (define-values (bind-clauses body-env)
    (for/fold ([clauses '()] [env lenv])
              ([p (in-list params)]
               [raw-id (in-list raw-pids)])
      (define pname (k-param-name p))
      (define pmode (k-param-mode p))
      (define pty (k-param-type p))
      (define lid (fresh-id pname))
      (define init-stx
        (case pmode
          [(owned) #`(br:copy-if-plain (br:read-val #,raw-id))]
          [else    raw-id]))
      (values (cons #`[#,lid #,init-stx] clauses)
              (lex-bind env pname lid
                        #:mut? (and (eq? pmode 'mut) (not (t-slice? pty)))
                        #:ty pty))))
  (define ordered (reverse bind-clauses))
  (define body-stx (emit-expr body (lex-clear-loops body-env) ectx))
  (define ret-stx #`(br:copy-if-plain (br:read-val #,body-stx)))
  #`(br:make-closure
     (lambda (#,@raw-pids)
       #,(if (null? ordered)
             ret-stx
             #`(let (#,@ordered) #,ret-stx)))))

;; ============================================================================
;; Primitive Operations
;; ============================================================================

(define (emit-prim op type-arg args ty lenv ectx)
  (define (ea i) (emit-expr (list-ref args i) lenv ectx))
  (define (arg-ty i) (if (< i (length args)) (expr-ty (list-ref args i)) #f))
  ;; The model represents offsets as element indices. Use byte offsets
  ;; when exposing addresses for known-width scalar elements.
  (define (ptr-stride t)
    (define e (t-ptr-elem t))
    (cond [(t-int? e) (quotient (t-int-width e) 8)]
          [(or (t-ptr? e) (t-f64? e)) 8]
          [else 1]))

  (case op
    ;; --- Integer Arithmetic ---
    [(+ - * +! -! *! / rem)
     (define-values (w s?) (extract-int-info ty (arg-ty 0)))
     (define fn-stx
       (case op
         [(+)   #'br:int-add]
         [(-)   #'br:int-sub]
         [(*)   #'br:int-mul]
         [(+!)  #'br:int-add!]
         [(-!)  #'br:int-sub!]
         [(*!)  #'br:int-mul!]
         [(/)   #'br:int-div]
         [(rem) #'br:int-rem]))
     #`(#,fn-stx #,(ea 0) #,(ea 1) #,(quote-datum w) #,(quote-datum s?))]

    [(neg)
     (define-values (w s?) (extract-int-info ty (arg-ty 0)))
     #`(br:int-neg #,(ea 0) #,(quote-datum w) #,(quote-datum s?))]

    ;; --- Bitwise & Shifts ---
    [(bitand bitor bitxor shl shr)
     (define-values (w s?) (extract-int-info (arg-ty 0) ty))
     (define fn-stx
       (case op
         [(bitand) #'br:bitand]
         [(bitor)  #'br:bitor]
         [(bitxor) #'br:bitxor]
         [(shl)    #'br:shl]
         [(shr)    #'br:shr]))
     #`(#,fn-stx #,(ea 0) #,(ea 1) #,(quote-datum w) #,(quote-datum s?))]

    [(bitnot ctz clz popcnt)
     (define-values (w s?) (extract-int-info ty (arg-ty 0)))
     (define fn-stx
       (case op
         [(bitnot) #'br:bitnot]
         [(ctz)    #'br:ctz]
         [(clz)    #'br:clz]
         [(popcnt) #'br:popcnt]))
     #`(#,fn-stx #,(ea 0) #,(quote-datum w) #,(quote-datum s?))]

    [(bswap)
     (define-values (w s?) (extract-int-info ty (arg-ty 0)))
     #`(br:bswap #,(ea 0) #,(quote-datum w) #,(quote-datum s?))]

    [(rotl rotr mul-hi)
     (define-values (w s?) (extract-int-info ty (arg-ty 0)))
     (define fn-stx (case op [(rotl) #'br:rotl] [(rotr) #'br:rotr] [(mul-hi) #'br:mul-hi]))
     #`(#,fn-stx #,(ea 0) #,(ea 1) #,(quote-datum w) #,(quote-datum s?))]

    [(crc32-ieee)
     #`(ieee-crc-update (br:read-val #,(ea 0)) (br:read-val #,(ea 1))
                        #,(quote-datum (t-int-width (arg-ty 1))))]
    [(clmul32)
     #`(carryless-mul32 (br:read-val #,(ea 0)) (br:read-val #,(ea 1)))]
    [(clmul64)
     #`(br:simd-make 'u64 2
                     (vector->list (carryless-mul64 (br:read-val #,(ea 0))
                                                    (br:read-val #,(ea 1)))))]

    [(likely unlikely)
     #`(br:read-val #,(ea 0))]

    [(cpu-has?)
     #`(br:cpu-has? #,@(for/list ([i (in-range (length args))]) (ea i)))]

    [(prefetch prefetch-write)
     #`(br:prefetch #,(ea 0) #,(ea 1))]

    [(slice-copy!)
     #`(br:slice-copy! #,(ea 0) #,(ea 1) #,(ea 2) #,(ea 3) #,(ea 4))]
    [(slice-equal?)
     #`(br:slice-equal? #,(ea 0) #,(ea 1) #,(ea 2) #,(ea 3) #,(ea 4))]
    [(slice-compare)
     #`(br:slice-compare #,(ea 0) #,(ea 1) #,(ea 2) #,(ea 3) #,(ea 4))]
    [(slice-move!)
     #`(br:slice-move! #,(ea 0) #,(ea 1) #,(ea 2) #,(ea 3))]
    [(slice-fill!)
     #`(br:slice-fill! #,(ea 0) #,(ea 1) #,(ea 2) #,(ea 3))]

    ;; --- Portable SIMD ---
    [(simd-splat)
     (define vty (or type-arg ty))
     (define esym (scalar-type->symbol (t-simd-elem vty)))
     (define lanes (t-simd-lanes vty))
     #`(br:simd-splat #,(quote-datum esym) #,(quote-datum lanes) #,(ea 0))]

    [(simd-make)
     (define vty (or type-arg ty))
     (define esym (scalar-type->symbol (t-simd-elem vty)))
     (define lanes (t-simd-lanes vty))
     #`(br:simd-make #,(quote-datum esym) #,(quote-datum lanes)
                     (list #,@(map (lambda (a) (emit-expr a lenv ectx)) args)))]

    [(simd-extract)
     #`(br:simd-extract #,(ea 0) #,(ea 1))]

    [(simd-insert)
     #`(br:simd-insert #,(ea 0) #,(ea 1) #,(ea 2))]

    [(simd-shuffle)
     (define idxs (map e-int-val (cddr args)))
     #`(br:simd-shuffle #,(ea 0) #,(ea 1) #,(quote-datum idxs))]

    [(simd-load)
     (define vty (or type-arg ty))
     (define elem (t-simd-elem vty))
     (define esym (scalar-type->symbol elem))
     (define lanes (t-simd-lanes vty))
     (define bty (arg-ty 0))
     (define byte-slice? (not (equal? (t-slice-elem bty) elem)))
     #`(br:simd-load #,(quote-datum esym) #,(quote-datum lanes) #,(ea 0) #,(ea 1) #,(quote-datum byte-slice?))]

    [(simd-store!)
     (define vty (or type-arg (arg-ty 2)))
     (define elem (t-simd-elem vty))
     (define esym (scalar-type->symbol elem))
     (define lanes (t-simd-lanes vty))
     (define bty (arg-ty 0))
     (define byte-slice? (not (equal? (t-slice-elem bty) elem)))
     #`(br:simd-store! #,(quote-datum esym) #,(quote-datum lanes) #,(ea 0) #,(ea 1) #,(ea 2) #,(quote-datum byte-slice?))]

    [(simd-bitcast)
     (define dst (or type-arg ty))
     (define esym (scalar-type->symbol (t-simd-elem dst)))
     (define lanes (t-simd-lanes dst))
     #`(br:simd-bitcast #,(quote-datum esym) #,(quote-datum lanes) #,(ea 0))]

    [(simd-add simd-sub simd-mul simd-div simd-min simd-max simd-add-sat simd-sub-sat simd-and simd-or simd-xor)
     (define bop
       (case op
         [(simd-add) 'add] [(simd-sub) 'sub] [(simd-mul) 'mul] [(simd-div) 'div]
         [(simd-min) 'min] [(simd-max) 'max]
         [(simd-add-sat) 'add-sat] [(simd-sub-sat) 'sub-sat]
         [(simd-and) 'and] [(simd-or) 'or] [(simd-xor) 'xor]))
     #`(br:simd-binop #,(quote-datum bop) #,(ea 0) #,(ea 1))]

    [(simd-neg simd-not)
     (define uop (if (eq? op 'simd-neg) 'neg 'not))
     #`(br:simd-unop #,(quote-datum uop) #,(ea 0))]

    [(simd-shl simd-shr)
     (define sop (if (eq? op 'simd-shl) 'shl 'shr))
     #`(br:simd-shift #,(quote-datum sop) #,(ea 0) #,(ea 1))]

    [(simd-eq simd-ne simd-lt simd-le simd-gt simd-ge)
     (define cop
       (case op
         [(simd-eq) '=] [(simd-ne) '!=]
         [(simd-lt) '<] [(simd-le) '<=]
         [(simd-gt) '>] [(simd-ge) '>=]))
     #`(br:simd-cmp #,(quote-datum cop) #,(ea 0) #,(ea 1))]

    [(simd-select)
     #`(br:simd-select #,(ea 0) #,(ea 1) #,(ea 2))]

    [(simd-movemask)
     #`(br:simd-movemask #,(ea 0))]

    [(simd-any)
     #`(br:simd-any #,(ea 0))]

    [(simd-all)
     #`(br:simd-all #,(ea 0))]

    [(simd-mask-count)
     #`(br:simd-mask-count #,(ea 0))]

    [(simd-reduce-add)
     #`(br:simd-reduce-add #,(ea 0))]

    ;; --- Comparisons ---
    [(= != < <= > >=)
     (define op-ty (or (arg-ty 0) (arg-ty 1)))
     (cond
       [(t-f64? op-ty)
        (define fn-stx
          (case op
            [(=)  #'br:f64=]
            [(!=) #'br:f64!=]
            [(<)  #'br:f64<]
            [(<=) #'br:f64<=]
            [(>)  #'br:f64>]
            [(>=) #'br:f64>=]))
        #`(#,fn-stx #,(ea 0) #,(ea 1))]
       [(or (t-int? op-ty) (not op-ty))
        (define-values (w s?) (extract-int-info op-ty))
        (define fn-stx
          (case op
            [(=)  #'br:int=]
            [(!=) #'br:int!=]
            [(<)  #'br:int<]
            [(<=) #'br:int<=]
            [(>)  #'br:int>]
            [(>=) #'br:int>=]))
        #`(#,fn-stx #,(ea 0) #,(ea 1) #,(quote-datum w) #,(quote-datum s?))]
       [else
        (case op
          [(=)  #`(br:val= #,(ea 0) #,(ea 1))]
          [(!=) #`(not (br:val= #,(ea 0) #,(ea 1)))]
          [else (error 'emit-model "ordered comparison ~a on non-numeric type ~v" op op-ty)])])]

    ;; --- Short-circuit Boolean ---
    [(and)
     #`(and #,@(map (lambda (a) #`(br:read-val #,(emit-expr a lenv ectx))) args))]
    [(or)
     #`(or #,@(map (lambda (a) #`(br:read-val #,(emit-expr a lenv ectx))) args))]
    [(not)
     #`(not (br:read-val #,(ea 0)))]

    ;; --- IEEE 754 f64 ---
    [(f+) #`(br:f64-add #,(ea 0) #,(ea 1))]
    [(f-) #`(br:f64-sub #,(ea 0) #,(ea 1))]
    [(f*) #`(br:f64-mul #,(ea 0) #,(ea 1))]
    [(f/) #`(br:f64-div #,(ea 0) #,(ea 1))]
    [(fneg) #`(br:f64-neg #,(ea 0))]
    [(f=) #`(br:f64= #,(ea 0) #,(ea 1))]
    [(f!=) #`(br:f64!= #,(ea 0) #,(ea 1))]
    [(f<) #`(br:f64< #,(ea 0) #,(ea 1))]
    [(f<=) #`(br:f64<= #,(ea 0) #,(ea 1))]
    [(f>) #`(br:f64> #,(ea 0) #,(ea 1))]
    [(f>=) #`(br:f64>= #,(ea 0) #,(ea 1))]
    [(f-nan?) #`(br:f64-nan? #,(ea 0))]
    [(i64->f64) #`(br:i64->f64 #,(ea 0))]
    [(u64->f64) #`(br:u64->f64 #,(ea 0))]
    [(f64->i64) #`(br:f64->i64 #,(ea 0))]
    [(f64->u64) #`(br:f64->u64 #,(ea 0))]
    [(f64->bits) #`(br:f64->bits #,(ea 0))]
    [(bits->f64) #`(br:bits->f64 #,(ea 0))]

    ;; --- Integer Casts ---
    [(zext sext)
     (define tgt (or type-arg ty))
     (define-values (to-w to-s?) (extract-int-info tgt))
     (define src (arg-ty 0))
     (define from-w (cond [(t-int? src) (t-int-width src)]
                          [(t-bool? src) 1]
                          [else #f]))
     (define fn-stx (if (eq? op 'zext) #'br:zext #'br:sext))
     #`(#,fn-stx #,(ea 0) #,(quote-datum from-w) #,(quote-datum to-w) #,(quote-datum to-s?))]

    [(trunc)
     (define tgt (or type-arg ty))
     (define-values (to-w to-s?) (extract-int-info tgt))
     #`(br:trunc #,(ea 0) #,(quote-datum to-w) #,(quote-datum to-s?))]

    ;; --- Byte Memory Loads & Stores ---
    [(load-le load-be)
     (define sc-sym (scalar-type->symbol (or type-arg ty)))
     (define fn-stx (if (eq? op 'load-le) #'br:load-le #'br:load-be))
     #`(#,fn-stx #,(quote-datum sc-sym) #,(ea 0) #,(ea 1))]

    [(store-le! store-be!)
     (define sc-sym (scalar-type->symbol (or type-arg (arg-ty 2))))
     (define fn-stx (if (eq? op 'store-le!) #'br:store-le! #'br:store-be!))
     #`(#,fn-stx #,(quote-datum sc-sym) #,(ea 0) #,(ea 1) #,(ea 2))]

    ;; --- Mut Scalar Ops ---
    [(deref)
     #`(br:deref #,(ea 0))]

    [(mut-set!)
     (define target-e (list-ref args 0))
     (define val-stx (ea 1))
     (cond
       [(and (e-var? target-e)
             (hash-has-key? (lex-env-vars lenv) (e-var-name target-e))
             (not (hash-has-key? (lex-env-mut-vars lenv) (e-var-name target-e))))
        ;; Direct mut-set! on an owned local variable (or wrapped br:mut)
        (define vid (hash-ref (lex-env-vars lenv) (e-var-name target-e)))
        (define v-id (fresh-id 'v))
        #`(let ([#,v-id #,val-stx])
            (if (or (br:mut? #,vid) (box? #,vid))
                (br:mut-set! #,vid #,v-id)
                (begin (set! #,vid (br:copy-if-plain (br:read-val #,v-id)))
                       (void))))]
       [else
        #`(br:mut-set! #,(emit-arg target-e 'mut lenv ectx) #,val-stx)])]

    [(box-deref)
     #`(br:box-deref #,(ea 0) #f)]
    [(shared-deref)
     #`(br:shared-deref #,(ea 0))]
    [(in-deref)
     #`(br:in-deref #,(ea 0) #f)]

    [(swap!)
     #`(br:swap! #,(emit-arg (list-ref args 0) 'mut lenv ectx)
                 #,(emit-arg (list-ref args 1) 'mut lenv ectx))]

    ;; --- Unsafe Pointers & C Function Pointers ---
    [(null-ptr) #'(br:null-ptr)]
    [(ptr-null?) #`(br:ptr-null? #,(ea 0))]
    [(cfn-null) #'#f]
    [(cfn-null?) #`(br:cfn-null? #,(ea 0))]
    [(cfn-call)
     #`(br:cfn-call #,(ea 0)
                    #,@(for/list ([a (in-list (cdr args))])
                         #`(br:read-val #,(emit-expr a lenv ectx))))]
    [(ptr-add) #`(br:ptr-add #,(ea 0) #,(ea 1))]
    [(ptr-read ptr-atomic-load) #`(br:ptr-read #,(ea 0))]
    [(ptr-write!) #`(br:ptr-write! #,(ea 0) #,(ea 1))]
    [(ptr-cast) #`(br:ptr-cast #,(ea 0))]
    [(ptr-to-int) #`(br:ptr-to-int #,(ea 0) #,(ptr-stride (arg-ty 0)))]
    [(int-to-ptr) #`(br:int-to-ptr #,(ea 0) #,(ptr-stride ty))]
    [(ptr-alloc ptr-try-alloc)
     (define ety (match ty [(t-ptr e) e] [_ type-arg]))
     (define zval
       (match ety
         [(t-int _ _) #'0]
         [(t-f64) #'0.0]
         [(t-bool) #'#f]
         [(t-unit) #'(void)]
         [(t-ptr _) #'(br:null-ptr)]
         [_ #'#f]))
     (if (eq? op 'ptr-try-alloc)
         #`(br:ptr-try-alloc #,(ea 0) #,(ptr-stride ty) #,zval)
         #`(br:ptr-alloc #,(ea 0) #,zval))]
    [(ptr-alloc-uninit)
     (define ety (match ty [(t-ptr e) e] [_ type-arg]))
     (define (uninit-elem-stx t)
       (match t
         [(t-maybe-uninit _) #'(br:maybe-uninit-uninit)]
         [(t-struct sref _)
          (define sd (and (local-ref? sref ectx)
                          (hash-ref (emit-ctx-local-structs ectx) (k-ref-name sref) #f)))
          (if (and sd (not (memq (d-struct-layout sd) '(union opaque))))
              (let ([fvals (map (lambda (f) (uninit-elem-stx (k-field-type f)))
                                (d-struct-fields sd))])
                #`(#,(top-id ectx (k-ref-name sref)) #,@fvals))
              #'#f)]
         [(t-array elem len)
          #`(br:make-array #,(quote-datum len) (lambda () #,(uninit-elem-stx elem)))]
         [_ #'#f]))
     (define init-stx (uninit-elem-stx ety))
     (if (equal? (syntax->datum init-stx) #f)
         #`(br:ptr-alloc-uninit #,(ea 0))
         #`(br:ptr-alloc-uninit #,(ea 0) (lambda () #,init-stx)))]
    [(ptr-copy!) #`(br:ptr-copy! #,(ea 0) #,(ea 1) #,(ea 2))]
    [(ptr-realloc!) #`(br:ptr-realloc! #,(ea 0) #,(ea 1) #,(ea 2))]
    [(ptr-free!) #`(br:ptr-free! #,(ea 0))]
    [(ptr-drop!) #`(br:ptr-drop! #,(ea 0))]
    [(slice-from-raw-parts) #`(br:slice-from-raw-parts #,(ea 0) #,(ea 1))]
    [(slice-as-ptr) #`(br:slice-as-ptr #,(ea 0))]
    [(ref-as-ptr) #`(br:ref-as-ptr #,(emit-arg (list-ref args 0) 'mut lenv ectx))]
    [(mut-as-ptr) #`(br:mut-as-ptr #,(emit-arg (list-ref args 0) 'mut lenv ectx))]
    [(mut-from-ref) #`(br:mut-from-ref #,(emit-arg (list-ref args 0) 'mut lenv ectx))]

    ;; --- Heap Box ---
    [(box-new) #`(br:box-new #,(ea 0))]
    [(box-unbox) #`(br:box-unbox #,(ea 0))]

    ;; --- MaybeUninit ---
    [(maybe-uninit-uninit) #'(br:maybe-uninit-uninit)]
    [(maybe-uninit-new) #`(br:maybe-uninit-new #,(ea 0))]
    [(maybe-uninit-write!)
     #`(br:maybe-uninit-write! #,(emit-arg (list-ref args 0) 'mut lenv ectx) #,(ea 1))]
    [(maybe-uninit-take!)
     #`(br:maybe-uninit-take! #,(emit-arg (list-ref args 0) 'mut lenv ectx))]
    [(maybe-uninit-drop-in-place!)
     #`(br:maybe-uninit-drop-in-place! #,(emit-arg (list-ref args 0) 'mut lenv ectx))]

    ;; --- Actors ---
    [(actor-clone) #`(br:actor-clone #,(ea 0))]
    [(actor-self) #'(br:actor-self)]
    [(actor-stop!) #`(br:actor-stop! #,(ea 0))]
    [(actor-is-stopped?) #`(br:actor-is-stopped? #,(ea 0))]
    [(actor-drain!) #'(br:actor-drain!)]
    [(actor-set-workers!) #`(br:actor-set-workers! #,(ea 0))]

    ;; --- Shared + Epochs ---
    [(share) #`(br:share #,(ea 0))]
    [(shared-clone) #`(br:shared-clone #,(ea 0))]
    [(shared-ref-count) #`(br:shared-ref-count #,(ea 0))]
    [(retain) #`(br:retain #,(ea 0))]
    [(epoch-load) #`(br:epoch-load #,(ea 0))]
    [(epoch-retire) #`(br:epoch-retire #,(ea 0))]

    ;; --- Arena ---
    [(arena-alloc) #`(br:arena-alloc #,(ea 0) #,(ea 1))]
    [(arena-alloc-slice)
     (if (= (length args) 2)
         #`(br:arena-alloc-slice #,(ea 0) #,(ea 1))
         #`(br:arena-alloc-slice #,(ea 0) #,(ea 1) #,(ea 2)))]

    ;; --- Atomics ---
    [(atomic-u64-new) #`(br:atomic-u64-new #,(ea 0))]
    [(atomic-load) #`(br:atomic-load #,(ea 0))]
    [(atomic-store!) #`(br:atomic-store! #,(ea 0) #,(ea 1))]
    [(atomic-fetch-add!) #`(br:atomic-fetch-add! #,(ea 0) #,(ea 1))]
    [(atomic-fetch-sub!) #`(br:atomic-fetch-sub! #,(ea 0) #,(ea 1))]
    [(atomic-fetch-or!) #`(br:atomic-fetch-or! #,(ea 0) #,(ea 1))]
    [(atomic-fetch-and!) #`(br:atomic-fetch-and! #,(ea 0) #,(ea 1))]
    [(atomic-fetch-xor!) #`(br:atomic-fetch-xor! #,(ea 0) #,(ea 1))]
    [(atomic-swap!) #`(br:atomic-swap! #,(ea 0) #,(ea 1))]
    [(atomic-cas!) #`(br:atomic-cas! #,(ea 0) #,(ea 1) #,(ea 2))]
    [(atomic-ptr-new) #`(br:atomic-ptr-new #,(ea 0))]
    [(atomic-ptr-load) #`(br:atomic-ptr-load #,(ea 0))]
    [(atomic-ptr-store!) #`(br:atomic-ptr-store! #,(ea 0) #,(ea 1))]
    [(atomic-ptr-cas!) #`(br:atomic-ptr-cas! #,(ea 0) #,(ea 1) #,(ea 2))]
    [(atomic-ptr-swap! atomic-shared-swap!) #`(br:atomic-ptr-swap! #,(ea 0) #,(ea 1))]

    [else
     (define (model-sizeof-64 t)
       (match t
         [(t-int w _) (quotient w 8)]
         [(t-bool) 1]
         [(t-f64) 8]
         [(t-unit) 0]
         [(t-never) 0]
         [(or (t-ptr _) (t-cfn _ _) (t-box _) (t-shared _) (t-arena _) (t-in _ _)
              (t-atomic-u64) (t-atomic-ptr _) (t-actor _) (t-slice _ _)) 8]
         [(t-maybe-uninit e) (model-sizeof-64 e)]
         [(t-array e n) (* n (model-sizeof-64 e))]
         [(t-simd e l) (* l (model-sizeof-64 e))]
         [_ 8]))
     (if (and (prefab-struct-key op)
              (eq? (vector-ref (struct->vector op) 0) 'struct:abi-op)
              (eq? (vector-ref (struct->vector op) 1) 'sizeof))
         (quote-datum (model-sizeof-64 (vector-ref (struct->vector op) 2)))
         (error 'emit-model "unsupported primitive op: ~a" op))]))

;; ============================================================================
;; Pattern Matching on Tagged Unions
;; ============================================================================

(define (emit-match target target-mode arms lenv ectx)
  (define u-id (fresh-id 'union-val))
  (define vals-id (fresh-id 'union-fields))
  (define cond-clauses
    (for/list ([arm (in-list arms)])
      (define tag (k-match-arm-tag arm))
      (define vars (k-match-arm-vars arm))
      (define vmodes (k-match-arm-var-modes arm))
      (define vtypes (k-match-arm-var-types arm))
      (define arm-body (k-match-arm-body arm))
      (define arm-drops (k-match-arm-drops arm))
      (define test-stx
        (if (eq? tag '_)
            #'else
            #`(eq? (br:union-tag #,u-id) #,(quote-datum tag))))

      (define-values (bind-clauses arm-env)
        (for/fold ([clauses '()] [env lenv])
                  ([v (in-list vars)]
                   [i (in-naturals)])
          (define mode (if (< i (length vmodes)) (list-ref vmodes i) (or target-mode 'owned)))
          (define vty (if (< i (length vtypes)) (list-ref vtypes i) #f))
          (define vid (fresh-id v))
          (define idx-stx (quote-datum i))
          (define init-stx
            (cond
              [(t-mut? vty)
               #`(vector-ref #,vals-id #,idx-stx)]
              [(t-ref? vty)
               #`(vector-ref #,vals-id #,idx-stx)]
              [(and vty (ty-has-borrow? vty))
               #`(vector-ref #,vals-id #,idx-stx)]
              [else
               (case mode
                 [(mut)
                  (define nv-id (fresh-id 'nv))
                  #`(br:mut (lambda () (vector-ref #,vals-id #,idx-stx))
                            (lambda (#,nv-id)
                              (vector-set! #,vals-id #,idx-stx
                                           (br:copy-if-plain (br:read-val #,nv-id)))))]
                 [(ref)
                  #`(vector-ref #,vals-id #,idx-stx)]
                 [else
                  #`(br:copy-if-plain (vector-ref #,vals-id #,idx-stx))])]))
          (define bind-mut?
            (cond
              [(t-mut? vty) (and (not (eq? target-mode 'ref)) (not (t-slice? (t-mut-elem vty))))]
              [(t-ref? vty) #f]
              [else (eq? mode 'mut)]))
          (define bind-ty
            (cond
              [(t-mut? vty) (t-mut-elem vty)]
              [(t-ref? vty) (t-ref-elem vty)]
              [else vty]))
          (values (cons #`[#,vid #,init-stx] clauses)
                  (lex-bind env v vid #:mut? bind-mut? #:ty bind-ty))))

      (define body-stx (emit-expr arm-body arm-env ectx))
      (define wrapped-body
        (cond
          [(and (eq? tag '_) (eq? target-mode 'owned))
           #`(br:with-cleanup (lambda () (br:drop! #,u-id))
                              (lambda () #,body-stx))]
          [(null? arm-drops)
           body-stx]
          [else
           (let ([drop-exprs
                  (for/list ([d (in-list arm-drops)])
                    (define nm (k-drop-var-name d))
                    (define vid (or (hash-ref (lex-env-vars arm-env) nm #f)
                                    (top-id ectx nm)))
                    #`(br:drop! #,vid))])
             #`(br:with-cleanup (lambda () #,@drop-exprs)
                                (lambda () #,body-stx)))]))
      (define arm-rhs
        (if (null? bind-clauses)
            wrapped-body
            #`(let (#,@(reverse bind-clauses)) #,wrapped-body)))
      #`[#,test-stx #,arm-rhs]))

  (define has-else? (for/or ([arm (in-list arms)]) (eq? (k-match-arm-tag arm) '_)))
  (define all-clauses
    (if has-else?
        cond-clauses
        (append cond-clauses
                (list #`[else (br:trap 'match-failure
                                       (format "unmatched union variant ~a"
                                               (br:union-tag #,u-id)))]))))
  #`(let* ([#,u-id (br:check-union-alive! (br:read-val #,(emit-expr target lenv ectx)))]
           [#,vals-id (br:union-values #,u-id)])
      (cond #,@all-clauses)))

(define (emit-switch target arms default lenv ectx)
  (define v-id (fresh-id 'sw-val))
  (define clauses
    (for/list ([arm (in-list arms)])
      (define ks (k-switch-arm-keys arm))
      (define body-stx (emit-expr (k-switch-arm-body arm) lenv ectx))
      #`[#,(datum->syntax #f ks) #,body-stx]))
  (define def-stx (emit-expr default lenv ectx))
  #`(let ([#,v-id (br:read-val #,(emit-expr target lenv ectx))])
      (case #,v-id
        #,@clauses
        [else #,def-stx])))

;; ============================================================================
;; Scoped Views (let-view / let-view #:mut)
;; ============================================================================

(define (emit-let-view mut? names view body lenv ectx)
  (match view
    [(v-split-at target k)
     (unless (= (length names) 2)
       (error 'emit-model "split-at view expects 2 bound names, got: ~v" names))
     (define lo-name (car names))
     (define hi-name (cadr names))
     (define lo-id (fresh-id lo-name))
     (define hi-id (fresh-id hi-name))
     (define body-env
       (lex-bind (lex-bind lenv lo-name lo-id #:mut? #f)
                 hi-name hi-id #:mut? #f))
     #`(let-values ([(#,lo-id #,hi-id)
                     (br:split-at #,(emit-expr target lenv ectx)
                                  #,(emit-expr k lenv ectx))])
         #,(emit-expr body body-env ectx))]

    [_
     (define vname (car names))
     (define vid (fresh-id vname))
     (define-values (view-stx is-mut-cell?)
       (match view
         [(v-field target field-name)
          (if mut?
              (values #`(br:field-view-mut #,(emit-expr target lenv ectx)
                                           #,(quote-datum field-name))
                      #t)
              (values #`(br:field-ref #,(emit-expr target lenv ectx)
                                      #,(quote-datum field-name))
                      #f))]
         [(v-slice-at target idx)
          (values #`(br:slice-at #,(emit-expr target lenv ectx)
                                 #,(emit-expr idx lenv ectx)
                                 #,(quote-datum mut?))
                  mut?)]
         [(v-sub-slice target start len)
          (values #`(br:sub-slice #,(emit-expr target lenv ectx)
                                  #,(emit-expr start lenv ectx)
                                  #,(emit-expr len lenv ectx))
                  #f)]
         [(v-array-slice target)
          (values #`(br:array-as-slice #,(emit-expr target lenv ectx))
                  #f)]
         [(v-box-deref target)
          (values #`(br:box-deref #,(emit-expr target lenv ectx) #,(quote-datum mut?))
                  mut?)]
         [(v-shared-deref target)
          (values #`(br:shared-deref #,(emit-expr target lenv ectx))
                  #f)]
         [(v-in-deref target)
          (values #`(br:in-deref #,(emit-expr target lenv ectx) #,(quote-datum mut?))
                  mut?)]
         [(v-maybe-uninit-deref target)
          (values #`(br:maybe-uninit-deref #,(emit-arg target (if mut? 'mut 'ref) lenv ectx)
                                           #,(quote-datum mut?))
                  mut?)]
         [(v-static-ref gref)
          (values (if (local-ref? gref ectx)
                      (top-id ectx (k-ref-name gref))
                      #`(br:get-imported #,(quote-datum (k-ref-mod-path gref))
                                         #,(quote-datum (k-ref-name gref))))
                  #f)]
         [(v-slice-lit bs)
          (values #`(br:slice-of-bytes #,(quote-datum bs))
                  #f)]
         [_ (error 'emit-model "unsupported view form: ~v" view)]))
     (define body-env (lex-bind lenv vname vid #:mut? is-mut-cell?))
     #`(let ([#,vid #,view-stx])
         #,(emit-expr body body-env ectx))]))

(define (emit-let-view-call callee args names var-modes var-types body drops lenv ectx)
  (define raw-pids (map fresh-id names))
  (define-values (bind-clauses body-env)
    (for/fold ([clauses '()] [env lenv])
              ([nm (in-list names)]
               [pmode (in-list var-modes)]
               [pty (in-list var-types)]
               [raw-id (in-list raw-pids)])
      (define lid (fresh-id nm))
      (define init-stx
        (case pmode
          [(owned) #`(br:copy-if-plain (br:read-val #,raw-id))]
          [else    raw-id]))
      (values (cons #`[#,lid #,init-stx] clauses)
              (lex-bind env nm lid
                        #:mut? (and (eq? pmode 'mut) (not (t-slice? pty)))
                        #:ty pty))))
  (define ordered (reverse bind-clauses))
  ;; NOTE: Do NOT call (lex-clear-loops body-env)! Non-CPS `define-view` preserves caller
  ;; `return`/`break`/`continue`/`recur`, which unwind cleanly through `br:with-cleanup`.
  (define raw-body-stx (emit-expr body body-env ectx))
  (define body-stx
    (if (null? drops)
        raw-body-stx
        (let ([drop-exprs
               (for/list ([d (in-list drops)])
                 (define nm (k-drop-var-name d))
                 (define vid (or (hash-ref (lex-env-vars body-env) nm #f)
                                 (top-id ectx nm)))
                 #`(br:drop-local! #,vid))])
          #`(br:with-cleanup (lambda () #,@drop-exprs)
                             (lambda () #,raw-body-stx)))))
  (define ret-stx
    (if (ty-has-borrow? (expr-ty body))
        body-stx
        #`(br:copy-if-plain (br:read-val #,body-stx))))
  (define cont-stx
    #`(br:make-closure
       (lambda (#,@raw-pids)
         #,(if (null? ordered)
               ret-stx
               #`(let (#,@ordered) #,ret-stx)))))
  (cond
    [(local-ref? callee ectx)
     (define nm (k-ref-name callee))
     (define modes
       (or (hash-ref (emit-ctx-local-fn-modes ectx) nm #f)
           (make-list (+ (length args) 1) 'unknown)))
     (define arg-stxs
       (for/list ([a (in-list args)]
                  [m (in-list modes)])
         (emit-arg a m lenv ectx)))
     #`(#,(top-id ectx nm) #,@arg-stxs #,cont-stx)]
    [else
     (define arg-stxs
       (for/list ([a (in-list args)])
         (emit-arg a 'unknown lenv ectx)))
     #`(br:call-imported #,(quote-datum (k-ref-mod-path callee))
                         #,(quote-datum (k-ref-name callee))
                         #,@arg-stxs
                         #,cont-stx)]))

;; ============================================================================
;; Effects (perform & handle)
;; ============================================================================

(define (emit-perform eff-ref args ty lenv ectx)
  (cond
    [(suspend-ref? eff-ref)
     #'(br:perform-suspend)]
    [(suspend-wait-ref? eff-ref)
     #`(br:perform-suspend-wait (br:read-val #,(emit-expr (car args) lenv ectx)))]
    [(and (local-ref? eff-ref ectx)
          (hash-ref (emit-ctx-local-effects ectx) (k-ref-name eff-ref) #f))
     => (lambda (decl)
          (define eff-key (cons (emit-ctx-mod-path ectx) (d-effect-name decl)))
          (define pmodes (map k-param-mode (d-effect-params decl)))
          (define arg-stxs
            (for/list ([a (in-list args)]
                       [i (in-naturals)])
              (define m (if (< i (length pmodes)) (list-ref pmodes i) 'owned))
              (emit-arg a m lenv ectx)))
          (case (d-effect-kind decl)
            [(abort)
             #`(br:perform-abort #,(quote-datum eff-key) #,@arg-stxs)]
            [(call)
             #`(br:perform-call #,(quote-datum eff-key) #,@arg-stxs)]
            [(resumable)
             #'(br:perform-suspend)]
            [else
             (error 'emit-model "unknown effect kind: ~v" (d-effect-kind decl))]))]
    [else
     (define mp (if (local-ref? eff-ref ectx) (emit-ctx-mod-path ectx) (k-ref-mod-path eff-ref)))
     (define nm (k-ref-name eff-ref))
     (define fallback-kind (if (t-never? ty) 'abort 'call))
     (define arg-mode (if (eq? fallback-kind 'abort) 'owned 'unknown))
     (define arg-stxs
       (for/list ([a (in-list args)])
         (emit-arg a arg-mode lenv ectx)))
     #`(br:perform-effect #,(quote-datum mp)
                          #,(quote-datum nm)
                          #,(quote-datum fallback-kind)
                          #,@arg-stxs)]))

(define (emit-handle body clauses lenv ectx)
  (define clause-stxs
    (for/list ([c (in-list clauses)])
      (define eff-ref (k-handle-clause-eff-ref c))
      (define vars (k-handle-clause-vars c))
      (define cbody (k-handle-clause-body c))
      (define tag-stx
        (cond
          [(suspend-ref? eff-ref)
           #`(br:resolve-effect-tag #f 'Suspend)]
          [(suspend-wait-ref? eff-ref)
           #`(br:resolve-effect-tag #f 'SuspendWait)]
          [(and (local-ref? eff-ref ectx)
                (hash-has-key? (emit-ctx-local-effects ectx) (k-ref-name eff-ref)))
           (top-id ectx (k-ref-name eff-ref))]
          [else
           (define mp (if (local-ref? eff-ref ectx) (emit-ctx-mod-path ectx) (k-ref-mod-path eff-ref)))
           #`(br:resolve-effect-tag #,(quote-datum mp)
                                    #,(quote-datum (k-ref-name eff-ref)))]))
      (define local-decl
        (and (local-ref? eff-ref ectx)
             (hash-ref (emit-ctx-local-effects ectx) (k-ref-name eff-ref) #f)))
      (define is-abort?
        (if local-decl
            (eq? (d-effect-kind local-decl) 'abort)
            ;; Cross-module: if any clause var is bound, check whether this handle is
            ;; handling an abort or call effect; for cross-module effects we read/copy
            ;; owned values safely using runtime mode check when needed.
            #f))
      (define pparams (if local-decl (d-effect-params local-decl) '()))
      (define pmodes (map k-param-mode pparams))
      (define ptys (map k-param-type pparams))
      (define raw-vids (map fresh-id vars))
      (define vids (map fresh-id vars))
      (define-values (bind-clauses clause-env)
        (for/fold ([bcs '()] [env lenv])
                  ([v (in-list vars)]
                   [raw-id (in-list raw-vids)]
                   [vid (in-list vids)]
                   [i (in-naturals)])
          (define m (if (< i (length pmodes)) (list-ref pmodes i) (if local-decl 'ref 'unknown)))
          (define pty (and (< i (length ptys)) (list-ref ptys i)))
          (define init-stx
            (cond
              [(eq? m 'owned) #`(br:copy-if-plain (br:read-val #,raw-id))]
              [(eq? m 'unknown)
               ;; Cross-module effect clause: if it's an abort tag at runtime, payload is owned
               ;; (copy plain values & unwrap any box); if #:call, preserve ref/mut handle!
               #`(if (eq? (br:effect-tag-kind #,tag-stx) 'abort)
                     (br:copy-if-plain (br:read-val #,raw-id))
                     #,raw-id)]
              [else raw-id]))
          (values (cons #`[#,vid #,init-stx] bcs)
                  (lex-bind env v vid #:mut? (eq? m 'mut) #:ty pty))))
      (define dropped-set (collect-dropped-vars cbody))
      (define auto-drop-ids
        (reverse
         (for/list ([v (in-list vars)]
                    [vid (in-list vids)]
                    [i (in-naturals)]
                    #:when (let ([m (if (< i (length pmodes)) (list-ref pmodes i) (if local-decl 'ref 'unknown))]
                                 [pty (and (< i (length ptys)) (list-ref ptys i))])
                             (and (or (eq? m 'owned) (eq? m 'unknown))
                                  (or (not pty) (ty-maybe-resource? pty))
                                  (not (hash-has-key? dropped-set v))
                                  (not (var-possibly-moved? v cbody)))))
           vid)))
      (define body-stx (emit-expr cbody (if is-abort? clause-env (lex-clear-loops clause-env)) ectx))
      (define wrapped-body
        (cond
          [(null? auto-drop-ids) body-stx]
          [is-abort?
           (define drop-exprs
             (for/list ([id (in-list auto-drop-ids)])
               #`(unless (br:already-dropped? #,id) (br:drop! #,id))))
           #`(br:with-cleanup (lambda () #,@drop-exprs) (lambda () #,body-stx))]
          [(not local-decl)
           (define drop-exprs
             (for/list ([id (in-list auto-drop-ids)])
               #`(when (eq? (br:effect-tag-kind #,tag-stx) 'abort)
                   (unless (br:already-dropped? #,id) (br:drop! #,id)))))
           #`(br:with-cleanup (lambda () #,@drop-exprs) (lambda () #,body-stx))]
          [else body-stx]))
      #`(cons #,tag-stx
              (lambda (#,@raw-vids)
                (let (#,@(reverse bind-clauses))
                  #,wrapped-body)))))
  #`(br:handle (lambda () #,(emit-expr body lenv ectx))
               (list #,@clause-stxs)))

;; ============================================================================
;; Index Expressions & Predicates (for runtime checking of e-assert)
;; ============================================================================

(define (ix-runtime-evaluable? ix lenv)
  (match ix
    [(ix-lit _ _) #t]
    [(ix-var nm _ _) (hash-has-key? (lex-env-vars lenv) nm)]
    [(ix-binop _ l r _) (and (ix-runtime-evaluable? l lenv) (ix-runtime-evaluable? r lenv))]
    [(ix-unop _ a _) (ix-runtime-evaluable? a lenv)]
    [(ix-cast _ a _ _) (ix-runtime-evaluable? a lenv)]
    [(ix-sizeof _) #f]
    [_ #f]))

(define (ip-runtime-evaluable? ip lenv)
  (match ip
    [(ip-bool _) #t]
    [(ip-cmp _ l r _) (and (ix-runtime-evaluable? l lenv) (ix-runtime-evaluable? r lenv))]
    [(ip-and ps) (for/and ([p (in-list ps)]) (ip-runtime-evaluable? p lenv))]
    [(ip-or ps) (for/and ([p (in-list ps)]) (ip-runtime-evaluable? p lenv))]
    [(ip-not p) (ip-runtime-evaluable? p lenv)]
    [(ip-no-ovf _ l r _ _) (and (ix-runtime-evaluable? l lenv) (ix-runtime-evaluable? r lenv))]
    [_ #f]))

(define (ix-width ix)
  (match ix
    [(ix-lit _ w) w]
    [(ix-var _ w _) w]
    [(ix-binop _ _ _ w) w]
    [(ix-unop _ _ w) w]
    [(ix-cast _ _ _ to-w) to-w]
    [_ 64]))

(define (emit-ix ix lenv [signed-hint? #f])
  (match ix
    [(ix-lit val w)
     #`(br:wrap-int #,(quote-datum val) #,(quote-datum w) #,(quote-datum signed-hint?))]
    [(ix-var nm w s?)
     (define vid (hash-ref (lex-env-vars lenv) nm))
     #`(br:wrap-int (br:read-val #,vid) #,(quote-datum w) #,(quote-datum s?))]
    [(ix-binop op l r w)
     (define op-signed?
       (case op
         [(lshr) #f]
         [(ashr) #t]
         [else signed-hint?]))
     (define fn-stx
       (case op
         [(+)      #'br:int-add]
         [(-)      #'br:int-sub]
         [(*)      #'br:int-mul]
         [(bitand) #'br:bitand]
         [(bitor)  #'br:bitor]
         [(bitxor) #'br:bitxor]
         [(shl)    #'br:shl]
         [(shr lshr ashr) #'br:shr]
         [else (error 'emit-ix "unknown ix-binop: ~a" op)]))
     #`(#,fn-stx #,(emit-ix l lenv op-signed?)
                 #,(emit-ix r lenv op-signed?)
                 #,(quote-datum w)
                 #,(quote-datum op-signed?))]
    [(ix-unop op a w)
     (define fn-stx (if (eq? op 'neg) #'br:int-neg #'br:bitnot))
     #`(#,fn-stx #,(emit-ix a lenv signed-hint?) #,(quote-datum w) #,(quote-datum signed-hint?))]
    [(ix-cast op a from-w to-w)
     (case op
       [(zext) #`(br:zext #,(emit-ix a lenv #f) #,(quote-datum from-w) #,(quote-datum to-w) #,(quote-datum signed-hint?))]
       [(sext) #`(br:sext #,(emit-ix a lenv #t) #,(quote-datum from-w) #,(quote-datum to-w) #,(quote-datum signed-hint?))]
       [(trunc) #`(br:trunc #,(emit-ix a lenv signed-hint?) #,(quote-datum to-w) #,(quote-datum signed-hint?))])]))

(define (emit-ip ip lenv)
  (match ip
    [(ip-bool v) (quote-datum (and v #t))]
    [(ip-cmp op l r s?)
     (define w (ix-width l))
     (define fn-stx
       (case op
         [(=)  #'br:int=]
         [(!=) #'br:int!=]
         [(<)  #'br:int<]
         [(<=) #'br:int<=]
         [(>)  #'br:int>]
         [(>=) #'br:int>=]))
     #`(#,fn-stx #,(emit-ix l lenv s?) #,(emit-ix r lenv s?) #,(quote-datum w) #,(quote-datum s?))]
    [(ip-and ps)
     #`(and #,@(map (lambda (p) (emit-ip p lenv)) ps))]
    [(ip-or ps)
     #`(or #,@(map (lambda (p) (emit-ip p lenv)) ps))]
    [(ip-not p)
     #`(not #,(emit-ip p lenv))]
    [(ip-no-ovf op l r w s?)
     (define math-op
       (case op
         [(+) #'+]
         [(-) #'-]
         [(*) #'*]))
     #`(br:in-range? (#,math-op (br:wrap-int #,(emit-ix l lenv s?) #,(quote-datum w) #,(quote-datum s?))
                                (br:wrap-int #,(emit-ix r lenv s?) #,(quote-datum w) #,(quote-datum s?)))
                     #,(quote-datum w)
                     #,(quote-datum s?))]))
