#lang racket/base

;; Phase-1 Macro-Expansion-to-Core-Bedrock Emitter.
;;
;; Loaded on demand by `bedrock/expander.rkt` ONLY when `BEDROCK_EXPAND_ONLY`
;; is set (invoked by `bedrock/expand-to-core.rkt` for `bedrockc`).
;;
;; Turns a module's collected top-level kernel declarations (after Racket Pass 1
;; has already expanded `#lang db/*`, `#lang actor`, `define-syntax`, etc.) into
;; a standalone, macro-free, hygienically renamed `#lang bedrock` S-expression
;; module, WITHOUT running `check-module`, Z3, or `emit-model-module-defs`.

(require racket/list
         racket/match
         racket/path
         racket/set
         racket/string
         racket/struct-info
         racket/syntax
         syntax/modresolve
         (for-template "unsafe.rkt"))

(provide collect-declared-ids
         collect-declared-id-map
         expand-and-print-core-module!
         expand-to-core-string)

;; ============================================================================
;; Unsafe authorization & kernel syntax tables (mirrors surface-parse.rkt)
;; ============================================================================

(define unsafe-template-ids
  (hasheq 'unsafe               #'unsafe
          'null-ptr             #'null-ptr
          'ptr-null?            #'ptr-null?
          'ptr-add              #'ptr-add
          'ptr-read             #'ptr-read
          'ptr-atomic-load      #'ptr-atomic-load
          'ptr-write!           #'ptr-write!
          'ptr-cast             #'ptr-cast
          'ptr-to-int           #'ptr-to-int
          'int-to-ptr           #'int-to-ptr
          'slice-from-raw-parts #'slice-from-raw-parts
          'slice-as-ptr         #'slice-as-ptr
          'ref-as-ptr           #'ref-as-ptr
          'mut-as-ptr           #'mut-as-ptr
          'mut-from-ref         #'mut-from-ref
          'ptr-alloc            #'ptr-alloc
          'ptr-try-alloc        #'ptr-try-alloc
          'ptr-alloc-uninit     #'ptr-alloc-uninit
          'ptr-copy!            #'ptr-copy!
          'ptr-realloc!         #'ptr-realloc!
          'ptr-free!            #'ptr-free!
          'ptr-drop!            #'ptr-drop!
          'maybe-uninit-deref   #'maybe-uninit-deref
          'maybe-uninit-take!   #'maybe-uninit-take!
          'maybe-uninit-drop-in-place! #'maybe-uninit-drop-in-place!
          'cfn-call             #'cfn-call))

(define (authorized-unsafe-id? id)
  (define tmpl (hash-ref unsafe-template-ids (syntax-e id) #f))
  (and tmpl (free-identifier=? id tmpl)))

(define kernel-expr-heads
  (seteq 'let 'let* 'var 'set! 'return 'if 'when 'unless 'cond 'begin 'void 'lambda
         'let-view 'use-view 'for-index 'loop 'while 'recur 'continue 'break 'perform 'handle 'match 'switch
         'let-else 'try? 'try-or
         'dispatch 'tail-dispatch 'tail-call
         'static-ref 'tls-get 'tls-set! 'cfn-ref
         'defer 'assert 'ignore 'with-arena 'with-epoch 'sizeof
         'field 'set-field! 'replace-field! 'destruct-struct
         'array-make 'array-repeat 'array-ref 'array-set!
         'slice-ref 'slice-set!
         'actor-spawn 'actor-send! 'actor-ask! 'actor-ask-or! 'actor-ask-timeout-or!
         '@ '#%datum '#%plain-app 'let-values))

(define typed-prim-ops
  (seteq 'zext 'sext 'trunc 'load-le 'load-be 'store-le! 'store-be! 'null-ptr 'ptr-cast
         'int-to-ptr 'ptr-alloc 'ptr-try-alloc 'ptr-alloc-uninit 'simd-splat 'simd-make 'simd-load 'simd-bitcast
         'maybe-uninit-uninit))

(define atomic-order-ops
  (seteq 'atomic-load 'atomic-store! 'atomic-fetch-add! 'atomic-fetch-sub!
         'atomic-fetch-or! 'atomic-fetch-and! 'atomic-fetch-xor! 'atomic-swap! 'atomic-cas!
         'atomic-ptr-load 'atomic-ptr-store! 'atomic-ptr-cas! 'atomic-ptr-swap!
         'atomic-shared-swap!))

(define safe-prim-ops
  (seteq '+ '- '* '+! '-! '*! '/ 'rem 'neg 'min 'max 'clamp
         'bitand 'bitor 'bitxor 'bitnot 'shl 'shr 'ctz 'clz 'popcnt
         'bswap 'rotl 'rotr 'mul-hi 'crc32-ieee 'clmul32 'clmul64 'likely 'unlikely
         'prefetch 'prefetch-write 'cpu-has?
         'slice-copy! 'slice-move! 'slice-fill! 'slice-equal? 'slice-compare
         'simd-splat 'simd-make 'simd-extract 'simd-insert 'simd-shuffle
         'simd-load 'simd-store! 'simd-bitcast
         'simd-add 'simd-sub 'simd-mul 'simd-div 'simd-neg
         'simd-min 'simd-max 'simd-add-sat 'simd-sub-sat
         'simd-and 'simd-or 'simd-xor 'simd-not 'simd-shl 'simd-shr
         'simd-eq 'simd-ne 'simd-lt 'simd-le 'simd-gt 'simd-ge 'simd-select
         'simd-movemask 'simd-any 'simd-all 'simd-mask-count 'simd-reduce-add
         '= '!= '< '<= '> '>=
         'and 'or 'not
         'f+ 'f- 'f* 'f/ 'fneg 'f= 'f!= 'f< 'f<= 'f> 'f>= 'f-nan?
         'i64->f64 'u64->f64 'f64->i64 'f64->u64 'f64->bits 'bits->f64
         'zext 'sext 'trunc
         'load-le 'load-be 'store-le! 'store-be!
         'deref 'mut-set! 'swap!
         'box-new 'box-unbox 'box-deref
         'maybe-uninit-uninit 'maybe-uninit-new 'maybe-uninit-write!
         'cfn-null 'cfn-null?
         'share 'shared-clone 'shared-ref-count 'shared-deref 'retain 'epoch-load 'epoch-retire
         'arena-alloc 'arena-alloc-slice 'in-deref
         'atomic-u64-new 'atomic-load 'atomic-store! 'atomic-fetch-add! 'atomic-fetch-sub!
         'atomic-fetch-or! 'atomic-fetch-and! 'atomic-fetch-xor! 'atomic-swap! 'atomic-cas!
         'atomic-ptr-new 'atomic-ptr-load 'atomic-ptr-store! 'atomic-ptr-cas!
         'atomic-ptr-swap! 'atomic-shared-swap!
         'actor-clone 'actor-self 'actor-stop! 'actor-is-stopped? 'actor-drain! 'actor-set-workers!))

(define builtin-view-heads
  (seteq 'field 'slice-at 'sub-slice 'split-at 'array-slice 'slice-lit 'box-deref 'shared-deref 'in-deref 'maybe-uninit-deref 'static-ref))

(define (kw=? stx kw)
  (and (syntax? stx) (eq? (syntax-e stx) kw)))

(define (sym=? stx sym)
  (and (identifier? stx) (eq? (syntax-e stx) sym)))

;; ============================================================================
;; Fast phase-0 stub emission (for dependency modules in expand-only mode)
;; ============================================================================

(define (collect-declared-ids decl-stxs)
  (define seen (make-hasheq))
  (define out '())
  (define (add-id! id)
    (when (identifier? id)
      (define sym (syntax-e id))
      (unless (hash-has-key? seen sym)
        (hash-set! seen sym #t)
        (set! out (cons id out)))))
  (define (type-name->kebab name-str)
    (define n (string-length name-str))
    (define chars
      (let loop ([i 0] [acc '()])
        (if (= i n)
            (reverse acc)
            (let ([c (string-ref name-str i)])
              (cond
                [(char=? c #\_) (loop (+ i 1) (cons #\- acc))]
                [(char-upper-case? c)
                 (define prev (and (> i 0) (string-ref name-str (- i 1))))
                 (define next (and (< (+ i 1) n) (string-ref name-str (+ i 1))))
                 (define split?
                   (and prev
                        (not (char=? prev #\-))
                        (not (char=? prev #\_))
                        (or (char-lower-case? prev)
                            (char-numeric? prev)
                            (and (char-upper-case? prev) next (char-lower-case? next)))))
                 (define acc1 (if split? (cons #\- acc) acc))
                 (loop (+ i 1) (cons (char-downcase c) acc1))]
                [else (loop (+ i 1) (cons c acc))])))))
    (list->string chars))
  (define (add-derive-ids! name-id opts-stxs)
    (define kebab (type-name->kebab (symbol->string (syntax-e name-id))))
    (define (add-one! dsym)
      (define sfx
        (case dsym
          [(clone) "clone"]
          [(eq)    "eq?"]
          [(hash)  "hash"]
          [else    #f]))
      (when sfx
        (define fn-sym (string->symbol (string-append kebab "-" sfx)))
        (add-id! (datum->syntax name-id fn-sym name-id))))
    (let loop ([xs opts-stxs])
      (cond
        [(null? xs) (void)]
        [(and (>= (length xs) 2) (kw=? (car xs) '#:derive))
         (define dv (syntax->datum (cadr xs)))
         (cond
           [(symbol? dv) (add-one! dv)]
           [(list? dv) (for ([d (in-list dv)]) (when (symbol? d) (add-one! d)))])
         (loop (cddr xs))]
        [(and (>= (length xs) 2)
              (or (kw=? (car xs) '#:forall) (kw=? (car xs) '#:layout)
                  (kw=? (car xs) '#:drop) (kw=? (car xs) '#:align)
                  (kw=? (car xs) '#:invariant)))
         (loop (cddr xs))]
        [(or (kw=? (car xs) '#:linear) (kw=? (car xs) '#:send) (kw=? (car xs) '#:static-zero))
         (loop (cdr xs))]
        [else (void)])))
  (for ([stx (in-list decl-stxs)])
    (define lst (syntax->list stx))
    (when (and lst (pair? lst) (identifier? (car lst)))
      (case (syntax-e (car lst))
        [(define-struct)
         (when (>= (length lst) 2)
           (add-id! (cadr lst))
           (add-derive-ids! (cadr lst) (cddr lst)))]
        [(define-const define-static define-thread-local define-dispatch-table define-actor)
         (when (>= (length lst) 2) (add-id! (cadr lst)))]
        [(define-union)
         (when (>= (length lst) 2)
           (add-id! (cadr lst))
           (add-derive-ids! (cadr lst) (cddr lst))
           (define rest
             (let loop ([xs (cddr lst)])
               (if (and (>= (length xs) 2)
                        (or (kw=? (car xs) '#:forall) (kw=? (car xs) '#:derive)))
                   (loop (cddr xs))
                   xs)))
           (for ([v (in-list rest)])
             (cond
               [(identifier? v) (add-id! v)]
               [(syntax->list v) => (lambda (vl) (when (pair? vl) (add-id! (car vl))))])))]
        [(define-effect)
         (when (>= (length lst) 2)
           (if (identifier? (cadr lst))
               (add-id! (cadr lst))
               (let ([hl (syntax->list (cadr lst))])
                 (when (and hl (pair? hl)) (add-id! (car hl))))))]
        [(define-fn define-view export-c)
         (when (>= (length lst) 2)
           (define hl (syntax->list (cadr lst)))
           (when (and hl (pair? hl)) (add-id! (car hl))))]
        [(import-c)
         (when (>= (length lst) 2)
           (if (identifier? (cadr lst))
               (add-id! (cadr lst))
               (let ([hl (syntax->list (cadr lst))])
                 (when (and hl (pair? hl)) (add-id! (car hl))))))]
        [(define-test)
         (when (>= (length lst) 2)
           (define hdr (cadr lst))
           (cond
             [(identifier? hdr) (add-id! hdr)]
             [(syntax->list hdr) => (lambda (hl) (when (pair? hl) (add-id! (car hl))))]))])))
  (reverse out))

(define (collect-declared-id-map decl-stxs)
  (for/hasheq ([id (in-list (collect-declared-ids decl-stxs))])
    (values (syntax-e id) id)))

;; ============================================================================
;; Expression-level macro expansion helpers
;; ============================================================================

(define (maybe-expand-macro stx head)
  (cond
    [(not (and (identifier? head) (syntax-transforming?))) #f]
    [else
     (define val (syntax-local-value head (lambda () #f)))
     (cond
       [(or (not val) (rename-transformer? val) (struct-info? val)) #f]
       [(procedure? val)
        (syntax-local-apply-transformer val head 'expression #f stx)]
       [(set!-transformer? val)
        (syntax-local-apply-transformer (set!-transformer-procedure val) head 'expression #f stx)]
       [else #f])]))

(define (maybe-expand-ident-macro id)
  (cond
    [(not (and (identifier? id) (syntax-transforming?))) #f]
    [else
     (define val (syntax-local-value id (lambda () #f)))
     (cond
       [(or (not val) (rename-transformer? val) (struct-info? val)) #f]
       [(set!-transformer? val)
        (syntax-local-apply-transformer (set!-transformer-procedure val) id 'expression #f id)]
       [else #f])]))

;; ============================================================================
;; Hygienic expansion context & implicit module tracking
;; ============================================================================

(struct emit-state
  (mod-path
   mod-dir
   used-unsafe-box     ; box of boolean?
   implicit-deps-box)  ; box of (listof string?) canonical paths
  #:transparent)

(struct ectx
  (state
   used-names-box      ; box of (seteq/c symbol?)
   locals              ; list of (cons id-stx unique-sym)
   type-vars           ; list of (cons id-stx sym)
   regions             ; list of (cons id-stx sym)
   loop-labels)        ; (seteq/c symbol?)
  #:transparent)

(define (make-fresh-ectx state)
  (ectx state (box (seteq)) '() '() '() (seteq)))

(define (normalize-base-sym sym)
  ;; Strip Racket's non-deterministic gensym/generate-temporary numeric suffixes
  ;; so expanded output is deterministic across Racket runs.
  (define s (symbol->string sym))
  (cond
    [(not (symbol-interned? sym))
     (string->symbol s)]
    [(regexp-match #px"^([a-zA-Z_][a-zA-Z0-9_-]*?)[0-9]{2,}$" s)
     => (lambda (m)
          ;; Normalize obvious gensym-looking names like `view1234`, `bytes_arr1234`, `rraw123`
          (define stem (cadr m))
          (if (or (string-prefix? stem "bytes_")
                  (string-prefix? stem "view")
                  (string-prefix? stem "ch")
                  (string-prefix? stem "len")
                  (string-prefix? stem "val")
                  (string-prefix? stem "tmp")
                  (string-prefix? stem "g")
                  (string-prefix? stem "rraw")
                  (string-prefix? stem "rmask")
                  (string-prefix? stem "tgt")
                  (string-prefix? stem "raw-")
                  (string-prefix? stem "pat")
                  (string-prefix? stem "kb")
                  (string-prefix? stem "mapped"))
              (string->symbol (string-append stem "_g"))
              sym))]
    [else sym]))

(define (fresh-local-sym! id-stx ctx)
  (define base (normalize-base-sym (syntax-e id-stx)))
  (define used (unbox (ectx-used-names-box ctx)))
  (define sym
    (if (not (set-member? used base))
        base
        (let loop ([n 1])
          (define cand (string->symbol (format "~a$~a" base n)))
          (if (set-member? used cand) (loop (+ n 1)) cand))))
  (set-box! (ectx-used-names-box ctx) (set-add used sym))
  sym)

(define (ectx-bind-local ctx id-stx)
  (define sym (fresh-local-sym! id-stx ctx))
  (values sym (struct-copy ectx ctx [locals (cons (cons id-stx sym) (ectx-locals ctx))])))

(define (ectx-bind-local-exact ctx id-stx)
  (define sym (string->symbol (symbol->string (syntax-e id-stx))))
  (set-box! (ectx-used-names-box ctx) (set-add (unbox (ectx-used-names-box ctx)) sym))
  (struct-copy ectx ctx [locals (cons (cons id-stx sym) (ectx-locals ctx))]))

(define (ectx-lookup-local ctx id-stx)
  (let loop ([ls (ectx-locals ctx)])
    (cond
      [(null? ls) #f]
      [(bound-identifier=? id-stx (caar ls)) (cdar ls)]
      [else (loop (cdr ls))])))

(define (ectx-lookup-region ctx id-stx)
  (let loop ([rs (ectx-regions ctx)])
    (cond
      [(null? rs) #f]
      [(bound-identifier=? id-stx (caar rs)) (cdar rs)]
      [else (loop (cdr rs))])))

(define (ectx-add-loop-label ctx lbl)
  (if lbl
      (struct-copy ectx ctx [loop-labels (set-add (ectx-loop-labels ctx) lbl)])
      ctx))

(define (ectx-clear-loop-labels ctx)
  (struct-copy ectx ctx [loop-labels (seteq)]))

(define (file-lang-head path)
  (with-handlers ([exn:fail? (lambda (_) #f)])
    (call-with-input-file* path
      (lambda (in)
        (let loop ([n 0])
          (define line (read-line in 'any))
          (cond
            [(or (eof-object? line) (> n 40)) #f]
            [else
             (define s (string-trim line))
             (cond
               [(or (string=? s "") (string-prefix? s ";")) (loop (+ n 1))]
               [(string-prefix? s "#lang")
                (define parts (string-split s))
                (and (>= (length parts) 2) (cadr parts))]
               [else #f])]))))))

(define (is-racket-lang? lang)
  (and (string? lang)
       (or (string=? lang "racket")
           (string-prefix? lang "racket/"))))

(define (is-bedrock-family-file? path-str)
  (and (string? path-str)
       (file-exists? path-str)
       (let ([lang (file-lang-head path-str)])
         (and (string? lang)
              (not (is-racket-lang? lang))))))

(define (mpi->bedrock-path mpi)
  (and (module-path-index? mpi)
       (with-handlers ([exn:fail? (lambda (_) #f)])
         (define rmp (module-path-index-resolve mpi))
         (define nm (resolved-module-path-name rmp))
         (define p
           (cond
             [(path? nm) (path->string (simplify-path (path->complete-path nm)))]
             [(and (pair? nm) (path? (car nm)))
              (path->string (simplify-path (path->complete-path (car nm))))]
             [else #f]))
         (and p (is-bedrock-family-file? p) p))))

(define (record-implicit-dep! id-stx state)
  (when (identifier? id-stx)
    (define b (identifier-binding id-stx))
    (when (list? b)
      ;; Prefer nominal-src-mpi (caddr b), which points to the public re-exporting
      ;; facade (`#lang bedrock/package` `main.rkt` or public entry module) rather
      ;; than leaking a private defining submodule into expanded `#lang bedrock` output.
      (define nom-p (and (>= (length b) 3) (mpi->bedrock-path (caddr b))))
      (define p (or nom-p (mpi->bedrock-path (car b))))
      (when (and p (not (equal? p (emit-state-mod-path state))))
        (define cur (unbox (emit-state-implicit-deps-box state)))
        (unless (member p cur)
          (set-box! (emit-state-implicit-deps-box state) (append cur (list p))))))))

;; ============================================================================
;; Syntax -> hygienic datum expansion for Types, Ix, Ip, Exprs, Decls
;; ============================================================================

(define (expand-type ty-stx ctx)
  (define state (ectx-state ctx))
  (cond
    [(identifier? ty-stx)
     (record-implicit-dep! ty-stx state)
     (string->symbol (symbol->string (syntax-e ty-stx)))]
    [(syntax->list ty-stx)
     => (lambda (lst)
          (if (null? lst)
              '()
              (let ([head (car lst)] [rest (cdr lst)])
                (if (not (identifier? head))
                    (syntax->datum ty-stx)
                    (case (syntax-e head)
                      [(Slice)
                       (if (= (length rest) 2)
                           (list 'Slice (expand-type (car rest) ctx) (expand-ix (cadr rest) ctx))
                           (map (lambda (x) (expand-type x ctx)) lst))]
                      [(Array)
                       (if (= (length rest) 2)
                           (begin
                             (when (identifier? (cadr rest))
                               (record-implicit-dep! (cadr rest) state))
                             (list 'Array (expand-type (car rest) ctx) (syntax->datum (cadr rest))))
                           (map (lambda (x) (expand-type x ctx)) lst))]
                      [(Simd)
                       (if (= (length rest) 2)
                           (list 'Simd (expand-type (car rest) ctx) (syntax->datum (cadr rest)))
                           (map (lambda (x) (expand-type x ctx)) lst))]
                      [(Arena)
                       (if (and (= (length rest) 1) (identifier? (car rest)))
                           (list 'Arena (or (ectx-lookup-region ctx (car rest)) (syntax-e (car rest))))
                           (syntax->datum ty-stx))]
                      [(In)
                       (if (and (= (length rest) 2) (identifier? (car rest)))
                           (list 'In
                                 (or (ectx-lookup-region ctx (car rest)) (syntax-e (car rest)))
                                 (expand-type (cadr rest) ctx))
                           (syntax->datum ty-stx))]
                      [(Fn)
                       ;; (Fn [#:no-suspend] [#:send] (param ...) -> ret)
                       (let loop ([xs rest] [quals '()])
                         (cond
                           [(and (pair? xs) (or (kw=? (car xs) '#:no-suspend)
                                                (kw=? (car xs) '#:send)))
                            (loop (cdr xs) (cons (syntax->datum (car xs)) quals))]
                           [(= (length xs) 3)
                            (let* ([p-stxs (or (syntax->list (car xs)) '())]
                                   [fn-ctx
                                    (for/fold ([pc ctx]) ([ps (in-list p-stxs)])
                                      (define pl (syntax->list ps))
                                      (if (and pl (= (length pl) 3) (identifier? (car pl)) (sym=? (cadr pl) ':))
                                          (ectx-bind-local-exact pc (car pl))
                                          pc))]
                                   [out-ps
                                    (for/list ([ps (in-list p-stxs)])
                                      (expand-param-spec ps fn-ctx))])
                              `(Fn ,@(reverse quals) ,out-ps -> ,(expand-type (caddr xs) fn-ctx)))]
                           [else (syntax->datum ty-stx)]))]
                      [(CFn)
                       ;; (CFn (T1 ...) -> R)
                       (if (= (length rest) 3)
                           (let ([p-stxs (or (syntax->list (car rest)) '())])
                             (list 'CFn
                                   (map (lambda (t) (expand-type t ctx)) p-stxs)
                                   '->
                                   (expand-type (caddr rest) ctx)))
                           (syntax->datum ty-stx))]
                      [(Ref Mut Ptr Box Shared AtomicPtr MaybeUninit Actor)
                       (cons (syntax-e head) (map (lambda (t) (expand-type t ctx)) rest))]
                      [else
                       (record-implicit-dep! head state)
                       (cons (syntax-e head) (map (lambda (t) (expand-type t ctx)) rest))])))))]
    [else (syntax->datum ty-stx)]))

(define (expand-param-spec ps ctx)
  (define pl (syntax->list ps))
  (cond
    [(and pl (= (length pl) 3) (identifier? (car pl)) (sym=? (cadr pl) ':))
     (list (or (ectx-lookup-local ctx (car pl)) (syntax-e (car pl)))
           ':
           (expand-type (caddr pl) ctx))]
    [else (expand-type ps ctx)]))

(define (expand-ix ix-stx ctx)
  (define d (syntax-e ix-stx))
  (cond
    [(exact-integer? d) d]
    [(identifier? ix-stx)
     (or (ectx-lookup-local ctx ix-stx)
         (begin
           (record-implicit-dep! ix-stx (ectx-state ctx))
           (syntax-e ix-stx)))]
    [(syntax->list ix-stx)
     => (lambda (lst)
          (if (null? lst)
              '()
              (let ([head (car lst)] [args (cdr lst)])
                (case (and (identifier? head) (syntax-e head))
                  [(field)
                   (list 'field (expand-ix (car args) ctx) (syntax-e (cadr args)))]
                  [(sizeof)
                   (list 'sizeof (expand-type (car args) ctx))]
                  [(zext sext trunc)
                   (list (syntax-e head) (expand-type (car args) ctx) (expand-ix (cadr args) ctx))]
                  [else
                   (cons (syntax->datum head) (map (lambda (a) (expand-ix a ctx)) args))]))))]
    [else (syntax->datum ix-stx)]))

(define (expand-ip ip-stx ctx)
  (define d (syntax-e ip-stx))
  (cond
    [(boolean? d) d]
    [(identifier? ip-stx) (syntax-e ip-stx)]
    [(syntax->list ip-stx)
     => (lambda (lst)
          (if (null? lst)
              '()
              (let ([head (car lst)] [args (cdr lst)])
                (case (and (identifier? head) (syntax-e head))
                  [(and or not)
                   (cons (syntax-e head) (map (lambda (a) (expand-ip a ctx)) args))]
                  [(no-ovf)
                   (list 'no-ovf (syntax->datum (car args))
                         (expand-ix (cadr args) ctx) (expand-ix (caddr args) ctx))]
                  [else
                   (cons (syntax->datum head) (map (lambda (a) (expand-ix a ctx)) args))]))))]
    [else (syntax->datum ip-stx)]))

(define (statement-var-form? stx ctx)
  (define lst (syntax->list stx))
  (and lst
       (>= (length lst) 2)
       (identifier? (car lst))
       (eq? (syntax-e (car lst)) 'var)
       (not (ectx-lookup-local ctx (car lst)))
       (let ([first-arg (syntax->list (cadr lst))])
         (and first-arg
              (pair? first-arg)
              (identifier? (car first-arg))))))

(define (statement-let-form? stx ctx)
  (define lst (syntax->list stx))
  (and lst
       (>= (length lst) 2)
       (identifier? (car lst))
       (memq (syntax-e (car lst)) '(let let*))
       (not (ectx-lookup-local ctx (car lst)))
       (let ([first-arg (syntax->list (cadr lst))])
         (and first-arg
              (pair? first-arg)
              (identifier? (car first-arg))))))

(define (expand-let-bindings bind-stxs sequential? ctx)
  (cond
    [sequential?
     (define-values (rev-bs final-ctx)
       (for/fold ([acc '()] [pc ctx]) ([bs (in-list bind-stxs)])
         (define bl (syntax->list bs))
         (match bl
           [(list id init)
            (define init-d (expand-expr init pc))
            (define-values (sym pc2) (ectx-bind-local pc id))
            (values (cons (list sym init-d) acc) pc2)]
           [(list id col ty init)
            #:when (sym=? col ':)
            (define ty-d (expand-type ty pc))
            (define init-d (expand-expr init pc))
            (define-values (sym pc2) (ectx-bind-local pc id))
            (values (cons (list sym ': ty-d init-d) acc) pc2)]
           [_ (values (cons (syntax->datum bs) acc) pc)])))
     (values (reverse rev-bs) final-ctx)]
    [else
     (define parsed
       (for/list ([bs (in-list bind-stxs)])
         (define bl (syntax->list bs))
         (match bl
           [(list id init) (list id #f (expand-expr init ctx))]
           [(list id col ty init)
            #:when (sym=? col ':)
            (list id (expand-type ty ctx) (expand-expr init ctx))]
           [_ (list #f #f (syntax->datum bs))])))
     (define-values (rev-bs final-ctx)
       (for/fold ([acc '()] [pc ctx]) ([p (in-list parsed)])
         (if (car p)
             (let-values ([(sym pc2) (ectx-bind-local pc (car p))])
               (define entry
                 (if (cadr p)
                     (list sym ': (cadr p) (caddr p))
                     (list sym (caddr p))))
               (values (cons entry acc) pc2))
             (values (cons (caddr p) acc) pc))))
     (values (reverse rev-bs) final-ctx)]))

(define (statement-use-view-form? stx ctx)
  (define lst (syntax->list stx))
  (and lst
       (>= (length lst) 2)
       (identifier? (car lst))
       (eq? (syntax-e (car lst)) 'use-view)
       (not (ectx-lookup-local ctx (car lst)))))

(define (statement-let-else-form? stx ctx)
  (define lst (syntax->list stx))
  (and lst
       (>= (length lst) 3)
       (identifier? (car lst))
       (eq? (syntax-e (car lst)) 'let-else)
       (not (ectx-lookup-local ctx (car lst)))
       (let ([rest (if (or (kw=? (cadr lst) '#:ref) (kw=? (cadr lst) '#:mut))
                       (cddr lst)
                       (cdr lst))])
         (= (length rest) 2))))

;; Expands a match pattern. Returns it with the context that holds its variables. Every
;; alternative of an `or` binds the same variables, so the later ones take the names that
;; the first one got: `reuse` lists those as (id . name).
(define (expand-pat pat ctx top? [reuse '()])
  (define state (ectx-state ctx))
  (define d (syntax-e pat))
  (define (expand-args stxs)
    (for/fold ([acc '()] [cur ctx] #:result (values (reverse acc) cur)) ([a (in-list stxs)])
      (define-values (ad next) (expand-pat a cur #f reuse))
      (values (cons ad acc) next)))
  (cond
    [(or (number? d) (boolean? d) (char? d))
     (values d ctx)]
    [(or (sym=? pat '_) (and top? (sym=? pat 'else)))
     (values d ctx)]
    [(identifier? pat)
     (define s (symbol->string d))
     (cond
       [(and (> (string-length s) 0) (char-upper-case? (string-ref s 0)))
        (record-implicit-dep! pat state)
        (values d ctx)]
       [(assoc pat reuse bound-identifier=?)
        => (lambda (known)
             (values (cdr known)
                     (struct-copy ectx ctx [locals (cons known (ectx-locals ctx))])))]
       [else (ectx-bind-local ctx pat)])]
    [else
     (define pl (syntax->list pat))
     (define head (car pl))
     (cond
       [(and (sym=? head 'or) (pair? (cdr pl)))
        (define-values (first-d first-ctx) (expand-pat (cadr pl) ctx top? reuse))
        (define first-vars
          (take (ectx-locals first-ctx)
                (- (length (ectx-locals first-ctx)) (length (ectx-locals ctx)))))
        (define other-ds
          (for/list ([a (in-list (cddr pl))])
            (define-values (ad _ctx) (expand-pat a ctx top? first-vars))
            ad))
        (values (list* 'or first-d other-ds) first-ctx)]
       [else
        (unless (or (sym=? head 'or) (sym=? head 'box))
          (record-implicit-dep! head state))
        (define-values (arg-ds arg-ctx) (expand-args (cdr pl)))
        (values (cons (syntax-e head) arg-ds) arg-ctx)])]))

(define (expand-let-else-form args trailing-stxs ctx stx)
  (define-values (mode-kw rest)
    (cond
      [(and (pair? args) (kw=? (car args) '#:ref)) (values (list '#:ref) (cdr args))]
      [(and (pair? args) (kw=? (car args) '#:mut)) (values (list '#:mut) (cdr args))]
      [else (values '() args)]))
  (when (< (length rest) 2)
    (raise-syntax-error 'let-else "expected `([pat expr]) else-expr [body ...]`" stx))
  (define raw-bind (syntax->list (car rest)))
  (define bind
    (cond
      [(and raw-bind (= (length raw-bind) 2)) raw-bind]
      [(and raw-bind (= (length raw-bind) 1)
            (let ([inner (syntax->list (car raw-bind))])
              (and inner (= (length inner) 2))))
       (syntax->list (car raw-bind))]
      [else (raise-syntax-error 'let-else "expected `([pat expr])` or `(pat expr)` binding" stx (car rest))]))
  (define pat (car bind))
  (define target-d (expand-expr (cadr bind) ctx))
  (define else-d (expand-expr (cadr rest) ctx))
  (define-values (pat-d body-ctx) (expand-pat pat ctx #t))
  (define body-stxs (or trailing-stxs (cddr rest)))
  (define body-ds (if (null? body-stxs) (list '(void)) (expand-body body-stxs body-ctx)))
  `(let-else ,@mode-kw ([,pat-d ,target-d]) ,else-d ,@body-ds))

(define (desugar-use-view-to-let-view stx body-stxs)
  (define lst (syntax->list stx))
  (define-values (mut? binds)
    (if (and (>= (length lst) 2) (kw=? (cadr lst) '#:mut))
        (values #t (cddr lst))
        (values #f (cdr lst))))
  (when (null? binds)
    (raise-syntax-error 'use-view "expected at least one binding" stx))
  (define (wrap-lv lhs view body loc-stx)
    (if mut?
        (quasisyntax/loc loc-stx (let-view #:mut ([#,lhs #,view]) #,@body))
        (quasisyntax/loc loc-stx (let-view ([#,lhs #,view]) #,@body))))
  (define (pure-field-step step-stx)
    (cond
      [(identifier? step-stx)
       (case (syntax-e step-stx)
         [(shared-deref box-deref in-deref maybe-uninit-deref array-slice) #f]
         [else step-stx])]
      [else
       (define sl (syntax->list step-stx))
       (and sl (= (length sl) 2)
            (identifier? (car sl)) (eq? (syntax-e (car sl)) 'field)
            (identifier? (cadr sl))
            (cadr sl))]))
  (define (step->view cur-stx step-stx last?)
    (cond
      [(identifier? step-stx)
       (case (syntax-e step-stx)
         [(shared-deref) (quasisyntax/loc step-stx (shared-deref #,cur-stx))]
         [(box-deref)    (quasisyntax/loc step-stx (box-deref #,cur-stx))]
         [(in-deref)           (quasisyntax/loc step-stx (in-deref #,cur-stx))]
         [(maybe-uninit-deref) (quasisyntax/loc step-stx (maybe-uninit-deref #,cur-stx))]
         [(array-slice)        (quasisyntax/loc step-stx (array-slice #,cur-stx))]
         [else           (quasisyntax/loc step-stx (field #,cur-stx #,step-stx))])]
      [else
       (define sl (syntax->list step-stx))
       (unless (and sl (pair? sl) (identifier? (car sl)))
         (raise-syntax-error 'use-view "invalid view projection step" stx step-stx))
       (define op (syntax-e (car sl)))
       (define args (cdr sl))
       (when (and (eq? op 'split-at) (not last?))
         (raise-syntax-error 'use-view "`(split-at k)` may only appear as the final step" stx step-stx))
       (quasisyntax/loc step-stx (#,(car sl) #,cur-stx #,@args))]))
  (define (expand-chain target-lhs base-stx steps body)
    (let loop ([cur base-stx] [ss steps])
      (define pf (pure-field-step (car ss)))
      (cond
        [pf
         (let fold-fields ([fexpr (quasisyntax/loc (car ss) (field #,cur #,pf))]
                           [last-stx (car ss)]
                           [rest (cdr ss)])
           (define next-pf (and (pair? rest) (pure-field-step (car rest))))
           (cond
             [next-pf
              (fold-fields (quasisyntax/loc (car rest) (field #,fexpr #,next-pf))
                           (car rest)
                           (cdr rest))]
             [(null? rest)
              (wrap-lv target-lhs fexpr body last-stx)]
             [else
              (define tmp-id (generate-temporary 'view))
              (define inner (loop tmp-id rest))
              (wrap-lv tmp-id fexpr (list inner) last-stx)]))]
        [(null? (cdr ss))
         (wrap-lv target-lhs (step->view cur (car ss) #t) body (car ss))]
        [else
         (define tmp-id (generate-temporary 'view))
         (define inner (loop tmp-id (cdr ss)))
         (wrap-lv tmp-id (step->view cur (car ss) #f) (list inner) (car ss))])))
  (define (expand-binding bind-stx body)
    (define bl (syntax->list bind-stx))
    (unless (and bl (>= (length bl) 2))
      (raise-syntax-error 'use-view "expected `[x view-expr]` or `[x base -> step ...]`" stx bind-stx))
    (cond
      [(= (length bl) 2)
       (wrap-lv (car bl) (cadr bl) body bind-stx)]
      [(and (>= (length bl) 4) (sym=? (caddr bl) '->))
       (expand-chain (car bl) (cadr bl) (cdddr bl) body)]
      [else
       (raise-syntax-error 'use-view "expected `[x view-expr]` or `[x base -> step ...]`" stx bind-stx)]))
  (let loop ([bs binds])
    (if (null? (cdr bs))
        (expand-binding (car bs) body-stxs)
        (expand-binding (car bs) (list (loop (cdr bs)))))))

(define (expand-body expr-stxs ctx)
  ;; Expand a sequence of body expressions, flattening statement-style `(var ...)`
  ;; into block-style `(var ([...]) rest ...)` so subsequent expressions see the
  ;; renamed bindings cleanly. Also expands top-of-statement macros first!
  (let loop ([es expr-stxs] [acc '()])
    (cond
      [(null? es)
       (define rev (reverse acc))
       (if (null? rev) (list '(void)) rev)]
      [else
       (define cur (car es))
       ;; If statement is a macro invocation (not a local/kernel/prim), expand it first
       (define cur-expanded
         (let expand-stmt ([s cur])
           (define lst (syntax->list s))
           (cond
             [(and lst (pair? lst) (identifier? (car lst)))
              (define h (car lst))
              (define hsym (syntax-e h))
              (cond
                [(ectx-lookup-local ctx h) s]
                [(and (hash-has-key? unsafe-template-ids hsym) (authorized-unsafe-id? h)) s]
                [(set-member? kernel-expr-heads hsym) s]
                [(set-member? safe-prim-ops hsym) s]
                [(maybe-expand-macro s h) => expand-stmt]
                [else s])]
             [else s])))
       (cond
         [(statement-use-view-form? cur-expanded ctx)
          (define rest-stxs (if (null? (cdr es)) (list #'(void)) (cdr es)))
          (define lv-stx (desugar-use-view-to-let-view cur-expanded rest-stxs))
          (append (reverse acc) (list (expand-expr lv-stx ctx)))]
         [(statement-let-else-form? cur-expanded ctx)
          (define le-args (cdr (syntax->list cur-expanded)))
          (define le-form (expand-let-else-form le-args (cdr es) ctx cur-expanded))
          (append (reverse acc) (list le-form))]
         [(statement-var-form? cur-expanded ctx)
          (define vargs (cdr (syntax->list cur-expanded)))
          (define-values (bs next-ctx) (expand-let-bindings vargs #t ctx))
          (define rest-ds (if (null? (cdr es)) (list '(void)) (expand-body (cdr es) next-ctx)))
          (define var-form `(var ,bs ,@rest-ds))
          (append (reverse acc) (list var-form))]
         [(statement-let-form? cur-expanded ctx)
          (define largs (cdr (syntax->list cur-expanded)))
          (define-values (bs next-ctx) (expand-let-bindings largs #t ctx))
          (define rest-ds (if (null? (cdr es)) (list '(void)) (expand-body (cdr es) next-ctx)))
          (define let-form `(let* ,bs ,@rest-ds))
          (append (reverse acc) (list let-form))]
         ;; If a macro expanded into `(begin s1 s2 ...)` containing a statement-var/use-view, splice it.
         ;; Preserve explicit user-written `(begin ...)` blocks as lexical scopes!
         [(and (not (eq? cur-expanded cur))
               (let ([lst (syntax->list cur-expanded)])
                 (and lst (pair? lst) (identifier? (car lst)) (eq? (syntax-e (car lst)) 'begin)
                      (not (ectx-lookup-local ctx (car lst))))))
          (loop (append (cdr (syntax->list cur-expanded)) (cdr es)) acc)]
         [else
          (loop (cdr es) (cons (expand-expr cur-expanded ctx) acc))])])))

(define (expand-view view-stx ctx)
  (define lst (syntax->list view-stx))
  (define head (car lst))
  (define args (cdr lst))
  (case (syntax-e head)
    [(field)
     (list 'field (expand-expr (car args) ctx) (syntax-e (cadr args)))]
    [(slice-at)
     (list 'slice-at (expand-expr (car args) ctx) (expand-expr (cadr args) ctx))]
    [(sub-slice)
     (list 'sub-slice (expand-expr (car args) ctx) (expand-expr (cadr args) ctx) (expand-expr (caddr args) ctx))]
    [(split-at)
     (list 'split-at (expand-expr (car args) ctx) (expand-expr (cadr args) ctx))]
    [(array-slice box-deref shared-deref in-deref maybe-uninit-deref)
     (list (syntax-e head) (expand-expr (car args) ctx))]
    [(static-ref)
     (record-implicit-dep! (car args) (ectx-state ctx))
     (list 'static-ref (syntax-e (car args)))]
    [(slice-lit)
     (define d (syntax-e (car args)))
     (list 'slice-lit (if (string? d) (string->bytes/utf-8 d) d))]
    [else (syntax->datum view-stx)]))

(define (expand-prim-expr op args ctx)
  (cond
    [(eq? op 'cpu-has?)
     (cons 'cpu-has? (map syntax->datum args))]
    [(or (eq? op 'null-ptr) (eq? op 'cfn-null))
     (if (null? args)
         (list op)
         (list op (expand-type (car args) ctx)))]
    [(set-member? atomic-order-ops op)
     (cond
       [(and (>= (length args) 2) (kw=? (car args) '#:order))
        `(,op #:order ,(syntax->datum (cadr args))
              ,@(map (lambda (a) (expand-expr a ctx)) (cddr args)))]
       [(and (>= (length args) 2) (kw=? (list-ref args (- (length args) 2)) '#:order))
        `(,op ,@(map (lambda (a) (expand-expr a ctx)) (take args (- (length args) 2)))
              #:order ,(syntax->datum (last args)))]
       [else
        `(,op ,@(map (lambda (a) (expand-expr a ctx)) args))])]
    [(set-member? typed-prim-ops op)
     `(,op ,(expand-type (car args) ctx)
           ,@(map (lambda (a) (expand-expr a ctx)) (cdr args)))]
    [(eq? op 'simd-shuffle)
     ;; Supports both `(simd-shuffle a b i0 i1 ...)` and `(simd-shuffle a b (i0 i1 ...))`
     (define tail-args (cddr args))
     (if (and (= (length tail-args) 1) (list? (syntax->datum (car tail-args))))
         `(simd-shuffle ,(expand-expr (car args) ctx)
                        ,(expand-expr (cadr args) ctx)
                        ,(syntax->datum (car tail-args)))
         `(simd-shuffle ,(expand-expr (car args) ctx)
                        ,(expand-expr (cadr args) ctx)
                        ,@(map syntax->datum tail-args)))]
    [else
     (cons op (map (lambda (a) (expand-expr a ctx)) args))]))

(define (expand-expr stx ctx)
  (define state (ectx-state ctx))
  (define d (syntax-e stx))
  (cond
    [(or (exact-integer? d) (flonum? d) (boolean? d)) d]
    [(identifier? stx)
     (cond
       [(ectx-lookup-local ctx stx) => values]
       [(maybe-expand-ident-macro stx) => (lambda (exp) (expand-expr exp ctx))]
       [else
        (record-implicit-dep! stx state)
        (string->symbol (symbol->string (syntax-e stx)))])]
    [(pair? d)
     ;; Handle dotted `(#%datum . val)` produced by some Racket macros
     (when (and (identifier? (car d)) (eq? (syntax-e (car d)) '#%datum) (not (syntax->list stx)))
       (void))
     (cond
       [(and (identifier? (car d)) (eq? (syntax-e (car d)) '#%datum) (not (syntax->list stx)))
        (syntax->datum (cdr d))]
       [else
        (define lst (syntax->list stx))
        (if (or (not lst) (null? lst))
            (syntax->datum stx)
            (let* ([head (car lst)]
                   [args (cdr lst)])
              (if (not (identifier? head))
                  (syntax->datum stx)
                  (let ([hsym (syntax-e head)]
                        [local-callee (ectx-lookup-local ctx head)])
                    (cond
                      [local-callee
                       (cons local-callee (map (lambda (a) (expand-expr a ctx)) args))]
                      [(hash-has-key? unsafe-template-ids hsym)
                       (cond
                         [(authorized-unsafe-id? head)
                          (set-box! (emit-state-used-unsafe-box state) #t)
                          (if (eq? hsym 'unsafe)
                              `(unsafe ,@(expand-body args ctx))
                              (expand-prim-expr hsym args ctx))]
                         [(maybe-expand-macro stx head) => (lambda (exp) (expand-expr exp ctx))]
                         [else
                          (error 'bedrock
                                 "bedrock [parse]: ~a: unauthorized use of `~a` (add `(require bedrock/unsafe)`)"
                                 (or (syntax-source head) (emit-state-mod-path state) "<unknown>")
                                 hsym)])]
                      [(set-member? kernel-expr-heads hsym)
                       (expand-kernel-form hsym args ctx stx)]
                      [(set-member? safe-prim-ops hsym)
                       (expand-prim-expr hsym args ctx)]
                      [(maybe-expand-macro stx head)
                       => (lambda (exp) (expand-expr exp ctx))]
                      [else
                       (record-implicit-dep! head state)
                       (if (and (>= (length args) 2) (kw=? (car args) '#:types))
                           `(,hsym #:types ,(map (lambda (t) (expand-type t ctx)) (or (syntax->list (cadr args)) '()))
                                   ,@(map (lambda (a) (expand-expr a ctx)) (cddr args)))
                           `(,hsym ,@(map (lambda (a) (expand-expr a ctx)) args)))])))))])]
    [else (syntax->datum stx)]))

(define (expand-kernel-form hsym args ctx stx)
  (define state (ectx-state ctx))
  (case hsym
    [(void) '(void)]
    [(#%datum) (expand-expr (car args) ctx)]
    [(#%plain-app) (expand-expr (datum->syntax stx args stx) ctx)]
    [(let-values)
     `(begin ,@(expand-body (cdr args) ctx))]
    [(begin)
     (define body (expand-body args ctx))
     (if (= (length body) 1) (car body) `(begin ,@body))]
    [(let let*)
     (define first-lst (syntax->list (car args)))
     (cond
       [(and first-lst (pair? first-lst) (identifier? (car first-lst)))
        (define-values (bs _nc) (expand-let-bindings args #t ctx))
        `(let* ,bs (void))]
       [else
        (define bind-stxs (or (syntax->list (car args)) '()))
        (define seq? (eq? hsym 'let*))
        (define-values (bs body-ctx) (expand-let-bindings bind-stxs seq? ctx))
        `(,hsym ,bs ,@(expand-body (cdr args) body-ctx))])]
    [(var)
     (define first-lst (syntax->list (car args)))
     (cond
       [(and first-lst (pair? first-lst) (identifier? (car first-lst)))
        (define-values (bs _nc) (expand-let-bindings args #t ctx))
        `(var ,bs (void))]
       [else
        (define bind-stxs (or (syntax->list (car args)) '()))
        (define-values (bs body-ctx) (expand-let-bindings bind-stxs #t ctx))
        `(var ,bs ,@(expand-body (cdr args) body-ctx))])]
    [(set!)
     (list 'set! (expand-expr (car args) ctx) (expand-expr (cadr args) ctx))]
    [(return)
     (if (null? args) '(return) (list 'return (expand-expr (car args) ctx)))]
    [(if)
     (list 'if (expand-expr (car args) ctx) (expand-expr (cadr args) ctx) (expand-expr (caddr args) ctx))]
    [(ignore)
     (list 'ignore (expand-expr (car args) ctx))]
    [(when unless)
     `(,hsym ,(expand-expr (car args) ctx) ,@(expand-body (cdr args) ctx))]
    [(cond)
     `(cond ,@(for/list ([cstx (in-list args)])
                (define cl (syntax->list cstx))
                (if (sym=? (car cl) 'else)
                    `(else ,@(expand-body (cdr cl) ctx))
                    `(,(expand-expr (car cl) ctx) ,@(expand-body (cdr cl) ctx)))))]
    [(lambda)
     (define param-stxs (or (syntax->list (car args)) '()))
     (define parsed-ps
       (for/list ([ps (in-list param-stxs)])
         (if (identifier? ps)
             (list ps #f)
             (let ([pl (syntax->list ps)])
               (list (car pl) (caddr pl))))))
     (define-values (rev-syms lam-ctx)
       (for/fold ([acc '()] [pc ctx]) ([sp (in-list parsed-ps)])
         (define-values (sym pc2) (ectx-bind-local pc (car sp)))
         (values (cons sym acc) pc2)))
     (define out-params
       (for/list ([sp (in-list parsed-ps)] [sym (in-list (reverse rev-syms))])
         (if (cadr sp)
             (list sym ': (expand-type (cadr sp) lam-ctx))
             sym)))
     `(lambda ,out-params ,@(expand-body (cdr args) (ectx-clear-loop-labels lam-ctx)))]
    [(use-view)
     (expand-expr (desugar-use-view-to-let-view stx (list #'(void))) ctx)]
    [(let-view)
     (define-values (mut? rest)
       (if (and (pair? args) (kw=? (car args) '#:mut))
           (values #t (cdr args))
           (values #f args)))
     (define bind-stxs (or (syntax->list (car rest)) '()))
     ;; Expand bindings sequentially so each binding sees previous view bindings
     (let loop ([bs bind-stxs] [pc ctx] [out-bs '()])
       (cond
         [(null? bs)
          (define body (expand-body (cdr rest) pc))
          (if mut?
              `(let-view #:mut ,(reverse out-bs) ,@body)
              `(let-view ,(reverse out-bs) ,@body))]
         [else
          (define bl (syntax->list (car bs)))
          (define-values (id-stxs flat-multi? view-stx)
            (if (> (length bl) 2)
                (values (drop-right bl 1) #t (last bl))
                (let ([lhs (car bl)])
                  (values (if (identifier? lhs) (list lhs) (syntax->list lhs)) #f (cadr bl)))))
          (define view-lst (syntax->list view-stx))
          (define vhead (car view-lst))
          (define local-callee (ectx-lookup-local pc vhead))
          (define view-d
            (cond
              [(and (not local-callee) (set-member? builtin-view-heads (syntax-e vhead)))
               (expand-view view-stx pc)]
              [else
               (define vargs (cdr view-lst))
               (define vhead-d (or local-callee
                                   (begin (record-implicit-dep! vhead state) (syntax-e vhead))))
               (if (and (>= (length vargs) 2) (kw=? (car vargs) '#:types))
                   `(,vhead-d #:types ,(map (lambda (t) (expand-type t pc)) (or (syntax->list (cadr vargs)) '()))
                              ,@(map (lambda (a) (expand-expr a pc)) (cddr vargs)))
                   `(,vhead-d ,@(map (lambda (a) (expand-expr a pc)) vargs)))]))
          (define-values (rev-syms pc2)
            (for/fold ([acc '()] [p pc]) ([id (in-list id-stxs)])
              (define-values (sym p2) (ectx-bind-local p id))
              (values (cons sym acc) p2)))
          (define syms (reverse rev-syms))
          (define bind-d
            (cond
              [flat-multi? (append syms (list view-d))]
              [(identifier? (car bl)) (list (car syms) view-d)]
              [else (list syms view-d)]))
          (loop (cdr bs) pc2 (cons bind-d out-bs))]))]
    [(for-index)
     (define hdr (syntax->list (car args)))
     (define bl (syntax->list (car hdr)))
     (define ivar-id (car bl))
     (define bound-d (expand-expr (cadr bl) ctx))
     (define-values (ivar-sym body-ctx) (ectx-bind-local ctx ivar-id))
     `(for-index ([,ivar-sym ,bound-d]) ,@(expand-body (cdr args) body-ctx))]
    [(loop)
     (define-values (lbl rest-after-lbl)
       (if (identifier? (car args))
           (values (syntax-e (car args)) (cdr args))
           (values #f args)))
     (define bind-stxs (or (syntax->list (car rest-after-lbl)) '()))
     (define-values (bs loop-ctx0) (expand-let-bindings bind-stxs #f ctx))
     (define loop-ctx (ectx-add-loop-label loop-ctx0 lbl))
     (define-values (clause-part rest-body)
       (let loop ([xs (cdr rest-after-lbl)] [acc '()])
         (cond
           [(and (>= (length xs) 2) (kw=? (car xs) '#:invariant))
            (loop (cddr xs) (append acc (list '#:invariant (expand-ip (cadr xs) loop-ctx))))]
           [(and (>= (length xs) 2) (kw=? (car xs) '#:decreases))
            (loop (cddr xs) (append acc (list '#:decreases (expand-ix (cadr xs) loop-ctx))))]
           [else (values acc xs)])))
     `(loop ,@(if lbl (list lbl) '()) ,bs ,@clause-part ,@(expand-body rest-body loop-ctx))]
    [(while)
     (define-values (lbl rest1)
       (if (and (>= (length args) 2) (kw=? (car args) '#:label))
           (values (syntax-e (cadr args)) (cddr args))
           (values #f args)))
     (define cond-d (expand-expr (car rest1) ctx))
     (define loop-ctx (ectx-add-loop-label ctx lbl))
     (define-values (clause-part rest-body)
       (let loop ([xs (cdr rest1)] [acc '()])
         (cond
           [(and (>= (length xs) 2) (kw=? (car xs) '#:invariant))
            (loop (cddr xs) (append acc (list '#:invariant (expand-ip (cadr xs) loop-ctx))))]
           [(and (>= (length xs) 2) (kw=? (car xs) '#:decreases))
            (loop (cddr xs) (append acc (list '#:decreases (expand-ix (cadr xs) loop-ctx))))]
           [else (values acc xs)])))
     `(while ,@(if lbl (list '#:label lbl) '()) ,cond-d ,@clause-part ,@(expand-body rest-body loop-ctx))]
    [(recur continue break)
     (define-values (lbl-part arg-stxs)
       (cond
         [(and (>= (length args) 2) (kw=? (car args) '#:label))
          (values (list '#:label (syntax-e (cadr args))) (cddr args))]
         [(and (pair? args) (identifier? (car args))
               (set-member? (ectx-loop-labels ctx) (syntax-e (car args))))
          (values (list (syntax-e (car args))) (cdr args))]
         [else (values '() args)]))
     `(,hsym ,@lbl-part ,@(map (lambda (a) (expand-expr a ctx)) arg-stxs))]
    [(perform)
     (record-implicit-dep! (car args) state)
     `(perform ,(syntax-e (car args)) ,@(map (lambda (a) (expand-expr a ctx)) (cdr args)))]
    [(handle)
     (define body-d (expand-expr (car args) ctx))
     (define clauses
       (for/list ([cstx (in-list (cdr args))])
         (define cl (syntax->list cstx))
         (define pat (syntax->list (car cl)))
         (define eid (car pat))
         (record-implicit-dep! eid state)
         (define var-ids (cdr pat))
         (define-values (rev-vars c-ctx)
           (for/fold ([acc '()] [pc ctx]) ([vid (in-list var-ids)])
             (define-values (sym pc2) (ectx-bind-local pc vid))
             (values (cons sym acc) pc2)))
         `((,(syntax-e eid) ,@(reverse rev-vars)) ,@(expand-body (cdr cl) c-ctx))))
     `(handle ,body-d ,@clauses)]
    [(match)
     (define-values (mode-kw rest)
       (cond
         [(and (pair? args) (kw=? (car args) '#:ref)) (values (list '#:ref) (cdr args))]
         [(and (pair? args) (kw=? (car args) '#:mut)) (values (list '#:mut) (cdr args))]
         [else (values '() args)]))
     (define target-d (expand-expr (car rest) ctx))
     (define arms
       (for/list ([astx (in-list (cdr rest))])
         (define al (syntax->list astx))
         (define-values (pat-d a-ctx) (expand-pat (car al) ctx #t))
         (if (and (>= (length al) 4) (kw=? (cadr al) '#:when))
             `(,pat-d #:when ,(expand-expr (caddr al) a-ctx) ,@(expand-body (cdddr al) a-ctx))
             `(,pat-d ,@(expand-body (cdr al) a-ctx)))))
     `(match ,@mode-kw ,target-d ,@arms)]
    [(let-else)
     (expand-let-else-form args #f ctx stx)]
    [(try?)
     (list 'try? (expand-expr (car args) ctx))]
    [(try-or)
     (record-implicit-dep! (cadr args) state)
     (list 'try-or (expand-expr (car args) ctx) (syntax-e (cadr args)))]
    [(switch)
     (define (expand-sw-key kstx)
       (cond
         [(identifier? kstx)
          (record-implicit-dep! kstx state)
          (syntax-e kstx)]
         [else (syntax->datum kstx)]))
     (define target-d (expand-expr (car args) ctx))
     (define arms
       (for/list ([astx (in-list (cdr args))])
         (define al (syntax->list astx))
         (define pat (car al))
         (define pat-d
           (cond
             [(or (sym=? pat '_) (sym=? pat 'else)) (syntax-e pat)]
             [(identifier? pat) (expand-sw-key pat)]
             [(syntax->list pat)
              => (lambda (kl)
                   (if (and (= (length kl) 2)
                            (sym=? (car kl) '-)
                            (exact-integer? (syntax->datum (cadr kl))))
                       (syntax->datum pat)
                       (map expand-sw-key kl)))]
             [else (syntax->datum pat)]))
         `(,pat-d ,@(expand-body (cdr al) ctx))))
     `(switch ,target-d ,@arms)]

    [(dispatch tail-dispatch)
     (define tbl-stx (car args))
     (record-implicit-dep! tbl-stx state)
     (define idx-d (expand-expr (cadr args) ctx))
     (define arg-ds (map (lambda (a) (expand-expr a ctx)) (cddr args)))
     `(,hsym ,(syntax-e tbl-stx) ,idx-d ,@arg-ds)]

    [(tail-call)
     (define fn-stx (car args))
     (record-implicit-dep! fn-stx state)
     (define rest-args (cdr args))
     (cond
       [(and (>= (length rest-args) 2) (kw=? (car rest-args) '#:types))
        (define ts (map (lambda (t) (expand-type t ctx)) (or (syntax->list (cadr rest-args)) '())))
        (define arg-ds (map (lambda (a) (expand-expr a ctx)) (cddr rest-args)))
        `(tail-call ,(syntax-e fn-stx) #:types ,ts ,@arg-ds)]
       [else
        (define arg-ds (map (lambda (a) (expand-expr a ctx)) rest-args))
        `(tail-call ,(syntax-e fn-stx) ,@arg-ds)])]
    [(defer)
     `(defer ,(expand-expr (car args) ctx) ,@(expand-body (cdr args) ctx))]
    [(assert)
     (list 'assert (expand-ip (car args) ctx))]
    [(sizeof)
     (list 'sizeof (expand-type (car args) ctx))]
    [(static-ref tls-get)
     (record-implicit-dep! (car args) state)
     (list hsym (syntax-e (car args)))]
    [(tls-set!)
     (record-implicit-dep! (car args) state)
     (list 'tls-set! (syntax-e (car args)) (expand-expr (cadr args) ctx))]
    [(cfn-ref)
     (record-implicit-dep! (car args) state)
     (list 'cfn-ref (syntax-e (car args)))]
    [(with-arena)
     (define rid (car (syntax->list (car args))))
     (define-values (rsym c1) (ectx-bind-local ctx rid))
     (define c2 (struct-copy ectx c1 [regions (cons (cons rid rsym) (ectx-regions c1))]))
     `(with-arena (,rsym) ,@(expand-body (cdr args) c2))]
    [(with-epoch)
     `(with-epoch ,@(expand-body args ctx))]
    [(field)
     (list 'field (expand-expr (car args) ctx) (syntax-e (cadr args)))]
    [(set-field! replace-field!)
     (list hsym (expand-expr (car args) ctx) (syntax-e (cadr args)) (expand-expr (caddr args) ctx))]
    [(destruct-struct)
     (define pat (syntax->list (car args)))
     (define sid (car pat))
     (record-implicit-dep! sid state)
     (define var-ids (cdr pat))
     (define target-d (expand-expr (cadr args) ctx))
     (define-values (rev-vars d-ctx)
       (for/fold ([acc '()] [pc ctx]) ([vid (in-list var-ids)])
         (define-values (sym pc2) (ectx-bind-local pc vid))
         (values (cons sym acc) pc2)))
     `(destruct-struct (,(syntax-e sid) ,@(reverse rev-vars)) ,target-d ,@(expand-body (cddr args) d-ctx))]
    [(array-make)
     `(array-make ,@(map (lambda (a) (expand-expr a ctx)) args))]
    [(array-repeat)
     (list 'array-repeat (expand-expr (car args) ctx) (syntax->datum (cadr args)))]
    [(array-ref slice-ref)
     (list hsym (expand-expr (car args) ctx) (expand-expr (cadr args) ctx))]
    [(array-set! slice-set!)
     (list hsym (expand-expr (car args) ctx) (expand-expr (cadr args) ctx) (expand-expr (caddr args) ctx))]
    [(actor-spawn)
     (record-implicit-dep! (car args) state)
     `(actor-spawn ,(syntax-e (car args)) ,@(map (lambda (a) (expand-expr a ctx)) (cdr args)))]
    [(actor-send! actor-ask!)
     `(,hsym ,(expand-expr (car args) ctx) ,(syntax-e (cadr args))
             ,@(map (lambda (a) (expand-expr a ctx)) (cddr args)))]
    [(actor-ask-or! actor-ask-timeout-or!)
     `(,hsym ,(expand-expr (car args) ctx) ,(syntax-e (cadr args))
             ,@(let loop ([xs (cddr args)])
                 (cond
                   [(null? xs) '()]
                   [(or (kw=? (car xs) '#:or) (kw=? (car xs) '#:timeout))
                    (cons (syntax-e (car xs)) (loop (cdr xs)))]
                   [else (cons (expand-expr (car xs) ctx) (loop (cdr xs)))])))]
    [(@)
     (record-implicit-dep! (car args) state)
     `(@ ,(syntax-e (car args))
         ,(map (lambda (t) (expand-type t ctx)) (or (syntax->list (cadr args)) '()))
         ,@(map (lambda (a) (expand-expr a ctx)) (cddr args)))]
    [else (syntax->datum stx)]))

;; ============================================================================
;; Top-level declaration expansion
;; ============================================================================

(define (expand-fn-header hdr-stx ctx)
  (define lst (syntax->list hdr-stx))
  (define name-id (car lst))
  (let loop ([xs (cdr lst)] [opts '()] [ghosts '()] [params '()])
    (cond
      [(null? xs)
       (define ctx0
         (for/fold ([pc ctx]) ([opt (in-list (reverse opts))])
           (match opt
             [(list '#:region rs)
              (for/fold ([rc pc]) ([r (in-list rs)])
                (struct-copy ectx rc
                             [regions (cons (cons r (syntax-e r)) (ectx-regions rc))]))]
             [_ pc])))
       (define ctx1
         (for/fold ([pc ctx0]) ([g (in-list (reverse ghosts))])
           (ectx-bind-local-exact pc (car g))))
       (define ctx2
         (for/fold ([pc ctx1]) ([p (in-list (reverse params))])
           (ectx-bind-local-exact pc (car p))))
       (define out-opts
         (append-map
          (lambda (opt)
            (match opt
              [(list '#:forall vs)
               (list '#:forall
                     (for/list ([v (in-list vs)])
                       (if (identifier? v)
                           (syntax-e v)
                           (syntax->datum v))))]
              [(list '#:region rs) (list '#:region (map syntax-e rs))]
              [(list '#:ghost gs)
               (list '#:ghost
                     (for/list ([g (in-list gs)])
                       (list (syntax-e (car g)) ': (expand-type (cdr g) ctx2))))]))
          (reverse opts)))
       (define out-params
         (for/list ([p (in-list (reverse params))])
           (list (syntax-e (car p)) ': (expand-type (cdr p) ctx2))))
       (values name-id (cons (syntax-e name-id) (append out-opts out-params)) ctx2)]
      [(kw=? (car xs) '#:forall)
       (define vs (syntax->list (cadr xs)))
       (loop (cddr xs) (cons (list '#:forall vs) opts) ghosts params)]
      [(or (kw=? (car xs) '#:region) (kw=? (car xs) '#:regions))
       (define rs (syntax->list (cadr xs)))
       (loop (cddr xs) (cons (list '#:region rs) opts) ghosts params)]
      [(kw=? (car xs) '#:ghost)
       (define gs (for/list ([g (in-list (syntax->list (cadr xs)))])
                    (define gl (syntax->list g))
                    (cons (car gl) (caddr gl))))
       (loop (cddr xs) (cons (list '#:ghost gs) opts) (append (reverse gs) ghosts) params)]
      [else
       (define pl (syntax->list (car xs)))
       (loop (cdr xs) opts ghosts (cons (cons (car pl) (caddr pl)) params))])))

(define (expand-field-stx fstx ctx)
  (define fl (syntax->list fstx))
  (cond
    [(and fl (= (length fl) 3) (sym=? (cadr fl) ':))
     (list (syntax-e (car fl)) ': (expand-type (caddr fl) ctx))]
    [(and fl (= (length fl) 4) (sym=? (cadr fl) ':) (kw=? (cadddr fl) '#:inline))
     (list (syntax-e (car fl)) ': (expand-type (caddr fl) ctx) '#:inline)]
    [(and fl (= (length fl) 5) (sym=? (cadr fl) ':) (kw=? (cadddr fl) '#:align))
     (list (syntax-e (car fl)) ': (expand-type (caddr fl) ctx) '#:align (syntax->datum (list-ref fl 4)))]
    [else (syntax->datum fstx)]))

(define (expand-decl stx state)
  (define ctx (make-fresh-ectx state))
  (define lst (syntax->list stx))
  (define head (syntax-e (car lst)))
  (case head
    [(define-struct)
     (define name (syntax-e (cadr lst)))
     (let loop ([xs (cddr lst)] [opts '()] [inv-stx #f])
       (cond
         [(null? xs)
          (define inv-part (if inv-stx (list '#:invariant (expand-ip inv-stx ctx)) '()))
          `(define-struct ,name ,@(reverse opts) ,@inv-part)]
         [(kw=? (car xs) '#:layout)
          (loop (cddr xs) (cons (syntax-e (cadr xs)) (cons '#:layout opts)) inv-stx)]
         [(kw=? (car xs) '#:forall)
          (loop (cddr xs) (cons (map syntax-e (syntax->list (cadr xs))) (cons '#:forall opts)) inv-stx)]
         [(kw=? (car xs) '#:drop)
          (record-implicit-dep! (cadr xs) state)
          (loop (cddr xs) (cons (syntax-e (cadr xs)) (cons '#:drop opts)) inv-stx)]
         [(kw=? (car xs) '#:linear)
          (loop (cdr xs) (cons '#:linear opts) inv-stx)]
         [(kw=? (car xs) '#:send)
          (loop (cdr xs) (cons '#:send opts) inv-stx)]
         [(kw=? (car xs) '#:static-zero)
          (loop (cdr xs) (cons '#:static-zero opts) inv-stx)]
         [(kw=? (car xs) '#:align)
          (loop (cddr xs) (cons (syntax->datum (cadr xs)) (cons '#:align opts)) inv-stx)]
         [(kw=? (car xs) '#:derive)
          (loop (cddr xs) (cons (syntax->datum (cadr xs)) (cons '#:derive opts)) inv-stx)]
         [(kw=? (car xs) '#:invariant)
          (loop (cddr xs) opts (cadr xs))]
         [else
          (define inv-ctx
            (for/fold ([ic ctx]) ([f (in-list xs)])
              (define fl (syntax->list f))
              (if (and fl (pair? fl) (identifier? (car fl)))
                  (ectx-bind-local-exact ic (car fl))
                  ic)))
          (define inv-part (if inv-stx (list '#:invariant (expand-ip inv-stx inv-ctx)) '()))
          `(define-struct ,name ,@(reverse opts) ,@inv-part ,@(map (lambda (f) (expand-field-stx f ctx)) xs))]))]

    [(define-union)
     (define name (syntax-e (cadr lst)))
     (let loop ([xs (cddr lst)] [opts '()])
       (cond
         [(and (>= (length xs) 2) (kw=? (car xs) '#:forall))
          (loop (cddr xs) (cons (map syntax-e (syntax->list (cadr xs))) (cons '#:forall opts)))]
         [(and (>= (length xs) 2) (kw=? (car xs) '#:derive))
          (loop (cddr xs) (cons (syntax->datum (cadr xs)) (cons '#:derive opts)))]
         [else
          (define variants
            (for/list ([vs (in-list xs)])
              (if (identifier? vs)
                  (syntax-e vs)
                  (let ([vl (syntax->list vs)])
                    (cons (syntax-e (car vl)) (map (lambda (f) (expand-field-stx f ctx)) (cdr vl)))))))
          `(define-union ,name ,@(reverse opts) ,@variants)]))]

    [(define-effect)
     (cond
       [(identifier? (cadr lst))
        (syntax->datum stx)]
       [else
        (define hdr (syntax->list (cadr lst)))
        (define pctx
          (for/fold ([pc ctx]) ([ps (in-list (cdr hdr))])
            (define pl (syntax->list ps))
            (if (and pl (= (length pl) 3) (sym=? (cadr pl) ':))
                (ectx-bind-local-exact pc (car pl))
                pc)))
        (define hdr-d
          (cons (syntax-e (car hdr))
                (map (lambda (ps) (expand-param-spec ps pctx)) (cdr hdr))))
        (define tail-d
          (let loop ([xs (cddr lst)] [acc '()])
            (cond
              [(null? xs) (reverse acc)]
              [(sym=? (car xs) '->)
               (loop (cddr xs) (cons (expand-type (cadr xs) pctx) (cons '-> acc)))]
              [(kw=? (car xs) '#:requires)
               (loop (cddr xs) (cons (expand-ip (cadr xs) pctx) (cons '#:requires acc)))]
              [else (loop (cdr xs) (cons (syntax->datum (car xs)) acc))])))
        `(define-effect ,hdr-d ,@tail-d)])]

    [(define-const)
     ;; (define-const name : Type init-expr)
     (list 'define-const (syntax-e (cadr lst)) ':
           (expand-type (cadddr lst) ctx)
           (expand-expr (list-ref lst 4) ctx))]

    [(define-static define-thread-local)
     ;; (define-static|define-thread-local name : Type [init-expr])
     (if (= (length lst) 5)
         (list head (syntax-e (cadr lst)) ':
               (expand-type (cadddr lst) ctx)
               (expand-expr (list-ref lst 4) ctx))
         (list head (syntax-e (cadr lst)) ':
               (expand-type (cadddr lst) ctx)))]

    [(define-dispatch-table)
     ;; (define-dispatch-table Name [#:cc preserve-none|fast] (fn0 fn1 ...))
     (define dt-name (syntax-e (cadr lst)))
     (define-values (cc-part entry-stx)
       (if (and (>= (length (cddr lst)) 3) (kw=? (caddr lst) '#:cc))
           (values (list '#:cc (syntax->datum (cadddr lst))) (list-ref lst 4))
           (values '() (caddr lst))))
     (define entry-ids (or (syntax->list entry-stx) '()))
     (for ([eid (in-list entry-ids)])
       (record-implicit-dep! eid state))
     `(define-dispatch-table ,dt-name ,@cc-part ,(map syntax-e entry-ids))]

    [(define-fn)
     (define-values (_name-id hdr-d ctx2) (expand-fn-header (cadr lst) ctx))
     (define-values (ret-part after-ret)
       (if (and (>= (length (cddr lst)) 2) (sym=? (caddr lst) '->))
           (values (list '-> (expand-type (cadddr lst) ctx2)) (cddddr lst))
           (values '() (cddr lst))))
     (let loop ([xs after-ret] [clauses '()])
       (cond
         [(null? xs) `(define-fn ,hdr-d ,@ret-part ,@(reverse clauses) (void))]
         [(kw=? (car xs) '#:effects)
          (define es (syntax->list (cadr xs)))
          (for ([e (in-list es)]) (record-implicit-dep! e state))
          (loop (cddr xs) (cons (map syntax-e es) (cons '#:effects clauses)))]
         [(kw=? (car xs) '#:from)
          (define ps (or (syntax->list (cadr xs)) '()))
          (loop (cddr xs)
                (cons (map (lambda (p) (or (ectx-lookup-local ctx2 p) (syntax-e p))) ps)
                      (cons '#:from clauses)))]
         [(kw=? (car xs) '#:requires)
          (loop (cddr xs) (cons (expand-ip (cadr xs) ctx2) (cons '#:requires clauses)))]
         [(kw=? (car xs) '#:ensures)
          (loop (cddr xs) (cons (expand-ip (cadr xs) ctx2) (cons '#:ensures clauses)))]
         [(kw=? (car xs) '#:inline)
          (loop (cddr xs) (cons (syntax->datum (cadr xs)) (cons '#:inline clauses)))]
         [(kw=? (car xs) '#:cold)
          (loop (cdr xs) (cons '#:cold clauses))]
         [(kw=? (car xs) '#:no-suspend)
          (loop (cdr xs) (cons '#:no-suspend clauses))]
         [(kw=? (car xs) '#:cc)
          (loop (cddr xs) (cons (syntax->datum (cadr xs)) (cons '#:cc clauses)))]
         [(kw=? (car xs) '#:target)
          (loop (cddr xs) (cons (syntax->datum (cadr xs)) (cons '#:target clauses)))]
         [else
          `(define-fn ,hdr-d ,@ret-part ,@(reverse clauses) ,@(expand-body xs ctx2))]))]

    [(define-view)
     (define-values (name-id hdr-d ctx2) (expand-fn-header (cadr lst) ctx))
     (define out-stx (cadddr lst))
     (define out-lst (syntax->list out-stx))
     (define single-out? (and (= (length out-lst) 3) (identifier? (car out-lst)) (sym=? (cadr out-lst) ':)))
     (define out-ps (if single-out? (list out-stx) out-lst))
     (define out-ctx
       (for/fold ([pc ctx2]) ([os (in-list out-ps)])
         (ectx-bind-local-exact pc (car (syntax->list os)))))
     (define out-d
       (if single-out?
           (expand-param-spec out-stx out-ctx)
           (map (lambda (os) (expand-param-spec os out-ctx)) out-ps)))
     (define ctx3 (ectx-bind-local-exact ctx2 (datum->syntax name-id 'yield)))
     (let loop ([xs (cddddr lst)] [clauses '()])
       (cond
         [(null? xs) `(define-view ,hdr-d -> ,out-d ,@(reverse clauses) (void))]
         [(kw=? (car xs) '#:no-suspend)
          (loop (cdr xs) (cons '#:no-suspend clauses))]
         [(kw=? (car xs) '#:effects)
          (define es (syntax->list (cadr xs)))
          (for ([e (in-list es)]) (record-implicit-dep! e state))
          (loop (cddr xs) (cons (map syntax-e es) (cons '#:effects clauses)))]
         [(kw=? (car xs) '#:from)
          (define ps (or (syntax->list (cadr xs)) '()))
          (loop (cddr xs)
                (cons (map (lambda (p) (or (ectx-lookup-local ctx2 p) (syntax-e p))) ps)
                      (cons '#:from clauses)))]
         [(kw=? (car xs) '#:requires)
          (loop (cddr xs) (cons (expand-ip (cadr xs) ctx3) (cons '#:requires clauses)))]
         [(kw=? (car xs) '#:ensures)
          (loop (cddr xs) (cons (expand-ip (cadr xs) out-ctx) (cons '#:ensures clauses)))]
         [(kw=? (car xs) '#:inline)
          (loop (cddr xs) (cons (syntax->datum (cadr xs)) (cons '#:inline clauses)))]
         [(kw=? (car xs) '#:cold)
          (loop (cdr xs) (cons '#:cold clauses))]
         [(kw=? (car xs) '#:no-suspend)
          (loop (cdr xs) (cons '#:no-suspend clauses))]
         [(kw=? (car xs) '#:cc)
          (loop (cddr xs) (cons (syntax->datum (cadr xs)) (cons '#:cc clauses)))]
         [(kw=? (car xs) '#:target)
          (loop (cddr xs) (cons (syntax->datum (cadr xs)) (cons '#:target clauses)))]
         [else
          `(define-view ,hdr-d -> ,out-d ,@(reverse clauses) ,@(expand-body xs ctx3))]))]

    [(export-c)
     (define-values (_name-id hdr-d ctx2) (expand-fn-header (cadr lst) ctx))
     (define-values (ret-part after-ret)
       (if (and (>= (length (cddr lst)) 2) (sym=? (caddr lst) '->))
           (values (list '-> (expand-type (cadddr lst) ctx2)) (cddddr lst))
           (values '() (cddr lst))))
     (define-values (opts-part body-stxs)
       (let loop ([xs after-ret] [opts '()])
         (cond
           [(and (pair? xs) (kw=? (car xs) '#:inline) (pair? (cdr xs)))
            (loop (cddr xs) (cons (syntax->datum (cadr xs)) (cons '#:inline opts)))]
           [(and (pair? xs) (kw=? (car xs) '#:no-suspend))
            (loop (cdr xs) (cons '#:no-suspend opts))]
           [else (values (reverse opts) xs)])))
     `(export-c ,hdr-d ,@ret-part ,@opts-part ,@(expand-body body-stxs ctx2))]

    [(import-c)
     ;; Preserve import-c verbatim, just recording implicit deps on effects/types
     (let scan ([s stx])
       (cond
         [(identifier? s) (record-implicit-dep! s state)]
         [(syntax->list s) => (lambda (l) (for-each scan l))]))
     (syntax->datum stx)]

    [(define-actor)
     (define name (syntax-e (cadr lst)))
     (define-values (rev-fields rev-handlers)
       (for/fold ([fs '()] [hs '()]) ([item (in-list (cddr lst))])
         (define il (syntax->list item))
         (if (and il (pair? il) (sym=? (car il) 'on))
             (values fs (cons item hs))
             (values (cons item fs) hs))))
     (define field-stxs (reverse rev-fields))
     (define field-names (map (lambda (f) (syntax-e (car (syntax->list f)))) field-stxs))
     (define fields-d (map (lambda (f) (expand-field-stx f ctx)) field-stxs))
     (define handlers-d
       (for/list ([hstx (in-list (reverse rev-handlers))])
         (define hctx (make-fresh-ectx state))
         (define hl (syntax->list hstx))
         (define-values (msg-id hdr-d hctx2) (expand-fn-header (cadr hl) hctx))
         (define-values (ret-part rest0)
           (if (and (>= (length (cddr hl)) 2) (sym=? (caddr hl) '->))
               (values (list '-> (expand-type (cadddr hl) hctx2)) (cddddr hl))
               (values '() (cddr hl))))
         (define-values (opts-part body-stxs)
           (let loop ([xs rest0] [opts '()])
             (cond
               [(and (pair? xs) (kw=? (car xs) '#:effects) (pair? (cdr xs)))
                (let ([es (syntax->list (cadr xs))])
                  (for ([e (in-list es)]) (record-implicit-dep! e state))
                  (loop (cddr xs) (cons (map syntax-e es) (cons '#:effects opts))))]
               [(and (pair? xs) (kw=? (car xs) '#:no-suspend))
                (loop (cdr xs) (cons '#:no-suspend opts))]
               [else (values (reverse opts) xs)])))
         (define pnames (for/seteq ([p (in-list (cdr hdr-d))] #:when (pair? p)) (car p)))
         (define hctx3
           (let ([p1 (ectx-bind-local-exact hctx2 (datum->syntax msg-id 'self))])
             (for/fold ([pc p1]) ([fn (in-list field-names)])
               (if (set-member? pnames fn)
                   pc
                   (ectx-bind-local-exact pc (datum->syntax msg-id fn))))))
         `(on ,hdr-d ,@ret-part ,@opts-part ,@(expand-body body-stxs hctx3))))
     `(define-actor ,name ,@fields-d ,@handlers-d)]

    [(define-test)
     (define hdr (cadr lst))
     (define-values (hdr-d ctx2)
       (cond
         [(identifier? hdr) (values (syntax->datum hdr) ctx)]
         [(syntax->list hdr)
          => (lambda (hl)
               (if (> (length hl) 1)
                   (let-values ([(_name-id hd c2) (expand-fn-header hdr ctx)])
                     (values hd c2))
                   (values (syntax->datum hdr) ctx)))]
         [else (values (syntax->datum hdr) ctx)]))
     (let loop ([xs (cddr lst)] [clauses '()])
       (cond
         [(and (>= (length xs) 2)
               (or (kw=? (car xs) '#:max-allocs)
                   (kw=? (car xs) '#:max-bytes)))
          (loop (cddr xs)
                (cons (syntax->datum (cadr xs))
                      (cons (syntax->datum (car xs)) clauses)))]
         [else
          `(define-test ,hdr-d ,@(reverse clauses) ,@(expand-body xs ctx2))]))]

    [else (syntax->datum stx)]))

;; ============================================================================
;; Require filtering & printing
;; ============================================================================

(define (resolve-req-spec-to-path spec-datum mod-dir)
  (cond
    [(string? spec-datum)
     (define p (simplify-path (build-path mod-dir spec-datum)))
     (and (file-exists? p) (path->string p))]
    [(symbol? spec-datum)
     (with-handlers ([exn:fail? (lambda (_) #f)])
       (define p (resolve-module-path spec-datum #f))
       (and (path? p) (path->string (simplify-path p))))]
    [(and (pair? spec-datum) (eq? (car spec-datum) 'prefix-in) (>= (length spec-datum) 3))
     (resolve-req-spec-to-path (caddr spec-datum) mod-dir)]
    [(and (pair? spec-datum) (memq (car spec-datum) '(only-in except-in rename-in)) (>= (length spec-datum) 2))
     (resolve-req-spec-to-path (cadr spec-datum) mod-dir)]
    [else #f]))

(define (keep-req-spec? spec-datum mod-dir)
  (cond
    [(eq? spec-datum 'bedrock/unsafe) #t]
    [(eq? spec-datum 'bedrock/testing) #t]
    [(and (pair? spec-datum) (memq (car spec-datum) '(for-syntax for-template for-meta))) #f]
    [else
     (define p (resolve-req-spec-to-path spec-datum mod-dir))
     (cond
       [(not p) #f]
       [(is-bedrock-family-file? p) #t]
       [else #f])]))

(define (path->relative-require-spec target-path mod-dir)
  (with-handlers ([exn:fail? (lambda (_) target-path)])
    (path->string (find-relative-path (simplify-path mod-dir) (simplify-path (string->path target-path))))))

(define (expand-to-core-string decl-stxs req-stxs prov-stxs mod-path)
  (define out (open-output-string))
  (parameterize ([current-output-port out])
    (expand-and-print-core-module! decl-stxs req-stxs prov-stxs mod-path))
  (get-output-string out))

(define (expand-and-print-core-module! decl-stxs req-stxs prov-stxs mod-path)
  (define mod-dir (if (string? mod-path)
                      (or (path-only (string->path mod-path)) (current-directory))
                      (current-directory)))
  (define state (emit-state mod-path mod-dir (box #f) (box '())))
  (define expanded-decls
    (for/list ([stx (in-list decl-stxs)])
      (expand-decl stx state)))

  ;; Collect explicit non-macro requires + implicit bedrock deps + bedrock/unsafe
  (define kept-req-datums '())
  (define seen-paths (mutable-set))
  (define has-unsafe-req? #f)
  (for ([rs (in-list req-stxs)])
    (define d (syntax->datum rs))
    (when (keep-req-spec? d mod-dir)
      (when (eq? d 'bedrock/unsafe) (set! has-unsafe-req? #t))
      (define rp (resolve-req-spec-to-path d mod-dir))
      (when rp (set-add! seen-paths rp))
      (set! kept-req-datums (append kept-req-datums (list d)))))

  (when (and (unbox (emit-state-used-unsafe-box state)) (not has-unsafe-req?))
    (set! kept-req-datums (cons 'bedrock/unsafe kept-req-datums)))

  (for ([imp (in-list (unbox (emit-state-implicit-deps-box state)))])
    (unless (set-member? seen-paths imp)
      (set-add! seen-paths imp)
      (set! kept-req-datums
            (append kept-req-datums (list (path->relative-require-spec imp mod-dir))))))

  (define prov-datums (map syntax->datum prov-stxs))

  (displayln "#lang bedrock")
  (when (pair? kept-req-datums)
    (write `(require ,@kept-req-datums))
    (newline))
  (when (pair? prov-datums)
    (write `(provide ,@prov-datums))
    (newline))
  (for ([d (in-list expanded-decls)])
    (write d)
    (newline))
  (flush-output))
