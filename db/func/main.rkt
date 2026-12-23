#lang racket/base

;; #lang db/func — SQL Scalar & Aggregate Function DSL over #lang bedrock.
;;
;; Replaces SQLite's func.c / date.c / json.c boilerplate with checked declarations:
;;   - `define-sql-fn`: declares a SQL scalar function with checked `#:deterministic`
;;     (enforcing a strict effect allowlist — only empty `#:effects ()` or pure abort
;;     `Corrupt` — both at macro expansion and via Bedrock's trusted effect checker!),
;;     optional `#:strict-null` short-circuiting of `SqlNull` arguments, and automatic
;;     registration in `(module+ sql-registry ...)`.
;;   - `define-sql-agg`: declares a SQL aggregate (state struct + `-init` + `-step` +
;;     `-final` functions) from one source of truth, enforcing `#:deterministic`.
;;   - `sql-diff-test-sqlite3`: differential testing helper comparing Racket model
;;     results against the real `sqlite3` CLI.

(module impl racket/base
  (require racket/list
           (prefix-in m: racket/match)
           racket/string
           racket/system
           racket/port
           bedrock/model/runtime
           (for-syntax racket/base
                       racket/list
                       racket/set
                       (prefix-in m: racket/match)
                       racket/syntax)
           (only-in bedrock
                    [#%module-begin br:#%module-begin]
                    define-fn match
                    -> : Mut Ref Unit))

  (provide db-func-module-begin
           define-sql-fn
           define-sql-agg
           (struct-out sql-fn-entry)
           (struct-out sql-agg-entry)
           sql-diff-test-sqlite3)

  ;; ==========================================================================
  ;; Runtime Registry Metadata Structs & Differential SQLite3 Helper
  ;; ==========================================================================

  (struct sql-fn-entry (name arity deterministic? strict-null? sqlite-name proc) #:transparent)
  (struct sql-agg-entry (name state-name arity deterministic? sqlite-name init-proc step-proc final-proc) #:transparent)

  ;; Format a Bedrock SqlVal (or integer/float) as a SQLite SQL literal.
  (define (sql-val->sqlite-lit v)
    (cond
      [(br:union? v)
       (case (br:union-tag v)
         [(SqlNull) "NULL"]
         [(SqlInt)  (number->string (vector-ref (br:union-values v) 0))]
         [(SqlReal) (number->string (vector-ref (br:union-values v) 0))]
         [else (error 'sql-diff-test-sqlite3 "unsupported SqlVal tag: ~a" (br:union-tag v))])]
      [(eq? v 'null) "NULL"]
      [(integer? v) (number->string v)]
      [(flonum? v) (number->string v)]
      [else (error 'sql-diff-test-sqlite3 "unsupported argument value: ~v" v)]))

  ;; Parse SQLite CLI output string into a normalized Racket representation:
  ;;   'null | exact-integer | flonum
  (define (sqlite-output->val out-str)
    (define s (string-trim out-str))
    (cond
      [(or (string=? s "") (string=? s "NULL")) 'null]
      [(regexp-match? #px"^-?[0-9]+$" s) (string->number s)]
      [(string->number s) => (lambda (n) (exact->inexact n))]
      [else s]))

  ;; Normalize a Bedrock model SqlVal (or scalar) for comparison with sqlite3 output.
  (define (model-val->norm v)
    (cond
      [(br:union? v)
       (case (br:union-tag v)
         [(SqlNull) 'null]
         [(SqlInt)  (vector-ref (br:union-values v) 0)]
         [(SqlReal) (exact->inexact (vector-ref (br:union-values v) 0))]
         [else v])]
      [(integer? v) v]
      [(flonum? v) v]
      [else v]))

  ;; Run a differential check of `proc` (taking `args`) against real `sqlite3`:
  ;;   `SELECT <sqlite-fn-name>(<arg1>, ...);`
  ;; Returns `(values ok? model-norm sqlite-norm)` and optionally raises on mismatch.
  (define (sql-diff-test-sqlite3 sqlite-fn-name proc args
                                 #:tolerance [tol 1e-9]
                                 #:raise? [raise? #t])
    (define sqlite-exe (find-executable-path "sqlite3"))
    (unless sqlite-exe
      (error 'sql-diff-test-sqlite3 "sqlite3 executable not found in PATH"))
    (define arg-lits (string-join (map sql-val->sqlite-lit args) ", "))
    (define sql (format "SELECT ~a(~a);" sqlite-fn-name arg-lits))
    (define out-str
      (with-output-to-string
        (lambda ()
          (define ok? (system* sqlite-exe "-nullvalue" "NULL" ":memory:" sql))
          (unless ok?
            (error 'sql-diff-test-sqlite3 "sqlite3 failed on query: ~a" sql)))))
    (define model-res (model-val->norm (apply proc args)))
    (define sqlite-res (sqlite-output->val out-str))
    (define match?
      (cond
        [(and (eq? model-res 'null) (eq? sqlite-res 'null)) #t]
        [(and (exact-integer? model-res) (exact-integer? sqlite-res))
         (= model-res sqlite-res)]
        [(and (real? model-res) (real? sqlite-res))
         (<= (abs (- (exact->inexact model-res) (exact->inexact sqlite-res))) tol)]
        [else (equal? model-res sqlite-res)]))
    (when (and raise? (not match?))
      (error 'sql-diff-test-sqlite3
             "differential mismatch for ~a(~a): model=~v, sqlite3=~v"
             sqlite-fn-name arg-lits model-res sqlite-res))
    (values match? model-res sqlite-res))

  ;; ==========================================================================
  ;; Compile-time Per-Module Registry Frame (matching bedrock/expander pattern)
  ;; ==========================================================================

  (begin-for-syntax
    ;; Each frame: (sql-mod-frame key fn-entries-box agg-entries-box)
    (struct sql-mod-frame (key fns-box aggs-box))

    (define active-sql-frames (box '()))

    (define (enter-sql-frame! key)
      (set-box! active-sql-frames
                (cons (sql-mod-frame key (box '()) (box '()))
                      (unbox active-sql-frames))))

    (define (record-sql-fn! entry)
      (define fs (unbox active-sql-frames))
      (when (pair? fs)
        (define b (sql-mod-frame-fns-box (car fs)))
        (set-box! b (append (unbox b) (list entry)))))

    (define (record-sql-agg! entry)
      (define fs (unbox active-sql-frames))
      (when (pair? fs)
        (define b (sql-mod-frame-aggs-box (car fs)))
        (set-box! b (append (unbox b) (list entry)))))

    (define (pop-sql-frame! key)
      (let loop ([fs (unbox active-sql-frames)])
        (cond
          [(null? fs)
           (error 'db-func-finalize-mod "internal error: sql frame ~a not found" key)]
          [(eq? (sql-mod-frame-key (car fs)) key)
           (set-box! active-sql-frames (cdr fs))
           (car fs)]
          [else (loop (cdr fs))])))

    (define (kw=? stx kw)
      (and (syntax? stx) (eq? (syntax-e stx) kw)))

    (define (sym=? stx sym)
      (and (identifier? stx) (eq? (syntax-e stx) sym)))

    ;; Strict allowlist of pure deterministic abort effects permitted in
    ;; `#:deterministic` SQL functions and aggregates.
    ;; Empty `#:effects ()` is always permitted; any other declared effect
    ;; (Clock, Random, Locale, Env, DiskIO, Suspend, Track, or any user-defined /
    ;; future capability effect) is statically rejected at macro-expansion time.
    (define deterministic-allowed-effects (seteq 'Corrupt))

    (define (allowed-deterministic-effect? id-stx)
      (and (identifier? id-stx)
           (set-member? deterministic-allowed-effects (syntax-e id-stx))))

    (define (check-deterministic-effects! who fn-name-id eff-stxs)
      (for ([e (in-list eff-stxs)])
        (unless (allowed-deterministic-effect? e)
          (define eff-desc (if (identifier? e) (syntax-e e) (syntax->datum e)))
          (raise-syntax-error
           who
           (format "deterministic SQL ~a `~a` may not declare effect `~a`: #:deterministic enforces a strict effect allowlist (only empty `#:effects ()` or pure abort effect `Corrupt` is permitted so functions are safe in index expressions)"
                   (if (eq? who 'define-sql-agg) "aggregate" "function")
                   (syntax-e fn-name-id)
                   eff-desc)
           e))))

    ;; Extract the base type symbol of a parameter `[x : T]`, `[x : (Ref T)]`, `[x : (Mut T)]`.
    (define (param-base-type-sym param-stx)
      (define lst (syntax->list param-stx))
      (and lst (= (length lst) 3) (sym=? (cadr lst) ':)
           (let* ([t (caddr lst)]
                  [tl (syntax->list t)])
             (cond
               [(identifier? t) (syntax-e t)]
               [(and tl (= (length tl) 2) (identifier? (car tl))
                     (memq (syntax-e (car tl)) '(Ref Mut))
                     (identifier? (cadr tl)))
                (syntax-e (cadr tl))]
               [else #f]))))

    (define (param-name-id param-stx)
      (define lst (syntax->list param-stx))
      (and lst (>= (length lst) 1) (identifier? (car lst)) (car lst)))

    (define (derive-sqlite-name name-sym)
      (define s (symbol->string name-sym))
      (define trimmed (regexp-replace #rx"^sql-" s ""))
      (regexp-replace* #rx"-" trimmed "_"))

    ;; Parse header `(name [#:forall (...)] [#:region (...)] [#:ghost (...)] [x : T] ...)`
    ;; Returns (values name-id header-prefix-stxs param-stxs)
    (define (split-fn-header hdr-stx who)
      (define lst (syntax->list hdr-stx))
      (unless (and lst (pair? lst) (identifier? (car lst)))
        (raise-syntax-error who "expected function header `(name [x : T] ...)`" hdr-stx))
      (define name-id (car lst))
      (let loop ([xs (cdr lst)] [prefix '()])
        (cond
          [(null? xs) (values name-id (reverse prefix) '())]
          [(and (pair? (cdr xs))
                (or (kw=? (car xs) '#:forall)
                    (kw=? (car xs) '#:region)
                    (kw=? (car xs) '#:ghost)))
           (loop (cddr xs) (list* (cadr xs) (car xs) prefix))]
          [else (values name-id (reverse prefix) xs)]))))

  ;; ==========================================================================
  ;; Module-Begin Wrapper (emits `(module+ sql-registry ...)`)
  ;; ==========================================================================

  (define-syntax (db-func-enter-mod stx)
    (syntax-case stx ()
      [(_ key-id)
       (begin
         (enter-sql-frame! (syntax-e #'key-id))
         #'(begin))]))

  (define-syntax (db-func-finalize-mod stx)
    (syntax-case stx ()
      [(_ key-id ctx-stx)
       (let* ([key (syntax-e #'key-id)]
              [frame (pop-sql-frame! key)]
              [fns (unbox (sql-mod-frame-fns-box frame))]
              [aggs (unbox (sql-mod-frame-aggs-box frame))]
              [reg-fn-id (datum->syntax #'ctx-stx 'sql-fn-registry)]
              [reg-agg-id (datum->syntax #'ctx-stx 'sql-agg-registry)]
              [lookup-id (datum->syntax #'ctx-stx 'lookup-sql-fn)]
              [lookup-agg-id (datum->syntax #'ctx-stx 'lookup-sql-agg)]
              [diff-id (datum->syntax #'ctx-stx 'sql-diff-test-sqlite3)])
         (define fn-entry-stxs
           (for/list ([entry (in-list fns)])
             (m:match-define (list name-id arity det? strict? sq-name) entry)
             (define uid (syntax-local-introduce name-id))
             #`(sql-fn-entry '#,(syntax-e name-id)
                             #,arity
                             #,det?
                             #,strict?
                             #,sq-name
                             #,uid)))
         (define agg-entry-stxs
           (for/list ([entry (in-list aggs)])
             (m:match-define (list name-id state-id arity det? sq-name init-id step-id final-id) entry)
             #`(sql-agg-entry '#,(syntax-e name-id)
                              '#,(syntax-e state-id)
                              #,arity
                              #,det?
                              #,sq-name
                              #,(syntax-local-introduce init-id)
                              #,(syntax-local-introduce step-id)
                              #,(syntax-local-introduce final-id))))
         #`(module+ sql-registry
             (provide #,reg-fn-id #,reg-agg-id #,lookup-id #,lookup-agg-id #,diff-id
                      (struct-out sql-fn-entry)
                      (struct-out sql-agg-entry))
             (define #,reg-fn-id (list #,@fn-entry-stxs))
             (define #,reg-agg-id (list #,@agg-entry-stxs))
             (define (#,lookup-id sym)
               (for/first ([e (in-list #,reg-fn-id)]
                           #:when (eq? (sql-fn-entry-name e) sym))
                 e))
             (define (#,lookup-agg-id sym)
               (for/first ([e (in-list #,reg-agg-id)]
                           #:when (eq? (sql-agg-entry-name e) sym))
                 e))
             (define #,diff-id sql-diff-test-sqlite3)))]))

  (define-syntax (db-func-module-begin stx)
    (syntax-case stx ()
      [(_ form ...)
       (let ([key (gensym 'db-func-mod)])
         (quasisyntax/loc stx
           (br:#%module-begin
            (db-func-enter-mod #,key)
            form ...
            (db-func-finalize-mod #,key #,stx))))]))

  ;; ==========================================================================
  ;; `define-sql-fn` Macro
  ;; ==========================================================================

  (define-syntax (define-sql-fn stx)
    (define lst (syntax->list stx))
    (unless (and lst (>= (length lst) 3))
      (raise-syntax-error 'define-sql-fn
                          "expected `(define-sql-fn (name [x : T] ...) -> Ret [options ...] body ...)`"
                          stx))
    (define hdr-stx (cadr lst))
    (define-values (name-id hdr-prefix param-stxs) (split-fn-header hdr-stx 'define-sql-fn))

    ;; Optional `-> ret-type`
    (define-values (ret-stx after-ret)
      (if (and (>= (length (cddr lst)) 2) (sym=? (caddr lst) '->))
          (values (cadddr lst) (cddddr lst))
          (values #'Unit (cddr lst))))

    ;; Parse options in any order
    (define-values (deterministic? strict-null? null-tag-stx val-type-sym sqlite-name
                                   effects-stxs reqs-stxs enss-stxs body-stxs)
      (let loop ([xs after-ret]
                 [det? #f]
                 [snull? #f]
                 [ntag #f]
                 [vtype 'SqlVal]
                 [sqname #f]
                 [effs '()]
                 [reqs '()]
                 [enss '()])
        (cond
          [(null? xs)
           (values det? snull? ntag vtype sqname effs (reverse reqs) (reverse enss) '())]
          [(kw=? (car xs) '#:deterministic)
           (loop (cdr xs) #t snull? ntag vtype sqname effs reqs enss)]
          [(kw=? (car xs) '#:nondeterministic)
           (loop (cdr xs) #f snull? ntag vtype sqname effs reqs enss)]
          [(kw=? (car xs) '#:strict-null)
           (loop (cdr xs) det? #t ntag vtype sqname effs reqs enss)]
          [(kw=? (car xs) '#:null-tag)
           (when (null? (cdr xs)) (raise-syntax-error 'define-sql-fn "#:null-tag requires an identifier" (car xs)))
           (loop (cddr xs) det? snull? (cadr xs) vtype sqname effs reqs enss)]
          [(kw=? (car xs) '#:val-type)
           (when (null? (cdr xs)) (raise-syntax-error 'define-sql-fn "#:val-type requires a type name" (car xs)))
           (unless (identifier? (cadr xs))
             (raise-syntax-error 'define-sql-fn "#:val-type expects an identifier" (cadr xs)))
           (loop (cddr xs) det? snull? ntag (syntax-e (cadr xs)) sqname effs reqs enss)]
          [(kw=? (car xs) '#:sqlite-name)
           (when (null? (cdr xs)) (raise-syntax-error 'define-sql-fn "#:sqlite-name requires a string" (car xs)))
           (define d (syntax->datum (cadr xs)))
           (unless (string? d)
             (raise-syntax-error 'define-sql-fn "#:sqlite-name expects a string literal" (cadr xs)))
           (loop (cddr xs) det? snull? ntag vtype d effs reqs enss)]
          [(kw=? (car xs) '#:effects)
           (when (null? (cdr xs)) (raise-syntax-error 'define-sql-fn "#:effects requires a list" (car xs)))
           (define es (syntax->list (cadr xs)))
           (unless es (raise-syntax-error 'define-sql-fn "#:effects requires a proper list" (cadr xs)))
           (loop (cddr xs) det? snull? ntag vtype sqname (append effs es) reqs enss)]
          [(kw=? (car xs) '#:requires)
           (when (null? (cdr xs)) (raise-syntax-error 'define-sql-fn "#:requires requires a predicate" (car xs)))
           (loop (cddr xs) det? snull? ntag vtype sqname effs (cons (cadr xs) reqs) enss)]
          [(kw=? (car xs) '#:ensures)
           (when (null? (cdr xs)) (raise-syntax-error 'define-sql-fn "#:ensures requires a predicate" (car xs)))
           (loop (cddr xs) det? snull? ntag vtype sqname effs reqs (cons (cadr xs) enss))]
          [else
           (values det? snull? ntag vtype sqname effs (reverse reqs) (reverse enss) xs)])))

    (when (null? body-stxs)
      (raise-syntax-error 'define-sql-fn "SQL function body cannot be empty" stx))

    ;; Static determinism check at macro expansion time (strict allowlist)!
    ;; Emitting `#:effects (#,@effects-stxs)` onto the underlying Bedrock `define-fn`
    ;; also guarantees Bedrock's trusted effect checker statically rejects ANY
    ;; undeclared direct or transitive effect performed in the body!
    (when deterministic?
      (check-deterministic-effects! 'define-sql-fn name-id effects-stxs))

    (define final-sqlite-name (or sqlite-name (derive-sqlite-name (syntax-e name-id))))

    ;; Record in compile-time module registry frame (with macro intro scope stripped)
    (record-sql-fn! (list (syntax-local-introduce name-id)
                          (length param-stxs)
                          deterministic?
                          strict-null?
                          final-sqlite-name))

    ;; Build body (with optional #:strict-null wrapper)
    (define raw-body
      (if (= (length body-stxs) 1)
          (car body-stxs)
          #`(begin #,@body-stxs)))

    (define final-body
      (if (not strict-null?)
          raw-body
          (let* ([null-tag (or null-tag-stx (datum->syntax name-id 'SqlNull))]
                 [sql-param-ids
                  (for/list ([ps (in-list param-stxs)]
                             #:when (eq? (param-base-type-sym ps) val-type-sym))
                    (param-name-id ps))]
                 [checks
                  (for/list ([pid (in-list sql-param-ids)])
                    (syntax-property
                     #`(match #,pid
                         [(#,null-tag) #t]
                         [_ #f])
                     'bedrock-context
                     (format "strict-null check on `~a` in SQL function `~a`"
                             (syntax-e pid) (syntax-e name-id))))])
            (cond
              [(null? checks) raw-body]
              [(= (length checks) 1)
               #`(if #,(car checks) (#,null-tag) #,raw-body)]
              [else
               #`(if (or #,@checks) (#,null-tag) #,raw-body)]))))

    (define req-clauses
      (append-map (lambda (r) (list #'#:requires r)) reqs-stxs))
    (define ens-clauses
      (append-map (lambda (e) (list #'#:ensures e)) enss-stxs))
    (define ns-clauses
      (if deterministic? (list #'#:no-suspend) '()))

    (syntax-property
     (quasisyntax/loc stx
       (define-fn (#,name-id #,@hdr-prefix #,@param-stxs) -> #,ret-stx
         #:effects (#,@effects-stxs)
         #,@ns-clauses
         #,@req-clauses
         #,@ens-clauses
         #,final-body))
     'bedrock-context
     (format "SQL function `~a`" (syntax-e name-id))))

  ;; ==========================================================================
  ;; `define-sql-agg` Macro
  ;; ==========================================================================
  ;;
  ;; Syntax:
  ;;   (define-sql-agg agg-name
  ;;     [#:deterministic]
  ;;     [#:state-name StateStructName]
  ;;     [#:sqlite-name "sum"]
  ;;     [#:effects (E ...)]
  ;;     #:state ([field : Type init-expr] ...)
  ;;     #:step ([st : (Mut State)] [arg : ArgT] ...) step-body ...
  ;;       ;; OR shorthand: #:step (st [arg : ArgT] ...) step-body ...
  ;;     #:final ([st : (Ref State)]) -> RetType final-body ...)
  ;;       ;; OR shorthand: #:final (st) -> RetType final-body ...
  ;;
  ;; Expands to:
  ;;   - (define-struct <StateName> #:layout c [field : Type] ...)
  ;;   - (define-fn (<agg-name>-init) -> <StateName> ...)
  ;;   - (define-fn (<agg-name>-step [st : (Mut <StateName>)] [arg : ArgT] ...) -> Unit ...)
  ;;   - (define-fn (<agg-name>-final [st : (Ref <StateName>)]) -> RetType ...)
  ;; and registers the aggregate in `(module+ sql-registry ...)`.

  (define-syntax (define-sql-agg stx)
    (define lst (syntax->list stx))
    (unless (and lst (>= (length lst) 3) (identifier? (cadr lst)))
      (raise-syntax-error 'define-sql-agg
                          "expected `(define-sql-agg name [#:deterministic] #:state (...) #:step (...) ... #:final (...) -> Ret ...)`"
                          stx))
    (define name-id (cadr lst))

    ;; Scan top-level keyword clauses. `#:step` and `#:final` consume forms up to next top-level keyword.
    (define top-kws '(#:deterministic #:nondeterministic #:state-name #:sqlite-name
                                      #:effects #:state #:step #:final))
    (define (top-kw? s)
      (and (syntax? s) (memq (syntax-e s) top-kws) #t))

    (define-values (det? state-name-stx sqname effs state-specs step-raw final-raw)
      (let loop ([xs (cddr lst)]
                 [det? #f]
                 [sname #f]
                 [sq #f]
                 [effs '()]
                 [st-specs #f]
                 [step-part #f]
                 [final-part #f])
        (cond
          [(null? xs) (values det? sname sq effs st-specs step-part final-part)]
          [(kw=? (car xs) '#:deterministic)
           (loop (cdr xs) #t sname sq effs st-specs step-part final-part)]
          [(kw=? (car xs) '#:nondeterministic)
           (loop (cdr xs) #f sname sq effs st-specs step-part final-part)]
          [(kw=? (car xs) '#:state-name)
           (when (null? (cdr xs)) (raise-syntax-error 'define-sql-agg "#:state-name requires an identifier" (car xs)))
           (unless (identifier? (cadr xs)) (raise-syntax-error 'define-sql-agg "#:state-name expects an identifier" (cadr xs)))
           (loop (cddr xs) det? (cadr xs) sq effs st-specs step-part final-part)]
          [(kw=? (car xs) '#:sqlite-name)
           (when (null? (cdr xs)) (raise-syntax-error 'define-sql-agg "#:sqlite-name requires a string" (car xs)))
           (define d (syntax->datum (cadr xs)))
           (unless (string? d) (raise-syntax-error 'define-sql-agg "#:sqlite-name expects a string" (cadr xs)))
           (loop (cddr xs) det? sname d effs st-specs step-part final-part)]
          [(kw=? (car xs) '#:effects)
           (when (null? (cdr xs)) (raise-syntax-error 'define-sql-agg "#:effects requires a list" (car xs)))
           (define es (syntax->list (cadr xs)))
           (unless es (raise-syntax-error 'define-sql-agg "#:effects requires a proper list" (cadr xs)))
           (loop (cddr xs) det? sname sq (append effs es) st-specs step-part final-part)]
          [(kw=? (car xs) '#:state)
           (when (null? (cdr xs)) (raise-syntax-error 'define-sql-agg "#:state requires field specs" (car xs)))
           (define fs (syntax->list (cadr xs)))
           (unless fs (raise-syntax-error 'define-sql-agg "#:state expects a list of `[field : Type init]`" (cadr xs)))
           (loop (cddr xs) det? sname sq effs fs step-part final-part)]
          [(kw=? (car xs) '#:step)
           (define-values (chunk rest) (splitf-at (cdr xs) (lambda (x) (not (top-kw? x)))))
           (loop rest det? sname sq effs st-specs chunk final-part)]
          [(kw=? (car xs) '#:final)
           (define-values (chunk rest) (splitf-at (cdr xs) (lambda (x) (not (top-kw? x)))))
           (loop rest det? sname sq effs st-specs step-part chunk)]
          [else
           (raise-syntax-error 'define-sql-agg "unexpected clause in define-sql-agg" (car xs))])))

    (unless state-specs
      (raise-syntax-error 'define-sql-agg "missing required `#:state ([field : Type init] ...)` clause" stx))
    (unless (and step-raw (>= (length step-raw) 2))
      (raise-syntax-error 'define-sql-agg "missing or malformed `#:step (params ...) body ...` clause" stx))
    (unless (and final-raw (>= (length final-raw) 2))
      (raise-syntax-error 'define-sql-agg "missing or malformed `#:final (st) -> Ret body ...` clause" stx))

    ;; Static determinism check on declared effects (strict allowlist)!
    (when det?
      (check-deterministic-effects! 'define-sql-agg name-id effs))

    (define state-id (or state-name-stx (format-id name-id "~a-state" name-id #:source name-id)))
    (define init-id  (format-id name-id "~a-init"  name-id #:source name-id))
    (define step-id  (format-id name-id "~a-step"  name-id #:source name-id))
    (define final-id (format-id name-id "~a-final" name-id #:source name-id))

    ;; Parse #:state ([field : Type init-expr] ...)
    (define-values (struct-field-stxs init-expr-stxs)
      (for/fold ([facc '()] [iacc '()]) ([fs (in-list state-specs)])
        (define fl (syntax->list fs))
        (unless (and fl (= (length fl) 4) (identifier? (car fl)) (sym=? (cadr fl) ':))
          (raise-syntax-error 'define-sql-agg
                              "expected state field `[name : Type init-expr]`"
                              fs))
        (values (cons #`[#,(car fl) : #,(caddr fl)] facc)
                (cons (cadddr fl) iacc))))
    (define ordered-fields (reverse struct-field-stxs))
    (define ordered-inits  (reverse init-expr-stxs))

    ;; Parse #:step (st-param arg-params ...) body ...
    (define step-params-raw (syntax->list (car step-raw)))
    (unless (and step-params-raw (pair? step-params-raw))
      (raise-syntax-error 'define-sql-agg "#:step parameter list must start with state parameter" (car step-raw)))
    (define step-st-param
      (if (identifier? (car step-params-raw))
          #`[#,(car step-params-raw) : (Mut #,state-id)]
          (car step-params-raw)))
    (define step-val-params (cdr step-params-raw))
    (define step-body-stxs (cdr step-raw))

    ;; Parse #:final (st-param) [-> RetType] body ...
    (define final-params-raw (syntax->list (car final-raw)))
    (unless (and final-params-raw (= (length final-params-raw) 1))
      (raise-syntax-error 'define-sql-agg "#:final expects exactly 1 state parameter `(st)` or `([st : (Ref State)])`" (car final-raw)))
    (define final-st-param
      (if (identifier? (car final-params-raw))
          #`[#,(car final-params-raw) : (Ref #,state-id)]
          (car final-params-raw)))
    (define-values (final-ret-stx final-body-stxs)
      (if (and (>= (length (cdr final-raw)) 2) (sym=? (cadr final-raw) '->))
          (values (caddr final-raw) (cdddr final-raw))
          (values #'Unit (cdr final-raw))))
    (when (null? final-body-stxs)
      (raise-syntax-error 'define-sql-agg "#:final body cannot be empty" stx))

    (define final-sqlite-name (or sqname (derive-sqlite-name (syntax-e name-id))))

    (record-sql-agg! (list (syntax-local-introduce name-id)
                           (syntax-local-introduce state-id)
                           (length step-val-params)
                           det?
                           final-sqlite-name
                           (syntax-local-introduce init-id)
                           (syntax-local-introduce step-id)
                           (syntax-local-introduce final-id)))

    (define def-struct-id (datum->syntax name-id 'define-struct))
    (define ns-clauses (if det? (list #'#:no-suspend) '()))
    (quasisyntax/loc stx
      (begin
        (#,def-struct-id #,state-id #:layout c
          #,@ordered-fields)
        (define-fn (#,init-id) -> #,state-id
          #:effects (#,@effs)
          #,@ns-clauses
          (#,state-id #,@ordered-inits))
        (define-fn (#,step-id #,step-st-param #,@step-val-params) -> Unit
          #:effects (#,@effs)
          #,@ns-clauses
          #,@step-body-stxs)
        (define-fn (#,final-id #,final-st-param) -> #,final-ret-stx
          #:effects (#,@effs)
          #,@ns-clauses
          #,@final-body-stxs)))))

;; ============================================================================
;; Public `#lang db/func` Exports
;; ============================================================================

(require (only-in bedrock
                  [#%module-begin br:#%module-begin]
                  [require br:require]
                  [provide br:provide]
                  [define-struct br:define-struct])
         (except-in bedrock #%module-begin require provide define-struct)
         "effects.rkt"
         'impl)

(provide (except-out (all-from-out bedrock)
                     br:#%module-begin br:require br:provide br:define-struct)
         (rename-out [db-func-module-begin #%module-begin]
                     [br:require require]
                     [br:provide provide]
                     [br:define-struct define-struct])
         (all-from-out "effects.rkt")
         define-sql-fn
         define-sql-agg
         (struct-out sql-fn-entry)
         (struct-out sql-agg-entry)
         sql-diff-test-sqlite3)
