#lang racket/base

;; #lang db/vm — Declarative Bytecode VM DSL built on #lang bedrock.
;;
;; Generates FOUR synchronized artifacts from a SINGLE `define-vm` declaration
;; so the interpreter, verifier, EXPLAIN formatter, and Racket model can never drift:
;;   1. Instruction struct (`<Name>-Inst`) + opcode ID constants (`OP_...`)
;;   2. Bytecode verifier (`verify-<Name>`, `verify-<Name>-ok?`)
;;   3. Dispatch loop (`exec-<Name>`, `run-<Name>`) with power-of-two masked register
;;      accesses `(bitand raw-p (- reg-count 1))` — proven in bounds by Z3 QF_BV with
;;      ZERO runtime bounds checks per operand! — plus optional `#:yield-interval`
;;      cooperative `Suspend` yield checks
;;   4. Phase-0 Racket EXPLAIN metadata & formatter (`explain-<Name>`,
;;      `explain-<Name>->string`, `<Name>-opcode-table`, also in `module+ explain`)

(require bedrock
         (prefix-in rkt: racket/base)
         (prefix-in str: racket/string)
         (prefix-in rt: bedrock/model/runtime)
         (for-syntax racket/base
                     (prefix-in rkt1: racket/base)
                     racket/list
                     racket/syntax))

(provide (all-from-out bedrock)
         define-vm
         opcode
         reg-ref
         reg-set!
         jump!
         halt!
         current-pc)

;; ============================================================================
;; Phase-0 EXPLAIN Runtime Formatter (used by generated `explain-<Name>`)
;; ============================================================================

(define (vm:extract-inst-fields inst)
  (cond
    [(rt:br:struct? inst)
     (values (rt:br:field-ref inst 'op)
             (rt:br:field-ref inst 'p1)
             (rt:br:field-ref inst 'p2)
             (rt:br:field-ref inst 'p3))]
    [(and (list? inst) (= (length inst) 4))
     (values (list-ref inst 0) (list-ref inst 1) (list-ref inst 2) (list-ref inst 3))]
    [(and (vector? inst) (= (vector-length inst) 4))
     (values (vector-ref inst 0) (vector-ref inst 1) (vector-ref inst 2) (vector-ref inst 3))]
    [else
     (error 'explain-vm "expected VM instruction struct or 4-element list/vector, got: ~v" inst)]))

(define (vm:prog->list prog)
  (cond
    [(list? prog) prog]
    [(vector? prog) (vector->list prog)]
    [(rt:br:slice? prog)
     (for/list ([i (in-range (rt:br:slice-len prog))])
       (rt:br:slice-ref prog i))]
    [(rt:br:array? prog)
     (vector->list (rt:br:array-values prog))]
    [else
     (error 'explain-vm "expected program as list, vector, bedrock slice, or bedrock array, got: ~v" prog)]))

(define (vm:u64->i64 v)
  (define u (bitwise-and v #xFFFFFFFFFFFFFFFF))
  (if (>= u #x8000000000000000)
      (- u #x10000000000000000)
      u))

(define (vm:format-operand kind val)
  (case kind
    [(reg)     (format "r~a" val)]
    [(jump)    (format "@~a" val)]
    [(cursor)  (format "c~a" val)]
    [(imm-u64) (format "~a" (bitwise-and val #xFFFFFFFFFFFFFFFF))]
    [(imm const imm-i64) (format "~a" (vm:u64->i64 val))]
    [else      (format "~a" val)]))

(define (vm:format-explain-program opcode-table prog)
  (define tbl
    (for/hasheq ([entry (in-list opcode-table)])
      (values (car entry) entry)))
  (define insts (vm:prog->list prog))
  (for/list ([inst (in-list insts)] [pc (in-naturals)])
    (define-values (op p1 p2 p3) (vm:extract-inst-fields inst))
    (define raw-ps (list p1 p2 p3))
    (define entry (hash-ref tbl op #f))
    (cond
      [(not entry)
       (format "~a  UNKNOWN_OP(~a)  ~a  ~a  ~a" pc op p1 p2 p3)]
      [else
       (define op-name (cadr entry))
       (define operands (caddr entry))
       (define flags (cadddr entry))
       (define op-strs
         (for/list ([operand (in-list operands)] [pv (in-list raw-ps)])
           (vm:format-operand (cadr operand) pv)))
       (define flag-part
         (if (null? flags)
             '()
             (list (format "[~a]" (str:string-join (map symbol->string flags) ", ")))))
       (str:string-join
        (append (list (number->string pc) (symbol->string op-name))
                op-strs
                flag-part)
        "  ")])))

(define (vm:format-explain-string opcode-table prog)
  (str:string-join (vm:format-explain-program opcode-table prog) "\n"))

;; ============================================================================
;; Stubs for VM-body-only forms (give clear errors if misused outside define-vm)
;; ============================================================================

(define-syntax (define-vm-stubs stx)
  (syntax-case stx ()
    [(_ name ...)
     #'(begin
         (define-syntax (name s)
           (raise-syntax-error 'name
                               "db/vm opcode form may only be used inside `(define-vm ...)`"
                               s))
         ...)]))

(define-vm-stubs opcode reg-ref reg-set! jump! halt! current-pc)

;; ============================================================================
;; Phase-1 Compilation Helpers for define-vm
;; ============================================================================

(begin-for-syntax
  (define (kw=? stx kw)
    (and (syntax? stx) (eq? (syntax-e stx) kw)))

  (define (sym=? stx sym)
    (and (identifier? stx) (eq? (syntax-e stx) sym)))

  (define (with-ctx-note stx note)
    (syntax-property stx 'bedrock-context note))

  (define (power-of-two? n)
    (and (exact-positive-integer? n)
         (zero? (bitwise-and n (- n 1)))))

  (define valid-operand-kinds '(reg jump imm const imm-u64 imm-i64 cursor))

  (struct vm-operand (name-stx name-sym kind field-sym) #:transparent)
  (struct vm-opcode (code name-stx name-sym operands flags body-stxs loc-stx) #:transparent)

  (define (default-reg-init-stx reg-ty-stx)
    (and (identifier? reg-ty-stx)
         (case (syntax-e reg-ty-stx)
           [(u8 u16 u32 u64 i8 i16 i32 i64) #'0]
           [(f64)  #'0.0]
           [(bool) #'#f]
           [else #f])))

  (define (parse-opcode-decl ostx code parent-stx)
    (define ls (syntax->list ostx))
    (unless (and ls (>= (length ls) 3) (sym=? (car ls) 'opcode) (identifier? (cadr ls)))
      (raise-syntax-error 'define-vm
                          "expected `(opcode OP_NAME ([arg : kind] ...) [#:flags (...)] body ...)`"
                          parent-stx ostx))
    (define op-name-stx (cadr ls))
    (define op-name-sym (syntax-e op-name-stx))
    (define operand-stxs (syntax->list (caddr ls)))
    (unless operand-stxs
      (raise-syntax-error 'define-vm "expected operand list `([arg : kind] ...)`" parent-stx (caddr ls)))
    (when (> (length operand-stxs) 3)
      (raise-syntax-error 'define-vm
                          (format "opcode `~a` has ~a operands; VM instructions support at most 3 operands (p1, p2, p3)"
                                  op-name-sym (length operand-stxs))
                          parent-stx (caddr ls)))
    (define field-syms '(p1 p2 p3))
    (define seen-ops (make-hasheq))
    (define operands
      (for/list ([op-stx (in-list operand-stxs)] [fsym (in-list field-syms)])
        (define ol (syntax->list op-stx))
        (unless (and ol (= (length ol) 3) (identifier? (car ol)) (sym=? (cadr ol) ':) (identifier? (caddr ol)))
          (raise-syntax-error 'define-vm "expected operand `[name : reg|jump|imm|const|imm-u64|imm-i64|cursor]`"
                              parent-stx op-stx))
        (define oname (syntax-e (car ol)))
        (when (hash-has-key? seen-ops oname)
          (raise-syntax-error 'define-vm (format "duplicate operand `~a` in opcode `~a`" oname op-name-sym)
                              parent-stx (car ol)))
        (hash-set! seen-ops oname #t)
        (define okind (syntax-e (caddr ol)))
        (unless (memq okind valid-operand-kinds)
          (raise-syntax-error 'define-vm
                              (format "invalid operand kind `~a` (expected reg, jump, imm, const, imm-u64, imm-i64, or cursor)"
                                      okind)
                              parent-stx (caddr ol)))
        (vm-operand (car ol) oname okind fsym)))
    (define-values (flags body-stxs)
      (let ([rest (cdddr ls)])
        (if (and (>= (length rest) 2) (kw=? (car rest) '#:flags))
            (let ([fl (syntax->list (cadr rest))])
              (unless fl
                (raise-syntax-error 'define-vm "#:flags expects a list of flag identifiers" parent-stx (cadr rest)))
              (for ([f (in-list fl)])
                (unless (identifier? f)
                  (raise-syntax-error 'define-vm "flag must be an identifier" parent-stx f)))
              (values (map syntax-e fl) (cddr rest)))
            (values '() rest))))
    (vm-opcode code op-name-stx op-name-sym operands flags body-stxs ostx))

  ;; Check whether a syntax object contains a `(jump! ...)` or `(halt! ...)` control form
  (define (contains-control-op? stx)
    (define ls (syntax->list stx))
    (cond
      [(not ls) #f]
      [(null? ls) #f]
      [(and (identifier? (car ls)) (memq (syntax-e (car ls)) '(jump! halt!))) #t]
      [else (ormap contains-control-op? ls)]))

  ;; Helper: check whether id is bound-identifier=? to any pre-masked reg operand id
  (define (in-id-list? id ids)
    (and (identifier? id)
         (for/or ([m (in-list ids)]) (bound-identifier=? id m))))

  (define (remove-shadowed ids bound-ids)
    (filter (lambda (m) (not (in-id-list? m bound-ids))) ids))

  ;; Rewrite value-position expressions: expand (reg-ref r), (reg-set! r v), (current-pc)
  (define (rewrite-vm-expr stx regs-id pc-id mask reg-count vm-name op-name masked-reg-ids)
    (define (rec e [mids masked-reg-ids])
      (rewrite-vm-expr e regs-id pc-id mask reg-count vm-name op-name mids))
    (define (emit-reg-read r-stx mids)
      (if (in-id-list? r-stx mids)
          (with-ctx-note #`(slice-ref #,regs-id #,r-stx)
                         (format "define-vm ~a opcode ~a: masked reg-ref (bitand mask ~a < ~a)"
                                 vm-name op-name mask reg-count))
          (let ([raw-id (generate-temporary 'rraw)]
                [m-id   (generate-temporary 'rmask)])
            #`(let ([#,raw-id #,(rec r-stx mids)])
                (let ([#,m-id (bitand #,raw-id #,mask)])
                  #,(with-ctx-note #`(slice-ref #,regs-id #,m-id)
                                   (format "define-vm ~a opcode ~a: dynamically masked reg-ref (mask ~a < ~a)"
                                           vm-name op-name mask reg-count)))))))
    (define (emit-reg-write r-stx v-stx mids)
      (define v2 (rec v-stx mids))
      (if (in-id-list? r-stx mids)
          (with-ctx-note #`(slice-set! #,regs-id #,r-stx #,v2)
                         (format "define-vm ~a opcode ~a: masked reg-set! (bitand mask ~a < ~a)"
                                 vm-name op-name mask reg-count))
          (let ([raw-id (generate-temporary 'rraw)]
                [m-id   (generate-temporary 'rmask)])
            #`(let ([#,raw-id #,(rec r-stx mids)])
                (let ([#,m-id (bitand #,raw-id #,mask)])
                  #,(with-ctx-note #`(slice-set! #,regs-id #,m-id #,v2)
                                   (format "define-vm ~a opcode ~a: dynamically masked reg-set! (mask ~a < ~a)"
                                           vm-name op-name mask reg-count)))))))
    (define ls (syntax->list stx))
    (cond
      [(not ls) stx]
      [(null? ls) stx]
      [(not (identifier? (car ls)))
       (datum->syntax stx (map rec ls) stx stx)]
      [else
       (define hsym (syntax-e (car ls)))
       (case hsym
         [(reg-ref)
          (unless (= (length ls) 2)
            (raise-syntax-error 'reg-ref "expected `(reg-ref r)`" stx))
          (emit-reg-read (cadr ls) masked-reg-ids)]
         [(reg-set!)
          (unless (= (length ls) 3)
            (raise-syntax-error 'reg-set! "expected `(reg-set! r val)`" stx))
          (emit-reg-write (cadr ls) (caddr ls) masked-reg-ids)]
         [(current-pc)
          (unless (= (length ls) 1)
            (raise-syntax-error 'current-pc "expected `(current-pc)`" stx))
          pc-id]
         [(let)
          (define bs (syntax->list (cadr ls)))
          (define new-bs
            (for/list ([b (in-list bs)])
              (define bl (syntax->list b))
              (cond
                [(= (length bl) 2) #`[#,(car bl) #,(rec (cadr bl))]]
                [(= (length bl) 4) #`[#,(car bl) #,(cadr bl) #,(caddr bl) #,(rec (cadddr bl))]]
                [else b])))
          (define bound-ids (map (lambda (b) (car (syntax->list b))) bs))
          (define mids2 (remove-shadowed masked-reg-ids bound-ids))
          #`(let (#,@new-bs) #,@(map (lambda (e) (rec e mids2)) (cddr ls)))]
         [(let*)
          (define bs (syntax->list (cadr ls)))
          (define-values (rev-bs mids2)
            (for/fold ([acc '()] [ms masked-reg-ids]) ([b (in-list bs)])
              (define bl (syntax->list b))
              (define b2
                (cond
                  [(= (length bl) 2) #`[#,(car bl) #,(rec (cadr bl) ms)]]
                  [(= (length bl) 4) #`[#,(car bl) #,(cadr bl) #,(caddr bl) #,(rec (cadddr bl) ms)]]
                  [else b]))
              (values (cons b2 acc) (remove-shadowed ms (list (car bl))))))
          #`(let* (#,@(reverse rev-bs)) #,@(map (lambda (e) (rec e mids2)) (cddr ls)))]
         [(match)
          (define tgt (rec (cadr ls)))
          (define arms
            (for/list ([arm (in-list (cddr ls))])
              (define al (syntax->list arm))
              (define pat (car al))
              (define pvars
                (cond [(identifier? pat) '()]
                      [(syntax->list pat) => cdr]
                      [else '()]))
              (define mids2 (remove-shadowed masked-reg-ids pvars))
              #`[#,pat #,@(map (lambda (e) (rec e mids2)) (cdr al))]))
          #`(match #,tgt #,@arms)]
         [(let-view)
          (define-values (mut-kw rest)
            (if (and (pair? (cdr ls)) (kw=? (cadr ls) '#:mut))
                (values (list (cadr ls)) (cddr ls))
                (values '() (cdr ls))))
          (define bs (syntax->list (car rest)))
          (define-values (rev-bs mids2)
            (for/fold ([acc '()] [ms masked-reg-ids]) ([b (in-list bs)])
              (define bl (syntax->list b))
              (define lhs (car bl))
              (define lhs-ids (if (identifier? lhs) (list lhs) (syntax->list lhs)))
              (values (cons #`[#,lhs #,(rec (cadr bl) ms)] acc)
                      (remove-shadowed ms lhs-ids))))
          #`(let-view #,@mut-kw (#,@(reverse rev-bs))
              #,@(map (lambda (e) (rec e mids2)) (cdr rest)))]
         [else
          (datum->syntax stx (cons (car ls) (map rec (cdr ls))) stx stx)])]))

  ;; Tail-lifting compiler for opcode bodies!
  ;; Guarantees every `recur` and `halt!` sits in true tail position of the dispatch loop
  ;; (required for exact equivalence between Racket reference model and LLVM native code).
  (define (expand-opcode-seq stxs fallthrough-stx regs-id pc-id n-id eff-id next-steps-stx
                             mask reg-count vm-name op-name masked-reg-ids)
    (define (rw e [mids masked-reg-ids])
      (rewrite-vm-expr e regs-id pc-id mask reg-count vm-name op-name mids))
    (define (recur-to tgt-expr)
      (if next-steps-stx
          #`(recur #,tgt-expr #,next-steps-stx)
          #`(recur #,tgt-expr)))
    (define (expand-tail e k-stx mids)
      (define ls (syntax->list e))
      (cond
        [(or (not ls) (null? ls) (not (identifier? (car ls))))
         #`(begin #,(rw e mids) #,k-stx)]
        [else
         (case (syntax-e (car ls))
           [(jump!)
            (unless (= (length ls) 2)
              (raise-syntax-error 'jump! "expected `(jump! target)`" e))
            (define tgt-id (generate-temporary 'tgt))
            #`(let ([#,tgt-id #,(rw (cadr ls) mids)])
                (when (>= #,tgt-id #,n-id)
                  (perform #,eff-id))
                #,(recur-to tgt-id))]
           [(halt!)
            (unless (= (length ls) 2)
              (raise-syntax-error 'halt! "expected `(halt! val)`" e))
            (rw (cadr ls) mids)]
           [(begin)
            (expand-seq (cdr ls) k-stx mids)]
           [(when)
            (when (< (length ls) 3)
              (raise-syntax-error 'when "expected `(when cond body ...)`" e))
            #`(if #,(rw (cadr ls) mids)
                  #,(expand-seq (cddr ls) k-stx mids)
                  #,k-stx)]
           [(unless)
            (when (< (length ls) 3)
              (raise-syntax-error 'unless "expected `(unless cond body ...)`" e))
            #`(if #,(rw (cadr ls) mids)
                  #,k-stx
                  #,(expand-seq (cddr ls) k-stx mids))]
           [(if)
            (unless (= (length ls) 4)
              (raise-syntax-error 'if "expected `(if cond then else)`" e))
            #`(if #,(rw (cadr ls) mids)
                  #,(expand-tail (caddr ls) k-stx mids)
                  #,(expand-tail (cadddr ls) k-stx mids))]
           [(cond)
            (let loop ([cs (cdr ls)])
              (cond
                [(null? cs) k-stx]
                [else
                 (define cl (syntax->list (car cs)))
                 (if (sym=? (car cl) 'else)
                     (expand-seq (cdr cl) k-stx mids)
                     #`(if #,(rw (car cl) mids)
                           #,(expand-seq (cdr cl) k-stx mids)
                           #,(loop (cdr cs))))]))]
           [(let)
            (define bs (syntax->list (cadr ls)))
            (define new-bs
              (for/list ([b (in-list bs)])
                (define bl (syntax->list b))
                (cond
                  [(= (length bl) 2) #`[#,(car bl) #,(rw (cadr bl) mids)]]
                  [(= (length bl) 4) #`[#,(car bl) #,(cadr bl) #,(caddr bl) #,(rw (cadddr bl) mids)]]
                  [else b])))
            (define bound-ids (map (lambda (b) (car (syntax->list b))) bs))
            (define mids2 (remove-shadowed mids bound-ids))
            #`(let (#,@new-bs)
                #,(expand-seq (cddr ls) k-stx mids2))]
           [(let*)
            (define bs (syntax->list (cadr ls)))
            (define-values (rev-bs mids2)
              (for/fold ([acc '()] [ms mids]) ([b (in-list bs)])
                (define bl (syntax->list b))
                (define b2
                  (cond
                    [(= (length bl) 2) #`[#,(car bl) #,(rw (cadr bl) ms)]]
                    [(= (length bl) 4) #`[#,(car bl) #,(cadr bl) #,(caddr bl) #,(rw (cadddr bl) ms)]]
                    [else b]))
                (values (cons b2 acc) (remove-shadowed ms (list (car bl))))))
            #`(let* (#,@(reverse rev-bs))
                #,(expand-seq (cddr ls) k-stx mids2))]
           [(match)
            (define tgt (rw (cadr ls) mids))
            (define arms
              (for/list ([arm (in-list (cddr ls))])
                (define al (syntax->list arm))
                (define pat (car al))
                (define pvars
                  (cond [(identifier? pat) '()]
                        [(syntax->list pat) => cdr]
                        [else '()]))
                (define mids2 (remove-shadowed mids pvars))
                #`[#,pat #,(expand-seq (cdr al) k-stx mids2)]))
            #`(match #,tgt #,@arms)]
           [(let-view)
            (define-values (mut-kw rest)
              (if (and (pair? (cdr ls)) (kw=? (cadr ls) '#:mut))
                  (values (list (cadr ls)) (cddr ls))
                  (values '() (cdr ls))))
            (define bs (syntax->list (car rest)))
            (define-values (rev-bs mids2)
              (for/fold ([acc '()] [ms mids]) ([b (in-list bs)])
                (define bl (syntax->list b))
                (define lhs (car bl))
                (define lhs-ids (if (identifier? lhs) (list lhs) (syntax->list lhs)))
                (values (cons #`[#,lhs #,(rw (cadr bl) ms)] acc)
                        (remove-shadowed ms lhs-ids))))
            #`(let-view #,@mut-kw (#,@(reverse rev-bs))
                #,(expand-seq (cdr rest) k-stx mids2))]
           [else
            #`(begin #,(rw e mids) #,k-stx)])]))

    (define (expand-seq es k-stx mids)
      (cond
        [(null? es) k-stx]
        [(null? (cdr es)) (expand-tail (car es) k-stx mids)]
        [else
         (define first-e (car es))
         (define rest-k (expand-seq (cdr es) k-stx mids))
         (if (contains-control-op? first-e)
             (expand-tail first-e rest-k mids)
             #`(begin #,(rw first-e mids) #,rest-k))]))

    (expand-seq stxs fallthrough-stx masked-reg-ids)))

;; ============================================================================
;; define-vm macro
;; ============================================================================

(define-syntax (define-vm stx)
  (syntax-case stx ()
    [(_ name-stx item ...)
     (begin
       (unless (identifier? #'name-stx)
         (raise-syntax-error 'define-vm "expected VM name identifier" stx #'name-stx))
       (define vm-name (syntax-e #'name-stx))

       ;; Parse VM configuration options and opcode declarations
       (define-values (reg-ty-stx ret-ty-stx reg-init-stx reg-count reg-count-stx
                       cursor-count yield-interval extra-eff-stxs abort-stx opcode-stxs)
         (let loop ([xs (syntax->list #'(item ...))]
                    [rty #'i64] [retty #f] [rinit #f]
                    [rcnt 32] [rcnt-stx #f]
                    [ccnt #f] [yint #f] [effs '()] [ab #f])
           (cond
             [(null? xs)
              (values rty retty rinit rcnt rcnt-stx ccnt yint effs ab '())]
             [(kw=? (car xs) '#:reg-type)
              (when (null? (cdr xs)) (raise-syntax-error 'define-vm "#:reg-type requires a type" stx (car xs)))
              (loop (cddr xs) (cadr xs) retty rinit rcnt rcnt-stx ccnt yint effs ab)]
             [(kw=? (car xs) '#:ret-type)
              (when (null? (cdr xs)) (raise-syntax-error 'define-vm "#:ret-type requires a type" stx (car xs)))
              (loop (cddr xs) rty (cadr xs) rinit rcnt rcnt-stx ccnt yint effs ab)]
             [(kw=? (car xs) '#:reg-init)
              (when (null? (cdr xs)) (raise-syntax-error 'define-vm "#:reg-init requires an expression" stx (car xs)))
              (loop (cddr xs) rty retty (cadr xs) rcnt rcnt-stx ccnt yint effs ab)]
             [(kw=? (car xs) '#:reg-count)
              (when (null? (cdr xs)) (raise-syntax-error 'define-vm "#:reg-count requires a power-of-two integer" stx (car xs)))
              (loop (cddr xs) rty retty rinit (syntax-e (cadr xs)) (cadr xs) ccnt yint effs ab)]
             [(kw=? (car xs) '#:cursor-count)
              (when (null? (cdr xs)) (raise-syntax-error 'define-vm "#:cursor-count requires a positive integer" stx (car xs)))
              (define cv (syntax-e (cadr xs)))
              (unless (exact-positive-integer? cv)
                (raise-syntax-error 'define-vm "#:cursor-count must be a positive integer" stx (cadr xs)))
              (loop (cddr xs) rty retty rinit rcnt rcnt-stx cv yint effs ab)]
             [(kw=? (car xs) '#:yield-interval)
              (when (null? (cdr xs)) (raise-syntax-error 'define-vm "#:yield-interval requires a positive integer" stx (car xs)))
              (define yv (syntax-e (cadr xs)))
              (unless (exact-positive-integer? yv)
                (raise-syntax-error 'define-vm "#:yield-interval must be a positive integer" stx (cadr xs)))
              (loop (cddr xs) rty retty rinit rcnt rcnt-stx ccnt yv effs ab)]
             [(kw=? (car xs) '#:effects)
              (when (null? (cdr xs)) (raise-syntax-error 'define-vm "#:effects requires an effect list" stx (car xs)))
              (define el (syntax->list (cadr xs)))
              (unless el
                (raise-syntax-error 'define-vm "#:effects expects a list of effect identifiers" stx (cadr xs)))
              (for ([e (in-list el)])
                (unless (identifier? e)
                  (raise-syntax-error 'define-vm "effect name must be an identifier" stx e)))
              (loop (cddr xs) rty retty rinit rcnt rcnt-stx ccnt yint (append effs el) ab)]
             [(kw=? (car xs) '#:abort)
              (when (null? (cdr xs)) (raise-syntax-error 'define-vm "#:abort requires an effect name" stx (car xs)))
              (unless (identifier? (cadr xs))
                (raise-syntax-error 'define-vm "#:abort expects an identifier" stx (cadr xs)))
              (loop (cddr xs) rty retty rinit rcnt rcnt-stx ccnt yint effs (cadr xs))]
             [else
              (values rty retty rinit rcnt rcnt-stx ccnt yint effs ab xs)])))

       ;; STRICT compile-time power-of-two validation for #:reg-count!
       (unless (power-of-two? reg-count)
         (raise-syntax-error
          'define-vm
          (format "#:reg-count must be a positive power of two (got ~v) so `(bitand r ~a)` proves register bounds in Z3 with zero per-operand checks"
                  reg-count (if (exact-integer? reg-count) (- reg-count 1) "mask"))
          stx (or reg-count-stx stx)))

       (define reg-mask (- reg-count 1))
       (define final-ret-ty-stx (or ret-ty-stx reg-ty-stx))
       (define final-reg-init (or reg-init-stx (default-reg-init-stx reg-ty-stx)))
       (define eff-id (or abort-stx (datum->syntax #'name-stx 'VmErr #'name-stx)))

       ;; Deduplicate effects list for exec-<Name>
       (define all-eff-stxs
         (let ([seen (make-hasheq)])
           (hash-set! seen (syntax-e eff-id) #t)
           (cons eff-id
                 (for/list ([e (in-list extra-eff-stxs)]
                            #:unless (let ([s (syntax-e e)])
                                       (if (hash-has-key? seen s)
                                           #t
                                           (begin (hash-set! seen s #t) #f))))
                   e))))

       (define has-suspend?
         (for/or ([e (in-list all-eff-stxs)])
           (eq? (syntax-e e) 'Suspend)))
       (define enable-yield? (and yield-interval has-suspend?))

       ;; Parse all (opcode ...) declarations
       (when (null? opcode-stxs)
         (raise-syntax-error 'define-vm "at least one `(opcode ...)` declaration is required" stx))
       (when (> (length opcode-stxs) 256)
         (raise-syntax-error 'define-vm "at most 256 opcodes are supported (u8 opcode tag)" stx))

       (define seen-op-names (make-hasheq))
       (define opcodes
         (for/list ([ostx (in-list opcode-stxs)] [code (in-naturals)])
           (define op (parse-opcode-decl ostx code stx))
           (when (hash-has-key? seen-op-names (vm-opcode-name-sym op))
             (raise-syntax-error 'define-vm
                                 (format "duplicate opcode name `~a`" (vm-opcode-name-sym op))
                                 stx (vm-opcode-name-stx op)))
           (hash-set! seen-op-names (vm-opcode-name-sym op) #t)
           op))
       (define op-count (length opcodes))

       ;; Generated top-level identifiers in caller's lexical scope
       (define inst-id         (format-id #'name-stx "~a-Inst" #'name-stx #:source #'name-stx))
       (define reg-count-id    (format-id #'name-stx "~a-reg-count" #'name-stx #:source #'name-stx))
       (define op-count-id     (format-id #'name-stx "~a-op-count" #'name-stx #:source #'name-stx))
       (define verify-id       (format-id #'name-stx "verify-~a" #'name-stx #:source #'name-stx))
       (define verify-ok-id    (format-id #'name-stx "verify-~a-ok?" #'name-stx #:source #'name-stx))
       (define exec-id         (format-id #'name-stx "exec-~a" #'name-stx #:source #'name-stx))
       (define run-id          (format-id #'name-stx "run-~a" #'name-stx #:source #'name-stx))
       (define op-table-id     (format-id #'name-stx "~a-opcode-table" #'name-stx #:source #'name-stx))
       (define explain-id      (format-id #'name-stx "explain-~a" #'name-stx #:source #'name-stx))
       (define explain-str-id  (format-id #'name-stx "explain-~a->string" #'name-stx #:source #'name-stx))

       ;; 1. Opcode ID constant macros (both bare `OP_ADD` and `(OP_ADD)` expand to tag literal!)
       (define op-const-defs
         (for/list ([op (in-list opcodes)])
           (define oid (vm-opcode-name-stx op))
           (define code (vm-opcode-code op))
           #`(define-syntax #,oid
               (rkt1:make-set!-transformer
                (rkt1:lambda (s)
                  (rkt1:syntax-case s ()
                    [id (rkt1:identifier? (rkt1:syntax id)) (rkt1:syntax #,code)]
                    [(id) (rkt1:syntax #,code)]))))))

       ;; 2. Bytecode verifier arms (checked per instruction inside `for-index`)
       (define verify-arms
         (for/list ([op (in-list opcodes)])
           (define checks
             (for/list ([arg (in-list (vm-opcode-operands op))]
                        #:when (or (eq? (vm-operand-kind arg) 'reg)
                                   (eq? (vm-operand-kind arg) 'jump)
                                   (and (eq? (vm-operand-kind arg) 'cursor) cursor-count)))
               (define fsym (vm-operand-field-sym arg))
               (case (vm-operand-kind arg)
                 [(reg)
                  (with-ctx-note
                   #`(unless (< (field inst #,(datum->syntax #'here fsym)) #,reg-count)
                       (perform #,eff-id))
                   (format "verify-~a opcode ~a: check reg operand `~a` < ~a"
                           vm-name (vm-opcode-name-sym op) (vm-operand-name-sym arg) reg-count))]
                 [(jump)
                  (with-ctx-note
                   #`(unless (< (field inst #,(datum->syntax #'here fsym)) n)
                       (perform #,eff-id))
                   (format "verify-~a opcode ~a: check jump operand `~a` < n"
                           vm-name (vm-opcode-name-sym op) (vm-operand-name-sym arg)))]
                 [(cursor)
                  (with-ctx-note
                   #`(unless (< (field inst #,(datum->syntax #'here fsym)) #,cursor-count)
                       (perform #,eff-id))
                   (format "verify-~a opcode ~a: check cursor operand `~a` < ~a"
                           vm-name (vm-opcode-name-sym op) (vm-operand-name-sym arg) cursor-count))])))
           #`[(= op #,(vm-opcode-code op))
              #,(if (null? checks) #'(void) #`(begin #,@checks))]))

       ;; 3. Dispatch loop opcode arms with Z3-proven masked register operands!
       (define regs-id  (datum->syntax #'here 'regs #'name-stx))
       (define pc-id    (datum->syntax #'here 'pc #'name-stx))
       (define n-id     (datum->syntax #'here 'n #'name-stx))
       (define inst-v   (datum->syntax #'here 'inst #'name-stx))
       (define steps-id (datum->syntax #'here 'steps #'name-stx))
       (define next-steps-id (and enable-yield? (datum->syntax #'here 'next-steps #'name-stx)))

       (define fallthrough-stx
         (if enable-yield?
             #`(recur (+ #,pc-id 1) #,next-steps-id)
             #`(recur (+ #,pc-id 1))))

       (define (imm-bind-rhs raw-expr)
         (define rty-sym (and (identifier? reg-ty-stx) (syntax-e reg-ty-stx)))
         (case rty-sym
           [(u64) raw-expr]
           [(u8 u16 u32 i8 i16 i32 i64) #`(trunc #,reg-ty-stx #,raw-expr)]
           [else #`(trunc i64 #,raw-expr)]))

       (define dispatch-arms
         (for/list ([op (in-list opcodes)])
           (define masked-reg-ids
             (for/list ([arg (in-list (vm-opcode-operands op))]
                        #:when (eq? (vm-operand-kind arg) 'reg))
               (vm-operand-name-stx arg)))
           ;; Bind each operand cleanly; reg operands MUST let-bind raw value first so
           ;; `(bitand raw-p mask)` enters Z3 QF_BV with exact equality `(= r (bvand raw mask))`!
           (define operand-binds
             (apply append
                    (for/list ([arg (in-list (vm-opcode-operands op))])
                      (define aid (vm-operand-name-stx arg))
                      (define fid (datum->syntax #'here (vm-operand-field-sym arg)))
                      (define raw-field #`(field #,inst-v #,fid))
                      (case (vm-operand-kind arg)
                        [(reg)
                         (define raw-id (generate-temporary (string->symbol (format "raw-~a" (vm-operand-name-sym arg)))))
                         (list #`[#,raw-id #,raw-field]
                               #`[#,aid (bitand #,raw-id #,reg-mask)])]
                        [(jump imm-u64)
                         (list #`[#,aid #,raw-field])]
                        [(cursor)
                         (if (and cursor-count (power-of-two? cursor-count))
                             (let ([raw-id (generate-temporary 'raw-cur)])
                               (list #`[#,raw-id #,raw-field]
                                     #`[#,aid (bitand #,raw-id #,(- cursor-count 1))]))
                             (list #`[#,aid #,raw-field]))]
                        [(imm const)
                         (list #`[#,aid #,(imm-bind-rhs raw-field)])]
                        [(imm-i64)
                         (list #`[#,aid (trunc i64 #,raw-field)])]))))
           (define body-expanded
             (expand-opcode-seq (vm-opcode-body-stxs op)
                                fallthrough-stx
                                regs-id pc-id n-id eff-id next-steps-id
                                reg-mask reg-count vm-name (vm-opcode-name-sym op)
                                masked-reg-ids))
           (define arm-body
             (if (null? operand-binds)
                 body-expanded
                 #`(let* (#,@operand-binds) #,body-expanded)))
           #`[(= op #,(vm-opcode-code op)) #,arm-body]))

       (define fetch-inst-expr
         (with-ctx-note #`(slice-ref prog #,pc-id)
                        (format "define-vm ~a: fetch instruction at pc (proven pc < n)" vm-name)))

       (define dispatch-cond
         #`(let* ([#,inst-v #,fetch-inst-expr]
                  [op (field #,inst-v op)])
             (cond
               #,@dispatch-arms
               [else (perform #,eff-id)])))

       (define loop-body
         (if enable-yield?
             #`(begin
                 (when (>= #,pc-id #,n-id)
                   (perform #,eff-id))
                 (let ([#,next-steps-id : u64
                        (let ([__s1 (+ #,steps-id 1)])
                          (if (>= __s1 #,yield-interval)
                              (begin
                                (perform Suspend)
                                0)
                              __s1))])
                   #,dispatch-cond))
             #`(begin
                 (when (>= #,pc-id #,n-id)
                   (perform #,eff-id))
                 #,dispatch-cond)))

       (define loop-bindings
         (if enable-yield?
             #`([#,pc-id : u64 0] [#,steps-id : u64 0])
             #`([#,pc-id : u64 0])))

       (define run-fn-defs
         (if final-reg-init
             (list
              #`(define-fn (#,run-id [prog : (Ref (Slice #,inst-id #,n-id))]
                                     [#,n-id : u64]) -> #,final-ret-ty-stx
                  #:effects (#,@all-eff-stxs)
                  (let ([__reg-arr (array-repeat #,final-reg-init #,reg-count)])
                    (let-view #:mut ([#,regs-id (array-slice __reg-arr)])
                      (#,exec-id prog #,n-id #,regs-id)))))
             '()))

       ;; 4. EXPLAIN metadata table datum generated from the exact same parsed opcodes
       (define explain-table-datum
         (for/list ([op (in-list opcodes)])
           (list (vm-opcode-code op)
                 (vm-opcode-name-sym op)
                 (for/list ([arg (in-list (vm-opcode-operands op))])
                   (list (vm-operand-name-sym arg) (vm-operand-kind arg)))
                 (vm-opcode-flags op))))

       #`(begin
           ;; Opcode constants & VM metadata constants
           #,@op-const-defs

           (define-syntax #,reg-count-id
             (rkt1:make-set!-transformer
              (rkt1:lambda (s)
                (rkt1:syntax-case s ()
                  [id (rkt1:identifier? (rkt1:syntax id)) (rkt1:syntax #,reg-count)]
                  [(id) (rkt1:syntax #,reg-count)]))))

           (define-syntax #,op-count-id
             (rkt1:make-set!-transformer
              (rkt1:lambda (s)
                (rkt1:syntax-case s ()
                  [id (rkt1:identifier? (rkt1:syntax id)) (rkt1:syntax #,op-count)]
                  [(id) (rkt1:syntax #,op-count)]))))

           ;; 1. Instruction layout struct
           (define-struct #,inst-id #:layout c
             [op : u8]
             [p1 : u64]
             [p2 : u64]
             [p3 : u64])

           ;; 2. Bytecode Verifier (checks opcode tag + every reg/jump/cursor operand)
           (define-fn (#,verify-id [prog : (Ref (Slice #,inst-id #,n-id))]
                                   [#,n-id : u64]) -> bool
             #:effects (#,eff-id)
             (for-index ([pc #,n-id])
               (let* ([inst #,(with-ctx-note #'(slice-ref prog pc)
                                             (format "verify-~a: fetch instruction at pc" vm-name))]
                      [op (field inst op)])
                 (cond
                   #,@verify-arms
                   [else (perform #,eff-id)])))
             #t)

           (define-fn (#,verify-ok-id [prog : (Ref (Slice #,inst-id #,n-id))]
                                      [#,n-id : u64]) -> bool
             (handle (#,verify-id prog #,n-id)
               [(#,eff-id) #f]))

           ;; 3. Dispatch Loop with Z3-proven masked register file
           (define-fn (#,exec-id [prog : (Ref (Slice #,inst-id #,n-id))]
                                 [#,n-id : u64]
                                 [#,regs-id : (Mut (Slice #,reg-ty-stx #,reg-count))]) -> #,final-ret-ty-stx
             #:effects (#,@all-eff-stxs)
             (loop #,loop-bindings
               #:invariant (<= #,pc-id #,n-id)
               #,loop-body))

           #,@run-fn-defs

           ;; 4. Phase-0 EXPLAIN metadata & formatter (same source of truth -> cannot drift!)
           (rkt:define #,op-table-id '#,explain-table-datum)
           (rkt:define (#,explain-id prog)
             (vm:format-explain-program #,op-table-id prog))
           (rkt:define (#,explain-str-id prog)
             (vm:format-explain-string #,op-table-id prog))
           (module+ explain
             (provide #,op-table-id #,explain-id #,explain-str-id))))]))
