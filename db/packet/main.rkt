#lang racket/base

;; #lang db/packet — Wire-Format Frame Parser & Encoder Surface Language.
;;
;; Built purely as untrusted Racket macros over #lang bedrock:
;;   - (define-frame Name [#:endian le|be] [#:error ErrEff] [field : ty ...] ...)
;;     Computes byte offsets and total frame size at macro-expansion time,
;;     generates a C-layout struct for non-#:expect fields, and generates
;;     `parse-Name` with a single length check + #:expect validations.
;;     The Bedrock kernel checker proves every load-le/load-be in bounds.
;;
;;   - (define-encoder (fn-name [tx : ...] [cap : ...] [cursor : ...] ...)
;;       #:effects (ErrEff ...) put-stmt ...)
;;     Computes total encoded size at macro-expansion time, snapshots `cursor`
;;     into an immutable local, emits ONE capacity check, writes all fields via
;;     store-le!/store-be!, and advances `cursor`.
;;     The Bedrock kernel checker proves every store in bounds.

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
         define-frame
         define-encoder
         put-u8
         put-i8
         put-u16-le
         put-u16-be
         put-i16-le
         put-i16-be
         put-u32-le
         put-u32-be
         put-i32-le
         put-i32-be
         put-u64-le
         put-u64-be
         put-i64-le
         put-i64-be
         put-f64-le
         put-f64-be)

;; ============================================================================
;; Put Statement Stubs (expanded syntactically inside define-encoder)
;; ============================================================================

(define-syntax (define-put-stubs stx)
  (syntax-case stx ()
    [(_ name ...)
     #'(begin
         (define-syntax (name s)
           (raise-syntax-error 'name
                               "db/packet put form may only be used inside define-encoder"
                               s))
         ...)]))

(define-put-stubs
  put-u8 put-i8
  put-u16-le put-u16-be put-i16-le put-i16-be
  put-u32-le put-u32-be put-i32-le put-i32-be
  put-u64-le put-u64-be put-i64-le put-i64-be
  put-f64-le put-f64-be)

;; ============================================================================
;; Compile-Time Helpers
;; ============================================================================

(begin-for-syntax
  (define (scalar-byte-size ty-stx who)
    (unless (identifier? ty-stx)
      (raise-syntax-error who "expected scalar field type (u8..u64, i8..i64, f64)" ty-stx))
    (case (syntax-e ty-stx)
      [(u8 i8) 1]
      [(u16 i16) 2]
      [(u32 i32) 4]
      [(u64 i64 f64) 8]
      [else
       (raise-syntax-error who
                           (format "unsupported wire scalar type `~a` (expected u8/i8/u16/i16/u32/i32/u64/i64/f64)"
                                   (syntax-e ty-stx))
                           ty-stx)]))

  (define (with-ctx-note stx note [loc-stx stx])
    (define relocated (datum->syntax stx (syntax-e stx) loc-stx stx))
    (define prev (syntax-property relocated 'bedrock-context))
    (define merged
      (cond [(list? prev) (cons note prev)]
            [(string? prev) (list note prev)]
            [else (list note)]))
    (syntax-property relocated 'bedrock-context merged))

  ;; Parse a single frame field spec:
  ;;   [fname : ty]
  ;;   [fname : ty #:expect val]
  ;;   [fname : ty #:endian le|be]
  ;;   [fname : ty #:expect val #:endian le|be]
  ;; Returns (list fname-stx ty-stx size endian-sym expect-stx-or-#f orig-stx)
  (define (parse-frame-field fstx default-endian)
    (define lst (syntax->list fstx))
    (unless (and lst (>= (length lst) 3)
                 (identifier? (car lst))
                 (identifier? (cadr lst))
                 (eq? (syntax-e (cadr lst)) ':))
      (raise-syntax-error 'define-frame
                          "expected field specification `[name : type ...]`"
                          fstx))
    (define fname (car lst))
    (define ty-stx (caddr lst))
    (define sz (scalar-byte-size ty-stx 'define-frame))
    (let loop ([xs (cdddr lst)] [expect-stx #f] [endian default-endian])
      (cond
        [(null? xs)
         (list fname ty-stx sz endian expect-stx fstx)]
        [(eq? (syntax-e (car xs)) '#:expect)
         (when (null? (cdr xs))
           (raise-syntax-error 'define-frame "#:expect requires a value" fstx (car xs)))
         (loop (cddr xs) (cadr xs) endian)]
        [(eq? (syntax-e (car xs)) '#:endian)
         (when (null? (cdr xs))
           (raise-syntax-error 'define-frame "#:endian requires `le` or `be`" fstx (car xs)))
         (define esym (and (identifier? (cadr xs)) (syntax-e (cadr xs))))
         (unless (memq esym '(le be))
           (raise-syntax-error 'define-frame "#:endian must be `le` or `be`" fstx (cadr xs)))
         (loop (cddr xs) expect-stx esym)]
        [else
         (raise-syntax-error 'define-frame "unexpected option in field specification" fstx (car xs))])))

  ;; Decode a `put-*` statement into (values store-op-sym ty-sym byte-size val-stx orig-stx)
  (define (parse-put-stmt pstx)
    (define lst (syntax->list pstx))
    (unless (and lst (= (length lst) 2) (identifier? (car lst)))
      (raise-syntax-error 'define-encoder
                          "expected `(put-<type> expr)` statement"
                          pstx))
    (define head-sym (syntax-e (car lst)))
    (define val-stx (cadr lst))
    (define spec
      (case head-sym
        [(put-u8)     '(store-le! u8  1)]
        [(put-i8)     '(store-le! i8  1)]
        [(put-u16-le) '(store-le! u16 2)]
        [(put-u16-be) '(store-be! u16 2)]
        [(put-i16-le) '(store-le! i16 2)]
        [(put-i16-be) '(store-be! i16 2)]
        [(put-u32-le) '(store-le! u32 4)]
        [(put-u32-be) '(store-be! u32 4)]
        [(put-i32-le) '(store-le! i32 4)]
        [(put-i32-be) '(store-be! i32 4)]
        [(put-u64-le) '(store-le! u64 8)]
        [(put-u64-be) '(store-be! u64 8)]
        [(put-i64-le) '(store-le! i64 8)]
        [(put-i64-be) '(store-be! i64 8)]
        [(put-f64-le) '(store-le! f64 8)]
        [(put-f64-be) '(store-be! f64 8)]
        [else
         (raise-syntax-error 'define-encoder
                             (format "unsupported encoder statement `~a`" head-sym)
                             pstx (car lst))]))
    (values (car spec) (cadr spec) (caddr spec) val-stx pstx)))

;; ============================================================================
;; define-frame
;; ============================================================================

(define-syntax (define-frame stx)
  (define items (syntax->list stx))
  (unless (and items (>= (length items) 2) (identifier? (cadr items)))
    (raise-syntax-error 'define-frame
                        "expected `(define-frame Name [field : ty] ...)`"
                        stx))
  (define name-id (cadr items))
  (define frame-name (syntax-e name-id))
  (define-values (default-endian err-id field-stxs)
    (let loop ([xs (cddr items)] [end 'le] [err #f])
      (cond
        [(null? xs) (values end err '())]
        [(eq? (syntax-e (car xs)) '#:endian)
         (when (null? (cdr xs))
           (raise-syntax-error 'define-frame "#:endian requires `le` or `be`" stx (car xs)))
         (define esym (and (identifier? (cadr xs)) (syntax-e (cadr xs))))
         (unless (memq esym '(le be))
           (raise-syntax-error 'define-frame "#:endian must be `le` or `be`" stx (cadr xs)))
         (loop (cddr xs) esym err)]
        [(eq? (syntax-e (car xs)) '#:error)
         (when (null? (cdr xs))
           (raise-syntax-error 'define-frame "#:error requires an effect name" stx (car xs)))
         (unless (identifier? (cadr xs))
           (raise-syntax-error 'define-frame "#:error expects an identifier" stx (cadr xs)))
         (loop (cddr xs) end (cadr xs))]
        [else (values end err xs)])))

  (define wire-err-id (or err-id (datum->syntax name-id 'WireErr name-id)))
  (define parse-fn-id
    (datum->syntax name-id
                   (string->symbol (format "parse-~a" frame-name))
                   name-id))

  ;; Parse all fields and assign byte offsets
  (define-values (rev-fields total-size)
    (for/fold ([acc '()] [off 0]) ([fstx (in-list field-stxs)])
      (define parsed (parse-frame-field fstx default-endian))
      (define sz (list-ref parsed 2))
      (values (cons (cons off parsed) acc) (+ off sz))))
  (define laid-out (reverse rev-fields))

  ;; Separate non-#:expect struct fields and #:expect validation checks
  (define struct-fields
    (for/list ([entry (in-list laid-out)]
               #:unless (list-ref entry 5))
      (define fname (list-ref entry 1))
      (define ty-stx (list-ref entry 2))
      (define orig (list-ref entry 6))
      (datum->syntax orig (list fname (datum->syntax #'here ':) ty-stx) orig)))

  (define (make-load-stx entry buf-id)
    (define off (list-ref entry 0))
    (define fname (list-ref entry 1))
    (define ty-stx (list-ref entry 2))
    (define sz (list-ref entry 3))
    (define endian (list-ref entry 4))
    (define orig (list-ref entry 6))
    (define load-op (if (eq? endian 'be) #'load-be #'load-le))
    (define off-stx (datum->syntax orig off orig))
    (define raw #`(#,load-op #,ty-stx #,buf-id #,off-stx))
    (with-ctx-note raw
                   (format "field ~a of frame ~a (offset ~a, ~a bytes)"
                           (syntax-e fname) frame-name off sz)
                   orig))

  (define buf-id #'buf)
  (define n-id #'n)

  (define ctor-args
    (for/list ([entry (in-list laid-out)]
               #:unless (list-ref entry 5))
      (make-load-stx entry buf-id)))

  (define construct-stx
    (with-ctx-note #`(#,name-id #,@ctor-args)
                   (format "constructing frame ~a" frame-name)
                   stx))

  ;; Wrap construct-stx inside nested #:expect checks (in field order)
  (define expect-entries
    (filter (lambda (e) (list-ref e 5)) laid-out))

  (define checked-body
    (for/fold ([inner construct-stx]) ([entry (in-list (reverse expect-entries))])
      (define fname (list-ref entry 1))
      (define expect-val (list-ref entry 5))
      (define orig (list-ref entry 6))
      (define load-e (make-load-stx entry buf-id))
      (with-ctx-note
       #`(if (= #,load-e #,expect-val)
             #,inner
             (perform #,wire-err-id))
       (format "expected value for field ~a of frame ~a" (syntax-e fname) frame-name)
       orig)))

  (define parser-body
    (if (> total-size 0)
        (with-ctx-note
         #`(if (>= #,n-id #,(datum->syntax stx total-size stx))
               #,checked-body
               (perform #,wire-err-id))
         (format "frame ~a length check (~a bytes)" frame-name total-size)
         stx)
        checked-body))

  (define struct-decl
    (datum->syntax stx
                   (syntax-e #`(define-struct #,name-id #:layout c #,@struct-fields))
                   stx))

  (define parser-decl
    (with-ctx-note
     #`(define-fn (#,parse-fn-id [#,buf-id : (Ref (Slice u8 #,n-id))] [#,n-id : u64]) -> #,name-id
         #:effects (#,wire-err-id)
         #,parser-body)
     (format "frame parser parse-~a" frame-name)
     stx))

  #`(begin
      #,struct-decl
      #,parser-decl))

;; ============================================================================
;; define-encoder
;; ============================================================================

(define-syntax (define-encoder stx)
  (define items (syntax->list stx))
  (unless (and items (>= (length items) 3))
    (raise-syntax-error 'define-encoder
                        "expected `(define-encoder (name [tx : ...] [cap : ...] [cursor : ...] ...) #:effects (...) put ...)`"
                        stx))
  (define hdr-stx (cadr items))
  (define hdr (syntax->list hdr-stx))
  (unless (and hdr (>= (length hdr) 4) (identifier? (car hdr)))
    (raise-syntax-error 'define-encoder
                        "encoder header must be `(name [tx : (Mut (Slice u8 cap))] [cap : u64] [cursor : (Mut u64)] ...)`"
                        hdr-stx))
  (define fn-name-id (car hdr))
  (define fn-name (syntax-e fn-name-id))
  (define param-stxs (cdr hdr))

  (define (param-name-id pstx desc)
    (define pl (syntax->list pstx))
    (unless (and pl (= (length pl) 3) (identifier? (car pl)) (eq? (syntax-e (cadr pl)) ':))
      (raise-syntax-error 'define-encoder (format "expected ~a parameter `[name : type]`" desc) pstx))
    (car pl))

  (define tx-id (param-name-id (list-ref param-stxs 0) "transmit buffer"))
  (define cap-id (param-name-id (list-ref param-stxs 1) "capacity"))
  (define cursor-id (param-name-id (list-ref param-stxs 2) "cursor"))

  ;; Parse optional `-> ret`, `#:effects (...)`, `#:requires p`, `#:ensures p`
  (define-values (ret-stx eff-stxs req-clauses ens-clauses put-stxs)
    (let loop ([xs (cddr items)] [ret #f] [effs #f] [reqs '()] [enss '()])
      (cond
        [(null? xs) (values ret effs (reverse reqs) (reverse enss) '())]
        [(and (identifier? (car xs)) (eq? (syntax-e (car xs)) '->))
         (when (null? (cdr xs))
           (raise-syntax-error 'define-encoder "`->` requires return type" stx (car xs)))
         (loop (cddr xs) (cadr xs) effs reqs enss)]
        [(eq? (syntax-e (car xs)) '#:effects)
         (when (null? (cdr xs))
           (raise-syntax-error 'define-encoder "#:effects requires effect list" stx (car xs)))
         (define el (syntax->list (cadr xs)))
         (unless el
           (raise-syntax-error 'define-encoder "#:effects expects a list of effects" stx (cadr xs)))
         (loop (cddr xs) ret el reqs enss)]
        [(eq? (syntax-e (car xs)) '#:requires)
         (when (null? (cdr xs))
           (raise-syntax-error 'define-encoder "#:requires requires a predicate" stx (car xs)))
         (loop (cddr xs) ret effs (cons (cadr xs) reqs) enss)]
        [(eq? (syntax-e (car xs)) '#:ensures)
         (when (null? (cdr xs))
           (raise-syntax-error 'define-encoder "#:ensures requires a predicate" stx (car xs)))
         (loop (cddr xs) ret effs reqs (cons (cadr xs) enss))]
        [else
         (values ret effs (reverse reqs) (reverse enss) xs)])))

  (define final-ret (or ret-stx #'Unit))
  (define final-effs
    (if eff-stxs
        eff-stxs
        (list (datum->syntax fn-name-id 'WireErr fn-name-id))))
  (when (null? final-effs)
    (raise-syntax-error 'define-encoder
                        "encoder must declare at least one abort effect in #:effects"
                        stx))
  (define err-eff-id (car final-effs))

  ;; Parse all put-* statements and compute offsets + total size
  (define-values (rev-puts total-size)
    (for/fold ([acc '()] [off 0]) ([pstx (in-list put-stxs)] [idx (in-naturals 1)])
      (define-values (store-op ty-sym sz val-stx orig) (parse-put-stmt pstx))
      (values (cons (list idx off store-op ty-sym sz val-stx orig) acc) (+ off sz))))
  (define puts (reverse rev-puts))

  (define c-id #'c)

  (define store-stmts
    (for/list ([p (in-list puts)])
      (define idx (list-ref p 0))
      (define off (list-ref p 1))
      (define store-op-id (if (eq? (list-ref p 2) 'store-be!) #'store-be! #'store-le!))
      (define ty-id (datum->syntax #'here (list-ref p 3)))
      (define val-stx (list-ref p 5))
      (define orig (list-ref p 6))
      (define off-expr
        (if (zero? off)
            c-id
            #`(+ #,c-id #,(datum->syntax orig off orig))))
      (with-ctx-note
       #`(#,store-op-id #,ty-id #,tx-id #,off-expr #,val-stx)
       (format "encoder ~a write #~a (offset +~a)" fn-name idx off)
       orig)))

  (define body-stx
    (if (zero? total-size)
        #'(void)
        (let ([tot-stx (datum->syntax stx total-size stx)])
          (with-ctx-note
           #`(let ([#,c-id (deref #,cursor-id)])
               (if (and (>= #,cap-id #,tot-stx)
                        (<= #,c-id (- #,cap-id #,tot-stx)))
                   (begin
                     #,@store-stmts
                     (mut-set! #,cursor-id (+ #,c-id #,tot-stx)))
                   (perform #,err-eff-id)))
           (format "encoder ~a bounds check (~a bytes)" fn-name total-size)
           stx))))

  (define req-stxs
    (apply append (for/list ([r (in-list req-clauses)]) (list #'#:requires r))))
  (define ens-stxs
    (apply append (for/list ([e (in-list ens-clauses)]) (list #'#:ensures e))))

  (with-ctx-note
   #`(define-fn (#,fn-name-id #,@param-stxs) -> #,final-ret
       #:effects (#,@final-effs)
       #,@req-stxs
       #,@ens-stxs
       #,body-stx)
   (format "encoder ~a" fn-name)
   stx))
