#lang racket/base

;; #lang bedrock — The Bedrock Typed Kernel Language.
;;
;; Exports the kernel module expander, declaration forms, type/mode keywords,
;; expression forms, and safe primitive operators.
;; Unsafe operations live exclusively in `bedrock/unsafe`.

(require (for-syntax racket/base
                     racket/syntax)
         "expander.rkt")

(provide
 ;; Module & macro plumbing
 (rename-out [bedrock-module-begin #%module-begin]
             [bedrock-require require]
             [bedrock-provide provide])
 #%datum #%app #%top #%top-interaction
 only-in except-in rename-in prefix-in
 all-defined-out all-from-out struct-out
 for-syntax for-template for-label for-meta
 quote submod
 begin begin-for-syntax
 define-syntax define-syntaxes
 module module+ module*

 ;; Standard forms shared with racket/base (intercepted by surface-parse in bedrock bodies,
 ;; and directly usable in module+ test submodules!)
 let let* set! if when unless cond else and or not void lambda
 + - * / = < <= > >= min max _

 ;; Kernel declaration forms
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
 define-test

 ;; Types, passing modes, and built-in effects
 u8 u16 u32 u64 i8 i16 i32 i64 bool f64 Unit Never
 Ref Mut Array Simd Slice Ptr Box Shared Arena In AtomicU64 AtomicPtr MaybeUninit Actor Fn CFn
 -> :
 Suspend SuspendWait

 ;; Kernel control, view, and concurrency forms
 var return while break continue
 let-view with-view use-view for-index loop recur perform handle match switch if-let when-let
 dispatch tail-dispatch tail-call
 static-ref tls-get tls-set!
 cfn-null cfn-null? cfn-ref
 defer assert ignore with-arena with-epoch on @ sizeof

 ;; Struct, array, slice, and view operations
 field set-field! replace-field!
 array-make array-repeat array-ref array-set!
 slice-ref slice-set!
 slice-at sub-slice split-at array-slice box-deref shared-deref in-deref

 ;; Safe primitives
 +! -! *! rem neg clamp
 bitand bitor bitxor bitnot shl shr ctz clz popcnt
 bswap rotl rotr mul-hi crc32-ieee clmul32 clmul64 likely unlikely
 prefetch prefetch-write cpu-has?
 slice-copy! slice-move! slice-fill! slice-equal? slice-compare
 simd-splat simd-make simd-extract simd-insert simd-shuffle
 simd-load simd-store! simd-bitcast
 simd-add simd-sub simd-mul simd-div simd-neg
 simd-min simd-max simd-add-sat simd-sub-sat
 simd-and simd-or simd-xor simd-not simd-shl simd-shr
 simd-eq simd-ne simd-lt simd-le simd-gt simd-ge simd-select
 simd-movemask simd-any simd-all simd-mask-count simd-reduce-add
 !=
 f+ f- f* f/ fneg f= f!= f< f<= f> f>= f-nan?
 i64->f64 u64->f64 f64->i64 f64->u64 f64->bits bits->f64
 zext sext trunc
 load-le load-be store-le! store-be!
 deref mut-set! swap!
 box-new box-unbox
 maybe-uninit-uninit maybe-uninit-new maybe-uninit-write!
 share shared-clone shared-ref-count retain epoch-load epoch-retire
 arena-alloc arena-alloc-slice
 atomic-u64-new atomic-load atomic-store! atomic-fetch-add! atomic-fetch-sub! atomic-cas!
 atomic-ptr-new atomic-ptr-load atomic-ptr-store! atomic-ptr-cas! atomic-ptr-swap! atomic-shared-swap!
 actor-spawn actor-send! actor-ask!)

(define-syntax (define-kernel-stubs stx)
  (syntax-case stx ()
    [(_ name ...)
     #'(begin
         (define-syntax (name s)
           (raise-syntax-error 'name
                               "bedrock kernel form may only be used inside a bedrock declaration"
                               s))
         ...)]))

(define-kernel-stubs
  u8 u16 u32 u64 i8 i16 i32 i64 bool f64 Unit Never
  Ref Mut Array Simd Slice Ptr Box Shared Arena In AtomicU64 AtomicPtr MaybeUninit Actor Fn CFn
  -> :
  Suspend SuspendWait
  var return while break continue
  let-view use-view for-index loop recur perform handle match switch
  dispatch tail-dispatch tail-call
  static-ref tls-get tls-set!
  cfn-null cfn-null? cfn-ref
  defer assert ignore with-arena with-epoch on @ sizeof
  field set-field! replace-field!
  array-make array-repeat array-ref array-set!
  slice-ref slice-set!
  slice-at sub-slice split-at array-slice box-deref shared-deref in-deref
  +! -! *! rem neg clamp
  bitand bitor bitxor bitnot shl shr ctz clz popcnt
  bswap rotl rotr mul-hi crc32-ieee clmul32 clmul64 likely unlikely
  prefetch prefetch-write cpu-has?
  slice-copy! slice-move! slice-fill! slice-equal? slice-compare
  simd-splat simd-make simd-extract simd-insert simd-shuffle
  simd-load simd-store! simd-bitcast
  simd-add simd-sub simd-mul simd-div simd-neg
  simd-min simd-max simd-add-sat simd-sub-sat
  simd-and simd-or simd-xor simd-not simd-shl simd-shr
  simd-eq simd-ne simd-lt simd-le simd-gt simd-ge simd-select
  simd-movemask simd-any simd-all simd-mask-count simd-reduce-add
  !=
  f+ f- f* f/ fneg f= f!= f< f<= f> f>= f-nan?
  i64->f64 u64->f64 f64->i64 f64->u64 f64->bits bits->f64
  zext sext trunc
  load-le load-be store-le! store-be!
  deref mut-set! swap!
  box-new box-unbox
  maybe-uninit-uninit maybe-uninit-new maybe-uninit-write!
  share shared-clone shared-ref-count retain epoch-load epoch-retire
  arena-alloc arena-alloc-slice
  atomic-u64-new atomic-load atomic-store! atomic-fetch-add! atomic-fetch-sub! atomic-cas!
  atomic-ptr-new atomic-ptr-load atomic-ptr-store! atomic-ptr-cas! atomic-ptr-swap! atomic-shared-swap!
  actor-spawn actor-send! actor-ask!)

;; Hygienic chained borrow projection & sequential view sugar:
;;   (with-view [#:mut]
;;     ([target base -> step1 step2 ...]
;;      [x view-expr]
;;      ...)
;;     body ...)
;;
;; Each step in a `base -> step1 step2 ...` chain transforms the current view `cur`:
;;   shared-deref | (shared-deref)   -> (shared-deref cur)
;;   box-deref    | (box-deref)      -> (box-deref cur)
;;   in-deref     | (in-deref)       -> (in-deref cur)
;;   array-slice  | (array-slice)    -> (array-slice cur)
;;   fname        | (field fname)    -> (field cur fname)
;;   (slice-at idx)                  -> (slice-at cur idx)
;;   (sub-slice start len)           -> (sub-slice cur start len)
;;   (split-at k)                    -> (split-at cur k)   [final step only]
;;   (user-view arg ...)             -> (user-view cur arg ...)  [define-view]
(define-syntax (with-view stx)
  (define (kw=? s kw)
    (and (syntax? s) (eq? (syntax-e s) kw)))
  (define (sym=? s sym)
    (and (identifier? s) (eq? (syntax-e s) sym)))

  (define (wrap-let-view mut? lhs-stx view-stx body-stxs loc-stx)
    (if mut?
        (quasisyntax/loc loc-stx
          (let-view #:mut ([#,lhs-stx #,view-stx])
            #,@body-stxs))
        (quasisyntax/loc loc-stx
          (let-view ([#,lhs-stx #,view-stx])
            #,@body-stxs))))

  (define (step->view-stx cur-stx step-stx last-step?)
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
         (raise-syntax-error 'with-view
                             "expected view projection step (e.g. shared-deref, (field f), (slice-at i), (sub-slice s l), (split-at k), array-slice, box-deref, in-deref)"
                             stx step-stx))
       (define op (syntax-e (car sl)))
       (define args (cdr sl))
       (case op
         [(shared-deref)
          (unless (null? args)
            (raise-syntax-error 'with-view "`(shared-deref)` step takes no extra arguments" stx step-stx))
          (quasisyntax/loc step-stx (shared-deref #,cur-stx))]
         [(box-deref)
          (unless (null? args)
            (raise-syntax-error 'with-view "`(box-deref)` step takes no extra arguments" stx step-stx))
          (quasisyntax/loc step-stx (box-deref #,cur-stx))]
         [(in-deref)
          (unless (null? args)
            (raise-syntax-error 'with-view "`(in-deref)` step takes no extra arguments" stx step-stx))
          (quasisyntax/loc step-stx (in-deref #,cur-stx))]
         [(maybe-uninit-deref)
          (unless (null? args)
            (raise-syntax-error 'with-view "`(maybe-uninit-deref)` step takes no extra arguments" stx step-stx))
          (quasisyntax/loc step-stx (maybe-uninit-deref #,cur-stx))]
         [(array-slice)
          (unless (null? args)
            (raise-syntax-error 'with-view "`(array-slice)` step takes no extra arguments" stx step-stx))
          (quasisyntax/loc step-stx (array-slice #,cur-stx))]
         [(field)
          (unless (and (= (length args) 1) (identifier? (car args)))
            (raise-syntax-error 'with-view "`(field fname)` step expects 1 field name identifier" stx step-stx))
          (quasisyntax/loc step-stx (field #,cur-stx #,(car args)))]
         [(slice-at)
          (unless (= (length args) 1)
            (raise-syntax-error 'with-view "`(slice-at idx)` step expects 1 index expression" stx step-stx))
          (quasisyntax/loc step-stx (slice-at #,cur-stx #,(car args)))]
         [(sub-slice)
          (unless (= (length args) 2)
            (raise-syntax-error 'with-view "`(sub-slice start len)` step expects 2 arguments" stx step-stx))
          (quasisyntax/loc step-stx (sub-slice #,cur-stx #,(car args) #,(cadr args)))]
         [(split-at)
          (unless (= (length args) 1)
            (raise-syntax-error 'with-view "`(split-at k)` step expects 1 index expression" stx step-stx))
          (unless last-step?
            (raise-syntax-error 'with-view "`(split-at k)` may only appear as the final step in a with-view chain" stx step-stx))
          (quasisyntax/loc step-stx (split-at #,cur-stx #,(car args)))]
         [else
          ;; User-defined `define-view` projection step `(view-name arg ...)` -> `(view-name cur arg ...)`.
          (quasisyntax/loc step-stx (#,(car sl) #,cur-stx #,@args))])]))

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

  (define (expand-chain mut? target-lhs base-stx steps body-stxs)
    (let loop ([cur base-stx] [ss steps])
      (define pf (pure-field-step (car ss)))
      (cond
        [pf
         ;; Collapse consecutive pure field steps into nested `(field ...)` so
         ;; disjoint sibling paths (e.g. `s -> a x` and `s -> a y`) do not loan `s.a`.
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
              (wrap-let-view mut? target-lhs fexpr body-stxs last-stx)]
             [else
              (define tmp-id (generate-temporary 'view))
              (define inner (loop tmp-id rest))
              (wrap-let-view mut? tmp-id fexpr (list inner) last-stx)]))]
        [(null? (cdr ss))
         (define view-stx (step->view-stx cur (car ss) #t))
         (wrap-let-view mut? target-lhs view-stx body-stxs (car ss))]
        [else
         (define tmp-id (generate-temporary 'view))
         (define view-stx (step->view-stx cur (car ss) #f))
         (define inner (loop tmp-id (cdr ss)))
         (wrap-let-view mut? tmp-id view-stx (list inner) (car ss))])))

  (define (expand-binding mut? bind-stx body-stxs)
    (define bl (syntax->list bind-stx))
    (unless (and bl (>= (length bl) 2))
      (raise-syntax-error 'with-view
                          "expected `[x view-expr]` or `[x base -> step ...]`"
                          stx bind-stx))
    (cond
      [(= (length bl) 2)
       (wrap-let-view mut? (car bl) (cadr bl) body-stxs bind-stx)]
      [(and (>= (length bl) 3) (sym=? (caddr bl) '->))
       (define steps (cdddr bl))
       (when (null? steps)
         (raise-syntax-error 'with-view
                             "with-view chain requires at least one projection step after `->`"
                             stx bind-stx))
       (expand-chain mut? (car bl) (cadr bl) steps body-stxs)]
      [else
       (raise-syntax-error 'with-view
                           "expected `[x view-expr]` or `[x base -> step ...]`"
                           stx bind-stx)]))

  (define lst (syntax->list stx))
  (unless (and lst (>= (length lst) 3))
    (raise-syntax-error 'with-view
                        "expected `(with-view [#:mut] (binding ...) body ...)`"
                        stx))
  (define-values (mut? rest)
    (if (kw=? (cadr lst) '#:mut)
        (values #t (cddr lst))
        (values #f (cdr lst))))
  (when (< (length rest) 2)
    (raise-syntax-error 'with-view
                        "expected binding list and non-empty body"
                        stx))
  (define bind-stxs (syntax->list (car rest)))
  (unless (and bind-stxs (pair? bind-stxs))
    (raise-syntax-error 'with-view
                        "expected non-empty binding list"
                        stx (car rest)))
  (define body-stxs (cdr rest))
  (let loop ([bs bind-stxs])
    (if (null? (cdr bs))
        (expand-binding mut? (car bs) body-stxs)
        (expand-binding mut? (car bs) (list (loop (cdr bs)))))))

(define-syntax (if-let stx)
  (define (kw=? s kw) (and (syntax? s) (eq? (syntax-e s) kw)))
  (define lst (syntax->list stx))
  (unless (and lst (>= (length lst) 4))
    (raise-syntax-error 'if-let "expected `(if-let [#:ref|#:mut] (pat expr) then else)`" stx))
  (define-values (mode-stxs rest)
    (cond
      [(kw=? (cadr lst) '#:ref) (values (list (cadr lst)) (cddr lst))]
      [(kw=? (cadr lst) '#:mut) (values (list (cadr lst)) (cddr lst))]
      [else (values '() (cdr lst))]))
  (unless (= (length rest) 3)
    (raise-syntax-error 'if-let "expected `(if-let [#:ref|#:mut] (pat expr) then else)`" stx))
  (define bind (syntax->list (car rest)))
  (unless (and bind (= (length bind) 2))
    (raise-syntax-error 'if-let "expected `(pat expr)` binding" stx (car rest)))
  (quasisyntax/loc stx
    (match #,@mode-stxs #,(cadr bind)
      [#,(car bind) #,(cadr rest)]
      [_ #,(caddr rest)])))

(define-syntax (when-let stx)
  (define (kw=? s kw) (and (syntax? s) (eq? (syntax-e s) kw)))
  (define lst (syntax->list stx))
  (unless (and lst (>= (length lst) 3))
    (raise-syntax-error 'when-let "expected `(when-let [#:ref|#:mut] (pat expr) body ...)`" stx))
  (define-values (mode-stxs rest)
    (cond
      [(kw=? (cadr lst) '#:ref) (values (list (cadr lst)) (cddr lst))]
      [(kw=? (cadr lst) '#:mut) (values (list (cadr lst)) (cddr lst))]
      [else (values '() (cdr lst))]))
  (unless (>= (length rest) 2)
    (raise-syntax-error 'when-let "expected `(when-let [#:ref|#:mut] (pat expr) body ...)`" stx))
  (define bind (syntax->list (car rest)))
  (unless (and bind (= (length bind) 2))
    (raise-syntax-error 'when-let "expected `(pat expr)` binding" stx (car rest)))
  (quasisyntax/loc stx
    (match #,@mode-stxs #,(cadr bind)
      [#,(car bind) #,@(cdr rest) (void)]
      [_ (void)])))
