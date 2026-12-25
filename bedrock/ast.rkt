#lang racket/base

;; Shared serializable (prefab) AST, Type, Mode, Effect, Index, Obligation,
;; and Module Artifact definitions for #lang bedrock.
;;
;; Every struct here is #:prefab so checked module artifacts can be embedded
;; directly as datum literals inside compiled Racket .zo submodules.

(provide (all-defined-out))

;; ============================================================================
;; Source locations & macro context notes
;; ============================================================================

;; source : (or/c string? #f)
;; line, column, position, span : (or/c exact-integer? #f)
;; notes : (listof string?)  ; innermost-first macro context notes
(struct k-loc (source line column position span notes) #:prefab)

(define no-loc (k-loc #f #f #f #f #f '()))

(define (syntax->k-loc stx [extra-notes '()])
  (if (syntax? stx)
      (let* ([src (syntax-source stx)]
             [src-str (cond [(path? src) (path->string src)]
                            [(string? src) src]
                            [(symbol? src) (symbol->string src)]
                            [else #f])]
             [prop-notes (let ([p (syntax-property stx 'bedrock-context)])
                           (cond [(list? p) p]
                                 [(string? p) (list p)]
                                 [else '()]))])
        (k-loc src-str
               (syntax-line stx)
               (syntax-column stx)
               (syntax-position stx)
               (syntax-span stx)
               (append extra-notes prop-notes)))
      no-loc))

(define (format-k-loc loc)
  (if (not (k-loc? loc))
      "<unknown>"
      (let* ([src (or (k-loc-source loc) "<unknown>")]
             [line (k-loc-line loc)]
             [col (k-loc-column loc)]
             [base (if line
                       (if col
                           (format "~a:~a:~a" src line col)
                           (format "~a:~a" src line))
                       src)]
             [notes (k-loc-notes loc)])
        (if (null? notes)
            base
            (format "~a [~a]" base (apply string-append
                                          (let loop ([ns notes])
                                            (cond [(null? ns) '()]
                                                  [(null? (cdr ns)) (list (car ns))]
                                                  [else (list* (car ns) "; " (loop (cdr ns)))]))))))))

;; ============================================================================
;; Cross-module qualified references
;; ============================================================================

;; mod-path : (or/c string? #f) ; canonical resolved path string, or #f for current module / builtin
;; name     : symbol?
(struct k-ref (mod-path name) #:prefab)

;; ============================================================================
;; Index expressions & predicates (QF_BV index language)
;; ============================================================================

;; Index terms:
;;   (ix-lit val width)           ; integer literal with bit width (default 64)
;;   (ix-var name width signed?)  ; immutable integer var (ghost or runtime)
;;   (ix-binop op lhs rhs width)  ; op in '(+ - * bitand bitor bitxor shl shr)
;;   (ix-unop op arg width)       ; op in '(bitnot neg)
;;   (ix-cast op arg from-w to-w) ; op in '(zext sext trunc)
;;   (ix-sizeof ty)               ; symbolic sizeof(T) for generic type params (triggers deferred obligation!)
(struct ix-lit (val width) #:prefab)
(struct ix-var (name width signed?) #:prefab)
(struct ix-binop (op lhs rhs width) #:prefab)
(struct ix-unop (op arg width) #:prefab)
(struct ix-cast (op arg from-w to-w) #:prefab)
(struct ix-sizeof (ty) #:prefab)

;; Index predicates:
;;   (ip-bool val)                ; #t or #f
;;   (ip-cmp op lhs rhs signed?)  ; op in '(= != < <= > >=)
;;   (ip-and preds)               ; (listof ip?)
;;   (ip-or preds)                ; (listof ip?)
;;   (ip-not pred)
;;   (ip-no-ovf op lhs rhs width signed?) ; op in '(+ - *)
(struct ip-bool (val) #:prefab)
(struct ip-cmp (op lhs rhs signed?) #:prefab)
(struct ip-and (preds) #:prefab)
(struct ip-or (preds) #:prefab)
(struct ip-not (pred) #:prefab)
(struct ip-no-ovf (op lhs rhs width signed?) #:prefab)

;; ============================================================================
;; Types & Passing Modes
;; ============================================================================

;; Passing modes:
;;   'owned | 'ref | 'mut
;;
;; Types:
;;   (t-int width signed?)        ; u8/u16/u32/u64/i8/i16/i32/i64
;;   (t-bool)
;;   (t-f64)                      ; IEEE 754 double (for SQLite REAL)
;;   (t-unit)
;;   (t-never)                    ; bottom type (for aborting expressions like perform)
;;   (t-var name)                 ; generic type variable from #:forall
;;   (t-array elem len)           ; elem : type?, len : exact-nonnegative-integer?
;;   (t-simd elem lanes)          ; elem : scalar int/f64/bool, lanes : 2|4|8|16|32 (16/32 bytes, or mask)
;;   (t-slice elem len-ix)        ; elem : type?, len-ix : ix? (unsized: only under Ref/Mut)
;;   (t-struct ref type-args)     ; ref : k-ref?, type-args : (listof type?)
;;   (t-union ref type-args)      ; ref : k-ref?, type-args : (listof type?)
;;   (t-ptr elem)                 ; raw pointer (Ptr t), usable only inside unsafe
;;   (t-box elem)                 ; owned heap allocation (Box t), resource with auto-free
;;   (t-shared elem)              ; immutable atomic refcounted (Shared t), resource
;;   (t-arena region)             ; arena capability handle (Arena a), region : symbol?
;;   (t-in region elem)           ; arena-allocated pointer (In a t), cannot escape region a
;;   (t-atomic-u64)               ; atomic 64-bit unsigned integer
;;   (t-atomic-ptr elem)          ; atomic raw/shared pointer
;;   (t-actor ref)                ; handle to a spawned actor of type ref : k-ref?
;;   (t-fn params ret no-suspend?); second-class closure: params : (listof k-param?), ret : type?
(struct t-int (width signed?) #:prefab)
(struct t-bool () #:prefab)
(struct t-f64 () #:prefab)
(struct t-unit () #:prefab)
(struct t-never () #:prefab)
(struct t-var (name) #:prefab)
(struct t-array (elem len) #:prefab)
(struct t-simd (elem lanes) #:prefab)
(struct t-slice (elem len-ix) #:prefab)
(struct t-struct (ref type-args) #:prefab)
(struct t-union (ref type-args) #:prefab)
(struct t-ptr (elem) #:prefab)
(struct t-box (elem) #:prefab)
(struct t-shared (elem) #:prefab)
(struct t-arena (region) #:prefab)
(struct t-in (region elem) #:prefab)
(struct t-atomic-u64 () #:prefab)
(struct t-atomic-ptr (elem) #:prefab)
(struct t-maybe-uninit (elem) #:prefab)
(struct t-actor (ref) #:prefab)
(struct t-fn (params ret no-suspend?) #:prefab)
(struct t-cfn (params ret) #:prefab)
(struct t-ref (elem) #:prefab)
(struct t-mut (elem) #:prefab)

;; Convenience type constants
(define ty-u8   (t-int 8  #f))
(define ty-u16  (t-int 16 #f))
(define ty-u32  (t-int 32 #f))
(define ty-u64  (t-int 64 #f))
(define ty-i8   (t-int 8  #t))
(define ty-i16  (t-int 16 #t))
(define ty-i32  (t-int 32 #t))
(define ty-i64  (t-int 64 #t))
(define ty-bool (t-bool))
(define ty-f64  (t-f64))
(define ty-unit (t-unit))
(define ty-never (t-never))

(define (primitive-type-name->type sym)
  (case sym
    [(u8)   ty-u8]
    [(u16)  ty-u16]
    [(u32)  ty-u32]
    [(u64)  ty-u64]
    [(i8)   ty-i8]
    [(i16)  ty-i16]
    [(i32)  ty-i32]
    [(i64)  ty-i64]
    [(bool) ty-bool]
    [(f64)  ty-f64]
    [(Unit) ty-unit]
    [else #f]))

;; SIMD shape predicates (shared single source of truth across all passes):
;; Legal value vectors are 128-bit (16-byte) or 256-bit (32-byte) power-of-2 shapes
;; over integer or f64 scalars. Legal masks are `(Simd bool N)` for N in {2,4,8,16,32}.
(define (simd-elem-bytes elem)
  (cond
    [(t-int? elem) (quotient (t-int-width elem) 8)]
    [(t-f64? elem) 8]
    [else #f]))

(define (valid-simd-value-shape? elem lanes)
  (define eb (simd-elem-bytes elem))
  (and eb
       (memv lanes '(2 4 8 16 32))
       (let ([tot (* eb lanes)])
         (or (= tot 16) (= tot 32)))
       #t))

(define (valid-simd-mask-shape? elem lanes)
  (and (t-bool? elem)
       (memv lanes '(2 4 8 16 32))
       #t))

(define (valid-simd-type? ty)
  (and (t-simd? ty)
       (or (valid-simd-value-shape? (t-simd-elem ty) (t-simd-lanes ty))
           (valid-simd-mask-shape? (t-simd-elem ty) (t-simd-lanes ty)))))

(define (t-simd-mask? ty)
  (and (t-simd? ty) (t-bool? (t-simd-elem ty))))

(define (t-simd-value? ty)
  (and (t-simd? ty) (not (t-bool? (t-simd-elem ty)))))

(define (ix->string ix)
  (cond
    [(ix-lit? ix) (number->string (ix-lit-val ix))]
    [(ix-var? ix) (symbol->string (ix-var-name ix))]
    [(ix-binop? ix) (format "(~a ~a ~a)" (ix-binop-op ix) (ix->string (ix-binop-lhs ix)) (ix->string (ix-binop-rhs ix)))]
    [(ix-unop? ix) (format "(~a ~a)" (ix-unop-op ix) (ix->string (ix-unop-arg ix)))]
    [(ix-cast? ix) (format "(~a ~a)" (ix-cast-op ix) (ix->string (ix-cast-arg ix)))]
    [(ix-sizeof? ix) (format "(sizeof ~a)" (type->string (ix-sizeof-ty ix)))]
    [else (format "~a" ix)]))

(define (type->string ty)
  (cond
    [(t-int? ty) (format "~a~a" (if (t-int-signed? ty) "i" "u") (t-int-width ty))]
    [(t-bool? ty) "bool"]
    [(t-f64? ty) "f64"]
    [(t-unit? ty) "Unit"]
    [(t-never? ty) "Never"]
    [(t-var? ty) (symbol->string (t-var-name ty))]
    [(t-array? ty) (format "(Array ~a ~a)" (type->string (t-array-elem ty)) (t-array-len ty))]
    [(t-simd? ty) (format "(Simd ~a ~a)" (type->string (t-simd-elem ty)) (t-simd-lanes ty))]
    [(t-slice? ty) (format "(Slice ~a ~a)" (type->string (t-slice-elem ty)) (ix->string (t-slice-len-ix ty)))]
    [(t-struct? ty)
     (if (null? (t-struct-type-args ty))
         (symbol->string (k-ref-name (t-struct-ref ty)))
         (format "(~a ~a)" (k-ref-name (t-struct-ref ty))
                 (apply string-append (add-between-spaces (map type->string (t-struct-type-args ty))))))]
    [(t-union? ty)
     (if (null? (t-union-type-args ty))
         (symbol->string (k-ref-name (t-union-ref ty)))
         (format "(~a ~a)" (k-ref-name (t-union-ref ty))
                 (apply string-append (add-between-spaces (map type->string (t-union-type-args ty))))))]
    [(t-ptr? ty) (format "(Ptr ~a)" (type->string (t-ptr-elem ty)))]
    [(t-box? ty) (format "(Box ~a)" (type->string (t-box-elem ty)))]
    [(t-shared? ty) (format "(Shared ~a)" (type->string (t-shared-elem ty)))]
    [(t-arena? ty) (format "(Arena ~a)" (t-arena-region ty))]
    [(t-in? ty) (format "(In ~a ~a)" (t-in-region ty) (type->string (t-in-elem ty)))]
    [(t-atomic-u64? ty) "AtomicU64"]
    [(t-atomic-ptr? ty) (format "(AtomicPtr ~a)" (type->string (t-atomic-ptr-elem ty)))]
    [(t-maybe-uninit? ty) (format "(MaybeUninit ~a)" (type->string (t-maybe-uninit-elem ty)))]
    [(t-actor? ty) (format "(Actor ~a)" (k-ref-name (t-actor-ref ty)))]
    [(t-fn? ty) (format "(Fn~a (~a) -> ~a)"
                        (if (t-fn-no-suspend? ty) " #:no-suspend" "")
                        (apply string-append
                               (add-between-spaces
                                (map (lambda (p) (format "[~a : ~a ~a]"
                                                         (k-param-name p)
                                                         (k-param-mode p)
                                                         (type->string (k-param-type p))))
                                     (t-fn-params ty))))
                        (type->string (t-fn-ret ty)))]
    [(t-cfn? ty) (format "(CFn (~a) -> ~a)"
                         (apply string-append
                                (add-between-spaces (map type->string (t-cfn-params ty))))
                         (type->string (t-cfn-ret ty)))]
    [(t-ref? ty) (format "(Ref ~a)" (type->string (t-ref-elem ty)))]
    [(t-mut? ty) (format "(Mut ~a)" (type->string (t-mut-elem ty)))]
    [else (format "~a" ty)]))

(define (add-between-spaces strs)
  (cond [(null? strs) '()]
        [(null? (cdr strs)) strs]
        [else (list* (car strs) " " (add-between-spaces (cdr strs)))]))

;; Parameter descriptor:
;;   name : symbol?
;;   mode : 'owned | 'ref | 'mut
;;   type : type?
(struct k-param (name mode type) #:prefab)

;; Ghost parameter descriptor:
;;   name : symbol?
;;   type : type? (always t-int)
(struct k-ghost (name type) #:prefab)

;; Struct field descriptor:
;;   name  : symbol?
;;   type  : type?
;;   align : (or/c exact-positive-integer? #f) ; optional power-of-2 #:align N
(struct k-field (name type align) #:prefab)

;; Union variant descriptor:
;;   tag    : symbol?
;;   fields : (listof k-field?)
(struct k-variant (tag fields) #:prefab)

;; ============================================================================
;; Declarations (top-level kernel items)
;; ============================================================================

;; Struct declaration:
;;   name        : symbol?
;;   forall      : (listof symbol?)
;;   layout      : 'c | 'packed | 'opaque | 'union
;;   drop-fn     : (or/c k-ref? #f)    ; #:drop function (takes (Mut S) or S -> Unit)
;;   fields      : (listof k-field?)
;;   send?       : boolean?            ; #:send audited trusted-sendable marker (requires bedrock/unsafe)
;;   align       : (or/c exact-positive-integer? #f) ; optional power-of-2 #:align N
;;   loc         : k-loc?
(struct d-struct (name forall layout drop-fn fields send? align loc) #:prefab)

;; Tagged union declaration:
;;   name     : symbol?
;;   forall   : (listof symbol?)
;;   variants : (listof k-variant?)
;;   loc      : k-loc?
(struct d-union (name forall variants loc) #:prefab)

;; Effect declaration:
;;   name     : symbol?
;;   kind     : 'abort | 'call | 'resumable
;;   params   : (listof k-param?)  ; empty for #:abort (or payload args if extended)
;;   ret-type : type?              ; ty-never for #:abort, ret type for #:call / #:resumable
;;   loc      : k-loc?
(struct d-effect (name kind params ret-type loc) #:prefab)

;; Built-in Suspend & SuspendWait effect refs:
(define suspend-effect-ref (k-ref #f 'Suspend))
(define suspend-effect-decl (d-effect 'Suspend 'resumable '() ty-unit no-loc))
(define suspend-wait-effect-ref (k-ref #f 'SuspendWait))
(define suspend-wait-effect-decl
  (d-effect 'SuspendWait 'resumable (list (k-param 'token 'owned ty-u64)) ty-i64 no-loc))
(define (builtin-suspend-ref? ref)
  (and (k-ref? ref)
       (not (k-ref-mod-path ref))
       (or (eq? (k-ref-name ref) 'Suspend)
           (eq? (k-ref-name ref) 'SuspendWait))))

;; Function declaration (signature + body):
;;   name       : symbol?
;;   forall     : (listof symbol?)
;;   regions    : (listof symbol?)      ; #:region (a ...) for arena-polymorphic fns
;;   ghosts     : (listof k-ghost?)
;;   params     : (listof k-param?)
;;   ret-type   : type?
;;   requires   : (listof ip?)          ; empty list means #t
;;   ensures    : (listof ip?)          ; empty list means #t
;;   effects    : (listof k-ref?)       ; declared effects
;;   body       : expr?                 ; elaborated & checked expr after checker runs
;;   loc        : k-loc?
;;   drop-plan  : (or/c hash? #f)       ; optional per-node drop plan (or stored on expressions!)
;;   attrs      : fn-attrs?             ; #:inline / #:cold / #:target (codegen only)
(struct d-fn (name forall regions ghosts params ret-type requires ensures effects body loc attrs) #:prefab)
(struct d-dispatch-table (name entries loc) #:prefab)

;; C export declaration:
;;   name     : symbol?
;;   params   : (listof k-param?)
;;   ret-type : type?
;;   body     : expr?
;;   loc      : k-loc?
;;   attrs    : fn-attrs?             ; optional #:inline (codegen only)
(struct d-export-c (name params ret-type body loc attrs) #:prefab)

;; C import declaration (trusted):
;;   name     : symbol?
;;   c-name   : symbol?                 ; C symbol name (defaults to name)
;;   params   : (listof k-param?)
;;   ret-type : type?
;;   effects  : (listof k-ref?)         ; declared effects (default '())
;;   loc      : k-loc?
;;   attrs    : immutable hasheq        ; optional #:nounwind / #:readonly / #:pure / #:alloc
(struct d-import-c (name c-name params ret-type effects loc attrs) #:prefab)

;; Constant declaration (read-only static constant data):
;;   name : symbol?
;;   type : type?
;;   init : expr?
;;   loc  : k-loc?
(struct d-const (name type init loc) #:prefab)
(struct d-global (name scope type init loc) #:prefab)

;; Test declaration (effect-free test entrypoint; omitted from production export-c / C headers):
;;   name     : symbol?
;;   body     : expr?                   ; returns bool (#t = pass, #f = fail) or Unit
;;   loc      : k-loc?
(struct d-test (name body loc) #:prefab)

;; Actor declaration (from #lang actor / concurrency extension):
;;   name     : symbol?
;;   fields   : (listof k-field?)       ; actor-owned state fields
;;   handlers : (listof d-actor-on?)    ; message handlers
;;   loc      : k-loc?
(struct d-actor (name fields handlers loc) #:prefab)

;; Actor message handler:
;;   msg-name : symbol?
;;   params   : (listof k-param?)       ; must be sendable!
;;   ret-type : type?                   ; must be sendable!
;;   effects  : (listof k-ref?)         ; may include Suspend
;;   body     : expr?
;;   loc      : k-loc?
(struct d-actor-on (msg-name params ret-type effects body loc) #:prefab)

;; ============================================================================
;; Kernel Expressions
;;
;; Every expression carries:
;;   - ty  : (or/c type? #f)   ; #f before elaboration, concrete type? after Pass 1!
;;   - loc : k-loc?
;;
;; Let/scope/exit expressions also carry:
;;   - drops : (listof k-drop?) ; populated by Pass 2 (Ownership) in reverse order of exit!
;; ============================================================================

;; Drop action recorded by Ownership pass:
;;   var-name : symbol?
;;   ty       : type?
;;   loc      : k-loc?
(struct k-drop (var-name ty loc) #:prefab)

;; Literals & variables:
(struct e-var (name ref ty loc) #:prefab)             ; ref : (or/c k-ref? #f) for top-level refs
(struct e-int (val ty loc) #:prefab)                  ; exact integer literal
(struct e-float (val ty loc) #:prefab)                ; flonum literal (f64)
(struct e-bool (val ty loc) #:prefab)                 ; #t | #f
(struct e-unit (ty loc) #:prefab)

;; Bindings & control flow:
;;   bindings : (listof (list name type-ann-or-#f init-expr))
;;   sequential? : (or/c boolean? 'var) ; #f for let, #t for let*, 'var for sequential mutable var
;;   drops : (listof k-drop?)  ; drops to run at scope exit (populated by Ownership pass)
(struct e-let (bindings sequential? body drops ty loc) #:prefab)
(define (e-let-mut? e) (and (e-let? e) (eq? (e-let-sequential? e) 'var)))
(struct e-if (cond then else ty loc) #:prefab)
(struct e-begin (exprs ty loc) #:prefab)
(struct e-return (expr ty loc) #:prefab)

;; Function calls & primitives:
;;   callee    : (or/c k-ref? symbol?) ; k-ref for top-level fn, symbol for local Fn param
;;   type-args : (listof type?)        ; explicit or inferred #:forall args
;;   ghost-args: (listof ix?)          ; inferred ghost indices (populated by Pass 1!)
;;   args      : (listof expr?)
(struct e-call (callee type-args ghost-args args ty loc) #:prefab)

;; Primitive operations:
;;   op   : symbol?
;;          Arithmetic: + - * +! -! *! / rem neg
;;          Bitwise:    bitand bitor bitxor bitnot shl shr ctz clz popcnt
;;                      bswap rotl rotr mul-hi crc32-ieee clmul32 clmul64
;;          Hints:      likely unlikely (bool -> bool, branch weight)
;;                      prefetch prefetch-write (slice, index -> Unit; never faults, no proof)
;;                      cpu-has? (args: e-int feature ids; runtime CPU feature test -> bool)
;;          Bulk slice: slice-copy! (dst dst-off src src-off count)   ; memcpy, disjoint by borrows
;;                      slice-move! (s dst-off src-off count)          ; memmove within one slice
;;                      slice-fill! (s off count v)                    ; memset / fill loop
;;                      slice-equal? (a a-off b b-off count) -> bool   ; integer elements
;;                      slice-compare (a a-off b b-off count) -> i64   ; u8 elements, memcmp sign
;;          SIMD:       simd-splat simd-make simd-extract simd-insert simd-shuffle
;;                      simd-load simd-store! simd-bitcast
;;                      simd-add simd-sub simd-mul simd-div simd-neg
;;                      simd-min simd-max simd-add-sat simd-sub-sat
;;                      simd-and simd-or simd-xor simd-not simd-shl simd-shr
;;                      simd-eq simd-ne simd-lt simd-le simd-gt simd-ge simd-select
;;                      simd-movemask simd-any simd-all simd-mask-count simd-reduce-add
;;          Compare:    = != < <= > >=
;;          Boolean:    and or not
;;          Float:      f+ f- f* f/ fneg f= f!= f< f<= f> f>= f-nan?
;;                      i64->f64 u64->f64 f64->i64 f64->u64 f64->bits bits->f64
;;          Cast:       zext sext trunc  (target type stored in type-arg)
;;          Byte mem:   load-le load-be store-le! store-be! (scalar type in type-arg)
;;          Mut scalar: deref mut-set!
;;          Unsafe ptr: null-ptr ptr-null? ptr-add ptr-read ptr-atomic-load ptr-write! ptr-cast ptr-to-int int-to-ptr
;;                      slice-from-raw-parts slice-as-ptr ref-as-ptr mut-as-ptr mut-from-ref
;;          Heap Box:   box-new box-unbox
;;          Shared:     share shared-clone shared-ref-count retain epoch-load epoch-retire
;;          Arena:      arena-alloc arena-alloc-slice
;;          Atomics:    atomic-u64-new atomic-load atomic-store! atomic-fetch-add! atomic-fetch-sub! atomic-cas!
;;                      atomic-ptr-new atomic-ptr-load atomic-ptr-store! atomic-ptr-cas!
;;                      atomic-ptr-swap! atomic-shared-swap!
;;   type-arg : (or/c type? #f)
;;   args     : (listof expr?)
;; The ABI surface also uses a closed set of typed intrinsics under unsafe.
;; Their operands are ordinary kernel expressions, visible to all passes.
(struct abi-op (kind data inputs) #:prefab)
(struct e-prim (op type-arg args ty loc) #:prefab)

;; Second-class closure:
;;   params : (listof k-param?)
;;   body   : expr?
;;   captures : (listof k-param?) ; populated by Ownership/Elaborate pass!
(struct e-lambda (params body captures ty loc) #:prefab)

;; Struct & array & slice operations:
(struct e-struct-make (struct-ref type-args field-exprs ty loc) #:prefab)
(struct e-destruct-struct (struct-ref type-args fields field-types target body drops ty loc) #:prefab)
(struct e-cunion-make (struct-ref type-args field-name val-expr ty loc) #:prefab)
(struct e-field (target field-name ty loc) #:prefab)
;; set-field! drops the previous value. replace-field! returns it to the caller.
(struct e-set-field (target field-name val return-old? ty loc) #:prefab)

(struct e-array-make (elem-exprs ty loc) #:prefab)
(struct e-array-repeat (val count ty loc) #:prefab)
(struct e-array-ref (target index ty loc) #:prefab)
(struct e-array-set (target index val ty loc) #:prefab)

(struct e-slice-ref (target index ty loc) #:prefab)
(struct e-slice-set (target index val ty loc) #:prefab)

;; Tagged unions & pattern matching:
(struct e-union-make (union-ref type-args tag field-exprs ty loc) #:prefab)
;;   arms : (listof k-match-arm?)
;;   target-mode : 'owned | 'ref | 'mut  ; populated by Pass 1!
(struct e-match (target target-mode arms ty loc) #:prefab)
;;   tag  : (or/c symbol? '_)            ; '_ for wildcard/else
;;   vars : (listof symbol?)             ; bound payload vars
;;   var-modes : (listof symbol?)        ; populated by Pass 1 ('owned|'ref|'mut)
;;   var-types : (listof type?)          ; populated by Pass 1
;;   body : expr?
;;   drops : (listof k-drop?)            ; populated by Pass 2
(struct k-match-arm (tag vars var-modes var-types body drops loc) #:prefab)
(struct k-switch-arm (keys body loc) #:prefab)
(struct e-switch (target arms default ty loc) #:prefab)
(struct e-dispatch (table index args tail? ty loc) #:prefab)
(struct e-cfn-ref (callee ty loc) #:prefab)

;; Scoped views (let-view / let-view #:mut):
;;   mut?  : boolean?
;;   names : (listof symbol?)            ; 1 name normally, 2 names for split-at
;;   view  : k-view?
;;   body  : expr?
(struct e-let-view (mut? names view body ty loc) #:prefab)
(struct e-let-view-call (callee type-args args names var-modes var-types body drops ty loc) #:prefab)

;; View forms:
;;   (v-field target field-name)
;;   (v-slice-at target index)
;;   (v-sub-slice target start len)
;;   (v-split-at target k)
;;   (v-array-slice target)
;;   (v-box-deref target)
;;   (v-shared-deref target)
;;   (v-in-deref target)
(struct v-field (target field-name) #:prefab)
(struct v-slice-at (target index) #:prefab)
(struct v-sub-slice (target start len) #:prefab)
(struct v-split-at (target k) #:prefab)
(struct v-array-slice (target) #:prefab)
(struct v-box-deref (target) #:prefab)
(struct v-shared-deref (target) #:prefab)
(struct v-in-deref (target) #:prefab)
(struct v-maybe-uninit-deref (target) #:prefab)
(struct v-static-ref (global-ref) #:prefab)
(struct v-slice-lit (bytes) #:prefab)

;; Loops:
;;   var   : symbol?
;;   bound : expr?   ; u64/i64 upper bound; body knows (< var bound)
;;   body  : expr?
(struct e-for-index (var bound body ty loc) #:prefab)

;;   label     : (or/c symbol? #f)
;;   bindings  : (listof (list name type-ann-or-#f init-expr))
;;   invariant : (or/c ip? #f)
;;   body      : expr?
(struct e-loop (label bindings invariant body ty loc) #:prefab)
(struct e-recur (label args ty loc) #:prefab)
(struct e-break (label expr ty loc) #:prefab)

;; Effects:
;;   eff-ref : k-ref?
;;   args    : (listof expr?)
(struct e-perform (eff-ref args ty loc) #:prefab)

;;   body     : expr?
;;   clauses  : (listof k-handle-clause?)
(struct e-handle (body clauses ty loc) #:prefab)
;;   eff-ref  : k-ref?
;;   vars     : (listof symbol?)
;;   body     : expr?
;;   captures : (listof k-param?) ; populated by Ownership pass (for #:call handlers)
(struct k-handle-clause (eff-ref vars body captures loc) #:prefab)

;; Scoped cleanup, assertions, unsafe, arenas, epochs:
(struct e-defer (cleanup body ty loc) #:prefab)
(struct e-assert (pred ty loc) #:prefab)
(struct e-unsafe (body ty loc) #:prefab)
(struct e-with-arena (region-var body ty loc) #:prefab)
(struct e-with-epoch (body ty loc) #:prefab)

;; Actor operations:
(struct e-actor-spawn (actor-ref init-exprs ty loc) #:prefab)
(struct e-actor-send (actor-expr msg-name args ty loc) #:prefab)
(struct e-actor-ask (actor-expr msg-name args ty loc) #:prefab)
(struct e-actor-ask-or (actor-expr msg-name args timeout-expr fallback-expr ty loc) #:prefab)
(struct e-static-ref (global-ref ty loc) #:prefab)
(struct e-tls-get (global-ref ty loc) #:prefab)
(struct e-tls-set (global-ref val ty loc) #:prefab)

;; Helper to extract type and loc from any expression:
(define (expr-ty e)
  (cond
    [(e-var? e) (e-var-ty e)]
    [(e-int? e) (e-int-ty e)]
    [(e-float? e) (e-float-ty e)]
    [(e-bool? e) (e-bool-ty e)]
    [(e-unit? e) (e-unit-ty e)]
    [(e-let? e) (e-let-ty e)]
    [(e-if? e) (e-if-ty e)]
    [(e-begin? e) (e-begin-ty e)]
    [(e-return? e) (e-return-ty e)]
    [(e-call? e) (e-call-ty e)]
    [(e-prim? e) (e-prim-ty e)]
    [(e-lambda? e) (e-lambda-ty e)]
    [(e-struct-make? e) (e-struct-make-ty e)]
    [(e-destruct-struct? e) (e-destruct-struct-ty e)]
    [(e-cunion-make? e) (e-cunion-make-ty e)]
    [(e-field? e) (e-field-ty e)]
    [(e-set-field? e) (e-set-field-ty e)]
    [(e-array-make? e) (e-array-make-ty e)]
    [(e-array-repeat? e) (e-array-repeat-ty e)]
    [(e-array-ref? e) (e-array-ref-ty e)]
    [(e-array-set? e) (e-array-set-ty e)]
    [(e-slice-ref? e) (e-slice-ref-ty e)]
    [(e-slice-set? e) (e-slice-set-ty e)]
    [(e-union-make? e) (e-union-make-ty e)]
    [(e-match? e) (e-match-ty e)]
    [(e-switch? e) (e-switch-ty e)]
    [(e-dispatch? e) (e-dispatch-ty e)]
    [(e-cfn-ref? e) (e-cfn-ref-ty e)]
    [(e-let-view? e) (e-let-view-ty e)]
    [(e-let-view-call? e) (e-let-view-call-ty e)]
    [(e-for-index? e) (e-for-index-ty e)]
    [(e-loop? e) (e-loop-ty e)]
    [(e-recur? e) (e-recur-ty e)]
    [(e-break? e) (e-break-ty e)]
    [(e-perform? e) (e-perform-ty e)]
    [(e-handle? e) (e-handle-ty e)]
    [(e-defer? e) (e-defer-ty e)]
    [(e-assert? e) (e-assert-ty e)]
    [(e-unsafe? e) (e-unsafe-ty e)]
    [(e-with-arena? e) (e-with-arena-ty e)]
    [(e-with-epoch? e) (e-with-epoch-ty e)]
    [(e-actor-spawn? e) (e-actor-spawn-ty e)]
    [(e-actor-send? e) (e-actor-send-ty e)]
    [(e-actor-ask? e) (e-actor-ask-ty e)]
    [(e-actor-ask-or? e) (e-actor-ask-or-ty e)]
    [(e-static-ref? e) (e-static-ref-ty e)]
    [(e-tls-get? e) (e-tls-get-ty e)]
    [(e-tls-set? e) (e-tls-set-ty e)]
    [else (error 'expr-ty "not a kernel expr: ~v" e)]))

(define (expr-loc e)
  (cond
    [(e-var? e) (e-var-loc e)]
    [(e-int? e) (e-int-loc e)]
    [(e-float? e) (e-float-loc e)]
    [(e-bool? e) (e-bool-loc e)]
    [(e-unit? e) (e-unit-loc e)]
    [(e-let? e) (e-let-loc e)]
    [(e-if? e) (e-if-loc e)]
    [(e-begin? e) (e-begin-loc e)]
    [(e-return? e) (e-return-loc e)]
    [(e-call? e) (e-call-loc e)]
    [(e-prim? e) (e-prim-loc e)]
    [(e-lambda? e) (e-lambda-loc e)]
    [(e-struct-make? e) (e-struct-make-loc e)]
    [(e-destruct-struct? e) (e-destruct-struct-loc e)]
    [(e-cunion-make? e) (e-cunion-make-loc e)]
    [(e-field? e) (e-field-loc e)]
    [(e-set-field? e) (e-set-field-loc e)]
    [(e-array-make? e) (e-array-make-loc e)]
    [(e-array-repeat? e) (e-array-repeat-loc e)]
    [(e-array-ref? e) (e-array-ref-loc e)]
    [(e-array-set? e) (e-array-set-loc e)]
    [(e-slice-ref? e) (e-slice-ref-loc e)]
    [(e-slice-set? e) (e-slice-set-loc e)]
    [(e-union-make? e) (e-union-make-loc e)]
    [(e-match? e) (e-match-loc e)]
    [(e-switch? e) (e-switch-loc e)]
    [(e-dispatch? e) (e-dispatch-loc e)]
    [(e-cfn-ref? e) (e-cfn-ref-loc e)]
    [(e-let-view? e) (e-let-view-loc e)]
    [(e-let-view-call? e) (e-let-view-call-loc e)]
    [(e-for-index? e) (e-for-index-loc e)]
    [(e-loop? e) (e-loop-loc e)]
    [(e-recur? e) (e-recur-loc e)]
    [(e-break? e) (e-break-loc e)]
    [(e-perform? e) (e-perform-loc e)]
    [(e-handle? e) (e-handle-loc e)]
    [(e-defer? e) (e-defer-loc e)]
    [(e-assert? e) (e-assert-loc e)]
    [(e-unsafe? e) (e-unsafe-loc e)]
    [(e-with-arena? e) (e-with-arena-loc e)]
    [(e-with-epoch? e) (e-with-epoch-loc e)]
    [(e-actor-spawn? e) (e-actor-spawn-loc e)]
    [(e-actor-send? e) (e-actor-send-loc e)]
    [(e-actor-ask? e) (e-actor-ask-loc e)]
    [(e-actor-ask-or? e) (e-actor-ask-or-loc e)]
    [(e-static-ref? e) (e-static-ref-loc e)]
    [(e-tls-get? e) (e-tls-get-loc e)]
    [(e-tls-set? e) (e-tls-set-loc e)]
    [else no-loc]))

;; ============================================================================
;; Proof Obligations, Audit Entries, and Module Artifacts
;; ============================================================================

;; Proof obligation:
;;   id        : symbol?
;;   fn-name   : symbol?
;;   vars      : (listof (list name width signed?)) ; all index vars in scope
;;   facts     : (listof ip?)
;;   goal      : ip?
;;   reason    : string?
;;   loc       : k-loc?
;;   deferred? : boolean?  ; #t if contains ix-sizeof of a type var
;;   outcome   : (or/c #f 'proven 'refuted 'unknown 'trapped)
(struct k-obligation (id fn-name vars facts goal reason loc deferred? outcome) #:prefab)

;; Audit report entry:
;;   kind    : 'unsafe-block | 'unsafe-send | 'import-c | 'export-c-slice | 'trapped-unknown | 'unsafe-module
;;   detail  : string?
;;   loc     : k-loc?
(struct k-audit (kind detail loc) #:prefab)

;; Compiled Module Artifact (stored inside `(module+ bedrock-artifact ...)` of every .zo):
;;   mod-path       : string?                   ; canonical absolute path of module
;;   imports        : (listof string?)          ; canonical paths of directly imported bedrock modules
;;   provides       : (listof symbol?)          ; exported names (or 'all)
;;   structs        : (listof d-struct?)
;;   unions         : (listof d-union?)
;;   effects        : (listof d-effect?)
;;   fns            : (listof d-fn?)            ; checked, elaborated bodies!
;;   exports-c      : (listof d-export-c?)
;;   imports-c      : (listof d-import-c?)
;;   actors         : (listof d-actor?)
;;   tests          : (listof d-test?)
;;   deferred-obls  : (listof k-obligation?)    ; waiting for concrete sizeof during specialization
;;   obligations    : (listof k-obligation?)    ; all obligations (used for --checked mode & audit)
;;   audits         : (listof k-audit?)
;;   solver-version : (or/c string? #f)
(struct k-module-artifact
  (mod-path imports provides structs unions effects consts globals dispatch-tables fns exports-c imports-c actors tests
   deferred-obls obligations audits solver-version)
  #:prefab)

;; ============================================================================
;; Type Substitution Helper
;; ============================================================================

(define (subst-type ty env)
  (cond
    [(t-var? ty) (hash-ref env (t-var-name ty) ty)]
    [(t-array? ty) (t-array (subst-type (t-array-elem ty) env) (t-array-len ty))]
    [(t-simd? ty) (t-simd (subst-type (t-simd-elem ty) env) (t-simd-lanes ty))]
    [(t-slice? ty) (t-slice (subst-type (t-slice-elem ty) env) (subst-ix-types (t-slice-len-ix ty) env))]
    [(t-struct? ty) (t-struct (t-struct-ref ty)
                              (map (lambda (a) (subst-type a env)) (t-struct-type-args ty)))]
    [(t-union? ty) (t-union (t-union-ref ty)
                            (map (lambda (a) (subst-type a env)) (t-union-type-args ty)))]
    [(t-ptr? ty) (t-ptr (subst-type (t-ptr-elem ty) env))]
    [(t-box? ty) (t-box (subst-type (t-box-elem ty) env))]
    [(t-shared? ty) (t-shared (subst-type (t-shared-elem ty) env))]
    [(t-in? ty) (t-in (t-in-region ty) (subst-type (t-in-elem ty) env))]
    [(t-atomic-ptr? ty) (t-atomic-ptr (subst-type (t-atomic-ptr-elem ty) env))]
    [(t-maybe-uninit? ty) (t-maybe-uninit (subst-type (t-maybe-uninit-elem ty) env))]
    [(t-ref? ty) (t-ref (subst-type (t-ref-elem ty) env))]
    [(t-mut? ty) (t-mut (subst-type (t-mut-elem ty) env))]
    [(t-fn? ty) (t-fn (map (lambda (p) (k-param (k-param-name p)
                                                (k-param-mode p)
                                                (subst-type (k-param-type p) env)))
                           (t-fn-params ty))
                      (subst-type (t-fn-ret ty) env)
                      (t-fn-no-suspend? ty))]
    [else ty]))

(define (subst-ix-types ix env)
  (cond
    [(ix-sizeof? ix) (ix-sizeof (subst-type (ix-sizeof-ty ix) env))]
    [(ix-binop? ix) (ix-binop (ix-binop-op ix)
                              (subst-ix-types (ix-binop-lhs ix) env)
                              (subst-ix-types (ix-binop-rhs ix) env)
                              (ix-binop-width ix))]
    [(ix-unop? ix) (ix-unop (ix-unop-op ix)
                            (subst-ix-types (ix-unop-arg ix) env)
                            (ix-unop-width ix))]
    [(ix-cast? ix) (ix-cast (ix-cast-op ix)
                            (subst-ix-types (ix-cast-arg ix) env)
                            (ix-cast-from-w ix)
                            (ix-cast-to-w ix))]
    [else ix]))

(define (subst-ix-vars ix var-env)
  (cond
    [(ix-var? ix) (hash-ref var-env (ix-var-name ix) ix)]
    [(ix-binop? ix) (ix-binop (ix-binop-op ix)
                              (subst-ix-vars (ix-binop-lhs ix) var-env)
                              (subst-ix-vars (ix-binop-rhs ix) var-env)
                              (ix-binop-width ix))]
    [(ix-unop? ix) (ix-unop (ix-unop-op ix)
                            (subst-ix-vars (ix-unop-arg ix) var-env)
                            (ix-unop-width ix))]
    [(ix-cast? ix) (ix-cast (ix-cast-op ix)
                            (subst-ix-vars (ix-cast-arg ix) var-env)
                            (ix-cast-from-w ix)
                            (ix-cast-to-w ix))]
    [else ix]))

(define (subst-type-ix-vars ty var-env)
  (cond
    [(t-array? ty) (t-array (subst-type-ix-vars (t-array-elem ty) var-env) (t-array-len ty))]
    [(t-slice? ty) (t-slice (subst-type-ix-vars (t-slice-elem ty) var-env)
                            (subst-ix-vars (t-slice-len-ix ty) var-env))]
    [(t-struct? ty) (t-struct (t-struct-ref ty)
                              (map (lambda (a) (subst-type-ix-vars a var-env)) (t-struct-type-args ty)))]
    [(t-union? ty) (t-union (t-union-ref ty)
                            (map (lambda (a) (subst-type-ix-vars a var-env)) (t-union-type-args ty)))]
    [(t-ptr? ty) (t-ptr (subst-type-ix-vars (t-ptr-elem ty) var-env))]
    [(t-box? ty) (t-box (subst-type-ix-vars (t-box-elem ty) var-env))]
    [(t-shared? ty) (t-shared (subst-type-ix-vars (t-shared-elem ty) var-env))]
    [(t-in? ty) (t-in (t-in-region ty) (subst-type-ix-vars (t-in-elem ty) var-env))]
    [(t-atomic-ptr? ty) (t-atomic-ptr (subst-type-ix-vars (t-atomic-ptr-elem ty) var-env))]
    [(t-maybe-uninit? ty) (t-maybe-uninit (subst-type-ix-vars (t-maybe-uninit-elem ty) var-env))]
    [(t-ref? ty) (t-ref (subst-type-ix-vars (t-ref-elem ty) var-env))]
    [(t-mut? ty) (t-mut (subst-type-ix-vars (t-mut-elem ty) var-env))]
    [(t-fn? ty) (t-fn (map (lambda (p) (k-param (k-param-name p)
                                                (k-param-mode p)
                                                (subst-type-ix-vars (k-param-type p) var-env)))
                           (t-fn-params ty))
                      (subst-type-ix-vars (t-fn-ret ty) var-env)
                      (t-fn-no-suspend? ty))]
    [else ty]))

(define (subst-ip-vars ip var-env)
  (cond
    [(ip-bool? ip) ip]
    [(ip-cmp? ip) (ip-cmp (ip-cmp-op ip)
                          (subst-ix-vars (ip-cmp-lhs ip) var-env)
                          (subst-ix-vars (ip-cmp-rhs ip) var-env)
                          (ip-cmp-signed? ip))]
    [(ip-and? ip) (ip-and (map (lambda (p) (subst-ip-vars p var-env)) (ip-and-preds ip)))]
    [(ip-or? ip) (ip-or (map (lambda (p) (subst-ip-vars p var-env)) (ip-or-preds ip)))]
    [(ip-not? ip) (ip-not (subst-ip-vars (ip-not-pred ip) var-env))]
    [(ip-no-ovf? ip) (ip-no-ovf (ip-no-ovf-op ip)
                                (subst-ix-vars (ip-no-ovf-lhs ip) var-env)
                                (subst-ix-vars (ip-no-ovf-rhs ip) var-env)
                                (ip-no-ovf-width ip)
                                (ip-no-ovf-signed? ip))]
    [else ip]))

(define (subst-ip-types ip type-env)
  (cond
    [(ip-bool? ip) ip]
    [(ip-cmp? ip) (ip-cmp (ip-cmp-op ip)
                          (subst-ix-types (ip-cmp-lhs ip) type-env)
                          (subst-ix-types (ip-cmp-rhs ip) type-env)
                          (ip-cmp-signed? ip))]
    [(ip-and? ip) (ip-and (map (lambda (p) (subst-ip-types p type-env)) (ip-and-preds ip)))]
    [(ip-or? ip) (ip-or (map (lambda (p) (subst-ip-types p type-env)) (ip-or-preds ip)))]
    [(ip-not? ip) (ip-not (subst-ip-types (ip-not-pred ip) type-env))]
    [(ip-no-ovf? ip) (ip-no-ovf (ip-no-ovf-op ip)
                                (subst-ix-types (ip-no-ovf-lhs ip) type-env)
                                (subst-ix-types (ip-no-ovf-rhs ip) type-env)
                                (ip-no-ovf-width ip)
                                (ip-no-ovf-signed? ip))]
    [else ip]))

;; ============================================================================
;; CPU features for `#:target` function attributes and `(cpu-has? feature ...)`
;; ============================================================================
;;
;; One row per feature a bedrock program can name:
;;   (list name runtime-id llvm-features cpu-supports-name)
;;   name              : symbol? as written in source (`avx2`, `x86-64-v3`, ...)
;;   runtime-id        : bit index in the mask `bedrock_cpu_features()` returns
;;   llvm-features     : (listof string?) for the LLVM "target-features" attribute
;;   cpu-supports-name : string? for x86 __builtin_cpu_supports, #f for AArch64
;; On other architectures these features are unavailable and `#:target`
;; is dropped. Keep ids stable across targets, as cpu-has? proofs use them.
(define cpu-feature-table
  (list
   (list 'sse3            0  '("+sse3")            "sse3")
   (list 'ssse3           1  '("+ssse3")           "ssse3")
   (list 'sse4.1          2  '("+sse4.1")          "sse4.1")
   (list 'sse4.2          3  '("+sse4.2")          "sse4.2")
   (list 'popcnt          4  '("+popcnt")          "popcnt")
   (list 'avx             5  '("+avx")             "avx")
   (list 'avx2            6  '("+avx2")            "avx2")
   (list 'fma             7  '("+fma")             "fma")
   (list 'bmi             8  '("+bmi")             "bmi")
   (list 'bmi2            9  '("+bmi2")            "bmi2")
   (list 'aes             10 '("+aes")             "aes")
   (list 'pclmul          11 '("+pclmul")          "pclmul")
   (list 'vpclmulqdq      12 '("+vpclmulqdq")      "vpclmulqdq")
   (list 'gfni            13 '("+gfni")            "gfni")
   (list 'avx512f         14 '("+avx512f")         "avx512f")
   (list 'avx512bw        15 '("+avx512bw")        "avx512bw")
   (list 'avx512vl        16 '("+avx512vl")        "avx512vl")
   (list 'avx512dq        17 '("+avx512dq")        "avx512dq")
   (list 'avx512cd        18 '("+avx512cd")        "avx512cd")
   (list 'avx512vbmi      19 '("+avx512vbmi")      "avx512vbmi")
   (list 'avx512vbmi2     20 '("+avx512vbmi2")     "avx512vbmi2")
   (list 'avx512bitalg    21 '("+avx512bitalg")    "avx512bitalg")
   (list 'avx512vpopcntdq 22 '("+avx512vpopcntdq") "avx512vpopcntdq")
   (list 'avx512vnni      23 '("+avx512vnni")      "avx512vnni")
   (list 'x86-64-v2       24 '("+cx16" "+popcnt" "+sse3" "+sse4.1" "+sse4.2" "+ssse3" "+sahf")
         "x86-64-v2")
   (list 'x86-64-v3       25 '("+cx16" "+popcnt" "+sse3" "+sse4.1" "+sse4.2" "+ssse3" "+sahf"
                               "+avx" "+avx2" "+bmi" "+bmi2" "+f16c" "+fma" "+lzcnt" "+movbe" "+xsave")
         "x86-64-v3")
   (list 'x86-64-v4       26 '("+cx16" "+popcnt" "+sse3" "+sse4.1" "+sse4.2" "+ssse3" "+sahf"
                               "+avx" "+avx2" "+bmi" "+bmi2" "+f16c" "+fma" "+lzcnt" "+movbe" "+xsave"
                               "+avx512f" "+avx512bw" "+avx512cd" "+avx512dq" "+avx512vl")
         "x86-64-v4")
   (list 'arm-crc32       27 '("+crc")             #f)
   (list 'arm-pmull       28 '("+aes" "+neon")     #f)))

(define (cpu-feature-row name)
  (assq name cpu-feature-table))

(define (cpu-feature-names)
  (map car cpu-feature-table))

(define (cpu-feature-id name)
  (define row (cpu-feature-row name))
  (and row (cadr row)))

;; A named level stands for the features it includes, so `(cpu-has? x86-64-v3)`
;; also tests (and proves) avx2, bmi2, ..., and satisfies `#:target avx2`.
(define cpu-feature-implies
  (hasheq 'x86-64-v2 '(sse3 ssse3 sse4.1 sse4.2 popcnt)
          'x86-64-v3 '(x86-64-v2 avx avx2 bmi bmi2 fma)
          'x86-64-v4 '(x86-64-v3 avx512f avx512bw avx512cd avx512dq avx512vl)
          'avx2 '(avx)))

;; Feature names -> the names they include (transitively), sorted by id.
(define (cpu-feature-closure names)
  (define seen (make-hasheq))
  (let visit ([ns names])
    (for ([n (in-list ns)])
      (unless (hash-ref seen n #f)
        (hash-set! seen n #t)
        (visit (hash-ref cpu-feature-implies n '())))))
  (sort (hash-keys seen) < #:key cpu-feature-id))

;; `cpu-has?` and `#:target` are proved against one symbolic 64-bit word: bit
;; `id` of `__cpu_features` is feature `id` of `cpu-feature-table`. The value is
;; the same for the whole run, so a `cpu-has?` test is a fact for every call
;; it dominates.
(define cpu-features-var '__cpu_features)
(define (cpu-feature-mask ids)
  (for/fold ([m 0]) ([i (in-list ids)]) (bitwise-ior m (arithmetic-shift 1 i))))
(define (cpu-has-ip ids)
  (define mask (cpu-feature-mask ids))
  (ip-cmp '=
          (ix-binop 'bitand (ix-var cpu-features-var 64 #f) (ix-lit mask 64) 64)
          (ix-lit mask 64)
          #f))

;; Feature names -> sorted, de-duplicated LLVM "target-features" string.
(define (cpu-features->llvm-string names)
  (define feats
    (for*/fold ([acc '()]) ([n (in-list names)]
                            [f (in-list (caddr (cpu-feature-row n)))])
      (if (member f acc) acc (cons f acc))))
  (apply string-append
         (let loop ([fs (sort feats string<?)] [first? #t])
           (cond
             [(null? fs) '()]
             [else (cons (if first? (car fs) (string-append "," (car fs)))
                         (loop (cdr fs) #f))]))))

;; Function attributes carried from `define-fn` and `export-c` options to LLVM:
;;   inline : #f | 'always | 'never
;;   cold?  : boolean?
;;   target : (listof symbol?) feature names from cpu-feature-table
(struct fn-attrs (inline cold? target) #:prefab)
(define no-fn-attrs (fn-attrs #f #f '()))
