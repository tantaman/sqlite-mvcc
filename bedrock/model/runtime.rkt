#lang racket/base

;; Checked Reference Model Runtime & Deterministic Actor Simulator for #lang bedrock.
;;
;; Provides exact bitvector integer semantics, IEEE 754 f64, bounds-checked memory
;; (slices, arrays, byte loads/stores, structs, unions, mutable reference cells),
;; heap Box / Arenas / Shared + Epochs / Atomics / simulated unsafe pointers,
;; lexical abort & call effect handlers (with Rule 4 & Rule 5 semantics and drops
;; on abort), cross-module & C-import dispatch, and a single-threaded deterministic
;; cooperative actor simulator backed by delimited continuations.

(require racket/flonum
         racket/match
         racket/list
         racket/vector
         "../ast.rkt")

(provide
 ;; Traps / errors
 (struct-out exn:fail:bedrock)
 br:trap

 ;; Mutable cells, value copying, drops
 (struct-out br:mut)
 br:make-mut
 br:read-val
 br:deref
 br:mut-set!
 br:swap!
 br:copy-if-plain
 br:value-is-resource?
 br:already-dropped?
 br:drop!
 br:drop-local!
 br:val=

 ;; Wrapping & checked bitvector integer arithmetic
 br:wrap-int
 br:in-range?
 br:int-add
 br:int-sub
 br:int-mul
 br:int-add!
 br:int-sub!
 br:int-mul!
 br:int-div
 br:int-rem
 br:int-neg
 br:bitand
 br:bitor
 br:bitxor
 br:bitnot
 br:shl
 br:shr
 br:ctz
 br:bswap br:rotl br:rotr br:mul-hi br:cpu-has?
 br:prefetch br:slice-copy! br:slice-move! br:slice-fill! br:slice-equal? br:slice-compare
 br:clz
 br:popcnt
 br:zext
 br:sext
 br:trunc
 br:int=
 br:int!=
 br:int<
 br:int<=
 br:int>
 br:int>=

 ;; IEEE 754 f64
 br:f64-add
 br:f64-sub
 br:f64-mul
 br:f64-div
 br:f64-neg
 br:f64=
 br:f64!=
 br:f64<
 br:f64<=
 br:f64>
 br:f64>=
 br:f64-cmp
 br:f64-nan?
 br:i64->f64
 br:u64->f64
 br:f64->i64
 br:f64->u64
 br:f64->bits
 br:bits->f64

 ;; Structs, unions, arrays, slices, byte loads/stores
 (struct-out br:struct)
 (struct-out br:cunion)
 br:make-struct
 br:make-cunion
 br:field-ref
 br:field-set!
 br:field-view-mut
 (struct-out br:union-desc)
 (struct-out br:union)
 br:make-union
 br:check-union-alive!
 (struct-out br:array)
 br:make-array
 br:array-repeat
 br:array-ref
 br:array-set!
 br:array-as-slice
 br:slice-of-bytes
 (struct-out br:slice)
 br:ensure-slice
 br:bytes->slice
 br:vector->slice
 br:slice->bytes
 br:slice-len
 br:slice-ref
 br:slice-set!
 br:slice-at
 br:sub-slice
 br:split-at
 br:load-le
 br:load-be
 br:store-le!
 br:store-be!

 ;; Portable SIMD
 (struct-out br:simd)
 br:simd-splat
 br:simd-make
 br:simd-extract
 br:simd-insert
 br:simd-shuffle
 br:simd-load
 br:simd-store!
 br:simd-bitcast
 br:simd-binop
 br:simd-unop
 br:simd-shift
 br:simd-cmp
 br:simd-select
 br:simd-movemask
 br:simd-any
 br:simd-all
 br:simd-mask-count
 br:simd-reduce-add

 ;; Box, Arenas, Shared + Epochs, Atomics, Unsafe Pointers
 (struct-out br:box)
 br:box-new
 br:box-deref
 br:box-unbox
 (struct-out br:maybe-uninit)
 br:maybe-uninit-uninit
 br:maybe-uninit-new
 br:maybe-uninit-write!
 br:maybe-uninit-deref
 br:maybe-uninit-take!
 br:maybe-uninit-drop-in-place!
 (struct-out br:arena)
 (struct-out br:in)
 br:with-arena
 br:arena-alloc
 br:arena-alloc-slice
 br:in-deref
 (struct-out br:shared)
 br:share
 br:shared-clone
 br:shared-ref-count
 br:shared-deref
 br:retain
 current-epoch-depth
 br:with-epoch
 br:epoch-load
 br:epoch-retire
 br:drain-epoch-retired!
 (struct-out br:atomic-u64)
 (struct-out br:atomic-ptr)
 br:atomic-u64-new
 br:atomic-load
 br:atomic-store!
 br:atomic-fetch-add!
 br:atomic-fetch-sub!
 br:atomic-fetch-or!
 br:atomic-fetch-and!
 br:atomic-fetch-xor!
 br:atomic-swap!
 br:atomic-cas!
 br:atomic-ptr-new
 br:atomic-ptr-load
 br:atomic-ptr-store!
 br:atomic-ptr-cas!
 br:atomic-ptr-swap!
 (struct-out br:ptr)
 br:null-ptr
 br:ptr-null?
 br:cfn-null?
 br:cfn-call
 br:ptr-add
 br:ptr-read
 br:ptr-write!
 br:ptr-cast
 br:ptr-to-int
 br:int-to-ptr
 br:ptr-alloc
 br:ptr-try-alloc
 br:ptr-alloc-uninit
 br:ptr-copy!
 br:ptr-realloc!
 br:ptr-free!
 br:ptr-drop!
 br:slice-from-raw-parts
 br:slice-as-ptr
 br:ref-as-ptr
 br:mut-as-ptr
 br:mut-from-ref

 ;; Effects, closures, scoped cleanup, structured returns/loops
 (struct-out br:effect-tag)
 (struct-out br:abort)
 (struct-out br:return)
 (struct-out br:break)
 (struct-out br:continue)
 br:make-effect-tag
 br:resolve-effect-tag
 current-call-handlers
 current-abort-handlers
 br:handle
 br:perform-abort
 br:perform-call
 br:perform-suspend
 br:perform-suspend-wait
 current-suspend-wait-hook
 br:run-fibers
 br:perform-effect
 br:make-closure
 br:with-cleanup
 br:with-return
 br:run-loop
 br:do-return
 br:do-break
 br:do-continue

 ;; Cross-module & C-import dispatch
 br:register-module-binding!
 br:get-imported
 br:call-imported
 current-c-import-impls
 with-c-imports
 br:invoke-c-import

 ;; Deterministic actor simulator
 (struct-out br:actor-desc)
 (struct-out reply-cell)
 actor-sim?
 current-actor-sim
 current-actor-id
 with-actor-sim
 make-actor-sim
 sim-spawn!
 sim-send!
 sim-ask!
 sim-enqueue-ask!
 sim-suspend!
 sim-step!
 sim-run-all!
 sim-deadlocked?
 sim-actor-state-ref
 sim-record-event!
 sim-history
 sim-clear-history!
 br:actor-spawn!
 br:actor-send!
 br:actor-ask!
 br:actor-ask-or!
 br:actor-clone
 br:actor-self
 br:actor-stop!
 br:actor-is-stopped?
 br:actor-drain!
 br:actor-set-workers!

 ;; Reach recording for the affected-test runner (bedrock/test-runner)
 br:note-reach!
 call-with-reach-recording)

;; ============================================================================
;; 0. Reach recording
;; ============================================================================
;; Every model function entry calls `br:note-reach!` with a literal key
;; '("<module path>" . name). While a recording is active the keys reached are
;; collected, so the test runner can re-run a test only when one of the
;; kernel functions it reached has changed. When no recording is active the
;; cost is one variable check per call.

(define reach-table #f)

(define (br:note-reach! key)
  (let ([t reach-table])
    (when t (hash-set! t key #t))))

;; Runs thunk with a fresh recording; returns (values result reached-keys).
;; The keys are the literal key objects, plus 'bedrock:actors when an actor
;; was spawned on the simulator.
(define (call-with-reach-recording thunk)
  (define t (make-hasheq))
  (define saved reach-table)
  (dynamic-wind
    (lambda () (set! reach-table t))
    (lambda ()
      (define r (thunk))
      (values r (hash-keys t)))
    (lambda () (set! reach-table saved))))

;; ============================================================================
;; 1. Traps / Errors
;; ============================================================================

(struct exn:fail:bedrock exn:fail (kind) #:transparent)

(define (br:trap kind msg)
  (raise (exn:fail:bedrock (format "bedrock trap [~a]: ~a" kind msg)
                           (current-continuation-marks)
                           kind)))

;; ============================================================================
;; 2. Mutable Reference Cells, Value Semantics & Drops
;; ============================================================================

(struct br:mut (getter setter) #:transparent)

(define (br:make-mut init-val)
  (define cell (box (br:copy-if-plain (br:read-val init-val))))
  (br:mut (lambda () (unbox cell))
          (lambda (v) (set-box! cell (br:copy-if-plain (br:read-val v))))))

;; Unwrap a Mut cell or Racket box to get its underlying value.
;; Note: NEVER unwraps Bedrock's br:box!
(define (br:read-val v)
  (cond
    [(br:mut? v) (br:read-val ((br:mut-getter v)))]
    [(box? v) (br:read-val (unbox v))]
    [else v]))

(define (br:deref v)
  (br:read-val v))

(define (br:mut-set! target val)
  (define raw-val (br:read-val val))
  (cond
    [(br:mut? target)
     (define old-val (br:read-val target))
     ((br:mut-setter target) (br:copy-if-plain raw-val))
     (when (and (not (eq? old-val raw-val))
                (br:value-is-resource? old-val)
                (not (br:already-dropped? old-val)))
       (br:drop! old-val))
     (void)]
    [(box? target)
     (define old-val (br:read-val target))
     (set-box! target (br:copy-if-plain raw-val))
     (when (and (not (eq? old-val raw-val))
                (br:value-is-resource? old-val)
                (not (br:already-dropped? old-val)))
       (br:drop! old-val))
     (void)]
    [else
     (br:trap 'invalid-mut (format "mut-set! target is not a mutable reference: ~v" target))]))

(define (br:swap! a b)
  (define (write-raw! cell val)
    (cond
      [(br:mut? cell) ((br:mut-setter cell) val)]
      [(box? cell)    (set-box! cell val)]
      [else
       (br:trap 'invalid-mut (format "swap! target is not a mutable reference: ~v" cell))]))
  (define va (br:copy-if-plain (br:read-val a)))
  (define vb (br:copy-if-plain (br:read-val b)))
  (write-raw! a vb)
  (write-raw! b va)
  (void))

;; Overwrite an aggregate value in place (used by unsafe mut-from-ref)
(define (br:overwrite-in-place! dest src)
  (define v (br:copy-if-plain (br:read-val src)))
  (cond
    [(and (br:struct? dest) (br:struct? v))
     (define dv (br:struct-values dest))
     (define sv (br:struct-values v))
     (unless (= (vector-length dv) (vector-length sv))
       (br:trap 'type-mismatch "cannot overwrite struct of different shape"))
     (for ([i (in-range (vector-length dv))])
       (vector-set! dv i (vector-ref sv i)))]
    [(and (br:cunion? dest) (br:cunion? v))
     (bytes-copy! (br:cunion-bytes dest) 0 (br:cunion-bytes v))]
    [(and (br:array? dest) (br:array? v))
     (define dv (br:array-values dest))
     (define sv (br:array-values v))
     (unless (= (vector-length dv) (vector-length sv))
       (br:trap 'type-mismatch "cannot overwrite array of different length"))
     (for ([i (in-range (vector-length dv))])
       (vector-set! dv i (vector-ref sv i)))]
    [(and (br:union? dest) (br:union? v))
     (set-br:union-tag! dest (br:union-tag v))
     (set-br:union-field-names! dest (br:union-field-names v))
     (set-br:union-values! dest (br:union-values v))
     (set-br:union-resource?! dest (br:union-resource? v))]
    [else
     (br:trap 'invalid-mut (format "cannot overwrite non-mutable value in place: ~v" dest))]))

(define (br:value-is-resource? v)
  (cond
    [(br:box? v) #t]
    [(br:shared? v) #t]
    [(br:atomic-u64? v) #t]
    [(br:atomic-ptr? v) #t]
    [(br:struct? v) (br:struct-resource? v)]
    [(br:union? v) (br:union-resource? v)]
    [(br:array? v) (br:array-resource? v)]
    [else #f]))

(define (br:already-dropped? v)
  (cond
    [(br:box? v) (br:box-freed? v)]
    [(br:shared? v) (<= (br:shared-refcount v) 0)]
    [(br:atomic-ptr? v) (not (br:atomic-ptr-val v))]
    [(br:struct? v) (br:struct-dropped? v)]
    [(br:union? v) (br:union-dropped? v)]
    [(br:array? v) (br:array-dropped? v)]
    [else #f]))

;; Copy plain aggregate data deeply; leave resources and scalars as-is.
(define (br:copy-if-plain v)
  (cond
    [(br:struct? v)
     (when (br:struct-dropped? v)
       (br:trap 'use-after-drop (format "use of dropped struct ~a" (br:struct-type-name v))))
     (if (br:struct-resource? v)
         v
         (let* ([old-vec (br:struct-values v)]
                [len (vector-length old-vec)]
                [new-vec (make-vector len)])
           (for ([i (in-range len)])
             (vector-set! new-vec i (br:copy-if-plain (vector-ref old-vec i))))
           (br:struct (br:struct-type-name v)
                      (br:struct-field-names v)
                      (br:struct-field-map v)
                      new-vec
                      #f
                      #f
                      #f)))]
    [(br:cunion? v)
     (br:cunion (br:cunion-type-name v)
                (bytes-copy (br:cunion-bytes v))
                (br:cunion-field-specs v))]
    [(br:maybe-uninit? v)
     (br:maybe-uninit (br:maybe-uninit-init? v)
                      (if (br:maybe-uninit-init? v)
                          (br:copy-if-plain (br:maybe-uninit-val v))
                          #f))]
    [(br:union? v)
     (when (br:union-dropped? v)
       (br:trap 'use-after-drop (format "use of dropped union ~a" (br:union-type-name v))))
     (if (br:union-resource? v)
         v
         (let* ([old-vec (br:union-values v)]
                [len (vector-length old-vec)]
                [new-vec (make-vector len)])
           (for ([i (in-range len)])
             (vector-set! new-vec i (br:copy-if-plain (vector-ref old-vec i))))
           (br:union (br:union-type-name v)
                     (br:union-tag v)
                     (br:union-field-names v)
                     new-vec
                     #f
                     #f)))]
    [(br:array? v)
     (when (br:array-dropped? v)
       (br:trap 'use-after-drop "use of dropped array"))
     (if (br:array-resource? v)
         v
         (let* ([old-vec (br:array-values v)]
                [len (vector-length old-vec)]
                [new-vec (make-vector len)])
           (for ([i (in-range len)])
             (vector-set! new-vec i (br:copy-if-plain (vector-ref old-vec i))))
           (br:array new-vec #f #f)))]
    [else v]))

;; Run automatic resource drop on v (Box, Shared, #:drop struct, or aggregates with resource fields).
(define (br:drop! v)
  (define val (br:read-val v))
  (cond
    [(br:box? val)
     (when (br:box-freed? val)
       (br:trap 'double-free "double-free of Box"))
     (define inner (br:box-val val))
     (define drop-inner (br:box-drop-inner val))
     (set-br:box-freed?! val #t)
     (set-br:box-val! val #f)
     (when drop-inner
       (drop-inner inner))
     (void)]
    [(br:shared? val)
     (define rc (br:shared-refcount val))
     (when (<= rc 0)
       (br:trap 'double-free "double-drop of Shared with refcount 0"))
     (define new-rc (- rc 1))
     (set-br:shared-refcount! val new-rc)
     (when (= new-rc 0)
       (define inner (br:shared-val val))
       (define drop-inner (br:shared-drop-inner val))
       (set-br:shared-val! val #f)
       (when drop-inner
         (drop-inner inner)))
     (void)]
    [(br:atomic-ptr? val)
     (define inner (br:atomic-ptr-val val))
     (when (br:shared? inner)
       (set-br:atomic-ptr-val! val #f)
       (br:epoch-retire inner))
     (void)]
    [(br:struct? val)
     (when (br:struct-dropped? val)
       (br:trap 'double-drop (format "double-drop of struct ~a" (br:struct-type-name val))))
     (define dfn (br:struct-drop-fn val))
     (define vals (br:struct-values val))
     (define (drop-fields!)
       (for ([i (in-range (- (vector-length vals) 1) -1 -1)])
         (define fv (vector-ref vals i))
         (when (and (br:value-is-resource? fv) (not (br:already-dropped? fv)))
           (br:drop! fv))))
     (cond
       [dfn
        (br:with-cleanup
         (lambda ()
           (set-br:struct-dropped?! val #t)
           (drop-fields!))
         (lambda ()
           (dfn val)))]
       [(br:struct-resource? val)
        (set-br:struct-dropped?! val #t)
        (drop-fields!)]
       [else (void)])
     (void)]
    [(br:union? val)
     (when (br:union-dropped? val)
       (br:trap 'double-drop (format "double-drop of union ~a" (br:union-type-name val))))
     (when (br:union-resource? val)
       (set-br:union-dropped?! val #t)
       (define vals (br:union-values val))
       (for ([i (in-range (- (vector-length vals) 1) -1 -1)])
         (define fv (vector-ref vals i))
         (when (and (br:value-is-resource? fv) (not (br:already-dropped? fv)))
           (br:drop! fv))))
     (void)]
    [(br:array? val)
     (when (br:array-dropped? val)
       (br:trap 'double-drop "double-drop of array"))
     (when (br:array-resource? val)
       (set-br:array-dropped?! val #t)
       (define vals (br:array-values val))
       (for ([i (in-range (- (vector-length vals) 1) -1 -1)])
         (define fv (vector-ref vals i))
         (when (and (br:value-is-resource? fv) (not (br:already-dropped? fv)))
           (br:drop! fv))))
     (void)]
    [else (void)]))

(define (br:val= a b)
  (equal? (br:read-val a) (br:read-val b)))

;; ============================================================================
;; 3. Wrapping & Checked Bitvector Integer Arithmetic
;; ============================================================================

(define (br:wrap-int val width signed?)
  (define raw (br:read-val val))
  (define mask (sub1 (arithmetic-shift 1 width)))
  (define u (bitwise-and raw mask))
  (if signed?
      (let ([sign-bit (arithmetic-shift 1 (sub1 width))])
        (if (>= u sign-bit)
            (- u (arithmetic-shift 1 width))
            u))
      u))

(define (br:in-range? val width signed?)
  (if signed?
      (let ([half (arithmetic-shift 1 (sub1 width))])
        (and (>= val (- half)) (< val half)))
      (and (>= val 0) (< val (arithmetic-shift 1 width)))))

(define (br:int-add a b width signed?)
  (br:wrap-int (+ (br:read-val a) (br:read-val b)) width signed?))

(define (br:int-sub a b width signed?)
  (br:wrap-int (- (br:read-val a) (br:read-val b)) width signed?))

(define (br:int-mul a b width signed?)
  (br:wrap-int (* (br:read-val a) (br:read-val b)) width signed?))

(define (br:int-neg a width signed?)
  (br:wrap-int (- (br:read-val a)) width signed?))

(define (br:int-add! a b width signed?)
  (define va (br:wrap-int a width signed?))
  (define vb (br:wrap-int b width signed?))
  (define res (+ va vb))
  (unless (br:in-range? res width signed?)
    (br:trap 'overflow (format "integer overflow in (+! ~a ~a) for ~a~a"
                               va vb (if signed? "i" "u") width)))
  res)

(define (br:int-sub! a b width signed?)
  (define va (br:wrap-int a width signed?))
  (define vb (br:wrap-int b width signed?))
  (define res (- va vb))
  (unless (br:in-range? res width signed?)
    (br:trap 'overflow (format "integer overflow in (-! ~a ~a) for ~a~a"
                               va vb (if signed? "i" "u") width)))
  res)

(define (br:int-mul! a b width signed?)
  (define va (br:wrap-int a width signed?))
  (define vb (br:wrap-int b width signed?))
  (define res (* va vb))
  (unless (br:in-range? res width signed?)
    (br:trap 'overflow (format "integer overflow in (*! ~a ~a) for ~a~a"
                               va vb (if signed? "i" "u") width)))
  res)

(define (br:int-div a b width signed?)
  (define va (br:wrap-int a width signed?))
  (define vb (br:wrap-int b width signed?))
  (when (= vb 0)
    (br:trap 'div-by-zero (format "division by zero (~a / 0)" va)))
  (when (and signed?
             (= va (- (arithmetic-shift 1 (sub1 width))))
             (= vb -1))
    (br:trap 'div-overflow (format "signed division overflow (~a / -1) for i~a" va width)))
  (quotient va vb))

(define (br:int-rem a b width signed?)
  (define va (br:wrap-int a width signed?))
  (define vb (br:wrap-int b width signed?))
  (when (= vb 0)
    (br:trap 'div-by-zero (format "remainder by zero (~a rem 0)" va)))
  (when (and signed?
             (= va (- (arithmetic-shift 1 (sub1 width))))
             (= vb -1))
    (br:trap 'div-overflow (format "signed remainder overflow (~a rem -1) for i~a" va width)))
  (remainder va vb))

(define (br:bitand a b width signed?)
  (br:wrap-int (bitwise-and (br:read-val a) (br:read-val b)) width signed?))

(define (br:bitor a b width signed?)
  (br:wrap-int (bitwise-ior (br:read-val a) (br:read-val b)) width signed?))

(define (br:bitxor a b width signed?)
  (br:wrap-int (bitwise-xor (br:read-val a) (br:read-val b)) width signed?))

(define (br:bitnot a width signed?)
  (br:wrap-int (bitwise-not (br:read-val a)) width signed?))

(define (br:shl a b width signed?)
  (define va (br:wrap-int a width signed?))
  (define vb (br:read-val b))
  (when (or (< vb 0) (>= vb width))
    (br:trap 'shift-overflow (format "shift left amount ~a out of range [0, ~a)" vb width)))
  (br:wrap-int (arithmetic-shift va vb) width signed?))

(define (br:shr a b width signed?)
  (define vb (br:read-val b))
  (when (or (< vb 0) (>= vb width))
    (br:trap 'shift-overflow (format "shift right amount ~a out of range [0, ~a)" vb width)))
  (if signed?
      (let ([va (br:wrap-int a width #t)])
        (br:wrap-int (arithmetic-shift va (- vb)) width #t))
      (let ([va (br:wrap-int a width #f)])
        (arithmetic-shift va (- vb)))))

(define (br:ctz a width signed?)
  (define u (br:wrap-int a width #f))
  (define res
    (if (= u 0)
        width
        (let loop ([x u] [c 0])
          (if (bitwise-bit-set? x 0) c (loop (arithmetic-shift x -1) (+ c 1))))))
  (br:wrap-int res width signed?))

(define (br:bswap a width signed?)
  (define u (br:wrap-int a width #f))
  (define r
    (for/fold ([acc 0]) ([i (in-range (quotient width 8))])
      (bitwise-ior (arithmetic-shift acc 8)
                   (bitwise-and (arithmetic-shift u (* -8 i)) 255))))
  (br:wrap-int r width signed?))

;; Rotate amounts are taken modulo the width, as with LLVM's funnel shifts.
(define (br:rotl a k width signed?)
  (define u (br:wrap-int a width #f))
  (define s (modulo (br:wrap-int k width #f) width))
  (br:wrap-int (bitwise-ior (arithmetic-shift u s) (arithmetic-shift u (- s width)))
               width signed?))

(define (br:rotr a k width signed?)
  (define s (modulo (br:wrap-int k width #f) width))
  (br:rotl a (modulo (- width s) width) width signed?))

;; High half of the double-width product; signedness follows the type.
(define (br:mul-hi a b width signed?)
  (define x (br:wrap-int a width signed?))
  (define y (br:wrap-int b width signed?))
  (br:wrap-int (arithmetic-shift (* x y) (- width)) width signed?))

;; The model (like the Core IR interpreter) takes the portable path of a
;; CPU-feature dispatch.
(define (br:cpu-has? . _ids) #f)

(define (br:prefetch s idx)
  (br:ensure-slice s)
  (br:read-val idx)
  (void))

(define (bulk-range! sl off count what)
  (define len (br:slice-length sl))
  (unless (and (<= 0 off len) (<= 0 count (- len off)))
    (br:trap 'bounds (format "~a range [~a, ~a) out of bounds [0, ~a)" what off (+ off count) len))))

(define (br:slice-copy! dst doff src soff count)
  (define d (br:ensure-slice dst))
  (define sl (br:ensure-slice src))
  (define d-off (br:read-val doff))
  (define so (br:read-val soff))
  (define n (br:read-val count))
  (bulk-range! d d-off n "slice-copy! destination")
  (bulk-range! sl so n "slice-copy! source")
  (for ([i (in-range n)])
    (br:slice-set! d (+ d-off i) (br:slice-ref sl (+ so i))))
  (void))

(define (br:slice-move! s doff soff count)
  (define sl (br:ensure-slice s))
  (define d-off (br:read-val doff))
  (define so (br:read-val soff))
  (define n (br:read-val count))
  (bulk-range! sl d-off n "slice-move! destination")
  (bulk-range! sl so n "slice-move! source")
  (define tmp (for/list ([i (in-range n)]) (br:slice-ref sl (+ so i))))
  (for ([v (in-list tmp)] [i (in-naturals)])
    (br:slice-set! sl (+ d-off i) v))
  (void))

(define (br:slice-fill! s off count v)
  (define sl (br:ensure-slice s))
  (define o (br:read-val off))
  (define n (br:read-val count))
  (define x (br:read-val v))
  (bulk-range! sl o n "slice-fill!")
  (for ([i (in-range n)])
    (br:slice-set! sl (+ o i) x))
  (void))

(define (br:slice-equal? a aoff b boff count)
  (define sa (br:ensure-slice a))
  (define sb (br:ensure-slice b))
  (define ao (br:read-val aoff))
  (define bo (br:read-val boff))
  (define n (br:read-val count))
  (bulk-range! sa ao n "slice-equal? first")
  (bulk-range! sb bo n "slice-equal? second")
  (for/and ([i (in-range n)])
    (equal? (br:read-val (br:slice-ref sa (+ ao i)))
            (br:read-val (br:slice-ref sb (+ bo i))))))

;; memcmp order on u8 elements, normalized to -1, 0 or 1.
(define (br:slice-compare a aoff b boff count)
  (define sa (br:ensure-slice a))
  (define sb (br:ensure-slice b))
  (define ao (br:read-val aoff))
  (define bo (br:read-val boff))
  (define n (br:read-val count))
  (bulk-range! sa ao n "slice-compare first")
  (bulk-range! sb bo n "slice-compare second")
  (let loop ([i 0])
    (cond
      [(= i n) 0]
      [else
       (define x (br:wrap-int (br:slice-ref sa (+ ao i)) 8 #f))
       (define y (br:wrap-int (br:slice-ref sb (+ bo i)) 8 #f))
       (cond [(< x y) -1] [(> x y) 1] [else (loop (+ i 1))])])))

(define (br:clz a width signed?)
  (define u (br:wrap-int a width #f))
  (define res (if (= u 0) width (- width (integer-length u))))
  (br:wrap-int res width signed?))

(define (br:popcnt a width signed?)
  (define u (br:wrap-int a width #f))
  (define res
    (let loop ([x u] [c 0])
      (if (= x 0) c (loop (bitwise-and x (- x 1)) (+ c 1)))))
  (br:wrap-int res width signed?))

(define (br:zext val from-width to-width to-signed?)
  (define raw0 (br:read-val val))
  (define raw (cond [(boolean? raw0) (if raw0 1 0)]
                    [else raw0]))
  (define u (if from-width
                (bitwise-and raw (sub1 (arithmetic-shift 1 from-width)))
                (bitwise-and raw (sub1 (arithmetic-shift 1 to-width)))))
  (br:wrap-int u to-width to-signed?))

(define (br:sext val from-width to-width to-signed?)
  (define raw0 (br:read-val val))
  (define raw (cond [(boolean? raw0) (if raw0 1 0)]
                    [else raw0]))
  (define s (if from-width
                (br:wrap-int raw from-width #t)
                raw))
  (br:wrap-int s to-width to-signed?))

(define (br:trunc val to-width to-signed?)
  (br:wrap-int (br:read-val val) to-width to-signed?))

(define (br:int= a b width signed?)
  (= (br:wrap-int a width signed?) (br:wrap-int b width signed?)))

(define (br:int!= a b width signed?)
  (not (br:int= a b width signed?)))

(define (br:int< a b width signed?)
  (< (br:wrap-int a width signed?) (br:wrap-int b width signed?)))

(define (br:int<= a b width signed?)
  (<= (br:wrap-int a width signed?) (br:wrap-int b width signed?)))

(define (br:int> a b width signed?)
  (> (br:wrap-int a width signed?) (br:wrap-int b width signed?)))

(define (br:int>= a b width signed?)
  (>= (br:wrap-int a width signed?) (br:wrap-int b width signed?)))

;; ============================================================================
;; 4. IEEE 754 f64
;; ============================================================================

(define (as-f64 x)
  (real->double-flonum (br:read-val x)))

(define (br:f64-add a b) (fl+ (as-f64 a) (as-f64 b)))
(define (br:f64-sub a b) (fl- (as-f64 a) (as-f64 b)))
(define (br:f64-mul a b) (fl* (as-f64 a) (as-f64 b)))
(define (br:f64-div a b) (fl/ (as-f64 a) (as-f64 b)))
(define (br:f64-neg a) (- (as-f64 a)))

(define (br:f64= a b) (fl= (as-f64 a) (as-f64 b)))
;; IEEE 754 != is unordered not-equal: NaN != x is #t
(define (br:f64!= a b) (not (fl= (as-f64 a) (as-f64 b))))
(define (br:f64< a b) (fl< (as-f64 a) (as-f64 b)))
(define (br:f64<= a b) (fl<= (as-f64 a) (as-f64 b)))
(define (br:f64> a b) (fl> (as-f64 a) (as-f64 b)))
(define (br:f64>= a b) (fl>= (as-f64 a) (as-f64 b)))

(define (br:f64-cmp op a b)
  (case op
    [(= f=) (br:f64= a b)]
    [(!= f!=) (br:f64!= a b)]
    [(< f<) (br:f64< a b)]
    [(<= f<=) (br:f64<= a b)]
    [(> f>) (br:f64> a b)]
    [(>= f>=) (br:f64>= a b)]
    [else (br:trap 'invalid-op (format "unknown f64 comparison: ~a" op))]))

(define (br:f64-nan? a)
  (define v (as-f64 a))
  (not (fl= v v)))

(define (br:i64->f64 x)
  (real->double-flonum (br:wrap-int x 64 #t)))

(define (br:u64->f64 x)
  (real->double-flonum (br:wrap-int x 64 #f)))

(define i64-min (- (arithmetic-shift 1 63)))
(define i64-bound-hi (arithmetic-shift 1 63))
(define u64-bound-hi (arithmetic-shift 1 64))

(define (br:f64->i64 x)
  (define v (as-f64 x))
  (when (or (not (fl= v v)) (fl= v +inf.0) (fl= v -inf.0))
    (br:trap 'float-cast (format "cannot convert non-finite f64 ~a to i64" v)))
  (define t (inexact->exact (truncate v)))
  (when (or (< t i64-min) (>= t i64-bound-hi))
    (br:trap 'float-cast (format "f64 ~a out of range for i64" v)))
  t)

(define (br:f64->u64 x)
  (define v (as-f64 x))
  (when (or (not (fl= v v)) (fl= v +inf.0) (fl= v -inf.0))
    (br:trap 'float-cast (format "cannot convert non-finite f64 ~a to u64" v)))
  (define t (inexact->exact (truncate v)))
  (when (or (< t 0) (>= t u64-bound-hi))
    (br:trap 'float-cast (format "f64 ~a out of range for u64" v)))
  t)

(define (br:f64->bits x)
  (define bs (real->floating-point-bytes (as-f64 x) 8 #f))
  (integer-bytes->integer bs #f #f))

(define (br:bits->f64 bits)
  (define bs (integer->integer-bytes (br:wrap-int bits 64 #f) 8 #f #f))
  (floating-point-bytes->real bs #f))

;; ============================================================================
;; 5. Structs, Unions, Arrays, Slices, Byte Memory Loads/Stores
;; ============================================================================

;; --- Structs ---

(struct br:struct (type-name field-names field-map values drop-fn resource? dropped?)
  #:mutable #:transparent)

(define (build-field-map field-names)
  (for/hasheq ([fn (in-list field-names)]
               [i (in-naturals)])
    (values fn i)))

(define (br:make-struct type-name field-names values [drop-fn #f] [field-map #f])
  (define fmap (or field-map (build-field-map field-names)))
  (define len (vector-length values))
  (define copied (make-vector len))
  (define any-res? (and drop-fn #t))
  (for ([i (in-range len)])
    (define v (br:copy-if-plain (br:read-val (vector-ref values i))))
    (when (br:value-is-resource? v)
      (set! any-res? #t))
    (vector-set! copied i v))
  (br:struct type-name field-names fmap copied drop-fn any-res? #f))

(define (check-struct-alive! s)
  (unless (br:struct? s)
    (br:trap 'type-mismatch (format "expected bedrock struct, got ~v" s)))
  (when (br:struct-dropped? s)
    (br:trap 'use-after-drop (format "access to dropped struct ~a" (br:struct-type-name s)))))

(define (struct-field-index s field-name)
  (check-struct-alive! s)
  (define idx (hash-ref (br:struct-field-map s) field-name #f))
  (unless idx
    (br:trap 'missing-field (format "struct ~a has no field ~a" (br:struct-type-name s) field-name)))
  idx)

(struct br:cunion (type-name bytes field-specs) #:transparent)

(define (cunion-spec-size spec)
  (match spec
    [(list 'int w _) (quotient w 8)]
    [(list 'f64) 8]
    [(list 'array elem n) (* (cunion-spec-size elem) n)]
    [_ 8]))

(define (cunion-read-spec bs off spec)
  (match spec
    [(list 'int 8 s?)
     (define b (bytes-ref bs off))
     (if (and s? (>= b 128)) (- b 256) b)]
    [(list 'int w s?)
     (integer-bytes->integer bs s? #f off (+ off (quotient w 8)))]
    [(list 'f64)
     (floating-point-bytes->real bs #f off (+ off 8))]
    [(list 'array elem n)
     (define esz (cunion-spec-size elem))
     (define v (make-vector n))
     (for ([i (in-range n)])
       (vector-set! v i (cunion-read-spec bs (+ off (* i esz)) elem)))
     (br:make-array v)]
    [_ 0]))

(define (cunion-write-spec! bs off spec val)
  (define v (br:read-val val))
  (match spec
    [(list 'int 8 _)
     (bytes-set! bs off (bitwise-and v #xff))]
    [(list 'int w s?)
     (define n (quotient w 8))
     (integer->integer-bytes (br:wrap-int v w s?) n s? #f bs off)]
    [(list 'f64)
     (real->floating-point-bytes (exact->inexact v) 8 #f bs off)]
    [(list 'array elem n)
     (define esz (cunion-spec-size elem))
     (define vec (br:array-values v))
     (for ([i (in-range n)])
       (cunion-write-spec! bs (+ off (* i esz)) elem (vector-ref vec i)))]
    [_ (void)]))

(define (br:make-cunion type-name field-specs field-name val)
  (define max-sz
    (for/fold ([m 1]) ([(k spec) (in-hash field-specs)])
      (max m (cunion-spec-size (car spec)))))
  (define bs (make-bytes max-sz 0))
  (define sp (hash-ref field-specs field-name #f))
  (unless sp
    (br:trap 'missing-field (format "union struct ~a has no field ~a" type-name field-name)))
  (cunion-write-spec! bs 0 (car sp) val)
  (br:cunion type-name bs field-specs))

(define (struct-find-cunion-field s field-name)
  (check-struct-alive! s)
  (define vals (br:struct-values s))
  (for/or ([v (in-vector vals)])
    (and (br:cunion? v)
         (hash-has-key? (br:cunion-field-specs v) field-name)
         v)))

(define (br:field-ref target field-name)
  (define s (br:read-val target))
  (cond
    [(br:cunion? s)
     (define sp (hash-ref (br:cunion-field-specs s) field-name #f))
     (unless sp
       (br:trap 'missing-field (format "union struct ~a has no field ~a" (br:cunion-type-name s) field-name)))
     (cunion-read-spec (br:cunion-bytes s) 0 (car sp))]
    [(and (br:struct? s) (not (hash-has-key? (br:struct-field-map s) field-name)))
     (define cu (struct-find-cunion-field s field-name))
     (if cu
         (br:field-ref cu field-name)
         (begin (struct-field-index s field-name) (void)))]
    [else
     (define idx (struct-field-index s field-name))
     (vector-ref (br:struct-values s) idx)]))

(define (br:field-set! target field-name val [return-old? #f])
  (define s (br:read-val target))
  (cond
    [(br:cunion? s)
     (define sp (hash-ref (br:cunion-field-specs s) field-name #f))
     (unless sp
       (br:trap 'missing-field (format "union struct ~a has no field ~a" (br:cunion-type-name s) field-name)))
     (define old (if return-old? (cunion-read-spec (br:cunion-bytes s) 0 (car sp)) (void)))
     (cunion-write-spec! (br:cunion-bytes s) 0 (car sp) val)
     (if return-old? old (void))]
    [(and (br:struct? s) (not (hash-has-key? (br:struct-field-map s) field-name)))
     (define cu (struct-find-cunion-field s field-name))
     (if cu
         (br:field-set! cu field-name val return-old?)
         (begin (struct-field-index s field-name) (void)))]
    [else
     (define idx (struct-field-index s field-name))
     (define nv (br:copy-if-plain (br:read-val val)))
     ;; As in lower.rkt's e-set-field, evaluate the replacement first, then
     ;; release the previous owner before overwriting the field. Otherwise a
     ;; replaced vector of shared handles keeps its file and SHM pins alive.
     (define old (vector-ref (br:struct-values s) idx))
     (when (and (not return-old?) (br:value-is-resource? old) (not (br:already-dropped? old)))
       (br:drop! old))
     (vector-set! (br:struct-values s) idx nv)
     (if return-old? old (void))]))

(define (br:field-view-mut target field-name)
  (define s (br:read-val target))
  (cond
    [(br:cunion? s)
     (define sp (hash-ref (br:cunion-field-specs s) field-name #f))
     (unless sp
       (br:trap 'missing-field (format "union struct ~a has no field ~a" (br:cunion-type-name s) field-name)))
     (br:mut (lambda () (cunion-read-spec (br:cunion-bytes s) 0 (car sp)))
             (lambda (v) (cunion-write-spec! (br:cunion-bytes s) 0 (car sp) v)))]
    [(and (br:struct? s) (not (hash-has-key? (br:struct-field-map s) field-name)))
     (define cu (struct-find-cunion-field s field-name))
     (if cu
         (br:field-view-mut cu field-name)
         (begin (struct-field-index s field-name) (void)))]
    [else
     (define idx (struct-field-index s field-name))
     (br:mut (lambda ()
               (check-struct-alive! s)
               (vector-ref (br:struct-values s) idx))
             (lambda (v)
               (check-struct-alive! s)
               (vector-set! (br:struct-values s) idx (br:copy-if-plain (br:read-val v)))))]))

;; --- Tagged Unions ---

(struct br:union-desc (name variant-tags) #:transparent)

(struct br:union (type-name tag field-names values resource? dropped?)
  #:mutable #:transparent)

(define (br:make-union type-name tag field-names values)
  (define len (vector-length values))
  (define copied (make-vector len))
  (define any-res? #f)
  (for ([i (in-range len)])
    (define v (br:copy-if-plain (br:read-val (vector-ref values i))))
    (when (br:value-is-resource? v)
      (set! any-res? #t))
    (vector-set! copied i v))
  (br:union type-name tag field-names copied any-res? #f))

(define (br:check-union-alive! raw-u)
  (define u (br:read-val raw-u))
  (unless (br:union? u)
    (br:trap 'type-mismatch (format "expected bedrock union, got ~v" u)))
  (when (br:union-dropped? u)
    (br:trap 'use-after-drop (format "match/access on dropped union ~a" (br:union-type-name u))))
  u)

;; --- Fixed-Length Arrays ---

(struct br:array (values resource? dropped?) #:mutable #:transparent)

(define (br:make-array elems)
  (define len (length elems))
  (define vec (make-vector len))
  (define any-res? #f)
  (for ([e (in-list elems)]
        [i (in-naturals)])
    (define v (br:copy-if-plain (br:read-val e)))
    (when (br:value-is-resource? v)
      (set! any-res? #t))
    (vector-set! vec i v))
  (br:array vec any-res? #f))

(define (br:array-repeat val count)
  (define n (br:read-val count))
  (when (< n 0)
    (br:trap 'bounds (format "negative array length: ~a" n)))
  (define raw (br:read-val val))
  (define vec (make-vector n))
  (define any-res? (br:value-is-resource? raw))
  (for ([i (in-range n)])
    (vector-set! vec i (br:copy-if-plain raw)))
  (br:array vec any-res? #f))

(define (check-array-alive! arr)
  (unless (br:array? arr)
    (br:trap 'type-mismatch (format "expected bedrock array, got ~v" arr)))
  (when (br:array-dropped? arr)
    (br:trap 'use-after-drop "access to dropped array")))

(define (br:array-ref target idx)
  (define arr (br:read-val target))
  (check-array-alive! arr)
  (define i (br:read-val idx))
  (define vec (br:array-values arr))
  (define len (vector-length vec))
  (when (or (< i 0) (>= i len))
    (br:trap 'bounds (format "array index ~a out of bounds [0, ~a)" i len)))
  (vector-ref vec i))

(define (br:array-set! target idx val)
  (define arr (br:read-val target))
  (check-array-alive! arr)
  (define i (br:read-val idx))
  (define vec (br:array-values arr))
  (define len (vector-length vec))
  (when (or (< i 0) (>= i len))
    (br:trap 'bounds (format "array index ~a out of bounds [0, ~a)" i len)))
  (vector-set! vec i (br:copy-if-plain (br:read-val val)))
  (void))

(define (br:array-as-slice target)
  (define arr (br:read-val target))
  (check-array-alive! arr)
  (define vec (br:array-values arr))
  (br:slice vec 0 (vector-length vec) #f))

(define (br:slice-of-bytes bs)
  (br:slice bs 0 (bytes-length bs) #f))

;; --- Bounds-Checked Slices ---

;; backing : (or/c bytes? vector?)
;; offset  : exact-nonnegative-integer?
;; length  : exact-nonnegative-integer?
;; arena   : (or/c br:arena? #f) ; non-#f for arena-allocated slices!
(struct br:slice (backing offset length arena) #:transparent)

(define (check-slice-alive! sl)
  (define a (br:slice-arena sl))
  (when (and a (not (br:arena-alive? a)))
    (br:trap 'use-after-free (format "access to slice in exited arena ~a" (br:arena-region a)))))

(define (br:ensure-slice s)
  (define v (br:read-val s))
  (cond
    [(br:slice? v)
     (check-slice-alive! v)
     v]
    [(bytes? v) (br:slice v 0 (bytes-length v) #f)]
    [(vector? v) (br:slice v 0 (vector-length v) #f)]
    [(br:array? v) (br:array-as-slice v)]
    [else
     (br:trap 'type-mismatch (format "expected slice (or bytes/vector), got ~v" v))]))

(define (br:bytes->slice b [off 0] [len (- (bytes-length b) off)])
  (unless (bytes? b)
    (br:trap 'type-mismatch (format "bytes->slice expected bytes?, got ~v" b)))
  (define blen (bytes-length b))
  (when (or (< off 0) (< len 0) (> off blen) (> len (- blen off)))
    (br:trap 'bounds (format "bytes->slice range [~a, ~a) out of bounds for length ~a" off (+ off len) blen)))
  (br:slice b off len #f))

(define (br:vector->slice v [off 0] [len (- (vector-length v) off)])
  (unless (vector? v)
    (br:trap 'type-mismatch (format "vector->slice expected vector?, got ~v" v)))
  (define vlen (vector-length v))
  (when (or (< off 0) (< len 0) (> off vlen) (> len (- vlen off)))
    (br:trap 'bounds (format "vector->slice range [~a, ~a) out of bounds for length ~a" off (+ off len) vlen)))
  (br:slice v off len #f))

(define (br:slice->bytes s)
  (define sl (br:ensure-slice s))
  (define back (br:slice-backing sl))
  (define off (br:slice-offset sl))
  (define len (br:slice-length sl))
  (cond
    [(bytes? back) (subbytes back off (+ off len))]
    [(vector? back)
     (define out (make-bytes len))
     (for ([i (in-range len)])
       (bytes-set! out i (br:wrap-int (vector-ref back (+ off i)) 8 #f)))
     out]
    [else (br:trap 'type-mismatch "unsupported slice backing for slice->bytes")]))

(define (br:slice-len s)
  (br:slice-length (br:ensure-slice s)))

(define (br:slice-ref s idx)
  (define sl (br:ensure-slice s))
  (define i (br:read-val idx))
  (define len (br:slice-length sl))
  (when (or (< i 0) (>= i len))
    (br:trap 'bounds (format "slice-ref index ~a out of bounds [0, ~a)" i len)))
  (define back (br:slice-backing sl))
  (define pos (+ (br:slice-offset sl) i))
  (if (bytes? back)
      (bytes-ref back pos)
      (vector-ref back pos)))

(define (br:slice-set! s idx val)
  (define sl (br:ensure-slice s))
  (define i (br:read-val idx))
  (define len (br:slice-length sl))
  (when (or (< i 0) (>= i len))
    (br:trap 'bounds (format "slice-set! index ~a out of bounds [0, ~a)" i len)))
  (define back (br:slice-backing sl))
  (define pos (+ (br:slice-offset sl) i))
  (if (bytes? back)
      (bytes-set! back pos (br:wrap-int val 8 #f))
      (vector-set! back pos (br:copy-if-plain (br:read-val val))))
  (void))

(define (br:slice-at s idx [mut? #f])
  (define sl (br:ensure-slice s))
  (define i (br:read-val idx))
  (define len (br:slice-length sl))
  (when (or (< i 0) (>= i len))
    (br:trap 'bounds (format "slice-at index ~a out of bounds [0, ~a)" i len)))
  (if mut?
      (br:mut (lambda () (br:slice-ref sl i))
              (lambda (v) (br:slice-set! sl i v)))
      (br:slice-ref sl i)))

(define (br:sub-slice s start len)
  (define sl (br:ensure-slice s))
  (define st (br:read-val start))
  (define ln (br:read-val len))
  (define sl-len (br:slice-length sl))
  (when (or (< st 0) (< ln 0) (> st sl-len) (> ln (- sl-len st)))
    (br:trap 'bounds (format "sub-slice(start=~a, len=~a) out of bounds for slice length ~a" st ln sl-len)))
  (br:slice (br:slice-backing sl) (+ (br:slice-offset sl) st) ln (br:slice-arena sl)))

(define (br:split-at s k)
  (define sl (br:ensure-slice s))
  (define cut (br:read-val k))
  (define sl-len (br:slice-length sl))
  (when (or (< cut 0) (> cut sl-len))
    (br:trap 'bounds (format "split-at(~a) out of bounds for slice length ~a" cut sl-len)))
  (define back (br:slice-backing sl))
  (define off (br:slice-offset sl))
  (define arena (br:slice-arena sl))
  (values (br:slice back off cut arena)
          (br:slice back (+ off cut) (- sl-len cut) arena)))

;; --- Byte Memory Loads & Stores ---

;; Returns (values byte-width signed? float?)
(define (scalar-desc-info desc)
  (cond
    [(t-int? desc) (values (quotient (t-int-width desc) 8) (t-int-signed? desc) #f)]
    [(t-f64? desc) (values 8 #f #t)]
    [(t-bool? desc) (values 1 #f #f)]
    [(symbol? desc)
     (case desc
       [(u8)   (values 1 #f #f)]
       [(u16)  (values 2 #f #f)]
       [(u32)  (values 4 #f #f)]
       [(u64)  (values 8 #f #f)]
       [(i8)   (values 1 #t #f)]
       [(i16)  (values 2 #t #f)]
       [(i32)  (values 4 #t #f)]
       [(i64)  (values 8 #t #f)]
       [(f64)  (values 8 #f #t)]
       [(bool) (values 1 #f #f)]
       [else (br:trap 'invalid-type (format "unsupported scalar type for byte load/store: ~a" desc))])]
    [else
     (br:trap 'invalid-type (format "unsupported scalar descriptor for byte load/store: ~v" desc))]))

(define (br:load-bytes-endian scalar-desc s off big-endian?)
  (define sl (br:ensure-slice s))
  (define o (br:read-val off))
  (define len (br:slice-length sl))
  (define-values (k signed? float?) (scalar-desc-info scalar-desc))
  (when (or (< o 0) (< len k) (> o (- len k)))
    (br:trap 'bounds (format "load-~a(~a) at offset ~a out of bounds for slice length ~a"
                             (if big-endian? "be" "le") scalar-desc o len)))
  (define back (br:slice-backing sl))
  (define base (+ (br:slice-offset sl) o))
  (define bstr
    (cond
      [(bytes? back) back]
      [(vector? back)
       (define tmp (make-bytes k))
       (for ([i (in-range k)])
         (bytes-set! tmp i (br:wrap-int (vector-ref back (+ base i)) 8 #f)))
       tmp]
      [else (br:trap 'type-mismatch "unsupported slice backing for byte load")]))
  (define start (if (bytes? back) base 0))
  (cond
    [float?
     (floating-point-bytes->real bstr big-endian? start (+ start 8))]
    [(= k 1)
     (define b (bytes-ref bstr start))
     (if (or (eq? scalar-desc 'bool) (t-bool? scalar-desc))
         (not (= b 0))
         (br:wrap-int b 8 signed?))]
    [else
     (integer-bytes->integer bstr signed? big-endian? start (+ start k))]))

(define (br:store-bytes-endian! scalar-desc s off val big-endian?)
  (define sl (br:ensure-slice s))
  (define o (br:read-val off))
  (define len (br:slice-length sl))
  (define-values (k signed? float?) (scalar-desc-info scalar-desc))
  (when (or (< o 0) (< len k) (> o (- len k)))
    (br:trap 'bounds (format "store-~a!(~a) at offset ~a out of bounds for slice length ~a"
                             (if big-endian? "be" "le") scalar-desc o len)))
  (define back (br:slice-backing sl))
  (define base (+ (br:slice-offset sl) o))
  (define raw (br:read-val val))
  (define tmp (make-bytes k))
  (cond
    [float?
     (real->floating-point-bytes (as-f64 raw) 8 big-endian? tmp 0)]
    [(= k 1)
     (define b (if (boolean? raw) (if raw 1 0) (br:wrap-int raw 8 #f)))
     (bytes-set! tmp 0 b)]
    [else
     (integer->integer-bytes (br:wrap-int raw (* k 8) signed?) k signed? big-endian? tmp 0)])
  (cond
    [(bytes? back)
     (bytes-copy! back base tmp 0 k)]
    [(vector? back)
     (for ([i (in-range k)])
       (vector-set! back (+ base i) (bytes-ref tmp i)))]
    [else (br:trap 'type-mismatch "unsupported slice backing for byte store")])
  (void))

(define (br:load-le scalar-desc s off)
  (br:load-bytes-endian scalar-desc s off #f))

(define (br:load-be scalar-desc s off)
  (br:load-bytes-endian scalar-desc s off #t))

(define (br:store-le! scalar-desc s off val)
  (br:store-bytes-endian! scalar-desc s off val #f))

(define (br:store-be! scalar-desc s off val)
  (br:store-bytes-endian! scalar-desc s off val #t))

;; ============================================================================
;; 5b. Portable SIMD Vectors & Masks
;; ============================================================================

;; elem   : symbol in '(u8 u16 u32 u64 i8 i16 i32 i64 f64 bool)
;; lanes  : exact-positive-integer? (2|4|8|16|32)
;; values : immutable vector of length `lanes`
(struct br:simd (elem lanes values) #:transparent)

(define (simd-elem-meta elem)
  (case elem
    [(u8)   (values 8  #f #f #f)]
    [(u16)  (values 16 #f #f #f)]
    [(u32)  (values 32 #f #f #f)]
    [(u64)  (values 64 #f #f #f)]
    [(i8)   (values 8  #t #f #f)]
    [(i16)  (values 16 #t #f #f)]
    [(i32)  (values 32 #t #f #f)]
    [(i64)  (values 64 #t #f #f)]
    [(f64)  (values 64 #f #t #f)]
    [(bool) (values 1  #f #f #t)]
    [else (br:trap 'invalid-type (format "unsupported SIMD element type: ~v" elem))]))

(define (simd-norm-lane elem v)
  (define-values (w s? f? b?) (simd-elem-meta elem))
  (cond
    [b? (and (br:read-val v) #t)]
    [f? (as-f64 v)]
    [else (br:wrap-int v w s?)]))

(define (ensure-simd v who)
  (define x (br:read-val v))
  (unless (br:simd? x)
    (br:trap 'type-mismatch (format "~a expected SIMD vector, got ~v" who x)))
  x)

(define (br:simd-splat elem lanes val)
  (define nv (simd-norm-lane elem val))
  (br:simd elem lanes (vector->immutable-vector (make-vector lanes nv))))

(define (br:simd-make elem lanes vals)
  (unless (= (length vals) lanes)
    (br:trap 'arity (format "simd-make expected ~a lanes, got ~a" lanes (length vals))))
  (define vec
    (for/vector #:length lanes ([v (in-list vals)])
      (simd-norm-lane elem v)))
  (br:simd elem lanes (vector->immutable-vector vec)))

(define (br:simd-extract v idx)
  (define sv (ensure-simd v 'simd-extract))
  (define i (br:read-val idx))
  (define n (br:simd-lanes sv))
  (when (or (< i 0) (>= i n))
    (br:trap 'bounds (format "simd-extract lane ~a out of bounds [0, ~a)" i n)))
  (vector-ref (br:simd-values sv) i))

(define (br:simd-insert v idx val)
  (define sv (ensure-simd v 'simd-insert))
  (define i (br:read-val idx))
  (define n (br:simd-lanes sv))
  (when (or (< i 0) (>= i n))
    (br:trap 'bounds (format "simd-insert lane ~a out of bounds [0, ~a)" i n)))
  (define elem (br:simd-elem sv))
  (define nv (simd-norm-lane elem val))
  (define out (vector-copy (br:simd-values sv)))
  (vector-set! out i nv)
  (br:simd elem n (vector->immutable-vector out)))

(define (br:simd-shuffle v1 v2 idxs)
  (define s1 (ensure-simd v1 'simd-shuffle))
  (define s2 (ensure-simd v2 'simd-shuffle))
  (define n (br:simd-lanes s1))
  (define vals1 (br:simd-values s1))
  (define vals2 (br:simd-values s2))
  (define m (length idxs))
  (define out
    (for/vector #:length m ([ix (in-list idxs)])
      (when (or (< ix 0) (>= ix (* 2 n)))
        (br:trap 'bounds (format "simd-shuffle index ~a out of range [0, ~a)" ix (* 2 n))))
      (if (< ix n) (vector-ref vals1 ix) (vector-ref vals2 (- ix n)))))
  (br:simd (br:simd-elem s1) m (vector->immutable-vector out)))

(define (br:simd-load elem lanes s off byte-slice?)
  (define sl (br:ensure-slice s))
  (define o (br:read-val off))
  (define len (br:slice-length sl))
  (define-values (w _s? _f? _b?) (simd-elem-meta elem))
  (define eb (quotient w 8))
  (cond
    [byte-slice?
     (define need (* lanes eb))
     (when (or (< o 0) (< len need) (> o (- len need)))
       (br:trap 'bounds (format "simd-load(~a x ~a) byte offset ~a out of bounds for slice length ~a"
                                elem lanes o len)))
     (define out
       (for/vector #:length lanes ([i (in-range lanes)])
         (br:load-le elem sl (+ o (* i eb)))))
     (br:simd elem lanes (vector->immutable-vector out))]
    [else
     (when (or (< o 0) (< len lanes) (> o (- len lanes)))
       (br:trap 'bounds (format "simd-load(~a x ~a) offset ~a out of bounds for slice length ~a"
                                elem lanes o len)))
     (define out
       (for/vector #:length lanes ([i (in-range lanes)])
         (simd-norm-lane elem (br:slice-ref sl (+ o i)))))
     (br:simd elem lanes (vector->immutable-vector out))]))

(define (br:simd-store! elem lanes s off vec byte-slice?)
  (define sl (br:ensure-slice s))
  (define sv (ensure-simd vec 'simd-store!))
  (define o (br:read-val off))
  (define len (br:slice-length sl))
  (define-values (w _s? _f? _b?) (simd-elem-meta elem))
  (define eb (quotient w 8))
  (define vals (br:simd-values sv))
  (cond
    [byte-slice?
     (define need (* lanes eb))
     (when (or (< o 0) (< len need) (> o (- len need)))
       (br:trap 'bounds (format "simd-store!(~a x ~a) byte offset ~a out of bounds for slice length ~a"
                                elem lanes o len)))
     (for ([i (in-range lanes)])
       (br:store-le! elem sl (+ o (* i eb)) (vector-ref vals i)))]
    [else
     (when (or (< o 0) (< len lanes) (> o (- len lanes)))
       (br:trap 'bounds (format "simd-store!(~a x ~a) offset ~a out of bounds for slice length ~a"
                                elem lanes o len)))
     (for ([i (in-range lanes)])
       (br:slice-set! sl (+ o i) (vector-ref vals i)))])
  (void))

(define (br:simd-bitcast dst-elem dst-lanes v)
  (define sv (ensure-simd v 'simd-bitcast))
  (define src-elem (br:simd-elem sv))
  (define src-lanes (br:simd-lanes sv))
  (define-values (sw ss? sf? _sb?) (simd-elem-meta src-elem))
  (define-values (dw ds? df? _db?) (simd-elem-meta dst-elem))
  (define seb (quotient sw 8))
  (define deb (quotient dw 8))
  (define tot (* src-lanes seb))
  (define buf (make-bytes tot 0))
  (define svals (br:simd-values sv))
  (for ([i (in-range src-lanes)])
    (define val (vector-ref svals i))
    (define pos (* i seb))
    (cond
      [sf? (real->floating-point-bytes (as-f64 val) 8 #f buf pos)]
      [(= seb 1) (bytes-set! buf pos (br:wrap-int val 8 #f))]
      [else (integer->integer-bytes (br:wrap-int val sw ss?) seb ss? #f buf pos)]))
  (define out
    (for/vector #:length dst-lanes ([i (in-range dst-lanes)])
      (define pos (* i deb))
      (cond
        [df? (floating-point-bytes->real buf #f pos (+ pos 8))]
        [(= deb 1) (br:wrap-int (bytes-ref buf pos) 8 ds?)]
        [else (integer-bytes->integer buf ds? #f pos (+ pos deb))])))
  (br:simd dst-elem dst-lanes (vector->immutable-vector out)))

(define (br:simd-binop op a b)
  (define sa (ensure-simd a op))
  (define sb (ensure-simd b op))
  (define elem (br:simd-elem sa))
  (define n (br:simd-lanes sa))
  (define va (br:simd-values sa))
  (define vb (br:simd-values sb))
  (define-values (w s? f? b?) (simd-elem-meta elem))
  (define lo (if s? (- (arithmetic-shift 1 (- w 1))) 0))
  (define hi (if s? (- (arithmetic-shift 1 (- w 1)) 1) (- (arithmetic-shift 1 w) 1)))
  (define out
    (for/vector #:length n ([i (in-range n)])
      (define x (vector-ref va i))
      (define y (vector-ref vb i))
      (cond
        [b?
         (case op
           [(and) (and x y)]
           [(or)  (or x y)]
           [(xor) (not (eq? x y))]
           [else (br:trap 'invalid-op (format "unsupported bool simd op ~a" op))])]
        [f?
         (case op
           [(add) (fl+ x y)]
           [(sub) (fl- x y)]
           [(mul) (fl* x y)]
           [(div) (fl/ x y)]
           [else (br:trap 'invalid-op (format "unsupported f64 simd op ~a" op))])]
        [else
         (case op
           [(add) (br:wrap-int (+ x y) w s?)]
           [(sub) (br:wrap-int (- x y) w s?)]
           [(mul) (br:wrap-int (* x y) w s?)]
           [(min) (if (< x y) x y)]
           [(max) (if (> x y) x y)]
           [(add-sat) (min hi (max lo (+ x y)))]
           [(sub-sat) (min hi (max lo (- x y)))]
           [(and) (br:wrap-int (bitwise-and x y) w s?)]
           [(or)  (br:wrap-int (bitwise-ior x y) w s?)]
           [(xor) (br:wrap-int (bitwise-xor x y) w s?)]
           [else (br:trap 'invalid-op (format "unsupported int simd op ~a" op))])])))
  (br:simd elem n (vector->immutable-vector out)))

(define (br:simd-unop op a)
  (define sa (ensure-simd a op))
  (define elem (br:simd-elem sa))
  (define n (br:simd-lanes sa))
  (define va (br:simd-values sa))
  (define-values (w s? f? b?) (simd-elem-meta elem))
  (define out
    (for/vector #:length n ([i (in-range n)])
      (define x (vector-ref va i))
      (cond
        [b?
         (case op
           [(not) (not x)]
           [else (br:trap 'invalid-op (format "unsupported bool simd unary op ~a" op))])]
        [f?
         (case op
           [(neg) (- x)]
           [else (br:trap 'invalid-op (format "unsupported f64 simd unary op ~a" op))])]
        [else
         (case op
           [(neg) (br:wrap-int (- x) w s?)]
           [(not) (br:wrap-int (bitwise-not x) w s?)]
           [else (br:trap 'invalid-op (format "unsupported int simd unary op ~a" op))])])))
  (br:simd elem n (vector->immutable-vector out)))

(define (br:simd-shift op a amt)
  (define sa (ensure-simd a op))
  (define elem (br:simd-elem sa))
  (define n (br:simd-lanes sa))
  (define va (br:simd-values sa))
  (define-values (w s? _f? _b?) (simd-elem-meta elem))
  (define sh (br:read-val amt))
  (when (or (< sh 0) (>= sh w))
    (br:trap 'shift-overflow (format "simd-~a shift amount ~a out of range [0, ~a)" op sh w)))
  (define out
    (for/vector #:length n ([i (in-range n)])
      (define x (vector-ref va i))
      (if (eq? op 'shl)
          (br:shl x sh w s?)
          (br:shr x sh w s?))))
  (br:simd elem n (vector->immutable-vector out)))

(define (br:simd-cmp op a b)
  (define sa (ensure-simd a op))
  (define sb (ensure-simd b op))
  (define elem (br:simd-elem sa))
  (define n (br:simd-lanes sa))
  (define va (br:simd-values sa))
  (define vb (br:simd-values sb))
  (define-values (_w _s? f? b?) (simd-elem-meta elem))
  (define out
    (for/vector #:length n ([i (in-range n)])
      (define x (vector-ref va i))
      (define y (vector-ref vb i))
      (cond
        [b?
         (case op
           [(=)  (eq? x y)]
           [(!=) (not (eq? x y))]
           [else (br:trap 'invalid-op (format "unsupported bool simd cmp ~a" op))])]
        [f?
         (br:f64-cmp op x y)]
        [else
         (case op
           [(=)  (= x y)]
           [(!=) (not (= x y))]
           [(<)  (< x y)]
           [(<=) (<= x y)]
           [(>)  (> x y)]
           [(>=) (>= x y)]
           [else (br:trap 'invalid-op (format "unsupported int simd cmp ~a" op))])])))
  (br:simd 'bool n (vector->immutable-vector out)))

(define (br:simd-select mask a b)
  (define sm (ensure-simd mask 'simd-select))
  (define sa (ensure-simd a 'simd-select))
  (define sb (ensure-simd b 'simd-select))
  (define n (br:simd-lanes sa))
  (define vm (br:simd-values sm))
  (define va (br:simd-values sa))
  (define vb (br:simd-values sb))
  (define out
    (for/vector #:length n ([i (in-range n)])
      (if (vector-ref vm i) (vector-ref va i) (vector-ref vb i))))
  (br:simd (br:simd-elem sa) n (vector->immutable-vector out)))

(define (br:simd-movemask mask)
  (define sm (ensure-simd mask 'simd-movemask))
  (define vm (br:simd-values sm))
  (for/fold ([acc 0]) ([i (in-range (br:simd-lanes sm))])
    (if (vector-ref vm i)
        (bitwise-ior acc (arithmetic-shift 1 i))
        acc)))

(define (br:simd-any mask)
  (define sm (ensure-simd mask 'simd-any))
  (define vm (br:simd-values sm))
  (for/or ([i (in-range (br:simd-lanes sm))])
    (vector-ref vm i)))

(define (br:simd-all mask)
  (define sm (ensure-simd mask 'simd-all))
  (define vm (br:simd-values sm))
  (for/and ([i (in-range (br:simd-lanes sm))])
    (vector-ref vm i)))

(define (br:simd-mask-count mask)
  (define sm (ensure-simd mask 'simd-mask-count))
  (define vm (br:simd-values sm))
  (for/sum ([i (in-range (br:simd-lanes sm))])
    (if (vector-ref vm i) 1 0)))

(define (br:simd-reduce-add v)
  (define sv (ensure-simd v 'simd-reduce-add))
  (define elem (br:simd-elem sv))
  (define-values (w s? _f? _b?) (simd-elem-meta elem))
  (define vs (br:simd-values sv))
  (define total (for/sum ([i (in-range (br:simd-lanes sv))]) (vector-ref vs i)))
  (br:wrap-int total w s?))

;; ============================================================================
;; 6. Heap Box, Arenas, Shared + Epochs, Atomics, Unsafe Pointers
;; ============================================================================

;; --- Box ---

(struct br:box (val freed? drop-inner) #:mutable #:transparent)

(define (br:box-new val [drop-inner br:drop!])
  (br:box (br:copy-if-plain (br:read-val val)) #f drop-inner))

(define (br:box-deref b [mut? #f])
  (define bx (br:read-val b))
  (unless (br:box? bx)
    (br:trap 'type-mismatch (format "box-deref expected Box, got ~v" bx)))
  (when (br:box-freed? bx)
    (br:trap 'use-after-free "deref of freed Box"))
  (if mut?
      (br:mut (lambda ()
                (when (br:box-freed? bx)
                  (br:trap 'use-after-free "read of freed Box"))
                (br:box-val bx))
              (lambda (v)
                (when (br:box-freed? bx)
                  (br:trap 'use-after-free "write to freed Box"))
                (set-br:box-val! bx (br:copy-if-plain (br:read-val v)))))
      (br:box-val bx)))

(define (br:box-unbox b)
  (define bx (br:read-val b))
  (unless (br:box? bx)
    (br:trap 'type-mismatch (format "box-unbox expected Box, got ~v" bx)))
  (when (br:box-freed? bx)
    (br:trap 'use-after-free "unbox of freed Box"))
  (define v (br:box-val bx))
  (set-br:box-freed?! bx #t)
  (set-br:box-val! bx #f)
  v)

;; --- MaybeUninit ---

(struct br:maybe-uninit (init? val) #:mutable #:transparent)

(define (br:maybe-uninit-uninit)
  (br:maybe-uninit #f #f))

(define (br:maybe-uninit-new val)
  (br:maybe-uninit #t (br:copy-if-plain (br:read-val val))))

(define (br:ensure-maybe-uninit! slot write-ok?)
  (cond
    [(br:maybe-uninit? slot) slot]
    [(br:mut? slot)
     (define cur ((br:mut-getter slot)))
     (cond
       [(br:maybe-uninit? cur) cur]
       [(and write-ok? (eq? cur #f))
        (define fresh (br:maybe-uninit #f #f))
        ((br:mut-setter slot) fresh)
        fresh]
       [(eq? cur #f)
        (br:trap 'uninit-read "access to uninitialized MaybeUninit slot")]
       [else
        (br:trap 'type-mismatch (format "expected MaybeUninit, got ~v" cur))])]
    [(box? slot)
     (define cur (unbox slot))
     (cond
       [(br:maybe-uninit? cur) cur]
       [(and write-ok? (eq? cur #f))
        (define fresh (br:maybe-uninit #f #f))
        (set-box! slot fresh)
        fresh]
       [(eq? cur #f)
        (br:trap 'uninit-read "access to uninitialized MaybeUninit slot")]
       [else
        (br:trap 'type-mismatch (format "expected MaybeUninit, got ~v" cur))])]
    [(eq? slot #f)
     (br:trap 'uninit-read "access to uninitialized MaybeUninit slot")]
    [else
     (br:trap 'type-mismatch (format "expected MaybeUninit, got ~v" slot))]))

(define (br:maybe-uninit-write! slot val)
  (define mu (br:ensure-maybe-uninit! slot #t))
  (set-br:maybe-uninit-val! mu (br:copy-if-plain (br:read-val val)))
  (set-br:maybe-uninit-init?! mu #t)
  (void))

(define (br:maybe-uninit-deref slot [mut? #f])
  (define mu (br:ensure-maybe-uninit! slot #f))
  (unless (br:maybe-uninit-init? mu)
    (br:trap 'uninit-read "maybe-uninit-deref on uninitialized MaybeUninit"))
  (if mut?
      (br:mut (lambda ()
                (unless (br:maybe-uninit-init? mu)
                  (br:trap 'uninit-read "read of uninitialized MaybeUninit"))
                (br:maybe-uninit-val mu))
              (lambda (v)
                (set-br:maybe-uninit-val! mu (br:copy-if-plain (br:read-val v)))
                (set-br:maybe-uninit-init?! mu #t)))
      (br:maybe-uninit-val mu)))

(define (br:maybe-uninit-take! slot)
  (define mu (br:ensure-maybe-uninit! slot #f))
  (unless (br:maybe-uninit-init? mu)
    (br:trap 'uninit-read "maybe-uninit-take! on uninitialized MaybeUninit"))
  (define v (br:maybe-uninit-val mu))
  (set-br:maybe-uninit-init?! mu #f)
  (set-br:maybe-uninit-val! mu #f)
  v)

(define (br:maybe-uninit-drop-in-place! slot)
  (define mu (br:ensure-maybe-uninit! slot #f))
  (unless (br:maybe-uninit-init? mu)
    (br:trap 'uninit-read "maybe-uninit-drop-in-place! on uninitialized MaybeUninit"))
  (define v (br:maybe-uninit-val mu))
  (set-br:maybe-uninit-init?! mu #f)
  (set-br:maybe-uninit-val! mu #f)
  (when (and (br:value-is-resource? v) (not (br:already-dropped? v)))
    (br:drop! v))
  (void))

;; --- Arenas (with-arena / In) ---

(struct br:arena (region alive? entries) #:mutable #:transparent)
(struct br:in (arena val) #:mutable #:transparent)

(define (br:with-arena region-name body-fn)
  (define a (br:arena region-name #t '()))
  (br:with-cleanup
   (lambda ()
     (set-br:arena-alive?! a #f)
     (set-br:arena-entries! a '()))
   (lambda ()
     (body-fn a))))

(define (br:arena-alloc arena val)
  (define a (br:read-val arena))
  (unless (br:arena? a)
    (br:trap 'type-mismatch (format "arena-alloc expected Arena, got ~v" a)))
  (unless (br:arena-alive? a)
    (br:trap 'use-after-free (format "allocation in dead arena ~a" (br:arena-region a))))
  (define ptr (br:in a (br:copy-if-plain (br:read-val val))))
  (set-br:arena-entries! a (cons ptr (br:arena-entries a)))
  ptr)

(define (br:arena-alloc-slice arena len [init-val 0])
  (define a (br:read-val arena))
  (unless (br:arena? a)
    (br:trap 'type-mismatch (format "arena-alloc-slice expected Arena, got ~v" a)))
  (unless (br:arena-alive? a)
    (br:trap 'use-after-free (format "slice allocation in dead arena ~a" (br:arena-region a))))
  (define n (br:read-val len))
  (when (< n 0)
    (br:trap 'bounds (format "negative arena slice length: ~a" n)))
  (define raw-init (br:read-val init-val))
  (define vec (make-vector n))
  (for ([i (in-range n)])
    (vector-set! vec i (br:copy-if-plain raw-init)))
  (define sl (br:slice vec 0 n a))
  (set-br:arena-entries! a (cons sl (br:arena-entries a)))
  sl)

(define (br:in-deref ptr [mut? #f])
  (define p (br:read-val ptr))
  (cond
    [(and (br:slice? p) (br:slice-arena p))
     (define a (br:slice-arena p))
     (unless (br:arena-alive? a)
       (br:trap 'use-after-free (format "deref of (In ~a ...) after arena exited" (br:arena-region a))))
     p]
    [(br:in? p)
     (define a (br:in-arena p))
     (unless (br:arena-alive? a)
       (br:trap 'use-after-free (format "deref of (In ~a ...) after arena exited" (br:arena-region a))))
     (if mut?
         (br:mut (lambda ()
                   (unless (br:arena-alive? a)
                     (br:trap 'use-after-free (format "read of (In ~a ...) after arena exited" (br:arena-region a))))
                   (br:in-val p))
                 (lambda (v)
                   (unless (br:arena-alive? a)
                     (br:trap 'use-after-free (format "write to (In ~a ...) after arena exited" (br:arena-region a))))
                   (set-br:in-val! p (br:copy-if-plain (br:read-val v)))))
         (br:in-val p))]
    [else
     (br:trap 'type-mismatch (format "in-deref expected (In a t), got ~v" p))]))

;; --- Shared + Epochs ---

(struct br:shared (val refcount drop-inner) #:mutable #:transparent)

(define (br:share val [drop-inner br:drop!])
  (br:shared (br:copy-if-plain (br:read-val val)) 1 drop-inner))

(define (br:shared-clone s)
  (define sh (br:read-val s))
  (unless (br:shared? sh)
    (br:trap 'type-mismatch (format "shared-clone expected Shared, got ~v" sh)))
  (when (<= (br:shared-refcount sh) 0)
    (br:trap 'use-after-free "shared-clone of freed Shared"))
  (set-br:shared-refcount! sh (+ (br:shared-refcount sh) 1))
  sh)

(define (br:shared-ref-count s)
  (define sh (br:read-val s))
  (unless (br:shared? sh)
    (br:trap 'type-mismatch (format "shared-ref-count expected Shared, got ~v" sh)))
  (br:shared-refcount sh))

(define (br:shared-deref s)
  (define sh (br:read-val s))
  (unless (br:shared? sh)
    (br:trap 'type-mismatch (format "shared-deref expected Shared, got ~v" sh)))
  (when (<= (br:shared-refcount sh) 0)
    (br:trap 'use-after-free "deref of freed Shared"))
  (br:shared-val sh))

(define (br:retain s)
  (br:shared-clone s))

(define current-epoch-depth (make-parameter 0))
;; Mutable retired queue box per coordinator context (parameterizable per sim/thread!)
(define current-epoch-retired-box (make-parameter (box '())))

(define (br:drain-epoch-retired!)
  (define qbox (current-epoch-retired-box))
  (let loop ()
    (define items (unbox qbox))
    (unless (null? items)
      (set-box! qbox '())
      (for ([item (in-list (reverse items))])
        (br:drop! item))
      (loop))))

(define (br:with-epoch body-fn)
  (define prev-depth (current-epoch-depth))
  (define new-depth (+ prev-depth 1))
  (br:with-cleanup
   (lambda ()
     (when (= prev-depth 0)
       (br:drain-epoch-retired!)))
   (lambda ()
     (parameterize ([current-epoch-depth new-depth])
       (body-fn)))))

(define (br:epoch-load atomic-ptr)
  (when (<= (current-epoch-depth) 0)
    (br:trap 'epoch-required "epoch-load called outside with-epoch"))
  (br:atomic-ptr-load atomic-ptr))

(define (br:epoch-retire sh)
  (define s (br:read-val sh))
  (cond
    [(> (current-epoch-depth) 0)
     ;; Defer actual drop until epoch depth reaches 0 so readers remain safe.
     (define qbox (current-epoch-retired-box))
     (set-box! qbox (cons s (unbox qbox)))
     (void)]
    [else
     (br:drop! s)
     (void)]))

;; --- Atomics ---

(struct br:atomic-u64 (val) #:mutable #:transparent)
(struct br:atomic-ptr (val) #:mutable #:transparent)

(define (br:atomic-u64-new init)
  (br:atomic-u64 (br:wrap-int init 64 #f)))

(define (br:atomic-load a)
  (define obj (br:read-val a))
  (cond
    [(br:atomic-u64? obj) (br:atomic-u64-val obj)]
    [(br:atomic-ptr? obj) (br:atomic-ptr-val obj)]
    [else (br:trap 'type-mismatch (format "atomic-load expected AtomicU64/AtomicPtr, got ~v" obj))]))

(define (br:atomic-store! a val)
  (define obj (br:read-val a))
  (cond
    [(br:atomic-u64? obj)
     (set-br:atomic-u64-val! obj (br:wrap-int val 64 #f))
     (void)]
    [(br:atomic-ptr? obj)
     (set-br:atomic-ptr-val! obj (br:read-val val))
     (void)]
    [else (br:trap 'type-mismatch (format "atomic-store! expected AtomicU64/AtomicPtr, got ~v" obj))]))

(define (br:atomic-fetch-add! a delta)
  (define obj (br:read-val a))
  (unless (br:atomic-u64? obj)
    (br:trap 'type-mismatch (format "atomic-fetch-add! expected AtomicU64, got ~v" obj)))
  (define old (br:atomic-u64-val obj))
  (set-br:atomic-u64-val! obj (br:int-add old delta 64 #f))
  old)

(define (br:atomic-fetch-sub! a delta)
  (define obj (br:read-val a))
  (unless (br:atomic-u64? obj)
    (br:trap 'type-mismatch (format "atomic-fetch-sub! expected AtomicU64, got ~v" obj)))
  (define old (br:atomic-u64-val obj))
  (set-br:atomic-u64-val! obj (br:int-sub old delta 64 #f))
  old)

(define (br:atomic-fetch-or! a mask)
  (define obj (br:read-val a))
  (unless (br:atomic-u64? obj)
    (br:trap 'type-mismatch (format "atomic-fetch-or! expected AtomicU64, got ~v" obj)))
  (define old (br:atomic-u64-val obj))
  (set-br:atomic-u64-val! obj (br:wrap-int (bitwise-ior old (br:wrap-int mask 64 #f)) 64 #f))
  old)

(define (br:atomic-fetch-and! a mask)
  (define obj (br:read-val a))
  (unless (br:atomic-u64? obj)
    (br:trap 'type-mismatch (format "atomic-fetch-and! expected AtomicU64, got ~v" obj)))
  (define old (br:atomic-u64-val obj))
  (set-br:atomic-u64-val! obj (br:wrap-int (bitwise-and old (br:wrap-int mask 64 #f)) 64 #f))
  old)

(define (br:atomic-fetch-xor! a mask)
  (define obj (br:read-val a))
  (unless (br:atomic-u64? obj)
    (br:trap 'type-mismatch (format "atomic-fetch-xor! expected AtomicU64, got ~v" obj)))
  (define old (br:atomic-u64-val obj))
  (set-br:atomic-u64-val! obj (br:wrap-int (bitwise-xor old (br:wrap-int mask 64 #f)) 64 #f))
  old)

(define (br:atomic-swap! a val)
  (define obj (br:read-val a))
  (unless (br:atomic-u64? obj)
    (br:trap 'type-mismatch (format "atomic-swap! expected AtomicU64, got ~v" obj)))
  (define old (br:atomic-u64-val obj))
  (set-br:atomic-u64-val! obj (br:wrap-int val 64 #f))
  old)

(define (br:atomic-cas! a expected desired)
  (define obj (br:read-val a))
  (cond
    [(br:atomic-u64? obj)
     (define exp (br:wrap-int expected 64 #f))
     (define des (br:wrap-int desired 64 #f))
     (if (= (br:atomic-u64-val obj) exp)
         (begin (set-br:atomic-u64-val! obj des) #t)
         #f)]
    [(br:atomic-ptr? obj)
     (br:atomic-ptr-cas! obj expected desired)]
    [else (br:trap 'type-mismatch (format "atomic-cas! expected AtomicU64/AtomicPtr, got ~v" obj))]))

(define (br:atomic-ptr-new init)
  (br:atomic-ptr (br:read-val init)))

(define (br:atomic-ptr-load a)
  (define obj (br:read-val a))
  (unless (br:atomic-ptr? obj)
    (br:trap 'type-mismatch (format "atomic-ptr-load expected AtomicPtr, got ~v" obj)))
  (br:atomic-ptr-val obj))

(define (br:atomic-ptr-store! a val)
  (define obj (br:read-val a))
  (unless (br:atomic-ptr? obj)
    (br:trap 'type-mismatch (format "atomic-ptr-store! expected AtomicPtr, got ~v" obj)))
  (set-br:atomic-ptr-val! obj (br:read-val val))
  (void))

(define (br:atomic-ptr-cas! a expected desired)
  (define obj (br:read-val a))
  (unless (br:atomic-ptr? obj)
    (br:trap 'type-mismatch (format "atomic-ptr-cas! expected AtomicPtr, got ~v" obj)))
  (define cur (br:atomic-ptr-val obj))
  (define exp (br:read-val expected))
  (define des (br:read-val desired))
  (if (or (eq? cur exp) (and (br:ptr? cur) (br:ptr? exp) (equal? cur exp)))
      (begin (set-br:atomic-ptr-val! obj des) #t)
      #f))

(define (br:atomic-ptr-swap! a desired)
  (define obj (br:read-val a))
  (unless (br:atomic-ptr? obj)
    (br:trap 'type-mismatch (format "atomic-ptr-swap! expected AtomicPtr, got ~v" obj)))
  (define old (br:atomic-ptr-val obj))
  (set-br:atomic-ptr-val! obj (br:read-val desired))
  old)

;; --- Simulated Safe Unsafe Pointers ---

;; base   : (or/c #f bytes? vector? br:mut? box? br:struct? br:array? br:slice? any/c)
;; offset : exact-integer?
(struct br:ptr (base offset) #:transparent)

(define (br:null-ptr) (br:ptr #f 0))

(define (br:ptr-null? p)
  (define v (br:read-val p))
  (or (not v)
      (and (br:ptr? v) (not (br:ptr-base v)) (zero? (br:ptr-offset v)))))

(define (br:cfn-null? fp)
  (not (br:read-val fp)))

(define (br:cfn-call fp . args)
  (define f (br:read-val fp))
  (unless f
    (br:trap 'null-fn-ptr "cfn-call: null function pointer call"))
  (unless (procedure? f)
    (br:trap 'type-mismatch (format "cfn-call expected CFn procedure, got ~v" f)))
  (apply f args))

(define (br:ptr-add p n)
  (define v (br:read-val p))
  (define delta (br:read-val n))
  (unless (br:ptr? v)
    (br:trap 'type-mismatch (format "ptr-add expected Ptr, got ~v" v)))
  (when (and (not (br:ptr-base v)) (not (= delta 0)))
    (br:trap 'null-deref "pointer arithmetic on null pointer"))
  (br:ptr (br:ptr-base v) (+ (br:ptr-offset v) delta)))

(define (br:ptr-read p)
  (define v (br:read-val p))
  (unless (br:ptr? v)
    (br:trap 'type-mismatch (format "ptr-read expected Ptr, got ~v" v)))
  (define base (br:ptr-base v))
  (define off (br:ptr-offset v))
  (unless base
    (br:trap 'null-deref "ptr-read on null pointer"))
  (cond
    [(bytes? base)
     (when (or (< off 0) (>= off (bytes-length base)))
       (br:trap 'bounds (format "ptr-read offset ~a out of bounds [0, ~a)" off (bytes-length base))))
     (bytes-ref base off)]
    [(vector? base)
     (when (or (< off 0) (>= off (vector-length base)))
       (br:trap 'bounds (format "ptr-read offset ~a out of bounds [0, ~a)" off (vector-length base))))
     (vector-ref base off)]
    [(br:mut? base)
     (unless (= off 0)
       (br:trap 'bounds (format "ptr-read non-zero offset ~a on single object" off)))
     ((br:mut-getter base))]
    [(box? base)
     (unless (= off 0)
       (br:trap 'bounds (format "ptr-read non-zero offset ~a on single object" off)))
     (unbox base)]
    [else
     (unless (= off 0)
       (br:trap 'bounds (format "ptr-read non-zero offset ~a on single object" off)))
     base]))

(define (br:ptr-write! p val)
  (define v (br:read-val p))
  (unless (br:ptr? v)
    (br:trap 'type-mismatch (format "ptr-write! expected Ptr, got ~v" v)))
  (define base (br:ptr-base v))
  (define off (br:ptr-offset v))
  (unless base
    (br:trap 'null-deref "ptr-write! on null pointer"))
  (define raw (br:read-val val))
  (cond
    [(bytes? base)
     (when (or (< off 0) (>= off (bytes-length base)))
       (br:trap 'bounds (format "ptr-write! offset ~a out of bounds [0, ~a)" off (bytes-length base))))
     (bytes-set! base off (br:wrap-int raw 8 #f))]
    [(vector? base)
     (when (or (< off 0) (>= off (vector-length base)))
       (br:trap 'bounds (format "ptr-write! offset ~a out of bounds [0, ~a)" off (vector-length base))))
     (vector-set! base off (br:copy-if-plain raw))]
    [(br:mut? base)
     (unless (= off 0)
       (br:trap 'bounds (format "ptr-write! non-zero offset ~a on single object" off)))
     ((br:mut-setter base) (br:copy-if-plain raw))]
    [(box? base)
     (unless (= off 0)
       (br:trap 'bounds (format "ptr-write! non-zero offset ~a on single object" off)))
     (set-box! base (br:copy-if-plain raw))]
    [else
     (unless (= off 0)
       (br:trap 'bounds (format "ptr-write! non-zero offset ~a on single object" off)))
     (br:overwrite-in-place! base raw)])
  (void))

(define (br:ptr-cast p [_target-ty #f])
  (br:read-val p))

;; Model addresses are synthetic. Never expose or dereference host addresses.
;; Keep borrowed bases weak. An explicitly allocated block remains reachable
;; by its integer address until ptr-free!, just as it does in native code.
(define exposed-bases (make-weak-hasheq))
(define allocated-bases (make-weak-hasheq))
(define exposed-blocks (make-hasheqv))
(define next-block #x40000000)

(define (br:ptr-to-int p [stride 1])
  (define v (br:read-val p))
  (unless (br:ptr? v)
    (br:trap 'type-mismatch (format "ptr-to-int expected Ptr, got ~v" v)))
  (define base (br:ptr-base v))
  (cond
    [(not base) (br:ptr-offset v)]
    [else
     (define block
       (hash-ref! exposed-bases base
                  (lambda ()
                    (set! next-block (add1 next-block))
                    (when (hash-ref allocated-bases base #f)
                      (hash-set! exposed-blocks next-block base))
                    next-block)))
     (br:wrap-int (+ (arithmetic-shift block 32) (* (br:ptr-offset v) stride)) 64 #f)]))

(define (br:int-to-ptr n [stride 1])
  (define addr (br:read-val n))
  (define block (arithmetic-shift addr -32))
  (define off (bitwise-and addr #xffffffff))
  (define base
    (or (hash-ref exposed-blocks block #f)
        (for/first ([(b i) (in-hash exposed-bases)] #:when (= i block)) b)))
  ;; Other integers are opaque handles. They survive casts but cannot
  ;; be read from, written to or freed as if they were allocations.
  (if (and base (zero? (modulo off stride)))
      (br:ptr base (quotient off stride))
      (br:ptr #f addr)))

(define (br:ptr-alloc count [init-val #f])
  (define n (br:read-val count))
  (when (< n 0)
    (br:trap 'bounds (format "ptr-alloc negative count: ~a" n)))
  (define base (make-vector (max 1 n) init-val))
  (hash-set! allocated-bases base #t)
  (br:ptr base 0))

(define (br:ptr-try-alloc count stride [init-val #f])
  (define n (br:read-val count))
  (if (and (positive? stride) (<= 0 (* n stride) #x7fffffffffffffff) (fixnum? n))
      (with-handlers ([exn:fail:out-of-memory? (lambda (_) (br:null-ptr))])
        (br:ptr-alloc n init-val))
      (br:null-ptr)))

(define (br:ptr-alloc-uninit count [init-thunk #f])
  (define n (br:read-val count))
  (when (< n 0)
    (br:trap 'bounds (format "ptr-alloc-uninit negative count: ~a" n)))
  (define base
    (if init-thunk
        (build-vector (max 1 n) (lambda (_) (init-thunk)))
        (make-vector (max 1 n) #f)))
  (hash-set! allocated-bases base #t)
  (br:ptr base 0))

(define (br:ptr-copy! dst src count)
  (define d (br:read-val dst))
  (define s (br:read-val src))
  (define n (br:read-val count))
  (unless (br:ptr? d)
    (br:trap 'type-mismatch (format "ptr-copy! expected Ptr destination, got ~v" d)))
  (unless (br:ptr? s)
    (br:trap 'type-mismatch (format "ptr-copy! expected Ptr source, got ~v" s)))
  (when (< n 0)
    (br:trap 'bounds (format "ptr-copy! negative count: ~a" n)))
  (when (> n 0)
    (for ([i (in-range n)])
      (br:ptr-write! (br:ptr-add d i) (br:ptr-read (br:ptr-add s i)))))
  (void))

(define (br:ptr-realloc! p old-count new-count)
  (define v (br:read-val p))
  (define old-n (br:read-val old-count))
  (define new-n (br:read-val new-count))
  (unless (br:ptr? v)
    (br:trap 'type-mismatch (format "ptr-realloc! expected Ptr, got ~v" v)))
  (when (< old-n 0)
    (br:trap 'bounds (format "ptr-realloc! negative old-count: ~a" old-n)))
  (when (< new-n 0)
    (br:trap 'bounds (format "ptr-realloc! negative new-count: ~a" new-n)))
  (cond
    [(br:ptr-null? v)
     (br:ptr-alloc-uninit new-n)]
    [else
     (define base (br:ptr-base v))
     (define off (br:ptr-offset v))
     (unless (= off 0)
       (br:trap 'bounds (format "ptr-realloc! non-zero offset ~a" off)))
     (unless (vector? base)
       (br:trap 'type-mismatch (format "ptr-realloc! expected allocated Ptr base, got ~v" base)))
     (define copy-n (min old-n new-n))
     (when (> copy-n (vector-length base))
       (br:trap 'bounds (format "ptr-realloc! copy count ~a exceeds old allocation length ~a"
                                copy-n (vector-length base))))
     (define new-base (make-vector (max 1 new-n) #f))
     (for ([i (in-range copy-n)])
       (vector-set! new-base i (br:copy-if-plain (vector-ref base i))))
     (define block (hash-ref exposed-bases base #f))
     (when block
       (hash-remove! exposed-bases base)
       (hash-remove! exposed-blocks block))
     (hash-remove! allocated-bases base)
     (hash-set! allocated-bases new-base #t)
     (br:ptr new-base 0)]))

(define (br:ptr-free! p)
  (define v (br:read-val p))
  (unless (br:ptr? v)
    (br:trap 'type-mismatch (format "ptr-free! expected Ptr, got ~v" v)))
  (unless (br:ptr-base v)
    (br:trap 'null-deref "ptr-free! on null pointer"))
  (define base (br:ptr-base v))
  (define block (hash-ref exposed-bases base #f))
  (when block
    (hash-remove! exposed-bases base)
    (hash-remove! exposed-blocks block))
  (hash-remove! allocated-bases base)
  (void))

(define (br:ptr-drop! p)
  (define v (br:read-val p))
  (unless (br:ptr? v)
    (br:trap 'type-mismatch (format "ptr-drop! expected Ptr, got ~v" v)))
  (define base (br:ptr-base v))
  (define off (br:ptr-offset v))
  (unless base
    (br:trap 'null-deref "ptr-drop! on null pointer"))
  (cond
    [(vector? base)
     (when (or (< off 0) (>= off (vector-length base)))
       (br:trap 'bounds (format "ptr-drop! offset ~a out of bounds [0, ~a)" off (vector-length base))))
     (define elem (vector-ref base off))
     (vector-set! base off #f)
     (when (and (br:value-is-resource? elem) (not (br:already-dropped? elem)))
       (br:drop! elem))]
    [(box? base)
     (unless (= off 0)
       (br:trap 'bounds (format "ptr-drop! non-zero offset ~a on single object" off)))
     (define elem (unbox base))
     (set-box! base #f)
     (when (and (br:value-is-resource? elem) (not (br:already-dropped? elem)))
       (br:drop! elem))]
    [else
     (when (and (br:value-is-resource? base) (not (br:already-dropped? base)))
       (br:drop! base))])
  (void))

(define (br:slice-as-ptr s)
  (define sl (br:ensure-slice s))
  (br:ptr (br:slice-backing sl) (br:slice-offset sl)))

(define (br:slice-from-raw-parts p len)
  (define ptr (br:read-val p))
  (define n (br:read-val len))
  (when (< n 0)
    (br:trap 'bounds (format "slice-from-raw-parts negative length: ~a" n)))
  (cond
    [(and (= n 0) (br:ptr-null? ptr))
     (br:slice (vector) 0 0 #f)]
    [(br:ptr-null? ptr)
     (br:trap 'null-deref (format "slice-from-raw-parts on null pointer with len=~a" n))]
    [(br:ptr? ptr)
     (define base (br:ptr-base ptr))
     (define off (br:ptr-offset ptr))
     (cond
       [(bytes? base)
        (when (or (< off 0) (> off (bytes-length base)) (> n (- (bytes-length base) off)))
          (br:trap 'bounds (format "slice-from-raw-parts [~a, ~a) out of bounds for bytes len ~a"
                                   off (+ off n) (bytes-length base))))
        (br:slice base off n #f)]
       [(vector? base)
        (when (or (< off 0) (> off (vector-length base)) (> n (- (vector-length base) off)))
          (br:trap 'bounds (format "slice-from-raw-parts [~a, ~a) out of bounds for vector len ~a"
                                   off (+ off n) (vector-length base))))
        (br:slice base off n #f)]
       [(br:array? base)
        (define vec (br:array-values base))
        (when (or (< off 0) (> off (vector-length vec)) (> n (- (vector-length vec) off)))
          (br:trap 'bounds "slice-from-raw-parts out of bounds for array"))
        (br:slice vec off n #f)]
       [(br:slice? base)
        (br:sub-slice base off n)]
       [(and (= off 0) (= n 1))
        (br:slice (vector base) 0 1 #f)]
       [else
        (br:trap 'type-mismatch (format "slice-from-raw-parts unsupported pointer base: ~v" base))])]
    [(bytes? ptr) (br:bytes->slice ptr 0 n)]
    [(vector? ptr) (br:vector->slice ptr 0 n)]
    [else
     (br:trap 'type-mismatch (format "slice-from-raw-parts expected Ptr, got ~v" ptr))]))

(define (br:ref-as-ptr r)
  (cond
    [(br:slice? r) (br:ptr (br:slice-backing r) (br:slice-offset r))]
    [(bytes? r) (br:ptr r 0)]
    [(vector? r) (br:ptr r 0)]
    [(br:array? r) (br:ptr (br:array-values r) 0)]
    [(br:ptr? r) r]
    [else (br:ptr r 0)]))

(define (br:mut-as-ptr m)
  (br:ref-as-ptr m))

(define (br:mut-from-ref r)
  (cond
    [(or (br:mut? r) (box? r) (br:slice? r) (bytes? r) (vector? r)) r]
    [else
     (br:mut (lambda () r)
             (lambda (v) (br:overwrite-in-place! r v)))]))

;; ============================================================================
;; 7. Effects (Abort, Call with Lexical Rule 4 & 5, Defer / Cleanup)
;; ============================================================================

;; Effect descriptor:
;;   mod-path : (or/c string? #f)
;;   name     : symbol?
;;   kind     : 'abort | 'call | 'resumable
(struct br:effect-tag (mod-path name kind) #:transparent)

(define (effect-tag->key tag)
  (cons (br:effect-tag-mod-path tag) (br:effect-tag-name tag)))

;; Runtime effect tag registry so cross-module handle/perform can discover effect kind.
(define effect-tag-registry (make-hash))

(define (br:make-effect-tag mod-path name kind)
  (define tag (br:effect-tag mod-path name kind))
  (hash-set! effect-tag-registry (cons mod-path name) tag)
  tag)

(define (br:resolve-effect-tag mod-path name [fallback-kind #f])
  (define key (cons mod-path name))
  (cond
    [(hash-ref effect-tag-registry key #f) => values]
    [(and (not mod-path) (eq? name 'Suspend))
     (br:make-effect-tag #f 'Suspend 'resumable)]
    [(and (not mod-path) (eq? name 'SuspendWait))
     (br:make-effect-tag #f 'SuspendWait 'resumable)]
    [mod-path
     (define imported (br:get-imported mod-path name))
     (cond
       [(br:effect-tag? imported)
        (hash-set! effect-tag-registry key imported)
        imported]
       [fallback-kind (br:make-effect-tag mod-path name fallback-kind)]
       [else (br:trap 'invalid-effect (format "imported ~a from ~a is not an effect tag" name mod-path))])]
    [fallback-kind
     (br:make-effect-tag mod-path name fallback-kind)]
    [else
     ;; Check if any registered effect matches by name when mod-path is #f
     (or (for/first ([(k v) (in-hash effect-tag-registry)]
                     #:when (eq? (cdr k) name))
           v)
         (br:trap 'invalid-effect (format "unknown effect tag: ~a" name)))]))

;; Abort / return / break / continue unwind exceptions
(struct br:abort exn:fail (key token args) #:transparent)
(struct br:return exn:fail (val) #:transparent)
(struct br:break exn:fail (token val) #:transparent)
(struct br:continue exn:fail (token args) #:transparent)

(define current-escaping-values (make-parameter '()))

(define (br:escaping-contains? target candidate)
  (cond
    [(eq? target candidate) #t]
    [(br:struct? candidate)
     (for/or ([fv (in-vector (br:struct-values candidate))])
       (br:escaping-contains? target fv))]
    [(br:union? candidate)
     (for/or ([fv (in-vector (br:union-values candidate))])
       (br:escaping-contains? target fv))]
    [(br:array? candidate)
     (for/or ([fv (in-vector (br:array-values candidate))])
       (br:escaping-contains? target fv))]
    [(br:box? candidate)
     (br:escaping-contains? target (br:box-val candidate))]
    [(br:shared? candidate)
     (br:escaping-contains? target (br:shared-val candidate))]
    [else #f]))

(define (br:drop-local! v)
  (define val (br:read-val v))
  (unless (or (br:already-dropped? val)
              (for/or ([esc (in-list (current-escaping-values))])
                (br:escaping-contains? val esc)))
    (br:drop! val)))

(define (br:do-return val)
  (raise (br:return "bedrock return" (current-continuation-marks)
                    (br:copy-if-plain (br:read-val val)))))

(define (br:do-break token val)
  (raise (br:break "bedrock break" (current-continuation-marks)
                   token (br:copy-if-plain (br:read-val val)))))

(define (br:do-continue token args)
  (raise (br:continue "bedrock continue" (current-continuation-marks)
                      token (map (lambda (a) (br:copy-if-plain (br:read-val a))) args))))

(define (br:with-return thunk)
  (with-handlers ([br:return? (lambda (e) (br:return-val e))])
    (thunk)))

(define (br:run-loop init-args body-proc)
  (define tok (box #f))
  (let loop ([args init-args])
    (define next-args #f)
    (define done? #t)
    (define result
      (with-handlers ([br:break?
                       (lambda (e)
                         (if (eq? (br:break-token e) tok)
                             (br:break-val e)
                             (raise e)))]
                      [br:continue?
                       (lambda (e)
                         (if (eq? (br:continue-token e) tok)
                             (begin
                               (set! next-args (br:continue-args e))
                               (set! done? #f)
                               (void))
                             (raise e)))])
        (apply body-proc tok args)))
    (if done? result (loop next-args))))

;; Dynamic maps for lexical handlers:
;;   current-call-handlers  : (hash/c eff-key procedure?)
;;   current-abort-handlers : (hash/c eff-key box?)  ; unique token per active handle frame
(define current-call-handlers (make-parameter (hash)))
(define current-abort-handlers (make-parameter (hash)))

;; Scoped cleanup (defer + drops): runs on BOTH normal exit and abort/exception exit,
;; while NEVER triggering on delimited continuation suspension (Suspend)!
(define (br:with-cleanup cleanup-thunk body-thunk)
  (define cleaned? #f)
  (define (run-cleanup!)
    (unless cleaned?
      (set! cleaned? #t)
      (cleanup-thunk)))
  (with-handlers ([exn:fail? (lambda (e)
                               (define esc
                                 (cond
                                   [(br:return? e) (list (br:return-val e))]
                                   [(br:break? e)  (list (br:break-val e))]
                                   [(br:abort? e)  (br:abort-args e)]
                                   [else '()]))
                               (parameterize ([current-escaping-values
                                               (append esc (current-escaping-values))])
                                 (run-cleanup!))
                               (raise e))])
    (call-with-values
     body-thunk
     (lambda vals
       (run-cleanup!)
       (apply values vals)))))

;; Lexical closure wrapper (Effect Rule 5):
;; Captures the lexical call & abort handler environments where the lambda is written.
(define (br:make-closure proc)
  (define saved-calls (current-call-handlers))
  (define saved-aborts (current-abort-handlers))
  (lambda args
    (parameterize ([current-call-handlers saved-calls]
                   [current-abort-handlers saved-aborts])
      (apply proc args))))

;; Handle expression supporting any mix of #:abort and #:call clauses.
;; clauses : (listof (cons br:effect-tag? procedure?))
;; Enforces Effect Rule 3 (lexical handlers) and Effect Rule 4 (clauses execute
;; with handlers OUTSIDE this handle, even for aborts raised inside call clauses!).
(define (br:handle body-thunk clauses)
  (define outer-calls (current-call-handlers))
  (define outer-aborts (current-abort-handlers))
  ;; Partition clauses by tag kind, creating fresh tokens for abort clauses
  ;; and outer-handler-restoring wrappers for call clauses.
  (define-values (next-calls next-aborts tok->clause)
    (for/fold ([calls outer-calls]
               [aborts outer-aborts]
               [tmap (hasheq)])
              ([c (in-list clauses)])
      (define tag (car c))
      (define proc (cdr c))
      (define key (effect-tag->key tag))
      (case (br:effect-tag-kind tag)
        [(abort)
         (define tok (box key))
         (values calls
                 (hash-set aborts key tok)
                 (hash-set tmap tok proc))]
        [(call)
         (define wrapped
           (lambda args
             ;; Effect Rule 4: restore BOTH call and abort handlers to outer environment!
             (parameterize ([current-call-handlers outer-calls]
                            [current-abort-handlers outer-aborts])
               (apply proc args))))
         (values (hash-set calls key wrapped)
                 aborts
                 tmap)]
        ;; A `Suspend` clause marks a root outside any actor (an export-c, say),
        ;; where a suspension just continues, as in native code. Its body never runs.
        [(resumable) (values calls aborts tmap)]
        [else
         (br:trap 'invalid-effect (format "cannot handle effect ~a of kind ~a"
                                          (br:effect-tag-name tag) (br:effect-tag-kind tag)))])))
  (define handles-suspend?
    (for/or ([c (in-list clauses)]) (eq? (br:effect-tag-kind (car c)) 'resumable)))
  (with-handlers ([br:abort?
                   (lambda (e)
                     (define tok (br:abort-token e))
                     (define clause-proc (and tok (hash-ref tok->clause tok #f)))
                     (cond
                       [clause-proc
                        ;; Already outside the parameterize, so outer handlers are active (Rule 4)!
                        (apply clause-proc (br:abort-args e))]
                       [(and (not tok)
                             ;; Fallback for un-tokenized abort matching by key if performed outside any token
                             (for/first ([(t p) (in-hash tok->clause)]
                                         #:when (equal? (unbox t) (br:abort-key e)))
                               p))
                        => (lambda (p) (apply p (br:abort-args e)))]
                       [else (raise e)]))])
    (parameterize ([current-call-handlers next-calls]
                   [current-abort-handlers next-aborts]
                   [current-suspend-root? (or handles-suspend? (current-suspend-root?))])
      (body-thunk))))

(define (br:perform-abort key . args)
  (define tok (hash-ref (current-abort-handlers) key #f))
  (raise (br:abort (format "unhandled bedrock abort effect: ~a" (cdr key))
                   (current-continuation-marks)
                   key
                   tok
                   args)))

(define (br:perform-call key . args)
  (define h (hash-ref (current-call-handlers) key #f))
  (unless h
    (br:trap 'unhandled-effect (format "unhandled bedrock call effect: ~a" (cdr key))))
  (apply h args))

(define fiber-prompt-tag (make-continuation-prompt-tag 'bedrock-fiber))
(define current-in-fiber? (make-parameter #f))
(define current-suspend-wait-hook (make-parameter #f))

(define (br:perform-suspend [reason 'yield])
  (sim-suspend! reason))

(define (br:perform-suspend-wait token)
  (when (> (current-epoch-depth) 0)
    (br:trap 'suspend-in-epoch "cannot perform SuspendWait inside with-epoch"))
  (cond
    [(current-in-fiber?)
     (call-with-composable-continuation
      (lambda (k)
        (abort-current-continuation fiber-prompt-tag 'wait token k))
      fiber-prompt-tag)]
    [(current-suspend-wait-hook)
     => (lambda (hook) (hook token))]
    [else 0]))

;; Run a list of thunks cooperatively using Racket delimited continuations.
;; `poll-fn` takes `(pending-tokens)` and returns `(listof (cons token resume-val))`
;; for any tokens ready to wake; runs until every fiber finishes and returns their results.
(define (br:run-fibers thunks poll-fn)
  (define n (length thunks))
  (define results (make-vector n (void)))
  (define ready
    (for/list ([th (in-list thunks)] [i (in-naturals)])
      (list i #f (lambda () (vector-set! results i (th)))))) ; (id resume-val thunk-or-k)
  (define waiting (make-hash)) ; token -> (listof (cons id k))
  (define (step-one! item)
    (match-define (list id rval proc) item)
    (call-with-continuation-prompt
     (lambda ()
       (parameterize ([current-in-fiber? #t]
                      [current-suspend-root? #t])
         (if rval (proc (car rval)) (proc))))
     fiber-prompt-tag
     (lambda (kind token k)
       (case kind
         [(wait)
          (hash-set! waiting token (append (hash-ref waiting token '()) (list (cons id k))))]
         [else
          (set! ready (append ready (list (list id (list (void)) k))))]))))
  (let loop ()
    (cond
      [(pair? ready)
       (define cur (car ready))
       (set! ready (cdr ready))
       (step-one! cur)
       (loop)]
      [(not (hash-empty? waiting))
       (define woken (poll-fn (hash-keys waiting)))
       (when (null? woken)
         (br:trap 'fiber-deadlock "fiber scheduler deadlocked with pending wait tokens"))
       (for ([pair (in-list woken)])
         (define tok (car pair))
         (define rval (cdr pair))
         (define ws (hash-ref waiting tok '()))
         (hash-remove! waiting tok)
         (for ([w (in-list ws)])
           (set! ready (append ready (list (list (car w) (list rval) (cdr w)))))))
       (loop)]
      [else (vector->list results)])))

(define (br:perform-effect mod-path name fallback-kind . args)
  (define tag (br:resolve-effect-tag mod-path name fallback-kind))
  (define key (effect-tag->key tag))
  (case (br:effect-tag-kind tag)
    [(abort) (apply br:perform-abort key args)]
    [(call) (apply br:perform-call key args)]
    [(resumable)
     (if (eq? name 'SuspendWait)
         (br:perform-suspend-wait (car args))
         (br:perform-suspend))]
    [else (br:trap 'invalid-effect (format "unknown effect kind for ~a" name))]))

;; ============================================================================
;; 8. Cross-Module & C-Import Dispatch
;; ============================================================================

;; Cache mapping (cons mod-path sym) -> imported runtime value
(define imported-bindings-cache (make-hash))

;; Allow tests to register virtual/in-memory module bindings without touching disk.
(define (br:register-module-binding! mod-path sym val)
  (hash-set! imported-bindings-cache (cons mod-path sym) val))

(define (mod-path->require-spec mp)
  (cond
    [(path? mp) mp]
    [(and (string? mp)
          (or (absolute-path? mp)
              (regexp-match? #rx"\\.rkt$" mp)))
     (string->path mp)]
    [(string? mp) (string->symbol mp)]
    [else mp]))

(define (br:get-imported mod-path sym)
  (define key (cons mod-path sym))
  (hash-ref! imported-bindings-cache
             key
             (lambda ()
               (dynamic-require (mod-path->require-spec mod-path) sym))))

(define (br:call-imported mod-path sym . args)
  (define proc (br:get-imported mod-path sym))
  (apply proc args))

;; Mockable C imports parameter: hash mapping c-name (symbol) -> procedure
(define current-c-import-impls (make-parameter (hasheq)))

(define (with-c-imports impl-hash thunk)
  (define merged
    (for/fold ([h (current-c-import-impls)])
              ([(k v) (in-hash impl-hash)])
      (hash-set h k v)))
  (parameterize ([current-c-import-impls merged])
    (thunk)))

;; Built-in Racket reference model implementations for Bedrock runtime sync symbols
;; (`bedrock/std/sync`: `Mutex<T>` & `Condvar`), supporting real Racket threads.
(define sync-table-sem (make-semaphore 1))
(define sync-next-id 1)
(define sync-mutexes (make-hasheqv)) ;; id -> semaphore(1)
(define sync-rmutexes (make-hasheqv)) ;; id -> model-rmutex
(define sync-rwlocks (make-hasheqv))  ;; id -> model-rwlock
(define sync-conds   (make-hasheqv)) ;; id -> (box (listof semaphore))

(struct model-rmutex (sem owner depth) #:mutable)
(struct model-rwlock (readers writer-active? reader-waiters writer-waiters) #:mutable)

(define (model-rmutex-new)
  (call-with-semaphore sync-table-sem
    (lambda ()
      (define id (sync-alloc-id!))
      (hash-set! sync-rmutexes id (model-rmutex (make-semaphore 1) #f 0))
      id)))

(define (model-rmutex-free h)
  (call-with-semaphore sync-table-sem
    (lambda () (hash-remove! sync-rmutexes h)))
  (void))

(define (model-rmutex-lock h)
  (define me (current-thread))
  (define st (call-with-semaphore sync-table-sem (lambda () (hash-ref sync-rmutexes h #f))))
  (when st
    (define acquired?
      (call-with-semaphore sync-table-sem
        (lambda ()
          (cond
            [(eq? (model-rmutex-owner st) me)
             (set-model-rmutex-depth! st (add1 (model-rmutex-depth st)))
             #t]
            [else #f]))))
    (unless acquired?
      (semaphore-wait (model-rmutex-sem st))
      (call-with-semaphore sync-table-sem
        (lambda ()
          (set-model-rmutex-owner! st me)
          (set-model-rmutex-depth! st 1)))))
  (void))

(define (model-rmutex-trylock h)
  (define me (current-thread))
  (define st (call-with-semaphore sync-table-sem (lambda () (hash-ref sync-rmutexes h #f))))
  (cond
    [(not st) 0]
    [(call-with-semaphore sync-table-sem
       (lambda ()
         (cond
           [(eq? (model-rmutex-owner st) me)
            (set-model-rmutex-depth! st (add1 (model-rmutex-depth st)))
            #t]
           [(semaphore-try-wait? (model-rmutex-sem st))
            (set-model-rmutex-owner! st me)
            (set-model-rmutex-depth! st 1)
            #t]
           [else #f])))
     1]
    [else 0]))

(define (model-rmutex-unlock h)
  (define post-sem
    (call-with-semaphore sync-table-sem
      (lambda ()
        (define st (hash-ref sync-rmutexes h #f))
        (cond
          [(and st (> (model-rmutex-depth st) 1))
           (set-model-rmutex-depth! st (sub1 (model-rmutex-depth st)))
           #f]
          [(and st (= (model-rmutex-depth st) 1))
           (set-model-rmutex-depth! st 0)
           (set-model-rmutex-owner! st #f)
           (model-rmutex-sem st)]
          [else #f]))))
  (when post-sem (semaphore-post post-sem))
  (void))

(define (model-rwlock-new)
  (call-with-semaphore sync-table-sem
    (lambda ()
      (define id (sync-alloc-id!))
      (hash-set! sync-rwlocks id (model-rwlock 0 #f '() '()))
      id)))

(define (model-rwlock-free h)
  (call-with-semaphore sync-table-sem
    (lambda () (hash-remove! sync-rwlocks h)))
  (void))

(define (model-rwlock-rdlock h)
  (define wait-sem
    (call-with-semaphore sync-table-sem
      (lambda ()
        (define rw (hash-ref sync-rwlocks h #f))
        (cond
          [(not rw) #f]
          [(and (not (model-rwlock-writer-active? rw))
                (null? (model-rwlock-writer-waiters rw)))
           (set-model-rwlock-readers! rw (add1 (model-rwlock-readers rw)))
           #f]
          [else
           (define s (make-semaphore 0))
           (set-model-rwlock-reader-waiters! rw (append (model-rwlock-reader-waiters rw) (list s)))
           s]))))
  (when wait-sem (semaphore-wait wait-sem))
  (void))

(define (model-rwlock-tryrdlock h)
  (call-with-semaphore sync-table-sem
    (lambda ()
      (define rw (hash-ref sync-rwlocks h #f))
      (if (and rw (not (model-rwlock-writer-active? rw))
               (null? (model-rwlock-writer-waiters rw)))
          (begin
            (set-model-rwlock-readers! rw (add1 (model-rwlock-readers rw)))
            1)
          0))))

(define (model-rwlock-wrlock h)
  (define wait-sem
    (call-with-semaphore sync-table-sem
      (lambda ()
        (define rw (hash-ref sync-rwlocks h #f))
        (cond
          [(not rw) #f]
          [(and (= (model-rwlock-readers rw) 0) (not (model-rwlock-writer-active? rw)))
           (set-model-rwlock-writer-active?! rw #t)
           #f]
          [else
           (define s (make-semaphore 0))
           (set-model-rwlock-writer-waiters! rw (append (model-rwlock-writer-waiters rw) (list s)))
           s]))))
  (when wait-sem (semaphore-wait wait-sem))
  (void))

(define (model-rwlock-trywrlock h)
  (call-with-semaphore sync-table-sem
    (lambda ()
      (define rw (hash-ref sync-rwlocks h #f))
      (if (and rw (= (model-rwlock-readers rw) 0) (not (model-rwlock-writer-active? rw)))
          (begin
            (set-model-rwlock-writer-active?! rw #t)
            1)
          0))))

(define (model-rwlock-unlock h)
  (define to-wake
    (call-with-semaphore sync-table-sem
      (lambda ()
        (define rw (hash-ref sync-rwlocks h #f))
        (cond
          [(not rw) '()]
          [(model-rwlock-writer-active? rw)
           (set-model-rwlock-writer-active?! rw #f)
           (cond
             [(pair? (model-rwlock-writer-waiters rw))
              (define w (car (model-rwlock-writer-waiters rw)))
              (set-model-rwlock-writer-waiters! rw (cdr (model-rwlock-writer-waiters rw)))
              (set-model-rwlock-writer-active?! rw #t)
              (list w)]
             [(pair? (model-rwlock-reader-waiters rw))
              (define rs (model-rwlock-reader-waiters rw))
              (set-model-rwlock-reader-waiters! rw '())
              (set-model-rwlock-readers! rw (length rs))
              rs]
             [else '()])]
          [(> (model-rwlock-readers rw) 0)
           (set-model-rwlock-readers! rw (sub1 (model-rwlock-readers rw)))
           (if (and (= (model-rwlock-readers rw) 0)
                    (pair? (model-rwlock-writer-waiters rw)))
               (let ([w (car (model-rwlock-writer-waiters rw))])
                 (set-model-rwlock-writer-waiters! rw (cdr (model-rwlock-writer-waiters rw)))
                 (set-model-rwlock-writer-active?! rw #t)
                 (list w))
               '())]
          [else '()]))))
  (for ([s (in-list to-wake)]) (semaphore-post s))
  (void))

(define (model-sync-trap code)
  (br:trap 'sync-trap (format "bedrock_sync_trap(code=~a): reentrant mutable borrow conflict" code)))

;; Cooperative stackful fiber reference model via Racket delimited continuations.
(define model-fiber-prompt-tag (make-continuation-prompt-tag 'bedrock-model-fiber))
(define current-model-fiber (make-parameter #f))
(define model-fiber-tls-save-fn #f)
(define model-fiber-tls-restore-fn #f)

(struct model-fiber (fn arg cont done? wait-token tls-slots) #:mutable)

(define (model-fiber-set-tls-hooks save-fn restore-fn)
  (set! model-fiber-tls-save-fn (br:read-val save-fn))
  (set! model-fiber-tls-restore-fn (br:read-val restore-fn))
  (void))

(define (model-fiber-create fn arg _stack-bytes)
  (br:ptr (model-fiber (br:read-val fn) (br:read-val arg) #f #f 0 (vector 0 0 0 0)) 0))

(define (model-fiber-reset fp fn arg)
  (define p (br:read-val fp))
  (when (and (br:ptr? p) (model-fiber? (br:ptr-base p)))
    (define mf (br:ptr-base p))
    (set-model-fiber-fn! mf (br:read-val fn))
    (set-model-fiber-arg! mf (br:read-val arg))
    (set-model-fiber-cont! mf #f)
    (set-model-fiber-done?! mf #f)
    (set-model-fiber-wait-token! mf 0)
    (set-model-fiber-tls-slots! mf (vector 0 0 0 0)))
  (void))

(define (model-fiber-destroy fp)
  (define p (br:read-val fp))
  (when (and (br:ptr? p) (model-fiber? (br:ptr-base p)))
    (define mf (br:ptr-base p))
    (set-model-fiber-cont! mf #f)
    (set-model-fiber-done?! mf #t))
  (void))

(define (model-fiber-in-fiber)
  (if (current-model-fiber) 1 0))

(define (model-fiber-resume fp resume-val out-wait-tok-ptr)
  (define p (br:read-val fp))
  (define rval (br:read-val resume-val))
  (cond
    [(not (and (br:ptr? p) (model-fiber? (br:ptr-base p))))
     (unless (br:ptr-null? out-wait-tok-ptr) (br:ptr-write! out-wait-tok-ptr 0))
     0]
    [(model-fiber-done? (br:ptr-base p))
     (unless (br:ptr-null? out-wait-tok-ptr) (br:ptr-write! out-wait-tok-ptr 0))
     0]
    [else
     (define mf (br:ptr-base p))
     (define saved-caller-tls (vector 0 0 0 0))
     (define save-fn model-fiber-tls-save-fn)
     (define restore-fn model-fiber-tls-restore-fn)
     (when (procedure? save-fn) (save-fn (br:ptr saved-caller-tls 0)))
     (when (procedure? restore-fn) (restore-fn (br:ptr (model-fiber-tls-slots mf) 0)))
     (set-model-fiber-wait-token! mf 0)
     (define status
       (call-with-continuation-prompt
        (lambda ()
          (parameterize ([current-model-fiber mf])
            (define k (model-fiber-cont mf))
            (if k
                (begin
                  (set-model-fiber-cont! mf #f)
                  (k rval))
                (let ([fn (model-fiber-fn mf)])
                  (when (procedure? fn)
                    (fn (model-fiber-arg mf)))))
            (set-model-fiber-done?! mf #t)
            'done))
        model-fiber-prompt-tag
        (lambda (park-pair)
          (set-model-fiber-cont! mf (car park-pair))
          (set-model-fiber-wait-token! mf (cdr park-pair))
          'parked)))
     (when (procedure? save-fn) (save-fn (br:ptr (model-fiber-tls-slots mf) 0)))
     (when (procedure? restore-fn) (restore-fn (br:ptr saved-caller-tls 0)))
     (unless (br:ptr-null? out-wait-tok-ptr)
       (br:ptr-write! out-wait-tok-ptr (model-fiber-wait-token mf)))
     (if (eq? status 'parked) 1 0)]))

(define (model-fiber-park wait-token)
  (define tok (br:read-val wait-token))
  (if (current-model-fiber)
      (call-with-composable-continuation
       (lambda (k)
         (abort-current-continuation model-fiber-prompt-tag (cons k tok)))
       model-fiber-prompt-tag)
      0))

(define (sync-alloc-id!)
  (define id sync-next-id)
  (set! sync-next-id (add1 id))
  id)

(define (model-mutex-new)
  (call-with-semaphore sync-table-sem
    (lambda ()
      (define id (sync-alloc-id!))
      (hash-set! sync-mutexes id (make-semaphore 1))
      id)))

(define (model-mutex-free h)
  (call-with-semaphore sync-table-sem
    (lambda () (hash-remove! sync-mutexes h)))
  (void))

(define (model-mutex-lock h)
  (define sem (call-with-semaphore sync-table-sem (lambda () (hash-ref sync-mutexes h #f))))
  (when sem (semaphore-wait sem))
  (void))

(define (model-mutex-trylock h)
  (define sem (call-with-semaphore sync-table-sem (lambda () (hash-ref sync-mutexes h #f))))
  (if (and sem (semaphore-try-wait? sem)) 1 0))

(define (model-mutex-unlock h)
  (define sem (call-with-semaphore sync-table-sem (lambda () (hash-ref sync-mutexes h #f))))
  (when sem (semaphore-post sem))
  (void))

(define (model-cond-new)
  (call-with-semaphore sync-table-sem
    (lambda ()
      (define id (sync-alloc-id!))
      (hash-set! sync-conds id (box '()))
      id)))

(define (model-cond-free h)
  (call-with-semaphore sync-table-sem
    (lambda () (hash-remove! sync-conds h)))
  (void))

(define (model-cond-wait-common cv-h mu-h timeout-sec)
  (define waiter (make-semaphore 0))
  (define mu-sem
    (call-with-semaphore sync-table-sem
      (lambda ()
        (define qb (hash-ref sync-conds cv-h #f))
        (when qb (set-box! qb (append (unbox qb) (list waiter))))
        (hash-ref sync-mutexes mu-h #f))))
  (when mu-sem (semaphore-post mu-sem))
  (define woken?
    (if timeout-sec
        (and (sync/timeout timeout-sec waiter) #t)
        (begin (semaphore-wait waiter) #t)))
  (unless woken?
    (call-with-semaphore sync-table-sem
      (lambda ()
        (define qb (hash-ref sync-conds cv-h #f))
        (when qb (set-box! qb (remq waiter (unbox qb)))))))
  (when mu-sem (semaphore-wait mu-sem))
  woken?)

(define (model-cond-wait cv-h mu-h _barrier)
  (model-cond-wait-common cv-h mu-h #f)
  (void))

(define (model-cond-timedwait-ns cv-h mu-h timeout-ns _barrier)
  (if (model-cond-wait-common cv-h mu-h (/ timeout-ns 1e9)) 1 0))

(define (model-cond-signal cv-h)
  (define w
    (call-with-semaphore sync-table-sem
      (lambda ()
        (define qb (hash-ref sync-conds cv-h #f))
        (cond
          [(and qb (pair? (unbox qb)))
           (define first-w (car (unbox qb)))
           (set-box! qb (cdr (unbox qb)))
           first-w]
          [else #f]))))
  (when w (semaphore-post w))
  (void))

(define (model-cond-broadcast cv-h)
  (define ws
    (call-with-semaphore sync-table-sem
      (lambda ()
        (define qb (hash-ref sync-conds cv-h #f))
        (cond
          [qb
           (define all (unbox qb))
           (set-box! qb '())
           all]
          [else '()]))))
  (for ([w (in-list ws)]) (semaphore-post w))
  (void))

(define builtin-runtime-c-impls
  (hasheq 'bedrock_mutex_new         model-mutex-new
          'bedrock_mutex_free        model-mutex-free
          'bedrock_mutex_lock        model-mutex-lock
          'bedrock_mutex_trylock     model-mutex-trylock
          'bedrock_mutex_unlock      model-mutex-unlock
          'bedrock_cond_new          model-cond-new
          'bedrock_cond_free         model-cond-free
          'bedrock_cond_wait         model-cond-wait
          'bedrock_cond_timedwait_ns model-cond-timedwait-ns
          'bedrock_cond_signal       model-cond-signal
          'bedrock_cond_broadcast    model-cond-broadcast
          'bedrock_rmutex_new        model-rmutex-new
          'bedrock_rmutex_free       model-rmutex-free
          'bedrock_rmutex_lock       model-rmutex-lock
          'bedrock_rmutex_trylock    model-rmutex-trylock
          'bedrock_rmutex_unlock     model-rmutex-unlock
          'bedrock_rwlock_new        model-rwlock-new
          'bedrock_rwlock_free       model-rwlock-free
          'bedrock_rwlock_rdlock     model-rwlock-rdlock
          'bedrock_rwlock_tryrdlock  model-rwlock-tryrdlock
          'bedrock_rwlock_wrlock     model-rwlock-wrlock
          'bedrock_rwlock_trywrlock  model-rwlock-trywrlock
          'bedrock_rwlock_unlock     model-rwlock-unlock
          'bedrock_sync_trap         model-sync-trap
          'bedrock_fiber_create      model-fiber-create
          'bedrock_fiber_reset       model-fiber-reset
          'bedrock_fiber_destroy     model-fiber-destroy
          'bedrock_fiber_in_fiber    model-fiber-in-fiber
          'bedrock_fiber_resume      model-fiber-resume
          'bedrock_fiber_park        model-fiber-park
          'bedrock_fiber_set_tls_hooks model-fiber-set-tls-hooks))

(define (br:invoke-c-import c-name args)
  (define impl (or (hash-ref (current-c-import-impls) c-name #f)
                   (hash-ref builtin-runtime-c-impls c-name #f)))
  (unless impl
    (br:trap 'missing-c-import
             (format "no Racket model implementation for C import '~a' in current-c-import-impls"
                     c-name)))
  (apply impl args))

;; ============================================================================
;; 9. Deterministic Actor Simulator
;; ============================================================================

;; Actor type descriptor emitted for each d-actor:
;;   name        : symbol?
;;   field-names : (listof symbol?)
;;   handlers    : (hash/c symbol? procedure?) ; proc takes (state-struct arg ...)
(struct br:actor-desc (name field-names handlers) #:transparent)

(struct reply-cell (resolved? value failed? exn waiter-id) #:mutable #:transparent)

(struct sim-msg (sender-id msg-name args reply-cell) #:transparent)

;; status : 'idle | 'runnable | 'waiting-reply
(struct sim-actor (id desc state mailbox status current-msg cont wait-token stopped?)
  #:mutable #:transparent)

(struct actor-sim
  (policy        ; 'fifo | 'round-robin | 'random
   seed          ; exact-integer?
   prng          ; pseudo-random-generator?
   actors        ; (hash/c exact-nonnegative-integer? sim-actor?)
   next-id       ; exact-nonnegative-integer?
   ready-queue   ; (listof exact-nonnegative-integer?)
   rr-cursor     ; exact-nonnegative-integer?
   history-rev   ; (listof any/c)
   epoch-retired ; (box/c (listof any/c))
   step-count)   ; exact-nonnegative-integer?
  #:mutable)

(define current-actor-sim (make-parameter #f))
;; Inside a `(handle ... [(Suspend) ...])` outside any actor: Suspend continues.
(define current-suspend-root? (make-parameter #f))
(define current-actor-id (make-parameter #f))

(define actor-prompt-tag (make-continuation-prompt-tag 'bedrock-actor))

(define (with-actor-sim sim thunk)
  (parameterize ([current-actor-sim sim]
                 [current-epoch-retired-box (actor-sim-epoch-retired sim)])
    (thunk)))

(define (make-actor-sim #:seed [seed 42] #:policy [policy 'fifo])
  (unless (memq policy '(fifo round-robin random))
    (br:trap 'invalid-policy (format "unknown actor simulator policy: ~a (expected fifo, round-robin, or random)" policy)))
  (define prng (make-pseudo-random-generator))
  (define norm-seed (+ 1 (modulo (abs seed) (- (expt 2 31) 1))))
  (parameterize ([current-pseudo-random-generator prng])
    (random-seed norm-seed))
  (actor-sim policy seed prng (make-hasheqv) 0 '() 0 '() (box '()) 0))

(define (sim-record-event! sim event)
  (set-actor-sim-history-rev! sim (cons event (actor-sim-history-rev sim)))
  (void))

(define (sim-history sim)
  (reverse (actor-sim-history-rev sim)))

(define (sim-clear-history! sim)
  (set-actor-sim-history-rev! sim '())
  (void))

(define (lookup-sim-actor sim actor-id)
  (define act (hash-ref (actor-sim-actors sim) actor-id #f))
  (unless act
    (br:trap 'unknown-actor (format "unknown actor id: ~a" actor-id)))
  act)

(define (sim-actor-state-ref sim actor-id)
  (sim-actor-state (lookup-sim-actor sim actor-id)))

;; Transfer a value across an actor message boundary:
;; plain data is copied; Box / Shared / actor-id move as-is.
(define (transfer-msg-arg v)
  (br:copy-if-plain (br:read-val v)))

(define (enqueue-ready! sim actor-id)
  (unless (memv actor-id (actor-sim-ready-queue sim))
    (set-actor-sim-ready-queue! sim (append (actor-sim-ready-queue sim) (list actor-id)))))

(define (actor-ready? act)
  (or (eq? (sim-actor-status act) 'runnable)
      (and (eq? (sim-actor-status act) 'idle)
           (pair? (sim-actor-mailbox act)))))

(define (sim-spawn! sim actor-desc init-fields)
  (br:note-reach! 'bedrock:actors)
  (unless (br:actor-desc? actor-desc)
    (br:trap 'type-mismatch (format "sim-spawn! expected br:actor-desc, got ~v" actor-desc)))
  (define fnames (br:actor-desc-field-names actor-desc))
  (define init-vec
    (cond
      [(vector? init-fields) init-fields]
      [(list? init-fields) (list->vector init-fields)]
      [else (br:trap 'type-mismatch (format "sim-spawn! expected vector or list of init fields, got ~v" init-fields))]))
  (unless (= (length fnames) (vector-length init-vec))
    (br:trap 'arity-mismatch (format "actor ~a expects ~a fields, got ~a"
                                     (br:actor-desc-name actor-desc)
                                     (length fnames)
                                     (vector-length init-vec))))
  (define state (br:make-struct (br:actor-desc-name actor-desc) fnames init-vec #f))
  (define id (actor-sim-next-id sim))
  (set-actor-sim-next-id! sim (+ id 1))
  (define act (sim-actor id actor-desc state '() 'idle #f #f #f #f))
  (hash-set! (actor-sim-actors sim) id act)
  id)

(define (resolve-reply-stopped! sim rc)
  (when (and rc (not (reply-cell-resolved? rc)))
    (set-reply-cell-resolved?! rc #t)
    (set-reply-cell-failed?! rc #t)
    (set-reply-cell-exn!
     rc (exn:fail:bedrock "actor stopped: ask! to a stopped actor"
                          (current-continuation-marks) 'actor-stopped))
    (define wid (reply-cell-waiter-id rc))
    (when (exact-nonnegative-integer? wid)
      (define wact (hash-ref (actor-sim-actors sim) wid #f))
      (when (and wact (eq? (sim-actor-status wact) 'waiting-reply)
                 (eq? (sim-actor-wait-token wact) rc))
        (set-sim-actor-wait-token! wact #f)
        (set-sim-actor-status! wact 'runnable)
        (enqueue-ready! sim wid)))))

(define (enqueue-msg! sim target-id sender-id msg-name args rc)
  (define act (lookup-sim-actor sim target-id))
  (cond
    [(sim-actor-stopped? act)
     (resolve-reply-stopped! sim rc)
     (void)]
    [else
     (define transferred (map transfer-msg-arg args))
     (define msg (sim-msg sender-id msg-name transferred rc))
     (set-sim-actor-mailbox! act (append (sim-actor-mailbox act) (list msg)))
     ;; Only enqueue in ready-queue if idle (non-reentrant: busy/suspended actors wait until idle!)
     (when (eq? (sim-actor-status act) 'idle)
       (enqueue-ready! sim target-id))
     (void)]))

(define (sim-send! sim actor-id msg-name . args)
  (define sender (or (and (eq? (current-actor-sim) sim) (current-actor-id)) 'external))
  (enqueue-msg! sim actor-id sender msg-name args #f))

;; Non-blocking ask from external driver: enqueues request and returns reply-cell.
(define (sim-enqueue-ask! sim actor-id msg-name . args)
  (define rc (reply-cell #f #f #f #f 'external))
  (enqueue-msg! sim actor-id 'external msg-name args rc)
  rc)

;; Blocking ask:
;; - Inside an actor: suspends caller until target replies (enforces non-reentrancy & no self-ask).
;; - Outside an actor: drives simulator steps until reply arrives.
(define (sim-ask! sim actor-id msg-name . args)
  (define caller-id (and (eq? (current-actor-sim) sim) (current-actor-id)))
  (cond
    [caller-id
     (when (> (current-epoch-depth) 0)
       (br:trap 'suspend-in-epoch "cannot ask another actor (Suspend) inside with-epoch"))
     (when (= caller-id actor-id)
       (br:trap 'self-ask-deadlock (format "non-reentrant actor ~a cannot ask itself (~a)" caller-id msg-name)))
     (define rc (reply-cell #f #f #f #f caller-id))
     (enqueue-msg! sim actor-id caller-id msg-name args rc)
     (call-with-composable-continuation
      (lambda (k)
        (abort-current-continuation actor-prompt-tag 'await-reply rc k))
      actor-prompt-tag)
     (if (reply-cell-failed? rc)
         (raise (reply-cell-exn rc))
         (reply-cell-value rc))]
    [else
     (define rc (reply-cell #f #f #f #f 'external))
     (enqueue-msg! sim actor-id 'external msg-name args rc)
     (let loop ()
       (cond
         [(reply-cell-resolved? rc)
          (if (reply-cell-failed? rc)
              (raise (reply-cell-exn rc))
              (reply-cell-value rc))]
         [(sim-step! sim) (loop)]
         [else
          (br:trap 'actor-deadlock
                   (format "actor simulator deadlocked waiting for reply to (~a ~a)" actor-id msg-name))]))]))

(define (sim-suspend! [reason 'yield])
  (when (> (current-epoch-depth) 0)
    (br:trap 'suspend-in-epoch "cannot perform Suspend inside with-epoch"))
  (define sim (current-actor-sim))
  (define aid (current-actor-id))
  (cond
    [(and sim aid)
     (call-with-composable-continuation
      (lambda (k)
        (abort-current-continuation actor-prompt-tag 'yield reason k))
      actor-prompt-tag)
     (void)]
    [else (void)]))

(define (finish-actor-msg! sim act result failed? exn)
  (define msg (sim-actor-current-msg act))
  (define aid (sim-actor-id act))
  (define mname (sim-msg-msg-name msg))
  (define margs (sim-msg-args msg))
  (define rc (sim-msg-reply-cell msg))
  (define transferred-res (if failed? #f (transfer-msg-arg result)))
  (sim-record-event! sim (list 'return aid mname margs (if failed? (list 'error exn) transferred-res)))
  (set-sim-actor-current-msg! act #f)
  (set-sim-actor-cont! act #f)
  (set-sim-actor-wait-token! act #f)
  (set-sim-actor-status! act 'idle)
  ;; If more messages are waiting in this actor's mailbox, re-enqueue as ready!
  (when (pair? (sim-actor-mailbox act))
    (enqueue-ready! sim aid))
  (cond
    [rc
     (set-reply-cell-value! rc transferred-res)
     (set-reply-cell-failed?! rc failed?)
     (set-reply-cell-exn! rc exn)
     (set-reply-cell-resolved?! rc #t)
     (define wid (reply-cell-waiter-id rc))
     (when (exact-nonnegative-integer? wid)
       (define wact (lookup-sim-actor sim wid))
       (set-sim-actor-wait-token! wact #f)
       (set-sim-actor-status! wact 'runnable)
       (enqueue-ready! sim wid))]
    [failed?
     ;; Fire-and-forget handler threw an unhandled error: propagate so tests catch it!
     (raise exn)]))

(define (enter-actor-prompt! sim act thunk)
  (parameterize ([current-actor-sim sim]
                 [current-actor-id (sim-actor-id act)]
                 [current-epoch-retired-box (actor-sim-epoch-retired sim)])
    (call-with-continuation-prompt
     thunk
     actor-prompt-tag
     (lambda (yield-kind payload k)
       (case yield-kind
         [(yield)
          (set-sim-actor-cont! act k)
          (set-sim-actor-status! act 'runnable)
          ;; Move yielding actor to back of ready queue so other actors can interleave!
          (enqueue-ready! sim (sim-actor-id act))]
         [(await-reply)
          (set-sim-actor-cont! act k)
          (set-sim-actor-wait-token! act payload)
          (set-sim-actor-status! act 'waiting-reply)]
         [else
          (br:trap 'sim-internal (format "unknown actor yield kind: ~a" yield-kind))])))))

;; Pick the next ready actor according to simulator policy.
(define (pick-next-ready-actor! sim)
  ;; Prune any non-ready entries from ready-queue
  (define rq
    (filter (lambda (aid)
              (define act (hash-ref (actor-sim-actors sim) aid #f))
              (and act (actor-ready? act)))
            (actor-sim-ready-queue sim)))
  (set-actor-sim-ready-queue! sim rq)
  (cond
    [(null? rq) #f]
    [(eq? (actor-sim-policy sim) 'fifo)
     (define chosen (car rq))
     (set-actor-sim-ready-queue! sim (cdr rq))
     chosen]
    [(eq? (actor-sim-policy sim) 'round-robin)
     (define sorted (sort rq <))
     (define cursor (actor-sim-rr-cursor sim))
     (define chosen
       (or (for/first ([aid (in-list sorted)] #:when (>= aid cursor)) aid)
           (car sorted)))
     (set-actor-sim-rr-cursor! sim (+ chosen 1))
     (set-actor-sim-ready-queue! sim (remv chosen rq))
     chosen]
    [(eq? (actor-sim-policy sim) 'random)
     (define sorted (sort rq <))
     (define idx (random (length sorted) (actor-sim-prng sim)))
     (define chosen (list-ref sorted idx))
     (set-actor-sim-ready-queue! sim (remv chosen rq))
     chosen]))

(define (sim-step! sim)
  (define aid (pick-next-ready-actor! sim))
  (cond
    [(not aid) #f]
    [else
     (set-actor-sim-step-count! sim (+ (actor-sim-step-count sim) 1))
     (define act (lookup-sim-actor sim aid))
     (cond
       [(eq? (sim-actor-status act) 'runnable)
        ;; Resume suspended continuation!
        (define k (sim-actor-cont act))
        (set-sim-actor-cont! act #f)
        (enter-actor-prompt! sim act (lambda () (k (void))))
        #t]
       [(and (eq? (sim-actor-status act) 'idle)
             (pair? (sim-actor-mailbox act)))
        ;; Dequeue next message and start handler!
        (define mb (sim-actor-mailbox act))
        (define msg (car mb))
        (set-sim-actor-mailbox! act (cdr mb))
        (set-sim-actor-current-msg! act msg)
        (set-sim-actor-status! act 'runnable)
        (define mname (sim-msg-msg-name msg))
        (define margs (sim-msg-args msg))
        (define handler (hash-ref (br:actor-desc-handlers (sim-actor-desc act)) mname #f))
        (unless handler
          (br:trap 'unknown-message
                   (format "actor ~a has no handler for message '~a'"
                           (br:actor-desc-name (sim-actor-desc act)) mname)))
        (sim-record-event! sim (list 'invoke aid mname margs #f))
        (enter-actor-prompt!
         sim
         act
         (lambda ()
           (with-handlers ([exn:fail? (lambda (e) (finish-actor-msg! sim act #f #t e))])
             (define result (apply handler (sim-actor-state act) margs))
             (finish-actor-msg! sim act result #f #f))))
        #t]
       [else #f])]))

(define (sim-run-all! sim [max-steps 10000])
  (let loop ([n 0])
    (cond
      [(>= n max-steps)
       (if (pick-next-ready-actor! sim)
           (br:trap 'sim-step-limit (format "actor simulator exceeded max-steps (~a)" max-steps))
           n)]
      [(sim-step! sim) (loop (+ n 1))]
      [else n])))

(define (sim-deadlocked? sim)
  (and (for/and ([act (in-hash-values (actor-sim-actors sim))])
         (not (actor-ready? act)))
       (for/or ([act (in-hash-values (actor-sim-actors sim))])
         (eq? (sim-actor-status act) 'waiting-reply))))

;; Bedrock expression helpers (use current-actor-sim):
(define (br:actor-spawn! actor-desc init-fields)
  (define sim (current-actor-sim))
  (unless sim
    (br:trap 'no-actor-sim "actor spawn called outside with-actor-sim"))
  (sim-spawn! sim actor-desc init-fields))

(define (br:actor-send! actor-id msg-name . args)
  (define sim (current-actor-sim))
  (unless sim
    (br:trap 'no-actor-sim "actor send called outside with-actor-sim"))
  (apply sim-send! sim actor-id msg-name args))

(define (br:actor-ask! actor-id msg-name . args)
  (define sim (current-actor-sim))
  (unless sim
    (br:trap 'no-actor-sim "actor ask called outside with-actor-sim"))
  (apply sim-ask! sim actor-id msg-name args))

(define (br:actor-ask-or! actor-id msg-name fallback-thunk . args)
  (define sim (current-actor-sim))
  (unless sim
    (br:trap 'no-actor-sim "actor ask-or called outside with-actor-sim"))
  (with-handlers ([exn:fail:bedrock?
                   (lambda (e)
                     (if (eq? (exn:fail:bedrock-kind e) 'actor-stopped)
                         (fallback-thunk)
                         (raise e)))])
    (apply sim-ask! sim actor-id msg-name args)))

(define (br:actor-clone actor-id)
  (br:read-val actor-id))

(define (br:actor-self)
  (define aid (current-actor-id))
  (unless aid
    (br:trap 'no-actor-sim "actor-self called outside an actor handler"))
  aid)

(define (br:actor-stop! actor-id)
  (define sim (current-actor-sim))
  (unless sim
    (br:trap 'no-actor-sim "actor-stop! called outside with-actor-sim"))
  (define act (lookup-sim-actor sim (br:read-val actor-id)))
  (set-sim-actor-stopped?! act #t)
  (define pending (sim-actor-mailbox act))
  (set-sim-actor-mailbox! act '())
  (for ([m (in-list pending)])
    (resolve-reply-stopped! sim (sim-msg-reply-cell m)))
  (void))

(define (br:actor-is-stopped? actor-id)
  (define sim (current-actor-sim))
  (unless sim
    (br:trap 'no-actor-sim "actor-is-stopped? called outside with-actor-sim"))
  (sim-actor-stopped? (lookup-sim-actor sim (br:read-val actor-id))))

(define (br:actor-drain!)
  (define sim (current-actor-sim))
  (when sim (sim-run-all! sim))
  (void))

(define (br:actor-set-workers! _n)
  (void))
