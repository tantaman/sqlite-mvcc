#lang bedrock

;; Function registration belongs to the connection. The application owns
;; native procedure addresses. The registry owns their lifetime tokens
;; and never lends a pointer into a growable vector to application code.
(require bedrock/std/vec "../common/bytes.rkt"
         (only-in "../common/sql-text.rkt" slice-cmp-nocase)
         (only-in "../runtime/funcs.rkt" sql-fn-id-from-slice))
(provide SqlFunctions sql-functions sql-function-index sql-function?
         sql-functions-builtin-mask
         sql-function-edit! sql-function-enter! sql-function-leave! sql-functions-close!)

(define-struct SqlFunction #:forall (T) #:layout c
  [name : Bytes] [argc : i32] [flags : i32] [aggregate : bool] [value : T])
(define-struct SqlFunctions #:forall (T) #:layout c
  [entries : (Vec (SqlFunction T))] [active : u64] [closed : bool] [builtin-mask : u64])

(define-fn (sql-functions #:forall (T)) -> (SqlFunctions T)
  (SqlFunctions (vec-new #:types ((SqlFunction T))) 0 #f 0))

(define-fn (sql-functions-builtin-mask #:forall (T) [r : (Ref (SqlFunctions T))]) -> u64
  #:inline always
  (field r builtin-mask))

;; Bit `id` (1..63) marks a registered scalar UDF matching built-in `sql-fn-id-from-slice`.
;; Bit 0 marks any registered non-builtin scalar UDF (`id == 0` or `>= 64`).
(define-fn (recompute-builtin-mask! #:forall (T) [r : (Mut (SqlFunctions T))]) -> Unit
  (let ([mask
         (with-view ([entries r -> entries])
           (let-view ([(xs len) (vec-slice entries)])
             (loop ([i : u64 0] [m : u64 0]) #:invariant (<= i len)
               (if (>= i len) m
                   (let ([bit : u64
                          (let-view ([f (slice-at xs i)])
                            (if (field f aggregate)
                                0
                                (with-view ([key f -> name])
                                  (let-view ([(s n) (bytes-slice key)])
                                    (let ([id (sql-fn-id-from-slice s n)])
                                      (if (< id 64) (shl 1 (zext u64 id)) 1))))))])
                     (recur (+! i 1) (bitor m bit)))))))])
    (set-field! r builtin-mask mask)))

;; Definition and removal match the exact arity regardless of callback
;; kind. Invocation chooses the exact arity before checking the kind.
;; A scalar of arity one can shadow a variadic aggregate and vice versa.
;; The length is the sentinel for a failed lookup.
(define-fn (find-function #:forall (T) [r : (Ref (SqlFunctions T))]
                           [name : (Ref (Slice u8 n))] [n : u64]
                           [argc : i32] [aggregate : bool] [editing : bool]) -> u64
  (with-view ([entries r -> entries])
    (let-view ([(xs len) (vec-slice entries)])
      (loop ([i : u64 0] [fallback : u64 len])
        (if (>= i len) fallback
            (let-view ([f (slice-at xs i)])
              (let ([arity (field f argc)])
                (cond
                  [(and (or (= arity argc) (and (not editing) (= arity -1)))
                        (with-view ([key f -> name])
                          (let-view ([(s m) (bytes-slice key)])
                            (and (= m n) (= (slice-cmp-nocase s name n) 0)))))
                   (let ([matches (or editing (= aggregate (field f aggregate)))])
                     (if (= arity argc) (if matches i len)
                         (recur (+ i 1) (if matches i fallback))))]
                  [else (recur (+ i 1) fallback)]))))))))

(define-fn (sql-function-index #:forall (T) [r : (Ref (SqlFunctions T))]
                                [name : (Ref (Slice u8 n))] [n : u64]
                                [argc : i32] [aggregate : bool]) -> u64
  (find-function r name n argc aggregate #f))

(define-fn (sql-function? #:forall (T) [r : (Ref (SqlFunctions T))]
                           [name : (Ref (Slice u8 n))] [n : u64]
                           [argc : i32] [aggregate : bool]) -> bool
  (< (sql-function-index r name n argc aggregate) (with-view ([xs r -> entries]) (vec-len xs))))

;; A retired token leaves the registry before xDestroy runs. This lets a
;; destructor register another function without re-entering a mutation.
;; The caller also retains any incoming token we decline or do not need.
(define-fn (sql-function-edit! #:forall (T) [r : (Mut (SqlFunctions T))]
                               [name : (Ref (Slice u8 n))] [n : u64]
                               [argc : i32] [flags : i32]
                               [scalar : bool] [step : bool] [final : bool]
                               [take : (Fn () -> T)]
                               [retire : (Fn ([value : T]) -> Unit)] [empty : (Fn () -> T)]) -> i32
  (when (or (field r closed) (= n 0) (< argc -1) (> argc 127)
            (!= step final) (and scalar step))
    (return 21))
  (let ([idx (find-function r name n argc step #t)]
        [len (with-view ([xs r -> entries]) (vec-len xs))])
    ;; Existing user data must survive every active callback, including
    ;; nested SQL. Appending a new registration is safe during a call.
    (when (and (< idx len) (!= (field r active) 0)) (return 5))
    (with-view #:mut ([xs r -> entries])
      (cond
        [(or step scalar)
         (if (= idx len)
             (vec-push! xs (SqlFunction (bytes-from-slice name n) argc flags step
                                        (take)))
             (let-view ([(items size) (vec-mut-slice xs)])
               (when (< idx size)
                 (let-view #:mut ([prior (slice-at items idx)])
                   (set-field! prior flags flags)
                   (set-field! prior aggregate step)
                   (let ([token (take)])
                     (retire (replace-field! prior value token)))))))]
        [(< idx len)
         (for-index ([j (- (- len 1) idx)])
           (ignore (vec-swap! xs (+ idx j) (+ (+ idx j) 1))))
         (match (vec-pop! xs)
           [(VecSome old) (retire (replace-field! old value (empty)))]
           [(VecNone) (void)])])))
  (recompute-builtin-mask! r)
  0)

;; Copy only the invocation data into the caller's frame. The vector
;; borrow ends here, before the native callback can resize the registry.
(define-fn (sql-function-enter! #:forall (T) [r : (Mut (SqlFunctions T))]
                                [name : (Ref (Slice u8 n))] [n : u64]
                                [argc : i32] [aggregate : bool]
                                [copy : (Fn ([v : (Ref T)]) -> Unit)]) -> bool
  (when (= (field r active) #xffffffffffffffff) (return #f))
  (let* ([idx (sql-function-index r name n argc aggregate)]
         [found (with-view ([xs r -> entries])
                  (vec-with-ref xs idx
                    (lambda (f) (with-view ([value f -> value]) (copy value)) #t) #f))])
    (when found (set-field! r active (+ (field r active) 1)))
    found))

(define-fn (sql-function-leave! #:forall (T) [r : (Mut (SqlFunctions T))]) -> Unit
  (when (> (field r active) 0) (set-field! r active (- (field r active) 1))))

;; Drain into a detached owner so a destructor cannot observe a partially
;; destroyed registry or install more functions on a closing connection.
(define-fn (sql-functions-close! #:forall (T) [r : (Mut (SqlFunctions T))]
                                 [retired : (Mut (SqlFunctions T))]) -> Unit
  (set-field! r closed #t)
  (set-field! r builtin-mask 0)
  (set-field! retired entries (replace-field! r entries (vec-new #:types ((SqlFunction T))))))
