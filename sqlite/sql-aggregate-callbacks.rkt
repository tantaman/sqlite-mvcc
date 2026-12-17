#lang bedrock

;; A function owns its result, its stable aggregate buffer and any
;; auxiliary values supplied by the application. The caller chooses
;; the auxiliary type and its destructor. Only the callback boundary
;; knows how to invoke a native destructor.
(require bedrock/std/vec bedrock/std/cstring "sql-functions.rkt"
         (only-in "sql-tree.rkt" SqlExpr)
         (only-in "sql-aggregate-expressions.rkt" sql-aggregate-arity)
         (only-in "sql-results.rkt" SqlResultCell sql-null-cell sql-result-zeros)
         (only-in "sql-aggregate.rkt" SqlAggregates sql-aggs-custom? null-result save-value! sql-agg-cell))

(provide SqlUserState sql-user-new sql-user-reset! sql-user-buffer!
         sql-user-result! sql-user-zeros! sql-user-subtype! sql-user-take!
         sql-user-aux-set! sql-user-aux-get
         SqlUserGroups sql-user-groups sql-user-bind! sql-user-finish! sql-user-visit!)

(define-struct UserAux #:forall (T) #:layout c [index : i32] [value : T])
(define-struct SqlUserState #:forall (T) #:layout c
  [buffer : (BoxedSlice u8)] [result : SqlResultCell] [aux : (Vec (UserAux T))])

(define-fn (sql-user-new #:forall (T)) -> (SqlUserState T)
  (SqlUserState (vec-into-boxed-slice (vec-new #:types (u8))) (sql-null-cell)
                (vec-new #:types ((UserAux T)))))

(define-fn (sql-user-reset! #:forall (T) [s : (Mut (SqlUserState T))]) -> Unit
  (mut-set! s (sql-user-new #:types (T))))

;; SQLite initializes the buffer on the first positive request only.
;; Even if a later request is larger, the original address remains valid.
(define-fn (sql-user-buffer! #:forall (T) [s : (Mut (SqlUserState T))] [n : i32]) -> Unit
  (when (and (> n 0) (= 0 (with-view ([b s -> buffer]) (boxed-slice-len b))))
    (set-field! s buffer (vec-into-boxed-slice (vec-repeat-u8 (zext u64 n) 0)))))

(define-fn (sql-user-result! #:forall (T) [s : (Mut (SqlUserState T))]
                             [tag : i32] [subtype : u8] [i : i64] [f : f64]
                             [data : (Ref (Slice u8 n))] [n : u64]) -> Unit
  (let ([v (null-result)])
    (unless (and (= tag 2) (not (f= f f))) (save-value! v tag subtype i f data n))
    (set-field! s result (sql-agg-cell v))))

(define-fn (sql-user-zeros! #:forall (T) [s : (Mut (SqlUserState T))] [size : i32]) -> Unit
  (set-field! s result (sql-result-zeros (zext u64 (max size 0)))))

(define-fn (sql-user-subtype! #:forall (T) [s : (Mut (SqlUserState T))] [subtype : u32]) -> Unit
  (with-view #:mut ([v s -> result]) (set-field! v subtype (trunc u8 subtype))))

(define-fn (sql-user-take! #:forall (T) [s : (Mut (SqlUserState T))]
                           [out : (Mut SqlResultCell)]) -> Unit
  (mut-set! out (replace-field! s result (sql-null-cell))))

(define-fn (aux-index #:forall (T) [aux : (Ref (Vec (UserAux T)))] [index : i32]) -> u64
  (let-view ([(xs n) (vec-slice aux)])
    (loop ([i : u64 0])
      (if (or (>= i n) (let-view ([a (slice-at xs i)]) (= (field a index) index)))
          i (recur (+ i 1))))))

;; Replacing an argument drops just its old value. The remaining slots
;; live until their group is released, even if projection fails early.
(define-fn (sql-user-aux-set! #:forall (T) [s : (Mut (SqlUserState T))] [index : i32] [value : T]) -> Unit
  (with-view #:mut ([xs s -> aux])
    (let ([i (aux-index xs index)] [entry (UserAux index value)])
      (if (= i (vec-len xs)) (vec-push! xs entry)
          (begin (vec-set! xs i entry) (void))))))

(define-fn (sql-user-aux-get #:forall (T R) [s : (Ref (SqlUserState T))] [index : i32]
                             [read : (Fn ([value : (Ref T)]) -> R)] [missing : R]) -> R
  (with-view ([xs s -> aux])
    (vec-with-ref xs (aux-index xs index)
      (lambda (entry) (with-view ([v entry -> value]) (read v))) missing)))

;; Map expression positions to a dense set of user functions. Built-in
;; aggregates need no callback state, even in a mixed SELECT. The first
;; visit to each group creates all of its state in expression order.
(define-struct SqlUserGroups #:forall (T F) #:layout c
  [positions : (Vec u64)] [width : u64] [targets : (Vec F)] [states : (Vec (SqlUserState T))])

(define-fn (sql-user-groups #:forall (T F) [s : (Ref SqlAggregates)]) -> (SqlUserGroups T F)
  (let* ([n (with-view ([specs s -> specs]) (vec-len specs))]
         [positions (vec-with-cap #:types (u64) n)])
    (var [width : u64 0])
    (for-index ([i n])
      (if (sql-aggs-custom? s i)
          (begin (vec-push! positions width) (set! width (+ width 1)))
          (vec-push! positions #xffffffffffffffff)))
    (SqlUserGroups positions width (vec-with-cap #:types (F) width)
                   (vec-new #:types ((SqlUserState T))))))

(define-fn (user-position #:forall (T F) [s : (Ref (SqlUserGroups T F))] [col : u64]) -> u64
  (with-view ([positions s -> positions])
    (let-view ([(xs n) (vec-slice positions)])
      (if (< col n) (slice-ref xs col) #xffffffffffffffff))))

;; xStep and xFinal must use the same application data for the lifetime
;; of an aggregate. Bind each target once, before evaluating the first
;; row. A callback may grow the registry or run a nested SELECT.
(define-fn (sql-user-bind! #:forall (T F D) [s : (Mut (SqlUserGroups T F))]
                           [r : (Mut (SqlFunctions D))] [col : u64] [e : (Ref SqlExpr)]
                           [target : (Fn ([v : (Ref D)]) -> F)]) -> bool
  (let ([idx (user-position s col)] [argc (sql-aggregate-arity e)])
    (when (>= idx (field s width)) (return #f))
    (with-view #:mut ([targets s -> targets])
      (and (= idx (vec-len targets))
           (with-view ([name e -> col])
             (let-view ([(text n) (cstring-view name)])
               (sql-function-enter! r text n argc #t
                 (lambda (f) (vec-push! targets (target f))))))))))

(define-fn (sql-user-finish! #:forall (T F D) [s : (SqlUserGroups T F)]
                             [r : (Mut (SqlFunctions D))]) -> Unit
  (let ([count (with-view ([targets s -> targets]) (vec-len targets))])
    (for-index ([_i count]) (sql-function-leave! r))))

;; Input groups are dense. A finalizer on an empty ungrouped input
;; legitimately visits group zero before the first step.
(define-fn (sql-user-visit! #:forall (T F) [s : (Mut (SqlUserGroups T F))]
                            [group : u64] [col : u64]
                            [call : (Fn ([target : (Ref F)] [v : (Mut (SqlUserState T))]) -> Unit)]) -> bool
  (let ([width (field s width)] [position (user-position s col)])
    (when (>= position width) (return #f))
    (with-view #:mut ([targets s -> targets] [states s -> states])
      (let ([count (/ (vec-len states) width)])
        (and (= (vec-len targets) width) (<= group count)
             (begin
               (when (= group count)
                 (for-index ([_i width]) (vec-push! states (sql-user-new #:types (T)))))
               (let ([idx (+ (* group width) position)])
                 (let-view ([(xs n) (vec-mut-slice states)])
                   (and (< idx n)
                        (let-view #:mut ([state (slice-at xs idx)])
                          (vec-with-ref targets position (lambda (f) (call f state) #t) #f)))))))))))
