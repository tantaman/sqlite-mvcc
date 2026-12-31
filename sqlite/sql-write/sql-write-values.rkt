#lang bedrock

;; Bind the immutable metadata and reuse the index and row buffers across
;; sqlite3_reset. Each execution receives fresh parameter values. No text
;; or blob from the caller is retained after an input call.
(require bedrock/std/vec bedrock/std/optional-box "../common/bytes.rkt" "../storage/mvcc.rkt" "../runtime/volcano-expr.rkt" "../sql-core/sql-table.rkt"
         "../sql-rows/sql-write-index.rkt" "sql-write-insert.rkt" "../sql-rows/sql-write-record.rkt"
         "../sql-rows/sql-write-check.rkt" "../sql-rows/sql-write-target.rkt"
         (only-in "../sql-core/sql-tree.rkt" SqlExpr SqlStatement)
         (only-in "../sql-core/sql-results.rkt" SqlResultCell sql-cell-bytes)
         (only-in "../sql-rows/sql-bind.rkt" sql-bind-names!)
         (only-in "../runtime/sql-rows.rkt" SqlCollate)
         (only-in "../sql-rows/sql-write-bulk.rkt" WriteInterrupted)
         (only-in "../grammar/sql-parser-ast.rkt" AFF_REAL CONFLICT_REPLACE EXPR_LIT EXPR_PARAM))

(provide SqlInsertValues sql-write-input sql-values-bind! sql-values-load!
         sql-values-new sql-values-start! sql-values-input! sql-values-run! sql-values-exec!)

(define-struct SqlInsertValues #:layout c
  [targets : SqlWriteTargets] [plan : SqlWriteIndexes] [insert : SqlInsert]
  [packed : bool] [pending : u64]
  [slots-ready : bool] [all-params : bool] [param-slots : (Array u32 64)])

(define-fn (sql-values-new [table : (Ref SqlTable)] [targets : (Ref SqlWriteTargets)]
                           [plan : SqlWriteIndexes] [mode : i32] [sequence : i32]
                           [primary-index : bool]) -> SqlInsertValues
  (let* ([insert (sql-insert-new table targets mode sequence primary-index)]
         [packed (and (field targets real-only) (not (field insert without))
                      (with-view ([items plan -> edits]) (= (vec-len items) 0)))])
    (SqlInsertValues (deref targets) plan insert packed 65
                     #f #f (array-repeat (trunc u32 0) 64))))

(define-fn (sql-values-start! [s : (Mut SqlInsertValues)]) -> bool
  (set-field! s pending 65)
  (with-view #:mut ([targets s -> targets] [plan s -> plan] [insert s -> insert])
    (let ([width (field targets width)] [count (field targets count)])
      (when (or (> width 64) (= width 0) (> count width) (not (field targets distinct))
                (!= width (zext u64 (field (field plan table) ncols)))
                (!= (field targets pk) (field (field plan table) int-pk-col))
                (!= (field targets generated) 0)) (return #f))
      ;; Every execution must observe intervening writes, deletes and
      ;; savepoint rollbacks, even with identical parameter bindings.
      (set-field! insert ordinal 0)
      (set-field! insert sequential #f)
      (set-field! insert result (SqlInsertResult 0 0 0 0 -1 0))
      (with-view #:mut ([row insert -> row])
        (bv-rowbuf-reset! row)
        (when (< count width)
          (with-view ([tm plan -> table])
            (for-index ([c width])
              (when (< (array-ref (field targets input) c) 0)
                (let ([v (with-view #:mut ([out row -> slab]) (sql-insert-default! tm c out))])
                  (bv-rowbuf-set! row c v)))))))))
  (set-field! s pending 0)
  #t)

(define-fn (sql-values-input! [s : (Mut SqlInsertValues)] [tag : i32] [i : i64] [f : f64]
                              [data : (Ref (Slice u8 n))] [n : u64]) -> bool
  (let ([arg (field s pending)])
    (when (or (>= arg (field (field s targets) count)) (>= arg 64)
              (< tag 1) (> tag 5) (> n #x7ffffffffffffffe)) (return #f))
    (let ([c (zext u64 (array-ref (field (field s targets) cols) arg))])
      (when (or (>= c 64) (>= c (field (field s targets) width))
                (!= (array-ref (field (field s targets) input) c) (trunc i32 arg)))
        (return #f))
      (let ([default? (and (= tag 5) (= (field (field s insert) conflict) CONFLICT_REPLACE)
                           (!= (bitand (field (field s targets) required) (shl 1 c)) 0))])
        (with-view #:mut ([plan s -> plan] [insert s -> insert])
          (with-view #:mut ([row insert -> row])
            (with-view ([tm plan -> table])
              (let ([v (with-view #:mut ([out row -> slab])
                         (if default? (sql-insert-default! tm c out)
                             (sql-assigned-value! out (array-ref (field tm col-affs) c) tag i f data n)))])
                (bv-rowbuf-set! row c v))))))
      (set-field! s pending (+! arg 1))
      #t)))

;; A prepared statement can outlive a binding. Borrow the current slot
;; only while consuming an input. An unsupported expression reports a
;; miss without invoking SQL or retaining a pointer into the statement.
(define-view (sql-write-input [e : (Ref SqlExpr)]
                              [params : (Ref (Slice SqlResultCell n))] [n : u64])
  -> ([value : (Ref SqlResultCell)] [ok : bool])
  (let ([k (field e kind)] [id (zext u64 (field e param-idx))])
    (if (and (= k EXPR_PARAM) (> id 0) (<= id n))
        (let-view ([v (slice-at params (- id 1))]) (yield v #t))
        (let-view ([lit (field e lit)]) (yield lit (= k EXPR_LIT))))))

(define-fn (visit-inputs [st : (Ref SqlStatement)] [expected : u64]
                         [params : (Ref (Slice SqlResultCell n))] [n : u64]
                         [consume : (Fn ([v : (Ref SqlResultCell)]) -> bool)]) -> bool
  (with-view ([rows st -> insert-rows])
    (let-view ([(xs count) (boxed-slice-view rows)])
      (and (= count 1)
           (let-view ([row (slice-at xs 0)] [(values width) (boxed-slice-view row)])
             (and (= width expected)
                  (loop ([i : u64 0])
                    (or (>= i width)
                        (and (let-view ([slot (slice-at values i)] [(es m) (optional-box-view slot)])
                               (and (> m 0)
                                    (let-view ([e (slice-at es 0)] [(v ok) (sql-write-input e params n)])
                                      (and ok (consume v)))))
                             (recur (+! i 1)))))))))))

(define-fn (sql-values-bind! [targets : (Mut SqlWriteTargets)] [table : (Ref SqlTable)]
                             [st : (Ref SqlStatement)]
                             [params : (Ref (Slice SqlResultCell n))] [n : u64]) -> bool
  (var [rejected : i32 -1])
  (and (with-view ([names st -> col-names])
         (let-view ([(xs width) (boxed-slice-view names)])
           (= (sql-bind-names! targets table xs width #t rejected) 0)))
       (field targets distinct)
       (visit-inputs st (field targets count) params n (lambda (v) #t))))

(define-fn (sql-values-load! [s : (Mut SqlInsertValues)] [st : (Ref SqlStatement)]
                             [params : (Ref (Slice SqlResultCell n))] [n : u64]) -> bool
  (let ([count (field (field s targets) count)])
    (and (sql-values-start! s)
         (visit-inputs st count params n
           (lambda (v)
             (let-view ([(data len) (sql-cell-bytes v)])
               (sql-values-input! s (field v tag) (field v i) (field v f) data len)))))))

;; The packed REAL writer may bypass the general writer only after all
;; supplied values have converted to non-NULL reals. 1 requests fallback.
(define-fn (packed! [tx : (Mut TxState)] [tid : u32] [insert : (Mut SqlInsert)]) -> i32
  (with-view #:mut ([row insert -> row] [result insert -> result])
    (let ([width (bv-rowbuf-ncols row)] [id (field row rowid)] [values (array-repeat 0.0 64)])
      (when (> width 64) (return -11))
      (for-index ([i width])
        (let ([v (bv-rowbuf-get row i)])
          (when (or (!= (field v tag) 2) (f!= (field v fval) (field v fval))) (return 1))
          (array-set! values i (field v fval))))
      (let ([rc (let-view ([all (array-slice values)] [used (sub-slice all 0 width)])
                  (sql-put-reals! tx tid id used width))])
        (when (= rc 0)
          (set-field! result last-id id)
          (set-field! result changes 1))
        (sql-write-error tx rc)))))

(define-fn (run! [insert : (Mut SqlInsert)] [plan : (Mut SqlWriteIndexes)] [tx : (Mut TxState)]
                 [eng : (Ref DbEngine)] [targets : (Ref SqlWriteTargets)] [packed : bool]) -> i32
  #:effects (WriteInterrupted SqlCollate)
  (let ([empty (bytes-empty)])
    (with-view ([tm plan -> table])
      (let ([rc (sql-insert-id! insert eng tx tm empty)])
        (when (!= rc 0) (return rc)))
      (when packed
        (let ([rc (packed! tx (field tm table-id) insert)])
          (when (!= rc 1) (return rc)))))
    (let-view ([(rec n) (bytes-slice empty)])
      (sql-insert-apply! insert tx plan targets empty rec n #f #f #f))))

(define-fn (sql-values-run! [s : (Mut SqlInsertValues)] [eng : (Ref DbEngine)] [tx : (Mut TxState)]
                            [result : (Mut SqlInsertResult)]) -> i32
  #:effects (WriteInterrupted SqlCollate)
  (mut-set! result (SqlInsertResult 0 0 0 0 -1 0))
  (when (or (> (field s pending) 64) (!= (field s pending) (field (field s targets) count)))
    (return -11))
  (set-field! s pending 65)
  (let ([packed (field s packed)])
    (with-view #:mut ([targets s -> targets] [plan s -> plan] [insert s -> insert])
      (let ([rc (run! insert plan tx eng targets packed)])
        (mut-set! result (field insert result))
        (with-view #:mut ([row insert -> row])
          (when (with-view ([bytes row -> slab]) (> (bytes-len bytes) 65536))
            (set-field! row slab (bytes-empty))))
        (if (= rc 1000) 0 rc)))))

(define-fn (cache-param-slots! [s : (Mut SqlInsertValues)] [st : (Ref SqlStatement)]
                               [n : u64]) -> Unit
  (set-field! s slots-ready #t)
  (set-field! s all-params #f)
  (let ([expected (field (field s targets) count)])
    (when (or (= expected 0) (> expected 64)) (return))
    (let ([ok
           (with-view ([rows st -> insert-rows])
             (let-view ([(xs count) (boxed-slice-view rows)])
               (and (= count 1)
                    (let-view ([row (slice-at xs 0)] [(values width) (boxed-slice-view row)])
                      (and (= width expected)
                           (loop ([i : u64 0]) #:invariant (<= i width)
                             (or (>= i width)
                                 (let ([good
                                        (let-view ([slot (slice-at values i)]
                                                   [(es m) (optional-box-view slot)])
                                          (and (> m 0)
                                               (let-view ([e (slice-at es 0)])
                                                 (let ([k (field e kind)]
                                                       [id (zext u64 (field e param-idx))])
                                                   (and (= k EXPR_PARAM) (> id 0) (<= id n)
                                                        (<= (- id 1) #xffffffff)
                                                        (begin
                                                          (array-set! (field s param-slots) i
                                                                      (trunc u32 (- id 1)))
                                                          #t))))))])
                                   (and good (recur (+! i 1)))))))))))])
      (set-field! s all-params ok))))

(define-fn (exec-packed-params! [s : (Ref SqlInsertValues)] [tx : (Mut TxState)]
                                [params : (Ref (Slice SqlResultCell n))] [n : u64]
                                [result : (Mut SqlInsertResult)]) -> i32
  (let ([width (field (field s targets) width)] [count (field (field s targets) count)]
        [pk (field (field s targets) pk)]
        [tid (field (field (field s plan) table) table-id)])
    (unless (and (= count width) (> width 0) (<= width 64) (< pk 0)
                 (not (field (field s insert) without))
                 (field (field s targets) distinct)
                 (= width (zext u64 (field (field (field s plan) table) ncols)))
                 (= (field (field s targets) generated) 0))
      (return 1))
    (let ([reals (array-repeat 0.0 64)])
      (var [ok : bool #t])
      (for-index ([arg width])
        (when ok
          (let ([c (zext u64 (array-ref (field (field s targets) cols) arg))]
                [slot (zext u64 (array-ref (field s param-slots) arg))])
            (if (and (< c width) (< slot n))
                (let-view ([v (slice-at params slot)])
                  (let ([tg (field v tag)])
                    (cond
                      [(and (= tg 2) (f= (field v f) (field v f)))
                       (array-set! reals c (f+ (field v f) 0.0))] ; no -0.0 in a REAL column
                      [(= tg 1)
                       (array-set! reals c (i64->f64 (field v i)))]
                      [(= tg 3)
                       (let ([conv (let-view ([(data len) (sql-cell-bytes v)])
                                     (bv-apply-numeric (BvCell 3 0 0 0 (BvNum #:ival 0) 0 len) AFF_REAL data len))])
                         (if (and (= (field conv tag) 2) (f= (field conv fval) (field conv fval)))
                             (array-set! reals c (field conv fval))
                             (set! ok #f)))]
                      [else (set! ok #f)])))
                (set! ok #f)))))
      (unless ok (return 1))
      (var [id : i64 0])
      (var [have-id : bool #f])
      (handle
        (let ([m (tx-table-max-key tx tid)])
          (let ([last (if (field m has) (field m key) 0)])
            (when (< last 9223372036854775807)
              (set! id (+ last 1))
              (set! have-id #t))))
        [(TableNotFound) (void)])
      (unless have-id (return 1))
      (let ([rc (let-view ([all (array-slice reals)] [used (sub-slice all 0 width)])
                  (sql-put-reals! tx tid id used width))])
        (when (= rc 0)
          (mut-set! result (SqlInsertResult 1 id 0 0 -1 0)))
        (sql-write-error tx rc)))))

(define-fn (sql-values-exec! [s : (Mut SqlInsertValues)] [st : (Ref SqlStatement)]
                             [params : (Ref (Slice SqlResultCell n))] [n : u64]
                             [eng : (Ref DbEngine)] [tx : (Mut TxState)]
                             [result : (Mut SqlInsertResult)]) -> i32
  #:effects (WriteInterrupted SqlCollate)
  (unless (field s slots-ready) (cache-param-slots! s st n))
  (when (and (field s packed) (field s all-params))
    (let ([rc (exec-packed-params! s tx params n result)])
      (when (!= rc 1) (return rc))))
  (if (field s all-params)
      (let ([count (field (field s targets) count)])
        (unless (and (<= count 64) (sql-values-start! s)) (return -11))
        (loop ([arg : u64 0]) #:invariant (<= arg count)
          (if (< arg count)
              (let ([slot (zext u64 (array-ref (field s param-slots) arg))])
                (if (and (< slot n)
                         (let-view ([v (slice-at params slot)] [(data len) (sql-cell-bytes v)])
                           (sql-values-input! s (field v tag) (field v i) (field v f) data len)))
                    (recur (+! arg 1))
                    -11))
              (sql-values-run! s eng tx result))))
      (if (sql-values-load! s st params n)
          (sql-values-run! s eng tx result)
          -11)))
