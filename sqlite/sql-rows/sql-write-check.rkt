#lang bedrock

;; Decisions shared by VALUES, UPDATE, cascades and UPSERT. Metadata and
;; values cross the boundary as scalar descriptions and borrowed slices.
(require bedrock/std/optional-box bedrock/std/vec "../common/bytes.rkt" "../runtime/volcano-expr.rkt" "../storage/mvcc.rkt" "sql-write-record.rkt" "sql-write-target.rkt"
         (only-in "../sql-core/sql-table.rkt" SqlTable SqlCheck)
         (only-in "../sql-core/sql-tree.rkt" SqlExpr sql-expression)
         (only-in "../grammar/sql-parser.rkt" sql-parse-expr!)
         (only-in "../sql-core/sql-results.rkt" SqlResultCell sql-null-cell sql-cell-bytes)
         (only-in "../sql-core/sql-eval.rkt" sql-truthy?)
         (only-in "sql-write-rows.rkt" SqlWriteView)
         (only-in "../grammar/sql-parser-ast.rkt"
           sql-ast-arena-new SQLITE_NULL
           STRICT_INT STRICT_INTEGER STRICT_REAL STRICT_TEXT STRICT_BLOB
           AFF_BLOB AFF_TEXT AFF_INTEGER AFF_NUMERIC AFF_REAL
           CONFLICT_IGNORE CONFLICT_REPLACE))

(provide CheckScalar WriteExpression CheckViolation sql-table-checks! sql-write-expressions!
         sql-assigned-value! sql-write-row-check! sql-write-view-check!
         SqlWriteColumn SqlWriteConflicts sql-write-accepts? sql-write-check!
         sql-write-unchanged? sql-write-equal? sql-write-cols-equal?
         sql-conflicts-new sql-conflicts-count
         sql-conflict-primary! sql-conflict-clustered-pk!
         sql-conflict-index! sql-conflict-index-pk!
         sql-conflict-next! sql-conflict-next-pk!)

(define-struct SqlWriteColumn #:layout c
  [tag : i32] [strict-type : u8] [generated : bool] [required : bool])

(define-fn (sql-write-accepts? [st : u8] [tag : i32]) -> bool
  #:inline always
  (or (= tag (BV_TAG_NULL))
      (cond
        [(or (= st STRICT_INT) (= st STRICT_INTEGER)) (= tag (BV_TAG_INT))]
        [(= st STRICT_REAL) (= tag (BV_TAG_FLOAT))]
        [(= st STRICT_TEXT) (= tag (BV_TAG_TEXT))]
        [(= st STRICT_BLOB) (= tag (BV_TAG_BLOB))]
        [else #t])))

;; A STRICT type error has priority over NOT NULL even under OR IGNORE.
;; Before generated columns have been evaluated only check plain columns.
(define-fn (sql-write-check! [cols : (Ref (Slice SqlWriteColumn n))] [n : u64]
                             [strict : bool] [plain : bool] [check-null : bool]
                             [mode : i32] [col : (Mut u64)]) -> i32
  (when (> n 64) (return 11))
  (loop ([i : u64 0] [missing : u64 n]) #:invariant (and (<= i n) (<= missing n))
    (if (= i n)
        (cond
          [(= missing n) 0]
          [(= mode CONFLICT_IGNORE) 1000]
          [else (mut-set! col missing) 1299]) ;; SQLITE_CONSTRAINT_NOTNULL
        (let* ([c (slice-ref cols i)] [tag (field c tag)])
          (cond
            [(and plain (field c generated)) (recur (+! i 1) missing)]
            [(and strict (not (sql-write-accepts? (field c strict-type) tag)))
             (mut-set! col i)
             3091] ;; SQLITE_CONSTRAINT_DATATYPE
            [(and check-null (= missing n) (field c required) (= tag (BV_TAG_NULL)))
             (recur (+! i 1) i)]
            [else (recur (+! i 1) missing)])))))

;; Report the failing tag and column to the diagnostic adapter. The row
;; and all declared constraints must describe the same table width.
(define-fn (sql-write-row-check! [row : (Ref BvRowBuf)] [targets : (Ref SqlWriteTargets)]
                                 [mode : i32] [error-col : (Mut u64)] [error-tag : (Mut i32)]) -> i32
  (let ([width (field targets width)] [strict (field targets strict)]
        [req-mask (field targets required)])
    (when (or (> width 64) (!= width (bv-rowbuf-ncols row))) (return 11))
    (when (and (not strict) (= req-mask 0)) (return 0))
    (with-view ([cs row -> cells])
      (let-view ([(vs n) (vec-slice cs)])
        (if (!= n width)
            11
            (loop ([i : u64 0] [missing : u64 width]) #:invariant (and (<= i width) (<= missing width))
              (if (= i width)
                  (cond
                    [(= missing width) 0]
                    [(= mode CONFLICT_IGNORE) 1000]
                    [else
                     (mut-set! error-col missing)
                     (mut-set! error-tag (BV_TAG_NULL))
                     1299])
                  (let ([tg (field (slice-ref vs i) tag)])
                    (cond
                      [(and strict (not (sql-write-accepts? (array-ref (field targets strict-types) i) tg)))
                       (mut-set! error-col i)
                       (mut-set! error-tag tg)
                       3091]
                      [(and (= missing width) (= tg (BV_TAG_NULL))
                            (!= (bitand req-mask (shl 1 i)) 0))
                       (recur (+! i 1) i)]
                      [else (recur (+! i 1) missing)])))))))))

;; Triggers and cascades can interleave other writes before validation.
;; Check the sealed proposal against its immutable schema snapshot.
(define-fn (sql-write-view-check! [table : (Ref SqlTable)] [view : (Ref SqlWriteView)]
                                  [mode : i32] [error-col : (Mut u64)]) -> i32
  (let ([width (field view width)] [checks (array-repeat (SqlWriteColumn 5 0 #f #f) 64)]
        [strict (!= (field (field table layout) is-strict) 0)])
    (when (or (= width 0) (> width 64)) (return 11))
    (with-view ([fields table -> cols])
      (let-view ([(schema n) (vec-slice fields)])
        (if (!= width n)
            11
            (begin
              (for-index ([i width])
                (let-view ([col (slice-at schema i)])
                  (let ([v (field (array-ref (field view cells) i) value)])
                    (array-set! checks i
                      (SqlWriteColumn (field v tag) (field col strict-type) #f (field col not-null))))))
              (let-view ([all (array-slice checks)] [cols (sub-slice all 0 width)])
                (sql-write-check! cols width strict #f #t mode error-col))))))))

;; The evaluator lends no row storage to the catalog and returns an owned
;; value. The ordinary path can only borrow a schema expression. A nested
;; SELECT is permitted to cache data solely in its local tree.
(define-effect (CheckScalar [expr : (Ref SqlExpr)] [out : (Mut SqlResultCell)]) -> i32 #:call)
(define-effect (WriteExpression [expr : (Mut SqlExpr)] [out : (Mut SqlResultCell)]) -> i32 #:call)

;; Evaluate in SQL order. Drop the owned result as soon as the sink has
;; copied its payload, including on failure. The evaluator can re-enter
;; SQL without a live transaction or cursor borrow in this loop.
(define-fn (sql-write-expressions! [exprs : (Mut (Slice (OptionalBox SqlExpr) count))] [count : u64]
                                   [consume : (Fn ([v : (Ref SqlResultCell)]
                                                    [data : (Ref (Slice u8 n))] [n : u64]) -> bool)]) -> i32
  #:effects (WriteExpression)
  (for-index ([i count])
    (let* ([v (sql-null-cell)]
           [rc (let-view #:mut ([slot (slice-at exprs i)] [(xs m) (optional-box-mut-view slot)])
                 (if (= m 0) 0
                     (let-view #:mut ([expr (slice-at xs 0)]) (perform WriteExpression expr v))))])
      (when (!= rc 0) (return rc))
      (unless (let-view ([(data n) (sql-cell-bytes v)]) (consume v data n)) (return -11))))
  0)

(define-fn (private-check! [sql : (Ref (Slice u8 n))] [n : u64] [out : (Mut SqlResultCell)]) -> i32
  #:effects (WriteExpression)
  (let* ([arena (sql-ast-arena-new)] [id (sql-parse-expr! sql n arena)])
    (when (or (< id 0) (!= (field arena err) 0)) (return 11))
    (let ([slot (sql-expression arena sql n id)])
      (let-view #:mut ([(exprs m) (optional-box-mut-view slot)])
        (if (= m 0) 11
            (let-view #:mut ([expr (slice-at exprs 0)]) (perform WriteExpression expr out)))))))

(define-fn (eval-check! [check : (Ref SqlCheck)] [out : (Mut SqlResultCell)]) -> i32
  #:effects (CheckScalar WriteExpression)
  (with-view ([slot check -> expr] [source check -> source])
    (let-view ([(exprs m) (optional-box-view slot)])
      (if (> m 0)
          (let-view ([expr (slice-at exprs 0)]) (perform CheckScalar expr out))
          (let-view ([(s n) (bytes-slice source)])
            (if (= n 0) 11
                (let-view ([sql (sub-slice s 0 (- n 1))]) (private-check! sql (- n 1) out))))))))

;; Integrity checks report and continue. Writes stop at the first failure
;; without evaluating later expressions or masking evaluator errors.
(define-effect (CheckViolation [error : bool]) -> bool #:call)
(define-fn (sql-table-checks! [table : (Ref SqlTable)] [mode : i32]) -> i32
  #:effects (CheckScalar WriteExpression CheckViolation)
  (with-view ([checks table -> checks])
    (let-view ([(xs n) (vec-slice checks)])
      (loop ([i : u64 0])
        (if (< i n)
            (let* ([value (sql-null-cell)]
                   [rc (let-view ([check (slice-at xs i)]) (eval-check! check value))])
              (cond
                [(and (= rc 0) (or (= (field value tag) SQLITE_NULL) (sql-truthy? value)))
                 (recur (+! i 1))]
                [(perform CheckViolation (!= rc 0)) (recur (+! i 1))]
                [(!= rc 0) rc]
                [(= mode CONFLICT_IGNORE) 1000]
                [else 275]))
            0)))))

;; Assignment to TEXT uses the SQL value formatter, including the spelling
;; of Inf. Parse borrowed numeric text before deciding whether to copy it.
(define-fn (sql-assigned-value! [slab : (Mut Bytes)] [aff : u8] [tag : i32] [i : i64] [f : f64]
                            [data : (Ref (Slice u8 n))] [n : u64]) -> BvCell
  (let* ([raw (BvCell tag 0 0 0 (bv-num-of tag i f) 0 n)]
         [v (if (or (= aff AFF_TEXT) (= aff AFF_BLOB)) raw (bv-apply-numeric raw aff data n))]
         [off (bytes-len slab)])
    (cond
      [(and (= aff AFF_TEXT) (= tag 1)) (bv-cell-text 2 off (bytes-append-i64-text-nul! slab i))]
      [(and (= aff AFF_TEXT) (= tag 2)) (bv-cell-text 2 off (bytes-append-real-text-nul! slab f #t))]
      [(= (field v tag) 3) (bv-cell-text 2 (bytes-append-slice-nul! slab data n) n)]
      [(= (field v tag) 4) (bv-cell-blob 2 (bytes-append-slice-nul! slab data n) n)]
      [else v])))

;; Unchanged fields may borrow the input through record and index encoding.
;; A NULL overriding a NOT NULL column during REPLACE needs its default.
;; A REAL column has no -0.0.
(define-fn (sql-write-unchanged? [tag : i32] [f : f64] [aff : u8] [required : bool] [mode : i32]) -> bool
  (if (= tag (BV_TAG_NULL))
      (or (not required) (!= mode CONFLICT_REPLACE))
      (or (= tag (BV_TAG_BLOB))
          (= aff AFF_BLOB)
          (and (= tag (BV_TAG_TEXT)) (= aff AFF_TEXT))
          (and (= tag (BV_TAG_INT)) (or (= aff AFF_INTEGER) (= aff AFF_NUMERIC)))
          (and (= tag (BV_TAG_FLOAT)) (= aff AFF_REAL) (!= (f64->bits f) #x8000000000000000)))))

;; Suppress a redundant update only when the stored bytes would agree.
;; SQL equality would conflate signed zeroes or collated text.
(define-fn (sql-write-equal? [at : i32] [ai : i64] [af : f64]
                             [a : (Ref (Slice u8 n))] [n : u64]
                             [bt : i32] [bi : i64] [bf : f64]
                             [b : (Ref (Slice u8 m))] [m : u64]) -> bool
  (and (= at bt)
       (cond
         [(= at (BV_TAG_INT)) (= ai bi)]
         [(= at (BV_TAG_FLOAT)) (= (f64->bits af) (f64->bits bf))]
         [(= at (BV_TAG_NULL)) #t]
         [(or (= at (BV_TAG_TEXT)) (= at (BV_TAG_BLOB)))
          (and (= n m) (= 0 (slice-cmp-collated a n 0 n b m 0 m 0)))]
         [else #f])))

;; One entry per conflict in probe order, including the implicit rowid.
;; The width is separate since an index may repeat a column.
(define-struct WriteConflict #:layout c [id : i64] [mask : u64] [width : u64] [pk : Bytes])
(define-struct SqlWriteConflicts #:layout c [entries : (Vec WriteConflict)])

(define-fn (sql-conflicts-new) -> SqlWriteConflicts
  (SqlWriteConflicts (vec-new #:types (WriteConflict))))

(define-fn (sql-conflicts-count [hits : (Ref SqlWriteConflicts)]) -> u64
  (with-view ([entries hits -> entries]) (vec-len entries)))

(define-fn (column-set [cols : (Ref (Slice i32 n))] [n : u64]) -> u64
  (when (> n 16) (return 0))
  (loop ([i : u64 0] [mask : u64 0]) #:invariant (<= i n)
    (if (< i n)
        (let ([c (zext u64 (slice-ref cols i))])
          (if (>= c 64) 0 (recur (+! i 1) (bitor mask (shl 1 c)))))
        mask)))

(define-fn (sql-write-cols-equal? [a : (Ref (Slice i32 n))]
                                  [b : (Ref (Slice i32 n))] [n : u64]) -> bool
  (let ([mask (column-set a n)]) (and (!= mask 0) (= mask (column-set b n)))))

(define-fn (add-conflict-pk! [hits : (Mut SqlWriteConflicts)] [id : i64]
                             [mask : u64] [width : u64] [pk : Bytes]) -> bool
  (with-view #:mut ([entries hits -> entries])
    (vec-push! entries (WriteConflict id mask width pk)))
  #t)

(define-fn (add-conflict! [hits : (Mut SqlWriteConflicts)] [id : i64]
                          [mask : u64] [width : u64]) -> bool
  (add-conflict-pk! hits id mask width (bytes-empty)))

(define-fn (sql-conflict-primary! [hits : (Mut SqlWriteConflicts)] [tx : (Mut TxState)]
                                   [tid : u32] [id : i64] [pk : i32]) -> bool
  (when (or (< pk -1) (>= pk 64)) (return #f))
  (let ([found (sql-write-present tx tid id)])
    (cond
      [(< found 0) #f]
      [(= found 0) #t]
      [(= pk -1) (add-conflict! hits id 0 0)]
      [else (add-conflict! hits id (shl 1 (zext u64 pk)) 1)])))

(define-fn (sql-conflict-clustered-pk! [hits : (Mut SqlWriteConflicts)] [tx : (Mut TxState)]
                                       [cid : u32] [pk : (Ref Bytes)]
                                       [cols : (Ref (Slice i32 n))] [n : u64]) -> bool
  (let ([mask (column-set cols n)])
    (when (or (= n 0) (= mask 0) (bytes-is-empty pk)) (return #f))
    (let ([found (sql-write-present-pk tx cid pk)])
      (cond
        [(< found 0) #f]
        [(= found 0) #t]
        [else (add-conflict-pk! hits 0 mask n (bytes-clone pk))]))))

(define-fn (sql-conflict-index! [hits : (Mut SqlWriteConflicts)] [id : i64]
                                [cols : (Ref (Slice i32 n))] [n : u64]) -> bool
  (let ([mask (column-set cols n)])
    (and (!= mask 0) (add-conflict! hits id mask n))))

(define-fn (sql-conflict-index-pk! [hits : (Mut SqlWriteConflicts)] [pk : (Ref Bytes)]
                                   [cols : (Ref (Slice i32 n))] [n : u64]) -> bool
  (let ([mask (column-set cols n)])
    (and (!= mask 0) (add-conflict-pk! hits 0 mask n (bytes-clone pk)))))

;; Start each clause at zero. If its WHERE predicate rejects a candidate,
;; resume at the following index. An empty conflict target accepts all.
(define-fn (sql-conflict-next-pk! [hits : (Ref SqlWriteConflicts)]
                                  [cols : (Ref (Slice i32 n))] [n : u64]
                                  [cursor : (Mut u64)] [id : (Mut i64)]
                                  [out-pk : (Mut Bytes)]) -> bool
  (let ([mask (column-set cols n)])
    (when (and (> n 0) (= mask 0)) (return #f))
    (with-view ([entries hits -> entries])
      (let-view ([(items count) (vec-slice entries)])
        (loop ([i : u64 (deref cursor)])
          (if (>= i count)
              #f
              (let-view ([hit (slice-at items i)])
                (if (or (= n 0) (and (= n (field hit width)) (= mask (bitand mask (field hit mask)))))
                    (begin
                      (mut-set! cursor (+! i 1))
                      (mut-set! id (field hit id))
                      (bytes-clear! out-pk)
                      (with-view ([hpk hit -> pk])
                        (when (> (bytes-len hpk) 0)
                          (bytes-append! out-pk hpk)))
                      #t)
                    (recur (+! i 1))))))))))

(define-fn (sql-conflict-next! [hits : (Ref SqlWriteConflicts)]
                               [cols : (Ref (Slice i32 n))] [n : u64]
                               [cursor : (Mut u64)] [id : (Mut i64)]) -> bool
  (let ([dummy (bytes-empty)])
    (sql-conflict-next-pk! hits cols n cursor id dummy)))
