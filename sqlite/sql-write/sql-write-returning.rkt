#lang bedrock

;; RETURNING keeps a projection of column and syntax indices. Stars read
;; the candidate directly. Only explicit expressions need the evaluator.
(require bedrock/std/vec bedrock/std/optional-box bedrock/std/cstring
         "../sql-core/sql-results.rkt" "../sql-core/sql-result-columns.rkt"
         (only-in "../sql-core/sql-tree.rkt" SqlExpr SqlItem sql-expression-name)
         (only-in "../sql-core/sql-plan-columns.rkt" SqlProjection SqlProjectionSlot
                  sql-projection-input! sql-projection-item!)
         (only-in "../sql-rows/sql-write-check.rkt" WriteExpression)
         (only-in "../grammar/sql-parser-ast.rkt" AFF_NONE COLL_BINARY SQLITE_TEXT SQLITE_BLOB))

(provide ReturningType sql-returning-bind! sql-returning-row!)

;; The metadata resolver gets a scope with caching disabled. The caller
;; supplies an independent owned result name and an unqualified column.
(define-effect (ReturningType [expr : (Ref SqlExpr)] [out : (Mut SqlResultColumn)]) -> Unit #:call)

(define-fn (item-column! [it : (Ref SqlItem)] [dst : (Mut SqlResultColumn)]) -> bool
  #:effects (ReturningType)
  (with-view ([expr it -> expr] [alias it -> alias])
    (let-view ([(xs m) (optional-box-view expr)])
      (and (> m 0)
           (let-view ([e (slice-at xs 0)])
             (mut-set! dst (SqlResultColumn (cstring-null) (sql-expression-name e alias)
                                             AFF_NONE COLL_BINARY #f #f))
             (perform ReturningType e dst)
             #t)))))

(define-fn (returning-column! [slot : SqlProjectionSlot]
                               [cols : (Ref (Slice SqlResultColumn width))] [width : u64]
                               [items : (Ref (Slice SqlItem count))] [count : u64]
                               [dst : (Mut SqlResultColumn)]) -> bool
  #:effects (ReturningType)
  (if (>= (field slot source) 0)
      (let ([k (zext u64 (field slot source))])
        (and (< k width)
             (let-view ([c (slice-at cols k)])
               (with-view ([name c -> name])
                 (mut-set! dst (SqlResultColumn (cstring-null) (cstring-clone name)
                                                 (field c affinity) (field c collation) #f #f))
                 #t))))
      (let ([k (zext u64 (field slot item))])
        (and (< k count) (let-view ([it (slice-at items k)]) (item-column! it dst))))))

(define-fn (sql-returning-bind! [map : (Mut SqlProjection)]
                                 [cols : (Ref (Slice SqlResultColumn width))] [width : u64]
                                 [items : (Ref (Slice SqlItem count))] [count : u64]
                                 [out : (Mut SqlResultColumns)] [bad : (Mut u64)]) -> i32
  #:effects (ReturningType)
  (for-index ([i width])
    (let-view ([c (slice-at cols i)])
      (with-view ([table c -> table])
        (let-view ([(t n) (cstring-view table)] [empty (sub-slice t 0 0)])
          (sql-projection-input! map t n (not (cstring-null? table)) empty 0 #f (field c hidden))))))
  (for-index ([i count])
    (let ([rc (let-view ([it (slice-at items i)])
                (with-view ([table it -> star-tbl])
                  (let-view ([(t n) (cstring-view table)] [empty (sub-slice t 0 0)])
                    (sql-projection-item! map (field it is-star) t n (not (cstring-null? table))
                                          empty 0 #f #f))))])
      (when (< rc 0) (mut-set! bad i) (return rc))))
  (with-view ([slots map -> slots])
    (let-view ([(xs n) (vec-slice slots)])
      (sql-columns-init! out n)
      (with-view #:mut ([values out -> values])
        (let-view #:mut ([(dst size) (boxed-slice-mut-view values)])
          (loop ([i : u64 0]) #:invariant (<= i n)
            (cond
              [(= i n) (trunc i32 n)]
              [(or (>= i size)
                   (not (let-view #:mut ([c (slice-at dst i)])
                          (returning-column! (slice-ref xs i) cols width items count c)))) -3]
              [else (recur (+! i 1))])))))))

;; A candidate may borrow bytes from a cursor or a statement parameter.
;; Result cells must outlive both, including a zero length TEXT or BLOB.
(define-fn (copy-cell [v : (Ref SqlResultCell)]) -> SqlResultCell
  (let ([tag (field v tag)] [subtype (field v subtype)])
    (if (or (= tag SQLITE_TEXT) (= tag SQLITE_BLOB))
        (let-view ([(s n) (sql-cell-bytes v)]) (sql-result-copy tag subtype s n))
        (SqlResultCell tag #f subtype #f (field v num)
                       (vec-into-boxed-slice (vec-new #:types (u8)))))))

(define-fn (returning-cell! [slot : SqlProjectionSlot]
                             [values : (Ref (Slice SqlResultCell width))] [width : u64]
                             [items : (Mut (Slice SqlItem count))] [count : u64]
                             [dst : (Mut SqlResultCell)]) -> i32
  #:effects (WriteExpression)
  (if (>= (field slot source) 0)
      (let ([k (zext u64 (field slot source))])
        (if (>= k width) -11
            (let-view ([v (slice-at values k)]) (mut-set! dst (copy-cell v)) 0)))
      (let ([k (zext u64 (field slot item))])
        (if (>= k count) -11
            (let-view #:mut ([it (slice-at items k)] [slot (field it expr)]
                             [(xs m) (optional-box-mut-view slot)])
              (if (= m 0) -11
                  (let-view #:mut ([e (slice-at xs 0)]) (perform WriteExpression e dst))))))))

;; A failed expression drops the entire partial row. A successful row
;; transfers to the statement only after the last callback has returned.
(define-fn (sql-returning-row! [map : (Ref SqlProjection)]
                                [values : (Ref (Slice SqlResultCell width))] [width : u64]
                                [items : (Mut (Slice SqlItem count))] [count : u64]
                                [id : i64] [out : (Mut SqlResultRow)]) -> i32
  #:effects (WriteExpression)
  (with-view ([slots map -> slots])
    (let-view ([(xs n) (vec-slice slots)])
      (let* ([row (sql-result-row-new n)]
             [rc (with-view #:mut ([cells row -> values])
                   (let-view #:mut ([(dst size) (boxed-slice-mut-view cells)])
                     (loop ([i : u64 0]) #:invariant (<= i n)
                       (cond
                         [(= i n) 0]
                         [(>= i size) -11]
                         [else
                          (let ([result (let-view #:mut ([cell (slice-at dst i)])
                                          (returning-cell! (slice-ref xs i) values width
                                                           items count cell))])
                            (if (= result 0) (recur (+! i 1)) result))]))))])
        (when (= rc 0)
          (set-field! row rowid id)
          (set-field! row has-rowid (field map has-rowid))
          (mut-set! out row))
        rc))))
