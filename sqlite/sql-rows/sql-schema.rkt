#lang bedrock

;; Bind the catalog directly to the query planner and the DDL transaction.
;; Column ids and default storage classes come from the same snapshot.
(require bedrock/std/vec "../common/bytes.rkt" "../storage/mvcc.rkt" "../sql-core/sql-table.rkt" "../sql-core/sql-index.rkt"
         "../sql-core/sql-catalog.rkt" "../sql-core/sql-plan-meta.rkt" "sql-bind.rkt"
         "sql-write-batch.rkt" "sql-write-ddl.rkt"
         (only-in "../sql-core/sql-collation.rkt" SqlCollations sql-column-collation)
         (only-in "../grammar/sql-parser-ast.rkt" COLL_CUSTOM_UNRESOLVED IDX_KIND_BTREE RICH_NONE)
         (only-in "../runtime/sql-rows.rkt" SqlCollate)
         (only-in "sql-write-bulk.rkt" WriteInterrupted)
         (only-in "sql-write-scan.rkt" sql-write-table-new)
         (only-in "../sql-core/sql-plan.rkt" SqlPlan sql-plan-index! sql-plan-clustered!))
(provide sql-schema-lossless? sql-schema-covers? sql-schema-plan!
         sql-schema-populate! sql-schema-bind-batch! sql-schema-copy! sql-schema-check-drop!)

(define-fn (index-column [t : (Ref SqlTable)] [im : (Ref SqlIndex)] [k : u64]) -> SqlIndexColumn
  (when (or (>= k 16) (>= k (zext u64 (field im ncols))))
    (return (SqlIndexColumn -1 0 0 #f 0)))
  (let ([ci (array-ref (field im col-idxs) k)] [coll (array-ref (field im colls) k)]
        [desc (array-ref (field im desc) k)])
    (with-view ([fields t -> cols])
      (vec-with-ref fields (zext u64 ci)
        (lambda (c)
          (let ([tag (if (field c has-default) (trunc u8 (field (field c default-val) tag)) 0)])
            (SqlIndexColumn ci (field c affinity) coll desc tag)))
        (SqlIndexColumn -1 0 coll desc 0)))))

(define-fn (index-fields [t : (Ref SqlTable)] [im : (Ref SqlIndex)]) -> (Array SqlIndexColumn 16)
  (let ([columns (array-repeat (SqlIndexColumn -1 0 0 #f 0) 16)]
        [n (min 16 (zext u64 (field im ncols)))])
    (for-index ([k n])
      (array-set! columns k (index-column t im k)))
    columns))

(define-fn (sql-schema-lossless? [t : (Ref SqlTable)] [im : (Ref SqlIndex)] [k : i32]) -> bool
  (let ([col (index-column t im (zext u64 k))])
    (and (sql-column-lossless? col)
         (with-view ([fields t -> cols])
           (vec-with-ref fields (zext u64 (field col col))
             (lambda (c) (= (field c rich-type) RICH_NONE))
             #f)))))

(define-fn (rich-mask [t : (Ref SqlTable)]) -> u64
  (var [mask : u64 0])
  (with-view ([fields t -> cols])
    (let-view ([(cs n) (vec-slice fields)])
      (for-index ([i (min n 64)])
        (let-view ([c (slice-at cs i)])
          (when (!= (field c rich-type) RICH_NONE)
            (set! mask (bitor mask (shl 1 i))))))))
  mask)

(define-fn (pk-fields [t : (Ref SqlTable)]) -> (Array SqlIndexColumn 16)
  (let ([columns (array-repeat (SqlIndexColumn -1 0 0 #f 0) 16)]
        [layout (field t layout)]
        [n (min 16 (zext u64 (field (field t layout) n-pk-cols)))])
    (with-view ([fields t -> cols])
      (for-index ([k n])
        (let* ([ci (array-ref (field layout pk-cols) k)]
               [explicit (!= (array-ref (field layout pk-has-explicit-coll) k) 0)]
               [pcoll (array-ref (field layout pk-colls) k)]
               [desc (!= (array-ref (field layout pk-desc) k) 0)])
          (array-set! columns k
            (vec-with-ref fields (zext u64 ci)
              (lambda (c)
                (let ([tag (if (field c has-default) (trunc u8 (field (field c default-val) tag)) 0)]
                      [coll (if explicit pcoll (field c collation))])
                  (SqlIndexColumn ci (field c affinity) coll desc tag)))
              (SqlIndexColumn -1 0 pcoll desc 0))))))
    columns))

(define-fn (sql-schema-covers? [t : (Ref SqlTable)] [im : (Ref SqlIndex)] [needed : u64]) -> bool
  (let ([n (zext u64 (field im ncols))] [width (field (field t layout) ncols)])
    (when (or (!= (field im index-kind) IDX_KIND_BTREE)
              (field im is-clustered-pk)
              (field im is-partial)
              (> n 16) (< (field im engine-idx-id) 0) (> (zext u64 width) 64)) (return #f))
    (let ([columns (index-fields t im)] [pk (field (field t layout) int-pk-col)]
          [non-rich (bitnot (rich-mask t))])
      (let-view ([all (array-slice columns)] [cols (sub-slice all 0 n)])
        (let ([cov (if (!= (field (field t layout) without-rowid) 0)
                       (let ([pcols (pk-fields t)]
                             [npk (min 16 (zext u64 (field (field t layout) n-pk-cols)))])
                         (let-view ([pall (array-slice pcols)] [ps (sub-slice pall 0 npk)])
                           (sql-index-coverage-pk cols n ps npk width -1)))
                       (sql-index-coverage cols n width pk))])
          (= (bitand (bitand cov non-rich) needed) needed))))))

(define-fn (sql-schema-plan! [p : (Mut SqlPlan)] [t : (Ref SqlTable)] [im : (Ref SqlIndex)]) -> bool
  (let ([n (zext u64 (field im ncols))])
    (when (or (!= (field im index-kind) IDX_KIND_BTREE) (field im is-partial) (= n 0) (> n 16)) (return #f))
    (when (field im is-clustered-pk)
      (sql-plan-clustered! p (field im engine-idx-id)))
    (let ([columns (index-fields t im)])
      (let-view ([all (array-slice columns)] [cols (sub-slice all 0 n)])
        (sql-plan-index! p (field im engine-idx-id) (field im is-unique) cols n)))))

(define-fn (sql-schema-populate! [eng : (Ref DbEngine)] [tx : (Mut TxState)]
                                 [tid : u32] [t : (Ref SqlTable)] [im : (Mut SqlIndex)]
                                 [registry : (Ref SqlCollations)]) -> i32
  #:effects (WriteInterrupted SqlCollate)
  (let ([n (zext u64 (field im ncols))] [tm (sql-write-table-new tid (field (field t layout) int-pk-col))])
    (when (or (= n 0) (> n 16) (not (sql-bind-fields! tm t))) (return 11))
    (let ([columns (index-fields t im)])
      ;; Resolve into local descriptors only. Negative results identify
      ;; the missing declared collation by its one-based column number.
      (for-index ([k n])
        (let* ([col (array-ref columns k)] [ci (field col col)])
          (when (= (field col coll) COLL_CUSTOM_UNRESOLVED)
            (when (or (< ci 0) (>= ci 64)) (return 11))
            (let ([id (sql-column-collation registry t ci)])
              (when (= id COLL_CUSTOM_UNRESOLVED) (return (- -1 ci)))
              (set-field! col coll id)
              (array-set! columns k col)))))
      (let ([id (with-view ([key im -> lower-name] [source im -> sql] [wterms im -> where-terms])
                  (let-view ([all (array-slice columns)] [cols (sub-slice all 0 n)]
                             [(a na) (bytes-slice key)] [(b nb) (bytes-slice source)])
                    (if (= na 0) -11
                        (let ([sl (if (> nb 0) (- nb 1) 0)])
                          (let-view ([name (sub-slice a 0 (- na 1))] [sql (sub-slice b 0 sl)])
                            (sql-populate-index-partial! eng tx tm cols n (field im is-unique)
                                                         (and (field im is-pk-autoindex) (!= (field (field t layout) without-rowid) 0))
                                                         wterms
                                                         name (- na 1) sql sl))))))])
        (when (< id 0) (return (- 0 id)))
        (set-field! im engine-idx-id id)
        0))))

;; The destination may have a different table id or index layout. Bind
;; every live index, even when the table has more indexes than columns.
(define-fn (sql-schema-bind-batch! [batch : (Mut SqlWriteBatch)] [tid : u32]
                                   [t : (Ref SqlTable)] [indexes : (Ref SqlIndexes)]) -> bool
  (let ([cid (if (!= (field (field t layout) without-rowid) 0)
                 (sql-table-clustered-idx indexes t) -1)])
    (when (and (!= (field (field t layout) without-rowid) 0) (< cid 0)) (return #f))
    (with-view ([layout t -> layout])
      (unless (sql-batch-bind-clustered! batch 0 tid cid (zext u32 (field layout ncols)) (field layout int-pk-col))
        (return #f))))
  (let* ([matches (sql-table-indexes indexes t)] [n (sql-schema-indexes-count matches)])
    (when (= n 0) (return #t))
    (unless (sql-bind-batch! batch 0 t) (return #f))
    (loop ([i : i32 0])
      (or (>= i n)
          (and (sql-index-at matches i
                 (lambda (im)
                   (if (or (!= (field im index-kind) IDX_KIND_BTREE) (field im is-clustered-pk))
                       #t
                       (let ([width (zext u64 (field im ncols))])
                         (and (<= width 16)
                              (let-view ([c (array-slice (field im col-idxs))]
                                         [a (array-slice (field im colls))]
                                         [d (array-slice (field im desc))]
                                         [cols (sub-slice c 0 width)] [colls (sub-slice a 0 width)]
                                         [desc (sub-slice d 0 width)])
                                (sql-batch-index! batch 0 (zext u32 (field im engine-idx-id))
                                                  cols colls desc width))
                              (or (not (field im is-partial))
                                  (with-view ([terms im -> where-terms])
                                    (sql-batch-where! batch 0 terms))))))) #f)
               (recur (+ i 1)))))))

(define-fn (sql-schema-copy! [eng : (Ref DbEngine)] [tx : (Mut TxState)] [old : u32]
                             [tid : u32] [t : (Ref SqlTable)] [indexes : (Ref SqlIndexes)]) -> i32
  (let ([batch (sql-batch-visible tx old)])
    (if (sql-schema-bind-batch! batch tid t indexes) (sql-batch-replay! batch eng tx) 11)))

(define-fn (sql-schema-check-drop! [tx : (Mut TxState)] [tid : u32]
                                   [child : (Ref SqlTable)] [parent : (Ref SqlTable)]
                                   [explicit-tx : bool] [defer-all : bool] [deferred : (Mut bool)]) -> i32
  #:effects (WriteInterrupted)
  (let* ([width (zext u64 (field (field child layout) ncols))]
         [rules (sql-drop-rules-new width)])
    (var [valid : bool #t])
    (with-view ([keys child -> fks] [name parent -> lower-name])
      (let-view ([(items n) (vec-slice keys)])
        (for-index ([i n])
          (let-view ([fk (slice-at items i)])
            (when (with-view ([target fk -> parent-lower]) (bytes-eq name target))
              (let ([count (zext u64 (field fk n-cols))]
                    [later (and explicit-tx (or defer-all (field fk initially-deferred)))])
                (unless (and (<= count 16)
                             (let-view ([all (array-slice (field fk child-cols))]
                                        [cols (sub-slice all 0 count)])
                               (sql-drop-key! rules cols count later)))
                  (set! valid #f))))))))
    (unless valid (return 11))
    (when (= (field rules columns) 0) (return 0))
    (let ([tm (sql-write-table-new tid (field (field child layout) int-pk-col))])
      (if (sql-bind-fields! tm child) (sql-drop-check! tx tm rules deferred) 11))))
