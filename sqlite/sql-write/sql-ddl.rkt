#lang bedrock

;; Schema mutations are staged on the caller's private snapshot. The caller
;; rolls the statement back and discards its unpublished catalog on error.
(require bedrock/std/vec "../common/bytes.rkt" "../storage/mvcc.rkt" "../sql-core/sql-table.rkt" "../sql-core/sql-index.rkt"
         "../sql-core/sql-catalog.rkt" "../sql-rows/sql-schema.rkt" "sql-write-rowid.rkt"
         (only-in "../format/cow-format.rkt" COW_IDX_FLAG_WITHOUT_ROWID_SEC)
         (only-in "../sql-core/sql-collation.rkt" SqlCollations)
         (only-in "../runtime/sql-rows.rkt" SqlCollate)
         (only-in "../sql-rows/sql-write-bulk.rkt" WriteInterrupted))
(provide sql-ddl-create! sql-ddl-update! sql-ddl-drop! sql-ddl-drop-index!
         sql-ddl-drop-table-indexes! sql-ddl-rebuild-autoindexes!
         sql-ddl-put-definition! sql-ddl-drop-definition!)

(define-fn (sql-ddl-create! [eng : (Ref DbEngine)] [tx : (Mut TxState)] [t : (Ref SqlTable)]
                             [indexes : (Mut SqlIndexes)]) -> i32
  (let* ([name (with-view ([b t -> lower-name]) (schema-contents b))]
         [sql (with-view ([b t -> sql]) (schema-contents b))]
         [empty (bytes-empty)])
    ;; The low-level calls are idempotent. Never attach a new table
    ;; or automatic constraint to a slot owned by another object.
    (when (>= (tx-find-table tx name) 0) (return -2))
    (let ([tid (tx-stage-create-table! eng tx name sql)]
          [without (!= (field (field t layout) without-rowid) 0)])
      (when (< tid 0) (return -1))
      (if (handle (sql-index-autos! indexes t #f)
            [(AutoIndex key legacy pk)
             (if (>= (tx-find-index tx key) 0) -1
                 (cond
                   [(and without pk)
                    (tx-stage-create-clustered-index! eng tx (zext u32 tid) key empty)]
                   [without
                    (tx-stage-create-index-flags! eng tx (zext u32 tid)
                                                  (COW_IDX_FLAG_WITHOUT_ROWID_SEC) key empty)]
                   [else
                    (tx-stage-create-index! eng tx (zext u32 tid) key empty)]))]
            [(LegacyChoice old next) #f])
          tid -2))))

(define-fn (sql-ddl-update! [tx : (Mut TxState)] [tid : u32] [t : (Ref SqlTable)]) -> bool
  (let ([sql (with-view ([b t -> sql]) (schema-contents b))])
    (tx-stage-update-schema! tx tid sql)))

(define-fn (sql-ddl-put-definition! [eng : (Ref DbEngine)] [tx : (Mut TxState)]
                                     [d : (Mut SqlDefinitions)] [x : SqlDefinition]) -> i32
  (let ([tid (with-view ([slot x -> slot] [source x -> sql])
               (if (>= (tx-find-table tx slot) 0) -2
                   (let ([sql (schema-contents source)]) (tx-stage-create-table! eng tx slot sql))))])
    (when (< tid 0) (return (if (= tid -2) 1 13)))
    (sql-definition-put! d x)
    0))

(define-fn (sql-ddl-drop-definition! [tx : (Mut TxState)] [d : (Mut SqlDefinitions)]
                                     [x : (Ref SqlDefinition)]) -> bool
  (with-view ([slot x -> slot] [name x -> name])
    (and (tx-stage-drop-table! tx slot)
         (let-view ([(s n) (bytes-slice name)])
           (and (> n 0) (let-view ([id (sub-slice s 0 (- n 1))])
                         (= (sql-definition-drop! d id (- n 1) #f) 1)))))))

(define-fn (sql-ddl-drop-index! [tx : (Mut TxState)] [d : (Mut SqlIndexes)]
                                [im : (Ref SqlIndex)]) -> bool
  (let ([name (with-view ([label im -> lower-name]) (schema-contents label))])
    (and (not (field im is-autoindex)) (tx-stage-drop-index! tx name)
         (let-view ([(id n) (bytes-slice name)]) (= (sql-index-drop! d id n #f) 1)))))

;; Dropping the table slot also drops every physical index for its id in
;; MVCC, including during savepoint replay. Triggers have their own slots.
(define-fn (sql-ddl-drop! [tx : (Mut TxState)] [t : (Ref SqlTable)]
                          [indexes : (Mut SqlIndexes)] [triggers : (Mut SqlDefinitions)]
                          [sequence : i32]) -> bool
  (let* ([name (with-view ([b t -> lower-name]) (schema-contents b))]
         [count (sql-definitions-count triggers)])
    (loop ([i : i32 0])
      (when (< i count)
        (unless (sql-definition-at triggers i
                  (lambda (tr)
                    (with-view ([table tr -> tbl-name] [slot tr -> slot])
                      (or (let-view ([(id n) (bytes-slice name)]) (not (schema-identifier=? table id n)))
                          (tx-stage-drop-table! tx slot)))) #f)
          (return #f))
        (recur (+ i 1))))
    (unless (tx-stage-drop-table! tx name) (return #f))
    (let-view ([(id n) (bytes-slice name)])
      (ignore (sql-index-drop! indexes id n #t))
      (ignore (sql-definition-drop! triggers id n #t))
      (when (>= sequence 0) (ignore (sql-sequence-drop! tx sequence id n))))
    #t))

(define-fn (sql-ddl-drop-table-indexes! [tx : (Mut TxState)] [t : (Ref SqlTable)]
                                        [indexes : (Mut SqlIndexes)]) -> bool
  (let ([count (sql-schema-indexes-count indexes)])
    (loop ([i : i32 0])
      (when (< i count)
        (unless (sql-index-at indexes i
                  (lambda (im)
                    (if (and (not (field im is-clustered-pk))
                             (with-view ([tbl im -> tbl-lower] [name t -> lower-name]) (bytes-eq tbl name)))
                        (let ([key (with-view ([k im -> lower-name]) (schema-contents k))])
                          (tx-stage-drop-index! tx key))
                        #t))
                  #f)
          (return #f))
        (recur (+ i 1))))
    (sql-index-drop-table-non-clustered! indexes t)
    #t))

(define-fn (sql-ddl-rebuild-autoindexes! [eng : (Ref DbEngine)] [tx : (Mut TxState)]
                                         [tid : u32] [t : (Ref SqlTable)]
                                         [indexes : (Mut SqlIndexes)]
                                         [registry : (Ref SqlCollations)]) -> i32
  #:effects (WriteInterrupted SqlCollate)
  (let ([count (sql-schema-indexes-count indexes)])
    (loop ([i : i32 0])
      (when (< i count)
        (unless (sql-index-at indexes i
                  (lambda (im)
                    (if (and (field im is-autoindex)
                             (not (field im is-clustered-pk))
                             (with-view ([tbl im -> tbl-lower] [name t -> lower-name])
                               (bytes-eq tbl name)))
                        (let ([key (with-view ([k im -> lower-name]) (schema-contents k))])
                          (tx-stage-drop-index! tx key))
                        #t))
                  #f)
          (return 13))
        (recur (+ i 1)))))
  (sql-index-drop-table-autos! indexes t)
  (let ([pending (sql-schema-indexes-new)])
    (unless (handle (sql-index-autos! pending t #f)
              [(AutoIndex key legacy pk) 0]
              [(LegacyChoice old next) #f])
      (return 1))
    (let ([n (sql-schema-indexes-count pending)])
      (loop ([i : i32 0])
        (if (< i n)
            (let ([im (sql-index-at pending i (lambda (x) (sql-index-clone x)) (sql-index-empty))])
              (if (field im is-clustered-pk)
                  (recur (+ i 1))
                  (let ([rc (sql-schema-populate! eng tx tid t im registry)])
                    (if (!= rc 0)
                        (if (and (= rc 2067) (field im is-pk-autoindex)) 1555 rc)
                        (begin
                          (sql-index-put! indexes im)
                          (recur (+ i 1)))))))
            0)))))
