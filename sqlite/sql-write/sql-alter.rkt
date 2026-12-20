#lang bedrock

;; A rename reads the old catalog and writes a distinct, private one. Keep
;; the old snapshot alive for the entire operation. Reparse one changed
;; object at a time, without retaining a second list of SQL strings.
(require bedrock/std/vec bedrock/std/bytes-sugar "../common/bytes.rkt" "../storage/mvcc.rkt" "../sql-core/sql-catalog.rkt" "../sql-core/sql-table.rkt"
         "../sql-core/sql-index.rkt" "../grammar/sql-rename.rkt" "../sql-rows/sql-schema.rkt" "sql-ddl.rkt"
         (only-in "../grammar/sql-parser-ast.rkt" GEN_STORED GEN_VIRTUAL SQLITE_NULL IDX_KIND_BTREE)
         (only-in "../sql-rows/sql-write-check.rkt" sql-write-accepts?)
         (only-in "../sql-core/sql-collation.rkt" SqlCollations)
         (only-in "../runtime/sql-rows.rkt" SqlCollate)
         (only-in "../sql-rows/sql-write-bulk.rkt" WriteInterrupted))
(provide sql-alter-dependencies! sql-add-source! sql-add-check!)

(define-struct AlterTarget #:layout c
  [table : Bytes] [before : Bytes] [after : Bytes] [column : i32] [tid : u32])

(define-fn (spelling [t : (Ref SqlTable)] [ci : i32]) -> Bytes
  (if (< ci 0)
      (with-view ([name t -> name]) (schema-contents name))
      (with-view ([cols t -> cols])
        (vec-with-ref cols (zext u64 ci)
          (lambda (c) (with-view ([name c -> name]) (schema-contents name))) (bytes-empty)))))

(define-fn (on-table? [target : (Ref AlterTarget)] [name : (Ref Bytes)]) -> bool
  (with-view ([table target -> table])
    (let-view ([(id n) (bytes-slice table)]) (schema-identifier=? name id n))))

(define-fn (rewrite! [target : (Ref AlterTarget)] [sql : (Ref Bytes)] [same : bool]
                     [mode : i32] [out : (Mut Bytes)]) -> bool
  (with-view ([table target -> table] [before target -> before] [after target -> after])
    (let-view ([(raw n) (bytes-slice sql)] [(t tn) (bytes-slice table)]
               [(old no) (bytes-slice before)] [(name nn) (bytes-slice after)])
      (and (> n 0)
           (let-view ([s (sub-slice raw 0 (- n 1))])
             (sql-rename! s (- n 1) mode same t tn old no name nn out))))))

(define-fn (rebuild-index! [eng : (Ref DbEngine)] [tx : (Mut TxState)] [t : (Ref SqlTable)]
                            [target : (Ref AlterTarget)] [im : (Ref SqlIndex)] [registry : (Ref SqlCollations)]
                            [d : (Mut SqlIndexes)] [err : (Mut (Slice u8 cap))] [cap : u64]) -> i32
  #:effects (WriteInterrupted SqlCollate)
  (when (or (field im is-autoindex)
            (!= (field im index-kind) IDX_KIND_BTREE)
            (not (with-view ([table im -> tbl-name]) (on-table? target table)))) (return 0))
  (let ([column (>= (field target column) 0)] [sql (bytes-empty)])
    (unless (with-view ([source im -> sql])
              (rewrite! target source #t (if column INDEX_COLUMN ON_NAME) sql))
      (return (if column 0 1)))
    (let ([next (let-view ([(s n) (bytes-slice sql)])
                  (if (= n 0) (sql-index-empty)
                      (let-view ([text (sub-slice s 0 (- n 1))])
                        (sql-index-parse text (- n 1) err cap))))])
      (when (= (field next ncols) 0) (return 1))
      (unless (sql-index-bind! next t err cap) (return 1))
      (when (and column (not (sql-ddl-drop-index! tx d im))) (return 13))
      (let ([rc (sql-schema-populate! eng tx (field target tid) t next registry)])
        (when (= rc 0) (sql-index-put! d next))
        rc))))

(define-fn (rewrite-trigger! [eng : (Ref DbEngine)] [tx : (Mut TxState)] [target : (Ref AlterTarget)]
                             [tr : (Ref SqlDefinition)] [d : (Mut SqlDefinitions)]
                             [err : (Mut (Slice u8 cap))] [cap : u64]) -> i32
  (let ([column (>= (field target column) 0)] [sql (bytes-empty)]
        [same (with-view ([table tr -> tbl-name]) (on-table? target table))])
    (unless (or same column) (return 0))
    (unless (with-view ([source tr -> sql])
              (rewrite! target source same (if column TRIGGER_COLUMN ON_NAME) sql))
      (return (if column 0 1)))
    (let* ([text (schema-contents sql)]
           [next (let-view ([(s n) (bytes-slice text)]) (sql-parse-definition s n #f err cap))])
      (when (= (bytes-len (field next name)) 0) (return 1))
      (if column
          ;; Retain trigger order even when only some triggers mention
          ;; the renamed column. The trigger name and slot are unchanged.
          (let ([id (with-view ([slot tr -> slot]) (tx-find-table tx slot))])
            (when (or (< id 0) (not (tx-stage-update-schema! tx (zext u32 id) text))) (return 13))
            (sql-definition-put! d next)
            0)
          (sql-ddl-put-definition! eng tx d next)))))

;; For RENAME TABLE the replacement table and its automatic indexes were
;; already populated. For RENAME COLUMN only affected keys are rebuilt.
(define-fn (sql-alter-dependencies! [eng : (Ref DbEngine)] [tx : (Mut TxState)]
                                    [old : (Ref SqlTable)] [t : (Ref SqlTable)] [tid : u32] [ci : i32]
                                    [from-indexes : (Ref SqlIndexes)] [from-triggers : (Ref SqlDefinitions)]
                                    [indexes : (Mut SqlIndexes)] [triggers : (Mut SqlDefinitions)]
                                    [registry : (Ref SqlCollations)]
                                    [err : (Mut (Slice u8 cap))] [cap : u64]) -> i32
  #:effects (WriteInterrupted SqlCollate)
  (if (< ci 0)
      (unless (sql-ddl-drop! tx old indexes triggers -1) (return 13))
      (sql-index-rename! indexes t ci))
  (let ([target (AlterTarget (spelling old -1) (spelling old ci) (spelling t ci) ci tid)])
    (var [rc : i32 0])
    (with-view ([items from-indexes -> entries])
      (let-view ([(xs n) (vec-slice items)])
        (for-index ([i n])
          (when (= rc 0)
            (let-view ([entry (slice-at xs i)] [im (shared-deref entry)])
              (set! rc (rebuild-index! eng tx t target im registry indexes err cap)))))))
    (with-view ([items from-triggers -> entries])
      (let-view ([(xs n) (vec-slice items)])
        (for-index ([i n])
          (when (= rc 0)
            (let-view ([entry (slice-at xs i)] [tr (shared-deref entry)])
              (set! rc (rewrite-trigger! eng tx target tr triggers err cap)))))))
    rc))

;; Splice at the delimiter after the last column, before any table
;; constraints. A parenthesis in a literal or comment cannot be the cut.
(define-fn (sql-add-source! [t : (Ref SqlTable)] [column : (Ref (Slice u8 n))] [n : u64]
                            [out : (Mut Bytes)]) -> bool
  (let ([end (field (field t layout) column-end)])
    (with-view ([source t -> sql])
      (let-view ([(s len) (bytes-slice source)])
        (and (< end len) (or (= (slice-ref s end) 41) (= (slice-ref s end) 44))
             (let-view ([prefix (sub-slice s 0 end)] [suffix (sub-slice s end (- len end))])
               (bytes-append-slice! out prefix end)
               (bytes-push! out 44)
               (bytes-push! out 32)
               (bytes-append-slice! out column n)
               (bytes-append-slice! out suffix (- len end))
               #t))))))

(define-fn (add-error! [out : (Mut Bytes)] [msg : Bytes]) -> i32
  (bytes-push! msg 0)
  (mut-set! out msg)
  -1)

;; A positive result requests a generated-column backfill. Check all
;; restrictions before staging either row writes or a new schema blob.
(define-fn (sql-add-check! [tx : (Mut TxState)] [tid : u32] [old : (Ref SqlTable)]
                           [t : (Ref SqlTable)] [err : (Mut Bytes)]) -> i32
  (let ([i (zext u64 (field (field old layout) ncols))])
    (with-view ([fields t -> cols] [prior old -> layout] [layout t -> layout])
      (unless (and (< i 64) (= (vec-len fields) (+ i 1)))
        (return (add-error! err (bytes-lit "expected one new column"))))
      (vec-with-ref fields i
        (lambda (c)
          (let ([kind (field c gen-kind)] [tag (field (field c default-val) tag)])
            (cond
              [(= kind GEN_STORED)
               (add-error! err (bytes-lit "cannot add a STORED column"))]
              [(or (field c is-int-pk) (!= (field layout n-pk-cols) (field prior n-pk-cols)))
               (add-error! err (bytes-lit "Cannot add a PRIMARY KEY column"))]
              [(or (field c is-unique) (> (field layout n-unique-groups) (field prior n-unique-groups)))
               (add-error! err (bytes-lit "Cannot add a UNIQUE column"))]
              [(sql-field-dynamic-default? c)
               (add-error! err (bytes-lit "Cannot add a column with non-constant default"))]
              [(and (field c not-null) (!= kind GEN_VIRTUAL)
                    (or (not (field c has-default)) (= tag SQLITE_NULL)))
               (add-error! err (bytes-lit "Cannot add a NOT NULL column with default value NULL"))]
              [(and (!= (field layout is-strict) 0) (field c has-default)
                    (not (sql-write-accepts? (field c strict-type) tag))
                    (handle
                      (if (!= (field layout without-rowid) 0)
                          (let ([cid (tx-table-clustered-idx tx tid)])
                            (and (>= cid 0) (> (tx-idx-count tx (zext u32 cid)) 0)))
                          (> (tx-table-count tx tid) 0))
                      [(TableNotFound) #f]))
               (add-error! err (bytes-lit "type mismatch on DEFAULT"))]
              [else (if (= kind GEN_VIRTUAL) 1 0)])))
        -1))))
