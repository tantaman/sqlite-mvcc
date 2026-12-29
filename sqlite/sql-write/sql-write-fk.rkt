#lang bedrock

;; Bind one foreign key against a catalog snapshot. All child lookups and
;; subsequent cascade matches use the same parent order and comparison rules.
(require bedrock/std/vec "../common/bytes.rkt" "../storage/mvcc.rkt" "../runtime/volcano-expr.rkt" "../runtime/sql-rows.rkt"
         "../sql-core/sql-table.rkt" "../sql-core/sql-index.rkt" "../sql-core/sql-collation.rkt" "../sql-rows/sql-write-scan.rkt"
         (only-in "../sql-rows/sql-bind.rkt" sql-bind-fields!)
         (only-in "../sql-rows/sql-write-rows.rkt" SqlWriteView SqlWriteRows sql-write-view-empty sql-write-rows-get!
                  sql-valid-view-cell? sql-write-with-cell)
         (only-in "../sql-rows/sql-write-check.rkt" sql-write-cols-equal?)
         (only-in "../sql-rows/sql-write-record.rkt" sql-write-present sql-write-present-pk)
         (only-in "../sql-rows/sql-write-bulk.rkt" WriteInterrupted)
         (only-in "../grammar/sql-parser-ast.rkt" AFF_INTEGER COLL_BINARY COLL_CUSTOM_UNRESOLVED))

(provide SqlFkTarget sql-fk-target! sql-fk-references? sql-fk-bind-parent!
         FkParent sql-fk-check! sql-fk-proposals! sql-fk-verify!
         SqlParentKey sql-parent-probe! sql-parent-new sql-parent-value! sql-parent-exists! sql-parent-primary!)

(define-struct SqlFkTarget #:layout c
  [width : u64] [cols : (Array i32 16)] [aff : (Array u8 16)] [coll : (Array u8 16)])

(define-fn (named-column [t : (Ref SqlTable)] [name : (Ref Bytes)]) -> i32
  (let-view ([(s n) (bytes-slice name)])
    (if (= n 0) -1
        (let-view ([id (sub-slice s 0 (- n 1))])
          (sql-table-column t id (- n 1))))))

;; Explicit REFERENCES can list the columns in a different order. The
;; unique index must compare each term under its declared collation.
(define-fn (parent-index? [t : (Ref SqlTable)] [im : (Ref SqlIndex)]
                          [target : (Ref SqlFkTarget)] [n : u64]) -> bool
  (unless (and (field im is-unique) (not (field im is-partial)) (<= n 16) (= n (zext u64 (field im ncols)))
               (with-view ([table im -> tbl-lower] [name t -> lower-name]) (bytes-eq name table)))
    (return #f))
  (let-view ([all (array-slice (field im col-idxs))] [cols (sub-slice all 0 n)]
             [requested (array-slice (field target cols))] [refs (sub-slice requested 0 n)])
    (unless (sql-write-cols-equal? cols refs n) (return #f)))
  (with-view ([fields t -> cols])
    (loop ([j : u64 0])
      (or (>= j n)
          (and (< j 16)
               (let ([ci (zext u64 (array-ref (field im col-idxs) j))]
                     [coll (array-ref (field im colls) j)])
                 (vec-with-ref fields ci (lambda (c) (= (field c collation) coll)) #f))
               (recur (+! j 1)))))))

(define-fn (unique-parent? [indexes : (Ref SqlIndexes)] [t : (Ref SqlTable)]
                           [target : (Ref SqlFkTarget)] [n : u64]) -> bool
  (with-view ([items indexes -> entries])
    (let-view ([(refs count) (vec-slice items)])
      (loop ([i : u64 0])
        (and (< i count)
             (or (let-view ([entry (slice-at refs i)] [im (shared-deref entry)])
                   (parent-index? t im target n))
                 (recur (+! i 1))))))))

;; Negative results identify a missing registration by column number.
;; A rowid alias compares as an integer, even if it declares COLLATE.
(define-fn (sql-fk-target! [out : (Mut SqlFkTarget)] [indexes : (Ref SqlIndexes)]
                           [t : (Ref SqlTable)] [fk : (Ref SqlForeignKey)]
                           [child-width : u64] [registry : (Ref SqlCollations)]) -> i32
  (let ([n (zext u64 (field fk n-cols))]
        [named (with-view ([names fk -> parent-cols]) (vec-len names))]
        [width (with-view ([fields t -> cols]) (vec-len fields))])
    (set-field! out width 0)
    (when (or (= n 0) (> n 16) (> width 64) (> child-width 64)) (return 11))
    (when (!= n (if (= named 0) (zext u64 (field (field t layout) n-pk-cols)) named))
      (return 1))
    (for-index ([k n])
      (when (>= (zext u64 (array-ref (field fk child-cols) k)) child-width) (return 11))
      (let ([ci (if (= named 0)
                    (array-ref (field (field t layout) pk-cols) k)
                    (with-view ([names fk -> parent-cols])
                      (vec-with-ref names k (lambda (name) (named-column t name)) -1)))])
        (when (>= (zext u64 ci) width) (return 1))
        (array-set! (field out cols) k ci)))
    (let ([rowid (and (= n 1) (= (array-ref (field out cols) 0) (field (field t layout) int-pk-col)))])
      (unless (or rowid (= named 0) (unique-parent? indexes t out n)) (return 1))
      (for-index ([k n])
        (let* ([ci (array-ref (field out cols) k)]
               [aff (with-view ([fields t -> cols])
                      (vec-with-ref fields (zext u64 ci) (lambda (c) (field c affinity)) 0))]
               [coll (cond
                       [rowid COLL_BINARY]
                       [(and (= named 0) (!= (array-ref (field (field t layout) pk-has-explicit-coll) k) 0))
                        (array-ref (field (field t layout) pk-colls) k)]
                       [else (sql-column-collation registry t ci)])])
          (when (= coll COLL_CUSTOM_UNRESOLVED) (return (- -1 ci)))
          (array-set! (field out aff) k aff)
          (array-set! (field out coll) k coll))))
    (set-field! out width n)
    0))

;; A single INTEGER PRIMARY KEY uses a tracked point read. Parent
;; affinity must yield an integer before consulting the table.
(define-fn (sql-parent-primary! [tx : (Mut TxState)] [tid : u32]
                                [tag : i32] [i : i64] [f : f64]
                                [data : (Ref (Slice u8 n))] [n : u64]) -> bool
  (let ([v (bv-apply-numeric (BvCell tag 0 0 0 (bv-num-of tag i f) 0 n) AFF_INTEGER data n)])
    (and (= (field v tag) (BV_TAG_INT)) (= (sql-write-present tx tid (field v ival)) 1))))

(define-struct ParentTerm #:layout c [index : u64] [coll : u8] [value : BvCell])
(define-struct SqlParentKey #:layout c
  [count : u64] [width : u64] [mask : u64] [terms : (Array ParentTerm 16)]
  [input : Bytes] [text : Bytes])

(define-fn (sql-parent-new) -> SqlParentKey
  (SqlParentKey 0 0 0 (array-repeat (ParentTerm 0 0 (bv-cell-null)) 16)
                (bytes-empty) (bytes-empty)))

;; Coerce each child component once according to the parent column.
;; Converted numeric text and the original text have separate slabs.
(define-fn (sql-parent-value! [key : (Mut SqlParentKey)] [target : (Ref SqlFkTarget)]
                              [tag : i32] [i : i64] [f : f64]
                              [data : (Ref (Slice u8 n))] [n : u64]) -> bool
  (let ([j (field key count)] [width (field target width)])
    (when (or (>= j 16) (>= j width) (> width 16) (< tag 1) (> tag 5)
              (and (> j 0) (!= width (field key width)))) (return #f))
    (let ([col (zext u64 (array-ref (field target cols) j))]
          [aff (array-ref (field target aff) j)] [coll (array-ref (field target coll) j)])
      (when (or (>= col 64) (= coll COLL_CUSTOM_UNRESOLVED)) (return #f))
      (let ([v (with-view #:mut ([src key -> input] [text key -> text])
                 (let ([cell (sql-copy-cell! src tag i f data n)])
                   (bv-cell-apply-affinity! cell aff text src src src)))])
        (array-set! (field key terms) j (ParentTerm col coll v)))
      (set-field! key mask (bitor (field key mask) (shl 1 col)))
      (set-field! key width width)
      (set-field! key count (+! j 1))
      #t)))

(define-fn (parent-match? [key : (Ref SqlParentKey)] [row : (Ref BvRowBuf)]) -> bool
  #:effects (SqlCollate)
  (let ([n (field key count)])
    (when (or (= n 0) (> n 16)) (return #f))
    (with-view ([left row -> slab] [right key -> input] [text key -> text])
      (loop ([j : u64 0])
        (if (< j n)
            (let* ([term (array-ref (field key terms) j)]
                   [a (bv-rowbuf-get row (field term index))] [b (field term value)]
                   [rule (OrderRule #f 0 (field term coll))])
              (if (and (!= (field a tag) (BV_TAG_NULL)) (!= (field b tag) (BV_TAG_NULL))
                       (= 0 (if (= (field b slab-id) 2)
                                (sql-key-compare a left b text rule)
                                (sql-key-compare a left b right rule))))
                  (recur (+! j 1)) #f))
            #t)))))

(define-fn (sql-parent-exists! [tx : (Mut TxState)] [table : (Ref BvTableMeta)]
                               [key : (Ref SqlParentKey)]) -> i32
  #:effects (SqlCollate WriteInterrupted)
  (let ([n (zext u64 (field table ncols))])
    (when (or (= (field key count) 0) (!= (field key count) (field key width)) (> n 64)
              (and (< n 64) (!= 0 (shr (field key mask) n)))) (return -11)))
  (handle
    (let ([cur (sql-write-cursor tx table)])
      (var [found : bool #f])
      ;; Continue validating records after a match. A malformed later
      ;; record still fails this operation, just as a materialized scan did.
      (let ([rc (handle
                  (sql-write-scan! cur table (field key mask))
                  [(WriteRow row)
                   (when (not found) (set! found (parent-match? key row)))
                   0])])
        (if (!= rc 0) rc (if found 1 0))))
    [(TableNotFound) -1]))

;; Resolve metadata against the pinned catalog. The adapter fills only
;; checked owners for the bound key and decoder. No pointer to a catalog
;; entry or to the transaction's write log escapes the lookup.
(define-effect (FkParent [fk : (Ref SqlForeignKey)] [target : (Mut SqlFkTarget)]
                         [meta : (Mut BvTableMeta)] [needed : bool]) -> i32 #:call)

(define-fn (sql-fk-references? [child : (Ref SqlTable)] [parent : (Ref SqlTable)]) -> bool
  (with-view ([fks child -> fks])
    (with-view ([name parent -> lower-name])
      (let-view ([(xs n) (vec-slice fks)])
        (loop ([i : u64 0])
          (and (< i n)
               (or (let-view ([fk (slice-at xs i)])
                     (with-view ([key fk -> parent-lower]) (bytes-eq key name)))
                   (recur (+! i 1)))))))))

(define-fn (primary? [target : (Ref SqlFkTarget)] [table : (Ref BvTableMeta)]) -> bool
  (and (= (field target width) 1)
       (= (array-ref (field target cols) 0) (field table int-pk-col))))

(define-fn (sql-fk-bind-parent! [parent : (Mut BvTableMeta)] [t : (Ref SqlTable)] [tid : u32]
                                [target : (Ref SqlFkTarget)] [needed : bool]) -> bool
  (set-field! parent table-id tid)
  (set-field! parent int-pk-col (field (field t layout) int-pk-col))
  (or (not needed) (primary? target parent) (sql-bind-fields! parent t)))

;; A NULL component exempts the row from the lookup but not the schema
;; check. The primary-key path skips both decoder and key allocation.
(define-fn (check-reference! [tx : (Mut TxState)] [fk : (Ref SqlForeignKey)]
                              [view : (Ref SqlWriteView)] [allow : bool] [defer-all : bool]
                              [deferred : (Mut bool)]) -> i32
  #:effects (FkParent SqlCollate WriteInterrupted)
  (let ([n (zext u64 (field fk n-cols))] [width (field view width)]
        [values (array-repeat (bv-cell-null) 16)]
        [target (SqlFkTarget 0 (array-repeat 0 16) (array-repeat 0 16) (array-repeat 0 16))]
        [parent (sql-write-table-new 0 -1)])
    (when (or (= n 0) (> n 16) (> width 64)) (return -11))
    (var [needed : bool #t])
    (for-index ([k n])
      (let ([i (zext u64 (array-ref (field fk child-cols) k))])
        (when (>= i width) (return -11))
        (let ([v (field (array-ref (field view cells) i) value)])
          (array-set! values k v)
          (when (= (field v tag) (BV_TAG_NULL)) (set! needed #f)))))
    (let ([rc (perform FkParent fk target parent needed)])
      (when (!= rc 0) (return rc)))
    (unless (= n (field target width)) (return -11))
    (unless needed (return 0))
    (let ([rc (with-view ([slab view -> slab]) (sql-parent-probe! tx parent target values slab))])
      (cond
        [(< rc 0) rc]
        [(= rc 1) 0]
        [(and allow (or defer-all (field fk initially-deferred)))
         (mut-set! deferred #t)
         0]
        [else 787]))))

;; O(log N) clustered PK point probe when FK target columns are a permutation
;; of a WITHOUT ROWID parent's PRIMARY KEY columns with matching collations.
;; Returns 1 if found, 0 if not found, -1/-11 on error, or -2 if fallback scan is needed.
(define-fn (clustered-pk-probe! [tx : (Mut TxState)] [parent : (Ref BvTableMeta)]
                                [target : (Ref SqlFkTarget)] [values : (Ref (Array BvCell 16))]
                                [slab : (Ref Bytes)]) -> i32
  (unless (field parent without-rowid) (return -2))
  (let ([n (field target width)] [npk (zext u64 (field parent n-pk-cols))] [size (bytes-len slab)])
    (when (or (= n 0) (> n 16) (!= n npk)) (return -2))
    (let ([cid (sql-table-clustered-id tx parent)])
      (when (< cid 0) (return -1))
      (let ([perm (array-repeat (trunc u64 16) 16)])
        (for-index ([p npk])
          (let ([pcol (array-ref (field parent pk-cols) p)]
                [pcoll (array-ref (field parent pk-colls) p)])
            (var [found-k : u64 16])
            (for-index ([k n])
              (when (and (= found-k 16)
                         (= (array-ref (field target cols) k) pcol)
                         (= (array-ref (field target coll) k) pcoll))
                (set! found-k k)))
            (when (= found-k 16) (return -2))
            (array-set! perm p found-k)))
        (let ([pk (bytes-with-cap 64)] [scratch (bytes-empty)])
          (for-index ([p npk])
            (let ([k (array-ref perm p)])
              (when (>= k 16) (return -2))
              (let ([v (array-ref values k)]
                    [aff (array-ref (field target aff) k)]
                    [coll (array-ref (field parent pk-colls) p)]
                    [desc (!= (array-ref (field parent pk-desc) p) 0)])
                (when (= (field v tag) (BV_TAG_NULL)) (return 0))
                (unless (sql-valid-view-cell? v size) (return -11))
                (bytes-clear! scratch)
                (let ([conv (bv-cell-apply-affinity! v aff scratch slab slab slab)])
                  (bv-key-encode-cell! pk conv coll desc slab slab scratch scratch)))))
          (sql-write-present-pk tx (zext u32 cid) pk))))))

;; A key can originate from a child proposal or a NO ACTION recheck
;; after parent keys have moved. Both use the same affinity and SSI rules.
(define-fn (sql-parent-probe! [tx : (Mut TxState)] [parent : (Ref BvTableMeta)]
                              [target : (Ref SqlFkTarget)] [values : (Ref (Array BvCell 16))]
                              [slab : (Ref Bytes)]) -> i32
  #:effects (SqlCollate WriteInterrupted)
  (let ([n (field target width)] [size (bytes-len slab)])
    (when (or (= n 0) (> n 16)) (return -11))
    (when (primary? target parent)
      (let ([v (array-ref values 0)])
        (unless (sql-valid-view-cell? v size) (return -11))
        (return
          (sql-write-with-cell v slab
            (lambda (data len)
              (if (sql-parent-primary! tx (field parent table-id) (field v tag)
                                       (field v ival) (field v fval) data len) 1 0))))))
    (let ([cp (clustered-pk-probe! tx parent target values slab)])
      (when (!= cp -2) (return cp)))
    (let ([key (sql-parent-new)])
      (for-index ([k n])
        (let ([v (array-ref values k)])
          (unless (sql-valid-view-cell? v size) (return -11))
          (let ([rc (sql-write-with-cell v slab
                      (lambda (data len)
                        (if (sql-parent-value! key target (field v tag)
                                               (field v ival) (field v fval) data len) 0 -11)))])
            (when (!= rc 0) (return rc)))))
      (sql-parent-exists! tx parent key))))

(define-fn (check-child! [tx : (Mut TxState)] [child : (Ref SqlTable)] [view : (Ref SqlWriteView)]
                          [allow : bool] [defer-all : bool] [deferred : (Mut bool)]) -> i32
  #:effects (FkParent SqlCollate WriteInterrupted)
  (unless (= (field view width) (zext u64 (field (field child layout) ncols))) (return -11))
  (with-view ([fks child -> fks])
    (let-view ([(xs n) (vec-slice fks)])
      (loop ([i : u64 0])
        (if (>= i n)
            0
            (let ([rc (let-view ([fk (slice-at xs i)])
                        (check-reference! tx fk view allow defer-all deferred))])
              (if (= rc 0) (recur (+! i 1)) rc)))))))

;; An earlier self-referencing cascade may replace or delete the proposal.
;; Read it again only in that case. A dropped table falls back to the
;; original snapshot, which remains valid for the entire operation.
(define-fn (check-current! [tx : (Mut TxState)] [child : (Ref SqlTable)]
                           [view : (Ref SqlWriteView)] [reader : (Mut SqlWriteReader)]
                           [current : (Mut SqlWriteView)] [allow : bool]
                           [defer-all : bool] [deferred : (Mut bool)]) -> i32
  #:effects (FkParent SqlCollate WriteInterrupted)
  (let ([rc (if (!= (field (field child layout) without-rowid) 0)
                (with-view ([vpk view -> pk]) (sql-write-fetch-pk! reader tx vpk current))
                (sql-write-fetch! reader tx (field view id) current))])
    (cond
      [(= rc 1) (check-child! tx child current allow defer-all deferred)]
      [(= rc -1) (check-child! tx child view allow defer-all deferred)]
      [else rc])))

(define-fn (sql-fk-check! [tx : (Mut TxState)] [child : (Ref SqlTable)] [tid : u32]
                           [view : (Ref SqlWriteView)] [refresh : bool] [allow : bool]
                           [defer-all : bool] [deferred : (Mut bool)]) -> i32
  #:effects (FkParent SqlCollate WriteInterrupted)
  (unless (and refresh (sql-fk-references? child child))
    (return (check-child! tx child view allow defer-all deferred)))
  (let ([meta (sql-write-table-new tid (field (field child layout) int-pk-col))])
    (unless (sql-bind-fields! meta child) (return -11))
    (let ([reader (sql-write-reader meta)] [current (sql-write-view-empty)])
      (check-current! tx child view reader current allow defer-all deferred))))

;; After all parent actions, validate the sealed UPDATE proposals in
;; order. Reuse the decoder and both buffers for self-referencing tables.
(define-fn (sql-fk-proposals! [tx : (Mut TxState)] [child : (Ref SqlTable)] [tid : u32]
                               [rows : (Ref SqlWriteRows)] [view : (Mut SqlWriteView)]
                               [allow : bool] [defer-all : bool] [deferred : (Mut bool)]) -> i32
  #:effects (FkParent SqlCollate WriteInterrupted)
  (let ([refresh (sql-fk-references? child child)]
        [meta (sql-write-table-new tid (field (field child layout) int-pk-col))])
    (when (and refresh (not (sql-bind-fields! meta child))) (return -11))
    (let ([reader (sql-write-reader meta)] [current (sql-write-view-empty)])
      (for-index ([r (field rows expected)])
        (unless (sql-write-rows-get! rows r view) (return -11))
        (let ([rc (if refresh
                      (check-current! tx child view reader current allow defer-all deferred)
                      (check-child! tx child view allow defer-all deferred))])
          (when (!= rc 0) (return rc))))
      0)))

;; COMMIT walks the complete child snapshot, never deferring a violation.
;; Release the transaction borrow every 256 rows so a progress callback
;; can run before the next batch, including a final probe for EOF.
(define-fn (sql-fk-verify! [tx : (Mut TxState)] [child : (Ref SqlTable)] [walk : (Mut SqlWriteWalk)]
                            [view : (Mut SqlWriteView)] [finished : (Mut bool)]) -> i32
  #:effects (FkParent SqlCollate WriteInterrupted)
  (mut-set! finished #f)
  (var [deferred : bool #f])
  (for-index ([_i 256])
    (let ([step (sql-write-walk-next! walk view)])
      (when (<= step 0) (mut-set! finished #t) (return step)))
    (let ([rc (check-child! tx child view #f #f deferred)])
      (when (!= rc 0) (return rc))))
  0)
