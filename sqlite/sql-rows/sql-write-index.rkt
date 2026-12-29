#lang bedrock

;; Bind a table's secondary indexes for the duration of a write. Borrow
;; active fields from a materialized row or sealed proposal. Only encoded
;; prefixes survive each call. The transaction takes ownership of each
;; changed key, including its rowid suffix, in catalog order.
(require bedrock/std/vec "../common/bytes.rkt" "../format/key-codec.rkt" "../storage/kbtree.rkt" "../storage/mvcc.rkt"
         "../runtime/volcano-expr.rkt" "sql-write-check.rkt" "sql-write-scan.rkt" "sql-write-record.rkt"
         "sql-write-unique.rkt" (only-in "../runtime/sql-rows.rkt" SqlCollate)
         (only-in "sql-write-rows.rkt" SqlWriteView sql-valid-view-cell? sql-write-with-cell)
         (only-in "../sql-core/sql-results.rkt" SqlResultRow)
         (only-in "../sql-core/sql-table.rkt" SqlTable)
         (only-in "../sql-core/sql-collation.rkt" SqlCollations sql-column-collation)
         (only-in "../grammar/sql-parser-ast.rkt" COLL_CUSTOM_UNRESOLVED)
         (only-in "../sql-core/sql-index.rkt"
                  SqlIndex SqlIndexes SqlPartialTerm sql-partial-terms-clone
                  sql-partial-mask sql-partial-term-match? sql-partial-match-row?)
         (only-in "sql-write-target.rkt" SqlWriteTargets)
         (only-in "sql-write-bulk.rkt" WriteInterrupted SqlBulkPlan sql-bulk-column!)
         (only-in "../storage/storage-io.rkt" sqlite_io_peek_page_err))

(provide SqlWriteIndexes sql-indexes-new sql-indexes-bind! sql-indexes-mask
         sql-indexes-bind-schema! sql-indexes-collations! sql-indexes-targets! sql-indexes-lookup-slot
         sql-indexes-table! sql-index-key sql-index-key-pk
         sql-encode-result-pk! sql-encode-cols-pk!
         sql-indexes-replace! sql-indexes-bulk!
         SqlWriteLookup SqlWriteLookupMeta sql-write-lookup sql-write-lookup-into!
         sql-delete-table! sql-delete-index!
         sql-indexes-start! sql-indexes-start-pk! sql-indexes-value! sql-indexes-cell! sql-indexes-view!
         sql-indexes-previous! sql-update-remove! sql-indexes-changes! sql-indexes-apply!
         sql-indexes-next! sql-indexes-next-pk! sql-indexes-conflicts! sql-indexes-delete-hit!
         sql-index-bounds!)

(define-struct IndexEdit #:layout c
  [meta : BvIdxMeta] [columns : u64] [unique : bool] [has-null : bool]
  [custom : bool] [selected : bool] [active : bool]
  [before : Bytes] [after : Bytes]
  [is-partial : bool] [where-terms : (Vec SqlPartialTerm)]
  [before-match : bool] [after-match : bool])

(define-struct SqlWriteIndexes #:layout c
  [edits : (Vec IndexEdit)] [upper : Bytes] [table : BvTableMeta]
  [columns : u64] [custom : bool]
  [slot : u64] [part : u64] [before : bool] [bound : bool]
  [old-id : i64] [new-id : i64] [old-ready : bool] [new-ready : bool]
  [old-pk : Bytes] [new-pk : Bytes]
  [scratch-row : BvRowBuf] [lo : Bytes] [hi : Bytes])

(define-fn (sql-indexes-new [count : u64]) -> SqlWriteIndexes
  ;; Treat the ABI count as a reservation hint. A larger schema grows
  ;; the vector while binding, in the same order as the catalog.
  (SqlWriteIndexes (vec-with-cap #:types (IndexEdit) (min count 64)) (bytes-empty) (bv-table-meta-empty)
                   0 #f 0 0 #f #f 0 0 #f #f
                   (bytes-empty) (bytes-empty)
                   (bv-rowbuf-new 0) (bytes-empty) (bytes-empty)))

(define-fn (take-scratch-row! [plan : (Mut SqlWriteIndexes)] [width : u64]) -> BvRowBuf
  (let ([row (replace-field! plan scratch-row (bv-rowbuf-new 0))])
    (if (= (bv-rowbuf-ncols row) width) row (bv-rowbuf-new width))))

(define-fn (restore-scratch-row! [plan : (Mut SqlWriteIndexes)] [row : BvRowBuf]) -> Unit
  (when (with-view ([sl row -> slab]) (> (bytes-len sl) 65536))
    (set-field! row slab (bytes-empty)))
  (set-field! plan scratch-row row))

(define-fn (sql-indexes-bind! [plan : (Mut SqlWriteIndexes)] [id : u32]
                              [cols : (Ref (Slice i32 n))] [colls : (Ref (Slice u8 n))]
                              [desc : (Ref (Slice bool n))] [n : u64]
                              [unique : bool] [selected : bool]) -> bool
  (let ([slot (with-view ([items plan -> edits]) (vec-len items))])
    (when (or (field plan bound) (!= (field (field plan table) ncols) 0)
              (= n 0) (> n 16) (>= slot #x7fffffff)) (return #f))
    (let ([meta (bv-idx-meta-empty)])
      (set-field! meta index-id id)
      (set-field! meta ncols (trunc u32 n))
      (var [custom : bool #f])
      (var [mask : u64 0])
      (for-index ([i n])
        (let* ([c (slice-ref cols i)] [col (zext u64 c)])
          (when (>= col 64) (return #f))
          (when (and unique (> (slice-ref colls i) 2)) (set! custom #t))
          (set! mask (bitor mask (shl 1 col)))
          (array-set! (field meta col-idxs) i c)
          (array-set! (field meta colls) i (slice-ref colls i))
          (array-set! (field meta desc) i (if (slice-ref desc i) 1 0))))
      (when custom (set-field! plan custom #t))
      (set-field! plan columns (bitor (field plan columns) mask))
      (with-view #:mut ([items plan -> edits])
        (vec-push! items (IndexEdit meta mask unique #f custom selected selected
                                    (bytes-empty) (bytes-empty)
                                    #f (vec-new #:types (SqlPartialTerm)) #t #t)))
      #t)))

(define-fn (bind-index! [plan : (Mut SqlWriteIndexes)] [im : (Ref SqlIndex)]) -> bool
  (let ([n (zext u64 (field im ncols))] [id (field im engine-idx-id)])
    (when (or (!= (field im index-kind) 0) (field im is-clustered-pk))
      ;; Non-BTREE (FTS/VEC) and clustered PK indexes are maintained directly; keep an inactive
      ;; placeholder slot so index slot numbers stay aligned with the table's SqlIndexes.
      (let ([slot (with-view ([items plan -> edits]) (vec-len items))])
        (when (or (field plan bound) (!= (field (field plan table) ncols) 0) (>= slot #x7fffffff))
          (return #f))
        (with-view #:mut ([items plan -> edits])
          (vec-push! items (IndexEdit (bv-idx-meta-empty) 0 #f #f #f #f #f
                                      (bytes-empty) (bytes-empty)
                                      #f (vec-new #:types (SqlPartialTerm)) #t #t)))
        (return #t)))
    (let ([slot (with-view ([items plan -> edits]) (vec-len items))])
      (and (>= id 0) (<= n 16)
           (let-view ([ci (array-slice (field im col-idxs))]
                      [co (array-slice (field im colls))]
                      [ds (array-slice (field im desc))])
             (let-view ([cols (sub-slice ci 0 n)] [colls (sub-slice co 0 n)] [desc (sub-slice ds 0 n)])
               (sql-indexes-bind! plan (trunc u32 id) cols colls desc n (field im is-unique) #t)))
           (begin
             (when (field im is-partial)
               (let ([wmask (with-view ([wt im -> where-terms]) (sql-partial-mask wt))])
                 (set-field! plan columns (bitor (field plan columns) wmask))
                 (with-view #:mut ([items plan -> edits])
                   (vec-with-mut #:types (IndexEdit Unit) items slot
                     (lambda ([item : (Mut IndexEdit)])
                       (set-field! item is-partial #t)
                       (set-field! item columns (bitor (field item columns) wmask))
                       (set-field! item where-terms
                         (with-view ([wt im -> where-terms]) (sql-partial-terms-clone wt))))
                     (void)))))
             #t)))))

(define-fn (sql-indexes-bind-schema! [plan : (Mut SqlWriteIndexes)] [schema : (Ref SqlIndexes)]) -> bool
  (with-view ([items schema -> entries])
    (let-view ([(refs n) (vec-slice items)])
      (loop ([i : u64 0])
        (or (>= i n)
            (and (let-view ([entry (slice-at refs i)] [im (shared-deref entry)])
                   (bind-index! plan im))
                 (recur (+! i 1))))))))

;; Only columns are bitsets. Any number of indexes can cover a column,
;; and each has its own statement selection and per-row change flag.
(define-fn (sql-indexes-targets! [plan : (Mut SqlWriteIndexes)] [t : (Mut SqlWriteTargets)]) -> bool
  (let ([n (field t width)] [pk (field t changes-pk)]
        [affected (bitor (field t mask) (field t generated))])
    (when (or (field plan bound) (> n 64) (and (< n 64) (!= (shr (field plan columns) n) 0)))
      (return #f))
    (set-field! t changes-unique #f)
    (with-view #:mut ([items plan -> edits])
      (let-view #:mut ([(edits count) (vec-mut-slice items)])
        (for-index ([i count])
          (let-view #:mut ([item (slice-at edits i)])
            (let ([selected (and (> (field (field item meta) ncols) 0)
                                 (or pk (!= (bitand affected (field item columns)) 0)))])
              (set-field! item selected selected)
              (set-field! item active selected)
              (when (and selected (field item unique)) (set-field! t changes-unique #t)))))))
    #t))

;; Keep registration slots private to the current write. A plain UPDATE
;; can skip unrelated indexes. REPLACE can remove an entire victim row.
(define-fn (sql-indexes-collations! [plan : (Mut SqlWriteIndexes)] [t : (Ref SqlTable)]
                                    [registry : (Ref SqlCollations)] [all : bool]) -> i32
  (var [missing : i32 -1])
  (with-view #:mut ([items plan -> edits])
    (let-view #:mut ([(edits n) (vec-mut-slice items)])
      (for-index ([i n])
        (let-view #:mut ([item (slice-at edits i)])
          (when (or all (field item selected))
            (with-view #:mut ([im item -> meta])
              (for-index ([j (min (zext u64 (field im ncols)) 16)])
                (when (= (array-ref (field im colls) j) COLL_CUSTOM_UNRESOLVED)
                  (let* ([ci (array-ref (field im col-idxs) j)]
                         [coll (sql-column-collation registry t ci)])
                    (when (and (= coll COLL_CUSTOM_UNRESOLVED) (< missing 0)) (set! missing ci))
                    (array-set! (field im colls) j coll))))))))))
  missing)

;; Prepared point and range changes prefer the first unique single-column
;; key with the right collation, or the last matching ordinary key.
(define-fn (sql-indexes-lookup-slot [schema : (Ref SqlIndexes)] [col : i32] [coll : u8]) -> i32
  (with-view ([items schema -> entries])
    (let-view ([(refs n) (vec-slice items)])
      (loop ([i : u64 0] [best : i32 -1])
        (if (>= i n)
            best
            (let-view ([entry (slice-at refs i)] [im (shared-deref entry)])
              (if (and (= (field im index-kind) 0) (not (field im is-clustered-pk))
                       (not (field im is-partial))
                       (= (field im ncols) 1) (= (array-ref (field im col-idxs) 0) col)
                       (= (array-ref (field im colls) 0) coll))
                  (if (field im is-unique) (trunc i32 i) (recur (+! i 1) (trunc i32 i)))
                  (recur (+! i 1) best))))))))

(define-fn (sql-indexes-mask [plan : (Ref SqlWriteIndexes)]) -> u64
  (field plan columns))

(define-fn (sql-indexes-table! [plan : (Mut SqlWriteIndexes)] [table : BvTableMeta]) -> bool
  (let ([n (zext u64 (field table ncols))] [pk (field table int-pk-col)])
    (when (or (field plan bound) (!= (field (field plan table) ncols) 0)
              (= n 0) (> n 64) (< pk -1) (and (>= pk 0) (>= (zext u64 pk) n))
              (and (< n 64) (!= (shr (field plan columns) n) 0)))
      (return #f))
    (let ([without (field table without-rowid)]
          [cid (field table clustered-idx-id)])
      (set-field! plan table table)
      (when without
        (with-view #:mut ([items plan -> edits])
          (let-view #:mut ([(edits count) (vec-mut-slice items)])
            (for-index ([i count])
              (let-view #:mut ([item (slice-at edits i)])
                (with-view #:mut ([im item -> meta])
                  (when (> (field im ncols) 0)
                    (set-field! im without-rowid #t)
                    (set-field! im clustered-idx-id cid)))))))))
    #t))

;; A bulk preflight may replace every per-row UNIQUE probe only if
;; all such keys are single columns preserved by the projection.
(define-fn (sql-indexes-bulk! [plan : (Ref SqlWriteIndexes)] [p : (Mut SqlBulkPlan)]
                              [source : (Ref (Array i32 64))]) -> bool
  (when (field plan custom) (return #f))
  (with-view ([items plan -> edits] [tm plan -> table])
    (let-view ([(edits n) (vec-slice items)])
      (loop ([i : u64 0])
        (or (>= i n)
            (and (let-view ([item (slice-at edits i)])
                   (and (not (field item is-partial))
                        (or (not (field item unique))
                            (with-view ([im item -> meta])
                              (let* ([col (array-ref (field im col-idxs) 0)] [c (zext u64 col)])
                                (and (= (field im ncols) 1) (< c 64) (< c (zext u64 (field tm ncols)))
                                     (sql-bulk-column! p (array-ref source c) col
                                                       (array-ref (field tm col-affs) c))))))))
                 (recur (+! i 1))))))))

;; A decoded old row owns its complete payload, including any ALTER
;; defaults. DDL replay and DML deletions use the same physical encoding.
;; For WITHOUT ROWID secondary indexes, append `row.pk` and store `pk_offset` in `out-tag`.
(define-fn (sql-index-key-pk [im : (Ref BvIdxMeta)] [row : (Ref BvRowBuf)]
                             [out-tag : (Mut i64)]) -> Bytes
  (let ([key (bytes-with-cap 64)] [n (min (zext u64 (field im ncols)) 16)])
    (with-view ([slab row -> slab])
      (for-index ([j n])
        (let* ([col (zext u64 (array-ref (field im col-idxs) j))]
               [cell (bv-rowbuf-get row col)]
               [desc (!= (array-ref (field im desc) j) 0)]
               [coll (array-ref (field im colls) j)])
          (bv-key-encode-cell! key cell coll desc slab slab slab slab))))
    (if (field im without-rowid)
        (let ([pk-off (bytes-len key)])
          (with-view ([rpk row -> pk]) (bytes-append! key rpk))
          (mut-set! out-tag (zext i64 pk-off)))
        (begin
          (key-encode-rowid-suffix! key (field row rowid))
          (mut-set! out-tag (field row rowid))))
    key))

(define-fn (sql-index-key [im : (Ref BvIdxMeta)] [row : (Ref BvRowBuf)]) -> Bytes
  (var [tag : i64 0])
  (sql-index-key-pk im row tag))

(define-fn (encode-result-pk-meta! [tm : (Ref BvTableMeta)] [row : (Ref SqlResultRow)]
                                   [out : (Mut Bytes)]) -> bool
  (bytes-clear! out)
  (let ([npk (zext u64 (field tm n-pk-cols))])
    (when (or (= npk 0) (> npk 16)) (return #f))
    (with-view ([items row -> values])
      (let-view ([(cells width) (boxed-slice-view items)])
        (loop ([k : u64 0])
          (if (>= k npk)
              #t
              (let ([ci (array-ref (field tm pk-cols) k)])
                (if (or (< ci 0) (>= (zext u64 ci) width))
                    #f
                    (let ([coll (array-ref (field tm pk-colls) k)]
                          [desc (!= (array-ref (field tm pk-desc) k) 0)])
                      (let-view ([v (slice-at cells (zext u64 ci))])
                        (with-view ([bs v -> data])
                          (let-view ([(data n) (boxed-slice-view bs)])
                            (append-column! out (field v tag) (field v subtype)
                                            (field v i) (field v f) data n coll desc))))
                      (recur (+! k 1)))))))))))

(define-fn (sql-encode-result-pk! [t : (Ref SqlTable)] [row : (Ref SqlResultRow)]
                                  [out : (Mut Bytes)]) -> bool
  (bytes-clear! out)
  (with-view ([layout t -> layout] [cols t -> cols])
    (let ([npk (zext u64 (field layout n-pk-cols))])
      (when (or (= npk 0) (> npk 16)) (return #f))
      (with-view ([items row -> values])
        (let-view ([(cells width) (boxed-slice-view items)])
          (loop ([k : u64 0])
            (if (>= k npk)
                #t
                (let ([ci (array-ref (field layout pk-cols) k)])
                  (if (or (< ci 0) (>= (zext u64 ci) width))
                      #f
                      (let* ([explicit (!= (array-ref (field layout pk-has-explicit-coll) k) 0)]
                             [coll (if explicit
                                       (array-ref (field layout pk-colls) k)
                                       (vec-with-ref cols (zext u64 ci) (lambda (c) (field c collation)) 0))]
                             [desc (!= (array-ref (field layout pk-desc) k) 0)])
                        (let-view ([v (slice-at cells (zext u64 ci))])
                          (with-view ([bs v -> data])
                            (let-view ([(data n) (boxed-slice-view bs)])
                              (append-column! out (field v tag) (field v subtype)
                                              (field v i) (field v f) data n coll desc))))
                        (recur (+! k 1))))))))))))

(define-fn (sql-encode-cols-pk! [t : (Ref SqlTable)]
                                [tags : (Ref (Slice i32 n))] [ivals : (Ref (Slice i64 n))]
                                [fvals : (Ref (Slice f64 n))] [blob : (Ref (Slice u8 blen))]
                                [blen : u64] [offs : (Ref (Slice u64 n))]
                                [lens : (Ref (Slice u64 n))] [n : u64]
                                [out : (Mut Bytes)]) -> bool
  (bytes-clear! out)
  (with-view ([layout t -> layout] [cols t -> cols])
    (let ([npk (zext u64 (field layout n-pk-cols))])
      (when (or (= npk 0) (> npk 16)) (return #f))
      (loop ([k : u64 0])
        (if (>= k npk)
            #t
            (let ([ci (array-ref (field layout pk-cols) k)])
              (if (or (< ci 0) (>= (zext u64 ci) n))
                  #f
                  (let* ([c (zext u64 ci)]
                         [raw-tg (slice-ref tags c)]
                         [tg (bitand raw-tg #xFF)]
                         [sub (trunc u8 (bitand (shr raw-tg 8) #xFF))]
                         [off (slice-ref offs c)]
                         [len (slice-ref lens c)]
                         [explicit (!= (array-ref (field layout pk-has-explicit-coll) k) 0)]
                         [coll (if explicit
                                   (array-ref (field layout pk-colls) k)
                                   (vec-with-ref cols c (lambda (f) (field f collation)) 0))]
                         [desc (!= (array-ref (field layout pk-desc) k) 0)])
                    (if (and (<= off blen) (<= len (- blen off)))
                        (begin
                          (let-view ([part (sub-slice blob off len)])
                            (append-column! out tg sub (slice-ref ivals c) (slice-ref fvals c)
                                            part len coll desc))
                          (recur (+! k 1)))
                        #f)))))))))

;; Erase every secondary entry for a victim, including indexes outside the
;; UPDATE mask. Keep all candidate prefixes intact for the remaining probes.
(define-fn (sql-indexes-erase! [plan : (Ref SqlWriteIndexes)] [tx : (Mut TxState)]
                               [row : (Ref BvRowBuf)]) -> Unit
  #:effects (Conflict TableNotFound)
  (with-view ([items plan -> edits])
    (let-view ([(edits count) (vec-slice items)])
      (for-index ([i count])
        (let-view ([item (slice-at edits i)])
          (with-view ([im item -> meta])
            (when (and (> (field im ncols) 0)
                       (or (not (field item is-partial))
                           (with-view ([wt item -> where-terms])
                             (sql-partial-match-row? wt row))))
              (tx-idx-delete tx (field im index-id) (sql-index-key im row))))))))
  (with-view ([tm plan -> table])
    (if (field tm without-rowid)
        (let ([cid (sql-table-clustered-id tx tm)])
          (when (< cid 0) (perform TableNotFound))
          (tx-idx-delete tx (zext u32 cid) (with-view ([rpk row -> pk]) (bytes-clone rpk))))
        (tx-delete tx (field tm table-id) (field row rowid)))))

;; Return the next column number, -1 for a complete row or -2 for an
;; invalid binding. Empty an existing prefix only on its first column.
(define-fn (next-column! [plan : (Mut SqlWriteIndexes)]) -> i32
  (let* ([before (field plan before)] [first (field plan slot)] [part (field plan part)]
         [slot
          (with-view ([items plan -> edits])
            (let-view ([(edits count) (vec-slice items)])
              (loop ([i : u64 first])
                (if (and (< i count) (let-view ([item (slice-at edits i)]) (not (field item active))))
                    (recur (+! i 1)) i))))])
    (set-field! plan slot slot)
    (if (>= slot (with-view ([items plan -> edits]) (vec-len items)))
        (begin
          (if before (set-field! plan old-ready #t) (set-field! plan new-ready #t))
          -1)
        (with-view #:mut ([items plan -> edits])
          (vec-with-mut #:types (IndexEdit i32) items slot
            (lambda ([item : (Mut IndexEdit)])
              (when (= part 0)
                (set-field! item has-null #f)
                (if before
                    (begin
                      (set-field! item before-match #t)
                      (with-view #:mut ([b item -> before]) (bytes-clear! b)))
                    (begin
                      (set-field! item after-match #t)
                      (with-view #:mut ([b item -> after]) (bytes-clear! b)))))
              (let ([cols (zext u64 (field (field item meta) ncols))])
                (cond
                  [(and (< part 16) (< part cols))
                   (array-ref (field (field item meta) col-idxs) part)]
                  [(field item is-partial)
                   (let ([wi (- part cols)])
                     (with-view ([wt item -> where-terms])
                       (vec-with-ref wt wi (lambda (t) (field t col-idx)) -2)))]
                  [else -2])))
            -2)))))

(define-fn (sql-indexes-cell! [plan : (Mut SqlWriteIndexes)] [v : BvCell] [slab : (Ref Bytes)]) -> i32
  (sql-write-with-cell v slab
    (lambda ([data : (Ref (Slice u8 n))] [n : u64])
      (sql-indexes-value-sub! plan (field v tag) (field v subtype) (field v ival) (field v fval) data n))))

;; Borrow only columns actually requested by the index plan. A malformed
;; or incomplete row leaves the corresponding key set unready for apply.
(define-fn (sql-indexes-view! [plan : (Mut SqlWriteIndexes)] [view : (Ref SqlWriteView)]
                              [before : bool] [force : bool]) -> bool
  (let ([width (field view width)]
        [first (with-view ([vpk view -> pk])
                 (sql-indexes-start-pk! plan before (field view id) vpk force))])
    (when (or (= width 0) (> width 64)) (return #f))
    (with-view ([slab view -> slab])
      (let ([size (bytes-len slab)])
        (loop ([next : i32 first])
          (cond
            [(= next -1) #t]
            [(>= (zext u64 next) width) #f]
            [else
             (let* ([cell (array-ref (field view cells) (zext u64 next))]
                    [v (field cell value)])
               (if (sql-valid-view-cell? v size)
                   (recur (sql-write-with-cell v slab
                            (lambda ([data : (Ref (Slice u8 n))] [n : u64])
                              (sql-indexes-value-sub! plan (field v tag) (field cell subtype)
                                                      (field v ival) (field v fval) data n))))
                   #f))]))))))

;; Without BEFORE triggers the original result row remains authoritative.
;; DELETE can materialize a sparse row. Consult only the active keys.
(define-fn (sql-indexes-previous! [plan : (Mut SqlWriteIndexes)] [row : (Ref SqlResultRow)]
                                  [force : bool]) -> bool
  (let ([first
         (if (field (field plan table) without-rowid)
             (let ([pk (bytes-empty)])
               (unless (with-view ([tm plan -> table]) (encode-result-pk-meta! tm row pk))
                 (return #f))
               (sql-indexes-start-pk! plan #t 0 pk force))
             (sql-indexes-start! plan #t (field row rowid) force))])
    (with-view ([items row -> values])
      (let-view ([(cells width) (boxed-slice-view items)])
        (and (> width 0) (<= width 64)
             (loop ([next : i32 first])
               (cond
                 [(= next -1) #t]
                 [(>= (zext u64 next) width) #f]
                 [else
                  (recur
                    (let-view ([v (slice-at cells (zext u64 next))])
                      (with-view ([bytes v -> data])
                        (let-view ([(data n) (boxed-slice-view bytes)])
                          (sql-indexes-value-sub! plan (field v tag) (field v subtype)
                                                  (field v i) (field v f) data n)))))])))))))

(define-fn (sql-indexes-start-pk! [plan : (Mut SqlWriteIndexes)] [before : bool] [id : i64]
                                  [pk : (Ref Bytes)] [force-all : bool]) -> i32
  (var [ready : bool (field plan old-ready)])
  (with-view #:mut ([items plan -> edits])
    (let-view #:mut ([(edits count) (vec-mut-slice items)])
      (for-index ([i count])
        (let-view #:mut ([item (slice-at edits i)])
          (let ([active (and (> (field (field item meta) ncols) 0)
                             (or force-all (field item selected)))])
            (when (!= active (field item active)) (set! ready #f))
            (set-field! item active active))))))
  (set-field! plan old-ready ready)
  (set-field! plan bound #t)
  (set-field! plan slot 0)
  (set-field! plan part 0)
  (set-field! plan before before)
  (set-field! plan new-ready #f)
  (if before
      (begin
        (set-field! plan old-ready #f)
        (set-field! plan old-id id)
        (with-view #:mut ([opk plan -> old-pk])
          (bytes-clear! opk)
          (when (> (bytes-len pk) 0) (bytes-append! opk pk))))
      (begin
        (set-field! plan new-id id)
        (with-view #:mut ([npk plan -> new-pk])
          (bytes-clear! npk)
          (when (> (bytes-len pk) 0) (bytes-append! npk pk)))))
  (next-column! plan))

(define-fn (sql-indexes-start! [plan : (Mut SqlWriteIndexes)] [before : bool] [id : i64]
                               [force-all : bool]) -> i32
  (let ([empty (bytes-empty)])
    (sql-indexes-start-pk! plan before id empty force-all)))

(define-fn (append-column! [out : (Mut Bytes)] [tag : i32] [subtype : u8] [i : i64] [f : f64]
                           [data : (Ref (Slice u8 n))] [n : u64] [coll : u8] [desc : bool]) -> Unit
  (let ([start (bytes-len out)])
    ;; Reserve room for the common single value and its rowid in one go.
    (when (= start 0) (bytes-reserve! out (if (and (or (= tag 3) (= tag 4)) (< n 1024))
                                             (+ n 11) 24)))
    (cond
      [(and (= tag 3) (= subtype 69))
       (bytes-push! out #x21)
       (bytes-push-be-u64! out (zext u64 i))]
      [(or (= tag 1) (and (= tag 2) (f= f f))) (key-append-number! out (= tag 1) i f)]
      [(or (= tag 3) (= tag 4)) (key-append-slice! out data n (= tag 3) coll)]
      [else (bytes-push! out #x05)])
    (when desc (key-invert-tail! out start))))

(define-fn (sql-indexes-value-sub! [plan : (Mut SqlWriteIndexes)] [tag : i32] [subtype : u8]
                                   [i : i64] [f : f64]
                                   [data : (Ref (Slice u8 n))] [n : u64]) -> i32
  (when (or (< tag 1) (> tag 5) (> n #x7ffffffffffffffe)) (return -2))
  (let* ([slot (field plan slot)] [part (field plan part)] [before (field plan before)]
         [size
          (with-view #:mut ([items plan -> edits])
            (vec-with-mut #:types (IndexEdit u64) items slot
              (lambda ([item : (Mut IndexEdit)])
                (let* ([cols (zext u64 (field (field item meta) ncols))]
                       [wn (if (field item is-partial)
                               (with-view ([wt item -> where-terms]) (vec-len wt))
                               0)]
                       [total (+ cols wn)])
                  (cond
                    [(and (< part cols) (< part 16))
                     (let ([coll (array-ref (field (field item meta) colls) part)]
                           [desc (!= (array-ref (field (field item meta) desc) part) 0)])
                       (when (= tag 5) (set-field! item has-null #t))
                       (if before
                           (with-view #:mut ([key item -> before])
                             (append-column! key tag subtype i f data n coll desc))
                           (with-view #:mut ([key item -> after])
                             (append-column! key tag subtype i f data n coll desc)))
                       total)]
                    [(and (field item is-partial) (>= part cols) (< part total))
                     (let* ([wi (- part cols)]
                            [ok (with-view ([wt item -> where-terms])
                                  (vec-with-ref wt wi
                                    (lambda (t) (sql-partial-term-match? t tag i f data n))
                                    #f))])
                       (unless ok
                         (if before
                             (set-field! item before-match #f)
                             (set-field! item after-match #f)))
                       total)]
                    [else 0])))
              0))])
    (when (= size 0) (return -2))
    (if (= (+ part 1) size)
        (begin (set-field! plan slot (+ slot 1)) (set-field! plan part 0))
        (set-field! plan part (+ part 1)))
    (next-column! plan)))

(define-fn (sql-indexes-value! [plan : (Mut SqlWriteIndexes)] [tag : i32] [i : i64] [f : f64]
                               [data : (Ref (Slice u8 n))] [n : u64]) -> i32
  (sql-indexes-value-sub! plan tag 0 i f data n))

;; UPDATE may touch a column but leave the physical key unchanged, for
;; example after case folding. Compare the actual encoding and rowid / PK.
(define-fn (sql-indexes-changes! [plan : (Mut SqlWriteIndexes)]) -> bool
  (unless (and (field plan old-ready) (field plan new-ready)) (return #f))
  (let ([same-key (if (field (field plan table) without-rowid)
                      (with-view ([a plan -> old-pk] [b plan -> new-pk]) (bytes-eq a b))
                      (= (field plan old-id) (field plan new-id)))])
    (when same-key
      (with-view #:mut ([items plan -> edits])
        (let-view #:mut ([(edits count) (vec-mut-slice items)])
          (for-index ([j count])
            (let-view #:mut ([item (slice-at edits j)])
              (when (field item active)
                (if (field item is-partial)
                    (when (and (= (if (field item before-match) 1 0)
                                  (if (field item after-match) 1 0))
                               (or (not (field item after-match))
                                   (with-view ([a item -> before] [b item -> after]) (bytes-eq a b))))
                      (set-field! item active #f))
                    (when (with-view ([a item -> before] [b item -> after]) (bytes-eq a b))
                      (set-field! item active #f))))))))))
  #t)

;; UNIQUE probes consult the private log and register the whole prefix
;; range in SSI. Never probe NULL or unmodified keys. REPLACE can run SQL
;; between hits, so return the first hit and resume on demand.
(define-fn (probe-pk! [tx : (Mut TxState)] [item : (Ref IndexEdit)] [hi : (Mut Bytes)]
                      [id : (Mut i64)] [out-pk : (Mut Bytes)]) -> i32
  #:effects (TableNotFound Corrupt SqlCollate WriteInterrupted)
  (unless (and (field item active) (field item unique) (not (field item has-null))
               (or (not (field item is-partial)) (field item after-match)))
    (return 0))
  (with-view ([lo item -> after] [im item -> meta])
    (if (field item custom)
        (sql-custom-probe-pk! tx im lo id out-pk)
        (begin
          (bytes-clear! hi)
          (bytes-append! hi lo)
          (bv-key-append-ff9! hi)
          (match (tx-idx-unique-probe tx (field im index-id) lo hi)
            [(KNoEntry) 0]
            [(KSomeEntry rid full-key)
             (mut-set! id rid)
             (when (field im without-rowid)
               (let-view ([(ks kn) (bytes-slice full-key)])
                 (let ([plen (zext u64 rid)])
                   (unless (and (>= rid 0) (<= plen kn)) (perform Corrupt))
                   (bytes-clear! out-pk)
                   (let ([pklen (-! kn plen)])
                     (let-view ([pks (sub-slice ks plen pklen)])
                       (bytes-append-slice! out-pk pks pklen))))))
             1])))))

(define-fn (sql-indexes-next-pk! [plan : (Mut SqlWriteIndexes)] [tx : (Mut TxState)]
                                 [from : u64] [id : (Mut i64)] [out-pk : (Mut Bytes)]) -> i32
  #:effects (SqlCollate WriteInterrupted)
  (unless (field plan new-ready) (return -2))
  (handle
    (with-view #:mut ([items plan -> edits] [hi plan -> upper])
      (let-view ([(edits n) (vec-slice items)])
        (loop ([j : u64 from])
          (if (>= j n)
              -1
              (let ([rc (let-view ([item (slice-at edits j)]) (probe-pk! tx item hi id out-pk))])
                (cond [(= rc 0) (recur (+! j 1))]
                      [(= rc 1) (trunc i32 j)]
                      [else rc]))))))
    [(TableNotFound) -2]
    [(Corrupt) -11]))

(define-fn (sql-indexes-next! [plan : (Mut SqlWriteIndexes)] [tx : (Mut TxState)]
                              [from : u64] [id : (Mut i64)]) -> i32
  #:effects (SqlCollate WriteInterrupted)
  (let ([dummy (bytes-empty)])
    (sql-indexes-next-pk! plan tx from id dummy)))

;; UPSERT examines all conflicts before choosing a matching clause.
(define-fn (sql-indexes-conflicts! [plan : (Mut SqlWriteIndexes)] [tx : (Mut TxState)]
                                   [hits : (Mut SqlWriteConflicts)]) -> i32
  #:effects (SqlCollate WriteInterrupted)
  (var [id : i64 0])
  (let ([hit-pk (bytes-empty)]
        [without (field (field plan table) without-rowid)])
    (loop ([start : u64 0])
      (let ([slot (sql-indexes-next-pk! plan tx start id hit-pk)])
        (cond
          [(= slot -1) 0]
          [(< slot 0) slot]
          [else
           (let* ([j (zext u64 slot)]
                  [ok
                   (with-view ([items plan -> edits])
                     (vec-with-ref #:types (IndexEdit bool) items j
                       (lambda ([item : (Ref IndexEdit)])
                         (with-view ([meta item -> meta])
                           (let ([n (zext u64 (field meta ncols))])
                             (and (<= n 16)
                                  (let-view ([all (array-slice (field meta col-idxs))])
                                    (let-view ([cols (sub-slice all 0 n)])
                                      (if without
                                          (sql-conflict-index-pk! hits hit-pk cols n)
                                          (sql-conflict-index! hits id cols n)))))))) #f))])
             (if ok (recur (+ j 1)) -11))])))))

;; With a single unique index, its prefix and the conflicting rowid
;; identify every secondary entry to erase. Preserve the new prefix.
(define-fn (sql-indexes-delete-hit! [plan : (Ref SqlWriteIndexes)] [tx : (Mut TxState)]
                                    [id : i64]) -> bool
  (when (or (field plan custom) (not (field plan new-ready))
            (field (field plan table) without-rowid)) (return #f))
  (handle
    (with-view ([items plan -> edits])
      (let-view ([(edits n) (vec-slice items)])
        (and (= n 1)
             (let-view ([item (slice-at edits 0)])
               (and (field item active) (field item unique) (not (field item has-null))
                    (with-view ([lo item -> after])
                      (let ([key (bytes-clone lo)])
                        (key-encode-rowid-suffix! key id)
                        (tx-idx-delete tx (field (field item meta) index-id) key)
                        #t)))))))
    [(Conflict) #f]))

(define-fn (delete-victim! [plan : (Ref SqlWriteIndexes)] [tx : (Mut TxState)]
                           [id : i64] [row : (Mut BvRowBuf)]) -> bool
  #:effects (Conflict Corrupt TableNotFound)
  (and (with-view ([tm plan -> table])
         (sql-write-point! tx tm id (field plan columns) row))
       (begin (sql-indexes-erase! plan tx row) #t)))

(define-fn (delete-victim-pk! [plan : (Ref SqlWriteIndexes)] [tx : (Mut TxState)]
                              [pk : (Ref Bytes)] [row : (Mut BvRowBuf)]) -> bool
  #:effects (Conflict Corrupt TableNotFound)
  (and (with-view ([tm plan -> table])
         (sql-write-point-pk! tx tm pk (field plan columns) row))
       (begin (sql-indexes-erase! plan tx row) #t)))

;; A REPLACE without triggers or child actions can resolve every hit in
;; one pass over the staged keys.
(define-fn (sql-indexes-replace! [plan : (Mut SqlWriteIndexes)] [tx : (Mut TxState)]
                                 [rid : i64] [primary : bool] [reuse : bool]
                                 [out : (Mut i64)]) -> i32
  #:effects (SqlCollate WriteInterrupted)
  (let ([n (with-view ([items plan -> edits]) (vec-len items))]
        [width (zext u64 (field (field plan table) ncols))]
        [tid (field (field plan table) table-id)]
        [without (field (field plan table) without-rowid)])
    (when without
      (unless (and (field plan new-ready) (> width 0) (<= width 64)) (return -11))
      (let ([cid (with-view ([tm plan -> table]) (sql-table-clustered-id tx tm))])
        (when (< cid 0) (return -1))
        (when (= (field plan columns) 0)
          (return (if (and primary
                           (= (with-view ([npk plan -> new-pk])
                                (sql-write-present-pk tx (zext u32 cid) npk)) 1))
                      1 0)))
        (let* ([row (take-scratch-row! plan width)]
               [hit-pk (bytes-empty)]
               [rc : i32
                (handle
                  (let ([hit (and primary
                                  (let ([np (with-view ([p plan -> new-pk]) (bytes-clone p))])
                                    (delete-victim-pk! plan tx np row)))])
                    (var [id : i64 0])
                    (loop ([from : u64 0] [changed : bool hit])
                      (let ([slot (sql-indexes-next-pk! plan tx from id hit-pk)])
                        (cond
                          [(= slot -1) (if changed 1 0)]
                          [(< slot 0) (if (= slot -2) -1 slot)]
                          [else
                           (unless (delete-victim-pk! plan tx hit-pk row)
                             (tx-idx-delete tx (zext u32 cid) (bytes-clone hit-pk)))
                           (recur (+ (zext u64 slot) 1) #t)]))))
                  [(Corrupt) -11]
                  [(TableNotFound) -1]
                  [(Conflict) (if (field tx read-only) -8 -13)])])
          (restore-scratch-row! plan row)
          (return rc))))
    (unless (and (field plan new-ready) (> n 0) (> width 0) (<= width 64)
                 (or (not reuse) (and (not primary) (= n 1))))
      (return -11))
    (let* ([single (and (= n 1) (not (field plan custom)))]
           [need-row (not (and single (not primary)))]
           [row (if need-row (take-scratch-row! plan width) (bv-rowbuf-new 0))]
           [rc : i32
            (handle
              ;; A custom comparator can match a victim whose physical key
              ;; differs from the proposed prefix. Fetch it before erasing.
              (let ([hit (and primary (delete-victim! plan tx rid row))])
                (var [id : i64 0])
                (loop ([from : u64 0] [changed : bool hit])
                  (let ([slot (sql-indexes-next! plan tx from id)])
                    (cond
                      [(= slot -1) (if changed 1 0)]
                      [(< slot 0) (if (= slot -2) -1 slot)]
                      [(and reuse single) (mut-set! out id) 2]
                      [else
                       (if single
                           (begin
                             (if (sql-indexes-delete-hit! plan tx id)
                                 (begin (tx-delete tx tid id) (recur (+ (zext u64 slot) 1) #t))
                                 -1))
                           (begin
                             (unless (delete-victim! plan tx id row) (tx-delete tx tid id))
                             (recur (+ (zext u64 slot) 1) #t)))]))))
              [(Corrupt) -11]
              [(TableNotFound) -1]
              [(Conflict) (if (field tx read-only) -8 -13)])])
      (when need-row (restore-scratch-row! plan row))
      rc)))

;; Prepared UPDATE and DELETE use inclusive bounds on a one-column index.
(define-fn (sql-index-bounds! [lo : (Mut Bytes)] [hi : (Mut Bytes)]
                              [at : i32] [ai : i64] [af : f64] [a : (Ref (Slice u8 n))] [n : u64]
                              [bt : i32] [bi : i64] [bf : f64] [b : (Ref (Slice u8 m))] [m : u64]
                              [coll : u8] [desc : bool]) -> bool
  (bytes-clear! lo)
  (bytes-clear! hi)
  (if desc
      (begin (append-column! lo bt 0 bi bf b m coll #t)
             (append-column! hi at 0 ai af a n coll #t))
      (begin (append-column! lo at 0 ai af a n coll #f)
             (append-column! hi bt 0 bi bf b m coll #f)))
  (bv-key-append-ff9! hi)
  (<= (bytes-cmp lo hi) 0))

(define-fn (sql-indexes-apply! [plan : (Mut SqlWriteIndexes)] [tx : (Mut TxState)]
                               [erase : bool]) -> i32
  (unless (if erase (field plan old-ready) (field plan new-ready)) (return -1))
  (if erase (set-field! plan old-ready #f) (set-field! plan new-ready #f))
  (let ([id (if erase (field plan old-id) (field plan new-id))]
        [without (field (field plan table) without-rowid)])
    (handle
      (begin
        (with-view #:mut ([items plan -> edits])
          (with-view ([opk plan -> old-pk] [npk plan -> new-pk])
            (let-view #:mut ([(edits count) (vec-mut-slice items)])
              (for-index ([j count])
                (let-view #:mut ([item (slice-at edits j)])
                  (when (and (field item active)
                             (or (not (field item is-partial))
                                 (if erase (field item before-match) (field item after-match))))
                    (let ([iid (field (field item meta) index-id)]
                          [key (if erase (replace-field! item before (bytes-empty))
                                        (replace-field! item after (bytes-empty)))])
                      (if without
                          (let ([pk-off (bytes-len key)])
                            (if erase (bytes-append! key opk) (bytes-append! key npk))
                            (if erase
                                (tx-idx-delete tx iid key)
                                (tx-idx-put tx iid key (zext i64 pk-off))))
                          (begin
                            (key-encode-rowid-suffix! key id)
                            (if erase (tx-idx-delete tx iid key) (tx-idx-put tx iid key id)))))))))))
        0)
      [(Conflict) -1])))

;; In a multi-row ABORT update the complete replacement set has already
;; been evaluated. Remove each original key before probing the first new
;; one so rows can exchange unique values. Preserve the failing operation
;; for diagnostics. The caller owns the enclosing statement savepoint.
(define-fn (sql-update-remove! [plan : (Mut SqlWriteIndexes)] [tx : (Mut TxState)] [tid : u32]
                               [rows : (Ref (Slice SqlResultRow n))] [n : u64] [changes-pk : bool]) -> i32
  (let ([without (field (field plan table) without-rowid)]
        [indexed (with-view ([items plan -> edits]) (> (vec-len items) 0))])
    (let ([cid (if without (with-view ([tm plan -> table]) (sql-table-clustered-id tx tm)) -1)])
      (when (and without changes-pk (< cid 0)) (return -1))
      (handle
        (loop ([r : u64 0])
          (if (< r n)
              (let ([rc : i32 (let-view ([row (slice-at rows r)])
                          (cond
                            [(and (or indexed without) (not (sql-indexes-previous! plan row #f))) -11]
                            [(and indexed (!= (sql-indexes-apply! plan tx #t) 0)) 1]
                            [else
                             (when changes-pk
                               (if without
                                   (tx-idx-delete tx (zext u32 cid)
                                                  (with-view ([opk plan -> old-pk]) (bytes-clone opk)))
                                   (tx-delete tx tid (field row rowid))))
                             0]))])
                (if (= rc 0) (recur (+! r 1)) rc))
              0))
        [(Conflict) 2]))))

;; Prepared DELETE has no triggers, subqueries or FK actions. A point
;; read records just its key in SSI. A range pins the complete source view
;; before appending writes, including when this transaction already wrote.
(define-fn (sql-delete-table! [plan : (Mut SqlWriteIndexes)] [tx : (Mut TxState)]
                              [lo : i64] [hi : i64] [point : bool]) -> i64
  #:effects (WriteInterrupted)
  (let ([width (zext u64 (field (field plan table) ncols))])
    (when (or (= width 0) (> width 64) (and point (!= lo hi))) (return -11))
    (when (> lo hi) (return 0))
    (if point
        (let* ([row (take-scratch-row! plan width)]
               [rc : i64
                (handle
                  (if (delete-victim! plan tx lo row) 1 0)
                  [(Corrupt) -11]
                  [(TableNotFound) -1]
                  [(Conflict) (if (field tx read-only) -8 -13)])])
          (restore-scratch-row! plan row)
          rc)
        (handle
          (with-view ([tm plan -> table])
            (let ([cur (WriteTableCur (tx-table-cursor-open tx (field tm table-id) lo hi 0 #f))])
              (var [changes : i64 0])
              (let ([rc (handle
                          (sql-write-scan! cur tm (field plan columns))
                          [(WriteRow row)
                           (sql-indexes-erase! plan tx row)
                           (set! changes (+ changes 1))
                           0])])
                (if (= rc 0) changes (sext i64 rc)))))
          [(Corrupt) -11]
          [(TableNotFound) -1]
          [(Conflict) (if (field tx read-only) -8 -13)]))))

;; Use `tx-index-cursor-open-dml` + `tx-index-cursor-next-rowids!` so repeated
;; DELETEs inside a transaction skip O(N) CoW index overlay rebuilds.
(define-fn (delete-range! [plan : (Mut SqlWriteIndexes)] [tx : (Mut TxState)] [iid : u32]
                          [unique-point : bool]) -> i64
  #:effects (WriteInterrupted)
  (let ([width (zext u64 (field (field plan table) ncols))])
    (when (or (= width 0) (> width 64)) (return -11))
    (let* ([row (take-scratch-row! plan width)]
           [rc : i64
            (handle
              (if unique-point
                  (match (with-view ([lo plan -> lo] [hi plan -> hi])
                           (tx-idx-unique-probe tx iid lo hi))
                    [(KNoEntry) 0]
                    [(KSomeEntry id _key) (if (delete-victim! plan tx id row) 1 0)])
                  (let ([cur (with-view ([lo plan -> lo] [hi plan -> hi])
                               (tx-index-cursor-open-dml tx iid lo hi))]
                        [rids (array-repeat (zext i64 0) 256)])
                    (var [changes : i64 0])
                    (loop ()
                      (cond
                        [(!= (sqlite_io_peek_page_err) 0) -1]
                        [(not (tx-index-cursor-valid? cur)) changes]
                        [(perform WriteInterrupted) -9]
                        [else
                         (let ([got (let-view #:mut ([out (array-slice rids)])
                                      (tx-index-cursor-next-rowids! cur tx out 256))])
                           (if (= got 0)
                               (if (!= (sqlite_io_peek_page_err) 0) -1 changes)
                               (begin
                                 (for-index ([j (min got 256)])
                                   (when (delete-victim! plan tx (array-ref rids j) row)
                                     (set! changes (+ changes 1))))
                                 (recur))))]))))
              [(Corrupt) -11]
              [(TableNotFound) -1]
              [(Conflict) (if (field tx read-only) -8 -13)])])
      (restore-scratch-row! plan row)
      rc)))

;; The binder selects a single column with exact affinity. Derive key
;; direction, collation, uniqueness and index id from that same plan slot.
(define-struct SqlWriteLookup #:layout c
  [status : i32] [id : u32] [unique-point : bool] [lo : Bytes] [hi : Bytes])

(define-struct SqlWriteLookupMeta #:layout c
  [status : i32] [id : u32] [unique-point : bool])

(define-fn (sql-write-lookup-into! [plan : (Mut SqlWriteIndexes)] [slot : u64] [point : bool] [tag : i32]
                                   [ai : i64] [a : (Ref (Slice u8 n))] [n : u64]
                                   [bi : i64] [b : (Ref (Slice u8 m))] [m : u64]) -> SqlWriteLookupMeta
  (var [meta : SqlWriteLookupMeta (SqlWriteLookupMeta -11 0 #f)])
  (when (or (= tag 1) (= tag 3) (= tag 4))
    (with-view #:mut ([items plan -> edits] [lo plan -> lo] [hi plan -> hi])
      (let-view ([(edits count) (vec-slice items)])
        (when (< slot count)
          (let-view ([item (slice-at edits slot)])
            (with-view ([im item -> meta])
              (when (= (field im ncols) 1)
                (let* ([coll (array-ref (field im colls) 0)]
                       [desc (!= (array-ref (field im desc) 0) 0)]
                       [valid
                        (if point
                            (sql-index-bounds! lo hi tag ai 0.0 a n tag ai 0.0 a n coll desc)
                            (sql-index-bounds! lo hi tag ai 0.0 a n tag bi 0.0 b m coll desc))])
                  (set! meta (SqlWriteLookupMeta (if valid 1 0) (field im index-id)
                                                 (and point (field item unique))))))))))))
  meta)

(define-fn (sql-write-lookup [plan : (Ref SqlWriteIndexes)] [slot : u64] [point : bool] [tag : i32]
                            [ai : i64] [a : (Ref (Slice u8 n))] [n : u64]
                            [bi : i64] [b : (Ref (Slice u8 m))] [m : u64]) -> SqlWriteLookup
  (let ([lookup (SqlWriteLookup -11 0 #f (bytes-empty) (bytes-empty))])
    (when (or (= tag 1) (= tag 3) (= tag 4))
      (with-view ([items plan -> edits])
        (let-view ([(edits count) (vec-slice items)])
          (when (< slot count)
            (let-view ([item (slice-at edits slot)])
              (with-view ([im item -> meta])
                (when (= (field im ncols) 1)
                  (let* ([coll (array-ref (field im colls) 0)]
                         [desc (!= (array-ref (field im desc) 0) 0)]
                         [valid
                          (with-view #:mut ([lo lookup -> lo] [hi lookup -> hi])
                            (if point
                                (sql-index-bounds! lo hi tag ai 0.0 a n tag ai 0.0 a n coll desc)
                                (sql-index-bounds! lo hi tag ai 0.0 a n tag bi 0.0 b m coll desc)))])
                    (set-field! lookup status (if valid 1 0))
                    (set-field! lookup id (field im index-id))
                    (set-field! lookup unique-point (and point (field item unique)))))))))))
    lookup))

(define-fn (sql-delete-index! [plan : (Mut SqlWriteIndexes)] [tx : (Mut TxState)]
                              [slot : u64] [point : bool] [tag : i32]
                              [ai : i64] [a : (Ref (Slice u8 n))] [n : u64]
                              [bi : i64] [b : (Ref (Slice u8 m))] [m : u64]) -> i64
  #:effects (WriteInterrupted)
  (let ([lookup (sql-write-lookup-into! plan slot point tag ai a n bi b m)])
    (if (<= (field lookup status) 0)
        (sext i64 (field lookup status))
        (delete-range! plan tx (field lookup id) (field lookup unique-point)))))
