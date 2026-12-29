#lang bedrock

;; Verify the table and each candidate index against one read-only root.
;; Diagnostics refer to slots in the retained table/index schema, so the ABI
;; can format names without exposing a pointer to the checked plan.
(require bedrock/std/vec "../common/bytes.rkt" "../storage/mvcc.rkt" "../storage/kbtree.rkt" "../format/key-codec.rkt"
         "../runtime/volcano-expr.rkt" "../sql-core/sql-table.rkt" "../sql-core/sql-index.rkt" "../sql-core/sql-collation.rkt"
         "../runtime/sql-sets.rkt" "../sql-rows/sql-write-rows.rkt"
         (only-in "../runtime/sql-rows.rkt" SqlCollate)
         (only-in "../grammar/sql-parser-ast.rkt" COLL_CUSTOM_UNRESOLVED IDX_KIND_BTREE)
         (only-in "../storage/storage-io.rkt" sqlite_io_take_page_err))

(provide SqlIntegrity SqlIntegrityIssue IntegrityIndex sql-integrity-new sql-integrity-issue!
         sql-integrity-record! sql-integrity-probe! sql-integrity-counts!)

;; Codes match the diagnostic formatter in engine/integrity.brk.
(define-const BAD_SCHEMA : i32 1)
(define-const BAD_TABLE : i32 2)
(define-const BAD_COLUMNS : i32 3)
(define-const BAD_INDEX : i32 4)
(define-const DUPLICATE_KEY : i32 5)
(define-const MISSING_ENTRY : i32 6)
(define-const INDEX_COUNT : i32 7)
(define-const TABLE_COUNT : i32 8)
(define-const NULL_FIELD : i32 9)
(define-const BAD_RECORD : i32 10)

(define-struct SqlIntegrityIssue #:layout c [code : i32] [slot : i32] [id : i64])

;; A partial index holds only the rows that satisfy `where-terms`; `matched` counts them.
(define-struct IntegrityIndex #:layout c
  [slot : i32] [count : i64] [meta : BvIdxMeta] [unique : bool] [custom : bool]
  [is-clustered-pk : bool] [keys : SqlRowSet]
  [is-partial : bool] [where-terms : (Vec SqlPartialTerm)] [matched : i64])

(define-struct SqlIntegrity #:layout c
  [indexes : (Vec IntegrityIndex)] [issues : (Vec SqlIntegrityIssue)]
  [seen : SqlUniqueKeys] [key : Bytes]
  [status : i32] [full : bool] [packed : bool] [without-rowid : bool]
  [width : u64] [required : u64] [mask : u64] [rows : i64] [visited : i64])

(define-fn (sql-integrity-issue! [s : (Ref SqlIntegrity)] [i : u64] [out : (Mut SqlIntegrityIssue)]) -> bool
  (with-view ([items s -> issues])
    (let-view ([(xs n) (vec-slice items)])
      (if (< i n) (begin (mut-set! out (slice-ref xs i)) #t) #f))))

(define-fn (report! [s : (Mut SqlIntegrity)] [code : i32] [slot : i32]) -> Unit
  (with-view #:mut ([issues s -> issues])
    (vec-push! issues (SqlIntegrityIssue code slot 0))))

(define-fn (bind-index! [s : (Mut SqlIntegrity)] [tx : (Ref TxState)] [t : (Ref SqlTable)]
                        [im : (Ref SqlIndex)] [slot : i32] [registry : (Ref SqlCollations)]) -> Unit
  (let ([n (zext u64 (field im ncols))] [iid (field im engine-idx-id)]
        [meta (bv-idx-meta-empty)] [unique (field im is-unique)]
        [is-cpk (field im is-clustered-pk)])
    (when (or (= n 0) (> n 16) (< iid 0)) (report! s BAD_COLUMNS slot) (return (void)))
    (set-field! meta index-id (trunc u32 iid))
    (set-field! meta ncols (trunc u32 n))
    (set-field! meta col-idxs (field im col-idxs))
    (set-field! meta is-clustered-pk is-cpk)
    (set-field! meta without-rowid (field s without-rowid))
    (var [custom : bool #f])
    (var [mask : u64 0])
    (for-index ([j n])
      (let* ([ci (array-ref (field im col-idxs) j)] [c (zext u64 ci)]
             [declared (array-ref (field im colls) j)])
        (when (or (>= c 64) (>= c (field s width))) (report! s BAD_COLUMNS slot) (return (void)))
        (set! mask (bitor mask (shl 1 c)))
        (array-set! (field meta desc) j (if (array-ref (field im desc) j) 1 0))
        (let ([coll (if (= declared COLL_CUSTOM_UNRESOLVED)
                        (sql-column-collation registry t ci) declared)])
          (when (= coll COLL_CUSTOM_UNRESOLVED)
            (set-field! s status (- -1 ci))
            (return (void)))
          (when (and unique (> coll 2)) (set! custom #t))
          (array-set! (field meta colls) j coll))))
    (let* ([count (tx-snapshot-idx-verify tx (field meta index-id))]
           [fault (sqlite_io_take_page_err)])
      (when (or (< count 0) (!= fault 0)) (report! s BAD_INDEX slot) (return (void)))
      (when (!= (field im index-kind) IDX_KIND_BTREE) (return (void)))
      (when (field s full)
        (when (or custom (field im is-partial)) (set-field! s packed #f))
        (set-field! s mask (bitor (bitor (field s mask) mask)
                                  (with-view ([terms im -> where-terms]) (sql-partial-mask terms))))
        (let* ([width : u64 (if custom n 0)]
               [keys (let-view ([a (array-slice (field meta colls))] [colls (sub-slice a 0 width)])
                       (sql-rowset-new colls width 0))])
          (with-view #:mut ([items s -> indexes])
            (vec-push! items (IntegrityIndex slot count meta unique custom is-cpk keys (field im is-partial)
                                             (with-view ([terms im -> where-terms]) (sql-partial-terms-clone terms)) 0))))))))

(define-fn (sql-integrity-new [tx : (Ref TxState)] [tid : u32] [t : (Ref SqlTable)]
                              [indexes : (Ref SqlIndexes)] [registry : (Ref SqlCollations)]
                              [full : bool]) -> SqlIntegrity
  (let* ([width (with-view ([fields t -> cols]) (vec-len fields))]
         [checks (> (field (field t layout) n-checks) 0)]
         [without (!= (field (field t layout) without-rowid) 0)]
         [s (SqlIntegrity (vec-new #:types (IntegrityIndex)) (vec-new #:types (SqlIntegrityIssue))
                          (sql-unique-keys-new) (bytes-empty) 0 full
                          (and full (not checks) (not without)) without
                          width 0 0 0 0)])
    (when (or (= width 0) (> width 64))
      (report! s BAD_SCHEMA 0)
      (set-field! s status 11)
      (return s))
    (if without
        (let* ([cid (tx-table-clustered-idx tx tid)]
               [trows (tx-snapshot-table-verify tx tid)]
               [rows (if (>= cid 0) (tx-snapshot-idx-verify tx (zext u32 cid)) -1)]
               [fault (sqlite_io_take_page_err)])
          (when (or (< cid 0) (!= trows 0) (< rows 0) (!= fault 0))
            (report! s BAD_TABLE 0)
            (set-field! s status 11))
          (set-field! s rows rows))
        (let* ([rows (tx-snapshot-table-verify tx tid)] [fault (sqlite_io_take_page_err)])
          (when (or (< rows 0) (!= fault 0)) (report! s BAD_TABLE 0) (set-field! s status 11))
          (set-field! s rows rows)))
    (with-view ([fields t -> cols])
      (for-index ([i width])
        (when (and (!= (trunc i32 i) (field (field t layout) int-pk-col))
                   (vec-with-ref fields i (lambda (f) (field f not-null)) #f))
          (set-field! s required (bitor (field s required) (shl 1 i))))))
    (set-field! s mask (if checks #xffffffffffffffff (field s required)))
    (with-view ([items indexes -> entries])
      (let-view ([(refs n) (vec-slice items)])
        (for-index ([i n])
          (when (>= (field s status) 0)
            (let-view ([entry (slice-at refs i)] [im (shared-deref entry)])
              (bind-index! s tx t im (trunc i32 i) registry))))))
    s))

;; Keep the order of row diagnostics. The expression evaluator checks the
;; borrowed row between the NOT NULL pass and the secondary-index probes.
(define-fn (sql-integrity-record! [s : (Mut SqlIntegrity)] [view : (Ref SqlWriteView)]) -> bool
  (set-field! s visited (+ (field s visited) 1))
  (with-view #:mut ([items s -> issues])
    (vec-clear! items)
    (let ([n (field view width)] [id (field view id)])
      (if (or (= n 0) (> n 64) (!= n (field s width)))
          (vec-push! items (SqlIntegrityIssue BAD_RECORD 0 id))
          (when (!= (field s required) 0)
            (for-index ([i n])
              (when (and (!= 0 (bitand (field s required) (shl 1 i)))
                         (= (field (field (array-ref (field view cells) i) value) tag) (BV_TAG_NULL)))
                (vec-push! items (SqlIntegrityIssue NULL_FIELD (trunc i32 i) id)))))))
    (> (vec-len items) 0)))

(define-fn (logical-term! [keys : (Mut SqlRowSet)] [v : BvCell] [slab : (Ref Bytes)]) -> Unit
  (let* ([tag (field v tag)] [text (or (= tag (BV_TAG_TEXT)) (= tag (BV_TAG_BLOB)))]
         [off : u64 (if text (field v off) 0)] [len : u64 (if text (field v len) 0)])
    (let-view ([(s n) (bytes-slice slab)])
      (when (and (<= off n) (<= len (- n off)))
        (let-view ([part (sub-slice s off len)])
          (sql-rowset-key! keys tag (field v ival) (field v fval) part len))))))

(define-fn (holds? [entry : (Ref IntegrityIndex)] [view : (Ref SqlWriteView)]) -> bool
  (with-view ([terms entry -> where-terms] [slab view -> slab])
    (let-view ([(ts n) (vec-slice terms)])
      (loop ([k : u64 0])
        (or (>= k n)
            (and (let-view ([t (slice-at ts k)])
                   (let ([c (zext u64 (field t col-idx))])
                     (and (>= (field t col-idx) 0) (< c 64)
                          (sql-partial-cell-match? t (field (array-ref (field view cells) c) value) slab))))
                 (recur (+! k 1))))))))

(define-fn (probe! [tx : (Mut TxState)] [entry : (Mut IntegrityIndex)] [view : (Ref SqlWriteView)]
                   [seen : (Mut SqlUniqueKeys)] [key : (Mut Bytes)]
                   [issues : (Mut (Vec SqlIntegrityIssue))]) -> Unit
  #:effects (SqlCollate)
  (unless (holds? entry view) (return (void)))
  (set-field! entry matched (+ (field entry matched) 1))
  (bytes-clear! key)
  (let ([id (field view id)] [slot (field entry slot)] [custom (field entry custom)])
    (var [has-null : bool #f])
    (with-view #:mut ([im entry -> meta] [keys entry -> keys])
      (let ([iid (field im index-id)])
        (with-view ([slab view -> slab])
          (for-index ([j (min (zext u64 (field im ncols)) 16)])
            (let ([c (zext u64 (array-ref (field im col-idxs) j))])
              (when (>= c 64) (return (void)))
              (let ([v (field (array-ref (field view cells) c) value)])
                (when (= (field v tag) (BV_TAG_NULL)) (set! has-null #t))
                (when custom (logical-term! keys v slab))
                (bv-key-encode-cell! key v (array-ref (field im colls) j)
                                     (!= (array-ref (field im desc) j) 0) slab slab slab slab)))))
        (when (and custom has-null) (sql-rowset-reset! keys))
        (when (and (field entry unique) (not has-null)
                   (if custom (>= (sql-rowset-finish! keys #t) 0)
                       (let-view ([(buf size) (bytes-slice key)])
                         (sql-duplicate-key! seen iid buf size))))
          (vec-push! issues (SqlIntegrityIssue DUPLICATE_KEY slot id)))
        (cond
          [(field entry is-clustered-pk)
           (let ([pk-match (with-view ([vpk view -> pk]) (bytes-eq key vpk))])
             (when (or has-null (not pk-match))
               (vec-push! issues (SqlIntegrityIssue MISSING_ENTRY slot id))))]
          [(field im without-rowid)
           (let ([pko (bytes-len key)])
             (with-view ([vpk view -> pk]) (bytes-append! key vpk))
             (unless (handle
                       (match (tx-idx-first-in-range tx iid key key)
                         [(KSomeEntry rid _key) (and (>= rid 0) (= (zext u64 rid) pko))]
                         [(KNoEntry) #f])
                       [(TableNotFound) #f])
               (vec-push! issues (SqlIntegrityIssue MISSING_ENTRY slot id))))]
          [else
           (key-encode-rowid-suffix! key id)
           (unless (handle
                     (match (tx-idx-first-in-range tx iid key key)
                       [(KSomeEntry rid _key) (= rid id)]
                       [(KNoEntry) #f])
                     [(TableNotFound) #f])
             (vec-push! issues (SqlIntegrityIssue MISSING_ENTRY slot id)))])))))

(define-fn (sql-integrity-probe! [s : (Mut SqlIntegrity)] [tx : (Mut TxState)]
                                 [view : (Ref SqlWriteView)]) -> bool
  #:effects (SqlCollate)
  (with-view #:mut ([items s -> indexes] [issues s -> issues] [seen s -> seen] [key s -> key])
    (vec-clear! issues)
    (let-view #:mut ([(xs n) (vec-mut-slice items)])
      (for-index ([i n])
        (let-view #:mut ([entry (slice-at xs i)])
          (probe! tx entry view seen key issues))))
    (> (vec-len issues) 0)))

(define-fn (sql-integrity-counts! [s : (Mut SqlIntegrity)]) -> Unit
  (with-view #:mut ([issues s -> issues]) (vec-clear! issues))
  (when (field s full)
    (let ([count (field s visited)])
      (when (!= count (field s rows)) (report! s TABLE_COUNT 0))
      (with-view ([items s -> indexes])
        (with-view #:mut ([issues s -> issues])
          (let-view ([(xs n) (vec-slice items)])
            (for-index ([i n])
              (let-view ([entry (slice-at xs i)])
                (when (!= (if (field entry is-partial) (field entry matched) count) (field entry count))
                  (vec-push! issues (SqlIntegrityIssue INDEX_COUNT (field entry slot) 0)))))))))))
