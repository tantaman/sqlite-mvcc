#lang bedrock

;; 0-Unsafe, Z3-Verified Control-Plane Helpers, Decoders & Index Population
;; (`sqlite/sql-control-plane.rkt`).
;;
;; Migrated from `sqlite/engine/index.brk`, `sqlite/engine/catalog.brk`,
;; `sqlite/engine/connection.brk`, and `sqlite/engine/database.brk`.

(require bedrock/std/vec
         bedrock/std/cstring
         bedrock/std/optional-box
         "../common/bytes.rkt"
         "../storage/mvcc.rkt"
         "../search/fts.rkt"
         "../search/vec-ivf.rkt"
         "../runtime/volcano-expr.rkt"
         "../common/sql-cell.rkt"
         "../sql-core/sql-eval.rkt"
         "../sql-core/sql-table.rkt"
         "../sql-core/sql-index.rkt"
         "../sql-core/sql-enums.rkt"
         "../sql-core/sql-rich-types.rkt"
         "../sql-rows/sql-bind.rkt"
         "../sql-rows/sql-write-rows.rkt"
         "../sql-rows/sql-write-scan.rkt"
         "../sql-search/sql-search-engine.rkt"
         "../sql-core/sql-aggregate.rkt"
         "../sql-core/sql-aggregate-scan.rkt"
         "../sql-core/sql-tree.rkt"
         "../sql-core/sql-plan-expr.rkt"
         "../sql-plan/sql-plan-source.rkt"
         "../sql-plan/sql-plan-predicate.rkt"
         "../common/sql-text.rkt"
         (only-in "../storage/storage-io.rkt" sqlite_io_set_page_err sqlite_io_take_page_err)
         (only-in "../grammar/sql-parser-ast.rkt"
                  SQLITE_INTEGER SQLITE_FLOAT SQLITE_TEXT SQLITE_BLOB SQLITE_NULL
                  AFF_BLOB AFF_TEXT AFF_NUMERIC AFF_INTEGER AFF_REAL
                  COLL_BINARY COLL_NOCASE COLL_RTRIM
                  IDX_KIND_BTREE IDX_KIND_FTS IDX_KIND_VEC_FLAT IDX_KIND_VEC_IVF))

(provide CpEvalBoundExpr
         CpLookupColumn
         CpLookupKColumn
         CpFlushOp
         CpBatchOp
         CpCommitSideOp
         sql-cp-apply-column-affinity
         sql-cp-stage-non-btree-index!
         sql-cp-non-btree-insert!
         sql-cp-non-btree-delete-view!
         sql-cp-non-btree-delete-cells!
         sql-cp-fetch-col-by-rowid!
         sql-cp-fetch-col-by-pk!
         sql-cp-decode-idx-key!
         sql-cp-indexes-has-non-btree?
         sql-cp-prepare-index-bound!
         sql-cp-bound-value!
         sql-cp-init-limits!
         sql-cp-set-limit!
         sql-cp-busy-delay-ms
         sql-cp-clamp-commit-policy!
         sql-cp-clamp-sync-policy!
         sql-cp-txn-state
         sql-cp-table-col-meta!
         sql-cp-flush-object!
         sql-cp-object-commit-batch!
         sql-cp-local-commit-batch!
         sql-cp-checkpoint-cow!)

;; ============================================================================
;; Constants & Local Helpers
;; ============================================================================

(define-const CP_SQLITE_OK : i32 0)
(define-const CP_SQLITE_ERROR : i32 1)
(define-const CP_SQLITE_READONLY : i32 8)
(define-const CP_SQLITE_IOERR : i32 10)
(define-const CP_SQLITE_CORRUPT : i32 11)
(define-const CP_SQLITE_FULL : i32 13)
(define-const CP_SQLITE_TOOBIG : i32 18)
(define-const CP_SQLITE_CONSTRAINT : i32 19)
(define-const CP_SQLITE_IOERR_READ : i32 266)
(define-const CP_SQLITE_IOERR_WRITE : i32 778)
(define-const CP_SQLITE_BUSY_SNAPSHOT : i32 517)

(define-const CP_DB_SYNC_STALE_DISABLED : u64 #xffffffff)

;; Limits indices matching SQLite 3
(define-const CP_LIMIT_LENGTH : i32 0)
(define-const CP_LIMIT_ATTACHED : i32 7)

;; Transaction states
(define-const CP_TXN_NONE : i32 0)
(define-const CP_TXN_READ : i32 1)
(define-const CP_TXN_WRITE : i32 2)

;; Effect for evaluating an arbitrary AST bound expression during index planning.
(define-effect (CpEvalBoundExpr [e : (Ref SqlExpr)] [raw : bool] [out : (Mut SqlResultCell)]) -> i32 #:call)
;; Effect for reading a single column by rowid from active TxState or DbEngine.
(define-effect (CpLookupColumn [spec : SqlColumn] [rowid : i64] [out : (Mut SqlAggResult)]) -> i32 #:call)
;; Effect for reading a single column by clustered PK from active TxState or DbEngine.
(define-effect (CpLookupKColumn [spec : SqlColumn] [tid : u32] [pk : (Ref (Slice u8 n))] [n : u64]
                                [out : (Mut SqlAggResult)]) -> i32 #:call)

(define-fn (cp-cstr-len [b : (Ref Bytes)]) -> u64
  (let-view ([(s n) (bytes-slice b)])
    (loop ([i : u64 0]) #:invariant (<= i n)
      (if (and (< i n) (!= (slice-ref s i) 0))
          (recur (+! i 1))
          i))))

(define-fn (cp-agg-result->cell [r : (Mut SqlAggResult)]) -> SqlResultCell
  (let ([tag (field r tag)]
        [sub (field r subtype)])
    (cond
      [(= tag SQLITE_INTEGER)
       (SqlResultCell SQLITE_INTEGER #f sub #f (ValNum #:i (field r i))
                      (vec-into-boxed-slice (vec-new #:types (u8))))]
      [(= tag SQLITE_FLOAT)
       (SqlResultCell SQLITE_FLOAT #f 0 #f (ValNum #:f (field r f))
                      (vec-into-boxed-slice (vec-new #:types (u8))))]
      [(or (= tag SQLITE_TEXT) (= tag SQLITE_BLOB))
       (let* ([b (replace-field! r data (bytes-empty))]
              [v (replace-field! b data (vec-new #:types (u8)))])
         (let ([cell (sql-result-buffer tag sub v)])
           (when (and (= tag SQLITE_TEXT) (= sub SUBTYPE_ENUM))
             (set-field! cell i (field r i)))
           cell))]
      [else (sql-null-cell)])))

(define-fn (sql-cp-apply-column-affinity [v : (Ref SqlResultCell)] [aff : u8]) -> SqlResultCell
  (let ([tag (field v tag)])
    (cond
      [(or (= tag SQLITE_NULL) (= tag SQLITE_BLOB) (= aff AFF_BLOB))
       (sql-cell-clone v)]
      [(= aff AFF_TEXT)
       (if (= tag SQLITE_TEXT)
           (sql-cell-clone v)
           (sql-cast AFF_TEXT (sql-cell-clone v)))]
      [else
       (let-view ([(s n) (sql-cell-bytes v)])
         (let* ([in-cell (BvCell tag 0 (field v subtype) 0
                                 (bv-num-of tag (field v i) (field v f)) 0 n)]
                [out-cell (bv-apply-numeric in-cell aff s n)]
                [otag (field out-cell tag)])
           (cond
             [(= otag SQLITE_INTEGER)
              (SqlResultCell SQLITE_INTEGER #f 0 #f (ValNum #:i (field out-cell ival))
                             (vec-into-boxed-slice (vec-new #:types (u8))))]
             [(= otag SQLITE_FLOAT)
              (SqlResultCell SQLITE_FLOAT #f 0 #f (ValNum #:f (field out-cell fval))
                             (vec-into-boxed-slice (vec-new #:types (u8))))]
             [else (sql-cell-clone v)])))])))

(define-fn (cp-coerce-rich-col! [enums : (Ref SqlEnums)] [tm : (Ref SqlTable)] [ci : i32]
                                [v : (Ref SqlResultCell)] [out : (Mut SqlResultCell)]) -> i32
  (with-view ([cols tm -> cols])
    (let-view ([(cs nc) (vec-slice cols)])
      (when (or (< ci 0) (>= (zext u64 ci) nc)) (return CP_SQLITE_ERROR))
      (let-view ([cm (slice-at cs (zext u64 ci))])
        (let ([rt (field cm rich-type)]
              [ert (field cm elem-rich-type)]
              [etid (field cm enum-type-id)]
              [aff (field cm affinity)]
              [dummy-e : (Array u8 1) (array-make 0)])
          (let ([rc
                 (with-view ([cn cm -> name] [en cm -> enum-type-name])
                   (let ([cl (cp-cstr-len cn)] [el (cp-cstr-len en)])
                     (let-view ([(cns cnn) (bytes-slice cn)] [(ens enn) (bytes-slice en)])
                       (let ([ct (min cl cnn)] [et (min el enn)])
                         (let-view ([cs1 (sub-slice cns 0 ct)] [es1 (sub-slice ens 0 et)])
                           (let-view #:mut ([de (array-slice dummy-e)] [ee (sub-slice de 0 0)])
                             (handle
                               (rich-coerce-col-val! rt ert etid cs1 ct es1 et v out ee 0)
                               [(RichEnumLookup tid lbl ln) (sql-enums-rich-lookup enums tid lbl ln)]
                               [(RichEnumFindByName nm nl) (sql-enums-rich-find-by-name enums nm nl)]
                               [(RichEnumGetInfo tid idx ob) (sql-enums-rich-get-info enums tid idx ob)])))))))])
            (if (= rc 1)
                (begin
                  (mut-set! out (sql-cp-apply-column-affinity v aff))
                  CP_SQLITE_OK)
                rc)))))))

;; ============================================================================
;; 1. Non-Btree (FTS / Vector Flat / Vector IVF) Index Population (0 callbacks)
;; ============================================================================

(define-fn (cp-view-to-row! [view : (Ref SqlWriteView)] [mask : u64]
                            [row : (Mut (Vec SqlResultCell))]) -> bool
  (let ([w (min (field view width) 64)])
    (vec-clear! row)
    (with-view ([slab view -> slab] [cells view -> cells array-slice])
      (let-view ([(ss sn) (bytes-slice slab)])
        (for-index ([c w])
          (if (!= (bitand mask (shl 1 c)) 0)
              (let* ([wc (slice-ref cells c)]
                     [bc (field wc value)]
                     [tag (field bc tag)]
                     [sub (field wc subtype)])
                (cond
                  [(= tag SQLITE_INTEGER)
                   (vec-push! row (SqlResultCell SQLITE_INTEGER #f sub #f (ValNum #:i (field bc ival))
                                                 (vec-into-boxed-slice (vec-new #:types (u8)))))]
                  [(= tag SQLITE_FLOAT)
                   (vec-push! row (SqlResultCell SQLITE_FLOAT #f 0 #f (ValNum #:f (field bc fval))
                                                 (vec-into-boxed-slice (vec-new #:types (u8)))))]
                  [(or (= tag SQLITE_TEXT) (= tag SQLITE_BLOB))
                   (let ([off (field bc off)] [len (field bc len)])
                     (unless (and (<= off sn) (<= len (- sn off))) (return #f))
                     (let-view ([part (sub-slice ss off len)])
                       (let ([cell (sql-result-copy tag sub part len)])
                         (when (and (= tag SQLITE_TEXT) (= sub SUBTYPE_ENUM))
                           (set-field! cell i (field bc ival)))
                         (vec-push! row cell))))]
                  [else (vec-push! row (sql-null-cell))]))
              (vec-push! row (sql-null-cell))))))
    #t))

(define-fn (cp-index-meta-bytes [b : (Ref Bytes)]) -> Bytes
  (let-view ([(s n) (bytes-slice b)])
    (let ([take (if (> n 0) (- n 1) 0)])
      (if (> take 0)
          (let-view ([sub (sub-slice s 0 take)])
            (bytes-from-slice sub take))
          (bytes-empty)))))

(define-fn (sql-cp-stage-non-btree-index! [eng : (Ref DbEngine)] [tx : (Mut TxState)]
                                          [tid : u32] [tm : (Ref SqlTable)]
                                          [im : (Mut SqlIndex)]) -> i32
  (let* ([kind (field im index-kind)]
         [ncols (with-view ([cs tm -> cols]) (vec-len cs))]
         [pk (with-view ([l tm -> layout]) (field l int-pk-col))])
    (when (or (= ncols 0) (> ncols 64)) (return CP_SQLITE_CORRUPT))
    (var [col-mask : u64 0])
    (let ([im-nc (min (zext u64 (if (> (field im ncols) 0) (field im ncols) 0)) 16)])
      (with-view ([cidxs im -> col-idxs array-slice])
        (for-index ([k im-nc])
          (let ([ci (slice-ref cidxs k)])
            (when (and (>= ci 0) (< ci 64))
              (set! col-mask (bitor col-mask (shl 1 (zext u64 ci)))))))))
    (var [truncated : bool #f])
    (let ([ntrunc (tx-trunc-count tx)])
      (for-index ([i ntrunc])
        (when (= (tx-get-trunc-table-id tx i) (trunc i32 tid))
          (set! truncated #t))))
    (var [meta : BvTableMeta (sql-write-table-new tid pk)])
    (unless (sql-bind-fields! meta tm) (return CP_SQLITE_CORRUPT))
    (let ([name-b (with-view ([ln im -> lower-name]) (cp-index-meta-bytes ln))]
          [sql-b  (with-view ([sq im -> sql])        (cp-index-meta-bytes sq))]
          [use-direct (or truncated (= kind IDX_KIND_VEC_FLAT) (= kind IDX_KIND_VEC_IVF))])
      (var [walk : SqlWriteWalk (sql-write-walk! tx meta col-mask)])
      (var [view : SqlWriteView (sql-write-view-empty)])
      (var [row : (Vec SqlResultCell) (vec-with-cap #:types (SqlResultCell) ncols)])
      (var [err : i32 CP_SQLITE_OK])
      (cond
        [(and (= kind IDX_KIND_FTS) (not use-direct))
         (let* ([est (tx-table-count-plan tx tid)]
                [cap : u64 (if (> est 0) (zext u64 est) 0)])
           (var [build : IndexBuild (index-build-new cap)])
           (loop ()
             (let ([step (sql-write-walk-next! walk view)])
               (cond
                 [(= step 0) (void)]
                 [(< step 0) (set! err (if (= step -11) CP_SQLITE_CORRUPT CP_SQLITE_ERROR))]
                 [else
                  (if (cp-view-to-row! view col-mask row)
                      (let ([rc (let-view ([(rs rn) (vec-slice row)])
                                  (sql-fts-row-build-add! build im rs rn (field view id)))])
                        (if (= rc 0) (recur) (set! err CP_SQLITE_TOOBIG)))
                      (set! err CP_SQLITE_CORRUPT))])))
           (when (= err CP_SQLITE_OK)
             (let ([eid (tx-stage-built-index! eng tx tid name-b sql-b build)])
               (set-field! im engine-idx-id eid)
               (when (< eid 0) (set! err CP_SQLITE_ERROR)))))]
        [(= kind IDX_KIND_FTS)
         (let ([eid (tx-stage-create-index! eng tx tid name-b sql-b)])
           (set-field! im engine-idx-id eid)
           (when (< eid 0) (return CP_SQLITE_ERROR)))
         (loop ()
           (let ([step (sql-write-walk-next! walk view)])
             (cond
               [(= step 0) (void)]
               [(< step 0) (set! err (if (= step -11) CP_SQLITE_CORRUPT CP_SQLITE_ERROR))]
               [else
                (if (cp-view-to-row! view col-mask row)
                    (let ([rc (let-view ([(rs rn) (vec-slice row)])
                                (sql-fts-row-tx-op! tx im rs rn (field view id) #f))])
                      (if (= rc 0) (recur) (set! err CP_SQLITE_ERROR)))
                    (set! err CP_SQLITE_CORRUPT))])))]
        [(= kind IDX_KIND_VEC_FLAT)
         (let ([eid (tx-stage-create-index! eng tx tid name-b sql-b)])
           (set-field! im engine-idx-id eid)
           (when (< eid 0) (return CP_SQLITE_ERROR)))
         (loop ()
           (let ([step (sql-write-walk-next! walk view)])
             (cond
               [(= step 0) (void)]
               [(< step 0) (set! err (if (= step -11) CP_SQLITE_CORRUPT CP_SQLITE_ERROR))]
               [else
                (if (cp-view-to-row! view col-mask row)
                    (let ([vrc (let-view ([(rs rn) (vec-slice row)])
                                 (sql-vec-row-tx-insert! tx im rs rn (field view id)))])
                      (cond
                        [(= vrc 0) (recur)]
                        [(= vrc -2) (set! err CP_SQLITE_CONSTRAINT)]
                        [else (set! err CP_SQLITE_ERROR)]))
                    (set! err CP_SQLITE_CORRUPT))])))]
        [(= kind IDX_KIND_VEC_IVF)
         (let ([eid (tx-stage-create-index! eng tx tid name-b sql-b)])
           (set-field! im engine-idx-id eid)
           (when (< eid 0) (return CP_SQLITE_ERROR)))
         (let ([eid-u32 (zext u32 (field im engine-idx-id))])
           (var [ivf : IvfBuilder
                     (ivf-builder-new (field im vec-dims) (field im vec-lists)
                                      (field im vec-metric) (field im vec-quant))])
           (loop ()
             (let ([step (sql-write-walk-next! walk view)])
               (cond
                 [(= step 0) (void)]
                 [(< step 0) (set! err (if (= step -11) CP_SQLITE_CORRUPT CP_SQLITE_ERROR))]
                 [else
                  (if (cp-view-to-row! view col-mask row)
                      (let ([vrc (let-view ([(rs rn) (vec-slice row)])
                                   (sql-vec-row-ivf-add! ivf im rs rn (field view id)))])
                        (cond
                          [(= vrc 0) (recur)]
                          [(= vrc -2) (set! err CP_SQLITE_CONSTRAINT)]
                          [else (set! err CP_SQLITE_ERROR)]))
                      (set! err CP_SQLITE_CORRUPT))])))
           (when (= err CP_SQLITE_OK)
             (let ([frc (handle
                          (begin (ivf-builder-finish-tx! tx eid-u32 ivf) 0)
                          [(Conflict) -1])])
               (when (!= frc 0) (set! err CP_SQLITE_ERROR)))))]
        [else (void)])
      (when (and (= err CP_SQLITE_OK) (= kind IDX_KIND_FTS) (>= (field im engine-idx-id) 0))
        (let* ([iid (zext u32 (field im engine-idx-id))]
               [st (fts-stats-tx tx iid)])
          (when (>= (field st n-docs) 128)
            (let ([orc (handle (zext i64 (fts-optimize-wand-tx! tx iid)) [(Conflict) -1])])
              (when (< orc 0) (set! err CP_SQLITE_BUSY_SNAPSHOT))))))
      err)))

;; ============================================================================
;; 2. Rowid Column Fetch & Covering Index Key Decoder (0 callbacks)
;; ============================================================================

(define-fn (sql-cp-fetch-col-by-rowid! [tm : (Ref SqlTable)] [tid : u32]
                                       [rowid : i64] [ci : i32]
                                       [out-val : (Mut SqlResultCell)]) -> i32
  #:effects (CpLookupColumn)
  (let* ([ncols (with-view ([l tm -> layout]) (field l ncols))]
         [pk (with-view ([l tm -> layout]) (field l int-pk-col))]
         [spec (SqlColumn tid ncols pk ci)])
    (var [v : SqlAggResult (SqlAggResult SQLITE_NULL 0 0 0.0 (bytes-empty))])
    (let ([rc (perform CpLookupColumn spec rowid v)])
      (when (< rc 0) (return (- 0 rc)))
      (with-view ([cols tm -> cols])
        (let-view ([(cs nc) (vec-slice cols)])
          (if (and (= rc 2) (>= ci 0) (< (zext u64 ci) nc))
              (let-view ([cm (slice-at cs (zext u64 ci))])
                (if (field cm has-default)
                    (with-view ([dv cm -> default-val])
                      (mut-set! out-val (sql-cell-clone dv)))
                    (mut-set! out-val (cp-agg-result->cell v))))
              (mut-set! out-val (cp-agg-result->cell v)))))
      CP_SQLITE_OK)))

(define-fn (sql-cp-fetch-col-by-pk! [tm : (Ref SqlTable)] [tid : u32]
                                    [pk : (Ref (Slice u8 n))] [n : u64] [ci : i32]
                                    [out-val : (Mut SqlResultCell)]) -> i32
  #:effects (CpLookupKColumn)
  (let* ([ncols (with-view ([l tm -> layout]) (field l ncols))]
         [spec (SqlColumn tid ncols -1 ci)])
    (var [v : SqlAggResult (SqlAggResult SQLITE_NULL 0 0 0.0 (bytes-empty))])
    (let ([rc (perform CpLookupKColumn spec tid pk n v)])
      (when (< rc 0) (return (- 0 rc)))
      (with-view ([cols tm -> cols])
        (let-view ([(cs nc) (vec-slice cols)])
          (if (and (= rc 2) (>= ci 0) (< (zext u64 ci) nc))
              (let-view ([cm (slice-at cs (zext u64 ci))])
                (if (field cm has-default)
                    (with-view ([dv cm -> default-val])
                      (mut-set! out-val (sql-cell-clone dv)))
                    (mut-set! out-val (cp-agg-result->cell v))))
              (mut-set! out-val (cp-agg-result->cell v)))))
      CP_SQLITE_OK)))

;; Decode one index column starting at `kptr[pos]`.
;; When `borrow-slices` is `#t` and an unescaped ASC TEXT/BLOB can borrow `kptr` directly,
;; writes its `BvCell` into `out-borrow` and sets `out-borrowed = #t` (leaving `out-val` NULL).
(define-fn (cp-decode-idx-col! [enums : (Ref SqlEnums)] [tm : (Ref SqlTable)] [tid : u32]
                               [rowid : i64] [ci : i32]
                               [kptr : (Ref (Slice u8 klen))] [klen : u64]
                               [pos : u64] [desc : bool] [borrow-slices : bool]
                               [out-val : (Mut SqlResultCell)]
                               [out-borrow : (Mut BvCell)] [out-borrowed : (Mut bool)]
                               [out-next-pos : (Mut u64)] [out-any-owned : (Mut bool)]
                               [out-row-lookup : (Mut bool)]) -> bool
  #:effects (CpLookupColumn CpLookupKColumn)
  (mut-set! out-borrowed #f)
  (let ([ncols (with-view ([cs tm -> cols]) (vec-len cs))])
    (when (or (< ci 0) (>= (zext u64 ci) ncols) (>= pos klen)) (return #f))
    (let* ([raw0 (slice-ref kptr pos)]
           [tag0 : u8 (if desc (bitxor raw0 #xff) raw0)])
      (when (= tag0 #x21)
        (when (= (sql-enums-decode-idx-key! enums kptr klen pos desc out-val) 0)
          (return #f))
        (mut-set! out-any-owned #t)
        (mut-set! out-next-pos (+ pos 9))
        (return #t))
      (let ([aff (with-view ([cs tm -> cols])
                   (let-view ([(s n) (vec-slice cs)])
                     (if (< (zext u64 ci) n)
                         (let-view ([cm (slice-at s (zext u64 ci))]) (field cm affinity))
                         AFF_BLOB)))]
            [rt  (with-view ([cs tm -> cols])
                   (let-view ([(s n) (vec-slice cs)])
                     (if (< (zext u64 ci) n)
                         (let-view ([cm (slice-at s (zext u64 ci))]) (field cm rich-type))
                         RICH_NONE)))])
        (var [owned : Bytes (bytes-empty)])
        (let ([dec (bv-decode-idx-col-at! kptr klen pos 0 desc aff #f owned)])
          (unless (field dec ok) (return #f))
          (mut-set! out-next-pos (field dec next))
          (let* ([cell (field dec cell)]
                 [tag (field cell tag)])
            (when (and (= tag SQLITE_INTEGER) (= (field cell ival) -9223372036854775808))
              (mut-set! out-row-lookup #t)
              (if (!= (with-view ([l tm -> layout]) (field l without-rowid)) 0)
                  (begin
                    (when (or (< rowid 0) (> (zext u64 rowid) klen)) (return #f))
                    (let ([pko (zext u64 rowid)])
                      (let-view ([pks (sub-slice kptr pko (- klen pko))])
                        (when (!= (sql-cp-fetch-col-by-pk! tm tid pks (- klen pko) ci out-val) CP_SQLITE_OK)
                          (return #f)))))
                  (when (!= (sql-cp-fetch-col-by-rowid! tm tid rowid ci out-val) CP_SQLITE_OK)
                    (return #f)))
              (let ([ot (field out-val tag)])
                (when (or (= ot SQLITE_TEXT) (= ot SQLITE_BLOB))
                  (mut-set! out-any-owned #t)))
              (return #t))
            (cond
              [(> (bytes-len owned) 0)
               (let* ([dlen (field cell len)]
                      [v (replace-field! owned data (vec-new #:types (u8)))])
                 (when (> (vec-len v) dlen) (vec-truncate! v dlen))
                 (mut-set! out-val (sql-result-buffer tag 0 v))
                 (when borrow-slices (mut-set! out-any-owned #t))
                 #t)]
              [(= tag SQLITE_INTEGER)
               (let ([sub : u8 (if (= rt RICH_BOOL) SUBTYPE_BOOL (field cell subtype))])
                 (mut-set! out-val
                           (SqlResultCell SQLITE_INTEGER #f sub #f (ValNum #:i (field cell ival))
                                          (vec-into-boxed-slice (vec-new #:types (u8)))))
                 #t)]
              [(= tag SQLITE_FLOAT)
               (mut-set! out-val
                         (SqlResultCell SQLITE_FLOAT #f 0 #f (ValNum #:f (field cell fval))
                                        (vec-into-boxed-slice (vec-new #:types (u8)))))
               #t]
              [(or (= tag SQLITE_TEXT) (= tag SQLITE_BLOB))
               (if borrow-slices
                   (begin
                     (mut-set! out-borrow cell)
                     (mut-set! out-borrowed #t)
                     #t)
                   (let ([off (field cell off)] [len (field cell len)])
                     (unless (and (<= off klen) (<= len (- klen off))) (return #f))
                     (let-view ([part (sub-slice kptr off len)])
                       (let ([c (sql-result-copy tag (field cell subtype) part len)])
                         (when (and (= tag SQLITE_TEXT) (= (field cell subtype) SUBTYPE_ENUM))
                           (set-field! c i (field cell ival)))
                         (mut-set! out-val c)))
                     #t))]
              [else
               (mut-set! out-val (sql-null-cell))
               #t])))))))

(define-fn (sql-cp-decode-idx-key! [enums : (Ref SqlEnums)] [tm : (Ref SqlTable)] [tid : u32]
                                   [im : (Ref SqlIndex)] [rowid : i64]
                                   [kptr : (Ref (Slice u8 klen))] [klen : u64]
                                   [col-mask : u64] [borrow-slices : bool]
                                   [out : (Mut (Slice SqlResultCell nc))] [nc : u64]
                                   [borrow-cells : (Mut (Slice BvCell bc))] [bc : u64]
                                   [out-borrow-mask : (Mut u64)]
                                   [out-any-owned : (Mut bool)]
                                   [out-row-lookup : (Mut bool)]) -> i32
  #:effects (CpLookupColumn CpLookupKColumn)
  (mut-set! out-borrow-mask 0)
  (mut-set! out-any-owned #f)
  (mut-set! out-row-lookup #f)
  (let* ([ncols-i32 (with-view ([l tm -> layout]) (field l ncols))]
         [pk-col (with-view ([l tm -> layout]) (field l int-pk-col))]
         [ncols (min (zext u64 (if (> ncols-i32 0) ncols-i32 0)) nc)])
    (var [rem-mask : u64 (if (< ncols 64) (bitand col-mask (- (shl 1 ncols) 1)) col-mask)])
    (for-index ([i ncols])
      (slice-set! out i (sql-null-cell)))
    (when (and (>= pk-col 0) (< (zext u64 pk-col) ncols))
      (let ([pku (zext u64 pk-col)])
        (slice-set! out pku (SqlResultCell SQLITE_INTEGER #f 0 #f (ValNum #:i rowid)
                                           (vec-into-boxed-slice (vec-new #:types (u8)))))
        (when (< pku 64)
          (set! rem-mask (bitand rem-mask (bitnot (shl 1 pku)))))))
    (when (= rem-mask 0) (return CP_SQLITE_OK))
    (let ([im-nc (min (zext u64 (if (> (field im ncols) 0) (field im ncols) 0)) 16)])
      (var [pos : u64 0])
      (var [ok : bool #t])
      (with-view ([cidxs im -> col-idxs array-slice] [descs im -> desc array-slice])
        (for-index ([k im-nc])
          (when (and ok (!= rem-mask 0))
            (let ([ci (slice-ref cidxs k)]
                  [desc (slice-ref descs k)])
              (if (and (>= ci 0) (< ci 64) (< (zext u64 ci) ncols)
                       (!= (bitand rem-mask (shl 1 (zext u64 ci))) 0))
                  (let ([ciu (zext u64 ci)])
                    (var [val-c : SqlResultCell (sql-null-cell)])
                    (var [bcell : BvCell (bv-cell-null)])
                    (var [is-bor : bool #f])
                    (var [next-pos : u64 0])
                    (if (cp-decode-idx-col! enums tm tid rowid ci
                                            kptr klen pos desc borrow-slices
                                            val-c bcell is-bor next-pos out-any-owned out-row-lookup)
                        (begin
                          (if is-bor
                              (when (< ciu bc)
                                (slice-set! borrow-cells ciu bcell)
                                (mut-set! out-borrow-mask (bitor (deref out-borrow-mask) (shl 1 ciu))))
                              (slice-set! out ciu val-c))
                          (set! pos next-pos)
                          (set! rem-mask (bitand rem-mask (bitnot (shl 1 ciu)))))
                        (set! ok #f)))
                  (let ([clen (bv-idx-col-len-at kptr klen pos desc)])
                    (if (= clen 0)
                        (set! ok #f)
                        (set! pos (+ pos clen)))))))))
      (when (and ok (!= rem-mask 0)
                 (!= (with-view ([l tm -> layout]) (field l without-rowid)) 0)
                 (not (field im is-clustered-pk))
                 (>= rowid 0) (<= (zext u64 rowid) klen))
        (var [ppos : u64 (zext u64 rowid)])
        (let ([npk (min (zext u64 (let ([n0 (with-view ([l tm -> layout]) (field l n-pk-cols))])
                                    (if (> n0 0) n0 0))) 16)])
          (with-view ([pk-cs tm -> layout pk-cols array-slice]
                      [pk-ds tm -> layout pk-desc array-slice])
            (for-index ([k npk])
              (when (and ok (!= rem-mask 0))
                (let ([ci (slice-ref pk-cs k)]
                      [desc (!= (slice-ref pk-ds k) 0)])
                  (if (and (>= ci 0) (< ci 64) (< (zext u64 ci) ncols)
                           (!= (bitand rem-mask (shl 1 (zext u64 ci))) 0))
                      (let ([ciu (zext u64 ci)])
                        (var [val-c : SqlResultCell (sql-null-cell)])
                        (var [bcell : BvCell (bv-cell-null)])
                        (var [is-bor : bool #f])
                        (var [next-pos : u64 0])
                        (if (cp-decode-idx-col! enums tm tid rowid ci
                                                kptr klen ppos desc borrow-slices
                                                val-c bcell is-bor next-pos out-any-owned out-row-lookup)
                            (begin
                              (if is-bor
                                  (when (< ciu bc)
                                    (slice-set! borrow-cells ciu bcell)
                                    (mut-set! out-borrow-mask (bitor (deref out-borrow-mask) (shl 1 ciu))))
                                  (slice-set! out ciu val-c))
                              (set! ppos next-pos)
                              (set! rem-mask (bitand rem-mask (bitnot (shl 1 ciu)))))
                            (set! ok #f)))
                      (let ([clen (bv-idx-col-len-at kptr klen ppos desc)])
                        (if (= clen 0)
                            (set! ok #f)
                            (set! ppos (+ ppos clen)))))))))))
      (when (or (not ok) (!= rem-mask 0))
        (for-index ([i ncols])
          (slice-set! out i (sql-null-cell)))
        (mut-set! out-borrow-mask 0)
        (mut-set! out-any-owned #f)
        (return CP_SQLITE_CORRUPT))
      CP_SQLITE_OK)))

(define-fn (sql-cp-indexes-has-non-btree? [idxs : (Ref SqlIndexes)]) -> bool
  (let ([n (sql-schema-indexes-count idxs)])
    (loop ([i : i32 0])
      (cond
        [(>= i n) #f]
        [(sql-index-at idxs i (lambda (im) (!= (field im index-kind) IDX_KIND_BTREE)) #f) #t]
        [else (recur (+ i 1))]))))

;; ============================================================================
;; 3. Index Bound Preparation & Coercion
;; ============================================================================

(define-fn (sql-cp-prepare-index-bound! [p : (Ref SqlPredicates)] [enums : (Ref SqlEnums)]
                                        [tm : (Ref SqlTable)] [ci : i32] [idx-coll : u8]
                                        [bound-expr : (Ref SqlExpr)] [col-is-lhs : bool]
                                        [out-val : (Mut SqlResultCell)]) -> i32
  #:effects (PlanHoisted SourceOuterType CpEvalBoundExpr)
  (let* ([key (SqlBoundColumn ci idx-coll col-is-lhs #f 0)]
         [aff (sql-constant-affinity p tm bound-expr key)])
    (when (< aff 0) (return 0))
    (var [v : SqlResultCell (sql-null-cell)])
    (when (!= (perform CpEvalBoundExpr bound-expr #f v) CP_SQLITE_OK)
      (return 0))
    (when (= (field v tag) SQLITE_NULL) (return -1))
    (let ([rt (with-view ([cs tm -> cols])
                (let-view ([(s n) (vec-slice cs)])
                  (if (and (>= ci 0) (< (zext u64 ci) n))
                      (let-view ([cm (slice-at s (zext u64 ci))]) (field cm rich-type))
                      RICH_NONE)))])
      (if (!= rt RICH_NONE)
          (begin
            (var [rco : SqlResultCell (sql-null-cell)])
            (when (!= (cp-coerce-rich-col! enums tm ci v rco) CP_SQLITE_OK)
              (return 0))
            (mut-set! out-val rco))
          (if (and (> aff 0) (bv-tag-needs-conv? (field v tag) (trunc u8 aff)))
              (mut-set! out-val (sql-cp-apply-column-affinity v (trunc u8 aff)))
              (mut-set! out-val v)))
      1)))

(define-fn (sql-cp-bound-value! [enums : (Ref SqlEnums)] [has-tm : bool] [tm : (Ref SqlTable)]
                                [e : (Ref SqlExpr)] [aff : u8] [slab : (Mut Bytes)]
                                [out : (Mut BvCell)]) -> i32
  #:effects (CpEvalBoundExpr)
  (var [v : SqlResultCell (sql-null-cell)])
  (when (!= (perform CpEvalBoundExpr e #t v) CP_SQLITE_OK)
    (return -2))
  (when (>= aff 128)
    (when (= (field v tag) SQLITE_NULL) (return -1))
    (let ([ci (zext i32 (- aff 128))]
          [ncols (if has-tm (with-view ([cs tm -> cols]) (vec-len cs)) 0)])
      (when (or (not has-tm) (< ci 0) (>= (zext u64 ci) ncols))
        (return 0))
      (var [rco : SqlResultCell (sql-null-cell)])
      (when (!= (cp-coerce-rich-col! enums tm ci v rco) CP_SQLITE_OK)
        (return 0))
      (return (sql-bound-cell! rco 0 slab out))))
  (sql-bound-cell! v aff slab out))

;; ============================================================================
;; 4. Pure Control-Plane Config, Limits, Busy Delay, Policies & Metadata
;; ============================================================================

(define-fn (sql-cp-init-limits! [limits : (Mut (Slice i32 n))] [n : u64] [max-len : i32]) -> Unit
  (when (< n 12) (return))
  (slice-set! limits 0 max-len)
  (slice-set! limits 1 10000000)
  (slice-set! limits 2 2000)
  (slice-set! limits 3 1000)
  (slice-set! limits 4 500)
  (slice-set! limits 5 250000000)
  (slice-set! limits 6 127)
  (slice-set! limits 7 10)
  (slice-set! limits 8 50000)
  (slice-set! limits 9 32766)
  (slice-set! limits 10 100)
  (slice-set! limits 11 0))

(define-fn (sql-cp-set-limit! [limits : (Mut (Slice i32 n))] [n : u64]
                              [id : i32] [new-val : i32] [max-len : i32]) -> i32
  (when (or (< id 0) (>= (zext u64 id) n) (>= id 12)) (return -1))
  (let* ([idx (zext u64 id)]
         [old (slice-ref limits idx)])
    (when (>= new-val 0)
      (let ([clamped
             (cond
               [(and (= id CP_LIMIT_LENGTH) (> new-val max-len)) max-len]
               [(and (= id CP_LIMIT_ATTACHED) (> new-val 10)) 10]
               [else new-val])])
        (slice-set! limits idx clamped)))
    old))

(define-fn (sql-cp-busy-delay-ms [count : i32] [timeout-ms : i32]) -> i32
  (when (or (<= timeout-ms 0) (< count 0)) (return 0))
  (let ([delays : (Array i32 12) (array-make 1 2 5 10 15 20 25 25 25 50 50 100)])
    (var [total : i32 0])
    (loop ([i : i32 0]) #:invariant (and (>= i 0) (<= i count))
      (when (< i count)
        (let ([slot : u64 (if (< i 12) (zext u64 i) 11)])
          (set! total (+ total (array-ref delays slot)))
          (when (>= total timeout-ms) (return 0))
          (recur (+! i 1)))))
    (let* ([slot : u64 (if (< count 12) (zext u64 count) 11)]
           [delay (array-ref delays slot)]
           [rem (- timeout-ms total)])
      (if (> delay rem) (if (> rem 0) rem 0) delay))))

(define-fn (sql-cp-clamp-commit-policy! [linger-ms : u32] [flush-ms : u32] [max-commits : u32]
                                        [out-linger : (Mut u32)] [out-flush : (Mut u32)]
                                        [out-max : (Mut u32)]) -> Unit
  (let* ([cl-linger (if (> linger-ms 60000) 60000 linger-ms)]
         [cl-flush  (if (> flush-ms 3600000) 3600000 flush-ms)]
         [cl-max0   (if (> max-commits 1000000) 1000000 max-commits)]
         [cl-max    (if (and (> cl-flush 0) (= cl-max0 0)) 256 cl-max0)])
    (mut-set! out-linger cl-linger)
    (mut-set! out-flush cl-flush)
    (mut-set! out-max cl-max)))

(define-fn (sql-cp-clamp-sync-policy! [sync-ms : u32] [max-stale-ms : u32]
                                      [out-sync : (Mut u32)] [out-stale : (Mut u64)]) -> Unit
  (let ([cl-sync (if (> sync-ms 3600000) 3600000 sync-ms)]
        [cl-stale (if (= (zext u64 max-stale-ms) CP_DB_SYNC_STALE_DISABLED)
                      CP_DB_SYNC_STALE_DISABLED
                      (if (> max-stale-ms 3600000) 3600000 (zext u64 max-stale-ms)))])
    (mut-set! out-sync cl-sync)
    (mut-set! out-stale cl-stale)))

(define-fn (sql-cp-txn-state [tx : (Ref TxState)]) -> i32
  (if (or (> (tx-write-count tx) 0)
          (> (tx-idx-write-count tx) 0)
          (> (tx-trunc-count tx) 0)
          (> (tx-ddl-savepoint tx) 0))
      CP_TXN_WRITE
      CP_TXN_READ))

(define-fn (cp-is-rowid-alias? [s : (Ref (Slice u8 n))] [n : u64]) -> bool
  (cond
    [(= n 5)
     (let ([lit : (Array u8 5) (array-make 114 111 119 105 100)]) ;; "rowid"
       (let-view ([ls (array-slice lit)]) (= (slice-cmp-nocase s ls 5) 0)))]
    [(= n 7)
     (let ([lit : (Array u8 7) (array-make 95 114 111 119 105 100 95)]) ;; "_rowid_"
       (let-view ([ls (array-slice lit)]) (= (slice-cmp-nocase s ls 7) 0)))]
    [(= n 3)
     (let ([lit : (Array u8 3) (array-make 111 105 100)]) ;; "oid"
       (let-view ([ls (array-slice lit)]) (= (slice-cmp-nocase s ls 3) 0)))]
    [else #f]))

;; Resolve `sqlite3_table_column_metadata` column index & flags.
;; Returns:
;;  >= 0  -> found column index in `tm.cols`
;;  -2    -> rowid alias ("rowid" / "_rowid_" / "oid")
;;  -1    -> not found
(define-fn (sql-cp-table-col-meta! [tm : (Ref SqlTable)]
                                   [col-name : (Ref (Slice u8 cn))] [cn : u64]
                                   [out-nn : (Mut i32)] [out-pk : (Mut i32)]
                                   [out-ai : (Mut i32)] [out-coll : (Mut u8)]) -> i32
  (let ([ci (sql-table-column tm col-name cn)])
    (when (< ci 0)
      (when (cp-is-rowid-alias? col-name cn)
        (mut-set! out-nn 0)
        (mut-set! out-pk 1)
        (mut-set! out-ai 0)
        (mut-set! out-coll COLL_BINARY)
        (return -2))
      (return -1))
    (with-view ([cols tm -> cols])
      (let-view ([(cs n) (vec-slice cols)])
        (when (>= (zext u64 ci) n) (return -1))
        (let-view ([cm (slice-at cs (zext u64 ci))])
          (mut-set! out-nn (if (field cm not-null) 1 0))
          (mut-set! out-pk (if (field cm is-pk) 1 0))
          (mut-set! out-ai (if (field cm autoincrement) 1 0))
          (mut-set! out-coll (field cm collation))
          ci)))))

;; ============================================================================
;; 5. DML Non-Btree Maintenance, Object Flush, Group-Commit & CoW Checkpoint
;; ============================================================================

(define-fn (sql-cp-non-btree-insert! [tx : (Mut TxState)] [idxs : (Ref SqlIndexes)]
                                     [view : (Ref SqlWriteView)]) -> i32
  (when (not (sql-cp-indexes-has-non-btree? idxs)) (return CP_SQLITE_OK))
  (let ([n (sql-schema-indexes-count idxs)])
    (var [col-mask : u64 0])
    (loop ([k : i32 0])
      (when (< k n)
        (ignore
          (sql-index-at idxs k
            (lambda (im)
              (when (!= (field im index-kind) IDX_KIND_BTREE)
                (let ([im-nc (min (zext u64 (if (> (field im ncols) 0) (field im ncols) 0)) 16)])
                  (with-view ([cidxs im -> col-idxs array-slice])
                    (for-index ([j im-nc])
                      (let ([ci (slice-ref cidxs j)])
                        (when (and (>= ci 0) (< ci 64))
                          (set! col-mask (bitor col-mask (shl 1 (zext u64 ci))))))))))
              #t)
            #f))
        (recur (+ k 1))))
    (var [row : (Vec SqlResultCell) (vec-with-cap #:types (SqlResultCell) 64)])
    (unless (cp-view-to-row! view col-mask row) (return CP_SQLITE_CORRUPT))
    (let ([rid (field view id)])
      (loop ([k : i32 0])
        (when (>= k n) (return CP_SQLITE_OK))
        (let ([irc : i32
               (sql-index-at idxs k
                 (lambda (im)
                   (if (= (field im index-kind) IDX_KIND_BTREE)
                       0
                       (let-view ([(rs rn) (vec-slice row)])
                         (if (= (field im index-kind) IDX_KIND_FTS)
                             (sql-fts-row-tx-op! tx im rs rn rid #f)
                             (sql-vec-row-tx-insert! tx im rs rn rid)))))
                 0)])
          (cond
            [(= irc 0) (recur (+ k 1))]
            [(= irc -2) CP_SQLITE_CONSTRAINT]
            [else (if (field tx read-only) CP_SQLITE_READONLY CP_SQLITE_FULL)]))))))

(define-fn (sql-cp-non-btree-delete-cells! [tx : (Mut TxState)] [idxs : (Ref SqlIndexes)]
                                           [row : (Ref (Slice SqlResultCell nc))] [nc : u64]
                                           [rid : i64]) -> i32
  (when (not (sql-cp-indexes-has-non-btree? idxs)) (return CP_SQLITE_OK))
  (let ([n (sql-schema-indexes-count idxs)])
    (loop ([k : i32 0])
      (when (>= k n) (return CP_SQLITE_OK))
      (let ([drc : i32
             (sql-index-at idxs k
               (lambda (im)
                 (cond
                   [(= (field im index-kind) IDX_KIND_BTREE) 0]
                   [(= (field im index-kind) IDX_KIND_FTS)
                    (sql-fts-row-tx-op! tx im row nc rid #t)]
                   [else (sql-vec-row-tx-delete! tx im rid)]))
               0)])
        (if (= drc 0)
            (recur (+ k 1))
            (if (field tx read-only) CP_SQLITE_READONLY CP_SQLITE_FULL))))))

(define-fn (sql-cp-non-btree-delete-view! [tx : (Mut TxState)] [idxs : (Ref SqlIndexes)]
                                          [view : (Ref SqlWriteView)]) -> i32
  (when (not (sql-cp-indexes-has-non-btree? idxs)) (return CP_SQLITE_OK))
  (let ([n (sql-schema-indexes-count idxs)])
    (var [col-mask : u64 0])
    (loop ([k : i32 0])
      (when (< k n)
        (ignore
          (sql-index-at idxs k
            (lambda (im)
              (when (= (field im index-kind) IDX_KIND_FTS)
                (let ([im-nc (min (zext u64 (if (> (field im ncols) 0) (field im ncols) 0)) 16)])
                  (with-view ([cidxs im -> col-idxs array-slice])
                    (for-index ([j im-nc])
                      (let ([ci (slice-ref cidxs j)])
                        (when (and (>= ci 0) (< ci 64))
                          (set! col-mask (bitor col-mask (shl 1 (zext u64 ci))))))))))
              #t)
            #f))
        (recur (+ k 1))))
    (var [row : (Vec SqlResultCell) (vec-with-cap #:types (SqlResultCell) 64)])
    (unless (cp-view-to-row! view col-mask row) (return CP_SQLITE_CORRUPT))
    (let-view ([(rs rn) (vec-slice row)])
      (sql-cp-non-btree-delete-cells! tx idxs rs rn (field view id)))))

;; Flush lock/wait/dirty-counter operations on `SharedDb`:
;;   op 0: load `obj-dirty-commits`
;;   op 1: sub `arg` from `obj-dirty-commits`
;;   op 2: lock `commit-q-mu`; returns 1 if `(or holds-lane (not commit-leader-active))` else 0
;;   op 3: unlock `commit-q-mu`
;;   op 4: if `commit-leader-active && obj-flush-waiters == null`, wait 1 tick and return 1, else 0
(define-effect (CpFlushOp [op : i32] [arg : u64]) -> u64 #:call)

;; Object-storage flush state machine (64 passes, staged dehydration & leader wait).
(define-fn (sql-cp-flush-object! [eng : (Ref DbEngine)] [drain-all : bool] [holds-lane : bool]
                                 [out-any-flushed : (Mut bool)]) -> i32
  #:effects (CpFlushOp)
  (mut-set! out-any-flushed #f)
  (var [rc : i32 CP_SQLITE_OK])
  (loop ([pass : i32 0])
    (when (< pass 64)
      (let ([dirty-before (perform CpFlushOp 0 0)]
            [cseq (db-engine-commit-seq eng)]
            [ftx  (db-engine-cow-flushed-txid eng)])
        (if (<= cseq ftx)
            (when (> dirty-before 0) (ignore (perform CpFlushOp 1 dirty-before)))
            (let* ([staged (db-engine-flush-object-stage! eng)]
                   [st (field staged status)]
                   [snap-ver (field staged snap-ver)])
              (cond
                [(= st 1)
                 (mut-set! out-any-flushed #t)
                 (let ([can-inst (perform CpFlushOp 2 0)])
                   (when (and (!= can-inst 0) (= (db-engine-commit-seq eng) snap-ver))
                     (db-engine-flush-object-install! eng staged))
                   (ignore (perform CpFlushOp 3 0)))
                 (when (> dirty-before 0) (ignore (perform CpFlushOp 1 dirty-before)))
                 (when drain-all (recur (+ pass 1)))]
                [(= st 0)
                 (when (> dirty-before 0) (ignore (perform CpFlushOp 1 dirty-before)))]
                [(= st -2)
                 (var [ftx2 : u64 (db-engine-cow-flushed-txid eng)])
                 (when (not holds-lane)
                   (loop ([waits : i32 0])
                     (when (and (= ftx2 ftx) (< waits 2500))
                       (when (!= (perform CpFlushOp 4 0) 0)
                         (set! ftx2 (db-engine-cow-flushed-txid eng))
                         (recur (+ waits 1))))))
                 (if (> ftx2 ftx)
                     (recur (+ pass 1))
                     (set! rc CP_SQLITE_BUSY_SNAPSHOT))]
                [else (set! rc CP_SQLITE_IOERR_WRITE)]))))))
  rc)

;; Batch request iteration & status updates:
;;   op 0: reset every req's status to `arg` (`SQLITE_OK` or `SQLITE_BUSY_SNAPSHOT` for OK reqs)
;;   op 1: apply every req in `batch-head` to `batch` via `db-batch-try-apply-status!`;
;;         if `is-deferred` (`arg == 1`), returns `dirty-added` count
;;   op 2: apply single-tx CoW fast path via `db-engine-commit-cow`; sets `out-ver`, returns `crc`
(define-effect (CpBatchOp [eng : (Ref DbEngine)] [op : i32] [batch : (Mut CommitBatch)] [arg : i32]
                          [out-ver : (Mut u64)]) -> u64 #:call)

;; Side operations for group commit:
;;   op 0: clear OS errno
;;   op 1: returns 1 if OS errno == ENOSPC else 0
;;   op 2: add `arg` to `obj-dirty-commits` & wake flusher if threshold reached
;;   op 3: `shared-db-note-local-publish sdb`
;;   op 4: `shared-db-finish-remote-sync sdb arg`
;;   op 5: single-tx CoW commit on `batch-head.tx` -> writes `out-ver`, returns `crc`
(define-effect (CpCommitSideOp [eng : (Ref DbEngine)] [op : i32] [arg : u64]
                               [out-ver : (Mut u64)]) -> i32 #:call)

(define-fn (cp-classify-write-io-err [eng : (Ref DbEngine)]) -> i32
  #:effects (CpCommitSideOp)
  (let ([perr (sqlite_io_take_page_err)])
    (sqlite_io_set_page_err 0)
    (var [dv : u64 0])
    (cond
      [(= perr 1) CP_SQLITE_CORRUPT]
      [(!= (perform CpCommitSideOp eng 1 0 dv) 0) CP_SQLITE_FULL]
      [else CP_SQLITE_IOERR_WRITE])))

(define-fn (sql-cp-object-commit-batch! [eng : (Ref DbEngine)] [flush-ms : u64]
                                        [out-new-ver : (Mut u64)] [out-io-err : (Mut i32)]) -> Unit
  #:effects (CpBatchOp CpCommitSideOp)
  (mut-set! out-new-ver 0)
  (mut-set! out-io-err CP_SQLITE_OK)
  (var [dv : u64 0])
  (ignore (perform CpCommitSideOp eng 0 0 dv))
  (if (> flush-ms 0)
      (begin
        (sqlite_io_set_page_err 0)
        (var [dbatch : CommitBatch (db-batch-begin-object-deferred eng)])
        (let ([dirty-added (perform CpBatchOp eng 1 dbatch 1 dv)])
          (let ([dprc (handle
                        (let ([nv (db-batch-publish-deferred-mut! eng dbatch)])
                          (mut-set! out-new-ver nv)
                          0)
                        [(DiskIO) -1])])
            (if (< dprc 0)
                (mut-set! out-io-err (cp-classify-write-io-err eng))
                (when (> dirty-added 0)
                  (ignore (perform CpCommitSideOp eng 2 dirty-added dv))))
            (sqlite_io_set_page_err 0))))
      (begin
        (var [before-ftx : u64 (db-engine-cow-flushed-txid eng)])
        (loop ([attempt : i32 0])
          (when (< attempt 16)
            (let ([att1 (+ attempt 1)])
              (var [batch : CommitBatch (db-batch-begin-cow eng)])
              (ignore (perform CpBatchOp eng 0 batch CP_SQLITE_OK dv))
              (sqlite_io_set_page_err 0)
              (ignore (perform CpBatchOp eng 1 batch 0 dv))
              (let ([prc (handle
                           (let ([nv (db-batch-publish-cow-cas-mut! eng batch)])
                             (mut-set! out-new-ver nv)
                             0)
                           [(CasConflict) -2]
                           [(DiskIO) -1])])
                (cond
                  [(>= prc 0)
                   (sqlite_io_set_page_err 0)
                   (mut-set! out-io-err CP_SQLITE_OK)
                   (when (> (db-engine-cow-flushed-txid eng) before-ftx)
                     (ignore (perform CpCommitSideOp eng 3 0 dv)))]
                  [(= prc -2)
                   (sqlite_io_set_page_err 0)
                   (let ([src (db-engine-sync-remote-ex! eng)])
                     (if (< src 0)
                         (mut-set! out-io-err (if (= src -2) CP_SQLITE_CORRUPT CP_SQLITE_IOERR_READ))
                         (begin
                           (ignore (perform CpCommitSideOp eng 4 (zext u64 src) dv))
                           (set! before-ftx (db-engine-cow-flushed-txid eng))
                           (if (>= att1 16)
                               (ignore (perform CpBatchOp eng 0 batch CP_SQLITE_BUSY_SNAPSHOT dv))
                               (recur att1)))))]
                  [else
                   (mut-set! out-io-err (cp-classify-write-io-err eng))]))))))))

(define-fn (sql-cp-local-commit-batch! [eng : (Ref DbEngine)] [is-cow : bool] [single-tx : bool]
                                       [out-new-ver : (Mut u64)] [out-io-err : (Mut i32)]) -> Unit
  #:effects (CpBatchOp CpCommitSideOp)
  (mut-set! out-new-ver 0)
  (mut-set! out-io-err CP_SQLITE_OK)
  (var [dv : u64 0])
  (ignore (perform CpCommitSideOp eng 0 0 dv))
  (sqlite_io_set_page_err 0)
  (if (and is-cow single-tx)
      (let ([crc (perform CpCommitSideOp eng 5 0 out-new-ver)])
        (when (< crc 0)
          (mut-set! out-io-err (cp-classify-write-io-err eng))))
      (if is-cow
          (begin
            (var [batch : CommitBatch (db-batch-begin-cow eng)])
            (ignore (perform CpBatchOp eng 1 batch 0 dv))
            (let ([prc (handle
                         (let ([nv (db-batch-publish-cow-mut! eng batch)])
                           (mut-set! out-new-ver nv)
                           0)
                         [(DiskIO) -1])])
              (when (< prc 0)
                (mut-set! out-io-err (cp-classify-write-io-err eng)))
              (sqlite_io_set_page_err 0)))
          (begin
            (var [batch : CommitBatch (db-batch-begin-mem eng)])
            (ignore (perform CpBatchOp eng 1 batch 0 dv))
            (let ([nv (db-batch-publish! eng batch)])
              (mut-set! out-new-ver nv))))))

(define-fn (sql-cp-checkpoint-cow! [eng : (Ref DbEngine)] [written-base : u64]
                                   [out-written : (Mut u64)] [out-delta : (Mut u64)]) -> i32
  (ignore (db-engine-sync-cow! eng))
  (when (not (db-engine-checkpoint-cow! eng))
    (return CP_SQLITE_IOERR))
  (let* ([st (db-engine-cow-stats eng)]
         [written (field st pages-written)]
         [delta (if (> written written-base) (- written written-base) 0)])
    (mut-set! out-written written)
    (mut-set! out-delta delta)
    CP_SQLITE_OK))
