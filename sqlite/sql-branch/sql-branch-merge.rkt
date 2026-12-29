#lang bedrock

;; 0-Unsafe, Z3-Verified Branch Diff/Merge-Preview TVFs, Time-Travel `AS OF`,
;; and 3-Way `MERGE BRANCH` Planner (`sqlite/sql-branch-merge.rkt`).
;;
;; Migrated from `sqlite/engine/branch.brk`. Operates directly on `branch.rkt`'s
;; `DiffResult` and `RefView` without C-ABI struct copying or callbacks.

(require (for-syntax racket/base)
         bedrock/std/vec
         bedrock/std/bytes-sugar
         "../common/bytes.rkt"
         "../storage/mvcc.rkt"
         "../storage/branch.rkt"
         "../common/sql-text.rkt"
         "../common/sql-cell.rkt"
         "../sql-core/sql-results.rkt"
         (only-in "../sql-core/sql-buffer.rkt" sql-append-escaped!)
         "../sql-core/sql-result-columns.rkt"
         "../sql-core/sql-catalog.rkt"
         "../sql-core/sql-table.rkt"
         "../sql-core/sql-index.rkt"
         "../sql-core/sql-collation.rkt"
         "../sql-rows/sql-bind.rkt"
         "../sql-rows/sql-write-rows.rkt"
         "../sql-rows/sql-write-scan.rkt"
         "../sql-rows/sql-write-index.rkt"
         (only-in "../sql-rows/sql-write-bulk.rkt" WriteInterrupted)
         (only-in "../sql-search/sql-search-engine.rkt"
                  sql-fts-row-tx-op! sql-vec-row-tx-insert! sql-vec-row-tx-delete!)
         "../grammar/sql-parser-ast.rkt"
         "../grammar/sql-parser-ddl.rkt"
         "sql-branch-helpers.rkt"
         (only-in "sql-branch-api.rkt" br-tvf-emit-branches! br-tvf-emit-snapshots!)
         (only-in "../sql-core/sql-rich-types.rkt"
                  RichEnumLookup RichEnumFindByName RichEnumGetInfo
                  SUBTYPE_ENUM rich-coerce-col-val!)
         "../runtime/volcano-expr.rkt"
         "../common/ext-syntax.rkt"
         "../json/ext-values.rkt")

(provide SqlAsOfPlan
         BrMergeRowOp
         SqlBranchMergePlan
         BrEvalArgText BrExecSql BrCommitLock BrReloadCatalog BrWallMs BrGetDbErrmsg BrApplyRowOp
         br-tvf-emit-diff!
         br-tvf-emit-merge-preview!
         br-as-of-open
         br-as-of-scan!
         br-merge-plan-build!
         br-emit-merge-summary!
         bm-set-col-lit! bm-bytes-text-cell bm-set-hidden-rowid!
         br-materialize-tvf!
         br-materialize-as-of!
         br-apply-row-with-table!
         br-exec-stmt!)

;; ============================================================================
;; Constants & Helpers
;; ============================================================================

(define-const BM_SQLITE_OK         : i32 0)
(define-const BM_SQLITE_ERROR      : i32 1)
(define-const BM_SQLITE_CORRUPT    : i32 11)
(define-const BM_SQLITE_CONSTRAINT : i32 19)

(define-fn (bm-cstr-len [b : (Ref Bytes)]) -> u64
  (let-view ([(s n) (bytes-slice b)])
    (loop ([i : u64 0]) #:invariant (<= i n)
      (if (and (< i n) (!= (slice-ref s i) 0))
          (recur (+! i 1))
          i))))

(define-fn (bm-int-cell [x : i64]) -> SqlResultCell #:inline always
  (SqlResultCell 1 #f 0 #f (ValNum #:i x) (vec-into-boxed-slice (vec-new #:types (u8)))))

(define-fn (bm-bytes-text-cell [b : (Ref Bytes)]) -> SqlResultCell
  (let-view ([(s n) (bytes-slice b)])
    (sql-result-copy 3 0 s n)))

(define-fn (bm-bytes-cstr-cell [b : (Ref Bytes)]) -> SqlResultCell
  (let ([clen (bm-cstr-len b)])
    (let-view ([(s n) (bytes-slice b)])
      (let ([take (min clen n)])
        (let-view ([sub (sub-slice s 0 take)])
          (sql-result-copy 3 0 sub take))))))

(define-fn (bm-lit-cell [lit : Bytes]) -> SqlResultCell
  (let-view ([(s n) (bytes-slice lit)])
    (sql-result-copy 3 0 s n)))

(define-fn (bm-write-err! [err : (Mut (Slice u8 cap))] [cap : u64]
                          [msg : (Ref Bytes)]) -> Unit
  (when (> cap 0)
    (let-view ([(s n) (bytes-slice msg)])
      (let ([take (min n (- cap 1))])
        (slice-copy! err 0 s 0 take)
        (slice-set! err take 0)))))

(define-fn (bm-bytes-append-cstr! [out : (Mut Bytes)] [b : (Ref Bytes)]) -> Unit
  (let ([clen (bm-cstr-len b)])
    (when (> clen 0)
      (let-view ([(s n) (bytes-slice b)])
        (let ([take (min clen n)])
          (let-view ([sub (sub-slice s 0 take)])
            (bytes-append-slice! out sub take)))))))

(define-fn (bm-has-prefix? [b : (Ref Bytes)] [pfx : Bytes]) -> bool
  (let-view ([(s n) (bytes-slice b)] [(ps pn) (bytes-slice pfx)])
    (and (>= n pn) (slice-equal? s 0 ps 0 pn))))

(define-fn (bm-bytes-ci-eq? [a : (Ref Bytes)] [b : (Ref Bytes)]) -> bool
  (let-view ([(as an) (bytes-slice a)] [(bs bn) (bytes-slice b)])
    (and (= an bn)
         (let-view ([sa (sub-slice as 0 an)] [sb (sub-slice bs 0 an)])
           (= (slice-cmp-nocase sa sb an) 0)))))

(define-fn (bm-bytes-exact-eq? [a : (Ref Bytes)] [b : (Ref Bytes)]) -> bool
  (let-view ([(as an) (bytes-slice a)] [(bs bn) (bytes-slice b)])
    (and (= an bn) (slice-equal? as 0 bs 0 an))))

(define-fn (bm-is-row-kind? [kind : i32]) -> bool #:inline always
  (or (= kind 6) (= kind 7) (= kind 8)))

(define-fn (bm-kind-cell [kind : i32]) -> SqlResultCell
  (switch kind
    [1 (bm-lit-cell (bytes-lit "table_add"))]
    [2 (bm-lit-cell (bytes-lit "table_drop"))]
    [3 (bm-lit-cell (bytes-lit "table_schema"))]
    [4 (bm-lit-cell (bytes-lit "index_add"))]
    [5 (bm-lit-cell (bytes-lit "index_drop"))]
    [6 (bm-lit-cell (bytes-lit "insert"))]
    [7 (bm-lit-cell (bytes-lit "delete"))]
    [8 (bm-lit-cell (bytes-lit "update"))]
    [else (bm-lit-cell (bytes-lit "unknown"))]))

;; Parse `ref_spec`: `@snap` -> (1, "snap"), `""` -> (0, "main"), `name` -> (0, name).
(define-fn (bm-parse-ref-spec [s : (Ref (Slice u8 n))] [n : u64]
                              [out-kind : (Mut i32)]) -> Bytes
  (cond
    [(= n 0)
     (mut-set! out-kind 0)
     (bytes-lit "main")]
    [(= (slice-ref s 0) 64) ;; '@'
     (mut-set! out-kind 1)
     (let-view ([rest (sub-slice s 1 (- n 1))])
       (bytes-from-slice rest (- n 1)))]
    [else
     (mut-set! out-kind 0)
     (bytes-from-slice s n)]))

;; ============================================================================
;; Pure Table Schema Parsing & Record-to-Cells / Record-to-JSON Helpers
;; ============================================================================

(define-fn (bm-parse-table-sql [sql : (Ref Bytes)] [out-ok : (Mut bool)]) -> SqlTable
  (mut-set! out-ok #f)
  (let ([a (sql-ast-arena-new)])
    (let ([rc (let-view ([(s n) (bytes-slice sql)])
                (sql-parse-table-schema! s n a))])
      (when (!= rc 0)
        (return (SqlTable (bytes-empty) (bytes-empty) (bytes-empty)
                          (vec-new #:types (SqlField))
                          (vec-new #:types (SqlCheck))
                          (vec-new #:types (SqlForeignKey))
                          (field a tbl-schema) #f #f)))
      (var [tm : SqlTable
             (let-view ([(s n) (bytes-slice sql)])
               (sql-table a s n))])
      (when (field tm has-rich-cols)
        (let ([ncols (with-view ([cs tm -> cols]) (vec-len cs))])
          (loop ([i : u64 0]) #:invariant (<= i ncols)
            (when (< i ncols)
              (var [need : bool #f])
              (var [rt : u8 0])
              (var [ert : u8 0])
              (var [etid : u32 0])
              (var [cname : Bytes (bytes-empty)])
              (var [ename : Bytes (bytes-empty)])
              (var [dv : SqlResultCell (sql-null-cell)])
              (with-view ([cs tm -> cols])
                (let-view ([(xs n) (vec-slice cs)])
                  (when (< i n)
                    (let-view ([c (slice-at xs i)])
                      (when (and (field c has-default)
                                 (not (sql-field-dynamic-default? c))
                                 (!= (field c rich-type) RICH_NONE)
                                 (!= (field (field c default-val) tag) 5))
                        (set! need #t)
                        (set! rt (field c rich-type))
                        (set! ert (field c elem-rich-type))
                        (set! etid (field c enum-type-id))
                        (set! cname (with-view ([cn c -> name]) (bytes-clone cn)))
                        (set! ename (with-view ([en c -> enum-type-name]) (bytes-clone en)))
                        (set! dv (with-view ([d c -> default-val]) (sql-cell-clone d))))))))
              (when need
                (var [co : SqlResultCell (sql-null-cell)])
                (var [derr : (Array u8 128) (array-repeat (trunc u8 0) 128)])
                (let ([clen (bm-cstr-len cname)]
                      [elen (bm-cstr-len ename)])
                  (let ([crc (let-view ([(cs cn) (bytes-slice cname)] [(es en) (bytes-slice ename)])
                               (let ([ct (min clen cn)] [et (min elen en)])
                                 (let-view ([csub (sub-slice cs 0 ct)] [esub (sub-slice es 0 et)])
                                   (let-view #:mut ([eb (array-slice derr)])
                                     (handle
                                       (rich-coerce-col-val! rt ert etid csub ct esub et dv co eb 128)
                                       [(RichEnumLookup _t _l _n) -1]
                                       [(RichEnumFindByName _nm _nl) 0]
                                       [(RichEnumGetInfo _t _ix _ob) 0])))))])
                    (when (= crc BM_SQLITE_OK)
                      (sql-table-set-col-default! tm i co)))))
              (recur (+! i 1))))))
      (mut-set! out-ok #t)
      tm)))

(define-fn (bm-load-ref-schema-cache [rv : (Ref RefView)]) -> (Vec SqlTable)
  (let ([out (vec-new #:types (SqlTable))])
    (when (!= (field rv rc) 0) (return out))
    (with-view ([tabs rv -> tables])
      (let-view ([(ts nt) (vec-slice tabs)])
        (for-index ([i nt])
          (let-view ([t (slice-at ts i)])
            (let ([internal (with-view ([nm t -> name]) (bm-has-prefix? nm (bytes-lit "__mvcc_")))])
              (unless internal
                (var [ok : bool #f])
                (let ([tm (with-view ([sb t -> schema]) (bm-parse-table-sql sb ok))])
                  (when ok (vec-push! out tm)))))))))
    out))

(define-fn (bm-cache-find-idx [cache : (Ref (Vec SqlTable))] [tname : (Ref Bytes)]) -> i64
  (let-view ([(ts nt) (vec-slice cache)])
    (let-view ([(ns nn) (bytes-slice tname)])
      (loop ([i : u64 0]) #:invariant (<= i nt)
        (if (>= i nt)
            -1
            (let ([hit (let-view ([tm (slice-at ts i)])
                         (with-view ([nm tm -> name])
                           (schema-identifier=? nm ns nn)))])
              (if hit (zext i64 i) (recur (+! i 1)))))))))

(define-fn (bm-bv-cell-to-result [cell : (Ref BvCell)]
                                 [raw : (Ref (Slice u8 rlen))] [rlen : u64]) -> SqlResultCell
  (let ([tag (field cell tag)] [sub (field cell subtype)])
    (cond
      [(= tag 1)
       (SqlResultCell 1 #f sub #f (ValNum #:i (field cell ival))
                      (vec-into-boxed-slice (vec-new #:types (u8))))]
      [(= tag 2)
       (SqlResultCell 2 #f sub #f (ValNum #:f (field cell fval))
                      (vec-into-boxed-slice (vec-new #:types (u8))))]
      [(or (= tag 3) (= tag 4))
       (let ([off (field cell off)] [len (field cell len)])
         (if (and (<= off rlen) (<= len (- rlen off)))
             (let-view ([sp (sub-slice raw off len)])
               (let ([c (sql-result-copy tag sub sp len)])
                 (when (and (= tag 3) (= sub SUBTYPE_ENUM))
                   (set-field! c i (field cell ival)))
                 c))
             (sql-null-cell)))]
      [else (sql-null-cell)])))

(define-fn (bm-decode-record-into-vec! [tm : (Ref SqlTable)] [rowid : i64]
                                       [raw : (Ref (Slice u8 rlen))] [rlen : u64]
                                       [out : (Mut (Vec SqlResultCell))]) -> bool
  (let ([nc-i (field (field tm layout) ncols)]
        [pk   (field (field tm layout) int-pk-col)])
    (when (or (< nc-i 0) (> nc-i 64)) (return #f))
    (let ([nc (zext u64 nc-i)])
      (var [cells : (Array BvCell 64) (array-repeat (bv-cell-null) 64)])
      (var [slab : Bytes (bytes-empty)])
      (var [info : RecordInfo (RecordInfo -1 0 0 0 -1)])
      (let ([end (let-view #:mut ([cs (array-slice cells)])
                   (let-view #:mut ([dst (sub-slice cs 0 nc)])
                     (bv-decode-record! raw rlen rowid pk #xFFFFFFFFFFFFFFFF 0 #f slab dst nc info)))])
        (when (> end nc) (return #f))
        (with-view ([tcols tm -> cols])
          (let-view ([(tcs tcn) (vec-slice tcols)])
            (let-view ([cs (array-slice cells)])
              (for-index ([c nc])
                (if (or (< c end) (and (>= pk 0) (= c (zext u64 pk))))
                    (let-view ([bc (slice-at cs c)])
                      (vec-push! out (bm-bv-cell-to-result bc raw rlen)))
                    (if (< c tcn)
                        (let-view ([cm (slice-at tcs c)])
                          (if (field cm has-default)
                              (with-view ([dv cm -> default-val])
                                (vec-push! out (sql-cell-clone dv)))
                              (vec-push! out (sql-null-cell))))
                        (vec-push! out (sql-null-cell))))))))
        #t))))

(define-fn (bm-fallback-bytes-cell [len : u64]) -> SqlResultCell
  (let ([b (bytes-lit "<")])
    (ext-uint! b len 1)
    (put-lit! b " bytes>")
    (bm-bytes-text-cell b)))

(define-fn (bm-record-to-json-with-tm [tm : (Ref SqlTable)] [rowid : i64]
                                      [raw : (Ref (Slice u8 rlen))] [rlen : u64]) -> SqlResultCell
  (let ([nc-i (field (field tm layout) ncols)])
    (when (or (< nc-i 0) (> nc-i 64)) (return (bm-fallback-bytes-cell rlen)))
    (var [vals : (Vec SqlResultCell) (vec-with-cap #:types (SqlResultCell) (zext u64 nc-i))])
    (unless (bm-decode-record-into-vec! tm rowid raw rlen vals)
      (return (bm-fallback-bytes-cell rlen)))
    (var [jb : BrJsonBuf (br-json-new)])
    (with-view ([tcols tm -> cols])
      (let-view ([(tcs tcn) (vec-slice tcols)] [(vs vn) (vec-slice vals)])
        (let ([n (min tcn vn)])
          (for-index ([i n])
            (let-view ([cm (slice-at tcs i)] [v (slice-at vs i)])
              (with-view ([cn cm -> name])
                (let ([clen (bm-cstr-len cn)])
                  (let-view ([(cs cl) (bytes-slice cn)])
                    (let ([take (min clen cl)])
                      (let-view ([csub (sub-slice cs 0 take)])
                        (br-json-push-field! jb csub take v (= i 0))))))))))))
    (var [res : SqlResultCell (sql-null-cell)])
    (br-json-finish! jb res)
    res))

(define-fn (bm-record-to-json [c1 : (Ref (Vec SqlTable))] [c2 : (Ref (Vec SqlTable))]
                              [tname : (Ref Bytes)] [rowid : i64]
                              [raw : (Ref Bytes)]) -> SqlResultCell
  (let ([rlen (bytes-len raw)])
    (when (= rlen 0) (return (sql-null-cell)))
    (let ([i1 (bm-cache-find-idx c1 tname)])
      (if (>= i1 0)
          (let-view ([(ts nt) (vec-slice c1)] [(rs rn) (bytes-slice raw)])
            (let ([u (zext u64 i1)])
              (if (< u nt)
                  (let-view ([tm (slice-at ts u)]) (bm-record-to-json-with-tm tm rowid rs rn))
                  (bm-fallback-bytes-cell rn))))
          (let ([i2 (bm-cache-find-idx c2 tname)])
            (if (>= i2 0)
                (let-view ([(ts nt) (vec-slice c2)] [(rs rn) (bytes-slice raw)])
                  (let ([u (zext u64 i2)])
                    (if (< u nt)
                        (let-view ([tm (slice-at ts u)]) (bm-record-to-json-with-tm tm rowid rs rn))
                        (bm-fallback-bytes-cell rn))))
                (bm-fallback-bytes-cell rlen)))))))

;; ============================================================================
;; 1. TVF `branch_diff(ref_a, ref_b)`
;; ============================================================================

(define-fn (br-tvf-emit-diff! [eng : (Ref DbEngine)]
                              [spec-a : (Ref (Slice u8 alen))] [alen : u64]
                              [spec-b : (Ref (Slice u8 blen))] [blen : u64]
                              [add-hidden-rowid : bool]
                              [rows : (Mut SqlResultRows)]) -> i32
  (var [ka : i32 0])
  (var [kb : i32 0])
  (let* ([na (bm-parse-ref-spec spec-a alen ka)]
         [nb (bm-parse-ref-spec spec-b blen kb)]
         [dr (db-engine-diff-refs eng ka na kb nb #t)])
    (when (!= (field dr rc) 0) (return BM_SQLITE_ERROR))
    (let* ([rva (db-engine-open-ref-view eng ka na)]
           [rvb (db-engine-open-ref-view eng kb nb)]
           [sc-a (bm-load-ref-schema-cache rva)]
           [sc-b (bm-load-ref-schema-cache rvb)]
           [nc : u64 (if add-hidden-rowid 6 5)])
      (with-view ([es dr -> entries])
        (let-view ([(xs n) (vec-slice es)])
          (for-index ([i n])
            (let-view ([it (slice-at xs i)])
              (let ([cells (vec-with-cap #:types (SqlResultCell) nc)]
                    [rid (zext i64 (+ i 1))]
                    [k (field it kind)])
                (vec-push! cells (bm-kind-cell k))
                (with-view ([nm it -> name]) (vec-push! cells (bm-bytes-text-cell nm)))
                (if (bm-is-row-kind? k)
                    (begin
                      (let ([has-pk (with-view ([pk it -> pk-bytes]) (> (bytes-len pk) 0))])
                        (vec-push! cells (if has-pk (sql-null-cell) (bm-int-cell (field it rowid)))))
                      (with-view ([nm it -> name] [ob it -> old-bytes] [nb2 it -> new-bytes])
                        (vec-push! cells (bm-record-to-json sc-a sc-b nm (field it rowid) ob))
                        (vec-push! cells (bm-record-to-json sc-b sc-a nm (field it rowid) nb2))))
                    (begin
                      (vec-push! cells (sql-null-cell))
                      (with-view ([ob it -> old-bytes] [nb2 it -> new-bytes])
                        (vec-push! cells (if (> (bytes-len ob) 0) (bm-bytes-text-cell ob) (sql-null-cell)))
                        (vec-push! cells (if (> (bytes-len nb2) 0) (bm-bytes-text-cell nb2) (sql-null-cell))))))
                (when add-hidden-rowid (vec-push! cells (bm-int-cell rid)))
                (var [row : SqlResultRow (SqlResultRow (vec-into-boxed-slice cells) rid #t)])
                (sql-results-push! rows row))))))
      BM_SQLITE_OK)))

;; ============================================================================
;; 2. TVF `branch_merge_preview(src [, tgt])`
;; ============================================================================

(define-fn (bm-build-ours-index [dr-ours : (Ref DiffResult)]) -> BrOursIndex
  (let ([n (with-view ([es dr-ours -> entries]) (vec-len es))])
    (var [ht : BrOursIndex (br-ours-new n)])
    (with-view ([es dr-ours -> entries])
      (let-view ([(xs cnt) (vec-slice es)])
        (for-index ([i cnt])
          (let-view ([it (slice-at xs i)])
            (with-view ([nm it -> name] [nb it -> new-bytes] [pk it -> pk-bytes])
              (let-view ([(ns nl) (bytes-slice nm)] [(bs bl) (bytes-slice nb)] [(ps pl) (bytes-slice pk)])
                (br-ours-add-item! ht (field it kind) (field it rowid) ns nl bs bl ps pl i)))))))
    ht))

(define-fn (br-tvf-emit-merge-preview! [eng : (Ref DbEngine)]
                                       [src : (Ref (Slice u8 slen))] [slen : u64]
                                       [tgt : (Ref (Slice u8 tlen))] [tlen : u64]
                                       [use-current-tgt : bool]
                                       [add-hidden-rowid : bool]
                                       [rows : (Mut SqlResultRows)]) -> i32
  (let* ([src-b (bytes-from-slice src slen)]
         [tgt-b (if use-current-tgt (db-engine-branch-current eng) (bytes-from-slice tgt tlen))]
         [dr-ours (db-engine-diff-target-from-branch-base eng src-b tgt-b #t)]
         [dr-theirs (db-engine-diff-branch-from-base eng src-b #t)])
    (when (or (!= (field dr-ours rc) 0) (!= (field dr-theirs rc) 0))
      (return BM_SQLITE_ERROR))
    (let* ([rvt (db-engine-open-ref-view eng 0 tgt-b)]
           [rvs (db-engine-open-ref-view eng 0 src-b)]
           [sc-tgt (bm-load-ref-schema-cache rvt)]
           [sc-src (bm-load-ref-schema-cache rvs)]
           [ht (bm-build-ours-index dr-ours)]
           [nc : u64 (if add-hidden-rowid 7 6)])
      (with-view ([oes dr-ours -> entries] [tes dr-theirs -> entries])
        (let-view ([(ox on) (vec-slice oes)] [(tx tn) (vec-slice tes)])
          (for-index ([i tn])
            (let-view ([te (slice-at tx i)])
              (let* ([k (field te kind)]
                     [is-row (bm-is-row-kind? k)]
                     [rid (zext i64 (+ i 1))]
                     [oidx (with-view ([nm te -> name] [pk te -> pk-bytes])
                             (let-view ([(ns nl) (bytes-slice nm)] [(ps pl) (bytes-slice pk)])
                               (br-ours-probe ht ns nl (field te rowid) ps pl (not is-row))))])
                (var [status : Bytes (if is-row (bytes-lit "clean") (bytes-lit "ddl"))])
                (var [c-rid : SqlResultCell (sql-null-cell)])
                (var [c-base : SqlResultCell (sql-null-cell)])
                (var [c-ours : SqlResultCell (sql-null-cell)])
                (var [c-theirs : SqlResultCell (sql-null-cell)])
                (if is-row
                    (let* ([drop-idx (with-view ([nm te -> name])
                                       (let-view ([(ns nl) (bytes-slice nm)] [es (sub-slice ns 0 0)])
                                         (br-ours-probe ht ns nl 0 es 0 #t)))]
                           [ours-dropped (and (>= drop-idx 0)
                                              (< (zext u64 drop-idx) on)
                                              (let-view ([de (slice-at ox (zext u64 drop-idx))])
                                                (= (field de kind) 2)))])
                      (let ([has-pk (with-view ([pk te -> pk-bytes]) (> (bytes-len pk) 0))])
                        (set! c-rid (if has-pk (sql-null-cell) (bm-int-cell (field te rowid)))))
                      (with-view ([nm te -> name] [ob te -> old-bytes] [nb te -> new-bytes])
                        (set! c-base (bm-record-to-json sc-src sc-tgt nm (field te rowid) ob))
                        (set! c-theirs (bm-record-to-json sc-src sc-tgt nm (field te rowid) nb))
                        (cond
                          [ours-dropped
                           (set! c-ours (sql-null-cell))
                           (set! status (bytes-lit "conflict"))]
                          [(< oidx 0)
                           (set! c-ours (bm-record-to-json sc-src sc-tgt nm (field te rowid) ob))]
                          [(< (zext u64 oidx) on)
                           (let-view ([oe (slice-at ox (zext u64 oidx))])
                             (with-view ([onb oe -> new-bytes])
                               (set! c-ours (bm-record-to-json sc-tgt sc-src nm (field oe rowid) onb))
                               (let ([conv (let-view ([(os ol) (bytes-slice onb)]
                                                      [(ts2 tl) (bytes-slice nb)])
                                             (br-ours-row-convergent? (field oe kind) os ol k ts2 tl))])
                                 (set! status (if conv (bytes-lit "convergent") (bytes-lit "conflict"))))))]
                          [else (set! c-ours (sql-null-cell))])))
                    (with-view ([ob te -> old-bytes] [nb te -> new-bytes])
                      (set! c-base (if (> (bytes-len ob) 0) (bm-bytes-text-cell ob) (sql-null-cell)))
                      (set! c-theirs (if (> (bytes-len nb) 0) (bm-bytes-text-cell nb) (sql-null-cell)))
                      (if (and (>= oidx 0) (< (zext u64 oidx) on))
                          (let-view ([oe (slice-at ox (zext u64 oidx))])
                            (with-view ([onb oe -> new-bytes])
                              (set! c-ours (if (> (bytes-len onb) 0) (bm-bytes-text-cell onb) (sql-null-cell)))
                              (set! status (if (and (= (field oe kind) k) (bm-bytes-exact-eq? onb nb))
                                               (bytes-lit "convergent")
                                               (bytes-lit "conflict")))))
                          (set! c-ours (sql-null-cell)))))
                (let ([cells (vec-with-cap #:types (SqlResultCell) nc)])
                  (vec-push! cells (bm-bytes-text-cell status))
                  (with-view ([nm te -> name]) (vec-push! cells (bm-bytes-text-cell nm)))
                  (vec-push! cells c-rid)
                  (vec-push! cells c-base)
                  (vec-push! cells c-ours)
                  (vec-push! cells c-theirs)
                  (when add-hidden-rowid (vec-push! cells (bm-int-cell rid)))
                  (var [row : SqlResultRow (SqlResultRow (vec-into-boxed-slice cells) rid #t)])
                  (sql-results-push! rows row)))))))
      BM_SQLITE_OK)))

;; ============================================================================
;; 3. Time-Travel `AS OF BRANCH/SNAPSHOT` Materializer (`SqlAsOfPlan`)
;; ============================================================================

(define-struct SqlAsOfPlan #:layout c
  [rv        : RefView]
  [table-idx : u64]
  [tm        : SqlTable]
  [ok        : bool])

(define-fn (as-of-empty-plan [rv : RefView]) -> SqlAsOfPlan
  (let ([a (sql-ast-arena-new)])
    (SqlAsOfPlan rv 0
                 (SqlTable (bytes-empty) (bytes-empty) (bytes-empty)
                           (vec-new #:types (SqlField))
                           (vec-new #:types (SqlCheck))
                           (vec-new #:types (SqlForeignKey))
                           (field a tbl-schema) #f #f)
                 #f)))

(define-fn (br-as-of-open [eng : (Ref DbEngine)] [rkind : i32]
                          [rname : (Ref (Slice u8 rlen))] [rlen : u64]
                          [tname : (Ref (Slice u8 tlen))] [tlen : u64]
                          [out-rc : (Mut i32)]
                          [err : (Mut (Slice u8 ecap))] [ecap : u64]) -> SqlAsOfPlan
  (mut-set! out-rc BM_SQLITE_OK)
  (let* ([rb (if (> rlen 0) (bytes-from-slice rname rlen) (bytes-lit "main"))]
         [rv (db-engine-open-ref-view eng rkind rb)]
         [kind-lit (if (= rkind 1) (bytes-lit "snapshot") (bytes-lit "branch"))])
    (when (!= (field rv rc) 0)
      (let ([m (bytes-lit "no such ")])
        (bytes-append! m kind-lit)
        (put-lit! m ": ")
        (bytes-append! m rb)
        (bm-write-err! err ecap m))
      (mut-set! out-rc BM_SQLITE_ERROR)
      (return (as-of-empty-plan rv)))
    (let ([tidx (with-view ([tabs rv -> tables])
                  (let-view ([(ts nt) (vec-slice tabs)])
                    (loop ([i : u64 0]) #:invariant (<= i nt)
                      (if (>= i nt)
                          -1
                          (let ([hit (let-view ([t (slice-at ts i)])
                                       (with-view ([nm t -> name])
                                         (let-view ([(ns nl) (bytes-slice nm)])
                                           (and (= nl tlen)
                                                (let-view ([sa (sub-slice ns 0 nl)]
                                                           [sb (sub-slice tname 0 nl)])
                                                  (= (slice-cmp-nocase sa sb nl) 0))))))])
                            (if hit (zext i64 i) (recur (+! i 1))))))))])
      (when (< tidx 0)
        (let ([m (bytes-lit "no such table: ")])
          (bytes-append-slice! m tname tlen)
          (put-lit! m " in ")
          (bytes-append! m kind-lit)
          (put-lit! m " '")
          (bytes-append! m rb)
          (bytes-push! m 39)
          (bm-write-err! err ecap m))
        (mut-set! out-rc BM_SQLITE_ERROR)
        (return (as-of-empty-plan rv)))
      (var [ok : bool #f])
      (let ([tm (with-view ([tabs rv -> tables])
                  (let-view ([(ts nt) (vec-slice tabs)])
                    (let ([u (zext u64 tidx)])
                      (if (< u nt)
                          (let-view ([t (slice-at ts u)])
                            (with-view ([sb t -> schema]) (bm-parse-table-sql sb ok)))
                          (let ([empty (bytes-empty)]) (bm-parse-table-sql empty ok))))))])
        (when (not ok)
          (let ([m (bytes-lit "failed to parse table schema for ")])
            (bytes-append-slice! m tname tlen)
            (bm-write-err! err ecap m))
          (mut-set! out-rc BM_SQLITE_CORRUPT)
          (return (as-of-empty-plan rv)))
        (SqlAsOfPlan rv (zext u64 tidx) tm #t)))))

;; Returns 0 on ok, SQLITE_CORRUPT on bad record, SQLITE_IOERR_READ (266) on scan I/O error.
(define-fn (br-as-of-scan! [plan : (Ref SqlAsOfPlan)] [add-hidden-rowid : bool]
                           [rows : (Mut SqlResultRows)]) -> i32
  (when (not (field plan ok)) (return BM_SQLITE_ERROR))
  (var [err : i32 BM_SQLITE_OK])
  (let* ([has-rid (= (field (field (field plan tm) layout) without-rowid) 0)]
         [want-hr (and add-hidden-rowid has-rid)]
         [nc (+ (zext u64 (field (field (field plan tm) layout) ncols))
                (if want-hr 1 0))])
    (let ([src (with-view ([rv plan -> rv] [tm plan -> tm])
                 (handle
                   (ref-view-scan-table! rv (field plan table-idx))
                   [(RefEmitRow rowid val)
                    (when (= err BM_SQLITE_OK)
                      (var [cells : (Vec SqlResultCell) (vec-with-cap #:types (SqlResultCell) nc)])
                      (let ([ok (let-view ([(vs vn) (bytes-slice val)])
                                  (bm-decode-record-into-vec! tm rowid vs vn cells))])
                        (if (not ok)
                            (set! err BM_SQLITE_CORRUPT)
                            (begin
                              (when want-hr (vec-push! cells (bm-int-cell rowid)))
                              (var [row : SqlResultRow (SqlResultRow (vec-into-boxed-slice cells) rowid has-rid)])
                              (sql-results-push! rows row)))))]))])
      (when (!= err BM_SQLITE_OK) (return err))
      (when (!= src 0) (return 266)) ;; SQLITE_IOERR_READ
      BM_SQLITE_OK)))

;; ============================================================================
;; 4. 3-Way `MERGE BRANCH` Planner & Summary Emitter (`SqlBranchMergePlan`)
;; ============================================================================

(define-struct BrMergeRowOp #:layout c
  [kind       : i32]
  [rowid      : i64]
  [table-name : Bytes]
  [new-buf    : Bytes]
  [pk-buf     : Bytes])

(define-struct SqlBranchMergePlan #:layout c
  [plan-kind : i32] ;; 0=up_to_date, 1=fast_forward, 2=merge
  [ff-ins    : i64]
  [ff-upd    : i64]
  [ff-del    : i64]
  [ff-ddl    : i64]
  [conflicts : i64]
  [pre-ddl   : (Vec Bytes)]
  [row-ops   : (Vec BrMergeRowOp)]
  [post-ddl  : (Vec Bytes)])

(define-fn (empty-merge-plan) -> SqlBranchMergePlan
  (SqlBranchMergePlan 0 0 0 0 0 0
                      (vec-new #:types (Bytes))
                      (vec-new #:types (BrMergeRowOp))
                      (vec-new #:types (Bytes))))

(define-fn (bm-is-view-or-trig? [nm : (Ref Bytes)]) -> bool
  (or (bm-has-prefix? nm (bytes-lit "__mvcc_view_"))
      (bm-has-prefix? nm (bytes-lit "__mvcc_trig_"))))

(define-fn (bm-drop-obj-sql [nm : (Ref Bytes)]) -> Bytes
  (let ([is-view (bm-has-prefix? nm (bytes-lit "__mvcc_view_"))]
        [is-trig (bm-has-prefix? nm (bytes-lit "__mvcc_trig_"))])
    (let ([sql (cond [is-view (bytes-lit "DROP VIEW IF EXISTS ")]
                     [is-trig (bytes-lit "DROP TRIGGER IF EXISTS ")]
                     [else    (bytes-lit "DROP TABLE IF EXISTS ")])])
      (let-view ([(ns nl) (bytes-slice nm)])
        (let ([off : u64 (if (and (or is-view is-trig) (>= nl 12)) 12 0)])
          (let-view ([sub (sub-slice ns off (- nl off))])
            (sql-append-escaped! sql sub (- nl off) 34 #t))))
      (bytes-push! sql 0)
      sql)))

(define-fn (bm-bytes-nul-clone [b : (Ref Bytes)]) -> Bytes
  (let ([c (bytes-clone b)])
    (bytes-push! c 0)
    c))

(define-fn (bm-push-schema-merge-ddl! [nm : (Ref Bytes)] [ob : (Ref Bytes)] [nb : (Ref Bytes)]
                                      [out-pre : (Mut (Vec Bytes))]
                                      [err : (Mut (Slice u8 ecap))] [ecap : u64]) -> bool
  (when (bm-is-view-or-trig? nm)
    (vec-push! out-pre (bm-drop-obj-sql nm))
    (when (> (bytes-len nb) 0)
      (vec-push! out-pre (bm-bytes-nul-clone nb)))
    (return #t))
  (var [ok1 : bool #f])
  (var [ok2 : bool #f])
  (let ([otm (bm-parse-table-sql ob ok1)]
        [ntm (bm-parse-table-sql nb ok2)])
    (let ([on-i (field (field otm layout) ncols)]
          [nn-i (field (field ntm layout) ncols)])
      (when (or (not ok1) (not ok2) (< nn-i on-i) (< on-i 0))
        (let ([m (bytes-lit "unsupported schema merge on table '")])
          (bytes-append! m nm)
          (bytes-push! m 39)
          (bm-write-err! err ecap m))
        (return #f))
      (let ([onc (zext u64 on-i)] [nnc (zext u64 nn-i)])
        ;; 1. Rename any changed column names in prefix [0 .. onc)
        (with-view ([ocs otm -> cols] [ncs ntm -> cols])
          (let-view ([(ox onl) (vec-slice ocs)] [(nx nnl) (vec-slice ncs)])
            (let ([lim (min onc (min onl nnl))])
              (for-index ([c lim])
                (let-view ([oc (slice-at ox c)] [nc (slice-at nx c)])
                  (let ([same (with-view ([onm oc -> name] [nnm nc -> name])
                                (let ([ol (bm-cstr-len onm)] [nl (bm-cstr-len nnm)])
                                  (and (= ol nl)
                                       (let-view ([(os oln) (bytes-slice onm)] [(ns nln) (bytes-slice nnm)])
                                         (and (<= ol oln) (<= nl nln)
                                              (let-view ([sa (sub-slice os 0 ol)] [sb (sub-slice ns 0 ol)])
                                                (= (slice-cmp-nocase sa sb ol) 0)))))))])
                    (when (not same)
                      (let ([asql (bytes-lit "ALTER TABLE \"")])
                        (bytes-append! asql nm)
                        (put-lit! asql "\" RENAME COLUMN \"")
                        (with-view ([onm oc -> name]) (bm-bytes-append-cstr! asql onm))
                        (put-lit! asql "\" TO \"")
                        (with-view ([nnm nc -> name]) (bm-bytes-append-cstr! asql nnm))
                        (bytes-push! asql 34)
                        (bytes-push! asql 0)
                        (vec-push! out-pre asql)))))))))
        ;; 2. Append any newly added columns [onc .. nnc)
        (with-view ([ncs ntm -> cols])
          (let-view ([(nx nnl) (vec-slice ncs)])
            (let ([end (min nnc nnl)])
              (loop ([c : u64 (min onc end)]) #:invariant (<= c end)
                (when (< c end)
                  (let-view ([cm (slice-at nx c)])
                    (let ([ab (bytes-lit "ALTER TABLE \"")])
                      (bytes-append! ab nm)
                      (put-lit! ab "\" ADD COLUMN \"")
                      (with-view ([cn cm -> name]) (bm-bytes-append-cstr! ab cn))
                      (bytes-push! ab 34)
                      (with-view ([tn cm -> type-name])
                        (when (> (bm-cstr-len tn) 0)
                          (bytes-push! ab 32)
                          (bm-bytes-append-cstr! ab tn)))
                      (when (field cm not-null) (put-lit! ab " NOT NULL"))
                      (when (field cm has-default)
                        (with-view ([ds cm -> default-sql])
                          (when (> (bm-cstr-len ds) 0)
                            (put-lit! ab " DEFAULT ")
                            (bm-bytes-append-cstr! ab ds))))
                      (bytes-push! ab 0)
                      (vec-push! out-pre ab)))
                  (recur (+! c 1)))))))
        #t))))

;; Build a complete 3-way merge plan.
;; Returns: 0 on OK (plan ready), >0 SQLite error code (`SQLITE_CONSTRAINT` etc. with `err` set),
;; or <0 raw branch rc (caller converts via `br-rc-to-sqlite`).
(define-fn (br-merge-plan-build! [eng : (Ref DbEngine)]
                                 [src : (Ref (Slice u8 slen))] [slen : u64]
                                 [tgt : (Ref (Slice u8 tlen))] [tlen : u64]
                                 [policy : i32]
                                 [out-rc : (Mut i32)]
                                 [err : (Mut (Slice u8 ecap))] [ecap : u64]) -> SqlBranchMergePlan
  (mut-set! out-rc 0)
  (let* ([src-b (bytes-from-slice src slen)]
         [tgt-b (bytes-from-slice tgt tlen)]
         [dr-ours (db-engine-diff-target-from-branch-base eng src-b tgt-b #t)]
         [dr-theirs (db-engine-diff-branch-from-base eng src-b #t)]
         [rc-o (field dr-ours rc)]
         [rc-t (field dr-theirs rc)])
    (when (or (!= rc-o 0) (!= rc-t 0))
      (mut-set! out-rc (if (!= rc-t 0) rc-t rc-o))
      (return (empty-merge-plan)))
    (let ([n-ours   (with-view ([es dr-ours -> entries]) (vec-len es))]
          [n-theirs (with-view ([es dr-theirs -> entries]) (vec-len es))])
      ;; 1. Up-to-date
      (when (= n-theirs 0)
        (return (empty-merge-plan)))
      ;; 2. Fast-forward
      (when (= n-ours 0)
        (var [ff-ins : i64 0])
        (var [ff-upd : i64 0])
        (var [ff-del : i64 0])
        (var [ff-ddl : i64 0])
        (with-view ([es dr-theirs -> entries])
          (let-view ([(tx tn) (vec-slice es)])
            (for-index ([i tn])
              (let ([k (let-view ([te (slice-at tx i)]) (field te kind))])
                (cond [(= k 6) (set! ff-ins (+ ff-ins 1))]
                      [(= k 8) (set! ff-upd (+ ff-upd 1))]
                      [(= k 7) (set! ff-del (+ ff-del 1))]
                      [else    (set! ff-ddl (+ ff-ddl 1))])))))
        (return (SqlBranchMergePlan 1 ff-ins ff-upd ff-del ff-ddl 0
                                    (vec-new #:types (Bytes))
                                    (vec-new #:types (BrMergeRowOp))
                                    (vec-new #:types (Bytes)))))
      ;; 3. True 3-way classification & SQL/row plan construction
      (let ([ht (bm-build-ours-index dr-ours)]
            [pre-ddl  (vec-new #:types (Bytes))]
            [row-ops  (vec-new #:types (BrMergeRowOp))]
            [post-ddl (vec-new #:types (Bytes))])
        (var [n-conflicts : i64 0])
        (var [actions : (Vec i32) (vec-with-cap #:types (i32) n-theirs)])
        (with-view ([es dr-theirs -> entries])
          (let-view ([(tx tn) (vec-slice es)])
            (for-index ([i tn])
              (let-view ([te (slice-at tx i)])
                (var [act : i32 0])
                (var [conf : bool #f])
                (let ([crc (with-view ([nm te -> name] [nb te -> new-bytes] [pk te -> pk-bytes])
                             (let-view ([(ns nl) (bytes-slice nm)] [(bs bl) (bytes-slice nb)] [(ps pl) (bytes-slice pk)])
                               (br-ours-classify-item! ht (field te kind) (field te rowid)
                                                       ns nl bs bl ps pl policy
                                                       src slen tgt tlen
                                                       act conf err ecap)))])
                  (when conf (set! n-conflicts (+ n-conflicts 1)))
                  (when (< crc 0)
                    (mut-set! out-rc BM_SQLITE_CONSTRAINT)
                    (return (empty-merge-plan)))
                  (vec-push! actions act))))))
        ;; Emit pre-DDL, row-ops, and post-DDL for actions 1 (clean) & 4 (conflict-theirs)
        (with-view ([es dr-theirs -> entries])
          (let-view ([(tx tn) (vec-slice es)] [(as an) (vec-slice actions)])
            (let ([cnt (min tn an)])
              (for-index ([i cnt])
                (let ([act (slice-ref as i)])
                  (when (or (= act 1) (= act 4))
                    (let-view ([te (slice-at tx i)])
                      (let ([k (field te kind)])
                        (cond
                          [(= k 1) ;; DIFF_TABLE_ADD
                           (with-view ([nm te -> name] [nb te -> new-bytes])
                             (when (> (bytes-len nb) 0)
                               (if (bm-is-view-or-trig? nm)
                                   (vec-push! post-ddl (bm-bytes-nul-clone nb))
                                   (vec-push! pre-ddl (bm-bytes-nul-clone nb)))))]
                          [(= k 2) ;; DIFF_TABLE_DROP
                           (with-view ([nm te -> name])
                             (vec-push! pre-ddl (bm-drop-obj-sql nm)))]
                          [(= k 3) ;; DIFF_TABLE_SCHEMA
                           (with-view ([nm te -> name] [ob te -> old-bytes] [nb te -> new-bytes])
                             (unless (bm-push-schema-merge-ddl! nm ob nb pre-ddl err ecap)
                               (mut-set! out-rc BM_SQLITE_CONSTRAINT)
                               (return (empty-merge-plan))))]
                          [(= k 4) ;; DIFF_INDEX_ADD
                           (with-view ([nb te -> new-bytes])
                             (when (> (bytes-len nb) 0)
                               (vec-push! post-ddl (bm-bytes-nul-clone nb))))]
                          [(= k 5) ;; DIFF_INDEX_DROP
                           (with-view ([nm te -> name])
                             (unless (bm-has-prefix? nm (bytes-lit "sqlite_autoindex_"))
                               (let ([dsql (bytes-lit "DROP INDEX IF EXISTS ")])
                                 (let-view ([(ns nl) (bytes-slice nm)])
                                   (sql-append-escaped! dsql ns nl 34 #t))
                                 (bytes-push! dsql 0)
                                 (vec-push! pre-ddl dsql))))]
                          [(bm-is-row-kind? k)
                           (with-view ([nm te -> name] [nb te -> new-bytes] [pk te -> pk-bytes])
                             (vec-push! row-ops
                                        (BrMergeRowOp k (field te rowid)
                                                      (bm-bytes-nul-clone nm)
                                                      (bytes-clone nb)
                                                      (bytes-clone pk))))])))))))))
        (SqlBranchMergePlan 2 0 0 0 0 n-conflicts pre-ddl row-ops post-ddl)))))

(define-fn (br-emit-merge-summary! [rows : (Mut SqlResultRows)]
                                   [status : (Ref (Slice u8 slen))] [slen : u64]
                                   [ff : i64] [ins : i64] [upd : i64]
                                   [del : i64] [ddl : i64] [conf : i64]) -> Unit
  (let ([cells (vec-with-cap #:types (SqlResultCell) 7)])
    (vec-push! cells (sql-result-copy 3 0 status slen))
    (vec-push! cells (bm-int-cell ff))
    (vec-push! cells (bm-int-cell ins))
    (vec-push! cells (bm-int-cell upd))
    (vec-push! cells (bm-int-cell del))
    (vec-push! cells (bm-int-cell ddl))
    (vec-push! cells (bm-int-cell conf))
    (var [row : SqlResultRow (SqlResultRow (vec-into-boxed-slice cells) 1 #t)])
    (sql-results-push! rows row)))

;; ============================================================================
;; 5. Full TVF Materialization, AS OF Materialization, Row Apply, and Statement Dispatch
;; ============================================================================

(define-const BM_SQLITE_READONLY          : i32 8)
(define-const BM_SQLITE_FULL              : i32 13)
(define-const BM_SQLITE_MISUSE            : i32 21)
(define-const BM_SQLITE_CONSTRAINT_UNIQUE : i32 2067)

;; Evaluate TVF argument `idx` as text into `out` (or set `out-null = #t` if SQL NULL).
;; Returns SQLite error code (`0` on success).
(define-effect (BrEvalArgText [idx : u64] [out : (Mut Bytes)] [out-null : (Mut bool)]) -> i32 #:call)
;; Run a single NUL-terminated SQL statement on the active connection via `sqlite3_exec`.
(define-effect (BrExecSql [sql : (Ref (Slice u8 n))] [n : u64]) -> i32 #:call)
;; Acquire (`#t`) or release (`#f`) the SharedDb commit-exec lock.
(define-effect (BrCommitLock [lock? : bool]) -> Unit #:call)
;; Force-reload the SharedDb catalog from the CoW/object engine (under commit-exec lock).
(define-effect (BrReloadCatalog) -> Unit #:call)
;; Current wall-clock milliseconds for branch expiration calculation.
(define-effect (BrWallMs) -> u64 #:call)
;; Copy the connection's current `errmsg` into `out`.
(define-effect (BrGetDbErrmsg [out : (Mut Bytes)]) -> Unit #:call)
;; Apply one `BrMergeRowOp` within the active merge transaction.
;; Returns SQLite error code (`0` on success; sets `out-existed` if row previously existed).
(define-effect (BrApplyRowOp [op : (Ref BrMergeRowOp)] [out-existed : (Mut bool)]
                             [err : (Mut (Slice u8 ecap))] [ecap : u64]) -> i32 #:call)

(define-fn (bm-rc-msg-bytes [rc : i32]) -> Bytes
  (cond
    [(= rc (BR_NOT_FOUND)) (bytes-lit "branch or snapshot not found")]
    [(= rc (BR_EXISTS))    (bytes-lit "branch or snapshot already exists")]
    [(= rc (BR_CONFLICT))  (bytes-lit "conflict (branch diverged or currently active)")]
    [(= rc (BR_INVALID))   (bytes-lit "invalid branch or snapshot name")]
    [(= rc (BR_CORRUPT))   (bytes-lit "corrupt branch metadata")]
    [else (bytes-lit "branch operation failed")]))

(define-fn (bm-write-br-err! [rc : i32] [ctx : Bytes]
                             [err : (Mut (Slice u8 ecap))] [ecap : u64]) -> i32
  (when (= rc 0) (return BM_SQLITE_OK))
  (let ([code (br-rc-to-code rc)]
        [m (bytes-clone ctx)]
        [detail (bm-rc-msg-bytes rc)])
    (put-lit! m ": ")
    (bytes-append! m detail)
    (bm-write-err! err ecap m)
    code))

(define-fn (bm-slice-ci-eq-lit? [s : (Ref (Slice u8 n))] [n : u64] [lit : Bytes]) -> bool
  (let-view ([(ls ln) (bytes-slice lit)])
    (and (= n ln)
         (let-view ([sa (sub-slice s 0 n)] [sb (sub-slice ls 0 n)])
           (= (slice-cmp-nocase sa sb n) 0)))))

(define-fn (bm-set-col-lit! [cols : (Mut SqlResultColumns)] [idx : u64]
                            [lbl : (Ref (Slice u8 ll))] [ll : u64]
                            [cname : Bytes] [aff : u8]) -> Unit
  (with-view #:mut ([cs cols -> values])
    (let-view #:mut ([(ds dn) (boxed-slice-mut-view cs)])
      (let-view ([(ns nn) (bytes-slice cname)])
        (ignore (sql-column-set! ds dn idx lbl ll (> ll 0) ns nn #t aff COLL_BINARY #f #f))))))

(define-fn (bm-set-hidden-rowid! [cols : (Mut SqlResultColumns)] [idx : u64]
                                 [lbl : (Ref (Slice u8 ll))] [ll : u64]) -> Unit
  (with-view #:mut ([cs cols -> values])
    (let-view #:mut ([(ds dn) (boxed-slice-mut-view cs)])
      (let ([nil : (Array u8 1) (array-make 0)])
        (let-view ([es (array-slice nil)])
          (let-view ([e0 (sub-slice es 0 0)])
            (ignore (sql-column-set! ds dn idx lbl ll (> ll 0) e0 0 #f AFF_INTEGER COLL_BINARY #f #t))))))))

(define-fn (bm-setup-merge-summary-cols! [cols : (Mut SqlResultColumns)]) -> Unit
  (sql-columns-init! cols 7)
  (let ([lbl (bytes-lit "merge_branch")])
    (let-view ([(ls ll) (bytes-slice lbl)])
      (bm-set-col-lit! cols 0 ls ll (bytes-lit "status") AFF_TEXT)
      (bm-set-col-lit! cols 1 ls ll (bytes-lit "fast_forward") AFF_INTEGER)
      (bm-set-col-lit! cols 2 ls ll (bytes-lit "inserts") AFF_INTEGER)
      (bm-set-col-lit! cols 3 ls ll (bytes-lit "updates") AFF_INTEGER)
      (bm-set-col-lit! cols 4 ls ll (bytes-lit "deletes") AFF_INTEGER)
      (bm-set-col-lit! cols 5 ls ll (bytes-lit "ddl_ops") AFF_INTEGER)
      (bm-set-col-lit! cols 6 ls ll (bytes-lit "conflicts") AFF_INTEGER))))

;; Materialize any branching TVF (`db_branches`, `db_snapshots`, `branch_diff`,
;; `branch_merge_preview`) into `cols` + `rows`.
;; Returns 0 on OK, or a SQLite error code with `err` populated.
(define-fn (br-materialize-tvf! [eng : (Ref DbEngine)]
                                [name : (Ref (Slice u8 nlen))] [nlen : u64]
                                [lbl : (Ref (Slice u8 llen))] [llen : u64]
                                [n-args : u64] [add-hidden-rowid : bool]
                                [cols : (Mut SqlResultColumns)] [rows : (Mut SqlResultRows)]
                                [err : (Mut (Slice u8 ecap))] [ecap : u64]) -> i32
  #:effects (BrEvalArgText)
  (let ([extra : u64 (if add-hidden-rowid 1 0)])
    (cond
      [(bm-slice-ci-eq-lit? name nlen (bytes-lit "db_branches"))
       (when (!= n-args 0)
         (let ([m (bytes-lit "db_branches() takes 0 arguments")]) (bm-write-err! err ecap m))
         (return BM_SQLITE_ERROR))
       (sql-columns-init! cols (+ 7 extra))
       (bm-set-col-lit! cols 0 lbl llen (bytes-lit "name") AFF_TEXT)
       (bm-set-col-lit! cols 1 lbl llen (bytes-lit "parent") AFF_TEXT)
       (bm-set-col-lit! cols 2 lbl llen (bytes-lit "parent_kind") AFF_TEXT)
       (bm-set-col-lit! cols 3 lbl llen (bytes-lit "fork_txid") AFF_INTEGER)
       (bm-set-col-lit! cols 4 lbl llen (bytes-lit "created_at_ms") AFF_INTEGER)
       (bm-set-col-lit! cols 5 lbl llen (bytes-lit "expires_at_ms") AFF_INTEGER)
       (bm-set-col-lit! cols 6 lbl llen (bytes-lit "is_current") AFF_INTEGER)
       (when add-hidden-rowid (bm-set-hidden-rowid! cols 7 lbl llen))
       (br-tvf-emit-branches! eng add-hidden-rowid rows)
       BM_SQLITE_OK]
      [(bm-slice-ci-eq-lit? name nlen (bytes-lit "db_snapshots"))
       (when (!= n-args 0)
         (let ([m (bytes-lit "db_snapshots() takes 0 arguments")]) (bm-write-err! err ecap m))
         (return BM_SQLITE_ERROR))
       (sql-columns-init! cols (+ 4 extra))
       (bm-set-col-lit! cols 0 lbl llen (bytes-lit "name") AFF_TEXT)
       (bm-set-col-lit! cols 1 lbl llen (bytes-lit "source_branch") AFF_TEXT)
       (bm-set-col-lit! cols 2 lbl llen (bytes-lit "txid") AFF_INTEGER)
       (bm-set-col-lit! cols 3 lbl llen (bytes-lit "created_at_ms") AFF_INTEGER)
       (when add-hidden-rowid (bm-set-hidden-rowid! cols 4 lbl llen))
       (br-tvf-emit-snapshots! eng add-hidden-rowid rows)
       BM_SQLITE_OK]
      [(bm-slice-ci-eq-lit? name nlen (bytes-lit "branch_diff"))
       (when (!= n-args 2)
         (let ([m (bytes-lit "branch_diff() requires 2 arguments (ref_a, ref_b)")]) (bm-write-err! err ecap m))
         (return BM_SQLITE_ERROR))
       (var [ba : Bytes (bytes-empty)])
       (var [na? : bool #f])
       (let ([rc0 (perform BrEvalArgText 0 ba na?)])
         (when (!= rc0 BM_SQLITE_OK) (return rc0)))
       (var [bb : Bytes (bytes-empty)])
       (var [nb? : bool #f])
       (let ([rc1 (perform BrEvalArgText 1 bb nb?)])
         (when (!= rc1 BM_SQLITE_OK) (return rc1)))
       (when na? (set! ba (bytes-lit "main")))
       (when nb? (set! bb (bytes-lit "main")))
       (sql-columns-init! cols (+ 5 extra))
       (bm-set-col-lit! cols 0 lbl llen (bytes-lit "kind") AFF_TEXT)
       (bm-set-col-lit! cols 1 lbl llen (bytes-lit "table_name") AFF_TEXT)
       (bm-set-col-lit! cols 2 lbl llen (bytes-lit "rowid") AFF_INTEGER)
       (bm-set-col-lit! cols 3 lbl llen (bytes-lit "old_row") AFF_TEXT)
       (bm-set-col-lit! cols 4 lbl llen (bytes-lit "new_row") AFF_TEXT)
       (when add-hidden-rowid (bm-set-hidden-rowid! cols 5 lbl llen))
       (let ([rc (let-view ([(sa sal) (bytes-slice ba)] [(sb sbl) (bytes-slice bb)])
                   (br-tvf-emit-diff! eng sa sal sb sbl add-hidden-rowid rows))])
         (when (!= rc BM_SQLITE_OK)
           (let ([m (bytes-lit "branch_diff(): reference not found or unreadable")])
             (bm-write-err! err ecap m))
           (return BM_SQLITE_ERROR))
         BM_SQLITE_OK)]
      [(bm-slice-ci-eq-lit? name nlen (bytes-lit "branch_merge_preview"))
       (when (or (< n-args 1) (> n-args 2))
         (let ([m (bytes-lit "branch_merge_preview() requires 1 or 2 arguments (src [, target])")])
           (bm-write-err! err ecap m))
         (return BM_SQLITE_ERROR))
       (var [bs : Bytes (bytes-empty)])
       (var [ns? : bool #f])
       (let ([rc0 (perform BrEvalArgText 0 bs ns?)])
         (when (!= rc0 BM_SQLITE_OK) (return rc0)))
       (var [bt : Bytes (bytes-empty)])
       (var [use-cur : bool #t])
       (when (= n-args 2)
         (var [nt? : bool #f])
         (let ([rc1 (perform BrEvalArgText 1 bt nt?)])
           (when (!= rc1 BM_SQLITE_OK) (return rc1)))
         (when (not nt?) (set! use-cur #f)))
       (sql-columns-init! cols (+ 6 extra))
       (bm-set-col-lit! cols 0 lbl llen (bytes-lit "status") AFF_TEXT)
       (bm-set-col-lit! cols 1 lbl llen (bytes-lit "table_name") AFF_TEXT)
       (bm-set-col-lit! cols 2 lbl llen (bytes-lit "rowid") AFF_INTEGER)
       (bm-set-col-lit! cols 3 lbl llen (bytes-lit "base_row") AFF_TEXT)
       (bm-set-col-lit! cols 4 lbl llen (bytes-lit "ours_row") AFF_TEXT)
       (bm-set-col-lit! cols 5 lbl llen (bytes-lit "theirs_row") AFF_TEXT)
       (when add-hidden-rowid (bm-set-hidden-rowid! cols 6 lbl llen))
       (let ([rc (let-view ([(ss ssl) (bytes-slice bs)] [(ts tsl) (bytes-slice bt)])
                   (br-tvf-emit-merge-preview! eng ss ssl ts tsl use-cur add-hidden-rowid rows))])
         (when (!= rc BM_SQLITE_OK)
           (let ([m (bytes-lit "branch_merge_preview(): branch not found")])
             (bm-write-err! err ecap m))
           (return BM_SQLITE_ERROR))
         BM_SQLITE_OK)]
      [else
       (let ([m (bytes-lit "no such table-valued function: ")])
         (bytes-append-slice! m name nlen)
         (bm-write-err! err ecap m))
       BM_SQLITE_ERROR])))

;; Materialize `SELECT ... FROM t AS OF BRANCH/SNAPSHOT 'ref'` into `cols` + `rows`.
(define-fn (br-materialize-as-of! [eng : (Ref DbEngine)] [ref-kind : i32]
                                  [rname : (Ref (Slice u8 rlen))] [rlen : u64]
                                  [tname : (Ref (Slice u8 tlen))] [tlen : u64]
                                  [alias : (Ref (Slice u8 alen))] [alen : u64]
                                  [add-hidden-rowid : bool]
                                  [cols : (Mut SqlResultColumns)] [rows : (Mut SqlResultRows)]
                                  [err : (Mut (Slice u8 ecap))] [ecap : u64]) -> i32
  (var [rc : i32 BM_SQLITE_OK])
  (let ([plan (br-as-of-open eng ref-kind rname rlen tname tlen rc err ecap)])
    (when (!= rc BM_SQLITE_OK) (return rc))
    (let* ([nc-i (field (field (field plan tm) layout) ncols)]
           [nc : u64 (if (> nc-i 0) (zext u64 nc-i) 0)]
           [want-hr (and add-hidden-rowid (= (field (field (field plan tm) layout) without-rowid) 0))]
           [lbl-b (if (> alen 0)
                      (bytes-from-slice alias alen)
                      (with-view ([tm plan -> tm])
                        (with-view ([nm tm -> name])
                          (let ([cl (bm-cstr-len nm)])
                            (let-view ([(ns nn) (bytes-slice nm)])
                              (let ([tk (min cl nn)])
                                (let-view ([sub (sub-slice ns 0 tk)])
                                  (bytes-from-slice sub tk))))))))])
      (sql-columns-init! cols (+ nc (if want-hr 1 0)))
      (let-view ([(ls ll) (bytes-slice lbl-b)])
        (with-view ([tm plan -> tm])
          (with-view ([tcols tm -> cols])
            (let-view ([(tcs tcn) (vec-slice tcols)])
              (let ([lim (min nc tcn)])
                (with-view #:mut ([cs cols -> values])
                  (let-view #:mut ([(ds dn) (boxed-slice-mut-view cs)])
                    (for-index ([c lim])
                      (let-view ([cm (slice-at tcs c)])
                        (with-view ([cnm cm -> name])
                          (let ([cl (bm-cstr-len cnm)])
                            (let-view ([(csb csl) (bytes-slice cnm)])
                              (let ([tk (min cl csl)])
                                (let-view ([sub (sub-slice csb 0 tk)])
                                  (ignore (sql-column-set! ds dn c ls ll (> ll 0) sub tk (> tk 0)
                                                           (field cm affinity) (field cm collation)
                                                           (field cm is-int-pk) #f)))))))))))))))
        (when want-hr (bm-set-hidden-rowid! cols nc ls ll)))
      (let ([src (br-as-of-scan! plan want-hr rows)])
        (when (!= src BM_SQLITE_OK)
          (let ([m (if (= src BM_SQLITE_CORRUPT)
                       (bytes-lit "corrupt record while scanning ")
                       (bytes-lit "I/O error while scanning "))])
            (bytes-append-slice! m tname tlen)
            (put-lit! m " AS OF ")
            (bytes-append-slice! m rname rlen)
            (bm-write-err! err ecap m))
          (return src))
        BM_SQLITE_OK))))

;; Decode `SqlWriteView` cells into a `(Vec SqlResultCell)` for FTS/VEC row maintenance.
(define-fn (bm-view-to-cells [view : (Ref SqlWriteView)]) -> (Vec SqlResultCell)
  (let ([w (min (field view width) 64)])
    (let ([out (vec-with-cap #:types (SqlResultCell) w)])
      (with-view ([sl view -> slab])
        (let-view ([(sb slen) (bytes-slice sl)])
          (for-index ([i w])
            (let* ([wc (array-ref (field view cells) i)]
                   [bv (field wc value)]
                   [c (bm-bv-cell-to-result bv sb slen)])
              (set-field! c subtype (field wc subtype))
              (vec-push! out c)))))
      out)))

(define-fn (bm-indexes-has-non-btree? [idxs : (Ref SqlIndexes)]) -> bool
  (with-view ([es idxs -> entries])
    (let-view ([(xs n) (vec-slice es)])
      (loop ([i : u64 0]) #:invariant (<= i n)
        (if (>= i n)
            #f
            (let ([nb (let-view ([sh (slice-at xs i)] [im (shared-deref sh)])
                        (!= (field im index-kind) 0))])
              (if nb #t (recur (+! i 1)))))))))

(define-fn (bm-apply-non-btree! [tx : (Mut TxState)] [idxs : (Ref SqlIndexes)]
                                [cells : (Ref (Slice SqlResultCell nc))] [nc : u64]
                                [rid : i64] [is-del? : bool]) -> i32
  (with-view ([es idxs -> entries])
    (let-view ([(xs n) (vec-slice es)])
      (loop ([k : u64 0]) #:invariant (<= k n)
        (if (>= k n)
            BM_SQLITE_OK
            (let ([irc (let-view ([sh (slice-at xs k)] [im (shared-deref sh)])
                         (let ([kind (field im index-kind)])
                           (cond
                             [(= kind 0) 0]
                             [(= kind IDX_KIND_FTS) (sql-fts-row-tx-op! tx im cells nc rid is-del?)]
                             [is-del? (sql-vec-row-tx-delete! tx im rid)]
                             [else (sql-vec-row-tx-insert! tx im cells nc rid)])))])
              (cond
                [(= irc 0) (recur (+! k 1))]
                [(and (not is-del?) (= irc -2)) BM_SQLITE_CONSTRAINT]
                [else (if (field tx read-only) BM_SQLITE_READONLY BM_SQLITE_FULL)])))))))

(define-fn (bm-append-i64! [b : (Mut Bytes)] [x : i64]) -> Unit
  (if (< x 0)
      (begin
        (bytes-push! b 45)
        (if (= x -9223372036854775808)
            (put-lit! b "9223372036854775808")
            (ext-uint! b (zext u64 (- 0 x)) 1)))
      (ext-uint! b (zext u64 x) 1)))

;; Apply a single `BrMergeRowOp` against a resolved table (`tid`, `tm`, `all-idxs`, `tx`, `colls`)
;; with full B-tree / UNIQUE / FTS / WAND / vec_flat / vec_ivf index synchronization.
(define-fn (br-apply-row-with-table! [eng : (Ref DbEngine)]
                                     [op : (Ref BrMergeRowOp)]
                                     [tid : u32] [tm : (Ref SqlTable)]
                                     [all-idxs : (Ref SqlIndexes)]
                                     [tx : (Mut TxState)] [colls : (Ref SqlCollations)]
                                     [out-existed : (Mut bool)]
                                     [err : (Mut (Slice u8 ecap))] [ecap : u64]) -> i32
  #:effects (SqlCollate WriteInterrupted)
  (mut-set! out-existed #f)
  (let* ([rk (field op kind)]
         [rid (field op rowid)]
         [tidxs (sql-table-indexes all-idxs tm)]
         [n-idxs (with-view ([es tidxs -> entries]) (vec-len es))]
         [has-nb (bm-indexes-has-non-btree? tidxs)]
         [without-rid (!= (field (field tm layout) without-rowid) 0)]
         [pk-len (with-view ([pkb op -> pk-buf]) (bytes-len pkb))]
         [is-clu (and without-rid (> pk-len 0))]
         [cid (if is-clu (tx-table-clustered-idx tx tid) -1)]
         [pk (field (field tm layout) int-pk-col)])
    (when (and without-rid (or (= pk-len 0) (< cid 0)))
      (let ([m (bytes-lit "merge missing clustered PK on '")])
        (with-view ([tn op -> table-name]) (bm-bytes-append-cstr! m tn))
        (bytes-push! m 39)
        (bm-write-err! err ecap m))
      (return BM_SQLITE_ERROR))
    (var [wmeta : BvTableMeta (sql-write-table-new tid pk)])
    (unless (sql-bind-fields! wmeta tm)
      (let ([m (bytes-lit "merge failed binding table '")])
        (with-view ([tn op -> table-name]) (bm-bytes-append-cstr! m tn))
        (bytes-push! m 39)
        (bm-write-err! err ecap m))
      (return BM_SQLITE_ERROR))
    (when is-clu (sql-bind-clustered! wmeta cid))
    (var [imeta : BvTableMeta (sql-write-table-new tid pk)])
    (var [indexes : SqlWriteIndexes (sql-indexes-new n-idxs)])
    (when (> n-idxs 0)
      (unless (and (sql-bind-fields! imeta tm)
                   (begin (when is-clu (sql-bind-clustered! imeta cid)) #t)
                   (sql-indexes-bind-schema! indexes tidxs)
                   (< (sql-indexes-collations! indexes tm colls #t) 0)
                   (sql-indexes-table! indexes imeta))
        (let ([m (bytes-lit "merge failed binding table '")])
          (with-view ([tn op -> table-name]) (bm-bytes-append-cstr! m tn))
          (bytes-push! m 39)
          (bm-write-err! err ecap m))
        (return BM_SQLITE_ERROR)))
    (var [reader : SqlWriteReader (sql-write-reader wmeta)])
    (var [view : SqlWriteView (sql-write-view-empty)])
    (let ([frc (if is-clu
                   (with-view ([pkb op -> pk-buf]) (sql-write-fetch-pk! reader tx pkb view))
                   (sql-write-fetch! reader tx rid view))])
      (when (< frc 0)
        (let ([code (if (= frc -11) BM_SQLITE_CORRUPT BM_SQLITE_ERROR)]
              [m (bytes-lit "merge failed reading existing row on '")])
          (with-view ([tn op -> table-name]) (bm-bytes-append-cstr! m tn))
          (bytes-push! m 39)
          (bm-write-err! err ecap m)
          (return code)))
      (let ([existed (= frc 1)])
        (mut-set! out-existed existed)
        ;; 1. Remove old index entries if row already existed
        (when existed
          (when (and (> n-idxs 0)
                     (or (not (sql-indexes-view! indexes view #t #t))
                         (!= (sql-indexes-apply! indexes tx #t) 0)))
            (let ([m (bytes-lit "merge failed updating indexes on '")])
              (with-view ([tn op -> table-name]) (bm-bytes-append-cstr! m tn))
              (bytes-push! m 39)
              (bm-write-err! err ecap m))
            (return BM_SQLITE_ERROR))
          (when has-nb
            (let ([old-cells (bm-view-to-cells view)])
              (let ([drc (let-view ([(cs cn) (vec-slice old-cells)])
                           (bm-apply-non-btree! tx tidxs cs cn rid #t))])
                (when (!= drc BM_SQLITE_OK)
                  (let ([m (bytes-lit "merge failed updating indexes on '")])
                    (with-view ([tn op -> table-name]) (bm-bytes-append-cstr! m tn))
                    (bytes-push! m 39)
                    (bm-write-err! err ecap m))
                  (return drc))))))
        ;; 2. Apply delete or upsert row + insert new index entries
        (when (= rk 7)
          (when existed
            (let ([drc (handle
                         (begin
                           (if is-clu
                               (with-view ([pkb op -> pk-buf])
                                 (tx-idx-delete tx (zext u32 cid) (bytes-clone pkb)))
                               (tx-delete tx tid rid))
                           0)
                         [(Conflict) -1])])
              (when (!= drc 0)
                (let ([m (bytes-lit "merge delete failed on '")])
                  (with-view ([tn op -> table-name]) (bm-bytes-append-cstr! m tn))
                  (bytes-push! m 39)
                  (bm-write-err! err ecap m))
                (return BM_SQLITE_ERROR))))
          (return BM_SQLITE_OK))
        (let ([prc (handle
                     (begin
                       (if is-clu
                           (with-view ([pkb op -> pk-buf] [nb op -> new-buf])
                             (tx-idx-put-val tx (zext u32 cid) (bytes-clone pkb) 0 (bytes-clone nb)))
                           (with-view ([nb op -> new-buf])
                             (tx-put tx tid rid (bytes-clone nb))))
                       0)
                     [(Conflict) -1])])
          (when (!= prc 0)
            (let ([m (bytes-lit "merge row write failed on '")])
              (with-view ([tn op -> table-name]) (bm-bytes-append-cstr! m tn))
              (bytes-push! m 39)
              (bm-write-err! err ecap m))
            (return BM_SQLITE_ERROR)))
        (let ([nfrc (if is-clu
                        (with-view ([pkb op -> pk-buf]) (sql-write-fetch-pk! reader tx pkb view))
                        (sql-write-fetch! reader tx rid view))])
          (when (!= nfrc 1)
            (let ([m (bytes-lit "merge corrupt record on '")])
              (with-view ([tn op -> table-name]) (bm-bytes-append-cstr! m tn))
              (put-lit! m "' rowid ")
              (bm-append-i64! m rid)
              (bm-write-err! err ecap m))
            (return BM_SQLITE_CORRUPT)))
        (when (> n-idxs 0)
          (unless (sql-indexes-view! indexes view #f #t)
            (return BM_SQLITE_CORRUPT))
          (var [from : u64 0])
          (var [uconf : bool #f])
          (var [nerr : i32 BM_SQLITE_OK])
          (var [cpk : Bytes (bytes-empty)])
          (loop ()
            (when (and (< from n-idxs) (not uconf) (= nerr BM_SQLITE_OK))
              (var [crid : i64 0])
              (let ([ci (if is-clu
                            (sql-indexes-next-pk! indexes tx from crid cpk)
                            (sql-indexes-next! indexes tx from crid))])
                (cond
                  [(= ci -1) (void)]
                  [(< ci 0) (set! nerr BM_SQLITE_ERROR)]
                  [else
                   (let ([same-row (if is-clu
                                       (with-view ([pkb op -> pk-buf]) (bytes-eq cpk pkb))
                                       (= crid rid))])
                     (if (not same-row)
                         (set! uconf #t)
                         (begin
                           (set! from (+ (zext u64 ci) 1))
                           (recur))))]))))
          (when (!= nerr BM_SQLITE_OK) (return nerr))
          (when uconf
            (let ([m (bytes-lit "merge UNIQUE constraint conflict on table '")])
              (with-view ([tn op -> table-name]) (bm-bytes-append-cstr! m tn))
              (put-lit! m "' rowid ")
              (bm-append-i64! m rid)
              (bm-write-err! err ecap m))
            (return BM_SQLITE_CONSTRAINT_UNIQUE))
          (when (!= (sql-indexes-apply! indexes tx #f) 0)
            (let ([m (bytes-lit "merge index insert failed on '")])
              (with-view ([tn op -> table-name]) (bm-bytes-append-cstr! m tn))
              (put-lit! m "' rowid ")
              (bm-append-i64! m rid)
              (bm-write-err! err ecap m))
            (return BM_SQLITE_ERROR)))
        (when has-nb
          (let ([new-cells (bm-view-to-cells view)])
            (let ([irc (let-view ([(cs cn) (vec-slice new-cells)])
                         (bm-apply-non-btree! tx tidxs cs cn rid #f))])
              (when (!= irc BM_SQLITE_OK)
                (let ([m (bytes-lit "merge index insert failed on '")])
                  (with-view ([tn op -> table-name]) (bm-bytes-append-cstr! m tn))
                  (put-lit! m "' rowid ")
                  (bm-append-i64! m rid)
                  (bm-write-err! err ecap m))
                (return irc)))))
        (when (and (not is-clu) (>= rid 0))
          (db-engine-sync-rowid! eng (+ (zext u64 rid) 1)))
        BM_SQLITE_OK))))

(define-fn (bm-exec-lit-sql! [lit : Bytes]) -> i32
  #:effects (BrExecSql)
  (let ([b (bytes-clone lit)])
    (bytes-push! b 0)
    (let-view ([(s n) (bytes-slice b)])
      (perform BrExecSql s n))))

(define-fn (br-exec-merge! [eng : (Ref DbEngine)]
                           [has-tx : bool]
                           [src : (Ref (Slice u8 slen))] [slen : u64]
                           [tgt-in : (Ref (Slice u8 tlen))] [tlen : u64]
                           [conflict : i32]
                           [cols : (Mut SqlResultColumns)] [rows : (Mut SqlResultRows)]
                           [err : (Mut (Slice u8 ecap))] [ecap : u64]) -> i32
  #:effects (BrExecSql BrCommitLock BrReloadCatalog BrGetDbErrmsg BrApplyRowOp)
  (when has-tx
    (let ([m (bytes-lit "cannot MERGE BRANCH inside an active transaction")])
      (bm-write-err! err ecap m))
    (return BM_SQLITE_ERROR))
  (let* ([cur (db-engine-branch-current eng)]
         [src-b (bytes-from-slice src slen)]
         [tgt-b (if (> tlen 0) (bytes-from-slice tgt-in tlen) (bytes-clone cur))])
    (when (not (bm-bytes-ci-eq? tgt-b cur))
      (let ([m (bytes-lit "MERGE BRANCH target '")])
        (bytes-append! m tgt-b)
        (put-lit! m "' is not the active branch ('")
        (bytes-append! m cur)
        (put-lit! m "'); run USE BRANCH ")
        (bytes-append! m tgt-b)
        (put-lit! m " first")
        (bm-write-err! err ecap m))
      (return BM_SQLITE_ERROR))
    (when (bm-bytes-ci-eq? src-b tgt-b)
      (let ([m (bytes-lit "cannot merge branch '")])
        (bytes-append! m src-b)
        (put-lit! m "' into itself")
        (bm-write-err! err ecap m))
      (return BM_SQLITE_ERROR))
    (var [prc-b : i32 0])
    (let ([plan (let-view ([(ts tl) (bytes-slice tgt-b)])
                  (br-merge-plan-build! eng src slen ts tl conflict prc-b err ecap))])
      (when (< prc-b 0)
        (return (bm-write-br-err! prc-b (bytes-lit "MERGE BRANCH") err ecap)))
      (when (> prc-b 0)
        (return prc-b))
      (let ([pkind (field plan plan-kind)])
        ;; Up-to-date
        (when (= pkind 0)
          (bm-setup-merge-summary-cols! cols)
          (let ([st (bytes-lit "up_to_date")])
            (let-view ([(ss sl) (bytes-slice st)])
              (br-emit-merge-summary! rows ss sl 1 0 0 0 0 0)))
          (return BM_SQLITE_OK))
        ;; Fast-forward
        (when (= pkind 1)
          (perform BrCommitLock #t)
          (let ([prc (db-engine-branch-promote! eng src-b tgt-b #t)])
            (when (= prc 0)
              (ignore (db-engine-branch-update-base! eng src-b tgt-b))
              (perform BrReloadCatalog))
            (perform BrCommitLock #f)
            (when (!= prc 0)
              (return (bm-write-br-err! prc (bytes-lit "MERGE BRANCH") err ecap))))
          (bm-setup-merge-summary-cols! cols)
          (let ([st (bytes-lit "fast_forward")])
            (let-view ([(ss sl) (bytes-slice st)])
              (br-emit-merge-summary! rows ss sl 1
                                      (field plan ff-ins) (field plan ff-upd)
                                      (field plan ff-del) (field plan ff-ddl) 0)))
          (return BM_SQLITE_OK))
        ;; True 3-way merge inside one atomic transaction
        (let ([brc (bm-exec-lit-sql! (bytes-lit "BEGIN IMMEDIATE"))])
          (when (!= brc BM_SQLITE_OK)
            (var [eb : Bytes (bytes-empty)])
            (perform BrGetDbErrmsg eb)
            (bm-write-err! err ecap eb)
            (return brc)))
        (var [n-ins : i64 0])
        (var [n-upd : i64 0])
        (var [n-del : i64 0])
        (var [n-ddl : i64 0])
        (var [apply-rc : i32 BM_SQLITE_OK])
        (var [has-custom-err : bool #f])
        ;; Pre-DDL
        (with-view ([pres plan -> pre-ddl])
          (let-view ([(ps pn) (vec-slice pres)])
            (loop ([i : u64 0]) #:invariant (<= i pn)
              (when (and (< i pn) (= apply-rc BM_SQLITE_OK))
                (let ([rc (let-view ([sq (slice-at ps i)])
                            (let-view ([(ss sn) (bytes-slice sq)])
                              (if (> sn 0) (perform BrExecSql ss sn) BM_SQLITE_OK)))])
                  (set! apply-rc rc)
                  (when (= rc BM_SQLITE_OK) (set! n-ddl (+ n-ddl 1))))
                (recur (+! i 1))))))
        ;; Row mutations
        (when (= apply-rc BM_SQLITE_OK)
          (with-view ([rops plan -> row-ops])
            (let-view ([(rs rn) (vec-slice rops)])
              (loop ([i : u64 0]) #:invariant (<= i rn)
                (when (and (< i rn) (= apply-rc BM_SQLITE_OK))
                  (var [existed : bool #f])
                  (let ([rc (let-view ([op (slice-at rs i)])
                              (perform BrApplyRowOp op existed err ecap))]
                        [rk (let-view ([op (slice-at rs i)]) (field op kind))])
                    (cond
                      [(= rc -99)
                       (unless (= rk 7)
                         (let ([m (bytes-lit "merge target missing table '")])
                           (let-view ([op (slice-at rs i)])
                             (with-view ([tn op -> table-name]) (bm-bytes-append-cstr! m tn)))
                           (bytes-push! m 39)
                           (bm-write-err! err ecap m))
                         (set! apply-rc BM_SQLITE_ERROR)
                         (set! has-custom-err #t))]
                      [(!= rc BM_SQLITE_OK)
                       (set! apply-rc rc)
                       (set! has-custom-err #t)]
                      [else
                       (cond
                         [(= rk 7) (set! n-del (+ n-del 1))]
                         [(or (= rk 8) existed) (set! n-upd (+ n-upd 1))]
                         [else (set! n-ins (+ n-ins 1))])]))
                  (recur (+! i 1)))))))
        ;; Post-DDL
        (when (= apply-rc BM_SQLITE_OK)
          (with-view ([posts plan -> post-ddl])
            (let-view ([(ps pn) (vec-slice posts)])
              (loop ([i : u64 0]) #:invariant (<= i pn)
                (when (and (< i pn) (= apply-rc BM_SQLITE_OK))
                  (let ([rc (let-view ([sq (slice-at ps i)])
                              (let-view ([(ss sn) (bytes-slice sq)])
                                (if (> sn 0) (perform BrExecSql ss sn) BM_SQLITE_OK)))])
                    (set! apply-rc rc)
                    (when (= rc BM_SQLITE_OK) (set! n-ddl (+ n-ddl 1))))
                  (recur (+! i 1)))))))
        ;; Atomic commit or rollback
        (when (!= apply-rc BM_SQLITE_OK)
          (when (not has-custom-err)
            (var [eb : Bytes (bytes-empty)])
            (perform BrGetDbErrmsg eb)
            (if (> (bytes-len eb) 0)
                (bm-write-err! err ecap eb)
                (let ([fb (bytes-lit "merge failed")]) (bm-write-err! err ecap fb))))
          (ignore (bm-exec-lit-sql! (bytes-lit "ROLLBACK")))
          (return apply-rc))
        (let ([crc (bm-exec-lit-sql! (bytes-lit "COMMIT"))])
          (when (!= crc BM_SQLITE_OK)
            (var [eb : Bytes (bytes-empty)])
            (perform BrGetDbErrmsg eb)
            (bm-write-err! err ecap eb)
            (ignore (bm-exec-lit-sql! (bytes-lit "ROLLBACK")))
            (return crc)))
        (ignore (db-engine-branch-update-base! eng src-b src-b))
        (bm-setup-merge-summary-cols! cols)
        (let ([st (bytes-lit "merged")])
          (let-view ([(ss sl) (bytes-slice st)])
            (br-emit-merge-summary! rows ss sl 0 n-ins n-upd n-del n-ddl (field plan conflicts))))
        BM_SQLITE_OK))))

;; Top-level SQL branching statement dispatcher (`CREATE/DROP BRANCH`,
;; `CREATE/DROP SNAPSHOT`, `USE/RESET/PROMOTE/MERGE BRANCH`).
(define-fn (br-exec-stmt! [eng : (Ref DbEngine)]
                          [is-ro : bool] [has-tx : bool]
                          [kind : i32]
                          [tname : (Ref (Slice u8 tn))] [tn : u64]
                          [rname : (Ref (Slice u8 rn))] [rn : u64]
                          [if-not-exists : bool] [if-exists : bool]
                          [src-is-snap : bool] [force? : bool]
                          [expires-sec : i64] [conflict : i32]
                          [cols : (Mut SqlResultColumns)] [rows : (Mut SqlResultRows)]
                          [err : (Mut (Slice u8 ecap))] [ecap : u64]) -> i32
  #:effects (BrExecSql BrCommitLock BrReloadCatalog BrWallMs BrGetDbErrmsg BrApplyRowOp)
  (when is-ro
    (let ([m (bytes-lit "cannot modify or switch branches on a read-only database")])
      (bm-write-err! err ecap m))
    (return BM_SQLITE_READONLY))
  (switch kind
    [STMT_CREATE_BRANCH
     (let* ([nm (bytes-from-slice tname tn)]
            [src (bytes-from-slice rname rn)]
            [sk : i32 (if src-is-snap 1 0)]
            [exp-ms : u64 (if (> expires-sec 0)
                              (+ (perform BrWallMs) (* (zext u64 expires-sec) 1000))
                              0)]
            [rc (db-engine-branch-create-ex! eng nm sk src exp-ms)])
       (when (and (= rc -4) if-not-exists) (return BM_SQLITE_OK))
       (bm-write-br-err! rc (bytes-lit "CREATE BRANCH") err ecap))]
    [STMT_DROP_BRANCH
     (let* ([nm (bytes-from-slice tname tn)]
            [rc (db-engine-branch-delete! eng nm)])
       (when (and (= rc -3) if-exists) (return BM_SQLITE_OK))
       (bm-write-br-err! rc (bytes-lit "DROP BRANCH") err ecap))]
    [STMT_CREATE_SNAPSHOT
     (let* ([nm (bytes-from-slice tname tn)]
            [src (bytes-from-slice rname rn)]
            [rc (db-engine-snapshot-create! eng nm src)])
       (when (and (= rc -4) if-not-exists) (return BM_SQLITE_OK))
       (bm-write-br-err! rc (bytes-lit "CREATE SNAPSHOT") err ecap))]
    [STMT_DROP_SNAPSHOT
     (let* ([nm (bytes-from-slice tname tn)]
            [rc (db-engine-snapshot-delete! eng nm)])
       (when (and (= rc -3) if-exists) (return BM_SQLITE_OK))
       (bm-write-br-err! rc (bytes-lit "DROP SNAPSHOT") err ecap))]
    [STMT_USE_BRANCH
     (when has-tx
       (let ([m (bytes-lit "cannot USE BRANCH inside an active transaction")])
         (bm-write-err! err ecap m))
       (return BM_SQLITE_ERROR))
     (let ([nm (bytes-from-slice tname tn)])
       (perform BrCommitLock #t)
       (let ([rc (db-engine-branch-switch! eng nm)])
         (when (= rc 0) (perform BrReloadCatalog))
         (perform BrCommitLock #f)
         (bm-write-br-err! rc (bytes-lit "USE BRANCH") err ecap)))]
    [STMT_RESET_BRANCH
     (when has-tx
       (let ([m (bytes-lit "cannot RESET BRANCH inside an active transaction")])
         (bm-write-err! err ecap m))
       (return BM_SQLITE_ERROR))
     (let* ([tgt (if (> tn 0) (bytes-from-slice tname tn) (db-engine-branch-current eng))]
            [src (bytes-from-slice rname rn)]
            [sk : i32 (if src-is-snap 1 0)])
       (perform BrCommitLock #t)
       (let ([rc (db-engine-branch-reset! eng tgt sk src)])
         (when (= rc 0) (perform BrReloadCatalog))
         (perform BrCommitLock #f)
         (bm-write-br-err! rc (bytes-lit "RESET BRANCH") err ecap)))]
    [STMT_PROMOTE_BRANCH
     (when has-tx
       (let ([m (bytes-lit "cannot PROMOTE BRANCH inside an active transaction")])
         (bm-write-err! err ecap m))
       (return BM_SQLITE_ERROR))
     (let ([src (bytes-from-slice tname tn)]
           [tgt (if (> rn 0) (bytes-from-slice rname rn) (bytes-lit "main"))])
       (perform BrCommitLock #t)
       (let ([rc (db-engine-branch-promote! eng src tgt force?)])
         (when (= rc 0) (perform BrReloadCatalog))
         (perform BrCommitLock #f)
         (bm-write-br-err! rc (bytes-lit "PROMOTE BRANCH") err ecap)))]
    [STMT_MERGE_BRANCH
     (br-exec-merge! eng has-tx tname tn rname rn conflict cols rows err ecap)]
    [else BM_SQLITE_MISUSE]))
