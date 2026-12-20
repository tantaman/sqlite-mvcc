#lang bedrock

;; 0-Unsafe, Z3-Verified Query Plan Explanation, EXPLAIN Opcode Formatter,
;; and Integrity Diagnostic Formatter (`sqlite/sql-explain.rkt`).
;;
;; Migrated from `sqlite/engine/explain.brk` and `sqlite/engine/integrity.brk`.
;; Formats every `EXPLAIN QUERY PLAN` row, `EXPLAIN` VM opcode row, and
;; `PRAGMA integrity_check` diagnostic directly into owned `SqlResultRows`
;; without `snprintf` or raw pointer formatting.

(require (for-syntax racket/base)
         bedrock/std/optional-box
         bedrock/std/cstring
         bedrock/std/vec
         bedrock/std/bytes-sugar
         "../common/bytes.rkt"
         "../common/decimal.rkt"
         "../storage/mvcc.rkt"
         "../common/sql-text.rkt"
         "../sql-core/sql-tree.rkt"
         "../common/sql-cell.rkt"
         "../sql-core/sql-results.rkt"
         "../sql-core/sql-result-columns.rkt"
         (only-in "sql-pragma.rkt" sql-pragma-parse-integrity-arg)
         "../sql-core/sql-table.rkt"
         "../sql-core/sql-index.rkt"
         "../sql-core/sql-collation.rkt"
         "../sql-rows/sql-bind.rkt"
         "../sql-core/sql-plan-expr.rkt"
         "../sql-plan/sql-plan-base.rkt"
         "../sql-plan/sql-plan-or.rkt"
         "../sql-plan/sql-plan-ordered.rkt"
         "../sql-plan/sql-plan-graph.rkt"
         "../sql-core/sql-aggregate.rkt"
         "../sql-core/sql-aggregate-scan.rkt"
         "sql-agg-exec.rkt"
         "../sql-search/sql-search-sql.rkt"
         "sql-scan-exec.rkt"
         "sql-integrity.rkt"
         "sql-integrity-packed.rkt"
         "../sql-rows/sql-write-scan.rkt"
         "../sql-rows/sql-write-rows.rkt"
         (only-in "../runtime/volcano-expr.rkt" BvTableMeta)
         (only-in "../sql-rows/sql-write-bulk.rkt" WriteInterrupted)
         (only-in "../runtime/sql-rows.rkt" SqlCollate)
         (only-in "../storage/storage-io.rkt" sqlite_io_take_page_err)
         (only-in "../sql-core/sql-join.rkt"
                  PK_LOOKUP INDEX_LOOKUP HASH_JOIN)
         (only-in "../sql-core/sql-range.rkt"
                  SCAN_MODE_EMPTY SCAN_MODE_PK_POINT SCAN_MODE_PK_RANGE
                  SCAN_MODE_SEC_IDX SCAN_MODE_IN_LIST SCAN_MODE_OR_UNION)
         (only-in "../grammar/sql-parser-ast.rkt"
                  append-lit!
                  EXPR_COL EXPR_FUNC EXPR_WINDOW EXPR_SUBQ EXPR_EXISTS EXPR_IN_SUBQ
                  JOIN_LEFT IDX_KIND_VEC_IVF COLL_BINARY
                  STMT_SELECT STMT_INSERT STMT_UPDATE STMT_DELETE))

(provide sql-explain-base-scan!
         sql-explain-ordered-scan!
         sql-explain-join-step!
         sql-explain-fts-vec!
         sql-explain-emit-note!
         sql-explain-qp-tail!
         sql-explain-extrema!
         sql-explain-select-from!
         sql-explain-select-tail!
         sql-explain-dml-ops!
         sql-integrity-emit-issues!
         SqlIcErrors
         IcCheckRow
         IcSetDbError IcResolveTable IcCheckOneDb
         sql-integrity-check-table!
         sql-integrity-exec!
         QpSearchMatch QpPreHoist QpOpenBaseScan
         QpDetectSearchAt QpProbeSearchRel
         QpTryMinmaxOrBestEst QpTryOrderedExplain QpRunDpJoin
         QpDescribeSingle
         sql-explain-vm-stmt!
         sql-explain-single-table!
         sql-explain-qp-stmt!)

;; ============================================================================
;; Local Formatting & Row Builders (0 unsafe)
;; ============================================================================

(define-fn (int-cell [x : i64]) -> SqlResultCell #:inline always
  (SqlResultCell 1 #f 0 #f (ValNum #:i x) (vec-into-boxed-slice (vec-new #:types (u8)))))

(define-fn (bytes-cstr-len [b : (Ref Bytes)]) -> u64
  (let-view ([(s n) (bytes-slice b)])
    (loop ([i : u64 0]) #:invariant (<= i n)
      (if (and (< i n) (!= (slice-ref s i) 0))
          (recur (+! i 1))
          i))))

(define-fn (append-schema-name! [out : (Mut Bytes)] [b : (Ref Bytes)]) -> Unit
  (let ([clen (bytes-cstr-len b)])
    (let-view ([(s n) (bytes-slice b)])
      (let ([take (min clen n)])
        (when (> take 0)
          (let-view ([sub (sub-slice s 0 take)])
            (bytes-append-slice! out sub take)))))))

(define-fn (append-i64! [out : (Mut Bytes)] [v : i64]) -> Unit
  (let ([tmp : (Array u8 32) (array-repeat (trunc u8 0) 32)])
    (let ([n (let-view #:mut ([ms (array-slice tmp)])
               (decimal-format-int! v ms 32))])
      (let ([take (min n 32)])
        (when (> take 0)
          (let-view ([rs (array-slice tmp)])
            (let-view ([sub (sub-slice rs 0 take)])
              (bytes-append-slice! out sub take))))))))

(define-fn (append-u64! [out : (Mut Bytes)] [v : u64]) -> Unit
  (let ([tmp : (Array u8 32) (array-repeat (trunc u8 0) 32)])
    (let ([n (let-view #:mut ([ms (array-slice tmp)])
               (decimal-uint! ms 32 v))])
      (let ([take (min n 32)])
        (when (> take 0)
          (let-view ([rs (array-slice tmp)])
            (let-view ([sub (sub-slice rs 0 take)])
              (bytes-append-slice! out sub take))))))))

(define-fn (is-finite-f64? [d : f64]) -> bool #:inline always
  (!= (bitand (f64->bits d) #x7ff0000000000000) #x7ff0000000000000))

(define-fn (append-f64-f0! [out : (Mut Bytes)] [d : f64]) -> Unit
  (cond
    [(not (is-finite-f64? d)) (append-lit! out "0")]
    [(f= d 0.0) (append-lit! out "0")]
    [(f< d 0.0)
     (bytes-push! out 45)
     (append-f64-f0! out (f- 0.0 d))]
    [else
     (let ([tmp : (Array u8 64) (array-repeat (trunc u8 0) 64)])
       (let ([n (let-view #:mut ([ms (array-slice tmp)])
                  (decimal-fmt-double ms 64 102 0 0 d))])
         (if (and (> n 0) (<= (zext u64 n) 64))
             (let ([take (zext u64 n)])
               (let-view ([rs (array-slice tmp)])
                 (let-view ([sub (sub-slice rs 0 take)])
                   (bytes-append-slice! out sub take))))
             (append-i64! out (decimal-f64-to-i64 d)))))]))

(define-fn (append-index-name! [out : (Mut Bytes)] [indexes : (Ref SqlIndexes)] [slot : i32]) -> bool
  (when (< slot 0) (return #f))
  (let ([found : bool
         (sql-index-at indexes slot
           (lambda (im)
             (with-view ([nm im -> name])
               (append-schema-name! out nm))
             #t)
           #f)])
    found))

(define-fn (index-is-clustered-pk? [indexes : (Ref SqlIndexes)] [slot : i32]) -> bool
  (and (>= slot 0)
       (sql-index-at indexes slot (lambda (im) (field im is-clustered-pk)) #f)))

(define-fn (text-cell-bytes [b : (Ref Bytes)]) -> SqlResultCell
  (let-view ([(s n) (bytes-slice b)])
    (sql-result-copy 3 0 s n)))

(define-syntax (text-cell-lit stx)
  (syntax-case stx ()
    [(_ str)
     (let* ([bs (bytes->list (string->bytes/utf-8 (syntax-e #'str)))]
            [len (length bs)])
       (if (= len 0)
           #'(let ([nil : (Array u8 1) (array-make 0)])
               (let-view ([es (array-slice nil)])
                 (let-view ([e0 (sub-slice es 0 0)])
                   (sql-result-copy 3 0 e0 0))))
           #`(let ([arr : (Array u8 #,(datum->syntax stx len)) (array-make #,@(map (lambda (b) (datum->syntax stx b)) bs))])
               (let-view ([ns (array-slice arr)])
                 (sql-result-copy 3 0 ns #,(datum->syntax stx len))))))]))

(define-fn (push-qp-row! [rows : (Mut SqlResultRows)] [id : i32] [parent : i32]
                         [detail : (Ref Bytes)]) -> Unit
  (let ([cells (vec-with-cap #:types (SqlResultCell) 4)])
    (vec-push! cells (int-cell (sext i64 id)))
    (vec-push! cells (int-cell (sext i64 parent)))
    (vec-push! cells (int-cell 0))
    (vec-push! cells (text-cell-bytes detail))
    (var [row : SqlResultRow (SqlResultRow (vec-into-boxed-slice cells) (sext i64 id) #f)])
    (sql-results-push! rows row)))

(define-fn (next-id! [id : (Mut i32)]) -> i32 #:inline always
  (let ([cur (deref id)])
    (mut-set! id (+ cur 1))
    cur))

;; ============================================================================
;; 1. Base Scan Explanation (`explain-base-scan`)
;; ============================================================================

(define-fn (sql-explain-base-scan! [rows : (Mut SqlResultRows)] [id : (Mut i32)] [parent : i32]
                                   [tm : (Ref SqlTable)] [indexes : (Ref SqlIndexes)]
                                   [scan : (Ref SqlBasePlan)]) -> bool
  (let ([mode (field scan mode)]
        [pk   (field scan pk)]
        [idx  (field scan idx)]
        [buf  (bytes-with-cap 128)])
    (when (= mode SCAN_MODE_COUNT)
      (let ([cnt (field scan count)])
        (when (field cnt full)
          (bytes-clear! buf)
          (append-lit! buf "SCAN ")
          (with-view ([tn tm -> name]) (append-schema-name! buf tn))
          (append-lit! buf " COVERING COUNT (O(1), est_rows=")
          (append-i64! buf (field pk table-rows))
          (bytes-push! buf 41)
          (push-qp-row! rows (next-id! id) parent buf))
        (when (field cnt primary)
          (bytes-clear! buf)
          (append-lit! buf "SEARCH ")
          (with-view ([tn tm -> name]) (append-schema-name! buf tn))
          (append-lit! buf " USING INTEGER PRIMARY KEY COVERING COUNT (O(log N), est_rows=")
          (append-i64! buf (field pk est-rows))
          (bytes-push! buf 47)
          (append-i64! buf (field pk table-rows))
          (bytes-push! buf 41)
          (push-qp-row! rows (next-id! id) parent buf))
        (when (field cnt secondary)
          (bytes-clear! buf)
          (append-lit! buf "SEARCH ")
          (with-view ([tn tm -> name]) (append-schema-name! buf tn))
          (if (index-is-clustered-pk? indexes (field idx slot))
              (append-lit! buf " USING PRIMARY KEY COVERING COUNT (O(log N), est_rows=")
              (begin
                (append-lit! buf " USING INDEX ")
                (ignore (append-index-name! buf indexes (field idx slot)))
                (append-lit! buf " COVERING COUNT (O(log N), est_rows=")))
          (append-i64! buf (field (field idx cost) rows))
          (bytes-push! buf 47)
          (append-i64! buf (field pk table-rows))
          (bytes-push! buf 41)
          (push-qp-row! rows (next-id! id) parent buf))
        (return (or (field cnt full) (field cnt primary) (field cnt secondary)))))
    (let ([idx-slot (field idx slot)]
          [has-idx  (and (>= (field idx slot) 0)
                         (sql-index-at indexes (field idx slot) (lambda (_im) #t) #f))])
      (cond
        [(= mode SCAN_MODE_PK_POINT)
         (append-lit! buf "SEARCH ")
         (with-view ([tn tm -> name]) (append-schema-name! buf tn))
         (append-lit! buf " USING INTEGER PRIMARY KEY (rowid=?) (est_rows=")
         (append-i64! buf (field pk est-rows))
         (bytes-push! buf 47)
         (append-i64! buf (field pk table-rows))
         (bytes-push! buf 41)
         (push-qp-row! rows (next-id! id) parent buf)]
        [(= mode SCAN_MODE_IN_LIST)
         (with-view ([inp scan -> inp])
           (let ([cost (field inp cost)])
             (if (field cost pk)
                 (begin
                   (append-lit! buf "SEARCH ")
                   (with-view ([tn tm -> name]) (append-schema-name! buf tn))
                   (append-lit! buf " USING INTEGER PRIMARY KEY (IN-LIST, n="))
                 (if (index-is-clustered-pk? indexes (field inp slot))
                     (begin
                       (append-lit! buf "SEARCH ")
                       (with-view ([tn tm -> name]) (append-schema-name! buf tn))
                       (append-lit! buf " USING PRIMARY KEY (IN-LIST, n="))
                     (begin
                       (append-lit! buf "SEARCH ")
                       (with-view ([tn tm -> name]) (append-schema-name! buf tn))
                       (append-lit! buf " USING INDEX ")
                       (ignore (append-index-name! buf indexes (field inp slot)))
                       (append-lit! buf " (IN-LIST, n="))))
             (append-i64! buf (sext i64 (field cost keys)))
             (append-lit! buf ", est_rows=")
             (append-i64! buf (field cost rows))
             (bytes-push! buf 47)
             (append-i64! buf (field inp table-rows))
             (bytes-push! buf 41)
             (push-qp-row! rows (next-id! id) parent buf)))]
        [(= mode SCAN_MODE_OR_UNION)
         (with-view ([orp scan -> orp])
           (let ([or-id (next-id! id)])
             (append-lit! buf "MULTI-INDEX OR ON ")
             (with-view ([tn tm -> name]) (append-schema-name! buf tn))
             (append-lit! buf " (")
             (append-i64! buf (sext i64 (field orp n-branches)))
             (append-lit! buf " branches, est_rows=")
             (append-i64! buf (field orp total-est))
             (bytes-push! buf 47)
             (append-i64! buf (field orp table-rows))
             (bytes-push! buf 41)
             (push-qp-row! rows or-id parent buf)
             (var [path : SqlOrInfo (SqlOrInfo 0 0 -1 0)])
             (loop ([i : u64 0])
               (when (sql-or-info! orp i path)
                 (let ([rid (next-id! id)]
                       [pm  (field path mode)]
                       [psl (field path slot)])
                   (bytes-clear! buf)
                   (cond
                     [(= pm SCAN_MODE_PK_POINT)
                      (append-lit! buf "SEARCH ")
                      (with-view ([tn tm -> name]) (append-schema-name! buf tn))
                      (append-lit! buf " USING INTEGER PRIMARY KEY (rowid=?) (est_rows=")
                      (append-i64! buf (field path rows))
                      (bytes-push! buf 41)
                      (push-qp-row! rows rid or-id buf)]
                     [(= pm SCAN_MODE_PK_RANGE)
                      (append-lit! buf "SEARCH ")
                      (with-view ([tn tm -> name]) (append-schema-name! buf tn))
                      (append-lit! buf " USING INTEGER PRIMARY KEY (range, est_rows=")
                      (append-i64! buf (field path rows))
                      (bytes-push! buf 41)
                      (push-qp-row! rows rid or-id buf)]
                     [(= pm SCAN_MODE_SEC_IDX)
                      (append-lit! buf "SEARCH ")
                      (with-view ([tn tm -> name]) (append-schema-name! buf tn))
                      (if (index-is-clustered-pk? indexes psl)
                          (append-lit! buf " USING PRIMARY KEY (est_rows=")
                          (begin
                            (append-lit! buf " USING INDEX ")
                            (ignore (append-index-name! buf indexes psl))
                            (append-lit! buf " (est_rows=")))
                      (append-i64! buf (field path rows))
                      (bytes-push! buf 41)
                      (push-qp-row! rows rid or-id buf)]
                     [(= pm SCAN_MODE_IN_LIST)
                      (let ([has-im (and (>= psl 0)
                                         (sql-index-at indexes psl (lambda (_im) #t) #f))])
                        (append-lit! buf "SEARCH ")
                        (with-view ([tn tm -> name]) (append-schema-name! buf tn))
                        (cond
                          [(index-is-clustered-pk? indexes psl)
                           (append-lit! buf " USING PRIMARY KEY (IN-LIST, n=")]
                          [has-im
                           (append-lit! buf " USING INDEX ")
                           (ignore (append-index-name! buf indexes psl))
                           (append-lit! buf " (IN-LIST, n=")]
                          [else
                           (append-lit! buf " USING INTEGER PRIMARY KEY (IN-LIST, n=")])
                        (append-i64! buf (sext i64 (field path keys)))
                        (bytes-push! buf 41)
                        (push-qp-row! rows rid or-id buf))]
                     [else (void)])
                   (recur (+ i 1)))))))]
        [(and (= mode SCAN_MODE_SEC_IDX) has-idx)
         (append-lit! buf "SEARCH ")
         (with-view ([tn tm -> name]) (append-schema-name! buf tn))
         (if (index-is-clustered-pk? indexes idx-slot)
             (append-lit! buf " USING PRIMARY KEY (est_rows=")
             (begin
               (append-lit! buf " USING INDEX ")
               (ignore (append-index-name! buf indexes idx-slot))
               (if (field (field idx cost) covering)
                   (append-lit! buf " (COVERING, est_rows=")
                   (append-lit! buf " (est_rows="))))
         (append-i64! buf (field (field idx cost) rows))
         (bytes-push! buf 47)
         (append-i64! buf (field pk table-rows))
         (bytes-push! buf 41)
         (push-qp-row! rows (next-id! id) parent buf)]
        [(= mode SCAN_MODE_PK_RANGE)
         (append-lit! buf "SEARCH ")
         (with-view ([tn tm -> name]) (append-schema-name! buf tn))
         (append-lit! buf " USING INTEGER PRIMARY KEY (rowid>? AND rowid<?) (est_rows=")
         (append-i64! buf (field pk est-rows))
         (bytes-push! buf 47)
         (append-i64! buf (field pk table-rows))
         (bytes-push! buf 41)
         (push-qp-row! rows (next-id! id) parent buf)]
        [(= mode SCAN_MODE_EMPTY)
         (with-view ([inp scan -> inp])
           (let* ([has-probes (with-view ([pr inp -> probes]) (not (box-empty? pr)))]
                  [p-slot     (field inp slot)]
                  [has-p-im   (and has-probes (not (field (field inp cost) pk))
                                   (>= p-slot 0)
                                   (sql-index-at indexes p-slot (lambda (_im) #t) #f))])
             (cond
               [has-idx
                (append-lit! buf "SEARCH ")
                (with-view ([tn tm -> name]) (append-schema-name! buf tn))
                (if (index-is-clustered-pk? indexes idx-slot)
                    (append-lit! buf " USING PRIMARY KEY (est_rows=0/")
                    (begin
                      (append-lit! buf " USING INDEX ")
                      (ignore (append-index-name! buf indexes idx-slot))
                      (append-lit! buf " (est_rows=0/")))
                (append-i64! buf (field pk table-rows))
                (bytes-push! buf 41)]
               [has-p-im
                (append-lit! buf "SEARCH ")
                (with-view ([tn tm -> name]) (append-schema-name! buf tn))
                (if (index-is-clustered-pk? indexes p-slot)
                    (append-lit! buf " USING PRIMARY KEY (IN-LIST, est_rows=0/")
                    (begin
                      (append-lit! buf " USING INDEX ")
                      (ignore (append-index-name! buf indexes p-slot))
                      (append-lit! buf " (IN-LIST, est_rows=0/")))
                (append-i64! buf (field inp table-rows))
                (bytes-push! buf 41)]
               [else
                (append-lit! buf "SEARCH ")
                (with-view ([tn tm -> name]) (append-schema-name! buf tn))
                (append-lit! buf " (EMPTY, est_rows=0/")
                (append-i64! buf (field pk table-rows))
                (bytes-push! buf 41)])
             (push-qp-row! rows (next-id! id) parent buf)))]
        [else
         (append-lit! buf "SCAN ")
         (with-view ([tn tm -> name]) (append-schema-name! buf tn))
         (append-lit! buf " (est_rows=")
         (append-i64! buf (field pk table-rows))
         (bytes-push! buf 41)
         (push-qp-row! rows (next-id! id) parent buf)])
      #f)))

;; ============================================================================
;; 2. Ordered Scan Explanation (`explain-ordered-scan`)
;; ============================================================================

(define-fn (sql-explain-ordered-scan! [rows : (Mut SqlResultRows)] [id : i32]
                                      [tm : (Ref SqlTable)] [indexes : (Ref SqlIndexes)]
                                      [path : (Ref SqlOrderedPlan)] [jump : bool]) -> Unit
  (let* ([slot (field path slot)]
         [has-im (and (>= slot 0) (sql-index-at indexes slot (lambda (_im) #t) #f))]
         [is-cpk (and has-im (index-is-clustered-pk? indexes slot))]
         [without (!= (with-view ([l tm -> layout]) (field l without-rowid)) 0)]
         [rev (field path reverse)]
         [cov (field path covering)]
         [buf (bytes-with-cap 128)])
    (if (and (not has-im) without)
        (append-lit! buf "SCAN ")
        (append-lit! buf "SEARCH "))
    (with-view ([tn tm -> name]) (append-schema-name! buf tn))
    (cond
      [is-cpk
       (append-lit! buf " USING PRIMARY KEY")
       (if jump
           (begin
             (append-lit! buf " OFFSET JUMP (O(log N)")
             (when rev (append-lit! buf ", DESC"))
             (append-lit! buf ", est_rows="))
           (begin
             (append-lit! buf " (")
             (when rev (append-lit! buf "DESC, "))
             (append-lit! buf "est_rows=")))]
      [has-im
       (append-lit! buf " USING INDEX ")
       (ignore (append-index-name! buf indexes slot))
       (if jump
           (begin
             (append-lit! buf " OFFSET JUMP (O(log N)")
             (when rev (append-lit! buf ", DESC"))
             (when cov (append-lit! buf ", COVERING"))
             (append-lit! buf ", est_rows="))
           (begin
             (append-lit! buf " (")
             (when rev (append-lit! buf "DESC, "))
             (when cov (append-lit! buf "COVERING, "))
             (append-lit! buf "est_rows=")))]
      [without
       (if jump
           (begin
             (append-lit! buf " USING PRIMARY KEY OFFSET JUMP (O(log N)")
             (when rev (append-lit! buf ", DESC"))
             (append-lit! buf ", est_rows="))
           (begin
             (append-lit! buf " (")
             (when rev (append-lit! buf "DESC, "))
             (append-lit! buf "est_rows=")))]
      [else
       (append-lit! buf " USING INTEGER PRIMARY KEY")
       (if jump
           (begin
             (append-lit! buf " OFFSET JUMP (O(log N)")
             (when rev (append-lit! buf ", DESC"))
             (append-lit! buf ", est_rows="))
           (begin
             (append-lit! buf " (")
             (when rev (append-lit! buf "DESC, "))
             (append-lit! buf "est_rows=")))])
    (append-i64! buf (field path estimate))
    (bytes-push! buf 47)
    (append-i64! buf (field path rows))
    (bytes-push! buf 41)
    (push-qp-row! rows id 0 buf)))

;; ============================================================================
;; 3. Multi-Join DP Step Explanation
;; ============================================================================

(define-fn (sql-explain-join-step! [rows : (Mut SqlResultRows)] [id : (Mut i32)]
                                   [tm : (Ref SqlTable)] [indexes : (Ref SqlIndexes)]
                                   [st : (Ref SqlJoinPlanStep)]) -> Unit
  (let ([method (field st method)]
        [buf (bytes-with-cap 128)])
    (cond
      [(= method PK_LOOKUP)
       (append-lit! buf "SEARCH ")
       (with-view ([tn tm -> name]) (append-schema-name! buf tn))
       (append-lit! buf " USING INTEGER PRIMARY KEY (rowid=?) (INLJ, est_rows=")
       (append-f64-f0! buf (field st est-rows))
       (bytes-push! buf 41)]
      [(= method INDEX_LOOKUP)
       (append-lit! buf "SEARCH ")
       (with-view ([tn tm -> name]) (append-schema-name! buf tn))
       (append-lit! buf " USING INDEX ")
       (ignore (append-index-name! buf indexes (field st index-slot)))
       (append-lit! buf " (")
       (let ([ci (field st inlj-r-ci)])
         (with-view ([cols tm -> cols])
           (let-view ([(cs nc) (vec-slice cols)])
             (if (and (>= ci 0) (< (zext u64 ci) nc))
                 (let-view ([c (slice-at cs (zext u64 ci))])
                   (with-view ([cn c -> name]) (append-schema-name! buf cn)))
                 (bytes-push! buf 63)))))
       (append-lit! buf "=?) (INLJ, est_rows=")
       (append-f64-f0! buf (field st est-rows))
       (bytes-push! buf 41)]
      [(= method HASH_JOIN)
       (append-lit! buf "HASH JOIN ")
       (with-view ([tn tm -> name]) (append-schema-name! buf tn))
       (append-lit! buf " (est_rows=")
       (append-f64-f0! buf (field st est-rows))
       (bytes-push! buf 41)]
      [else
       (append-lit! buf "SCAN ")
       (with-view ([tn tm -> name]) (append-schema-name! buf tn))
       (append-lit! buf " (NESTED LOOP, est_rows=")
       (append-f64-f0! buf (field st est-rows))
       (bytes-push! buf 41)])
    (push-qp-row! rows (next-id! id) 0 buf)))

;; ============================================================================
;; 4. FTS / Vector / Hybrid / MinMax / Skip-Scan Plan Row Formatter
;; ============================================================================

;; mode:
;;   0 = FTS INDEX idx1
;;   1 = FTS WAND INDEX idx1
;;   2 = VECTOR INDEX idx1
;;   3 = VECTOR IVF INDEX idx1
;;   4 = HYBRID INDEX (idx1 OR idx2)
;;   5 = INDEX idx1 (est/tot) + VECTOR PREFILTER idx2
;;   6 = INDEX idx1 (est/tot) + HYBRID PREFILTER (idx2 OR idx3)
;;   7 = INTEGER PRIMARY KEY (est/tot) + VECTOR PREFILTER idx1
;;   8 = INTEGER PRIMARY KEY (est/tot) + HYBRID PREFILTER (idx1 OR idx2)
;;   9 = INTEGER PRIMARY KEY (O(log N) MIN/MAX)
;;  10 = INDEX idx1 (O(log N) MIN/MAX)
;;  11 = COVERING INDEX idx1 (O(log N) MIN/MAX)
;;  12 = COVERING INDEX idx1 (O(D log N) LOOSE SKIP-SCAN, est_ndv=est/tot)
(define-fn (sql-explain-fts-vec! [rows : (Mut SqlResultRows)] [id : (Mut i32)] [parent : i32]
                                 [tm : (Ref SqlTable)] [mode : i32]
                                 [i1 : (Ref (Slice u8 n1))] [n1 : u64]
                                 [i2 : (Ref (Slice u8 n2))] [n2 : u64]
                                 [i3 : (Ref (Slice u8 n3))] [n3 : u64]
                                 [est : i64] [tot : i64]) -> Unit
  (let ([buf (bytes-with-cap 160)])
    (if (= mode 12)
        (append-lit! buf "SCAN ")
        (append-lit! buf "SEARCH "))
    (with-view ([tn tm -> name]) (append-schema-name! buf tn))
    (switch mode
      [0
       (append-lit! buf " USING FTS INDEX ")
       (bytes-append-slice! buf i1 n1)]
      [1
       (append-lit! buf " USING FTS WAND INDEX ")
       (bytes-append-slice! buf i1 n1)]
      [2
       (append-lit! buf " USING VECTOR INDEX ")
       (bytes-append-slice! buf i1 n1)]
      [3
       (append-lit! buf " USING VECTOR IVF INDEX ")
       (bytes-append-slice! buf i1 n1)]
      [4
       (append-lit! buf " USING HYBRID INDEX (")
       (bytes-append-slice! buf i1 n1)
       (append-lit! buf " OR ")
       (bytes-append-slice! buf i2 n2)
       (bytes-push! buf 41)]
      [5
       (append-lit! buf " USING INDEX ")
       (bytes-append-slice! buf i1 n1)
       (append-lit! buf " (est_rows=")
       (append-i64! buf est)
       (bytes-push! buf 47)
       (append-i64! buf tot)
       (append-lit! buf ") + VECTOR PREFILTER ")
       (bytes-append-slice! buf i2 n2)]
      [6
       (append-lit! buf " USING INDEX ")
       (bytes-append-slice! buf i1 n1)
       (append-lit! buf " (est_rows=")
       (append-i64! buf est)
       (bytes-push! buf 47)
       (append-i64! buf tot)
       (append-lit! buf ") + HYBRID PREFILTER (")
       (bytes-append-slice! buf i2 n2)
       (append-lit! buf " OR ")
       (bytes-append-slice! buf i3 n3)
       (bytes-push! buf 41)]
      [7
       (append-lit! buf " USING INTEGER PRIMARY KEY (est_rows=")
       (append-i64! buf est)
       (bytes-push! buf 47)
       (append-i64! buf tot)
       (append-lit! buf ") + VECTOR PREFILTER ")
       (bytes-append-slice! buf i1 n1)]
      [8
       (append-lit! buf " USING INTEGER PRIMARY KEY (est_rows=")
       (append-i64! buf est)
       (bytes-push! buf 47)
       (append-i64! buf tot)
       (append-lit! buf ") + HYBRID PREFILTER (")
       (bytes-append-slice! buf i1 n1)
       (append-lit! buf " OR ")
       (bytes-append-slice! buf i2 n2)
       (bytes-push! buf 41)]
      [9
       (append-lit! buf " USING INTEGER PRIMARY KEY (O(log N) MIN/MAX)")]
      [10
       (append-lit! buf " USING INDEX ")
       (bytes-append-slice! buf i1 n1)
       (append-lit! buf " (O(log N) MIN/MAX)")]
      [11
       (append-lit! buf " USING COVERING INDEX ")
       (bytes-append-slice! buf i1 n1)
       (append-lit! buf " (O(log N) MIN/MAX)")]
      [12
       (append-lit! buf " USING COVERING INDEX ")
       (bytes-append-slice! buf i1 n1)
       (append-lit! buf " (O(D log N) LOOSE SKIP-SCAN, est_ndv=")
       (append-u64! buf (zext u64 est))
       (bytes-push! buf 47)
       (append-u64! buf (zext u64 tot))
       (bytes-push! buf 41)]
      [else (void)])
    (push-qp-row! rows (next-id! id) parent buf)))

;; Emit generic EXPLAIN QUERY PLAN note row:
;;   kind 0 = "SCAN <name>" (or "SCAN ?" when nlen == 0)
;;   kind 1 = "SCAN SUBQUERY <num>"
;;   kind 2 = "EMPTY JOIN (0 rows proven in O(log N))"
;;   kind 3 = "EXECUTE STATEMENT"
(define-fn (sql-explain-emit-note! [rows : (Mut SqlResultRows)] [id : (Mut i32)] [parent : i32]
                                   [kind : i32] [num : i32]
                                   [name : (Ref (Slice u8 nlen))] [nlen : u64]) -> Unit
  (let ([buf (bytes-with-cap 64)])
    (switch kind
      [0
       (append-lit! buf "SCAN ")
       (if (> nlen 0)
           (bytes-append-slice! buf name nlen)
           (bytes-push! buf 63))]
      [1
       (append-lit! buf "SCAN SUBQUERY ")
       (append-i64! buf (sext i64 num))]
      [2 (append-lit! buf "EMPTY JOIN (0 rows proven in O(log N))")]
      [3 (append-lit! buf "EXECUTE STATEMENT")]
      [else (void)])
    (push-qp-row! rows (next-id! id) parent buf)))

;; Emit trailing EXPLAIN QUERY PLAN rows for GROUP BY / DISTINCT / ORDER BY / COMPOUND.
(define-fn (sql-explain-qp-tail! [rows : (Mut SqlResultRows)] [id : (Mut i32)]
                                 [has-group : bool] [is-distinct : bool]
                                 [has-order : bool] [is-compound : bool]) -> Unit
  (let ([buf (bytes-with-cap 40)])
    (when has-group
      (bytes-clear! buf)
      (append-lit! buf "USE TEMP B-TREE FOR GROUP BY")
      (push-qp-row! rows (next-id! id) 0 buf))
    (when is-distinct
      (bytes-clear! buf)
      (append-lit! buf "USE TEMP B-TREE FOR DISTINCT")
      (push-qp-row! rows (next-id! id) 0 buf))
    (when has-order
      (bytes-clear! buf)
      (append-lit! buf "USE TEMP B-TREE FOR ORDER BY")
      (push-qp-row! rows (next-id! id) 0 buf))
    (when is-compound
      (bytes-clear! buf)
      (append-lit! buf "COMPOUND QUERY")
      (push-qp-row! rows (next-id! id) 0 buf))))

;; Emit EXPLAIN QUERY PLAN rows for O(log N) MIN/MAX extrema fast path.
(define-fn (sql-explain-extrema! [rows : (Mut SqlResultRows)] [id : (Mut i32)]
                                 [tm : (Ref SqlTable)] [indexes : (Ref SqlIndexes)]
                                 [extrema : (Ref SqlExtrema)] [n-aggs : i32]) -> Unit
  (when (<= n-aggs 0) (return))
  (var [info : SqlExtremeInfo (SqlExtremeInfo 0 0 0 0 0 #f #f #f)])
  (let ([buf (bytes-with-cap 128)]
        [iname (bytes-empty)]
        [lim (zext u64 n-aggs)])
    (for-index ([a lim])
      (when (sql-extrema-info! extrema a info)
        (let ([slot (field info slot)])
          (bytes-clear! buf)
          (if (< slot 0)
              (begin
                (append-lit! buf "SEARCH ")
                (with-view ([tn tm -> name]) (append-schema-name! buf tn))
                (append-lit! buf " USING INTEGER PRIMARY KEY (O(log N) MIN/MAX)")
                (push-qp-row! rows (next-id! id) 0 buf))
              (begin
                (bytes-clear! iname)
                (when (append-index-name! iname indexes slot)
                  (append-lit! buf "SEARCH ")
                  (with-view ([tn tm -> name]) (append-schema-name! buf tn))
                  (if (index-is-clustered-pk? indexes slot)
                      (append-lit! buf " USING PRIMARY KEY (O(log N) MIN/MAX)")
                      (begin
                        (if (field info lossless)
                            (append-lit! buf " USING COVERING INDEX ")
                            (append-lit! buf " USING INDEX "))
                        (bytes-append! buf iname)
                        (append-lit! buf " (O(log N) MIN/MAX)")))
                  (push-qp-row! rows (next-id! id) 0 buf)))))))))

;; ============================================================================
;; 5. EXPLAIN VM Opcode Emitters (`exec-explain`)
;; ============================================================================

(define-fn (push-op-row! [rows : (Mut SqlResultRows)] [addr : i32]
                         [op : SqlResultCell] [p1 : i32] [p2 : i32] [p3 : i32]
                         [p4 : SqlResultCell] [comment : SqlResultCell]) -> Unit
  (let ([cells (vec-with-cap #:types (SqlResultCell) 8)])
    (vec-push! cells (int-cell (sext i64 addr)))
    (vec-push! cells op)
    (vec-push! cells (int-cell (sext i64 p1)))
    (vec-push! cells (int-cell (sext i64 p2)))
    (vec-push! cells (int-cell (sext i64 p3)))
    (vec-push! cells p4)
    (vec-push! cells (int-cell 0))
    (vec-push! cells comment)
    (var [row : SqlResultRow (SqlResultRow (vec-into-boxed-slice cells) (sext i64 addr) #f)])
    (sql-results-push! rows row)))

(define-fn (sql-explain-select-from! [rows : (Mut SqlResultRows)] [addr : (Mut i32)]
                                     [i : i32] [src : (Ref (Slice u8 slen))] [slen : u64]) -> Unit
  (when (= (deref addr) 0)
    (push-op-row! rows (next-id! addr) (text-cell-lit "Init") 0 1 0
                  (text-cell-lit "") (text-cell-lit "Start MVCC Bedrock VM")))
  (push-op-row! rows (next-id! addr) (text-cell-lit "OpenRead") i 0 0
                (sql-result-copy 3 0 src slen) (text-cell-lit "CoW B+Tree snapshot cursor"))
  (push-op-row! rows (next-id! addr) (text-cell-lit "Rewind") i 0 0
                (text-cell-lit "") (text-cell-lit "TrackRange SSI scan")))

(define-fn (sql-explain-select-tail! [rows : (Mut SqlResultRows)] [addr : (Mut i32)]
                                     [n-from : i32] [has-where : bool]
                                     [has-group : bool] [n-items : i32]) -> Unit
  (when (= (deref addr) 0)
    (push-op-row! rows (next-id! addr) (text-cell-lit "Init") 0 1 0
                  (text-cell-lit "") (text-cell-lit "Start MVCC Bedrock VM")))
  (when has-where
    (push-op-row! rows (next-id! addr) (text-cell-lit "Filter") 0 0 0
                  (text-cell-lit "") (text-cell-lit "Bedrock rewrite filter")))
  (when has-group
    (push-op-row! rows (next-id! addr) (text-cell-lit "AggStep") 0 0 0
                  (text-cell-lit "") (text-cell-lit "Bedrock db/func aggregate")))
  (push-op-row! rows (next-id! addr) (text-cell-lit "ResultRow") 1 n-items 0
                (text-cell-lit "") (text-cell-lit "Emit row"))
  (when (> n-from 0)
    (loop ([i : i32 (- n-from 1)])
      (when (>= i 0)
        (push-op-row! rows (next-id! addr) (text-cell-lit "Next") i 2 0
                      (text-cell-lit "") (text-cell-lit "Advance cursor"))
        (when (> i 0) (recur (- i 1))))))
  (push-op-row! rows (next-id! addr) (text-cell-lit "Halt") 0 0 0
                (text-cell-lit "") (text-cell-lit "Commit/Done")))

(define-fn (sql-explain-dml-ops! [rows : (Mut SqlResultRows)] [kind : i32]
                                 [tname : (Ref (Slice u8 tlen))] [tlen : u64]
                                 [n-cols : i32]) -> Unit
  (var [addr : i32 0])
  (push-op-row! rows (next-id! addr) (text-cell-lit "Init") 0 1 0
                (text-cell-lit "") (text-cell-lit "Start MVCC Bedrock VM"))
  (cond
    [(= kind STMT_INSERT)
     (push-op-row! rows (next-id! addr) (text-cell-lit "OpenWrite") 0 0 0
                   (sql-result-copy 3 0 tname tlen) (text-cell-lit "Private MVCC write-set"))
     (push-op-row! rows (next-id! addr) (text-cell-lit "MakeRecord") 1 n-cols 0
                   (text-cell-lit "") (text-cell-lit "Z3-proven SQLite binary record"))
     (push-op-row! rows (next-id! addr) (text-cell-lit "Insert") 0 0 0
                   (sql-result-copy 3 0 tname tlen) (text-cell-lit "CoW B+Tree + WAL"))]
    [(= kind STMT_UPDATE)
     (push-op-row! rows (next-id! addr) (text-cell-lit "OpenWrite") 0 0 0
                   (sql-result-copy 3 0 tname tlen) (text-cell-lit "Private MVCC write-set"))
     (push-op-row! rows (next-id! addr) (text-cell-lit "Update") 0 0 0
                   (sql-result-copy 3 0 tname tlen) (text-cell-lit "SSI tracked update"))]
    [(= kind STMT_DELETE)
     (push-op-row! rows (next-id! addr) (text-cell-lit "OpenWrite") 0 0 0
                   (sql-result-copy 3 0 tname tlen) (text-cell-lit "Private MVCC write-set"))
     (push-op-row! rows (next-id! addr) (text-cell-lit "Delete") 0 0 0
                   (sql-result-copy 3 0 tname tlen) (text-cell-lit "SSI tracked delete"))]
    [else (void)])
  (push-op-row! rows (next-id! addr) (text-cell-lit "Halt") 0 0 0
                (text-cell-lit "") (text-cell-lit "Commit/Done")))

;; ============================================================================
;; 6. PRAGMA integrity_check Diagnostic Formatter (`ic-issues`)
;; ============================================================================

(define-fn (push-ic-row! [rows : (Mut SqlResultRows)] [n-errors : (Mut i32)] [max-errors : i32]
                         [db-label : (Ref (Slice u8 dl))] [dl : u64] [has-label : bool]
                         [label-done : (Mut bool)] [msg : (Ref Bytes)]) -> Unit
  (let ([cur (deref n-errors)])
    (when (>= cur max-errors) (return))
    (let ([full (bytes-with-cap (+ (bytes-len msg) (+ dl 32)))])
      (when (and has-label (not (deref label-done)))
        (append-lit! full "*** in database ")
        (when (> dl 0) (bytes-append-slice! full db-label dl))
        (append-lit! full " ***\n")
        (mut-set! label-done #t))
      (bytes-append! full msg)
      (let ([cells (vec-with-cap #:types (SqlResultCell) 1)])
        (vec-push! cells (text-cell-bytes full))
        (var [row : SqlResultRow (SqlResultRow (vec-into-boxed-slice cells) (sext i64 cur) #f)])
        (sql-results-push! rows row)
        (mut-set! n-errors (+ cur 1))))))

(define-fn (sql-integrity-emit-issues! [rows : (Mut SqlResultRows)]
                                       [n-errors : (Mut i32)] [max-errors : i32]
                                       [db-label : (Ref (Slice u8 dl))] [dl : u64] [has-label : bool]
                                       [label-done : (Mut bool)]
                                       [tm : (Ref SqlTable)] [idxs : (Ref SqlIndexes)]
                                       [s : (Ref SqlIntegrity)]) -> Unit
  (var [issue : SqlIntegrityIssue (SqlIntegrityIssue 0 0 0)])
  (let ([msg (bytes-with-cap 128)])
    (loop ([i : u64 0])
      (when (and (< (deref n-errors) max-errors) (sql-integrity-issue! s i issue))
        (let ([code (field issue code)]
              [slot (field issue slot)]
              [rid  (field issue id)])
          (bytes-clear! msg)
          (cond
            [(and (>= code 3) (<= code 7))
             (let ([iname (bytes-empty)])
               (when (append-index-name! iname idxs slot)
                 (switch code
                   [3 (append-lit! msg "invalid columns of index ") (bytes-append! msg iname)]
                   [4 (append-lit! msg "tree of index ") (bytes-append! msg iname) (append-lit! msg " is corrupt")]
                   [5 (append-lit! msg "non-unique entry in index ") (bytes-append! msg iname)]
                   [6 (append-lit! msg "row ") (append-i64! msg rid) (append-lit! msg " missing from index ") (bytes-append! msg iname)]
                   [7 (append-lit! msg "wrong # of entries in index ") (bytes-append! msg iname)]
                   [else (void)])
                 (push-ic-row! rows n-errors max-errors db-label dl has-label label-done msg)))]
            [(= code 1)
             (append-lit! msg "invalid schema of table ")
             (with-view ([tn tm -> name]) (append-schema-name! msg tn))
             (push-ic-row! rows n-errors max-errors db-label dl has-label label-done msg)]
            [(= code 2)
             (append-lit! msg "tree of table ")
             (with-view ([tn tm -> name]) (append-schema-name! msg tn))
             (append-lit! msg " is corrupt")
             (push-ic-row! rows n-errors max-errors db-label dl has-label label-done msg)]
            [(= code 8)
             (append-lit! msg "wrong # of rows in table ")
             (with-view ([tn tm -> name]) (append-schema-name! msg tn))
             (push-ic-row! rows n-errors max-errors db-label dl has-label label-done msg)]
            [(= code 9)
             (with-view ([cols tm -> cols])
               (let-view ([(cs nc) (vec-slice cols)])
                 (when (and (>= slot 0) (< (zext u64 slot) nc))
                   (append-lit! msg "NULL value in ")
                   (with-view ([tn tm -> name]) (append-schema-name! msg tn))
                   (bytes-push! msg 46)
                   (let-view ([c (slice-at cs (zext u64 slot))])
                     (with-view ([cn c -> name]) (append-schema-name! msg cn)))
                   (push-ic-row! rows n-errors max-errors db-label dl has-label label-done msg))))]
            [(= code 10)
             (append-lit! msg "malformed record for row ")
             (append-i64! msg rid)
             (append-lit! msg " of table ")
             (with-view ([tn tm -> name]) (append-schema-name! msg tn))
             (push-ic-row! rows n-errors max-errors db-label dl has-label label-done msg)]
            [else (void)]))
        (recur (+ i 1))))))

;; ============================================================================
;; 7. PRAGMA integrity_check Table Driver (`ic-check-table`, 0 unsafe)
;; ============================================================================

;; Concrete wrapper so `(Mut SqlIcErrors)` crosses C ABI cleanly without casts.
(define-struct SqlIcErrors #:layout c [items : (Vec bool)])

;; Invoked ONLY when a table has CHECK constraints; pushes `#t` for an
;; evaluation error or `#f` for a CHECK violation into `errs`.
(define-effect (IcCheckRow [view : (Ref SqlWriteView)] [errs : (Mut SqlIcErrors)]) -> Unit #:call)

(define-syntax (push-ic-table-lit! stx)
  (syntax-case stx ()
    [(_ rows n-errors max-errors db-label dl has-label label-done tm prefix)
     #'(let ([msg (bytes-with-cap 96)])
         (append-lit! msg prefix)
         (with-view ([tn tm -> name]) (append-schema-name! msg tn))
         (push-ic-row! rows n-errors max-errors db-label dl has-label label-done msg))]))

;; Returns:
;;   0  -> SQLITE_OK
;;   9  -> SQLITE_INTERRUPT
;;  <0  -> missing custom collation at column index `(- -1 ret)`
(define-fn (sql-integrity-check-table!
             [tx : (Mut TxState)] [tid : u32] [tm : (Ref SqlTable)]
             [all-idxs : (Ref SqlIndexes)] [collations : (Ref SqlCollations)]
             [full : bool] [has-progress : bool]
             [rows : (Mut SqlResultRows)] [n-errors : (Mut i32)] [max-errors : i32]
             [db-label : (Ref (Slice u8 dl))] [dl : u64] [has-label : bool]
             [label-done : (Mut bool)]) -> i32
  #:effects (SqlCollate WriteInterrupted IcCheckRow)
  (ignore (sqlite_io_take_page_err))
  (let* ([idxs (sql-table-indexes all-idxs tm)]
         [s (sql-integrity-new tx tid tm idxs collations full)]
         [status (field s status)])
    (sql-integrity-emit-issues! rows n-errors max-errors db-label dl has-label label-done tm idxs s)
    (when (< status 0) (return status))
    (when (or (!= status 0) (>= (deref n-errors) max-errors)) (return 0))
    (let ([ncols (with-view ([cs tm -> cols]) (vec-len cs))]
          [pk (with-view ([l tm -> layout]) (field l int-pk-col))])
      (var [meta : BvTableMeta (sql-write-table-new tid pk)])
      (unless (and (> ncols 0) (<= ncols 64) (sql-bind-fields! meta tm))
        (push-ic-table-lit! rows n-errors max-errors db-label dl has-label label-done tm
                            "invalid schema of table ")
        (return 0))
      (when (!= (with-view ([l tm -> layout]) (field l without-rowid)) 0)
        (let ([cid (sql-table-clustered-idx all-idxs tm)])
          (when (>= cid 0)
            (sql-bind-clustered! meta cid))))
      (var [packed : i32 0])
      (when (and full (not has-progress))
        (set! packed (sql-integrity-packed! s tx meta)))
      (when (!= (sqlite_io_take_page_err) 0)
        (push-ic-table-lit! rows n-errors max-errors db-label dl has-label label-done tm
                            "error reading table ")
        (return 0))
      (when (= packed -9) (return 9))
      (when (= packed 0)
        (let ([walk (sql-write-walk! tx meta (field s mask))]
              [has-checks (> (with-view ([cs tm -> checks]) (vec-len cs)) 0)])
          (var [view : SqlWriteView (sql-write-view-empty)])
          (var [chk-errs : SqlIcErrors (SqlIcErrors (vec-new #:types (bool)))])
          (let ([rc
                 (loop ([i : u64 0])
                   (cond
                     [(>= (deref n-errors) max-errors) 0]
                     [(and (= (bitand i 255) 0) (perform WriteInterrupted)) 9]
                     [else
                      (let ([step (sql-write-walk-next! walk view)])
                        (cond
                          [(= step 0) 0]
                          [(and (< step 0) (!= step -11))
                           (ignore (sqlite_io_take_page_err))
                           (push-ic-table-lit! rows n-errors max-errors db-label dl
                                               has-label label-done tm "error reading table ")
                           1]
                          [else
                           (when (sql-integrity-record! s view)
                             (sql-integrity-emit-issues! rows n-errors max-errors db-label dl
                                                         has-label label-done tm idxs s))
                           (when (>= step 0)
                             (when has-checks
                               (with-view #:mut ([ev chk-errs -> items]) (vec-clear! ev))
                               (perform IcCheckRow view chk-errs)
                               (with-view ([ev chk-errs -> items])
                                 (let-view ([(es ne) (vec-slice ev)])
                                   (for-index ([k ne])
                                     (if (slice-ref es k)
                                         (push-ic-table-lit! rows n-errors max-errors db-label dl
                                                             has-label label-done tm
                                                             "error evaluating CHECK constraint in ")
                                         (push-ic-table-lit! rows n-errors max-errors db-label dl
                                                             has-label label-done tm
                                                             "CHECK constraint failed in "))))))
                             (when (and full (sql-integrity-probe! s tx view))
                               (sql-integrity-emit-issues! rows n-errors max-errors db-label dl
                                                           has-label label-done tm idxs s)))
                           (recur (+ i 1))]))]))])
            (when (!= rc 0)
              (return (if (= rc 9) 9 0))))))
      (when (and full (< (deref n-errors) max-errors))
        (sql-integrity-counts! s)
        (sql-integrity-emit-issues! rows n-errors max-errors db-label dl has-label label-done tm idxs s))
      0)))

(define-effect (IcSetDbError [code : i32] [msg : (Ref (Slice u8 n))] [n : u64]) -> Unit #:call)
(define-effect (IcResolveTable [has-schema : bool] [schema : (Ref CString)] [tbl : (Ref CString)]) -> i32 #:call)
(define-effect (IcCheckOneDb [mode : i32] [schema : (Ref CString)] [slot : i32]
                             [has-only : bool] [only-tbl : (Ref CString)] [full : bool]
                             [rows : (Mut SqlResultRows)] [n-errors : (Mut i32)] [max-errors : i32]
                             [rc : (Mut i32)]) -> i32 #:call)

(define-fn (ic-err-prefix! [code : i32] [prefix : Bytes] [arg : (Ref CString)]) -> Unit
  #:effects (IcSetDbError)
  (var [msg : Bytes prefix])
  (when (not (cstring-null? arg))
    (let-view ([(s n) (cstring-view arg)])
      (when (> n 0) (bytes-append-slice! msg s n))))
  (let-view ([(ms mn) (bytes-slice msg)])
    (perform IcSetDbError code ms mn)))

(define-fn (sql-integrity-exec! [st : (Ref SqlStatement)] [full : bool] [n-slots : i32]
                                [out-cols : (Mut SqlResultColumns)]
                                [out-rows : (Mut SqlResultRows)]) -> i32
  #:effects (IcSetDbError IcResolveTable IcCheckOneDb)
  (sql-columns-init! out-cols 1)
  (let ([cname (if full (bytes-lit "integrity_check") (bytes-lit "quick_check"))])
    (with-view #:mut ([vals out-cols -> values])
      (let-view #:mut ([(cs cn) (boxed-slice-mut-view vals)])
        (let-view ([(ns nn) (bytes-slice cname)])
          (ignore (sql-column-name! cs cn 0 ns nn #t))))))
  (var [max-errors : i32 100])
  (var [n-errors : i32 0])
  (var [rc : i32 0])
  (var [has-only : bool #f])
  (with-view ([parg st -> pragma-arg] [sname st -> schema-name])
    (when (not (cstring-null? parg))
      (let-view ([(ps pn) (cstring-view parg)])
        (when (> pn 0)
          (unless (sql-pragma-parse-integrity-arg ps pn max-errors)
            (set! has-only #t)))))
    (let ([has-sc (not (cstring-null? sname))])
      (when has-only
        (let ([r (perform IcResolveTable has-sc sname parg)])
          (when (< r 0)
            (ic-err-prefix! 1 (bytes-lit "unknown database ") sname)
            (return 1))
          (when (= r 0)
            (ic-err-prefix! 1 (bytes-lit "no such table: ") parg)
            (return 1))))
      (if has-sc
          (let ([r (perform IcCheckOneDb 0 sname 0 has-only parg full out-rows n-errors max-errors rc)])
            (when (< r 0)
              (ic-err-prefix! 1 (bytes-lit "unknown database ") sname)
              (return 1)))
          (let ([ns (if (> n-slots 0) (zext u64 n-slots) 0)])
            (for-index ([i ns])
              (when (and (= rc 0) (< n-errors max-errors))
                (ignore (perform IcCheckOneDb 1 sname (trunc i32 i) has-only parg full
                                 out-rows n-errors max-errors rc))))))))
  (when (= rc 1) (return 1))
  (when (!= rc 0)
    (let ([msg (if (= rc 5) (bytes-lit "database is busy") (bytes-lit "interrupted"))])
      (let-view ([(ms mn) (bytes-slice msg)])
        (perform IcSetDbError rc ms mn)))
    (return rc))
  (when (= n-errors 0)
    (let ([ok-b (bytes-lit "ok")]
          [row (sql-result-row-new 1)])
      (let-view ([(os on) (bytes-slice ok-b)])
        (with-view #:mut ([vs row -> values])
          (let-view #:mut ([(ds dn) (boxed-slice-mut-view vs)])
            (when (> dn 0)
              (let-view #:mut ([d0 (slice-at ds 0)])
                (mut-set! d0 (sql-result-copy 3 0 os on)))))))
      (set-field! row rowid 0)
      (set-field! row has-rowid #f)
      (sql-results-push! out-rows row)))
  0)

;; ============================================================================
;; 8. Full `EXPLAIN` & `EXPLAIN QUERY PLAN` Orchestration (0 unsafe)
;; ============================================================================

(define-const QP_VEC_PREFILTER_CUTOFF : i64 256)

(define-struct QpSearchMatch #:layout c
  [kind      : i32]   ;; 0=none, 1=fts, 2=vec, 3=hybrid
  [fts-limit : bool]
  [vec-ivf   : bool]
  [force-idx : bool]
  [pk-empty  : bool]
  [pk-point  : bool]
  [pf-kind   : i32]   ;; 0=none, 1=sec-idx prefilter, 2=pk prefilter
  [pf-est    : i64]
  [pf-tot    : i64]
  [name1     : Bytes]
  [name2     : Bytes]
  [name3     : Bytes])

(define-effect (QpDetectSearchAt [idx : i32] [out : (Mut SqlSearchPredInfo)]) -> bool #:call)
(define-effect (QpProbeSearchRel [want-pf : bool] [cov-mask : u64]
                                 [out-pk-empty : (Mut bool)] [out-pk-point : (Mut bool)]
                                 [out-pf-kind : (Mut i32)] [out-pf-est : (Mut i64)]
                                 [out-pf-tot : (Mut i64)] [out-pf-name : (Mut Bytes)]) -> Unit #:call)
(define-effect (QpOpenBaseScan [parent : i32] [has-cov : bool] [cov-mask : u64] [for-count : bool]
                               [id : (Mut i32)] [rows : (Mut SqlResultRows)]) -> bool #:call)

(define-effect (QpPreHoist [where : (Ref SqlExpr)] [fi : (Ref SqlFrom)]) -> Unit #:call)
(define-effect (QpTryMinmaxOrBestEst [agg-class : i32] [n-aggs : i32] [n-conj : i32]
                                     [agg-mask : u64] [id : (Mut i32)] [rows : (Mut SqlResultRows)]
                                     [out-hit : (Mut bool)] [out-best-est : (Mut i64)]) -> Unit #:call)
(define-effect (QpTryOrderedExplain [sel : (Ref SqlSelect)] [c : (Ref SqlCore)]
                                    [id : (Mut i32)] [rows : (Mut SqlResultRows)]) -> bool #:call)
(define-effect (QpRunDpJoin [c : (Ref SqlCore)] [id : (Mut i32)]
                            [rows : (Mut SqlResultRows)]) -> bool #:call)
(define-effect (QpDescribeSingle [fi-idx : i32] [is-dml : bool] [has-cov : bool] [cov-mask : u64]
                                 [id : (Mut i32)] [rows : (Mut SqlResultRows)]) -> Unit #:call)

(define-fn (qp-empty-search-match) -> QpSearchMatch
  (QpSearchMatch 0 #f #f #f #f #f 0 -1 0 (bytes-empty) (bytes-empty) (bytes-empty)))

(define-fn (qp-bytes-eq-cstr-ci? [b : (Ref Bytes)] [cs : (Ref CString)]) -> bool
  (if (cstring-null? cs)
      #f
      (let ([bl (bytes-cstr-len b)])
        (let-view ([(bs bn) (bytes-slice b)] [(css csn) (cstring-view cs)])
          (let ([tk (min bl bn)])
            (and (= tk csn)
                 (let-view ([sub (sub-slice bs 0 tk)])
                   (= (slice-cmp-nocase sub css tk) 0))))))))

(define-fn (qp-cstr-eq-lit-ci? [cs : (Ref CString)] [lit : (Ref (Slice u8 ln))] [ln : u64]) -> bool
  (if (cstring-null? cs)
      #f
      (let-view ([(s n) (cstring-view cs)])
        (and (= n ln) (= (slice-cmp-nocase s lit ln) 0)))))

(define-fn (qp-is-sqlite-master? [cs : (Ref CString)]) -> bool
  (let ([l1 : (Array u8 13) (array-make 115 113 108 105 116 101 95 109 97 115 116 101 114)]  ;; sqlite_master
        [l2 : (Array u8 13) (array-make 115 113 108 105 116 101 95 115 99 104 101 109 97)])  ;; sqlite_schema
    (let-view ([s1 (array-slice l1)] [s2 (array-slice l2)])
      (or (qp-cstr-eq-lit-ci? cs s1 13) (qp-cstr-eq-lit-ci? cs s2 13)))))

(define-fn (qp-table-label-cstr [tm : (Ref SqlTable)] [alias : (Ref CString)]) -> CString
  (if (not (cstring-null? alias))
      (cstring-clone alias)
      (with-view ([tn tm -> name])
        (let ([cl (bytes-cstr-len tn)])
          (let-view ([(ts tln) (bytes-slice tn)])
            (let ([tk (min cl tln)])
              (let-view ([sub (sub-slice ts 0 tk)])
                (if (> tk 0) (cstring-copy sub tk) (cstring-null)))))))))

(define-fn (qp-emit-index-skip! [rows : (Mut SqlResultRows)] [id : (Mut i32)]
                                [tm : (Ref SqlTable)] [indexes : (Ref SqlIndexes)]
                                [slot : i32] [ndv : u64] [tot : u64]) -> Unit
  (let ([nm (bytes-empty)])
    (when (append-index-name! nm indexes slot)
      (let-view ([(ns nn) (bytes-slice nm)])
        (let ([nil : (Array u8 1) (array-make 0)])
          (let-view ([es (array-slice nil)] [e0 (sub-slice es 0 0)])
            (sql-explain-fts-vec! rows id 0 tm 12 ns nn e0 0 e0 0
                                  (sext i64 (trunc i64 ndv)) (sext i64 (trunc i64 tot)))))))))

;; Emit `EXPLAIN` VM opcode table directly from parsed `SqlStatement` (0 unsafe).
(define-fn (sql-explain-vm-stmt! [has-inner : bool] [inner : (Ref SqlStatement)]
                                 [rows : (Mut SqlResultRows)]) -> Unit
  (when (and has-inner (= (field inner kind) STMT_SELECT))
    (use-view [(sx sn) (optional-box-view (field inner select))])
    (when (> sn 0)
      (let-view ([sel (slice-at sx 0)])
        (with-view ([cs sel -> cores])
          (let-view ([(cx cn) (boxed-slice-view cs)])
            (when (> cn 0)
              (let-view ([c (slice-at cx 0)])
                (var [addr : i32 0])
                (with-view ([fs c -> from])
                  (let-view ([(fxs fn) (boxed-slice-view fs)])
                    (for-index ([i fn])
                      (let-view ([fi (slice-at fxs i)])
                        (if (not (cstring-null? (field fi table-name)))
                            (let-view ([(ts tn) (cstring-view (field fi table-name))])
                              (sql-explain-select-from! rows addr (trunc i32 i) ts tn))
                            (let ([fb (if (not (box-empty? (field fi tvf-expr)))
                                          (bytes-lit "unnest")
                                          (bytes-lit "subquery"))])
                              (let-view ([(fsb fsn) (bytes-slice fb)])
                                (sql-explain-select-from! rows addr (trunc i32 i) fsb fsn))))))))
                (let ([nf (trunc i32 (with-view ([fs c -> from]) (boxed-slice-len fs)))]
                      [has-where (not (box-empty? (field c where-expr)))]
                      [has-gb (> (with-view ([gs c -> group-by]) (boxed-slice-len gs)) 0)]
                      [ni (trunc i32 (with-view ([its c -> items]) (boxed-slice-len its)))])
                  (sql-explain-select-tail! rows addr nf has-where has-gb ni))
                (return))))))))
  (let ([kind : i32 (if has-inner (field inner kind) 0)]
        [ncols : i32 (if has-inner (trunc i32 (with-view ([cns inner -> col-names]) (boxed-slice-len cns))) 0)])
    (if (and has-inner (not (cstring-null? (field inner table-name))))
        (let-view ([(ts tn) (cstring-view (field inner table-name))])
          (sql-explain-dml-ops! rows kind ts tn ncols))
        (let ([nil : (Array u8 1) (array-make 0)])
          (let-view ([es (array-slice nil)])
            (let-view ([e0 (sub-slice es 0 0)])
              (sql-explain-dml-ops! rows kind e0 0 ncols)))))))

;; Single-table EXPLAIN QUERY PLAN decision tree (FTS/VEC/Hybrid/prefilter vs base scan).
(define-fn (sql-explain-single-table! [rows : (Mut SqlResultRows)] [id : (Mut i32)] [parent : i32]
                                      [has-tm : bool] [tm : (Ref SqlTable)]
                                      [fallback-name : (Ref CString)]
                                      [indexed-by : (Ref CString)]
                                      [not-indexed : bool] [n-conj : i32]
                                      [has-cov : bool] [cov-mask : u64]) -> Unit
  #:effects (QpDetectSearchAt SearchIndexMetaName SearchVecInfo QpProbeSearchRel QpOpenBaseScan)
  (when (not has-tm)
    (if (not (cstring-null? fallback-name))
        (let-view ([(ns nn) (cstring-view fallback-name)])
          (sql-explain-emit-note! rows id parent 0 0 ns nn))
        (let ([nil : (Array u8 1) (array-make 0)])
          (let-view ([es (array-slice nil)])
            (let-view ([e0 (sub-slice es 0 0)])
              (sql-explain-emit-note! rows id parent 0 0 e0 0)))))
    (return))
  (when (and (not not-indexed) (> n-conj 0))
    (let ([has-ib (not (cstring-null? indexed-by))])
      (var [fts-tok : u64 0])
      (var [fts-has-lim : bool #f])
      (var [fts-found : bool #f])
      (var [vec-tok : u64 0])
      (var [vec-found : bool #f])
      (var [h-fts-tok : u64 0])
      (var [h-vec-tok : u64 0])
      (var [hyb-found : bool #f])
      (var [sp : SqlSearchPredInfo (SqlSearchPredInfo 0 #f #f #f 0 0)])
      (var [tmp-nm : Bytes (bytes-empty)])
      ;; Pass 1: FTS
      (loop ([fc : i32 0])
        (when (and (< fc n-conj) (not fts-found))
          (when (and (perform QpDetectSearchAt fc sp) (= (field sp kind) 1) (!= (field sp fts-im) 0))
            (perform SearchIndexMetaName (field sp fts-im) tmp-nm)
            (when (or (not has-ib) (qp-bytes-eq-cstr-ci? tmp-nm indexed-by))
              (set! fts-tok (field sp fts-im))
              (set! fts-has-lim (field sp fts-has-lim))
              (set! fts-found #t)))
          (recur (+ fc 1))))
      ;; Pass 2: VEC
      (when (not fts-found)
        (loop ([vc : i32 0])
          (when (and (< vc n-conj) (not vec-found))
            (when (and (perform QpDetectSearchAt vc sp) (= (field sp kind) 2) (!= (field sp vec-im) 0))
              (perform SearchIndexMetaName (field sp vec-im) tmp-nm)
              (when (or (not has-ib) (qp-bytes-eq-cstr-ci? tmp-nm indexed-by))
                (set! vec-tok (field sp vec-im))
                (set! vec-found #t)))
            (recur (+ vc 1)))))
      ;; Pass 3: Hybrid (FTS OR VEC)
      (when (and (not fts-found) (not vec-found) (not has-ib))
        (loop ([hc : i32 0])
          (when (and (< hc n-conj) (not hyb-found))
            (when (and (perform QpDetectSearchAt hc sp) (= (field sp kind) 3))
              (set! h-fts-tok (field sp fts-im))
              (set! h-vec-tok (field sp vec-im))
              (set! hyb-found #t))
            (recur (+ hc 1)))))
      (when (or fts-found vec-found hyb-found)
        (var [n1 : Bytes (bytes-empty)])
        (var [n2 : Bytes (bytes-empty)])
        (var [n3 : Bytes (bytes-empty)])
        (var [vec-ivf : bool #f])
        (var [force-idx : bool #f])
        (when vec-found
          (perform SearchIndexMetaName vec-tok n1)
          (set! force-idx (and has-ib (qp-bytes-eq-cstr-ci? n1 indexed-by)))
          (var [vk : u8 0])
          (var [vnp : u32 0])
          (var [vd : u32 0])
          (var [vc0 : i32 0])
          (var [veid : i32 0])
          (perform SearchVecInfo vec-tok vk vnp vd vc0 veid)
          (set! vec-ivf (= vk IDX_KIND_VEC_IVF)))
        (let ([want-pf (and (not fts-found) (> n-conj 1) (not force-idx))])
          (var [pk-empty : bool #f])
          (var [pk-point : bool #f])
          (var [pf-kind : i32 0])
          (var [pf-est : i64 -1])
          (var [pf-tot : i64 0])
          (var [pf-name : Bytes (bytes-empty)])
          (perform QpProbeSearchRel want-pf cov-mask pk-empty pk-point pf-kind pf-est pf-tot pf-name)
          (when (and (not pk-empty) (not pk-point))
            (cond
              [fts-found
               (perform SearchIndexMetaName fts-tok n1)
               (let-view ([(s1 l1) (bytes-slice n1)] [(s2 l2) (bytes-slice n2)] [(s3 l3) (bytes-slice n3)])
                 (sql-explain-fts-vec! rows id parent tm (if fts-has-lim 1 0) s1 l1 s2 l2 s3 l3 0 0))]
              [(= pf-kind 1)
               (if vec-found
                   (perform SearchIndexMetaName vec-tok n2)
                   (begin
                     (perform SearchIndexMetaName h-fts-tok n2)
                     (perform SearchIndexMetaName h-vec-tok n3)))
               (let-view ([(s1 l1) (bytes-slice pf-name)] [(s2 l2) (bytes-slice n2)] [(s3 l3) (bytes-slice n3)])
                 (sql-explain-fts-vec! rows id parent tm (if vec-found 5 6) s1 l1 s2 l2 s3 l3 pf-est pf-tot))]
              [(= pf-kind 2)
               (if vec-found
                   (perform SearchIndexMetaName vec-tok n1)
                   (begin
                     (perform SearchIndexMetaName h-fts-tok n1)
                     (perform SearchIndexMetaName h-vec-tok n2)))
               (let-view ([(s1 l1) (bytes-slice n1)] [(s2 l2) (bytes-slice n2)] [(s3 l3) (bytes-slice n3)])
                 (sql-explain-fts-vec! rows id parent tm (if vec-found 7 8) s1 l1 s2 l2 s3 l3 pf-est pf-tot))]
              [vec-found
               (let-view ([(s1 l1) (bytes-slice n1)] [(s2 l2) (bytes-slice n2)] [(s3 l3) (bytes-slice n3)])
                 (sql-explain-fts-vec! rows id parent tm (if vec-ivf 3 2) s1 l1 s2 l2 s3 l3 0 0))]
              [else
               (perform SearchIndexMetaName h-fts-tok n1)
               (perform SearchIndexMetaName h-vec-tok n2)
               (let-view ([(s1 l1) (bytes-slice n1)] [(s2 l2) (bytes-slice n2)] [(s3 l3) (bytes-slice n3)])
                 (sql-explain-fts-vec! rows id parent tm 4 s1 l1 s2 l2 s3 l3 0 0))])
            (return))))))
  (ignore (perform QpOpenBaseScan parent has-cov cov-mask #f id rows)))

;; Single-table EXPLAIN QUERY PLAN fast-path detector (COUNT(*), MIN/MAX, composite/loose skip, ordered).
(define-fn (qp-try-fast-paths! [sel : (Ref SqlSelect)] [c : (Ref SqlCore)]
                               [has-multi-db : bool] [single-db-bound : bool]
                               [has-single-tm : bool] [single-tm : (Ref SqlTable)] [single-tid : u32]
                               [indexes : (Ref SqlIndexes)] [colls : (Ref SqlCollations)]
                               [id : (Mut i32)] [rows : (Mut SqlResultRows)]) -> bool
  #:effects (PlanHoisted RecordAggregate AggRecordConjunct AggIndexStats AggBindIndexBounds
             QpOpenBaseScan QpTryMinmaxOrBestEst QpTryOrderedExplain)
  (var [hit : bool #f])
  ;; 1) COUNT(*), MIN/MAX, composite prefix skip-scan
  (with-view ([fs c -> from] [obs sel -> order-by] [gbs c -> group-by] [its c -> items])
    (let-view ([(fxs fn) (boxed-slice-view fs)]
               [(oxs nob) (boxed-slice-view obs)]
               [(gxs ngb) (boxed-slice-view gbs)]
               [(ixs nit) (boxed-slice-view its)])
      (when (and (= fn 1) (= nob 0) (= ngb 0) (not (field c distinct))
                 (box-empty? (field c having-expr)) (> nit 0) (<= nit 32))
        (let-view ([fi (slice-at fxs 0)])
          (when (and (not (cstring-null? (field fi table-name)))
                     has-single-tm (not has-multi-db) (cstring-null? (field fi schema-name)))
            (let ([lbl (qp-table-label-cstr single-tm (field fi alias))])
              (if (!= (sql-agg-is-pure-count-star? c single-tm lbl) 0)
                  (let ([conj-ok
                         (with-view ([we c -> where-expr])
                           (let-view ([(ws wn) (optional-box-view we)])
                             (if (= wn 0)
                                 #t
                                 (let-view ([w (slice-at ws 0)])
                                   (var [nc : i32 0])
                                   (handle
                                     (sql-se-collect-conjuncts! w 0)
                                     [(RecordConjunct ce)
                                      (if (>= nc 32)
                                          #f
                                          (begin
                                            (set! nc (+ nc 1))
                                            (perform AggRecordConjunct ce)))])))))])
                    (when conj-ok
                      (when (perform QpOpenBaseScan 0 #f 0 #t id rows)
                        (set! hit #t))))
                  (when (<= (field (field single-tm layout) ncols) 64)
                    (var [specs : (Array SqlAggSpec 32)
                                (array-repeat (SqlAggSpec 0 COLL_BINARY #f) 32)])
                    (var [direct-col : (Array i32 32) (array-repeat -1 32)])
                    (var [n-aggs : i32 0])
                    (var [n-conj : i32 0])
                    (var [agg-class : i32 -1])
                    (var [agg-mask : u64 0])
                    (var [dc-idx : i32 0])
                    (let ([ok
                           (let-view #:mut ([sp-sl (array-slice specs)])
                             (handle
                               (sql-agg-streaming-analyze! c single-tm lbl sp-sl
                                                           n-aggs n-conj agg-class agg-mask)
                               [(RecordAggregate node)
                                (let ([i dc-idx])
                                  (if (or (< i 0) (>= i 32))
                                      #f
                                      (begin
                                        (let ([dc : i32
                                               (if (field node star)
                                                   -2
                                                   (with-view ([ls node -> args])
                                                     (let-view ([(lxs ln) (boxed-slice-view ls)])
                                                       (if (= ln 1)
                                                           (let-view ([slot0 (slice-at lxs 0)]
                                                                      [(a0s a0n) (optional-box-view slot0)])
                                                             (if (> a0n 0)
                                                                 (let-view ([a0 (slice-at a0s 0)])
                                                                   (if (and (= (field a0 kind) EXPR_COL)
                                                                            (or (cstring-null? (field a0 tbl))
                                                                                (let-view ([(ts tn) (cstring-view (field a0 tbl))]
                                                                                           [(ls2 ln2) (cstring-view lbl)])
                                                                                  (and (= tn ln2) (= (slice-cmp-nocase ts ls2 tn) 0)))))
                                                                       (let-view ([(cs cn) (cstring-view (field a0 col))])
                                                                         (sql-table-column single-tm cs cn))
                                                                       -1))
                                                                 -1))
                                                           -1))))])
                                          (array-set! direct-col (zext u64 i) dc))
                                        (set! dc-idx (+ i 1))
                                        (perform RecordAggregate node))))]))])
                      (when (and ok (> n-aggs 0))
                        (var [mm-hit : bool #f])
                        (var [best-est : i64 0])
                        (perform QpTryMinmaxOrBestEst agg-class n-aggs n-conj agg-mask id rows mm-hit best-est)
                        (if mm-hit
                            (set! hit #t)
                            (when (and (> n-conj 0) (not (field fi not-indexed)) (>= best-est 256))
                              (var [best : SqlSkipIndex (SqlSkipIndex -1 0 -1 0 0 0 0 #f #f #f)])
                              (let ([na-u (min (zext u64 n-aggs) 32)])
                                (let-view ([sp-r (array-slice specs)]
                                           [sp-s (sub-slice sp-r 0 na-u)]
                                           [dc-r (array-slice direct-col)]
                                           [dc-s (sub-slice dc-r 0 na-u)])
                                  (let ([sk (sql-agg-plan-composite-prefix-skip!
                                              single-tm single-tid fi indexes colls
                                              sp-s dc-s na-u n-conj best-est best)])
                                    (when (not (box-empty? sk))
                                      (qp-emit-index-skip! rows id single-tm indexes
                                                           (field best slot) (field best ndv) (field best total))
                                      (set! hit #t)))))))))))))))
      ;; 2) Loose index skip-scan & ordered offset scan
      (when (not hit)
        (when (and has-single-tm (= fn 1)
                   (sql-agg-loose-eligible? c (trunc i32 nob) single-db-bound has-multi-db))
          (let-view ([fi (slice-at fxs 0)])
            (let* ([nc (field (field single-tm layout) ncols)]
                   [ib-ok (if (cstring-null? (field fi indexed-by))
                              #t
                              (let-view ([(is il) (cstring-view (field fi indexed-by))])
                                (sql-index-on-table? indexes single-tm is il)))])
              (when (and (> nc 0) (<= nc 64) ib-ok)
                (let ([lbl (qp-table-label-cstr single-tm (field fi alias))])
                  (var [lp : SqlLoosePlanOut
                           (SqlLoosePlanOut #f -1 -1 #f 0 0 (SqlLooseProjection 0 0 0))])
                  (when (sql-agg-plan-loose-skip! c oxs nob single-tm lbl indexes colls lp)
                    (qp-emit-index-skip! rows id single-tm indexes
                                         (field lp slot) (field lp est-ndv) (field lp est-total))
                    (set! hit #t)))))))
        (when (not hit)
          (when (perform QpTryOrderedExplain sel c id rows)
            (set! hit #t))))))
  hit)

;; Full `EXPLAIN QUERY PLAN` driver over parsed `SqlStatement` (0 unsafe).
(define-fn (sql-explain-qp-stmt! [has-inner : bool] [inner : (Ref SqlStatement)]
                                 [allow-hoist : bool]
                                 [has-multi-db : bool] [single-db-bound : bool]
                                 [has-single-tm : bool] [single-tm : (Ref SqlTable)] [single-tid : u32]
                                 [indexes : (Ref SqlIndexes)] [colls : (Ref SqlCollations)]
                                 [rows : (Mut SqlResultRows)]) -> Unit
  #:effects (PlanHoisted RecordAggregate AggRecordConjunct AggIndexStats AggBindIndexBounds
             QpPreHoist QpOpenBaseScan QpTryMinmaxOrBestEst QpTryOrderedExplain QpRunDpJoin QpDescribeSingle)
  (var [id : i32 2])
  (when (not has-inner) (return))
  (when (= (field inner kind) STMT_SELECT)
    (use-view [(sx sn) (optional-box-view (field inner select))])
    (when (> sn 0)
      (let-view ([sel (slice-at sx 0)])
        (with-view ([cs sel -> cores])
          (let-view ([(cx cn) (boxed-slice-view cs)])
            (when (> cn 0)
              (let-view ([c (slice-at cx 0)])
                (let ([single-core (= cn 1)]
                      [nf (with-view ([fs c -> from]) (boxed-slice-len fs))])
                  ;; 1. Pre-hoist uncorrelated subqueries in single-table WHERE
                  (when (and single-core (= nf 1) allow-hoist)
                    (with-view ([fs c -> from])
                      (let-view ([(fxs fn) (boxed-slice-view fs)])
                        (when (> fn 0)
                          (let-view ([fi (slice-at fxs 0)])
                            (when (not (cstring-null? (field fi table-name)))
                              (let-view ([(wx wn) (optional-box-view (field c where-expr))])
                                (when (> wn 0)
                                  (let-view ([we (slice-at wx 0)])
                                    (perform QpPreHoist we fi))))))))))
                  ;; 2. Try single-table fast paths (COUNT(*), MIN/MAX, composite/loose skip, ordered)
                  (when (and single-core (= nf 1))
                    (when (qp-try-fast-paths! sel c has-multi-db single-db-bound
                                              has-single-tm single-tm single-tid indexes colls id rows)
                      (return)))
                  ;; 3. Multi-table INNER/CROSS join Selinger DP optimizer
                  (when (and (>= nf 2) (<= nf 64))
                    (var [use-dp : bool #t])
                    (with-view ([fs c -> from])
                      (let-view ([(fxs fn) (boxed-slice-view fs)])
                        (for-index ([i fn])
                          (when use-dp
                            (let-view ([fi (slice-at fxs i)])
                              (when (or (not (box-empty? (field fi subq)))
                                        (cstring-null? (field fi table-name))
                                        (qp-is-sqlite-master? (field fi table-name))
                                        (and (> i 0)
                                             (or (= (field fi join-kind) JOIN_LEFT)
                                                 (field fi natural)
                                                 (> (with-view ([uc fi -> using-cols]) (boxed-slice-len uc)) 0))))
                                (set! use-dp #f)))))))
                    (when (and use-dp (perform QpRunDpJoin c id rows))
                      (sql-explain-qp-tail! rows id
                                            (> (with-view ([gs c -> group-by]) (boxed-slice-len gs)) 0)
                                            (field c distinct)
                                            (> (with-view ([obs sel -> order-by]) (boxed-slice-len obs)) 0)
                                            (> cn 1))
                      (return)))
                  ;; 4. Per-FROM fallback with single-table covering column mask
                  (with-view ([fs c -> from])
                    (let-view ([(fxs fn) (boxed-slice-view fs)])
                      (for-index ([i fn])
                        (let-view ([fi (slice-at fxs i)])
                          (if (cstring-null? (field fi table-name))
                              (let ([nil : (Array u8 1) (array-make 0)])
                                (let-view ([es (array-slice nil)])
                                  (let-view ([e0 (sub-slice es 0 0)])
                                    (sql-explain-emit-note! rows id 0 1 (+ (trunc i32 i) 1) e0 0))))
                              (begin
                                (var [has-cov : bool #f])
                                (var [cov-mask : u64 0])
                                (when (and (= nf 1) has-single-tm
                                           (<= (field (field single-tm layout) ncols) 64)
                                           (box-empty? (field c having-expr))
                                           (= (with-view ([gs c -> group-by]) (boxed-slice-len gs)) 0))
                                  (let ([lbl-cs (qp-table-label-cstr single-tm (field fi alias))])
                                    (var [need-all : bool #f])
                                    (with-view ([its c -> items])
                                      (let-view ([(ixs ni) (boxed-slice-view its)])
                                        (for-index ([j ni])
                                          (when (not need-all)
                                            (let-view ([it (slice-at ixs j)])
                                              (if (field it is-star)
                                                  (set! need-all #t)
                                                  (let-view ([(ex en) (optional-box-view (field it expr))])
                                                    (when (> en 0)
                                                      (let-view ([pe (slice-at ex 0)])
                                                        (unless (sql-expression-mask! single-tm lbl-cs pe cov-mask)
                                                          (set! need-all #t)))))))))))
                                    (with-view ([obs sel -> order-by])
                                      (let-view ([(oxs no) (boxed-slice-view obs)])
                                        (for-index ([j no])
                                          (when (not need-all)
                                            (let-view ([ob (slice-at oxs j)])
                                              (let-view ([(ex en) (optional-box-view (field ob expr))])
                                                (when (> en 0)
                                                  (let-view ([pe (slice-at ex 0)])
                                                    (unless (sql-expression-mask! single-tm lbl-cs pe cov-mask)
                                                      (set! need-all #t))))))))))
                                    (when need-all (set! cov-mask #xffffffffffffffff))
                                    (set! has-cov #t)))
                                (perform QpDescribeSingle (trunc i32 i) #f has-cov cov-mask id rows)))))))
                  (sql-explain-qp-tail! rows id
                                        (> (with-view ([gs c -> group-by]) (boxed-slice-len gs)) 0)
                                        (field c distinct)
                                        (> (with-view ([obs sel -> order-by]) (boxed-slice-len obs)) 0)
                                        (> cn 1))
                  (return)))))))))
  (if (or (= (field inner kind) STMT_UPDATE) (= (field inner kind) STMT_DELETE))
      (perform QpDescribeSingle 0 #t #f 0 id rows)
      (let ([nil : (Array u8 1) (array-make 0)])
        (let-view ([es (array-slice nil)])
          (let-view ([e0 (sub-slice es 0 0)])
            (sql-explain-emit-note! rows id 0 3 0 e0 0))))))
