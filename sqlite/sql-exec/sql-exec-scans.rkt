#lang bedrock

;; 0-Unsafe, Z3-Verified Direct, Ordered, Base-Filter, Pipeline & Join-Probe Scan Executors
;; (`sqlite/sql-exec-scans.rkt`).
;;
;; Eliminates C `ScanCbBase` row callbacks and per-scan context structs from:
;;   - `projection.brk` (`ordered-proj-on-row`, `materialize-ordered-scan`)
;;   - `direct.brk` (`scalar-index-probe`, `scalar-index-visit`, `direct-single-proj-*`, `direct-base-scan`)
;;   - `ranges.brk` (`eval-indexed-preds`, `stream-filter-*`, `materialize-base-scan`)
;;   - `pipeline.brk` (`pipeline-primary`, `pipeline-index`, `pipeline-equality`, `pipe-inlj-*`, `pipeline-matches`, `pipeline-scan`, `exec-cached-pipe-plan`)
;;   - `join.brk` + `select.brk` (`stream-hash-probe-on-row`, `inlj-probe-on-row`, `mvcc_sel_cb_dp_pk_match_row`, `mvcc_sel_cb_dp_idx_scan_one`, `mvcc_sel_cb_dp_stream_hash`)

(require bedrock/std/vec
         bedrock/std/cstring
         bedrock/std/optional-box
         bedrock/std/bytes-sugar
         "../common/bytes.rkt"
         "../storage/mvcc.rkt"
         "../runtime/volcano-expr.rkt"
         "../grammar/sql-lexer-safe.rkt"
         "../grammar/sql-parser-ast.rkt"
         "../common/sql-cell.rkt"
         "../sql-core/sql-results.rkt"
         "../sql-core/sql-table.rkt"
         "../sql-core/sql-index.rkt"
         "../sql-core/sql-collation.rkt"
         "../sql-core/sql-enums.rkt"
         "../sql-core/sql-tree.rkt"
         "../sql-core/sql-scope.rkt"
         "../runtime/sql-rows.rkt"
         "../sql-core/sql-key-buffer.rkt"
         "../sql-core/sql-range.rkt"
         "../sql-core/sql-join.rkt"
         "../sql-core/sql-hash-join.rkt"
         "../sql-core/sql-plan-expr.rkt"
         "../sql-plan/sql-plan-base.rkt"
         "../sql-plan/sql-plan-ordered.rkt"
         "../sql-plan/sql-plan-pipeline.rkt"
         "sql-read-scan.rkt"
         "sql-exec-cache.rkt"
         "sql-scan-exec.rkt"
         "../sql-core/sql-functions.rkt"
         "../sql-core/sql-aggregate.rkt"
         "../sql-core/sql-aggregate-plan.rkt"
         "../runtime/aggregate-scan.rkt"
         "sql-agg-exec.rkt"
         "../sql-core/sql-eval.rkt"
         "../ext/ext-api.rkt"
         (only-in "../common/sql-text.rkt" sql-like? slice-cmp-nocase)
         (only-in "../sql-core/sql-scalar.rkt" sql-glob-nul?)
         (only-in "sql-control-plane.rkt" CpLookupColumn CpLookupKColumn sql-cp-decode-idx-key!)
         (only-in "../sql-core/sql-rich-types.rkt" SUBTYPE_ENUM))

(provide XsEvalExpr
         XsEvalWhere
         XsBoundLeaf
         XsCmpExprAff
         XsCheckInterrupt
         XsAllocScopeId
         XsSetError
         XsMarkIdxRowLookup
         XsPipeDecodeStep
         XsPipeCoerceBounds
         XsGetPoint
         XsTxIdxCollect
         xs-decode-table-row-into!
         sql-exec-ordered-scan!
         sql-exec-ordered-scan-obj!
         sql-exec-ordered-scan-tx!
         sql-exec-direct-base-scan!
         sql-exec-direct-base-scan-obj!
         sql-exec-direct-base-scan-tx!
         sql-exec-materialize-base!
         sql-exec-materialize-base-obj!
         sql-exec-materialize-base-tx!
         sql-exec-pipeline-scan!
         sql-exec-pipeline-scan-obj!
         sql-exec-pipeline-scan-tx!
         sql-exec-cached-pipeline!
         sql-exec-cached-pipeline-tx!
         sql-exec-dp-pk-match-row!
         sql-exec-dp-inlj-probe!
         sql-exec-dp-inlj-probe-tx!
         sql-exec-dp-stream-hash!
         sql-exec-dp-stream-hash-tx!
         sql-exec-agg-idx-blocks!
         sql-exec-agg-idx-blocks-obj!
         sql-exec-agg-idx-blocks-tx!
         sql-exec-agg-base-fallback!
         sql-exec-agg-base-fallback-obj!
         sql-exec-agg-base-fallback-tx!
         sql-exec-agg-cte-fallback!
         sql-exec-agg-cte-fallback-tx!)

(define-const XS_SQLITE_OK        : i32 0)
(define-const XS_SQLITE_ERROR     : i32 1)
(define-const XS_SQLITE_INTERRUPT : i32 9)
(define-const XS_SQLITE_CORRUPT   : i32 11)
(define-const XS_SQLITE_TOOBIG    : i32 18)
(define-const XS_INT64_MIN        : i64 -9223372036854775808)
(define-const XS_INT64_MAX        : i64 9223372036854775807)

(define-effect XsScanStop #:abort)

;; Evaluate an expression against scope `(cols[col-off .. col-off+ncols], row[0..nr], rowid, has-rowid, scope-id)`.
;; When `raw` is `#t`, invokes `eval-expr-raw`; otherwise `eval-expr`. Returns `#t` on OK.
(define-effect (XsEvalExpr [col-off : i32] [ncols : i32]
                           [e : (Ref SqlExpr)] [rowid : i64] [has-rowid : bool]
                           [row : (Ref (Slice SqlResultCell nr))] [nr : u64]
                           [scope-id : u64] [raw : bool]
                           [out : (Mut SqlResultCell)]) -> bool #:call)

;; Evaluate a WHERE predicate against scope. Returns 1 truthy, 0 false/null, -1 on error.
(define-effect (XsEvalWhere [col-off : i32] [ncols : i32]
                            [e : (Ref SqlExpr)] [rowid : i64] [has-rowid : bool]
                            [row : (Ref (Slice SqlResultCell nr))] [nr : u64]
                            [scope-id : u64]) -> i32 #:call)

;; Resolve a literal/param/bound-column leaf expression without side effects.
(define-effect (XsBoundLeaf [col-off : i32] [ncols : i32]
                            [e : (Ref SqlExpr)] [rowid : i64] [has-rowid : bool]
                            [row : (Ref (Slice SqlResultCell nr))] [nr : u64]
                            [scope-id : u64] [out : (Mut SqlResultCell)]) -> bool #:call)

;; Compare two values with expression affinity & collation against combined scope.
(define-effect (XsCmpExprAff [col-off : i32] [ncols : i32]
                             [a : (Ref SqlResultCell)] [ea : (Ref SqlExpr)]
                             [b : (Ref SqlResultCell)] [eb : (Ref SqlExpr)]
                             [row : (Ref (Slice SqlResultCell nr))] [nr : u64]
                             [scope-id : u64]) -> i32 #:call)

(define-effect (XsCheckInterrupt) -> bool #:call)
(define-effect (XsAllocScopeId) -> u64 #:call)
(define-effect (XsSetError [code : i32] [msg : (Ref (Slice u8 n))] [n : u64]) -> Unit #:call)
(define-effect (XsMarkIdxRowLookup) -> Unit #:call)

;; Pipeline per-step table hooks (bound to `tables[0..plan.count]` in `core_bridge.rkt`).
(define-effect (XsPipeDecodeStep [sk : i32] [key : i64]
                                 [raw : (Ref (Slice u8 rlen))] [rlen : u64]
                                 [mask : u64]
                                 [out : (Mut (Slice SqlResultCell w))] [w : u64]) -> bool #:call)

(define-effect (XsPipeCoerceBounds [sk : i32] [col : i32]
                                   [laff : u8] [raff : u8] [coll : u8] [desc : bool]
                                   [v : (Ref SqlResultCell)]
                                   [lo : (Mut SqlIndexKey)] [hi : (Mut SqlIndexKey)]) -> i32 #:call)

;; Transaction-mode point get & index-scan collection (avoids nested `Mut TxState` borrows).
(define-effect (XsGetPoint [tid : u32] [key : i64] [out : (Mut Bytes)]) -> i32 #:call)
(define-effect (XsTxIdxCollect [iid : u32] [tid : u32] [has-rowid : bool] [cid : i32]
                               [lo : (Ref Bytes)] [hi : (Ref Bytes)]
                               [keys : (Mut (Vec i64))] [vals : (Mut (Vec Bytes))]) -> i32 #:call)

;; ============================================================================
;; Local Helpers (0 unsafe)
;; ============================================================================

(define-fn (xs-err-lit! [code : i32] [lit : Bytes]) -> Unit
  #:effects (XsSetError)
  (let-view ([(s n) (bytes-slice lit)])
    (perform XsSetError code s n)))

(define-fn (xs-int-cell [x : i64]) -> SqlResultCell #:inline always
  (SqlResultCell SQLITE_INTEGER #f 0 #f (ValNum #:i x)
                 (vec-into-boxed-slice (vec-new #:types (u8)))))

(define-fn (xs-bit64 [idx : u64]) -> u64 #:inline always
  (if (< idx 64) (shl 1 (bitand idx 63)) 0))

(define-fn (xs-bv-cell-to-result [cell : (Ref BvCell)]
                                 [raw : (Ref (Slice u8 rlen))] [rlen : u64]) -> SqlResultCell
  (let ([tag (field cell tag)] [sub (field cell subtype)])
    (cond
      [(= tag SQLITE_INTEGER)
       (SqlResultCell SQLITE_INTEGER #f sub #f (ValNum #:i (field cell ival))
                      (vec-into-boxed-slice (vec-new #:types (u8))))]
      [(= tag SQLITE_FLOAT)
       (SqlResultCell SQLITE_FLOAT #f sub #f (ValNum #:f (field cell fval))
                      (vec-into-boxed-slice (vec-new #:types (u8))))]
      [(or (= tag SQLITE_TEXT) (= tag SQLITE_BLOB))
       (let ([off (field cell off)] [len (field cell len)])
         (if (and (<= off rlen) (<= len (- rlen off)))
             (let-view ([sp (sub-slice raw off len)])
               (let ([c (sql-result-copy tag sub sp len)])
                 (when (and (= tag SQLITE_TEXT) (= sub SUBTYPE_ENUM))
                   (set-field! c i (field cell ival)))
                 c))
             (sql-null-cell)))]
      [else (sql-null-cell)])))

(define-fn (xs-write-bv-cell! [out : (Mut (Slice SqlResultCell w))] [w : u64] [c : u64]
                              [bc : (Ref BvCell)]
                              [raw : (Ref (Slice u8 rlen))] [rlen : u64]) -> Unit
  #:inline always
  #:requires (< c w)
  (let ([tag (field bc tag)] [sub (field bc subtype)])
    (if (or (= tag SQLITE_INTEGER) (= tag SQLITE_FLOAT) (= tag SQLITE_NULL))
        (let ([plain (let-view ([old (slice-at out c)])
                       (let ([ot (field old tag)])
                         (or (= ot SQLITE_NULL) (= ot SQLITE_INTEGER) (= ot SQLITE_FLOAT))))])
          (if plain
              (let-view #:mut ([dst (slice-at out c)])
                (set-field! dst tag tag)
                (set-field! dst borrowed #f)
                (set-field! dst subtype sub)
                (set-field! dst raw #f)
                (cond
                  [(= tag SQLITE_INTEGER) (set-field! dst i (field bc ival))]
                  [(= tag SQLITE_FLOAT)   (set-field! dst f (field bc fval))]
                  [else (set-field! dst i 0)]))
              (slice-set! out c (xs-bv-cell-to-result bc raw rlen))))
        (slice-set! out c (xs-bv-cell-to-result bc raw rlen)))))

(define-fn (xs-clear-cell-if-nonnull! [out : (Mut (Slice SqlResultCell w))] [w : u64] [c : u64]) -> Unit
  #:inline always
  #:requires (< c w)
  (let ([need (let-view ([old (slice-at out c)]) (!= (field old tag) SQLITE_NULL))])
    (when need (slice-set! out c (sql-null-cell)))))

(define-fn (xs-decode-table-row-with-cells! [tm : (Ref SqlTable)] [rowid : i64]
                                            [raw : (Ref (Slice u8 rlen))] [rlen : u64]
                                            [col-mask : u64] [pk : i32] [nc : u64]
                                            [cells : (Mut (Slice BvCell cap))] [cap : u64]
                                            [out : (Mut (Slice SqlResultCell w))] [w : u64]) -> bool
  #:inline never
  #:requires (and (<= nc cap) (<= nc w))
  (var [slab : Bytes (bytes-empty)])
  (var [info : RecordInfo (RecordInfo -1 0 0 0 -1)])
  (let ([end (let-view #:mut ([dst (sub-slice cells 0 nc)])
               (bv-decode-record! raw rlen rowid pk col-mask 0 #f slab dst nc info))])
    (when (> end nc) (return #f))
    (with-view ([tcols tm -> cols])
      (let-view ([(tcs tcn) (vec-slice tcols)])
        (for-index ([c nc])
          (if (!= (bitand col-mask (xs-bit64 c)) 0)
              (if (or (< c end) (and (>= pk 0) (= c (zext u64 pk))))
                  (let-view ([bc (slice-at cells c)])
                    (xs-write-bv-cell! out w c bc raw rlen))
                  (if (< c tcn)
                      (let-view ([cm (slice-at tcs c)])
                        (if (field cm has-default)
                            (with-view ([dv cm -> default-val])
                              (slice-set! out c (sql-cell-clone dv)))
                            (xs-clear-cell-if-nonnull! out w c)))
                      (xs-clear-cell-if-nonnull! out w c)))
              (xs-clear-cell-if-nonnull! out w c)))))
    #t))

;; Direct zero-stack-array fast path for small numeric/NULL records (`nc <= 8`,
;; single-byte header & serial types). Returns: 1 = decoded, 0 = use general path, -1 = corrupt.
(define-fn (xs-decode-fast-numeric! [rowid : i64]
                                    [raw : (Ref (Slice u8 rlen))] [rlen : u64]
                                    [col-mask : u64] [pk : i32] [nc : u64]
                                    [out : (Mut (Slice SqlResultCell w))] [w : u64]) -> i32
  #:inline always
  #:requires (and (<= nc 8) (<= nc w))
  (when (< rlen 2) (return 0))
  (let ([hlen (zext u64 (slice-ref raw 0))])
    (when (or (< hlen 2) (>= hlen 128) (> hlen rlen)) (return 0))
    (let* ([all-mask (if (= nc 0) 0 (- (shl 1 nc) 1))]
           [clipped (bitand col-mask all-mask)]
           [pk-u (if (and (>= pk 0) (< (zext u64 pk) nc)) (zext u64 pk) nc)]
           [phys (if (< pk-u nc) (bitand clipped (bitnot (shl 1 pk-u))) clipped)])
      (when (and (< pk-u nc) (!= (bitand clipped (shl 1 pk-u)) 0))
        (let ([plain (let-view ([old (slice-at out pk-u)])
                       (let ([ot (field old tag)])
                         (or (= ot SQLITE_NULL) (= ot SQLITE_INTEGER) (= ot SQLITE_FLOAT))))])
          (unless plain (return 0)))
        (let-view #:mut ([dst (slice-at out pk-u)])
          (set-field! dst tag SQLITE_INTEGER)
          (set-field! dst borrowed #f)
          (set-field! dst subtype 0)
          (set-field! dst raw #f)
          (set-field! dst i rowid)))
      (let ([rc : i32
             (loop ([c : u64 0] [hp : u64 1] [body : u64 hlen] [bits : u64 phys])
               #:invariant (and (<= c nc) (<= hp hlen) (<= body rlen))
               (cond
                 [(= bits 0) 1]
                 [(or (>= c nc) (>= hp hlen)) 0]
                 [else
                  (let ([st (zext u64 (slice-ref raw hp))])
                    (if (or (>= st 128) (= st 10) (= st 11))
                        0
                        (let ([sz : u64
                               (if (< st 10)
                                   (switch st
                                     [0 0] [1 1] [2 2] [3 3] [4 4] [5 6] [6 8] [7 8] [else 0])
                                   (shr (- st 12) 1))])
                          (if (> sz (- rlen body))
                              -1
                              (if (!= (bitand bits 1) 0)
                                  (if (>= st 10)
                                      0
                                      (let ([plain (let-view ([old (slice-at out c)])
                                                     (let ([ot (field old tag)])
                                                       (or (= ot SQLITE_NULL) (= ot SQLITE_INTEGER) (= ot SQLITE_FLOAT))))])
                                        (if (not plain)
                                            0
                                            (begin
                                              (let-view #:mut ([dst (slice-at out c)])
                                                (set-field! dst borrowed #f)
                                                (set-field! dst subtype 0)
                                                (set-field! dst raw #f)
                                                (switch st
                                                  [0 (set-field! dst tag SQLITE_NULL)
                                                     (set-field! dst i 0)]
                                                  [1 (set-field! dst tag SQLITE_INTEGER)
                                                     (set-field! dst i (if (>= (- rlen body) 1) (sext i64 (sext i8 (slice-ref raw body))) 0))]
                                                  [2 (set-field! dst tag SQLITE_INTEGER)
                                                     (set-field! dst i (if (>= (- rlen body) 2) (sext i64 (sext i16 (load-be u16 raw body))) 0))]
                                                  [3 (set-field! dst tag SQLITE_INTEGER)
                                                     (if (>= (- rlen body) 3)
                                                         (let* ([b0 (zext u32 (slice-ref raw body))]
                                                                [b1 (zext u32 (slice-ref raw (+! body 1)))]
                                                                [b2 (zext u32 (slice-ref raw (+! body 2)))]
                                                                [u0 (bitor (shl b0 16) (bitor (shl b1 8) b2))]
                                                                [u  (if (!= (bitand u0 #x800000) 0) (bitor u0 #xFF000000) u0)])
                                                           (set-field! dst i (sext i64 (sext i32 u))))
                                                         (set-field! dst i 0))]
                                                  [4 (set-field! dst tag SQLITE_INTEGER)
                                                     (set-field! dst i (if (>= (- rlen body) 4) (sext i64 (sext i32 (load-be u32 raw body))) 0))]
                                                  [5 (set-field! dst tag SQLITE_INTEGER)
                                                     (if (>= (- rlen body) 6)
                                                         (let* ([hi (zext u64 (load-be u16 raw body))]
                                                                [lo (zext u64 (load-be u32 raw (+! body 2)))]
                                                                [u0 (bitor (shl hi 32) lo)]
                                                                [u  (if (!= (bitand u0 #x800000000000) 0) (bitor u0 #xFFFF000000000000) u0)])
                                                           (set-field! dst i (sext i64 u)))
                                                         (set-field! dst i 0))]
                                                  [6 (set-field! dst tag SQLITE_INTEGER)
                                                     (set-field! dst i (if (>= (- rlen body) 8) (sext i64 (load-be u64 raw body)) 0))]
                                                  [7 (set-field! dst tag SQLITE_FLOAT)
                                                     (set-field! dst f (if (>= (- rlen body) 8) (bits->f64 (load-be u64 raw body)) 0.0))]
                                                  [8 (set-field! dst tag SQLITE_INTEGER)
                                                     (set-field! dst i 0)]
                                                  [else
                                                     (set-field! dst tag SQLITE_INTEGER)
                                                     (set-field! dst i 1)]))
                                              (recur (+! c 1) (+! hp 1) (+! body sz) (shr bits 1))))))
                                  (recur (+! c 1) (+! hp 1) (+! body sz) (shr bits 1)))))))]))])
        (when (= rc 1)
          (when (!= clipped all-mask)
            (for-index ([c nc])
              (when (= (bitand clipped (shl 1 c)) 0)
                (xs-clear-cell-if-nonnull! out w c)))))
        rc))))

;; Decode a table record directly into a caller-provided mutable slice `out[0..nc]`.
(define-fn (xs-decode-table-row-into! [tm : (Ref SqlTable)] [rowid : i64]
                                      [raw : (Ref (Slice u8 rlen))] [rlen : u64]
                                      [col-mask : u64]
                                      [out : (Mut (Slice SqlResultCell w))] [w : u64]) -> bool
  (let ([nc-i (field (field tm layout) ncols)]
        [pk   (field (field tm layout) int-pk-col)])
    (when (or (< nc-i 0) (> nc-i 64)) (return #f))
    (let ([nc (zext u64 nc-i)])
      (when (> nc w) (return #f))
      (when (<= nc 8)
        (let ([frc (xs-decode-fast-numeric! rowid raw rlen col-mask pk nc out w)])
          (when (!= frc 0) (return (> frc 0)))))
      (cond
        [(<= nc 4)
         (var [cells : (Array BvCell 4) (array-repeat (bv-cell-null) 4)])
         (let-view #:mut ([cs (array-slice cells)])
           (xs-decode-table-row-with-cells! tm rowid raw rlen col-mask pk nc cs 4 out w))]
        [(<= nc 8)
         (var [cells : (Array BvCell 8) (array-repeat (bv-cell-null) 8)])
         (let-view #:mut ([cs (array-slice cells)])
           (xs-decode-table-row-with-cells! tm rowid raw rlen col-mask pk nc cs 8 out w))]
        [else
         (var [cells : (Array BvCell 64) (array-repeat (bv-cell-null) 64)])
         (let-view #:mut ([cs (array-slice cells)])
           (xs-decode-table-row-with-cells! tm rowid raw rlen col-mask pk nc cs 64 out w))]))))

;; Zero-copy single-column LIKE/GLOB pre-filter evaluated directly against raw record bytes.
(define-struct XsRawLikeFilter
  [col  : i32]
  [glob : bool]
  [neg  : bool]
  [pat  : Bytes])

(define-fn (xs-raw-like-none) -> XsRawLikeFilter
  (XsRawLikeFilter -1 #f #f (bytes-empty)))

(define-fn (xs-plan-raw-like-filter [tm : (Ref SqlTable)]
                                    [preds : (Ref (Slice (OptionalBox SqlExpr) np))] [np : u64]
                                    [ids : (Ref (Slice i32 n-res))] [n-res : u64]
                                    [params : (Ref (Slice SqlResultCell nparams))] [nparams : u64]
                                    [has-outer : bool]) -> XsRawLikeFilter
  (when (or has-outer (!= n-res 1)) (return (xs-raw-like-none)))
  (let ([pi (slice-ref ids 0)])
    (when (or (< pi 0) (>= (zext u64 pi) np)) (return (xs-raw-like-none)))
    (let-view ([ob (slice-at preds (zext u64 pi))])
      (let-view ([(es en) (optional-box-view ob)])
        (when (= en 0) (return (xs-raw-like-none)))
        (let-view ([e (slice-at es 0)])
          (let ([k (field e kind)])
            (when (or (and (!= k EXPR_LIKE) (!= k EXPR_GLOB))
                      (not (box-empty? (field e c))))
              (return (xs-raw-like-none)))
            (use-view [(xa ca) (optional-box-view (field e a))]
                      [(xb cb) (optional-box-view (field e b))])
            (when (or (= ca 0) (= cb 0)) (return (xs-raw-like-none)))
            (let-view ([ea (slice-at xa 0)] [eb (slice-at xb 0)])
              (when (or (!= (field ea kind) EXPR_COL)
                        (cstring-null? (field ea col)))
                (return (xs-raw-like-none)))
              (when (not (cstring-null? (field ea tbl)))
                (let ([tok (with-view ([tname tm -> name])
                             (let-view ([(tn tl) (bytes-slice tname)] [(et el) (cstring-view (field ea tbl))])
                               (and (= tl el) (= (slice-cmp-nocase tn et tl) 0))))])
                  (when (not tok) (return (xs-raw-like-none)))))
              (let ([ci (let-view ([(cs cn) (cstring-view (field ea col))])
                          (sql-table-column tm cs cn))]
                    [nc-i (field (field tm layout) ncols)]
                    [ipk (field (field tm layout) int-pk-col)])
                (when (or (< ci 0) (>= ci nc-i) (= ci ipk))
                  (return (xs-raw-like-none)))
                (let ([bk (field eb kind)])
                  (cond
                    [(= bk EXPR_LIT)
                     (with-view ([lit eb -> lit])
                       (if (and (= (field lit tag) SQLITE_TEXT) (= (field lit subtype) 0))
                           (let-view ([(ps pn) (sql-cell-bytes lit)])
                             (XsRawLikeFilter ci (= k EXPR_GLOB) (field e negated) (bytes-from-slice ps pn)))
                           (xs-raw-like-none)))]
                    [(= bk EXPR_PARAM)
                     (let ([idx (field eb param-idx)])
                       (if (and (>= idx 1) (<= (zext u64 idx) nparams))
                           (let-view ([pv (slice-at params (- (zext u64 idx) 1))])
                             (if (and (= (field pv tag) SQLITE_TEXT) (= (field pv subtype) 0))
                                 (let-view ([(ps pn) (sql-cell-bytes pv)])
                                   (XsRawLikeFilter ci (= k EXPR_GLOB) (field e negated) (bytes-from-slice ps pn)))
                                 (xs-raw-like-none)))
                           (xs-raw-like-none)))]
                    [else (xs-raw-like-none)]))))))))))

;; Returns: 1 = match, -1 = reject, 0 = unknown (fallback to full decode + evaluator).
(define-fn (xs-match-raw-like [flt : (Ref XsRawLikeFilter)]
                              [raw : (Ref (Slice u8 rlen))] [rlen : u64]) -> i32
  #:inline always
  (let ([ci (field flt col)])
    (when (< ci 0) (return 0))
    (var [scratch : Bytes (bytes-empty)])
    (let ([v (bv-decode-table-column! raw rlen 0 (zext u64 ci) scratch)])
      (when (or (!= (field v tag) SQLITE_TEXT) (!= (field v subtype) 0)) (return 0))
      (let ([off (field v off)] [vl (field v len)])
        (if (and (<= off rlen) (<= vl (- rlen off)))
            (let-view ([sv (sub-slice raw off vl)]
                       [(ps pn) (bytes-slice (field flt pat))])
              (let ([ok (if (field flt glob)
                            (sql-glob-nul? sv vl ps pn)
                            (sql-like? sv vl ps pn -1))])
                (if (!= ok (field flt neg)) 1 -1)))
            0)))))

(define-fn (xs-decode-idx-key-into! [enums : (Ref SqlEnums)] [tm : (Ref SqlTable)] [tid : u32]
                                    [im : (Ref SqlIndex)] [rowid : i64]
                                    [raw : (Ref (Slice u8 rlen))] [rlen : u64]
                                    [col-mask : u64]
                                    [out : (Mut (Slice SqlResultCell w))] [w : u64]) -> i32
  #:effects (CpLookupColumn CpLookupKColumn XsMarkIdxRowLookup)
  (var [bcells : (Array BvCell 64) (array-repeat (bv-cell-null) 64)])
  (var [bmask : u64 0])
  (var [any-owned : bool #f])
  (var [row-lookup : bool #f])
  (let ([rc (let-view #:mut ([bs (array-slice bcells)])
              (sql-cp-decode-idx-key! enums tm tid im rowid raw rlen col-mask #f
                                      out w bs 64 bmask any-owned row-lookup))])
    (when row-lookup (perform XsMarkIdxRowLookup))
    rc))

(define-fn (xs-init-row-buf! [buf : (Mut (Vec SqlResultCell))] [n : u64]) -> Unit
  (vec-clear! buf)
  (vec-reserve! buf n)
  (for-index ([_i n]) (vec-push! buf (sql-null-cell))))

(define-fn (xs-eval-indexed-preds [preds : (Ref (Slice (OptionalBox SqlExpr) np))] [np : u64]
                                  [ids : (Ref (Slice i32 n-res))] [n-res : u64]
                                  [col-off : i32] [ncols : i32]
                                  [rowid : i64] [has-rowid : bool]
                                  [row : (Ref (Slice SqlResultCell nr))] [nr : u64]
                                  [scope-id : u64]) -> i32
  #:effects (XsEvalWhere)
  (for-index ([i n-res])
    (let ([pi (slice-ref ids i)])
      (when (and (>= pi 0) (< (zext u64 pi) np))
        (let-view ([ob (slice-at preds (zext u64 pi))])
          (let-view ([(es en) (optional-box-view ob)])
            (when (> en 0)
              (let-view ([e (slice-at es 0)])
                (let ([rc (perform XsEvalWhere col-off ncols e rowid has-rowid row nr scope-id)])
                  (when (<= rc 0) (return rc))))))))))
  1)

(define-fn (xs-eval-pred-list [preds : (Ref (Slice (OptionalBox SqlExpr) np))] [np : u64]
                              [col-off : i32] [ncols : i32]
                              [rowid : i64] [has-rowid : bool]
                              [row : (Ref (Slice SqlResultCell nr))] [nr : u64]
                              [scope-id : u64]) -> i32
  #:effects (XsEvalWhere)
  (for-index ([i np])
    (let-view ([ob (slice-at preds i)])
      (let-view ([(es en) (optional-box-view ob)])
        (when (> en 0)
          (let-view ([e (slice-at es 0)])
            (let ([rc (perform XsEvalWhere col-off ncols e rowid has-rowid row nr scope-id)])
              (when (<= rc 0) (return rc))))))))
  1)

(define-fn (xs-fill-comb! [comb : (Mut (Vec SqlResultCell))]
                          [left : (Ref SqlResultRows)] [lr : u64]
                          [rvals : (Ref (Slice SqlResultCell rnc))] [rnc : u64]) -> bool
  (with-view ([lrows left -> rows])
    (let-view ([(lxs ln) (vec-slice lrows)])
      (when (>= lr ln) (return #f))
      (let-view ([lrow (slice-at lxs lr)])
        (with-view ([lvs lrow -> values])
          (let-view ([(ls lw) (boxed-slice-view lvs)])
            (vec-clear! comb)
            (vec-reserve! comb (+ lw rnc))
            (for-index ([i lw])
              (let-view ([v (slice-at ls i)])
                (vec-push! comb (sql-cell-clone v))))
            (for-index ([k rnc])
              (let-view ([v (slice-at rvals k)])
                (vec-push! comb (sql-cell-clone v))))
            #t))))))

;; ============================================================================
;; 1. Ordered Offset/Limit Projection Scan (`projection.brk`)
;; ============================================================================

(define-fn (xs-ordered-emit-proj! [nc-i : i32] [has-rowid : bool] [scope-id : u64]
                                  [projs : (Ref (Slice SqlProjected np))]
                                  [direct-cols : (Ref (Slice i32 np))] [np : u64]
                                  [row-buf : (Ref (Vec SqlResultCell))]
                                  [key : i64]
                                  [out : (Mut SqlResultRows)]
                                  [err : (Mut i32)]) -> bool
  #:effects (XsEvalExpr)
  (var [cells : (Vec SqlResultCell) (vec-with-cap #:types (SqlResultCell) np)])
  (let-view ([(rs rn) (vec-slice row-buf)])
    (for-index ([p np])
      (let ([dc (slice-ref direct-cols p)])
        (cond
          [(and (>= dc 0) (< (zext u64 dc) rn))
           (let-view ([cv (slice-at rs (zext u64 dc))])
             (vec-push! cells (sql-cell-clone cv)))]
          [(= dc -2)
           (vec-push! cells (xs-int-cell key))]
          [else
           (let-view ([pr (slice-at projs p)])
             (with-view ([eb pr -> expr])
               (let-view ([(es en) (optional-box-view eb)])
                 (if (= en 0)
                     (vec-push! cells (sql-null-cell))
                     (let-view ([e (slice-at es 0)])
                       (var [val : SqlResultCell (sql-null-cell)])
                       (unless (perform XsEvalExpr 0 nc-i e key has-rowid rs rn scope-id #f val)
                         (mut-set! err XS_SQLITE_ERROR)
                         (return #f))
                       (vec-push! cells val))))))]))))
  (var [orow : SqlResultRow (SqlResultRow (vec-into-boxed-slice cells) key has-rowid)])
  (sql-results-push! out orow)
  #t)

(define-fn (xs-ordered-on-table-row! [tm : (Ref SqlTable)]
                                     [col-mask : u64] [scope-id : u64]
                                     [projs : (Ref (Slice SqlProjected np))]
                                     [direct-cols : (Ref (Slice i32 np))] [np : u64]
                                     [row-buf : (Mut (Vec SqlResultCell))]
                                     [out : (Mut SqlResultRows)]
                                     [err : (Mut i32)]
                                     [key : i64] [buf : (Ref Bytes)] [off : u64] [len : u64]) -> bool
  #:effects (XsEvalExpr XsCheckInterrupt XsSetError)
  (when (!= (deref err) XS_SQLITE_OK) (return #f))
  (let ([nrows (with-view ([rv out -> rows]) (vec-len rv))])
    (when (and (= (bitand nrows 63) 0) (perform XsCheckInterrupt))
      (mut-set! err XS_SQLITE_INTERRUPT)
      (return #f)))
  (let ([nc-i (field (field tm layout) ncols)])
    (when (or (<= nc-i 0) (> nc-i 64))
      (mut-set! err XS_SQLITE_CORRUPT)
      (xs-err-lit! XS_SQLITE_CORRUPT (bytes-lit "corrupt record"))
      (return #f))
    (let-view ([(bs bn) (bytes-slice buf)])
      (when (or (> off bn) (> len (- bn off)))
        (mut-set! err XS_SQLITE_CORRUPT)
        (xs-err-lit! XS_SQLITE_CORRUPT (bytes-lit "corrupt record"))
        (return #f))
      (let-view ([raw (sub-slice bs off len)])
        (let ([dok (let-view #:mut ([(rs rn) (vec-mut-slice row-buf)])
                     (xs-decode-table-row-into! tm key raw len col-mask rs rn))])
          (unless dok
            (mut-set! err XS_SQLITE_CORRUPT)
            (xs-err-lit! XS_SQLITE_CORRUPT (bytes-lit "corrupt record"))
            (return #f)))))
    (xs-ordered-emit-proj! nc-i (= (field (field tm layout) without-rowid) 0)
                           scope-id projs direct-cols np row-buf key out err)))

(define-fn (xs-ordered-on-idx-key! [enums : (Ref SqlEnums)] [tm : (Ref SqlTable)] [tid : u32]
                                   [im : (Ref SqlIndex)] [has-im : bool]
                                   [col-mask : u64] [scope-id : u64]
                                   [projs : (Ref (Slice SqlProjected np))]
                                   [direct-cols : (Ref (Slice i32 np))] [np : u64]
                                   [row-buf : (Mut (Vec SqlResultCell))]
                                   [out : (Mut SqlResultRows)]
                                   [err : (Mut i32)]
                                   [key : i64] [buf : (Ref Bytes)] [off : u64] [len : u64]
                                   [covering : bool]) -> bool
  #:effects (CpLookupColumn CpLookupKColumn XsMarkIdxRowLookup XsEvalExpr XsCheckInterrupt XsSetError)
  (when (not (and covering has-im))
    (return (xs-ordered-on-table-row! tm col-mask scope-id projs direct-cols np row-buf out err key buf off len)))
  (when (!= (deref err) XS_SQLITE_OK) (return #f))
  (let ([nrows (with-view ([rv out -> rows]) (vec-len rv))])
    (when (and (= (bitand nrows 63) 0) (perform XsCheckInterrupt))
      (mut-set! err XS_SQLITE_INTERRUPT)
      (return #f)))
  (let ([nc-i (field (field tm layout) ncols)])
    (when (or (<= nc-i 0) (> nc-i 64))
      (mut-set! err XS_SQLITE_CORRUPT)
      (xs-err-lit! XS_SQLITE_CORRUPT (bytes-lit "corrupt index key"))
      (return #f))
    (let-view ([(bs bn) (bytes-slice buf)])
      (when (or (> off bn) (> len (- bn off)))
        (mut-set! err XS_SQLITE_CORRUPT)
        (xs-err-lit! XS_SQLITE_CORRUPT (bytes-lit "corrupt index key"))
        (return #f))
      (let-view ([raw (sub-slice bs off len)])
        (let ([drc (let-view #:mut ([(rs rn) (vec-mut-slice row-buf)])
                     (xs-decode-idx-key-into! enums tm tid im key raw len col-mask rs rn))])
          (when (!= drc XS_SQLITE_OK)
            (mut-set! err drc)
            (xs-err-lit! drc (bytes-lit "corrupt index key"))
            (return #f)))))
    (xs-ordered-emit-proj! nc-i (= (field (field tm layout) without-rowid) 0)
                           scope-id projs direct-cols np row-buf key out err)))

(define-fn (sql-exec-ordered-scan! [eng : (Ref DbEngine)]
                                   [enums : (Ref SqlEnums)] [tm : (Ref SqlTable)] [tid : u32]
                                   [im : (Ref SqlIndex)] [has-im : bool] [iid : u32]
                                   [path : (Ref SqlOrderedPlan)]
                                   [low : (Ref SqlIndexKey)] [high : (Ref SqlIndexKey)]
                                   [projs : (Ref (Slice SqlProjected np))]
                                   [direct-cols : (Ref (Slice i32 np))] [np : u64]
                                   [scope-id : u64]
                                   [out : (Mut SqlResultRows)]) -> i32
  #:effects (CpLookupColumn CpLookupKColumn XsMarkIdxRowLookup XsEvalExpr XsCheckInterrupt XsSetError)
  (when (or (= (field path limit) 0) (field path empty)) (return XS_SQLITE_OK))
  (let ([nc-i (field (field tm layout) ncols)]
        [col-mask (field path mask)]
        [covering (and (field path covering) has-im)])
    (var [row-buf : (Vec SqlResultCell) (vec-new #:types (SqlResultCell))])
    (xs-init-row-buf! row-buf (if (> nc-i 0) (zext u64 nc-i) 0))
    (var [err : i32 XS_SQLITE_OK])
    (var [read-ok : bool #t])
    (handle
      (handle
        (ignore (sql-read-ordered eng tid iid path low high))
        [(EmitKvSpan k buf off len)
         (unless (xs-ordered-on-table-row! tm col-mask scope-id projs direct-cols np
                                           row-buf out err k buf off len)
           (perform XsScanStop))]
        [(KEmitKeySpan buf off len k)
         (unless (xs-ordered-on-idx-key! enums tm tid im has-im col-mask scope-id projs direct-cols np
                                         row-buf out err k buf off len covering)
           (perform XsScanStop))])
      [(TableNotFound) (set! read-ok #f)]
      [(XsScanStop) (void)])
    (when (not read-ok)
      (sql-results-drop! out)
      (xs-err-lit! XS_SQLITE_ERROR (bytes-lit "ordered offset scan error"))
      (return XS_SQLITE_ERROR))
    (when (!= err XS_SQLITE_OK)
      (sql-results-drop! out)
      (return err))
    XS_SQLITE_OK))

(define-fn (sql-exec-ordered-scan-obj! [eng : (Ref DbEngine)]
                                       [enums : (Ref SqlEnums)] [tm : (Ref SqlTable)] [tid : u32]
                                       [im : (Ref SqlIndex)] [has-im : bool] [iid : u32]
                                       [path : (Ref SqlOrderedPlan)]
                                       [low : (Ref SqlIndexKey)] [high : (Ref SqlIndexKey)]
                                       [projs : (Ref (Slice SqlProjected np))]
                                       [direct-cols : (Ref (Slice i32 np))] [np : u64]
                                       [scope-id : u64]
                                       [out : (Mut SqlResultRows)]) -> i32
  #:effects (CpLookupColumn CpLookupKColumn XsMarkIdxRowLookup XsEvalExpr XsCheckInterrupt XsSetError)
  (when (or (= (field path limit) 0) (field path empty)) (return XS_SQLITE_OK))
  (let ([nc-i (field (field tm layout) ncols)]
        [col-mask (field path mask)]
        [covering (and (field path covering) has-im)])
    (var [row-buf : (Vec SqlResultCell) (vec-new #:types (SqlResultCell))])
    (xs-init-row-buf! row-buf (if (> nc-i 0) (zext u64 nc-i) 0))
    (var [err : i32 XS_SQLITE_OK])
    (var [read-ok : bool #t])
    (handle
      (handle
        (ignore (sql-read-ordered-obj eng tid iid path low high))
        [(EmitKvSpan k buf off len)
         (unless (xs-ordered-on-table-row! tm col-mask scope-id projs direct-cols np
                                           row-buf out err k buf off len)
           (perform XsScanStop))]
        [(KEmitKeySpan buf off len k)
         (unless (xs-ordered-on-idx-key! enums tm tid im has-im col-mask scope-id projs direct-cols np
                                         row-buf out err k buf off len covering)
           (perform XsScanStop))])
      [(TableNotFound) (set! read-ok #f)]
      [(XsScanStop) (void)])
    (when (not read-ok)
      (sql-results-drop! out)
      (xs-err-lit! XS_SQLITE_ERROR (bytes-lit "ordered offset scan error"))
      (return XS_SQLITE_ERROR))
    (when (!= err XS_SQLITE_OK)
      (sql-results-drop! out)
      (return err))
    XS_SQLITE_OK))

(define-fn (sql-exec-ordered-scan-tx! [tx : (Mut TxState)]
                                      [enums : (Ref SqlEnums)] [tm : (Ref SqlTable)] [tid : u32]
                                      [im : (Ref SqlIndex)] [has-im : bool] [iid : u32]
                                      [path : (Ref SqlOrderedPlan)]
                                      [low : (Ref SqlIndexKey)] [high : (Ref SqlIndexKey)]
                                      [projs : (Ref (Slice SqlProjected np))]
                                      [direct-cols : (Ref (Slice i32 np))] [np : u64]
                                      [scope-id : u64]
                                      [out : (Mut SqlResultRows)]) -> i32
  #:effects (CpLookupColumn CpLookupKColumn XsMarkIdxRowLookup XsEvalExpr XsCheckInterrupt XsSetError)
  (when (or (= (field path limit) 0) (field path empty)) (return XS_SQLITE_OK))
  (let ([nc-i (field (field tm layout) ncols)]
        [col-mask (field path mask)]
        [covering (and (field path covering) has-im)])
    (var [row-buf : (Vec SqlResultCell) (vec-new #:types (SqlResultCell))])
    (xs-init-row-buf! row-buf (if (> nc-i 0) (zext u64 nc-i) 0))
    (var [err : i32 XS_SQLITE_OK])
    (var [read-ok : bool #t])
    (handle
      (handle
        (ignore (sql-read-ordered-tx! tx tid iid path low high))
        [(EmitKvSpan k buf off len)
         (ignore (xs-ordered-on-table-row! tm col-mask scope-id projs direct-cols np
                                           row-buf out err k buf off len))]
        [(KEmitKeySpan buf off len k)
         (ignore (xs-ordered-on-idx-key! enums tm tid im has-im col-mask scope-id projs direct-cols np
                                         row-buf out err k buf off len covering))])
      [(TableNotFound) (set! read-ok #f)])
    (when (not read-ok)
      (sql-results-drop! out)
      (xs-err-lit! XS_SQLITE_ERROR (bytes-lit "ordered offset scan error"))
      (return XS_SQLITE_ERROR))
    (when (!= err XS_SQLITE_OK)
      (sql-results-drop! out)
      (return err))
    XS_SQLITE_OK))

;; ============================================================================
;; 2. Direct Single-Table Projection Scan (`direct.brk`)
;; ============================================================================

(define-fn (xs-direct-emit-row! [items : (Ref (Slice SqlItem ni))]
                                [direct-cols : (Ref (Slice i32 ni))] [ni : u64]
                                [nc-i : i32] [has-rowid : bool] [scope-id : u64] [row-limit : u64]
                                [row-buf : (Ref (Vec SqlResultCell))]
                                [key : i64]
                                [out : (Mut SqlResultRows)]
                                [err : (Mut i32)] [stop : (Mut bool)]) -> bool
  #:effects (XsEvalExpr)
  (var [cells : (Vec SqlResultCell) (vec-with-cap #:types (SqlResultCell) ni)])
  (let-view ([(rs rn) (vec-slice row-buf)])
    (for-index ([p ni])
      (let ([dc (slice-ref direct-cols p)])
        (cond
          [(and (>= dc 0) (< (zext u64 dc) rn))
           (let-view ([cv (slice-at rs (zext u64 dc))])
             (vec-push! cells (sql-cell-clone cv)))]
          [(= dc -2)
           (vec-push! cells (xs-int-cell key))]
          [else
           (let-view ([it (slice-at items p)])
             (with-view ([eb it -> expr])
               (let-view ([(es en) (optional-box-view eb)])
                 (if (= en 0)
                     (vec-push! cells (sql-null-cell))
                     (let-view ([e (slice-at es 0)])
                       (var [val : SqlResultCell (sql-null-cell)])
                       (unless (perform XsEvalExpr 0 nc-i e key has-rowid rs rn scope-id #f val)
                         (mut-set! err XS_SQLITE_ERROR)
                         (return #f))
                       (vec-push! cells val))))))]))))
  (var [orow : SqlResultRow (SqlResultRow (vec-into-boxed-slice cells) key has-rowid)])
  (sql-results-push! out orow)
  (let ([nrows (with-view ([rv out -> rows]) (vec-len rv))])
    (when (>= nrows row-limit) (mut-set! stop #t)))
  #t)

(define-fn (xs-direct-scalar-visit! #:forall (P)
                                    [cache : (Mut (SqlExecCache P))] [has-cache : bool]
                                    [preds : (Ref (Slice (OptionalBox SqlExpr) np))] [np : u64]
                                    [ids : (Ref (Slice i32 n-res))] [n-res : u64]
                                    [build-side : (Mut i32)] [nc-i : i32] [has-rowid : bool]
                                    [row : (Ref (Slice SqlResultCell rn))] [rn : u64]
                                    [key : i64] [scope-id : u64]
                                    [err : (Mut i32)]) -> bool
  #:effects (XsEvalExpr)
  (let ([bs (deref build-side)])
    (when (or (= bs 0) (not has-cache) (= n-res 0)) (return #t))
    (let ([pi (slice-ref ids 0)])
      (when (or (< pi 0) (>= (zext u64 pi) np)) (return #t))
      (let-view ([pb (slice-at preds (zext u64 pi))])
        (let-view ([(ps pn) (optional-box-view pb)])
          (when (= pn 0) (return #t))
          (let-view ([pred (slice-at ps 0)])
            (var [v : SqlResultCell (sql-null-cell)])
            (let ([ok
                   (if (= bs 1)
                       (with-view ([ea pred -> a])
                         (let-view ([(as an) (optional-box-view ea)])
                           (if (> an 0)
                               (let-view ([e (slice-at as 0)])
                                 (perform XsEvalExpr 0 nc-i e key has-rowid row rn scope-id #t v))
                               #t)))
                       (with-view ([eb pred -> b])
                         (let-view ([(bs2 bn2) (optional-box-view eb)])
                           (if (> bn2 0)
                               (let-view ([e (slice-at bs2 0)])
                                 (perform XsEvalExpr 0 nc-i e key has-rowid row rn scope-id #t v))
                               #t))))])
              (unless ok
                (mut-set! err XS_SQLITE_ERROR)
                (return #f))
              (let ([rc (sql-scalar-index-visit! cache key v)])
                (when (= rc 2)
                  (mut-set! build-side 0)
                  (return #t))
                (= rc 1)))))))))

(define-fn (xs-direct-on-idx-key! [enums : (Ref SqlEnums)] [tm : (Ref SqlTable)] [tid : u32]
                                  [im : (Ref SqlIndex)] [has-im : bool]
                                  [where-mask : u64] [proj-mask : u64]
                                  [preds : (Ref (Slice (OptionalBox SqlExpr) np))] [np : u64]
                                  [ids : (Ref (Slice i32 n-res))] [n-res : u64]
                                  [items : (Ref (Slice SqlItem ni))]
                                  [direct-cols : (Ref (Slice i32 ni))] [ni : u64]
                                  [scope-id : u64] [row-limit : u64]
                                  [row-buf : (Mut (Vec SqlResultCell))]
                                  [out : (Mut SqlResultRows)]
                                  [err : (Mut i32)] [stop : (Mut bool)]
                                  [key : i64] [buf : (Ref Bytes)] [off : u64] [len : u64]) -> bool
  #:effects (CpLookupColumn CpLookupKColumn XsMarkIdxRowLookup XsEvalExpr XsEvalWhere XsSetError)
  (when (or (!= (deref err) XS_SQLITE_OK) (deref stop)) (return #f))
  (let ([nc-i (field (field tm layout) ncols)]
        [has-rowid (= (field (field tm layout) without-rowid) 0)]
        [need-mask (bitor where-mask proj-mask)])
    (when (and (!= need-mask 0) has-im)
      (let-view ([(bs bn) (bytes-slice buf)])
        (when (or (> off bn) (> len (- bn off)))
          (mut-set! err XS_SQLITE_CORRUPT)
          (xs-err-lit! XS_SQLITE_CORRUPT (bytes-lit "corrupt index key"))
          (return #f))
        (let-view ([raw (sub-slice bs off len)])
          (let ([drc (let-view #:mut ([(rs rn) (vec-mut-slice row-buf)])
                       (xs-decode-idx-key-into! enums tm tid im key raw len need-mask rs rn))])
            (when (!= drc XS_SQLITE_OK)
              (mut-set! err drc)
              (xs-err-lit! drc (bytes-lit "corrupt index key"))
              (return #f))))))
    (when (> n-res 0)
      (let ([keep (let-view ([(rs rn) (vec-slice row-buf)])
                    (xs-eval-indexed-preds preds np ids n-res 0 nc-i key has-rowid rs rn scope-id))])
        (when (< keep 0) (mut-set! err XS_SQLITE_ERROR) (return #f))
        (when (= keep 0) (return #t))))
    (ignore (xs-direct-emit-row! items direct-cols ni nc-i has-rowid scope-id row-limit row-buf key out err stop))
    (and (= (deref err) XS_SQLITE_OK) (not (deref stop)))))

(define-fn (xs-direct-on-row! #:forall (P)
                              [tm : (Ref SqlTable)]
                              [where-mask : u64] [proj-mask : u64]
                              [cache : (Mut (SqlExecCache P))] [has-cache : bool]
                              [build-side : (Mut i32)]
                              [preds : (Ref (Slice (OptionalBox SqlExpr) np))] [np : u64]
                              [ids : (Ref (Slice i32 n-res))] [n-res : u64]
                              [items : (Ref (Slice SqlItem ni))]
                              [direct-cols : (Ref (Slice i32 ni))] [ni : u64]
                              [scope-id : u64] [row-limit : u64]
                              [row-buf : (Mut (Vec SqlResultCell))]
                              [out : (Mut SqlResultRows)]
                              [err : (Mut i32)] [stop : (Mut bool)]
                              [key : i64] [buf : (Ref Bytes)] [off : u64] [len : u64]) -> bool
  #:effects (XsEvalExpr XsEvalWhere XsCheckInterrupt XsSetError)
  (when (or (!= (deref err) XS_SQLITE_OK) (deref stop)) (return #f))
  (let ([nrows (with-view ([rv out -> rows]) (vec-len rv))])
    (when (and (= (bitand nrows 63) 0) (perform XsCheckInterrupt))
      (mut-set! err XS_SQLITE_INTERRUPT)
      (return #f)))
  (let* ([nc-i (field (field tm layout) ncols)]
         [has-rowid (= (field (field tm layout) without-rowid) 0)]
         [need-two-phase (and (> n-res 0) (!= (bitand proj-mask (bitnot where-mask)) 0))]
         [first-mask (if need-two-phase where-mask (bitor where-mask proj-mask))])
    (let-view ([(bs bn) (bytes-slice buf)])
      (when (or (> off bn) (> len (- bn off)))
        (mut-set! err XS_SQLITE_CORRUPT)
        (xs-err-lit! XS_SQLITE_CORRUPT (bytes-lit "corrupt record"))
        (return #f))
      (let-view ([raw (sub-slice bs off len)])
        (when (!= first-mask 0)
          (let ([dok (let-view #:mut ([(rs rn) (vec-mut-slice row-buf)])
                       (xs-decode-table-row-into! tm key raw len first-mask rs rn))])
            (unless dok
              (mut-set! err XS_SQLITE_CORRUPT)
              (xs-err-lit! XS_SQLITE_CORRUPT (bytes-lit "corrupt record"))
              (return #f))))
        (when (> n-res 0)
          (when (!= (deref build-side) 0)
            (let ([vis-ok (let-view ([(rs rn) (vec-slice row-buf)])
                            (xs-direct-scalar-visit! cache has-cache preds np ids n-res
                                                     build-side nc-i has-rowid rs rn key scope-id err))])
              (unless vis-ok (return (= (deref err) XS_SQLITE_OK)))))
          (let ([keep (let-view ([(rs rn) (vec-slice row-buf)])
                        (xs-eval-indexed-preds preds np ids n-res 0 nc-i key has-rowid rs rn scope-id))])
            (when (< keep 0) (mut-set! err XS_SQLITE_ERROR) (return #f))
            (when (= keep 0) (return #t)))
          (when need-two-phase
            (let ([dok (let-view #:mut ([(rs rn) (vec-mut-slice row-buf)])
                         (xs-decode-table-row-into! tm key raw len proj-mask rs rn))])
              (unless dok
                (mut-set! err XS_SQLITE_CORRUPT)
                (xs-err-lit! XS_SQLITE_CORRUPT (bytes-lit "corrupt record"))
                (return #f)))))))
    (ignore (xs-direct-emit-row! items direct-cols ni nc-i has-rowid scope-id row-limit row-buf key out err stop))
    (and (= (deref err) XS_SQLITE_OK) (not (deref stop)))))

(define-fn (xs-direct-run-pass-eng! #:forall (P)
                                    [eng : (Ref DbEngine)]
                                    [enums : (Ref SqlEnums)] [tm : (Ref SqlTable)] [tid : u32]
                                    [im : (Ref SqlIndex)] [has-im : bool]
                                    [path : (Ref SqlBasePlan)] [use-keys : bool]
                                    [proj-mask : u64]
                                    [cache : (Mut (SqlExecCache P))] [has-cache : bool]
                                    [build-side : (Mut i32)]
                                    [preds : (Ref (Slice (OptionalBox SqlExpr) np))] [np : u64]
                                    [ids : (Ref (Slice i32 n-res))] [n-res : u64]
                                    [items : (Ref (Slice SqlItem ni))]
                                    [direct-cols : (Ref (Slice i32 ni))] [ni : u64]
                                    [scope-id : u64] [row-limit : u64]
                                    [row-buf : (Mut (Vec SqlResultCell))]
                                    [out : (Mut SqlResultRows)]
                                    [err : (Mut i32)] [stop : (Mut bool)]) -> i32
  #:effects (CpLookupColumn CpLookupKColumn XsMarkIdxRowLookup XsEvalExpr XsEvalWhere XsCheckInterrupt XsSetError ReadContinue)
  (when (or (= (field path mode) SCAN_MODE_IN_LIST) (= (field path mode) SCAN_MODE_OR_UNION))
    (perform XsMarkIdxRowLookup))
  (let ([where-mask (field path where-mask)]
        [can-stop (!= (field path mode) SCAN_MODE_OR_UNION)])
    (var [mode : i32 SCAN_MODE_PK_RANGE])
    (var [failed : i32 0])
    (handle
      (unless (handle (sql-read-base eng path use-keys mode)
                [(EmitKvSpan k buf off len)
                 (unless (xs-direct-on-row! tm where-mask proj-mask cache has-cache build-side
                                            preds np ids n-res items direct-cols ni
                                            scope-id row-limit row-buf out err stop k buf off len)
                   (when (or can-stop (!= (deref err) XS_SQLITE_OK))
                     (perform XsScanStop)))]
                [(KEmitKeySpan buf off len k)
                 (unless (xs-direct-on-idx-key! enums tm tid im has-im where-mask proj-mask
                                                preds np ids n-res items direct-cols ni
                                                scope-id row-limit row-buf out err stop k buf off len)
                   (perform XsScanStop))])
        (set! failed mode))
      [(TableNotFound) (set! failed mode)]
      [(XsScanStop) (void)])
    failed))

(define-fn (xs-direct-run-pass-obj! #:forall (P)
                                    [eng : (Ref DbEngine)]
                                    [enums : (Ref SqlEnums)] [tm : (Ref SqlTable)] [tid : u32]
                                    [im : (Ref SqlIndex)] [has-im : bool]
                                    [path : (Ref SqlBasePlan)] [use-keys : bool]
                                    [proj-mask : u64]
                                    [cache : (Mut (SqlExecCache P))] [has-cache : bool]
                                    [build-side : (Mut i32)]
                                    [preds : (Ref (Slice (OptionalBox SqlExpr) np))] [np : u64]
                                    [ids : (Ref (Slice i32 n-res))] [n-res : u64]
                                    [items : (Ref (Slice SqlItem ni))]
                                    [direct-cols : (Ref (Slice i32 ni))] [ni : u64]
                                    [scope-id : u64] [row-limit : u64]
                                    [row-buf : (Mut (Vec SqlResultCell))]
                                    [out : (Mut SqlResultRows)]
                                    [err : (Mut i32)] [stop : (Mut bool)]) -> i32
  #:effects (CpLookupColumn CpLookupKColumn XsMarkIdxRowLookup XsEvalExpr XsEvalWhere XsCheckInterrupt XsSetError ReadContinue)
  (when (or (= (field path mode) SCAN_MODE_IN_LIST) (= (field path mode) SCAN_MODE_OR_UNION))
    (perform XsMarkIdxRowLookup))
  (let ([where-mask (field path where-mask)]
        [can-stop (!= (field path mode) SCAN_MODE_OR_UNION)])
    (var [mode : i32 SCAN_MODE_PK_RANGE])
    (var [failed : i32 0])
    (handle
      (unless (handle (sql-read-base-obj eng path use-keys mode)
                [(EmitKvSpan k buf off len)
                 (unless (xs-direct-on-row! tm where-mask proj-mask cache has-cache build-side
                                            preds np ids n-res items direct-cols ni
                                            scope-id row-limit row-buf out err stop k buf off len)
                   (when (or can-stop (!= (deref err) XS_SQLITE_OK))
                     (perform XsScanStop)))]
                [(KEmitKeySpan buf off len k)
                 (unless (xs-direct-on-idx-key! enums tm tid im has-im where-mask proj-mask
                                                preds np ids n-res items direct-cols ni
                                                scope-id row-limit row-buf out err stop k buf off len)
                   (perform XsScanStop))])
        (set! failed mode))
      [(TableNotFound) (set! failed mode)]
      [(XsScanStop) (void)])
    failed))

(define-fn (xs-direct-run-pass-tx! #:forall (P)
                                   [tx : (Mut TxState)]
                                   [enums : (Ref SqlEnums)] [tm : (Ref SqlTable)] [tid : u32]
                                   [im : (Ref SqlIndex)] [has-im : bool]
                                   [path : (Ref SqlBasePlan)] [use-keys : bool]
                                   [proj-mask : u64]
                                   [cache : (Mut (SqlExecCache P))] [has-cache : bool]
                                   [build-side : (Mut i32)]
                                   [preds : (Ref (Slice (OptionalBox SqlExpr) np))] [np : u64]
                                   [ids : (Ref (Slice i32 n-res))] [n-res : u64]
                                   [items : (Ref (Slice SqlItem ni))]
                                   [direct-cols : (Ref (Slice i32 ni))] [ni : u64]
                                   [scope-id : u64] [row-limit : u64]
                                   [row-buf : (Mut (Vec SqlResultCell))]
                                   [out : (Mut SqlResultRows)]
                                   [err : (Mut i32)] [stop : (Mut bool)]) -> i32
  #:effects (CpLookupColumn CpLookupKColumn XsMarkIdxRowLookup XsEvalExpr XsEvalWhere XsCheckInterrupt XsSetError ReadContinue)
  (let ([where-mask (field path where-mask)])
    (var [mode : i32 SCAN_MODE_PK_RANGE])
    (var [failed : i32 0])
    (handle
      (unless (handle (sql-read-base-tx! tx path use-keys mode)
                [(EmitKvSpan k buf off len)
                 (ignore (xs-direct-on-row! tm where-mask proj-mask cache has-cache build-side
                                            preds np ids n-res items direct-cols ni
                                            scope-id row-limit row-buf out err stop k buf off len))]
                [(KEmitKeySpan buf off len k)
                 (ignore (xs-direct-on-idx-key! enums tm tid im has-im where-mask proj-mask
                                                preds np ids n-res items direct-cols ni
                                                scope-id row-limit row-buf out err stop k buf off len))])
        (set! failed mode))
      [(TableNotFound) (set! failed mode)])
    failed))

(define-fn (xs-direct-try-scalar-probe! #:forall (P)
                                        [allow-scalar-idx : bool]
                                        [cache : (Mut (SqlExecCache P))] [has-cache : bool]
                                        [colls : (Ref SqlCollations)]
                                        [tm : (Ref SqlTable)] [label : (Ref CString)]
                                        [tm-key : u64] [pred-key : u64] [a-key : u64] [b-key : u64]
                                        [preds : (Ref (Slice (OptionalBox SqlExpr) np))] [np : u64]
                                        [ids : (Ref (Slice i32 n-res))] [n-res : u64]
                                        [direct-cols : (Ref (Slice i32 ni))] [ni : u64]
                                        [path : (Mut SqlBasePlan)]
                                        [build-side : (Mut i32)] [err : (Mut i32)]) -> bool
  #:effects (PlanHoisted PlanOuter ScopeColBind SeEvalExpr SeCheckInterrupt)
  (when (or (not allow-scalar-idx) (not has-cache) (!= (field path mode) SCAN_MODE_FULL) (!= n-res 1))
    (return #f))
  (let ([pi (slice-ref ids 0)])
    (when (or (< pi 0) (>= (zext u64 pi) np)) (return #f))
    (let-view ([pb (slice-at preds (zext u64 pi))])
      (let-view ([(ps pn) (optional-box-view pb)])
        (when (= pn 0) (return #f))
        (let-view ([pred (slice-at ps 0)])
          (var [interrupted : bool #f])
          (let ([new-mode
                 (with-view #:mut ([pkr path -> pk])
                   (sql-se-scalar-index-probe! cache colls tm label pred pred-key tm-key a-key b-key
                                               direct-cols ni pkr build-side interrupted))])
            (when interrupted (mut-set! err XS_SQLITE_INTERRUPT))
            (set-field! path mode new-mode)
            (= new-mode SCAN_MODE_PK_POINT)))))))

(define-fn (sql-exec-direct-base-scan! #:forall (P)
                                       [eng : (Ref DbEngine)]
                                       [enums : (Ref SqlEnums)] [colls : (Ref SqlCollations)]
                                       [tm : (Ref SqlTable)] [tid : u32] [label : (Ref CString)]
                                       [im : (Ref SqlIndex)] [has-im : bool]
                                       [path : (Mut SqlBasePlan)]
                                       [cache : (Mut (SqlExecCache P))] [has-cache : bool]
                                       [allow-scalar-idx : bool]
                                       [tm-key : u64] [pred-key : u64] [a-key : u64] [b-key : u64]
                                       [preds : (Ref (Slice (OptionalBox SqlExpr) np))] [np : u64]
                                       [ids : (Ref (Slice i32 n-res))] [n-res : u64]
                                       [items : (Ref (Slice SqlItem ni))]
                                       [direct-cols : (Ref (Slice i32 ni))] [ni : u64]
                                       [proj-mask : u64] [init-scope-id : u64] [row-limit : u64]
                                       [out : (Mut SqlResultRows)]) -> i32
  #:effects (CpLookupColumn CpLookupKColumn XsMarkIdxRowLookup XsEvalExpr XsEvalWhere XsCheckInterrupt
             XsAllocScopeId XsSetError ReadContinue
             PlanHoisted PlanOuter ScopeColBind SeEvalExpr SeCheckInterrupt)
  (when (= (field path mode) SCAN_MODE_EMPTY) (return XS_SQLITE_OK))
  (var [scope-id : u64 init-scope-id])
  (when (and (> n-res 0) (= scope-id 0))
    (set! scope-id (perform XsAllocScopeId)))
  (var [build-side : i32 0])
  (var [err : i32 XS_SQLITE_OK])
  (var [stop : bool #f])
  (let ([hit (xs-direct-try-scalar-probe! allow-scalar-idx cache has-cache colls tm label
                                          tm-key pred-key a-key b-key preds np ids n-res
                                          direct-cols ni path build-side err)])
    (let ([nc-i (field (field tm layout) ncols)])
      (var [row-buf : (Vec SqlResultCell) (vec-new #:types (SqlResultCell))])
      (xs-init-row-buf! row-buf (if (> nc-i 0) (zext u64 nc-i) 0))
      (var [failed : i32 0])
      (when (= err XS_SQLITE_OK)
        (set! failed
          (xs-direct-run-pass-eng! eng enums tm tid im has-im path (field path covering) proj-mask
                                   cache has-cache build-side preds np ids n-res items direct-cols ni
                                   scope-id row-limit row-buf out err stop))
        (when (and (!= failed 0) (= err XS_SQLITE_OK) (perform ReadContinue))
          (handle (sql-se-read-base-err-msg failed)
            [(SeReadError code msg n) (perform XsSetError code msg n)]))
        ;; A hash collision requires a retry in original table order.
        (let ([nrows (with-view ([rv out -> rows]) (vec-len rv))])
          (when (and hit (= nrows 0) (= failed 0) (= err XS_SQLITE_OK) (perform ReadContinue))
            (set-field! path mode SCAN_MODE_FULL)
            (set! stop #f)
            (set! failed
              (xs-direct-run-pass-eng! eng enums tm tid im has-im path #f proj-mask
                                       cache has-cache build-side preds np ids n-res items direct-cols ni
                                       scope-id row-limit row-buf out err stop))
            (when (and (!= failed 0) (= err XS_SQLITE_OK) (perform ReadContinue))
              (handle (sql-se-read-base-err-msg failed)
                [(SeReadError code msg n) (perform XsSetError code msg n)])))))
      (when (and (!= build-side 0) (not stop) has-cache)
        (sql-scalar-index-mark-done! cache))
      (when (or (!= err XS_SQLITE_OK) (!= failed 0) (not (perform ReadContinue)))
        (sql-results-drop! out)
        (return (if (!= err XS_SQLITE_OK) err XS_SQLITE_ERROR)))
      XS_SQLITE_OK)))

(define-fn (sql-exec-direct-base-scan-obj! #:forall (P)
                                           [eng : (Ref DbEngine)]
                                           [enums : (Ref SqlEnums)] [colls : (Ref SqlCollations)]
                                           [tm : (Ref SqlTable)] [tid : u32] [label : (Ref CString)]
                                           [im : (Ref SqlIndex)] [has-im : bool]
                                           [path : (Mut SqlBasePlan)]
                                           [cache : (Mut (SqlExecCache P))] [has-cache : bool]
                                           [allow-scalar-idx : bool]
                                           [tm-key : u64] [pred-key : u64] [a-key : u64] [b-key : u64]
                                           [preds : (Ref (Slice (OptionalBox SqlExpr) np))] [np : u64]
                                           [ids : (Ref (Slice i32 n-res))] [n-res : u64]
                                           [items : (Ref (Slice SqlItem ni))]
                                           [direct-cols : (Ref (Slice i32 ni))] [ni : u64]
                                           [proj-mask : u64] [init-scope-id : u64] [row-limit : u64]
                                           [out : (Mut SqlResultRows)]) -> i32
  #:effects (CpLookupColumn CpLookupKColumn XsMarkIdxRowLookup XsEvalExpr XsEvalWhere XsCheckInterrupt
             XsAllocScopeId XsSetError ReadContinue
             PlanHoisted PlanOuter ScopeColBind SeEvalExpr SeCheckInterrupt)
  (when (= (field path mode) SCAN_MODE_EMPTY) (return XS_SQLITE_OK))
  (var [scope-id : u64 init-scope-id])
  (when (and (> n-res 0) (= scope-id 0))
    (set! scope-id (perform XsAllocScopeId)))
  (var [build-side : i32 0])
  (var [err : i32 XS_SQLITE_OK])
  (var [stop : bool #f])
  (let ([hit (xs-direct-try-scalar-probe! allow-scalar-idx cache has-cache colls tm label
                                          tm-key pred-key a-key b-key preds np ids n-res
                                          direct-cols ni path build-side err)])
    (let ([nc-i (field (field tm layout) ncols)])
      (var [row-buf : (Vec SqlResultCell) (vec-new #:types (SqlResultCell))])
      (xs-init-row-buf! row-buf (if (> nc-i 0) (zext u64 nc-i) 0))
      (var [failed : i32 0])
      (when (= err XS_SQLITE_OK)
        (set! failed
          (xs-direct-run-pass-obj! eng enums tm tid im has-im path (field path covering) proj-mask
                                   cache has-cache build-side preds np ids n-res items direct-cols ni
                                   scope-id row-limit row-buf out err stop))
        (when (and (!= failed 0) (= err XS_SQLITE_OK) (perform ReadContinue))
          (handle (sql-se-read-base-err-msg failed)
            [(SeReadError code msg n) (perform XsSetError code msg n)]))
        (let ([nrows (with-view ([rv out -> rows]) (vec-len rv))])
          (when (and hit (= nrows 0) (= failed 0) (= err XS_SQLITE_OK) (perform ReadContinue))
            (set-field! path mode SCAN_MODE_FULL)
            (set! stop #f)
            (set! failed
              (xs-direct-run-pass-obj! eng enums tm tid im has-im path #f proj-mask
                                       cache has-cache build-side preds np ids n-res items direct-cols ni
                                       scope-id row-limit row-buf out err stop))
            (when (and (!= failed 0) (= err XS_SQLITE_OK) (perform ReadContinue))
              (handle (sql-se-read-base-err-msg failed)
                [(SeReadError code msg n) (perform XsSetError code msg n)])))))
      (when (and (!= build-side 0) (not stop) has-cache)
        (sql-scalar-index-mark-done! cache))
      (when (or (!= err XS_SQLITE_OK) (!= failed 0) (not (perform ReadContinue)))
        (sql-results-drop! out)
        (return (if (!= err XS_SQLITE_OK) err XS_SQLITE_ERROR)))
      XS_SQLITE_OK)))

(define-fn (sql-exec-direct-base-scan-tx! #:forall (P)
                                          [tx : (Mut TxState)]
                                          [enums : (Ref SqlEnums)] [colls : (Ref SqlCollations)]
                                          [tm : (Ref SqlTable)] [tid : u32] [label : (Ref CString)]
                                          [im : (Ref SqlIndex)] [has-im : bool]
                                          [path : (Mut SqlBasePlan)]
                                          [cache : (Mut (SqlExecCache P))] [has-cache : bool]
                                          [allow-scalar-idx : bool]
                                          [tm-key : u64] [pred-key : u64] [a-key : u64] [b-key : u64]
                                          [preds : (Ref (Slice (OptionalBox SqlExpr) np))] [np : u64]
                                          [ids : (Ref (Slice i32 n-res))] [n-res : u64]
                                          [items : (Ref (Slice SqlItem ni))]
                                          [direct-cols : (Ref (Slice i32 ni))] [ni : u64]
                                          [proj-mask : u64] [init-scope-id : u64] [row-limit : u64]
                                          [out : (Mut SqlResultRows)]) -> i32
  #:effects (CpLookupColumn CpLookupKColumn XsMarkIdxRowLookup XsEvalExpr XsEvalWhere XsCheckInterrupt
             XsAllocScopeId XsSetError ReadContinue
             PlanHoisted PlanOuter ScopeColBind SeEvalExpr SeCheckInterrupt)
  (when (= (field path mode) SCAN_MODE_EMPTY) (return XS_SQLITE_OK))
  (var [scope-id : u64 init-scope-id])
  (when (and (> n-res 0) (= scope-id 0))
    (set! scope-id (perform XsAllocScopeId)))
  (var [build-side : i32 0])
  (var [err : i32 XS_SQLITE_OK])
  (var [stop : bool #f])
  (let ([hit (xs-direct-try-scalar-probe! allow-scalar-idx cache has-cache colls tm label
                                          tm-key pred-key a-key b-key preds np ids n-res
                                          direct-cols ni path build-side err)])
    (let ([nc-i (field (field tm layout) ncols)])
      (var [row-buf : (Vec SqlResultCell) (vec-new #:types (SqlResultCell))])
      (xs-init-row-buf! row-buf (if (> nc-i 0) (zext u64 nc-i) 0))
      (var [failed : i32 0])
      (when (= err XS_SQLITE_OK)
        (set! failed
          (xs-direct-run-pass-tx! tx enums tm tid im has-im path (field path covering) proj-mask
                                  cache has-cache build-side preds np ids n-res items direct-cols ni
                                  scope-id row-limit row-buf out err stop))
        (when (and (!= failed 0) (= err XS_SQLITE_OK) (perform ReadContinue))
          (handle (sql-se-read-base-err-msg failed)
            [(SeReadError code msg n) (perform XsSetError code msg n)]))
        (let ([nrows (with-view ([rv out -> rows]) (vec-len rv))])
          (when (and hit (= nrows 0) (= failed 0) (= err XS_SQLITE_OK) (perform ReadContinue))
            (set-field! path mode SCAN_MODE_FULL)
            (set! stop #f)
            (set! failed
              (xs-direct-run-pass-tx! tx enums tm tid im has-im path #f proj-mask
                                      cache has-cache build-side preds np ids n-res items direct-cols ni
                                      scope-id row-limit row-buf out err stop))
            (when (and (!= failed 0) (= err XS_SQLITE_OK) (perform ReadContinue))
              (handle (sql-se-read-base-err-msg failed)
                [(SeReadError code msg n) (perform XsSetError code msg n)])))))
      (when (and (!= build-side 0) (not stop) has-cache)
        (sql-scalar-index-mark-done! cache))
      (when (or (!= err XS_SQLITE_OK) (!= failed 0) (not (perform ReadContinue)))
        (sql-results-drop! out)
        (return (if (!= err XS_SQLITE_OK) err XS_SQLITE_ERROR)))
      XS_SQLITE_OK)))

;; ============================================================================
;; 3. Materialized Base Scan (`ranges.brk`)
;; ============================================================================

(define-fn (xs-filter-on-table-row! [tm : (Ref SqlTable)]
                                    [where-mask : u64] [col-mask : u64] [add-hr : bool]
                                    [preds : (Ref (Slice (OptionalBox SqlExpr) np))] [np : u64]
                                    [ids : (Ref (Slice i32 n-res))] [n-res : u64]
                                    [like-flt : (Ref XsRawLikeFilter)]
                                    [scope-id : u64]
                                    [tmp-buf : (Mut (Vec SqlResultCell))]
                                    [out : (Mut SqlResultRows)]
                                    [err : (Mut i32)]
                                    [key : i64] [buf : (Ref Bytes)] [off : u64] [len : u64]) -> bool
  #:effects (XsEvalWhere XsSetError)
  (when (!= (deref err) XS_SQLITE_OK) (return #f))
  (let* ([nc-i (field (field tm layout) ncols)]
         [has-rowid (= (field (field tm layout) without-rowid) 0)]
         [out-nc-i (+ nc-i (if add-hr 1 0))])
    (when (or (< nc-i 0) (> nc-i 64))
      (mut-set! err XS_SQLITE_CORRUPT)
      (xs-err-lit! XS_SQLITE_CORRUPT (bytes-lit "corrupt record"))
      (return #f))
    (let ([nc (zext u64 nc-i)] [out-nc (zext u64 out-nc-i)])
      (let-view ([(bs bn) (bytes-slice buf)])
        (when (or (> off bn) (> len (- bn off)))
          (mut-set! err XS_SQLITE_CORRUPT)
          (xs-err-lit! XS_SQLITE_CORRUPT (bytes-lit "corrupt record"))
          (return #f))
        (let-view ([raw (sub-slice bs off len)])
          (when (> n-res 0)
            (let ([lm (xs-match-raw-like like-flt raw len)])
              (when (< lm 0) (return #t))
              (when (= lm 0)
                (let ([dok (let-view #:mut ([(rs rn) (vec-mut-slice tmp-buf)])
                             (xs-decode-table-row-into! tm key raw len where-mask rs rn))])
                  (unless dok
                    (mut-set! err XS_SQLITE_CORRUPT)
                    (xs-err-lit! XS_SQLITE_CORRUPT (bytes-lit "corrupt record"))
                    (return #f)))
                (when (and add-hr (< nc (vec-len tmp-buf)))
                  (vec-set! tmp-buf nc (xs-int-cell key)))
                (let ([keep (let-view ([(rs rn) (vec-slice tmp-buf)])
                              (xs-eval-indexed-preds preds np ids n-res 0 out-nc-i key has-rowid rs rn scope-id))])
                  (when (< keep 0) (mut-set! err XS_SQLITE_ERROR) (return #f))
                  (when (= keep 0) (return #t))))))
          (var [orow : SqlResultRow (sql-result-row-new out-nc)])
          (set-field! orow rowid key)
          (set-field! orow has-rowid has-rowid)
          (let ([dok (with-view #:mut ([ov orow -> values])
                       (let-view #:mut ([(os on) (boxed-slice-mut-view ov)])
                         (xs-decode-table-row-into! tm key raw len col-mask os on)))])
            (unless dok
              (mut-set! err XS_SQLITE_CORRUPT)
              (xs-err-lit! XS_SQLITE_CORRUPT (bytes-lit "corrupt record"))
              (return #f)))
          (when add-hr
            (with-view #:mut ([ov orow -> values])
              (let-view #:mut ([(os on) (boxed-slice-mut-view ov)])
                (when (< nc on) (slice-set! os nc (xs-int-cell key))))))
          (sql-results-push! out orow)
          #t)))))

(define-fn (xs-filter-on-idx-key! [enums : (Ref SqlEnums)] [tm : (Ref SqlTable)] [tid : u32]
                                  [im : (Ref SqlIndex)] [has-im : bool]
                                  [where-mask : u64] [col-mask : u64] [add-hr : bool]
                                  [preds : (Ref (Slice (OptionalBox SqlExpr) np))] [np : u64]
                                  [ids : (Ref (Slice i32 n-res))] [n-res : u64]
                                  [like-flt : (Ref XsRawLikeFilter)]
                                  [scope-id : u64]
                                  [tmp-buf : (Mut (Vec SqlResultCell))]
                                  [out : (Mut SqlResultRows)]
                                  [err : (Mut i32)]
                                  [key : i64] [buf : (Ref Bytes)] [off : u64] [len : u64]) -> bool
  #:effects (CpLookupColumn CpLookupKColumn XsMarkIdxRowLookup XsEvalWhere XsSetError)
  (when (not has-im)
    (return (xs-filter-on-table-row! tm where-mask col-mask add-hr preds np ids n-res like-flt scope-id tmp-buf out err key buf off len)))
  (when (!= (deref err) XS_SQLITE_OK) (return #f))
  (let* ([nc-i (field (field tm layout) ncols)]
         [has-rowid (= (field (field tm layout) without-rowid) 0)]
         [out-nc-i (+ nc-i (if add-hr 1 0))])
    (when (or (< nc-i 0) (> nc-i 64))
      (mut-set! err XS_SQLITE_CORRUPT)
      (xs-err-lit! XS_SQLITE_CORRUPT (bytes-lit "corrupt index key"))
      (return #f))
    (let ([nc (zext u64 nc-i)] [out-nc (zext u64 out-nc-i)])
      (let-view ([(bs bn) (bytes-slice buf)])
        (when (or (> off bn) (> len (- bn off)))
          (mut-set! err XS_SQLITE_CORRUPT)
          (xs-err-lit! XS_SQLITE_CORRUPT (bytes-lit "corrupt index key"))
          (return #f))
        (let-view ([raw (sub-slice bs off len)])
          (when (> n-res 0)
            (let ([drc (let-view #:mut ([(rs rn) (vec-mut-slice tmp-buf)])
                         (xs-decode-idx-key-into! enums tm tid im key raw len where-mask rs rn))])
              (when (!= drc XS_SQLITE_OK)
                (mut-set! err drc)
                (xs-err-lit! drc (bytes-lit "corrupt index key"))
                (return #f)))
            (when (and add-hr (< nc (vec-len tmp-buf)))
              (vec-set! tmp-buf nc (xs-int-cell key)))
            (let ([keep (let-view ([(rs rn) (vec-slice tmp-buf)])
                          (xs-eval-indexed-preds preds np ids n-res 0 out-nc-i key has-rowid rs rn scope-id))])
              (when (< keep 0) (mut-set! err XS_SQLITE_ERROR) (return #f))
              (when (= keep 0) (return #t))))
          (var [orow : SqlResultRow (sql-result-row-new out-nc)])
          (set-field! orow rowid key)
          (set-field! orow has-rowid has-rowid)
          (let ([drc (with-view #:mut ([ov orow -> values])
                       (let-view #:mut ([(os on) (boxed-slice-mut-view ov)])
                         (xs-decode-idx-key-into! enums tm tid im key raw len col-mask os on)))])
            (when (!= drc XS_SQLITE_OK)
              (mut-set! err drc)
              (xs-err-lit! drc (bytes-lit "corrupt index key"))
              (return #f)))
          (when add-hr
            (with-view #:mut ([ov orow -> values])
              (let-view #:mut ([(os on) (boxed-slice-mut-view ov)])
                (when (< nc on) (slice-set! os nc (xs-int-cell key))))))
          (sql-results-push! out orow)
          #t)))))

(define-fn (xs-filter-finish-blocked! [tm : (Ref SqlTable)]
                                      [col-mask : u64] [add-hr : bool]
                                      [preds : (Ref (Slice (OptionalBox SqlExpr) np))] [np : u64]
                                      [ids : (Ref (Slice i32 n-res))] [n-res : u64]
                                      [scope-id : u64]
                                      [keys : (Ref (Vec i64))] [vals : (Ref (Vec Bytes))]
                                      [out : (Mut SqlResultRows)]) -> i32
  #:effects (XsEvalWhere XsSetError)
  (let* ([nc-i (field (field tm layout) ncols)]
         [has-rowid (= (field (field tm layout) without-rowid) 0)]
         [out-nc-i (+ nc-i (if add-hr 1 0))]
         [nc (if (> nc-i 0) (zext u64 nc-i) 0)]
         [out-nc (if (> out-nc-i 0) (zext u64 out-nc-i) 0)]
         [mask (if (> n-res 0) #xffffffffffffffff col-mask)]
         [cnt (min (vec-len keys) (vec-len vals))])
    (let-view ([(ks kn) (vec-slice keys)] [(vs vn) (vec-slice vals)])
      (let ([lim (min cnt (min kn vn))])
        (for-index ([r lim])
          (let ([key (slice-ref ks r)])
            (var [orow : SqlResultRow (sql-result-row-new out-nc)])
            (set-field! orow rowid key)
            (set-field! orow has-rowid has-rowid)
            (let ([dok (let-view ([vb (slice-at vs r)])
                         (let-view ([(raw rlen) (bytes-slice vb)])
                           (with-view #:mut ([ov orow -> values])
                             (let-view #:mut ([(os on) (boxed-slice-mut-view ov)])
                               (xs-decode-table-row-into! tm key raw rlen mask os on)))))])
              (unless dok
                (xs-err-lit! XS_SQLITE_CORRUPT (bytes-lit "corrupt record"))
                (return XS_SQLITE_CORRUPT)))
            (when add-hr
              (with-view #:mut ([ov orow -> values])
                (let-view #:mut ([(os on) (boxed-slice-mut-view ov)])
                  (when (< nc on) (slice-set! os nc (xs-int-cell key))))))
            (let ([keep (with-view ([ov orow -> values])
                          (let-view ([(os on) (boxed-slice-view ov)])
                            (xs-eval-indexed-preds preds np ids n-res 0 out-nc-i key has-rowid os on scope-id)))])
              (when (< keep 0) (return XS_SQLITE_ERROR))
              (when (> keep 0) (sql-results-push! out orow)))))))
    XS_SQLITE_OK))

(define-fn (sql-exec-materialize-base! [eng : (Ref DbEngine)]
                                       [enums : (Ref SqlEnums)] [tm : (Ref SqlTable)] [tid : u32]
                                       [im : (Ref SqlIndex)] [has-im : bool]
                                       [path : (Ref SqlBasePlan)]
                                       [col-mask : u64] [add-hr : bool]
                                       [preds : (Ref (Slice (OptionalBox SqlExpr) np))] [np : u64]
                                       [ids : (Ref (Slice i32 n-res))] [n-res : u64]
                                       [params : (Ref (Slice SqlResultCell nparams))] [nparams : u64]
                                       [has-outer : bool]
                                       [out : (Mut SqlResultRows)]) -> i32
  #:effects (CpLookupColumn CpLookupKColumn XsMarkIdxRowLookup XsEvalWhere XsAllocScopeId XsSetError ReadContinue)
  (when (= (field path mode) SCAN_MODE_EMPTY) (return XS_SQLITE_OK))
  (let* ([scope-id (perform XsAllocScopeId)]
         [where-mask (field path where-mask)]
         [nc-i (field (field tm layout) ncols)]
         [out-nc (if (> (+ nc-i (if add-hr 1 0)) 0) (zext u64 (+ nc-i (if add-hr 1 0))) 0)]
         [can-stop (!= (field path mode) SCAN_MODE_OR_UNION)]
         [like-flt (xs-plan-raw-like-filter tm preds np ids n-res params nparams has-outer)])
    (when (or (= (field path mode) SCAN_MODE_IN_LIST) (= (field path mode) SCAN_MODE_OR_UNION))
      (perform XsMarkIdxRowLookup))
    (if (or (not (field path blocked)) (= (field path mode) SCAN_MODE_PK_POINT))
        (begin
          (var [tmp-buf : (Vec SqlResultCell) (vec-new #:types (SqlResultCell))])
          (xs-init-row-buf! tmp-buf out-nc)
          (var [err : i32 XS_SQLITE_OK])
          (var [mode : i32 SCAN_MODE_PK_RANGE])
          (var [failed : i32 0])
          (handle
            (unless (handle (sql-read-base eng path (field path covering) mode)
                      [(EmitKvSpan k buf off len)
                       (unless (xs-filter-on-table-row! tm where-mask col-mask add-hr
                                                        preds np ids n-res like-flt scope-id tmp-buf out err k buf off len)
                         (when (or can-stop (!= err XS_SQLITE_OK)) (perform XsScanStop)))]
                      [(KEmitKeySpan buf off len k)
                       (unless (xs-filter-on-idx-key! enums tm tid im has-im where-mask col-mask add-hr
                                                      preds np ids n-res like-flt scope-id tmp-buf out err k buf off len)
                         (perform XsScanStop))])
              (set! failed mode))
            [(TableNotFound) (set! failed mode)]
            [(XsScanStop) (void)])
          (when (and (!= failed 0) (= err XS_SQLITE_OK) (perform ReadContinue))
            (handle (sql-se-read-base-err-msg failed)
              [(SeReadError code msg n) (perform XsSetError code msg n)]))
          (if (!= err XS_SQLITE_OK) err (if (!= failed 0) XS_SQLITE_ERROR XS_SQLITE_OK)))
        ;; Blocked path: buffer raw records, then decode & evaluate predicates outside epoch.
        (begin
          (var [keys : (Vec i64) (vec-new #:types (i64))])
          (var [vals : (Vec Bytes) (vec-new #:types (Bytes))])
          (var [mode : i32 SCAN_MODE_PK_RANGE])
          (var [failed : i32 0])
          (handle
            (unless (handle (sql-read-base eng path #f mode)
                      [(EmitKvSpan k buf off len)
                       (let ([copy (bytes-empty)])
                         (let-view ([(bs bn) (bytes-slice buf)])
                           (when (and (<= off bn) (<= len (- bn off)))
                             (let-view ([sub (sub-slice bs off len)])
                               (bytes-append-slice! copy sub len))))
                         (vec-push! keys k)
                         (vec-push! vals copy))]
                      [(KEmitKeySpan buf off len k)
                       (let ([copy (bytes-empty)])
                         (let-view ([(bs bn) (bytes-slice buf)])
                           (when (and (<= off bn) (<= len (- bn off)))
                             (let-view ([sub (sub-slice bs off len)])
                               (bytes-append-slice! copy sub len))))
                         (vec-push! keys k)
                         (vec-push! vals copy))])
              (set! failed mode))
            [(TableNotFound) (set! failed mode)])
          (when (and (!= failed 0) (perform ReadContinue))
            (handle (sql-se-read-base-err-msg failed)
              [(SeReadError code msg n) (perform XsSetError code msg n)]))
          (when (or (!= failed 0) (not (perform ReadContinue))) (return XS_SQLITE_ERROR))
          (xs-filter-finish-blocked! tm col-mask add-hr preds np ids n-res scope-id keys vals out)))))

(define-fn (sql-exec-materialize-base-obj! [eng : (Ref DbEngine)]
                                           [enums : (Ref SqlEnums)] [tm : (Ref SqlTable)] [tid : u32]
                                           [im : (Ref SqlIndex)] [has-im : bool]
                                           [path : (Ref SqlBasePlan)]
                                           [col-mask : u64] [add-hr : bool]
                                           [preds : (Ref (Slice (OptionalBox SqlExpr) np))] [np : u64]
                                           [ids : (Ref (Slice i32 n-res))] [n-res : u64]
                                           [params : (Ref (Slice SqlResultCell nparams))] [nparams : u64]
                                           [has-outer : bool]
                                           [out : (Mut SqlResultRows)]) -> i32
  #:effects (CpLookupColumn CpLookupKColumn XsMarkIdxRowLookup XsEvalWhere XsAllocScopeId XsSetError ReadContinue)
  (when (= (field path mode) SCAN_MODE_EMPTY) (return XS_SQLITE_OK))
  (let* ([scope-id (perform XsAllocScopeId)]
         [where-mask (field path where-mask)]
         [nc-i (field (field tm layout) ncols)]
         [out-nc (if (> (+ nc-i (if add-hr 1 0)) 0) (zext u64 (+ nc-i (if add-hr 1 0))) 0)]
         [can-stop (!= (field path mode) SCAN_MODE_OR_UNION)]
         [like-flt (xs-plan-raw-like-filter tm preds np ids n-res params nparams has-outer)])
    (when (or (= (field path mode) SCAN_MODE_IN_LIST) (= (field path mode) SCAN_MODE_OR_UNION))
      (perform XsMarkIdxRowLookup))
    (if (or (not (field path blocked)) (= (field path mode) SCAN_MODE_PK_POINT))
        (begin
          (var [tmp-buf : (Vec SqlResultCell) (vec-new #:types (SqlResultCell))])
          (xs-init-row-buf! tmp-buf out-nc)
          (var [err : i32 XS_SQLITE_OK])
          (var [mode : i32 SCAN_MODE_PK_RANGE])
          (var [failed : i32 0])
          (handle
            (unless (handle (sql-read-base-obj eng path (field path covering) mode)
                      [(EmitKvSpan k buf off len)
                       (unless (xs-filter-on-table-row! tm where-mask col-mask add-hr
                                                        preds np ids n-res like-flt scope-id tmp-buf out err k buf off len)
                         (when (or can-stop (!= err XS_SQLITE_OK)) (perform XsScanStop)))]
                      [(KEmitKeySpan buf off len k)
                       (unless (xs-filter-on-idx-key! enums tm tid im has-im where-mask col-mask add-hr
                                                      preds np ids n-res like-flt scope-id tmp-buf out err k buf off len)
                         (perform XsScanStop))])
              (set! failed mode))
            [(TableNotFound) (set! failed mode)]
            [(XsScanStop) (void)])
          (when (and (!= failed 0) (= err XS_SQLITE_OK) (perform ReadContinue))
            (handle (sql-se-read-base-err-msg failed)
              [(SeReadError code msg n) (perform XsSetError code msg n)]))
          (if (!= err XS_SQLITE_OK) err (if (!= failed 0) XS_SQLITE_ERROR XS_SQLITE_OK)))
        (begin
          (var [keys : (Vec i64) (vec-new #:types (i64))])
          (var [vals : (Vec Bytes) (vec-new #:types (Bytes))])
          (var [mode : i32 SCAN_MODE_PK_RANGE])
          (var [failed : i32 0])
          (handle
            (unless (handle (sql-read-base-obj eng path #f mode)
                      [(EmitKvSpan k buf off len)
                       (let ([copy (bytes-empty)])
                         (let-view ([(bs bn) (bytes-slice buf)])
                           (when (and (<= off bn) (<= len (- bn off)))
                             (let-view ([sub (sub-slice bs off len)])
                               (bytes-append-slice! copy sub len))))
                         (vec-push! keys k)
                         (vec-push! vals copy))]
                      [(KEmitKeySpan buf off len k)
                       (let ([copy (bytes-empty)])
                         (let-view ([(bs bn) (bytes-slice buf)])
                           (when (and (<= off bn) (<= len (- bn off)))
                             (let-view ([sub (sub-slice bs off len)])
                               (bytes-append-slice! copy sub len))))
                         (vec-push! keys k)
                         (vec-push! vals copy))])
              (set! failed mode))
            [(TableNotFound) (set! failed mode)])
          (when (and (!= failed 0) (perform ReadContinue))
            (handle (sql-se-read-base-err-msg failed)
              [(SeReadError code msg n) (perform XsSetError code msg n)]))
          (when (or (!= failed 0) (not (perform ReadContinue))) (return XS_SQLITE_ERROR))
          (xs-filter-finish-blocked! tm col-mask add-hr preds np ids n-res scope-id keys vals out)))))

(define-fn (sql-exec-materialize-base-tx! [tx : (Mut TxState)]
                                          [enums : (Ref SqlEnums)] [tm : (Ref SqlTable)] [tid : u32]
                                          [im : (Ref SqlIndex)] [has-im : bool]
                                          [path : (Ref SqlBasePlan)]
                                          [col-mask : u64] [add-hr : bool]
                                          [preds : (Ref (Slice (OptionalBox SqlExpr) np))] [np : u64]
                                          [ids : (Ref (Slice i32 n-res))] [n-res : u64]
                                          [params : (Ref (Slice SqlResultCell nparams))] [nparams : u64]
                                          [has-outer : bool]
                                          [out : (Mut SqlResultRows)]) -> i32
  #:effects (CpLookupColumn CpLookupKColumn XsMarkIdxRowLookup XsEvalWhere XsAllocScopeId XsSetError ReadContinue)
  (when (= (field path mode) SCAN_MODE_EMPTY) (return XS_SQLITE_OK))
  (let* ([scope-id (perform XsAllocScopeId)]
         [where-mask (field path where-mask)]
         [nc-i (field (field tm layout) ncols)]
         [out-nc (if (> (+ nc-i (if add-hr 1 0)) 0) (zext u64 (+ nc-i (if add-hr 1 0))) 0)]
         [like-flt (xs-plan-raw-like-filter tm preds np ids n-res params nparams has-outer)])
    (if (or (not (field path blocked)) (= (field path mode) SCAN_MODE_PK_POINT))
        (begin
          (var [tmp-buf : (Vec SqlResultCell) (vec-new #:types (SqlResultCell))])
          (xs-init-row-buf! tmp-buf out-nc)
          (var [err : i32 XS_SQLITE_OK])
          (var [mode : i32 SCAN_MODE_PK_RANGE])
          (var [failed : i32 0])
          (handle
            (unless (handle (sql-read-base-tx! tx path (field path covering) mode)
                      [(EmitKvSpan k buf off len)
                       (ignore (xs-filter-on-table-row! tm where-mask col-mask add-hr
                                                        preds np ids n-res like-flt scope-id tmp-buf out err k buf off len))]
                      [(KEmitKeySpan buf off len k)
                       (ignore (xs-filter-on-idx-key! enums tm tid im has-im where-mask col-mask add-hr
                                                      preds np ids n-res like-flt scope-id tmp-buf out err k buf off len))])
              (set! failed mode))
            [(TableNotFound) (set! failed mode)])
          (when (and (!= failed 0) (= err XS_SQLITE_OK) (perform ReadContinue))
            (handle (sql-se-read-base-err-msg failed)
              [(SeReadError code msg n) (perform XsSetError code msg n)]))
          (if (!= err XS_SQLITE_OK) err (if (!= failed 0) XS_SQLITE_ERROR XS_SQLITE_OK)))
        (begin
          (var [keys : (Vec i64) (vec-new #:types (i64))])
          (var [vals : (Vec Bytes) (vec-new #:types (Bytes))])
          (var [mode : i32 SCAN_MODE_PK_RANGE])
          (var [failed : i32 0])
          (handle
            (unless (handle (sql-read-base-tx! tx path #f mode)
                      [(EmitKvSpan k buf off len)
                       (let ([copy (bytes-empty)])
                         (let-view ([(bs bn) (bytes-slice buf)])
                           (when (and (<= off bn) (<= len (- bn off)))
                             (let-view ([sub (sub-slice bs off len)])
                               (bytes-append-slice! copy sub len))))
                         (vec-push! keys k)
                         (vec-push! vals copy))]
                      [(KEmitKeySpan buf off len k)
                       (let ([copy (bytes-empty)])
                         (let-view ([(bs bn) (bytes-slice buf)])
                           (when (and (<= off bn) (<= len (- bn off)))
                             (let-view ([sub (sub-slice bs off len)])
                               (bytes-append-slice! copy sub len))))
                         (vec-push! keys k)
                         (vec-push! vals copy))])
              (set! failed mode))
            [(TableNotFound) (set! failed mode)])
          (when (and (!= failed 0) (perform ReadContinue))
            (handle (sql-se-read-base-err-msg failed)
              [(SeReadError code msg n) (perform XsSetError code msg n)]))
          (when (or (!= failed 0) (not (perform ReadContinue))) (return XS_SQLITE_ERROR))
          (xs-filter-finish-blocked! tm col-mask add-hr preds np ids n-res scope-id keys vals out)))))

;; ============================================================================
;; 4. Pipelined Multi-Way INLJ Executor (`pipeline.brk`)
;; ============================================================================

(define-fn (xs-pipe-matches! [plan : (Ref SqlPipeline)]
                             [preds : (Ref (Slice (OptionalBox SqlExpr) np))] [np : u64]
                             [comb-sid : u64] [sk : i32]
                             [cur-row : (Ref (Vec SqlResultCell))]
                             [err : (Mut i32)]) -> bool
  #:effects (XsEvalExpr XsEvalWhere XsCmpExprAff)
  (when (or (< sk 0) (>= sk 16)) (return #f))
  (let* ([st (with-view ([sts plan -> steps]) (array-ref sts (zext u64 sk)))]
         [tcnt (field (field st terms) count)]
         [rcnt (field (field st terms) residual)]
         [rstart (field st res-start)]
         [pw (field plan width)])
    (let-view ([(rs rn) (vec-slice cur-row)])
      (let ([tlim (min (if (> tcnt 0) (zext u64 tcnt) 0) 16)])
        (for-index ([i tlim])
          (when (>= i 1)
            (let* ([ki (array-ref (field (field st terms) keys) i)]
                   [swap (array-ref (field (field st terms) swapped) i)])
              (when (or (< ki 0) (>= (zext u64 ki) np)) (return #f))
              (let-view ([eb (slice-at preds (zext u64 ki))])
                (let-view ([(es en) (optional-box-view eb)])
                  (when (= en 0) (return #f))
                  (let-view ([eq (slice-at es 0)])
                    (with-view ([ea-b eq -> a] [eb-b eq -> b])
                      (let-view ([(as an) (optional-box-view ea-b)] [(bs bn) (optional-box-view eb-b)])
                        (when (or (= an 0) (= bn 0)) (return #f))
                        (let-view ([ea (slice-at as 0)] [eb2 (slice-at bs 0)])
                          (var [va : SqlResultCell (sql-null-cell)])
                          (var [vb : SqlResultCell (sql-null-cell)])
                          (let ([oka (if swap
                                         (perform XsEvalExpr 0 pw eb2 0 #f rs rn comb-sid #t va)
                                         (perform XsEvalExpr 0 pw ea 0 #f rs rn comb-sid #t va))]
                                [okb (if swap
                                         (perform XsEvalExpr 0 pw ea 0 #f rs rn comb-sid #t vb)
                                         (perform XsEvalExpr 0 pw eb2 0 #f rs rn comb-sid #t vb))])
                            (when (or (not oka) (not okb))
                              (mut-set! err XS_SQLITE_ERROR)
                              (return #f))
                            (when (or (= (field va tag) SQLITE_NULL) (= (field vb tag) SQLITE_NULL))
                              (return #f))
                            (let ([cmp (if swap
                                           (perform XsCmpExprAff 0 pw vb ea va eb2 rs rn comb-sid)
                                           (perform XsCmpExprAff 0 pw va ea vb eb2 rs rn comb-sid))])
                              (when (!= cmp 0) (return #f))))))))))))))
      (let ([rlim (min (if (> rcnt 0) (zext u64 rcnt) 0) 128)]
            [rs-u (if (>= rstart 0) (zext u64 rstart) 128)])
        (for-index ([i rlim])
          (when (< rs-u (- 128 i))
            (let ([ri (+ rs-u i)])
              (let ([pi (with-view ([res plan -> residual]) (array-ref res ri))])
                (when (and (>= pi 0) (< (zext u64 pi) np))
                  (let-view ([pb (slice-at preds (zext u64 pi))])
                    (let-view ([(ps pn) (optional-box-view pb)])
                      (when (> pn 0)
                        (let-view ([pe (slice-at ps 0)])
                          (let ([rc (perform XsEvalWhere 0 pw pe 0 #f rs rn comb-sid)])
                            (when (< rc 0) (mut-set! err XS_SQLITE_ERROR) (return #f))
                            (when (= rc 0) (return #f)))))))))))))
      #t)))

;; Returns: 1 = row passed all predicates and needs probing `sk+1`, 0 = filtered/leaf-emitted/error.
(define-fn (xs-pipe-eval-row! [plan : (Ref SqlPipeline)]
                              [step-hr : (Ref (Slice bool 16))]
                              [preds : (Ref (Slice (OptionalBox SqlExpr) np))] [np : u64]
                              [first-preds : (Ref (Slice (OptionalBox SqlExpr) nfp))] [nfp : u64]
                              [first-ids : (Ref (Slice i32 n-first))] [n-first : u64]
                              [items : (Ref (Slice SqlItem ni))] [ni : u64]
                              [step-sids : (Ref (Slice u64 16))] [comb-sids : (Ref (Slice u64 16))]
                              [leaf-sid : u64]
                              [cur-row : (Mut (Vec SqlResultCell))]
                              [out : (Mut SqlResultRows)]
                              [err : (Mut i32)]
                              [sk : i32] [key : i64]
                              [buf : (Ref Bytes)] [off : u64] [len : u64]) -> i32
  #:effects (XsEvalExpr XsEvalWhere XsCmpExprAff XsSetError XsPipeDecodeStep)
  (when (or (!= (deref err) XS_SQLITE_OK) (< sk 0) (>= sk 16)) (return 0))
  (let* ([st (with-view ([sts plan -> steps]) (array-ref sts (zext u64 sk)))]
         [hr (slice-ref step-hr (zext u64 sk))]
         [so (field st offset)] [sw (field st width)]
         [sou (if (> so 0) (zext u64 so) 0)]
         [swu (if (> sw 0) (zext u64 sw) 0)])
    (when (!= (field st mask) 0)
      (let-view ([(bs bn) (bytes-slice buf)])
        (when (or (> off bn) (> len (- bn off)))
          (mut-set! err XS_SQLITE_CORRUPT)
          (xs-err-lit! XS_SQLITE_CORRUPT (bytes-lit "corrupt record"))
          (return 0))
        (let-view ([raw (sub-slice bs off len)])
          (let ([dok (let-view #:mut ([(cs cn) (vec-mut-slice cur-row)])
                       (if (and (<= sou cn) (<= swu (- cn sou)))
                           (let-view #:mut ([slot (sub-slice cs sou swu)])
                             (perform XsPipeDecodeStep sk key raw len (field st mask) slot swu))
                           #f))])
            (unless dok
              (mut-set! err XS_SQLITE_CORRUPT)
              (xs-err-lit! XS_SQLITE_CORRUPT (bytes-lit "corrupt record"))
              (return 0))))))
    ;; Skip NULL index column for secondary index INLJ steps
    (when (and (> sk 0) (= (field st method) INDEX_LOOKUP))
      (let ([cidx (+ so (field st column))])
        (when (and (>= cidx 0) (< (zext u64 cidx) (vec-len cur-row)))
          (let ([is-null (let-view ([(cs cn) (vec-slice cur-row)])
                           (and (< (zext u64 cidx) cn)
                                (let-view ([cell (slice-at cs (zext u64 cidx))])
                                  (= (field cell tag) SQLITE_NULL))))])
            (when is-null (return 0))))))
    ;; Step-local pushed predicates
    (let ([n-push (if (= sk 0) (trunc i32 n-first) (field st pushed))])
      (when (> n-push 0)
        (let ([sid (slice-ref step-sids (zext u64 sk))])
          (let-view ([(cs cn) (vec-slice cur-row)])
            (when (and (<= sou cn) (<= swu (- cn sou)))
              (let-view ([slot (sub-slice cs sou swu)])
                (if (= sk 0)
                    (let ([rc (xs-eval-indexed-preds first-preds nfp first-ids n-first so sw key hr slot swu sid)])
                      (when (< rc 0) (mut-set! err XS_SQLITE_ERROR) (return 0))
                      (when (= rc 0) (return 0)))
                    (let ([pstart (field st push-start)]
                          [plim (min (if (> n-push 0) (zext u64 n-push) 0) 128)])
                      (let ([ps-u (if (>= pstart 0) (zext u64 pstart) 128)])
                        (for-index ([i plim])
                          (when (< ps-u (- 128 i))
                            (let ([idx (+ ps-u i)])
                              (let ([pi (with-view ([ps plan -> pushed]) (array-ref ps idx))])
                                (when (and (>= pi 0) (< (zext u64 pi) np))
                                  (let-view ([pb (slice-at preds (zext u64 pi))])
                                    (let-view ([(es en) (optional-box-view pb)])
                                      (when (> en 0)
                                        (let-view ([e (slice-at es 0)])
                                          (let ([rc (perform XsEvalWhere so sw e key hr slot swu sid)])
                                            (when (< rc 0) (mut-set! err XS_SQLITE_ERROR) (return 0))
                                            (when (= rc 0) (return 0)))))))))))))))))))))
    ;; Multi-key & residual predicates on combined row
    (when (and (> sk 0) (or (> (field (field st terms) count) 1) (> (field (field st terms) residual) 0)))
      (unless (xs-pipe-matches! plan preds np (slice-ref comb-sids (zext u64 sk)) sk cur-row err)
        (return 0)))
    ;; If deeper step exists, tell caller to probe `sk + 1`
    (when (< (+ sk 1) (field plan count)) (return 1))
    ;; Leaf projection
    (let ([p-items (if (> (field plan items) 0) (min (zext u64 (field plan items)) 32) 0)]
          [pw (field plan width)])
      (var [cells : (Vec SqlResultCell) (vec-with-cap #:types (SqlResultCell) p-items)])
      (let-view ([(cs cn) (vec-slice cur-row)])
        (for-index ([i p-items])
          (let ([col (with-view ([cols plan -> columns]) (array-ref cols i))])
            (if (and (>= col 0) (< (zext u64 col) cn))
                (let-view ([cv (slice-at cs (zext u64 col))])
                  (vec-push! cells (sql-cell-clone cv)))
                (if (< i ni)
                    (let-view ([it (slice-at items i)])
                      (with-view ([eb it -> expr])
                        (let-view ([(es en) (optional-box-view eb)])
                          (if (= en 0)
                              (vec-push! cells (sql-null-cell))
                              (let-view ([e (slice-at es 0)])
                                (var [val : SqlResultCell (sql-null-cell)])
                                (unless (perform XsEvalExpr 0 pw e 0 #f cs cn leaf-sid #f val)
                                  (mut-set! err XS_SQLITE_ERROR)
                                  (return 0))
                                (vec-push! cells val))))))
                    (vec-push! cells (sql-null-cell)))))))
      (var [orow : SqlResultRow (SqlResultRow (vec-into-boxed-slice cells) 0 #f)])
      (sql-results-push! out orow)
      0)))

(define-fn (xs-pipe-eval-driver! [plan : (Ref SqlPipeline)]
                                 [preds : (Ref (Slice (OptionalBox SqlExpr) np))] [np : u64]
                                 [comb-sids : (Ref (Slice u64 16))]
                                 [cur-row : (Ref (Vec SqlResultCell))]
                                 [err : (Mut i32)] [sk : i32]
                                 [out-v : (Mut SqlResultCell)]) -> Unit
  #:effects (XsEvalExpr)
  (when (or (< sk 0) (>= sk 16)) (return))
  (let* ([st (with-view ([sts plan -> steps]) (array-ref sts (zext u64 sk)))]
         [direct (field st direct)]
         [pw (field plan width)])
    (if (>= direct 0)
        (let-view ([(cs cn) (vec-slice cur-row)])
          (when (< (zext u64 direct) cn)
            (let-view ([cv (slice-at cs (zext u64 direct))])
              (mut-set! out-v (sql-cell-clone cv)))))
        (let* ([ki (array-ref (field (field st terms) keys) 0)]
               [sw (array-ref (field (field st terms) swapped) 0)]
               [csid (slice-ref comb-sids (zext u64 sk))])
          (when (and (>= ki 0) (< (zext u64 ki) np))
            (let-view ([eb (slice-at preds (zext u64 ki))])
              (let-view ([(es en) (optional-box-view eb)])
                (when (> en 0)
                  (let-view ([eq (slice-at es 0)])
                    (let-view ([(cs cn) (vec-slice cur-row)])
                      (let ([ok (if sw
                                    (with-view ([xb eq -> b])
                                      (let-view ([(bs bn) (optional-box-view xb)])
                                        (if (> bn 0)
                                            (let-view ([e (slice-at bs 0)])
                                              (perform XsEvalExpr 0 pw e 0 #f cs cn csid #t out-v))
                                            #t)))
                                    (with-view ([xa eq -> a])
                                      (let-view ([(as an) (optional-box-view xa)])
                                        (if (> an 0)
                                            (let-view ([e (slice-at as 0)])
                                              (perform XsEvalExpr 0 pw e 0 #f cs cn csid #t out-v))
                                            #t))))])
                        (unless ok (mut-set! err XS_SQLITE_ERROR)))))))))))))

;; Non-object (`:memory:` & POSIX CoW) streaming pipeline step (statically 0 Suspend!).
(define-fn (xs-pipe-on-row-nonobj! [eng : (Ref DbEngine)]
                                   [plan : (Ref SqlPipeline)]
                                   [step-hr : (Ref (Slice bool 16))]
                                   [step-cids : (Ref (Slice i32 16))]
                                   [preds : (Ref (Slice (OptionalBox SqlExpr) np))] [np : u64]
                                   [first-preds : (Ref (Slice (OptionalBox SqlExpr) nfp))] [nfp : u64]
                                   [first-ids : (Ref (Slice i32 n-first))] [n-first : u64]
                                   [items : (Ref (Slice SqlItem ni))] [ni : u64]
                                   [step-sids : (Ref (Slice u64 16))] [comb-sids : (Ref (Slice u64 16))]
                                   [leaf-sid : u64]
                                   [cur-row : (Mut (Vec SqlResultCell))]
                                   [out : (Mut SqlResultRows)]
                                   [err : (Mut i32)]
                                   [sk : i32] [key : i64]
                                   [buf : (Ref Bytes)] [off : u64] [len : u64]) -> Unit
  #:effects (XsEvalExpr XsEvalWhere XsCmpExprAff XsSetError XsPipeDecodeStep XsPipeCoerceBounds)
  (when (= (xs-pipe-eval-row! plan step-hr preds np first-preds nfp first-ids n-first items ni
                              step-sids comb-sids leaf-sid cur-row out err sk key buf off len) 1)
    (let ([nsk (+ sk 1)])
      (when (and (= (deref err) XS_SQLITE_OK) (>= nsk 0) (< nsk 16))
        (let ([st (with-view ([sts plan -> steps]) (array-ref sts (zext u64 nsk)))]
              [nhr (slice-ref step-hr (zext u64 nsk))]
              [ncid (slice-ref step-cids (zext u64 nsk))])
          (var [v : SqlResultCell (sql-null-cell)])
          (xs-pipe-eval-driver! plan preds np comb-sids cur-row err nsk v)
          (when (and (= (deref err) XS_SQLITE_OK) (!= (field v tag) SQLITE_NULL))
            (if (= (field st method) PK_LOOKUP)
                (let ([pk-res (let-view ([(s n) (sql-cell-bytes v)])
                                (let ([c (BvCell (field v tag) 0 0 0
                                                 (bv-num-of (field v tag) (field v i) (field v f)) 0 n)])
                                  (bv-value-to-exact-pk c (field st left-aff) s n)))])
                  (when (field pk-res ok)
                    (let ([pkey (field pk-res val)]
                          [tid (trunc u32 (field st table-id))])
                      (var [rec : Bytes (bytes-empty)])
                      (var [rc : i32 0])
                      (handle
                        (set! rc
                          (if (handle (db-engine-get-span-nonobj eng tid pkey)
                                [(EmitValSpan data off2 len2)
                                 (let-view ([(ds dn) (bytes-slice data)])
                                   (when (and (<= off2 dn) (<= len2 (- dn off2)))
                                     (let-view ([sub (sub-slice ds off2 len2)])
                                       (bytes-append-slice! rec sub len2))))])
                              1 0))
                        [(TableNotFound) (set! rc -1)])
                      (cond
                        [(< rc 0)
                         (mut-set! err XS_SQLITE_ERROR)
                         (xs-err-lit! XS_SQLITE_ERROR (bytes-lit "table lookup error"))]
                        [(= rc 1)
                         (xs-pipe-on-row-nonobj! eng plan step-hr step-cids preds np first-preds nfp first-ids n-first
                                                 items ni step-sids comb-sids leaf-sid cur-row out err
                                                 nsk pkey rec 0 (bytes-len rec))]))))
                (begin
                  (var [lo : SqlIndexKey (SqlIndexKey (array-repeat (trunc u8 0) 256) (bytes-empty) 0)])
                  (var [hi : SqlIndexKey (SqlIndexKey (array-repeat (trunc u8 0) 256) (bytes-empty) 0)])
                  (let ([brc (perform XsPipeCoerceBounds nsk (field st column) (field st left-aff) (field st right-aff)
                                      (field st coll) (field st desc) v lo hi)])
                    (cond
                      [(< brc 0)
                       (xs-err-lit! XS_SQLITE_TOOBIG (bytes-lit "index key too large"))
                       (mut-set! err XS_SQLITE_TOOBIG)]
                      [(> brc 0)
                       (let ([iid (trunc u32 (field st index-id))]
                             [tid (trunc u32 (field st table-id))]
                             [lo-b (index-key-bytes lo)]
                             [hi-b (index-key-bytes hi)])
                         (var [ok : bool #t])
                         (if (not nhr)
                             (if (< ncid 0)
                                 (set! ok #f)
                                 (let ([cid-u (zext u32 ncid)])
                                   (handle
                                     (if (= iid cid-u)
                                         (handle
                                           (db-engine-idx-scan-kv-span-nonobj eng cid-u lo-b hi-b)
                                           [(KEmitKvSpan _kb _ko _kl buf2 off2 len2)
                                            (xs-pipe-on-row-nonobj! eng plan step-hr step-cids preds np first-preds nfp first-ids n-first
                                                                    items ni step-sids comb-sids leaf-sid cur-row out err
                                                                    nsk 0 buf2 off2 len2)])
                                         (handle
                                           (db-engine-idx-scan-clustered-rows-span-nonobj eng iid cid-u lo-b hi-b)
                                           [(KEmitKvSpan _kb _ko _kl buf2 off2 len2)
                                            (xs-pipe-on-row-nonobj! eng plan step-hr step-cids preds np first-preds nfp first-ids n-first
                                                                    items ni step-sids comb-sids leaf-sid cur-row out err
                                                                    nsk 0 buf2 off2 len2)]))
                                     [(TableNotFound) (set! ok #f)])))
                             (handle
                               (handle
                                 (db-engine-idx-scan-rows-span-nonobj eng iid tid lo-b hi-b)
                                 [(EmitKvSpan k2 buf2 off2 len2)
                                  (xs-pipe-on-row-nonobj! eng plan step-hr step-cids preds np first-preds nfp first-ids n-first
                                                          items ni step-sids comb-sids leaf-sid cur-row out err
                                                          nsk k2 buf2 off2 len2)])
                               [(TableNotFound) (set! ok #f)]))
                         (when (not ok)
                           (mut-set! err XS_SQLITE_ERROR)
                           (xs-err-lit! XS_SQLITE_ERROR (bytes-lit "index scan error"))))]))))))))))

;; Transaction & Object-Store collect-then-recurse pipeline step (never holds `with-epoch` across Suspend).
(define-fn (xs-pipe-equality-collect! [plan : (Ref SqlPipeline)]
                                      [step-hr : (Ref (Slice bool 16))]
                                      [step-cids : (Ref (Slice i32 16))]
                                      [preds : (Ref (Slice (OptionalBox SqlExpr) np))] [np : u64]
                                      [first-preds : (Ref (Slice (OptionalBox SqlExpr) nfp))] [nfp : u64]
                                      [first-ids : (Ref (Slice i32 n-first))] [n-first : u64]
                                      [items : (Ref (Slice SqlItem ni))] [ni : u64]
                                      [step-sids : (Ref (Slice u64 16))] [comb-sids : (Ref (Slice u64 16))]
                                      [leaf-sid : u64]
                                      [cur-row : (Mut (Vec SqlResultCell))]
                                      [out : (Mut SqlResultRows)]
                                      [err : (Mut i32)]
                                      [sk : i32] [v : (Ref SqlResultCell)]) -> Unit
  #:effects (XsEvalExpr XsEvalWhere XsCmpExprAff XsSetError
             XsPipeDecodeStep XsPipeCoerceBounds XsGetPoint XsTxIdxCollect)
  (when (or (!= (deref err) XS_SQLITE_OK) (< sk 0) (>= sk 16)) (return))
  (let ([st (with-view ([sts plan -> steps]) (array-ref sts (zext u64 sk)))]
        [shr (slice-ref step-hr (zext u64 sk))]
        [scid (slice-ref step-cids (zext u64 sk))])
    (var [lo : SqlIndexKey (SqlIndexKey (array-repeat (trunc u8 0) 256) (bytes-empty) 0)])
    (var [hi : SqlIndexKey (SqlIndexKey (array-repeat (trunc u8 0) 256) (bytes-empty) 0)])
    (let ([brc (perform XsPipeCoerceBounds sk (field st column) (field st left-aff) (field st right-aff)
                        (field st coll) (field st desc) v lo hi)])
      (when (< brc 0)
        (xs-err-lit! XS_SQLITE_TOOBIG (bytes-lit "index key too large"))
        (mut-set! err XS_SQLITE_TOOBIG)
        (return))
      (when (= brc 0) (return))
      (let ([iid (trunc u32 (field st index-id))]
            [tid (trunc u32 (field st table-id))]
            [lo-b (index-key-bytes lo)]
            [hi-b (index-key-bytes hi)])
        (var [rkeys : (Vec i64) (vec-new #:types (i64))])
        (var [rvals : (Vec Bytes) (vec-new #:types (Bytes))])
        (let ([src (perform XsTxIdxCollect iid tid shr scid lo-b hi-b rkeys rvals)])
          (when (!= src 0)
            (mut-set! err XS_SQLITE_ERROR)
            (xs-err-lit! XS_SQLITE_ERROR (bytes-lit "index scan error"))
            (return)))
        (let ([cnt (min (vec-len rkeys) (vec-len rvals))])
          (let-view ([(ks kn) (vec-slice rkeys)] [(vs vn) (vec-slice rvals)])
            (let ([lim (min cnt (min kn vn))])
              (for-index ([r lim])
                (when (= (deref err) XS_SQLITE_OK)
                  (let ([k (slice-ref ks r)])
                    (let-view ([vb (slice-at vs r)])
                      (xs-pipe-on-row-collect! plan step-hr step-cids preds np first-preds nfp first-ids n-first
                                               items ni step-sids comb-sids leaf-sid cur-row out err
                                               sk k vb 0 (bytes-len vb)))))))))))))

(define-fn (xs-pipe-on-row-collect! [plan : (Ref SqlPipeline)]
                                    [step-hr : (Ref (Slice bool 16))]
                                    [step-cids : (Ref (Slice i32 16))]
                                    [preds : (Ref (Slice (OptionalBox SqlExpr) np))] [np : u64]
                                    [first-preds : (Ref (Slice (OptionalBox SqlExpr) nfp))] [nfp : u64]
                                    [first-ids : (Ref (Slice i32 n-first))] [n-first : u64]
                                    [items : (Ref (Slice SqlItem ni))] [ni : u64]
                                    [step-sids : (Ref (Slice u64 16))] [comb-sids : (Ref (Slice u64 16))]
                                    [leaf-sid : u64]
                                    [cur-row : (Mut (Vec SqlResultCell))]
                                    [out : (Mut SqlResultRows)]
                                    [err : (Mut i32)]
                                    [sk : i32] [key : i64]
                                    [buf : (Ref Bytes)] [off : u64] [len : u64]) -> Unit
  #:effects (XsEvalExpr XsEvalWhere XsCmpExprAff XsSetError
             XsPipeDecodeStep XsPipeCoerceBounds XsGetPoint XsTxIdxCollect)
  (when (= (xs-pipe-eval-row! plan step-hr preds np first-preds nfp first-ids n-first items ni
                              step-sids comb-sids leaf-sid cur-row out err sk key buf off len) 1)
    (let ([nsk (+ sk 1)])
      (when (and (= (deref err) XS_SQLITE_OK) (>= nsk 0) (< nsk 16))
        (let ([st (with-view ([sts plan -> steps]) (array-ref sts (zext u64 nsk)))])
          (var [v : SqlResultCell (sql-null-cell)])
          (xs-pipe-eval-driver! plan preds np comb-sids cur-row err nsk v)
          (when (and (= (deref err) XS_SQLITE_OK) (!= (field v tag) SQLITE_NULL))
            (if (= (field st method) PK_LOOKUP)
                (let ([pk-res (let-view ([(s n) (sql-cell-bytes v)])
                                (let ([c (BvCell (field v tag) 0 0 0
                                                 (bv-num-of (field v tag) (field v i) (field v f)) 0 n)])
                                  (bv-value-to-exact-pk c (field st left-aff) s n)))])
                  (when (field pk-res ok)
                    (let ([pkey (field pk-res val)]
                          [tid (trunc u32 (field st table-id))])
                      (var [rec : Bytes (bytes-empty)])
                      (let ([rc (perform XsGetPoint tid pkey rec)])
                        (cond
                          [(< rc 0)
                           (mut-set! err XS_SQLITE_ERROR)
                           (xs-err-lit! XS_SQLITE_ERROR (bytes-lit "table lookup error"))]
                          [(= rc 1)
                           (xs-pipe-on-row-collect! plan step-hr step-cids preds np first-preds nfp first-ids n-first
                                                    items ni step-sids comb-sids leaf-sid cur-row out err
                                                    nsk pkey rec 0 (bytes-len rec))])))))
                (xs-pipe-equality-collect! plan step-hr step-cids preds np first-preds nfp first-ids n-first
                                           items ni step-sids comb-sids leaf-sid cur-row out err nsk v))))))))

(define-fn (xs-pipe-init-sids! [plan : (Ref SqlPipeline)]
                               [step-sids : (Mut (Slice u64 16))]
                               [comb-sids : (Mut (Slice u64 16))]) -> u64
  #:effects (XsAllocScopeId)
  (let ([cnt (if (> (field plan count) 0) (min (zext u64 (field plan count)) 16) 0)])
    (for-index ([i cnt])
      (let ([st (with-view ([sts plan -> steps]) (array-ref sts i))])
        (slice-set! step-sids i (if (> (field st pushed) 0) (perform XsAllocScopeId) 0))
        (slice-set! comb-sids i
          (if (and (> i 0)
                   (or (< (field st direct) 0)
                       (> (field (field st terms) count) 1)
                       (> (field (field st terms) residual) 0)))
              (perform XsAllocScopeId) 0))))
    (if (field plan leaf-scope) (perform XsAllocScopeId) 0)))

(define-fn (sql-exec-pipeline-scan! [eng : (Ref DbEngine)]
                                    [plan : (Ref SqlPipeline)] [path : (Ref SqlBasePlan)]
                                    [step-hr : (Ref (Slice bool 16))]
                                    [step-cids : (Ref (Slice i32 16))]
                                    [preds : (Ref (Slice (OptionalBox SqlExpr) np))] [np : u64]
                                    [first-preds : (Ref (Slice (OptionalBox SqlExpr) nfp))] [nfp : u64]
                                    [first-ids : (Ref (Slice i32 n-first))] [n-first : u64]
                                    [items : (Ref (Slice SqlItem ni))] [ni : u64]
                                    [out : (Mut SqlResultRows)]) -> i32
  #:effects (XsEvalExpr XsEvalWhere XsCmpExprAff XsAllocScopeId XsSetError XsMarkIdxRowLookup
             XsPipeDecodeStep XsPipeCoerceBounds ReadContinue)
  (var [step-sids : (Array u64 16) (array-repeat (trunc u64 0) 16)])
  (var [comb-sids : (Array u64 16) (array-repeat (trunc u64 0) 16)])
  (let ([leaf-sid (let-view #:mut ([ss (array-slice step-sids)] [cs (array-slice comb-sids)])
                    (xs-pipe-init-sids! plan ss cs))]
        [pw (if (> (field plan width) 0) (zext u64 (field plan width)) 0)]
        [can-stop (!= (field path mode) SCAN_MODE_OR_UNION)])
    (var [cur-row : (Vec SqlResultCell) (vec-new #:types (SqlResultCell))])
    (xs-init-row-buf! cur-row pw)
    (var [err : i32 XS_SQLITE_OK])
    (var [mode : i32 SCAN_MODE_PK_RANGE])
    (var [failed : i32 0])
    (when (or (= (field path mode) SCAN_MODE_IN_LIST) (= (field path mode) SCAN_MODE_OR_UNION))
      (perform XsMarkIdxRowLookup))
    (let-view ([ss (array-slice step-sids)] [cs (array-slice comb-sids)])
      (handle
        (unless (handle (sql-read-base eng path #f mode)
                  [(EmitKvSpan k buf off len)
                   (xs-pipe-on-row-nonobj! eng plan step-hr step-cids preds np first-preds nfp first-ids n-first
                                           items ni ss cs leaf-sid cur-row out err 0 k buf off len)
                   (when (and (!= err XS_SQLITE_OK) can-stop) (perform XsScanStop))]
                  [(KEmitKeySpan buf off len k)
                   (xs-pipe-on-row-nonobj! eng plan step-hr step-cids preds np first-preds nfp first-ids n-first
                                           items ni ss cs leaf-sid cur-row out err 0 k buf off len)
                   (when (!= err XS_SQLITE_OK) (perform XsScanStop))])
          (set! failed mode))
        [(TableNotFound) (set! failed mode)]
        [(XsScanStop) (void)]))
    (when (and (!= failed 0) (= err XS_SQLITE_OK) (perform ReadContinue))
      (handle (sql-se-read-base-err-msg failed)
        [(SeReadError code msg n) (perform XsSetError code msg n)]))
    (when (or (!= err XS_SQLITE_OK) (!= failed 0) (not (perform ReadContinue)))
      (sql-results-drop! out)
      (return (if (!= err XS_SQLITE_OK) err XS_SQLITE_ERROR)))
    XS_SQLITE_OK))

(define-fn (sql-exec-pipeline-scan-obj! [eng : (Ref DbEngine)]
                                        [plan : (Ref SqlPipeline)] [path : (Ref SqlBasePlan)]
                                        [step-hr : (Ref (Slice bool 16))]
                                        [step-cids : (Ref (Slice i32 16))]
                                        [preds : (Ref (Slice (OptionalBox SqlExpr) np))] [np : u64]
                                        [first-preds : (Ref (Slice (OptionalBox SqlExpr) nfp))] [nfp : u64]
                                        [first-ids : (Ref (Slice i32 n-first))] [n-first : u64]
                                        [items : (Ref (Slice SqlItem ni))] [ni : u64]
                                        [out : (Mut SqlResultRows)]) -> i32
  #:effects (XsEvalExpr XsEvalWhere XsCmpExprAff XsAllocScopeId XsSetError XsMarkIdxRowLookup
             XsPipeDecodeStep XsPipeCoerceBounds XsGetPoint XsTxIdxCollect ReadContinue)
  (var [step-sids : (Array u64 16) (array-repeat (trunc u64 0) 16)])
  (var [comb-sids : (Array u64 16) (array-repeat (trunc u64 0) 16)])
  (let ([leaf-sid (let-view #:mut ([ss (array-slice step-sids)] [cs (array-slice comb-sids)])
                    (xs-pipe-init-sids! plan ss cs))]
        [pw (if (> (field plan width) 0) (zext u64 (field plan width)) 0)]
        [can-stop (!= (field path mode) SCAN_MODE_OR_UNION)])
    (var [cur-row : (Vec SqlResultCell) (vec-new #:types (SqlResultCell))])
    (xs-init-row-buf! cur-row pw)
    (var [err : i32 XS_SQLITE_OK])
    (var [mode : i32 SCAN_MODE_PK_RANGE])
    (var [failed : i32 0])
    (when (or (= (field path mode) SCAN_MODE_IN_LIST) (= (field path mode) SCAN_MODE_OR_UNION))
      (perform XsMarkIdxRowLookup))
    (let-view ([ss (array-slice step-sids)] [cs (array-slice comb-sids)])
      (handle
        (unless (handle (sql-read-base-obj eng path #f mode)
                  [(EmitKvSpan k buf off len)
                   (xs-pipe-on-row-collect! plan step-hr step-cids preds np first-preds nfp first-ids n-first
                                            items ni ss cs leaf-sid cur-row out err 0 k buf off len)
                   (when (and (!= err XS_SQLITE_OK) can-stop) (perform XsScanStop))]
                  [(KEmitKeySpan buf off len k)
                   (xs-pipe-on-row-collect! plan step-hr step-cids preds np first-preds nfp first-ids n-first
                                            items ni ss cs leaf-sid cur-row out err 0 k buf off len)
                   (when (!= err XS_SQLITE_OK) (perform XsScanStop))])
          (set! failed mode))
        [(TableNotFound) (set! failed mode)]
        [(XsScanStop) (void)]))
    (when (and (!= failed 0) (= err XS_SQLITE_OK) (perform ReadContinue))
      (handle (sql-se-read-base-err-msg failed)
        [(SeReadError code msg n) (perform XsSetError code msg n)]))
    (when (or (!= err XS_SQLITE_OK) (!= failed 0) (not (perform ReadContinue)))
      (sql-results-drop! out)
      (return (if (!= err XS_SQLITE_OK) err XS_SQLITE_ERROR)))
    XS_SQLITE_OK))

(define-fn (sql-exec-pipeline-scan-tx! [tx : (Mut TxState)]
                                       [plan : (Ref SqlPipeline)] [path : (Ref SqlBasePlan)]
                                       [step-hr : (Ref (Slice bool 16))]
                                       [step-cids : (Ref (Slice i32 16))]
                                       [preds : (Ref (Slice (OptionalBox SqlExpr) np))] [np : u64]
                                       [first-preds : (Ref (Slice (OptionalBox SqlExpr) nfp))] [nfp : u64]
                                       [first-ids : (Ref (Slice i32 n-first))] [n-first : u64]
                                       [items : (Ref (Slice SqlItem ni))] [ni : u64]
                                       [out : (Mut SqlResultRows)]) -> i32
  #:effects (XsEvalExpr XsEvalWhere XsCmpExprAff XsAllocScopeId XsSetError
             XsPipeDecodeStep XsPipeCoerceBounds XsGetPoint XsTxIdxCollect ReadContinue)
  (var [step-sids : (Array u64 16) (array-repeat (trunc u64 0) 16)])
  (var [comb-sids : (Array u64 16) (array-repeat (trunc u64 0) 16)])
  (let ([leaf-sid (let-view #:mut ([ss (array-slice step-sids)] [cs (array-slice comb-sids)])
                    (xs-pipe-init-sids! plan ss cs))]
        [pw (if (> (field plan width) 0) (zext u64 (field plan width)) 0)])
    (var [rkeys : (Vec i64) (vec-new #:types (i64))])
    (var [rvals : (Vec Bytes) (vec-new #:types (Bytes))])
    (var [mode : i32 SCAN_MODE_PK_RANGE])
    (var [failed : i32 0])
    (handle
      (unless (handle (sql-read-base-tx! tx path #f mode)
                [(EmitKvSpan k buf off len)
                 (let ([copy (bytes-empty)])
                   (let-view ([(bs bn) (bytes-slice buf)])
                     (when (and (<= off bn) (<= len (- bn off)))
                       (let-view ([sub (sub-slice bs off len)])
                         (bytes-append-slice! copy sub len))))
                   (vec-push! rkeys k)
                   (vec-push! rvals copy))]
                [(KEmitKeySpan buf off len k)
                 (let ([copy (bytes-empty)])
                   (let-view ([(bs bn) (bytes-slice buf)])
                     (when (and (<= off bn) (<= len (- bn off)))
                       (let-view ([sub (sub-slice bs off len)])
                         (bytes-append-slice! copy sub len))))
                   (vec-push! rkeys k)
                   (vec-push! rvals copy))])
        (set! failed mode))
      [(TableNotFound) (set! failed mode)])
    (when (and (!= failed 0) (perform ReadContinue))
      (handle (sql-se-read-base-err-msg failed)
        [(SeReadError code msg n) (perform XsSetError code msg n)]))
    (when (or (!= failed 0) (not (perform ReadContinue)))
      (sql-results-drop! out)
      (return XS_SQLITE_ERROR))
    (var [cur-row : (Vec SqlResultCell) (vec-new #:types (SqlResultCell))])
    (xs-init-row-buf! cur-row pw)
    (var [err : i32 XS_SQLITE_OK])
    (let ([cnt (min (vec-len rkeys) (vec-len rvals))])
      (let-view ([(ks kn) (vec-slice rkeys)] [(vs vn) (vec-slice rvals)]
                 [ss (array-slice step-sids)] [cs (array-slice comb-sids)])
        (let ([lim (min cnt (min kn vn))])
          (for-index ([r lim])
            (when (= err XS_SQLITE_OK)
              (let ([k (slice-ref ks r)])
                (let-view ([vb (slice-at vs r)])
                  (xs-pipe-on-row-collect! plan step-hr step-cids preds np first-preds nfp first-ids n-first
                                           items ni ss cs leaf-sid cur-row out err
                                           0 k vb 0 (bytes-len vb)))))))))
    (when (or (!= err XS_SQLITE_OK) (not (perform ReadContinue)))
      (sql-results-drop! out)
      (return (if (!= err XS_SQLITE_OK) err XS_SQLITE_ERROR)))
    XS_SQLITE_OK))

(define-fn (sql-exec-cached-pipeline! [eng : (Ref DbEngine)]
                                      [plan : (Ref SqlPipeline)]
                                      [step-hr : (Ref (Slice bool 16))]
                                      [step-cids : (Ref (Slice i32 16))]
                                      [preds : (Ref (Slice (OptionalBox SqlExpr) np))] [np : u64]
                                      [items : (Ref (Slice SqlItem ni))] [ni : u64]
                                      [out : (Mut SqlResultRows)]) -> i32
  #:effects (XsEvalExpr XsEvalWhere XsCmpExprAff XsAllocScopeId XsSetError
             XsPipeDecodeStep XsPipeCoerceBounds ReadContinue)
  (let ([p0 (with-view ([ps plan -> pushed]) (array-ref ps 0))])
    (when (or (< p0 0) (>= (zext u64 p0) np)) (return -1))
    (let-view ([eb (slice-at preds (zext u64 p0))])
      (let-view ([(es en) (optional-box-view eb)])
        (when (= en 0) (return -1))
        (let-view ([eq (slice-at es 0)])
          (when (or (!= (field eq kind) EXPR_BIN) (!= (field eq op) TOK_EQ)) (return -1))
          (var [step-sids : (Array u64 16) (array-repeat (trunc u64 0) 16)])
          (var [comb-sids : (Array u64 16) (array-repeat (trunc u64 0) 16)])
          (let ([leaf-sid (let-view #:mut ([ss (array-slice step-sids)] [cs (array-slice comb-sids)])
                            (xs-pipe-init-sids! plan ss cs))]
                [pw (if (> (field plan width) 0) (zext u64 (field plan width)) 0)])
            (var [cur-row : (Vec SqlResultCell) (vec-new #:types (SqlResultCell))])
            (xs-init-row-buf! cur-row pw)
            (var [v : SqlResultCell (sql-null-cell)])
            (var [err : i32 XS_SQLITE_OK])
            (let ([emp-r (vec-new #:types (SqlResultCell))])
              (let-view ([(rs rn) (vec-slice emp-r)])
                (let ([ok (if (field plan rhs-left)
                              (with-view ([xa eq -> a])
                                (let-view ([(as an) (optional-box-view xa)])
                                  (if (> an 0)
                                      (let-view ([e (slice-at as 0)])
                                        (perform XsEvalExpr 0 0 e 0 #f rs rn 0 #t v))
                                      #t)))
                              (with-view ([xb eq -> b])
                                (let-view ([(bs bn) (optional-box-view xb)])
                                  (if (> bn 0)
                                      (let-view ([e (slice-at bs 0)])
                                        (perform XsEvalExpr 0 0 e 0 #f rs rn 0 #t v))
                                      #t))))])
                  (unless ok (return XS_SQLITE_ERROR)))))
            (when (and (perform ReadContinue) (!= (field v tag) SQLITE_NULL))
              (let ([emp-fp (vec-new #:types ((OptionalBox SqlExpr)))]
                    [emp-fi (vec-new #:types (i32))]
                    [st (with-view ([sts plan -> steps]) (array-ref sts 0))])
                (var [lo : SqlIndexKey (SqlIndexKey (array-repeat (trunc u8 0) 256) (bytes-empty) 0)])
                (var [hi : SqlIndexKey (SqlIndexKey (array-repeat (trunc u8 0) 256) (bytes-empty) 0)])
                (let ([brc (perform XsPipeCoerceBounds 0 (field st column) (field st left-aff) (field st right-aff)
                                    (field st coll) (field st desc) v lo hi)])
                  (cond
                    [(< brc 0)
                     (xs-err-lit! XS_SQLITE_TOOBIG (bytes-lit "index key too large"))
                     (set! err XS_SQLITE_TOOBIG)]
                    [(> brc 0)
                     (let ([iid (trunc u32 (field st index-id))]
                           [tid (trunc u32 (field st table-id))]
                           [hr0 (slice-ref step-hr 0)]
                           [cid0 (slice-ref step-cids 0)]
                           [lo-b (index-key-bytes lo)]
                           [hi-b (index-key-bytes hi)])
                       (var [ok : bool #t])
                       (let-view ([(fps nfps) (vec-slice emp-fp)] [(fis nfis) (vec-slice emp-fi)]
                                  [ss (array-slice step-sids)] [cs (array-slice comb-sids)])
                         (if (not hr0)
                             (if (< cid0 0)
                                 (set! ok #f)
                                 (let ([cid-u (zext u32 cid0)])
                                   (handle
                                     (if (= iid cid-u)
                                         (handle
                                           (db-engine-idx-scan-kv-span-fast eng cid-u lo-b hi-b)
                                           [(KEmitKvSpan _kb _ko _kl buf off len)
                                            (xs-pipe-on-row-nonobj! eng plan step-hr step-cids preds np fps nfps fis nfis
                                                                    items ni ss cs leaf-sid cur-row out err
                                                                    0 0 buf off len)])
                                         (handle
                                           (db-engine-idx-scan-clustered-rows-span-fast eng iid cid-u lo-b hi-b)
                                           [(KEmitKvSpan _kb _ko _kl buf off len)
                                            (xs-pipe-on-row-nonobj! eng plan step-hr step-cids preds np fps nfps fis nfis
                                                                    items ni ss cs leaf-sid cur-row out err
                                                                    0 0 buf off len)]))
                                     [(TableNotFound) (set! ok #f)])))
                             (handle
                               (handle
                                 (db-engine-idx-scan-rows-span-fast eng iid tid lo-b hi-b)
                                 [(EmitKvSpan k buf off len)
                                  (xs-pipe-on-row-nonobj! eng plan step-hr step-cids preds np fps nfps fis nfis
                                                          items ni ss cs leaf-sid cur-row out err
                                                          0 k buf off len)])
                               [(TableNotFound) (set! ok #f)])))
                       (when (not ok)
                         (set! err XS_SQLITE_ERROR)
                         (xs-err-lit! XS_SQLITE_ERROR (bytes-lit "index scan error"))))]))))
            (if (not (perform ReadContinue)) XS_SQLITE_ERROR err)))))))

(define-fn (sql-exec-cached-pipeline-tx! [plan : (Ref SqlPipeline)]
                                         [step-hr : (Ref (Slice bool 16))]
                                         [step-cids : (Ref (Slice i32 16))]
                                         [preds : (Ref (Slice (OptionalBox SqlExpr) np))] [np : u64]
                                         [items : (Ref (Slice SqlItem ni))] [ni : u64]
                                         [out : (Mut SqlResultRows)]) -> i32
  #:effects (XsEvalExpr XsEvalWhere XsCmpExprAff XsAllocScopeId XsSetError
             XsPipeDecodeStep XsPipeCoerceBounds XsGetPoint XsTxIdxCollect ReadContinue)
  (let ([p0 (with-view ([ps plan -> pushed]) (array-ref ps 0))])
    (when (or (< p0 0) (>= (zext u64 p0) np)) (return -1))
    (let-view ([eb (slice-at preds (zext u64 p0))])
      (let-view ([(es en) (optional-box-view eb)])
        (when (= en 0) (return -1))
        (let-view ([eq (slice-at es 0)])
          (when (or (!= (field eq kind) EXPR_BIN) (!= (field eq op) TOK_EQ)) (return -1))
          (var [step-sids : (Array u64 16) (array-repeat (trunc u64 0) 16)])
          (var [comb-sids : (Array u64 16) (array-repeat (trunc u64 0) 16)])
          (let ([leaf-sid (let-view #:mut ([ss (array-slice step-sids)] [cs (array-slice comb-sids)])
                            (xs-pipe-init-sids! plan ss cs))]
                [pw (if (> (field plan width) 0) (zext u64 (field plan width)) 0)])
            (var [cur-row : (Vec SqlResultCell) (vec-new #:types (SqlResultCell))])
            (xs-init-row-buf! cur-row pw)
            (var [v : SqlResultCell (sql-null-cell)])
            (var [err : i32 XS_SQLITE_OK])
            (let ([emp-r (vec-new #:types (SqlResultCell))])
              (let-view ([(rs rn) (vec-slice emp-r)])
                (let ([ok (if (field plan rhs-left)
                              (with-view ([xa eq -> a])
                                (let-view ([(as an) (optional-box-view xa)])
                                  (if (> an 0)
                                      (let-view ([e (slice-at as 0)])
                                        (perform XsEvalExpr 0 0 e 0 #f rs rn 0 #t v))
                                      #t)))
                              (with-view ([xb eq -> b])
                                (let-view ([(bs bn) (optional-box-view xb)])
                                  (if (> bn 0)
                                      (let-view ([e (slice-at bs 0)])
                                        (perform XsEvalExpr 0 0 e 0 #f rs rn 0 #t v))
                                      #t))))])
                  (unless ok (return XS_SQLITE_ERROR)))))
            (when (and (perform ReadContinue) (!= (field v tag) SQLITE_NULL))
              (let ([emp-fp (vec-new #:types ((OptionalBox SqlExpr)))]
                    [emp-fi (vec-new #:types (i32))])
                (let-view ([(fps nfps) (vec-slice emp-fp)] [(fis nfis) (vec-slice emp-fi)]
                           [ss (array-slice step-sids)] [cs (array-slice comb-sids)])
                  (xs-pipe-equality-collect! plan step-hr step-cids preds np fps nfps fis nfis
                                             items ni ss cs leaf-sid cur-row out err 0 v))))
            (if (not (perform ReadContinue)) XS_SQLITE_ERROR err)))))))

;; ============================================================================
;; 5. DP Join Row-Probe Executors (`join.brk` + `select.brk`)
;; ============================================================================

(define-fn (xs-eval-extra-equi [equi-l : (Ref (Slice (OptionalBox SqlExpr) ne))]
                               [equi-r : (Ref (Slice (OptionalBox SqlExpr) ne))]
                               [swapped : (Ref (Slice bool ne))] [ne : u64]
                               [drv-ei : i32] [out-nc : i32]
                               [comb : (Ref (Slice SqlResultCell cn))] [cn : u64]
                               [comb-sid : u64]) -> i32
  #:effects (XsEvalExpr XsCmpExprAff)
  (for-index ([k ne])
    (when (!= (trunc i32 k) drv-ei)
      (let-view ([lb (slice-at equi-l k)] [rb (slice-at equi-r k)])
        (let-view ([(ls ln) (optional-box-view lb)] [(rs rn) (optional-box-view rb)])
          (when (or (= ln 0) (= rn 0)) (return 0))
          (let-view ([el (slice-at ls 0)] [er (slice-at rs 0)])
            (var [va : SqlResultCell (sql-null-cell)])
            (var [vb : SqlResultCell (sql-null-cell)])
            (let ([oka (perform XsEvalExpr 0 out-nc el 0 #f comb cn comb-sid #t va)]
                  [okb (perform XsEvalExpr 0 out-nc er 0 #f comb cn comb-sid #t vb)])
              (when (or (not oka) (not okb)) (return -1))
              (when (or (= (field va tag) SQLITE_NULL) (= (field vb tag) SQLITE_NULL))
                (return 0))
              (let ([cmp (if (slice-ref swapped k)
                             (perform XsCmpExprAff 0 out-nc vb er va el comb cn comb-sid)
                             (perform XsCmpExprAff 0 out-nc va el vb er comb cn comb-sid))])
                (when (!= cmp 0) (return 0)))))))))
  1)

(define-fn (xs-inlj-match-row! [tm : (Ref SqlTable)] [lnc : i32] [add-hr : bool]
                               [pushed : (Ref (Slice (OptionalBox SqlExpr) np))] [np : u64]
                               [equi-l : (Ref (Slice (OptionalBox SqlExpr) ne))]
                               [equi-r : (Ref (Slice (OptionalBox SqlExpr) ne))]
                               [swapped : (Ref (Slice bool ne))] [ne : u64]
                               [drv-ei : i32] [drv-r-ci : i32]
                               [step-res : (Ref (Slice (OptionalBox SqlExpr) ns))] [ns : u64]
                               [chk-mask : u64] [full-mask : u64]
                               [right-sid : u64] [comb-sid : u64]
                               [left-rows : (Ref SqlResultRows)] [lr : u64]
                               [rvals : (Mut (Vec SqlResultCell))]
                               [comb : (Mut (Vec SqlResultCell))]
                               [out : (Mut SqlResultRows)]
                               [err : (Mut i32)]
                               [key : i64] [raw : (Ref (Slice u8 rlen))] [rlen : u64]) -> Unit
  #:effects (XsEvalExpr XsEvalWhere XsCmpExprAff XsSetError)
  (when (!= (deref err) XS_SQLITE_OK) (return))
  (let* ([nc-i (field (field tm layout) ncols)]
         [has-rowid (= (field (field tm layout) without-rowid) 0)]
         [rnc-i (+ nc-i (if add-hr 1 0))]
         [nc (if (> nc-i 0) (zext u64 nc-i) 0)]
         [rnc (if (> rnc-i 0) (zext u64 rnc-i) 0)]
         [need-two-phase (and (> np 0) (!= (bitand full-mask (bitnot chk-mask)) 0))])
    (let ([dok (let-view #:mut ([(rs rn) (vec-mut-slice rvals)])
                 (xs-decode-table-row-into! tm key raw rlen (if need-two-phase chk-mask full-mask) rs rn))])
      (unless dok
        (mut-set! err XS_SQLITE_CORRUPT)
        (xs-err-lit! XS_SQLITE_CORRUPT (bytes-lit "corrupt record"))
        (return)))
    (when (and add-hr (< nc (vec-len rvals)))
      (vec-set! rvals nc (xs-int-cell key)))
    (when (> np 0)
      (let ([keep (let-view ([(rs rn) (vec-slice rvals)])
                    (xs-eval-pred-list pushed np lnc rnc-i key has-rowid rs rn right-sid))])
        (when (< keep 0) (mut-set! err XS_SQLITE_ERROR) (return))
        (when (= keep 0) (return))))
    (when need-two-phase
      (let ([dok (let-view #:mut ([(rs rn) (vec-mut-slice rvals)])
                   (xs-decode-table-row-into! tm key raw rlen full-mask rs rn))])
        (unless dok
          (mut-set! err XS_SQLITE_CORRUPT)
          (xs-err-lit! XS_SQLITE_CORRUPT (bytes-lit "corrupt record"))
          (return))))
    (when (and (= ne 1) (= ns 0))
      (when (and (>= drv-r-ci 0) (< (zext u64 drv-r-ci) (vec-len rvals)))
        (let ([is-null (let-view ([(rs rn) (vec-slice rvals)])
                         (and (< (zext u64 drv-r-ci) rn)
                              (let-view ([cell (slice-at rs (zext u64 drv-r-ci))])
                                (= (field cell tag) SQLITE_NULL))))])
          (when is-null (return))))
      (let-view ([(rs rn) (vec-slice rvals)])
        (when (<= rnc rn)
          (let-view ([rsub (sub-slice rs 0 rnc)])
            (ignore (sql-results-push-left-vals! out left-rows lr rsub rnc)))))
      (return))
    (let ([out-nc (+ lnc rnc-i)])
      (let-view ([(rs rn) (vec-slice rvals)])
        (when (<= rnc rn)
          (let-view ([rsub (sub-slice rs 0 rnc)])
            (unless (xs-fill-comb! comb left-rows lr rsub rnc) (return))
            (var [ok : i32 1])
            (let-view ([(cs cn) (vec-slice comb)])
              (set! ok (xs-eval-extra-equi equi-l equi-r swapped ne drv-ei out-nc cs cn comb-sid))
              (when (> ok 0)
                (set! ok (xs-eval-pred-list step-res ns 0 out-nc 0 #f cs cn comb-sid))))
            (when (< ok 0) (mut-set! err XS_SQLITE_ERROR) (return))
            (when (> ok 0)
              (ignore (sql-results-push-left-vals! out left-rows lr rsub rnc)))))))))

(define-fn (sql-exec-dp-pk-match-row! [tm : (Ref SqlTable)] [lnc : i32] [add-hr : bool]
                                      [pushed : (Ref (Slice (OptionalBox SqlExpr) np))] [np : u64]
                                      [equi-l : (Ref (Slice (OptionalBox SqlExpr) ne))]
                                      [equi-r : (Ref (Slice (OptionalBox SqlExpr) ne))]
                                      [swapped : (Ref (Slice bool ne))] [ne : u64]
                                      [drv-ei : i32]
                                      [step-res : (Ref (Slice (OptionalBox SqlExpr) ns))] [ns : u64]
                                      [full-mask : u64] [right-sid : u64] [comb-sid : u64]
                                      [left-rows : (Ref SqlResultRows)] [lr : u64]
                                      [pk-key : i64] [raw : (Ref (Slice u8 rlen))] [rlen : u64]
                                      [out : (Mut SqlResultRows)]) -> i32
  #:effects (XsEvalExpr XsEvalWhere XsCmpExprAff XsSetError)
  (let* ([nc-i (field (field tm layout) ncols)]
         [rnc (if (> (+ nc-i (if add-hr 1 0)) 0) (zext u64 (+ nc-i (if add-hr 1 0))) 0)])
    (var [rvals : (Vec SqlResultCell) (vec-new #:types (SqlResultCell))])
    (xs-init-row-buf! rvals rnc)
    (var [comb : (Vec SqlResultCell) (vec-new #:types (SqlResultCell))])
    (var [err : i32 XS_SQLITE_OK])
    (xs-inlj-match-row! tm lnc add-hr pushed np equi-l equi-r swapped ne drv-ei -1 step-res ns
                        full-mask full-mask right-sid comb-sid left-rows lr rvals comb out err
                        pk-key raw rlen)
    err))

(define-fn (sql-exec-dp-inlj-probe! [eng : (Ref DbEngine)]
                                    [iid : u32] [tid : u32] [cid : i32] [is-cpk : bool]
                                    [lo : (Ref Bytes)] [hi : (Ref Bytes)]
                                    [tm : (Ref SqlTable)] [lnc : i32] [add-hr : bool]
                                    [pushed : (Ref (Slice (OptionalBox SqlExpr) np))] [np : u64]
                                    [equi-l : (Ref (Slice (OptionalBox SqlExpr) ne))]
                                    [equi-r : (Ref (Slice (OptionalBox SqlExpr) ne))]
                                    [swapped : (Ref (Slice bool ne))] [ne : u64]
                                    [drv-ei : i32] [drv-r-ci : i32]
                                    [step-res : (Ref (Slice (OptionalBox SqlExpr) ns))] [ns : u64]
                                    [chk-mask : u64] [full-mask : u64]
                                    [right-sid : u64] [comb-sid : u64]
                                    [left-rows : (Ref SqlResultRows)] [lr : u64]
                                    [out : (Mut SqlResultRows)]) -> i32
  #:effects (XsEvalExpr XsEvalWhere XsCmpExprAff XsSetError)
  (let* ([nc-i (field (field tm layout) ncols)]
         [rnc (if (> (+ nc-i (if add-hr 1 0)) 0) (zext u64 (+ nc-i (if add-hr 1 0))) 0)]
         [without (!= (field (field tm layout) without-rowid) 0)])
    (var [rvals : (Vec SqlResultCell) (vec-new #:types (SqlResultCell))])
    (xs-init-row-buf! rvals rnc)
    (var [comb : (Vec SqlResultCell) (vec-new #:types (SqlResultCell))])
    (var [err : i32 XS_SQLITE_OK])
    (var [scan-ok : bool #t])
    (if without
        (let ([rcid (if (>= cid 0) cid (db-engine-table-clustered-idx eng tid))])
          (if (< rcid 0)
              (set! scan-ok #f)
              (let ([cid-u (zext u32 rcid)])
                (handle
                  (if (or is-cpk (= iid cid-u))
                      (handle
                        (db-engine-idx-scan-kv-span-obj eng cid-u lo hi)
                        [(KEmitKvSpan _kb _ko _kl buf off len)
                         (let-view ([(bs bn) (bytes-slice buf)])
                           (if (and (<= off bn) (<= len (- bn off)))
                               (let-view ([raw (sub-slice bs off len)])
                                 (xs-inlj-match-row! tm lnc add-hr pushed np equi-l equi-r swapped ne
                                                     drv-ei drv-r-ci step-res ns chk-mask full-mask
                                                     right-sid comb-sid left-rows lr rvals comb out err 0 raw len))
                               (begin
                                 (set! err XS_SQLITE_CORRUPT)
                                 (xs-err-lit! XS_SQLITE_CORRUPT (bytes-lit "corrupt record")))))
                         (when (!= err XS_SQLITE_OK) (perform XsScanStop))])
                      (handle
                        (db-engine-idx-scan-clustered-rows-span-obj eng iid cid-u lo hi)
                        [(KEmitKvSpan _kb _ko _kl buf off len)
                         (let-view ([(bs bn) (bytes-slice buf)])
                           (if (and (<= off bn) (<= len (- bn off)))
                               (let-view ([raw (sub-slice bs off len)])
                                 (xs-inlj-match-row! tm lnc add-hr pushed np equi-l equi-r swapped ne
                                                     drv-ei drv-r-ci step-res ns chk-mask full-mask
                                                     right-sid comb-sid left-rows lr rvals comb out err 0 raw len))
                               (begin
                                 (set! err XS_SQLITE_CORRUPT)
                                 (xs-err-lit! XS_SQLITE_CORRUPT (bytes-lit "corrupt record")))))
                         (when (!= err XS_SQLITE_OK) (perform XsScanStop))]))
                  [(TableNotFound) (set! scan-ok #f)]
                  [(XsScanStop) (void)]))))
        (handle
          (handle
            (db-engine-idx-scan-rows-span-obj eng iid tid lo hi)
            [(EmitKvSpan k buf off len)
             (let-view ([(bs bn) (bytes-slice buf)])
               (if (and (<= off bn) (<= len (- bn off)))
                   (let-view ([raw (sub-slice bs off len)])
                     (xs-inlj-match-row! tm lnc add-hr pushed np equi-l equi-r swapped ne
                                         drv-ei drv-r-ci step-res ns chk-mask full-mask
                                         right-sid comb-sid left-rows lr rvals comb out err k raw len))
                   (begin
                     (set! err XS_SQLITE_CORRUPT)
                     (xs-err-lit! XS_SQLITE_CORRUPT (bytes-lit "corrupt record")))))
             (when (!= err XS_SQLITE_OK) (perform XsScanStop))])
          [(TableNotFound) (set! scan-ok #f)]
          [(XsScanStop) (void)]))
    (when (not scan-ok)
      (xs-err-lit! XS_SQLITE_ERROR (bytes-lit "index scan error"))
      (return XS_SQLITE_ERROR))
    err))

(define-fn (sql-exec-dp-inlj-probe-tx! [tx : (Mut TxState)]
                                       [iid : u32] [tid : u32] [cid : i32] [is-cpk : bool]
                                       [lo : (Ref Bytes)] [hi : (Ref Bytes)]
                                       [tm : (Ref SqlTable)] [lnc : i32] [add-hr : bool]
                                       [pushed : (Ref (Slice (OptionalBox SqlExpr) np))] [np : u64]
                                       [equi-l : (Ref (Slice (OptionalBox SqlExpr) ne))]
                                       [equi-r : (Ref (Slice (OptionalBox SqlExpr) ne))]
                                       [swapped : (Ref (Slice bool ne))] [ne : u64]
                                       [drv-ei : i32] [drv-r-ci : i32]
                                       [step-res : (Ref (Slice (OptionalBox SqlExpr) ns))] [ns : u64]
                                       [chk-mask : u64] [full-mask : u64]
                                       [right-sid : u64] [comb-sid : u64]
                                       [left-rows : (Ref SqlResultRows)] [lr : u64]
                                       [out : (Mut SqlResultRows)]) -> i32
  #:effects (XsEvalExpr XsEvalWhere XsCmpExprAff XsSetError)
  (let* ([nc-i (field (field tm layout) ncols)]
         [rnc (if (> (+ nc-i (if add-hr 1 0)) 0) (zext u64 (+ nc-i (if add-hr 1 0))) 0)]
         [without (!= (field (field tm layout) without-rowid) 0)])
    (var [rvals : (Vec SqlResultCell) (vec-new #:types (SqlResultCell))])
    (xs-init-row-buf! rvals rnc)
    (var [comb : (Vec SqlResultCell) (vec-new #:types (SqlResultCell))])
    (var [err : i32 XS_SQLITE_OK])
    (var [scan-ok : bool #t])
    (if without
        (let ([rcid (if (>= cid 0) cid (tx-table-clustered-idx tx tid))])
          (if (< rcid 0)
              (set! scan-ok #f)
              (let ([cid-u (zext u32 rcid)])
                (handle
                  (if (or is-cpk (= iid cid-u))
                      (handle
                        (tx-idx-scan-kv-span tx cid-u lo hi)
                        [(KEmitKvSpan _kb _ko _kl buf off len)
                         (when (= err XS_SQLITE_OK)
                           (let-view ([(bs bn) (bytes-slice buf)])
                             (if (and (<= off bn) (<= len (- bn off)))
                                 (let-view ([raw (sub-slice bs off len)])
                                   (xs-inlj-match-row! tm lnc add-hr pushed np equi-l equi-r swapped ne
                                                       drv-ei drv-r-ci step-res ns chk-mask full-mask
                                                       right-sid comb-sid left-rows lr rvals comb out err 0 raw len))
                                 (begin
                                   (set! err XS_SQLITE_CORRUPT)
                                   (xs-err-lit! XS_SQLITE_CORRUPT (bytes-lit "corrupt record"))))))])
                      (handle
                        (tx-idx-scan-clustered-rows-span tx iid cid-u lo hi)
                        [(KEmitKvSpan _kb _ko _kl buf off len)
                         (when (= err XS_SQLITE_OK)
                           (let-view ([(bs bn) (bytes-slice buf)])
                             (if (and (<= off bn) (<= len (- bn off)))
                                 (let-view ([raw (sub-slice bs off len)])
                                   (xs-inlj-match-row! tm lnc add-hr pushed np equi-l equi-r swapped ne
                                                       drv-ei drv-r-ci step-res ns chk-mask full-mask
                                                       right-sid comb-sid left-rows lr rvals comb out err 0 raw len))
                                 (begin
                                   (set! err XS_SQLITE_CORRUPT)
                                   (xs-err-lit! XS_SQLITE_CORRUPT (bytes-lit "corrupt record"))))))])
                  )
                  [(TableNotFound) (set! scan-ok #f)]))))
        (handle
          (handle
            (tx-idx-scan-rows-span tx iid tid lo hi #f)
            [(EmitKvSpan k buf off len)
             (when (= err XS_SQLITE_OK)
               (let-view ([(bs bn) (bytes-slice buf)])
                 (if (and (<= off bn) (<= len (- bn off)))
                     (let-view ([raw (sub-slice bs off len)])
                       (xs-inlj-match-row! tm lnc add-hr pushed np equi-l equi-r swapped ne
                                           drv-ei drv-r-ci step-res ns chk-mask full-mask
                                           right-sid comb-sid left-rows lr rvals comb out err k raw len))
                     (begin
                       (set! err XS_SQLITE_CORRUPT)
                       (xs-err-lit! XS_SQLITE_CORRUPT (bytes-lit "corrupt record"))))))])
          [(TableNotFound) (set! scan-ok #f)]))
    (when (not scan-ok)
      (xs-err-lit! XS_SQLITE_ERROR (bytes-lit "index scan error"))
      (return XS_SQLITE_ERROR))
    err))

(define-fn (xs-stream-hash-on-row! [tm : (Ref SqlTable)] [lnc : i32] [add-hr : bool]
                                   [ht : (Mut SqlHashJoin)]
                                   [pushed : (Ref (Slice (OptionalBox SqlExpr) np))] [np : u64]
                                   [equi-r : (Ref (Slice (OptionalBox SqlExpr) ne))] [ne : u64]
                                   [step-res : (Ref (Slice (OptionalBox SqlExpr) ns))] [ns : u64]
                                   [key-mask : u64] [full-mask : u64]
                                   [right-sid : u64] [comb-sid : u64]
                                   [left-rows : (Ref SqlResultRows)]
                                   [rvals : (Mut (Vec SqlResultCell))]
                                   [comb : (Mut (Vec SqlResultCell))]
                                   [out : (Mut SqlResultRows)]
                                   [err : (Mut i32)]
                                   [key : i64] [buf : (Ref Bytes)] [off : u64] [len : u64]) -> bool
  #:effects (XsEvalExpr XsEvalWhere XsSetError SqlCollate)
  (when (!= (deref err) XS_SQLITE_OK) (return #f))
  (let* ([nc-i (field (field tm layout) ncols)]
         [has-rowid (= (field (field tm layout) without-rowid) 0)]
         [rnc-i (+ nc-i (if add-hr 1 0))]
         [nc (if (> nc-i 0) (zext u64 nc-i) 0)]
         [rnc (if (> rnc-i 0) (zext u64 rnc-i) 0)]
         [out-nc (+ lnc rnc-i)])
    (let-view ([(bs bn) (bytes-slice buf)])
      (when (or (> off bn) (> len (- bn off)))
        (mut-set! err XS_SQLITE_CORRUPT)
        (xs-err-lit! XS_SQLITE_CORRUPT (bytes-lit "corrupt record"))
        (return #f))
      (let-view ([raw (sub-slice bs off len)])
        (let ([dok (let-view #:mut ([(rs rn) (vec-mut-slice rvals)])
                     (xs-decode-table-row-into! tm key raw len key-mask rs rn))])
          (unless dok
            (mut-set! err XS_SQLITE_CORRUPT)
            (xs-err-lit! XS_SQLITE_CORRUPT (bytes-lit "corrupt record"))
            (return #f)))
        (when (and add-hr (< nc (vec-len rvals)))
          (vec-set! rvals nc (xs-int-cell key)))
        (when (> np 0)
          (let ([keep (let-view ([(rs rn) (vec-slice rvals)])
                        (xs-eval-pred-list pushed np lnc rnc-i key has-rowid rs rn right-sid))])
            (when (< keep 0) (mut-set! err XS_SQLITE_ERROR) (return #f))
            (when (= keep 0) (return #t))))
        ;; Probe hash table with `equi-r[0..ne]`
        (sql-hash-begin! ht #f)
        (var [valid : bool #t])
        (let-view ([(rs rn) (vec-slice rvals)])
          (for-index ([k ne])
            (when valid
              (let-view ([eb (slice-at equi-r k)])
                (let-view ([(es en) (optional-box-view eb)])
                  (if (= en 0)
                      (set! valid #f)
                      (let-view ([e (slice-at es 0)])
                        (var [v : SqlResultCell (sql-null-cell)])
                        (unless (perform XsEvalExpr lnc rnc-i e key has-rowid rs rn right-sid #t v)
                          (mut-set! err XS_SQLITE_ERROR)
                          (return #f))
                        (let ([kok (let-view ([(vs vl) (sql-cell-bytes v)])
                                     (sql-hash-key! ht (field v tag) (field v i) (field v f) vs vl))])
                          (unless kok (set! valid #f))))))))))
        (unless valid (return #t))
        (var [decoded-full : bool (= (bitand full-mask (bitnot key-mask)) 0)])
        (loop ()
          (let ([br (sql-hash-next! ht)])
            (when (>= br 0)
              (when (not decoded-full)
                (let ([dok (let-view #:mut ([(rs rn) (vec-mut-slice rvals)])
                             (xs-decode-table-row-into! tm key raw len full-mask rs rn))])
                  (unless dok
                    (mut-set! err XS_SQLITE_CORRUPT)
                    (xs-err-lit! XS_SQLITE_CORRUPT (bytes-lit "corrupt record"))
                    (return #f)))
                (when (and add-hr (< nc (vec-len rvals)))
                  (vec-set! rvals nc (xs-int-cell key)))
                (set! decoded-full #t))
              (let ([bru (zext u64 br)])
                (let-view ([(rs rn) (vec-slice rvals)])
                  (when (<= rnc rn)
                    (let-view ([rsub (sub-slice rs 0 rnc)])
                      (if (= ns 0)
                          (ignore (sql-results-push-left-vals! out left-rows bru rsub rnc))
                          (when (xs-fill-comb! comb left-rows bru rsub rnc)
                            (let ([ok (let-view ([(cs cn) (vec-slice comb)])
                                        (xs-eval-pred-list step-res ns 0 out-nc 0 #f cs cn comb-sid))])
                              (when (< ok 0) (mut-set! err XS_SQLITE_ERROR) (return #f))
                              (when (> ok 0)
                                (ignore (sql-results-push-left-vals! out left-rows bru rsub rnc))))))))))
              (recur))))
        #t))))

(define-fn (sql-exec-dp-stream-hash! [eng : (Ref DbEngine)] [tid : u32] [cid : i32]
                                     [tm : (Ref SqlTable)] [lnc : i32] [add-hr : bool]
                                     [ht : (Mut SqlHashJoin)]
                                     [pushed : (Ref (Slice (OptionalBox SqlExpr) np))] [np : u64]
                                     [equi-r : (Ref (Slice (OptionalBox SqlExpr) ne))] [ne : u64]
                                     [step-res : (Ref (Slice (OptionalBox SqlExpr) ns))] [ns : u64]
                                     [key-mask : u64] [full-mask : u64]
                                     [right-sid : u64] [comb-sid : u64]
                                     [left-rows : (Ref SqlResultRows)]
                                     [out : (Mut SqlResultRows)]) -> i32
  #:effects (XsEvalExpr XsEvalWhere XsSetError SqlCollate)
  (let* ([nc-i (field (field tm layout) ncols)]
         [rnc (if (> (+ nc-i (if add-hr 1 0)) 0) (zext u64 (+ nc-i (if add-hr 1 0))) 0)]
         [without (!= (field (field tm layout) without-rowid) 0)])
    (var [rvals : (Vec SqlResultCell) (vec-new #:types (SqlResultCell))])
    (xs-init-row-buf! rvals rnc)
    (var [comb : (Vec SqlResultCell) (vec-new #:types (SqlResultCell))])
    (var [err : i32 XS_SQLITE_OK])
    (var [scan-ok : bool #t])
    (if without
        (let ([rcid (if (>= cid 0) cid (db-engine-table-clustered-idx eng tid))])
          (if (< rcid 0)
              (set! scan-ok #f)
              (handle
                (handle
                  (db-engine-idx-scan-all-kv-span-obj eng (zext u32 rcid))
                  [(KEmitKvSpan _kb _ko _kl buf off len)
                   (unless (xs-stream-hash-on-row! tm lnc add-hr ht pushed np equi-r ne step-res ns
                                                   key-mask full-mask right-sid comb-sid left-rows
                                                   rvals comb out err 0 buf off len)
                     (perform XsScanStop))])
                [(TableNotFound) (set! scan-ok #f)]
                [(XsScanStop) (void)])))
        (handle
          (handle
            (db-engine-scan-range-span-obj eng tid XS_INT64_MIN XS_INT64_MAX)
            [(EmitKvSpan k buf off len)
             (unless (xs-stream-hash-on-row! tm lnc add-hr ht pushed np equi-r ne step-res ns
                                             key-mask full-mask right-sid comb-sid left-rows
                                             rvals comb out err k buf off len)
               (perform XsScanStop))])
          [(TableNotFound) (set! scan-ok #f)]
          [(XsScanStop) (void)]))
    (when (not scan-ok)
      (xs-err-lit! XS_SQLITE_ERROR (bytes-lit "table scan error"))
      (return XS_SQLITE_ERROR))
    err))

(define-fn (sql-exec-dp-stream-hash-tx! [tx : (Mut TxState)] [tid : u32] [cid : i32]
                                        [tm : (Ref SqlTable)] [lnc : i32] [add-hr : bool]
                                        [ht : (Mut SqlHashJoin)]
                                        [pushed : (Ref (Slice (OptionalBox SqlExpr) np))] [np : u64]
                                        [equi-r : (Ref (Slice (OptionalBox SqlExpr) ne))] [ne : u64]
                                        [step-res : (Ref (Slice (OptionalBox SqlExpr) ns))] [ns : u64]
                                        [key-mask : u64] [full-mask : u64]
                                        [right-sid : u64] [comb-sid : u64]
                                        [left-rows : (Ref SqlResultRows)]
                                        [out : (Mut SqlResultRows)]) -> i32
  #:effects (XsEvalExpr XsEvalWhere XsSetError SqlCollate)
  (let* ([nc-i (field (field tm layout) ncols)]
         [rnc (if (> (+ nc-i (if add-hr 1 0)) 0) (zext u64 (+ nc-i (if add-hr 1 0))) 0)]
         [without (!= (field (field tm layout) without-rowid) 0)])
    (var [rvals : (Vec SqlResultCell) (vec-new #:types (SqlResultCell))])
    (xs-init-row-buf! rvals rnc)
    (var [comb : (Vec SqlResultCell) (vec-new #:types (SqlResultCell))])
    (var [err : i32 XS_SQLITE_OK])
    (var [scan-ok : bool #t])
    (if without
        (let ([rcid (if (>= cid 0) cid (tx-table-clustered-idx tx tid))])
          (if (< rcid 0)
              (set! scan-ok #f)
              (handle
                (handle
                  (tx-idx-scan-all-kv-span tx (zext u32 rcid))
                  [(KEmitKvSpan _kb _ko _kl buf off len)
                   (ignore (xs-stream-hash-on-row! tm lnc add-hr ht pushed np equi-r ne step-res ns
                                                   key-mask full-mask right-sid comb-sid left-rows
                                                   rvals comb out err 0 buf off len))])
                [(TableNotFound) (set! scan-ok #f)])))
        (handle
          (handle
            (tx-scan-range-span tx tid XS_INT64_MIN XS_INT64_MAX)
            [(EmitKvSpan k buf off len)
             (ignore (xs-stream-hash-on-row! tm lnc add-hr ht pushed np equi-r ne step-res ns
                                             key-mask full-mask right-sid comb-sid left-rows
                                             rvals comb out err k buf off len))])
          [(TableNotFound) (set! scan-ok #f)]))
    (when (not scan-ok)
      (xs-err-lit! XS_SQLITE_ERROR (bytes-lit "table scan error"))
      (return XS_SQLITE_ERROR))
    err))

;; ============================================================================
;; 6. Streaming Aggregate & CTE-Product Fallback Executors (`aggregate.brk`)
;; ============================================================================

(define-fn (xs-eval-agg-arg! #:forall (T)
                             [udfs : (Ref (SqlFunctions T))]
                             [accs : (Ref SqlAggregates)] [col : u64]
                             [arg : (Ref SqlExpr)]
                             [col-off : i32] [ncols : i32]
                             [rowid : i64] [has-rowid : bool]
                             [row : (Ref (Slice SqlResultCell nr))] [nr : u64]
                             [scope-id : u64] [has-agg-or-win : bool]
                             [out : (Mut SqlResultCell)]) -> bool
  #:effects (XsEvalExpr XsBoundLeaf)
  (when (and (= (field arg kind) EXPR_FUNC)
             (= (with-view ([as arg -> args]) (boxed-slice-len as)) 2)
             (sql-aggs-numeric? accs col)
             (not has-agg-or-win))
    (let ([has-udf (and (not (cstring-null? (field arg col)))
                        (let-view ([(cs cn) (cstring-view (field arg col))])
                          (sql-function? udfs cs cn 2 #f)))])
      (when (not has-udf)
        (with-view ([as-b arg -> args])
          (let-view ([(as an) (boxed-slice-view as-b)])
            (when (>= an 2)
              (let-view ([a0b (slice-at as 0)] [a1b (slice-at as 1)])
                (let-view ([(a0s a0n) (optional-box-view a0b)]
                           [(a1s a1n) (optional-box-view a1b)])
                  (when (and (> a0n 0) (> a1n 0))
                    (let-view ([e0 (slice-at a0s 0)] [e1 (slice-at a1s 0)])
                      (var [fmt : SqlResultCell (sql-null-cell)])
                      (var [num : SqlResultCell (sql-null-cell)])
                      (when (and (perform XsBoundLeaf col-off ncols e0 rowid has-rowid row nr scope-id fmt)
                                 (= (field fmt tag) SQLITE_TEXT)
                                 (perform XsBoundLeaf col-off ncols e1 rowid has-rowid row nr scope-id num)
                                 (or (= (field num tag) SQLITE_INTEGER) (= (field num tag) SQLITE_FLOAT)))
                        (let ([d (if (= (field num tag) SQLITE_INTEGER) (i64->f64 (field num i)) (field num f))])
                          (let ([ok (let-view ([(fs fn) (sql-cell-bytes fmt)])
                                      (!= (ext-numeric! (field (field arg facts) extension-id) fs fn d out) 0))])
                            (when ok (return #t)))))))))))))))
  (perform XsEvalExpr col-off ncols arg rowid has-rowid row nr scope-id #t out))

(define-fn (xs-agg-step-cell! [accs : (Mut SqlAggregates)] [col : u64]
                              [v : (Ref SqlResultCell)] [has-sep : bool]
                              [sep : (Ref SqlResultCell)]) -> Unit
  #:effects (SqlCollate)
  (let-view ([(vs vl) (sql-cell-bytes v)] [(ss sl) (sql-cell-bytes sep)])
    (if has-sep
        (ignore (sql-aggs-step! accs 0 col 1
                  (field v tag) (field v subtype) (field v i) (field v f) vs vl
                  (field sep tag) (field sep i) (field sep f) ss sl))
        (let-view ([ss0 (sub-slice ss 0 0)])
          (ignore (sql-aggs-step! accs 0 col 1
                    (field v tag) (field v subtype) (field v i) (field v f) vs vl
                    0 0 0.0 ss0 0))))))

(define-fn (xs-agg-step-row! #:forall (T)
                             [udfs : (Ref (SqlFunctions T))]
                             [accs : (Mut SqlAggregates)]
                             [agg-nodes : (Ref (Slice (OptionalBox SqlExpr) na))]
                             [direct-col : (Ref (Slice i32 na))] [na : u64]
                             [nc-i : i32] [has-rowid : bool] [scope-id : u64] [has-agg-or-win : bool]
                             [row-buf : (Ref (Vec SqlResultCell))] [key : i64]
                             [err : (Mut i32)]) -> bool
  #:effects (XsEvalExpr XsBoundLeaf SqlCollate)
  (let ([null-c (sql-null-cell)])
    (let-view ([(rs rn) (vec-slice row-buf)])
      (for-index ([a na])
        (let ([dc (slice-ref direct-col a)])
          (cond
            [(= dc -2)
             (xs-agg-step-cell! accs a null-c #f null-c)]
            [(and (>= dc 0) (< (zext u64 dc) rn))
             (let-view ([cv (slice-at rs (zext u64 dc))])
               (xs-agg-step-cell! accs a cv #f null-c))]
            [(<= dc -3)
             (let ([ci (- -3 dc)])
               (if (and (>= ci 0) (< (zext u64 ci) rn))
                   (let-view ([cv (slice-at rs (zext u64 ci))])
                     (if (= (field cv tag) SQLITE_NULL)
                         (xs-agg-step-cell! accs a null-c #f null-c)
                         (let ([lv (xs-int-cell (sql-cell-length cv))])
                           (xs-agg-step-cell! accs a lv #f null-c))))
                   (xs-agg-step-cell! accs a null-c #f null-c)))]
            [else
             (let-view ([nb (slice-at agg-nodes a)])
               (let-view ([(ns nn) (optional-box-view nb)])
                 (when (> nn 0)
                   (let-view ([an (slice-at ns 0)])
                     (with-view ([args-b an -> args])
                       (let-view ([(as argc) (boxed-slice-view args-b)])
                         (var [v0 : SqlResultCell (sql-null-cell)])
                         (when (>= argc 1)
                           (let-view ([a0b (slice-at as 0)])
                             (let-view ([(a0s a0n) (optional-box-view a0b)])
                               (when (> a0n 0)
                                 (let-view ([e0 (slice-at a0s 0)])
                                   (unless (xs-eval-agg-arg! udfs accs a e0 0 nc-i key has-rowid rs rn scope-id has-agg-or-win v0)
                                     (mut-set! err XS_SQLITE_ERROR)
                                     (return #f)))))))
                         (if (>= argc 2)
                             (begin
                               (var [v1 : SqlResultCell (sql-null-cell)])
                               (let-view ([a1b (slice-at as 1)])
                                 (let-view ([(a1s a1n) (optional-box-view a1b)])
                                   (when (> a1n 0)
                                     (let-view ([e1 (slice-at a1s 0)])
                                       (unless (perform XsEvalExpr 0 nc-i e1 key has-rowid rs rn scope-id #t v1)
                                         (mut-set! err XS_SQLITE_ERROR)
                                         (return #f))))))
                               (xs-agg-step-cell! accs a v0 #t v1))
                             (xs-agg-step-cell! accs a v0 #f null-c))))))))])))))
  #t)

(define-fn (xs-agg-on-idx-key! #:forall (T)
                               [udfs : (Ref (SqlFunctions T))]
                               [enums : (Ref SqlEnums)] [tm : (Ref SqlTable)] [tid : u32]
                               [im : (Ref SqlIndex)] [has-im : bool]
                               [accs : (Mut SqlAggregates)] [input-state : (Mut i32)]
                               [where-mask : u64] [agg-mask : u64]
                               [preds : (Ref (Slice (OptionalBox SqlExpr) np))] [np : u64]
                               [ids : (Ref (Slice i32 n-res))] [n-res : u64]
                               [agg-nodes : (Ref (Slice (OptionalBox SqlExpr) na))]
                               [direct-col : (Ref (Slice i32 na))] [na : u64]
                               [scope-id : u64] [has-agg-or-win : bool]
                               [row-buf : (Mut (Vec SqlResultCell))]
                               [err : (Mut i32)]
                               [key : i64] [buf : (Ref Bytes)] [off : u64] [len : u64]) -> i32
  #:effects (CpLookupColumn CpLookupKColumn XsMarkIdxRowLookup XsEvalExpr XsEvalWhere XsBoundLeaf
             XsCheckInterrupt XsSetError SqlCollate)
  (when (!= (deref err) XS_SQLITE_OK) (return (deref err)))
  (when (and (> na 0) (= (bitand (sql-aggs-count accs) 63) 0) (perform XsCheckInterrupt))
    (mut-set! err XS_SQLITE_INTERRUPT)
    (return XS_SQLITE_INTERRUPT))
  (let-view ([(bs bn) (bytes-slice buf)])
    (when (or (> off bn) (> len (- bn off)))
      (mut-set! err XS_SQLITE_CORRUPT)
      (xs-err-lit! XS_SQLITE_CORRUPT (bytes-lit "corrupt index key"))
      (return XS_SQLITE_CORRUPT))
    (let-view ([raw (sub-slice bs off len)])
      (when (and (= n-res 0) has-im (>= (deref input-state) 0)
                 (sql-agg-bind-direct! accs tm direct-col na #t im input-state))
        (let ([rc (sql-aggs-key! accs key raw len)])
          (when (< rc 0)
            (mut-set! err XS_SQLITE_CORRUPT)
            (xs-err-lit! XS_SQLITE_CORRUPT (bytes-lit "corrupt index key"))
            (return XS_SQLITE_CORRUPT))
          (when (<= rc 0) (return XS_SQLITE_OK))))
      (let ([nc-i (field (field tm layout) ncols)]
            [has-rowid (= (field (field tm layout) without-rowid) 0)]
            [need-mask (bitor where-mask agg-mask)])
        (when (and (!= need-mask 0) has-im)
          (let ([drc (let-view #:mut ([(rs rn) (vec-mut-slice row-buf)])
                       (xs-decode-idx-key-into! enums tm tid im key raw len need-mask rs rn))])
            (when (!= drc XS_SQLITE_OK)
              (mut-set! err drc)
              (xs-err-lit! drc (bytes-lit "corrupt index key"))
              (return drc))))
        (when (> n-res 0)
          (let ([keep (let-view ([(rs rn) (vec-slice row-buf)])
                        (xs-eval-indexed-preds preds np ids n-res 0 nc-i key has-rowid rs rn scope-id))])
            (when (< keep 0) (mut-set! err XS_SQLITE_ERROR) (return XS_SQLITE_ERROR))
            (when (= keep 0) (return XS_SQLITE_OK))))
        (ignore (xs-agg-step-row! udfs accs agg-nodes direct-col na nc-i has-rowid scope-id has-agg-or-win row-buf key err))
        (deref err)))))

(define-fn (xs-agg-on-row! #:forall (T)
                           [udfs : (Ref (SqlFunctions T))]
                           [tm : (Ref SqlTable)] [emp-im : (Ref SqlIndex)]
                           [accs : (Mut SqlAggregates)] [input-state : (Mut i32)]
                           [filter : (Ref SqlAggFilter)]
                           [like-flt : (Ref XsRawLikeFilter)]
                           [where-mask : u64] [agg-mask : u64]
                           [preds : (Ref (Slice (OptionalBox SqlExpr) np))] [np : u64]
                           [ids : (Ref (Slice i32 n-res))] [n-res : u64]
                           [agg-nodes : (Ref (Slice (OptionalBox SqlExpr) na))]
                           [direct-col : (Ref (Slice i32 na))] [na : u64]
                           [scope-id : u64] [has-agg-or-win : bool]
                           [row-buf : (Mut (Vec SqlResultCell))]
                           [err : (Mut i32)]
                           [key : i64] [buf : (Ref Bytes)] [off : u64] [len : u64]) -> bool
  #:effects (XsEvalExpr XsEvalWhere XsBoundLeaf XsCheckInterrupt XsSetError SqlCollate)
  (when (!= (deref err) XS_SQLITE_OK) (return #f))
  (when (and (> na 0) (= (bitand (sql-aggs-count accs) 63) 0) (perform XsCheckInterrupt))
    (mut-set! err XS_SQLITE_INTERRUPT)
    (return #f))
  (let ([nc-i (field (field tm layout) ncols)]
        [has-rowid (= (field (field tm layout) without-rowid) 0)]
        [ipk (field (field tm layout) int-pk-col)])
    (let-view ([(bs bn) (bytes-slice buf)])
      (when (or (> off bn) (> len (- bn off)))
        (mut-set! err XS_SQLITE_CORRUPT)
        (xs-err-lit! XS_SQLITE_CORRUPT (bytes-lit "corrupt record"))
        (return #f))
      (let-view ([raw (sub-slice bs off len)])
        (var [passed : bool (= n-res 0)])
        (when (sql-agg-filter-active? filter)
          (let ([m (sql-agg-match-record filter accs key ipk raw len)])
            (when (< m 0) (return #t))
            (set! passed (> m 0))))
        (when (not passed)
          (let ([lm (xs-match-raw-like like-flt raw len)])
            (when (< lm 0) (return #t))
            (when (> lm 0) (set! passed #t))))
        (when (not passed)
          (let ([dok (let-view #:mut ([(rs rn) (vec-mut-slice row-buf)])
                       (xs-decode-table-row-into! tm key raw len where-mask rs rn))])
            (unless dok
              (mut-set! err XS_SQLITE_CORRUPT)
              (xs-err-lit! XS_SQLITE_CORRUPT (bytes-lit "corrupt record"))
              (return #f)))
          (let ([keep (let-view ([(rs rn) (vec-slice row-buf)])
                        (xs-eval-indexed-preds preds np ids n-res 0 nc-i key has-rowid rs rn scope-id))])
            (when (< keep 0) (mut-set! err XS_SQLITE_ERROR) (return #f))
            (when (= keep 0) (return #t))))
        (when (and (>= (deref input-state) 0)
                   (sql-agg-bind-direct! accs tm direct-col na #f emp-im input-state))
          (unless (sql-aggs-record! accs key raw len)
            (mut-set! err XS_SQLITE_CORRUPT)
            (xs-err-lit! XS_SQLITE_CORRUPT (bytes-lit "corrupt record"))
            (return #f))
          (return #t))
        (when (if passed (!= agg-mask 0) (!= (bitand agg-mask (bitnot where-mask)) 0))
          (let ([dok (let-view #:mut ([(rs rn) (vec-mut-slice row-buf)])
                       (xs-decode-table-row-into! tm key raw len agg-mask rs rn))])
            (unless dok
              (mut-set! err XS_SQLITE_CORRUPT)
              (xs-err-lit! XS_SQLITE_CORRUPT (bytes-lit "corrupt record"))
              (return #f))))
        (xs-agg-step-row! udfs accs agg-nodes direct-col na nc-i has-rowid scope-id has-agg-or-win row-buf key err)))))

(define-fn (sql-exec-agg-idx-blocks! #:forall (T)
                                     [eng : (Ref DbEngine)]
                                     [iid : u32] [lo : (Ref Bytes)] [hi : (Ref Bytes)]
                                     [a : (Mut ScanAggregate)]
                                     [udfs : (Ref (SqlFunctions T))]
                                     [enums : (Ref SqlEnums)] [tm : (Ref SqlTable)] [tid : u32]
                                     [im : (Ref SqlIndex)] [has-im : bool]
                                     [accs : (Mut SqlAggregates)]
                                     [where-mask : u64] [agg-mask : u64]
                                     [preds : (Ref (Slice (OptionalBox SqlExpr) np))] [np : u64]
                                     [ids : (Ref (Slice i32 n-res))] [n-res : u64]
                                     [agg-nodes : (Ref (Slice (OptionalBox SqlExpr) na))]
                                     [direct-col : (Ref (Slice i32 na))] [na : u64]
                                     [scope-id : u64] [has-agg-or-win : bool]) -> i64
  #:effects (CpLookupColumn CpLookupKColumn XsMarkIdxRowLookup XsEvalExpr XsEvalWhere XsBoundLeaf
             XsCheckInterrupt XsSetError SqlCollate SqlAggInterrupt)
  (let ([nc-i (field (field tm layout) ncols)]
        [scratch (bytes-empty)])
    (var [row-buf : (Vec SqlResultCell) (vec-new #:types (SqlResultCell))])
    (xs-init-row-buf! row-buf (if (> nc-i 0) (zext u64 nc-i) 0))
    (var [input-state : i32 0])
    (var [err : i32 XS_SQLITE_OK])
    (var [res : i64 0])
    (handle
      (set! res
        (zext i64
          (handle (db-engine-idx-scan-blocks-fast eng iid lo hi)
            [(KEmitKeyBlock lf start end)
             (handle
               (index-aggregate-block! a scratch lf start end)
               [(KEmitKeySpan buf off len rowid)
                (let ([rc (xs-agg-on-idx-key! udfs enums tm tid im has-im accs input-state
                                              where-mask agg-mask preds np ids n-res
                                              agg-nodes direct-col na scope-id has-agg-or-win
                                              row-buf err rowid buf off len)])
                  (when (< rc 0) (perform IndexCorrupt))
                  (when (!= rc 0) (perform XsScanStop)))])])))
      [(TableNotFound) (set! res -1)]
      [(IndexInterrupt) (set! res -9)]
      [(IndexCorrupt) (set! res -11)]
      [(XsScanStop) (set! res (if (!= err XS_SQLITE_OK) (- (sext i64 err)) 0))])
    (if (and (>= res 0) (!= err XS_SQLITE_OK)) (- (sext i64 err)) res)))

(define-fn (sql-exec-agg-idx-blocks-obj! #:forall (T)
                                         [eng : (Ref DbEngine)]
                                         [iid : u32] [lo : (Ref Bytes)] [hi : (Ref Bytes)]
                                         [a : (Mut ScanAggregate)]
                                         [udfs : (Ref (SqlFunctions T))]
                                         [enums : (Ref SqlEnums)] [tm : (Ref SqlTable)] [tid : u32]
                                         [im : (Ref SqlIndex)] [has-im : bool]
                                         [accs : (Mut SqlAggregates)]
                                         [where-mask : u64] [agg-mask : u64]
                                         [preds : (Ref (Slice (OptionalBox SqlExpr) np))] [np : u64]
                                         [ids : (Ref (Slice i32 n-res))] [n-res : u64]
                                         [agg-nodes : (Ref (Slice (OptionalBox SqlExpr) na))]
                                         [direct-col : (Ref (Slice i32 na))] [na : u64]
                                         [scope-id : u64] [has-agg-or-win : bool]) -> i64
  #:effects (CpLookupColumn CpLookupKColumn XsMarkIdxRowLookup XsEvalExpr XsEvalWhere XsBoundLeaf
             XsCheckInterrupt XsSetError SqlCollate SqlAggInterrupt)
  (let ([nc-i (field (field tm layout) ncols)]
        [scratch (bytes-empty)])
    (var [row-buf : (Vec SqlResultCell) (vec-new #:types (SqlResultCell))])
    (xs-init-row-buf! row-buf (if (> nc-i 0) (zext u64 nc-i) 0))
    (var [input-state : i32 0])
    (var [err : i32 XS_SQLITE_OK])
    (var [res : i64 0])
    (handle
      (set! res
        (zext i64
          (handle (db-engine-idx-scan-blocks-obj eng iid lo hi)
            [(KEmitKeyBlock lf start end)
             (handle
               (index-aggregate-block! a scratch lf start end)
               [(KEmitKeySpan buf off len rowid)
                (let ([rc (xs-agg-on-idx-key! udfs enums tm tid im has-im accs input-state
                                              where-mask agg-mask preds np ids n-res
                                              agg-nodes direct-col na scope-id has-agg-or-win
                                              row-buf err rowid buf off len)])
                  (when (< rc 0) (perform IndexCorrupt))
                  (when (!= rc 0) (perform XsScanStop)))])])))
      [(TableNotFound) (set! res -1)]
      [(IndexInterrupt) (set! res -9)]
      [(IndexCorrupt) (set! res -11)]
      [(XsScanStop) (set! res (if (!= err XS_SQLITE_OK) (- (sext i64 err)) 0))])
    (if (and (>= res 0) (!= err XS_SQLITE_OK)) (- (sext i64 err)) res)))

(define-fn (sql-exec-agg-idx-blocks-tx! #:forall (T)
                                        [tx : (Mut TxState)]
                                        [iid : u32] [lo : (Ref Bytes)] [hi : (Ref Bytes)]
                                        [a : (Mut ScanAggregate)]
                                        [udfs : (Ref (SqlFunctions T))]
                                        [enums : (Ref SqlEnums)] [tm : (Ref SqlTable)] [tid : u32]
                                        [im : (Ref SqlIndex)] [has-im : bool]
                                        [accs : (Mut SqlAggregates)]
                                        [where-mask : u64] [agg-mask : u64]
                                        [preds : (Ref (Slice (OptionalBox SqlExpr) np))] [np : u64]
                                        [ids : (Ref (Slice i32 n-res))] [n-res : u64]
                                        [agg-nodes : (Ref (Slice (OptionalBox SqlExpr) na))]
                                        [direct-col : (Ref (Slice i32 na))] [na : u64]
                                        [scope-id : u64] [has-agg-or-win : bool]) -> i64
  #:effects (CpLookupColumn CpLookupKColumn XsMarkIdxRowLookup XsEvalExpr XsEvalWhere XsBoundLeaf
             XsCheckInterrupt XsSetError SqlCollate SqlAggInterrupt)
  (let ([nc-i (field (field tm layout) ncols)]
        [scratch (bytes-empty)])
    (var [row-buf : (Vec SqlResultCell) (vec-new #:types (SqlResultCell))])
    (xs-init-row-buf! row-buf (if (> nc-i 0) (zext u64 nc-i) 0))
    (var [input-state : i32 0])
    (var [err : i32 XS_SQLITE_OK])
    (var [res : i64 0])
    (handle
      (set! res
        (zext i64
          (handle (tx-idx-scan-blocks tx iid lo hi)
            [(KEmitKeyBlock lf start end)
             (handle
               (index-aggregate-block! a scratch lf start end)
               [(KEmitKeySpan buf off len rowid)
                (let ([rc (xs-agg-on-idx-key! udfs enums tm tid im has-im accs input-state
                                              where-mask agg-mask preds np ids n-res
                                              agg-nodes direct-col na scope-id has-agg-or-win
                                              row-buf err rowid buf off len)])
                  (when (< rc 0) (perform IndexCorrupt))
                  (when (!= rc 0) (perform XsScanStop)))])])))
      [(TableNotFound) (set! res -1)]
      [(IndexInterrupt) (set! res -9)]
      [(IndexCorrupt) (set! res -11)]
      [(XsScanStop) (set! res (if (!= err XS_SQLITE_OK) (- (sext i64 err)) 0))])
    (if (and (>= res 0) (!= err XS_SQLITE_OK)) (- (sext i64 err)) res)))

(define-fn (sql-exec-agg-base-fallback! #:forall (T)
                                        [eng : (Ref DbEngine)] [mode : i32]
                                        [udfs : (Ref (SqlFunctions T))]
                                        [tm : (Ref SqlTable)] [tid : u32] [im : (Ref SqlIndex)]
                                        [path : (Ref SqlBasePlan)]
                                        [accs : (Mut SqlAggregates)] [filter : (Ref SqlAggFilter)]
                                        [agg-mask : u64]
                                        [preds : (Ref (Slice (OptionalBox SqlExpr) np))] [np : u64]
                                        [ids : (Ref (Slice i32 n-res))] [n-res : u64]
                                        [params : (Ref (Slice SqlResultCell nparams))] [nparams : u64]
                                        [has-outer : bool]
                                        [agg-nodes : (Ref (Slice (OptionalBox SqlExpr) na))]
                                        [direct-col : (Ref (Slice i32 na))] [na : u64]
                                        [scope-id : u64] [has-agg-or-win : bool]) -> i32
  #:effects (XsEvalExpr XsEvalWhere XsBoundLeaf XsCheckInterrupt XsSetError XsMarkIdxRowLookup
             SqlCollate ReadContinue)
  (when (< mode 0) (return XS_SQLITE_OK))
  (let ([nc-i (field (field tm layout) ncols)]
        [where-mask (field path where-mask)]
        [like-flt (xs-plan-raw-like-filter tm preds np ids n-res params nparams has-outer)])
    (var [row-buf : (Vec SqlResultCell) (vec-new #:types (SqlResultCell))])
    (xs-init-row-buf! row-buf (if (> nc-i 0) (zext u64 nc-i) 0))
    (var [input-state : i32 0])
    (var [err : i32 XS_SQLITE_OK])
    (cond
      [(= mode 0)
       (when (or (= (field path mode) SCAN_MODE_IN_LIST) (= (field path mode) SCAN_MODE_OR_UNION))
         (perform XsMarkIdxRowLookup))
       (let ([can-stop (!= (field path mode) SCAN_MODE_OR_UNION)])
         (var [rmode : i32 SCAN_MODE_PK_RANGE])
         (var [failed : i32 0])
         (handle
           (unless (handle (sql-read-base eng path #f rmode)
                     [(EmitKvSpan k buf off len)
                      (unless (xs-agg-on-row! udfs tm im accs input-state filter like-flt where-mask agg-mask
                                              preds np ids n-res agg-nodes direct-col na
                                              scope-id has-agg-or-win row-buf err k buf off len)
                        (when (or can-stop (!= err XS_SQLITE_OK)) (perform XsScanStop)))]
                     [(KEmitKeySpan buf off len k)
                      (unless (xs-agg-on-row! udfs tm im accs input-state filter like-flt where-mask agg-mask
                                              preds np ids n-res agg-nodes direct-col na
                                              scope-id has-agg-or-win row-buf err k buf off len)
                        (perform XsScanStop))])
             (set! failed rmode))
           [(TableNotFound) (set! failed rmode)]
           [(XsScanStop) (void)])
         (when (and (!= failed 0) (= err XS_SQLITE_OK) (perform ReadContinue))
           (handle (sql-se-read-base-err-msg failed)
             [(SeReadError code msg n) (perform XsSetError code msg n)])
           (set! err XS_SQLITE_ERROR)))]
      [(= mode 1)
       (let ([iid (trunc u32 (field im engine-idx-id))]
             [lo-b (index-key-bytes (field path lo))]
             [hi-b (index-key-bytes (field path hi))]
             [without (!= (field (field tm layout) without-rowid) 0)])
         (var [ok : bool #t])
         (if without
             (let ([cid (if (>= (field path clustered-idx) 0) (field path clustered-idx) (db-engine-table-clustered-idx eng tid))])
               (if (< cid 0)
                   (set! ok #f)
                   (let ([cid-u (zext u32 cid)])
                     (handle
                       (if (or (field im is-clustered-pk) (= iid cid-u))
                           (handle
                             (db-engine-idx-scan-kv-span-fast eng cid-u lo-b hi-b)
                             [(KEmitKvSpan _kb _ko _kl buf off len)
                              (unless (xs-agg-on-row! udfs tm im accs input-state filter like-flt where-mask agg-mask
                                                      preds np ids n-res agg-nodes direct-col na
                                                      scope-id has-agg-or-win row-buf err 0 buf off len)
                                (perform XsScanStop))])
                           (handle
                             (db-engine-idx-scan-clustered-rows-span-fast eng iid cid-u lo-b hi-b)
                             [(KEmitKvSpan _kb _ko _kl buf off len)
                              (unless (xs-agg-on-row! udfs tm im accs input-state filter like-flt where-mask agg-mask
                                                      preds np ids n-res agg-nodes direct-col na
                                                      scope-id has-agg-or-win row-buf err 0 buf off len)
                                (perform XsScanStop))]))
                       [(TableNotFound) (set! ok #f)]
                       [(XsScanStop) (void)]))))
             (handle
               (handle
                 (db-engine-idx-scan-rows-span-fast eng iid tid lo-b hi-b)
                 [(EmitKvSpan k buf off len)
                  (unless (xs-agg-on-row! udfs tm im accs input-state filter like-flt where-mask agg-mask
                                          preds np ids n-res agg-nodes direct-col na
                                          scope-id has-agg-or-win row-buf err k buf off len)
                    (perform XsScanStop))])
               [(TableNotFound) (set! ok #f)]
               [(XsScanStop) (void)]))
         (when (not ok)
           (set! err XS_SQLITE_ERROR)
           (xs-err-lit! XS_SQLITE_ERROR (bytes-lit "index scan error"))))]
      [else
       (var [ok : bool #t])
       (if (!= (field (field tm layout) without-rowid) 0)
           (let ([cid (if (>= (field path clustered-idx) 0) (field path clustered-idx) (db-engine-table-clustered-idx eng tid))])
             (if (< cid 0)
                 (set! ok #f)
                 (handle
                   (handle
                     (db-engine-idx-scan-all-kv-span-fast eng (zext u32 cid))
                     [(KEmitKvSpan _kb _ko _kl buf off len)
                      (unless (xs-agg-on-row! udfs tm im accs input-state filter like-flt where-mask agg-mask
                                              preds np ids n-res agg-nodes direct-col na
                                              scope-id has-agg-or-win row-buf err 0 buf off len)
                        (perform XsScanStop))])
                   [(TableNotFound) (set! ok #f)]
                   [(XsScanStop) (void)])))
           (handle
             (handle
               (db-engine-scan-range-span-fast eng tid (field (field path pk) lo) (field (field path pk) hi))
               [(EmitKvSpan k buf off len)
                (unless (xs-agg-on-row! udfs tm im accs input-state filter like-flt where-mask agg-mask
                                        preds np ids n-res agg-nodes direct-col na
                                        scope-id has-agg-or-win row-buf err k buf off len)
                  (perform XsScanStop))])
             [(TableNotFound) (set! ok #f)]
             [(XsScanStop) (void)]))
       (when (not ok)
         (set! err XS_SQLITE_ERROR)
         (xs-err-lit! XS_SQLITE_ERROR (bytes-lit "table scan error")))])
    err))

(define-fn (sql-exec-agg-base-fallback-obj! #:forall (T)
                                            [eng : (Ref DbEngine)] [mode : i32]
                                            [udfs : (Ref (SqlFunctions T))]
                                            [tm : (Ref SqlTable)] [tid : u32] [im : (Ref SqlIndex)]
                                            [path : (Ref SqlBasePlan)]
                                            [accs : (Mut SqlAggregates)] [filter : (Ref SqlAggFilter)]
                                            [agg-mask : u64]
                                            [preds : (Ref (Slice (OptionalBox SqlExpr) np))] [np : u64]
                                            [ids : (Ref (Slice i32 n-res))] [n-res : u64]
                                            [params : (Ref (Slice SqlResultCell nparams))] [nparams : u64]
                                            [has-outer : bool]
                                            [agg-nodes : (Ref (Slice (OptionalBox SqlExpr) na))]
                                            [direct-col : (Ref (Slice i32 na))] [na : u64]
                                            [scope-id : u64] [has-agg-or-win : bool]) -> i32
  #:effects (XsEvalExpr XsEvalWhere XsBoundLeaf XsCheckInterrupt XsSetError XsMarkIdxRowLookup
             SqlCollate ReadContinue)
  (when (< mode 0) (return XS_SQLITE_OK))
  (let ([nc-i (field (field tm layout) ncols)]
        [where-mask (field path where-mask)]
        [like-flt (xs-plan-raw-like-filter tm preds np ids n-res params nparams has-outer)])
    (var [row-buf : (Vec SqlResultCell) (vec-new #:types (SqlResultCell))])
    (xs-init-row-buf! row-buf (if (> nc-i 0) (zext u64 nc-i) 0))
    (var [input-state : i32 0])
    (var [err : i32 XS_SQLITE_OK])
    (cond
      [(= mode 0)
       (when (or (= (field path mode) SCAN_MODE_IN_LIST) (= (field path mode) SCAN_MODE_OR_UNION))
         (perform XsMarkIdxRowLookup))
       (let ([can-stop (!= (field path mode) SCAN_MODE_OR_UNION)])
         (var [rmode : i32 SCAN_MODE_PK_RANGE])
         (var [failed : i32 0])
         (handle
           (unless (handle (sql-read-base-obj eng path #f rmode)
                     [(EmitKvSpan k buf off len)
                      (unless (xs-agg-on-row! udfs tm im accs input-state filter like-flt where-mask agg-mask
                                              preds np ids n-res agg-nodes direct-col na
                                              scope-id has-agg-or-win row-buf err k buf off len)
                        (when (or can-stop (!= err XS_SQLITE_OK)) (perform XsScanStop)))]
                     [(KEmitKeySpan buf off len k)
                      (unless (xs-agg-on-row! udfs tm im accs input-state filter like-flt where-mask agg-mask
                                              preds np ids n-res agg-nodes direct-col na
                                              scope-id has-agg-or-win row-buf err k buf off len)
                        (perform XsScanStop))])
             (set! failed rmode))
           [(TableNotFound) (set! failed rmode)]
           [(XsScanStop) (void)])
         (when (and (!= failed 0) (= err XS_SQLITE_OK) (perform ReadContinue))
           (handle (sql-se-read-base-err-msg failed)
             [(SeReadError code msg n) (perform XsSetError code msg n)])
           (set! err XS_SQLITE_ERROR)))]
      [(= mode 1)
       (let ([iid (trunc u32 (field im engine-idx-id))]
             [lo-b (index-key-bytes (field path lo))]
             [hi-b (index-key-bytes (field path hi))]
             [without (!= (field (field tm layout) without-rowid) 0)])
         (var [ok : bool #t])
         (if without
             (let ([cid (if (>= (field path clustered-idx) 0) (field path clustered-idx) (db-engine-table-clustered-idx eng tid))])
               (if (< cid 0)
                   (set! ok #f)
                   (let ([cid-u (zext u32 cid)])
                     (handle
                       (if (or (field im is-clustered-pk) (= iid cid-u))
                           (handle
                             (db-engine-idx-scan-kv-span-obj eng cid-u lo-b hi-b)
                             [(KEmitKvSpan _kb _ko _kl buf off len)
                              (unless (xs-agg-on-row! udfs tm im accs input-state filter like-flt where-mask agg-mask
                                                      preds np ids n-res agg-nodes direct-col na
                                                      scope-id has-agg-or-win row-buf err 0 buf off len)
                                (perform XsScanStop))])
                           (handle
                             (db-engine-idx-scan-clustered-rows-span-obj eng iid cid-u lo-b hi-b)
                             [(KEmitKvSpan _kb _ko _kl buf off len)
                              (unless (xs-agg-on-row! udfs tm im accs input-state filter like-flt where-mask agg-mask
                                                      preds np ids n-res agg-nodes direct-col na
                                                      scope-id has-agg-or-win row-buf err 0 buf off len)
                                (perform XsScanStop))]))
                       [(TableNotFound) (set! ok #f)]
                       [(XsScanStop) (void)]))))
             (handle
               (handle
                 (db-engine-idx-scan-rows-span-obj eng iid tid lo-b hi-b)
                 [(EmitKvSpan k buf off len)
                  (unless (xs-agg-on-row! udfs tm im accs input-state filter like-flt where-mask agg-mask
                                          preds np ids n-res agg-nodes direct-col na
                                          scope-id has-agg-or-win row-buf err k buf off len)
                    (perform XsScanStop))])
               [(TableNotFound) (set! ok #f)]
               [(XsScanStop) (void)]))
         (when (not ok)
           (set! err XS_SQLITE_ERROR)
           (xs-err-lit! XS_SQLITE_ERROR (bytes-lit "index scan error"))))]
      [else
       (var [ok : bool #t])
       (if (!= (field (field tm layout) without-rowid) 0)
           (let ([cid (if (>= (field path clustered-idx) 0) (field path clustered-idx) (db-engine-table-clustered-idx eng tid))])
             (if (< cid 0)
                 (set! ok #f)
                 (handle
                   (handle
                     (db-engine-idx-scan-all-kv-span-obj eng (zext u32 cid))
                     [(KEmitKvSpan _kb _ko _kl buf off len)
                      (unless (xs-agg-on-row! udfs tm im accs input-state filter like-flt where-mask agg-mask
                                              preds np ids n-res agg-nodes direct-col na
                                              scope-id has-agg-or-win row-buf err 0 buf off len)
                        (perform XsScanStop))])
                   [(TableNotFound) (set! ok #f)]
                   [(XsScanStop) (void)])))
           (handle
             (handle
               (db-engine-scan-range-span-obj eng tid (field (field path pk) lo) (field (field path pk) hi))
               [(EmitKvSpan k buf off len)
                (unless (xs-agg-on-row! udfs tm im accs input-state filter like-flt where-mask agg-mask
                                        preds np ids n-res agg-nodes direct-col na
                                        scope-id has-agg-or-win row-buf err k buf off len)
                  (perform XsScanStop))])
             [(TableNotFound) (set! ok #f)]
             [(XsScanStop) (void)]))
       (when (not ok)
         (set! err XS_SQLITE_ERROR)
         (xs-err-lit! XS_SQLITE_ERROR (bytes-lit "table scan error")))])
    err))

(define-fn (sql-exec-agg-base-fallback-tx! #:forall (T)
                                           [tx : (Mut TxState)] [mode : i32]
                                           [udfs : (Ref (SqlFunctions T))]
                                           [tm : (Ref SqlTable)] [tid : u32] [im : (Ref SqlIndex)]
                                           [path : (Ref SqlBasePlan)]
                                           [accs : (Mut SqlAggregates)] [filter : (Ref SqlAggFilter)]
                                           [agg-mask : u64]
                                           [preds : (Ref (Slice (OptionalBox SqlExpr) np))] [np : u64]
                                           [ids : (Ref (Slice i32 n-res))] [n-res : u64]
                                           [params : (Ref (Slice SqlResultCell nparams))] [nparams : u64]
                                           [has-outer : bool]
                                           [agg-nodes : (Ref (Slice (OptionalBox SqlExpr) na))]
                                           [direct-col : (Ref (Slice i32 na))] [na : u64]
                                           [scope-id : u64] [has-agg-or-win : bool]) -> i32
  #:effects (XsEvalExpr XsEvalWhere XsBoundLeaf XsCheckInterrupt XsSetError SqlCollate ReadContinue)
  (when (< mode 0) (return XS_SQLITE_OK))
  (let ([nc-i (field (field tm layout) ncols)]
        [where-mask (field path where-mask)]
        [like-flt (xs-plan-raw-like-filter tm preds np ids n-res params nparams has-outer)])
    (var [row-buf : (Vec SqlResultCell) (vec-new #:types (SqlResultCell))])
    (xs-init-row-buf! row-buf (if (> nc-i 0) (zext u64 nc-i) 0))
    (var [input-state : i32 0])
    (var [err : i32 XS_SQLITE_OK])
    (cond
      [(= mode 0)
       (var [rmode : i32 SCAN_MODE_PK_RANGE])
       (var [failed : i32 0])
       (handle
         (unless (handle (sql-read-base-tx! tx path #f rmode)
                   [(EmitKvSpan k buf off len)
                    (ignore (xs-agg-on-row! udfs tm im accs input-state filter like-flt where-mask agg-mask
                                            preds np ids n-res agg-nodes direct-col na
                                            scope-id has-agg-or-win row-buf err k buf off len))]
                   [(KEmitKeySpan buf off len k)
                    (ignore (xs-agg-on-row! udfs tm im accs input-state filter like-flt where-mask agg-mask
                                            preds np ids n-res agg-nodes direct-col na
                                            scope-id has-agg-or-win row-buf err k buf off len))])
           (set! failed rmode))
         [(TableNotFound) (set! failed rmode)])
       (when (and (!= failed 0) (= err XS_SQLITE_OK) (perform ReadContinue))
         (handle (sql-se-read-base-err-msg failed)
           [(SeReadError code msg n) (perform XsSetError code msg n)])
         (set! err XS_SQLITE_ERROR))]
      [(= mode 1)
       (let ([iid (trunc u32 (field im engine-idx-id))]
             [lo-b (index-key-bytes (field path lo))]
             [hi-b (index-key-bytes (field path hi))]
             [without (!= (field (field tm layout) without-rowid) 0)])
         (var [ok : bool #t])
         (if without
             (let ([cid (if (>= (field path clustered-idx) 0) (field path clustered-idx) (tx-table-clustered-idx tx tid))])
               (if (< cid 0)
                   (set! ok #f)
                   (let ([cid-u (zext u32 cid)])
                     (handle
                       (if (or (field im is-clustered-pk) (= iid cid-u))
                           (handle
                             (tx-idx-scan-kv-span tx cid-u lo-b hi-b)
                             [(KEmitKvSpan _kb _ko _kl buf off len)
                              (ignore (xs-agg-on-row! udfs tm im accs input-state filter like-flt where-mask agg-mask
                                                      preds np ids n-res agg-nodes direct-col na
                                                      scope-id has-agg-or-win row-buf err 0 buf off len))])
                           (handle
                             (tx-idx-scan-clustered-rows-span tx iid cid-u lo-b hi-b)
                             [(KEmitKvSpan _kb _ko _kl buf off len)
                              (ignore (xs-agg-on-row! udfs tm im accs input-state filter like-flt where-mask agg-mask
                                                      preds np ids n-res agg-nodes direct-col na
                                                      scope-id has-agg-or-win row-buf err 0 buf off len))]))
                       [(TableNotFound) (set! ok #f)]))))
             (handle
               (handle
                 (tx-idx-scan-rows-span tx iid tid lo-b hi-b #f)
                 [(EmitKvSpan k buf off len)
                  (ignore (xs-agg-on-row! udfs tm im accs input-state filter like-flt where-mask agg-mask
                                          preds np ids n-res agg-nodes direct-col na
                                          scope-id has-agg-or-win row-buf err k buf off len))])
               [(TableNotFound) (set! ok #f)]))
         (when (not ok)
           (set! err XS_SQLITE_ERROR)
           (xs-err-lit! XS_SQLITE_ERROR (bytes-lit "index scan error"))))]
      [else
       (var [ok : bool #t])
       (if (!= (field (field tm layout) without-rowid) 0)
           (let ([cid (if (>= (field path clustered-idx) 0) (field path clustered-idx) (tx-table-clustered-idx tx tid))])
             (if (< cid 0)
                 (set! ok #f)
                 (handle
                   (handle
                     (tx-idx-scan-all-kv-span tx (zext u32 cid))
                     [(KEmitKvSpan _kb _ko _kl buf off len)
                      (ignore (xs-agg-on-row! udfs tm im accs input-state filter like-flt where-mask agg-mask
                                              preds np ids n-res agg-nodes direct-col na
                                              scope-id has-agg-or-win row-buf err 0 buf off len))])
                   [(TableNotFound) (set! ok #f)])))
           (handle
             (handle
               (tx-scan-range-span tx tid (field (field path pk) lo) (field (field path pk) hi))
               [(EmitKvSpan k buf off len)
                (ignore (xs-agg-on-row! udfs tm im accs input-state filter like-flt where-mask agg-mask
                                        preds np ids n-res agg-nodes direct-col na
                                        scope-id has-agg-or-win row-buf err k buf off len))])
             [(TableNotFound) (set! ok #f)]))
       (when (not ok)
         (set! err XS_SQLITE_ERROR)
         (xs-err-lit! XS_SQLITE_ERROR (bytes-lit "table scan error")))])
    err))

(define-fn (xs-cte-agg-on-row! #:forall (T)
                               [udfs : (Ref (SqlFunctions T))]
                               [c : (Ref SqlCore)] [tm : (Ref SqlTable)]
                               [cte-rows : (Ref SqlResultRows)] [cte-nc : i32]
                               [accs : (Mut SqlAggregates)] [fmt-col : i32]
                               [scope-id : u64] [has-agg-or-win : bool]
                               [row-buf : (Mut (Vec SqlResultCell))]
                               [steps : (Mut u64)] [err : (Mut i32)]
                               [key : i64] [buf : (Ref Bytes)] [off : u64] [len : u64]) -> bool
  #:effects (XsEvalExpr XsBoundLeaf XsCheckInterrupt XsSetError SqlCollate SqlAggInterrupt)
  (when (!= (deref err) XS_SQLITE_OK) (return #f))
  (let* ([tnc-i (field (field tm layout) ncols)]
         [tot-i (+ tnc-i cte-nc)]
         [tnc (if (> tnc-i 0) (zext u64 tnc-i) 0)]
         [mask (if (>= fmt-col 0) (xs-bit64 (zext u64 fmt-col)) #xffffffffffffffff)])
    (let-view ([(bs bn) (bytes-slice buf)])
      (when (or (> off bn) (> len (- bn off)))
        (mut-set! err XS_SQLITE_CORRUPT)
        (xs-err-lit! XS_SQLITE_CORRUPT (bytes-lit "corrupt record"))
        (return #f))
      (let-view ([raw (sub-slice bs off len)])
        (let ([dok (let-view #:mut ([(rs rn) (vec-mut-slice row-buf)])
                     (xs-decode-table-row-into! tm key raw len mask rs rn))])
          (unless dok
            (mut-set! err XS_SQLITE_CORRUPT)
            (xs-err-lit! XS_SQLITE_CORRUPT (bytes-lit "corrupt record"))
            (return #f)))))
    (let ([nrows (with-view ([cr cte-rows -> rows]) (vec-len cr))])
      (var [start : u64 0])
      (when (and (>= fmt-col 0) (< (zext u64 fmt-col) (vec-len row-buf)))
        (var [is-num : bool #f])
        (var [d : f64 0.0])
        (let-view ([(rs rn) (vec-slice row-buf)])
          (when (< (zext u64 fmt-col) rn)
            (let-view ([v (slice-at rs (zext u64 fmt-col))])
              (cond
                [(= (field v tag) SQLITE_INTEGER) (set! is-num #t) (set! d (i64->f64 (field v i)))]
                [(= (field v tag) SQLITE_FLOAT)   (set! is-num #t) (set! d (field v f))]))))
        (when is-num
          (let ([st-n (sql-aggs-formats! accs d (deref steps))])
            (when (= st-n #xffffffffffffffff)
              (mut-set! err XS_SQLITE_INTERRUPT)
              (xs-err-lit! XS_SQLITE_INTERRUPT (bytes-lit "interrupted"))
              (return #f))
            (set! start st-n)
            (mut-set! steps (+ (deref steps) st-n))
            (when (>= st-n nrows) (return #t)))))
      (let ([null-c (sql-null-cell)]
            [r0 (min start nrows)])
        (with-view ([its c -> items])
          (let-view ([(ixs ni) (boxed-slice-view its)])
            (loop ([r : u64 r0]) #:invariant (<= r nrows)
              (when (< r nrows)
                (let ([st0 (deref steps)])
                  (mut-set! steps (+ st0 1))
                  (when (and (= (bitand st0 63) 0) (perform XsCheckInterrupt))
                    (mut-set! err XS_SQLITE_INTERRUPT)
                    (return #f)))
                ;; Copy CTE row `r` into `row-buf[tnc ..]`
                (with-view ([cr cte-rows -> rows])
                  (let-view ([(cxs cn) (vec-slice cr)])
                    (when (< r cn)
                      (let-view ([crow (slice-at cxs r)])
                        (with-view ([cvs crow -> values])
                          (let-view ([(vs vn) (boxed-slice-view cvs)])
                            (for-index ([k vn])
                              (let ([dst (+ tnc k)])
                                (when (< dst (vec-len row-buf))
                                  (let-view ([cv (slice-at vs k)])
                                    (vec-set! row-buf dst (sql-cell-clone cv))))))))))))
                (let-view ([(rs rn) (vec-slice row-buf)])
                  (for-index ([a ni])
                    (let-view ([it (slice-at ixs a)])
                      (with-view ([eb it -> expr])
                        (let-view ([(es en) (optional-box-view eb)])
                          (when (> en 0)
                            (let-view ([agg (slice-at es 0)])
                              (if (field agg star)
                                  (xs-agg-step-cell! accs a null-c #f null-c)
                                  (with-view ([args-b agg -> args])
                                    (let-view ([(as an) (boxed-slice-view args-b)])
                                      (when (> an 0)
                                        (let-view ([a0b (slice-at as 0)])
                                          (let-view ([(a0s a0n) (optional-box-view a0b)])
                                            (when (> a0n 0)
                                              (let-view ([e0 (slice-at a0s 0)])
                                                (var [v : SqlResultCell (sql-null-cell)])
                                                (unless (xs-eval-agg-arg! udfs accs a e0 0 tot-i 0 #f rs rn scope-id has-agg-or-win v)
                                                  (mut-set! err XS_SQLITE_ERROR)
                                                  (return #f))
                                                (xs-agg-step-cell! accs a v #f null-c))))))))))))))))
                (recur (+! r 1)))))))
      #t)))

(define-fn (sql-exec-agg-cte-fallback! #:forall (T)
                                       [eng : (Ref DbEngine)] [tid : u32]
                                       [udfs : (Ref (SqlFunctions T))]
                                       [c : (Ref SqlCore)] [tm : (Ref SqlTable)]
                                       [cte-rows : (Ref SqlResultRows)] [cte-nc : i32]
                                       [accs : (Mut SqlAggregates)] [fmt-col : i32]
                                       [scope-id : u64] [has-agg-or-win : bool]) -> i32
  #:effects (XsEvalExpr XsBoundLeaf XsCheckInterrupt XsSetError SqlCollate SqlAggInterrupt)
  (let* ([tnc-i (field (field tm layout) ncols)]
         [tot (if (> (+ tnc-i cte-nc) 0) (zext u64 (+ tnc-i cte-nc)) 0)])
    (var [row-buf : (Vec SqlResultCell) (vec-new #:types (SqlResultCell))])
    (xs-init-row-buf! row-buf tot)
    (var [steps : u64 0])
    (var [err : i32 XS_SQLITE_OK])
    (var [ok : bool #t])
    (if (!= (field (field tm layout) without-rowid) 0)
        (let ([cid (db-engine-table-clustered-idx eng tid)])
          (if (< cid 0)
              (set! ok #f)
              (handle
                (handle
                  (db-engine-idx-scan-all-kv-span-obj eng (zext u32 cid))
                  [(KEmitKvSpan _kb _ko _kl buf off len)
                   (unless (xs-cte-agg-on-row! udfs c tm cte-rows cte-nc accs fmt-col
                                               scope-id has-agg-or-win row-buf steps err 0 buf off len)
                     (perform XsScanStop))])
                [(TableNotFound) (set! ok #f)]
                [(XsScanStop) (void)])))
        (handle
          (handle
            (db-engine-scan-range-span-obj eng tid XS_INT64_MIN XS_INT64_MAX)
            [(EmitKvSpan k buf off len)
             (unless (xs-cte-agg-on-row! udfs c tm cte-rows cte-nc accs fmt-col
                                         scope-id has-agg-or-win row-buf steps err k buf off len)
               (perform XsScanStop))])
          [(TableNotFound) (set! ok #f)]
          [(XsScanStop) (void)]))
    (when (and (not ok) (= err XS_SQLITE_OK))
      (set! err XS_SQLITE_ERROR)
      (xs-err-lit! XS_SQLITE_ERROR (bytes-lit "table scan error")))
    err))

(define-fn (sql-exec-agg-cte-fallback-tx! #:forall (T)
                                          [tx : (Mut TxState)] [tid : u32]
                                          [udfs : (Ref (SqlFunctions T))]
                                          [c : (Ref SqlCore)] [tm : (Ref SqlTable)]
                                          [cte-rows : (Ref SqlResultRows)] [cte-nc : i32]
                                          [accs : (Mut SqlAggregates)] [fmt-col : i32]
                                          [scope-id : u64] [has-agg-or-win : bool]) -> i32
  #:effects (XsEvalExpr XsBoundLeaf XsCheckInterrupt XsSetError SqlCollate SqlAggInterrupt)
  (let* ([tnc-i (field (field tm layout) ncols)]
         [tot (if (> (+ tnc-i cte-nc) 0) (zext u64 (+ tnc-i cte-nc)) 0)])
    (var [row-buf : (Vec SqlResultCell) (vec-new #:types (SqlResultCell))])
    (xs-init-row-buf! row-buf tot)
    (var [steps : u64 0])
    (var [err : i32 XS_SQLITE_OK])
    (var [ok : bool #t])
    (if (!= (field (field tm layout) without-rowid) 0)
        (let ([cid (tx-table-clustered-idx tx tid)])
          (if (< cid 0)
              (set! ok #f)
              (handle
                (handle
                  (tx-idx-scan-all-kv-span tx (zext u32 cid))
                  [(KEmitKvSpan _kb _ko _kl buf off len)
                   (ignore (xs-cte-agg-on-row! udfs c tm cte-rows cte-nc accs fmt-col
                                               scope-id has-agg-or-win row-buf steps err 0 buf off len))])
                [(TableNotFound) (set! ok #f)])))
        (handle
          (handle
            (tx-scan-range-span tx tid XS_INT64_MIN XS_INT64_MAX)
            [(EmitKvSpan k buf off len)
             (ignore (xs-cte-agg-on-row! udfs c tm cte-rows cte-nc accs fmt-col
                                         scope-id has-agg-or-win row-buf steps err k buf off len))])
          [(TableNotFound) (set! ok #f)]))
    (when (and (not ok) (= err XS_SQLITE_OK))
      (set! err XS_SQLITE_ERROR)
      (xs-err-lit! XS_SQLITE_ERROR (bytes-lit "table scan error")))
    err))
