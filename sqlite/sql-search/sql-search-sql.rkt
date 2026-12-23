#lang bedrock

;; 0-Unsafe, Z3-Verified SQL Search Predicate Detection, Indexed Search Scans
;; (FTS / Vector Direct Top-K / Vector Adaptive Over-Fetch / Relational Pre-Filter /
;; Hybrid OR-Union), and FTS/Vector SQL Scalar Function Engine (`sqlite/sql-search-sql.rkt`).
;;
;; Migrated from `sqlite/engine/fts.brk`, `sqlite/engine/vec.brk`, and `sqlite/engine/ranges.brk`.

(require bedrock/std/vec
         bedrock/std/cstring
         bedrock/std/optional-box
         bedrock/std/bytes-sugar
         "../common/bytes.rkt"
         "../common/decimal.rkt"
         "../common/sql-text.rkt"
         "../common/sql-cell.rkt"
         "../sql-core/sql-eval.rkt"
         "../sql-core/sql-results.rkt"
         "../sql-core/sql-index.rkt"
         "../sql-core/sql-table.rkt"
         "../grammar/sql-lexer-safe.rkt"
         "../grammar/sql-parser-ast.rkt"
         "../sql-core/sql-plan-expr.rkt"
         "sql-fts-funcs.rkt"
         "sql-vec-funcs.rkt"
         "sql-search-engine.rkt"
         "../runtime/volcano-expr.rkt"
         (only-in "../sql-core/sql-rich-types.rkt" SUBTYPE_NONE SUBTYPE_ENUM rich-val-format-text!))

(provide SqlSearchPredInfo
         SEARCH_PRED_NONE SEARCH_PRED_FTS SEARCH_PRED_VEC SEARCH_PRED_HYBRID_OR
         SearchSetError SearchCheckPageErr SearchLookupIndex SearchIndexMetaName
         SearchEvalExpr SearchEvalWhere SearchProbeRelPlan SearchRunPrefilterScan
         SearchGetRow SearchPrefetchRowids SearchRunFts SearchRunVec SearchRunVecRaw SearchVecInfo
         SearchPrefilterScore SearchDetectPredAt SearchEvalPredArgAt SearchPredMaskAt
         SearchFuncRunFts SearchFuncRunVec
         sql-search-detect-pred!
         sql-search-eval-pred-arg!
         sql-search-try-scan-table!
         sql-search-eval-pure-func!
         sql-search-eval-func!)

;; ============================================================================
;; Constants & Result Structs
;; ============================================================================

(define-const SEARCH_PRED_NONE      : i32 0)
(define-const SEARCH_PRED_FTS       : i32 1)
(define-const SEARCH_PRED_VEC       : i32 2)
(define-const SEARCH_PRED_HYBRID_OR : i32 3)

;; Arg selector for `sql-search-eval-pred-arg!`
(define-const SARG_FTS_Q   : i32 0)
(define-const SARG_FTS_LIM : i32 1)
(define-const SARG_VEC_Q   : i32 2)
(define-const SARG_VEC_K   : i32 3)
(define-const SARG_VEC_NP  : i32 4)

(define-const VEC_PREFILTER_CUTOFF_SQL : i64 256)

(define-struct SqlSearchPredInfo #:layout c
  [kind        : i32]
  [or-swapped  : bool]
  [fts-has-lim : bool]
  [vec-has-np  : bool]
  [fts-im      : u64]
  [vec-im      : u64])

;; ============================================================================
;; Thin Bridge Effects (handled in `sqlite/core_bridge.rkt`)
;; ============================================================================

(define-effect (SearchSetError [code : i32] [msg : (Ref (Slice u8 n))] [n : u64]) -> Unit #:call)
(define-effect (SearchCheckPageErr) -> bool #:call)
(define-effect (SearchLookupIndex [name : (Ref (Slice u8 n))] [n : u64] [is-vec : bool]
                                  [out-tbl-lower : (Mut Bytes)]) -> u64 #:call)
(define-effect (SearchIndexMetaName [im-tok : u64] [out-name : (Mut Bytes)]) -> Unit #:call)
(define-effect (SearchEvalExpr [expr : (Ref SqlExpr)] [out-val : (Mut SqlResultCell)]) -> i32 #:call)
(define-effect (SearchEvalWhere [pred-idx : i32] [row : (Ref (Slice SqlResultCell nc))] [nc : u64]
                                [rid : i64] [out-keep : (Mut bool)]) -> i32 #:call)
(define-effect (SearchProbeRelPlan [out-est : (Mut i64)] [out-point : (Mut bool)]
                                   [out-empty : (Mut bool)]) -> i32 #:call)
(define-effect (SearchRunPrefilterScan [skip-pred-idx : i32] [rel-mask : u64]
                                       [out-rows : (Mut SqlResultRows)]) -> i32 #:call)
(define-effect (SearchGetRow [tid : u32] [rid : i64] [buf : (Mut (Vec u8))]) -> i32 #:call)
(define-effect (SearchPrefetchRowids [tid : u32] [rids : (Ref (Slice i64 n))] [n : u64]) -> Unit #:call)
(define-effect (SearchRunFts [cache : (Mut SqlSearchCache)] [im-tok : u64]
                             [q : (Ref (Slice u8 qlen))] [qlen : u64]
                             [k1 : f64] [b : f64] [req-lim : u64] [reuse-lim : bool]
                             [out-slot : (Mut i64)]
                             [err : (Mut (Slice u8 ecap))] [ecap : u64]) -> i32 #:call)
(define-effect (SearchRunVec [cache : (Mut SqlSearchCache)] [im-tok : u64]
                             [q : (Ref (Slice u8 qlen))] [qlen : u64]
                             [k : u64] [req-np : u32]
                             [out-slot : (Mut i64)]
                             [err : (Mut (Slice u8 ecap))] [ecap : u64]) -> i32 #:call)
(define-effect (SearchRunVecRaw [im-tok : u64]
                                [q : (Ref (Slice u8 qlen))] [qlen : u64]
                                [k : u64] [eff-np : u32]
                                [out-rc : (Mut i32)]
                                [err : (Mut (Slice u8 ecap))] [ecap : u64]) -> SqlVecHitList #:call)
(define-effect (SearchVecInfo [im-tok : u64] [out-kind : (Mut u8)] [out-nprobe : (Mut u32)]
                              [out-dims : (Mut u32)] [out-col0 : (Mut i32)]
                              [out-eng-idx-id : (Mut i32)]) -> Unit #:call)
(define-effect (SearchPrefilterScore [cache : (Mut SqlSearchCache)] [im-tok : u64]
                                     [q : (Ref (Slice u8 qlen))] [qlen : u64]
                                     [k : u64] [req-np : u32]
                                     [vec-active : bool] [fslot : i64]
                                     [rel-rows : (Mut SqlResultRows)]
                                     [out-rows : (Mut SqlResultRows)]) -> Unit #:call)
(define-effect (SearchDetectPredAt [idx : i32] [out-info : (Mut SqlSearchPredInfo)]) -> bool #:call)
(define-effect (SearchEvalPredArgAt [idx : i32] [info : (Ref SqlSearchPredInfo)] [which : i32]
                                    [out-val : (Mut SqlResultCell)]) -> i32 #:call)
(define-effect (SearchPredMaskAt [idx : i32] [mask : (Mut u64)]) -> bool #:call)
(define-effect (SearchFuncRunFts [cache : (Mut SqlSearchCache)]
                                 [iname : (Ref (Slice u8 inl))] [inl : u64]
                                 [q : (Ref (Slice u8 qlen))] [qlen : u64]
                                 [k1 : f64] [b : f64] [req-lim : u64] [reuse-lim : bool]
                                 [out-slot : (Mut i64)]
                                 [err : (Mut (Slice u8 ecap))] [ecap : u64]) -> i32 #:call)
(define-effect (SearchFuncRunVec [cache : (Mut SqlSearchCache)]
                                 [iname : (Ref (Slice u8 inl))] [inl : u64]
                                 [q-valid : bool] [q : (Ref (Slice u8 qlen))] [qlen : u64]
                                 [have-k : bool] [k : u64] [req-np : u32] [rid : i64]
                                 [out-slot : (Mut i64)]
                                 [out-exact-hit : (Mut bool)] [out-exact-dist : (Mut f64)]
                                 [err : (Mut (Slice u8 ecap))] [ecap : u64]) -> i32 #:call)

;; ============================================================================
;; Local Helpers (0 unsafe)
;; ============================================================================

(define-fn (ss-cstr-len [b : (Ref Bytes)]) -> u64
  (let-view ([(s n) (bytes-slice b)])
    (loop ([i : u64 0]) #:invariant (<= i n)
      (if (and (< i n) (!= (slice-ref s i) 0)) (recur (+! i 1)) i))))

(define-fn (ss-bytes-eq-exact? [a : (Ref Bytes)] [b : (Ref Bytes)]) -> bool
  (let ([la (ss-cstr-len a)] [lb (ss-cstr-len b)])
    (when (!= la lb) (return #f))
    (let-view ([(sa na) (bytes-slice a)] [(sb nb) (bytes-slice b)])
      (let ([k (min la (min na nb))])
        (loop ([i : u64 0]) #:invariant (<= i k)
          (if (>= i k)
              #t
              (if (= (slice-ref sa i) (slice-ref sb i))
                  (recur (+! i 1))
                  #f)))))))

(define-fn (ss-bytes-eq-ci? [a : (Ref Bytes)] [b : (Ref (Slice u8 bn))] [bn : u64]) -> bool
  (let ([la (ss-cstr-len a)])
    (when (!= la bn) (return #f))
    (let-view ([(sa na) (bytes-slice a)])
      (if (<= la na)
          (let-view ([sub (sub-slice sa 0 la)])
            (= (slice-cmp-nocase sub b la) 0))
          #f))))

(define-fn (ss-int-cell [v : i64]) -> SqlResultCell #:inline always
  (SqlResultCell SQLITE_INTEGER #f 0 #f (ValNum #:i v) (vec-into-boxed-slice (vec-new #:types (u8)))))

(define-fn (ss-real-cell [f : f64]) -> SqlResultCell #:inline always
  (if (f-nan? f)
      (sql-null-cell)
      (SqlResultCell SQLITE_FLOAT #f 0 #f (ValNum #:f f) (vec-into-boxed-slice (vec-new #:types (u8))))))

(define-fn (ss-val-to-text-bytes [v : (Ref SqlResultCell)]) -> Bytes
  (let ([tag (field v tag)] [sub (field v subtype)])
    (cond
      [(and (= tag SQLITE_TEXT) (= sub SUBTYPE_NONE))
       (let-view ([(s n) (sql-cell-bytes v)])
         (bytes-from-slice s n))]
      [(!= sub SUBTYPE_NONE)
       (var [out : SqlResultCell (sql-null-cell)])
       (if (rich-val-format-text! v out)
           (let-view ([(s n) (sql-cell-bytes out)])
             (bytes-from-slice s n))
           (let ([c (sql-cast AFF_TEXT v)])
             (let-view ([(s n) (sql-cell-bytes c)])
               (bytes-from-slice s n))))]
      [else
       (let ([c (sql-cast AFF_TEXT v)])
         (let-view ([(s n) (sql-cell-bytes c)])
           (bytes-from-slice s n)))])))

(define-fn (ss-err-buf! [code : i32] [ebuf : (Ref (Slice u8 n))] [n : u64]
                        [fb : (Ref Bytes)]) -> Unit
  #:effects (SearchSetError)
  (var [el : u64 0])
  (loop ([i : u64 0]) #:invariant (<= i n)
    (when (< i n)
      (if (!= (slice-ref ebuf i) 0)
          (begin (set! el (+! i 1)) (recur (+! i 1)))
          (void))))
  (let ([el-v (min el n)])
    (if (> el-v 0)
        (let-view ([sub (sub-slice ebuf 0 el-v)])
          (perform SearchSetError code sub el-v))
        (let-view ([(fs fn) (bytes-slice fb)])
          (perform SearchSetError code fs fn)))))

(define-fn (ss-err-b! [code : i32] [msg : (Ref Bytes)]) -> Unit
  #:effects (SearchSetError)
  (let-view ([(s n) (bytes-slice msg)])
    (perform SearchSetError code s n)))

(define-fn (ss-append-u64! [dst : (Mut Bytes)] [v : u64]) -> Unit
  (var [tmp : (Array u8 24) (array-repeat (trunc u8 0) 24)])
  (if (= v 0)
      (bytes-push! dst 48)
      (let ([n (loop ([len : u64 0] [x : u64 v]) #:invariant (<= len 24)
                 (if (and (> x 0) (< len 24))
                     (let ([d (rem x 10)])
                       (array-set! tmp len (trunc u8 (+! 48 d)))
                       (recur (+! len 1) (/ x 10)))
                     len))])
        (let ([n0 (min n 24)])
          (loop ([i : u64 n0]) #:invariant (<= i 24)
            (when (> i 0)
              (let ([p (- i 1)])
                (bytes-push! dst (array-ref tmp p))
                (recur p))))))))

;; Decode a single table record into `out` (`nc = ncols + (if has-hr 1 0)`).
(define-fn (ss-decode-row! [tm : (Ref SqlTable)] [rid : i64]
                           [raw : (Ref (Slice u8 rlen))] [rlen : u64]
                           [col-mask : u64] [has-hr : bool]
                           [out : (Mut (Vec SqlResultCell))]) -> i32
  (vec-clear! out)
  (let ([ncols (field (field tm layout) ncols)]
        [ipk   (field (field tm layout) int-pk-col)])
    (when (or (< ncols 0) (> ncols 64)) (return 11))
    (let ([nc (zext u64 ncols)])
      (var [cells : (Array BvCell 64) (array-repeat (bv-cell-null) 64)])
      (var [rinfo : RecordInfo (RecordInfo -1 -1 0 0 0)])
      (var [scratch : Bytes (bytes-empty)])
      (let ([end (let-view #:mut ([cs (array-slice cells)])
                   (let-view #:mut ([sub (sub-slice cs 0 nc)])
                     (bv-decode-record! raw rlen rid ipk col-mask 0 #f scratch sub nc rinfo)))])
        ;; A malformed record gives UINT64_MAX.
        (when (> end nc) (return 11))
        (let ([endu (zext u64 end)])
          (with-view ([tcols tm -> cols])
            (let-view ([(cms cmn) (vec-slice tcols)])
              (for-index ([ci nc])
                (if (or (< ci endu) (and (>= ipk 0) (= ci (zext u64 ipk))))
                    (let ([bc (array-ref cells ci)])
                      (let ([tag (field bc tag)] [sub (field bc subtype)])
                        (cond
                          [(= tag SQLITE_INTEGER)
                           (vec-push! out (SqlResultCell SQLITE_INTEGER #f sub #f (ValNum #:i (field bc ival))
                                                         (vec-into-boxed-slice (vec-new #:types (u8)))))]
                          [(= tag SQLITE_FLOAT)
                           (vec-push! out (ss-real-cell (field bc fval)))]
                          [(or (= tag SQLITE_TEXT) (= tag SQLITE_BLOB))
                           (let ([off (field bc off)] [len (field bc len)])
                             (if (and (<= off rlen) (<= len (- rlen off)))
                                 (let-view ([seg (sub-slice raw off len)])
                                   (var [cell : SqlResultCell (sql-result-copy tag sub seg len)])
                                   (when (and (= tag SQLITE_TEXT) (= sub SUBTYPE_ENUM))
                                     (set-field! cell num (ValNum #:i (field bc ival))))
                                   (vec-push! out cell))
                                 (let-view ([e0 (sub-slice raw 0 0)])
                                   (vec-push! out (sql-result-copy tag sub e0 0)))))]
                          [else (vec-push! out (sql-null-cell))])))
                    (if (and (!= (bitand col-mask (shl (zext u64 1) ci)) 0) (< ci cmn))
                        (let-view ([cm (slice-at cms ci)])
                          (if (field cm has-default)
                              (with-view ([dv cm -> default-val])
                                (vec-push! out (sql-cell-clone dv)))
                              (vec-push! out (sql-null-cell))))
                        (vec-push! out (sql-null-cell))))))))
        (when has-hr (vec-push! out (ss-int-cell rid)))
        0))))

;; ============================================================================
;; 1. Search Predicate Detection (`fts_match`, `vec_match`, Hybrid OR)
;; ============================================================================

(define-fn (ss-expr-refs-table? [tm : (Ref SqlTable)] [e : (Ref SqlExpr)]) -> bool
  #:effects (PlanHoisted)
  (var [mask : u64 0])
  (let ([empty-lbl (cstring-null)])
    (let ([ok (sql-expression-mask! tm empty-lbl e mask)])
      (or (not ok) (!= mask 0)))))

(define-fn (ss-detect-fts [tm : (Ref SqlTable)] [e : (Ref SqlExpr)]
                          [out-im : (Mut u64)] [out-has-lim : (Mut bool)]) -> bool
  #:effects (PlanHoisted SearchLookupIndex)
  (when (or (!= (field e kind) EXPR_FUNC) (cstring-null? (field e col))) (return #f))
  (let ([is-fts (let-view ([(cs cn) (cstring-view (field e col))])
                  (slice-eq-ci-lit? cs cn "fts_match"))])
    (when (not is-fts) (return #f)))
  (let-view ([(xs n) (boxed-slice-view (field e args))])
    (when (and (!= n 2) (!= n 3)) (return #f))
    ;; Arg 0 must be TEXT literal naming an FTS index on `tm`
    (let-view ([s0 (slice-at xs 0)])
      (let-view ([(a0s a0n) (optional-box-view s0)])
        (when (= a0n 0) (return #f))
        (let-view ([a0 (slice-at a0s 0)])
          (when (or (!= (field a0 kind) EXPR_LIT) (!= (field (field a0 lit) tag) SQLITE_TEXT))
            (return #f))
          (var [tbl-lo : Bytes (bytes-empty)])
          (let ([im (with-view ([lit a0 -> lit])
                      (let-view ([(ns nn) (sql-cell-bytes lit)])
                        (perform SearchLookupIndex ns nn #f tbl-lo)))])
            (when (= im 0) (return #f))
            (let ([same-tbl (with-view ([tmlo tm -> lower-name])
                              (ss-bytes-eq-exact? tbl-lo tmlo))])
              (when (not same-tbl) (return #f)))
            ;; Arg 1: query expr (no subquery, not 3-arg `(idx, int-rowid, q)` form, no cols of `tm`)
            (let-view ([s1 (slice-at xs 1)])
              (let-view ([(a1s a1n) (optional-box-view s1)])
                (when (= a1n 0) (return #f))
                (let-view ([a1 (slice-at a1s 0)])
                  (when (field (field a1 facts) subquery) (return #f))
                  (when (and (= n 3) (= (field a1 kind) EXPR_LIT) (= (field (field a1 lit) tag) SQLITE_INTEGER))
                    (return #f))
                  (when (ss-expr-refs-table? tm a1) (return #f))
                  ;; Optional Arg 2: limit expr (no subquery, not TEXT literal, no cols of `tm`)
                  (when (= n 3)
                    (let-view ([s2 (slice-at xs 2)])
                      (let-view ([(a2s a2n) (optional-box-view s2)])
                        (when (> a2n 0)
                          (let-view ([a2 (slice-at a2s 0)])
                            (when (field (field a2 facts) subquery) (return #f))
                            (when (and (= (field a2 kind) EXPR_LIT) (= (field (field a2 lit) tag) SQLITE_TEXT))
                              (return #f))
                            (when (ss-expr-refs-table? tm a2) (return #f)))))))
                  (mut-set! out-im im)
                  (mut-set! out-has-lim (= n 3))
                  #t)))))))))

(define-fn (ss-detect-vec [tm : (Ref SqlTable)] [e : (Ref SqlExpr)]
                          [out-im : (Mut u64)] [out-has-np : (Mut bool)]) -> bool
  #:effects (PlanHoisted SearchLookupIndex)
  (when (or (!= (field e kind) EXPR_FUNC) (cstring-null? (field e col))) (return #f))
  (let ([is-vec (let-view ([(cs cn) (cstring-view (field e col))])
                  (slice-eq-ci-lit? cs cn "vec_match"))])
    (when (not is-vec) (return #f)))
  (let-view ([(xs n) (boxed-slice-view (field e args))])
    (when (and (!= n 3) (!= n 4)) (return #f))
    (let-view ([s0 (slice-at xs 0)])
      (let-view ([(a0s a0n) (optional-box-view s0)])
        (when (= a0n 0) (return #f))
        (let-view ([a0 (slice-at a0s 0)])
          (when (or (!= (field a0 kind) EXPR_LIT) (!= (field (field a0 lit) tag) SQLITE_TEXT))
            (return #f))
          (var [tbl-lo : Bytes (bytes-empty)])
          (let ([im (with-view ([lit a0 -> lit])
                      (let-view ([(ns nn) (sql-cell-bytes lit)])
                        (perform SearchLookupIndex ns nn #t tbl-lo)))])
            (when (= im 0) (return #f))
            (let ([same-tbl (with-view ([tmlo tm -> lower-name])
                              (ss-bytes-eq-exact? tbl-lo tmlo))])
              (when (not same-tbl) (return #f)))
            (let-view ([s1 (slice-at xs 1)] [s2 (slice-at xs 2)])
              (let-view ([(a1s a1n) (optional-box-view s1)] [(a2s a2n) (optional-box-view s2)])
                (when (or (= a1n 0) (= a2n 0)) (return #f))
                (let-view ([a1 (slice-at a1s 0)] [a2 (slice-at a2s 0)])
                  (when (or (field (field a1 facts) subquery) (field (field a2 facts) subquery))
                    (return #f))
                  (when (and (= n 4) (= (field a1 kind) EXPR_LIT) (= (field (field a1 lit) tag) SQLITE_INTEGER))
                    (return #f))
                  (when (or (ss-expr-refs-table? tm a1) (ss-expr-refs-table? tm a2))
                    (return #f))
                  (when (= n 4)
                    (let-view ([s3 (slice-at xs 3)])
                      (let-view ([(a3s a3n) (optional-box-view s3)])
                        (when (> a3n 0)
                          (let-view ([a3 (slice-at a3s 0)])
                            (when (or (field (field a3 facts) subquery) (ss-expr-refs-table? tm a3))
                              (return #f)))))))
                  (mut-set! out-im im)
                  (mut-set! out-has-np (= n 4))
                  #t)))))))))

(define-fn (sql-search-detect-pred! [tm : (Ref SqlTable)] [e : (Ref SqlExpr)]
                                    [out : (Mut SqlSearchPredInfo)]) -> bool
  #:effects (PlanHoisted SearchLookupIndex)
  (set-field! out kind SEARCH_PRED_NONE)
  (set-field! out or-swapped #f)
  (set-field! out fts-has-lim #f)
  (set-field! out vec-has-np #f)
  (set-field! out fts-im 0)
  (set-field! out vec-im 0)
  (var [fim : u64 0]) (var [flim : bool #f])
  (when (ss-detect-fts tm e fim flim)
    (set-field! out kind SEARCH_PRED_FTS)
    (set-field! out fts-im fim)
    (set-field! out fts-has-lim flim)
    (return #t))
  (var [vim : u64 0]) (var [vnp : bool #f])
  (when (ss-detect-vec tm e vim vnp)
    (set-field! out kind SEARCH_PRED_VEC)
    (set-field! out vec-im vim)
    (set-field! out vec-has-np vnp)
    (return #t))
  (when (and (= (field e kind) EXPR_BIN) (= (field e op) TOK_OR))
    (let-view ([(as an) (optional-box-view (field e a))]
               [(bs bn) (optional-box-view (field e b))])
      (when (and (> an 0) (> bn 0))
        (let-view ([ea (slice-at as 0)] [eb (slice-at bs 0)])
          (when (and (ss-detect-fts tm ea fim flim) (ss-detect-vec tm eb vim vnp))
            (set-field! out kind SEARCH_PRED_HYBRID_OR)
            (set-field! out or-swapped #f)
            (set-field! out fts-im fim)
            (set-field! out fts-has-lim flim)
            (set-field! out vec-im vim)
            (set-field! out vec-has-np vnp)
            (return #t))
          (when (and (ss-detect-vec tm ea vim vnp) (ss-detect-fts tm eb fim flim))
            (set-field! out kind SEARCH_PRED_HYBRID_OR)
            (set-field! out or-swapped #t)
            (set-field! out fts-im fim)
            (set-field! out fts-has-lim flim)
            (set-field! out vec-im vim)
            (set-field! out vec-has-np vnp)
            (return #t))))))
  #f)

(define-fn (ss-eval-arg-idx! [fn-e : (Ref SqlExpr)] [arg-i : u64] [out : (Mut SqlResultCell)]) -> i32
  #:effects (SearchEvalExpr)
  (let-view ([(xs n) (boxed-slice-view (field fn-e args))])
    (when (>= arg-i n) (mut-set! out (sql-null-cell)) (return 0))
    (let-view ([slot (slice-at xs arg-i)])
      (let-view ([(es en) (optional-box-view slot)])
        (if (> en 0)
            (let-view ([sub (slice-at es 0)]) (perform SearchEvalExpr sub out))
            (begin (mut-set! out (sql-null-cell)) 0))))))

(define-fn (sql-search-eval-pred-arg! [e : (Ref SqlExpr)] [info : (Ref SqlSearchPredInfo)]
                                      [which : i32] [out : (Mut SqlResultCell)]) -> i32
  #:effects (SearchEvalExpr)
  (let ([k (field info kind)] [sw (field info or-swapped)])
    (let ([want-fts (or (= which SARG_FTS_Q) (= which SARG_FTS_LIM))]
          [ai : u64 (cond
                      [(= which SARG_FTS_Q)   1]
                      [(= which SARG_FTS_LIM) 2]
                      [(= which SARG_VEC_Q)   1]
                      [(= which SARG_VEC_K)   2]
                      [else                   3])])
      (if (= k SEARCH_PRED_HYBRID_OR)
          (let ([take-a (if want-fts (not sw) sw)])
            (if take-a
                (let-view ([(as an) (optional-box-view (field e a))])
                  (if (> an 0) (let-view ([ea (slice-at as 0)]) (ss-eval-arg-idx! ea ai out)) 0))
                (let-view ([(bs bn) (optional-box-view (field e b))])
                  (if (> bn 0) (let-view ([eb (slice-at bs 0)]) (ss-eval-arg-idx! eb ai out)) 0))))
          (ss-eval-arg-idx! e ai out)))))

;; ============================================================================
;; 2. Indexed Search Base-Table Scans (FTS / Vec / Adaptive / Prefilter / Hybrid OR)
;; ============================================================================

(define-fn (ss-eval-fts-args! [cache : (Mut SqlSearchCache)] [pred-idx : i32]
                              [info : (Ref SqlSearchPredInfo)] [out-slot : (Mut i64)]) -> i32
  #:effects (SearchEvalPredArgAt SearchRunFts SearchCheckPageErr SearchSetError)
  (mut-set! out-slot -1)
  (var [qv : SqlResultCell (sql-null-cell)])
  (let ([rc1 (perform SearchEvalPredArgAt pred-idx info SARG_FTS_Q qv)])
    (when (!= rc1 0) (return rc1)))
  (when (= (field qv tag) SQLITE_NULL) (return 0))
  (var [req-lim : u64 0])
  (when (field info fts-has-lim)
    (var [lv : SqlResultCell (sql-null-cell)])
    (let ([rc2 (perform SearchEvalPredArgAt pred-idx info SARG_FTS_LIM lv)])
      (when (!= rc2 0) (return rc2)))
    (when (!= (field lv tag) SQLITE_NULL)
      (let ([li (sql-cell-integer lv)])
        (when (<= li 0) (return 0))
        (set! req-lim (zext u64 li)))))
  (let ([qb (ss-val-to-text-bytes qv)])
    (var [ebuf : (Array u8 256) (array-repeat (trunc u8 0) 256)])
    (let ([rc (let-view ([(qs qn) (bytes-slice qb)])
                (let-view #:mut ([es (array-slice ebuf)])
                  (perform SearchRunFts cache (field info fts-im) qs qn 1.2 0.75 req-lim #f out-slot es 256)))])
      (when (= rc -2)
        (ignore (perform SearchCheckPageErr))
        (mut-set! out-slot -1)
        (return 10))
      (when (!= rc 0)
        (let-view ([es (array-slice ebuf)])
          (ss-err-buf! rc es 256 (bytes-lit "FTS search error")))
        (mut-set! out-slot -1)
        (return rc))
      0)))

;; Returns: 1 if active, 0 if NULL / k<=0 / empty, <0 on error (out-rc set).
(define-fn (ss-eval-vec-args! [pred-idx : i32] [info : (Ref SqlSearchPredInfo)]
                              [out-q : (Mut Bytes)] [out-k : (Mut u64)] [out-np : (Mut u32)]
                              [out-rc : (Mut i32)]) -> i32
  #:effects (SearchEvalPredArgAt SearchSetError)
  (bytes-clear! out-q)
  (mut-set! out-k 0)
  (mut-set! out-np 0)
  (mut-set! out-rc 0)
  (var [qv : SqlResultCell (sql-null-cell)])
  (let ([rc1 (perform SearchEvalPredArgAt pred-idx info SARG_VEC_Q qv)])
    (when (!= rc1 0) (mut-set! out-rc rc1) (return -1)))
  (var [kv : SqlResultCell (sql-null-cell)])
  (let ([rc2 (perform SearchEvalPredArgAt pred-idx info SARG_VEC_K kv)])
    (when (!= rc2 0) (mut-set! out-rc rc2) (return -1)))
  (when (field info vec-has-np)
    (var [npv : SqlResultCell (sql-null-cell)])
    (let ([rc3 (perform SearchEvalPredArgAt pred-idx info SARG_VEC_NP npv)])
      (when (!= rc3 0) (mut-set! out-rc rc3) (return -1)))
    (when (!= (field npv tag) SQLITE_NULL)
      (let ([npi (sql-cell-integer npv)])
        (when (> npi 0) (mut-set! out-np (trunc u32 npi))))))
  (when (or (= (field qv tag) SQLITE_NULL) (= (field kv tag) SQLITE_NULL))
    (return 0))
  (let ([ki (sql-cell-integer kv)])
    (when (<= ki 0) (return 0))
    (let ([ex (sql-vec-extract-f32-bytes! qv out-q)])
      (when (< ex 0)
        (ss-err-b! 1 (bytes-lit "invalid vector query value"))
        (mut-set! out-rc 1)
        (return -1))
      (when (= ex 0) (return 0))
      (mut-set! out-k (zext u64 ki))
      1)))

(define-fn (ss-scan-rowids! [tm : (Ref SqlTable)] [tid : u32]
                            [n-pushed : i32] [skip-pred-idx : i32]
                            [rids : (Ref (Slice i64 nr))] [nr : u64]
                            [col-mask : u64] [has-hr : bool]
                            [out-rows : (Mut SqlResultRows)]) -> i32
  #:effects (SearchPredMaskAt SearchGetRow SearchPrefetchRowids SearchCheckPageErr SearchSetError SearchEvalWhere)
  (when (= nr 0) (return 0))
  (let ([res-idxs (vec-new #:types (i32))])
    (loop ([i : i32 0]) #:invariant (>= i 0)
      (when (< i n-pushed)
        (when (!= i skip-pred-idx) (vec-push! res-idxs i))
        (recur (+ i 1))))
    (let ([n-res (vec-len res-idxs)])
      (var [wmask : u64 0])
      (when (> n-res 0)
        (var [need-all : bool #f])
        (for-index ([i n-res])
          (when (not need-all)
            (let ([pi (let-view ([(xs xn) (vec-slice res-idxs)]) (if (< i xn) (slice-ref xs i) 0))])
              (unless (perform SearchPredMaskAt pi wmask)
                (set! need-all #t)))))
        (when need-all (set! wmask (bitnot (zext u64 0)))))
      ;; Index-only rowid fast path: when no residual predicates and no non-rowid table columns
      ;; are needed, emit candidate rowids directly without faulting base-table rows/overflow pages.
      (let* ([pk-col (with-view ([l tm -> layout]) (field l int-pk-col))]
             [has-rid (= (with-view ([l tm -> layout]) (field l without-rowid)) 0)]
             [ipk-mask : u64 (if (and (>= pk-col 0) (< pk-col 64)) (shl (zext u64 1) (zext u64 pk-col)) 0)]
             [ncols-i32 (with-view ([l tm -> layout]) (field l ncols))]
             [ncols (zext u64 (if (> ncols-i32 0) ncols-i32 0))]
             [out-nc (+ ncols (if has-hr 1 0))])
        (when (and (= n-res 0) has-rid (= (bitand col-mask (bitnot ipk-mask)) 0))
          (for-index ([hi nr])
            (let ([rid (slice-ref rids hi)]
                  [row-cells (vec-with-cap #:types (SqlResultCell) out-nc)])
              (for-index ([_c out-nc]) (vec-push! row-cells (sql-null-cell)))
              (when (and (!= ipk-mask 0) (!= (bitand col-mask ipk-mask) 0) (< (zext u64 pk-col) out-nc))
                (ignore (vec-set! row-cells (zext u64 pk-col)
                                  (SqlResultCell SQLITE_INTEGER #f 0 #f (ValNum #:i rid)
                                                 (vec-into-boxed-slice (vec-new #:types (u8)))))))
              (when (and has-hr (< ncols out-nc))
                (ignore (vec-set! row-cells ncols
                                  (SqlResultCell SQLITE_INTEGER #f 0 #f (ValNum #:i rid)
                                                 (vec-into-boxed-slice (vec-new #:types (u8)))))))
              (var [row : SqlResultRow (SqlResultRow (vec-into-boxed-slice row-cells) rid #t)])
              (sql-results-push! out-rows row)))
          (return 0))
        ;; Parallel S3/R2 prefetch for all candidate rowids before point-fetching base rows.
        (when (> nr 1)
          (perform SearchPrefetchRowids tid rids nr))
        (let ([raw-buf (vec-with-cap #:types (u8) 1024)]
              [tmp-cells (vec-with-cap #:types (SqlResultCell) 65)])
          (for-index ([hi nr])
            (let ([rid (slice-ref rids hi)])
              (vec-clear! raw-buf)
              (let ([grc (perform SearchGetRow tid rid raw-buf)])
                (when (perform SearchCheckPageErr) (return 10))
                (when (= grc 1)
                  (var [keep : bool #t])
                  (when (> n-res 0)
                    (let ([drc (let-view ([(rs rn) (vec-slice raw-buf)])
                                 (ss-decode-row! tm rid rs rn wmask has-hr tmp-cells))])
                      (when (!= drc 0)
                        (ss-err-b! drc (bytes-lit "corrupt record"))
                        (return drc)))
                    (for-index ([i n-res])
                      (when keep
                        (let ([pi (let-view ([(xs xn) (vec-slice res-idxs)]) (if (< i xn) (slice-ref xs i) 0))])
                          (var [k1 : bool #f])
                          (let ([erc (let-view ([(cs cn) (vec-slice tmp-cells)])
                                       (perform SearchEvalWhere pi cs cn rid k1))])
                            (when (!= erc 0) (return erc))
                            (set! keep k1))))))
                  (when keep
                    (let ([row-cells (vec-with-cap #:types (SqlResultCell) 65)])
                      (let ([drc (let-view ([(rs rn) (vec-slice raw-buf)])
                                   (ss-decode-row! tm rid rs rn col-mask has-hr row-cells))])
                        (when (!= drc 0)
                          (ss-err-b! drc (bytes-lit "corrupt record"))
                          (return drc)))
                      (var [row : SqlResultRow (SqlResultRow (vec-into-boxed-slice row-cells) rid has-rid)])
                      (sql-results-push! out-rows row)))))))
          0)))))

(define-fn (ss-scan-vec! [cache : (Mut SqlSearchCache)] [sdb-tag : u64]
                         [tm : (Ref SqlTable)] [tid : u32]
                         [n-pushed : i32] [vec-pred-idx : i32] [info : (Ref SqlSearchPredInfo)]
                         [col-mask : u64] [has-hr : bool]
                         [out-rows : (Mut SqlResultRows)]) -> i32
  #:effects (SearchEvalPredArgAt SearchSetError SearchCheckPageErr SearchRunVec SearchRunVecRaw
             SearchVecInfo SearchPredMaskAt SearchGetRow SearchPrefetchRowids SearchEvalWhere)
  (var [qb : Bytes (bytes-empty)])
  (var [k-u64 : u64 0])
  (var [req-np : u32 0])
  (var [arc : i32 0])
  (let ([ast (ss-eval-vec-args! vec-pred-idx info qb k-u64 req-np arc)])
    (when (< ast 0) (return arc))
    (when (= ast 0) (return 0)))
  ;; Fast path: no residual WHERE predicates -> direct top-K lookup!
  (when (<= n-pushed 1)
    (var [slot : i64 -1])
    (var [ebuf : (Array u8 256) (array-repeat (trunc u8 0) 256)])
    (let ([vrc (let-view ([(qs qn) (bytes-slice qb)])
                 (let-view #:mut ([es (array-slice ebuf)])
                   (perform SearchRunVec cache (field info vec-im) qs qn k-u64 req-np slot es 256)))])
      (when (= vrc -2) (ignore (perform SearchCheckPageErr)) (return 10))
      (when (!= vrc 0)
        (let-view ([es (array-slice ebuf)]) (ss-err-buf! vrc es 256 (bytes-lit "vector search error")))
        (return vrc))
      (when (< slot 0) (return 1)))
    (let ([rl (sql-vec-slot-rids cache slot)])
      (return (with-view ([rs rl -> rids])
                (let-view ([(s n) (vec-slice rs)])
                  (ss-scan-rowids! tm tid n-pushed vec-pred-idx s n col-mask has-hr out-rows))))))

  ;; Adaptive over-fetch post-filtering path (`n-pushed > 1`)
  (var [vkind : u8 (trunc u8 0)])
  (var [vnprobe : u32 0])
  (var [vdims : u32 0])
  (var [vcol0 : i32 -1])
  (var [veng-id : i32 0])
  (perform SearchVecInfo (field info vec-im) vkind vnprobe vdims vcol0 veng-id)
  (let ([eff-np : u32 (if (= vkind IDX_KIND_VEC_IVF) (if (> req-np 0) req-np vnprobe) 0)]
        [res-idxs (vec-new #:types (i32))])
    (loop ([i : i32 0]) #:invariant (>= i 0)
      (when (< i n-pushed)
        (when (!= i vec-pred-idx) (vec-push! res-idxs i))
        (recur (+ i 1))))
    (let ([n-res (vec-len res-idxs)])
      (var [wmask : u64 0])
      (var [need-all : bool #f])
      (for-index ([i n-res])
        (when (not need-all)
          (let ([pi (let-view ([(xs xn) (vec-slice res-idxs)]) (if (< i xn) (slice-ref xs i) 0))])
            (unless (perform SearchPredMaskAt pi wmask) (set! need-all #t)))))
      (when need-all (set! wmask (bitnot (zext u64 0))))
      (var [surv : (Vec VecCacheHit) (vec-with-cap #:types (VecCacheHit) k-u64)])
      (var [fetch-k : u64 (let ([fk0 (let ([kv k-u64]) (if (> kv 1024) 4096 (*! kv 4)))])
                            (if (< fk0 32) 32 (if (> fk0 4096) 4096 fk0)))])
      (var [fetch-np : u32 eff-np])
      (var [ebuf : (Array u8 256) (array-repeat (trunc u8 0) 256)])
      (let ([raw-buf (vec-with-cap #:types (u8) 1024)]
            [tmp-cells (vec-with-cap #:types (SqlResultCell) 65)])
        (var [done : bool #f])
        (loop ([round : i32 0]) #:invariant (>= round 0)
          (when (and (< round 4) (not done))
            (var [s-rc : i32 0])
            (let ([raw-hl (let-view ([(qs qn) (bytes-slice qb)])
                            (let-view #:mut ([es (array-slice ebuf)])
                              (perform SearchRunVecRaw (field info vec-im) qs qn fetch-k fetch-np s-rc es 256)))])
              (when (= s-rc -2) (ignore (perform SearchCheckPageErr)) (return 10))
              (when (!= s-rc 0)
                (let-view ([es (array-slice ebuf)]) (ss-err-buf! s-rc es 256 (bytes-lit "vector search error")))
                (return s-rc))
              (vec-clear! surv)
              (var [n-surv : u64 0])
              (let ([raw-n (with-view ([hs raw-hl -> hits]) (vec-len hs))])
                (for-index ([hi raw-n])
                  (when (< n-surv k-u64)
                    (let ([h (with-view ([hs raw-hl -> hits])
                               (let-view ([(xs xn) (vec-slice hs)])
                                 (if (< hi xn) (slice-ref xs hi) (VecCacheHit 0 0.0 0))))])
                      (let ([rid (field h rowid)] [dist (field h dist)])
                        (vec-clear! raw-buf)
                        (let ([grc (perform SearchGetRow tid rid raw-buf)])
                          (when (perform SearchCheckPageErr) (return 10))
                          (when (= grc 1)
                            (let ([drc (let-view ([(rs rn) (vec-slice raw-buf)])
                                         (ss-decode-row! tm rid rs rn wmask has-hr tmp-cells))])
                              (when (!= drc 0)
                                (ss-err-b! drc (bytes-lit "corrupt record"))
                                (return drc)))
                            (var [keep : bool #t])
                            (for-index ([i n-res])
                              (when keep
                                (let ([pi (let-view ([(xs xn) (vec-slice res-idxs)]) (if (< i xn) (slice-ref xs i) 0))])
                                  (var [k1 : bool #f])
                                  (let ([erc (let-view ([(cs cn) (vec-slice tmp-cells)])
                                               (perform SearchEvalWhere pi cs cn rid k1))])
                                    (when (!= erc 0) (return erc))
                                    (set! keep k1)))))
                            (when keep
                              (vec-push! surv (VecCacheHit rid dist 0))
                              (set! n-surv (+ n-surv 1)))))))))
                (let ([exhausted (and (< raw-n fetch-k)
                                      (or (!= vkind IDX_KIND_VEC_IVF) (>= fetch-np 4096)))])
                  (if (or (>= n-surv k-u64) exhausted)
                      (set! done #t)
                      (if (< round 2)
                          (let ([fk fetch-k] [fnp fetch-np])
                            (set! fetch-k (if (< fk 16384) (*! fk 5) 65536))
                            (when (= vkind IDX_KIND_VEC_IVF)
                              (set! fetch-np (if (= fnp 0)
                                                 (if (= round 0) 16 32)
                                                 (if (< fnp 2048) (*! fnp 2) 4096)))))
                          (let ([fk fetch-k])
                            (set! fetch-k (if (< fk 65536) 65536 (if (< fk 262144) (*! fk 4) 1048576)))
                            (when (= vkind IDX_KIND_VEC_IVF) (set! fetch-np 4096)))))))
              (recur (+ round 1))))))
      (let ([slot (let-view ([(qs qn) (bytes-slice qb)])
                    (sql-vec-cache-put-hits! cache sdb-tag veng-id eff-np k-u64 qs qn surv))])
        (let ([rl (sql-vec-slot-rids cache slot)])
          (with-view ([rs rl -> rids])
            (let-view ([(s n) (vec-slice rs)])
              (ss-scan-rowids! tm tid 0 -1 s n col-mask has-hr out-rows))))))))

(define-fn (ss-scan-prefilter! [cache : (Mut SqlSearchCache)] [pred-idx : i32]
                               [info : (Ref SqlSearchPredInfo)] [col-mask : u64]
                               [out-rows : (Mut SqlResultRows)]) -> i32
  #:effects (SearchEvalPredArgAt SearchSetError SearchCheckPageErr SearchRunFts
             SearchVecInfo SearchRunPrefilterScan SearchPrefilterScore)
  (var [qb : Bytes (bytes-empty)])
  (var [k-u64 : u64 0])
  (var [req-np : u32 0])
  (var [arc : i32 0])
  (let ([vst (ss-eval-vec-args! pred-idx info qb k-u64 req-np arc)])
    (when (< vst 0) (return arc))
    (let ([vec-active (= vst 1)])
      (var [vkind : u8 (trunc u8 0)])
      (var [vnprobe : u32 0])
      (var [vdims : u32 0])
      (var [vcol0 : i32 -1])
      (var [veng-id : i32 0])
      (perform SearchVecInfo (field info vec-im) vkind vnprobe vdims vcol0 veng-id)
      (when (and vec-active (!= (bytes-len qb) (*! (zext u64 vdims) 4)))
        (var [msg : Bytes (bytes-empty)])
        (let ([p1 (bytes-lit "vector query dimension mismatch: expected ")]
              [p2 (bytes-lit " dims, got ")])
          (let-view ([(s1 n1) (bytes-slice p1)] [(s2 n2) (bytes-slice p2)])
            (bytes-append-slice! msg s1 n1)
            (ss-append-u64! msg (zext u64 vdims))
            (bytes-append-slice! msg s2 n2)
            (ss-append-u64! msg (shr (bytes-len qb) 2))))
        (ss-err-b! 1 msg)
        (return 1))
      (var [fslot : i64 -1])
      (when (= (field info kind) SEARCH_PRED_HYBRID_OR)
        (let ([frc (ss-eval-fts-args! cache pred-idx info fslot)])
          (when (!= frc 0) (return frc))))
      (when (and (not vec-active) (< fslot 0)) (return 0))
      (let* ([vc vcol0]
             [rel-mask (if (and (>= vc 0) (< vc 64))
                           (bitor col-mask (shl (zext u64 1) (zext u64 vc)))
                           col-mask)])
        (var [rel-rows : SqlResultRows (SqlResultRows (vec-new #:types (SqlResultRow)))])
        (let ([rrc (perform SearchRunPrefilterScan pred-idx rel-mask rel-rows)])
          (when (!= rrc 0) (return rrc)))
        (let-view ([(qs qn) (bytes-slice qb)])
          (perform SearchPrefilterScore cache (field info vec-im) qs qn k-u64 req-np
            vec-active fslot rel-rows out-rows))
        0))))

(define-fn (ss-scan-hybrid-or! [cache : (Mut SqlSearchCache)] [tm : (Ref SqlTable)] [tid : u32]
                               [n-pushed : i32] [or-pred-idx : i32] [info : (Ref SqlSearchPredInfo)]
                               [col-mask : u64] [has-hr : bool]
                               [out-rows : (Mut SqlResultRows)]) -> i32
  #:effects (SearchEvalPredArgAt SearchSetError SearchCheckPageErr SearchRunFts SearchRunVec
             SearchPredMaskAt SearchGetRow SearchPrefetchRowids SearchEvalWhere)
  (var [fslot : i64 -1])
  (let ([frc (ss-eval-fts-args! cache or-pred-idx info fslot)])
    (when (!= frc 0) (return frc)))
  (var [qb : Bytes (bytes-empty)])
  (var [k-u64 : u64 0])
  (var [req-np : u32 0])
  (var [arc : i32 0])
  (let ([vst (ss-eval-vec-args! or-pred-idx info qb k-u64 req-np arc)])
    (when (< vst 0) (return arc))
    (var [vslot : i64 -1])
    (when (= vst 1)
      (var [ebuf : (Array u8 256) (array-repeat (trunc u8 0) 256)])
      (let ([vrc (let-view ([(qs qn) (bytes-slice qb)])
                   (let-view #:mut ([es (array-slice ebuf)])
                     (perform SearchRunVec cache (field info vec-im) qs qn k-u64 req-np vslot es 256)))])
        (when (= vrc -2) (ignore (perform SearchCheckPageErr)) (return 10))
        (when (!= vrc 0)
          (let-view ([es (array-slice ebuf)]) (ss-err-buf! vrc es 256 (bytes-lit "vector search error")))
          (return vrc))))
    (let ([rl (sql-search-hybrid-union-rids cache fslot vslot)])
      (with-view ([rs rl -> rids])
        (let-view ([(s n) (vec-slice rs)])
          (ss-scan-rowids! tm tid n-pushed or-pred-idx s n col-mask has-hr out-rows))))))

;; Unified cost-based search pushdown dispatcher (replaces `ranges.brk` lines 234-310 + all
;; `scan-base-table-{fts,vec,search-prefilter,hybrid-or,rowids}` in `fts.brk` / `vec.brk`).
(define-fn (sql-search-try-scan-table! [cache : (Mut SqlSearchCache)] [sdb-tag : u64]
                                       [tm : (Ref SqlTable)] [tid : u32]
                                       [n-pushed : i32] [col-mask : u64]
                                       [not-indexed : bool]
                                       [has-idx-by : bool] [idx-by : (Ref (Slice u8 ibl))] [ibl : u64]
                                       [has-hr : bool]
                                       [out-rows : (Mut SqlResultRows)]
                                       [out-handled : (Mut bool)]) -> i32
  #:effects (SearchDetectPredAt SearchIndexMetaName SearchProbeRelPlan
             SearchEvalPredArgAt SearchSetError SearchCheckPageErr SearchRunFts SearchRunVec
             SearchRunVecRaw SearchVecInfo SearchPredMaskAt SearchGetRow SearchPrefetchRowids SearchEvalWhere
             SearchRunPrefilterScan SearchPrefilterScore)
  (mut-set! out-handled #f)
  (when (or not-indexed (<= n-pushed 0)) (return 0))
  ;; 1. Find first matching FTS, then VEC, then Hybrid-OR predicate (matching `indexed-by` if given)
  (var [fts-ci : i32 -1])
  (var [vec-ci : i32 -1])
  (var [hyb-ci : i32 -1])
  (var [chosen : SqlSearchPredInfo (SqlSearchPredInfo SEARCH_PRED_NONE #f #f #f 0 0)])
  (var [tmp-info : SqlSearchPredInfo (SqlSearchPredInfo SEARCH_PRED_NONE #f #f #f 0 0)])
  (var [im-name : Bytes (bytes-empty)])
  (loop ([i : i32 0]) #:invariant (>= i 0)
    (when (and (< i n-pushed) (< fts-ci 0))
      (when (and (perform SearchDetectPredAt i tmp-info)
                 (= (field tmp-info kind) SEARCH_PRED_FTS))
        (var [ok : bool #t])
        (when has-idx-by
          (bytes-clear! im-name)
          (perform SearchIndexMetaName (field tmp-info fts-im) im-name)
          (set! ok (ss-bytes-eq-ci? im-name idx-by ibl)))
        (when ok
          (set! fts-ci i)
          (set! chosen tmp-info)))
      (recur (+ i 1))))
  (when (< fts-ci 0)
    (loop ([i : i32 0]) #:invariant (>= i 0)
      (when (and (< i n-pushed) (< vec-ci 0))
        (when (and (perform SearchDetectPredAt i tmp-info)
                   (= (field tmp-info kind) SEARCH_PRED_VEC))
          (var [ok : bool #t])
          (when has-idx-by
            (bytes-clear! im-name)
            (perform SearchIndexMetaName (field tmp-info vec-im) im-name)
            (set! ok (ss-bytes-eq-ci? im-name idx-by ibl)))
          (when ok
            (set! vec-ci i)
            (set! chosen tmp-info)))
        (recur (+ i 1)))))
  (when (and (< fts-ci 0) (< vec-ci 0) (not has-idx-by))
    (loop ([i : i32 0]) #:invariant (>= i 0)
      (when (and (< i n-pushed) (< hyb-ci 0))
        (when (and (perform SearchDetectPredAt i tmp-info)
                   (= (field tmp-info kind) SEARCH_PRED_HYBRID_OR))
          (set! hyb-ci i)
          (set! chosen tmp-info))
        (recur (+ i 1)))))
  (when (and (< fts-ci 0) (< vec-ci 0) (< hyb-ci 0))
    (return 0))
  ;; 2. Probe checked relational planner for PK point / empty range / selective pre-filter
  (var [rel-est : i64 -1])
  (var [rel-point : bool #f])
  (var [rel-empty : bool #f])
  (let ([force-search-idx (and has-idx-by (or (>= fts-ci 0) (>= vec-ci 0)))])
    (when (and (> n-pushed 1) (not force-search-idx))
      (let ([prc (perform SearchProbeRelPlan rel-est rel-point rel-empty)])
        (when (!= prc 0)
          (mut-set! out-handled #t)
          (return prc))))
    (when rel-empty
      (mut-set! out-handled #t)
      (return 0))
    (when rel-point
      (return 0))
    (mut-set! out-handled #t)
    (when (>= fts-ci 0)
      (var [fslot : i64 -1])
      (let ([frc (ss-eval-fts-args! cache fts-ci chosen fslot)])
        (when (or (!= frc 0) (< fslot 0)) (return frc)))
      (let ([rl (sql-fts-slot-rids cache fslot)])
        (return (with-view ([rs rl -> rids])
                  (let-view ([(s n) (vec-slice rs)])
                    (ss-scan-rowids! tm tid n-pushed fts-ci s n col-mask has-hr out-rows))))))
    (let ([use-prefilter (and (> n-pushed 1) (not force-search-idx)
                              (>= rel-est 0) (<= rel-est VEC_PREFILTER_CUTOFF_SQL))]
          [pidx (if (>= vec-ci 0) vec-ci hyb-ci)])
      (when use-prefilter
        (return (ss-scan-prefilter! cache pidx chosen col-mask out-rows)))
      (if (>= vec-ci 0)
          (ss-scan-vec! cache sdb-tag tm tid n-pushed vec-ci chosen col-mask has-hr out-rows)
          (ss-scan-hybrid-or! cache tm tid n-pushed hyb-ci chosen col-mask has-hr out-rows)))))

;; ============================================================================
;; 3. Unified FTS & Vector SQL Scalar Function Evaluator
;; ============================================================================

;; Pure (0-`Suspend`) FTS/hybrid + Vector scalar function evaluator.
;; Shared by both `sql-search-eval-func!` and zero-`Suspend` `with-epoch` scans.
(define-fn (sql-search-eval-pure-func! [fn-name : (Ref (Slice u8 fn-len))] [fn-len : u64]
                                       [args : (Ref (Slice SqlResultCell argc))] [argc : u64]
                                       [out : (Mut SqlResultCell)]) -> bool
  #:effects (SearchSetError)
  (when (= fn-len 0) (return #f))
  ;; Pure FTS/hybrid functions (`fts_tokens`, `fts_highlight`, `fts_snippet`, `hybrid_rrf`, `hybrid_linear`)
  (var [pebuf : (Array u8 256) (array-repeat (trunc u8 0) 256)])
  (let ([prc (let-view #:mut ([es (array-slice pebuf)])
               (fts-eval-pure-func! fn-name fn-len args argc out es 256))])
    (when (!= prc 0)
      (when (< prc 0)
        (let-view ([es (array-slice pebuf)]) (ss-err-buf! 1 es 256 (bytes-lit "FTS function error"))))
      (return #t)))
  ;; Pure Vector functions (`vec_f32`, `vec_norm`, `vec_dims`, etc.)
  (let ([vprc (let-view #:mut ([es (array-slice pebuf)])
                (vec-eval-pure-func! fn-name fn-len args argc out es 256))])
    (when (!= vprc 0)
      (when (< vprc 0)
        (let-view ([es (array-slice pebuf)]) (ss-err-buf! 1 es 256 (bytes-lit "vector function error"))))
      (return #t)))
  #f)

(define-fn (sql-search-eval-func! [cache : (Mut SqlSearchCache)]
                                  [fn-name : (Ref (Slice u8 fn-len))] [fn-len : u64]
                                  [args : (Ref (Slice SqlResultCell argc))] [argc : u64]
                                  [has-scope-rid : bool] [scope-rid : i64]
                                  [out : (Mut SqlResultCell)]) -> bool
  #:effects (SearchSetError SearchCheckPageErr SearchFuncRunFts SearchFuncRunVec)
  (when (= fn-len 0) (return #f))
  ;; 1. `fts_match(idx, query [, limit])` or `fts_match(idx, rowid, query)`
  (when (slice-eq-ci-lit? fn-name fn-len "fts_match")
    (when (and (!= argc 2) (!= argc 3))
      (ss-err-b! 1 (bytes-lit "fts_match() requires 2 or 3 arguments"))
      (return #t))
    (let ([is-limit (and (= argc 3)
                         (let-view ([a1 (slice-at args 1)] [a2 (slice-at args 2)])
                           (and (= (field a1 tag) SQLITE_TEXT)
                                (or (= (field a2 tag) SQLITE_INTEGER)
                                    (= (field a2 tag) SQLITE_FLOAT)))))])
      (let ([qi : u64 (if (or (= argc 2) is-limit) 1 2)])
        (let-view ([a0 (slice-at args 0)] [aq (slice-at args qi)])
          (when (or (= (field a0 tag) SQLITE_NULL) (= (field aq tag) SQLITE_NULL))
            (mut-set! out (sql-null-cell))
            (return #t))
          (var [req-lim : u64 0])
          (var [rid : i64 0])
          (if (and (= argc 3) (not is-limit))
              (let-view ([a1 (slice-at args 1)])
                (when (= (field a1 tag) SQLITE_NULL)
                  (mut-set! out (ss-int-cell 0))
                  (return #t))
                (set! rid (sql-cell-integer a1)))
              (begin
                (when (and is-limit (= argc 3))
                  (let-view ([a2 (slice-at args 2)])
                    (let ([li (sql-cell-integer a2)])
                      (when (<= li 0) (mut-set! out (ss-int-cell 0)) (return #t))
                      (set! req-lim (zext u64 li)))))
                (when (not has-scope-rid)
                  (mut-set! out (ss-int-cell 0))
                  (return #t))
                (set! rid scope-rid)))
          (let ([ib (ss-val-to-text-bytes a0)] [qb (ss-val-to-text-bytes aq)])
            (var [slot : i64 -1])
            (var [ebuf : (Array u8 256) (array-repeat (trunc u8 0) 256)])
            (let ([rc (let-view ([(is in) (bytes-slice ib)] [(qs qn) (bytes-slice qb)])
                        (let-view #:mut ([es (array-slice ebuf)])
                          (perform SearchFuncRunFts cache is in qs qn 1.2 0.75 req-lim #f slot es 256)))])
              (when (= rc -3)
                (var [msg : Bytes (bytes-empty)])
                (bytes-append-lit! msg "no such FTS index: ")
                (let-view ([(is in) (bytes-slice ib)])
                  (bytes-append-slice! msg is in))
                (ss-err-b! 1 msg)
                (return #t))
              (when (= rc -2) (ignore (perform SearchCheckPageErr)) (return #t))
              (when (!= rc 0)
                (let-view ([es (array-slice ebuf)]) (ss-err-buf! rc es 256 (bytes-lit "FTS search error")))
                (return #t))
              (when (< slot 0) (return #t))
              (var [scv : f64 0.0]) (var [rkv : i64 0])
              (mut-set! out (ss-int-cell (if (sql-fts-slot-lookup cache slot rid scv rkv) 1 0)))
              (return #t)))))))

  ;; 2. `fts_bm25(idx, q [, k1 [, b]])` & 3. `fts_rank(idx, q)`
  (let* ([is-bm25 (slice-eq-ci-lit? fn-name fn-len "fts_bm25")]
         [is-rank (and (not is-bm25) (slice-eq-ci-lit? fn-name fn-len "fts_rank"))])
    (when (or is-bm25 is-rank)
      (when (or (< argc 2) (if is-bm25 (> argc 4) (!= argc 2)))
        (ss-err-b! 1 (if is-bm25
                         (bytes-lit "fts_bm25() requires 2 to 4 arguments")
                         (bytes-lit "fts_rank() requires 2 arguments")))
        (return #t))
      (let-view ([a0 (slice-at args 0)] [a1 (slice-at args 1)])
        (when (or (= (field a0 tag) SQLITE_NULL) (= (field a1 tag) SQLITE_NULL))
          (mut-set! out (sql-null-cell))
          (return #t))
        (let ([k1 (if (and is-bm25 (>= argc 3))
                      (let-view ([a2 (slice-at args 2)])
                        (if (!= (field a2 tag) SQLITE_NULL) (sql-cell-real a2) 1.2))
                      1.2)]
              [b  (if (and is-bm25 (>= argc 4))
                      (let-view ([a3 (slice-at args 3)])
                        (if (!= (field a3 tag) SQLITE_NULL) (sql-cell-real a3) 0.75))
                      0.75)]
              [ib (ss-val-to-text-bytes a0)]
              [qb (ss-val-to-text-bytes a1)])
          (var [slot : i64 -1])
          (var [ebuf : (Array u8 256) (array-repeat (trunc u8 0) 256)])
          (let ([rc (let-view ([(is in) (bytes-slice ib)] [(qs qn) (bytes-slice qb)])
                      (let-view #:mut ([es (array-slice ebuf)])
                        (perform SearchFuncRunFts cache is in qs qn k1 b 0 #t slot es 256)))])
            (when (= rc -3)
              (var [msg : Bytes (bytes-empty)])
              (bytes-append-lit! msg "no such FTS index: ")
              (let-view ([(is in) (bytes-slice ib)])
                (bytes-append-slice! msg is in))
              (ss-err-b! 1 msg)
              (return #t))
            (when (= rc -2) (ignore (perform SearchCheckPageErr)) (return #t))
            (when (!= rc 0)
              (let-view ([es (array-slice ebuf)]) (ss-err-buf! rc es 256 (bytes-lit "FTS search error")))
              (return #t))
            (when (< slot 0) (return #t))
            (var [scv : f64 0.0]) (var [rkv : i64 0])
            (let ([hit (and has-scope-rid (sql-fts-slot-lookup cache slot scope-rid scv rkv))])
              (if is-bm25
                  (mut-set! out (ss-real-cell (if hit scv 0.0)))
                  (mut-set! out (if hit (ss-int-cell rkv) (sql-null-cell))))
              (return #t)))))))

  ;; 4 & 5. Pure FTS/hybrid & Vector scalar functions
  (when (sql-search-eval-pure-func! fn-name fn-len args argc out)
    (return #t))

  ;; 6. `vec_match`, `vec_rank`, `vec_distance`
  (let* ([is-match (slice-eq-ci-lit? fn-name fn-len "vec_match")]
         [is-rank  (and (not is-match) (slice-eq-ci-lit? fn-name fn-len "vec_rank"))]
         [is-dist  (and (not is-match) (not is-rank) (slice-eq-ci-lit? fn-name fn-len "vec_distance"))])
    (when (not (or is-match is-rank is-dist)) (return #f))
    (when (and is-match (or (< argc 3) (> argc 5)))
      (ss-err-b! 1 (bytes-lit "vec_match() requires 3 to 5 arguments")) (return #t))
    (when (and is-rank (and (!= argc 3) (!= argc 4)))
      (ss-err-b! 1 (bytes-lit "vec_rank() requires 3 or 4 arguments")) (return #t))
    (when (and is-dist (or (< argc 2) (> argc 4)))
      (ss-err-b! 1 (bytes-lit "vec_distance() requires 2 to 4 arguments")) (return #t))
    (let* ([has-exp-rid (and is-match
                             (or (= argc 5)
                                 (and (= argc 4)
                                      (let-view ([a1 (slice-at args 1)]) (= (field a1 tag) SQLITE_INTEGER)))))]
           [q-i : u64 (if has-exp-rid 2 1)]
           [k-i : u64 (if has-exp-rid 3 2)]
           [np-i : u64 (if has-exp-rid 4 3)]
           [have-k (or is-match is-rank (>= argc 3))])
      (when (or (< argc 2) (>= q-i argc) (and have-k (>= k-i argc)))
        (mut-set! out (sql-null-cell))
        (return #t))
      (let-view ([a0 (slice-at args 0)] [aq (slice-at args q-i)])
        (when (or (= (field a0 tag) SQLITE_NULL)
                  (= (field aq tag) SQLITE_NULL)
                  (and have-k (< k-i argc) (let-view ([ak (slice-at args k-i)]) (= (field ak tag) SQLITE_NULL))))
          (mut-set! out (sql-null-cell))
          (return #t))
        (let ([ki (if (and have-k (< k-i argc)) (let-view ([ak (slice-at args k-i)]) (sql-cell-integer ak)) 0)])
          (when (and have-k (<= ki 0))
            (mut-set! out (if is-match (ss-int-cell 0) (sql-null-cell)))
            (return #t))
          (var [req-np : u32 0])
          (when (and have-k (< np-i argc))
            (let-view ([anp (slice-at args np-i)])
              (when (!= (field anp tag) SQLITE_NULL)
                (let ([npi (sql-cell-integer anp)])
                  (when (> npi 0) (set! req-np (trunc u32 npi)))))))
          (var [rid : i64 0])
          (if has-exp-rid
              (let-view ([a1 (slice-at args 1)])
                (when (= (field a1 tag) SQLITE_NULL)
                  (mut-set! out (ss-int-cell 0))
                  (return #t))
                (set! rid (sql-cell-integer a1)))
              (begin
                (when (not has-scope-rid)
                  (mut-set! out (if is-match (ss-int-cell 0) (sql-null-cell)))
                  (return #t))
                (set! rid scope-rid)))
          (let ([ib (ss-val-to-text-bytes a0)])
            (var [qb : Bytes (bytes-empty)])
            (var [ex : i32 (sql-vec-extract-f32-bytes! aq qb)])
            (var [slot : i64 -1])
            (var [exact-hit : bool #f])
            (var [exact-dist : f64 0.0])
            (var [ebuf : (Array u8 256) (array-repeat (trunc u8 0) 256)])
            ;; Check index existence BEFORE rejecting bad query vector (matches vec.brk order)
            (let ([rc (let-view ([(is in) (bytes-slice ib)] [(qs qn) (bytes-slice qb)])
                        (let-view #:mut ([es (array-slice ebuf)])
                          (perform SearchFuncRunVec cache is in (> ex 0) qs qn
                            have-k (if have-k (zext u64 ki) 0)
                            req-np rid slot exact-hit exact-dist es 256)))])
              (when (= rc -3)
                (var [msg : Bytes (bytes-empty)])
                (let ([pfx (bytes-lit "no such vector index: ")])
                  (let-view ([(ps pn) (bytes-slice pfx)] [(is in) (bytes-slice ib)])
                    (bytes-append-slice! msg ps pn)
                    (bytes-append-slice! msg is in)))
                (ss-err-b! 1 msg)
                (return #t))
              (when (<= ex 0)
                (when (< ex 0)
                  (var [msg : Bytes (bytes-empty)])
                  (let ([p1 (bytes-lit "invalid vector query for ")]
                        [p2 (bytes-lit "()")])
                    (let-view ([(s1 n1) (bytes-slice p1)] [(s2 n2) (bytes-slice p2)])
                      (bytes-append-slice! msg s1 n1)
                      (bytes-append-slice! msg fn-name fn-len)
                      (bytes-append-slice! msg s2 n2)))
                  (ss-err-b! 1 msg))
                (mut-set! out (sql-null-cell))
                (return #t))
              (when (= rc -2) (ignore (perform SearchCheckPageErr)) (return #t))
              (when (!= rc 0)
                (let-view ([es (array-slice ebuf)]) (ss-err-buf! rc es 256 (bytes-lit "vector search error")))
                (return #t))
              (if have-k
                  (begin
                    (when (< slot 0) (return #t))
                    (var [dv : f64 0.0]) (var [rv : i64 0])
                    (let ([hit (sql-vec-slot-lookup cache slot rid dv rv)])
                      (if is-match
                          (mut-set! out (ss-int-cell (if hit 1 0)))
                          (if is-rank
                              (mut-set! out (if hit (ss-int-cell rv) (sql-null-cell)))
                              (mut-set! out (if hit (ss-real-cell dv) (sql-null-cell)))))))
                  (mut-set! out (if exact-hit (ss-real-cell exact-dist) (sql-null-cell))))
              (return #t))))))))
