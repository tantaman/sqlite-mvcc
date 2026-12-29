#lang bedrock

;; 0-Unsafe, Z3-Verified EXISTS Fast-Path & Single-Range Bitmap Semijoin Engine
;; (`sqlite/sql-exists.rkt`).
;;
;; Migrated from `sqlite/engine/predicates.brk` (`exec-exists-fast`,
;; `exists-plan-cte`, `exists-exec-cte`, `exists-cte-expr-ok`, `exists-eq-pred-sound`)
;; and `sqlite/engine/direct.brk` (`try-exec-exists-semijoin`,
;; `exists-outer-collect-on-row`, `exists-semijoin-on-key`, `exists-semijoin-check-row`).

(require bedrock/std/vec
         bedrock/std/cstring
         bedrock/std/optional-box
         bedrock/std/bytes-sugar
         "../common/bytes.rkt"
         "../storage/mvcc.rkt"
         "../grammar/sql-lexer-safe.rkt"
         "../grammar/sql-parser-ast.rkt"
         "../common/sql-text.rkt"
         "../sql-core/sql-tree.rkt"
         "../common/sql-cell.rkt"
         "../sql-core/sql-results.rkt"
         "../sql-core/sql-result-columns.rkt"
         "../sql-core/sql-table.rkt"
         "../sql-core/sql-index.rkt"
         "../sql-core/sql-collation.rkt"
         "../sql-core/sql-enums.rkt"
         (only-in "../sql-core/sql-rich-types.rkt"
                  SUBTYPE_ENUM RichEnumLookup RichEnumFindByName RichEnumGetInfo
                  rich-coerce-col-val!)
         "../sql-core/sql-key-buffer.rkt"
         "../sql-core/sql-scope.rkt"
         "../sql-core/sql-plan-expr.rkt"
         "../sql-plan/sql-plan-predicate.rkt"
         "../sql-core/sql-range.rkt"
         (only-in "../sql-core/sql-eval.rkt" sql-cast)
         "sql-exec-cache.rkt"
         "../runtime/volcano-expr.rkt")

(provide ExAllocScopeId ExSelectCorrelated ExOuterHasCol ExPreHoist
         ExIndexFanout ExConstIntBound ExEvalOuterExpr ExEvalRowExpr ExEvalRowWhere
         ExAnalyzePkIdx ExInitProjCols ExSetError
         ExGetRow ExIdxFirst ExIdxKeysBatch ExIdxScanRowsOffset ExTableScanOffset
         ex-flip-cmp-op ex-is-cmp-op?
         sql-exec-exists-fast!
         sql-try-exec-exists-semijoin!)

(define-const EX_SQLITE_OK      : i32 0)
(define-const EX_SQLITE_ERROR   : i32 1)
(define-const EX_SQLITE_CORRUPT : i32 11)
(define-const EX_INT64_MAX      : i64 9223372036854775807)
(define-effect ScanStop #:abort)

;; ============================================================================
;; Thin Engine & Storage Effects
;; ============================================================================

(define-effect (ExAllocScopeId) -> u64 #:call)
(define-effect (ExSelectCorrelated [subq : (Ref SqlSelect)]) -> bool #:call)
(define-effect (ExOuterHasCol [tbl : (Ref CString)] [col : (Ref CString)]) -> bool #:call)
(define-effect (ExPreHoist [where : (Ref SqlExpr)] [cols : (Ref SqlResultColumns)] [has-rowid : bool]) -> i32 #:call)
(define-effect (ExIndexFanout [slot : i32]) -> f64 #:call)
(define-effect (ExConstIntBound [e : (Ref SqlExpr)] [is-inner : bool] [out : (Mut i64)]) -> bool #:call)
(define-effect (ExEvalOuterExpr [e : (Ref SqlExpr)] [out : (Mut SqlResultCell)]) -> bool #:call)
(define-effect (ExEvalRowExpr [e : (Ref SqlExpr)] [rowid : i64] [has-rowid : bool]
                              [row : (Ref (Slice SqlResultCell nc))] [nc : u64]
                              [cols : (Ref SqlResultColumns)] [scope-id : u64]
                              [with-outer : bool] [out : (Mut SqlResultCell)]) -> bool #:call)
;; Returns 1 if truthy, 0 if false/null, -1 on error (`E.err != SQLITE_OK`).
(define-effect (ExEvalRowWhere [e : (Ref SqlExpr)] [rowid : i64] [has-rowid : bool]
                               [row : (Ref (Slice SqlResultCell nc))] [nc : u64]
                               [cols : (Ref SqlResultColumns)] [scope-id : u64]
                               [with-outer : bool]) -> i32 #:call)
;; Analyze PK range (+ optional secondary index) for `where` (excluding `skip-idx` if >= 0).
;; Returns 0 on OK, 1 on `E.err != SQLITE_OK`, -1 on >32 conjuncts.
(define-effect (ExAnalyzePkIdx [where : (Ref SqlExpr)] [skip-idx : i32] [is-outer : bool]
                               [want-idx : bool]
                               [out-pk : (Mut PkRange)] [out-cov-mask : (Mut u32)]
                               [out-use-sec : (Mut bool)] [out-all-cov : (Mut bool)]
                               [out-idx-empty : (Mut bool)] [out-idx-id : (Mut u32)]
                               [out-lo : (Mut Bytes)] [out-hi : (Mut Bytes)]) -> i32 #:call)
(define-effect (ExInitProjCols [scope-cols : (Ref SqlResultColumns)] [has-rowid : bool]
                               [out-cols : (Mut SqlResultColumns)]) -> Unit #:call)
(define-effect (ExSetError [code : i32] [msg : (Ref (Slice u8 n))] [n : u64]) -> Unit #:call)

;; Storage effects dispatching transparently over `E.tx` (if active) or `E.db.sdb.engine`.
(define-effect (ExGetRow [tid : u32] [rid : i64] [out : (Mut Bytes)]) -> i32 #:call)
(define-effect (ExIdxFirst [iid : u32] [lo : (Ref Bytes)] [hi : (Ref Bytes)] [out-rid : (Mut i64)]) -> i32 #:call)
(define-effect (ExIdxKeysBatch [iid : u32] [lo : (Ref Bytes)] [hi : (Ref Bytes)]
                               [off : u64] [lim : u64] [out-rids : (Mut (Vec i64))]) -> i64 #:call)
(define-effect (ExIdxScanRowsOffset [iid : u32] [tid : u32] [lo : (Ref Bytes)] [hi : (Ref Bytes)]
                                    [off : u64] [lim : u64]
                                    [out-rids : (Mut (Vec i64))] [out-vals : (Mut (Vec Bytes))]) -> i64 #:call)
(define-effect (ExTableScanOffset [tid : u32] [lo : i64] [hi : i64] [off : u64] [lim : u64]
                                  [out-rids : (Mut (Vec i64))] [out-vals : (Mut (Vec Bytes))]) -> i64 #:call)

;; ============================================================================
;; Local Helpers (0 unsafe)
;; ============================================================================

(define-fn (ex-err-lit! [code : i32] [lit : Bytes]) -> Unit
  #:effects (ExSetError)
  (let-view ([(s n) (bytes-slice lit)])
    (perform ExSetError code s n)))

(define-fn (ex-int-cell [x : i64]) -> SqlResultCell #:inline always
  (SqlResultCell SQLITE_INTEGER #f 0 #f (ValNum #:i x)
                 (vec-into-boxed-slice (vec-new #:types (u8)))))

(define-fn (ex-cstr-len [b : (Ref Bytes)]) -> u64
  (let-view ([(s n) (bytes-slice b)])
    (loop ([i : u64 0]) #:invariant (<= i n)
      (if (and (< i n) (!= (slice-ref s i) 0)) (recur (+! i 1)) i))))

(define-fn (ex-bytes-ci-eq-cstr? [b : (Ref Bytes)] [c : (Ref CString)]) -> bool
  (when (cstring-null? c) (return #f))
  (let ([bl (ex-cstr-len b)])
    (let-view ([(bs bn) (bytes-slice b)] [(cs cn) (cstring-view c)])
      (and (= bl cn) (<= bl bn)
           (let-view ([sb (sub-slice bs 0 bl)] [sc (sub-slice cs 0 bl)])
             (= (slice-cmp-nocase sb sc bl) 0))))))

(define-fn (ex-bytes-ci-eq-bytes? [a : (Ref Bytes)] [b : (Ref Bytes)]) -> bool
  (let ([al (ex-cstr-len a)] [bl (ex-cstr-len b)])
    (and (= al bl)
         (let-view ([(as an) (bytes-slice a)] [(bs bn) (bytes-slice b)])
           (and (<= al an) (<= bl bn)
                (let-view ([sa (sub-slice as 0 al)] [sb (sub-slice bs 0 al)])
                  (= (slice-cmp-nocase sa sb al) 0)))))))

(define-fn (ex-cstr-ci-eq-lit? [c : (Ref CString)] [lit : Bytes]) -> bool
  (when (cstring-null? c) (return #f))
  (let-view ([(cs cn) (cstring-view c)] [(ls ln) (bytes-slice lit)])
    (and (= cn ln)
         (let-view ([sa (sub-slice cs 0 cn)] [sb (sub-slice ls 0 cn)])
           (= (slice-cmp-nocase sa sb cn) 0)))))

(define-fn (ex-table-label [tm : (Ref SqlTable)] [alias : (Ref CString)]) -> Bytes
  (if (not (cstring-null? alias))
      (let-view ([(as an) (cstring-view alias)]) (bytes-from-slice as an))
      (with-view ([nm tm -> name])
        (let ([cl (ex-cstr-len nm)])
          (let-view ([(ns nn) (bytes-slice nm)])
            (let ([tk (min cl nn)])
              (let-view ([sub (sub-slice ns 0 tk)])
                (bytes-from-slice sub tk))))))))

(define-fn (ex-cstr-or-fallback [a : (Ref CString)] [b : (Ref CString)]) -> Bytes
  (if (not (cstring-null? a))
      (let-view ([(s n) (cstring-view a)]) (bytes-from-slice s n))
      (if (not (cstring-null? b))
          (let-view ([(s n) (cstring-view b)]) (bytes-from-slice s n))
          (bytes-empty))))

(define-fn (ex-bytes-to-cstr [b : (Ref Bytes)]) -> CString
  (let-view ([(s n) (bytes-slice b)])
    (if (> n 0) (cstring-copy s n) (cstring-null))))

(define-fn (ex-label-eq-cstr? [lbl : (Ref CString)] [c : (Ref CString)]) -> bool
  (sql-name=? lbl c))

(define-fn (ex-cmp-op [op : i32] [x : i64] [y : i64]) -> bool #:inline always
  (switch op
    [TOK_EQ (= x y)]
    [TOK_NE (!= x y)]
    [TOK_LT (< x y)]
    [TOK_LE (<= x y)]
    [TOK_GT (> x y)]
    [TOK_GE (>= x y)]
    [else #f]))

(define-fn (ex-flip-cmp-op [op : i32]) -> i32 #:inline always
  (switch op
    [TOK_LT TOK_GT]
    [TOK_LE TOK_GE]
    [TOK_GT TOK_LT]
    [TOK_GE TOK_LE]
    [else op]))

(define-fn (ex-is-cmp-op? [op : i32]) -> bool #:inline always
  (or (= op TOK_EQ) (= op TOK_NE) (= op TOK_LT) (= op TOK_LE) (= op TOK_GT) (= op TOK_GE)))

(define-fn (ex-aff-is-num? [aff : u8]) -> bool #:inline always
  (or (= aff AFF_INTEGER) (= aff AFF_NUMERIC) (= aff AFF_REAL)))

(define-fn (ex-low-mask32 [n : u64]) -> u32 #:inline always
  (if (>= n 32)
      #xffffffff
      (let ([k (trunc u32 (bitand n 31))])
        (- (shl (trunc u32 1) k) 1))))

(define-fn (ex-bit32 [idx : i32]) -> u32 #:inline always
  (if (and (>= idx 0) (< idx 32))
      (let ([k (trunc u32 (bitand idx 31))])
        (shl (trunc u32 1) k))
      0))

(define-fn (ex-bit64 [idx : u64]) -> u64 #:inline always
  (if (< idx 64) (shl 1 (bitand idx 63)) 0))

(define-fn (ex-bv-cell-to-result [cell : (Ref BvCell)]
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

(define-fn (ex-decode-row! [tm : (Ref SqlTable)] [rowid : i64]
                           [raw : (Ref (Slice u8 rlen))] [rlen : u64]
                           [col-mask : u64]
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
                     (bv-decode-record! raw rlen rowid pk col-mask 0 #f slab dst nc info)))])
        (when (> end nc) (return #f))
        (vec-clear! out)
        (with-view ([tcols tm -> cols])
          (let-view ([(tcs tcn) (vec-slice tcols)])
            (let-view ([cs (array-slice cells)])
              (for-index ([c nc])
                (if (or (< c end) (and (>= pk 0) (= c (zext u64 pk))))
                    (let-view ([bc (slice-at cs c)])
                      (vec-push! out (ex-bv-cell-to-result bc raw rlen)))
                    (if (and (!= (bitand col-mask (ex-bit64 c)) 0) (< c tcn))
                        (let-view ([cm (slice-at tcs c)])
                          (if (field cm has-default)
                              (with-view ([dv cm -> default-val])
                                (vec-push! out (sql-cell-clone dv)))
                              (vec-push! out (sql-null-cell))))
                        (vec-push! out (sql-null-cell))))))))
        #t))))

(define-fn (ex-decode-single-int [tm : (Ref SqlTable)] [rowid : i64]
                                 [raw : (Ref (Slice u8 rlen))] [rlen : u64]
                                 [col : i32] [out : (Mut i64)]) -> i32
  ;; Returns 1 if integer decoded into `out`, 0 if non-integer/null/missing, -1 on corrupt.
  (let ([pk (field (field tm layout) int-pk-col)])
    (when (and (>= pk 0) (= col pk))
      (mut-set! out rowid)
      (return 1))
    (when (< col 0) (return -1))
    (var [scratch : Bytes (bytes-empty)])
    (let ([v (bv-decode-table-column! raw rlen 0 (zext u64 col) scratch)])
      (cond
        [(= (field v tag) 0) -1]
        [(= (field v tag) SQLITE_INTEGER)
         (mut-set! out (field v ival))
         1]
        [else 0]))))

(define-fn (ex-idx-key-new) -> SqlIndexKey
  (SqlIndexKey (array-repeat (trunc u8 0) 256) (bytes-empty) 0))

(define-fn (ex-idx-key-encode-cell! [kb : (Mut SqlIndexKey)] [v : (Ref SqlResultCell)]
                                    [coll : u8] [desc : bool]) -> Unit
  (if (and (= (field v tag) SQLITE_TEXT) (= (field v subtype) SUBTYPE_ENUM))
      (ignore (index-key-enum! kb (field v i) desc))
      (let-view ([(s n) (sql-cell-bytes v)])
        (ignore (index-key-value! kb (field v tag) (field v i) (field v f) s n coll desc)))))

(define-fn (ex-apply-affinity-cell [v : (Ref SqlResultCell)] [aff : u8]) -> SqlResultCell
  (let ([t (field v tag)])
    (when (or (= aff AFF_NONE) (= aff AFF_BLOB) (not (bv-tag-needs-conv? t aff)))
      (return (sql-cell-clone v)))
    (when (= aff AFF_TEXT)
      (return (sql-cast AFF_TEXT v)))
    (let-view ([(s n) (sql-cell-bytes v)])
      (let ([c (bv-apply-numeric (BvCell t 0 0 0 (bv-num-of t (field v i) (field v f)) 0 n) aff s n)])
        (cond
          [(= (field c tag) SQLITE_INTEGER) (ex-int-cell (field c ival))]
          [(= (field c tag) SQLITE_FLOAT)
           (SqlResultCell SQLITE_FLOAT #f 0 #f (ValNum #:f (field c fval))
                          (vec-into-boxed-slice (vec-new #:types (u8))))]
          [else (sql-cell-clone v)])))))

(define-fn (ex-cell-to-exact-pk [v : (Ref SqlResultCell)] [aff : u8] [out : (Mut i64)]) -> bool
  (let ([t (field v tag)])
    (when (= t SQLITE_NULL) (return #f))
    (let-view ([(s n) (sql-cell-bytes v)])
      (let ([r (bv-value-to-exact-pk (BvCell t 0 0 0 (bv-num-of t (field v i) (field v f)) 0 n) aff s n)])
        (if (field r ok)
            (begin (mut-set! out (field r val)) #t)
            #f)))))

(define-fn (ex-expr-has-subquery? [e : (Ref SqlExpr)]) -> bool
  (let ([k (field e kind)])
    (when (or (= k EXPR_SUBQ) (= k EXPR_EXISTS) (= k EXPR_IN_SUBQ)) (return #t))
    (when (let-view ([(xs n) (optional-box-view (field e a))])
            (and (> n 0) (let-view ([ea (slice-at xs 0)]) (ex-expr-has-subquery? ea))))
      (return #t))
    (when (let-view ([(xs n) (optional-box-view (field e b))])
            (and (> n 0) (let-view ([eb (slice-at xs 0)]) (ex-expr-has-subquery? eb))))
      (return #t))
    (when (let-view ([(xs n) (optional-box-view (field e c))])
            (and (> n 0) (let-view ([ec (slice-at xs 0)]) (ex-expr-has-subquery? ec))))
      (return #t))
    (use-view [(as na) (boxed-slice-view (field e args))]
              [(ws nw) (boxed-slice-view (field e whens))]
              [(ts nt) (boxed-slice-view (field e thens))])
    (for-index ([i na])
      (let-view ([sl (slice-at as i)])
        (when (let-view ([(xs n) (optional-box-view sl)])
                (and (> n 0) (let-view ([ea (slice-at xs 0)]) (ex-expr-has-subquery? ea))))
          (return #t))))
    (for-index ([i nw])
      (let-view ([sl (slice-at ws i)])
        (when (let-view ([(xs n) (optional-box-view sl)])
                (and (> n 0) (let-view ([ew (slice-at xs 0)]) (ex-expr-has-subquery? ew))))
          (return #t))))
    (for-index ([i nt])
      (let-view ([sl (slice-at ts i)])
        (when (let-view ([(xs n) (optional-box-view sl)])
                (and (> n 0) (let-view ([et (slice-at xs 0)]) (ex-expr-has-subquery? et))))
          (return #t))))
    #f))

(define-fn (ex-expr-has-agg? [e : (Ref SqlExpr)]) -> bool
  (let ([k (field e kind)])
    (when (= k EXPR_WINDOW) (return #t))
    (when (and (= k EXPR_FUNC) (field (field e facts) aggregate)) (return #t))
    (when (let-view ([(xs n) (optional-box-view (field e a))])
            (and (> n 0) (let-view ([ea (slice-at xs 0)]) (ex-expr-has-agg? ea))))
      (return #t))
    (when (let-view ([(xs n) (optional-box-view (field e b))])
            (and (> n 0) (let-view ([eb (slice-at xs 0)]) (ex-expr-has-agg? eb))))
      (return #t))
    (when (let-view ([(xs n) (optional-box-view (field e c))])
            (and (> n 0) (let-view ([ec (slice-at xs 0)]) (ex-expr-has-agg? ec))))
      (return #t))
    (use-view [(as na) (boxed-slice-view (field e args))]
              [(ws nw) (boxed-slice-view (field e whens))]
              [(ts nt) (boxed-slice-view (field e thens))])
    (for-index ([i na])
      (let-view ([sl (slice-at as i)])
        (when (let-view ([(xs n) (optional-box-view sl)])
                (and (> n 0) (let-view ([ea (slice-at xs 0)]) (ex-expr-has-agg? ea))))
          (return #t))))
    (for-index ([i nw])
      (let-view ([sl (slice-at ws i)])
        (when (let-view ([(xs n) (optional-box-view sl)])
                (and (> n 0) (let-view ([ew (slice-at xs 0)]) (ex-expr-has-agg? ew))))
          (return #t))))
    (for-index ([i nt])
      (let-view ([sl (slice-at ts i)])
        (when (let-view ([(xs n) (optional-box-view sl)])
                (and (> n 0) (let-view ([et (slice-at xs 0)]) (ex-expr-has-agg? et))))
          (return #t))))
    #f))

(define-fn (ex-inner-col-idx [e : (Ref SqlExpr)] [tm : (Ref SqlTable)] [lbl : (Ref CString)]) -> i32
  (if (sql-column? e) (sql-column-index tm lbl e) -1))

;; Check if `e` references only CTE columns (unambiguously) or `outer`, with no window functions.
(define-fn (ex-cte-expr-ok? [e : (Ref SqlExpr)]
                            [cols : (Ref (Slice SqlResultColumn nc))] [nc : u64]
                            [lbl : (Ref CString)] [has-outer : bool]) -> bool
  #:effects (ExOuterHasCol)
  (when (or (= (field e kind) EXPR_WINDOW) (not (box-empty? (field e win))))
    (return #f))
  (when (= (field e kind) EXPR_COL)
    (when (cstring-null? (field e col)) (return #f))
    (var [hits : i32 0])
    (for-index ([i nc])
      (let-view ([cd (slice-at cols i)])
        (let ([t-ok (if (cstring-null? (field e tbl))
                        #t
                        (if (not (cstring-null? lbl))
                            (sql-name=? (field e tbl) lbl)
                            (sql-name=? (field e tbl) (field cd table))))])
          (when (and t-ok (sql-name=? (field cd name) (field e col)))
            (set! hits (+ hits 1))))))
    (when (= hits 1) (return #t))
    (when (> hits 1) (return #f))
    (return (and has-outer (perform ExOuterHasCol (field e tbl) (field e col)))))
  (when (not (box-empty? (field e subq)))
    (return (let-view ([(xs n) (optional-box-view (field e a))])
              (or (= n 0) (let-view ([ea (slice-at xs 0)]) (ex-cte-expr-ok? ea cols nc lbl has-outer))))))
  (when (let-view ([(xs n) (optional-box-view (field e a))])
          (and (> n 0) (let-view ([ea (slice-at xs 0)]) (not (ex-cte-expr-ok? ea cols nc lbl has-outer)))))
    (return #f))
  (when (let-view ([(xs n) (optional-box-view (field e b))])
          (and (> n 0) (let-view ([eb (slice-at xs 0)]) (not (ex-cte-expr-ok? eb cols nc lbl has-outer)))))
    (return #f))
  (when (let-view ([(xs n) (optional-box-view (field e c))])
          (and (> n 0) (let-view ([ec (slice-at xs 0)]) (not (ex-cte-expr-ok? ec cols nc lbl has-outer)))))
    (return #f))
  (use-view [(as na) (boxed-slice-view (field e args))]
            [(ws nw) (boxed-slice-view (field e whens))]
            [(ts nt) (boxed-slice-view (field e thens))])
  (for-index ([i na])
    (let-view ([sl (slice-at as i)])
      (when (let-view ([(xs n) (optional-box-view sl)])
              (and (> n 0) (let-view ([ea (slice-at xs 0)]) (not (ex-cte-expr-ok? ea cols nc lbl has-outer)))))
        (return #f))))
  (for-index ([i nw])
    (let-view ([sl (slice-at ws i)])
      (when (let-view ([(xs n) (optional-box-view sl)])
              (and (> n 0) (let-view ([ew (slice-at xs 0)]) (not (ex-cte-expr-ok? ew cols nc lbl has-outer)))))
        (return #f))))
  (for-index ([i nt])
    (let-view ([sl (slice-at ts i)])
      (when (let-view ([(xs n) (optional-box-view sl)])
              (and (> n 0) (let-view ([et (slice-at xs 0)]) (not (ex-cte-expr-ok? et cols nc lbl has-outer)))))
        (return #f))))
  #t)

(define-fn (ex-eq-pred-sound? [tm : (Ref SqlTable)] [ci : i32] [idx-coll : u8]
                              [rhs : (Ref SqlExpr)] [col-is-a : bool]
                              [colls : (Ref SqlCollations)] [has-outer : bool]
                              [out-rhs-aff : (Mut u8)]) -> bool
  #:effects (ScopeColBind)
  (when (< ci 0) (return #f))
  (let ([col-aff : u8
         (with-view ([tcols tm -> cols])
           (let-view ([(tcs tcn) (vec-slice tcols)])
             (let ([u (zext u64 ci)])
               (if (< u tcn)
                   (sql-cmp-column-affinity (let-view ([cm (slice-at tcs u)]) (field cm affinity)))
                   AFF_NONE))))]
        [col-coll (sql-column-collation colls tm ci)]
        [b-aff (sql-cmp-column-affinity (sql-expr-affinity rhs has-outer))])
    (var [b-str : i32 0])
    (let* ([b-coll (sql-expr-collation-strength colls rhs has-outer b-str)]
           [cmp-coll : u8
            (cond
              [(>= b-str 2) b-coll]
              [col-is-a col-coll]
              [(>= b-str 1) b-coll]
              [else col-coll])])
      (when (!= cmp-coll idx-coll) (return #f))
      (when (and (not (ex-aff-is-num? col-aff)) (ex-aff-is-num? b-aff)) (return #f))
      (mut-set! out-rhs-aff b-aff)
      #t)))

(define-fn (ex-find-outer-col [rhs : (Ref SqlExpr)]
                              [ocols : (Ref (Slice SqlResultColumn onc))] [onc : u64]) -> i32
  (when (or (= onc 0) (!= (field rhs kind) EXPR_COL) (cstring-null? (field rhs col)))
    (return -1))
  (var [hit : i32 -1])
  (for-index ([oi onc])
    (let-view ([oc (slice-at ocols oi)])
      (let ([tok (or (cstring-null? (field rhs tbl))
                     (sql-name=? (field oc table) (field rhs tbl)))])
        (when (and tok (sql-name=? (field oc name) (field rhs col)))
          (if (< hit 0)
              (set! hit (trunc i32 oi))
              (return -1))))))
  hit)

;; Evaluate all conjuncts whose ordinal bit is set in `res-mask` against a decoded row.
;; Returns 1 if all pass, 0 if any fail, -1 on error.
(define-fn (ex-eval-res-preds! [where-slot : (Ref (OptionalBox SqlExpr))] [res-mask : u32]
                               [rowid : i64] [has-rowid : bool]
                               [row : (Ref (Slice SqlResultCell nc))] [nc : u64]
                               [cols : (Ref SqlResultColumns)] [eff-sid : u64]
                               [with-outer : bool]) -> i32
  #:effects (ExEvalRowWhere)
  (when (= res-mask 0) (return 1))
  (var [seen : u64 0])
  (var [status : i32 1])
  (ignore
    (handle
      (sql-walk-terms! where-slot TOK_AND 32 seen)
      [(ScanTerm idx slot)
       (if (or (< idx 0) (>= idx 32))
           1
           (if (= (bitand res-mask (ex-bit32 idx)) 0)
               1
               (let-view ([(xs n) (optional-box-view slot)])
                 (if (= n 0)
                     1
                     (let-view ([pe (slice-at xs 0)])
                       (let ([r (perform ExEvalRowWhere pe rowid has-rowid row nc cols eff-sid with-outer)])
                         (if (= r 1)
                             1
                             (begin
                               (set! status r)
                               0))))))))]))
  status)

;; Evaluate the LHS (`side-a = #t`) or RHS (`side-a = #f`) of conjunct `target-idx` in outer scope.
(define-fn (ex-eval-conj-side-outer! [where-slot : (Ref (OptionalBox SqlExpr))]
                                     [target-idx : i32] [side-a : bool]
                                     [out : (Mut SqlResultCell)]) -> bool
  #:effects (ExEvalOuterExpr)
  (var [seen : u64 0])
  (var [ok : bool #t])
  (ignore
    (handle
      (sql-walk-terms! where-slot TOK_AND 32 seen)
      [(ScanTerm idx slot)
       (if (!= idx target-idx)
           1
           (begin
             (let-view ([(xs n) (optional-box-view slot)])
               (when (> n 0)
                 (let-view ([pe (slice-at xs 0)])
                   (if side-a
                       (let-view ([(ax an) (optional-box-view (field pe a))])
                         (when (> an 0)
                           (let-view ([ea (slice-at ax 0)])
                             (set! ok (perform ExEvalOuterExpr ea out)))))
                       (let-view ([(bx bn) (optional-box-view (field pe b))])
                         (when (> bn 0)
                           (let-view ([eb (slice-at bx 0)])
                             (set! ok (perform ExEvalOuterExpr eb out)))))))))
             0))]))
  ok)

;; Compute column bitmask over conjuncts whose bit is set in `res-mask`.
(define-fn (ex-compute-res-mask! [where-slot : (Ref (OptionalBox SqlExpr))] [res-mask : u32]
                                 [tm : (Ref SqlTable)] [lbl : (Ref CString)]) -> u64
  #:effects (PlanHoisted)
  (when (= res-mask 0) (return 0))
  (var [mask : u64 0])
  (var [need-all : bool #f])
  (var [seen : u64 0])
  (ignore
    (handle
      (sql-walk-terms! where-slot TOK_AND 32 seen)
      [(ScanTerm idx slot)
       (if (or need-all (< idx 0) (>= idx 32)
               (= (bitand res-mask (ex-bit32 idx)) 0))
           1
           (begin
             (let-view ([(xs n) (optional-box-view slot)])
               (when (> n 0)
                 (let-view ([pe (slice-at xs 0)])
                   (unless (sql-expression-mask! tm lbl pe mask)
                     (set! need-all #t)))))
             (if need-all 0 1)))]))
  (if need-all #xffffffffffffffff mask))

;; Try compiling a single residual conjunct (`n-res == 1`) into `inner_col op const_int`.
;; The value is cached with the plan and reused for every outer row, so a
;; column, which here can only be an outer one, does not count as constant.
(define-fn (ex-compile-fast-int! [where-slot : (Ref (OptionalBox SqlExpr))] [res-mask : u32]
                                 [tm : (Ref SqlTable)] [lbl : (Ref CString)] [is-inner : bool]
                                 [out-col : (Mut i32)] [out-op : (Mut i32)] [out-val : (Mut i64)]) -> bool
  #:effects (ExConstIntBound)
  (var [matched : bool #f])
  (var [seen : u64 0])
  (ignore
    (handle
      (sql-walk-terms! where-slot TOK_AND 32 seen)
      [(ScanTerm idx slot)
       (if (or (< idx 0) (>= idx 32)
               (= (bitand res-mask (ex-bit32 idx)) 0))
           1
           (begin
             (let-view ([(xs n) (optional-box-view slot)])
               (when (> n 0)
                 (let-view ([rp (slice-at xs 0)])
                   (when (and (= (field rp kind) EXPR_BIN) (ex-is-cmp-op? (field rp op)))
                     (var [rci : i32 -1])
                     (var [rval : i64 0])
                     (var [rop : i32 (field rp op)])
                     (var [ok : bool #f])
                     (let-view ([(ax an) (optional-box-view (field rp a))]
                                [(bx bn) (optional-box-view (field rp b))])
                       (when (and (> an 0) (> bn 0))
                         (let-view ([ea (slice-at ax 0)] [eb (slice-at bx 0)])
                           (let ([ci-a (ex-inner-col-idx ea tm lbl)])
                             (if (and (>= ci-a 0) (not (sql-column? eb)) (perform ExConstIntBound eb is-inner rval))
                                 (begin (set! rci ci-a) (set! ok #t))
                                 (let ([ci-b (ex-inner-col-idx eb tm lbl)])
                                   (when (and (>= ci-b 0) (not (sql-column? ea)) (perform ExConstIntBound ea is-inner rval))
                                     (set! rci ci-b)
                                     (set! rop (ex-flip-cmp-op rop))
                                     (set! ok #t))))))))
                     (when (and ok (>= rci 0) (< rci 64))
                       (let ([aff : u8
                              (with-view ([tcols tm -> cols])
                                (let-view ([(tcs tcn) (vec-slice tcols)])
                                  (let ([u (zext u64 rci)])
                                    (if (< u tcn)
                                        (let-view ([cm (slice-at tcs u)]) (field cm affinity))
                                        AFF_NONE))))])
                         (when (ex-aff-is-num? aff)
                           (set! matched #t)
                           (mut-set! out-col rci)
                           (mut-set! out-op rop)
                           (mut-set! out-val rval))))))))
             0))]))
  matched)

;; ============================================================================
;; 1. Cached Single-Table & CTE EXISTS Fast Path (`sql-exec-exists-fast!`)
;; ============================================================================

;; Plan an EXISTS over a CTE (`is-cte = #t`). Returns 0 on planned, -1 ineligible, 1 on error.
(define-fn (ex-plan-cte! [c : (Ref SqlCore)] [fi : (Ref SqlFrom)]
                         [cr-cols : (Ref (Slice SqlResultColumn cr-nc))] [cr-nc : u64]
                         [has-outer : bool] [allow-hoist : bool]
                         [plan : (Mut SqlExistsPlan)]) -> i32
  #:effects (ExOuterHasCol ExPreHoist PlanHoisted ExAllocScopeId)
  (when (or (not (cstring-null? (field fi indexed-by)))
            (field fi not-indexed)
            (= cr-nc 0) (> cr-nc 64))
    (return -1))
  (let* ([lbl-b (ex-cstr-or-fallback (field fi alias) (field fi table-name))]
         [lbl-cs (ex-bytes-to-cstr lbl-b)])
    (let-view ([(ls ln) (bytes-slice lbl-b)])
      (unless (sql-exists-plan-set-cte-cols! plan cr-cols cr-nc ls ln)
        (return -1)))
    ;; Validate projection items against CTE columns + outer scope
    (use-view [(items ni) (boxed-slice-view (field c items))])
    (for-index ([i ni])
      (let-view ([it (slice-at items i)])
        (if (field it is-star)
            (when (and (not (cstring-null? (field it star-tbl)))
                       (not (sql-name=? (field it star-tbl) lbl-cs)))
              (return -1))
            (let-view ([(xs n) (optional-box-view (field it expr))])
              (when (= n 0) (return -1))
              (let-view ([ie (slice-at xs 0)])
                (let ([k (field ie kind)])
                  (cond
                    [(or (= k EXPR_LIT) (= k EXPR_PARAM)) (void)]
                    [(= k EXPR_COL)
                     (unless (with-view ([pc plan -> cols])
                               (with-view ([pv pc -> values])
                                 (let-view ([(pcs pcn) (boxed-slice-view pv)])
                                   (ex-cte-expr-ok? ie pcs pcn lbl-cs has-outer))))
                       (return -1))]
                    [else (return -1)])))))))
    ;; Pre-hoist WHERE & check no unhoisted subqueries / bad column names
    (var [n-conj : u64 0])
    (let-view ([(wx wn) (optional-box-view (field c where-expr))])
      (when (> wn 0)
        (let-view ([we (slice-at wx 0)])
          (when allow-hoist
            (let ([prc (with-view ([pc plan -> cols])
                         (perform ExPreHoist we pc #f))])
              (when (!= prc EX_SQLITE_OK) (return 1))))
          (when (sql-unhoisted? we) (return -1))
          (unless (with-view ([pc plan -> cols])
                    (with-view ([pv pc -> values])
                      (let-view ([(pcs pcn) (boxed-slice-view pv)])
                        (ex-cte-expr-ok? we pcs pcn lbl-cs has-outer))))
            (return -1))))
      (let ([wrc (handle (sql-walk-terms! (field c where-expr) TOK_AND 32 n-conj)
                   [(ScanTerm _i _s) 1])])
        (when (= wrc 0) (return -1))))
    (set-field! plan is-cte #t)
    (set-field! plan cte-ncols (trunc i32 cr-nc))
    (let ([mask : u32 (ex-low-mask32 n-conj)])
      (set-field! plan res-mask mask)
      (set-field! plan n-res (trunc i32 n-conj))
      (set-field! plan all-conj-covered (= n-conj 0)))
    (set-field! plan scope-id (perform ExAllocScopeId))
    (set-field! plan can-single-table #t)
    0))

;; Plan an EXISTS over a base table (`tm`, `tid`). Returns 0 on planned, -1 ineligible, 1 on error.
(define-fn (ex-plan-table! [c : (Ref SqlCore)] [fi : (Ref SqlFrom)]
                           [tm : (Ref SqlTable)] [tid : u32]
                           [all-idxs : (Ref SqlIndexes)] [colls : (Ref SqlCollations)]
                           [ocols : (Ref (Slice SqlResultColumn onc))] [onc : u64]
                           [has-outer : bool] [allow-hoist : bool]
                           [plan : (Mut SqlExistsPlan)]) -> i32
  #:effects (ScopeColBind PlanHoisted PlanOuter ExOuterHasCol ExPreHoist
             ExIndexFanout ExConstIntBound ExAllocScopeId)
  (let ([nc (field (field tm layout) ncols)])
    (when (or (<= nc 0) (> nc 64)) (return -1))
    (when (not (cstring-null? (field fi indexed-by)))
      (let-view ([(ib ibn) (cstring-view (field fi indexed-by))])
        (unless (sql-index-on-table? all-idxs tm ib ibn) (return -1))))
    (let* ([lbl-b (ex-table-label tm (field fi alias))]
           [lbl-cs (ex-bytes-to-cstr lbl-b)])
      ;; Validate projection items
      (use-view [(items ni) (boxed-slice-view (field c items))])
      (for-index ([i ni])
        (let-view ([it (slice-at items i)])
          (if (field it is-star)
              (when (and (not (cstring-null? (field it star-tbl)))
                         (not (sql-name=? (field it star-tbl) lbl-cs)))
                (return -1))
              (let-view ([(xs n) (optional-box-view (field it expr))])
                (when (= n 0) (return -1))
                (let-view ([ie (slice-at xs 0)])
                  (let ([k (field ie kind)])
                    (cond
                      [(or (= k EXPR_LIT) (= k EXPR_PARAM)) (void)]
                      [(= k EXPR_COL)
                       (let ([in-tm (and (or (cstring-null? (field ie tbl))
                                             (sql-name=? (field ie tbl) lbl-cs))
                                         (or (>= (ex-inner-col-idx ie tm lbl-cs) 0)
                                             (and (= (field (field tm layout) without-rowid) 0)
                                                  (sql-rowid-name? ie))))])
                         (when (and (not in-tm)
                                    (or (not has-outer)
                                        (not (perform ExOuterHasCol (field ie tbl) (field ie col)))))
                           (return -1)))]
                      [else (return -1)])))))))
      ;; Build table columns on `plan`
      (let-view ([(ls ln) (bytes-slice lbl-b)])
        (ignore (sql-exists-plan-set-table-cols! plan tm ls ln colls)))
      ;; Pre-hoist WHERE & count conjuncts (<= 32)
      (var [n-conj : u64 0])
      (let-view ([(wx wn) (optional-box-view (field c where-expr))])
        (when (> wn 0)
          (let-view ([we (slice-at wx 0)])
            (when allow-hoist
              (let ([prc (with-view ([pc plan -> cols])
                           (perform ExPreHoist we pc (= (field (field tm layout) without-rowid) 0)))])
                (when (!= prc EX_SQLITE_OK) (return 1))))
            (when (sql-unhoisted? we) (return -1))))
        (let ([wrc (handle (sql-walk-terms! (field c where-expr) TOK_AND 32 n-conj)
                     [(ScanTerm _i _s) 1])])
          (when (= wrc 0) (return -1))))
      (set-field! plan tid tid)
      (set-field! plan scope-id (perform ExAllocScopeId))
      (set-field! plan can-single-table #t)
      (let ([all-mask : u32 (ex-low-mask32 n-conj)])
        ;; 1) Check for IPK point equality `pk = rhs`
        (var [pk-ci : i32 -1])
        (var [pk-rhs-is-a : bool #f])
        (var [pk-rhs-aff : u8 AFF_BLOB])
        (var [seen1 : u64 0])
        (ignore
          (handle
            (sql-walk-terms! (field c where-expr) TOK_AND 32 seen1)
            [(ScanTerm idx slot)
             (let-view ([(xs n) (optional-box-view slot)])
               (when (> n 0)
                 (let-view ([p (slice-at xs 0)])
                   (when (and (= (field p kind) EXPR_BIN) (= (field p op) TOK_EQ))
                     (let-view ([(ax an) (optional-box-view (field p a))]
                                [(bx bn) (optional-box-view (field p b))])
                       (when (and (> an 0) (> bn 0))
                         (let-view ([ea (slice-at ax 0)] [eb (slice-at bx 0)])
                           (cond
                             [(and (sql-primary-column? tm lbl-cs ea)
                                   (sql-scan-constant? tm lbl-cs eb))
                              (set! pk-ci idx)
                              (set! pk-rhs-is-a #f)
                              (set! pk-rhs-aff (sql-expr-affinity eb has-outer))]
                             [(and (sql-primary-column? tm lbl-cs eb)
                                   (sql-scan-constant? tm lbl-cs ea))
                              (set! pk-ci idx)
                              (set! pk-rhs-is-a #t)
                              (set! pk-rhs-aff (sql-expr-affinity ea has-outer))]))))))))
             (if (>= pk-ci 0) 0 1)]))
        (when (>= pk-ci 0)
          (let ([rmask (bitand all-mask (bitnot (ex-bit32 pk-ci)))]
                [nres (if (> n-conj 0) (- (trunc i32 n-conj) 1) 0)])
            (set-field! plan usable #t)
            (set-field! plan is-pk-point #t)
            (set-field! plan pk-conj-idx pk-ci)
            (set-field! plan pk-rhs-is-a pk-rhs-is-a)
            (set-field! plan pk-rhs-aff pk-rhs-aff)
            (set-field! plan res-mask rmask)
            (set-field! plan n-res nres)
            (set-field! plan all-conj-covered (= nres 0))
            (set-field! plan where-mask (ex-compute-res-mask! (field c where-expr) rmask tm lbl-cs))
            (return 0)))
        ;; 2) Pick best secondary index equality plan via live fanout
        (when (and (not (field fi not-indexed)) (> n-conj 0))
          (var [best-slot : i32 -1])
          (var [best-eq : i32 0])
          (var [best-cov : bool #f])
          (var [best-fan : f64 1e18])
          (var [best-unique : bool #f])
          (var [best-ncols : i32 0])
          (var [best-col-idxs : (Array i32 16) (array-repeat (trunc i32 0) 16)])
          (var [best-conj-idx : (Array i32 16) (array-repeat (trunc i32 -1) 16)])
          (var [best-rhs-is-a : (Array bool 16) (array-repeat #f 16)])
          (var [best-rhs-aff  : (Array u8 16) (array-repeat (trunc u8 0) 16)])
          (var [best-outer-col : (Array i32 16) (array-repeat (trunc i32 -1) 16)])
          (with-view ([ies all-idxs -> entries])
            (let-view ([(ixs nix) (vec-slice ies)])
              (for-index ([ii nix])
                (let-view ([sh (slice-at ixs ii)] [im (shared-deref sh)])
                  (let ([im-ncols (field im ncols)])
                    (when (and (= (field im index-kind) IDX_KIND_BTREE) (not (field im is-partial))
                               (>= (field im engine-idx-id) 0)
                               (> im-ncols 0) (<= im-ncols 16)
                               (with-view ([itn im -> tbl-name] [tn tm -> name])
                                 (ex-bytes-ci-eq-bytes? itn tn))
                               (or (cstring-null? (field fi indexed-by))
                                   (with-view ([inm im -> name])
                                     (ex-bytes-ci-eq-cstr? inm (field fi indexed-by)))))
                      (var [eq-n : i32 0])
                      (var [u-conj : (Array i32 16) (array-repeat (trunc i32 -1) 16)])
                      (var [u-isa  : (Array bool 16) (array-repeat #f 16)])
                      (var [u-aff  : (Array u8 16) (array-repeat (trunc u8 0) 16)])
                      (var [u-ocol : (Array i32 16) (array-repeat (trunc i32 -1) 16)])
                      (let ([kn (min (zext u64 im-ncols) 16)])
                        (loop ([k : u64 0]) #:invariant (<= k kn)
                          (when (< k kn)
                            (let ([tci (array-ref (field im col-idxs) k)]
                                  [icoll (array-ref (field im colls) k)])
                              (when (>= tci 0)
                                (var [fp : i32 -1])
                                (var [fisa : bool #f])
                                (var [faff : u8 AFF_BLOB])
                                (var [focol : i32 -1])
                                (var [s2 : u64 0])
                                (ignore
                                  (handle
                                    (sql-walk-terms! (field c where-expr) TOK_AND 32 s2)
                                    [(ScanTerm pi slot)
                                     (let-view ([(xs n) (optional-box-view slot)])
                                       (when (> n 0)
                                         (let-view ([p (slice-at xs 0)])
                                           (when (and (= (field p kind) EXPR_BIN) (= (field p op) TOK_EQ))
                                             (let-view ([(ax an) (optional-box-view (field p a))]
                                                        [(bx bn) (optional-box-view (field p b))])
                                               (when (and (> an 0) (> bn 0))
                                                 (let-view ([ea (slice-at ax 0)] [eb (slice-at bx 0)])
                                                   (cond
                                                     [(and (= (ex-inner-col-idx ea tm lbl-cs) tci)
                                                           (sql-scan-constant? tm lbl-cs eb)
                                                           (ex-eq-pred-sound? tm tci icoll eb #t colls has-outer faff))
                                                      (set! fp pi)
                                                      (set! fisa #f)
                                                      (set! focol (ex-find-outer-col eb ocols onc))]
                                                     [(and (= (ex-inner-col-idx eb tm lbl-cs) tci)
                                                           (sql-scan-constant? tm lbl-cs ea)
                                                           (ex-eq-pred-sound? tm tci icoll ea #f colls has-outer faff))
                                                      (set! fp pi)
                                                      (set! fisa #t)
                                                      (set! focol (ex-find-outer-col ea ocols onc))]))))))))
                                     (if (>= fp 0) 0 1)]))
                                (when (>= fp 0)
                                  (array-set! u-conj k fp)
                                  (array-set! u-isa k fisa)
                                  (array-set! u-aff k faff)
                                  (array-set! u-ocol k focol)
                                  (set! eq-n (+ eq-n 1))
                                  (recur (+! k 1))))))))
                      (when (> eq-n 0)
                        (let* ([cov (= (zext u64 eq-n) n-conj)]
                               [raw-fan (if (and (field im is-unique) (= eq-n im-ncols))
                                            1.0
                                            (perform ExIndexFanout (trunc i32 ii)))]
                               [fan (if (and (> eq-n 1) (f> raw-fan 1.0))
                                        (f/ raw-fan (i64->f64 (sext i64 eq-n)))
                                        raw-fan)]
                               [better
                                (cond
                                  [(< best-slot 0) #t]
                                  [(!= cov best-cov) cov]
                                  [(not (f= fan best-fan)) (f< fan best-fan)]
                                  [(!= eq-n best-eq) (> eq-n best-eq)]
                                  [(!= (field im is-unique) best-unique) (field im is-unique)]
                                  [(!= im-ncols best-ncols) (< im-ncols best-ncols)]
                                  [else #f])])
                          (when better
                            (set! best-slot (trunc i32 ii))
                            (set! best-eq eq-n)
                            (set! best-cov cov)
                            (set! best-fan fan)
                            (set! best-unique (field im is-unique))
                            (set! best-ncols im-ncols)
                            (for-index ([k (min (zext u64 eq-n) 16)])
                              (array-set! best-col-idxs k (array-ref (field im col-idxs) k))
                              (array-set! best-conj-idx k (array-ref u-conj k))
                              (array-set! best-rhs-is-a k (array-ref u-isa k))
                              (array-set! best-rhs-aff k (array-ref u-aff k))
                              (array-set! best-outer-col k (array-ref u-ocol k))))))))))))
          (when (>= best-slot 0)
            (var [used-mask : u32 0])
            (set-field! plan usable #t)
            (set-field! plan index-slot best-slot)
            (set-field! plan eq-count best-eq)
            (for-index ([k (min (zext u64 best-eq) 16)])
              (let ([ci-idx (array-ref best-conj-idx k)])
                (array-set! (field plan eq-col-idxs) k (array-ref best-col-idxs k))
                (array-set! (field plan eq-conj-idx) k ci-idx)
                (array-set! (field plan eq-rhs-is-a) k (array-ref best-rhs-is-a k))
                (array-set! (field plan eq-rhs-aff) k (array-ref best-rhs-aff k))
                (array-set! (field plan eq-outer-col) k (array-ref best-outer-col k))
                (when (and (>= ci-idx 0) (< ci-idx 32))
                  (set! used-mask (bitor used-mask (ex-bit32 ci-idx))))))
            (let ([rmask (bitand all-mask (bitnot used-mask))])
              (var [nres : i32 0])
              (for-index ([b 32])
                (when (!= (bitand rmask (ex-bit32 (trunc i32 b))) 0)
                  (set! nres (+ nres 1))))
              (set-field! plan res-mask rmask)
              (set-field! plan n-res nres)
              (set-field! plan all-conj-covered (= nres 0))
              (set-field! plan where-mask (ex-compute-res-mask! (field c where-expr) rmask tm lbl-cs))
              (when (= nres 1)
                (var [fc : i32 -1])
                (var [fo : i32 TOK_EQ])
                (var [fv : i64 0])
                (when (ex-compile-fast-int! (field c where-expr) rmask tm lbl-cs #t fc fo fv)
                  (set-field! plan has-fast-int-pred #t)
                  (set-field! plan fast-pred-col fc)
                  (set-field! plan fast-pred-op fo)
                  (set-field! plan fast-pred-val fv)))))))
      0)))

;; Execute cached or fresh single-table / CTE EXISTS fast path.
;; Returns 1 if handled (`out-found` set or error reported), 0 to try hoist / fallback, -1 ineligible.
(define-fn (sql-exec-exists-fast! #:forall (P)
                                  [cache : (Mut (SqlExecCache P))]
                                  [expr-key : u64] [outer-sig : u64] [outer-scope-id : u64]
                                  [exists-expr : (Ref SqlExpr)]
                                  [is-cte : bool]
                                  [cr-cols : (Ref (Slice SqlResultColumn cr-nc))] [cr-nc : u64]
                                  [cr-rows : (Ref SqlResultRows)]
                                  [has-tm : bool] [tm : (Ref SqlTable)] [tid : u32]
                                  [all-idxs : (Ref SqlIndexes)] [colls : (Ref SqlCollations)]
                                  [enums : (Ref SqlEnums)]
                                  [ocols : (Ref (Slice SqlResultColumn onc))] [onc : u64]
                                  [orow : (Ref (Slice SqlResultCell orl))] [orl : u64]
                                  [has-outer : bool] [allow-hoist : bool]
                                  [out-found : (Mut i32)]) -> i32
  #:effects (ScopeColBind PlanHoisted PlanOuter
             ExAllocScopeId ExSelectCorrelated ExOuterHasCol ExPreHoist
             ExIndexFanout ExConstIntBound ExEvalOuterExpr ExEvalRowWhere
             ExAnalyzePkIdx ExSetError
             ExGetRow ExIdxFirst ExIdxKeysBatch ExIdxScanRowsOffset ExTableScanOffset)
  (when (!= (field exists-expr kind) EXPR_EXISTS) (return 0))
  (use-view [(sx sn) (optional-box-view (field exists-expr subq))])
  (when (= sn 0) (return 0))
  (let-view ([subq (slice-at sx 0)])
    ;; 1. Cache lookup or build
    (let ([cidx (sql-exists-plan-find-idx cache expr-key outer-sig)])
      (var [plan-sh : (Shared SqlExistsPlan)
             (if (>= cidx 0)
                 (sql-exists-plan-at cache (zext u64 cidx))
                 (share (empty-exists-plan expr-key outer-sig)))])
      (when (< cidx 0)
        (when (and allow-hoist (not (perform ExSelectCorrelated subq)))
          (return 0))
        (var [np : SqlExistsPlan (empty-exists-plan expr-key outer-sig)])
        (var [plan-rc : i32 -1])
        ;; Check outer SELECT shape
        (let ([ok-sel
               (and (= (with-view ([ct subq -> ctes]) (boxed-slice-len ct)) 0)
                    (= (with-view ([cs subq -> cores]) (boxed-slice-len cs)) 1)
                    (box-empty? (field subq offset-expr))
                    (let-view ([(lx ln) (optional-box-view (field subq limit-expr))])
                      (or (= ln 0)
                          (let-view ([le (slice-at lx 0)])
                            (and (= (field le kind) EXPR_LIT)
                                 (= (field (field le lit) tag) SQLITE_INTEGER)
                                 (> (field (field le lit) i) 0))))))])
          (when ok-sel
            (with-view ([cs subq -> cores])
              (let-view ([(cx cn) (boxed-slice-view cs)])
                (when (> cn 0)
                  (let-view ([c (slice-at cx 0)])
                    (when (and (not (field c is-values))
                               (= (with-view ([fs c -> from]) (boxed-slice-len fs)) 1)
                               (= (with-view ([gs c -> group-by]) (boxed-slice-len gs)) 0)
                               (box-empty? (field c having-expr)))
                      (with-view ([fs c -> from])
                        (let-view ([(fxs fn) (boxed-slice-view fs)])
                          (when (> fn 0)
                            (let-view ([fi (slice-at fxs 0)])
                              (when (and (box-empty? (field fi subq))
                                         (not (cstring-null? (field fi table-name)))
                                         (cstring-null? (field fi schema-name))
                                         (not (ex-cstr-ci-eq-lit? (field fi table-name) (bytes-lit "sqlite_master")))
                                         (not (ex-cstr-ci-eq-lit? (field fi table-name) (bytes-lit "sqlite_schema"))))
                                (cond
                                  [is-cte
                                   (set! plan-rc (ex-plan-cte! c fi cr-cols cr-nc has-outer allow-hoist np))]
                                  [has-tm
                                   (set! plan-rc (ex-plan-table! c fi tm tid all-idxs colls ocols onc
                                                                 has-outer allow-hoist np))])))))))))))))
        (let ([sh (share np)])
          (sql-exists-plan-put! cache (shared-clone sh))
          (set! plan-sh sh))
        (when (!= plan-rc 0) (return plan-rc)))
      ;; 2. Execute cached plan (cache borrow is completely released!)
      (let-view ([plan (shared-deref plan-sh)])
        (when (not (field plan can-single-table)) (return -1))
        (with-view ([cs subq -> cores])
          (let-view ([(cx cn) (boxed-slice-view cs)])
            (when (= cn 0) (return -1))
            (let-view ([c (slice-at cx 0)])
            (let ([eff-sid (bitxor (field plan scope-id)
                                   (if has-outer (* outer-scope-id #x9E3779B97F4A7C15) 0))])
              ;; 2A. CTE execution
              (when (field plan is-cte)
                (when (or (not is-cte) (!= (trunc i32 cr-nc) (field plan cte-ncols)))
                  (return -1))
                (var [found : i32 0])
                (with-view ([rvec cr-rows -> rows])
                  (let-view ([(rs nr) (vec-slice rvec)])
                    (loop ([r : u64 0]) #:invariant (<= r nr)
                      (when (and (< r nr) (= found 0))
                        (let-view ([row (slice-at rs r)])
                          (let-view ([(vals nw) (boxed-slice-view (field row values))])
                            (let ([ev (with-view ([pcols plan -> cols])
                                        (ex-eval-res-preds! (field c where-expr) (field plan res-mask)
                                                            (field row rowid) (field row has-rowid)
                                                            vals nw pcols eff-sid #t))])
                              (when (< ev 0) (return 1))
                              (when (= ev 1) (set! found 1)))))
                        (recur (+! r 1))))))
                (mut-set! out-found found)
                (return 1))
              (when (not has-tm) (return -1))
              (let ([has-rowid (= (field (field tm layout) without-rowid) 0)])
              ;; 2B. PK-point fast path
              (when (and (field plan usable) (field plan is-pk-point))
                (var [rv : SqlResultCell (sql-null-cell)])
                (unless (ex-eval-conj-side-outer! (field c where-expr) (field plan pk-conj-idx)
                                                  (field plan pk-rhs-is-a) rv)
                  (return 1))
                (var [pk-key : i64 0])
                (unless (ex-cell-to-exact-pk rv (field plan pk-rhs-aff) pk-key)
                  (mut-set! out-found 0)
                  (return 1))
                (var [rbuf : Bytes (bytes-empty)])
                (let ([rc (perform ExGetRow tid pk-key rbuf)])
                  (when (< rc 0)
                    (ex-err-lit! EX_SQLITE_ERROR (bytes-lit "table lookup error"))
                    (return 1))
                  (when (= rc 0)
                    (mut-set! out-found 0)
                    (return 1))
                  (when (= (field plan n-res) 0)
                    (mut-set! out-found 1)
                    (return 1))
                  (var [row : (Vec SqlResultCell) (vec-with-cap #:types (SqlResultCell) 64)])
                  (let ([dok (let-view ([(rs rl) (bytes-slice rbuf)])
                               (ex-decode-row! tm pk-key rs rl (field plan where-mask) row))])
                    (when (not dok)
                      (ex-err-lit! EX_SQLITE_CORRUPT (bytes-lit "corrupt record"))
                      (return 1))
                    (let ([ev (let-view ([(cs cn) (vec-slice row)])
                                (with-view ([pcols plan -> cols])
                                  (ex-eval-res-preds! (field c where-expr) (field plan res-mask)
                                                      pk-key has-rowid cs cn pcols eff-sid #t)))])
                      (when (< ev 0) (return 1))
                      (mut-set! out-found (if (= ev 1) 1 0))
                      (return 1)))))
              ;; 2C. Secondary index equality probe
              (when (field plan usable)
                (let ([islot (field plan index-slot)])
                  (when (< islot 0) (return -1))
                  (var [iid : u32 0])
                  (var [im-ncols : i32 0])
                  (var [im-colls : (Array u8 16) (array-repeat (trunc u8 0) 16)])
                  (var [im-desc  : (Array bool 16) (array-repeat #f 16)])
                  (let ([found-im : bool
                         (sql-index-at all-idxs islot
                           (lambda (im)
                             (if (>= (field im engine-idx-id) 0)
                                 (begin
                                   (set! iid (zext u32 (field im engine-idx-id)))
                                   (set! im-ncols (field im ncols))
                                   (for-index ([k 16])
                                     (array-set! im-colls k (array-ref (field im colls) k))
                                     (array-set! im-desc k (array-ref (field im desc) k)))
                                   #t)
                                 #f))
                           #f)])
                    (when (not found-im) (return -1))
                    (var [lo-k : SqlIndexKey (ex-idx-key-new)])
                    (var [hi-k : SqlIndexKey (ex-idx-key-new)])
                    (let ([eqn (min (zext u64 (field plan eq-count)) 16)])
                      (for-index ([k eqn])
                        (let ([ocol (array-ref (field plan eq-outer-col) k)]
                              [ci   (array-ref (field plan eq-col-idxs) k)]
                              [baff (array-ref (field plan eq-rhs-aff) k)]
                              [icoll (array-ref im-colls k)]
                              [idesc (array-ref im-desc k)])
                          (var [rv : SqlResultCell (sql-null-cell)])
                          (if (and (>= ocol 0) (< (zext u64 ocol) orl))
                              (let-view ([oc (slice-at orow (zext u64 ocol))])
                                (set! rv (sql-cell-clone oc)))
                              (unless (ex-eval-conj-side-outer! (field c where-expr)
                                                                (array-ref (field plan eq-conj-idx) k)
                                                                (array-ref (field plan eq-rhs-is-a) k)
                                                                rv)
                                (return 1)))
                          (when (= (field rv tag) SQLITE_NULL)
                            (mut-set! out-found 0)
                            (return 1))
                          (when (< ci 0) (return -1))
                          (var [col-aff : u8 AFF_NONE])
                          (var [rt : u8 RICH_NONE])
                          (var [ert : u8 RICH_NONE])
                          (var [etid : u32 0])
                          (var [cname : Bytes (bytes-empty)])
                          (var [ename : Bytes (bytes-empty)])
                          (with-view ([tcols tm -> cols])
                            (let-view ([(tcs tcn) (vec-slice tcols)])
                              (let ([u (zext u64 ci)])
                                (when (< u tcn)
                                  (let-view ([cm (slice-at tcs u)])
                                    (set! col-aff (sql-cmp-column-affinity (field cm affinity)))
                                    (set! rt (field cm rich-type))
                                    (set! ert (field cm elem-rich-type))
                                    (set! etid (field cm enum-type-id))
                                    (when (!= rt RICH_NONE)
                                      (set! cname (with-view ([cn cm -> name]) (bytes-clone cn)))
                                      (set! ename (with-view ([en cm -> enum-type-name]) (bytes-clone en)))))))))
                          (if (!= rt RICH_NONE)
                              (begin
                                (var [rco : SqlResultCell (sql-null-cell)])
                                (var [ebuf : (Array u8 128) (array-repeat (trunc u8 0) 128)])
                                (let ([clen (ex-cstr-len cname)] [elen (ex-cstr-len ename)])
                                  (let ([crc (let-view ([(cs cn) (bytes-slice cname)] [(es en) (bytes-slice ename)])
                                               (let ([ct (min clen cn)] [et (min elen en)])
                                                 (let-view ([csub (sub-slice cs 0 ct)] [esub (sub-slice es 0 et)])
                                                   (let-view #:mut ([eb (array-slice ebuf)])
                                                     (handle
                                                       (rich-coerce-col-val! rt ert etid csub ct esub et rv rco eb 128)
                                                       [(RichEnumLookup t l ln) (sql-enums-rich-lookup enums t l ln)]
                                                       [(RichEnumFindByName nm nl) (sql-enums-rich-find-by-name enums nm nl)]
                                                       [(RichEnumGetInfo t ix ob) (sql-enums-rich-get-info enums t ix ob)])))))])
                                    (when (!= crc EX_SQLITE_OK) (return 0))
                                    (ex-idx-key-encode-cell! lo-k rco icoll idesc))))
                              (cond
                                [(and (ex-aff-is-num? col-aff) (not (ex-aff-is-num? baff))
                                      (bv-tag-needs-conv? (field rv tag) col-aff))
                                 (let ([conv (ex-apply-affinity-cell rv col-aff)])
                                   (ex-idx-key-encode-cell! lo-k conv icoll idesc))]
                                [(and (= col-aff AFF_TEXT) (= baff AFF_NONE)
                                      (bv-tag-needs-conv? (field rv tag) AFF_TEXT))
                                 (let ([conv (ex-apply-affinity-cell rv AFF_TEXT)])
                                   (ex-idx-key-encode-cell! lo-k conv icoll idesc))]
                                [else
                                 (ex-idx-key-encode-cell! lo-k rv icoll idesc)])))))
                    (ignore (index-key-append-prefix! hi-k lo-k (field lo-k len)))
                    (ignore (index-key-ff9! hi-k))
                    (let ([hi-b (index-key-bytes hi-k)])
                      (when (field plan all-conj-covered)
                        (let ([lo-b (index-key-bytes lo-k)])
                          (var [dummy-rid : i64 0])
                          (let ([rc (perform ExIdxFirst iid lo-b hi-b dummy-rid)])
                            (when (< rc 0)
                              (ex-err-lit! EX_SQLITE_ERROR (bytes-lit "index lookup error"))
                              (return 1))
                            (mut-set! out-found (if (= rc 1) 1 0))
                            (return 1))))
                      (var [found : bool #f])
                      (var [err : i32 EX_SQLITE_OK])
                      (var [exhausted : bool #f])
                      (var [rbuf : Bytes (bytes-empty)])
                      (var [row : (Vec SqlResultCell) (vec-with-cap #:types (SqlResultCell) 64)])
                      ;; Fast up-to-4 single-descent probes when full key matched
                      (when (and (= (field plan eq-count) im-ncols) has-rowid)
                        (let ([prefix-len (field lo-k len)])
                          (loop ([probe : i32 0])
                            (when (and (< probe 4) (not found) (= err EX_SQLITE_OK) (not exhausted))
                              (let ([lo-b (index-key-bytes lo-k)])
                                (var [rid : i64 0])
                                (let ([frc (perform ExIdxFirst iid lo-b hi-b rid)])
                                  (cond
                                    [(< frc 0)
                                     (ex-err-lit! EX_SQLITE_ERROR (bytes-lit "index lookup error"))
                                     (set! err EX_SQLITE_ERROR)]
                                    [(= frc 0)
                                     (set! exhausted #t)]
                                    [else
                                     (let ([grc (perform ExGetRow tid rid rbuf)])
                                       (cond
                                         [(< grc 0)
                                          (ex-err-lit! EX_SQLITE_ERROR (bytes-lit "table lookup error"))
                                          (set! err EX_SQLITE_ERROR)]
                                         [(= grc 1)
                                          (let ([dok (let-view ([(rs rl) (bytes-slice rbuf)])
                                                       (ex-decode-row! tm rid rs rl (field plan where-mask) row))])
                                            (if (not dok)
                                                (begin
                                                  (ex-err-lit! EX_SQLITE_CORRUPT (bytes-lit "corrupt record"))
                                                  (set! err EX_SQLITE_CORRUPT))
                                                (begin
                                                  (var [handled : bool #f])
                                                  (when (field plan has-fast-int-pred)
                                                    (let ([fc (field plan fast-pred-col)])
                                                      (when (and (>= fc 0) (< (zext u64 fc) (vec-len row)))
                                                        (let-view ([(cs cn) (vec-slice row)])
                                                          (when (< (zext u64 fc) cn)
                                                            (let-view ([fv (slice-at cs (zext u64 fc))])
                                                              (when (= (field fv tag) SQLITE_INTEGER)
                                                                (set! handled #t)
                                                                (when (ex-cmp-op (field plan fast-pred-op)
                                                                                 (field fv i) (field plan fast-pred-val))
                                                                  (set! found #t)))))))))
                                                  (when (not handled)
                                                    (let ([ev (let-view ([(cs cn) (vec-slice row)])
                                                                (with-view ([pcols plan -> cols])
                                                                  (ex-eval-res-preds! (field c where-expr) (field plan res-mask)
                                                                                      rid has-rowid cs cn pcols eff-sid #t)))])
                                                      (cond
                                                        [(< ev 0) (set! err EX_SQLITE_ERROR)]
                                                        [(= ev 1) (set! found #t)]))))))]))
                                     (when (and (not found) (= err EX_SQLITE_OK))
                                       (if (= rid EX_INT64_MAX)
                                           (set! exhausted #t)
                                           (begin
                                             (index-key-truncate! lo-k prefix-len)
                                             (ignore (index-key-rowid! lo-k (+ rid 1))))))]))
                                (recur (+ probe 1)))))))
                      ;; Batched scan + residual check
                      (when (and (not exhausted) (not found) (= err EX_SQLITE_OK))
                        (let ([lo-b (index-key-bytes lo-k)])
                          (var [off : u64 0])
                          (var [lim : u64 16])
                          (if (not has-rowid)
                              (begin
                                (var [rids : (Vec i64) (vec-with-cap #:types (i64) 32)])
                                (var [vals : (Vec Bytes) (vec-with-cap #:types (Bytes) 32)])
                                (loop ()
                                  (when (and (not found) (= err EX_SQLITE_OK))
                                    (vec-clear! rids)
                                    (vec-clear! vals)
                                    (let ([emitted (perform ExIdxScanRowsOffset iid tid lo-b hi-b off lim rids vals)])
                                      (when (< emitted 0)
                                        (ex-err-lit! EX_SQLITE_ERROR (bytes-lit "index scan error"))
                                        (set! err EX_SQLITE_ERROR))
                                      (when (= err EX_SQLITE_OK)
                                        (let ([nr (min (vec-len rids) (vec-len vals))])
                                          (loop ([ri : u64 0]) #:invariant (<= ri nr)
                                            (when (and (< ri nr) (not found) (= err EX_SQLITE_OK))
                                              (if (= (field plan n-res) 0)
                                                  (set! found #t)
                                                  (let ([dok (let-view ([(vs vn) (vec-slice vals)])
                                                               (if (< ri vn)
                                                                   (let-view ([vb (slice-at vs ri)])
                                                                     (let-view ([(bs bl) (bytes-slice vb)])
                                                                       (ex-decode-row! tm 0 bs bl (field plan where-mask) row)))
                                                                   #f))])
                                                    (if (not dok)
                                                        (begin
                                                          (ex-err-lit! EX_SQLITE_CORRUPT (bytes-lit "corrupt record"))
                                                          (set! err EX_SQLITE_CORRUPT))
                                                        (begin
                                                          (var [handled : bool #f])
                                                          (when (field plan has-fast-int-pred)
                                                            (let ([fc (field plan fast-pred-col)])
                                                              (when (and (>= fc 0) (< (zext u64 fc) (vec-len row)))
                                                                (let-view ([(cs cn) (vec-slice row)])
                                                                  (when (< (zext u64 fc) cn)
                                                                    (let-view ([fv (slice-at cs (zext u64 fc))])
                                                                      (when (= (field fv tag) SQLITE_INTEGER)
                                                                        (set! handled #t)
                                                                        (when (ex-cmp-op (field plan fast-pred-op)
                                                                                         (field fv i) (field plan fast-pred-val))
                                                                          (set! found #t)))))))))
                                                          (when (not handled)
                                                            (let ([ev (let-view ([(cs cn) (vec-slice row)])
                                                                        (with-view ([pcols plan -> cols])
                                                                          (ex-eval-res-preds! (field c where-expr) (field plan res-mask)
                                                                                              0 #f cs cn pcols eff-sid #t)))])
                                                              (cond
                                                                [(< ev 0) (set! err EX_SQLITE_ERROR)]
                                                                [(= ev 1) (set! found #t)])))))))
                                              (recur (+! ri 1)))))
                                        (when (and (not found) (= err EX_SQLITE_OK) (>= (zext u64 emitted) lim))
                                          (set! off (+ off lim))
                                          (when (< lim 32) (set! lim 32))
                                          (recur)))))))
                              (begin
                                (var [rids : (Vec i64) (vec-with-cap #:types (i64) 32)])
                                (loop ()
                                  (when (and (not found) (= err EX_SQLITE_OK))
                                    (vec-clear! rids)
                                    (let ([emitted (perform ExIdxKeysBatch iid lo-b hi-b off lim rids)])
                                      (when (< emitted 0)
                                        (ex-err-lit! EX_SQLITE_ERROR (bytes-lit "index scan error"))
                                        (set! err EX_SQLITE_ERROR))
                                      (when (= err EX_SQLITE_OK)
                                        (let ([nr (vec-len rids)])
                                          (loop ([ri : u64 0]) #:invariant (<= ri nr)
                                            (when (and (< ri nr) (not found) (= err EX_SQLITE_OK))
                                              (let* ([rid (let-view ([(rs rn) (vec-slice rids)])
                                                            (if (< ri rn) (slice-ref rs ri) 0))]
                                                     [grc (perform ExGetRow tid rid rbuf)])
                                                (cond
                                                  [(< grc 0)
                                                   (ex-err-lit! EX_SQLITE_ERROR (bytes-lit "table lookup error"))
                                                   (set! err EX_SQLITE_ERROR)]
                                                  [(= grc 1)
                                                   (if (= (field plan n-res) 0)
                                                       (set! found #t)
                                                       (let ([dok (let-view ([(rs rl) (bytes-slice rbuf)])
                                                                    (ex-decode-row! tm rid rs rl (field plan where-mask) row))])
                                                         (if (not dok)
                                                             (begin
                                                               (ex-err-lit! EX_SQLITE_CORRUPT (bytes-lit "corrupt record"))
                                                               (set! err EX_SQLITE_CORRUPT))
                                                             (let ([ev (let-view ([(cs cn) (vec-slice row)])
                                                                         (with-view ([pcols plan -> cols])
                                                                           (ex-eval-res-preds! (field c where-expr) (field plan res-mask)
                                                                                               rid #t cs cn pcols eff-sid #t)))])
                                                               (cond
                                                                 [(< ev 0) (set! err EX_SQLITE_ERROR)]
                                                                 [(= ev 1) (set! found #t)])))))]))
                                              (recur (+! ri 1)))))
                                        (when (and (not found) (= err EX_SQLITE_OK) (>= (zext u64 emitted) lim))
                                          (set! off (+ off lim))
                                          (when (< lim 32) (set! lim 32))
                                          (recur))))))))))
                      (mut-set! out-found (if found 1 0))
                      (return 1)))))
              ;; 2D. Non-equality single-table EXISTS fallback (range/full scan with batched early-stop)
              (var [n-conj : u64 0])
              (let ([wrc (handle (sql-walk-terms! (field c where-expr) TOK_AND 32 n-conj)
                           [(ScanTerm _i _s) 1])])
                (when (= wrc 0) (return 0)))
              (var [pkr : PkRange (sql-pk-new #f)])
              (var [cov-mask : u32 0])
              (var [use-sec : bool #f])
              (var [all-cov : bool #f])
              (var [idx-empty : bool #f])
              (var [sec-iid : u32 0])
              (var [sec-lo : Bytes (bytes-empty)])
              (var [sec-hi : Bytes (bytes-empty)])
              (let-view ([(wx wn) (optional-box-view (field c where-expr))])
                (if (> wn 0)
                    (let-view ([we (slice-at wx 0)])
                      (let ([arc (perform ExAnalyzePkIdx we -1 #f #t pkr cov-mask use-sec all-cov
                                          idx-empty sec-iid sec-lo sec-hi)])
                        (when (< arc 0) (return 0))
                        (when (> arc 0) (return 1))))
                    (set! pkr (sql-pk-new #t))))
              (when (or (field pkr empty-range) idx-empty)
                (mut-set! out-found 0)
                (return 1))
              (when (and use-sec all-cov)
                (var [dummy-rid : i64 0])
                (let ([rc (perform ExIdxFirst sec-iid sec-lo sec-hi dummy-rid)])
                  (when (< rc 0)
                    (ex-err-lit! EX_SQLITE_ERROR (bytes-lit "index lookup error"))
                    (return 1))
                  (mut-set! out-found (if (= rc 1) 1 0))
                  (return 1)))
              (let* ([all-m : u32 (ex-low-mask32 n-conj)]
                     [rmask : u32 (if use-sec all-m (bitand all-m (bitnot cov-mask)))]
                     [lbl-b (with-view ([fs c -> from])
                              (let-view ([(fxs fn) (boxed-slice-view fs)])
                                (if (> fn 0)
                                    (let-view ([fi (slice-at fxs 0)]) (ex-table-label tm (field fi alias)))
                                    (ex-table-label tm (cstring-null)))))]
                     [lbl-cs (ex-bytes-to-cstr lbl-b)]
                     [wmask (ex-compute-res-mask! (field c where-expr) rmask tm lbl-cs)])
                (var [found : bool #f])
                (var [err : i32 EX_SQLITE_OK])
                (var [row : (Vec SqlResultCell) (vec-with-cap #:types (SqlResultCell) 64)])
                (cond
                  [(field pkr is-point)
                   (var [rbuf : Bytes (bytes-empty)])
                   (let ([rc (perform ExGetRow tid (field pkr point-key) rbuf)])
                     (when (< rc 0)
                       (ex-err-lit! EX_SQLITE_ERROR (bytes-lit "table lookup error"))
                       (return 1))
                     (when (= rc 1)
                       (if (= rmask 0)
                           (set! found #t)
                           (let ([dok (let-view ([(rs rl) (bytes-slice rbuf)])
                                        (ex-decode-row! tm (field pkr point-key) rs rl wmask row))])
                             (if (not dok)
                                 (ex-err-lit! EX_SQLITE_CORRUPT (bytes-lit "corrupt record"))
                                 (let ([ev (let-view ([(cs cn) (vec-slice row)])
                                             (with-view ([pcols plan -> cols])
                                               (ex-eval-res-preds! (field c where-expr) rmask
                                                                   (field pkr point-key) has-rowid cs cn pcols eff-sid #t)))])
                                   (when (= ev 1) (set! found #t))))))))]
                  [use-sec
                   (var [off : u64 0])
                   (var [lim : u64 4])
                   (var [rids : (Vec i64) (vec-with-cap #:types (i64) 64)])
                   (var [vals : (Vec Bytes) (vec-with-cap #:types (Bytes) 64)])
                   (loop ()
                     (when (and (not found) (= err EX_SQLITE_OK))
                       (vec-clear! rids)
                       (vec-clear! vals)
                       (let ([emitted (perform ExIdxScanRowsOffset sec-iid tid sec-lo sec-hi off lim rids vals)])
                         (when (< emitted 0)
                           (ex-err-lit! EX_SQLITE_ERROR (bytes-lit "index scan error"))
                           (set! err EX_SQLITE_ERROR))
                         (when (= err EX_SQLITE_OK)
                           (let ([nr (min (vec-len rids) (vec-len vals))])
                             (loop ([ri : u64 0]) #:invariant (<= ri nr)
                               (when (and (< ri nr) (not found) (= err EX_SQLITE_OK))
                                 (if (= rmask 0)
                                     (set! found #t)
                                     (let ([rid (let-view ([(rs rn) (vec-slice rids)])
                                                  (if (< ri rn) (slice-ref rs ri) 0))]
                                           [dok (let-view ([(vs vn) (vec-slice vals)])
                                                  (if (< ri vn)
                                                      (let-view ([vb (slice-at vs ri)])
                                                        (let-view ([(bs bl) (bytes-slice vb)])
                                                          (ex-decode-row! tm
                                                            (let-view ([(rs rn) (vec-slice rids)])
                                                              (if (< ri rn) (slice-ref rs ri) 0))
                                                            bs bl wmask row)))
                                                      #f))])
                                       (if (not dok)
                                           (begin
                                             (ex-err-lit! EX_SQLITE_CORRUPT (bytes-lit "corrupt record"))
                                             (set! err EX_SQLITE_CORRUPT))
                                           (let ([ev (let-view ([(cs cn) (vec-slice row)])
                                                       (with-view ([pcols plan -> cols])
                                                         (ex-eval-res-preds! (field c where-expr) rmask
                                                                             rid has-rowid cs cn pcols eff-sid #t)))])
                                             (cond
                                               [(< ev 0) (set! err EX_SQLITE_ERROR)]
                                               [(= ev 1) (set! found #t)])))))
                                 (recur (+! ri 1)))))
                           (when (and (not found) (= err EX_SQLITE_OK) (>= (zext u64 emitted) lim))
                             (set! off (+ off lim))
                             (when (< lim 1024) (set! lim (* lim 4)))
                             (recur))))))]
                  [else
                   (var [off : u64 0])
                   (var [lim : u64 8])
                   (var [rids : (Vec i64) (vec-with-cap #:types (i64) 64)])
                   (var [vals : (Vec Bytes) (vec-with-cap #:types (Bytes) 64)])
                   (loop ()
                     (when (and (not found) (= err EX_SQLITE_OK))
                       (vec-clear! rids)
                       (vec-clear! vals)
                       (let ([emitted (perform ExTableScanOffset tid (field pkr lo) (field pkr hi) off lim rids vals)])
                         (when (< emitted 0)
                           (ex-err-lit! EX_SQLITE_ERROR (bytes-lit "table scan error"))
                           (set! err EX_SQLITE_ERROR))
                         (when (= err EX_SQLITE_OK)
                           (let ([nr (min (vec-len rids) (vec-len vals))])
                             (loop ([ri : u64 0]) #:invariant (<= ri nr)
                               (when (and (< ri nr) (not found) (= err EX_SQLITE_OK))
                                 (if (= rmask 0)
                                     (set! found #t)
                                     (let ([rid (let-view ([(rs rn) (vec-slice rids)])
                                                  (if (< ri rn) (slice-ref rs ri) 0))]
                                           [dok (let-view ([(vs vn) (vec-slice vals)])
                                                  (if (< ri vn)
                                                      (let-view ([vb (slice-at vs ri)])
                                                        (let-view ([(bs bl) (bytes-slice vb)])
                                                          (ex-decode-row! tm
                                                            (let-view ([(rs rn) (vec-slice rids)])
                                                              (if (< ri rn) (slice-ref rs ri) 0))
                                                            bs bl wmask row)))
                                                      #f))])
                                       (if (not dok)
                                           (begin
                                             (ex-err-lit! EX_SQLITE_CORRUPT (bytes-lit "corrupt record"))
                                             (set! err EX_SQLITE_CORRUPT))
                                           (let ([ev (let-view ([(cs cn) (vec-slice row)])
                                                       (with-view ([pcols plan -> cols])
                                                         (ex-eval-res-preds! (field c where-expr) rmask
                                                                             rid has-rowid cs cn pcols eff-sid #t)))])
                                             (cond
                                               [(< ev 0) (set! err EX_SQLITE_ERROR)]
                                               [(= ev 1) (set! found #t)])))))
                                 (recur (+! ri 1)))))
                           (when (and (not found) (= err EX_SQLITE_OK) (>= (zext u64 emitted) lim))
                             (set! off (+ off lim))
                             (when (< lim 2048) (set! lim (* lim 4)))
                             (recur))))))])
                (mut-set! out-found (if found 1 0))
                1))))))))))

;; ============================================================================
;; 2. Single-Range Bitmap Semijoin (`sql-try-exec-exists-semijoin!`)
;; ============================================================================

(define-fn (sj-read-be-u64 [s : (Ref (Slice u8 n))] [n : u64] [off : u64]) -> u64 #:inline always
  (if (and (<= off n) (<= 8 (- n off)))
      (bitor (bitor (bitor (shl (zext u64 (slice-ref s off)) 56)
                           (shl (zext u64 (slice-ref s (+ off 1))) 48))
                    (bitor (shl (zext u64 (slice-ref s (+ off 2))) 40)
                           (shl (zext u64 (slice-ref s (+ off 3))) 32)))
             (bitor (bitor (shl (zext u64 (slice-ref s (+ off 4))) 24)
                           (shl (zext u64 (slice-ref s (+ off 5))) 16))
                    (bitor (shl (zext u64 (slice-ref s (+ off 6))) 8)
                           (zext u64 (slice-ref s (+ off 7))))))
      0))

(define-fn (sj-idx-decode-exact-i64 [k : (Ref (Slice u8 n))] [n : u64] [out : (Mut i64)]) -> bool
  (when (or (!= n 18) (!= (slice-ref k 0) #x10) (!= (slice-ref k 9) #x80))
    (return #f))
  (let ([d (bv-idx-real k n 1 #f)])
    (when (and (f>= d -9007199254740992.0) (f<= d 9007199254740992.0))
      (let ([i (f64->i64 d)])
        (when (f= (i64->f64 i) d)
          (mut-set! out i)
          (return #t)))))
  #f)

(define-fn (sj-try-match-eq! [oe : (Ref SqlExpr)] [ici : i32] [ii : i32]
                             [itm : (Ref SqlTable)] [ilbl-cs : (Ref CString)]
                             [otm : (Ref SqlTable)] [olbl-cs : (Ref CString)]
                             [ifi : (Ref SqlFrom)] [all-idxs : (Ref SqlIndexes)]
                             [colls : (Ref SqlCollations)]
                             [im-slot : (Mut i32)] [im-iid : (Mut u32)]
                             [eq-ii : (Mut i32)] [outer-ci : (Mut i32)]
                             [outer-is-rowid : (Mut bool)]) -> Unit
  (when (or (< ici 0) (cstring-null? (field oe col))) (return))
  (let ([oe-ok
         (if (not (cstring-null? (field oe tbl)))
             (and (sql-name=? (field oe tbl) olbl-cs)
                  (not (sql-name=? (field oe tbl) ilbl-cs)))
             (and (< (ex-inner-col-idx oe itm ilbl-cs) 0)
                  (not (sql-rowid-name? oe))))])
    (when (not oe-ok) (return))
    (let* ([oci (let-view ([(cs cn) (cstring-view (field oe col))])
                  (sql-table-column otm cs cn))]
           [orow (and (< oci 0) (sql-rowid-name? oe))])
      (when (and (< oci 0) (not orow)) (return))
      (let ([iaff (with-view ([tcs itm -> cols])
                    (let-view ([(cs cn) (vec-slice tcs)])
                      (let ([u (zext u64 ici)])
                        (if (< u cn) (let-view ([cm (slice-at cs u)]) (field cm affinity)) AFF_NONE))))]
            [icoll (sql-column-collation colls itm ici)]
            [oaff (if orow AFF_INTEGER
                      (with-view ([tcs otm -> cols])
                        (let-view ([(cs cn) (vec-slice tcs)])
                          (let ([u (zext u64 oci)])
                            (if (< u cn) (let-view ([cm (slice-at cs u)]) (field cm affinity)) AFF_NONE)))))]
            [ocoll (if orow COLL_BINARY (sql-column-collation colls otm oci))])
        (when (and (= icoll COLL_BINARY) (= ocoll COLL_BINARY)
                   (ex-aff-is-num? iaff)
                   (or (= oaff AFF_INTEGER) (= oaff AFF_NUMERIC)))
          (with-view ([ies all-idxs -> entries])
            (let-view ([(ixs nix) (vec-slice ies)])
              (for-index ([mi nix])
                (when (< (deref im-slot) 0)
                  (let-view ([sh (slice-at ixs mi)] [cand (shared-deref sh)])
                    (when (and (= (field cand index-kind) IDX_KIND_BTREE) (not (field cand is-partial))
                               (>= (field cand engine-idx-id) 0)
                               (= (field cand ncols) 1)
                               (with-view ([ctn cand -> tbl-name] [itn itm -> name])
                                 (ex-bytes-ci-eq-bytes? ctn itn))
                               (= (array-ref (field cand col-idxs) 0) ici)
                               (= (array-ref (field cand colls) 0) COLL_BINARY)
                               (not (array-ref (field cand desc) 0))
                               (or (cstring-null? (field ifi indexed-by))
                                   (with-view ([cnm cand -> name])
                                     (ex-bytes-ci-eq-cstr? cnm (field ifi indexed-by)))))
                      (mut-set! im-slot (trunc i32 mi))
                      (mut-set! im-iid (zext u32 (field cand engine-idx-id)))
                      (mut-set! eq-ii ii)
                      (mut-set! outer-ci oci)
                      (mut-set! outer-is-rowid orow))))))))))))

;; Autocommit single-table correlated EXISTS -> single index range-scan bitmap semijoin.
;; Returns 1 if handled (rows written into `out-cols`/`out-rows`, or error set), 0 to decline.
(define-fn (sql-try-exec-exists-semijoin! [eng : (Ref DbEngine)]
                                          [c : (Ref SqlCore)]
                                          [otm : (Ref SqlTable)] [otid : u32]
                                          [itm : (Ref SqlTable)] [itid : u32]
                                          [all-idxs : (Ref SqlIndexes)] [colls : (Ref SqlCollations)]
                                          [ex-idx : i32] [n-conj : u64]
                                          [out-cols : (Mut SqlResultColumns)]
                                          [out-rows : (Mut SqlResultRows)]) -> i32
  #:effects (PlanHoisted ExAllocScopeId ExIndexFanout ExConstIntBound
             ExEvalRowExpr ExEvalRowWhere ExAnalyzePkIdx ExInitProjCols ExSetError)
  (let ([onc-i (field (field otm layout) ncols)]
        [inc-i (field (field itm layout) ncols)]
        [n-items (with-view ([its c -> items]) (boxed-slice-len its))])
    (when (or (!= (field (field otm layout) without-rowid) 0)
              (!= (field (field itm layout) without-rowid) 0)
              (<= onc-i 0) (> onc-i 64) (<= inc-i 0) (> inc-i 64) (= n-items 0) (> n-items 32))
      (return 0))
    ;; Validate outer items have no stars, subqueries, or aggregates
    (with-view ([its c -> items])
      (let-view ([(ixs ni) (boxed-slice-view its)])
        (for-index ([i ni])
          (let-view ([it (slice-at ixs i)])
            (when (or (field it is-star) (box-empty? (field it expr))) (return 0))
            (let-view ([(xs n) (optional-box-view (field it expr))])
              (when (= n 0) (return 0))
              (let-view ([e (slice-at xs 0)])
                (when (or (ex-expr-has-subquery? e) (ex-expr-has-agg? e)) (return 0))))))))
    (with-view ([ofs c -> from])
      (let-view ([(ofxs ofn) (boxed-slice-view ofs)])
        (when (= ofn 0) (return 0))
        (let-view ([ofi (slice-at ofxs 0)])
          (let* ([olbl-b (ex-table-label otm (field ofi alias))]
                 [olbl-cs (ex-bytes-to-cstr olbl-b)])
            ;; Locate the single EXISTS conjunct & plan inner table
            (var [im-slot : i32 -1])
            (var [im-iid : u32 0])
            (var [outer-ci : i32 -1])
            (var [outer-is-rowid : bool #f])
            (var [n-ires : i32 0])
            (var [ires-mask : u32 0])
            (var [has-fast-int : bool #f])
            (var [fast-col : i32 -1])
            (var [fast-op : i32 TOK_EQ])
            (var [fast-val : i64 0])
            (var [ilbl-b : Bytes (bytes-empty)])
            (var [inner-ok : bool #f])
            (var [s-ex : u64 0])
            (ignore
              (handle
                (sql-walk-terms! (field c where-expr) TOK_AND 32 s-ex)
                [(ScanTerm idx slot)
                 (if (!= idx ex-idx)
                     1
                     (begin
                       (let-view ([(xs n) (optional-box-view slot)])
                         (when (> n 0)
                           (let-view ([ex (slice-at xs 0)])
                             (let-view ([(sx sn) (optional-box-view (field ex subq))])
                               (when (> sn 0)
                                 (let-view ([sub (slice-at sx 0)])
                                   (when (and (= (with-view ([ct sub -> ctes]) (boxed-slice-len ct)) 0)
                                              (= (with-view ([scs sub -> cores]) (boxed-slice-len scs)) 1)
                                              (box-empty? (field sub offset-expr))
                                              (let-view ([(lx ln) (optional-box-view (field sub limit-expr))])
                                                (or (= ln 0)
                                                    (let-view ([le (slice-at lx 0)])
                                                      (and (= (field le kind) EXPR_LIT)
                                                           (= (field (field le lit) tag) SQLITE_INTEGER)
                                                           (> (field (field le lit) i) 0))))))
                                     (with-view ([scs sub -> cores])
                                       (let-view ([(scx scn) (boxed-slice-view scs)])
                                         (when (> scn 0)
                                           (let-view ([sc (slice-at scx 0)])
                                             (when (and (not (field sc is-values))
                                                        (= (with-view ([ifs sc -> from]) (boxed-slice-len ifs)) 1)
                                                        (= (with-view ([gs sc -> group-by]) (boxed-slice-len gs)) 0)
                                                        (box-empty? (field sc having-expr))
                                                        (not (box-empty? (field sc where-expr))))
                                             (with-view ([ifs sc -> from])
                                               (let-view ([(ifxs ifn) (boxed-slice-view ifs)])
                                                 (when (> ifn 0)
                                                   (let-view ([ifi (slice-at ifxs 0)])
                                                     (when (not (field ifi not-indexed))
                                                       (set! ilbl-b (ex-table-label itm (field ifi alias)))
                                                       (let ([ilbl-cs (ex-bytes-to-cstr ilbl-b)])
                                                         ;; Check inner SELECT items
                                                         (var [items-ok : bool #t])
                                                         (with-view ([sits sc -> items])
                                                           (let-view ([(sixs sni) (boxed-slice-view sits)])
                                                             (for-index ([i sni])
                                                               (when items-ok
                                                                 (let-view ([it (slice-at sixs i)])
                                                                   (if (field it is-star)
                                                                       (when (and (not (cstring-null? (field it star-tbl)))
                                                                                  (not (sql-name=? (field it star-tbl) ilbl-cs)))
                                                                         (set! items-ok #f))
                                                                       (let-view ([(ixs in) (optional-box-view (field it expr))])
                                                                         (if (= in 0)
                                                                             (set! items-ok #f)
                                                                             (let-view ([ie (slice-at ixs 0)])
                                                                               (let ([k (field ie kind)])
                                                                                 (cond
                                                                                   [(or (= k EXPR_LIT) (= k EXPR_PARAM)) (void)]
                                                                                   [(= k EXPR_COL)
                                                                                    (unless (and (or (cstring-null? (field ie tbl))
                                                                                                     (sql-name=? (field ie tbl) ilbl-cs))
                                                                                                 (or (>= (ex-inner-col-idx ie itm ilbl-cs) 0)
                                                                                                     (sql-rowid-name? ie)))
                                                                                      (set! items-ok #f))]
                                                                                   [else (set! items-ok #f)])))))))))))
                                                         (when items-ok
                                                           (var [n-iconj : u64 0])
                                                           (var [eq-ii : i32 -1])
                                                           (var [has-subq : bool #f])
                                                           (let ([iwrc
                                                                  (handle
                                                                    (sql-walk-terms! (field sc where-expr) TOK_AND 32 n-iconj)
                                                                    [(ScanTerm ii islot)
                                                                     (let-view ([(px pn) (optional-box-view islot)])
                                                                       (when (> pn 0)
                                                                         (let-view ([p (slice-at px 0)])
                                                                           (when (< im-slot 0)
                                                                             (when (and (= (field p kind) EXPR_BIN) (= (field p op) TOK_EQ))
                                                                               (let-view ([(ax an) (optional-box-view (field p a))]
                                                                                          [(bx bn) (optional-box-view (field p b))])
                                                                                 (when (and (> an 0) (> bn 0))
                                                                                   (let-view ([ea (slice-at ax 0)] [eb (slice-at bx 0)])
                                                                                     (let ([ca (ex-inner-col-idx ea itm ilbl-cs)])
                                                                                       (if (and (>= ca 0) (= (field eb kind) EXPR_COL))
                                                                                           (sj-try-match-eq! eb ca ii itm ilbl-cs otm olbl-cs ifi all-idxs colls
                                                                                                             im-slot im-iid eq-ii outer-ci outer-is-rowid)
                                                                                           (let ([cb (ex-inner-col-idx eb itm ilbl-cs)])
                                                                                             (when (and (>= cb 0) (= (field ea kind) EXPR_COL))
                                                                                               (sj-try-match-eq! ea cb ii itm ilbl-cs otm olbl-cs ifi all-idxs colls
                                                                                                                 im-slot im-iid eq-ii outer-ci outer-is-rowid)))))))))))))
                                                                     1])])
                                                             (when (and (= iwrc 1) (>= im-slot 0) (> n-iconj 0))
                                                               ;; Build inner residual mask & check no subqueries in inner residuals
                                                               (let ([iall : u32 (ex-low-mask32 n-iconj)])
                                                                 (set! ires-mask (bitand iall (bitnot (ex-bit32 eq-ii))))
                                                                 (set! n-ires (- (trunc i32 n-iconj) 1))
                                                                 (var [s-sub : u64 0])
                                                                 (ignore
                                                                   (handle
                                                                     (sql-walk-terms! (field sc where-expr) TOK_AND 32 s-sub)
                                                                     [(ScanTerm ii islot)
                                                                      (when (!= ii eq-ii)
                                                                        (let-view ([(px pn) (optional-box-view islot)])
                                                                          (when (> pn 0)
                                                                            (let-view ([p (slice-at px 0)])
                                                                              (when (ex-expr-has-subquery? p)
                                                                                (set! has-subq #t))))))
                                                                      (if has-subq 0 1)]))
                                                                 (when (not has-subq)
                                                                   (when (= n-ires 1)
                                                                     (set! has-fast-int
                                                                           (ex-compile-fast-int! (field sc where-expr) ires-mask itm ilbl-cs #t
                                                                                                 fast-col fast-op fast-val)))
                                                                   (when (or (= n-ires 0) has-fast-int)
                                                                     (set! inner-ok #t)))))))))))))))))))))))))
                       0))]))
            (when (not inner-ok) (return 0))
            ;; Analyze outer PK range (excluding `ex-idx`)
            (var [opkr : PkRange (sql-pk-new #f)])
            (var [ocov-mask : u32 0])
            (var [unused-sec : bool #f])
            (var [unused-ac : bool #f])
            (var [unused-ie : bool #f])
            (var [unused-iid : u32 0])
            (var [unused-lo : Bytes (bytes-empty)])
            (var [unused-hi : Bytes (bytes-empty)])
            (let-view ([(wx wn) (optional-box-view (field c where-expr))])
              (when (= wn 0) (return 0))
              (let-view ([we (slice-at wx 0)])
                (let ([arc (perform ExAnalyzePkIdx we ex-idx #t #f opkr ocov-mask unused-sec unused-ac
                                    unused-ie unused-iid unused-lo unused-hi)])
                  (when (!= arc 0) (return 0)))))
            (when (or (field opkr empty-range) (field opkr is-point)
                      (< (field opkr est-rows) 16) (> (field opkr est-rows) 2048))
              (return 0))
            (let ([fan (perform ExIndexFanout im-slot)])
              (when (f> fan 128.0) (return 0))
              ;; Build outer residual mask, column descriptors, direct-col projection plan
              (let* ([oall : u32 (ex-low-mask32 n-conj)]
                     [ores-mask : u32 (bitand (bitand oall (bitnot (ex-bit32 ex-idx)))
                                              (bitnot ocov-mask))]
                     [owmask (ex-compute-res-mask! (field c where-expr) ores-mask otm olbl-cs)])
                (var [ofmask : u64 owmask])
                (when (and (not outer-is-rowid) (>= outer-ci 0) (< outer-ci 64))
                  (set! ofmask (bitor ofmask (ex-bit64 (zext u64 outer-ci)))))
                (var [direct-col : (Array i32 32) (array-repeat (trunc i32 -1) 32)])
                (var [need-osid : bool (!= ores-mask 0)])
                (var [pa : bool #f])
                (with-view ([its c -> items])
                  (let-view ([(ixs ni) (boxed-slice-view its)])
                    (let ([lim (min ni 32)])
                      (for-index ([p lim])
                        (let-view ([it (slice-at ixs p)])
                          (let-view ([(px pn) (optional-box-view (field it expr))])
                            (when (> pn 0)
                              (let-view ([pe (slice-at px 0)])
                                (if (and (= (field pe kind) EXPR_COL)
                                         (or (cstring-null? (field pe tbl))
                                             (sql-name=? (field pe tbl) olbl-cs)))
                                    (let ([ci (if (not (cstring-null? (field pe col)))
                                                  (let-view ([(cs cn) (cstring-view (field pe col))])
                                                    (sql-table-column otm cs cn))
                                                  -1)])
                                      (cond
                                        [(and (>= ci 0) (< ci 64))
                                         (array-set! direct-col p ci)
                                         (set! ofmask (bitor ofmask (ex-bit64 (zext u64 ci))))]
                                        [(and (< ci 0) (sql-rowid-name? pe))
                                         (array-set! direct-col p -2)]
                                        [else
                                         (set! need-osid #t)
                                         (unless (sql-expression-mask! otm olbl-cs pe ofmask)
                                           (set! pa #t))]))
                                    (begin
                                      (set! need-osid #t)
                                      (unless (sql-expression-mask! otm olbl-cs pe ofmask)
                                        (set! pa #t))))))))))))
                (when pa (set! ofmask #xffffffffffffffff))
                ;; Set up outer scope columns & output projection schema
                (var [ocols : SqlResultColumns (SqlResultColumns (vec-into-boxed-slice (vec-new #:types (SqlResultColumn))))])
                (sql-columns-init! ocols (zext u64 onc-i))
                (let-view ([(ols oll) (bytes-slice olbl-b)])
                  (with-view #:mut ([ov ocols -> values])
                    (let-view #:mut ([(ds dn) (boxed-slice-mut-view ov)])
                      (ignore (sql-columns-table! ds dn 0 otm ols oll #f colls)))))
                (perform ExInitProjCols ocols (= (field (field otm layout) without-rowid) 0) out-cols)
                (when (> (field opkr est-rows) 16)
                  (sql-results-reserve! out-rows (zext u64 (field opkr est-rows))))
                (let ([osid : u64 (if need-osid (perform ExAllocScopeId) 0)])
                  ;; Stream outer rows directly into `out-rows` while collecting dense integer join keys
                  (var [keys : (Array i64 2048) (array-repeat (trunc i64 0) 2048)])
                  (var [key-valid : (Array u8 2048) (array-repeat (trunc u8 0) 2048)])
                  (var [n-keys : u64 0])
                  (var [any-k : bool #f])
                  (var [min-k : i64 0])
                  (var [max-k : i64 0])
                  (var [aborted : bool #f])
                  (var [oerr : i32 EX_SQLITE_OK])
                  (var [rvals : (Vec SqlResultCell) (vec-with-cap #:types (SqlResultCell) 64)])
                  (let ([osrc
                         (handle
                           (begin
                             (handle
                               (db-engine-scan-range-span-obj eng otid (field opkr lo) (field opkr hi))
                               [(EmitKvSpan rid buf off len)
                                (when (or aborted (!= oerr EX_SQLITE_OK)) (perform ScanStop))
                                (let ([fmask (if (!= ores-mask 0) owmask ofmask)])
                                  (when (!= fmask 0)
                                    (let ([dok (let-view ([(bs bn) (bytes-slice buf)])
                                                 (if (and (<= off bn) (<= len (- bn off)))
                                                     (let-view ([sub (sub-slice bs off len)])
                                                       (ex-decode-row! otm rid sub len fmask rvals))
                                                     #f))])
                                      (when (not dok)
                                        (set! oerr EX_SQLITE_CORRUPT)
                                        (ex-err-lit! EX_SQLITE_CORRUPT (bytes-lit "corrupt record"))
                                        (perform ScanStop)))))
                                (var [keep : bool #t])
                                (when (!= ores-mask 0)
                                  (let ([ev (let-view ([(cs cn) (vec-slice rvals)])
                                              (ex-eval-res-preds! (field c where-expr) ores-mask rid #t cs cn ocols osid #f))])
                                    (when (< ev 0) (set! oerr EX_SQLITE_ERROR) (perform ScanStop))
                                    (when (= ev 0) (set! keep #f)))
                                  (when (and keep (!= (bitand ofmask (bitnot owmask)) 0))
                                    (let ([dok (let-view ([(bs bn) (bytes-slice buf)])
                                                 (if (and (<= off bn) (<= len (- bn off)))
                                                     (let-view ([sub (sub-slice bs off len)])
                                                       (ex-decode-row! otm rid sub len ofmask rvals))
                                                     #f))])
                                      (when (not dok)
                                        (set! oerr EX_SQLITE_CORRUPT)
                                        (ex-err-lit! EX_SQLITE_CORRUPT (bytes-lit "corrupt record"))
                                        (perform ScanStop)))))
                                (when keep
                                  (when (>= n-keys 2048)
                                    (set! aborted #t)
                                    (perform ScanStop))
                                  (var [kv : i64 0])
                                  (var [valid : u8 0])
                                  (if outer-is-rowid
                                      (begin (set! kv rid) (set! valid 1))
                                      (when (>= outer-ci 0)
                                        (let ([ou (zext u64 outer-ci)])
                                          (let-view ([(cs cn) (vec-slice rvals)])
                                            (when (< ou cn)
                                              (let-view ([v (slice-at cs ou)])
                                                (cond
                                                  [(= (field v tag) SQLITE_INTEGER)
                                                   (set! kv (field v i))
                                                   (set! valid 1)]
                                                  [(!= (field v tag) SQLITE_NULL)
                                                   (set! aborted #t)
                                                   (perform ScanStop)])))))))
                                  (when (!= valid 0)
                                    (when (or (< kv -9007199254740992) (> kv 9007199254740992))
                                      (set! aborted #t)
                                      (perform ScanStop))
                                    (if (not any-k)
                                        (begin (set! min-k kv) (set! max-k kv) (set! any-k #t))
                                        (begin
                                          (when (< kv min-k) (set! min-k kv))
                                          (when (> kv max-k) (set! max-k kv))
                                          (when (>= (- max-k min-k) 4096)
                                            (set! aborted #t)
                                            (perform ScanStop)))))
                                  ;; Project outer row directly into `out-rows`
                                  (let ([pvals (vec-with-cap #:types (SqlResultCell) n-items)])
                                    (with-view ([its c -> items])
                                      (let-view ([(ixs ni) (boxed-slice-view its)])
                                        (let ([lim (min ni 32)])
                                          (for-index ([p lim])
                                            (let ([dc (array-ref direct-col p)])
                                              (cond
                                                [(>= dc 0)
                                                 (let ([u (zext u64 dc)])
                                                   (let-view ([(cs cn) (vec-slice rvals)])
                                                     (if (< u cn)
                                                         (vec-push! pvals (let-view ([cv (slice-at cs u)]) (sql-cell-clone cv)))
                                                         (vec-push! pvals (sql-null-cell)))))]
                                                [(= dc -2)
                                                 (vec-push! pvals (ex-int-cell rid))]
                                                [else
                                                 (var [pv : SqlResultCell (sql-null-cell)])
                                                 (let-view ([it (slice-at ixs p)])
                                                   (let-view ([(px pn) (optional-box-view (field it expr))])
                                                     (when (> pn 0)
                                                       (let-view ([pe (slice-at px 0)])
                                                         (let ([ok (let-view ([(cs cn) (vec-slice rvals)])
                                                                     (perform ExEvalRowExpr pe rid #t cs cn ocols osid #f pv))])
                                                           (when (not ok)
                                                             (set! oerr EX_SQLITE_ERROR)
                                                             (perform ScanStop)))))))
                                                 (vec-push! pvals pv)]))))))
                                    (var [prow : SqlResultRow (SqlResultRow (vec-into-boxed-slice pvals) rid #t)])
                                    (sql-results-push! out-rows prow))
                                  (let ([nk n-keys])
                                    (when (< nk 2048)
                                      (array-set! keys nk kv)
                                      (array-set! key-valid nk valid)
                                      (set! n-keys (+ nk 1)))))])
                             0)
                           [(TableNotFound) -1]
                           [(ScanStop) 0])])
                    (when (or (!= osrc 0) (!= oerr EX_SQLITE_OK))
                      (when (!= osrc 0) (ex-err-lit! EX_SQLITE_ERROR (bytes-lit "table scan error")))
                      (sql-results-drop! out-rows)
                      (return 1))
                    (when (or aborted (< n-keys 16) (not any-k))
                      (sql-results-drop! out-rows)
                      (sql-columns-drop! out-cols)
                      (return 0))
                    (let ([span (+ (- max-k min-k) 1)])
                      (when (f> (f* (i64->f64 span) fan) (f* (i64->f64 (zext i64 n-keys)) 128.0))
                        (sql-results-drop! out-rows)
                        (sql-columns-drop! out-cols)
                        (return 0))
                      ;; Build 4096-bit need/match bitmaps and scan inner index once in [min-k .. max-k]
                      (var [lo-k : SqlIndexKey (ex-idx-key-new)])
                      (var [hi-k : SqlIndexKey (ex-idx-key-new)])
                      (let ([vmin (ex-int-cell min-k)] [vmax (ex-int-cell max-k)])
                        (ex-idx-key-encode-cell! lo-k vmin COLL_BINARY #f)
                        (ex-idx-key-encode-cell! hi-k vmax COLL_BINARY #f)
                        (ignore (index-key-ff9! hi-k)))
                      (var [need-bits  : (Array u64 64) (array-repeat (trunc u64 0) 64)])
                      (var [match-bits : (Array u64 64) (array-repeat (trunc u64 0) 64)])
                      (var [rem-unmatched : i32 0])
                      (for-index ([r (min n-keys 2048)])
                        (when (!= (array-ref key-valid r) 0)
                          (let* ([idx (zext u64 (- (array-ref keys r) min-k))]
                                 [w (shr idx 6)]
                                 [b (shl 1 (bitand idx 63))])
                            (when (and (< w 64) (= (bitand (array-ref need-bits w) b) 0))
                              (array-set! need-bits w (bitor (array-ref need-bits w) b))
                              (set! rem-unmatched (+ rem-unmatched 1))))))
                      ;; Build inner scope columns only if fallback is ever triggered
                      (var [icols : SqlResultColumns (SqlResultColumns (vec-into-boxed-slice (vec-new #:types (SqlResultColumn))))])
                      (when (> n-ires 0)
                        (sql-columns-init! icols (zext u64 inc-i))
                        (let-view ([(ils ill) (bytes-slice ilbl-b)])
                          (with-view #:mut ([iv icols -> values])
                            (let-view #:mut ([(ds dn) (boxed-slice-mut-view iv)])
                              (ignore (sql-columns-table! ds dn 0 itm ils ill #f colls))))))
                      (let ([lo-b (index-key-bytes lo-k)] [hi-b (index-key-bytes hi-k)]
                            [iwhere-mask (if (and has-fast-int (>= fast-col 0) (< fast-col 64))
                                             (ex-bit64 (zext u64 fast-col)) 0)])
                        (var [has-skip : bool #f])
                        (var [skip-raw-be : u64 0])
                        (var [serr : i32 EX_SQLITE_OK])
                        (var [src : i32 0])
                        (if (= n-ires 0)
                            ;; Zero inner residuals: pure bitmap scan inside a single wait-free pass.
                            (set! src
                              (handle
                                (begin
                                  (handle
                                    (db-engine-idx-scan-range-span-fast eng im-iid lo-b hi-b)
                                    [(KEmitKeySpan kbuf koff klen _rid)
                                     (when (= rem-unmatched 0) (perform ScanStop))
                                     (when (= klen 18)
                                       (let-view ([(ks kn) (bytes-slice kbuf)])
                                         (when (and (<= koff kn) (<= 18 (- kn koff)))
                                           (let-view ([ksub (sub-slice ks koff 18)])
                                             (when (and (= (slice-ref ksub 0) #x10)
                                                        (= (slice-ref ksub 9) #x80))
                                               (let ([raw-be (sj-read-be-u64 ksub 18 1)])
                                                 (unless (and has-skip (= raw-be skip-raw-be))
                                                   (var [kv : i64 0])
                                                   (if (or (not (sj-idx-decode-exact-i64 ksub 18 kv))
                                                           (< kv min-k)
                                                           (>= kv (+ min-k span)))
                                                       (begin (set! has-skip #t) (set! skip-raw-be raw-be))
                                                       (let* ([idx (zext u64 (- kv min-k))]
                                                              [w (shr idx 6)]
                                                              [b (shl 1 (bitand idx 63))])
                                                         (when (and (< w 64) (!= (bitand (array-ref need-bits w) b) 0))
                                                           (array-set! need-bits w (bitand (array-ref need-bits w) (bitnot b)))
                                                           (array-set! match-bits w (bitor (array-ref match-bits w) b))
                                                           (set! rem-unmatched (- rem-unmatched 1)))
                                                         (set! has-skip #t)
                                                         (set! skip-raw-be raw-be))))))))))])
                                  0)
                                [(TableNotFound) -1]
                                [(ScanStop) 0]))
                            ;; Has inner residuals: collect up to 64 candidate (kv, rid) pairs per
                            ;; epoch-protected index batch, then fetch & filter rows outside `with-epoch`
                            ;; (so object-store `Suspend` and residual eval never nest inside `with-epoch`).
                            (let ()
                              (var [cur-lo : Bytes (bytes-clone lo-b)])
                              (var [ibuf : Bytes (bytes-empty)])
                              (var [ivals : (Vec SqlResultCell) (vec-with-cap #:types (SqlResultCell) 64)])
                              (var [cand-rids : (Array i64 64) (array-repeat (trunc i64 0) 64)])
                              (var [cand-kvs  : (Array i64 64) (array-repeat (trunc i64 0) 64)])
                              (var [cand-be   : (Array u64 64) (array-repeat (trunc u64 0) 64)])
                              (var [next-lo   : Bytes (bytes-empty)])
                              (loop ()
                                (when (and (> rem-unmatched 0) (= src 0) (= serr EX_SQLITE_OK))
                                  (var [n-cands : u64 0])
                                  (var [hit-cap : bool #f])
                                  (bytes-clear! next-lo)
                                  (set! src
                                    (handle
                                      (begin
                                        (handle
                                          (db-engine-idx-scan-range-span-fast eng im-iid cur-lo hi-b)
                                          [(KEmitKeySpan kbuf koff klen rid)
                                           (when (= klen 18)
                                             (let-view ([(ks kn) (bytes-slice kbuf)])
                                               (when (and (<= koff kn) (<= 18 (- kn koff)))
                                                 (let-view ([ksub (sub-slice ks koff 18)])
                                                   (when (and (= (slice-ref ksub 0) #x10)
                                                              (= (slice-ref ksub 9) #x80))
                                                     (let ([raw-be (sj-read-be-u64 ksub 18 1)])
                                                       (unless (and has-skip (= raw-be skip-raw-be))
                                                         (var [kv : i64 0])
                                                         (if (or (not (sj-idx-decode-exact-i64 ksub 18 kv))
                                                                 (< kv min-k)
                                                                 (>= kv (+ min-k span)))
                                                             (begin (set! has-skip #t) (set! skip-raw-be raw-be))
                                                             (let* ([idx (zext u64 (- kv min-k))]
                                                                    [w (shr idx 6)]
                                                                    [b (shl 1 (bitand idx 63))])
                                                               (if (or (>= w 64) (= (bitand (array-ref need-bits w) b) 0))
                                                                   (begin (set! has-skip #t) (set! skip-raw-be raw-be))
                                                                   (let ([nc n-cands])
                                                                     (when (< nc 64)
                                                                       (array-set! cand-rids nc rid)
                                                                       (array-set! cand-kvs nc kv)
                                                                       (array-set! cand-be nc raw-be)
                                                                       (set! n-cands (+ nc 1))
                                                                       (when (= (+ nc 1) 64)
                                                                         (bytes-append-slice! next-lo ksub 18)
                                                                         (bytes-push! next-lo 0)
                                                                         (set! hit-cap #t)
                                                                         (perform ScanStop))))))))))))))])
                                        0)
                                      [(TableNotFound) -1]
                                      [(ScanStop) 0]))
                                  (when (= src 0)
                                    (let ([nc (min n-cands 64)])
                                      (loop ([ci : u64 0]) #:invariant (<= ci nc)
                                        (when (and (< ci nc) (> rem-unmatched 0) (= serr EX_SQLITE_OK))
                                          (let* ([rid (array-ref cand-rids ci)]
                                                 [kv (array-ref cand-kvs ci)]
                                                 [raw-be (array-ref cand-be ci)]
                                                 [idx (zext u64 (- kv min-k))]
                                                 [w (shr idx 6)]
                                                 [b (shl 1 (bitand idx 63))])
                                            (when (and (< w 64) (!= (bitand (array-ref need-bits w) b) 0))
                                              (bytes-clear! ibuf)
                                              (let ([grc
                                                     (handle
                                                       (if (handle
                                                             (db-engine-get-span-fast eng itid rid)
                                                             [(EmitValSpan vb vo vl)
                                                              (let-view ([(vs vn) (bytes-slice vb)])
                                                                (when (and (<= vo vn) (<= vl (- vn vo)))
                                                                  (let-view ([vsub (sub-slice vs vo vl)])
                                                                    (bytes-append-slice! ibuf vsub vl))))])
                                                           1 0)
                                                       [(TableNotFound) -1])])
                                                (cond
                                                  [(< grc 0)
                                                   (set! serr EX_SQLITE_ERROR)
                                                   (ex-err-lit! EX_SQLITE_ERROR (bytes-lit "table lookup error"))]
                                                  [(= grc 1)
                                                   (var [hit : bool #f])
                                                   (var [handled : bool #f])
                                                   (when has-fast-int
                                                     (var [xv : i64 0])
                                                     (let ([dr (let-view ([(bs bl) (bytes-slice ibuf)])
                                                                 (ex-decode-single-int itm rid bs bl fast-col xv))])
                                                       (cond
                                                         [(< dr 0)
                                                          (set! serr EX_SQLITE_CORRUPT)
                                                          (ex-err-lit! EX_SQLITE_CORRUPT (bytes-lit "corrupt record"))]
                                                         [(= dr 1)
                                                          (set! hit (ex-cmp-op fast-op xv fast-val))
                                                          (set! handled #t)])))
                                                   (when (and (= serr EX_SQLITE_OK) (not handled))
                                                     (let ([dok (let-view ([(bs bl) (bytes-slice ibuf)])
                                                                  (ex-decode-row! itm rid bs bl iwhere-mask ivals))])
                                                       (if (not dok)
                                                           (begin
                                                             (set! serr EX_SQLITE_CORRUPT)
                                                             (ex-err-lit! EX_SQLITE_CORRUPT (bytes-lit "corrupt record")))
                                                           (begin
                                                             (var [s-fb : u64 0])
                                                             (ignore
                                                               (handle
                                                                 (sql-walk-terms! (field c where-expr) TOK_AND 32 s-fb)
                                                                 [(ScanTerm fidx fslot)
                                                                  (if (!= fidx ex-idx)
                                                                      1
                                                                      (begin
                                                                        (let-view ([(fxs fn) (optional-box-view fslot)])
                                                                          (when (> fn 0)
                                                                            (let-view ([fex (slice-at fxs 0)])
                                                                              (let-view ([(fsx fsn) (optional-box-view (field fex subq))])
                                                                                (when (> fsn 0)
                                                                                  (let-view ([fsub (slice-at fsx 0)])
                                                                                    (with-view ([fscs fsub -> cores])
                                                                                      (let-view ([(fscx fscn) (boxed-slice-view fscs)])
                                                                                        (when (> fscn 0)
                                                                                          (let-view ([fsc (slice-at fscx 0)])
                                                                                            (let ([ev (let-view ([(ics icn) (vec-slice ivals)])
                                                                                                        (ex-eval-res-preds! (field fsc where-expr) ires-mask rid #t ics icn icols 0 #f))])
                                                                                              (cond
                                                                                                [(< ev 0) (set! serr EX_SQLITE_ERROR)]
                                                                                                [(= ev 1) (set! hit #t)]))))))))))))
                                                                        0))]))))))
                                                   (when (and (= serr EX_SQLITE_OK) hit)
                                                     (array-set! need-bits w (bitand (array-ref need-bits w) (bitnot b)))
                                                     (array-set! match-bits w (bitor (array-ref match-bits w) b))
                                                     (set! rem-unmatched (- rem-unmatched 1))
                                                     (set! has-skip #t)
                                                     (set! skip-raw-be raw-be))]))))
                                          (recur (+! ci 1)))))
                                    (when (and hit-cap (> rem-unmatched 0) (= serr EX_SQLITE_OK))
                                      (set! cur-lo (bytes-clone next-lo))
                                      (recur)))))))
                        (when (or (!= src 0) (!= serr EX_SQLITE_OK))
                          (when (!= src 0) (ex-err-lit! EX_SQLITE_ERROR (bytes-lit "index scan error")))
                          (sql-results-drop! out-rows)
                          (return 1))
                        ;; Compact unmatched rows out of `out-rows` in-place
                        (let ([nrows (with-view ([rv out-rows -> rows]) (vec-len rv))])
                          (var [w-idx : u64 0])
                          (for-index ([r (min nrows (min n-keys 2048))])
                            (when (!= (array-ref key-valid r) 0)
                              (let* ([idx (zext u64 (- (array-ref keys r) min-k))]
                                     [w (shr idx 6)]
                                     [b (shl 1 (bitand idx 63))])
                                (when (and (< w 64) (!= (bitand (array-ref match-bits w) b) 0))
                                  (ignore (sql-results-swap! out-rows w-idx r))
                                  (set! w-idx (+ w-idx 1))))))
                          (ignore (sql-results-limit! out-rows 0 w-idx)))
                        1))))))))))))
