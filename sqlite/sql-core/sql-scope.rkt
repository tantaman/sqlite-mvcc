#lang bedrock

;; Checked scope column resolution, expression affinity/collation inference,
;; join-rowid checks, and zero-allocation affinity-aware cell comparisons.
(require bedrock/std/vec
         bedrock/std/cstring
         bedrock/std/optional-box
         "../common/bytes.rkt"
         "../common/sql-cell.rkt"
         "sql-collation.rkt"
         "sql-eval.rkt"
         "../grammar/sql-parser-ast.rkt"
         (only-in "../grammar/sql-parser-ddl.rkt" compute-affinity-span)
         (only-in "sql-plan-expr.rkt" sql-name=? sql-explicit-collation sql-keeps-collation?)
         "sql-results.rkt"
         (only-in "../grammar/sql-syntax.rkt" rowid-name-bit)
         "sql-tree.rkt"
         (only-in "../format/value.rkt" sql-cmp-fields)
         "../runtime/volcano-expr.rkt")

(provide SqlScopeHit SqlCollateSlices ScopeColBind
         sql-rowid-cstring?
         sql-scope-find-col
         sql-core-needs-join-rowids?
         sql-cmp-column-affinity
         sql-expr-affinity
         sql-expr-collation-strength
         sql-cmp-collation-pair
         sql-scalar-collation
         sql-cmp-cells-raw
         sql-cmp-cells-affinity)

;; Result of looking up a column in a single scope level.
;; status: 1 = found, 0 = not found, -1 = ambiguous hidden rowid.
;; col-idx: >= 0 for a column slot, -1 for implicit table rowid.
(define-struct SqlScopeHit #:layout c
  [status : i32]
  [col-idx : i32]
  [affinity : u8]
  [collation : u8])

;; Direct slice collation callback for custom (> COLL_RTRIM) collations.
(define-effect (SqlCollateSlices [a : (Ref (Slice u8 na))] [na : u64]
                                 [b : (Ref (Slice u8 nb))] [nb : u64]
                                 [coll : u8]) -> i32 #:call)

;; Resolve a column expression against an evaluation scope (updating any
;; pre-bound cache on the expression). Returns #t if resolved.
(define-effect (ScopeColBind [e : (Ref SqlExpr)]
                             [out-aff : (Mut u8)]
                             [out-coll : (Mut u8)]) -> bool #:call)

(define-fn (sql-rowid-cstring? [col : (Ref CString)]) -> bool
  (when (cstring-null? col) (return #f))
  (use-view [(s n) (cstring-view col)])
  (!= (rowid-name-bit s n (bytes-empty) (span-sql 0 n)) 0))

;; Single-scope lookup matching both `has-col-in-scope` and
;; `resolve-col-in-scope-raw` with Z3-verified slice bounds.
(define-fn (sql-scope-find-col [cols : (Ref (Slice SqlResultColumn n))] [n : u64]
                               [has-rowid : bool]
                               [tbl : (Ref CString)] [col : (Ref CString)]) -> SqlScopeHit
  (if (not (cstring-null? tbl))
      (begin
        (for-index ([i n])
          (let-view ([c (slice-at cols i)])
            (when (and (sql-name=? (field c table) tbl)
                       (sql-name=? (field c name) col))
              (return (SqlScopeHit 1 (trunc i32 i) (field c affinity) (field c collation))))))
        (when (sql-rowid-cstring? col)
          (var [hid-idx : i32 -1])
          (var [hid-cnt : i32 0])
          (for-index ([i n])
            (let-view ([c (slice-at cols i)])
              (when (and (field c hidden) (sql-name=? (field c table) tbl))
                (set! hid-idx (trunc i32 i))
                (set! hid-cnt (+ hid-cnt 1)))))
          (when (> hid-cnt 1) (return (SqlScopeHit -1 -1 AFF_INTEGER COLL_BINARY)))
          (when (= hid-cnt 1) (return (SqlScopeHit 1 hid-idx AFF_INTEGER COLL_BINARY)))
          (when has-rowid
            (for-index ([i n])
              (let-view ([c (slice-at cols i)])
                (when (sql-name=? (field c table) tbl)
                  (return (SqlScopeHit 1 -1 AFF_INTEGER COLL_BINARY))))))))
      (begin
        (for-index ([i n])
          (let-view ([c (slice-at cols i)])
            (when (sql-name=? (field c name) col)
              (return (SqlScopeHit 1 (trunc i32 i) (field c affinity) (field c collation))))))
        (when (sql-rowid-cstring? col)
          (var [hid-idx : i32 -1])
          (var [hid-cnt : i32 0])
          (for-index ([i n])
            (let-view ([c (slice-at cols i)])
              (when (field c hidden)
                (set! hid-idx (trunc i32 i))
                (set! hid-cnt (+ hid-cnt 1)))))
          (when (> hid-cnt 1) (return (SqlScopeHit -1 -1 AFF_INTEGER COLL_BINARY)))
          (when (= hid-cnt 1) (return (SqlScopeHit 1 hid-idx AFF_INTEGER COLL_BINARY)))
          (when has-rowid
            (return (SqlScopeHit 1 -1 AFF_INTEGER COLL_BINARY))))))
  (SqlScopeHit 0 -1 AFF_BLOB COLL_BINARY))

;; ORDER BY terms can be attached outside the core (compound/recursive queries).
(define-fn (sql-core-needs-join-rowids? [c : (Ref SqlCore)]
                                        [order-by : (Ref (Slice SqlTerm n))] [n : u64]) -> bool
  (when (<= (boxed-slice-len (field c from)) 1) (return #f))
  (when (field (field c facts) join-rowids) (return #t))
  (let ([aliases (field (field c facts) aliases)])
    (for-index ([i n])
      (let-view ([term (slice-at order-by i)])
        (use-view [(xs count) (optional-box-view (field term expr))])
        (when (> count 0)
          (let-view ([e (slice-at xs 0)])
            (when (!= (bitand (field (field e facts) rowids) (bitnot aliases)) 0)
              (return #t)))))))
  #f)

;; Comparisons apply NUMERIC even for a REAL column so exact integers above
;; 2^53 are not collapsed by rounding to binary64 before comparison.
(define-fn (sql-cmp-column-affinity [aff : u8]) -> u8
  #:inline always
  (if (= aff AFF_REAL) AFF_NUMERIC aff))

(define-fn (sql-expr-affinity [e : (Ref SqlExpr)] [has-scope : bool]) -> u8
  #:effects (ScopeColBind)
  (let ([k (field e kind)])
    (cond
      [(and (= k EXPR_COL) has-scope)
       (var [aff : u8 AFF_BLOB])
       (var [coll : u8 COLL_BINARY])
       (if (perform ScopeColBind e aff coll) aff AFF_NONE)]
      [(and (= k EXPR_CAST) (not (cstring-null? (field e col))))
       (use-view [(s n) (cstring-view (field e col))])
       (compute-affinity-span s n (bytes-empty) (span-sql 0 n))]
      [(= k EXPR_COLLATE)
       (use-view [(xs count) (optional-box-view (field e a))])
       (if (> count 0)
           (let-view ([child (slice-at xs 0)])
             (sql-expr-affinity child has-scope))
           AFF_NONE)]
      [(= k EXPR_SUBQ) (field e subq-affinity)]
      [else AFF_NONE])))

(define-fn (sql-expr-collation-strength [r : (Ref SqlCollations)]
                                        [e : (Ref SqlExpr)]
                                        [has-scope : bool]
                                        [out-str : (Mut i32)]) -> u8
  #:effects (ScopeColBind)
  (let ([k (field e kind)])
    (when (sql-keeps-collation? e)
      (use-view [(xs count) (optional-box-view (field e a))])
      (when (> count 0)
        (let-view ([child (slice-at xs 0)])
          (return (sql-expr-collation-strength r child has-scope out-str)))))
    (when (= k EXPR_COLLATE)
      (mut-set! out-str 2)
      (return (sql-explicit-collation r e)))
    (when (and (= k EXPR_COL) has-scope)
      (var [aff : u8 AFF_BLOB])
      (var [coll : u8 COLL_BINARY])
      (when (perform ScopeColBind e aff coll)
        (mut-set! out-str 1)
        (return coll)))
    (mut-set! out-str 0)
    COLL_BINARY))

(define-fn (sql-cmp-collation-pair [ca : u8] [sa : i32] [cb : u8] [sb : i32]) -> u8
  #:inline always
  (if (>= sa sb)
      (if (> sa 0) ca COLL_BINARY)
      cb))

;; NULLIF, MIN and MAX adopt the first argument carrying a collation.
(define-fn (sql-scalar-collation [r : (Ref SqlCollations)]
                                 [e : (Ref SqlExpr)]
                                 [has-scope : bool]) -> u8
  #:effects (ScopeColBind)
  (use-view [(args n) (boxed-slice-view (field e args))])
  (for-index ([i n])
    (let-view ([slot (slice-at args i)])
      (use-view [(xs count) (optional-box-view slot)])
      (when (> count 0)
        (let-view ([arg (slice-at xs 0)])
          (var [strength : i32 0])
          (let ([coll (sql-expr-collation-strength r arg has-scope strength)])
            (when (!= strength 0) (return coll)))))))
  COLL_BINARY)

;; Zero-allocation SQLite value comparison supporting custom collations.
(define-fn (cmp-fields-coll [ta : i32] [ia : i64] [fa : f64]
                            [ba : (Ref (Slice u8 la))] [la : u64]
                            [tb : i32] [ib : i64] [fb : f64]
                            [bb : (Ref (Slice u8 lb))] [lb : u64]
                            [coll : u8]) -> i32
  #:effects (SqlCollateSlices)
  (if (and (> coll COLL_RTRIM) (= ta SQLITE_TEXT) (= tb SQLITE_TEXT))
      (perform SqlCollateSlices ba la bb lb coll)
      (sql-cmp-fields ta ia fa ba la tb ib fb bb lb coll)))

(define-fn (sql-cmp-cells-raw [a : (Ref SqlResultCell)] [b : (Ref SqlResultCell)]
                              [coll : u8]) -> i32
  #:effects (SqlCollateSlices)
  (use-view [(ba la) (sql-cell-bytes a)]
            [(bb lb) (sql-cell-bytes b)])
  (cmp-fields-coll (field a tag) (field a i) (field a f) ba la
                   (field b tag) (field b i) (field b f) bb lb coll))

;; Compare `a` (unchanged) against `b` after applying `norm-b` without heap allocation.
(define-fn (cmp-left-with-conv-right [a : (Ref SqlResultCell)]
                                     [b : (Ref SqlResultCell)]
                                     [norm-b : u8] [coll : u8]) -> i32
  #:effects (SqlCollateSlices)
  (use-view [(ba la) (sql-cell-bytes a)])
  (if (= norm-b AFF_TEXT)
      (sql-with-text #:types (i32) b
        (lambda ([bb : (Ref (Slice u8 lb))] [lb : u64])
          (cmp-fields-coll (field a tag) (field a i) (field a f) ba la
                           SQLITE_TEXT 0 0.0 bb lb coll)))
      (begin
        (use-view [(bb lb) (sql-cell-bytes b)])
        (let ([c (bv-apply-numeric (BvCell (field b tag) 0 0 0 (bv-num-of (field b tag) (field b i) (field b f)) 0 lb)
                                   norm-b bb lb)])
          (cond
            [(= (field c tag) SQLITE_INTEGER)
             (cmp-fields-coll (field a tag) (field a i) (field a f) ba la
                              SQLITE_INTEGER (field c ival) 0.0 bb lb coll)]
            [(= (field c tag) SQLITE_FLOAT)
             (let ([fv (field c fval)])
               (if (f= fv fv)
                   (cmp-fields-coll (field a tag) (field a i) (field a f) ba la
                                    SQLITE_FLOAT 0 fv bb lb coll)
                   (cmp-fields-coll (field a tag) (field a i) (field a f) ba la
                                    SQLITE_NULL 0 0.0 bb lb coll)))]
            [else
             (cmp-fields-coll (field a tag) (field a i) (field a f) ba la
                              (field b tag) (field b i) (field b f) bb lb coll)])))))

;; Compare `a` after applying `norm-a` against `b` (unchanged), preserving
;; exact left-to-right operand order for custom collations and avoiding negation overflow.
(define-fn (cmp-conv-left-with-right [a : (Ref SqlResultCell)]
                                     [b : (Ref SqlResultCell)]
                                     [norm-a : u8] [coll : u8]) -> i32
  #:effects (SqlCollateSlices)
  (use-view [(bb lb) (sql-cell-bytes b)])
  (if (= norm-a AFF_TEXT)
      (sql-with-text #:types (i32) a
        (lambda ([ba : (Ref (Slice u8 la))] [la : u64])
          (cmp-fields-coll SQLITE_TEXT 0 0.0 ba la
                           (field b tag) (field b i) (field b f) bb lb coll)))
      (begin
        (use-view [(ba la) (sql-cell-bytes a)])
        (let ([c (bv-apply-numeric (BvCell (field a tag) 0 0 0 (bv-num-of (field a tag) (field a i) (field a f)) 0 la)
                                   norm-a ba la)])
          (cond
            [(= (field c tag) SQLITE_INTEGER)
             (cmp-fields-coll SQLITE_INTEGER (field c ival) 0.0 ba la
                              (field b tag) (field b i) (field b f) bb lb coll)]
            [(= (field c tag) SQLITE_FLOAT)
             (let ([fv (field c fval)])
               (if (f= fv fv)
                   (cmp-fields-coll SQLITE_FLOAT 0 fv ba la
                                    (field b tag) (field b i) (field b f) bb lb coll)
                   (cmp-fields-coll SQLITE_NULL 0 0.0 ba la
                                    (field b tag) (field b i) (field b f) bb lb coll)))]
            [else
             (cmp-fields-coll (field a tag) (field a i) (field a f) ba la
                              (field b tag) (field b i) (field b f) bb lb coll)])))))

;; Full comparison with SQLite expression comparison affinity rules and zero
;; heap allocations for numeric or text affinity conversion.
(define-fn (sql-cmp-cells-affinity [a : (Ref SqlResultCell)] [aff-a : u8]
                                   [b : (Ref SqlResultCell)] [aff-b : u8]
                                   [coll : u8]) -> i32
  #:effects (SqlCollateSlices)
  (let ([norm-b (bv-comparison-affinity aff-b aff-a)])
    (when (and (!= norm-b AFF_BLOB) (bv-tag-needs-conv? (field b tag) norm-b))
      (return (cmp-left-with-conv-right a b norm-b coll))))
  (let ([norm-a (bv-comparison-affinity aff-a aff-b)])
    (when (and (!= norm-a AFF_BLOB) (bv-tag-needs-conv? (field a tag) norm-a))
      (return (cmp-conv-left-with-right a b norm-a coll))))
  (sql-cmp-cells-raw a b coll))
