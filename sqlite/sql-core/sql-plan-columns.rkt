#lang bedrock

;; Column matching shared by NATURAL/USING execution and planning. Names
;; live in a single owned slab. The result contains only column numbers,
;; collations and a mask of duplicate columns omitted from the right side.
(require bedrock/std/vec "../common/bytes.rkt" "../runtime/volcano-expr.rkt"
         (only-in "../grammar/sql-parser-ast.rkt" AFF_INTEGER AFF_NUMERIC AFF_REAL COLL_NOCASE))
(provide SqlJoinPair SqlJoinNames SqlJoinLayout
         sql-join-names sql-join-column! sql-join-using! sql-join-layout!
         sql-join-map! sql-restore-columns!
         SqlJoinLookup sql-join-lookup! sql-join-candidate!
         SqlProjection SqlProjectionSlot sql-projection sql-projection-input!
         sql-projection-item! sql-projection-slot!)

(define-struct SqlJoinPair #:layout c
  [left : i32] [right : i32] [coll : u8] [norm-l : u8] [norm-r : u8])
(define-struct SqlJoinLayout #:layout c
  [pairs : (Array SqlJoinPair 32)] [skip : u64]
  [count : i32] [omitted : i32] [missing : i32] [pk-match : i32] [fast : bool])

(define-struct Name [off : u64] [len : u64] [present : bool])
(define-struct Column [name : Name] [table : Name] [aff : u8] [coll : u8])
(define-struct SqlJoinNames #:layout c
  [slab : Bytes] [left : (Vec Column)] [right : (Vec Column)] [using : (Vec Name)])

(define-fn (sql-join-names) -> SqlJoinNames
  (SqlJoinNames (bytes-empty) (vec-new #:types (Column)) (vec-new #:types (Column))
                (vec-new #:types (Name))))

(define-fn (save-name! [slab : (Mut Bytes)] [s : (Ref (Slice u8 n))] [n : u64] [valid : bool]) -> Name
  (let ([off (bytes-len slab)])
    (bytes-append-slice! slab s n)
    (Name off n valid)))

(define-fn (sql-join-column! [s : (Mut SqlJoinNames)] [right : bool]
                             [name : (Ref (Slice u8 n))] [n : u64] [named : bool]
                             [table : (Ref (Slice u8 m))] [m : u64] [qualified : bool]
                             [aff : u8] [coll : u8]) -> Unit
  (let ([col (with-view #:mut ([slab s -> slab])
               (Column (save-name! slab name n named) (save-name! slab table m qualified) aff coll))])
    (if right
        (with-view #:mut ([cols s -> right]) (vec-push! cols col))
        (with-view #:mut ([cols s -> left]) (vec-push! cols col)))))

(define-fn (sql-join-using! [s : (Mut SqlJoinNames)] [name : (Ref (Slice u8 n))] [n : u64]) -> Unit
  (with-view #:mut ([slab s -> slab] [names s -> using])
    (vec-push! names (save-name! slab name n #t))))

(define-fn (same-name? [slab : (Ref Bytes)] [a : Name] [b : Name]) -> bool
  (and (field a present) (field b present) (= (field a len) (field b len))
       (= (bv-cmp-bytes-sub slab (field a off) (field a len)
                            slab (field b off) (field b len) COLL_NOCASE) 0)))

(define-fn (first-column [slab : (Ref Bytes)] [cols : (Ref (Slice Column n))] [n : u64]
                         [name : Name]) -> u64
  (for-index ([i n])
    (when (same-name? slab (field (slice-ref cols i) name) name) (return i)))
  n)

;; Synthesize qualified equi-join references only if the right reference
;; cannot be captured by a column in the left input. The left reference
;; already denotes the first column of that name.
(define-fn (can-qualify? [slab : (Ref Bytes)] [left : (Ref (Slice Column n))] [n : u64]
                         [r : Column]) -> bool
  (unless (field (field r table) present) (return #f))
  (for-index ([i n])
    (let ([l (slice-ref left i)])
      (when (and (same-name? slab (field l table) (field r table))
                 (same-name? slab (field l name) (field r name)))
        (return #f))))
  #t)

;; Numeric comparisons on REAL columns must keep exact text integers.
(define-fn (comparison-aff [aff : u8]) -> u8
  (if (= aff AFF_REAL) AFF_NUMERIC aff))

(define-fn (record-pair! [out : (Mut SqlJoinLayout)] [slab : (Ref Bytes)]
                         [left : (Ref (Slice Column nl))] [nl : u64]
                         [lc : u64] [rc : u64] [r : Column] [pk : i32]) -> Unit
  (let ([i (zext u64 (field out count))] [one : u64 1])
    (when (< rc 64) (set-field! out skip (bitor (field out skip) (shl one rc))))
    (when (and (< i 32) (< lc nl))
      (let* ([l (slice-ref left lc)] [aff (field l aff)] [coll (field l coll)]
             [al (comparison-aff aff)] [ar (comparison-aff (field r aff))])
        (with-view #:mut ([pairs out -> pairs])
          (array-set! pairs i (SqlJoinPair (trunc i32 lc) (trunc i32 rc) coll
                                         (bv-comparison-affinity al ar)
                                         (bv-comparison-affinity ar al))))
        (when (or (>= i 16) (not (can-qualify? slab left nl r))) (set-field! out fast #f))
        (when (and (< (field out pk-match) 0) (>= pk 0) (= rc (zext u64 pk))
                   (= coll (field r coll)) (or (= aff AFF_INTEGER) (= aff AFF_NUMERIC)))
          (set-field! out pk-match (trunc i32 i)))
        (set-field! out count (trunc i32 (+! i 1)))))))

;; The nested-loop and materialized executors accept up to 32 keys. Schema
;; expansion still needs the full duplicate mask for all 64 table columns.
(define-fn (sql-join-layout! [s : (Ref SqlJoinNames)] [natural : bool] [bounded : bool]
                             [pk : i32] [out : (Mut SqlJoinLayout)]) -> Unit
  (mut-set! out (SqlJoinLayout (array-repeat (SqlJoinPair 0 0 0 0 0) 32) 0 0 0 -1 -1 #t))
  (with-view ([slab s -> slab] [ls s -> left] [rs s -> right] [us s -> using])
    (let-view ([(left nl) (vec-slice ls)] [(right nr) (vec-slice rs)] [(names nu) (vec-slice us)])
      (if natural
          (for-index ([rc nr])
            (when (or (not bounded) (< (field out count) 32))
              (let* ([r (slice-ref right rc)] [lc (first-column slab left nl (field r name))])
                (when (< lc nl) (record-pair! out slab left nl lc rc r pk)))))
          (for-index ([i nu])
            (when (and (< (field out missing) 0) (or (not bounded) (< (field out count) 32)))
              (let* ([name (slice-ref names i)]
                     [lc (first-column slab left nl name)]
                     [rc (first-column slab right nr name)])
                (if (and (< lc nl) (< rc nr))
                    (record-pair! out slab left nl lc rc (slice-ref right rc) pk)
                    (set-field! out missing (trunc i32 i)))))))))
  (set-field! out omitted (trunc i32 (popcnt (field out skip))))
  (when (or (= (field out count) 0) (>= (field out missing) 0)) (set-field! out fast #f)))

(define-fn (sql-join-map! [skip : u64] [left : i32] [out : (Mut (Slice i32 n))] [n : u64]) -> i32
  (when (or (< left 0) (> (zext u64 left) n) (> n #x7fffffff)) (return -1))
  (let ([nl (zext u64 left)] [one : u64 1])
    (loop ([i : u64 0] [k : u64 0])
      (if (< i n)
          (let ([r (if (< i nl) 64 (- i nl))])
            (cond [(and (< r 64) (!= (bitand skip (shl one r)) 0)) (recur (+! i 1) k)]
                  [(>= k n) -1]
                  [else (slice-set! out k (trunc i32 i)) (recur (+! i 1) (+ k 1))]))
          (trunc i32 k)))))

;; Restore the FROM-clause order after join reordering. Check that the
;; source indices are a permutation and the widths cover exactly the row.
(define-fn (sql-restore-columns! [order : (Ref (Slice i32 n))] [widths : (Ref (Slice i32 n))] [n : u64]
                                 [out : (Mut (Slice i32 m))] [m : u64]) -> bool
  (when (or (> n 64) (> m #x7fffffff)) (return #f))
  (let ([starts (array-repeat (zext u64 0) 64)] [counts (array-repeat (zext u64 0) 64)]
        [one : u64 1])
    (var [seen : u64 0])
    (var [end : u64 0])
    (for-index ([i n])
      (let ([j (zext u64 (slice-ref order i))] [w (zext u64 (slice-ref widths i))])
        (when (or (>= j n) (>= j 64) (> end m) (> w (- m end))) (return #f))
        (let ([bit (shl one j)])
          (when (!= (bitand seen bit) 0) (return #f))
          (set! seen (bitor seen bit)))
        (array-set! starts j end)
        (array-set! counts j w)
        (set! end (+ end w))))
    (when (!= end m) (return #f))
    (var [k : u64 0])
    (for-index ([j n])
      (let ([start (array-ref starts j)] [count (array-ref counts j)])
        (for-index ([i count])
          (let ([dst k])
            (when (>= dst m) (return #f))
            (slice-set! out dst (trunc i32 (+ start i)))
            (set! k (+! dst 1))))))
    #t))

;; The right operand is a plain column. Its implicit collation has
;; strength one. Ties go to the syntactically first operand, independent
;; of join order. A numeric probe cannot use a nonnumeric index because
;; SQLite would convert the indexed value before comparing.
(define-struct SqlJoinLookup #:layout c
  [column : i32] [width : i32] [coll : u8] [sound : bool] [unique : bool]
  [fanout : f64] [selected : f64])

(define-fn (sql-join-lookup! [s : (Mut SqlJoinLookup)] [column : i32]
                            [aff-l : u8] [coll-l : u8] [strength : i32]
                            [aff-r : u8] [coll-r : u8] [right-first : bool]) -> Unit
  (let ([left (or (> strength 1) (and (= strength 1) (not right-first)))]
        [sound (or (bv-aff-is-num? aff-r) (not (bv-aff-is-num? aff-l)))])
    (mut-set! s (SqlJoinLookup column 0 (if left coll-l coll-r) sound #f -1.0 0.0))))

;; An index can inform the cost model even when it cannot serve a
;; lookup. Keep its fanout separate from that of the best usable key.
(define-fn (sql-join-candidate! [s : (Mut SqlJoinLookup)] [fanout : f64]
                               [width : i32] [coll : u8] [unique : bool]) -> bool
  (when (or (<= width 0) (> width 16) (not (f>= fanout 0.0))) (return #f))
  (when (or (f< (field s fanout) 0.0) (f< fanout (field s fanout)))
    (set-field! s fanout fanout))
  (when (or (not (field s sound)) (!= coll (field s coll))) (return #f))
  (let ([take (cond [(= (field s width) 0) #t]
                    [(f!= fanout (field s selected)) (f< fanout (field s selected))]
                    [(!= unique (field s unique)) unique]
                    [else (< width (field s width))])])
    (when take
      (set-field! s width width)
      (set-field! s unique unique)
      (set-field! s selected fanout))
    take))

;; Projection expansion is shared by materialized and streaming SELECTs.
;; A star records the exact physical slot, including duplicate column
;; names. An explicit name resolves to the first visible match in scope.
(define-struct ProjectionInput [table : Name] [column : Name] [hidden : bool])
(define-struct SqlProjectionSlot #:layout c
  [item : i32] [source : i32] [direct : i32])
(define-struct SqlProjection #:layout c
  [slab : Bytes] [inputs : (Vec ProjectionInput)] [slots : (Vec SqlProjectionSlot)]
  [items : i32] [has-rowid : bool])

(define-fn (sql-projection [nc : u64] [ni : u64] [has-rowid : bool]) -> SqlProjection
  (SqlProjection (bytes-empty) (vec-with-cap #:types (ProjectionInput) nc)
                 (vec-with-cap #:types (SqlProjectionSlot) ni) 0 has-rowid))

(define-fn (sql-projection-input! [s : (Mut SqlProjection)]
                                  [table : (Ref (Slice u8 nt))] [nt : u64] [qualified : bool]
                                  [col : (Ref (Slice u8 nc))] [nc : u64] [named : bool]
                                  [hidden : bool]) -> Unit
  (with-view #:mut ([slab s -> slab] [inputs s -> inputs])
    (vec-push! inputs (ProjectionInput (save-name! slab table nt qualified)
                                       (save-name! slab col nc named) hidden))))

;; Direct slots use -1 to compile a scalar expression and -2 for the
;; input rowid. A real column shadows its rowid alias. Multiple hidden
;; rowids defer to expression resolution for the ambiguity diagnostic.
(define-fn (projection-direct [slab : (Ref Bytes)]
                              [inputs : (Ref (Slice ProjectionInput n))] [n : u64]
                              [table : Name] [col : Name] [rowid : bool] [has-rowid : bool]) -> i32
  (unless (field col present) (return -1))
  (var [hidden : i32 -1])
  (var [ambiguous : bool #f])
  (var [scope : bool (not (field table present))])
  (for-index ([i n])
    (let ([c (slice-ref inputs i)])
      (when (or (not (field table present)) (same-name? slab table (field c table)))
        (set! scope #t)
        (when (same-name? slab col (field c column)) (return (trunc i32 i)))
        (when (and rowid (field c hidden))
          (when (>= hidden 0) (set! ambiguous #t))
          (set! hidden (trunc i32 i))))))
  (cond [ambiguous -1] [(>= hidden 0) hidden] [(and rowid has-rowid scope) -2] [else -1]))

(define-fn (projection-expand! [slab : (Ref Bytes)] [cols : (Ref (Slice ProjectionInput n))]
                               [n : u64] [slots : (Mut (Vec SqlProjectionSlot))]
                               [item : i32] [star : bool] [label : Name] [name : Name]
                               [rowid : bool] [has-rowid : bool]) -> i32
  (let ([before (vec-len slots)] [qualified (field label present)])
    (when (or (> n #x7fffffff) (> before #x7fffffff)) (return -2))
    (if star
        (begin
          (for-index ([i n])
            (let ([c (slice-ref cols i)])
              (when (and (not (field c hidden))
                         (or (not qualified) (same-name? slab label (field c table))))
                (when (= (vec-len slots) #x7fffffff) (return -2))
                (vec-push! slots (SqlProjectionSlot item (trunc i32 i) (trunc i32 i))))))
          (when (and qualified (= before (vec-len slots))) (return -1)))
        (let ([direct (projection-direct slab cols n label name rowid has-rowid)])
          (when (= before #x7fffffff) (return -2))
          (vec-push! slots (SqlProjectionSlot item -1 direct))))
    (trunc i32 (vec-len slots))))

;; Return the expanded width, -1 for a missing qualified star or -2
;; when the result would not fit the signed column indices in the ABI.
(define-fn (sql-projection-item! [s : (Mut SqlProjection)] [star : bool]
                                 [table : (Ref (Slice u8 nt))] [nt : u64] [qualified : bool]
                                 [col : (Ref (Slice u8 nc))] [nc : u64] [named : bool]
                                 [rowid : bool]) -> i32
  (let ([item (field s items)] [has-rowid (field s has-rowid)])
    (when (= item #x7fffffff) (return -2))
    (set-field! s items (+ item 1))
    (with-view #:mut ([slab s -> slab] [inputs s -> inputs] [slots s -> slots])
      (let* ([label (save-name! slab table nt qualified)] [name (save-name! slab col nc named)])
        (let-view ([(cols n) (vec-slice inputs)])
          (projection-expand! slab cols n slots item star label name rowid has-rowid))))))

(define-fn (sql-projection-slot! [s : (Ref SqlProjection)] [i : u64]
                                 [out : (Mut SqlProjectionSlot)]) -> bool
  (with-view ([v s -> slots])
    (let-view ([(slots n) (vec-slice v)])
      (if (< i n) (begin (mut-set! out (slice-ref slots i)) #t) #f))))
