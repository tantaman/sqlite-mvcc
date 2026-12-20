#lang bedrock

;; Prepared UPDATE can only change non-key columns using row-local
;; expressions. Run integer programs while the cursor holds a record.
;; For other expressions pause on a private old-row view and resume once
;; the engine has supplied all right-hand sides. No evaluator callback
;; borrows the transaction or keeps a cursor's leaf alive.
(require bedrock/std/vec bedrock/std/optional-box "../common/bytes.rkt" "../storage/mvcc.rkt" "../storage/btree.rkt" "../storage/kbtree.rkt" "../runtime/volcano-expr.rkt"
         (only-in "../format/repl-format.rkt" REPL_OP_UPDATE)
         "../sql-rows/sql-write-rows.rkt" "../sql-rows/sql-write-index.rkt"
         "sql-write-int.rkt" "../sql-rows/sql-write-record.rkt" "../sql-rows/sql-write-check.rkt"
         "../sql-rows/sql-write-target.rkt" (only-in "../sql-rows/sql-write-bulk.rkt" WriteInterrupted)
         (only-in "../sql-core/sql-tree.rkt" SqlExpr)
         (only-in "../storage/storage-io.rkt" sqlite_io_peek_page_err)
         (only-in "../grammar/sql-parser-ast.rkt" CONFLICT_ABORT))

(provide SqlUpdate sql-update-new sql-update-release! sql-update-invalid
         sql-update-reset-invalid! sql-update-reset-table! sql-update-reset-index!
         sql-update-table! sql-update-index! sql-update-next! sql-update-value!
         sql-update-assign! sql-update-changes)

;; Status 1 requests an expression row. A negative SQLite error is final.
(define-struct UpdateWork #:layout c
  [status : i32] [private : bool] [inputs : u64] [visits : u64] [changes : i64]
  [source : Bytes] [row : BvRowBuf] [cells : (Vec BvCell)])

;; Mode 0 is exhausted, 1 a single primary key, 2 a table cursor and 3
;; a key-only DML index cursor with a buffered rowid batch.
(define-struct UpdateBatch #:layout c
  [rids : (Array i64 256)] [pos : u64] [len : u64])

(define-struct SqlUpdate #:layout c
  [mode : i32] [id : i64] [table : TxTableCursor] [index : TxIndexCursor]
  [batch : UpdateBatch] [work : UpdateWork])

(define-fn (sql-update-new [plan : (Ref SqlWriteIndexes)]) -> SqlUpdate
  (let* ([width (zext u64 (field (field plan table) ncols))]
         [ok (and (> width 0) (<= width 64))]
         [w (if ok width 0)]
         [cells (vec-with-cap #:types (BvCell) w)])
    (for-index ([i w]) (vec-push! cells (bv-cell-null)))
    (SqlUpdate 0 0 (tx-table-cursor-empty) (tx-index-cursor-empty)
      (UpdateBatch (array-repeat (zext i64 0) 256) 0 0)
      (UpdateWork (if ok 0 -11) #f 0 0 0
                  (bytes-empty) (bv-rowbuf-new w) cells))))

(define-fn (sql-update-release! [s : (Mut SqlUpdate)]) -> Unit
  (let ([m (field s mode)])
    (set-field! s mode 0)
    (when (= m 2) (set-field! s table (tx-table-cursor-empty)))
    (when (= m 3)
      (with-view #:mut ([b s -> batch])
        (set-field! b pos 0)
        (set-field! b len 0))
      (set-field! s index (tx-index-cursor-empty))))
  (with-view #:mut ([w s -> work])
    (when (with-view ([src w -> source]) (> (bytes-len src) 65536))
      (set-field! w source (bytes-empty)))
    (with-view #:mut ([row w -> row])
      (when (with-view ([sl row -> slab]) (> (bytes-len sl) 65536))
        (set-field! row slab (bytes-empty))))))

(define-fn (reset-for-run! [s : (Mut SqlUpdate)] [plan : (Ref SqlWriteIndexes)]) -> Unit
  (let ([width (zext u64 (field (field plan table) ncols))]
        [m (field s mode)])
    (set-field! s mode 0)
    (set-field! s id 0)
    (when (= m 2) (set-field! s table (tx-table-cursor-empty)))
    (when (= m 3)
      (with-view #:mut ([b s -> batch])
        (set-field! b pos 0)
        (set-field! b len 0))
      (set-field! s index (tx-index-cursor-empty)))
    (with-view #:mut ([w s -> work])
      (set-field! w status (if (and (> width 0) (<= width 64)) 0 -11))
      (set-field! w private #f)
      (set-field! w inputs 0)
      (set-field! w visits 0)
      (set-field! w changes 0))))

(define-fn (sql-update-reset-invalid! [s : (Mut SqlUpdate)] [plan : (Ref SqlWriteIndexes)]) -> Unit
  (reset-for-run! s plan)
  (set-field! s mode -11))

(define-fn (sql-update-invalid [plan : (Ref SqlWriteIndexes)]) -> SqlUpdate
  (let ([s (sql-update-new plan)])
    (set-field! s mode -11)
    s))

(define-fn (sql-update-reset-table! [s : (Mut SqlUpdate)] [plan : (Ref SqlWriteIndexes)]
                                    [tx : (Mut TxState)] [lo : i64] [hi : i64]
                                    [point : bool]) -> Unit
  (reset-for-run! s plan)
  (let ([tid (field (field plan table) table-id)])
    (when (= (field (field s work) status) 0)
      (cond
        [point
         (set-field! s mode (if (= lo hi) 1 -11))
         (set-field! s id lo)]
        [(<= lo hi)
         (handle
           (begin
             (set-field! s table (tx-table-cursor-open tx tid lo hi 0 #f))
             (set-field! s mode 2))
           [(TableNotFound) (set-field! s mode -1)])]))))

(define-fn (sql-update-table! [plan : (Ref SqlWriteIndexes)] [tx : (Mut TxState)]
                              [lo : i64] [hi : i64] [point : bool]) -> SqlUpdate
  (let ([s (sql-update-new plan)])
    (sql-update-reset-table! s plan tx lo hi point)
    s))

(define-fn (sql-update-reset-index! [s : (Mut SqlUpdate)] [plan : (Mut SqlWriteIndexes)]
                                    [tx : (Mut TxState)] [slot : u64] [point : bool] [tag : i32]
                                    [ai : i64] [a : (Ref (Slice u8 n))] [n : u64]
                                    [bi : i64] [b : (Ref (Slice u8 m))] [m : u64]) -> Unit
  (reset-for-run! s plan)
  (let* ([lookup (sql-write-lookup-into! plan slot point tag ai a n bi b m)]
         [iid (field lookup id)] [status (field lookup status)])
    (if (<= status 0)
        (set-field! s mode status)
        (handle
          (with-view ([lo plan -> lo] [hi plan -> hi])
            (if (field lookup unique-point)
                (match (tx-idx-unique-probe tx iid lo hi)
                  [(KNoEntry) (void)]
                  [(KSomeEntry id _key) (set-field! s mode 1) (set-field! s id id)])
                (begin
                  (set-field! s index (tx-index-cursor-open-dml tx iid lo hi))
                  (set-field! s mode 3))))
          [(TableNotFound) (set-field! s mode -1)]))))

(define-fn (sql-update-index! [plan : (Ref SqlWriteIndexes)] [tx : (Mut TxState)]
                              [slot : u64] [point : bool] [tag : i32]
                              [ai : i64] [a : (Ref (Slice u8 n))] [n : u64]
                              [bi : i64] [b : (Ref (Slice u8 m))] [m : u64]) -> SqlUpdate
  (let* ([s (sql-update-new plan)]
         [lookup (sql-write-lookup plan slot point tag ai a n bi b m)]
         [iid (field lookup id)] [status (field lookup status)])
    (if (<= status 0)
        (set-field! s mode status)
        (handle
          (with-view ([lo lookup -> lo] [hi lookup -> hi])
            (if (field lookup unique-point)
                (match (tx-idx-unique-probe tx iid lo hi)
                  [(KNoEntry) (void)]
                  [(KSomeEntry id _key) (set-field! s mode 1) (set-field! s id id)])
                (begin
                  (set-field! s index (tx-index-cursor-open-dml tx iid lo hi))
                  (set-field! s mode 3))))
          [(TableNotFound) (set-field! s mode -1)]))
    s))

(define-fn (sql-update-changes [s : (Ref SqlUpdate)]) -> i64
  (field (field s work) changes))

(define-fn (poll! [w : (Mut UpdateWork)]) -> bool
  #:effects (WriteInterrupted)
  (let ([i (field w visits)])
    (when (= (bitand i 255) 0)
      (cond
        [(!= (sqlite_io_peek_page_err) 0) (set-field! w status -1)]
        [(perform WriteInterrupted) (set-field! w status -9)]))
    (set-field! w visits (+ i 1))
    (= (field w status) 0)))

(define-fn (visit! [w : (Mut UpdateWork)] [tx : (Mut TxState)] [tm : (Ref BvTableMeta)]
                   [expr : (Ref SqlWriteExpr)] [col : u64] [view : (Mut SqlWriteView)]
                   [id : i64] [buf : (Ref Bytes)] [off : u64] [len : u64] [private : bool]) -> i32
  (let ([cap (bytes-len buf)] [width (zext u64 (field tm ncols))])
    (when (or (> off cap) (> len (- cap off))) (return -11))
    (when (< col width)
      (let ([rc (with-view #:mut ([cells w -> cells])
                  (let-view #:mut ([(cs cap) (vec-mut-slice cells)])
                    (let-view ([(data n) (bytes-slice buf)])
                      (if (and (<= off n) (<= len (- n off)))
                          (let-view ([rec (sub-slice data off len)])
                            (sql-write-update-buf! tx (field tm table-id) id rec len (field tm int-pk-col)
                                                   width col expr private cs cap))
                          -11))))])
        (when (= rc 0) (set-field! w changes (+ (field w changes) 1)))
        (when (!= rc 1) (return (sql-write-error tx rc)))))
    (set-field! w private private)
    (set-field! w inputs 0)
    (with-view #:mut ([row w -> row])
      (if (and (= (bv-decode-table-row! tm id buf off len #xffffffffffffffff #t row) 0)
               (sql-write-publish! view row)) 1 -11))))

;; Primary and secondary probes may find a private log entry. Reuse a
;; scratch buffer across keys and release the read before writing.
(define-fn (visit-id! [w : (Mut UpdateWork)] [tx : (Mut TxState)] [tm : (Ref BvTableMeta)]
                      [expr : (Ref SqlWriteExpr)] [col : u64] [view : (Mut SqlWriteView)]
                      [id : i64]) -> i32
  (let ([src (replace-field! w source (bytes-empty))])
    (bytes-clear! src)
    (let* ([how
            (handle
              (handle
                (tx-get-span-source tx (field tm table-id) id)
                [(EmitValSpan buf off len)
                 (let-view ([(s n) (bytes-slice buf)])
                   (unless (and (<= off n) (<= len (- n off))) (perform Corrupt))
                   (let-view ([rec (sub-slice s off len)]) (bytes-append-slice! src rec len)))])
              [(TableNotFound) -1] [(Corrupt) -11])]
           [rc (if (> how 0) (visit! w tx tm expr col view id src 0 (bytes-len src) (= how 2)) how)])
      (set-field! w source src)
      rc)))

;; Take each argument in assignment order. Slab 0 still names the old
;; row view. Slab 2 holds the newly supplied text, blobs and conversions.
(define-fn (sql-update-value! [s : (Mut SqlUpdate)] [plan : (Ref SqlWriteIndexes)]
                              [targets : (Ref SqlWriteTargets)] [tag : i32] [i : i64] [f : f64]
                              [data : (Ref (Slice u8 n))] [n : u64]) -> bool
  (with-view #:mut ([w s -> work])
    (let ([arg (field w inputs)])
      (when (or (!= (field w status) 1) (>= arg (field targets count)) (>= arg 64)
                (< tag 1) (> tag 5)) (return #f))
      (let ([c (zext u64 (array-ref (field targets cols) arg))])
        (when (or (>= c (field targets width)) (>= c 64)
                  (= c (zext u64 (field targets pk)))
                  (!= (bitand (field plan columns) (shl 1 c)) 0)) (return #f))
        (let ([aff (array-ref (field (field plan table) col-affs) c)])
          (with-view #:mut ([row w -> row])
            (let ([value
                   (with-view #:mut ([slab row -> slab])
                     (sql-assigned-value! slab aff tag i f data n))])
              (bv-rowbuf-set! row c value))))
        (set-field! w inputs (+! arg 1))
        #t))))

(define-fn (sql-update-assign! [s : (Mut SqlUpdate)] [plan : (Ref SqlWriteIndexes)]
                               [targets : (Ref SqlWriteTargets)]
                               [exprs : (Mut (Slice (OptionalBox SqlExpr) count))]
                               [count : u64]) -> i32
  #:effects (WriteExpression)
  (when (!= count (field targets count)) (return -11))
  (sql-write-expressions! exprs count
    (lambda (v data n)
      (sql-update-value! s plan targets (field v tag) (field v i) (field v f) data n))))

(define-fn (same-value? [a : BvCell] [b : BvCell] [old : (Ref Bytes)] [new : (Ref Bytes)]) -> bool
  (let* ([tag (field a tag)] [text (or (= tag 3) (= tag 4))]
         [x : u64 (if text (field a off) 0)] [y : u64 (if text (field b off) 0)]
         [len : u64 (if text (field a len) 0)])
    (let-view ([(p n) (bytes-slice old)] [(q m) (bytes-slice new)])
      (and (= tag (field b tag)) (or (not text) (= len (field b len)))
           (<= x n) (<= y m) (<= len (- n x)) (<= len (- m y))
           (let-view ([lhs (sub-slice p x len)] [rhs (sub-slice q y len)])
             (sql-write-equal? tag (field a ival) (field a fval) lhs len
                               tag (field b ival) (field b fval) rhs len))))))

;; Validate the proposed row before encoding. A repeated unchanged value
;; may skip its write only when it already belongs to this transaction.
(define-fn (assign! [w : (Ref UpdateWork)] [tx : (Mut TxState)] [tid : u32]
                    [targets : (Ref SqlWriteTargets)] [view : (Ref SqlWriteView)]
                    [error-col : (Mut u64)] [error-tag : (Mut i32)]) -> i32
  (let ([width (field targets width)])
    (when (or (!= (field w inputs) (field targets count)) (!= (field view width) width)
              (> width 64) (!= (field view id) (field (field w row) rowid))) (return -11))
    (with-view ([row w -> row] [old view -> slab])
      (let ([rc (sql-write-row-check! row targets CONFLICT_ABORT error-col error-tag)])
        (when (!= rc 0) (return (- 0 rc))))
      (when (and (field w private) (not (field tx read-only)))
        (var [same : bool #t])
        (with-view ([new row -> slab])
          (for-index ([i width])
            (when (and same (!= (bitand (field targets mask) (shl 1 i)) 0)
                       (not (same-value? (field (array-ref (field view cells) i) value)
                                         (bv-rowbuf-get row i) old new)))
              (set! same #f))))
        (when same (return 0)))
      (let ([rc (sql-put-row! tx tid row old)])
        (when (= rc 0)
          (let ([empty (bytes-empty)])
            (tx-tag-last-write! tx (REPL_OP_UPDATE) empty)))
        rc))))

(define-fn (sql-update-next! [s : (Mut SqlUpdate)] [plan : (Ref SqlWriteIndexes)] [tx : (Mut TxState)]
                             [targets : (Ref SqlWriteTargets)] [expr : (Ref SqlWriteExpr)] [integer : bool]
                             [view : (Mut SqlWriteView)] [error-col : (Mut u64)] [error-tag : (Mut i32)]) -> i32
  #:effects (WriteInterrupted)
  (let ([mode (field s mode)] [id (field s id)] [width (field targets width)])
    (when (< mode 0) (return mode))
    (when (or (= width 0) (> width 64) (!= width (zext u64 (field (field plan table) ncols)))
              (not (field targets distinct)) (field targets changes-pk)
              (= (field targets count) 0) (> (field targets count) width)
              (!= (bitand (field targets mask) (field plan columns)) 0))
      (return -11))
    (when (= mode 1) (set-field! s mode 0))
    (let* ([col : u64 (if (and integer (field targets int-edit))
                          (zext u64 (array-ref (field targets cols) 0)) 64)]
           [rc : i32
            (with-view ([tm plan -> table])
              (with-view #:mut ([w s -> work] [tc s -> table] [ic s -> index] [b s -> batch])
                (when (= (field w status) 1)
                  (let ([ar (assign! w tx (field tm table-id) targets view error-col error-tag)])
                    (set-field! w status ar)
                    (when (= ar 0) (set-field! w changes (+ (field w changes) 1)))))
                (when (= (field w status) 0)
                  (cond
                    [(= mode 1) (set-field! w status (visit-id! w tx tm expr col view id))]
                    [(= mode 2)
                     (ignore
                       (handle
                         (tx-table-cursor-scan! tc)
                         [(ScanKvSpan key buf off len)
                          (when (poll! w) (set-field! w status (visit! w tx tm expr col view key buf off len #f)))
                          (= (field w status) 0)]))]
                    [(= mode 3)
                     (loop ()
                       (when (= (field w status) 0)
                         (let ([pos (field b pos)] [len (field b len)])
                           (if (< pos len)
                               (if (< pos 256)
                                   (let ([rid (array-ref (field b rids) pos)])
                                     (set-field! b pos (+! pos 1))
                                     (when (poll! w)
                                       (set-field! w status (visit-id! w tx tm expr col view rid)))
                                     (recur))
                                   (set-field! w status -11))
                               (when (tx-index-cursor-valid? ic)
                                 (let ([got (with-view #:mut ([out b -> rids array-slice])
                                              (tx-index-cursor-next-rowids! ic tx out 256))])
                                   (set-field! b pos 0)
                                   (set-field! b len (min got 256))
                                   (if (> got 0)
                                       (recur)
                                       (when (!= (sqlite_io_peek_page_err) 0)
                                         (set-field! w status -1)))))))))]))
                (field w status)))])
      (when (<= rc 0) (sql-update-release! s))
      rc)))
