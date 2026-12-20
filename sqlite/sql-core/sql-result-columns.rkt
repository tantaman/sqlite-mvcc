#lang bedrock

;; Ordinary result sets own their column descriptors and both nullable
;; names. Plan arenas lend separate storage.
(require bedrock/std/vec bedrock/std/cstring
         (only-in "../common/bytes.rkt" Bytes bytes-empty bytes-len bytes-push! bytes-append-slice! bytes-slice)
         (only-in "sql-order.rkt" SqlOrderMoves SqlRowSwap sql-order-next!)
         (only-in "sql-plan-columns.rkt" sql-restore-columns!)
         (only-in "sql-results.rkt" SqlResultColumn SqlResultRows)
         (only-in "sql-collation.rkt" SqlCollations sql-field-collation)
         (only-in "sql-table.rkt" SqlTable SqlField)
         (only-in "../grammar/sql-parser-ast.rkt" AFF_INTEGER COLL_BINARY))
(provide SqlResultColumns sql-columns-init! sql-columns-drop!
         sql-columns-cte! sql-columns-clear! sql-columns-restore!
         sql-column-name! sql-columns-qualify! sql-column-set! sql-columns-table! sql-columns-copy!
         SqlStmtColMeta SqlStmtMeta
         sql-stmt-meta-new sql-stmt-meta-push! sql-stmt-meta-set-name! sql-stmt-meta-clear!
         SqlScanRow SqlScanCollector
         sql-scan-collector-new sql-scan-collector-push! sql-scan-collector-clear!)

(define-struct SqlResultColumns #:layout c [values : (BoxedSlice SqlResultColumn)])

(define-fn (empty-column) -> SqlResultColumn
  (SqlResultColumn (cstring-null) (cstring-null) 0 0 #f #f))

(define-fn (sql-columns-init! [s : (Mut SqlResultColumns)] [n : u64]) -> Unit
  ;; A zero-column scope still has a descriptor allocation. The evaluator
  ;; distinguishes that scope from a missing one by its storage address.
  (let ([cols (vec-with-cap #:types (SqlResultColumn) (max n 1))])
    (for-index ([_i n])
      (vec-push! cols (empty-column)))
    (set-field! s values (vec-into-boxed-slice cols))))

(define-fn (sql-columns-drop! [s : (Mut SqlResultColumns)]) -> Unit
  (set-field! s values (vec-into-boxed-slice (vec-new #:types (SqlResultColumn)))))

(define-fn (sql-column-name! [cols : (Mut (Slice SqlResultColumn n))] [n : u64]
                             [i : u64]
                             [name : (Ref (Slice u8 len))] [len : u64] [present : bool]) -> bool
  (and (< i n)
       (let-view #:mut ([c (slice-at cols i)])
         (set-field! c name (if present (cstring-copy name len) (cstring-null)))
         #t)))

(define-fn (sql-columns-qualify! [cols : (Mut (Slice SqlResultColumn n))] [n : u64]
                                 [label : (Ref (Slice u8 len))] [len : u64] [view : bool]) -> Unit
  (for-index ([i n])
    (let-view #:mut ([c (slice-at cols i)])
      (set-field! c table (cstring-copy label len))
      (when view
        (set-field! c rowid #f)
        (set-field! c hidden #f)))))

;; CTE references have a fresh qualifier and no exposed rowid. Cached
;; EXISTS plans keep these same owners in their inline column array.
(define-fn (sql-columns-cte! [dst : (Mut (Slice SqlResultColumn n))]
                             [src : (Ref (Slice SqlResultColumn n))] [n : u64]
                             [label : (Ref (Slice u8 len))] [len : u64]) -> Unit
  (for-index ([i n])
    (let-view ([c (slice-at src i)])
      (with-view ([name c -> name])
        (let-view #:mut ([d (slice-at dst i)])
          (mut-set! d (SqlResultColumn (cstring-copy label len) (cstring-clone name)
                                       (field c affinity) (field c collation) #f #f)))))))

(define-fn (sql-columns-clear! [cols : (Mut (Slice SqlResultColumn n))] [n : u64]) -> Unit
  (for-index ([i n])
    (let-view #:mut ([c (slice-at cols i)]) (mut-set! c (empty-column)))))

;; Copy a borrowed plan or projection descriptor before its arena closes.
(define-fn (sql-column-set! [cols : (Mut (Slice SqlResultColumn n))] [n : u64] [i : u64]
                            [table : (Ref (Slice u8 t))] [t : u64] [has-table : bool]
                            [name : (Ref (Slice u8 m))] [m : u64] [has-name : bool]
                            [affinity : u8] [collation : u8] [rowid : bool] [hidden : bool]) -> bool
  (and (< i n)
       (let-view #:mut ([c (slice-at cols i)])
         (mut-set! c (SqlResultColumn (if has-table (cstring-copy table t) (cstring-null))
                                      (if has-name (cstring-copy name m) (cstring-null))
                                      affinity collation rowid hidden))
         #t)))

;; Schema names include a trailing zero. Keep only the identifier prefix
;; when building a fresh terminated owner for this result.
(define-fn (field-column [r : (Ref SqlCollations)] [f : (Ref SqlField)] [label : (Ref (Slice u8 len))] [len : u64])
  -> SqlResultColumn
  (with-view ([name f -> name])
    (let-view ([(id size) (bytes-slice name)])
      (let ([text (if (> size 0)
                      (let-view ([s (sub-slice id 0 (- size 1))])
                        (cstring-copy s (- size 1)))
                      (cstring-null))])
        (SqlResultColumn (cstring-copy label len) text (field f affinity)
                         (sql-field-collation r f) (field f is-int-pk) #f)))))

;; Validate the entire table and optional hidden rowid span first.
(define-fn (sql-columns-table! [cols : (Mut (Slice SqlResultColumn n))] [n : u64] [start : u64]
                               [table : (Ref SqlTable)] [label : (Ref (Slice u8 len))] [len : u64]
                               [hidden : bool] [r : (Ref SqlCollations)]) -> bool
  (with-view ([fields table -> cols])
    (let-view ([(xs m) (vec-slice fields)])
      (and (<= start n) (<= m (- n start)) (or (not hidden) (< m (- n start)))
           (begin
             (for-index ([i m])
               (let ([dst (+ start i)])
                 (when (< dst n)
                   (let-view ([f (slice-at xs i)])
                     (let-view #:mut ([c (slice-at cols dst)])
                       (mut-set! c (field-column r f label len)))))))
             (when hidden
               (let ([dst (+ start m)])
                 (when (< dst n)
                   (let-view #:mut ([c (slice-at cols dst)])
                     (mut-set! c (SqlResultColumn (cstring-copy label len) (cstring-null)
                                                  AFF_INTEGER COLL_BINARY #f #t))))))
             #t)))))

(define-fn (skip-column? [skip : u64] [i : u64]) -> bool
  (and (< i 64) (!= (bitand skip (shl 1 i)) 0)))

;; Join descriptors own independent names. NATURAL and USING omit selected
;; right columns. Validate the destination extent before replacing any slot.
(define-fn (sql-columns-copy! [dst : (Mut (Slice SqlResultColumn n))] [n : u64] [start : u64]
                              [src : (Ref (Slice SqlResultColumn m))] [m : u64] [skip : u64]) -> bool
  (var [count : u64 m])
  (when (!= skip 0)
    (for-index ([i (min m 64)])
      (when (skip-column? skip i) (set! count (- count 1)))))
  (when (or (> start n) (> count (- n start))) (return #f))
  (var [next : u64 start])
  (for-index ([i m])
    (unless (skip-column? skip i)
      (let ([j next])
        (when (>= j n) (return #f))
        (let-view ([c (slice-at src i)])
          (with-view ([table c -> table] [name c -> name])
            (let-view #:mut ([d (slice-at dst j)])
              (mut-set! d (SqlResultColumn (cstring-clone table) (cstring-clone name)
                                           (field c affinity) (field c collation)
                                           (field c rowid) (field c hidden))))))
        (set! next (+! j 1)))))
  #t)

;; A join permutation rearranges descriptors and each row identically.
;; Derive its swap sequence once using the same cycle walker as ORDER BY.
(define-fn (column-swaps! [swaps : (Mut (Vec SqlRowSwap))]
                          [order : (Ref (Slice i32 n))] [widths : (Ref (Slice i32 n))]
                          [n : u64] [m : u64]) -> bool
  (when (or (> n 64) (> m #x7fffffff)) (return #f))
  (let ([ids (vec-with-cap #:types (u64) m)])
    (let ([valid (with-arena (a)
                   (let ([tmp (arena-alloc-slice a m (trunc i32 0))])
                     (let-view #:mut ([xs (in-deref tmp)])
                       (and (sql-restore-columns! order widths n xs m)
                            (begin
                              (for-index ([i m]) (vec-push! ids (zext u64 (slice-ref xs i))))
                              #t)))))])
      (and valid
           (let ([moves (SqlOrderMoves ids 0 0 #t)] [pair (SqlRowSwap 0 0)])
             (loop ()
               (let ([rc (sql-order-next! moves pair)])
                 (cond [(= rc 0) #t] [(< rc 0) #f]
                       [else (vec-push! swaps pair) (recur)]))))))))

(define-fn (apply-swaps! #:forall (T) [data : (Mut (BoxedSlice T))]
                         [swaps : (Ref (Slice SqlRowSwap n))] [n : u64]) -> bool
  (loop ([i : u64 0])
    (or (>= i n)
        (let ([pair (slice-ref swaps i)])
          (and (boxed-slice-swap! data (field pair a) (field pair b))
               (recur (+ i 1)))))))

;; Check every row before the first swap. Invalid dimensions leave the
;; schema and rows in the same order, with all their values still owned.
(define-fn (sql-columns-restore! [schema : (Mut SqlResultColumns)] [s : (Mut SqlResultRows)]
                                [order : (Ref (Slice i32 n))] [widths : (Ref (Slice i32 n))]
                                [n : u64]) -> bool
  (with-view #:mut ([cols schema -> values] [rows s -> rows])
    (let ([m (boxed-slice-len cols)] [swaps (vec-new #:types (SqlRowSwap))])
      (and (column-swaps! swaps order widths n m)
           (let-view ([(xs count) (vec-slice rows)])
             (loop ([i : u64 0])
               (or (>= i count)
                   (and (let-view ([row (slice-at xs i)])
                          (with-view ([cells row -> values]) (= (boxed-slice-len cells) m)))
                        (recur (+ i 1))))))
           (let-view ([(pairs len) (vec-slice swaps)] [(xs count) (vec-mut-slice rows)])
             (and (apply-swaps! cols pairs len)
                  (loop ([i : u64 0])
                    (or (>= i count)
                        (and (let-view #:mut ([row (slice-at xs i)])
                               (with-view #:mut ([cells row -> values])
                                 (apply-swaps! cells pairs len)))
                             (recur (+ i 1)))))))))))

;; ============================================================================
;; Prepared Statement Column Origin Metadata (`SqlStmtMeta`)
;; ============================================================================

;; Matches `StmtColMeta` in `sqlite/engine/types.brk` bit-for-bit.
(define-struct SqlStmtColMeta #:layout c
  [name        : CString]
  [decl-type   : CString]
  [db-name     : CString]
  [table-name  : CString]
  [origin-name : CString])

(define-struct SqlStmtMeta #:layout c
  [items : (Vec SqlStmtColMeta)])

(define-fn (sql-stmt-meta-new) -> SqlStmtMeta
  (SqlStmtMeta (vec-new #:types (SqlStmtColMeta))))

(define-fn (sql-stmt-meta-push! [m : (Mut SqlStmtMeta)]
                                [name : (Ref (Slice u8 nl))] [nl : u64] [has-name : bool]
                                [decl : (Ref (Slice u8 dl))] [dl : u64] [has-decl : bool]
                                [dbn  : (Ref (Slice u8 bl))] [bl : u64] [has-db   : bool]
                                [tbl  : (Ref (Slice u8 tl))] [tl : u64] [has-tbl  : bool]
                                [orig : (Ref (Slice u8 ol))] [ol : u64] [has-orig : bool]) -> Unit
  (let ([c-name (if has-name (cstring-copy name nl) (cstring-null))]
        [c-decl (if (and has-decl (> dl 0)) (cstring-copy decl dl) (cstring-null))]
        [c-db   (if has-db   (cstring-copy dbn bl)  (cstring-null))]
        [c-tbl  (if has-tbl  (cstring-copy tbl tl)  (cstring-null))]
        [c-orig (if has-orig (cstring-copy orig ol) (cstring-null))])
    (vec-push! (field m items) (SqlStmtColMeta c-name c-decl c-db c-tbl c-orig))))

(define-fn (sql-stmt-meta-set-name! [m : (Mut SqlStmtMeta)] [idx : u64]
                                    [name : (Ref (Slice u8 nl))] [nl : u64]
                                    [has-name : bool]) -> bool
  (use-view #:mut [items m -> items])
  (use-view #:mut [(xs n) (vec-mut-slice items)])
  (if (< idx n)
      (begin
        (use-view #:mut [slot (slice-at xs idx)])
        (set-field! slot name (if has-name (cstring-copy name nl) (cstring-null)))
        #t)
      #f))

(define-fn (sql-stmt-meta-clear! [m : (Mut SqlStmtMeta)]) -> Unit
  (set-field! m items (vec-new #:types (SqlStmtColMeta))))

;; ============================================================================
;; Checked B+Tree Range Scan Collector (`SqlScanCollector`)
;; ============================================================================

;; Matches `ScanRow` in `sqlite/engine/types.brk` bit-for-bit.
(define-struct SqlScanRow #:layout c
  [key : i64]
  [off : u64]
  [len : u64])

(define-struct SqlScanCollector #:layout c
  [rows : (Vec SqlScanRow)]
  [data : Bytes])

(define-fn (sql-scan-collector-new) -> SqlScanCollector
  (SqlScanCollector (vec-new #:types (SqlScanRow)) (bytes-empty)))

(define-fn (sql-scan-collector-push! [sc : (Mut SqlScanCollector)] [key : i64]
                                     [val : (Ref (Slice u8 vlen))] [vlen : u64]) -> Unit
  (use-view #:mut [data sc -> data] [rows sc -> rows])
  (let ([off (bytes-len data)])
    (when (> vlen 0)
      (bytes-append-slice! data val vlen))
    (bytes-push! data 0)
    (vec-push! rows (SqlScanRow key off vlen))))

(define-fn (sql-scan-collector-clear! [sc : (Mut SqlScanCollector)]) -> Unit
  (set-field! sc rows (vec-new #:types (SqlScanRow)))
  (set-field! sc data (bytes-empty)))
