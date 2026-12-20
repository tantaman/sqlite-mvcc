#lang bedrock

;; Match a snapshot of the children to the changed, pre-update parent
;; keys before applying any actions. A key swap must visit each child
;; only once, even when the replacement key was another parent's old key.
(require bedrock/std/vec "../common/bytes.rkt" "../runtime/volcano-expr.rkt" "../runtime/sql-rows.rkt" "../runtime/sql-sets.rkt"
         "../storage/mvcc.rkt" "../sql-rows/sql-write-scan.rkt" "../sql-rows/sql-write-rows.rkt"
         (only-in "../sql-core/sql-results.rkt" SqlResultRow sql-cell-bytes)
         (only-in "sql-write-candidate.rkt" SqlCandidate sql-candidate-value!)
         (only-in "../sql-core/sql-table.rkt" SqlTable)
         (only-in "sql-write-fk.rkt" SqlFkTarget sql-fk-bind-parent! sql-parent-probe!)
         (only-in "../sql-rows/sql-write-bulk.rkt" WriteInterrupted)
         (only-in "../grammar/sql-parser-ast.rkt" AFF_BLOB AFF_TEXT))

(provide SqlCascade sql-cascade-new sql-cascade-parent! sql-cascade-count
         sql-cascade-scan! sql-cascade-match sql-cascade-still! sql-cascade-still-pk!
         sql-cascade-recheck!
         cascade-replacement sql-cascade-views! sql-cascade-result! sql-cascade-batch! sql-cascade-values!)

(define-struct CascadeRule #:layout c [affinity : u8] [coll : u8])
(define-struct SqlCascade #:layout c
  [width : u64] [expected : u64] [parents : u64] [scanned : bool]
  [column : u64] [changed : bool] [has-null : bool]
  [rules : (Array CascadeRule 16)] [keys : SqlRowSet]
  [indices : (Vec u64)] [matches : (Vec u64)]
  [left : Bytes] [right : Bytes])

(define-fn (sql-cascade-new [aff : (Ref (Slice u8 n))] [coll : (Ref (Slice u8 n))]
                            [n : u64] [parents : u64]) -> SqlCascade
  (let* ([width (if (<= n 16) n 0)]
         [rules (array-repeat (CascadeRule 0 0) 16)]
         [keys (let-view ([cs (sub-slice coll 0 width)])
                 (sql-rowset-new cs width parents))])
    (for-index ([i width])
      (array-set! rules i (CascadeRule (slice-ref aff i) (slice-ref coll i))))
    (SqlCascade width parents 0 #f 0 #f #f rules keys
                (vec-new #:types (u64)) (vec-new #:types (u64))
                (bytes-empty) (bytes-empty))))

;; Each parent contributes a pair of values in the order named by the FK.
;; NULLs cannot be referenced. Equal keys do not generate an action.
(define-fn (sql-cascade-parent! [s : (Mut SqlCascade)]
                                [ta : i32] [ia : i64] [fa : f64]
                                [a : (Ref (Slice u8 n))] [n : u64]
                                [tb : i32] [ib : i64] [fb : f64]
                                [b : (Ref (Slice u8 m))] [m : u64]) -> bool
  #:effects (SqlCollate)
  (let ([i (field s column)] [p (field s parents)] [width (field s width)]
        [expected (field s expected)])
    (when (or (>= i width) (> width 16) (>= p expected)) (return #f))
    (when (= ta (BV_TAG_NULL)) (set-field! s has-null #t))
    (when (and (not (field s changed)) (not (field s has-null)))
      (let* ([coll (field (array-ref (field s rules) i) coll)]
             [cmp (with-view #:mut ([old s -> left] [next s -> right])
                    (bytes-clear! old)
                    (bytes-clear! next)
                    (let ([x (sql-copy-cell! old ta ia fa a n)]
                          [y (sql-copy-cell! next tb ib fb b m)])
                      (sql-key-compare x old y next (OrderRule #f 0 coll))))])
        (set-field! s changed (!= cmp 0))))
    (with-view #:mut ([keys s -> keys]) (sql-rowset-key! keys ta ia fa a n))
    (if (< (+! i 1) width)
        (set-field! s column (+! i 1))
        (let* ([keep (and (field s changed) (not (field s has-null)))]
               [id (with-view #:mut ([keys s -> keys]) (sql-rowset-finish! keys keep))])
          (when (= id -2) (return #f))
          (when (and keep (= id -1))
            (with-view #:mut ([indices s -> indices]) (vec-push! indices p)))
          (set-field! s parents (+! p 1))
          (set-field! s column 0)
          (set-field! s changed #f)
          (set-field! s has-null #f)))
    #t))

;; Lend a cell without retaining a pointer into the source owner. A
;; scalar has no payload even if it was coerced from a text input.
(define-view (cascade-data [v : BvCell] [slab : (Ref Bytes)])
  -> ([data : (Ref (Slice u8 n))] [n : u64] [ok : bool])
  (let* ([text (or (= (field v tag) 3) (= (field v tag) 4))]
         [off : u64 (if text (field v off) 0)] [len : u64 (if text (field v len) 0)])
    (let-view ([(s size) (bytes-slice slab)])
      (if (and (sql-valid-view-cell? v size) (<= off size) (<= len (- size off)))
          (let-view ([bytes (sub-slice s off len)]) (yield bytes len #t))
          (let-view ([empty (sub-slice s 0 0)]) (yield empty 0 #f))))))

;; Deletions borrow an empty slice. Supply an empty view for just the
;; comparison, without enlarging every recursive trigger stack frame.
(define-view (cascade-replacement [views : (Ref (Slice SqlWriteView n))] [n : u64])
  -> [v : (Ref SqlWriteView)]
  (if (> n 0)
      (let-view ([next (slice-at views 0)]) (yield next))
      (let ([empty (sql-write-view-empty)])
        (yield empty))))

;; A deletion has no new key. For REPLACE only NO ACTION compares
;; the conflicting key with the proposed one.
(define-fn (pair! [s : (Mut SqlCascade)] [next : (Ref SqlWriteView)] [col : u64]
                  [tag : i32] [i : i64] [f : f64] [data : (Ref (Slice u8 n))] [n : u64]) -> bool
  #:effects (SqlCollate)
  (let ([width (field next width)])
    (cond
      [(= width 0)
       (let-view ([empty (sub-slice data 0 0)])
         (sql-cascade-parent! s tag i f data n (BV_TAG_NULL) 0 0.0 empty 0))]
      [(or (>= col width) (> width 64)) #f]
      [else
       (let ([v (field (array-ref (field next cells) col) value)])
         (with-view ([slab next -> slab])
           (let-view ([(bytes len valid) (cascade-data v slab)])
             (and valid (sql-cascade-parent! s tag i f data n (field v tag)
                                             (field v ival) (field v fval) bytes len)))))])))

;; Cascades, UPSERT conflicts, and rows reloaded after BEFORE triggers
;; have already been published as sealed snapshots.
(define-fn (sql-cascade-views! [s : (Mut SqlCascade)] [target : (Ref SqlFkTarget)]
                               [old : (Ref SqlWriteView)] [next : (Ref SqlWriteView)]) -> bool
  #:effects (SqlCollate)
  (let ([n (field target width)] [width (field old width)])
    (when (or (= n 0) (> n 16) (!= n (field s width)) (> width 64)
              (and (!= (field next width) 0) (!= (field next width) width))) (return #f))
    (for-index ([k n])
      (let ([col (zext u64 (array-ref (field target cols) k))])
        (when (>= col width) (return #f))
        (let ([v (field (array-ref (field old cells) col) value)])
          (unless (with-view ([slab old -> slab])
                    (let-view ([(data len valid) (cascade-data v slab)])
                      (and valid (pair! s next col (field v tag) (field v ival) (field v fval) data len))))
            (return #f)))))
    #t))

;; Other UPDATE and DELETE statements still own their materialized rows.
(define-fn (sql-cascade-result! [s : (Mut SqlCascade)] [target : (Ref SqlFkTarget)]
                                [old : (Ref SqlResultRow)] [next : (Ref SqlWriteView)]) -> bool
  #:effects (SqlCollate)
  (let ([n (field target width)])
    (when (or (= n 0) (> n 16) (!= n (field s width))) (return #f))
    (with-view ([cells old -> values])
      (let-view ([(xs width) (boxed-slice-view cells)])
        (and (<= width 64) (or (= (field next width) 0) (= (field next width) width))
             (loop ([k : u64 0])
               (or (>= k n)
                   (let ([col (zext u64 (array-ref (field target cols) k))])
                     (and (< col width)
                          (let-view ([v (slice-at xs col)])
                            (let-view ([(data len) (sql-cell-bytes v)])
                              (pair! s next col (field v tag) (field v i) (field v f) data len)))
                          (recur (+! k 1)))))))))))

(define-fn (sql-cascade-batch! [s : (Mut SqlCascade)] [target : (Ref SqlFkTarget)]
                               [old : (Ref (Slice SqlResultRow n))] [n : u64]
                               [rows : (Ref SqlWriteRows)] [view : (Mut SqlWriteView)]) -> bool
  #:effects (SqlCollate)
  (and (= n (field s expected)) (= n (field rows expected)) (field rows sealed)
       (loop ([i : u64 0])
         (or (>= i n)
             (and (sql-write-rows-get! rows i view)
                  (let-view ([row (slice-at old i)]) (sql-cascade-result! s target row view))
                  (recur (+! i 1)))))))

;; Copy the replacement key into the child's bound SET list. The
;; assignment evaluator still handles affinity and generated columns.
(define-fn (sql-cascade-values! [candidate : (Mut SqlCandidate)] [out : (Mut SqlWriteView)]
                                [target : (Ref SqlFkTarget)] [next : (Ref SqlWriteView)]) -> bool
  (let ([n (field target width)] [width (field next width)])
    (when (or (= n 0) (> n 16) (> width 64)) (return #f))
    (for-index ([k n])
      (let ([col (zext u64 (array-ref (field target cols) k))])
        (when (>= col width) (return #f))
        (let* ([cell (array-ref (field next cells) col)] [v (field cell value)])
          (unless (with-view ([slab next -> slab])
                    (let-view ([(data len valid) (cascade-data v slab)])
                      (and valid (sql-candidate-value! candidate out (field v tag) (field cell subtype)
                                                       (field v ival) (field v fval) data len))))
            (return #f)))))
    #t))

(define-fn (sql-cascade-count [s : (Ref SqlCascade)]) -> i64
  (if (or (= (field s width) 0) (!= (field s parents) (field s expected))
          (!= (field s column) 0))
      -1
      (with-view ([ids s -> indices]) (zext i64 (vec-len ids)))))

;; Apply the parent's affinity once per child value. The hash index uses
;; the parent's collations and confirms equality on every candidate.
(define-fn (child-key! [keys : (Mut SqlRowSet)] [scratch : (Mut Bytes)] [aff : u8]
                       [tag : i32] [i : i64] [f : f64]
                       [data : (Ref (Slice u8 n))] [n : u64]) -> Unit
  (cond
    [(and (= aff AFF_TEXT) (or (= tag (BV_TAG_INT)) (= tag (BV_TAG_FLOAT))))
     (bytes-clear! scratch)
     (let ([len (if (= tag (BV_TAG_INT)) (bytes-append-i64-text-nul! scratch i)
                    (bytes-append-f64-text-nul! scratch f))])
       (let-view ([(buf cap) (bytes-slice scratch)])
         (let ([size (min len cap)])
           (let-view ([s (sub-slice buf 0 size)])
             (sql-rowset-key! keys (BV_TAG_TEXT) 0 0.0 s size)))))]
    [(or (= aff AFF_TEXT) (= aff AFF_BLOB))
     (sql-rowset-key! keys tag i f data n)]
    [else
     (let ([c (bv-apply-numeric (BvCell tag 0 0 0 (bv-num-of tag i f) 0 n) aff data n)])
       (sql-rowset-key! keys (field c tag) (field c ival) (field c fval) data n))]))

(define-fn (child-match! [s : (Mut SqlCascade)] [row : (Ref BvRowBuf)]
                         [cols : (Ref (Slice i32 n))] [n : u64]) -> i64
  #:effects (SqlCollate)
  (when (or (= n 0) (> n 16)) (return -2))
  (let ([ok
         (with-view ([slab row -> slab] [rules s -> rules])
           (with-view #:mut ([keys s -> keys] [scratch s -> left])
             (let-view ([(data size) (bytes-slice slab)])
               (loop ([j : u64 0])
                 (if (< j n)
                     (let* ([c (bv-rowbuf-get row (zext u64 (slice-ref cols j)))]
                            [off (field c off)] [len (field c len)]
                            [aff (field (array-ref rules j) affinity)])
                       (if (and (<= off size) (<= len (- size off)))
                           (begin
                             (let-view ([part (sub-slice data off len)])
                               (child-key! keys scratch aff (field c tag) (field c ival)
                                           (field c fval) part len))
                             (recur (+! j 1))) #f))
                     #t)))))])
    (if ok (with-view #:mut ([keys s -> keys]) (sql-rowset-finish! keys #f)) -2)))

;; Store a rowset slot for each captured child. It identifies both the
;; original key for NO ACTION and the source ordinal for CASCADE.
(define-fn (match-row! [s : (Mut SqlCascade)] [row : (Ref BvRowBuf)]
                       [cols : (Ref (Slice i32 n))] [n : u64] [rows : (Mut SqlWriteRows)]) -> i32
  #:effects (SqlCollate)
  (let ([hit (child-match! s row cols n)])
    (cond
      [(= hit -1) 0]
      [(or (< hit 0) (not (sql-write-capture! rows row))) -11]
      [else
       (let ([slot (zext u64 hit)])
         (if (< slot (with-view ([ids s -> indices]) (vec-len ids)))
             (begin (with-view #:mut ([matches s -> matches]) (vec-push! matches slot)) 0)
             -11))])))

(define-fn (valid-child? [s : (Ref SqlCascade)] [table : (Ref BvTableMeta)]
                         [cols : (Ref (Slice i32 n))] [n : u64]) -> bool
  (let ([width (zext u64 (field table ncols))])
    (when (or (= n 0) (> n 16) (!= n (field s width)) (> width 64)) (return #f))
    (for-index ([j n])
      (when (>= (zext u64 (slice-ref cols j)) width) (return #f)))
    #t))

(define-fn (sql-cascade-scan! [s : (Mut SqlCascade)] [tx : (Mut TxState)]
                              [table : (Ref BvTableMeta)] [cols : (Ref (Slice i32 n))] [n : u64]
                              [rows : (Mut SqlWriteRows)]) -> i64
  #:effects (SqlCollate WriteInterrupted)
  (when (or (field s scanned) (<= (sql-cascade-count s) 0)
            (not (sql-snapshot-target? rows table)) (not (valid-child? s table cols n)))
    (return -11))
  (set-field! s scanned #t)
  (handle
    (let* ([cur (sql-write-cursor tx table)]
           [rc (handle
                 (sql-write-scan! cur table #xffffffffffffffff)
                 [(WriteRow row) (match-row! s row cols n rows)])])
      (if (= rc 0) (zext i64 (field rows expected)) (sext i64 rc)))
    [(TableNotFound) -1]))

(define-fn (match-slot [s : (Ref SqlCascade)] [index : u64]) -> i64
  (with-view ([pairs s -> matches])
    (let-view ([(xs n) (vec-slice pairs)])
      (if (< index n) (zext i64 (slice-ref xs index)) -1))))

(define-fn (sql-cascade-match [s : (Ref SqlCascade)] [index : u64]) -> i64
  (let ([slot (zext u64 (match-slot s index))])
    (with-view ([ids s -> indices])
      (let-view ([(xs n) (vec-slice ids)])
        (if (< slot n) (zext i64 (slice-ref xs slot)) -1)))))

;; Another row may take the old key in a multi-row UPDATE. Reuse the
;; actual key retained before any child trigger was invoked.
(define-fn (sql-cascade-recheck! [s : (Ref SqlCascade)] [index : u64] [tx : (Mut TxState)]
                                 [table : (Ref SqlTable)] [tid : u32] [target : (Ref SqlFkTarget)]) -> i32
  #:effects (SqlCollate WriteInterrupted)
  (let ([slot (zext u64 (match-slot s index))] [width (field s width)]
        [parent (sql-write-table-new tid -1)] [values (array-repeat (bv-cell-null) 16)])
    (when (or (> slot #x0fffffffffffffff) (= width 0) (> width 16)
              (!= width (field target width)) (not (field s scanned))) (return -11))
    (unless (sql-fk-bind-parent! parent table tid target #t) (return -11))
    (with-view ([keys s -> keys values])
      (with-view ([cells keys -> cells] [slab keys -> slab])
        (let-view ([(xs n) (vec-slice cells)])
          (let ([start (* slot width)])
            (if (and (<= start n) (<= width (- n start)))
                (begin
                  (for-index ([k width])
                    (array-set! values k (slice-ref xs (+! start k))))
                  (sql-parent-probe! tx parent target values slab))
                -11)))))))

;; A BEFORE trigger can ignore the action after changing or removing the
;; child. Re-read it in the transaction and check its original parent,
;; since a key swap can have several changed parents in the same plan.
(define-fn (sql-cascade-still! [s : (Mut SqlCascade)] [tx : (Mut TxState)]
                               [table : (Ref BvTableMeta)] [cols : (Ref (Slice i32 n))] [n : u64]
                               [id : i64] [parent : u64]) -> bool
  #:effects (SqlCollate)
  (unless (and (field s scanned) (valid-child? s table cols n)) (return #t))
  (let ([row (bv-rowbuf-new (zext u64 (field table ncols)))])
    (handle
      (and (sql-write-point! tx table id #xffffffffffffffff row)
           (let ([hit (child-match! s row cols n)])
             (with-view ([ids s -> indices])
               (let-view ([(parents np) (vec-slice ids)])
                 (let ([p (zext u64 hit)])
                   (or (= hit -2) (and (< p np) (= (slice-ref parents p) parent))))))))
      [(Corrupt) #t]
      [(TableNotFound) #f])))

(define-fn (sql-cascade-still-pk! [s : (Mut SqlCascade)] [tx : (Mut TxState)]
                                  [table : (Ref BvTableMeta)] [cols : (Ref (Slice i32 n))] [n : u64]
                                  [pk : (Ref Bytes)] [parent : u64]) -> bool
  #:effects (SqlCollate)
  (unless (and (field s scanned) (valid-child? s table cols n)) (return #t))
  (let ([row (bv-rowbuf-new (zext u64 (field table ncols)))])
    (handle
      (and (sql-write-point-pk! tx table pk #xffffffffffffffff row)
           (let ([hit (child-match! s row cols n)])
             (with-view ([ids s -> indices])
               (let-view ([(parents np) (vec-slice ids)])
                 (let ([p (zext u64 hit)])
                   (or (= hit -2) (and (< p np) (= (slice-ref parents p) parent))))))))
      [(Corrupt) #t]
      [(TableNotFound) #f])))
