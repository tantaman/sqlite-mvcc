#lang bedrock

;; Build INSERT and UPDATE proposals before exposing them to triggers,
;; CHECKs, foreign keys or RETURNING. The executor supplies expressions
;; only when requested. A published view owns all bytes for its cells,
;; including embedded zeroes and the terminator needed by the SQL ABI.
(require bedrock/std/optional-box bedrock/std/vec "../common/bytes.rkt" "../storage/mvcc.rkt" "../runtime/volcano-expr.rkt" "../sql-core/sql-table.rkt"
         "../sql-rows/sql-write-rows.rkt" "../sql-rows/sql-write-target.rkt" "sql-write-insert.rkt" "../sql-rows/sql-write-check.rkt"
         (only-in "../sql-rows/sql-bind.rkt" sql-bind-fields!)
         (only-in "../sql-rows/sql-write-scan.rkt" sql-write-table-new)
         (only-in "../sql-core/sql-tree.rkt" SqlExpr)
         (only-in "../sql-core/sql-results.rkt" SqlResultRow SqlResultCell)
         (only-in "../runtime/sql-rows.rkt" sql-copy-cell!)
         (only-in "../grammar/sql-parser-ast.rkt" AFF_BLOB CONFLICT_REPLACE CONFLICT_ABORT
                  FK_CASCADE FK_SET_NULL FK_SET_DEFAULT RICH_NONE))

(provide SqlCandidate sql-candidate-new sql-candidate-start! sql-candidate-next!
         sql-stage-values! sql-candidate-assign! sql-candidate-value! sql-candidate-staged! sql-candidate-result!
         sql-candidate-update! sql-candidate-upsert! sql-candidate-upsert-id!
         sql-candidate-child! sql-candidate-backfill! sql-candidate-save!)

(define-const OMITTED : i32 0)
(define-const INPUT : i32 1)
(define-const REPLACEMENT : i32 2)
(define-const COERCE : i32 3)
(define-const GENERATED : i32 4)
(define-const DONE : i32 5)

(define-const INSERT_ROW : i32 0)
(define-const UPDATE_ROW : i32 1)
(define-const UPDATE_BATCH : i32 2)
(define-const UPSERT_ROW : i32 3)

(define-const CHILD_ROW : i32 4)
(define-const BACKFILL_ROW : i32 5)

(define-struct SqlCandidate #:layout c
  [meta : BvTableMeta] [targets : SqlWriteTargets] [insert : SqlInsert]
  [dynamic : u64] [rich-mask : u64] [default-subtypes : (Array u8 64)]
  [generated : u64] [order : (Array i32 64)]
  [supplied : u64] [count : u64] [subtypes : (Array u8 64)]
  [phase : i32] [cursor : u64] [waiting : bool] [column : u64]
  [operation : i32])

(define-fn (sql-candidate-new [table : (Ref SqlTable)] [targets : (Ref SqlWriteTargets)]
                              [tid : u32] [mode : i32] [sequence : i32]) -> SqlCandidate
  (var [mask : u64 0])
  (var [rmask : u64 0])
  (let ([dsubs (array-repeat (trunc u8 0) 64)])
    (with-view ([cols table -> cols])
      (let-view ([(items n) (vec-slice cols)])
        (for-index ([i (min n 64)])
          (let-view ([c (slice-at items i)])
            (when (sql-field-dynamic-default? c)
              (set! mask (bitor mask (shl 1 i))))
            (when (!= (field c rich-type) RICH_NONE)
              (set! rmask (bitor rmask (shl 1 i))))
            (when (field c has-default)
              (array-set! dsubs i (with-view ([d c -> default-val]) (field d subtype))))))))
    (let ([tm (sql-write-table-new tid (field (field table layout) int-pk-col))])
      (unless (sql-bind-fields! tm table) (set-field! tm ncols 0))
      (SqlCandidate tm (deref targets) (sql-insert-new table targets mode sequence #f)
                    mask rmask dsubs (zext u64 (field (field table layout) n-gen-cols))
                    (field (field table layout) gen-order)
                    0 0 (array-repeat (trunc u8 0) 64) DONE 0 #f 0 INSERT_ROW))))

(define-fn (sql-candidate-start! [s : (Mut SqlCandidate)] [view : (Mut SqlWriteView)]
                                 [ordinal : u64] [defaults-only : bool]) -> bool
  (let ([width (field (field s targets) width)] [count (field (field s targets) count)])
    (when (or (!= (field s phase) DONE) (> count 64) (> width 64) (= width 0)
              (> (field s generated) width) (!= width (zext u64 (field (field s meta) ncols)))
              (!= (field (field s targets) pk) (field (field s meta) int-pk-col))) (return #f))
    (set-field! s count (if defaults-only 0 count))
    (set-field! s supplied (if defaults-only 0 (field (field s targets) mask)))
    (set-field! s operation INSERT_ROW)
    (set-field! s phase OMITTED)
    (set-field! s cursor 0)
    (set-field! s waiting #f)
    (set-field! s subtypes (array-repeat (trunc u8 0) 64))
    (with-view #:mut ([insert s -> insert])
      ;; A trigger may have written the table between any two rows.
      (set-field! insert ordinal ordinal)
      (set-field! insert sequential #f)
      (set-field! insert result (SqlInsertResult 0 0 0 0 -1 0))
      (with-view #:mut ([row insert -> row])
        (set-field! row slab (replace-field! view slab (bytes-empty)))
        (bv-rowbuf-reset! row)
        (for-index ([c width]) (bv-rowbuf-set! row c (bv-cell-null)))))
    #t))

;; Apply columns in source order, even for duplicate target names. A
;; later assignment may overwrite an earlier NULL before OR REPLACE.
(define-fn (assign! [s : (Mut SqlCandidate)] [c : u64] [copy : bool] [staged : bool]
                    [tag : i32] [subtype : u8] [i : i64] [f : f64]
                    [data : (Ref (Slice u8 n))] [n : u64]) -> bool
  (when (or (>= c 64) (>= c (field (field s targets) width))
            (< tag 1) (> tag 5) (> n #x7ffffffffffffffe)) (return #f))
  (when (and copy (= tag 5) (= (field s phase) REPLACEMENT)) (return #t))
  (let* ([aff (array-ref (field (field s meta) col-affs) c)]
         [is-rich (!= (bitand (field s rich-mask) (shl (zext u64 1) c)) 0)]
         [raw-copy (or copy is-rich)]
         [v (with-view #:mut ([insert s -> insert])
              (with-view #:mut ([row insert -> row])
                (with-view #:mut ([out row -> slab])
                  (if raw-copy (sql-copy-cell! out tag i f data n)
                      (sql-assigned-value! out aff tag i f data n)))))]
         [keep (or raw-copy (and staged (sql-write-unchanged? tag f aff #f CONFLICT_ABORT))
                   (and (= tag (field v tag)) (or (>= tag 3) (= aff AFF_BLOB))))])
    (let ([sub (if keep subtype 0)])
      (set-field! v slab-id 2)
      (set-field! v subtype sub)
      (array-set! (field s subtypes) c sub)
      (with-view #:mut ([insert s -> insert])
        (with-view #:mut ([row insert -> row]) (bv-rowbuf-set! row c v))))
    #t))

(define-fn (input! [s : (Mut SqlCandidate)] [staged : bool] [tag : i32] [subtype : u8]
                   [i : i64] [f : f64] [data : (Ref (Slice u8 n))] [n : u64]) -> bool
  (let ([arg (field s cursor)])
    (when (or (!= (field s phase) INPUT) (>= arg 64) (>= arg (field s count))) (return #f))
    (let ([c (zext u64 (array-ref (field (field s targets) cols) arg))])
      (unless (assign! s c #f staged tag subtype i f data n) (return #f)))
    (set-field! s cursor (+! arg 1))
    #t))

;; The first width mismatch is reported only after earlier expressions
;; ran. No INSERT can observe any staged row until the full set is sealed.
(define-fn (sql-stage-values! [rows : (Mut SqlWriteRows)] [view : (Mut SqlWriteView)]
                              [values : (Mut (Slice (BoxedSlice (OptionalBox SqlExpr)) count))]
                              [count : u64] [actual : (Mut u64)]) -> i32
  #:effects (WriteExpression)
  (when (!= count (field rows expected)) (return -11))
  (for-index ([r count])
    (let ([rc (let-view #:mut ([row (slice-at values r)] [(exprs width) (boxed-slice-mut-view row)])
                (if (!= width (field rows width))
                    (begin (mut-set! actual width) (trunc i32 -1))
                    (sql-write-expressions! exprs width
                      (lambda (v data n)
                        (sql-write-rows-value! rows (field v tag) (field v subtype)
                                               (field v i) (field v f) data n)))))])
      (when (!= rc 0) (return rc)))
    (unless (sql-write-rows-end! rows 0) (return -11)))
  (if (sql-write-rows-seal! rows view) 0 -11))

;; UPDATE and UPSERT evaluate every assignment against the original
;; scope. Only the candidate changes between successive expressions.
(define-fn (sql-candidate-assign! [s : (Mut SqlCandidate)]
                                  [exprs : (Mut (Slice (OptionalBox SqlExpr) count))]
                                  [count : u64]) -> i32
  #:effects (WriteExpression)
  (when (or (!= (field s phase) INPUT) (!= (field s cursor) 0)
            (!= (field s count) count)) (return -11))
  (sql-write-expressions! exprs count
    (lambda (v data n)
      (input! s #f (field v tag) (field v subtype) (field v i) (field v f) data n))))

;; UPDATE copies only untouched cells. Every right-hand side still sees
;; the complete, immutable old row, even if an earlier assignment targeted
;; a column referenced later in the same SET list.
(define-fn (previous! [s : (Mut SqlCandidate)] [c : u64] [tag : i32] [subtype : u8]
                      [i : i64] [f : f64] [data : (Ref (Slice u8 n))] [n : u64]) -> bool
  (and (< c 64)
       (or (!= (bitand (field (field s targets) mask) (shl 1 c)) 0)
           (assign! s c #t #f tag subtype i f data n))))

;; Staged values and previous rows are sealed views. Only untouched
;; columns are imported for a change. A virtual-column backfill starts
;; with the previous width and appends one generated column.
(define-fn (import-view! [s : (Mut SqlCandidate)] [view : (Ref SqlWriteView)] [old : bool]) -> bool
  (let ([width (field view width)])
    (when (or (> width 64)
              (!= (if (= (field s operation) BACKFILL_ROW) (+ width 1) width)
                  (if old (field (field s targets) width) (field s count))))
      (return #f))
    (for-index ([i width])
      (let* ([cell (array-ref (field view cells) i)] [v (field cell value)]
             [rc (with-view ([slab view -> slab])
                   (sql-write-with-cell v slab
                     (lambda (data n)
                       (if (if old
                               (previous! s i (field v tag) (field cell subtype)
                                          (field v ival) (field v fval) data n)
                               (input! s #t (field v tag) (field cell subtype)
                                       (field v ival) (field v fval) data n))
                           0 -11))))])
        (when (!= rc 0) (return #f))))
    #t))

(define-fn (sql-candidate-staged! [s : (Mut SqlCandidate)] [rows : (Ref SqlWriteRows)]
                                  [view : (Mut SqlWriteView)] [r : u64]) -> bool
  (and (= (field s phase) INPUT) (= (field s cursor) 0)
       (sql-write-rows-get! rows r view) (import-view! s view #f)))

(define-fn (materialized! [s : (Mut SqlCandidate)] [row : (Ref SqlResultRow)] [old : bool]) -> bool
  (when (or (!= (field s phase) INPUT) (!= (field s cursor) 0)) (return #f))
  (with-view ([items row -> values])
    (let-view ([(cells width) (boxed-slice-view items)])
      (and (= width (if old (field (field s targets) width) (field s count)))
           (loop ([i : u64 0])
             (or (>= i width)
                 (and (let-view ([v (slice-at cells i)])
                        (with-view ([bytes v -> data])
                          (let-view ([(data n) (boxed-slice-view bytes)])
                            (if old
                                (previous! s i (field v tag) (field v subtype) (field v i) (field v f) data n)
                                (input! s #f (field v tag) (field v subtype) (field v i) (field v f) data n)))))
                      (recur (+! i 1)))))))))

(define-fn (sql-candidate-result! [s : (Mut SqlCandidate)] [row : (Ref SqlResultRow)]) -> bool
  (materialized! s row #f))

(define-fn (begin-update! [s : (Mut SqlCandidate)] [view : (Mut SqlWriteView)]
                           [id : i64] [operation : i32]) -> bool
  (unless (sql-candidate-start! s view 0 #f) (return #f))
  (set-field! s phase INPUT)
  (set-field! s operation operation)
  (let ([without (field (field s meta) without-rowid)])
    (with-view #:mut ([insert s -> insert])
      (with-view #:mut ([row insert -> row])
        (set-field! row rowid id)
        (set-field! row has-rowid (not without)))))
  #t)

(define-fn (sql-candidate-update! [s : (Mut SqlCandidate)] [view : (Mut SqlWriteView)]
                                  [old : (Ref SqlResultRow)] [batch : bool]) -> bool
  (and (begin-update! s view (field old rowid) (if batch UPDATE_BATCH UPDATE_ROW))
       (materialized! s old #t)))

;; A different clause can match every row of the same INSERT. Bind that
;; clause's assignments while keeping the old and excluded views immutable.
(define-fn (sql-candidate-upsert! [s : (Mut SqlCandidate)] [view : (Mut SqlWriteView)]
                                  [targets : (Ref SqlWriteTargets)] [old : (Ref SqlWriteView)]) -> bool
  (unless (and (= (field s phase) DONE) (= (field (field s insert) conflict) CONFLICT_ABORT)
               (= (field old width) (field targets width))) (return #f))
  (set-field! s targets (deref targets))
  (and (begin-update! s view (field old id) UPSERT_ROW) (import-view! s old #t)))

;; A child action binds its SET list once per foreign key. SET NULL
;; leaves those slots empty. SET DEFAULT requests expressions in the
;; declared child order. CASCADE takes new values with child affinity.
(define-fn (sql-candidate-child! [s : (Mut SqlCandidate)] [view : (Mut SqlWriteView)]
                                 [old : (Ref SqlWriteView)] [action : i32]) -> bool
  (unless (and (or (= action FK_CASCADE) (= action FK_SET_NULL) (= action FK_SET_DEFAULT))
               (= (field (field s insert) conflict) CONFLICT_ABORT)
               (begin-update! s view (field old id) CHILD_ROW)
               (import-view! s old #t)) (return #f))
  (unless (= action FK_CASCADE) (set-field! s count 0))
  (when (= action FK_SET_DEFAULT)
    (set-field! s supplied 0)
    (set-field! s phase OMITTED))
  #t)

(define-fn (sql-candidate-backfill! [s : (Mut SqlCandidate)] [view : (Mut SqlWriteView)]
                                    [old : (Ref SqlWriteView)]) -> bool
  (unless (and (= (field (field s targets) count) 0) (> (field s generated) 0)
               (begin-update! s view (field old id) BACKFILL_ROW)
               (import-view! s old #t)) (return #f))
  (set-field! s phase GENERATED)
  #t)

;; Only live values enter the proposed-row snapshot. Obsolete duplicates
;; and intermediate expression storage stay in the reusable candidate.
(define-fn (sql-candidate-save! [rows : (Mut SqlWriteRows)] [view : (Ref SqlWriteView)]) -> bool
  (let ([width (field view width)])
    (when (or (> width 64) (!= (field rows width) width)) (return #f))
    (for-index ([c width])
      (let* ([cell (array-ref (field view cells) c)] [v (field cell value)]
             [rc (with-view ([slab view -> slab])
                   (sql-write-with-cell v slab
                     (lambda (data n)
                       (if (sql-write-rows-value! rows (field v tag) (field cell subtype)
                                                  (field v ival) (field v fval) data n)
                           0 -11))))])
        (when (!= rc 0) (return #f))))
    (with-view ([vpk view -> pk])
      (sql-write-rows-end-pk! rows (field view id) vpk))))

(define-fn (sql-candidate-value! [s : (Mut SqlCandidate)] [view : (Mut SqlWriteView)]
                                 [tag : i32] [subtype : u8] [i : i64] [f : f64]
                                 [data : (Ref (Slice u8 n))] [n : u64]) -> bool
  (let ([phase (field s phase)] [c (field s column)])
    (when (= phase INPUT) (return (input! s #f tag subtype i f data n)))
    (unless (field s waiting) (return #f))
    (set-field! s waiting #f)
    (when (or (= phase GENERATED) (= phase COERCE))
      (with-view #:mut ([insert s -> insert])
        (with-view #:mut ([row insert -> row])
          (set-field! row slab (replace-field! view slab (bytes-empty))))))
    (assign! s c (!= phase GENERATED) #f tag subtype i f data n)))

;; Materialize constant defaults directly. A dynamic expression is
;; evaluated once when omitted and again on REPLACE if it produced NULL.
(define-fn (defaults! [s : (Mut SqlCandidate)]) -> bool
  (let* ([width (field (field s targets) width)] [replace (= (field s phase) REPLACEMENT)]
         [required (field (field s targets) required)] [supplied (field s supplied)]
         [child (= (field s operation) CHILD_ROW)]
         [count (if child (field (field s targets) count) width)])
    (when (or (> width 64) (> count 64)) (return #f))
    (when (and replace (!= (field (field s insert) conflict) CONFLICT_REPLACE)) (return #f))
    (loop ([i : u64 (field s cursor)])
      (when (< i count)
        (let* ([c (if child (zext u64 (array-ref (field (field s targets) cols) i)) i)]
               [bit (if (< c 64) (shl (zext u64 1) c) 0)])
          (when (>= c width) (return #f))
          (when (if replace
                    (and (!= (bitand required bit) 0)
                         (with-view ([insert s -> insert])
                           (with-view ([row insert -> row]) (= (field (bv-rowbuf-get row c) tag) 5))))
                    (= (bitand supplied bit) 0))
            (when (!= (bitand (field s dynamic) bit) 0)
              (set-field! s column c)
              (set-field! s cursor (+! i 1))
              (set-field! s waiting #t)
              (return #t))
            (with-view #:mut ([insert s -> insert] [tm s -> meta])
              (with-view #:mut ([row insert -> row])
                (let ([v (with-view #:mut ([slab row -> slab]) (sql-insert-default! tm c slab))]
                      [sub (array-ref (field s default-subtypes) c)])
                  (when (!= (field v tag) 5)
                    (set-field! v subtype sub)
                    (bv-rowbuf-set! row c v)
                    (array-set! (field s subtypes) c sub)))))))
        (recur (+! i 1))))
    #f))

(define-fn (strict! [s : (Ref SqlCandidate)] [c : u64] [result : (Mut SqlInsertResult)]) -> bool
  (when (>= c 64) (return #f))
  (let ([st (array-ref (field (field s targets) strict-types) c)]
        [tag (with-view ([insert s -> insert])
               (with-view ([row insert -> row]) (field (bv-rowbuf-get row c) tag)))])
    (unless (sql-write-accepts? st tag)
      (set-field! result column c)
      (set-field! result tag tag)
      (return #f))
    #t))

(define-fn (publish! [s : (Mut SqlCandidate)] [view : (Mut SqlWriteView)]) -> bool
  (when (field (field s meta) without-rowid)
    (let ([pk-buf (bytes-empty)] [empty (bytes-empty)])
      (with-view #:mut ([insert s -> insert] [tm s -> meta])
        (with-view #:mut ([row insert -> row])
          (when (bv-encode-pk-row! tm row empty pk-buf)
            (set-field! row pk pk-buf))))))
  (with-view #:mut ([insert s -> insert] [types s -> subtypes])
    (with-view #:mut ([row insert -> row]) (sql-write-publish-as! view row types 2))))

;; UPDATE accepts only an integer primary key after assignment. A
;; simultaneous key swap reserves every proposed id before removal.
(define-fn (update-id! [s : (Mut SqlCandidate)] [eng : (Ref DbEngine)]) -> bool
  (let ([pk (field (field s targets) pk)] [operation (field s operation)])
    (when (< pk 0) (return #t))
    (with-view #:mut ([insert s -> insert])
      (with-view #:mut ([row insert -> row])
        (let* ([v (bv-rowbuf-get row (zext u64 pk))] [id (field v ival)])
          (when (!= (field v tag) 1) (return #f))
          (when (and (!= operation CHILD_ROW) (>= id 0)
                     (or (!= operation UPDATE_ROW) (!= id (field row rowid))))
            (db-engine-sync-rowid! eng (+ (zext u64 id) 1)))
          (set-field! row rowid id))))
    #t))

;; DO UPDATE runs BEFORE triggers and CHECK predicates against the
;; conflict rowid. Only then validate and reserve an assigned integer id.
(define-fn (sql-candidate-upsert-id! [s : (Mut SqlCandidate)] [eng : (Ref DbEngine)]
                                     [view : (Mut SqlWriteView)]) -> bool
  (unless (and (= (field s operation) UPSERT_ROW) (= (field s phase) DONE)
               (= (field (field s targets) width) (field view width))
               (update-id! s eng)) (return #f))
  (set-field! view id (field (field (field s insert) row) rowid))
  #t)

;; 1 requests a DEFAULT expression, 2 the source, 3 a generated
;; expression and 0 publishes the complete row. Check plain STRICT
;; columns before any generated expression, then each generated result
;; immediately before evaluating its dependents.
(define-fn (sql-candidate-next! [s : (Mut SqlCandidate)] [eng : (Ref DbEngine)] [tx : (Mut TxState)]
                                [view : (Mut SqlWriteView)] [result : (Mut SqlInsertResult)]
                                [allocated : (Mut bool)]) -> i32
  (mut-set! result (SqlInsertResult 0 0 0 0 -1 0))
  (when (or (= (field s phase) DONE) (field s waiting)) (return -11))
  (let ([width (field (field s targets) width)] [strict (field (field s targets) strict)])
    (when (> width 64) (return -11))
    (when (= (field s phase) OMITTED)
      (when (defaults! s) (set-field! result column (field s column)) (return 1))
      (set-field! s phase INPUT)
      (set-field! s cursor 0))
    (when (= (field s phase) INPUT)
      (when (< (field s cursor) (field s count)) (return 2))
      (set-field! s phase REPLACEMENT)
      (set-field! s cursor 0))
    (when (= (field s phase) REPLACEMENT)
      (when (defaults! s) (set-field! result column (field s column)) (return 1))
      (if (= (field s operation) INSERT_ROW)
          (with-view #:mut ([insert s -> insert] [tm s -> meta])
            (let* ([empty (bytes-empty)] [rc (sql-insert-id! insert eng tx tm empty)])
              (when (!= rc 0) (mut-set! result (field insert result)) (return rc))))
          (unless (or (= (field s operation) UPSERT_ROW) (update-id! s eng))
            (set-field! result stage 1) (return -20)))
      (set-field! s phase COERCE)
      (set-field! s cursor 0))
    (when (= (field s phase) COERCE)
      (let ([rmask (field s rich-mask)] [gmask (field (field s targets) generated)])
        (when (!= rmask 0)
          (loop ([c : u64 (field s cursor)])
            (when (< c width)
              (let ([bit (shl (zext u64 1) c)])
                (if (and (!= (bitand rmask bit) 0) (= (bitand gmask bit) 0))
                    (begin
                      (unless (publish! s view) (return -11))
                      (set-field! s column c)
                      (set-field! s cursor (+! c 1))
                      (set-field! s waiting #t)
                      (set-field! result column c)
                      (return 4))
                    (recur (+! c 1))))))))
      (when strict
        (for-index ([c width])
          (when (and (= (bitand (field (field s targets) generated) (shl 1 c)) 0)
                     (not (strict! s c result))) (return -3091))))
      (set-field! s phase GENERATED)
      (set-field! s cursor 0))
    (let ([i (field s cursor)])
      (when (and strict (> i 0) (not (strict! s (field s column) result))) (return -3091))
      (when (and (= (field s operation) UPDATE_BATCH) (= i (field s generated)))
        (with-view ([insert s -> insert] [targets s -> targets])
          (with-view ([row insert -> row])
            (let ([rc (with-view #:mut ([c result -> column] [tag result -> tag])
                        (sql-write-row-check! row targets CONFLICT_ABORT c tag))])
              (when (!= rc 0) (return (- 0 rc)))))))
      (unless (publish! s view) (return -11))
      (when (< i (field s generated))
        (when (>= i 64) (return -11))
        (let ([c (zext u64 (array-ref (field s order) i))])
          (when (>= c width) (return -11))
          (set-field! s column c)
          (set-field! s cursor (+! i 1))
          (set-field! s waiting #t)
          (set-field! result column c)
          (return 3))))
    (mut-set! allocated (field (field s insert) allocated))
    (set-field! s phase DONE)
    0))
