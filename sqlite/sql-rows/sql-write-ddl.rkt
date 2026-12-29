#lang bedrock

;; CREATE INDEX and ALTER TABLE rebuilds share the same private DDL log.
;; A complete index normally enters the log as a packed tree. A prior
;; table truncation clears newly built roots at commit, so in that case
;; stage the empty root first and log each post-truncate key.
(require bedrock/std/vec "../common/bytes.rkt" "../format/key-codec.rkt" "../storage/mvcc.rkt" "../runtime/volcano-expr.rkt" "../runtime/sql-sets.rkt"
         "sql-write-scan.rkt" (only-in "../sql-core/sql-plan-meta.rkt" SqlIndexColumn)
         (only-in "../format/cow-format.rkt" COW_IDX_FLAG_WITHOUT_ROWID_SEC)
         (only-in "../sql-core/sql-order.rkt" SqlOrder SqlCheckInterrupt sql-order-new sql-order-rule! sql-order!)
         (only-in "../runtime/sql-rows.rkt" SqlCollate sql-row-compare)
         (only-in "../sql-core/sql-index.rkt" SqlPartialTerm sql-partial-mask sql-partial-match-row?)
         (only-in "sql-write-bulk.rkt" WriteInterrupted))

(provide sql-populate-index! sql-populate-index-partial! SqlDropRules sql-drop-rules-new sql-drop-key! sql-drop-check!)

(define-struct IndexPopulation #:layout c
  [id : i32] [unique : bool] [not-null : bool] [without-rowid : bool]
  [seen : SqlUniqueKeys] [key : Bytes] [build : IndexBuild]
  [custom : bool] [order : SqlOrder])

(define-fn (truncated? [tx : (Ref TxState)] [tid : u32]) -> bool
  (let ([n (tx-trunc-count tx)])
    (loop ([i : u64 0])
      (cond [(>= i n) #f]
            [(= (tx-get-trunc-table-id tx i) (zext i32 tid)) #t]
            [else (recur (+! i 1))]))))

(define-fn (index-columns [table : (Ref BvTableMeta)]
                          [cols : (Ref (Slice SqlIndexColumn n))] [n : u64]) -> u64
  (let ([width (zext u64 (field table ncols))])
    (when (or (= n 0) (> n 16) (> width 64)) (return 0))
    (loop ([j : u64 0] [mask : u64 0])
      (if (< j n)
          (let ([col (zext u64 (field (slice-ref cols j) col))])
            (if (>= col width) 0 (recur (+! j 1) (bitor mask (shl 1 col)))))
          mask))))

;; Built-in collations produce canonical prefixes. Connection callbacks
;; may equate different byte strings, so sort those keys logically before
;; publishing the binary tree. A NULL in any term exempts the whole row.
(define-fn (population [id : i32] [build : IndexBuild] [unique : bool] [not-null : bool]
                       [without-rowid : bool]
                       [cols : (Ref (Slice SqlIndexColumn n))] [n : u64]) -> IndexPopulation
  (let ([order (sql-order-new 0 0)])
    (var [custom : bool #f])
    (when unique
      (for-index ([j n])
        (when (> (field (slice-ref cols j) coll) 2) (set! custom #t))))
    (when custom
      (for-index ([j n])
        (sql-order-rule! order #f 0 (field (slice-ref cols j) coll))))
    (IndexPopulation id unique not-null without-rowid (sql-unique-keys-new) (bytes-empty) build custom order)))

(define-fn (capture-key! [state : (Mut IndexPopulation)] [row : (Ref BvRowBuf)]
                          [cols : (Ref (Slice SqlIndexColumn n))] [n : u64]) -> Unit
  (with-view #:mut ([keys state -> order values])
    (with-view #:mut ([cells keys -> cells] [out keys -> slab])
      (with-view ([src row -> slab])
        (for-index ([j n])
          (let ([v (bv-rowbuf-get row (zext u64 (field (slice-ref cols j) col)))])
            (vec-push! cells (bv-cell-materialize! v out src src src src))))))))

(define-fn (check-sorted [order : (Ref SqlOrder)]) -> i32
  #:effects (SqlCollate WriteInterrupted)
  (let ([cols (with-view ([rules order -> rules]) (vec-len rules))]
        [len (with-view ([keys order -> values cells]) (vec-len keys))])
    (when (= cols 0) (return 0))
    (let ([n (/ len cols)])
      (when (<= n 1) (return 0))
      (check-order order n))))

(define-fn (check-order [order : (Ref SqlOrder)] [n : u64]) -> i32
  #:effects (SqlCollate WriteInterrupted)
  (with-arena (arena)
    (let ([buf (arena-alloc-slice arena n (zext u64 0))])
      (let-view #:mut ([ids (in-deref buf)])
        (if (not (handle (sql-order! order ids n)
                   [(SqlCheckInterrupt) (perform WriteInterrupted)]))
            (if (perform WriteInterrupted) -9 -11)
            (with-view ([rs order -> rules] [vs order -> values cells] [slab order -> values slab])
              (let-view ([(rules cols) (vec-slice rs)] [(keys len) (vec-slice vs)])
                (loop ([i : u64 1]) #:invariant (> i 0)
                  (cond
                    [(>= i n) 0]
                    [(perform WriteInterrupted) -9]
                    [(= 0 (sql-row-compare rules cols keys len slab
                                          (slice-ref ids (-! i 1)) (slice-ref ids i) 0 cols))
                     -2067]
                    [else (recur (+! i 1))])))))))))

;; Check a non-NULL prefix before appending the physical rowid suffix.
;; The uniqueness directory and packed builder each own their bytes.
(define-fn (add-row! [state : (Mut IndexPopulation)] [tx : (Mut TxState)]
                     [cols : (Ref (Slice SqlIndexColumn n))] [n : u64]
                     [where-terms : (Ref (Vec SqlPartialTerm))]
                     [row : (Ref BvRowBuf)]) -> i32
  #:effects (Conflict)
  (when (and (> (vec-len where-terms) 0)
             (not (sql-partial-match-row? where-terms row)))
    (return 0))
  (let ([iid (field state id)] [rid (field row rowid)])
    (var [has-null : bool #f])
    (with-view #:mut ([key state -> key])
      (bytes-clear! key)
      (with-view ([slab row -> slab])
        (for-index ([j n])
          (let* ([col (slice-ref cols j)]
                 [v (bv-rowbuf-get row (zext u64 (field col col)))])
            (when (= (field v tag) (BV_TAG_NULL)) (set! has-null #t))
            (bv-key-encode-cell! key v (field col coll) (field col desc) slab slab slab slab)))))
    (when (and has-null (field state not-null)) (return -1299))
    (when (and (field state unique) (not has-null))
      (if (field state custom)
          (capture-key! state row cols n)
          (when (with-view #:mut ([seen state -> seen] [key state -> key])
                  (let-view ([(data size) (bytes-slice key)])
                    (sql-duplicate-key! seen 0 data size)))
            (return -2067))))
    (let ([tag-val : i64
           (if (field state without-rowid)
               (let ([pk-off (with-view ([key state -> key]) (bytes-len key))])
                 (with-view #:mut ([key state -> key])
                   (with-view ([rpk row -> pk])
                     (bytes-append! key rpk)))
                 (zext i64 pk-off))
               (begin
                 (with-view #:mut ([key state -> key]) (key-encode-rowid-suffix! key rid))
                 rid))])
      (if (>= iid 0)
          (begin (tx-idx-put tx (zext u32 iid) (replace-field! state key (bytes-empty)) tag-val) 0)
          (with-view #:mut ([build state -> build] [key state -> key])
            (let-view ([(data size) (bytes-slice key)])
              (if (index-build-add! build data size tag-val) 0 -18)))))))

(define-fn (populate! [eng : (Ref DbEngine)] [tx : (Mut TxState)] [tm : (Ref BvTableMeta)]
                      [cols : (Ref (Slice SqlIndexColumn n))] [n : u64] [unique : bool] [not-null : bool]
                      [where-terms : (Ref (Vec SqlPartialTerm))]
                      [name : (Ref Bytes)] [sql : (Ref Bytes)]) -> i32
  #:effects (WriteInterrupted SqlCollate)
  (let ([base-mask (index-columns tm cols n)] [tid (field tm table-id)]
        [without (field tm without-rowid)])
    (when (= base-mask 0) (return -11))
    (let ([mask (bitor base-mask (sql-partial-mask where-terms))])
    (handle
      (let* ([flags : u8 (if without (COW_IDX_FLAG_WITHOUT_ROWID_SEC) 0)]
             [logged (truncated? tx tid)]
             [iid : i32 (if logged (tx-stage-create-index-flags! eng tx tid flags name sql) -1)])
        (when (and logged (< iid 0)) (return -1))
        (let* ([cid (if without (sql-table-clustered-id tx tm) -1)]
               [estimate : i64
                (cond
                  [logged 0]
                  [without (if (>= cid 0) (tx-idx-count-plan tx (zext u32 cid)) 0)]
                  [else (tx-table-count-plan tx tid)])]
               [build (index-build-new (if (> estimate 0) (zext u64 estimate) 0))]
               [state (population iid build unique not-null without cols n)]
               [cur (sql-write-cursor tx tm)]
               [rc (handle
                     (sql-write-scan! cur tm mask)
                     [(WriteRow row) (add-row! state tx cols n where-terms row)])]
               [checked (if (= rc 0)
                            (with-view ([order state -> order]) (check-sorted order))
                            rc)])
          (cond
            [(!= checked 0) checked]
            [logged iid]
            [else
             (with-view #:mut ([tree state -> build])
               (tx-stage-built-index-flags! eng tx tid flags name sql tree))])))
      [(TableNotFound) -1]
      [(Conflict) -1]))))

;; Return the new index id or a negated SQLite error. On failure even a
;; partially logged build leaves earlier writes and schema entries intact.
(define-fn (sql-populate-index-partial! [eng : (Ref DbEngine)] [tx : (Mut TxState)]
                                        [tm : (Ref BvTableMeta)]
                                        [cols : (Ref (Slice SqlIndexColumn n))] [n : u64]
                                        [unique : bool] [not-null : bool]
                                        [where-terms : (Ref (Vec SqlPartialTerm))]
                                        [name : (Ref (Slice u8 nn))] [nn : u64]
                                        [sql : (Ref (Slice u8 ns))] [ns : u64]) -> i32
  #:effects (WriteInterrupted SqlCollate)
  (let* ([ddl (tx-ddl-savepoint tx)] [data (tx-write-count tx)]
         [indexes (tx-idx-write-count tx)] [cuts (tx-trunc-count tx)]
         [nb (bytes-from-slice name nn)] [sb (bytes-from-slice sql ns)]
         [rc (populate! eng tx tm cols n unique not-null where-terms nb sb)])
    (when (< rc 0)
      (tx-rollback-to-with-trunc! tx data indexes cuts)
      (tx-ddl-rollback-to! eng tx ddl))
    rc))

(define-fn (sql-populate-index! [eng : (Ref DbEngine)] [tx : (Mut TxState)]
                                [tm : (Ref BvTableMeta)]
                                [cols : (Ref (Slice SqlIndexColumn n))] [n : u64] [unique : bool] [not-null : bool]
                                [name : (Ref (Slice u8 nn))] [nn : u64]
                                [sql : (Ref (Slice u8 ns))] [ns : u64]) -> i32
  #:effects (WriteInterrupted SqlCollate)
  (let ([empty-terms (vec-new #:types (SqlPartialTerm))])
    (sql-populate-index-partial! eng tx tm cols n unique not-null empty-terms name nn sql ns)))

;; A table can have any number of foreign keys referencing the same parent.
;; Keep only the child column masks and the deferral policy, in catalog order.
(define-struct DropReference #:layout c [mask : u64] [deferred : bool])
(define-struct SqlDropRules #:layout c
  [width : u64] [columns : u64] [refs : (Vec DropReference)])

(define-fn (sql-drop-rules-new [width : u64]) -> SqlDropRules
  (SqlDropRules width 0 (vec-new #:types (DropReference))))

(define-fn (sql-drop-key! [rules : (Mut SqlDropRules)] [cols : (Ref (Slice i32 n))]
                          [n : u64] [deferred : bool]) -> bool
  (let ([width (field rules width)])
    (when (or (= n 0) (> n 16) (> width 64)) (return #f))
    (var [mask : u64 0])
    (for-index ([j n])
      (let ([col (zext u64 (slice-ref cols j))])
        (when (>= col width) (return #f))
        (set! mask (bitor mask (shl 1 col)))))
    (set-field! rules columns (bitor (field rules columns) mask))
    (with-view #:mut ([refs rules -> refs])
      (vec-push! refs (DropReference mask deferred)))
    #t))

;; SQL exempts a composite child key whenever any component is NULL.
;; Bit 0 records a deferred reference. Bit 1 stops rule evaluation at the
;; first immediate reference while allowing the cursor to check later rows.
(define-fn (drop-flags [rules : (Ref SqlDropRules)] [row : (Ref BvRowBuf)] [prior : i32]) -> i32
  (let ([width (field rules width)] [mask (field rules columns)])
    (var [present : u64 0])
    (when (<= width 64)
      (for-index ([i width])
        (let ([bit : u64 (shl 1 i)])
          (when (and (!= (bitand mask bit) 0) (!= (field (bv-rowbuf-get row i) tag) (BV_TAG_NULL)))
            (set! present (bitor present bit))))))
    (with-view ([refs rules -> refs])
      (let-view ([(keys n) (vec-slice refs)])
        (loop ([i : u64 0] [flags : i32 prior])
          (if (< i n)
              (let* ([key (slice-ref keys i)] [required (field key mask)])
                (cond
                  [(!= (bitand required present) required) (recur (+! i 1) flags)]
                  [(field key deferred) (recur (+! i 1) 1)]
                  [else (bitor flags 2)]))
              flags))))))

(define-fn (sql-drop-check! [tx : (Mut TxState)] [tm : (Ref BvTableMeta)]
                            [rules : (Ref SqlDropRules)] [deferred : (Mut bool)]) -> i32
  #:effects (WriteInterrupted)
  (mut-set! deferred #f)
  (when (!= (field rules width) (zext u64 (field tm ncols))) (return 11))
  (when (= (field rules columns) 0) (return 0))
  (handle
    (let ([cur (sql-write-cursor tx tm)])
      (var [flags : i32 0])
      (let ([rc (handle
                  (sql-write-scan! cur tm (field rules columns))
                  [(WriteRow row)
                   (when (< flags 2) (set! flags (drop-flags rules row flags)))
                   0])])
        (when (!= rc 0) (return (- 0 rc)))
        (mut-set! deferred (!= (bitand flags 1) 0))
        (if (>= flags 2) 787 0)))
    [(TableNotFound) 1]))
