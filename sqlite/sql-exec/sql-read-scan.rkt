#lang bedrock

;; The planner supplies an exact interval, direction and offset. Only
;; non-covering index scans fetch table records. Transaction reads use
;; the SSI path even when every value can be decoded from the key.
(require bedrock/std/optional-box "../storage/mvcc.rkt" "../common/bytes.rkt" "../sql-core/sql-key-buffer.rkt" "../sql-core/sql-in.rkt"
         (only-in "../sql-plan/sql-plan-ordered.rkt" SqlOrderedPlan)
         (only-in "../sql-plan/sql-plan-probe.rkt" InListPlan)
         (only-in "../sql-plan/sql-plan-base.rkt" SqlBasePlan)
         (only-in "../sql-core/sql-aggregate-scan.rkt" sql-engine-count sql-tx-count)
         (only-in "../sql-plan/sql-plan-or.rkt" OrUnionPlan SqlOrBranch VisitBranch sql-or-visit)
         "../sql-core/sql-range.rkt"
         (only-in "../runtime/sql-sets.rkt" sql-rowids-new sql-rowids-insert!
                  sql-unique-keys-new sql-duplicate-key!))

(provide sql-read-ordered sql-read-ordered-obj sql-read-ordered-tx!
         ReadContinue sql-read-base sql-read-base-obj sql-read-base-tx! sql-track-base!
         sql-base-count sql-base-count-tx!)

(define-fn (sql-read-ordered [eng : (Ref DbEngine)] [table : u32] [idx : u32]
                              [path : (Ref SqlOrderedPlan)]
                              [low : (Ref SqlIndexKey)] [high : (Ref SqlIndexKey)]) -> u64
  #:effects (TableNotFound EmitKvSpan KEmitKeySpan)
  (let ([off (field path offset)] [lim (field path limit)] [desc (field path reverse)]
        [cid (field path clustered-idx)] [is-cpk (field path is-clustered-pk)])
    (cond
      [(or (field path empty) (= lim 0)) 0]
      [(< (field path slot) 0)
       (if (>= cid 0)
           (handle
             (if desc
                 (db-engine-idx-scan-all-kv-offset-desc-span-fast eng (zext u32 cid) off lim)
                 (db-engine-idx-scan-all-kv-offset-span-fast eng (zext u32 cid) off lim))
             [(KEmitKvSpan _kb _ko _kl vbuf voff vlen) (perform EmitKvSpan 0 vbuf voff vlen)])
           (let ([lo (field path lo)] [hi (field path hi)])
             (if desc
                 (db-engine-table-scan-range-offset-desc-span-fast eng table lo hi off lim)
                 (db-engine-table-scan-range-offset-span-fast eng table lo hi off lim))))]
      [else
       (let ([lo (index-key-bytes low)] [hi (index-key-bytes high)])
         (cond
           [is-cpk
            (handle
              (if desc
                  (db-engine-idx-scan-kv-offset-desc-span-fast eng idx lo hi off lim)
                  (db-engine-idx-scan-kv-offset-span-fast eng idx lo hi off lim))
              [(KEmitKvSpan _kb _ko _kl vbuf voff vlen) (perform EmitKvSpan 0 vbuf voff vlen)])]
           [(field path covering) (db-engine-idx-scan-keys-offset-span-fast eng idx lo hi off lim desc)]
           [(>= cid 0)
            (handle
              (if desc
                  (db-engine-idx-scan-clustered-rows-offset-desc-span-fast eng idx (zext u32 cid) lo hi off lim)
                  (db-engine-idx-scan-clustered-rows-offset-span-fast eng idx (zext u32 cid) lo hi off lim))
              [(KEmitKvSpan _kb _ko _kl vbuf voff vlen) (perform EmitKvSpan 0 vbuf voff vlen)])]
           [desc (db-engine-idx-scan-rows-offset-desc-span-fast eng idx table lo hi off lim)]
           [else (db-engine-idx-scan-rows-offset-span-fast eng idx table lo hi off lim)]))])))

(define-fn (sql-read-ordered-obj [eng : (Ref DbEngine)] [table : u32] [idx : u32]
                                 [path : (Ref SqlOrderedPlan)]
                                 [low : (Ref SqlIndexKey)] [high : (Ref SqlIndexKey)]) -> u64
  #:effects (TableNotFound EmitKvSpan KEmitKeySpan)
  (let ([off (field path offset)] [lim (field path limit)] [desc (field path reverse)]
        [cid (field path clustered-idx)] [is-cpk (field path is-clustered-pk)])
    (cond
      [(or (field path empty) (= lim 0)) 0]
      [(< (field path slot) 0)
       (if (>= cid 0)
           (handle
             (if desc
                 (db-engine-idx-scan-all-kv-offset-desc-span-obj eng (zext u32 cid) off lim)
                 (db-engine-idx-scan-all-kv-offset-span-obj eng (zext u32 cid) off lim))
             [(KEmitKvSpan _kb _ko _kl vbuf voff vlen) (perform EmitKvSpan 0 vbuf voff vlen)])
           (let ([lo (field path lo)] [hi (field path hi)])
             (if desc
                 (db-engine-table-scan-range-offset-desc-span-obj eng table lo hi off lim)
                 (db-engine-table-scan-range-offset-span-obj eng table lo hi off lim))))]
      [else
       (let ([lo (index-key-bytes low)] [hi (index-key-bytes high)])
         (cond
           [is-cpk
            (handle
              (if desc
                  (db-engine-idx-scan-kv-offset-desc-span-obj eng idx lo hi off lim)
                  (db-engine-idx-scan-kv-offset-span-obj eng idx lo hi off lim))
              [(KEmitKvSpan _kb _ko _kl vbuf voff vlen) (perform EmitKvSpan 0 vbuf voff vlen)])]
           [(field path covering) (db-engine-idx-scan-keys-offset-span-obj eng idx lo hi off lim desc)]
           [(>= cid 0)
            (handle
              (if desc
                  (db-engine-idx-scan-clustered-rows-offset-desc-span-obj eng idx (zext u32 cid) lo hi off lim)
                  (db-engine-idx-scan-clustered-rows-offset-span-obj eng idx (zext u32 cid) lo hi off lim))
              [(KEmitKvSpan _kb _ko _kl vbuf voff vlen) (perform EmitKvSpan 0 vbuf voff vlen)])]
           [desc (db-engine-idx-scan-rows-offset-desc-span-obj eng idx table lo hi off lim)]
           [else (db-engine-idx-scan-rows-offset-span-obj eng idx table lo hi off lim)]))])))

(define-fn (sql-read-ordered-tx! [tx : (Mut TxState)] [table : u32] [idx : u32]
                                  [path : (Ref SqlOrderedPlan)]
                                  [low : (Ref SqlIndexKey)] [high : (Ref SqlIndexKey)]) -> u64
  #:effects (TableNotFound EmitKvSpan KEmitKeySpan)
  (let ([off (field path offset)] [lim (field path limit)] [desc (field path reverse)]
        [cid (field path clustered-idx)] [is-cpk (field path is-clustered-pk)])
    (cond
      [(or (field path empty) (= lim 0)) 0]
      [(< (field path slot) 0)
       (if (>= cid 0)
           (handle
             (if desc
                 (tx-idx-scan-all-kv-offset-desc-span tx (zext u32 cid) off lim)
                 (tx-idx-scan-all-kv-offset-span tx (zext u32 cid) off lim))
             [(KEmitKvSpan _kb _ko _kl vbuf voff vlen) (perform EmitKvSpan 0 vbuf voff vlen)])
           (let ([lo (field path lo)] [hi (field path hi)])
             (if desc
                 (tx-table-scan-range-offset-desc-span tx table lo hi off lim)
                 (tx-table-scan-range-offset-span tx table lo hi off lim))))]
      [else
       (let ([lo (index-key-bytes low)] [hi (index-key-bytes high)])
         (cond
           [is-cpk
            (handle
              (if desc
                  (tx-idx-scan-kv-offset-desc-span tx idx lo hi off lim)
                  (tx-idx-scan-kv-offset-span tx idx lo hi off lim))
              [(KEmitKvSpan _kb _ko _kl vbuf voff vlen) (perform EmitKvSpan 0 vbuf voff vlen)])]
           [(field path covering) (tx-idx-scan-keys-offset-span tx idx lo hi off lim desc)]
           [(>= cid 0)
            (handle
              (if desc
                  (tx-idx-scan-clustered-rows-offset-desc-span tx idx (zext u32 cid) lo hi off lim)
                  (tx-idx-scan-clustered-rows-offset-span tx idx (zext u32 cid) lo hi off lim))
              [(KEmitKvSpan _kb _ko _kl vbuf voff vlen) (perform EmitKvSpan 0 vbuf voff vlen)])]
           [desc (tx-idx-scan-rows-offset-desc-span tx idx table lo hi off lim)]
           [else (tx-idx-scan-rows-offset-span tx idx table lo hi off lim)]))])))

(define-effect (ReadContinue) -> bool #:call)
(define-effect (ReadKeys [index : u32] [low : (Ref Bytes)] [high : (Ref Bytes)]) -> Unit #:call)
(define-effect (ReadPoint [id : i64]) -> Unit #:call)
(define-effect (ReadRange [lo : i64] [hi : i64]) -> Unit #:call)
(define-effect (ReadInterval [index : u32] [low : (Ref Bytes)] [high : (Ref Bytes)]) -> Unit #:call)

(define-fn (probe! [keys : (Ref SqlProbes)] [i : u64] [id : i32]
                   [lo : (Mut Bytes)] [hi : (Mut Bytes)]) -> bool
  #:effects (ReadPoint ReadInterval)
  (when (field keys pk)
    (var [pk : i64 0])
    (unless (sql-probe-rowid keys i pk) (return #f))
    (perform ReadPoint pk)
    (return #t))
  (let ([len (sql-probe-bounds! keys i hi)])
    (when (or (< id 0) (= len 0) (> len (bytes-len hi))) (return #f))
    (bytes-clear! lo)
    (bytes-append-sub! lo hi 0 len)
    (perform ReadInterval (trunc u32 id) lo hi)
    #t))

(define-fn (visit-probes [plan : (Ref InListPlan)]) -> bool
  #:effects (ReadPoint ReadInterval ReadContinue)
  (when (field plan empty-result) (return #t))
  (let ([count (field (field plan cost) keys)] [lo (bytes-empty)] [hi (bytes-empty)])
    (when (or (<= count 0) (> count 256)) (return #f))
    (let-view ([slot (field plan probes)] [(xs n) (optional-box-view slot)])
      (and (> n 0)
           (let-view ([keys (slice-at xs 0)])
             (loop ([i : u64 0])
               (or (>= i (zext u64 count))
                   (and (probe! keys i (field plan engine-id) lo hi)
                        (or (not (perform ReadContinue)) (recur (+! i 1)))))))))))

(define-fn (visit-branch [path : (Ref SqlOrBranch)]) -> bool
  #:effects (ReadPoint ReadRange ReadInterval ReadContinue)
  (let ([mode (field path mode)])
    (cond
      [(= mode SCAN_MODE_PK_POINT) (perform ReadPoint (field path lo)) #t]
      [(= mode SCAN_MODE_PK_RANGE) (perform ReadRange (field path lo) (field path hi)) #t]
      [(= mode SCAN_MODE_SEC_IDX)
       (with-view ([lo path -> lower] [hi path -> upper])
         (perform ReadInterval (trunc u32 (field path id)) lo hi))
       #t]
      [(= mode SCAN_MODE_IN_LIST) (with-view ([probes path -> probes]) (visit-probes probes))]
      [else #f])))

(define-fn (visit-or [multi : (Ref OrUnionPlan)]) -> bool
  #:effects (ReadPoint ReadRange ReadInterval ReadContinue)
  (handle (sql-or-visit multi)
    [(VisitBranch path) (and (visit-branch path) (perform ReadContinue))]))

(define-fn (visit-base [plan : (Ref SqlBasePlan)] [keys : bool]) -> bool
  #:effects (ReadPoint ReadRange ReadInterval ReadKeys ReadContinue)
  (let ([mode (field plan mode)] [pk (field plan pk)])
    (cond
      [(= mode SCAN_MODE_EMPTY) #t]
      [(= mode SCAN_MODE_PK_POINT) (perform ReadPoint (field pk point-key)) #t]
      [(or (= mode SCAN_MODE_FULL) (= mode SCAN_MODE_PK_RANGE))
       (perform ReadRange (field pk lo) (field pk hi)) #t]
      [(= mode SCAN_MODE_IN_LIST) (with-view ([inp plan -> inp]) (visit-probes inp))]
      [(= mode SCAN_MODE_OR_UNION) (with-view ([orp plan -> orp]) (visit-or orp))]
      [(and (= mode SCAN_MODE_SEC_IDX) (>= (field plan iid) 0))
       (with-view ([low plan -> lo] [high plan -> hi])
         (let ([idx (trunc u32 (field plan iid))] [lo (index-key-bytes low)] [hi (index-key-bytes high)])
           (if (and keys (field plan covering))
               (perform ReadKeys idx lo hi)
               (perform ReadInterval idx lo hi))))
       #t]
      [else #f])))

;; The evaluator may start another lookup or modify a private row.
;; End the point borrow before handing the record to the expression code.
(define-fn (copy-record! [record : (Mut Bytes)] [data : (Ref Bytes)] [off : u64] [len : u64]) -> Unit
  #:effects (TableNotFound)
  (let ([n (bytes-len data)])
    (unless (and (<= off n) (<= len (- n off))) (perform TableNotFound))
    (bytes-clear! record)
    (bytes-append-sub! record data off len)))

(define-fn (read-paths [eng : (Ref DbEngine)] [plan : (Ref SqlBasePlan)]
                       [keys : bool] [mode : (Mut i32)]) -> bool
  #:effects (TableNotFound EmitKvSpan KEmitKeySpan ReadContinue)
  (let ([record (bytes-empty)] [table (field plan table)])
    (handle (visit-base plan keys)
      [(ReadKeys idx lo hi)
       (mut-set! mode SCAN_MODE_SEC_IDX)
       (ignore (db-engine-idx-scan-keys-offset-span-fast eng idx lo hi 0 #xffffffffffffffff #f))]
      [(ReadPoint id)
       (mut-set! mode SCAN_MODE_PK_POINT)
       (when (handle (db-engine-get-span-fast eng table id)
               [(EmitValSpan data off len) (copy-record! record data off len)])
         (perform EmitKvSpan id record 0 (bytes-len record)))]
      [(ReadRange lo hi)
       (mut-set! mode SCAN_MODE_PK_RANGE)
       (db-engine-scan-range-span-fast eng table lo hi)]
      [(ReadInterval idx lo hi)
       (mut-set! mode SCAN_MODE_SEC_IDX)
       (db-engine-idx-scan-rows-span-fast eng idx table lo hi)])))

(define-fn (read-paths-tx! [tx : (Mut TxState)] [plan : (Ref SqlBasePlan)]
                           [keys : bool] [mode : (Mut i32)]) -> bool
  #:effects (TableNotFound EmitKvSpan KEmitKeySpan ReadContinue)
  (let ([record (bytes-empty)] [table (field plan table)])
    (handle (visit-base plan keys)
      [(ReadKeys idx lo hi)
       (mut-set! mode SCAN_MODE_SEC_IDX)
       (ignore (tx-idx-scan-keys-offset-span tx idx lo hi 0 #xffffffffffffffff #f))]
      [(ReadPoint id)
       (mut-set! mode SCAN_MODE_PK_POINT)
       (when (handle (tx-get-span tx table id)
               [(EmitValSpan data off len) (copy-record! record data off len)])
         (perform EmitKvSpan id record 0 (bytes-len record)))]
      [(ReadRange lo hi)
       (mut-set! mode SCAN_MODE_PK_RANGE)
       (tx-scan-range-span tx table lo hi)]
      [(ReadInterval idx lo hi)
       (mut-set! mode SCAN_MODE_SEC_IDX)
       (tx-idx-scan-rows-span tx idx table lo hi #f)])))

(define-fn (read-clustered-paths [eng : (Ref DbEngine)] [plan : (Ref SqlBasePlan)]
                                 [cid : u32] [keys : bool] [mode : (Mut i32)]) -> bool
  #:effects (TableNotFound KEmitKvSpan KEmitKeySpan ReadContinue)
  (handle (visit-base plan keys)
    [(ReadKeys idx lo hi)
     (mut-set! mode SCAN_MODE_SEC_IDX)
     (ignore (db-engine-idx-scan-keys-offset-span-fast eng idx lo hi 0 #xffffffffffffffff #f))]
    [(ReadPoint _id) (void)]
    [(ReadRange _lo _hi)
     (mut-set! mode SCAN_MODE_FULL)
     (db-engine-idx-scan-all-kv-span-fast eng cid)]
    [(ReadInterval idx lo hi)
     (mut-set! mode SCAN_MODE_SEC_IDX)
     (if (= idx cid)
         (db-engine-idx-scan-kv-span-fast eng cid lo hi)
         (db-engine-idx-scan-clustered-rows-span-fast eng idx cid lo hi))]))

(define-fn (read-clustered-paths-tx! [tx : (Mut TxState)] [plan : (Ref SqlBasePlan)]
                                     [cid : u32] [keys : bool] [mode : (Mut i32)]) -> bool
  #:effects (TableNotFound KEmitKvSpan KEmitKeySpan ReadContinue)
  (handle (visit-base plan keys)
    [(ReadKeys idx lo hi)
     (mut-set! mode SCAN_MODE_SEC_IDX)
     (ignore (tx-idx-scan-keys-offset-span tx idx lo hi 0 #xffffffffffffffff #f))]
    [(ReadPoint _id) (void)]
    [(ReadRange _lo _hi)
     (mut-set! mode SCAN_MODE_FULL)
     (tx-idx-scan-all-kv-span tx cid)]
    [(ReadInterval idx lo hi)
     (mut-set! mode SCAN_MODE_SEC_IDX)
     (if (= idx cid)
         (tx-idx-scan-kv-span tx cid lo hi)
         (tx-idx-scan-clustered-rows-span tx idx cid lo hi))]))

(define-fn (read-paths-obj [eng : (Ref DbEngine)] [plan : (Ref SqlBasePlan)]
                           [keys : bool] [mode : (Mut i32)]) -> bool
  #:effects (TableNotFound EmitKvSpan KEmitKeySpan ReadContinue)
  (let ([record (bytes-empty)] [table (field plan table)])
    (handle (visit-base plan keys)
      [(ReadKeys idx lo hi)
       (mut-set! mode SCAN_MODE_SEC_IDX)
       (ignore (db-engine-idx-scan-keys-offset-span-obj eng idx lo hi 0 #xffffffffffffffff #f))]
      [(ReadPoint id)
       (mut-set! mode SCAN_MODE_PK_POINT)
       (when (handle (db-engine-get-span-fast eng table id)
               [(EmitValSpan data off len) (copy-record! record data off len)])
         (perform EmitKvSpan id record 0 (bytes-len record)))]
      [(ReadRange lo hi)
       (mut-set! mode SCAN_MODE_PK_RANGE)
       (db-engine-scan-range-span-obj eng table lo hi)]
      [(ReadInterval idx lo hi)
       (mut-set! mode SCAN_MODE_SEC_IDX)
       (db-engine-idx-scan-rows-span-obj eng idx table lo hi)])))

(define-fn (read-clustered-paths-obj [eng : (Ref DbEngine)] [plan : (Ref SqlBasePlan)]
                                     [cid : u32] [keys : bool] [mode : (Mut i32)]) -> bool
  #:effects (TableNotFound KEmitKvSpan KEmitKeySpan ReadContinue)
  (handle (visit-base plan keys)
    [(ReadKeys idx lo hi)
     (mut-set! mode SCAN_MODE_SEC_IDX)
     (ignore (db-engine-idx-scan-keys-offset-span-obj eng idx lo hi 0 #xffffffffffffffff #f))]
    [(ReadPoint _id) (void)]
    [(ReadRange _lo _hi)
     (mut-set! mode SCAN_MODE_FULL)
     (db-engine-idx-scan-all-kv-span-obj eng cid)]
    [(ReadInterval idx lo hi)
     (mut-set! mode SCAN_MODE_SEC_IDX)
     (if (= idx cid)
         (db-engine-idx-scan-kv-span-obj eng cid lo hi)
         (db-engine-idx-scan-clustered-rows-span-obj eng idx cid lo hi))]))

(define-fn (sql-read-base-obj [eng : (Ref DbEngine)] [plan : (Ref SqlBasePlan)]
                              [keys : bool] [mode : (Mut i32)]) -> bool
  #:effects (TableNotFound EmitKvSpan KEmitKeySpan ReadContinue)
  (let ([cid (field plan clustered-idx)])
    (cond
      [(and (>= cid 0) (= (field plan mode) SCAN_MODE_OR_UNION))
       (let ([seen (sql-unique-keys-new)])
         (handle (read-clustered-paths-obj eng plan (zext u32 cid) #f mode)
           [(KEmitKvSpan kbuf koff klen vbuf voff vlen)
            (let-view ([(ks kn) (bytes-slice kbuf)])
              (when (and (<= koff kn) (<= klen (- kn koff)))
                (let-view ([kp (sub-slice ks koff klen)])
                  (unless (sql-duplicate-key! seen 0 kp klen)
                    (perform EmitKvSpan 0 vbuf voff vlen)))))]))]
      [(>= cid 0)
       (handle (read-clustered-paths-obj eng plan (zext u32 cid) keys mode)
         [(KEmitKvSpan _kb _ko _kl vbuf voff vlen)
          (perform EmitKvSpan 0 vbuf voff vlen)])]
      [(!= (field plan mode) SCAN_MODE_OR_UNION)
       (read-paths-obj eng plan keys mode)]
      [else
       (let ([seen (sql-rowids-new)])
         (handle (read-paths-obj eng plan #f mode)
           [(EmitKvSpan key buf off len)
            (when (sql-rowids-insert! seen key) (perform EmitKvSpan key buf off len))]))])))

;; An OR may reach the same row through several keys. Suppress repeats
;; only at emission. All reads still register with the transaction.
(define-fn (sql-read-base [eng : (Ref DbEngine)] [plan : (Ref SqlBasePlan)]
                          [keys : bool] [mode : (Mut i32)]) -> bool
  #:effects (TableNotFound EmitKvSpan KEmitKeySpan ReadContinue)
  (let ([cid (field plan clustered-idx)])
    (cond
      [(and (>= cid 0) (= (field plan mode) SCAN_MODE_OR_UNION))
       (let ([seen (sql-unique-keys-new)])
         (handle (read-clustered-paths eng plan (zext u32 cid) #f mode)
           [(KEmitKvSpan kbuf koff klen vbuf voff vlen)
            (let-view ([(ks kn) (bytes-slice kbuf)])
              (when (and (<= koff kn) (<= klen (- kn koff)))
                (let-view ([kp (sub-slice ks koff klen)])
                  (unless (sql-duplicate-key! seen 0 kp klen)
                    (perform EmitKvSpan 0 vbuf voff vlen)))))]))]
      [(>= cid 0)
       (handle (read-clustered-paths eng plan (zext u32 cid) keys mode)
         [(KEmitKvSpan _kb _ko _kl vbuf voff vlen)
          (perform EmitKvSpan 0 vbuf voff vlen)])]
      [(!= (field plan mode) SCAN_MODE_OR_UNION)
       (read-paths eng plan keys mode)]
      [else
       (let ([seen (sql-rowids-new)])
         (handle (read-paths eng plan #f mode)
           [(EmitKvSpan key buf off len)
            (when (sql-rowids-insert! seen key) (perform EmitKvSpan key buf off len))]))])))

(define-fn (sql-read-base-tx! [tx : (Mut TxState)] [plan : (Ref SqlBasePlan)]
                              [keys : bool] [mode : (Mut i32)]) -> bool
  #:effects (TableNotFound EmitKvSpan KEmitKeySpan ReadContinue)
  (let ([cid (field plan clustered-idx)])
    (cond
      [(and (>= cid 0) (= (field plan mode) SCAN_MODE_OR_UNION))
       (let ([seen (sql-unique-keys-new)])
         (handle (read-clustered-paths-tx! tx plan (zext u32 cid) #f mode)
           [(KEmitKvSpan kbuf koff klen vbuf voff vlen)
            (let-view ([(ks kn) (bytes-slice kbuf)])
              (when (and (<= koff kn) (<= klen (- kn koff)))
                (let-view ([kp (sub-slice ks koff klen)])
                  (unless (sql-duplicate-key! seen 0 kp klen)
                    (perform EmitKvSpan 0 vbuf voff vlen)))))]))]
      [(>= cid 0)
       (handle (read-clustered-paths-tx! tx plan (zext u32 cid) keys mode)
         [(KEmitKvSpan _kb _ko _kl vbuf voff vlen)
          (perform EmitKvSpan 0 vbuf voff vlen)])]
      [(!= (field plan mode) SCAN_MODE_OR_UNION)
       (read-paths-tx! tx plan keys mode)]
      [else
       (let ([seen (sql-rowids-new)])
         (handle (read-paths-tx! tx plan #f mode)
           [(EmitKvSpan key buf off len)
            (when (sql-rowids-insert! seen key) (perform EmitKvSpan key buf off len))]))])))

;; A contradiction is independent of the snapshot. Otherwise register
;; exactly the first observed-empty interval or probe set. A concurrent
;; insertion into that range can invalidate this result.
(define-fn (sql-track-base! [tx : (Mut TxState)] [plan : (Ref SqlBasePlan)]) -> Unit
  (unless (= (field plan mode) SCAN_MODE_EMPTY) (return))
  (let ([pk (field plan pk)] [idx (field plan idx)] [table (field plan table)]
        [cid (field plan clustered-idx)])
    (with-view ([inp plan -> inp] [orp plan -> orp])
      (when (or (field pk empty-range) (field idx empty) (field inp empty-result)) (return))
      (cond
        [(and (>= (field plan iid) 0) (= (field (field idx cost) rows) 0))
         (with-view ([lo plan -> lo] [hi plan -> hi])
           (ignore (tx-idx-range-count tx (trunc u32 (field plan iid))
                                       (index-key-bytes lo) (index-key-bytes hi))))]
        [else
         (ignore
           (handle
             (cond
               [(= (field (field inp cost) rows) 0) (visit-probes inp)]
               [(and (> (field orp n-branches) 0) (= (field orp total-est) 0)) (visit-or orp)]
               [(and (not (field pk is-point)) (= (field pk est-rows) 0))
                (perform ReadRange (field pk lo) (field pk hi)) #t]
               [else #t])
             [(ReadPoint id) (ignore (tx-table-range-count tx table id id))]
             [(ReadRange lo hi)
              (if (>= cid 0)
                  (ignore (tx-idx-count-tracked tx (zext u32 cid)))
                  (ignore (tx-table-range-count tx table lo hi)))]
             [(ReadInterval id lo hi) (ignore (tx-idx-range-count tx id lo hi))]
             [(ReadContinue) #t]))]))))

(define-fn (sql-base-count [eng : (Ref DbEngine)] [plan : (Ref SqlBasePlan)]) -> i64
  (with-view ([probe plan -> count] [lo plan -> lo] [hi plan -> hi])
    (sql-engine-count eng probe (index-key-bytes lo) (index-key-bytes hi))))

(define-fn (sql-base-count-tx! [tx : (Mut TxState)] [plan : (Ref SqlBasePlan)]) -> i64
  (with-view ([probe plan -> count] [lo plan -> lo] [hi plan -> hi])
    (sql-tx-count tx probe (index-key-bytes lo) (index-key-bytes hi))))
