#lang bedrock

;; ============================================================================
;; Bedrock Native Pull-Based Volcano Streaming Query Engine (`sqlite/volcano.rkt`)
;;
;; Implements all Volcano operators directly on top of Bedrock's MVCC B+Tree /
;; KB+Tree cursors (`TxTableCursor`, `TxIndexCursor`, `tx-get-span`), with:
;;   - Zero-copy pinned-leaf fused scan + filter + direct projection
;;   - Reusable flat `BvRowBuf` buffers (zero per-row heap allocations)
;;   - Filter-before-project bounded max-heap `BvTopK` with in-place heapsort
;;   - Flat slab+cells `BvDistinct` and `BvHashJoin`
;;   - Direct closed-union dispatch with automatic structural drop
;;   - Exact cooperative `DB_YIELD` budget, TSan-safe `sqlite3_interrupt`,
;;     CoW page error checking, and `SQLITE_STMTSTATUS_*` accounting
;;   - Direct operator construction by the checked sql-plan.rkt builder
;; ============================================================================

(require bedrock/std/vec
         "../common/bytes.rkt"
         "../storage/storage-io.rkt"
         "../common/aggregate.rkt"
         "../storage/btree.rkt"
         "../format/key-codec.rkt"
         "../storage/kbtree.rkt"
         "../storage/mvcc.rkt"
         "volcano-expr.rkt"
         (only-in "sql-sets.rkt" SqlUniqueKeys sql-unique-keys-new sql-duplicate-key!))

(provide BV_RC_ROW BV_RC_DONE BV_RC_YIELD BV_RC_ERROR
         BvExecCtx
         BvPlan
         BvStepMeta
         bv-new-plan bv-prog-single-col1
         BvNode BvEmptyState BvPkPointState BvTableScanState BvIdxScanState
         BvInListState BvOrUnionState BvLooseSkipState BvFilterState BvRemapColsState
         BvProjectState BvLimitOffsetState BvDistinctState BvTopKState BvTopKEntry
         BvUnionAllState BvNljState BvPkInljState BvIdxInljState BvHashJoinState
         BvConstRowsState BvAggState BvAggSlot
         NEmpty NPkPoint NTableScan NIdxScan NInListScan NOrUnionScan NLooseSkip
         NFilter NRemapCols NProject NLimitOffset NDistinct NTopK NUnionAll
         NNlj NPkInlj NIdxInlj NHashJoin NConstRows NAgg
         bv-plan-rewind-index!
         bv-plan-step!)

;; ============================================================================
;; 1. Constants & Execution Context
;; ============================================================================

(define-fn (BV_RC_ROW)   -> i32 0)
(define-fn (BV_RC_DONE)  -> i32 1)
(define-fn (BV_RC_YIELD) -> i32 2)
(define-fn (BV_RC_ERROR) -> i32 -1)
;; Internal dispatch sentinel. Never returned to a caller of bv-plan-step!.
(define-fn (BV_NOT_SCAN) -> i32 3)

(define-fn (bv-u64-min [a : u64] [b : u64]) -> u64 #:inline always
  #:ensures (and (<= result a) (<= result b))
  (if (<= a b) a b))

;; A bounded cache of single-match index probes indexed by SSI read id. The
;; optional raw base row is owned by the plan, never borrowed from a page.
;; Length 0 denotes an empty slot, 1 a failed lookup, 2 an index-only match,
;; and N+2 a base row of length N. The data slab and slot table stop growing
;; at 4 MiB and 2 MiB for the entire plan.
(define-struct BvProbeSlot #:layout c
  [rid : i64] [off : u32] [len : u32])

(define-struct BvProbeMemo #:layout c
  [slots : (Vec BvProbeSlot)]
  [data : Bytes])

;; Execution context owned by `BvPlan`, passed mutably down every `next!` / `rewind!`.
(define-struct BvExecCtx #:layout c
  [eval-st         : BvEvalState]
  [eval-stk        : (Array BvCell 32)]
  [empty-cells     : (Vec BvCell)] ; shared empty cell vec for 1-row exprs
  [empty-slab      : Bytes]        ; shared empty bytes for 1-row exprs
  [interrupt-ptr   : (Ptr u8)]
  [interrupt-tick  : u32]
  [is-cow          : bool]
  [has-budget      : bool]
  [scans-remaining : u64]
  [fullscan-steps  : u64]
  [sort-count      : u64]
  [live-buf-rows   : u64]
  [peak-buf-rows   : u64]
  [err-code        : i32]
  [rebinds         : u64]
  [memo-enabled    : bool]
  [memo            : BvProbeMemo])

;; Compact step metadata returned from `bv-plan-step!` to C bridge.
(define-struct BvStepMeta #:layout c
  [rc             : i32]
  [err-code       : i32]
  [fullscan-steps : u64]
  [sort-count     : u64]
  [live-buf-rows  : u64]
  [peak-buf-rows  : u64]
  [rowid          : i64]
  [has-rowid      : bool])

;; Mutable small status carrier used inside `ScanKvSpan` / `KScanKeySpan` handlers.
(define-struct ScanResultBox #:layout c
  [rc  : i32] ; 0=ROW, 1=DONE/none-found, 2=YIELD, 3=FETCH_ROW, -1=ERROR
  [rid : i64])

(define-fn (bv-ctx-new) -> BvExecCtx
  (BvExecCtx (bv-eval-state-new)
             (array-repeat (bv-cell-null) 32)
             (vec-new #:types (BvCell))
             (bytes-empty)
             (sqlite-no-interrupt) ; replaced by the caller for each step
             0 #f #f 0 0 0 0 0 0 0 #f
             (BvProbeMemo (vec-new #:types (BvProbeSlot)) (bytes-empty))))

(define-fn (bv-ctx-buf-add! [ctx : (Mut BvExecCtx)] [n : u64]) -> Unit #:inline always
  (when (> n 0)
    (let ([live (+ (field ctx live-buf-rows) n)])
      (set-field! ctx live-buf-rows live)
      (when (> live (field ctx peak-buf-rows))
        (set-field! ctx peak-buf-rows live)))))

(define-fn (bv-ctx-buf-sub! [ctx : (Mut BvExecCtx)] [n : u64]) -> Unit #:inline always
  (let ([live (field ctx live-buf-rows)])
    (if (>= live n)
        (set-field! ctx live-buf-rows (- live n))
        (set-field! ctx live-buf-rows 0))))

(define-fn (bv-ctx-budget-exhausted? [ctx : (Ref BvExecCtx)]) -> bool #:inline always
  (and (field ctx has-budget) (= (field ctx scans-remaining) 0)))

(define-fn (bv-ctx-budget-consume! [ctx : (Mut BvExecCtx)] [n : u64]) -> Unit #:inline always
  (when (field ctx has-budget)
    (let ([rem (field ctx scans-remaining)])
      (if (>= rem n)
          (set-field! ctx scans-remaining (- rem n))
          (set-field! ctx scans-remaining 0)))))

(define-fn (bv-ctx-check-interrupt-now! [ctx : (Mut BvExecCtx)]) -> bool #:inline always
  (if (sqlite-interrupted? (field ctx interrupt-ptr))
      (begin (set-field! ctx err-code 9) #t)
      #f))

;; Amortized interrupt check inside tight loops (polls atomic every 16 rows -> ~0ns overhead, stops within <= 16 rows).
(define-fn (bv-ctx-check-interrupt-tick! [ctx : (Mut BvExecCtx)]) -> bool #:inline always
  (let ([t (+ (field ctx interrupt-tick) 1)])
    (set-field! ctx interrupt-tick t)
    (if (= (bitand t 15) 0)
        (bv-ctx-check-interrupt-now! ctx)
        #f)))

(define-fn (bv-ctx-check-page-err! [ctx : (Mut BvExecCtx)]) -> bool #:inline always
  (if (unlikely (field ctx is-cow))
      (let ([pe (sqlite_io_peek_page_err)])
        (if (!= pe 0)
            (begin
              (set-field! ctx err-code (if (= pe 1) 11 (if (= pe 3) 5 10)))
              #t)
            #f))
      #f))

;; ============================================================================
;; 2. Operator State Structs & Closed Recursive `BvNode` Union
;; ============================================================================

(define-struct BvEmptyState #:layout c
  [ncols : u32])

(define-struct BvPkPointState #:layout c
  [tm       : BvTableMeta]
  [pk       : i64]
  [col-mask : u64]
  [done     : bool])

(define-struct BvTableScanState #:layout c
  [tm                  : BvTableMeta]
  [scan-id             : u32]
  [pk-lo               : i64]
  [pk-hi               : i64]
  [skip-offset         : u64]
  [scan-desc           : bool]
  [col-mask            : u64]
  [filter-mask         : u64]
  [has-filter          : bool]
  [preds               : (Vec BvExprProg)]
  [has-proj            : bool]
  [has-expr-proj       : bool]
  [proj-preserves-rowid : bool]
  [proj-cols           : (Vec i32)]
  [proj-progs          : (Vec BvExprProg)]
  [cur-opened          : bool]
  [eof                 : bool]
  [cur                 : TxTableCursor]
  [kcur                : TxIndexCursor]
  [tmp-row             : BvRowBuf])

(define-struct BvIdxScanState #:layout c
  [tm                  : BvTableMeta]
  [im                  : BvIdxMeta]
  [idx-lo              : Bytes]
  [idx-hi              : Bytes]
  [skip-offset         : u64]
  [scan-desc           : bool]
  [is-covering         : bool]
  [col-mask            : u64]
  [filter-mask         : u64]
  [has-filter          : bool]
  [preds               : (Vec BvExprProg)]
  [has-proj            : bool]
  [has-expr-proj       : bool]
  [proj-preserves-rowid : bool]
  [proj-cols           : (Vec i32)]
  [proj-progs          : (Vec BvExprProg)]
  [cur-opened          : bool]
  [eof                 : bool]
  [need-pk             : bool]
  [cur                 : TxIndexCursor]
  [tmp-row             : BvRowBuf])

(define-struct BvInListState #:layout c
  [tm                   : BvTableMeta]
  [im                   : BvIdxMeta]
  [is-pk                : bool]
  [is-covering          : bool]
  [col-mask             : u64]
  [pk-keys              : (Vec i64)]
  [idx-vals             : (Vec BvCell)]
  [idx-val-slab         : Bytes]
  [has-proj             : bool]
  [proj-preserves-rowid : bool]
  [proj-cols            : (Vec i32)]
  [tmp-row              : BvRowBuf]
  [key-idx              : u64]
  [fast-root-init       : bool]
  [fast-root            : OptNode]
  [cur-opened           : bool]
  [cur-active           : bool]
  [need-pk              : bool]
  [cur                  : TxIndexCursor]
  [lo-k                 : Bytes]
  [hi-k                 : Bytes])

(define-struct BvOrUnionState #:layout c
  [ncols         : u32]
  [clear-rowid   : bool]
  [without-rowid : bool]
  [branches      : (Vec BvNode)]
  [br-idx        : u64]
  [dedup-keys    : (Vec i64)]
  [dedup-used    : (Vec u8)]
  [dedup-count   : u64]
  [dedup-cap     : u64]
  [dedup-pks     : SqlUniqueKeys])

(define-struct BvLooseSkipState #:layout c
  [tm        : BvTableMeta]
  [im        : BvIdxMeta]
  [col-ci    : i32]
  [col-aff   : u8]
  [idx-desc  : bool]
  [lossless  : bool]
  [started   : bool]
  [eof       : bool]
  [bound-k   : Bytes]
  [empty-k   : Bytes]
  [tmp-slab  : Bytes]
  [tmp-row   : BvRowBuf])

(define-struct BvConstRowsState #:layout c
  [ncols : u32]
  [nrows : u64]
  [pos   : u64]
  [cells : (Vec BvCell)]
  [slab  : Bytes])

(define-struct BvFilterState #:layout c
  [child : (Box BvNode)]
  [preds : (Vec BvExprProg)])

(define-struct BvRemapColsState #:layout c
  [child     : (Box BvNode)]
  [col-map   : (Vec i32)]
  [child-row : BvRowBuf])

(define-struct BvProjectState #:layout c
  [child           : (Box BvNode)]
  [n-projs         : u32]
  [direct-col      : (Vec i32)]
  [projs           : (Vec BvExprProg)]
  [preserves-rowid : bool]
  [child-row       : BvRowBuf])

(define-struct BvLimitOffsetState #:layout c
  [child       : (Box BvNode)]
  [offset      : u64]
  [init-offset : u64]
  [limit       : u64]
  [init-limit  : u64])

(define-struct BvDistinctState #:layout c
  [child      : (Box BvNode)]
  [ncols      : u32]
  [colls      : (Vec u8)]
  [seen-cells : (Vec BvCell)]
  [seen-slab  : Bytes]
  [hashes     : (Vec u64)]
  [next       : (Vec i64)]
  [head       : (Vec i64)]
  [n-seen     : u64]
  [nbuckets   : u64]
  ;; Exact membership for a single integer key in [-1024, 1023].
  ;; Keep the hash table authoritative for mixed types and other keys.
  [small-ints : (Array u64 32)])

(define-struct BvTopKEntry #:layout c
  [row-cells : (Vec BvCell)]
  [row-slab  : Bytes]
  [rowid     : i64]
  [has-rowid : bool]
  [key-cells : (Vec BvCell)]
  [key-slab  : Bytes]
  [orig-idx  : u64])

(define-struct BvTopKState #:layout c
  [child           : (Box BvNode)]
  [has-projs       : bool]
  [ncols           : u32]
  [direct-col      : (Vec i32)]
  [projs           : (Vec BvExprProg)]
  [preserves-rowid : bool]
  [n-order-by      : u32]
  [keys-on-child   : bool]
  [fast-key-col    : i32]
  [fast-desc       : bool]
  [fast-nulls      : u8]
  [fast-coll       : u8]
  [order-progs     : (Vec BvExprProg)]
  [order-desc      : (Vec u8)]
  [order-nulls     : (Vec u8)]
  [order-colls     : (Vec u8)]
  [offset          : u64]
  [limit           : u64]
  [cap             : u64]
  [heap            : (Vec BvTopKEntry)]
  [next-orig-idx   : u64]
  [emit-pos        : u64]
  [emit-end        : u64]
  [built           : bool]
  [child-row       : BvRowBuf]
  [proj-row        : BvRowBuf]
  [cand-keys       : BvRowBuf])

(define-struct BvUnionAllState #:layout c
  [ncols    : u32]
  [branches : (Vec BvNode)]
  [cur-idx  : u64])

(define-struct BvNljState #:layout c
  [left               : (Box BvNode)]
  [right              : (Box BvNode)]
  [join-kind          : u8]
  [lnc                : u32]
  [rnc                : u32]
  [ncols              : u32]
  [match-l            : (Vec u32)]
  [match-r            : (Vec u32)]
  [match-coll         : (Vec u8)]
  [skip-right-mask    : u64]
  [keep-left          : u64]
  [keep-right         : u64]
  [preds              : (Vec BvExprProg)]
  [outer-row          : BvRowBuf]
  [inner-row          : BvRowBuf]
  [has-outer          : bool]
  [outer-matched      : bool]
  [inner-needs-rewind : bool]
  [outer-eof          : bool])

(define-struct BvPkInljState #:layout c
  [outer          : (Box BvNode)]
  [join-kind      : u8]
  [tm             : BvTableMeta]
  [col-mask       : u64]
  [keep-left      : u64]
  [keep-right     : u64]
  [lnc            : u32]
  [rnc            : u32]
  [drv-prog       : BvExprProg]
  [drv-col        : i32]
  [drv-aff-l      : u8]
  [pushed-inner   : (Vec BvExprProg)]
  [extra-preds    : (Vec BvExprProg)]
  [outer-row      : BvRowBuf]
  [inner-row      : BvRowBuf]
  [fast-root-init : bool]
  [fast-root      : OptNode]
  [outer-eof      : bool])

(define-struct BvIdxInljState #:layout c
  [outer         : (Box BvNode)]
  [join-kind     : u8]
  [tm            : BvTableMeta]
  [im            : BvIdxMeta]
  [drv-r-ci      : i32]
  [is-covering   : bool]
  [unique-probe  : bool]
  [single-match  : bool]
  [probe-id      : u64]
  [col-mask      : u64]
  [keep-left     : u64]
  [keep-right    : u64]
  [lnc           : u32]
  [rnc           : u32]
  [drv-prog      : BvExprProg]
  [drv-col       : i32]
  [drv-aff-l     : u8]
  [drv-aff-r     : u8]
  [pushed-inner  : (Vec BvExprProg)]
  [extra-preds   : (Vec BvExprProg)]
  [cur-opened    : bool]
  [cur-active    : bool]
  [cur           : TxIndexCursor]
  [lo-k          : Bytes]
  [hi-k          : Bytes]
  [outer-row     : BvRowBuf]
  [inner-row     : BvRowBuf]
  [has-outer     : bool]
  [outer-matched : bool]
  [outer-eof     : bool])

(define-struct BvHashJoinState #:layout c
  [left             : (Box BvNode)]
  [right            : (Box BvNode)]
  [join-kind        : u8]
  [build-is-right   : bool]
  [lnc              : u32]
  [rnc              : u32]
  [keep-left        : u64]
  [keep-right       : u64]
  [keep-build       : u64]
  [n-equi           : u32]
  [fast-probe-col   : i32]
  [fast-probe-norm  : u8]
  [fast-aff-l       : u8]
  [fast-aff-r       : u8]
  [fast-coll        : u8]
  [equi-build-progs : (Vec BvExprProg)]
  [equi-probe-progs : (Vec BvExprProg)]
  [equi-norm-build  : (Vec u8)]
  [equi-norm-probe  : (Vec u8)]
  [equi-aff-l       : (Vec u8)]
  [equi-aff-r       : (Vec u8)]
  [equi-coll        : (Vec u8)]
  [step-res         : (Vec BvExprProg)]
  ;; Flat build arena + chained hash table
  [build-cells      : (Vec BvCell)]
  [build-slab       : Bytes]
  [build-nrows      : u64]
  [ht-head          : (Vec i64)]
  [ht-next          : (Vec i64)]
  [ht-hashes        : (Vec u64)]
  [ht-keys          : (Vec BvCell)]
  [ht-key-slab      : Bytes]
  [nbuckets         : u64]
  [built            : bool]
  [ht-valid         : bool]
  ;; Streaming probe state
  [probe-row        : BvRowBuf]
  [build-tmp        : BvRowBuf]
  [probe-keys       : BvRowBuf]
  [has-probe        : bool]
  [has-probe-keys   : bool]
  [probe-hash       : u64]
  [bucket-idx       : i64]
  [probe-matched    : bool]
  [probe-eof        : bool])

;; Pure POD accumulator slot for `BvAggState` (MIN/MAX bytes live in shared `agg-slab`).
;; `kind`: 0=COUNT(*), 1=COUNT(expr), 2=SUM, 3=TOTAL, 4=AVG, 5=MIN, 6=MAX.
(define-struct BvAggSlot #:layout c
  [cnt      : i64]
  [sum      : SqlSum]
  [has-best : bool]
  [best     : BvCell])

(define-struct BvAggState #:layout c
  [child          : (Box BvNode)]
  [child-ncols    : u32]
  [out-ncols      : u32]
  [needs-rep      : bool]
  [n-group-by     : u32]
  [group-progs    : (Vec BvExprProg)]
  [group-colls    : (Vec u8)]
  [fast-grp-col   : i32]
  [n-aggs         : u32]
  [agg-kinds      : (Vec u8)]
  [agg-colls      : (Vec u8)]
  [agg-arg-progs  : (Vec BvExprProg)]
  [fast-agg-cols  : (Vec i32)]
  [has-having     : bool]
  [having-prog    : BvExprProg]
  [out-progs      : (Vec BvExprProg)]
  [built          : bool]
  [n-groups       : u64]
  [nbuckets       : u64]
  [head           : (Vec i64)]
  [next           : (Vec i64)]
  [hashes         : (Vec u64)]
  [grp-key-cells  : (Vec BvCell)]
  [grp-slab       : Bytes]
  [grp-rep-cells  : (Vec BvCell)]
  [agg-slots      : (Vec BvAggSlot)]
  [agg-slab       : Bytes]
  [emit-pos       : u64]
  [child-row      : BvRowBuf]
  [key-tmp        : BvRowBuf]
  [eval-row1      : BvRowBuf]
  [eval-row2      : BvRowBuf]
  [slab-limit     : u64])     ; grp-slab is compacted when it outgrows this

;; Closed recursive union of all Volcano operators (boxed payloads keep union tiny = 16 bytes!).
(define-union BvNode
  (NEmpty       [st : BvEmptyState])
  (NPkPoint     [st : (Box BvPkPointState)])
  (NTableScan   [st : (Box BvTableScanState)])
  (NIdxScan     [st : (Box BvIdxScanState)])
  (NInListScan  [st : (Box BvInListState)])
  (NOrUnionScan [st : (Box BvOrUnionState)])
  (NLooseSkip   [st : (Box BvLooseSkipState)])
  (NFilter      [st : (Box BvFilterState)])
  (NRemapCols   [st : (Box BvRemapColsState)])
  (NProject     [st : (Box BvProjectState)])
  (NLimitOffset [st : (Box BvLimitOffsetState)])
  (NDistinct    [st : (Box BvDistinctState)])
  (NTopK        [st : (Box BvTopKState)])
  (NUnionAll    [st : (Box BvUnionAllState)])
  (NNlj         [st : (Box BvNljState)])
  (NPkInlj      [st : (Box BvPkInljState)])
  (NIdxInlj     [st : (Box BvIdxInljState)])
  (NHashJoin    [st : (Box BvHashJoinState)])
  (NConstRows   [st : (Box BvConstRowsState)])
  (NAgg         [st : (Box BvAggState)]))

;; Top-level executable Bedrock Volcano plan handle owned by `sqlite3_stmt`.
(define-struct BvPlan #:layout c
  [root    : BvNode]
  [out-row : BvRowBuf]
  [ctx     : BvExecCtx]
  [ncols   : u32])

(define-fn (bv-new-plan [root : BvNode] [width : u32]) -> BvPlan
  (BvPlan root (bv-rowbuf-new (zext u64 width)) (bv-ctx-new) width))

;; ============================================================================
;; 3. Shared Evaluation & Projection Helpers
;; ============================================================================

;; Fast power-of-2 bucket masking with SMT-proved `< cap` bound.
(define-fn (bv-mask-idx [h : u64] [cap : u64]) -> u64 #:inline always
  #:requires (> cap 0)
  #:ensures (< result cap)
  (let ([r (bitand h (- cap 1))])
    (if (< r cap) r 0)))

;; Canonical numeric hash of a single i64 matching `bv-cell-hash` (so INT 5 and REAL 5.0 hash identically!).
(define-fn (bv-hash-i64-canonical [iv : i64]) -> u64 #:inline always
  (let* ([d0   (i64->f64 iv)]
         [d    (if (f= d0 0.0) 0.0 d0)]
         [bits (f64->bits d)])
    (bv-hash-mix64 (bitxor bits #x1111111111111111))))

;; Inspect a compiled `BvExprProg`: if it is a single `BVOP_COL1 idx`, return `idx`, else -1.
(define-fn (bv-prog-single-col1 [prog : (Ref BvExprProg)]) -> i32
  (with-view ([ops prog -> ops])
    (vec-with-slice #:types (BvInstr i32) ops
      (lambda ([s : (Ref (Slice BvInstr n))] [n : u64])
        (if (= n 1)
            (let ([ins (slice-ref s 0)])
              (if (= (field ins op) (BVOP_COL1)) (field ins imm) -1))
            -1)))))

;; Evaluate all conjunctive 2-row predicates in `preds`.
(define-fn (bv-eval-preds-2! [preds : (Ref (Vec BvExprProg))]
                             [ctx : (Mut BvExecCtx)]
                             [r1-cells : (Ref (Vec BvCell))] [r1-slab : (Ref Bytes)]
                             [r1-rowid : i64] [r1-has-rowid : bool]
                             [r2-cells : (Ref (Vec BvCell))] [r2-slab : (Ref Bytes)]) -> i32
  (let ([n (vec-len preds)])
    (loop ([i : u64 0]) #:invariant (<= i n)
      (if (< i n)
          (let ([ok
                 (vec-with-ref #:types (BvExprProg i32) preds i
                   (lambda ([p : (Ref BvExprProg)])
                     (with-view #:mut ([est ctx -> eval-st]
                                       [stk ctx -> eval-stk array-slice])
                       (let ([t (bv-eval-truthy! p est stk 32 r1-cells r1-slab r1-rowid r1-has-rowid
                                                 r2-cells r2-slab 0 #f)])
                         (if (!= (field est err) 0) -1 (if t 1 0)))))
                   1)])
            (cond
              [(< ok 0)
               (let ([ec (with-view ([est ctx -> eval-st]) (field est err))])
                 (set-field! ctx err-code (if (!= ec 0) ec 1)))
               -1]
              [(= ok 0) 0]
              [else (recur (+! i 1))]))
          1))))

;; Evaluate all conjunctive 1-row predicates in `preds` (uses `ctx.empty-cells` / `ctx.empty-slab`).
(define-fn (bv-eval-preds-1! [preds : (Ref (Vec BvExprProg))]
                             [ctx : (Mut BvExecCtx)]
                             [r1-cells : (Ref (Vec BvCell))] [r1-slab : (Ref Bytes)]
                             [r1-rowid : i64] [r1-has-rowid : bool]) -> i32
  (let ([n (vec-len preds)])
    (loop ([i : u64 0]) #:invariant (<= i n)
      (if (< i n)
          (let ([ok
                 (vec-with-ref #:types (BvExprProg i32) preds i
                   (lambda ([p : (Ref BvExprProg)])
                     (with-view #:mut ([est ctx -> eval-st]
                                       [stk ctx -> eval-stk array-slice])
                       (with-view ([ec ctx -> empty-cells]
                                   [es ctx -> empty-slab])
                         (let ([t (bv-eval-truthy! p est stk 32 r1-cells r1-slab r1-rowid r1-has-rowid
                                                   ec es 0 #f)])
                           (if (!= (field est err) 0) -1 (if t 1 0))))))
                   1)])
            (cond
              [(< ok 0)
               (let ([ec (with-view ([est ctx -> eval-st]) (field est err))])
                 (set-field! ctx err-code (if (!= ec 0) ec 1)))
               -1]
              [(= ok 0) 0]
              [else (recur (+! i 1))]))
          1))))

;; Evaluate single `prog` on 1 row with explicit slab `s1`, writing error into `ctx.err-code`.
(define-fn (bv-eval-one-1-slab! [prog : (Ref BvExprProg)]
                                [ctx : (Mut BvExecCtx)]
                                [r1 : (Ref BvRowBuf)]
                                [s1 : (Ref Bytes)]) -> BvCell
  (with-view #:mut ([est ctx -> eval-st]
                    [stk ctx -> eval-stk array-slice])
    (with-view ([ec  ctx -> empty-cells]
                [es  ctx -> empty-slab]
                [c1  r1 -> cells])
      (with-view #:mut ([sc est -> scratch])
        (bytes-clear! sc))
      (let ([v (bv-eval-expr! prog est stk 32 c1 s1 (field r1 rowid) (field r1 has-rowid)
                              ec es 0 #f)])
        (when (!= (field est err) 0)
          (set-field! ctx err-code (field est err)))
        v))))

;; Evaluate single `prog` on 1 row, writing error into `ctx.err-code`.
(define-fn (bv-eval-one-1! [prog : (Ref BvExprProg)]
                           [ctx : (Mut BvExecCtx)]
                           [r1 : (Ref BvRowBuf)]) -> BvCell
  (bv-rowbuf-with-slab #:types (BvCell) r1
    (lambda ([s1 : (Ref Bytes)])
      (bv-eval-one-1-slab! prog ctx r1 s1))))

;; Avoid dispatching a bytecode program just to copy a single outer column.
;; Affinity conversion below may still append to the expression scratch slab.
(define-fn (bv-inlj-key! [prog : (Ref BvExprProg)] [col : i32]
                         [ctx : (Mut BvExecCtx)] [row : (Ref BvRowBuf)]) -> BvCell #:inline always
  (if (< col 0)
      (bv-eval-one-1! prog ctx row)
      (begin
        (with-view #:mut ([sc ctx -> eval-st scratch]) (bytes-clear! sc))
        (bv-rowbuf-get row (zext u64 col)))))

;; Pin `cr`'s current B+Tree leaf onto `r` (0 atomic refcount ops when still on same leaf!).
(define-fn (bv-rowbuf-pin-from-cursor! [r : (Mut BvRowBuf)]
                                       [cr : (Ref TxTableCursor)]
                                       [scan-id : u32]) -> Unit
  (let ([gen (tx-table-cursor-leaf-gen cr)])
    (unless (and (= (field r pinned-src) scan-id)
                 (= (field r pinned-gen) gen))
      (set-field! r pinned-knode (KNoNode))
      (set-field! r pinned-node (tx-table-cursor-clone-leaf cr))
      (set-field! r pinned-src scan-id)
      (set-field! r pinned-gen gen))
    (set-field! r uses-pinned #t)))

;; Pin `cr`'s current KB+Tree leaf onto `r` (0 atomic refcount ops when still on same leaf!).
(define-fn (bv-rowbuf-pin-from-kcursor! [r : (Mut BvRowBuf)]
                                        [cr : (Ref TxIndexCursor)]
                                        [scan-id : u32]) -> Unit
  (let ([gen (tx-index-cursor-leaf-gen cr)])
    (unless (and (= (field r pinned-src) scan-id)
                 (= (field r pinned-gen) gen))
      (set-field! r pinned-node (NoNode))
      (set-field! r pinned-knode (tx-index-cursor-clone-leaf cr))
      (set-field! r pinned-src scan-id)
      (set-field! r pinned-gen gen))
    (set-field! r uses-pinned #t)))

(define-fn (bv-clustered-idx-id [tx : (Ref TxState)] [tm : (Ref BvTableMeta)]) -> i32
  (let ([cid (field tm clustered-idx-id)])
    (if (>= cid 0) cid (tx-table-clustered-idx tx (field tm table-id)))))

;; Zero-copy direct-column projection (copies `BvCell` structs only; caller pins leaf if needed!).
(define-fn (bv-emit-direct-proj-cells-only! [proj-cols : (Ref (Vec i32))]
                                            [src : (Ref BvRowBuf)]
                                            [out : (Mut BvRowBuf)]) -> Unit
  (set-field! out uses-pinned #f)
  (set-field! out rowid (field src rowid))
  (set-field! out has-rowid (field src has-rowid))
  (with-view ([scs src -> cells])
    (vec-with-slice #:types (i32 Unit) proj-cols
      (lambda ([ps : (Ref (Slice i32 np))] [np : u64])
        (vec-with-slice #:types (BvCell Unit) scs
          (lambda ([sa : (Ref (Slice BvCell snc))] [snc : u64])
            (for-index ([p np])
              (let ([dc (slice-ref ps p)])
                (cond
                  [(and (>= dc 0) (< (zext u64 dc) snc))
                   (bv-rowbuf-set! out p (slice-ref sa (zext u64 dc)))]
                  [(= dc -2)
                   (bv-rowbuf-set! out p (bv-cell-int (field src rowid)))]
                  [else
                   (bv-rowbuf-set! out p (bv-cell-null))])))))))))

;; Zero-copy full-row transfer (copies `BvCell` structs only; caller pins leaf if needed!).
(define-fn (bv-emit-cells-only! [src : (Ref BvRowBuf)]
                                [out : (Mut BvRowBuf)]) -> Unit
  (set-field! out uses-pinned #f)
  (set-field! out rowid (field src rowid))
  (set-field! out has-rowid (field src has-rowid))
  (with-view ([scs src -> cells])
    (vec-with-slice #:types (BvCell Unit) scs
      (lambda ([sa : (Ref (Slice BvCell snc))] [snc : u64])
        (for-index ([i snc])
          (bv-rowbuf-set! out i (slice-ref sa i)))))))

;; Materialize direct-column projection `proj-cols` from `src` (whose TEXT/BLOB slab is `src-slab`) into `out`.
(define-fn (bv-emit-direct-proj! [proj-cols : (Ref (Vec i32))]
                                 [src : (Ref BvRowBuf)]
                                 [src-slab : (Ref Bytes)]
                                 [out : (Mut BvRowBuf)]) -> Unit
  (bv-rowbuf-reset! out)
  (set-field! out rowid (field src rowid))
  (set-field! out has-rowid (field src has-rowid))
  (with-view ([scs src -> cells])
    (vec-with-slice #:types (i32 Unit) proj-cols
      (lambda ([ps : (Ref (Slice i32 np))] [np : u64])
        (vec-with-slice #:types (BvCell Unit) scs
          (lambda ([sa : (Ref (Slice BvCell snc))] [snc : u64])
            (for-index ([p np])
              (let ([dc (slice-ref ps p)])
                (cond
                  [(and (>= dc 0) (< (zext u64 dc) snc))
                   (bv-cell-copy-into-row! out p (slice-ref sa (zext u64 dc)) src-slab)]
                  [(= dc -2)
                   (bv-rowbuf-set! out p (bv-cell-int (field src rowid)))]
                  [else
                   (bv-rowbuf-set! out p (bv-cell-null))])))))))))

;; Materialize all `ncols` cells from `src` (whose TEXT/BLOB slab is `src-slab`) into `out`.
(define-fn (bv-emit-full-row! [src : (Ref BvRowBuf)]
                              [src-slab : (Ref Bytes)]
                              [out : (Mut BvRowBuf)]) -> Unit
  (bv-rowbuf-reset! out)
  (set-field! out rowid (field src rowid))
  (set-field! out has-rowid (field src has-rowid))
  (with-view ([scs src -> cells])
    (vec-with-slice #:types (BvCell Unit) scs
      (lambda ([sa : (Ref (Slice BvCell snc))] [snc : u64])
        (for-index ([i snc])
          (bv-cell-copy-into-row! out i (slice-ref sa i) src-slab))))))

;; Evaluate a general projection (`direct-col` + `projs`) from `(in-r, isl)` into `out`.
;; Accepts explicit `isl` so fused scans can project directly from a pinned B+Tree leaf buffer with ZERO copy!
;; Returns 0 on OK, -1 on error (`ctx.err-code` set).
(define-fn (bv-eval-project-slab! [direct-col : (Ref (Vec i32))]
                                  [projs : (Ref (Vec BvExprProg))]
                                  [preserves-rowid : bool]
                                  [ctx : (Mut BvExecCtx)]
                                  [in-r : (Ref BvRowBuf)]
                                  [isl : (Ref Bytes)]
                                  [out : (Mut BvRowBuf)]) -> i32
  (bv-rowbuf-reset! out)
  (when preserves-rowid
    (set-field! out rowid (field in-r rowid))
    (set-field! out has-rowid (field in-r has-rowid)))
  (let ([np (vec-len direct-col)])
    (with-view ([ics in-r -> cells])
      (loop ([p : u64 0]) #:invariant (<= p np)
        (if (< p np)
            (let ([dc (vec-with-slice #:types (i32 i32) direct-col
                        (lambda ([ds : (Ref (Slice i32 dn))] [dn : u64])
                          (if (< p dn) (slice-ref ds p) -1)))])
              (cond
                [(>= dc 0)
                 (let ([c (bv-rowbuf-get in-r (zext u64 dc))])
                   (bv-cell-copy-into-row! out p c isl))
                 (recur (+! p 1))]
                [(= dc -2)
                 (bv-rowbuf-set! out p (bv-cell-int (field in-r rowid)))
                 (recur (+! p 1))]
                [else
                 (let ([rc
                        (vec-with-ref #:types (BvExprProg i32) projs p
                          (lambda ([prog : (Ref BvExprProg)])
                            (with-view #:mut ([est ctx -> eval-st]
                                              [stk ctx -> eval-stk array-slice])
                              (with-view ([ec    ctx -> empty-cells]
                                          [es    ctx -> empty-slab]
                                          [lslab prog -> lit-slab])
                                (with-view #:mut ([sc est -> scratch])
                                  (bytes-clear! sc))
                                (let ([v (bv-eval-expr! prog est stk 32 ics isl
                                                        (field in-r rowid) (field in-r has-rowid)
                                                        ec es 0 #f)])
                                  (if (!= (field est err) 0)
                                      (field est err)
                                      (begin
                                        (let ([vt (field v tag)])
                                          (if (or (= vt 3) (= vt 4))
                                              (with-view ([sc est -> scratch])
                                                (let ([mat (with-view #:mut ([osl out -> slab])
                                                             (bv-cell-materialize! v osl isl lslab sc es))])
                                                  (bv-rowbuf-set! out p mat)))
                                              (bv-rowbuf-set! out p v)))
                                        0))))))
                          0)])
                   (if (!= rc 0)
                       (begin (set-field! ctx err-code rc) -1)
                       (recur (+! p 1))))]))
            0)))))

;; Evaluate a general projection (`direct-col` + `projs`) from `in-r` into `out`.
;; Returns 0 on OK, -1 on error (`ctx.err-code` set).
(define-fn (bv-eval-project! [direct-col : (Ref (Vec i32))]
                             [projs : (Ref (Vec BvExprProg))]
                             [preserves-rowid : bool]
                             [ctx : (Mut BvExecCtx)]
                             [in-r : (Ref BvRowBuf)]
                             [out : (Mut BvRowBuf)]) -> i32 #:inline always
  (bv-rowbuf-with-slab #:types (i32) in-r
    (lambda ([isl : (Ref Bytes)])
      (bv-eval-project-slab! direct-col projs preserves-rowid ctx in-r isl out))))

(define-fn (bv-col-kept? [mask : u64] [k : u64]) -> bool #:inline always
  (let ([one : u64 1])
    (or (= mask #xFFFFFFFFFFFFFFFF)
        (>= k 64)
        (!= (bitand mask (shl one k)) 0))))

;; Helper: concatenate `(left-row, right-row)` into `out` skipping right cols marked in `skip-right-mask`
;; and dead columns whose bit is 0 in `keep-left` / `keep-right`.
(define-fn (bv-combine-rows! [left : (Ref BvRowBuf)] [lnc : u64]
                             [right : (Ref BvRowBuf)] [rnc : u64]
                             [skip-right-mask : u64]
                             [keep-left : u64] [keep-right : u64]
                             [out : (Mut BvRowBuf)]) -> Unit
  (bv-rowbuf-reset! out)
  (when (!= keep-left 0)
    (bv-rowbuf-with-slab #:types (Unit) left
      (lambda ([lsl : (Ref Bytes)])
        (with-view ([lcs left -> cells])
          (vec-with-slice #:types (BvCell Unit) lcs
            (lambda ([la : (Ref (Slice BvCell ln))] [ln : u64])
              (let ([llim (bv-u64-min lnc ln)])
                (for-index ([k llim])
                  (when (bv-col-kept? keep-left k)
                    (bv-cell-copy-into-row! out k (slice-ref la k) lsl))))))))))
  (when (!= keep-right 0)
    (bv-rowbuf-with-slab #:types (Unit) right
      (lambda ([rsl : (Ref Bytes)])
        (with-view ([rcs right -> cells])
          (vec-with-slice #:types (BvCell Unit) rcs
            (lambda ([ra : (Ref (Slice BvCell rn))] [rn : u64])
              (let ([rlim (bv-u64-min rnc rn)])
                (loop ([k : u64 0] [wi : u64 lnc]) #:invariant (<= k rlim)
                  (when (< k rlim)
                    (if (and (< k 64) (!= (bitand skip-right-mask (shl 1 k)) 0))
                        (recur (+! k 1) wi)
                        (begin
                          (when (bv-col-kept? keep-right k)
                            (bv-cell-copy-into-row! out wi (slice-ref ra k) rsl))
                          (recur (+! k 1) (+ wi 1))))))))))))))

;; Helper: emit LEFT JOIN NULL-padded row `(left-row, NULL...)` into `out`.
(define-fn (bv-combine-left-null-pad! [left : (Ref BvRowBuf)] [lnc : u64]
                                      [rnc : u64] [skip-right-mask : u64]
                                      [keep-left : u64] [keep-right : u64]
                                      [out : (Mut BvRowBuf)]) -> Unit
  (bv-rowbuf-reset! out)
  (when (!= keep-left 0)
    (bv-rowbuf-with-slab #:types (Unit) left
      (lambda ([lsl : (Ref Bytes)])
        (with-view ([lcs left -> cells])
          (vec-with-slice #:types (BvCell Unit) lcs
            (lambda ([la : (Ref (Slice BvCell ln))] [ln : u64])
              (let ([llim (bv-u64-min lnc ln)])
                (for-index ([k llim])
                  (when (bv-col-kept? keep-left k)
                    (bv-cell-copy-into-row! out k (slice-ref la k) lsl))))))))))
  (when (!= keep-right 0)
    (loop ([k : u64 0] [wi : u64 lnc]) #:invariant (<= k rnc)
      (when (< k rnc)
        (if (and (< k 64) (!= (bitand skip-right-mask (shl 1 k)) 0))
            (recur (+! k 1) wi)
            (begin
              (when (bv-col-kept? keep-right k)
                (bv-rowbuf-set! out wi (bv-cell-null)))
              (recur (+! k 1) (+ wi 1))))))))

;; Helper for INLJ: evaluate pushed_inner + extra_preds against `(orow, irow)` with inner slab `isl`,
;; and materialize live combined `(orow, irow)` columns into `out` on match.
;; Returns: 1 = matched & written to `out`, 0 = rejected, -1 = error (`ctx.err-code` set).
(define-fn (bv-inlj-finish-match! [ctx : (Mut BvExecCtx)]
                                  [orow : (Ref BvRowBuf)] [lnc : u64]
                                  [irow : (Ref BvRowBuf)] [rnc : u64]
                                  [isl : (Ref Bytes)] [irid : i64]
                                  [drv-ci : i32]
                                  [keep-left : u64] [keep-right : u64]
                                  [pi : (Ref (Vec BvExprProg))]
                                  [ep : (Ref (Vec BvExprProg))]
                                  [out : (Mut BvRowBuf)]) -> i32
  (bv-rowbuf-with-slab #:types (i32) orow
    (lambda ([osl : (Ref Bytes)])
      (let* ([null-drv (and (>= drv-ci 0)
                            (= (field (bv-rowbuf-get irow (zext u64 drv-ci)) tag) 5))]
             [ok1 : i32 (if null-drv
                      0
                      (if (= (vec-len pi) 0)
                          1
                          (with-view ([ics irow -> cells])
                            (bv-eval-preds-1! pi ctx ics isl irid (field irow has-rowid)))))]
             [ok2 : i32 (if (<= ok1 0)
                      ok1
                      (if (= (vec-len ep) 0)
                          1
                          (with-view ([ocs orow -> cells] [ics irow -> cells])
                            (bv-eval-preds-2! ep ctx ocs osl 0 #f ics isl))))])
        (if (<= ok2 0)
            ok2
            (begin
              (bv-rowbuf-reset! out)
              (when (!= keep-left 0)
                (with-view ([ocs orow -> cells])
                  (vec-with-slice #:types (BvCell Unit) ocs
                    (lambda ([oa : (Ref (Slice BvCell on))] [on : u64])
                      (let ([lim (bv-u64-min lnc on)])
                        (for-index ([k lim])
                          (when (bv-col-kept? keep-left k)
                            (bv-cell-copy-into-row! out k (slice-ref oa k) osl))))))))
              (when (!= keep-right 0)
                (with-view ([ics irow -> cells])
                  (vec-with-slice #:types (BvCell Unit) ics
                    (lambda ([ia : (Ref (Slice BvCell in))] [in : u64])
                      (let ([lim (bv-u64-min rnc in)])
                        (for-index ([k lim])
                          (when (bv-col-kept? keep-right k)
                            (bv-cell-copy-into-row! out (+ lnc k) (slice-ref ia k) isl))))))))
              1))))))

(define-fn (bv-probe-save! [memo : (Mut BvProbeMemo)] [id : u64] [rid : i64] [hit : bool]
                          [buf : (Ref Bytes)] [off : u64] [len : u64]) -> Unit
  (when (and (< id 131072) (<= len 1024))
    (with-view #:mut ([data memo -> data] [slots memo -> slots])
      (let ([at (bytes-len data)] [n (vec-len slots)])
        (when (<= (+ at len) 4194304)
          (when (>= id n)
            (for-index ([_i (+ (- id n) 1)])
              (vec-push! slots (BvProbeSlot 0 0 0))))
          (when (and (= at 0) (> len 0)) (bytes-reserve! data 1024))
          (bytes-append-sub! data buf off len)
          (let ([_ok (vec-set! slots id (BvProbeSlot rid (trunc u32 at) (if hit (trunc u32 (+ len 2)) 1)))])
            (void)))))))

;; Normal covering reads need only the key. Resolve an ambiguous numeric
;; value from the same transaction, including uncommitted changes.
(define-fn (bv-read-covered! [tx : (Mut TxState)] [tm : (Ref BvTableMeta)] [im : (Ref BvIdxMeta)]
                             [rid : i64] [key : (Ref Bytes)] [off : u64] [len : u64]
                             [mask : u64] [out : (Mut BvRowBuf)] [scratch : (Mut Bytes)]) -> i32
  #:requires (and (<= off (field (field key data) len))
                  (<= len (- (field (field key data) len) off)))
  (let ([rc (bv-decode-idx-key! tm im rid key off len mask #t out scratch)])
    (if (!= rc 1)
        rc
        (let ([result (ScanResultBox -1 0)])
          (if (field tm without-rowid)
              (let ([cid (bv-clustered-idx-id tx tm)])
                (if (or (< cid 0) (< rid 0) (> (zext u64 rid) len))
                    -1
                    (let ([pk (bytes-empty)]
                          [pko (zext u64 rid)])
                      (bytes-append-sub! pk key (+ off pko) (- len pko))
                      (handle
                        (let ([_found
                               (handle
                                 (tx-idx-get-span tx (zext u32 cid) pk)
                                 [(KEmitValSpan buf start size)
                                  (set-field! result rc (bv-decode-table-row! tm 0 buf start size mask #t out))])])
                          (field result rc))
                        [(TableNotFound) -1]))))
              (handle
                (let ([_found
                       (handle
                         (tx-get-span tx (field tm table-id) rid)
                         [(EmitValSpan buf start size)
                          (set-field! result rc (bv-decode-table-row! tm rid buf start size mask #t out))])])
                  (field result rc))
                [(TableNotFound) -1]))))))

;; Called only for pure, column-equality joins in an unchanged transaction.
;; A hit reuses a previously registered SSI read, identified by both bounds
;; and the index id. A covered single-column lookup decodes directly from
;; its key (the rowid normally appended by the index is supplied separately).
;; Returns -1 for no cached result, 0 for an absent key, 1 for a match.
(define-fn (bv-probe-replay! [n : (Mut BvIdxInljState)] [tx : (Mut TxState)] [ctx : (Mut BvExecCtx)]
                            [out : (Mut BvRowBuf)]) -> i32
  (let ([id (with-view ([im n -> im] [lo n -> lo-k] [hi n -> hi-k])
              (tx-index-read-id! tx (field im index-id) lo hi))]
        [cov (field n is-covering)] [cmask (field n col-mask)]
        [klm (field n keep-left)] [krm (field n keep-right)]
        [lnc (zext u64 (field n lnc))] [rnc (zext u64 (field n rnc))])
    (set-field! n probe-id id)
    (with-view ([im n -> im] [tm n -> tm] [key n -> lo-k] [orow n -> outer-row]
                [slots ctx -> memo slots] [data ctx -> memo data])
      (let* ([kl (bytes-len key)]
             [s (vec-with-slice #:types (BvProbeSlot BvProbeSlot) slots
                  (lambda ([a : (Ref (Slice BvProbeSlot count))] [count : u64])
                    (if (< id count) (slice-ref a id) (BvProbeSlot 0 0 0))))]
             [off (zext u64 (field s off))] [len (zext u64 (field s len))]
             [rid (field s rid)])
        (cond
          [(= len 1) 0]
          [(if cov (= len 2) (> len 2))
           (with-view #:mut ([irow n -> inner-row])
             (let ([drc (if cov
                            (with-view #:mut ([sc ctx -> eval-st scratch])
                              (bv-read-covered! tx tm im rid key 0 kl cmask irow sc))
                            (let ([dlen (bytes-len data)]
                                  [rlen (- len 2)])
                              (if (and (<= off dlen) (<= rlen (- dlen off)))
                                  (bv-decode-table-row! tm rid data off rlen cmask #t irow)
                                  -1)))])
               (if (!= drc 0)
                   -1
                   (begin (bv-combine-rows! orow lnc irow rnc 0 klm krm out) 1))))]
          [else -1])))))

;; A dedicated child row starts with NULLs and always has the same mask.
;; Skipping unused slots stays valid across probes and cursor rewinds.
(define-fn (bv-decode-private! [tm : (Ref BvTableMeta)] [rid : i64]
                               [buf : (Ref Bytes)] [off : u64] [len : u64]
                               [mask : u64] [row : (Mut BvRowBuf)]) -> i32 #:inline always
  #:requires (and (<= off (field (field buf data) len))
                  (<= len (- (field (field buf data) len) off)))
  (let ([copy (field tm has-defaults)])
    (if (and (not copy) (<= (field tm ncols) 64))
        (bv-decode-projected-row! tm rid buf off len mask row)
        (bv-decode-table-row! tm rid buf off len mask copy row))))

;; An equality join on the only column of a UNIQUE index can produce at
;; most one match for a non-NULL key. Borrow that entry without allocating
;; or reseeking a cursor. Both reads go through ordinary SSI/overlay paths.
;; Return 1 for a match, 0 for a miss, or -1 on error.
(define-fn (bv-inlj-probe-one! [n : (Mut BvIdxInljState)] [tx : (Mut TxState)]
                              [ctx : (Mut BvExecCtx)] [out : (Mut BvRowBuf)]) -> i32
  (let* ([lnc (zext u64 (field n lnc))]
         [rnc (zext u64 (field n rnc))]
         [cov (field n is-covering)]
         [cmask (field n col-mask)]
         [klm (field n keep-left)]
         [krm (field n keep-right)]
         [drv-ci (field n drv-r-ci)]
         [without (with-view ([tm n -> tm]) (field tm without-rowid))]
         [is-cpk  (with-view ([im n -> im]) (field im is-clustered-pk))]
         [memo-ok (and (field ctx memo-enabled) (not without))]
         [id (if memo-ok (field n probe-id) #xFFFFFFFFFFFFFFFF)]
         [res (ScanResultBox 0 0)])
    (with-view #:mut ([irow n -> inner-row])
      (with-view ([tm n -> tm] [im n -> im] [orow n -> outer-row]
                  [pi n -> pushed-inner] [ep n -> extra-preds]
                  [lo n -> lo-k] [hi n -> hi-k])
        (handle
          (begin
            (if is-cpk
                (let ([has-def (field tm has-defaults)])
                  (handle
                    (tx-idx-scan-kv-span-id tx (field im index-id) lo hi id)
                    [(KEmitKvSpan _kb _ko _kl buf off len)
                     (set-field! ctx fullscan-steps (+ (field ctx fullscan-steps) 1))
                     (if (!= (bv-decode-private! tm 0 buf off len cmask irow) 0)
                         (begin (set-field! ctx err-code 11) (set-field! res rc -1))
                         (let ([m (if has-def
                                      (with-view ([sl irow -> slab])
                                        (bv-inlj-finish-match! ctx orow lnc irow rnc sl 0 drv-ci klm krm pi ep out))
                                      (bv-inlj-finish-match! ctx orow lnc irow rnc buf 0 drv-ci klm krm pi ep out))])
                           (set-field! res rc m)))]))
                (begin
                  (handle
                    (tx-idx-scan-range-span-id tx (field im index-id) lo hi id)
                    [(KEmitKeySpan buf off len rid)
                     (set-field! res rid rid)
                     (set-field! res rc 1)
                     (when without
                       (let ([pko (zext u64 rid)])
                         (if (and (>= rid 0) (<= pko len))
                             (ignore (bv-rowbuf-set-pk-slice! irow buf (+ off pko) (- len pko)))
                             (begin (set-field! ctx err-code 11) (set-field! res rc -1)))))
                     (when (and cov (= (field res rc) 1))
                       (let ([drc (with-view #:mut ([sc ctx -> eval-st scratch])
                                    (bv-decode-idx-key! tm im rid buf off len cmask #t irow sc))])
                         (when (= drc 1) (set-field! res rc 3))
                         (when (< drc 0)
                           (set-field! ctx err-code 11)
                           (set-field! res rc -1))))])
                  (when (or (= (field res rc) 1) (= (field res rc) 3))
                    (set-field! ctx fullscan-steps (+ (field ctx fullscan-steps) 1))
                    (let ([rid (field res rid)])
                      (if (and cov (= (field res rc) 1))
                          (with-view ([sl irow -> slab])
                            (set-field! res rc (bv-inlj-finish-match! ctx orow lnc irow rnc sl rid drv-ci klm krm pi ep out)))
                          (let ([has-def (field tm has-defaults)])
                            (set-field! res rc 0)
                            (if without
                                (let ([cid (bv-clustered-idx-id tx tm)])
                                  (if (< cid 0)
                                      (begin (set-field! ctx err-code 1) (set-field! res rc -1))
                                      (let ([pk-copy (with-view ([ipk irow -> pk]) (bytes-clone ipk))])
                                        (let ([_found
                                               (handle
                                                 (tx-idx-get-span tx (zext u32 cid) pk-copy)
                                                 [(KEmitValSpan buf off len)
                                                  (if (!= (bv-decode-private! tm 0 buf off len cmask irow) 0)
                                                      (begin (set-field! ctx err-code 11) (set-field! res rc -1))
                                                      (let ([m (if has-def
                                                                   (with-view ([sl irow -> slab])
                                                                     (bv-inlj-finish-match! ctx orow lnc irow rnc sl 0 drv-ci klm krm pi ep out))
                                                                   (bv-inlj-finish-match! ctx orow lnc irow rnc buf 0 drv-ci klm krm pi ep out))])
                                                        (set-field! res rc m)))])])
                                          (void)))))
                                (let ([_found
                                       (handle
                                         (tx-get-span tx (field tm table-id) rid)
                                         [(EmitValSpan buf off len)
                                          (if (!= (bv-decode-private! tm rid buf off len cmask irow) 0)
                                              (begin (set-field! ctx err-code 11) (set-field! res rc -1))
                                              (let ([m (if has-def
                                                           (with-view ([sl irow -> slab])
                                                             (bv-inlj-finish-match! ctx orow lnc irow rnc sl rid drv-ci klm krm pi ep out))
                                                           (bv-inlj-finish-match! ctx orow lnc irow rnc buf rid drv-ci klm krm pi ep out))])
                                                (when (and (= m 1) memo-ok (> len 0))
                                                  (with-view #:mut ([memo ctx -> memo])
                                                    (bv-probe-save! memo id rid #t buf off len)))
                                                (set-field! res rc m)))])])
                                  (void)))))))))
            (if (bv-ctx-check-page-err! ctx)
                -1
                (begin
                  (when (and memo-ok (or cov (= (field res rc) 0)) (>= (field res rc) 0))
                    (with-view #:mut ([memo ctx -> memo])
                      (bv-probe-save! memo id (field res rid) (= (field res rc) 1) lo 0 0)))
                  (field res rc))))
          [(TableNotFound) (set-field! ctx err-code 1) -1])))))

;; ============================================================================
;; 4. Leaf Scan Operators
;; ============================================================================

;; --- 4a. BvPkPoint ---
(define-fn (bv-pk-point-next! [n : (Mut BvPkPointState)]
                              [tx : (Mut TxState)]
                              [ctx : (Mut BvExecCtx)]
                              [out : (Mut BvRowBuf)]) -> i32
  (if (field n done)
      (BV_RC_DONE)
      (cond
        [(bv-ctx-check-interrupt-now! ctx) (BV_RC_ERROR)]
        [(bv-ctx-budget-exhausted? ctx)    (BV_RC_YIELD)]
        [else
         (set-field! n done #t)
         (set-field! ctx fullscan-steps (+ (field ctx fullscan-steps) 1))
         (bv-ctx-budget-consume! ctx 1)
         (let ([tid   (with-view ([tm n -> tm]) (field tm table-id))]
               [pk    (field n pk)]
               [cmask (field n col-mask)]
               [sres  (ScanResultBox (BV_RC_DONE) 0)])
           (handle
             (let ([_found
                    (handle
                      (tx-get-span tx tid pk)
                      [(EmitValSpan buf off len)
                       (let ([drc (with-view ([tm n -> tm])
                                    (bv-decode-table-row! tm pk buf off len cmask #t out))])
                         (if (!= drc 0)
                             (begin (set-field! ctx err-code 11) (set-field! sres rc (BV_RC_ERROR)))
                             (set-field! sres rc (BV_RC_ROW))))])])
               (if (bv-ctx-check-page-err! ctx)
                   (BV_RC_ERROR)
                   (field sres rc)))
             [(TableNotFound)
              (set-field! ctx err-code 1)
              (BV_RC_ERROR)]))])))

;; On a filtered scan the rowid (including an INTEGER PRIMARY KEY alias)
;; is available from the cursor. Find the one remaining physical column
;; once before the scan, or use the full decoder for wider projections.
(define-fn (bv-single-scan-column [tm : (Ref BvTableMeta)] [mask : u64]) -> u64 #:inline always
  (let* ([pk (field tm int-pk-col)]
         [cols (zext u64 (field tm ncols))]
         [bits (if (and (>= pk 0) (< pk 64))
                   (bitand mask (bitnot (shl 1 (zext u64 pk))))
                   mask)])
    (if (and (not (field tm has-defaults)) (<= cols 64)
             (!= bits 0) (= (bitand bits (- bits 1)) 0) (< (ctz bits) cols))
        (ctz bits)
        64)))

;; Only use this for a scan's private work row. Its consumer reads the
;; fixed mask above, or decodes the full projection once a row qualifies.
(define-fn (bv-decode-scan-column! [tm : (Ref BvTableMeta)] [rid : i64]
                                    [buf : (Ref Bytes)] [off : u64] [len : u64]
                                    [col : u64] [row : (Mut BvRowBuf)]) -> i32
  #:requires (and (<= off (field (field buf data) len))
                  (<= len (- (field (field buf data) len) off)))
  (let-view ([(p _n) (bytes-slice buf)])
    (let-view ([rec (sub-slice p off len)])
      (let ([v (with-view #:mut ([sl row -> slab])
                 (bv-decode-table-column! rec len off col sl))]
            [pk (field tm int-pk-col)])
        (if (= (field v tag) 0)
            -1
            (begin
              (set-field! row rowid rid)
              (set-field! row has-rowid (not (field tm without-rowid)))
              (set-field! row uses-pinned #f)
              (when (>= pk 0)
                (bv-rowbuf-set! row (zext u64 pk) (bv-cell-int rid)))
              (bv-rowbuf-set! row col v)
              0))))))

;; Clustered WITHOUT ROWID table scan (0-copy pinned KLeafNode.val-payload + fused filter/proj!).
(define-fn (bv-table-scan-clustered-next! [n : (Mut BvTableScanState)]
                                          [ctx : (Mut BvExecCtx)]
                                          [out : (Mut BvRowBuf)] [private : bool]) -> i32 #:inline never
  (let ([has-filt (field n has-filter)]
        [has-proj (field n has-proj)]
        [has-eprj (field n has-expr-proj)]
        [pres-rid (field n proj-preserves-rowid)]
        [cmask    (field n col-mask)]
        [fmask    (field n filter-mask)]
        [has-def  (with-view ([tm n -> tm]) (field tm has-defaults))]
        [sres     (ScanResultBox (BV_RC_DONE) 0)])
    (if (and (not has-filt) (not has-proj))
        (begin
          (let ([_got
                 (with-view #:mut ([kcr n -> kcur])
                   (with-view ([tm n -> tm])
                     (handle
                       (tx-index-cursor-scan-kv! kcr)
                       [(KScanKvSpan _kb _ko _kl buf off len)
                        (set-field! ctx fullscan-steps (+ (field ctx fullscan-steps) 1))
                        (bv-ctx-budget-consume! ctx 1)
                        (let ([drc (if private
                                       (bv-decode-private! tm 0 buf off len cmask out)
                                       (bv-decode-table-row! tm 0 buf off len cmask has-def out))])
                          (if (!= drc 0)
                              (begin (set-field! ctx err-code 11) (set-field! sres rc (BV_RC_ERROR)))
                              (set-field! sres rc (BV_RC_ROW))))
                        #f])))])
            (void))
          (if (bv-ctx-check-page-err! ctx)
              (BV_RC_ERROR)
              (let ([rc (field sres rc)])
                (cond
                  [(= rc (BV_RC_ROW))
                   (when (and (not has-def) (bv-rowbuf-has-bytes? out))
                     (with-view ([kcr n -> kcur])
                       (bv-rowbuf-pin-from-kcursor! out kcr (field n scan-id))))]
                  [(= rc (BV_RC_DONE))
                   (set-field! n eof #t)]
                  [else (void)])
                rc)))
        (let* ([need-extra (!= (bitand cmask (bitnot fmask)) 0)]
               [copy-f     has-def]
               [dmask      (if has-filt fmask cmask)]
               [single     (with-view ([tm n -> tm]) (bv-single-scan-column tm dmask))]
               [sparse     (and has-proj (not has-def)
                                (with-view ([tm n -> tm]) (<= (field tm ncols) 64)))])
          (let ([_got
                 (with-view #:mut ([kcr n -> kcur]
                                   [tr  n -> tmp-row])
                   (with-view ([tm     n -> tm]
                               [preds  n -> preds]
                               [pcols  n -> proj-cols]
                               [pprogs n -> proj-progs])
                     (handle
                       (tx-index-cursor-scan-kv! kcr)
                       [(KScanKvSpan _kb _ko _kl buf off len)
                        (set-field! ctx fullscan-steps (+ (field ctx fullscan-steps) 1))
                        (bv-ctx-budget-consume! ctx 1)
                        (let ([drc (cond
                                     [(< single 64)
                                      (bv-decode-scan-column! tm 0 buf off len single tr)]
                                     [sparse
                                      (bv-decode-projected-row! tm 0 buf off len dmask tr)]
                                     [else
                                      (bv-decode-table-row! tm 0 buf off len dmask copy-f tr)])])
                          (if (!= drc 0)
                              (begin
                                (set-field! ctx err-code 11)
                                (set-field! sres rc (BV_RC_ERROR))
                                #f)
                              (let ([keep : i32
                                     (if has-filt
                                         (with-view ([tcs tr -> cells]
                                                     [tsl tr -> slab])
                                           (if copy-f
                                               (bv-eval-preds-1! preds ctx tcs tsl 0 #f)
                                               (bv-eval-preds-1! preds ctx tcs buf 0 #f)))
                                         1)])
                                (cond
                                  [(< keep 0)
                                   (set-field! sres rc (BV_RC_ERROR))
                                   #f]
                                  [(= keep 0)
                                   (cond
                                     [(bv-ctx-check-interrupt-tick! ctx)
                                      (set-field! sres rc (BV_RC_ERROR))
                                      #f]
                                     [(bv-ctx-budget-exhausted? ctx)
                                      (set-field! sres rc (BV_RC_YIELD))
                                      #f]
                                     [else #t])]
                                  [else
                                   (if (not has-proj)
                                       (if (and has-filt need-extra)
                                           (let ([d2 (bv-decode-table-row! tm 0 buf off len cmask copy-f out)])
                                             (if (!= d2 0)
                                                 (begin (set-field! ctx err-code 11)
                                                        (set-field! sres rc (BV_RC_ERROR)))
                                                 (set-field! sres rc (BV_RC_ROW))))
                                           (begin
                                             (if copy-f
                                                 (with-view ([tsl tr -> slab])
                                                   (bv-emit-full-row! tr tsl out))
                                                 (bv-emit-cells-only! tr out))
                                             (set-field! sres rc (BV_RC_ROW))))
                                       (let ([ok2
                                              (if (and has-filt need-extra)
                                                  (= (if sparse
                                                         (bv-decode-projected-row! tm 0 buf off len cmask tr)
                                                         (bv-decode-table-row! tm 0 buf off len cmask copy-f tr)) 0)
                                                  #t)])
                                         (if (not ok2)
                                             (begin (set-field! ctx err-code 11)
                                                    (set-field! sres rc (BV_RC_ERROR)))
                                             (if (not has-eprj)
                                                 (begin
                                                   (if copy-f
                                                       (with-view ([tsl tr -> slab])
                                                         (bv-emit-direct-proj! pcols tr tsl out))
                                                       (bv-emit-direct-proj-cells-only! pcols tr out))
                                                   (unless pres-rid
                                                     (set-field! out rowid 0)
                                                     (set-field! out has-rowid #f))
                                                   (set-field! sres rc (BV_RC_ROW)))
                                                 (let ([prc (with-view ([tsl tr -> slab])
                                                              (if copy-f
                                                                  (bv-eval-project-slab! pcols pprogs pres-rid ctx tr tsl out)
                                                                  (bv-eval-project-slab! pcols pprogs pres-rid ctx tr buf out)))])
                                                   (set-field! sres rc (if (= prc 0) (BV_RC_ROW) (BV_RC_ERROR))))))))
                                   #f]))))])))])
            (void))
          (if (bv-ctx-check-page-err! ctx)
              (BV_RC_ERROR)
              (let ([rc (field sres rc)])
                (cond
                  [(= rc (BV_RC_ROW))
                   (when (and (not copy-f) (not has-eprj) (bv-rowbuf-has-bytes? out))
                     (with-view ([kcr n -> kcur])
                       (bv-rowbuf-pin-from-kcursor! out kcr (field n scan-id))))]
                  [(= rc (BV_RC_DONE))
                   (set-field! n eof #t)]
                  [else (void)])
                rc))))))

;; --- 4b. BvTableScan (Fused Pinned-Leaf Zero-Copy Scan + Filter + Direct Proj!) ---
(define-fn (bv-table-scan-next! [n : (Mut BvTableScanState)]
                                [tx : (Mut TxState)]
                                [ctx : (Mut BvExecCtx)]
                                [out : (Mut BvRowBuf)] [private : bool]) -> i32 #:inline never
  (if (field n eof)
      (BV_RC_DONE)
      (cond
        [(bv-ctx-check-interrupt-now! ctx) (BV_RC_ERROR)]
        [(bv-ctx-budget-exhausted? ctx)    (BV_RC_YIELD)]
        [else
         (let ([open-ok (bv-table-scan-ensure-open! n tx ctx)])
           (cond
             [(not open-ok) (BV_RC_ERROR)]
             [(field n eof) (BV_RC_DONE)]
             [(with-view ([tm n -> tm]) (field tm without-rowid))
              (bv-table-scan-clustered-next! n ctx out private)]
             [else
              (let ([has-filt (field n has-filter)]
                    [has-proj (field n has-proj)]
                    [has-eprj (field n has-expr-proj)]
                    [pres-rid (field n proj-preserves-rowid)]
                    [cmask    (field n col-mask)]
                    [fmask    (field n filter-mask)]
                    [has-def  (with-view ([tm n -> tm]) (field tm has-defaults))]
                    [sres     (ScanResultBox (BV_RC_DONE) 0)])
                (if (and (not has-filt) (not has-proj))
                    ;; Fast Path A: Unfiltered direct scan straight into `out` (0-copy pinned leaf when `!has-def`!)
                    (begin
                      (let ([_got
                             (with-view #:mut ([cr n -> cur])
                               (with-view ([tm n -> tm])
                                 (handle
                                   (tx-table-cursor-scan! cr)
                                   [(ScanKvSpan k buf off len)
                                    (set-field! ctx fullscan-steps (+ (field ctx fullscan-steps) 1))
                                    (bv-ctx-budget-consume! ctx 1)
                                    (let ([drc (if private
                                                   (bv-decode-private! tm k buf off len cmask out)
                                                   (bv-decode-table-row! tm k buf off len cmask has-def out))])
                                      (if (!= drc 0)
                                          (begin (set-field! ctx err-code 11) (set-field! sres rc (BV_RC_ERROR)))
                                          (set-field! sres rc (BV_RC_ROW))))
                                    #f])))])
                        (void))
                      (if (bv-ctx-check-page-err! ctx)
                          (BV_RC_ERROR)
                          (let ([rc (field sres rc)])
                            (cond
                              [(= rc (BV_RC_ROW))
                               (when (and (not has-def) (bv-rowbuf-has-bytes? out))
                                 (with-view ([cr n -> cur])
                                   (bv-rowbuf-pin-from-cursor! out cr (field n scan-id))))]
                              [(= rc (BV_RC_DONE))
                               (set-field! n eof #t)]
                              [else (void)])
                            rc)))
                    ;; Fast Path B: Fused Zero-Copy Filter &/or Direct/Expr Projection inside pinned leaf!
                    (let* ([need-extra (!= (bitand cmask (bitnot fmask)) 0)]
                           [copy-f     has-def]
                           [dmask      (if has-filt fmask cmask)]
                           [single     (with-view ([tm n -> tm]) (bv-single-scan-column tm dmask))]
                           [sparse     (and has-proj (not has-def)
                                            (with-view ([tm n -> tm]) (<= (field tm ncols) 64)))])
                      (let ([_got
                             (with-view #:mut ([cr n -> cur]
                                               [tr n -> tmp-row])
                               (with-view ([tm     n -> tm]
                                           [preds  n -> preds]
                                           [pcols  n -> proj-cols]
                                           [pprogs n -> proj-progs])
                                 (handle
                                   (tx-table-cursor-scan! cr)
                                   [(ScanKvSpan k buf off len)
                                    (set-field! ctx fullscan-steps (+ (field ctx fullscan-steps) 1))
                                    (bv-ctx-budget-consume! ctx 1)
                                    (let ([drc (cond
                                                 [(< single 64)
                                                  (bv-decode-scan-column! tm k buf off len single tr)]
                                                 [sparse
                                                  (bv-decode-projected-row! tm k buf off len dmask tr)]
                                                 [else
                                                  (bv-decode-table-row! tm k buf off len dmask copy-f tr)])])
                                        (if (!= drc 0)
                                            (begin
                                              (set-field! ctx err-code 11)
                                              (set-field! sres rc (BV_RC_ERROR))
                                              #f)
                                            (let ([keep : i32
                                                   (if has-filt
                                                       (with-view ([tcs tr -> cells]
                                                                   [tsl tr -> slab])
                                                         (if copy-f
                                                             (bv-eval-preds-1! preds ctx tcs tsl k #t)
                                                             (bv-eval-preds-1! preds ctx tcs buf k #t)))
                                                       1)])
                                              (cond
                                                [(< keep 0)
                                                 (set-field! sres rc (BV_RC_ERROR))
                                                 #f]
                                                [(= keep 0)
                                                 ;; Rejected! Stay inside leaf loop unless interrupted or out of budget!
                                                 (cond
                                                   [(bv-ctx-check-interrupt-tick! ctx)
                                                    (set-field! sres rc (BV_RC_ERROR))
                                                    #f]
                                                   [(bv-ctx-budget-exhausted? ctx)
                                                    (set-field! sres rc (BV_RC_YIELD))
                                                    #f]
                                                   [else #t])]
                                                [else
                                                 ;; Matched! Emit into `out` (0-copy pinned leaf when `!copy-f && !has-eprj`!)
                                                 (if (not has-proj)
                                                     (if (and has-filt need-extra)
                                                         (let ([d2 (bv-decode-table-row! tm k buf off len cmask copy-f out)])
                                                           (if (!= d2 0)
                                                               (begin (set-field! ctx err-code 11)
                                                                      (set-field! sres rc (BV_RC_ERROR)))
                                                               (set-field! sres rc (BV_RC_ROW))))
                                                         (begin
                                                           (if copy-f
                                                               (with-view ([tsl tr -> slab])
                                                                 (bv-emit-full-row! tr tsl out))
                                                               (bv-emit-cells-only! tr out))
                                                           (set-field! sres rc (BV_RC_ROW))))
                                                     (let ([ok2
                                                            (if (and has-filt need-extra)
                                                                (= (if sparse
                                                                       (bv-decode-projected-row! tm k buf off len cmask tr)
                                                                       (bv-decode-table-row! tm k buf off len cmask copy-f tr)) 0)
                                                                #t)])
                                                       (if (not ok2)
                                                           (begin (set-field! ctx err-code 11)
                                                                  (set-field! sres rc (BV_RC_ERROR)))
                                                           (if (not has-eprj)
                                                               (begin
                                                                 (if copy-f
                                                                     (with-view ([tsl tr -> slab])
                                                                       (bv-emit-direct-proj! pcols tr tsl out))
                                                                     (bv-emit-direct-proj-cells-only! pcols tr out))
                                                                 (unless pres-rid
                                                                   (set-field! out rowid 0)
                                                                   (set-field! out has-rowid #f))
                                                                 (set-field! sres rc (BV_RC_ROW)))
                                                               (let ([prc (with-view ([tsl tr -> slab])
                                                                            (if copy-f
                                                                                (bv-eval-project-slab! pcols pprogs pres-rid ctx tr tsl out)
                                                                                (bv-eval-project-slab! pcols pprogs pres-rid ctx tr buf out)))])
                                                                 (set-field! sres rc (if (= prc 0) (BV_RC_ROW) (BV_RC_ERROR))))))))
                                                 #f]))))])))])
                        (void))
                      (if (bv-ctx-check-page-err! ctx)
                          (BV_RC_ERROR)
                          (let ([rc (field sres rc)])
                            (cond
                              [(= rc (BV_RC_ROW))
                               (when (and (not copy-f) (not has-eprj) (bv-rowbuf-has-bytes? out))
                                 (with-view ([cr n -> cur])
                                   (bv-rowbuf-pin-from-cursor! out cr (field n scan-id))))]
                              [(= rc (BV_RC_DONE))
                               (set-field! n eof #t)]
                              [else (void)])
                            rc)))))]))])))

(define-fn (bv-table-scan-rewind! [n : (Mut BvTableScanState)]
                                  [tx : (Mut TxState)]
                                  [ctx : (Mut BvExecCtx)]) -> i32
  (if (with-view ([tm n -> tm]) (field tm without-rowid))
      (begin
        (set-field! n eof #f)
        (when (field n cur-opened)
          (let ([cid (with-view ([tm n -> tm]) (bv-clustered-idx-id tx tm))])
            (when (< cid 0)
              (set-field! ctx err-code 1)
              (return -1))
            (with-view #:mut ([kcr n -> kcur])
              (tx-index-cursor-reseek-all! kcr tx (zext u32 cid)
                                           (field n skip-offset) (field n scan-desc)))
            (unless (with-view ([kcr n -> kcur]) (tx-index-cursor-valid? kcr))
              (set-field! n eof #t))))
        (if (bv-ctx-check-page-err! ctx) -1 0))
      (let ([empty-range (> (field n pk-lo) (field n pk-hi))])
        (set-field! n eof empty-range)
        (when (and (field n cur-opened) (not empty-range))
          (let ([tid (with-view ([tm n -> tm]) (field tm table-id))])
            (with-view #:mut ([cr n -> cur])
              (tx-table-cursor-reseek! cr tx tid (field n pk-lo) (field n pk-hi)
                                       (field n skip-offset) (field n scan-desc)))
            (unless (with-view ([cr n -> cur]) (tx-table-cursor-valid? cr))
              (set-field! n eof #t))))
        (if (bv-ctx-check-page-err! ctx) -1 0))))

;; --- 4c. BvIdxScan (Covering & Non-Covering, Fused Filter + Direct Proj) ---
(define-fn (bv-idx-scan-next! [n : (Mut BvIdxScanState)]
                              [tx : (Mut TxState)]
                              [ctx : (Mut BvExecCtx)]
                              [out : (Mut BvRowBuf)]) -> i32 #:inline never
  (if (field n eof)
      (BV_RC_DONE)
      (cond
        [(bv-ctx-check-interrupt-now! ctx) (BV_RC_ERROR)]
        [(bv-ctx-budget-exhausted? ctx)    (BV_RC_YIELD)]
        [else
         (let ([open-ok
                (if (field n cur-opened)
                    #t
                    (let ([iid (with-view ([im n -> im]) (field im index-id))]
                          [tid (if (or (field n is-covering)
                                       (with-view ([im n -> im]) (field im is-clustered-pk)))
                                   4294967295
                                   (with-view ([tm n -> tm]) (field tm table-id)))])
                      (handle
                        (let ([c (with-view ([lo n -> idx-lo]
                                             [hi n -> idx-hi])
                                   (tx-index-cursor-open tx iid tid lo hi
                                                         (field n skip-offset) (field n scan-desc)))])
                          (set-field! n cur c)
                          (set-field! n cur-opened #t)
                          (if (bv-ctx-check-page-err! ctx)
                              #f
                              (begin
                                (unless (with-view ([cr n -> cur]) (tx-index-cursor-valid? cr))
                                  (set-field! n eof #t))
                                #t)))
                        [(TableNotFound)
                         (set-field! ctx err-code 1)
                         #f])))])
           (cond
             [(not open-ok) (BV_RC_ERROR)]
             [(field n eof) (BV_RC_DONE)]
             [else
              (let ([is-cov   (field n is-covering)]
                    [without  (with-view ([tm n -> tm]) (field tm without-rowid))]
                    [is-cpk   (with-view ([im n -> im]) (field im is-clustered-pk))]
                    [need-pk  (field n need-pk)]
                    [has-filt (field n has-filter)]
                    [has-proj (field n has-proj)]
                    [has-eprj (field n has-expr-proj)]
                    [pres-rid (field n proj-preserves-rowid)]
                    [cmask    (field n col-mask)]
                    [fmask    (field n filter-mask)]
                    [has-def  (with-view ([tm n -> tm]) (field tm has-defaults))]
                    [sres     (ScanResultBox (BV_RC_DONE) 0)])
                (if is-cov
                    ;; Covering index scan (`KScanKeySpan`)
                    (begin
                      (let ([_got
                             (with-view #:mut ([cr n -> cur]
                                               [tr n -> tmp-row])
                               (with-view ([tm     n -> tm]
                                           [im     n -> im]
                                           [preds  n -> preds]
                                           [pcols  n -> proj-cols]
                                           [pprogs n -> proj-progs])
                                 (handle
                                   (tx-index-cursor-scan-keys! cr)
                                   [(KScanKeySpan kbuf koff klen rid)
                                    (set-field! ctx fullscan-steps (+ (field ctx fullscan-steps) 1))
                                    (bv-ctx-budget-consume! ctx 1)
                                    (if (and (not has-filt) (not has-proj))
                                        (let ([drc (with-view #:mut ([est ctx -> eval-st])
                                                     (with-view #:mut ([sc est -> scratch])
                                                       (bv-read-covered! tx tm im rid kbuf koff klen cmask out sc)))])
                                          (if (!= drc 0)
                                              (begin (set-field! ctx err-code 11) (set-field! sres rc (BV_RC_ERROR)))
                                              (if (and need-pk without
                                                       (not (and (>= rid 0) (<= (zext u64 rid) klen)
                                                                 (bv-rowbuf-set-pk-slice! out kbuf (+ koff (zext u64 rid)) (- klen (zext u64 rid))))))
                                                  (begin (set-field! ctx err-code 11) (set-field! sres rc (BV_RC_ERROR)))
                                                  (set-field! sres rc (BV_RC_ROW))))
                                          #f)
                                        (let ([drc (with-view #:mut ([est ctx -> eval-st])
                                                     (with-view #:mut ([sc est -> scratch])
                                                       (bv-read-covered! tx tm im rid kbuf koff klen cmask tr sc)))])
                                          (if (!= drc 0)
                                              (begin (set-field! ctx err-code 11) (set-field! sres rc (BV_RC_ERROR)) #f)
                                              (let ([keep : i32
                                                     (if has-filt
                                                         (with-view ([tcs tr -> cells]
                                                                     [tsl tr -> slab])
                                                           (bv-eval-preds-1! preds ctx tcs tsl rid (not without)))
                                                         1)])
                                                (cond
                                                  [(< keep 0) (set-field! sres rc (BV_RC_ERROR)) #f]
                                                  [(= keep 0)
                                                   (cond
                                                     [(bv-ctx-check-interrupt-tick! ctx)
                                                      (set-field! sres rc (BV_RC_ERROR)) #f]
                                                     [(bv-ctx-budget-exhausted? ctx)
                                                      (set-field! sres rc (BV_RC_YIELD)) #f]
                                                     [else #t])]
                                                  [else
                                                   (if has-proj
                                                       (if (not has-eprj)
                                                           (begin
                                                             (with-view ([tsl tr -> slab])
                                                               (bv-emit-direct-proj! pcols tr tsl out))
                                                             (unless pres-rid
                                                               (set-field! out rowid 0)
                                                               (set-field! out has-rowid #f))
                                                             (set-field! sres rc (BV_RC_ROW)))
                                                           (let ([prc (with-view ([tsl tr -> slab])
                                                                        (bv-eval-project-slab! pcols pprogs pres-rid ctx tr tsl out))])
                                                             (set-field! sres rc (if (= prc 0) (BV_RC_ROW) (BV_RC_ERROR)))))
                                                       (begin
                                                         (with-view ([tsl tr -> slab])
                                                           (bv-emit-full-row! tr tsl out))
                                                         (set-field! sres rc (BV_RC_ROW))))
                                                   (when (and (= (field sres rc) (BV_RC_ROW)) need-pk without)
                                                     (unless (and (>= rid 0) (<= (zext u64 rid) klen)
                                                                  (bv-rowbuf-set-pk-slice! out kbuf (+ koff (zext u64 rid)) (- klen (zext u64 rid))))
                                                       (set-field! ctx err-code 11)
                                                       (set-field! sres rc (BV_RC_ERROR))))
                                                   #f])))))])))])
                        (void))
                      (if (bv-ctx-check-page-err! ctx)
                          (BV_RC_ERROR)
                          (let ([rc (field sres rc)])
                            (when (= rc (BV_RC_DONE)) (set-field! n eof #t))
                            rc)))
                    ;; Non-covering index scan (clustered PK / WITHOUT ROWID secondary / rowid secondary)
                    (let ([need-extra (!= (bitand cmask (bitnot fmask)) 0)]
                          [copy-f     has-def])
                      (handle
                        (let ([_got
                               (with-view #:mut ([cr n -> cur]
                                                 [tr n -> tmp-row])
                                 (with-view ([tm     n -> tm]
                                             [preds  n -> preds]
                                             [pcols  n -> proj-cols]
                                             [pprogs n -> proj-progs])
                                   (if without
                                       (handle
                                         (if is-cpk
                                             (tx-index-cursor-scan-kv! cr)
                                             (tx-index-cursor-scan-clustered-rows! cr tx))
                                         [(KScanKvSpan kbuf koff klen buf off len)
                                          (set-field! ctx fullscan-steps (+ (field ctx fullscan-steps) 1))
                                          (bv-ctx-budget-consume! ctx 1)
                                          (if (and (not has-filt) (not has-proj))
                                              (let ([drc (bv-decode-table-row! tm 0 buf off len cmask #t out)])
                                                (if (!= drc 0)
                                                    (begin (set-field! ctx err-code 11) (set-field! sres rc (BV_RC_ERROR)))
                                                    (if (and need-pk (not (bv-rowbuf-set-pk-slice! out kbuf koff klen)))
                                                        (begin (set-field! ctx err-code 11) (set-field! sres rc (BV_RC_ERROR)))
                                                        (set-field! sres rc (BV_RC_ROW))))
                                                #f)
                                              (let ([dmask (if has-filt fmask cmask)])
                                                (let ([drc (bv-decode-private! tm 0 buf off len dmask tr)])
                                                  (if (!= drc 0)
                                                      (begin (set-field! ctx err-code 11) (set-field! sres rc (BV_RC_ERROR)) #f)
                                                      (let ([keep : i32
                                                             (if has-filt
                                                                 (with-view ([tcs tr -> cells]
                                                                             [tsl tr -> slab])
                                                                   (if copy-f
                                                                       (bv-eval-preds-1! preds ctx tcs tsl 0 #f)
                                                                       (bv-eval-preds-1! preds ctx tcs buf 0 #f)))
                                                                 1)])
                                                        (cond
                                                          [(< keep 0) (set-field! sres rc (BV_RC_ERROR)) #f]
                                                          [(= keep 0)
                                                           (cond
                                                             [(bv-ctx-check-interrupt-tick! ctx)
                                                              (set-field! sres rc (BV_RC_ERROR)) #f]
                                                             [(bv-ctx-budget-exhausted? ctx)
                                                              (set-field! sres rc (BV_RC_YIELD)) #f]
                                                             [else #t])]
                                                          [else
                                                           (if (not has-proj)
                                                               (if (and has-filt need-extra)
                                                                   (let ([d2 (bv-decode-table-row! tm 0 buf off len cmask #t out)])
                                                                     (if (!= d2 0)
                                                                         (begin (set-field! ctx err-code 11)
                                                                                (set-field! sres rc (BV_RC_ERROR)))
                                                                         (set-field! sres rc (BV_RC_ROW))))
                                                                   (begin
                                                                     (with-view ([tsl tr -> slab])
                                                                       (if copy-f
                                                                           (bv-emit-full-row! tr tsl out)
                                                                           (bv-emit-full-row! tr buf out)))
                                                                     (set-field! sres rc (BV_RC_ROW))))
                                                               (let ([ok2 (if (and has-filt need-extra)
                                                                              (= (bv-decode-private! tm 0 buf off len cmask tr) 0)
                                                                              #t)])
                                                                 (if (not ok2)
                                                                     (begin (set-field! ctx err-code 11)
                                                                            (set-field! sres rc (BV_RC_ERROR)))
                                                                     (if (not has-eprj)
                                                                         (begin
                                                                           (with-view ([tsl tr -> slab])
                                                                             (if copy-f
                                                                                 (bv-emit-direct-proj! pcols tr tsl out)
                                                                                 (bv-emit-direct-proj! pcols tr buf out)))
                                                                           (unless pres-rid
                                                                             (set-field! out rowid 0)
                                                                             (set-field! out has-rowid #f))
                                                                           (set-field! sres rc (BV_RC_ROW)))
                                                                         (let ([prc (with-view ([tsl tr -> slab])
                                                                                      (if copy-f
                                                                                          (bv-eval-project-slab! pcols pprogs pres-rid ctx tr tsl out)
                                                                                          (bv-eval-project-slab! pcols pprogs pres-rid ctx tr buf out)))])
                                                                           (set-field! sres rc (if (= prc 0) (BV_RC_ROW) (BV_RC_ERROR))))))))
                                                           (when (and (= (field sres rc) (BV_RC_ROW)) need-pk)
                                                             (unless (bv-rowbuf-set-pk-slice! out kbuf koff klen)
                                                               (set-field! ctx err-code 11)
                                                               (set-field! sres rc (BV_RC_ERROR))))
                                                           #f]))))))])
                                       (handle
                                         (tx-index-cursor-scan-rows! cr tx)
                                         [(ScanKvSpan k buf off len)
                                          (set-field! ctx fullscan-steps (+ (field ctx fullscan-steps) 1))
                                          (bv-ctx-budget-consume! ctx 1)
                                          (if (and (not has-filt) (not has-proj))
                                              (let ([drc (bv-decode-table-row! tm k buf off len cmask #t out)])
                                                (if (!= drc 0)
                                                    (begin (set-field! ctx err-code 11) (set-field! sres rc (BV_RC_ERROR)))
                                                    (set-field! sres rc (BV_RC_ROW)))
                                                #f)
                                              (let ([dmask (if has-filt fmask cmask)])
                                                (let ([drc (bv-decode-private! tm k buf off len dmask tr)])
                                                  (if (!= drc 0)
                                                      (begin (set-field! ctx err-code 11) (set-field! sres rc (BV_RC_ERROR)) #f)
                                                      (let ([keep : i32
                                                             (if has-filt
                                                                 (with-view ([tcs tr -> cells]
                                                                             [tsl tr -> slab])
                                                                   (if copy-f
                                                                       (bv-eval-preds-1! preds ctx tcs tsl k #t)
                                                                       (bv-eval-preds-1! preds ctx tcs buf k #t)))
                                                                 1)])
                                                        (cond
                                                          [(< keep 0) (set-field! sres rc (BV_RC_ERROR)) #f]
                                                          [(= keep 0)
                                                           (cond
                                                             [(bv-ctx-check-interrupt-tick! ctx)
                                                              (set-field! sres rc (BV_RC_ERROR)) #f]
                                                             [(bv-ctx-budget-exhausted? ctx)
                                                              (set-field! sres rc (BV_RC_YIELD)) #f]
                                                             [else #t])]
                                                          [else
                                                           (if (not has-proj)
                                                               (if (and has-filt need-extra)
                                                                   (let ([d2 (bv-decode-table-row! tm k buf off len cmask #t out)])
                                                                     (if (!= d2 0)
                                                                         (begin (set-field! ctx err-code 11)
                                                                                (set-field! sres rc (BV_RC_ERROR)))
                                                                         (set-field! sres rc (BV_RC_ROW))))
                                                                   (begin
                                                                     (with-view ([tsl tr -> slab])
                                                                       (if copy-f
                                                                           (bv-emit-full-row! tr tsl out)
                                                                           (bv-emit-full-row! tr buf out)))
                                                                     (set-field! sres rc (BV_RC_ROW))))
                                                               (let ([ok2 (if (and has-filt need-extra)
                                                                              (= (bv-decode-private! tm k buf off len cmask tr) 0)
                                                                              #t)])
                                                                 (if (not ok2)
                                                                     (begin (set-field! ctx err-code 11)
                                                                            (set-field! sres rc (BV_RC_ERROR)))
                                                                     (if (not has-eprj)
                                                                         (begin
                                                                           (with-view ([tsl tr -> slab])
                                                                             (if copy-f
                                                                                 (bv-emit-direct-proj! pcols tr tsl out)
                                                                                 (bv-emit-direct-proj! pcols tr buf out)))
                                                                           (unless pres-rid
                                                                             (set-field! out rowid 0)
                                                                             (set-field! out has-rowid #f))
                                                                           (set-field! sres rc (BV_RC_ROW)))
                                                                         (let ([prc (with-view ([tsl tr -> slab])
                                                                                      (if copy-f
                                                                                          (bv-eval-project-slab! pcols pprogs pres-rid ctx tr tsl out)
                                                                                          (bv-eval-project-slab! pcols pprogs pres-rid ctx tr buf out)))])
                                                                           (set-field! sres rc (if (= prc 0) (BV_RC_ROW) (BV_RC_ERROR))))))))
                                                           #f]))))))]))))])
                          (if (bv-ctx-check-page-err! ctx)
                              (BV_RC_ERROR)
                              (let ([rc (field sres rc)])
                                (when (= rc (BV_RC_DONE)) (set-field! n eof #t))
                                rc)))
                        [(TableNotFound)
                         (set-field! ctx err-code 1)
                         (BV_RC_ERROR)]))))]))])))

(define-fn (bv-idx-scan-rewind! [n : (Mut BvIdxScanState)]
                                [tx : (Mut TxState)]
                                [ctx : (Mut BvExecCtx)]) -> i32
  (set-field! n eof #f)
  (when (field n cur-opened)
    (let ([iid (with-view ([im n -> im]) (field im index-id))])
      (with-view #:mut ([cr n -> cur])
        (with-view ([lo n -> idx-lo]
                    [hi n -> idx-hi])
          (tx-index-cursor-reseek! cr tx iid lo hi (field n skip-offset) (field n scan-desc))))
      (unless (with-view ([cr n -> cur]) (tx-index-cursor-valid? cr))
        (set-field! n eof #t))))
  (if (bv-ctx-check-page-err! ctx) -1 0))

;; --- 4d. BvInListScan (PK Point List & Reused-Cursor Secondary-Index Multi-Seek, Fused Direct Proj) ---
(define-fn (bv-in-list-next! [n : (Mut BvInListState)]
                             [tx : (Mut TxState)]
                             [ctx : (Mut BvExecCtx)]
                             [out : (Mut BvRowBuf)]) -> i32
  (let ([has-proj (field n has-proj)]
        [pres-rid (field n proj-preserves-rowid)]
        [has-def  (with-view ([tm n -> tm]) (field tm has-defaults))])
    (if (field n is-pk)
        (let ([nkeys (with-view ([pks n -> pk-keys]) (vec-len pks))]
              [tid   (with-view ([tm n -> tm]) (field tm table-id))]
              [cmask (field n col-mask)])
          (unless (field n fast-root-init)
            (set-field! n fast-root (tx-table-fast-root tx tid))
            (set-field! n fast-root-init #t))
          (loop ()
            (let ([ki (field n key-idx)])
              (if (>= ki nkeys)
                  (BV_RC_DONE)
                  (cond
                    [(bv-ctx-check-interrupt-now! ctx) (BV_RC_ERROR)]
                    [(bv-ctx-budget-exhausted? ctx)    (BV_RC_YIELD)]
                    [else
                     (set-field! n key-idx (+ ki 1))
                     (set-field! ctx fullscan-steps (+ (field ctx fullscan-steps) 1))
                     (bv-ctx-budget-consume! ctx 1)
                     (let ([pk (with-view ([pks n -> pk-keys])
                                 (vec-with-slice #:types (i64 i64) pks
                                   (lambda ([s : (Ref (Slice i64 m))] [m : u64])
                                     (if (< ki m) (slice-ref s ki) 0))))]
                           [sres (ScanResultBox (BV_RC_DONE) 0)])
                       (let ([rc
                              (with-view #:mut ([tr n -> tmp-row])
                                (with-view ([fr n -> fast-root]
                                            [tm n -> tm]
                                            [pcols n -> proj-cols])
                                  (match fr
                                    [(SomeNode troot)
                                     (let ([_f (handle
                                                 (btree-get-span-untracked troot pk)
                                                 [(EmitValSpan buf off len)
                                                  (if (not has-proj)
                                                      (if (!= (bv-decode-table-row! tm pk buf off len cmask #t out) 0)
                                                          (begin (set-field! ctx err-code 11) (set-field! sres rc (BV_RC_ERROR)))
                                                          (set-field! sres rc (BV_RC_ROW)))
                                                      (if (!= (bv-decode-table-row! tm pk buf off len cmask has-def tr) 0)
                                                          (begin (set-field! ctx err-code 11) (set-field! sres rc (BV_RC_ERROR)))
                                                          (begin
                                                            (with-view ([tsl tr -> slab])
                                                              (if has-def
                                                                  (bv-emit-direct-proj! pcols tr tsl out)
                                                                  (bv-emit-direct-proj! pcols tr buf out)))
                                                            (unless pres-rid
                                                              (set-field! out rowid 0)
                                                              (set-field! out has-rowid #f))
                                                            (set-field! sres rc (BV_RC_ROW)))))])])
                                       (field sres rc))]
                                    [(NoNode)
                                     (handle
                                       (let ([_f (handle
                                                   (tx-get-span tx tid pk)
                                                   [(EmitValSpan buf off len)
                                                    (if (not has-proj)
                                                        (if (!= (bv-decode-table-row! tm pk buf off len cmask #t out) 0)
                                                            (begin (set-field! ctx err-code 11) (set-field! sres rc (BV_RC_ERROR)))
                                                            (set-field! sres rc (BV_RC_ROW)))
                                                        (if (!= (bv-decode-table-row! tm pk buf off len cmask has-def tr) 0)
                                                            (begin (set-field! ctx err-code 11) (set-field! sres rc (BV_RC_ERROR)))
                                                            (begin
                                                              (with-view ([tsl tr -> slab])
                                                                (if has-def
                                                                    (bv-emit-direct-proj! pcols tr tsl out)
                                                                    (bv-emit-direct-proj! pcols tr buf out)))
                                                              (unless pres-rid
                                                                (set-field! out rowid 0)
                                                                (set-field! out has-rowid #f))
                                                              (set-field! sres rc (BV_RC_ROW)))))])])
                                         (if (bv-ctx-check-page-err! ctx) (BV_RC_ERROR) (field sres rc)))
                                       [(TableNotFound)
                                        (set-field! ctx err-code 1)
                                        (BV_RC_ERROR)])])))])
                         (if (= rc (BV_RC_DONE))
                             (recur)
                             rc)))])))))
        ;; Secondary / clustered-PK index IN-list multi-seek
        (let ([nkeys   (with-view ([ivs n -> idx-vals]) (vec-len ivs))]
              [iid     (with-view ([im n -> im]) (field im index-id))]
              [without (with-view ([tm n -> tm]) (field tm without-rowid))]
              [is-cpk  (with-view ([im n -> im]) (field im is-clustered-pk))]
              [need-pk (field n need-pk)]
              [tid     (if (or (field n is-covering)
                               (with-view ([im n -> im]) (field im is-clustered-pk)))
                           4294967295
                           (with-view ([tm n -> tm]) (field tm table-id)))]
              [coll0   (with-view ([im n -> im colls array-slice]) (slice-ref im 0))]
              [desc0   (!= (with-view ([im n -> im desc array-slice]) (slice-ref im 0)) 0)]
              [is-cov  (field n is-covering)]
              [cmask   (field n col-mask)])
          (loop ()
            (cond
              [(bv-ctx-check-interrupt-now! ctx) (BV_RC_ERROR)]
              [(bv-ctx-budget-exhausted? ctx)    (BV_RC_YIELD)]
              [(not (field n cur-active))
               (let ([ki (field n key-idx)])
                 (if (>= ki nkeys)
                     (BV_RC_DONE)
                     (begin
                       (set-field! n key-idx (+ ki 1))
                       (let ([kv (with-view ([ivs n -> idx-vals])
                                   (vec-with-slice #:types (BvCell BvCell) ivs
                                     (lambda ([s : (Ref (Slice BvCell m))] [m : u64])
                                       (if (< ki m) (slice-ref s ki) (bv-cell-null)))))])
                         (with-view #:mut ([lok n -> lo-k]
                                           [hik n -> hi-k])
                           (with-view ([vsl n -> idx-val-slab])
                             (bytes-clear! lok)
                             (bv-key-encode-cell! lok kv coll0 desc0 vsl vsl vsl vsl)
                             (bytes-clear! hik)
                             (bytes-append! hik lok)
                             (bv-key-append-ff9! hik))))
                       (let ([seek-ok
                              (if (not (field n cur-opened))
                                  (handle
                                    (let ([c (with-view ([lok n -> lo-k]
                                                         [hik n -> hi-k])
                                               (tx-index-cursor-open tx iid tid lok hik 0 #f))])
                                      (set-field! n cur c)
                                      (set-field! n cur-opened #t)
                                      (not (bv-ctx-check-page-err! ctx)))
                                    [(TableNotFound)
                                     (set-field! ctx err-code 1)
                                     #f])
                                  (begin
                                    (with-view #:mut ([cr n -> cur])
                                      (with-view ([lok n -> lo-k]
                                                  [hik n -> hi-k])
                                        (tx-index-cursor-reseek! cr tx iid lok hik 0 #f)))
                                    (not (bv-ctx-check-page-err! ctx))))])
                         (if (not seek-ok)
                             (BV_RC_ERROR)
                             (if (with-view ([cr n -> cur]) (tx-index-cursor-valid? cr))
                                 (begin
                                   (set-field! n cur-active #t)
                                   (recur))
                                 (begin
                                   (bv-ctx-budget-consume! ctx 1)
                                   (recur))))))))]
              [else
               ;; Pull 1 row from active index cursor
               (let ([sres (ScanResultBox (BV_RC_DONE) 0)])
                 (if is-cov
                     (let ([_g (with-view #:mut ([cr n -> cur] [tr n -> tmp-row])
                                 (with-view ([tm n -> tm] [im n -> im] [pcols n -> proj-cols])
                                   (handle
                                     (tx-index-cursor-scan-keys! cr)
                                     [(KScanKeySpan kbuf koff klen rid)
                                      (set-field! ctx fullscan-steps (+ (field ctx fullscan-steps) 1))
                                      (bv-ctx-budget-consume! ctx 1)
                                      (if (not has-proj)
                                          (let ([drc (with-view #:mut ([est ctx -> eval-st])
                                                       (with-view #:mut ([sc est -> scratch])
                                                         (bv-read-covered! tx tm im rid kbuf koff klen cmask out sc)))])
                                            (if (!= drc 0)
                                                (begin (set-field! ctx err-code 11) (set-field! sres rc (BV_RC_ERROR)))
                                                (set-field! sres rc (BV_RC_ROW))))
                                          (let ([drc (with-view #:mut ([est ctx -> eval-st])
                                                       (with-view #:mut ([sc est -> scratch])
                                                         (bv-read-covered! tx tm im rid kbuf koff klen cmask tr sc)))])
                                            (if (!= drc 0)
                                                (begin (set-field! ctx err-code 11) (set-field! sres rc (BV_RC_ERROR)))
                                                (begin
                                                  (with-view ([tsl tr -> slab])
                                                    (bv-emit-direct-proj! pcols tr tsl out))
                                                  (unless pres-rid
                                                    (set-field! out rowid 0)
                                                    (set-field! out has-rowid #f))
                                                  (set-field! sres rc (BV_RC_ROW))))))
                                      (when (and (= (field sres rc) (BV_RC_ROW)) need-pk without)
                                        (unless (and (>= rid 0) (<= (zext u64 rid) klen)
                                                     (bv-rowbuf-set-pk-slice! out kbuf (+ koff (zext u64 rid)) (- klen (zext u64 rid))))
                                          (set-field! ctx err-code 11)
                                          (set-field! sres rc (BV_RC_ERROR))))
                                      #f])))])
                       (if (bv-ctx-check-page-err! ctx)
                           (BV_RC_ERROR)
                           (let ([rc (field sres rc)])
                             (if (= rc (BV_RC_DONE))
                                 (begin (set-field! n cur-active #f) (recur))
                                 rc))))
                     (let ([rc
                            (handle
                              (let ([_g (with-view #:mut ([cr n -> cur] [tr n -> tmp-row])
                                          (with-view ([tm n -> tm] [pcols n -> proj-cols])
                                            (if without
                                                (handle
                                                  (if is-cpk
                                                      (tx-index-cursor-scan-kv! cr)
                                                      (tx-index-cursor-scan-clustered-rows! cr tx))
                                                  [(KScanKvSpan kbuf koff klen buf off len)
                                                   (set-field! ctx fullscan-steps (+ (field ctx fullscan-steps) 1))
                                                   (bv-ctx-budget-consume! ctx 1)
                                                   (if (not has-proj)
                                                       (if (!= (bv-decode-table-row! tm 0 buf off len cmask #t out) 0)
                                                           (begin (set-field! ctx err-code 11) (set-field! sres rc (BV_RC_ERROR)))
                                                           (set-field! sres rc (BV_RC_ROW)))
                                                       (if (!= (bv-decode-table-row! tm 0 buf off len cmask has-def tr) 0)
                                                           (begin (set-field! ctx err-code 11) (set-field! sres rc (BV_RC_ERROR)))
                                                           (begin
                                                             (with-view ([tsl tr -> slab])
                                                               (if has-def
                                                                   (bv-emit-direct-proj! pcols tr tsl out)
                                                                   (bv-emit-direct-proj! pcols tr buf out)))
                                                             (unless pres-rid
                                                               (set-field! out rowid 0)
                                                               (set-field! out has-rowid #f))
                                                             (set-field! sres rc (BV_RC_ROW)))))
                                                   (when (and (= (field sres rc) (BV_RC_ROW)) need-pk)
                                                     (unless (bv-rowbuf-set-pk-slice! out kbuf koff klen)
                                                       (set-field! ctx err-code 11)
                                                       (set-field! sres rc (BV_RC_ERROR))))
                                                   #f])
                                                (handle
                                                  (tx-index-cursor-scan-rows! cr tx)
                                                  [(ScanKvSpan k buf off len)
                                                   (set-field! ctx fullscan-steps (+ (field ctx fullscan-steps) 1))
                                                   (bv-ctx-budget-consume! ctx 1)
                                                   (if (not has-proj)
                                                       (if (!= (bv-decode-table-row! tm k buf off len cmask #t out) 0)
                                                           (begin (set-field! ctx err-code 11) (set-field! sres rc (BV_RC_ERROR)))
                                                           (set-field! sres rc (BV_RC_ROW)))
                                                       (if (!= (bv-decode-table-row! tm k buf off len cmask has-def tr) 0)
                                                           (begin (set-field! ctx err-code 11) (set-field! sres rc (BV_RC_ERROR)))
                                                           (begin
                                                             (with-view ([tsl tr -> slab])
                                                               (if has-def
                                                                   (bv-emit-direct-proj! pcols tr tsl out)
                                                                   (bv-emit-direct-proj! pcols tr buf out)))
                                                             (unless pres-rid
                                                               (set-field! out rowid 0)
                                                               (set-field! out has-rowid #f))
                                                             (set-field! sres rc (BV_RC_ROW)))))
                                                   #f]))))])
                                (if (bv-ctx-check-page-err! ctx)
                                    (BV_RC_ERROR)
                                    (field sres rc)))
                              [(TableNotFound)
                               (set-field! ctx err-code 1)
                               (BV_RC_ERROR)])])
                       (if (= rc (BV_RC_DONE))
                           (begin (set-field! n cur-active #f) (recur))
                           rc))))]))))))

(define-fn (bv-in-list-rewind! [n : (Mut BvInListState)]) -> i32
  (set-field! n key-idx 0)
  (set-field! n cur-active #f)
  0)

;; --- 4e. BvOrUnionScan (Lazy Branch-by-Branch Union + Open-Addressed i64 Rowid Dedup) ---
(define-fn (bv-rowid-hash [k : i64]) -> u64 #:inline always
  (let* ([x0 (zext u64 k)]
         [x1 (* (bitxor x0 (shr x0 30)) #xBF58476D1CE4E5B9)]
         [x2 (* (bitxor x1 (shr x1 27)) #x94D049BB133111EB)])
    (bitxor x2 (shr x2 31))))

(define-fn (bv-or-dedup-grow! [n : (Mut BvOrUnionState)]) -> Unit
  (let* ([old-cap (field n dedup-cap)]
         [new-cap (if (= old-cap 0) 64 (* old-cap 2))]
         [nkeys   (vec-with-cap #:types (i64) new-cap)]
         [nused   (vec-with-cap #:types (u8) new-cap)])
    (for-index ([_i new-cap])
      (vec-push! nkeys 0)
      (vec-push! nused (trunc u8 0)))
    (when (> old-cap 0)
      (with-view ([oks n -> dedup-keys]
                  [ous n -> dedup-used])
        (vec-with-slice #:types (i64 Unit) oks
          (lambda ([ka : (Ref (Slice i64 kn))] [kn : u64])
            (vec-with-slice #:types (u8 Unit) ous
              (lambda ([ua : (Ref (Slice u8 un))] [un : u64])
                (vec-with-mut-slice #:types (i64 Unit) nkeys
                  (lambda ([nk : (Mut (Slice i64 nkn))] [nkn : u64])
                    (vec-with-mut-slice #:types (u8 Unit) nused
                      (lambda ([nu : (Mut (Slice u8 nun))] [nun : u64])
                        (let ([lim (bv-u64-min kn un)])
                          (when (and (= nkn new-cap) (= nun new-cap) (> new-cap 0))
                            (for-index ([i lim])
                              (when (!= (slice-ref ua i) 0)
                                (let* ([k  (slice-ref ka i)]
                                       [h0 (bv-mask-idx (bv-rowid-hash k) new-cap)])
                                  (loop ([slot : u64 h0] [steps : u64 0]) #:invariant (and (< slot new-cap) (<= steps new-cap))
                                    (if (= (slice-ref nu slot) 0)
                                        (begin
                                          (slice-set! nu slot (trunc u8 1))
                                          (slice-set! nk slot k))
                                        (if (< steps new-cap)
                                            (let ([ns (bv-mask-idx (+ slot 1) new-cap)])
                                              (recur ns (+! steps 1)))
                                            (void)))))))))))))))))))
    (set-field! n dedup-keys nkeys)
    (set-field! n dedup-used nused)
    (set-field! n dedup-cap new-cap)))

;; Insert `rowid` into dedup set; returns #t if newly inserted, #f if already seen.
(define-fn (bv-or-dedup-insert! [n : (Mut BvOrUnionState)] [k : i64]) -> bool
  (when (or (= (field n dedup-cap) 0)
            (>= (* (+ (field n dedup-count) 1) 2) (field n dedup-cap)))
    (bv-or-dedup-grow! n))
  (let ([cap (field n dedup-cap)])
    (let ([ins
           (with-view #:mut ([dks n -> dedup-keys]
                             [dus n -> dedup-used])
             (vec-with-mut-slice #:types (i64 bool) dks
               (lambda ([ka : (Mut (Slice i64 kn))] [kn : u64])
                 (vec-with-mut-slice #:types (u8 bool) dus
                   (lambda ([ua : (Mut (Slice u8 un))] [un : u64])
                     (if (or (= cap 0) (!= kn cap) (!= un cap))
                         #t
                         (let ([h0 (bv-mask-idx (bv-rowid-hash k) cap)])
                           (loop ([slot : u64 h0] [steps : u64 0]) #:invariant (and (< slot cap) (<= steps cap))
                             (if (= (slice-ref ua slot) 0)
                                 (begin
                                   (slice-set! ua slot (trunc u8 1))
                                   (slice-set! ka slot k)
                                   #t)
                                 (if (= (slice-ref ka slot) k)
                                     #f
                                     (if (< steps cap)
                                         (let ([ns (bv-mask-idx (+ slot 1) cap)])
                                           (recur ns (+! steps 1)))
                                         #t)))))))))))])
      (when ins
        (set-field! n dedup-count (+ (field n dedup-count) 1)))
      ins)))

;; --- 4f. BvLooseSkipDistinct ---
(define-fn (bv-bytes-dec-be! [b : (Mut Bytes)]) -> bool
  (let ([n (bytes-len b)])
    (loop ([i : u64 n]) #:invariant (<= i n)
      (if (> i 0)
          (let* ([idx (- i 1)]
                 [c   (bytes-get b idx)])
            (if (> c 0)
                (begin (bytes-set! b idx (- c 1)) #t)
                (begin (bytes-set! b idx #xFF) (recur idx))))
          #f))))

(define-fn (bv-bytes-inc-be! [b : (Mut Bytes)]) -> bool
  (let ([n (bytes-len b)])
    (loop ([i : u64 n]) #:invariant (<= i n)
      (if (> i 0)
          (let* ([idx (- i 1)]
                 [c   (bytes-get b idx)])
            (if (< c #xFF)
                (begin (bytes-set! b idx (+ c 1)) #t)
                (begin (bytes-set! b idx 0) (recur idx))))
          #f))))

(define-fn (bv-loose-skip-next! [n : (Mut BvLooseSkipState)]
                                [tx : (Mut TxState)]
                                [ctx : (Mut BvExecCtx)]
                                [out : (Mut BvRowBuf)]) -> i32
  (if (field n eof)
      (BV_RC_DONE)
      (cond
        [(bv-ctx-check-interrupt-now! ctx) (BV_RC_ERROR)]
        [(bv-ctx-budget-exhausted? ctx)    (BV_RC_YIELD)]
        [else
         (let ([iid       (with-view ([im n -> im]) (field im index-id))]
               [tid       (with-view ([tm n -> tm]) (field tm table-id))]
               [without   (with-view ([tm n -> tm]) (field tm without-rowid))]
               [is-cpk    (with-view ([im n -> im]) (field im is-clustered-pk))]
               [idx-desc  (field n idx-desc)]
               [lossless  (field n lossless)]
               [col-ci    (field n col-ci)]
               [col-aff   (field n col-aff)]
               [sres      (ScanResultBox (BV_RC_DONE) 0)])
           (set-field! ctx fullscan-steps (+ (field ctx fullscan-steps) 1))
           (bv-ctx-budget-consume! ctx 1)
           (let ([found-ok
                  (handle
                    (let ([_f
                           (with-view #:mut ([tsl n -> tmp-slab] [tr n -> tmp-row])
                             (with-view ([bk n -> bound-k]
                                         [fh n -> empty-k]
                                         [tm n -> tm])
                               (if is-cpk
                                   (handle
                                     (tx-idx-range-edge-kv-span tx iid bk fh #f)
                                     [(KEmitKvSpan kbuf koff klen vbuf voff vlen)
                                      (bv-rowbuf-reset! out)
                                      (bytes-clear! tsl)
                                      (bytes-append-sub! tsl kbuf koff klen)
                                      (let ([fl (key-first-col-len tsl idx-desc)])
                                        (if (= fl 0)
                                            (begin (set-field! ctx err-code 11) (set-field! sres rc (BV_RC_ERROR)))
                                            (let ([cmask (if (and (>= col-ci 0) (< col-ci 64))
                                                             (shl 1 (zext u64 col-ci))
                                                             #xFFFFFFFFFFFFFFFF)])
                                              (bytes-truncate! tsl fl)
                                              (bv-key-append-ff9! tsl)
                                              (if (!= (bv-decode-table-row! tm 0 vbuf voff vlen cmask #t tr) 0)
                                                  (begin (set-field! ctx err-code 11) (set-field! sres rc (BV_RC_ERROR)))
                                                  (begin
                                                    (let ([c (if (>= col-ci 0) (bv-rowbuf-get tr (zext u64 col-ci)) (bv-cell-null))])
                                                      (with-view ([rsl tr -> slab])
                                                        (bv-cell-copy-into-row! out 0 c rsl)))
                                                    (set-field! sres rc (BV_RC_ROW)))))))])
                                   (handle
                                     (tx-idx-range-edge-span tx iid bk fh #f)
                                     [(KEmitKeySpan kbuf koff klen rid)
                                      ;; Prepare next skip bound in tmp-slab; decode directly if lossless!
                                      (bv-rowbuf-reset! out)
                                      (bytes-clear! tsl)
                                      (bytes-append-sub! tsl kbuf koff klen)
                                      (let ([fl (key-first-col-len tsl idx-desc)])
                                        (if (= fl 0)
                                            (begin (set-field! ctx err-code 11) (set-field! sres rc (BV_RC_ERROR)))
                                            (if lossless
                                                (let ([dec
                                                       (bytes-with-slice #:types (IdxColDec) tsl
                                                         (lambda ([ks : (Ref (Slice u8 kl))] [kl : u64])
                                                           (with-view #:mut ([osl out -> slab])
                                                             (bv-decode-idx-col-at! ks kl 0 0 idx-desc col-aff #t osl))))])
                                                  (if (not (field dec ok))
                                                      (begin (set-field! ctx err-code 11) (set-field! sres rc (BV_RC_ERROR)))
                                                      (begin
                                                        (bv-rowbuf-set! out 0 (field dec cell))
                                                        (let ([need-r (bv-idx-needs-row? (field dec cell))])
                                                          (when (and need-r without)
                                                            (if (and (>= rid 0) (<= (zext u64 rid) klen))
                                                                (ignore (bv-rowbuf-set-pk-slice! tr kbuf (+ koff (zext u64 rid)) (- klen (zext u64 rid))))
                                                                (begin (set-field! ctx err-code 11) (set-field! sres rc (BV_RC_ERROR)))))
                                                          (bytes-truncate! tsl fl)
                                                          (bv-key-append-ff9! tsl)
                                                          (set-field! sres rid rid)
                                                          (unless (= (field sres rc) (BV_RC_ERROR))
                                                            (set-field! sres rc (if need-r 3 (BV_RC_ROW))))))))
                                                (begin
                                                  (when without
                                                    (if (and (>= rid 0) (<= (zext u64 rid) klen))
                                                        (ignore (bv-rowbuf-set-pk-slice! tr kbuf (+ koff (zext u64 rid)) (- klen (zext u64 rid))))
                                                        (begin (set-field! ctx err-code 11) (set-field! sres rc (BV_RC_ERROR)))))
                                                  (bytes-truncate! tsl fl)
                                                  (bv-key-append-ff9! tsl)
                                                  (set-field! sres rid rid)
                                                  (unless (= (field sres rc) (BV_RC_ERROR))
                                                    (set-field! sres rc 3))))))]))))])
                      #t)
                    [(TableNotFound)
                     (set-field! ctx err-code 1)
                     #f])])
             (cond
               [(or (not found-ok) (bv-ctx-check-page-err! ctx)) (BV_RC_ERROR)]
               [(or (= (field sres rc) (BV_RC_ROW)) (= (field sres rc) 3))
                (let ([need-fetch (= (field sres rc) 3)]
                      [fetch-rid  (field sres rid)])
                  (let ([fetch-ok
                         (if (not need-fetch)
                             #t
                             (let ([cmask (if (and (>= col-ci 0) (< col-ci 64))
                                              (shl 1 (zext u64 col-ci))
                                              #xFFFFFFFFFFFFFFFF)]
                                   [fres  (ScanResultBox (BV_RC_DONE) 0)])
                               (handle
                                 (let ([_g
                                        (with-view #:mut ([tr n -> tmp-row])
                                          (with-view ([tm n -> tm])
                                            (if without
                                                (let ([cid (bv-clustered-idx-id tx tm)])
                                                  (if (< cid 0)
                                                      (begin (set-field! ctx err-code 1) (set-field! fres rc (BV_RC_ERROR)) #f)
                                                      (let ([pk-copy (with-view ([rpk tr -> pk]) (bytes-clone rpk))])
                                                        (handle
                                                          (tx-idx-get-span tx (zext u32 cid) pk-copy)
                                                          [(KEmitValSpan buf off len)
                                                           (if (!= (bv-decode-table-row! tm 0 buf off len cmask #t tr) 0)
                                                               (begin (set-field! ctx err-code 11) (set-field! fres rc (BV_RC_ERROR)))
                                                               (begin
                                                                 (let ([c (if (>= col-ci 0) (bv-rowbuf-get tr (zext u64 col-ci)) (bv-cell-null))])
                                                                   (with-view ([tsl tr -> slab])
                                                                     (bv-cell-copy-into-row! out 0 c tsl)))
                                                                 (set-field! fres rc (BV_RC_ROW))))]))))
                                                (handle
                                                  (tx-get-span tx tid fetch-rid)
                                                  [(EmitValSpan buf off len)
                                                   (if (!= (bv-decode-table-row! tm fetch-rid buf off len cmask #t tr) 0)
                                                       (begin (set-field! ctx err-code 11) (set-field! fres rc (BV_RC_ERROR)))
                                                       (begin
                                                         (let ([c (if (>= col-ci 0) (bv-rowbuf-get tr (zext u64 col-ci)) (bv-cell-null))])
                                                           (with-view ([tsl tr -> slab])
                                                             (bv-cell-copy-into-row! out 0 c tsl)))
                                                         (set-field! fres rc (BV_RC_ROW))))]))))])
                                   (if (bv-ctx-check-page-err! ctx)
                                       #f
                                       (if (= (field fres rc) (BV_RC_ROW))
                                           #t
                                           (begin
                                             (when (= (field ctx err-code) 0)
                                               (set-field! ctx err-code 11))
                                             #f))))
                                 [(TableNotFound)
                                  (set-field! ctx err-code 1)
                                  #f])))])
                    (if (not fetch-ok)
                        (BV_RC_ERROR)
                        (begin
                          (set-field! n started #t)
                          ;; Verify monotonicity and advance `bound-k` to `prefix || 9x0xFF`
                          (let ([mono-ok
                                 (with-view #:mut ([bk n -> bound-k])
                                   (with-view ([tsl n -> tmp-slab])
                                     (if (and (> (bytes-len bk) 0) (<= (bytes-cmp tsl bk) 0))
                                         #f
                                         (begin
                                           (bytes-clear! bk)
                                           (bytes-append! bk tsl)
                                           #t))))])
                            (if (not mono-ok)
                                (begin (set-field! ctx err-code 11) (BV_RC_ERROR))
                                (BV_RC_ROW)))))))]
               [(= (field sres rc) (BV_RC_ERROR)) (BV_RC_ERROR)]
               [else
                (set-field! n eof #t)
                (BV_RC_DONE)])))])))

;; --- 4g. BvConstRows (Materialized sub-branch / subquery rows) ---
(define-fn (bv-const-rows-next! [n : (Mut BvConstRowsState)]
                                [ctx : (Mut BvExecCtx)]
                                [out : (Mut BvRowBuf)]) -> i32
  (let ([p (field n pos)]
        [nr (field n nrows)])
    (if (>= p nr)
        (BV_RC_DONE)
        (cond
          [(bv-ctx-check-interrupt-now! ctx) (BV_RC_ERROR)]
          [(bv-ctx-budget-exhausted? ctx)    (BV_RC_YIELD)]
          [else
           (let* ([nc   (zext u64 (field n ncols))]
                  [base (* p nc)])
             (bv-rowbuf-reset! out)
             (with-view ([cs n -> cells] [sl n -> slab])
               (vec-with-slice #:types (BvCell Unit) cs
                 (lambda ([ca : (Ref (Slice BvCell cn))] [cn : u64])
                   (when (and (<= base cn) (>= (- cn base) nc))
                     (for-index ([k nc])
                       (bv-cell-copy-into-row! out k (slice-ref ca (+ base k)) sl))))))
             (set-field! n pos (+ p 1))
             (bv-ctx-budget-consume! ctx 1)
             (BV_RC_ROW))]))))

(define-fn (bv-loose-skip-rewind! [n : (Mut BvLooseSkipState)]) -> i32
  (set-field! n started #f)
  (set-field! n eof #f)
  (with-view #:mut ([bk n -> bound-k]) (bytes-clear! bk))
  0)

;; ============================================================================
;; 5. Distinct Hash Table Helpers
;; ============================================================================

(define-fn (bv-distinct-rehash! [n : (Mut BvDistinctState)] [nb : u64]) -> Unit
  (let ([nh (vec-with-cap #:types (i64) nb)])
    (for-index ([_i nb]) (vec-push! nh -1))
    (let ([ns (field n n-seen)])
      (with-view #:mut ([nx n -> next])
        (with-view ([hs n -> hashes])
          (vec-with-slice #:types (u64 Unit) hs
            (lambda ([ha : (Ref (Slice u64 hn))] [hn : u64])
              (vec-with-mut-slice #:types (i64 Unit) nx
                (lambda ([na : (Mut (Slice i64 nn))] [nn : u64])
                  (vec-with-mut-slice #:types (i64 Unit) nh
                    (lambda ([hd : (Mut (Slice i64 hdn))] [hdn : u64])
                      (let* ([m0  (bv-u64-min hn nn)]
                             [lim (bv-u64-min ns m0)])
                        (when (and (= hdn nb) (> nb 0))
                          (for-index ([j lim])
                            (let* ([h (slice-ref ha j)]
                                   [b (bv-mask-idx h nb)])
                              (slice-set! na j (slice-ref hd b))
                              (slice-set! hd b (sext i64 j)))))))))))))))
    (set-field! n head nh)
    (set-field! n nbuckets nb)))

;; ============================================================================
;; 6. TopK Comparator & In-Place Max-Heap Helpers
;; ============================================================================

;; Compare two key rows `ka[0..nob)` (slab `ksa`) vs `kb[0..nob)` (slab `ksb`) with `orig-a` vs `orig-b`.
;; Returns <0 if A comes before B in final ORDER BY output, >0 if A comes after B.
(define-fn (bv-topk-cmp-keys [ka : (Ref (Vec BvCell))] [ksa : (Ref Bytes)] [orig-a : u64]
                             [kb : (Ref (Vec BvCell))] [ksb : (Ref Bytes)] [orig-b : u64]
                             [odesc : (Ref (Vec u8))]
                             [onulls : (Ref (Vec u8))]
                             [ocolls : (Ref (Vec u8))]
                             [nob : u64]) -> i32
  (vec-with-slice #:types (BvCell i32) ka
    (lambda ([as : (Ref (Slice BvCell an))] [an : u64])
      (vec-with-slice #:types (BvCell i32) kb
        (lambda ([bs : (Ref (Slice BvCell bn))] [bn : u64])
          (vec-with-slice #:types (u8 i32) odesc
            (lambda ([ds : (Ref (Slice u8 dn))] [dn : u64])
              (vec-with-slice #:types (u8 i32) onulls
                (lambda ([ns : (Ref (Slice u8 nn))] [nn : u64])
                  (vec-with-slice #:types (u8 i32) ocolls
                    (lambda ([cs : (Ref (Slice u8 cn))] [cn : u64])
                      (let* ([m0  (bv-u64-min an bn)]
                             [lim (bv-u64-min nob m0)])
                        (loop ([i : u64 0]) #:invariant (<= i lim)
                          (if (< i lim)
                              (let* ([va    (slice-ref as i)]
                                     [vb0   (slice-ref bs i)]
                                     [vb    (if (or (= (field vb0 tag) 3) (= (field vb0 tag) 4))
                                                (BvCell (field vb0 tag) 3 0 0 (BvNum #:ival 0) (field vb0 off) (field vb0 len))
                                                vb0)]
                                     [na    (= (field va tag) 5)]
                                     [nb    (= (field vb tag) 5)]
                                     [desc  (and (< i dn) (!= (slice-ref ds i) 0))]
                                     [nord  (if (< i nn) (slice-ref ns i) (trunc u8 0))]
                                     [coll  (if (< i cn) (slice-ref cs i) (trunc u8 0))])
                                (if (or (and na (not nb)) (and (not na) nb))
                                    (cond
                                      [(= nord 1) (if na -1 1)]
                                      [(= nord 2) (if na 1 -1)]
                                      [else
                                       (let ([r : i32 (if na -1 1)])
                                         (if desc (- 0 r) r))])
                                    (let ([c (bv-cell-cmp va vb coll ksa ksa ksa ksb)])
                                      (if (!= c 0)
                                          (if desc (- 0 c) c)
                                          (recur (+! i 1))))))
                              (cond
                                [(< orig-a orig-b) -1]
                                [(> orig-a orig-b)  1]
                                [else 0])))))))))))))))

(define-fn (bv-topk-cmp-entries [a : (Ref BvTopKEntry)] [b : (Ref BvTopKEntry)]
                                [odesc : (Ref (Vec u8))]
                                [onulls : (Ref (Vec u8))]
                                [ocolls : (Ref (Vec u8))]
                                [nob : u64]) -> i32 #:inline always
  (with-view ([ka a -> key-cells] [ksa a -> key-slab]
              [kb b -> key-cells] [ksb b -> key-slab])
    (bv-topk-cmp-keys ka ksa (field a orig-idx) kb ksb (field b orig-idx) odesc onulls ocolls nob)))

(define-fn (bv-topk-cmp-at [heap : (Ref (Vec BvTopKEntry))] [ia : u64] [ib : u64]
                           [odesc : (Ref (Vec u8))]
                           [onulls : (Ref (Vec u8))]
                           [ocolls : (Ref (Vec u8))]
                           [nob : u64]) -> i32
  (vec-with-ref #:types (BvTopKEntry i32) heap ia
    (lambda ([ea : (Ref BvTopKEntry)])
      (vec-with-ref #:types (BvTopKEntry i32) heap ib
        (lambda ([eb : (Ref BvTopKEntry)])
          (bv-topk-cmp-entries ea eb odesc onulls ocolls nob))
        0))
    0))

(define-fn (bv-topk-sift-up! [heap : (Mut (Vec BvTopKEntry))] [start-idx : u64]
                             [odesc : (Ref (Vec u8))]
                             [onulls : (Ref (Vec u8))]
                             [ocolls : (Ref (Vec u8))]
                             [nob : u64]) -> Unit
  (loop ([idx : u64 start-idx])
    (when (> idx 0)
      (let ([parent (shr (- idx 1) 1)])
        (when (> (bv-topk-cmp-at heap idx parent odesc onulls ocolls nob) 0)
          (let ([_ok (vec-swap! heap idx parent)]) (void))
          (recur parent))))))

(define-fn (bv-topk-sift-down! [heap : (Mut (Vec BvTopKEntry))] [len : u64] [start-idx : u64]
                               [odesc : (Ref (Vec u8))]
                               [onulls : (Ref (Vec u8))]
                               [ocolls : (Ref (Vec u8))]
                               [nob : u64]) -> Unit
  (loop ([idx : u64 start-idx])
    (let ([left (+ (* idx 2) 1)])
      (when (< left len)
        (let* ([right (+ left 1)]
               [best  (if (and (< right len)
                               (> (bv-topk-cmp-at heap right left odesc onulls ocolls nob) 0))
                          right
                          left)])
          (when (> (bv-topk-cmp-at heap best idx odesc onulls ocolls nob) 0)
            (let ([_ok (vec-swap! heap idx best)]) (void))
            (recur best)))))))

;; In-place heapsort on an already-valid max-heap `heap[0..len)` -> exact ascending order (0 extra alloc!).
(define-fn (bv-topk-heapsort! [heap : (Mut (Vec BvTopKEntry))] [len : u64]
                              [odesc : (Ref (Vec u8))]
                              [onulls : (Ref (Vec u8))]
                              [ocolls : (Ref (Vec u8))]
                              [nob : u64]) -> Unit
  (when (> len 1)
    (loop ([end : u64 (- len 1)]) #:invariant (< end len)
      (when (> end 0)
        (let ([_ok (vec-swap! heap 0 end)]) (void))
        (bv-topk-sift-down! heap end 0 odesc onulls ocolls nob)
        (recur (- end 1))))))

;; Overwrite an existing `BvTopKEntry` slot in-place from `(row-src, row-slab)` (reusing capacity — ZERO malloc!).
(define-fn (bv-topk-overwrite-entry-slab! [e : (Mut BvTopKEntry)]
                                          [row-src : (Ref BvRowBuf)]
                                          [row-slab : (Ref Bytes)]
                                          [key-src : (Ref BvRowBuf)]
                                          [orig : u64]) -> Unit
  (set-field! e rowid (field row-src rowid))
  (set-field! e has-rowid (field row-src has-rowid))
  (set-field! e orig-idx orig)
  (with-view #:mut ([rc e -> row-cells] [rs e -> row-slab])
    (vec-clear! rc)
    (bytes-clear! rs)
    (with-view ([src-c row-src -> cells])
      (vec-with-slice #:types (BvCell Unit) src-c
        (lambda ([sa : (Ref (Slice BvCell sn))] [sn : u64])
          (for-index ([i sn])
            (let ([c (slice-ref sa i)])
              (if (or (= (field c tag) 3) (= (field c tag) 4))
                  (let ([noff (bytes-append-sub-nul! rs row-slab (field c off) (field c len))])
                    (vec-push! rc (BvCell (field c tag) 0 0 0 (BvNum #:ival 0) noff (field c len))))
                  (vec-push! rc c))))))))
  (with-view #:mut ([kc e -> key-cells] [ks e -> key-slab])
    (vec-clear! kc)
    (bytes-clear! ks)
    (with-view ([src-c key-src -> cells] [src-s key-src -> slab])
      (vec-with-slice #:types (BvCell Unit) src-c
        (lambda ([sa : (Ref (Slice BvCell sn))] [sn : u64])
          (for-index ([i sn])
            (let ([c (slice-ref sa i)])
              (if (or (= (field c tag) 3) (= (field c tag) 4))
                  (let ([noff (bytes-append-sub-nul! ks src-s (field c off) (field c len))])
                    (vec-push! kc (BvCell (field c tag) 0 0 0 (BvNum #:ival 0) noff (field c len))))
                  (vec-push! kc c)))))))))

(define-fn (bv-topk-make-entry-slab [row-src : (Ref BvRowBuf)]
                                    [row-slab : (Ref Bytes)]
                                    [key-src : (Ref BvRowBuf)]
                                    [orig : u64]) -> BvTopKEntry
  (let ([e (BvTopKEntry (vec-with-cap #:types (BvCell) (bv-rowbuf-ncols row-src))
                        (bytes-empty) 0 #f
                        (vec-with-cap #:types (BvCell) (bv-rowbuf-ncols key-src))
                        (bytes-empty) orig)])
    (bv-topk-overwrite-entry-slab! e row-src row-slab key-src orig)
    e))

;; Overwrite an existing `BvTopKEntry` slot in-place (reusing its `Vec` + `Bytes` capacity — ZERO malloc!).
(define-fn (bv-topk-overwrite-entry! [e : (Mut BvTopKEntry)]
                                     [row-src : (Ref BvRowBuf)]
                                     [key-src : (Ref BvRowBuf)]
                                     [orig : u64]) -> Unit
  (bv-rowbuf-with-slab #:types (Unit) row-src
    (lambda ([src-s : (Ref Bytes)])
      (bv-topk-overwrite-entry-slab! e row-src src-s key-src orig))))

(define-fn (bv-topk-make-entry [row-src : (Ref BvRowBuf)]
                               [key-src : (Ref BvRowBuf)]
                               [orig : u64]) -> BvTopKEntry
  (let ([e (BvTopKEntry (vec-with-cap #:types (BvCell) (bv-rowbuf-ncols row-src))
                        (bytes-empty) 0 #f
                        (vec-with-cap #:types (BvCell) (bv-rowbuf-ncols key-src))
                        (bytes-empty) orig)])
    (bv-topk-overwrite-entry! e row-src key-src orig)
    e))

;; Ultra-fast 1-key comparison for TopK when `fast-key-col >= 0` (`va` is candidate with `orig-a > orig-b`, `vb` is heap[0]).
;; Returns `#t` iff candidate `va` is strictly better than `vb` (i.e. `cmp < 0`).
(define-fn (bv-topk-better-1key? [va : BvCell] [sa : (Ref Bytes)]
                                 [vb0 : BvCell] [sb : (Ref Bytes)]
                                 [desc : bool] [nord : u8] [coll : u8]) -> bool #:inline always
  (let ([ta (field va tag)]
        [tb (field vb0 tag)])
    (cond
      [(and (= ta 1) (= tb 1))
       ;; Hot INT-vs-INT inline path (e.g. V10 ORDER BY b DESC LIMIT 100!)
       (let ([av (field va ival)]
             [bv (field vb0 ival)])
         (if desc (> av bv) (< av bv)))]
      [(and (= ta 3) (= tb 3))
       ;; Hot TEXT-vs-TEXT inline path directly on pinned leaf `sa` vs `sb` (e.g. V11 ORDER BY s LIMIT 1000!)
       (let ([c (bv-cmp-bytes-sub sa (field va off) (field va len)
                                  sb (field vb0 off) (field vb0 len) coll)])
         (if desc (> c 0) (< c 0)))]
      [(or (= ta 5) (= tb 5))
       (if (= ta tb)
           #f ; equal NULLs -> orig-a > orig-b -> worse
           (let ([na (= ta 5)])
             (cond
               [(= nord 1) na]
               [(= nord 2) (not na)]
               [else (if desc (not na) na)])))]
      [else
       (let* ([vb (if (or (= tb 3) (= tb 4))
                      (BvCell tb 3 0 0 (BvNum #:ival 0) (field vb0 off) (field vb0 len))
                      vb0)]
              [c  (bv-cell-cmp va vb coll sa sa sa sb)])
         (if desc (> c 0) (< c 0)))])))

;; Evaluate all `order-progs` into `cand-keys` against `(r1, r2)`. Returns 0 on OK, -1 on error.
(define-fn (bv-topk-eval-keys! [order-progs : (Ref (Vec BvExprProg))]
                               [ctx : (Mut BvExecCtx)]
                               [r1 : (Ref BvRowBuf)]
                               [r2 : (Ref BvRowBuf)]
                               [cand-keys : (Mut BvRowBuf)]) -> i32
  (bv-rowbuf-reset! cand-keys)
  (let ([nob (vec-len order-progs)])
    (bv-rowbuf-with-slab #:types (i32) r1
      (lambda ([s1 : (Ref Bytes)])
        (bv-rowbuf-with-slab #:types (i32) r2
          (lambda ([s2 : (Ref Bytes)])
            (with-view ([c1 r1 -> cells]
                        [c2 r2 -> cells])
              (loop ([oi : u64 0]) #:invariant (<= oi nob)
                (if (< oi nob)
                    (let ([rc
                           (vec-with-ref #:types (BvExprProg i32) order-progs oi
                             (lambda ([prog : (Ref BvExprProg)])
                               (with-view #:mut ([est ctx -> eval-st]
                                                 [stk ctx -> eval-stk array-slice])
                                 (with-view ([lslab prog -> lit-slab])
                                   (with-view #:mut ([sc est -> scratch])
                                     (bytes-clear! sc))
                                   (let ([v (bv-eval-expr! prog est stk 32 c1 s1 (field r1 rowid) (field r1 has-rowid)
                                                           c2 s2 (field r2 rowid) (field r2 has-rowid))])
                                     (if (!= (field est err) 0)
                                         (field est err)
                                         (begin
                                           (with-view ([sc est -> scratch])
                                             (let ([mat (with-view #:mut ([ksl cand-keys -> slab])
                                                          (bv-cell-materialize! v ksl s1 lslab sc s2))])
                                               (bv-rowbuf-set! cand-keys oi mat)))
                                           0))))))
                             0)])
                      (if (!= rc 0)
                          (begin (set-field! ctx err-code rc) -1)
                          (recur (+! oi 1))))
                    0)))))))))

;; ============================================================================
;; 7. HashJoin Build Helper
;; ============================================================================

;; Load row `br` from flat `build-cells[br*bnc ..]` / `build-slab` into `tmp : (Mut BvRowBuf)` (copying cells only, slab stays in `build-slab`!).
;; Note: `tmp.cells` holds exact offsets into `build-slab`!
(define-fn (bv-hj-load-build-cells! [build-cells : (Ref (Vec BvCell))]
                                    [br : u64] [bnc : u64]
                                    [tmp : (Mut BvRowBuf)]) -> Unit
  (let ([base (* br bnc)])
    (vec-with-slice #:types (BvCell Unit) build-cells
      (lambda ([ba : (Ref (Slice BvCell bn))] [bn : u64])
        (when (and (<= base bn) (>= (- bn base) bnc))
          (with-view #:mut ([tcs tmp -> cells])
            (vec-with-mut-slice #:types (BvCell Unit) tcs
              (lambda ([ta : (Mut (Slice BvCell tn))] [tn : u64])
                (let ([lim (bv-u64-min bnc tn)])
                  (for-index ([k lim])
                    (slice-set! ta k (slice-ref ba (+ base k)))))))))))))

;; Emit live combined `(left, right)` where one side is in `probe-row` and the other is row `br` in `build-cells`/`build-slab`.
(define-fn (bv-hj-emit-match! [build-is-right : bool]
                              [lnc : u64] [rnc : u64]
                              [keep-left : u64] [keep-right : u64]
                              [probe-row : (Ref BvRowBuf)]
                              [build-cells : (Ref (Vec BvCell))]
                              [build-slab : (Ref Bytes)]
                              [br : u64]
                              [out : (Mut BvRowBuf)]) -> Unit
  (bv-rowbuf-reset! out)
  (let* ([bnc  (if build-is-right rnc lnc)]
         [base (* br bnc)])
    (if build-is-right
        ;; left = probe-row, right = build[br]
        (begin
          (when (!= keep-left 0)
            (bv-rowbuf-with-slab #:types (Unit) probe-row
              (lambda ([psl : (Ref Bytes)])
                (with-view ([pcs probe-row -> cells])
                  (vec-with-slice #:types (BvCell Unit) pcs
                    (lambda ([pa : (Ref (Slice BvCell pn))] [pn : u64])
                      (let ([lim (bv-u64-min lnc pn)])
                        (for-index ([k lim])
                          (when (bv-col-kept? keep-left k)
                            (bv-cell-copy-into-row! out k (slice-ref pa k) psl))))))))))
          (when (!= keep-right 0)
            (vec-with-slice #:types (BvCell Unit) build-cells
              (lambda ([ba : (Ref (Slice BvCell bn))] [bn : u64])
                (when (and (<= base bn) (>= (- bn base) rnc))
                  (for-index ([k rnc])
                    (when (bv-col-kept? keep-right k)
                      (bv-cell-copy-into-row! out (+ lnc k) (slice-ref ba (+ base k)) build-slab))))))))
        ;; left = build[br], right = probe-row
        (begin
          (when (!= keep-left 0)
            (vec-with-slice #:types (BvCell Unit) build-cells
              (lambda ([ba : (Ref (Slice BvCell bn))] [bn : u64])
                (when (and (<= base bn) (>= (- bn base) lnc))
                  (for-index ([k lnc])
                    (when (bv-col-kept? keep-left k)
                      (bv-cell-copy-into-row! out k (slice-ref ba (+ base k)) build-slab)))))))
          (when (!= keep-right 0)
            (bv-rowbuf-with-slab #:types (Unit) probe-row
              (lambda ([psl : (Ref Bytes)])
                (with-view ([pcs probe-row -> cells])
                  (vec-with-slice #:types (BvCell Unit) pcs
                    (lambda ([pa : (Ref (Slice BvCell pn))] [pn : u64])
                      (let ([lim (bv-u64-min rnc pn)])
                        (for-index ([k lim])
                          (when (bv-col-kept? keep-right k)
                            (bv-cell-copy-into-row! out (+ lnc k) (slice-ref pa k) psl))))))))))))))

(define-struct HjProbeHit #:layout c
  [rc  : i32]
  [h   : u64]
  [bkt : i64])

;; Fused pinned-leaf probe scan for inner `NHashJoin` over `NTableScan` (1 direct probe key, `!has-proj`, `!has-defaults`).
;; Skips NULL keys, empty buckets, and single-entry hash mismatches directly inside the B+Tree leaf loop!
;; On bucket hit, populates `n.probe-row`, `n.probe-keys`, `n.probe-hash`, `n.bucket-idx`, `n.has-probe`, `n.has-probe-keys`
;; and returns `BV_RC_ROW`. Otherwise returns `BV_RC_DONE`, `BV_RC_YIELD`, or `BV_RC_ERROR`.
(define-fn (bv-hj-probe-scan-table! [s : (Mut BvTableScanState)]
                                    [n : (Mut BvHashJoinState)]
                                    [tx : (Mut TxState)]
                                    [ctx : (Mut BvExecCtx)]) -> i32 #:inline never
  (cond
    [(field s eof) (BV_RC_DONE)]
    [(bv-ctx-check-interrupt-now! ctx) (BV_RC_ERROR)]
    [(bv-ctx-budget-exhausted? ctx)    (BV_RC_YIELD)]
    [(not (bv-table-scan-ensure-open! s tx ctx)) (BV_RC_ERROR)]
    [(field s eof) (BV_RC_DONE)]
    [else
     (let* ([has-filt (field s has-filter)]
            [cmask    (field s col-mask)]
            [fmask    (field s filter-mask)]
            [need-ext (!= (bitand cmask (bitnot fmask)) 0)]
            [fpc      (zext u64 (field n fast-probe-col))]
            [fpn      (field n fast-probe-norm)]
            [fco      (field n fast-coll)]
            [nb       (field n nbuckets)]
            [one : u64 1]
            [pmask    (if (< fpc 64) (bitor (if has-filt fmask 0) (shl one fpc)) cmask)]
            [need-p2  (!= (bitand cmask (bitnot pmask)) 0)]
            [hit      (HjProbeHit (BV_RC_DONE) 0 -1)])
       (let ([_got
              (with-view #:mut ([cr s -> cur] [tr s -> tmp-row]
                                [pr n -> probe-row] [pk n -> probe-keys])
                (with-view ([tm s -> tm] [preds s -> preds]
                            [hd n -> ht-head] [nx n -> ht-next] [hs n -> ht-hashes])
                  (vec-with-slice #:types (i64 Unit) hd
                    (lambda ([hda : (Ref (Slice i64 hdn))] [hdn : u64])
                      (vec-with-slice #:types (i64 Unit) nx
                        (lambda ([nxa : (Ref (Slice i64 nxn))] [nxn : u64])
                          (vec-with-slice #:types (u64 Unit) hs
                            (lambda ([ha : (Ref (Slice u64 hn))] [hn : u64])
                              (let ([_g2
                                     (handle
                                       (tx-table-cursor-scan! cr)
                                       [(ScanKvSpan k buf off len)
                                        (set-field! ctx fullscan-steps (+ (field ctx fullscan-steps) 1))
                                        (bv-ctx-budget-consume! ctx 1)
                                        (let ([drc (if has-filt
                                                       (bv-decode-private! tm k buf off len pmask tr)
                                                       (bv-decode-private! tm k buf off len pmask pr))])
                                          (if (!= drc 0)
                                              (begin (set-field! ctx err-code 11) (set-field! hit rc (BV_RC_ERROR)) #f)
                                              (let ([keep : i32
                                                     (if has-filt
                                                         (with-view ([tcs tr -> cells])
                                                           (bv-eval-preds-1! preds ctx tcs buf k #t))
                                                         1)])
                                                (cond
                                                  [(< keep 0) (set-field! hit rc (BV_RC_ERROR)) #f]
                                                  [(= keep 0)
                                                   (cond
                                                     [(bv-ctx-check-interrupt-tick! ctx) (set-field! hit rc (BV_RC_ERROR)) #f]
                                                     [(bv-ctx-budget-exhausted? ctx)     (set-field! hit rc (BV_RC_YIELD)) #f]
                                                     [else #t])]
                                                  [else
                                                   (let ([kc (if has-filt (bv-rowbuf-get tr fpc) (bv-rowbuf-get pr fpc))])
                                                     (if (= (field kc tag) 5)
                                                         (cond
                                                           [(bv-ctx-check-interrupt-tick! ctx) (set-field! hit rc (BV_RC_ERROR)) #f]
                                                           [(bv-ctx-budget-exhausted? ctx)     (set-field! hit rc (BV_RC_YIELD)) #f]
                                                           [else #t])
                                                         (let* ([fast-int (and (= (field kc tag) 1) (!= fpn 1))]
                                                                [h (if fast-int
                                                                       (bv-hash-mix64 (bitxor #x9E3779B97F4A7C15
                                                                                              (bv-hash-i64-canonical (field kc ival))))
                                                                       (let ([kh (with-view #:mut ([est ctx -> eval-st])
                                                                                   (with-view #:mut ([sc est -> scratch])
                                                                                     (bytes-clear! sc)
                                                                                     (bv-cell-hash-norm kc fpn fco sc buf buf buf)))])
                                                                         (bv-hash-mix64 (bitxor #x9E3779B97F4A7C15 kh))))]
                                                                [bkt (if (> nb 0) (bv-mask-idx h nb) 0)]
                                                                [hd0 (if (< bkt hdn) (slice-ref hda bkt) -1)]
                                                                [miss (or (< hd0 0)
                                                                          (let ([u0 (zext u64 hd0)])
                                                                            (and (< u0 hn) (< u0 nxn)
                                                                                 (!= (slice-ref ha u0) h)
                                                                                 (< (slice-ref nxa u0) 0))))])
                                                           (if miss
                                                               (cond
                                                                 [(bv-ctx-check-interrupt-tick! ctx) (set-field! hit rc (BV_RC_ERROR)) #f]
                                                                 [(bv-ctx-budget-exhausted? ctx)     (set-field! hit rc (BV_RC_YIELD)) #f]
                                                                 [else #t])
                                                               ;; Bucket hit! Finish decoding probe row + save hit info
                                                               (let ([ok2 (cond
                                                                            [(or (and has-filt need-ext) need-p2)
                                                                             (= (bv-decode-private! tm k buf off len cmask pr) 0)]
                                                                            [has-filt
                                                                             (bv-emit-cells-only! tr pr) #t]
                                                                            [else #t])])
                                                                 (if (not ok2)
                                                                     (begin (set-field! ctx err-code 11) (set-field! hit rc (BV_RC_ERROR)) #f)
                                                                     (begin
                                                                       (if fast-int
                                                                           (bv-rowbuf-set! pk 0 kc)
                                                                           (begin
                                                                             (bv-rowbuf-reset! pk)
                                                                             (bv-cell-copy-into-row! pk 0 kc buf)))
                                                                       (set-field! hit rc (BV_RC_ROW))
                                                                       (set-field! hit h h)
                                                                       (set-field! hit bkt hd0)
                                                                       #f)))))))]))))])])
                                (void))))))))))])
         (void))
       (if (bv-ctx-check-page-err! ctx)
           (BV_RC_ERROR)
           (let ([rc (field hit rc)])
             (cond
               [(= rc (BV_RC_ROW))
                (set-field! n has-probe #t)
                (set-field! n probe-matched #f)
                (set-field! n has-probe-keys #t)
                (set-field! n probe-hash (field hit h))
                (set-field! n bucket-idx (field hit bkt))
                (bv-ctx-buf-add! ctx 1)
                (with-view #:mut ([pr n -> probe-row])
                  (when (bv-rowbuf-has-bytes? pr)
                    (with-view ([cr s -> cur])
                      (bv-rowbuf-pin-from-cursor! pr cr (field s scan-id)))))]
               [(= rc (BV_RC_DONE))
                (set-field! s eof #t)]
               [else (void)])
             rc)))]))

;; Build the chained hash table from `n.build-cells[0 .. nrows*bnc)`. Returns 0 on OK, -1 on error.
(define-fn (bv-hj-build-table! [n : (Mut BvHashJoinState)] [ctx : (Mut BvExecCtx)]) -> i32
  (let* ([nrows (field n build-nrows)]
         [nequi (zext u64 (field n n-equi))]
         [bnc   (zext u64 (if (field n build-is-right) (field n rnc) (field n lnc)))])
    (if (= nrows 0)
        0
        (let* ([nb (loop ([sz : u64 16])
                     (if (and (< sz (* nrows 2)) (< sz #x10000000))
                         (recur (* sz 2))
                         sz))]
               [mask (- nb 1)]
               [tot-keys (* nrows nequi)]
               [head (vec-with-cap #:types (i64) nb)]
               [nxt  (vec-with-cap #:types (i64) nrows)]
               [hsh  (vec-with-cap #:types (u64) nrows)]
               [keys (vec-with-cap #:types (BvCell) tot-keys)])
          (for-index ([_i nb]) (vec-push! head -1))
          (for-index ([_i nrows]) (vec-push! nxt -1) (vec-push! hsh 0))
          (for-index ([_i tot-keys]) (vec-push! keys (bv-cell-null)))
          (set-field! n ht-head head)
          (set-field! n ht-next nxt)
          (set-field! n ht-hashes hsh)
          (set-field! n ht-keys keys)
          (set-field! n nbuckets nb)
          (with-view #:mut ([ksl n -> ht-key-slab]) (bytes-clear! ksl))
          ;; Insert rows from `nrows - 1` down to `0` so bucket chains preserve original build order!
          (let ([rc : i32
                 (loop ([rem : u64 nrows]) #:invariant (<= rem nrows)
                   (if (> rem 0)
                       (let ([r (- rem 1)])
                         (with-view #:mut ([btmp n -> build-tmp])
                           (with-view ([bcs n -> build-cells])
                             (bv-hj-load-build-cells! bcs r bnc btmp)))
                         ;; Evaluate `nequi` build key exprs
                         (let ([row-ok : i32
                                (loop ([k : u64 0] [h : u64 #x9E3779B97F4A7C15] [has-null : bool #f])
                                  #:invariant (<= k nequi)
                                  (if (< k nequi)
                                      (let ([kv-rc
                                             (with-view #:mut ([ksl n -> ht-key-slab]
                                                               [ks  n -> ht-keys])
                                               (with-view ([bprogs n -> equi-build-progs]
                                                           [bsl    n -> build-slab]
                                                           [btmp   n -> build-tmp])
                                                 (vec-with-ref #:types (BvExprProg i32) bprogs k
                                                   (lambda ([prog : (Ref BvExprProg)])
                                                     (let ([ev-rc : i32
                                                            (with-view #:mut ([est ctx -> eval-st]
                                                                              [stk ctx -> eval-stk array-slice])
                                                              (with-view ([ec    ctx -> empty-cells]
                                                                          [es    ctx -> empty-slab]
                                                                          [btcs  btmp -> cells]
                                                                          [lslab prog -> lit-slab])
                                                                (with-view #:mut ([sc est -> scratch])
                                                                  (bytes-clear! sc))
                                                                (let ([v (bv-eval-expr! prog est stk 32 btcs bsl 0 #f ec es 0 #f)])
                                                                  (if (!= (field est err) 0)
                                                                      (- 0 (field est err))
                                                                      (begin
                                                                        ;; Store materialized key into ht-keys[r*nequi + k]
                                                                        (let ([mat (with-view ([sc est -> scratch])
                                                                                     (bv-cell-materialize! v ksl bsl lslab sc es))])
                                                                          (let ([_ok (vec-set! ks (+ (* r nequi) k) mat)]) (void)))
                                                                        (if (= (field v tag) 5) 2 1))))))])
                                                       (if (< ev-rc 0)
                                                           (begin (set-field! ctx err-code (- 0 ev-rc)) -1)
                                                           ev-rc)))
                                                   1)))])
                                        (cond
                                          [(< kv-rc 0) -1]
                                          [(= kv-rc 2) (recur (+! k 1) h #t)]
                                          [else
                                           (let* ([na (with-view ([nb-v n -> equi-norm-build])
                                                        (vec-with-slice #:types (u8 u8) nb-v
                                                          (lambda ([s : (Ref (Slice u8 m))] [m : u64])
                                                            (if (< k m) (slice-ref s k) (trunc u8 0)))))]
                                                  [co (with-view ([cl-v n -> equi-coll])
                                                        (vec-with-slice #:types (u8 u8) cl-v
                                                          (lambda ([s : (Ref (Slice u8 m))] [m : u64])
                                                            (if (< k m) (slice-ref s k) (trunc u8 0)))))]
                                                  [kc (with-view ([ks n -> ht-keys])
                                                        (vec-with-slice #:types (BvCell BvCell) ks
                                                          (lambda ([s : (Ref (Slice BvCell m))] [m : u64])
                                                            (let ([idx (+ (* r nequi) k)])
                                                              (if (< idx m) (slice-ref s idx) (bv-cell-null))))))]
                                                  [kh (with-view #:mut ([est ctx -> eval-st])
                                                        (with-view #:mut ([sc est -> scratch])
                                                          (with-view ([ksl n -> ht-key-slab])
                                                            (bytes-clear! sc)
                                                            (bv-cell-hash-norm kc na co sc ksl ksl ksl))))])
                                             (recur (+! k 1) (bv-hash-mix64 (bitxor h kh)) has-null))]))
                                      (begin
                                        (when (and (not has-null) (> nb 0))
                                          (let ([b (bv-mask-idx h nb)])
                                            (with-view #:mut ([hs n -> ht-hashes]
                                                              [nx n -> ht-next]
                                                              [hd n -> ht-head])
                                              (vec-with-mut-slice #:types (u64 Unit) hs
                                                (lambda ([ha : (Mut (Slice u64 hn))] [hn : u64])
                                                  (when (< r hn) (slice-set! ha r h))))
                                              (vec-with-mut-slice #:types (i64 Unit) hd
                                                (lambda ([hda : (Mut (Slice i64 hdn))] [hdn : u64])
                                                  (vec-with-mut-slice #:types (i64 Unit) nx
                                                    (lambda ([nxa : (Mut (Slice i64 nxn))] [nxn : u64])
                                                      (when (and (< b hdn) (< r nxn))
                                                        (slice-set! nxa r (slice-ref hda b))
                                                        (slice-set! hda b (sext i64 r))))))))))
                                        0)))])
                           (if (< row-ok 0) -1 (recur r))))
                       0))])
            (when (= rc 0)
              (set-field! n ht-valid #t))
            rc)))))

;; ============================================================================
;; 7b. Fused Pinned-Leaf TableScan Helpers for `NDistinct` & `NTopK`
;; ============================================================================

(define-struct DistinctScanRes #:layout c
  [rc   : i32]
  [hash : u64])

(define-struct TopKScanAcc #:layout c
  [rc   : i32]
  [orig : u64])

(define-fn (bv-table-scan-ensure-open! [s : (Mut BvTableScanState)]
                                       [tx : (Mut TxState)]
                                       [ctx : (Mut BvExecCtx)]) -> bool
  (if (field s cur-opened)
      #t
      (if (with-view ([tm s -> tm]) (field tm without-rowid))
          (let ([cid (with-view ([tm s -> tm]) (bv-clustered-idx-id tx tm))])
            (if (< cid 0)
                (begin (set-field! ctx err-code 1) #f)
                (handle
                  (let ([c (tx-index-cursor-open-all tx (zext u32 cid)
                                                     (field s skip-offset) (field s scan-desc))])
                    (set-field! s kcur c)
                    (set-field! s cur-opened #t)
                    (if (bv-ctx-check-page-err! ctx)
                        #f
                        (begin
                          (unless (with-view ([kcr s -> kcur]) (tx-index-cursor-valid? kcr))
                            (set-field! s eof #t))
                          #t)))
                  [(TableNotFound)
                   (set-field! ctx err-code 1)
                   #f])))
          (let ([tid (with-view ([tm s -> tm]) (field tm table-id))])
            (handle
              (let ([c (tx-table-cursor-open tx tid
                                             (field s pk-lo) (field s pk-hi)
                                             (field s skip-offset) (field s scan-desc))])
                (set-field! s cur c)
                (set-field! s cur-opened #t)
                (if (bv-ctx-check-page-err! ctx)
                    #f
                    (begin
                      (unless (with-view ([cr s -> cur]) (tx-table-cursor-valid? cr))
                        (set-field! s eof #t))
                      #t)))
              [(TableNotFound)
               (set-field! ctx err-code 1)
               #f])))))

;; Fused pinned-leaf `NDistinct` over `NTableScan` (`!has-defaults && !has-expr-proj`):
;; Stays inside `BLeaf` loop across ALL duplicate rows (zero cursor re-entry, zero copies!).
;; Returns `DistinctScanRes(BV_RC_ROW, hash)` with projected row in `out` when a NEW row is found.
(define-fn (bv-distinct-scan-table! [s : (Mut BvTableScanState)]
                                    [nc : u64] [nb : u64]
                                    [hd : (Ref (Vec i64))] [nx : (Ref (Vec i64))]
                                    [hs : (Ref (Vec u64))] [sc : (Ref (Vec BvCell))]
                                    [ss : (Ref Bytes)] [cl : (Ref (Vec u8))]
                                    [seen : (Mut (Array u64 32))]
                                    [tx : (Mut TxState)] [ctx : (Mut BvExecCtx)]
                                    [out : (Mut BvRowBuf)]) -> DistinctScanRes
  (cond
    [(field s eof) (DistinctScanRes (BV_RC_DONE) 0)]
    [(bv-ctx-check-interrupt-now! ctx) (DistinctScanRes (BV_RC_ERROR) 0)]
    [(bv-ctx-budget-exhausted? ctx)    (DistinctScanRes (BV_RC_YIELD) 0)]
    [(not (bv-table-scan-ensure-open! s tx ctx)) (DistinctScanRes (BV_RC_ERROR) 0)]
    [(field s eof) (DistinctScanRes (BV_RC_DONE) 0)]
    [else
     (let* ([has-filt (field s has-filter)]
            [has-proj (field s has-proj)]
            [has-eprj (field s has-expr-proj)]
            [cmask    (field s col-mask)]
            [fmask    (field s filter-mask)]
            [need-ext (!= (bitand cmask (bitnot fmask)) 0)]
            [dc0 : i32 (if (= nc 1)
                           (if has-proj
                               (with-view ([pcols s -> proj-cols])
                                 (vec-with-slice #:types (i32 i32) pcols
                                   (lambda ([ps : (Ref (Slice i32 pn))] [pn : u64])
                                     (if (> pn 0) (slice-ref ps 0) -1))))
                               0)
                           -1)]
            [coll0 : u8 (vec-with-slice #:types (u8 u8) cl
                          (lambda ([ca : (Ref (Slice u8 cn))] [cn : u64])
                            (if (> cn 0) (slice-ref ca 0) (trunc u8 0))))]
            [dres     (DistinctScanRes (BV_RC_DONE) 0)])
       (let ([_got
              (with-view #:mut ([cr s -> cur] [tr s -> tmp-row])
                (with-view ([tm s -> tm] [preds s -> preds] [pcols s -> proj-cols] [pprogs s -> proj-progs])
                  (vec-with-slice #:types (i64 Unit) hd
                    (lambda ([hda : (Ref (Slice i64 hdn))] [hdn : u64])
                      (vec-with-slice #:types (i64 Unit) nx
                        (lambda ([nxa : (Ref (Slice i64 nxn))] [nxn : u64])
                          (vec-with-slice #:types (u64 Unit) hs
                            (lambda ([ha : (Ref (Slice u64 hn))] [hn : u64])
                              (vec-with-slice #:types (BvCell Unit) sc
                                (lambda ([sca : (Ref (Slice BvCell scn))] [scn : u64])
                  (let ([_g2
                         (handle
                           (tx-table-cursor-scan! cr)
                           [(ScanKvSpan k buf off len)
                            (set-field! ctx fullscan-steps (+ (field ctx fullscan-steps) 1))
                            (bv-ctx-budget-consume! ctx 1)
                            (let ([dmask (if has-filt fmask cmask)])
                              (if (or has-filt has-proj)
                                  ;; Decode into `tr` (zero-copy against pinned `buf`)
                                  (let ([drc (bv-decode-table-row! tm k buf off len dmask #f tr)])
                                    (if (!= drc 0)
                                        (begin (set-field! ctx err-code 11) (set-field! dres rc (BV_RC_ERROR)) #f)
                                        (let ([keep : i32 (if has-filt
                                                              (with-view ([tcs tr -> cells])
                                                                (bv-eval-preds-1! preds ctx tcs buf k #t))
                                                              1)])
                                          (cond
                                            [(< keep 0) (set-field! dres rc (BV_RC_ERROR)) #f]
                                            [(= keep 0)
                                             (cond
                                               [(bv-ctx-check-interrupt-tick! ctx) (set-field! dres rc (BV_RC_ERROR)) #f]
                                               [(bv-ctx-budget-exhausted? ctx)     (set-field! dres rc (BV_RC_YIELD)) #f]
                                               [else #t])]
                                            [else
                                             (let ([ok2 (if (and has-filt need-ext)
                                                            (= (bv-decode-table-row! tm k buf off len cmask #f tr) 0)
                                                            #t)])
                                               (if (not ok2)
                                                   (begin (set-field! ctx err-code 11) (set-field! dres rc (BV_RC_ERROR)) #f)
                                                   (let* ([c0    (cond
                                                                   [(and (= nc 1) (>= dc0 0)) (bv-rowbuf-get tr (zext u64 dc0))]
                                                                   [(and (= nc 1) (= dc0 -2)) (bv-cell-int k)]
                                                                   [(and (= nc 1) has-eprj)
                                                                    (vec-with-ref #:types (BvExprProg BvCell) pprogs 0
                                                                      (lambda ([prog : (Ref BvExprProg)])
                                                                        (with-view #:mut ([est ctx -> eval-st]
                                                                                          [stk ctx -> eval-stk array-slice])
                                                                          (with-view ([ec ctx -> empty-cells] [es ctx -> empty-slab] [tcs tr -> cells])
                                                                            (let ([v (bv-eval-expr! prog est stk 32 tcs buf k #t ec es 0 #f)])
                                                                              (when (!= (field est err) 0)
                                                                                (set-field! ctx err-code (field est err)))
                                                                              v))))
                                                                      (bv-cell-null))]
                                                                   [else (bv-cell-null)])]
                                                          [eval-err (!= (field ctx err-code) 0)]
                                                          [int1? (and (not eval-err) (= nc 1) (= (field c0 tag) 1))])
                                                     (cond
                                                       [eval-err
                                                        (set-field! dres rc (BV_RC_ERROR))
                                                        #f]
                                                       [int1?
                                                        ;; Duplicate small integer keys need no hash or bucket traversal.
                                                        (let* ([iv1 (field c0 ival)]
                                                               [key (sext u64 (+ iv1 1024))]
                                                               [word (shr key 6)]
                                                               [bit : u64 (shl 1 (bitand key 63))]
                                                               [hit (and (< word 32) (!= (bitand (array-ref seen word) bit) 0))]
                                                               [h   (if hit 0 (bv-hash-mix64 (bitxor #x243F6A8885A308D3 (bv-hash-i64-canonical iv1))))]
                                                               [dup (if (or hit (= nb 0))
                                                                        hit
                                                                        (let ([bkt (bv-mask-idx h nb)])
                                                                          (if (>= bkt hdn)
                                                                              #f
                                                                              (loop ([j : i64 (slice-ref hda bkt)])
                                                                                (if (< j 0)
                                                                                    #f
                                                                                    (let ([ju (zext u64 j)])
                                                                                      (if (and (< ju hn) (= (slice-ref ha ju) h) (< ju scn))
                                                                                          (let ([scv (slice-ref sca ju)])
                                                                                            (if (= (field scv tag) 1)
                                                                                                (if (= (field scv ival) iv1)
                                                                                                    #t
                                                                                                    (if (< ju nxn) (recur (slice-ref nxa ju)) #f))
                                                                                                (let ([cb (BvCell (field scv tag) 3 0 0 (field scv num) (field scv off) (field scv len))])
                                                                                                  (if (= (bv-cell-cmp c0 cb coll0 buf buf buf ss) 0)
                                                                                                      #t
                                                                                                      (if (< ju nxn) (recur (slice-ref nxa ju)) #f)))))
                                                                                          (if (< ju nxn)
                                                                                              (recur (slice-ref nxa ju))
                                                                                              #f))))))))])
                                                          (if dup
                                                              (cond
                                                                [(bv-ctx-check-interrupt-tick! ctx) (set-field! dres rc (BV_RC_ERROR)) #f]
                                                                [(bv-ctx-budget-exhausted? ctx)     (set-field! dres rc (BV_RC_YIELD)) #f]
                                                                [else #t])
                                                              (begin
                                                                (when (< word 32)
                                                                  (array-set! seen word (bitor (array-ref seen word) bit)))
                                                                (set-field! out uses-pinned #f)
                                                                (set-field! out rowid 0)
                                                                (set-field! out has-rowid #f)
                                                                (bv-rowbuf-set! out 0 c0)
                                                                (set-field! dres rc (BV_RC_ROW))
                                                                (set-field! dres hash h)
                                                                #f)))]
                                                       [has-eprj
                                                        ;; General expression projection inside pinned leaf!
                                                        (let ([prc (bv-eval-project-slab! pcols pprogs #f ctx tr buf out)])
                                                          (if (!= prc 0)
                                                              (begin (set-field! dres rc (BV_RC_ERROR)) #f)
                                                              (let* ([h   (with-view ([osl out -> slab]) (bv-row-hash-colls-slab out osl cl))]
                                                                     [dup (if (= nb 0)
                                                                              #f
                                                                              (let ([bkt (bv-mask-idx h nb)])
                                                                                (if (>= bkt hdn)
                                                                                    #f
                                                                                    (with-view ([osl out -> slab])
                                                                                      (loop ([j : i64 (slice-ref hda bkt)])
                                                                                        (if (< j 0)
                                                                                            #f
                                                                                            (let ([ju (zext u64 j)])
                                                                                              (if (and (< ju hn) (= (slice-ref ha ju) h)
                                                                                                       (bv-rows-equal-colls-slab? out osl sc ss (* ju nc) cl))
                                                                                                  #t
                                                                                                  (if (< ju nxn)
                                                                                                      (recur (slice-ref nxa ju))
                                                                                                      #f)))))))))])
                                                                (if dup
                                                                    (cond
                                                                      [(bv-ctx-check-interrupt-tick! ctx) (set-field! dres rc (BV_RC_ERROR)) #f]
                                                                      [(bv-ctx-budget-exhausted? ctx)     (set-field! dres rc (BV_RC_YIELD)) #f]
                                                                      [else #t])
                                                                    (begin
                                                                      (set-field! out rowid 0)
                                                                      (set-field! out has-rowid #f)
                                                                      (set-field! dres rc (BV_RC_ROW))
                                                                      (set-field! dres hash h)
                                                                      #f)))))]
                                                       [else
                                                        ;; General direct multi-col / TEXT / BLOB / REAL / NULL path (0-copy on `buf`!)
                                                        (if has-proj
                                                            (bv-emit-direct-proj-cells-only! pcols tr out)
                                                            (bv-emit-cells-only! tr out))
                                                        (let* ([h   (bv-row-hash-colls-slab out buf cl)]
                                                               [dup (if (= nb 0)
                                                                        #f
                                                                        (let ([bkt (bv-mask-idx h nb)])
                                                                          (if (>= bkt hdn)
                                                                              #f
                                                                              (loop ([j : i64 (slice-ref hda bkt)])
                                                                                (if (< j 0)
                                                                                    #f
                                                                                    (let ([ju (zext u64 j)])
                                                                                      (if (and (< ju hn) (= (slice-ref ha ju) h)
                                                                                               (bv-rows-equal-colls-slab? out buf sc ss (* ju nc) cl))
                                                                                          #t
                                                                                          (if (< ju nxn)
                                                                                              (recur (slice-ref nxa ju))
                                                                                              #f))))))))])
                                                          (if dup
                                                              (cond
                                                                [(bv-ctx-check-interrupt-tick! ctx) (set-field! dres rc (BV_RC_ERROR)) #f]
                                                                [(bv-ctx-budget-exhausted? ctx)     (set-field! dres rc (BV_RC_YIELD)) #f]
                                                                [else #t])
                                                              (begin
                                                                (set-field! out rowid 0)
                                                                (set-field! out has-rowid #f)
                                                                (set-field! dres rc (BV_RC_ROW))
                                                                (set-field! dres hash h)
                                                                #f)))]))))]))))
                                  ;; Unfiltered, unprojected (`SELECT DISTINCT * FROM t`): decode straight into `out`!
                                  (let ([drc (bv-decode-table-row! tm k buf off len cmask #f out)])
                                    (if (!= drc 0)
                                        (begin (set-field! ctx err-code 11) (set-field! dres rc (BV_RC_ERROR)) #f)
                                        (let* ([h   (bv-row-hash-colls-slab out buf cl)]
                                               [dup (if (= nb 0)
                                                        #f
                                                        (let ([bkt (bv-mask-idx h nb)])
                                                          (if (>= bkt hdn)
                                                              #f
                                                              (loop ([j : i64 (slice-ref hda bkt)])
                                                                (if (< j 0)
                                                                    #f
                                                                    (let ([ju (zext u64 j)])
                                                                      (if (and (< ju hn) (= (slice-ref ha ju) h)
                                                                               (bv-rows-equal-colls-slab? out buf sc ss (* ju nc) cl))
                                                                          #t
                                                                          (if (< ju nxn)
                                                                              (recur (slice-ref nxa ju))
                                                                              #f))))))))])
                                          (if dup
                                              (cond
                                                [(bv-ctx-check-interrupt-tick! ctx) (set-field! dres rc (BV_RC_ERROR)) #f]
                                                [(bv-ctx-budget-exhausted? ctx)     (set-field! dres rc (BV_RC_YIELD)) #f]
                                                [else #t])
                                              (begin
                                                (set-field! out rowid 0)
                                                (set-field! out has-rowid #f)
                                                (set-field! dres rc (BV_RC_ROW))
                                                (set-field! dres hash h)
                                                #f)))))))])])
                    (void))))))))))))])
         (void))
       (if (bv-ctx-check-page-err! ctx)
           (DistinctScanRes (BV_RC_ERROR) 0)
           (let ([rc (field dres rc)])
             (cond
               [(= rc (BV_RC_ROW))
                (when (and (not has-eprj) (bv-rowbuf-has-bytes? out))
                  (with-view ([cr s -> cur])
                    (bv-rowbuf-pin-from-cursor! out cr (field s scan-id))))]
               [(= rc (BV_RC_DONE))
                (set-field! s eof #t)]
               [else (void)])
             dres)))]))

;; Fused pinned-leaf `NTopK` build loop over `NTableScan` (`!has-proj && !has-defaults && fast-key-col >= 0`):
;; Decodes ONLY `(filter_mask | (1 << fast_key_col))` zero-copy against pinned `BLeaf.payload` and compares
;; directly against `heap[0]` inside the leaf loop — skipping 99%+ of rows with ZERO cursor re-entry,
;; ZERO extra column decode, ZERO projection, and ZERO byte copies!
(define-fn (bv-topk-scan-table! [s : (Mut BvTableScanState)]
                                [hp : (Mut (Vec BvTopKEntry))]
                                [cr : (Mut BvRowBuf)] [prow : (Mut BvRowBuf)] [ck : (Mut BvRowBuf)]
                                [dc : (Ref (Vec i32))] [pr : (Ref (Vec BvExprProg))]
                                [od : (Ref (Vec u8))] [on : (Ref (Vec u8))] [oc : (Ref (Vec u8))]
                                [cap : u64] [nob : u64] [fk-u : u64]
                                [hpj : bool] [pres-rid : bool]
                                [fdesc : bool] [fnord : u8] [fcoll : u8]
                                [acc : (Mut TopKScanAcc)]
                                [tx : (Mut TxState)] [ctx : (Mut BvExecCtx)]) -> i32
  (cond
    [(field s eof) (BV_RC_DONE)]
    [(bv-ctx-check-interrupt-now! ctx) (BV_RC_ERROR)]
    [(bv-ctx-budget-exhausted? ctx)    (BV_RC_YIELD)]
    [(not (bv-table-scan-ensure-open! s tx ctx)) (BV_RC_ERROR)]
    [(field s eof) (BV_RC_DONE)]
    [else
     (let* ([has-filt   (field s has-filter)]
            [cmask      (field s col-mask)]
            [fmask      (field s filter-mask)]
            [key-mask   (if (< fk-u 64) (shl 1 fk-u) #xFFFFFFFFFFFFFFFF)]
            [check-mask (if has-filt (bitor fmask key-mask) key-mask)]
            [single     (with-view ([tm s -> tm]) (bv-single-scan-column tm check-mask))]
            [full-mask  (bitor cmask check-mask)]
            [need-ext   (!= (bitand full-mask (bitnot check-mask)) 0)])
       (set-field! acc rc (BV_RC_DONE))
       (let ([_got
              (with-view #:mut ([cur s -> cur])
                (with-view ([tm s -> tm] [preds s -> preds])
                  (handle
                    (tx-table-cursor-scan! cur)
                    [(ScanKvSpan k buf off len)
                     (set-field! ctx fullscan-steps (+ (field ctx fullscan-steps) 1))
                     (bv-ctx-budget-consume! ctx 1)
                     (let ([drc (if (< single 64)
                                    (bv-decode-scan-column! tm k buf off len single cr)
                                    (bv-decode-table-row! tm k buf off len check-mask #f cr))])
                       (if (!= drc 0)
                           (begin (set-field! ctx err-code 11) (set-field! acc rc (BV_RC_ERROR)) #f)
                           (let ([keep : i32 (if has-filt
                                                 (with-view ([ccs cr -> cells])
                                                   (bv-eval-preds-1! preds ctx ccs buf k #t))
                                                 1)])
                             (cond
                               [(< keep 0) (set-field! acc rc (BV_RC_ERROR)) #f]
                               [(= keep 0)
                                (cond
                                  [(bv-ctx-check-interrupt-tick! ctx) (set-field! acc rc (BV_RC_ERROR)) #f]
                                  [(bv-ctx-budget-exhausted? ctx)     (set-field! acc rc (BV_RC_YIELD)) #f]
                                  [else #t])]
                               [else
                                (let* ([orig (field acc orig)]
                                       [hlen (vec-len hp)]
                                       [va   (bv-rowbuf-get cr fk-u)])
                                  (set-field! acc orig (+ orig 1))
                                  (if (< hlen cap)
                                      ;; Heap not full yet -> decode remaining cols (if any), project, push & sift-up
                                      (let ([ok2 (if need-ext
                                                     (= (bv-decode-table-row! tm k buf off len full-mask #f cr) 0)
                                                     #t)])
                                        (if (not ok2)
                                            (begin (set-field! ctx err-code 11) (set-field! acc rc (BV_RC_ERROR)) #f)
                                            (let ([prc (if hpj
                                                           (bv-eval-project-slab! dc pr pres-rid ctx cr buf prow)
                                                           0)])
                                              (if (!= prc 0)
                                                  (begin (set-field! acc rc (BV_RC_ERROR)) #f)
                                                  (begin
                                                    (bv-rowbuf-reset! ck)
                                                    (bv-cell-copy-into-row! ck 0 va buf)
                                                    (let ([ent (if hpj
                                                                   (with-view ([psl prow -> slab])
                                                                     (bv-topk-make-entry-slab prow psl ck orig))
                                                                   (bv-topk-make-entry-slab cr buf ck orig))])
                                                      (vec-push! hp ent)
                                                      (bv-topk-sift-up! hp hlen od on oc nob))
                                                    (bv-ctx-buf-add! ctx 1)
                                                    (cond
                                                      [(bv-ctx-check-interrupt-tick! ctx) (set-field! acc rc (BV_RC_ERROR)) #f]
                                                      [(bv-ctx-budget-exhausted? ctx)     (set-field! acc rc (BV_RC_YIELD)) #f]
                                                      [else #t]))))))
                                      ;; Heap FULL -> inline 1-key compare directly on pinned `buf`!
                                      (let ([better
                                             (vec-with-ref #:types (BvTopKEntry bool) hp 0
                                               (lambda ([top : (Ref BvTopKEntry)])
                                                 (with-view ([tkc top -> key-cells] [tks top -> key-slab])
                                                   (let ([vb (vec-with-slice #:types (BvCell BvCell) tkc
                                                               (lambda ([sa : (Ref (Slice BvCell m))] [m : u64])
                                                                 (if (> m 0) (slice-ref sa 0) (bv-cell-null))))])
                                                     (bv-topk-better-1key? va buf vb tks fdesc fnord fcoll))))
                                               #f)])
                                        (if (not better)
                                            (cond
                                              [(bv-ctx-check-interrupt-tick! ctx) (set-field! acc rc (BV_RC_ERROR)) #f]
                                              [(bv-ctx-budget-exhausted? ctx)     (set-field! acc rc (BV_RC_YIELD)) #f]
                                              [else #t])
                                            ;; Accepted! Decode full row (if needed), project, overwrite heap[0] & sift-down
                                            (let ([ok2 (if need-ext
                                                           (= (bv-decode-table-row! tm k buf off len full-mask #f cr) 0)
                                                           #t)])
                                              (if (not ok2)
                                                  (begin (set-field! ctx err-code 11) (set-field! acc rc (BV_RC_ERROR)) #f)
                                                  (let ([prc (if hpj
                                                                 (bv-eval-project-slab! dc pr pres-rid ctx cr buf prow)
                                                                 0)])
                                                    (if (!= prc 0)
                                                        (begin (set-field! acc rc (BV_RC_ERROR)) #f)
                                                        (begin
                                                          (bv-rowbuf-reset! ck)
                                                          (bv-cell-copy-into-row! ck 0 va buf)
                                                          (let ([_ok (vec-with-mut #:types (BvTopKEntry i32) hp 0
                                                                       (lambda ([top : (Mut BvTopKEntry)])
                                                                         (if hpj
                                                                             (with-view ([psl prow -> slab])
                                                                               (bv-topk-overwrite-entry-slab! top prow psl ck orig))
                                                                             (bv-topk-overwrite-entry-slab! top cr buf ck orig))
                                                                         0)
                                                                       0)])
                                                            (bv-topk-sift-down! hp hlen 0 od on oc nob))
                                                          (cond
                                                            [(bv-ctx-check-interrupt-tick! ctx) (set-field! acc rc (BV_RC_ERROR)) #f]
                                                            [(bv-ctx-budget-exhausted? ctx)     (set-field! acc rc (BV_RC_YIELD)) #f]
                                                            [else #t]))))))))))]))))])))])
         (void))
       (if (bv-ctx-check-page-err! ctx)
           (BV_RC_ERROR)
           (let ([rc (field acc rc)])
             (when (= rc (BV_RC_DONE))
               (set-field! s eof #t))
             rc)))]))

;; ============================================================================
;; 7c. Streaming Hash/Ungrouped Aggregate Operator (`NAgg`, `NODE_AGG = 19`)
;; ============================================================================

(define-fn (bv-agg-slot-new) -> BvAggSlot #:inline always
  (BvAggSlot 0 (sum-new) #f (bv-cell-null)))

;; Steps one accumulator. Returns 1 if a MIN or MAX took the value, 2 if
;; it kept its old one, and 0 for the other aggregates. A NULL counts as
;; taken until there is a value, so that the last such row stands in.
(define-fn (bv-agg-slot-step! [slot : (Mut BvAggSlot)] [kind : u8] [coll : u8]
                              [v : BvCell] [agg-slab : (Mut Bytes)]
                              [s0 : (Ref Bytes)] [s1 : (Ref Bytes)]
                              [s2 : (Ref Bytes)] [s3 : (Ref Bytes)]) -> i32
  (cond
    [(= kind 0) ; COUNT(*)
     (set-field! slot cnt (+ (field slot cnt) 1)) 0]
    [(= (field v tag) 5) ; NULL ignored by all other aggs
     (cond [(< kind 5) 0] [(field slot has-best) 2] [else 1])]
    [(= kind 1) ; COUNT(expr)
     (set-field! slot cnt (+ (field slot cnt) 1)) 0]
    [(or (= kind 2) (or (= kind 3) (= kind 4))) ; SUM / TOTAL / AVG
     (set-field! slot cnt (+ (field slot cnt) 1))
     (with-view #:mut ([sum slot -> sum])
       (bv-sum-cell! sum v s0 s1 s2 s3))
     0]
    [(or (= kind 5) (= kind 6)) ; MIN / MAX
     (let ([take? (if (not (field slot has-best))
                      #t
                      (let ([c (bv-agg-cmp-vs-best v (field slot best) coll s0 s1 s2 s3 agg-slab)])
                        (if (= kind 5) (< c 0) (> c 0))))])
       (when take?
         (let ([mat (bv-cell-materialize! v agg-slab s0 s1 s2 s3)])
           (set-field! slot best mat)
           (set-field! slot has-best #t)))
       (if take? 1 2))]
    [else 0]))

;; Copies the TEXT and BLOB bytes of `cells` from `from` to the end of `to`.
(define-fn (bv-cells-move-slab! [cells : (Mut (Vec BvCell))] [from : (Ref Bytes)] [to : (Mut Bytes)]) -> Unit
  (vec-with-mut-slice #:types (BvCell Unit) cells
    (lambda ([cs : (Mut (Slice BvCell n))] [n : u64])
      (for-index ([i n])
        (let ([c (slice-ref cs i)])
          (when (or (= (field c tag) 3) (= (field c tag) 4))
            (let ([noff (bytes-append-sub-nul! to from (field c off) (field c len))])
              (slice-set! cs i (BvCell (field c tag) 0 0 0 (BvNum #:ival 0) noff (field c len))))))))))

;; Copies `c`, whose bytes are in `from`, over cell `idx`, adding them to `to`.
(define-fn (bv-cell-replace! [cells : (Mut (Vec BvCell))] [idx : u64] [c : BvCell]
                             [from : (Ref Bytes)] [to : (Mut Bytes)]) -> Unit
  (ignore
    (vec-set! cells idx
      (if (or (= (field c tag) 3) (= (field c tag) 4))
          (let ([noff (bytes-append-sub-nul! to from (field c off) (field c len))])
            (BvCell (field c tag) 0 0 0 (BvNum #:ival 0) noff (field c len)))
          c))))

;; Makes row `cr` the one that supplies the bare columns of group `gid`,
;; and its key in `key-tmp` the group's key: under NOCASE or RTRIM the two
;; can be spelled differently, and 1 and 1.0 share a group.
;; The old row's bytes stay behind in `grp-slab`, so drop them once they
;; could be half of it: rows in ascending order replace the MAX every time.
(define-fn (bv-agg-replace-rep! [n : (Mut BvAggState)] [gid : u64]
                                [cr : (Ref BvRowBuf)] [csl : (Ref Bytes)]) -> Unit
  (let ([cnc (zext u64 (field n child-ncols))] [ng (zext u64 (field n n-group-by))])
    (when (field n needs-rep)
      (with-view #:mut ([rc n -> grp-rep-cells] [gs n -> grp-slab])
        (for-index ([k cnc])
          (bv-cell-replace! rc (+ (* gid cnc) k) (bv-rowbuf-get cr k) csl gs))))
    (with-view #:mut ([kc n -> grp-key-cells] [gs n -> grp-slab])
      (with-view ([kt n -> key-tmp] [colls n -> group-colls])
        (with-view ([ksl kt -> slab])
          (for-index ([k ng])
            (let ([c (bv-rowbuf-get kt k)])
              ;; Equal text under BINARY is the same text.
              (unless (and (= (field c tag) 3)
                           (vec-with-slice #:types (u8 bool) colls
                             (lambda ([cs : (Ref (Slice u8 cn))] [cn : u64])
                               (or (>= k cn) (= (slice-ref cs k) 0)))))
                (bv-cell-replace! kc (+ (* gid ng) k) c ksl gs)))))))
    (when (> (with-view ([gs n -> grp-slab]) (bytes-len gs)) (field n slab-limit))
      (let ([old (replace-field! n grp-slab (bytes-empty))])
        (with-view #:mut ([gs n -> grp-slab] [kc n -> grp-key-cells] [rc n -> grp-rep-cells])
          (bv-cells-move-slab! kc old gs)
          (bv-cells-move-slab! rc old gs)))
      (set-field! n slab-limit
        (+ 65536 (* 2 (with-view ([gs n -> grp-slab]) (bytes-len gs))))))))

(define-fn (bv-agg-rehash! [n : (Mut BvAggState)] [new-nb : u64]) -> Unit
  #:requires (> new-nb 0)
  (let ([ng (field n n-groups)])
    (with-view #:mut ([hd n -> head] [nx n -> next])
      (with-view ([hs n -> hashes])
        (vec-clear! hd)
        (for-index ([_i new-nb]) (vec-push! hd -1))
        (vec-with-slice #:types (u64 Unit) hs
          (lambda ([ha : (Ref (Slice u64 hn))] [hn : u64])
            (vec-with-mut-slice #:types (i64 Unit) hd
              (lambda ([hda : (Mut (Slice i64 hdn))] [hdn : u64])
                (vec-with-mut-slice #:types (i64 Unit) nx
                  (lambda ([nxa : (Mut (Slice i64 nxn))] [nxn : u64])
                    (let* ([lim0 (bv-u64-min ng hn)]
                           [lim  (bv-u64-min lim0 nxn)])
                      (for-index ([g lim])
                        (let ([b (bv-mask-idx (slice-ref ha g) new-nb)])
                          (when (< b hdn)
                            (slice-set! nxa g (slice-ref hda b))
                            (slice-set! hda b (sext i64 g))))))))))))))
    (set-field! n nbuckets new-nb)))

;; Ingest row `cr` (whose TEXT/BLOB slab is `csl`) into `BvAggState`.
;; Returns 0 on OK, -1 on error (`ctx.err-code` set).
(define-fn (bv-agg-ingest-row-slab! [n : (Mut BvAggState)] [ctx : (Mut BvExecCtx)]
                                    [cr : (Ref BvRowBuf)] [csl : (Ref Bytes)]) -> i32
  (let ([ng   (zext u64 (field n n-group-by))]
        [na   (zext u64 (field n n-aggs))]
        [cnc  (zext u64 (field n child-ncols))]
        [nrep (field n needs-rep)]
        [fgc  (field n fast-grp-col)])
    (var [fresh : bool #f])
    ;; 1. Find or create group ID `gid`
    (let ([gid : i64
           (if (= ng 0)
               (begin
                 (when (= (field n n-groups) 0)
                   (set! fresh #t)
                   (with-view #:mut ([slots n -> agg-slots])
                     (for-index ([_a na]) (vec-push! slots (bv-agg-slot-new))))
                   (when nrep
                     (with-view #:mut ([rc n -> grp-rep-cells] [gs n -> grp-slab])
                       (with-view ([ccs cr -> cells])
                         (vec-with-slice #:types (BvCell Unit) ccs
                           (lambda ([ca : (Ref (Slice BvCell cn))] [cn : u64])
                             (let ([lim (bv-u64-min cnc cn)])
                               (for-index ([k lim])
                                 (let ([c (slice-ref ca k)])
                                   (if (or (= (field c tag) 3) (= (field c tag) 4))
                                       (let ([noff (bytes-append-sub-nul! gs csl (field c off) (field c len))])
                                         (vec-push! rc (BvCell (field c tag) 0 0 0 (BvNum #:ival 0) noff (field c len))))
                                       (vec-push! rc c))))))))))
                   (set-field! n n-groups 1)
                   (bv-ctx-buf-add! ctx 1))
                 0)
               ;; Grouped: compute group keys into `key-tmp`
               (let ([krc : i32
                      (if (and (= ng 1) (>= fgc 0))
                          (begin
                            (with-view #:mut ([kt n -> key-tmp])
                              (bv-rowbuf-reset! kt)
                              (bv-cell-copy-into-row! kt 0 (bv-rowbuf-get cr (zext u64 fgc)) csl))
                            0)
                          (begin
                            (with-view #:mut ([kt n -> key-tmp]) (bv-rowbuf-reset! kt))
                            (loop ([g : u64 0]) #:invariant (<= g ng)
                              (if (< g ng)
                                  (let ([erc
                                         (with-view #:mut ([kt n -> key-tmp])
                                           (with-view ([gprogs n -> group-progs])
                                             (vec-with-ref #:types (BvExprProg i32) gprogs g
                                               (lambda ([prog : (Ref BvExprProg)])
                                                 (let ([v (bv-eval-one-1-slab! prog ctx cr csl)])
                                                   (if (!= (field ctx err-code) 0)
                                                       -1
                                                       (begin
                                                         (let ([mat (with-view ([lsl prog -> lit-slab] [est ctx -> eval-st])
                                                                      (with-view ([sc est -> scratch])
                                                                        (with-view #:mut ([ksl kt -> slab])
                                                                          (bv-cell-materialize! v ksl csl lsl sc csl))))])
                                                           (bv-rowbuf-set! kt g mat))
                                                         0))))
                                               0)))])
                                    (if (!= erc 0) -1 (recur (+! g 1))))
                                  0))))])
                 (if (!= krc 0)
                     -1
                     (let* ([h     (with-view ([kt n -> key-tmp] [cl n -> group-colls])
                                     (bv-row-hash-colls kt cl))]
                            [nb    (field n nbuckets)]
                            [found : i64
                                   (if (= nb 0)
                                       -1
                                       (let ([bkt (bv-mask-idx h nb)])
                                         (with-view ([hd n -> head] [nx n -> next] [hs n -> hashes]
                                                     [gkc n -> grp-key-cells] [gs n -> grp-slab]
                                                     [cl n -> group-colls] [kt n -> key-tmp])
                                           (vec-with-slice #:types (i64 i64) hd
                                             (lambda ([hda : (Ref (Slice i64 hdn))] [hdn : u64])
                                               (vec-with-slice #:types (i64 i64) nx
                                                 (lambda ([nxa : (Ref (Slice i64 nxn))] [nxn : u64])
                                                   (vec-with-slice #:types (u64 i64) hs
                                                     (lambda ([ha : (Ref (Slice u64 hn))] [hn : u64])
                                                       (if (>= bkt hdn)
                                                           -1
                                                           (loop ([j : i64 (slice-ref hda bkt)])
                                                             (if (< j 0)
                                                                 -1
                                                                 (let ([ju (zext u64 j)])
                                                                   (if (and (< ju hn) (= (slice-ref ha ju) h)
                                                                            (bv-rows-equal-colls? kt gkc gs (* ju ng) cl))
                                                                       j
                                                                       (if (< ju nxn)
                                                                           (recur (slice-ref nxa ju))
                                                                           -1)))))))))))))))])
                       (if (>= found 0)
                           found
                           (begin
                             ;; New group! Grow bucket table if load > 50%
                             (let ([cur-ng (field n n-groups)])
                               (when (or (= (field n nbuckets) 0)
                                         (> (* (+ cur-ng 1) 2) (field n nbuckets)))
                                 (let ([nnb (loop ([sz : u64 (if (= (field n nbuckets) 0) 64 (* (field n nbuckets) 2))])
                                              (if (and (> sz 0) (< sz (* (+ cur-ng 1) 2)) (< sz #x10000000))
                                                  (recur (* sz 2))
                                                  sz))])
                                   (when (> nnb 0)
                                     (bv-agg-rehash! n nnb)))))
                             (let* ([idx (field n n-groups)]
                                    [nb2 (field n nbuckets)]
                                    [bkt (if (> nb2 0) (bv-mask-idx h nb2) 0)])
                               (with-view #:mut ([gkc n -> grp-key-cells] [gs n -> grp-slab]
                                                 [rc n -> grp-rep-cells] [slots n -> agg-slots]
                                                 [hs n -> hashes] [nx n -> next] [hd n -> head])
                                 (with-view ([kt n -> key-tmp])
                                   (with-view ([kcs kt -> cells] [ksl kt -> slab])
                                     (vec-with-slice #:types (BvCell Unit) kcs
                                       (lambda ([ka : (Ref (Slice BvCell kn))] [kn : u64])
                                         (let ([lim (bv-u64-min ng kn)])
                                           (for-index ([k lim])
                                             (let ([c (slice-ref ka k)])
                                               (if (or (= (field c tag) 3) (= (field c tag) 4))
                                                   (let ([noff (bytes-append-sub-nul! gs ksl (field c off) (field c len))])
                                                     (vec-push! gkc (BvCell (field c tag) 0 0 0 (BvNum #:ival 0) noff (field c len))))
                                                   (vec-push! gkc c)))))))))
                                 (when nrep
                                   (with-view ([ccs cr -> cells])
                                     (vec-with-slice #:types (BvCell Unit) ccs
                                       (lambda ([ca : (Ref (Slice BvCell cn))] [cn : u64])
                                         (let ([lim (bv-u64-min cnc cn)])
                                           (for-index ([k lim])
                                             (let ([c (slice-ref ca k)])
                                               (if (or (= (field c tag) 3) (= (field c tag) 4))
                                                   (let ([noff (bytes-append-sub-nul! gs csl (field c off) (field c len))])
                                                     (vec-push! rc (BvCell (field c tag) 0 0 0 (BvNum #:ival 0) noff (field c len))))
                                                   (vec-push! rc c)))))))))
                                 (for-index ([_a na]) (vec-push! slots (bv-agg-slot-new)))
                                 (vec-push! hs h)
                                 (let ([prev-h (vec-with-slice #:types (i64 i64) hd
                                                 (lambda ([hda : (Ref (Slice i64 hdn))] [hdn : u64])
                                                   (if (< bkt hdn) (slice-ref hda bkt) -1)))])
                                   (vec-push! nx prev-h)
                                   (vec-with-mut-slice #:types (i64 Unit) hd
                                     (lambda ([hda : (Mut (Slice i64 hdn))] [hdn : u64])
                                       (when (< bkt hdn) (slice-set! hda bkt (sext i64 idx)))))))
                               (set-field! n n-groups (+ idx 1))
                               (set! fresh #t)
                               (bv-ctx-buf-add! ctx 1)
                               (sext i64 idx))))))))])
      (if (< gid 0)
          -1
          ;; 2. Step all `na` aggregate accumulators for group `gid`
          (let ([base (* (zext u64 gid) na)])
            (var [pick : i32 0])
            (loop ([a : u64 0]) #:invariant (<= a na)
              (if (< a na)
                  (let* ([kind (with-view ([aks n -> agg-kinds])
                                 (vec-with-slice #:types (u8 u8) aks
                                   (lambda ([s : (Ref (Slice u8 m))] [m : u64])
                                     (if (< a m) (slice-ref s a) (trunc u8 0)))))]
                         [coll (with-view ([acl n -> agg-colls])
                                 (vec-with-slice #:types (u8 u8) acl
                                   (lambda ([s : (Ref (Slice u8 m))] [m : u64])
                                     (if (< a m) (slice-ref s a) (trunc u8 0)))))]
                         [fc   (with-view ([fac n -> fast-agg-cols])
                                 (vec-with-slice #:types (i32 i32) fac
                                   (lambda ([s : (Ref (Slice i32 m))] [m : u64])
                                     (if (< a m) (slice-ref s a) -1))))]
                         [sidx (+ base a)])
                    (cond
                      [(= kind 0) ; COUNT(*) fast path
                       (with-view #:mut ([slots n -> agg-slots])
                         (let ([_ok (vec-with-mut #:types (BvAggSlot i32) slots sidx
                                      (lambda ([sl : (Mut BvAggSlot)])
                                        (set-field! sl cnt (+ (field sl cnt) 1))
                                        0)
                                      0)])
                           (void)))
                       (recur (+! a 1))]
                      [(>= fc 0) ; Direct child column fast path (zero expr-VM overhead!)
                       (with-view #:mut ([slots n -> agg-slots] [aslab n -> agg-slab])
                         (let ([v (bv-rowbuf-get cr (zext u64 fc))])
                           (let ([took (vec-with-mut #:types (BvAggSlot i32) slots sidx
                                        (lambda ([sl : (Mut BvAggSlot)])
                                          (bv-agg-slot-step! sl kind coll v aslab csl csl csl csl))
                                        0)])
                             (when (!= took 0) (set! pick took)))))
                       (recur (+! a 1))]
                      [else
                       (let ([erc
                              (with-view #:mut ([slots n -> agg-slots] [aslab n -> agg-slab])
                                (with-view ([aprogs n -> agg-arg-progs])
                                  (vec-with-ref #:types (BvExprProg i32) aprogs a
                                    (lambda ([prog : (Ref BvExprProg)])
                                      (let ([v (bv-eval-one-1-slab! prog ctx cr csl)])
                                        (if (!= (field ctx err-code) 0)
                                            -1
                                            (begin
                                              (with-view ([lsl prog -> lit-slab] [est ctx -> eval-st])
                                                (with-view ([sc est -> scratch])
                                                  (let ([took (vec-with-mut #:types (BvAggSlot i32) slots sidx
                                                               (lambda ([sl : (Mut BvAggSlot)])
                                                                 (bv-agg-slot-step! sl kind coll v aslab csl lsl sc csl))
                                                               0)])
                                                    took)))))))
                                    0)))])
                         (when (> erc 0) (set! pick erc))
                         (if (< erc 0) -1 (recur (+! a 1))))]))
                  (begin
                    (when (and (= pick 1) (not fresh)) (bv-agg-replace-rep! n (zext u64 gid) cr csl))
                    0))))))))

;; Ingest `n.child-row` into `BvAggState`. Returns 0 on OK, -1 on error (`ctx.err-code` set).
(define-fn (bv-agg-ingest-row! [n : (Mut BvAggState)] [ctx : (Mut BvExecCtx)]) -> i32
  (let ([ch (replace-field! n child-row (bv-rowbuf-new 0))])
    (let ([rc (bv-rowbuf-with-slab #:types (i32) ch
                (lambda ([csl : (Ref Bytes)])
                  (bv-agg-ingest-row-slab! n ctx ch csl)))])
      (set-field! n child-row ch)
      rc)))

;; Fused pinned-leaf aggregate ingestion over `NTableScan` (`!has-proj`, `!has-defaults`).
;; Scans entire B+Tree leaves directly into `BvAggState` with zero per-row `bv-node-next!` or leaf pinning.
(define-fn (bv-agg-scan-table! [s : (Mut BvTableScanState)]
                               [n : (Mut BvAggState)]
                               [tx : (Mut TxState)]
                               [ctx : (Mut BvExecCtx)]) -> i32 #:inline never
  (cond
    [(field s eof) (BV_RC_DONE)]
    [(bv-ctx-check-interrupt-now! ctx) (BV_RC_ERROR)]
    [(bv-ctx-budget-exhausted? ctx)    (BV_RC_YIELD)]
    [(not (bv-table-scan-ensure-open! s tx ctx)) (BV_RC_ERROR)]
    [(field s eof) (BV_RC_DONE)]
    [else
     (let* ([has-filt (field s has-filter)]
            [cmask    (field s col-mask)]
            [fmask    (field s filter-mask)]
            [need-ext (!= (bitand cmask (bitnot fmask)) 0)]
            [dmask    (if has-filt fmask cmask)]
            [sres     (ScanResultBox (BV_RC_DONE) 0)]
            [ar       (replace-field! n child-row (bv-rowbuf-new 0))])
       (let ([_got
              (with-view #:mut ([cr s -> cur] [tr s -> tmp-row])
                (with-view ([tm s -> tm] [preds s -> preds])
                  (handle
                    (tx-table-cursor-scan! cr)
                    [(ScanKvSpan k buf off len)
                     (set-field! ctx fullscan-steps (+ (field ctx fullscan-steps) 1))
                     (bv-ctx-budget-consume! ctx 1)
                     (let ([drc (if has-filt
                                    (bv-decode-private! tm k buf off len dmask tr)
                                    (bv-decode-private! tm k buf off len cmask ar))])
                       (if (!= drc 0)
                           (begin (set-field! ctx err-code 11) (set-field! sres rc (BV_RC_ERROR)) #f)
                           (let ([keep : i32
                                  (if has-filt
                                      (with-view ([tcs tr -> cells])
                                        (bv-eval-preds-1! preds ctx tcs buf k #t))
                                      1)])
                             (cond
                               [(< keep 0) (set-field! sres rc (BV_RC_ERROR)) #f]
                               [(= keep 0)
                                (cond
                                  [(bv-ctx-check-interrupt-tick! ctx) (set-field! sres rc (BV_RC_ERROR)) #f]
                                  [(bv-ctx-budget-exhausted? ctx)     (set-field! sres rc (BV_RC_YIELD)) #f]
                                  [else #t])]
                               [else
                                (let ([ok2 (if has-filt
                                               (if need-ext
                                                   (= (bv-decode-private! tm k buf off len cmask ar) 0)
                                                   (begin (bv-emit-cells-only! tr ar) #t))
                                               #t)])
                                  (if (not ok2)
                                      (begin (set-field! ctx err-code 11) (set-field! sres rc (BV_RC_ERROR)) #f)
                                      (if (!= (bv-agg-ingest-row-slab! n ctx ar buf) 0)
                                          (begin (set-field! sres rc (BV_RC_ERROR)) #f)
                                          (cond
                                            [(bv-ctx-check-interrupt-tick! ctx) (set-field! sres rc (BV_RC_ERROR)) #f]
                                            [(bv-ctx-budget-exhausted? ctx)     (set-field! sres rc (BV_RC_YIELD)) #f]
                                            [else #t]))))]))))])))])
         (void))
       (set-field! n child-row ar)
       (if (bv-ctx-check-page-err! ctx)
           (BV_RC_ERROR)
           (let ([rc (field sres rc)])
             (when (= rc (BV_RC_DONE)) (set-field! s eof #t))
             rc)))]))

;; Finalize group `g`, apply optional `HAVING`, and project `out-progs` into `out`.
;; Returns: 1 = emitted row, 0 = rejected by HAVING, -1 = error (`ctx.err-code` set).
(define-fn (bv-agg-emit-group! [n : (Mut BvAggState)] [g : u64]
                               [ctx : (Mut BvExecCtx)] [out : (Mut BvRowBuf)]) -> i32
  (let* ([ng    (zext u64 (field n n-group-by))]
        [na    (zext u64 (field n n-aggs))]
        [cnc   (zext u64 (field n child-ncols))]
        [nout  (zext u64 (field n out-ncols))]
        [nrep  (field n needs-rep)]
        [hhav  (field n has-having)]
        [abase (* g na)]
        [gbase (* g ng)]
        [rbase (* g cnc)])
    ;; 1. Populate `eval-row1` = [agg_results[0..na-1], group_keys[0..ng-1]]
    (with-view #:mut ([r1 n -> eval-row1]) (bv-rowbuf-reset! r1))
    (let ([fin-rc : i32
           (loop ([a : u64 0]) #:invariant (<= a na)
             (if (< a na)
                 (let ([kind (with-view ([aks n -> agg-kinds])
                               (vec-with-slice #:types (u8 u8) aks
                                 (lambda ([s : (Ref (Slice u8 m))] [m : u64])
                                   (if (< a m) (slice-ref s a) (trunc u8 0)))))]
                       [sidx (+ abase a)])
                   (let ([erc
                          (with-view #:mut ([r1 n -> eval-row1])
                            (with-view ([slots n -> agg-slots] [aslab n -> agg-slab])
                              (vec-with-ref #:types (BvAggSlot i32) slots sidx
                                (lambda ([sl : (Ref BvAggSlot)])
                                  (cond
                                    [(or (= kind 0) (= kind 1))
                                     (bv-rowbuf-set! r1 a (bv-cell-int (field sl cnt))) 0]
                                    [(or (= kind 2) (= kind 3) (= kind 4))
                                     (with-view ([sum sl -> sum])
                                       (cond
                                         [(= kind 3) ; TOTAL, even on an empty group
                                          (bv-rowbuf-set! r1 a (bv-cell-real (sum-total sum))) 0]
                                         [(= (field sl cnt) 0)
                                          (bv-rowbuf-set! r1 a (bv-cell-null)) 0]
                                         [(= kind 4) ; AVG
                                          (bv-rowbuf-set! r1 a (bv-cell-real (f/ (sum-total sum) (i64->f64 (field sl cnt))))) 0]
                                         [(field sum is-float)
                                          (bv-rowbuf-set! r1 a (bv-cell-real (sum-total sum))) 0]
                                         [(field sum overflow)
                                          (set-field! ctx err-code 20) -1]
                                         [else (bv-rowbuf-set! r1 a (bv-cell-int (field sum isum))) 0]))]
                                    [(or (= kind 5) (= kind 6)) ; MIN / MAX
                                     (if (field sl has-best)
                                         (bv-cell-copy-into-row! r1 a (field sl best) aslab)
                                         (bv-rowbuf-set! r1 a (bv-cell-null)))
                                     0]
                                    [else (bv-rowbuf-set! r1 a (bv-cell-null)) 0]))
                                0)))])
                     (if (!= erc 0) -1 (recur (+! a 1)))))
                 0))])
      (if (!= fin-rc 0)
          -1
          (begin
            (when (> ng 0)
              (with-view #:mut ([r1 n -> eval-row1])
                (with-view ([gkc n -> grp-key-cells] [gs n -> grp-slab])
                  (vec-with-slice #:types (BvCell Unit) gkc
                    (lambda ([ga : (Ref (Slice BvCell gn))] [gn : u64])
                      (when (and (<= gbase gn) (>= (- gn gbase) ng))
                        (for-index ([k ng])
                          (bv-cell-copy-into-row! r1 (+ na k) (slice-ref ga (+ gbase k)) gs))))))))
            ;; 2. Populate `eval-row2` = representative child row (if `needs-rep`)
            (when nrep
              (with-view #:mut ([r2 n -> eval-row2])
                (bv-rowbuf-reset! r2)
                (with-view ([rc n -> grp-rep-cells] [gs n -> grp-slab])
                  (vec-with-slice #:types (BvCell Unit) rc
                    (lambda ([ra : (Ref (Slice BvCell rn))] [rn : u64])
                      (if (and (<= rbase rn) (>= (- rn rbase) cnc))
                          (for-index ([k cnc])
                            (bv-cell-copy-into-row! r2 k (slice-ref ra (+ rbase k)) gs))
                          (for-index ([k cnc])
                            (bv-rowbuf-set! r2 k (bv-cell-null)))))))))
            ;; 3. Optional HAVING filter
            (let ([hav-rc : i32
                   (if (not hhav)
                       1
                       (with-view ([hp n -> having-prog] [r1 n -> eval-row1] [r2 n -> eval-row2])
                         (with-view ([c1 r1 -> cells] [s1 r1 -> slab] [c2 r2 -> cells] [s2 r2 -> slab])
                           (with-view #:mut ([est ctx -> eval-st] [stk ctx -> eval-stk array-slice])
                             (let ([ok (bv-eval-truthy! hp est stk 32 c1 s1 0 #f c2 s2 0 #f)])
                               (if (!= (field est err) 0)
                                   (begin (set-field! ctx err-code (field est err)) -1)
                                   (if ok 1 0)))))))])
              (if (<= hav-rc 0)
                  hav-rc
                  ;; 4. Evaluate `out-progs[0..nout-1]` into `out`
                  (begin
                    (bv-rowbuf-reset! out)
                    (let ([prc : i32
                           (loop ([p : u64 0]) #:invariant (<= p nout)
                             (if (< p nout)
                                 (let ([erc
                                        (with-view ([oprogs n -> out-progs] [r1 n -> eval-row1] [r2 n -> eval-row2])
                                          (with-view ([c1 r1 -> cells] [s1 r1 -> slab] [c2 r2 -> cells] [s2 r2 -> slab])
                                            (vec-with-ref #:types (BvExprProg i32) oprogs p
                                              (lambda ([prog : (Ref BvExprProg)])
                                                (with-view #:mut ([est ctx -> eval-st] [stk ctx -> eval-stk array-slice])
                                                  (with-view ([lsl prog -> lit-slab])
                                                    (with-view #:mut ([sc est -> scratch]) (bytes-clear! sc))
                                                    (let ([v (bv-eval-expr! prog est stk 32 c1 s1 0 #f c2 s2 0 #f)])
                                                      (if (!= (field est err) 0)
                                                          (begin (set-field! ctx err-code (field est err)) -1)
                                                          (begin
                                                            (let ([vt (field v tag)])
                                                              (if (or (= vt 3) (= vt 4))
                                                                  (with-view ([sc est -> scratch])
                                                                    (let ([mat (with-view #:mut ([osl out -> slab])
                                                                                 (bv-cell-materialize! v osl s1 lsl sc s2))])
                                                                      (bv-rowbuf-set! out p mat)))
                                                                  (bv-rowbuf-set! out p v)))
                                                            0))))))
                                              0)))])
                                   (if (!= erc 0) -1 (recur (+! p 1))))
                                 0))])
                      (if (!= prc 0) -1 1))))))))))

;; ============================================================================
;; 8. Recursive Pull Dispatch (`bv-node-next!` & `bv-node-rewind!`)
;; ============================================================================

;; Compound operators pull their children through bv-pull! and rewind them here.

(define-fn (bv-node-rewind! [node : (Mut BvNode)]
                            [tx : (Mut TxState)]
                            [ctx : (Mut BvExecCtx)]) -> i32
  (match node
    [(NEmpty _) 0]
    [(NPkPoint b)
     (let-view #:mut ([n (box-deref b)])
       (set-field! n done #f)
       0)]
    [(NTableScan b)
     (let-view #:mut ([n (box-deref b)])
       (bv-table-scan-rewind! n tx ctx))]
    [(NIdxScan b)
     (let-view #:mut ([n (box-deref b)])
       (bv-idx-scan-rewind! n tx ctx))]
    [(NInListScan b)
     (let-view #:mut ([n (box-deref b)])
       (bv-in-list-rewind! n))]
    [(NOrUnionScan b)
     (let-view #:mut ([n (box-deref b)])
       (set-field! n br-idx 0)
       (set-field! n dedup-count 0)
       (when (field n without-rowid)
         (set-field! n dedup-pks (sql-unique-keys-new)))
       (with-view #:mut ([dus n -> dedup-used])
         (vec-with-mut-slice #:types (u8 Unit) dus
           (lambda ([s : (Mut (Slice u8 m))] [m : u64])
             (when (> m 0) (slice-fill! s 0 m (trunc u8 0))))))
       (let ([nb (with-view ([brs n -> branches]) (vec-len brs))])
         (loop ([i : u64 0]) #:invariant (<= i nb)
           (if (< i nb)
               (let ([rc (with-view #:mut ([brs n -> branches])
                           (vec-with-mut #:types (BvNode i32) brs i
                             (lambda ([ch : (Mut BvNode)]) (bv-node-rewind! ch tx ctx))
                             0))])
                 (if (!= rc 0) rc (recur (+! i 1))))
               0))))]
    [(NLooseSkip b)
     (let-view #:mut ([n (box-deref b)])
       (bv-loose-skip-rewind! n))]
    [(NFilter b)
     (let-view #:mut ([n (box-deref b)])
       (with-view #:mut ([chb n -> child])
         (let-view #:mut ([ch (box-deref chb)])
           (bv-node-rewind! ch tx ctx))))]
    [(NRemapCols b)
     (let-view #:mut ([n (box-deref b)])
       (with-view #:mut ([chb n -> child])
         (let-view #:mut ([ch (box-deref chb)])
           (bv-node-rewind! ch tx ctx))))]
    [(NProject b)
     (let-view #:mut ([n (box-deref b)])
       (with-view #:mut ([chb n -> child])
         (let-view #:mut ([ch (box-deref chb)])
           (bv-node-rewind! ch tx ctx))))]
    [(NLimitOffset b)
     (let-view #:mut ([n (box-deref b)])
       (set-field! n offset (field n init-offset))
       (set-field! n limit (field n init-limit))
       (with-view #:mut ([chb n -> child])
         (let-view #:mut ([ch (box-deref chb)])
           (bv-node-rewind! ch tx ctx))))]
    [(NDistinct b)
     (let-view #:mut ([n (box-deref b)])
       (let ([ns (field n n-seen)])
         (when (> ns 0)
           (bv-ctx-buf-sub! ctx ns)
           (set-field! n n-seen 0)
           (set-field! n small-ints (array-repeat 0 32))
           (with-view #:mut ([sc n -> seen-cells] [ss n -> seen-slab]
                             [hs n -> hashes] [nx n -> next] [hd n -> head])
             (vec-clear! sc)
             (bytes-clear! ss)
             (vec-clear! hs)
             (vec-clear! nx)
             (vec-with-mut-slice #:types (i64 Unit) hd
               (lambda ([s : (Mut (Slice i64 m))] [m : u64])
                 (when (> m 0) (slice-fill! s 0 m -1)))))))
       (with-view #:mut ([chb n -> child])
         (let-view #:mut ([ch (box-deref chb)])
           (bv-node-rewind! ch tx ctx))))]
    [(NTopK b)
     (let-view #:mut ([n (box-deref b)])
       (let ([live (if (field n built)
                       (if (> (field n emit-end) (field n emit-pos))
                           (- (field n emit-end) (field n emit-pos))
                           0)
                       (with-view ([hp n -> heap]) (vec-len hp)))])
         (bv-ctx-buf-sub! ctx live))
       (with-view #:mut ([hp n -> heap]) (vec-clear! hp))
       (set-field! n next-orig-idx 0)
       (set-field! n emit-pos 0)
       (set-field! n emit-end 0)
       (set-field! n built #f)
       (with-view #:mut ([chb n -> child])
         (let-view #:mut ([ch (box-deref chb)])
           (bv-node-rewind! ch tx ctx))))]
    [(NUnionAll b)
     (let-view #:mut ([n (box-deref b)])
       (set-field! n cur-idx 0)
       (let ([nb (with-view ([brs n -> branches]) (vec-len brs))])
         (loop ([i : u64 0]) #:invariant (<= i nb)
           (if (< i nb)
               (let ([rc (with-view #:mut ([brs n -> branches])
                           (vec-with-mut #:types (BvNode i32) brs i
                             (lambda ([ch : (Mut BvNode)]) (bv-node-rewind! ch tx ctx))
                             0))])
                 (if (!= rc 0) rc (recur (+! i 1))))
               0))))]
    [(NNlj b)
     (let-view #:mut ([n (box-deref b)])
       (when (field n has-outer)
         (set-field! n has-outer #f)
         (bv-ctx-buf-sub! ctx 1))
       (set-field! n outer-matched #f)
       (set-field! n outer-eof #f)
       (set-field! n inner-needs-rewind #f)
       (let ([rc1 (with-view #:mut ([lb n -> left])
                    (let-view #:mut ([l (box-deref lb)])
                      (bv-node-rewind! l tx ctx)))])
         (if (!= rc1 0)
             rc1
             (with-view #:mut ([rb n -> right])
               (let-view #:mut ([r (box-deref rb)])
                 (bv-node-rewind! r tx ctx))))))]
    [(NPkInlj b)
     (let-view #:mut ([n (box-deref b)])
       (set-field! n outer-eof #f)
       (with-view #:mut ([ob n -> outer])
         (let-view #:mut ([o (box-deref ob)])
           (bv-node-rewind! o tx ctx))))]
    [(NIdxInlj b)
     (let-view #:mut ([n (box-deref b)])
       (set-field! n cur-active #f)
       (set-field! n single-match #f)
       (when (field n has-outer)
         (set-field! n has-outer #f)
         (bv-ctx-buf-sub! ctx 1))
       (set-field! n outer-matched #f)
       (set-field! n outer-eof #f)
       (with-view #:mut ([ob n -> outer])
         (let-view #:mut ([o (box-deref ob)])
           (bv-node-rewind! o tx ctx))))]
    [(NHashJoin b)
     (let-view #:mut ([n (box-deref b)])
       (when (field n has-probe)
         (set-field! n has-probe #f)
         (bv-ctx-buf-sub! ctx 1))
       (set-field! n has-probe-keys #f)
       (set-field! n bucket-idx -1)
       (set-field! n probe-matched #f)
       (set-field! n probe-eof #f)
       (let ([bir (field n build-is-right)])
         (let ([brc (if (not (field n built))
                        (begin
                          (when (> (field n build-nrows) 0)
                            (bv-ctx-buf-sub! ctx (field n build-nrows))
                            (set-field! n build-nrows 0)
                            (with-view #:mut ([bc n -> build-cells] [bs n -> build-slab])
                              (vec-clear! bc) (bytes-clear! bs)))
                          (if bir
                              (with-view #:mut ([rb n -> right]) (let-view #:mut ([r (box-deref rb)]) (bv-node-rewind! r tx ctx)))
                              (with-view #:mut ([lb n -> left])  (let-view #:mut ([l (box-deref lb)]) (bv-node-rewind! l tx ctx)))))
                        0)])
           (if (!= brc 0)
               brc
               (if bir
                   (with-view #:mut ([lb n -> left])  (let-view #:mut ([l (box-deref lb)]) (bv-node-rewind! l tx ctx)))
                   (with-view #:mut ([rb n -> right]) (let-view #:mut ([r (box-deref rb)]) (bv-node-rewind! r tx ctx))))))))]
    [(NConstRows b)
     (let-view #:mut ([n (box-deref b)])
       (set-field! n pos 0)
       0)]
    [(NAgg b)
     (let-view #:mut ([n (box-deref b)])
       (let ([rem (if (> (field n n-groups) (field n emit-pos))
                      (- (field n n-groups) (field n emit-pos))
                      0)])
         (bv-ctx-buf-sub! ctx rem))
       (set-field! n built #f)
       (set-field! n n-groups 0)
       (set-field! n nbuckets 0)
       (set-field! n emit-pos 0)
       (with-view #:mut ([hd n -> head] [nx n -> next] [hs n -> hashes]
                         [gkc n -> grp-key-cells] [gs n -> grp-slab]
                         [rc n -> grp-rep-cells] [slots n -> agg-slots] [aslab n -> agg-slab])
         (vec-clear! hd) (vec-clear! nx) (vec-clear! hs)
         (vec-clear! gkc) (bytes-clear! gs) (vec-clear! rc)
         (vec-clear! slots) (bytes-clear! aslab))
       (with-view #:mut ([chb n -> child])
         (let-view #:mut ([ch (box-deref chb)])
           (bv-node-rewind! ch tx ctx))))]))

(define-fn (bv-node-next! [node : (Mut BvNode)]
                          [tx : (Mut TxState)]
                          [ctx : (Mut BvExecCtx)]
                          [out : (Mut BvRowBuf)]) -> i32
  (bv-pull! node tx ctx out #f))

;; Leaf scans need none of the join or sort scratch space. Only a direct
;; child with a dedicated row may use the sparse decoder. A UNION, for
;; example, can forward a single output buffer to several different scans.
(define-fn (bv-pull! [node : (Mut BvNode)]
                     [tx : (Mut TxState)]
                     [ctx : (Mut BvExecCtx)]
                     [out : (Mut BvRowBuf)] [private : bool]) -> i32
  (let ([rc (match node
              [(NTableScan b)
               (let-view #:mut ([n (box-deref b)])
                 (bv-table-scan-next! n tx ctx out private))]
              [(NIdxScan b)
               (let-view #:mut ([n (box-deref b)])
                 (bv-idx-scan-next! n tx ctx out))]
              [_ (BV_NOT_SCAN)])])
    (if (= rc (BV_NOT_SCAN))
        (bv-node-next-other! node tx ctx out)
        rc)))

(define-fn (bv-or-union-next! [n : (Mut BvOrUnionState)]
                              [tx : (Mut TxState)]
                              [ctx : (Mut BvExecCtx)]
                              [out : (Mut BvRowBuf)]) -> i32 #:inline never
       (let ([nb (with-view ([brs n -> branches]) (vec-len brs))])
         (loop ()
           (let ([bi (field n br-idx)])
             (if (>= bi nb)
                 (BV_RC_DONE)
                 (let ([rc (with-view #:mut ([brs n -> branches])
                             (vec-with-mut #:types (BvNode i32) brs bi
                               (lambda ([ch : (Mut BvNode)]) (bv-node-next! ch tx ctx out))
                               (BV_RC_DONE)))])
                   (cond
                     [(= rc (BV_RC_ROW))
                      (let ([is-new
                             (if (field n without-rowid)
                                 (with-view #:mut ([dp n -> dedup-pks])
                                   (with-view ([rpk out -> pk])
                                     (let-view ([(s len) (bytes-slice rpk)])
                                       (not (sql-duplicate-key! dp 0 s len)))))
                                 (bv-or-dedup-insert! n (field out rowid)))])
                        (if is-new
                            (begin
                              (when (field n clear-rowid)
                                (set-field! out rowid 0)
                                (set-field! out has-rowid #f))
                              (BV_RC_ROW))
                            (cond
                              [(bv-ctx-check-interrupt-tick! ctx) (BV_RC_ERROR)]
                              [(bv-ctx-budget-exhausted? ctx)     (BV_RC_YIELD)]
                              [else (recur)])))]
                     [(= rc (BV_RC_DONE))
                      (set-field! n br-idx (+ bi 1))
                      (recur)]
                     [else rc])))))))

(define-fn (bv-filter-next! [n : (Mut BvFilterState)]
                            [tx : (Mut TxState)]
                            [ctx : (Mut BvExecCtx)]
                            [out : (Mut BvRowBuf)]) -> i32 #:inline never
       (loop ()
         (let ([rc (with-view #:mut ([chb n -> child])
                     (let-view #:mut ([ch (box-deref chb)])
                       (bv-node-next! ch tx ctx out)))])
           (if (!= rc (BV_RC_ROW))
               rc
               (let ([keep (with-view ([preds n -> preds]
                                       [ocs   out -> cells])
                             (bv-rowbuf-with-slab #:types (i32) out
                               (lambda ([osl : (Ref Bytes)])
                                 (bv-eval-preds-1! preds ctx ocs osl (field out rowid) (field out has-rowid)))))])
                 (cond
                   [(< keep 0) (BV_RC_ERROR)]
                   [(> keep 0) (BV_RC_ROW)]
                   [(bv-ctx-check-interrupt-tick! ctx) (BV_RC_ERROR)]
                   [(bv-ctx-budget-exhausted? ctx)     (BV_RC_YIELD)]
                   [else (recur)]))))))

(define-fn (bv-remap-cols-next! [n : (Mut BvRemapColsState)]
                                [tx : (Mut TxState)]
                                [ctx : (Mut BvExecCtx)]
                                [out : (Mut BvRowBuf)]) -> i32 #:inline never
       (let ([rc (with-view #:mut ([chb n -> child] [cr n -> child-row])
                   (let-view #:mut ([ch (box-deref chb)])
                     (bv-node-next! ch tx ctx cr)))])
         (if (!= rc (BV_RC_ROW))
             rc
             (begin
               ;; The child row is private to this remap. Reuse its offsets
               ;; and transfer its backing slab once, even for duplicate
               ;; columns. The next pull can reuse the previous output slab.
               (with-view #:mut ([cr n -> child-row])
                 (with-view ([cm n -> col-map])
                   (bv-emit-direct-proj-cells-only! cm cr out))
                 (if (field cr uses-pinned)
                     (when (bv-rowbuf-has-bytes? out)
                       (bv-rowbuf-copy-pin! out cr))
                     (when (with-view ([sl cr -> slab]) (> (bytes-len sl) 0))
                       (let* ([sl (replace-field! cr slab (bytes-empty))]
                              [prev (replace-field! out slab sl)])
                         (set-field! cr slab prev)))))
               (BV_RC_ROW)))))

(define-fn (bv-project-next! [n : (Mut BvProjectState)]
                             [tx : (Mut TxState)]
                             [ctx : (Mut BvExecCtx)]
                             [out : (Mut BvRowBuf)]) -> i32 #:inline never
       (let ([rc (with-view #:mut ([chb n -> child] [cr n -> child-row])
                   (let-view #:mut ([ch (box-deref chb)])
                     (bv-node-next! ch tx ctx cr)))])
         (if (!= rc (BV_RC_ROW))
             rc
             (let ([prc (with-view ([dc n -> direct-col] [pr n -> projs] [cr n -> child-row])
                          (bv-eval-project! dc pr (field n preserves-rowid) ctx cr out))])
               (if (!= prc 0) (BV_RC_ERROR) (BV_RC_ROW))))))

(define-fn (bv-limit-offset-next! [n : (Mut BvLimitOffsetState)]
                                  [tx : (Mut TxState)]
                                  [ctx : (Mut BvExecCtx)]
                                  [out : (Mut BvRowBuf)]) -> i32 #:inline never
       (if (= (field n limit) 0)
           (BV_RC_DONE)
           (let ([skip-rc : i32
                  (loop ()
                    (if (= (field n offset) 0)
                        0
                        (let ([rc (with-view #:mut ([chb n -> child])
                                    (let-view #:mut ([ch (box-deref chb)])
                                      (bv-node-next! ch tx ctx out)))])
                          (if (!= rc (BV_RC_ROW))
                              rc
                              (begin
                                (set-field! n offset (- (field n offset) 1))
                                (cond
                                  [(bv-ctx-check-interrupt-tick! ctx) (BV_RC_ERROR)]
                                  [(bv-ctx-budget-exhausted? ctx)     (BV_RC_YIELD)]
                                  [else (recur)]))))))])
             (if (!= skip-rc 0)
                 skip-rc
                 (let ([rc (with-view #:mut ([chb n -> child])
                             (let-view #:mut ([ch (box-deref chb)])
                               (bv-node-next! ch tx ctx out)))])
                   (if (!= rc (BV_RC_ROW))
                       rc
                       (begin
                         (when (!= (field n limit) #xFFFFFFFFFFFFFFFF)
                           (set-field! n limit (- (field n limit) 1)))
                         (BV_RC_ROW))))))))

(define-fn (bv-distinct-next! [n : (Mut BvDistinctState)]
                              [tx : (Mut TxState)]
                              [ctx : (Mut BvExecCtx)]
                              [out : (Mut BvRowBuf)]) -> i32 #:inline never
       (let* ([nc  (zext u64 (field n ncols))]
              [use-fused
               (with-view ([chb n -> child])
                 (let-view ([ch (box-deref chb)])
                   (match ch
                     [(NTableScan sb)
                      (let-view ([s (box-deref sb)])
                        (with-view ([tm s -> tm])
                          (and (not (field tm has-defaults))
                               (not (field tm without-rowid)))))]
                     [_ #f])))])
         (if use-fused
             ;; Fused pinned-leaf Distinct over TableScan (e.g. V12 SELECT DISTINCT a FROM t!)
             (let* ([nb   (field n nbuckets)]
                    [dres (with-view #:mut ([chb n -> child] [seen n -> small-ints])
                            (with-view ([hd n -> head] [nx n -> next] [hs n -> hashes]
                                        [sc n -> seen-cells] [ss n -> seen-slab] [cl n -> colls])
                              (let-view #:mut ([ch (box-deref chb)])
                                (match ch
                                  [(NTableScan sb)
                                   (let-view #:mut ([s (box-deref sb)])
                                     (bv-distinct-scan-table! s nc nb hd nx hs sc ss cl seen tx ctx out))]
                                  [_ (DistinctScanRes (BV_RC_DONE) 0)]))))]
                    [rc   (field dres rc)]
                    [h    (field dres hash)])
               (if (!= rc (BV_RC_ROW))
                   rc
                   (begin
                     ;; Grow bucket table if load > 50%
                     (let ([ns (field n n-seen)])
                       (when (or (= (field n nbuckets) 0)
                                 (> (* (+ ns 1) 2) (field n nbuckets)))
                         (let ([nnb (loop ([sz : u64 (if (= (field n nbuckets) 0) 32 (* (field n nbuckets) 2))])
                                      (if (and (< sz (* (+ ns 1) 2)) (< sz #x10000000))
                                          (recur (* sz 2))
                                          sz))])
                           (bv-distinct-rehash! n nnb))))
                     ;; Append unique row into `seen-cells` / `seen-slab`
                     (let* ([idx (field n n-seen)]
                            [nb2 (field n nbuckets)]
                            [bkt (if (> nb2 0) (bv-mask-idx h nb2) 0)])
                       (with-view #:mut ([sc n -> seen-cells] [ss n -> seen-slab]
                                         [hs n -> hashes] [nx n -> next] [hd n -> head])
                         (bv-rowbuf-with-slab #:types (Unit) out
                           (lambda ([osl : (Ref Bytes)])
                             (with-view ([ocs out -> cells])
                               (vec-with-slice #:types (BvCell Unit) ocs
                                 (lambda ([oa : (Ref (Slice BvCell on))] [on : u64])
                                   (let ([lim (bv-u64-min nc on)])
                                     (for-index ([k lim])
                                       (let ([c (slice-ref oa k)])
                                         (if (or (= (field c tag) 3) (= (field c tag) 4))
                                             (let ([noff (bytes-append-sub-nul! ss osl (field c off) (field c len))])
                                               (vec-push! sc (BvCell (field c tag) 0 0 0 (BvNum #:ival 0) noff (field c len))))
                                             (vec-push! sc c))))))))))
                         (vec-push! hs h)
                         (let ([prev-h (vec-with-slice #:types (i64 i64) hd
                                         (lambda ([hda : (Ref (Slice i64 hdn))] [hdn : u64])
                                           (if (< bkt hdn) (slice-ref hda bkt) -1)))])
                           (vec-push! nx prev-h)
                           (vec-with-mut-slice #:types (i64 Unit) hd
                             (lambda ([hda : (Mut (Slice i64 hdn))] [hdn : u64])
                               (when (< bkt hdn) (slice-set! hda bkt (sext i64 idx)))))))
                       (set-field! n n-seen (+ idx 1))
                       (bv-ctx-buf-add! ctx 1)
                       (set-field! out rowid 0)
                       (set-field! out has-rowid #f)
                       (BV_RC_ROW)))))
             (loop ()
           (let ([rc (with-view #:mut ([chb n -> child])
                       (let-view #:mut ([ch (box-deref chb)])
                         (bv-node-next! ch tx ctx out)))])
             (if (!= rc (BV_RC_ROW))
                 rc
                 (let* ([c0     (if (= nc 1) (bv-rowbuf-get out 0) (bv-cell-null))]
                        [int1?  (and (= nc 1) (= (field c0 tag) 1))]
                        [iv1    (field c0 ival)]
                        [h      (if int1?
                                    (bv-hash-mix64 (bitxor #x243F6A8885A308D3 (bv-hash-i64-canonical iv1)))
                                    (with-view ([cl n -> colls]) (bv-row-hash-colls out cl)))]
                        [nb     (field n nbuckets)]
                        [dup    (if (= nb 0)
                                    #f
                                    (let ([bkt (bv-mask-idx h nb)])
                                      (with-view ([hd n -> head] [nx n -> next] [hs n -> hashes]
                                                  [sc n -> seen-cells] [ss n -> seen-slab] [cl n -> colls])
                                        (vec-with-slice #:types (i64 bool) hd
                                          (lambda ([hda : (Ref (Slice i64 hdn))] [hdn : u64])
                                            (vec-with-slice #:types (i64 bool) nx
                                              (lambda ([nxa : (Ref (Slice i64 nxn))] [nxn : u64])
                                                (vec-with-slice #:types (u64 bool) hs
                                                  (lambda ([ha : (Ref (Slice u64 hn))] [hn : u64])
                                                    (if (>= bkt hdn)
                                                        #f
                                                        (if int1?
                                                            (vec-with-slice #:types (BvCell bool) sc
                                                              (lambda ([sca : (Ref (Slice BvCell scn))] [scn : u64])
                                                                (loop ([j : i64 (slice-ref hda bkt)])
                                                                  (if (< j 0)
                                                                      #f
                                                                      (let ([ju (zext u64 j)])
                                                                        (if (and (< ju hn) (= (slice-ref ha ju) h) (< ju scn))
                                                                            (let ([scv (slice-ref sca ju)])
                                                                              (if (= (field scv tag) 1)
                                                                                  (if (= (field scv ival) iv1)
                                                                                      #t
                                                                                      (if (< ju nxn) (recur (slice-ref nxa ju)) #f))
                                                                                  (if (bv-rows-equal-colls? out sc ss ju cl)
                                                                                      #t
                                                                                      (if (< ju nxn) (recur (slice-ref nxa ju)) #f))))
                                                                            (if (< ju nxn)
                                                                                (recur (slice-ref nxa ju))
                                                                                #f)))))))
                                                            (loop ([j : i64 (slice-ref hda bkt)])
                                                              (if (< j 0)
                                                                  #f
                                                                  (let ([ju (zext u64 j)])
                                                                    (if (and (< ju hn) (= (slice-ref ha ju) h)
                                                                             (bv-rows-equal-colls? out sc ss (* ju nc) cl))
                                                                        #t
                                                                        (if (< ju nxn)
                                                                            (recur (slice-ref nxa ju))
                                                                            #f))))))))))))))))])
                   (if dup
                       (cond
                         [(bv-ctx-check-interrupt-tick! ctx) (BV_RC_ERROR)]
                         [(bv-ctx-budget-exhausted? ctx)     (BV_RC_YIELD)]
                         [else (recur)])
                       (begin
                         ;; Grow bucket table if load > 50%
                         (let ([ns (field n n-seen)])
                           (when (or (= (field n nbuckets) 0)
                                     (> (* (+ ns 1) 2) (field n nbuckets)))
                             (let ([nnb (loop ([sz : u64 (if (= (field n nbuckets) 0) 32 (* (field n nbuckets) 2))])
                                          (if (and (< sz (* (+ ns 1) 2)) (< sz #x10000000))
                                              (recur (* sz 2))
                                              sz))])
                               (bv-distinct-rehash! n nnb))))
                         ;; Append unique row into `seen-cells` / `seen-slab`
                         (let* ([idx (field n n-seen)]
                                [nb2 (field n nbuckets)]
                                [bkt (if (> nb2 0) (bv-mask-idx h nb2) 0)])
                           (with-view #:mut ([sc n -> seen-cells] [ss n -> seen-slab]
                                             [hs n -> hashes] [nx n -> next] [hd n -> head])
                             (bv-rowbuf-with-slab #:types (Unit) out
                               (lambda ([osl : (Ref Bytes)])
                                 (with-view ([ocs out -> cells])
                                   (vec-with-slice #:types (BvCell Unit) ocs
                                     (lambda ([oa : (Ref (Slice BvCell on))] [on : u64])
                                       (let ([lim (bv-u64-min nc on)])
                                         (for-index ([k lim])
                                           (let ([c (slice-ref oa k)])
                                             (if (or (= (field c tag) 3) (= (field c tag) 4))
                                                 (let ([noff (bytes-append-sub-nul! ss osl (field c off) (field c len))])
                                                   (vec-push! sc (BvCell (field c tag) 0 0 0 (BvNum #:ival 0) noff (field c len))))
                                                 (vec-push! sc c))))))))))
                             (vec-push! hs h)
                             (let ([prev-h (vec-with-slice #:types (i64 i64) hd
                                             (lambda ([hda : (Ref (Slice i64 hdn))] [hdn : u64])
                                               (if (< bkt hdn) (slice-ref hda bkt) -1)))])
                               (vec-push! nx prev-h)
                               (vec-with-mut-slice #:types (i64 Unit) hd
                                 (lambda ([hda : (Mut (Slice i64 hdn))] [hdn : u64])
                                   (when (< bkt hdn) (slice-set! hda bkt (sext i64 idx)))))))
                           (set-field! n n-seen (+ idx 1))
                           (bv-ctx-buf-add! ctx 1)
                           (set-field! out rowid 0)
                           (set-field! out has-rowid #f)
                           (BV_RC_ROW)))))))))))

(define-fn (bv-topk-next! [n : (Mut BvTopKState)]
                          [tx : (Mut TxState)]
                          [ctx : (Mut BvExecCtx)]
                          [out : (Mut BvRowBuf)]) -> i32 #:inline never
       (if (or (= (field n cap) 0) (= (field n limit) 0))
           (BV_RC_DONE)
           (let ([build-rc : i32
                  (let* ([cap   (field n cap)]
                         [nob   (zext u64 (field n n-order-by))]
                         [hpj   (field n has-projs)]
                         [konc  (field n keys-on-child)]
                         [fkc   (field n fast-key-col)]
                         [fdesc (field n fast-desc)]
                         [fnord (field n fast-nulls)]
                         [fcoll (field n fast-coll)]
                         [use-fused
                          (and (not (field n built))
                               (>= fkc 0)
                               (or (not hpj) konc)
                               (with-view ([chb n -> child])
                                 (let-view ([ch (box-deref chb)])
                                   (match ch
                                     [(NTableScan sb)
                                      (let-view ([s (box-deref sb)])
                                        (and (not (field s has-proj))
                                             (with-view ([tm s -> tm])
                                               (and (not (field tm has-defaults))
                                                    (not (field tm without-rowid))))))]
                                     [_ #f]))))])
                    (if use-fused
                        ;; Fused pinned-leaf TopK over TableScan (e.g. V10, V11!)
                        (let* ([pres-rid (field n preserves-rowid)]
                               [acc      (TopKScanAcc (BV_RC_DONE) (field n next-orig-idx))]
                               [src      (with-view #:mut ([chb n -> child] [hp n -> heap]
                                                           [cr n -> child-row] [prow n -> proj-row]
                                                           [ck n -> cand-keys])
                                           (with-view ([dc n -> direct-col] [pr n -> projs]
                                                       [od n -> order-desc] [on n -> order-nulls] [oc n -> order-colls])
                                             (let-view #:mut ([ch (box-deref chb)])
                                               (match ch
                                                 [(NTableScan sb)
                                                  (let-view #:mut ([s (box-deref sb)])
                                                    (bv-topk-scan-table! s hp cr prow ck dc pr od on oc
                                                                         cap nob (zext u64 fkc)
                                                                         hpj pres-rid fdesc fnord fcoll
                                                                         acc tx ctx))]
                                                 [_ (BV_RC_DONE)]))))])
                          (set-field! n next-orig-idx (field acc orig))
                          (cond
                            [(= src (BV_RC_YIELD)) (BV_RC_YIELD)]
                            [(= src (BV_RC_ERROR)) (BV_RC_ERROR)]
                            [else
                             (set-field! n built #t)
                             (set-field! ctx sort-count (+ (field ctx sort-count) 1))
                             (let ([hlen (with-view ([hp n -> heap]) (vec-len hp))])
                               (when (> hlen 1)
                                 (with-view #:mut ([hp n -> heap])
                                   (with-view ([od n -> order-desc] [on n -> order-nulls] [oc n -> order-colls])
                                     (bv-topk-heapsort! hp hlen od on oc nob))))
                               (let ([skip (bv-u64-min (field n offset) hlen)])
                                 (bv-ctx-buf-sub! ctx skip)
                                 (set-field! n emit-pos skip)
                                 (set-field! n emit-end hlen)))
                             0]))
                        (loop ()
                      (if (field n built)
                          0
                          (cond
                            [(bv-ctx-check-interrupt-now! ctx) (BV_RC_ERROR)]
                            [(bv-ctx-budget-exhausted? ctx)    (BV_RC_YIELD)]
                            [else
                             (let ([rc (with-view #:mut ([chb n -> child] [cr n -> child-row])
                                         (let-view #:mut ([ch (box-deref chb)])
                                           (bv-node-next! ch tx ctx cr)))])
                               (cond
                                 [(= rc (BV_RC_YIELD)) (BV_RC_YIELD)]
                                 [(= rc (BV_RC_ERROR)) (BV_RC_ERROR)]
                                 [(= rc (BV_RC_DONE))
                                  (set-field! n built #t)
                                  (set-field! ctx sort-count (+ (field ctx sort-count) 1))
                                  (let ([hlen (with-view ([hp n -> heap]) (vec-len hp))])
                                    (when (> hlen 1)
                                      (with-view #:mut ([hp n -> heap])
                                        (with-view ([od n -> order-desc] [on n -> order-nulls] [oc n -> order-colls])
                                          (bv-topk-heapsort! hp hlen od on oc nob))))
                                    (let ([skip (bv-u64-min (field n offset) hlen)])
                                      (bv-ctx-buf-sub! ctx skip)
                                      (set-field! n emit-pos skip)
                                      (set-field! n emit-end hlen)))
                                  0]
                                 [else
                                  ;; Got child row!
                                  (let ([orig (field n next-orig-idx)])
                                    (set-field! n next-orig-idx (+ orig 1))
                                    (cond
                                      [(and (>= fkc 0) (or (not hpj) konc))
                                       ;; ULTRA-FAST 1-KEY DIRECT COLUMN PATH (e.g. V10, V11)!
                                       ;; Zero expr-VM dispatch & zero key slab copy on 99% rejected rows!
                                       (let ([hlen (with-view ([hp n -> heap]) (vec-len hp))]
                                             [fk-u (zext u64 fkc)])
                                         (if (< hlen cap)
                                             (let ([prc (if hpj
                                                            (with-view #:mut ([prow n -> proj-row])
                                                              (with-view ([dc n -> direct-col] [pr n -> projs] [cr n -> child-row])
                                                                (bv-eval-project! dc pr (field n preserves-rowid) ctx cr prow)))
                                                            0)])
                                               (if (!= prc 0)
                                                   (BV_RC_ERROR)
                                                   (begin
                                                     (with-view #:mut ([ck n -> cand-keys])
                                                       (with-view ([cr n -> child-row])
                                                         (bv-rowbuf-reset! ck)
                                                         (bv-rowbuf-with-slab #:types (Unit) cr
                                                           (lambda ([csl : (Ref Bytes)])
                                                             (bv-cell-copy-into-row! ck 0 (bv-rowbuf-get cr fk-u) csl)))))
                                                     (let ([ent (with-view ([prow n -> proj-row] [cr n -> child-row] [ck n -> cand-keys])
                                                                  (if hpj
                                                                      (bv-topk-make-entry prow ck orig)
                                                                      (bv-topk-make-entry cr ck orig)))])
                                                       (with-view #:mut ([hp n -> heap])
                                                         (with-view ([od n -> order-desc] [on n -> order-nulls] [oc n -> order-colls])
                                                           (vec-push! hp ent)
                                                           (bv-topk-sift-up! hp hlen od on oc nob))))
                                                     (bv-ctx-buf-add! ctx 1)
                                                     (recur))))
                                             ;; Heap FULL -> direct 1-key compare against heap[0] with ZERO alloc/eval!
                                             (let ([better
                                                    (with-view ([hp n -> heap] [cr n -> child-row])
                                                      (let ([va (bv-rowbuf-get cr fk-u)])
                                                        (bv-rowbuf-with-slab #:types (bool) cr
                                                          (lambda ([csl : (Ref Bytes)])
                                                            (vec-with-ref #:types (BvTopKEntry bool) hp 0
                                                              (lambda ([top : (Ref BvTopKEntry)])
                                                                (with-view ([tkc top -> key-cells] [tks top -> key-slab])
                                                                  (let ([vb (vec-with-slice #:types (BvCell BvCell) tkc
                                                                              (lambda ([s : (Ref (Slice BvCell m))] [m : u64])
                                                                                (if (> m 0) (slice-ref s 0) (bv-cell-null))))])
                                                                    (bv-topk-better-1key? va csl vb tks fdesc fnord fcoll))))
                                                              #f)))))])
                                               (if (not better)
                                                   (recur)
                                                   (let ([prc (if hpj
                                                                  (with-view #:mut ([prow n -> proj-row])
                                                                    (with-view ([dc n -> direct-col] [pr n -> projs] [cr n -> child-row])
                                                                      (bv-eval-project! dc pr (field n preserves-rowid) ctx cr prow)))
                                                                  0)])
                                                     (if (!= prc 0)
                                                         (BV_RC_ERROR)
                                                         (begin
                                                           (with-view #:mut ([ck n -> cand-keys])
                                                             (with-view ([cr n -> child-row])
                                                               (bv-rowbuf-reset! ck)
                                                               (bv-rowbuf-with-slab #:types (Unit) cr
                                                                 (lambda ([csl : (Ref Bytes)])
                                                                   (bv-cell-copy-into-row! ck 0 (bv-rowbuf-get cr fk-u) csl)))))
                                                           (with-view #:mut ([hp n -> heap])
                                                             (with-view ([prow n -> proj-row] [cr n -> child-row] [ck n -> cand-keys]
                                                                         [od n -> order-desc] [on n -> order-nulls] [oc n -> order-colls])
                                                               (let ([_ok (vec-with-mut #:types (BvTopKEntry i32) hp 0
                                                                            (lambda ([top : (Mut BvTopKEntry)])
                                                                              (if hpj
                                                                                  (bv-topk-overwrite-entry! top prow ck orig)
                                                                                  (bv-topk-overwrite-entry! top cr ck orig))
                                                                              0)
                                                                            0)])
                                                                 (bv-topk-sift-down! hp hlen 0 od on oc nob))))
                                                           (recur))))))))]
                                      [(and hpj konc)
                                       ;; General Filter-Before-Project path (multi-key or expression ORDER BY)
                                       (let ([krc (with-view #:mut ([ck n -> cand-keys])
                                                    (with-view ([ops n -> order-progs] [cr n -> child-row])
                                                      (bv-topk-eval-keys! ops ctx cr cr ck)))])
                                         (if (!= krc 0)
                                             (BV_RC_ERROR)
                                             (let ([hlen (with-view ([hp n -> heap]) (vec-len hp))])
                                               (if (< hlen cap)
                                                   (let ([prc (with-view #:mut ([prow n -> proj-row])
                                                                (with-view ([dc n -> direct-col] [pr n -> projs] [cr n -> child-row])
                                                                  (bv-eval-project! dc pr (field n preserves-rowid) ctx cr prow)))])
                                                     (if (!= prc 0)
                                                         (BV_RC_ERROR)
                                                         (begin
                                                           (let ([ent (with-view ([prow n -> proj-row] [ck n -> cand-keys])
                                                                        (bv-topk-make-entry prow ck orig))])
                                                             (with-view #:mut ([hp n -> heap])
                                                               (with-view ([od n -> order-desc] [on n -> order-nulls] [oc n -> order-colls])
                                                                 (vec-push! hp ent)
                                                                 (bv-topk-sift-up! hp hlen od on oc nob))))
                                                           (bv-ctx-buf-add! ctx 1)
                                                           (recur))))
                                                   (let ([better
                                                          (with-view ([hp n -> heap] [ck n -> cand-keys]
                                                                      [od n -> order-desc] [on n -> order-nulls] [oc n -> order-colls])
                                                            (vec-with-ref #:types (BvTopKEntry bool) hp 0
                                                              (lambda ([top : (Ref BvTopKEntry)])
                                                                (with-view ([cka ck -> cells] [ksa ck -> slab]
                                                                            [tkc top -> key-cells] [tks top -> key-slab])
                                                                  (< (bv-topk-cmp-keys cka ksa orig tkc tks (field top orig-idx)
                                                                                       od on oc nob)
                                                                     0)))
                                                              #f))])
                                                     (if (not better)
                                                         (recur)
                                                         (let ([prc (with-view #:mut ([prow n -> proj-row])
                                                                      (with-view ([dc n -> direct-col] [pr n -> projs] [cr n -> child-row])
                                                                        (bv-eval-project! dc pr (field n preserves-rowid) ctx cr prow)))])
                                                           (if (!= prc 0)
                                                               (BV_RC_ERROR)
                                                               (begin
                                                                 (with-view #:mut ([hp n -> heap])
                                                                   (with-view ([prow n -> proj-row] [ck n -> cand-keys]
                                                                               [od n -> order-desc] [on n -> order-nulls] [oc n -> order-colls])
                                                                     (let ([_ok (vec-with-mut #:types (BvTopKEntry i32) hp 0
                                                                                  (lambda ([top : (Mut BvTopKEntry)])
                                                                                    (bv-topk-overwrite-entry! top prow ck orig)
                                                                                    0)
                                                                                  0)])
                                                                       (bv-topk-sift-down! hp hlen 0 od on oc nob))))
                                                                 (recur))))))))))]
                                      [else
                                       ;; General path: Mode A (alias/positional ORDER BY -> proj first into `proj-row`)
                                       ;; or Mode B (`!has-projs` -> `child-row` IS output row!)
                                       (let ([prc (if hpj
                                                      (with-view #:mut ([prow n -> proj-row])
                                                        (with-view ([dc n -> direct-col] [pr n -> projs] [cr n -> child-row])
                                                          (bv-eval-project! dc pr (field n preserves-rowid) ctx cr prow)))
                                                      0)])
                                         (if (!= prc 0)
                                             (BV_RC_ERROR)
                                             (let ([krc (with-view #:mut ([ck n -> cand-keys])
                                                          (with-view ([ops n -> order-progs] [cr n -> child-row] [prow n -> proj-row])
                                                            (if hpj
                                                                (bv-topk-eval-keys! ops ctx prow cr ck)
                                                                (bv-topk-eval-keys! ops ctx cr cr ck))))])
                                               (if (!= krc 0)
                                                   (BV_RC_ERROR)
                                                   (let ([hlen (with-view ([hp n -> heap]) (vec-len hp))])
                                                     (if (< hlen cap)
                                                         (begin
                                                           (let ([ent (with-view ([prow n -> proj-row] [cr n -> child-row] [ck n -> cand-keys])
                                                                        (if hpj
                                                                            (bv-topk-make-entry prow ck orig)
                                                                            (bv-topk-make-entry cr ck orig)))])
                                                             (with-view #:mut ([hp n -> heap])
                                                               (with-view ([od n -> order-desc] [on n -> order-nulls] [oc n -> order-colls])
                                                                 (vec-push! hp ent)
                                                                 (bv-topk-sift-up! hp hlen od on oc nob))))
                                                           (bv-ctx-buf-add! ctx 1)
                                                           (recur))
                                                         (let ([better
                                                                (with-view ([hp n -> heap] [ck n -> cand-keys]
                                                                            [od n -> order-desc] [on n -> order-nulls] [oc n -> order-colls])
                                                                  (vec-with-ref #:types (BvTopKEntry bool) hp 0
                                                                    (lambda ([top : (Ref BvTopKEntry)])
                                                                      (with-view ([cka ck -> cells] [ksa ck -> slab]
                                                                                  [tkc top -> key-cells] [tks top -> key-slab])
                                                                        (< (bv-topk-cmp-keys cka ksa orig tkc tks (field top orig-idx)
                                                                                             od on oc nob)
                                                                           0)))
                                                                    #f))])
                                                           (when better
                                                             (with-view #:mut ([hp n -> heap])
                                                               (with-view ([prow n -> proj-row] [cr n -> child-row] [ck n -> cand-keys]
                                                                           [od n -> order-desc] [on n -> order-nulls] [oc n -> order-colls])
                                                                 (let ([_ok (vec-with-mut #:types (BvTopKEntry i32) hp 0
                                                                              (lambda ([top : (Mut BvTopKEntry)])
                                                                                (if hpj
                                                                                    (bv-topk-overwrite-entry! top prow ck orig)
                                                                                    (bv-topk-overwrite-entry! top cr ck orig))
                                                                                0)
                                                                              0)])
                                                                   (bv-topk-sift-down! hp hlen 0 od on oc nob)))))
                                                           (recur))))))))]))]))])))))])
             (if (!= build-rc 0)
                 build-rc
                 (let ([ep (field n emit-pos)]
                       [ee (field n emit-end)])
                   (if (< ep ee)
                       (begin
                         (with-view ([hp n -> heap])
                           (let ([_ok
                                  (vec-with-ref #:types (BvTopKEntry i32) hp ep
                                    (lambda ([ent : (Ref BvTopKEntry)])
                                      (bv-rowbuf-reset! out)
                                      (set-field! out rowid (field ent rowid))
                                      (set-field! out has-rowid (field ent has-rowid))
                                      (with-view ([rc ent -> row-cells] [rs ent -> row-slab])
                                        (vec-with-slice #:types (BvCell Unit) rc
                                          (lambda ([sa : (Ref (Slice BvCell sn))] [sn : u64])
                                            (for-index ([i sn])
                                              (bv-cell-copy-into-row! out i (slice-ref sa i) rs)))))
                                      0)
                                    0)])
                             (void)))
                         (set-field! n emit-pos (+ ep 1))
                         (bv-ctx-buf-sub! ctx 1)
                         (BV_RC_ROW))
                       (BV_RC_DONE)))))))

(define-fn (bv-union-all-next! [n : (Mut BvUnionAllState)]
                               [tx : (Mut TxState)]
                               [ctx : (Mut BvExecCtx)]
                               [out : (Mut BvRowBuf)]) -> i32 #:inline never
       (let ([nb (with-view ([brs n -> branches]) (vec-len brs))])
         (loop ()
           (let ([ci (field n cur-idx)])
             (if (>= ci nb)
                 (BV_RC_DONE)
                 (let ([rc (with-view #:mut ([brs n -> branches])
                             (vec-with-mut #:types (BvNode i32) brs ci
                               (lambda ([ch : (Mut BvNode)]) (bv-node-next! ch tx ctx out))
                               (BV_RC_DONE)))])
                   (if (= rc (BV_RC_DONE))
                       (begin (set-field! n cur-idx (+ ci 1)) (recur))
                       rc)))))))

(define-fn (bv-nlj-next! [n : (Mut BvNljState)]
                         [tx : (Mut TxState)]
                         [ctx : (Mut BvExecCtx)]
                         [out : (Mut BvRowBuf)]) -> i32 #:inline never
       (let ([lnc   (zext u64 (field n lnc))]
             [rnc   (zext u64 (field n rnc))]
             [jkind (field n join-kind)]
             [smask (field n skip-right-mask)]
             [klm   (field n keep-left)]
             [krm   (field n keep-right)])
         (loop ()
           (if (not (field n has-outer))
               (if (field n outer-eof)
                   (BV_RC_DONE)
                   (let ([orc (with-view #:mut ([lb n -> left] [orow n -> outer-row])
                                (let-view #:mut ([l (box-deref lb)])
                                  (bv-pull! l tx ctx orow #t)))])
                     (cond
                       [(= orc (BV_RC_DONE)) (set-field! n outer-eof #t) (BV_RC_DONE)]
                       [(!= orc (BV_RC_ROW)) orc]
                       [else
                        (set-field! n has-outer #t)
                        (set-field! n outer-matched #f)
                        (bv-ctx-buf-add! ctx 1)
                        (let ([rrc (if (field n inner-needs-rewind)
                                       (with-view #:mut ([rb n -> right])
                                         (let-view #:mut ([r (box-deref rb)])
                                           (bv-node-rewind! r tx ctx)))
                                       0)])
                          (set-field! n inner-needs-rewind #t)
                          (if (!= rrc 0) (BV_RC_ERROR) (recur)))])))
               (let ([irc (with-view #:mut ([rb n -> right] [irow n -> inner-row])
                            (let-view #:mut ([r (box-deref rb)])
                              (bv-pull! r tx ctx irow #t)))])
                 (cond
                   [(= irc (BV_RC_YIELD)) (BV_RC_YIELD)]
                   [(= irc (BV_RC_ERROR)) (BV_RC_ERROR)]
                   [(= irc (BV_RC_DONE))
                    (let ([pad (and (= jkind 2) (not (field n outer-matched)))])
                      (set-field! n has-outer #f)
                      (bv-ctx-buf-sub! ctx 1)
                      (if pad
                          (begin
                            (with-view ([orow n -> outer-row])
                              (bv-combine-left-null-pad! orow lnc rnc smask klm krm out))
                            (BV_RC_ROW))
                          (recur)))]
                   [else
                    ;; Check NATURAL / USING matches
                    (let ([nm (with-view ([ml n -> match-l]) (vec-len ml))])
                      (let ([m-ok
                             (if (= nm 0)
                                 #t
                                 (with-view ([ml n -> match-l] [mr n -> match-r] [mc n -> match-coll]
                                             [orow n -> outer-row] [irow n -> inner-row])
                                   (bv-rowbuf-with-slab #:types (bool) orow
                                     (lambda ([osl : (Ref Bytes)])
                                       (bv-rowbuf-with-slab #:types (bool) irow
                                         (lambda ([isl : (Ref Bytes)])
                                           (vec-with-slice #:types (u32 bool) ml
                                             (lambda ([mla : (Ref (Slice u32 mln))] [mln : u64])
                                               (vec-with-slice #:types (u32 bool) mr
                                                 (lambda ([mra : (Ref (Slice u32 mrn))] [mrn : u64])
                                                   (vec-with-slice #:types (u8 bool) mc
                                                     (lambda ([mca : (Ref (Slice u8 mcn))] [mcn : u64])
                                                       (let* ([m0  (bv-u64-min mln mrn)]
                                                              [lim (bv-u64-min nm m0)])
                                                         (loop ([m : u64 0]) #:invariant (<= m lim)
                                                           (if (< m lim)
                                                               (let* ([lv   (bv-rowbuf-get orow (zext u64 (slice-ref mla m)))]
                                                                      [rv0  (bv-rowbuf-get irow (zext u64 (slice-ref mra m)))]
                                                                      [rv   (if (or (= (field rv0 tag) 3) (= (field rv0 tag) 4))
                                                                                (BvCell (field rv0 tag) 3 0 0 (BvNum #:ival 0) (field rv0 off) (field rv0 len))
                                                                                rv0)]
                                                                      [coll (if (< m mcn) (slice-ref mca m) (trunc u8 0))])
                                                                 (if (or (= (field lv tag) 5) (= (field rv tag) 5)
                                                                         (!= (bv-cell-cmp lv rv coll osl osl osl isl) 0))
                                                                     #f
                                                                     (recur (+! m 1))))
                                                               #t)))))))))))))))])
                        (let ([ok : i32
                               (if (not m-ok)
                                   0
                                   (with-view ([preds n -> preds] [orow n -> outer-row] [irow n -> inner-row])
                                     (if (= (vec-len preds) 0)
                                         1
                                         (bv-rowbuf-with-slab #:types (i32) orow
                                           (lambda ([osl : (Ref Bytes)])
                                             (bv-rowbuf-with-slab #:types (i32) irow
                                               (lambda ([isl : (Ref Bytes)])
                                                 (with-view ([ocs orow -> cells] [ics irow -> cells])
                                                   (bv-eval-preds-2! preds ctx ocs osl 0 #f ics isl)))))))))])
                          (cond
                            [(< ok 0) (BV_RC_ERROR)]
                            [(> ok 0)
                             (set-field! n outer-matched #t)
                             (with-view ([orow n -> outer-row] [irow n -> inner-row])
                               (bv-combine-rows! orow lnc irow rnc smask klm krm out))
                             (BV_RC_ROW)]
                            [(bv-ctx-check-interrupt-tick! ctx) (BV_RC_ERROR)]
                            [(bv-ctx-budget-exhausted? ctx)     (BV_RC_YIELD)]
                            [else (recur)]))))]))))))

(define-fn (bv-pk-inlj-next! [n : (Mut BvPkInljState)]
                             [tx : (Mut TxState)]
                             [ctx : (Mut BvExecCtx)]
                             [out : (Mut BvRowBuf)]) -> i32 #:inline never
       (let ([lnc   (zext u64 (field n lnc))]
             [rnc   (zext u64 (field n rnc))]
             [jkind (field n join-kind)]
             [tid   (with-view ([tm n -> tm]) (field tm table-id))]
             [cmask (field n col-mask)]
             [klm   (field n keep-left)]
             [krm   (field n keep-right)]
             [aff-l (field n drv-aff-l)])
         (unless (field n fast-root-init)
           (set-field! n fast-root (tx-table-fast-root tx tid))
           (set-field! n fast-root-init #t))
         (loop ()
           (cond
             [(field n outer-eof) (BV_RC_DONE)]
             [(bv-ctx-check-interrupt-now! ctx) (BV_RC_ERROR)]
             [(bv-ctx-budget-exhausted? ctx)    (BV_RC_YIELD)]
             [else
              (let ([orc (with-view #:mut ([ob n -> outer] [orow n -> outer-row])
                           (let-view #:mut ([o (box-deref ob)])
                             (bv-pull! o tx ctx orow #t)))])
                (cond
                  [(= orc (BV_RC_DONE)) (set-field! n outer-eof #t) (BV_RC_DONE)]
                  [(!= orc (BV_RC_ROW)) orc]
                  [else
                   ;; Evaluate driving left key -> exact i64 PK
                   (let ([pk-res
                          (with-view ([dp n -> drv-prog] [orow n -> outer-row])
                            (let ([lv (bv-inlj-key! dp (field n drv-col) ctx orow)])
                              (if (!= (field ctx err-code) 0)
                                  (StrictIntRes #f -1)
                                  (if (= (field lv tag) 5)
                                      (StrictIntRes #f 0)
                                      (with-view #:mut ([est ctx -> eval-st])
                                        (with-view #:mut ([sc est -> scratch])
                                          (bv-rowbuf-with-slab #:types (StrictIntRes) orow
                                            (lambda ([osl : (Ref Bytes)])
                                              (with-view ([lsl dp -> lit-slab])
                                                (bv-cell-to-exact-pk lv aff-l sc osl lsl osl))))))))))])
                     (if (!= (field ctx err-code) 0)
                         (BV_RC_ERROR)
                         (let ([match-rc : i32
                                (if (not (field pk-res ok))
                                    0
                                    (let ([pk   (field pk-res val)]
                                          [sres (ScanResultBox 0 0)]) ; 0=miss, 1=matched, -1=err
                                      (set-field! ctx fullscan-steps (+ (field ctx fullscan-steps) 1))
                                      (bv-ctx-budget-consume! ctx 1)
                                      (let ([has-def (with-view ([tm n -> tm]) (field tm has-defaults))])
                                        (with-view #:mut ([irow n -> inner-row])
                                          (with-view ([fr n -> fast-root] [tm n -> tm] [orow n -> outer-row]
                                                      [pi n -> pushed-inner] [ep n -> extra-preds])
                                            (match fr
                                              [(SomeNode troot)
                                               (let ([_f (handle
                                                           (btree-get-span-untracked troot pk)
                                                           [(EmitValSpan buf off len)
                                                            (if (!= (bv-decode-private! tm pk buf off len cmask irow) 0)
                                                                (begin (set-field! ctx err-code 11) (set-field! sres rc -1))
                                                                (let ([m (if has-def
                                                                             (with-view ([s irow -> slab])
                                                                               (bv-inlj-finish-match! ctx orow lnc irow rnc s pk -1 klm krm pi ep out))
                                                                             (bv-inlj-finish-match! ctx orow lnc irow rnc buf pk -1 klm krm pi ep out))])
                                                                  (set-field! sres rc m)))])])
                                                 (field sres rc))]
                                              [(NoNode)
                                               (handle
                                                 (let ([_f (handle
                                                             (tx-get-span tx tid pk)
                                                             [(EmitValSpan buf off len)
                                                              (if (!= (bv-decode-table-row! tm pk buf off len cmask #t irow) 0)
                                                                  (begin (set-field! ctx err-code 11) (set-field! sres rc -1))
                                                                  (let ([m (with-view ([s irow -> slab])
                                                                             (bv-inlj-finish-match! ctx orow lnc irow rnc s pk -1 klm krm pi ep out))])
                                                                    (set-field! sres rc m)))])])
                                                   (if (bv-ctx-check-page-err! ctx) -1 (field sres rc)))
                                                 [(TableNotFound)
                                                  (set-field! ctx err-code 1)
                                                  -1])]))))))])
                           (cond
                             [(< match-rc 0) (BV_RC_ERROR)]
                             [(= match-rc 1) (BV_RC_ROW)]
                             [(= jkind 2)
                              (with-view ([orow n -> outer-row])
                                (bv-combine-left-null-pad! orow lnc rnc 0 klm krm out))
                              (BV_RC_ROW)]
                             [else (recur)]))))]))]))))

(define-fn (bv-idx-inlj-next! [n : (Mut BvIdxInljState)]
                              [tx : (Mut TxState)]
                              [ctx : (Mut BvExecCtx)]
                              [out : (Mut BvRowBuf)]) -> i32 #:inline never
       (let* ([lnc    (zext u64 (field n lnc))]
              [rnc    (zext u64 (field n rnc))]
              [jkind  (field n join-kind)]
              [is-cov (field n is-covering)]
              [cmask  (field n col-mask)]
              [klm    (field n keep-left)]
              [krm    (field n keep-right)]
              [drv-ci (field n drv-r-ci)]
              [drv-l  (field n drv-col)]
              [aff-l  (field n drv-aff-l)]
              [aff-r  (field n drv-aff-r)]
              [l-num  (bv-aff-is-num? aff-l)]
              [r-num  (bv-aff-is-num? aff-r)]
              [iid     (with-view ([im n -> im]) (field im index-id))]
              [without (with-view ([tm n -> tm]) (field tm without-rowid))]
              [is-cpk  (with-view ([im n -> im]) (field im is-clustered-pk))]
              [tid     (if (or is-cov is-cpk) 4294967295 (with-view ([tm n -> tm]) (field tm table-id)))]
              [coll0   (with-view ([im n -> im colls array-slice]) (slice-ref im 0))]
              [desc0   (!= (with-view ([im n -> im desc array-slice]) (slice-ref im 0)) 0)]
              [has-def (with-view ([tm n -> tm]) (field tm has-defaults))])
         (loop ()
           (cond
             ;; 1. Active inner index cursor for current outer_row -> pull next matching inner row!
             [(and (field n has-outer) (field n cur-active))
              (cond
                [(bv-ctx-check-interrupt-now! ctx) (BV_RC_ERROR)]
                [(bv-ctx-budget-exhausted? ctx)    (BV_RC_YIELD)]
                [else
                 (let ([sres (ScanResultBox (BV_RC_DONE) 0)])
                   (if is-cov
                       (let ([_g (with-view #:mut ([cr n -> cur] [irow n -> inner-row])
                                   (with-view ([tm n -> tm] [im n -> im] [orow n -> outer-row]
                                               [pi n -> pushed-inner] [ep n -> extra-preds])
                                     (handle
                                       (tx-index-cursor-scan-keys! cr)
                                       [(KScanKeySpan kbuf koff klen rid)
                                        (set-field! ctx fullscan-steps (+ (field ctx fullscan-steps) 1))
                                        (bv-ctx-budget-consume! ctx 1)
                                        (let ([drc (with-view #:mut ([est ctx -> eval-st])
                                                     (with-view #:mut ([sc est -> scratch])
                                                       (bv-read-covered! tx tm im rid kbuf koff klen cmask irow sc)))])
                                          (if (!= drc 0)
                                              (begin (set-field! ctx err-code 11) (set-field! sres rc (BV_RC_ERROR)) #f)
                                              (let* ([null-drv (and (>= drv-ci 0)
                                                                    (= (field (bv-rowbuf-get irow (zext u64 drv-ci)) tag) 5))]
                                                     [ok1 : i32 (if null-drv
                                                              0
                                                              (if (= (vec-len pi) 0)
                                                                  1
                                                                  (with-view ([ics irow -> cells] [isl irow -> slab])
                                                                    (bv-eval-preds-1! pi ctx ics isl rid (not without)))))]
                                                     [ok2 : i32 (if (<= ok1 0)
                                                              ok1
                                                              (if (= (vec-len ep) 0)
                                                                  1
                                                                  (bv-rowbuf-with-slab #:types (i32) orow
                                                                    (lambda ([osl : (Ref Bytes)])
                                                                      (with-view ([ocs orow -> cells]
                                                                                  [ics irow -> cells] [isl irow -> slab])
                                                                        (bv-eval-preds-2! ep ctx ocs osl 0 #f ics isl))))))])
                                                (cond
                                                  [(< ok2 0) (set-field! sres rc (BV_RC_ERROR)) #f]
                                                  [(> ok2 0)
                                                   (bv-combine-rows! orow lnc irow rnc 0 klm krm out)
                                                   (set-field! sres rc (BV_RC_ROW))
                                                   #f]
                                                  [(bv-ctx-check-interrupt-tick! ctx) (set-field! sres rc (BV_RC_ERROR)) #f]
                                                  [(bv-ctx-budget-exhausted? ctx)     (set-field! sres rc (BV_RC_YIELD)) #f]
                                                  [else #t]))))])))])
                         (void))
                       (handle
                         (let ([_g (with-view #:mut ([cr n -> cur] [irow n -> inner-row])
                                     (with-view ([tm n -> tm] [orow n -> outer-row]
                                                 [pi n -> pushed-inner] [ep n -> extra-preds])
                                       (if without
                                           (handle
                                             (if is-cpk
                                                 (tx-index-cursor-scan-kv! cr)
                                                 (tx-index-cursor-scan-clustered-rows! cr tx))
                                             [(KScanKvSpan _kb _ko _kl buf off len)
                                              (set-field! ctx fullscan-steps (+ (field ctx fullscan-steps) 1))
                                              (bv-ctx-budget-consume! ctx 1)
                                              (if (!= (bv-decode-private! tm 0 buf off len cmask irow) 0)
                                                  (begin (set-field! ctx err-code 11) (set-field! sres rc (BV_RC_ERROR)) #f)
                                                  (let ([m (if has-def
                                                               (with-view ([s irow -> slab])
                                                                 (bv-inlj-finish-match! ctx orow lnc irow rnc s 0 drv-ci klm krm pi ep out))
                                                               (bv-inlj-finish-match! ctx orow lnc irow rnc buf 0 drv-ci klm krm pi ep out))])
                                                    (cond
                                                      [(< m 0) (set-field! sres rc (BV_RC_ERROR)) #f]
                                                      [(> m 0) (set-field! sres rc (BV_RC_ROW)) #f]
                                                      [(bv-ctx-check-interrupt-tick! ctx) (set-field! sres rc (BV_RC_ERROR)) #f]
                                                      [(bv-ctx-budget-exhausted? ctx)     (set-field! sres rc (BV_RC_YIELD)) #f]
                                                      [else #t])))])
                                           (handle
                                             (tx-index-cursor-scan-rows! cr tx)
                                             [(ScanKvSpan k buf off len)
                                              (set-field! ctx fullscan-steps (+ (field ctx fullscan-steps) 1))
                                              (bv-ctx-budget-consume! ctx 1)
                                              (if (!= (bv-decode-private! tm k buf off len cmask irow) 0)
                                                  (begin (set-field! ctx err-code 11) (set-field! sres rc (BV_RC_ERROR)) #f)
                                                  (let ([m (if has-def
                                                               (with-view ([s irow -> slab])
                                                                 (bv-inlj-finish-match! ctx orow lnc irow rnc s k drv-ci klm krm pi ep out))
                                                               (bv-inlj-finish-match! ctx orow lnc irow rnc buf k drv-ci klm krm pi ep out))])
                                                    (cond
                                                      [(< m 0) (set-field! sres rc (BV_RC_ERROR)) #f]
                                                      [(> m 0) (set-field! sres rc (BV_RC_ROW)) #f]
                                                      [(bv-ctx-check-interrupt-tick! ctx) (set-field! sres rc (BV_RC_ERROR)) #f]
                                                      [(bv-ctx-budget-exhausted? ctx)     (set-field! sres rc (BV_RC_YIELD)) #f]
                                                      [else #t])))]))))])
                           (void))
                         [(TableNotFound)
                          (set-field! ctx err-code 1)
                          (set-field! sres rc (BV_RC_ERROR))]))
                   (if (bv-ctx-check-page-err! ctx)
                       (BV_RC_ERROR)
                       (let ([rc (field sres rc)])
                         (cond
                           [(= rc (BV_RC_ROW))
                            (set-field! n single-match (and is-cov (not without) (field ctx memo-enabled) (not (field n outer-matched))))
                            (set-field! n outer-matched #t)
                            (BV_RC_ROW)]
                           [(= rc (BV_RC_DONE))
                            ;; The cursor must be exhausted before publishing:
                            ;; a second match or an early reset cancels it.
                            (when (and (field n single-match) (field ctx memo-enabled)
                                       (with-view ([im n -> im]) (= (field im ncols) 1)))
                              (with-view #:mut ([memo ctx -> memo])
                                (with-view ([lo n -> lo-k] [ir n -> inner-row])
                                  (bv-probe-save! memo (field n probe-id) (field ir rowid) #t lo 0 0))))
                            (set-field! n single-match #f)
                            (set-field! n cur-active #f)
                            (recur)]
                           [else rc]))))])]

             ;; 2. Finish current outer_row (emit NULL pad if LEFT JOIN && !outer-matched)
             [(field n has-outer)
              (let ([pad (and (= jkind 2) (not (field n outer-matched)))])
                (set-field! n has-outer #f)
                (bv-ctx-buf-sub! ctx 1)
                (if pad
                    (begin
                      (with-view ([orow n -> outer-row])
                        (bv-combine-left-null-pad! orow lnc rnc 0 klm krm out))
                      (BV_RC_ROW))
                    (recur)))]

             ;; 3. Pull next outer row and seek index cursor
             [(field n outer-eof) (BV_RC_DONE)]
             [(bv-ctx-check-interrupt-now! ctx) (BV_RC_ERROR)]
             [(bv-ctx-budget-exhausted? ctx)    (BV_RC_YIELD)]
             [else
              (let ([orc (with-view #:mut ([ob n -> outer] [orow n -> outer-row])
                           (let-view #:mut ([o (box-deref ob)])
                             (bv-pull! o tx ctx orow #t)))])
                (cond
                  [(= orc (BV_RC_DONE)) (set-field! n outer-eof #t) (BV_RC_DONE)]
                  [(!= orc (BV_RC_ROW)) orc]
                  [else
                   ;; A caller may switch from a budgeted step to an ordinary
                   ;; one between seek and fetch. Do not publish an untracked
                   ;; result under the id of the preceding probe.
                   (set-field! n probe-id #xFFFFFFFFFFFFFFFF)
                   ;; Evaluate driving key, apply affinity if needed, encode lo-k / hi-k
                   (let* ([is-null
                          (with-view #:mut ([lok n -> lo-k] [hik n -> hi-k])
                            (with-view ([dp n -> drv-prog] [orow n -> outer-row])
                              (let ([lv (bv-inlj-key! dp drv-l ctx orow)])
                                (if (or (!= (field ctx err-code) 0) (= (field lv tag) 5))
                                    #t
                                    (begin
                                      (with-view #:mut ([est ctx -> eval-st])
                                        (with-view #:mut ([sc est -> scratch])
                                          (bv-rowbuf-with-slab #:types (Unit) orow
                                            (lambda ([osl : (Ref Bytes)])
                                              (with-view ([lsl dp -> lit-slab])
                                                (let ([pv (cond
                                                            [(and r-num (not l-num) (bv-aff-needs-conv? lv aff-r))
                                                             (bv-cell-apply-affinity! lv aff-r sc osl lsl osl)]
                                                            [(and (= aff-r 1) (= aff-l 5) (bv-aff-needs-conv? lv 1))
                                                             (bv-cell-apply-affinity! lv 1 sc osl lsl osl)]
                                                            [else lv])])
                                                  (bytes-clear! lok)
                                                  (bv-key-encode-cell! lok pv coll0 desc0 osl lsl sc osl)
                                                  (bytes-clear! hik)
                                                  (bytes-append! hik lok)
                                                  (bv-key-append-ff9! hik)))))))
                                      #f)))))]
                          [cached (if (and (not is-null) (not without) (field ctx memo-enabled))
                                      (bv-probe-replay! n tx ctx out)
                                      -1)])
                     (cond
                       [(!= (field ctx err-code) 0) (BV_RC_ERROR)]
                       [(or is-null (= cached 0))
                        (if (= jkind 2)
                            (begin
                              (with-view ([orow n -> outer-row])
                                (bv-combine-left-null-pad! orow lnc rnc 0 klm krm out))
                              (BV_RC_ROW))
                            (recur))]
                       [(= cached 1)
                        (set-field! ctx fullscan-steps (+ (field ctx fullscan-steps) 1))
                        (BV_RC_ROW)]
                       [(and (field n unique-probe) (not (field ctx has-budget)))
                        (let ([m (bv-inlj-probe-one! n tx ctx out)])
                          (cond
                            [(< m 0) (BV_RC_ERROR)]
                            [(= m 1) (BV_RC_ROW)]
                            [(= jkind 2)
                             (with-view ([orow n -> outer-row])
                               (bv-combine-left-null-pad! orow lnc rnc 0 klm krm out))
                             (BV_RC_ROW)]
                            [else (recur)]))]
                       [else
                        (let ([seek-ok
                               (if (not (field n cur-opened))
                                   (handle
                                     (let ([c (with-view ([lok n -> lo-k] [hik n -> hi-k])
                                                (tx-index-cursor-open tx iid tid lok hik 0 #f))])
                                       (set-field! n cur c)
                                       (set-field! n cur-opened #t)
                                       (not (bv-ctx-check-page-err! ctx)))
                                     [(TableNotFound)
                                      (set-field! ctx err-code 1)
                                      #f])
                                   (let ([id (if (field ctx memo-enabled) (field n probe-id) #xFFFFFFFFFFFFFFFF)])
                                     (with-view #:mut ([cr n -> cur])
                                       (with-view ([lok n -> lo-k] [hik n -> hi-k])
                                         (tx-index-cursor-reseek-id! cr tx iid lok hik 0 #f id)))
                                     (not (bv-ctx-check-page-err! ctx))))])
                          (if (not seek-ok)
                              (BV_RC_ERROR)
                              (if (not (with-view ([cr n -> cur]) (tx-index-cursor-valid? cr)))
                                  (begin
                                    (bv-ctx-budget-consume! ctx 1)
                                    (if (= jkind 2)
                                        (begin
                                          (with-view ([orow n -> outer-row])
                                            (bv-combine-left-null-pad! orow lnc rnc 0 klm krm out))
                                          (BV_RC_ROW))
                                        (recur)))
                                  (begin
                                    (set-field! n has-outer #t)
                                    (set-field! n outer-matched #f)
                                    (set-field! n cur-active #t)
                                    (bv-ctx-buf-add! ctx 1)
                                    (recur)))))]))]))]))))

(define-fn (bv-hash-join-next! [n : (Mut BvHashJoinState)]
                               [tx : (Mut TxState)]
                               [ctx : (Mut BvExecCtx)]
                               [out : (Mut BvRowBuf)]) -> i32 #:inline never
       (let* ([bir   (field n build-is-right)]
              [lnc   (zext u64 (field n lnc))]
              [rnc   (zext u64 (field n rnc))]
              [bnc   (if bir rnc lnc)]
              [klm   (field n keep-left)]
              [krm   (field n keep-right)]
              [kbm   (field n keep-build)]
              [jkind (field n join-kind)]
              [nequi (zext u64 (field n n-equi))]
              [fpc   (field n fast-probe-col)]
              [fpn   (field n fast-probe-norm)]
              [fal   (field n fast-aff-l)]
              [far   (field n fast-aff-r)]
              [fco   (field n fast-coll)])
         ;; Phase 1: Pull all rows from build child into flat `build-cells` / `build-slab`
         (let ([build-rc : i32
                (loop ()
                  (if (field n built)
                      0
                      (cond
                        [(bv-ctx-check-interrupt-now! ctx) (BV_RC_ERROR)]
                        [(bv-ctx-budget-exhausted? ctx)    (BV_RC_YIELD)]
                        [else
                         (let ([brc (if bir
                                        (with-view #:mut ([rb n -> right] [bt n -> build-tmp])
                                          (let-view #:mut ([r (box-deref rb)]) (bv-pull! r tx ctx bt #t)))
                                        (with-view #:mut ([lb n -> left] [bt n -> build-tmp])
                                          (let-view #:mut ([l (box-deref lb)]) (bv-pull! l tx ctx bt #t))))])
                           (cond
                             [(= brc (BV_RC_YIELD)) (BV_RC_YIELD)]
                             [(= brc (BV_RC_ERROR)) (BV_RC_ERROR)]
                             [(= brc (BV_RC_DONE))
                              (set-field! n built #t)
                              (if (!= (bv-hj-build-table! n ctx) 0) (BV_RC_ERROR) 0)]
                             [else
                              ;; Append build-tmp into flat build-cells / build-slab!
                              (with-view #:mut ([bcs n -> build-cells] [bsl n -> build-slab])
                                (with-view ([bt n -> build-tmp])
                                  (bv-rowbuf-with-slab #:types (Unit) bt
                                    (lambda ([tsl : (Ref Bytes)])
                                      (with-view ([tcs bt -> cells])
                                        (vec-with-slice #:types (BvCell Unit) tcs
                                          (lambda ([ta : (Ref (Slice BvCell tn))] [tn : u64])
                                            (let ([lim (bv-u64-min bnc tn)])
                                              (for-index ([k lim])
                                                (if (bv-col-kept? kbm k)
                                                    (let ([c (slice-ref ta k)])
                                                      (if (or (= (field c tag) 3) (= (field c tag) 4))
                                                          (let ([noff (bytes-append-sub-nul! bsl tsl (field c off) (field c len))])
                                                            (vec-push! bcs (BvCell (field c tag) 0 0 0 (BvNum #:ival 0) noff (field c len))))
                                                          (vec-push! bcs c)))
                                                    (vec-push! bcs (bv-cell-null))))))))))))
                              (set-field! n build-nrows (+ (field n build-nrows) 1))
                              (bv-ctx-buf-add! ctx 1)
                              (recur)]))])))])
           (cond
             [(!= build-rc 0) build-rc]
             [(and (= jkind 1) (not (field n ht-valid))) (BV_RC_DONE)]
             [else
              ;; Phase 2: Streaming probe (with fused pinned-leaf scan when inner 1-key direct probe over NTableScan)
              (let ([use-fused-probe
                     (and (= jkind 1) (= nequi 1) (>= fpc 0) (field n ht-valid)
                          (if bir
                              (with-view ([lb n -> left])
                                (let-view ([l (box-deref lb)])
                                  (match l
                                    [(NTableScan sb)
                                     (let-view ([s (box-deref sb)])
                                       (and (not (field s has-proj))
                                            (with-view ([tm s -> tm])
                                              (and (not (field tm has-defaults))
                                                   (not (field tm without-rowid))))))]
                                    [_ #f])))
                              (with-view ([rb n -> right])
                                (let-view ([r (box-deref rb)])
                                  (match r
                                    [(NTableScan sb)
                                     (let-view ([s (box-deref sb)])
                                       (and (not (field s has-proj))
                                            (with-view ([tm s -> tm])
                                              (and (not (field tm has-defaults))
                                                   (not (field tm without-rowid))))))]
                                    [_ #f])))))])
              (loop ()
                (if (not (field n has-probe))
                    (cond
                      [(field n probe-eof) (BV_RC_DONE)]
                      [(bv-ctx-check-interrupt-now! ctx) (BV_RC_ERROR)]
                      [(bv-ctx-budget-exhausted? ctx)    (BV_RC_YIELD)]
                      [use-fused-probe
                       (let* ([pb (if bir
                                      (replace-field! n left (box-new (NEmpty (BvEmptyState 0))))
                                      (replace-field! n right (box-new (NEmpty (BvEmptyState 0)))))]
                              [prc (let-view #:mut ([p (box-deref pb)])
                                     (match p
                                       [(NTableScan sb)
                                        (let-view #:mut ([s (box-deref sb)])
                                          (bv-hj-probe-scan-table! s n tx ctx))]
                                       [_ (BV_RC_DONE)]))])
                         (if bir (set-field! n left pb) (set-field! n right pb))
                         (cond
                           [(= prc (BV_RC_DONE)) (set-field! n probe-eof #t) (BV_RC_DONE)]
                           [(= prc (BV_RC_ROW)) (recur)]
                           [else prc]))]
                      [else
                       (let ([prc (if bir
                                      (with-view #:mut ([lb n -> left] [pr n -> probe-row])
                                        (let-view #:mut ([l (box-deref lb)]) (bv-pull! l tx ctx pr #t)))
                                      (with-view #:mut ([rb n -> right] [pr n -> probe-row])
                                        (let-view #:mut ([r (box-deref rb)]) (bv-pull! r tx ctx pr #t))))])
                         (cond
                           [(= prc (BV_RC_DONE)) (set-field! n probe-eof #t) (BV_RC_DONE)]
                           [(!= prc (BV_RC_ROW)) prc]
                           [else
                            (set-field! n has-probe #t)
                            (set-field! n probe-matched #f)
                            (set-field! n has-probe-keys #f)
                            (set-field! n bucket-idx -1)
                            (bv-ctx-buf-add! ctx 1)
                            (if (not (field n ht-valid))
                                (recur)
                                ;; Evaluate `nequi` probe keys & compute hash
                                (let ([pk-rc : i32
                                       (if (and (= nequi 1) (>= fpc 0))
                                           ;; Ultra-fast 1-key direct column probe path (e.g. V15 t.e = u.k2!)
                                           (let ([kc (with-view ([pr n -> probe-row]) (bv-rowbuf-get pr (zext u64 fpc)))])
                                             (if (= (field kc tag) 5)
                                                 2
                                                 (let ([h (if (and (= (field kc tag) 1) (!= fpn 1))
                                                              (begin
                                                                (with-view #:mut ([pk n -> probe-keys])
                                                                  (bv-rowbuf-set! pk 0 kc))
                                                                (bv-hash-mix64 (bitxor #x9E3779B97F4A7C15
                                                                                       (bv-hash-i64-canonical (field kc ival)))))
                                                              (begin
                                                                (with-view #:mut ([pk n -> probe-keys])
                                                                  (bv-rowbuf-reset! pk)
                                                                  (with-view ([pr n -> probe-row])
                                                                    (bv-rowbuf-with-slab #:types (Unit) pr
                                                                      (lambda ([psl : (Ref Bytes)])
                                                                        (bv-cell-copy-into-row! pk 0 kc psl)))))
                                                                (let ([kh (with-view #:mut ([est ctx -> eval-st])
                                                                            (with-view #:mut ([sc est -> scratch])
                                                                              (with-view ([pk n -> probe-keys])
                                                                                (with-view ([pksl pk -> slab])
                                                                                  (bytes-clear! sc)
                                                                                  (bv-cell-hash-norm (bv-rowbuf-get pk 0) fpn fco sc pksl pksl pksl)))))])
                                                                  (bv-hash-mix64 (bitxor #x9E3779B97F4A7C15 kh)))))])
                                                   (set-field! n has-probe-keys #t)
                                                   (set-field! n probe-hash h)
                                                   (let* ([nb  (field n nbuckets)]
                                                          [bkt (if (> nb 0) (bv-mask-idx h nb) 0)]
                                                          [hd0 (with-view ([hd n -> ht-head])
                                                                 (vec-with-slice #:types (i64 i64) hd
                                                                   (lambda ([s : (Ref (Slice i64 m))] [m : u64])
                                                                     (if (< bkt m) (slice-ref s bkt) -1))))])
                                                     (set-field! n bucket-idx hd0))
                                                   0)))
                                           (begin
                                             (with-view #:mut ([pk n -> probe-keys]) (bv-rowbuf-reset! pk))
                                             (loop ([k : u64 0] [h : u64 #x9E3779B97F4A7C15]) #:invariant (<= k nequi)
                                               (if (< k nequi)
                                                   (let ([step-st
                                                          (with-view #:mut ([pk n -> probe-keys])
                                                            (with-view ([pprogs n -> equi-probe-progs] [pr n -> probe-row])
                                                              (vec-with-ref #:types (BvExprProg i32) pprogs k
                                                                (lambda ([prog : (Ref BvExprProg)])
                                                                  (let ([v (bv-eval-one-1! prog ctx pr)])
                                                                    (if (!= (field ctx err-code) 0)
                                                                        -1
                                                                        (if (= (field v tag) 5)
                                                                            2
                                                                            (begin
                                                                              (let ([mat
                                                                                     (bv-rowbuf-with-slab #:types (BvCell) pr
                                                                                       (lambda ([psl : (Ref Bytes)])
                                                                                         (with-view ([lsl prog -> lit-slab]
                                                                                                     [est ctx -> eval-st])
                                                                                           (with-view ([sc est -> scratch])
                                                                                             (with-view #:mut ([pksl pk -> slab])
                                                                                               (bv-cell-materialize! v pksl psl lsl sc psl))))))])
                                                                                (bv-rowbuf-set! pk k mat))
                                                                              1)))))
                                                                2)))])
                                                     (cond
                                                       [(< step-st 0) -1]
                                                       [(= step-st 2) 2] ; NULL key -> no matches
                                                       [else
                                                        (let* ([na (with-view ([np-v n -> equi-norm-probe])
                                                                     (vec-with-slice #:types (u8 u8) np-v
                                                                       (lambda ([s : (Ref (Slice u8 m))] [m : u64])
                                                                         (if (< k m) (slice-ref s k) (trunc u8 0)))))]
                                                               [co (with-view ([cl-v n -> equi-coll])
                                                                     (vec-with-slice #:types (u8 u8) cl-v
                                                                       (lambda ([s : (Ref (Slice u8 m))] [m : u64])
                                                                         (if (< k m) (slice-ref s k) (trunc u8 0)))))]
                                                               [kc (with-view ([pk n -> probe-keys]) (bv-rowbuf-get pk k))]
                                                               [kh (with-view #:mut ([est ctx -> eval-st])
                                                                     (with-view #:mut ([sc est -> scratch])
                                                                       (with-view ([pksl n -> probe-keys slab])
                                                                         (bytes-clear! sc)
                                                                         (bv-cell-hash-norm kc na co sc pksl pksl pksl))))])
                                                          (recur (+! k 1) (bv-hash-mix64 (bitxor h kh))))]))
                                                   (begin
                                                     (set-field! n has-probe-keys #t)
                                                     (set-field! n probe-hash h)
                                                     (let* ([nb  (field n nbuckets)]
                                                            [bkt (if (> nb 0) (bv-mask-idx h nb) 0)]
                                                            [hd0 (with-view ([hd n -> ht-head])
                                                                   (vec-with-slice #:types (i64 i64) hd
                                                                     (lambda ([s : (Ref (Slice i64 m))] [m : u64])
                                                                       (if (< bkt m) (slice-ref s bkt) -1))))])
                                                       (set-field! n bucket-idx hd0))
                                                     0)))))])
                                  (if (< pk-rc 0)
                                      (begin
                                        (set-field! n has-probe #f)
                                        (bv-ctx-buf-sub! ctx 1)
                                        (BV_RC_ERROR))
                                      (recur))))]))])
                    ;; Walk saved bucket chain for current probe row
                    (let ([bidx (field n bucket-idx)])
                      (if (>= bidx 0)
                          (let* ([br (zext u64 bidx)]
                                 [nxt (with-view ([nx n -> ht-next])
                                        (vec-with-slice #:types (i64 i64) nx
                                          (lambda ([s : (Ref (Slice i64 m))] [m : u64])
                                            (if (< br m) (slice-ref s br) -1))))]
                                 [bh  (with-view ([hs n -> ht-hashes])
                                        (vec-with-slice #:types (u64 u64) hs
                                          (lambda ([s : (Ref (Slice u64 m))] [m : u64])
                                            (if (< br m) (slice-ref s br) 0))))])
                            (set-field! n bucket-idx nxt)
                            (if (!= bh (field n probe-hash))
                                (recur)
                                ;; Verify exact equi-key match with SQLite affinity & collation
                                (let ([eq-ok
                                       (if (= nequi 1)
                                           (with-view ([hks n -> ht-keys] [hksl n -> ht-key-slab] [pks n -> probe-keys])
                                             (let ([bk0 (vec-with-slice #:types (BvCell BvCell) hks
                                                          (lambda ([s : (Ref (Slice BvCell m))] [m : u64])
                                                            (if (< br m) (slice-ref s br) (bv-cell-null))))]
                                                   [pk0 (bv-rowbuf-get pks 0)])
                                               (if (and (= (field pk0 tag) 1) (= (field bk0 tag) 1)
                                                        (!= fal 1) (!= far 1))
                                                   (= (field pk0 ival) (field bk0 ival))
                                                   (let ([bk (if (or (= (field bk0 tag) 3) (= (field bk0 tag) 4))
                                                                 (BvCell (field bk0 tag) 3 0 0 (BvNum #:ival 0) (field bk0 off) (field bk0 len))
                                                                 bk0)])
                                                     (let ([lk (if bir pk0 bk)]
                                                           [rk (if bir bk pk0)])
                                                       (with-view ([pksl pks -> slab])
                                                         (with-view #:mut ([est ctx -> eval-st])
                                                           (with-view #:mut ([sc est -> scratch])
                                                             (bytes-clear! sc)
                                                             (= (bv-cell-cmp-aff lk fal rk far fco sc pksl pksl hksl) 0)))))))))
                                           (with-view ([hks n -> ht-keys] [hksl n -> ht-key-slab]
                                                       [pks n -> probe-keys]
                                                       [al-v n -> equi-aff-l] [ar-v n -> equi-aff-r] [cl-v n -> equi-coll])
                                             (with-view ([pksl pks -> slab])
                                               (with-view #:mut ([est ctx -> eval-st])
                                                 (with-view #:mut ([sc est -> scratch])
                                                   (loop ([k : u64 0]) #:invariant (<= k nequi)
                                                     (if (< k nequi)
                                                         (let* ([bk0 (vec-with-slice #:types (BvCell BvCell) hks
                                                                       (lambda ([s : (Ref (Slice BvCell m))] [m : u64])
                                                                         (let ([idx (+ (* br nequi) k)])
                                                                           (if (< idx m) (slice-ref s idx) (bv-cell-null)))))]
                                                                [pk0 (bv-rowbuf-get pks k)]
                                                                ;; slab-id=0 => pksl, slab-id=3 => hksl!
                                                                [bk  (if (or (= (field bk0 tag) 3) (= (field bk0 tag) 4))
                                                                         (BvCell (field bk0 tag) 3 0 0 (BvNum #:ival 0) (field bk0 off) (field bk0 len))
                                                                         bk0)]
                                                                [al  (vec-with-slice #:types (u8 u8) al-v
                                                                       (lambda ([s : (Ref (Slice u8 m))] [m : u64])
                                                                         (if (< k m) (slice-ref s k) (trunc u8 0))))]
                                                                [ar  (vec-with-slice #:types (u8 u8) ar-v
                                                                       (lambda ([s : (Ref (Slice u8 m))] [m : u64])
                                                                         (if (< k m) (slice-ref s k) (trunc u8 0))))]
                                                                [co  (vec-with-slice #:types (u8 u8) cl-v
                                                                       (lambda ([s : (Ref (Slice u8 m))] [m : u64])
                                                                         (if (< k m) (slice-ref s k) (trunc u8 0))))]
                                                                [lk  (if bir pk0 bk)]
                                                                [rk  (if bir bk pk0)])
                                                           (bytes-clear! sc)
                                                           (if (= (bv-cell-cmp-aff lk al rk ar co sc pksl pksl hksl) 0)
                                                               (recur (+! k 1))
                                                               #f))
                                                         #t)))))))])
                                  (let ([res-ok : i32
                                         (if (not eq-ok)
                                             0
                                             (let ([nsr (with-view ([sr n -> step-res]) (vec-len sr))])
                                               (if (= nsr 0)
                                                   1
                                                   (begin
                                                     (with-view #:mut ([btmp n -> build-tmp])
                                                       (with-view ([bcs n -> build-cells])
                                                         (bv-hj-load-build-cells! bcs br bnc btmp)))
                                                     (with-view ([sr n -> step-res] [pr n -> probe-row]
                                                                 [btmp n -> build-tmp] [bsl n -> build-slab])
                                                       (bv-rowbuf-with-slab #:types (i32) pr
                                                         (lambda ([psl : (Ref Bytes)])
                                                           (with-view ([pcs pr -> cells] [btcs btmp -> cells])
                                                             (if bir
                                                                 (bv-eval-preds-2! sr ctx pcs psl 0 #f btcs bsl)
                                                                 (bv-eval-preds-2! sr ctx btcs bsl 0 #f pcs psl))))))))))])
                                    (cond
                                      [(< res-ok 0) (BV_RC_ERROR)]
                                      [(> res-ok 0)
                                       (set-field! n probe-matched #t)
                                       (with-view ([pr n -> probe-row] [bcs n -> build-cells] [bsl n -> build-slab])
                                         (bv-hj-emit-match! bir lnc rnc klm krm pr bcs bsl br out))
                                       (BV_RC_ROW)]
                                      [else
                                       (bv-ctx-budget-consume! ctx 1)
                                       (cond
                                         [(bv-ctx-check-interrupt-tick! ctx) (BV_RC_ERROR)]
                                         [(bv-ctx-budget-exhausted? ctx)     (BV_RC_YIELD)]
                                         [else (recur)])])))))
                          ;; Bucket exhausted -> emit LEFT pad if unmatched, else pull next probe row
                          (let ([pad (and (= jkind 2) (not (field n probe-matched)))])
                            (set-field! n has-probe #f)
                            (set-field! n has-probe-keys #f)
                            (bv-ctx-buf-sub! ctx 1)
                            (if pad
                                (begin
                                  (with-view ([pr n -> probe-row])
                                    (bv-combine-left-null-pad! pr lnc rnc 0 klm krm out))
                                  (BV_RC_ROW))
                                (recur)))))))) ]))))

(define-fn (bv-agg-next! [n : (Mut BvAggState)]
                         [tx : (Mut TxState)]
                         [ctx : (Mut BvExecCtx)]
                         [out : (Mut BvRowBuf)]) -> i32 #:inline never
       ;; Phase 1: Consume all child rows into aggregate accumulators (with fused TableScan fast path!)
       (let* ([use-fused
               (and (not (field n built))
                    (with-view ([chb n -> child])
                      (let-view ([ch (box-deref chb)])
                        (match ch
                          [(NTableScan sb)
                           (let-view ([s (box-deref sb)])
                             (and (not (field s has-proj))
                                  (with-view ([tm s -> tm])
                                    (and (not (field tm has-defaults))
                                         (not (field tm without-rowid))))))]
                          [_ #f]))))]
              [build-rc : i32
               (if use-fused
                   (let* ([chb (replace-field! n child (box-new (NEmpty (BvEmptyState 0))))]
                          [src (let-view #:mut ([ch (box-deref chb)])
                                 (match ch
                                   [(NTableScan sb)
                                    (let-view #:mut ([s (box-deref sb)])
                                      (bv-agg-scan-table! s n tx ctx))]
                                   [_ (BV_RC_DONE)]))])
                     (set-field! n child chb)
                     (cond
                       [(= src (BV_RC_YIELD)) (BV_RC_YIELD)]
                       [(= src (BV_RC_ERROR)) (BV_RC_ERROR)]
                       [else
                        (when (and (= (field n n-group-by) 0) (= (field n n-groups) 0))
                          (let ([na (zext u64 (field n n-aggs))])
                            (with-view #:mut ([slots n -> agg-slots])
                              (for-index ([_a na]) (vec-push! slots (bv-agg-slot-new)))))
                          (set-field! n n-groups 1)
                          (bv-ctx-buf-add! ctx 1))
                        (set-field! n built #t)
                        (set-field! n emit-pos 0)
                        0]))
                   (loop ()
                (if (field n built)
                    0
                    (cond
                      [(bv-ctx-check-interrupt-now! ctx) (BV_RC_ERROR)]
                      [(bv-ctx-budget-exhausted? ctx)    (BV_RC_YIELD)]
                      [else
                       (let ([rc (with-view #:mut ([chb n -> child] [cr n -> child-row])
                                   (let-view #:mut ([ch (box-deref chb)])
                                     (bv-node-next! ch tx ctx cr)))])
                         (cond
                           [(= rc (BV_RC_YIELD)) (BV_RC_YIELD)]
                           [(= rc (BV_RC_ERROR)) (BV_RC_ERROR)]
                           [(= rc (BV_RC_DONE))
                            ;; Ungrouped empty input still produces 1 aggregate row (unless HAVING rejects)
                            (when (and (= (field n n-group-by) 0) (= (field n n-groups) 0))
                              (let ([na (zext u64 (field n n-aggs))])
                                (with-view #:mut ([slots n -> agg-slots])
                                  (for-index ([_a na]) (vec-push! slots (bv-agg-slot-new)))))
                              (set-field! n n-groups 1)
                              (bv-ctx-buf-add! ctx 1))
                            (set-field! n built #t)
                            (set-field! n emit-pos 0)
                            0]
                           [else
                            (if (!= (bv-agg-ingest-row! n ctx) 0)
                                (BV_RC_ERROR)
                                (recur))]))]))))])
         (if (!= build-rc 0)
             build-rc
             ;; Phase 2: Stream finished groups through optional HAVING & output projections
             (loop ()
               (let ([ep (field n emit-pos)]
                     [ng (field n n-groups)])
                 (if (>= ep ng)
                     (BV_RC_DONE)
                     (let ([erc (bv-agg-emit-group! n ep ctx out)])
                       (set-field! n emit-pos (+ ep 1))
                       (bv-ctx-buf-sub! ctx 1)
                       (cond
                         [(< erc 0) (BV_RC_ERROR)]
                         [(> erc 0) (BV_RC_ROW)]
                         [(bv-ctx-check-interrupt-tick! ctx) (BV_RC_ERROR)]
                         [(bv-ctx-budget-exhausted? ctx)     (BV_RC_YIELD)]
                         [else (recur)]))))))))

(define-fn (bv-node-next-other! [node : (Mut BvNode)]
                                [tx : (Mut TxState)]
                                [ctx : (Mut BvExecCtx)]
                                [out : (Mut BvRowBuf)]) -> i32 #:inline never
  (match node
    [(NEmpty _)       (BV_RC_DONE)]
    [(NTableScan _)   (BV_RC_ERROR)] ; handled in bv-pull!
    [(NIdxScan _)     (BV_RC_ERROR)]
    [(NPkPoint b)     (let-view #:mut ([n (box-deref b)]) (bv-pk-point-next! n tx ctx out))]
    [(NInListScan b)  (let-view #:mut ([n (box-deref b)]) (bv-in-list-next! n tx ctx out))]
    [(NOrUnionScan b) (let-view #:mut ([n (box-deref b)]) (bv-or-union-next! n tx ctx out))]
    [(NLooseSkip b)   (let-view #:mut ([n (box-deref b)]) (bv-loose-skip-next! n tx ctx out))]
    [(NFilter b)      (let-view #:mut ([n (box-deref b)]) (bv-filter-next! n tx ctx out))]
    [(NRemapCols b)   (let-view #:mut ([n (box-deref b)]) (bv-remap-cols-next! n tx ctx out))]
    [(NProject b)     (let-view #:mut ([n (box-deref b)]) (bv-project-next! n tx ctx out))]
    [(NLimitOffset b) (let-view #:mut ([n (box-deref b)]) (bv-limit-offset-next! n tx ctx out))]
    [(NDistinct b)    (let-view #:mut ([n (box-deref b)]) (bv-distinct-next! n tx ctx out))]
    [(NTopK b)        (let-view #:mut ([n (box-deref b)]) (bv-topk-next! n tx ctx out))]
    [(NUnionAll b)    (let-view #:mut ([n (box-deref b)]) (bv-union-all-next! n tx ctx out))]
    [(NNlj b)         (let-view #:mut ([n (box-deref b)]) (bv-nlj-next! n tx ctx out))]
    [(NPkInlj b)      (let-view #:mut ([n (box-deref b)]) (bv-pk-inlj-next! n tx ctx out))]
    [(NIdxInlj b)     (let-view #:mut ([n (box-deref b)]) (bv-idx-inlj-next! n tx ctx out))]
    [(NHashJoin b)    (let-view #:mut ([n (box-deref b)]) (bv-hash-join-next! n tx ctx out))]
    [(NConstRows b)   (let-view #:mut ([n (box-deref b)]) (bv-const-rows-next! n ctx out))]
    [(NAgg b)         (let-view #:mut ([n (box-deref b)]) (bv-agg-next! n tx ctx out))]))

;; ============================================================================
;; 9. Top-Level Plan Step and Range Rebinding
;; ============================================================================

;; The checked stream has installed new bounds in the driving scan.
;; Rewind through the ordinary SSI read and page-error checks.
(define-fn (bv-plan-rewind-index! [plan : (Mut BvPlan)] [tx : (Mut TxState)]) -> i32
  (with-view #:mut ([ctx plan -> ctx] [rt plan -> root])
    (set-field! ctx peak-buf-rows 0)
    (set-field! ctx live-buf-rows 0)
    (set-field! ctx rebinds (+ (field ctx rebinds) 1))
    (set-field! ctx err-code 0)
    (if (= (bv-node-rewind! rt tx ctx) 0) 0 (field ctx err-code))))

(define-fn (bv-plan-step! [plan : (Mut BvPlan)]
                          [tx : (Mut TxState)]
                          [interrupt-ptr : (Ptr u8)]
                          [scan-budget : u64]
                          [has-budget : bool] [memo-ok : bool]) -> BvStepMeta
  (with-view #:mut ([ctx plan -> ctx]
                    [rt  plan -> root]
                    [out plan -> out-row])
    (set-field! ctx interrupt-ptr interrupt-ptr)
    (set-field! ctx is-cow (tx-is-cow? tx))
    (set-field! ctx has-budget has-budget)
    ;; Only amortize a memo on frequently rebound plans. Keep cooperative
    ;; execution on the resumable cursor path so its work budget is exact.
    (set-field! ctx memo-enabled (and memo-ok (not has-budget) (>= (field ctx rebinds) 16)))
    (set-field! ctx scans-remaining (if has-budget (if (> scan-budget 0) scan-budget 1) #xFFFFFFFFFFFFFFFF))
    (set-field! ctx fullscan-steps 0)
    (set-field! ctx sort-count 0)
    (set-field! ctx err-code 0)
    (if (bv-ctx-check-interrupt-now! ctx)
        (begin
          (bv-rowbuf-unpin! out)
          (BvStepMeta (BV_RC_ERROR) 9 0 0 (field ctx live-buf-rows) (field ctx peak-buf-rows) 0 #f))
        (let ([rc (bv-node-next! rt tx ctx out)])
          (if (= rc (BV_RC_ROW))
              (when (< (field ctx peak-buf-rows) 1)
                (set-field! ctx peak-buf-rows 1))
              (bv-rowbuf-unpin! out))
          (BvStepMeta rc
                      (field ctx err-code)
                      (field ctx fullscan-steps)
                      (field ctx sort-count)
                      (field ctx live-buf-rows)
                      (field ctx peak-buf-rows)
                      (field out rowid)
                      (field out has-rowid))))))
