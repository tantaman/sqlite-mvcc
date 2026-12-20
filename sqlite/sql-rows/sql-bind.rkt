#lang bedrock

;; A single snapshot supplies column affinities and ALTER defaults to
;; query plans, write cursors, reductions and DDL replay. Callers borrow
;; only the logical payload, excluding the catalog's trailing NUL.
(require bedrock/std/vec bedrock/std/cstring "../common/bytes.rkt" "../sql-core/sql-table.rkt"
         (only-in "../sql-core/sql-results.rkt" SqlResultCell sql-cell-bytes)
         (only-in "../grammar/sql-parser-ast.rkt" GEN_NONE SQLITE_INTEGER)
         "../storage/mvcc.rkt" "../sql-core/sql-index.rkt"
         (only-in "../format/format.rkt" Corrupt)
         (only-in "../runtime/volcano-expr.rkt" BvTableMeta BvIdxMeta bv-idx-meta-empty bv-rowbuf-new)
         (only-in "sql-write-scan.rkt" sql-write-table-new sql-write-point!)
         (only-in "sql-write-index.rkt" sql-index-key)
         (only-in "../sql-core/sql-plan-meta.rkt" sql-plan-add-column-sub!)
         (only-in "../sql-core/sql-plan.rkt" SqlPlan sql-plan-table!)
         (only-in "../sql-core/sql-aggregate.rkt" SqlAggregates sql-aggs-default!)
         (only-in "sql-write-batch.rkt" SqlWriteBatch sql-batch-default!)
         (only-in "../sql-core/sql-tree.rkt" SqlUpsert)
         (only-in "sql-write-check.rkt" SqlWriteConflicts sql-conflicts-count
                  sql-conflict-next! sql-conflict-next-pk!)
         "sql-write-target.rkt")
(provide sql-compile-source! sql-legacy-index? sql-bind-fields! sql-bind-clustered!
         sql-bind-aggregate! sql-bind-batch!
         sql-bind-targets! sql-bind-names! sql-upsert-next! sql-upsert-next-pk!)

(define-fn (visit-fields [t : (Ref SqlTable)]
                         [f : (Fn ([i : u64] [c : (Ref SqlField)] [d : (Ref SqlResultCell)]
                                   [s : (Ref (Slice u8 n))] [n : u64]) -> bool)]) -> bool
  (with-view ([cols t -> cols])
    (let ([width (vec-len cols)])
      (loop ([i : u64 0])
        (or (>= i width)
            (and (vec-with-ref cols i
                   (lambda (c)
                     (with-view ([d c -> default-val])
                       (let-view ([(s n) (sql-cell-bytes d)]) (f i c d s n)))) #f)
                 (recur (+ i 1))))))))

(define-fn (sql-bind-clustered! [out : (Mut BvTableMeta)] [cid : i32]) -> Unit
  (set-field! out clustered-idx-id cid))

(define-fn (sql-bind-fields! [out : (Mut BvTableMeta)] [t : (Ref SqlTable)]) -> bool
  (let ([ok (visit-fields t
              (lambda (i c d s n)
                (sql-plan-add-column-sub! out (field c affinity) (field c collation)
                                          (field d tag) (field d subtype) (field d i) (field d f) s n)))])
    (when ok
      (with-view ([layout t -> layout] [cols t -> cols])
        (let ([without (!= (field layout without-rowid) 0)]
              [npk (min (zext u64 (field layout n-pk-cols)) 16)])
          (set-field! out without-rowid without)
          (set-field! out n-pk-cols (trunc u32 npk))
          (for-index ([k npk])
            (let* ([ci (array-ref (field layout pk-cols) k)]
                   [explicit (!= (array-ref (field layout pk-has-explicit-coll) k) 0)]
                   [coll (if explicit
                             (array-ref (field layout pk-colls) k)
                             (if (>= ci 0)
                                 (vec-with-ref cols (zext u64 ci) (lambda (c) (field c collation)) 0)
                                 0))])
              (array-set! (field out pk-cols) k ci)
              (array-set! (field out pk-colls) k coll)
              (array-set! (field out pk-desc) k (array-ref (field layout pk-desc) k)))))))
    ok))

;; Compiled expressions cannot invoke a connection-local comparator.
(define-fn (sql-compile-source! [plan : (Mut SqlPlan)] [id : i32] [tm : (Ref SqlTable)]) -> bool
  (and (not (field tm has-custom))
       (sql-plan-table! plan id (with-view ([layout tm -> layout]) (field layout int-pk-col)))
       (with-view #:mut ([out plan -> table]) (sql-bind-fields! out tm))))

(define-fn (sql-bind-aggregate! [out : (Mut SqlAggregates)] [t : (Ref SqlTable)]) -> Unit
  (ignore
    (visit-fields t
      (lambda (i c d s n)
        (when (field c has-default)
          (sql-aggs-default! out (trunc i32 i) (field d tag) (field d subtype) (field d i) (field d f) s n))
        #t))))

(define-fn (sql-bind-batch! [out : (Mut SqlWriteBatch)] [slot : u64] [t : (Ref SqlTable)]) -> bool
  (visit-fields t
    (lambda (i c d s n)
      (or (not (field c has-default))
          (sql-batch-default! out slot i (field d tag) (field d i) (field d f) s n)))))

(define-fn (sql-bind-targets! [out : (Mut SqlWriteTargets)] [t : (Ref SqlTable)]
                              [ids : (Ref (Slice i32 n))] [n : u64] [implicit : bool]) -> i32
  (with-view ([cols t -> cols] [layout t -> layout])
    (let-view ([(fields width) (vec-slice cols)])
      (if (> width 64) 3
          (let ([meta (array-repeat (SqlTargetMeta 0 0 #f #f #f) 64)])
            (for-index ([i width])
              (let-view ([c (slice-at fields i)])
                (array-set! meta i
                  (SqlTargetMeta (field c affinity) (field c strict-type)
                                 (!= (field c gen-kind) GEN_NONE) (field c not-null)
                                 (and (field c has-default)
                                      (with-view ([v c -> default-val])
                                        (= (field v tag) SQLITE_INTEGER)))))))
            (let-view ([all (array-slice meta)] [used (sub-slice all 0 width)])
              (let ([rc (sql-write-targets! out used width (field layout int-pk-col)
                                            (!= (field layout is-strict) 0) ids n implicit)])
                (when (and (= rc 0) (!= (field layout without-rowid) 0))
                  (let ([npk (min (zext u64 (field layout n-pk-cols)) 16)]
                        [mask (field out mask)])
                    (var [pkm : u64 0])
                    (for-index ([k npk])
                      (let ([ci (array-ref (field layout pk-cols) k)])
                        (when (and (>= ci 0) (< ci 64))
                          (set! pkm (bitor pkm (shl (zext u64 1) (zext u64 ci)))))))
                    (set-field! out changes-pk (!= (bitand mask pkm) 0))))
                rc)))))))

(define-fn (resolve-columns! [t : (Ref SqlTable)] [names : (Ref (Slice CString n))] [n : u64]
                             [ids : (Mut (Array i32 64))]) -> Unit
  #:requires (<= n 64)
  (for-index ([i n])
    (let-view ([name (slice-at names i)])
      (array-set! ids i
        (if (cstring-null? name) -1
            (let-view ([(s m) (cstring-view name)]) (sql-table-column t s m)))))))

;; The first rejected name and its canonical column (if found) are
;; retained for the statement diagnostics. No names outlive this call.
(define-fn (sql-bind-names! [out : (Mut SqlWriteTargets)] [t : (Ref SqlTable)]
                            [names : (Ref (Slice CString n))] [n : u64] [insert : bool]
                            [rejected : (Mut i32)]) -> i32
  (mut-set! rejected -1)
  (when (> n 64) (return 3))
  (let ([ids (array-repeat (trunc i32 -1) 64)])
    (resolve-columns! t names n ids)
    (let-view ([all (array-slice ids)] [used (sub-slice all 0 n)])
      (let ([rc (sql-bind-targets! out t used n (and insert (= n 0)))])
        (when (= rc 2)
          (let ([pos (field out count)])
            (when (>= pos n) (return 3))
            (mut-set! rejected (slice-ref used pos))))
        rc))))

;; Resolve each ON CONFLICT target in declaration order. The caller
;; evaluates an optional WHERE on a private statement tree between
;; calls, resuming the matching clause at the next candidate.
(define-fn (sql-upsert-next-pk! [hits : (Ref SqlWriteConflicts)] [t : (Ref SqlTable)]
                                [clauses : (Ref (Slice SqlUpsert count))] [count : u64]
                                [which : (Mut u64)] [cursor : (Mut u64)]
                                [id : (Mut i64)] [out-pk : (Mut Bytes)]) -> bool
  (when (= (sql-conflicts-count hits) 0) (return #f))
  (let ([ids (array-repeat (trunc i32 -1) 64)])
    (loop ([i : u64 (deref which)])
      (when (>= i count) (mut-set! which count) (return #f))
      (if (let-view ([clause (slice-at clauses i)])
            (with-view ([target clause -> target-cols])
              (let-view ([(names n) (boxed-slice-view target)])
                (and (<= n 16)
                     (begin
                       (resolve-columns! t names n ids)
                       (let-view ([all (array-slice ids)] [used (sub-slice all 0 n)])
                         (sql-conflict-next-pk! hits used n cursor id out-pk)))))))
          (begin (mut-set! which i) #t)
          (begin (mut-set! cursor 0) (recur (+! i 1)))))))

(define-fn (sql-upsert-next! [hits : (Ref SqlWriteConflicts)] [t : (Ref SqlTable)]
                             [clauses : (Ref (Slice SqlUpsert count))] [count : u64]
                             [which : (Mut u64)] [cursor : (Mut u64)] [id : (Mut i64)]) -> bool
  (let ([dummy (bytes-empty)])
    (sql-upsert-next-pk! hits t clauses count which cursor id dummy)))

;; Before long identifiers were stored in full, implicit indexes could
;; collide in a 255-byte slot. Autocommit kept the first definition and
;; staged DDL kept the last. Use one pinned read snapshot to distinguish
;; them without writing the database. Ordinary catalogs skip this path.
(define-fn (legacy-key [x : (Ref SqlIndex)]) -> BvIdxMeta
  (let ([im (bv-idx-meta-empty)])
    (set-field! im ncols (zext u32 (field x ncols)))
    (set-field! im col-idxs (field x col-idxs))
    (set-field! im colls (field x colls))
    im))

(define-fn (sql-legacy-index? [eng : (Ref DbEngine)] [tid : u32] [t : (Ref SqlTable)]
                              [prior : (Ref SqlIndex)] [next : (Ref SqlIndex)] [ver : u64]) -> bool
  (let* ([iid (field next engine-idx-id)]
         [tm (sql-write-table-new tid (field (field t layout) int-pk-col))])
    (when (or (< iid 0) (!= iid (field prior engine-idx-id)) (not (sql-bind-fields! tm t)))
      (return #f))
    (let ([tx (tx-begin eng #t)] [lo (bytes-empty)] [hi (bytes-empty)]
          [old (legacy-key prior)] [candidate (legacy-key next)]
          [row (bv-rowbuf-new (zext u64 (field tm ncols)))])
      (when (or (not (tx-shm-pin-ok? tx)) (!= (field tx snap-ver) ver)) (return #f))
      (for-index ([_i 9]) (bytes-push! hi 255))
      (handle
        (let ([cur (tx-index-cursor-open tx (zext u32 iid) tid lo hi 0 #f)])
          (var [prefer : bool #f])
          (ignore
            (handle (tx-index-cursor-scan-keys! cur)
              [(KScanKeySpan buf off len id)
               (unless (sql-write-point! tx tm id #xffffffffffffffff row) (perform Corrupt))
               (let ([a (sql-index-key old row)] [b (sql-index-key candidate row)])
                 (if (bytes-eq a b) #t
                     (begin
                       (set! prefer (= (bytes-cmp-sub-vs-bytes buf off len b 0) 0))
                       #f)))]))
          prefer)
        [(Corrupt) #f]
        [(TableNotFound) #f]))))
