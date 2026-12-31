#lang bedrock

;; Safe, Z3-Verified Object-Storage Branch, Snapshot, Diff & Sweep C-ABI Dispatchers
;; (`sqlite/sql-branch-api.rkt`).
;;
;; Migrated from `sqlite/engine/worker.brk` (`branch-rc-to-db-rc`,
;; `db_engine_branch_list`, `db_engine_snapshot_list`, `db_engine_diff`,
;; `db_engine_sweep_objects`). Dogfoods Bedrock's nullable `(CFn ...)`
;; function pointers and eliminates per-entry heap copies in `db_engine_diff`.

(require bedrock/unsafe
         bedrock/std/vec
         "../common/bytes.rkt"
         "../common/sql-cell.rkt"
         "../sql-core/sql-results.rkt"
         "../storage/mvcc.rkt"
         "../format/branch-format.rkt"
         "../storage/branch.rkt")

(provide BrAbiBranchInfo
         BrAbiSnapshotInfo
         BrAbiDiffEntry
         BrAbiDiffStats
         BrAbiSweepStats
         BrAbiDbStats
         BrAbiObjStats
         br-rc-to-db-rc
         br-engine-branch-list!
         br-engine-snapshot-list!
         br-engine-diff!
         br-engine-diff-roots!
         br-tx-diff-watched!
         br-engine-sweep!
         br-engine-stats!
         br-engine-obj-stats!
         br-engine-head-snapshot-cstr!
         br-pragma-emit-branches!
         br-pragma-emit-snapshots!
         br-tvf-emit-branches!
         br-tvf-emit-snapshots!)

;; ============================================================================
;; DB_* Status Constants & Error Mapping
;; ============================================================================

(define-const BR_DB_OK         : i32 0)
(define-const BR_DB_ERROR      : i32 1)
(define-const BR_DB_CORRUPT    : i32 11)
(define-const BR_DB_NOTFOUND   : i32 12)
(define-const BR_DB_CONSTRAINT : i32 19)
(define-const BR_DB_MISUSE     : i32 21)
(define-const BR_DB_CONFLICT   : i32 103)

(define-const BR_MAIN_CSTR  : (Array u8 5) (array-make 109 97 105 110 0))
(define-const BR_EMPTY_CSTR : (Array u8 1) (array-make 0))

(define-fn (br-rc-to-db-rc [rc : i32]) -> i32
  (switch rc
    [0  BR_DB_OK]
    [-2 BR_DB_CONFLICT]
    [-3 BR_DB_NOTFOUND]
    [-4 BR_DB_CONSTRAINT]
    [-5 BR_DB_MISUSE]
    [-6 BR_DB_CORRUPT]
    [else BR_DB_ERROR]))

;; ============================================================================
;; C-ABI Structs Matching `include/mvcc_sqlite.h` Byte-for-Byte
;; ============================================================================

;; Matches `db_branch_info`
(define-struct BrAbiBranchInfo #:layout c
  [name               : (Ptr u8)]
  [parent             : (Ptr u8)]
  [parent-is-snapshot : i32]
  [fork-txid          : u64]
  [created-at-ms      : u64])

;; Matches `db_snapshot_info`
(define-struct BrAbiSnapshotInfo #:layout c
  [name          : (Ptr u8)]
  [source-branch : (Ptr u8)]
  [txid          : u64]
  [created-at-ms : u64])

;; Matches `db_diff_entry`
(define-struct BrAbiDiffEntry #:layout c
  [kind      : i32]
  [table-id  : u32]
  [rowid     : i64]
  [name      : (Ptr u8)]
  [old-bytes : (Ptr u8)]
  [old-len   : u64]
  [new-bytes : (Ptr u8)]
  [new-len   : u64])

;; Matches `db_diff_stats`
(define-struct BrAbiDiffStats #:layout c
  [entry-count     : u64]
  [subtrees-pruned : u64]
  [pages-loaded    : u64])

;; Matches `db_sweep_stats`
(define-struct BrAbiSweepStats #:layout c
  [branches-scanned  : u64]
  [snapshots-scanned : u64]
  [live-segs         : u64]
  [segs-deleted      : u64]
  [heads-deleted     : u64]
  [segs-kept-grace   : u64]
  [segs-dropped-live : u64])

;; Matches `db_stats` in `include/mvcc_sqlite.h`
(define-struct BrAbiDbStats #:layout c
  [commits          : u64]
  [group-commits    : u64]
  [conflicts        : u64]
  [commit-seq       : u64]
  [active-snapshots : u64]
  [fsyncs           : u64]
  [checkpoints      : u64]
  [wal-bytes        : u64]
  [epoch-retired    : u64]
  [epoch-reclaimed  : u64]
  [max-snapshot-lag : u64])

;; Matches `db_obj_stats` in `include/mvcc_sqlite.h`
(define-struct BrAbiObjStats #:layout c
  [gets            : u64]
  [puts            : u64]
  [cas-puts        : u64]
  [cas-conflicts   : u64]
  [deletes         : u64]
  [disk-cache-hits : u64]
  [ring-cache-hits : u64]
  [coalesced-hits  : u64]
  [prefetches      : u64]
  [bytes-read      : u64]
  [bytes-written   : u64]
  [peak-in-flight  : u64])

(import-c (bedrock_epoch_stats [out-retired : (Ptr u64)] [out-reclaimed : (Ptr u64)]) -> Unit)

;; ============================================================================
;; Safe Bounded NUL-Terminated Copy Helper
;; ============================================================================

(define-fn (copy-bytes-cstr! [src : (Ref Bytes)] [dst : (Mut (Slice u8 cap))] [cap : u64]) -> Unit
  (when (= cap 0) (return))
  (let-view ([(s n) (bytes-slice src)])
    (let ([take (min n (- cap 1))])
      (loop ([i : u64 0]) #:invariant (<= i take)
        (when (< i take)
          (slice-set! dst i (slice-ref s i))
          (recur (+ i 1))))
      (slice-set! dst take 0))))

;; ============================================================================
;; Branch & Snapshot Enumeration Callbacks
;; ============================================================================

(define-fn (br-engine-branch-list! [eng : (Ref DbEngine)]
                                   [cb : (CFn ((Ptr u8) (Ptr BrAbiBranchInfo)) -> i32)]
                                   [user-data : (Ptr u8)]) -> i32
  (var [rc : i32 0])
  (let ([reg (db-engine-load-registry-copy eng rc)])
    (when (!= rc 0)
      (return (br-rc-to-db-rc rc)))
    (when (cfn-null? cb)
      (return BR_DB_OK))
    (var [stop : i32 0])
    (let-view ([ms (array-slice BR_MAIN_CSTR)]
               [es (array-slice BR_EMPTY_CSTR)])
      (var [info0 : BrAbiBranchInfo
             (BrAbiBranchInfo (unsafe (slice-as-ptr ms))
                              (unsafe (slice-as-ptr es))
                              0 0 0)])
      (set! stop (unsafe (cfn-call cb user-data (mut-as-ptr info0)))))
    (var [nbuf : (Array u8 160) (array-repeat (trunc u8 0) 160)])
    (var [pbuf : (Array u8 160) (array-repeat (trunc u8 0) 160)])
    (with-view ([bs reg -> branches])
      (let-view ([(s nb) (vec-slice bs)])
        (loop ([i : u64 0]) #:invariant (<= i nb)
          (when (and (= stop 0) (< i nb))
            (let-view ([b (slice-at s i)])
              (with-view ([nm b -> name] [pn b -> parent-name])
                (let-view #:mut ([nd (array-slice nbuf)] [pd (array-slice pbuf)])
                  (copy-bytes-cstr! nm nd 160)
                  (copy-bytes-cstr! pn pd 160)))
              (let-view ([nr (array-slice nbuf)] [pr (array-slice pbuf)])
                (var [info : BrAbiBranchInfo
                       (BrAbiBranchInfo (unsafe (slice-as-ptr nr))
                                        (unsafe (slice-as-ptr pr))
                                        (zext i32 (field b parent-is-snap))
                                        (field b fork-txid)
                                        (field b created-at-ms))])
                (set! stop (unsafe (cfn-call cb user-data (mut-as-ptr info))))))
            (recur (+ i 1))))))
    BR_DB_OK))

(define-fn (br-engine-snapshot-list! [eng : (Ref DbEngine)]
                                     [cb : (CFn ((Ptr u8) (Ptr BrAbiSnapshotInfo)) -> i32)]
                                     [user-data : (Ptr u8)]) -> i32
  (var [rc : i32 0])
  (let ([reg (db-engine-load-registry-copy eng rc)])
    (when (!= rc 0)
      (return (br-rc-to-db-rc rc)))
    (when (cfn-null? cb)
      (return BR_DB_OK))
    (var [stop : i32 0])
    (var [nbuf : (Array u8 160) (array-repeat (trunc u8 0) 160)])
    (var [sbuf : (Array u8 160) (array-repeat (trunc u8 0) 160)])
    (with-view ([snaps reg -> snapshots])
      (let-view ([(s ns) (vec-slice snaps)])
        (loop ([i : u64 0]) #:invariant (<= i ns)
          (when (and (= stop 0) (< i ns))
            (let-view ([sn (slice-at s i)])
              (with-view ([nm sn -> name] [sb sn -> source-branch])
                (let-view #:mut ([nd (array-slice nbuf)] [sd (array-slice sbuf)])
                  (copy-bytes-cstr! nm nd 160)
                  (copy-bytes-cstr! sb sd 160)))
              (let-view ([nr (array-slice nbuf)] [sr (array-slice sbuf)])
                (var [info : BrAbiSnapshotInfo
                       (BrAbiSnapshotInfo (unsafe (slice-as-ptr nr))
                                          (unsafe (slice-as-ptr sr))
                                          (field sn txid)
                                          (field sn created-at-ms))])
                (set! stop (unsafe (cfn-call cb user-data (mut-as-ptr info))))))
            (recur (+ i 1))))))
    BR_DB_OK))

;; ============================================================================
;; Zero-Copy Diff Streaming & Sweep Stats Dispatchers
;; ============================================================================

(define-fn (br-emit-diff-result! [res : (Ref DiffResult)]
                                 [cb : (CFn ((Ptr u8) (Ptr BrAbiDiffEntry)) -> i32)]
                                 [user-data : (Ptr u8)]
                                 [out-stats : (Ptr u8)]) -> i32
  (let ([rc (field res rc)])
    (when (!= rc 0)
      (return (br-rc-to-db-rc rc)))
    (let ([cnt (with-view ([es res -> entries]) (vec-len es))])
      (when (not (unsafe (ptr-null? out-stats)))
        (unsafe
          (ptr-write! (ptr-cast BrAbiDiffStats out-stats)
                      (BrAbiDiffStats cnt (field res subtrees-pruned) (field res pages-loaded)))))
      (unless (cfn-null? cb)
        (var [nbuf : (Array u8 256) (array-repeat (trunc u8 0) 256)])
        (var [stop : i32 0])
        (with-view ([es res -> entries])
          (let-view ([(s n) (vec-slice es)])
            (loop ([i : u64 0]) #:invariant (<= i n)
              (when (and (= stop 0) (< i n))
                (let-view ([e (slice-at s i)])
                  (with-view ([nm e -> name])
                    (let-view #:mut ([nd (array-slice nbuf)])
                      (copy-bytes-cstr! nm nd 256)))
                  (let-view ([nr (array-slice nbuf)])
                    (with-view ([ob e -> old-bytes] [nb e -> new-bytes])
                      (let-view ([(os ol) (bytes-slice ob)]
                                 [(ns nl) (bytes-slice nb)])
                        (let ([op (if (> ol 0) (unsafe (slice-as-ptr os)) (unsafe (null-ptr u8)))]
                              [np (if (> nl 0) (unsafe (slice-as-ptr ns)) (unsafe (null-ptr u8)))])
                          (var [ent : BrAbiDiffEntry
                                 (BrAbiDiffEntry (field e kind)
                                                 (field e table-id)
                                                 (field e rowid)
                                                 (unsafe (slice-as-ptr nr))
                                                 op ol np nl)])
                          (set! stop (unsafe (cfn-call cb user-data (mut-as-ptr ent)))))))))
                (recur (+ i 1))))))))
    BR_DB_OK))

(define-fn (br-engine-diff! [eng : (Ref DbEngine)]
                            [a-kind : i32] [a-name : (Ref (Slice u8 alen))] [alen : u64]
                            [b-kind : i32] [b-name : (Ref (Slice u8 blen))] [blen : u64]
                            [flags : i32]
                            [cb : (CFn ((Ptr u8) (Ptr BrAbiDiffEntry)) -> i32)]
                            [user-data : (Ptr u8)]
                            [out-stats : (Ptr u8)]) -> i32
  (when (not (unsafe (ptr-null? out-stats)))
    (unsafe (ptr-write! (ptr-cast BrAbiDiffStats out-stats) (BrAbiDiffStats 0 0 0))))
  (let* ([ab (if (> alen 0) (bytes-from-slice a-name alen) (bytes-empty))]
         [bb (if (> blen 0) (bytes-from-slice b-name blen) (bytes-empty))]
         [res (db-engine-diff-refs eng a-kind ab b-kind bb (!= (bitand flags 1) 0))])
    (br-emit-diff-result! res cb user-data out-stats)))

(define-fn (br-engine-diff-roots! [eng : (Ref DbEngine)]
                                  [root-a : (Ref (Shared DbRoot))]
                                  [root-b : (Ref (Shared DbRoot))]
                                  [flags : i32]
                                  [cb : (CFn ((Ptr u8) (Ptr BrAbiDiffEntry)) -> i32)]
                                  [user-data : (Ptr u8)]
                                  [out-stats : (Ptr u8)]) -> i32
  (when (not (unsafe (ptr-null? out-stats)))
    (unsafe (ptr-write! (ptr-cast BrAbiDiffStats out-stats) (BrAbiDiffStats 0 0 0))))
  (let ([res (db-engine-diff-roots eng root-a root-b (!= (bitand flags 1) 0))])
    (br-emit-diff-result! res cb user-data out-stats)))

(define-fn (br-tx-diff-watched! [tx : (Mut TxState)]
                                [watched : (Ref (Vec Bytes))]
                                [cb : (CFn ((Ptr u8) (Ptr BrAbiDiffEntry)) -> i32)]
                                [user-data : (Ptr u8)]
                                [out-stats : (Ptr u8)]) -> i32
  (when (not (unsafe (ptr-null? out-stats)))
    (unsafe (ptr-write! (ptr-cast BrAbiDiffStats out-stats) (BrAbiDiffStats 0 0 0))))
  (let ([res (db-tx-diff-dirty! tx watched)])
    (br-emit-diff-result! res cb user-data out-stats)))

(define-fn (br-engine-sweep! [eng : (Ref DbEngine)]
                             [grace-ttl-ms : i64]
                             [out-stats : (Ptr u8)]) -> i32
  (when (not (unsafe (ptr-null? out-stats)))
    (unsafe (ptr-write! (ptr-cast BrAbiSweepStats out-stats) (BrAbiSweepStats 0 0 0 0 0 0 0))))
  (let ([st (db-engine-sweep-objects! eng grace-ttl-ms)])
    (when (not (unsafe (ptr-null? out-stats)))
      (unsafe
        (ptr-write! (ptr-cast BrAbiSweepStats out-stats)
                    (BrAbiSweepStats (field st branches-scanned)
                                     (field st snapshots-scanned)
                                     (field st live-segs)
                                     (field st segs-deleted)
                                     (field st heads-deleted)
                                     (field st segs-kept-grace)
                                     (field st segs-dropped-live)))))
    (br-rc-to-db-rc (field st rc))))

;; Fill `db_stats` in one call from `DbEngine` + SharedDb counters + epoch stats.
(define-fn (br-engine-stats! [eng : (Ref DbEngine)] [is-cow : bool]
                             [extra-snaps : u64] [cow-ckpts : u64] [cow-base : u64]
                             [out-stats : (Ptr u8)]) -> i32
  (when (unsafe (ptr-null? out-stats)) (return BR_DB_MISUSE))
  (var [fsyncs : u64 0])
  (var [ckpts : u64 0])
  (var [wal-b : u64 0])
  (when is-cow
    (let ([cs (db-engine-cow-stats eng)])
      (when (field cs valid)
        (set! fsyncs (field cs fsyncs))
        (let ([wr (field cs pages-written)])
          (when (> wr cow-base)
            (set! wal-b (* (- wr cow-base) 4096))))))
    (set! ckpts cow-ckpts))
  (var [eret : u64 0])
  (var [erec : u64 0])
  (unsafe
    (bedrock_epoch_stats (mut-as-ptr eret) (mut-as-ptr erec))
    (ptr-write! (ptr-cast BrAbiDbStats out-stats)
      (BrAbiDbStats (db-engine-total-commits eng)
                    (db-engine-total-group-commits eng)
                    (db-engine-total-conflicts eng)
                    (db-engine-commit-seq eng)
                    (+ (db-engine-active-snapshots eng) extra-snaps)
                    fsyncs ckpts wal-b eret erec
                    (db-engine-get-max-snapshot-lag eng))))
  BR_DB_OK)

;; Fill `db_obj_stats` in one call.
(define-fn (br-engine-obj-stats! [eng : (Ref DbEngine)] [out-stats : (Ptr u8)]) -> i32
  (when (unsafe (ptr-null? out-stats)) (return BR_DB_MISUSE))
  (let ([st (db-engine-cow-obj-stats eng)])
    (unsafe
      (ptr-write! (ptr-cast BrAbiObjStats out-stats)
        (BrAbiObjStats (field st gets) (field st puts) (field st cas-puts)
                       (field st cas-conflicts) (field st deletes)
                       (field st disk-hits) (field st ring-hits) (field st coalesced)
                       (field st prefetches) (field st bytes-read)
                       (field st bytes-written) (field st peak-in-flight))))
    (if (field st valid) BR_DB_OK BR_DB_ERROR)))

;; Copy object-store head snapshot + NUL-terminated etag directly into optional C buffers.
;; Returns 1 if valid, 0 if not an object-backed/initialized head.
(define-fn (br-engine-head-snapshot-cstr! [eng : (Ref DbEngine)]
                                          [out-txid : (Ptr u64)]
                                          [out-etag : (Ptr u8)] [ecap : u64]
                                          [out-elen : (Ptr u64)]
                                          [out-head : (Ptr u8)] [hcap : u64]
                                          [out-hlen : (Ptr u64)]) -> i32
  (unsafe
    (when (not (ptr-null? out-txid)) (ptr-write! out-txid 0))
    (when (not (ptr-null? out-elen)) (ptr-write! out-elen 0))
    (when (not (ptr-null? out-hlen)) (ptr-write! out-hlen 0))
    (when (and (not (ptr-null? out-etag)) (> ecap 0)) (ptr-write! out-etag 0))
    (let* ([want-head (and (>= hcap 4096) (not (ptr-null? out-head)))]
           [exp (db-engine-head-export eng want-head)])
      (when (not (field exp valid)) (return 0))
      (when (not (ptr-null? out-txid)) (ptr-write! out-txid (field exp txid)))
      (let-view ([et (field exp etag)])
        (let-view ([(es el) (bytes-slice et)])
          (when (not (ptr-null? out-elen)) (ptr-write! out-elen el))
          (when (and (not (ptr-null? out-etag)) (> ecap 0))
            (let* ([copy-cap (- ecap 1)]
                   [cp (if (< el copy-cap) el copy-cap)])
              (when (> cp 0)
                (let ([dst (slice-from-raw-parts out-etag ecap)])
                  (for-index ([i cp])
                    (slice-set! dst i (slice-ref es i)))))
              (ptr-write! (ptr-add out-etag cp) 0)))))
      (let-view ([hd (field exp head-bytes)])
        (let-view ([(hs hl) (bytes-slice hd)])
          (when (not (ptr-null? out-hlen)) (ptr-write! out-hlen hl))
          (when (and (not (ptr-null? out-head)) (> hcap 0) (> hl 0))
            (let ([cp (if (< hl hcap) hl hcap)])
              (let ([dst (slice-from-raw-parts out-head hcap)])
                (for-index ([i cp])
                  (slice-set! dst i (slice-ref hs i))))))))
      1)))

;; ============================================================================
;; 0-Unsafe PRAGMA & TVF ResultSet Row Emitters for Branches & Snapshots
;; ============================================================================

(define-fn (br-int-cell [x : i64]) -> SqlResultCell #:inline always
  (SqlResultCell 1 #f 0 #f (ValNum #:i x) (vec-into-boxed-slice (vec-new #:types (u8)))))

(define-fn (br-bytes-text-cell [b : (Ref Bytes)]) -> SqlResultCell
  (let-view ([(s n) (bytes-slice b)])
    (sql-result-copy 3 0 s n)))

(define-syntax-rule (br-text-lit str)
  (let-view ([(ns len) (slice-lit str)])
    (sql-result-copy 3 0 ns len)))

(define-fn (br-bytes-eq-main? [b : (Ref Bytes)]) -> bool
  (let-view ([(s n) (bytes-slice b)])
    (and (= n 4)
         (= (slice-ref s 0) 109)
         (= (slice-ref s 1) 97)
         (= (slice-ref s 2) 105)
         (= (slice-ref s 3) 110))))

;; `PRAGMA branches` -> (name, parent, parent_is_snapshot, fork_txid, created_at_ms)
;; Returns 0 on success, non-zero branch rc on load failure.
(define-fn (br-pragma-emit-branches! [eng : (Ref DbEngine)]
                                     [rows : (Mut SqlResultRows)]) -> i32
  (var [rc : i32 0])
  (let ([reg (db-engine-load-registry-copy eng rc)])
    (when (!= rc 0) (return rc))
    (let ([c0 (vec-with-cap #:types (SqlResultCell) 5)])
      (vec-push! c0 (br-text-lit "main"))
      (vec-push! c0 (br-text-lit ""))
      (vec-push! c0 (br-int-cell 0))
      (vec-push! c0 (br-int-cell 0))
      (vec-push! c0 (br-int-cell 0))
      (var [r0 : SqlResultRow (SqlResultRow (vec-into-boxed-slice c0) 0 #f)])
      (sql-results-push! rows r0))
    (with-view ([bs reg -> branches])
      (let-view ([(s nb) (vec-slice bs)])
        (for-index ([i nb])
          (let-view ([b (slice-at s i)])
            (let ([cells (vec-with-cap #:types (SqlResultCell) 5)])
              (with-view ([nm b -> name]) (vec-push! cells (br-bytes-text-cell nm)))
              (with-view ([pn b -> parent-name]) (vec-push! cells (br-bytes-text-cell pn)))
              (vec-push! cells (br-int-cell (zext i64 (field b parent-is-snap))))
              (vec-push! cells (br-int-cell (zext i64 (field b fork-txid))))
              (vec-push! cells (br-int-cell (zext i64 (field b created-at-ms))))
              (var [row : SqlResultRow (SqlResultRow (vec-into-boxed-slice cells) (zext i64 (+ i 1)) #f)])
              (sql-results-push! rows row))))))
    0))

;; `PRAGMA snapshots` -> (name, source_branch, txid, created_at_ms)
(define-fn (br-pragma-emit-snapshots! [eng : (Ref DbEngine)]
                                      [rows : (Mut SqlResultRows)]) -> i32
  (var [rc : i32 0])
  (let ([reg (db-engine-load-registry-copy eng rc)])
    (when (!= rc 0) (return rc))
    (with-view ([snaps reg -> snapshots])
      (let-view ([(s ns) (vec-slice snaps)])
        (for-index ([i ns])
          (let-view ([sn (slice-at s i)])
            (let ([cells (vec-with-cap #:types (SqlResultCell) 4)])
              (with-view ([nm sn -> name]) (vec-push! cells (br-bytes-text-cell nm)))
              (with-view ([sb sn -> source-branch]) (vec-push! cells (br-bytes-text-cell sb)))
              (vec-push! cells (br-int-cell (zext i64 (field sn txid))))
              (vec-push! cells (br-int-cell (zext i64 (field sn created-at-ms))))
              (var [row : SqlResultRow (SqlResultRow (vec-into-boxed-slice cells) (zext i64 i) #f)])
              (sql-results-push! rows row))))))
    0))

;; TVF `db_branches()` -> (name, parent, parent_kind, fork_txid, created_at_ms, expires_at_ms, is_current[, rowid])
(define-fn (br-tvf-emit-branches! [eng : (Ref DbEngine)] [add-hidden-rowid : bool]
                                  [rows : (Mut SqlResultRows)]) -> Unit
  (let ([cur (db-engine-branch-current eng)]
        [nc : u64 (if add-hidden-rowid 8 7)])
    (let ([c0 (vec-with-cap #:types (SqlResultCell) nc)])
      (vec-push! c0 (br-text-lit "main"))
      (vec-push! c0 (sql-null-cell))
      (vec-push! c0 (sql-null-cell))
      (vec-push! c0 (br-int-cell 0))
      (vec-push! c0 (br-int-cell 0))
      (vec-push! c0 (sql-null-cell))
      (vec-push! c0 (br-int-cell (if (br-bytes-eq-main? cur) 1 0)))
      (when add-hidden-rowid (vec-push! c0 (br-int-cell 1)))
      (var [r0 : SqlResultRow (SqlResultRow (vec-into-boxed-slice c0) 1 #t)])
      (sql-results-push! rows r0))
    (var [rrc : i32 0])
    (let ([reg (db-engine-load-registry-copy eng rrc)])
      (when (= rrc 0)
        (with-view ([bs reg -> branches])
          (let-view ([(s nb) (vec-slice bs)])
            (for-index ([i nb])
              (let-view ([b (slice-at s i)])
                (let ([cells (vec-with-cap #:types (SqlResultCell) nc)]
                      [rid (zext i64 (+ i 2))]
                      [exp (field b expires-at-ms)])
                  (with-view ([nm b -> name]) (vec-push! cells (br-bytes-text-cell nm)))
                  (with-view ([pn b -> parent-name])
                    (if (> (bytes-len pn) 0)
                        (vec-push! cells (br-bytes-text-cell pn))
                        (vec-push! cells (sql-null-cell))))
                  (vec-push! cells (if (!= (field b parent-is-snap) 0)
                                       (br-text-lit "snapshot")
                                       (br-text-lit "branch")))
                  (vec-push! cells (br-int-cell (zext i64 (field b fork-txid))))
                  (vec-push! cells (br-int-cell (zext i64 (field b created-at-ms))))
                  (vec-push! cells (if (> exp 0) (br-int-cell (zext i64 exp)) (sql-null-cell)))
                  (vec-push! cells (with-view ([nm b -> name])
                                     (br-int-cell (if (bytes-eq cur nm) 1 0))))
                  (when add-hidden-rowid (vec-push! cells (br-int-cell rid)))
                  (var [row : SqlResultRow (SqlResultRow (vec-into-boxed-slice cells) rid #t)])
                  (sql-results-push! rows row))))))))))

;; TVF `db_snapshots()` -> (name, source_branch, txid, created_at_ms[, rowid])
(define-fn (br-tvf-emit-snapshots! [eng : (Ref DbEngine)] [add-hidden-rowid : bool]
                                   [rows : (Mut SqlResultRows)]) -> Unit
  (var [rrc : i32 0])
  (let ([reg (db-engine-load-registry-copy eng rrc)]
        [nc : u64 (if add-hidden-rowid 5 4)])
    (when (= rrc 0)
      (with-view ([snaps reg -> snapshots])
        (let-view ([(s ns) (vec-slice snaps)])
          (for-index ([i ns])
            (let-view ([sn (slice-at s i)])
              (let ([cells (vec-with-cap #:types (SqlResultCell) nc)]
                    [rid (zext i64 (+ i 1))])
                (with-view ([nm sn -> name]) (vec-push! cells (br-bytes-text-cell nm)))
                (with-view ([sb sn -> source-branch]) (vec-push! cells (br-bytes-text-cell sb)))
                (vec-push! cells (br-int-cell (zext i64 (field sn txid))))
                (vec-push! cells (br-int-cell (zext i64 (field sn created-at-ms))))
                (when add-hidden-rowid (vec-push! cells (br-int-cell rid)))
                (var [row : SqlResultRow (SqlResultRow (vec-into-boxed-slice cells) rid #t)])
                (sql-results-push! rows row)))))))))
