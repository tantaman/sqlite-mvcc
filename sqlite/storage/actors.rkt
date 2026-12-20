#lang actor

;; Concurrent MVCC Commit & Connection Actors (`#lang actor`).
;;
;; 100% safe `#lang actor` (zero `bedrock/unsafe`, zero 64-byte `MsgBytes` truncation,
;; zero `snaps[64]` pinned-snapshot registry!):
;;   - `Bytes`, `(Shared DbRoot)`, and full unbounded `TxState` cross actor boundaries
;;     directly via Bedrock's audited `#:send` support on `Bytes`.
;;   - `DbCommitActor` owns `DbEngine` (with optional `CowPager` for durable 4 KiB CoW
;;     page persistence), hands out real immutable `(Shared DbRoot)` snapshots, validates
;;     SSI & persists single transactions (`CommitTx`) and coalesced group commits
;;     (`CommitGroup2`, `CommitGroup3`) sharing one CoW dual-meta flush, handles durable
;;     DDL (`CreateTable`, `DropTable`), and runs crash-safe 2-phase `VACUUM` (`Vacuum`).
;;   - `DbConnActor` executes ALL point reads and range scans 100% LOCALLY on its own
;;     `(Shared DbRoot)` (using `tx-begin-from-snapshot`, `tx-get`, `tx-scan-range`,
;;     `tx-put`, `tx-delete`) with ZERO `DbCommitActor` hops during reads! Read-only
;;     transactions (`RunLocalReadOnly`, `RunLocalReadPoint`) use zero-overhead untracked
;;     reads and NEVER send anything to `DbCommitActor` at commit.

(require "../common/bytes.rkt"
         "btree.rkt"
         "../format/format.rkt"
         "mvcc.rkt")

(provide DbCommitActor
         DbConnActor)

;; ============================================================================
;; Internal Stack-Local Accumulators
;; ============================================================================

(define-struct CountAcc #:layout c
  [cnt : u64])

(define-struct ReadPairAcc #:layout c
  [ok : bool]
  [v1 : i64]
  [v2 : i64])

;; ============================================================================
;; DbCommitActor: Owns DbEngine (In-Memory or CoW Pager); Serializes Commits
;; ============================================================================

(define-actor DbCommitActor
  [eng           : DbEngine]
  [pending-count : u64]

  ;; Create a new table (persisted durably to CoW catalog when backed by `CowPager`).
  ;; Returns table-id on success, or #xFFFFFFFF (4294967295) on error.
  (on (CreateTable [name : Bytes] [schema : Bytes]) -> u32
    (let ([tid (db-engine-create-table (field self eng) name schema)])
      (if (< tid 0) 4294967295 (trunc u32 (zext u64 tid)))))

  ;; Drop a table by name (retiring its on-disk CoW pages when backed by `CowPager`).
  (on (DropTable [name : Bytes]) -> bool
    (db-engine-drop-table (field self eng) name))

  ;; Seed a single key-value entry (arbitrary-size Bytes) in an immediate durable transaction.
  (on (SeedKey [table-id : u32] [key : i64] [val : Bytes]) -> bool
    (let ([tx (tx-begin (field self eng) #f)])
      (let ([put-ok (handle
                      (begin
                        (tx-put tx table-id key val)
                        #t)
                      [(Conflict) #f])])
        (if put-ok
            (handle
              (let ([_nv (db-engine-commit-cow (field self eng) tx)])
                #t)
              [(Conflict) #f]
              [(DiskIO)   #f])
            #f))))

  ;; Acquire a real immutable `(Shared DbRoot)` snapshot wait-freely and return it
  ;; directly to the calling `DbConnActor` for 100% local reads & range scans!
  (on (BeginSnapshot) -> (Shared DbRoot)
    (db-engine-snapshot-clone (field self eng)))

  ;; Validate & durably commit a full unbounded `TxState` (any payload size, any number
  ;; of reads, range scans, or writes!). Returns #t on commit, #f on SSI conflict or DiskIO.
  (on (CommitTx [tx : TxState]) -> bool
    (handle
      (let ([_nv (db-engine-commit-cow (field self eng) tx)])
        #t)
      [(Conflict) #f]
      [(DiskIO)   #f]))

  ;; True 2-transaction group commit: validates both against the evolving `CommitBatch`,
  ;; applies all non-conflicting transactions into ONE new `DbRoot`, and shares ONE
  ;; CoW dual-meta flush! Returns bitmask (bit 0 = tx1, bit 1 = tx2; 0 on DiskIO).
  (on (CommitGroup2 [tx1 : TxState] [tx2 : TxState]) -> u64
    (let ([batch (db-batch-begin-cow (field self eng))])
      (let* ([ok1  (db-batch-try-apply! (field self eng) batch tx1)]
             [ok2  (db-batch-try-apply! (field self eng) batch tx2)]
             [mask (+ (if ok1 (trunc u64 1) (trunc u64 0))
                      (if ok2 (trunc u64 2) (trunc u64 0)))])
        (handle
          (let ([_nv (db-batch-publish-cow! (field self eng) batch)])
            mask)
          [(DiskIO) 0]))))

  ;; True 3-transaction group commit sharing ONE CoW dual-meta flush!
  ;; Returns bitmask (bit 0 = tx1, bit 1 = tx2, bit 2 = tx3; 0 on DiskIO).
  (on (CommitGroup3 [tx1 : TxState] [tx2 : TxState] [tx3 : TxState]) -> u64
    (let ([batch (db-batch-begin-cow (field self eng))])
      (let* ([ok1  (db-batch-try-apply! (field self eng) batch tx1)]
             [ok2  (db-batch-try-apply! (field self eng) batch tx2)]
             [ok3  (db-batch-try-apply! (field self eng) batch tx3)]
             [mask (+ (+ (if ok1 (trunc u64 1) (trunc u64 0))
                         (if ok2 (trunc u64 2) (trunc u64 0)))
                      (if ok3 (trunc u64 4) (trunc u64 0)))])
        (handle
          (let ([_nv (db-batch-publish-cow! (field self eng) batch)])
            mask)
          [(DiskIO) 0]))))

  ;; Run crash-safe 2-phase in-place CoW `VACUUM` & file shrink.
  ;; Returns 0 on OK, 1 on BUSY (active reader), or -1 on DiskIO.
  (on (Vacuum) -> i32
    (db-engine-vacuum! (field self eng)))

  ;; Read latest committed value (arbitrary-size Bytes) with zero tracking overhead.
  (on (ReadPoint [table-id : u32] [key : i64]) -> OptBytes
    (db-engine-get-untracked (field self eng) table-id key))

  ;; Configure idle-transaction / snapshot-age lag limit (0 = unlimited).
  (on (SetMaxSnapshotLag [max-lag : u64]) -> Unit
    (db-engine-set-max-snapshot-lag! (field self eng) max-lag))

  ;; Engine & CoW pager observability counters.
  (on (GetCommits) -> u64
    (db-engine-total-commits (field self eng)))

  (on (GetConflicts) -> u64
    (db-engine-total-conflicts (field self eng)))

  (on (GetGroupCommits) -> u64
    (db-engine-total-group-commits (field self eng)))

  (on (GetFsyncs) -> u64
    (let ([st (db-engine-cow-stats (field self eng))])
      (field st fsyncs)))

  (on (GetCommitSeq) -> u64
    (db-engine-commit-seq (field self eng)))

  (on (GetPagesWritten) -> u64
    (let ([st (db-engine-cow-stats (field self eng))])
      (field st pages-written))))

;; ============================================================================
;; DbConnActor: Parallel Local Reads on Own `(Shared DbRoot)` + Cooperative Yields
;; ============================================================================

(define-actor DbConnActor
  [commit  : (Actor DbCommitActor)]
  [conn-id : u64]

  ;; Execute an MVCC balance transfer (`from-k` -> `to-k` by `delta`):
  ;;   1. Fetch immutable `(Shared DbRoot)` via `BeginSnapshot`
  ;;   2. Yield cooperatively
  ;;   3. Read `from-k` and `to-k` 100% LOCALLY on own `(Shared DbRoot)` via `tx-get` (SSI Track)
  ;;   4. Yield cooperatively
  ;;   5. Buffer writes locally via `tx-put` and submit full `TxState` via `CommitTx`
  ;; Returns #t on commit, #f on SSI conflict or missing table.
  (on (RunLocalTransfer [table-id : u32]
                        [from-k   : i64]
                        [to-k     : i64]
                        [delta    : i64]) -> bool
    #:effects (Suspend)
    (let ([snap (ask! (field self commit) BeginSnapshot)])
      (let ([tx (tx-begin-from-snapshot (field self conn-id) snap #f)])
        (yield)
        (let ([vals (ReadPairAcc #f 0 0)])
          (handle
            (let ([ob-from (tx-get tx table-id from-k)]
                  [ob-to   (tx-get tx table-id to-k)])
              (let ([v-from (match ob-from
                              [(NoBytes) 0]
                              [(SomeBytes b) (bytes-parse-i64 b)])]
                    [v-to   (match ob-to
                              [(NoBytes) 0]
                              [(SomeBytes b) (bytes-parse-i64 b)])])
                (set-field! vals ok #t)
                (set-field! vals v1 v-from)
                (set-field! vals v2 v-to)))
            [(TableNotFound) (void)])
          (if (not (field vals ok))
              (let ([_drop-tx tx]) #f)
              (begin
                (yield)
                (let ([put-ok
                       (handle
                         (begin
                           (if (= from-k to-k)
                               (tx-put tx table-id from-k (bytes-from-i64-text (field vals v1)))
                               (begin
                                 (tx-put tx table-id from-k (bytes-from-i64-text (- (field vals v1) delta)))
                                 (tx-put tx table-id to-k   (bytes-from-i64-text (+ (field vals v2) delta)))))
                           #t)
                         [(Conflict) #f])])
                  (if put-ok
                      (ask! (field self commit) CommitTx tx)
                      (let ([_drop-tx tx]) #f)))))))))

  ;; Execute a cross-key read-then-write (`write-k := read(read-k) + delta`) with 100% local
  ;; tracked read on own `(Shared DbRoot)` (directly exercises write-skew prevention!).
  (on (RunLocalReadWrite [table-id : u32]
                         [read-k   : i64]
                         [write-k  : i64]
                         [delta    : i64]) -> bool
    #:effects (Suspend)
    (let ([snap (ask! (field self commit) BeginSnapshot)])
      (let ([tx (tx-begin-from-snapshot (field self conn-id) snap #f)])
        (yield)
        (let ([vals (ReadPairAcc #f 0 0)])
          (handle
            (let ([ob (tx-get tx table-id read-k)])
              (let ([v (match ob
                         [(NoBytes) 0]
                         [(SomeBytes b) (bytes-parse-i64 b)])])
                (set-field! vals ok #t)
                (set-field! vals v1 v)))
            [(TableNotFound) (void)])
          (if (not (field vals ok))
              (let ([_drop-tx tx]) #f)
              (begin
                (yield)
                (let ([put-ok
                       (handle
                         (begin
                           (tx-put tx table-id write-k (bytes-from-i64-text (+ (field vals v1) delta)))
                           #t)
                         [(Conflict) #f])])
                  (if put-ok
                      (ask! (field self commit) CommitTx tx)
                      (let ([_drop-tx tx]) #f)))))))))

  ;; Execute a range-checked insert with arbitrary-size `ins-val : Bytes` (no 64-byte cap!):
  ;;   1. Fetch immutable `(Shared DbRoot)` via `BeginSnapshot`
  ;;   2. Yield cooperatively
  ;;   3. Scan `[lo, hi]` 100% LOCALLY on own `(Shared DbRoot)` via `tx-scan-range` (SSI TrackRange)
  ;;   4. Yield cooperatively
  ;;   5. Buffer `(ins-key, ins-val)` locally and submit full `TxState` via `CommitTx`
  ;; Under concurrent interleavings on overlapping ranges, phantom detection enforces serializability!
  (on (RunLocalRangeInsert [table-id : u32]
                           [lo       : i64]
                           [hi       : i64]
                           [ins-key  : i64]
                           [ins-val  : Bytes]) -> bool
    #:effects (Suspend)
    (let ([snap (ask! (field self commit) BeginSnapshot)])
      (let ([tx (tx-begin-from-snapshot (field self conn-id) snap #f)])
        (yield)
        (let ([scan-ok
               (handle
                 (begin
                   (tx-scan-range tx table-id lo hi)
                   #t)
                 [(TableNotFound) #f]
                 [(EmitKv _k _v) (void)])])
          (if (not scan-ok)
              (let ([_drop-tx tx] [_drop-val ins-val]) #f)
              (begin
                (yield)
                (let ([put-ok
                       (handle
                         (begin
                           (tx-put tx table-id ins-key ins-val)
                           #t)
                         [(Conflict) #f])])
                  (if put-ok
                      (ask! (field self commit) CommitTx tx)
                      (let ([_drop-tx tx]) #f)))))))))

  ;; Execute a pure read-only range scan 100% LOCALLY on own `(Shared DbRoot)` with
  ;; ZERO `Track` / `TrackRange` overhead and ZERO `DbCommitActor` calls at commit!
  (on (RunLocalReadOnly [table-id : u32] [lo : i64] [hi : i64]) -> u64
    #:effects (Suspend)
    (let ([snap (ask! (field self commit) BeginSnapshot)])
      (let ([tx  (tx-begin-from-snapshot (field self conn-id) snap #t)]
            [acc (CountAcc 0)])
        (yield)
        (handle
          (tx-scan-range tx table-id lo hi)
          [(TableNotFound) (void)]
          [(EmitKv _k _v)
           (set-field! acc cnt (+ (field acc cnt) 1))])
        (field acc cnt))))

  ;; Execute a pure read-only point read 100% LOCALLY on own `(Shared DbRoot)` (arbitrary-size Bytes)
  ;; with ZERO `Track` overhead and ZERO `DbCommitActor` calls at commit!
  (on (RunLocalReadPoint [table-id : u32] [key : i64]) -> OptBytes
    #:effects (Suspend)
    (let ([snap (ask! (field self commit) BeginSnapshot)])
      (yield)
      (db-root-get-untracked snap table-id key))))
