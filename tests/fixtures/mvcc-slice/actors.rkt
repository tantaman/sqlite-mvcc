#lang actor

;; Concurrent MVCC Commit & Connection Actors (`#lang actor`).
;;
;; Implements the architecture from `experiments/sqlite/draft.md`:
;;   - `CommitActor` owns the single mutable current root `(Shared KvPage)` and
;;     commit sequence number. It hands out immutable snapshots via `shared-clone`
;;     (one atomic increment), checks per-key read-set and write-write conflicts
;;     (Silo/Hekaton serializable MVCC), and publishes new Copy-on-Write roots.
;;   - `ConnActor` represents a concurrent database connection. It acquires a
;;     snapshot, cooperates via `(yield)` suspension points mid-transaction,
;;     reads via `tracked-lookup`, and submits commits to `CommitActor`.

(require "types.rkt"
         "mvcc.rkt")

(provide CommitActor
         ConnActor)

;; ============================================================================
;; CommitActor: Owns the Current CoW Root & Validates Serializable Commits
;; ============================================================================

(define-actor CommitActor
  [current-root : (Shared KvPage)]
  [commit-seq   : u64]

  ;; Hand out an immutable snapshot of the current committed database version.
  (on (BeginSnapshot) -> (Shared KvPage)
    (shared-clone current-root))

  ;; Serializable single-key commit with optional tracked read key.
  ;; Checks BOTH read-write conflict (read-key modified after snap-ver) AND
  ;; write-write conflict (write-key modified after snap-ver) per key!
  (on (TryCommit [snap-ver  : u64]
                 [read-key  : u64]
                 [has-read  : bool]
                 [write-key : u64]
                 [write-val : i64]) -> bool
    (let ([cur-ver (page-version current-root)])
      (let ([rw-conflict (and (> cur-ver snap-ver)
                              has-read
                              (> (page-key-version current-root read-key) snap-ver))]
            [ww-conflict (and (> cur-ver snap-ver)
                              (> (page-key-version current-root write-key) snap-ver))])
        (if (or rw-conflict ww-conflict)
            #f
            (handle
              (let ([next-root (cow-put current-root write-key write-val)])
                (mut-set! current-root next-root)
                (mut-set! commit-seq (+ commit-seq 1))
                #t)
              [(Conflict) #f])))))

  ;; Serializable atomic two-key transfer commit (`from-k` -> `to-k`).
  ;; Rejects if EITHER key was modified after `snap-ver`.
  (on (TryCommitTransfer [snap-ver   : u64]
                         [from-k     : u64]
                         [new-from-v : i64]
                         [to-k       : u64]
                         [new-to-v   : i64]) -> bool
    (let ([cur-ver (page-version current-root)])
      (let ([from-conflict (and (> cur-ver snap-ver)
                                (> (page-key-version current-root from-k) snap-ver))]
            [to-conflict   (and (> cur-ver snap-ver)
                                (> (page-key-version current-root to-k) snap-ver))])
        (if (or from-conflict to-conflict)
            #f
            (handle
              (let ([next-root (cow-put-pair current-root from-k new-from-v to-k new-to-v)])
                (mut-set! current-root next-root)
                (mut-set! commit-seq (+ commit-seq 1))
                #t)
              [(Conflict) #f])))))

  ;; Inspect current commit sequence number.
  (on (GetVersion) -> u64
    commit-seq)

  ;; Read current committed value for `k` without tracking overhead.
  (on (LookupCurrent [k : u64]) -> i64
    (read-only-lookup current-root k)))

;; ============================================================================
;; ConnActor: Concurrent Connection Interleaving Across `(yield)` Points
;; ============================================================================

(define-actor ConnActor
  [commit-actor : (Actor CommitActor)]
  [tx-id        : u64]

  ;; Execute an MVCC transfer transaction (`from-k` -> `to-k` by `delta`) with
  ;; explicit cooperative `(yield)` suspension points so sibling connections
  ;; interleave mid-transaction. Returns `#t` on commit, `#f` on SSI conflict.
  (on (RunTransfer [from-k : u64] [to-k : u64] [delta : i64]) -> bool
    #:effects (Suspend)
    (let ([snap (ask! commit-actor BeginSnapshot)])
      (let ([snap-ver (page-version snap)])
        (yield)
        (let ([rs (make-empty-read-set)])
          (let* ([from-val (tracked-lookup snap rs from-k)]
                 [to-val   (tracked-lookup snap rs to-k)])
            (yield)
            (if (= from-k to-k)
                (ask! commit-actor TryCommit snap-ver from-k #t from-k (+ from-val delta))
                (ask! commit-actor TryCommitTransfer
                      snap-ver from-k (- from-val delta) to-k (+ to-val delta))))))))

  ;; Execute a single-read / single-write transaction via `TryCommit` (directly
  ;; exercises cross-key read-set conflict detection / write-skew prevention!).
  (on (RunReadWrite [read-k : u64] [write-k : u64] [delta : i64]) -> bool
    #:effects (Suspend)
    (let ([snap (ask! commit-actor BeginSnapshot)])
      (let ([snap-ver (page-version snap)])
        (yield)
        (let ([rs (make-empty-read-set)])
          (let ([observed (tracked-lookup snap rs read-k)])
            (yield)
            (ask! commit-actor TryCommit
                  snap-ver read-k #t write-k (+ observed delta)))))))

  ;; Read-only transaction: uses `read-only-lookup` (zero tracking, never conflicts).
  (on (RunReadOnly [k : u64]) -> i64
    #:effects (Suspend)
    (let ([snap (ask! commit-actor BeginSnapshot)])
      (yield)
      (read-only-lookup snap k))))
