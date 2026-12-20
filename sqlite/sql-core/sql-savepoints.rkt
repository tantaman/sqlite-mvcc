#lang bedrock

;; 0-Unsafe, Z3-Verified Savepoint Stack & Multi-DB DML Statement Marks
;; (`sqlite/sql-savepoints.rkt`).
;;
;; Migrated from `sqlite/engine/transaction.brk` (`STMT_SAVEPOINT`, `STMT_RELEASE`,
;; `STMT_ROLLBACK_TO`, and per-statement DML multi-DB mark capture/rollback) and
;; `sqlite/engine/connection.brk` (`savepoint-free`, `db-clear-savepoints`).
;;
;; CatalogSnap pointers are stored as opaque `u64` tokens (`0` = none) so this module
;; needs ZERO `unsafe`; releasing popped tokens is handled via `SpReleaseCat`.

(require bedrock/std/vec
         "../common/bytes.rkt"
         "../storage/mvcc.rkt"
         (only-in "../common/sql-text.rkt" slice-cmp-nocase))

(provide SpReleaseCat
         DbSaveMark
         SavepointEntry
         SqlSavepoints
         sql-savepoints-new
         sql-savepoints-len
         sql-savepoints-push!
         sql-savepoints-mark!
         sql-savepoints-find
         sql-savepoints-is-implicit?
         sql-savepoints-pop-from!
         sql-savepoints-rollback-slot!
         SqlStmtMark
         SqlStmtMarks
         sql-stmt-marks-new
         sql-stmt-marks-clear!
         sql-stmt-marks-capture!
         sql-stmt-marks-rollback!)

;; Performed for each non-zero `cat-token` owned by a savepoint entry being popped.
(define-effect (SpReleaseCat [tok : u64]) -> Unit #:call)

;; Per-database transaction mark captured inside a savepoint (`slot`: 0=main, 1=temp, 2+i=attached[i]).
(define-struct DbSaveMark #:layout c
  [slot       : i32]
  [data-mark  : u64]
  [idx-mark   : u64]
  [trunc-mark : u64]
  [ddl-mark   : u64]
  [cat-token  : u64])

(define-struct SavepointEntry #:layout c
  [name        : Bytes]
  [implicit-tx : bool]
  [marks       : (Vec DbSaveMark)])

(define-struct SqlSavepoints #:layout c
  [stack : (Vec SavepointEntry)])

(define-fn (sql-savepoints-new) -> SqlSavepoints
  (SqlSavepoints (vec-new #:types (SavepointEntry))))

(define-fn (sql-savepoints-len [sp : (Ref SqlSavepoints)]) -> i32
  (with-view ([st sp -> stack])
    (trunc i32 (vec-len st))))

(define-fn (sql-savepoints-push! [sp : (Mut SqlSavepoints)]
                                 [name : (Ref (Slice u8 n))] [n : u64]
                                 [implicit-tx : bool]) -> Unit
  (let ([nb (bytes-from-slice name n)])
    (with-view #:mut ([st sp -> stack])
      (vec-push! st (SavepointEntry nb implicit-tx (vec-new #:types (DbSaveMark)))))))

;; Append one database's current transaction write/DDL marks + retained catalog token
;; onto the topmost savepoint entry.
(define-fn (sql-savepoints-mark! [sp : (Mut SqlSavepoints)] [slot : i32]
                                 [tx : (Ref TxState)] [cat-tok : u64]) -> Unit
  (with-view #:mut ([st sp -> stack])
    (let ([len (vec-len st)])
      (when (> len 0)
        (let ([dm (tx-write-count tx)]
              [im (tx-idx-write-count tx)]
              [tm (tx-trunc-count tx)]
              [ddm (tx-ddl-savepoint tx)])
          (let-view #:mut ([(xs n) (vec-mut-slice st)])
            (when (> n 0)
              (let-view #:mut ([entry (slice-at xs (- n 1))])
                (with-view #:mut ([ms entry -> marks])
                  (vec-push! ms (DbSaveMark slot dm im tm ddm cat-tok)))))))))))

;; Search savepoint stack from top down (ASCII case-insensitive). Returns -1 if not found.
(define-fn (sql-savepoints-find [sp : (Ref SqlSavepoints)]
                                [name : (Ref (Slice u8 n))] [n : u64]) -> i32
  (with-view ([st sp -> stack])
    (let-view ([(xs count) (vec-slice st)])
      (if (= count 0)
          -1
          (loop ([i : u64 count]) #:invariant (<= i count)
            (if (> i 0)
                (let* ([idx (-! i 1)]
                       [hit (let-view ([entry (slice-at xs idx)])
                              (with-view ([nm entry -> name])
                                (let-view ([(ns nl) (bytes-slice nm)])
                                  (and (= nl n) (= (slice-cmp-nocase ns name n) 0)))))])
                  (if hit (trunc i32 idx) (recur idx)))
                -1))))))

(define-fn (sql-savepoints-is-implicit? [sp : (Ref SqlSavepoints)] [idx : i32]) -> bool
  (when (< idx 0) (return #f))
  (with-view ([st sp -> stack])
    (let-view ([(xs count) (vec-slice st)])
      (let ([u (zext u64 idx)])
        (if (< u count)
            (let-view ([entry (slice-at xs u)]) (field entry implicit-tx))
            #f)))))

;; Pop all savepoints at indices `from-idx .. stack.len - 1`, releasing every non-zero `cat-token`.
(define-fn (sql-savepoints-pop-from! [sp : (Mut SqlSavepoints)] [from-idx : i32]) -> Unit
  #:effects (SpReleaseCat)
  (let ([target : u64 (if (< from-idx 0) 0 (zext u64 from-idx))])
    (with-view #:mut ([st sp -> stack])
      (loop ()
        (let ([len (vec-len st)])
          (when (> len target)
            (match (vec-pop! st)
              [(VecSome entry)
               (with-view ([ms entry -> marks])
                 (let-view ([(xs n) (vec-slice ms)])
                   (for-index ([j n])
                     (let ([tok (field (slice-ref xs j) cat-token)])
                       (when (!= tok 0) (perform SpReleaseCat tok))))))]
              [(VecNone) (void)])
            (recur)))))))

;; Roll back one database slot (`0=main`, `1=temp`, `2+i=attached[i]`) to the marks captured in
;; savepoint `idx`. If `slot` was opened *after* savepoint `idx`, rolls back to `(0, 0, 0, 0)`
;; and returns `0`. Otherwise returns the saved `cat-token` (caller retains & installs it).
(define-fn (sql-savepoints-rollback-slot! [sp : (Ref SqlSavepoints)] [idx : i32] [slot : i32]
                                          [eng : (Ref DbEngine)] [tx : (Mut TxState)]) -> u64
  (var [dm : u64 0])
  (var [im : u64 0])
  (var [tm : u64 0])
  (var [ddm : u64 0])
  (var [tok : u64 0])
  (when (>= idx 0)
    (with-view ([st sp -> stack])
      (let-view ([(xs count) (vec-slice st)])
        (let ([u (zext u64 idx)])
          (when (< u count)
            (let-view ([entry (slice-at xs u)])
              (with-view ([ms entry -> marks])
                (let-view ([(mxs mn) (vec-slice ms)])
                  (loop ([j : u64 0]) #:invariant (<= j mn)
                    (when (< j mn)
                      (let ([m (slice-ref mxs j)])
                        (if (= (field m slot) slot)
                            (begin
                              (set! dm (field m data-mark))
                              (set! im (field m idx-mark))
                              (set! tm (field m trunc-mark))
                              (set! ddm (field m ddl-mark))
                              (set! tok (field m cat-token)))
                            (recur (+! j 1))))))))))))))
  (tx-rollback-to-with-trunc! tx dm im tm)
  (tx-ddl-rollback-to! eng tx ddm)
  tok)

;; ============================================================================
;; Per-Statement Multi-DB DML Marks (`execute-stmt-ex-inner`)
;; ============================================================================

(define-struct SqlStmtMark #:layout c
  [slot       : i32]
  [data-mark  : u64]
  [idx-mark   : u64]
  [trunc-mark : u64])

(define-struct SqlStmtMarks #:layout c
  [marks : (Vec SqlStmtMark)])

(define-fn (sql-stmt-marks-new) -> SqlStmtMarks
  (SqlStmtMarks (vec-with-cap #:types (SqlStmtMark) 4)))

(define-fn (sql-stmt-marks-clear! [sm : (Mut SqlStmtMarks)]) -> Unit
  (with-view #:mut ([ms sm -> marks]) (vec-clear! ms)))

(define-fn (sql-stmt-marks-capture! [sm : (Mut SqlStmtMarks)] [slot : i32]
                                    [tx : (Ref TxState)]) -> Unit
  (let ([dm (tx-write-count tx)]
        [im (tx-idx-write-count tx)]
        [tm (tx-trunc-count tx)])
    (with-view #:mut ([ms sm -> marks])
      (vec-push! ms (SqlStmtMark slot dm im tm)))))

;; Roll back one database slot to its captured statement mark (or `(0, 0, 0)` if opened during DML).
(define-fn (sql-stmt-marks-rollback! [sm : (Ref SqlStmtMarks)] [slot : i32]
                                     [tx : (Mut TxState)]) -> Unit
  (var [dm : u64 0])
  (var [im : u64 0])
  (var [tm : u64 0])
  (with-view ([ms sm -> marks])
    (let-view ([(xs n) (vec-slice ms)])
      (loop ([j : u64 0]) #:invariant (<= j n)
        (when (< j n)
          (let ([m (slice-ref xs j)])
            (if (= (field m slot) slot)
                (begin
                  (set! dm (field m data-mark))
                  (set! im (field m idx-mark))
                  (set! tm (field m trunc-mark)))
                (recur (+! j 1))))))))
  (tx-rollback-to-with-trunc! tx dm im tm))
