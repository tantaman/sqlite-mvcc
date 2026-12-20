#lang bedrock

;; Read every catalog object from the same immutable MVCC root. Holding
;; the root pins the in-memory SQL and identifiers. Only the legacy key
;; disambiguation may open a separate pinned page reader, at this version.
(require bedrock/std/vec bedrock/std/bytes-sugar "../common/bytes.rkt" "../storage/mvcc.rkt"
         (only-in "../storage/btree.rkt" OptBytes NoBytes SomeBytes)
         "../sql-core/sql-catalog.rkt" "../sql-core/sql-index.rkt" "../sql-core/sql-table.rkt" "../sql-rows/sql-bind.rkt" "../sql-core/sql-enums.rkt")
(provide SqlReopen sql-reopen sql-reopen-enum! sql-reopen-enums!
         sql-reopen-table! sql-reopen-index! sql-reopen-autos!)

(define-struct SqlReopen #:layout c
  [root : (Shared DbRoot)] [enum-i : u32] [table : u32] [tables : u32] [index : u32] [indexes : u32])

(define-fn (sql-reopen [eng : (Ref DbEngine)]) -> SqlReopen
  (let* ([root (db-engine-snapshot-clone eng)]
         [tables (db-root-table-slot-bound root)] [indexes (db-root-index-slot-bound root)])
    (SqlReopen root 0 0 tables 0 indexes)))

(define-fn (slot-kind [name : (Ref Bytes)]) -> i32
  (let-view ([(s n) (bytes-slice name)])
    (if (< n 12) 0
        (let-view ([head (sub-slice s 0 12)])
          (slice-match head 12
            [("__mvcc_trig_") 1] [("__mvcc_view_") 2] [("__mvcc_repl_") 3] [("__mvcc_enum_") 4] [else 0])))))

;; A user table can have a name beginning with one of the hidden slot
;; prefixes. Recognize a definition only when its SQL and full slot agree.
(define-fn (load-definition! [name : (Ref Bytes)] [source : (Ref Bytes)]
                              [triggers : (Mut SqlDefinitions)] [views : (Mut SqlDefinitions)]) -> bool
  (let ([kind (slot-kind name)] [err (array-repeat (trunc u8 0) 1)])
    (when (or (= kind 0) (= kind 3) (= kind 4)) (return #f))
    (let ([x (let-view ([(s n) (bytes-slice source)])
               (let-view #:mut ([buf (array-slice err)])
                 (sql-parse-definition s n (= kind 2) buf 1)))])
      (unless (with-view ([slot x -> slot]) (bytes-eq slot name)) (return #f))
      (if (= kind 2) (sql-definition-put! views x) (sql-definition-put! triggers x))
      #t)))

(define-fn (load-enum! [root : (Ref (Shared DbRoot))] [i : u32] [out : (Mut Bytes)]) -> bool
  (match (db-root-get-table-name root i)
    [(NoBytes) #f]
    [(SomeBytes name)
     (unless (= (slot-kind name) 4) (return #f))
     (match (db-root-get-schema root i)
       [(NoBytes) #f]
       [(SomeBytes source)
        (bytes-push! source 0)
        (mut-set! out source)
        #t])]))

(define-fn (sql-reopen-enum! [r : (Mut SqlReopen)] [out : (Mut Bytes)]) -> bool
  (let ([limit (field r tables)])
    (loop ([i : u32 (field r enum-i)])
      (when (>= i limit) (return #f))
      (set-field! r enum-i (+ i 1))
      (if (with-view ([root r -> root]) (load-enum! root i out))
          #t (recur (+ i 1))))))

(define-fn (sql-reopen-enums! [r : (Mut SqlReopen)] [enums : (Mut SqlEnums)]) -> Unit
  (loop ()
    (var [esql : Bytes (bytes-empty)])
    (when (sql-reopen-enum! r esql)
      (let ([n (bytes-len esql)])
        (when (> n 1)
          (let-view ([(s m) (bytes-slice esql)])
            (let ([take (min (- n 1) m)])
              (let-view ([sub (sub-slice s 0 take)])
                (ignore (sql-enums-parse-and-put! enums sub take)))))))
      (recur))))

(define-fn (load-table! [root : (Ref (Shared DbRoot))] [i : u32]
                         [triggers : (Mut SqlDefinitions)] [views : (Mut SqlDefinitions)]
                         [out : (Mut Bytes)]) -> bool
  (match (db-root-get-table-name root i)
    [(NoBytes) #f]
    [(SomeBytes name)
     (let ([k (slot-kind name)])
       (when (or (= k 3) (= k 4)) (return #f)))
     (match (db-root-get-schema root i)
       [(NoBytes) #f]
       [(SomeBytes source)
        (if (load-definition! name source triggers views) #f
            (begin (bytes-push! source 0) (mut-set! out source) #t))])]))

;; Only table SQL needs the engine's generated/default expression binder.
(define-fn (sql-reopen-table! [r : (Mut SqlReopen)] [triggers : (Mut SqlDefinitions)]
                               [views : (Mut SqlDefinitions)] [out : (Mut Bytes)]) -> i32
  (let ([limit (field r tables)])
    (loop ([i : u32 (field r table)])
      (when (>= i limit) (return -1))
      (set-field! r table (+ i 1))
      (if (with-view ([root r -> root]) (load-table! root i triggers views out))
          (zext i32 i) (recur (+ i 1))))))

(define-fn (sql-reopen-autos! [r : (Ref SqlReopen)] [eng : (Ref DbEngine)] [tid : u32]
                               [t : (Ref SqlTable)] [d : (Mut SqlIndexes)]) -> Unit
  (with-view ([root r -> root])
    (ignore
      (handle (sql-index-autos! d t #t)
        [(AutoIndex name legacy pk)
         (let ([iid (db-root-find-index root name)])
           (if (and (>= iid 0) (= (db-root-index-table-id root (zext u32 iid)) (zext i32 tid)))
               iid -1))]
        [(LegacyChoice old next)
         (sql-legacy-index? eng tid t old next (db-root-commit-seq root))]))))

(define-fn (load-index [root : (Ref (Shared DbRoot))] [i : u32] [tid : (Mut i32)]) -> SqlIndex
  (let ([table (db-root-index-table-id root i)])
    (when (< table 0) (return (sql-index-empty)))
    (match (db-root-get-index-sql root i)
      [(NoBytes) (sql-index-empty)]
      [(SomeBytes source)
       (if (= (bytes-len source) 0) (sql-index-empty)
           (let* ([err (array-repeat (trunc u8 0) 1)]
                  [im (let-view ([(s n) (bytes-slice source)])
                        (let-view #:mut ([buf (array-slice err)])
                          (sql-index-parse s n buf 1)))])
             (when (> (field im ncols) 0)
               (mut-set! tid table)
               (set-field! im engine-idx-id (zext i32 i)))
             im))])))

(define-fn (sql-reopen-index! [r : (Mut SqlReopen)] [tid : (Mut i32)]) -> SqlIndex
  (let ([limit (field r indexes)])
    (loop ([i : u32 (field r index)])
      (when (>= i limit) (return (sql-index-empty)))
      (set-field! r index (+ i 1))
      (let ([im (with-view ([root r -> root]) (load-index root i tid))])
        (if (>= (field im engine-idx-id) 0) im (recur (+ i 1)))))))
