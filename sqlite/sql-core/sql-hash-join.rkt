#lang bedrock

;; Own normalized build keys, duplicate links and a single reusable probe.
;; A link points at a dense key, and rowids maps that key to the caller's
;; result row. NULL keys never need a slot. Reverse build order preserves
;; forward iteration over all duplicates, including custom collations.
(require bedrock/std/vec "../runtime/sql-sets.rkt" "../runtime/sql-rows.rkt"
         (only-in "sql-plan-columns.rkt" SqlJoinPair))
(provide EquiKeyPlan SqlHashJoin sql-hash-join-new sql-hash-join-pairs sql-hash-begin!
         sql-hash-key! sql-hash-store! sql-hash-next!)

(define-struct EquiKeyPlan #:layout c
  [norm-l : u8] [norm-r : u8] [coll : u8])

(define-struct SqlHashJoin #:layout c
  [keys : SqlRowSet] [rules : (Vec EquiKeyPlan)] [rowids : (Vec u64)]
  [build-left : bool] [building : bool] [valid : bool]
  [column : u64] [cursor : u64])

(define-fn (make-hash-join [rules : (Vec EquiKeyPlan)] [build-left : bool] [hint : u64]) -> SqlHashJoin
  (let ([cols (vec-with-cap #:types (u8) (vec-len rules))])
    (let-view ([(rs n) (vec-slice rules)])
      (for-index ([i n])
        (vec-push! cols (field (slice-ref rs i) coll))))
    (let ([keys (let-view ([(xs m) (vec-slice cols)]) (sql-rowset-new xs m hint))])
      (SqlHashJoin keys rules (vec-with-cap #:types (u64) (min hint 65536))
                   build-left #f #f 0 0))))

(define-fn (sql-hash-join-new [plans : (Ref (Slice EquiKeyPlan n))] [n : u64]
                              [build-left : bool] [hint : u64]) -> SqlHashJoin
  (let ([rules (vec-with-cap #:types (EquiKeyPlan) n)])
    (for-index ([i n]) (vec-push! rules (slice-ref plans i)))
    (make-hash-join rules build-left hint)))

(define-fn (sql-hash-join-pairs [pairs : (Ref (Slice SqlJoinPair n))] [n : u64]
                                [hint : u64]) -> SqlHashJoin
  (let ([rules (vec-with-cap #:types (EquiKeyPlan) n)])
    (for-index ([i n])
      (let ([p (slice-ref pairs i)])
        (vec-push! rules (EquiKeyPlan (field p norm-l) (field p norm-r) (field p coll)))))
    (make-hash-join rules #f hint)))

;; A new probe can interrupt a partially consumed bucket or a partial key.
(define-fn (sql-hash-begin! [s : (Mut SqlHashJoin)] [build : bool]) -> Unit
  (with-view #:mut ([keys s -> keys]) (sql-rowset-reset! keys))
  (set-field! s building build)
  (set-field! s valid #t)
  (set-field! s column 0)
  (set-field! s cursor 0))

(define-fn (sql-hash-key! [s : (Mut SqlHashJoin)] [tag : i32] [i : i64] [f : f64]
                          [data : (Ref (Slice u8 n))] [n : u64]) -> bool
  (unless (field s valid) (return #f))
  (let* ([left (= (field s building) (field s build-left))]
         [col (field s column)]
         [aff : i32
          (with-view ([rs s -> rules])
            (let-view ([(rules len) (vec-slice rs)])
              (if (< col len)
                  (let ([rule (slice-ref rules col)])
                    (zext i32 (if left (field rule norm-l) (field rule norm-r))))
                  -1)))])
    (when (or (< tag 1) (>= tag 5) (< aff 0))
      (set-field! s valid #f)
      (return #f))
    (with-view #:mut ([keys s -> keys])
      (sql-rowset-affinity-key! keys (trunc u8 aff) tag i f data n))
    (set-field! s column (+ col 1))
    #t))

(define-fn (sql-hash-store! [s : (Mut SqlHashJoin)] [row : u64]) -> bool
  (unless (and (field s building) (field s valid) (> (field s column) 0)
               (<= row #x7fffffffffffffff)) (return #f))
  (set-field! s valid #f)
  (unless (with-view #:mut ([keys s -> keys]) (sql-rowset-append! keys)) (return #f))
  (with-view #:mut ([ids s -> rowids]) (vec-push! ids row))
  #t)

(define-fn (sql-hash-next! [s : (Mut SqlHashJoin)]) -> i64
  #:effects (SqlCollate)
  (when (or (field s building) (not (field s valid)) (= (field s column) 0)) (return -1))
  (var [cursor : u64 (field s cursor)])
  (let ([id (with-view ([keys s -> keys]) (sql-rowset-next! keys cursor))])
    (set-field! s cursor cursor)
    (when (< id 0) (set-field! s valid #f) (return -1))
    (with-view ([ids s -> rowids])
      (let-view ([(xs n) (vec-slice ids)])
        (let ([pos (zext u64 id)])
          (if (< pos n) (zext i64 (slice-ref xs pos)) -1))))))
