#lang bedrock

;; Identifiers and registration state belong to the connection. A slot
;; survives unregistering so prepared statements can never call a different
;; comparator through a stale identifier. C callbacks stay at the ABI.
(require bedrock/std/vec "../common/bytes.rkt" (only-in "../common/sql-text.rkt" slice-cmp-nocase) "sql-table.rkt"
         (only-in "../grammar/sql-parser-ast.rkt" COLL_CUSTOM_UNRESOLVED))
(provide SqlCollations sql-collations sql-register-collation! sql-find-collation
         sql-field-collation sql-column-collation sql-missing-collation)

(define-struct SqlCollations #:layout c [names : (Vec Bytes)] [active : u64])

(define-fn (sql-collations) -> SqlCollations (SqlCollations (vec-new #:types (Bytes)) 0))

(define-fn (find-slot [r : (Ref SqlCollations)] [s : (Ref (Slice u8 n))] [n : u64]) -> u64
  (with-view ([names r -> names])
    (let ([size (vec-len names)])
      (loop ([i : u64 0])
        (cond [(>= i size) 64]
              [(vec-with-ref names i
                 (lambda (name)
                   (let-view ([(b len) (bytes-slice name)])
                     (and (= len n) (= (slice-cmp-nocase b s n) 0)))) #f)
               i]
              [else (recur (+ i 1))])))))

;; Return a zero-based callback slot, -1 for a no-op or -2 for a full registry.
(define-fn (sql-register-collation! [r : (Mut SqlCollations)] [s : (Ref (Slice u8 n))]
                                    [n : u64] [enable : bool]) -> i32
  (var [i : u64 (find-slot r s n)])
  (when (>= i 64)
    (unless enable (return -1))
    (with-view #:mut ([names r -> names])
      (set! i (vec-len names))
      (when (< i 64) (vec-push! names (bytes-from-slice s n)))))
  (let ([slot i])
    (if (>= slot 64) -2
        (let ([bit (shl 1 slot)] [active (field r active)])
          (set-field! r active (if enable (bitor active bit) (bitand active (bitnot bit))))
          (trunc i32 slot)))))

(define-fn (sql-find-collation [r : (Ref SqlCollations)] [s : (Ref (Slice u8 n))] [n : u64]) -> u8
  (let ([i (find-slot r s n)])
    (if (and (< i 64) (!= (bitand (field r active) (shl 1 i)) 0))
        (trunc u8 (+ i 3)) COLL_CUSTOM_UNRESOLVED)))

(define-fn (sql-field-collation [registry : (Ref SqlCollations)] [f : (Ref SqlField)]) -> u8
  (if (!= (field f collation) COLL_CUSTOM_UNRESOLVED) (field f collation)
      (with-view ([name f -> custom-name])
        (let-view ([(s n) (bytes-slice name)])
          (if (= n 0) COLL_CUSTOM_UNRESOLVED
              (let-view ([id (sub-slice s 0 (- n 1))])
                (sql-find-collation registry id (- n 1))))))))

(define-fn (sql-column-collation [registry : (Ref SqlCollations)] [t : (Ref SqlTable)]
                                 [ci : i32]) -> u8
  (with-view ([cols t -> cols])
    (vec-with-ref cols (zext u64 ci)
      (lambda (f) (sql-field-collation registry f)) COLL_CUSTOM_UNRESOLVED)))

;; ADD COLUMN needs only the newly declared suffix. A reopened database
;; may contain other tables or columns whose comparators are unavailable.
(define-fn (sql-missing-collation [r : (Ref SqlCollations)] [t : (Ref SqlTable)]
                                  [start : i32]) -> i32
  (unless (field t has-custom) (return -1))
  (with-view ([cols t -> cols])
    (let ([n (vec-len cols)])
      (loop ([i : u64 (zext u64 start)])
        (cond [(>= i n) -1]
              [(= (sql-column-collation r t (trunc i32 i)) COLL_CUSTOM_UNRESOLVED)
               (trunc i32 i)]
              [else (recur (+ i 1))])))))
