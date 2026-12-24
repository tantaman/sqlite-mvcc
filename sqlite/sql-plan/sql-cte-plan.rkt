#lang bedrock

;; Materialized SELECTs share the same projection checks for natural
;; ordering, generation batching and lazy reads of recursive CTEs.
(require bedrock/std/vec bedrock/std/cstring bedrock/std/optional-box
         "../sql-core/sql-tree.rkt" "../sql-core/sql-functions.rkt" "../grammar/sql-parser-ast.rkt" "../common/bytes.rkt"
         (only-in "../sql-core/sql-aggregate-expressions.rkt" sql-has-aggregate?)
         (only-in "../sql-core/sql-plan-expr.rkt" sql-name=?)
         (only-in "../sql-core/sql-table.rkt" SqlTable SqlField))
(provide sql-primary-scan? sql-primary-order! SqlCtePlan sql-cte-plan! sql-cte-step!
         sql-cte-input? sql-cte-lazy? sql-cte-budget sql-cte-retry)

(define-fn (plain-core? [c : (Ref SqlCore)]) -> bool
  (and (not (field c is-values))
       (with-view ([group c -> group-by] [having c -> having-expr])
         (and (= (boxed-slice-len group) 0) (box-empty? having)))))

(define-fn (table-source? [src : (Ref SqlFrom)]) -> bool
  (and (not (field src is-tvf))
       (= (field src as-of-kind) AS_OF_NONE)
       (with-view ([table src -> table-name] [schema src -> schema-name] [sub src -> subq])
         (and (not (cstring-null? table)) (cstring-null? schema) (box-empty? sub)))))

(define-fn (row-output? #:forall (T)
             [functions : (Ref (SqlFunctions T))] [c : (Ref SqlCore)] [local : bool]) -> bool
  (var [ok : bool #t])
  (with-view ([items c -> items])
    (let-view ([(xs n) (boxed-slice-view items)])
      (for-index ([i n])
        (when ok
          (let-view ([item (slice-at xs i)] [expr (field item expr)] [(es m) (optional-box-view expr)])
            (when (> m 0)
              (let-view ([e (slice-at es 0)])
                (set! ok (and (not (field (field e facts) window))
                              (or (not local) (not (field (field e facts) subquery)))
                              (not (sql-has-aggregate? functions e)))))))))))
  ok)

(define-fn (single-table? [c : (Ref SqlCore)]) -> bool
  (with-view ([sources c -> from])
    (let-view ([(xs n) (boxed-slice-view sources)])
      (and (= n 1) (let-view ([src (slice-at xs 0)]) (table-source? src))))))

;; A WITHOUT ROWID table supplies an implicit primary key order only
;; when no explicit sort, grouping or aggregate replaces it.
(define-fn (sql-primary-scan? #:forall (T)
             [functions : (Ref (SqlFunctions T))] [q : (Ref SqlSelect)]) -> bool
  (with-view ([cores q -> cores] [order q -> order-by])
    (let-view ([(xs n) (boxed-slice-view cores)])
      (and (= n 1) (= (boxed-slice-len order) 0)
           (let-view ([c (slice-at xs 0)])
             (and (plain-core? c) (not (field c distinct)) (single-table? c)
                  (row-output? functions c #f)))))))

(define-fn (append-column! [terms : (Mut (Vec SqlTerm))] [label : (Ref CString)]
                           [column : (Ref SqlField)] [desc : bool]) -> Unit
  (with-view ([name column -> name])
    (let-view ([(xs n) (bytes-slice name)])
      (when (> n 0)
        (let-view ([identifier (sub-slice xs 0 (- n 1))])
          (vec-push! terms (sql-column-term label identifier (- n 1) desc)))))))

(define-fn (sql-primary-order! [table : (Ref SqlTable)] [src : (Ref SqlFrom)]
                               [out : (Mut (BoxedSlice SqlTerm))]) -> bool
  (let* ([count (field (field table layout) n-pk-cols)] [n (zext u64 count)])
    (unless (and (> count 0) (<= n 16)) (return #f))
    (let ([terms (vec-with-cap #:types (SqlTerm) n)])
      (with-view ([cols table -> cols] [alias src -> alias] [name src -> table-name])
        (let-view ([(fields len) (vec-slice cols)])
          (for-index ([k n])
            (let ([i (zext u64 (array-ref (field (field table layout) pk-cols) k))]
                  [desc (!= (array-ref (field (field table layout) pk-desc) k) 0)])
              (when (< i len)
                (let-view ([column (slice-at fields i)])
                  (if (cstring-null? alias)
                      (append-column! terms name column desc)
                      (append-column! terms alias column desc))))))))
      (unless (= (vec-len terms) n) (return #f))
      (mut-set! out (vec-into-boxed-slice terms))
      #t)))

;; A direct projection can read one or two materialized inputs. Batching
;; is independent. It also requires that the step cannot inspect another
;; row or observe the current table through a nested SELECT.
(define-struct SqlCtePlan #:layout c
  [first : u64] [dedup : bool] [valid : bool] [batch : bool] [direct : bool] [fifo : bool])

(define-fn (count-table-refs [c : (Ref SqlCore)] [name : (Ref CString)]) -> u64
  (var [cnt : u64 0])
  (with-view ([sources c -> from])
    (let-view ([(xs n) (boxed-slice-view sources)])
      (for-index ([i n])
        (let-view ([src (slice-at xs i)])
          (with-view ([tbl src -> table-name] [schema src -> schema-name])
            (when (and (cstring-null? schema) (sql-name=? name tbl))
              (set! cnt (+ cnt 1))))))))
  cnt)

(define-fn (names-table? [c : (Ref SqlCore)] [name : (Ref CString)]) -> bool
  (> (count-table-refs c name) 0))

(define-fn (shadowed-by-inner-cte? [q : (Ref SqlSelect)] [name : (Ref CString)]) -> bool
  (var [hit : bool #f])
  (with-view ([cs q -> ctes])
    (let-view ([(ds dn) (boxed-slice-view cs)])
      (for-index ([i dn])
        (when (not hit)
          (let-view ([d (slice-at ds i)])
            (with-view ([dn2 d -> name])
              (when (sql-name=? name dn2) (set! hit #t))))))))
  hit)

(define-fn (first-recursive [cores : (Ref (Slice SqlCore n))] [n : u64] [name : (Ref CString)]) -> u64
  (loop ([i : u64 0])
    (if (or (>= i n) (let-view ([c (slice-at cores i)]) (names-table? c name)))
        i (recur (+! i 1)))))

(define-fn (recursive? [def : (Ref SqlCte)]) -> bool
  (with-view ([query def -> query] [name def -> name])
    (let-view ([(qs m) (optional-box-view query)])
      (and (> m 0)
           (let-view ([q (slice-at qs 0)])
             (and (not (shadowed-by-inner-cte? q name))
                  (let-view ([cores (field q cores)] [(xs n) (boxed-slice-view cores)])
                    (< (first-recursive xs n name) n))))))))

(define-fn (system-source? [src : (Ref SqlFrom)]) -> bool
  (with-view ([name src -> table-name])
    (let-view ([(s n) (cstring-view name)])
      (let ([slab (bytes-empty)] [sp (span-sql 0 n)])
        (or (span-ci-eq-lit? s n slab sp "sqlite_master")
            (span-ci-eq-lit? s n slab sp "sqlite_schema")
            (span-ci-eq-lit? s n slab sp "sqlite_temp_master")
            (span-ci-eq-lit? s n slab sp "sqlite_temp_schema"))))))

(define-fn (sql-cte-input? [src : (Ref SqlFrom)] [recursive : bool]) -> bool
  (and (table-source? src) (not (field src natural)) (!= (field src join-kind) JOIN_LEFT)
       (or (not recursive) (not (field src not-indexed)))
       (with-view ([using src -> using-cols] [index src -> indexed-by] [on src -> on-expr])
         (and (= (boxed-slice-len using) 0) (cstring-null? index) (box-empty? on)))
       (not (system-source? src))))

(define-fn (direct-sources? [c : (Ref SqlCore)]) -> bool
  (with-view ([sources c -> from])
    (let-view ([(xs n) (boxed-slice-view sources)])
      (and (>= n 1) (<= n 2)
           (let-view ([left (slice-at xs 0)]) (sql-cte-input? left #t))
           (or (= n 1) (let-view ([right (slice-at xs 1)]) (sql-cte-input? right #t)))))))

(define-fn (local-filter? [c : (Ref SqlCore)]) -> bool
  (with-view ([pred c -> where-expr])
    (let-view ([(xs n) (optional-box-view pred)])
      (or (= n 0) (let-view ([e (slice-at xs 0)]) (not (field (field e facts) subquery)))))))

(define-fn (plan-recursion! [name : (Ref CString)] [cores : (Ref (Slice SqlCore n))]
                            [n : u64] [plan : (Mut SqlCtePlan)]) -> bool
  (let ([first (first-recursive cores n name)])
    (when (>= first n) (return #f))
    (mut-set! plan (SqlCtePlan first #f (> first 0) #f #f #f))
    (var [rec-op : i32 0])
    (for-index ([i (- n 1)])
      (let-view ([c (slice-at cores i)])
        (let ([op (field c next-op)])
          (cond
            [(= (+ i 1) first)
             (set! rec-op op)
             (if (or (= op COMP_UNION) (= op COMP_UNION_ALL))
                 (set-field! plan dedup (= op COMP_UNION))
                 (set-field! plan valid #f))]
            [(>= i first)
             (when (!= op rec-op) (set-field! plan valid #f))]
            [else (void)]))))
    ;; Every term at or after `first` must reference `name` exactly once in FROM
    (for-index ([i n])
      (when (>= i first)
        (let-view ([c (slice-at cores i)])
          (when (!= (count-table-refs c name) 1)
            (set-field! plan valid #f)))))
    #t))

(define-fn (sql-cte-plan! [def : (Ref SqlCte)] [plan : (Mut SqlCtePlan)]) -> bool
  (with-view ([query def -> query] [name def -> name])
    (let-view ([(qs m) (optional-box-view query)])
      (and (> m 0)
           (let-view ([q (slice-at qs 0)])
             (and (not (shadowed-by-inner-cte? q name))
                  (let-view ([cores (field q cores)] [(xs n) (boxed-slice-view cores)])
                    (plan-recursion! name xs n plan))))))))

;; Seed evaluation may itself register function callbacks. Resolve the
;; recursive projection against the current registry after those calls.
(define-fn (sql-cte-step! #:forall (T) [functions : (Ref (SqlFunctions T))]
                           [q : (Ref SqlSelect)] [plan : (Mut SqlCtePlan)]) -> Unit
  (set-field! plan direct #f)
  (set-field! plan batch #f)
  (set-field! plan fifo #f)
  (let ([first (field plan first)])
    (with-view ([cores q -> cores] [order q -> order-by])
      (let-view ([(xs n) (boxed-slice-view cores)])
        (when (and (field plan valid) (< first n) (= (+ first 1) n) (= (boxed-slice-len order) 0))
          (let-view ([c (slice-at xs first)])
            (when (and (plain-core? c) (not (field c distinct)) (row-output? functions c #f))
              (let ([local (and (local-filter? c) (row-output? functions c #t))]
                    [single (with-view ([src c -> from]) (= (boxed-slice-len src) 1))]
                    [direct (direct-sources? c)])
                (set-field! plan direct direct)
                (set-field! plan batch (and local single))
                ;; A direct pair visits every right row in original order.
                ;; A general join may reorder inputs, so it stays unbatched.
                (set-field! plan fifo (and local direct))))))))))

;; A prefix of the last recursive table suffices when the enclosing
;; query can only filter, project or deduplicate rows as it reads them.
(define-fn (sql-cte-lazy? #:forall (T)
             [functions : (Ref (SqlFunctions T))] [q : (Ref SqlSelect)]) -> bool
  (with-view ([defs q -> ctes] [cores q -> cores] [order q -> order-by] [lim q -> limit-expr])
    (let-view ([(ds count) (boxed-slice-view defs)] [(cs n) (boxed-slice-view cores)])
      (and (> count 0) (= n 1)
           (= (boxed-slice-len order) 0) (not (box-empty? lim))
           (let-view ([last (slice-at ds (- count 1))] [name (field last name)] [c (slice-at cs 0)])
             (and (plain-core? c) (single-table? c) (names-table? c name) (recursive? last)
                  (local-filter? c) (row-output? functions c #t)))))))

(define-const MAX_ROWS : i64 #x7fffffffffffffff)

(define-fn (sql-cte-budget [limit : i64] [offset : i64]) -> i64
  (when (< limit 0) (return -1))
  (let* ([off (max offset 0)] [need (+ limit (min off (- MAX_ROWS limit)))])
    (if (> need (/ (- MAX_ROWS 64) 2)) MAX_ROWS (+ (* need 2) 64))))

(define-fn (sql-cte-retry [budget : i64] [limit : i64] [rows : u64] [incomplete : bool]) -> i64
  (cond [(or (not incomplete) (< limit 0) (< budget 0) (>= rows (zext u64 limit))) -1]
        [(> budget (/ MAX_ROWS 4)) MAX_ROWS]
        [else (* budget 4)]))
