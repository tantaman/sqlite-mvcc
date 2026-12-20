#lang bedrock

;; A recursive CTE consumes a FIFO unless its recursive term has ORDER BY.
;; A checked queue chooses and recycles slots in the caller's row store.
;; Only the priority queue needs keys. A serial number breaks ties even
;; when a row reuses a slot that belonged to a much earlier input.
(require bedrock/std/vec "../runtime/sql-rows.rkt")

(provide SqlQueue sql-queue-new sql-queue-rule! sql-queue-key! sql-queue-len
         sql-queue-push! sql-queue-pop!)

(define-struct QueueItem #:layout c [slot : u64] [serial : u64] [keys : SqlKeys])
(define-struct SqlQueue #:layout c
  [rules : (Vec OrderRule)] [pending : SqlKeys] [heap : (Vec QueueItem)]
  [incoming : (Vec u64)] [outgoing : (Vec u64)] [free : (Vec u64)] [serial : u64])

(define-fn (sql-queue-new) -> SqlQueue
  (SqlQueue (vec-new #:types (OrderRule)) (sql-keys-new 0) (vec-new #:types (QueueItem))
            (vec-new #:types (u64)) (vec-new #:types (u64)) (vec-new #:types (u64)) 0))

(define-fn (sql-queue-rule! [q : (Mut SqlQueue)] [desc : bool] [nulls : i32] [coll : u8]) -> Unit
  (when (= (field q serial) 0)
    (with-view #:mut ([rules q -> rules]) (vec-push! rules (OrderRule desc nulls coll)))))

(define-fn (sql-queue-key! [q : (Mut SqlQueue)] [tag : i32] [i : i64] [f : f64]
                           [data : (Ref (Slice u8 n))] [n : u64]) -> Unit
  (with-view #:mut ([keys q -> pending])
    (sql-keys-push! keys tag i f data n)))

(define-fn (sql-queue-len [q : (Ref SqlQueue)]) -> u64
  (with-view ([h q -> heap] [in q -> incoming] [out q -> outgoing])
    (+ (vec-len h) (+ (vec-len in) (vec-len out)))))

(define-fn (earlier? [heap : (Ref (Vec QueueItem))] [rules : (Ref (Vec OrderRule))]
                     [i : u64] [j : u64]) -> bool
  #:effects (SqlCollate)
  (let-view ([(entries n) (vec-slice heap)])
    (and (< i n) (< j n)
         (let-view ([a (slice-at entries i)] [b (slice-at entries j)])
           (with-view ([xs a -> keys] [ys b -> keys])
             (let ([c (sql-keys-compare xs ys rules)])
               (or (< c 0) (and (= c 0) (< (field a serial) (field b serial))))))))))

(define-fn (heap-push! [heap : (Mut (Vec QueueItem))] [rules : (Ref (Vec OrderRule))]
                       [entry : QueueItem]) -> Unit
  #:effects (SqlCollate)
  (let ([n (vec-len heap)])
    (vec-push! heap entry)
    (loop ([i : u64 n])
      (when (> i 0)
        (let ([parent (shr (- i 1) 1)])
          (when (earlier? heap rules i parent)
            (ignore (vec-swap! heap i parent))
            (recur parent)))))))

(define-fn (heap-pop! [heap : (Mut (Vec QueueItem))] [rules : (Ref (Vec OrderRule))]) -> i64
  #:effects (SqlCollate)
  (let ([size (vec-len heap)])
    (when (= size 0) (return -1))
    (let ([n (- size 1)])
      (ignore (vec-swap! heap 0 n))
      (loop ([i : u64 0])
        (when (< i (shr n 1))
          (let* ([left (+ (shl i 1) 1)] [right (+ left 1)]
                 [child (if (and (< right n) (earlier? heap rules right left)) right left)])
            (when (earlier? heap rules child i)
              (ignore (vec-swap! heap i child))
              (recur child)))))
      (match (vec-pop! heap)
        [(VecSome entry) (zext i64 (field entry slot))]
        [(VecNone) -1]))))

;; Each value moves from the incoming to the outgoing stack exactly once.
(define-fn (fifo-pop! [in : (Mut (Vec u64))] [out : (Mut (Vec u64))]) -> i64
  (when (vec-is-empty out)
    (loop ()
      (match (vec-pop! in)
        [(VecSome id) (vec-push! out id) (recur)]
        [(VecNone) (void)])))
  (match (vec-pop! out)
    [(VecSome id) (zext i64 id)]
    [(VecNone) -1]))

(define-fn (sql-queue-push! [q : (Mut SqlQueue)]) -> i64
  #:effects (SqlCollate)
  (let ([serial (field q serial)] [live (sql-queue-len q)]
        [n (with-view ([rules q -> rules]) (vec-len rules))])
    (when (or (= serial #xffffffffffffffff) (> live #x7fffffffffffffff)
              (!= n (with-view ([keys q -> pending]) (sql-keys-len keys))))
      (return -1))
    (let ([slot (with-view #:mut ([free q -> free])
                  (match (vec-pop! free)
                    [(VecSome id) id]
                    [(VecNone) live]))])
      (set-field! q serial (+! serial 1))
      (if (= n 0)
          (with-view #:mut ([in q -> incoming]) (vec-push! in slot))
          (let ([keys (replace-field! q pending (sql-keys-new (min n 32)))])
            (with-view #:mut ([heap q -> heap] [rules q -> rules])
              (heap-push! heap rules (QueueItem slot serial keys)))))
      (zext i64 slot))))

(define-fn (sql-queue-pop! [q : (Mut SqlQueue)]) -> i64
  #:effects (SqlCollate)
  (let ([slot (if (with-view ([rules q -> rules]) (vec-is-empty rules))
                  (with-view #:mut ([in q -> incoming] [out q -> outgoing])
                    (fifo-pop! in out))
                  (with-view #:mut ([heap q -> heap] [rules q -> rules])
                    (heap-pop! heap rules)))])
    (when (>= slot 0)
      (with-view #:mut ([free q -> free]) (vec-push! free (zext u64 slot))))
    slot))
