#lang racket/base

;; Deterministic Actor Simulator & MVCC Serializability Verifier for #lang actor tests.
;;
;; Re-exports the deterministic actor simulator from `bedrock/model/runtime` and
;; adds `check-mvcc-serializable` to verify strict serializability over recorded
;; concurrent transaction histories (catching write skew, lost updates, dirty reads,
;; non-repeatable reads, and real-time order violations).

(require racket/list
         racket/match
         racket/set
         racket/string
         bedrock/model/runtime)

(provide
 ;; Re-exported deterministic actor simulator API
 (struct-out br:actor-desc)
 (struct-out reply-cell)
 (struct-out exn:fail:bedrock)
 actor-sim?
 current-actor-sim
 current-actor-id
 with-actor-sim
 make-actor-sim
 sim-spawn!
 sim-send!
 sim-ask!
 sim-enqueue-ask!
 sim-suspend!
 sim-step!
 sim-run-all!
 sim-deadlocked?
 sim-actor-state-ref
 sim-record-event!
 sim-history
 sim-clear-history!

 ;; Helpful Bedrock model inspection primitives for test harnesses
 br:field-ref
 br:read-val
 br:shared-deref
 br:shared-ref-count
 br:share
 br:array-ref

 ;; MVCC transaction history & serializability verifier
 (struct-out tx-event)
 (struct-out tx-record)
 events->tx-records
 check-mvcc-serializable)

;; ============================================================================
;; Transaction History Representations
;; ============================================================================

;; A single logical transaction event in execution order:
;;   tx-id : any/c (e.g., integer or symbol)
;;   op    : 'begin | 'read | 'write | 'commit | 'abort
;;   key   : any/c (#f for begin/commit/abort)
;;   val   : any/c (#f for begin/commit/abort)
(struct tx-event (tx-id op key val) #:transparent)

;; Summary of one committed transaction:
;;   tx-id       : any/c
;;   reads       : (listof (cons key observed-val))
;;   writes      : (listof (cons key written-val))
;;   start-time  : (or/c exact-integer? #f)
;;   commit-time : (or/c exact-integer? #f)
(struct tx-record (tx-id reads writes start-time commit-time) #:transparent)

;; Internal sentinel for an impossible intra-transaction read (read-your-own-write mismatch)
(define impossible-read-sentinel (gensym 'impossible-read))

;; Convert a chronological list of `tx-event`s into a list of committed `tx-record`s.
;; Discards aborted / uncommitted transactions (while any committed tx that dirty-read
;; an aborted tx's value will fail serializability during `check-mvcc-serializable`).
(define (events->tx-records events)
  ;; Per-tx mutable state: (vector start-time reads-rev local-writes-hash writes-ordered-rev)
  (define active (make-hash))
  (define committed-rev '())

  (define (ensure-tx! tid idx)
    (hash-ref! active tid (lambda () (vector idx '() (make-hash) '()))))

  (for ([ev (in-list events)]
        [idx (in-naturals)])
    (match-define (tx-event tid op key val) ev)
    (case op
      [(begin)
       (define st (ensure-tx! tid idx))
       (when (not (vector-ref st 0))
         (vector-set! st 0 idx))]
      [(read)
       (define st (ensure-tx! tid idx))
       (define local-writes (vector-ref st 2))
       (cond
         [(hash-has-key? local-writes key)
          ;; Read-your-own-write check: must match this transaction's own latest write!
          (define own-v (hash-ref local-writes key))
          (unless (equal? own-v val)
            (vector-set! st 1 (cons (cons key impossible-read-sentinel) (vector-ref st 1))))]
         [else
          (vector-set! st 1 (cons (cons key val) (vector-ref st 1)))])]
      [(write)
       (define st (ensure-tx! tid idx))
       (hash-set! (vector-ref st 2) key val)
       (vector-set! st 3 (cons (cons key val) (vector-ref st 3)))]
      [(commit)
       (define st (ensure-tx! tid idx))
       (define start-t (vector-ref st 0))
       (define reads (reverse (vector-ref st 1)))
       ;; Collapse multiple writes to same key to the final value written by this tx (preserving key order)
       (define local-w (vector-ref st 2))
       (define write-keys
         (remove-duplicates (map car (reverse (vector-ref st 3)))))
       (define writes
         (for/list ([k (in-list write-keys)])
           (cons k (hash-ref local-w k))))
       (set! committed-rev (cons (tx-record tid reads writes start-t idx) committed-rev))
       (hash-remove! active tid)]
      [(abort)
       (hash-remove! active tid)]
      [else
       (error 'events->tx-records "unknown tx-event op: ~v" op)]))

  (reverse committed-rev))

;; ============================================================================
;; Strict Serializability Checker (`check-mvcc-serializable`)
;; ============================================================================

(define (normalize-initial-state init)
  (cond
    [(hash? init)
     (for/hash ([(k v) (in-hash init)]) (values k v))]
    [(list? init)
     (for/hash ([p (in-list init)])
       (unless (pair? p)
         (error 'check-mvcc-serializable "initial-state alist entry must be (cons key val), got ~v" p))
       (values (car p) (cdr p)))]
    [else
     (error 'check-mvcc-serializable "initial-state must be a hash or alist, got ~v" init)]))

(define (tx-reads-match? tx db default-val)
  (for/and ([r (in-list (tx-record-reads tx))])
    (define k (car r))
    (define expected (cdr r))
    (and (not (eq? expected impossible-read-sentinel))
         (equal? (hash-ref db k default-val) expected))))

(define (apply-tx-writes tx db)
  (for/fold ([d db]) ([w (in-list (tx-record-writes tx))])
    (hash-set d (car w) (cdr w))))

;; Diagnose why a history has no valid serial order to produce an informative counterexample!
(define (diagnose-non-serializable txns init-db default-val strict?)
  ;; 1. Check for impossible intra-tx read or non-repeatable read
  (define bad-tx
    (for/first ([t (in-list txns)]
                #:when (let ([seen (make-hash)])
                         (for/or ([r (in-list (tx-record-reads t))])
                           (cond
                             [(eq? (cdr r) impossible-read-sentinel) #t]
                             [(hash-has-key? seen (car r))
                              (not (equal? (hash-ref seen (car r)) (cdr r)))]
                             [else (hash-set! seen (car r) (cdr r)) #f]))))
      t))
  (cond
    [bad-tx
     (format "non-serializable history (non-repeatable or inconsistent read within tx ~a: reads=~v)"
             (tx-record-tx-id bad-tx) (tx-record-reads bad-tx))]
    [else
     ;; 2. Check for dirty read / out-of-thin-air value (value never in init-db and never written by any committed tx)
     (define possible-vals-by-key (make-hash))
     (for ([(k v) (in-hash init-db)])
       (hash-set! possible-vals-by-key k (set v)))
     (for ([t (in-list txns)])
       (for ([w (in-list (tx-record-writes t))])
         (define k (car w))
         (define cur (hash-ref possible-vals-by-key k (set default-val)))
         (hash-set! possible-vals-by-key k (set-add cur (cdr w)))))
     (define dirty-hit
       (for*/first ([t (in-list txns)]
                    [r (in-list (tx-record-reads t))]
                    #:unless (set-member? (hash-ref possible-vals-by-key (car r) (set default-val)) (cdr r)))
         (list (tx-record-tx-id t) (car r) (cdr r))))
     (cond
       [dirty-hit
        (format "non-serializable history (dirty read: tx ~a observed key ~v = ~v, which was never in initial state or written by any committed transaction)"
                (first dirty-hit) (second dirty-hit) (third dirty-hit))]
       [else
        ;; 3. Check for lost update (two txns reading same key and both writing that key)
        ;;    and write skew (T1 reads k1 written by T2, T2 reads k2 written by T1, k1 != k2)
        (define lost-update-hit
          (for*/first ([t1 (in-list txns)]
                       [t2 (in-list txns)]
                       #:when (not (equal? (tx-record-tx-id t1) (tx-record-tx-id t2)))
                       #:when (let ([r1 (list->set (map car (tx-record-reads t1)))]
                                    [w1 (list->set (map car (tx-record-writes t1)))]
                                    [r2 (list->set (map car (tx-record-reads t2)))]
                                    [w2 (list->set (map car (tx-record-writes t2)))])
                                (not (set-empty? (set-intersect r1 w1 r2 w2)))))
            (let* ([r1 (list->set (map car (tx-record-reads t1)))]
                   [w1 (list->set (map car (tx-record-writes t1)))]
                   [r2 (list->set (map car (tx-record-reads t2)))]
                   [w2 (list->set (map car (tx-record-writes t2)))]
                   [common (set->list (set-intersect r1 w1 r2 w2))])
              (list (tx-record-tx-id t1) (tx-record-tx-id t2) common))))
        (define write-skew-hit
          (for*/first ([t1 (in-list txns)]
                       [t2 (in-list txns)]
                       #:when (not (equal? (tx-record-tx-id t1) (tx-record-tx-id t2)))
                       #:when (let ([r1 (list->set (map car (tx-record-reads t1)))]
                                    [w1 (list->set (map car (tx-record-writes t1)))]
                                    [r2 (list->set (map car (tx-record-reads t2)))]
                                    [w2 (list->set (map car (tx-record-writes t2)))])
                                (and (not (set-empty? (set-intersect r1 w2)))
                                     (not (set-empty? (set-intersect r2 w1)))
                                     (set-empty? (set-intersect w1 w2)))))
            (list (tx-record-tx-id t1)
                  (tx-record-tx-id t2)
                  (set->list (set-intersect (list->set (map car (tx-record-reads t1)))
                                            (list->set (map car (tx-record-writes t2)))))
                  (set->list (set-intersect (list->set (map car (tx-record-reads t2)))
                                            (list->set (map car (tx-record-writes t1))))))))
        (cond
          [write-skew-hit
           (format "non-serializable history (write skew / rw-antidependency cycle between tx ~a and tx ~a: ~a read keys ~v written by ~a, and ~a read keys ~v written by ~a)"
                   (first write-skew-hit) (second write-skew-hit)
                   (first write-skew-hit) (third write-skew-hit) (second write-skew-hit)
                   (second write-skew-hit) (fourth write-skew-hit) (first write-skew-hit))]
          [lost-update-hit
           (format "non-serializable history (lost update / concurrent write conflict between tx ~a and tx ~a on key(s) ~v)"
                   (first lost-update-hit) (second lost-update-hit) (third lost-update-hit))]
          [else
           (format "non-serializable history (no ~aserial order of ~a committed transactions ~v satisfies all observed reads)"
                   (if strict? "strict real-time " "")
                   (length txns)
                   (map tx-record-tx-id txns))])])]))

;; Verify whether `txns-or-events` is serializable (strictly serializable when
;; `#:strict? #t` and start/commit timestamps are present) from `initial-state`.
;;
;; Returns:
;;   (values #t serial-order-tx-ids)         if a valid serial execution order exists
;;   (values #f counterexample-description)  otherwise
(define (check-mvcc-serializable txns-or-events
                                 [initial-state (hash)]
                                 #:strict? [strict? #t]
                                 #:default-val [default-val 0])
  (define raw-txns
    (cond
      [(null? txns-or-events) '()]
      [(tx-event? (car txns-or-events)) (events->tx-records txns-or-events)]
      [(tx-record? (car txns-or-events)) txns-or-events]
      [else
       (error 'check-mvcc-serializable
              "expected list of tx-record or tx-event, got ~v" (car txns-or-events))]))

  (define init-db (normalize-initial-state initial-state))
  (define n (length raw-txns))

  (cond
    [(= n 0) (values #t '())]
    [else
     ;; Sort by commit-time ascending (if recorded) so valid commit-order histories
     ;; are found on the very first DFS branch in O(n) steps!
     (define txns
       (sort raw-txns
             (lambda (a b)
               (define ca (tx-record-commit-time a))
               (define cb (tx-record-commit-time b))
               (cond
                 [(and ca cb) (< ca cb)]
                 [ca #t]
                 [else #f]))))
     (define tx-vec (list->vector txns))
     (define all-mask (- (arithmetic-shift 1 n) 1))

     ;; Real-time precedence bitmasks:
     ;; If T_j committed strictly before T_i began (T_j.commit-time < T_i.start-time),
     ;; then T_j MUST be scheduled before T_i under strict serializability!
     (define pred-masks (make-vector n 0))
     (when strict?
       (for ([i (in-range n)])
         (define ti (vector-ref tx-vec i))
         (define si (tx-record-start-time ti))
         (when (exact-integer? si)
           (define mask
             (for/fold ([m 0]) ([j (in-range n)])
               (define tj (vector-ref tx-vec j))
               (define cj (tx-record-commit-time tj))
               (if (and (not (= i j)) (exact-integer? cj) (< cj si))
                   (bitwise-ior m (arithmetic-shift 1 j))
                   m)))
           (vector-set! pred-masks i mask))))

     ;; Memoized exact backtracking DFS over (used-mask . cur-db)
     (define failed-memo (make-hash))
     (define (dfs used-mask cur-db order-rev)
       (cond
         [(= used-mask all-mask)
          (reverse order-rev)]
         [(hash-has-key? failed-memo (cons used-mask cur-db))
          #f]
         [else
          (define res
            (for/or ([i (in-range n)])
              (define bit (arithmetic-shift 1 i))
              (and (zero? (bitwise-and used-mask bit))
                   (let ([pm (vector-ref pred-masks i)])
                     (= (bitwise-and used-mask pm) pm))
                   (let ([ti (vector-ref tx-vec i)])
                     (and (tx-reads-match? ti cur-db default-val)
                          (dfs (bitwise-ior used-mask bit)
                               (apply-tx-writes ti cur-db)
                               (cons (tx-record-tx-id ti) order-rev)))))))
          (unless res
            (hash-set! failed-memo (cons used-mask cur-db) #t))
          res]))

     (define found (dfs 0 init-db '()))
     (if found
         (values #t found)
         (values #f (diagnose-non-serializable txns init-db default-val strict?)))]))
