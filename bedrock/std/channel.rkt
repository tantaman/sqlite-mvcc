#lang bedrock

;; Safe Multi-Producer Multi-Consumer (MPMC) Channels (`bedrock/std/channel`).
;;
;; 100% 0-`unsafe`, 0 Racket: built purely on `Mutex`, `Condvar`, `Shared`, `Vec`,
;; `Option`, and `Result`. Supports both bounded (backpressure) and unbounded
;; (dynamically growing circular ring buffer) FIFO channels for any owned `T`
;; (copyable scalars AND heap-owned resources such as `Vec`, `Box`, `TcpStream`).
;;
;; Structural sendability: `(Sender T)`, `(Receiver T)`, and `(ChanPair T)` are
;; automatically `#:send` iff `T` is `#:send` (no `#:send` trust markers).
;;
;; Deterministic RAII lifecycle:
;;   - Dropping the last `(Sender T)` marks the channel closed and wakes all
;;     waiting receivers (which still drain any remaining buffered items first).
;;   - Dropping the last `(Receiver T)` marks the channel closed and wakes all
;;     waiting senders (which receive `(Err val)` without leaking `val`).
;;   - Dropping the last endpoint frees the `(ChanCore T)` and drops all
;;     remaining buffered `T` items automatically.

(require bedrock/std/sync
         bedrock/std/vec
         bedrock/std/option
         bedrock/std/result)

(provide ChanPair
         Sender
         Receiver
         ChanTrySendErr
         ChanFull
         ChanSendClosed
         ChanTryRecvErr
         ChanEmpty
         ChanRecvClosed
         channel-bounded
         channel-unbounded
         chan-pair-split
         sender-clone
         receiver-clone
         sender-send!
         sender-try-send!
         sender-send-timeout-ns!
         sender-close!
         receiver-recv!
         receiver-try-recv!
         receiver-recv-timeout-ns!
         receiver-close!
         sender-len
         sender-is-closed?
         receiver-len
         receiver-is-closed?)

;; Error returned by non-blocking or timed send operations, preserving ownership of `val`.
(define-union ChanTrySendErr #:forall (T)
  (ChanFull [val : T])
  (ChanSendClosed [val : T]))

;; Error returned by non-blocking or timed receive operations.
(define-union ChanTryRecvErr
  (ChanEmpty)
  (ChanRecvClosed))

;; Internal circular ring buffer protected by `(Mutex (ChanInner T))`.
;; Invariants:
;;   - `cap > 0`, `(vec-len buf) == cap`, `head < cap`, `len <= cap`.
;;   - Live items occupy slots `(head + i) % cap` for `0 <= i < len` as `(Some item)`.
;;   - Empty slots hold `(None)`.
(define-struct ChanInner #:forall (T) #:layout c
  #:invariant (and (> cap 0) (< head cap) (<= len cap))
  [buf       : (Vec (Option T))]
  [head      : u64]
  [len       : u64]
  [cap       : u64]
  [bounded?  : bool]
  [max-cap   : u64]
  [closed    : bool]
  [senders   : u64]
  [receivers : u64])

(define-struct ChanCore #:forall (T) #:layout c
  [mu        : (Mutex (ChanInner T))]
  [not-empty : Condvar]
  [not-full  : Condvar])

(define-struct Sender #:forall (T) #:layout c #:drop sender-drop
  [core : (Shared (ChanCore T))])

(define-struct Receiver #:forall (T) #:layout c #:drop receiver-drop
  [core : (Shared (ChanCore T))])

(define-struct ChanPair #:forall (T) #:layout c
  [tx : (Sender T)]
  [rx : (Receiver T)])

;; ============================================================================
;; Drop Hooks
;; ============================================================================

(define-fn (sender-drop #:forall (T) [tx : (Mut (Sender T))]) -> Unit
  (let-view ([core (shared-deref (field tx core))])
    (let-view ([inner (mutex-lock-view (field core mu))])
      (let ([s (field inner senders)])
        (when (> s 0)
          (let ([ns (- s 1)])
            (set-field! inner senders ns)
            (when (= ns 0)
              (set-field! inner closed #t)
              (condvar-broadcast! (field core not-empty)))))))))

(define-fn (receiver-drop #:forall (T) [rx : (Mut (Receiver T))]) -> Unit
  (let-view ([core (shared-deref (field rx core))])
    (let-view ([inner (mutex-lock-view (field core mu))])
      (let ([r (field inner receivers)])
        (when (> r 0)
          (let ([nr (- r 1)])
            (set-field! inner receivers nr)
            (when (= nr 0)
              (set-field! inner closed #t)
              (condvar-broadcast! (field core not-full)))))))))

;; ============================================================================
;; Internal Ring Buffer Helpers
;; ============================================================================

(define-fn (chan-make-buf #:forall (T) [cap : u64]) -> (Vec (Option T))
  (let ([v : (Vec (Option T)) (vec-with-cap #:types ((Option T)) cap)])
    (loop ([i : u64 0]) #:invariant (<= i cap)
      (when (< i cap)
        (vec-push! v (None))
        (recur (+ i 1))))
    v))

;; Double ring buffer capacity for unbounded channels, moving all live items
;; out in FIFO order via `vec-replace!` so no element is cloned or double-dropped.
(define-fn (chan-ring-grow! #:forall (T) [inner : (Mut (ChanInner T))]) -> Unit
  (let* ([old-cap  (field inner cap)]
         [old-len  (field inner len)]
         [old-head (field inner head)]
         [new-cap  (if (<= old-cap #x7fffffffffffffff)
                       (* old-cap 2)
                       (if (< old-cap #xffffffffffffffff)
                           (+! old-cap 1)
                           old-cap))])
    (let ([new-buf : (Vec (Option T)) (vec-with-cap #:types ((Option T)) new-cap)])
      (when (> old-len 0)
        (let-view #:mut ([old-buf (field inner buf)])
          (loop ([i : u64 0] [src : u64 old-head])
            #:invariant (and (<= i old-len) (< src old-cap))
            (when (< i old-len)
              (match (vec-replace! old-buf src (None))
                [(VecSome opt) (vec-push! new-buf opt)]
                [(VecNone)     (vec-push! new-buf (None))])
              (let ([ns (+! src 1)])
                (recur (+! i 1) (if (< ns old-cap) ns 0)))))))
      (loop ([j : u64 old-len])
        #:invariant (<= j new-cap)
        (when (< j new-cap)
          (vec-push! new-buf (None))
          (recur (+! j 1))))
      (set-field! inner buf new-buf)
      (set-field! inner head 0)
      (set-field! inner len old-len)
      (set-field! inner cap new-cap))))

(define-fn (chan-ring-push! #:forall (T) [inner : (Mut (ChanInner T))] [val : T]) -> Unit
  (when (and (not (field inner bounded?))
             (>= (field inner len) (field inner cap)))
    (chan-ring-grow! inner))
  (let ([cap  (field inner cap)]
        [head (field inner head)]
        [len  (field inner len)])
    (when (< len cap)
      (let* ([rem  (-! cap head)]
             [tail (if (< len rem) (+! head len) (-! len rem))])
        (set-field! inner len (+! len 1))
        (let-view #:mut ([b (field inner buf)])
          (let ([_prev (vec-replace! b tail (Some val))])
            (void)))))))

(define-fn (chan-ring-pop! #:forall (T) [inner : (Mut (ChanInner T))]) -> (Option T)
  (let ([cap  (field inner cap)]
        [head (field inner head)]
        [len  (field inner len)])
    (if (> len 0)
        (let* ([next (+! head 1)]
               [nh   (if (< next cap) next 0)])
          (set-field! inner head nh)
          (set-field! inner len (-! len 1))
          (let-view #:mut ([b (field inner buf)])
            (match (vec-replace! b head (None))
              [(VecSome opt) opt]
              [(VecNone)     (None)])))
        (None))))

(define-fn (chan-core-close! #:forall (T) [core : (Ref (ChanCore T))]) -> Unit
  (let-view ([inner (mutex-lock-view (field core mu))])
    (set-field! inner closed #t)
    (condvar-broadcast! (field core not-empty))
    (condvar-broadcast! (field core not-full))))

;; ============================================================================
;; Channel Construction & Endpoint Cloning
;; ============================================================================

(define-fn (channel-make #:forall (T) [cap : u64] [bounded? : bool] [max-cap : u64]) -> (ChanPair T)
  #:requires (> cap 0)
  (let* ([buf   (chan-make-buf #:types (T) cap)]
         [inner (ChanInner buf 0 0 cap bounded? max-cap #f 1 1)]
         [core1 (share (ChanCore (mutex-new inner) (condvar-new) (condvar-new)))]
         [core2 (shared-clone core1)])
    (ChanPair (Sender core1) (Receiver core2))))

(define-fn (channel-bounded #:forall (T) [cap : u64]) -> (ChanPair T)
  #:requires (> cap 0)
  (channel-make #:types (T) cap #t cap))

(define-fn (channel-unbounded #:forall (T)) -> (ChanPair T)
  (channel-make #:types (T) 16 #f 0))

;; Destructure a `(ChanPair T)` into independent owned `(Sender T)` and `(Receiver T)`
;; endpoints across module boundaries without extra clones or reference-count bumps.
(define-view (chan-pair-split #:forall (T) [pair : (ChanPair T)])
  -> ([tx : (Sender T)] [rx : (Receiver T)])
  (destruct-struct (ChanPair tx rx) pair
    (yield tx rx)))

(define-fn (sender-clone #:forall (T) [tx : (Ref (Sender T))]) -> (Sender T)
  (let-view ([core (shared-deref (field tx core))])
    (let-view ([inner (mutex-lock-view (field core mu))])
      (set-field! inner senders (+ (field inner senders) 1))))
  (Sender (shared-clone (field tx core))))

(define-fn (receiver-clone #:forall (T) [rx : (Ref (Receiver T))]) -> (Receiver T)
  (let-view ([core (shared-deref (field rx core))])
    (let-view ([inner (mutex-lock-view (field core mu))])
      (set-field! inner receivers (+ (field inner receivers) 1))))
  (Receiver (shared-clone (field rx core))))

;; ============================================================================
;; Sender Operations
;; ============================================================================

(define-fn (sender-send! #:forall (T) [tx : (Ref (Sender T))] [val : T]) -> (Result Unit T)
  (let-view ([core (shared-deref (field tx core))])
    (let-view ([(inner tok) (mutex-lock-cond-view (field core mu))])
      (loop ([v : T val])
        (cond
          [(field inner closed)
           (Err v)]
          [(and (field inner bounded?)
                (>= (field inner len) (field inner cap)))
           (condvar-wait! (field core not-full) tok inner)
           (recur v)]
          [else
           (chan-ring-push! inner v)
           (condvar-signal! (field core not-empty))
           (Ok (void))])))))

(define-fn (sender-try-send! #:forall (T)
                             [tx  : (Ref (Sender T))]
                             [val : T]) -> (Result Unit (ChanTrySendErr T))
  (let-view ([core (shared-deref (field tx core))])
    (let-view ([inner (mutex-lock-view (field core mu))])
      (cond
        [(field inner closed)
         (Err (ChanSendClosed val))]
        [(and (field inner bounded?)
              (>= (field inner len) (field inner cap)))
         (Err (ChanFull val))]
        [else
         (chan-ring-push! inner val)
         (condvar-signal! (field core not-empty))
         (Ok (void))]))))

(define-fn (sender-send-timeout-ns! #:forall (T)
                                    [tx         : (Ref (Sender T))]
                                    [val        : T]
                                    [timeout-ns : u64]) -> (Result Unit (ChanTrySendErr T))
  (if (= timeout-ns 0)
      (sender-try-send! tx val)
      (let-view ([core (shared-deref (field tx core))])
        (let-view ([(inner tok) (mutex-lock-cond-view (field core mu))])
          (loop ([v : T val])
            (cond
              [(field inner closed)
               (Err (ChanSendClosed v))]
              [(and (field inner bounded?)
                    (>= (field inner len) (field inner cap)))
               (if (condvar-timedwait-ns! (field core not-full) tok inner timeout-ns)
                   (recur v)
                   (cond
                     [(field inner closed)
                      (Err (ChanSendClosed v))]
                     [(and (field inner bounded?)
                           (>= (field inner len) (field inner cap)))
                      (Err (ChanFull v))]
                     [else
                      (chan-ring-push! inner v)
                      (condvar-signal! (field core not-empty))
                      (Ok (void))]))]
              [else
               (chan-ring-push! inner v)
               (condvar-signal! (field core not-empty))
               (Ok (void))]))))))

(define-fn (sender-close! #:forall (T) [tx : (Ref (Sender T))]) -> Unit
  (let-view ([core (shared-deref (field tx core))])
    (chan-core-close! core)))

(define-fn (sender-len #:forall (T) [tx : (Ref (Sender T))]) -> u64
  (let-view ([core (shared-deref (field tx core))])
    (let-view ([inner (mutex-lock-view (field core mu))])
      (field inner len))))

(define-fn (sender-is-closed? #:forall (T) [tx : (Ref (Sender T))]) -> bool
  (let-view ([core (shared-deref (field tx core))])
    (let-view ([inner (mutex-lock-view (field core mu))])
      (field inner closed))))

;; ============================================================================
;; Receiver Operations
;; ============================================================================

(define-fn (receiver-recv! #:forall (T) [rx : (Ref (Receiver T))]) -> (Option T)
  (let-view ([core (shared-deref (field rx core))])
    (let-view ([(inner tok) (mutex-lock-cond-view (field core mu))])
      (loop ()
        (cond
          [(> (field inner len) 0)
           (let ([item (chan-ring-pop! inner)])
             (condvar-signal! (field core not-full))
             item)]
          [(field inner closed)
           (None)]
          [else
           (condvar-wait! (field core not-empty) tok inner)
           (recur)])))))

(define-fn (receiver-try-recv! #:forall (T) [rx : (Ref (Receiver T))]) -> (Result T ChanTryRecvErr)
  (let-view ([core (shared-deref (field rx core))])
    (let-view ([inner (mutex-lock-view (field core mu))])
      (cond
        [(> (field inner len) 0)
         (match (chan-ring-pop! inner)
           [(Some item)
            (condvar-signal! (field core not-full))
            (Ok item)]
           [(None)
            (if (field inner closed)
                (Err (ChanRecvClosed))
                (Err (ChanEmpty)))])]
        [(field inner closed)
         (Err (ChanRecvClosed))]
        [else
         (Err (ChanEmpty))]))))

(define-fn (receiver-recv-timeout-ns! #:forall (T)
                                      [rx         : (Ref (Receiver T))]
                                      [timeout-ns : u64]) -> (Result T ChanTryRecvErr)
  (if (= timeout-ns 0)
      (receiver-try-recv! rx)
      (let-view ([core (shared-deref (field rx core))])
        (let-view ([(inner tok) (mutex-lock-cond-view (field core mu))])
          (loop ()
            (cond
              [(> (field inner len) 0)
               (match (chan-ring-pop! inner)
                 [(Some item)
                  (condvar-signal! (field core not-full))
                  (Ok item)]
                 [(None)
                  (if (field inner closed)
                      (Err (ChanRecvClosed))
                      (Err (ChanEmpty)))])]
              [(field inner closed)
               (Err (ChanRecvClosed))]
              [else
               (if (condvar-timedwait-ns! (field core not-empty) tok inner timeout-ns)
                   (recur)
                   (cond
                     [(> (field inner len) 0)
                      (match (chan-ring-pop! inner)
                        [(Some item)
                         (condvar-signal! (field core not-full))
                         (Ok item)]
                        [(None)
                         (if (field inner closed)
                             (Err (ChanRecvClosed))
                             (Err (ChanEmpty)))])]
                     [(field inner closed)
                      (Err (ChanRecvClosed))]
                     [else
                      (Err (ChanEmpty))]))]))))))

(define-fn (receiver-close! #:forall (T) [rx : (Ref (Receiver T))]) -> Unit
  (let-view ([core (shared-deref (field rx core))])
    (chan-core-close! core)))

(define-fn (receiver-len #:forall (T) [rx : (Ref (Receiver T))]) -> u64
  (let-view ([core (shared-deref (field rx core))])
    (let-view ([inner (mutex-lock-view (field core mu))])
      (field inner len))))

(define-fn (receiver-is-closed? #:forall (T) [rx : (Ref (Receiver T))]) -> bool
  (let-view ([core (shared-deref (field rx core))])
    (let-view ([inner (mutex-lock-view (field core mu))])
      (field inner closed))))
