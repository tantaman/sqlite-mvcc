#lang bedrock

;; Deterministic Simulation Testing (DST) Toolkit (`bedrock/std/dst`).
;;
;; Layer 2 of Bedrock's first-class DST stack:
;;   1. Antithesis-style assertion & coverage guidance hooks (`dst-always!`,
;;      `dst-never!`, `dst-sometimes!`, `dst-reachable!`, `dst-unreachable!`,
;;      `dst-expect-sometimes!`, `dst-expect-reachable!`, `dst-state!`,
;;      `dst-maximize!`, `dst-minimize!`, `dst-event!`, `dst-swarm-mask`)
;;      plus Groce Swarm Testing (`SwarmProfile`).
;;   2. `SimNet`: fault-injectable multi-node deterministic network (asymmetric
;;      partitions, drops, duplicates, reordering, latency, inboxes & delivery).
;;   3. `SimDisk`: crash-consistent volatile-cache vs. durable-`fsync` storage
;;      with 512-byte sector tearing, out-of-order writeback on power loss,
;;      and a hygienic `(with-sim-disk-fs disk tape body ...)` handler macro
;;      for `bedrock/std/sys` `Fs*` effects.
;;   4. `SimCluster`: multi-node crash/restart orchestration, monotonic node
;;      generations, virtual clock & per-node clock skew, combining `SimNet`
;;      and per-node `SimDisk`s.
;;
;; Safety & Zero-Racket guarantee:
;;   - Pure `#lang bedrock` (ZERO Racket, native `define-syntax-rule` only).
;;   - `bedrock/unsafe` is strictly encapsulated inside the 3 thin C-ABI
;;     slice-pointer wrappers (`dst-assert-raw!`, `dst-expect-raw!`,
;;     `dst-event!`). Every line of `SwarmProfile`, `SimNet`, `SimDisk`, and
;;     `SimCluster` is 100% safe (ZERO `unsafe`).

(require bedrock/unsafe
         bedrock/std/vec
         bedrock/std/option
         bedrock/std/prop
         bedrock/std/sys)

(provide
 ;; 1. Antithesis-style assertions, guidance, events & Swarm Testing
 DST_ASSERT_ALWAYS
 DST_ASSERT_SOMETIMES
 DST_ASSERT_REACHABLE
 DST_ASSERT_UNREACHABLE
 dst-site-id
 dst-always!
 dst-never!
 dst-sometimes!
 dst-expect-sometimes!
 dst-reachable!
 dst-expect-reachable!
 dst-unreachable!
 dst-state!
 dst-maximize!
 dst-minimize!
 dst-event!
 dst-swarm-mask

 SWARM_BIT_DROP
 SWARM_BIT_DUP
 SWARM_BIT_REORDER
 SWARM_BIT_CRASH
 SWARM_BIT_PARTITION
 SWARM_BIT_TEAR
 SWARM_BIT_SKEW
 SWARM_BIT_IO_FAIL
 SwarmProfile
 swarm-from-tape
 swarm-from-mask
 swarm-all-enabled
 swarm-bit?

 ;; 2. Fault-injectable multi-node deterministic network (`SimNet`)
 SimNetFaults
 sim-net-faults-clean
 sim-net-faults-harsh
 sim-net-faults-from-swarm
 SimPacket
 sim-packet-from
 sim-packet-to
 sim-packet-deliver-ns
 sim-packet-seq
 sim-packet-payload-len
 sim-packet-payload-slice
 SimNet
 sim-net-new
 sim-net-node-count
 sim-net-set-faults!
 sim-net-partition!
 sim-net-partition-both!
 sim-net-isolate!
 sim-net-heal-pair!
 sim-net-heal-all!
 sim-net-is-blocked?
 sim-net-send!
 sim-net-send-slice!
 sim-net-deliver-due!
 sim-net-deliver-next!
 sim-net-pop-inbox!
 sim-net-drop-node-packets!
 sim-net-next-delivery-ns
 sim-net-in-flight
 sim-net-inbox-len
 sim-net-sent-count
 sim-net-delivered-count
 sim-net-dropped-count
 sim-net-dup-count
 sim-net-reordered-count
 sim-net-partition-drop-count

 ;; 3. Crash-consistent power-loss block/file storage (`SimDisk`)
 SimDiskFaults
 sim-disk-faults-clean
 sim-disk-faults-harsh
 sim-disk-faults-from-swarm
 SimPendingWrite
 SimDisk
 sim-disk-new
 sim-disk-with-sector-size
 sim-disk-set-faults!
 sim-disk-size
 sim-disk-durable-size
 sim-disk-dirty-count
 sim-disk-pread
 sim-disk-pwrite!
 sim-disk-pwrite-nofail!
 sim-disk-truncate!
 sim-disk-fsync!
 sim-disk-fsync-nofail!
 sim-disk-crash!
 sim-disk-writes
 sim-disk-fsyncs
 sim-disk-crashes
 sim-disk-torn-writes
 sim-disk-dropped-writes
 sim-disk-io-errors
 sim-disk-fs-open!
 sim-disk-fs-close!
 sim-disk-fs-pread
 sim-disk-fs-pwrite!
 sim-disk-fs-fsync!
 sim-disk-fs-size
 sim-disk-fs-truncate!
 with-sim-disk-fs

 ;; 4. Multi-node simulation cluster (`SimCluster`)
 SimCluster
 sim-cluster-new
 sim-cluster-from-swarm
 sim-cluster-node-count
 sim-cluster-now-ns
 sim-cluster-node-now-ns
 sim-cluster-advance-ns!
 sim-cluster-clock-skew
 sim-cluster-set-clock-skew!
 sim-cluster-is-alive?
 sim-cluster-generation
 sim-cluster-crash-node!
 sim-cluster-restart-node!
 sim-cluster-net
 sim-cluster-net-mut
 sim-cluster-net-view
 sim-cluster-net-mut-view
 sim-cluster-disk
 sim-cluster-disk-mut
 sim-cluster-disk-view
 sim-cluster-disk-mut-view
 sim-cluster-with-disk
 sim-cluster-with-disk-mut
 sim-cluster-heal-all!
 sim-cluster-crash-count
 sim-cluster-restart-count)

;; ============================================================================
;; 1. C-ABI Runtime Hooks, Antithesis-Style Assertions & Swarm Testing
;; ============================================================================

(import-c (bedrock_dst_state [tag : u64] [state_hash : u64]) -> Unit)
(import-c (bedrock_dst_maximize [site_id : u64] [val : u64]) -> Unit)
(import-c (bedrock_dst_minimize [site_id : u64] [val : u64]) -> Unit)
(import-c (bedrock_dst_assert [site_id : u64] [kind : i32] [cond : i32]
                              [name : (Ptr u8)] [name_len : u64]) -> Unit)
(import-c (bedrock_dst_expect [site_id : u64] [kind : i32]
                              [name : (Ptr u8)] [name_len : u64]) -> Unit)
(import-c (bedrock_dst_event [ts_ns : u64] [node : u64]
                             [kind : (Ptr u8)] [kind_len : u64]
                             [detail_a : i64] [detail_b : i64]) -> Unit)
(import-c (bedrock_dst_swarm_mask) -> u64)

(define-const DST_ASSERT_ALWAYS      : i32 0)
(define-const DST_ASSERT_SOMETIMES   : i32 1)
(define-const DST_ASSERT_REACHABLE   : i32 2)
(define-const DST_ASSERT_UNREACHABLE : i32 3)

;; Deterministic 64-bit FNV-1a hash of assertion / site names.
(define-fn (dst-site-id [name : (Ref (Slice u8 n))] [n : u64]) -> u64
  (loop ([i : u64 0] [h : u64 #xCBF29CE484222325]) #:invariant (<= i n)
    (if (< i n)
        (let ([b (zext u64 (slice-ref name i))])
          (recur (+ i 1) (* (bitxor h b) #x00000100000001B3)))
        h)))

;; --- The ONLY 3 `unsafe` wrappers in this entire module ---

(define-fn (dst-assert-raw! [site-id : u64]
                            [kind : i32]
                            [cond : bool]
                            [name : (Ref (Slice u8 n))]
                            [n : u64]) -> Unit
  (unsafe
    (bedrock_dst_assert site-id kind (if cond 1 0) (slice-as-ptr name) n)))

(define-fn (dst-expect-raw! [site-id : u64]
                            [kind : i32]
                            [name : (Ref (Slice u8 n))]
                            [n : u64]) -> Unit
  (unsafe
    (bedrock_dst_expect site-id kind (slice-as-ptr name) n)))

(define-fn (dst-event! [ts-ns : u64]
                       [node : u64]
                       [kind : (Ref (Slice u8 klen))]
                       [klen : u64]
                       [detail-a : i64]
                       [detail-b : i64]) -> Unit
  (unsafe
    (bedrock_dst_event ts-ns node (slice-as-ptr kind) klen detail-a detail-b)))

;; --- Safe public assertion & coverage guidance wrappers (0 `unsafe`) ---

(define-fn (dst-always! [cond : bool]
                        [name : (Ref (Slice u8 n))]
                        [n : u64]) -> bool
  (let ([site (dst-site-id name n)])
    (dst-assert-raw! site DST_ASSERT_ALWAYS cond name n)
    cond))

(define-fn (dst-never! [cond : bool]
                       [name : (Ref (Slice u8 n))]
                       [n : u64]) -> bool
  (dst-always! (not cond) name n))

(define-fn (dst-sometimes! [cond : bool]
                           [name : (Ref (Slice u8 n))]
                           [n : u64]) -> Unit
  (let ([site (dst-site-id name n)])
    (dst-assert-raw! site DST_ASSERT_SOMETIMES cond name n)))

(define-fn (dst-expect-sometimes! [name : (Ref (Slice u8 n))]
                                  [n : u64]) -> Unit
  (let ([site (dst-site-id name n)])
    (dst-expect-raw! site DST_ASSERT_SOMETIMES name n)))

(define-fn (dst-reachable! [name : (Ref (Slice u8 n))]
                           [n : u64]) -> Unit
  (let ([site (dst-site-id name n)])
    (dst-assert-raw! site DST_ASSERT_REACHABLE #t name n)))

(define-fn (dst-expect-reachable! [name : (Ref (Slice u8 n))]
                                  [n : u64]) -> Unit
  (let ([site (dst-site-id name n)])
    (dst-expect-raw! site DST_ASSERT_REACHABLE name n)))

(define-fn (dst-unreachable! [name : (Ref (Slice u8 n))]
                             [n : u64]) -> Unit
  (let ([site (dst-site-id name n)])
    (dst-assert-raw! site DST_ASSERT_UNREACHABLE #f name n)))

(define-fn (dst-state! [tag : u64] [state-hash : u64]) -> Unit
  (bedrock_dst_state tag state-hash))

(define-fn (dst-maximize! [site-id : u64] [val : u64]) -> Unit
  (bedrock_dst_maximize site-id val))

(define-fn (dst-minimize! [site-id : u64] [val : u64]) -> Unit
  (bedrock_dst_minimize site-id val))

(define-fn (dst-swarm-mask) -> u64
  (bedrock_dst_swarm_mask))

;; --- Groce Swarm Testing (`SwarmProfile`) ---

(define-const SWARM_BIT_DROP      : u64 0)
(define-const SWARM_BIT_DUP       : u64 1)
(define-const SWARM_BIT_REORDER   : u64 2)
(define-const SWARM_BIT_CRASH     : u64 3)
(define-const SWARM_BIT_PARTITION : u64 4)
(define-const SWARM_BIT_TEAR      : u64 5)
(define-const SWARM_BIT_SKEW      : u64 6)
(define-const SWARM_BIT_IO_FAIL   : u64 7)

(define-struct SwarmProfile #:layout c
  [mask          : u64]
  [drop-pct      : u64]
  [dup-pct       : u64]
  [reorder-pct   : u64]
  [crash-pct     : u64]
  [partition-pct : u64]
  [tear-pct      : u64]
  [max-skew-ns   : u64])

(define-fn (swarm-mask-bit? [mask : u64] [bit : u64]) -> bool
  #:requires (< bit 64)
  (!= (bitand (shr mask bit) 1) 0))

(define-fn (swarm-bit? [sp : (Ref SwarmProfile)] [bit : u64]) -> bool
  #:requires (< bit 64)
  (swarm-mask-bit? (field sp mask) bit))

(define-fn (swarm-all-enabled) -> SwarmProfile
  (SwarmProfile
    #xFFFFFFFFFFFFFFFF
    15
    10
    25
    10
    15
    50
    20000000))

(define-fn (swarm-from-mask [mask : u64]) -> SwarmProfile
  (SwarmProfile
    mask
    (if (swarm-mask-bit? mask SWARM_BIT_DROP) 15 0)
    (if (swarm-mask-bit? mask SWARM_BIT_DUP) 10 0)
    (if (swarm-mask-bit? mask SWARM_BIT_REORDER) 25 0)
    (if (swarm-mask-bit? mask SWARM_BIT_CRASH) 10 0)
    (if (swarm-mask-bit? mask SWARM_BIT_PARTITION) 15 0)
    (if (swarm-mask-bit? mask SWARM_BIT_TEAR) 50 0)
    (if (swarm-mask-bit? mask SWARM_BIT_SKEW) 20000000 0)))

;; Draw a deterministic Swarm Testing regime from `tape`.
;; Consumes a fixed number of tape choices so shrinking `mask` bits toward 0
;; never shifts downstream simulation choices on the tape.
(define-fn (swarm-from-tape [tape : (Mut Tape)]) -> SwarmProfile
  (let* ([mask        (prop-u64 tape)]
         [drop-raw    (prop-range-u64 tape 1 35)]
         [dup-raw     (prop-range-u64 tape 1 25)]
         [reorder-raw (prop-range-u64 tape 1 40)]
         [crash-raw   (prop-range-u64 tape 1 20)]
         [part-raw    (prop-range-u64 tape 1 25)]
         [tear-raw    (prop-range-u64 tape 1 80)]
         [skew-ms-raw (prop-range-u64 tape 1 50)])
    (SwarmProfile
      mask
      (if (swarm-mask-bit? mask SWARM_BIT_DROP) drop-raw 0)
      (if (swarm-mask-bit? mask SWARM_BIT_DUP) dup-raw 0)
      (if (swarm-mask-bit? mask SWARM_BIT_REORDER) reorder-raw 0)
      (if (swarm-mask-bit? mask SWARM_BIT_CRASH) crash-raw 0)
      (if (swarm-mask-bit? mask SWARM_BIT_PARTITION) part-raw 0)
      (if (swarm-mask-bit? mask SWARM_BIT_TEAR) tear-raw 0)
      (if (swarm-mask-bit? mask SWARM_BIT_SKEW) (* skew-ms-raw 1000000) 0))))

;; ============================================================================
;; Internal Safe Helpers (0 `unsafe`)
;; ============================================================================

(define-fn (dst-saturating-add-u64 [a : u64] [b : u64]) -> u64
  (if (> b (- #xFFFFFFFFFFFFFFFF a))
      #xFFFFFFFFFFFFFFFF
      (+ a b)))

;; Roll a fault percentage `pct` in `0..=100` against `tape`.
;; - `pct == 0` -> `#f` without burning a tape choice.
;; - `pct >= 100` -> `#t` without burning a tape choice.
;; - `1 <= pct <= 99` -> draws `r` in `0..=99` and triggers when `r >= 100 - pct`,
;;   so shrinking `r -> 0` cleanly turns OFF non-essential faults!
(define-fn (dst-roll-pct [tape : (Mut Tape)] [pct : u64]) -> bool
  (cond
    [(= pct 0) #f]
    [(>= pct 100) #t]
    [else
     (let ([r (prop-range-u64 tape 0 99)])
       (>= r (- 100 pct)))]))

(define-fn (dst-vec-u8-from-slice [src : (Ref (Slice u8 n))] [n : u64]) -> (Vec u8)
  (let ([out : (Vec u8) (vec-with-cap #:types (u8) n)])
    (vec-append-slice-u8! out src n)
    out))

(define-fn (dst-vec-u8-clone [src : (Ref (Vec u8))]) -> (Vec u8)
  (let-view ([(s n) (vec-slice src)])
    (dst-vec-u8-from-slice s n)))

(define-fn (dst-vec-copy-into! [dst : (Mut (Vec u8))] [src : (Ref (Vec u8))]) -> Unit
  (vec-clear! dst)
  (let-view ([(s n) (vec-slice src)])
    (vec-append-slice-u8! dst s n)))

(define-fn (dst-vec-truncate-or-extend! [dst : (Mut (Vec u8))] [size : u64]) -> Unit
  (let ([cur (vec-len dst)])
    (cond
      [(< size cur) (vec-truncate! dst size)]
      [(> size cur) (vec-append-repeat-u8! dst (- size cur) 0)]
      [else (void)])))

(define-fn (dst-vec-write-at! [dst : (Mut (Vec u8))]
                              [src : (Ref (Slice u8 n))]
                              [n : u64]
                              [count : u64]
                              [off : u64]) -> bool
  #:requires (<= count n)
  (if (= count 0)
      #t
      (if (or (> count #x7FFFFFFFFFFFFFFF) (> off (- #x7FFFFFFFFFFFFFFF count)))
          #f
          (let ([end (+ off count)])
            (let ([cur (vec-len dst)])
              (when (< cur end)
                (vec-append-repeat-u8! dst (- end cur) 0)))
            (let-view ([(dsl flen) (vec-mut-slice dst)])
              (if (and (<= off flen) (<= count (- flen off)))
                  (begin
                    (slice-copy! dsl off src 0 count)
                    #t)
                  #f))))))

;; ============================================================================
;; 2. `SimNet` — Fault-Injectable Multi-Node Deterministic Network (0 `unsafe`)
;; ============================================================================

(define-struct SimNetFaults #:layout c
  [drop-pct     : u64]
  [dup-pct      : u64]
  [reorder-pct  : u64]
  [min-delay-ns : u64]
  [max-delay-ns : u64])

(define-fn (sim-net-faults-clean) -> SimNetFaults
  (SimNetFaults 0 0 0 1000000 2000000))

(define-fn (sim-net-faults-harsh) -> SimNetFaults
  (SimNetFaults 15 10 25 1000000 50000000))

(define-fn (sim-net-faults-from-swarm [sp : (Ref SwarmProfile)]) -> SimNetFaults
  (let ([max-lat : u64 (if (> (field sp reorder-pct) 0) 50000000 5000000)])
    (SimNetFaults
      (field sp drop-pct)
      (field sp dup-pct)
      (field sp reorder-pct)
      1000000
      max-lat)))

(define-struct SimPacket #:layout c
  [from       : u64]
  [to         : u64]
  [deliver-ns : u64]
  [seq        : u64]
  [payload    : (Vec u8)])

(define-fn (sim-packet-from [pkt : (Ref SimPacket)]) -> u64
  (field pkt from))

(define-fn (sim-packet-to [pkt : (Ref SimPacket)]) -> u64
  (field pkt to))

(define-fn (sim-packet-deliver-ns [pkt : (Ref SimPacket)]) -> u64
  (field pkt deliver-ns))

(define-fn (sim-packet-seq [pkt : (Ref SimPacket)]) -> u64
  (field pkt seq))

(define-fn (sim-packet-payload-len [pkt : (Ref SimPacket)]) -> u64
  (let-view ([p (field pkt payload)])
    (vec-len p)))

(define-view (sim-packet-payload-slice [pkt : (Ref SimPacket)])
  -> ([s : (Ref (Slice u8 n))] [n : u64])
  (let-view ([p (field pkt payload)]
             [(s n) (vec-slice p)])
    (yield s n)))

(define-struct SimNet #:layout c
  [num-nodes         : u64]
  [faults            : SimNetFaults]
  [blocked           : (Vec bool)]
  [in-flight         : (Vec SimPacket)]
  [inboxes           : (Vec (Vec SimPacket))]
  [sent              : u64]
  [delivered         : u64]
  [dropped           : u64]
  [duplicated        : u64]
  [reordered         : u64]
  [partition-dropped : u64]
  [next-seq          : u64])

(define-fn (sim-net-new [num-nodes : u64] [faults : SimNetFaults]) -> SimNet
  #:requires (and (> num-nodes 0) (<= num-nodes 64))
  (let* ([mat-len (* num-nodes num-nodes)]
         [blocked : (Vec bool) (vec-with-cap #:types (bool) mat-len)]
         [inboxes : (Vec (Vec SimPacket)) (vec-with-cap #:types ((Vec SimPacket)) num-nodes)])
    (for-index ([_i mat-len])
      (vec-push! blocked #f))
    (for-index ([_i num-nodes])
      (vec-push! inboxes (vec-new #:types (SimPacket))))
    (SimNet
      num-nodes
      faults
      blocked
      (vec-new #:types (SimPacket))
      inboxes
      0
      0
      0
      0
      0
      0
      1)))

(define-fn (sim-net-node-count [net : (Ref SimNet)]) -> u64
  (field net num-nodes))

(define-fn (sim-net-set-faults! [net : (Mut SimNet)] [faults : SimNetFaults]) -> Unit
  (set-field! net faults faults))

(define-fn (sim-net-set-link-blocked! [net : (Mut SimNet)]
                                      [from : u64]
                                      [to : u64]
                                      [blk : bool]) -> Unit
  (let ([n (field net num-nodes)])
    (when (and (<= n 64) (< from n) (< to n))
      (let ([idx (+ (* from n) to)])
        (let-view #:mut ([bm (field net blocked)])
          (let ([_ok (vec-set! bm idx blk)])
            (void)))))))

(define-fn (sim-net-partition! [net : (Mut SimNet)] [from : u64] [to : u64]) -> Unit
  (sim-net-set-link-blocked! net from to #t))

(define-fn (sim-net-partition-both! [net : (Mut SimNet)] [a : u64] [b : u64]) -> Unit
  (sim-net-set-link-blocked! net a b #t)
  (sim-net-set-link-blocked! net b a #t))

(define-fn (sim-net-isolate! [net : (Mut SimNet)] [node : u64]) -> Unit
  (let ([n (field net num-nodes)])
    (when (< node n)
      (for-index ([i n])
        (when (!= i node)
          (sim-net-set-link-blocked! net node i #t)
          (sim-net-set-link-blocked! net i node #t))))))

(define-fn (sim-net-heal-pair! [net : (Mut SimNet)] [a : u64] [b : u64]) -> Unit
  (sim-net-set-link-blocked! net a b #f)
  (sim-net-set-link-blocked! net b a #f))

(define-fn (sim-net-heal-all! [net : (Mut SimNet)]) -> Unit
  (let-view #:mut ([bm (field net blocked)])
    (let-view ([(sl slen) (vec-mut-slice bm)])
      (for-index ([i slen])
        (slice-set! sl i #f)))))

(define-fn (sim-net-is-blocked? [net : (Ref SimNet)] [from : u64] [to : u64]) -> bool
  (let ([n (field net num-nodes)])
    (if (and (<= n 64) (< from n) (< to n))
        (let ([idx (+ (* from n) to)])
          (let-view ([bm (field net blocked)])
            (let-view ([(sl slen) (vec-slice bm)])
              (if (< idx slen)
                  (slice-ref sl idx)
                  #t))))
        #t)))

(define-fn (sim-net-push-inbox! [net : (Mut SimNet)] [node : u64] [pkt : SimPacket]) -> Unit
  (let-view #:mut ([ibxs (field net inboxes)])
    (let-view ([(sl slen) (vec-mut-slice ibxs)])
      (when (< node slen)
        (let-view #:mut ([q (slice-at sl node)])
          (vec-push! q pkt))))))

(define-fn (sim-net-send! [net : (Mut SimNet)]
                          [tape : (Mut Tape)]
                          [now-ns : u64]
                          [from : u64]
                          [to : u64]
                          [payload : (Vec u8)]) -> bool
  (let ([n (field net num-nodes)])
    (if (or (>= from n) (>= to n))
        #f
        (begin
          (set-field! net sent (+ (field net sent) 1))
          (if (sim-net-is-blocked? net from to)
              (begin
                (set-field! net partition-dropped (+ (field net partition-dropped) 1))
                (set-field! net dropped (+ (field net dropped) 1))
                (let-view ([(k kn) (slice-lit "DROP")])
                  (dst-event! now-ns from k kn (zext i64 to) -1))
                #f)
              (let ([drop-pct    (let-view ([fl (field net faults)]) (field fl drop-pct))]
                    [dup-pct     (let-view ([fl (field net faults)]) (field fl dup-pct))]
                    [reorder-pct (let-view ([fl (field net faults)]) (field fl reorder-pct))]
                    [min-d       (let-view ([fl (field net faults)]) (field fl min-delay-ns))]
                    [max-d-raw   (let-view ([fl (field net faults)]) (field fl max-delay-ns))])
                (if (dst-roll-pct tape drop-pct)
                    (begin
                      (set-field! net dropped (+ (field net dropped) 1))
                      (let-view ([(k kn) (slice-lit "DROP")])
                        (dst-event! now-ns from k kn (zext i64 to) 0))
                      #f)
                    (let* ([max-d (if (< max-d-raw min-d) min-d max-d-raw)]
                           [base-delay (if (= min-d max-d)
                                           min-d
                                           (prop-range-u64 tape min-d max-d))]
                           [is-reord (dst-roll-pct tape reorder-pct)]
                           [extra-delay
                            (if is-reord
                                (let ([span (if (> max-d min-d) (- max-d min-d) 10000000)])
                                  (set-field! net reordered (+ (field net reordered) 1))
                                  (prop-range-u64 tape 1 (dst-saturating-add-u64 span span)))
                                0)]
                           [deliver-ns (dst-saturating-add-u64 now-ns (dst-saturating-add-u64 base-delay extra-delay))]
                           [seq (field net next-seq)])
                      (set-field! net next-seq (+ seq 1))
                      (let-view ([(k kn) (slice-lit "SEND")])
                        (dst-event! now-ns from k kn (zext i64 to) (zext i64 seq)))
                      (if (dst-roll-pct tape dup-pct)
                          (let* ([dup-payload (dst-vec-u8-clone payload)]
                                 [dup-span    (if (> max-d min-d) (- max-d min-d) 5000000)]
                                 [dup-extra   (prop-range-u64 tape 0 dup-span)]
                                 [dup-deliv   (dst-saturating-add-u64 deliver-ns dup-extra)])
                            (set-field! net duplicated (+ (field net duplicated) 1))
                            (let-view ([(k kn) (slice-lit "DUP")])
                              (dst-event! now-ns from k kn (zext i64 to) (zext i64 seq)))
                            (let-view #:mut ([inf (field net in-flight)])
                              (vec-push! inf (SimPacket from to deliver-ns seq payload))
                              (vec-push! inf (SimPacket from to dup-deliv seq dup-payload)))
                            #t)
                          (begin
                            (let-view #:mut ([inf (field net in-flight)])
                              (vec-push! inf (SimPacket from to deliver-ns seq payload)))
                            #t))))))))))

(define-fn (sim-net-send-slice! [net : (Mut SimNet)]
                                [tape : (Mut Tape)]
                                [now-ns : u64]
                                [from : u64]
                                [to : u64]
                                [s : (Ref (Slice u8 n))]
                                [n : u64]) -> bool
  (let ([buf (dst-vec-u8-from-slice s n)])
    (sim-net-send! net tape now-ns from to buf)))

;; Find index of the earliest due packet (smallest `(deliver-ns, seq)`) with
;; `deliver-ns <= now-ns`, or `(None)` if none are due.
(define-fn (sim-net-find-earliest-due [net : (Ref SimNet)] [now-ns : u64]) -> (Option u64)
  (let-view ([inf (field net in-flight)])
    (let ([cnt (vec-len inf)])
      (var ([found : bool #f])
        (var ([best-idx : u64 0])
          (var ([best-ns : u64 0])
            (var ([best-seq : u64 0])
              (for-index ([i cnt])
                (let ([_u
                       (vec-with-ref #:types (SimPacket Unit) inf i
                         (lambda ([p : (Ref SimPacket)])
                           (let ([dns (field p deliver-ns)])
                             (when (<= dns now-ns)
                               (let ([sq (field p seq)])
                                 (when (or (not found)
                                           (< dns best-ns)
                                           (and (= dns best-ns) (< sq best-seq)))
                                   (set! found #t)
                                   (set! best-idx i)
                                   (set! best-ns dns)
                                   (set! best-seq sq))))))
                         (void))])
                  (void)))
              (if found (Some best-idx) (None)))))))))

(define-fn (sim-net-deliver-due! [net : (Mut SimNet)] [now-ns : u64]) -> u64
  (loop ([delivered-now : u64 0])
    (match (sim-net-find-earliest-due net now-ns)
      [(None) delivered-now]
      [(Some idx)
       (let ([removed
              (let-view #:mut ([inf (field net in-flight)])
                (vec-swap-remove! inf idx))])
         (match removed
           [(VecNone) delivered-now]
           [(VecSome pkt)
            (let ([src (field pkt from)]
                  [dst (field pkt to)])
              (if (sim-net-is-blocked? net src dst)
                  (begin
                    (set-field! net partition-dropped (+ (field net partition-dropped) 1))
                    (set-field! net dropped (+ (field net dropped) 1))
                    (let-view ([(k kn) (slice-lit "DROP")])
                      (dst-event! now-ns src k kn (zext i64 dst) -1))
                    (recur delivered-now))
                  (begin
                    (sim-net-push-inbox! net dst pkt)
                    (set-field! net delivered (+ (field net delivered) 1))
                    (recur (+ delivered-now 1)))))]))])))

(define-fn (sim-net-count-due [net : (Ref SimNet)] [now-ns : u64]) -> u64
  (let-view ([inf (field net in-flight)])
    (let ([cnt (vec-len inf)])
      (var ([due : u64 0])
        (for-index ([i cnt])
          (let ([is-due (vec-with-ref #:types (SimPacket bool) inf i
                          (lambda ([p : (Ref SimPacket)])
                            (<= (field p deliver-ns) now-ns))
                          #f)])
            (when is-due
              (set! due (+ due 1)))))
        due))))

(define-fn (sim-net-find-nth-due [net : (Ref SimNet)] [now-ns : u64] [nth : u64]) -> (Option u64)
  (let-view ([inf (field net in-flight)])
    (let ([cnt (vec-len inf)])
      (var ([seen : u64 0])
        (var ([found : bool #f])
          (var ([picked : u64 0])
            (for-index ([i cnt])
              (unless found
                (let ([is-due (vec-with-ref #:types (SimPacket bool) inf i
                                (lambda ([p : (Ref SimPacket)])
                                  (<= (field p deliver-ns) now-ns))
                                #f)])
                  (when is-due
                    (if (= seen nth)
                        (begin
                          (set! found #t)
                          (set! picked i))
                        (set! seen (+ seen 1)))))))
            (if found (Some picked) (None))))))))

(define-fn (sim-net-deliver-next! [net : (Mut SimNet)]
                                  [tape : (Mut Tape)]
                                  [now-ns : u64]) -> (Option SimPacket)
  (loop ()
    (let ([due (sim-net-count-due net now-ns)])
      (if (= due 0)
          (None)
          (let* ([nth (if (= due 1) 0 (prop-range-u64 tape 0 (- due 1)))]
                 [idx-opt (sim-net-find-nth-due net now-ns nth)])
            (match idx-opt
              [(None) (None)]
              [(Some idx)
               (let ([removed
                      (let-view #:mut ([inf (field net in-flight)])
                        (vec-swap-remove! inf idx))])
                 (match removed
                   [(VecNone) (None)]
                   [(VecSome pkt)
                    (let ([src (field pkt from)]
                          [dst (field pkt to)])
                      (if (sim-net-is-blocked? net src dst)
                          (begin
                            (set-field! net partition-dropped (+ (field net partition-dropped) 1))
                            (set-field! net dropped (+ (field net dropped) 1))
                            (let-view ([(k kn) (slice-lit "DROP")])
                              (dst-event! now-ns src k kn (zext i64 dst) -1))
                            (recur))
                          (begin
                            (set-field! net delivered (+ (field net delivered) 1))
                            (Some pkt))))]))]))))))

(define-fn (sim-net-pop-inbox! [net : (Mut SimNet)] [node : u64]) -> (Option SimPacket)
  (let-view #:mut ([ibxs (field net inboxes)])
    (let-view ([(sl slen) (vec-mut-slice ibxs)])
      (if (< node slen)
          (let-view #:mut ([q (slice-at sl node)])
            (let ([qlen (vec-len q)])
              (if (= qlen 0)
                  (None)
                  (let ([swaps (- qlen 1)])
                    (for-index ([i swaps])
                      (let ([_ok (vec-swap! q i (+ i 1))])
                        (void)))
                    (match (vec-pop! q)
                      [(VecSome pkt) (Some pkt)]
                      [(VecNone) (None)])))))
          (None)))))

(define-fn (sim-net-drop-node-packets! [net : (Mut SimNet)] [node : u64]) -> Unit
  (let-view #:mut ([ibxs (field net inboxes)])
    (let-view ([(sl slen) (vec-mut-slice ibxs)])
      (when (< node slen)
        (let-view #:mut ([q (slice-at sl node)])
          (vec-clear! q))))))

(define-fn (sim-net-next-delivery-ns [net : (Ref SimNet)]) -> (Option u64)
  (let-view ([inf (field net in-flight)])
    (let ([cnt (vec-len inf)])
      (if (= cnt 0)
          (None)
          (var ([found : bool #f])
            (var ([best : u64 0])
              (for-index ([i cnt])
                (let ([_u
                       (vec-with-ref #:types (SimPacket Unit) inf i
                         (lambda ([p : (Ref SimPacket)])
                           (let ([dns (field p deliver-ns)])
                             (when (or (not found) (< dns best))
                               (set! found #t)
                               (set! best dns))))
                         (void))])
                  (void)))
              (if found (Some best) (None))))))))

(define-fn (sim-net-in-flight [net : (Ref SimNet)]) -> u64
  (let-view ([inf (field net in-flight)])
    (vec-len inf)))

(define-fn (sim-net-inbox-len [net : (Ref SimNet)] [node : u64]) -> u64
  (let-view ([ibxs (field net inboxes)])
    (vec-with-ref #:types ((Vec SimPacket) u64) ibxs node
      (lambda ([q : (Ref (Vec SimPacket))])
        (vec-len q))
      0)))

(define-fn (sim-net-sent-count [net : (Ref SimNet)]) -> u64
  (field net sent))

(define-fn (sim-net-delivered-count [net : (Ref SimNet)]) -> u64
  (field net delivered))

(define-fn (sim-net-dropped-count [net : (Ref SimNet)]) -> u64
  (field net dropped))

(define-fn (sim-net-dup-count [net : (Ref SimNet)]) -> u64
  (field net duplicated))

(define-fn (sim-net-reordered-count [net : (Ref SimNet)]) -> u64
  (field net reordered))

(define-fn (sim-net-partition-drop-count [net : (Ref SimNet)]) -> u64
  (field net partition-dropped))

;; ============================================================================
;; 3. `SimDisk` — Crash-Consistent Power-Loss Block/File Storage (0 `unsafe`)
;; ============================================================================

(define-struct SimDiskFaults #:layout c
  [write-fail-pct        : u64]
  [fsync-fail-pct        : u64]
  [tear-pct              : u64]
  [persist-unflushed-pct : u64])

(define-fn (sim-disk-faults-clean) -> SimDiskFaults
  (SimDiskFaults 0 0 50 30))

(define-fn (sim-disk-faults-harsh) -> SimDiskFaults
  (SimDiskFaults 5 5 60 35))

(define-fn (sim-disk-faults-from-swarm [sp : (Ref SwarmProfile)]) -> SimDiskFaults
  (let* ([io-fail? (swarm-bit? sp SWARM_BIT_IO_FAIL)]
         [wf       (if io-fail? 5 0)]
         [ff       (if io-fail? 5 0)]
         [tp       (field sp tear-pct)]
         [pu       (if (or (> (field sp crash-pct) 0) (> tp 0)) 30 0)])
    (SimDiskFaults wf ff tp pu)))

(define-struct SimPendingWrite #:layout c
  [off         : u64]
  [data        : (Vec u8)]
  [is-truncate : bool]
  [trunc-size  : u64])

(define-struct SimDisk #:layout c
  [durable        : (Vec u8)]
  [volatile       : (Vec u8)]
  [pending        : (Vec SimPendingWrite)]
  [sector-size    : u64]
  [faults         : SimDiskFaults]
  [writes         : u64]
  [fsyncs         : u64]
  [crashes        : u64]
  [torn-writes    : u64]
  [dropped-writes : u64]
  [io-errors      : u64]
  [open-count     : u64])

(define-fn (sim-disk-with-sector-size [faults : SimDiskFaults] [sector-size : u64]) -> SimDisk
  #:requires (> sector-size 0)
  (SimDisk
    (vec-new #:types (u8))
    (vec-new #:types (u8))
    (vec-new #:types (SimPendingWrite))
    sector-size
    faults
    0
    0
    0
    0
    0
    0
    0))

(define-fn (sim-disk-new [faults : SimDiskFaults]) -> SimDisk
  (sim-disk-with-sector-size faults 512))

(define-fn (sim-disk-set-faults! [d : (Mut SimDisk)] [faults : SimDiskFaults]) -> Unit
  (set-field! d faults faults))

(define-fn (sim-disk-size [d : (Ref SimDisk)]) -> u64
  (let-view ([v (field d volatile)])
    (vec-len v)))

(define-fn (sim-disk-durable-size [d : (Ref SimDisk)]) -> u64
  (let-view ([dur (field d durable)])
    (vec-len dur)))

(define-fn (sim-disk-dirty-count [d : (Ref SimDisk)]) -> u64
  (let-view ([p (field d pending)])
    (vec-len p)))

(define-fn (sim-disk-pread [d : (Ref SimDisk)]
                           [buf : (Mut (Slice u8 n))]
                           [n : u64]
                           [off : u64]) -> i64
  (let-view ([v (field d volatile)])
    (let-view ([(src flen) (vec-slice v)])
      (if (>= off flen)
          (trunc i64 0)
          (let* ([avail (- flen off)]
                 [to-read (if (< n avail) n avail)])
            (when (> to-read 0)
              (slice-copy! buf 0 src off to-read))
            (zext i64 to-read))))))

(define-fn (sim-disk-pwrite-nofail! [d : (Mut SimDisk)]
                                    [buf : (Ref (Slice u8 n))]
                                    [n : u64]
                                    [off : u64]) -> i64
  (let ([ok (let-view #:mut ([v (field d volatile)])
              (dst-vec-write-at! v buf n n off))])
    (if ok
        (begin
          (when (> n 0)
            (let-view #:mut ([pend (field d pending)])
              (vec-push! pend (SimPendingWrite off (dst-vec-u8-from-slice buf n) #f 0))))
          (set-field! d writes (+ (field d writes) 1))
          (zext i64 n))
        (begin
          (set-field! d io-errors (+ (field d io-errors) 1))
          -5))))

(define-fn (sim-disk-pwrite! [d : (Mut SimDisk)]
                             [tape : (Mut Tape)]
                             [buf : (Ref (Slice u8 n))]
                             [n : u64]
                             [off : u64]) -> i64
  (let ([wfp (let-view ([fl (field d faults)]) (field fl write-fail-pct))])
    (if (dst-roll-pct tape wfp)
        (begin
          (set-field! d io-errors (+ (field d io-errors) 1))
          -5)
        (sim-disk-pwrite-nofail! d buf n off))))

(define-fn (sim-disk-truncate! [d : (Mut SimDisk)] [size : u64]) -> i32
  (let-view #:mut ([v (field d volatile)])
    (dst-vec-truncate-or-extend! v size))
  (let-view #:mut ([pend (field d pending)])
    (vec-push! pend (SimPendingWrite 0 (vec-new #:types (u8)) #t size)))
  (set-field! d writes (+ (field d writes) 1))
  0)

(define-fn (sim-disk-fsync-nofail! [d : (Mut SimDisk)]) -> i32
  (let-view #:mut ([dur (field d durable)]
                   [vol (field d volatile)]
                   [pend (field d pending)])
    (dst-vec-copy-into! dur vol)
    (vec-clear! pend))
  (set-field! d fsyncs (+ (field d fsyncs) 1))
  0)

(define-fn (sim-disk-fsync! [d : (Mut SimDisk)] [tape : (Mut Tape)]) -> i32
  (let ([ffp (let-view ([fl (field d faults)]) (field fl fsync-fail-pct))])
    (if (dst-roll-pct tape ffp)
        (begin
          (set-field! d io-errors (+ (field d io-errors) 1))
          -5)
        (sim-disk-fsync-nofail! d))))

;; Choose a torn prefix length strictly in `1..wlen-1`:
;; - When the write crosses at least one `sector-size` boundary, picks a
;;   sector-aligned prefix cut point `first-rem + k * sector-size`.
;; - When the write lies inside a single sector, picks a partial byte prefix
;;   in `1..wlen-1`.
(define-fn (sim-disk-pick-torn-len [tape : (Mut Tape)]
                                   [off : u64]
                                   [wlen : u64]
                                   [sector-size : u64]) -> u64
  #:requires (and (> wlen 1) (> sector-size 0))
  (let* ([rem-off   (rem off sector-size)]
         [first-rem (- sector-size rem-off)])
    (if (< first-rem wlen)
        (let* ([after-first (- wlen first-rem)]
               [extra-full  (/ (- after-first 1) sector-size)]
               [cut-idx     (if (= extra-full 0) 0 (prop-range-u64 tape 0 extra-full))]
               [torn        (+ first-rem (* cut-idx sector-size))])
          (if (and (> torn 0) (< torn wlen)) torn first-rem))
        (prop-range-u64 tape 1 (- wlen 1)))))

;; Internal power-loss simulation with caller-supplied timestamp & node ID.
(define-fn (sim-disk-crash-with-meta! [d : (Mut SimDisk)]
                                      [tape : (Mut Tape)]
                                      [ts-ns : u64]
                                      [node : u64]) -> u64
  (let* ([sec-raw (field d sector-size)]
         [sec     (if (= sec-raw 0) 512 sec-raw)]
         [ppct    (let-view ([fl (field d faults)]) (field fl persist-unflushed-pct))]
         [tpct    (let-view ([fl (field d faults)]) (field fl tear-pct))])
    (var ([local-torn : u64 0])
      (var ([local-dropped : u64 0])
        (let-view #:mut ([dur  (field d durable)]
                         [vol  (field d volatile)]
                         [pend (field d pending)])
          (let ([plen (vec-len pend)])
            (for-index ([i plen])
              (let ([_u
                     (vec-with-ref #:types (SimPendingWrite Unit) pend i
                       (lambda ([pw : (Ref SimPendingWrite)])
                         (if (field pw is-truncate)
                             (if (dst-roll-pct tape ppct)
                                 (dst-vec-truncate-or-extend! dur (field pw trunc-size))
                                 (set! local-dropped (+ local-dropped 1)))
                             (let ([off  (field pw off)]
                                   [wlen (let-view ([wd (field pw data)]) (vec-len wd))])
                               (if (dst-roll-pct tape ppct)
                                   (let-view ([wd (field pw data)]
                                              [(ws wn) (vec-slice wd)])
                                     (let ([_ok (dst-vec-write-at! dur ws wn wn off)])
                                       (void)))
                                   (if (and (> wlen 1) (dst-roll-pct tape tpct))
                                       (let* ([tlen (sim-disk-pick-torn-len tape off wlen sec)])
                                         (let-view ([wd (field pw data)]
                                                    [(ws wn) (vec-slice wd)])
                                           (let ([safe-tlen (if (<= tlen wn) tlen wn)])
                                             (let ([_ok (dst-vec-write-at! dur ws wn safe-tlen off)])
                                               (void))))
                                         (set! local-torn (+ local-torn 1)))
                                       (set! local-dropped (+ local-dropped 1)))))))
                       (void))])
                (void))))
          (vec-clear! pend)
          (dst-vec-copy-into! vol dur))
        (set-field! d crashes (+ (field d crashes) 1))
        (set-field! d torn-writes (+ (field d torn-writes) local-torn))
        (set-field! d dropped-writes (+ (field d dropped-writes) local-dropped))
        (let-view ([(k kn) (slice-lit "DISK_CRASH")])
          (dst-event! ts-ns node k kn (zext i64 local-torn) (zext i64 local-dropped)))
        (+ local-torn local-dropped)))))

;; Simulate sudden power loss against `durable` platter bytes.
;; Walks all un-fsynced `pending` writes/truncates, randomly persisting,
;; sector-tearing, or dropping each according to `faults` & `tape`, then
;; discards volatile cache and reloads `volatile` from post-crash `durable`.
(define-fn (sim-disk-crash! [d : (Mut SimDisk)] [tape : (Mut Tape)]) -> u64
  (sim-disk-crash-with-meta! d tape 0 0))

(define-fn (sim-disk-writes [d : (Ref SimDisk)]) -> u64
  (field d writes))

(define-fn (sim-disk-fsyncs [d : (Ref SimDisk)]) -> u64
  (field d fsyncs))

(define-fn (sim-disk-crashes [d : (Ref SimDisk)]) -> u64
  (field d crashes))

(define-fn (sim-disk-torn-writes [d : (Ref SimDisk)]) -> u64
  (field d torn-writes))

(define-fn (sim-disk-dropped-writes [d : (Ref SimDisk)]) -> u64
  (field d dropped-writes))

(define-fn (sim-disk-io-errors [d : (Ref SimDisk)]) -> u64
  (field d io-errors))

;; Single-file `Fs*` effect bridge helpers for `with-sim-disk-fs` (fd 1, -9 EBADF if closed).

(define-fn (sim-disk-fs-open! [d : (Mut SimDisk)]) -> i32
  (set-field! d open-count (+ (field d open-count) 1))
  1)

(define-fn (sim-disk-fs-close! [d : (Mut SimDisk)] [fd : i32]) -> i32
  (if (and (= fd 1) (> (field d open-count) 0))
      (begin
        (set-field! d open-count (- (field d open-count) 1))
        0)
      -9))

(define-fn (sim-disk-fs-pread [d : (Ref SimDisk)]
                              [fd : i32]
                              [buf : (Mut (Slice u8 n))]
                              [n : u64]
                              [off : u64]) -> i64
  (if (and (= fd 1) (> (field d open-count) 0))
      (sim-disk-pread d buf n off)
      -9))

(define-fn (sim-disk-fs-pwrite! [d : (Mut SimDisk)]
                                [tape : (Mut Tape)]
                                [fd : i32]
                                [buf : (Ref (Slice u8 n))]
                                [n : u64]
                                [off : u64]) -> i64
  (if (and (= fd 1) (> (field d open-count) 0))
      (sim-disk-pwrite! d tape buf n off)
      -9))

(define-fn (sim-disk-fs-fsync! [d : (Mut SimDisk)]
                               [tape : (Mut Tape)]
                               [fd : i32]) -> i32
  (if (and (= fd 1) (> (field d open-count) 0))
      (sim-disk-fsync! d tape)
      -9))

(define-fn (sim-disk-fs-size [d : (Ref SimDisk)] [fd : i32]) -> i64
  (if (and (= fd 1) (> (field d open-count) 0))
      (zext i64 (sim-disk-size d))
      -9))

(define-fn (sim-disk-fs-truncate! [d : (Mut SimDisk)] [fd : i32] [size : u64]) -> i32
  (if (and (= fd 1) (> (field d open-count) 0))
      (sim-disk-truncate! d size)
      -9))

;; Hygienic native macro handling `bedrock/std/sys` `Fs*` effects onto `SimDisk`.
(define-syntax-rule (with-sim-disk-fs disk tape body0 body ...)
  (handle (begin body0 body ...)
    [(FsOpen _path _plen)    (sim-disk-fs-open! disk)]
    [(FsClose fd)            (sim-disk-fs-close! disk fd)]
    [(FsPread fd buf n off)  (sim-disk-fs-pread disk fd buf n off)]
    [(FsPwrite fd buf n off) (sim-disk-fs-pwrite! disk tape fd buf n off)]
    [(FsFsync fd)            (sim-disk-fs-fsync! disk tape fd)]
    [(FsSize fd)             (sim-disk-fs-size disk fd)]
    [(FsTruncate fd sz)      (sim-disk-fs-truncate! disk fd sz)]))

;; ============================================================================
;; 4. `SimCluster` — Multi-Node Crash, Reboot, Virtual Clock & Skew (0 `unsafe`)
;; ============================================================================

(define-struct SimCluster #:layout c
  [num-nodes      : u64]
  [now-ns         : u64]
  [alive          : (Vec bool)]
  [generations    : (Vec u64)]
  [clock-skews    : (Vec i64)]
  [net            : SimNet]
  [disks          : (Vec SimDisk)]
  [total-crashes  : u64]
  [total-restarts : u64])

(define-fn (sim-cluster-new [num-nodes : u64]
                            [net-faults : SimNetFaults]
                            [disk-faults : SimDiskFaults]) -> SimCluster
  #:requires (and (> num-nodes 0) (<= num-nodes 64))
  (let ([alive  : (Vec bool)    (vec-with-cap #:types (bool) num-nodes)]
        [gens   : (Vec u64)     (vec-with-cap #:types (u64) num-nodes)]
        [skews  : (Vec i64)     (vec-with-cap #:types (i64) num-nodes)]
        [disks  : (Vec SimDisk) (vec-with-cap #:types (SimDisk) num-nodes)])
    (for-index ([_i num-nodes])
      (vec-push! alive #t)
      (vec-push! gens 0)
      (vec-push! skews 0)
      (vec-push! disks (sim-disk-new disk-faults)))
    (SimCluster
      num-nodes
      0
      alive
      gens
      skews
      (sim-net-new num-nodes net-faults)
      disks
      0
      0)))

(define-fn (sim-cluster-from-swarm [num-nodes : u64]
                                   [sp : (Ref SwarmProfile)]
                                   [tape : (Mut Tape)]) -> SimCluster
  #:requires (and (> num-nodes 0) (<= num-nodes 64))
  (let ([c : SimCluster (sim-cluster-new num-nodes
                                         (sim-net-faults-from-swarm sp)
                                         (sim-disk-faults-from-swarm sp))]
        [max-skew (field sp max-skew-ns)])
    (when (> max-skew 0)
      (let ([lim : i64 (if (> max-skew #x3FFFFFFFFFFFFFFF)
                           #x3FFFFFFFFFFFFFFF
                           (zext i64 max-skew))])
        (for-index ([i num-nodes])
          (let ([sk (prop-range-i64 tape (- 0 lim) lim)])
            (let-view #:mut ([sks (field c clock-skews)])
              (let ([_ok (vec-set! sks i sk)])
                (void)))))))
    c))

(define-fn (sim-cluster-node-count [c : (Ref SimCluster)]) -> u64
  (field c num-nodes))

(define-fn (sim-cluster-now-ns [c : (Ref SimCluster)]) -> u64
  (field c now-ns))

(define-fn (sim-cluster-clock-skew [c : (Ref SimCluster)] [node : u64]) -> i64
  (let-view ([sks (field c clock-skews)])
    (let-view ([(sl slen) (vec-slice sks)])
      (if (< node slen)
          (slice-ref sl node)
          0))))

(define-fn (sim-cluster-set-clock-skew! [c : (Mut SimCluster)]
                                        [node : u64]
                                        [skew-ns : i64]) -> Unit
  (let-view #:mut ([sks (field c clock-skews)])
    (let ([_ok (vec-set! sks node skew-ns)])
      (void))))

(define-fn (sim-cluster-node-now-ns [c : (Ref SimCluster)] [node : u64]) -> u64
  (let ([now  (field c now-ns)]
        [skew (sim-cluster-clock-skew c node)])
    (if (>= skew 0)
        (dst-saturating-add-u64 now (zext u64 skew))
        (let* ([zero : u64 0]
               [mag  (- zero (zext u64 skew))])
          (if (<= now mag)
              0
              (- now mag))))))

(define-fn (sim-cluster-advance-ns! [c : (Mut SimCluster)] [delta-ns : u64]) -> u64
  (let ([next (dst-saturating-add-u64 (field c now-ns) delta-ns)])
    (set-field! c now-ns next)
    next))

(define-fn (sim-cluster-is-alive? [c : (Ref SimCluster)] [node : u64]) -> bool
  (let-view ([al (field c alive)])
    (let-view ([(sl slen) (vec-slice al)])
      (if (< node slen)
          (slice-ref sl node)
          #f))))

(define-fn (sim-cluster-generation [c : (Ref SimCluster)] [node : u64]) -> u64
  (let-view ([gs (field c generations)])
    (let-view ([(sl slen) (vec-slice gs)])
      (if (< node slen)
          (slice-ref sl node)
          0))))

(define-fn (sim-cluster-crash-node! [c : (Mut SimCluster)]
                                    [tape : (Mut Tape)]
                                    [node : u64]) -> Unit
  (when (< node (field c num-nodes))
    (let-view #:mut ([al (field c alive)])
      (let ([_ok (vec-set! al node #f)])
        (void)))
    (let ([now (field c now-ns)])
      (let ([lost
             (let-view #:mut ([ds (field c disks)])
               (let-view ([(sl slen) (vec-mut-slice ds)])
                 (if (< node slen)
                     (let-view #:mut ([d (slice-at sl node)])
                       (sim-disk-crash-with-meta! d tape now node))
                     0)))])
        (let-view #:mut ([n (field c net)])
          (sim-net-drop-node-packets! n node))
        (set-field! c total-crashes (+ (field c total-crashes) 1))
        (let ([gen (sim-cluster-generation c node)])
          (let-view ([(k kn) (slice-lit "CRASH")])
            (dst-event! now node k kn (zext i64 gen) (zext i64 lost))))))))

(define-fn (sim-cluster-restart-node! [c : (Mut SimCluster)] [node : u64]) -> u64
  (if (>= node (field c num-nodes))
      0
      (let ([new-gen (+ (sim-cluster-generation c node) 1)])
        (let-view #:mut ([al (field c alive)])
          (let ([_ok (vec-set! al node #t)])
            (void)))
        (let-view #:mut ([gs (field c generations)])
          (let ([_ok (vec-set! gs node new-gen)])
            (void)))
        (set-field! c total-restarts (+ (field c total-restarts) 1))
        (let ([now (field c now-ns)])
          (let-view ([(k kn) (slice-lit "RESTART")])
            (dst-event! now node k kn (zext i64 new-gen) 0)))
        new-gen)))

;; Safe borrowed accessors & views for `SimCluster.net` and `SimCluster.disks`.

(define-fn (sim-cluster-net [c : (Ref SimCluster)]) -> (Ref SimNet)
  #:from (c)
  (let-view ([n (field c net)])
    n))

(define-fn (sim-cluster-net-mut [c : (Mut SimCluster)]) -> (Mut SimNet)
  #:from (c)
  (let-view #:mut ([n (field c net)])
    n))

(define-view (sim-cluster-net-view [c : (Ref SimCluster)]) -> [n : (Ref SimNet)]
  (let-view ([n (field c net)])
    (yield n)))

(define-view (sim-cluster-net-mut-view [c : (Mut SimCluster)]) -> [n : (Mut SimNet)]
  (let-view #:mut ([n (field c net)])
    (yield n)))

(define-fn (sim-cluster-disk [c : (Ref SimCluster)] [node : u64]) -> (Option (Ref SimDisk))
  #:from (c)
  (let-view ([ds (field c disks)])
    (vec-get ds node)))

(define-fn (sim-cluster-disk-mut [c : (Mut SimCluster)] [node : u64]) -> (Option (Mut SimDisk))
  #:from (c)
  (let-view #:mut ([ds (field c disks)])
    (vec-get-mut ds node)))

(define-view (sim-cluster-disk-view [c : (Ref SimCluster)] [node : u64]) -> [d : (Ref SimDisk)]
  #:effects (VecOutOfBounds)
  (let-view ([ds (field c disks)]
             [d  (vec-at ds node)])
    (yield d)))

(define-view (sim-cluster-disk-mut-view [c : (Mut SimCluster)] [node : u64]) -> [d : (Mut SimDisk)]
  #:effects (VecOutOfBounds)
  (let-view #:mut ([ds (field c disks)])
    (let-view ([d (vec-at-mut ds node)])
      (yield d))))

(define-fn (sim-cluster-with-disk #:forall (R)
                                  [c : (Ref SimCluster)]
                                  [node : u64]
                                  [f : (Fn ([d : (Ref SimDisk)]) -> R)]
                                  [default : R]) -> R
  (let-view ([ds (field c disks)])
    (vec-with-ref #:types (SimDisk R) ds node f default)))

(define-fn (sim-cluster-with-disk-mut #:forall (R)
                                      [c : (Mut SimCluster)]
                                      [node : u64]
                                      [f : (Fn ([d : (Mut SimDisk)]) -> R)]
                                      [default : R]) -> R
  (let-view #:mut ([ds (field c disks)])
    (vec-with-mut #:types (SimDisk R) ds node f default)))

(define-fn (sim-cluster-heal-all! [c : (Mut SimCluster)]) -> Unit
  (let-view #:mut ([n (field c net)])
    (sim-net-heal-all! n))
  (let ([cnt (field c num-nodes)])
    (var ([restarted : u64 0])
      (for-index ([i cnt])
        (unless (sim-cluster-is-alive? c i)
          (let ([_g (sim-cluster-restart-node! c i)])
            (set! restarted (+ restarted 1)))))
      (let ([now (field c now-ns)])
        (let-view ([(k kn) (slice-lit "HEAL")])
          (dst-event! now 0 k kn (zext i64 restarted) 0))))))

(define-fn (sim-cluster-crash-count [c : (Ref SimCluster)]) -> u64
  (field c total-crashes))

(define-fn (sim-cluster-restart-count [c : (Ref SimCluster)]) -> u64
  (field c total-restarts))
