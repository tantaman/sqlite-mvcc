#lang bedrock

;; 0-Unsafe, Z3-Verified Simulated-Latency Async In-Memory Object Store (`sqlite/s3-mem.rkt`).
;;
;; Migrates Section 3 of `sqlite/s3_store.c` (~800 LOC of manual hash tables,
;; binary min-heap, refcounting, fault injection, and named `mem://` bucket
;; registry) into 100% safe `#lang bedrock`:
;;   - 64-way sharded `OnceBox` store registry (zero raw pointers across threads)
;;   - O(1) SwissTable `(HashMap Bytes MemObject)` per store
;;   - Binary min-heap `(Vec MemOp)` ordered by `(deadline-ns, submit-seq)`
;;   - Exact parity with `db_object_store_mem_*` and `mem://` URI registry
;;   - Zero `unsafe`, zero `import-c` (all OS primitives are typed effects)

(require bedrock/std/vec
         bedrock/std/hashmap
         bedrock/std/sync
         bedrock/std/once
         bedrock/std/bytes-sugar
         "../common/bytes.rkt")

(provide S3_OBJ_OK
         S3_OBJ_ERR
         S3_OBJ_CAS_CONFLICT
         S3_OBJ_NOT_FOUND
         S3_OBJ_NOT_MODIFIED
         S3_OBJ_PENDING
         MEM_OP_GET_RANGE
         MEM_OP_GET_HEAD
         MEM_OP_PUT
         MEM_OP_PUT_CAS
         MEM_OP_DELETE
         MemStats
         MemMonoNs
         MemSpawnTimer
         MemJoinThread
         MemInstallAtexit
         MemInvokeCb
         s3-mem-create!
         s3-mem-retain!
         s3-mem-destroy!
         s3-mem-set-latency!
         s3-mem-inject-fail-next!
         s3-mem-get-stats
         s3-mem-submit-get-range!
         s3-mem-submit-get-head!
         s3-mem-submit-put!
         s3-mem-submit-put-cas!
         s3-mem-submit-delete!
         s3-mem-timer-loop!
         s3-mem-registry-open!
         s3-mem-registry-shutdown!)

;; ============================================================================
;; Constants & Effects
;; ============================================================================

(define-const S3_OBJ_OK           : i32  0)
(define-const S3_OBJ_ERR          : i32 -1)
(define-const S3_OBJ_CAS_CONFLICT : i32 -2)
(define-const S3_OBJ_NOT_FOUND    : i32 -3)
(define-const S3_OBJ_NOT_MODIFIED : i32 -4)
(define-const S3_OBJ_PENDING      : i32 -100)

(define-const MEM_OP_GET_RANGE    : i32 0)
(define-const MEM_OP_GET_HEAD     : i32 1)
(define-const MEM_OP_PUT          : i32 2)
(define-const MEM_OP_PUT_CAS      : i32 3)
(define-const MEM_OP_DELETE       : i32 4)

(define-const MEM_SHARDS          : u64 64)
(define-const MEM_MAX_SLEEP_NS    : u64 3600000000000)

(define-effect (MemMonoNs) -> u64 #:call)
(define-effect (MemSpawnTimer [mem-id : u64]) -> u64 #:call)
(define-effect (MemJoinThread [th : u64]) -> Unit #:call)
(define-effect (MemInstallAtexit) -> Unit #:call)
(define-effect (MemInvokeCb [cb-fn : u64] [cb-ctx : u64] [status : i32]
                            [data : (Ref (Slice u8 dlen))] [dlen : u64]
                            [etag : (Ref (Slice u8 elen))] [elen : u64]) -> Unit #:call)

;; ============================================================================
;; Data Structures
;; ============================================================================

(define-struct MemStats #:layout c
  [gets             : u64]
  [puts             : u64]
  [cas-puts         : u64]
  [cas-conflicts    : u64]
  [deletes          : u64]
  [bytes-read       : u64]
  [bytes-written    : u64]
  [active-in-flight : u64]
  [peak-in-flight   : u64])

(define-fn (mem-stats-zero) -> MemStats
  (MemStats 0 0 0 0 0 0 0 0 0))

(define-struct MemObject #:layout c
  [data : Bytes]
  [etag : Bytes])

(define-struct MemOp #:layout c
  [kind              : i32]
  [deadline-ns       : u64]
  [submit-seq        : u64]
  [key               : Bytes]
  [offset            : u64]
  [length            : u64]
  [data              : Bytes]
  [has-if-match      : bool]
  [if-match          : Bytes]
  [has-if-none-match : bool]
  [if-none-match     : Bytes]
  [cb-fn             : u64]
  [cb-ctx            : u64])

(define-struct MemExecResult #:layout c
  [status : i32]
  [data   : Bytes]
  [etag   : Bytes]
  [cb-fn  : u64]
  [cb-ctx : u64])

(define-struct MemStore #:layout c
  [refcount        : u64]
  [latency-us      : u64]
  [fail-after      : i64]
  [next-etag-seq   : u64]
  [next-submit-seq : u64]
  [thread-started  : bool]
  [thread-handle   : u64]
  [stop            : bool]
  [stats           : MemStats]
  [objs            : (HashMap Bytes MemObject)]
  [heap            : (Vec MemOp)])

(define-struct MemShard #:layout c
  [mu : (Mutex (HashMap u64 MemStore))]
  [cv : Condvar])

(define-struct MemTable #:layout c
  [shards : (Vec MemShard)])

(define-struct MemRegState #:layout c
  [atexit-installed : bool]
  [entries          : (HashMap Bytes u64)])

(define-static G_MEM_TABLE   : (OnceBox MemTable))
(define-static G_MEM_NEXT_ID : AtomicU64 1)
(define-static G_MEM_REG     : (OnceBox (Mutex MemRegState)))

;; ============================================================================
;; Table & Registry Initialization
;; ============================================================================

(define-fn (mem-hash-bytes [b : (Ref Bytes)]) -> u64 #:inline always
  (bytes-hash64 b))

(define-fn (mem-eq-bytes [a : (Ref Bytes)] [b : (Ref Bytes)]) -> bool #:inline always
  (bytes-eq a b))

(define-fn (mem-init-table) -> MemTable
  (let ([shards (vec-with-cap #:types (MemShard) MEM_SHARDS)])
    (loop ([i : u64 0]) #:invariant (<= i MEM_SHARDS)
      (when (< i MEM_SHARDS)
        (vec-push! shards (MemShard (mutex-new (hashmap-new #:types (u64 MemStore)))
                                    (condvar-new)))
        (recur (+ i 1))))
    (MemTable shards)))

(define-fn (mem-init-reg) -> (Mutex MemRegState)
  (mutex-new (MemRegState #f (hashmap-new #:types (Bytes u64)))))

(define-fn (mem-alloc-id!) -> u64
  (let-view ([a (static-ref G_MEM_NEXT_ID)])
    (let ([id (atomic-fetch-add! a 1 #:order relaxed)])
      (if (= id 0) (atomic-fetch-add! a 1 #:order relaxed) id))))

;; ============================================================================
;; Binary Min-Heap Ordered by (deadline-ns, submit-seq)
;; ============================================================================

(define-fn (mem-op-less-at [heap : (Ref (Vec MemOp))] [i : u64] [j : u64]) -> bool
  (let ([di (vec-with-ref #:types (MemOp u64) heap i
              (lambda ([a : (Ref MemOp)]) (field a deadline-ns)) 0)]
        [dj (vec-with-ref #:types (MemOp u64) heap j
              (lambda ([b : (Ref MemOp)]) (field b deadline-ns)) 0)])
    (if (!= di dj)
        (< di dj)
        (let ([si (vec-with-ref #:types (MemOp u64) heap i
                    (lambda ([a : (Ref MemOp)]) (field a submit-seq)) 0)]
              [sj (vec-with-ref #:types (MemOp u64) heap j
                    (lambda ([b : (Ref MemOp)]) (field b submit-seq)) 0)])
          (< si sj)))))

(define-fn (mem-heap-peek-deadline [heap : (Ref (Vec MemOp))]) -> u64
  (vec-with-ref #:types (MemOp u64) heap 0
    (lambda ([a : (Ref MemOp)]) (field a deadline-ns))
    #xFFFFFFFFFFFFFFFF))

(define-fn (mem-heap-push! [heap : (Mut (Vec MemOp))] [op : MemOp]) -> Unit
  (vec-push! heap op)
  (let ([n (vec-len heap)])
    (when (> n 1)
      (loop ([idx : u64 (- n 1)]) #:invariant (< idx n)
        (when (> idx 0)
          (let ([parent (shr (- idx 1) 1)])
            (when (mem-op-less-at heap idx parent)
              (vec-swap! heap idx parent)
              (recur parent))))))))

(define-fn (mem-heap-pop! [heap : (Mut (Vec MemOp))]) -> (VecOpt MemOp)
  (let ([n (vec-len heap)])
    (when (= n 0) (return (VecNone #:types (MemOp))))
    (when (> n 1)
      (vec-swap! heap 0 (- n 1)))
    (let ([top (vec-pop! heap)]
          [rem (vec-len heap)])
      (when (> rem 1)
        (let ([half (shr rem 1)])
          (loop ([idx : u64 0]) #:invariant (< idx rem)
            (when (< idx half)
              (let* ([left (+ (* idx 2) 1)]
                     [right (+ left 1)]
                     [s1 (if (and (< left rem) (mem-op-less-at heap left idx)) left idx)]
                     [smallest (if (and (< right rem) (mem-op-less-at heap right s1)) right s1)])
                (when (!= smallest idx)
                  (vec-swap! heap idx smallest)
                  (recur smallest)))))))
      top)))

;; ============================================================================
;; Core Op Execution Under Store Lock
;; ============================================================================

(define-fn (mem-make-etag [seq : u64]) -> Bytes
  (let ([b (bytes-with-cap 32)])
    (bytes-push! b 101) ;; 'e'
    (bytes-append-u64-text! b seq)
    b))

(define-fn (mem-consume-fault! [m : (Mut MemStore)]) -> bool
  (let ([fa (field m fail-after)])
    (cond
      [(< fa 0) #f]
      [(= fa 0) #t]
      [else
       (set-field! m fail-after (- fa 1))
       #f])))

(define-fn (mem-exec-op-locked! [m : (Mut MemStore)] [op : MemOp]) -> MemExecResult
  (let ([cb-fn (field op cb-fn)]
        [cb-ctx (field op cb-ctx)]
        [kind (field op kind)])
    (with-view #:mut ([st m -> stats])
      (let ([act (field st active-in-flight)])
        (when (> act 0)
          (set-field! st active-in-flight (- act 1)))))
    (when (mem-consume-fault! m)
      (return (MemExecResult S3_OBJ_ERR (bytes-empty) (bytes-empty) cb-fn cb-ctx)))
    (cond
      [(= kind MEM_OP_GET_RANGE)
       (with-view #:mut ([st m -> stats])
         (set-field! st gets (+ (field st gets) 1)))
       (var [status : i32 S3_OBJ_NOT_FOUND])
       (var [out-data : Bytes (bytes-empty)])
       (var [out-etag : Bytes (bytes-empty)])
       (var [got-bytes : u64 0])
       (let ([off (field op offset)]
             [want-len (field op length)])
         (with-view ([objs m -> objs] [key op -> key])
           (hashmap-with-ref #:types (Bytes MemObject Unit) objs key
             mem-hash-bytes mem-eq-bytes
             (lambda ([obj : (Ref MemObject)])
               (set! status S3_OBJ_OK)
               (with-view ([et obj -> etag]) (set! out-etag (bytes-clone et)))
               (with-view ([d obj -> data])
                 (let ([olen (bytes-len d)])
                   (when (and (< off olen) (> want-len 0))
                     (let* ([avail (- olen off)]
                            [take (if (< want-len avail) want-len avail)])
                       (set! out-data (bytes-sub-copy d off take))
                       (set! got-bytes take))))))
             (void))))
       (when (> got-bytes 0)
         (with-view #:mut ([st m -> stats])
           (set-field! st bytes-read (+ (field st bytes-read) got-bytes))))
       (MemExecResult status out-data out-etag cb-fn cb-ctx)]

      [(= kind MEM_OP_GET_HEAD)
       (with-view #:mut ([st m -> stats])
         (set-field! st gets (+ (field st gets) 1)))
       (var [status : i32 S3_OBJ_NOT_FOUND])
       (var [out-data : Bytes (bytes-empty)])
       (var [out-etag : Bytes (bytes-empty)])
       (var [got-bytes : u64 0])
       (let ([has-inm (field op has-if-none-match)])
         (with-view ([objs m -> objs] [key op -> key] [inm op -> if-none-match])
           (let ([inm-len (bytes-len inm)])
             (hashmap-with-ref #:types (Bytes MemObject Unit) objs key
               mem-hash-bytes mem-eq-bytes
               (lambda ([obj : (Ref MemObject)])
                 (with-view ([et obj -> etag])
                   (set! out-etag (bytes-clone et))
                   (if (and has-inm (> inm-len 0) (bytes-eq et inm))
                       (set! status S3_OBJ_NOT_MODIFIED)
                       (begin
                         (set! status S3_OBJ_OK)
                         (with-view ([d obj -> data])
                           (let ([olen (bytes-len d)])
                             (when (> olen 0)
                               (set! out-data (bytes-clone d))
                               (set! got-bytes olen))))))))
               (void)))))
       (when (> got-bytes 0)
         (with-view #:mut ([st m -> stats])
           (set-field! st bytes-read (+ (field st bytes-read) got-bytes))))
       (MemExecResult status out-data out-etag cb-fn cb-ctx)]

      [(= kind MEM_OP_PUT)
       (with-view #:mut ([st m -> stats])
         (set-field! st puts (+ (field st puts) 1)))
       (let* ([seq (+ (field m next-etag-seq) 1)]
              [etag (mem-make-etag seq)]
              [etag-ret (bytes-clone etag)]
              [wlen (with-view ([d op -> data]) (bytes-len d))]
              [kcopy (with-view ([k op -> key]) (bytes-clone k))]
              [dcopy (with-view ([d op -> data]) (bytes-clone d))])
         (set-field! m next-etag-seq seq)
         (with-view #:mut ([objs m -> objs])
           (hashmap-insert! objs kcopy (MemObject dcopy etag) mem-hash-bytes mem-eq-bytes))
         (with-view #:mut ([st m -> stats])
           (set-field! st bytes-written (+ (field st bytes-written) wlen)))
         (MemExecResult S3_OBJ_OK (bytes-empty) etag-ret cb-fn cb-ctx))]

      [(= kind MEM_OP_PUT_CAS)
       (with-view #:mut ([st m -> stats])
         (set-field! st cas-puts (+ (field st cas-puts) 1)))
       (let* ([has-im (field op has-if-match)]
              [im-len (with-view ([im op -> if-match]) (bytes-len im))]
              [expect-absent (or (not has-im) (= im-len 0))]
              [cas-ok : bool
               (with-view ([objs m -> objs] [key op -> key] [im op -> if-match])
                 (if expect-absent
                     (not (hashmap-contains? objs key mem-hash-bytes mem-eq-bytes))
                     (hashmap-with-ref #:types (Bytes MemObject bool) objs key
                       mem-hash-bytes mem-eq-bytes
                       (lambda ([obj : (Ref MemObject)])
                         (with-view ([et obj -> etag]) (bytes-eq et im)))
                       #f)))])
         (if (not cas-ok)
             (begin
               (with-view #:mut ([st m -> stats])
                 (set-field! st cas-conflicts (+ (field st cas-conflicts) 1)))
               (MemExecResult S3_OBJ_CAS_CONFLICT (bytes-empty) (bytes-empty) cb-fn cb-ctx))
             (let* ([seq (+ (field m next-etag-seq) 1)]
                    [etag (mem-make-etag seq)]
                    [etag-ret (bytes-clone etag)]
                    [wlen (with-view ([d op -> data]) (bytes-len d))]
                    [kcopy (with-view ([k op -> key]) (bytes-clone k))]
                    [dcopy (with-view ([d op -> data]) (bytes-clone d))])
               (set-field! m next-etag-seq seq)
               (with-view #:mut ([objs m -> objs])
                 (hashmap-insert! objs kcopy (MemObject dcopy etag) mem-hash-bytes mem-eq-bytes))
               (with-view #:mut ([st m -> stats])
                 (set-field! st bytes-written (+ (field st bytes-written) wlen)))
               (MemExecResult S3_OBJ_OK (bytes-empty) etag-ret cb-fn cb-ctx))))]

      [else ;; MEM_OP_DELETE
       (with-view #:mut ([st m -> stats])
         (set-field! st deletes (+ (field st deletes) 1)))
       (with-view #:mut ([objs m -> objs])
         (with-view ([key op -> key])
           (let ([_rm (hashmap-remove! objs key mem-hash-bytes mem-eq-bytes)])
             (void))))
       (MemExecResult S3_OBJ_OK (bytes-empty) (bytes-empty) cb-fn cb-ctx)])))

(define-fn (mem-deliver-result! [r : (Ref MemExecResult)]) -> Unit
  #:effects (MemInvokeCb)
  (let ([cb (field r cb-fn)])
    (when (!= cb 0)
      (with-view ([d r -> data] [e r -> etag])
        (let-view ([(ds dl) (bytes-slice d)]
                   [(es el) (bytes-slice e)])
          (perform MemInvokeCb cb (field r cb-ctx) (field r status) ds dl es el))))))

;; ============================================================================
;; Timer Thread Loop
;; ============================================================================

;; Inspect store state for timer loop:
;;   0 = stop / missing
;;   1 = heap empty (wait indefinitely)
;;   2 = earliest > now (timed wait `out-wait-ns`)
;;   3 = due ops ready to pop
(define-fn (mem-timer-check-locked [m : (Ref (HashMap u64 MemStore))]
                                   [mem-id : u64] [now : u64]
                                   [out-wait-ns : (Mut u64)]) -> i32
  (hashmap-with-ref #:types (u64 MemStore i32) m mem-id hash-u64 eq-u64
    (lambda ([st : (Ref MemStore)])
      (cond
        [(field st stop) 0]
        [else
         (with-view ([h st -> heap])
           (if (= (vec-len h) 0)
               1
               (let ([earliest (mem-heap-peek-deadline h)])
                 (if (> earliest now)
                     (let* ([diff (- earliest now)]
                            [capped (if (> diff MEM_MAX_SLEEP_NS) MEM_MAX_SLEEP_NS diff)])
                       (mut-set! out-wait-ns capped)
                       2)
                     3))))]))
    0))

(define-fn (mem-timer-pop-due-locked! [m : (Mut (HashMap u64 MemStore))]
                                      [mem-id : u64] [now : u64]
                                      [batch : (Mut (Vec MemExecResult))]) -> Unit
  (hashmap-with-mut #:types (u64 MemStore Unit) m mem-id hash-u64 eq-u64
    (lambda ([st : (Mut MemStore)])
      (loop ()
        (let ([due : bool
               (with-view ([h st -> heap])
                 (and (> (vec-len h) 0)
                      (<= (mem-heap-peek-deadline h) now)))])
          (when due
            (let ([popped (with-view #:mut ([h st -> heap]) (mem-heap-pop! h))])
              (match popped
                [(VecSome op)
                 (vec-push! batch (mem-exec-op-locked! st op))
                 (recur)]
                [(VecNone) (void)]))))))
    (void)))

(define-fn (s3-mem-timer-loop! [mem-id : u64]) -> Unit
  #:effects (MemMonoNs MemInvokeCb)
  (let-view ([tbl (once-box-get-or-init (static-ref G_MEM_TABLE) mem-init-table)])
    (let ([sidx (bitand mem-id (- MEM_SHARDS 1))])
      (with-view ([shards tbl -> shards])
        (handle
          (let-view ([sh (vec-at shards sidx)])
            (with-view ([mu sh -> mu] [cv sh -> cv])
              (loop ()
                (var [done : bool #f])
                (var [batch : (Vec MemExecResult) (vec-new #:types (MemExecResult))])
                (let-view ([(map-mut tok) (mutex-lock-cond-view mu)])
                  (loop ()
                    (var [wait-ns : u64 0])
                    (let* ([now (perform MemMonoNs)]
                           [act (mem-timer-check-locked map-mut mem-id now wait-ns)])
                      (cond
                        [(= act 0) (set! done #t)]
                        [(= act 1)
                         (condvar-wait! cv tok map-mut)
                         (recur)]
                        [(= act 2)
                         (let ([_w (condvar-timedwait-ns! cv tok map-mut wait-ns)])
                           (recur))]
                        [else
                         (mem-timer-pop-due-locked! map-mut mem-id now batch)]))))
                (when done (return (void)))
                (let ([n (vec-len batch)])
                  (loop ([i : u64 0]) #:invariant (<= i n)
                    (when (< i n)
                      (handle
                        (let-view ([r (vec-at batch i)])
                          (mem-deliver-result! r))
                        [(VecOutOfBounds) (void)])
                      (recur (+ i 1)))))
                (recur))))
          [(VecOutOfBounds) (void)])))))

;; ============================================================================
;; Submission
;; ============================================================================

(define-fn (mem-submit-op! [mem-id : u64] [op-in : MemOp]) -> i32
  #:effects (MemMonoNs MemSpawnTimer MemInvokeCb)
  (when (= mem-id 0) (return S3_OBJ_ERR))
  (var [op-slot : (Vec MemOp) (vec-with-cap #:types (MemOp) 1)])
  (vec-push! op-slot op-in)
  (var [rc : i32 S3_OBJ_ERR])
  (var [has-imm : bool #f])
  (var [imm : MemExecResult (MemExecResult S3_OBJ_ERR (bytes-empty) (bytes-empty) 0 0)])
  (var [need-signal : bool #f])
  (let-view ([tbl (once-box-get-or-init (static-ref G_MEM_TABLE) mem-init-table)])
    (let ([sidx (bitand mem-id (- MEM_SHARDS 1))])
      (with-view ([shards tbl -> shards])
        (handle
          (let-view ([sh (vec-at shards sidx)])
            (with-view ([mu sh -> mu] [cv sh -> cv])
              (let-view ([map-mut (mutex-lock-view mu)])
                ;; Step 1: check fast path (latency == 0 && empty heap) or reserve delayed submission
                (var [need-delay : bool #f])
                (var [need-spawn : bool #f])
                (var [lat-us : u64 0])
                (hashmap-with-mut #:types (u64 MemStore Unit) map-mut mem-id hash-u64 eq-u64
                  (lambda ([m : (Mut MemStore)])
                    (unless (field m stop)
                      (with-view #:mut ([st m -> stats])
                        (let ([act (+ (field st active-in-flight) 1)])
                          (set-field! st active-in-flight act)
                          (when (> act (field st peak-in-flight))
                            (set-field! st peak-in-flight act))))
                      (let ([lat (field m latency-us)]
                            [hlen (with-view ([h m -> heap]) (vec-len h))])
                        (if (and (= lat 0) (= hlen 0))
                            (match (vec-pop! op-slot)
                              [(VecSome op)
                               (set! imm (mem-exec-op-locked! m op))
                               (set! has-imm #t)
                               (set! rc S3_OBJ_OK)]
                              [(VecNone) (void)])
                            (begin
                              (set! need-delay #t)
                              (set! lat-us lat)
                              (unless (field m thread-started)
                                (set-field! m thread-started #t)
                                (set! need-spawn #t)))))))
                  (void))
                ;; Step 2: delayed path (still under shard mutex so thread-handle is published atomically)
                (when need-delay
                  (var [spawn-th : u64 0])
                  (var [spawn-ok : bool #t])
                  (when need-spawn
                    (set! spawn-th (perform MemSpawnTimer mem-id))
                    (when (= spawn-th 0)
                      (set! spawn-ok #f)))
                  (let ([now (if spawn-ok (perform MemMonoNs) 0)])
                    (hashmap-with-mut #:types (u64 MemStore Unit) map-mut mem-id hash-u64 eq-u64
                      (lambda ([m : (Mut MemStore)])
                        (if (not spawn-ok)
                            (begin
                              (set-field! m thread-started #f)
                              (with-view #:mut ([st m -> stats])
                                (let ([act (field st active-in-flight)])
                                  (when (> act 0)
                                    (set-field! st active-in-flight (- act 1))))))
                            (begin
                              (when need-spawn
                                (set-field! m thread-handle spawn-th))
                              (let* ([dl (+ now (* lat-us 1000))]
                                     [seq (+ (field m next-submit-seq) 1)]
                                     [prev-earliest (with-view ([h m -> heap])
                                                      (if (> (vec-len h) 0)
                                                          (mem-heap-peek-deadline h)
                                                          #xFFFFFFFFFFFFFFFF))])
                                (set-field! m next-submit-seq seq)
                                (match (vec-pop! op-slot)
                                  [(VecSome op)
                                   (var [opm : MemOp op])
                                   (set-field! opm deadline-ns dl)
                                   (set-field! opm submit-seq seq)
                                   (with-view #:mut ([h m -> heap])
                                     (mem-heap-push! h opm))
                                   (when (< dl prev-earliest)
                                     (set! need-signal #t))
                                   (set! rc S3_OBJ_OK)]
                                  [(VecNone) (void)])))))
                      (void)))))
              (when need-signal
                (condvar-broadcast! cv))))
          [(VecOutOfBounds) (void)]))))
  (when has-imm
    (mem-deliver-result! imm))
  rc)

(define-fn (s3-mem-submit-get-range! [mem-id : u64]
                                     [key : (Ref (Slice u8 klen))] [klen : u64]
                                     [offset : u64] [length : u64]
                                     [cb-fn : u64] [cb-ctx : u64]) -> i32
  #:effects (MemMonoNs MemSpawnTimer MemInvokeCb)
  (mem-submit-op! mem-id
    (MemOp MEM_OP_GET_RANGE 0 0 (bytes-from-slice key klen)
           offset length (bytes-empty)
           #f (bytes-empty) #f (bytes-empty) cb-fn cb-ctx)))

(define-fn (s3-mem-submit-get-head! [mem-id : u64]
                                    [key : (Ref (Slice u8 klen))] [klen : u64]
                                    [has-inm : bool]
                                    [inm : (Ref (Slice u8 ilen))] [ilen : u64]
                                    [cb-fn : u64] [cb-ctx : u64]) -> i32
  #:effects (MemMonoNs MemSpawnTimer MemInvokeCb)
  (mem-submit-op! mem-id
    (MemOp MEM_OP_GET_HEAD 0 0 (bytes-from-slice key klen)
           0 0 (bytes-empty)
           #f (bytes-empty)
           (and has-inm (> ilen 0))
           (if (and has-inm (> ilen 0)) (bytes-from-slice inm ilen) (bytes-empty))
           cb-fn cb-ctx)))

(define-fn (s3-mem-submit-put! [mem-id : u64]
                               [key : (Ref (Slice u8 klen))] [klen : u64]
                               [data : (Ref (Slice u8 dlen))] [dlen : u64]
                               [cb-fn : u64] [cb-ctx : u64]) -> i32
  #:effects (MemMonoNs MemSpawnTimer MemInvokeCb)
  (mem-submit-op! mem-id
    (MemOp MEM_OP_PUT 0 0 (bytes-from-slice key klen)
           0 0 (if (> dlen 0) (bytes-from-slice data dlen) (bytes-empty))
           #f (bytes-empty) #f (bytes-empty) cb-fn cb-ctx)))

(define-fn (s3-mem-submit-put-cas! [mem-id : u64]
                                   [key : (Ref (Slice u8 klen))] [klen : u64]
                                   [has-im : bool]
                                   [im : (Ref (Slice u8 ilen))] [ilen : u64]
                                   [data : (Ref (Slice u8 dlen))] [dlen : u64]
                                   [cb-fn : u64] [cb-ctx : u64]) -> i32
  #:effects (MemMonoNs MemSpawnTimer MemInvokeCb)
  (mem-submit-op! mem-id
    (MemOp MEM_OP_PUT_CAS 0 0 (bytes-from-slice key klen)
           0 0 (if (> dlen 0) (bytes-from-slice data dlen) (bytes-empty))
           (and has-im (> ilen 0))
           (if (and has-im (> ilen 0)) (bytes-from-slice im ilen) (bytes-empty))
           #f (bytes-empty) cb-fn cb-ctx)))

(define-fn (s3-mem-submit-delete! [mem-id : u64]
                                  [key : (Ref (Slice u8 klen))] [klen : u64]
                                  [cb-fn : u64] [cb-ctx : u64]) -> i32
  #:effects (MemMonoNs MemSpawnTimer MemInvokeCb)
  (mem-submit-op! mem-id
    (MemOp MEM_OP_DELETE 0 0 (bytes-from-slice key klen)
           0 0 (bytes-empty)
           #f (bytes-empty) #f (bytes-empty) cb-fn cb-ctx)))

;; ============================================================================
;; Lifecycle, Controls & Stats
;; ============================================================================

(define-fn (s3-mem-create! [latency-us : u64]) -> u64
  (let ([id (mem-alloc-id!)]
        [st (MemStore 1 latency-us -1 0 0 #f 0 #f (mem-stats-zero)
                      (hashmap-with-cap #:types (Bytes MemObject) 64)
                      (vec-new #:types (MemOp)))])
    (let-view ([tbl (once-box-get-or-init (static-ref G_MEM_TABLE) mem-init-table)])
      (let ([sidx (bitand id (- MEM_SHARDS 1))])
        (with-view ([shards tbl -> shards])
          (handle
            (let-view ([sh (vec-at shards sidx)])
              (with-view ([mu sh -> mu])
                (let-view ([map-mut (mutex-lock-view mu)])
                  (let ([_ins (hashmap-insert! map-mut id st hash-u64 eq-u64)])
                    (void)))))
            [(VecOutOfBounds) (void)]))))
    id))

(define-fn (s3-mem-retain! [mem-id : u64]) -> Unit
  (when (= mem-id 0) (return (void)))
  (let-view ([tbl (once-box-get-or-init (static-ref G_MEM_TABLE) mem-init-table)])
    (let ([sidx (bitand mem-id (- MEM_SHARDS 1))])
      (with-view ([shards tbl -> shards])
        (vec-with-ref #:types (MemShard Unit) shards sidx
          (lambda ([sh : (Ref MemShard)])
            (with-view ([mu sh -> mu])
              (let-view ([map-mut (mutex-lock-view mu)])
                (hashmap-with-mut #:types (u64 MemStore Unit) map-mut mem-id hash-u64 eq-u64
                  (lambda ([m : (Mut MemStore)])
                    (set-field! m refcount (+ (field m refcount) 1)))
                  (void)))))
          (void))))))

(define-fn (s3-mem-destroy! [mem-id : u64]) -> Unit
  #:effects (MemJoinThread)
  (when (= mem-id 0) (return (void)))
  (var [do-free : bool #f])
  (var [th-to-join : u64 0])
  (let-view ([tbl (once-box-get-or-init (static-ref G_MEM_TABLE) mem-init-table)])
    (let ([sidx (bitand mem-id (- MEM_SHARDS 1))])
      (with-view ([shards tbl -> shards])
        (vec-with-ref #:types (MemShard Unit) shards sidx
          (lambda ([sh : (Ref MemShard)])
            (with-view ([mu sh -> mu] [cv sh -> cv])
              (let-view ([map-mut (mutex-lock-view mu)])
                (hashmap-with-mut #:types (u64 MemStore Unit) map-mut mem-id hash-u64 eq-u64
                  (lambda ([m : (Mut MemStore)])
                    (let ([rc (field m refcount)])
                      (if (> rc 1)
                          (set-field! m refcount (- rc 1))
                          (begin
                            (set-field! m refcount 0)
                            (set-field! m stop #t)
                            (when (field m thread-started)
                              (set! th-to-join (field m thread-handle))
                              (set-field! m thread-handle 0)
                              (set-field! m thread-started #f))
                            (set! do-free #t)))))
                  (void)))
              (when do-free
                (condvar-broadcast! cv))))
          (void)))
      (when (!= th-to-join 0)
        (perform MemJoinThread th-to-join))
      (when do-free
        (with-view ([shards tbl -> shards])
          (vec-with-ref #:types (MemShard Unit) shards sidx
            (lambda ([sh : (Ref MemShard)])
              (with-view ([mu sh -> mu])
                (let-view ([map-mut (mutex-lock-view mu)])
                  (let ([_rm (hashmap-remove! map-mut mem-id hash-u64 eq-u64)])
                    (void)))))
            (void)))))))

(define-fn (s3-mem-set-latency! [mem-id : u64] [latency-us : u64]) -> Unit
  (when (= mem-id 0) (return (void)))
  (let-view ([tbl (once-box-get-or-init (static-ref G_MEM_TABLE) mem-init-table)])
    (let ([sidx (bitand mem-id (- MEM_SHARDS 1))])
      (with-view ([shards tbl -> shards])
        (vec-with-ref #:types (MemShard Unit) shards sidx
          (lambda ([sh : (Ref MemShard)])
            (with-view ([mu sh -> mu])
              (let-view ([map-mut (mutex-lock-view mu)])
                (hashmap-with-mut #:types (u64 MemStore Unit) map-mut mem-id hash-u64 eq-u64
                  (lambda ([m : (Mut MemStore)])
                    (set-field! m latency-us latency-us))
                  (void)))))
          (void))))))

(define-fn (s3-mem-inject-fail-next! [mem-id : u64] [fail-after : i64]) -> Unit
  (when (= mem-id 0) (return (void)))
  (let-view ([tbl (once-box-get-or-init (static-ref G_MEM_TABLE) mem-init-table)])
    (let ([sidx (bitand mem-id (- MEM_SHARDS 1))])
      (with-view ([shards tbl -> shards])
        (vec-with-ref #:types (MemShard Unit) shards sidx
          (lambda ([sh : (Ref MemShard)])
            (with-view ([mu sh -> mu])
              (let-view ([map-mut (mutex-lock-view mu)])
                (hashmap-with-mut #:types (u64 MemStore Unit) map-mut mem-id hash-u64 eq-u64
                  (lambda ([m : (Mut MemStore)])
                    (set-field! m fail-after fail-after))
                  (void)))))
          (void))))))

(define-fn (s3-mem-get-stats [mem-id : u64]) -> MemStats
  (when (= mem-id 0) (return (mem-stats-zero)))
  (var [out : MemStats (mem-stats-zero)])
  (let-view ([tbl (once-box-get-or-init (static-ref G_MEM_TABLE) mem-init-table)])
    (let ([sidx (bitand mem-id (- MEM_SHARDS 1))])
      (with-view ([shards tbl -> shards])
        (vec-with-ref #:types (MemShard Unit) shards sidx
          (lambda ([sh : (Ref MemShard)])
            (with-view ([mu sh -> mu])
              (let-view ([map-mut (mutex-lock-view mu)])
                (hashmap-with-ref #:types (u64 MemStore Unit) map-mut mem-id hash-u64 eq-u64
                  (lambda ([m : (Ref MemStore)])
                    (set! out (field m stats)))
                  (void)))))
          (void)))))
  out)

;; ============================================================================
;; Process-Global Named `mem://` Bucket Registry
;; ============================================================================

(define-fn (s3-mem-registry-open! [name : (Ref (Slice u8 nlen))] [nlen : u64]
                                  [has-latency : bool] [latency-us : u64]) -> u64
  #:effects (MemInstallAtexit)
  (when (= nlen 0) (return 0))
  (let ([k (bytes-from-slice name nlen)])
    (var [need-atexit : bool #f])
    (var [found-id : u64 0])
    (let-view ([reg-mu (once-box-get-or-init (static-ref G_MEM_REG) mem-init-reg)])
      (let-view ([reg (mutex-lock-view reg-mu)])
        (unless (field reg atexit-installed)
          (set-field! reg atexit-installed #t)
          (set! need-atexit #t))
        (with-view ([ent reg -> entries])
          (set! found-id
            (hashmap-with-ref #:types (Bytes u64 u64) ent k mem-hash-bytes mem-eq-bytes
              (lambda ([id-ref : (Ref u64)]) (deref id-ref))
              0)))
        (if (!= found-id 0)
            (begin
              (s3-mem-retain! found-id)
              (when has-latency
                (s3-mem-set-latency! found-id latency-us)))
            (let ([nid (s3-mem-create! (if has-latency latency-us 0))])
              (when (!= nid 0)
                ;; 1 ref held by registry, 1 ref returned to caller
                (s3-mem-retain! nid)
                (with-view #:mut ([ent reg -> entries])
                  (hashmap-insert! ent k nid mem-hash-bytes mem-eq-bytes))
                (set! found-id nid))))))
    (when need-atexit
      (perform MemInstallAtexit))
    found-id))

(define-fn (s3-mem-registry-shutdown!) -> Unit
  #:effects (MemJoinThread)
  (var [ids : (Vec u64) (vec-new #:types (u64))])
  (let ([_ok (once-box-with-ref #:types ((Mutex MemRegState) bool) (static-ref G_MEM_REG)
               (lambda ([reg-mu : (Ref (Mutex MemRegState))])
                 (let-view ([reg (mutex-lock-view reg-mu)])
                   (with-view ([ent reg -> entries])
                     (hashmap-for-each #:types (Bytes u64) ent
                       (lambda ([_k : (Ref Bytes)] [v : (Ref u64)])
                         (vec-push! ids (deref v)))))
                   (with-view #:mut ([ent reg -> entries])
                     (hashmap-clear! ent)))
                 #t)
               #f)])
    (let ([n (vec-len ids)])
      (loop ([i : u64 0]) #:invariant (<= i n)
        (when (< i n)
          (let ([mid (vec-with-ref #:types (u64 u64) ids i
                       (lambda ([r : (Ref u64)]) (deref r)) 0)])
            (s3-mem-destroy! mid))
          (recur (+ i 1)))))))
