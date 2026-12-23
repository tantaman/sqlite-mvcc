#lang bedrock

;; Standard System Effect Vocabulary & Deterministic In-Memory Handlers (`bedrock/std/sys`).
;;
;; 100% safe `#lang bedrock` (ZERO `bedrock/unsafe`, ZERO `import-c`, 100% freestanding
;; and WebAssembly-compatible).
;;
;; Standard Effects (`#:call`):
;;   - `Clock`       : () -> i64          (Unix epoch seconds / coarse clock)
;;   - `ClockNanos`  : () -> u64          (monotonic nanosecond timestamp)
;;   - `Random`      : () -> i64          (64-bit random value)
;;   - `EnvGet`      : (key, klen, out, cap) -> i64
;;                     (writes env var bytes into `out`; returns >=0 byte count,
;;                      -1 if unset, or -(needed+1) if `cap` is too small)
;;   - `FsOpen`      : (path, plen) -> i32
;;   - `FsClose`     : (fd) -> i32
;;   - `FsPread`     : (fd, buf, n, off) -> i64
;;   - `FsPwrite`    : (fd, buf, n, off) -> i64
;;   - `FsFsync`     : (fd) -> i32
;;   - `FsSize`      : (fd) -> i64
;;   - `FsTruncate`  : (fd, size) -> i32
;;   - `FsWriteAtomic` : (path, plen, buf, n) -> i32
;;   - `IoError`     : abort effect for I/O failures (used by `fs-write-atomic!`)
;;
;; Deterministic Pure-Bedrock Handler States (for unit tests, simulation & native builds):
;;   - `StepClock`   : monotonically advancing clock (`step-clock-new`, `step-clock-next!`)
;;   - `SeededRng`   : SplitMix64 deterministic PRNG (`seeded-rng-new`, `seeded-rng-next!`)
;;   - `MemEnv`      : in-memory key/value environment (`mem-env-new`, `mem-env-set!`, `mem-env-get`)
;;   - `MemFile`     : in-memory byte file with optional write/fsync/torn-write fault injection
;;
;; Hygienic Handler Macros (zero kernel changes, specialize to zero-cost direct calls):
;;   - `(with-fixed-clock t-expr body ...)`
;;   - `(with-fixed-clock-nanos ns-expr body ...)`
;;   - `(with-step-clock clk-var body ...)`
;;   - `(with-fixed-random v-expr body ...)`
;;   - `(with-seeded-random rng-var body ...)`
;;   - `(with-empty-env body ...)`
;;   - `(with-mem-env env-var body ...)`
;;   - `(with-mem-file mf-var body ...)`
;;   - `(with-sys ([#:mem-file] [#:clock-nanos 0] ...) body ...)`

(require bedrock/std/vec)

(provide
 ;; Standard system effects
 Clock
 ClockNanos
 Random
 EnvGet
 FsOpen
 FsClose
 FsPread
 FsPwrite
 FsFsync
 FsSize
 FsTruncate
 FsWriteAtomic
 IoError
 fs-write-atomic!
 ObjGetRange
 ObjGetHead
 ObjPut
 ObjCasPut
 ObjDelete

 ;; Deterministic clock state
 StepClock
 step-clock-new
 step-clock-now
 step-clock-next!

 ;; Deterministic SplitMix64 PRNG state
 SeededRng
 seeded-rng-new
 seeded-rng-next!

 ;; In-memory environment table
 MemEnv
 mem-env-new
 mem-env-set!
 mem-env-get
 mem-env-count

 ;; In-memory fault-injectable file
 MemFile
 mem-file-new
 mem-file-open!
 mem-file-close!
 mem-file-pread
 mem-file-pwrite!
 mem-file-fsync!
 mem-file-size
 mem-file-truncate!
 mem-file-write-atomic!
 mem-file-set-fail-after!
 mem-file-set-partial-fail!
 mem-file-set-fail-on-fsync!
 mem-file-clear-faults!
 mem-file-write-count
 mem-file-fsync-count
 mem-file-byte-at
 mem-file-set-byte!

 ;; In-memory S3-compatible object store (with ETags, CAS & fault injection)
 MemObjectStore
 mem-obj-store-new
 mem-obj-store-get-range
 mem-obj-store-get-head
 mem-obj-store-put!
 mem-obj-store-cas-put!
 mem-obj-store-delete!
 mem-obj-store-count
 mem-obj-store-gets
 mem-obj-store-puts
 mem-obj-store-cas-puts
 mem-obj-store-cas-conflicts
 mem-obj-store-deletes
 mem-obj-store-set-fail-after!
 mem-obj-store-clear-faults!

 ;; Hygienic Bedrock handler macros
 with-fixed-clock
 with-fixed-clock-nanos
 with-step-clock
 with-fixed-random
 with-seeded-random
 with-empty-env
 with-mem-env
 with-mem-file
 with-mem-object-store
 with-sys)

;; ============================================================================
;; 1. Standard System Effects
;; ============================================================================

(define-effect (Clock) -> i64 #:call)
(define-effect (ClockNanos) -> u64 #:call)
(define-effect (Random) -> i64 #:call)

(define-effect (EnvGet [key : (Ref (Slice u8 klen))]
                       [klen : u64]
                       [out : (Mut (Slice u8 cap))]
                       [cap : u64]) -> i64 #:call)

(define-effect (FsOpen [path : (Ref (Slice u8 plen))] [plen : u64]) -> i32 #:call)
(define-effect (FsClose [fd : i32]) -> i32 #:call)
(define-effect (FsPread [fd : i32] [buf : (Mut (Slice u8 n))] [n : u64] [off : u64]) -> i64 #:call)
(define-effect (FsPwrite [fd : i32] [buf : (Ref (Slice u8 n))] [n : u64] [off : u64]) -> i64 #:call)
(define-effect (FsFsync [fd : i32]) -> i32 #:call)
(define-effect (FsSize [fd : i32]) -> i64 #:call)
(define-effect (FsTruncate [fd : i32] [size : u64]) -> i32 #:call)
(define-effect (FsWriteAtomic [path : (Ref (Slice u8 plen))] [plen : u64]
                              [buf : (Ref (Slice u8 n))] [n : u64]) -> i32 #:call)
(define-effect IoError #:abort)

(define-fn (fs-write-atomic! [path : (Ref (Slice u8 plen))] [plen : u64]
                             [buf : (Ref (Slice u8 n))] [n : u64]) -> Unit
  #:effects (FsWriteAtomic IoError)
  (when (< (perform FsWriteAtomic path plen buf n) 0)
    (perform IoError)))

(define-effect (ObjGetRange [key : (Ref (Slice u8 klen))] [klen : u64]
                            [off : u64] [len : u64]
                            [out : (Mut (Slice u8 cap))] [cap : u64]) -> i64 #:call)
(define-effect (ObjGetHead [key : (Ref (Slice u8 klen))] [klen : u64]
                           [out : (Mut (Slice u8 dcap))] [dcap : u64]
                           [out-etag : (Mut (Slice u8 ecap))] [ecap : u64]
                           [out-etag-len : (Mut u64)]) -> i64 #:call)
(define-effect (ObjPut [key : (Ref (Slice u8 klen))] [klen : u64]
                       [data : (Ref (Slice u8 dlen))] [dlen : u64]) -> i32 #:call)
(define-effect (ObjCasPut [key : (Ref (Slice u8 klen))] [klen : u64]
                          [expected-etag : (Ref (Slice u8 elen))] [elen : u64]
                          [data : (Ref (Slice u8 dlen))] [dlen : u64]
                          [out-etag : (Mut (Slice u8 ecap))] [ecap : u64]) -> i64 #:call)
(define-effect (ObjDelete [key : (Ref (Slice u8 klen))] [klen : u64]) -> i32 #:call)

;; ============================================================================
;; 2. Deterministic Clock (`StepClock`)
;; ============================================================================

(define-struct StepClock #:layout c
  [now  : i64]
  [step : i64])

(define-fn (step-clock-new [start : i64] [step : i64]) -> StepClock
  (StepClock start step))

(define-fn (step-clock-now [clk : (Ref StepClock)]) -> i64
  (field clk now))

(define-fn (step-clock-next! [clk : (Mut StepClock)]) -> i64
  (let ([cur (field clk now)])
    (set-field! clk now (+ cur (field clk step)))
    cur))

;; ============================================================================
;; 3. Deterministic SplitMix64 PRNG (`SeededRng`)
;; ============================================================================

(define-struct SeededRng #:layout c
  [state : u64])

(define-fn (seeded-rng-new [seed : u64]) -> SeededRng
  (SeededRng seed))

(define-fn (seeded-rng-next! [rng : (Mut SeededRng)]) -> i64
  (let* ([s1 (+ (field rng state) #x9E3779B97F4A7C15)]
         [_  (set-field! rng state s1)]
         [z1 (* (bitxor s1 (shr s1 30)) #xBF58476D1CE4E5B9)]
         [z2 (* (bitxor z1 (shr z1 27)) #x94D049BB133111EB)]
         [z3 (bitxor z2 (shr z2 31))])
    (zext i64 z3)))

;; ============================================================================
;; 4. In-Memory Environment Table (`MemEnv`)
;; ============================================================================

(define-struct MemEnv #:layout c
  [keys : (Vec (Vec u8))]
  [vals : (Vec (Vec u8))])

(define-fn (mem-env-new) -> MemEnv
  (MemEnv (vec-new) (vec-new)))

(define-fn (mem-env-count [e : (Ref MemEnv)]) -> u64
  (let-view ([ks (field e keys)])
    (vec-len ks)))

(define-fn (vec-u8-from-slice [src : (Ref (Slice u8 n))] [n : u64]) -> (Vec u8)
  (let ([out : (Vec u8) (vec-with-cap n)])
    (for-index ([i n])
      (vec-push! out (slice-ref src i)))
    out))

(define-fn (slice-eq-u8 [a : (Ref (Slice u8 alen))] [alen : u64]
                        [b : (Ref (Slice u8 blen))] [blen : u64]) -> bool
  (if (!= alen blen)
      #f
      (loop ([i : u64 0]) #:invariant (<= i alen)
        (if (< i alen)
            (if (!= (slice-ref a i) (slice-ref b i))
                #f
                (recur (+ i 1)))
            #t))))

(define-fn (mem-env-find-idx [e : (Ref MemEnv)]
                             [key : (Ref (Slice u8 klen))]
                             [klen : u64]) -> i64
  (let-view ([ks (field e keys)])
    (let ([cnt (vec-len ks)])
      (loop ([i : u64 0]) #:invariant (<= i cnt)
        (if (< i cnt)
            (let ([matched
                   (vec-with-ref
                     ks i
                     (lambda ([kv : (Ref (Vec u8))])
                       (vec-with-slice
                         kv
                         (lambda ([s : (Ref (Slice u8 slen))] [slen : u64])
                           (slice-eq-u8 s slen key klen))))
                     #f)])
              (if matched
                  (zext i64 i)
                  (recur (+ i 1))))
            -1)))))

(define-fn (mem-env-set! [e : (Mut MemEnv)]
                         [key : (Ref (Slice u8 klen))] [klen : u64]
                         [val : (Ref (Slice u8 vlen))] [vlen : u64]) -> Unit
  (let ([idx (mem-env-find-idx e key klen)])
    (if (>= idx 0)
        (let-view #:mut ([vs (field e vals)])
          (let ([_ok (vec-set! vs (zext u64 idx) (vec-u8-from-slice val vlen))])
            (void)))
        (begin
          (let-view #:mut ([ks (field e keys)])
            (vec-push! ks (vec-u8-from-slice key klen)))
          (let-view #:mut ([vs (field e vals)])
            (vec-push! vs (vec-u8-from-slice val vlen)))))))

(define-fn (mem-env-get [e : (Ref MemEnv)]
                        [key : (Ref (Slice u8 klen))] [klen : u64]
                        [out : (Mut (Slice u8 cap))] [cap : u64]) -> i64
  (let ([idx (mem-env-find-idx e key klen)])
    (if (< idx 0)
        -1
        (let-view ([vs (field e vals)])
          (vec-with-ref
            vs (zext u64 idx)
            (lambda ([vv : (Ref (Vec u8))])
              (vec-with-slice
                vv
                (lambda ([src : (Ref (Slice u8 vlen))] [vlen : u64])
                  (if (> vlen cap)
                      (- 0 (+ (zext i64 vlen) 1))
                      (begin
                        (for-index ([i vlen])
                          (slice-set! out i (slice-ref src i)))
                        (zext i64 vlen))))))
            -1)))))

;; ============================================================================
;; 5. In-Memory Fault-Injectable File (`MemFile`)
;; ============================================================================

(define-struct MemFile #:layout c
  [data              : (Vec u8)]
  [open-count        : u64]
  [write-count       : u64]
  [fsync-count       : u64]
  [fail-after-writes : i64]
  [partial-write-len : i64]
  [fail-on-fsync     : bool])

(define-fn (mem-file-new) -> MemFile
  (MemFile (vec-new) 0 0 0 -1 -1 #f))

(define-fn (mem-file-write-count [mf : (Ref MemFile)]) -> u64
  (field mf write-count))

(define-fn (mem-file-fsync-count [mf : (Ref MemFile)]) -> u64
  (field mf fsync-count))

(define-fn (mem-file-set-fail-after! [mf : (Mut MemFile)] [n : i64]) -> Unit
  (set-field! mf write-count 0)
  (set-field! mf fail-after-writes n)
  (set-field! mf partial-write-len -1))

(define-fn (mem-file-set-partial-fail! [mf : (Mut MemFile)] [n : i64] [partial-len : i64]) -> Unit
  (set-field! mf write-count 0)
  (set-field! mf fail-after-writes n)
  (set-field! mf partial-write-len partial-len))

(define-fn (mem-file-set-fail-on-fsync! [mf : (Mut MemFile)] [fail? : bool]) -> Unit
  (set-field! mf fail-on-fsync fail?))

(define-fn (mem-file-clear-faults! [mf : (Mut MemFile)]) -> Unit
  (set-field! mf fail-after-writes -1)
  (set-field! mf partial-write-len -1)
  (set-field! mf fail-on-fsync #f))

(define-fn (mem-file-open! [mf : (Mut MemFile)]) -> i32
  (set-field! mf open-count (+ (field mf open-count) 1))
  1)

(define-fn (mem-file-close! [mf : (Mut MemFile)] [fd : i32]) -> i32
  (let ([_fd fd])
    (when (> (field mf open-count) 0)
      (set-field! mf open-count (- (field mf open-count) 1)))
    0))

(define-fn (mem-file-size [mf : (Ref MemFile)]) -> i64
  (let-view ([d (field mf data)])
    (zext i64 (vec-len d))))

(define-fn (mem-file-byte-at [mf : (Ref MemFile)] [off : u64]) -> i32
  (let-view ([d (field mf data)])
    (vec-with-slice
      d
      (lambda ([s : (Ref (Slice u8 flen))] [flen : u64])
        (if (< off flen)
            (zext i32 (slice-ref s off))
            -1)))))

(define-fn (mem-file-set-byte! [mf : (Mut MemFile)] [off : u64] [b : u8]) -> bool
  (let-view #:mut ([d (field mf data)])
    (vec-set! d off b)))

(define-fn (mem-file-pread [mf : (Ref MemFile)]
                           [buf : (Mut (Slice u8 n))]
                           [n : u64]
                           [off : u64]) -> i64
  (let-view ([d (field mf data)])
    (vec-with-slice
      d
      (lambda ([src : (Ref (Slice u8 flen))] [flen : u64])
        (if (>= off flen)
            (trunc i64 0)
            (let ([avail (- flen off)])
              (if (< n avail)
                  (begin
                    (let-view ([src-sub (sub-slice src off n)])
                      (for-index ([i n])
                        (slice-set! buf i (slice-ref src-sub i))))
                    (zext i64 n))
                  (begin
                    (let-view ([src-sub (sub-slice src off avail)])
                      (for-index ([i avail])
                        (slice-set! buf i (slice-ref src-sub i))))
                    (zext i64 avail)))))))))

(define-fn (mem-file-write-bytes-raw! [mf : (Mut MemFile)]
                                      [buf : (Ref (Slice u8 n))]
                                      [n : u64]
                                      [count : u64]
                                      [off : u64]) -> bool
  #:requires (<= count n)
  (if (or (> count #x7FFFFFFFFFFFFFFF) (> off (- #x7FFFFFFFFFFFFFFF count)))
      #f
      (let ([end (+ off count)])
        (let-view #:mut ([d (field mf data)])
          (let ([cur-len (vec-len d)])
            (when (< cur-len end)
              (vec-ensure-cap! d end)
              (let ([pad (- end cur-len)])
                (for-index ([_k pad])
                  (vec-push! d 0)))))
          (vec-with-mut-slice
            d
            (lambda ([dst : (Mut (Slice u8 flen))] [flen : u64])
              (if (and (<= off flen) (<= count (- flen off)))
                  (begin
                    (let-view #:mut ([dst-sub (sub-slice dst off count)])
                      (for-index ([i count])
                        (slice-set! dst-sub i (slice-ref buf i))))
                    #t)
                  #f)))))))

(define-fn (mem-file-pwrite! [mf : (Mut MemFile)]
                             [buf : (Ref (Slice u8 n))]
                             [n : u64]
                             [off : u64]) -> i64
  (let ([limit (field mf fail-after-writes)]
        [wc    (field mf write-count)])
    (if (and (>= limit 0) (>= wc (zext u64 limit)))
        (let ([plen (field mf partial-write-len)])
          (when (> plen 0)
            (let ([pu (zext u64 plen)])
              (if (< pu n)
                  (let ([_ok (mem-file-write-bytes-raw! mf buf n pu off)])
                    (void))
                  (let ([_ok (mem-file-write-bytes-raw! mf buf n n off)])
                    (void)))))
          -1)
        (begin
          (set-field! mf write-count (+ wc 1))
          (if (mem-file-write-bytes-raw! mf buf n n off)
              (zext i64 n)
              -1)))))

(define-fn (mem-file-fsync! [mf : (Mut MemFile)]) -> i32
  (if (field mf fail-on-fsync)
      -1
      (begin
        (set-field! mf fsync-count (+ (field mf fsync-count) 1))
        0)))

(define-fn (mem-file-truncate! [mf : (Mut MemFile)] [size : u64]) -> i32
  (let ([limit (field mf fail-after-writes)]
        [wc    (field mf write-count)])
    (if (and (>= limit 0) (>= wc (zext u64 limit)))
        -1
        (begin
          (set-field! mf write-count (+ wc 1))
          (let-view #:mut ([d (field mf data)])
            (let ([cur-len (vec-len d)])
              (cond
                [(< size cur-len)
                 (let ([diff (- cur-len size)])
                   (for-index ([_k diff])
                     (let ([_dropped (vec-pop! d)])
                       (void))))]
                [(> size cur-len)
                 (vec-ensure-cap! d size)
                 (let ([diff (- size cur-len)])
                   (for-index ([_k diff])
                     (vec-push! d 0)))]
                [else (void)])))
          0))))

(define-fn (mem-file-write-atomic! [mf : (Mut MemFile)]
                                   [buf : (Ref (Slice u8 n))]
                                   [n : u64]) -> i32
  (let ([limit (field mf fail-after-writes)]
        [wc    (field mf write-count)])
    (cond
      [(and (>= limit 0) (>= wc (zext u64 limit))) -1]
      [(field mf fail-on-fsync) -1]
      [(> n #x7FFFFFFFFFFFFFFF) -1]
      [else
       (let ([next (vec-u8-from-slice buf n)])
         (set-field! mf data next)
         (set-field! mf write-count (+ wc 1))
         (set-field! mf fsync-count (+ (field mf fsync-count) 1))
         0)])))

;; ============================================================================
;; 5b. In-Memory S3-Compatible Object Store (`MemObjectStore`)
;; ============================================================================

(define-struct MemObjectStore #:layout c
  [keys             : (Vec (Vec u8))]
  [vals             : (Vec (Vec u8))]
  [etags            : (Vec (Vec u8))]
  [live             : (Vec bool)]
  [next-etag-seq    : u64]
  [gets             : u64]
  [puts             : u64]
  [cas-puts         : u64]
  [cas-conflicts    : u64]
  [deletes          : u64]
  [op-count         : u64]
  [fail-after-ops   : i64])

(define-fn (mem-obj-store-new) -> MemObjectStore
  (MemObjectStore (vec-new) (vec-new) (vec-new) (vec-new) 1 0 0 0 0 0 0 -1))

(define-fn (mem-obj-store-gets [s : (Ref MemObjectStore)]) -> u64 (field s gets))
(define-fn (mem-obj-store-puts [s : (Ref MemObjectStore)]) -> u64 (field s puts))
(define-fn (mem-obj-store-cas-puts [s : (Ref MemObjectStore)]) -> u64 (field s cas-puts))
(define-fn (mem-obj-store-cas-conflicts [s : (Ref MemObjectStore)]) -> u64 (field s cas-conflicts))
(define-fn (mem-obj-store-deletes [s : (Ref MemObjectStore)]) -> u64 (field s deletes))

(define-fn (mem-obj-store-set-fail-after! [s : (Mut MemObjectStore)] [n : i64]) -> Unit
  (set-field! s op-count 0)
  (set-field! s fail-after-ops n))

(define-fn (mem-obj-store-clear-faults! [s : (Mut MemObjectStore)]) -> Unit
  (set-field! s fail-after-ops -1))

(define-fn (mem-obj-should-fail! [s : (Mut MemObjectStore)]) -> bool
  (let ([lim (field s fail-after-ops)]
        [cnt (field s op-count)])
    (if (and (>= lim 0) (>= cnt (zext u64 lim)))
        #t
        (begin
          (set-field! s op-count (+ cnt 1))
          #f))))

(define-fn (mem-obj-store-count [s : (Ref MemObjectStore)]) -> u64
  (let-view ([lv (field s live)])
    (vec-with-slice #:types (bool u64) lv
      (lambda ([sl : (Ref (Slice bool n))] [n : u64])
        (loop ([i : u64 0] [acc : u64 0]) #:invariant (<= i n)
          (if (< i n)
              (recur (+ i 1) (if (slice-ref sl i) (+ acc 1) acc))
              acc))))))

(define-fn (mem-obj-find-idx [s : (Ref MemObjectStore)]
                             [key : (Ref (Slice u8 klen))]
                             [klen : u64]) -> i64
  (let ([cnt (let-view ([ks (field s keys)]) (vec-len ks))])
    (loop ([i : u64 0]) #:invariant (<= i cnt)
      (if (< i cnt)
          (let ([is-live (let-view ([lv (field s live)])
                           (vec-with-slice #:types (bool bool) lv
                             (lambda ([sl : (Ref (Slice bool n))] [n : u64])
                               (if (< i n) (slice-ref sl i) #f))))])
            (if (not is-live)
                (recur (+ i 1))
                (let ([matched
                       (let-view ([ks (field s keys)])
                         (vec-with-ref ks i
                           (lambda ([kv : (Ref (Vec u8))])
                             (vec-with-slice kv
                               (lambda ([ks-sl : (Ref (Slice u8 slen))] [slen : u64])
                                 (slice-eq-u8 ks-sl slen key klen))))
                           #f))])
                  (if matched
                      (zext i64 i)
                      (recur (+ i 1))))))
          -1))))

(define-fn (mem-obj-make-etag [seq : u64]) -> (Vec u8)
  (let ([out : (Vec u8) (vec-with-cap 24)])
    (vec-push! out 101) ; 'e'
    (loop ([k : u64 0]) #:invariant (<= k 16)
      (when (< k 16)
        (let* ([sh  (* (- 15 k) 4)]
               [nib (trunc u8 (bitand (shr seq sh) 15))]
               [ch  (if (< nib 10) (+ 48 nib) (+ 87 nib))])
          (vec-push! out ch)
          (recur (+ k 1)))))
    out))

(define-fn (mem-obj-copy-vec-to-slice [v : (Ref (Vec u8))]
                                      [out : (Mut (Slice u8 cap))]
                                      [cap : u64]) -> i64
  (vec-with-slice v
    (lambda ([src : (Ref (Slice u8 vlen))] [vlen : u64])
      (if (< vlen cap)
          (begin
            (for-index ([i vlen])
              (slice-set! out i (slice-ref src i)))
            (zext i64 vlen))
          (begin
            (for-index ([i cap])
              (slice-set! out i (slice-ref src i)))
            (zext i64 cap))))))

(define-fn (mem-obj-store-get-range [s : (Mut MemObjectStore)]
                                    [key : (Ref (Slice u8 klen))] [klen : u64]
                                    [off : u64] [len : u64]
                                    [out : (Mut (Slice u8 cap))] [cap : u64]) -> i64
  (set-field! s gets (+ (field s gets) 1))
  (if (mem-obj-should-fail! s)
      -1
      (let ([idx (mem-obj-find-idx s key klen)])
        (if (< idx 0)
            -3
            (let-view ([vs (field s vals)])
              (vec-with-ref vs (zext u64 idx)
                (lambda ([vv : (Ref (Vec u8))])
                  (vec-with-slice vv
                    (lambda ([src : (Ref (Slice u8 vlen))] [vlen : u64])
                      (if (>= off vlen)
                          (trunc i64 0)
                          (let ([avail (- vlen off)])
                            (if (< len cap)
                                (if (< len avail)
                                    (begin
                                      (let-view ([sub (sub-slice src off len)])
                                        (for-index ([i len])
                                          (slice-set! out i (slice-ref sub i))))
                                      (zext i64 len))
                                    (begin
                                      (let-view ([sub (sub-slice src off avail)])
                                        (for-index ([i avail])
                                          (slice-set! out i (slice-ref sub i))))
                                      (zext i64 avail)))
                                (if (< cap avail)
                                    (begin
                                      (let-view ([sub (sub-slice src off cap)])
                                        (for-index ([i cap])
                                          (slice-set! out i (slice-ref sub i))))
                                      (zext i64 cap))
                                    (begin
                                      (let-view ([sub (sub-slice src off avail)])
                                        (for-index ([i avail])
                                          (slice-set! out i (slice-ref sub i))))
                                      (zext i64 avail)))))))))
                -1))))))

(define-fn (mem-obj-store-get-head [s : (Mut MemObjectStore)]
                                   [key : (Ref (Slice u8 klen))] [klen : u64]
                                   [out : (Mut (Slice u8 dcap))] [dcap : u64]
                                   [out-etag : (Mut (Slice u8 ecap))] [ecap : u64]
                                   [out-etag-len : (Mut u64)]) -> i64
  (set-field! s gets (+ (field s gets) 1))
  (if (mem-obj-should-fail! s)
      -1
      (let ([idx (mem-obj-find-idx s key klen)])
        (if (< idx 0)
            -3
            (let ([elen
                   (let-view ([es (field s etags)])
                     (vec-with-ref es (zext u64 idx)
                       (lambda ([ev : (Ref (Vec u8))])
                         (mem-obj-copy-vec-to-slice ev out-etag ecap))
                       0))])
              (mut-set! out-etag-len (if (>= elen 0) (zext u64 elen) 0))
              (let-view ([vs (field s vals)])
                (vec-with-ref vs (zext u64 idx)
                  (lambda ([vv : (Ref (Vec u8))])
                    (mem-obj-copy-vec-to-slice vv out dcap))
                  -1)))))))

(define-fn (mem-obj-upsert! [s : (Mut MemObjectStore)]
                            [idx : i64]
                            [key : (Ref (Slice u8 klen))] [klen : u64]
                            [data : (Ref (Slice u8 dlen))] [dlen : u64]) -> (Vec u8)
  (let* ([seq  (field s next-etag-seq)]
         [_s   (set-field! s next-etag-seq (+ seq 1))]
         [et1  (mem-obj-make-etag seq)]
         [et2  (mem-obj-make-etag seq)]
         [vbuf (vec-u8-from-slice data dlen)])
    (if (>= idx 0)
        (let ([ui (zext u64 idx)])
          (let-view #:mut ([vs (field s vals)])
            (let ([_ok (vec-set! vs ui vbuf)]) (void)))
          (let-view #:mut ([es (field s etags)])
            (let ([_ok (vec-set! es ui et1)]) (void)))
          (let-view #:mut ([lv (field s live)])
            (let ([_ok (vec-set! lv ui #t)]) (void))))
        (begin
          (let-view #:mut ([ks (field s keys)])
            (vec-push! ks (vec-u8-from-slice key klen)))
          (let-view #:mut ([vs (field s vals)])
            (vec-push! vs vbuf))
          (let-view #:mut ([es (field s etags)])
            (vec-push! es et1))
          (let-view #:mut ([lv (field s live)])
            (vec-push! lv #t))))
    et2))

(define-fn (mem-obj-store-put! [s : (Mut MemObjectStore)]
                               [key : (Ref (Slice u8 klen))] [klen : u64]
                               [data : (Ref (Slice u8 dlen))] [dlen : u64]) -> i32
  (set-field! s puts (+ (field s puts) 1))
  (if (mem-obj-should-fail! s)
      -1
      (let* ([idx (mem-obj-find-idx s key klen)]
             [_et (mem-obj-upsert! s idx key klen data dlen)])
        0)))

(define-fn (mem-obj-store-cas-put! [s : (Mut MemObjectStore)]
                                   [key : (Ref (Slice u8 klen))] [klen : u64]
                                   [expected-etag : (Ref (Slice u8 elen))] [elen : u64]
                                   [data : (Ref (Slice u8 dlen))] [dlen : u64]
                                   [out-etag : (Mut (Slice u8 ecap))] [ecap : u64]) -> i64
  (set-field! s cas-puts (+ (field s cas-puts) 1))
  (if (mem-obj-should-fail! s)
      -1
      (let ([idx (mem-obj-find-idx s key klen)])
        (let ([ok
               (if (= elen 0)
                   (< idx 0) ; If-None-Match: *
                   (if (< idx 0)
                       #f
                       (let-view ([es (field s etags)])
                         (vec-with-ref es (zext u64 idx)
                           (lambda ([ev : (Ref (Vec u8))])
                             (vec-with-slice ev
                               (lambda ([esl : (Ref (Slice u8 cur-len))] [cur-len : u64])
                                 (slice-eq-u8 esl cur-len expected-etag elen))))
                           #f))))])
          (if (not ok)
              (begin
                (set-field! s cas-conflicts (+ (field s cas-conflicts) 1))
                -2)
              (let ([new-et (mem-obj-upsert! s idx key klen data dlen)])
                (mem-obj-copy-vec-to-slice new-et out-etag ecap)))))))

(define-fn (mem-obj-store-delete! [s : (Mut MemObjectStore)]
                                  [key : (Ref (Slice u8 klen))] [klen : u64]) -> i32
  (set-field! s deletes (+ (field s deletes) 1))
  (if (mem-obj-should-fail! s)
      -1
      (let ([idx (mem-obj-find-idx s key klen)])
        (when (>= idx 0)
          (let-view #:mut ([lv (field s live)])
            (let ([_ok (vec-set! lv (zext u64 idx) #f)]) (void))))
        0)))

;; ============================================================================
;; 6. Hygienic Bedrock Handler Macros
;; ============================================================================

(define-syntax-rule (with-fixed-clock t-expr body0 body ...)
  (handle (begin body0 body ...)
    [(Clock) t-expr]))

(define-syntax-rule (with-fixed-clock-nanos ns-expr body0 body ...)
  (handle (begin body0 body ...)
    [(ClockNanos) ns-expr]))

(define-syntax-rule (with-step-clock clk-var body0 body ...)
  (handle (begin body0 body ...)
    [(Clock) (step-clock-next! clk-var)]))

(define-syntax-rule (with-fixed-random val-expr body0 body ...)
  (handle (begin body0 body ...)
    [(Random) val-expr]))

(define-syntax-rule (with-seeded-random rng-var body0 body ...)
  (handle (begin body0 body ...)
    [(Random) (seeded-rng-next! rng-var)]))

(define-syntax-rule (with-empty-env body0 body ...)
  (handle (begin body0 body ...)
    [(EnvGet _k _klen _out _cap) -1]))

(define-syntax-rule (with-mem-env env-var body0 body ...)
  (handle (begin body0 body ...)
    [(EnvGet k klen out cap) (mem-env-get env-var k klen out cap)]))

(define-syntax-rule (with-mem-file mf-var body0 body ...)
  (handle (begin body0 body ...)
    [(FsOpen _path _plen) (mem-file-open! mf-var)]
    [(FsClose fd)         (mem-file-close! mf-var fd)]
    [(FsPread _fd buf n off)  (mem-file-pread mf-var buf n off)]
    [(FsPwrite _fd buf n off) (mem-file-pwrite! mf-var buf n off)]
    [(FsFsync _fd)        (mem-file-fsync! mf-var)]
    [(FsSize _fd)         (mem-file-size mf-var)]
    [(FsTruncate _fd sz)  (mem-file-truncate! mf-var sz)]
    [(FsWriteAtomic _path _plen buf n) (mem-file-write-atomic! mf-var buf n)]))

(define-syntax-rule (with-mem-object-store os-var body0 body ...)
  (handle (begin body0 body ...)
    [(ObjGetRange k klen off len out cap)
     (mem-obj-store-get-range os-var k klen off len out cap)]
    [(ObjGetHead k klen out dcap oet ecap oetlen)
     (mem-obj-store-get-head os-var k klen out dcap oet ecap oetlen)]
    [(ObjPut k klen data dlen)
     (mem-obj-store-put! os-var k klen data dlen)]
    [(ObjCasPut k klen exp elen data dlen oet ecap)
     (mem-obj-store-cas-put! os-var k klen exp elen data dlen oet ecap)]
    [(ObjDelete k klen)
     (mem-obj-store-delete! os-var k klen)]))

(define-syntax with-sys
  (syntax-rules ()
    [(_ () body0 body ...)
     (begin body0 body ...)]
    [(_ ([#:mem-file] rest ...) body0 body ...)
     (let ([mf (mem-file-new)])
       (with-mem-file mf (with-sys (rest ...) body0 body ...)))]
    [(_ ([#:mem-file mf] rest ...) body0 body ...)
     (with-mem-file mf (with-sys (rest ...) body0 body ...))]
    [(_ ([#:clock t] rest ...) body0 body ...)
     (with-fixed-clock t (with-sys (rest ...) body0 body ...))]
    [(_ ([#:clock-nanos ns] rest ...) body0 body ...)
     (with-fixed-clock-nanos ns (with-sys (rest ...) body0 body ...))]
    [(_ ([#:step-clock clk] rest ...) body0 body ...)
     (with-step-clock clk (with-sys (rest ...) body0 body ...))]
    [(_ ([#:random v] rest ...) body0 body ...)
     (with-fixed-random v (with-sys (rest ...) body0 body ...))]
    [(_ ([#:seeded-random rng] rest ...) body0 body ...)
     (with-seeded-random rng (with-sys (rest ...) body0 body ...))]
    [(_ ([#:empty-env] rest ...) body0 body ...)
     (with-empty-env (with-sys (rest ...) body0 body ...))]
    [(_ ([#:mem-env env] rest ...) body0 body ...)
     (with-mem-env env (with-sys (rest ...) body0 body ...))]
    [(_ ([#:mem-object-store] rest ...) body0 body ...)
     (let ([os (mem-obj-store-new)])
       (with-mem-object-store os (with-sys (rest ...) body0 body ...)))]
    [(_ ([#:mem-object-store os] rest ...) body0 body ...)
     (with-mem-object-store os (with-sys (rest ...) body0 body ...))]))
