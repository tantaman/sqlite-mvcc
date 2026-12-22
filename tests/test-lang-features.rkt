#lang racket/base

;; Comprehensive 4-backend verification suite for new #lang bedrock language features:
;;   1. Surface integer `switch` (multi-key, `define-const`, negative signed keys, drops)
;;   2. Overlapping POD unions (`#:layout union` + `#:inline` field promotion)
;;   3. `#:cc preserve-none`, `define-dispatch-table`, `dispatch`, `tail-dispatch`, `tail-call`
;;   4. `(MaybeUninit T)` (zero-overhead uninit slots, move-only resource safety, drop-in-place)
;;      + upgraded `HashMap` (16B slots, triangular probing, direct EMPTY remove)
;;      + SIMD `bytes-find-byte`
;;   5. Rebindable scoped borrows in `loop` (`Ref` and `Mut` pointer phis, zero recursion)
;;   6. Named/zero-rest struct init (`#:field val`, `#:..`) & `define-enum`
;;   7. `define-static` (`static-ref`, `#:static-zero`) & `define-thread-local` (`tls-get`, `tls-set!`)
;;   8. Nullable C function pointers `(CFn (T1 ...) -> R)` (`cfn-null`, `cfn-null?`, `cfn-ref`, `cfn-call`, `--emit-h`)
;;   9. `ReentrantMutex<T>`, `RwLock<T>` (`bedrock/std/sync`), and `Fiber` (`bedrock/std/fiber`)
;;
;; Verifies Racket reference model, `bedrockc interp` (Core IR), Z3 proof obligations,
;; native ARM64 LLVM compilation + execution + LLVM IR/C-header inspection, ASan, and TSan!

(require racket/file
         racket/list
         racket/path
         racket/port
         racket/runtime-path
         racket/string
         racket/system
         bedrock/compiler/driver
         bedrock/model/runtime)

(provide run-lang-features-tests)

(define-runtime-path here ".")
(define repo-root (simplify-path (build-path here "..")))
(define bedrockc-exe (path->string (build-path repo-root "bin" "lang-maker")))
(define clang-exe (or (find-executable-path "clang") "/usr/bin/clang"))

(define pass-count 0)
(define fail-count 0)

(define (check-true label cond-val [detail ""])
  (if cond-val
      (begin (set! pass-count (+ pass-count 1))
             (printf "  [PASS] ~a\n" label))
      (begin (set! fail-count (+ fail-count 1))
             (printf "  [FAIL] ~a ~a\n" label detail))))

(define (check-equal label actual expected)
  (if (equal? actual expected)
      (check-true label #t)
      (check-true label #f (format "(got ~v, expected ~v)" actual expected))))

(define (run-cmd-capture exe args)
  (define out-s (open-output-string))
  (define err-s (open-output-string))
  (define ok
    (parameterize ([current-output-port out-s]
                   [current-error-port err-s])
      (apply system* exe args)))
  (values ok (get-output-string out-s) (get-output-string err-s)))

(define test-module-src
  #<<BRK
#lang bedrock

(require bedrock/unsafe
         bedrock/std/vec
         bedrock/std/hashmap
         bedrock/std/bytes
         bedrock/std/option
         bedrock/std/once
         bedrock/std/sync
         bedrock/std/fiber)

(provide test_switch
         test_pod_union
         test_tail_dispatch
         test_maybe_uninit
         test_hashmap_and_bytes
         test_loop_borrows
         test_named_struct_and_enum
         test_static_and_tls
         test_cfn
         test_sync_and_fiber_basic
         test_fiber_park
         test_all_features)

;; ----------------------------------------------------------------------------
;; 1. Surface integer `switch`
;; ----------------------------------------------------------------------------
(define-const SW_ALPHA : i64 -10)
(define-const SW_BETA  : i64 20)

(define-fn (classify-i64 [x : i64]) -> i64
  (switch x
    [SW_ALPHA 100]
    [(1 2 3)  200]
    [SW_BETA  300]
    [(40 41)  400]
    [else     (- x 1)]))

(define-fn (test_switch) -> i64
  (+ (+ (+ (classify-i64 -10) (classify-i64 2))
        (+ (classify-i64 20)  (classify-i64 41)))
     (classify-i64 50)))

;; ----------------------------------------------------------------------------
;; 2. Overlapping POD unions (`#:layout union` + `#:inline`)
;; ----------------------------------------------------------------------------
(define-struct NumBits #:layout union
  [ival : i64]
  [uval : u64]
  [fval : f64])

(define-struct TaggedCell #:layout c
  [tag  : u8]
  [pad1 : u8]
  [pad2 : u16]
  [aux  : u32]
  [num  : NumBits #:inline]
  [off  : u64]
  [len  : u64])

(define-fn (test_pod_union) -> i64
  (let* ([nb  (NumBits #:fval 1.5)]
         [ub  (field nb uval)]
         ;; IEEE 754 f64(1.5) == 0x3FF8000000000000
         [ok1 (if (= ub #x3FF8000000000000) 1 0)]
         [sz1 (sizeof NumBits)]
         [sz2 (sizeof TaggedCell)])
    (var ([c : TaggedCell (TaggedCell 2 0 0 7 (NumBits #:fval 2.5) 10 20)])
      (let ([f0 (field c fval)])
        (set-field! c ival 123456)
        (let ([i1 (field c ival)])
          (if (and (= ok1 1)
                   (= sz1 8)
                   (= sz2 32)
                   (f= f0 2.5)
                   (= i1 123456)
                   (= (field c off) 10)
                   (= (field c len) 20))
              1
              0))))))

;; ----------------------------------------------------------------------------
;; 3. `#:cc preserve-none`, `define-dispatch-table`, `dispatch`, `tail-dispatch`, `tail-call`
;; ----------------------------------------------------------------------------
(define-fn (vm-halt [pc : u64] [acc : i64] [code : (Ref (Slice u8 n))] [n : u64]) -> i64
  #:requires (< pc n)
  #:cc preserve-none
  acc)

(define-fn (vm-add1 [pc : u64] [acc : i64] [code : (Ref (Slice u8 n))] [n : u64]) -> i64
  #:requires (< pc n)
  #:cc preserve-none
  (let ([npc (+! pc 1)]
        [nacc (+ acc 1)])
    (if (< npc n)
        (let ([op (slice-ref code npc)])
          (if (< op 3)
              (tail-dispatch MiniVmOps op npc nacc code n)
              nacc))
        nacc)))

(define-fn (vm-add5 [pc : u64] [acc : i64] [code : (Ref (Slice u8 n))] [n : u64]) -> i64
  #:requires (< pc n)
  #:cc preserve-none
  (let ([npc (+! pc 1)]
        [nacc (+ acc 5)])
    (if (< npc n)
        (let ([op (slice-ref code npc)])
          (if (< op 3)
              (tail-dispatch MiniVmOps op npc nacc code n)
              nacc))
        nacc)))

(define-dispatch-table MiniVmOps #:cc preserve-none
  (vm-halt vm-add1 vm-add5))

(define-fn (sum-tail [k : i64] [acc : i64]) -> i64
  #:cc preserve-none
  (if (<= k 0)
      acc
      (tail-call sum-tail (- k 1) (+ acc k))))

(define-fn (test_tail_dispatch) -> i64
  ;; Build a 3000-opcode bytecode stream (exceeds MAX_CALL_DEPTH=1024 to prove O(1) stack TCO):
  ;; 1500 x op=1 (+1) + 1499 x op=2 (+5) + 1 x op=0 (halt) => 1500 + 7495 = 8995
  (let ([prog (vec-with-cap #:types (u8) 3000)])
    (for-index ([i 1500])
      (vec-push! prog 1))
    (for-index ([i 1499])
      (vec-push! prog 2))
    (vec-push! prog 0)
    (let ([vm-res (vec-with-slice #:types (u8 i64) prog
                    (lambda ([s : (Ref (Slice u8 n))] [n : u64])
                      (if (> n 0)
                          (let ([op0 (slice-ref s 0)])
                            (if (< op0 3)
                                (dispatch MiniVmOps op0 0 0 s n)
                                -1))
                          -1)))]
          ;; Direct `tail-call`: sum(1..2000) = 2001000
          [tc-res (sum-tail 2000 0)])
      (+ vm-res tc-res))))

;; ----------------------------------------------------------------------------
;; 4. `(MaybeUninit T)` + upgraded `HashMap` + SIMD `bytes-find-byte`
;; ----------------------------------------------------------------------------
(define-fn (test_maybe_uninit) -> i64
  (let ([sz-u64 (sizeof (MaybeUninit u64))]
        [sz-box (sizeof (MaybeUninit (Box u64)))])
    ;; Plain copyable MaybeUninit<u64>
    (var ([mu : (MaybeUninit u64) (maybe-uninit-uninit u64)])
      (maybe-uninit-write! mu 42)
      (let ([v1 (unsafe
                  (let-view ([r (maybe-uninit-deref mu)])
                    (deref r)))])
        (unsafe
          (let-view #:mut ([r (maybe-uninit-deref mu)])
            (mut-set! r 99)))
        (let ([v2 (unsafe (maybe-uninit-take! mu))])
          ;; Resource MaybeUninit<(Shared u64)>: verify drop of MaybeUninit does NOT dec rc,
          ;; while maybe-uninit-drop-in-place! DOES dec rc cleanly!
          (let ([sh (share (zext u64 777))])
            (let ([rc-after-uninit-drop
                   (begin
                     (let ([m-keep (maybe-uninit-new (shared-clone sh))])
                       ;; m-keep goes out of scope WITHOUT dropping inner Shared;
                       ;; so we explicitly drop-in-place before scope end to keep 0 leaks!
                       (unsafe (maybe-uninit-drop-in-place! m-keep)))
                     (shared-ref-count sh))])
              ;; Move out via maybe-uninit-take! and verify value & refcount
              (var ([mb : (MaybeUninit (Box u64)) (maybe-uninit-uninit (Box u64))])
                (maybe-uninit-write! mb (box-new (zext u64 555)))
                (let* ([b  (unsafe (maybe-uninit-take! mb))]
                       [bv (box-unbox b)])
                  (if (and (= sz-u64 8)
                           (= sz-box 8)
                           (= v1 42)
                           (= v2 99)
                           (= rc-after-uninit-drop 1)
                           (= bv 555))
                      1
                      0))))))))))

(define-fn (test_hashmap_and_bytes) -> i64
  ;; Test HashMap<u64, (Box u64)> across multiple rehashes (triangular probing at 87.5% load)
  ;; and removals (both direct EMPTY clear and tombstone reuse) + SIMD bytes-find-byte.
  (let ([m (hashmap-new #:types (u64 (Box u64)))])
    (for-index ([i 200])
      (hashmap-insert! m i (box-new (* i 3)) hash-u64 eq-u64))
    ;; Remove all even keys (100 removals exercising direct EMPTY & tombstone paths)
    (for-index ([i 100])
      (let ([k (* i 2)])
        (match (hashmap-remove! m k hash-u64 eq-u64)
          [(MapSome b) (ignore (box-unbox b))]
          [(MapNone) (void)])))
    ;; Re-insert 50 new keys + overwrite 50 odd keys
    (for-index ([i 50])
      (hashmap-insert! m (+ 1000 i) (box-new (+ 1000 i)) hash-u64 eq-u64)
      (hashmap-insert! m (+ (* i 2) 1) (box-new (+ (* i 2) 101)) hash-u64 eq-u64))
    (var ([acc : u64 0])
      (hashmap-for-each m
        (lambda ([_k : (Ref u64)] [v : (Ref (Box u64))])
          (set! acc (+ acc (box-deref v)))))
      ;; Test SIMD bytes-find-byte across >32 bytes (both hit and miss)
      (let ([buf (vec-repeat-u8 40 65)])
        (vec-set! buf 27 90)
        (let ([found-pos (vec-with-slice #:types (u8 u64) buf
                           (lambda ([s : (Ref (Slice u8 n))] [n : u64])
                             (match (bytes-find-byte s n 90)
                               [(Some idx) idx]
                               [(None) 999])))]
              [miss-pos  (vec-with-slice #:types (u8 u64) buf
                           (lambda ([s : (Ref (Slice u8 n))] [n : u64])
                             (match (bytes-find-byte s n 88)
                               [(Some idx) idx]
                               [(None) 999])))])
          (if (and (= (hashmap-len m) 150)
                   (= found-pos 27)
                   (= miss-pos 999)
                   (> acc 0))
              (sext i64 (trunc i64 (+ (hashmap-len m) found-pos)))
              -1))))))

;; ----------------------------------------------------------------------------
;; 5. Rebindable scoped borrows in `loop` (`Ref` and `Mut`)
;; ----------------------------------------------------------------------------
(define-union IntList
  (Nil)
  (Cons [head : i64] [tail : (Box IntList)]))

(define-fn (sum-list-ref [xs : (Ref IntList)]) -> i64
  (loop ([cur : (Ref IntList) xs] [acc : i64 0])
    (match cur
      [(Nil) acc]
      [(Cons h t)
       (with-view ([nxt (box-deref t)])
         (recur nxt (+ acc h)))])))

(define-fn (add-list-mut! [xs : (Mut IntList)] [delta : i64]) -> Unit
  (loop ([cur : (Mut IntList) xs])
    (match #:mut cur
      [(Nil) (void)]
      [(Cons h t)
       (mut-set! h (+ (deref h) delta))
       (with-view #:mut ([nxt (box-deref t)])
         (recur nxt))])))

(define-fn (test_loop_borrows) -> i64
  (var ([xs : IntList (Cons 10 (box-new (Cons 20 (box-new (Cons 30 (box-new (Nil)))))))])
    (let ([s1 (sum-list-ref xs)])
      (add-list-mut! xs 5)
      (let ([s2 (sum-list-ref xs)])
        ;; s1 = 60, s2 = 75 -> 135
        (+ s1 s2)))))

;; ----------------------------------------------------------------------------
;; 6. Named/zero-rest struct init (`#:field val`, `#:..`) & `define-enum`
;; ----------------------------------------------------------------------------
(define-enum SqlRc : i32
  RC_OK
  [RC_ERR 1]
  [RC_BUSY 5]
  RC_LOCKED
  [RC_NEG -2]
  RC_NEG1)

(define-struct SmallPt #:layout c
  [x : i64]
  [y : i64])

(define-struct RichCfg #:layout c
  [a   : i64]
  [b   : i64]
  [pt  : SmallPt]
  [arr : (Array u64 4)]
  [cb  : (CFn (i32 i8 bool) -> u8)]
  [cnt : AtomicU64])

(define-fn (test_named_struct_and_enum) -> i64
  ;; Verify define-enum values & switch arms
  (let* ([e-sum (+ (+ (sext i64 RC_OK) (sext i64 RC_ERR))
                   (+ (+ (sext i64 RC_BUSY) (sext i64 RC_LOCKED))
                      (+ (sext i64 RC_NEG) (sext i64 RC_NEG1))))]
         ;; 0 + 1 + 5 + 6 + (-2) + (-1) = 9
         [sw-rc (switch RC_LOCKED
                  [RC_OK     10]
                  [RC_BUSY   20]
                  [RC_LOCKED 30]
                  [RC_NEG    40]
                  [else      0])])
    ;; Verify strict left-to-right source evaluation order for out-of-order named args
    (var ([ord : i64 0])
      (let* ([p1 (SmallPt #:y (begin (set! ord (+ (* ord 10) 1)) 20)
                          #:x (begin (set! ord (+ (* ord 10) 2)) 10))]
             ;; ord MUST be 12 (#:y evaluated before #:x), p1.x = 10, p1.y = 20
             [c1 (RichCfg #:b 7 #:..)]
             [c0 (RichCfg #:..)]
             [tc (TaggedCell #:tag 3 #:ival 42 #:..)]
             [nb0 (NumBits #:..)]
             [ok-c1 (if (and (= (field c1 a) 0)
                             (= (field c1 b) 7)
                             (= (field (field c1 pt) x) 0)
                             (= (array-ref (field c1 arr) 3) 0)
                             (cfn-null? (field c1 cb))
                             (= (atomic-load (field c1 cnt) #:order relaxed) 0)
                             (= (field c0 b) 0)
                             (= (field tc tag) 3)
                             (= (field tc ival) 42)
                             (= (field tc len) 0)
                             (= (field nb0 uval) 0))
                        1
                        0)])
        ;; 9 + 30 + 12 + 10 + 20 + 1 = 82
        (+ (+ (+ e-sum sw-rc) (+ ord (field p1 x)))
           (+ (field p1 y) ok-c1))))))

;; ----------------------------------------------------------------------------
;; 7. `define-static` (`static-ref`, `#:static-zero`) & `define-thread-local`
;; ----------------------------------------------------------------------------
(define-static G_ATOMIC_INIT : AtomicU64 100)
(define-static G_ONCE_MUTEX  : (OnceBox (Mutex i64)))
(define-static G_MT_COUNTER  : AtomicU64)
(define-static G_MT_ONCE_MU  : (OnceBox (Mutex i64)))
(define-static G_MT_ONCE_RW  : (OnceBox (RwLock i64)))
(define-static G_MT_ONCE_RM  : (OnceBox (ReentrantMutex i64)))

(define-thread-local TLS_NUM : u64 7)
(define-thread-local TLS_PT  : SmallPt)

(define-fn (test_static_and_tls) -> i64
  (let* ([prev (atomic-fetch-add! (static-ref G_ATOMIC_INIT) 5 #:order seq-cst)]
         [cur  (let-view ([r (static-ref G_ATOMIC_INIT)])
                 (atomic-load r #:order acquire))]
         [v-once (with-view ([mu (once-box-get-or-init (static-ref G_ONCE_MUTEX)
                                   (lambda () (mutex-new (sext i64 55))))]
                             [vp (mutex-lock-view mu)])
                   (let ([old (deref vp)])
                     (mut-set! vp (+ old 1))
                     old))]
         [t0 (tls-get TLS_NUM)])
    (tls-set! TLS_NUM (+ t0 10))
    (let* ([t1 (tls-get TLS_NUM)]
           [p0 (tls-get TLS_PT)])
      (tls-set! TLS_PT (SmallPt #:x 3 #:y 4))
      (let ([p1 (tls-get TLS_PT)])
        ;; Reset TLS & static counter delta so repeated calls in same process stay deterministic
        (tls-set! TLS_NUM 7)
        (tls-set! TLS_PT (SmallPt #:..))
        (atomic-fetch-sub! (static-ref G_ATOMIC_INIT) 5 #:order seq-cst)
        ;; Verify prev=100, cur=105, v-once>=55, t0=7, t1=17, p0.x=0, p1.x+p1.y=7
        (if (and (= prev 100)
                 (= cur 105)
                 (>= v-once 55)
                 (= t0 7)
                 (= t1 17)
                 (= (field p0 x) 0)
                 (= (+ (field p1 x) (field p1 y)) 7))
            1
            0)))))

;; ----------------------------------------------------------------------------
;; 8. Nullable C Function Pointers `(CFn (T1 ...) -> R)`
;; ----------------------------------------------------------------------------
(define-fn (cb-small-int [a : i32] [b : i8] [flag : bool]) -> u8
  (let ([sum (+ a (sext i32 b))])
    (if flag (trunc u8 (+ sum 10)) (trunc u8 sum))))

(define-fn (test_cfn) -> i64
  (let* ([fnull : (CFn (i32 i8 bool) -> u8) (cfn-null (CFn (i32 i8 bool) -> u8))]
         [fref  : (CFn (i32 i8 bool) -> u8) (cfn-ref cb-small-int)]
         [ok1 (if (and (cfn-null? fnull) (not (cfn-null? fref))) 1 0)]
         [r1  (unsafe (cfn-call fref 50 (trunc i8 -5) #t))]
         [r2  (unsafe (cfn-call fref 50 (trunc i8 -5) #f))])
    ;; r1 = 50 + (-5) + 10 = 55, r2 = 45 -> 1 + 55 + 45 = 101
    (+ ok1 (+ (zext i64 r1) (zext i64 r2)))))

(export-c (c_invoke_cb [cb : (CFn (i32 i8 bool) -> u8)]
                       [a : i32] [b : i8] [flag : bool]) -> u8
  (if (cfn-null? cb)
      0
      (unsafe (cfn-call cb a b flag))))

(export-c (c_get_cb) -> (CFn (i32 i8 bool) -> u8)
  (cfn-ref cb-small-int))

;; ----------------------------------------------------------------------------
;; 9. `ReentrantMutex<T>`, `RwLock<T>`, and `bedrock/std/fiber`
;; ----------------------------------------------------------------------------
(define-static G_FIBER_ACC : AtomicU64)

(define-fn (fiber-simple-entry [_arg : (Ptr u8)]) -> Unit
  (when (fiber-in-fiber?)
    (atomic-fetch-add! (static-ref G_FIBER_ACC) 7 #:order seq-cst))
  (void))

(define-fn (fiber-park-entry [_arg : (Ptr u8)]) -> Unit
  (when (fiber-in-fiber?)
    (let* ([v1 (fiber-park! 101)]
           [v2 (fiber-park! 202)])
      (atomic-store! (static-ref G_FIBER_ACC) (zext u64 (+ v1 v2)) #:order seq-cst)))
  (void))

(define-fn (test_sync_and_fiber_basic) -> i64
  ;; ReentrantMutex: mut lock, then nested reentrant read locks + non-trapping try-with-mut
  (let ([rm (rmutex-new (sext i64 10))])
    (rmutex-with-mut rm
      (lambda ([p : (Mut i64)]) (mut-set! p (+ (deref p) 5))))
    (let ([rm-sum
           (with-view ([r1 (rmutex-lock-view rm)])
             (rmutex-with-lock rm
               (lambda ([r2 : (Ref i64)])
                 (let ([try-mut-blocked
                        (rmutex-try-with-mut rm
                          (lambda ([_m : (Mut i64)]) (sext i64 999))
                          (sext i64 1))])
                   (+ (+ (deref r1) (deref r2)) try-mut-blocked)))))])
      ;; 15 + 15 + 1 = 31
      ;; RwLock: write view, then nested read views
      (let ([rw (rwlock-new (sext i64 20))])
        (with-view ([w (rwlock-write-view rw)])
          (mut-set! w (+ (deref w) 4)))
        (let ([rw-sum
               (with-view ([rd1 (rwlock-read-view rw)])
                 (rwlock-with-read rw
                   (lambda ([rd2 : (Ref i64)])
                     (let ([tr (rwlock-try-with-read rw
                                 (lambda ([rd3 : (Ref i64)]) (deref rd3))
                                 (sext i64 0))])
                       (+ (+ (deref rd1) (deref rd2)) tr)))))])
          ;; 24 + 24 + 24 = 72
          ;; Simple non-parking fiber (runs across all 4 backends including core_interp)
          (atomic-store! (static-ref G_FIBER_ACC) 0 #:order seq-cst)
          (var ([f : Fiber (fiber-new-no-arg (cfn-ref fiber-simple-entry) 65536)])
            (let* ([res1 (fiber-resume! f 0)]
                   [a1   (atomic-load (static-ref G_FIBER_ACC) #:order seq-cst)])
              (fiber-reset-no-arg! f (cfn-ref fiber-simple-entry))
              (let* ([res2 (fiber-resume! f 0)]
                     [a2   (atomic-load (static-ref G_FIBER_ACC) #:order seq-cst)]
                     [fok  (if (and (not (field res1 parked))
                                    (not (field res2 parked))
                                    (not (fiber-in-fiber?))
                                    (= a1 7)
                                    (= a2 14))
                               1
                               0)])
                ;; 31 + 72 + 1 = 104
                (+ (+ rm-sum rw-sum) fok)))))))))

(define-fn (test_fiber_park) -> i64
  (atomic-store! (static-ref G_FIBER_ACC) 0 #:order seq-cst)
  (var ([f : Fiber (fiber-new-no-arg (cfn-ref fiber-park-entry) 65536)])
    (let* ([r1 (fiber-resume! f 0)]
           [r2 (fiber-resume! f 10)]
           [r3 (fiber-resume! f 20)]
           [acc (atomic-load (static-ref G_FIBER_ACC) #:order seq-cst)])
      (if (and (field r1 parked) (= (field r1 wait-token) 101)
               (field r2 parked) (= (field r2 wait-token) 202)
               (not (field r3 parked))
               (= acc 30))
          30
          -1))))

(export-c (c_test_fiber_park) -> i64
  (test_fiber_park))

;; Multi-threaded TSan workload exercising define-static, OnceBox, define-thread-local,
;; Mutex, RwLock, and ReentrantMutex concurrently from pthreads.
(export-c (c_mt_worker_step [tid : i64] [iters : i64]) -> i64
  (tls-set! TLS_NUM (zext u64 tid))
  (tls-set! TLS_PT (SmallPt #:x tid #:y (* tid 2)))
  (var ([i : i64 0]
        [ok : i64 1])
    (while (< i iters)
      (atomic-fetch-add! (static-ref G_MT_COUNTER) 1 #:order acq-rel)
      (with-view ([mu (once-box-get-or-init (static-ref G_MT_ONCE_MU)
                        (lambda () (mutex-new (sext i64 0))))]
                  [vp (mutex-lock-view mu)])
        (mut-set! vp (+ (deref vp) 1)))
      (with-view ([rw (once-box-get-or-init (static-ref G_MT_ONCE_RW)
                        (lambda () (rwlock-new (sext i64 0))))])
        (if (= (rem i 4) 0)
            (with-view ([vp (rwlock-write-view rw)])
              (mut-set! vp (+ (deref vp) 1)))
            (with-view ([vp (rwlock-read-view rw)])
              (ignore (deref vp)))))
      (with-view ([rm (once-box-get-or-init (static-ref G_MT_ONCE_RM)
                        (lambda () (rmutex-new (sext i64 0))))])
        (with-view ([vp (rmutex-lock-mut-view rm)])
          (mut-set! vp (+ (deref vp) 1)))
        (with-view ([r1 (rmutex-lock-view rm)]
                    [r2 (rmutex-lock-view rm)])
          (ignore (+ (deref r1) (deref r2)))))
      (let ([tn (tls-get TLS_NUM)]
            [tp (tls-get TLS_PT)])
        (when (or (!= tn (zext u64 tid)) (!= (field tp x) tid) (!= (field tp y) (* tid 2)))
          (set! ok 0)))
      (set! i (+ i 1)))
    ok))

(export-c (c_mt_verify [expected : i64]) -> i64
  (let* ([c  (atomic-load (static-ref G_MT_COUNTER) #:order seq-cst)]
         [m  (with-view ([mu (once-box-get-or-init (static-ref G_MT_ONCE_MU)
                               (lambda () (mutex-new (sext i64 0))))]
                         [vp (mutex-lock-view mu)])
               (deref vp))]
         [rm (with-view ([r  (once-box-get-or-init (static-ref G_MT_ONCE_RM)
                               (lambda () (rmutex-new (sext i64 0))))]
                         [vp (rmutex-lock-view r)])
               (deref vp))]
         [rw (with-view ([r  (once-box-get-or-init (static-ref G_MT_ONCE_RW)
                               (lambda () (rwlock-new (sext i64 0))))]
                         [vp (rwlock-read-view r)])
               (deref vp))])
    (if (and (= c (zext u64 expected)) (= m expected) (= rm expected) (> rw 0))
        1
        0)))

(define-fn (test_all_features) -> i64
  ;; Expected:
  ;;   test_switch                = 100 + 200 + 300 + 400 + 49 = 1049
  ;;   test_pod_union             = 1
  ;;   test_tail_dispatch         = 8995 + 2001000 = 2009995
  ;;   test_maybe_uninit          = 1
  ;;   test_hashmap_and_bytes     = 150 + 27 = 177
  ;;   test_loop_borrows          = 60 + 75 = 135
  ;;   test_named_struct_and_enum = 82
  ;;   test_static_and_tls        = 1
  ;;   test_cfn                   = 101
  ;;   test_sync_and_fiber_basic  = 104
  ;;   sum                        = 2011646
  (+ (+ (+ (+ (test_switch) (test_pod_union))
           (+ (test_tail_dispatch) (test_maybe_uninit)))
        (+ (test_hashmap_and_bytes) (test_loop_borrows)))
     (+ (+ (test_named_struct_and_enum) (test_static_and_tls))
        (+ (test_cfn) (test_sync_and_fiber_basic)))))

(export-c (c_test_all_features) -> i64
  (test_all_features))

(define-test lang-features-all
  (and (= (test_switch) 1049)
       (= (test_pod_union) 1)
       (= (test_tail_dispatch) 2009995)
       (= (test_maybe_uninit) 1)
       (= (test_hashmap_and_bytes) 177)
       (= (test_loop_borrows) 135)
       (= (test_named_struct_and_enum) 82)
       (= (test_static_and_tls) 1)
       (= (test_cfn) 101)
       (= (test_sync_and_fiber_basic) 104)
       (= (test_fiber_park) 30)
       (= (test_all_features) 2011646)))
BRK
)

(define (run-lang-features-tests)
  (set! pass-count 0)
  (set! fail-count 0)
  (printf "\n=== Bedrock New Language Features (4-Backend Parity) ===\n")
  (define tmp-dir (make-temporary-file "br-lang-feat-~a" 'directory))
  (dynamic-wind
    void
    (lambda ()
      (define mod-p (build-path tmp-dir "lang_feat_mod.rkt"))
      (define o-p   (build-path tmp-dir "lang_feat_mod.o"))
      (define ll-p  (build-path tmp-dir "lang_feat_mod.ll"))
      (define h-p   (build-path tmp-dir "lang_feat_mod.h"))
      (define c-p   (build-path tmp-dir "driver.c"))
      (define bin-p (build-path tmp-dir "driver"))
      (display-to-file test-module-src mod-p #:exists 'replace)

      ;; 1. Racket Reference Model execution
      (let ([r-sw  ((dynamic-require mod-p 'test_switch))]
            [r-pu  ((dynamic-require mod-p 'test_pod_union))]
            [r-td  ((dynamic-require mod-p 'test_tail_dispatch))]
            [r-mu  ((dynamic-require mod-p 'test_maybe_uninit))]
            [r-hm  ((dynamic-require mod-p 'test_hashmap_and_bytes))]
            [r-lb  ((dynamic-require mod-p 'test_loop_borrows))]
            [r-ne  ((dynamic-require mod-p 'test_named_struct_and_enum))]
            [r-st  ((dynamic-require mod-p 'test_static_and_tls))]
            [r-cf  ((dynamic-require mod-p 'test_cfn))]
            [r-sf  ((dynamic-require mod-p 'test_sync_and_fiber_basic))]
            [r-fp  ((dynamic-require mod-p 'test_fiber_park))]
            [r-all ((dynamic-require mod-p 'test_all_features))])
        (check-equal "Model: switch (multi-key, const, signed)" r-sw 1049)
        (check-equal "Model: #:layout union + #:inline" r-pu 1)
        (check-equal "Model: preserve-none + dispatch + tail-dispatch + tail-call (3000+ steps)" r-td 2009995)
        (check-equal "Model: MaybeUninit (uninit/new/write/deref/take/drop-in-place)" r-mu 1)
        (check-equal "Model: 16B-slot HashMap + SIMD bytes-find-byte" r-hm 177)
        (check-equal "Model: rebindable Ref & Mut loop borrows" r-lb 135)
        (check-equal "Model: named/zero-rest struct init (eval order) & define-enum" r-ne 82)
        (check-equal "Model: define-static (OnceBox + AtomicU64) & define-thread-local" r-st 1)
        (check-equal "Model: nullable CFn (cfn-null, cfn-null?, cfn-ref, cfn-call)" r-cf 101)
        (check-equal "Model: ReentrantMutex, RwLock & basic Fiber" r-sf 104)
        (check-equal "Model: Fiber multi-park/resume via delimited continuations" r-fp 30)
        (check-equal "Model: combined test_all_features" r-all 2011646))

      ;; 2. Core IR Interpreter (`bedrockc interp`)
      (let-values ([(ok out err)
                    (run-cmd-capture bedrockc-exe
                                     (list "interp" (path->string mod-p)
                                           "--fn" "test_all_features" "--no-cache"))])
        (check-true "Core IR interp: test_all_features == 2011646 (3000+ tail calls in O(1) stack)"
                    (and ok (equal? (string-trim out) "2011646"))
                    (format "ok=~a out=~v err=~v" ok out err)))

      ;; 3. Native LLVM `lang-maker test`
      (let-values ([(ok out err)
                    (run-cmd-capture bedrockc-exe
                                     (list "test" (path->string mod-p)))])
        (check-true "Native LLVM `lang-maker test`: lang-features-all passes"
                    ok
                    (format "out=~a err=~a" out err)))

      ;; 4. Native LLVM `--emit-ll` + `--emit-h` + C-ABI binary
      (let-values ([(ok out err)
                    (run-cmd-capture bedrockc-exe
                                     (list "build" (path->string mod-p)
                                           "-o" (path->string o-p)
                                           "--emit-ll" (path->string ll-p)
                                           "--emit-h" (path->string h-p)
                                           "--no-cache"))])
        (check-true "Native LLVM build + --emit-ll + --emit-h succeeds" ok (format "out=~a err=~a" out err))
        (when ok
          (define ll-txt (file->string ll-p))
          (define h-txt  (file->string h-p))
          ;; `preserve_nonecc` needs ARM64 and clang 19+; elsewhere it falls back to `fastcc`.
          (define preserve-none? (string-contains? ll-txt "preserve_nonecc"))
          (check-true "LLVM IR never uses `preserve_nonecc` on x86-64"
                      (not (and preserve-none? (eq? (system-type 'arch) 'x86_64))))
          (check-true "LLVM IR emits `musttail call` with the handlers' convention for tail-dispatch/tail-call"
                      (string-contains? ll-txt (if preserve-none?
                                                   "musttail call preserve_nonecc"
                                                   "musttail call fastcc")))
          (check-true "LLVM IR emits private dispatch table constant for MiniVmOps"
                      (string-contains? ll-txt "MiniVmOps"))
          (check-true "LLVM IR emits thread_local global for define-thread-local"
                      (string-contains? ll-txt "thread_local global"))
          (check-true "C header emits valid CFn parameter & return declarators"
                      (and (string-contains? h-txt "uint8_t (*cb)(int32_t, int8_t, bool)")
                           (string-contains? h-txt "uint8_t (*c_get_cb(void))(int32_t, int8_t, bool)")))
          (display-to-file
           "#include <stdio.h>
            #include <pthread.h>
            #include \"lang_feat_mod.h\"
            static uint8_t c_side_cb(int32_t a, int8_t b, bool flag) {
                return (uint8_t)(a + (int32_t)b + (flag ? 20 : 0));
            }
            static void *mt_worker(void *arg) {
                int64_t tid = (int64_t)(intptr_t)arg;
                int64_t ok = c_mt_worker_step(tid, 200);
                return (void *)(intptr_t)ok;
            }
            int main(void) {
                int64_t r = c_test_all_features();
                if (r != 2011646) { fprintf(stderr, \"expected 2011646, got %lld\\n\", (long long)r); return 1; }
                int64_t fp = c_test_fiber_park();
                if (fp != 30) { fprintf(stderr, \"expected fiber park 30, got %lld\\n\", (long long)fp); return 2; }
                uint8_t (*br_cb)(int32_t, int8_t, bool) = c_get_cb();
                if (!br_cb) { fprintf(stderr, \"c_get_cb returned NULL\\n\"); return 3; }
                if (br_cb(50, -5, true) != 55) { fprintf(stderr, \"br_cb mismatch\\n\"); return 4; }
                if (c_invoke_cb(c_side_cb, 50, -5, true) != 65) { fprintf(stderr, \"c_invoke_cb mismatch\\n\"); return 5; }
                if (c_invoke_cb(NULL, 50, -5, true) != 0) { fprintf(stderr, \"null c_invoke_cb mismatch\\n\"); return 6; }
                pthread_t th[4];
                for (int i = 0; i < 4; i++) pthread_create(&th[i], NULL, mt_worker, (void *)(intptr_t)(i + 1));
                for (int i = 0; i < 4; i++) {
                    void *res = NULL;
                    pthread_join(th[i], &res);
                    if ((int64_t)(intptr_t)res != 1) { fprintf(stderr, \"mt_worker %d failed\\n\", i); return 7; }
                }
                if (c_mt_verify(800) != 1) { fprintf(stderr, \"c_mt_verify failed\\n\"); return 8; }
                return 0;
            }\n"
           c-p #:exists 'replace)
          (let-values ([(ok-c out-c err-c)
                        (run-cmd-capture clang-exe
                                         (list "-O2" "-std=c11" "-I" (path->string tmp-dir)
                                               (path->string c-p) (path->string o-p)
                                               "-lpthread" "-lm" "-o" (path->string bin-p)))])
            (check-true "Link native ARM64 driver binary" ok-c (format "~a ~a" out-c err-c))
            (when ok-c
              (let-values ([(ok-r out-r err-r) (run-cmd-capture (path->string bin-p) '())])
                (check-true "Run native ARM64 driver (all features + CFn C interop + fiber park + 4-thread sync)" ok-r (format "~a ~a" out-r err-r)))))))

      ;; 5. Native ASan build + run
      (define o-asan   (build-path tmp-dir "lang_feat_asan.o"))
      (define bin-asan (build-path tmp-dir "driver_asan"))
      (let-values ([(ok out err)
                    (run-cmd-capture bedrockc-exe
                                     (list "build" (path->string mod-p)
                                           "-o" (path->string o-asan)
                                           "--sanitize=address" "--no-cache"))])
        (check-true "ASan build of all new language features succeeds" ok (format "~a ~a" out err))
        (when ok
          (let-values ([(ok-c out-c err-c)
                        (run-cmd-capture clang-exe
                                         (list "-O1" "-fsanitize=address" "-std=c11"
                                               "-I" (path->string tmp-dir)
                                               (path->string c-p) (path->string o-asan)
                                               "-lpthread" "-lm" "-o" (path->string bin-asan)))])
            (check-true "ASan link succeeds" ok-c (format "~a ~a" out-c err-c))
            (when ok-c
              (let-values ([(ok-r out-r err-r) (run-cmd-capture (path->string bin-asan) '())])
                (check-true "ASan run passes with 0 memory errors" ok-r (format "~a ~a" out-r err-r)))))))

      ;; 6. Native TSan build + run (verifies define-static, OnceBox, TLS, Mutex, ReentrantMutex, RwLock, Fiber!)
      (define o-tsan   (build-path tmp-dir "lang_feat_tsan.o"))
      (define bin-tsan (build-path tmp-dir "driver_tsan"))
      (let-values ([(ok out err)
                    (run-cmd-capture bedrockc-exe
                                     (list "build" (path->string mod-p)
                                           "-o" (path->string o-tsan)
                                           "--sanitize=thread" "--no-cache"))])
        (check-true "TSan build of all new language features succeeds" ok (format "~a ~a" out err))
        (when ok
          (let-values ([(ok-c out-c err-c)
                        (run-cmd-capture clang-exe
                                         (list "-O1" "-fsanitize=thread" "-std=c11"
                                               "-I" (path->string tmp-dir)
                                               (path->string c-p) (path->string o-tsan)
                                               "-lpthread" "-lm" "-o" (path->string bin-tsan)))])
            (check-true "TSan link succeeds" ok-c (format "~a ~a" out-c err-c))
            (when ok-c
              (let-values ([(ok-r out-r err-r) (run-cmd-capture (path->string bin-tsan) '())])
                (check-true "TSan run passes with 0 data races (4 threads + static/TLS/OnceBox/RMutex/RwLock/Fiber)" ok-r (format "~a ~a" out-r err-r))))))))
    (lambda ()
      (delete-directory/files tmp-dir #:must-exist? #f)))
  (printf "\nLanguage Features Summary: ~a passed, ~a failed\n" pass-count fail-count)
  (values pass-count fail-count))

(module+ main
  (define-values (p f) (run-lang-features-tests))
  (unless (= f 0)
    (exit 1)))
