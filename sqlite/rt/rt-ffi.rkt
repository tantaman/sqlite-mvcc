#lang bedrock

;; Audited FFI, OS Adapters, C Callback Hooks & Opaque Handle Primitives
;; (`sqlite/rt-ffi.rkt`).
;;
;; This is the ONLY `unsafe` module in the safe Bedrock SQL engine runtime
;; (`sqlite/rt-*.rkt`). Every business-logic runtime module (`rt-types`,
;; `rt-shared-db`, `rt-conn`, `rt-eval`, `rt-query`, `rt-dml-ddl`, `rt-admin`,
;; `rt-stmt`) is 100% 0-`unsafe` and Z3-verified.

(require (for-syntax racket/base)
         bedrock/unsafe
         bedrock/std/vec
         bedrock/std/cstring
         bedrock/std/fiber
         bedrock/std/once
         "../common/bytes.rkt"
         "../common/sql-cell.rkt"
         "../sql-core/sql-value-cache.rkt"
         "../sql-core/sql-aggregate-callbacks.rkt"
         "../runtime/volcano-expr.rkt"
         "../sql-core/sql-tree.rkt"
         "../sql-core/sql-table.rkt"
         "../sql-core/sql-collation.rkt"
         "../sql-core/sql-results.rkt"
         "../sql-core/sql-result-columns.rkt"
         "../sql-plan/sql-plan-predicate.rkt"
         "../sql-plan/sql-plan-source.rkt"
         "../sql-core/sql-plan-expr.rkt"
         "../storage/storage-io.rkt"
         (only-in "../storage/time-slice.rkt"
                  time-slice-get-holds time-slice-get-held-end time-slice-restore-holds!))

(provide
  ;; Opaque heap handle lifecycle & effect-friendly views
  rt-handle-alloc
  rt-handle-free!
  rt-once-box-free!
  rt-handle-from-ptr
  rt-handle-to-ptr
  rt-handle-view
  rt-handle-mut-view
  rt-shared-opaque-ptr
  rt-ref-opaque-ptr
  rt-shared-unique-view
  rt-opaque-view
  rt-with-mut-handle
  rt-ref-id
  rt-mut-id
  rt-atomic-u64-ptr

  ;; Statement-local AST bind-cache interior mutability (single-threaded per RtStmt)
  rt-expr-cache-bind!
  rt-expr-set-subq-aff!

  ;; Zero-copy borrowed AST / planner view adapters (no AST cloning in hot paths)
  RtExprRef
  rt-expr-ref
  rt-expr-ref-null
  rt-expr-ref-null?
  rt-expr-ref-id
  rt-expr-ref-from-id
  rt-expr-ref-view
  rt-expr-opt-box-view
  rt-predicates-view
  RtPlanSourceRaw
  rt-plan-source-empty
  rt-plan-source-has-table?
  rt-plan-source-from-cols
  rt-plan-source-from-table
  rt-plan-sources-view
  RtProjColRaw
  rt-proj-col-from-expr
  rt-proj-col-null
  rt-proj-cols-view
  rt-select-mut-view
  rt-core-mut-view
  rt-stmt-mut-view
  rt-result-cols-ptr-key
  rt-clock-millis
  rt-local-offset-sec

  ;; Pointer / C-string helpers for C-ABI boundary
  rt-null-ptr
  rt-null-u64-ptr
  rt-ptr-as-u64-ptr
  rt-ptr-null?
  rt-ptr-add
  rt-slice-ptr
  rt-slice-or-empty-ptr
  rt-exec-cb-null
  rt-exec-cb-null?
  rt-exec-call-cb!
  rt-raw-cell-view
  rt-cstr-len
  rt-raw-bytes-view
  rt-cstr-view
  rt-cstr-to-cstring
  rt-cstr-to-bytes
  rt-ptr-to-bytes
  rt-copy-slice-to-ptr!
  rt-write-i32-ptr!
  rt-write-u32-ptr!
  rt-write-i64-ptr!
  rt-write-u64-ptr!
  rt-write-ptr-ptr!
  rt-read-ptr-ptr
  rt-empty-cstr-ptr
  rt-cstring-ptr
  rt-cstring-or-empty-ptr
  rt-bytes-cstr-ptr
  rt-cell-data-ptr
  rt-cell-data-or-empty-ptr

  ;; POSIX / OS adapters
  rt-canonicalize-path
  rt-file-exists?
  rt-env-cache-sets
  rt-errno-clear!
  rt-errno-is-enospc?
  rt-nanosleep-ms!
  rt-nanosleep-us!
  rt-epoch-reclaim!
  rt-os-arg-i32
  rt-os-arg-ptr
  rt-os-vsnprintf!

  ;; Object-store & fiber runtime hooks
  RtBgHandle
  rt-bg-null
  rt-bg-null?
  rt-bg-start
  rt-bg-set-interval!
  rt-bg-wake!
  rt-bg-stop!
  rt-obj-open-custom
  rt-obj-has-misses?
  rt-obj-wait-blocking
  rt-obj-barrier-create
  rt-obj-barrier-complete!
  rt-obj-barrier-release!
  rt-obj-timer-create
  rt-active-coll-db-get
  rt-active-coll-db-set!
  rt-ensure-object-runtime-hooks!

  ;; Recursive mutex for `sqlite3_db_mutex`
  RtRecursiveMutex
  rt-rmutex-new
  rt-rmutex-raw-ptr
  rt-rmutex-enter-raw!
  rt-rmutex-leave-raw!

  ;; Typed C callback hooks (all Send)
  RtHeadNotifyHook
  rt-head-notify-null
  rt-head-notify-make
  rt-head-notify-present?
  rt-head-notify-call!

  RtBusyHook
  rt-busy-null
  rt-busy-make
  rt-busy-present?
  rt-busy-arg
  rt-busy-call!

  RtTraceV1Hook
  rt-trace-v1-null
  rt-trace-v1-make
  rt-trace-v1-present?
  rt-trace-v1-arg
  rt-trace-v1-call!

  RtTraceV2Hook
  rt-trace-v2-null
  rt-trace-v2-make
  rt-trace-v2-present?
  rt-trace-v2-call!

  RtProgressHook
  rt-progress-null
  rt-progress-make
  rt-progress-present?
  rt-progress-call!

  RtAuthHook
  rt-auth-null
  rt-auth-make
  rt-auth-present?
  rt-auth-call!

  RtUpdateHook
  rt-update-null
  rt-update-make
  rt-update-present?
  rt-update-arg
  rt-update-call!
  rt-update-call-bytes!

  RtCommitHook
  rt-commit-null
  rt-commit-make
  rt-commit-present?
  rt-commit-arg
  rt-commit-call!

  RtRollbackHook
  rt-rollback-null
  rt-rollback-make
  rt-rollback-present?
  rt-rollback-arg
  rt-rollback-call!

  RtWalHook
  rt-wal-null
  rt-wal-make
  rt-wal-present?
  rt-wal-arg
  rt-wal-call!

  RtCollationEntry
  rt-collation-empty
  rt-collation-make
  rt-collation-present?
  rt-collation-compare!

  RtUdfTarget
  rt-udf-target-empty
  rt-udf-target-make
  rt-udf-target-user-data
  rt-udf-target-has-scalar?
  rt-udf-target-has-step?
  rt-udf-target-has-final?
  rt-udf-invoke-scalar!
  rt-udf-invoke-step!
  rt-udf-invoke-final!

  RtUdfDef
  rt-udf-def-empty
  rt-udf-def-make
  rt-udf-def-target

  RtNativeAux
  rt-native-aux-empty
  rt-native-aux-make
  rt-native-aux-data

  rt-invoke-destroy!

  ;; POD borrowed cell & `sqlite3_value` ABI descriptors (32B / 56B)
  RtVal
  rt-val-null
  rt-val-int
  rt-val-real
  rt-val-bool
  rt-val-publish!
  rt-val-publish-bv!
  rt-val-terminate!
  rt-val-from-cell-borrowed
  rt-val-as-cell-view
  rt-vals-as-cells-view
  rt-rtval-slice-ptr
  rt-cur-vals-view
  rt-val-to-owned-cell
  rt-val-is-binary-rich?
  rt-val-data-ptr
  rt-val-data-or-empty-ptr

  RtValue
  rt-value-empty
  rt-value-from-cell-borrowed
  rt-value-from-owned-cell
  rt-value-dup-ptr
  rt-value-free-ptr!
  rt-value-as-ptr
  rt-value-mut-ptr
  rt-malloc-cstr
  rt-value-text-ptr
  rt-user-state-buf-ptr
  rt-cstr-integer-ptr
  rt-cstr-binary-ptr
  rt-cstr-nocase-ptr
  rt-cstr-rtrim-ptr
  rt-cstr-oom-ptr
  rt-cstr-not-error-ptr
  rt-cstr-main-ptr
  rt-cstr-temp-ptr)

;; ============================================================================
;; External C Imports (libc / POSIX / s3_store / Bedrock Runtime)
;; ============================================================================

(import-c (access [path : (Ptr u8)] [mode : i32]) -> i32)
(import-c (getenv [name : (Ptr u8)]) -> (Ptr u8))
(import-c (os_error_ptr) -> (Ptr i32))
(import-c (os_dirname [path : (Ptr u8)]) -> (Ptr u8))
(import-c (os_basename [path : (Ptr u8)]) -> (Ptr u8))
(import-c (os_realpath [path : (Ptr u8)] [dest : (Ptr u8)]) -> (Ptr u8))
(import-c (os_nanosleep [req : (Ptr i64)] [rem : (Ptr i64)]) -> i32)
(import-c (os_arg_i32 [ap : (Ptr u8)]) -> i32)
(import-c (os_arg_ptr [ap : (Ptr u8)]) -> (Ptr u8))
(import-c (os_vsnprintf [buf : (Ptr u8)] [cap : u64] [fmt : (Ptr u8)] [ap : (Ptr u8)]) -> i32)
(import-c (sqlite_os_unix_millis) -> i64)
(import-c (sqlite_os_local_offset_seconds [unix-seconds : i64]) -> i64)

(import-c (bedrock_epoch_reclaim) -> Unit)
(import-c (bedrock_set_wait_hook [cb : (CFn (u64 (Ptr u8)) -> i64)] [ctx : (Ptr u8)]) -> Unit)
(import-c (bedrock_rmutex_new) -> i64)
(import-c (bedrock_rmutex_free [h : i64]) -> Unit)
(import-c (bedrock_rmutex_lock [h : i64]) -> Unit)
(import-c (bedrock_rmutex_unlock [h : i64]) -> Unit)

(import-c (sqlite_io_restore_page_err [code : i32]) -> Unit)
(import-c (sqlite_obj_has_misses) -> i32)
(import-c (sqlite_obj_open_custom [prefix : (Ptr u8)] [plen : u64]
                                  [ops : (Ptr u8)] [ops-ctx : (Ptr u8)]
                                  [take-ownership : i32]
                                  [cache-dir : (Ptr u8)] [cache-dir-len : u64]
                                  [cache-mb : u64] [chunk-pages : u64]) -> i64)
(import-c (sqlite_obj_wait_blocking [req-id : u64]) -> i64)
(import-c (sqlite_obj_barrier_create) -> u64)
(import-c (sqlite_obj_barrier_complete [tok : u64] [status : i64]) -> Unit)
(import-c (sqlite_obj_barrier_release [tok : u64]) -> Unit)
(import-c (sqlite_obj_timer_create [ms : u64]) -> u64)
(import-c (sqlite_obj_flusher_start [cb : (CFn ((Ptr u8)) -> Unit)]
                                    [ctx : (Ptr u8)] [interval-ms : u32]) -> (Ptr u8))
(import-c (sqlite_obj_flusher_set_interval [fl : (Ptr u8)] [interval-ms : u32]) -> Unit)
(import-c (sqlite_obj_flusher_wake [fl : (Ptr u8)]) -> Unit)
(import-c (sqlite_obj_flusher_stop [fl : (Ptr u8)]) -> Unit)

;; Static zero byte and global/TLS runtime latches
(define-const RT_EMPTY_BYTE : (Array u8 1) (array-make 0))
(define-const RT_CSTR_INTEGER : (Array u8 8) (array-make 73 78 84 69 71 69 82 0))
(define-const RT_CSTR_BINARY  : (Array u8 7) (array-make 66 73 78 65 82 89 0))
(define-const RT_CSTR_NOCASE  : (Array u8 7) (array-make 78 79 67 65 83 69 0))
(define-const RT_CSTR_RTRIM   : (Array u8 6) (array-make 82 84 82 73 77 0))
(define-const RT_CSTR_OOM     : (Array u8 14) (array-make 111 117 116 32 111 102 32 109 101 109 111 114 121 0))
(define-const RT_CSTR_NOTERR  : (Array u8 13) (array-make 110 111 116 32 97 110 32 101 114 114 111 114 0))
(define-const RT_CSTR_MAIN    : (Array u8 5) (array-make 109 97 105 110 0))
(define-const RT_CSTR_TEMP    : (Array u8 5) (array-make 116 101 109 112 0))
(define-const RT_ENV_CACHE_SETS_NAME : (Array u8 16)
  (array-make 77 86 67 67 95 67 65 67 72 69 95 83 69 84 83 0)) ;; "MVCC_CACHE_SETS\0"
(define-const RT_ENOSPC : i32 28)

(define-static RT_OBJ_HOOKS_INIT : AtomicU64 0)
(define-thread-local RT_ACTIVE_COLL_DB : u64 0)

;; ============================================================================
;; Opaque Heap Handles & Effect-Friendly Scoped Views
;; ============================================================================

(define-fn (rt-handle-alloc #:forall (T) [val : T]) -> u64
  (unsafe
    (let ([p (ptr-alloc-uninit T 1)])
      (ptr-write! p val)
      (ptr-to-int (ptr-cast u8 p)))))

(define-fn (rt-handle-free! #:forall (T) [h : u64]) -> Unit
  (when (!= h 0)
    (unsafe
      (let ([p (ptr-cast T (int-to-ptr u8 h))])
        (ptr-drop! p)
        (ptr-free! p)))))

;; Frees the value of a static `OnceBox`. Its drop leaves it empty, so the next
;; use fills it again. No thread may use the value at the same time.
(define-fn (rt-once-box-free! #:forall (T) [cell : (Ref (OnceBox T))]) -> Unit
  (unsafe (ptr-drop! (ref-as-ptr cell))))

(define-fn (rt-handle-from-ptr [p : (Ptr u8)]) -> u64 #:inline always
  (unsafe (ptr-to-int p)))

(define-fn (rt-handle-to-ptr [h : u64]) -> (Ptr u8) #:inline always
  (unsafe (int-to-ptr u8 h)))

(define-view (rt-handle-view #:forall (T) [h : u64])
  -> ([s : (Ref (Slice T n))] [n : u64])
  (unsafe
    (let* ([p (if (= h 0) (null-ptr T) (ptr-cast T (int-to-ptr u8 h)))]
           [n : u64 (if (= h 0) 0 1)]
           [s (slice-from-raw-parts p n)])
      (yield s n))))

(define-view (rt-handle-mut-view #:forall (T) [h : u64])
  -> ([s : (Mut (Slice T n))] [n : u64])
  (unsafe
    (let* ([p (if (= h 0) (null-ptr T) (ptr-cast T (int-to-ptr u8 h)))]
           [n : u64 (if (= h 0) 0 1)]
           [s (slice-from-raw-parts p n)])
      (yield s n))))

;; Lend the stable heap address of the T inside `(Shared T)` for background
;; thread callbacks (`obj-flusher` / `obj-syncer`) whose threads are always
;; joined before the last `(Shared T)` drops.
(define-fn (rt-shared-opaque-ptr #:forall (T) [s : (Ref (Shared T))]) -> (Ptr u8)
  (let-view ([r (shared-deref s)])
    (unsafe (ptr-cast u8 (ref-as-ptr r)))))

(define-fn (rt-ref-opaque-ptr #:forall (T) [r : (Ref T)]) -> (Ptr u8)
  (unsafe (ptr-cast u8 (ref-as-ptr r))))

;; Lends the T inside `s` for writing if `s` is its only reference (`n` is 1),
;; and nothing (`n` is 0) if others can still read it. No reference can appear
;; meanwhile: cloning needs one, and this is borrowed as `(Mut …)`.
(define-view (rt-shared-unique-view #:forall (T) [s : (Mut (Shared T))])
  -> ([xs : (Mut (Slice T n))] [n : u64])
  (let ([cnt : u64 (if (= (shared-ref-count s) 1) 1 0)])
    (let-view ([r (shared-deref s)])
      (unsafe
        (let ([xs (slice-from-raw-parts (ref-as-ptr r) cnt)])
          (yield xs cnt))))))

(define-view (rt-opaque-view #:forall (T) [p : (Ptr u8)])
  -> ([s : (Ref (Slice T n))] [n : u64])
  (unsafe
    (let* ([tp (if (ptr-null? p) (null-ptr T) (ptr-cast T p))]
           [n : u64 (if (ptr-null? p) 0 1)]
           [s (slice-from-raw-parts tp n)])
      (yield s n))))

;; Temporarily lend a stack-local `(Mut T)` as an opaque `u64` handle for
;; synchronous C callback re-entry (e.g., transient `sqlite3_context*`).
(define-fn (rt-with-mut-handle #:forall (T R) [x : (Mut T)]
                               [f : (Fn ([h : u64]) -> R)]) -> R #:inline always
  (f (unsafe (ptr-to-int (ptr-cast u8 (mut-as-ptr x))))))

;; Read-only address identities (NEVER cast back to pointers).
(define-fn (rt-ref-id #:forall (T) [r : (Ref T)]) -> u64 #:inline always
  (unsafe (ptr-to-int (ptr-cast u8 (ref-as-ptr r)))))

(define-fn (rt-mut-id #:forall (T) [r : (Mut T)]) -> u64 #:inline always
  (unsafe (ptr-to-int (ptr-cast u8 (mut-as-ptr r)))))

(define-fn (rt-atomic-u64-ptr [a : (Ref AtomicU64)]) -> (Ptr u8) #:inline always
  (unsafe (ptr-cast u8 (ref-as-ptr a))))

;; ============================================================================
;; Statement-Local AST Bind Cache Interior Mutability
;; ============================================================================

;; `SqlExpr` nodes are exclusively owned by a single-threaded `RtStmt`.
;; Updating the inline column-binding cache fields preserves O(1) resolution
;; without changing `SqlExpr`'s layout or `sql-expr-eval.rkt`.
(define-fn (rt-expr-cache-bind! [e : (Ref SqlExpr)]
                                [sid : u64] [ckey : u64]
                                [depth : i16] [cidx : i16]
                                [aff : u8] [coll : u8]) -> Unit #:inline always
  (unsafe
    (let ([s (slice-from-raw-parts (ref-as-ptr e) 1)])
      (let-view #:mut ([m (slice-at s 0)])
        (set-field! m bind-scope-id sid)
        (set-field! m bind-cols-key ckey)
        (set-field! m bind-depth depth)
        (set-field! m bind-col-idx cidx)
        (set-field! m bind-aff aff)
        (set-field! m bind-coll coll)))))

(define-fn (rt-expr-set-subq-aff! [e : (Ref SqlExpr)] [aff : u8]) -> Unit #:inline always
  (unsafe
    (let ([s (slice-from-raw-parts (ref-as-ptr e) 1)])
      (let-view #:mut ([m (slice-at s 0)])
        (set-field! m subq-affinity aff)))))

;; ============================================================================
;; Pointer & C-String Boundary Helpers
;; ============================================================================

(define-fn (rt-null-ptr) -> (Ptr u8) #:inline always
  (unsafe (null-ptr u8)))

(define-fn (rt-null-u64-ptr) -> (Ptr u64) #:inline always
  (unsafe (null-ptr u64)))

(define-fn (rt-ptr-as-u64-ptr [p : (Ptr u8)]) -> (Ptr u64) #:inline always
  (unsafe (ptr-cast u64 p)))

(define-fn (rt-ptr-null? [p : (Ptr u8)]) -> bool #:inline always
  (unsafe (ptr-null? p)))

(define-fn (rt-ptr-add [p : (Ptr u8)] [off : u64]) -> (Ptr u8) #:inline always
  (unsafe (if (ptr-null? p) (null-ptr u8) (ptr-add p off))))

(define-fn (rt-slice-ptr [s : (Ref (Slice u8 n))] [n : u64]) -> (Ptr u8) #:inline always
  (unsafe (if (= n 0) (null-ptr u8) (slice-as-ptr s))))

(define-fn (rt-slice-or-empty-ptr [s : (Ref (Slice u8 n))] [n : u64]) -> (Ptr u8) #:inline always
  (unsafe
    (let ([p (slice-as-ptr s)])
      (if (ptr-null? p) (rt-empty-cstr-ptr) p))))

(define-fn (rt-exec-cb-null) -> (CFn ((Ptr u8) i32 (Ptr (Ptr u8)) (Ptr (Ptr u8))) -> i32) #:inline always
  (cfn-null (CFn ((Ptr u8) i32 (Ptr (Ptr u8)) (Ptr (Ptr u8))) -> i32)))

(define-fn (rt-exec-cb-null? [cb : (CFn ((Ptr u8) i32 (Ptr (Ptr u8)) (Ptr (Ptr u8))) -> i32)]) -> bool #:inline always
  (cfn-null? cb))

(define-fn (rt-exec-call-cb! [cb : (CFn ((Ptr u8) i32 (Ptr (Ptr u8)) (Ptr (Ptr u8))) -> i32)]
                             [arg : (Ptr u8)] [nc : i32]
                             [vals : (Ref (Slice (Ptr u8) nv))] [nv : u64]
                             [cols : (Ref (Slice (Ptr u8) ncl))] [ncl : u64]) -> i32
  (unsafe
    (let ([vp (if (= nv 0) (ptr-cast (Ptr (Ptr u8)) (null-ptr u8)) (slice-as-ptr vals))]
          [cp (if (= ncl 0) (ptr-cast (Ptr (Ptr u8)) (null-ptr u8)) (slice-as-ptr cols))])
      (cfn-call cb arg nc vp cp))))

(define-fn (rt-cstr-len [p : (Ptr u8)]) -> u64
  (unsafe
    (if (ptr-null? p)
        0
        (loop ([i : u64 0])
          (if (= (ptr-read (ptr-add p i)) 0)
              i
              (recur (+ i 1)))))))

(define-view (rt-raw-bytes-view [p : (Ptr u8)] [n : u64])
  -> ([s : (Ref (Slice u8 len))] [len : u64])
  (unsafe
    (let* ([eff-n : u64 (if (ptr-null? p) 0 n)]
           [eff-p : (Ptr u8) (if (= eff-n 0) (rt-empty-cstr-ptr) p)]
           [sl (slice-from-raw-parts eff-p eff-n)])
      (yield sl eff-n))))

(define-view (rt-cstr-view [p : (Ptr u8)])
  -> ([s : (Ref (Slice u8 len))] [len : u64])
  (unsafe
    (let* ([eff-n : u64 (if (ptr-null? p) 0 (rt-cstr-len p))]
           [eff-p : (Ptr u8) (if (= eff-n 0) (rt-empty-cstr-ptr) p)]
           [sl (slice-from-raw-parts eff-p eff-n)])
      (yield sl eff-n))))

(define-fn (rt-cstr-to-cstring [p : (Ptr u8)]) -> CString
  (unsafe
    (if (ptr-null? p)
        (cstring-null)
        (let* ([n (rt-cstr-len p)]
               [s (slice-from-raw-parts p n)])
          (cstring-copy s n)))))

(define-fn (rt-cstr-to-bytes [p : (Ptr u8)]) -> Bytes
  (unsafe
    (if (ptr-null? p)
        (bytes-empty)
        (let* ([n (rt-cstr-len p)]
               [s (slice-from-raw-parts p n)])
          (bytes-from-slice s n)))))

(define-fn (rt-ptr-to-bytes [p : (Ptr u8)] [n : u64]) -> Bytes
  (unsafe
    (if (or (ptr-null? p) (= n 0))
        (bytes-empty)
        (let ([s (slice-from-raw-parts p n)])
          (bytes-from-slice s n)))))

(define-fn (rt-copy-slice-to-ptr! [dst : (Ptr u8)] [cap : u64]
                                  [src : (Ref (Slice u8 n))] [n : u64]
                                  [nul-term : bool]) -> u64
  (unsafe
    (if (or (ptr-null? dst) (= cap 0))
        0
        (let ([out (slice-from-raw-parts dst cap)])
          (if nul-term
              (let ([take (min n (- cap 1))])
                (when (> take 0)
                  (slice-copy! out 0 src 0 take))
                (slice-set! out take 0)
                take)
              (let ([take (min n cap)])
                (when (> take 0)
                  (slice-copy! out 0 src 0 take))
                take))))))

(define-fn (rt-write-i32-ptr! [p : (Ptr u8)] [v : i32]) -> Unit #:inline always
  (unsafe
    (unless (ptr-null? p)
      (ptr-write! (ptr-cast i32 p) v))))

(define-fn (rt-write-u32-ptr! [p : (Ptr u8)] [v : u32]) -> Unit #:inline always
  (unsafe
    (unless (ptr-null? p)
      (ptr-write! (ptr-cast u32 p) v))))

(define-fn (rt-write-i64-ptr! [p : (Ptr u8)] [v : i64]) -> Unit #:inline always
  (unsafe
    (unless (ptr-null? p)
      (ptr-write! (ptr-cast i64 p) v))))

(define-fn (rt-write-u64-ptr! [p : (Ptr u8)] [v : u64]) -> Unit #:inline always
  (unsafe
    (unless (ptr-null? p)
      (ptr-write! (ptr-cast u64 p) v))))

(define-fn (rt-write-ptr-ptr! [p : (Ptr u8)] [v : (Ptr u8)]) -> Unit #:inline always
  (unsafe
    (unless (ptr-null? p)
      (ptr-write! (ptr-cast (Ptr (Ptr u8)) p) v))))

(define-fn (rt-read-ptr-ptr [p : (Ptr u8)]) -> (Ptr u8) #:inline always
  (unsafe
    (if (ptr-null? p)
        (null-ptr u8)
        (ptr-read (ptr-cast (Ptr (Ptr u8)) p)))))

(define-fn (rt-empty-cstr-ptr) -> (Ptr u8) #:inline always
  (unsafe
    (let-view ([s (array-slice RT_EMPTY_BYTE)])
      (slice-as-ptr s))))

(define-fn (rt-cstring-ptr [s : (Ref CString)]) -> (Ptr u8) #:inline always
  (unsafe
    (if (cstring-null? s)
        (null-ptr u8)
        (let-view ([(sl _n) (cstring-view s)])
          (slice-as-ptr sl)))))

(define-fn (rt-cstring-or-empty-ptr [s : (Ref CString)]) -> (Ptr u8) #:inline always
  (unsafe
    (if (cstring-null? s)
        (rt-empty-cstr-ptr)
        (let-view ([(sl _n) (cstring-view s)])
          (let ([p (slice-as-ptr sl)])
            (if (ptr-null? p) (rt-empty-cstr-ptr) p))))))

(define-fn (rt-bytes-cstr-ptr [b : (Ref Bytes)]) -> (Ptr u8) #:inline always
  (unsafe
    (let-view ([(sl n) (bytes-slice b)])
      (if (= n 0)
          (rt-empty-cstr-ptr)
          (let ([p (slice-as-ptr sl)])
            (if (ptr-null? p) (rt-empty-cstr-ptr) p))))))

(define-fn (rt-cell-data-ptr [c : (Ref SqlResultCell)]) -> (Ptr u8) #:inline always
  (unsafe
    (let-view ([(sl _n) (sql-cell-bytes c)])
      (slice-as-ptr sl))))

(define-fn (rt-cell-data-or-empty-ptr [c : (Ref SqlResultCell)]) -> (Ptr u8) #:inline always
  (unsafe
    (let-view ([(sl _n) (sql-cell-bytes c)])
      (let ([p (slice-as-ptr sl)])
        (if (ptr-null? p) (rt-empty-cstr-ptr) p)))))

;; ============================================================================
;; POSIX / OS Adapters
;; ============================================================================

(define-fn (rt-canonicalize-path [path : (Ref (Slice u8 n))] [n : u64]) -> CString
  (when (= n 0) (return (cstring-null)))
  ;; Check ":memory:"
  (when (= n 8)
    (when (and (= (slice-ref path 0) 58)  ;; ':'
               (= (slice-ref path 1) 109) ;; 'm'
               (= (slice-ref path 2) 101) ;; 'e'
               (= (slice-ref path 3) 109) ;; 'm'
               (= (slice-ref path 4) 111) ;; 'o'
               (= (slice-ref path 5) 114) ;; 'r'
               (= (slice-ref path 6) 121) ;; 'y'
               (= (slice-ref path 7) 58)) ;; ':'
      (return (cstring-null))))
  (let ([pbuf (bytes-from-slice path n)])
    (bytes-push! pbuf 0)
    (var [resolved : (Array u8 4096) (array-repeat (trunc u8 0) 4096)])
    (unsafe
      (let ([rp (let-view ([(ps _pn) (bytes-slice pbuf)])
                  (let-view #:mut ([rb (array-slice resolved)])
                    (os_realpath (slice-as-ptr ps) (slice-as-ptr rb))))])
        (when (not (ptr-null? rp))
          (return (rt-cstr-to-cstring rp)))))
    ;; Path does not exist yet: canonicalize parent directory and append basename.
    (let ([c1 (bytes-from-slice path n)]
          [c2 (bytes-from-slice path n)])
      (bytes-push! c1 0)
      (bytes-push! c2 0)
      (unsafe
        (let* ([dirp (let-view ([(s1 _n1) (bytes-slice c1)])
                       (os_dirname (slice-as-ptr s1)))]
               [basep (let-view ([(s2 _n2) (bytes-slice c2)])
                        (os_basename (slice-as-ptr s2)))]
               [rdir (if (ptr-null? dirp)
                         (null-ptr u8)
                         (let-view #:mut ([rb (array-slice resolved)])
                           (os_realpath dirp (slice-as-ptr rb))))])
          (if (and (not (ptr-null? rdir)) (not (ptr-null? basep)))
              (let ([joined (rt-cstr-to-bytes rdir)]
                    [base (rt-cstr-to-bytes basep)])
                (bytes-push! joined 47) ;; '/'
                (bytes-append! joined base)
                (let-view ([(js jn) (bytes-slice joined)])
                  (cstring-copy js jn)))
              (cstring-copy path n)))))))

(define-fn (rt-file-exists? [path : (Ref (Slice u8 n))] [n : u64]) -> bool
  (when (= n 0) (return #f))
  (let ([pbuf (bytes-from-slice path n)])
    (bytes-push! pbuf 0)
    (unsafe
      (let-view ([(ps _pn) (bytes-slice pbuf)])
        (= (access (slice-as-ptr ps) 0) 0)))))

;; Parses decimal `MVCC_CACHE_SETS` clamped to [4 .. 65536], defaulting to 1024.
;; Note: on wasm32 `wasm_platform.c` returns "256" to cap browser cache at 4 MiB.
(define-fn (rt-env-cache-sets) -> u64
  (unsafe
    (let ([ep (let-view ([nm (array-slice RT_ENV_CACHE_SETS_NAME)])
                (getenv (slice-as-ptr nm)))])
      (when (ptr-null? ep) (return 1024))
      (let ([n (rt-cstr-len ep)])
        (when (= n 0) (return 1024))
        (let ([s (slice-from-raw-parts ep n)])
          ;; Skip leading ASCII whitespace
          (var [i : u64 0])
          (loop ()
            (let ([idx i])
              (when (< idx n)
                (let ([ch (slice-ref s idx)])
                  (when (or (= ch 32) (= ch 9) (= ch 10) (= ch 13))
                    (set! i (+! idx 1))
                    (recur))))))
          (var [neg : bool #f])
          (let ([idx0 i])
            (when (>= idx0 n) (return 1024))
            (let ([c0 (slice-ref s idx0)])
              (cond
                [(= c0 45) (set! neg #t) (set! i (+! idx0 1))]
                [(= c0 43) (set! i (+! idx0 1))]
                [else (void)])))
          (var [acc : u64 0])
          (var [digits : u64 0])
          (loop ()
            (let ([idx i])
              (when (< idx n)
                (let ([ch (slice-ref s idx)])
                  (when (and (>= ch 48) (<= ch 57))
                    (set! digits (+ digits 1))
                    (when (< acc 1000000)
                      (set! acc (+ (* acc 10) (zext u64 (- ch 48)))))
                    (set! i (+! idx 1))
                    (recur))))))
          (if (and (not neg) (> digits 0) (>= acc 4) (<= acc 65536))
              acc
              1024))))))

(define-fn (rt-errno-clear!) -> Unit #:inline always
  (unsafe
    (let ([ep (os_error_ptr)])
      (unless (ptr-null? ep)
        (ptr-write! ep 0)))))

(define-fn (rt-errno-is-enospc?) -> bool #:inline always
  (unsafe
    (let ([ep (os_error_ptr)])
      (and (not (ptr-null? ep))
           (= (ptr-read ep) RT_ENOSPC)))))

(define-fn (rt-nanosleep-ms! [ms : i32]) -> Unit
  (when (> ms 0)
    (let* ([sec (sext i64 (/ ms 1000))]
           [nsec (* (sext i64 (rem ms 1000)) 1000000)])
      (var [req : (Array i64 2) (array-make sec nsec)])
      (unsafe
        (let-view ([rs (array-slice req)])
          (ignore (os_nanosleep (slice-as-ptr rs) (null-ptr i64))))))))

(define-fn (rt-nanosleep-us! [us : u64]) -> Unit
  (when (> us 0)
    (let* ([sec (trunc i64 (/ us 1000000))]
           [nsec (trunc i64 (* (rem us 1000000) 1000))])
      (var [req : (Array i64 2) (array-make sec nsec)])
      (unsafe
        (let-view ([rs (array-slice req)])
          (ignore (os_nanosleep (slice-as-ptr rs) (null-ptr i64))))))))

(define-fn (rt-epoch-reclaim!) -> Unit #:inline always
  (bedrock_epoch_reclaim))

(define-fn (rt-os-arg-i32 [ap : (Ptr u8)]) -> i32 #:inline always
  (os_arg_i32 ap))

(define-fn (rt-os-arg-ptr [ap : (Ptr u8)]) -> (Ptr u8) #:inline always
  (os_arg_ptr ap))

(define-fn (rt-os-vsnprintf! [dst : (Mut (Slice u8 cap))] [cap : u64]
                             [fmt : (Ptr u8)] [ap : (Ptr u8)]) -> i32
  (when (= cap 0) (return 0))
  (unsafe
    (if (ptr-null? fmt)
        (begin (slice-set! dst 0 0) 0)
        (os_vsnprintf (slice-as-ptr dst) cap fmt ap))))

;; ============================================================================
;; Object-Store & Fiber Runtime Hooks
;; ============================================================================

(define-struct RtBgHandle #:layout c #:send
  [raw : (Ptr u8)])

(define-fn (rt-bg-null) -> RtBgHandle #:inline always
  (unsafe (RtBgHandle (null-ptr u8))))

(define-fn (rt-bg-null? [h : RtBgHandle]) -> bool #:inline always
  (unsafe (ptr-null? (field h raw))))

(define-fn (rt-bg-start [cb : (CFn ((Ptr u8)) -> Unit)]
                        [ctx : (Ptr u8)] [interval-ms : u32]) -> RtBgHandle
  (RtBgHandle (sqlite_obj_flusher_start cb ctx interval-ms)))

(define-fn (rt-bg-set-interval! [h : RtBgHandle] [interval-ms : u32]) -> Unit
  (unless (rt-bg-null? h)
    (sqlite_obj_flusher_set_interval (field h raw) interval-ms)))

(define-fn (rt-bg-wake! [h : RtBgHandle]) -> Unit
  (unless (rt-bg-null? h)
    (sqlite_obj_flusher_wake (field h raw))))

(define-fn (rt-bg-stop! [h : RtBgHandle]) -> Unit
  (unless (rt-bg-null? h)
    (sqlite_obj_flusher_stop (field h raw))))

(define-fn (rt-obj-open-custom [prefix : (Ptr u8)] [plen : u64]
                               [ops : (Ptr u8)] [ops-ctx : (Ptr u8)]
                               [take-ownership : i32]
                               [cache-dir : (Ptr u8)] [cache-dir-len : u64]
                               [cache-mb : u64] [chunk-pages : u64]) -> i64
  (sqlite_obj_open_custom prefix plen ops ops-ctx take-ownership
                          cache-dir cache-dir-len cache-mb chunk-pages))

(define-fn (rt-obj-has-misses?) -> bool #:inline always
  (!= (sqlite_obj_has_misses) 0))

(define-fn (rt-obj-wait-blocking [req-id : u64]) -> i64 #:inline always
  (sqlite_obj_wait_blocking req-id))

(define-fn (rt-obj-barrier-create) -> u64 #:inline always
  (sqlite_obj_barrier_create))

(define-fn (rt-obj-barrier-complete! [tok : u64] [status : i64]) -> Unit #:inline always
  (sqlite_obj_barrier_complete tok status))

(define-fn (rt-obj-barrier-release! [tok : u64]) -> Unit #:inline always
  (sqlite_obj_barrier_release tok))

(define-fn (rt-obj-timer-create [ms : u64]) -> u64 #:inline always
  (sqlite_obj_timer_create ms))

(define-fn (rt-active-coll-db-get) -> u64 #:inline always
  (tls-get RT_ACTIVE_COLL_DB))

(define-fn (rt-active-coll-db-set! [h : u64]) -> Unit #:inline always
  (tls-set! RT_ACTIVE_COLL_DB h))

(define-fn (rt-obj-blocking-wait-cb [req-id : u64] [_ctx : (Ptr u8)]) -> i64
  (sqlite_obj_wait_blocking req-id))

(define-fn (rt-fiber-tls-save-cb [slots4 : (Ptr u64)]) -> Unit
  (unsafe
    (unless (ptr-null? slots4)
      (ptr-write! slots4 (tls-get RT_ACTIVE_COLL_DB))
      (ptr-write! (ptr-add slots4 1) (time-slice-get-holds))
      (ptr-write! (ptr-add slots4 2) (zext u64 (sext i64 (sqlite_io_peek_page_err))))
      (ptr-write! (ptr-add slots4 3) (time-slice-get-held-end)))))

(define-fn (rt-fiber-tls-restore-cb [slots4 : (Ptr u64)]) -> Unit
  (unsafe
    (unless (ptr-null? slots4)
      (tls-set! RT_ACTIVE_COLL_DB (ptr-read slots4))
      (time-slice-restore-holds! (ptr-read (ptr-add slots4 1)) (ptr-read (ptr-add slots4 3)))
      (sqlite_io_restore_page_err (trunc i32 (ptr-read (ptr-add slots4 2)))))))

;; Installs the hooks once. Returns only when they are in place, so that a
;; caller can put its own hook on top.
(define-fn (rt-ensure-object-runtime-hooks!) -> Unit
  (let-view ([flag (static-ref RT_OBJ_HOOKS_INIT)])
    (when (!= (atomic-load flag #:order acquire) 2)
      (if (atomic-cas! flag 0 1 #:order acq-rel)
          (begin
            (unsafe
              (bedrock_set_wait_hook (cfn-ref rt-obj-blocking-wait-cb) (null-ptr u8)))
            (fiber-set-tls-hooks! (cfn-ref rt-fiber-tls-save-cb)
                                  (cfn-ref rt-fiber-tls-restore-cb))
            (atomic-store! flag 2 #:order release))
          (while (!= (atomic-load flag #:order acquire) 2)
            (rt-nanosleep-us! 10))))))

;; ============================================================================
;; Recursive Mutex for `sqlite3_db_mutex`
;; ============================================================================

(define-struct RtRecursiveMutex #:layout c #:drop rt-rmutex-drop #:send
  [raw : i64])

(define-fn (rt-rmutex-drop [m : (Mut RtRecursiveMutex)]) -> Unit
  (let ([h (field m raw)])
    (when (!= h 0)
      (set-field! m raw 0)
      (bedrock_rmutex_free h))))

(define-fn (rt-rmutex-new) -> RtRecursiveMutex
  (RtRecursiveMutex (bedrock_rmutex_new)))

(define-fn (rt-rmutex-raw-ptr [m : (Ref RtRecursiveMutex)]) -> (Ptr u8) #:inline always
  (unsafe (int-to-ptr u8 (zext u64 (field m raw)))))

(define-fn (rt-rmutex-enter-raw! [p : (Ptr u8)]) -> Unit
  (unsafe
    (unless (ptr-null? p)
      (bedrock_rmutex_lock (trunc i64 (ptr-to-int p))))))

(define-fn (rt-rmutex-leave-raw! [p : (Ptr u8)]) -> Unit
  (unsafe
    (unless (ptr-null? p)
      (bedrock_rmutex_unlock (trunc i64 (ptr-to-int p))))))

;; ============================================================================
;; Typed C Callback Hooks
;; ============================================================================

;; Head notification hook: (void *arg, uint64_t txid, const char *etag, uint64_t elen,
;;                          const uint8_t *head, uint64_t hlen) -> void
(define-struct RtHeadNotifyHook #:layout c #:send
  [cb  : (CFn ((Ptr u8) u64 (Ptr u8) u64 (Ptr u8) u64) -> Unit)]
  [arg : (Ptr u8)])

(define-fn (rt-head-notify-null) -> RtHeadNotifyHook #:inline always
  (unsafe (RtHeadNotifyHook (cfn-null (CFn ((Ptr u8) u64 (Ptr u8) u64 (Ptr u8) u64) -> Unit))
                            (null-ptr u8))))

(define-fn (rt-head-notify-make [cb : (CFn ((Ptr u8) u64 (Ptr u8) u64 (Ptr u8) u64) -> Unit)]
                                [arg : (Ptr u8)]) -> RtHeadNotifyHook #:inline always
  (RtHeadNotifyHook cb arg))

(define-fn (rt-head-notify-present? [h : (Ref RtHeadNotifyHook)]) -> bool #:inline always
  (not (cfn-null? (field h cb))))

(define-fn (rt-head-notify-call! [h : (Ref RtHeadNotifyHook)]
                                 [txid : u64]
                                 [etag : (Ref (Slice u8 en))] [en : u64] [etag-len : u64]
                                 [head : (Ref (Slice u8 hn))] [hn : u64] [head-len : u64]) -> Unit
  (let ([cb (field h cb)])
    (unless (cfn-null? cb)
      (unsafe
        (cfn-call cb (field h arg) txid
                  (slice-as-ptr etag) (min etag-len en)
                  (slice-as-ptr head) (min head-len hn))))))

;; Busy handler hook: (void *arg, int count) -> int
(define-struct RtBusyHook #:layout c #:send
  [cb  : (CFn ((Ptr u8) i32) -> i32)]
  [arg : (Ptr u8)])

(define-fn (rt-busy-null) -> RtBusyHook #:inline always
  (unsafe (RtBusyHook (cfn-null (CFn ((Ptr u8) i32) -> i32)) (null-ptr u8))))

(define-fn (rt-busy-make [cb : (CFn ((Ptr u8) i32) -> i32)] [arg : (Ptr u8)]) -> RtBusyHook #:inline always
  (RtBusyHook cb arg))

(define-fn (rt-busy-present? [h : (Ref RtBusyHook)]) -> bool #:inline always
  (not (cfn-null? (field h cb))))

(define-fn (rt-busy-arg [h : (Ref RtBusyHook)]) -> (Ptr u8) #:inline always
  (field h arg))

(define-fn (rt-busy-call! [h : (Ref RtBusyHook)] [attempt : i32]) -> i32
  (let ([cb (field h cb)])
    (if (cfn-null? cb)
        0
        (unsafe (cfn-call cb (field h arg) attempt)))))

;; Trace v1 hook: (void *arg, const char *sql) -> void
(define-struct RtTraceV1Hook #:layout c #:send
  [cb  : (CFn ((Ptr u8) (Ptr u8)) -> Unit)]
  [arg : (Ptr u8)])

(define-fn (rt-trace-v1-null) -> RtTraceV1Hook #:inline always
  (unsafe (RtTraceV1Hook (cfn-null (CFn ((Ptr u8) (Ptr u8)) -> Unit)) (null-ptr u8))))

(define-fn (rt-trace-v1-make [cb : (CFn ((Ptr u8) (Ptr u8)) -> Unit)] [arg : (Ptr u8)]) -> RtTraceV1Hook #:inline always
  (RtTraceV1Hook cb arg))

(define-fn (rt-trace-v1-present? [h : (Ref RtTraceV1Hook)]) -> bool #:inline always
  (not (cfn-null? (field h cb))))

(define-fn (rt-trace-v1-arg [h : (Ref RtTraceV1Hook)]) -> (Ptr u8) #:inline always
  (field h arg))

(define-fn (rt-trace-v1-call! [h : (Ref RtTraceV1Hook)] [sql : (Ptr u8)]) -> Unit
  (let ([cb (field h cb)])
    (unless (cfn-null? cb)
      (unsafe (cfn-call cb (field h arg) sql)))))

;; Trace v2 hook: (unsigned mask, void *ctx, void *p, void *x) -> int
(define-struct RtTraceV2Hook #:layout c #:send
  [mask : u32]
  [cb   : (CFn (u32 (Ptr u8) (Ptr u8) (Ptr u8)) -> i32)]
  [ctx  : (Ptr u8)])

(define-fn (rt-trace-v2-null) -> RtTraceV2Hook #:inline always
  (unsafe (RtTraceV2Hook 0 (cfn-null (CFn (u32 (Ptr u8) (Ptr u8) (Ptr u8)) -> i32)) (null-ptr u8))))

(define-fn (rt-trace-v2-make [mask : u32]
                             [cb : (CFn (u32 (Ptr u8) (Ptr u8) (Ptr u8)) -> i32)]
                             [ctx : (Ptr u8)]) -> RtTraceV2Hook #:inline always
  (RtTraceV2Hook (if (cfn-null? cb) 0 mask) cb ctx))

(define-fn (rt-trace-v2-present? [h : (Ref RtTraceV2Hook)]) -> bool #:inline always
  (not (cfn-null? (field h cb))))

(define-fn (rt-trace-v2-call! [h : (Ref RtTraceV2Hook)] [ev : u32]
                              [p : (Ptr u8)] [x : (Ptr u8)]) -> Unit
  (let ([cb (field h cb)])
    (when (and (not (cfn-null? cb)) (!= (bitand (field h mask) ev) 0))
      (unsafe (ignore (cfn-call cb ev (field h ctx) p x))))))

;; Progress handler hook: (void *arg) -> int
(define-struct RtProgressHook #:layout c #:send
  [cb  : (CFn ((Ptr u8)) -> i32)]
  [arg : (Ptr u8)])

(define-fn (rt-progress-null) -> RtProgressHook #:inline always
  (unsafe (RtProgressHook (cfn-null (CFn ((Ptr u8)) -> i32)) (null-ptr u8))))

(define-fn (rt-progress-make [cb : (CFn ((Ptr u8)) -> i32)] [arg : (Ptr u8)]) -> RtProgressHook #:inline always
  (RtProgressHook cb arg))

(define-fn (rt-progress-present? [h : (Ref RtProgressHook)]) -> bool #:inline always
  (not (cfn-null? (field h cb))))

(define-fn (rt-progress-call! [h : (Ref RtProgressHook)]) -> i32
  (let ([cb (field h cb)])
    (if (cfn-null? cb) 0 (unsafe (cfn-call cb (field h arg))))))

;; Authorizer hook: (void *arg, int action, const char *a, const char *b, const char *db, const char *trig) -> int
(define-struct RtAuthHook #:layout c #:send
  [cb  : (CFn ((Ptr u8) i32 (Ptr u8) (Ptr u8) (Ptr u8) (Ptr u8)) -> i32)]
  [arg : (Ptr u8)])

(define-fn (rt-auth-null) -> RtAuthHook #:inline always
  (unsafe (RtAuthHook (cfn-null (CFn ((Ptr u8) i32 (Ptr u8) (Ptr u8) (Ptr u8) (Ptr u8)) -> i32))
                      (null-ptr u8))))

(define-fn (rt-auth-make [cb : (CFn ((Ptr u8) i32 (Ptr u8) (Ptr u8) (Ptr u8) (Ptr u8)) -> i32)]
                         [arg : (Ptr u8)]) -> RtAuthHook #:inline always
  (RtAuthHook cb arg))

(define-fn (rt-auth-present? [h : (Ref RtAuthHook)]) -> bool #:inline always
  (not (cfn-null? (field h cb))))

(define-fn (rt-auth-call! [h : (Ref RtAuthHook)] [action : i32]
                          [a : (Ref CString)] [b : (Ref CString)]
                          [schema : (Ref CString)]) -> i32
  (let ([cb (field h cb)])
    (if (cfn-null? cb)
        0
        (unsafe
          (cfn-call cb (field h arg) action
                    (rt-cstring-ptr a) (rt-cstring-ptr b) (rt-cstring-ptr schema)
                    (null-ptr u8))))))

;; Update hook: (void *arg, int op, const char *db, const char *tbl, int64_t rowid) -> void
(define-struct RtUpdateHook #:layout c #:send
  [cb  : (CFn ((Ptr u8) i32 (Ptr u8) (Ptr u8) i64) -> Unit)]
  [arg : (Ptr u8)])

(define-fn (rt-update-null) -> RtUpdateHook #:inline always
  (unsafe (RtUpdateHook (cfn-null (CFn ((Ptr u8) i32 (Ptr u8) (Ptr u8) i64) -> Unit)) (null-ptr u8))))

(define-fn (rt-update-make [cb : (CFn ((Ptr u8) i32 (Ptr u8) (Ptr u8) i64) -> Unit)]
                           [arg : (Ptr u8)]) -> RtUpdateHook #:inline always
  (RtUpdateHook cb arg))

(define-fn (rt-update-present? [h : (Ref RtUpdateHook)]) -> bool #:inline always
  (not (cfn-null? (field h cb))))

(define-fn (rt-update-arg [h : (Ref RtUpdateHook)]) -> (Ptr u8) #:inline always
  (field h arg))

(define-fn (rt-update-call! [h : (Ref RtUpdateHook)] [op : i32]
                            [db-name : (Ptr u8)] [tbl-name : (Ptr u8)] [rowid : i64]) -> Unit
  (let ([cb (field h cb)])
    (unless (cfn-null? cb)
      (unsafe (cfn-call cb (field h arg) op db-name tbl-name rowid)))))

(define-fn (rt-update-call-bytes! [h : (Ref RtUpdateHook)] [op : i32]
                                  [db-name : (Ref Bytes)] [tbl-name : (Ref Bytes)] [rowid : i64]) -> Unit
  (unless (cfn-null? (field h cb))
    (var [db-z : Bytes (bytes-empty)])
    (let-view ([(ds dl) (bytes-slice db-name)])
      (set! db-z (bytes-from-slice ds dl)))
    (bytes-push! db-z 0)
    (var [tbl-z : Bytes (bytes-empty)])
    (let-view ([(ts tl) (bytes-slice tbl-name)])
      (set! tbl-z (bytes-from-slice ts tl)))
    (bytes-push! tbl-z 0)
    (let-view ([(dz _dl) (bytes-slice db-z)]
               [(tz _tl) (bytes-slice tbl-z)])
      (unsafe
        (cfn-call (field h cb) (field h arg) op (slice-as-ptr dz) (slice-as-ptr tz) rowid)))))

;; Commit hook: (void *arg) -> int
(define-struct RtCommitHook #:layout c #:send
  [cb  : (CFn ((Ptr u8)) -> i32)]
  [arg : (Ptr u8)])

(define-fn (rt-commit-null) -> RtCommitHook #:inline always
  (unsafe (RtCommitHook (cfn-null (CFn ((Ptr u8)) -> i32)) (null-ptr u8))))

(define-fn (rt-commit-make [cb : (CFn ((Ptr u8)) -> i32)] [arg : (Ptr u8)]) -> RtCommitHook #:inline always
  (RtCommitHook cb arg))

(define-fn (rt-commit-present? [h : (Ref RtCommitHook)]) -> bool #:inline always
  (not (cfn-null? (field h cb))))

(define-fn (rt-commit-arg [h : (Ref RtCommitHook)]) -> (Ptr u8) #:inline always
  (field h arg))

(define-fn (rt-commit-call! [h : (Ref RtCommitHook)]) -> i32
  (let ([cb (field h cb)])
    (if (cfn-null? cb) 0 (unsafe (cfn-call cb (field h arg))))))

;; Rollback hook: (void *arg) -> void
(define-struct RtRollbackHook #:layout c #:send
  [cb  : (CFn ((Ptr u8)) -> Unit)]
  [arg : (Ptr u8)])

(define-fn (rt-rollback-null) -> RtRollbackHook #:inline always
  (unsafe (RtRollbackHook (cfn-null (CFn ((Ptr u8)) -> Unit)) (null-ptr u8))))

(define-fn (rt-rollback-make [cb : (CFn ((Ptr u8)) -> Unit)] [arg : (Ptr u8)]) -> RtRollbackHook #:inline always
  (RtRollbackHook cb arg))

(define-fn (rt-rollback-present? [h : (Ref RtRollbackHook)]) -> bool #:inline always
  (not (cfn-null? (field h cb))))

(define-fn (rt-rollback-arg [h : (Ref RtRollbackHook)]) -> (Ptr u8) #:inline always
  (field h arg))

(define-fn (rt-rollback-call! [h : (Ref RtRollbackHook)]) -> Unit
  (let ([cb (field h cb)])
    (unless (cfn-null? cb)
      (unsafe (cfn-call cb (field h arg))))))

;; WAL hook: (void *arg, sqlite3 *db, const char *dbName, int nPages) -> int
(define-struct RtWalHook #:layout c #:send
  [cb  : (CFn ((Ptr u8) (Ptr u8) (Ptr u8) i32) -> i32)]
  [arg : (Ptr u8)])

(define-fn (rt-wal-null) -> RtWalHook #:inline always
  (unsafe (RtWalHook (cfn-null (CFn ((Ptr u8) (Ptr u8) (Ptr u8) i32) -> i32)) (null-ptr u8))))

(define-fn (rt-wal-make [cb : (CFn ((Ptr u8) (Ptr u8) (Ptr u8) i32) -> i32)]
                        [arg : (Ptr u8)]) -> RtWalHook #:inline always
  (RtWalHook cb arg))

(define-fn (rt-wal-present? [h : (Ref RtWalHook)]) -> bool #:inline always
  (not (cfn-null? (field h cb))))

(define-fn (rt-wal-arg [h : (Ref RtWalHook)]) -> (Ptr u8) #:inline always
  (field h arg))

(define-fn (rt-wal-call! [h : (Ref RtWalHook)] [db-ptr : (Ptr u8)]
                         [db-name : (Ptr u8)] [pages : i32]) -> i32
  (let ([cb (field h cb)])
    (if (cfn-null? cb) 0 (unsafe (cfn-call cb (field h arg) db-ptr db-name pages)))))

;; Custom collation entry (RAII xDestroy on drop or overwrite)
(define-struct RtCollationEntry #:layout c #:drop rt-collation-drop #:send
  [arg      : (Ptr u8)]
  [xCompare : (CFn ((Ptr u8) i32 (Ptr u8) i32 (Ptr u8)) -> i32)]
  [xDestroy : (CFn ((Ptr u8)) -> Unit)])

(define-fn (rt-collation-drop [c : (Mut RtCollationEntry)]) -> Unit
  (let ([d (field c xDestroy)]
        [a (field c arg)])
    (set-field! c xDestroy (cfn-null (CFn ((Ptr u8)) -> Unit)))
    (set-field! c xCompare (cfn-null (CFn ((Ptr u8) i32 (Ptr u8) i32 (Ptr u8)) -> i32)))
    (unsafe (set-field! c arg (null-ptr u8)))
    (unless (cfn-null? d)
      (unsafe (cfn-call d a)))))

(define-fn (rt-collation-empty) -> RtCollationEntry #:inline always
  (unsafe
    (RtCollationEntry (null-ptr u8)
                      (cfn-null (CFn ((Ptr u8) i32 (Ptr u8) i32 (Ptr u8)) -> i32))
                      (cfn-null (CFn ((Ptr u8)) -> Unit)))))

(define-fn (rt-collation-make [arg : (Ptr u8)]
                              [xCompare : (CFn ((Ptr u8) i32 (Ptr u8) i32 (Ptr u8)) -> i32)]
                              [xDestroy : (CFn ((Ptr u8)) -> Unit)]) -> RtCollationEntry #:inline always
  (if (cfn-null? xCompare)
      (rt-collation-empty)
      (RtCollationEntry arg xCompare xDestroy)))

(define-fn (rt-collation-present? [c : (Ref RtCollationEntry)]) -> bool #:inline always
  (not (cfn-null? (field c xCompare))))

(define-fn (rt-collation-compare! [c : (Ref RtCollationEntry)]
                                  [sa : (Ref (Slice u8 la))] [la : u64]
                                  [sb : (Ref (Slice u8 lb))] [lb : u64]) -> i32
  (let ([cmp (field c xCompare)])
    (if (cfn-null? cmp)
        0
        (let ([r (unsafe
                   (let ([pa (if (= la 0) (rt-empty-cstr-ptr) (slice-as-ptr sa))]
                         [pb (if (= lb 0) (rt-empty-cstr-ptr) (slice-as-ptr sb))])
                     (cfn-call cmp (field c arg) (trunc i32 la) pa (trunc i32 lb) pb)))])
          (cond [(< r 0) -1] [(> r 0) 1] [else 0])))))

;; User-defined SQL function snapshot (copyable) + owned definition (RAII xDestroy)
(define-struct RtUdfTarget #:layout c #:send
  [user-data : (Ptr u8)]
  [xFunc     : (CFn ((Ptr u8) i32 (Ptr (Ptr u8))) -> Unit)]
  [xStep     : (CFn ((Ptr u8) i32 (Ptr (Ptr u8))) -> Unit)]
  [xFinal    : (CFn ((Ptr u8)) -> Unit)])

(define-fn (rt-udf-target-empty) -> RtUdfTarget #:inline always
  (unsafe
    (RtUdfTarget (null-ptr u8)
                 (cfn-null (CFn ((Ptr u8) i32 (Ptr (Ptr u8))) -> Unit))
                 (cfn-null (CFn ((Ptr u8) i32 (Ptr (Ptr u8))) -> Unit))
                 (cfn-null (CFn ((Ptr u8)) -> Unit)))))

(define-fn (rt-udf-target-make [ud : (Ptr u8)]
                               [xf : (CFn ((Ptr u8) i32 (Ptr (Ptr u8))) -> Unit)]
                               [xs : (CFn ((Ptr u8) i32 (Ptr (Ptr u8))) -> Unit)]
                               [xn : (CFn ((Ptr u8)) -> Unit)]) -> RtUdfTarget #:inline always
  (RtUdfTarget ud xf xs xn))

(define-fn (rt-udf-target-user-data [t : (Ref RtUdfTarget)]) -> (Ptr u8) #:inline always
  (field t user-data))

(define-fn (rt-udf-target-has-scalar? [t : (Ref RtUdfTarget)]) -> bool #:inline always
  (not (cfn-null? (field t xFunc))))

(define-fn (rt-udf-target-has-step? [t : (Ref RtUdfTarget)]) -> bool #:inline always
  (not (cfn-null? (field t xStep))))

(define-fn (rt-udf-target-has-final? [t : (Ref RtUdfTarget)]) -> bool #:inline always
  (not (cfn-null? (field t xFinal))))

(define-fn (rt-udf-invoke-scalar! [t : (Ref RtUdfTarget)] [ctx-ptr : (Ptr u8)]
                                  [argc : i32] [argv : (Ref (Slice (Ptr u8) n))] [n : u64]) -> Unit
  (let ([cb (field t xFunc)])
    (unless (cfn-null? cb)
      (unsafe
        (let ([ap (if (= n 0) (ptr-cast (Ptr (Ptr u8)) (null-ptr u8)) (slice-as-ptr argv))])
          (cfn-call cb ctx-ptr argc ap))))))

(define-fn (rt-udf-invoke-step! [t : (Ref RtUdfTarget)] [ctx-ptr : (Ptr u8)]
                                [argc : i32] [argv : (Ref (Slice (Ptr u8) n))] [n : u64]) -> Unit
  (let ([cb (field t xStep)])
    (unless (cfn-null? cb)
      (unsafe
        (let ([ap (if (= n 0) (ptr-cast (Ptr (Ptr u8)) (null-ptr u8)) (slice-as-ptr argv))])
          (cfn-call cb ctx-ptr argc ap))))))

(define-fn (rt-udf-invoke-final! [t : (Ref RtUdfTarget)] [ctx-ptr : (Ptr u8)]) -> Unit
  (let ([cb (field t xFinal)])
    (unless (cfn-null? cb)
      (unsafe (cfn-call cb ctx-ptr)))))

(define-struct RtUdfDef #:layout c #:drop rt-udf-def-drop #:send
  [target   : RtUdfTarget]
  [xDestroy : (CFn ((Ptr u8)) -> Unit)])

(define-fn (rt-udf-def-drop [d : (Mut RtUdfDef)]) -> Unit
  (let ([xd (field d xDestroy)]
        [ud (field (field d target) user-data)])
    (set-field! d xDestroy (cfn-null (CFn ((Ptr u8)) -> Unit)))
    (set-field! d target (rt-udf-target-empty))
    (unless (cfn-null? xd)
      (unsafe (cfn-call xd ud)))))

(define-fn (rt-udf-def-empty) -> RtUdfDef #:inline always
  (RtUdfDef (rt-udf-target-empty) (cfn-null (CFn ((Ptr u8)) -> Unit))))

(define-fn (rt-udf-def-make [t : RtUdfTarget] [xd : (CFn ((Ptr u8)) -> Unit)]) -> RtUdfDef #:inline always
  (RtUdfDef t xd))

(define-fn (rt-udf-def-target [d : (Ref RtUdfDef)]) -> RtUdfTarget #:inline always
  (field d target))

;; UDF auxdata slot (RAII xDelete on replace/drop)
(define-struct RtNativeAux #:layout c #:drop rt-native-aux-drop #:send
  [data     : (Ptr u8)]
  [xDestroy : (CFn ((Ptr u8)) -> Unit)])

(define-fn (rt-native-aux-drop [a : (Mut RtNativeAux)]) -> Unit
  (let ([p (field a data)]
        [d (field a xDestroy)])
    (unsafe (set-field! a data (null-ptr u8)))
    (set-field! a xDestroy (cfn-null (CFn ((Ptr u8)) -> Unit)))
    (when (and (not (unsafe (ptr-null? p))) (not (cfn-null? d)))
      (unsafe (cfn-call d p)))))

(define-fn (rt-native-aux-empty) -> RtNativeAux #:inline always
  (unsafe (RtNativeAux (null-ptr u8) (cfn-null (CFn ((Ptr u8)) -> Unit)))))

(define-fn (rt-native-aux-make [p : (Ptr u8)] [d : (CFn ((Ptr u8)) -> Unit)]) -> RtNativeAux #:inline always
  (RtNativeAux p d))

(define-fn (rt-native-aux-data [a : (Ref RtNativeAux)]) -> (Ptr u8) #:inline always
  (field a data))

;; Invoke a SQLite destructor callback (`SQLITE_STATIC = 0`, `SQLITE_TRANSIENT = -1`,
;; else custom `void (*xDel)(void *)`). Portable across both 64-bit native and wasm32.
(define-fn (rt-invoke-destroy! [xDel : (CFn ((Ptr u8)) -> Unit)] [p : (Ptr u8)]) -> Unit
  (unless (or (cfn-null? xDel) (unsafe (ptr-null? p)))
    (unsafe
      (var [slot : (CFn ((Ptr u8)) -> Unit) xDel])
      (let* ([raw (ptr-read (ptr-cast (Ptr (Ptr u8)) (mut-as-ptr slot)))]
             [transient (int-to-ptr u8 #xffffffffffffffff)])
        (when (!= (ptr-to-int raw) (ptr-to-int transient))
          (cfn-call xDel p))))))

;; ============================================================================
;; POD Borrowed Cell (`RtVal`, ABI-identical to `SqlResultCell`) & `RtValue`
;; ============================================================================

;; 32 bytes on LP64, byte-for-byte ABI-identical to `SqlResultCell` so slices of
;; `RtVal` (owned by `SqlParameters`, `SqlPoint`, `SqlStream`) can be lent as
;; `(Ref (Slice SqlResultCell n))` with zero copies.
(define-struct RtVal #:layout c
  [tag      : i32]
  [borrowed : bool]
  [subtype  : u8]
  [raw      : bool]
  [num      : ValNum #:inline]
  [ptr      : (Ptr u8)]
  [len      : u64])

(define-fn (rt-val-null) -> RtVal #:inline always
  (unsafe (RtVal 5 #f 0 #f (ValNum #:i 0) (null-ptr u8) 0)))

(define-fn (rt-val-int [x : i64]) -> RtVal #:inline always
  (unsafe (RtVal 1 #f 0 #f (ValNum #:i x) (null-ptr u8) 0)))

(define-fn (rt-val-real [d : f64]) -> RtVal #:inline always
  (if (f-nan? d)
      (rt-val-null)
      (unsafe (RtVal 2 #f 0 #f (ValNum #:f d) (null-ptr u8) 0))))

(define-fn (rt-val-bool [b : bool]) -> RtVal #:inline always
  (unsafe (RtVal 1 #f 66 #f (ValNum #:i (if b 1 0)) (null-ptr u8) 0)))

(define-view (rt-raw-cell-view [tag : i32] [subtype : u8] [p : (Ptr u8)] [n : u64])
  -> [c : (Ref SqlResultCell)]
  (unsafe
    (var [v : RtVal (RtVal tag #t subtype #t (ValNum #:i 0) p n)])
    (let ([s (slice-from-raw-parts (ptr-cast SqlResultCell (mut-as-ptr v)) 1)])
      (let-view ([cv (slice-at s 0)])
        (yield cv)))))

(define-fn (rt-val-publish! [dst : (Mut RtVal)] [tag : i32] [subtype : u8]
                            [i : i64] [f : f64]
                            [s : (Ref (Slice u8 n))] [n : u64]) -> Unit #:inline always
  (let ([bytes? (or (= tag 3) (= tag 4))])
    (mut-set! dst
      (RtVal tag bytes? subtype #f (val-num-of tag i f)
             (cond [(and bytes? (> n 0)) (unsafe (slice-as-ptr s))]
                   [bytes? (rt-empty-cstr-ptr)]
                   [else (unsafe (null-ptr u8))])
             (if bytes? n 0)))))

(define-fn (rt-val-publish-bv! [cell : BvCell] [part : (Ref (Slice u8 k))] [k : u64]
                               [raw : bool]) -> RtVal #:inline always
  (let ([tag (field cell tag)])
    (cond
      [(= tag 1) (unsafe (RtVal 1 #f (field cell subtype) #f (ValNum #:i (field cell ival)) (null-ptr u8) 0))]
      [(= tag 2) (rt-val-real (field cell fval))]
      [(or (= tag 3) (= tag 4))
       (let ([enum-i : i64 (if (and (= tag 3) (= (field cell subtype) 69)) (field cell ival) 0)]
             [p (if (> k 0) (unsafe (slice-as-ptr part)) (rt-empty-cstr-ptr))])
         (RtVal tag #t (field cell subtype) raw (ValNum #:i enum-i) p k))]
      [else (rt-val-null)])))

(define-fn (rt-val-terminate! [v : (Mut RtVal)] [part : (Ref (Slice u8 k))] [k : u64]) -> Unit
  #:inline always
  (let ([n (if (> k 0) (- k 1) 0)])
    (set-field! v ptr (if (> n 0) (unsafe (slice-as-ptr part)) (rt-empty-cstr-ptr)))
    (set-field! v len n)
    (set-field! v raw #f)))

(define-fn (rt-val-from-cell-borrowed [c : (Ref SqlResultCell)]) -> RtVal #:inline always
  (let ([tag (field c tag)])
    (if (or (= tag 3) (= tag 4))
        (let-view ([(s n) (sql-cell-bytes c)])
          (RtVal tag #t (field c subtype) (field c raw) (field c num)
                 (if (> n 0) (unsafe (slice-as-ptr s)) (rt-empty-cstr-ptr))
                 n))
        (unsafe (RtVal tag #f (field c subtype) #f (field c num) (null-ptr u8) 0)))))

(define-view (rt-val-as-cell-view [v : (Ref RtVal)]) -> [c : (Ref SqlResultCell)]
  (unsafe
    (let ([s (slice-from-raw-parts (ptr-cast SqlResultCell (ref-as-ptr v)) 1)])
      (let-view ([elem (slice-at s 0)])
        (yield elem)))))

(define-view (rt-vals-as-cells-view [vs : (Ref (Slice RtVal n))] [n : u64])
  -> [cs : (Ref (Slice SqlResultCell n))]
  (unsafe
    (let ([p (if (= n 0) (null-ptr SqlResultCell) (ptr-cast SqlResultCell (slice-as-ptr vs)))])
      (yield (slice-from-raw-parts p n)))))

(define-fn (rt-rtval-slice-ptr [vs : (Ref (Slice RtVal n))] [n : u64]) -> (Ptr u8) #:inline always
  (if (= n 0) (rt-null-ptr) (unsafe (ptr-cast u8 (slice-as-ptr vs)))))

(define-view (rt-cur-vals-view [ptr : (Ptr u8)] [len : u64]) -> [vs : (Ref (Slice RtVal len))]
  (unsafe
    (let ([p (if (= len 0) (null-ptr RtVal) (ptr-cast RtVal ptr))])
      (yield (slice-from-raw-parts p len)))))

(define-fn (rt-val-to-owned-cell [v : (Ref RtVal)]) -> SqlResultCell #:inline always
  (let-view ([c (rt-val-as-cell-view v)])
    (sql-cell-clone c)))

(define-fn (rt-val-is-binary-rich? [v : (Ref RtVal)]) -> bool #:inline always
  (and (= (field v tag) 4)
       (let ([st (field v subtype)])
         (or (= st 85) (= st 98) (= st 65))))) ;; 'U', 'b', 'A'

(define-fn (rt-val-data-ptr [v : (Ref RtVal)]) -> (Ptr u8) #:inline always
  (field v ptr))

(define-fn (rt-val-data-or-empty-ptr [v : (Ref RtVal)]) -> (Ptr u8) #:inline always
  (let ([p (field v ptr)])
    (if (or (unsafe (ptr-null? p)) (= (field v len) 0))
        (rt-empty-cstr-ptr)
        p)))

;; ABI-identical to `SqlOwnedValue` (`sqlite3_value*` across C API).
(define-struct RtValue #:layout c
  [val   : RtVal]
  [text  : SqlValueText]
  [owned : bool])

(define-fn (rt-value-empty) -> RtValue #:inline always
  (RtValue (rt-val-null) (sql-empty-text) #f))

(define-fn (rt-value-from-cell-borrowed [c : (Ref SqlResultCell)]) -> RtValue #:inline always
  (RtValue (rt-val-from-cell-borrowed c) (sql-empty-text) #f))

(define-fn (rt-value-from-owned-cell [v : (Ref SqlResultCell)]) -> SqlOwnedValue #:inline always
  (sql-duplicate-value v))

(define-fn (rt-value-dup-ptr [v : (Ref RtValue)]) -> (Ptr u8)
  (let-view ([c (rt-val-as-cell-view (field v val))])
    (let ([dup (sql-duplicate-value c)])
      (rt-handle-to-ptr (rt-handle-alloc dup)))))

(define-fn (rt-value-free-ptr! [p : (Ptr u8)]) -> Unit
  (unsafe
    (unless (ptr-null? p)
      (let ([s (slice-from-raw-parts (ptr-cast RtValue p) 1)])
        (let ([is-owned (let-view ([rv (slice-at s 0)]) (field rv owned))])
          (if is-owned
              (rt-handle-free! #:types (SqlOwnedValue) (ptr-to-int p))
              (let-view #:mut ([rv (slice-at s 0)])
                (set-field! rv val (rt-val-null))
                (set-field! rv text (sql-empty-text)))))))))

(define-fn (rt-value-as-ptr [v : (Ref RtValue)]) -> (Ptr u8) #:inline always
  (unsafe (ptr-cast u8 (ref-as-ptr v))))

(define-fn (rt-value-mut-ptr [v : (Mut RtValue)]) -> (Ptr u8) #:inline always
  (unsafe (ptr-cast u8 (mut-as-ptr v))))

(define-fn (rt-malloc-cstr [src : (Ref (Slice u8 n))] [n : u64]) -> (Ptr u8)
  (if (= n #xffffffffffffffff)
      (unsafe (null-ptr u8))
      (unsafe
        (let* ([sz (+! n 1)]
               [p (ptr-alloc-uninit u8 sz)]
               [dst (slice-from-raw-parts p sz)])
          (when (> n 0) (slice-copy! dst 0 src 0 n))
          (slice-set! dst n 0)
          p))))

(define-fn (rt-value-text-ptr [vt : (Ref SqlValueText)]) -> (Ptr u8) #:inline always
  (with-view ([d vt -> data])
    (let-view ([(s n) (boxed-slice-view d)])
      (unsafe
        (let ([p (slice-as-ptr s)])
          (if (ptr-null? p) (null-ptr u8) p))))))

(define-fn (rt-user-state-buf-ptr [st : (Ref (SqlUserState RtNativeAux))]) -> (Ptr u8) #:inline always
  (with-view ([b st -> buffer])
    (let-view ([(s n) (boxed-slice-view b)])
      (unsafe
        (if (= n 0) (null-ptr u8) (slice-as-ptr s))))))

(define-fn (rt-cstr-integer-ptr) -> (Ptr u8) #:inline always
  (unsafe (let-view ([s (array-slice RT_CSTR_INTEGER)]) (slice-as-ptr s))))
(define-fn (rt-cstr-binary-ptr) -> (Ptr u8) #:inline always
  (unsafe (let-view ([s (array-slice RT_CSTR_BINARY)]) (slice-as-ptr s))))
(define-fn (rt-cstr-nocase-ptr) -> (Ptr u8) #:inline always
  (unsafe (let-view ([s (array-slice RT_CSTR_NOCASE)]) (slice-as-ptr s))))
(define-fn (rt-cstr-rtrim-ptr) -> (Ptr u8) #:inline always
  (unsafe (let-view ([s (array-slice RT_CSTR_RTRIM)]) (slice-as-ptr s))))
(define-fn (rt-cstr-oom-ptr) -> (Ptr u8) #:inline always
  (unsafe (let-view ([s (array-slice RT_CSTR_OOM)]) (slice-as-ptr s))))
(define-fn (rt-cstr-not-error-ptr) -> (Ptr u8) #:inline always
  (unsafe (let-view ([s (array-slice RT_CSTR_NOTERR)]) (slice-as-ptr s))))
(define-fn (rt-cstr-main-ptr) -> (Ptr u8) #:inline always
  (unsafe (let-view ([s (array-slice RT_CSTR_MAIN)]) (slice-as-ptr s))))
(define-fn (rt-cstr-temp-ptr) -> (Ptr u8) #:inline always
  (unsafe (let-view ([s (array-slice RT_CSTR_TEMP)]) (slice-as-ptr s))))

;; ============================================================================
;; Zero-Copy Borrowed AST / Planner View Adapters
;; ============================================================================

;; 8-byte POD borrowed AST node handle, ABI-identical to `(OptionalBox SqlExpr)`.
;; Valid only while the owning `RtStmt` / `SqlAstArena` lives.
(define-struct RtExprRef #:layout c
  [raw : (Ptr SqlExpr)])

(define-fn (rt-expr-ref [e : (Ref SqlExpr)]) -> RtExprRef #:inline always
  (unsafe (RtExprRef (ref-as-ptr e))))

(define-fn (rt-expr-ref-null) -> RtExprRef #:inline always
  (unsafe (RtExprRef (null-ptr SqlExpr))))

(define-fn (rt-expr-ref-null? [r : RtExprRef]) -> bool #:inline always
  (unsafe (ptr-null? (field r raw))))

(define-fn (rt-expr-ref-id [r : RtExprRef]) -> u64 #:inline always
  (unsafe (ptr-to-int (ptr-cast u8 (field r raw)))))

(define-view (rt-expr-ref-view [r : RtExprRef])
  -> ([s : (Ref (Slice SqlExpr n))] [n : u64])
  (unsafe
    (let* ([p (field r raw)]
           [n : u64 (if (ptr-null? p) 0 1)]
           [s (slice-from-raw-parts p n)])
      (yield s n))))

(define-view (rt-expr-opt-box-view [xs : (Ref (Slice RtExprRef n))] [n : u64])
  -> [s : (Ref (Slice (OptionalBox SqlExpr) n))]
  (unsafe
    (let ([p (if (= n 0)
                 (null-ptr (OptionalBox SqlExpr))
                 (ptr-cast (OptionalBox SqlExpr) (slice-as-ptr xs)))])
      (yield (slice-from-raw-parts p n)))))

;; ABI-identical to `SqlPredicates` (6 words, read-only borrowed view).
(define-struct RtPredicatesRaw #:layout c
  [terms    : (Ptr (Ptr SqlExpr))]
  [count    : u64]
  [params   : (Ptr SqlResultCell)]
  [nparams  : u64]
  [label    : (Ptr u8)]
  [registry : (Ptr SqlCollations)])

(define-view (rt-predicates-view [terms : (Ref (Slice RtExprRef nt))] [nt : u64]
                                 [params : (Ref (Slice SqlResultCell np))] [np : u64]
                                 [label : (Ref CString)]
                                 [colls : (Ref SqlCollations)])
  -> [p : (Ref SqlPredicates)]
  (unsafe
    (var [raw : RtPredicatesRaw
           (RtPredicatesRaw
             (if (= nt 0)
                 (ptr-cast (Ptr (Ptr SqlExpr)) (null-ptr u8))
                 (ptr-cast (Ptr (Ptr SqlExpr)) (slice-as-ptr terms)))
             nt
             (if (= np 0) (null-ptr SqlResultCell) (slice-as-ptr params))
             np
             (rt-cstring-ptr label)
             (ref-as-ptr colls))])
    (let ([s (slice-from-raw-parts (ptr-cast SqlPredicates (mut-as-ptr raw)) 1)])
      (let-view ([pv (slice-at s 0)])
        (yield pv)))))

;; ABI-identical to `SqlPlanSource` (4 words, read-only borrowed view).
(define-struct RtPlanSourceRaw #:layout c
  [cols-ptr : (Ptr SqlResultColumn)]
  [cols-len : u64]
  [schema   : (Ptr SqlTable)]
  [alias    : (Ptr u8)])

(define-fn (rt-plan-source-from-cols [cols : (Ref SqlResultColumns)]
                                     [alias : (Ref CString)]) -> RtPlanSourceRaw #:inline always
  (with-view ([vs cols -> values])
    (let-view ([(cs cn) (boxed-slice-view vs)])
      (unsafe
        (RtPlanSourceRaw
          (if (= cn 0) (null-ptr SqlResultColumn) (slice-as-ptr cs))
          cn
          (null-ptr SqlTable)
          (rt-cstring-ptr alias))))))

(define-fn (rt-plan-source-from-table [tm : (Ref SqlTable)]
                                      [alias : (Ref CString)]) -> RtPlanSourceRaw #:inline always
  (let ([ap (if (cstring-null? alias)
                (with-view ([nm tm -> name])
                  (let-view ([(bs bn) (bytes-slice nm)])
                    (unsafe (if (> bn 0) (slice-as-ptr bs) (null-ptr u8)))))
                (rt-cstring-ptr alias))])
    (unsafe
      (RtPlanSourceRaw
        (null-ptr SqlResultColumn)
        0
        (ref-as-ptr tm)
        ap))))

(define-view (rt-plan-sources-view [xs : (Ref (Slice RtPlanSourceRaw n))] [n : u64])
  -> [s : (Ref (Slice SqlPlanSource n))]
  (unsafe
    (let ([p (if (= n 0)
                 (null-ptr SqlPlanSource)
                 (ptr-cast SqlPlanSource (slice-as-ptr xs)))])
      (yield (slice-from-raw-parts p n)))))

(define-fn (rt-result-cols-ptr-key [cols : (Ref (Slice SqlResultColumn n))] [n : u64]) -> u64
  #:inline always
  (unsafe
    (if (= n 0) 0 (ptr-to-int (ptr-cast u8 (slice-as-ptr cols))))))

(define-fn (rt-clock-millis) -> i64 #:inline always
  (sqlite_os_unix_millis))

(define-fn (rt-local-offset-sec [unix-sec : i64]) -> i64 #:inline always
  (sqlite_os_local_offset_seconds unix-sec))

(define-fn (rt-expr-ref-from-id [id : u64]) -> RtExprRef #:inline always
  (unsafe
    (RtExprRef (if (= id 0) (null-ptr SqlExpr) (int-to-ptr SqlExpr id)))))

(define-fn (rt-plan-source-empty) -> RtPlanSourceRaw #:inline always
  (unsafe
    (RtPlanSourceRaw (null-ptr SqlResultColumn) 0 (null-ptr SqlTable) (null-ptr u8))))

(define-fn (rt-plan-source-has-table? [s : RtPlanSourceRaw]) -> bool #:inline always
  (unsafe (not (ptr-null? (field s schema)))))

;; ABI-identical to `SqlProjected` (4 fields, read-only borrowed view).
(define-struct RtProjColRaw #:layout c
  [expr      : (Ptr SqlExpr)]
  [name      : (Ptr u8)]
  [affinity  : u8]
  [collation : u8])

(define-fn (rt-proj-col-from-expr [e : (Ref SqlExpr)] [name : (Ref CString)]
                                  [aff : u8] [coll : u8]) -> RtProjColRaw #:inline always
  (unsafe
    (RtProjColRaw (ref-as-ptr e) (rt-cstring-ptr name) aff coll)))

(define-fn (rt-proj-col-null [name : (Ref CString)]
                             [aff : u8] [coll : u8]) -> RtProjColRaw #:inline always
  (unsafe
    (RtProjColRaw (null-ptr SqlExpr) (rt-cstring-ptr name) aff coll)))

(define-view (rt-proj-cols-view [xs : (Ref (Slice RtProjColRaw n))] [n : u64])
  -> [s : (Ref (Slice SqlProjected n))]
  (unsafe
    (let ([p (if (= n 0)
                 (null-ptr SqlProjected)
                 (ptr-cast SqlProjected (slice-as-ptr xs)))])
      (yield (slice-from-raw-parts p n)))))

;; Statement-local interior mutability for `order-by` collation cache & `range-agg` cache.
(define-view (rt-select-mut-view [s : (Ref SqlSelect)]) -> [m : (Mut SqlSelect)]
  (unsafe
    (let ([sl (slice-from-raw-parts (ref-as-ptr s) 1)])
      (let-view #:mut ([v (slice-at sl 0)])
        (yield v)))))

(define-view (rt-core-mut-view [c : (Ref SqlCore)]) -> [m : (Mut SqlCore)]
  (unsafe
    (let ([sl (slice-from-raw-parts (ref-as-ptr c) 1)])
      (let-view #:mut ([v (slice-at sl 0)])
        (yield v)))))

(define-view (rt-stmt-mut-view [s : (Ref SqlStatement)]) -> [m : (Mut SqlStatement)]
  (unsafe
    (let ([sl (slice-from-raw-parts (ref-as-ptr s) 1)])
      (let-view #:mut ([v (slice-at sl 0)])
        (yield v)))))
