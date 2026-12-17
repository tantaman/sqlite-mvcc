#lang bedrock

;; MVCC Copy-on-Write Storage, Track Effect Specialization, Epoch/Box/Atomic
;; Primitives, and SqlVal/f64 Arithmetic — Natively Compilable via `lang-maker build`.

(require "types.rkt")

(provide make-empty-page
         make-empty-read-set
         record-read
         read-set-contains
         page-version
         page-has-key
         page-key-version
         cow-lookup
         cow-put
         cow-put-pair
         read-only-lookup
         tracked-lookup
         eval-sql-add
         mvcc_demo_cow_and_track
         mvcc_demo_sqlval_real)

;; ============================================================================
;; Constructors & ReadSet Helpers
;; ============================================================================

(define-fn (make-empty-page) -> KvPage
  (KvPage 0
          0
          (array-repeat 0 8)
          (array-repeat 0 8)
          (array-repeat 0 8)
          (array-repeat 0 8)))

(define-fn (make-empty-read-set) -> ReadSet
  (ReadSet 0 (array-repeat 0 8)))

(define-fn (record-read [rs : (Mut ReadSet)] [key : u64]) -> Unit
  (let ([n (field rs count)])
    (when (< n 8)
      (let-view #:mut ([ks (field rs keys)])
        (array-set! ks n key))
      (set-field! rs count (+ n 1)))))

(define-fn (read-set-contains [rs : (Ref ReadSet)] [key : u64]) -> bool
  (let ([n (field rs count)]
        [cur (SlotCursor 0 #f 8 8 0)])
    (let-view ([ks (field rs keys)])
      (for-index ([i 8])
        (when (and (< i n) (= (array-ref ks i) key))
          (set-field! cur found #t))))
    (field cur found)))

;; ============================================================================
;; Immutable Page Inspection (Zero Refcount Overhead via `Ref (Shared KvPage)`)
;; ============================================================================

(define-fn (page-version [page : (Ref (Shared KvPage))]) -> u64
  (let-view ([p (shared-deref page)])
    (field p version)))

(define-fn (page-has-key [page : (Ref (Shared KvPage))] [key : u64]) -> bool
  (let ([cur (SlotCursor 0 #f 8 8 0)])
    (let-view ([p (shared-deref page)])
      (let-view ([ks (field p keys)]
                 [ps (field p present)])
        (for-index ([i 8])
          (when (and (= (array-ref ps i) 1)
                     (= (array-ref ks i) key))
            (set-field! cur found #t)))))
    (field cur found)))

(define-fn (page-key-version [page : (Ref (Shared KvPage))] [key : u64]) -> u64
  (let ([cur (SlotCursor 0 #f 8 8 0)])
    (let-view ([p (shared-deref page)])
      (let-view ([ks (field p keys)]
                 [ps (field p present)]
                 [kvers (field p key-vers)])
        (for-index ([i 8])
          (when (and (= (array-ref ps i) 1)
                     (= (array-ref ks i) key))
            (set-field! cur key-ver (array-ref kvers i))))))
    (field cur key-ver)))

;; ============================================================================
;; Copy-on-Write Lookup (with Mandatory `Track` Effect) & Put
;; ============================================================================

;; Borrows the immutable page via `(let-view ([p (shared-deref page)]) ...)` with
;; ZERO atomic refcount changes, performs `(perform Track key)` so no read path
;; can silently skip tracking, and scans keys with `for-index` (Z3 proves all
;; array accesses are in bounds).
(define-fn (cow-lookup [page : (Ref (Shared KvPage))] [key : u64]) -> i64
  #:effects (Track)
  (perform Track key)
  (let ([cur (SlotCursor 0 #f 8 8 0)])
    (let-view ([p (shared-deref page)])
      (let-view ([ks (field p keys)]
                 [vs (field p vals)]
                 [ps (field p present)])
        (for-index ([i 8])
          (when (and (= (array-ref ps i) 1)
                     (= (array-ref ks i) key))
            (set-field! cur val (array-ref vs i))
            (set-field! cur found #t)))))
    (field cur val)))

;; Helper: mutates a freshly-copied unshared `KvPage` in place to upsert `(key, val)`
;; stamped with `new-ver`. Aborts with `Conflict` if all 8 slots are full.
(define-fn (cow-put-in-place [new-page : (Mut KvPage)]
                             [new-ver  : u64]
                             [key      : u64]
                             [val      : i64]) -> Unit
  #:effects (Conflict)
  (let ([cur (SlotCursor 0 #f 8 8 0)])
    (let-view ([ks (field new-page keys)]
               [ps (field new-page present)])
      (for-index ([i 8])
        (if (= (array-ref ps i) 1)
            (when (= (array-ref ks i) key)
              (set-field! cur slot i)
              (set-field! cur found #t))
            (when (= (field cur free-slot) 8)
              (set-field! cur free-slot i)))))
    ;; Snapshot mutable cursor fields into immutable locals so Z3 proves bounds!
    (let ([s  (field cur slot)]
          [fs (field cur free-slot)])
      (cond
        [(< s 8)
         (let-view #:mut ([vs (field new-page vals)])
           (array-set! vs s val))
         (let-view #:mut ([kvers (field new-page key-vers)])
           (array-set! kvers s new-ver))]
        [(< fs 8)
         (let-view #:mut ([ks (field new-page keys)])
           (array-set! ks fs key))
         (let-view #:mut ([vs (field new-page vals)])
           (array-set! vs fs val))
         (let-view #:mut ([ps (field new-page present)])
           (array-set! ps fs 1))
         (let-view #:mut ([kvers (field new-page key-vers)])
           (array-set! kvers fs new-ver))
         (set-field! new-page count (+ (field new-page count) 1))]
        [else
         (perform Conflict)]))))

;; Copy-on-Write single-key insert/update returning a new immutable `(Shared KvPage)`.
(define-fn (cow-put [page : (Ref (Shared KvPage))] [key : u64] [val : i64]) -> (Shared KvPage)
  #:effects (Conflict)
  (let ([new-page (let-view ([p (shared-deref page)])
                    (KvPage (+ (field p version) 1)
                            (field p count)
                            (field p keys)
                            (field p vals)
                            (field p present)
                            (field p key-vers)))])
    (let ([ver (field new-page version)])
      (cow-put-in-place new-page ver key val))
    (share new-page)))

;; Copy-on-Write atomic two-key update (e.g. bank transfer `from-k` -> `to-k`)
;; producing ONE new immutable `(Shared KvPage)` at `version + 1`.
(define-fn (cow-put-pair [page : (Ref (Shared KvPage))]
                         [k1 : u64] [v1 : i64]
                         [k2 : u64] [v2 : i64]) -> (Shared KvPage)
  #:effects (Conflict)
  (let ([new-page (let-view ([p (shared-deref page)])
                    (KvPage (+ (field p version) 1)
                            (field p count)
                            (field p keys)
                            (field p vals)
                            (field p present)
                            (field p key-vers)))])
    (let ([ver (field new-page version)])
      (cow-put-in-place new-page ver k1 v1)
      (cow-put-in-place new-page ver k2 v2))
    (share new-page)))

;; ============================================================================
;; `Track` Call-Effect Specialization: Read-Only (Zero Overhead) vs Tracked
;; ============================================================================

;; Specializer generates a copy of `cow-lookup` with the no-op Track handler
;; inlined -> ZERO tracking code in native assembly!
(define-fn (read-only-lookup [snap : (Ref (Shared KvPage))] [key : u64]) -> i64
  (handle
    (cow-lookup snap key)
    [(Track _k) (void)]))

;; Specializer generates a second copy of `cow-lookup` with `record-read` inlined!
(define-fn (tracked-lookup [snap : (Ref (Shared KvPage))]
                           [rs   : (Mut ReadSet)]
                           [key  : u64]) -> i64
  (handle
    (cow-lookup snap key)
    [(Track k) (record-read rs k)]))

;; ============================================================================
;; `SqlVal` Dynamic Typing & IEEE 754 `f64` Promotion
;; ============================================================================

(define-fn (eval-sql-add [a : SqlVal] [b : SqlVal]) -> SqlVal
  (match a
    [(SqlNull) (SqlNull)]
    [(SqlInt x)
     (match b
       [(SqlNull) (SqlNull)]
       [(SqlInt y) (SqlInt (+ x y))]
       [(SqlReal y) (SqlReal (f+ (i64->f64 x) y))])]
    [(SqlReal x)
     (match b
       [(SqlNull) (SqlNull)]
       [(SqlInt y) (SqlReal (f+ x (i64->f64 y)))]
       [(SqlReal y) (SqlReal (f+ x y))])]))

;; ============================================================================
;; Native C-ABI Entrypoints (compiled to ARM64/x86-64 `.o` by `lang-maker build`)
;; ============================================================================

;; Full native MVCC vertical-slice exercise:
;;   - CoW `(Shared KvPage)` snapshots & immutable snapshot isolation
;;   - `(with-epoch ...)` scope + `(retain ...)` atomic refcount increment
;;   - `(Box ReadSet)` heap allocation & automatic drop
;;   - `AtomicU64` commit sequence counter
;;   - Specialized `read-only-lookup` (zero tracking) vs `tracked-lookup`
;;   - `Conflict` abort handling
;;
;; Returns `(r1 + r2 + tracked_count)` on success (all invariants verified),
;; or a distinct negative error code if any invariant fails.
(export-c (mvcc_demo_cow_and_track [k1 : u64] [v1 : i64] [k2 : u64] [v2 : i64]) -> i64
  (let* ([commit-seq (atomic-u64-new 0)]
         [p0 (share (make-empty-page))]
         [p1 (handle (cow-put p0 k1 v1)
               [(Conflict) (shared-clone p0)])]
         [_s1 (atomic-fetch-add! commit-seq 1)]
         [p2 (handle (cow-put p1 k2 v2)
               [(Conflict) (shared-clone p1)])]
         [_s2 (atomic-fetch-add! commit-seq 1)])
    (with-epoch
      (let* ([snap (retain p1)]
             [snap-ver (page-version snap)]
             [cur-ver (page-version p2)]
             [ro-v1 (read-only-lookup snap k1)]
             [rs-box (box-new (make-empty-read-set))])
        (let ([r1 (let-view #:mut ([rs (box-deref rs-box)])
                    (tracked-lookup p2 rs k1))]
              [r2 (let-view #:mut ([rs (box-deref rs-box)])
                    (tracked-lookup p2 rs k2))]
              [rc-cnt (let-view ([rs (box-deref rs-box)])
                        (field rs count))]
              [has-k1 (let-view ([rs (box-deref rs-box)])
                        (read-set-contains rs k1))]
              [has-k2 (let-view ([rs (box-deref rs-box)])
                        (read-set-contains rs k2))]
              [seq-val (atomic-load commit-seq)])
          ;; Verify all MVCC invariants:
          ;;   - snap sees version 1 and v1 (snapshot isolation!)
          ;;   - p2 sees version 2 and both k1, k2
          ;;   - atomic commit sequence == 2
          ;;   - tracked ReadSet recorded both k1 and k2 (count == 2)
          (cond
            [(not (= snap-ver 1)) -1]
            [(not (= cur-ver 2)) -2]
            [(not (= seq-val 2)) -3]
            [(not (= ro-v1 v1)) -4]
            [(not (= rc-cnt 2)) -5]
            [(not has-k1) -6]
            [(not has-k2) -7]
            [(and (!= k1 k2) (page-has-key snap k2)) -8]
            [else (+ (+ r1 r2) (zext i64 rc-cnt))]))))))

;; Native C-ABI test for `SqlVal` tagged union + `f64` IEEE 754 promotion.
(export-c (mvcc_demo_sqlval_real [a : i64] [b : f64]) -> f64
  (let ([res (eval-sql-add (SqlInt a) (SqlReal b))])
    (match res
      [(SqlNull) 0.0]
      [(SqlInt v) (i64->f64 v)]
      [(SqlReal v) v])))
