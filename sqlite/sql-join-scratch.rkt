#lang bedrock

;; Checked scratch buffers for SELECT / JOIN / EXPLAIN predicate collection,
;; pushdown bucketing, join facts, and 8-byte-aligned spill arrays.
;; Polymorphic over opaque pointer handles so layout matches C ABI on both
;; 64-bit native and 32-bit wasm32 targets. Zero unsafe blocks.
(require bedrock/std/vec
         bedrock/std/cstring
         (only-in "sql-join.rkt" SqlJoinPredicate sql-join-push!))

(provide SqlExprVec
         sql-expr-vec-new
         sql-expr-vec-push!
         sql-expr-vec-resize!
         sql-expr-vec-ensure!
         sql-expr-vec-clear!
         SqlJoinFactsVec
         sql-join-facts-new
         sql-join-facts-resize!
         sql-join-facts-clear!
         SqlJoinPushes
         sql-join-pushes-new
         sql-join-pushes-bind!
         sql-join-pushes-clear!
         SqlScratchU64
         sql-scratch-u64-new
         sql-scratch-u64-zero!
         sql-scratch-u64-grow!
         sql-scratch-u64-clear!
         sql-cstring-copy
         sql-cstring-lower
         sql-cstring-join2)

;; ============================================================================
;; Dynamic Expression Handle List (`SqlExprVec`)
;; ============================================================================

;; Matches `SqlExprVec` / `ExprBindings` (`{items, len, cap}`) in `types.brk`.
(define-struct SqlExprVec #:forall (T) #:layout c
  [items : (Vec T)])

(define-fn (sql-expr-vec-new #:forall (T)) -> (SqlExprVec T)
  (SqlExprVec (vec-new #:types (T))))

(define-fn (sql-expr-vec-push! #:forall (T) [v : (Mut (SqlExprVec T))] [e : T]) -> Unit
  (vec-push! (field v items) e))

(define-fn (sql-expr-vec-resize! #:forall (T) [v : (Mut (SqlExprVec T))] [n : u64]
                                 [make-empty : (Fn () -> T)]) -> Unit
  (let ([fresh (vec-with-cap #:types (T) n)])
    (for-index ([_i n])
      (vec-push! fresh (make-empty)))
    (set-field! v items fresh)))

(define-fn (sql-expr-vec-ensure! #:forall (T) [v : (Mut (SqlExprVec T))] [min-len : u64]
                                 [make-empty : (Fn () -> T)]) -> Unit
  (let ([cur (vec-len (field v items))])
    (when (< cur min-len)
      (let ([add (- min-len cur)])
        (vec-reserve! (field v items) add)
        (for-index ([_i add])
          (vec-push! (field v items) (make-empty)))))))

(define-fn (sql-expr-vec-clear! #:forall (T) [v : (Mut (SqlExprVec T))]) -> Unit
  (set-field! v items (vec-new #:types (T))))

;; ============================================================================
;; Dynamic Join Predicate Facts (`SqlJoinFactsVec`)
;; ============================================================================

(define-struct SqlJoinFactsVec #:layout c
  [items : (Vec SqlJoinPredicate)])

(define-fn (empty-join-pred) -> SqlJoinPredicate #:inline always
  (SqlJoinPredicate 0 0 0 0 0 #f #f))

(define-fn (sql-join-facts-new) -> SqlJoinFactsVec
  (SqlJoinFactsVec (vec-new #:types (SqlJoinPredicate))))

(define-fn (sql-join-facts-resize! [v : (Mut SqlJoinFactsVec)] [n : u64]) -> Unit
  (let ([fresh (vec-with-cap #:types (SqlJoinPredicate) n)])
    (for-index ([_i n])
      (vec-push! fresh (empty-join-pred)))
    (set-field! v items fresh)))

(define-fn (sql-join-facts-clear! [v : (Mut SqlJoinFactsVec)]) -> Unit
  (set-field! v items (vec-new #:types (SqlJoinPredicate))))

;; ============================================================================
;; Flat Per-Table Pushed Predicate Buckets (`SqlJoinPushes`)
;; ============================================================================

;; Packs all pushed predicates for `nf` tables into one contiguous `exprs` Vec,
;; eliminating per-table heap allocations and nested free loops.
(define-struct SqlJoinPushes #:forall (T P) #:layout c
  [exprs   : (Vec T)]
  [offsets : (Vec u64)]
  [counts  : (Vec i32)]
  [ptrs    : (Vec P)])

(define-fn (sql-join-pushes-new #:forall (T P)) -> (SqlJoinPushes T P)
  (SqlJoinPushes (vec-new #:types (T))
                 (vec-new #:types (u64))
                 (vec-new #:types (i32))
                 (vec-new #:types (P))))

(define-fn (sql-join-pushes-clear! #:forall (T P) [p : (Mut (SqlJoinPushes T P))]) -> Unit
  (set-field! p exprs (vec-new #:types (T)))
  (set-field! p offsets (vec-new #:types (u64)))
  (set-field! p counts (vec-new #:types (i32)))
  (set-field! p ptrs (vec-new #:types (P))))

;; Assigns each pushed predicate in `facts[0..n)` to its table's packed slice
;; inside `p.exprs`. When `collect-rem?` is true, appends every unpushed
;; predicate to `rem`. Returns the number of unpushed predicates when
;; `collect-rem?` is true (else 0).
(define-fn (sql-join-pushes-bind! #:forall (T P)
                                  [facts : (Mut (Slice SqlJoinPredicate n))]
                                  [all : (Ref (Slice T n))] [n : u64]
                                  [nf : u64] [allowed : u64] [nullable : u64]
                                  [p : (Mut (SqlJoinPushes T P))]
                                  [rem : (Mut (SqlExprVec T))] [collect-rem? : bool]
                                  [clone-t : (Fn ((Ref T)) -> T)]
                                  [make-t  : (Fn () -> T)]
                                  [make-p  : (Fn () -> P)]) -> u64
  (let ([counts-v (vec-with-cap #:types (i32) nf)]
        [offs-v   (vec-with-cap #:types (u64) nf)]
        [ptrs-v   (vec-with-cap #:types (P) nf)])
    (for-index ([_i nf])
      (vec-push! counts-v 0)
      (vec-push! offs-v 0)
      (vec-push! ptrs-v (make-p)))
    (when (and (> n 0) (> nf 0))
      (use-view #:mut [(cs cnt) (vec-mut-slice counts-v)])
      (sql-join-push! facts n allowed nullable cs cnt))
    ;; Prefix sum counts -> offsets, bounding total <= n.
    (var [total : u64 0])
    (begin
      (use-view [(cs cn) (vec-slice counts-v)])
      (use-view #:mut [(os on) (vec-mut-slice offs-v)])
      (let ([m (min cn on)])
        (for-index ([i m])
          (slice-set! os i total)
          (let ([ci (slice-ref cs i)])
            (when (and (> ci 0) (<= (zext u64 ci) (- #xffffffffffffffff total)))
              (set! total (+ total (zext u64 ci))))))))
    (let ([exprs-v (vec-with-cap #:types (T) total)])
      (for-index ([_i total])
        (vec-push! exprs-v (make-t)))
      (var [n-rem : u64 0])
      (when (> n 0)
        (use-view [(os on) (vec-slice offs-v)])
        (use-view #:mut [(es en) (vec-mut-slice exprs-v)])
        (for-index ([i n])
          (let ([fp (slice-ref facts i)])
            (use-view [ex-ref (slice-at all i)])
            (if (field fp used)
                (let ([tgt (field fp target)]
                      [sl  (field fp slot)])
                  (when (and (>= tgt 0) (>= sl 0))
                    (let ([ut (zext u64 tgt)]
                          [us (zext u64 sl)])
                      (when (< ut on)
                        (let ([base (slice-ref os ut)])
                          (when (and (<= base en) (< us (- en base)))
                            (use-view #:mut [dst (slice-at es (+ base us))])
                            (mut-set! dst (clone-t ex-ref))))))))
                (when collect-rem?
                  (sql-expr-vec-push! rem (clone-t ex-ref))
                  (set! n-rem (+ n-rem 1)))))))
      (set-field! p exprs exprs-v)
      (set-field! p offsets offs-v)
      (set-field! p counts counts-v)
      (set-field! p ptrs ptrs-v)
      n-rem)))

;; ============================================================================
;; 8-Byte-Aligned Non-Owning Spill Buffer (`SqlScratchU64`)
;; ============================================================================

;; Used for wide (>64 col) non-owning Val/ColDesc scratch arrays and wide
;; (>16 table) FROM source arrays without manual xcalloc/free.
(define-struct SqlScratchU64 #:layout c
  [words : (Vec u64)])

(define-fn (sql-scratch-u64-new) -> SqlScratchU64
  (SqlScratchU64 (vec-new #:types (u64))))

(define-fn (sql-scratch-u64-zero! [s : (Mut SqlScratchU64)] [n-bytes : u64]) -> Unit
  (let* ([need (if (= n-bytes 0) 1 (+ (shr (- n-bytes 1) 3) 1))]
         [v (vec-with-cap #:types (u64) need)])
    (for-index ([_i need])
      (vec-push! v 0))
    (set-field! s words v)))

(define-fn (sql-scratch-u64-grow! [s : (Mut SqlScratchU64)] [n-bytes : u64]) -> Unit
  (let* ([need (if (= n-bytes 0) 1 (+ (shr (- n-bytes 1) 3) 1))]
         [cur (vec-len (field s words))])
    (when (< cur need)
      (let ([add (- need cur)])
        (vec-reserve! (field s words) add)
        (for-index ([_i add])
          (vec-push! (field s words) 0))))))

(define-fn (sql-scratch-u64-clear! [s : (Mut SqlScratchU64)]) -> Unit
  (set-field! s words (vec-new #:types (u64))))

;; ============================================================================
;; Checked Owned CString Helpers (`CString` = `{ uint8_t *ptr }`)
;; ============================================================================

(define-fn (sql-cstring-copy [s : (Ref (Slice u8 n))] [n : u64]) -> CString
  (cstring-copy s n))

(define-fn (sql-cstring-lower [s : (Ref (Slice u8 n))] [n : u64]) -> CString
  (let ([buf (vec-with-cap #:types (u8) n)])
    (for-index ([i n])
      (let ([c (slice-ref s i)])
        (vec-push! buf (if (and (>= c 65) (<= c 90)) (+ c 32) c))))
    (use-view [(bs bn) (vec-slice buf)])
    (cstring-copy bs bn)))

(define-fn (sql-cstring-join2 [a : (Ref (Slice u8 an))] [an : u64]
                              [b : (Ref (Slice u8 bn))] [bn : u64]
                              [sep : u8]) -> CString
  (let* ([has-sep (!= sep 0)]
         [extra : u64 (if has-sep 1 0)]
         [buf (vec-with-cap #:types (u8) (+ (+ an bn) extra))])
    (vec-append-slice-u8! buf a an)
    (when has-sep (vec-push! buf sep))
    (vec-append-slice-u8! buf b bn)
    (use-view [(bs bl) (vec-slice buf)])
    (cstring-copy bs bl)))
