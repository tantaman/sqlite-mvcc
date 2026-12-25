#lang bedrock

;; Safe Data-Oriented String Interner (`Interner` / `SymId`) and Dense `u32`-Indexed
;; Pools (`IdPool`, `IdSpan`, `SpanPool`) for the Bedrock Standard Library.
;;
;; 100% safe `#lang bedrock`:
;;   - ZERO `bedrock/unsafe`
;;   - ZERO `import-c`
;;   - ZERO Racket expansion (`was_expanded == #f`)
;;   - 100% freestanding & WebAssembly-compatible
;;
;; Designed for Carbon/Zig-style flat-array compilers, query planners, and symbol tables:
;;   - `Interner` packs all interned strings into one contiguous byte slab with a dense
;;     `spans` table and an open-addressed `u32` bucket index (zero duplicate string keys).
;;   - `SymId` is a 4-byte `Copy` handle with derived `clone`, `eq?`, and `hash`.
;;   - `(IdPool T)` is a dense `u32`-indexed arena with bounds-checked `#:from` borrows.
;;   - `(SpanPool T)` packs variable-length lists into one flat `(Vec T)` addressed by
;;     compact 8-byte `Copy` `IdSpan` handles with zero-copy scoped slice views.

(require bedrock/std/vec
         bedrock/std/bytes
         bedrock/std/str
         bedrock/std/option)

(provide SymId
         sym-id-clone
         sym-id-eq?
         sym-id-hash
         SYM_INVALID
         sym-id-raw
         sym-id-from-raw
         sym-id-valid?
         Interner
         interner-new
         interner-with-cap
         interner-len
         interner-is-empty?
         intern!
         intern-lit!
         intern-lookup
         intern-slice
         intern-str-eq?
         intern-fmt!
         intern-to-strbuf
         IdPool
         id-pool-new
         id-pool-with-cap
         id-pool-len
         id-pool-is-empty?
         id-pool-push!
         id-pool-get
         id-pool-get-mut
         id-pool-set!
         id-pool-slice
         id-pool-mut-slice
         id-pool-clear!
         IdSpan
         id-span-clone
         id-span-eq?
         id-span-hash
         id-span-empty
         id-span-start
         id-span-len
         id-span-is-empty?
         SpanPool
         span-pool-new
         span-pool-with-cap
         span-pool-len
         span-pool-begin
         span-pool-push!
         span-pool-finish
         span-pool-slice
         span-pool-mut-slice
         span-pool-clear!)

;; ============================================================================
;; 1. `SymId` & `Interner`
;; ============================================================================

(define-const SYM_INVALID_RAW : u32 #xffffffff)

(define-struct SymId #:layout c #:derive (clone eq hash)
  [raw : u32])

(define-const SYM_INVALID : SymId (SymId #xffffffff))

(define-fn (sym-id-raw [id : SymId]) -> u32
  (field id raw))

(define-fn (sym-id-from-raw [raw : u32]) -> SymId
  (SymId raw))

(define-fn (sym-id-valid? [id : SymId]) -> bool
  (!= (field id raw) SYM_INVALID_RAW))

(define-struct InternSpan #:layout c
  [start : u64]
  [len   : u64]
  [hash  : u64])

(define-struct Interner #:layout c
  [bytes   : (Vec u8)]
  [spans   : (Vec InternSpan)]
  [buckets : (Vec u32)])

(define-fn (interner-pow2-cap [want : u64]) -> u64
  #:ensures (and (>= result 16) (= (bitand result (- result 1)) 0))
  (if (<= want 16)
      16
      (loop ([c : u64 16]) #:invariant (and (>= c 16) (= (bitand c (- c 1)) 0))
        (if (or (>= c want) (>= c #x40000000))
            c
            (recur (shl c 1))))))

(define-fn (interner-with-cap [expected-syms : u64]) -> Interner
  (let* ([want-b (if (<= expected-syms #x1fffffff) (*! expected-syms 2) #x40000000)]
         [bcap (interner-pow2-cap want-b)]
         [bytes-cap (if (<= expected-syms #x0fffffff) (*! expected-syms 16) #x40000000)])
    (Interner (vec-with-cap #:types (u8) bytes-cap)
              (vec-with-cap #:types (InternSpan) expected-syms)
              (vec-zeroed-u32 bcap))))

(define-fn (interner-new) -> Interner
  (interner-with-cap 16))

(define-fn (interner-len [it : (Ref Interner)]) -> u64
  (let-view ([sv (field it spans)])
    (vec-len sv)))

(define-fn (interner-is-empty? [it : (Ref Interner)]) -> bool
  (= (interner-len it) 0))

;; Check if interned entry `idx` equals `s[0..n)` and matches precomputed `h`.
(define-fn (intern-entry-matches? [bs : (Ref (Slice u8 bn))] [bn : u64]
                                  [ss : (Ref (Slice InternSpan sn))] [sn : u64]
                                  [idx : u64] [h : u64]
                                  [s : (Ref (Slice u8 n))] [n : u64]) -> bool
  (if (< idx sn)
      (let-view ([sp (slice-at ss idx)])
        (if (and (= (field sp hash) h) (= (field sp len) n))
            (let ([start (field sp start)])
              (and (<= start bn)
                   (<= n (- bn start))
                   (slice-equal? bs start s 0 n)))
            #f))
      #f))

;; Lookup `s[0..n)` without inserting.
(define-fn (intern-lookup [it : (Ref Interner)]
                          [s : (Ref (Slice u8 n))]
                          [n : u64]) -> (Option SymId)
  (let ([h (bytes-hash s n)])
    (let-view ([bv (field it bytes)]
               [(bs bn) (vec-slice bv)]
               [sv (field it spans)]
               [(ss sn) (vec-slice sv)]
               [bk (field it buckets)]
               [(bks bcap) (vec-slice bk)])
      (if (and (> bcap 0) (= (bitand bcap (- bcap 1)) 0))
          (let ([mask (- bcap 1)])
            (loop ([step : u64 0]) #:invariant (<= step bcap)
              (if (< step bcap)
                  (let* ([slot (bitand (+ h step) mask)]
                         [entry (slice-ref bks slot)])
                    (if (= entry 0)
                        (None)
                        (let ([idx (zext u64 (- entry 1))])
                          (if (intern-entry-matches? bs bn ss sn idx h s n)
                              (Some (SymId (- entry 1)))
                              (recur (+! step 1))))))
                  (None))))
          (None)))))

(define-fn (interner-rehash! [it : (Mut Interner)] [new-cap : u64]) -> Unit
  #:requires (and (>= new-cap 16) (= (bitand new-cap (- new-cap 1)) 0))
  (let ([nb : (Vec u32) (vec-zeroed-u32 new-cap)]
        [mask (- new-cap 1)])
    (let-view ([sv (field it spans)]
               [(ss sn) (vec-slice sv)])
      (let-view ([(bks bcap) (vec-mut-slice nb)])
        (when (= bcap new-cap)
          (for-index ([i sn])
            (let ([h (let-view ([sp (slice-at ss i)]) (field sp hash))]
                  [enc (+ (trunc u32 i) 1)])
              (loop ([step : u64 0]) #:invariant (<= step bcap)
                (when (< step bcap)
                  (let ([slot (bitand (+ h step) mask)])
                    (if (= (slice-ref bks slot) 0)
                        (slice-set! bks slot enc)
                        (recur (+! step 1)))))))))))
    (set-field! it buckets nb)))

;; Intern `s[0..n)` and return its canonical `SymId`.
(define-fn (intern! [it : (Mut Interner)]
                    [s : (Ref (Slice u8 n))]
                    [n : u64]) -> SymId
  (let ([h (bytes-hash s n)])
    ;; Fast probe for existing entry.
    (let ([existing
           (let-view ([bv (field it bytes)]
                      [(bs bn) (vec-slice bv)]
                      [sv (field it spans)]
                      [(ss sn) (vec-slice sv)]
                      [bk (field it buckets)]
                      [(bks bcap) (vec-slice bk)])
             (if (and (> bcap 0) (= (bitand bcap (- bcap 1)) 0))
                 (let ([mask (- bcap 1)])
                   (loop ([step : u64 0]) #:invariant (<= step bcap)
                     (if (< step bcap)
                         (let* ([slot (bitand (+ h step) mask)]
                                [entry (slice-ref bks slot)])
                           (if (= entry 0)
                               SYM_INVALID_RAW
                               (let ([idx (zext u64 (- entry 1))])
                                 (if (intern-entry-matches? bs bn ss sn idx h s n)
                                     (- entry 1)
                                     (recur (+! step 1))))))
                         SYM_INVALID_RAW)))
                 SYM_INVALID_RAW))])
      (when (!= existing SYM_INVALID_RAW)
        (return (SymId existing))))

    ;; Grow buckets at >= 70% load factor before inserting.
    (let ([cur-len (interner-len it)]
          [cur-cap (let-view ([bk (field it buckets)]) (vec-len bk))])
      (when (or (< cur-cap 16)
                (!= (bitand cur-cap (- cur-cap 1)) 0)
                (and (<= cur-len #x0fffffff)
                     (>= (*! (+! cur-len 1) 10) (* cur-cap 7))))
        (let ([next-cap (if (and (>= cur-cap 16)
                                 (<= cur-cap #x20000000)
                                 (= (bitand cur-cap (- cur-cap 1)) 0))
                            (shl cur-cap 1)
                            (interner-pow2-cap (+ cur-len 1)))])
          (interner-rehash! it next-cap))))

    ;; Append bytes + span, then store `id + 1` in first empty bucket slot.
    (let ([start (let-view ([bv (field it bytes)]) (vec-len bv))]
          [id-u64 (interner-len it)])
      (when (>= id-u64 (zext u64 (- SYM_INVALID_RAW 1)))
        (return SYM_INVALID))
      (let-view #:mut ([bv (field it bytes)])
        (vec-append-slice-u8! bv s n))
      (let-view #:mut ([sv (field it spans)])
        (vec-push! sv (InternSpan start n h)))
      (let ([id-u32 (trunc u32 id-u64)]
            [enc (+ (trunc u32 id-u64) 1)])
        (let-view #:mut ([bk (field it buckets)])
          (let-view ([(bks bcap) (vec-mut-slice bk)])
            (when (and (> bcap 0) (= (bitand bcap (- bcap 1)) 0))
              (let ([mask (- bcap 1)])
                (loop ([step : u64 0]) #:invariant (<= step bcap)
                  (when (< step bcap)
                    (let ([slot (bitand (+ h step) mask)])
                      (if (= (slice-ref bks slot) 0)
                          (slice-set! bks slot enc)
                          (recur (+! step 1))))))))))
        (SymId id-u32)))))

;; Hygienic zero-Racket literal interning: `(intern-lit! it "define-fn")`.
(define-syntax-rule (intern-lit! it lit)
  (let-view ([(s n) (slice-lit lit)])
    (intern! it s n)))

;; Zero-copy scoped borrow of the bytes for `id` (yields empty slice if invalid).
(define-view (intern-slice [it : (Ref Interner)] [id : SymId])
  -> ([s : (Ref (Slice u8 n))] [n : u64])
  (let-view ([bv (field it bytes)]
             [(bs bn) (vec-slice bv)]
             [sv (field it spans)]
             [(ss sn) (vec-slice sv)])
    (let ([idx (zext u64 (field id raw))])
      (if (< idx sn)
          (let-view ([sp (slice-at ss idx)])
            (let ([start (field sp start)]
                  [len   (field sp len)])
              (if (and (<= start bn) (<= len (- bn start)))
                  (let-view ([sub (sub-slice bs start len)])
                    (yield sub len))
                  (let-view ([empty (sub-slice bs 0 0)])
                    (yield empty 0)))))
          (let-view ([empty (sub-slice bs 0 0)])
            (yield empty 0))))))

(define-fn (intern-str-eq? [it : (Ref Interner)] [id : SymId]
                           [s : (Ref (Slice u8 n))] [n : u64]) -> bool
  (let-view ([(is in) (intern-slice it id)])
    (bytes-eq? is in s n)))

(define-fn (intern-fmt! [out : (Mut StrBuf)] [it : (Ref Interner)] [id : SymId]) -> Unit
  (let-view ([(s n) (intern-slice it id)])
    (ignore (strbuf-push-str! out s n))))

(define-fn (intern-to-strbuf [it : (Ref Interner)] [id : SymId]) -> StrBuf
  (let ([out (strbuf-new)])
    (intern-fmt! out it id)
    out))

;; ============================================================================
;; 2. `(IdPool T)` — Dense `u32`-Indexed Arena
;; ============================================================================

(define-struct IdPool #:forall (T) #:layout c
  [items : (Vec T)])

(define-fn (id-pool-new #:forall (T)) -> (IdPool T)
  (IdPool (vec-new #:types (T))))

(define-fn (id-pool-with-cap #:forall (T) [cap : u64]) -> (IdPool T)
  (IdPool (vec-with-cap #:types (T) cap)))

(define-fn (id-pool-len #:forall (T) [p : (Ref (IdPool T))]) -> u32
  (let-view ([v (field p items)])
    (trunc u32 (vec-len v))))

(define-fn (id-pool-is-empty? #:forall (T) [p : (Ref (IdPool T))]) -> bool
  (= (id-pool-len p) 0))

(define-fn (id-pool-push! #:forall (T) [p : (Mut (IdPool T))] [val : T]) -> u32
  (let-view #:mut ([v (field p items)])
    (let ([id (trunc u32 (vec-len v))])
      (vec-push! v val)
      id)))

(define-fn (id-pool-get #:forall (T) [p : (Ref (IdPool T))] [id : u32]) -> (Option (Ref T))
  #:from (p)
  #:inline always
  (let-view ([v (field p items)])
    (vec-get v (zext u64 id))))

(define-fn (id-pool-get-mut #:forall (T) [p : (Mut (IdPool T))] [id : u32]) -> (Option (Mut T))
  #:from (p)
  #:inline always
  (let-view #:mut ([v (field p items)])
    (vec-get-mut v (zext u64 id))))

(define-fn (id-pool-set! #:forall (T) [p : (Mut (IdPool T))] [id : u32] [val : T]) -> bool
  (let-view #:mut ([v (field p items)])
    (vec-set! v (zext u64 id) val)))

(define-view (id-pool-slice #:forall (T) [p : (Ref (IdPool T))])
  -> ([s : (Ref (Slice T n))] [n : u64])
  (let-view ([v (field p items)]
             [(s n) (vec-slice v)])
    (yield s n)))

(define-view (id-pool-mut-slice #:forall (T) [p : (Mut (IdPool T))])
  -> ([s : (Mut (Slice T n))] [n : u64])
  (let-view #:mut ([v (field p items)])
    (let-view ([(s n) (vec-mut-slice v)])
      (yield s n))))

(define-fn (id-pool-clear! #:forall (T) [p : (Mut (IdPool T))]) -> Unit
  (let-view #:mut ([v (field p items)])
    (vec-clear! v)))

;; ============================================================================
;; 3. `IdSpan` & `(SpanPool T)` — Packed Variable-Length List Store
;; ============================================================================

(define-struct IdSpan #:layout c #:derive (clone eq hash)
  [start : u32]
  [len   : u32])

(define-fn (id-span-empty) -> IdSpan
  (IdSpan 0 0))

(define-fn (id-span-start [sp : IdSpan]) -> u32
  (field sp start))

(define-fn (id-span-len [sp : IdSpan]) -> u32
  (field sp len))

(define-fn (id-span-is-empty? [sp : IdSpan]) -> bool
  (= (field sp len) 0))

(define-struct SpanPool #:forall (T) #:layout c
  [items : (Vec T)])

(define-fn (span-pool-new #:forall (T)) -> (SpanPool T)
  (SpanPool (vec-new #:types (T))))

(define-fn (span-pool-with-cap #:forall (T) [cap : u64]) -> (SpanPool T)
  (SpanPool (vec-with-cap #:types (T) cap)))

(define-fn (span-pool-len #:forall (T) [p : (Ref (SpanPool T))]) -> u64
  (let-view ([v (field p items)])
    (vec-len v)))

(define-fn (span-pool-begin #:forall (T) [p : (Ref (SpanPool T))]) -> u32
  (trunc u32 (span-pool-len p)))

(define-fn (span-pool-push! #:forall (T) [p : (Mut (SpanPool T))] [val : T]) -> Unit
  (let-view #:mut ([v (field p items)])
    (vec-push! v val)))

(define-fn (span-pool-finish #:forall (T) [p : (Ref (SpanPool T))] [start : u32]) -> IdSpan
  (let ([end (trunc u32 (span-pool-len p))])
    (if (>= end start)
        (IdSpan start (- end start))
        (IdSpan start 0))))

(define-view (span-pool-slice #:forall (T) [p : (Ref (SpanPool T))] [sp : IdSpan])
  -> ([s : (Ref (Slice T n))] [n : u64])
  (let-view ([v (field p items)]
             [(xs total) (vec-slice v)])
    (let ([start (zext u64 (field sp start))]
          [len   (zext u64 (field sp len))])
      (if (and (<= start total) (<= len (- total start)))
          (let-view ([sub (sub-slice xs start len)])
            (yield sub len))
          (let-view ([empty (sub-slice xs 0 0)])
            (yield empty 0))))))

(define-view (span-pool-mut-slice #:forall (T) [p : (Mut (SpanPool T))] [sp : IdSpan])
  -> ([s : (Mut (Slice T n))] [n : u64])
  (let-view #:mut ([v (field p items)])
    (let-view ([(xs total) (vec-mut-slice v)])
      (let ([start (zext u64 (field sp start))]
            [len   (zext u64 (field sp len))])
        (if (and (<= start total) (<= len (- total start)))
            (let-view #:mut ([sub (sub-slice xs start len)])
              (yield sub len))
            (let-view #:mut ([empty (sub-slice xs 0 0)])
              (yield empty 0)))))))

(define-fn (span-pool-clear! #:forall (T) [p : (Mut (SpanPool T))]) -> Unit
  (let-view #:mut ([v (field p items)])
    (vec-clear! v)))
