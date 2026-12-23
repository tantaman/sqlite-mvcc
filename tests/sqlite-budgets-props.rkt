#lang bedrock

;; SQLite Allocation-Budget Regression Suite & Deterministic Shrinking Property Suite.
;;
;; Exercises real production SQLite kernel modules across:
;;   - Zero-allocation (`#:max-allocs 0 #:max-bytes 0`) hot-path regressions:
;;       * SQLite 3 varint codec & IEEE 802.3 CRC32 (`sqlite/format/format`)
;;       * Stack-backed order-preserving key codec & field comparator (`sqlite/format/key-codec`, `sqlite/format/value`)
;;       * Allocation-free SIMD text matching, UTF-8 counting/skipping, ref validation (`sqlite/common/sql-text`)
;;       * RFC 8259 streaming JSON validator (`sqlite/json/ext-json-tree`)
;;       * B+Tree SIMD branchless leaf count-search & Kahan-Neumaier SUM (`sqlite/storage/btree`, `sqlite/common/aggregate`)
;;   - Tight bounded-allocation (`#:max-allocs N #:max-bytes B`) regressions:
;;       * SQLite 3 binary record encode + zero-alloc scalar column decode (`sqlite/format/format`)
;;       * MVCC transaction `LogIndex` single-table growth, lookup, and backward-shift undo (`sqlite/format/log-index`)
;;       * Counted CoW B+Tree inserts + zero-copy `EmitValSpan` lookups (`sqlite/storage/btree`)
;;   - Deterministic shrinking property tests (`bedrock/std/prop`):
;;       * Zero-alloc varint encode/decode roundtrip & minimal-length invariants
;;       * Zero-alloc order-preserving numeric/NULL key-codec isomorphism (incl. huge inexact i64 & DESC)
;;       * Collated text/blob total-order laws, key-codec isomorphism, prefix bounds & `key-first-col-len`
;;       * SQLite 3 binary record multi-column roundtrip across NULL / i64 / f64 / TEXT / BLOB
;;       * Counted CoW B+Tree randomized put/overwrite/delete/snapshot model equivalence
;;       * MVCC `LogIndex` randomized collision-heavy set/overwrite/undo model equivalence

(require bedrock/std/prop
         bedrock/std/vec
         sqlite/common/bytes
         sqlite/common/sql-text
         sqlite/common/aggregate
         sqlite/format/value
         sqlite/format/format
         sqlite/format/key-codec
         sqlite/format/log-index
         sqlite/storage/btree
         sqlite/json/ext-json-tree)

;; ============================================================================
;; Helpers (Pure, Zero-Alloc unless explicitly constructing test inputs)
;; ============================================================================

(define-struct CursorBox #:layout c
  [pos : u64])

(define-fn (sign-i32 [x : i32]) -> i32
  #:inline always
  (cond [(< x 0) -1] [(> x 0) 1] [else 0]))

(define-fn (slice-lex-cmp [a : (Ref (Slice u8 an))] [an : u64] [alen : u64]
                          [b : (Ref (Slice u8 bn))] [bn : u64] [blen : u64]) -> i32
  #:requires (and (<= alen an) (<= blen bn))
  (sign-i32 (slice-cmp-collated a an 0 alen b bn 0 blen 0)))

(define-fn (varint-roundtrip-ok? [val : u64]) -> bool
  (let ([buf (array-repeat (trunc u8 0) 9)]
        [ew  (CursorBox 0)]
        [er  (CursorBox 0)]
        [sz  (varint-size val)])
    (let ([enc-ok
           (handle
             (begin
               (let-view #:mut ([ms (array-slice buf)]
                                [pm (field ew pos)])
                 (encode-varint ms 9 pm val))
               #t)
             [(Corrupt) #f])])
      (if (not enc-ok)
          #f
          (let ([written (field ew pos)])
            (if (or (!= written sz) (< sz 1) (> sz 9))
                #f
                (let ([dec
                       (handle
                         (let-view ([rs (array-slice buf)])
                           (let-view ([sub (sub-slice rs 0 written)])
                             (let-view #:mut ([pm (field er pos)])
                               (decode-varint sub written pm))))
                         [(Corrupt) (+ val 1)])])
                  (and (= dec val)
                       (= (field er pos) written)))))))))

(define-fn (make-u64-bytes [v : u64]) -> Bytes
  (let ([b (bytes-with-cap 8)])
    (bytes-push-be-u64! b v)
    b))

(define-fn (make-u64-padded-bytes [v : u64]) -> Bytes
  ;; 256-byte value: causes B+Tree leaf split at 15 distinct keys (`14 + 15*(20+256) > 4064`),
  ;; exercising multi-level internal nodes, leaf splits, underflow borrows/merges, and root collapse.
  (let ([b (bytes-with-cap 256)])
    (bytes-push-be-u64! b v)
    (bytes-append-zeros! b 248)
    b))

(define-fn (btree-lookup-u64 [root : (Ref (Shared BNode))] [key : i64]
                             [expect-len : u64]
                             [out-val : (Mut u64)]) -> bool
  (var [ok-payload : bool #f])
  (let ([found
         (handle
           (btree-get-span-untracked root key)
           [(EmitValSpan buf off len)
            (when (and (= len expect-len) (>= len 8))
              (bytes-with-slice #:types (Unit) buf
                (lambda ([s : (Ref (Slice u8 n))] [n : u64])
                  (when (and (<= off n) (<= 8 (- n off)))
                    (mut-set! out-val (load-be u64 s off))
                    (set! ok-payload #t)))))])])
    (and found ok-payload)))

(define-fn (sql-val-exact-eq [a : (Ref SqlVal)] [b : (Ref SqlVal)]) -> bool
  (and (= (sql-val-type-code a) (sql-val-type-code b))
       (match a
         [(SqlNull) #t]
         [(SqlInt xa)
          (match b
            [(SqlInt xb) (= (deref xa) (deref xb))]
            [_ #f])]
         [(SqlReal ra)
          (match b
            [(SqlReal rb) (= (f64->bits (deref ra)) (f64->bits (deref rb)))]
            [_ #f])]
         [(SqlText sa)
          (match b
            [(SqlText sb) (bytes-eq sa sb)]
            [_ #f])]
         [(SqlBlob ba)
          (match b
            [(SqlBlob bb) (bytes-eq ba bb)]
            [_ #f])])))

(define-fn (gen-sql-val [t : (Mut Tape)]) -> SqlVal
  (let ([kind (prop-choice t 6)])
    (cond
      [(= kind 0) (SqlNull)]
      [(= kind 1) (SqlInt (prop-i64 t))]
      [(= kind 2) (SqlInt (prop-range-i64 t -200 200))]
      [(= kind 3)
       (let ([m (prop-range-i64 t -5000 5000)]
             [q (prop-range-i64 t -4 4)])
         (SqlReal (f+ (i64->f64 m) (f* (i64->f64 q) 0.25))))]
      [(= kind 4)
       (let ([v (prop-bytes t 12)])
         (vec-with-slice #:types (u8 SqlVal) v
           (lambda ([s : (Ref (Slice u8 n))] [n : u64])
             (SqlText (bytes-from-slice s n)))))]
      [else
       (let ([v (prop-bytes t 12)])
         (vec-with-slice #:types (u8 SqlVal) v
           (lambda ([s : (Ref (Slice u8 n))] [n : u64])
             (SqlBlob (bytes-from-slice s n)))))])))

;; ============================================================================
;; 1. Zero-Allocation (`#:max-allocs 0 #:max-bytes 0`) SQLite Hot-Path Tests
;; ============================================================================

;; 1a. SQLite 3 varint codec + bounds-proven IEEE 802.3 CRC32 (0 allocs, 0 bytes).
(define-test sqlite-zero-alloc-varint-and-crc32 #:max-allocs 0 #:max-bytes 0
  (let ([check-vec : (Array u8 9) (array-make 49 50 51 52 53 54 55 56 57)])
    (let ([crc (let-view ([s (array-slice check-vec)])
                 (crc32-bytes s 9))])
      (and (= crc #xCBF43926)
           (varint-roundtrip-ok? 0)
           (varint-roundtrip-ok? 1)
           (varint-roundtrip-ok? 127)
           (varint-roundtrip-ok? 128)
           (varint-roundtrip-ok? 16383)
           (varint-roundtrip-ok? 16384)
           (varint-roundtrip-ok? 2097151)
           (varint-roundtrip-ok? 4294967295)
           (varint-roundtrip-ok? #x7FFFFFFFFFFFFFFF)
           (varint-roundtrip-ok? #xFFFFFFFFFFFFFFFF)
           (= (varint-size 127) 1)
           (= (varint-size 128) 2)
           (= (varint-size #xFFFFFFFFFFFFFFFF) 9)))))

;; 1b. Stack-backed order-preserving key codec (`key-write-value!`, `key-write-rowid!`,
;;     `key-escaped-span`), `sql-cmp-fields`, `sql-cmp-i64-f64`, and `slice-hash64` (0 allocs).
(define-test sqlite-zero-alloc-key-codec-and-cmp #:max-allocs 0 #:max-bytes 0
  (let ([b0 (array-repeat (trunc u8 0) 64)]
        [b1 (array-repeat (trunc u8 0) 64)]
        [b2 (array-repeat (trunc u8 0) 64)]
        [b3 (array-repeat (trunc u8 0) 64)]
        [rw (array-repeat (trunc u8 0) 8)]
        [t1 : (Array u8 6) (array-make 65 98 0 67 32 32)]   ;; "Ab\0C  "
        [t2 : (Array u8 4) (array-make 97 98 0 99)]         ;; "ab\0c"
        [empty : (Array u8 1) (array-make 0)])
    ;; Exact numeric equivalence: SqlInt 0 == SqlReal -0.0, and huge inexact i64 ordering
    (let ([l0 (let-view ([es1 (array-slice empty)])
                (let-view ([es (sub-slice es1 0 0)])
                  (let-view #:mut ([o0 (array-slice b0)])
                    (key-write-value! 1 0 0.0 es 0 0 #f o0 64))))]
          [l1 (let-view ([es1 (array-slice empty)])
                (let-view ([es (sub-slice es1 0 0)])
                  (let-view #:mut ([o1 (array-slice b1)])
                    (key-write-value! 2 0 -0.0 es 0 0 #f o1 64))))]
          [l2 (let-view ([es1 (array-slice empty)])
                (let-view ([es (sub-slice es1 0 0)])
                  (let-view #:mut ([o2 (array-slice b2)])
                    (key-write-value! 1 9223372036854775806 0.0 es 0 0 #f o2 64))))]
          [l3 (let-view ([es1 (array-slice empty)])
                (let-view ([es (sub-slice es1 0 0)])
                  (let-view #:mut ([o3 (array-slice b3)])
                    (key-write-value! 1 9223372036854775807 0.0 es 0 0 #f o3 64))))])
      (let-view #:mut ([rws (array-slice rw)])
        (key-write-rowid! rws 8 -42))
      (let ([num-ok
             (and (= l0 10)
                  (= l1 10)
                  (= l2 18)
                  (= l3 18)
                  (let-view ([s0 (array-slice b0)] [s1 (array-slice b1)])
                    (= (slice-lex-cmp s0 64 l0 s1 64 l1) 0))
                  (let-view ([s2 (array-slice b2)] [s3 (array-slice b3)])
                    (< (slice-lex-cmp s2 64 l2 s3 64 l3) 0))
                  (< (sql-cmp-i64-f64 9223372036854775807 9223372036854775808.0) 0)
                  (= (sql-cmp-i64-f64 42 42.0) 0)
                  (> (sql-cmp-i64-f64 9007199254740993 9007199254740992.0) 0))])
        ;; TEXT with embedded NUL, NOCASE + RTRIM collations, and `key-escaped-span`
        (let ([lt1 (let-view ([ts (array-slice t1)])
                     (let-view #:mut ([o0 (array-slice b0)])
                       (key-write-value! 3 0 0.0 ts 6 (COLL_NOCASE) #f o0 64)))]
              [lt2 (let-view ([ts (array-slice t2)])
                     (let-view #:mut ([o1 (array-slice b1)])
                       (key-write-value! 3 0 0.0 ts 4 (COLL_NOCASE) #f o1 64)))])
          (let ([span-ok
                 (let-view ([s0 (array-slice b0)])
                   (let ([ks (key-escaped-span s0 64 1 #f)])
                     (and (= (field ks next) lt1)
                          (field ks escaped))))]
                [cmp-ok
                 (let-view ([s1 (array-slice t1)] [s2 (array-slice t2)])
                   (let-view ([s1p (sub-slice s1 0 4)])
                     (and (> (sql-cmp-fields 3 0 0.0 s1 6 3 0 0.0 s2 4 (COLL_NOCASE)) 0)
                          (= (sql-cmp-fields 3 0 0.0 s1p 4 3 0 0.0 s2 4 (COLL_NOCASE)) 0)
                          (= (sql-cmp-fields 3 0 0.0 s1 6 3 0 0.0 s1p 4 (COLL_RTRIM)) 0)
                          (!= (slice-hash64 s1 6) (slice-hash64 s2 4)))))])
            (and num-ok span-ok cmp-ok)))))))

;; 1c. Allocation-free SIMD SQL text (`slice-cmp-nocase`, `sql-like?`, `sql-glob?`,
;;     UTF-8 count/skip, ref validator) + RFC 8259 streaming `json-valid?` (0 allocs, 0 bytes).
(define-test sqlite-zero-alloc-text-and-json-valid #:max-allocs 0 #:max-bytes 0
  (let ([hay  : (Array u8 19) (array-make 83 81 76 105 116 101 45 66 101 100 114 111 99 107 45 50 48 50 54)] ;; "SQLite-Bedrock-2026"
        [low  : (Array u8 19) (array-make 115 113 108 105 116 101 45 98 101 100 114 111 99 107 45 50 48 50 54)]
        [like : (Array u8 9)  (array-make 37 98 101 100 114 111 99 107 37)] ;; "%bedrock%"
        [glob : (Array u8 10) (array-make 83 81 76 42 91 48 45 57 93 42)]    ;; "SQL*[0-9]*"
        [utf8 : (Array u8 6)  (array-make 65 #xC3 #xA9 #xE2 #x82 #xAC)]     ;; "Aé€" (3 UTF-8 chars, 6 bytes)
        [good-json : (Array u8 23)
         ;; {"a":[1,-2.5,true,null]}
         (array-make 123 34 97 34 58 91 49 44 45 50 46 53 44 116 114 117 101 44 110 117 108 108 93)]
        [good-json-closed : (Array u8 24)
         (array-make 123 34 97 34 58 91 49 44 45 50 46 53 44 116 114 117 101 44 110 117 108 108 93 125)]
        [ref-ok  : (Array u8 7) (array-make 109 97 105 110 45 118 49)]      ;; "main-v1"
        [ref-bad : (Array u8 2) (array-make 46 46)])                        ;; ".."
    (let-view ([sh (array-slice hay)]
               [sl (array-slice low)]
               [sp (array-slice like)]
               [sg (array-slice glob)]
               [su (array-slice utf8)]
               [jb (array-slice good-json)]
               [jg (array-slice good-json-closed)]
               [ro (array-slice ref-ok)]
               [rb (array-slice ref-bad)])
      (and (= (slice-cmp-nocase sh sl 19) 0)
           (sql-like? sh 19 sp 9 -1)
           (sql-glob? sh 19 sg 10)
           (= (slice-utf8-count su 6 0 6) 3)
           (= (slice-utf8-skip su 6 0 6 2) 3)
           (s3-valid-ref-name-slice? ro 7)
           (not (s3-valid-ref-name-slice? rb 2))
           (json-valid? jg 24)
           (not (json-valid? jb 23))))))

;; 1d. B+Tree SIMD branchless `leaf-count-lt` on a stack `LeafNode` +
;;     Kahan-Babuska-Neumaier `SqlSum` aggregate with overflow promotion (0 allocs, 0 bytes).
(define-test sqlite-zero-alloc-leaf-search-and-aggregate #:max-allocs 0 #:max-bytes 0
  (let ([lf (LeafNode 20 1 0 0
                      (array-repeat (zext i64 0) 64)
                      (array-repeat (trunc u32 0) 64)
                      (array-repeat (trunc u32 0) 64)
                      (array-repeat (zext u64 0) 64)
                      (bytes-empty))])
    (let-view #:mut ([ks (field lf keys)])
      (for-index ([i 20])
        ;; Keys: -100, -90, -80, ..., 90
        (array-set! ks i (- (* (zext i64 i) 10) 100))))
    (let ([search-ok
           (and (= (leaf-count-lt lf -101) 0)
                (= (leaf-count-lt lf -100) 0)
                (= (leaf-count-lt lf -99) 1)
                (= (leaf-count-lt lf 0) 10)
                (= (leaf-count-lt lf 90) 19)
                (= (leaf-count-lt lf 91) 20))]
          [agg-ok
           (let ([s (sum-new)])
             (sum-repeat-int! s 1000000000000 5)
             (sum-add-int! s 42)
             (let ([int-exact (and (not (field s is-float))
                                   (not (field s overflow))
                                   (= (field s isum) 5000000000042))])
               ;; Trigger signed i64 overflow promotion and exact real cancellation
               (sum-add-int! s #x7FFFFFFFFFFFFFFF)
               (let ([ov (field s overflow)])
                 (sum-add-real! s 0.5)
                 (and int-exact ov (field s is-float) (f> (sum-total s) 0.0)))))])
      (and search-ok agg-ok))))

;; ============================================================================
;; 2. Bounded-Allocation (`#:max-allocs N #:max-bytes B`) SQLite Tests
;; ============================================================================

;; 2a. SQLite 3 binary record encode (2-col + 3-col pre-sized single-alloc buffers)
;;     and zero-alloc scalar column decode (`record-col-count`, `record-decode-col`).
;;     Exact allocations: 1 alloc for rec2 (12 B: 3 B hdr + 1 B i8 + 8 B f64)
;;                      + 1 alloc for rec3 (7 B: 4 B hdr + 0 B null + 3 B i24 + 0 B const-1)
;;                      = 2 allocs, 19 bytes total (0 allocs on decode!).
(define-test sqlite-bounded-record-encode-decode #:max-allocs 2 #:max-bytes 19
  (let* ([a (SqlInt 42)]
         [b (SqlReal 3.5)]
         [rec2 (record-encode-2 a b)]
         [cols : (Array SqlVal 3) (array-make (SqlNull) (SqlInt -999999) (SqlInt 1))]
         [rec3 (let-view ([cs (array-slice cols)])
                 (record-builder-encode cs 3))])
    (handle
      (let ([c2 (record-col-count rec2)]
            [c3 (record-col-count rec3)]
            [d0 (record-decode-col rec2 0)]
            [d1 (record-decode-col rec2 1)]
            [e0 (record-decode-col rec3 0)]
            [e1 (record-decode-col rec3 1)]
            [e2 (record-decode-col rec3 2)])
        (and (= c2 2)
             (= c3 3)
             (sql-val-exact-eq d0 a)
             (sql-val-exact-eq d1 b)
             (sql-val-is-null e0)
             (= (sql-val-to-i64 e1) -999999)
             (= (sql-val-to-i64 e2) 1)))
      [(Corrupt) #f])))

;; 2b. MVCC `LogIndex`: 10 inserts fit in the single initial 16-slot power-of-two table
;;     (16 * 16 = 256 bytes, EXACTLY 1 heap allocation), with 0 extra allocs for find & undo!
(define-test sqlite-bounded-log-index-single-table #:max-allocs 1 #:max-bytes 256
  (let ([idx (log-index-new)]
        [keys : (Array u64 10) (array-make 100 101 102 103 104 105 106 107 108 109)])
    (for-index ([i 10])
      (let ([k (array-ref keys i)])
        ;; Intentional hash collisions (`rem k 4`) to exercise linear probing
        (let ([_prev (log-index-set! idx (rem k 4) i #t
                       (lambda ([pos : u64])
                         (and (< pos 10) (= (array-ref keys pos) k))))])
          (void))))
    (let ([all-found
           (loop ([i : u64 0] [ok : bool #t]) #:invariant (<= i 10)
             (if (< i 10)
                 (let* ([k (array-ref keys i)]
                        [p (log-index-find idx (rem k 4)
                             (lambda ([pos : u64])
                               (and (< pos 10) (= (array-ref keys pos) k))))])
                   (recur (+ i 1) (and ok (= p (zext i64 i)))))
                 ok))])
      ;; Erase entry 3 (triggers backward-shift across colliding probes) and verify remaining entries
      (log-index-undo! idx (rem 103 4) 3 -1)
      (let ([gone (= (log-index-find idx (rem 103 4)
                       (lambda ([pos : u64])
                         (and (< pos 10) (= (array-ref keys pos) 103)))) -1)]
            [kept (= (log-index-find idx (rem 107 4)
                       (lambda ([pos : u64])
                         (and (< pos 10) (= (array-ref keys pos) 107)))) 7)])
        (and all-found gone kept)))))

;; 2c. Counted CoW B+Tree: 8 `btree-put` mutations + invariant check + 9 zero-copy `EmitValSpan` lookups.
;;     Exact allocations: 1 `btree-empty` + 8 * (1 input Bytes + 1 packed leaf payload + 1 Shared BNode)
;;                      = 25 allocs, 14,824 bytes (tight 15,360 B ceiling < +1 BNode).
;;     Lookups (`btree-get-span-untracked`) and `btree-verify-invariants` add ZERO heap allocations!
(define-test sqlite-bounded-btree-put-and-zero-copy-lookup #:max-allocs 25 #:max-bytes 15360
  (var [root : (Shared BNode) (btree-empty)])
  (for-index ([i 8])
    (let* ([k (* (zext i64 (+ i 1)) 10)]
           [v (make-u64-bytes (+ (* i 1000) 7))]
           [next (btree-put root k v (+ i 1))])
      (set! root next)))
  (let ([meta-ok (and (btree-verify-invariants root)
                      (= (btree-count root) 8)
                      (= (btree-height root) 1))])
    (var [all-ok : bool meta-ok])
    (var [got : u64 0])
    (for-index ([i 8])
      (let* ([k (* (zext i64 (+ i 1)) 10)]
             [found (btree-lookup-u64 root k 8 got)])
        (unless (and found (= got (+ (* i 1000) 7)))
          (set! all-ok #f))))
    (and all-ok (not (btree-lookup-u64 root 999 8 got)))))

;; ============================================================================
;; 3. Deterministic Shrinking Property Tests (`bedrock/std/prop`)
;; ============================================================================

;; 3a. ZERO-ALLOC property: SQLite 3 varint roundtrip & canonical size over arbitrary u64s.
(define-test (prop-sqlite-varint-roundtrip-zero-alloc [t : (Mut Tape)])
  #:max-allocs 0 #:max-bytes 0
  (let* ([v  (prop-u64 t)]
         [sz (varint-size v)])
    (and (varint-roundtrip-ok? v)
         (>= sz 1)
         (<= sz 9)
         (if (<= v #x7F) (= sz 1) (> sz 1))
         (if (<= v #x3FFF) (<= sz 2) (>= sz 3)))))

;; 3b. ZERO-ALLOC property: stack-backed `key-write-value!` exact order-preservation
;;     across NULL, arbitrary i64 (including huge inexact |x| > 2^53), and f64, in ASC and DESC!
(define-test (prop-sqlite-key-codec-num-order-zero-alloc [t : (Mut Tape)])
  #:max-allocs 0 #:max-bytes 0
  (let* ([ka   (prop-choice t 4)]
         [kb   (prop-choice t 4)]
         [ia   (prop-i64 t)]
         [ib   (prop-i64 t)]
         [ma   (prop-range-i64 t -10000 10000)]
         [qa   (prop-range-i64 t -4 4)]
         [mb   (prop-range-i64 t -10000 10000)]
         [qb   (prop-range-i64 t -4 4)]
         [desc (prop-bool t)]
         [ta   : i32 (cond [(= ka 0) 5] [(= ka 1) 1] [(= ka 2) 1] [else 2])]
         [tb   : i32 (cond [(= kb 0) 5] [(= kb 1) 1] [(= kb 2) 1] [else 2])]
         [iva  : i64 (if (= ka 2) ma ia)]
         [ivb  : i64 (if (= kb 2) mb ib)]
         [fva  : f64 (f+ (i64->f64 ma) (f* (i64->f64 qa) 0.25))]
         [fvb  : f64 (f+ (i64->f64 mb) (f* (i64->f64 qb) 0.25))]
         [ba   (array-repeat (trunc u8 0) 32)]
         [bb   (array-repeat (trunc u8 0) 32)]
         [emp  : (Array u8 1) (array-make 0)])
    (let ([la (let-view ([es1 (array-slice emp)])
                (let-view ([es (sub-slice es1 0 0)])
                  (let-view #:mut ([oa (array-slice ba)])
                    (key-write-value! ta iva fva es 0 0 desc oa 32))))]
          [lb (let-view ([es1 (array-slice emp)])
                (let-view ([es (sub-slice es1 0 0)])
                  (let-view #:mut ([ob (array-slice bb)])
                    (key-write-value! tb ivb fvb es 0 0 desc ob 32))))])
      (let* ([sql-c
              (let-view ([es1 (array-slice emp)])
                (let-view ([es (sub-slice es1 0 0)])
                  (sign-i32 (sql-cmp-fields ta iva fva es 0 tb ivb fvb es 0 0))))]
             [exp-c (if desc (- 0 sql-c) sql-c)]
             [key-ok
              (and (<= la 32)
                   (<= lb 32)
                   (= (let-view ([sa (array-slice ba)] [sb (array-slice bb)])
                        (slice-lex-cmp sa 32 la sb 32 lb))
                      exp-c))])
        ;; Cross-type equivalence check: exact 53-bit integer `ma` encodes identically as INT and REAL
        (let ([eq-cross
               (let ([c1 (array-repeat (trunc u8 0) 32)]
                     [c2 (array-repeat (trunc u8 0) 32)])
                 (let ([n1 (let-view ([es1 (array-slice emp)])
                             (let-view ([es (sub-slice es1 0 0)])
                               (let-view #:mut ([o1 (array-slice c1)])
                                 (key-write-value! 1 ma 0.0 es 0 0 desc o1 32))))]
                       [n2 (let-view ([es1 (array-slice emp)])
                             (let-view ([es (sub-slice es1 0 0)])
                               (let-view #:mut ([o2 (array-slice c2)])
                                 (key-write-value! 2 0 (i64->f64 ma) es 0 0 desc o2 32))))])
                   (and (= n1 n2)
                        (<= n1 32)
                        (let-view ([s1 (array-slice c1)] [s2 (array-slice c2)])
                          (= (slice-lex-cmp s1 32 n1 s2 32 n2) 0)))))])
          (and key-ok eq-cross))))))

;; 3c. Collated TEXT total-order laws (reflexivity, antisymmetry, transitivity),
;;     key-codec isomorphism (including embedded NULs & DESC), prefix-bound containment,
;;     and `key-first-col-len` exact introspection.
(define-test (prop-sqlite-collation-and-key-prefix [t : (Mut Tape)])
  (let* ([coll  (trunc u8 (prop-choice t 3))] ;; 0=BINARY, 1=NOCASE, 2=RTRIM
         [desc  (prop-bool t)]
         [rowid (prop-i64 t)]
         [va    (prop-bytes t 12)]
         [vb    (prop-bytes t 12)]
         [vc    (prop-bytes t 12)]
         [ba    (vec-with-slice #:types (u8 Bytes) va
                  (lambda ([s : (Ref (Slice u8 n))] [n : u64]) (bytes-from-slice s n)))]
         [bb    (vec-with-slice #:types (u8 Bytes) vb
                  (lambda ([s : (Ref (Slice u8 n))] [n : u64]) (bytes-from-slice s n)))]
         [bc    (vec-with-slice #:types (u8 Bytes) vc
                  (lambda ([s : (Ref (Slice u8 n))] [n : u64]) (bytes-from-slice s n)))]
         [sa    (SqlText (bytes-clone ba))]
         [sb    (SqlText (bytes-clone bb))]
         [sc    (SqlText (bytes-clone bc))])
    (let* ([cmp-aa (sign-i32 (bytes-with-slice #:types (i32) ba
                               (lambda ([s : (Ref (Slice u8 n))] [n : u64])
                                 (slice-cmp-collated s n 0 n s n 0 n coll))))]
           [cmp-ab (sign-i32 (bytes-with-slice #:types (i32) ba
                               (lambda ([s1 : (Ref (Slice u8 n1))] [n1 : u64])
                                 (bytes-with-slice #:types (i32) bb
                                   (lambda ([s2 : (Ref (Slice u8 n2))] [n2 : u64])
                                     (slice-cmp-collated s1 n1 0 n1 s2 n2 0 n2 coll))))))]
           [cmp-ba (sign-i32 (bytes-with-slice #:types (i32) bb
                               (lambda ([s1 : (Ref (Slice u8 n1))] [n1 : u64])
                                 (bytes-with-slice #:types (i32) ba
                                   (lambda ([s2 : (Ref (Slice u8 n2))] [n2 : u64])
                                     (slice-cmp-collated s1 n1 0 n1 s2 n2 0 n2 coll))))))]
           [cmp-bc (sign-i32 (bytes-with-slice #:types (i32) bb
                               (lambda ([s1 : (Ref (Slice u8 n1))] [n1 : u64])
                                 (bytes-with-slice #:types (i32) bc
                                   (lambda ([s2 : (Ref (Slice u8 n2))] [n2 : u64])
                                     (slice-cmp-collated s1 n1 0 n1 s2 n2 0 n2 coll))))))]
           [cmp-ac (sign-i32 (bytes-with-slice #:types (i32) ba
                               (lambda ([s1 : (Ref (Slice u8 n1))] [n1 : u64])
                                 (bytes-with-slice #:types (i32) bc
                                   (lambda ([s2 : (Ref (Slice u8 n2))] [n2 : u64])
                                     (slice-cmp-collated s1 n1 0 n1 s2 n2 0 n2 coll))))))]
           [trans-ok (if (and (<= cmp-ab 0) (<= cmp-bc 0)) (<= cmp-ac 0) #t)]
           [ka (bytes-with-cap 32)]
           [kb (bytes-with-cap 32)])
      (key-encode-val! ka sa coll desc)
      (key-encode-val! kb sb coll desc)
      (let* ([ka-len (bytes-len ka)]
             [kcmp   (sign-i32 (bytes-cmp ka kb))]
             [exp-k  (if desc (- 0 cmp-ab) cmp-ab)]
             ;; Composite key = key(a) || rowid-suffix: verify prefix-lo <= composite < prefix-hi
             ;; and `key-first-col-len` recovers exact `ka-len`.
             [plo    (key-encode-prefix-lo-with sa coll desc)]
             [phi    (key-encode-prefix-hi-with sa coll desc)])
        (key-encode-rowid-suffix! ka rowid)
        (and (= cmp-aa 0)
             (= cmp-ab (- 0 cmp-ba))
             trans-ok
             (= kcmp exp-k)
             (= (key-first-col-len ka desc) ka-len)
             (>= (bytes-cmp ka plo) 0)
             (< (bytes-cmp ka phi) 0))))))

;; 3d. SQLite 3 binary record roundtrip across arbitrary 3-column typed rows
;;     (NULL, full-width i64, f64, TEXT, BLOB).
(define-test (prop-sqlite-record-roundtrip [t : (Mut Tape)])
  (let* ([v0 (gen-sql-val t)]
         [v1 (gen-sql-val t)]
         [v2 (gen-sql-val t)]
         [cols : (Array SqlVal 3) (array-make (sql-val-clone v0)
                                              (sql-val-clone v1)
                                              (sql-val-clone v2))]
         [rec (let-view ([cs (array-slice cols)])
                (record-builder-encode cs 3))])
    (handle
      (let ([nc (record-col-count rec)]
            [d0 (record-decode-col rec 0)]
            [d1 (record-decode-col rec 1)]
            [d2 (record-decode-col rec 2)])
        (and (= nc 3)
             (sql-val-exact-eq d0 v0)
             (sql-val-exact-eq d1 v1)
             (sql-val-exact-eq d2 v2)))
      [(Corrupt) #f])))

;; 3e. Counted CoW B+Tree randomized put/overwrite/delete/snapshot model equivalence
;;     with span-grouped operations for ddmin shrinking. Uses 256-byte payloads over keys
;;     0..31 so >= 15 live keys trigger real leaf splits, internal nodes, and delete merges.
(define-test (prop-sqlite-btree-model-equivalence [t : (Mut Tape)])
  (var [root : (Shared BNode) (btree-empty)])
  (let ([present : (Array bool 32) (array-repeat #f 32)]
        [vals    : (Array u64 32)  (array-repeat (zext u64 0) 32)])
    (var [model-cnt : u64 0])
    (var [ok : bool #t])
    (loop ([step : u64 0]) #:invariant (<= step 48)
      (when (and ok (< step 48) (not (tape-is-overrun? t)))
        (let ([sp   (prop-span-begin! t)]
              [cont (prop-draw! t 31)])
          (when (!= cont 0)
            (let ([op  (prop-choice t 3)] ;; 0,1 = put/overwrite, 2 = delete
                  [k   (rem (prop-range-u64 t 0 31) 32)]
                  [val (prop-u64 t)]
                  [ver (+ step 1)])
              (prop-span-end! t sp)
              (let ([prev-cnt (btree-count root)]
                    [old-snap (shared-clone root)])
                (if (< op 2)
                    (begin
                      (unless (array-ref present k)
                        (array-set! present k #t)
                        (set! model-cnt (+ model-cnt 1)))
                      (array-set! vals k val)
                      (set! root (btree-put root (zext i64 k) (make-u64-padded-bytes val) ver)))
                    (begin
                      (when (array-ref present k)
                        (array-set! present k #f)
                        (set! model-cnt (- model-cnt 1)))
                      (set! root (btree-delete root (zext i64 k) ver))))
                ;; CoW immutability: old snapshot still has exact prior count!
                (unless (and (= (btree-count old-snap) prev-cnt)
                             (= (btree-count root) model-cnt)
                             (btree-verify-invariants root))
                  (set! ok #f)))
              (recur (+ step 1)))))))
    ;; Full domain consistency check via zero-copy `btree-get-span-untracked`
    (var [got : u64 0])
    (for-index ([k 32])
      (let ([found (btree-lookup-u64 root (zext i64 k) 256 got)])
        (if (array-ref present k)
            (unless (and found (= got (array-ref vals k)))
              (set! ok #f))
            (when found
              (set! ok #f)))))
    ok))

;; 3f. MVCC `LogIndex` collision-heavy randomized set/overwrite/undo model equivalence
;;     (forces table growth past 16 slots and backward-shift deletion across probe wrap-around).
(define-test (prop-sqlite-log-index-undo-model [t : (Mut Tape)])
  (let ([idx     (log-index-new)]
        [log-k   : (Array u64 64) (array-repeat (zext u64 0) 64)]
        [log-h   : (Array u64 64) (array-repeat (zext u64 0) 64)]
        [log-pre : (Array i64 64) (array-repeat (zext i64 0) 64)]
        [latest  : (Array i64 16) (array-repeat (zext i64 -1) 16)])
    (var [log-len : u64 0])
    (var [ok : bool #t])
    (loop ([step : u64 0]) #:invariant (<= step 36)
      (when (and ok (< step 36) (< log-len 64) (not (tape-is-overrun? t)))
        (let ([sp   (prop-span-begin! t)]
              [cont (prop-draw! t 15)])
          (when (!= cont 0)
            (let ([op (prop-choice t 3)] ;; 0,1 = append & set, 2 = undo last
                  [k  (rem (prop-range-u64 t 0 15) 16)])
              (prop-span-end! t sp)
              (if (or (< op 2) (= log-len 0))
                  (let* ([pos log-len]
                         [h   (rem k 5)] ;; tiny hash space => dense linear probing
                         [exp-prev (array-ref latest k)]
                         [got-prev
                          (log-index-set! idx h pos #t
                            (lambda ([p : u64])
                              (and (< p 64) (= (array-ref log-k p) k))))])
                    (array-set! log-k pos k)
                    (array-set! log-h pos h)
                    (array-set! log-pre pos exp-prev)
                    (array-set! latest k (zext i64 pos))
                    (set! log-len (+ log-len 1))
                    (unless (= got-prev exp-prev)
                      (set! ok #f)))
                  (let* ([pos  (- log-len 1)]
                         [uk   (array-ref log-k pos)]
                         [uh   (array-ref log-h pos)]
                         [upre (array-ref log-pre pos)])
                    (log-index-undo! idx uh pos upre)
                    (when (< uk 16)
                      (array-set! latest uk upre))
                    (set! log-len pos)))
              ;; Verify every key 0..15 matches the reference model
              (for-index ([q 16])
                (let* ([qh (rem q 5)]
                       [found
                        (log-index-find idx qh
                          (lambda ([p : u64])
                            (and (< p 64) (= (array-ref log-k p) q))))])
                  (unless (= found (array-ref latest q))
                    (set! ok #f))))
              (recur (+ step 1)))))))
    ok))
