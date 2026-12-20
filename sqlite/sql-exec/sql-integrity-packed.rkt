#lang bedrock

;; Try a linear pass over each secondary tree. A budget overrun,
;; allocation failure or inconsistency falls back to the
;; row-specific checker against the same pinned root.
(require bedrock/std/vec "../common/bytes.rkt" "../format/key-codec.rkt" "../storage/kbtree.rkt" "../storage/mvcc.rkt"
         "../runtime/volcano-expr.rkt" "sql-integrity.rkt" "../sql-rows/sql-write-scan.rkt"
         (only-in "../sql-rows/sql-write-bulk.rkt" WriteInterrupted)
         (only-in "../storage/storage-io.rkt" sqlite_io_peek_page_err))
(provide sql-integrity-packed!)

(define-const KEY_NULL : u32 #x40000000)
(define-const KEY_SEEN : u32 #x80000000)
(define-const KEY_LENGTH : u32 #x3fffffff)
(define-const BUDGET : u64 33554432)

(define-struct PackedKey #:layout c [offset : u32] [length : u32])
(define-struct PackedIndex #:layout c
  [ids : (Vec i64)] [keys : (Vec PackedKey)] [bytes : (Vec u8)]
  [limit : u64] [expected : u64] [stride : u64]
  [key : Bytes] [prev : u64] [length : u64])

;; Fallible growth keeps ownership of the original buffer through the copy.
(define-fn (reserve-bytes! [p : (Mut PackedIndex)] [n : u64]) -> bool
  (let ([used (with-view ([v p -> bytes]) (vec-len v))]
        [cap (with-view ([v p -> bytes]) (vec-cap v))]
        [limit (field p limit)])
    (when (or (> used limit) (> n (- limit used))) (return #f))
    (let ([need (+! used n)])
      (when (<= need cap) (return #t))
      (let ([next (min limit (max need (max 4096 (* cap 2))))])
        (match (vec-try-with-cap #:types (u8) next)
          [(VecNone) #f]
          [(VecSome dst)
           (with-view ([src p -> bytes])
             (let-view ([(s len) (vec-slice src)])
               (vec-append-slice-u8! dst s len)))
           (set-field! p bytes dst)
           #t])))))

(define-fn (append-key! [p : (Mut PackedIndex)] [im : (Ref BvIdxMeta)] [row : (Ref BvRowBuf)]) -> bool
  (var [flags : u32 0])
  (with-view #:mut ([key p -> key])
    (bytes-clear! key)
    (with-view ([slab row -> slab])
      (for-index ([j (min (zext u64 (field im ncols)) 16)])
        (let* ([c (zext u64 (array-ref (field im col-idxs) j))] [v (bv-rowbuf-get row c)])
          (when (= (field v tag) (BV_TAG_NULL)) (set! flags KEY_NULL))
          (bv-key-encode-cell! key v (array-ref (field im colls) j)
                               (!= (array-ref (field im desc) j) 0) slab slab slab slab))))
    (key-encode-rowid-suffix! key (field row rowid)))
  (let ([n (with-view ([key p -> key]) (bytes-len key))])
    (unless (reserve-bytes! p n) (return #f)))
  (with-view #:mut ([key p -> key] [v p -> bytes] [keys p -> keys])
    (let-view ([(s len) (bytes-slice key)])
      (vec-push! keys (PackedKey (trunc u32 (vec-len v)) (bitor flags (trunc u32 len))))
      (vec-append-slice-u8! v s len)))
  #t)

(define-fn (capture! [p : (Mut PackedIndex)] [row : (Ref BvRowBuf)]
                     [indexes : (Ref (Slice IntegrityIndex count))] [count : u64]
                     [required : u64]) -> i32
  (let ([id (field row rowid)] [expected (field p expected)])
    (unless (with-view ([ids p -> ids])
              (let-view ([(s n) (vec-slice ids)])
                (and (< n expected) (or (= n 0) (> id (slice-ref s (- n 1)))))))
      (return -11))
    (with-view #:mut ([ids p -> ids]) (vec-push! ids id)))
  (when (!= required 0)
    (for-index ([i (min (bv-rowbuf-ncols row) 64)])
      (when (and (!= (bitand required (shl 1 i)) 0) (= (field (bv-rowbuf-get row i) tag) (BV_TAG_NULL)))
        (return -11))))
  (for-index ([i count])
    (unless (let-view ([entry (slice-at indexes i)])
              (with-view ([im entry -> meta]) (append-key! p im row)))
      (return -11)))
  0)

(define-fn (midpoint [lo : u64] [hi : u64]) -> u64 #:inline always
  #:requires (< lo hi)
  #:ensures (and (<= lo result) (< result hi))
  (+! lo (shr (-! hi lo) 1)))

;; Dense rowids have a direct offset. Gaps and wraparound fall back to a
;; signed lower bound on the ordered ids captured from the table.
(define-fn (find-row [ids : (Ref (Slice i64 n))] [n : u64] [id : i64]) -> u64
  (when (= n 0) (return 0))
  (let ([delta (- (zext u64 id) (zext u64 (slice-ref ids 0)))])
    (when (and (< delta n) (= (slice-ref ids delta) id)) (return delta)))
  (loop ([lo : u64 0] [hi : u64 n]) #:invariant (and (<= lo hi) (<= hi n))
    (if (< lo hi)
        (let ([mid (midpoint lo hi)])
          (if (< (slice-ref ids mid) id) (recur (+! mid 1) hi) (recur lo mid)))
        (if (and (< lo n) (= (slice-ref ids lo) id)) lo n))))

;; Validate the complete encoded key and payload rowid. Adjacent non-NULL
;; UNIQUE keys of equal length must differ before the eight-byte suffix.
(define-fn (check-key! [ks : (Mut (Slice PackedKey count))] [count : u64] [slot : u64]
                       [s : (Ref (Slice u8 n))] [n : u64] [prev : u64] [len : u64] [unique : bool]
                       [a : (Ref (Slice u8 m))] [m : u64] [offset : u64] [length : u64]) -> u64
  (when (or (>= slot count) (< length 8)) (return n))
  (let* ([k (slice-ref ks slot)] [flags (field k length)] [off (zext u64 (field k offset))])
    (when (or (!= (bitand flags KEY_SEEN) 0) (!= length (zext u64 (bitand flags KEY_LENGTH))))
      (return n))
    (unless (and (<= off n) (<= length (- n off)) (<= offset m) (<= length (- m offset))
                 (= 0 (slice-cmp-collated s n off length a m offset length 0)))
      (return n))
    (when (> len 0)
      (let* ([prefix (and unique (= len length) (= (bitand flags KEY_NULL) 0))]
             [x (if prefix (-! length 8) len)] [y (if prefix x length)])
        (unless (and (<= prev n) (<= x (- n prev)) (<= y (- n off))
                     (< (slice-cmp-collated s n prev x s n off y 0) 0))
          (return n))))
    (slice-set! ks slot (PackedKey (field k offset) (bitor flags KEY_SEEN)))
    off))

(define-fn (match-key! [p : (Mut PackedIndex)] [index : u64] [unique : bool]
                       [id : i64] [data : (Ref Bytes)] [offset : u64] [length : u64]) -> bool
  (let* ([pos (with-view ([ids p -> ids])
                (let-view ([(s n) (vec-slice ids)]) (find-row s n id)))]
         [slot (+ (* pos (field p stride)) index)]
         [prev (field p prev)] [len (field p length)])
    (when (>= pos (field p expected)) (return #f))
    (let ([off (with-view #:mut ([keys p -> keys] [bytes p -> bytes])
                 (let-view #:mut ([(ks count) (vec-mut-slice keys)])
                   (let-view ([(s n) (vec-slice bytes)] [(a m) (bytes-slice data)])
                     (check-key! ks count slot s n prev len unique a m offset length))))])
      (when (>= off (with-view ([bytes p -> bytes]) (vec-len bytes))) (return #f))
      (set-field! p prev off)
      (set-field! p length length)
      #t)))

(define-fn (check-index! [p : (Mut PackedIndex)] [tx : (Mut TxState)]
                         [index : u64] [entry : (Ref IntegrityIndex)]) -> i32
  #:effects (TableNotFound WriteInterrupted)
  (set-field! p length 0)
  (let ([iid (field (field entry meta) index-id)] [unique (field entry unique)]
        [lo (bytes-empty)] [hi (bytes-empty)])
    ;; SQL index keys start with a type code below 0xff, even in DESC order.
    (bytes-push! hi #xff)
    (let ([cur (tx-index-cursor-open tx iid #xffffffff lo hi 0 #f)])
      (var [count : u64 0])
      (var [rc : i32 1])
      (ignore
        (handle
          (tx-index-cursor-scan-keys! cur)
          [(KScanKeySpan data off len id)
           (cond
             [(and (= (bitand count 255) 0) (perform WriteInterrupted)) (set! rc -9) #f]
             [(not (match-key! p index unique id data off len)) (set! rc 0) #f]
             [else (set! count (+ count 1)) #t])]))
      (if (or (!= rc 1) (= count (field p expected))) rc 0))))

(define-fn (verify! [p : (Mut PackedIndex)] [s : (Ref SqlIntegrity)] [tx : (Mut TxState)]
                    [table : (Ref BvTableMeta)]) -> i32
  #:effects (TableNotFound WriteInterrupted)
  (with-view ([items s -> indexes])
    (let-view ([(indexes count) (vec-slice items)])
      (let* ([cur (sql-write-cursor tx table)]
             [rc (handle
                   (sql-write-scan! cur table (field s mask))
                   [(WriteRow row) (capture! p row indexes count (field s required))])])
        (cond
          [(= rc -9) -9]
          [(or (!= rc 0) (!= (field p expected) (with-view ([ids p -> ids]) (vec-len ids)))) 0]
          [else
           (loop ([i : u64 0])
             (cond
               [(!= (sqlite_io_peek_page_err) 0) 0]
               [(>= i count) 1]
               [else
                (let ([result (let-view ([entry (slice-at indexes i)]) (check-index! p tx i entry))])
                  (if (= result 1) (recur (+! i 1)) result))]))])))))

(define-fn (sql-integrity-packed! [s : (Mut SqlIntegrity)] [tx : (Mut TxState)]
                                  [table : (Ref BvTableMeta)]) -> i32
  #:effects (WriteInterrupted)
  (let ([n (zext u64 (field s rows))]
        [count (with-view ([items s -> indexes]) (vec-len items))])
    (when (or (not (field s packed)) (= n 0) (= count 0) (>= count (/ BUDGET 8))) (return 0))
    ;; Each row contributes one i64 rowid and one 8-byte descriptor per index.
    (let ([stride (* (+ count 1) 8)])
      (when (or (= stride 0) (> n (/ BUDGET stride))) (return 0))
      (match (vec-try-with-cap #:types (i64) n)
        [(VecNone) 0]
        [(VecSome ids)
         (match (vec-try-with-cap #:types (PackedKey) (* n count))
           [(VecNone) 0]
           [(VecSome keys)
            (let* ([p (PackedIndex ids keys (vec-new #:types (u8)) (- BUDGET (* n stride))
                                   n count (bytes-empty) 0 0)]
                   [rc (handle (verify! p s tx table) [(TableNotFound) 0])])
              (when (= rc 1) (set-field! s visited (field s rows)))
              rc)])]))))
