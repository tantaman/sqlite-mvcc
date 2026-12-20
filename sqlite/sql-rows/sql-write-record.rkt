#lang bedrock

;; Reads and writes of SQLite records. A replacement must be built
;; in an owned buffer before the transaction's log can move or grow.
(require bedrock/std/vec "../common/bytes.rkt" "../format/format.rkt" "../storage/mvcc.rkt" "../runtime/volcano-expr.rkt"
         (only-in "sql-write-rows.rkt" SqlWriteView sql-valid-view-cell?))

(provide write-int-field! sql-write-error sql-put-row! sql-put-krow!
         sql-put-view! sql-put-kview!
         sql-write-present sql-write-present-pk
         SqlWriteRecord sql-write-start! sql-write-bind! sql-write-finish!
         sql-encode-columns! sql-put-columns! sql-put-kcolumns! sql-put-reals!)

;; Preserve the read dependency without materializing the record.
(define-fn (sql-write-present [tx : (Mut TxState)] [tid : u32] [id : i64]) -> i32
  (handle
    (if (handle (tx-get-span tx tid id) [(EmitValSpan buf off len) (void)]) 1 0)
    [(TableNotFound) -1]))

(define-fn (sql-write-present-pk [tx : (Mut TxState)] [cid : u32] [pk : (Ref Bytes)]) -> i32
  (handle
    (if (tx-idx-has-key? tx cid pk) 1 0)
    [(TableNotFound) -1]))

;; Minimal SQLite 3 serial type for a signed 64-bit integer.
(define-fn (write-int-serial-type [x : i64]) -> u64
  #:inline always
  (cond
    [(= x 0) 8]
    [(= x 1) 9]
    [(and (>= x -128) (<= x 127)) 1]
    [(and (>= x -32768) (<= x 32767)) 2]
    [(and (>= x -8388608) (<= x 8388607)) 3]
    [(and (>= x -2147483648) (<= x 2147483647)) 4]
    [(and (>= x -140737488355328) (<= x 140737488355327)) 5]
    [else 6]))

(define-fn (write-int! [out-buf : (Mut (Slice u8 cap))] [cap : u64]
                       [pos : u64] [st : u64] [value : i64]) -> u64
  #:inline always
  #:requires (<= pos cap)
  #:effects (Corrupt)
  (cond
    [(= st 1)
     (unless (likely (<= 1 (- cap pos))) (perform Corrupt))
     (store-be! i8 out-buf pos (trunc i8 value))
     (+! pos 1)]
    [(= st 2)
     (unless (likely (<= 2 (- cap pos))) (perform Corrupt))
     (store-be! i16 out-buf pos (trunc i16 value))
     (+! pos 2)]
    [(= st 3)
     (unless (likely (<= 3 (- cap pos))) (perform Corrupt))
     (let ([u (zext u64 value)])
       (slice-set! out-buf pos (trunc u8 (shr u 16)))
       (store-be! u16 out-buf (+! pos 1) (trunc u16 u)))
     (+! pos 3)]
    [(= st 4)
     (unless (likely (and (>= cap 4) (<= pos (- cap 4)))) (perform Corrupt))
     (store-be! i32 out-buf pos (trunc i32 value))
     (+! pos 4)]
    [(= st 5)
     (unless (likely (<= 6 (- cap pos))) (perform Corrupt))
     (let ([u (zext u64 value)])
       (store-be! u16 out-buf pos (trunc u16 (shr u 32)))
       (store-be! u32 out-buf (+! pos 2) (trunc u32 u)))
     (+! pos 6)]
    [(= st 6)
     (unless (likely (<= 8 (- cap pos))) (perform Corrupt))
     (store-be! i64 out-buf pos value)
     (+! pos 8)]
    [else pos]))

;; Rewrite a single integer field in a validated record. The existing
;; serial type must occupy one byte. An offset equal to the header length
;; appends a field, as when an UPDATE materializes an added column.
(define-fn (edit-int! [buf : (Mut (Slice u8 cap))] [cap : u64]
                      [old : (Ref (Slice u8 n))] [n : u64]
                      [type-pos : u64] [pos : u64] [prior : u64]
                      [st : u64] [value : i64]) -> i32
  #:inline always
  #:effects (Corrupt)
  (when (or (= n 0) (= cap 0) (= type-pos 0)) (perform Corrupt))
  (let ([hdr (zext u64 (slice-ref old 0))])
    (when (or (>= hdr 128) (> type-pos hdr) (> hdr pos) (> pos n) (> prior (- n pos)))
      (perform Corrupt))
    (if (= type-pos hdr)
        (begin
          (when (or (>= hdr 127) (!= pos n) (!= prior 0) (>= n cap)) (perform Corrupt))
          (slice-copy! buf 0 old 0 hdr)
          (slice-set! buf 0 (trunc u8 (+! hdr 1)))
          (slice-set! buf hdr (trunc u8 st))
          (slice-copy! buf (+! hdr 1) old hdr (- n hdr))
          (unless (= cap (write-int! buf cap (+! n 1) st value)) (perform Corrupt)))
        (begin
          (when (or (> pos cap) (>= (slice-ref old type-pos) 128)) (perform Corrupt))
          (slice-copy! buf 0 old 0 pos)
          (slice-set! buf type-pos (trunc u8 st))
          (let* ([end (+! pos prior)]
                 [next (write-int! buf cap pos st value)])
            (when (or (> next cap) (!= (- cap next) (- n end))) (perform Corrupt))
            (when (< end n)
              (slice-copy! buf next old end (- n end))))))
    0))

(define-fn (write-int-field! [tx : (Mut TxState)]
                             [table-id : u32]
                             [key : i64]
                             [old : (Ref (Slice u8 n))]
                             [n : u64]
                             [type-pos : u64]
                             [body-pos : u64]
                             [prior : u64]
                             [value : i64]) -> i32
  (if (unlikely (or (= n 0) (> prior n) (> n 4294967295)))
      -1
      (let* ([st (write-int-serial-type value)]
             [growth : u64 (if (= type-pos (zext u64 (slice-ref old 0))) 1 0)]
             [rec (bytes-zeroed (+ (+ (- n prior) growth) (serial-type-body-len st)))]
             [rc (bytes-with-mut-slice #:types (i32) rec
                   (lambda ([buf : (Mut (Slice u8 cap))] [cap : u64])
                     (handle
                       (edit-int! buf cap old n type-pos body-pos prior st value)
                       [(Corrupt) -1])))])
        (if (!= rc 0)
            rc
            (handle
              (begin
                (tx-put tx table-id key rec)
                0)
              [(Conflict) -2])))))

;; Use the scalar portion of a BvCell for the first pass. The offset field
;; holds the serial type during sizing and the final field offset once the
;; header is written. Each non-empty payload has exactly one slot to fill.
(define-struct SqlWriteRecord #:layout c
  [data : Bytes] [pending : u64] [cells : (Array BvCell 64)])

(define-struct WriteSize #:layout c [header : u64] [total : u64])
(define-effect WriteTooBig #:abort)

(define-fn (cell-serial-type [c : BvCell]) -> u64
  #:inline always
  #:effects (WriteTooBig)
  (let ([tg (field c tag)] [sub (field c subtype)])
    (cond
      [(and (= sub 66) (= tg (BV_TAG_INT)))
       (if (= (field c ival) 0) 10 11)]
      [(or (and (= sub 85) (= tg (BV_TAG_BLOB)))
           (and (= sub 74) (= tg (BV_TAG_TEXT)))
           (and (= sub 98) (= tg (BV_TAG_BLOB)))
           (and (= sub 65) (= tg (BV_TAG_BLOB)))
           (and (= sub 69) (= tg (BV_TAG_TEXT))))
       11]
      [(= tg (BV_TAG_INT)) (write-int-serial-type (field c ival))]
      [(= tg (BV_TAG_FLOAT)) 7]
      [(or (= tg (BV_TAG_TEXT)) (= tg (BV_TAG_BLOB)))
       (let ([len (field c len)])
         (when (> len #x7ffffffffffffff9) (perform WriteTooBig))
         (+ (if (= tg (BV_TAG_TEXT)) 13 12) (* 2 len)))]
      [else 0])))

(define-fn (cell-ext-code [c : BvCell]) -> u64
  #:inline always
  #:effects (WriteTooBig)
  (let ([tg (field c tag)] [sub (field c subtype)] [len (field c len)])
    (cond
      [(and (= sub 66) (= tg (BV_TAG_INT))) 0]
      [(and (= sub 85) (= tg (BV_TAG_BLOB))) 1]
      [(and (= sub 74) (= tg (BV_TAG_TEXT)))
       (when (> len #x1ffffffffffffff0) (perform WriteTooBig))
       (+ 8 (* 4 len))]
      [(and (= sub 98) (= tg (BV_TAG_BLOB)))
       (when (> len #x1ffffffffffffff0) (perform WriteTooBig))
       (+ 9 (* 4 len))]
      [(and (= sub 65) (= tg (BV_TAG_BLOB)))
       (when (> len #x1ffffffffffffff0) (perform WriteTooBig))
       (+ 10 (* 4 len))]
      [(and (= sub 69) (= tg (BV_TAG_TEXT)))
       (when (> len #x1ffffffffffffff0) (perform WriteTooBig))
       (+ 11 (* 4 (+ len 8)))]
      [else 0])))

(define-fn (record-measure! [cells : (Mut (Array BvCell 64))] [n : u64]) -> WriteSize
  #:requires (<= n 64)
  #:effects (WriteTooBig)
  (loop ([i : u64 0] [sb : u64 0] [bb : u64 0]) #:invariant (<= i n)
    (if (< i n)
        (let* ([c (array-ref cells i)]
               [st (cell-serial-type c)]
               [ext (if (= st 11) (cell-ext-code c) 0)]
               [st-len (if (= st 11) (+ 1 (varint-size ext)) (varint-size st))]
               [len (if (= st 11) (ext-serial-body-len ext) (serial-type-body-len st))])
          (when (> bb (- #x7fffffffffffffff len)) (perform WriteTooBig))
          (set-field! c off st)
          (array-set! cells i c)
          (recur (+! i 1) (+ sb st-len) (+ bb len)))
        ;; The header includes its own size, encoded as a varint.
        (let* ([h0 (+ sb (varint-size sb))]
               [header (+ sb (varint-size h0))])
          (when (> bb (- #x7fffffffffffffff header)) (perform WriteTooBig))
          (WriteSize header (+ header bb))))))

(define-fn (record-layout! [cells : (Mut (Array BvCell 64))] [n : u64] [sz : WriteSize]
                           [dst : (Mut (Slice u8 cap))] [cap : u64]) -> u64
  #:requires (<= n 64)
  #:effects (Corrupt)
  (var [vp : u64 0])
  (let ([hdr (field sz header)])
    (when (or (> hdr cap) (> (field sz total) cap)) (perform Corrupt))
    (encode-varint dst cap vp hdr)
    (loop ([i : u64 0] [pos : u64 hdr] [pending : u64 0])
      #:invariant (and (<= i n) (<= pos cap))
      (if (< i n)
          (let* ([c (array-ref cells i)] [st (field c off)])
            (encode-varint dst cap vp st)
            (cond
              [(<= st 6)
               (let ([next (write-int! dst cap pos st (field c ival))])
                 (when (> next cap) (perform Corrupt))
                 (recur (+! i 1) next pending))]
              [(= st 7)
               (unless (<= 8 (- cap pos)) (perform Corrupt))
               (store-be! u64 dst pos (f64->bits (field c fval)))
               (recur (+! i 1) (+! pos 8) pending)]
              [(= st 11)
               (let ([ex (handle (cell-ext-code c) [(WriteTooBig) (perform Corrupt)])])
                 (encode-varint dst cap vp ex)
                 (cond
                   [(= ex 0) (recur (+! i 1) pos pending)]
                   [(= ex 1)
                    (unless (and (= (field c len) 16) (<= 16 (- cap pos))) (perform Corrupt))
                    (set-field! c off pos)
                    (array-set! cells i c)
                    (recur (+! i 1) (+! pos 16) (bitor pending (shl (zext u64 1) i)))]
                   [(and (>= ex 8) (= (bitand (- ex 8) 3) 3))
                    (unless (<= 8 (- cap pos)) (perform Corrupt))
                    (store-be! u64 dst pos (zext u64 (field c ival)))
                    (let ([p1 (+! pos 8)] [len (field c len)])
                      (when (or (> p1 cap) (> len (- cap p1))) (perform Corrupt))
                      (if (> len 0)
                          (begin
                            (set-field! c off p1)
                            (array-set! cells i c)
                            (recur (+! i 1) (+! p1 len) (bitor pending (shl (zext u64 1) i))))
                          (recur (+! i 1) p1 pending)))]
                   [else
                    (let ([len (field c len)])
                      (unless (<= len (- cap pos)) (perform Corrupt))
                      (if (> len 0)
                          (begin
                            (set-field! c off pos)
                            (array-set! cells i c)
                            (recur (+! i 1) (+! pos len) (bitor pending (shl (zext u64 1) i))))
                          (recur (+! i 1) pos pending)))]))]
              [(<= st 13) (recur (+! i 1) pos pending)]
              [else
               (let ([len (field c len)])
                 (unless (<= len (- cap pos)) (perform Corrupt))
                 (set-field! c off pos)
                 (array-set! cells i c)
                 (recur (+! i 1) (+! pos len) (bitor pending (shl (zext u64 1) i))))]))
          (begin
            (when (or (!= vp hdr) (!= pos (field sz total))) (perform Corrupt))
            pending)))))

;; The SQL adapter lends each text or blob independently. The transaction
;; can only take ownership once all the advertised payloads are present.
(define-fn (sql-write-start! [r : (Mut SqlWriteRecord)] [n : u64]) -> i32
  (set-field! r data (bytes-empty))
  (set-field! r pending 0)
  (when (> n 64) (return -1))
  (handle
    (let ([sz (record-measure! (field r cells) n)])
      (set-field! r data (bytes-zeroed (field sz total)))
      (let ([pending (let-view ([(buf cap) (bytes-mut-slice (field r data))])
                       (record-layout! (field r cells) n sz buf cap))])
        (set-field! r pending pending)
        0))
    [(WriteTooBig) -18]
    [(Corrupt) (set-field! r data (bytes-empty)) -1]))

(define-fn (sql-write-bind! [r : (Mut SqlWriteRecord)] [i : u64]
                            [src : (Ref (Slice u8 n))] [n : u64]) -> bool
  (when (>= i 64) (return #f))
  (let* ([bit (shl (zext u64 1) i)] [mask (field r pending)]
         [c (array-ref (field r cells) i)] [pos (field c off)])
    (when (or (= (bitand mask bit) 0) (!= (field c len) n)) (return #f))
    (use-view [(buf cap) (bytes-mut-slice (field r data))])
    (when (or (> pos cap) (> n (- cap pos))) (return #f))
    (slice-copy! buf pos src 0 n)
    (set-field! r pending (bitand mask (bitnot bit)))
    #t))

(define-fn (sql-write-finish! [tx : (Mut TxState)] [tid : u32] [id : i64]
                              [r : (Mut SqlWriteRecord)]) -> i32
  (if (or (!= (field r pending) 0) (bytes-is-empty (field r data)))
      -1
      (handle
        (begin (tx-put tx tid id (replace-field! r data (bytes-empty))) 0)
        [(Conflict) -2])))

(define-fn (sql-write-kfinish! [tx : (Mut TxState)] [cid : u32] [pk : (Ref Bytes)]
                               [r : (Mut SqlWriteRecord)]) -> i32
  (if (or (!= (field r pending) 0) (bytes-is-empty (field r data)) (bytes-is-empty pk))
      -1
      (handle
        (begin (tx-idx-put-val tx cid (bytes-clone pk) 0 (replace-field! r data (bytes-empty))) 0)
        [(Conflict) -2])))

(define-fn (sql-write-error [tx : (Ref TxState)] [rc : i32]) -> i32
  (if (= rc -2) (if (field tx read-only) -8 -13) rc))

(define-fn (bind-value! [rec : (Mut SqlWriteRecord)] [i : u64] [v : BvCell] [slab : (Ref Bytes)]) -> bool
  (let ([off (field v off)] [len (field v len)])
    (let-view ([(s n) (bytes-slice slab)])
      (and (<= off n) (<= len (- n off))
           (let-view ([data (sub-slice s off len)]) (sql-write-bind! rec i data len))))))

;; Direct single-pass row encoder avoiding a 2.5 KB BvCell[64] stack copy.
;; Slab 0 is the source snapshot; slab 2 holds assigned values and defaults.
(define-fn (encode-row-record [row : (Ref BvRowBuf)] [source : (Ref Bytes)]) -> Bytes
  #:effects (WriteTooBig Corrupt)
  (use-view [(vs width) (vec-slice (field row cells))]
            [(a-s a-n) (bytes-slice (field row slab))]
            [(s-s s-n) (bytes-slice source)])
  (when (> width 64) (perform Corrupt))
  (let ([sts (array-repeat (zext u64 0) 64)]
        [exts (array-repeat (zext u64 0) 64)])
    (let ([sz : WriteSize
           (loop ([i : u64 0] [sb : u64 0] [bb : u64 0]) #:invariant (<= i width)
             (if (< i width)
                 (let* ([c (slice-ref vs i)] [tg (field c tag)])
                   (when (or (= tg (BV_TAG_TEXT)) (= tg (BV_TAG_BLOB)))
                     (let ([len (field c len)] [off (field c off)]
                           [sid (field c slab-id)])
                       (when (> len 0)
                         (unless (if (= sid 2)
                                     (and (<= off a-n) (<= len (- a-n off)))
                                     (and (= sid 0) (<= off s-n) (<= len (- s-n off))))
                           (perform Corrupt)))))
                   (let* ([st (cell-serial-type c)]
                          [ext (if (= st 11) (cell-ext-code c) 0)]
                          [st-len (if (= st 11) (+ 1 (varint-size ext)) (varint-size st))]
                          [blen (if (= st 11) (ext-serial-body-len ext) (serial-type-body-len st))])
                     (when (> bb (- #x7fffffffffffffff blen)) (perform WriteTooBig))
                     (array-set! sts i st)
                     (array-set! exts i ext)
                     (recur (+! i 1) (+ sb st-len) (+ bb blen))))
                 (let* ([h0 (+ sb (varint-size sb))]
                        [header (+ sb (varint-size h0))])
                   (when (> bb (- #x7fffffffffffffff header)) (perform WriteTooBig))
                   (WriteSize header (+ header bb)))))])
      (let ([rec (bytes-zeroed (field sz total))])
        (begin
          (use-view [(buf cap) (bytes-mut-slice rec)])
          (var [vp : u64 0])
          (let ([hdr (field sz header)])
            (when (or (> hdr cap) (> (field sz total) cap)) (perform Corrupt))
            (encode-varint buf cap vp hdr)
            (loop ([i : u64 0] [pos : u64 hdr])
              #:invariant (and (<= i width) (<= pos cap))
              (if (< i width)
                  (let ([st (array-ref sts i)] [c (slice-ref vs i)])
                    (encode-varint buf cap vp st)
                    (cond
                      [(<= st 6)
                       (let ([next (write-int! buf cap pos st (field c ival))])
                         (when (> next cap) (perform Corrupt))
                         (recur (+! i 1) next))]
                      [(= st 7)
                       (unless (<= 8 (- cap pos)) (perform Corrupt))
                       (store-be! u64 buf pos (f64->bits (field c fval)))
                       (recur (+! i 1) (+! pos 8))]
                      [(= st 11)
                       (let ([ex (array-ref exts i)])
                         (encode-varint buf cap vp ex)
                         (cond
                           [(= ex 0) (recur (+! i 1) pos)]
                           [(= ex 1)
                            (let ([off (field c off)] [len (field c len)] [sid (field c slab-id)])
                              (unless (and (= len 16) (<= 16 (- cap pos))) (perform Corrupt))
                              (if (= sid 2)
                                  (begin
                                    (unless (and (<= off a-n) (<= 16 (- a-n off))) (perform Corrupt))
                                    (slice-copy! buf pos a-s off 16))
                                  (begin
                                    (unless (and (= sid 0) (<= off s-n) (<= 16 (- s-n off))) (perform Corrupt))
                                    (slice-copy! buf pos s-s off 16)))
                              (recur (+! i 1) (+! pos 16)))]
                           [(and (>= ex 8) (= (bitand (- ex 8) 3) 3))
                            (unless (<= 8 (- cap pos)) (perform Corrupt))
                            (store-be! u64 buf pos (zext u64 (field c ival)))
                            (let ([p1 (+! pos 8)] [off (field c off)] [len (field c len)] [sid (field c slab-id)])
                              (when (or (> p1 cap) (> len (- cap p1))) (perform Corrupt))
                              (when (> len 0)
                                (if (= sid 2)
                                    (begin
                                      (unless (and (<= off a-n) (<= len (- a-n off))) (perform Corrupt))
                                      (slice-copy! buf p1 a-s off len))
                                    (begin
                                      (unless (and (= sid 0) (<= off s-n) (<= len (- s-n off))) (perform Corrupt))
                                      (slice-copy! buf p1 s-s off len))))
                              (recur (+! i 1) (+! p1 len)))]
                           [else
                            (let ([off (field c off)] [len (field c len)] [sid (field c slab-id)])
                              (unless (<= len (- cap pos)) (perform Corrupt))
                              (when (> len 0)
                                (if (= sid 2)
                                    (begin
                                      (unless (and (<= off a-n) (<= len (- a-n off))) (perform Corrupt))
                                      (slice-copy! buf pos a-s off len))
                                    (begin
                                      (unless (and (= sid 0) (<= off s-n) (<= len (- s-n off))) (perform Corrupt))
                                      (slice-copy! buf pos s-s off len))))
                              (recur (+! i 1) (+! pos len)))]))]
                      [(<= st 13) (recur (+! i 1) pos)]
                      [else
                       (let ([off (field c off)] [len (field c len)] [sid (field c slab-id)])
                         (unless (<= len (- cap pos)) (perform Corrupt))
                         (if (= sid 2)
                             (begin
                               (unless (and (<= off a-n) (<= len (- a-n off))) (perform Corrupt))
                               (slice-copy! buf pos a-s off len))
                             (begin
                               (unless (and (= sid 0) (<= off s-n) (<= len (- s-n off))) (perform Corrupt))
                               (slice-copy! buf pos s-s off len)))
                         (recur (+! i 1) (+! pos len)))]))
                  (when (or (!= vp hdr) (!= pos (field sz total)))
                    (perform Corrupt))))))
        rec))))

(define-fn (sql-put-row! [tx : (Mut TxState)] [tid : u32] [row : (Ref BvRowBuf)]
                         [source : (Ref Bytes)]) -> i32
  (let ([rc : i32
         (handle
           (let ([rec (encode-row-record row source)])
             (tx-put tx tid (field row rowid) rec)
             0)
           [(WriteTooBig) -18]
           [(Corrupt) -11]
           [(Conflict) -2])])
    (sql-write-error tx rc)))

(define-fn (sql-put-krow! [tx : (Mut TxState)] [cid : u32] [pk : (Ref Bytes)]
                          [row : (Ref BvRowBuf)] [source : (Ref Bytes)]) -> i32
  (when (bytes-is-empty pk) (return -11))
  (let ([rc : i32
         (handle
           (let ([rec (encode-row-record row source)])
             (tx-idx-put-val tx cid (bytes-clone pk) 0 rec)
             0)
           [(WriteTooBig) -18]
           [(Corrupt) -11]
           [(Conflict) -2])])
    (sql-write-error tx rc)))

;; A sealed proposal owns a single payload slab. Check spans before sizing
;; the output so an invalid length cannot induce an oversized allocation.
;; Sizing repurposes offsets only in the private copy of the cells.
(define-fn (encode-view-record! [view : (Ref SqlWriteView)] [rec : (Mut SqlWriteRecord)]) -> i32
  (let ([width (field view width)] [size (bytes-len (field view slab))])
    (when (or (= width 0) (> width 64)) (return -11))
    (for-index ([i width])
      (let* ([wc (array-ref (field view cells) i)]
             [v (field wc value)])
        (unless (sql-valid-view-cell? v size) (return -11))
        (when (and (= (field v subtype) 0) (!= (field wc subtype) 0))
          (set-field! v subtype (field wc subtype)))
        (array-set! (field rec cells) i v)))
    (let ([rc (sql-write-start! rec width)])
      (when (!= rc 0) (return rc)))
    (for-index ([i width])
      (when (!= (bitand (field rec pending) (shl 1 i)) 0)
        (let ([v (field (array-ref (field view cells) i) value)])
          (unless (bind-value! rec i v (field view slab)) (return -11)))))
    0))

(define-fn (sql-put-view! [tx : (Mut TxState)] [tid : u32] [view : (Ref SqlWriteView)]) -> i32
  (let ([rec (SqlWriteRecord (bytes-empty) 0 (array-repeat (bv-cell-null) 64))])
    (let ([rc (encode-view-record! view rec)])
      (if (!= rc 0) rc (sql-write-finish! tx tid (field view id) rec)))))

(define-fn (sql-put-kview! [tx : (Mut TxState)] [cid : u32] [view : (Ref SqlWriteView)]) -> i32
  (when (bytes-is-empty (field view pk)) (return -11))
  (let ([rec (SqlWriteRecord (bytes-empty) 0 (array-repeat (bv-cell-null) 64))])
    (let ([rc (encode-view-record! view rec)])
      (if (!= rc 0) rc
          (with-view ([pk view -> pk])
            (sql-write-kfinish! tx cid pk rec))))))

;; The contiguous public codec borrows a single byte arena. Use the same
;; sizing and layout as the SQL path, retaining empty out-of-range fields.
(define-fn (load-write-cells! [cells : (Mut (Array BvCell 64))]
                              [tags : (Ref (Slice i32 n))] [ivals : (Ref (Slice i64 n))]
                              [fvals : (Ref (Slice f64 n))] [blen : u64]
                              [offs : (Ref (Slice u64 n))] [lens : (Ref (Slice u64 n))]
                              [n : u64]) -> Unit
  #:requires (<= n 64)
  (loop ([i : u64 0]) #:invariant (<= i n)
    (when (< i n)
      (let* ([raw-tg (slice-ref tags i)]
             [tg (bitand raw-tg #xFF)]
             [sub (trunc u8 (bitand (shr raw-tg 8) #xFF))]
             [off (slice-ref offs i)] [len (slice-ref lens i)]
             [size (if (and (<= off blen) (<= len (- blen off))) len 0)])
        (array-set! cells i (BvCell tg 0 sub 0
                                    (bv-num-of tg (slice-ref ivals i) (slice-ref fvals i))
                                    0 size)))
      (recur (+! i 1)))))

(define-fn (record-encode! [cells : (Mut (Array BvCell 64))] [n : u64] [sz : WriteSize]
                           [blob : (Ref (Slice u8 blen))] [blen : u64]
                           [offs : (Ref (Slice u64 n))]
                           [dst : (Mut (Slice u8 cap))] [cap : u64]) -> i32
  #:requires (<= n 64)
  #:effects (Corrupt)
  (let ([pending (record-layout! cells n sz dst cap)])
    (when (!= pending 0)
      (loop ([i : u64 0]) #:invariant (<= i n)
        (when (< i n)
          (when (!= (bitand pending (shl (zext u64 1) i)) 0)
            (let* ([c (array-ref cells i)] [len (field c len)]
                   [off (slice-ref offs i)] [pos (field c off)])
              (unless (and (<= pos cap) (<= len (- cap pos))
                           (<= off blen) (<= len (- blen off))) (perform Corrupt))
              (slice-copy! dst pos blob off len)))
          (recur (+! i 1)))))
    0))

(define-fn (sql-encode-columns! [tags : (Ref (Slice i32 n))] [ivals : (Ref (Slice i64 n))]
                                [fvals : (Ref (Slice f64 n))] [blob : (Ref (Slice u8 blen))]
                                [blen : u64] [offs : (Ref (Slice u64 n))]
                                [lens : (Ref (Slice u64 n))] [n : u64]
                                [dst : (Mut (Slice u8 cap))] [cap : u64]
                                [out-len : (Mut u64)]) -> i32
  (when (> n 64) (return -1))
  (handle
    (let ([cells (array-repeat (bv-cell-null) 64)])
      (load-write-cells! cells tags ivals fvals blen offs lens n)
      (let ([sz (record-measure! cells n)])
        (mut-set! out-len (field sz total))
        (if (> (field sz total) cap) -2
            (record-encode! cells n sz blob blen offs dst cap))))
    [(WriteTooBig) -1]
    [(Corrupt) -1]))

(define-fn (sql-put-columns! [tx : (Mut TxState)] [tid : u32] [id : i64]
                             [tags : (Ref (Slice i32 n))] [ivals : (Ref (Slice i64 n))]
                             [fvals : (Ref (Slice f64 n))] [blob : (Ref (Slice u8 blen))]
                             [blen : u64] [offs : (Ref (Slice u64 n))]
                             [lens : (Ref (Slice u64 n))] [n : u64]) -> i32
  (when (> n 64) (return -1))
  (handle
    (let ([cells (array-repeat (bv-cell-null) 64)])
      (load-write-cells! cells tags ivals fvals blen offs lens n)
      (let* ([sz (record-measure! cells n)] [rec (bytes-zeroed (field sz total))])
        (let-view #:mut ([(buf cap) (bytes-mut-slice rec)])
          (record-encode! cells n sz blob blen offs buf cap))
        (tx-put tx tid id rec)
        0))
    [(WriteTooBig) -1]
    [(Corrupt) -1]
    [(Conflict) -2]))

(define-fn (sql-put-kcolumns! [tx : (Mut TxState)] [cid : u32]
                              [pk : (Ref (Slice u8 npk))] [npk : u64]
                              [tags : (Ref (Slice i32 n))] [ivals : (Ref (Slice i64 n))]
                              [fvals : (Ref (Slice f64 n))] [blob : (Ref (Slice u8 blen))]
                              [blen : u64] [offs : (Ref (Slice u64 n))]
                              [lens : (Ref (Slice u64 n))] [n : u64]) -> i32
  (when (or (> n 64) (= npk 0)) (return -1))
  (handle
    (let ([cells (array-repeat (bv-cell-null) 64)])
      (load-write-cells! cells tags ivals fvals blen offs lens n)
      (let* ([sz (record-measure! cells n)] [rec (bytes-zeroed (field sz total))])
        (let-view #:mut ([(buf cap) (bytes-mut-slice rec)])
          (record-encode! cells n sz blob blen offs buf cap))
        (tx-idx-put-val tx cid (bytes-from-slice pk npk) 0 rec)
        0))
    [(WriteTooBig) -1]
    [(Corrupt) -1]
    [(Conflict) -2]))

;; A row of REALs needs no serial-type discovery. With at most 64 columns
;; the header length and all serial types (7) are single-byte varints.
(define-fn (sql-put-reals! [tx : (Mut TxState)] [tid : u32] [key : i64]
                           [values : (Ref (Slice f64 n))] [n : u64]) -> i32
  (when (unlikely (> n 64)) (return -1))
  (let ([rec (bytes-zeroed (+ 1 (* 9 n)))])
    (begin
      (use-view [(buf cap) (bytes-mut-slice rec)])
      (when (!= cap (+ 1 (* 9 n))) (return -1))
      (slice-set! buf 0 (trunc u8 (+! 1 n)))
      (for-index ([i n])
        (slice-set! buf (+! i 1) 7)
        (store-be! u64 buf (+! (+! n 1) (* 8 i))
                   (f64->bits (slice-ref values i)))))
    (handle
      (begin
        (tx-put tx tid key rec)
        0)
      [(Conflict) -2])))
