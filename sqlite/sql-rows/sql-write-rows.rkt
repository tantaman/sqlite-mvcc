#lang bedrock

;; Evaluate VALUES expressions before inserting the first row, and validate
;; every proposed UPDATE before removing old keys. Retain SQLite subtypes
;; for RETURNING and subsequent foreign key actions.
(require bedrock/std/vec "../common/bytes.rkt" "../runtime/volcano-expr.rkt" "../runtime/sql-rows.rkt")

(provide sql-write-view-empty sql-write-view-clear! sql-write-with-cell sql-valid-view-cell?
         SqlWriteRows SqlWriteView WriteCell sql-write-publish! sql-write-publish-as!
         sql-write-rows-new sql-write-rows-value!
         sql-write-rows-end! sql-write-rows-end-pk! sql-write-rows-seal! sql-write-rows-get! sql-write-capture!)

(define-struct WriteCell #:layout c [value : BvCell] [subtype : u8])

(define-struct SqlWriteRows #:layout c
  [width : u64] [expected : u64] [pending : u64] [sealed : bool]
  [values : (Vec WriteCell)] [ids : (Vec i64)] [slab : Bytes]
  [pk-arena : Bytes] [pk-offs : (Vec u64)] [pk-lens : (Vec u64)])

;; Once sealed, the view owns the entire payload buffer. Fetching another
;; row only replaces the inline cells and cannot invalidate byte borrows.
(define-struct SqlWriteView #:layout c
  [slab : Bytes] [id : i64] [width : u64] [cells : (Array WriteCell 64)] [pk : Bytes])

(define-fn (sql-write-view-empty) -> SqlWriteView
  (SqlWriteView (bytes-empty) 0 0 (array-repeat (WriteCell (bv-cell-null) 0) 64) (bytes-empty)))

(define-fn (sql-write-view-clear! [view : (Mut SqlWriteView)]) -> Unit
  (set-field! view slab (bytes-empty))
  (set-field! view pk (bytes-empty))
  (set-field! view width 0))

;; A source cell always uses slab 0. Assigned and default byte values
;; use slab 2. Validate the span before lending it to the consumer.
(define-fn (sql-write-with-cell [v : BvCell] [slab : (Ref Bytes)]
                               [f : (Fn ([data : (Ref (Slice u8 n))] [n : u64]) -> i32)]) -> i32
  (let* ([tag (field v tag)] [payload (or (= tag 3) (= tag 4))]
         [off : u64 (if payload (field v off) 0)] [len : u64 (if payload (field v len) 0)])
    (let-view ([(s n) (bytes-slice slab)])
      (if (and (<= off n) (<= len (- n off)))
          (let-view ([part (sub-slice s off len)]) (f part len))
          -11))))

(define-fn (sql-valid-view-cell? [v : BvCell] [size : u64]) -> bool
  #:inline always
  (let ([tag (field v tag)] [off (field v off)])
    (and (>= tag 1) (<= tag 5)
         (or (and (!= tag 3) (!= tag 4))
             (and (= (field v slab-id) 0) (< off size) (< (field v len) (- size off)))))))

(define-fn (sql-write-publish! [view : (Mut SqlWriteView)] [row : (Mut BvRowBuf)]) -> bool
  (let ([types (array-repeat (trunc u8 0) 64)]) (sql-write-publish-as! view row types 0)))

;; Only a row whose complete payload is in one slab can be published.
;; Normalize the snapshot to slab 0 while leaving the source tags intact.
(define-fn (sql-write-publish-as! [view : (Mut SqlWriteView)] [row : (Mut BvRowBuf)]
                                  [types : (Ref (Array u8 64))] [slab-id : u8]) -> bool
  (let ([width (bv-rowbuf-ncols row)] [size (bytes-len (field row slab))])
    (when (or (field row uses-pinned) (> width 64)) (return #f))
    (for-index ([i width])
      (let* ([v (bv-rowbuf-get row i)] [tag (field v tag)] [off (field v off)] [len (field v len)]
             [t (array-ref types i)] [sub (if (!= t 0) t (field v subtype))])
        (when (and (or (= tag 3) (= tag 4))
                   (or (!= (field v slab-id) slab-id) (>= off size) (>= len (- size off))))
          (return #f))
        (set-field! v slab-id 0)
        (set-field! v subtype sub)
        (array-set! (field view cells) i (WriteCell v sub))))
    (set-field! view id (field row rowid))
    (set-field! view width width)
    (bytes-clear! (field view pk))
    (with-view ([rpk row -> pk])
      (when (> (bytes-len rpk) 0)
        (bytes-append! (field view pk) rpk)))
    ;; Swap two private slabs. A paused expression borrows its old values
    ;; from the view while newly assigned values go into the row slab.
    (bytes-clear! (field view slab))
    (swap! (field view slab) (field row slab))
    #t))

(define-fn (sql-write-rows-new [width : u64] [expected : u64]) -> SqlWriteRows
  (let* ([n (if (and (> width 0) (<= width 64) (<= expected #x03ffffffffffffff))
                width 0)]
         [hint (if (= n 0) 0 (min expected 65536))])
    (SqlWriteRows n expected 0 #f
      (vec-with-cap #:types (WriteCell) (min (* hint n) 65536))
      (vec-with-cap #:types (i64) hint) (bytes-empty)
      (bytes-empty) (vec-with-cap #:types (u64) hint) (vec-with-cap #:types (u64) hint))))

(define-fn (sql-write-rows-value! [rows : (Mut SqlWriteRows)] [tag : i32] [subtype : u8]
                                  [i : i64] [f : f64] [data : (Ref (Slice u8 n))] [n : u64]) -> bool
  (let ([p (field rows pending)])
    (when (or (field rows sealed) (>= p (field rows width)) (< tag 1) (> tag 5)
              (>= (vec-len (field rows ids)) (field rows expected)))
      (return #f))
    (let ([cell (sql-copy-cell! (field rows slab) tag i f data n)])
      (set-field! cell subtype subtype)
      (vec-push! (field rows values) (WriteCell cell subtype)))
    (set-field! rows pending (+ p 1))
    #t))

(define-fn (sql-write-rows-end-pk! [rows : (Mut SqlWriteRows)] [id : i64]
                                   [pk : (Ref Bytes)]) -> bool
  (when (or (field rows sealed) (= (field rows width) 0)
            (!= (field rows pending) (field rows width)))
    (return #f))
  (let ([off (bytes-len (field rows pk-arena))]
        [len (bytes-len pk)])
    (when (> len 0)
      (bytes-append! (field rows pk-arena) pk))
    (vec-push! (field rows pk-offs) off)
    (vec-push! (field rows pk-lens) len))
  (vec-push! (field rows ids) id)
  (set-field! rows pending 0)
  #t)

(define-fn (sql-write-rows-end! [rows : (Mut SqlWriteRows)] [id : i64]) -> bool
  (let ([empty (bytes-empty)])
    (sql-write-rows-end-pk! rows id empty)))

;; Scans discover the count as they run. Copy each decoded payload slab
;; once and rebase its cells, preserving the trailing NUL for borrowed Val
;; views. Only complete, privately decoded rows may extend this snapshot.
(define-fn (sql-write-capture! [rows : (Mut SqlWriteRows)] [row : (Ref BvRowBuf)]) -> bool
  (let ([width (field rows width)] [count (field rows expected)])
    (when (or (field rows sealed) (field row uses-pinned) (!= (field rows pending) 0)
              (= width 0) (> width 64) (>= count #x03ffffffffffffff)
              (!= count (vec-len (field rows ids))))
      (return #f))
    (use-view [(src n) (vec-slice (field row cells))])
    (let ([base (bytes-len (field rows slab))] [size (bytes-len (field row slab))])
      (when (or (!= n width) (> size (- #xffffffffffffffff base)))
        (return #f))
      (for-index ([j n])
        (let* ([cell (slice-ref src j)] [tag (field cell tag)]
               [off (field cell off)] [len (field cell len)]
               [text (or (= tag 3) (= tag 4))])
          (when (and text (or (!= (field cell slab-id) 0) (>= off size) (>= len (- size off))))
            (return #f))
          (when text (set-field! cell off (+ base off)))
          (vec-push! (field rows values) (WriteCell cell (field cell subtype)))))
      (bytes-append! (field rows slab) (field row slab)))
    (let ([pk-off (bytes-len (field rows pk-arena))]
          [pk-len (with-view ([rpk row -> pk]) (bytes-len rpk))])
      (when (> pk-len 0)
        (with-view ([rpk row -> pk]) (bytes-append! (field rows pk-arena) rpk)))
      (vec-push! (field rows pk-offs) pk-off)
      (vec-push! (field rows pk-lens) pk-len))
    (vec-push! (field rows ids) (field row rowid))
    (set-field! rows expected (+! count 1))
    #t))

(define-fn (sql-write-rows-seal! [rows : (Mut SqlWriteRows)] [view : (Mut SqlWriteView)]) -> bool
  (let ([width (field rows width)] [expected (field rows expected)])
    (when (or (field rows sealed) (!= (field rows pending) 0)
              (= width 0) (> width 64)
              (!= (vec-len (field rows ids)) expected)
              (!= (vec-len (field rows pk-offs)) expected)
              (!= (vec-len (field rows pk-lens)) expected)
              (!= (vec-len (field rows values)) (* width expected)))
      (return #f))
    (set-field! view slab (replace-field! rows slab (bytes-empty)))
    (bytes-clear! (field view pk))
    (set-field! view width width)
    (set-field! rows sealed #t)
    #t))

(define-fn (sql-write-rows-get! [rows : (Ref SqlWriteRows)] [r : u64]
                                [view : (Mut SqlWriteView)]) -> bool
  (let ([width (field rows width)] [bytes (bytes-len (field view slab))])
    (when (or (not (field rows sealed)) (>= r (field rows expected))
              (> r #x03ffffffffffffff) (= width 0) (> width 64) (!= (field view width) width))
      (return #f))
    (use-view [(ids nr) (vec-slice (field rows ids))]
              [(offs no) (vec-slice (field rows pk-offs))]
              [(lens nl) (vec-slice (field rows pk-lens))]
              [(src n) (vec-slice (field rows values))])
    (let ([start (* r width)])
      (when (or (>= r nr) (>= r no) (>= r nl) (> start n) (> width (- n start)))
        (return #f))
      (set-field! view id (slice-ref ids r))
      (bytes-clear! (field view pk))
      (let ([po (slice-ref offs r)] [pl (slice-ref lens r)])
        (when (> pl 0)
          (with-view ([arena rows -> pk-arena])
            (let-view ([(ps pn) (bytes-slice arena)])
              (unless (and (<= po pn) (<= pl (- pn po))) (return #f))
              (let-view ([part (sub-slice ps po pl)])
                (bytes-append-slice! (field view pk) part pl))))))
      (for-index ([i width])
        (let ([item (slice-ref src (+! start i))])
          (unless (sql-valid-view-cell? (field item value) bytes)
            (return #f))
          (array-set! (field view cells) i item)))
      #t)))
