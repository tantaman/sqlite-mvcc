#lang bedrock

;; Where the columns of a record are. The offset of a column depends on the
;; types of all the columns before it, but the rows of a table mostly share
;; a few headers. Remember what each header means, instead of walking it
;; again for every row and every column.
;;
;; A header is recognized by its first bytes, up to the type of the last
;; requested column. The first byte is the size of the header and each of
;; the others is a whole type, so equal bytes give equal offsets. Headers
;; with longer types, or with more than 15 requested columns, are walked
;; again for each row.
;;
;; A scan starts with one remembered header, so that a small table costs
;; little, and turns to a table of them after a few misses. If most rows
;; still differ, for example in the length of a TEXT, it stops looking.
(require bedrock/std/vec "../common/bytes.rkt" "volcano-expr.rkt")

(provide RecordColumn RecordLayouts record-layouts-new record-layouts-steady? record-locate!
         record-partial record-column record-column-mask record-int
         record-real record-boolean record-cell NO_LAYOUT
         COLUMN_MISSING COLUMN_NULL COLUMN_INT COLUMN_REAL)

(define-const COLUMN_MISSING : u8 0)    ; past the end of the record
(define-const COLUMN_NULL : u8 1)
(define-const COLUMN_INT : u8 2)
(define-const COLUMN_REAL : u8 3)
(define-const COLUMN_BODY : u8 4)       ; TEXT, BLOB and booleans
(define-const COLUMN_EXTENDED : u8 5)
(define-const COLUMN_MALFORMED : u8 6)

;; An INTEGER is the first 64 - shift bits at `off`, less the bias. The
;; types 8 and 9 stand for 0 and 1, so there the value is read from the
;; header itself.
(define-struct RecordColumn #:layout c
  [kind : u8] [shift : u8] [bias : u8] [off : u32] [type : u64])

;; The kind, shift, bias and length of the types below 12, low byte first.
;; Random types would make branches on them expensive.
(define-const TYPE_SHAPES : (Array u32 12)
  (array-make #x00000001 #x01003802 #x02003002 #x03002802 #x04002002 #x06001002
              #x08000002 #x08000003 #x00083802 #x00083802 #x00000004 #x00000001))

;; `end` is the end of the last requested column.
(define-struct RecordHeader #:layout c [first : u64] [second : u64] [end : u64])

;; `columns` holds `slots` remembered layouts, and one for the other rows.
(define-struct RecordLayouts #:layout c
  [mask : u64] [width : u64]            ; requested columns, last one + 1
  [slots : u64] [hits : u64] [misses : u64]
  [headers : (Vec RecordHeader)] [columns : (Vec RecordColumn)])

(define-const MANY_SLOTS : u64 64)
(define-const NO_LAYOUT : u64 #xffffffffffffffff)
(define-const LONG_TYPES : u64 #x8080808080808080)
(define-const EXT_BYTES : u64 #x0b0b0b0b0b0b0b0b)
(define-const LO_BITS : u64 #x0101010101010101)

;; Whether any byte of `w` is serial type 11 (an extended type). All high bits
;; of `w` are already known to be zero.
(define-fn (has-extended? [w : u64]) -> bool #:inline always
  (let ([x (bitxor w EXT_BYTES)])
    (!= (bitand (bitand (- x LO_BITS) (bitnot x)) LONG_TYPES) 0)))

(define-fn (record-layouts-new) -> RecordLayouts
  (RecordLayouts 0 0 0 0 0 (vec-new #:types (RecordHeader)) (vec-new #:types (RecordColumn))))

(define-fn (record-column-mask [column : i32]) -> u64 #:inline always
  (if (and (>= column 0) (< column 64)) (shl 1 (zext u64 column)) 0))

(define-fn (missing-column) -> RecordColumn #:inline always
  (RecordColumn COLUMN_MISSING 0 0 0 0))

(define-fn (layouts-resize! [ls : (Mut RecordLayouts)] [slots : u64]) -> Unit
  (set-field! ls slots slots)
  (set-field! ls hits 0)
  (set-field! ls misses 0)
  (let* ([width (field ls width)] [layouts (+ (min slots 64) 1)] [count (* layouts (min width 64))])
    (with-view #:mut ([headers ls -> headers] [columns ls -> columns])
      (vec-clear! headers)
      (vec-clear! columns)
      (vec-ensure-cap! headers slots)
      (vec-ensure-cap! columns count)
      ;; `end == NO_LAYOUT` can never satisfy `(<= end n)`, so empty slots never match.
      (for-index ([_i slots]) (vec-push! headers (RecordHeader NO_LAYOUT 0 NO_LAYOUT)))
      (for-index ([_i count]) (vec-push! columns (missing-column))))))

(define-fn (layouts-bind! [ls : (Mut RecordLayouts)] [mask : u64]) -> Unit #:inline never
  (let ([width (- 64 (zext u64 (clz mask)))])
    (set-field! ls mask mask)
    (set-field! ls width width)
    (layouts-resize! ls (if (< width 16) 1 0))))

;; Whether remembered layouts are still worth a lookup.
(define-fn (record-layouts-steady? [ls : (Ref RecordLayouts)]) -> bool #:inline always
  (or (> (field ls slots) 0) (= (field ls width) 0)))

(define-fn (header-slot [ls : (Ref RecordLayouts)] [first : u64] [second : u64]) -> u64 #:inline always
  (bitand (shr (* (bitxor first (rotl second 29)) #x9e3779b97f4a7c15) 58) (- (field ls slots) 1)))

;; The first bytes of a record that is shorter than a word.
(define-fn (short-word [rec : (Ref (Slice u8 n))] [n : u64]) -> u64
  #:requires (< n 8)
  (if (>= n 4)
      (bitor (shl (zext u64 (load-be u32 rec 0)) 32)
             (shl (zext u64 (load-be u32 rec (- n 4))) (* (- 8 n) 8)))
      (loop ([i : u64 0] [w : u64 0])
        (if (< i n)
            (recur (+ i 1) (bitor w (shl (zext u64 (slice-ref rec i)) (- 56 (* i 8)))))
            w))))

;; The 8 bytes at `off`, with zeros after the end of the record. An offset
;; outside of the record gives some other bytes of it.
(define-fn (record-word [rec : (Ref (Slice u8 n))] [n : u64] [off : u64]) -> u64 #:inline always
  (if (likely (>= n 8))
      (let ([at (min off (- n 8))])
        (shl (load-be u64 rec at) (bitand (* (- off at) 8) 63)))
      (shl (short-word rec n) (bitand (* off 8) 63))))

(define-fn (record-int [rec : (Ref (Slice u8 n))] [n : u64] [c : RecordColumn]) -> i64 #:inline always
  (- (shr (sext i64 (record-word rec n (zext u64 (field c off)))) (bitand (zext i64 (field c shift)) 63))
     (zext i64 (field c bias))))

;; NaN stands for NULL, as in SQLite. The caller checks for it.
(define-fn (record-real [rec : (Ref (Slice u8 n))] [n : u64] [c : RecordColumn]) -> f64 #:inline always
  (bits->f64 (record-word rec n (zext u64 (field c off)))))

;; Booleans are INTEGERs with a subtype. Returns 0 or 1, or -1 for others.
(define-fn (record-boolean [c : RecordColumn]) -> i64 #:inline always
  (cond
    [(and (= (field c kind) COLUMN_BODY) (= (field c type) 10)) 0]
    [(and (= (field c kind) COLUMN_EXTENDED) (= (field c type) 0)) 1]
    [else -1]))

;; The value of a column, where TEXT and BLOB are offsets into the record. A
;; missing column is NULL, and the caller applies any default.
(define-fn (record-cell [rec : (Ref (Slice u8 n))] [n : u64] [c : RecordColumn]
                        [scratch : (Mut Bytes)]) -> BvCell #:inline always
  (let ([kind (field c kind)] [type (field c type)] [off (zext u64 (field c off))])
    (cond
      [(= kind COLUMN_INT) (bv-cell-int (record-int rec n c))]
      [(= kind COLUMN_REAL) (bv-cell-real (record-real rec n c))]
      [(= kind COLUMN_BODY)
       (let ([len (bv-serial-type-len type)])
         (if (and (<= off n) (<= len (- n off)))
             (bv-decode-body-cell rec n type off len 0 #f scratch)
             (bv-cell-null)))]
      [(= kind COLUMN_EXTENDED)
       (let ([len (bv-ext-serial-type-len type)])
         (if (and (<= off n) (<= len (- n off)))
             (bv-decode-ext-cell rec n type off len 0 #f scratch)
             (bv-cell-null)))]
      [else (bv-cell-null)])))

;; A column whose type ends at `at` in the header, and its value at `body`.
(define-fn (plain-column [type : u64] [at : u64] [body : u64]) -> RecordColumn #:inline always
  (if (< type 12)
      (let* ([shape (array-ref TYPE_SHAPES type)] [bias (trunc u8 (shr shape 16))])
        (RecordColumn (trunc u8 shape) (trunc u8 (shr shape 8)) bias
                      (trunc u32 (if (= bias 0) body at)) type))
      (RecordColumn COLUMN_BODY 0 0 (trunc u32 body) type)))

(define-fn (plain-len [type : u64]) -> u64 #:inline always
  (if (< type 12) (zext u64 (shr (array-ref TYPE_SHAPES type) 24)) (shr (- type 12) 1)))

;; Walk any header into the last layout. Returns how many of the columns are
;; well formed.
(define-fn (walk-columns! [ls : (Mut RecordLayouts)] [base : u64]
                          [rec : (Ref (Slice u8 n))] [n : u64]) -> u64 #:inline always
  (let* ([width (field ls width)] [header (bv-decode-varint rec n 0 n)]
         [size (field header val)] [start (field header next)])
    (when (or (not (field header ok)) (> size n) (> start size) (> n #xffffffff)) (return 0))
    (with-view #:mut ([columns ls -> columns])
      (let-view #:mut ([(xs cap) (vec-mut-slice columns)])
        (loop ([i : u64 0] [hp : u64 start] [body : u64 size])
          #:invariant (and (<= hp size) (<= body n))
          (cond
            [(or (>= i width) (>= (+ base i) cap)) i]
            [(= hp size)
             (slice-set! xs (+ base i) (missing-column))
             (recur (+ i 1) hp body)]
            [else
             (let* ([d (bv-decode-type rec n hp size)]
                    [type (field d val)] [next (field d next)])
               (when (or (not (field d ok)) (> next size)) (return i))
               (if (= type 11)
                   (let* ([e (bv-decode-varint rec n next size)]
                          [ext (field e val)] [after (field e next)]
                          [len (bv-ext-serial-type-len ext)])
                     (when (or (not (field e ok)) (> after size) (> len (- n body))) (return i))
                     ;; The types from 2 to 7 are unassigned, and read as NULL.
                     (slice-set! xs (+ base i)
                                 (RecordColumn (if (and (> ext 1) (< ext 8)) COLUMN_NULL COLUMN_EXTENDED)
                                               0 0 (trunc u32 body) ext))
                     (recur (+ i 1) after (+! body len)))
                   (let ([len (plain-len type)])
                     (when (> len (- n body)) (return i))
                     (slice-set! xs (+ base i) (plain-column type (- next 1) body))
                     (recur (+ i 1) next (+! body len)))))]))))))

;; The layout that the last walk used. After a malformed record it still has
;; the columns before the damage, so that a test on them can reject the row.
(define-fn (record-partial [ls : (Ref RecordLayouts)]) -> u64 #:inline always
  (* (field ls slots) (field ls width)))

(define-fn (record-walk! [ls : (Mut RecordLayouts)] [rec : (Ref (Slice u8 n))] [n : u64]) -> u64
  #:inline never
  (let* ([base (record-partial ls)] [good (walk-columns! ls base rec n)])
    (when (>= good (field ls width)) (return base))
    (let ([width (field ls width)])
      (with-view #:mut ([columns ls -> columns])
        (let-view #:mut ([(xs cap) (vec-mut-slice columns)])
          (for-index ([i (- width good)])
            (let ([at (+ base (+ good i))])
              (when (< at cap) (slice-set! xs at (RecordColumn COLUMN_MALFORMED 0 0 0 0))))))))
    NO_LAYOUT))

;; Walk a header in which every requested type is one byte into the layout
;; `slot`, and return the end of the last value, which bounds all of them.
;; Leaves other headers to record-walk!, which also reports the malformed.
(define-fn (record-fill! [ls : (Mut RecordLayouts)] [slot : u64]
                         [rec : (Ref (Slice u8 n))] [n : u64]) -> u64 #:inline always
  (let* ([width (field ls width)] [base (* slot width)]
         [size (if (> n 0) (zext u64 (slice-ref rec 0)) 0)])
    (when (or (= size 0) (> size n) (> size 127)) (return NO_LAYOUT))
    (with-view #:mut ([columns ls -> columns])
      (let-view #:mut ([(xs cap) (vec-mut-slice columns)])
        (loop ([i : u64 0] [body : u64 size])
          (let ([at (+ i 1)])
            (cond
              [(or (>= i width) (>= (+ base i) cap)) (if (<= body n) body NO_LAYOUT)]
              [(>= at size)
               (slice-set! xs (+ base i) (missing-column))
               (recur at body)]
              [else
               (let ([type (zext u64 (slice-ref rec at))])
                 (if (or (= type 11) (> type 127))
                     NO_LAYOUT
                     (begin
                       (slice-set! xs (+ base i) (plain-column type at body))
                       (recur at (+ body (plain-len type))))))])))))))

;; Headers with longer types cannot be remembered, but count as misses. The
;; table costs about as much to make as it saves in 32 hits or more.
(define-fn (record-miss! [ls : (Mut RecordLayouts)] [first : u64] [second : u64]
                         [wide : bool] [bytes : u64]
                         [rec : (Ref (Slice u8 n))] [n : u64]) -> u64 #:inline never
  (let ([long (or (!= (bitand (bitor first second) LONG_TYPES) 0)
                  (and wide (< n bytes))
                  (has-extended? (bitand first #x00ffffffffffffff))
                  (and wide (has-extended? second)))]
        [misses (+ (field ls misses) 1)])
    (set-field! ls misses misses)
    (cond
      [(> (* misses 4) (+ (field ls hits) 512))
       (layouts-resize! ls 0)
       (return (record-walk! ls rec n))]
      [long (return (record-walk! ls rec n))]
      [(and (= (field ls slots) 1) (> misses 32)) (layouts-resize! ls MANY_SLOTS)]
      [else (void)]))
  (let* ([slot (header-slot ls first second)] [end (record-fill! ls slot rec n)])
    (with-view #:mut ([headers ls -> headers])
      (ignore (vec-set! headers slot
                        (if (= end NO_LAYOUT) (RecordHeader NO_LAYOUT 0 NO_LAYOUT)
                            (RecordHeader first second end)))))
    (if (= end NO_LAYOUT) (record-walk! ls rec n) (* slot (field ls width)))))

;; Find the columns in `mask` and return the index of the first column of
;; their layout, or NO_LAYOUT if the header is malformed. The layout stays
;; valid until the next call. With an empty mask the record is not read.
;; See record-partial for the malformed.
;; Callers that alternate between masks share the layouts of their union.
(define-fn (record-locate! [ls : (Mut RecordLayouts)] [mask : u64]
                           [rec : (Ref (Slice u8 n))] [n : u64]) -> u64 #:inline always
  (when (= mask 0) (return 0))
  (when (unlikely (!= (bitand mask (bitnot (field ls mask))) 0))
    (layouts-bind! ls (bitor mask (field ls mask))))
  (let ([slots (field ls slots)])
    (when (unlikely (= slots 0)) (return (record-walk! ls rec n)))
    (let* ([word (record-word rec n 0)]
           [bytes (min (shr word 56) (+ (field ls width) 1))] ; at most 16
           [wide (> bytes 8)]
           [first (if wide word (bitand word (shl #xffffffffffffffff (bitand (- 64 (* bytes 8)) 63))))]
           [second (if (and wide (>= n bytes))
                       (bitand (record-word rec n 8)
                               (shl #xffffffffffffffff (bitand (- 128 (* bytes 8)) 63)))
                       0)])
      ;; Every cached header was validated as non-long with `end <= n` (`NO_LAYOUT` when empty),
      ;; so an exact match guarantees a valid layout without re-running SWAR checks.
      (if (= slots 1)
          (let ([hit (with-view ([headers ls -> headers])
                       (let-view ([(xs count) (vec-slice headers)])
                         (and (> count 0)
                              (let-view ([h (slice-at xs 0)])
                                (and (= (field h first) first) (= (field h second) second)
                                     (<= (field h end) n))))))])
            (if (likely hit)
                (begin
                  (set-field! ls hits (+ (field ls hits) 1))
                  0)
                (record-miss! ls first second wide bytes rec n)))
          (let* ([slot (header-slot ls first second)]
                 [hit (with-view ([headers ls -> headers])
                        (let-view ([(xs count) (vec-slice headers)])
                          (and (< slot count)
                               (let-view ([h (slice-at xs slot)])
                                 (and (= (field h first) first) (= (field h second) second)
                                      (<= (field h end) n))))))])
            (if (likely hit)
                (begin
                  (set-field! ls hits (+ (field ls hits) 1))
                  (* slot (field ls width)))
                (record-miss! ls first second wide bytes rec n)))))))

;; One column of a located record. Any other column reads as missing.
(define-fn (record-column [ls : (Ref RecordLayouts)] [base : u64] [column : u64]) -> RecordColumn
  #:inline always
  (with-view ([columns ls -> columns])
    (let-view ([(xs count) (vec-slice columns)])
      (if (and (< column (field ls width)) (<= base count) (< column (- count base)))
          (slice-ref xs (+ base column))
          (missing-column)))))
