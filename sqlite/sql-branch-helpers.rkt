#lang bedrock

;; Pure Branching, Diff JSON Encoding, 3-Way Merge Hash Index & Conflict Classification
;; (`sqlite/sql-branch-helpers.rkt`).
;;
;; Migrated from `sqlite/engine/branch.brk` into safe `#lang bedrock`.
;; Only static `.rodata` C-string pointer returns use `unsafe` (`slice-as-ptr`).

(require (for-syntax racket/base)
         bedrock/unsafe
         bedrock/std/vec
         bedrock/std/bytes-sugar
         "bytes.rkt"
         "decimal.rkt"
         "sql-cell.rkt"
         "sql-text.rkt"
         "ext-syntax.rkt"
         "ext-values.rkt")

(provide BrJsonBuf
         BrOursIndex
         br-rc-to-code
         br-rc-to-msg
         br-diff-kind-name
         br-tvf-estimated-ncols
         br-json-new
         br-json-push-field!
         br-json-finish!
         br-ours-new
         br-ours-add-item!
         br-ours-probe
         br-ours-row-convergent?
         br-ours-classify-item!)

;; Compile-time NUL-terminated static `.rodata` string literal helper.
(define-syntax (define-br-cstr stx)
  (syntax-case stx ()
    [(_ name str-lit)
     (let* ([s (syntax-e #'str-lit)]
            [bs (bytes->list (string->bytes/utf-8 s))]
            [n (+ (length bs) 1)])
       (with-syntax ([len n]
                     [(b ...) bs])
         #'(define-const name : (Array u8 len) (array-make b ... 0))))]))

(define-br-cstr BR_MSG_NOT_FOUND   "branch or snapshot not found")
(define-br-cstr BR_MSG_EXISTS      "branch or snapshot already exists")
(define-br-cstr BR_MSG_CONFLICT    "conflict (branch diverged or currently active)")
(define-br-cstr BR_MSG_INVALID     "invalid branch or snapshot name")
(define-br-cstr BR_MSG_CORRUPT     "corrupt branch metadata")
(define-br-cstr BR_MSG_FAILED      "branch operation failed")

(define-br-cstr BR_KIND_TABLE_ADD    "table_add")
(define-br-cstr BR_KIND_TABLE_DROP   "table_drop")
(define-br-cstr BR_KIND_TABLE_SCHEMA "table_schema")
(define-br-cstr BR_KIND_INDEX_ADD    "index_add")
(define-br-cstr BR_KIND_INDEX_DROP   "index_drop")
(define-br-cstr BR_KIND_INSERT       "insert")
(define-br-cstr BR_KIND_DELETE       "delete")
(define-br-cstr BR_KIND_UPDATE       "update")
(define-br-cstr BR_KIND_UNKNOWN      "unknown")

(define-const BR_SQLITE_OK : i32 0)
(define-const BR_SQLITE_ERROR : i32 1)
(define-const BR_SQLITE_CORRUPT : i32 11)
(define-const BR_SQLITE_CONSTRAINT : i32 19)
(define-const BR_SQLITE_MISUSE : i32 21)

(define-const BR_MERGE_ABORT : i32 0)
(define-const BR_MERGE_THEIRS : i32 2)

(define-fn (br-rc-to-code [rc : i32]) -> i32
  (switch rc
    [0  BR_SQLITE_OK]
    [-3 BR_SQLITE_ERROR]
    [-4 BR_SQLITE_CONSTRAINT]
    [-2 BR_SQLITE_CONSTRAINT]
    [-5 BR_SQLITE_MISUSE]
    [-6 BR_SQLITE_CORRUPT]
    [else BR_SQLITE_ERROR]))

(define-fn (br-rc-to-msg [rc : i32]) -> (Ptr u8)
  (switch rc
    [-3 (let-view ([s (array-slice BR_MSG_NOT_FOUND)]) (unsafe (slice-as-ptr s)))]
    [-4 (let-view ([s (array-slice BR_MSG_EXISTS)])    (unsafe (slice-as-ptr s)))]
    [-2 (let-view ([s (array-slice BR_MSG_CONFLICT)])  (unsafe (slice-as-ptr s)))]
    [-5 (let-view ([s (array-slice BR_MSG_INVALID)])   (unsafe (slice-as-ptr s)))]
    [-6 (let-view ([s (array-slice BR_MSG_CORRUPT)])   (unsafe (slice-as-ptr s)))]
    [else (let-view ([s (array-slice BR_MSG_FAILED)])  (unsafe (slice-as-ptr s)))]))

(define-fn (br-diff-kind-name [kind : i32]) -> (Ptr u8)
  (switch kind
    [1 (let-view ([s (array-slice BR_KIND_TABLE_ADD)])    (unsafe (slice-as-ptr s)))]
    [2 (let-view ([s (array-slice BR_KIND_TABLE_DROP)])   (unsafe (slice-as-ptr s)))]
    [3 (let-view ([s (array-slice BR_KIND_TABLE_SCHEMA)]) (unsafe (slice-as-ptr s)))]
    [4 (let-view ([s (array-slice BR_KIND_INDEX_ADD)])    (unsafe (slice-as-ptr s)))]
    [5 (let-view ([s (array-slice BR_KIND_INDEX_DROP)])   (unsafe (slice-as-ptr s)))]
    [6 (let-view ([s (array-slice BR_KIND_INSERT)])       (unsafe (slice-as-ptr s)))]
    [7 (let-view ([s (array-slice BR_KIND_DELETE)])       (unsafe (slice-as-ptr s)))]
    [8 (let-view ([s (array-slice BR_KIND_UPDATE)])       (unsafe (slice-as-ptr s)))]
    [else (let-view ([s (array-slice BR_KIND_UNKNOWN)])   (unsafe (slice-as-ptr s)))]))

(define-fn (br-eq-ci-lit? [s : (Ref (Slice u8 n))] [n : u64] [lit : (Ref Bytes)]) -> bool #:inline always
  (let-view ([(lb ln) (bytes-slice lit)])
    (and (= n ln)
         (let-view ([sa (sub-slice s 0 n)] [sb (sub-slice lb 0 n)])
           (= (slice-cmp-nocase sa sb n) 0)))))

(define-fn (br-tvf-estimated-ncols [name : (Ref (Slice u8 n))] [n : u64]) -> i32
  (cond
    [(br-eq-ci-lit? name n (bytes-lit "db_branches")) 7]
    [(br-eq-ci-lit? name n (bytes-lit "db_snapshots")) 4]
    [(br-eq-ci-lit? name n (bytes-lit "branch_diff")) 5]
    [(br-eq-ci-lit? name n (bytes-lit "branch_merge_preview")) 6]
    [else 0]))

;; ============================================================================
;; JSON Row Builder (`BrJsonBuf`) for `branch_diff` & `branch_merge_preview`
;; ============================================================================

(define-struct BrJsonBuf
  [buf : Bytes])

(define-fn (br-hex-char [n : u8]) -> u8 #:inline always
  (if (< n 10) (+ n 48) (+ (- n 10) 97)))

(define-fn (br-push-json-str! [b : (Mut Bytes)] [s : (Ref (Slice u8 n))] [n : u64]) -> Unit
  (bytes-push! b 34)
  (loop ([i : u64 0]) #:invariant (<= i n)
    (when (< i n)
      (let ([c (slice-ref s i)])
        (switch c
          [34 (put-lit! b "\\\"")]
          [92 (put-lit! b "\\\\")]
          [10 (put-lit! b "\\n")]
          [13 (put-lit! b "\\r")]
          [9  (put-lit! b "\\t")]
          [8  (put-lit! b "\\b")]
          [12 (put-lit! b "\\f")]
          [else
           (if (< c 32)
               (begin
                 (put-lit! b "\\u00")
                 (bytes-push! b (br-hex-char (shr c 4)))
                 (bytes-push! b (br-hex-char (bitand c 15))))
               (bytes-push! b c))]))
      (recur (+ i 1))))
  (bytes-push! b 34))

(define-fn (br-push-val-json! [b : (Mut Bytes)] [v : (Ref SqlResultCell)]) -> Unit
  (switch (field v tag)
    [5 (put-lit! b "null")]
    [1
     (let* ([tmp : (Array u8 32) (array-repeat 0 32)]
            [ln (let-view #:mut ([dst (array-slice tmp)])
                  (decimal-format-int! (field v i) dst 32))]
            [k (min ln 32)])
       (when (> k 0)
         (let-view ([all (array-slice tmp)] [sub (sub-slice all 0 k)])
           (bytes-append-slice! b sub k))))]
    [2
     (let ([bits (f64->bits (field v f))])
       (if (= (bitand bits #x7ff0000000000000) #x7ff0000000000000)
           (put-lit! b "null")
           (let* ([tmp : (Array u8 64) (array-repeat 0 64)]
                  [ln (let-view #:mut ([dst (array-slice tmp)])
                        (decimal-format-real! (field v f) dst 64 #f))]
                  [k (min ln 64)])
             (when (> k 0)
               (let-view ([all (array-slice tmp)] [sub (sub-slice all 0 k)])
                 (bytes-append-slice! b sub k))))))]
    [3
     (let-view ([(s n) (sql-cell-bytes v)])
       (br-push-json-str! b s n))]
    [else
     (let-view ([(s n) (sql-cell-bytes v)])
       (let ([tag (bytes-lit "<blob:")])
         (ext-uint! tag n 1)
         (put-lit! tag "B>")
         (let-view ([(ts tn) (bytes-slice tag)])
           (br-push-json-str! b ts tn))))]))

(define-fn (br-json-new) -> BrJsonBuf
  (let ([b (bytes-with-cap 64)])
    (bytes-push! b 123) ;; '{'
    (BrJsonBuf b)))

(define-fn (br-json-push-field! [jb : (Mut BrJsonBuf)]
                                [col-name : (Ref (Slice u8 cn))] [cn : u64]
                                [v : (Ref SqlResultCell)] [first? : bool]) -> Unit
  (with-view #:mut ([b jb -> buf])
    (when (not first?) (bytes-push! b 44)) ;; ','
    (br-push-json-str! b col-name cn)
    (bytes-push! b 58) ;; ':'
    (br-push-val-json! b v)))

(define-fn (br-json-finish! [jb : (Mut BrJsonBuf)] [out : (Mut SqlResultCell)]) -> Unit
  (with-view #:mut ([b jb -> buf])
    (bytes-push! b 125) ;; '}'
    (mut-set! out (sql-result-buffer 3 0 (replace-field! b data (vec-new #:types (u8)))))))

;; ============================================================================
;; 3-Way Merge Hash Index (`BrOursIndex`) & Conflict Classification
;; ============================================================================

(define-struct BrOursItem
  [kind    : i32]
  [rowid   : i64]
  [ext-idx : u64]
  [name    : Bytes]
  [new-buf : Bytes]
  [pk-buf  : Bytes])

(define-struct BrOursHashSlot
  [used    : bool]
  [is-ddl  : bool]
  [item-id : u64]
  [rowid   : i64]
  [hash    : u64])

(define-struct BrOursIndex
  [items : (Vec BrOursItem)]
  [slots : (Vec BrOursHashSlot)]
  [cap   : u64])

(define-fn (br-item-is-row? [kind : i32]) -> bool #:inline always
  (or (= kind 6) (= kind 7) (= kind 8)))

(define-fn (br-bytes-eq-exact? [a : (Ref (Slice u8 na))] [na : u64]
                               [b : (Ref (Slice u8 nb))] [nb : u64]) -> bool
  (if (!= na nb)
      #f
      (loop ([i : u64 0]) #:invariant (<= i na)
        (if (>= i na)
            #t
            (if (!= (slice-ref a i) (slice-ref b i))
                #f
                (recur (+ i 1)))))))

;; FNV-1a case-insensitive hash over `(name, rowid|pk, is-ddl)`
(define-fn (br-merge-key-hash [name : (Ref (Slice u8 n))] [n : u64]
                              [rowid : i64]
                              [pk : (Ref (Slice u8 pk-len))] [pk-len : u64]
                              [is-ddl : bool]) -> u64
  (let ([h0 (loop ([i : u64 0] [h : u64 #xCBF29CE484222325]) #:invariant (<= i n)
              (if (>= i n)
                  h
                  (let ([c (ascii-lower-byte (slice-ref name i))])
                    (recur (+ i 1) (* (bitxor h (zext u64 c)) #x100000001B3)))))])
    (let* ([h1 (if (and (not is-ddl) (> pk-len 0))
                   (let ([htag (* (bitxor h0 #x55) #x100000001B3)])
                     (loop ([i : u64 0] [h : u64 htag]) #:invariant (<= i pk-len)
                       (if (>= i pk-len)
                           h
                           (recur (+ i 1) (* (bitxor h (zext u64 (slice-ref pk i))) #x100000001B3)))))
                   (* (bitxor h0 (zext u64 rowid)) #x100000001B3))]
           [h2 (* (bitxor h1 (if is-ddl 1 0)) #x100000001B3)])
      h2)))

(define-fn (br-pow2-cap [n-items : u64]) -> u64
  (let ([need (+ (* n-items 2) 2)])
    (loop ([c : u64 16])
      (if (or (>= c need) (>= c #x40000000))
          c
          (recur (* c 2))))))

(define-fn (br-ours-new [n-ours : u64]) -> BrOursIndex
  (let* ([cap (br-pow2-cap n-ours)]
         [slots (vec-with-cap #:types (BrOursHashSlot) cap)])
    (loop ([i : u64 0]) #:invariant (<= i cap)
      (when (< i cap)
        (vec-push! slots (BrOursHashSlot #f #f 0 0 0))
        (recur (+ i 1))))
    (BrOursIndex (vec-with-cap #:types (BrOursItem) n-ours) slots cap)))

(define-fn (br-slots-insert! [slots : (Mut (Vec BrOursHashSlot))] [cap : u64]
                             [is-ddl : bool] [item-id : u64] [rowid : i64] [h : u64]) -> Unit
  (when (= cap 0) (return))
  (let-view #:mut ([(sl slen) (vec-mut-slice slots)])
    (when (!= slen cap) (return))
    (let ([mask (- cap 1)])
      (loop ([step : u64 0] [pos : u64 (bitand h mask)]) #:invariant (<= step cap)
        (when (and (< step cap) (< pos cap))
          (let ([cur (slice-ref sl pos)])
            (if (not (field cur used))
                (slice-set! sl pos (BrOursHashSlot #t is-ddl item-id rowid h))
                (recur (+ step 1) (bitand (+ pos 1) mask)))))))))

(define-fn (br-ours-add-item! [ht : (Mut BrOursIndex)]
                              [kind : i32] [rowid : i64]
                              [name : (Ref (Slice u8 nlen))] [nlen : u64]
                              [new-buf : (Ref (Slice u8 new-len))] [new-len : u64]
                              [pk : (Ref (Slice u8 pk-len))] [pk-len : u64]
                              [ext-idx : u64]) -> Unit
  (let* ([is-ddl (not (br-item-is-row? kind))]
         [h (br-merge-key-hash name nlen rowid pk pk-len is-ddl)]
         [nb (bytes-from-slice name nlen)]
         [vb (bytes-from-slice new-buf new-len)]
         [pb (bytes-from-slice pk pk-len)]
         [item-id (with-view ([its ht -> items]) (vec-len its))]
         [cap (field ht cap)])
    (with-view #:mut ([its ht -> items])
      (vec-push! its (BrOursItem kind rowid ext-idx nb vb pb)))
    (with-view #:mut ([sls ht -> slots])
      (br-slots-insert! sls cap is-ddl item-id rowid h))))

(define-fn (br-ours-probe-item-id [ht : (Ref BrOursIndex)]
                                  [name : (Ref (Slice u8 nlen))] [nlen : u64]
                                  [rowid : i64]
                                  [pk : (Ref (Slice u8 pk-len))] [pk-len : u64]
                                  [is-ddl : bool]) -> i64
  (let ([cap (field ht cap)])
    (when (= cap 0) (return -1))
    (let ([h (br-merge-key-hash name nlen rowid pk pk-len is-ddl)]
          [mask (- cap 1)])
      (with-view ([sls ht -> slots] [its ht -> items])
        (let-view ([(sl slen) (vec-slice sls)]
                   [(it itlen) (vec-slice its)])
          (when (!= slen cap) (return -1))
          (loop ([step : u64 0] [pos : u64 (bitand h mask)]) #:invariant (<= step cap)
            (if (or (>= step cap) (>= pos cap))
                -1
                (let ([s (slice-ref sl pos)])
                  (if (not (field s used))
                      -1
                      (let* ([iid (field s item-id)]
                             [matched
                              (and (= (field s hash) h)
                                   (= (field s is-ddl) is-ddl)
                                   (< iid itlen)
                                   (let-view ([oe (slice-at it iid)])
                                     (and (with-view ([oname oe -> name])
                                            (let-view ([(os on) (bytes-slice oname)])
                                              (and (= on nlen)
                                                   (let-view ([sa (sub-slice os 0 on)]
                                                              [sb (sub-slice name 0 on)])
                                                     (= (slice-cmp-nocase sa sb on) 0)))))
                                          (cond
                                            [is-ddl #t]
                                            [(> pk-len 0)
                                             (with-view ([opk oe -> pk-buf])
                                               (let-view ([(ps pn) (bytes-slice opk)])
                                                 (and (= pn pk-len)
                                                      (br-bytes-eq-exact? ps pn pk pk-len))))]
                                            [else
                                             (and (= (with-view ([opk oe -> pk-buf]) (bytes-len opk)) 0)
                                                  (= (field s rowid) rowid))]))))])
                        (if matched
                            (sext i64 iid)
                            (recur (+ step 1) (bitand (+ pos 1) mask)))))))))))))

;; Returns stored external `ours` array index >= 0, or -1 if absent.
(define-fn (br-ours-probe [ht : (Ref BrOursIndex)]
                          [name : (Ref (Slice u8 nlen))] [nlen : u64]
                          [rowid : i64]
                          [pk : (Ref (Slice u8 pk-len))] [pk-len : u64]
                          [is-ddl : bool]) -> i64
  (let ([iid (br-ours-probe-item-id ht name nlen rowid pk pk-len is-ddl)])
    (if (< iid 0)
        -1
        (with-view ([its ht -> items])
          (let-view ([(it itlen) (vec-slice its)])
            (let ([u (zext u64 iid)])
              (if (< u itlen)
                  (let-view ([oe (slice-at it u)])
                    (sext i64 (field oe ext-idx)))
                  -1)))))))

(define-fn (br-ours-row-convergent? [okind : i32] [obuf : (Ref (Slice u8 olen))] [olen : u64]
                                    [tkind : i32] [tbuf : (Ref (Slice u8 tlen))] [tlen : u64]) -> bool
  (cond
    [(and (= okind 7) (= tkind 7)) #t]
    [(and (or (= okind 6) (= okind 8))
          (or (= tkind 6) (= tkind 8))
          (br-bytes-eq-exact? obuf olen tbuf tlen))
     #t]
    [else #f]))

(define-fn (br-append-i64! [dst : (Mut Bytes)] [v : i64]) -> Unit
  (when (< v 0) (bytes-push! dst 45))
  (ext-uint! dst (ext-mag v) 1))

;; Classify one `theirs` diff item against `ht` (`ours`) under `policy`.
;; Returns 0 on success (sets `out-action` to 1..4 and `out-conflict`),
;; or -1 if `policy == MERGE_CONFLICT_ABORT` hit a conflict (message in `err`).
(define-fn (br-ours-classify-item! [ht : (Ref BrOursIndex)]
                                   [tkind : i32] [trowid : i64]
                                   [tname : (Ref (Slice u8 tnlen))] [tnlen : u64]
                                   [tnew : (Ref (Slice u8 tnew-len))] [tnew-len : u64]
                                   [tpk : (Ref (Slice u8 tpk-len))] [tpk-len : u64]
                                   [policy : i32]
                                   [src : (Ref (Slice u8 slen))] [slen : u64]
                                   [tgt : (Ref (Slice u8 dlen))] [dlen : u64]
                                   [out-action : (Mut i32)] [out-conflict : (Mut bool)]
                                   [err : (Mut (Slice u8 ecap))] [ecap : u64]) -> i32
  (mut-set! out-conflict #f)
  (let* ([is-row (br-item-is-row? tkind)]
         [oiid (br-ours-probe-item-id ht tname tnlen trowid tpk tpk-len (not is-row))])
    (if is-row
        ;; Row entry: first check if `ours` dropped this table!
        (let* ([drop-iid (let-view ([epk (sub-slice tpk 0 0)])
                           (br-ours-probe-item-id ht tname tnlen 0 epk 0 #t))]
               [ours-dropped
                (and (>= drop-iid 0)
                     (with-view ([its ht -> items])
                       (let-view ([(it itlen) (vec-slice its)])
                         (let ([u (zext u64 drop-iid)])
                           (and (< u itlen)
                                (let-view ([de (slice-at it u)])
                                  (= (field de kind) 2)))))))])
          (cond
            [ours-dropped
             (mut-set! out-conflict #t)
             (when (= policy BR_MERGE_ABORT)
               (let ([msg (bytes-lit "merge conflict: table '")])
                 (bytes-append-slice! msg tname tnlen)
                 (put-lit! msg "' dropped on '")
                 (bytes-append-slice! msg tgt dlen)
                 (put-lit! msg "' but modified on '")
                 (bytes-append-slice! msg src slen)
                 (put-lit! msg "' (rowid ")
                 (br-append-i64! msg trowid)
                 (put-lit! msg ")")
                 (return (ext-error! err ecap msg))))
             (mut-set! out-action 3)
             0]
            [(< oiid 0)
             (mut-set! out-action 1)
             0]
            [else
             (let ([conv
                    (with-view ([its ht -> items])
                      (let-view ([(it itlen) (vec-slice its)])
                        (let ([u (zext u64 oiid)])
                          (and (< u itlen)
                               (let-view ([oe (slice-at it u)])
                                 (with-view ([ob oe -> new-buf])
                                   (let-view ([(os on) (bytes-slice ob)])
                                     (br-ours-row-convergent? (field oe kind) os on tkind tnew tnew-len))))))))])
               (if conv
                   (begin (mut-set! out-action 2) 0)
                   (begin
                     (mut-set! out-conflict #t)
                     (when (= policy BR_MERGE_ABORT)
                       (let ([msg (bytes-lit "merge conflict on table '")])
                         (bytes-append-slice! msg tname tnlen)
                         (put-lit! msg "' rowid ")
                         (br-append-i64! msg trowid)
                         (return (ext-error! err ecap msg))))
                     (mut-set! out-action (if (= policy BR_MERGE_THEIRS) 4 3))
                     0)))]))
        ;; DDL entry
        (let ([ours-mod-dropped
               (and (= tkind 2) (> tnlen 0)
                    (with-view ([its ht -> items])
                      (let-view ([(it itlen) (vec-slice its)])
                        (loop ([i : u64 0]) #:invariant (<= i itlen)
                          (if (>= i itlen)
                              #f
                              (let ([hit (let-view ([oe (slice-at it i)])
                                           (and (br-item-is-row? (field oe kind))
                                                (with-view ([onm oe -> name])
                                                  (let-view ([(os on) (bytes-slice onm)])
                                                    (and (= on tnlen)
                                                         (let-view ([sa (sub-slice os 0 on)]
                                                                    [sb (sub-slice tname 0 on)])
                                                           (= (slice-cmp-nocase sa sb on) 0)))))))])
                                (if hit #t (recur (+ i 1)))))))))])
          (cond
            [ours-mod-dropped
             (mut-set! out-conflict #t)
             (when (= policy BR_MERGE_ABORT)
               (let ([msg (bytes-lit "merge conflict: table '")])
                 (bytes-append-slice! msg tname tnlen)
                 (put-lit! msg "' modified on '")
                 (bytes-append-slice! msg tgt dlen)
                 (put-lit! msg "' but dropped on '")
                 (bytes-append-slice! msg src slen)
                 (put-lit! msg "'")
                 (return (ext-error! err ecap msg))))
             (mut-set! out-action (if (= policy BR_MERGE_THEIRS) 4 3))
             0]
            [(< oiid 0)
             (mut-set! out-action 1)
             0]
            [else
             (let ([conv
                    (with-view ([its ht -> items])
                      (let-view ([(it itlen) (vec-slice its)])
                        (let ([u (zext u64 oiid)])
                          (and (< u itlen)
                               (let-view ([oe (slice-at it u)])
                                 (and (= (field oe kind) tkind)
                                      (with-view ([ob oe -> new-buf])
                                        (let-view ([(os on) (bytes-slice ob)])
                                          (br-bytes-eq-exact? os on tnew tnew-len)))))))))])
               (if conv
                   (begin (mut-set! out-action 2) 0)
                   (begin
                     (mut-set! out-conflict #t)
                     (when (= policy BR_MERGE_ABORT)
                       (let ([msg (bytes-lit "merge schema conflict on '")])
                         (bytes-append-slice! msg tname tnlen)
                         (put-lit! msg "'")
                         (return (ext-error! err ecap msg))))
                     (mut-set! out-action (if (= policy BR_MERGE_THEIRS) 4 3))
                     0)))])))))
