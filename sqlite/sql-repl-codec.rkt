#lang bedrock

;; Safe, Z3-verified logical replication wire codec, SQLite binary record
;; encoder/decoder, schema cache, DDL/row event parsers, and scan buffer.
;;
;; Zero unsafe blocks: every slice read/write, varint, big-endian decode,
;; schema/DDL parser, and SQL column extractor is statically verified by
;; Bedrock's QF_BV Z3 checker.

(require bedrock/std/vec
         bedrock/std/cstring
         bedrock/std/optional-box
         bedrock/std/bytes-sugar
         "bytes.rkt"
         "crc32.rkt"
         "format.rkt"
         "repl-format.rkt"
         "sql-cell.rkt"
         "sql-table.rkt"
         "sql-index.rkt"
         "sql-catalog.rkt")

(provide SqlReplVal
         SqlReplColDef
         SqlReplIndexCol
         SqlReplSchema
         SqlReplSchemaCache
         SqlReplDdlEvent
         SqlReplRowFrame
         SqlReplDecodedRow
         SqlReplRawRow
         SqlReplScanList
         SqlReplBatch
         ;; Storage comparison & FNV-1a
         repl-same-storage-cell?
         repl-fnv1a-63
         ;; Binary framing helpers (slice-based, zero-copy)
         repl-append-rec-slice!
         repl-append-row-slices!
         repl-batch-wrap-slice
         repl-collect-epochs-slice!
         repl-slot-encode-slice
         repl-slot-decode-slice
         repl-progress-encode-slice
         ;; SQLite 3 binary record encoder & untrusted decoder
         repl-encode-cells-record!
         repl-validate-raw-record
         repl-decode-raw-record
         ;; Structured TableSchema & DDL binary encoders
         repl-encode-table-schema!
         repl-encode-ddl-create-table!
         repl-encode-ddl-drop-table!
         repl-encode-ddl-add-col!
         repl-encode-ddl-rename-col!
         repl-encode-ddl-rename-table!
         repl-encode-ddl-create-index!
         repl-encode-ddl-drop-index!
         repl-encode-ddl-create-view!
         repl-encode-ddl-drop-view!
         repl-encode-ddl-create-trigger!
         repl-encode-ddl-drop-trigger!
         repl-encode-ddl-alter-table!
         repl-encode-ddl-type!
         ;; Untrusted TableSchema parser & schema cache
         repl-parse-table-schema
         repl-schema-cache-new
         repl-schema-cache-put!
         repl-schema-cache-parse-put!
         repl-schema-cache-find-idx
         repl-schema-cache-len
         ;; Untrusted DDL & ROW frame parsers
         repl-parse-ddl-event!
         repl-parse-row-frame
         repl-decode-row-event
         ;; ALTER TABLE ADD COLUMN last-column SQL extractor
         repl-extract-last-col-def
         ;; Checked raw scan list & replication batch owner
         repl-scan-list-new
         repl-scan-list-push!
         repl-scan-list-len
         repl-empty-ddl-event
         repl-empty-decoded-row
         repl-batch-new
         repl-batch-take-bytes!)

;; ============================================================================
;; ABI-Compatible Owned Structs (`#:layout c` matches `include/mvcc_sqlite.h`)
;; ============================================================================

;; Matches `db_repl_val` bit-for-bit:
;;   int type; uint8_t subtype; int64_t i; double f; const uint8_t *data; uint64_t len;
;; TEXT and BLOB buffers carry a trailing NUL outside `data.len`.
(define-struct SqlReplVal #:layout c
  [type    : i32]
  [subtype : u8]
  [i       : i64]
  [f       : f64]
  [data    : (BoxedSlice u8)])

;; Matches `db_repl_col_def` bit-for-bit.
(define-struct SqlReplColDef #:layout c
  [name            : CString]
  [declared-type   : CString]
  [affinity        : u8]
  [collation       : u8]
  [not-null        : u8]
  [is-pk           : u8]
  [is-int-pk       : u8]
  [autoincrement   : u8]
  [is-unique       : u8]
  [pk-ordinal      : u8]
  [gen-kind        : u8]
  [has-default     : u8]
  [has-default-val : u8]
  [default-sql     : CString]
  [default-val     : SqlReplVal])

;; Matches `db_repl_index_col` bit-for-bit.
(define-struct SqlReplIndexCol #:layout c
  [col-name  : CString]
  [col-idx   : i32]
  [desc      : u8]
  [collation : u8])

;; Heap-stable owned TableSchema kept inside `SqlReplSchemaCache`.
(define-struct SqlReplSchema #:layout c
  [table-id      : u32]
  [table-epoch   : u64]
  [table-name    : CString]
  [sql           : CString]
  [without-rowid : u8]
  [is-strict     : u8]
  [int-pk-col    : i32]
  [cols          : (BoxedSlice SqlReplColDef)])

(define-struct SqlReplSchemaCache #:layout c
  [items : (Vec (Box SqlReplSchema))])

;; Owned structured DDL event. All string/index-col buffers drop automatically.
(define-struct SqlReplDdlEvent #:layout c
  [kind            : u8]
  [table-id        : u32]
  [old-table-epoch : u64]
  [new-table-epoch : u64]
  [old-table-id    : u32]
  [object-name     : CString]
  [old-name        : CString]
  [new-name        : CString]
  [table-name      : CString]
  [sql             : CString]
  [select-sql      : CString]
  [col-index       : u32]
  [is-unique       : u8]
  [timing          : u8]
  [event           : u8]
  [has-schema      : bool]
  [schema-epoch    : u64]
  [index-cols      : (BoxedSlice SqlReplIndexCol)])

;; Decoded `REPL_REC_ROW` frame offsets (validates all slices in-bounds).
(define-struct SqlReplRowFrame #:layout c
  [op          : u8]
  [has-old-pk  : bool]
  [has-after   : bool]
  [table-id    : u32]
  [table-epoch : u64]
  [rowid       : i64]
  [pk-off      : u64]
  [pk-len      : u64]
  [aft-off     : u64]
  [aft-len     : u64])

;; Owned decoded row columns and optional old primary key values.
(define-struct SqlReplDecodedRow #:layout c
  [cols   : (BoxedSlice SqlReplVal)]
  [old-pk : (BoxedSlice SqlReplVal)])

;; Owned raw B+Tree scan entry used by slot/progress/log/schema scans.
(define-struct SqlReplRawRow #:layout c
  [key  : i64]
  [data : Bytes])

(define-struct SqlReplScanList #:layout c
  [rows      : (Vec SqlReplRawRow)]
  [limit     : u64]
  [bytes     : u64]
  [max-bytes : u64])

;; Owned replication batch backing `db_repl_batch`.
(define-struct SqlReplBatch #:layout c
  [data      : Bytes]
  [first-lsn : u64]
  [last-lsn  : u64]
  [flags     : u16]
  [has-more  : i32])

;; ============================================================================
;; Value, Slice & String Helpers
;; ============================================================================

(define-fn (repl-null-val) -> SqlReplVal #:inline always
  (SqlReplVal 5 0 0 0.0 (vec-into-boxed-slice (vec-new #:types (u8)))))

(define-fn (repl-int-val [x : i64]) -> SqlReplVal #:inline always
  (SqlReplVal 1 0 x 0.0 (vec-into-boxed-slice (vec-new #:types (u8)))))

(define-fn (repl-bool-val [x : i64]) -> SqlReplVal #:inline always
  (SqlReplVal 1 66 x 0.0 (vec-into-boxed-slice (vec-new #:types (u8)))))

(define-fn (repl-float-val [d : f64]) -> SqlReplVal #:inline always
  (SqlReplVal 2 0 0 d (vec-into-boxed-slice (vec-new #:types (u8)))))

(define-fn (repl-bytes-val-sub [tag : i32] [sub : u8] [iv : i64]
                               [src : (Ref (Slice u8 n))] [n : u64]) -> SqlReplVal
  (if (= n #xffffffffffffffff)
      (repl-null-val)
      (let ([buf (vec-with-cap #:types (u8) (+ n 1))])
        (vec-append-slice-u8! buf src n)
        (vec-push! buf 0)
        (vec-truncate! buf n)
        (SqlReplVal tag sub iv 0.0 (vec-into-boxed-slice buf)))))

(define-fn (repl-bytes-val [tag : i32] [src : (Ref (Slice u8 n))] [n : u64]) -> SqlReplVal
  (repl-bytes-val-sub tag 0 0 src n))

(define-fn (repl-val-clone [v : (Ref SqlReplVal)]) -> SqlReplVal
  (let ([tag (field v type)] [sub (field v subtype)])
    (if (or (= tag 3) (= tag 4))
        (begin
          (use-view [data v -> data])
          (use-view [(s n) (boxed-slice-view data)])
          (repl-bytes-val-sub tag sub (field v i) s n))
        (SqlReplVal tag sub (field v i) (field v f)
                    (vec-into-boxed-slice (vec-new #:types (u8)))))))

(define-fn (empty-repl-vals) -> (BoxedSlice SqlReplVal)
  (vec-into-boxed-slice (vec-new #:types (SqlReplVal))))

(define-fn (empty-repl-index-cols) -> (BoxedSlice SqlReplIndexCol)
  (vec-into-boxed-slice (vec-new #:types (SqlReplIndexCol))))

(define-fn (bytes-cstr-len [b : (Ref Bytes)]) -> u64
  (use-view [(s n) (bytes-slice b)])
  (loop ([i : u64 0]) #:invariant (<= i n)
    (if (and (< i n) (!= (slice-ref s i) 0))
        (recur (+ i 1))
        i)))

(define-fn (bytes-push-str16-slice! [out : (Mut Bytes)] [s : (Ref (Slice u8 n))] [n : u64]) -> Unit
  (let ([clamped (if (> n #xFFFF) #xFFFF n)])
    (bytes-push-be-u16! out (trunc u16 clamped))
    (when (> clamped 0)
      (use-view [sub (sub-slice s 0 clamped)])
      (bytes-append-slice! out sub clamped))))

(define-fn (bytes-push-str32-slice! [out : (Mut Bytes)] [s : (Ref (Slice u8 n))] [n : u64]) -> Unit
  (let ([clamped (if (> n #xFFFFFFFF) #xFFFFFFFF n)])
    (bytes-push-be-u32! out (trunc u32 clamped))
    (when (> clamped 0)
      (use-view [sub (sub-slice s 0 clamped)])
      (bytes-append-slice! out sub clamped))))

(define-fn (bytes-push-cstr16! [out : (Mut Bytes)] [b : (Ref Bytes)]) -> Unit
  (let ([clen (bytes-cstr-len b)])
    (use-view [(s n) (bytes-slice b)])
    (let ([take (if (> clen n) n clen)])
      (use-view [sub (sub-slice s 0 take)])
      (bytes-push-str16-slice! out sub take))))

(define-fn (bytes-push-cstr32! [out : (Mut Bytes)] [b : (Ref Bytes)]) -> Unit
  (let ([clen (bytes-cstr-len b)])
    (use-view [(s n) (bytes-slice b)])
    (let ([take (if (> clen n) n clen)])
      (use-view [sub (sub-slice s 0 take)])
      (bytes-push-str32-slice! out sub take))))

(define-fn (bytes-push-bytes32! [out : (Mut Bytes)] [b : (Ref Bytes)]) -> Unit
  (use-view [(s n) (bytes-slice b)])
  (bytes-push-str32-slice! out s n))

(define-fn (bytes-store-be32! [out : (Mut Bytes)] [off : u64] [v : u32]) -> Unit
  (use-view #:mut [(s n) (bytes-mut-slice out)])
  (when (and (<= off n) (>= (- n off) 4))
    (store-be! u32 s off v)))

(define-fn (repl-same-storage-cell? [a : (Ref SqlResultCell)] [b : (Ref SqlResultCell)]) -> bool
  (let ([ta (field a tag)] [tb (field b tag)] [sa0 (field a subtype)] [sb0 (field b subtype)])
    (when (or (!= ta tb) (!= sa0 sb0)) (return #f))
    (cond
      [(= ta 5) #t]
      [(= ta 1) (= (field a i) (field b i))]
      [(= ta 2) (= (f64->bits (field a f)) (f64->bits (field b f)))]
      [else
       (when (and (= sa0 69) (!= (field a i) (field b i))) (return #f))
       (use-view [(sa na) (sql-cell-bytes a)])
       (use-view [(sb nb) (sql-cell-bytes b)])
       (when (!= na nb) (return #f))
       (loop ([i : u64 0]) #:invariant (<= i na)
         (if (< i na)
             (if (= (slice-ref sa i) (slice-ref sb i))
                 (recur (+ i 1))
                 #f)
             #t))])))

(define-fn (repl-fnv1a-63 [s : (Ref (Slice u8 n))] [n : u64]) -> i64
  (let ([h (loop ([i : u64 0] [acc : u64 #xcbf29ce484222325]) #:invariant (<= i n)
             (if (< i n)
                 (let* ([x (bitxor acc (zext u64 (slice-ref s i)))]
                        [m (* x #x100000001b3)])
                   (recur (+ i 1) m))
                 acc))])
    (let ([pos (zext i64 (bitand h #x7FFFFFFFFFFFFFFF))])
      (if (> pos 0) pos 1))))

;; ============================================================================
;; Zero-Copy Slice Framing Helpers (matching `sqlite/repl-format.rkt`)
;; ============================================================================

(define-fn (repl-append-rec-slice! [out : (Mut Bytes)] [rec-type : u8]
                                   [body : (Ref (Slice u8 blen))] [blen : u64]) -> Unit
  (bytes-push! out rec-type)
  (bytes-push-be-u32! out (trunc u32 blen))
  (when (> blen 0)
    (bytes-append-slice! out body blen)))

(define-fn (repl-append-row-slices! [out : (Mut Bytes)]
                                    [op : u8]
                                    [table-id : u32]
                                    [table-epoch : u64]
                                    [rowid : i64]
                                    [old-pk : (Ref (Slice u8 pk-len))] [pk-len : u64]
                                    [after-rec : (Ref (Slice u8 aft-len))] [aft-len : u64]) -> Unit
  (let* ([has-pk   (> pk-len 0)]
         [has-aft  (!= op (REPL_OP_DELETE))]
         [flags0   (if has-pk (REPL_ROW_FLAG_HAS_OLD_PK) (trunc u8 0))]
         [flags    (if has-aft (bitor flags0 (REPL_ROW_FLAG_HAS_AFTER)) flags0)]
         [body-len (+ 22 (+ (if has-pk (+ 4 pk-len) 0)
                            (if has-aft (+ 4 aft-len) 0)))]
         [hdr      (array-repeat (trunc u8 0) 27)])
    (let-view #:mut ([ms (array-slice hdr)])
      (slice-set! ms 0 (REPL_REC_ROW))
      (store-be! u32 ms 1 (trunc u32 body-len))
      (slice-set! ms 5 op)
      (slice-set! ms 6 flags)
      (store-be! u32 ms 7 table-id)
      (store-be! u64 ms 11 table-epoch)
      (store-be! i64 ms 19 rowid))
    (let-view ([rs (array-slice hdr)])
      (bytes-append-slice! out rs 27))
    (when has-pk
      (bytes-push-be-u32! out (trunc u32 pk-len))
      (bytes-append-slice! out old-pk pk-len))
    (when has-aft
      (bytes-push-be-u32! out (trunc u32 aft-len))
      (when (> aft-len 0)
        (bytes-append-slice! out after-rec aft-len)))))

(define-fn (repl-batch-wrap-slice [db-id : (Ref (Slice u8 id-len))] [id-len : u64]
                                  [flags : u16]
                                  [first-lsn : u64]
                                  [last-lsn : u64]
                                  [body : (Ref (Slice u8 blen))] [blen : u64]) -> Bytes
  (let* ([out (bytes-with-cap (+ blen 48))]
         [hdr (array-repeat (trunc u8 0) 44)])
    (let-view #:mut ([ms (array-slice hdr)])
      (store-be! u32 ms 0  (REPL_BATCH_MAGIC))
      (store-be! u16 ms 4  (REPL_FORMAT_VER))
      (store-be! u16 ms 6  flags)
      (store-be! u64 ms 24 first-lsn)
      (store-be! u64 ms 32 last-lsn)
      (store-be! u32 ms 40 (trunc u32 blen))
      (let ([take (if (> id-len 16) 16 id-len)])
        (for-index ([i take])
          (slice-set! ms (+ 8 i) (slice-ref db-id i)))))
    (let-view ([rs (array-slice hdr)])
      (bytes-append-slice! out rs 44))
    (when (> blen 0)
      (bytes-append-slice! out body blen))
    (let ([crc (bytes-crc32 out (bytes-len out))])
      (bytes-push-be-u32! out crc))
    out))

(define-fn (u64-vec-has? [v : (Ref (Vec u64))] [x : u64]) -> bool
  (use-view [(xs n) (vec-slice v)])
  (loop ([i : u64 0]) #:invariant (<= i n)
    (if (< i n)
        (if (= (slice-ref xs i) x) #t (recur (+ i 1)))
        #f)))

(define-fn (repl-collect-epochs-slice! [s : (Ref (Slice u8 n))] [n : u64]
                                       [epochs : (Mut (Vec u64))]) -> Unit
  #:effects (ReplCorrupt)
  (loop ([pos : u64 0]) #:invariant (<= pos n)
    (when (< pos n)
      (when (< (- n pos) 5) (perform ReplCorrupt))
      (let ([rtype (slice-ref s pos)]
            [rlen  (zext u64 (load-be u32 s (+ pos 1)))]
            [boff  (+ pos 5)])
        (assert (<= boff n))
        (when (> rlen (- n boff)) (perform ReplCorrupt))
        (let ([next (+ boff rlen)])
          (when (> next n) (perform ReplCorrupt))
          (use-view [body (sub-slice s boff rlen)])
          (cond
            [(= rtype (REPL_REC_ROW))
             (when (>= rlen 14)
               (let ([ep (load-be u64 body 6)])
                 (when (and (> ep 0) (not (u64-vec-has? epochs ep)))
                   (vec-push! epochs ep))))]
            [(= rtype (REPL_REC_TRUNCATE))
             (when (>= rlen 12)
               (let ([ep (load-be u64 body 4)])
                 (when (and (> ep 0) (not (u64-vec-has? epochs ep)))
                   (vec-push! epochs ep))))]
            [else (void)])
          (recur next))))))

(define-fn (repl-slot-encode-slice [confirmed : u64] [snapshot : u64] [flags : u32]
                                   [name : (Ref (Slice u8 nlen))] [nlen : u64]
                                   [out : (Mut Bytes)]) -> Unit
  (let ([clamped (if (> nlen #xFFFF) #xFFFF nlen)])
    (bytes-push-be-u64! out confirmed)
    (bytes-push-be-u64! out snapshot)
    (bytes-push-be-u32! out flags)
    (bytes-push-be-u16! out (trunc u16 clamped))
    (when (> clamped 0)
      (use-view [sub (sub-slice name 0 clamped)])
      (bytes-append-slice! out sub clamped))))

(define-fn (repl-slot-decode-slice [s : (Ref (Slice u8 n))] [n : u64]
                                   [out-confirmed : (Mut u64)]
                                   [out-snapshot : (Mut u64)]
                                   [out-flags : (Mut u32)]
                                   [out-name-off : (Mut u64)]
                                   [out-name-len : (Mut u64)]) -> bool
  (when (< n 22) (return #f))
  (let ([nlen (zext u64 (load-be u16 s 20))])
    (when (< (- n 22) nlen) (return #f))
    (mut-set! out-confirmed (load-be u64 s 0))
    (mut-set! out-snapshot (load-be u64 s 8))
    (mut-set! out-flags (load-be u32 s 16))
    (mut-set! out-name-off 22)
    (mut-set! out-name-len nlen)
    #t))

(define-fn (repl-progress-encode-slice [src-id : (Ref (Slice u8 id-len))] [id-len : u64]
                                       [lsn : u64] [origin : u64]
                                       [out : (Mut Bytes)]) -> Unit
  (let ([buf (array-repeat (trunc u8 0) 32)])
    (let-view #:mut ([ms (array-slice buf)])
      (let ([take (if (> id-len 16) 16 id-len)])
        (for-index ([i take])
          (slice-set! ms i (slice-ref src-id i))))
      (store-be! u64 ms 16 lsn)
      (store-be! u64 ms 24 origin))
    (let-view ([rs (array-slice buf)])
      (bytes-append-slice! out rs 32))))

;; ============================================================================
;; SQLite 3 Binary Record Encoder & Generic Untrusted Decoder
;; ============================================================================

(define-fn (cell-serial-type [v : (Ref SqlResultCell)]) -> u64
  (let ([tag (field v tag)] [sub (field v subtype)])
    (cond
      [(and (= sub 66) (= tag 1))
       (if (!= (field v i) 0) 11 10)]
      [(and (= sub 85) (= tag 4))
       (use-view [(_s n) (sql-cell-bytes v)])
       (if (= n 16) 11 (+ 12 (* n 2)))]
      [(or (and (= sub 74) (= tag 3))
           (and (= sub 98) (= tag 4))
           (and (= sub 65) (= tag 4))
           (and (= sub 69) (= tag 3)))
       11]
      [(= tag 1)
       (let ([x (field v i)])
         (cond
           [(= x 0) 8]
           [(= x 1) 9]
           [(and (>= x -128) (<= x 127)) 1]
           [(and (>= x -32768) (<= x 32767)) 2]
           [(and (>= x -8388608) (<= x 8388607)) 3]
           [(and (>= x -2147483648) (<= x 2147483647)) 4]
           [(and (>= x -140737488355328) (<= x 140737488355327)) 5]
           [else 6]))]
      [(= tag 2) 7]
      [(= tag 3)
       (use-view [(_s n) (sql-cell-bytes v)])
       (+ 13 (* n 2))]
      [(= tag 4)
       (use-view [(_s n) (sql-cell-bytes v)])
       (+ 12 (* n 2))]
      [else 0])))

(define-fn (cell-ext-code [v : (Ref SqlResultCell)]) -> u64
  (let ([tag (field v tag)] [sub (field v subtype)])
    (cond
      [(and (= sub 66) (= tag 1)) 0]
      [(and (= sub 85) (= tag 4)) 1]
      [(and (= sub 74) (= tag 3))
       (use-view [(_s n) (sql-cell-bytes v)])
       (+ 8 (shl n 2))]
      [(and (= sub 98) (= tag 4))
       (use-view [(_s n) (sql-cell-bytes v)])
       (+ 8 (bitor (shl n 2) 1))]
      [(and (= sub 65) (= tag 4))
       (use-view [(_s n) (sql-cell-bytes v)])
       (+ 8 (bitor (shl n 2) 2))]
      [(and (= sub 69) (= tag 3))
       (use-view [(_s n) (sql-cell-bytes v)])
       (+ 8 (bitor (shl (+ n 8) 2) 3))]
      [else 0])))

(define-struct ParseCursor #:layout c [pos : u64])

(define-fn (bytes-push-varint-u64! [out : (Mut Bytes)] [v : u64]) -> Unit
  (if (likely (<= v #x7F))
      (bytes-push! out (trunc u8 v))
      (let ([tmp (array-repeat (trunc u8 0) 9)]
            [vp  (ParseCursor 0)]
            [sz  (varint-size v)])
        (handle
          (let-view #:mut ([ms (array-slice tmp)]
                           [pm (field vp pos)])
            (encode-varint ms 9 pm v))
          [(Corrupt) (void)])
        (when (and (> sz 0) (<= sz 9))
          (let-view ([rs (array-slice tmp)])
            (use-view [sub (sub-slice rs 0 sz)])
            (bytes-append-slice! out sub sz))))))

(define-fn (bytes-push-cell-body! [out : (Mut Bytes)] [v : (Ref SqlResultCell)]) -> Unit
  (let ([st (cell-serial-type v)])
    (cond
      [(= st 1)
       (bytes-push! out (trunc u8 (zext u64 (field v i))))]
      [(= st 2)
       (bytes-push-be-u16! out (trunc u16 (zext u64 (field v i))))]
      [(= st 3)
       (let ([u (zext u64 (field v i))])
         (bytes-push! out (trunc u8 (shr u 16)))
         (bytes-push-be-u16! out (trunc u16 u)))]
      [(= st 4)
       (bytes-push-be-u32! out (trunc u32 (zext u64 (field v i))))]
      [(= st 5)
       (let ([u (zext u64 (field v i))])
         (bytes-push-be-u16! out (trunc u16 (shr u 32)))
         (bytes-push-be-u32! out (trunc u32 u)))]
      [(= st 6)
       (bytes-push-be-u64! out (zext u64 (field v i)))]
      [(= st 7)
       (bytes-push-be-u64! out (f64->bits (field v f)))]
      [(= st 11)
       (let ([ext (cell-ext-code v)])
         (cond
           [(= ext 1)
            (use-view [(s n) (sql-cell-bytes v)])
            (when (= n 16)
              (bytes-append-slice! out s 16))]
           [(>= ext 8)
            (let ([ekind (bitand (- ext 8) 3)])
              (when (= ekind 3)
                (bytes-push-be-u64! out (zext u64 (field v i))))
              (use-view [(s n) (sql-cell-bytes v)])
              (when (> n 0)
                (bytes-append-slice! out s n)))]
           [else (void)]))]
      [(>= st 12)
       (use-view [(s n) (sql-cell-bytes v)])
       (when (> n 0)
         (bytes-append-slice! out s n))]
      [else (void)])))

(define-fn (repl-encode-cells-record! [cells : (Ref (Slice SqlResultCell n))] [n : u64]
                                      [out : (Mut Bytes)]) -> Unit
  (let ([hdr-body (bytes-with-cap (+ n 8))])
    (for-index ([i n])
      (use-view [v (slice-at cells i)])
      (let ([st (cell-serial-type v)])
        (bytes-push-varint-u64! hdr-body st)
        (when (= st 11)
          (bytes-push-varint-u64! hdr-body (cell-ext-code v)))))
    (let* ([blen  (bytes-len hdr-body)]
           [h0    (+ 1 blen)]
           [h1    (+ (varint-size h0) blen)]
           [hsize (if (= (+ (varint-size h1) blen) h1) h1 (+ (varint-size h1) blen))])
      (bytes-push-varint-u64! out hsize)
      (when (> blen 0)
        (bytes-append! out hdr-body)))
    (for-index ([i n])
      (use-view [v (slice-at cells i)])
      (bytes-push-cell-body! out v))))

(define-fn (repl-encode-single-cell! [v : (Ref SqlResultCell)] [out : (Mut Bytes)]) -> Unit
  (let* ([st    (cell-serial-type v)]
         [ext   (if (= st 11) (cell-ext-code v) 0)]
         [st-sz (if (= st 11) (+ 1 (varint-size ext)) (varint-size st))]
         [hsize (+ (varint-size (+ 1 st-sz)) st-sz)])
    (bytes-push-varint-u64! out hsize)
    (bytes-push-varint-u64! out st)
    (when (= st 11)
      (bytes-push-varint-u64! out ext))
    (bytes-push-cell-body! out v)))

(define-fn (decode-varint-repl [buf : (Ref (Slice u8 n))] [n : u64]
                               [pos : (Mut u64)]) -> u64
  #:effects (ReplCorrupt)
  (handle (decode-varint buf n pos)
    [(Corrupt) (perform ReplCorrupt)]))

(define-fn (repl-st-body-len [st : u64]) -> u64 #:inline always
  (if (>= st 12)
      (shr (- st 12) 1)
      (cond
        [(= st 1) 1]
        [(= st 2) 2]
        [(= st 3) 3]
        [(= st 4) 4]
        [(= st 5) 6]
        [(or (= st 6) (= st 7)) 8]
        [else 0])))

(define-fn (decode-repl-val-at [buf : (Ref (Slice u8 n))] [n : u64]
                               [off : u64] [st : u64] [ext : u64]) -> SqlReplVal
  #:requires (<= off n)
  #:effects (ReplCorrupt)
  (cond
    [(= st 0) (repl-null-val)]
    [(= st 8) (repl-int-val 0)]
    [(= st 9) (repl-int-val 1)]
    [(= st 10) (repl-bool-val 0)]
    [(= st 11)
     (cond
       [(= ext 0) (repl-bool-val 1)]
       [(= ext 1)
        (when (< (- n off) 16) (perform ReplCorrupt))
        (use-view [sub (sub-slice buf off 16)])
        (repl-bytes-val-sub 4 85 0 sub 16)]
       [(>= ext 8)
        (let ([blen  (ext-serial-body-len ext)]
              [ekind (bitand (- ext 8) 3)])
          (when (< (- n off) blen) (perform ReplCorrupt))
          (cond
            [(= ekind 0)
             (use-view [sub (sub-slice buf off blen)])
             (repl-bytes-val-sub 3 74 0 sub blen)]
            [(= ekind 1)
             (use-view [sub (sub-slice buf off blen)])
             (repl-bytes-val-sub 4 98 0 sub blen)]
            [(= ekind 2)
             (use-view [sub (sub-slice buf off blen)])
             (repl-bytes-val-sub 4 65 0 sub blen)]
            [(and (= ekind 3) (>= blen 8))
             (let ([iv   (load-be i64 buf off)]
                   [dlen (- blen 8)])
               (use-view [sub (sub-slice buf (+ off 8) dlen)])
               (repl-bytes-val-sub 3 69 iv sub dlen))]
            [else (repl-null-val)]))]
       [else (repl-null-val)])]
    [(= st 1)
     (when (< (- n off) 1) (perform ReplCorrupt))
     (repl-int-val (sext i64 (load-be i8 buf off)))]
    [(= st 2)
     (when (< (- n off) 2) (perform ReplCorrupt))
     (repl-int-val (sext i64 (load-be i16 buf off)))]
    [(= st 3)
     (when (< (- n off) 3) (perform ReplCorrupt))
     (let* ([b0 (zext u64 (slice-ref buf off))]
            [b1 (zext u64 (slice-ref buf (+ off 1)))]
            [b2 (zext u64 (slice-ref buf (+ off 2)))]
            [raw (bitor (shl b0 16) (bitor (shl b1 8) b2))]
            [signed (shr (shl (zext i64 raw) 40) 40)])
       (repl-int-val signed))]
    [(= st 4)
     (when (< (- n off) 4) (perform ReplCorrupt))
     (repl-int-val (sext i64 (load-be i32 buf off)))]
    [(= st 5)
     (when (< (- n off) 6) (perform ReplCorrupt))
     (let* ([hi (zext u64 (load-be u32 buf off))]
            [lo (zext u64 (load-be u16 buf (+ off 4)))]
            [raw (bitor (shl hi 16) lo)]
            [signed (shr (shl (zext i64 raw) 16) 16)])
       (repl-int-val signed))]
    [(= st 6)
     (when (< (- n off) 8) (perform ReplCorrupt))
     (repl-int-val (load-be i64 buf off))]
    [(= st 7)
     (when (< (- n off) 8) (perform ReplCorrupt))
     (repl-float-val (bits->f64 (load-be u64 buf off)))]
    [(>= st 12)
     (let ([blen (shr (- st 12) 1)]
           [tag  : i32 (if (!= (bitand st 1) 0) 3 4)])
       (when (< (- n off) blen) (perform ReplCorrupt))
       (use-view [sub (sub-slice buf off blen)])
       (repl-bytes-val tag sub blen))]
    [else (repl-null-val)]))

;; Validate a raw SQLite 3 binary record without allocating values.
(define-fn (repl-validate-raw-record [rec : (Ref (Slice u8 rlen))] [rlen : u64]) -> bool
  (when (= rlen 0) (return #t))
  (handle
    (let ([pos (ParseCursor 0)])
      (let ([hdr-size (begin
                        (use-view #:mut [pm pos -> pos])
                        (decode-varint-repl rec rlen pm))])
        (let ([pos0 (field pos pos)])
          (when (or (> hdr-size rlen) (< hdr-size pos0)) (perform ReplCorrupt))
          (use-view [hdr-sub (sub-slice rec 0 hdr-size)])
          (loop ([p : u64 pos0] [body-off : u64 hdr-size])
            #:invariant (and (<= p hdr-size) (and (<= hdr-size rlen) (<= body-off rlen)))
            (if (< p hdr-size)
                (begin
                  (set-field! pos pos p)
                  (let ([st (begin
                              (use-view #:mut [pm pos -> pos])
                              (decode-varint-repl hdr-sub hdr-size pm))])
                    (let ([p1 (field pos pos)])
                      (when (or (<= p1 p) (> p1 hdr-size)) (perform ReplCorrupt))
                      (if (= st 11)
                          (begin
                            (when (>= p1 hdr-size) (perform ReplCorrupt))
                            (set-field! pos pos p1)
                            (let ([ext (begin
                                         (use-view #:mut [pm pos -> pos])
                                         (decode-varint-repl hdr-sub hdr-size pm))])
                              (let ([p2 (field pos pos)]
                                    [blen (ext-serial-body-len ext)])
                                (when (or (<= p2 p1) (> p2 hdr-size) (> blen (- rlen body-off)))
                                  (perform ReplCorrupt))
                                (recur p2 (+ body-off blen)))))
                          (let ([blen (repl-st-body-len st)])
                            (when (> blen (- rlen body-off))
                              (perform ReplCorrupt))
                            (recur p1 (+ body-off blen)))))))
                #t)))))
    [(ReplCorrupt) #f]))

;; Decode up to `max-cols` (0 = unlimited) values from `rec[0..rlen)` into `out`.
;; Every column's serial type and payload bounds are verified even past `max-cols`.
(define-fn (repl-decode-raw-record [rec : (Ref (Slice u8 rlen))] [rlen : u64]
                                   [max-cols : u64]
                                   [out : (Mut (Vec SqlReplVal))]) -> Unit
  #:effects (ReplCorrupt)
  (when (= rlen 0) (return))
  (let ([pos (ParseCursor 0)])
    (let ([hdr-size (begin
                      (use-view #:mut [pm pos -> pos])
                      (decode-varint-repl rec rlen pm))])
      (let ([pos0 (field pos pos)])
        (when (or (> hdr-size rlen) (< hdr-size pos0)) (perform ReplCorrupt))
        (use-view [hdr-sub (sub-slice rec 0 hdr-size)])
        (loop ([p : u64 pos0] [body-off : u64 hdr-size] [c : u64 0])
          #:invariant (and (<= p hdr-size) (and (<= hdr-size rlen) (<= body-off rlen)))
          (when (< p hdr-size)
            (set-field! pos pos p)
            (let ([st (begin
                        (use-view #:mut [pm pos -> pos])
                        (decode-varint-repl hdr-sub hdr-size pm))])
              (let ([p1 (field pos pos)])
                (when (or (<= p1 p) (> p1 hdr-size)) (perform ReplCorrupt))
                (if (= st 11)
                    (begin
                      (when (>= p1 hdr-size) (perform ReplCorrupt))
                      (set-field! pos pos p1)
                      (let ([ext (begin
                                   (use-view #:mut [pm pos -> pos])
                                   (decode-varint-repl hdr-sub hdr-size pm))])
                        (let ([p2 (field pos pos)]
                              [blen (ext-serial-body-len ext)])
                          (when (or (<= p2 p1) (> p2 hdr-size) (> blen (- rlen body-off)))
                            (perform ReplCorrupt))
                          (when (or (= max-cols 0) (< c max-cols))
                            (vec-push! out (decode-repl-val-at rec rlen body-off st ext)))
                          (recur p2 (+ body-off blen) (+ c 1)))))
                    (let ([blen (repl-st-body-len st)])
                      (when (> blen (- rlen body-off))
                        (perform ReplCorrupt))
                      (when (or (= max-cols 0) (< c max-cols))
                        (vec-push! out (decode-repl-val-at rec rlen body-off st 0)))
                      (recur p1 (+ body-off blen) (+ c 1))))))))))))

;; ============================================================================
;; Structured TableSchema & DDL Binary Encoders (0-Unsafe, matches `repl-format.rkt`)
;; ============================================================================

(define-fn (repl-encode-table-schema! [tbl : (Ref SqlTable)] [table-id : u32]
                                      [table-epoch : u64] [out : (Mut Bytes)]) -> Unit
  (let* ([without-rowid (!= (field (field tbl layout) without-rowid) 0)]
         [is-strict     (!= (field (field tbl layout) is-strict) 0)]
         [sf0           (if without-rowid (REPL_SCHEMA_FLAG_WITHOUT_ROWID) (trunc u16 0))]
         [sflags        (if is-strict (bitor sf0 (REPL_SCHEMA_FLAG_STRICT)) sf0)]
         [int-pk-col    (field (field tbl layout) int-pk-col)]
         [n-pk-cols     (field (field tbl layout) n-pk-cols)])
    (bytes-push-be-u32! out table-id)
    (bytes-push-be-u64! out table-epoch)
    (bytes-push-be-u16! out sflags)
    (bytes-push-be-u16! out (trunc u16 (zext u32 int-pk-col)))
    (use-view [tname tbl -> name] [tsql tbl -> sql] [cols tbl -> cols])
    (bytes-push-cstr16! out tname)
    (bytes-push-cstr32! out tsql)
    (use-view [(cs ncols) (vec-slice cols)])
    (bytes-push-be-u16! out (trunc u16 ncols))
    (use-view [layout tbl -> layout])
    (use-view [pk-cols layout -> pk-cols])
    (use-view [pk-slice (array-slice pk-cols)])
    (for-index ([ci ncols])
      (use-view [cm (slice-at cs ci)])
      (use-view [cname cm -> name] [ctype cm -> type-name] [dflt-sql cm -> default-sql])
      (bytes-push-cstr16! out cname)
      (bytes-push-cstr16! out ctype)
      (bytes-push! out (field cm affinity))
      (bytes-push! out (field cm collation))
      (let* ([has-dval (and (field cm has-default) (not (sql-field-dynamic-default? cm)))]
             [cf0 (if (field cm not-null) (REPL_COL_FLAG_NOT_NULL) (trunc u8 0))]
             [cf1 (if (field cm is-pk) (bitor cf0 (REPL_COL_FLAG_IS_PK)) cf0)]
             [cf2 (if (field cm is-int-pk) (bitor cf1 (REPL_COL_FLAG_IS_INT_PK)) cf1)]
             [cf3 (if (field cm autoincrement) (bitor cf2 (REPL_COL_FLAG_AUTOINC)) cf2)]
             [cf4 (if (field cm is-unique) (bitor cf3 (REPL_COL_FLAG_UNIQUE)) cf3)]
             [cf5 (if (field cm has-default) (bitor cf4 (REPL_COL_FLAG_HAS_DEFAULT)) cf4)]
             [cf6 (if has-dval (bitor cf5 (REPL_COL_FLAG_HAS_DEFAULT_VAL)) cf5)])
        (bytes-push! out cf6)
        (let* ([pk-bound (if (and (> n-pk-cols 0) (<= n-pk-cols 16)) (zext u64 n-pk-cols) 0)]
               [ci32 (trunc i32 ci)]
               [pk-found
                (loop ([k : u64 0]) #:invariant (<= k pk-bound)
                  (if (< k pk-bound)
                      (if (= (slice-ref pk-slice k) ci32)
                          (trunc u8 (+ k 1))
                          (recur (+ k 1)))
                      (trunc u8 0)))]
               [pk-ord (if (and (= pk-found 0) (field cm is-pk)) (trunc u8 1) pk-found)])
          (bytes-push! out pk-ord)
          (bytes-push! out (field cm gen-kind))
          (bytes-push-cstr16! out dflt-sql)
          (if has-dval
              (let ([drec (bytes-empty)])
                (use-view [dv cm -> default-val])
                (repl-encode-single-cell! dv drec)
                (bytes-push-bytes32! out drec))
              (bytes-push-be-u32! out 0)))))))

(define-fn (repl-encode-ddl-create-table! [tbl : (Ref SqlTable)] [table-id : u32]
                                          [table-epoch : u64]
                                          [out-schema : (Mut Bytes)]
                                          [out-ev : (Mut Bytes)]) -> Unit
  (repl-encode-table-schema! tbl table-id table-epoch out-schema)
  (bytes-push! out-ev (REPL_DDL_CREATE_TABLE))
  (bytes-push-bytes32! out-ev out-schema))

(define-fn (repl-encode-ddl-drop-table! [tid : u32] [name : (Ref (Slice u8 n))] [n : u64]
                                        [out-ev : (Mut Bytes)]) -> Unit
  (bytes-push! out-ev (REPL_DDL_DROP_TABLE))
  (bytes-push-be-u32! out-ev tid)
  (bytes-push-be-u64! out-ev 0)
  (bytes-push-str16-slice! out-ev name n))

(define-fn (repl-encode-ddl-add-col! [tbl : (Ref SqlTable)] [tid : u32] [col-idx : u16]
                                     [out-schema : (Mut Bytes)] [out-ev : (Mut Bytes)]) -> Unit
  (repl-encode-table-schema! tbl tid 0 out-schema)
  (bytes-push! out-ev (REPL_DDL_ALTER_ADD_COL))
  (bytes-push-be-u32! out-ev tid)
  (bytes-push-be-u64! out-ev 0)
  (bytes-push-be-u64! out-ev 0)
  (bytes-push-be-u16! out-ev col-idx)
  (bytes-push-bytes32! out-ev out-schema))

(define-fn (repl-encode-ddl-rename-col! [tbl : (Ref SqlTable)] [tid : u32] [col-idx : u16]
                                        [old-col : (Ref (Slice u8 on))] [on : u64]
                                        [new-col : (Ref (Slice u8 nn))] [nn : u64]
                                        [out-schema : (Mut Bytes)] [out-ev : (Mut Bytes)]) -> Unit
  (repl-encode-table-schema! tbl tid 0 out-schema)
  (bytes-push! out-ev (REPL_DDL_ALTER_RENAME_COL))
  (bytes-push-be-u32! out-ev tid)
  (bytes-push-be-u64! out-ev 0)
  (bytes-push-be-u64! out-ev 0)
  (bytes-push-be-u16! out-ev col-idx)
  (bytes-push-be-u32! out-ev 0)
  (use-view [tname tbl -> name])
  (bytes-push-cstr16! out-ev tname)
  (bytes-push-str16-slice! out-ev old-col on)
  (bytes-push-str16-slice! out-ev new-col nn)
  (bytes-push-be-u32! out-ev (trunc u32 (bytes-len out-schema)))
  (let ([soff (trunc u32 (bytes-len out-ev))])
    (when (> (bytes-len out-schema) 0)
      (bytes-append! out-ev out-schema))
    (bytes-store-be32! out-ev 23 soff)))

(define-fn (repl-encode-ddl-rename-table! [old-tid : u32] [new-tid : u32]
                                          [old-name : (Ref (Slice u8 on))] [on : u64]
                                          [tbl : (Ref SqlTable)]
                                          [out-schema : (Mut Bytes)] [out-ev : (Mut Bytes)]) -> Unit
  (repl-encode-table-schema! tbl new-tid 0 out-schema)
  (bytes-push! out-ev (REPL_DDL_ALTER_RENAME_TBL))
  (bytes-push-be-u32! out-ev old-tid)
  (bytes-push-be-u64! out-ev 0)
  (bytes-push-be-u32! out-ev new-tid)
  (bytes-push-be-u64! out-ev 0)
  (bytes-push-be-u32! out-ev 0)
  (bytes-push-str16-slice! out-ev old-name on)
  (use-view [tname tbl -> name])
  (bytes-push-cstr16! out-ev tname)
  (bytes-push-be-u32! out-ev (trunc u32 (bytes-len out-schema)))
  (let ([soff (trunc u32 (bytes-len out-ev))])
    (when (> (bytes-len out-schema) 0)
      (bytes-append! out-ev out-schema))
    (bytes-store-be32! out-ev 25 soff)))

(define-fn (repl-encode-ddl-create-index! [tid : u32] [table-epoch : u64]
                                          [im : (Ref SqlIndex)] [out-ev : (Mut Bytes)]) -> Unit
  (bytes-push! out-ev (REPL_DDL_CREATE_INDEX))
  (bytes-push-be-u32! out-ev tid)
  (bytes-push-be-u64! out-ev table-epoch)
  (bytes-push! out-ev (if (field im is-unique) (trunc u8 1) (trunc u8 0)))
  (use-view [iname im -> name] [tname im -> tbl-name] [isql im -> sql]
            [icols im -> cols] [cidxs im -> col-idxs] [descs im -> desc] [colls im -> colls])
  (bytes-push-cstr16! out-ev iname)
  (bytes-push-cstr16! out-ev tname)
  (bytes-push-cstr32! out-ev isql)
  (let* ([nc0 (field im ncols)]
         [nc  (if (and (> nc0 0) (<= nc0 16)) (zext u64 nc0) 0)])
    (bytes-push-be-u16! out-ev (trunc u16 nc))
    (use-view [(cnames ccount) (vec-slice icols)])
    (use-view [idx-s (array-slice cidxs)] [desc-s (array-slice descs)] [coll-s (array-slice colls)])
    (for-index ([k nc])
      (if (< k ccount)
          (begin
            (use-view [cn (slice-at cnames k)])
            (bytes-push-cstr16! out-ev cn))
          (bytes-push-be-u16! out-ev (trunc u16 0)))
      (bytes-push-be-u16! out-ev (trunc u16 (zext u32 (slice-ref idx-s k))))
      (bytes-push! out-ev (if (slice-ref desc-s k) (trunc u8 1) (trunc u8 0)))
      (bytes-push! out-ev (slice-ref coll-s k)))))

(define-fn (repl-encode-ddl-drop-index! [idx-name : (Ref (Slice u8 in))] [in : u64]
                                        [tbl-name : (Ref (Slice u8 tn))] [tn : u64]
                                        [out-ev : (Mut Bytes)]) -> Unit
  (bytes-push! out-ev (REPL_DDL_DROP_INDEX))
  (bytes-push-str16-slice! out-ev idx-name in)
  (bytes-push-str16-slice! out-ev tbl-name tn))

(define-fn (repl-encode-ddl-create-view! [vm : (Ref SqlDefinition)] [out-ev : (Mut Bytes)]) -> Unit
  (bytes-push! out-ev (REPL_DDL_CREATE_VIEW))
  (use-view [vname vm -> name] [vbody vm -> body-sql] [vsql vm -> sql])
  (bytes-push-cstr16! out-ev vname)
  (bytes-push-cstr32! out-ev vbody)
  (bytes-push-cstr32! out-ev vsql))

(define-fn (repl-encode-ddl-drop-view! [view-name : (Ref (Slice u8 vn))] [vn : u64]
                                       [out-ev : (Mut Bytes)]) -> Unit
  (bytes-push! out-ev (REPL_DDL_DROP_VIEW))
  (bytes-push-str16-slice! out-ev view-name vn))

(define-fn (repl-encode-ddl-create-trigger! [tr : (Ref SqlDefinition)] [out-ev : (Mut Bytes)]) -> Unit
  (bytes-push! out-ev (REPL_DDL_CREATE_TRIGGER))
  (use-view [tname tr -> name] [tbl tr -> tbl-name] [tsql tr -> sql])
  (bytes-push-cstr16! out-ev tname)
  (bytes-push-cstr16! out-ev tbl)
  (bytes-push! out-ev (trunc u8 (zext u32 (field tr timing))))
  (bytes-push! out-ev (trunc u8 (zext u32 (field tr event))))
  (bytes-push-cstr32! out-ev tsql))

(define-fn (repl-encode-ddl-drop-trigger! [trig-name : (Ref (Slice u8 tn))] [tn : u64]
                                          [tbl-name : (Ref (Slice u8 bn))] [bn : u64]
                                          [out-ev : (Mut Bytes)]) -> Unit
  (bytes-push! out-ev (REPL_DDL_DROP_TRIGGER))
  (bytes-push-str16-slice! out-ev trig-name tn)
  (bytes-push-str16-slice! out-ev tbl-name bn))

(define-fn (repl-encode-ddl-alter-table! [tbl : (Ref SqlTable)] [tid : u32]
                                         [alter-sql : (Ref (Slice u8 sn))] [sn : u64]
                                         [out-schema : (Mut Bytes)] [out-ev : (Mut Bytes)]) -> Unit
  (repl-encode-table-schema! tbl tid 0 out-schema)
  (bytes-push! out-ev (REPL_DDL_ALTER_TABLE))
  (bytes-push-be-u32! out-ev tid)
  (bytes-push-be-u64! out-ev 0)
  (bytes-push-be-u64! out-ev 0)
  (bytes-push-be-u32! out-ev 0)
  (use-view [tname tbl -> name])
  (bytes-push-cstr16! out-ev tname)
  (bytes-push-str32-slice! out-ev alter-sql sn)
  (bytes-push-be-u32! out-ev (trunc u32 (bytes-len out-schema)))
  (let ([soff (trunc u32 (bytes-len out-ev))])
    (when (> (bytes-len out-schema) 0)
      (bytes-append! out-ev out-schema))
    (bytes-store-be32! out-ev 21 soff)))

(define-fn (repl-encode-ddl-type! [kind : u8]
                                  [type-name : (Ref (Slice u8 tn))] [tn : u64]
                                  [sql : (Ref (Slice u8 sn))] [sn : u64]
                                  [out-ev : (Mut Bytes)]) -> Unit
  (bytes-push! out-ev kind)
  (bytes-push-str16-slice! out-ev type-name tn)
  (bytes-push-str32-slice! out-ev sql sn))

;; ============================================================================
;; Untrusted TableSchema Parser & Schema Cache
;; ============================================================================

(define-fn (read-str16-cstr! [buf : (Ref (Slice u8 len))] [len : u64]
                             [cur : (Mut ParseCursor)]) -> CString
  #:effects (ReplCorrupt)
  (let ([p (field cur pos)])
    (when (or (> p len) (< (- len p) 2)) (perform ReplCorrupt))
    (let ([n (zext u64 (load-be u16 buf p))]
          [p1 (+ p 2)])
      (when (< (- len p1) n) (perform ReplCorrupt))
      (set-field! cur pos (+ p1 n))
      (use-view [sub (sub-slice buf p1 n)])
      (cstring-copy sub n))))

(define-fn (read-str32-cstr! [buf : (Ref (Slice u8 len))] [len : u64]
                             [cur : (Mut ParseCursor)]) -> CString
  #:effects (ReplCorrupt)
  (let ([p (field cur pos)])
    (when (or (> p len) (< (- len p) 4)) (perform ReplCorrupt))
    (let ([n (zext u64 (load-be u32 buf p))]
          [p1 (+ p 4)])
      (when (< (- len p1) n) (perform ReplCorrupt))
      (set-field! cur pos (+ p1 n))
      (use-view [sub (sub-slice buf p1 n)])
      (cstring-copy sub n))))

(define-fn (repl-parse-table-schema [buf : (Ref (Slice u8 len))] [len : u64]) -> SqlReplSchema
  #:effects (ReplCorrupt)
  (when (< len 16) (perform ReplCorrupt))
  (let* ([tid           (load-be u32 buf 0)]
         [epoch         (load-be u64 buf 4)]
         [sflags        (load-be u16 buf 12)]
         [without-rowid (if (!= (bitand sflags (REPL_SCHEMA_FLAG_WITHOUT_ROWID)) 0)
                            (trunc u8 1) (trunc u8 0))]
         [is-strict     (if (!= (bitand sflags (REPL_SCHEMA_FLAG_STRICT)) 0)
                            (trunc u8 1) (trunc u8 0))]
         [int-pk-col    (sext i32 (load-be i16 buf 14))]
         [cur           (ParseCursor 16)]
         [tname         (read-str16-cstr! buf len cur)]
         [tsql          (read-str32-cstr! buf len cur)]
         [p0            (field cur pos)])
    (when (or (> p0 len) (< (- len p0) 2)) (perform ReplCorrupt))
    (let* ([nc (zext u64 (load-be u16 buf p0))]
           [p1 (+ p0 2)])
      ;; Each serialized column definition requires at least 15 bytes (2+2+5+2+4).
      (when (> (* nc 15) (- len p1)) (perform ReplCorrupt))
      (set-field! cur pos p1)
      (let ([cols (vec-with-cap #:types (SqlReplColDef) nc)])
        (for-index ([_i nc])
          (let* ([cname (read-str16-cstr! buf len cur)]
                 [ctype (read-str16-cstr! buf len cur)]
                 [pf    (field cur pos)])
            (when (or (> pf len) (< (- len pf) 5)) (perform ReplCorrupt))
            (let* ([aff   (slice-ref buf pf)]
                   [coll  (slice-ref buf (+ pf 1))]
                   [cf    (slice-ref buf (+ pf 2))]
                   [pkord (slice-ref buf (+ pf 3))]
                   [genk  (slice-ref buf (+ pf 4))])
              (set-field! cur pos (+ pf 5))
              (let* ([dsql (read-str16-cstr! buf len cur)]
                     [pd   (field cur pos)])
                (when (or (> pd len) (< (- len pd) 4)) (perform ReplCorrupt))
                (let* ([dlen (zext u64 (load-be u32 buf pd))]
                       [pd1  (+ pd 4)])
                  (when (< (- len pd1) dlen) (perform ReplCorrupt))
                  (set-field! cur pos (+ pd1 dlen))
                  (let ([dval
                         (if (> dlen 0)
                             (let ([dv (vec-with-cap #:types (SqlReplVal) 1)])
                               (use-view [dsub (sub-slice buf pd1 dlen)])
                               (repl-decode-raw-record dsub dlen 1 dv)
                               (match (vec-pop! dv)
                                 [(VecSome val) val]
                                 [(VecNone) (repl-null-val)]))
                             (repl-null-val))])
                    (vec-push! cols
                      (SqlReplColDef
                        cname ctype aff coll
                        (if (!= (bitand cf (REPL_COL_FLAG_NOT_NULL)) 0) (trunc u8 1) (trunc u8 0))
                        (if (!= (bitand cf (REPL_COL_FLAG_IS_PK)) 0) (trunc u8 1) (trunc u8 0))
                        (if (!= (bitand cf (REPL_COL_FLAG_IS_INT_PK)) 0) (trunc u8 1) (trunc u8 0))
                        (if (!= (bitand cf (REPL_COL_FLAG_AUTOINC)) 0) (trunc u8 1) (trunc u8 0))
                        (if (!= (bitand cf (REPL_COL_FLAG_UNIQUE)) 0) (trunc u8 1) (trunc u8 0))
                        pkord genk
                        (if (!= (bitand cf (REPL_COL_FLAG_HAS_DEFAULT)) 0) (trunc u8 1) (trunc u8 0))
                        (if (!= (bitand cf (REPL_COL_FLAG_HAS_DEFAULT_VAL)) 0) (trunc u8 1) (trunc u8 0))
                        dsql dval))))))))
        (SqlReplSchema tid epoch tname tsql without-rowid is-strict int-pk-col
                       (vec-into-boxed-slice cols))))))

(define-fn (repl-schema-cache-new) -> SqlReplSchemaCache
  (SqlReplSchemaCache (vec-new #:types ((Box SqlReplSchema)))))

(define-fn (repl-schema-cache-len [cache : (Ref SqlReplSchemaCache)]) -> u64
  (use-view [items cache -> items])
  (vec-len items))

(define-fn (repl-schema-cache-find-idx [cache : (Ref SqlReplSchemaCache)] [epoch : u64]) -> i64
  (use-view [items cache -> items])
  (use-view [(xs n) (vec-slice items)])
  (loop ([i : u64 0]) #:invariant (<= i n)
    (if (< i n)
        (let ([eq (begin
                    (use-view [b (slice-at xs i)])
                    (use-view [s (box-deref b)])
                    (= (field s table-epoch) epoch))])
          (if eq (zext i64 i) (recur (+ i 1))))
        -1)))

(define-fn (repl-schema-cache-put! [cache : (Mut SqlReplSchemaCache)] [schema : SqlReplSchema]) -> u64
  (let* ([ep  (field schema table-epoch)]
         [idx (repl-schema-cache-find-idx cache ep)]
         [bx  (box-new schema)])
    (use-view #:mut [items cache -> items])
    (if (>= idx 0)
        (ignore (vec-set! items (zext u64 idx) bx))
        (vec-push! items bx))
    ep))

(define-fn (repl-schema-cache-parse-put! [cache : (Mut SqlReplSchemaCache)]
                                         [buf : (Ref (Slice u8 len))] [len : u64]) -> bool
  (handle
    (let ([s (repl-parse-table-schema buf len)])
      (ignore (repl-schema-cache-put! cache s))
      #t)
    [(ReplCorrupt) #f]))

;; ============================================================================
;; Untrusted Structured DDL Event Parser (all 11 DDL kinds)
;; ============================================================================

(define-fn (empty-ddl-event [k : u8]) -> SqlReplDdlEvent
  (SqlReplDdlEvent k 0 0 0 0
                   (cstring-null) (cstring-null) (cstring-null)
                   (cstring-null) (cstring-null) (cstring-null)
                   0 (trunc u8 0) (trunc u8 0) (trunc u8 0)
                   #f 0 (empty-repl-index-cols)))

(define-fn (repl-parse-ddl-event! [b : (Ref (Slice u8 rlen))] [rlen : u64]
                                  [cache : (Mut SqlReplSchemaCache)]) -> SqlReplDdlEvent
  #:effects (ReplCorrupt)
  (when (= rlen 0) (perform ReplCorrupt))
  (let ([k (slice-ref b 0)])
    (cond
      [(= k (REPL_DDL_CREATE_TABLE))
       (when (< rlen 5) (perform ReplCorrupt))
       (let ([slen (zext u64 (load-be u32 b 1))])
         (when (< (- rlen 5) slen) (perform ReplCorrupt))
         (let* ([ps (begin
                      (use-view [sub (sub-slice b 5 slen)])
                      (repl-parse-table-schema sub slen))]
                [tid   (field ps table-id)]
                [ep    (field ps table-epoch)]
                [obj   (begin (use-view [tn ps -> table-name]) (cstring-clone tn))]
                [tname (begin (use-view [tn ps -> table-name]) (cstring-clone tn))]
                [tsql  (begin (use-view [sq ps -> sql]) (cstring-clone sq))])
           (ignore (repl-schema-cache-put! cache ps))
           (SqlReplDdlEvent k tid 0 ep 0
                            obj (cstring-null) (cstring-null) tname tsql (cstring-null)
                            0 (trunc u8 0) (trunc u8 0) (trunc u8 0)
                            #t ep (empty-repl-index-cols))))]
      [(= k (REPL_DDL_DROP_TABLE))
       (when (< rlen 15) (perform ReplCorrupt))
       (let* ([tid    (load-be u32 b 1)]
              [old-ep (load-be u64 b 5)]
              [cur    (ParseCursor 13)]
              [obj    (read-str16-cstr! b rlen cur)]
              [tname  (cstring-clone obj)])
         (SqlReplDdlEvent k tid old-ep 0 0
                          obj (cstring-null) (cstring-null) tname (cstring-null) (cstring-null)
                          0 (trunc u8 0) (trunc u8 0) (trunc u8 0)
                          #f 0 (empty-repl-index-cols)))]
      [(= k (REPL_DDL_ALTER_ADD_COL))
       (when (< rlen 27) (perform ReplCorrupt))
       (let* ([tid    (load-be u32 b 1)]
              [old-ep (load-be u64 b 5)]
              [new-ep (load-be u64 b 13)]
              [col-i  (zext u32 (load-be u16 b 21))]
              [slen   (zext u64 (load-be u32 b 23))])
         (when (< (- rlen 27) slen) (perform ReplCorrupt))
         (let* ([ps (begin
                      (use-view [sub (sub-slice b 27 slen)])
                      (repl-parse-table-schema sub slen))]
                [ep    (field ps table-epoch)]
                [tname (begin (use-view [tn ps -> table-name]) (cstring-clone tn))]
                [tsql  (begin (use-view [sq ps -> sql]) (cstring-clone sq))]
                [obj   (begin
                         (use-view [cols ps -> cols])
                         (use-view [(cs nc) (boxed-slice-view cols)])
                         (let ([ci (zext u64 col-i)])
                           (if (< ci nc)
                               (begin
                                 (use-view [c (slice-at cs ci)])
                                 (use-view [cn c -> name])
                                 (cstring-clone cn))
                               (cstring-clone tname))))])
           (ignore (repl-schema-cache-put! cache ps))
           (SqlReplDdlEvent k tid old-ep new-ep 0
                            obj (cstring-null) (cstring-null) tname tsql (cstring-null)
                            col-i (trunc u8 0) (trunc u8 0) (trunc u8 0)
                            #t ep (empty-repl-index-cols))))]
      [(= k (REPL_DDL_ALTER_RENAME_COL))
       (when (< rlen 27) (perform ReplCorrupt))
       (let* ([tid    (load-be u32 b 1)]
              [old-ep (load-be u64 b 5)]
              [new-ep (load-be u64 b 13)]
              [col-i  (zext u32 (load-be u16 b 21))]
              [cur    (ParseCursor 27)]
              [tname  (read-str16-cstr! b rlen cur)]
              [old-nm (read-str16-cstr! b rlen cur)]
              [new-nm (read-str16-cstr! b rlen cur)]
              [p0     (field cur pos)])
         (when (or (> p0 rlen) (< (- rlen p0) 4)) (perform ReplCorrupt))
         (let* ([slen (zext u64 (load-be u32 b p0))]
                [p1   (+ p0 4)])
           (when (< (- rlen p1) slen) (perform ReplCorrupt))
           (let* ([ps (begin
                        (use-view [sub (sub-slice b p1 slen)])
                        (repl-parse-table-schema sub slen))]
                  [ep   (field ps table-epoch)]
                  [obj  (cstring-clone new-nm)]
                  [tsql (begin (use-view [sq ps -> sql]) (cstring-clone sq))])
             (ignore (repl-schema-cache-put! cache ps))
             (SqlReplDdlEvent k tid old-ep new-ep 0
                              obj old-nm new-nm tname tsql (cstring-null)
                              col-i (trunc u8 0) (trunc u8 0) (trunc u8 0)
                              #t ep (empty-repl-index-cols)))))]
      [(= k (REPL_DDL_ALTER_RENAME_TBL))
       (when (< rlen 29) (perform ReplCorrupt))
       (let* ([old-tid (load-be u32 b 1)]
              [old-ep  (load-be u64 b 5)]
              [new-tid (load-be u32 b 13)]
              [new-ep  (load-be u64 b 17)]
              [cur     (ParseCursor 29)]
              [old-nm  (read-str16-cstr! b rlen cur)]
              [new-nm  (read-str16-cstr! b rlen cur)]
              [p0      (field cur pos)])
         (when (or (> p0 rlen) (< (- rlen p0) 4)) (perform ReplCorrupt))
         (let* ([slen (zext u64 (load-be u32 b p0))]
                [p1   (+ p0 4)])
           (when (< (- rlen p1) slen) (perform ReplCorrupt))
           (let* ([ps (begin
                        (use-view [sub (sub-slice b p1 slen)])
                        (repl-parse-table-schema sub slen))]
                  [ep    (field ps table-epoch)]
                  [obj   (cstring-clone new-nm)]
                  [tname (cstring-clone new-nm)]
                  [tsql  (begin (use-view [sq ps -> sql]) (cstring-clone sq))])
             (ignore (repl-schema-cache-put! cache ps))
             (SqlReplDdlEvent k new-tid old-ep new-ep old-tid
                              obj old-nm new-nm tname tsql (cstring-null)
                              0 (trunc u8 0) (trunc u8 0) (trunc u8 0)
                              #t ep (empty-repl-index-cols)))))]
      [(= k (REPL_DDL_CREATE_INDEX))
       (when (< rlen 14) (perform ReplCorrupt))
       (let* ([tid    (load-be u32 b 1)]
              [new-ep (load-be u64 b 5)]
              [uniq   (slice-ref b 13)]
              [cur    (ParseCursor 14)]
              [obj    (read-str16-cstr! b rlen cur)]
              [tname  (read-str16-cstr! b rlen cur)]
              [tsql   (read-str32-cstr! b rlen cur)]
              [p0     (field cur pos)])
         (when (or (> p0 rlen) (< (- rlen p0) 2)) (perform ReplCorrupt))
         (let* ([nc (zext u64 (load-be u16 b p0))]
                [p1 (+ p0 2)])
           (when (> (* nc 6) (- rlen p1)) (perform ReplCorrupt))
           (set-field! cur pos p1)
           (let ([icols (vec-with-cap #:types (SqlReplIndexCol) nc)])
             (for-index ([_i nc])
               (let* ([cname (read-str16-cstr! b rlen cur)]
                      [pc    (field cur pos)])
                 (when (or (> pc rlen) (< (- rlen pc) 4)) (perform ReplCorrupt))
                 (let ([cidx (sext i32 (load-be i16 b pc))]
                       [desc (slice-ref b (+ pc 2))]
                       [coll (slice-ref b (+ pc 3))])
                   (set-field! cur pos (+ pc 4))
                   (vec-push! icols (SqlReplIndexCol cname cidx desc coll)))))
             (SqlReplDdlEvent k tid 0 new-ep 0
                              obj (cstring-null) (cstring-null) tname tsql (cstring-null)
                              0 uniq (trunc u8 0) (trunc u8 0)
                              #f 0 (vec-into-boxed-slice icols)))))]
      [(= k (REPL_DDL_DROP_INDEX))
       (let* ([cur   (ParseCursor 1)]
              [obj   (read-str16-cstr! b rlen cur)]
              [tname (read-str16-cstr! b rlen cur)])
         (SqlReplDdlEvent k 0 0 0 0
                          obj (cstring-null) (cstring-null) tname (cstring-null) (cstring-null)
                          0 (trunc u8 0) (trunc u8 0) (trunc u8 0)
                          #f 0 (empty-repl-index-cols)))]
      [(= k (REPL_DDL_CREATE_VIEW))
       (let* ([cur  (ParseCursor 1)]
              [obj  (read-str16-cstr! b rlen cur)]
              [ssql (read-str32-cstr! b rlen cur)]
              [tsql (read-str32-cstr! b rlen cur)])
         (SqlReplDdlEvent k 0 0 0 0
                          obj (cstring-null) (cstring-null) (cstring-null) tsql ssql
                          0 (trunc u8 0) (trunc u8 0) (trunc u8 0)
                          #f 0 (empty-repl-index-cols)))]
      [(= k (REPL_DDL_DROP_VIEW))
       (let* ([cur (ParseCursor 1)]
              [obj (read-str16-cstr! b rlen cur)])
         (SqlReplDdlEvent k 0 0 0 0
                          obj (cstring-null) (cstring-null) (cstring-null) (cstring-null) (cstring-null)
                          0 (trunc u8 0) (trunc u8 0) (trunc u8 0)
                          #f 0 (empty-repl-index-cols)))]
      [(= k (REPL_DDL_CREATE_TRIGGER))
       (let* ([cur   (ParseCursor 1)]
              [obj   (read-str16-cstr! b rlen cur)]
              [tname (read-str16-cstr! b rlen cur)]
              [p0    (field cur pos)])
         (when (or (> p0 rlen) (< (- rlen p0) 2)) (perform ReplCorrupt))
         (let ([timing (slice-ref b p0)]
               [event  (slice-ref b (+ p0 1))])
           (set-field! cur pos (+ p0 2))
           (let ([tsql (read-str32-cstr! b rlen cur)])
             (SqlReplDdlEvent k 0 0 0 0
                              obj (cstring-null) (cstring-null) tname tsql (cstring-null)
                              0 (trunc u8 0) timing event
                              #f 0 (empty-repl-index-cols)))))]
      [(= k (REPL_DDL_DROP_TRIGGER))
       (let* ([cur   (ParseCursor 1)]
              [obj   (read-str16-cstr! b rlen cur)]
              [tname (read-str16-cstr! b rlen cur)])
         (SqlReplDdlEvent k 0 0 0 0
                          obj (cstring-null) (cstring-null) tname (cstring-null) (cstring-null)
                          0 (trunc u8 0) (trunc u8 0) (trunc u8 0)
                          #f 0 (empty-repl-index-cols)))]
      [(= k (REPL_DDL_ALTER_TABLE))
       (when (< rlen 25) (perform ReplCorrupt))
       (let* ([tid    (load-be u32 b 1)]
              [old-ep (load-be u64 b 5)]
              [new-ep (load-be u64 b 13)]
              [cur    (ParseCursor 25)]
              [tname  (read-str16-cstr! b rlen cur)]
              [tsql   (read-str32-cstr! b rlen cur)]
              [p0     (field cur pos)])
         (when (or (> p0 rlen) (< (- rlen p0) 4)) (perform ReplCorrupt))
         (let* ([slen (zext u64 (load-be u32 b p0))]
                [p1   (+ p0 4)])
           (when (< (- rlen p1) slen) (perform ReplCorrupt))
           (let* ([ps (begin
                        (use-view [sub (sub-slice b p1 slen)])
                        (repl-parse-table-schema sub slen))]
                  [ep  (field ps table-epoch)]
                  [obj (cstring-clone tname)])
             (ignore (repl-schema-cache-put! cache ps))
             (SqlReplDdlEvent k tid old-ep new-ep 0
                              obj (cstring-null) (cstring-null) tname tsql (cstring-null)
                              0 (trunc u8 0) (trunc u8 0) (trunc u8 0)
                              #t ep (empty-repl-index-cols)))))]
      [(or (= k (REPL_DDL_CREATE_TYPE)) (= k (REPL_DDL_DROP_TYPE)) (= k (REPL_DDL_ALTER_TYPE)))
       (let* ([cur  (ParseCursor 1)]
              [obj  (read-str16-cstr! b rlen cur)]
              [tsql (read-str32-cstr! b rlen cur)])
         (SqlReplDdlEvent k 0 0 0 0
                          obj (cstring-null) (cstring-null) (cstring-null) tsql (cstring-null)
                          0 (trunc u8 0) (trunc u8 0) (trunc u8 0)
                          #f 0 (empty-repl-index-cols)))]
      [else (perform ReplCorrupt)])))

;; ============================================================================
;; Untrusted `REPL_REC_ROW` Frame & Row Event Decoder
;; ============================================================================

(define-fn (repl-parse-row-frame [b : (Ref (Slice u8 rlen))] [rlen : u64]) -> SqlReplRowFrame
  #:effects (ReplCorrupt)
  (when (< rlen 22) (perform ReplCorrupt))
  (let ([op     (slice-ref b 0)]
        [rflags (slice-ref b 1)]
        [tid    (load-be u32 b 2)]
        [ep     (load-be u64 b 6)]
        [rowid  (load-be i64 b 14)])
    (when (and (!= op (REPL_OP_INSERT))
               (!= op (REPL_OP_UPDATE))
               (!= op (REPL_OP_DELETE)))
      (perform ReplCorrupt))
    (let ([has-pk  (!= (bitand rflags (REPL_ROW_FLAG_HAS_OLD_PK)) 0)]
          [has-aft (!= (bitand rflags (REPL_ROW_FLAG_HAS_AFTER)) 0)]
          [cur     (ParseCursor 22)]
          [pk-off  (ParseCursor 0)]
          [pk-len  (ParseCursor 0)]
          [aft-off (ParseCursor 0)]
          [aft-len (ParseCursor 0)])
      (when has-pk
        (let ([p (field cur pos)])
          (when (or (> p rlen) (< (- rlen p) 4)) (perform ReplCorrupt))
          (let ([n (zext u64 (load-be u32 b p))]
                [p1 (+ p 4)])
            (when (< (- rlen p1) n) (perform ReplCorrupt))
            (set-field! pk-off pos p1)
            (set-field! pk-len pos n)
            (set-field! cur pos (+ p1 n)))))
      (when has-aft
        (let ([p (field cur pos)])
          (when (or (> p rlen) (< (- rlen p) 4)) (perform ReplCorrupt))
          (let ([n (zext u64 (load-be u32 b p))]
                [p1 (+ p 4)])
            (when (< (- rlen p1) n) (perform ReplCorrupt))
            (set-field! aft-off pos p1)
            (set-field! aft-len pos n)
            (set-field! cur pos (+ p1 n)))))
      (SqlReplRowFrame op has-pk has-aft tid ep rowid
                       (field pk-off pos) (field pk-len pos)
                       (field aft-off pos) (field aft-len pos)))))

(define-fn (repl-decode-row-event [b : (Ref (Slice u8 rlen))] [rlen : u64]
                                  [frame : (Ref SqlReplRowFrame)]
                                  [cache : (Ref SqlReplSchemaCache)]) -> SqlReplDecodedRow
  #:effects (ReplCorrupt)
  (let ([old-pk-v (vec-new #:types (SqlReplVal))]
        [cols-v   (vec-new #:types (SqlReplVal))])
    (when (and (field frame has-old-pk) (> (field frame pk-len) 0))
      (let ([po (field frame pk-off)] [pl (field frame pk-len)])
        (when (or (> po rlen) (< (- rlen po) pl)) (perform ReplCorrupt))
        (use-view [psub (sub-slice b po pl)])
        (repl-decode-raw-record psub pl 0 old-pk-v)))
    (when (field frame has-after)
      (let ([ao (field frame aft-off)] [al (field frame aft-len)])
        (when (or (> ao rlen) (< (- rlen ao) al)) (perform ReplCorrupt))
        (let ([sidx (repl-schema-cache-find-idx cache (field frame table-epoch))])
          (if (>= sidx 0)
              (begin
                (use-view [items cache -> items])
                (use-view [(sxs sn) (vec-slice items)])
                (let ([si (zext u64 sidx)])
                  (when (>= si sn) (perform ReplCorrupt))
                  (use-view [sbx (slice-at sxs si)])
                  (use-view [sch (box-deref sbx)])
                  (use-view [scols sch -> cols])
                  (use-view [(scs snc) (boxed-slice-view scols)])
                  (use-view [asub (sub-slice b ao al)])
                  (repl-decode-raw-record asub al snc cols-v)
                  (let ([stored (vec-len cols-v)]
                        [pk-col (field sch int-pk-col)])
                    ;; Pad trailing ALTER TABLE ADD COLUMN fields (default or NULL)
                    (when (< stored snc)
                      (loop ([ci : u64 stored]) #:invariant (<= ci snc)
                        (when (< ci snc)
                          (use-view [cd (slice-at scs ci)])
                          (if (and (!= (trunc i32 ci) pk-col)
                                   (!= (field cd has-default-val) 0))
                              (begin
                                (use-view [dv cd -> default-val])
                                (vec-push! cols-v (repl-val-clone dv)))
                              (vec-push! cols-v (repl-null-val)))
                          (recur (+ ci 1)))))
                    ;; Materialize INTEGER PRIMARY KEY alias column from rowid
                    (when (and (>= pk-col 0) (< (zext u64 pk-col) (vec-len cols-v)))
                      (ignore (vec-set! cols-v (zext u64 pk-col)
                                        (repl-int-val (field frame rowid))))))))
              (begin
                (use-view [asub (sub-slice b ao al)])
                (repl-decode-raw-record asub al 0 cols-v))))))
    (SqlReplDecodedRow (vec-into-boxed-slice cols-v) (vec-into-boxed-slice old-pk-v))))

;; ============================================================================
;; ALTER TABLE ADD COLUMN Last-Column SQL Extractor
;; ============================================================================

(define-fn (ascii-space? [c : u8]) -> bool #:inline always
  (or (= c 32) (= c 9) (= c 10) (= c 11) (= c 12) (= c 13)))

(define-fn (skip-quoted-sql [s : (Ref (Slice u8 n))] [n : u64] [start : u64] [q : u8]) -> u64
  #:requires (< start n)
  #:ensures (and (> result start) (<= result n))
  (loop ([i : u64 (+ start 1)]) #:invariant (and (> i start) (<= i n))
    (if (< i n)
        (if (= (slice-ref s i) q)
            (let ([i1 (+ i 1)])
              (if (and (< i1 n) (= (slice-ref s i1) q))
                  (recur (+ i1 1))
                  i1))
            (recur (+ i 1)))
        n)))

(define-fn (skip-bracket-sql [s : (Ref (Slice u8 n))] [n : u64] [start : u64]) -> u64
  #:requires (< start n)
  #:ensures (and (> result start) (<= result n))
  (loop ([i : u64 (+ start 1)]) #:invariant (and (> i start) (<= i n))
    (if (< i n)
        (if (= (slice-ref s i) 93) ;; ']'
            (+ i 1)
            (recur (+ i 1)))
        n)))

;; Extract the newly appended column definition SQL from `CREATE TABLE ... (..., <coldef>)`.
(define-fn (repl-extract-last-col-def [s : (Ref (Slice u8 n))] [n : u64]) -> CString
  ;; 1. Find first top-level '(' (ASCII 40)
  (let ([open-pos
         (loop ([i : u64 0]) #:invariant (<= i n)
           (if (< i n)
               (let ([c (slice-ref s i)])
                 (cond
                   [(= c 40) i]
                   [(or (= c 39) (= c 34) (= c 96)) (recur (skip-quoted-sql s n i c))]
                   [(= c 91) (recur (skip-bracket-sql s n i))]
                   [else (recur (+ i 1))]))
               n))])
    (when (>= open-pos n) (return (cstring-null)))
    ;; 2. Scan matching parens tracking last depth-1 comma and closing ')'
    (let ([last-comma  (ParseCursor 0)]
          [has-comma   (ParseCursor 0)]
          [close-paren (ParseCursor 0)]
          [has-close   (ParseCursor 0)])
      (loop ([i : u64 (+ open-pos 1)] [depth : u64 1]) #:invariant (<= i n)
        (when (and (< i n) (> depth 0))
          (let ([c (slice-ref s i)])
            (cond
              [(or (= c 39) (= c 34) (= c 96)) (recur (skip-quoted-sql s n i c) depth)]
              [(= c 91) (recur (skip-bracket-sql s n i) depth)]
              [(= c 40) (recur (+ i 1) (+ depth 1))]
              [(= c 41)
               (let ([nd (- depth 1)])
                 (when (= nd 0)
                   (set-field! close-paren pos i)
                   (set-field! has-close pos 1))
                 (recur (+ i 1) nd))]
              [else
               (when (and (= c 44) (= depth 1))
                 (set-field! last-comma pos i)
                 (set-field! has-comma pos 1))
               (recur (+ i 1) depth)]))))
      (when (or (= (field has-comma pos) 0) (= (field has-close pos) 0))
        (return (cstring-null)))
      (let ([cp (field close-paren pos)]
            [lc (field last-comma pos)])
        (when (or (> cp n) (>= lc cp) (>= (+ lc 1) cp)) (return (cstring-null)))
        (let ([st (loop ([i : u64 (+ lc 1)]) #:invariant (and (<= i cp) (<= cp n))
                    (if (and (< i cp) (ascii-space? (slice-ref s i)))
                        (recur (+ i 1))
                        i))])
          (when (>= st cp) (return (cstring-null)))
          (let ([en (loop ([j : u64 cp]) #:invariant (and (<= st j) (and (<= j cp) (<= cp n)))
                      (if (and (> j st) (ascii-space? (slice-ref s (- j 1))))
                          (recur (- j 1))
                          j))])
            (when (or (<= en st) (> en n)) (return (cstring-null)))
            (let ([out-len (- en st)])
              (use-view [sub (sub-slice s st out-len)])
              (cstring-copy sub out-len))))))))

;; ============================================================================
;; Checked Raw Scan List & Replication Batch Owner
;; ============================================================================

(define-fn (repl-scan-list-new [limit : u64] [max-bytes : u64]) -> SqlReplScanList
  (SqlReplScanList (vec-new #:types (SqlReplRawRow)) limit 0 max-bytes))

;; Returns #t if stored, #f if `limit` reached.
(define-fn (repl-scan-list-push! [sl : (Mut SqlReplScanList)] [key : i64]
                                 [val : (Ref (Slice u8 vlen))] [vlen : u64]) -> bool
  (let ([lim (field sl limit)]
        [cnt (begin (use-view [rows sl -> rows]) (vec-len rows))])
    (when (and (> lim 0) (>= cnt lim)) (return #f))
    (let ([b (bytes-with-cap (+ vlen 1))])
      (when (> vlen 0) (bytes-append-slice! b val vlen))
      (bytes-push! b 0)
      (bytes-truncate! b vlen)
      (use-view #:mut [rows sl -> rows])
      (vec-push! rows (SqlReplRawRow key b))
      (set-field! sl bytes (+ (field sl bytes) vlen))
      #t)))

(define-fn (repl-scan-list-len [sl : (Ref SqlReplScanList)]) -> u64
  (use-view [rows sl -> rows])
  (vec-len rows))

(define-fn (repl-empty-ddl-event) -> SqlReplDdlEvent
  (empty-ddl-event (trunc u8 0)))

(define-fn (repl-empty-decoded-row) -> SqlReplDecodedRow
  (SqlReplDecodedRow (empty-repl-vals) (empty-repl-vals)))

(define-fn (repl-batch-new [data : Bytes] [first-lsn : u64] [last-lsn : u64]
                           [flags : u16] [has-more : i32]) -> SqlReplBatch
  (SqlReplBatch data first-lsn last-lsn flags has-more))

(define-fn (repl-batch-take-bytes! [src : (Mut Bytes)] [first-lsn : u64] [last-lsn : u64]
                                   [flags : u16] [has-more : i32]) -> SqlReplBatch
  (let ([taken (Bytes (replace-field! src data (vec-new #:types (u8))))])
    (SqlReplBatch taken first-lsn last-lsn flags has-more)))
