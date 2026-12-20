#lang bedrock

;; 100% Safe, Z3-Proven Logical Replication Wire & Storage Codec (`sqlite/repl-format.rkt`).
;;
;; Zero unsafe blocks: every slice load/store, big-endian read/write, chunk split,
;; CRC32 verification, and in-place epoch patch is statically verified by Bedrock's
;; QF_BV Z3 checker.
;;
;; Storage-agnostic: stored inside hidden CoW B+Trees (`__mvcc_repl_*`) in `DbRoot`,
;; so NVMe (POSIX CoW), S3/R2/`mem://` object storage, `:memory:`, and WASM share
;; one atomic capture, read, decode, and apply pipeline.

(require bedrock/std/vec
         bedrock/std/bytes-sugar
         "../common/bytes.rkt"
         "../common/crc32.rkt"
         "format.rkt")

(provide ReplCorrupt
         ;; Format constants
         REPL_BATCH_MAGIC
         REPL_TX_MAGIC
         REPL_FORMAT_VER
         REPL_CHUNK_MAX
         REPL_BATCH_HDR_SIZE
         REPL_BATCH_FLAG_SNAPSHOT
         ;; Record types (framed as: u8 rec_type + u32 BE rec_len + body)
         REPL_REC_RELATION
         REPL_REC_BEGIN
         REPL_REC_COMMIT
         REPL_REC_ROW
         REPL_REC_TRUNCATE
         REPL_REC_DDL
         ;; Row op codes & flags
         REPL_OP_INSERT
         REPL_OP_UPDATE
         REPL_OP_DELETE
         REPL_ROW_FLAG_HAS_OLD_PK
         REPL_ROW_FLAG_HAS_AFTER
         ;; Structured DDL kinds
         REPL_DDL_CREATE_TABLE
         REPL_DDL_DROP_TABLE
         REPL_DDL_ALTER_ADD_COL
         REPL_DDL_ALTER_RENAME_COL
         REPL_DDL_ALTER_RENAME_TBL
         REPL_DDL_CREATE_INDEX
         REPL_DDL_DROP_INDEX
         REPL_DDL_CREATE_VIEW
         REPL_DDL_DROP_VIEW
         REPL_DDL_CREATE_TRIGGER
         REPL_DDL_DROP_TRIGGER
         REPL_DDL_ALTER_TABLE
         REPL_DDL_CREATE_TYPE
         REPL_DDL_DROP_TYPE
         REPL_DDL_ALTER_TYPE
         ;; Schema & column bitflags
         REPL_SCHEMA_FLAG_WITHOUT_ROWID
         REPL_SCHEMA_FLAG_STRICT
         REPL_COL_FLAG_NOT_NULL
         REPL_COL_FLAG_IS_PK
         REPL_COL_FLAG_IS_INT_PK
         REPL_COL_FLAG_AUTOINC
         REPL_COL_FLAG_UNIQUE
         REPL_COL_FLAG_HAS_DEFAULT
         REPL_COL_FLAG_HAS_DEFAULT_VAL
         ;; Internal table names & key helpers
         repl-name-meta
         repl-name-slots
         repl-name-schemas
         repl-name-log
         repl-is-internal-name?
         repl-log-key
         repl-log-key-lsn
         repl-log-key-chunk
         ;; Record builders
         repl-append-rec!
         repl-append-begin!
         repl-append-commit!
         repl-append-row!
         repl-append-truncate!
         repl-append-relation!
         repl-append-ddl!
         repl-encode-ddl-type!
         ;; Chunking & batch framing
         ReplChunkHdr
         repl-encode-tx-chunks
         repl-parse-tx-chunk
         ReplBatchHdr
         repl-batch-wrap
         repl-batch-verify
         ;; Schema & DDL epoch patching
         repl-schema-patch-id-epoch!
         repl-schema-entry-encode
         repl-schema-entry-retired-lsn
         repl-schema-entry-retire!
         repl-schema-entry-payload
         repl-schema-entry-clone-with-epoch
         repl-ddl-patch-epochs!
         repl-collect-stream-epochs!
         ;; Slot & progress codecs
         ReplSlotData
         repl-slot-encode
         repl-slot-decode
         ReplProgressData
         repl-progress-encode
         repl-progress-decode)

(define-effect ReplCorrupt #:abort)

;; ============================================================================
;; Constants
;; ============================================================================

(define-fn (REPL_BATCH_MAGIC) -> u32 #x4C4D5242)        ;; "LMRB"
(define-fn (REPL_TX_MAGIC) -> u32 #x4C4D5254)           ;; "LMRT"
(define-fn (REPL_FORMAT_VER) -> u16 (trunc u16 1))
(define-fn (REPL_CHUNK_MAX) -> u64
  #:ensures (= result 16384)
  16384)
(define-fn (REPL_BATCH_HDR_SIZE) -> u64 44)
(define-fn (REPL_BATCH_FLAG_SNAPSHOT) -> u16 (trunc u16 1))

(define-fn (REPL_REC_RELATION) -> u8 (trunc u8 1))
(define-fn (REPL_REC_BEGIN) -> u8 (trunc u8 2))
(define-fn (REPL_REC_COMMIT) -> u8 (trunc u8 3))
(define-fn (REPL_REC_ROW) -> u8 (trunc u8 4))
(define-fn (REPL_REC_TRUNCATE) -> u8 (trunc u8 5))
(define-fn (REPL_REC_DDL) -> u8 (trunc u8 6))

(define-fn (REPL_OP_INSERT) -> u8 (trunc u8 1))
(define-fn (REPL_OP_UPDATE) -> u8 (trunc u8 2))
(define-fn (REPL_OP_DELETE) -> u8 (trunc u8 3))

(define-fn (REPL_ROW_FLAG_HAS_OLD_PK) -> u8 (trunc u8 1))
(define-fn (REPL_ROW_FLAG_HAS_AFTER) -> u8 (trunc u8 2))

(define-fn (REPL_DDL_CREATE_TABLE) -> u8 (trunc u8 1))
(define-fn (REPL_DDL_DROP_TABLE) -> u8 (trunc u8 2))
(define-fn (REPL_DDL_ALTER_ADD_COL) -> u8 (trunc u8 3))
(define-fn (REPL_DDL_ALTER_RENAME_COL) -> u8 (trunc u8 4))
(define-fn (REPL_DDL_ALTER_RENAME_TBL) -> u8 (trunc u8 5))
(define-fn (REPL_DDL_CREATE_INDEX) -> u8 (trunc u8 6))
(define-fn (REPL_DDL_DROP_INDEX) -> u8 (trunc u8 7))
(define-fn (REPL_DDL_CREATE_VIEW) -> u8 (trunc u8 8))
(define-fn (REPL_DDL_DROP_VIEW) -> u8 (trunc u8 9))
(define-fn (REPL_DDL_CREATE_TRIGGER) -> u8 (trunc u8 10))
(define-fn (REPL_DDL_DROP_TRIGGER) -> u8 (trunc u8 11))
(define-fn (REPL_DDL_ALTER_TABLE) -> u8 (trunc u8 12))
(define-fn (REPL_DDL_CREATE_TYPE) -> u8 (trunc u8 13))
(define-fn (REPL_DDL_DROP_TYPE) -> u8 (trunc u8 14))
(define-fn (REPL_DDL_ALTER_TYPE) -> u8 (trunc u8 15))

(define-fn (REPL_SCHEMA_FLAG_WITHOUT_ROWID) -> u16 (trunc u16 1))
(define-fn (REPL_SCHEMA_FLAG_STRICT) -> u16 (trunc u16 2))

(define-fn (REPL_COL_FLAG_NOT_NULL) -> u8 (trunc u8 1))
(define-fn (REPL_COL_FLAG_IS_PK) -> u8 (trunc u8 2))
(define-fn (REPL_COL_FLAG_IS_INT_PK) -> u8 (trunc u8 4))
(define-fn (REPL_COL_FLAG_AUTOINC) -> u8 (trunc u8 8))
(define-fn (REPL_COL_FLAG_UNIQUE) -> u8 (trunc u8 16))
(define-fn (REPL_COL_FLAG_HAS_DEFAULT) -> u8 (trunc u8 32))
(define-fn (REPL_COL_FLAG_HAS_DEFAULT_VAL) -> u8 (trunc u8 64))

;; ============================================================================
;; Hidden Table Names & Log Key Math
;; ============================================================================

(define-fn (repl-name-meta) -> Bytes
  (bytes-lit "__mvcc_repl_meta"))

(define-fn (repl-name-slots) -> Bytes
  (bytes-lit "__mvcc_repl_slots"))

(define-fn (repl-name-schemas) -> Bytes
  (bytes-lit "__mvcc_repl_schemas"))

(define-fn (repl-name-log) -> Bytes
  (bytes-lit "__mvcc_repl_log"))

;; Returns #t if `name` starts with "__mvcc_repl_" (12 bytes).
(define-fn (repl-is-internal-name? [name : (Ref Bytes)]) -> bool
  (let ([n (bytes-len name)])
    (if (< n 12)
        #f
        (bytes-with-slice #:types (bool) name
          (lambda ([s : (Ref (Slice u8 len))] [len : u64])
            (if (< len 12)
                #f
                (and (= (slice-ref s 0)  (trunc u8 95))   ;; '_'
                     (= (slice-ref s 1)  (trunc u8 95))   ;; '_'
                     (= (slice-ref s 2)  (trunc u8 109))  ;; 'm'
                     (= (slice-ref s 3)  (trunc u8 118))  ;; 'v'
                     (= (slice-ref s 4)  (trunc u8 99))   ;; 'c'
                     (= (slice-ref s 5)  (trunc u8 99))   ;; 'c'
                     (= (slice-ref s 6)  (trunc u8 95))   ;; '_'
                     (= (slice-ref s 7)  (trunc u8 114))  ;; 'r'
                     (= (slice-ref s 8)  (trunc u8 101))  ;; 'e'
                     (= (slice-ref s 9)  (trunc u8 112))  ;; 'p'
                     (= (slice-ref s 10) (trunc u8 108))  ;; 'l'
                     (= (slice-ref s 11) (trunc u8 95)))))))))  ;; '_'

;; Log B+Tree key: `(lsn << 16) | chunk_idx` (positive signed i64 for lsn < 2^47).
(define-fn (repl-log-key [lsn : u64] [chunk-idx : u64]) -> i64
  (let ([lo (bitand chunk-idx #xFFFF)]
        [hi (bitand lsn #x7FFFFFFFFFFF)])
    (zext i64 (bitor (shl hi 16) lo))))

(define-fn (repl-log-key-lsn [k : i64]) -> u64
  (if (< k 0) 0 (shr (zext u64 k) 16)))

(define-fn (repl-log-key-chunk [k : i64]) -> u64
  (if (< k 0) 0 (bitand (zext u64 k) #xFFFF)))

;; ============================================================================
;; Record Builders (Framed: u8 rec_type + u32 BE rec_len + body)
;; ============================================================================

(define-fn (repl-append-rec! [out : (Mut Bytes)] [rec-type : u8] [body : (Ref Bytes)]) -> Unit
  (bytes-push! out rec-type)
  (bytes-push-be-u32! out (trunc u32 (bytes-len body)))
  (bytes-append! out body))

(define-fn (repl-append-begin! [out : (Mut Bytes)] [lsn : u64] [origin-id : u64] [flags : u32]) -> Unit
  (let ([hdr (array-repeat (trunc u8 0) 25)])
    (let-view #:mut ([ms (array-slice hdr)])
      (slice-set! ms 0 (REPL_REC_BEGIN))
      (store-be! u32 ms 1 (trunc u32 20))
      (store-be! u64 ms 5 lsn)
      (store-be! u64 ms 13 origin-id)
      (store-be! u32 ms 21 flags))
    (let-view ([rs (array-slice hdr)])
      (bytes-append-slice! out rs 25))))

(define-fn (repl-append-commit! [out : (Mut Bytes)] [lsn : u64]) -> Unit
  (let ([hdr (array-repeat (trunc u8 0) 13)])
    (let-view #:mut ([ms (array-slice hdr)])
      (slice-set! ms 0 (REPL_REC_COMMIT))
      (store-be! u32 ms 1 (trunc u32 8))
      (store-be! u64 ms 5 lsn))
    (let-view ([rs (array-slice hdr)])
      (bytes-append-slice! out rs 13))))

(define-fn (repl-append-row! [out : (Mut Bytes)]
                             [op : u8]
                             [table-id : u32]
                             [table-epoch : u64]
                             [rowid : i64]
                             [old-pk : (Ref Bytes)]
                             [after-rec : (Ref Bytes)]) -> Unit
  (let* ([pk-len   (bytes-len old-pk)]
         [aft-len  (bytes-len after-rec)]
         [has-pk   (> pk-len 0)]
         [has-aft  (and (!= op (REPL_OP_DELETE)) #t)]
         [flags0   (if has-pk (REPL_ROW_FLAG_HAS_OLD_PK) (trunc u8 0))]
         [flags    (if has-aft (bitor flags0 (REPL_ROW_FLAG_HAS_AFTER)) flags0)]
         [body-len (+ 22
                      (+ (if has-pk (+ 4 pk-len) 0)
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
      (bytes-append! out old-pk))
    (when has-aft
      (bytes-push-be-u32! out (trunc u32 aft-len))
      (bytes-append! out after-rec))))

(define-fn (repl-append-truncate! [out : (Mut Bytes)]
                                  [table-id : u32]
                                  [table-epoch : u64]
                                  [table-name : (Ref Bytes)]) -> Unit
  (let* ([nlen     (bytes-len table-name)]
         [clamped  (if (> nlen #xFFFF) #xFFFF nlen)]
         [body-len (+ 14 clamped)]
         [hdr      (array-repeat (trunc u8 0) 19)])
    (let-view #:mut ([ms (array-slice hdr)])
      (slice-set! ms 0 (REPL_REC_TRUNCATE))
      (store-be! u32 ms 1 (trunc u32 body-len))
      (store-be! u32 ms 5 table-id)
      (store-be! u64 ms 9 table-epoch)
      (store-be! u16 ms 17 (trunc u16 clamped)))
    (let-view ([rs (array-slice hdr)])
      (bytes-append-slice! out rs 19))
    (when (> clamped 0)
      (bytes-append-sub! out table-name 0 clamped))))

(define-fn (repl-append-relation! [out : (Mut Bytes)] [schema-bytes : (Ref Bytes)]) -> Unit
  (repl-append-rec! out (REPL_REC_RELATION) schema-bytes))

(define-fn (repl-append-ddl! [out : (Mut Bytes)] [ddl-body : (Ref Bytes)]) -> Unit
  (repl-append-rec! out (REPL_REC_DDL) ddl-body))

;; ============================================================================
;; Transaction Chunking & Batch Envelope Framing (with CRC32 Verification)
;; ============================================================================

(define-struct ReplChunkHdr #:layout c
  [total-chunks : u16]
  [chunk-idx    : u16]
  [payload-off  : u64]
  [payload-len  : u64])

;; Split a serialized transaction stream into 1..N CRC32-checksummed chunks (<= 16 KiB payload each).
(define-fn (repl-encode-tx-chunks [tx-stream : (Ref Bytes)]) -> (Vec Bytes)
  (let* ([total-len (bytes-len tx-stream)]
         [cmax      (REPL_CHUNK_MAX)]
         [nchunks0  (if (= total-len 0) 1 (+ (shr (- total-len 1) 14) 1))]
         [nchunks   (if (> nchunks0 #xFFFF) #xFFFF nchunks0)]
         [out       (vec-new #:types (Bytes))])
    (loop ([i : u64 0] [off : u64 0]) #:invariant (and (<= i nchunks) (<= off total-len))
      (when (< i nchunks)
        (let* ([rem  (- total-len off)]
               [take (if (or (= (+ i 1) nchunks) (<= rem cmax)) rem cmax)]
               [buf  (bytes-with-cap (+ take 12))])
          (assert (<= take rem))
          (let ([hdr (array-repeat (trunc u8 0) 8)])
            (let-view #:mut ([ms (array-slice hdr)])
              (store-be! u32 ms 0 (REPL_TX_MAGIC))
              (store-be! u16 ms 4 (trunc u16 nchunks))
              (store-be! u16 ms 6 (trunc u16 i)))
            (let-view ([rs (array-slice hdr)])
              (bytes-append-slice! buf rs 8)))
          (when (> take 0)
            (bytes-append-sub! buf tx-stream off take))
          (let ([crc (bytes-crc32 buf (bytes-len buf))])
            (bytes-push-be-u32! buf crc))
          (vec-push! out buf)
          (recur (+ i 1) (+ off take)))))
    out))

;; Verify magic, bounds, and CRC32 of a stored `__mvcc_repl_log` chunk value.
(define-fn (repl-parse-tx-chunk [chunk : (Ref Bytes)]) -> ReplChunkHdr
  #:effects (ReplCorrupt)
  (let ([n (bytes-len chunk)])
    (when (< n 12) (perform ReplCorrupt))
    (let ([calc-crc (bytes-crc32 chunk (- n 4))])
      (bytes-with-slice #:types (ReplChunkHdr) chunk
        (lambda ([s : (Ref (Slice u8 len))] [len : u64])
          (when (< len 12) (perform ReplCorrupt))
          (let ([magic  (load-be u32 s 0)]
                [tot    (load-be u16 s 4)]
                [idx    (load-be u16 s 6)]
                [stored (load-be u32 s (- len 4))])
            (when (or (!= magic (REPL_TX_MAGIC))
                      (= tot (trunc u16 0))
                      (>= idx tot)
                      (!= calc-crc stored))
              (perform ReplCorrupt))
            (ReplChunkHdr tot idx 8 (- len 12))))))))

(define-struct ReplBatchHdr #:layout c
  [version   : u16]
  [flags     : u16]
  [db-id-hi  : u64]
  [db-id-lo  : u64]
  [first-lsn : u64]
  [last-lsn  : u64]
  [body-off  : u64]
  [body-len  : u64])

;; Wrap a sequence of framed batch records in the 44-byte LMRB header + trailing CRC32.
(define-fn (repl-batch-wrap [db-id : (Ref Bytes)]
                            [flags : u16]
                            [first-lsn : u64]
                            [last-lsn : u64]
                            [body : (Ref Bytes)]) -> Bytes
  (let* ([blen (bytes-len body)]
         [out  (bytes-with-cap (+ blen 48))]
         [hdr  (array-repeat (trunc u8 0) 44)])
    (let-view #:mut ([ms (array-slice hdr)])
      (store-be! u32 ms 0  (REPL_BATCH_MAGIC))
      (store-be! u16 ms 4  (REPL_FORMAT_VER))
      (store-be! u16 ms 6  flags)
      (store-be! u64 ms 24 first-lsn)
      (store-be! u64 ms 32 last-lsn)
      (store-be! u32 ms 40 (trunc u32 blen)))
    ;; Copy up to 16 bytes of db_id into header[8..23]
    (let ([dlen (bytes-len db-id)])
      (when (> dlen 0)
        (let ([take (if (> dlen 16) 16 dlen)])
          (bytes-with-slice #:types (Unit) db-id
            (lambda ([ds : (Ref (Slice u8 dn))] [dn : u64])
              (let ([t (if (> take dn) dn take)])
                (let-view #:mut ([ms (array-slice hdr)])
                  (for-index ([i t])
                    (slice-set! ms (+ 8 i) (slice-ref ds i))))))))))
    (let-view ([rs (array-slice hdr)])
      (bytes-append-slice! out rs 44))
    (when (> blen 0)
      (bytes-append! out body))
    (let ([crc (bytes-crc32 out (bytes-len out))])
      (bytes-push-be-u32! out crc))
    out))

;; Verify LMRB batch magic, version, length, and CRC32 over a raw slice.
(define-fn (repl-batch-verify [buf : (Ref (Slice u8 n))] [n : u64]) -> ReplBatchHdr
  #:effects (ReplCorrupt)
  (when (< n 48) (perform ReplCorrupt))
  (let* ([magic  (load-be u32 buf 0)]
         [ver    (load-be u16 buf 4)]
         [flags  (load-be u16 buf 6)]
         [id-hi  (load-be u64 buf 8)]
         [id-lo  (load-be u64 buf 16)]
         [flsn   (load-be u64 buf 24)]
         [llsn   (load-be u64 buf 32)]
         [blen   (zext u64 (load-be u32 buf 40))]
         [stored (load-be u32 buf (- n 4))])
    (when (or (!= magic (REPL_BATCH_MAGIC))
              (!= ver (REPL_FORMAT_VER))
              (!= (+ 48 blen) n))
      (perform ReplCorrupt))
    (let ([calc (let-view ([prefix (sub-slice buf 0 (- n 4))])
                  (crc32-slice prefix (- n 4)))])
      (when (!= calc stored) (perform ReplCorrupt))
      (ReplBatchHdr ver flags id-hi id-lo flsn llsn 44 blen))))

;; ============================================================================
;; Schema & Structured DDL In-Place Epoch Patchers
;; ============================================================================

;; Patch `table_id` at [0..3] and `table_epoch` at [4..11] in an encoded `TableSchema`.
(define-fn (repl-schema-patch-id-epoch! [schema : (Mut Bytes)] [tid : u32] [epoch : u64]) -> Unit
  (bytes-with-mut-slice #:types (Unit) schema
    (lambda ([s : (Mut (Slice u8 n))] [n : u64])
      (when (>= n 12)
        (store-be! u32 s 0 tid)
        (store-be! u64 s 4 epoch)))))

;; Encode a `__mvcc_repl_schemas` value: `[0..7] retired_lsn` + `[8..] TableSchema`.
(define-fn (repl-schema-entry-encode [retired-lsn : u64] [schema : (Ref Bytes)]) -> Bytes
  (let ([out (bytes-with-cap (+ 8 (bytes-len schema)))])
    (bytes-push-be-u64! out retired-lsn)
    (bytes-append! out schema)
    out))

(define-fn (repl-schema-entry-retired-lsn [entry : (Ref Bytes)]) -> u64
  (bytes-with-slice #:types (u64) entry
    (lambda ([s : (Ref (Slice u8 n))] [n : u64])
      (if (< n 8) 0 (load-be u64 s 0)))))

(define-fn (repl-schema-entry-retire! [entry : (Mut Bytes)] [retired-lsn : u64]) -> Unit
  (bytes-with-mut-slice #:types (Unit) entry
    (lambda ([s : (Mut (Slice u8 n))] [n : u64])
      (when (>= n 8)
        (store-be! u64 s 0 retired-lsn)))))

;; Extract the raw `TableSchema` payload from a `__mvcc_repl_schemas` value (`entry[8..]`).
(define-fn (repl-schema-entry-payload [entry : (Ref Bytes)]) -> Bytes
  (let ([n (bytes-len entry)])
    (if (<= n 8)
        (bytes-empty)
        (let ([out (bytes-with-cap (- n 8))])
          (bytes-append-sub! out entry 8 (- n 8))
          out))))

;; Clone an existing `__mvcc_repl_schemas` entry with `retired_lsn = 0` and patched `new_epoch`.
(define-fn (repl-schema-entry-clone-with-epoch [entry : (Ref Bytes)] [tid : u32] [new-ep : u64]) -> Bytes
  (let ([schema (repl-schema-entry-payload entry)])
    (repl-schema-patch-id-epoch! schema tid new-ep)
    (repl-schema-entry-encode 0 schema)))

;; Patch committed `(old_ep, new_ep)` into a structured `REPL_REC_DDL` payload produced by `schema.brk`.
;; Fixed layout per `ddl_kind`:
;;   CREATE_TABLE (1):       [0]=1, [1..4]=schema_len, [5..]=TableSchema
;;   DROP_TABLE (2):         [0]=2, [1..4]=tid, [5..12]=old_ep, ...
;;   ALTER_ADD_COL (3):      [0]=3, [1..4]=tid, [5..12]=old_ep, [13..20]=new_ep, [21..22]=col_idx, [23..26]=schema_len, [27..]=TableSchema
;;   ALTER_RENAME_COL (4):   [0]=4, [1..4]=tid, [5..12]=old_ep, [13..20]=new_ep, [21..22]=col_idx, [23..26]=schema_off, ...
;;   ALTER_RENAME_TBL (5):   [0]=5, [1..4]=old_tid, [5..12]=old_ep, [13..16]=new_tid, [17..24]=new_ep, [25..28]=schema_off, ...
;;   CREATE_INDEX (6):       [0]=6, [1..4]=tid, [5..12]=new_ep, ...
(define-fn (repl-ddl-patch-epochs! [ddl : (Mut Bytes)]
                                   [tid : u32]
                                   [old-ep : u64]
                                   [new-ep : u64]) -> Unit
  (bytes-with-mut-slice #:types (Unit) ddl
    (lambda ([s : (Mut (Slice u8 n))] [n : u64])
      (when (> n 0)
        (let ([k (slice-ref s 0)])
          (cond
            [(= k (REPL_DDL_CREATE_TABLE))
             (when (>= n 17)
               (store-be! u32 s 5 tid)
               (store-be! u64 s 9 new-ep))]
            [(= k (REPL_DDL_DROP_TABLE))
             (when (>= n 13)
               (store-be! u32 s 1 tid)
               (store-be! u64 s 5 old-ep))]
            [(= k (REPL_DDL_ALTER_ADD_COL))
             (when (>= n 39)
               (store-be! u32 s 1 tid)
               (store-be! u64 s 5 old-ep)
               (store-be! u64 s 13 new-ep)
               (store-be! u32 s 27 tid)
               (store-be! u64 s 31 new-ep))]
            [(= k (REPL_DDL_ALTER_RENAME_COL))
             (when (>= n 27)
               (store-be! u32 s 1 tid)
               (store-be! u64 s 5 old-ep)
               (store-be! u64 s 13 new-ep)
               (let ([soff (zext u64 (load-be u32 s 23))])
                 (when (and (<= soff n) (>= (- n soff) 12))
                   (store-be! u32 s soff tid)
                   (store-be! u64 s (+ soff 4) new-ep))))]
            [(= k (REPL_DDL_ALTER_RENAME_TBL))
             (when (>= n 29)
               (store-be! u64 s 5 old-ep)
               (store-be! u32 s 13 tid)
               (store-be! u64 s 17 new-ep)
               (let ([soff (zext u64 (load-be u32 s 25))])
                 (when (and (<= soff n) (>= (- n soff) 12))
                   (store-be! u32 s soff tid)
                   (store-be! u64 s (+ soff 4) new-ep))))]
            [(= k (REPL_DDL_CREATE_INDEX))
             (when (>= n 13)
               (store-be! u32 s 1 tid)
               (store-be! u64 s 5 new-ep))]
            [(= k (REPL_DDL_ALTER_TABLE))
             (when (>= n 25)
               (store-be! u32 s 1 tid)
               (store-be! u64 s 5 old-ep)
               (store-be! u64 s 13 new-ep)
               (let ([soff (zext u64 (load-be u32 s 21))])
                 (when (and (<= soff n) (>= (- n soff) 12))
                   (store-be! u32 s soff tid)
                   (store-be! u64 s (+ soff 4) new-ep))))]
            [else (void)]))))))

;; ============================================================================
;; Referenced Schema Epoch Collector (for Self-Describing Batch Assembly)
;; ============================================================================

(define-fn (repl-u64-vec-get [v : (Ref (Vec u64))] [idx : u64]) -> u64
  (vec-with-ref #:types (u64 u64) v idx (lambda ([r : (Ref u64)]) (deref r)) 0))

(define-fn (u64-vec-has? [v : (Ref (Vec u64))] [x : u64]) -> bool
  (let ([n (vec-len v)])
    (loop ([i : u64 0]) #:invariant (<= i n)
      (if (< i n)
          (if (= (repl-u64-vec-get v i) x)
              #t
              (recur (+ i 1)))
          #f))))

(define-fn (u64-vec-push-unique! [v : (Mut (Vec u64))] [x : u64]) -> Unit
  (when (and (> x 0) (not (u64-vec-has? v x)))
    (vec-push! v x)))

;; Scan framed records in `stream` and push every referenced `table_epoch` (from ROW & TRUNCATE)
;; into `epochs` (deduplicated) so `db_repl_read` can prepend `REPL_REC_RELATION` descriptors.
(define-fn (repl-collect-stream-epochs! [stream : (Ref Bytes)] [epochs : (Mut (Vec u64))]) -> Unit
  #:effects (ReplCorrupt)
  (bytes-with-slice #:types (Unit) stream
    (lambda ([s : (Ref (Slice u8 n))] [n : u64])
      (loop ([pos : u64 0]) #:invariant (<= pos n)
        (when (< pos n)
          (when (< (- n pos) 5) (perform ReplCorrupt))
          (let ([rtype (slice-ref s pos)]
                [rlen  (zext u64 (load-be u32 s (+ pos 1)))])
            (let ([boff (+ pos 5)])
              (assert (<= boff n))
              (when (< (- n boff) rlen) (perform ReplCorrupt))
              (let ([next (+ boff rlen)])
                (when (> next n) (perform ReplCorrupt))
                (cond
                  [(= rtype (REPL_REC_ROW))
                   (when (and (>= rlen 14) (>= n 14) (<= boff (- n 14)))
                     (let ([ep (load-be u64 s (+ boff 6))])
                       (u64-vec-push-unique! epochs ep)))]
                  [(= rtype (REPL_REC_TRUNCATE))
                   (when (and (>= rlen 12) (>= n 12) (<= boff (- n 12)))
                     (let ([ep (load-be u64 s (+ boff 4))])
                       (u64-vec-push-unique! epochs ep)))]
                  [else (void)])
                (recur next)))))))))

;; ============================================================================
;; Slot & Subscriber Progress Entry Codecs
;; ============================================================================

(define-struct ReplSlotData #:layout c
  [confirmed-lsn : u64]
  [snapshot-lsn  : u64]
  [flags         : u32]
  [name          : Bytes])

(define-fn (repl-slot-encode [confirmed-lsn : u64]
                             [snapshot-lsn : u64]
                             [flags : u32]
                             [name : (Ref Bytes)]) -> Bytes
  (let* ([nlen    (bytes-len name)]
         [clamped (if (> nlen #xFFFF) #xFFFF nlen)]
         [out     (bytes-with-cap (+ 22 clamped))]
         [hdr     (array-repeat (trunc u8 0) 22)])
    (let-view #:mut ([ms (array-slice hdr)])
      (store-be! u64 ms 0  confirmed-lsn)
      (store-be! u64 ms 8  snapshot-lsn)
      (store-be! u32 ms 16 flags)
      (store-be! u16 ms 20 (trunc u16 clamped)))
    (let-view ([rs (array-slice hdr)])
      (bytes-append-slice! out rs 22))
    (when (> clamped 0)
      (bytes-append-sub! out name 0 clamped))
    out))

(define-fn (repl-slot-decode [buf : (Ref Bytes)]) -> ReplSlotData
  #:effects (ReplCorrupt)
  (bytes-with-slice #:types (ReplSlotData) buf
    (lambda ([s : (Ref (Slice u8 n))] [n : u64])
      (when (< n 22) (perform ReplCorrupt))
      (let ([clsn (load-be u64 s 0)]
            [slsn (load-be u64 s 8)]
            [flg  (load-be u32 s 16)]
            [nlen (zext u64 (load-be u16 s 20))])
        (when (< (- n 22) nlen) (perform ReplCorrupt))
        (let ([nm (if (= nlen 0)
                      (bytes-empty)
                      (let-view ([sub (sub-slice s 22 nlen)])
                        (bytes-from-slice sub nlen)))])
          (ReplSlotData clsn slsn flg nm))))))

(define-struct ReplProgressData #:layout c
  [source-db-id : Bytes]
  [applied-lsn  : u64]
  [last-origin  : u64])

(define-fn (repl-progress-encode [source-db-id : (Ref Bytes)]
                                 [applied-lsn : u64]
                                 [last-origin : u64]) -> Bytes
  (let ([out (bytes-with-cap 32)]
        [buf (array-repeat (trunc u8 0) 32)])
    (let ([dlen (bytes-len source-db-id)])
      (when (> dlen 0)
        (let ([take (if (> dlen 16) 16 dlen)])
          (bytes-with-slice #:types (Unit) source-db-id
            (lambda ([ds : (Ref (Slice u8 dn))] [dn : u64])
              (let ([t (if (> take dn) dn take)])
                (let-view #:mut ([ms (array-slice buf)])
                  (for-index ([i t])
                    (slice-set! ms i (slice-ref ds i))))))))))
    (let-view #:mut ([ms (array-slice buf)])
      (store-be! u64 ms 16 applied-lsn)
      (store-be! u64 ms 24 last-origin))
    (let-view ([rs (array-slice buf)])
      (bytes-append-slice! out rs 32))
    out))

(define-fn (repl-progress-decode [raw : (Ref Bytes)]) -> ReplProgressData
  #:effects (ReplCorrupt)
  (bytes-with-slice #:types (ReplProgressData) raw
    (lambda ([s : (Ref (Slice u8 n))] [n : u64])
      (when (< n 32) (perform ReplCorrupt))
      (let ([sid  (let-view ([sub (sub-slice s 0 16)]) (bytes-from-slice sub 16))]
            [alsn (load-be u64 s 16)]
            [orig (load-be u64 s 24)])
        (ReplProgressData sid alsn orig)))))

;; ============================================================================
;; Kernel Unit Tests (`./bin/lang-maker test sqlite/repl-format.rkt`)
;; ============================================================================

(define-test repl-format-roundtrip
  (let ([body (bytes-with-cap 256)]
        [dbid (bytes-lit "0123456789ABCDEF")]
        [pk   (bytes-empty)]
        [rec  (bytes-lit "hello-row")]
        [tname (bytes-lit "users")])
    (repl-append-begin! body 42 7 0)
    (repl-append-row! body (REPL_OP_INSERT) (trunc u32 3) 99 1001 pk rec)
    (repl-append-truncate! body (trunc u32 3) 99 tname)
    (repl-append-commit! body 42)
    (let* ([eps (vec-new #:types (u64))]
           [ok-eps (handle
                     (begin (repl-collect-stream-epochs! body eps)
                            (and (= (vec-len eps) 1) (= (repl-u64-vec-get eps 0) 99)))
                     [(ReplCorrupt) #f])]
           [batch (repl-batch-wrap dbid (trunc u16 0) 42 42 body)]
           [ok-hdr
            (bytes-with-slice #:types (bool) batch
              (lambda ([s : (Ref (Slice u8 n))] [n : u64])
                (let ([hdr (handle
                             (repl-batch-verify s n)
                             [(ReplCorrupt) (ReplBatchHdr (trunc u16 0) (trunc u16 0) 0 0 0 0 0 0)])])
                  (and (= (field hdr version) (REPL_FORMAT_VER))
                       (= (field hdr first-lsn) 42)
                       (= (field hdr last-lsn) 42)
                       (= (field hdr body-len) (bytes-len body))))))]
           [bad (bytes-clone batch)])
      (bytes-set! bad 10 (bitxor (bytes-get bad 10) (trunc u8 1)))
      (let ([caught
             (bytes-with-slice #:types (bool) bad
               (lambda ([s : (Ref (Slice u8 n))] [n : u64])
                 (handle
                   (let ([_h (repl-batch-verify s n)]) #f)
                   [(ReplCorrupt) #t])))])
        (and ok-eps ok-hdr caught)))))

(define-test repl-format-chunks-and-slots
  (let ([big (bytes-with-cap 40000)])
    (bytes-append-zeros! big 35000)
    (let* ([chunks (repl-encode-tx-chunks big)]
           [ok-cnt (= (vec-len chunks) 3)]
           [rebuilt (bytes-with-cap 40000)])
      (var ([ok-ch : bool #t])
        (for-index ([i 3])
          (vec-with-ref #:types (Bytes Unit) chunks i
            (lambda ([ch : (Ref Bytes)])
              (let ([h (handle
                         (repl-parse-tx-chunk ch)
                         [(ReplCorrupt) (ReplChunkHdr (trunc u16 0) (trunc u16 0) 0 0)])])
                (unless (and (= (field h total-chunks) (trunc u16 3))
                             (= (field h chunk-idx) (trunc u16 i)))
                  (set! ok-ch #f))
                (bytes-append-sub! rebuilt ch (field h payload-off) (field h payload-len))))
            (void)))
        (let* ([ok-len (= (bytes-len rebuilt) 35000)]
               [nm  (bytes-lit "analytics_sub")]
               [enc (repl-slot-encode 100 50 (trunc u32 3) nm)]
               [dec (handle (repl-slot-decode enc)
                      [(ReplCorrupt) (ReplSlotData 0 0 (trunc u32 0) (bytes-empty))])]
               [ok-slot (and (= (field dec confirmed-lsn) 100)
                             (= (field dec snapshot-lsn) 50)
                             (= (field dec flags) (trunc u32 3))
                             (bytes-eq (field dec name) nm))]
               [ok-names (and (repl-is-internal-name? (repl-name-log))
                              (repl-is-internal-name? (repl-name-slots))
                              (not (repl-is-internal-name? (bytes-lit "users"))))])
          (and ok-cnt ok-ch ok-len ok-slot ok-names))))))

(define-fn (repl-encode-ddl-type! [kind : u8]
                                  [type-name : (Ref (Slice u8 tn))] [tn : u64]
                                  [sql : (Ref (Slice u8 sn))] [sn : u64]
                                  [out-ev : (Mut Bytes)]) -> Unit
  (bytes-push! out-ev kind)
  (let ([tlen (if (> tn #xFFFF) #xFFFF tn)])
    (bytes-push-be-u16! out-ev (trunc u16 tlen))
    (when (> tlen 0)
      (use-view [sub (sub-slice type-name 0 tlen)])
      (bytes-append-slice! out-ev sub tlen)))
  (let ([slen (if (> sn #xFFFFFFFF) #xFFFFFFFF sn)])
    (bytes-push-be-u32! out-ev (trunc u32 slen))
    (when (> slen 0)
      (use-view [sub (sub-slice sql 0 slen)])
      (bytes-append-slice! out-ev sub slen))))
