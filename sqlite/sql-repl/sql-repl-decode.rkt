#lang bedrock

;; Safe, Z3-Verified Offline Structured Replication Decoder, Chunk Reassembler,
;; and Scan-List Finders (`sqlite/sql-repl-decode.rkt`).
;;
;; Dogfoods Bedrock's nullable `(CFn ...)` C function pointers (`cfn-null?`, `cfn-call`)
;; for the 5 structured CDC callbacks (`on_begin`, `on_ddl`, `on_row`, `on_truncate`,
;; `on_commit`). Every binary frame read, varint, record decode, and schema cache
;; lookup is statically proven in-bounds by Z3; `unsafe` is confined strictly to
;; raw C-ABI pointer marshaling and `cfn-call` dispatch.

(require bedrock/unsafe
         bedrock/std/vec
         bedrock/std/cstring
         "../common/bytes.rkt"
         "../format/repl-format.rkt"
         "sql-repl-codec.rkt")

(provide ReplAbiTableSchema
         ReplAbiDdlEvent
         ReplAbiRowEvent
         ReplAbiCallbacks
         SqlReplChunkReassembler
         sql-repl-schema-fill-abi!
         sql-repl-ddl-fill-abi!
         sql-repl-decode
         sql-repl-reassembler-init!
         sql-repl-reassembler-drop!
         sql-repl-read-on-chunk!
         sql-repl-find-slot
         sql-repl-find-progress
         sql-repl-scan-min-confirmed)

;; ============================================================================
;; C-ABI Structs Matching `include/mvcc_sqlite.h` Bit-for-Bit
;; ============================================================================

;; Matches `db_repl_table_schema`
(define-struct ReplAbiTableSchema #:layout c
  [table-id      : u32]
  [table-epoch   : u64]
  [table-name    : (Ptr u8)]
  [sql           : (Ptr u8)]
  [without-rowid : u8]
  [is-strict     : u8]
  [int-pk-col    : i32]
  [ncols         : u32]
  [cols          : (Ptr u8)])

;; Matches `db_repl_ddl_event`
(define-struct ReplAbiDdlEvent #:layout c
  [kind            : u8]
  [table-id        : u32]
  [old-table-epoch : u64]
  [new-table-epoch : u64]
  [old-table-id    : u32]
  [object-name     : (Ptr u8)]
  [old-name        : (Ptr u8)]
  [new-name        : (Ptr u8)]
  [table-name      : (Ptr u8)]
  [sql             : (Ptr u8)]
  [select-sql      : (Ptr u8)]
  [col-index       : u32]
  [is-unique       : u8]
  [timing          : u8]
  [event           : u8]
  [n-index-cols    : u32]
  [index-cols      : (Ptr u8)]
  [schema          : (Ptr ReplAbiTableSchema)])

;; Matches `db_repl_row_event`
(define-struct ReplAbiRowEvent #:layout c
  [op       : u8]
  [rowid    : i64]
  [schema   : (Ptr ReplAbiTableSchema)]
  [ncols    : u32]
  [cols     : (Ptr u8)]
  [n-old-pk : u32]
  [old-pk   : (Ptr u8)])

;; Matches `db_repl_callbacks` using nullable `(CFn ...)`
(define-struct ReplAbiCallbacks #:layout c
  [on-begin    : (CFn ((Ptr u8) (Ptr u8) u64 u64 u32) -> i32)]
  [on-ddl      : (CFn ((Ptr u8) (Ptr ReplAbiDdlEvent)) -> i32)]
  [on-row      : (CFn ((Ptr u8) (Ptr ReplAbiRowEvent)) -> i32)]
  [on-truncate : (CFn ((Ptr u8) (Ptr ReplAbiTableSchema)) -> i32)]
  [on-commit   : (CFn ((Ptr u8) u64) -> i32)])

;; Chunk reassembler state machine for `db_repl_read`
(define-struct SqlReplChunkReassembler #:layout c
  [cur-tx         : Bytes]
  [max-bytes      : u64]
  [tx-count       : u64]
  [first-lsn      : u64]
  [last-lsn       : u64]
  [in-tx          : bool]
  [cur-lsn        : u64]
  [cur-total      : u16]
  [cur-next       : u16]
  [check-has-more : bool]
  [has-more       : i32]
  [err            : i32])

(define-const CSTR_EMPTY_NUL : (Array u8 1) (array-make 0))
(define-const DB_OK_RC       : i32 0)
(define-const DB_CORRUPT_RC  : i32 11)
(define-const DB_MISUSE_RC   : i32 21)

;; ============================================================================
;; ABI Projection Helpers
;; ============================================================================

(define-fn (cstr-raw-ptr [s : (Ref CString)]) -> (Ptr u8) #:inline always
  (unsafe (field s ptr)))

(define-fn (empty-abi-schema) -> ReplAbiTableSchema #:inline always
  (unsafe
    (ReplAbiTableSchema 0 0 (null-ptr u8) (null-ptr u8) 0 0 0 0 (null-ptr u8))))

(define-fn (sql-repl-schema-fill-abi! [s : (Ref SqlReplSchema)]
                                      [out : (Mut ReplAbiTableSchema)]) -> Unit
  (with-view ([tname s -> table-name]
              [tsql  s -> sql]
              [cols  s -> cols])
    (let-view ([(cs nc) (boxed-slice-view cols)])
      (let ([cols-ptr : (Ptr u8)
             (unsafe (if (> nc 0)
                         (ptr-cast u8 (slice-as-ptr cs))
                         (null-ptr u8)))])
        (mut-set! out
          (ReplAbiTableSchema
            (field s table-id)
            (field s table-epoch)
            (cstr-raw-ptr tname)
            (cstr-raw-ptr tsql)
            (field s without-rowid)
            (field s is-strict)
            (field s int-pk-col)
            (trunc u32 nc)
            cols-ptr))))))

(define-fn (fill-schema-from-cache! [cache : (Ref SqlReplSchemaCache)] [epoch : u64]
                                    [out : (Mut ReplAbiTableSchema)]) -> bool
  (let ([idx (repl-schema-cache-find-idx cache epoch)])
    (when (< idx 0) (return #f))
    (with-view ([items cache -> items])
      (let-view ([(xs n) (vec-slice items)])
        (let ([ui (zext u64 idx)])
          (when (>= ui n) (return #f))
          (let-view ([bx (slice-at xs ui)] [sch (box-deref bx)])
            (sql-repl-schema-fill-abi! sch out)
            #t))))))

(define-fn (sql-repl-ddl-fill-abi! [src : (Ref SqlReplDdlEvent)]
                                   [cache : (Ref SqlReplSchemaCache)]
                                   [sch-buf : (Mut ReplAbiTableSchema)]
                                   [out : (Mut ReplAbiDdlEvent)]) -> Unit
  (let ([has-sch (and (field src has-schema)
                      (fill-schema-from-cache! cache (field src schema-epoch) sch-buf))])
    (with-view ([obj  src -> object-name]
                [oldn src -> old-name]
                [newn src -> new-name]
                [tnm  src -> table-name]
                [tsql src -> sql]
                [ssql src -> select-sql]
                [icols src -> index-cols])
      (let-view ([(ics nic) (boxed-slice-view icols)])
        (let ([ic-ptr : (Ptr u8)
               (unsafe (if (> nic 0)
                           (ptr-cast u8 (slice-as-ptr ics))
                           (null-ptr u8)))]
              [sch-ptr : (Ptr ReplAbiTableSchema)
               (unsafe (if has-sch
                           (mut-as-ptr sch-buf)
                           (null-ptr ReplAbiTableSchema)))])
          (mut-set! out
            (ReplAbiDdlEvent
              (field src kind)
              (field src table-id)
              (field src old-table-epoch)
              (field src new-table-epoch)
              (field src old-table-id)
              (cstr-raw-ptr obj)
              (cstr-raw-ptr oldn)
              (cstr-raw-ptr newn)
              (cstr-raw-ptr tnm)
              (cstr-raw-ptr tsql)
              (cstr-raw-ptr ssql)
              (field src col-index)
              (field src is-unique)
              (field src timing)
              (field src event)
              (trunc u32 nic)
              ic-ptr
              sch-ptr)))))))

;; ============================================================================
;; 100% Offline Structured CDC Decoder (`db_repl_decode`)
;; ============================================================================

(define-fn (sql-repl-decode-slice [buf : (Ref (Slice u8 len))] [len : u64]
                                  [db-id : (Ptr u8)]
                                  [cbs : (Ref ReplAbiCallbacks)]
                                  [user-data : (Ptr u8)]) -> i32
  (let ([hdr (handle (repl-batch-verify buf len)
               [(ReplCorrupt) (return DB_CORRUPT_RC)])])
    (let ([boff (field hdr body-off)]
          [blen (field hdr body-len)])
      (when (or (> boff len) (> blen (- len boff)))
        (return DB_CORRUPT_RC))
      (let ([end (+ boff blen)]
            [cache (repl-schema-cache-new)])
        (var [rc : i32 DB_OK_RC])
        (loop ([p : u64 boff]) #:invariant (and (<= p end) (<= end len))
          (when (and (< p end) (= rc DB_OK_RC))
            (when (< (- end p) 5)
              (set! rc DB_CORRUPT_RC)
              (return rc))
            (let* ([rtype (slice-ref buf p)]
                   [rlen  (zext u64 (load-be u32 buf (+ p 1)))]
                   [bo    (+ p 5)])
              (when (or (> bo end) (< (- end bo) rlen) (> bo len) (< (- len bo) rlen))
                (set! rc DB_CORRUPT_RC)
                (return rc))
              (let ([next-p (+ bo rlen)])
                (let-view ([body (sub-slice buf bo rlen)])
                  (cond
                    [(= rtype (REPL_REC_RELATION))
                     (unless (repl-schema-cache-parse-put! cache body rlen)
                       (set! rc DB_CORRUPT_RC))]
                    [(= rtype (REPL_REC_BEGIN))
                     (if (< rlen 20)
                         (set! rc DB_CORRUPT_RC)
                         (let ([lsn  (load-be u64 body 0)]
                               [orig (load-be u64 body 8)]
                               [txf  (load-be u32 body 16)]
                               [cb   (field cbs on-begin)])
                           (unless (cfn-null? cb)
                             (set! rc (unsafe (cfn-call cb user-data db-id lsn orig txf))))))]
                    [(= rtype (REPL_REC_COMMIT))
                     (if (< rlen 8)
                         (set! rc DB_CORRUPT_RC)
                         (let ([lsn (load-be u64 body 0)]
                               [cb  (field cbs on-commit)])
                           (unless (cfn-null? cb)
                             (set! rc (unsafe (cfn-call cb user-data lsn))))))]
                    [(= rtype (REPL_REC_TRUNCATE))
                     (if (< rlen 14)
                         (set! rc DB_CORRUPT_RC)
                         (let ([tid  (load-be u32 body 0)]
                               [ep   (load-be u64 body 4)]
                               [nlen (zext u64 (load-be u16 body 12))])
                           (if (< (- rlen 14) nlen)
                               (set! rc DB_CORRUPT_RC)
                               (let ([cb (field cbs on-truncate)])
                                 (unless (cfn-null? cb)
                                   (var [abi-sch : ReplAbiTableSchema (empty-abi-schema)])
                                   (if (fill-schema-from-cache! cache ep abi-sch)
                                       (set! rc (unsafe (cfn-call cb user-data (mut-as-ptr abi-sch))))
                                       (let ([fb-name (if (> nlen 0)
                                                          (let-view ([ns (sub-slice body 14 nlen)])
                                                            (cstring-copy ns nlen))
                                                          (cstring-null))])
                                         (let ([tptr : (Ptr u8)
                                                (if (> nlen 0)
                                                    (cstr-raw-ptr fb-name)
                                                    (let-view ([es (array-slice CSTR_EMPTY_NUL)])
                                                      (unsafe (slice-as-ptr es))))])
                                           (set! abi-sch
                                             (ReplAbiTableSchema tid ep tptr
                                               (unsafe (null-ptr u8)) 0 0 -1 0
                                               (unsafe (null-ptr u8))))
                                           (set! rc (unsafe (cfn-call cb user-data (mut-as-ptr abi-sch))))))))))))]
                    [(= rtype (REPL_REC_DDL))
                     (handle
                       (let ([dev (repl-parse-ddl-event! body rlen cache)]
                             [cb  (field cbs on-ddl)])
                         (unless (cfn-null? cb)
                           (var [abi-sch : ReplAbiTableSchema (empty-abi-schema)])
                           (var [abi-ev  : ReplAbiDdlEvent
                                 (unsafe
                                   (ReplAbiDdlEvent 0 0 0 0 0
                                     (null-ptr u8) (null-ptr u8) (null-ptr u8)
                                     (null-ptr u8) (null-ptr u8) (null-ptr u8)
                                     0 0 0 0 0 (null-ptr u8) (null-ptr ReplAbiTableSchema)))])
                           (sql-repl-ddl-fill-abi! dev cache abi-sch abi-ev)
                           (set! rc (unsafe (cfn-call cb user-data (mut-as-ptr abi-ev))))))
                       [(ReplCorrupt) (set! rc DB_CORRUPT_RC)])]
                    [(= rtype (REPL_REC_ROW))
                     (handle
                       (let ([frame (repl-parse-row-frame body rlen)]
                             [cb    (field cbs on-row)])
                         (unless (cfn-null? cb)
                           (let ([dec (repl-decode-row-event body rlen frame cache)])
                             (var [abi-sch : ReplAbiTableSchema (empty-abi-schema)])
                             (unless (fill-schema-from-cache! cache (field frame table-epoch) abi-sch)
                               (set! abi-sch
                                 (ReplAbiTableSchema
                                   (field frame table-id)
                                   (field frame table-epoch)
                                   (unsafe (null-ptr u8))
                                   (unsafe (null-ptr u8))
                                   0 0 -1 0 (unsafe (null-ptr u8)))))
                             (with-view ([dcols dec -> cols]
                                         [dpk   dec -> old-pk])
                               (let-view ([(cs nc) (boxed-slice-view dcols)]
                                          [(ps np) (boxed-slice-view dpk)])
                                 (let ([cptr : (Ptr u8)
                                        (unsafe (if (> nc 0) (ptr-cast u8 (slice-as-ptr cs)) (null-ptr u8)))]
                                       [pptr : (Ptr u8)
                                        (unsafe (if (> np 0) (ptr-cast u8 (slice-as-ptr ps)) (null-ptr u8)))])
                                   (var [rev : ReplAbiRowEvent
                                         (ReplAbiRowEvent
                                           (field frame op)
                                           (field frame rowid)
                                           (unsafe (mut-as-ptr abi-sch))
                                           (trunc u32 nc) cptr
                                           (trunc u32 np) pptr)])
                                   (set! rc (unsafe (cfn-call cb user-data (mut-as-ptr rev))))))))))
                       [(ReplCorrupt) (set! rc DB_CORRUPT_RC)])]
                    [else (set! rc DB_CORRUPT_RC)]))
                (recur next-p)))))
        rc))))

(define-fn (sql-repl-decode [data : (Ptr u8)] [len : u64]
                            [cbs-raw : (Ptr u8)] [user-data : (Ptr u8)]) -> i32
  (unsafe
    (when (or (ptr-null? data) (ptr-null? cbs-raw))
      (return DB_MISUSE_RC))
    (when (< len 48)
      (return DB_CORRUPT_RC))
    (let ([buf (slice-from-raw-parts data len)]
          [db-id (ptr-add data 8)]
          [cbs (ptr-read (ptr-cast ReplAbiCallbacks cbs-raw))])
      (sql-repl-decode-slice buf len db-id cbs user-data))))

;; ============================================================================
;; 0-Unsafe Chunk Reassembler State Machine (`db_repl_read`)
;; ============================================================================

(define-fn (sql-repl-reassembler-init! [c : (Mut SqlReplChunkReassembler)] [max-bytes : u64]) -> Unit
  (mut-set! c (SqlReplChunkReassembler (bytes-empty) max-bytes 0 0 0 #f 0 0 0 #f 0 DB_OK_RC)))

(define-fn (sql-repl-reassembler-drop! [c : (Mut SqlReplChunkReassembler)]) -> Unit
  (mut-set! c (SqlReplChunkReassembler (bytes-empty) 0 0 0 0 #f 0 0 0 #f 0 DB_OK_RC)))

;; Returns #t to continue scanning, #f to stop scan callback.
(define-fn (sql-repl-read-on-chunk! [c : (Mut SqlReplChunkReassembler)]
                                    [txs-body : (Mut Bytes)]
                                    [key : i64]
                                    [val : (Ref (Slice u8 vlen))] [vlen : u64]) -> bool
  (when (!= (field c err) DB_OK_RC) (return #f))
  (when (field c check-has-more)
    (set-field! c has-more 1)
    (return #f))
  (let* ([ch (bytes-from-slice val vlen)]
         [h  (handle (repl-parse-tx-chunk ch)
               [(ReplCorrupt)
                (set-field! c err DB_CORRUPT_RC)
                (return #f)])]
         [tot  (field h total-chunks)]
         [cidx (field h chunk-idx)]
         [poff (field h payload-off)]
         [plen (field h payload-len)]
         [lsn  (repl-log-key-lsn key)]
         [kch  (repl-log-key-chunk key)])
    (when (or (= tot 0) (!= kch (zext u64 cidx)) (> poff vlen) (> plen (- vlen poff)))
      (set-field! c err DB_CORRUPT_RC)
      (return #f))
    (if (not (field c in-tx))
        (begin
          (when (!= cidx 0)
            (set-field! c err DB_CORRUPT_RC)
            (return #f))
          (set-field! c in-tx #t)
          (set-field! c cur-lsn lsn)
          (set-field! c cur-total tot)
          (set-field! c cur-next 0)
          (with-view #:mut ([ct c -> cur-tx]) (bytes-clear! ct)))
        (when (or (!= lsn (field c cur-lsn))
                  (!= tot (field c cur-total))
                  (!= cidx (field c cur-next)))
          (set-field! c err DB_CORRUPT_RC)
          (return #f)))
    (when (> plen 0)
      (let-view ([sub (sub-slice val poff plen)])
        (with-view #:mut ([ct c -> cur-tx])
          (bytes-append-slice! ct sub plen))))
    (let ([nxt (+ (field c cur-next) 1)])
      (set-field! c cur-next nxt)
      (when (= nxt (field c cur-total))
        (set-field! c in-tx #f)
        (let ([cur-len (with-view ([ct c -> cur-tx]) (bytes-len ct))]
              [body-len (bytes-len txs-body)]
              [max-b (field c max-bytes)])
          (when (and (> (field c tx-count) 0)
                     (or (> cur-len (- #xffffffffffffffff body-len))
                         (> (+ body-len cur-len) max-b)))
            (set-field! c has-more 1)
            (return #f))
          (when (> cur-len 0)
            (with-view ([ct c -> cur-tx])
              (bytes-append! txs-body ct)))
          (when (= (field c tx-count) 0)
            (set-field! c first-lsn lsn))
          (set-field! c last-lsn lsn)
          (set-field! c tx-count (+ (field c tx-count) 1))
          (with-view #:mut ([ct c -> cur-tx]) (bytes-clear! ct))
          (when (>= (bytes-len txs-body) max-b)
            (set-field! c check-has-more #t)))))
    #t))

;; ============================================================================
;; 0-Unsafe Scan-List Finders (Slots, Progress & Min Confirmed LSN)
;; ============================================================================

(define-fn (slices-eq? [a : (Ref (Slice u8 n))] [b : (Ref (Slice u8 n))] [n : u64]) -> bool
  (loop ([i : u64 0]) #:invariant (<= i n)
    (if (< i n)
        (if (= (slice-ref a i) (slice-ref b i))
            (recur (+! i 1))
            #f)
        #t)))

(define-fn (sql-repl-find-slot [sl : (Ref SqlReplScanList)]
                               [name : (Ref (Slice u8 nlen))] [nlen : u64]
                               [out-key : (Mut i64)]
                               [out-confirmed : (Mut u64)]
                               [out-snapshot : (Mut u64)]
                               [out-flags : (Mut u32)]) -> bool
  (with-view ([rows sl -> rows])
    (let-view ([(xs cnt) (vec-slice rows)])
      (loop ([i : u64 0]) #:invariant (<= i cnt)
        (if (< i cnt)
            (let ([hit
                   (let-view ([r (slice-at xs i)])
                     (with-view ([d r -> data])
                       (let-view ([(s slen) (bytes-slice d)])
                         (var [c : u64 0])
                         (var [sn : u64 0])
                         (var [fl : u32 0])
                         (var [noff : u64 0])
                         (var [nl : u64 0])
                         (if (repl-slot-decode-slice s slen c sn fl noff nl)
                             (let ([o noff] [l nl])
                               (if (and (= l nlen)
                                        (<= o slen)
                                        (<= l (- slen o))
                                        (or (= l 0)
                                            (let-view ([ns (sub-slice s o l)])
                                              (slices-eq? ns name l))))
                                   (begin
                                     (mut-set! out-key (field r key))
                                     (mut-set! out-confirmed c)
                                     (mut-set! out-snapshot sn)
                                     (mut-set! out-flags fl)
                                     #t)
                                   #f))
                             #f))))])
              (if hit #t (recur (+! i 1))))
            #f)))))

(define-fn (sql-repl-find-progress [sl : (Ref SqlReplScanList)]
                                   [src-id : (Ref (Slice u8 id-len))] [id-len : u64]
                                   [out-key : (Mut i64)]
                                   [out-lsn : (Mut u64)]) -> bool
  (when (< id-len 16) (return #f))
  (let-view ([id16 (sub-slice src-id 0 16)])
    (with-view ([rows sl -> rows])
      (let-view ([(xs cnt) (vec-slice rows)])
        (loop ([i : u64 0]) #:invariant (<= i cnt)
          (if (< i cnt)
              (let ([hit
                     (let-view ([r (slice-at xs i)])
                       (with-view ([d r -> data])
                         (let-view ([(s slen) (bytes-slice d)])
                           (if (and (>= slen 32)
                                    (let-view ([p16 (sub-slice s 0 16)])
                                      (slices-eq? p16 id16 16)))
                               (begin
                                 (mut-set! out-key (field r key))
                                 (mut-set! out-lsn (load-be u64 s 16))
                                 #t)
                               #f))))])
                (if hit #t (recur (+! i 1))))
              #f))))))

(define-fn (sql-repl-scan-min-confirmed [sl : (Ref SqlReplScanList)]
                                        [fallback : u64]) -> u64
  (var [has-min : bool #f])
  (var [min-lsn : u64 0])
  (with-view ([rows sl -> rows])
    (let-view ([(xs cnt) (vec-slice rows)])
      (for-index ([i cnt])
        (let-view ([r (slice-at xs i)])
          (with-view ([d r -> data])
            (let-view ([(s slen) (bytes-slice d)])
              (var [c : u64 0])
              (var [sn : u64 0])
              (var [fl : u32 0])
              (var [noff : u64 0])
              (var [nl : u64 0])
              (when (repl-slot-decode-slice s slen c sn fl noff nl)
                (when (or (not has-min) (< c min-lsn))
                  (set! min-lsn c)
                  (set! has-min #t)))))))))
  (if has-min min-lsn fallback))
