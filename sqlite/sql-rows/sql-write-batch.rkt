#lang bedrock

;; DDL may replace a transaction or recreate a table. This owner carries
;; live primary records across the snapshot change. Once the new catalog is
;; known, rebuild secondary keys in its column order and collation.
(require bedrock/std/vec bedrock/std/hashmap "../common/bytes.rkt" "../storage/mvcc.rkt" "../storage/kbtree.rkt"
         "../runtime/volcano-expr.rkt" "../runtime/sql-rows.rkt" "sql-write-index.rkt" "sql-write-scan.rkt" "../format/format.rkt"
         (only-in "../sql-core/sql-index.rkt"
                  SqlPartialTerm sql-partial-terms-clone sql-partial-mask sql-partial-match-row?))

(provide SqlWriteBatch sql-batch-window sql-batch-window-clustered
         sql-batch-save sql-batch-visible sql-batch-committed
         sql-batch-tables sql-batch-tid sql-batch-rows
         sql-batch-bind! sql-batch-bind-clustered!
         sql-batch-default! sql-batch-index! sql-batch-where! sql-batch-replay!)

(define-struct BatchRow #:layout c
  [slot : u64] [id : i64] [delete : bool] [pk : Bytes] [data : Bytes])

;; The WHERE of one partial index. `index` is its position in `indexes`.
(define-struct BatchWhere #:layout c [index : u64] [terms : (Vec SqlPartialTerm)])

(define-struct BatchTable #:layout c
  [bound : bool] [meta : BvTableMeta] [indexes : (Vec BvIdxMeta)] [mask : u64]
  [wheres : (Vec BatchWhere)])

(define-struct SqlWriteBatch #:layout c
  [tables : (Vec BatchTable)] [truncs : (Vec u64)] [rows : (Vec BatchRow)]
  [fresh : bool] [status : i32])

(define-fn (new-batch [fresh : bool]) -> SqlWriteBatch
  (SqlWriteBatch (vec-new #:types (BatchTable)) (vec-new #:types (u64))
                 (vec-new #:types (BatchRow)) fresh 0))

(define-fn (sql-batch-tables [batch : (Ref SqlWriteBatch)]) -> u64
  (with-view ([ts batch -> tables]) (vec-len ts)))

(define-fn (sql-batch-rows [batch : (Ref SqlWriteBatch)]) -> u64
  (with-view ([rs batch -> rows]) (vec-len rs)))

(define-fn (sql-batch-tid [batch : (Ref SqlWriteBatch)] [slot : u64]) -> i32
  (with-view ([ts batch -> tables])
    (vec-with-ref #:types (BatchTable i32) ts slot
      (lambda ([t : (Ref BatchTable)]) (zext i32 (field (field t meta) table-id))) -1)))

(define-fn (new-table! [batch : (Mut SqlWriteBatch)] [tid : u32]) -> Unit
  (let ([meta (bv-table-meta-empty)])
    (set-field! meta table-id tid)
    (with-view #:mut ([tables batch -> tables])
      (vec-push! tables (BatchTable #f meta (vec-new #:types (BvIdxMeta)) 0 (vec-new #:types (BatchWhere)))))))

;; Only tables touched by this transaction need catalog lookups.
(define-fn (slot! [batch : (Mut SqlWriteBatch)] [directory : (Mut (HashMap u64 u64))]
                  [tid : u32]) -> u64
  (let* ([key (zext u64 tid)]
         [next (sql-batch-tables batch)]
         [slot (hashmap-with-ref #:types (u64 u64 u64) directory key
                 (lambda ([k : (Ref u64)]) (hash-u64 k))
                 (lambda ([a : (Ref u64)] [b : (Ref u64)]) (eq-u64 a b))
                 (lambda ([pos : (Ref u64)]) (deref pos)) next)])
    (when (= slot next)
      (new-table! batch tid)
      (ignore (hashmap-insert! directory key slot
                (lambda ([k : (Ref u64)]) (hash-u64 k))
                (lambda ([a : (Ref u64)] [b : (Ref u64)]) (eq-u64 a b)))))
    slot))

(define-fn (remap [id : i32] [old : i32] [new : i32]) -> i32 #:inline always
  (if (and (>= old 0) (= id old)) new id))

;; tx-get-write-at skips rows shadowed by TRUNCATE and returns an owned
;; record. Move its bytes into the batch without an intermediate copy.
(define-fn (sql-batch-save [tx : (Ref TxState)] [old : i32] [new : i32]) -> SqlWriteBatch
  (let ([batch (new-batch #f)] [directory (hashmap-new #:types (u64 u64))])
    (for-index ([i (tx-trunc-count tx)])
      (let ([id (remap (tx-get-trunc-table-id tx i) old new)])
        (when (>= id 0)
          (let ([slot (slot! batch directory (zext u32 id))])
            (with-view #:mut ([ts batch -> truncs]) (vec-push! ts slot))))))
    (for-index ([i (tx-write-count tx)])
      (match (tx-get-write-at tx i)
        [(NoWriteEntry) (void)]
        [(SomeWriteEntry entry)
         (let ([id (remap (zext i32 (field entry table-id)) old new)])
           (when (and (field entry active) (>= id 0))
             (let ([slot (slot! batch directory (zext u32 id))])
               (with-view #:mut ([rs batch -> rows])
                 (vec-push! rs (BatchRow slot (field entry key) (field entry is-delete)
                                         (bytes-empty)
                                         (replace-field! entry val (bytes-empty))))))))]))
    batch))

(define-fn (save-span! [batch : (Mut SqlWriteBatch)] [id : i64]
                       [buf : (Ref Bytes)] [off : u64] [len : u64]) -> Unit
  (let-view ([(s n) (bytes-slice buf)])
    (if (and (<= off n) (<= len (- n off)))
        (let-view ([row (sub-slice s off len)])
          (with-view #:mut ([rs batch -> rows])
            (vec-push! rs (BatchRow 0 id #f (bytes-empty) (bytes-from-slice row len)))))
        (set-field! batch status 11))))

(define-fn (save-kspan! [batch : (Mut SqlWriteBatch)]
                        [kbuf : (Ref Bytes)] [koff : u64] [klen : u64]
                        [vbuf : (Ref Bytes)] [voff : u64] [vlen : u64]) -> Unit
  (let-view ([(ks kn) (bytes-slice kbuf)] [(vs vn) (bytes-slice vbuf)])
    (if (and (<= koff kn) (<= klen (- kn koff)) (<= voff vn) (<= vlen (- vn voff)))
        (let-view ([kpart (sub-slice ks koff klen)] [vpart (sub-slice vs voff vlen)])
          (with-view #:mut ([rs batch -> rows])
            (vec-push! rs (BatchRow 0 0 #f (bytes-from-slice kpart klen) (bytes-from-slice vpart vlen)))))
        (set-field! batch status 11))))

;; Backup reads a bounded window of the pinned source snapshot. The row
;; count comes from that same snapshot, so a short read is an error.
(define-fn (sql-batch-window [tx : (Mut TxState)] [tid : u32] [off : u64] [n : u64]) -> SqlWriteBatch
  (let ([batch (new-batch #t)])
    (new-table! batch tid)
    (let ([got (handle
                 (tx-table-scan-range-offset-span tx tid -9223372036854775808 9223372036854775807 off n)
                 [(EmitKvSpan id buf start len) (save-span! batch id buf start len)]
                 [(TableNotFound) 0])])
      (when (!= got n) (set-field! batch status 1)))
    batch))

(define-fn (sql-batch-window-clustered [tx : (Mut TxState)] [tid : u32] [cid : u32]
                                       [off : u64] [n : u64]) -> SqlWriteBatch
  (let ([batch (new-batch #t)])
    (new-table! batch tid)
    (let ([got (handle
                 (tx-idx-scan-all-kv-offset-span tx cid off n)
                 [(KEmitKvSpan kbuf koff klen vbuf voff vlen)
                  (save-kspan! batch kbuf koff klen vbuf voff vlen)]
                 [(TableNotFound) 0])])
      (when (!= got n) (set-field! batch status 1)))
    batch))

;; An explicit rename sees uncommitted rows. DROP's undo log needs the
;; committed table instead, before the surrounding transaction's replay.
(define-fn (sql-batch-visible [tx : (Mut TxState)] [tid : u32]) -> SqlWriteBatch
  (let ([batch (new-batch #t)] [cid (tx-table-clustered-idx tx tid)])
    (new-table! batch tid)
    (if (>= cid 0)
        (handle
          (tx-idx-scan-all-kv-span tx (zext u32 cid))
          [(KEmitKvSpan kbuf koff klen vbuf voff vlen)
           (save-kspan! batch kbuf koff klen vbuf voff vlen)]
          [(TableNotFound) (set-field! batch status 1)])
        (handle
          (tx-scan-range-span tx tid -9223372036854775808 9223372036854775807)
          [(EmitKvSpan id buf off len) (save-span! batch id buf off len)]
          [(TableNotFound) (set-field! batch status 1)]))
    batch))

(define-fn (sql-batch-committed [eng : (Ref DbEngine)] [tid : u32]) -> SqlWriteBatch
  (let ([batch (new-batch #t)] [cid (db-engine-table-clustered-idx eng tid)])
    (new-table! batch tid)
    (if (>= cid 0)
        (handle
          (db-engine-idx-scan-all-kv-span-fast eng (zext u32 cid))
          [(KEmitKvSpan kbuf koff klen vbuf voff vlen)
           (save-kspan! batch kbuf koff klen vbuf voff vlen)]
          [(TableNotFound) (set-field! batch status 1)])
        (handle
          (db-engine-scan-range-span-fast eng tid -9223372036854775808 9223372036854775807)
          [(EmitKvSpan id buf off len) (save-span! batch id buf off len)]
          [(TableNotFound) (set-field! batch status 1)]))
    batch))

(define-fn (sql-batch-bind-clustered! [batch : (Mut SqlWriteBatch)] [slot : u64] [tid : u32]
                                      [cid : i32] [cols : u32] [pk : i32]) -> bool
  (when (or (> cols 64) (and (>= pk 0) (>= (zext u32 pk) cols))) (return #f))
  (with-view #:mut ([ts batch -> tables])
    (vec-with-mut #:types (BatchTable bool) ts slot
      (lambda ([t : (Mut BatchTable)])
        (if (field t bound) #f
            (begin
              (with-view #:mut ([meta t -> meta])
                (set-field! meta table-id tid)
                (set-field! meta ncols cols)
                (set-field! meta int-pk-col pk)
                (set-field! meta without-rowid (>= cid 0))
                (set-field! meta clustered-idx-id cid))
              (set-field! t bound #t)
              #t)))
      #f)))

(define-fn (sql-batch-bind! [batch : (Mut SqlWriteBatch)] [slot : u64] [tid : u32]
                            [cols : u32] [pk : i32]) -> bool
  (sql-batch-bind-clustered! batch slot tid -1 cols pk))

(define-fn (sql-batch-default! [batch : (Mut SqlWriteBatch)] [slot : u64] [col : u64]
                               [tag : i32] [i : i64] [f : f64]
                               [data : (Ref (Slice u8 n))] [n : u64]) -> bool
  (with-view #:mut ([ts batch -> tables])
    (vec-with-mut #:types (BatchTable bool) ts slot
      (lambda ([t : (Mut BatchTable)])
        (with-view #:mut ([meta t -> meta])
          (let ([cols (zext u64 (field meta ncols))])
            (if (>= col cols) #f
                (begin
                  (set-field! meta has-defaults #t)
                  (with-view #:mut ([cs meta -> def-cells] [slab meta -> def-slab])
                    (when (vec-is-empty cs)
                      (for-index ([_c cols]) (vec-push! cs (bv-cell-null))))
                    (vec-set! cs col (sql-copy-cell! slab tag i f data n))))))))
      #f)))

(define-fn (index! [t : (Mut BatchTable)] [id : u32]
                   [cols : (Ref (Slice i32 n))] [colls : (Ref (Slice u8 n))]
                   [desc : (Ref (Slice bool n))] [n : u64]) -> bool
  (when (or (= n 0) (> n 16)) (return #f))
  (let ([im (bv-idx-meta-empty)] [nc (field (field t meta) ncols)])
    (set-field! im index-id id)
    (set-field! im ncols (trunc u32 n))
    (set-field! im without-rowid (field (field t meta) without-rowid))
    (set-field! im clustered-idx-id (field (field t meta) clustered-idx-id))
    (for-index ([i n])
      (let ([c (slice-ref cols i)])
        (when (or (>= (zext u32 c) nc) (>= (zext u64 c) 64)) (return #f))
        (set-field! t mask (bitor (field t mask) (shl 1 (zext u64 c))))
        (array-set! (field im col-idxs) i c)
        (array-set! (field im colls) i (slice-ref colls i))
        (array-set! (field im desc) i (if (slice-ref desc i) 1 0))))
    (with-view #:mut ([indexes t -> indexes]) (vec-push! indexes im))
    #t))

(define-fn (sql-batch-index! [batch : (Mut SqlWriteBatch)] [slot : u64] [id : u32]
                             [cols : (Ref (Slice i32 n))] [colls : (Ref (Slice u8 n))]
                             [desc : (Ref (Slice bool n))] [n : u64]) -> bool
  (with-view #:mut ([ts batch -> tables])
    (vec-with-mut #:types (BatchTable bool) ts slot
      (lambda ([t : (Mut BatchTable)]) (index! t id cols colls desc n)) #f)))

;; Limit the index added last to the rows that satisfy its WHERE.
(define-fn (sql-batch-where! [batch : (Mut SqlWriteBatch)] [slot : u64]
                             [terms : (Ref (Vec SqlPartialTerm))]) -> bool
  (with-view #:mut ([ts batch -> tables])
    (vec-with-mut #:types (BatchTable bool) ts slot
      (lambda ([t : (Mut BatchTable)])
        (let ([n (with-view ([is t -> indexes]) (vec-len is))])
          (if (= n 0) #f
              (begin
                (set-field! t mask (bitor (field t mask) (sql-partial-mask terms)))
                (with-view #:mut ([ws t -> wheres])
                  (vec-push! ws (BatchWhere (- n 1) (sql-partial-terms-clone terms))))
                #t))))
      #f)))

(define-fn (index-holds? [table : (Ref BatchTable)] [index : u64] [row : (Ref BvRowBuf)]) -> bool
  (with-view ([wheres table -> wheres])
    (let-view ([(ws n) (vec-slice wheres)])
      (loop ([i : u64 0])
        (if (>= i n) #t
            (let-view ([w (slice-at ws i)])
              (if (= (field w index) index)
                  (with-view ([terms w -> terms]) (sql-partial-match-row? terms row))
                  (recur (+! i 1)))))))))

;; The old row cannot remain borrowed from the transaction during index
;; writes. Decode only referenced cells into a reusable private row first.
(define-fn (index-row! [tx : (Mut TxState)] [table : (Ref BatchTable)]
                       [row : (Ref BvRowBuf)] [erase? : bool]) -> Unit
  #:effects (Conflict)
  (with-view ([indexes table -> indexes])
    (let-view ([(is ni) (vec-slice indexes)])
      (for-index ([i ni])
        (let-view ([im (slice-at is i)])
          (when (index-holds? table i row)
            (var [tag : i64 0])
            (let ([key (sql-index-key-pk im row tag)])
              (if erase?
                  (tx-idx-delete tx (field im index-id) key)
                  (tx-idx-put tx (field im index-id) key tag)))))))))

(define-fn (replay-row! [tx : (Mut TxState)] [eng : (Ref DbEngine)]
                        [t : (Ref BatchTable)] [r : (Mut BatchRow)]
                        [row : (Mut BvRowBuf)] [fresh? : bool]) -> Unit
  #:effects (Conflict TableNotFound Corrupt)
  (with-view ([meta t -> meta])
    (let ([tid (field meta table-id)] [id (field r id)] [mask (field t mask)])
      (if (field meta without-rowid)
          (let ([cid (sql-table-clustered-id tx meta)])
            (when (< cid 0) (perform TableNotFound))
            (when (and (not fresh?) (!= mask 0))
              (with-view ([rpk r -> pk])
                (when (sql-write-point-pk! tx meta rpk mask row) (index-row! tx t row #t))))
            (if (field r delete)
                (tx-idx-delete tx (zext u32 cid) (replace-field! r pk (bytes-empty)))
                (begin
                  (when (!= mask 0)
                    (with-view ([data r -> data] [rpk r -> pk])
                      (when (!= (bv-decode-table-row! meta 0 data 0 (bytes-len data) mask #t row) 0)
                        (perform Corrupt))
                      (with-view #:mut ([out-pk row -> pk])
                        (bytes-clear! out-pk)
                        (bytes-append! out-pk rpk))))
                  (tx-idx-put-val tx (zext u32 cid)
                                  (replace-field! r pk (bytes-empty))
                                  0
                                  (replace-field! r data (bytes-empty)))
                  (when (!= mask 0) (index-row! tx t row #f)))))
          (begin
            (when (and (not fresh?) (!= mask 0))
              (when (sql-write-point! tx meta id mask row) (index-row! tx t row #t)))
            (if (field r delete)
                (tx-delete tx tid id)
                (begin
                  (when (!= mask 0)
                    (with-view ([data r -> data])
                      (when (!= (bv-decode-table-row! meta id data 0 (bytes-len data) mask #t row) 0)
                        (perform Corrupt))))
                  (tx-put tx tid id (replace-field! r data (bytes-empty)))
                  (when (and fresh? (>= id 0)) (db-engine-sync-rowid! eng (+ (zext u64 id) 1)))
                  (when (!= mask 0) (index-row! tx t row #f)))))))))

;; Replay once, preserving log order. All truncations precede writes, as
;; saved rows already exclude anything a later truncation invalidated.
(define-fn (replay! [batch : (Mut SqlWriteBatch)] [eng : (Ref DbEngine)] [tx : (Mut TxState)]) -> i32
  (when (!= (field batch status) 0) (return (field batch status)))
  (set-field! batch status 1)
  (let ([fresh? (field batch fresh)] [row (bv-rowbuf-new 64)])
    (handle
      (begin
        (with-view #:mut ([tables batch -> tables] [truncs batch -> truncs] [rows batch -> rows])
          (let-view ([(ts nt) (vec-slice tables)] [(cuts nc) (vec-slice truncs)])
            (for-index ([i nc])
              (let ([slot (slice-ref cuts i)])
                (when (< slot nt)
                  (let-view ([t (slice-at ts slot)])
                    (when (field t bound) (tx-truncate-table! tx (field (field t meta) table-id)))))))
            (let-view #:mut ([(rs nr) (vec-mut-slice rows)])
              (for-index ([i nr])
                (let-view #:mut ([r (slice-at rs i)])
                  (let ([slot (field r slot)])
                    (when (>= slot nt) (perform Corrupt))
                    (let-view ([t (slice-at ts slot)])
                      (when (and fresh? (not (field t bound))) (perform Corrupt))
                      (replay-row! tx eng t r row fresh?))))))))
        0)
      [(Conflict) 13]
      [(TableNotFound) 1]
      [(Corrupt) 11])))

;; A malformed old or new row must never leave just the preceding writes,
;; index deletions or a table truncation staged in the target transaction.
(define-fn (sql-batch-replay! [batch : (Mut SqlWriteBatch)] [eng : (Ref DbEngine)]
                              [tx : (Mut TxState)]) -> i32
  (let* ([data (tx-write-count tx)] [idx (tx-idx-write-count tx)] [truncs (tx-trunc-count tx)]
         [rc (replay! batch eng tx)])
    (when (!= rc 0) (tx-rollback-to-with-trunc! tx data idx truncs))
    rc))
