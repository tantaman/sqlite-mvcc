#lang bedrock

;; Connection-specific comparators cannot determine an on-disk byte order.
;; Probe the transaction's secondary tree, including its staged erasures,
;; with the longest leading prefix that is still physically comparable.
(require "../common/bytes.rkt" "../format/key-codec.rkt" "../storage/kbtree.rkt" "../storage/mvcc.rkt" "../runtime/volcano-expr.rkt"
         (only-in "../runtime/sql-rows.rkt" SqlCollate)
         (only-in "sql-write-bulk.rkt" WriteInterrupted)
         (only-in "../storage/storage-io.rkt" sqlite_io_peek_page_err))
(provide sql-custom-probe! sql-custom-probe-pk!)

;; Each built-in term references its encoded span in the candidate key.
;; Only custom TEXT terms need a decoded copy, including DESC and NULs.
(define-struct UniqueSearch #:layout c
  [terms : (Array BvCell 16)] [text : Bytes] [prefix : Bytes])

(define-fn (prepare! [q : (Mut UniqueSearch)] [im : (Ref BvIdxMeta)]
                     [s : (Ref (Slice u8 n))] [n : u64]) -> Unit
  #:effects (Corrupt)
  (let ([width (zext u64 (field im ncols))])
    (when (or (= width 0) (> width 16)) (perform Corrupt))
    (loop ([k : u64 0] [pos : u64 0] [end : u64 n]) #:invariant (<= end n)
      (cond
        [(>= k width)
         (when (!= pos n) (perform Corrupt))
         (let-view ([part (sub-slice s 0 end)])
           (with-view #:mut ([lo q -> prefix]) (bytes-append-slice! lo part end)))]
        [(or (>= k 16) (>= pos n)) (perform Corrupt)]
        [else
         (let ([desc (!= (array-ref (field im desc) k) 0)]
               [coll (array-ref (field im colls) k)])
           (if (and (> coll 2) (= (bv-idx-kbyte s n pos desc) #x20))
               (let ([term (with-view #:mut ([out q -> text])
                             (bv-decode-idx-col-at! s n pos 0 desc 0 #t out))])
                 (when (or (= coll 255) (not (field term ok))) (perform Corrupt))
                 (array-set! (field q terms) k (field term cell))
                 (recur (+! k 1) (field term next) (min end pos)))
               (let ([len (bv-idx-col-len-at s n pos desc)])
                 (when (or (= len 0) (> len (- n pos))) (perform Corrupt))
                 (array-set! (field q terms) k (bv-cell-blob 0 pos len))
                 (recur (+! k 1) (+! pos len) end))))]))))

(define-fn (matches? [q : (Ref UniqueSearch)] [im : (Ref BvIdxMeta)]
                     [s : (Ref (Slice u8 n))] [n : u64]
                     [key : (Ref (Slice u8 m))] [m : u64] [scratch : (Mut Bytes)]) -> bool
  #:effects (SqlCollate Corrupt)
  (loop ([k : u64 0] [pos : u64 0])
    (cond
      [(>= k (zext u64 (field im ncols))) (= pos m)]
      [(or (>= k 16) (>= pos m)) (perform Corrupt)]
      [else
       (let* ([term (array-ref (field q terms) k)] [off (field term off)] [len (field term len)]
              [desc (!= (array-ref (field im desc) k) 0)])
         (if (= (field term tag) (BV_TAG_TEXT))
             (and (= (bv-idx-kbyte key m pos desc) #x20)
                  (begin
                    (bytes-clear! scratch)
                    (let* ([dec (bv-decode-idx-col-at! key m pos 0 desc 0 #t scratch)]
                           [v (field dec cell)] [coll (array-ref (field im colls) k)])
                      (unless (field dec ok) (perform Corrupt))
                      (and (with-view ([text q -> text])
                             (= (perform SqlCollate scratch (field v off) (field v len) text off len coll) 0))
                           (recur (+! k 1) (field dec next))))))
             ;; Canonical encodings are self-delimiting. Comparing the
             ;; complete candidate term also establishes the next offset.
             (and (<= off n) (<= len (- n off)) (<= len (- m pos))
                  (= 0 (slice-cmp-collated s n off len key m pos len 0))
                  (recur (+! k 1) (+! pos len)))))])))

(define-fn (sql-custom-probe-pk! [tx : (Mut TxState)] [im : (Ref BvIdxMeta)]
                                 [candidate : (Ref Bytes)] [id : (Mut i64)]
                                 [out-pk : (Mut Bytes)]) -> i32
  #:effects (SqlCollate WriteInterrupted TableNotFound Corrupt)
  (let ([q (UniqueSearch (array-repeat (bv-cell-null) 16) (bytes-empty) (bytes-empty))]
        [scratch (bytes-empty)]
        [without (field im without-rowid)])
    (let-view ([(s n) (bytes-slice candidate)])
      (prepare! q im s n)
      (let ([cur (with-view ([lo q -> prefix])
                   (let ([hi (bytes-clone lo)])
                     (bv-key-append-ff9! hi)
                     (tx-index-cursor-open tx (field im index-id) #xffffffff lo hi 0 #f)))])
        (var [rc : i32 0])
        (ignore
          (handle (tx-index-cursor-scan-keys! cur)
            [(KScanKeySpan buf off len rid)
             (cond
               [(perform WriteInterrupted) (set! rc -9) #f]
               [else
                (let-view ([(data size) (bytes-slice buf)])
                  (if without
                      (let ([plen (zext u64 rid)])
                        (unless (and (<= off size) (<= len (- size off)) (>= rid 0) (<= plen len))
                          (perform Corrupt))
                        (let-view ([entry (sub-slice data off len)])
                          (let-view ([key (sub-slice entry 0 plen)])
                            (if (matches? q im s n key plen scratch)
                                (begin
                                  (mut-set! id rid)
                                  (bytes-clear! out-pk)
                                  (let ([pklen (-! len plen)])
                                    (let-view ([pks (sub-slice entry plen pklen)])
                                      (bytes-append-slice! out-pk pks pklen)))
                                  (set! rc 1)
                                  #f)
                                #t))))
                      (begin
                        (unless (and (<= off size) (<= len (- size off)) (>= len 8)) (perform Corrupt))
                        (let-view ([key (sub-slice data off (-! len 8))])
                          (if (matches? q im s n key (-! len 8) scratch)
                              (begin (mut-set! id rid) (set! rc 1) #f)
                              #t)))))])]))
        (if (!= (sqlite_io_peek_page_err) 0) -2 rc)))))

(define-fn (sql-custom-probe! [tx : (Mut TxState)] [im : (Ref BvIdxMeta)]
                              [candidate : (Ref Bytes)] [id : (Mut i64)]) -> i32
  #:effects (SqlCollate WriteInterrupted TableNotFound Corrupt)
  (let ([dummy (bytes-empty)])
    (sql-custom-probe-pk! tx im candidate id dummy)))
