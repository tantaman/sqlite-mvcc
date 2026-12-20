#lang bedrock

;; A cursor owns the C-facing row and its lazy text conversions. The
;; statement can borrow both until the next pull or cursor teardown.
;; T is the host's cell descriptor. Only the bridge converts a checked
;; byte span into a borrowed host address.
(require bedrock/std/vec
         "../common/bytes.rkt" "../storage/mvcc.rkt" "../runtime/sql-rows.rkt" "../runtime/volcano-expr.rkt" "../runtime/volcano.rkt")
(provide SqlStream SqlHeldRow sql-stream-hold! sql-stream-new sql-stream-publish! sql-stream-terminate!
         sql-stream-clean? sql-stream-can-rebind! sql-stream-rebind! sql-stream-error)

(define-struct SqlStream #:forall (T) #:layout c
  [plan : BvPlan] [values : (Vec T)] [text : Bytes] [reserved : u64])

(define-fn (sql-stream-new #:forall (T) [plan : BvPlan]) -> (SqlStream T)
  (SqlStream plan (vec-new #:types (T)) (bytes-empty) 0))

;; COMMIT, ROLLBACK and writes can force a borrowed cursor to drain even
;; while its caller still holds column pointers. Move the whole published
;; slab (including a leaf pin, if any) and any terminated strings out of
;; the cursor before that drain. They live until the caller advances.
(define-struct SqlHeldRow #:layout c [row : BvRowBuf] [text : Bytes])

(define-fn (sql-stream-hold! #:forall (T) [s : (Mut (SqlStream T))]) -> SqlHeldRow
  (let ([row (with-view #:mut ([p s -> plan])
               (replace-field! p out-row (bv-rowbuf-new (zext u64 (field p ncols)))))])
    (set-field! s reserved 0)
    (SqlHeldRow row (replace-field! s text (bytes-empty)))))

(define-struct StreamSize [n : u64] [error : i32])

;; Compute space for the worst case (all columns requested as strings)
;; before lending the first address. Later conversions must never resize
;; the scratch buffer and invalidate an earlier sqlite3_column_text.
;; Steady-state in-place row publication (rows 2..N): writes directly into the
;; pre-sized `values` slice without `vec-clear!`, `vec-ensure-cap!`, or per-column `vec-push!`.
(define-fn (publish-cells-inplace! #:forall (T)
            [cells : (Ref (Slice BvCell n))] [n : u64]
            [data : (Ref (Slice u8 m))] [m : u64] [pinned : bool]
            [out : (Mut (Slice T width))] [width : u64]
            [publish : (Fn ([cell : BvCell] [part : (Ref (Slice u8 k))]
                            [k : u64] [raw : bool]) -> T)]) -> StreamSize
  #:inline always
  (let-view ([empty (sub-slice data 0 0)])
    (if (>= n width)
        (loop ([i : u64 0] [need : u64 0])
          #:invariant (<= i width)
          (if (< i width)
              (let* ([cell (slice-ref cells i)]
                     [tag (field cell tag)] [off (field cell off)] [len (field cell len)])
                (cond
                  [(or (< tag 1) (> tag 5)) (StreamSize 0 11)]
                  [(or (= len 0) (and (!= tag 3) (!= tag 4)))
                   (slice-set! out i (publish cell empty 0 #f))
                   (recur (+! i 1) need)]
                  [(or (> off m) (> len (- m off))) (StreamSize 0 11)]
                  [else
                   (let ([raw (or pinned (>= (+ off len) m) (!= (slice-ref data (+ off len)) 0))])
                     (let-view ([part (sub-slice data off len)])
                       (slice-set! out i (publish cell part len raw)))
                     (cond [(not raw) (recur (+! i 1) need)]
                           [(>= len (- #x7fffffffffffffff need)) (StreamSize 0 18)]
                           [else (recur (+! i 1) (+ (+ need len) 1))]))]))
              (StreamSize need 0)))
        (loop ([i : u64 0] [need : u64 0])
          #:invariant (<= i width)
          (if (< i width)
              (let* ([cell (if (< i n) (slice-ref cells i) (bv-cell-null))]
                     [tag (field cell tag)] [off (field cell off)] [len (field cell len)])
                (cond
                  [(or (< tag 1) (> tag 5)) (StreamSize 0 11)]
                  [(or (= len 0) (and (!= tag 3) (!= tag 4)))
                   (slice-set! out i (publish cell empty 0 #f))
                   (recur (+! i 1) need)]
                  [(or (> off m) (> len (- m off))) (StreamSize 0 11)]
                  [else
                   (let ([raw (or pinned (>= (+ off len) m) (!= (slice-ref data (+ off len)) 0))])
                     (let-view ([part (sub-slice data off len)])
                       (slice-set! out i (publish cell part len raw)))
                     (cond [(not raw) (recur (+! i 1) need)]
                           [(>= len (- #x7fffffffffffffff need)) (StreamSize 0 18)]
                           [else (recur (+! i 1) (+ (+ need len) 1))]))]))
              (StreamSize need 0))))))

(define-fn (publish-cells! #:forall (T)
            [cells : (Ref (Slice BvCell n))] [n : u64]
            [data : (Ref (Slice u8 m))] [m : u64] [pinned : bool]
            [out : (Mut (Vec T))] [width : u64]
            [publish : (Fn ([cell : BvCell] [part : (Ref (Slice u8 k))]
                            [k : u64] [raw : bool]) -> T)]) -> StreamSize
  #:inline always
  (let-view ([empty (sub-slice data 0 0)])
    (loop ([i : u64 0] [need : u64 0])
      (if (< i width)
          (let* ([cell (if (< i n) (slice-ref cells i) (bv-cell-null))]
                 [tag (field cell tag)] [off (field cell off)] [len (field cell len)])
            (cond
              [(or (< tag 1) (> tag 5)) (StreamSize 0 11)]
              [(or (= len 0) (and (!= tag 3) (!= tag 4)))
               (vec-push! out (publish cell empty 0 #f))
               (recur (+! i 1) need)]
              [(or (> off m) (> len (- m off))) (StreamSize 0 11)]
              [else
               (let ([raw (or pinned (>= (+ off len) m) (!= (slice-ref data (+ off len)) 0))])
                 (let-view ([part (sub-slice data off len)])
                   (vec-push! out (publish cell part len raw)))
                 (cond [(not raw) (recur (+! i 1) need)]
                       [(>= len (- #x7fffffffffffffff need)) (StreamSize 0 18)]
                       [else (recur (+! i 1) (+ (+ need len) 1))]))]))
          (StreamSize need 0)))))

(define-fn (sql-stream-publish! #:forall (T) [s : (Mut (SqlStream T))]
            [publish : (Fn ([cell : BvCell] [part : (Ref (Slice u8 k))]
                            [k : u64] [raw : bool]) -> T)]) -> i32
  #:inline always
  (let* ([width (with-view ([plan s -> plan]) (zext u64 (field plan ncols)))]
         [size (with-view #:mut ([out s -> values] [row s -> plan out-row])
                 (if (= (vec-len out) width)
                     (let-view #:mut ([(os on) (vec-mut-slice out)])
                       (bv-rowbuf-with-slab #:types (StreamSize) row
                         (lambda ([slab : (Ref Bytes)])
                           (with-view ([cs row -> cells])
                             (let-view ([(cells n) (vec-slice cs)] [(data m) (bytes-slice slab)])
                               (publish-cells-inplace! cells n data m (field row uses-pinned) os on publish))))))
                     (begin
                       (vec-clear! out)
                       (vec-ensure-cap! out (max width 1))
                       (bv-rowbuf-with-slab #:types (StreamSize) row
                         (lambda ([slab : (Ref Bytes)])
                           (with-view ([cs row -> cells])
                             (let-view ([(cells n) (vec-slice cs)] [(data m) (bytes-slice slab)])
                               (publish-cells! cells n data m (field row uses-pinned) out width publish))))))))]
         [need (field size n)])
    (when (!= (field size error) 0) (return (field size error)))
    (set-field! s reserved need)
    (with-view #:mut ([text s -> text])
      (when (> (bytes-len text) 0) (bytes-clear! text))
      (when (> need 0) (bytes-reserve! text need)))
    0))

;; Copy from the cursor's retained row by column number. No host address
;; or host-supplied byte count is trusted for this copy.
(define-fn (sql-stream-terminate! #:forall (T)
            [s : (Mut (SqlStream T))] [i : u64]
            [publish : (Fn ([v : (Mut T)] [data : (Ref (Slice u8 n))] [n : u64]) -> Unit)]) -> bool
  (let ([limit (field s reserved)])
    (with-view #:mut ([text s -> text] [row s -> plan out-row] [values s -> values])
      (let* ([c (bv-rowbuf-get row i)] [tag (field c tag)] [off (field c off)] [len (field c len)]
             [start (bytes-len text)])
        (and (or (= tag 3) (= tag 4)) (< start limit) (< len (- limit start))
             (bv-rowbuf-with-slab #:types (bool) row
               (lambda ([slab : (Ref Bytes)])
                 (let ([n (bytes-len slab)])
                   (and (<= off n) (<= len (- n off))
                        (= (bytes-append-sub-nul! text slab off len) start)))))
             (let-view ([(src n) (bytes-slice text)])
               (and (< start n)
                    (let-view ([part (sub-slice src start (- n start))])
                      (vec-with-mut #:types (T bool) values i
                        (lambda ([v : (Mut T)]) (publish v part (- n start)) #t)
                        #f)))))))))

;; A cached range may be reused only within the same clean snapshot. The
;; statement also tests transaction identity, catalog identity and the
;; mutation epoch, which changes even on a rollback to a savepoint.
(define-fn (sql-stream-clean? [tx : (Ref TxState)]) -> bool #:inline always
  (and (= (tx-write-count tx) 0) (= (tx-idx-write-count tx) 0) (= (tx-trunc-count tx) 0)))

(define-fn (direct-columns? [cols : (Ref (Vec i32))]) -> bool
  (let-view ([(xs n) (vec-slice cols)])
    (loop ([i : u64 0])
      (or (= i n) (and (< i n) (>= (slice-ref xs i) 0) (recur (+! i 1)))))))

;; Only the driving range may depend on the previous bindings. Validate
;; the executable tree, including fused filters and projections. A join
;; must be driven directly by an outer column and have no other predicates.
(define-fn (with-range-scan! [node : (Mut BvNode)]
                             [visit-idx : (Fn ([scan : (Mut BvIdxScanState)]) -> bool)]
                             [visit-tbl : (Fn ([scan : (Mut BvTableScanState)]) -> bool)]) -> bool
  (match node
    [(NIdxScan b)
     (let-view #:mut ([n (box-deref b)])
       (and (= (field n skip-offset) 0) (not (field n has-filter))
            (not (field n has-expr-proj))
            (with-view ([cs n -> proj-cols]) (direct-columns? cs))
            (visit-idx n)))]
    [(NTableScan b)
     (let-view #:mut ([n (box-deref b)])
       (and (= (field n skip-offset) 0) (not (field n has-filter))
            (not (field n has-expr-proj)) (not (field n scan-desc))
            (with-view ([cs n -> proj-cols]) (direct-columns? cs))
            (visit-tbl n)))]
    [(NRemapCols b)
     (let-view #:mut ([n (box-deref b)])
       (and (with-view ([cs n -> col-map]) (direct-columns? cs))
            (with-view #:mut ([ch n -> child box-deref]) (with-range-scan! ch visit-idx visit-tbl))))]
    [(NProject b)
     (let-view #:mut ([n (box-deref b)])
       (and (with-view ([cs n -> direct-col]) (direct-columns? cs))
            (with-view #:mut ([ch n -> child box-deref]) (with-range-scan! ch visit-idx visit-tbl))))]
    [(NPkInlj b)
     (let-view #:mut ([n (box-deref b)])
       (and (>= (field n drv-col) 0)
            (with-view ([p n -> pushed-inner] [e n -> extra-preds])
              (and (= (vec-len p) 0) (= (vec-len e) 0)))
            (with-view #:mut ([ch n -> outer box-deref]) (with-range-scan! ch visit-idx visit-tbl))))]
    [(NIdxInlj b)
     (let-view #:mut ([n (box-deref b)])
       (and (>= (field n drv-col) 0)
            (with-view ([p n -> pushed-inner] [e n -> extra-preds])
              (and (= (vec-len p) 0) (= (vec-len e) 0)))
            (with-view #:mut ([ch n -> outer box-deref]) (with-range-scan! ch visit-idx visit-tbl))))]
    [_ #f]))

(define-fn (range-column [scan : (Ref BvIdxScanState)]) -> i32
  (with-view ([tm scan -> tm] [im scan -> im])
    (let ([ci (with-view ([cols im -> col-idxs]) (array-ref cols 0))]
          [coll (with-view ([cs im -> colls]) (array-ref cs 0))])
      (if (and (> (field im ncols) 0) (< coll 3) (>= ci 0) (< ci 64)
               (< (zext u32 ci) (field tm ncols))
               (with-view ([cs tm -> col-colls]) (= (array-ref cs (zext u64 ci)) coll)))
          ci -1))))

(define-fn (sql-stream-can-rebind! #:forall (T) [s : (Mut (SqlStream T))]
                                   [tx : (Ref TxState)] [lo : i32] [hi : i32] [n : i32]) -> bool
  (and (>= lo 1) (<= lo n) (>= hi 1) (<= hi n) (sql-stream-clean? tx)
       (with-view #:mut ([root s -> plan root])
         (with-range-scan! root
           (lambda ([scan : (Mut BvIdxScanState)]) (>= (range-column scan) 0))
           (lambda ([_scan : (Mut BvTableScanState)]) #t)))))

(define-fn (apply-bound! [v : BvCell] [aff : u8] [slab : (Ref Bytes)] [tmp : (Mut Bytes)]) -> BvCell
  (if (bv-aff-needs-conv? v aff)
      (bv-cell-apply-affinity! v aff tmp slab slab slab)
      v))

;; Bound parameters carry no affinity. A REAL column compares using
;; NUMERIC to avoid rounding exact decimal integers above 2^53.
(define-fn (encode-range! [scan : (Mut BvIdxScanState)] [low : BvCell] [high : BvCell]
                          [slab : (Ref Bytes)]) -> bool
  (let ([ci (range-column scan)])
    (when (or (< ci 0) (>= ci 64)) (return #f))
    (let* ([a (with-view ([affs scan -> tm col-affs]) (array-ref affs (zext u64 ci)))]
           [aff (if (= a 4) 2 a)]
           [coll (with-view ([cs scan -> im colls]) (array-ref cs 0))]
           [desc (with-view ([ds scan -> im desc]) (!= (array-ref ds 0) 0))]
           [tmp (bytes-empty)]
           [lo (apply-bound! low aff slab tmp)] [hi (apply-bound! high aff slab tmp)])
      (when (or (bv-cell-is-null? lo) (bv-cell-is-null? hi)
                (> (bv-cell-cmp lo hi coll slab slab tmp slab) 0))
        (return #f))
      (with-view #:mut ([l scan -> idx-lo] [h scan -> idx-hi])
        (bytes-clear! l)
        (bytes-clear! h)
        (bv-key-encode-cell! l (if desc hi lo) coll desc slab slab tmp slab)
        (bv-key-encode-cell! h (if desc lo hi) coll desc slab slab tmp slab)
        (bv-key-append-ff9! h))
      #t)))

;; Primary-key ranges accept exact integer bounds only; non-integers or
;; inverted bounds decline so the statement replans through SQLite's full
;; type-coercion rules.
(define-fn (encode-pk-range! [scan : (Mut BvTableScanState)]
                             [lt : i32] [li : i64] [ht : i32] [hi : i64]) -> bool
  (when (or (!= lt 1) (!= ht 1) (> li hi)) (return #f))
  (set-field! scan pk-lo li)
  (set-field! scan pk-hi hi)
  #t)

;; A completed cursor can reuse its text buffer for the two new inputs.
;; -1 asks the statement to replan, positive values are SQLite errors.
(define-fn (sql-stream-rebind! #:forall (T) [s : (Mut (SqlStream T))] [tx : (Mut TxState)]
                               [lt : i32] [li : i64] [lf : f64] [ls : (Ref (Slice u8 nl))] [nl : u64]
                               [ht : i32] [hi : i64] [hf : f64] [hs : (Ref (Slice u8 nh))] [nh : u64]) -> i32
  (unless (sql-stream-clean? tx) (return -1))
  (with-view #:mut ([plan s -> plan] [slab s -> text])
    (bytes-clear! slab)
    (let* ([low (sql-copy-cell! slab lt li lf ls nl)]
           [high (sql-copy-cell! slab ht hi hf hs nh)]
           [ok (with-view #:mut ([root plan -> root])
                 (with-range-scan! root
                   (lambda ([scan : (Mut BvIdxScanState)]) (encode-range! scan low high slab))
                   (lambda ([scan : (Mut BvTableScanState)]) (encode-pk-range! scan lt li ht hi))))])
      (if ok (bv-plan-rewind-index! plan tx) -1))))

;; The cursor and the page latch may report the same failure differently.
;; Preserve interruption first, followed by a saturated reader table,
;; corrupt pages and I/O. Integer overflow is a generic SQLite error with
;; a specific diagnostic chosen by the host.
(define-fn (sql-stream-error [step : i32] [page : i32]) -> i32
  (cond [(= step 9) 9]                              ;; SQLITE_INTERRUPT
        [(or (= step 5) (= page 3)) 5]             ;; SQLITE_BUSY
        [(or (= step 11) (= page 1)) 11]           ;; SQLITE_CORRUPT
        [(or (= step 10) (!= page 0)) 266]         ;; SQLITE_IOERR_READ
        [(= step 18) 18]                           ;; SQLITE_TOOBIG
        [else 1]))                                 ;; SQLITE_ERROR
