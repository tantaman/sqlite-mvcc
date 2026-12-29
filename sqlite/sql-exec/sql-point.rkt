#lang bedrock

;; One-parameter equality on an integer primary key or one-column UNIQUE
;; constraint. The statement pins the catalog snapshot while this plan is
;; cached. It stores column numbers and physical index IDs, never pointers
;; into a binding, an index descriptor or a page.
(require bedrock/std/vec bedrock/std/cstring bedrock/std/optional-box bedrock/std/bytes-sugar
         "../common/bytes.rkt" "../grammar/sql-parser-ast.rkt" "../sql-core/sql-tree.rkt" "../sql-core/sql-table.rkt" "../sql-core/sql-index.rkt"
         "../sql-core/sql-results.rkt" "../sql-core/sql-result-columns.rkt"
         "../storage/mvcc.rkt"
         (only-in "../runtime/volcano-expr.rkt" BvCell RecordInfo bv-cell-null bv-decode-record!
                  bv-key-encode-cell! bv-key-append-ff9!)
         (only-in "../sql-plan/sql-plan-predicate.rkt" sql-bound-cell!)
         (only-in "../grammar/sql-lexer-safe.rkt" TOK_EQ)
         (only-in "../sql-core/sql-plan-expr.rkt" sql-column? sql-column-index))

(provide SqlPoint sql-point-candidate? sql-point-plan!
         sql-point-engine! sql-point-tx!)

(define-struct PointSpec #:layout c
  [table : u32] [index : i32] [param : u64] [affinity : u8] [coll : u8] [desc : bool]
  [pk : i32] [mask : u64] [width : u64] [projection : (Array u8 64)]
  [clustered-idx : i32] [is-clustered-pk : bool])

;; The plan owns both the published host cell array and the reusable NUL-
;; terminated byte slab for TEXT/BLOB projections. No heap allocation runs
;; during point execution or reset once the buffers are warmed up.
(define-struct SqlPoint #:forall (T) #:layout c
  [spec : PointSpec] [values : (BoxedSlice T)] [decoded : (BoxedSlice BvCell)]
  [text : Bytes] [key-buf : Bytes] [low : Bytes] [high : Bytes])

(define-fn (plain-source? [fi : (Ref SqlFrom)]) -> bool
  (and (not (field fi not-indexed))
       (not (field fi is-tvf))
       (= (field fi as-of-kind) 0)
       (with-view ([name fi -> table-name] [schema fi -> schema-name] [sub fi -> subq]
                   [tvf fi -> tvf-expr] [idx fi -> indexed-by] [join fi -> on-expr])
         (and (not (cstring-null? name)) (cstring-null? schema) (box-empty? sub)
              (box-empty? tvf) (cstring-null? idx) (box-empty? join)
              (let-view ([(s n) (cstring-view name)])
                (slice-match-ci s n [("sqlite_master" "sqlite_schema") #f] [else #t]))))))

;; Run before acquiring a catalog, so unrelated queries pay no catalog
;; synchronization or plan allocation cost.
(define-fn (sql-point-candidate? [q : (Ref SqlSelect)]) -> bool
  (with-view ([cores q -> cores] [ctes q -> ctes] [terms q -> order-by]
              [lim q -> limit-expr] [skip q -> offset-expr])
    (let-view ([(cs n) (boxed-slice-view cores)])
      (and (= n 1) (= (boxed-slice-len ctes) 0) (= (boxed-slice-len terms) 0)
           (box-empty? lim) (box-empty? skip)
           (let-view ([c (slice-at cs 0)])
             (and (not (field c distinct)) (not (field c is-values))
                  (with-view ([from c -> from] [items c -> items] [groups c -> group-by]
                              [having c -> having-expr] [filter c -> where-expr])
                    (let-view ([(src m) (boxed-slice-view from)] [(xs k) (optional-box-view filter)])
                      (and (= m 1) (> k 0) (= (boxed-slice-len groups) 0) (box-empty? having)
                           (> (boxed-slice-len items) 0) (<= (boxed-slice-len items) 64)
                           (let-view ([e (slice-at xs 0)])
                             (and (= (field e kind) EXPR_BIN) (= (field e op) TOK_EQ)))
                           (let-view ([fi (slice-at src 0)]) (plain-source? fi)))))))))))

(define-fn (unique-key! [p : (Mut PointSpec)] [tm : (Ref SqlTable)] [indexes : (Ref SqlIndexes)]
                        [ci : i32] [col : (Ref SqlField)]) -> bool
  (when (!= (field col rich-type) RICH_NONE) (return #f))
  (when (= ci (field p pk)) (return #t))
  (let ([coll (field col collation)] [aff (field col affinity)] [layout (field tm layout)])
    (unless (and (<= coll COLL_RTRIM)
                 (or (field col is-unique)
                     (and (= (field layout n-pk-cols) 1) (= (array-ref (field layout pk-cols) 0) ci))))
      (return #f))
    (set-field! p affinity (if (= aff AFF_REAL) AFF_NUMERIC aff))
    (set-field! p coll coll)
    (let* ([without (!= (field layout without-rowid) 0)]
           [cid (if without (sql-table-clustered-idx indexes tm) -1)]
           [count (sql-schema-indexes-count indexes)])
      (when (and without (< cid 0)) (return #f))
      (loop ([i : i32 0])
        (and (< i count)
             (or (sql-index-at indexes i
                   (lambda (im)
                     (and (>= (field im engine-idx-id) 0) (= (field im index-kind) IDX_KIND_BTREE)
                          (field im is-unique) (not (field im is-partial)) (= (field im ncols) 1)
                          (= (array-ref (field im col-idxs) 0) ci) (= (array-ref (field im colls) 0) coll)
                          (with-view ([table im -> tbl-lower] [name tm -> lower-name]) (bytes-eq table name))
                          (begin
                            (set-field! p index (field im engine-idx-id))
                            (set-field! p desc (array-ref (field im desc) 0))
                            (set-field! p clustered-idx cid)
                            (set-field! p is-clustered-pk (field im is-clustered-pk))
                            #t))) #f)
                 (recur (+ i 1))))))))

(define-fn (bind-key! [p : (Mut PointSpec)] [tm : (Ref SqlTable)] [label : (Ref CString)]
                      [indexes : (Ref SqlIndexes)] [count : u64]
                      [e : (Ref SqlExpr)] [param : (Ref SqlExpr)]) -> bool
  (let ([idx (field param param-idx)])
    (unless (and (= (field param kind) EXPR_PARAM) (> idx 0) (<= (zext u64 idx) count)
                 (sql-column? e)) (return #f))
    (set-field! p param (- (zext u64 idx) 1))
    (let ([ci (sql-column-index tm label e)])
      (with-view ([cols tm -> cols])
        (and (>= ci 0) (vec-with-ref cols (zext u64 ci)
                         (lambda (col) (unique-key! p tm indexes ci col)) #f))))))

(define-fn (bind-where! [p : (Mut PointSpec)] [tm : (Ref SqlTable)] [label : (Ref CString)]
                        [indexes : (Ref SqlIndexes)] [count : u64] [e : (Ref SqlExpr)]) -> bool
  (with-view ([left e -> a] [right e -> b])
    (let-view ([(ls n) (optional-box-view left)] [(rs m) (optional-box-view right)])
      (and (= (field e kind) EXPR_BIN) (= (field e op) TOK_EQ) (> n 0) (> m 0)
           (let-view ([a (slice-at ls 0)] [b (slice-at rs 0)])
             (if (= (field a kind) EXPR_PARAM)
                 (bind-key! p tm label indexes count b a)
                 (bind-key! p tm label indexes count a b)))))))

(define-fn (project! [p : (Mut PointSpec)] [tm : (Ref SqlTable)] [label : (Ref CString)]
                     [it : (Ref SqlItem)] [i : u64] [cols : (Mut (Vec SqlResultColumn))]) -> bool
  (when (or (>= i 64) (field it is-star)) (return #f))
  (with-view ([expr it -> expr] [alias it -> alias] [fields tm -> cols])
    (let-view ([(xs n) (optional-box-view expr)])
      (and (> n 0)
           (let-view ([e (slice-at xs 0)])
             (let ([ci (sql-column-index tm label e)])
               (and (sql-column? e) (>= ci 0) (< ci 64)
                    (vec-with-ref fields (zext u64 ci)
                      (lambda (col)
                        (let ([name (if (cstring-null? alias)
                                        (with-view ([key e -> col]) (cstring-clone key))
                                        (cstring-clone alias))])
                          (vec-push! cols (SqlResultColumn (cstring-null) name (field col affinity)
                                                          (field col collation) #f #f)))
                        (with-view #:mut ([ids p -> projection]) (array-set! ids i (trunc u8 ci)))
                        (set-field! p mask (bitor (field p mask) (shl 1 (zext u64 ci))))
                        #t) #f))))))))

;; The decoder overwrites every selected physical cell on each hit.
;; Absent columns use their schema default, never a prior record's offsets.
(define-fn (decode-buffer [cols : u64]) -> (BoxedSlice BvCell)
  (let ([buf (vec-with-cap #:types (BvCell) cols)])
    (for-index ([i cols]) (vec-push! buf (bv-cell-null)))
    (vec-into-boxed-slice buf)))

(define-fn (plan! #:forall (T) [out : (Mut (OptionalBox (SqlPoint T)))] [c : (Ref SqlCore)]
                  [tm : (Ref SqlTable)] [tid : u32] [label : (Ref CString)]
                  [indexes : (Ref SqlIndexes)] [count : u64]
                  [columns : (Mut SqlResultColumns)] [make-null : (Fn () -> T)]) -> bool
  (let* ([n (with-view ([fields tm -> cols]) (vec-len fields))]
         [width (with-view ([items c -> items]) (boxed-slice-len items))]
         [p (PointSpec tid -1 0 0 0 #f (field (field tm layout) int-pk-col) 0 width (array-repeat 0 64) -1 #f)])
    (unless (and (> n 0) (<= n 64) (> width 0) (<= width 64)
                 (let-view ([pred (field c where-expr)] [(xs k) (optional-box-view pred)])
                   (and (> k 0) (let-view ([e (slice-at xs 0)])
                                  (bind-where! p tm label indexes count e)))))
      (return #f))
    (let ([cols (vec-with-cap #:types (SqlResultColumn) width)])
      (unless (with-view ([items c -> items])
                (let-view ([(xs m) (boxed-slice-view items)])
                  (loop ([i : u64 0])
                    (or (>= i m)
                        (and (let-view ([it (slice-at xs i)]) (project! p tm label it i cols))
                             (recur (+! i 1)))))))
        (return #f))
      (let ([slots (vec-with-cap #:types (T) width)])
        (for-index ([_i width]) (vec-push! slots (make-null)))
        (set-field! columns values (vec-into-boxed-slice cols))
        (mut-set! out (box-present (SqlPoint p (vec-into-boxed-slice slots) (decode-buffer n)
                                             (bytes-empty) (bytes-empty) (bytes-empty) (bytes-empty))))
        #t))))

(define-fn (sql-point-plan! #:forall (T) [out : (Mut (OptionalBox (SqlPoint T)))] [c : (Ref SqlCore)]
                            [tm : (Ref SqlTable)] [tid : u32] [indexes : (Ref SqlIndexes)]
                            [count : u64] [columns : (Mut SqlResultColumns)]
                            [make-null : (Fn () -> T)]) -> bool
  (with-view ([from c -> from])
    (let-view ([(xs n) (boxed-slice-view from)])
      (and (= n 1)
           (let-view ([fi (slice-at xs 0)])
             (with-view ([alias fi -> alias] [table fi -> table-name])
               (if (cstring-null? alias)
                   (plan! out c tm tid table indexes count columns make-null)
                   (plan! out c tm tid alias indexes count columns make-null))))))))

(define-fn (bind-value! #:forall (T) [p : (Mut (SqlPoint T))] [v : (Ref SqlResultCell)]
                        [key : (Mut i64)]) -> bool
  (with-view ([spec p -> spec])
    (when (< (field spec index) 0)
      (mut-set! key (field v i))
      (return (= (field v tag) SQLITE_INTEGER))))
  (let ([aff (with-view ([spec p -> spec]) (field spec affinity))]
        [coll (with-view ([spec p -> spec]) (field spec coll))]
        [desc (with-view ([spec p -> spec]) (field spec desc))])
    (with-view #:mut ([kbuf p -> key-buf] [low p -> low] [high p -> high])
      (let ([cell (bv-cell-null)])
        (bytes-clear! kbuf)
        (and (> (sql-bound-cell! v aff kbuf cell) 0)
             (begin
               (bytes-clear! low)
               (bytes-clear! high)
               (bv-key-encode-cell! low cell coll desc kbuf kbuf kbuf kbuf)
               (bytes-append! high low)
               (bv-key-append-ff9! high)
               #t))))))

(define-fn (bind! #:forall (T) [p : (Mut (SqlPoint T))]
                  [args : (Ref (Slice SqlResultCell n))] [n : u64] [key : (Mut i64)]) -> bool
  (let ([slot (with-view ([spec p -> spec]) (field spec param))])
    (and (< slot n) (let-view ([v (slice-at args slot)]) (bind-value! p v key)))))

;; Measure non-empty TEXT/BLOB bytes needed for one projected column and
;; publish numeric / NULL / empty cells immediately in the first pass.
(define-fn (pass1-cell! #:forall (T) [dst : (Mut T)] [tm : (Ref SqlTable)] [ci : u64]
                        [cell : BvCell] [missing : bool] [rec : (Ref (Slice u8 n))] [n : u64]
                        [need : (Mut u64)]
                        [publish : (Fn ([dst : (Mut T)] [tag : i32] [subtype : u8]
                                        [i : i64] [f : f64]
                                        [s : (Ref (Slice u8 k))] [k : u64]) -> Unit)]) -> bool
  #:inline always
  (let-view ([empty (sub-slice rec 0 0)])
    (cond
      [missing
       (with-view ([cols tm -> cols])
         (vec-with-ref cols ci
           (lambda (col)
             (if (field col has-default)
                 (with-view ([v col -> default-val])
                   (let ([tag (field v tag)])
                     (if (or (= tag SQLITE_TEXT) (= tag SQLITE_BLOB))
                         (let-view ([(s len) (sql-cell-bytes v)])
                           (if (= len 0)
                               (begin (publish dst tag (field v subtype) (field v i) 0.0 empty 0) #t)
                               (let ([cur (deref need)])
                                 (and (< len (- #x7fffffffffffffff cur))
                                      (begin (mut-set! need (+ (+ cur len) 1)) #t)))))
                         (begin (publish dst tag (field v subtype) (field v i) (field v f) empty 0) #t))))
                 (begin (publish dst SQLITE_NULL 0 0 0.0 empty 0) #t)))
           #f))]
      [(or (= (field cell tag) SQLITE_TEXT) (= (field cell tag) SQLITE_BLOB))
       (let ([off (field cell off)] [len (field cell len)])
         (and (<= off n) (<= len (- n off))
              (if (= len 0)
                  (begin (publish dst (field cell tag) (field cell subtype) (field cell ival) 0.0 empty 0) #t)
                  (let ([cur (deref need)])
                    (and (< len (- #x7fffffffffffffff cur))
                         (begin (mut-set! need (+ (+ cur len) 1)) #t))))))]
      [else
       (publish dst (field cell tag) (field cell subtype) (field cell ival) (field cell fval) empty 0)
       #t])))

(define-fn (copy-text-cell! [text : (Mut Bytes)] [tm : (Ref SqlTable)] [ci : u64]
                            [cell : BvCell] [missing : bool] [rec : (Ref (Slice u8 n))] [n : u64]
                            [out-tag : (Mut i32)] [out-sub : (Mut u8)] [out-iv : (Mut i64)]
                            [out-off : (Mut u64)] [out-len : (Mut u64)]) -> bool
  (cond
    [missing
     (with-view ([cols tm -> cols])
       (vec-with-ref cols ci
         (lambda (col)
           (when (field col has-default)
             (with-view ([v col -> default-val])
               (let ([tag (field v tag)])
                 (when (or (= tag SQLITE_TEXT) (= tag SQLITE_BLOB))
                   (let-view ([(s len) (sql-cell-bytes v)])
                     (when (> len 0)
                       (mut-set! out-tag tag)
                       (mut-set! out-sub (field v subtype))
                       (mut-set! out-iv (field v i))
                       (mut-set! out-off (bytes-append-slice-nul! text s len))
                       (mut-set! out-len len)))))))
           #t) #f))]
    [(or (= (field cell tag) SQLITE_TEXT) (= (field cell tag) SQLITE_BLOB))
     (let ([off (field cell off)] [len (field cell len)])
       (and (<= off n) (<= len (- n off))
            (begin
              (when (> len 0)
                (mut-set! out-tag (field cell tag))
                (mut-set! out-sub (field cell subtype))
                (mut-set! out-iv (field cell ival))
                (let-view ([s (sub-slice rec off len)])
                  (mut-set! out-off (bytes-append-slice-nul! text s len)))
                (mut-set! out-len len))
              #t)))]
    [else #t]))

(define-fn (decode! #:forall (T) [out : (Mut (Slice T count))] [count : u64]
                    [text : (Mut Bytes)] [tm : (Ref SqlTable)] [spec : (Ref PointSpec)]
                    [cells : (Mut (Slice BvCell cols))] [cols : u64]
                    [id : i64] [rec : (Ref (Slice u8 n))] [n : u64]
                    [publish : (Fn ([dst : (Mut T)] [tag : i32] [subtype : u8]
                                    [i : i64] [f : f64]
                                    [s : (Ref (Slice u8 k))] [k : u64]) -> Unit)]) -> bool
  #:inline always
  (let ([scratch (bytes-empty)] [meta (RecordInfo -1 -1 0 0 0)] [pk (field spec pk)]
        [width (field spec width)])
    (when (or (> cols 64) (> width 64) (!= count width)) (return #f))
    (let ([end (bv-decode-record! rec n id pk (field spec mask) 0 #f scratch cells cols meta)])
      (when (> end cols) (return #f))
      (var [need : u64 0])
      (unless (loop ([i : u64 0])
                (or (>= i count)
                    (let ([ci (zext u64 (array-ref (field spec projection) i))])
                      (and (< ci cols)
                           (let-view #:mut ([dst (slice-at out i)])
                             (pass1-cell! dst tm ci (slice-ref cells ci)
                                          (and (>= ci end) (!= (trunc i32 ci) pk)) rec n need publish))
                           (recur (+! i 1))))))
        (return #f))
      (when (= need 0)
        (when (> (bytes-len text) 65536) (mut-set! text (bytes-empty)))
        (return #t))
      (when (and (> (bytes-len text) 65536) (<= need 4096))
        (mut-set! text (bytes-empty)))
      (bytes-clear! text)
      (bytes-reserve! text need)
      (let ([tags (array-repeat (trunc i32 0) 64)]
            [subs (array-repeat (trunc u8 0) 64)]
            [ivals (array-repeat (sext i64 0) 64)]
            [offs (array-repeat (zext u64 0) 64)]
            [lens (array-repeat (zext u64 0) 64)])
        (unless (loop ([i : u64 0])
                  (or (>= i count)
                      (let ([ci (zext u64 (array-ref (field spec projection) i))])
                        (var [tg : i32 0] [sb : u8 0] [iv : i64 0] [of : u64 0] [ln : u64 0])
                        (and (< ci cols)
                             (copy-text-cell! text tm ci (slice-ref cells ci)
                                              (and (>= ci end) (!= (trunc i32 ci) pk))
                                              rec n tg sb iv of ln)
                             (begin
                               (when (> ln 0)
                                 (array-set! tags i tg)
                                 (array-set! subs i sb)
                                 (array-set! ivals i iv)
                                 (array-set! offs i of)
                                 (array-set! lens i ln))
                               (recur (+! i 1)))))))
          (return #f))
        (let-view ([(tbuf tn) (bytes-slice text)])
          (loop ([i : u64 0])
            (or (>= i count)
                (let ([ln (array-ref lens i)])
                  (if (= ln 0)
                      (recur (+! i 1))
                      (let ([of (array-ref offs i)])
                        (and (<= of tn) (<= ln (- tn of))
                             (begin
                               (let-view #:mut ([dst (slice-at out i)])
                                 (let-view ([part (sub-slice tbuf of ln)])
                                   (publish dst (array-ref tags i) (array-ref subs i) (array-ref ivals i) 0.0 part ln)))
                               (recur (+! i 1))))))))))))))

(define-struct PointStatus #:layout c [hit : bool] [code : i32] [rowid : i64])

(define-fn (publish! #:forall (T) [status : (Mut PointStatus)] [spec : (Ref PointSpec)] [tm : (Ref SqlTable)]
                     [out : (Mut (BoxedSlice T))] [text : (Mut Bytes)] [cells : (Mut (BoxedSlice BvCell))]
                     [id : i64] [data : (Ref Bytes)] [off : u64] [len : u64]
                     [publish : (Fn ([dst : (Mut T)] [tag : i32] [subtype : u8]
                                     [i : i64] [f : f64]
                                     [s : (Ref (Slice u8 k))] [k : u64]) -> Unit)]) -> Unit
  #:inline always
  (unless (field status hit)
    (set-field! status hit #t)
    (set-field! status rowid id)
    (unless (let-view ([(bytes n) (bytes-slice data)])
              (and (<= off n) (<= len (- n off))
                   (let-view ([rec (sub-slice bytes off len)]
                              [(xs count) (boxed-slice-mut-view cells)]
                              [(dst width) (boxed-slice-mut-view out)])
                     (decode! dst width text tm spec xs count id rec len publish))))
      (set-field! status hit #f)
      (set-field! status code 11))))

;; Negative asks the statement to fall back to ordinary planning. Other
;; returns are SQLite result codes. No page span escapes the handler.
(define-fn (sql-point-engine! #:forall (T) [p : (Mut (SqlPoint T))] [eng : (Ref DbEngine)]
                              [tm : (Ref SqlTable)]
                              [args : (Ref (Slice SqlResultCell n))] [n : u64]
                              [out-hit : (Mut bool)] [out-rowid : (Mut i64)]
                              [publish : (Fn ([dst : (Mut T)] [tag : i32] [subtype : u8]
                                              [i : i64] [f : f64]
                                              [s : (Ref (Slice u8 k))] [k : u64]) -> Unit)]) -> i32
  #:inline always
  (mut-set! out-hit #f)
  (mut-set! out-rowid 0)
  (var [key : i64 0])
  (unless (bind! p args n key) (return -1))
  (let ([status (PointStatus #f 0 0)])
    (with-view ([spec p -> spec])
      (with-view #:mut ([vals p -> values] [text p -> text] [cells p -> decoded]
                        [lo p -> low] [hi p -> high])
        (handle
          (begin
            (cond
              [(< (field spec index) 0)
               (ignore (handle (db-engine-get-span-fast eng (field spec table) key)
                         [(EmitValSpan data off len)
                          (publish! status spec tm vals text cells key data off len publish)]))]
              [(field spec is-clustered-pk)
               (ignore (handle (db-engine-idx-get-span-fast eng (trunc u32 (field spec index)) lo)
                         [(KEmitValSpan data off len)
                          (publish! status spec tm vals text cells 0 data off len publish)]))]
              [(>= (field spec clustered-idx) 0)
               (handle (db-engine-idx-scan-clustered-rows-span-fast eng (trunc u32 (field spec index))
                                                                    (trunc u32 (field spec clustered-idx)) lo hi)
                 [(KEmitKvSpan _kb _ko _kl data off len)
                  (publish! status spec tm vals text cells 0 data off len publish)])]
              [else
               (handle (db-engine-idx-scan-rows-span-fast eng (trunc u32 (field spec index))
                                                          (field spec table) lo hi)
                 [(EmitKvSpan id data off len)
                  (publish! status spec tm vals text cells id data off len publish)])])
            (mut-set! out-hit (field status hit))
            (mut-set! out-rowid (field status rowid))
            (field status code))
          [(TableNotFound) 1])))))

;; Keep the full range read inside the transaction, including misses,
;; so serializable validation sees exactly the predicate we searched.
(define-fn (sql-point-tx! #:forall (T) [p : (Mut (SqlPoint T))] [tx : (Mut TxState)]
                          [tm : (Ref SqlTable)]
                          [args : (Ref (Slice SqlResultCell n))] [n : u64]
                          [out-hit : (Mut bool)] [out-rowid : (Mut i64)]
                          [publish : (Fn ([dst : (Mut T)] [tag : i32] [subtype : u8]
                                          [i : i64] [f : f64]
                                          [s : (Ref (Slice u8 k))] [k : u64]) -> Unit)]) -> i32
  #:inline always
  (mut-set! out-hit #f)
  (mut-set! out-rowid 0)
  (var [key : i64 0])
  (unless (bind! p args n key) (return -1))
  (let ([status (PointStatus #f 0 0)])
    (with-view ([spec p -> spec])
      (with-view #:mut ([vals p -> values] [text p -> text] [cells p -> decoded]
                        [lo p -> low] [hi p -> high])
        (handle
          (begin
            (cond
              [(< (field spec index) 0)
               (handle (tx-scan-range-span tx (field spec table) key key)
                 [(EmitKvSpan id data off len)
                  (publish! status spec tm vals text cells id data off len publish)])]
              [(field spec is-clustered-pk)
               (ignore (handle (tx-idx-get-span tx (trunc u32 (field spec index)) lo)
                         [(KEmitValSpan data off len)
                          (publish! status spec tm vals text cells 0 data off len publish)]))]
              [(>= (field spec clustered-idx) 0)
               (handle (tx-idx-scan-clustered-rows-span tx (trunc u32 (field spec index))
                                                        (trunc u32 (field spec clustered-idx)) lo hi)
                 [(KEmitKvSpan _kb _ko _kl data off len)
                  (publish! status spec tm vals text cells 0 data off len publish)])]
              [else
               (handle (tx-idx-scan-rows-span tx (trunc u32 (field spec index)) (field spec table) lo hi #f)
                 [(EmitKvSpan id data off len)
                  (publish! status spec tm vals text cells id data off len publish)])])
            (mut-set! out-hit (field status hit))
            (mut-set! out-rowid (field status rowid))
            (field status code))
          [(TableNotFound) 1])))))
