#lang bedrock

;; Index definitions are mutable while being bound. Once inserted into a
;; snapshot they are immutable. Plans borrow them until that snapshot retires.
(require bedrock/std/vec bedrock/std/bytes-sugar "../common/bytes.rkt" "sql-catalog.rkt"
         "../grammar/sql-parser-ast.rkt" "../grammar/sql-parser-ddl.rkt" "sql-table.rkt")

(provide SqlIndex SqlIndexes sql-index-empty sql-index-clone sql-index-parse sql-index-bind!
         sql-schema-indexes-new sql-schema-indexes-copy! sql-schema-indexes-count sql-index-at
         sql-index-on-table? sql-unique-columns! sql-unique-pk-columns! sql-table-indexes sql-table-clustered-idx
         sql-index-find sql-index-put! sql-index-drop! sql-index-drop-table-autos!
         sql-index-drop-table-non-clustered!
         AutoIndex LegacyChoice sql-index-autos! sql-index-rename!)

(define-struct SqlIndex #:layout c
  [name : Bytes] [lower-name : Bytes] [tbl-name : Bytes] [tbl-lower : Bytes] [sql : Bytes]
  [is-unique : bool] [is-autoindex : bool] [is-pk-autoindex : bool] [is-clustered-pk : bool]
  [engine-idx-id : i32]
  [index-kind : u8] [fts-stemmer : u8] [fts-n-weights : u8]
  [vec-metric : u8] [vec-quant : u8]
  [vec-dims : u32] [vec-lists : u32] [vec-nprobe : u32]
  [ncols : i32] [cols : (Vec Bytes)]
  [col-idxs : (Array i32 16)] [colls : (Array u8 16)]
  [has-explicit-coll : (Array bool 16)] [desc : (Array bool 16)]
  [fts-weights : (Array f64 16)])

(define-struct SqlIndexes #:layout c [entries : (Vec (Shared SqlIndex))])

(define-fn (sql-schema-indexes-new) -> SqlIndexes
  (SqlIndexes (vec-new #:types ((Shared SqlIndex)))))

(define-fn (sql-schema-indexes-copy! [dst : (Mut SqlIndexes)] [src : (Ref SqlIndexes)]) -> Unit
  (with-view #:mut ([out dst -> entries])
    (with-view ([items src -> entries]) (schema-copy! out items))))

(define-fn (sql-schema-indexes-count [d : (Ref SqlIndexes)]) -> i32
  (trunc i32 (with-view ([items d -> entries]) (vec-len items))))

(define-fn (sql-index-at #:forall (R) [d : (Ref SqlIndexes)] [i : i32]
                         [f : (Fn ([x : (Ref SqlIndex)]) -> R)] [missing : R]) -> R
  (with-view ([items d -> entries]) (schema-visit items (zext u64 i) f missing)))

(define-fn (sql-index-find [d : (Ref SqlIndexes)] [s : (Ref (Slice u8 n))] [n : u64]) -> i32
  (with-view ([items d -> entries])
    (schema-find items (lambda (x) (with-view ([name x -> name]) (schema-identifier=? name s n))))))

(define-fn (sql-index-on-table? [d : (Ref SqlIndexes)] [t : (Ref SqlTable)]
                                [s : (Ref (Slice u8 n))] [n : u64]) -> bool
  (sql-index-at d (sql-index-find d s n)
    (lambda (im) (with-view ([table im -> tbl-lower] [name t -> lower-name]) (bytes-eq name table))) #f))

;; Retain matching entries in catalog order. Writers can keep this list
;; while evaluating a trigger or callback that replaces the catalog.
(define-fn (sql-table-indexes [d : (Ref SqlIndexes)] [t : (Ref SqlTable)]) -> SqlIndexes
  (let ([out (vec-new #:types ((Shared SqlIndex)))])
    (with-view ([items d -> entries] [name t -> lower-name])
      (let-view ([(refs n) (vec-slice items)])
        (for-index ([i n])
          (let-view ([entry (slice-at refs i)] [im (shared-deref entry)])
            (when (and (>= (field im engine-idx-id) 0)
                       (with-view ([table im -> tbl-lower]) (bytes-eq table name)))
              (vec-push! out (shared-clone entry)))))))
    (SqlIndexes out)))

(define-fn (sql-table-clustered-idx [d : (Ref SqlIndexes)] [t : (Ref SqlTable)]) -> i32
  (with-view ([items d -> entries] [name t -> lower-name])
    (let-view ([(refs n) (vec-slice items)])
      (loop ([i : u64 0])
        (if (>= i n)
            -1
            (let-view ([entry (slice-at refs i)] [im (shared-deref entry)])
              (if (and (field im is-clustered-pk)
                       (>= (field im engine-idx-id) 0)
                       (with-view ([table im -> tbl-lower]) (bytes-eq table name)))
                  (field im engine-idx-id)
                  (recur (+! i 1)))))))))

(define-fn (sql-index-put! [d : (Mut SqlIndexes)] [x : SqlIndex]) -> Unit
  (with-view #:mut ([items d -> entries])
    (let ([idx (with-view ([name x -> lower-name])
                 (schema-find items
                   (lambda (im) (with-view ([other im -> lower-name]) (bytes-eq name other)))))])
      (schema-put! items idx x))))

(define-fn (sql-index-drop! [d : (Mut SqlIndexes)] [s : (Ref (Slice u8 n))] [n : u64]
                            [by-table : bool]) -> i32
  (with-view #:mut ([items d -> entries])
    (schema-drop! items
      (lambda (x)
        (if by-table
            (with-view ([table x -> tbl-name]) (schema-identifier=? table s n))
            (with-view ([name x -> name]) (schema-identifier=? name s n)))))))

(define-fn (sql-index-drop-table-autos! [d : (Mut SqlIndexes)] [t : (Ref SqlTable)]) -> Unit
  (with-view #:mut ([items d -> entries])
    (ignore
      (schema-drop! items
        (lambda (x)
          (and (field x is-autoindex)
               (not (field x is-clustered-pk))
               (with-view ([table x -> tbl-lower] [name t -> lower-name])
                 (bytes-eq table name))))))))

(define-fn (sql-index-drop-table-non-clustered! [d : (Mut SqlIndexes)] [t : (Ref SqlTable)]) -> Unit
  (with-view #:mut ([items d -> entries])
    (ignore
      (schema-drop! items
        (lambda (x)
          (and (not (field x is-clustered-pk))
               (with-view ([table x -> tbl-lower] [name t -> lower-name])
                 (bytes-eq table name))))))))

(define-fn (sql-index-clone [im : (Ref SqlIndex)]) -> SqlIndex
  (let ([cols (vec-new #:types (Bytes))])
    (with-view ([src im -> cols])
      (let ([n (vec-len src)])
        (for-index ([i n])
          (vec-push! cols (vec-with-ref src i (lambda (b) (bytes-clone b)) (bytes-empty))))))
    (let ([name (with-view ([b im -> name]) (bytes-clone b))]
          [lower (with-view ([b im -> lower-name]) (bytes-clone b))]
          [tbl (with-view ([b im -> tbl-name]) (bytes-clone b))]
          [tlow (with-view ([b im -> tbl-lower]) (bytes-clone b))]
          [sql (with-view ([b im -> sql]) (bytes-clone b))])
      (SqlIndex name lower tbl tlow sql
                (field im is-unique) (field im is-autoindex) (field im is-pk-autoindex)
                (field im is-clustered-pk)
                (field im engine-idx-id)
                (field im index-kind) (field im fts-stemmer) (field im fts-n-weights)
                (field im vec-metric) (field im vec-quant)
                (field im vec-dims) (field im vec-lists) (field im vec-nprobe)
                (field im ncols) cols
                (field im col-idxs) (field im colls)
                (field im has-explicit-coll) (field im desc)
                (field im fts-weights)))))

(define-fn (index-new [name : Bytes] [table : Bytes] [source : Bytes] [unique : bool]
                       [auto : bool] [pk : bool] [cols : (Vec Bytes)]) -> SqlIndex
  (let ([lower (bytes-lower name)] [target (bytes-lower table)] [n (vec-len cols)])
    (SqlIndex name lower table target source unique auto pk #f -1
              IDX_KIND_BTREE 0 0 0 0 0 0 0
              (trunc i32 n) cols
              (array-repeat -1 16) (array-repeat 0 16)
              (array-repeat #f 16) (array-repeat #f 16)
              (array-repeat 0.0 16))))

(define-fn (sql-index-empty) -> SqlIndex
  (index-new (bytes-empty) (bytes-empty) (bytes-empty) #f #f #f (vec-new #:types (Bytes))))

(define-fn (sql-index-parse [sql : (Ref (Slice u8 n))] [n : u64]
                            [err : (Mut (Slice u8 cap))] [cap : u64]) -> SqlIndex
  (let* ([a (sql-ast-arena-new)] [rc (sql-parse-index-schema! sql n a)] [x (field a idx-schema)])
    (if (or (!= rc 0) (<= (field x ncols) 0) (> (field x ncols) 16))
        (begin
          (schema-error! a err cap)
          (sql-index-empty))
        (let ([name (schema-name a sql n (field x name))]
              [table (schema-name a sql n (field x tbl-name))]
              [source (bytes-from-slice sql n)]
              [cols (schema-columns a sql n (field x cols-off) (field x ncols))])
          (bytes-push! source 0)
          (let ([im (index-new name table source (!= (field x is-unique) 0) #f #f cols)])
            (set-field! im index-kind (field x index-kind))
            (set-field! im fts-stemmer (field x fts-stemmer))
            (set-field! im fts-n-weights (field x fts-n-weights))
            (set-field! im vec-metric (field x vec-metric))
            (set-field! im vec-quant (field x vec-quant))
            (set-field! im vec-dims (field x vec-dims))
            (set-field! im vec-lists (field x vec-lists))
            (set-field! im vec-nprobe (field x vec-nprobe))
            (set-field! im fts-weights (field x fts-weights))
            (set-field! im colls (field x colls))
            (for-index ([k 16])
              (array-set! (field im has-explicit-coll) k (!= (array-ref (field x has-explicit-coll) k) 0))
              (array-set! (field im desc) k (!= (array-ref (field x desc) k) 0)))
            im)))))

(define-fn (bind-column [t : (Ref SqlTable)] [name : (Ref Bytes)]
                        [err : (Mut (Slice u8 cap))] [cap : u64]) -> i32
  (let-view ([(s n) (bytes-slice name)])
    (if (= n 0) -1
        (let-view ([id (sub-slice s 0 (- n 1))])
          (let ([ci (sql-table-column t id (- n 1))])
            (when (and (< ci 0) (> cap 0))
              (let ([len (min (- n 1) (- cap 1))])
                (slice-copy! err 0 id 0 len)
                (slice-set! err len 0)))
            ci)))))

(define-fn (sql-index-bind! [im : (Mut SqlIndex)] [t : (Ref SqlTable)]
                            [err : (Mut (Slice u8 cap))] [cap : u64]) -> bool
  (let ([width (zext u64 (field im ncols))])
    (when (or (= width 0) (> width 16)) (return #f))
    (with-view ([fields t -> cols])
      (for-index ([k width])
        (let ([ci (with-view ([cols im -> cols])
                    (vec-with-ref cols k (lambda (name) (bind-column t name err cap)) -1))])
          (when (< ci 0) (return #f))
          (array-set! (field im col-idxs) k ci)
          (when (not (array-ref (field im has-explicit-coll) k))
            (array-set! (field im colls) k
              (vec-with-ref fields (zext u64 ci) (lambda (c) (field c collation)) 0)))))
      #t)))

;; The same column order and effective collation define one constraint.
;; A PRIMARY KEY is visited before single-column and table UNIQUE clauses.
;; An INTEGER PRIMARY KEY already has the table's own rowid index.
(define-struct ConstraintKey #:layout c
  [width : u64] [cols : (Array i32 16)] [colls : (Array u8 16)] [explicit : (Array bool 16)]
  [desc : (Array bool 16)])

(define-fn (constraint-key [width : i32]) -> ConstraintKey
  (ConstraintKey (zext u64 width) (array-repeat -1 16) (array-repeat 0 16) (array-repeat #f 16)
                 (array-repeat #f 16)))

(define-fn (same-constraint? [im : (Ref SqlIndex)] [t : (Ref SqlTable)]
                            [key : (Ref ConstraintKey)]) -> bool
  (let ([width (field key width)])
    (and (field im is-autoindex) (<= width 16) (= (zext u64 (field im ncols)) width)
         (with-view ([name t -> lower-name] [table im -> tbl-lower]) (bytes-eq name table))
         (loop ([i : u64 0])
           (or (>= i width)
               (and (= (array-ref (field key cols) i) (array-ref (field im col-idxs) i))
                    (= (array-ref (field key colls) i) (array-ref (field im colls) i))
                    (recur (+ i 1))))))))

(define-effect (AutoIndex [name : (Ref Bytes)] [legacy : bool] [pk : bool]) -> i32 #:call)
(define-effect (LegacyChoice [prior : (Ref SqlIndex)] [candidate : (Ref SqlIndex)]) -> bool #:call)

;; The engine uses length-delimited names. Older releases generated the
;; name in a 256-byte buffer. Only probe that spelling when reopening and
;; never associate the same truncated slot with two constraints.
(define-fn (auto-name [t : (Ref SqlTable)] [seq : i64]) -> Bytes
  (let ([name (bytes-lit "sqlite_autoindex_")] [number (bytes-from-i64-text seq)])
    (with-view ([table t -> lower-name]) (bytes-append! name table))
    (bytes-truncate! name (- (bytes-len name) 1))
    (bytes-push! name 95)
    (bytes-append! name number)
    name))

(define-fn (auto-id! [name : (Mut Bytes)] [reopen : bool] [pk : bool]) -> i32
  #:effects (AutoIndex)
  (let ([id (perform AutoIndex name #f pk)])
    (if (and (< id 0) reopen (> (bytes-len name) 255))
        (begin
          (bytes-truncate! name 255)
          (perform AutoIndex name #t pk))
        id)))

(define-fn (publish-auto! [d : (Mut SqlIndexes)] [im : SqlIndex] [reopen : bool]) -> Unit
  #:effects (LegacyChoice)
  (let ([prior (if (and reopen (= (bytes-len (field im name)) 256))
                   (with-view ([name im -> name])
                     (let-view ([(s n) (bytes-slice name)])
                       (if (= n 256)
                           (let-view ([id (sub-slice s 0 255)]) (sql-index-find d id 255))
                           -1)))
                   -1)])
    (when (or (< prior 0)
              (sql-index-at d prior (lambda (old) (perform LegacyChoice old im)) #f))
      (sql-index-put! d im))))

(define-fn (add-constraint! [d : (Mut SqlIndexes)] [t : (Ref SqlTable)]
                            [key : (Mut ConstraintKey)] [pk : bool] [seq : i64] [reopen : bool]) -> i64
  #:effects (AutoIndex LegacyChoice)
  (when (< seq 0) (return seq))
  (let ([width (field key width)])
    (when (or (= width 0) (> width 16)
              (and (= width 1) (= (array-ref (field key cols) 0) (field (field t layout) int-pk-col))))
      (return seq))
    (with-view ([fields t -> cols])
      (for-index ([i width])
        (let ([ci (zext u64 (array-ref (field key cols) i))])
          (when (>= ci (vec-len fields)) (return seq))
          (when (not (array-ref (field key explicit) i))
            (array-set! (field key colls) i (vec-with-ref fields ci (lambda (c) (field c collation)) 0))))))
    (when (with-view ([items d -> entries])
            (>= (schema-find items (lambda (im) (same-constraint? im t key))) 0))
      (return seq))
    (let* ([name (auto-name t seq)] [id (auto-id! name reopen pk)])
      ;; Reopening an older catalog can legitimately miss a truncated
      ;; physical name. New tables must install every distinct constraint.
      (when (and (< id 0) (not reopen)) (return -1))
      (when (>= id 0)
        (let ([table (with-view ([label t -> name]) (bytes-clone label))]
              [names (vec-with-cap #:types (Bytes) width)])
          (with-view ([fields t -> cols])
            (for-index ([i width])
              (let ([ci (zext u64 (array-ref (field key cols) i))])
                (vec-push! names
                  (vec-with-ref fields ci
                    (lambda (c) (with-view ([label c -> name]) (bytes-clone label))) (bytes-empty))))))
          (bytes-push! name 0)
          (let ([im (index-new name table (bytes-empty) #t #t pk names)])
            (set-field! im is-clustered-pk (and pk (!= (field (field t layout) without-rowid) 0)))
            (set-field! im engine-idx-id id)
            (set-field! im col-idxs (field key cols))
            (set-field! im colls (field key colls))
            (set-field! im has-explicit-coll (field key explicit))
            (set-field! im desc (field key desc))
            (publish-auto! d im reopen))))
      (+ seq 1))))

(define-fn (sql-index-autos! [d : (Mut SqlIndexes)] [t : (Ref SqlTable)] [reopen : bool]) -> bool
  #:effects (AutoIndex LegacyChoice)
  (var [seq : i64 1])
  (with-view ([layout t -> layout] [fields t -> cols])
    (let ([pk (constraint-key (field layout n-pk-cols))])
      (set-field! pk cols (field layout pk-cols))
      (set-field! pk colls (field layout pk-colls))
      (for-index ([k 16])
        (array-set! (field pk explicit) k (!= (array-ref (field layout pk-has-explicit-coll) k) 0))
        (array-set! (field pk desc) k (!= (array-ref (field layout pk-desc) k) 0)))
      (set! seq (add-constraint! d t pk #t seq reopen)))
    (let ([n (vec-len fields)])
      (for-index ([i n])
        (when (vec-with-ref fields i (lambda (c) (and (field c is-unique) (not (field c is-int-pk)))) #f)
          (let ([single (constraint-key 1)])
            (array-set! (field single cols) 0 (trunc i32 i))
            (set! seq (add-constraint! d t single #f seq reopen))))))
    (let ([groups (min 16 (zext u64 (field layout n-unique-groups)))])
      (for-index ([g groups])
        (let* ([len (array-ref (field layout unique-group-len) g)]
               [key (constraint-key len)] [width (min 16 (field key width))])
          (for-index ([k width])
            (let ([j (+ (* g 16) k)])
              (array-set! (field key cols) k (array-ref (field layout unique-groups) j))
              (array-set! (field key colls) k (array-ref (field layout unique-group-colls) j))
              (array-set! (field key explicit) k (!= (array-ref (field layout unique-group-has-coll) j) 0))))
          (set! seq (add-constraint! d t key #f seq reopen))))))
  (>= seq 0))

;; RENAME COLUMN keeps the same physical key. Copy only affected
;; autoindexes, leaving both the old names and the PK origin intact.
(define-union IndexChange (Unchanged) (Renamed [index : SqlIndex]))

(define-fn (rename-index [im : (Ref SqlIndex)] [t : (Ref SqlTable)] [ci : i32]
                         [label : (Ref Bytes)]) -> IndexChange
  (let ([width (zext u64 (field im ncols))])
    (when (or (not (field im is-autoindex)) (> width 16)
              (with-view ([table im -> tbl-lower] [name t -> lower-name]) (not (bytes-eq table name)))
              (loop ([i : u64 0])
                (or (>= i width) (and (!= (array-ref (field im col-idxs) i) ci) (recur (+ i 1))))))
      (return (Unchanged)))
    (let ([names (vec-with-cap #:types (Bytes) width)]
          [name (with-view ([n im -> name]) (bytes-clone n))]
          [table (with-view ([n im -> tbl-name]) (bytes-clone n))])
      (with-view ([cols im -> cols])
        (for-index ([i width])
          (vec-push! names
            (if (= (array-ref (field im col-idxs) i) ci) (bytes-clone label)
                (vec-with-ref cols i (lambda (c) (bytes-clone c)) (bytes-empty))))))
      (let ([out (index-new name table (bytes-empty) #t #t (field im is-pk-autoindex) names)])
        (set-field! out is-clustered-pk (field im is-clustered-pk))
        (set-field! out engine-idx-id (field im engine-idx-id))
        (set-field! out col-idxs (field im col-idxs))
        (set-field! out colls (field im colls))
        (set-field! out has-explicit-coll (field im has-explicit-coll))
        (set-field! out desc (field im desc))
        (Renamed out)))))

(define-fn (sql-index-rename! [d : (Mut SqlIndexes)] [t : (Ref SqlTable)] [ci : i32]) -> Unit
  (with-view ([fields t -> cols])
    (ignore (vec-with-ref fields (zext u64 ci)
      (lambda (c)
        (with-view ([label c -> name])
          (with-view #:mut ([items d -> entries])
            (let ([n (vec-len items)])
              (for-index ([i n])
                (match (schema-visit items i (lambda (im) (rename-index im t ci label)) (Unchanged))
                  [(Unchanged) (void)]
                  [(Renamed updated) (schema-put! items (trunc i32 i) updated)])))))
        #t) #f))))

;; Assemble the SQLite diagnostic "t.a, t.b" in the caller's fixed
;; buffer. The caller supplies the declared table spelling, which can
;; differ from the identifier used by CREATE INDEX.
(define-fn (put-name! [dst : (Mut (Slice u8 cap))] [cap : u64] [at : u64] [b : (Ref Bytes)]) -> u64
  (let-view ([(s n) (bytes-slice b)])
    (if (or (= n 0) (>= at cap)) at
        (let ([len (min (- n 1) (- cap at))])
          (slice-copy! dst at s 0 len)
          (+ at len)))))

(define-fn (put-char! [dst : (Mut (Slice u8 cap))] [cap : u64] [at : u64] [c : u8]) -> u64
  (if (< at cap) (begin (slice-set! dst at c) (+ at 1)) at))

(define-fn (sql-unique-columns! [im : (Ref SqlIndex)] [t : (Ref SqlTable)]
                               [dst : (Mut (Slice u8 cap))] [cap : u64]) -> Unit
  (when (> cap 0)
    (var [pos : u64 0])
    (with-view ([cols im -> cols] [name t -> name])
      (let-view ([(names n) (vec-slice cols)])
        (for-index ([i n])
          (when (> i 0)
            (set! pos (put-char! dst cap pos 44))
            (set! pos (put-char! dst cap pos 32)))
          (set! pos (put-name! dst cap pos name))
          (set! pos (put-char! dst cap pos 46))
          (let-view ([c (slice-at names i)]) (set! pos (put-name! dst cap pos c))))))
    (let ([end pos]) (if (< end cap) (slice-set! dst end 0) (slice-set! dst (- cap 1) 0)))))

(define-fn (sql-unique-pk-columns! [t : (Ref SqlTable)]
                                   [dst : (Mut (Slice u8 cap))] [cap : u64]) -> Unit
  (when (> cap 0)
    (var [pos : u64 0])
    (with-view ([layout t -> layout] [fields t -> cols] [name t -> name])
      (let ([npk (min (zext u64 (field layout n-pk-cols)) 16)]
            [ncols (vec-len fields)])
        (for-index ([i npk])
          (let ([ci (array-ref (field layout pk-cols) i)])
            (when (and (>= ci 0) (< (zext u64 ci) ncols))
              (when (> pos 0)
                (set! pos (put-char! dst cap pos 44))
                (set! pos (put-char! dst cap pos 32)))
              (set! pos (put-name! dst cap pos name))
              (set! pos (put-char! dst cap pos 46))
              (set! pos
                (vec-with-ref fields (zext u64 ci)
                  (lambda (c) (with-view ([cn c -> name]) (put-name! dst cap pos cn)))
                  pos)))))))
    (let ([end pos]) (if (< end cap) (slice-set! dst end 0) (slice-set! dst (- cap 1) 0)))))
