#lang bedrock

;; A view or trigger owns its SQL, identifiers and ordered column names.
;; Strings exposed to SQL include a trailing zero. Absent optional clauses
;; have an empty buffer. The private MVCC slot is length-delimited.
(require bedrock/std/vec bedrock/std/bytes-sugar "../common/bytes.rkt" "../common/sql-text.rkt"
         "../grammar/sql-parser-ast.rkt" "../grammar/sql-parser-ddl.rkt")

(provide SqlDefinition SqlDefinitions sql-parse-definition
         sql-definitions-new sql-definitions-copy! sql-definitions-count
         sql-definition-at sql-definition-find sql-definition-put! sql-definition-drop!
         schema-copy! schema-visit schema-find schema-put! schema-drop!
         schema-name schema-text schema-identifier=? schema-error! schema-contents schema-columns)

(define-struct SqlDefinition #:layout c
  [name : Bytes] [slot : Bytes] [sql : Bytes]
  [tbl-name : Bytes] [when-sql : Bytes] [body-sql : Bytes]
  [columns : (Vec Bytes)] [timing : i32] [event : i32])

;; Each snapshot has its own ordered list. Its elements are immutable and
;; can be shared by any number of published or staged catalog snapshots.
(define-struct SqlDefinitions #:layout c [entries : (Vec (Shared SqlDefinition))])

(define-fn (schema-name [a : (Ref SqlAstArena)] [sql : (Ref (Slice u8 n))] [n : u64]
                        [sp : AstSpan]) -> Bytes
  (let ([b (bytes-empty)])
    (with-view ([slab a -> slab])
      (span-append-to-bytes! b sql n slab sp))
    (bytes-push! b 0)
    b))

(define-fn (schema-text [a : (Ref SqlAstArena)] [sql : (Ref (Slice u8 n))] [n : u64]
                        [sp : AstSpan]) -> Bytes
  (if (span-is-null? sp) (bytes-empty) (schema-name a sql n sp)))

(define-fn (schema-identifier=? [name : (Ref Bytes)] [s : (Ref (Slice u8 n))] [n : u64]) -> bool
  (let-view ([(b m) (bytes-slice name)])
    (and (> m 0) (= n (- m 1))
         (let-view ([id (sub-slice b 0 n)]) (= (slice-cmp-nocase id s n) 0)))))

(define-fn (schema-columns [a : (Ref SqlAstArena)] [sql : (Ref (Slice u8 n))] [n : u64]
                           [off : i32] [count : i32]) -> (Vec Bytes)
  (let ([cols (vec-with-cap #:types (Bytes) (zext u64 count))])
    (loop ([i : i32 0])
      (when (< i count)
        (let ([sp (ast-entry a span-pool (+ off i) (span-null))])
          (vec-push! cols (schema-name a sql n sp)))
        (recur (+ i 1))))
    cols))

(define-fn (schema-error! [a : (Ref SqlAstArena)] [err : (Mut (Slice u8 cap))] [cap : u64]) -> Unit
  (when (> cap 0)
    (with-view ([msg a -> errmsg])
      (let-view ([(s n) (bytes-slice msg)])
        (let ([len (min n (- cap 1))])
          (slice-copy! err 0 s 0 len)
          (slice-set! err len 0))))))

;; Hidden MVCC table names are case folded, with no terminator.
(define-fn (definition-slot [name : (Ref Bytes)] [view : bool]) -> Bytes
  (let ([slot (if view (bytes-lit "__mvcc_view_") (bytes-lit "__mvcc_trig_"))]
        [lower (bytes-lower name)])
    (bytes-append! slot lower)
    (bytes-truncate! slot (- (bytes-len slot) 1))
    slot))

(define-fn (schema-contents [b : (Ref Bytes)]) -> Bytes
  (let ([n (bytes-len b)])
    (if (= n 0) (bytes-empty) (bytes-sub-copy b 0 (- n 1)))))

(define-fn (view-definition [a : (Ref SqlAstArena)] [sql : (Ref (Slice u8 n))] [n : u64])
  -> SqlDefinition
  (let* ([v (field a view-schema)]
         [name (schema-name a sql n (field v name))]
         [slot (definition-slot name #t)]
         [source (bytes-lit "CREATE VIEW ")]
         [body (schema-text a sql n (field v select-sql))]
         [cols (schema-columns a sql n (field v col-names-off) (field v n-cols))])
    ;; Persist the unqualified definition even for CREATE TEMP VIEW or
    ;; CREATE VIEW IF NOT EXISTS on an attached database.
    (with-view ([slab a -> slab])
      (span-append-to-bytes! source sql n slab (field v rest-sql)))
    (bytes-push! source 0)
    (SqlDefinition name slot source (bytes-empty) (bytes-empty) body cols 0 0)))

(define-fn (trigger-definition [a : (Ref SqlAstArena)] [sql : (Ref (Slice u8 n))] [n : u64])
  -> SqlDefinition
  (let* ([t (field a trig-schema)]
         [name (schema-name a sql n (field t name))]
         [slot (definition-slot name #f)]
         [source (bytes-from-slice sql n)]
         [table (schema-name a sql n (field t tbl-name))]
         [cond-sql (schema-text a sql n (field t when-sql))]
         [body (schema-text a sql n (field t body-sql))]
         [cols (schema-columns a sql n (field t update-cols-off) (field t n-update-cols))])
    (bytes-push! source 0)
    (SqlDefinition name slot source table cond-sql body cols (field t timing) (field t event))))

(define-fn (sql-parse-definition [sql : (Ref (Slice u8 n))] [n : u64] [view : bool]
                                 [err : (Mut (Slice u8 cap))] [cap : u64]) -> SqlDefinition
  (let* ([a (sql-ast-arena-new)]
         [rc (if view (sql-parse-view-schema! sql n a) (sql-parse-trigger-schema! sql n a))])
    (cond
      [(!= rc 0)
       (schema-error! a err cap)
       (SqlDefinition (bytes-empty) (bytes-empty) (bytes-empty) (bytes-empty)
                      (bytes-empty) (bytes-empty) (vec-new #:types (Bytes)) 0 0)]
      [view (view-definition a sql n)]
      [else (trigger-definition a sql n)])))

(define-fn (sql-definitions-new) -> SqlDefinitions
  (SqlDefinitions (vec-new #:types ((Shared SqlDefinition)))))

;; Entries have stable addresses even as a staged catalog grows. Copy
;; only the references until a DDL operation replaces an entry.
(define-fn (schema-copy! #:forall (T) [out : (Mut (Vec (Shared T)))]
                          [src : (Ref (Vec (Shared T)))]) -> Unit
  (let-view ([(refs n) (vec-slice src)])
    (vec-clear! out)
    (vec-reserve! out n)
    (for-index ([i n])
      (let-view ([entry (slice-at refs i)]) (vec-push! out (shared-clone entry))))))

(define-fn (schema-visit #:forall (T R) [items : (Ref (Vec (Shared T)))] [i : u64]
                         [f : (Fn ([x : (Ref T)]) -> R)] [missing : R]) -> R
  (vec-with-ref items i (lambda (entry) (let-view ([x (shared-deref entry)]) (f x))) missing))

(define-fn (schema-find #:forall (T) [items : (Ref (Vec (Shared T)))]
                        [matches? : (Fn ([x : (Ref T)]) -> bool)]) -> i32
  (let ([n (vec-len items)])
    (loop ([i : u64 0])
      (cond
        [(>= i n) -1]
        [(schema-visit items i matches? #f) (trunc i32 i)]
        [else (recur (+ i 1))]))))

(define-fn (schema-put! #:forall (T) [items : (Mut (Vec (Shared T)))] [idx : i32] [x : T]) -> Unit
  (if (< idx 0)
      (vec-push! items (share x))
      (ignore (vec-set! items (zext u64 idx) (share x)))))

;; Stable compaction preserves firing and catalog order. Dropping a table
;; can remove several non-adjacent triggers or indexes in a single pass.
(define-fn (schema-drop! #:forall (T) [items : (Mut (Vec (Shared T)))]
                         [matches? : (Fn ([x : (Ref T)]) -> bool)]) -> i32
  (let ([count (vec-len items)])
    (loop ([i : u64 0] [keep : u64 0])
      (cond
        [(>= i count)
         (vec-truncate! items keep)
         (trunc i32 (- count keep))]
        [(schema-visit items i matches? #f) (recur (+ i 1) keep)]
        [else
         (when (!= i keep) (ignore (vec-swap! items i keep)))
         (recur (+ i 1) (+ keep 1))]))))

(define-fn (sql-definitions-copy! [dst : (Mut SqlDefinitions)] [src : (Ref SqlDefinitions)]) -> Unit
  (with-view #:mut ([out dst -> entries])
    (with-view ([items src -> entries]) (schema-copy! out items))))

(define-fn (sql-definitions-count [d : (Ref SqlDefinitions)]) -> i32
  (trunc i32 (with-view ([items d -> entries]) (vec-len items))))

(define-fn (sql-definition-at #:forall (R) [d : (Ref SqlDefinitions)] [i : i32]
                              [f : (Fn ([x : (Ref SqlDefinition)]) -> R)] [missing : R]) -> R
  (with-view ([items d -> entries]) (schema-visit items (zext u64 i) f missing)))

(define-fn (sql-definition-find [d : (Ref SqlDefinitions)] [s : (Ref (Slice u8 n))] [n : u64]) -> i32
  (with-view ([items d -> entries])
    (schema-find items (lambda (x) (with-view ([name x -> name]) (schema-identifier=? name s n))))))

(define-fn (sql-definition-put! [d : (Mut SqlDefinitions)] [x : SqlDefinition]) -> Unit
  (let ([idx (with-view ([name x -> name])
               (let-view ([(s n) (bytes-slice name)])
                 (if (= n 0) -1
                     (let-view ([id (sub-slice s 0 (- n 1))])
                       (sql-definition-find d id (- n 1))))))])
    (with-view #:mut ([items d -> entries]) (schema-put! items idx x))))

(define-fn (sql-definition-drop! [d : (Mut SqlDefinitions)] [s : (Ref (Slice u8 n))] [n : u64]
                                 [by-table : bool]) -> i32
  (with-view #:mut ([items d -> entries])
    (schema-drop! items
      (lambda (x)
        (if by-table
            (with-view ([table x -> tbl-name]) (schema-identifier=? table s n))
            (with-view ([name x -> name]) (schema-identifier=? name s n)))))))
