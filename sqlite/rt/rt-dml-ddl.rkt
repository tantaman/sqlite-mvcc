#lang bedrock

;; 0-Unsafe DML, Triggers, Foreign Keys, ATTACH/DETACH & Transactional DDL Runtime
;; (`sqlite/rt-dml-ddl.rkt`).
;;
;; Replaces `sqlite/engine/insert.brk` and `sqlite/engine/schema.brk` with 100%
;; 0-`unsafe`, Z3-verified `#lang bedrock`. All write-view decoding, trigger OLD/NEW
;; scoping, autocommit cross-DB trigger sub-transactions, FK resolution & deferred
;; verification, prepared write plans, and DDL catalog/table staging use safe
;; Bedrock ownership and local token tables (zero raw pointers, zero UAFs, zero
;; concurrent mutation of shared catalogs).

(require (for-syntax racket/base)
         bedrock/std/vec
         bedrock/std/cstring
         bedrock/std/optional-box
         bedrock/std/sync
         bedrock/std/bytes-sugar
         "../common/bytes.rkt"
         "../storage/mvcc.rkt"
         "../storage/storage-io.rkt"
         "../runtime/volcano-expr.rkt"
         "../grammar/sql-lexer-safe.rkt"
         "../grammar/sql-parser-ast.rkt"
         "../grammar/sql-parser.rkt"
         "../sql-core/sql-resolve.rkt"
         "../common/sql-text.rkt"
         "../common/sql-cell.rkt"
         "../sql-core/sql-eval.rkt"
         "../sql-core/sql-results.rkt"
         "../sql-core/sql-result-columns.rkt"
         "../runtime/sql-rows.rkt"
         "../sql-core/sql-table.rkt"
         "../sql-core/sql-index.rkt"
         "../sql-core/sql-catalog.rkt"
         "../sql-core/sql-collation.rkt"
         "../sql-core/sql-enums.rkt"
         "../sql-core/sql-tree.rkt"
         "../sql-write/sql-ddl.rkt"
         "../sql-rows/sql-schema.rkt"
         "../sql-write/sql-alter.rkt"
         "../sql-core/sql-alter-rewrite.rkt"
         "../sql-rows/sql-write-rows.rkt"
         "../sql-rows/sql-write-check.rkt"
         "../sql-write/sql-write-fk.rkt"
         "../sql-write/sql-write-candidate.rkt"
         "../sql-rows/sql-write-bulk.rkt"
         "../sql-write/sql-dml-engine.rkt"
         "../sql-write/sql-ddl-engine.rkt"
         "../sql-repl/sql-repl-engine.rkt"
         "../sql-write/sql-write-trigger.rkt"
         "../sql-exec/sql-control-plane.rkt"
         "../sql-exec/sql-stmt-exec.rkt"
         "sql-library.rkt"
         "../sql-core/sql-scope.rkt"
         "../sql-exec/sql-expr-eval.rkt"
         (only-in "../ext/ext-api.rkt" ExtClockMillis ExtLocalOffset)
         (only-in "../sql-core/sql-rich-types.rkt"
                  SUBTYPE_ENUM RichEnumLookup RichEnumFindByName RichEnumGetInfo)
         (only-in "../format/repl-format.rkt" REPL_DDL_ALTER_TYPE REPL_DDL_DROP_TYPE)
         (only-in "../sql-plan/sql-plan-pipeline.rkt" SqlPipeline)
         (only-in "../sql-core/sql-stats.rkt" sql-stats-empty)
         "rt-ffi.rkt"
         "rt-types.rkt"
         "rt-shared-db.rkt"
         "rt-conn.rkt"
         "rt-udf.rkt"
         "rt-eval.rkt"
         "rt-query.rkt")

(provide
  ;; WriteView & replication helpers
  rt-write-view-to-cells!
  rt-repl-env-active?
  rt-repl-tag-update!
  rt-repl-tag-delete!
  rt-repl-tag-pk-move!

  ;; Generated columns, CHECK constraints, FK verification & triggers
  rt-eval-generated-cols!
  rt-eval-table-checks!
  rt-fk-check-child-row!
  rt-db-verify-deferred-fks!
  rt-fire-triggers!

  ;; DML execution & prepared write plan
  rt-write-plan-clear!
  rt-try-prepared-write-fast!
  rt-try-prepared-write!
  rt-exec-write!

  ;; ATTACH / DETACH & Transactional DDL
  rt-exec-attach!
  rt-exec-detach!
  rt-stage-schema-change!
  rt-exec-ddl-on-tx!
  rt-exec-ddl-on-sdb-staged!
  rt-exec-ddl!)

;; ============================================================================
;; 1. Small Helpers, WriteView -> Owned Cells & Logical Replication Tagging
;; ============================================================================

(define-fn (rt-dml-append-cstr-bytes! [dst : (Mut Bytes)] [src : (Ref Bytes)]) -> Unit
  (let ([cl (rt-bytes-cstr-len src)])
    (let-view ([(s n) (bytes-slice src)])
      (let ([k (min cl n)])
        (when (> k 0)
          (let-view ([sub (sub-slice s 0 k)])
            (bytes-append-slice! dst sub k)))))))

(define-fn (rt-dml-append-cstr! [dst : (Mut Bytes)] [c : (Ref CString)]) -> Unit
  (when (not (cstring-null? c))
    (let-view ([(s n) (cstring-view c)])
      (when (> n 0) (bytes-append-slice! dst s n)))))

(define-fn (rt-dml-err-cstr-buf! [db : (Mut RtConn)] [code : i32]
                                 [ebuf : (Ref (Slice u8 n))] [n : u64]
                                 [fb : (Ref Bytes)]) -> Unit
  (var [el : u64 0])
  (loop ([i : u64 0]) #:invariant (<= i n)
    (when (< i n)
      (if (!= (slice-ref ebuf i) 0)
          (begin (set! el (+! i 1)) (recur (+! i 1)))
          (void))))
  (let ([k (min el n)])
    (if (> k 0)
        (let-view ([sub (sub-slice ebuf 0 k)]) (rt-db-set-error! db code sub k))
        (rt-db-set-error-bytes! db code fb))))

(define-fn (rt-dml-cat-tm-at [cat-opt : (Ref OptCatalogSnap)] [tok : u64]) -> OptTableMeta
  (when (= tok 0) (return (TmNone)))
  (match cat-opt
    [(CatNone) (TmNone)]
    [(CatSome csh)
     (let-view ([cat (shared-deref csh)])
       (rt-catalog-table-at cat (trunc i32 (- tok 1))))]))

;; Decode a published `SqlWriteView` into owned `SqlResultCell`s in `out` (0 unsafe).
;; Preserves ENUM ordinal `ival` when `tag == 3` and `subtype == SUBTYPE_ENUM` (69).
(define-fn (rt-write-view-to-cells! [view : (Ref SqlWriteView)]
                                    [out : (Mut (Vec SqlResultCell))]) -> Unit
  (vec-clear! out)
  (let ([w (min (field view width) 64)])
    (with-view ([slab view -> slab])
      (let-view ([(ss sn) (bytes-slice slab)])
        (for-index ([i w])
          (let* ([wc (array-ref (field view cells) i)]
                 [v (field wc value)]
                 [tag (field v tag)]
                 [sub (field wc subtype)])
            (cond
              [(or (= tag SQLITE_TEXT) (= tag SQLITE_BLOB))
               (let* ([off (field v off)]
                      [len (field v len)])
                 (var [buf : (Vec u8) (vec-new #:types (u8))])
                 (when (and (<= off sn) (<= len (- sn off)) (> len 0))
                   (let-view ([part (sub-slice ss off len)])
                     (for-index ([k len]) (vec-push! buf (slice-ref part k)))))
                 (let ([num (if (and (= tag SQLITE_TEXT) (= sub SUBTYPE_ENUM))
                                (ValNum #:i (field v ival))
                                (ValNum #:i 0))])
                   (vec-push! out (SqlResultCell tag #f sub #f num (vec-into-boxed-slice buf)))))]
              [(= tag SQLITE_INTEGER)
               (vec-push! out (SqlResultCell SQLITE_INTEGER #f sub #f (ValNum #:i (field v ival))
                                             (vec-into-boxed-slice (vec-new #:types (u8)))))]
              [(= tag SQLITE_FLOAT)
               (vec-push! out (SqlResultCell SQLITE_FLOAT #f sub #f (ValNum #:f (field v fval))
                                             (vec-into-boxed-slice (vec-new #:types (u8)))))]
              [else
               (vec-push! out (sql-null-cell))])))))))

(define-fn (rt-dml-cat-some? [c : (Ref OptCatalogSnap)]) -> bool #:inline always
  (match c [(CatSome _) #t] [(CatNone) #f]))

(define-fn (rt-dml-sdb-some? [s : (Ref OptSharedDb)]) -> bool #:inline always
  (match s [(SdbSome _) #t] [(SdbNone) #f]))

(define-fn (rt-repl-env-active? [env : (Ref RtExecEnv)]) -> bool
  (with-view ([s env -> sdb])
    (match s
      [(SdbNone) #f]
      [(SdbSome ssh)
       (let-view ([sdb (shared-deref ssh)])
         (with-view ([eng sdb -> engine])
           (db-engine-repl-active? eng)))])))

(define-fn (rt-repl-tag-update! [env : (Mut RtExecEnv)] [tm : (Ref RtTableMeta)]
                                [old-row : (Ref (Slice SqlResultCell nc))]
                                [new-row : (Ref (Slice SqlResultCell nc))]
                                [nc : u64]) -> Unit
  (when (and (rt-repl-env-active? env) (rt-env-has-tx? env))
    (let ([tid (zext u32 (field tm table-id))])
      (with-view ([t tm -> owner])
        (rt-env-with-tx! env
          (lambda ([tx : (Mut TxState)])
            (sql-repl-tag-update! tx t tid old-row new-row nc))
          (void))))))

(define-fn (rt-repl-tag-delete! [env : (Mut RtExecEnv)] [tm : (Ref RtTableMeta)]
                                [old-row : (Ref (Slice SqlResultCell nc))]
                                [nc : u64] [has-old : bool]) -> Unit
  (when (and (rt-repl-env-active? env) (rt-env-has-tx? env))
    (let ([tid (zext u32 (field tm table-id))])
      (with-view ([t tm -> owner])
        (rt-env-with-tx! env
          (lambda ([tx : (Mut TxState)])
            (sql-repl-tag-delete! tx t tid old-row nc has-old))
          (void))))))

(define-fn (rt-repl-tag-pk-move! [env : (Mut RtExecEnv)] [tm : (Ref RtTableMeta)]
                                 [old-row : (Ref (Slice SqlResultCell nc))]
                                 [nc : u64]) -> Unit
  (when (and (rt-repl-env-active? env) (rt-env-has-tx? env))
    (let ([tid (zext u32 (field tm table-id))])
      (with-view ([t tm -> owner])
        (rt-env-with-tx! env
          (lambda ([tx : (Mut TxState)])
            (sql-repl-tag-pk-move! tx t tid old-row nc))
          (void))))))

;; ============================================================================
;; 2. Row-Scope Expression Helpers, Rich Coercion, Generated Cols, CHECK & FK
;; ============================================================================

(define-fn (rt-dml-eval-owned! [env : (Mut RtExecEnv)] [expr : (Ref SqlExpr)]
                               [has-cols : bool] [cols : (Ref (Slice SqlResultColumn nc))] [nc : u64]
                               [has-row : bool] [row : (Ref (Slice SqlResultCell nr))] [nr : u64]
                               [rowid : i64] [has-rowid : bool]
                               [out : (Mut SqlResultCell)]) -> i32
  (let ([saved (field env exec-id)])
    (set-field! env exec-id 0)
    (handle
      (rt-eval-expr! env expr has-cols cols nc has-row row nr rowid has-rowid 0 out)
      [(RtExecSubq sub-env subq esl sub-out)
       (let ([saved-esl (field sub-env early-stop-limit)])
         (set-field! sub-env early-stop-limit esl)
         (var [no-pipe : (OptionalBox SqlPipeline) (box-empty #:types (SqlPipeline))])
         (let ([rc (rt-exec-select-stmt-with-cache! sub-env subq no-pipe sub-out)])
           (set-field! sub-env early-stop-limit saved-esl)
           rc))])
    (set-field! env exec-id saved)
    (field env err)))

(define-fn (rt-dml-coerce-rich-col! [env : (Ref RtExecEnv)] [t : (Ref SqlTable)] [ci : i32]
                                    [in-v : (Ref SqlResultCell)] [out-v : (Mut SqlResultCell)]
                                    [out-ebuf : (Mut Bytes)]) -> i32
  (bytes-clear! out-ebuf)
  (when (< ci 0) (return RT_SQLITE_CORRUPT))
  (let ([cu (zext u64 ci)]
        [cat-opt (rt-env-cat-clone env)]
        [emp-en (sql-enums-new)])
    (with-view ([tcols t -> cols])
      (let-view ([(cs cn) (vec-slice tcols)]
                 [enums (rt-opt-enums-view cat-opt emp-en)])
        (if (>= cu cn)
            RT_SQLITE_CORRUPT
            (let-view ([cm (slice-at cs cu)])
              (var [ebuf : (Array u8 160) (array-repeat (trunc u8 0) 160)])
              (var [tmp : SqlResultCell (sql-null-cell)])
              (let ([crc (let-view #:mut ([es (array-slice ebuf)])
                           (rt-coerce-rich-col-val! enums cm in-v tmp es 160))])
                (if (= crc RT_SQLITE_OK)
                    (mut-set! out-v tmp)
                    (loop ([k : u64 0]) #:invariant (<= k 160)
                      (when (< k 160)
                        (let ([ch (array-ref ebuf k)])
                          (when (!= ch 0) (bytes-push! out-ebuf ch) (recur (+! k 1)))))))
                crc)))))))

(define-fn (rt-dml-write-missing-coll! [env : (Mut RtExecEnv)] [t : (Ref SqlTable)] [ci : i32]) -> i32
  (if (< ci 0)
      (rt-exec-set-error! env RT_SQLITE_CORRUPT (bytes-lit "invalid column metadata"))
      (let ([cu (zext u64 ci)])
        (with-view ([tcols t -> cols])
          (let-view ([(cs cn) (vec-slice tcols)])
            (if (< cu cn)
                (let-view ([cm (slice-at cs cu)])
                  (var [msg : Bytes (bytes-lit "no such collation sequence: ")])
                  (with-view ([cnm cm -> custom-name])
                    (rt-dml-append-cstr-bytes! msg cnm))
                  (rt-exec-set-error! env RT_SQLITE_ERROR msg))
                (rt-exec-set-error! env RT_SQLITE_CORRUPT (bytes-lit "invalid column metadata")))))))
  (field env err))

(define-fn (rt-dml-eval-gen-expr-view! [env : (Mut RtExecEnv)] [t : (Ref SqlTable)]
                                       [expr : (Ref SqlExpr)] [view : (Ref SqlWriteView)]
                                       [has-rowid : bool] [out : (Mut SqlResultCell)]) -> i32
  (var [row : (Vec SqlResultCell) (vec-with-cap #:types (SqlResultCell) 64)])
  (rt-write-view-to-cells! view row)
  (var [cols : SqlResultColumns (rt-empty-cols)])
  (let ([al (cstring-null)])
    (ignore (rt-fill-table-cols! (field env db-handle) t al #f cols)))
  (with-view ([cv cols -> values])
    (let-view ([(cs cn) (boxed-slice-view cv)] [(rs rn) (vec-slice row)])
      (rt-dml-eval-owned! env expr (> cn 0) cs cn #t rs rn (field view id) has-rowid out))))

(define-fn (rt-dml-eval-gen-expr-cells! [env : (Mut RtExecEnv)] [t : (Ref SqlTable)]
                                        [expr : (Ref SqlExpr)]
                                        [row : (Ref (Slice SqlResultCell nc))] [nc : u64]
                                        [rowid : i64] [has-rowid : bool]
                                        [out : (Mut SqlResultCell)]) -> i32
  (var [cols : SqlResultColumns (rt-empty-cols)])
  (let ([al (cstring-null)])
    (ignore (rt-fill-table-cols! (field env db-handle) t al #f cols)))
  (with-view ([cv cols -> values])
    (let-view ([(cs cn) (boxed-slice-view cv)])
      (rt-dml-eval-owned! env expr (> cn 0) cs cn #t row nc rowid has-rowid out))))

(define-fn (rt-eval-generated-cols! [env : (Mut RtExecEnv)] [tx0 : (Mut TxState)]
                                    [t : (Ref SqlTable)]
                                    [row : (Mut (Slice SqlResultCell nc))] [nc : u64]
                                    [rowid : i64] [has-rowid : bool]) -> i32
  (when (<= (field (field t layout) n-gen-cols) 0) (return RT_SQLITE_OK))
  (handle
    (sql-dml-eval-generated-cols! tx0 t 0 row nc rowid has-rowid)
    [(DmlSetError code msg n) (rt-exec-set-error-slice! env code msg n)]
    [(DmlCoerceRichCol _tok ci iv ov eb) (rt-dml-coerce-rich-col! env t ci iv ov eb)]
    [(DmlEvalGenExprCells _tx _tok ex rws rnc rid hrid ov)
     (rt-dml-eval-gen-expr-cells! env t ex rws rnc rid hrid ov)]))

(define-fn (rt-eval-table-checks! [env : (Mut RtExecEnv)] [t : (Ref SqlTable)]
                                  [row : (Ref (Slice SqlResultCell nc))] [nc : u64]
                                  [rowid : i64] [cmode : i32]) -> i32
  (when (= (with-view ([cks t -> checks]) (vec-len cks)) 0) (return RT_SQLITE_OK))
  (var [cols : SqlResultColumns (rt-empty-cols)])
  (let ([al (cstring-null)]
        [hr (= (field (field t layout) without-rowid) 0)])
    (ignore (rt-fill-table-cols! (field env db-handle) t al #f cols))
    (let ([rc (with-view ([cv cols -> values])
                (let-view ([(cs cn) (boxed-slice-view cv)])
                  (handle
                    (sql-table-checks! t cmode)
                    [(CheckScalar ex out)
                     (rt-dml-eval-owned! env ex (> cn 0) cs cn #t row nc rowid hr out)]
                    [(WriteExpression ex out)
                     (handle
                       (rt-eval-expr! env ex (> cn 0) cs cn #t row nc rowid hr 0 out)
                       [(RtExecSubq sub-env subq esl sub-out)
                        (let ([saved-esl (field sub-env early-stop-limit)])
                          (set-field! sub-env early-stop-limit esl)
                          (var [no-pipe : (OptionalBox SqlPipeline) (box-empty #:types (SqlPipeline))])
                          (let ([rc2 (rt-exec-select-stmt-with-cache! sub-env subq no-pipe sub-out)])
                            (set-field! sub-env early-stop-limit saved-esl)
                            rc2))])
                     (field env err)]
                    [(CheckViolation _err) #f])))])
      (when (and (= rc RT_SQLITE_CONSTRAINT_CHECK) (= (field env err) RT_SQLITE_OK))
        (var [msg : Bytes (bytes-lit "CHECK constraint failed: ")])
        (with-view ([nm t -> name]) (rt-dml-append-cstr-bytes! msg nm))
        (rt-exec-set-error! env rc msg))
      rc)))

(define-fn (rt-eval-table-checks-view! [env : (Mut RtExecEnv)] [t : (Ref SqlTable)]
                                       [view : (Ref SqlWriteView)] [cmode : i32]) -> i32
  (when (= (with-view ([cks t -> checks]) (vec-len cks)) 0) (return RT_SQLITE_OK))
  (var [row : (Vec SqlResultCell) (vec-with-cap #:types (SqlResultCell) 64)])
  (rt-write-view-to-cells! view row)
  (let-view ([(rs rn) (vec-slice row)])
    (rt-eval-table-checks! env t rs rn (field view id) cmode)))

(define-fn (rt-fk-lookup-with-child! [env : (Mut RtExecEnv)] [child : (Ref SqlTable)]
                                     [fk : (Ref SqlForeignKey)]
                                     [target : (Mut SqlFkTarget)] [meta : (Mut BvTableMeta)]
                                     [needed : bool]) -> i32
  (let ([cat-opt (rt-env-cat-clone env)]
        [dbh (field env db-handle)]
        [emp-cl (sql-collations)])
    (match cat-opt
      [(CatNone)
       (var [msg : Bytes (bytes-lit "no such table: ")])
       (with-view ([pt fk -> parent-table]) (rt-dml-append-cstr-bytes! msg pt))
       (rt-exec-set-error! env RT_SQLITE_ERROR msg)
       RT_SQLITE_ERROR]
      [(CatSome csh)
       (let ([ptm-opt (let-view ([cat (shared-deref csh)])
                        (with-view ([pt fk -> parent-table])
                          (let ([pl (rt-bytes-cstr-len pt)])
                            (let-view ([(ps pn) (bytes-slice pt)])
                              (let ([k (min pl pn)])
                                (let-view ([sub (sub-slice ps 0 k)])
                                  (rt-catalog-find-table cat sub k)))))))])
         (match ptm-opt
           [(TmNone)
            (var [msg : Bytes (bytes-lit "no such table: ")])
            (with-view ([pt fk -> parent-table]) (rt-dml-append-cstr-bytes! msg pt))
            (rt-exec-set-error! env RT_SQLITE_ERROR msg)
            RT_SQLITE_ERROR]
           [(TmSome ptsh)
            (let-view ([cat (shared-deref csh)] [ptm (shared-deref ptsh)]
                       [colls (rt-opt-colls-view dbh emp-cl)])
              (with-view ([ixs cat -> indexes] [pt ptm -> owner])
                (let ([rc (sql-fk-target! target ixs pt fk
                                          (zext u64 (field (field child layout) ncols)) colls)])
                  (cond
                    [(< rc 0) (rt-dml-write-missing-coll! env pt (- -1 rc))]
                    [(= rc RT_SQLITE_ERROR)
                     (var [msg : Bytes (bytes-lit "foreign key mismatch - \"")])
                     (with-view ([cn child -> name]) (rt-dml-append-cstr-bytes! msg cn))
                     (let ([mid (bytes-lit "\" referencing \"")])
                       (let-view ([(ms mn) (bytes-slice mid)]) (bytes-append-slice! msg ms mn)))
                     (with-view ([pn pt -> name]) (rt-dml-append-cstr-bytes! msg pn))
                     (bytes-push! msg 34)
                     (rt-exec-set-error! env RT_SQLITE_ERROR msg)
                     RT_SQLITE_ERROR]
                    [(!= rc RT_SQLITE_OK) rc]
                    [(sql-fk-bind-parent! meta pt (zext u32 (field ptm table-id)) target needed) RT_SQLITE_OK]
                    [else RT_SQLITE_CORRUPT]))))]))])))

(define-fn (rt-fk-has-child-refs? [cat-opt : (Ref OptCatalogSnap)] [pt : (Ref SqlTable)]) -> bool
  (match cat-opt
    [(CatNone) #f]
    [(CatSome csh)
     (let-view ([cat (shared-deref csh)])
       (with-view ([ts cat -> tables])
         (let-view ([(tv tn) (vec-slice ts)])
           (var [found : bool #f])
           (for-index ([i tn])
             (when (not found)
               (let-view ([slot (slice-at tv i)])
                 (match slot
                   [(TmNone) (void)]
                   [(TmSome ctsh)
                    (let-view ([ctm (shared-deref ctsh)])
                      (with-view ([ct ctm -> owner])
                        (when (and (> (with-view ([fs ct -> fks]) (vec-len fs)) 0)
                                   (sql-fk-references? ct pt))
                          (set! found #t))))]))))
           found)))]))

(define-fn (rt-db-set-has-deferred-fk! [dbh : u64]) -> Unit
  (when (!= dbh 0)
    (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
      (when (> xn 0)
        (let-view #:mut ([db (slice-at xs 0)])
          (set-field! db has-deferred-fk #t))))))

(define-fn (rt-fk-check-child-row! [env : (Mut RtExecEnv)] [tx : (Mut TxState)]
                                   [t : (Ref SqlTable)] [tid : u32]
                                   [view : (Ref SqlWriteView)] [refresh : bool]) -> i32
  (let ([dbh (field env db-handle)])
    (when (or (= dbh 0) (= (with-view ([fs t -> fks]) (vec-len fs)) 0)) (return RT_SQLITE_OK))
    (var [fk-en : bool #f])
    (var [in-tx : bool #f])
    (var [defer-all : bool #f])
    (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
      (when (> xn 0)
        (let-view ([db (slice-at xs 0)])
          (set! fk-en (field db foreign-keys-enabled))
          (set! in-tx (with-view ([dt db -> tx]) (not (box-empty? dt))))
          (set! defer-all (field db defer-foreign-keys)))))
    (when (not fk-en) (return RT_SQLITE_OK))
    (let ([int-p (rt-conn-interrupt-ptr dbh)])
      (handle
        (sql-dml-fk-check-child-row! tx t 0 tid view refresh in-tx defer-all)
        [(DmlSetError code msg n) (rt-exec-set-error-slice! env code msg n)]
        [(DmlCheckPageErr) (if (rt-exec-check-page-err! env) (field env err) RT_SQLITE_OK)]
        [(DmlSetHasDeferredFk) (rt-db-set-has-deferred-fk! dbh)]
        [(DmlFkLookup _ctok fk tgt prnt need) (rt-fk-lookup-with-child! env t fk tgt prnt need)]
        [(WriteInterrupted) (sqlite-interrupted? int-p)]
        [(SqlCollate a ao an b bo bn coll) (rt-custom-collate-bytes a ao an b bo bn coll)]))))

(define-fn (rt-db-verify-deferred-fks-one! [dbh : u64] [sdb : (Shared RtSharedDb)]
                                           [cat : (Shared RtCatalogSnap)]
                                           [tx-src : i32]) -> i32
  (when (= dbh 0) (return RT_SQLITE_OK))
  (let ([emp-p (share (vec-new #:types (SqlResultCell)))]
        [int-p (rt-conn-interrupt-ptr dbh)])
    (var [prev-sdb : OptSharedDb (SdbNone)])
    (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
      (when (> xn 0)
        (let-view #:mut ([db (slice-at xs 0)])
          (set! prev-sdb (replace-field! db sdb (SdbSome (shared-clone sdb)))))))
    (var [env : RtExecEnv (rt-exec-env-new dbh (SdbSome (shared-clone sdb)) (CatSome (shared-clone cat)) tx-src emp-p)])
    (set-field! env exec-id (rt-alloc-scope-id))
    (var [rc : i32 RT_SQLITE_OK])
    (let ([nt (let-view ([c (shared-deref cat)]) (rt-catalog-table-count c))])
      (loop ([ti : i32 0])
        (when (and (= rc RT_SQLITE_OK) (< ti nt))
          (let ([tmo (let-view ([c (shared-deref cat)]) (rt-catalog-table-at c ti))])
            (match tmo
              [(TmNone) (void)]
              [(TmSome tsh)
               (let-view ([tm (shared-deref tsh)])
                 (with-view ([t tm -> owner])
                   (when (> (field (field t layout) n-fks) 0)
                     (let ([tid (zext u32 (field tm table-id))]
                           [tx-addr (rt-env-tx-addr env)])
                       (set! rc
                         (if (= tx-addr 0)
                             RT_SQLITE_OK
                             (let-view ([(txs txn) (rt-handle-mut-view #:types (TxState) tx-addr)])
                               (if (= txn 0)
                                   RT_SQLITE_OK
                                   (let-view #:mut ([tx (slice-at txs 0)])
                                     (handle
                                       (sql-dml-fk-verify-table! tx t (+ 1 (zext u64 tid)) tid)
                                       [(DmlSetError code msg n) (rt-exec-set-error-slice! env code msg n)]
                                       [(DmlCheckPageErr) (if (rt-exec-check-page-err! env) (field env err) RT_SQLITE_OK)]
                                       [(DmlCheckInterrupt) (rt-env-check-interrupt! env)]
                                       [(DmlSetHasDeferredFk) (rt-db-set-has-deferred-fk! dbh)]
                                       [(DmlFkLookup _ctok fk tgt prnt need) (rt-fk-lookup-with-child! env t fk tgt prnt need)]
                                       [(WriteInterrupted) (sqlite-interrupted? int-p)]
                                       [(SqlCollate a ao an b bo bn coll) (rt-custom-collate-bytes a ao an b bo bn coll)]))))))))))]))
          (recur (+ ti 1)))))
    (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
      (when (> xn 0)
        (let-view #:mut ([db (slice-at xs 0)])
          (set-field! db sdb prev-sdb)
          (when (!= rc RT_SQLITE_OK)
            (with-view ([em env -> errmsg])
              (if (> (bytes-len em) 0)
                  (rt-db-set-error-bytes! db rc em)
                  (rt-db-set-error-bytes! db rc (bytes-lit "FOREIGN KEY constraint failed"))))))))
    rc))

(define-fn (rt-db-verify-deferred-fks! [dbh : u64]) -> i32
  (when (= dbh 0) (return RT_SQLITE_OK))
  (var [need : bool #f])
  (var [has-main-tx : bool #f])
  (var [main-sdb : OptSharedDb (SdbNone)])
  (var [main-cat : OptCatalogSnap (CatNone)])
  (var [has-temp-tx : bool #f])
  (var [temp-sdb : OptSharedDb (SdbNone)])
  (var [temp-cat : OptCatalogSnap (CatNone)])
  (var [n-att : u64 0])
  (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
    (when (> xn 0)
      (let-view #:mut ([db (slice-at xs 0)])
        (set! need (and (field db foreign-keys-enabled) (field db has-deferred-fk)))
        (when need
          (set! has-main-tx (with-view ([t db -> tx]) (not (box-empty? t))))
          (when has-main-tx
            (set! main-sdb (rt-db-main-sdb db))
            (set! main-cat (CatSome (rt-db-get-catalog! db))))
          (with-view #:mut ([tb db -> temp-db])
            (let-view #:mut ([(ts tn) (optional-box-mut-view tb)])
              (when (> tn 0)
                (let-view #:mut ([tdb (slice-at ts 0)])
                  (when (with-view ([t tdb -> tx]) (not (box-empty? t)))
                    (set! has-temp-tx #t)
                    (set! temp-sdb (SdbSome (shared-clone (field tdb sdb))))
                    (set! temp-cat (CatSome (rt-adb-get-catalog! tdb))))))))
          (set! n-att (with-view ([att db -> attached]) (vec-len att)))))))
  (when (not need) (return RT_SQLITE_OK))
  (when has-main-tx
    (match main-sdb
      [(SdbSome ssh)
       (match main-cat
         [(CatSome csh)
          (let ([rc (rt-db-verify-deferred-fks-one! dbh ssh csh RT_TX_SRC_MAIN)])
            (when (!= rc RT_SQLITE_OK) (return rc)))]
         [(CatNone) (void)])]
      [(SdbNone) (void)]))
  (when has-temp-tx
    (match temp-sdb
      [(SdbSome ssh)
       (match temp-cat
         [(CatSome csh)
          (let ([rc (rt-db-verify-deferred-fks-one! dbh ssh csh RT_TX_SRC_TEMP)])
            (when (!= rc RT_SQLITE_OK) (return rc)))]
         [(CatNone) (void)])]
      [(SdbNone) (void)]))
  (for-index ([ai n-att])
    (var [has-atx : bool #f])
    (var [asdb : OptSharedDb (SdbNone)])
    (var [acat : OptCatalogSnap (CatNone)])
    (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
      (when (> xn 0)
        (let-view #:mut ([db (slice-at xs 0)])
          (with-view #:mut ([att db -> attached])
            (let-view #:mut ([(as an) (vec-mut-slice att)])
              (when (< ai an)
                (let-view #:mut ([adb (slice-at as ai)])
                  (when (with-view ([t adb -> tx]) (not (box-empty? t)))
                    (set! has-atx #t)
                    (set! asdb (SdbSome (shared-clone (field adb sdb))))
                    (set! acat (CatSome (rt-adb-get-catalog! adb)))))))))))
    (when has-atx
      (match asdb
        [(SdbSome ssh)
         (match acat
           [(CatSome csh)
            (let ([rc (rt-db-verify-deferred-fks-one! dbh ssh csh (+ RT_TX_SRC_ATT_BASE (trunc i32 ai)))])
              (when (!= rc RT_SQLITE_OK) (return rc)))]
           [(CatNone) (void)])]
        [(SdbNone) (void)])))
  RT_SQLITE_OK)

;; ============================================================================
;; 3. Triggers (OLD / NEW Scope Frames & Cross-DB Autocommit Sub-Txs)
;; ============================================================================

(define-fn (rt-temp-cat-if-distinct! [env : (Ref RtExecEnv)]) -> OptCatalogSnap
  (let ([dbh (field env db-handle)])
    (when (= dbh 0) (return (CatNone)))
    (let ([cur-id (match (rt-env-cat-clone env)
                    [(CatSome csh) (let-view ([c (shared-deref csh)]) (rt-ref-id c))]
                    [(CatNone) 0])])
      (var [out : OptCatalogSnap (CatNone)])
      (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
        (when (> xn 0)
          (let-view #:mut ([db (slice-at xs 0)])
            (with-view #:mut ([tb db -> temp-db])
              (let-view #:mut ([(ts tn) (optional-box-mut-view tb)])
                (when (> tn 0)
                  (let-view #:mut ([tdb (slice-at ts 0)])
                    (let* ([tcat (rt-adb-get-catalog! tdb)]
                           [tid (let-view ([c (shared-deref tcat)]) (rt-ref-id c))])
                      (when (!= tid cur-id)
                        (set! out (CatSome tcat)))))))))))
      out)))

(define-fn (rt-table-has-triggers? [env : (Ref RtExecEnv)] [t : (Ref SqlTable)] [ev : i32]) -> bool
  (let ([in-cur (match (rt-env-cat-clone env)
                  [(CatNone) #f]
                  [(CatSome csh)
                   (let-view ([cat (shared-deref csh)])
                     (with-view ([trs cat -> triggers])
                       (sql-table-has-trigger? t trs ev)))])])
    (when in-cur (return #t))
    (match (rt-temp-cat-if-distinct! env)
      [(CatNone) #f]
      [(CatSome tcsh)
       (let-view ([tcat (shared-deref tcsh)])
         (with-view ([trs tcat -> triggers])
           (sql-table-has-trigger? t trs ev)))])))

(define-fn (rt-dml-clone-cell-vec [src : (Ref (Slice SqlResultCell n))] [n : u64]) -> (Vec SqlResultCell)
  (let ([v (vec-with-cap #:types (SqlResultCell) n)])
    (for-index ([i n])
      (let-view ([c (slice-at src i)])
        (vec-push! v (sql-cell-clone c))))
    v))

(define-fn (rt-fire-triggers! [env : (Mut RtExecEnv)] [t : (Ref SqlTable)]
                              [timing : i32] [ev : i32] [updated-col-mask : u64]
                              [has-old : bool] [old-row : (Ref (Slice SqlResultCell on))] [on : u64] [old-rowid : i64]
                              [has-new : bool] [new-row : (Ref (Slice SqlResultCell nn))] [nn : u64] [new-rowid : i64]) -> i32
  (let ([dbh (field env db-handle)])
    (when (!= dbh 0)
      (let ([tr-en (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
                     (if (> xn 0) (let-view ([db (slice-at xs 0)]) (field db triggers-enabled)) #t))])
        (when (not tr-en) (return RT_SQLITE_OK))))
    (when (not (rt-table-has-triggers? env t ev)) (return RT_SQLITE_OK))
    (var [matched : SqlDefinitions (sql-definitions-new)])
    (match (rt-env-cat-clone env)
      [(CatSome csh)
       (let-view ([cat (shared-deref csh)])
         (with-view ([trs cat -> triggers])
           (sql-table-triggers! matched t trs timing ev updated-col-mask)))]
      [(CatNone) (void)])
    (match (rt-temp-cat-if-distinct! env)
      [(CatSome tcsh)
       (let-view ([tcat (shared-deref tcsh)])
         (with-view ([trs tcat -> triggers])
           (sql-table-triggers! matched t trs timing ev updated-col-mask)))]
      [(CatNone) (void)])
    (when (= (sql-definitions-count matched) 0) (return RT_SQLITE_OK))
    (when (>= (field env trigger-depth) 32)
      (rt-exec-set-error! env RT_SQLITE_ERROR (bytes-lit "too many levels of trigger recursion"))
      (return RT_SQLITE_ERROR))
    ;; Build OLD & NEW lexical scope frames (NEW on top of OLD, matching SQLite!)
    (let ([hr (= (field (field t layout) without-rowid) 0)]
          [old-cstr (let ([b (bytes-lit "OLD")]) (let-view ([(s n) (bytes-slice b)]) (cstring-copy s n)))]
          [new-cstr (let ([b (bytes-lit "NEW")]) (let-view ([(s n) (bytes-slice b)]) (cstring-copy s n)))])
      (var [old-cols : SqlResultColumns (rt-empty-cols)])
      (var [new-cols : SqlResultColumns (rt-empty-cols)])
      (when has-old (ignore (rt-fill-table-cols! dbh t old-cstr #f old-cols)))
      (when has-new (ignore (rt-fill-table-cols! dbh t new-cstr #f new-cols)))
      (var [saved-lir : i64 0])
      (when (!= dbh 0)
        (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
          (when (> xn 0)
            (let-view ([db (slice-at xs 0)]) (set! saved-lir (field db last-insert-rowid))))))
      (let ([rc
             (handle
               (sql-run-triggers! matched)
               [(TriggerSyntax tr is-cond msg mlen)
                (var [emsg : Bytes (bytes-empty)])
                (if is-cond
                    (let ([p (bytes-lit "invalid WHEN expression in trigger ")])
                      (let-view ([(ps pn) (bytes-slice p)]) (bytes-append-slice! emsg ps pn))
                      (with-view ([tn tr -> name]) (rt-dml-append-cstr-bytes! emsg tn)))
                    (let ([p1 (bytes-lit "trigger ")] [p2 (bytes-lit " syntax error: ")])
                      (let-view ([(s1 n1) (bytes-slice p1)] [(s2 n2) (bytes-slice p2)])
                        (bytes-append-slice! emsg s1 n1)
                        (with-view ([tn tr -> name]) (rt-dml-append-cstr-bytes! emsg tn))
                        (bytes-append-slice! emsg s2 n2))
                      (var [ml : u64 0])
                      (loop ([k : u64 0]) #:invariant (<= k mlen)
                        (when (< k mlen)
                          (if (!= (slice-ref msg k) 0)
                              (begin (set! ml (+! k 1)) (recur (+! k 1)))
                              (void))))
                      (if (> ml 0)
                          (let ([tk (min ml mlen)])
                            (let-view ([sub (sub-slice msg 0 tk)]) (bytes-append-slice! emsg sub tk)))
                          (let ([fb (bytes-lit "syntax error")])
                            (let-view ([(fs fn) (bytes-slice fb)]) (bytes-append-slice! emsg fs fn))))))
                (rt-exec-set-error! env RT_SQLITE_ERROR emsg)
                RT_SQLITE_ERROR]
               [(TriggerWhen ex pass)
                (let ([saved-outer (replace-field! env outer-scopes (vec-new #:types (RtEvalScopeFrame)))])
                  (var [w : i32 0])
                  (cond
                    [(and has-old has-new)
                     (with-view ([cv old-cols -> values])
                       (let-view ([(cs cn) (boxed-slice-view cv)])
                         (rt-env-push-outer-scope! env cs cn #t old-row on old-rowid hr 0)))
                     (with-view ([nv new-cols -> values])
                       (let-view ([(ncs ncn) (boxed-slice-view nv)])
                         (set! w (handle
                                   (rt-eval-where-truthy! env ex (> ncn 0) ncs ncn #t new-row nn new-rowid hr 0)
                                   [(RtExecSubq sub-env subq esl sub-out)
                                    (let ([saved-esl (field sub-env early-stop-limit)])
                                      (set-field! sub-env early-stop-limit esl)
                                      (var [no-pipe : (OptionalBox SqlPipeline) (box-empty #:types (SqlPipeline))])
                                      (let ([rc2 (rt-exec-select-stmt-with-cache! sub-env subq no-pipe sub-out)])
                                        (set-field! sub-env early-stop-limit saved-esl)
                                        rc2))]))))]
                    [has-new
                     (with-view ([nv new-cols -> values])
                       (let-view ([(ncs ncn) (boxed-slice-view nv)])
                         (set! w (handle
                                   (rt-eval-where-truthy! env ex (> ncn 0) ncs ncn #t new-row nn new-rowid hr 0)
                                   [(RtExecSubq sub-env subq esl sub-out)
                                    (let ([saved-esl (field sub-env early-stop-limit)])
                                      (set-field! sub-env early-stop-limit esl)
                                      (var [no-pipe : (OptionalBox SqlPipeline) (box-empty #:types (SqlPipeline))])
                                      (let ([rc2 (rt-exec-select-stmt-with-cache! sub-env subq no-pipe sub-out)])
                                        (set-field! sub-env early-stop-limit saved-esl)
                                        rc2))]))))]
                    [has-old
                     (with-view ([ov old-cols -> values])
                       (let-view ([(ocs ocn) (boxed-slice-view ov)])
                         (set! w (handle
                                   (rt-eval-where-truthy! env ex (> ocn 0) ocs ocn #t old-row on old-rowid hr 0)
                                   [(RtExecSubq sub-env subq esl sub-out)
                                    (let ([saved-esl (field sub-env early-stop-limit)])
                                      (set-field! sub-env early-stop-limit esl)
                                      (var [no-pipe : (OptionalBox SqlPipeline) (box-empty #:types (SqlPipeline))])
                                      (let ([rc2 (rt-exec-select-stmt-with-cache! sub-env subq no-pipe sub-out)])
                                        (set-field! sub-env early-stop-limit saved-esl)
                                        rc2))]))))]
                    [else (set! w 0)])
                  (set-field! env outer-scopes saved-outer)
                  (mut-set! pass (!= w 0))
                  (if (= (field env err) RT_MVCC_RAISE_IGNORE)
                      (begin
                        (set-field! env err RT_SQLITE_OK)
                        (with-view #:mut ([em env -> errmsg]) (bytes-clear! em))
                        RT_MVCC_RAISE_IGNORE)
                      (field env err)))]
               [(LacksColumn schema table col exp) (rt-lacks-column? dbh schema table col exp)]
               [(TriggerStatement bst)
                (rt-exec-trigger-stmt! env bst
                  has-old old-cols old-row on old-rowid
                  has-new new-cols new-row nn new-rowid hr)])])
        (when (!= dbh 0)
          (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
            (when (> xn 0)
              (let-view #:mut ([db (slice-at xs 0)])
                (set-field! db last-insert-rowid saved-lir)))))
        rc))))

(define-fn (rt-exec-trigger-stmt! [env : (Mut RtExecEnv)] [bst : (Ref SqlStatement)]
                                  [has-old : bool] [old-cols : (Ref SqlResultColumns)]
                                  [old-row : (Ref (Slice SqlResultCell on))] [on : u64] [old-rowid : i64]
                                  [has-new : bool] [new-cols : (Ref SqlResultColumns)]
                                  [new-row : (Ref (Slice SqlResultCell nn))] [nn : u64] [new-rowid : i64]
                                  [hr : bool]) -> i32
  (let ([dbh (field env db-handle)]
        [emp-p (share (vec-new #:types (SqlResultCell)))])
    ;; Move `trig-txs` and `auto-tx` into `sub-env` for duration of trigger body, then move back!
    (var [sub-env : RtExecEnv
           (rt-exec-env-new dbh (rt-env-sdb-clone env) (rt-env-cat-clone env)
                            (field env tx-source) emp-p)])
    (set-field! sub-env main-tx-source (field env main-tx-source))
    (set-field! sub-env auto-tx (replace-field! env auto-tx (box-empty #:types (TxState))))
    (set-field! sub-env auto-tx-stripe (field env auto-tx-stripe))
    (set-field! sub-env trig-txs (replace-field! env trig-txs (vec-new #:types (RtTrigTxSlot))))
    (set-field! sub-env exec-id (rt-alloc-scope-id))
    (set-field! sub-env trigger-depth (+ (field env trigger-depth) 1))
    ;; Push OLD then NEW onto `sub-env.outer-scopes` so NEW shadows OLD (innermost = top of stack)
    (when has-old
      (with-view ([cv old-cols -> values])
        (let-view ([(cs cn) (boxed-slice-view cv)])
          (rt-env-push-outer-scope! sub-env cs cn #t old-row on old-rowid hr 0))))
    (when has-new
      (with-view ([cv new-cols -> values])
        (let-view ([(cs cn) (boxed-slice-view cv)])
          (rt-env-push-outer-scope! sub-env cs cn #t new-row nn new-rowid hr 0))))
    (var [sub-rc : i32 RT_SQLITE_OK])
    (var [dummy-chg : i32 0])
    (var [dummy-rs : RtResultSet (rt-result-set-empty)])
    (let ([kind (field bst kind)])
      (cond
        [(and (= kind STMT_SELECT) (with-view ([sb bst -> select]) (not (box-empty? sb))))
         (with-view ([sb bst -> select])
           (let-view ([(ss sn) (optional-box-view sb)])
             (when (> sn 0)
               (let-view ([sel (slice-at ss 0)])
                 (set! sub-rc (rt-exec-select-stmt! sub-env sel dummy-rs))))))]
        [(or (= kind STMT_INSERT) (= kind STMT_UPDATE) (= kind STMT_DELETE))
         (var [t-sdb : OptSharedDb (rt-env-sdb-clone env)])
         (var [t-cat : OptCatalogSnap (rt-env-cat-clone env)])
         (var [t-is-temp : bool #f])
         (var [t-att-idx : i32 -1])
         (var [need-resolve : bool (not (cstring-null? (field bst schema-name)))])
         (when (and (not need-resolve) (!= dbh 0))
           (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
             (when (> xn 0)
               (let-view ([db (slice-at xs 0)])
                 (when (or (with-view ([tb db -> temp-db]) (not (box-empty? tb)))
                           (> (with-view ([att db -> attached]) (vec-len att)) 0))
                   (set! need-resolve #t))))))
         (when (and need-resolve (!= dbh 0))
           (var [res : RtResolvedObj
                  (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
                    (if (> xn 0)
                        (let-view #:mut ([db (slice-at xs 0)])
                          (with-view ([sc bst -> schema-name] [tn bst -> table-name])
                            (let ([has-sc (not (cstring-null? sc))]
                                  [eb (bytes-empty)])
                              (let-view ([(scs scn) (rt-opt-cstr-view has-sc sc eb)]
                                         [(tns tnn) (rt-opt-cstr-view (not (cstring-null? tn)) tn eb)])
                                (rt-db-resolve-table-or-view! db has-sc scs scn tns tnn)))))
                        (rt-resolved-none 0)))])
           (let ([rr (field res kind)])
             (cond
               [(= rr 2)
                (var [msg : Bytes (bytes-lit "cannot modify ")])
                (with-view ([tn bst -> table-name]) (rt-dml-append-cstr! msg tn))
                (let ([sf (bytes-lit " because it is a view")])
                  (let-view ([(s n) (bytes-slice sf)]) (bytes-append-slice! msg s n)))
                (rt-exec-set-error! sub-env RT_SQLITE_ERROR msg)
                (set! sub-rc RT_SQLITE_ERROR)]
               [(<= rr 0)
                (var [msg : Bytes (bytes-lit "no such table: ")])
                (with-view ([tn bst -> table-name]) (rt-dml-append-cstr! msg tn))
                (rt-exec-set-error! sub-env RT_SQLITE_ERROR msg)
                (set! sub-rc RT_SQLITE_ERROR)]
               [else
                (set! t-sdb (replace-field! res sdb (SdbNone)))
                (set! t-cat (replace-field! res cat (CatNone)))
                (set! t-is-temp (field res is-temp))
                (set! t-att-idx (field res att-idx))])))
         (when (= sub-rc RT_SQLITE_OK)
           (let ([cur-sdb-id (match (rt-env-sdb-clone env)
                               [(SdbSome sh) (let-view ([s (shared-deref sh)]) (rt-ref-id s))]
                               [(SdbNone) 0])]
                 [tgt-sdb-id (match (rt-opt-sdb-clone t-sdb)
                               [(SdbSome sh) (let-view ([s (shared-deref sh)]) (rt-ref-id s))]
                               [(SdbNone) 0])])
             (var [switched : bool #f])
             (var [prev-db-sdb : OptSharedDb (SdbNone)])
             (when (and (!= tgt-sdb-id 0) (!= tgt-sdb-id cur-sdb-id) (!= dbh 0))
               (set! switched #t)
               (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
                 (when (> xn 0)
                   (let-view #:mut ([db (slice-at xs 0)])
                     (set! prev-db-sdb (replace-field! db sdb (rt-opt-sdb-clone t-sdb))))))
               (set-field! sub-env sdb (rt-opt-sdb-clone t-sdb))
               (set-field! sub-env cat (rt-opt-cat-clone t-cat))
               (let ([has-db-tx (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
                                  (and (> xn 0)
                                       (let-view ([db (slice-at xs 0)])
                                         (with-view ([t db -> tx]) (not (box-empty? t))))))])
                 (if has-db-tx
                     (let ([ok (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
                                 (and (> xn 0)
                                      (let-view #:mut ([db (slice-at xs 0)])
                                        (if (or t-is-temp (>= t-att-idx 0))
                                            (rt-db-get-tx-for-adb! db t-is-temp t-att-idx)
                                            #t))))])
                       (if ok
                           (set-field! sub-env tx-source
                             (cond [t-is-temp RT_TX_SRC_TEMP]
                                   [(>= t-att-idx 0) (+ RT_TX_SRC_ATT_BASE t-att-idx)]
                                   [else RT_TX_SRC_MAIN]))
                           (begin
                             (var [emsg : Bytes (bytes-empty)])
                             (let ([erc (rt-take-tx-begin-err emsg)])
                               (rt-exec-set-error! sub-env erc emsg)
                               (set! sub-rc erc)))))
                     ;; Autocommit cross-DB trigger: reuse or allocate slot in `sub-env.trig-txs`
                     (begin
                       (var [found-idx : i32 -1])
                       (with-view ([ttxs sub-env -> trig-txs])
                         (let-view ([(ts tn) (vec-slice ttxs)])
                           (for-index ([ti tn])
                             (when (< found-idx 0)
                               (let-view ([sl (slice-at ts ti)])
                                 (let ([sid (let-view ([s (shared-deref (field sl sdb))]) (rt-ref-id s))])
                                   (when (= sid tgt-sdb-id) (set! found-idx (trunc i32 ti)))))))))
                       (cond
                         [(>= found-idx 0)
                          (set-field! sub-env tx-source (+ RT_TX_SRC_TRIG_BASE found-idx))]
                         [(< (with-view ([ttxs sub-env -> trig-txs]) (vec-len ttxs)) 12)
                          (match (rt-opt-sdb-clone t-sdb)
                            [(SdbNone) (set! sub-rc RT_SQLITE_ERROR)]
                            [(SdbSome tsh)
                             (var [t-stripe : u8 0])
                             (var [t-pcat : OptCatalogSnap (CatNone)])
                             (var [ntx : (OptionalBox TxState) (box-empty #:types (TxState))])
                             (let-view ([sdb (shared-deref tsh)] [(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
                               (when (> xn 0)
                                 (let-view #:mut ([db (slice-at xs 0)])
                                   (set! ntx (rt-begin-catalog-tx! db sdb t-is-temp t-att-idx #f t-stripe t-pcat)))))
                             (if (box-empty? ntx)
                                 (begin
                                   (var [emsg : Bytes (bytes-empty)])
                                   (let ([erc (rt-take-tx-begin-err emsg)])
                                     (rt-exec-set-error! sub-env erc emsg)
                                     (set! sub-rc erc)))
                                 (let ([idx (trunc i32 (with-view ([ttxs sub-env -> trig-txs]) (vec-len ttxs)))])
                                   (with-view #:mut ([ttxs sub-env -> trig-txs])
                                     (vec-push! ttxs (RtTrigTxSlot tsh ntx t-stripe)))
                                   (set-field! sub-env cat t-pcat)
                                   (set-field! sub-env tx-source (+ RT_TX_SRC_TRIG_BASE idx))))])]
                         [else
                          (rt-exec-set-error! sub-env RT_SQLITE_ERROR (bytes-lit "too many cross-DB triggers"))
                          (set! sub-rc RT_SQLITE_ERROR)])))))
             (when (= sub-rc RT_SQLITE_OK)
               (set! sub-rc (rt-exec-write! sub-env bst #f dummy-chg dummy-rs)))
             (when switched
               (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
                 (when (> xn 0)
                   (let-view #:mut ([db (slice-at xs 0)])
                     (set-field! db sdb prev-db-sdb)))))))]))
    ;; Move `auto-tx` and `trig-txs` back into parent `env` unconditionally!
    (set-field! env auto-tx (replace-field! sub-env auto-tx (box-empty #:types (TxState))))
    (set-field! env trig-txs (replace-field! sub-env trig-txs (vec-new #:types (RtTrigTxSlot))))
    (let ([sub-rb (field sub-env raise-rollback)]
          [sub-err (field sub-env err)])
      (when (or (= sub-rc RT_MVCC_RAISE_IGNORE) (= sub-err RT_MVCC_RAISE_IGNORE))
        (return RT_MVCC_RAISE_IGNORE))
      (when (or (!= sub-rc RT_SQLITE_OK) (!= sub-err RT_SQLITE_OK))
        (let ([code (if (!= sub-rc RT_SQLITE_OK) sub-rc sub-err)])
          (when sub-rb (set-field! env raise-rollback #t))
          (with-view ([sm sub-env -> errmsg])
            (if (> (bytes-len sm) 0)
                (rt-exec-set-error-bytes! env code sm)
                (rt-exec-set-error! env code (bytes-lit "trigger execution failed"))))
          (return code)))
      RT_SQLITE_OK)))

;; ============================================================================
;; 4. DML Effect Helpers, FK Parent Cascades, Prepared Write & `rt-exec-write!`
;; ============================================================================

(define-fn (rt-dml-find-seq-tid [cat-opt : (Ref OptCatalogSnap)]) -> i32
  (match cat-opt
    [(CatNone) -1]
    [(CatSome csh)
     (let ([nm (bytes-lit "sqlite_sequence")])
       (let-view ([cat (shared-deref csh)] [(ns nn) (bytes-slice nm)])
         (match (rt-catalog-find-table cat ns nn)
           [(TmNone) -1]
           [(TmSome tsh)
            (let-view ([tm (shared-deref tsh)])
              (if (>= (with-view ([ow tm -> owner]) (field (field ow layout) ncols)) 2)
                  (field tm table-id)
                  -1))])))]))

(define-fn (rt-dml-fire-triggers-cb! [env : (Mut RtExecEnv)] [tm-tok : u64]
                                     [timing : i32] [ev : i32] [mask : u64]
                                     [has-ov : bool] [ov : (Ref SqlWriteView)]
                                     [has-or : bool] [orow : (Ref SqlResultRow)] [orid : i64]
                                     [has-nv : bool] [nv : (Ref SqlWriteView)] [nrid : i64]) -> i32
  (match (rt-dml-cat-tm-at (rt-env-cat-clone env) tm-tok)
    [(TmNone) RT_SQLITE_OK]
    [(TmSome tsh)
     (var [ovals : (Vec SqlResultCell) (vec-new #:types (SqlResultCell))])
     (var [nvals : (Vec SqlResultCell) (vec-new #:types (SqlResultCell))])
     (when has-ov (rt-write-view-to-cells! ov ovals))
     (when has-nv (rt-write-view-to-cells! nv nvals))
     (let-view ([tm (shared-deref tsh)] [(ns nn) (vec-slice nvals)])
       (with-view ([t tm -> owner])
         (if has-ov
             (let-view ([(os on) (vec-slice ovals)])
               (rt-fire-triggers! env t timing ev mask #t os on orid has-nv ns nn nrid))
             (if has-or
                 (with-view ([rvs orow -> values])
                   (let-view ([(os on) (boxed-slice-view rvs)])
                     (rt-fire-triggers! env t timing ev mask #t os on orid has-nv ns nn nrid)))
                 (let-view ([(os on) (vec-slice ovals)])
                   (rt-fire-triggers! env t timing ev mask #f os on orid has-nv ns nn nrid))))))]))

(define-fn (rt-dml-repl-tag-cb! [env : (Mut RtExecEnv)] [tm-tok : u64] [mode : i32]
                                [has-ov : bool] [ov : (Ref SqlWriteView)]
                                [has-or : bool] [orow : (Ref SqlResultRow)]
                                [has-nv : bool] [nv : (Ref SqlWriteView)]) -> Unit
  (when (not (rt-repl-env-active? env)) (return))
  (match (rt-dml-cat-tm-at (rt-env-cat-clone env) tm-tok)
    [(TmNone) (void)]
    [(TmSome tsh)
     (var [ovals : (Vec SqlResultCell) (vec-new #:types (SqlResultCell))])
     (var [nvals : (Vec SqlResultCell) (vec-new #:types (SqlResultCell))])
     (when has-ov (rt-write-view-to-cells! ov ovals))
     (when has-nv (rt-write-view-to-cells! nv nvals))
     (let-view ([tm (shared-deref tsh)] [(ns nn) (vec-slice nvals)])
       (if has-ov
           (let-view ([(os on) (vec-slice ovals)])
             (cond
               [(and (= mode 1) has-nv (= on nn)) (rt-repl-tag-update! env tm os ns on)]
               [(= mode 2) (rt-repl-tag-pk-move! env tm os on)]
               [(= mode 0) (rt-repl-tag-delete! env tm os on #t)]
               [else (void)]))
           (when has-or
             (with-view ([rvs orow -> values])
               (let-view ([(os on) (boxed-slice-view rvs)])
                 (cond
                   [(and (= mode 1) has-nv (= on nn)) (rt-repl-tag-update! env tm os ns on)]
                   [(= mode 2) (rt-repl-tag-pk-move! env tm os on)]
                   [(= mode 0) (rt-repl-tag-delete! env tm os on #t)]
                   [else (void)]))))))]))

(define-fn (rt-dml-non-btree-insert! [env : (Mut RtExecEnv)] [tx : (Mut TxState)]
                                     [idxs : (Ref SqlIndexes)] [view : (Ref SqlWriteView)]) -> i32
  (let ([rc (sql-cp-non-btree-insert! tx idxs view)])
    (when (!= rc RT_SQLITE_OK)
      (rt-exec-set-error! env rc
        (cond [(= rc RT_SQLITE_CONSTRAINT) (bytes-lit "vector dimension or format mismatch")]
              [(= rc RT_SQLITE_READONLY)   (bytes-lit "attempt to write a readonly database")]
              [else                        (bytes-lit "transaction write failed")])))
    rc))

(define-fn (rt-dml-non-btree-delete! [env : (Mut RtExecEnv)] [tx : (Mut TxState)]
                                     [idxs : (Ref SqlIndexes)]
                                     [has-v : bool] [view : (Ref SqlWriteView)]
                                     [has-r : bool] [row : (Ref SqlResultRow)]) -> i32
  (var [rc : i32 RT_SQLITE_OK])
  (if has-v
      (set! rc (sql-cp-non-btree-delete-view! tx idxs view))
      (when has-r
        (with-view ([rvs row -> values])
          (let-view ([(rs rn) (boxed-slice-view rvs)])
            (set! rc (sql-cp-non-btree-delete-cells! tx idxs rs rn (field row rowid)))))))
  (when (!= rc RT_SQLITE_OK)
    (rt-exec-set-error! env rc (bytes-lit "index delete failed")))
  rc)

(define-fn (rt-dml-update-hook-cb! [env : (Ref RtExecEnv)] [tm-tok : u64] [op : i32] [rid : i64]) -> Unit
  (let ([dbh (field env db-handle)])
    (when (= dbh 0) (return))
    (match (rt-dml-cat-tm-at (rt-env-cat-clone env) tm-tok)
      [(TmNone) (void)]
      [(TmSome tsh)
       (let-view ([tm (shared-deref tsh)])
         (with-view ([t tm -> owner])
           (when (= (field (field t layout) without-rowid) 0)
             (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
               (when (> xn 0)
                 (let-view ([db (slice-at xs 0)])
                   (with-view ([uh db -> update-hook])
                     (when (rt-update-present? uh)
                       (let ([is-main (= (match (rt-db-active-sdb db)
                                           [(SdbSome sh) (let-view ([s (shared-deref sh)]) (rt-ref-id s))]
                                           [(SdbNone) 0])
                                         (match (rt-db-main-sdb db)
                                           [(SdbSome sh) (let-view ([s (shared-deref sh)]) (rt-ref-id s))]
                                           [(SdbNone) 0]))])
                         (var [dbn : Bytes (bytes-empty)])
                         (if is-main
                             (with-view ([mn db -> main-db-name])
                               (if (cstring-null? mn)
                                   (set! dbn (bytes-lit "main"))
                                   (let-view ([(ms mlen) (cstring-view mn)])
                                     (set! dbn (bytes-from-slice ms mlen)))))
                             (set! dbn (bytes-lit "temp")))
                         (with-view ([tnm t -> name])
                           (rt-update-call-bytes! uh op dbn tnm rid)))))))))))])))

(define-fn (rt-dml-set-last-insert-rowid! [dbh : u64] [rid : i64]) -> Unit
  (when (!= dbh 0)
    (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
      (when (> xn 0)
        (let-view #:mut ([db (slice-at xs 0)])
          (set-field! db last-insert-rowid rid))))))

;; Recursive foreign-key parent cascade/restrict handler (0 unsafe).
(define-fn (rt-dml-fk-parent-actions! [env : (Mut RtExecEnv)] [eng : (Ref DbEngine)]
                                      [tx0 : (Mut TxState)] [ptm-tok : u64]
                                      [source : (Ref (Slice SqlResultRow src-len))] [src-len : u64] [nr : u64]
                                      [has-old : bool] [old : (Ref SqlWriteView)]
                                      [has-next : bool] [next : (Ref SqlWriteView)]
                                      [has-rows : bool] [rows : (Ref SqlWriteRows)]
                                      [depth : i32] [deleting : bool]) -> i32
  (when (> depth 32)
    (rt-exec-set-error! env RT_SQLITE_ERROR (bytes-lit "too many levels of foreign key cascade"))
    (return RT_SQLITE_ERROR))
  (let ([dbh (field env db-handle)])
    (when (= dbh 0) (return RT_SQLITE_OK))
    (var [fk-en : bool #f])
    (var [in-tx : bool #f])
    (var [defer-all : bool #f])
    (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
      (when (> xn 0)
        (let-view ([db (slice-at xs 0)])
          (set! fk-en (field db foreign-keys-enabled))
          (set! in-tx (with-view ([t db -> tx]) (not (box-empty? t))))
          (set! defer-all (field db defer-foreign-keys)))))
    (when (not fk-en) (return RT_SQLITE_OK))
    (let ([cat-opt (rt-env-cat-clone env)]
          [repl-active (rt-repl-env-active? env)]
          [int-p (rt-conn-interrupt-ptr dbh)]
          [emp-cl (sql-collations)])
      (match cat-opt
        [(CatNone) RT_SQLITE_OK]
        [(CatSome csh)
         (match (rt-dml-cat-tm-at (CatSome (shared-clone csh)) ptm-tok)
           [(TmNone) RT_SQLITE_OK]
           [(TmSome ptsh)
            (let ([nt (let-view ([c (shared-deref csh)]) (rt-catalog-table-count c))])
              (var [rc : i32 RT_SQLITE_OK])
              (loop ([ti : i32 0])
                (when (and (= rc RT_SQLITE_OK) (< ti nt))
                  (let ([ctm-opt (let-view ([c (shared-deref csh)]) (rt-catalog-table-at c ti))])
                    (match ctm-opt
                      [(TmNone) (void)]
                      [(TmSome ctsh)
                       (let ([nfks (let-view ([ctm (shared-deref ctsh)])
                                     (with-view ([ct ctm -> owner])
                                       (field (field ct layout) n-fks)))])
                         (when (> nfks 0)
                           (let ([nfku (zext u64 nfks)])
                             (for-index ([fi nfku])
                               (when (= rc RT_SQLITE_OK)
                                 (let ([matches
                                        (let-view ([ptm (shared-deref ptsh)] [ctm (shared-deref ctsh)])
                                          (with-view ([pt ptm -> owner] [ct ctm -> owner])
                                            (with-view ([fks ct -> fks])
                                              (let-view ([(fs fn) (vec-slice fks)])
                                                (and (< fi fn)
                                                     (let-view ([fk (slice-at fs fi)])
                                                       (with-view ([pl fk -> parent-lower] [pl2 pt -> lower-name])
                                                         (bytes-eq pl pl2))))))))])
                                   (when matches
                                     (let-view ([cat (shared-deref csh)]
                                                [ptm (shared-deref ptsh)]
                                                [ctm (shared-deref ctsh)]
                                                [colls (rt-opt-colls-view dbh emp-cl)])
                                       (with-view ([pt ptm -> owner] [ct ctm -> owner] [cat-ix cat -> indexes])
                                         (let ([ptid (zext u32 (field ptm table-id))]
                                               [ctid (zext u32 (field ctm table-id))]
                                               [ctok (+ 1 (zext u64 (field ctm table-id)))])
                                           (set! rc
                                             (handle
                                               (sql-dml-fk-exec-one-fk!
                                                 eng tx0 pt ptid ct ctok ctid fi cat-ix colls
                                                 source src-len nr has-old old has-next next has-rows rows
                                                 depth deleting in-tx defer-all repl-active)
                                               [(DmlSetError code msg n) (rt-exec-set-error-slice! env code msg n)]
                                               [(DmlCheckPageErr) (if (rt-exec-check-page-err! env) (field env err) RT_SQLITE_OK)]
                                               [(DmlHasTriggers tok ev)
                                                (match (rt-dml-cat-tm-at (rt-env-cat-clone env) tok)
                                                  [(TmNone) #f]
                                                  [(TmSome sh2) (let-view ([tm2 (shared-deref sh2)])
                                                                  (with-view ([t2 tm2 -> owner]) (rt-table-has-triggers? env t2 ev)))])]
                                               [(DmlFkHasChildRefs tok)
                                                (match (rt-dml-cat-tm-at (rt-env-cat-clone env) tok)
                                                  [(TmNone) #f]
                                                  [(TmSome sh2) (let-view ([tm2 (shared-deref sh2)])
                                                                  (with-view ([t2 tm2 -> owner]) (rt-fk-has-child-refs? (rt-env-cat-clone env) t2)))])]
                                               [(DmlSetHasDeferredFk) (rt-db-set-has-deferred-fk! dbh)]
                                               [(DmlSetLastInsertRowid rid) (rt-dml-set-last-insert-rowid! dbh rid)]
                                               [(DmlCoerceRichCol tok ci iv ov eb)
                                                (match (rt-dml-cat-tm-at (rt-env-cat-clone env) tok)
                                                  [(TmNone) RT_SQLITE_CORRUPT]
                                                  [(TmSome sh2) (let-view ([tm2 (shared-deref sh2)])
                                                                  (with-view ([t2 tm2 -> owner]) (rt-dml-coerce-rich-col! env t2 ci iv ov eb)))])]
                                               [(DmlEvalDefaultExpr _tx ex ov)
                                                (let ([ec (vec-new #:types (SqlResultColumn))]
                                                      [er (vec-new #:types (SqlResultCell))])
                                                  (let-view ([(ecs ecn) (vec-slice ec)] [(ers ern) (vec-slice er)])
                                                    (rt-dml-eval-owned! env ex #f ecs ecn #f ers ern 0 #f ov)))]
                                               [(DmlEvalGenExpr _tx tok ex vw hrid ov)
                                                (match (rt-dml-cat-tm-at (rt-env-cat-clone env) tok)
                                                  [(TmNone) RT_SQLITE_CORRUPT]
                                                  [(TmSome sh2) (let-view ([tm2 (shared-deref sh2)])
                                                                  (with-view ([t2 tm2 -> owner]) (rt-dml-eval-gen-expr-view! env t2 ex vw hrid ov)))])]
                                               [(DmlEvalTableChecks _tx tok vw cm)
                                                (match (rt-dml-cat-tm-at (rt-env-cat-clone env) tok)
                                                  [(TmNone) RT_SQLITE_OK]
                                                  [(TmSome sh2) (let-view ([tm2 (shared-deref sh2)])
                                                                  (with-view ([t2 tm2 -> owner]) (rt-eval-table-checks-view! env t2 vw cm)))])]
                                               [(DmlFireTriggers _tx tok tmng ev msk hov ov hor orw orid hnv nv nrid)
                                                (rt-dml-fire-triggers-cb! env tok tmng ev msk hov ov hor orw orid hnv nv nrid)]
                                               [(DmlNonBtreeInsert tx ixs vw) (rt-dml-non-btree-insert! env tx ixs vw)]
                                               [(DmlNonBtreeDelete tx ixs hv vw hr rw) (rt-dml-non-btree-delete! env tx ixs hv vw hr rw)]
                                               [(DmlReplTag tok mode hov ov hor orw hnv nv)
                                                (rt-dml-repl-tag-cb! env tok mode hov ov hor orw hnv nv)]
                                               [(DmlFkLookup ctok2 fk2 tgt prnt need)
                                                (match (rt-dml-cat-tm-at (rt-env-cat-clone env) ctok2)
                                                  [(TmNone) RT_SQLITE_CORRUPT]
                                                  [(TmSome sh2) (let-view ([tm2 (shared-deref sh2)])
                                                                  (with-view ([t2 tm2 -> owner]) (rt-fk-lookup-with-child! env t2 fk2 tgt prnt need)))])]
                                               [(DmlFkParentActions tx ptok s2 sl2 nr2 ho2 o2 hn2 n2 hr2 r2 dep2 del2)
                                                (rt-dml-fk-parent-actions! env eng tx ptok s2 sl2 nr2 ho2 o2 hn2 n2 hr2 r2 dep2 del2)]
                                               [(WriteInterrupted) (sqlite-interrupted? int-p)]
                                               [(SqlCollate a ao an b bo bn coll) (rt-custom-collate-bytes a ao an b bo bn coll)]))))))))))))]))
                  (recur (+ ti 1))))
              rc)])]))))

;; Clear cached `SqlWritePlan` (owner clears `write-plan-cat` via RAII).
(define-fn (rt-write-plan-clear! [wp : (Mut SqlWritePlan)]) -> Unit
  (handle
    (sql-write-plan-clear! wp)
    [(DmlCatRelease _tok) (void)]))

;; Prepared-write fast path (replaces `mvcc_dml_try_prepared_write`).
;; Zero-alloc, zero-atomic-clone fast path for an already-bound `SqlWritePlan`.
;; Sets `out-used = #f` (and rolls back `tx0` marks if needed) whenever the plan
;; must be re-bound or an expression requires full `RtExecEnv` (UDF/subquery).
(define-fn (rt-eval-dml-row-expr-fast! [ex : (Ref SqlExpr)]
                                       [cols : (Ref SqlResultColumns)]
                                       [row : (Ref (Slice SqlResultCell nc))] [nc : u64]
                                       [rid : i64] [hr : bool] [sid : u64]
                                       [params : (Ref (Slice SqlResultCell np))] [np : u64]
                                       [colls : (Ref SqlCollations)] [enums : (Ref SqlEnums)]
                                       [udf-mask : u64]
                                       [out : (Mut SqlResultCell)]
                                       [out-err : (Mut i32)] [out-errmsg : (Mut Bytes)]
                                       [out-raise-rb : (Mut bool)]
                                       [out-need-env : (Mut bool)]) -> bool
  (when (!= (deref out-err) RT_SQLITE_OK)
    (mut-set! out (sql-null-cell))
    (return #f))
  (let ([k (field ex kind)])
    (when (= k EXPR_LIT)
      (with-view ([lit ex -> lit]) (mut-set! out (sql-cell-clone lit)))
      (return #t)))
  (with-view ([cv cols -> values])
    (let-view ([(cs cn) (boxed-slice-view cv)])
      (let* ([has0 (> cn 0)]
             [ckey : u64 (if has0 (rt-result-cols-ptr-key cs cn) 0)]
             [has-en (> (with-view ([es enums -> entries]) (vec-len es)) 0)]
             [ctx (SqlEvalCtx sid ckey rid 0 RT_MVCC_MAX_LENGTH udf-mask
                              (and has0 hr) #f has-en #f #t)]
             [emp-r (vec-new #:types (SqlResultCell))])
        (let-view ([(er ern) (vec-slice emp-r)])
          (when (sql-eval-pure-expr! ex row nc er ern params np ctx 0 out)
            (return #t))
          (let ([ok
                 (handle
                   (sql-eval-expr! ex row nc er ern params np colls enums ctx 0 out)
                   [(ScopeColBind ce oaff ocoll)
                    (if (not has0)
                        #f
                        (with-view ([tbl ce -> tbl] [col ce -> col])
                          (let ([hit (sql-scope-find-col cs cn hr tbl col)])
                            (if (> (field hit status) 0)
                                (begin
                                  (mut-set! oaff (field hit affinity))
                                  (mut-set! ocoll (field hit collation))
                                  (when (and (!= sid 0) (< (field hit col-idx) 32767))
                                    (rt-expr-cache-bind! ce sid ckey 0 (trunc i16 (field hit col-idx))
                                                         (field hit affinity) (field hit collation)))
                                  #t)
                                #f))))]
                   [(SqlCollateSlices _sa _na _sb _nb _cl) 0]
                   [(ExtClockMillis) (rt-clock-millis)]
                   [(ExtLocalOffset ts) (rt-local-offset-sec ts)]
                   [(EvalResolveCol ce out-c)
                    (if (not has0)
                        0
                        (with-view ([tbl ce -> tbl] [col ce -> col])
                          (let ([hit (sql-scope-find-col cs cn hr tbl col)])
                            (cond
                              [(< (field hit status) 0) -1]
                              [(> (field hit status) 0)
                               (let ([ci (field hit col-idx)])
                                 (if (>= ci 0)
                                     (let ([ciu (zext u64 ci)])
                                       (mut-set! out-c (if (< ciu nc)
                                                           (let-view ([c (slice-at row ciu)]) (sql-cell-clone c))
                                                           (sql-null-cell))))
                                     (mut-set! out-c (rt-int-cell rid)))
                                 (when (and (!= sid 0) (< ci 32767))
                                   (rt-expr-cache-bind! ce sid ckey 0 (trunc i16 ci)
                                                        (field hit affinity) (field hit collation)))
                                 1)]
                              [else 0]))))]
                   [(EvalAggOrWin _ce _out-c) (mut-set! out-need-env #t) #f]
                   [(EvalSubq _ce _d _out-c) (mut-set! out-need-env #t) #f]
                   [(EvalCallSpecial _ce _args _ac _d _out-c) (mut-set! out-need-env #t) -1]
                   [(EvalCallSpecial2 _ce _a0 _a1 _d _out-c) (mut-set! out-need-env #t) -1]
                   [(EvalSetError code msg mn rb)
                    (when rb (mut-set! out-raise-rb #t))
                    (when (= (deref out-err) RT_SQLITE_OK)
                      (mut-set! out-err code)
                      (mut-set! out-errmsg (if (> mn 0) (bytes-from-slice msg mn) (bytes-empty))))])])
            (and ok (= (deref out-err) RT_SQLITE_OK) (not (deref out-need-env)))))))))

(define-fn (rt-try-prepared-write-fast! [wp : (Mut SqlWritePlan)]
                                        [cat : (Ref RtCatalogSnap)]
                                        [eng : (Ref DbEngine)]
                                        [tx0 : (Mut TxState)]
                                        [colls : (Ref SqlCollations)]
                                        [st : (Ref SqlStatement)]
                                        [params : (Ref (Slice SqlResultCell np))] [np : u64]
                                        [is-cow : bool] [udf-mask : u64] [int-p : (Ptr u8)]
                                        [out-changes : (Mut i32)] [out-used : (Mut bool)]
                                        [out-lid : (Mut i64)] [out-set-lid : (Mut bool)]
                                        [out-raise-rb : (Mut bool)]
                                        [out-errmsg : (Mut Bytes)]) -> i32
  (mut-set! out-used #f)
  (mut-set! out-lid 0)
  (mut-set! out-set-lid #f)
  (mut-set! out-raise-rb #f)
  (let ([cur-cat-id (rt-ref-id cat)])
    (when (or (not (field wp bound)) (!= (field wp cat-tok) cur-cat-id))
      (return RT_SQLITE_OK))
    (let ([tid (field wp tid)]
          [tm-tok (field wp tm-tok)]
          [repl-active (db-engine-repl-active? eng)])
      (with-view ([ts cat -> tables] [all-idxs cat -> indexes] [enums cat -> enums])
        (let-view ([(tms tmn) (vec-slice ts)])
          (let ([tidx (zext u64 tid)])
            (when (>= tidx tmn) (return RT_SQLITE_OK))
            (let-view ([tslot (slice-at tms tidx)])
              (match tslot
                [(TmNone) RT_SQLITE_OK]
                [(TmSome tsh)
                 (let-view ([rtm (shared-deref tsh)])
                   (with-view ([tm rtm -> owner])
                     (let ([dm (tx-write-count tx0)]
                           [im (tx-idx-write-count tx0)]
                           [tm-m (tx-trunc-count tx0)])
                       (var [err : i32 RT_SQLITE_OK])
                       (var [need-env : bool #f])
                       (let ([rc2
                              (handle
                                (sql-dml-try-prepared-write!
                                  wp cur-cat-id #t tm tm-tok tid all-idxs colls eng tx0 st params np
                                  #f #f #f repl-active out-changes out-used)
                                [(DmlSetError code msg n)
                                 (when (= err RT_SQLITE_OK)
                                   (set! err code)
                                   (mut-set! out-errmsg (if (> n 0) (bytes-from-slice msg n) (bytes-empty))))]
                                [(DmlCheckPageErr)
                                 (if is-cow
                                     (let ([perr (sqlite_io_take_page_err)])
                                       (if (!= perr 0)
                                           (let ([erc (rt-page-err-to-rc perr)])
                                             (when (= err RT_SQLITE_OK)
                                               (set! err erc)
                                               (mut-set! out-errmsg (rt-page-err-to-msg perr)))
                                             erc)
                                           RT_SQLITE_OK))
                                     RT_SQLITE_OK)]
                                [(DmlAllocScopeId) (rt-alloc-scope-id)]
                                [(DmlCatRetain _tok) (void)]
                                [(DmlCatRelease _tok) (void)]
                                [(DmlHasTriggers _tok _ev) #f]
                                [(DmlFkHasChildRefs _tok) #f]
                                [(DmlFindSeqTid) -1]
                                [(DmlSetLastInsertRowid rid) (mut-set! out-lid rid) (mut-set! out-set-lid #t)]
                                [(DmlEvalRowExpr ex cols row nc rid hr sid out)
                                 (rt-eval-dml-row-expr-fast!
                                   ex cols row nc rid hr sid params np colls enums udf-mask
                                   out err out-errmsg out-raise-rb need-env)]
                                [(DmlGetErr) err]
                                [(WriteInterrupted) (sqlite-interrupted? int-p)]
                                [(SqlCollate _a _ao _an _b _bo _bn _coll) 0])])
                         (cond
                           [need-env
                            (tx-rollback-to-with-trunc! tx0 dm im tm-m)
                            (mut-set! out-used #f)
                            (mut-set! out-set-lid #f)
                            (mut-set! out-raise-rb #f)
                            (bytes-clear! out-errmsg)
                            RT_SQLITE_OK]
                           [else
                            (when (and (deref out-used) (!= rc2 RT_SQLITE_OK))
                              (tx-rollback-to-with-trunc! tx0 dm im tm-m))
                            rc2])))))]))))))))

(define-fn (rt-try-prepared-write! [env : (Mut RtExecEnv)] [wp : (Mut SqlWritePlan)]
                                   [wp-cat : (Mut OptCatalogSnap)]
                                   [st : (Ref SqlStatement)]
                                   [out-changes : (Mut i32)] [out-used : (Mut bool)]
                                   [out-lid : (Mut i64)] [out-set-lid : (Mut bool)]) -> i32
  (mut-set! out-used #f)
  (mut-set! out-lid 0)
  (mut-set! out-set-lid #f)
  (let ([dbh (field env db-handle)]
        [cat-opt (rt-env-cat-clone env)]
        [sdb-opt (rt-env-sdb-clone env)]
        [pars-sh (shared-clone (field env params))]
        [repl-active (rt-repl-env-active? env)]
        [int-p (rt-conn-interrupt-ptr (field env db-handle))]
        [emp-tm (rt-empty-sql-table)]
        [emp-cl (sql-collations)])
    (match cat-opt
      [(CatNone) RT_SQLITE_OK]
      [(CatSome csh)
       (match sdb-opt
         [(SdbNone) RT_SQLITE_OK]
         [(SdbSome ssh)
          (var [has-update-cb : bool #f])
          (var [has-temp-db : bool #f])
          (var [has-progress-cb : bool #f])
          (when (!= dbh 0)
            (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
              (when (> xn 0)
                (let-view ([db (slice-at xs 0)])
                  (set! has-update-cb (with-view ([uh db -> update-hook]) (rt-update-present? uh)))
                  (set! has-temp-db (with-view ([tb db -> temp-db]) (not (box-empty? tb))))
                  (set! has-progress-cb (with-view ([ph db -> progress-hook]) (rt-progress-present? ph)))))))
          (let* ([cur-cat-id (let-view ([c (shared-deref csh)]) (rt-ref-id c))]
                 [ptm-opt (let-view ([cat (shared-deref csh)])
                            (with-view ([tn st -> table-name])
                              (if (cstring-null? tn)
                                  (TmNone)
                                  (let-view ([(ts tlen) (cstring-view tn)])
                                    (rt-catalog-find-table cat ts tlen)))))]
                 [has-tm (rt-opt-tm-some? ptm-opt)]
                 [tid (if has-tm (zext u32 (rt-opt-tm-tid ptm-opt)) 0)]
                 [tm-tok (if has-tm (+ 1 (zext u64 tid)) 0)])
            ;; Use the stable `Shared RtCatalogSnap` identity (`cur-cat-id`) as `cat-tok` and
            ;; pin its lifetime in `wp-cat` (`OptCatalogSnap`) via RAII — zero manual free!
            (let-view ([cat (shared-deref csh)]
                       [sdb (shared-deref ssh)]
                       [pv (shared-deref pars-sh)]
                       [tm (rt-opt-table-view ptm-opt emp-tm)]
                       [colls (rt-opt-colls-view dbh emp-cl)])
              (let-view ([(ps np) (vec-slice pv)])
                (with-view ([all-idxs cat -> indexes] [eng sdb -> engine])
                  (let ([tx-addr (rt-env-tx-addr env)])
                    (if (= tx-addr 0)
                        RT_SQLITE_OK
                        (let-view ([(txs txn) (rt-handle-mut-view #:types (TxState) tx-addr)])
                          (if (= txn 0)
                              RT_SQLITE_OK
                              (let-view #:mut ([tx0 (slice-at txs 0)])
                                (let ([dm (tx-write-count tx0)]
                                      [im (tx-idx-write-count tx0)]
                                      [tm-m (tx-trunc-count tx0)])
                                  (let ([rc2
                                         (handle
                                           (sql-dml-try-prepared-write!
                                             wp cur-cat-id has-tm tm tm-tok tid all-idxs colls eng tx0 st ps np
                                             has-update-cb has-temp-db has-progress-cb repl-active
                                             out-changes out-used)
                                           [(DmlSetError code msg n) (rt-exec-set-error-slice! env code msg n)]
                                           [(DmlCheckPageErr) (if (rt-exec-check-page-err! env) (field env err) RT_SQLITE_OK)]
                                           [(DmlAllocScopeId) (rt-alloc-scope-id)]
                                           [(DmlCatRetain _tok) (mut-set! wp-cat (CatSome (shared-clone csh)))]
                                           [(DmlCatRelease _tok) (mut-set! wp-cat (CatNone))]
                                           [(DmlHasTriggers tok ev)
                                            (match (rt-dml-cat-tm-at (CatSome (shared-clone csh)) tok)
                                              [(TmNone) #f]
                                              [(TmSome sh2) (let-view ([tm2 (shared-deref sh2)])
                                                              (with-view ([t2 tm2 -> owner]) (rt-table-has-triggers? env t2 ev)))])]
                                           [(DmlFkHasChildRefs tok)
                                            (match (rt-dml-cat-tm-at (CatSome (shared-clone csh)) tok)
                                              [(TmNone) #f]
                                              [(TmSome sh2) (let-view ([tm2 (shared-deref sh2)])
                                                              (with-view ([t2 tm2 -> owner]) (rt-fk-has-child-refs? (CatSome (shared-clone csh)) t2)))])]
                                           [(DmlFindSeqTid) (rt-dml-find-seq-tid (CatSome (shared-clone csh)))]
                                           [(DmlSetLastInsertRowid rid) (mut-set! out-lid rid) (mut-set! out-set-lid #t)]
                                           [(DmlEvalRowExpr ex cols row nc rid hr sid out)
                                            (with-view ([cv cols -> values])
                                              (let-view ([(cs cn) (boxed-slice-view cv)])
                                                (handle
                                                  (rt-eval-expr! env ex (> cn 0) cs cn #t row nc rid hr sid out)
                                                  [(RtExecSubq sub-env subq esl sub-out)
                                                   (let ([saved-esl (field sub-env early-stop-limit)])
                                                     (set-field! sub-env early-stop-limit esl)
                                                     (var [no-pipe : (OptionalBox SqlPipeline) (box-empty #:types (SqlPipeline))])
                                                     (let ([rc3 (rt-exec-select-stmt-with-cache! sub-env subq no-pipe sub-out)])
                                                       (set-field! sub-env early-stop-limit saved-esl)
                                                       rc3))])))
                                            (= (field env err) RT_SQLITE_OK)]
                                           [(DmlGetErr) (field env err)]
                                           [(WriteInterrupted) (sqlite-interrupted? int-p)]
                                           [(SqlCollate a ao an b bo bn coll) (rt-custom-collate-bytes a ao an b bo bn coll)])])
                                    (when (and (deref out-used) (!= rc2 RT_SQLITE_OK))
                                      (tx-rollback-to-with-trunc! tx0 dm im tm-m))
                                    rc2)))))))))))])])))

;; Build concatenated existing+excluded scope for UPSERT `WHERE` and `DO UPDATE SET`.
(define-fn (rt-dml-upsert-cols [dbh : u64] [t : (Ref SqlTable)] [out : (Mut SqlResultColumns)]) -> Unit
  (var [c1 : SqlResultColumns (rt-empty-cols)])
  (var [c2 : SqlResultColumns (rt-empty-cols)])
  (let ([null-al (cstring-null)]
        [exc-al (let ([b (bytes-lit "excluded")]) (let-view ([(s n) (bytes-slice b)]) (cstring-copy s n)))])
    (ignore (rt-fill-table-cols! dbh t null-al #f c1))
    (ignore (rt-fill-table-cols! dbh t exc-al #f c2))
    (with-view ([v1 c1 -> values] [v2 c2 -> values])
      (let-view ([(s1 n1) (boxed-slice-view v1)] [(s2 n2) (boxed-slice-view v2)])
        (let ([tot (+ n1 n2)])
          (sql-columns-init! out tot)
          (with-view #:mut ([ov out -> values])
            (let-view #:mut ([(os on) (boxed-slice-mut-view ov)])
              (for-index ([i n1])
                (when (< i on)
                  (let-view ([col (slice-at s1 i)])
                    (let ([eb (bytes-empty)])
                      (let-view ([(ts tn) (rt-cstr-or-bytes-view (field col table) eb)]
                                 [(ns nn) (rt-cstr-or-bytes-view (field col name) eb)])
                        (ignore (sql-column-set! os on i ts tn (not (cstring-null? (field col table)))
                                                 ns nn (not (cstring-null? (field col name)))
                                                 (field col affinity) (field col collation)
                                                 (field col rowid) (field col hidden))))))))
              (for-index ([j n2])
                (let ([dst (+ n1 j)])
                  (when (< dst on)
                    (let-view ([col (slice-at s2 j)])
                      (let ([eb (bytes-empty)])
                        (let-view ([(ts tn) (rt-cstr-or-bytes-view (field col table) eb)]
                                   [(ns nn) (rt-cstr-or-bytes-view (field col name) eb)])
                          (ignore (sql-column-set! os on dst ts tn (not (cstring-null? (field col table)))
                                                   ns nn (not (cstring-null? (field col name)))
                                                   (field col affinity) (field col collation)
                                                   (field col rowid) (field col hidden))))))))))))))))

(define-fn (rt-dml-upsert-cells! [existing : (Ref SqlWriteView)] [excluded : (Ref SqlWriteView)]
                                 [out : (Mut (Vec SqlResultCell))]) -> Unit
  (var [v1 : (Vec SqlResultCell) (vec-with-cap #:types (SqlResultCell) 64)])
  (var [v2 : (Vec SqlResultCell) (vec-with-cap #:types (SqlResultCell) 64)])
  (rt-write-view-to-cells! existing v1)
  (rt-write-view-to-cells! excluded v2)
  (vec-clear! out)
  (let-view ([(s1 n1) (vec-slice v1)] [(s2 n2) (vec-slice v2)])
    (for-index ([i n1]) (let-view ([c (slice-at s1 i)]) (vec-push! out (sql-cell-clone c))))
    (for-index ([j n2]) (let-view ([c (slice-at s2 j)]) (vec-push! out (sql-cell-clone c))))))

(define-fn (rt-exec-write! [env : (Mut RtExecEnv)] [st : (Ref SqlStatement)]
                           [has-out : bool] [out-changes : (Mut i32)]
                           [out : (Mut RtResultSet)]) -> i32
  (mut-set! out-changes 0)
  (let ([dbh (field env db-handle)]
        [cat-opt (rt-env-cat-clone env)]
        [sdb-opt (rt-env-sdb-clone env)]
        [pars-sh (shared-clone (field env params))]
        [repl-active (rt-repl-env-active? env)]
        [int-p (rt-conn-interrupt-ptr (field env db-handle))]
        [emp-cl (sql-collations)])
    (match cat-opt
      [(CatNone)
       (rt-exec-set-error! env RT_SQLITE_ERROR (bytes-lit "no such table"))
       RT_SQLITE_ERROR]
      [(CatSome csh)
       (match sdb-opt
         [(SdbNone)
          (rt-exec-set-error! env RT_SQLITE_ERROR (bytes-lit "database not open"))
          RT_SQLITE_ERROR]
         [(SdbSome ssh)
          (let ([tm-opt (let-view ([cat (shared-deref csh)])
                          (with-view ([tn st -> table-name])
                            (if (cstring-null? tn)
                                (TmNone)
                                (let-view ([(ts tlen) (cstring-view tn)])
                                  (rt-catalog-find-table cat ts tlen)))))])
            (match tm-opt
              [(TmNone)
               (let ([is-view (let-view ([cat (shared-deref csh)])
                                (with-view ([tn st -> table-name])
                                  (and (not (cstring-null? tn))
                                       (let-view ([(ts tlen) (cstring-view tn)])
                                         (>= (rt-catalog-find-view-slot cat ts tlen) 0)))))])
                 (var [msg : Bytes (if is-view (bytes-lit "cannot modify ") (bytes-lit "no such table: "))])
                 (with-view ([tn st -> table-name]) (rt-dml-append-cstr! msg tn))
                 (when is-view
                   (let ([sf (bytes-lit " because it is a view")])
                     (let-view ([(s n) (bytes-slice sf)]) (bytes-append-slice! msg s n))))
                 (rt-exec-set-error! env RT_SQLITE_ERROR msg)
                 RT_SQLITE_ERROR)]
              [(TmSome tsh)
               (var [has-multi-db : bool #f])
               (var [has-update-cb : bool #f])
               (var [has-progress-cb : bool #f])
               (var [fk-enabled : bool #f])
               (var [in-tx : bool #f])
               (var [defer-all : bool #f])
               (when (!= dbh 0)
                 (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
                   (when (> xn 0)
                     (let-view ([db (slice-at xs 0)])
                       (set! has-multi-db (or (with-view ([tb db -> temp-db]) (not (box-empty? tb)))
                                              (> (with-view ([att db -> attached]) (vec-len att)) 0)))
                       (set! has-update-cb (with-view ([uh db -> update-hook]) (rt-update-present? uh)))
                       (set! has-progress-cb (with-view ([ph db -> progress-hook]) (rt-progress-present? ph)))
                       (set! fk-enabled (field db foreign-keys-enabled))
                       (set! in-tx (with-view ([dt db -> tx]) (not (box-empty? dt))))
                       (set! defer-all (field db defer-foreign-keys))))))
               (let ([has-trig-scope (> (with-view ([os env -> outer-scopes]) (vec-len os)) 0)])
                 (var [ocols : SqlResultColumns (rt-empty-cols)])
                 (var [orows : SqlResultRows (rt-empty-rows)])
                 (when has-out (rt-result-set-clear! out))
                 (let-view ([cat (shared-deref csh)]
                            [sdb (shared-deref ssh)]
                            [tm (shared-deref tsh)]
                            [pv (shared-deref pars-sh)]
                            [colls (rt-opt-colls-view dbh emp-cl)])
                   (let-view ([(ps np) (vec-slice pv)])
                     (with-view ([eng sdb -> engine] [t tm -> owner] [all-idxs cat -> indexes])
                       (let ([tid (zext u32 (field tm table-id))]
                             [tm-tok (+ 1 (zext u64 (field tm table-id)))]
                             [tx-addr (rt-env-tx-addr env)])
                         (let ([rc
                                (if (= tx-addr 0)
                                    RT_SQLITE_ERROR
                                    (let-view ([(txs txn) (rt-handle-mut-view #:types (TxState) tx-addr)])
                                      (if (= txn 0)
                                          RT_SQLITE_ERROR
                                          (let-view #:mut ([tx0 (slice-at txs 0)])
                                            (handle
                                              (sql-dml-exec-write!
                                                eng tx0 st t tm-tok tid all-idxs colls
                                                has-out has-trig-scope has-multi-db has-update-cb has-progress-cb
                                        fk-enabled in-tx defer-all repl-active
                                        out-changes ocols orows)
                                      [(DmlSetError code msg n) (rt-exec-set-error-slice! env code msg n)]
                                      [(DmlCheckPageErr) (if (rt-exec-check-page-err! env) (field env err) RT_SQLITE_OK)]
                                      [(DmlAllocScopeId) (rt-alloc-scope-id)]
                                      [(DmlHasTriggers tok ev)
                                       (match (rt-dml-cat-tm-at (CatSome (shared-clone csh)) tok)
                                         [(TmNone) #f]
                                         [(TmSome sh2) (let-view ([tm2 (shared-deref sh2)])
                                                         (with-view ([t2 tm2 -> owner]) (rt-table-has-triggers? env t2 ev)))])]
                                      [(DmlFkHasChildRefs tok)
                                       (match (rt-dml-cat-tm-at (CatSome (shared-clone csh)) tok)
                                         [(TmNone) #f]
                                         [(TmSome sh2) (let-view ([tm2 (shared-deref sh2)])
                                                         (with-view ([t2 tm2 -> owner]) (rt-fk-has-child-refs? (CatSome (shared-clone csh)) t2)))])]
                                      [(DmlSetHasDeferredFk) (rt-db-set-has-deferred-fk! dbh)]
                                      [(DmlSetLastInsertRowid rid) (rt-dml-set-last-insert-rowid! dbh rid)]
                                      [(DmlUpdateHook tok op rid) (rt-dml-update-hook-cb! env tok op rid)]
                                      [(DmlCoerceRichCol tok ci iv ov eb)
                                       (match (rt-dml-cat-tm-at (CatSome (shared-clone csh)) tok)
                                         [(TmNone) RT_SQLITE_CORRUPT]
                                         [(TmSome sh2) (let-view ([tm2 (shared-deref sh2)])
                                                         (with-view ([t2 tm2 -> owner]) (rt-dml-coerce-rich-col! env t2 ci iv ov eb)))])]
                                      [(DmlEvalDefaultExpr _tx ex ov)
                                       (let ([ec (vec-new #:types (SqlResultColumn))]
                                             [er (vec-new #:types (SqlResultCell))])
                                         (let-view ([(ecs ecn) (vec-slice ec)] [(ers ern) (vec-slice er)])
                                           (rt-dml-eval-owned! env ex #f ecs ecn #f ers ern 0 #f ov)))]
                                      [(DmlEvalGenExpr _tx tok ex vw hrid ov)
                                       (match (rt-dml-cat-tm-at (CatSome (shared-clone csh)) tok)
                                         [(TmNone) RT_SQLITE_CORRUPT]
                                         [(TmSome sh2) (let-view ([tm2 (shared-deref sh2)])
                                                         (with-view ([t2 tm2 -> owner]) (rt-dml-eval-gen-expr-view! env t2 ex vw hrid ov)))])]
                                      [(DmlEvalTableChecks _tx tok vw cm)
                                       (match (rt-dml-cat-tm-at (CatSome (shared-clone csh)) tok)
                                         [(TmNone) RT_SQLITE_OK]
                                         [(TmSome sh2) (let-view ([tm2 (shared-deref sh2)])
                                                         (with-view ([t2 tm2 -> owner]) (rt-eval-table-checks-view! env t2 vw cm)))])]
                                      [(DmlFireTriggers _tx tok tmng ev msk hov ov hor orw orid hnv nv nrid)
                                       (rt-dml-fire-triggers-cb! env tok tmng ev msk hov ov hor orw orid hnv nv nrid)]
                                      [(DmlNonBtreeInsert tx ixs vw) (rt-dml-non-btree-insert! env tx ixs vw)]
                                      [(DmlNonBtreeDelete tx ixs hv vw hr rw) (rt-dml-non-btree-delete! env tx ixs hv vw hr rw)]
                                      [(DmlReplTag tok mode hov ov hor orw hnv nv)
                                       (rt-dml-repl-tag-cb! env tok mode hov ov hor orw hnv nv)]
                                      [(DmlFkLookup ctok fk tgt prnt need)
                                       (match (rt-dml-cat-tm-at (CatSome (shared-clone csh)) ctok)
                                         [(TmNone) RT_SQLITE_CORRUPT]
                                         [(TmSome sh2) (let-view ([tm2 (shared-deref sh2)])
                                                         (with-view ([t2 tm2 -> owner]) (rt-fk-lookup-with-child! env t2 fk tgt prnt need)))])]
                                      [(DmlFkParentActions tx ptok s2 sl2 nr2 ho2 o2 hn2 n2 hr2 r2 dep2 del2)
                                       (rt-dml-fk-parent-actions! env eng tx ptok s2 sl2 nr2 ho2 o2 hn2 n2 hr2 r2 dep2 del2)]
                                      [(DmlUpsertTargetWhere _tx tok ex vw)
                                       (match (rt-dml-cat-tm-at (CatSome (shared-clone csh)) tok)
                                         [(TmNone) -1]
                                         [(TmSome sh2)
                                          (let-view ([tm2 (shared-deref sh2)])
                                            (with-view ([t2 tm2 -> owner])
                                              (var [erow : (Vec SqlResultCell) (vec-with-cap #:types (SqlResultCell) 64)])
                                              (rt-write-view-to-cells! vw erow)
                                              (var [ecols : SqlResultColumns (rt-empty-cols)])
                                              (let ([al (cstring-null)]
                                                    [hr (= (field (field t2 layout) without-rowid) 0)])
                                                (ignore (rt-fill-table-cols! dbh t2 al #f ecols))
                                                (with-view ([cv ecols -> values])
                                                  (let-view ([(cs cn) (boxed-slice-view cv)] [(rs rn) (vec-slice erow)])
                                                    (let ([w (handle
                                                               (rt-eval-where-truthy! env ex (> cn 0) cs cn #t rs rn (field vw id) hr (rt-alloc-scope-id))
                                                               [(RtExecSubq sub-env subq esl sub-out)
                                                                (let ([saved-esl (field sub-env early-stop-limit)])
                                                                  (set-field! sub-env early-stop-limit esl)
                                                                  (var [no-pipe : (OptionalBox SqlPipeline) (box-empty #:types (SqlPipeline))])
                                                                  (let ([rc3 (rt-exec-select-stmt-with-cache! sub-env subq no-pipe sub-out)])
                                                                    (set-field! sub-env early-stop-limit saved-esl)
                                                                    rc3))])])
                                                      (if (!= (field env err) RT_SQLITE_OK) -1 (if (!= w 0) 1 0))))))))])]
                                      [(DmlUpsertUpdateWhere _tx tok ex exv exc sid)
                                       (match (rt-dml-cat-tm-at (CatSome (shared-clone csh)) tok)
                                         [(TmNone) -1]
                                         [(TmSome sh2)
                                          (let-view ([tm2 (shared-deref sh2)])
                                            (with-view ([t2 tm2 -> owner])
                                              (var [ucols : SqlResultColumns (rt-empty-cols)])
                                              (var [ucells : (Vec SqlResultCell) (vec-with-cap #:types (SqlResultCell) 128)])
                                              (rt-dml-upsert-cols dbh t2 ucols)
                                              (rt-dml-upsert-cells! exv exc ucells)
                                              (let ([hr (= (field (field t2 layout) without-rowid) 0)])
                                                (with-view ([cv ucols -> values])
                                                  (let-view ([(cs cn) (boxed-slice-view cv)] [(rs rn) (vec-slice ucells)])
                                                    (let ([keep (handle
                                                                  (rt-eval-where-truthy! env ex (> cn 0) cs cn #t rs rn (field exv id) hr sid)
                                                                  [(RtExecSubq sub-env subq esl sub-out)
                                                                   (let ([saved-esl (field sub-env early-stop-limit)])
                                                                     (set-field! sub-env early-stop-limit esl)
                                                                     (var [no-pipe : (OptionalBox SqlPipeline) (box-empty #:types (SqlPipeline))])
                                                                     (let ([rc3 (rt-exec-select-stmt-with-cache! sub-env subq no-pipe sub-out)])
                                                                       (set-field! sub-env early-stop-limit saved-esl)
                                                                       rc3))])])
                                                      (if (!= (field env err) RT_SQLITE_OK) (- 0 (field env err)) keep)))))))])]
                                      [(DmlUpsertAssign _tx tok cand uci exv exc sid)
                                       (match (rt-dml-cat-tm-at (CatSome (shared-clone csh)) tok)
                                         [(TmNone) RT_SQLITE_CORRUPT]
                                         [(TmSome sh2)
                                          (let-view ([tm2 (shared-deref sh2)])
                                            (with-view ([t2 tm2 -> owner])
                                              (var [ucols : SqlResultColumns (rt-empty-cols)])
                                              (var [ucells : (Vec SqlResultCell) (vec-with-cap #:types (SqlResultCell) 128)])
                                              (rt-dml-upsert-cols dbh t2 ucols)
                                              (rt-dml-upsert-cells! exv exc ucells)
                                              (let ([hr (= (field (field t2 layout) without-rowid) 0)])
                                                (with-view ([cv ucols -> values])
                                                  (let-view ([(cs cn) (boxed-slice-view cv)] [(rs rn) (vec-slice ucells)])
                                                    (let-view #:mut ([mst (rt-stmt-mut-view st)])
                                                      (with-view #:mut ([ups mst -> upserts])
                                                        (let-view #:mut ([(us un) (boxed-slice-mut-view ups)])
                                                          (if (< uci un)
                                                              (let-view #:mut ([uc (slice-at us uci)])
                                                                (with-view #:mut ([ses uc -> set-exprs])
                                                                  (let-view #:mut ([(exs exn) (boxed-slice-mut-view ses)])
                                                                    (handle
                                                                      (sql-candidate-assign! cand exs exn)
                                                                      [(WriteExpression ex out-v)
                                                                       (handle
                                                                         (rt-eval-expr! env ex (> cn 0) cs cn #t rs rn (field exv id) hr sid out-v)
                                                                         [(RtExecSubq sub-env subq esl sub-out)
                                                                          (let ([saved-esl (field sub-env early-stop-limit)])
                                                                            (set-field! sub-env early-stop-limit esl)
                                                                            (var [no-pipe : (OptionalBox SqlPipeline) (box-empty #:types (SqlPipeline))])
                                                                            (let ([rc3 (rt-exec-select-stmt-with-cache! sub-env subq no-pipe sub-out)])
                                                                              (set-field! sub-env early-stop-limit saved-esl)
                                                                              rc3))])
                                                                       (field env err)]))))
                                                              RT_SQLITE_CORRUPT)))))))))])]
                                      [(DmlUpdateAssign _tx cand old ucols unc hrid sid)
                                       (with-view ([rvs old -> values])
                                         (let-view ([(rs rn) (boxed-slice-view rvs)])
                                           (let-view #:mut ([mst (rt-stmt-mut-view st)])
                                             (with-view #:mut ([ses mst -> set-exprs])
                                               (let-view #:mut ([(exs exn) (boxed-slice-mut-view ses)])
                                                 (handle
                                                   (sql-candidate-assign! cand exs exn)
                                                   [(WriteExpression ex out-v)
                                                    (handle
                                                      (rt-eval-expr! env ex (> unc 0) ucols unc #t rs rn (field old rowid) hrid sid out-v)
                                                      [(RtExecSubq sub-env subq esl sub-out)
                                                       (let ([saved-esl (field sub-env early-stop-limit)])
                                                         (set-field! sub-env early-stop-limit esl)
                                                         (var [no-pipe : (OptionalBox SqlPipeline) (box-empty #:types (SqlPipeline))])
                                                         (let ([rc3 (rt-exec-select-stmt-with-cache! sub-env subq no-pipe sub-out)])
                                                           (set-field! sub-env early-stop-limit saved-esl)
                                                           rc3))])
                                                    (field env err)]))))))]
                                      [(DmlScanTable _tx dmask oc orw)
                                       (var [preds : (Vec RtExprRef) (vec-new #:types (RtExprRef))])
                                       (with-view ([we st -> where-expr])
                                         (let-view ([(ws wn) (optional-box-view we)])
                                           (when (> wn 0)
                                             (let-view ([w0 (slice-at ws 0)])
                                               (rt-collect-conjuncts! w0 preds)))))
                                       (var [matches : RtResultSet (rt-result-set-empty)])
                                       (let ([al (cstring-null)] [ib (cstring-null)])
                                         (let ([src (let-view ([(ps2 pn2) (vec-slice preds)])
                                                      (handle
                                                        (rt-scan-base-table! env tm al ps2 pn2 dmask #f ib matches)
                                                        [(RtExecSubq sub-env subq esl sub-out)
                                                         (let ([saved-esl (field sub-env early-stop-limit)])
                                                           (set-field! sub-env early-stop-limit esl)
                                                           (var [no-pipe : (OptionalBox SqlPipeline) (box-empty #:types (SqlPipeline))])
                                                           (let ([rc3 (rt-exec-select-stmt-with-cache! sub-env subq no-pipe sub-out)])
                                                             (set-field! sub-env early-stop-limit saved-esl)
                                                             rc3))]))])
                                           (when (= src RT_SQLITE_OK)
                                             (mut-set! oc (replace-field! matches cols (rt-empty-cols)))
                                             (mut-set! orw (replace-field! matches rows (rt-empty-rows))))
                                           src))]
                                      [(DmlExecSelect _tx oc orw)
                                       (with-view ([isb st -> insert-select])
                                         (let-view ([(ss sn) (optional-box-view isb)])
                                           (if (= sn 0)
                                               RT_SQLITE_ERROR
                                               (let-view ([sel (slice-at ss 0)])
                                                 (var [tmp : RtResultSet (rt-result-set-empty)])
                                                 (let ([src (rt-exec-select-stmt! env sel tmp)])
                                                   (when (= src RT_SQLITE_OK)
                                                     (mut-set! oc (replace-field! tmp cols (rt-empty-cols)))
                                                     (mut-set! orw (replace-field! tmp rows (rt-empty-rows))))
                                                   src)))))]
                                      [(DmlStageValues _tx rws vw act)
                                       (let ([ec (vec-new #:types (SqlResultColumn))]
                                             [er (vec-new #:types (SqlResultCell))])
                                         (let-view ([(ecs ecn) (vec-slice ec)] [(ers ern) (vec-slice er)])
                                           (let-view #:mut ([mst (rt-stmt-mut-view st)])
                                             (with-view #:mut ([irs mst -> insert-rows])
                                               (let-view #:mut ([(rs rn) (boxed-slice-mut-view irs)])
                                                 (handle
                                                   (sql-stage-values! rws vw rs rn act)
                                                   [(WriteExpression ex out-v)
                                                    (handle
                                                      (rt-eval-expr! env ex #f ecs ecn #f ers ern 0 #f 0 out-v)
                                                      [(RtExecSubq sub-env subq esl sub-out)
                                                       (let ([saved-esl (field sub-env early-stop-limit)])
                                                         (set-field! sub-env early-stop-limit esl)
                                                         (var [no-pipe : (OptionalBox SqlPipeline) (box-empty #:types (SqlPipeline))])
                                                         (let ([rc3 (rt-exec-select-stmt-with-cache! sub-env subq no-pipe sub-out)])
                                                           (set-field! sub-env early-stop-limit saved-esl)
                                                           rc3))])
                                                    (field env err)]))))))]
                                      [(DmlEvalRowExpr ex cols row nc rid hr sid out-v)
                                       (with-view ([cv cols -> values])
                                         (let-view ([(cs cn) (boxed-slice-view cv)])
                                           (handle
                                             (rt-eval-expr! env ex (> cn 0) cs cn #t row nc rid hr sid out-v)
                                             [(RtExecSubq sub-env subq esl sub-out)
                                              (let ([saved-esl (field sub-env early-stop-limit)])
                                                (set-field! sub-env early-stop-limit esl)
                                                (var [no-pipe : (OptionalBox SqlPipeline) (box-empty #:types (SqlPipeline))])
                                                (let ([rc3 (rt-exec-select-stmt-with-cache! sub-env subq no-pipe sub-out)])
                                                  (set-field! sub-env early-stop-limit saved-esl)
                                                  rc3))])))
                                       (= (field env err) RT_SQLITE_OK)]
                                      [(DmlFindSeqTid) (rt-dml-find-seq-tid (CatSome (shared-clone csh)))]
                                      [(DmlTryInsertSelectSrc tx src-name src-alias dst dst-tok dst-tid dst-idxs tgts seq-tid ochg olid oslid)
                                       (if (cstring-null? src-name)
                                           0
                                           (let ([src-opt (let-view ([(sn sl) (cstring-view src-name)])
                                                            (rt-catalog-find-table cat sn sl))])
                                             (match src-opt
                                               [(TmNone) 0]
                                               [(TmSome stsh)
                                                (let-view ([stm (shared-deref stsh)])
                                                  (let ([src-tid (field stm table-id)])
                                                    (if (or (< src-tid 0) (= (+ 1 (zext u64 src-tid)) dst-tok))
                                                        0
                                                        (with-view ([src stm -> owner])
                                                          (if (or (> (field (field src layout) ncols) 64)
                                                                  (> (field (field dst layout) ncols) 64))
                                                              0
                                                              (let ([lbl (if (not (cstring-null? src-alias))
                                                                             (cstring-clone src-alias)
                                                                             (cstring-clone src-name))])
                                                                (handle
                                                                  (sql-dml-try-insert-select!
                                                                    eng tx st dst dst-tid dst-idxs colls
                                                                    src (zext u32 src-tid) lbl tgts
                                                                    ps np seq-tid ochg olid oslid)
                                                                  [(DmlSetError code msg n) (rt-exec-set-error-slice! env code msg n)]
                                                                  [(DmlCheckPageErr) (if (rt-exec-check-page-err! env) (field env err) RT_SQLITE_OK)]
                                                                  [(DmlAllocScopeId) (rt-alloc-scope-id)]
                                                                  [(DmlEvalRowWhere ex cols row nc rid hr sid)
                                                                   (let ([w (with-view ([cv cols -> values])
                                                                              (let-view ([(cs cn) (boxed-slice-view cv)])
                                                                                (handle
                                                                                  (rt-eval-where-truthy! env ex (> cn 0) cs cn #t row nc rid hr sid)
                                                                                  [(RtExecSubq sub-env subq esl sub-out)
                                                                                   (let ([saved-esl (field sub-env early-stop-limit)])
                                                                                     (set-field! sub-env early-stop-limit esl)
                                                                                     (var [no-pipe : (OptionalBox SqlPipeline) (box-empty #:types (SqlPipeline))])
                                                                                     (let ([rc3 (rt-exec-select-stmt-with-cache! sub-env subq no-pipe sub-out)])
                                                                                       (set-field! sub-env early-stop-limit saved-esl)
                                                                                       rc3))])))])
                                                                     (if (!= (field env err) RT_SQLITE_OK) -1 w))]
                                                                  [(DmlGetErr) (field env err)]
                                                                  [(WriteInterrupted) (sqlite-interrupted? int-p)]
                                                                  [(SqlCollate a ao an b bo bn coll) (rt-custom-collate-bytes a ao an b bo bn coll)])))))))])))]
                                      [(DmlGetErr) (field env err)]
                                      [(WriteInterrupted) (sqlite-interrupted? int-p)]
                                      [(SqlCollate a ao an b bo bn coll) (rt-custom-collate-bytes a ao an b bo bn coll)])))))])
                           (when has-out
                             (set-field! out cols ocols)
                             (set-field! out rows orows))
                           (if (!= (field env err) RT_SQLITE_OK) (field env err) rc)))))))]))])])))

;; ============================================================================
;; 5. ATTACH / DETACH Execution
;; ============================================================================

(define-fn (rt-exec-attach! [dbh : u64] [st : (Ref SqlStatement)]
                            [params-sh : (Shared (Vec SqlResultCell))]) -> i32
  (when (= dbh 0) (return RT_SQLITE_MISUSE))
  (var [has-tx : bool #f])
  (var [open-flags : i32 0])
  (var [sdb-opt : OptSharedDb (SdbNone)])
  (var [cat-opt : OptCatalogSnap (CatNone)])
  (var [n-att : u64 0])
  (var [dup-alias : bool #f])
  (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
    (when (= xn 0) (return RT_SQLITE_MISUSE))
    (let-view #:mut ([db (slice-at xs 0)])
      (set! has-tx (with-view ([t db -> tx]) (not (box-empty? t))))
      (set! open-flags (field db open-flags))
      (set! n-att (with-view ([att db -> attached]) (vec-len att)))
      (with-view ([al st -> attach-alias])
        (when (not (cstring-null? al))
          (let-view ([(as an) (cstring-view al)])
            (set! dup-alias
              (or (slice-match-ci as an [("main" "temp") #t] [else #f])
                  (>= (rt-db-find-attached-idx db as an) 0))))))
      (when (and (not has-tx) (not dup-alias) (< n-att 10))
        (set! sdb-opt (rt-db-active-sdb db))
        (set! cat-opt (CatSome (rt-db-get-catalog! db))))))
  (when has-tx
    (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
      (when (> xn 0)
        (let-view #:mut ([db (slice-at xs 0)])
          (rt-db-set-error-bytes! db RT_SQLITE_ERROR (bytes-lit "cannot ATTACH database within transaction")))))
    (return RT_SQLITE_ERROR))
  (with-view ([al st -> attach-alias])
    (when (or (cstring-null? al) (= (let-view ([(s n) (cstring-view al)]) n) 0))
      (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
        (when (> xn 0)
          (let-view #:mut ([db (slice-at xs 0)])
            (rt-db-set-error-bytes! db RT_SQLITE_ERROR (bytes-lit "invalid ATTACH alias")))))
      (return RT_SQLITE_ERROR))
    (when dup-alias
      (var [msg : Bytes (bytes-lit "database ")])
      (rt-dml-append-cstr! msg al)
      (let ([sf (bytes-lit " is already in use")])
        (let-view ([(s n) (bytes-slice sf)]) (bytes-append-slice! msg s n)))
      (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
        (when (> xn 0)
          (let-view #:mut ([db (slice-at xs 0)]) (rt-db-set-error-bytes! db RT_SQLITE_ERROR msg))))
      (return RT_SQLITE_ERROR))
    (when (>= n-att 10)
      (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
        (when (> xn 0)
          (let-view #:mut ([db (slice-at xs 0)])
            (rt-db-set-error-bytes! db RT_SQLITE_ERROR (bytes-lit "too many attached databases - max 10")))))
      (return RT_SQLITE_ERROR))
    ;; Evaluate attach filename expression
    (var [env : RtExecEnv (rt-exec-env-new dbh sdb-opt cat-opt RT_TX_SRC_NONE params-sh)])
    (set-field! env exec-id (rt-alloc-scope-id))
    (var [fv : SqlResultCell (sql-null-cell)])
    (with-view ([fe st -> attach-file-expr])
      (let-view ([(es en) (optional-box-view fe)])
        (when (> en 0)
          (let-view ([e0 (slice-at es 0)])
            (let ([ec (vec-new #:types (SqlResultColumn))] [er (vec-new #:types (SqlResultCell))])
              (let-view ([(ecs ecn) (vec-slice ec)] [(ers ern) (vec-slice er)])
                (handle
                  (rt-eval-expr! env e0 #f ecs ecn #f ers ern 0 #f 0 fv)
                  [(RtExecSubq sub-env subq esl sub-out)
                   (let ([saved-esl (field sub-env early-stop-limit)])
                     (set-field! sub-env early-stop-limit esl)
                     (var [no-pipe : (OptionalBox SqlPipeline) (box-empty #:types (SqlPipeline))])
                     (let ([rc3 (rt-exec-select-stmt-with-cache! sub-env subq no-pipe sub-out)])
                       (set-field! sub-env early-stop-limit saved-esl)
                       rc3))])))))))
    (when (!= (field env err) RT_SQLITE_OK)
      (let ([erc (field env err)])
        (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
          (when (> xn 0)
            (let-view #:mut ([db (slice-at xs 0)])
              (with-view ([em env -> errmsg])
                (if (> (bytes-len em) 0)
                    (rt-db-set-error-bytes! db erc em)
                    (rt-db-set-error-bytes! db erc (bytes-lit "invalid ATTACH filename")))))))
        (return erc)))
    (let ([ft (cond [(= (field fv tag) SQLITE_TEXT) fv]
                    [(= (field fv tag) SQLITE_NULL) (sql-null-cell)]
                    [else (sql-cast AFF_TEXT fv)])])
      (var [fname : Bytes (bytes-empty)])
      (let-view ([(fs fn) (sql-cell-bytes ft)])
        (if (and (= (field ft tag) SQLITE_TEXT) (> fn 0))
            (bytes-append-slice! fname fs fn)
            (let ([m (bytes-lit ":memory:")])
              (let-view ([(ms mn) (bytes-slice m)]) (bytes-append-slice! fname ms mn)))))
      (var [asdb-opt : OptSharedDb (SdbNone)])
      (let ([rc (let-view ([(ps pn) (bytes-slice fname)])
                  (rt-sdb-acquire! ps pn open-flags asdb-opt))])
        (when (!= rc RT_SQLITE_OK)
          (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
            (when (> xn 0)
              (let-view #:mut ([db (slice-at xs 0)])
                (if (= rc RT_SQLITE_NOTADB)
                    (rt-db-set-error-cstr! db rc (sql-lib-open-err-msg rc))
                    (begin
                      (var [msg : Bytes (bytes-lit "unable to open database: ")])
                      (rt-dml-append-cstr! msg al)
                      (rt-db-set-error-bytes! db rc msg))))))
          (return rc))
        (match asdb-opt
          [(SdbNone) RT_SQLITE_ERROR]
          [(SdbSome ash)
           (let* ([al-copy (cstring-clone al)]
                  [low-b (let-view ([(as an) (cstring-view al)])
                           (let ([v (bytes-empty)])
                             (for-index ([k an])
                               (let ([ch (slice-ref as k)])
                                 (bytes-push! v (if (and (>= ch 65) (<= ch 90)) (+ ch 32) ch))))
                             v))]
                  [low-c (let-view ([(ls ln) (bytes-slice low-b)]) (cstring-copy ls ln))])
             (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
               (when (> xn 0)
                 (let-view #:mut ([db (slice-at xs 0)])
                   (with-view #:mut ([att db -> attached])
                     (vec-push! att
                       (RtAttachedDb al-copy low-c ash (box-empty #:types (TxState)) 0
                                     (CatNone) (CatNone) 0 #f))))))
             RT_SQLITE_OK)])))))

(define-fn (rt-exec-detach! [dbh : u64] [st : (Ref SqlStatement)]) -> i32
  (when (= dbh 0) (return RT_SQLITE_MISUSE))
  (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
    (when (= xn 0) (return RT_SQLITE_MISUSE))
    (let-view #:mut ([db (slice-at xs 0)])
      (when (with-view ([t db -> tx]) (not (box-empty? t)))
        (rt-db-set-error-bytes! db RT_SQLITE_ERROR (bytes-lit "cannot DETACH database within transaction"))
        (return RT_SQLITE_ERROR))
      (with-view ([al st -> attach-alias])
        (when (or (cstring-null? al)
                  (let-view ([(as an) (cstring-view al)])
                    (slice-match-ci as an [("main" "temp") #t] [else #f])))
          (var [msg : Bytes (bytes-lit "cannot detach database ")])
          (rt-dml-append-cstr! msg al)
          (rt-db-set-error-bytes! db RT_SQLITE_ERROR msg)
          (return RT_SQLITE_ERROR))
        (let ([idx (let-view ([(as an) (cstring-view al)])
                     (rt-db-find-attached-idx db as an))])
          (when (< idx 0)
            (var [msg : Bytes (bytes-lit "no such database: ")])
            (rt-dml-append-cstr! msg al)
            (rt-db-set-error-bytes! db RT_SQLITE_ERROR msg)
            (return RT_SQLITE_ERROR))
          (set-field! db stats (sql-stats-empty))
          ;; Rebuild `attached` without slot `idx` (clean RAII drop of removed `RtAttachedDb`)
          (let ([old-att (replace-field! db attached (vec-new #:types (RtAttachedDb)))])
            (var [kept : (Vec RtAttachedDb) (vec-new #:types (RtAttachedDb))])
            (var [tmp-rev : (Vec RtAttachedDb) (vec-new #:types (RtAttachedDb))])
            (var [rem : (Vec RtAttachedDb) old-att])
            (let ([n (vec-len rem)] [iu (zext u64 idx)])
              (loop ([pos : u64 n]) #:invariant (<= pos n)
                (when (> pos 0)
                  (let ([cur (- pos 1)])
                    (match (vec-pop! rem)
                      [(VecSome adb)
                       (if (= cur iu)
                           (with-view ([sh adb -> sdb]) (rt-sdb-release! (shared-clone sh)))
                           (vec-push! tmp-rev adb))]
                      [(VecNone) (void)])
                    (recur cur))))
              (loop ()
                (match (vec-pop! tmp-rev)
                  [(VecSome adb) (vec-push! kept adb) (recur)]
                  [(VecNone) (void)])))
            (set-field! db attached kept))
          RT_SQLITE_OK)))))

;; ============================================================================
;; 6. 0-Unsafe DDL Token Arena & `rt-stage-schema-change!` / `rt-exec-ddl-on-tx!`
;; ============================================================================

(define-union DdlCatSlot
  (DdlCatEmpty)
  (DdlCatShared [sh : (Shared RtCatalogSnap)])
  (DdlCatOwned  [ob : (OptionalBox RtCatalogSnap)]))

(define-union DdlTmSlot
  (DdlTmEmpty)
  (DdlTmShared [sh : (Shared RtTableMeta)])
  (DdlTmOwned  [ob : (OptionalBox RtTableMeta)]))

(define-view (ddl-cat-ref-view [cats : (Ref (Vec DdlCatSlot))] [tok : u64]
                               [emp : (Ref RtCatalogSnap)])
  -> ([c : (Ref RtCatalogSnap)] [ok : bool])
  (if (= tok 0)
      (yield emp #f)
      (let-view ([(cs cn) (vec-slice cats)])
        (let ([idx (- tok 1)])
          (if (>= idx cn)
              (yield emp #f)
              (let-view ([sl (slice-at cs idx)])
                (match sl
                  [(DdlCatShared sh) (let-view ([c (shared-deref sh)]) (yield c #t))]
                  [(DdlCatOwned ob)
                   (let-view ([(os on) (optional-box-view ob)])
                     (if (> on 0) (let-view ([c (slice-at os 0)]) (yield c #t)) (yield emp #f)))]
                  [(DdlCatEmpty) (yield emp #f)])))))))

(define-view (ddl-cat-mut-view [cats : (Mut (Vec DdlCatSlot))] [tok : u64]
                               [emp : (Mut RtCatalogSnap)])
  -> ([c : (Mut RtCatalogSnap)] [ok : bool])
  (if (= tok 0)
      (yield emp #f)
      (let-view #:mut ([(cs cn) (vec-mut-slice cats)])
        (let ([idx (- tok 1)])
          (if (>= idx cn)
              (yield emp #f)
              (let-view #:mut ([sl (slice-at cs idx)])
                (match sl
                  [(DdlCatOwned ob)
                   (let-view #:mut ([(os on) (optional-box-mut-view ob)])
                     (if (> on 0) (let-view #:mut ([c (slice-at os 0)]) (yield c #t)) (yield emp #f)))]
                  [(DdlCatShared _) (yield emp #f)]
                  [(DdlCatEmpty) (yield emp #f)])))))))

(define-view (ddl-tm-ref-view [tms : (Ref (Vec DdlTmSlot))] [tok : u64]
                              [emp : (Ref RtTableMeta)])
  -> ([t : (Ref RtTableMeta)] [ok : bool])
  (if (= tok 0)
      (yield emp #f)
      (let-view ([(ts tn) (vec-slice tms)])
        (let ([idx (- tok 1)])
          (if (>= idx tn)
              (yield emp #f)
              (let-view ([sl (slice-at ts idx)])
                (match sl
                  [(DdlTmShared sh) (let-view ([t (shared-deref sh)]) (yield t #t))]
                  [(DdlTmOwned ob)
                   (let-view ([(os on) (optional-box-view ob)])
                     (if (> on 0) (let-view ([t (slice-at os 0)]) (yield t #t)) (yield emp #f)))]
                  [(DdlTmEmpty) (yield emp #f)])))))))

(define-fn (rt-empty-table-meta) -> RtTableMeta
  (RtTableMeta -1 -1 (rt-empty-sql-table)))

(define-fn (rt-ddl-report-missing-coll! [dbh : u64] [t : (Ref SqlTable)] [ci : i32]) -> i32
  (when (or (< ci 0) (= dbh 0)) (return RT_SQLITE_ERROR))
  (let ([u (zext u64 ci)])
    (with-view ([tcols t -> cols])
      (let-view ([(cs cn) (vec-slice tcols)])
        (when (< u cn)
          (let-view ([cm (slice-at cs u)])
            (var [msg : Bytes (bytes-lit "no such collation sequence: ")])
            (with-view ([cnm cm -> custom-name]) (rt-dml-append-cstr-bytes! msg cnm))
            (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
              (when (> xn 0)
                (let-view #:mut ([db (slice-at xs 0)]) (rt-db-set-error-bytes! db RT_SQLITE_ERROR msg))))))))
    RT_SQLITE_ERROR))

(define-fn (rt-ddl-set-db-err-bytes! [dbh : u64] [code : i32] [msg : (Ref Bytes)]) -> Unit
  (when (!= dbh 0)
    (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
      (when (> xn 0)
        (let-view #:mut ([db (slice-at xs 0)])
          (rt-db-set-error-bytes! db code msg))))))

(define-fn (rt-ddl-set-db-err-slice! [dbh : u64] [code : i32] [s : (Ref (Slice u8 n))] [n : u64]) -> Unit
  (when (!= dbh 0)
    (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
      (when (> xn 0)
        (let-view #:mut ([db (slice-at xs 0)])
          (rt-db-set-error! db code s n))))))

(define-fn (rt-ddl-set-db-err-cstr-buf! [dbh : u64] [code : i32]
                                        [ebuf : (Ref (Slice u8 n))] [n : u64]
                                        [fb : (Ref Bytes)]) -> Unit
  (when (!= dbh 0)
    (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
      (when (> xn 0)
        (let-view #:mut ([db (slice-at xs 0)])
          (rt-dml-err-cstr-buf! db code ebuf n fb))))))

(define-fn (rt-ddl-check-view-foreign! [dbh : u64] [vm : (Ref SqlDefinition)] [own-sc : (Ref Bytes)]) -> i32
  (when (= dbh 0) (return RT_SQLITE_OK))
  (let ([bs-len (with-view ([bs vm -> body-sql]) (rt-bytes-cstr-len bs))])
    (when (= bs-len 0) (return RT_SQLITE_OK))
    (var [bad : Bytes (bytes-empty)])
    (let ([ok (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
                (if (= xn 0)
                    #t
                    (let-view #:mut ([db (slice-at xs 0)])
                      (rt-db-get-ast-arena! db)
                      (with-view #:mut ([ab db -> ast-arena])
                        (let-view #:mut ([(as an) (optional-box-mut-view ab)])
                          (if (= an 0)
                              #t
                              (let-view #:mut ([a (slice-at as 0)])
                                (with-view ([bs vm -> body-sql])
                                  (let-view ([(s sn) (bytes-slice bs)] [(os on) (bytes-slice own-sc)])
                                    (let ([k (min bs-len sn)])
                                      (let-view ([sub (sub-slice s 0 k)])
                                        (let ([root (sql-parse-select! sub k a)])
                                          (sql-view-source! a sub k root os on bad)))))))))))))])
      (when ok (return RT_SQLITE_OK))
      (var [msg : Bytes (bytes-lit "view ")])
      (with-view ([vn vm -> name]) (rt-dml-append-cstr-bytes! msg vn))
      (let ([mid (bytes-lit " cannot reference objects in database ")])
        (let-view ([(ms mn) (bytes-slice mid)]) (bytes-append-slice! msg ms mn)))
      (rt-dml-append-cstr-bytes! msg bad)
      (rt-ddl-set-db-err-bytes! dbh RT_SQLITE_ERROR msg)
      RT_SQLITE_ERROR)))

;; Build a temporary `RtExecEnv` using a snapshot clone of `cats[cat-tok-1]` for DDL row checks / USING / backfill.
(define-fn (rt-copy-enum-defaults-from-table! [src : (Ref SqlTable)] [dst : (Mut SqlTable)]) -> Unit
  (with-view ([ocs src -> cols])
    (let-view ([(oxs on) (vec-slice ocs)])
      (for-index ([ci on])
        (let-view ([cm (slice-at oxs ci)])
          (when (and (field cm has-default)
                     (not (sql-field-dynamic-default? cm))
                     (= (field (field cm default-val) tag) 3)
                     (= (field (field cm default-val) subtype) SUBTYPE_ENUM))
            (let ([dv (with-view ([d cm -> default-val]) (sql-cell-clone d))])
              (sql-table-set-col-default! dst ci dv))))))))

(define-fn (rt-ddl-clone-cat-for-env [cats : (Ref (Vec DdlCatSlot))] [tok : u64]) -> OptCatalogSnap
  (if (= tok 0)
      (CatNone)
      (let-view ([(cs cn) (vec-slice cats)])
        (let ([idx (- tok 1)])
          (if (>= idx cn)
              (CatNone)
              (let-view ([sl (slice-at cs idx)])
                (match sl
                  [(DdlCatShared sh) (CatSome (shared-clone sh))]
                  [(DdlCatOwned ob)
                   (let-view ([(os on) (optional-box-view ob)])
                     (if (> on 0)
                         (let-view ([c (slice-at os 0)])
                           (CatSome (share (rt-catalog-clone c 0))))
                         (CatNone)))]
                  [(DdlCatEmpty) (CatNone)])))))))

;; Stage a single DDL statement onto `tx0` starting from `cur-cat` (0 unsafe).
;; Sets `out-new-cat` to `(CatSome ...)` if a new catalog was produced, or `(CatNone)` on no-op / error.
(define-fn (rt-stage-schema-change! [dbh : u64] [sdb-sh : (Shared RtSharedDb)]
                                    [is-temp-target : bool] [own-sc : (Ref Bytes)]
                                    [st : (Ref SqlStatement)] [tx0 : (Mut TxState)]
                                    [cur-cat : (Shared RtCatalogSnap)]
                                    [in-explicit-tx : bool]
                                    [out-new-cat : (Mut OptCatalogSnap)]) -> i32
  (mut-set! out-new-cat (CatNone))
  (let ([int-p (rt-conn-interrupt-ptr dbh)]
        [emp-cl (sql-collations)]
        [emp-cat (rt-catalog-new-empty)]
        [emp-tm  (rt-empty-table-meta)])
    (var [fk-enabled : bool #f])
    (var [explicit-tx : bool in-explicit-tx])
    (var [defer-fks : bool #f])
    (when (!= dbh 0)
      (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
        (when (> xn 0)
          (let-view ([db (slice-at xs 0)])
            (set! fk-enabled (field db foreign-keys-enabled))
            (set! defer-fks (field db defer-foreign-keys))))))
    (let ([repl-on (let-view ([sdb (shared-deref sdb-sh)])
                     (with-view ([eng sdb -> engine]) (db-engine-repl-active? eng)))])
      ;; Local 1-based token arenas: `cats[0]` is `cur-cat` (token 1).
      (var [cats : (Vec DdlCatSlot) (vec-with-cap #:types (DdlCatSlot) 8)])
      (var [tms  : (Vec DdlTmSlot)  (vec-with-cap #:types (DdlTmSlot) 32)])
      (vec-push! cats (DdlCatShared (shared-clone cur-cat)))
      (var [out-tok : u64 0])
      (let ([rc
             (let-view ([sdb (shared-deref sdb-sh)]
                        [colls (rt-opt-colls-view dbh emp-cl)])
               (with-view ([eng sdb -> engine])
                 (handle
                   (sql-ddl-stage-schema-change! eng tx0 1 st is-temp-target repl-on out-tok)
                   [(DdlSetError code msg n) (rt-ddl-set-db-err-slice! dbh code msg n)]
                   [(DdlCatClone src mc)
                    (var [cloned : (OptionalBox RtCatalogSnap) (box-empty #:types (RtCatalogSnap))])
                    (let-view ([(c ok) (ddl-cat-ref-view cats src emp-cat)])
                      (when ok (set! cloned (box-present (rt-catalog-clone c mc)))))
                    (if (box-empty? cloned)
                        0
                        (begin (vec-push! cats (DdlCatOwned cloned)) (vec-len cats)))]
                   [(DdlCatRelease tok)
                    (when (> tok 0)
                      (let ([idx (- tok 1)])
                        (let-view #:mut ([(cs cn) (vec-mut-slice cats)])
                          (when (< idx cn) (slice-set! cs idx (DdlCatEmpty))))))]
                   [(DdlCatFindTable ctok nm n otid)
                    (mut-set! otid -1)
                    (var [found : OptTableMeta (TmNone)])
                    (let-view ([(c ok) (ddl-cat-ref-view cats ctok emp-cat)])
                      (when ok (set! found (rt-catalog-find-table c nm n))))
                    (match found
                      [(TmNone) 0]
                      [(TmSome tsh)
                       (mut-set! otid (let-view ([t (shared-deref tsh)]) (field t table-id)))
                       (vec-push! tms (DdlTmShared tsh))
                       (vec-len tms)])]
                   [(DdlCatFindView ctok nm n onm)
                    (bytes-clear! onm)
                    (var [vslot : i32 -1])
                    (let-view ([(c ok) (ddl-cat-ref-view cats ctok emp-cat)])
                      (when ok
                        (set! vslot (rt-catalog-find-view-slot c nm n))
                        (when (>= vslot 0)
                          (with-view ([vws c -> views])
                            (with-view ([es vws -> entries])
                              (let-view ([(vs vn) (vec-slice es)])
                                (let ([vu (zext u64 vslot)])
                                  (when (< vu vn)
                                    (let-view ([vsh (slice-at vs vu)] [vd (shared-deref vsh)])
                                      (with-view ([dnm vd -> name]) (rt-dml-append-cstr-bytes! onm dnm)))))))))))
                    (if (>= vslot 0) (+ 1 (zext u64 vslot)) 0)]
                   [(DdlCatFindViewSlot ctok nm n)
                    (let-view ([(c ok) (ddl-cat-ref-view cats ctok emp-cat)])
                      (if ok (rt-catalog-find-view-slot c nm n) -1))]
                   [(DdlCatFindIndex ctok nm n)
                    (let-view ([(c ok) (ddl-cat-ref-view cats ctok emp-cat)])
                      (if ok (rt-catalog-find-index-slot c nm n) -1))]
                   [(DdlCatFindTrigger ctok nm n)
                    (let-view ([(c ok) (ddl-cat-ref-view cats ctok emp-cat)])
                      (if ok (rt-catalog-find-trigger-slot c nm n) -1))]
                   [(DdlCatTableCount ctok)
                    (let-view ([(c ok) (ddl-cat-ref-view cats ctok emp-cat)])
                      (if ok (rt-catalog-table-count c) 0))]
                   [(DdlCatTableAt ctok tid)
                    (var [found : OptTableMeta (TmNone)])
                    (let-view ([(c ok) (ddl-cat-ref-view cats ctok emp-cat)])
                      (when ok (set! found (rt-catalog-table-at c tid))))
                    (match found
                      [(TmNone) 0]
                      [(TmSome tsh) (vec-push! tms (DdlTmShared tsh)) (vec-len tms)])]
                   [(DdlCatSetTable ctok tid tm-tok)
                    (var [tm-opt : OptTableMeta (TmNone)])
                    (when (> tm-tok 0)
                      (let ([tidx (- tm-tok 1)])
                        (let-view #:mut ([(ts tn) (vec-mut-slice tms)])
                          (when (< tidx tn)
                            (var [old-sl : DdlTmSlot (DdlTmEmpty)])
                            (let-view #:mut ([slp (slice-at ts tidx)])
                              (swap! old-sl slp))
                            (match old-sl
                              [(DdlTmShared sh)
                               (set! tm-opt (TmSome (shared-clone sh)))
                               (slice-set! ts tidx (DdlTmShared sh))]
                              [(DdlTmOwned ob)
                               (if (box-empty? ob)
                                   (slice-set! ts tidx (DdlTmEmpty))
                                   (begin
                                     (var [tm-v : RtTableMeta (rt-empty-table-meta)])
                                     (var [ob-m : (OptionalBox RtTableMeta) ob])
                                     (let-view ([(os on) (optional-box-mut-view ob-m)])
                                       (when (> on 0) (let-view #:mut ([v (slice-at os 0)]) (swap! tm-v v))))
                                     (when (and (!= (field (field (field tm-v owner) layout) without-rowid) 0)
                                                (< (field tm-v clustered-idx-id) 0))
                                       (let-view ([(dc-r ok-r) (ddl-cat-ref-view cats ctok emp-cat)])
                                         (when ok-r
                                           (let* ([cid0 (with-view ([idxs dc-r -> indexes] [t tm-v -> owner])
                                                          (sql-table-clustered-idx idxs t))]
                                                  [cid (if (>= cid0 0)
                                                           cid0
                                                           (match (rt-catalog-table-at dc-r tid)
                                                             [(TmSome psh) (let-view ([ptm (shared-deref psh)]) (field ptm clustered-idx-id))]
                                                             [(TmNone) -1]))])
                                             (set-field! tm-v clustered-idx-id cid)))))
                                     (let ([sh (share tm-v)])
                                       (set! tm-opt (TmSome (shared-clone sh)))
                                       (slice-set! ts tidx (DdlTmShared sh)))))]
                              [(DdlTmEmpty) (slice-set! ts tidx (DdlTmEmpty))])))))
                    (var [emp-mut : RtCatalogSnap (rt-catalog-new-empty)])
                    (let-view #:mut ([(dc ok) (ddl-cat-mut-view cats ctok emp-mut)])
                      (when ok (rt-catalog-set-table! dc tid tm-opt)))]
                   [(DdlParseTable ctok tid sq n oerr)
                    (bytes-clear! oerr)
                    (var [ebuf : (Array u8 256) (array-repeat (trunc u8 0) 256)])
                    (var [parsed : (OptionalBox RtTableMeta) (box-empty #:types (RtTableMeta))])
                    (let-view ([(c ok) (ddl-cat-ref-view cats ctok emp-cat)])
                      (with-view ([ens c -> enums])
                        (let-view #:mut ([es (array-slice ebuf)])
                          (set! parsed (rt-parse-table-schema-cat tid sq n ens ok es 256)))))
                    (if (box-empty? parsed)
                        (begin
                          (loop ([k : u64 0]) #:invariant (<= k 256)
                            (when (< k 256)
                              (let ([ch (array-ref ebuf k)])
                                (when (!= ch 0) (bytes-push! oerr ch) (recur (+! k 1))))))
                          0)
                        (begin (vec-push! tms (DdlTmOwned parsed)) (vec-len tms)))]
                   [(DdlReleaseTable tm-tok)
                    (when (> tm-tok 0)
                      (let ([idx (- tm-tok 1)])
                        (let-view #:mut ([(ts tn) (vec-mut-slice tms)])
                          (when (< idx tn) (slice-set! ts idx (DdlTmEmpty))))))]
                   [(DdlSetTableId tm-tok tid)
                    (when (> tm-tok 0)
                      (let ([idx (- tm-tok 1)])
                        (let-view #:mut ([(ts tn) (vec-mut-slice tms)])
                          (when (< idx tn)
                            (let-view #:mut ([sl (slice-at ts idx)])
                              (match sl
                                [(DdlTmOwned ob)
                                 (let-view #:mut ([(os on) (optional-box-mut-view ob)])
                                   (when (> on 0)
                                     (let-view #:mut ([tm (slice-at os 0)])
                                       (set-field! tm table-id tid))))]
                                [(DdlTmShared _) (void)]
                                [(DdlTmEmpty) (void)]))))))]
                   [(DdlTempFindTable nm n)
                    (if (= dbh 0)
                        #f
                        (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
                          (and (> xn 0)
                               (let-view #:mut ([db (slice-at xs 0)])
                                 (let ([mcat (rt-db-get-catalog! db)])
                                   (let-view ([mc (shared-deref mcat)])
                                     (rt-opt-tm-some? (rt-catalog-find-table mc nm n))))))))]
                   [(DdlTempFindView nm n)
                    (if (= dbh 0)
                        #f
                        (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
                          (and (> xn 0)
                               (let-view #:mut ([db (slice-at xs 0)])
                                 (let ([mcat (rt-db-get-catalog! db)])
                                   (let-view ([mc (shared-deref mcat)])
                                     (>= (rt-catalog-find-view-slot mc nm n) 0)))))))]
                   [(DdlTmInfo tm-tok out)
                    (let-view ([(tm ok) (ddl-tm-ref-view tms tm-tok emp-tm)])
                      (when ok (with-view ([t tm -> owner]) (sql-ddl-tm-info! t out))))]
                   [(DdlTmFindCol tm-tok nm n)
                    (let-view ([(tm ok) (ddl-tm-ref-view tms tm-tok emp-tm)])
                      (if ok (with-view ([t tm -> owner]) (sql-table-column t nm n)) -1))]
                   [(DdlTmColMeta tm-tok ci og opk onm)
                    (bytes-clear! onm)
                    (when (>= ci 0)
                      (let-view ([(tm ok) (ddl-tm-ref-view tms tm-tok emp-tm)])
                        (when ok
                          (with-view ([t tm -> owner])
                            (with-view ([tcols t -> cols])
                              (let-view ([(cs cn) (vec-slice tcols)])
                                (let ([u (zext u64 ci)])
                                  (when (< u cn)
                                    (let-view ([cm (slice-at cs u)])
                                      (mut-set! og (field cm gen-kind))
                                      (mut-set! opk (field cm is-pk))
                                      (with-view ([cnm cm -> name]) (rt-dml-append-cstr-bytes! onm cnm)))))))))))]
                   [(DdlTmColUniqDiff t1 t2)
                    (let-view ([(m1 ok1) (ddl-tm-ref-view tms t1 emp-tm)]
                               [(m2 ok2) (ddl-tm-ref-view tms t2 emp-tm)])
                      (if (and ok1 ok2)
                          (with-view ([r1 m1 -> owner] [r2 m2 -> owner])
                            (sql-ddl-cols-uniq-diff? r1 r2))
                          #f))]
                   [(DdlBackfillVirtualCol tx ctok ot-tok nt-tok)
                    (let-view ([(otm ok1) (ddl-tm-ref-view tms ot-tok emp-tm)]
                               [(ntm ok2) (ddl-tm-ref-view tms nt-tok emp-tm)])
                      (if (or (not ok1) (not ok2))
                          RT_SQLITE_ERROR
                          (let ([ecat (rt-ddl-clone-cat-for-env cats ctok)]
                                [ep (share (vec-new #:types (SqlResultCell)))])
                            (var [env : RtExecEnv (rt-exec-env-new dbh (SdbSome (shared-clone sdb-sh)) ecat RT_TX_SRC_NONE ep)])
                            (set-field! env exec-id (rt-alloc-scope-id))
                            (with-view ([ot otm -> owner] [nt ntm -> owner])
                              (let ([brc (handle
                                           (sql-dml-backfill-virtual-col! eng tx ot (zext u32 (field otm table-id))
                                                                          nt nt-tok (zext u32 (field ntm table-id)))
                                           [(DmlSetError code msg n) (rt-exec-set-error-slice! env code msg n)]
                                           [(DmlCheckPageErr) (if (rt-exec-check-page-err! env) (field env err) RT_SQLITE_OK)]
                                           [(DmlCheckInterrupt) (rt-env-check-interrupt! env)]
                                           [(DmlCoerceRichCol _tok ci iv ov eb) (rt-dml-coerce-rich-col! env nt ci iv ov eb)]
                                           [(DmlEvalDefaultExpr _tx ex ov)
                                            (let ([ec (vec-new #:types (SqlResultColumn))] [er (vec-new #:types (SqlResultCell))])
                                              (let-view ([(ecs ecn) (vec-slice ec)] [(ers ern) (vec-slice er)])
                                                (rt-dml-eval-owned! env ex #f ecs ecn #f ers ern 0 #f ov)))]
                                           [(DmlEvalGenExpr _tx _tok ex vw hrid ov)
                                            (rt-dml-eval-gen-expr-view! env nt ex vw hrid ov)]
                                           [(DmlEvalTableChecks _tx _tok vw cm)
                                            (rt-eval-table-checks-view! env nt vw cm)]
                                           [(DmlSetLastInsertRowid rid) (rt-dml-set-last-insert-rowid! dbh rid)])])
                                (when (!= brc RT_SQLITE_OK)
                                  (with-view ([em env -> errmsg])
                                    (when (> (bytes-len em) 0) (rt-ddl-set-db-err-bytes! dbh brc em))))
                                brc)))))]
                   [(DdlBridgeCreateTable tx ctok tm-tok repl out-tid)
                    (var [emp-mut : RtCatalogSnap (rt-catalog-new-empty)])
                    (let ([tid
                           (let-view ([(tm ok-t) (ddl-tm-ref-view tms tm-tok emp-tm)])
                             (let-view #:mut ([(dc ok-c) (ddl-cat-mut-view cats ctok emp-mut)])
                               (if (or (not ok-t) (not ok-c))
                                   -2
                                   (with-view ([t tm -> owner])
                                     (with-view #:mut ([idxs dc -> indexes])
                                       (sql-ddl-create! eng tx t idxs))))))])
                      (if (< tid 0)
                          (let ([erc (if (= tid -2) RT_SQLITE_ERROR RT_SQLITE_FULL)])
                            (var [msg : Bytes (bytes-lit "failed to create table ")])
                            (let-view ([(tm ok-t) (ddl-tm-ref-view tms tm-tok emp-tm)])
                              (when ok-t (with-view ([t tm -> owner]) (with-view ([tn t -> name]) (rt-dml-append-cstr-bytes! msg tn)))))
                            (let ([sf (bytes-lit " or its indexes")])
                              (let-view ([(s n) (bytes-slice sf)]) (bytes-append-slice! msg s n)))
                            (rt-ddl-set-db-err-bytes! dbh erc msg)
                            (when (> tm-tok 0)
                              (let ([idx (- tm-tok 1)])
                                (let-view #:mut ([(ts tn) (vec-mut-slice tms)])
                                  (when (< idx tn) (slice-set! ts idx (DdlTmEmpty))))))
                            erc)
                          (begin
                            ;; Set table-id on owned tm, move into Shared, install into `dc`
                            (var [tm-opt : OptTableMeta (TmNone)])
                            (when (> tm-tok 0)
                              (let ([tidx (- tm-tok 1)])
                                (let-view #:mut ([(ts tn) (vec-mut-slice tms)])
                                  (when (< tidx tn)
                                    (var [old-sl : DdlTmSlot (DdlTmEmpty)])
                                    (let-view #:mut ([slp (slice-at ts tidx)])
                                      (swap! old-sl slp))
                                    (match old-sl
                                      [(DdlTmOwned ob)
                                       (if (box-empty? ob)
                                           (slice-set! ts tidx (DdlTmEmpty))
                                           (begin
                                             (var [tm-m : RtTableMeta (rt-empty-table-meta)])
                                             (var [ob-m : (OptionalBox RtTableMeta) ob])
                                             (let-view ([(os on) (optional-box-mut-view ob-m)])
                                               (when (> on 0) (let-view #:mut ([v (slice-at os 0)]) (swap! tm-m v))))
                                             (set-field! tm-m table-id tid)
                                             (when (and (!= (field (field (field tm-m owner) layout) without-rowid) 0)
                                                        (< (field tm-m clustered-idx-id) 0))
                                               (let-view ([(dc-r ok-r) (ddl-cat-ref-view cats ctok emp-cat)])
                                                 (when ok-r
                                                   (let ([cid (with-view ([idxs dc-r -> indexes] [t tm-m -> owner])
                                                                (sql-table-clustered-idx idxs t))])
                                                     (set-field! tm-m clustered-idx-id cid)))))
                                             (let ([sh (share tm-m)])
                                               (set! tm-opt (TmSome (shared-clone sh)))
                                               (slice-set! ts tidx (DdlTmShared sh)))))]
                                      [(DdlTmShared sh)
                                       (set! tm-opt (TmSome (shared-clone sh)))
                                       (slice-set! ts tidx (DdlTmShared sh))]
                                      [(DdlTmEmpty) (slice-set! ts tidx (DdlTmEmpty))])))))
                            (let-view #:mut ([(dc ok-c) (ddl-cat-mut-view cats ctok emp-mut)])
                              (when ok-c (rt-catalog-set-table! dc tid tm-opt)))
                            (mut-set! out-tid tid)
                            (when repl
                              (let-view ([(tm ok-t) (ddl-tm-ref-view tms tm-tok emp-tm)])
                                (when ok-t
                                  (with-view ([t tm -> owner])
                                    (sql-repl-stage-ddl-create-table! tx t (zext u32 tid))))))
                            RT_SQLITE_OK)))]
                   [(DdlBridgeUpdateTable tx tid tm-tok)
                    (let-view ([(tm ok) (ddl-tm-ref-view tms tm-tok emp-tm)])
                      (if ok (with-view ([t tm -> owner]) (sql-ddl-update! tx tid t)) #f))]
                   [(DdlBridgeDropTable tx ctok tm-tok tid seq-tid repl)
                    (var [emp-mut : RtCatalogSnap (rt-catalog-new-empty)])
                    (let-view ([(tm ok-t) (ddl-tm-ref-view tms tm-tok emp-tm)])
                      (let-view #:mut ([(dc ok-c) (ddl-cat-mut-view cats ctok emp-mut)])
                        (if (or (not ok-t) (not ok-c))
                            #f
                            (with-view ([t tm -> owner])
                              (let ([ok (with-view #:mut ([idxs dc -> indexes] [trigs dc -> triggers])
                                          (let* ([prev-supp (tx-set-repl-suppress! tx #t)]
                                                 [res (sql-ddl-drop! tx t idxs trigs seq-tid)])
                                            (ignore (tx-set-repl-suppress! tx prev-supp))
                                            res))])
                                (when ok
                                  (rt-catalog-set-table! dc (trunc i32 tid) (TmNone))
                                  (when repl
                                    (with-view ([tn t -> name])
                                      (let ([tl (rt-bytes-cstr-len tn)])
                                        (let-view ([(ts2 tn2) (bytes-slice tn)])
                                          (let ([tk (min tl tn2)])
                                            (let-view ([sub (sub-slice ts2 0 tk)])
                                              (sql-repl-stage-ddl-drop-table! tx tid sub tk))))))))
                                ok)))))]
                   [(DdlBridgeDropTableFk tx cur-c tm-tok tid)
                    (if (not fk-enabled)
                        RT_SQLITE_OK
                        (let-view ([(etm-m ok-e) (ddl-tm-ref-view tms tm-tok emp-tm)]
                                   [(cc ok-c) (ddl-cat-ref-view cats cur-c emp-cat)])
                          (if (or (not ok-e) (not ok-c))
                              RT_SQLITE_OK
                              (with-view ([etm etm-m -> owner])
                                (let ([nt (rt-catalog-table-count cc)])
                                  (var [fk-rc : i32 RT_SQLITE_OK])
                                  (loop ([ti : i32 0])
                                    (when (and (= fk-rc RT_SQLITE_OK) (< ti nt))
                                      (when (!= (zext u32 ti) tid)
                                        (match (rt-catalog-table-at cc ti)
                                          [(TmNone) (void)]
                                          [(TmSome ctsh)
                                           (let-view ([ctm-m (shared-deref ctsh)])
                                             (with-view ([ctm ctm-m -> owner])
                                               (when (> (field (field ctm layout) n-fks) 0)
                                                 (var [deferred : bool #f])
                                                 (set! fk-rc
                                                   (handle
                                                     (sql-schema-check-drop! tx (zext u32 ti) ctm etm explicit-tx defer-fks deferred)
                                                     [(WriteInterrupted) (sqlite-interrupted? int-p)]))
                                                 (when deferred (rt-db-set-has-deferred-fk! dbh))
                                                 (when (!= fk-rc RT_SQLITE_OK)
                                                   (let ([perr (sqlite_io_take_page_err)])
                                                     (if (!= perr 0)
                                                         (begin
                                                           (set! fk-rc (rt-page-err-to-rc perr))
                                                           (rt-ddl-set-db-err-bytes! dbh fk-rc (rt-page-err-to-msg perr)))
                                                         (rt-ddl-set-db-err-bytes! dbh fk-rc
                                                           (cond [(= fk-rc RT_SQLITE_CONSTRAINT_FOREIGNKEY) (bytes-lit "FOREIGN KEY constraint failed")]
                                                                 [(= fk-rc RT_SQLITE_CORRUPT) (bytes-lit "corrupt record")]
                                                                 [(= fk-rc RT_SQLITE_INTERRUPT) (bytes-lit "interrupted")]
                                                                 [else (bytes-lit "table scan error")]))))))))]))
                                      (recur (+ ti 1))))
                                  fk-rc)))))]
                   [(DdlBridgeMissingColl tm-tok start)
                    (let-view ([(tm ok) (ddl-tm-ref-view tms tm-tok emp-tm)])
                      (if (not ok)
                          RT_SQLITE_OK
                          (with-view ([t tm -> owner])
                            (let ([m (sql-missing-collation colls t start)])
                              (if (>= m 0) (rt-ddl-report-missing-coll! dbh t m) RT_SQLITE_OK)))))]
                   [(DdlBridgeAddCheck tx t1-tok t2-tok tid why)
                    (let-view ([(m1 ok1) (ddl-tm-ref-view tms t1-tok emp-tm)]
                               [(m2 ok2) (ddl-tm-ref-view tms t2-tok emp-tm)])
                      (if (and ok1 ok2)
                          (with-view ([t1 m1 -> owner] [t2 m2 -> owner])
                            (sql-add-check! tx tid t1 t2 why))
                          -1))]
                   [(DdlBridgeAddSource tm-tok cs cn out)
                    (let-view ([(tm ok) (ddl-tm-ref-view tms tm-tok emp-tm)])
                      (if ok (with-view ([t tm -> owner]) (sql-add-source! t cs cn out)) #f))]
                   [(DdlBridgeSchemaCopy tx old-tid new-tid ntm-tok nc-tok)
                    (let-view ([(tm ok-t) (ddl-tm-ref-view tms ntm-tok emp-tm)]
                               [(nc ok-c) (ddl-cat-ref-view cats nc-tok emp-cat)])
                      (if (or (not ok-t) (not ok-c))
                          RT_SQLITE_ERROR
                          (with-view ([t tm -> owner] [idxs nc -> indexes])
                            (let* ([prev-supp (tx-set-repl-suppress! tx #t)]
                                   [crc (sql-schema-copy! eng tx old-tid new-tid t idxs)])
                              (ignore (tx-set-repl-suppress! tx prev-supp))
                              crc))))]
                   [(DdlBridgeAlterDeps tx ot-tok nt-tok tid col sc-tok dc-tok ocs ocn nns nnn)
                    ;; Clone `src-cat` indexes/triggers first so we can borrow `dc` mutably without aliasing `cats`!
                    (var [sidxs : SqlIndexes (sql-schema-indexes-new)])
                    (var [strigs : SqlDefinitions (sql-definitions-new)])
                    (let-view ([(sc ok-s) (ddl-cat-ref-view cats sc-tok emp-cat)])
                      (when ok-s
                        (with-view ([six sc -> indexes] [str sc -> triggers])
                          (sql-schema-indexes-copy! sidxs six)
                          (sql-definitions-copy! strigs str))))
                    (var [emp-mut : RtCatalogSnap (rt-catalog-new-empty)])
                    (let-view ([(otm ok1) (ddl-tm-ref-view tms ot-tok emp-tm)]
                               [(ntm ok2) (ddl-tm-ref-view tms nt-tok emp-tm)])
                      (let-view #:mut ([(dc ok-d) (ddl-cat-mut-view cats dc-tok emp-mut)])
                        (if (or (not ok1) (not ok2) (not ok-d))
                            RT_SQLITE_ERROR
                            (with-view ([ot otm -> owner] [nt ntm -> owner])
                              (with-view #:mut ([didxs dc -> indexes] [dtrigs dc -> triggers])
                                (var [ebuf : (Array u8 256) (array-repeat (trunc u8 0) 256)])
                                (let ([arc (let-view #:mut ([es (array-slice ebuf)])
                                             (handle
                                               (sql-alter-dependencies! eng tx ot nt tid col sidxs strigs didxs dtrigs colls es 256)
                                               [(WriteInterrupted) (sqlite-interrupted? int-p)]
                                               [(SqlCollate a ao an b bo bn cl) (rt-custom-collate-bytes a ao an b bo bn cl)]))])
                                  (cond
                                    [(< arc 0) (rt-ddl-report-missing-coll! dbh nt (- -1 arc))]
                                    [(!= arc 0)
                                     (let-view ([es (array-slice ebuf)])
                                       (rt-ddl-set-db-err-cstr-buf! dbh arc es 256 (bytes-lit "failed to rebuild dependencies during RENAME")))
                                     arc]
                                    [else
                                     (handle
                                       (sql-ddl-rename-non-btree-indexes! tx sidxs didxs ot nt-tok nt col ocs ocn nns nnn)
                                       [(DdlSetError code msg mn) (rt-ddl-set-db-err-slice! dbh code msg mn)]
                                       [(DdlStagePopIndex tx2 _ttok im)
                                        (handle
                                          (rt-stage-populated-index! eng tx2 tid nt im colls)
                                          [(WriteInterrupted) (sqlite-interrupted? int-p)]
                                          [(SqlCollate a ao an b bo bn cl) (rt-custom-collate-bytes a ao an b bo bn cl)])])])))))))]
                   [(DdlBridgeCreateIndex tx nc-tok tm-tok tid rs rn repl)
                    (var [emp-mut : RtCatalogSnap (rt-catalog-new-empty)])
                    (let-view ([(tm ok-t) (ddl-tm-ref-view tms tm-tok emp-tm)])
                      (let-view #:mut ([(dc ok-c) (ddl-cat-mut-view cats nc-tok emp-mut)])
                        (if (or (not ok-t) (not ok-c))
                            RT_SQLITE_ERROR
                            (with-view ([t tm -> owner])
                              (with-view #:mut ([idxs dc -> indexes])
                                (var [ebuf : (Array u8 256) (array-repeat (trunc u8 0) 256)])
                                (var [im : SqlIndex (let-view #:mut ([es (array-slice ebuf)]) (sql-index-parse rs rn es 256))])
                                (if (= (field im ncols) 0)
                                    (begin
                                      (let-view ([es (array-slice ebuf)])
                                        (rt-ddl-set-db-err-cstr-buf! dbh RT_SQLITE_ERROR es 256 (bytes-lit "invalid CREATE INDEX")))
                                      RT_SQLITE_ERROR)
                                    (begin
                                      (var [mcol : (Array u8 128) (array-repeat (trunc u8 0) 128)])
                                      (if (not (let-view #:mut ([ms (array-slice mcol)]) (sql-index-bind! im t ms 128)))
                                          (begin
                                            (var [msg : Bytes (bytes-lit "no such column: ")])
                                            (loop ([k : u64 0]) #:invariant (<= k 128)
                                              (when (< k 128)
                                                (let ([ch (array-ref mcol k)])
                                                  (when (!= ch 0) (bytes-push! msg ch) (recur (+! k 1))))))
                                            (rt-ddl-set-db-err-bytes! dbh RT_SQLITE_ERROR msg)
                                            RT_SQLITE_ERROR)
                                          (if (and (!= (field (field t layout) without-rowid) 0) (!= (field im index-kind) 0))
                                              (begin
                                                (rt-ddl-set-db-err-bytes! dbh RT_SQLITE_ERROR
                                                  (bytes-lit "FTS/vector indexes are not supported on WITHOUT ROWID tables"))
                                                RT_SQLITE_ERROR)
                                              (let ([prc (handle
                                                           (rt-stage-populated-index! eng tx tid t im colls)
                                                           [(WriteInterrupted) (sqlite-interrupted? int-p)]
                                                           [(SqlCollate a ao an b bo bn cl) (rt-custom-collate-bytes a ao an b bo bn cl)])])
                                                (cond
                                                  [(< prc 0) (rt-ddl-report-missing-coll! dbh t (- -1 prc))]
                                                  [(!= prc 0)
                                                   (if (= (bitand prc #xFF) RT_SQLITE_CONSTRAINT)
                                                       (if (or (= (field im index-kind) 2) (= (field im index-kind) 3))
                                                           (rt-ddl-set-db-err-bytes! dbh RT_SQLITE_CONSTRAINT
                                                             (bytes-lit "vector dimension or format mismatch"))
                                                           (begin
                                                             (var [ucols : (Array u8 512) (array-repeat (trunc u8 0) 512)])
                                                             (let-view #:mut ([us (array-slice ucols)]) (sql-unique-columns! im t us 512))
                                                             (var [msg : Bytes (bytes-lit "UNIQUE constraint failed: ")])
                                                             (loop ([k : u64 0]) #:invariant (<= k 512)
                                                               (when (< k 512)
                                                                 (let ([ch (array-ref ucols k)])
                                                                   (when (!= ch 0) (bytes-push! msg ch) (recur (+! k 1))))))
                                                             (rt-ddl-set-db-err-bytes! dbh RT_SQLITE_CONSTRAINT_UNIQUE msg)))
                                                       (begin
                                                         (var [msg : Bytes (bytes-lit "failed to populate index ")])
                                                         (with-view ([inm im -> name]) (rt-dml-append-cstr-bytes! msg inm))
                                                         (rt-ddl-set-db-err-bytes! dbh prc msg)))
                                                   prc]
                                                  [else
                                                   (when repl (sql-repl-stage-ddl-create-index! tx tid im))
                                                   (sql-index-put! idxs im)
                                                   RT_SQLITE_OK])))))))))))]
                   [(DdlBridgeDropIndex tx sc-tok dc-tok slot repl)
                    (if (< slot 0)
                        RT_SQLITE_ERROR
                        (begin
                          (var [im-sh : (OptionalBox (Shared SqlIndex)) (box-empty #:types ((Shared SqlIndex)))])
                          (var [ptid : i32 -1])
                          (let-view ([(sc ok-s) (ddl-cat-ref-view cats sc-tok emp-cat)])
                            (when ok-s
                              (with-view ([six sc -> indexes])
                                (with-view ([ies six -> entries])
                                  (let-view ([(ixs nix) (vec-slice ies)])
                                    (let ([su (zext u64 slot)])
                                      (when (< su nix)
                                        (let-view ([sh (slice-at ixs su)])
                                          (set! im-sh (box-present (shared-clone sh)))
                                          (let-view ([im (shared-deref sh)])
                                            (with-view ([tnm im -> tbl-name])
                                              (let ([tl (rt-bytes-cstr-len tnm)])
                                                (let-view ([(ts2 tbn) (bytes-slice tnm)])
                                                  (let ([ttk (min tl tbn)])
                                                    (let-view ([tsub (sub-slice ts2 0 ttk)])
                                                      (set! ptid (rt-catalog-find-table-id sc tsub ttk))))))))))))))))
                          (let-view ([(ims imn) (optional-box-view im-sh)])
                            (if (= imn 0)
                                RT_SQLITE_ERROR
                                (let-view ([sh (slice-at ims 0)] [im (shared-deref sh)])
                                  (if (field im is-autoindex)
                                      (begin
                                        (rt-ddl-set-db-err-bytes! dbh RT_SQLITE_ERROR
                                          (bytes-lit "index associated with UNIQUE or PRIMARY KEY constraint cannot be dropped"))
                                        RT_SQLITE_ERROR)
                                      (begin
                                        (var [emp-mut : RtCatalogSnap (rt-catalog-new-empty)])
                                        (let ([ok-d (let-view #:mut ([(dc ok-c) (ddl-cat-mut-view cats dc-tok emp-mut)])
                                                      (and ok-c
                                                           (with-view #:mut ([didxs dc -> indexes])
                                                             (sql-ddl-drop-index! tx didxs im))))])
                                          (if (not ok-d)
                                              (begin
                                                (rt-ddl-set-db-err-bytes! dbh RT_SQLITE_FULL (bytes-lit "failed to stage DROP INDEX"))
                                                RT_SQLITE_FULL)
                                              (begin
                                                (when repl
                                                  (with-view ([inm im -> name] [tnm im -> tbl-name])
                                                    (let ([il (rt-bytes-cstr-len inm)] [tl (rt-bytes-cstr-len tnm)])
                                                      (let-view ([(is2 ibn) (bytes-slice inm)] [(ts2 tbn) (bytes-slice tnm)])
                                                        (let ([itk (min il ibn)] [ttk (min tl tbn)])
                                                          (let-view ([isub (sub-slice is2 0 itk)] [tsub (sub-slice ts2 0 ttk)])
                                                            (sql-repl-stage-ddl-drop-index! tx
                                                              (if (>= ptid 0) (zext u32 ptid) 0) isub itk tsub ttk)))))))
                                                RT_SQLITE_OK))))))))))]
                   [(DdlBridgePutDef tx nc-tok is-view check-foreign rs rn repl)
                    (var [ebuf : (Array u8 256) (array-repeat (trunc u8 0) 256)])
                    (var [def : SqlDefinition (let-view #:mut ([es (array-slice ebuf)])
                                                (sql-parse-definition rs rn is-view es 256))])
                    (if (= (with-view ([nm def -> name]) (bytes-len nm)) 0)
                        (begin
                          (let-view ([es (array-slice ebuf)])
                            (rt-ddl-set-db-err-cstr-buf! dbh RT_SQLITE_ERROR es 256
                              (if is-view (bytes-lit "invalid CREATE VIEW") (bytes-lit "invalid CREATE TRIGGER"))))
                          RT_SQLITE_ERROR)
                        (let ([frc (if (and is-view check-foreign)
                                       (rt-ddl-check-view-foreign! dbh def own-sc)
                                       RT_SQLITE_OK)])
                          (if (!= frc RT_SQLITE_OK)
                              frc
                              (begin
                                (var [dname : Bytes (bytes-empty)])
                                (with-view ([nm def -> name]) (rt-dml-append-cstr-bytes! dname nm))
                                (var [emp-mut : RtCatalogSnap (rt-catalog-new-empty)])
                                (let-view #:mut ([(dc ok-c) (ddl-cat-mut-view cats nc-tok emp-mut)])
                                  (if (not ok-c)
                                      RT_SQLITE_ERROR
                                      (let ([prc (if is-view
                                                     (with-view #:mut ([vws dc -> views]) (sql-ddl-put-definition! eng tx vws def))
                                                     (with-view #:mut ([trs dc -> triggers]) (sql-ddl-put-definition! eng tx trs def)))])
                                        (if (!= prc RT_SQLITE_OK)
                                            (begin
                                              (rt-ddl-set-db-err-bytes! dbh prc
                                                (if is-view (bytes-lit "failed to stage CREATE VIEW") (bytes-lit "failed to stage CREATE TRIGGER")))
                                              prc)
                                            (begin
                                              (when repl
                                                (if is-view
                                                    (with-view ([defs dc -> views])
                                                      (let ([slot (let-view ([(ns nn) (bytes-slice dname)]) (sql-definition-find defs ns nn))])
                                                        (when (>= slot 0)
                                                          (with-view ([ents defs -> entries])
                                                            (let-view ([(exs enx) (vec-slice ents)])
                                                              (let ([su (zext u64 slot)])
                                                                (when (< su enx)
                                                                  (let-view ([sh (slice-at exs su)] [stored (shared-deref sh)])
                                                                    (sql-repl-stage-ddl-create-view! tx stored)))))))))
                                                    (with-view ([defs dc -> triggers])
                                                      (let ([slot (let-view ([(ns nn) (bytes-slice dname)]) (sql-definition-find defs ns nn))])
                                                        (when (>= slot 0)
                                                          (with-view ([ents defs -> entries])
                                                            (let-view ([(exs enx) (vec-slice ents)])
                                                              (let ([su (zext u64 slot)])
                                                                (when (< su enx)
                                                                  (let-view ([sh (slice-at exs su)] [stored (shared-deref sh)])
                                                                    (sql-repl-stage-ddl-create-trigger! tx stored)))))))))))
                                              RT_SQLITE_OK)))))))))]
                   [(DdlBridgeDropDef tx sc-tok dc-tok is-view slot repl)
                    (if (< slot 0)
                        RT_SQLITE_ERROR
                        (begin
                          (var [def-sh : (OptionalBox (Shared SqlDefinition)) (box-empty #:types ((Shared SqlDefinition)))])
                          (let-view ([(sc ok-s) (ddl-cat-ref-view cats sc-tok emp-cat)])
                            (when ok-s
                              (if is-view
                                  (with-view ([sdefs sc -> views])
                                    (with-view ([ents sdefs -> entries])
                                      (let-view ([(exs enx) (vec-slice ents)])
                                        (let ([su (zext u64 slot)])
                                          (when (< su enx) (let-view ([sh (slice-at exs su)]) (set! def-sh (box-present (shared-clone sh)))))))))
                                  (with-view ([sdefs sc -> triggers])
                                    (with-view ([ents sdefs -> entries])
                                      (let-view ([(exs enx) (vec-slice ents)])
                                        (let ([su (zext u64 slot)])
                                          (when (< su enx) (let-view ([sh (slice-at exs su)]) (set! def-sh (box-present (shared-clone sh))))))))))))
                          (let-view ([(ds dn) (optional-box-view def-sh)])
                            (if (= dn 0)
                                RT_SQLITE_ERROR
                                (let-view ([sh (slice-at ds 0)] [ex (shared-deref sh)])
                                  (var [emp-mut : RtCatalogSnap (rt-catalog-new-empty)])
                                  (let ([ok-d (let-view #:mut ([(dc ok-c) (ddl-cat-mut-view cats dc-tok emp-mut)])
                                                (and ok-c
                                                     (if is-view
                                                         (with-view #:mut ([ddefs dc -> views]) (sql-ddl-drop-definition! tx ddefs ex))
                                                         (with-view #:mut ([ddefs dc -> triggers]) (sql-ddl-drop-definition! tx ddefs ex)))))])
                                    (if (not ok-d)
                                        (begin
                                          (rt-ddl-set-db-err-bytes! dbh RT_SQLITE_FULL
                                            (if is-view (bytes-lit "failed to stage DROP VIEW") (bytes-lit "failed to stage DROP TRIGGER")))
                                          RT_SQLITE_FULL)
                                        (begin
                                          (when repl
                                            (with-view ([nm ex -> name] [tnm ex -> tbl-name])
                                              (let ([nl (rt-bytes-cstr-len nm)] [tl (rt-bytes-cstr-len tnm)])
                                                (let-view ([(ns nb) (bytes-slice nm)] [(ts tb) (bytes-slice tnm)])
                                                  (let ([ntk (min nl nb)] [ttk (min tl tb)])
                                                    (let-view ([nsub (sub-slice ns 0 ntk)] [tsub (sub-slice ts 0 ttk)])
                                                      (if is-view
                                                          (sql-repl-stage-ddl-drop-view! tx nsub ntk)
                                                          (sql-repl-stage-ddl-drop-trigger! tx nsub ntk tsub ttk))))))))
                                          RT_SQLITE_OK))))))))]
                   [(DdlBridgeValidateRows tx ctok tm-tok tid nnci do-strict do-checks do-fks)
                    (let-view ([(tm ok-t) (ddl-tm-ref-view tms tm-tok emp-tm)]
                               [(cc ok-c) (ddl-cat-ref-view cats ctok emp-cat)])
                      (if (not ok-t)
                          RT_SQLITE_OK
                          (with-view ([t tm -> owner] [enums cc -> enums])
                            (handle
                              (sql-ddl-validate-table-rows! tx tid ctok tm-tok t enums nnci do-strict do-checks do-fks fk-enabled)
                              [(DdlSetError code msg mn) (rt-ddl-set-db-err-slice! dbh code msg mn)]
                              [(DdlEvalChecks c2 _ttok rid row nc)
                               (let ([ecat (rt-ddl-clone-cat-for-env cats c2)]
                                     [ep (share (vec-new #:types (SqlResultCell)))])
                                 (var [env : RtExecEnv (rt-exec-env-new dbh (SdbSome (shared-clone sdb-sh)) ecat RT_TX_SRC_NONE ep)])
                                 (set-field! env exec-id (rt-alloc-scope-id))
                                 (let ([crc (rt-eval-table-checks! env t row nc rid 0)])
                                   (when (!= crc RT_SQLITE_OK)
                                     (with-view ([em env -> errmsg])
                                       (when (> (bytes-len em) 0) (rt-ddl-set-db-err-bytes! dbh crc em))))
                                   crc))]
                              [(DdlCheckFkView tx2 c2 _ttok vw)
                               (let ([ecat (rt-ddl-clone-cat-for-env cats c2)]
                                     [ep (share (vec-new #:types (SqlResultCell)))])
                                 (var [env : RtExecEnv (rt-exec-env-new dbh (SdbSome (shared-clone sdb-sh)) ecat RT_TX_SRC_NONE ep)])
                                 (set-field! env exec-id (rt-alloc-scope-id))
                                 (let ([frc (rt-fk-check-child-row! env tx2 t tid vw #f)])
                                   (when (!= frc RT_SQLITE_OK)
                                     (with-view ([em env -> errmsg])
                                       (when (> (bytes-len em) 0) (rt-ddl-set-db-err-bytes! dbh frc em))))
                                   frc))]))))]
                   [(DdlBridgeDropCollectIndexes tx sc-tok dc-tok tm-tok has-dc dc dcl out-sqls)
                    (var [sidxs : SqlIndexes (sql-schema-indexes-new)])
                    (let-view ([(sc ok-s) (ddl-cat-ref-view cats sc-tok emp-cat)])
                      (when ok-s (with-view ([six sc -> indexes]) (sql-schema-indexes-copy! sidxs six))))
                    (var [emp-mut : RtCatalogSnap (rt-catalog-new-empty)])
                    (let-view ([(tm ok-t) (ddl-tm-ref-view tms tm-tok emp-tm)])
                      (let-view #:mut ([(dc-m ok-d) (ddl-cat-mut-view cats dc-tok emp-mut)])
                        (if (or (not ok-t) (not ok-d))
                            RT_SQLITE_ERROR
                            (with-view ([t tm -> owner])
                              (with-view #:mut ([didxs dc-m -> indexes])
                                (sql-ddl-drop-collect-indexes! tx sidxs didxs t has-dc dc dcl out-sqls))))))]
                   [(DdlBridgeRebuildIndexes tx nc-tok ntm-tok tid idx-sqls)
                    (var [emp-mut : RtCatalogSnap (rt-catalog-new-empty)])
                    (let-view ([(tm ok-t) (ddl-tm-ref-view tms ntm-tok emp-tm)])
                      (let-view #:mut ([(dc ok-c) (ddl-cat-mut-view cats nc-tok emp-mut)])
                        (if (or (not ok-t) (not ok-c))
                            RT_SQLITE_ERROR
                            (with-view ([t tm -> owner])
                              (with-view #:mut ([idxs dc -> indexes])
                                (handle
                                  (sql-ddl-rebuild-indexes! eng tx tid ntm-tok t idxs colls idx-sqls)
                                  [(WriteInterrupted) (sqlite-interrupted? int-p)]
                                  [(SqlCollate a ao an b bo bn cl) (rt-custom-collate-bytes a ao an b bo bn cl)]
                                  [(DdlSetError code msg mn) (rt-ddl-set-db-err-slice! dbh code msg mn)]
                                  [(DdlMissingCollation nm nn)
                                   (var [msg : Bytes (bytes-lit "no such collation sequence: ")])
                                   (when (> nn 0) (bytes-append-slice! msg nm nn))
                                   (rt-ddl-set-db-err-bytes! dbh RT_SQLITE_ERROR msg)
                                   RT_SQLITE_ERROR]
                                  [(DdlStagePopIndex tx2 _ttok im)
                                   (handle
                                     (rt-stage-populated-index! eng tx2 tid t im colls)
                                     [(WriteInterrupted) (sqlite-interrupted? int-p)]
                                     [(SqlCollate a ao an b bo bn cl) (rt-custom-collate-bytes a ao an b bo bn cl)])]))))))]
                   [(DdlBridgeRebuildAutoindexes tx nc-tok ntm-tok tid)
                    (var [emp-mut : RtCatalogSnap (rt-catalog-new-empty)])
                    (let-view ([(tm ok-t) (ddl-tm-ref-view tms ntm-tok emp-tm)])
                      (let-view #:mut ([(dc ok-c) (ddl-cat-mut-view cats nc-tok emp-mut)])
                        (if (or (not ok-t) (not ok-c))
                            RT_SQLITE_ERROR
                            (with-view ([t tm -> owner])
                              (with-view #:mut ([idxs dc -> indexes])
                                (let ([arc (handle (sql-ddl-rebuild-autoindexes! eng tx tid t idxs colls)
                                             [(WriteInterrupted) (sqlite-interrupted? int-p)]
                                             [(SqlCollate a ao an b bo bn cl) (rt-custom-collate-bytes a ao an b bo bn cl)])])
                                  (cond
                                    [(< arc 0) (rt-ddl-report-missing-coll! dbh t (- -1 arc))]
                                    [(!= arc 0)
                                     (var [msg : Bytes (if (= arc RT_SQLITE_CONSTRAINT_PRIMARYKEY)
                                                           (bytes-lit "PRIMARY KEY constraint failed: ")
                                                           (bytes-lit "UNIQUE constraint failed: "))])
                                     (with-view ([tn t -> name]) (rt-dml-append-cstr-bytes! msg tn))
                                     (rt-ddl-set-db-err-bytes! dbh arc msg)
                                     arc]
                                    [else RT_SQLITE_OK])))))))]
                   [(DdlBridgeRekeyIntPk tx ot-tok nt-tok tid)
                    (let-view ([(m1 ok1) (ddl-tm-ref-view tms ot-tok emp-tm)]
                               [(m2 ok2) (ddl-tm-ref-view tms nt-tok emp-tm)])
                      (if (or (not ok1) (not ok2))
                          RT_SQLITE_ERROR
                          (with-view ([t1 m1 -> owner] [t2 m2 -> owner])
                            (handle (sql-ddl-rekey-rows-for-int-pk! eng tx tid t1 t2)
                              [(DdlSetError code msg mn) (rt-ddl-set-db-err-slice! dbh code msg mn)]))))]
                   [(DdlBridgeMatIntPk tx ot-tok tid)
                    (let-view ([(m1 ok1) (ddl-tm-ref-view tms ot-tok emp-tm)])
                      (if (not ok1)
                          RT_SQLITE_ERROR
                          (with-view ([t1 m1 -> owner])
                            (handle (sql-ddl-materialize-int-pk-rows! tx tid t1)
                              [(DdlSetError code msg mn) (rt-ddl-set-db-err-slice! dbh code msg mn)]))))]
                   [(DdlBridgeRewriteDropCol tx ot-tok tid drop-ci)
                    (let-view ([(m1 ok1) (ddl-tm-ref-view tms ot-tok emp-tm)])
                      (if (not ok1)
                          RT_SQLITE_ERROR
                          (with-view ([t1 m1 -> owner])
                            (handle (sql-ddl-rewrite-drop-col-rows! tx tid t1 drop-ci)
                              [(DdlSetError code msg mn) (rt-ddl-set-db-err-slice! dbh code msg mn)]))))]
                   [(DdlBridgeRewriteAlterCol tx cc-tok nc-tok ot-tok nt-tok tid ci using-slot)
                    (let ([usid (if (not (box-empty? using-slot)) (rt-alloc-scope-id) 0)])
                      (let-view ([(m1 ok1) (ddl-tm-ref-view tms ot-tok emp-tm)]
                                 [(m2 ok2) (ddl-tm-ref-view tms nt-tok emp-tm)]
                                 [(cc _okc) (ddl-cat-ref-view cats cc-tok emp-cat)]
                                 [(nc _okn) (ddl-cat-ref-view cats nc-tok emp-cat)])
                        (if (or (not ok1) (not ok2))
                            RT_SQLITE_ERROR
                            (with-view ([t1 m1 -> owner] [t2 m2 -> owner] [ce cc -> enums] [ne nc -> enums])
                              (handle
                                (sql-ddl-rewrite-alter-col-rows! eng tx tid nc-tok ot-tok nt-tok t1 t2 ce ne ci using-slot usid fk-enabled)
                                [(DdlSetError code msg mn) (rt-ddl-set-db-err-slice! dbh code msg mn)]
                                [(DdlEvalUsing c2 _ttok rid row rnc ex sid out-v)
                                 (let ([ecat (rt-ddl-clone-cat-for-env cats c2)]
                                       [ep (share (vec-new #:types (SqlResultCell)))])
                                   (var [env : RtExecEnv (rt-exec-env-new dbh (SdbSome (shared-clone sdb-sh)) ecat RT_TX_SRC_NONE ep)])
                                   (set-field! env exec-id (rt-alloc-scope-id))
                                   (var [ucols : SqlResultColumns (rt-empty-cols)])
                                   (let ([al (cstring-null)] [hr (= (field (field t1 layout) without-rowid) 0)])
                                     (ignore (rt-fill-table-cols! dbh t1 al #f ucols))
                                     (with-view ([cv ucols -> values])
                                       (let-view ([(cs cn) (boxed-slice-view cv)])
                                         (handle
                                           (rt-eval-expr! env ex (> cn 0) cs cn #t row rnc rid hr sid out-v)
                                           [(RtExecSubq sub-env subq esl sub-out)
                                            (let ([saved-esl (field sub-env early-stop-limit)])
                                              (set-field! sub-env early-stop-limit esl)
                                              (var [no-pipe : (OptionalBox SqlPipeline) (box-empty #:types (SqlPipeline))])
                                              (let ([rc3 (rt-exec-select-stmt-with-cache! sub-env subq no-pipe sub-out)])
                                                (set-field! sub-env early-stop-limit saved-esl)
                                                rc3))]))))
                                   (when (!= (field env err) RT_SQLITE_OK)
                                     (with-view ([em env -> errmsg])
                                       (when (> (bytes-len em) 0) (rt-ddl-set-db-err-bytes! dbh (field env err) em))))
                                   (field env err))]
                                [(DdlEvalGenCols tx2 c2 _ttok rid row rnc)
                                 (let ([ecat (rt-ddl-clone-cat-for-env cats c2)]
                                       [ep (share (vec-new #:types (SqlResultCell)))])
                                   (var [env : RtExecEnv (rt-exec-env-new dbh (SdbSome (shared-clone sdb-sh)) ecat RT_TX_SRC_NONE ep)])
                                   (set-field! env exec-id (rt-alloc-scope-id))
                                   (let ([grc (rt-eval-generated-cols! env tx2 t2 row rnc rid (= (field (field t2 layout) without-rowid) 0))])
                                     (when (!= grc RT_SQLITE_OK)
                                       (with-view ([em env -> errmsg])
                                         (when (> (bytes-len em) 0) (rt-ddl-set-db-err-bytes! dbh grc em))))
                                     grc))]
                                [(DdlEvalChecks c2 _ttok rid row rnc)
                                 (let ([ecat (rt-ddl-clone-cat-for-env cats c2)]
                                       [ep (share (vec-new #:types (SqlResultCell)))])
                                   (var [env : RtExecEnv (rt-exec-env-new dbh (SdbSome (shared-clone sdb-sh)) ecat RT_TX_SRC_NONE ep)])
                                   (set-field! env exec-id (rt-alloc-scope-id))
                                   (let ([crc (rt-eval-table-checks! env t2 row rnc rid 0)])
                                     (when (!= crc RT_SQLITE_OK)
                                       (with-view ([em env -> errmsg])
                                         (when (> (bytes-len em) 0) (rt-ddl-set-db-err-bytes! dbh crc em))))
                                     crc))]
                                [(DdlCheckFkView tx2 c2 _ttok vw)
                                 (let ([ecat (rt-ddl-clone-cat-for-env cats c2)]
                                       [ep (share (vec-new #:types (SqlResultCell)))])
                                   (var [env : RtExecEnv (rt-exec-env-new dbh (SdbSome (shared-clone sdb-sh)) ecat RT_TX_SRC_NONE ep)])
                                   (set-field! env exec-id (rt-alloc-scope-id))
                                   (let ([frc (rt-fk-check-child-row! env tx2 t2 tid vw #f)])
                                     (when (!= frc RT_SQLITE_OK)
                                       (with-view ([em env -> errmsg])
                                         (when (> (bytes-len em) 0) (rt-ddl-set-db-err-bytes! dbh frc em))))
                                     frc))])))))]
                   [(DdlBridgeCheckDropColLocal cc-tok tm-tok drop-ci cs cn is-casc)
                    (let-view ([(tm ok-t) (ddl-tm-ref-view tms tm-tok emp-tm)]
                               [(cc ok-c) (ddl-cat-ref-view cats cc-tok emp-cat)])
                      (if (or (not ok-t) (not ok-c))
                          RT_SQLITE_ERROR
                          (with-view ([t tm -> owner] [idxs cc -> indexes] [trigs cc -> triggers])
                            (handle (sql-ddl-check-drop-col-local! t drop-ci cs cn idxs trigs is-casc)
                              [(DdlSetError code msg mn) (rt-ddl-set-db-err-slice! dbh code msg mn)]))))]
                   [(DdlBridgeCheckDropColParentFk tm-tok ctm-tok cs cn)
                    (let-view ([(m1 ok1) (ddl-tm-ref-view tms tm-tok emp-tm)]
                               [(m2 ok2) (ddl-tm-ref-view tms ctm-tok emp-tm)])
                      (if (or (not ok1) (not ok2))
                          RT_SQLITE_OK
                          (with-view ([t1 m1 -> owner] [t2 m2 -> owner])
                            (handle (sql-ddl-check-drop-col-parent-fk! t1 t2 cs cn)
                              [(DdlSetError code msg mn) (rt-ddl-set-db-err-slice! dbh code msg mn)]))))]
                   [(DdlBridgeCheckDropColChecks ntm-tok cs cn)
                    (let-view ([(m1 ok1) (ddl-tm-ref-view tms ntm-tok emp-tm)])
                      (if (not ok1)
                          RT_SQLITE_OK
                          (with-view ([t1 m1 -> owner])
                            (handle (sql-ddl-check-drop-col-surviving-checks! t1 cs cn)
                              [(DdlSetError code msg mn) (rt-ddl-set-db-err-slice! dbh code msg mn)]))))]
                   [(DdlBridgeDropCascadeTrigs tx sc-tok dc-tok tm-tok cs cn)
                    (var [strigs : SqlDefinitions (sql-definitions-new)])
                    (let-view ([(sc ok-s) (ddl-cat-ref-view cats sc-tok emp-cat)])
                      (when ok-s (with-view ([str sc -> triggers]) (sql-definitions-copy! strigs str))))
                    (var [emp-mut : RtCatalogSnap (rt-catalog-new-empty)])
                    (let-view ([(tm ok-t) (ddl-tm-ref-view tms tm-tok emp-tm)])
                      (let-view #:mut ([(dc ok-d) (ddl-cat-mut-view cats dc-tok emp-mut)])
                        (when (and ok-t ok-d)
                          (with-view ([t tm -> owner])
                            (with-view #:mut ([dtrigs dc -> triggers])
                              (sql-ddl-drop-cascade-triggers! tx strigs dtrigs t cs cn))))))]
                   [(DdlBridgeEnumCreate tx sc-tok dc-tok rs rn repl out-changed)
                    (var [ce : SqlEnums (sql-enums-new)])
                    (let-view ([(sc ok-s) (ddl-cat-ref-view cats sc-tok emp-cat)])
                      (when ok-s (with-view ([sen sc -> enums]) (sql-enums-copy! ce sen))))
                    (var [emp-mut : RtCatalogSnap (rt-catalog-new-empty)])
                    (let-view #:mut ([(dc ok-d) (ddl-cat-mut-view cats dc-tok emp-mut)])
                      (if (not ok-d)
                          RT_SQLITE_ERROR
                          (with-view #:mut ([ne dc -> enums])
                            (var [ebuf : (Array u8 256) (array-repeat (trunc u8 0) 256)])
                            (let ([erc (let-view #:mut ([es (array-slice ebuf)])
                                         (sql-enum-create-from-sql-tx! eng tx ce ne rs rn repl out-changed es 256))])
                              (when (!= erc RT_SQLITE_OK)
                                (let-view ([es (array-slice ebuf)])
                                  (rt-ddl-set-db-err-cstr-buf! dbh erc es 256 (bytes-lit "failed to create enum type"))))
                              erc))))]
                   [(DdlBridgeEnumFind ctok nm n out-name)
                    (bytes-clear! out-name)
                    (let-view ([(cc ok-c) (ddl-cat-ref-view cats ctok emp-cat)])
                      (if (not ok-c)
                          0
                          (with-view ([enums cc -> enums])
                            (let ([etid (sql-enums-find-id enums nm n)])
                              (when (!= etid 0)
                                (var [nbuf : (Array u8 256) (array-repeat (trunc u8 0) 256)])
                                (let-view #:mut ([ns (array-slice nbuf)])
                                  (ignore (sql-enums-copy-name-by-id! enums etid ns 256)))
                                (loop ([k : u64 0]) #:invariant (<= k 256)
                                  (when (< k 256)
                                    (let ([ch (array-ref nbuf k)])
                                      (when (!= ch 0) (bytes-push! out-name ch) (recur (+! k 1)))))))
                              etid))))]
                   [(DdlBridgeEnumDropDep tm-tok etid out-col)
                    (bytes-clear! out-col)
                    (let-view ([(tm ok) (ddl-tm-ref-view tms tm-tok emp-tm)])
                      (if (not ok)
                          -1
                          (with-view ([t tm -> owner])
                            (let ([ci (sql-ddl-enum-drop-has-dep t etid)])
                              (when (>= ci 0)
                                (with-view ([tcols t -> cols])
                                  (let-view ([(cs cn) (vec-slice tcols)])
                                    (let ([u (zext u64 ci)])
                                      (when (< u cn)
                                        (let-view ([cm (slice-at cs u)])
                                          (with-view ([cnm cm -> name]) (rt-dml-append-cstr-bytes! out-col cnm))))))))
                              ci))))]
                   [(DdlBridgeEnumDropCat nc-tok nm n)
                    (var [emp-mut : RtCatalogSnap (rt-catalog-new-empty)])
                    (let-view #:mut ([(dc ok-c) (ddl-cat-mut-view cats nc-tok emp-mut)])
                      (when ok-c
                        (with-view #:mut ([enums dc -> enums])
                          (ignore (sql-enums-drop! enums nm n)))))]
                   [(DdlBridgeEnumDropStage tx cc-tok etid)
                    (let-view ([(cc ok-c) (ddl-cat-ref-view cats cc-tok emp-cat)])
                      (if (not ok-c)
                          RT_SQLITE_ERROR
                          (with-view ([enums cc -> enums])
                            (sql-enum-drop-stage-tx! tx enums etid))))]
                   [(DdlBridgeEnumAlter tx sc-tok dc-tok est out-changed out-rewrite out-etid)
                    (var [ce : SqlEnums (sql-enums-new)])
                    (let-view ([(sc ok-s) (ddl-cat-ref-view cats sc-tok emp-cat)])
                      (when ok-s (with-view ([sen sc -> enums]) (sql-enums-copy! ce sen))))
                    (var [emp-mut : RtCatalogSnap (rt-catalog-new-empty)])
                    (let-view #:mut ([(dc ok-d) (ddl-cat-mut-view cats dc-tok emp-mut)])
                      (if (not ok-d)
                          RT_SQLITE_ERROR
                          (with-view #:mut ([ne dc -> enums])
                            (let ([tnb (with-view ([tn est -> table-name])
                                         (if (cstring-null? tn) (bytes-empty)
                                             (let-view ([(s n) (cstring-view tn)]) (bytes-from-slice s n))))]
                                  [olb (with-view ([oc est -> alter-old-col])
                                         (if (cstring-null? oc) (bytes-empty)
                                             (let-view ([(s n) (cstring-view oc)]) (bytes-from-slice s n))))]
                                  [nlb (with-view ([nc2 est -> alter-new-col])
                                         (if (cstring-null? nc2) (bytes-empty)
                                             (let-view ([(s n) (cstring-view nc2)]) (bytes-from-slice s n))))])
                              (var [ebuf : (Array u8 256) (array-repeat (trunc u8 0) 256)])
                              (let ([erc (let-view ([(ts tn) (bytes-slice tnb)] [(os on) (bytes-slice olb)] [(ns nn) (bytes-slice nlb)])
                                           (let-view #:mut ([es (array-slice ebuf)])
                                             (sql-enum-alter-tx! tx ce ne ts tn (field est alter-subkind)
                                                                 (field est if-not-exists) (field est enum-before) (field est enum-after)
                                                                 os on (not (cstring-null? (field est alter-old-col)))
                                                                 ns nn (not (cstring-null? (field est alter-new-col)))
                                                                 out-changed out-rewrite out-etid es 256)))])
                                (when (!= erc RT_SQLITE_OK)
                                  (let-view ([es (array-slice ebuf)])
                                    (rt-ddl-set-db-err-cstr-buf! dbh erc es 256 (bytes-lit "failed to alter enum type"))))
                                erc)))))]
                   [(DdlBridgeEnumColMask tm-tok etid out-arr-mask)
                    (let-view ([(tm ok) (ddl-tm-ref-view tms tm-tok emp-tm)])
                      (if (not ok)
                          (begin (mut-set! out-arr-mask 0) 0)
                          (with-view ([t tm -> owner])
                            (mut-set! out-arr-mask (sql-ddl-table-enum-arr-mask t etid))
                            (sql-ddl-table-enum-col-mask t etid))))]
                   [(DdlBridgeEnumRewriteDefaults work-tok nc-tok etid col-mask ro rn has-ren)
                    ;; Copy-on-write if `work-tok` is a shared table from `cur-cat` (ZERO data race on concurrent readers!)
                    (when (> work-tok 0)
                      (var [ne-copy : SqlEnums (sql-enums-new)])
                      (var [has-ne : bool #f])
                      (let-view ([(nc ok-c) (ddl-cat-ref-view cats nc-tok emp-cat)])
                        (when ok-c
                          (set! has-ne #t)
                          (with-view ([ne nc -> enums]) (sql-enums-copy! ne-copy ne))))
                      (when has-ne
                        (var [sql-copy : Bytes (bytes-empty)])
                        (var [tid-copy : i32 -1])
                        (var [cid-copy : i32 -1])
                        (var [need-cow : bool #f])
                        (let ([widx (- work-tok 1)])
                          (let-view #:mut ([(ts tn) (vec-mut-slice tms)])
                            (when (< widx tn)
                              (let-view #:mut ([sl (slice-at ts widx)])
                                (match sl
                                  [(DdlTmOwned ob)
                                   (let-view #:mut ([(os on) (optional-box-mut-view ob)])
                                     (when (> on 0)
                                       (let-view #:mut ([tm (slice-at os 0)])
                                         (with-view #:mut ([t tm -> owner])
                                           (let ([rol (rt-bytes-cstr-len ro)] [rnl (rt-bytes-cstr-len rn)])
                                             (let-view ([(ros ron) (bytes-slice ro)] [(rns rnn) (bytes-slice rn)])
                                               (let ([rotk (min rol ron)] [rntk (min rnl rnn)])
                                                 (let-view ([rosub (sub-slice ros 0 rotk)] [rnsub (sub-slice rns 0 rntk)])
                                                   (sql-table-rewrite-enum-defaults! t ne-copy etid col-mask rosub rotk rnsub rntk has-ren)))))))))]
                                  [(DdlTmShared sh)
                                   (set! need-cow #t)
                                   (let-view ([tm (shared-deref sh)])
                                     (set! tid-copy (field tm table-id))
                                     (set! cid-copy (field tm clustered-idx-id))
                                     (with-view ([t tm -> owner])
                                       (with-view ([sq t -> sql]) (rt-dml-append-cstr-bytes! sql-copy sq))))]
                                  [(DdlTmEmpty) (void)]))))
                          (when (and need-cow (>= tid-copy 0) (> (bytes-len sql-copy) 0))
                            ;; Parse using pre-ALTER enums (`cats[0]` / token 1) so renamed default literals parse cleanly!
                            (var [old-en : SqlEnums (sql-enums-new)])
                            (var [has-old-en : bool #f])
                            (let-view ([(oc ok-o) (ddl-cat-ref-view cats 1 emp-cat)])
                              (when ok-o
                                (set! has-old-en #t)
                                (with-view ([oe oc -> enums]) (sql-enums-copy! old-en oe))))
                            (var [ebuf : (Array u8 256) (array-repeat (trunc u8 0) 256)])
                            (var [fresh : (OptionalBox RtTableMeta)
                                   (let-view ([(ss sn) (bytes-slice sql-copy)])
                                     (let-view #:mut ([es (array-slice ebuf)])
                                       (rt-parse-table-schema-cat tid-copy ss sn old-en has-old-en es 256)))])
                            (var [ftm : RtTableMeta (rt-empty-table-meta)])
                            (var [got-f : bool #f])
                            (let-view #:mut ([(fs fn) (optional-box-mut-view fresh)])
                              (when (> fn 0)
                                (let-view #:mut ([f0 (slice-at fs 0)])
                                  (swap! ftm f0)
                                  (set! got-f #t))))
                            (when got-f
                              (set-field! ftm clustered-idx-id cid-copy)
                              ;; Preserve any already-rewritten enum defaults from the prior TableMeta slot
                              (let-view ([(ts tn) (vec-slice tms)])
                                (when (< widx tn)
                                  (let-view ([sl (slice-at ts widx)])
                                    (match sl
                                      [(DdlTmShared old-sh)
                                       (let-view ([otm (shared-deref old-sh)])
                                         (with-view ([ot otm -> owner])
                                           (with-view #:mut ([nt ftm -> owner])
                                             (rt-copy-enum-defaults-from-table! ot nt))))]
                                      [(DdlTmOwned _) (void)]
                                      [(DdlTmEmpty) (void)]))))
                              (with-view #:mut ([t ftm -> owner])
                                (let ([rol (rt-bytes-cstr-len ro)] [rnl (rt-bytes-cstr-len rn)])
                                  (let-view ([(ros ron) (bytes-slice ro)] [(rns rnn) (bytes-slice rn)])
                                    (let ([rotk (min rol ron)] [rntk (min rnl rnn)])
                                      (let-view ([rosub (sub-slice ros 0 rotk)] [rnsub (sub-slice rns 0 rntk)])
                                        (sql-table-rewrite-enum-defaults! t ne-copy etid col-mask rosub rotk rnsub rntk has-ren))))))
                              (let ([sh-new (share ftm)])
                                (var [emp-mut : RtCatalogSnap (rt-catalog-new-empty)])
                                (let-view #:mut ([(dc ok-d) (ddl-cat-mut-view cats nc-tok emp-mut)])
                                  (when ok-d (rt-catalog-set-table! dc tid-copy (TmSome (shared-clone sh-new)))))
                                (let-view #:mut ([(ts tn) (vec-mut-slice tms)])
                                  (when (< widx tn) (slice-set! ts widx (DdlTmShared sh-new))))))))))]
                   [(DdlBridgeEnumRewriteRows tx ot-tok wt-tok nc-tok tid etid col-mask is-drop ro rn has-ren)
                    (let-view ([(m1 ok1) (ddl-tm-ref-view tms ot-tok emp-tm)]
                               [(m2 ok2) (ddl-tm-ref-view tms wt-tok emp-tm)]
                               [(nc ok-c) (ddl-cat-ref-view cats nc-tok emp-cat)])
                      (if (or (not ok1) (not ok2) (not ok-c))
                          RT_SQLITE_ERROR
                          (with-view ([t1 m1 -> owner] [t2 m2 -> owner] [ne nc -> enums])
                            (handle (sql-ddl-rewrite-enum-rows! tx tid t1 t2 ne etid col-mask is-drop ro rn has-ren)
                              [(DdlSetError code msg mn) (rt-ddl-set-db-err-slice! dbh code msg mn)]))))]
                   [(DdlBridgeReplStage tx kind tm-tok tid i2 s1 s2)
                    (let ([l1 (rt-bytes-cstr-len s1)] [l2 (rt-bytes-cstr-len s2)])
                      (let-view ([(p1 n1) (bytes-slice s1)] [(p2 n2) (bytes-slice s2)])
                        (let ([k1 (min l1 n1)] [k2 (min l2 n2)])
                          (let-view ([sub1 (sub-slice p1 0 k1)] [sub2 (sub-slice p2 0 k2)])
                            (cond
                              [(= kind 5) (sql-repl-stage-ddl-type! tx (REPL_DDL_DROP_TYPE) sub1 k1 sub2 k2)]
                              [(= kind 6) (sql-repl-stage-ddl-type! tx (REPL_DDL_ALTER_TYPE) sub1 k1 sub2 k2)]
                              [else
                               (let-view ([(tm ok) (ddl-tm-ref-view tms tm-tok emp-tm)])
                                 (when ok
                                   (with-view ([t tm -> owner])
                                     (cond
                                       [(= kind 1) (sql-repl-stage-ddl-add-col! tx t tid (trunc u16 i2))]
                                       [(= kind 2) (sql-repl-stage-ddl-rename-col! tx t tid (trunc u16 i2) sub1 k1 sub2 k2)]
                                       [(= kind 3) (sql-repl-stage-ddl-rename-table! tx (zext u32 i2) tid sub1 k1 t)]
                                       [(= kind 4) (sql-repl-stage-ddl-alter-table! tx t tid sub1 k1)]))))])))))])))])
        ;; Extract resulting staged catalog (if any) when `rc == RT_SQLITE_OK`
        (when (and (= rc RT_SQLITE_OK) (> out-tok 0))
          (let ([idx (- out-tok 1)])
            (let-view #:mut ([(cs cn) (vec-mut-slice cats)])
              (when (< idx cn)
                (var [sl : DdlCatSlot (DdlCatEmpty)])
                (let-view #:mut ([slp (slice-at cs idx)])
                  (swap! sl slp))
                (match sl
                  [(DdlCatOwned ob)
                   (when (not (box-empty? ob))
                     (var [cv : RtCatalogSnap (rt-catalog-new-empty)])
                     (var [ob-m : (OptionalBox RtCatalogSnap) ob])
                     (let-view ([(os on) (optional-box-mut-view ob-m)])
                       (when (> on 0) (let-view #:mut ([v (slice-at os 0)]) (swap! cv v))))
                     (mut-set! out-new-cat (CatSome (share cv))))]
                  [(DdlCatShared sh)
                   (mut-set! out-new-cat (CatSome sh))]
                  [(DdlCatEmpty) (void)])))))
        rc))))

(define-fn (rt-exec-ddl-on-tx! [dbh : u64] [sdb-sh : (Shared RtSharedDb)]
                               [is-temp : bool] [own-sc : (Ref Bytes)]
                               [tx : (Mut TxState)] [cur-cat : (Shared RtCatalogSnap)]
                               [st : (Ref SqlStatement)]
                               [out-new-cat : (Mut OptCatalogSnap)]) -> i32
  (mut-set! out-new-cat (CatNone))
  (let ([rc (rt-stage-schema-change! dbh sdb-sh is-temp own-sc st tx cur-cat #f out-new-cat)])
    (when (!= rc RT_SQLITE_OK) (mut-set! out-new-cat (CatNone)))
    rc))

;; ============================================================================
;; 7. DDL Target Resolution & Publication Coordinator (`rt-exec-ddl*`)
;; ============================================================================

(define-fn (rt-ddl-cat-has-idx-or-trig? [cat : (Ref RtCatalogSnap)]
                                        [nm : (Ref (Slice u8 n))] [n : u64]
                                        [is-idx : bool]) -> bool
  (if is-idx
      (>= (rt-catalog-find-index-slot cat nm n) 0)
      (>= (rt-catalog-find-trigger-slot cat nm n) 0)))

(define-fn (rt-ddl-own-schema-bytes [dbh : u64] [is-temp : bool] [att-idx : i32]) -> Bytes
  (cond
    [is-temp (bytes-lit "temp")]
    [(>= att-idx 0)
     (var [out : Bytes (bytes-lit "main")])
     (when (!= dbh 0)
       (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
         (when (> xn 0)
           (let-view ([db (slice-at xs 0)])
             (with-view ([att db -> attached])
               (let-view ([(as an) (vec-slice att)])
                 (let ([au (zext u64 att-idx)])
                   (when (< au an)
                     (let-view ([adb (slice-at as au)])
                       (with-view ([al adb -> alias])
                         (when (not (cstring-null? al))
                           (let-view ([(s n) (cstring-view al)])
                             (set! out (bytes-from-slice s n))))))))))))))
     out]
    [else (bytes-lit "main")]))

(define-fn (rt-ddl-handle-op! [dbh : u64] [st : (Ref SqlStatement)]
                              [tgt-sdb : (Ref OptSharedDb)] [is-temp : bool] [att-idx : i32]
                              [op : i32] [arg-u : u64] [out-u : (Mut u64)]
                              [ob1 : (Mut bool)] [ob2 : (Mut bool)]
                              [ob3 : (Mut bool)] [ob4 : (Mut bool)]) -> i32
  #:effects (RtMaterializeCursors)
  (match tgt-sdb
    [(SdbNone) RT_SQLITE_ERROR]
    [(SdbSome ssh)
     (cond
       [(= op 0)
        ;; Staged DDL inside explicit transaction
        (let ([tx-ok (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
                       (and (> xn 0)
                            (let-view #:mut ([db (slice-at xs 0)])
                              (if (or is-temp (>= att-idx 0))
                                  (rt-db-get-tx-for-adb! db is-temp att-idx)
                                  (with-view ([t db -> tx]) (not (box-empty? t)))))))])
          (when (not tx-ok)
            (var [emsg : Bytes (bytes-empty)])
            (let ([erc (rt-take-tx-begin-err emsg)])
              (rt-ddl-set-db-err-bytes! dbh erc emsg)
              (return erc))))
        ;; Check read-only & materialize borrowed cursors before mutating tx!
        (let ([is-ro (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
                       (and (> xn 0)
                            (let-view ([db (slice-at xs 0)])
                              (cond
                                [is-temp
                                 (with-view ([tb db -> temp-db])
                                   (let-view ([(ts tn) (optional-box-view tb)])
                                     (and (> tn 0)
                                          (let-view ([tdb (slice-at ts 0)])
                                            (with-view ([t tdb -> tx])
                                              (let-view ([(txs txn) (optional-box-view t)])
                                                (and (> txn 0) (let-view ([tx (slice-at txs 0)]) (field tx read-only)))))))))]
                                [(>= att-idx 0)
                                 (with-view ([att db -> attached])
                                   (let-view ([(as an) (vec-slice att)])
                                     (let ([au (zext u64 att-idx)])
                                       (and (< au an)
                                            (let-view ([adb (slice-at as au)])
                                              (with-view ([t adb -> tx])
                                                (let-view ([(txs txn) (optional-box-view t)])
                                                  (and (> txn 0) (let-view ([tx (slice-at txs 0)]) (field tx read-only))))))))))]
                                [else
                                 (with-view ([t db -> tx])
                                   (let-view ([(txs txn) (optional-box-view t)])
                                     (and (> txn 0) (let-view ([tx (slice-at txs 0)]) (field tx read-only)))))]))))])
          (when is-ro
            (rt-ddl-set-db-err-bytes! dbh RT_SQLITE_READONLY (bytes-lit "attempt to write a readonly database"))
            (return RT_SQLITE_READONLY)))
        (perform RtMaterializeCursors dbh)
        ;; Grab cur-cat, deferred-fk flag, and temporarily take `tx` out of `db` to pass mutably to `rt-stage-schema-change!`
        (var [cur-cat-opt : OptCatalogSnap (CatNone)])
        (var [sfk : bool #f])
        (var [tx-box : (OptionalBox TxState) (box-empty #:types (TxState))])
        (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
          (when (> xn 0)
            (let-view #:mut ([db (slice-at xs 0)])
              (set! sfk (field db has-deferred-fk))
              (cond
                [is-temp
                 (with-view #:mut ([tb db -> temp-db])
                   (let-view #:mut ([(ts tn) (optional-box-mut-view tb)])
                     (when (> tn 0)
                       (let-view #:mut ([tdb (slice-at ts 0)])
                         (set! cur-cat-opt (CatSome (rt-adb-get-catalog! tdb)))
                         (set! tx-box (replace-field! tdb tx (box-empty #:types (TxState))))))))]
                [(>= att-idx 0)
                 (with-view #:mut ([att db -> attached])
                   (let-view #:mut ([(as an) (vec-mut-slice att)])
                     (let ([au (zext u64 att-idx)])
                       (when (< au an)
                         (let-view #:mut ([adb (slice-at as au)])
                           (set! cur-cat-opt (CatSome (rt-adb-get-catalog! adb)))
                           (set! tx-box (replace-field! adb tx (box-empty #:types (TxState)))))))))]
                [else
                 (set! cur-cat-opt (CatSome (rt-db-get-catalog! db)))
                 (set! tx-box (replace-field! db tx (box-empty #:types (TxState))))]))))
        (var [rc : i32 RT_SQLITE_ERROR])
        (var [new-cat-opt : OptCatalogSnap (CatNone)])
        (let ([own-sc (rt-ddl-own-schema-bytes dbh is-temp att-idx)])
          (match cur-cat-opt
            [(CatNone) (void)]
            [(CatSome ccsh)
             (let-view #:mut ([(txs txn) (optional-box-mut-view tx-box)])
               (when (> txn 0)
                 (let-view #:mut ([tx (slice-at txs 0)])
                   (let ([sddl (tx-ddl-savepoint tx)]
                         [sdw (tx-write-count tx)]
                         [siw (tx-idx-write-count tx)]
                         [stw (tx-trunc-count tx)])
                     (ignore (sqlite_io_take_page_err))
                     (set! rc (rt-stage-schema-change! dbh (shared-clone ssh) is-temp own-sc st tx ccsh #t new-cat-opt))
                     (let ([perr (sqlite_io_take_page_err)])
                       (when (!= perr 0)
                         (set! rc (rt-page-err-to-rc perr))
                         (rt-ddl-set-db-err-bytes! dbh rc (rt-page-err-to-msg perr))))
                     (when (!= rc RT_SQLITE_OK)
                       (tx-rollback-to-with-trunc! tx sdw siw stw)
                       (let-view ([sdb (shared-deref ssh)])
                         (with-view ([eng sdb -> engine]) (tx-ddl-rollback-to! eng tx sddl)))
                       (set! new-cat-opt (CatNone)))))))]))
        ;; Restore `tx-box` back into `db`, restore `has-deferred-fk` on error, or install `new-cat-opt` on success!
        (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
          (when (> xn 0)
            (let-view #:mut ([db (slice-at xs 0)])
              (cond
                [is-temp
                 (with-view #:mut ([tb db -> temp-db])
                   (let-view #:mut ([(ts tn) (optional-box-mut-view tb)])
                     (when (> tn 0)
                       (let-view #:mut ([tdb (slice-at ts 0)])
                         (set-field! tdb tx tx-box)))))]
                [(>= att-idx 0)
                 (with-view #:mut ([att db -> attached])
                   (let-view #:mut ([(as an) (vec-mut-slice att)])
                     (let ([au (zext u64 att-idx)])
                       (when (< au an)
                         (let-view #:mut ([adb (slice-at as au)])
                           (set-field! adb tx tx-box))))))]
                [else (set-field! db tx tx-box)])
              (if (!= rc RT_SQLITE_OK)
                  (set-field! db has-deferred-fk sfk)
                  (match new-cat-opt
                    [(CatNone) (void)]
                    [(CatSome ncsh)
                     (if (or is-temp (>= att-idx 0))
                         (rt-adb-set-tx-cat! db is-temp att-idx (CatSome ncsh))
                         (rt-db-set-tx-cat! db (CatSome ncsh)))])))))
        rc]
       [(= op 1)
        (perform RtMaterializeCursors dbh)
        (let-view ([sdb (shared-deref ssh)]) (rt-ddl-exec-lock! sdb))
        0]
       [(= op 2) (let-view ([sdb (shared-deref ssh)]) (rt-sdb-flush-object-ex! sdb #t #t))]
       [(= op 3)
        (var [du : i32 0])
        (let-view ([sdb (shared-deref ssh)]) (rt-sdb-sync-object-remote! sdb du))]
       [(= op 4) (let-view ([sdb (shared-deref ssh)]) (rt-sdb-sync-cow-if-needed! sdb)) 0]
       [(= op 5) (let-view ([sdb (shared-deref ssh)]) (rt-commit-exec-unlock! sdb)) 0]
       [(= op 6)
        ;; One locked autocommit DDL attempt
        (var [cur-cat-opt : OptCatalogSnap (CatNone)])
        (var [epoch : u64 0])
        (let-view ([sdb (shared-deref ssh)])
          (with-view ([dmu sdb -> ddl-state])
            (let-view ([st-mu (mutex-lock-view dmu)])
              (set! cur-cat-opt (CatSome (shared-clone (field st-mu current-cat))))
              (with-view ([lse sdb -> last-schema-epoch])
                (set! epoch (atomic-load lse #:order acquire))))))
        (var [stripe : u8 0])
        (var [rc : i32 RT_SQLITE_OK])
        (var [new-cat-opt : OptCatalogSnap (CatNone)])
        (ignore (sqlite_io_take_page_err))
        (var [tx-box : (OptionalBox TxState)
               (let-view ([sdb (shared-deref ssh)]) (rt-engine-tx-begin! sdb #f stripe))])
        (when (box-empty? tx-box)
          (var [emsg : Bytes (bytes-empty)])
          (set! rc (rt-take-tx-begin-err emsg))
          (rt-ddl-set-db-err-bytes! dbh rc emsg))
        (when (and (not (box-empty? tx-box))
                   (let-view ([sdb (shared-deref ssh)])
                     (and (field sdb is-cow)
                          (!= epoch (with-view ([eng sdb -> engine]) (db-engine-schema-epoch eng))))))
          (set! rc RT_SQLITE_BUSY_SNAPSHOT))
        (when (= rc RT_SQLITE_OK)
          (let ([own-sc (rt-ddl-own-schema-bytes dbh is-temp att-idx)])
            (match cur-cat-opt
              [(CatNone) (set! rc RT_SQLITE_ERROR)]
              [(CatSome ccsh)
               (let-view #:mut ([(txs txn) (optional-box-mut-view tx-box)])
                 (when (> txn 0)
                   (let-view #:mut ([tx (slice-at txs 0)])
                     (set! rc (rt-stage-schema-change! dbh (shared-clone ssh) is-temp own-sc st tx ccsh #f new-cat-opt))
                     (let ([perr (sqlite_io_take_page_err)])
                       (when (!= perr 0)
                         (set! rc (rt-page-err-to-rc perr))
                         (rt-ddl-set-db-err-bytes! dbh rc (rt-page-err-to-msg perr)))))))])))
        (when (and (= rc RT_SQLITE_OK) (rt-dml-cat-some? new-cat-opt))
          (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
            (when (> xn 0)
              (let-view #:mut ([db (slice-at xs 0)])
                (set! rc (rt-db-commit-ddl-locked! db ssh tx-box new-cat-opt))))))
        (let-view ([sdb (shared-deref ssh)]) (rt-engine-tx-free! sdb tx-box stripe))
        (let ([empty-msg (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
                           (or (= xn 0)
                               (let-view ([db (slice-at xs 0)])
                                 (with-view ([em db -> errmsg]) (= (bytes-len em) 0)))))])
          (mut-set! ob1 empty-msg))
        rc]
       [(= op 7)
        (let-view ([sdb (shared-deref ssh)])
          (mut-set! out-u (if (field sdb is-object)
                              (with-view ([eng sdb -> engine]) (db-engine-cow-flushed-txid eng))
                              0))
          (mut-set! ob1 is-temp)
          (mut-set! ob2 (field sdb is-object))
          (mut-set! ob3 (field sdb is-cow)))
        (let ([t-ro (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
                      (and (> xn 0)
                           (let-view ([db (slice-at xs 0)])
                             (cond
                               [is-temp
                                (with-view ([tb db -> temp-db])
                                  (let-view ([(ts tn) (optional-box-view tb)])
                                    (and (> tn 0)
                                         (let-view ([tdb (slice-at ts 0)])
                                           (with-view ([t tdb -> tx])
                                             (let-view ([(txs txn) (optional-box-view t)])
                                               (and (> txn 0) (let-view ([tx (slice-at txs 0)]) (field tx read-only)))))))))]
                               [(>= att-idx 0)
                                (with-view ([att db -> attached])
                                  (let-view ([(as an) (vec-slice att)])
                                    (let ([au (zext u64 att-idx)])
                                      (and (< au an)
                                           (let-view ([adb (slice-at as au)])
                                             (with-view ([t adb -> tx])
                                               (let-view ([(txs txn) (optional-box-view t)])
                                                 (and (> txn 0) (let-view ([tx (slice-at txs 0)]) (field tx read-only))))))))))]
                               [else #f]))))])
          (mut-set! ob4 t-ro))
        0]
       [(= op 8)
        (let-view ([sdb (shared-deref ssh)])
          (when (> (with-view ([eng sdb -> engine]) (db-engine-cow-flushed-txid eng)) arg-u)
            (rt-sdb-note-local-publish! sdb)))
        0]
       [else 0])]))

(define-fn (rt-exec-ddl-on-sdb-staged! [dbh : u64] [sdb-sh : (Shared RtSharedDb)]
                                       [is-temp : bool] [att-idx : i32]
                                       [st : (Ref SqlStatement)]) -> i32
  #:effects (RtMaterializeCursors)
  (var [has-db-tx : bool #f])
  (var [db-tx-ro : bool #f])
  (when (!= dbh 0)
    (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
      (when (> xn 0)
        (let-view ([db (slice-at xs 0)])
          (with-view ([t db -> tx])
            (let-view ([(txs txn) (optional-box-view t)])
              (when (> txn 0)
                (set! has-db-tx #t)
                (set! db-tx-ro (let-view ([tx (slice-at txs 0)]) (field tx read-only))))))))))
  (let ([tgt-sdb (SdbSome sdb-sh)])
    (handle
      (sql-ddl-exec-staged! has-db-tx db-tx-ro)
      [(StmtSetDbError code msg n) (rt-ddl-set-db-err-slice! dbh code msg n)]
      [(DdlOp op au ou b1 b2 b3 b4) (rt-ddl-handle-op! dbh st tgt-sdb is-temp att-idx op au ou b1 b2 b3 b4)])))

(define-fn (rt-exec-ddl! [dbh : u64] [st : (Ref SqlStatement)]) -> i32
  #:effects (RtMaterializeCursors)
  (when (= dbh 0) (return RT_SQLITE_MISUSE))
  (var [has-db-tx : bool #f])
  (var [db-ro : bool #f])
  (var [db-tx-ro : bool #f])
  (var [tgt-sdb : OptSharedDb (SdbNone)])
  (var [tgt-is-temp : bool #f])
  (var [tgt-att-idx : i32 -1])
  (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
    (when (> xn 0)
      (let-view ([db (slice-at xs 0)])
        (set! tgt-sdb (rt-db-main-sdb db))
        (set! db-ro (!= (bitand (field db open-flags) RT_SQLITE_OPEN_READONLY) 0))
        (with-view ([t db -> tx])
          (let-view ([(txs txn) (optional-box-view t)])
            (when (> txn 0)
              (set! has-db-tx #t)
              (set! db-tx-ro (let-view ([tx (slice-at txs 0)]) (field tx read-only)))))))))
  (handle
    (sql-ddl-exec! st has-db-tx db-ro db-tx-ro)
    [(StmtSetDbError code msg n) (rt-ddl-set-db-err-slice! dbh code msg n)]
    [(DdlResolve mode nm is-temp create-temp ohs)
     (let ([eb (bytes-empty)])
       (var [r : i32 1])
       (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
         (when (> xn 0)
           (let-view #:mut ([db (slice-at xs 0)])
             (cond
               [(= mode 0)
                (let ([has-sc (not (cstring-null? nm))])
                  (var [res : RtResolvedObj
                         (let-view ([(ns nn) (rt-opt-cstr-view has-sc nm eb)])
                           (rt-db-resolve-schema-target! db has-sc ns nn is-temp create-temp))])
                  (set! r (field res kind))
                  (set! tgt-sdb (replace-field! res sdb (SdbNone)))
                  (set! tgt-is-temp (field res is-temp))
                  (set! tgt-att-idx (field res att-idx)))]
               [(= mode 1)
                (var [res : RtResolvedObj
                       (let-view ([(ns nn) (rt-opt-cstr-view (not (cstring-null? nm)) nm eb)]
                                  [(es en) (bytes-slice eb)])
                         (rt-db-resolve-table-or-view! db #f es en ns nn))])
                (if (> (field res kind) 0)
                    (begin
                      (set! tgt-sdb (replace-field! res sdb (SdbNone)))
                      (set! tgt-is-temp (field res is-temp))
                      (set! tgt-att-idx (field res att-idx)))
                    (begin
                      (set! tgt-sdb (rt-db-main-sdb db))
                      (set! tgt-is-temp #f)
                      (set! tgt-att-idx -1)))
                (set! r 1)]
               [else
                ;; mode 2: unqualified index, mode 3: unqualified trigger (temp -> main -> attached)
                (let ([is-idx (= mode 2)])
                  (let-view ([(ns nn) (rt-opt-cstr-view (not (cstring-null? nm)) nm eb)])
                    (var [found : bool #f])
                    (with-view #:mut ([tb db -> temp-db])
                      (let-view #:mut ([(ts tn) (optional-box-mut-view tb)])
                        (when (> tn 0)
                          (let-view #:mut ([tdb (slice-at ts 0)])
                            (let ([tc (rt-adb-get-catalog! tdb)])
                              (when (let-view ([c (shared-deref tc)]) (rt-ddl-cat-has-idx-or-trig? c ns nn is-idx))
                                (set! tgt-sdb (SdbSome (shared-clone (field tdb sdb))))
                                (set! tgt-is-temp #t)
                                (set! tgt-att-idx -1)
                                (set! found #t)))))))
                    (when (not found)
                      (let ([mc (rt-db-get-catalog! db)])
                        (when (let-view ([c (shared-deref mc)]) (rt-ddl-cat-has-idx-or-trig? c ns nn is-idx))
                          (set! tgt-sdb (rt-db-main-sdb db))
                          (set! tgt-is-temp #f)
                          (set! tgt-att-idx -1)
                          (set! found #t))))
                    (when (not found)
                      (with-view #:mut ([att db -> attached])
                        (let-view #:mut ([(as an) (vec-mut-slice att)])
                          (for-index ([ai an])
                            (when (not found)
                              (let-view #:mut ([adb (slice-at as ai)])
                                (let ([ac (rt-adb-get-catalog! adb)])
                                  (when (let-view ([c (shared-deref ac)]) (rt-ddl-cat-has-idx-or-trig? c ns nn is-idx))
                                    (set! tgt-sdb (SdbSome (shared-clone (field adb sdb))))
                                    (set! tgt-is-temp #f)
                                    (set! tgt-att-idx (trunc i32 ai))
                                    (set! found #t)))))))))))
                (set! r 1)]))))
       (mut-set! ohs (rt-dml-sdb-some? tgt-sdb))
       r)]
    [(DdlOp op au ou b1 b2 b3 b4)
     (rt-ddl-handle-op! dbh st tgt-sdb tgt-is-temp tgt-att-idx op au ou b1 b2 b3 b4)]))
