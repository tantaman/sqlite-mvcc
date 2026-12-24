#lang bedrock

;; Keep all parser pool access within the lifetime of the arena. The
;; statement, names and optional constant row can outlive both inputs.
(require bedrock/std/optional-box bedrock/std/cstring bedrock/std/vec
         bedrock/std/bytes-sugar "../common/bytes.rkt"
         "../grammar/sql-parser-ast.rkt" "../grammar/sql-parser.rkt" "../grammar/sql-parser-ddl.rkt"
         "sql-tree.rkt" "sql-resolve.rkt" "sql-table.rkt"
         (only-in "sql-catalog.rkt" schema-error!))

(provide SqlStatementInfo sql-parameter-index SqlAuthorize SqlTempView sql-authorize
         SqlPrepared sql-prepare! sql-prepare-ex! sql-prepare-expression! sql-prepare-select! sql-prepare-table!)

;; Statement metadata is independent of the active database and does not
;; need to inspect syntax again after prepare.
(define-struct SqlStatementInfo #:layout c
  [read-only : bool] [explain : u8] [cache-write : bool])

(define-fn (read-only? [s : (Ref SqlStatement)]) -> bool
  (let ([k (field s kind)])
    (cond
      [(= k STMT_PRAGMA)
       (with-view ([name s -> pragma-name] [arg s -> pragma-arg])
         (let-view ([(bs n) (cstring-view name)])
           (slice-match-ci bs n
             [("wal_checkpoint" "branch_sweep" "shrink_memory"
               "fts_optimize" "vec_compact" "vec_rebuild" "sync_remote") #f]
             [("user_version" "page_size" "synchronous" "fullfsync"
               "cache_size" "sync_ms" "max_stale_ms" "journal_mode") (= (cstring-len arg) 0)]
             [else #t])))]
      [else (or (= k STMT_SELECT) (= k STMT_EXPLAIN) (= k STMT_EXPLAIN_QP)
                (= k STMT_BEGIN) (= k STMT_COMMIT) (= k STMT_ROLLBACK)
                (= k STMT_SAVEPOINT) (= k STMT_RELEASE) (= k STMT_ROLLBACK_TO)
                (= k STMT_ATTACH) (= k STMT_DETACH))])))

(define-fn (cache-write? [s : (Ref SqlStatement)]) -> bool
  (let ([k (field s kind)])
    (and (or (= k STMT_INSERT) (= k STMT_UPDATE) (= k STMT_DELETE))
         (with-view ([q s -> with-ctes] [ret s -> returning-items])
           (and (box-empty? q) (= (boxed-slice-len ret) 0)))
         (cond
           [(= k STMT_INSERT)
            (with-view ([rows s -> insert-rows] [ups s -> upserts] [src s -> insert-select])
              (and (= (boxed-slice-len rows) 1) (= (boxed-slice-len ups) 0)
                   (not (field s default-values)) (box-empty? src)))]
           [(= k STMT_UPDATE) (= (field s conflict) CONFLICT_ABORT)]
           [else (with-view ([pred s -> where-expr]) (not (box-empty? pred)))]))))

(define-fn (statement-info [stmt : (Ref (OptionalBox SqlStatement))]) -> SqlStatementInfo
  (let-view ([(ss n) (optional-box-view stmt)])
    (if (= n 0) (SqlStatementInfo #t 0 #f)
        (let-view ([s (slice-at ss 0)])
          (let ([k (field s kind)])
            (SqlStatementInfo (read-only? s)
                              (cond [(= k STMT_EXPLAIN) 1] [(= k STMT_EXPLAIN_QP) 2] [else 0])
                              (cache-write? s)))))))

(define-fn (sql-parameter-index [s : (Ref SqlStatement)] [key : (Ref (Slice u8 n))] [n : u64]) -> i32
  (with-view ([names s -> param-names])
    (let-view ([(xs count) (boxed-slice-view names)])
      (loop ([i : u64 0])
        (if (>= i count) 0
            (if (let-view ([name (slice-at xs i)])
                  (and (not (cstring-null? name))
                       (let-view ([(p m) (cstring-view name)])
                         (and (= m n) (slice-equal? p 0 key 0 n)))))
                (trunc i32 (+ i 1)) (recur (+! i 1))))))))

;; SQLite authorizer action numbers are part of the public C interface.
(define-const SQLITE_CREATE_INDEX : i32 1)
(define-const SQLITE_CREATE_TABLE : i32 2)
(define-const SQLITE_CREATE_TEMP_VIEW : i32 6)
(define-const SQLITE_CREATE_TRIGGER : i32 7)
(define-const SQLITE_CREATE_VIEW : i32 8)
(define-const SQLITE_DELETE : i32 9)
(define-const SQLITE_DROP_INDEX : i32 10)
(define-const SQLITE_DROP_TABLE : i32 11)
(define-const SQLITE_DROP_TEMP_VIEW : i32 15)
(define-const SQLITE_DROP_TRIGGER : i32 16)
(define-const SQLITE_DROP_VIEW : i32 17)
(define-const SQLITE_INSERT : i32 18)
(define-const SQLITE_PRAGMA : i32 19)
(define-const SQLITE_SELECT : i32 21)
(define-const SQLITE_TRANSACTION : i32 22)
(define-const SQLITE_UPDATE : i32 23)
(define-const SQLITE_ATTACH : i32 24)
(define-const SQLITE_DETACH : i32 25)
(define-const SQLITE_ALTER_TABLE : i32 26)
(define-const SQLITE_REINDEX : i32 27)
(define-const SQLITE_ANALYZE : i32 28)
(define-const SQLITE_SAVEPOINT : i32 32)
;; Not one of SQLite's: a statement about a branch or a snapshot. Its names are
;; the keywords, such as "USE BRANCH", and the branch or snapshot.
(define-const SQLITE_MVCC_BRANCH : i32 1000)
(define-const SQLITE_VACUUM : i32 1001)

(define-struct SqlPrepared #:layout c
  [statement : (OptionalBox SqlStatement)] [literals : (OptionalBox SqlLiterals)]
  [next : u64] [eof : i32] [error-offset : i32] [info : SqlStatementInfo])

;; Column aliases are replaced before building a statement. Only public
;; preparation also checks rowid references: trigger bodies and backup DDL
;; resolve them against their execution scope. When `skip-lits` is true (used
;; by `sqlite3_exec` with a NULL callback and no authorizer), literal-only
;; SELECTs are still fully lexed and parsed but leave `out.eof = 2` without
;; boxing `SqlLiterals`.
(define-fn (sql-prepare-ex! [a : (Mut SqlAstArena)] [sql : (Ref (Slice u8 n))] [n : u64]
                            [off : u64] [public : bool] [skip-lits : bool] [out : (Mut SqlPrepared)]
                            [err : (Mut (Slice u8 cap))] [cap : u64]) -> Unit
  #:effects (LacksColumn)
  (var [eof : i32 0] [start : u64 0] [end : u64 0] [next : u64 n])
  (let ([root (sql-parse-stmt! sql n (min off n) a eof start end next)])
    (set-field! out statement (box-empty #:types (SqlStatement)))
    (set-field! out literals (box-empty #:types (SqlLiterals)))
    (set-field! out next next)
    (set-field! out eof eof)
    (set-field! out error-offset (field a err-offset))
    (cond
      [(!= (field a err) 0) (schema-error! a err cap)]
      [(= eof 0)
       (if (and skip-lits public (sql-is-literal-statement? a root))
           (set-field! out eof 2)
           (unless (and public (with-view #:mut ([stmt out -> literals])
                                 (sql-literal-statement! a sql n root stmt)))
             (if (sql-resolve! a sql n root public err cap)
                 (set-field! out statement (sql-statement a sql n root #t))
                 (set-field! out error-offset -1))))]
      [else (void)])
    (let ([info (with-view ([st out -> statement]) (statement-info st))])
      (set-field! out info info))))

(define-fn (sql-prepare! [a : (Mut SqlAstArena)] [sql : (Ref (Slice u8 n))] [n : u64]
                         [off : u64] [public : bool] [out : (Mut SqlPrepared)]
                         [err : (Mut (Slice u8 cap))] [cap : u64]) -> Unit
  #:effects (LacksColumn)
  (sql-prepare-ex! a sql n off public #f out err cap))

(define-fn (sql-prepare-expression! [a : (Mut SqlAstArena)] [sql : (Ref (Slice u8 n))] [n : u64]
                                    [err : (Mut (Slice u8 cap))] [cap : u64]) -> (OptionalBox SqlExpr)
  (let ([root (sql-parse-expr! sql n a)])
    (if (= (field a err) 0) (sql-expression a sql n root)
        (begin (schema-error! a err cap) (box-empty #:types (SqlExpr))))))

(define-fn (sql-prepare-select! [a : (Mut SqlAstArena)] [sql : (Ref (Slice u8 n))] [n : u64]
                                [err : (Mut (Slice u8 cap))] [cap : u64]) -> (OptionalBox SqlSelect)
  #:effects (LacksColumn)
  (let ([root (sql-parse-select! sql n a)])
    (if (= (field a err) 0)
        (begin (sql-resolve-select! a sql n root) (sql-select a sql n root))
        (begin (schema-error! a err cap) (box-empty #:types (SqlSelect))))))

(define-fn (sql-prepare-table! [sql : (Ref (Slice u8 n))] [n : u64]
                               [err : (Mut (Slice u8 cap))] [cap : u64]) -> (OptionalBox SqlTable)
  (let ([a (sql-ast-arena-new)])
    (ignore (sql-parse-table-schema! sql n a))
    (if (= (field a err) 0) (box-present (sql-table a sql n))
        (begin (schema-error! a err cap) (box-empty #:types (SqlTable))))))

;; The application sees only borrowed names, and may prepare another
;; statement on the same connection during the callback.
(define-effect (SqlAuthorize [action : i32] [a : (Ref CString)] [b : (Ref CString)]
                             [db : (Ref CString)]) -> i32 #:call)
(define-effect (SqlTempView [name : (Ref CString)]) -> bool #:call)

(define-fn (literal-name [b : Bytes]) -> CString
  (let-view ([(p n) (bytes-slice b)]) (cstring-copy p n)))

(define-fn (temporary? [s : (Ref SqlStatement)] [table : (Ref CString)]) -> bool
  #:effects (SqlTempView)
  (with-view ([name s -> schema-name])
    (if (cstring-null? name)
        (if (= (field s kind) STMT_CREATE_VIEW) (field s is-temp) (perform SqlTempView table))
        (or (field s is-temp)
            (let-view ([(p n) (cstring-view name)])
              (slice-match-ci p n [("temp" "temporary") #t] [else #f]))))))

(define-fn (authorize-tree [s : (Ref SqlStatement)] [db : (Ref CString)]) -> i32
  #:effects (SqlAuthorize SqlTempView)
  (let ([k (field s kind)] [nil (cstring-null)])
    (with-view ([table s -> table-name] [index s -> index-name])
      (cond
        [(= k STMT_INSERT) (perform SqlAuthorize SQLITE_INSERT table nil db)]
        [(= k STMT_UPDATE) (perform SqlAuthorize SQLITE_UPDATE table nil db)]
        [(= k STMT_DELETE) (perform SqlAuthorize SQLITE_DELETE table nil db)]
        [(= k STMT_CREATE_TABLE) (perform SqlAuthorize SQLITE_CREATE_TABLE table nil db)]
        [(= k STMT_DROP_TABLE) (perform SqlAuthorize SQLITE_DROP_TABLE table nil db)]
        [(= k STMT_CREATE_INDEX) (perform SqlAuthorize SQLITE_CREATE_INDEX index table db)]
        [(= k STMT_DROP_INDEX) (perform SqlAuthorize SQLITE_DROP_INDEX index nil db)]
        [(= k STMT_CREATE_TRIGGER) (perform SqlAuthorize SQLITE_CREATE_TRIGGER index table db)]
        [(= k STMT_DROP_TRIGGER) (perform SqlAuthorize SQLITE_DROP_TRIGGER index nil db)]
        [(or (= k STMT_CREATE_VIEW) (= k STMT_DROP_VIEW))
         (let ([create (= k STMT_CREATE_VIEW)])
           (if (temporary? s table)
               (let ([temp (literal-name (bytes-lit "temp"))])
                 (perform SqlAuthorize (if create SQLITE_CREATE_TEMP_VIEW SQLITE_DROP_TEMP_VIEW)
                          table nil temp))
               (perform SqlAuthorize (if create SQLITE_CREATE_VIEW SQLITE_DROP_VIEW) table nil db)))]
        [(or (= k STMT_ALTER_ADD_COL) (= k STMT_ALTER_RENAME_TABLE) (= k STMT_ALTER_RENAME_COL)
             (= k STMT_ALTER_DROP_COL) (= k STMT_ALTER_COL)
             (= k STMT_ALTER_ADD_CONSTRAINT) (= k STMT_ALTER_DROP_CONSTRAINT)
             (= k STMT_ALTER_TABLE_OPT)
             (= k STMT_CREATE_TYPE) (= k STMT_DROP_TYPE) (= k STMT_ALTER_TYPE))
         (perform SqlAuthorize SQLITE_ALTER_TABLE db table db)]
        [(= k STMT_PRAGMA)
         (with-view ([name s -> pragma-name] [arg s -> pragma-arg])
           (perform SqlAuthorize SQLITE_PRAGMA name arg db))]
        [(= k STMT_ATTACH) (perform SqlAuthorize SQLITE_ATTACH nil nil db)]
        [(= k STMT_DETACH) (perform SqlAuthorize SQLITE_DETACH nil nil db)]
        [(= k STMT_ANALYZE) (perform SqlAuthorize SQLITE_ANALYZE table nil db)]
        [(= k STMT_REINDEX) (perform SqlAuthorize SQLITE_REINDEX table nil db)]
        [(= k STMT_VACUUM) (perform SqlAuthorize SQLITE_VACUUM nil nil db)]
        [(and (>= k STMT_CREATE_BRANCH) (<= k STMT_DROP_SNAPSHOT))
         (let ([op (literal-name
                     (switch k
                       [STMT_CREATE_BRANCH (bytes-lit "CREATE BRANCH")]
                       [STMT_DROP_BRANCH (bytes-lit "DROP BRANCH")]
                       [STMT_USE_BRANCH (bytes-lit "USE BRANCH")]
                       [STMT_RESET_BRANCH (bytes-lit "RESET BRANCH")]
                       [STMT_PROMOTE_BRANCH (bytes-lit "PROMOTE BRANCH")]
                       [STMT_MERGE_BRANCH (bytes-lit "MERGE BRANCH")]
                       [STMT_CREATE_SNAPSHOT (bytes-lit "CREATE SNAPSHOT")]
                       [else (bytes-lit "DROP SNAPSHOT")]))])
           (perform SqlAuthorize SQLITE_MVCC_BRANCH op table db))]
        [(or (= k STMT_BEGIN) (= k STMT_COMMIT) (= k STMT_ROLLBACK)
             (= k STMT_SAVEPOINT) (= k STMT_RELEASE) (= k STMT_ROLLBACK_TO))
         (let ([op (literal-name
                     (cond [(or (= k STMT_BEGIN) (= k STMT_SAVEPOINT)) (bytes-lit "BEGIN")]
                           [(= k STMT_RELEASE) (bytes-lit "RELEASE")]
                           [(= k STMT_COMMIT) (bytes-lit "COMMIT")]
                           [else (bytes-lit "ROLLBACK")]))])
           (if (or (= k STMT_BEGIN) (= k STMT_COMMIT) (= k STMT_ROLLBACK))
               (perform SqlAuthorize SQLITE_TRANSACTION op nil db)
               (with-view ([name s -> savepoint-name])
                 (perform SqlAuthorize SQLITE_SAVEPOINT op name db))))]
        [else (perform SqlAuthorize SQLITE_SELECT nil nil db)]))))

(define-fn (sql-authorize [p : (Ref SqlPrepared)] [name : (Ref (Slice u8 n))] [n : u64]) -> i32
  #:effects (SqlAuthorize SqlTempView)
  (let ([db (cstring-copy name n)])
    (with-view ([stmt p -> statement])
      (let-view ([(xs count) (optional-box-view stmt)])
        (if (> count 0)
            (let-view ([s (slice-at xs 0)]) (authorize-tree s db))
            (let ([nil (cstring-null)]) (perform SqlAuthorize SQLITE_SELECT nil nil db)))))))
