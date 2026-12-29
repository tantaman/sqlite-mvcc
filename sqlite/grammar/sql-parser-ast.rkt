#lang bedrock

;; 0-Unsafe, Z3-Verified Flat Arena AST & Parser Cursor Primitives (`sqlite/sql-parser-ast.rkt`).
;;
;; Defines all C-ABI compatible flat index-based AST structs, `SqlAstArena`
;; (reusable across statements with zero per-parse heap allocations after warmup),
;; zero-copy `AstSpan` helpers, error formatting, parameter registration, and
;; bounds-proven scratch-stack pool committers.
;;
;; ZERO unsafe code, ZERO raw pointers, 100% freestanding & WASM-compatible.

(require (for-syntax racket/base)
         bedrock/std/vec
         bedrock/std/bytes-sugar
         "../common/bytes.rkt"
         "sql-lexer-safe.rkt")

(provide
  ;; Constants matching sqlite/engine/constants.brk
  SQLITE_INTEGER SQLITE_FLOAT SQLITE_TEXT SQLITE_BLOB SQLITE_NULL
  COLL_BINARY COLL_NOCASE COLL_RTRIM COLL_CUSTOM_UNRESOLVED
  AFF_BLOB AFF_TEXT AFF_NUMERIC AFF_INTEGER AFF_REAL AFF_NONE
  STRICT_NONE STRICT_INT STRICT_INTEGER STRICT_REAL STRICT_TEXT STRICT_BLOB STRICT_ANY
  STRICT_BOOL STRICT_UUID STRICT_JSON STRICT_JSONB STRICT_ENUM STRICT_ARRAY STRICT_CUSTOM
  RICH_NONE RICH_BOOL RICH_UUID RICH_JSON RICH_JSONB RICH_ENUM RICH_ARRAY
  ELEM_ANY ELEM_INT ELEM_REAL ELEM_TEXT ELEM_BLOB ELEM_CUSTOM
  GEN_NONE GEN_VIRTUAL GEN_STORED
  FK_NO_ACTION FK_RESTRICT FK_CASCADE FK_SET_NULL FK_SET_DEFAULT
  TRIG_BEFORE TRIG_AFTER TRIG_INSERT TRIG_UPDATE TRIG_DELETE
  IDX_KIND_BTREE IDX_KIND_FTS IDX_KIND_VEC_FLAT IDX_KIND_VEC_IVF
  FTS_OPT_STEM_NONE FTS_OPT_STEM_PORTER FTS_OPT_STEM_CODE
  VEC_OPT_METRIC_COSINE VEC_OPT_METRIC_L2 VEC_OPT_METRIC_DOT VEC_OPT_METRIC_HAMMING
  VEC_OPT_QUANT_F32 VEC_OPT_QUANT_F16 VEC_OPT_QUANT_SQ8 VEC_OPT_QUANT_BIT
  MVCC_MAX_EXPR_DEPTH
  EXPR_LIT EXPR_PARAM EXPR_COL EXPR_UNARY EXPR_BIN EXPR_IS_NULL EXPR_IS
  EXPR_BETWEEN EXPR_IN_LIST EXPR_IN_SUBQ EXPR_LIKE EXPR_GLOB EXPR_CASE
  EXPR_CAST EXPR_FUNC EXPR_WINDOW EXPR_RAISE EXPR_EXISTS EXPR_SUBQ EXPR_COLLATE
  EXPR_FLAG_NEGATED EXPR_FLAG_DISTINCT EXPR_FLAG_STAR EXPR_FLAG_INT64_MIN EXPR_FLAG_BOOL
  WIN_FRAME_NONE WIN_FRAME_ROWS WIN_FRAME_RANGE WIN_FRAME_GROUPS
  WIN_BOUND_UNBOUNDED_PRECEDING WIN_BOUND_PRECEDING WIN_BOUND_CURRENT_ROW
  WIN_BOUND_FOLLOWING WIN_BOUND_UNBOUNDED_FOLLOWING
  JOIN_NONE JOIN_INNER JOIN_LEFT JOIN_CROSS
  COMP_NONE COMP_UNION COMP_UNION_ALL COMP_INTERSECT COMP_EXCEPT
  CONFLICT_ABORT CONFLICT_IGNORE CONFLICT_REPLACE
  AS_OF_NONE AS_OF_BRANCH AS_OF_SNAPSHOT
  MERGE_CONFLICT_ABORT MERGE_CONFLICT_OURS MERGE_CONFLICT_THEIRS
  STMT_SELECT STMT_CREATE_TABLE STMT_DROP_TABLE STMT_CREATE_INDEX STMT_DROP_INDEX
  STMT_CREATE_TRIGGER STMT_DROP_TRIGGER STMT_CREATE_VIEW STMT_DROP_VIEW
  STMT_ALTER_ADD_COL STMT_ALTER_RENAME_TABLE STMT_ALTER_RENAME_COL
  STMT_ALTER_DROP_COL STMT_ALTER_COL STMT_ALTER_ADD_CONSTRAINT
  STMT_ALTER_DROP_CONSTRAINT STMT_ALTER_TABLE_OPT
  STMT_CREATE_TYPE STMT_DROP_TYPE STMT_ALTER_TYPE
  ALTER_COL_SET_TYPE ALTER_COL_SET_DEFAULT ALTER_COL_DROP_DEFAULT
  ALTER_COL_SET_NOT_NULL ALTER_COL_DROP_NOT_NULL
  ALTER_OPT_SET_STRICT ALTER_OPT_DROP_STRICT ALTER_DROP_PRIMARY_KEY
  ALTER_TYPE_ADD_VALUE ALTER_TYPE_RENAME_VALUE
  STMT_ATTACH STMT_DETACH STMT_INSERT STMT_UPDATE STMT_DELETE
  STMT_BEGIN STMT_COMMIT STMT_ROLLBACK STMT_SAVEPOINT STMT_RELEASE STMT_ROLLBACK_TO
  STMT_PRAGMA STMT_VACUUM STMT_ANALYZE STMT_REINDEX STMT_EXPLAIN STMT_EXPLAIN_QP
  STMT_CREATE_BRANCH STMT_DROP_BRANCH STMT_USE_BRANCH STMT_RESET_BRANCH
  STMT_PROMOTE_BRANCH STMT_MERGE_BRANCH STMT_CREATE_SNAPSHOT STMT_DROP_SNAPSHOT
  STMT_FLAG_IS_TEMP STMT_FLAG_IF_NOT_EXISTS STMT_FLAG_IF_EXISTS
  STMT_FLAG_IS_UNIQUE STMT_FLAG_DEFAULT_VALUES STMT_FLAG_READ_ONLY_TX
  STMT_FLAG_FORCE STMT_FLAG_SRC_SNAPSHOT
  STMT_FLAG_CASCADE STMT_FLAG_ENUM_BEFORE STMT_FLAG_ENUM_AFTER
  COL_FLAG_IS_PK COL_FLAG_IS_INT_PK COL_FLAG_AUTOINCREMENT COL_FLAG_NOT_NULL
  COL_FLAG_IS_UNIQUE COL_FLAG_HAS_DEFAULT COL_FLAG_HAS_CONST_DEFAULT COL_FLAG_CONST_BOOL
  SPAN_SQL SPAN_SLAB SPAN_NULL
  ;; Flat C-layout AST structs
  ExprFacts CoreFacts SelectFacts empty-expr-facts ast-entry
  AstSpan AstExpr AstSelectItem AstOrderItem AstWindowSpec AstFromItem AstRowSpan
  AstSelectCore AstCteDef AstSelectStmt AstUpsert AstStmt
  AstColDef AstFkDef AstTableSchema AstIndexSchema AstTriggerSchema AstViewSchema
  SqlAstArena SafeParserState
  ;; Macros & constructors
  append-lit!
  span-ci-eq-lit?
  span-push-const-to-slab!
  sp-cur-is-ident-ci-lit?
  sp-expect-lit!
  sp-parse-ident-lit!
  sp-parse-schema-ident-lit!
  span-null span-sql span-slab span-is-null?
  ast-expr-empty ast-select-item-empty ast-order-item-empty ast-window-empty
  ast-from-item-empty ast-select-core-empty ast-cte-empty ast-select-stmt-empty
  ast-upsert-empty ast-stmt-empty ast-col-def-empty ast-fk-def-empty
  ast-table-schema-empty ast-index-schema-empty ast-trigger-schema-empty ast-view-schema-empty
  sql-ast-arena-new sql-ast-arena-reset!
  ;; Span & string utilities
  ascii-lower-u8
  span-get-byte
  span-trim-sql
  span-from-tok
  span-from-tok-raw
  span-append-to-bytes!
  span-push-lit-to-slab!
  span-ci-eq-bytes?
  span-ci-eq?
  span-eq?
  span-contains-ci-bytes?
  span-fmt-i64-to-slab!
  ;; Parser cursor & error reporting
  sp-new sp-init! sp-advance! sp-peek-kind! sp-peek-tok! sp-match! sp-rewind!
  sp-error-msg! sp-error-near! sp-error-expected! sp-error-prefix-span! sp-error-prefix-span-suffix!
  sp-expect!
  tok-is-ident-like? tok-is-implicit-alias?
  sp-try-parse-ident! sp-parse-ident! sp-parse-schema-ident!
  sp-register-param!
  ;; Arena pool allocators & scratch committers
  ast-expr-update-height!
  ast-push-window! ast-push-stmt!
  ast-commit-i32-scratch! ast-commit-span-scratch! ast-commit-sel-items-scratch!
  ast-commit-order-items-scratch! ast-commit-from-items-scratch!
  ast-commit-ctes-scratch! ast-commit-row-spans-scratch! ast-commit-upserts-scratch!)

;; ============================================================================
;; Compile-Time Literal Appending Macro (Zero Allocation)
;; ============================================================================

(define-syntax (append-lit! stx)
  (syntax-case stx ()
    [(_ dst str)
     (let* ([bs (bytes->list (string->bytes/utf-8 (syntax-e #'str)))]
            [pushes
             (for/list ([b (in-list bs)])
               #`(bytes-push! dst (trunc u8 #,(datum->syntax stx b))))])
       #`(begin #,@pushes))]))

;; Zero-allocation case-insensitive comparison of an `AstSpan` against a compile-time literal.
;; Rejects on length mismatch in a single comparison; never heap-allocates.
(define-syntax (span-ci-eq-lit? stx)
  (syntax-case stx ()
    [(_ sql slen slab sp-expr str)
     (let* ([bs (bytes->list (string->bytes/utf-8 (syntax-e #'str)))]
            [n  (length bs)]
            [checks
             (for/list ([b (in-list bs)] [i (in-naturals)])
               (define lo (if (and (>= b 65) (<= b 90)) (+ b 32) b))
               #`(= (ascii-lower-u8 (span-get-byte sql slen slab spv #,(datum->syntax stx i)))
                    (trunc u8 #,(datum->syntax stx lo))))])
       #`(let ([spv sp-expr])
           (and (!= (field spv in-slab) SPAN_NULL)
                (= (field spv len) #,(datum->syntax stx n))
                #,@checks)))]))

;; Zero-allocation push of a compile-time string literal into `a.slab`.
(define-syntax (span-push-const-to-slab! stx)
  (syntax-case stx ()
    [(_ a str)
     (let ([n (bytes-length (string->bytes/utf-8 (syntax-e #'str)))])
       #`(with-view #:mut ([sl (field a slab)])
           (let ([off0 (bytes-len sl)])
             (append-lit! sl str)
             (span-slab off0 #,(datum->syntax stx n)))))]))

;; Zero-allocation check whether current token is `TOK_IDENT` matching `str` (ASCII CI).
(define-syntax (sp-cur-is-ident-ci-lit? stx)
  (syntax-case stx ()
    [(_ sql slen ps a str)
     #'(and (= (with-view ([cur (field ps cur)]) (field cur kind)) TOK_IDENT)
            (let ([sp (with-view ([cur (field ps cur)]) (span-from-tok cur))])
              (with-view ([sl (field a slab)])
                (span-ci-eq-lit? sql slen sl sp str))))]))

;; Zero-allocation happy-path expect: `bytes-lit` is only constructed on syntax error.
(define-syntax (sp-expect-lit! stx)
  (syntax-case stx ()
    [(_ sql slen ps a tok-expr str)
     #'(if (= (with-view ([cur (field ps cur)]) (field cur kind)) tok-expr)
           (sp-advance! sql slen ps a)
           (let ([w (bytes-lit str)])
             (sp-error-expected! sql slen ps a w)))]))

;; Zero-allocation happy-path identifier parse.
(define-syntax (sp-parse-ident-lit! stx)
  (syntax-case stx ()
    [(_ sql slen ps a str)
     #'(let ([sp (sp-try-parse-ident! sql slen ps a)])
         (if (span-is-null? sp)
             (begin
               (let ([w (bytes-lit str)])
                 (sp-error-expected! sql slen ps a w))
               (span-sql 0 0))
             sp))]))

;; Zero-allocation happy-path `[schema.]ident` parse.
(define-syntax (sp-parse-schema-ident-lit! stx)
  (syntax-case stx ()
    [(_ sql slen ps a str out-schema)
     #'(let ([first (sp-parse-ident-lit! sql slen ps a str)])
         (mut-set! out-schema (span-null))
         (if (sp-match! sql slen ps a TOK_DOT)
             (begin
               (mut-set! out-schema first)
               (sp-parse-ident-lit! sql slen ps a str))
             first))]))

;; ============================================================================
;; Constants (exact match to sqlite/engine/constants.brk)
;; ============================================================================

(define-const SQLITE_INTEGER : i32 1)
(define-const SQLITE_FLOAT   : i32 2)
(define-const SQLITE_TEXT    : i32 3)
(define-const SQLITE_BLOB    : i32 4)
(define-const SQLITE_NULL    : i32 5)

(define-const COLL_BINARY            : u8 0)
(define-const COLL_NOCASE            : u8 1)
(define-const COLL_RTRIM             : u8 2)
(define-const COLL_CUSTOM_UNRESOLVED : u8 255)

(define-const AFF_BLOB    : u8 0)
(define-const AFF_TEXT    : u8 1)
(define-const AFF_NUMERIC : u8 2)
(define-const AFF_INTEGER : u8 3)
(define-const AFF_REAL    : u8 4)
(define-const AFF_NONE    : u8 5)

(define-const STRICT_NONE    : u8 0)
(define-const STRICT_INT     : u8 1)
(define-const STRICT_INTEGER : u8 2)
(define-const STRICT_REAL    : u8 3)
(define-const STRICT_TEXT    : u8 4)
(define-const STRICT_BLOB    : u8 5)
(define-const STRICT_ANY     : u8 6)
(define-const STRICT_BOOL    : u8 7)
(define-const STRICT_UUID    : u8 8)
(define-const STRICT_JSON    : u8 9)
(define-const STRICT_JSONB   : u8 10)
(define-const STRICT_ENUM    : u8 11)
(define-const STRICT_ARRAY   : u8 12)
(define-const STRICT_CUSTOM  : u8 13)

(define-const RICH_NONE      : u8 0)
(define-const RICH_BOOL      : u8 1)
(define-const RICH_UUID      : u8 2)
(define-const RICH_JSON      : u8 3)
(define-const RICH_JSONB     : u8 4)
(define-const RICH_ENUM      : u8 5)
(define-const RICH_ARRAY     : u8 6)
(define-const ELEM_ANY       : u8 0)
(define-const ELEM_INT       : u8 10)
(define-const ELEM_REAL      : u8 11)
(define-const ELEM_TEXT      : u8 12)
(define-const ELEM_BLOB      : u8 13)
(define-const ELEM_CUSTOM    : u8 14)

(define-const GEN_NONE    : u8 0)
(define-const GEN_VIRTUAL : u8 1)
(define-const GEN_STORED  : u8 2)

(define-const FK_NO_ACTION   : i32 0)
(define-const FK_RESTRICT    : i32 1)
(define-const FK_CASCADE     : i32 2)
(define-const FK_SET_NULL    : i32 3)
(define-const FK_SET_DEFAULT : i32 4)

(define-const TRIG_BEFORE : i32 0)
(define-const TRIG_AFTER  : i32 1)
(define-const TRIG_INSERT : i32 0)
(define-const TRIG_UPDATE : i32 1)
(define-const TRIG_DELETE : i32 2)

(define-const IDX_KIND_BTREE         : u8 0)
(define-const IDX_KIND_FTS           : u8 1)
(define-const IDX_KIND_VEC_FLAT      : u8 2)
(define-const IDX_KIND_VEC_IVF       : u8 3)
(define-const FTS_OPT_STEM_NONE      : u8 0)
(define-const FTS_OPT_STEM_PORTER    : u8 1)
(define-const FTS_OPT_STEM_CODE      : u8 2)
(define-const VEC_OPT_METRIC_COSINE  : u8 0)
(define-const VEC_OPT_METRIC_L2      : u8 1)
(define-const VEC_OPT_METRIC_DOT     : u8 2)
(define-const VEC_OPT_METRIC_HAMMING : u8 3)
(define-const VEC_OPT_QUANT_F32      : u8 0)
(define-const VEC_OPT_QUANT_F16      : u8 1)
(define-const VEC_OPT_QUANT_SQ8      : u8 2)
(define-const VEC_OPT_QUANT_BIT      : u8 3)

(define-const MVCC_MAX_EXPR_DEPTH : i32 1000)

(define-const EXPR_LIT     : i32 0)
(define-const EXPR_PARAM   : i32 1)
(define-const EXPR_COL     : i32 2)
(define-const EXPR_UNARY   : i32 3)
(define-const EXPR_BIN     : i32 4)
(define-const EXPR_IS_NULL : i32 5)
(define-const EXPR_IS      : i32 6)
(define-const EXPR_BETWEEN : i32 7)
(define-const EXPR_IN_LIST : i32 8)
(define-const EXPR_IN_SUBQ : i32 9)
(define-const EXPR_LIKE    : i32 10)
(define-const EXPR_GLOB    : i32 11)
(define-const EXPR_CASE    : i32 12)
(define-const EXPR_CAST    : i32 13)
(define-const EXPR_FUNC    : i32 14)
(define-const EXPR_WINDOW  : i32 15)
(define-const EXPR_RAISE   : i32 16)
(define-const EXPR_EXISTS  : i32 17)
(define-const EXPR_SUBQ    : i32 18)
(define-const EXPR_COLLATE : i32 19)

(define-const EXPR_FLAG_NEGATED   : u8 1)
(define-const EXPR_FLAG_DISTINCT  : u8 2)
(define-const EXPR_FLAG_STAR      : u8 4)
(define-const EXPR_FLAG_INT64_MIN : u8 8)
(define-const EXPR_FLAG_BOOL      : u8 16)

(define-const WIN_FRAME_NONE   : i32 0)
(define-const WIN_FRAME_ROWS   : i32 1)
(define-const WIN_FRAME_RANGE  : i32 2)
(define-const WIN_FRAME_GROUPS : i32 3)

(define-const WIN_BOUND_UNBOUNDED_PRECEDING : i32 0)
(define-const WIN_BOUND_PRECEDING           : i32 1)
(define-const WIN_BOUND_CURRENT_ROW         : i32 2)
(define-const WIN_BOUND_FOLLOWING           : i32 3)
(define-const WIN_BOUND_UNBOUNDED_FOLLOWING : i32 4)

(define-const JOIN_NONE  : i32 0)
(define-const JOIN_INNER : i32 1)
(define-const JOIN_LEFT  : i32 2)
(define-const JOIN_CROSS : i32 3)

(define-const COMP_NONE      : i32 0)
(define-const COMP_UNION     : i32 1)
(define-const COMP_UNION_ALL : i32 2)
(define-const COMP_INTERSECT : i32 3)
(define-const COMP_EXCEPT    : i32 4)

(define-const CONFLICT_ABORT   : i32 0)
(define-const CONFLICT_IGNORE  : i32 1)
(define-const CONFLICT_REPLACE : i32 2)

(define-const AS_OF_NONE     : i32 0)
(define-const AS_OF_BRANCH   : i32 1)
(define-const AS_OF_SNAPSHOT : i32 2)

(define-const MERGE_CONFLICT_ABORT  : i32 0)
(define-const MERGE_CONFLICT_OURS   : i32 1)
(define-const MERGE_CONFLICT_THEIRS : i32 2)

(define-const STMT_SELECT             : i32 0)
(define-const STMT_CREATE_TABLE       : i32 1)
(define-const STMT_DROP_TABLE         : i32 2)
(define-const STMT_CREATE_INDEX       : i32 3)
(define-const STMT_DROP_INDEX         : i32 4)
(define-const STMT_CREATE_TRIGGER     : i32 5)
(define-const STMT_DROP_TRIGGER       : i32 6)
(define-const STMT_CREATE_VIEW        : i32 7)
(define-const STMT_DROP_VIEW          : i32 8)
(define-const STMT_ALTER_ADD_COL      : i32 9)
(define-const STMT_ALTER_RENAME_TABLE : i32 10)
(define-const STMT_ALTER_RENAME_COL   : i32 11)
(define-const STMT_ATTACH             : i32 12)
(define-const STMT_DETACH             : i32 13)
(define-const STMT_INSERT             : i32 14)
(define-const STMT_UPDATE             : i32 15)
(define-const STMT_DELETE             : i32 16)
(define-const STMT_BEGIN              : i32 17)
(define-const STMT_COMMIT             : i32 18)
(define-const STMT_ROLLBACK           : i32 19)
(define-const STMT_SAVEPOINT          : i32 20)
(define-const STMT_RELEASE            : i32 21)
(define-const STMT_ROLLBACK_TO        : i32 22)
(define-const STMT_PRAGMA             : i32 23)
(define-const STMT_VACUUM             : i32 24)
(define-const STMT_ANALYZE            : i32 25)
(define-const STMT_EXPLAIN            : i32 26)
(define-const STMT_EXPLAIN_QP         : i32 27)
(define-const STMT_CREATE_BRANCH      : i32 28)
(define-const STMT_DROP_BRANCH        : i32 29)
(define-const STMT_USE_BRANCH         : i32 30)
(define-const STMT_RESET_BRANCH       : i32 31)
(define-const STMT_PROMOTE_BRANCH     : i32 32)
(define-const STMT_MERGE_BRANCH       : i32 33)
(define-const STMT_CREATE_SNAPSHOT    : i32 34)
(define-const STMT_DROP_SNAPSHOT      : i32 35)
(define-const STMT_ALTER_DROP_COL     : i32 36)
(define-const STMT_ALTER_COL          : i32 37)
(define-const STMT_ALTER_ADD_CONSTRAINT  : i32 38)
(define-const STMT_ALTER_DROP_CONSTRAINT : i32 39)
(define-const STMT_ALTER_TABLE_OPT    : i32 40)
(define-const STMT_CREATE_TYPE        : i32 41)
(define-const STMT_DROP_TYPE          : i32 42)
(define-const STMT_ALTER_TYPE         : i32 43)
(define-const STMT_REINDEX            : i32 44)

(define-const ALTER_COL_SET_TYPE      : i32 1)
(define-const ALTER_COL_SET_DEFAULT   : i32 2)
(define-const ALTER_COL_DROP_DEFAULT  : i32 3)
(define-const ALTER_COL_SET_NOT_NULL  : i32 4)
(define-const ALTER_COL_DROP_NOT_NULL : i32 5)
(define-const ALTER_OPT_SET_STRICT    : i32 6)
(define-const ALTER_OPT_DROP_STRICT   : i32 7)
(define-const ALTER_DROP_PRIMARY_KEY  : i32 8)

(define-const ALTER_TYPE_ADD_VALUE    : i32 1)
(define-const ALTER_TYPE_RENAME_VALUE : i32 2)

(define-const STMT_FLAG_IS_TEMP        : u32 1)
(define-const STMT_FLAG_IF_NOT_EXISTS  : u32 2)
(define-const STMT_FLAG_IF_EXISTS      : u32 4)
(define-const STMT_FLAG_IS_UNIQUE      : u32 8)
(define-const STMT_FLAG_DEFAULT_VALUES : u32 16)
(define-const STMT_FLAG_READ_ONLY_TX   : u32 32)
(define-const STMT_FLAG_FORCE          : u32 64)
(define-const STMT_FLAG_SRC_SNAPSHOT   : u32 128)
(define-const STMT_FLAG_CASCADE        : u32 256)
(define-const STMT_FLAG_ENUM_BEFORE    : u32 512)
(define-const STMT_FLAG_ENUM_AFTER     : u32 1024)

(define-const COL_FLAG_IS_PK             : u32 1)
(define-const COL_FLAG_IS_INT_PK         : u32 2)
(define-const COL_FLAG_AUTOINCREMENT     : u32 4)
(define-const COL_FLAG_NOT_NULL          : u32 8)
(define-const COL_FLAG_IS_UNIQUE         : u32 16)
(define-const COL_FLAG_HAS_DEFAULT       : u32 32)
(define-const COL_FLAG_HAS_CONST_DEFAULT : u32 64)
(define-const COL_FLAG_CONST_BOOL        : u32 128)

(define-const SPAN_SQL  : u8 0)
(define-const SPAN_SLAB : u8 1)
(define-const SPAN_NULL : u8 2)

;; ============================================================================
;; C-Layout Flat Arena AST Structs (Exact Mirror in sqlite/engine/types.brk)
;; ============================================================================

;; An absent select or expression has index -1. Check every arena offset
;; against the owning vector before copying out its plain descriptor.
(define-syntax (ast-entry stx)
  (syntax-case stx ()
    [(_ a member index empty)
     #'(let ([k (zext u64 index)])
         (with-view ([pool a -> member])
           (let-view ([(items nitems) (vec-slice pool)])
             (if (< k nitems) (slice-ref items k) empty))))]))

(define-struct AstSpan #:layout c
  [off     : u64]
  [len     : u64]
  [in-slab : u8]
  [pad0    : u8]
  [pad1    : u16]
  [pad2    : u32])

(define-fn (span-null) -> AstSpan #:inline always
  (AstSpan 0 0 SPAN_NULL 0 0 0))

(define-fn (span-sql [off : u64] [len : u64]) -> AstSpan #:inline always
  (AstSpan off len SPAN_SQL 0 0 0))

(define-fn (span-slab [off : u64] [len : u64]) -> AstSpan #:inline always
  (AstSpan off len SPAN_SLAB 0 0 0))

(define-fn (span-is-null? [sp : AstSpan]) -> bool #:inline always
  (= (field sp in-slab) SPAN_NULL))

(define-struct ExprFacts #:layout c
  [rowids : u8] [subquery : bool] [window : bool] [aggregate : bool]
  [scalar-id : u32] [aggregate-id : u32] [extension-id : i32]
  ;; Arena index of the COLLATE that applies to this value, or zero.
  [collate : i32])
(define-struct CoreFacts #:layout c
  [aliases : u8] [join-rowids : bool] [rowids : bool] [nested : bool]
  [qualified : bool] [window : bool] [aggregate : bool] [outer : bool])
(define-struct SelectFacts #:layout c
  [rowids : bool] [single-read : bool] [early-stop : bool])

(define-fn (empty-expr-facts) -> ExprFacts #:inline always
  (ExprFacts 0 #f #f #f 0 0 0 0))

(define-struct AstExpr #:layout c
  [kind      : i32]
  [op        : i32]
  [lit-type  : i32]
  [param-idx : i32]
  [ival      : i64]
  [fval      : f64]
  [lit-span  : AstSpan]
  [tbl       : AstSpan]
  [col       : AstSpan]
  [raw-sql   : AstSpan]
  [a         : i32]   ; of a function call: the FILTER condition
  [b         : i32]
  [c         : i32]
  [list-off  : i32]
  [list-len  : i32]
  [whens-off : i32]
  [thens-off : i32]
  [n-whens   : i32]
  [subq      : i32]
  [win       : i32]
  [height    : u16]
  [collation : u8]
  [flags     : u8]
  [facts     : ExprFacts])

(define-fn (ast-expr-empty [k : i32]) -> AstExpr #:inline always
  (AstExpr k 0 SQLITE_NULL 0 0 0.0
           (span-null) (span-null) (span-null) (span-null)
           -1 -1 -1 0 0 0 0 0 -1 -1
           1 COLL_BINARY 0 (empty-expr-facts)))

(define-struct AstSelectItem #:layout c
  [expr     : i32]
  [is-star  : i32]
  [alias    : AstSpan]
  [star-tbl : AstSpan])

(define-fn (ast-select-item-empty) -> AstSelectItem #:inline always
  (AstSelectItem -1 0 (span-null) (span-null)))

(define-struct AstOrderItem #:layout c
  [expr        : i32]
  [desc        : i32]
  [nulls-order : i32]
  [pad         : i32])

(define-fn (ast-order-item-empty) -> AstOrderItem #:inline always
  (AstOrderItem -1 0 0 0))

(define-struct AstWindowSpec #:layout c
  [part-off   : i32]
  [n-part     : i32]
  [order-off  : i32]
  [n-order    : i32]
  [frame-mode : i32]
  [start-kind : i32]
  [start-expr : i32]
  [end-kind   : i32]
  [end-expr   : i32]
  [pad        : i32])

(define-fn (ast-window-empty) -> AstWindowSpec #:inline always
  (AstWindowSpec 0 0 0 0 WIN_FRAME_NONE 0 -1 0 -1 0))

(define-struct AstFromItem #:layout c
  [schema-name  : AstSpan]
  [table-name   : AstSpan]
  [alias        : AstSpan]
  [indexed-by   : AstSpan]
  [as-of-name   : AstSpan]
  [tvf-col      : AstSpan]
  [subq         : i32]
  [join-kind    : i32]
  [natural      : i32]
  [not-indexed  : i32]
  [on-expr      : i32]
  [using-off    : i32]
  [n-using      : i32]
  [as-of-kind   : i32]
  [is-tvf       : i32]
  [tvf-args-off : i32]
  [n-tvf-args   : i32]
  [tvf-expr     : i32])

(define-fn (ast-from-item-empty) -> AstFromItem #:inline always
  (AstFromItem (span-null) (span-null) (span-null) (span-null) (span-null) (span-null)
               -1 JOIN_NONE 0 0 -1 0 0 0 0 0 0 -1))

(define-struct AstRowSpan #:layout c
  [expr-off : i32]
  [expr-len : i32])

(define-struct AstSelectCore #:layout c
  [is-values    : i32]
  [distinct     : i32]
  [val-rows-off : i32]
  [n-val-rows   : i32]
  [items-off    : i32]
  [n-items      : i32]
  [from-off     : i32]
  [n-from       : i32]
  [where-expr   : i32]
  [group-off    : i32]
  [n-group      : i32]
  [having-expr  : i32]
  [next-op      : i32]
  [next         : i32]
  [facts        : CoreFacts])

(define-fn (ast-select-core-empty) -> AstSelectCore #:inline always
  (AstSelectCore 0 0 0 0 0 0 0 0 -1 0 0 -1 COMP_NONE -1 (CoreFacts 0 #f #f #f #f #f #f #f)))

(define-struct AstCteDef #:layout c
  [name              : AstSpan]
  [cols-off          : i32]
  [n-cols            : i32]
  [materialized-hint : i32]
  [query             : i32])

(define-fn (ast-cte-empty) -> AstCteDef #:inline always
  (AstCteDef (span-null) 0 0 0 -1))

(define-struct AstSelectStmt #:layout c
  [recursive   : i32]
  [core        : i32]
  [ctes-off    : i32]
  [n-ctes      : i32]
  [order-off   : i32]
  [n-order     : i32]
  [limit-expr  : i32]
  [offset-expr : i32]
  [facts       : SelectFacts])

(define-fn (ast-select-stmt-empty) -> AstSelectStmt #:inline always
  (AstSelectStmt 0 -1 0 0 0 0 -1 -1 (SelectFacts #f #f #f)))

(define-struct AstUpsert #:layout c
  [target-off    : i32]
  [n-target      : i32]
  [target-where  : i32]
  [do-nothing    : i32]
  [set-cols-off  : i32]
  [set-exprs-off : i32]
  [n-sets        : i32]
  [update-where  : i32])

(define-fn (ast-upsert-empty) -> AstUpsert #:inline always
  (AstUpsert 0 0 -1 0 0 0 0 -1))

(define-struct AstStmt #:layout c
  [kind             : i32]
  [conflict         : i32]
  [flags            : u32]
  [select           : i32]
  [insert-select    : i32]
  [with-ctes        : i32]
  [inner-stmt       : i32]
  [attach-file-expr : i32]
  [where-expr       : i32]
  [col-names-off    : i32]
  [n-col-names      : i32]
  [ins-rows-off     : i32]
  [n-ins-rows       : i32]
  [upserts-off      : i32]
  [n-upserts        : i32]
  [set-cols-off     : i32]
  [set-exprs-off    : i32]
  [n-sets           : i32]
  [ret-off          : i32]
  [n-ret            : i32]
  [alter-subkind    : i32]
  [alter-expr       : i32]
  [raw-sql          : AstSpan]
  [schema-name      : AstSpan]
  [table-name       : AstSpan]
  [index-name       : AstSpan]
  [rename-to        : AstSpan]
  [attach-alias     : AstSpan]
  [alter-col-sql    : AstSpan]
  [alter-old-col    : AstSpan]
  [alter-new-col    : AstSpan]
  [savepoint-name    : AstSpan]
  [pragma-name       : AstSpan]
  [pragma-arg        : AstSpan]
  [branch-expires-sec : i64])

(define-fn (ast-stmt-empty) -> AstStmt #:inline always
  (AstStmt 0 CONFLICT_ABORT 0
           -1 -1 -1 -1 -1 -1
           0 0 0 0 0 0 0 0 0 0 0
           0 -1
           (span-null) (span-null) (span-null) (span-null)
           (span-null) (span-null) (span-null) (span-null)
           (span-null) (span-null) (span-null) (span-null)
           0))

;; --- Schema DDL Flat Structs ---

(define-struct AstColDef #:layout c
  [name           : AstSpan]
  [type-name      : AstSpan]
  [default-sql    : AstSpan]
  [gen-sql        : AstSpan]
  [const-span     : AstSpan]
  [custom-name    : AstSpan]
  [const-ival     : i64]
  [const-fval     : f64]
  [const-lit-type : i32]
  [default-expr   : i32]
  [gen-expr       : i32]
  [flags          : u32]
  [affinity       : u8]
  [collation      : u8]
  [strict-type    : u8]
  [gen-kind       : u8]
  [rich-type      : u8]
  [elem-rich-type : u8]
  [pad16          : u16])

(define-fn (ast-col-def-empty) -> AstColDef #:inline always
  (AstColDef (span-null) (span-null) (span-null) (span-null) (span-null) (span-null)
             0 0.0 SQLITE_NULL -1 -1 0
             AFF_BLOB COLL_BINARY STRICT_NONE GEN_NONE RICH_NONE RICH_NONE 0))

(define-struct AstFkDef #:layout c
  [parent-table    : AstSpan]
  [n-cols          : i32]
  [parent-cols-off : i32]
  [n-parent-cols   : i32]
  [on-delete       : i32]
  [on-update       : i32]
  [defer-flags     : i32]
  [child-cols      : (Array i32 16)])

(define-fn (ast-fk-def-empty) -> AstFkDef
  (AstFkDef (span-null) 0 0 0 FK_NO_ACTION FK_NO_ACTION 0
            (array-make 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0)))

(define-struct AstTableSchema #:layout c
  [name                 : AstSpan]
  [ncols                : i32]
  [int-pk-col           : i32]
  [n-pk-cols            : i32]
  [n-stored-or-plain    : i32]
  [n-gen-cols           : i32]
  [n-unique-groups      : i32]
  [checks-off           : i32]
  [n-checks             : i32]
  [n-fks                : i32]
  [without-rowid        : u8]
  [is-strict            : u8]
  [has-generated        : u8]
  [has-default-expr     : u8]
  [pk-cols              : (Array i32 16)]
  [pk-desc              : (Array u8 16)]
  [pk-colls             : (Array u8 16)]
  [pk-has-explicit-coll : (Array u8 16)]
  [gen-order            : (Array i32 64)]
  [unique-group-len     : (Array i32 16)]
  [unique-groups        : (Array i32 256)]
  [unique-group-colls   : (Array u8 256)]
  [unique-group-has-coll : (Array u8 256)]
  [column-end : u64])

(define-fn (ast-table-schema-empty) -> AstTableSchema
  (AstTableSchema (span-null) 0 -1 0 0 0 0 0 0 0 0 0 0 0
                  (array-repeat 0 16)
                  (array-repeat 0 16)
                  (array-repeat 0 16)
                  (array-repeat 0 16)
                  (array-repeat 0 64)
                  (array-repeat 0 16)
                  (array-repeat 0 256)
                  (array-repeat 0 256)
                  (array-repeat 0 256) 0))

(define-struct AstIndexSchema #:layout c
  [name              : AstSpan]
  [tbl-name          : AstSpan]
  [is-unique         : i32]
  [ncols             : i32]
  [cols-off          : i32]
  [vec-dims          : u32]
  [vec-lists         : u32]
  [vec-nprobe        : u32]
  [index-kind        : u8]
  [fts-stemmer       : u8]
  [fts-n-weights     : u8]
  [vec-metric        : u8]
  [vec-quant         : u8]
  [pad0              : u8]
  [pad1              : u8]
  [pad2              : u8]
  [colls             : (Array u8 16)]
  [has-explicit-coll : (Array u8 16)]
  [desc              : (Array u8 16)]
  [fts-weights       : (Array f64 16)]
  [where-expr        : i32])

(define-fn (ast-index-schema-empty) -> AstIndexSchema
  (AstIndexSchema (span-null) (span-null) 0 0 0 0 0 0
                  IDX_KIND_BTREE FTS_OPT_STEM_PORTER 0 VEC_OPT_METRIC_COSINE VEC_OPT_QUANT_F32 0 0 0
                  (array-make 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0)
                  (array-make 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0)
                  (array-make 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0)
                  (array-repeat 1.0 16)
                  -1))

(define-struct AstTriggerSchema #:layout c
  [name            : AstSpan]
  [tbl-name        : AstSpan]
  [when-sql        : AstSpan]
  [body-sql        : AstSpan]
  [timing          : i32]
  [event           : i32]
  [update-cols-off : i32]
  [n-update-cols   : i32])

(define-fn (ast-trigger-schema-empty) -> AstTriggerSchema
  (AstTriggerSchema (span-null) (span-null) (span-null) (span-null)
                    TRIG_BEFORE TRIG_INSERT 0 0))

(define-struct AstViewSchema #:layout c
  [name          : AstSpan]
  [select-sql    : AstSpan]
  [rest-sql      : AstSpan]
  [col-names-off : i32]
  [n-cols        : i32])

(define-fn (ast-view-schema-empty) -> AstViewSchema
  (AstViewSchema (span-null) (span-null) (span-null) 0 0))

;; ============================================================================
;; Reusable `SqlAstArena` (Zero Per-Parse Heap Allocations After Warmup!)
;; ============================================================================

(define-struct SqlAstArena #:layout c
  [slab             : Bytes]
  [errmsg           : Bytes]
  [err              : i32]
  [err-offset       : i32]
  [expr-depth       : i32]
  [stmt-depth       : i32]
  [param-names      : (Vec AstSpan)]
  [expr-pool        : (Vec i32)]
  [span-pool        : (Vec AstSpan)]
  [row-spans        : (Vec AstRowSpan)]
  [exprs            : (Vec AstExpr)]
  [sel-items        : (Vec AstSelectItem)]
  [order-items      : (Vec AstOrderItem)]
  [windows          : (Vec AstWindowSpec)]
  [from-items       : (Vec AstFromItem)]
  [select-cores     : (Vec AstSelectCore)]
  [ctes             : (Vec AstCteDef)]
  [selects          : (Vec AstSelectStmt)]
  [upserts          : (Vec AstUpsert)]
  [stmts            : (Vec AstStmt)]
  [col-defs         : (Vec AstColDef)]
  [fk-defs          : (Vec AstFkDef)]
  ;; Nested-list scratch stacks (reused across calls, zero alloc on warm arena)
  [scr-i32          : (Vec i32)]
  [scr-spans        : (Vec AstSpan)]
  [scr-sel-items    : (Vec AstSelectItem)]
  [scr-order-items  : (Vec AstOrderItem)]
  [scr-from-items   : (Vec AstFromItem)]
  [scr-ctes         : (Vec AstCteDef)]
  [scr-row-spans    : (Vec AstRowSpan)]
  [scr-upserts      : (Vec AstUpsert)]
  ;; Schema parse result slots
  [tbl-schema       : AstTableSchema]
  [idx-schema       : AstIndexSchema]
  [trig-schema      : AstTriggerSchema]
  [view-schema      : AstViewSchema])

(define-fn (sql-ast-arena-new) -> SqlAstArena
  (SqlAstArena
    (bytes-with-cap 256)
    (bytes-with-cap 128)
    0 -1 0 0
    (vec-with-cap #:types (AstSpan) 8)
    (vec-with-cap #:types (i32) 32)
    (vec-with-cap #:types (AstSpan) 16)
    (vec-with-cap #:types (AstRowSpan) 8)
    (vec-with-cap #:types (AstExpr) 32)
    (vec-with-cap #:types (AstSelectItem) 16)
    (vec-with-cap #:types (AstOrderItem) 8)
    (vec-with-cap #:types (AstWindowSpec) 4)
    (vec-with-cap #:types (AstFromItem) 8)
    (vec-with-cap #:types (AstSelectCore) 4)
    (vec-with-cap #:types (AstCteDef) 4)
    (vec-with-cap #:types (AstSelectStmt) 4)
    (vec-with-cap #:types (AstUpsert) 2)
    (vec-with-cap #:types (AstStmt) 4)
    (vec-new #:types (AstColDef))
    (vec-new #:types (AstFkDef))
    (vec-with-cap #:types (i32) 32)
    (vec-with-cap #:types (AstSpan) 16)
    (vec-with-cap #:types (AstSelectItem) 16)
    (vec-with-cap #:types (AstOrderItem) 8)
    (vec-with-cap #:types (AstFromItem) 8)
    (vec-with-cap #:types (AstCteDef) 4)
    (vec-with-cap #:types (AstRowSpan) 8)
    (vec-with-cap #:types (AstUpsert) 2)
    (ast-table-schema-empty)
    (ast-index-schema-empty)
    (ast-trigger-schema-empty)
    (ast-view-schema-empty)))

(define-fn (sql-ast-arena-reset! [a : (Mut SqlAstArena)]) -> Unit
  (with-view #:mut ([b (field a slab)]) (bytes-clear! b))
  (with-view #:mut ([e (field a errmsg)]) (bytes-clear! e))
  (set-field! a err 0)
  (set-field! a err-offset -1)
  (set-field! a expr-depth 0)
  (set-field! a stmt-depth 0)
  (with-view #:mut ([v (field a param-names)])     (vec-clear! v))
  (with-view #:mut ([v (field a expr-pool)])       (vec-clear! v))
  (with-view #:mut ([v (field a span-pool)])       (vec-clear! v))
  (with-view #:mut ([v (field a row-spans)])       (vec-clear! v))
  (with-view #:mut ([v (field a exprs)])           (vec-clear! v))
  (with-view #:mut ([v (field a sel-items)])       (vec-clear! v))
  (with-view #:mut ([v (field a order-items)])     (vec-clear! v))
  (with-view #:mut ([v (field a windows)])         (vec-clear! v))
  (with-view #:mut ([v (field a from-items)])      (vec-clear! v))
  (with-view #:mut ([v (field a select-cores)])    (vec-clear! v))
  (with-view #:mut ([v (field a ctes)])            (vec-clear! v))
  (with-view #:mut ([v (field a selects)])         (vec-clear! v))
  (with-view #:mut ([v (field a upserts)])         (vec-clear! v))
  (with-view #:mut ([v (field a stmts)])           (vec-clear! v))
  (with-view #:mut ([v (field a col-defs)])        (vec-clear! v))
  (with-view #:mut ([v (field a fk-defs)])         (vec-clear! v))
  (with-view #:mut ([v (field a scr-i32)])         (vec-clear! v))
  (with-view #:mut ([v (field a scr-spans)])       (vec-clear! v))
  (with-view #:mut ([v (field a scr-sel-items)])   (vec-clear! v))
  (with-view #:mut ([v (field a scr-order-items)]) (vec-clear! v))
  (with-view #:mut ([v (field a scr-from-items)])  (vec-clear! v))
  (with-view #:mut ([v (field a scr-ctes)])        (vec-clear! v))
  (with-view #:mut ([v (field a scr-row-spans)])   (vec-clear! v))
  (with-view #:mut ([v (field a scr-upserts)])     (vec-clear! v)))

;; ============================================================================
;; Span & ASCII Case-Insensitive Comparison Helpers
;; ============================================================================

(define-fn (ascii-lower-u8 [c : u8]) -> u8 #:inline always
  (if (and (>= c 65) (<= c 90)) (+ c 32) c))

(define-fn (span-trim-sql [sql : (Ref (Slice u8 slen))] [slen : u64]
                          [start : u64] [end : u64]) -> AstSpan
  (let* ([e0 (min end slen)]
         [s0 (min start e0)]
         [s1 (min (loop ([p : u64 s0]) #:invariant (and (<= p e0) (<= e0 slen))
                    (if (and (< p e0) (ascii-space? (slice-ref sql p)))
                        (recur (+! p 1))
                        p))
                  e0)]
         [e1 (max (loop ([q : u64 e0]) #:invariant (and (>= q s1) (<= q slen))
                    (if (and (> q s1) (ascii-space? (slice-ref sql (- q 1))))
                        (recur (- q 1))
                        q))
                  s1)])
    (span-sql s1 (- e1 s1))))

(define-fn (span-from-tok [tok : (Ref SafeTok)]) -> AstSpan #:inline always
  (AstSpan (field tok text-off) (field tok text-len) (field tok in-slab) 0 0 0))

(define-fn (span-from-tok-raw [tok : (Ref SafeTok)]) -> AstSpan #:inline always
  (span-sql (field tok start-off) (field tok len)))

(define-fn (span-get-byte [sql : (Ref (Slice u8 slen))] [slen : u64]
                          [slab : (Ref Bytes)] [sp : AstSpan] [idx : u64]) -> u8
  #:inline always
  (let ([off (field sp off)]
        [len (field sp len)])
    (if (>= idx len)
        0
        (if (= (field sp in-slab) SPAN_SLAB)
            (let ([blen (bytes-len slab)])
              (if (and (<= off blen) (< idx (- blen off)))
                  (bytes-get slab (+ off idx))
                  0))
            (if (and (= (field sp in-slab) SPAN_SQL) (<= off slen) (< idx (- slen off)))
                (slice-ref sql (+ off idx))
                0)))))

(define-fn (span-append-to-bytes! [dst : (Mut Bytes)]
                                  [sql : (Ref (Slice u8 slen))] [slen : u64]
                                  [slab : (Ref Bytes)] [sp : AstSpan]) -> Unit
  (let ([off (field sp off)]
        [len (field sp len)]
        [src (field sp in-slab)])
    (when (and (> len 0) (!= src SPAN_NULL))
      (if (= src SPAN_SQL)
          (when (and (<= off slen) (<= len (- slen off)))
            (let-view ([sub (sub-slice sql off len)])
              (bytes-append-slice! dst sub len)))
          (let ([blen (bytes-len slab)])
            (when (and (<= off blen) (<= len (- blen off)))
              (bytes-with-slice slab
                (lambda ([bs : (Ref (Slice u8 bn))] [bn : u64])
                  (when (and (<= off bn) (<= len (- bn off)))
                    (let-view ([sub (sub-slice bs off len)])
                      (bytes-append-slice! dst sub len)))))))))))

(define-fn (span-push-lit-to-slab! [a : (Mut SqlAstArena)] [lit : (Ref Bytes)]) -> AstSpan
  (with-view #:mut ([sl (field a slab)])
    (let ([off0 (bytes-len sl)]
          [n    (bytes-len lit)])
      (bytes-append! sl lit)
      (span-slab off0 n))))

(define-fn (span-ci-eq-bytes? [sql : (Ref (Slice u8 slen))] [slen : u64]
                              [slab : (Ref Bytes)] [sp : AstSpan]
                              [lit : (Ref Bytes)]) -> bool
  (if (= (field sp in-slab) SPAN_NULL)
      #f
      (let ([n (field sp len)])
        (if (!= n (bytes-len lit))
            #f
            (loop ([i : u64 0]) #:invariant (<= i n)
              (cond
                [(= i n) #t]
                [(!= (ascii-lower-u8 (span-get-byte sql slen slab sp i))
                     (ascii-lower-u8 (bytes-get lit i)))
                 #f]
                [else (recur (+ i 1))]))))))

(define-fn (span-ci-eq? [sql : (Ref (Slice u8 slen))] [slen : u64]
                        [slab : (Ref Bytes)] [a : AstSpan] [b : AstSpan]) -> bool
  (if (or (= (field a in-slab) SPAN_NULL) (= (field b in-slab) SPAN_NULL))
      #f
      (let ([n (field a len)])
        (if (!= n (field b len))
            #f
            (loop ([i : u64 0]) #:invariant (<= i n)
              (cond
                [(= i n) #t]
                [(!= (ascii-lower-u8 (span-get-byte sql slen slab a i))
                     (ascii-lower-u8 (span-get-byte sql slen slab b i)))
                 #f]
                [else (recur (+ i 1))]))))))

(define-fn (span-eq? [sql : (Ref (Slice u8 slen))] [slen : u64]
                     [slab : (Ref Bytes)] [a : AstSpan] [b : AstSpan]) -> bool
  (if (or (= (field a in-slab) SPAN_NULL) (= (field b in-slab) SPAN_NULL))
      #f
      (let ([n (field a len)])
        (if (!= n (field b len))
            #f
            (loop ([i : u64 0]) #:invariant (<= i n)
              (cond
                [(= i n) #t]
                [(!= (span-get-byte sql slen slab a i)
                     (span-get-byte sql slen slab b i))
                 #f]
                [else (recur (+ i 1))]))))))

(define-fn (span-contains-ci-bytes? [sql : (Ref (Slice u8 slen))] [slen : u64]
                                    [slab : (Ref Bytes)] [hay : AstSpan]
                                    [needle : (Ref Bytes)]) -> bool
  (let ([hlen (field hay len)]
        [nlen (bytes-len needle)])
    (cond
      [(= nlen 0) #t]
      [(or (= (field hay in-slab) SPAN_NULL) (< hlen nlen)) #f]
      [else
       (let ([limit (- hlen nlen)])
         (loop outer ([i : u64 0]) #:invariant (<= i (+ limit 1))
           (if (> i limit)
               #f
               (let ([matched
                      (loop inner ([j : u64 0]) #:invariant (<= j nlen)
                        (cond
                          [(= j nlen) #t]
                          [(!= (ascii-lower-u8 (span-get-byte sql slen slab hay (+ i j)))
                               (ascii-lower-u8 (bytes-get needle j)))
                           #f]
                          [else (recur (+ j 1))]))])
                 (if matched #t (continue outer (+ i 1)))))))])))

(define-fn (span-fmt-i64-to-slab! [a : (Mut SqlAstArena)] [v : i64]) -> AstSpan
  (var [tmp : (Array u8 24) (array-repeat 0 24)])
  (let* ([neg (< v 0)]
         [mag : u64 (if neg (- 0 (zext u64 v)) (zext u64 v))])
    (var [pos : u64 24])
    (if (= mag 0)
        (begin
          (set! pos 23)
          (array-set! tmp 23 48))
        (loop ([x : u64 mag] [p : u64 24]) #:invariant (<= p 24)
          (when (and (> x 0) (> p 0))
            (let* ([np (- p 1)]
                   [q  (/ x 10)]
                   [d  (- x (* q 10))])
              (array-set! tmp np (trunc u8 (+ 48 d)))
              (set! pos np)
              (recur q np)))))
    (with-view #:mut ([sl (field a slab)])
      (let ([off0 (bytes-len sl)]
            [p0   (min pos 24)])
        (when neg (bytes-push! sl 45))
        (let ([dlen (- 24 p0)])
          (when (> dlen 0)
            (with-view ([bs (array-slice tmp)])
              (let-view ([sub (sub-slice bs p0 dlen)])
                (bytes-append-slice! sl sub dlen)))))
        (let ([end (bytes-len sl)])
          (span-slab off0 (if (>= end off0) (- end off0) 0)))))))

;; ============================================================================
;; Parser Cursor (`SafeParserState`) & Error Formatting
;; ============================================================================

(define-struct SafeParserState #:layout c
  [pos      : u64]
  [prev-end : u64]
  [cur      : SafeTok]
  [peek     : SafeTok]
  [has-peek : bool])

(define-fn (sp-new [start-pos : u64]) -> SafeParserState
  (SafeParserState start-pos start-pos (safe-tok-empty) (safe-tok-empty) #f))

(define-fn (sp-init! [sql : (Ref (Slice u8 slen))] [slen : u64] [start-pos : u64]
                     [ps : (Mut SafeParserState)] [a : (Mut SqlAstArena)]) -> Unit
  (let ([p0 (min start-pos slen)])
    (set-field! ps pos p0)
    (set-field! ps prev-end p0))
  (set-field! ps has-peek #f)
  (with-view #:mut ([p   (field ps pos)]
                    [cur (field ps cur)]
                    [sl  (field a slab)])
    (sql-safe-lex-next! sql slen p sl cur)))

(define-fn (sp-advance! [sql : (Ref (Slice u8 slen))] [slen : u64]
                        [ps : (Mut SafeParserState)] [a : (Mut SqlAstArena)]) -> Unit
  (let ([pe (with-view ([cur (field ps cur)]) (+ (field cur start-off) (field cur len)))])
    (set-field! ps prev-end pe))
  (if (field ps has-peek)
      (begin
        (set-field! ps cur (field ps peek))
        (set-field! ps has-peek #f))
      (with-view #:mut ([p   (field ps pos)]
                        [cur (field ps cur)]
                        [sl  (field a slab)])
        (sql-safe-lex-next! sql slen p sl cur))))

(define-fn (sp-peek-kind! [sql : (Ref (Slice u8 slen))] [slen : u64]
                          [ps : (Mut SafeParserState)] [a : (Mut SqlAstArena)]) -> i32
  (when (not (field ps has-peek))
    (with-view #:mut ([p  (field ps pos)]
                      [pk (field ps peek)]
                      [sl (field a slab)])
      (sql-safe-lex-next! sql slen p sl pk))
    (set-field! ps has-peek #t))
  (with-view ([pk (field ps peek)]) (field pk kind)))

(define-fn (sp-peek-tok! [sql : (Ref (Slice u8 slen))] [slen : u64]
                         [ps : (Mut SafeParserState)] [a : (Mut SqlAstArena)]) -> SafeTok
  (when (not (field ps has-peek))
    (with-view #:mut ([p  (field ps pos)]
                      [pk (field ps peek)]
                      [sl (field a slab)])
      (sql-safe-lex-next! sql slen p sl pk))
    (set-field! ps has-peek #t))
  (field ps peek))

(define-fn (sp-match! [sql : (Ref (Slice u8 slen))] [slen : u64]
                      [ps : (Mut SafeParserState)] [a : (Mut SqlAstArena)]
                      [k : i32]) -> bool
  (let ([ck (with-view ([cur (field ps cur)]) (field cur kind))])
    (if (= ck k)
        (begin
          (sp-advance! sql slen ps a)
          #t)
        #f)))

(define-fn (sp-rewind! [sql : (Ref (Slice u8 slen))] [slen : u64]
                       [ps : (Mut SafeParserState)] [a : (Mut SqlAstArena)]
                       [off : u64]) -> Unit
  (set-field! ps has-peek #f)
  (let ([p0 (min off slen)])
    (set-field! ps pos p0)
    (set-field! ps prev-end p0))
  (with-view #:mut ([p   (field ps pos)]
                    [cur (field ps cur)]
                    [sl  (field a slab)])
    (sql-safe-lex-next! sql slen p sl cur)))

;; --- Structured Safe Error Reporting (preserves first error & err-offset) ---

(define-fn (sp-record-err-head! [ps : (Mut SafeParserState)] [a : (Mut SqlAstArena)]) -> bool
  (if (!= (field a err) 0)
      #f
      (begin
        (set-field! a err 1)
        (let ([off (with-view ([cur (field ps cur)]) (field cur start-off))])
          (set-field! a err-offset (trunc i32 off)))
        (with-view #:mut ([em (field a errmsg)]) (bytes-clear! em))
        #t)))

(define-fn (sp-append-cur-near! [sql : (Ref (Slice u8 slen))] [slen : u64]
                                [ps : (Mut SafeParserState)] [a : (Mut SqlAstArena)]) -> Unit
  (let* ([soff (with-view ([cur (field ps cur)]) (field cur start-off))]
         [tlen (with-view ([cur (field ps cur)]) (field cur len))]
         [show (min tlen 32)])
    (with-view #:mut ([em (field a errmsg)])
      (append-lit! em " near '")
      (when (and (<= soff slen) (<= show (- slen soff)) (> show 0))
        (let-view ([sub (sub-slice sql soff show)])
          (bytes-append-slice! em sub show)))
      (bytes-push! em 39))))

(define-fn (sp-error-msg! [ps : (Mut SafeParserState)] [a : (Mut SqlAstArena)]
                          [msg : (Ref Bytes)]) -> Unit
  (when (sp-record-err-head! ps a)
    (with-view #:mut ([em (field a errmsg)])
      (bytes-append! em msg))))

(define-fn (sp-error-near! [sql : (Ref (Slice u8 slen))] [slen : u64]
                           [ps : (Mut SafeParserState)] [a : (Mut SqlAstArena)]
                           [prefix : (Ref Bytes)]) -> Unit
  (when (sp-record-err-head! ps a)
    (with-view #:mut ([em (field a errmsg)])
      (bytes-append! em prefix))
    (sp-append-cur-near! sql slen ps a)))

(define-fn (sp-error-expected! [sql : (Ref (Slice u8 slen))] [slen : u64]
                               [ps : (Mut SafeParserState)] [a : (Mut SqlAstArena)]
                               [what : (Ref Bytes)]) -> Unit
  (when (sp-record-err-head! ps a)
    (with-view #:mut ([em (field a errmsg)])
      (append-lit! em "syntax error: expected ")
      (bytes-append! em what))
    (sp-append-cur-near! sql slen ps a)))

(define-fn (sp-error-prefix-span! [sql : (Ref (Slice u8 slen))] [slen : u64]
                                  [ps : (Mut SafeParserState)] [a : (Mut SqlAstArena)]
                                  [prefix : (Ref Bytes)] [sp : AstSpan]) -> Unit
  (when (sp-record-err-head! ps a)
    (with-view #:mut ([em (field a errmsg)])
      (with-view ([sl (field a slab)])
        (bytes-append! em prefix)
        (span-append-to-bytes! em sql slen sl sp)))))

(define-fn (sp-error-prefix-span-suffix! [sql : (Ref (Slice u8 slen))] [slen : u64]
                                         [ps : (Mut SafeParserState)] [a : (Mut SqlAstArena)]
                                         [prefix : (Ref Bytes)] [sp : AstSpan]
                                         [suffix : (Ref Bytes)]) -> Unit
  (when (sp-record-err-head! ps a)
    (with-view #:mut ([em (field a errmsg)])
      (with-view ([sl (field a slab)])
        (bytes-append! em prefix)
        (span-append-to-bytes! em sql slen sl sp)
        (bytes-append! em suffix)))))

(define-fn (sp-expect! [sql : (Ref (Slice u8 slen))] [slen : u64]
                       [ps : (Mut SafeParserState)] [a : (Mut SqlAstArena)]
                       [k : i32] [what : (Ref Bytes)]) -> Unit
  (let ([ck (with-view ([cur (field ps cur)]) (field cur kind))])
    (if (= ck k)
        (sp-advance! sql slen ps a)
        (sp-error-expected! sql slen ps a what))))

;; ============================================================================
;; Keyword / Identifier Classification & Parameter Registration
;; ============================================================================

(define-fn (tok-is-ident-like? [k : i32]) -> bool
  (or (= k TOK_IDENT)
      (= k TOK_KEY) (= k TOK_REPLACE) (= k TOK_IGNORE) (= k TOK_ABORT)
      (= k TOK_PLAN) (= k TOK_QUERY) (= k TOK_PRAGMA) (= k TOK_OFFSET)
      (= k TOK_FIRST) (= k TOK_LAST) (= k TOK_NULLS) (= k TOK_COLUMN)
      (= k TOK_DEFERRED) (= k TOK_IMMEDIATE) (= k TOK_EXCLUSIVE) (= k TOK_CONCURRENT)
      (= k TOK_READONLY) (= k TOK_SAVEPOINT) (= k TOK_RELEASE) (= k TOK_EXPLAIN)
      (= k TOK_LIKE) (= k TOK_GLOB) (= k TOK_END) (= k TOK_INDEXED)
      (= k TOK_CONFLICT) (= k TOK_DO) (= k TOK_NOTHING) (= k TOK_RETURNING)
      (= k TOK_OVER) (= k TOK_PARTITION) (= k TOK_ROWS) (= k TOK_RANGE)
      (= k TOK_GROUPS) (= k TOK_UNBOUNDED) (= k TOK_PRECEDING) (= k TOK_FOLLOWING)
      (= k TOK_CURRENT) (= k TOK_ROW) (= k TOK_TRIGGER) (= k TOK_BEFORE)
      (= k TOK_AFTER) (= k TOK_FOR) (= k TOK_EACH) (= k TOK_OF)
      (= k TOK_RAISE) (= k TOK_FAIL) (= k TOK_TEMP) (= k TOK_ATTACH)
      (= k TOK_DETACH) (= k TOK_DATABASE) (= k TOK_RENAME) (= k TOK_VIEW)))

(define-fn (tok-is-implicit-alias? [k : i32]) -> bool
  (or (= k TOK_IDENT)
      (= k TOK_KEY) (= k TOK_REPLACE) (= k TOK_IGNORE) (= k TOK_ABORT)
      (= k TOK_PLAN) (= k TOK_QUERY) (= k TOK_PRAGMA) (= k TOK_FIRST)
      (= k TOK_LAST) (= k TOK_COLUMN) (= k TOK_VIEW)))

(define-fn (sp-try-parse-ident! [sql : (Ref (Slice u8 slen))] [slen : u64]
                                [ps : (Mut SafeParserState)] [a : (Mut SqlAstArena)]) -> AstSpan
  #:inline always
  (let ([ck (with-view ([cur (field ps cur)]) (field cur kind))])
    (if (tok-is-ident-like? ck)
        (let ([sp (with-view ([cur (field ps cur)]) (span-from-tok cur))])
          (sp-advance! sql slen ps a)
          sp)
        (span-null))))

(define-fn (sp-parse-ident! [sql : (Ref (Slice u8 slen))] [slen : u64]
                            [ps : (Mut SafeParserState)] [a : (Mut SqlAstArena)]
                            [what : (Ref Bytes)]) -> AstSpan
  (let ([ck (with-view ([cur (field ps cur)]) (field cur kind))])
    (if (tok-is-ident-like? ck)
        (let ([sp (with-view ([cur (field ps cur)]) (span-from-tok cur))])
          (sp-advance! sql slen ps a)
          sp)
        (begin
          (sp-error-expected! sql slen ps a what)
          (span-sql 0 0)))))

(define-fn (sp-parse-schema-ident! [sql : (Ref (Slice u8 slen))] [slen : u64]
                                   [ps : (Mut SafeParserState)] [a : (Mut SqlAstArena)]
                                   [what : (Ref Bytes)] [out-schema : (Mut AstSpan)]) -> AstSpan
  (let ([first (sp-parse-ident! sql slen ps a what)])
    (mut-set! out-schema (span-null))
    (if (sp-match! sql slen ps a TOK_DOT)
        (begin
          (mut-set! out-schema first)
          (sp-parse-ident! sql slen ps a what))
        first)))

(define-fn (parse-param-num [sql : (Ref (Slice u8 slen))] [slen : u64]
                            [slab : (Ref Bytes)] [sp : AstSpan]) -> i32
  (let ([n (field sp len)])
    (if (<= n 1)
        1
        (loop ([i : u64 1] [acc : i64 0]) #:invariant (<= i n)
          (if (>= i n)
              (if (< acc 1) 1 (if (> acc 999999) 999999 (trunc i32 acc)))
              (let ([ch (span-get-byte sql slen slab sp i)])
                (if (ascii-digit? ch)
                    (let ([next (+ (* acc 10) (zext i64 (- ch 48)))])
                      (recur (+ i 1) (if (> next 999999) 999999 next)))
                    (if (< acc 1) 1 (trunc i32 acc)))))))))

(define-fn (sp-register-param! [sql : (Ref (Slice u8 slen))] [slen : u64]
                               [a : (Mut SqlAstArena)] [psp : AstSpan]) -> i32
  (let* ([plen (field psp len)]
         [c0   (with-view ([sl (field a slab)]) (span-get-byte sql slen sl psp 0))]
         [c1   (with-view ([sl (field a slab)]) (span-get-byte sql slen sl psp 1))])
    ;; Anonymous `?`
    (when (or (= plen 0) (and (= plen 1) (= c0 63)))
      (with-view #:mut ([pn (field a param-names)])
        (vec-push! pn (span-null))
        (return (trunc i32 (vec-len pn)))))
    ;; Numbered `?NNN`
    (when (and (= c0 63) (>= plen 2) (ascii-digit? c1))
      (let* ([idx  (with-view ([sl (field a slab)]) (parse-param-num sql slen sl psp))]
             [uidx (zext u64 idx)])
        (with-view #:mut ([pn (field a param-names)])
          (while (< (vec-len pn) uidx)
            (vec-push! pn (span-null)))
          (let ([slot (- uidx 1)])
            (let ([was-null (vec-with-ref #:types (AstSpan bool) pn slot
                              (lambda ([cur : (Ref AstSpan)]) (= (field cur in-slab) SPAN_NULL))
                              #f)])
              (when was-null
                (let ([_ok (vec-set! pn slot psp)]) (void))))))
        (return idx)))
    ;; Named `:name`, `@name`, `$name`
    (let ([n (with-view ([pn (field a param-names)]) (vec-len pn))])
      (var [found : i32 -1])
      (with-view ([pn (field a param-names)]
                  [sl (field a slab)])
        (loop ([i : u64 0]) #:invariant (<= i n)
          (when (< i n)
            (let ([hit (vec-with-ref #:types (AstSpan bool) pn i
                         (lambda ([cur : (Ref AstSpan)]) (span-eq? sql slen sl (deref cur) psp))
                         #f)])
              (if hit
                  (set! found (trunc i32 (+ i 1)))
                  (recur (+ i 1)))))))
      (when (> found 0) (return found))
      (with-view #:mut ([pn (field a param-names)])
        (vec-push! pn psp)
        (trunc i32 (vec-len pn))))))

;; ============================================================================
;; Arena Pool Allocators, Height Maintenance & Scratch-Stack Committers
;; ============================================================================

(define-fn (ast-expr-get-height [a : (Ref SqlAstArena)] [idx : i32]) -> u32
  (if (< idx 0)
      0
      (with-view ([v (field a exprs)])
        (vec-with-ref #:types (AstExpr u32) v (zext u64 idx)
          (lambda ([e : (Ref AstExpr)]) (zext u32 (field e height)))
          0))))

(define-fn (ast-expr-update-height! [ps : (Mut SafeParserState)] [a : (Mut SqlAstArena)]
                                    [eidx : i32]) -> Unit
  (when (< eidx 0) (return))
  (var [ea : i32 -1])
  (var [eb : i32 -1])
  (var [ec : i32 -1])
  (var [loff : i32 0])
  (var [llen : i32 0])
  (var [woff : i32 0])
  (var [toff : i32 0])
  (var [nw   : i32 0])
  (with-view ([v (field a exprs)])
    (vec-with-ref #:types (AstExpr Unit) v (zext u64 eidx)
      (lambda ([e : (Ref AstExpr)])
        (set! ea (field e a))
        (set! eb (field e b))
        (set! ec (field e c))
        (set! loff (field e list-off))
        (set! llen (field e list-len))
        (set! woff (field e whens-off))
        (set! toff (field e thens-off))
        (set! nw   (field e n-whens)))
      (void)))
  (when (and (< ea 0) (< eb 0) (< ec 0) (= llen 0) (= nw 0)) (return))
  (var [h : u32 0])
  (let ([ha (ast-expr-get-height a ea)]
        [hb (ast-expr-get-height a eb)]
        [hc (ast-expr-get-height a ec)])
    (when (> ha h) (set! h ha))
    (when (> hb h) (set! h hb))
    (when (> hc h) (set! h hc)))
  (when (> llen 0)
    (let ([ul (zext u64 llen)]
          [uo (zext u64 (if (< loff 0) 0 loff))])
      (loop ([i : u64 0]) #:invariant (<= i ul)
        (when (< i ul)
          (let* ([ci (with-view ([ep (field a expr-pool)])
                       (vec-with-ref #:types (i32 i32) ep (+ uo i)
                         (lambda ([r : (Ref i32)]) (deref r)) -1))]
                 [ch (ast-expr-get-height a ci)])
            (when (> ch h) (set! h ch)))
          (recur (+ i 1))))))
  (when (> nw 0)
    (let ([un (zext u64 nw)]
          [uw (zext u64 (if (< woff 0) 0 woff))]
          [ut (zext u64 (if (< toff 0) 0 toff))])
      (loop ([i : u64 0]) #:invariant (<= i un)
        (when (< i un)
          (let* ([wi (with-view ([ep (field a expr-pool)])
                       (vec-with-ref #:types (i32 i32) ep (+ uw i)
                         (lambda ([r : (Ref i32)]) (deref r)) -1))]
                 [ti (with-view ([ep (field a expr-pool)])
                       (vec-with-ref #:types (i32 i32) ep (+ ut i)
                         (lambda ([r : (Ref i32)]) (deref r)) -1))]
                 [wh (ast-expr-get-height a wi)]
                 [th (ast-expr-get-height a ti)])
            (when (> wh h) (set! h wh))
            (when (> th h) (set! h th)))
          (recur (+ i 1))))))
  (let* ([nh (+ h 1)]
         [h16 (if (> nh 65535) (trunc u16 65535) (trunc u16 nh))])
    (with-view #:mut ([v (field a exprs)])
      (vec-with-mut #:types (AstExpr Unit) v (zext u64 eidx)
        (lambda ([e : (Mut AstExpr)]) (set-field! e height h16))
        (void)))
    (when (> nh (zext u32 MVCC_MAX_EXPR_DEPTH))
      (let ([msg (bytes-lit "Expression tree is too large (maximum depth 1000)")])
        (sp-error-msg! ps a msg)))))

(define-fn (ast-push-window! [a : (Mut SqlAstArena)] [ws : AstWindowSpec]) -> i32
  (with-view #:mut ([v (field a windows)])
    (let ([idx (trunc i32 (vec-len v))])
      (vec-push! v ws)
      idx)))

(define-fn (ast-push-stmt! [a : (Mut SqlAstArena)] [st : AstStmt]) -> i32
  (with-view #:mut ([v (field a stmts)])
    (let ([idx (trunc i32 (vec-len v))])
      (vec-push! v st)
      idx)))

;; --- Scratch-Stack Pool Committers (Zero-Alloc Nested List Assembly) ---

(define-fn (ast-commit-i32-scratch! [a : (Mut SqlAstArena)] [mark : u64]
                                    [out-off : (Mut i32)] [out-len : (Mut i32)]) -> Unit
  (let* ([end (with-view ([sc (field a scr-i32)]) (vec-len sc))]
         [cnt (if (> end mark) (- end mark) 0)]
         [dst-off (trunc i32 (with-view ([ep (field a expr-pool)]) (vec-len ep)))])
    (mut-set! out-off dst-off)
    (mut-set! out-len (trunc i32 cnt))
    (when (> cnt 0)
      (with-view #:mut ([ep (field a expr-pool)]) (vec-reserve! ep cnt))
      (loop ([i : u64 0]) #:invariant (<= i cnt)
        (when (< i cnt)
          (let ([val (with-view ([sc (field a scr-i32)])
                       (vec-with-ref #:types (i32 i32) sc (+ mark i)
                         (lambda ([r : (Ref i32)]) (deref r)) -1))])
            (with-view #:mut ([ep (field a expr-pool)]) (vec-push! ep val)))
          (recur (+ i 1)))))
    (with-view #:mut ([sc (field a scr-i32)]) (vec-truncate! sc mark))))

(define-fn (ast-commit-span-scratch! [a : (Mut SqlAstArena)] [mark : u64]
                                     [out-off : (Mut i32)] [out-len : (Mut i32)]) -> Unit
  (let* ([end (with-view ([sc (field a scr-spans)]) (vec-len sc))]
         [cnt (if (> end mark) (- end mark) 0)]
         [dst-off (trunc i32 (with-view ([sp (field a span-pool)]) (vec-len sp)))])
    (mut-set! out-off dst-off)
    (mut-set! out-len (trunc i32 cnt))
    (when (> cnt 0)
      (with-view #:mut ([sp (field a span-pool)]) (vec-reserve! sp cnt))
      (loop ([i : u64 0]) #:invariant (<= i cnt)
        (when (< i cnt)
          (let ([val (with-view ([sc (field a scr-spans)])
                       (vec-with-ref #:types (AstSpan AstSpan) sc (+ mark i)
                         (lambda ([r : (Ref AstSpan)]) (deref r)) (span-null)))])
            (with-view #:mut ([sp (field a span-pool)]) (vec-push! sp val)))
          (recur (+ i 1)))))
    (with-view #:mut ([sc (field a scr-spans)]) (vec-truncate! sc mark))))

(define-fn (ast-commit-sel-items-scratch! [a : (Mut SqlAstArena)] [mark : u64]
                                          [out-off : (Mut i32)] [out-len : (Mut i32)]) -> Unit
  (let* ([end (with-view ([sc (field a scr-sel-items)]) (vec-len sc))]
         [cnt (if (> end mark) (- end mark) 0)]
         [dst-off (trunc i32 (with-view ([dst (field a sel-items)]) (vec-len dst)))])
    (mut-set! out-off dst-off)
    (mut-set! out-len (trunc i32 cnt))
    (when (> cnt 0)
      (with-view #:mut ([dst (field a sel-items)]) (vec-reserve! dst cnt))
      (loop ([i : u64 0]) #:invariant (<= i cnt)
        (when (< i cnt)
          (let ([val (with-view ([sc (field a scr-sel-items)])
                       (vec-with-ref #:types (AstSelectItem AstSelectItem) sc (+ mark i)
                         (lambda ([r : (Ref AstSelectItem)]) (deref r))
                         (ast-select-item-empty)))])
            (with-view #:mut ([dst (field a sel-items)]) (vec-push! dst val)))
          (recur (+ i 1)))))
    (with-view #:mut ([sc (field a scr-sel-items)]) (vec-truncate! sc mark))))

(define-fn (ast-commit-order-items-scratch! [a : (Mut SqlAstArena)] [mark : u64]
                                            [out-off : (Mut i32)] [out-len : (Mut i32)]) -> Unit
  (let* ([end (with-view ([sc (field a scr-order-items)]) (vec-len sc))]
         [cnt (if (> end mark) (- end mark) 0)]
         [dst-off (trunc i32 (with-view ([dst (field a order-items)]) (vec-len dst)))])
    (mut-set! out-off dst-off)
    (mut-set! out-len (trunc i32 cnt))
    (when (> cnt 0)
      (with-view #:mut ([dst (field a order-items)]) (vec-reserve! dst cnt))
      (loop ([i : u64 0]) #:invariant (<= i cnt)
        (when (< i cnt)
          (let ([val (with-view ([sc (field a scr-order-items)])
                       (vec-with-ref #:types (AstOrderItem AstOrderItem) sc (+ mark i)
                         (lambda ([r : (Ref AstOrderItem)]) (deref r))
                         (ast-order-item-empty)))])
            (with-view #:mut ([dst (field a order-items)]) (vec-push! dst val)))
          (recur (+ i 1)))))
    (with-view #:mut ([sc (field a scr-order-items)]) (vec-truncate! sc mark))))

(define-fn (ast-commit-from-items-scratch! [a : (Mut SqlAstArena)] [mark : u64]
                                           [out-off : (Mut i32)] [out-len : (Mut i32)]) -> Unit
  (let* ([end (with-view ([sc (field a scr-from-items)]) (vec-len sc))]
         [cnt (if (> end mark) (- end mark) 0)]
         [dst-off (trunc i32 (with-view ([dst (field a from-items)]) (vec-len dst)))])
    (mut-set! out-off dst-off)
    (mut-set! out-len (trunc i32 cnt))
    (when (> cnt 0)
      (with-view #:mut ([dst (field a from-items)]) (vec-reserve! dst cnt))
      (loop ([i : u64 0]) #:invariant (<= i cnt)
        (when (< i cnt)
          (let ([val (with-view ([sc (field a scr-from-items)])
                       (vec-with-ref #:types (AstFromItem AstFromItem) sc (+ mark i)
                         (lambda ([r : (Ref AstFromItem)]) (deref r))
                         (ast-from-item-empty)))])
            (with-view #:mut ([dst (field a from-items)]) (vec-push! dst val)))
          (recur (+ i 1)))))
    (with-view #:mut ([sc (field a scr-from-items)]) (vec-truncate! sc mark))))

(define-fn (ast-commit-ctes-scratch! [a : (Mut SqlAstArena)] [mark : u64]
                                     [out-off : (Mut i32)] [out-len : (Mut i32)]) -> Unit
  (let* ([end (with-view ([sc (field a scr-ctes)]) (vec-len sc))]
         [cnt (if (> end mark) (- end mark) 0)]
         [dst-off (trunc i32 (with-view ([dst (field a ctes)]) (vec-len dst)))])
    (mut-set! out-off dst-off)
    (mut-set! out-len (trunc i32 cnt))
    (when (> cnt 0)
      (with-view #:mut ([dst (field a ctes)]) (vec-reserve! dst cnt))
      (loop ([i : u64 0]) #:invariant (<= i cnt)
        (when (< i cnt)
          (let ([val (with-view ([sc (field a scr-ctes)])
                       (vec-with-ref #:types (AstCteDef AstCteDef) sc (+ mark i)
                         (lambda ([r : (Ref AstCteDef)]) (deref r))
                         (ast-cte-empty)))])
            (with-view #:mut ([dst (field a ctes)]) (vec-push! dst val)))
          (recur (+ i 1)))))
    (with-view #:mut ([sc (field a scr-ctes)]) (vec-truncate! sc mark))))

(define-fn (ast-commit-row-spans-scratch! [a : (Mut SqlAstArena)] [mark : u64]
                                          [out-off : (Mut i32)] [out-len : (Mut i32)]) -> Unit
  (let* ([end (with-view ([sc (field a scr-row-spans)]) (vec-len sc))]
         [cnt (if (> end mark) (- end mark) 0)]
         [dst-off (trunc i32 (with-view ([dst (field a row-spans)]) (vec-len dst)))])
    (mut-set! out-off dst-off)
    (mut-set! out-len (trunc i32 cnt))
    (when (> cnt 0)
      (with-view #:mut ([dst (field a row-spans)]) (vec-reserve! dst cnt))
      (loop ([i : u64 0]) #:invariant (<= i cnt)
        (when (< i cnt)
          (let ([val (with-view ([sc (field a scr-row-spans)])
                       (vec-with-ref #:types (AstRowSpan AstRowSpan) sc (+ mark i)
                         (lambda ([r : (Ref AstRowSpan)]) (deref r))
                         (AstRowSpan 0 0)))])
            (with-view #:mut ([dst (field a row-spans)]) (vec-push! dst val)))
          (recur (+ i 1)))))
    (with-view #:mut ([sc (field a scr-row-spans)]) (vec-truncate! sc mark))))

(define-fn (ast-commit-upserts-scratch! [a : (Mut SqlAstArena)] [mark : u64]
                                        [out-off : (Mut i32)] [out-len : (Mut i32)]) -> Unit
  (let* ([end (with-view ([sc (field a scr-upserts)]) (vec-len sc))]
         [cnt (if (> end mark) (- end mark) 0)]
         [dst-off (trunc i32 (with-view ([dst (field a upserts)]) (vec-len dst)))])
    (mut-set! out-off dst-off)
    (mut-set! out-len (trunc i32 cnt))
    (when (> cnt 0)
      (with-view #:mut ([dst (field a upserts)]) (vec-reserve! dst cnt))
      (loop ([i : u64 0]) #:invariant (<= i cnt)
        (when (< i cnt)
          (let ([val (with-view ([sc (field a scr-upserts)])
                       (vec-with-ref #:types (AstUpsert AstUpsert) sc (+ mark i)
                         (lambda ([r : (Ref AstUpsert)]) (deref r))
                         (ast-upsert-empty)))])
            (with-view #:mut ([dst (field a upserts)]) (vec-push! dst val)))
          (recur (+ i 1)))))
    (with-view #:mut ([sc (field a scr-upserts)]) (vec-truncate! sc mark))))
