#lang bedrock/package

(package sqlite/grammar
  (description "0-unsafe SQL lexer, AST, syntax summaries, recursive-descent DML/DDL parser, URI parser, and AST renamer")
  (deps bedrock/std sqlite/common)
  (cone-excludes sqlite/s3 sqlite/json sqlite/format sqlite/storage sqlite/search sqlite/ext sqlite/runtime sqlite/sql-core sqlite/sql-rows sqlite/sql-search sqlite/sql-plan sqlite/sql-exec sqlite/sql-write sqlite/sql-branch sqlite/sql-repl sqlite/rt sqlite/ext-abi sqlite daemon)
  (unsafe none)
  (effects none)
  (import-c none)
  (exports
    (from "sql-parser.rkt"
      parse-primary! sql-parse-stmt! sql-parse-select! sql-parse-expr!)
    (from "sql-parser-ddl.rkt"
      compute-affinity-span sql-parse-table-schema! sql-parse-index-schema!
      sql-parse-trigger-schema! sql-parse-view-schema!))
  (entry "grammar.rkt"
    ParseErr NInt NBin sql-lex-count sql-parse-and-eval-const)
  (entry "sql-lexer-safe.rkt"
    TOK_EOF TOK_SEMI TOK_COMMA TOK_LPAREN TOK_RPAREN TOK_PLUS TOK_MINUS TOK_STAR TOK_SLASH
    TOK_PERCENT TOK_CONCAT TOK_ARROW TOK_ARROW2 TOK_EQ TOK_NE TOK_LT TOK_LE TOK_GT TOK_GE
    TOK_BITAND TOK_BITOR TOK_BITNOT TOK_LSHIFT TOK_RSHIFT TOK_INT TOK_IDENT TOK_PARAM TOK_AS
    TOK_ON TOK_ASC TOK_DESC TOK_DEFAULT TOK_OR TOK_IGNORE TOK_UPDATE TOK_SET TOK_DELETE TOK_NOT
    TOK_PRIMARY TOK_KEY TOK_AUTOINCREMENT TOK_UNIQUE TOK_NULL TOK_CHECK TOK_FOREIGN
    TOK_REFERENCES TOK_CONSTRAINT TOK_COLLATE TOK_AND TOK_BETWEEN TOK_ROLLBACK TOK_DEFERRED
    TOK_IMMEDIATE TOK_CONFLICT TOK_AT_GT TOK_AMP2 SafeTok safe-tok-empty ascii-space?
    ascii-digit? sql-hex-val sql-lookup-keyword sql-complete? sql-safe-lex-next!)
  (entry "sql-parser-ast.rkt"
    SQLITE_INTEGER SQLITE_FLOAT SQLITE_TEXT SQLITE_BLOB SQLITE_NULL COLL_BINARY COLL_NOCASE
    COLL_RTRIM COLL_CUSTOM_UNRESOLVED AFF_BLOB AFF_TEXT AFF_NUMERIC AFF_INTEGER AFF_REAL
    AFF_NONE STRICT_NONE STRICT_INT STRICT_INTEGER STRICT_REAL STRICT_TEXT STRICT_BLOB
    STRICT_ANY STRICT_BOOL STRICT_UUID STRICT_JSON STRICT_JSONB STRICT_ENUM STRICT_ARRAY
    STRICT_CUSTOM RICH_NONE RICH_BOOL RICH_UUID RICH_JSON RICH_JSONB RICH_ENUM RICH_ARRAY
    ELEM_ANY ELEM_INT ELEM_REAL ELEM_TEXT ELEM_BLOB ELEM_CUSTOM GEN_NONE GEN_VIRTUAL GEN_STORED
    FK_NO_ACTION FK_CASCADE FK_SET_NULL FK_SET_DEFAULT TRIG_BEFORE TRIG_AFTER TRIG_INSERT
    TRIG_UPDATE TRIG_DELETE IDX_KIND_BTREE IDX_KIND_FTS IDX_KIND_VEC_FLAT IDX_KIND_VEC_IVF
    FTS_OPT_STEM_PORTER FTS_OPT_STEM_CODE VEC_OPT_METRIC_L2 VEC_OPT_METRIC_DOT
    VEC_OPT_QUANT_F16 VEC_OPT_QUANT_SQ8 VEC_OPT_QUANT_BIT EXPR_LIT EXPR_PARAM EXPR_COL
    EXPR_UNARY EXPR_BIN EXPR_IS_NULL EXPR_IS EXPR_BETWEEN EXPR_IN_LIST EXPR_IN_SUBQ EXPR_LIKE
    EXPR_GLOB EXPR_CASE EXPR_CAST EXPR_FUNC EXPR_WINDOW EXPR_RAISE EXPR_EXISTS EXPR_SUBQ
    EXPR_COLLATE EXPR_FLAG_NEGATED EXPR_FLAG_DISTINCT EXPR_FLAG_STAR EXPR_FLAG_INT64_MIN
    EXPR_FLAG_BOOL WIN_FRAME_NONE WIN_FRAME_ROWS WIN_FRAME_RANGE WIN_FRAME_GROUPS
    WIN_BOUND_UNBOUNDED_PRECEDING WIN_BOUND_PRECEDING WIN_BOUND_CURRENT_ROW WIN_BOUND_FOLLOWING
    WIN_BOUND_UNBOUNDED_FOLLOWING JOIN_INNER JOIN_LEFT JOIN_CROSS COMP_NONE COMP_UNION
    COMP_UNION_ALL COMP_INTERSECT COMP_EXCEPT CONFLICT_ABORT CONFLICT_IGNORE CONFLICT_REPLACE
    AS_OF_NONE AS_OF_SNAPSHOT STMT_SELECT STMT_CREATE_TABLE STMT_DROP_TABLE STMT_CREATE_INDEX
    STMT_DROP_INDEX STMT_CREATE_TRIGGER STMT_DROP_TRIGGER STMT_CREATE_VIEW STMT_DROP_VIEW
    STMT_ALTER_ADD_COL STMT_ALTER_RENAME_TABLE STMT_ALTER_RENAME_COL STMT_ALTER_DROP_COL
    STMT_ALTER_COL STMT_ALTER_ADD_CONSTRAINT STMT_ALTER_DROP_CONSTRAINT STMT_ALTER_TABLE_OPT
    STMT_CREATE_TYPE STMT_DROP_TYPE STMT_ALTER_TYPE ALTER_COL_SET_TYPE ALTER_COL_SET_DEFAULT
    ALTER_COL_DROP_DEFAULT ALTER_COL_SET_NOT_NULL ALTER_COL_DROP_NOT_NULL ALTER_OPT_SET_STRICT
    ALTER_DROP_PRIMARY_KEY ALTER_TYPE_ADD_VALUE ALTER_TYPE_RENAME_VALUE STMT_ATTACH STMT_DETACH
    STMT_INSERT STMT_UPDATE STMT_DELETE STMT_BEGIN STMT_COMMIT STMT_ROLLBACK STMT_SAVEPOINT
    STMT_RELEASE STMT_ROLLBACK_TO STMT_PRAGMA STMT_VACUUM STMT_ANALYZE STMT_REINDEX STMT_EXPLAIN
    STMT_EXPLAIN_QP STMT_CREATE_BRANCH STMT_DROP_BRANCH STMT_USE_BRANCH STMT_RESET_BRANCH
    STMT_PROMOTE_BRANCH STMT_MERGE_BRANCH STMT_CREATE_SNAPSHOT STMT_DROP_SNAPSHOT
    STMT_FLAG_IS_TEMP STMT_FLAG_IF_NOT_EXISTS STMT_FLAG_IF_EXISTS STMT_FLAG_IS_UNIQUE
    STMT_FLAG_DEFAULT_VALUES STMT_FLAG_READ_ONLY_TX STMT_FLAG_FORCE STMT_FLAG_SRC_SNAPSHOT
    STMT_FLAG_CASCADE STMT_FLAG_ENUM_BEFORE STMT_FLAG_ENUM_AFTER COL_FLAG_IS_PK
    COL_FLAG_IS_INT_PK COL_FLAG_AUTOINCREMENT COL_FLAG_NOT_NULL COL_FLAG_IS_UNIQUE
    COL_FLAG_HAS_DEFAULT COL_FLAG_HAS_CONST_DEFAULT COL_FLAG_CONST_BOOL SPAN_SQL SPAN_SLAB
    SPAN_NULL ExprFacts CoreFacts SelectFacts empty-expr-facts ast-entry AstSpan AstExpr
    AstSelectItem AstOrderItem AstWindowSpec AstFromItem AstRowSpan AstSelectCore AstCteDef
    AstSelectStmt AstUpsert AstStmt AstColDef AstFkDef AstTableSchema AstIndexSchema
    AstTriggerSchema AstViewSchema SqlAstArena SafeParserState append-lit! span-ci-eq-lit?
    span-null span-sql span-slab span-is-null? ast-expr-empty ast-select-item-empty ast-order-item-empty
    ast-window-empty ast-from-item-empty ast-select-core-empty ast-cte-empty
    ast-select-stmt-empty ast-upsert-empty ast-stmt-empty ast-col-def-empty ast-fk-def-empty
    ast-table-schema-empty sql-ast-arena-new ascii-lower-u8 span-get-byte span-from-tok
    span-append-to-bytes! span-ci-eq-bytes? span-ci-eq? tok-is-ident-like? sp-register-param!)
  (entry "sql-parser-ddl.rkt"
    compute-affinity-span sql-parse-table-schema! sql-parse-index-schema!
    sql-parse-trigger-schema! sql-parse-view-schema!)
  (entry "sql-parser.rkt"
    parse-primary! sql-parse-stmt! sql-parse-select! sql-parse-expr!)
  (entry "sql-rename.rkt"
    sql-rename! ON_NAME INDEX_COLUMN TRIGGER_COLUMN)
  (entry "sql-syntax.rkt"
    ast-replace-expr! ast-capture-expr! ast-refresh-aggregates! rowid-name-bit)
  (entry "sql-uri.rkt"
    sql-file-uri!))
