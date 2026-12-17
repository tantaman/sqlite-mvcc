#lang db/grammar

;; SQLite SQL Lexer & Parser (`#lang db/grammar`).
;;
;; Replaces SQLite's external Lemon parser generator and `mkkeywordhash` C tool
;; with phase-1 Racket macro compilation into 100% safe, bounds-proven Bedrock:
;;   - 61-keyword case-insensitive SQLite keyword table compiled into a
;;     length-bucketed prefix trie (zero runtime hash table!)
;;   - Maximal-munch SQLite operator & punctuation lexer (`||`, `!=`, `<=`, `>=`, ...)
;;   - SQLite operator precedence table + Pratt expression parser
;;   - Declarative SQL statement rules (`SELECT`, `INSERT`, `DELETE`,
;;     `BEGIN [CONCURRENT]`, `COMMIT`, `ROLLBACK`, and standalone `expr`)
;;   - Per-statement arena-allocated ASTs via `with-arena` / `(In a SqlLang-Ast)`

(provide
 ;; Effect & grammar-generated types / constructors
 ParseErr
 SqlLang-Ident
 SqlLang-Token
 SqlLang-Node
 SqlLang-Ast
 NInt NIdent NUnary NBin
 StmtSelectWhere
 StmtSelectFrom
 StmtSelectExpr
 StmtInsert
 StmtDeleteWhere
 StmtDeleteAll
 StmtBegin
 StmtCommit
 StmtRollback
 ;; Lexer, parser & AST accessors
 SqlLang-match-keyword
 SqlLang-next-token
 SqlLang-tokenize
 SqlLang-node-at
 parse-SqlLang
 with-parsed-SqlLang
 ;; Compile-time metadata tables (also exported in `grammar-meta` submodule)
 SqlLang-keyword-table
 SqlLang-token-table
 SqlLang-precedence-table
 SqlLang-rule-table
 ;; Keyword & token code constants
 SqlLang-tok-EOF
 SqlLang-tok-IDENT
 SqlLang-tok-INT
 SqlLang-tok-PLUS
 SqlLang-tok-MINUS
 SqlLang-tok-STAR
 SqlLang-tok-SLASH
 SqlLang-tok-PERCENT
 SqlLang-tok-PIPE2
 SqlLang-tok-EQ
 SqlLang-tok-NE
 SqlLang-tok-LT
 SqlLang-tok-LE
 SqlLang-tok-GT
 SqlLang-tok-GE
 SqlLang-tok-LPAREN
 SqlLang-tok-RPAREN
 SqlLang-tok-COMMA
 SqlLang-tok-SEMI
 SqlLang-tok-DOT
 SqlLang-tok-SELECT
 SqlLang-tok-FROM
 SqlLang-tok-WHERE
 SqlLang-tok-AND
 SqlLang-tok-OR
 SqlLang-tok-NOT
 SqlLang-tok-AS
 SqlLang-tok-DISTINCT
 SqlLang-tok-JOIN
 SqlLang-tok-INNER
 SqlLang-tok-LEFT
 SqlLang-tok-CROSS
 SqlLang-tok-ON
 SqlLang-tok-GROUP
 SqlLang-tok-BY
 SqlLang-tok-HAVING
 SqlLang-tok-ORDER
 SqlLang-tok-ASC
 SqlLang-tok-DESC
 SqlLang-tok-LIMIT
 SqlLang-tok-OFFSET
 SqlLang-tok-INSERT
 SqlLang-tok-INTO
 SqlLang-tok-VALUES
 SqlLang-tok-UPDATE
 SqlLang-tok-SET
 SqlLang-tok-DELETE
 SqlLang-tok-CREATE
 SqlLang-tok-DROP
 SqlLang-tok-TABLE
 SqlLang-tok-INDEX
 SqlLang-tok-UNIQUE
 SqlLang-tok-PRIMARY
 SqlLang-tok-KEY
 SqlLang-tok-NULL
 SqlLang-tok-IS
 SqlLang-tok-IN
 SqlLang-tok-BETWEEN
 SqlLang-tok-LIKE
 SqlLang-tok-CASE
 SqlLang-tok-WHEN
 SqlLang-tok-THEN
 SqlLang-tok-ELSE
 SqlLang-tok-END
 SqlLang-tok-CAST
 SqlLang-tok-BEGIN
 SqlLang-tok-CONCURRENT
 SqlLang-tok-COMMIT
 SqlLang-tok-ROLLBACK
 SqlLang-tok-EXPLAIN
 SqlLang-tok-PRAGMA
 SqlLang-tok-INTEGER
 SqlLang-tok-REAL
 SqlLang-tok-TEXT
 SqlLang-tok-BLOB
 SqlLang-tok-TRUE
 SqlLang-tok-FALSE
 SqlLang-tok-IF
 SqlLang-tok-EXISTS
 SqlLang-tok-UNION
 SqlLang-tok-ALL
 ;; High-level SQL lexing, parsing & constant evaluation helpers
 STMT_KIND_SELECT_EXPR
 STMT_KIND_SELECT_FROM
 STMT_KIND_SELECT_WHERE
 STMT_KIND_INSERT
 STMT_KIND_DELETE_ALL
 STMT_KIND_DELETE_WHERE
 STMT_KIND_BEGIN
 STMT_KIND_BEGIN_CONCURRENT
 STMT_KIND_COMMIT
 STMT_KIND_ROLLBACK
 STMT_KIND_EXPR
 sql-lex-count
 sql-eval-ast-node
 sql-parse-and-eval-const
 sql-parse-stmt-kind)

;; ============================================================================
;; Parse Error Effect & Declarative SQLite Grammar (`SqlLang`)
;; ============================================================================

(define-effect ParseErr #:abort)

(define-grammar SqlLang
  #:abort ParseErr
  #:case-insensitive #t
  #:max-nodes 64
  #:max-depth 64

  ;; 61 SQLite keywords -> compiled into a length-bucketed prefix trie at phase 1
  #:keywords
  ([SELECT     1]
   [FROM       2]
   [WHERE      3]
   [AND        4]
   [OR         5]
   [NOT        6]
   [AS         7]
   [DISTINCT   8]
   [JOIN       9]
   [INNER      10]
   [LEFT       11]
   [CROSS      12]
   [ON         13]
   [GROUP      14]
   [BY         15]
   [HAVING     16]
   [ORDER      17]
   [ASC        18]
   [DESC       19]
   [LIMIT      20]
   [OFFSET     21]
   [INSERT     22]
   [INTO       23]
   [VALUES     24]
   [UPDATE     25]
   [SET        26]
   [DELETE     27]
   [CREATE     28]
   [DROP       29]
   [TABLE      30]
   [INDEX      31]
   [UNIQUE     32]
   [PRIMARY    33]
   [KEY        34]
   [NULL       35]
   [IS         36]
   [IN         37]
   [BETWEEN    38]
   [LIKE       39]
   [CASE       40]
   [WHEN       41]
   [THEN       42]
   [ELSE       43]
   [END        44]
   [CAST       45]
   [BEGIN      46]
   [CONCURRENT 47]
   [COMMIT     48]
   [ROLLBACK   49]
   [EXPLAIN    50]
   [PRAGMA     51]
   [INTEGER    52]
   [REAL       53]
   [TEXT       54]
   [BLOB       55]
   [TRUE       56]
   [FALSE      57]
   [IF         58]
   [EXISTS     59]
   [UNION      60]
   [ALL        61])

  ;; SQLite operator, literal, identifier & punctuation tokens
  #:tokens
  ([EOF     0]
   [IDENT   100]
   [INT     101]
   [PLUS    102]
   [MINUS   103]
   [STAR    104]
   [SLASH   105]
   [PERCENT 106]
   [PIPE2   107 "||"]
   [EQ      108]
   [NE      109 "!="]
   [LT      110]
   [LE      111]
   [GT      112]
   [GE      113]
   [LPAREN  114]
   [RPAREN  115]
   [COMMA   116]
   [SEMI    117]
   [DOT     118])

  ;; SQLite operator precedence (lowest to highest)
  #:precedence
  ([left     OR]
   [left     AND]
   [nonassoc EQ NE LT LE GT GE]
   [left     PLUS MINUS PIPE2]
   [left     STAR SLASH PERCENT])

  ;; Declarative SQL statement grammar (ordered longest/most-specific first)
  #:rules
  ([start stmt]
   [stmt
    [(SELECT expr FROM IDENT WHERE expr)      -> (StmtSelectWhere [proj : $2] [tbl : $4] [pred : $6])]
    [(SELECT expr FROM IDENT)                 -> (StmtSelectFrom  [proj : $2] [tbl : $4])]
    [(SELECT expr)                            -> (StmtSelectExpr  [proj : $2])]
    [(INSERT INTO IDENT VALUES LPAREN expr RPAREN) -> (StmtInsert [tbl : $3] [val : $6])]
    [(DELETE FROM IDENT WHERE expr)           -> (StmtDeleteWhere [tbl : $3] [pred : $5])]
    [(DELETE FROM IDENT)                      -> (StmtDeleteAll   [tbl : $3])]
    [(BEGIN CONCURRENT)                       -> (StmtBegin       [concurrent : #t])]
    [(BEGIN)                                  -> (StmtBegin       [concurrent : #f])]
    [(COMMIT)                                 -> (StmtCommit)]
    [(ROLLBACK)                               -> (StmtRollback)]
    [(expr)                                   -> $1]]))

;; ============================================================================
;; Statement Kind Constants & High-Level Lex / Parse / Eval Helpers
;; ============================================================================

(define-fn (STMT_KIND_SELECT_EXPR)      -> u8 1)
(define-fn (STMT_KIND_SELECT_FROM)      -> u8 2)
(define-fn (STMT_KIND_SELECT_WHERE)     -> u8 3)
(define-fn (STMT_KIND_INSERT)           -> u8 4)
(define-fn (STMT_KIND_DELETE_ALL)       -> u8 5)
(define-fn (STMT_KIND_DELETE_WHERE)     -> u8 6)
(define-fn (STMT_KIND_BEGIN)            -> u8 7)
(define-fn (STMT_KIND_BEGIN_CONCURRENT) -> u8 8)
(define-fn (STMT_KIND_COMMIT)           -> u8 9)
(define-fn (STMT_KIND_ROLLBACK)         -> u8 10)
(define-fn (STMT_KIND_EXPR)             -> u8 11)

;; Count tokens (including trailing EOF) via `SqlLang-tokenize`.
;; Returns 0 on lex error (`ParseErr`) or token buffer overflow (> 256 tokens).
(define-fn (sql-lex-count [src : (Ref (Slice u8 n))] [n : u64]) -> u64
  (let ([toks (array-repeat (SqlLang-Token 0 0 0 0 0) 256)])
    (handle
      (let-view #:mut ([out (array-slice toks)])
        (SqlLang-tokenize src n out 256))
      [(ParseErr) 0])))

;; Recursively evaluate an integer expression or statement AST node in an arena AST.
(define-fn (sql-eval-ast-node [ast : (Ref SqlLang-Ast)] [idx : u64]) -> i64
  #:effects (ParseErr)
  (let ([nd (SqlLang-node-at ast idx)])
    (match nd
      [(NInt v) v]
      [(NIdent _s _l _h) 0]
      [(NUnary op arg)
       (let ([v (sql-eval-ast-node ast arg)])
         (cond
           [(= op SqlLang-tok-MINUS) (- 0 v)]
           [(= op SqlLang-tok-NOT)   (if (= v 0) 1 0)]
           [else 0]))]
      [(NBin op lhs rhs)
       (let ([lv (sql-eval-ast-node ast lhs)]
             [rv (sql-eval-ast-node ast rhs)])
         (cond
           [(= op SqlLang-tok-PLUS)    (+ lv rv)]
           [(= op SqlLang-tok-MINUS)   (- lv rv)]
           [(= op SqlLang-tok-STAR)    (* lv rv)]
           [(= op SqlLang-tok-SLASH)
            (cond
              [(= rv 0) 0]
              [(and (= lv -9223372036854775808) (= rv -1)) -9223372036854775808]
              [else (/ lv rv)])]
           [(= op SqlLang-tok-PERCENT)
            (cond
              [(= rv 0) 0]
              [(and (= lv -9223372036854775808) (= rv -1)) 0]
              [else (rem lv rv)])]
           [(= op SqlLang-tok-EQ)      (if (= lv rv) 1 0)]
           [(= op SqlLang-tok-NE)      (if (!= lv rv) 1 0)]
           [(= op SqlLang-tok-LT)      (if (< lv rv) 1 0)]
           [(= op SqlLang-tok-LE)      (if (<= lv rv) 1 0)]
           [(= op SqlLang-tok-GT)      (if (> lv rv) 1 0)]
           [(= op SqlLang-tok-GE)      (if (>= lv rv) 1 0)]
           [(= op SqlLang-tok-AND)     (if (and (!= lv 0) (!= rv 0)) 1 0)]
           [(= op SqlLang-tok-OR)      (if (or (!= lv 0) (!= rv 0)) 1 0)]
           [else 0]))]
      [(StmtSelectExpr proj)
       (sql-eval-ast-node ast proj)]
      [(StmtSelectFrom proj _tbl)
       (sql-eval-ast-node ast proj)]
      [(StmtSelectWhere proj _tbl pred)
       (let ([pv (sql-eval-ast-node ast pred)])
         (if (!= pv 0)
             (sql-eval-ast-node ast proj)
             0))]
      [(StmtInsert _tbl val)
       (sql-eval-ast-node ast val)]
      [(StmtDeleteWhere _tbl pred)
       (sql-eval-ast-node ast pred)]
      [(StmtDeleteAll _tbl)
       1]
      [(StmtBegin concurrent)
       (if concurrent 2 1)]
      [(StmtCommit)
       3]
      [(StmtRollback)
       4])))

;; Parse SQL inside a per-statement arena (`with-arena`) and evaluate constant integer AST.
(define-fn (sql-parse-and-eval-const [src : (Ref (Slice u8 n))] [n : u64]) -> i64
  #:effects (ParseErr)
  (with-arena (a)
    (let ([ast-ptr (parse-SqlLang a src n)])
      (let-view ([ast (in-deref ast-ptr)])
        (sql-eval-ast-node ast (field ast root))))))

;; Parse SQL inside a per-statement arena and return its top-level `STMT_KIND_*` tag.
(define-fn (sql-parse-stmt-kind [src : (Ref (Slice u8 n))] [n : u64]) -> u8
  #:effects (ParseErr)
  (with-arena (a)
    (let ([ast-ptr (parse-SqlLang a src n)])
      (let-view ([ast (in-deref ast-ptr)])
        (let ([root-nd (SqlLang-node-at ast (field ast root))])
          (match root-nd
            [(StmtSelectExpr _)      1]
            [(StmtSelectFrom _ _)    2]
            [(StmtSelectWhere _ _ _) 3]
            [(StmtInsert _ _)        4]
            [(StmtDeleteAll _)       5]
            [(StmtDeleteWhere _ _)   6]
            [(StmtBegin conc)        (if conc 8 7)]
            [(StmtCommit)            9]
            [(StmtRollback)          10]
            [_                       11]))))))
