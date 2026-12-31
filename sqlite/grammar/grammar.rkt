#lang bedrock

;; SQLite SQL Lexer & Pratt Parser (`sqlite/grammar/grammar.rkt`).
;;
;; 100% safe, bounds-proven Bedrock:
;;   - 61-keyword case-insensitive SQLite keyword matcher via native `slice-match-ci`
;;   - Maximal-munch SQLite operator & punctuation lexer (`||`, `!=`, `<=`, `>=`, ...)
;;   - SQLite operator precedence table + Pratt expression parser
;;   - SQL statement parser (`SELECT`, `INSERT`, `DELETE`, `BEGIN [CONCURRENT]`,
;;     `COMMIT`, `ROLLBACK`, and standalone `expr`)
;;   - Per-statement arena-allocated ASTs via `with-arena` / `(In a SqlLang-Ast)`

(require bedrock/std/bytes-sugar)

(provide
 ;; Effect & AST types / constructors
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
;; Parse Error Effect, Token Codes & AST Types
;; ============================================================================

(define-effect ParseErr #:abort)

(define-const SqlLang-tok-EOF        : u8 0)
(define-const SqlLang-tok-SELECT     : u8 1)
(define-const SqlLang-tok-FROM       : u8 2)
(define-const SqlLang-tok-WHERE      : u8 3)
(define-const SqlLang-tok-AND        : u8 4)
(define-const SqlLang-tok-OR         : u8 5)
(define-const SqlLang-tok-NOT        : u8 6)
(define-const SqlLang-tok-AS         : u8 7)
(define-const SqlLang-tok-DISTINCT   : u8 8)
(define-const SqlLang-tok-JOIN       : u8 9)
(define-const SqlLang-tok-INNER      : u8 10)
(define-const SqlLang-tok-LEFT       : u8 11)
(define-const SqlLang-tok-CROSS      : u8 12)
(define-const SqlLang-tok-ON         : u8 13)
(define-const SqlLang-tok-GROUP      : u8 14)
(define-const SqlLang-tok-BY         : u8 15)
(define-const SqlLang-tok-HAVING     : u8 16)
(define-const SqlLang-tok-ORDER      : u8 17)
(define-const SqlLang-tok-ASC        : u8 18)
(define-const SqlLang-tok-DESC       : u8 19)
(define-const SqlLang-tok-LIMIT      : u8 20)
(define-const SqlLang-tok-OFFSET     : u8 21)
(define-const SqlLang-tok-INSERT     : u8 22)
(define-const SqlLang-tok-INTO       : u8 23)
(define-const SqlLang-tok-VALUES     : u8 24)
(define-const SqlLang-tok-UPDATE     : u8 25)
(define-const SqlLang-tok-SET        : u8 26)
(define-const SqlLang-tok-DELETE     : u8 27)
(define-const SqlLang-tok-CREATE     : u8 28)
(define-const SqlLang-tok-DROP       : u8 29)
(define-const SqlLang-tok-TABLE      : u8 30)
(define-const SqlLang-tok-INDEX      : u8 31)
(define-const SqlLang-tok-UNIQUE     : u8 32)
(define-const SqlLang-tok-PRIMARY    : u8 33)
(define-const SqlLang-tok-KEY        : u8 34)
(define-const SqlLang-tok-NULL       : u8 35)
(define-const SqlLang-tok-IS         : u8 36)
(define-const SqlLang-tok-IN         : u8 37)
(define-const SqlLang-tok-BETWEEN    : u8 38)
(define-const SqlLang-tok-LIKE       : u8 39)
(define-const SqlLang-tok-CASE       : u8 40)
(define-const SqlLang-tok-WHEN       : u8 41)
(define-const SqlLang-tok-THEN       : u8 42)
(define-const SqlLang-tok-ELSE       : u8 43)
(define-const SqlLang-tok-END        : u8 44)
(define-const SqlLang-tok-CAST       : u8 45)
(define-const SqlLang-tok-BEGIN      : u8 46)
(define-const SqlLang-tok-CONCURRENT : u8 47)
(define-const SqlLang-tok-COMMIT     : u8 48)
(define-const SqlLang-tok-ROLLBACK   : u8 49)
(define-const SqlLang-tok-EXPLAIN    : u8 50)
(define-const SqlLang-tok-PRAGMA     : u8 51)
(define-const SqlLang-tok-INTEGER    : u8 52)
(define-const SqlLang-tok-REAL       : u8 53)
(define-const SqlLang-tok-TEXT       : u8 54)
(define-const SqlLang-tok-BLOB       : u8 55)
(define-const SqlLang-tok-TRUE       : u8 56)
(define-const SqlLang-tok-FALSE      : u8 57)
(define-const SqlLang-tok-IF         : u8 58)
(define-const SqlLang-tok-EXISTS     : u8 59)
(define-const SqlLang-tok-UNION      : u8 60)
(define-const SqlLang-tok-ALL        : u8 61)

(define-const SqlLang-tok-IDENT   : u8 100)
(define-const SqlLang-tok-INT     : u8 101)
(define-const SqlLang-tok-PLUS    : u8 102)
(define-const SqlLang-tok-MINUS   : u8 103)
(define-const SqlLang-tok-STAR    : u8 104)
(define-const SqlLang-tok-SLASH   : u8 105)
(define-const SqlLang-tok-PERCENT : u8 106)
(define-const SqlLang-tok-PIPE2   : u8 107)
(define-const SqlLang-tok-EQ      : u8 108)
(define-const SqlLang-tok-NE      : u8 109)
(define-const SqlLang-tok-LT      : u8 110)
(define-const SqlLang-tok-LE      : u8 111)
(define-const SqlLang-tok-GT      : u8 112)
(define-const SqlLang-tok-GE      : u8 113)
(define-const SqlLang-tok-LPAREN  : u8 114)
(define-const SqlLang-tok-RPAREN  : u8 115)
(define-const SqlLang-tok-COMMA   : u8 116)
(define-const SqlLang-tok-SEMI    : u8 117)
(define-const SqlLang-tok-DOT     : u8 118)

(define-struct SqlLang-Ident #:layout c
  [start : u64]
  [len   : u64]
  [hash  : u64])

(define-struct SqlLang-Token #:layout c
  [kind    : u8]
  [start   : u64]
  [len     : u64]
  [int-val : i64]
  [hash    : u64])

(define-union SqlLang-Node
  (NInt            [val : i64])
  (NIdent          [start : u64] [len : u64] [hash : u64])
  (NUnary          [op : u8] [arg : u64])
  (NBin            [op : u8] [lhs : u64] [rhs : u64])
  (StmtSelectWhere [proj : u64] [tbl : SqlLang-Ident] [pred : u64])
  (StmtSelectFrom  [proj : u64] [tbl : SqlLang-Ident])
  (StmtSelectExpr  [proj : u64])
  (StmtInsert      [tbl : SqlLang-Ident] [val : u64])
  (StmtDeleteWhere [tbl : SqlLang-Ident] [pred : u64])
  (StmtDeleteAll   [tbl : SqlLang-Ident])
  (StmtBegin       [concurrent : bool])
  (StmtCommit)
  (StmtRollback))

(define-struct SqlLang-Ast #:layout c
  [root  : u64]
  [count : u64]
  [nodes : (Array SqlLang-Node 64)])

;; ============================================================================
;; Lexer & 61-Keyword Matcher
;; ============================================================================

(define-fn (SqlLang-ascii-upper [b : u8]) -> u8
  (if (and (>= b 97) (<= b 122)) (- b 32) b))

(define-fn (SqlLang-is-ws [b : u8]) -> bool
  (or (= b 32) (= b 9) (= b 10) (= b 13)))

(define-fn (SqlLang-is-digit [b : u8]) -> bool
  (and (>= b 48) (<= b 57)))

(define-fn (SqlLang-is-ident-start [b : u8]) -> bool
  (or (and (>= b 65) (<= b 90)) (and (>= b 97) (<= b 122)) (= b 95)))

(define-fn (SqlLang-is-ident-cont [b : u8]) -> bool
  (or (SqlLang-is-ident-start b) (SqlLang-is-digit b)))

(define-fn (SqlLang-match-keyword [src : (Ref (Slice u8 n))] [n : u64]
                                  [start : u64] [len : u64]) -> u8
  #:requires (and (<= start n) (<= len (- n start)))
  (let-view ([sub (sub-slice src start len)])
    (slice-match-ci sub len
      ["SELECT"     1]  ["FROM"       2]  ["WHERE"      3]  ["AND"        4]
      ["OR"         5]  ["NOT"        6]  ["AS"         7]  ["DISTINCT"   8]
      ["JOIN"       9]  ["INNER"     10]  ["LEFT"      11]  ["CROSS"     12]
      ["ON"        13]  ["GROUP"     14]  ["BY"        15]  ["HAVING"    16]
      ["ORDER"     17]  ["ASC"       18]  ["DESC"      19]  ["LIMIT"     20]
      ["OFFSET"    21]  ["INSERT"    22]  ["INTO"      23]  ["VALUES"    24]
      ["UPDATE"    25]  ["SET"       26]  ["DELETE"    27]  ["CREATE"    28]
      ["DROP"      29]  ["TABLE"     30]  ["INDEX"     31]  ["UNIQUE"    32]
      ["PRIMARY"   33]  ["KEY"       34]  ["NULL"      35]  ["IS"        36]
      ["IN"        37]  ["BETWEEN"   38]  ["LIKE"      39]  ["CASE"      40]
      ["WHEN"      41]  ["THEN"      42]  ["ELSE"      43]  ["END"       44]
      ["CAST"      45]  ["BEGIN"     46]  ["CONCURRENT" 47] ["COMMIT"    48]
      ["ROLLBACK"  49]  ["EXPLAIN"   50]  ["PRAGMA"    51]  ["INTEGER"   52]
      ["REAL"      53]  ["TEXT"      54]  ["BLOB"      55]  ["TRUE"      56]
      ["FALSE"     57]  ["IF"        58]  ["EXISTS"    59]  ["UNION"     60]
      ["ALL"       61]
      [else       100])))

(define-fn (SqlLang-next-token [src : (Ref (Slice u8 n))] [n : u64] [pos : (Mut u64)]) -> SqlLang-Token
  #:effects (ParseErr)
  (let ([p0 (deref pos)])
    (when (> p0 n) (perform ParseErr))
    (let ([p (loop ([cur : u64 p0]) #:invariant (<= cur n)
               (if (and (< cur n) (SqlLang-is-ws (slice-ref src cur)))
                   (recur (+ cur 1))
                   cur))])
      (if (>= p n)
          (begin (mut-set! pos n) (SqlLang-Token 0 n 0 0 0))
          (let ([c0 (slice-ref src p)])
            (cond
              [(SqlLang-is-ident-start c0)
               (loop ([end : u64 p] [h : u64 14695981039346656037])
                 #:invariant (and (<= p end) (<= end n))
                 (if (and (< end n) (SqlLang-is-ident-cont (slice-ref src end)))
                     (let* ([ch (SqlLang-ascii-upper (slice-ref src end))]
                            [h2 (* (bitxor h (zext u64 ch)) 1099511628211)])
                       (recur (+ end 1) h2))
                     (let* ([tlen (- end p)]
                            [kw (SqlLang-match-keyword src n p tlen)])
                       (mut-set! pos end)
                       (SqlLang-Token kw p tlen 0 h))))]
              [(SqlLang-is-digit c0)
               (loop ([end : u64 p] [val : i64 0])
                 #:invariant (and (<= p end) (<= end n))
                 (if (and (< end n) (SqlLang-is-digit (slice-ref src end)))
                     (let ([d (zext i64 (- (slice-ref src end) 48))])
                       (recur (+ end 1) (+ (* val 10) d)))
                     (begin
                       (mut-set! pos end)
                       (SqlLang-Token 101 p (- end p) val 0))))]
              [else
               (switch c0
                 [43 (mut-set! pos (+ p 1)) (SqlLang-Token 102 p 1 0 0)]
                 [45 (mut-set! pos (+ p 1)) (SqlLang-Token 103 p 1 0 0)]
                 [42 (mut-set! pos (+ p 1)) (SqlLang-Token 104 p 1 0 0)]
                 [47 (mut-set! pos (+ p 1)) (SqlLang-Token 105 p 1 0 0)]
                 [37 (mut-set! pos (+ p 1)) (SqlLang-Token 106 p 1 0 0)]
                 [124
                  (if (and (< (+ p 1) n) (= (slice-ref src (+ p 1)) 124))
                      (begin (mut-set! pos (+ p 2)) (SqlLang-Token 107 p 2 0 0))
                      (perform ParseErr))]
                 [61 (mut-set! pos (+ p 1)) (SqlLang-Token 108 p 1 0 0)]
                 [33
                  (if (and (< (+ p 1) n) (= (slice-ref src (+ p 1)) 61))
                      (begin (mut-set! pos (+ p 2)) (SqlLang-Token 109 p 2 0 0))
                      (perform ParseErr))]
                 [60
                  (if (and (< (+ p 1) n) (= (slice-ref src (+ p 1)) 61))
                      (begin (mut-set! pos (+ p 2)) (SqlLang-Token 111 p 2 0 0))
                      (begin (mut-set! pos (+ p 1)) (SqlLang-Token 110 p 1 0 0)))]
                 [62
                  (if (and (< (+ p 1) n) (= (slice-ref src (+ p 1)) 61))
                      (begin (mut-set! pos (+ p 2)) (SqlLang-Token 113 p 2 0 0))
                      (begin (mut-set! pos (+ p 1)) (SqlLang-Token 112 p 1 0 0)))]
                 [40 (mut-set! pos (+ p 1)) (SqlLang-Token 114 p 1 0 0)]
                 [41 (mut-set! pos (+ p 1)) (SqlLang-Token 115 p 1 0 0)]
                 [44 (mut-set! pos (+ p 1)) (SqlLang-Token 116 p 1 0 0)]
                 [59 (mut-set! pos (+ p 1)) (SqlLang-Token 117 p 1 0 0)]
                 [46 (mut-set! pos (+ p 1)) (SqlLang-Token 118 p 1 0 0)]
                 [else (perform ParseErr)])]))))))

(define-fn (SqlLang-tokenize [src : (Ref (Slice u8 n))] [n : u64]
                             [out : (Mut (Slice SqlLang-Token cap))] [cap : u64]) -> u64
  #:effects (ParseErr)
  (var ([pos : u64 0])
    (loop ([cnt : u64 0]) #:invariant (<= cnt cap)
      (when (>= cnt cap) (perform ParseErr))
      (let ([tok (SqlLang-next-token src n pos)])
        (slice-set! out cnt tok)
        (if (= (field tok kind) 0) (+ cnt 1) (recur (+ cnt 1)))))))

;; ============================================================================
;; AST Node Pool & Pratt Expression Parser
;; ============================================================================

(define-fn (SqlLang-alloc-node! [ast : (Mut SqlLang-Ast)] [node : SqlLang-Node]) -> u64
  #:effects (ParseErr)
  (let ([idx (field ast count)])
    (when (>= idx 64) (perform ParseErr))
    (let-view #:mut ([nodes (field ast nodes)]) (array-set! nodes idx node))
    (set-field! ast count (+ idx 1))
    idx))

(define-fn (SqlLang-node-at [ast : (Ref SqlLang-Ast)] [idx : u64]) -> SqlLang-Node
  #:effects (ParseErr)
  (let ([cnt (field ast count)])
    (when (or (>= idx cnt) (>= idx 64)) (perform ParseErr))
    (let-view ([nodes (field ast nodes)]) (array-ref nodes idx))))

(define-fn (SqlLang-infix-lbp [kind : u8]) -> u64
  (switch kind
    [5 2]
    [4 4]
    [(108 109 110 111 112 113) 6]
    [(102 103 107) 8]
    [(104 105 106) 10]
    [else 0]))

(define-fn (SqlLang-infix-rbp [kind : u8]) -> u64
  (switch kind
    [5 3]
    [4 5]
    [(108 109 110 111 112 113) 7]
    [(102 103 107) 9]
    [(104 105 106) 11]
    [else 0]))

(define-fn (SqlLang-infix-nonassoc? [kind : u8]) -> bool
  (switch kind
    [(108 109 110 111 112 113) #t]
    [else #f]))

(define-fn (SqlLang-parse-primary [ast : (Mut SqlLang-Ast)]
                                  [src : (Ref (Slice u8 n))] [n : u64]
                                  [pos : (Mut u64)] [depth : u64]) -> u64
  #:effects (ParseErr)
  (when (>= depth 64) (perform ParseErr))
  (let* ([tok (SqlLang-next-token src n pos)]
         [kind (field tok kind)])
    (switch kind
      [101 (SqlLang-alloc-node! ast (NInt (field tok int-val)))]
      [100 (SqlLang-alloc-node! ast (NIdent (field tok start) (field tok len) (field tok hash)))]
      [114
       (let ([inner (SqlLang-parse-expr-bp ast src n pos 1 (+ depth 1))])
         (let ([close (SqlLang-next-token src n pos)])
           (unless (= (field close kind) 115) (perform ParseErr))
           inner))]
      [103
       (let ([sub (SqlLang-parse-expr-bp ast src n pos 13 (+ depth 1))])
         (SqlLang-alloc-node! ast (NUnary 103 sub)))]
      [6
       (let ([sub (SqlLang-parse-expr-bp ast src n pos 13 (+ depth 1))])
         (SqlLang-alloc-node! ast (NUnary 6 sub)))]
      [else (perform ParseErr)])))

(define-fn (SqlLang-parse-expr-bp [ast : (Mut SqlLang-Ast)]
                                  [src : (Ref (Slice u8 n))] [n : u64]
                                  [pos : (Mut u64)] [min-bp : u64] [depth : u64]) -> u64
  #:effects (ParseErr)
  (when (>= depth 64) (perform ParseErr))
  (let ([lhs0 (SqlLang-parse-primary ast src n pos (+ depth 1))])
    (loop ([lhs : u64 lhs0])
      (let* ([saved (deref pos)]
             [tok (SqlLang-next-token src n pos)]
             [kind (field tok kind)]
             [lbp (SqlLang-infix-lbp kind)])
        (if (or (= lbp 0) (< lbp min-bp))
            (begin (mut-set! pos saved) lhs)
            (let* ([rbp (SqlLang-infix-rbp kind)]
                   [rhs (SqlLang-parse-expr-bp ast src n pos rbp (+ depth 1))]
                   [node-idx (SqlLang-alloc-node! ast (NBin kind lhs rhs))])
              (when (SqlLang-infix-nonassoc? kind)
                (let* ([p2 (deref pos)]
                       [peek (SqlLang-next-token src n pos)])
                  (mut-set! pos p2)
                  (when (= (SqlLang-infix-lbp (field peek kind)) lbp)
                    (perform ParseErr))))
              (recur node-idx)))))))

;; ============================================================================
;; Statement Parser & Arena Driver
;; ============================================================================

(define-fn (SqlLang-expect-end! [src : (Ref (Slice u8 n))] [n : u64] [pos : (Mut u64)]) -> Unit
  #:effects (ParseErr)
  (let ([t (SqlLang-next-token src n pos)])
    (cond
      [(= (field t kind) 0) (void)]
      [(= (field t kind) 117)
       (let ([after (SqlLang-next-token src n pos)])
         (unless (= (field after kind) 0) (perform ParseErr)))]
      [else (perform ParseErr)])))

(define-fn (SqlLang-expect-tok! [src : (Ref (Slice u8 n))] [n : u64]
                                [pos : (Mut u64)] [want : u8]) -> SqlLang-Token
  #:effects (ParseErr)
  (let ([t (SqlLang-next-token src n pos)])
    (unless (= (field t kind) want) (perform ParseErr))
    t))

(define-fn (SqlLang-parse-stmt [ast : (Mut SqlLang-Ast)]
                               [src : (Ref (Slice u8 n))] [n : u64]
                               [pos : (Mut u64)]) -> u64
  #:effects (ParseErr)
  (let* ([p0 (deref pos)]
         [tok0 (SqlLang-next-token src n pos)]
         [k0 (field tok0 kind)])
    (switch k0
      [1 ;; SELECT expr [FROM IDENT [WHERE expr]]
       (let* ([proj (SqlLang-parse-expr-bp ast src n pos 1 1)]
              [p1 (deref pos)]
              [t1 (SqlLang-next-token src n pos)])
         (if (= (field t1 kind) 2) ;; FROM
             (let* ([tbl-tok (SqlLang-expect-tok! src n pos 100)]
                    [tbl (SqlLang-Ident (field tbl-tok start) (field tbl-tok len) (field tbl-tok hash))]
                    [p2 (deref pos)]
                    [t2 (SqlLang-next-token src n pos)])
               (if (= (field t2 kind) 3) ;; WHERE
                   (let ([pred (SqlLang-parse-expr-bp ast src n pos 1 1)])
                     (SqlLang-expect-end! src n pos)
                     (SqlLang-alloc-node! ast (StmtSelectWhere proj tbl pred)))
                   (begin
                     (mut-set! pos p2)
                     (SqlLang-expect-end! src n pos)
                     (SqlLang-alloc-node! ast (StmtSelectFrom proj tbl)))))
             (begin
               (mut-set! pos p1)
               (SqlLang-expect-end! src n pos)
               (SqlLang-alloc-node! ast (StmtSelectExpr proj)))))]
      [22 ;; INSERT INTO IDENT VALUES ( expr )
       (ignore (SqlLang-expect-tok! src n pos 23))
       (let* ([tbl-tok (SqlLang-expect-tok! src n pos 100)]
              [tbl (SqlLang-Ident (field tbl-tok start) (field tbl-tok len) (field tbl-tok hash))])
         (ignore (SqlLang-expect-tok! src n pos 24))
         (ignore (SqlLang-expect-tok! src n pos 114))
         (let ([val (SqlLang-parse-expr-bp ast src n pos 1 1)])
           (ignore (SqlLang-expect-tok! src n pos 115))
           (SqlLang-expect-end! src n pos)
           (SqlLang-alloc-node! ast (StmtInsert tbl val))))]
      [27 ;; DELETE FROM IDENT [WHERE expr]
       (ignore (SqlLang-expect-tok! src n pos 2))
       (let* ([tbl-tok (SqlLang-expect-tok! src n pos 100)]
              [tbl (SqlLang-Ident (field tbl-tok start) (field tbl-tok len) (field tbl-tok hash))]
              [p1 (deref pos)]
              [t1 (SqlLang-next-token src n pos)])
         (if (= (field t1 kind) 3) ;; WHERE
             (let ([pred (SqlLang-parse-expr-bp ast src n pos 1 1)])
               (SqlLang-expect-end! src n pos)
               (SqlLang-alloc-node! ast (StmtDeleteWhere tbl pred)))
             (begin
               (mut-set! pos p1)
               (SqlLang-expect-end! src n pos)
               (SqlLang-alloc-node! ast (StmtDeleteAll tbl)))))]
      [46 ;; BEGIN [CONCURRENT]
       (let* ([p1 (deref pos)]
              [t1 (SqlLang-next-token src n pos)])
         (if (= (field t1 kind) 47)
             (begin
               (SqlLang-expect-end! src n pos)
               (SqlLang-alloc-node! ast (StmtBegin #t)))
             (begin
               (mut-set! pos p1)
               (SqlLang-expect-end! src n pos)
               (SqlLang-alloc-node! ast (StmtBegin #f)))))]
      [48 ;; COMMIT
       (SqlLang-expect-end! src n pos)
       (SqlLang-alloc-node! ast (StmtCommit))]
      [49 ;; ROLLBACK
       (SqlLang-expect-end! src n pos)
       (SqlLang-alloc-node! ast (StmtRollback))]
      [else ;; standalone expr
       (mut-set! pos p0)
       (let ([e (SqlLang-parse-expr-bp ast src n pos 1 1)])
         (SqlLang-expect-end! src n pos)
         e)])))

(define-fn (parse-SqlLang #:region (a)
                          [ar : (Mut (Arena a))]
                          [src : (Ref (Slice u8 n))]
                          [n : u64]) -> (In a SqlLang-Ast)
  #:effects (ParseErr)
  (let ([ast-ptr (arena-alloc ar (SqlLang-Ast 0 0 (array-repeat (NInt 0) 64)))])
    (var ([pos : u64 0])
      (let-view #:mut ([ast (in-deref ast-ptr)])
        (let ([root-idx (SqlLang-parse-stmt ast src n pos)])
          (set-field! ast root root-idx))))
    ast-ptr))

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
