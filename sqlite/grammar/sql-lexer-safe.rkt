#lang bedrock

;; 0-Unsafe, Z3-Verified Core SQL Lexer & Keyword Dispatcher (`sqlite/sql-lexer-safe.rkt`).
;;
;; ZERO unsafe code, ZERO raw pointers, ZERO per-token heap allocations:
;;   - Keywords, unquoted identifiers, parameters, numbers, operators, and
;;     escape-free strings/quoted-idents produce zero-copy `(start-off, len)` spans
;;     into the original SQL slice (`in-slab = 0`).
;;   - Hex blobs (`X'...'`) and strings/identifiers containing doubled quotes
;;     (`''`, `""`, `` `` ``) decode into a caller-owned reusable `slab : Bytes`
;;     (`in-slab = 1`).
;;   - Every slice read is statically proven in-bounds by Z3.

(require (for-syntax racket/base)
         "../common/bytes.rkt"
         "../common/decimal.rkt")

(provide
  ;; Token kinds (exact match to TokKind in sqlite/engine/constants.brk)
  TOK_EOF TOK_ERROR TOK_SEMI TOK_COMMA TOK_DOT TOK_LPAREN TOK_RPAREN
  TOK_PLUS TOK_MINUS TOK_STAR TOK_SLASH TOK_PERCENT TOK_CONCAT TOK_ARROW TOK_ARROW2
  TOK_EQ TOK_NE TOK_LT TOK_LE TOK_GT TOK_GE
  TOK_BITAND TOK_BITOR TOK_BITNOT TOK_LSHIFT TOK_RSHIFT
  TOK_INT TOK_FLOAT TOK_STRING TOK_BLOB TOK_IDENT TOK_PARAM
  TOK_SELECT TOK_FROM TOK_WHERE TOK_AS TOK_DISTINCT TOK_ALL
  TOK_JOIN TOK_INNER TOK_LEFT TOK_OUTER TOK_CROSS TOK_NATURAL TOK_ON TOK_USING
  TOK_GROUP TOK_BY TOK_HAVING TOK_ORDER TOK_ASC TOK_DESC TOK_NULLS TOK_FIRST TOK_LAST
  TOK_LIMIT TOK_OFFSET TOK_UNION TOK_INTERSECT TOK_EXCEPT TOK_WITH TOK_RECURSIVE
  TOK_INSERT TOK_INTO TOK_VALUES TOK_DEFAULT TOK_OR TOK_REPLACE TOK_IGNORE TOK_ABORT
  TOK_UPDATE TOK_SET TOK_DELETE TOK_CREATE TOK_TABLE TOK_DROP TOK_ALTER TOK_ADD TOK_COLUMN
  TOK_INDEX TOK_INDEXED TOK_IF TOK_NOT TOK_EXISTS TOK_PRIMARY TOK_KEY TOK_AUTOINCREMENT
  TOK_UNIQUE TOK_NULL TOK_CHECK TOK_FOREIGN TOK_REFERENCES TOK_CONSTRAINT TOK_COLLATE
  TOK_AND TOK_IS TOK_ISNULL TOK_NOTNULL TOK_IN TOK_BETWEEN TOK_LIKE TOK_GLOB TOK_ESCAPE
  TOK_CASE TOK_WHEN TOK_THEN TOK_ELSE TOK_END TOK_CAST TOK_TRUE TOK_FALSE
  TOK_BEGIN TOK_COMMIT TOK_ROLLBACK TOK_TRANSACTION TOK_DEFERRED TOK_IMMEDIATE
  TOK_EXCLUSIVE TOK_CONCURRENT TOK_READONLY TOK_SAVEPOINT TOK_RELEASE TOK_TO
  TOK_EXPLAIN TOK_QUERY TOK_PLAN TOK_PRAGMA TOK_VACUUM TOK_CONFLICT TOK_DO TOK_NOTHING
  TOK_RETURNING TOK_OVER TOK_PARTITION TOK_ROWS TOK_RANGE TOK_GROUPS
  TOK_UNBOUNDED TOK_PRECEDING TOK_FOLLOWING TOK_CURRENT TOK_ROW
  TOK_TRIGGER TOK_BEFORE TOK_AFTER TOK_FOR TOK_EACH TOK_OF TOK_RAISE TOK_FAIL
  TOK_TEMP TOK_ATTACH TOK_DETACH TOK_DATABASE TOK_RENAME TOK_VIEW
  TOK_AT_GT TOK_AMP2 TOK_ARRAY_BRACKETS TOK_RBRACKET
  ;; Safe helpers & zero-alloc token scanner
  SafeTok
  safe-tok-empty
  ascii-space?
  ascii-digit?
  ascii-alpha?
  ascii-alnum?
  sql-hex-val
  sql-lookup-keyword
  sql-lex-skip-ws-slice sql-complete?
  sql-safe-lex-next!)

;; ============================================================================
;; Token Kind Constants (exact match to TokKind in sqlite/engine/constants.brk)
;; ============================================================================

(define-const TOK_EOF : i32 0)
(define-const TOK_ERROR : i32 1)
(define-const TOK_SEMI : i32 2)
(define-const TOK_COMMA : i32 3)
(define-const TOK_DOT : i32 4)
(define-const TOK_LPAREN : i32 5)
(define-const TOK_RPAREN : i32 6)
(define-const TOK_PLUS : i32 7)
(define-const TOK_MINUS : i32 8)
(define-const TOK_STAR : i32 9)
(define-const TOK_SLASH : i32 10)
(define-const TOK_PERCENT : i32 11)
(define-const TOK_CONCAT : i32 12)
(define-const TOK_ARROW : i32 13)
(define-const TOK_ARROW2 : i32 14)
(define-const TOK_EQ : i32 15)
(define-const TOK_NE : i32 16)
(define-const TOK_LT : i32 17)
(define-const TOK_LE : i32 18)
(define-const TOK_GT : i32 19)
(define-const TOK_GE : i32 20)
(define-const TOK_BITAND : i32 21)
(define-const TOK_BITOR : i32 22)
(define-const TOK_BITNOT : i32 23)
(define-const TOK_LSHIFT : i32 24)
(define-const TOK_RSHIFT : i32 25)
(define-const TOK_INT : i32 26)
(define-const TOK_FLOAT : i32 27)
(define-const TOK_STRING : i32 28)
(define-const TOK_BLOB : i32 29)
(define-const TOK_IDENT : i32 30)
(define-const TOK_PARAM : i32 31)
(define-const TOK_SELECT : i32 32)
(define-const TOK_FROM : i32 33)
(define-const TOK_WHERE : i32 34)
(define-const TOK_AS : i32 35)
(define-const TOK_DISTINCT : i32 36)
(define-const TOK_ALL : i32 37)
(define-const TOK_JOIN : i32 38)
(define-const TOK_INNER : i32 39)
(define-const TOK_LEFT : i32 40)
(define-const TOK_OUTER : i32 41)
(define-const TOK_CROSS : i32 42)
(define-const TOK_NATURAL : i32 43)
(define-const TOK_ON : i32 44)
(define-const TOK_USING : i32 45)
(define-const TOK_GROUP : i32 46)
(define-const TOK_BY : i32 47)
(define-const TOK_HAVING : i32 48)
(define-const TOK_ORDER : i32 49)
(define-const TOK_ASC : i32 50)
(define-const TOK_DESC : i32 51)
(define-const TOK_NULLS : i32 52)
(define-const TOK_FIRST : i32 53)
(define-const TOK_LAST : i32 54)
(define-const TOK_LIMIT : i32 55)
(define-const TOK_OFFSET : i32 56)
(define-const TOK_UNION : i32 57)
(define-const TOK_INTERSECT : i32 58)
(define-const TOK_EXCEPT : i32 59)
(define-const TOK_WITH : i32 60)
(define-const TOK_RECURSIVE : i32 61)
(define-const TOK_INSERT : i32 62)
(define-const TOK_INTO : i32 63)
(define-const TOK_VALUES : i32 64)
(define-const TOK_DEFAULT : i32 65)
(define-const TOK_OR : i32 66)
(define-const TOK_REPLACE : i32 67)
(define-const TOK_IGNORE : i32 68)
(define-const TOK_ABORT : i32 69)
(define-const TOK_UPDATE : i32 70)
(define-const TOK_SET : i32 71)
(define-const TOK_DELETE : i32 72)
(define-const TOK_CREATE : i32 73)
(define-const TOK_TABLE : i32 74)
(define-const TOK_DROP : i32 75)
(define-const TOK_ALTER : i32 76)
(define-const TOK_ADD : i32 77)
(define-const TOK_COLUMN : i32 78)
(define-const TOK_INDEX : i32 79)
(define-const TOK_INDEXED : i32 80)
(define-const TOK_IF : i32 81)
(define-const TOK_NOT : i32 82)
(define-const TOK_EXISTS : i32 83)
(define-const TOK_PRIMARY : i32 84)
(define-const TOK_KEY : i32 85)
(define-const TOK_AUTOINCREMENT : i32 86)
(define-const TOK_UNIQUE : i32 87)
(define-const TOK_NULL : i32 88)
(define-const TOK_CHECK : i32 89)
(define-const TOK_FOREIGN : i32 90)
(define-const TOK_REFERENCES : i32 91)
(define-const TOK_CONSTRAINT : i32 92)
(define-const TOK_COLLATE : i32 93)
(define-const TOK_AND : i32 94)
(define-const TOK_IS : i32 95)
(define-const TOK_ISNULL : i32 96)
(define-const TOK_NOTNULL : i32 97)
(define-const TOK_IN : i32 98)
(define-const TOK_BETWEEN : i32 99)
(define-const TOK_LIKE : i32 100)
(define-const TOK_GLOB : i32 101)
(define-const TOK_ESCAPE : i32 102)
(define-const TOK_CASE : i32 103)
(define-const TOK_WHEN : i32 104)
(define-const TOK_THEN : i32 105)
(define-const TOK_ELSE : i32 106)
(define-const TOK_END : i32 107)
(define-const TOK_CAST : i32 108)
(define-const TOK_TRUE : i32 109)
(define-const TOK_FALSE : i32 110)
(define-const TOK_BEGIN : i32 111)
(define-const TOK_COMMIT : i32 112)
(define-const TOK_ROLLBACK : i32 113)
(define-const TOK_TRANSACTION : i32 114)
(define-const TOK_DEFERRED : i32 115)
(define-const TOK_IMMEDIATE : i32 116)
(define-const TOK_EXCLUSIVE : i32 117)
(define-const TOK_CONCURRENT : i32 118)
(define-const TOK_READONLY : i32 119)
(define-const TOK_SAVEPOINT : i32 120)
(define-const TOK_RELEASE : i32 121)
(define-const TOK_TO : i32 122)
(define-const TOK_EXPLAIN : i32 123)
(define-const TOK_QUERY : i32 124)
(define-const TOK_PLAN : i32 125)
(define-const TOK_PRAGMA : i32 126)
(define-const TOK_VACUUM : i32 127)
(define-const TOK_CONFLICT : i32 128)
(define-const TOK_DO : i32 129)
(define-const TOK_NOTHING : i32 130)
(define-const TOK_RETURNING : i32 131)
(define-const TOK_OVER : i32 132)
(define-const TOK_PARTITION : i32 133)
(define-const TOK_ROWS : i32 134)
(define-const TOK_RANGE : i32 135)
(define-const TOK_GROUPS : i32 136)
(define-const TOK_UNBOUNDED : i32 137)
(define-const TOK_PRECEDING : i32 138)
(define-const TOK_FOLLOWING : i32 139)
(define-const TOK_CURRENT : i32 140)
(define-const TOK_ROW : i32 141)
(define-const TOK_TRIGGER : i32 142)
(define-const TOK_BEFORE : i32 143)
(define-const TOK_AFTER : i32 144)
(define-const TOK_FOR : i32 145)
(define-const TOK_EACH : i32 146)
(define-const TOK_OF : i32 147)
(define-const TOK_RAISE : i32 148)
(define-const TOK_FAIL : i32 149)
(define-const TOK_TEMP : i32 150)
(define-const TOK_ATTACH : i32 151)
(define-const TOK_DETACH : i32 152)
(define-const TOK_DATABASE : i32 153)
(define-const TOK_RENAME : i32 154)
(define-const TOK_VIEW : i32 155)
(define-const TOK_AT_GT : i32 156)
(define-const TOK_AMP2 : i32 157)
(define-const TOK_ARRAY_BRACKETS : i32 158)
(define-const TOK_RBRACKET : i32 159)

;; ============================================================================
;; Compile-Time ASCII Case-Insensitive Keyword Matcher Macro
;; ============================================================================

(define-syntax (kw=? stx)
  (syntax-case stx ()
    [(_ s str)
     (let* ([bs (bytes->list (string->bytes/utf-8 (syntax-e #'str)))]
            [checks
             (for/list ([b (in-list bs)] [i (in-naturals)])
               (define lo (bitwise-ior b 32))
               #`(= (bitor (slice-ref s #,(datum->syntax stx i)) (trunc u8 32))
                    (trunc u8 #,(datum->syntax stx lo))))])
       #`(and #,@checks))]))

;; ============================================================================
;; Safe ASCII Classification & Hex Helper
;; ============================================================================

(define-fn (ascii-space? [c : u8]) -> bool #:inline always
  (or (= c 32) (and (>= c 9) (<= c 13))))

(define-fn (ascii-digit? [c : u8]) -> bool #:inline always
  (and (>= c 48) (<= c 57)))

(define-fn (ascii-alpha? [c : u8]) -> bool #:inline always
  (let ([lo (bitor c 32)])
    (and (>= lo 97) (<= lo 122))))

(define-fn (ascii-alnum? [c : u8]) -> bool #:inline always
  (or (ascii-alpha? c) (ascii-digit? c)))

(define-fn (sql-hex-val [c : u8]) -> i32
  (cond
    [(and (>= c 48) (<= c 57)) (zext i32 (- c 48))]
    [(and (>= c 97) (<= c 102)) (+ (zext i32 (- c 97)) 10)]
    [(and (>= c 65) (<= c 70)) (+ (zext i32 (- c 65)) 10)]
    [else -1]))

;; ============================================================================
;; Case-Insensitive SQL Keyword Dispatch (100% Safe, Tier-1 Proved)
;; ============================================================================

(define-fn (sql-lookup-keyword [s : (Ref (Slice u8 n))] [n : u64]) -> i32
  (cond
    [(= n 2)
     (when (kw=? s "AS") (return TOK_AS))
     (when (kw=? s "ON") (return TOK_ON))
     (when (kw=? s "BY") (return TOK_BY))
     (when (kw=? s "OR") (return TOK_OR))
     (when (kw=? s "IF") (return TOK_IF))
     (when (kw=? s "IS") (return TOK_IS))
     (when (kw=? s "IN") (return TOK_IN))
     (when (kw=? s "TO") (return TOK_TO))
     (when (kw=? s "DO") (return TOK_DO))
     (when (kw=? s "OF") (return TOK_OF))
     TOK_IDENT]
    [(= n 3)
     (when (kw=? s "ALL") (return TOK_ALL))
     (when (kw=? s "ASC") (return TOK_ASC))
     (when (kw=? s "SET") (return TOK_SET))
     (when (kw=? s "ADD") (return TOK_ADD))
     (when (kw=? s "NOT") (return TOK_NOT))
     (when (kw=? s "KEY") (return TOK_KEY))
     (when (kw=? s "AND") (return TOK_AND))
     (when (kw=? s "END") (return TOK_END))
     (when (kw=? s "ROW") (return TOK_ROW))
     (when (kw=? s "FOR") (return TOK_FOR))
     TOK_IDENT]
    [(= n 4)
     (when (kw=? s "FROM") (return TOK_FROM))
     (when (kw=? s "JOIN") (return TOK_JOIN))
     (when (kw=? s "LEFT") (return TOK_LEFT))
     (when (kw=? s "DESC") (return TOK_DESC))
     (when (kw=? s "LAST") (return TOK_LAST))
     (when (kw=? s "WITH") (return TOK_WITH))
     (when (kw=? s "INTO") (return TOK_INTO))
     (when (kw=? s "DROP") (return TOK_DROP))
     (when (kw=? s "NULL") (return TOK_NULL))
     (when (kw=? s "LIKE") (return TOK_LIKE))
     (when (kw=? s "GLOB") (return TOK_GLOB))
     (when (kw=? s "CASE") (return TOK_CASE))
     (when (kw=? s "WHEN") (return TOK_WHEN))
     (when (kw=? s "THEN") (return TOK_THEN))
     (when (kw=? s "ELSE") (return TOK_ELSE))
     (when (kw=? s "CAST") (return TOK_CAST))
     (when (kw=? s "TRUE") (return TOK_TRUE))
     (when (kw=? s "PLAN") (return TOK_PLAN))
     (when (kw=? s "OVER") (return TOK_OVER))
     (when (kw=? s "ROWS") (return TOK_ROWS))
     (when (kw=? s "EACH") (return TOK_EACH))
     (when (kw=? s "FAIL") (return TOK_FAIL))
     (when (kw=? s "TEMP") (return TOK_TEMP))
     (when (kw=? s "VIEW") (return TOK_VIEW))
     TOK_IDENT]
    [(= n 5)
     (when (kw=? s "WHERE") (return TOK_WHERE))
     (when (kw=? s "INNER") (return TOK_INNER))
     (when (kw=? s "OUTER") (return TOK_OUTER))
     (when (kw=? s "CROSS") (return TOK_CROSS))
     (when (kw=? s "USING") (return TOK_USING))
     (when (kw=? s "GROUP") (return TOK_GROUP))
     (when (kw=? s "ORDER") (return TOK_ORDER))
     (when (kw=? s "NULLS") (return TOK_NULLS))
     (when (kw=? s "FIRST") (return TOK_FIRST))
     (when (kw=? s "LIMIT") (return TOK_LIMIT))
     (when (kw=? s "UNION") (return TOK_UNION))
     (when (kw=? s "ABORT") (return TOK_ABORT))
     (when (kw=? s "TABLE") (return TOK_TABLE))
     (when (kw=? s "ALTER") (return TOK_ALTER))
     (when (kw=? s "INDEX") (return TOK_INDEX))
     (when (kw=? s "CHECK") (return TOK_CHECK))
     (when (kw=? s "FALSE") (return TOK_FALSE))
     (when (kw=? s "BEGIN") (return TOK_BEGIN))
     (when (kw=? s "QUERY") (return TOK_QUERY))
     (when (kw=? s "RANGE") (return TOK_RANGE))
     (when (kw=? s "AFTER") (return TOK_AFTER))
     (when (kw=? s "RAISE") (return TOK_RAISE))
     TOK_IDENT]
    [(= n 6)
     (when (kw=? s "SELECT") (return TOK_SELECT))
     (when (kw=? s "HAVING") (return TOK_HAVING))
     (when (kw=? s "OFFSET") (return TOK_OFFSET))
     (when (kw=? s "EXCEPT") (return TOK_EXCEPT))
     (when (kw=? s "INSERT") (return TOK_INSERT))
     (when (kw=? s "VALUES") (return TOK_VALUES))
     (when (kw=? s "IGNORE") (return TOK_IGNORE))
     (when (kw=? s "UPDATE") (return TOK_UPDATE))
     (when (kw=? s "DELETE") (return TOK_DELETE))
     (when (kw=? s "CREATE") (return TOK_CREATE))
     (when (kw=? s "COLUMN") (return TOK_COLUMN))
     (when (kw=? s "EXISTS") (return TOK_EXISTS))
     (when (kw=? s "UNIQUE") (return TOK_UNIQUE))
     (when (kw=? s "ISNULL") (return TOK_ISNULL))
     (when (kw=? s "ESCAPE") (return TOK_ESCAPE))
     (when (kw=? s "COMMIT") (return TOK_COMMIT))
     (when (kw=? s "PRAGMA") (return TOK_PRAGMA))
     (when (kw=? s "VACUUM") (return TOK_VACUUM))
     (when (kw=? s "GROUPS") (return TOK_GROUPS))
     (when (kw=? s "BEFORE") (return TOK_BEFORE))
     (when (kw=? s "ATTACH") (return TOK_ATTACH))
     (when (kw=? s "DETACH") (return TOK_DETACH))
     (when (kw=? s "RENAME") (return TOK_RENAME))
     TOK_IDENT]
    [(= n 7)
     (when (kw=? s "NATURAL") (return TOK_NATURAL))
     (when (kw=? s "DEFAULT") (return TOK_DEFAULT))
     (when (kw=? s "REPLACE") (return TOK_REPLACE))
     (when (kw=? s "INDEXED") (return TOK_INDEXED))
     (when (kw=? s "PRIMARY") (return TOK_PRIMARY))
     (when (kw=? s "FOREIGN") (return TOK_FOREIGN))
     (when (kw=? s "COLLATE") (return TOK_COLLATE))
     (when (kw=? s "NOTNULL") (return TOK_NOTNULL))
     (when (kw=? s "BETWEEN") (return TOK_BETWEEN))
     (when (kw=? s "RELEASE") (return TOK_RELEASE))
     (when (kw=? s "EXPLAIN") (return TOK_EXPLAIN))
     (when (kw=? s "NOTHING") (return TOK_NOTHING))
     (when (kw=? s "CURRENT") (return TOK_CURRENT))
     (when (kw=? s "TRIGGER") (return TOK_TRIGGER))
     TOK_IDENT]
    [(= n 8)
     (when (kw=? s "DISTINCT") (return TOK_DISTINCT))
     (when (kw=? s "ROLLBACK") (return TOK_ROLLBACK))
     (when (kw=? s "DEFERRED") (return TOK_DEFERRED))
     (when (kw=? s "READONLY") (return TOK_READONLY))
     (when (kw=? s "CONFLICT") (return TOK_CONFLICT))
     (when (kw=? s "DATABASE") (return TOK_DATABASE))
     TOK_IDENT]
    [(= n 9)
     (when (kw=? s "INTERSECT") (return TOK_INTERSECT))
     (when (kw=? s "RECURSIVE") (return TOK_RECURSIVE))
     (when (kw=? s "IMMEDIATE") (return TOK_IMMEDIATE))
     (when (kw=? s "EXCLUSIVE") (return TOK_EXCLUSIVE))
     (when (kw=? s "SAVEPOINT") (return TOK_SAVEPOINT))
     (when (kw=? s "RETURNING") (return TOK_RETURNING))
     (when (kw=? s "PARTITION") (return TOK_PARTITION))
     (when (kw=? s "UNBOUNDED") (return TOK_UNBOUNDED))
     (when (kw=? s "PRECEDING") (return TOK_PRECEDING))
     (when (kw=? s "FOLLOWING") (return TOK_FOLLOWING))
     (when (kw=? s "TEMPORARY") (return TOK_TEMP))
     TOK_IDENT]
    [(= n 10)
     (when (kw=? s "REFERENCES") (return TOK_REFERENCES))
     (when (kw=? s "CONSTRAINT") (return TOK_CONSTRAINT))
     (when (kw=? s "CONCURRENT") (return TOK_CONCURRENT))
     TOK_IDENT]
    [(= n 11)
     (when (kw=? s "TRANSACTION") (return TOK_TRANSACTION))
     TOK_IDENT]
    [(= n 13)
     (when (kw=? s "AUTOINCREMENT") (return TOK_AUTOINCREMENT))
     TOK_IDENT]
    [else TOK_IDENT]))

;; ============================================================================
;; Safe Whitespace & Comment Skipping (100% Z3-Verified)
;; ============================================================================

(define-fn (sql-lex-skip-ws-slice [s : (Ref (Slice u8 n))] [n : u64] [start : u64]) -> u64
  #:requires (<= start n)
  #:ensures (<= result n)
  (sql-skip-trivia s n start #f))

;; Completion must distinguish a trailing unclosed block comment from
;; ordinary end of input. Leave the opening slash visible in that case.
(define-fn (sql-skip-trivia [s : (Ref (Slice u8 n))] [n : u64] [start : u64]
                            [complete? : bool]) -> u64
  #:requires (<= start n)
  #:ensures (<= result n)
  (loop outer ([p : u64 start]) #:invariant (<= p n)
    (if (>= p n)
        p
        (let ([c (slice-ref s p)])
          (cond
            [(and (ascii-space? c) (or (not complete?) (!= c 11)))
             (recur (+! p 1))]
            [(and (= c 45) (> (- n p) 1) (= (slice-ref s (+! p 1)) 45))
             ;; `-- ... \n` line comment
             (loop ([q : u64 (+! p 2)]) #:invariant (<= q n)
               (if (and (< q n) (!= (slice-ref s q) 10))
                   (recur (+! q 1))
                   (continue outer q)))]
            [(and (= c 47) (> (- n p) 1) (= (slice-ref s (+! p 1)) 42))
             ;; `/* ... */` block comment (non-nesting; unterminated runs to EOF)
             (loop ([q : u64 (+! p 2)]) #:invariant (<= q n)
               (if (> (- n q) 1)
                   (if (and (= (slice-ref s q) 42) (= (slice-ref s (+! q 1)) 47))
                       (continue outer (+! q 2))
                       (recur (+! q 1)))
                   (if complete? p (continue outer n))))]
            [else p])))))

;; ============================================================================
;; Zero-Allocation 0-Unsafe Token Scanner (`SafeTok`)
;; ============================================================================

(define-struct SafeTok #:layout c
  [kind      : i32]
  [quoted    : u8]   ;; 1 if quoted identifier ("...", `...`, [...]), else 0
  [in-slab   : u8]   ;; 0 = slice of original SQL, 1 = slice of slab
  [pad       : u16]
  [start-off : u64]
  [len       : u64]
  [ival      : i64]
  [fval      : f64]
  [text-off  : u64]
  [text-len  : u64])

(define-fn (safe-tok-empty) -> SafeTok #:inline always
  (SafeTok TOK_EOF 0 0 0 0 0 0 0.0 0 0))

(define-fn (safe-lex-hex-blob! [s : (Ref (Slice u8 n))] [n : u64] [s0 : u64]
                               [pos : (Mut u64)] [slab : (Mut Bytes)] [out : (Mut SafeTok)]) -> Unit
  #:inline never
  #:requires (and (<= s0 n) (>= (- n s0) 2))
  (let ([slab0 (bytes-len slab)])
    (var [hi : i32 -1])
    (loop ([p : u64 (+! s0 2)]) #:invariant (and (>= p s0) (<= p n))
      (if (and (< p n) (!= (slice-ref s p) 39))
          (let* ([hv (sql-hex-val (slice-ref s p))]
                 [p-next (+! p 1)])
            (when (< hv 0)
              (mut-set! pos p-next)
              (set-field! out kind TOK_ERROR)
              (return))
            (let ([cur-hi hi])
              (if (< cur-hi 0)
                  (set! hi hv)
                  (begin
                    (bytes-push! slab (trunc u8 (bitor (shl cur-hi 4) hv)))
                    (set! hi -1))))
            (recur p-next))
          (begin
            (when (or (>= p n) (!= (slice-ref s p) 39) (>= hi 0))
              (mut-set! pos p)
              (set-field! out kind TOK_ERROR)
              (return))
            (let* ([end-p (+! p 1)]
                   [slab1 (bytes-len slab)]
                   [tlen  (if (>= slab1 slab0) (- slab1 slab0) 0)])
              (mut-set! pos end-p)
              (set-field! out kind TOK_BLOB)
              (set-field! out len (- end-p s0))
              (set-field! out in-slab 1)
              (set-field! out text-off slab0)
              (set-field! out text-len tlen)))))))

(define-fn (safe-lex-quoted! [s : (Ref (Slice u8 n))] [n : u64] [s0 : u64]
                             [close-c : u8] [allow-double? : bool] [ok-kind : i32] [is-quoted : u8]
                             [pos : (Mut u64)] [slab : (Mut Bytes)] [out : (Mut SafeTok)]) -> Unit
  #:inline never
  #:requires (< s0 n)
  ;; Fast path: scan to first `close-c`; if not doubled, return zero-copy SQL slice!
  (let ([content-start (+! s0 1)])
    (loop fast ([p : u64 content-start]) #:invariant (and (>= p content-start) (<= p n))
      (if (< p n)
          (if (= (slice-ref s p) close-c)
              (if (and allow-double? (> (- n p) 1) (= (slice-ref s (+! p 1)) close-c))
                  ;; Hit escaped quote: spill prefix [content-start .. p] + close-c into slab
                  (let ([slab0 (bytes-len slab)]
                        [plen (- p content-start)])
                    (when (> plen 0)
                      (let-view ([sub (sub-slice s content-start plen)])
                        (bytes-append-slice! slab sub plen)))
                    (bytes-push! slab close-c)
                    (loop slow ([q : u64 (+! p 2)]) #:invariant (and (>= q content-start) (<= q n))
                      (if (< q n)
                          (let ([ch (slice-ref s q)])
                            (if (= ch close-c)
                                (if (and (> (- n q) 1) (= (slice-ref s (+! q 1)) close-c))
                                    (begin
                                      (bytes-push! slab close-c)
                                      (recur (+! q 2)))
                                    (let* ([end-q (+! q 1)]
                                           [slab1 (bytes-len slab)]
                                           [tlen  (if (>= slab1 slab0) (- slab1 slab0) 0)])
                                      (mut-set! pos end-q)
                                      (set-field! out kind ok-kind)
                                      (set-field! out quoted is-quoted)
                                      (set-field! out len (- end-q s0))
                                      (set-field! out in-slab 1)
                                      (set-field! out text-off slab0)
                                      (set-field! out text-len tlen)))
                                (begin
                                  (bytes-push! slab ch)
                                  (recur (+! q 1)))))
                          (begin
                            (mut-set! pos q)
                            (set-field! out kind TOK_ERROR)))))
                  ;; Zero-copy fast exit (no escaped quotes inside literal/ident)!
                  (let ([end-p (+! p 1)])
                    (mut-set! pos end-p)
                    (set-field! out kind ok-kind)
                    (set-field! out quoted is-quoted)
                    (set-field! out len (- end-p s0))
                    (set-field! out in-slab 0)
                    (set-field! out text-off content-start)
                    (set-field! out text-len (- p content-start))))
              (recur (+! p 1)))
          (begin
            (mut-set! pos p)
            (set-field! out kind TOK_ERROR))))))

(define-fn (safe-lex-param! [s : (Ref (Slice u8 n))] [n : u64] [s0 : u64] [c : u8]
                            [pos : (Mut u64)] [out : (Mut SafeTok)]) -> Unit
  #:inline never
  #:requires (< s0 n)
  (if (= c 63)
      (loop ([p : u64 (+! s0 1)]) #:invariant (and (>= p s0) (<= p n))
        (if (and (< p n) (ascii-digit? (slice-ref s p)))
            (recur (+! p 1))
            (let ([tlen (- p s0)])
              (mut-set! pos p)
              (set-field! out kind TOK_PARAM)
              (set-field! out len tlen)
              (set-field! out in-slab 0)
              (set-field! out text-off s0)
              (set-field! out text-len tlen))))
      (loop ([p : u64 (+! s0 1)]) #:invariant (and (>= p s0) (<= p n))
        (if (and (< p n)
                 (let ([b (slice-ref s p)])
                   (or (ascii-alnum? b) (= b 95))))
            (recur (+! p 1))
            (let ([tlen (- p s0)])
              (mut-set! pos p)
              (set-field! out kind TOK_PARAM)
              (set-field! out len tlen)
              (set-field! out in-slab 0)
              (set-field! out text-off s0)
              (set-field! out text-len tlen))))))

(define-fn (safe-lex-ident-or-kw! [s : (Ref (Slice u8 n))] [n : u64] [s0 : u64]
                                  [pos : (Mut u64)] [out : (Mut SafeTok)]) -> Unit
  #:requires (< s0 n)
  (loop ([p : u64 (+! s0 1)]) #:invariant (and (>= p s0) (<= p n))
    (if (and (< p n)
             (let ([b (slice-ref s p)])
               (or (ascii-alnum? b) (= b 95) (>= b 128))))
        (recur (+! p 1))
        (let* ([tlen (- p s0)]
               [kw (let-view ([sub (sub-slice s s0 tlen)])
                     (sql-lookup-keyword sub tlen))])
          (mut-set! pos p)
          (set-field! out len tlen)
          (set-field! out kind kw)
          (set-field! out in-slab 0)
          (set-field! out text-off s0)
          (set-field! out text-len tlen)))))

(define-fn (safe-lex-operator! [s : (Ref (Slice u8 n))] [n : u64] [s0 : u64] [c : u8]
                               [pos : (Mut u64)] [out : (Mut SafeTok)]) -> Unit
  #:requires (< s0 n)
  (let ([nxt (if (> (- n s0) 1) (slice-ref s (+! s0 1)) (trunc u8 0))]
        [p1 (+! s0 1)])
    (mut-set! pos p1)
    (set-field! out len 1)
    (set-field! out text-off s0)
    (set-field! out text-len 1)
    (cond
      [(= c 59) (set-field! out kind TOK_SEMI)]
      [(= c 44) (set-field! out kind TOK_COMMA)]
      [(= c 46) (set-field! out kind TOK_DOT)]
      [(= c 40) (set-field! out kind TOK_LPAREN)]
      [(= c 41) (set-field! out kind TOK_RPAREN)]
      [(= c 93) (set-field! out kind TOK_RBRACKET)]
      [(= c 43) (set-field! out kind TOK_PLUS)]
      [(= c 45)
       (if (= nxt 62)
           (if (and (> (- n s0) 2) (= (slice-ref s (+! s0 2)) 62))
               (begin
                 (mut-set! pos (+! s0 3))
                 (set-field! out len 3)
                 (set-field! out text-len 3)
                 (set-field! out kind TOK_ARROW2))
               (begin
                 (mut-set! pos (+! s0 2))
                 (set-field! out len 2)
                 (set-field! out text-len 2)
                 (set-field! out kind TOK_ARROW)))
           (set-field! out kind TOK_MINUS))]
      [(= c 42) (set-field! out kind TOK_STAR)]
      [(= c 47) (set-field! out kind TOK_SLASH)]
      [(= c 37) (set-field! out kind TOK_PERCENT)]
      [(= c 38)
       (if (= nxt 38)
           (begin
             (mut-set! pos (+! s0 2))
             (set-field! out len 2)
             (set-field! out text-len 2)
             (set-field! out kind TOK_AMP2))
           (set-field! out kind TOK_BITAND))]
      [(= c 126) (set-field! out kind TOK_BITNOT)]
      [(= c 124)
       (if (= nxt 124)
           (begin
             (mut-set! pos (+! s0 2))
             (set-field! out len 2)
             (set-field! out text-len 2)
             (set-field! out kind TOK_CONCAT))
           (set-field! out kind TOK_BITOR))]
      [(= c 61)
       (when (= nxt 61)
         (mut-set! pos (+! s0 2))
         (set-field! out len 2)
         (set-field! out text-len 2))
       (set-field! out kind TOK_EQ)]
      [(= c 33)
       (if (= nxt 61)
           (begin
             (mut-set! pos (+! s0 2))
             (set-field! out len 2)
             (set-field! out text-len 2)
             (set-field! out kind TOK_NE))
           (set-field! out kind TOK_ERROR))]
      [(= c 60)
       (cond
         [(= nxt 61)
          (mut-set! pos (+! s0 2))
          (set-field! out len 2)
          (set-field! out text-len 2)
          (set-field! out kind TOK_LE)]
         [(= nxt 62)
          (mut-set! pos (+! s0 2))
          (set-field! out len 2)
          (set-field! out text-len 2)
          (set-field! out kind TOK_NE)]
         [(= nxt 60)
          (mut-set! pos (+! s0 2))
          (set-field! out len 2)
          (set-field! out text-len 2)
          (set-field! out kind TOK_LSHIFT)]
         [else (set-field! out kind TOK_LT)])]
      [(= c 62)
       (cond
         [(= nxt 61)
          (mut-set! pos (+! s0 2))
          (set-field! out len 2)
          (set-field! out text-len 2)
          (set-field! out kind TOK_GE)]
         [(= nxt 62)
          (mut-set! pos (+! s0 2))
          (set-field! out len 2)
          (set-field! out text-len 2)
          (set-field! out kind TOK_RSHIFT)]
         [else (set-field! out kind TOK_GT)])]
      [else (set-field! out kind TOK_ERROR)])))

(define-fn (sql-safe-lex-next! [s : (Ref (Slice u8 n))] [n : u64]
                               [pos : (Mut u64)] [slab : (Mut Bytes)]
                               [out : (Mut SafeTok)]) -> Unit
  (set-field! out kind TOK_EOF)
  (set-field! out quoted 0)
  (set-field! out in-slab 0)
  (set-field! out pad 0)
  (set-field! out len 0)
  (set-field! out ival 0)
  (set-field! out fval 0.0)
  (set-field! out text-off 0)
  (set-field! out text-len 0)
  (let* ([cur-pos (min (deref pos) n)]
         [pos0    (sql-lex-skip-ws-slice s n cur-pos)])
    (mut-set! pos pos0)
    (set-field! out start-off pos0)
    (when (>= pos0 n)
      (return))
    (let ([c (slice-ref s pos0)])
      ;; Fast path 1: Number literal starting with a digit (0..9)
      (when (ascii-digit? c)
        (let* ([rem (- n pos0)]
               [is-int
                (let-view ([sub (sub-slice s pos0 rem)])
                  (let-view #:mut ([olen (field out len)]
                                   [oiv  (field out ival)]
                                   [ofv  (field out fval)])
                    (decimal-lex-number! sub rem olen oiv ofv)))])
          (let ([nlen (min (field out len) rem)])
            (set-field! out kind (if (!= is-int 0) TOK_INT TOK_FLOAT))
            (set-field! out len nlen)
            (set-field! out text-off pos0)
            (set-field! out text-len nlen)
            (mut-set! pos (+ pos0 nlen))
            (return))))
      ;; Fast path 2: Common single-byte delimiters `,`, `;`, `(`, `)`
      (when (or (= c 44) (= c 59) (= c 40) (= c 41))
        (mut-set! pos (+! pos0 1))
        (set-field! out len 1)
        (set-field! out text-off pos0)
        (set-field! out text-len 1)
        (set-field! out kind
          (cond [(= c 44) TOK_COMMA] [(= c 59) TOK_SEMI] [(= c 40) TOK_LPAREN] [else TOK_RPAREN]))
        (return))
      ;; Fast path 3: Identifier or keyword (except hex blob literal X'...' / x'...')
      (when (or (ascii-alpha? c) (= c 95) (>= c 128))
        (when (unlikely (and (or (= c 88) (= c 120))
                             (> (- n pos0) 1)
                             (= (slice-ref s (+! pos0 1)) 39)))
          (safe-lex-hex-blob! s n pos0 pos slab out)
          (return))
        (safe-lex-ident-or-kw! s n pos0 pos out)
        (return))
      ;; String literal '...' with '' escape
      (when (= c 39)
        (safe-lex-quoted! s n pos0 39 #t TOK_STRING 0 pos slab out)
        (return))
      ;; Empty array brackets `[]` (never a valid SQLite bracketed identifier)
      (when (and (= c 91) (> (- n pos0) 1) (= (slice-ref s (+! pos0 1)) 93))
        (mut-set! pos (+! pos0 2))
        (set-field! out len 2)
        (set-field! out text-off pos0)
        (set-field! out text-len 2)
        (set-field! out kind TOK_ARRAY_BRACKETS)
        (return))
      ;; Quoted identifier: "...", `...`, [...] (no ]] escape for [...])
      (when (or (= c 34) (= c 96) (= c 91))
        (let ([close-c (if (= c 91) (trunc u8 93) c)])
          (safe-lex-quoted! s n pos0 close-c (!= c 91) TOK_IDENT 1 pos slab out)
          (return)))
      ;; Containment operator `@>` (distinct from `@param` because `>` is not an ident char)
      (when (and (= c 64) (> (- n pos0) 1) (= (slice-ref s (+! pos0 1)) 62))
        (mut-set! pos (+! pos0 2))
        (set-field! out len 2)
        (set-field! out text-off pos0)
        (set-field! out text-len 2)
        (set-field! out kind TOK_AT_GT)
        (return))
      ;; Bind parameters: ?, ?NNN, :name, @name, $name
      (when (or (= c 63) (= c 58) (= c 64) (= c 36))
        (safe-lex-param! s n pos0 c pos out)
        (return))
      ;; Leading-dot float literal: .123
      (when (and (= c 46) (> (- n pos0) 1) (ascii-digit? (slice-ref s (+! pos0 1))))
        (let* ([rem (- n pos0)]
               [is-int
                (let-view ([sub (sub-slice s pos0 rem)])
                  (let-view #:mut ([olen (field out len)]
                                   [oiv  (field out ival)]
                                   [ofv  (field out fval)])
                    (decimal-lex-number! sub rem olen oiv ofv)))])
          (let ([nlen (min (field out len) rem)])
            (set-field! out kind (if (!= is-int 0) TOK_INT TOK_FLOAT))
            (set-field! out len nlen)
            (set-field! out text-off pos0)
            (set-field! out text-len nlen)
            (mut-set! pos (+ pos0 nlen))
            (return))))
      ;; Two-char & single-char operators
      (safe-lex-operator! s n pos0 c pos out))))

;; sqlite3_complete only needs statement boundaries. It accepts invalid
;; SQL as long as the last statement has a terminator. Inside a trigger
;; only the three tokens "; END ;" terminate the statement. In particular,
;; a CASE ... END expression cannot close a trigger.
(define-const COMPLETE_START : u8 0)
(define-const COMPLETE_DONE : u8 1)
(define-const COMPLETE_NORMAL : u8 2)
(define-const COMPLETE_EXPLAIN : u8 3)
(define-const COMPLETE_CREATE : u8 4)
(define-const COMPLETE_TRIGGER : u8 5)
(define-const COMPLETE_TRIGGER_SEMI : u8 6)
(define-const COMPLETE_TRIGGER_END : u8 7)

(define-fn (complete-next [state : u8] [tok : i32]) -> u8
  (cond
    [(= tok TOK_SEMI)
     (if (or (= state COMPLETE_TRIGGER) (= state COMPLETE_TRIGGER_SEMI))
         COMPLETE_TRIGGER_SEMI COMPLETE_DONE)]
    [(= state COMPLETE_TRIGGER_SEMI)
     (if (= tok TOK_END) COMPLETE_TRIGGER_END COMPLETE_TRIGGER)]
    [(>= state COMPLETE_TRIGGER) COMPLETE_TRIGGER]
    [(= state COMPLETE_CREATE)
     (cond [(= tok TOK_TEMP) COMPLETE_CREATE]
           [(= tok TOK_TRIGGER) COMPLETE_TRIGGER]
           [else COMPLETE_NORMAL])]
    [(or (<= state COMPLETE_DONE) (= state COMPLETE_EXPLAIN))
     (cond [(= tok TOK_CREATE) COMPLETE_CREATE]
           [(and (<= state COMPLETE_DONE) (= tok TOK_EXPLAIN)) COMPLETE_EXPLAIN]
           [(and (= state COMPLETE_EXPLAIN)
                 (!= tok TOK_TEMP) (!= tok TOK_TRIGGER) (!= tok TOK_END) (!= tok TOK_EXPLAIN))
            COMPLETE_EXPLAIN]
           [else COMPLETE_NORMAL])]
    [else COMPLETE_NORMAL]))

(define-fn (complete-id-char? [c : u8]) -> bool #:inline always
  (or (ascii-alnum? c) (= c 95) (= c 36) (>= c 128)))

(define-fn (sql-complete? [s : (Ref (Slice u8 n))] [n : u64]) -> bool
  (loop outer ([start : u64 0] [state : u8 COMPLETE_START]) #:invariant (<= start n)
    (let ([p (sql-skip-trivia s n start #t)])
      (when (= p n) (return (= state COMPLETE_DONE)))
      (let ([c (slice-ref s p)])
        (cond
          [(and (= c 47) (> (- n p) 1) (= (slice-ref s (+ p 1)) 42)) #f]
          [(or (= c 39) (= c 34) (= c 96) (= c 91))
           ;; Doubled quotes can be treated as two adjacent quoted spans.
           (let ([stop (slice-find-byte s n (+! p 1) (if (= c 91) 93 c))])
             (if (= stop n)
                 #f
                 (recur (+! stop 1) (complete-next state TOK_IDENT))))]
          [(complete-id-char? c)
           (loop ([end : u64 (+! p 1)]) #:invariant (and (> end p) (<= end n))
             (if (and (< end n) (complete-id-char? (slice-ref s end)))
                 (recur (+! end 1))
                 (let-view ([word (sub-slice s p (- end p))])
                   (let ([tok (sql-lookup-keyword word (- end p))])
                     (continue outer end (complete-next state tok))))))]
          [else
           (recur (+! p 1) (complete-next state (if (= c 59) TOK_SEMI TOK_IDENT)))])))))
