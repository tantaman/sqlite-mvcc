#lang racket/base

;; Verification Suite for 0-Unsafe, Z3-Proven SQL Lexer, Parser & DDL Schema Parser
;; (`sqlite/sql-lexer-safe.rkt`, `sqlite/sql-parser-ast.rkt`,
;;  `sqlite/sql-parser.rkt`, `sqlite/sql-parser-ddl.rkt`).

(require racket/bytes
         racket/format
         racket/string
         bedrock/model/runtime
         bedrock/std/vec
         sqlite/model-shims
         (except-in sqlite/common/bytes bytes-set!)
         sqlite/grammar/sql-lexer-safe
         sqlite/grammar/sql-parser-ast
         sqlite/grammar/sql-parser
         sqlite/grammar/sql-parser-ddl)

(provide run-sql-parser-tests)

(define passed 0)
(define failed 0)

(define (check-eq label got expected)
  (if (equal? got expected)
      (begin
        (set! passed (add1 passed))
        (printf "  [PASS] ~a\n" label))
      (begin
        (set! failed (add1 failed))
        (printf "  [FAIL] ~a: got ~s, expected ~s\n" label got expected))))

(define (check-true label cond)
  (check-eq label (and cond #t) #t))

(define (bstr->slice bstr)
  (values (br:bytes->slice (bytes-copy bstr)) (bytes-length bstr)))

(define (bedrock-bytes->string bb)
  (define n (bytes-len bb))
  (define out (make-bytes n 0))
  (for ([i (in-range n)])
    (bytes-set! out i (bytes-get bb i)))
  (bytes->string/utf-8 out))

(define (f s name)
  (br:field-ref s name))

(define (span->string sql-bstr arena sp)
  (define src (f sp 'in-slab))
  (cond
    [(= src SPAN_NULL) #f]
    [(= src SPAN_SQL)
     (define off (f sp 'off))
     (define len (f sp 'len))
     (bytes->string/utf-8 (subbytes sql-bstr off (+ off len)))]
    [else
     (define off (f sp 'off))
     (define len (f sp 'len))
     (define sl (f arena 'slab))
     (define out (make-bytes len 0))
     (for ([i (in-range len)])
       (bytes-set! out i (bytes-get sl (+ off i))))
     (bytes->string/utf-8 out)]))

(define (vec-get-at v idx)
  (define out #f)
  (vec-with-ref v idx (lambda (r) (set! out (br:deref r)) (void)) (void))
  out)

(define (parse-stmt-helper arena-mut sql-str)
  (define bstr (string->bytes/utf-8 sql-str))
  (define-values (sl n) (bstr->slice bstr))
  (define b-eof (br:make-mut 0))
  (define b-s0 (br:make-mut 0))
  (define b-e0 (br:make-mut 0))
  (define b-nxt (br:make-mut 0))
  (define root (sql-parse-stmt! sl n 0 arena-mut b-eof b-s0 b-e0 b-nxt))
  (values bstr root (br:deref b-eof) (br:deref b-s0) (br:deref b-e0) (br:deref b-nxt)))

(define (run-sql-parser-tests)
  (set! passed 0)
  (set! failed 0)
  (printf "\n=== 0-Unsafe SQL Parser Verification Suite ===\n")

  (with-sqlite-model-shims
   (lambda ()
    (define arena (br:make-mut (sql-ast-arena-new)))

  ;; --- Section 1: Basic SELECT, zero-copy spans, parameters & escapes ---
  (printf "\n[1] Basic SELECT, Zero-Copy Spans & Parameters\n")
  (let-values ([(bstr root eof s0 e0 nxt)
                (parse-stmt-helper arena "SELECT a, 'it''s', X'4869', ?1, :tag, ? FROM t1 WHERE a = ?1;")])
    (check-eq "basic select err=0" (f arena 'err) 0)
    (check-eq "basic select eof=0" eof 0)
    (check-eq "basic select root=0" root 0)
    (check-eq "basic select param count" (vec-len (f arena 'param-names)) 3)
    (define st (vec-get-at (f arena 'stmts) root))
    (check-eq "stmt kind STMT_SELECT" (f st 'kind) STMT_SELECT)
    (define ss (vec-get-at (f arena 'selects) (f st 'select)))
    (define sc (vec-get-at (f arena 'select-cores) (f ss 'core)))
    (check-eq "select item count=6" (f sc 'n-items) 6)
    ;; Item 1: 'it''s' decoded into slab
    (define it1 (vec-get-at (f arena 'sel-items) (+ (f sc 'items-off) 1)))
    (define e1 (vec-get-at (f arena 'exprs) (f it1 'expr)))
    (check-eq "escaped string decoded" (span->string bstr arena (f e1 'lit-span)) "it's")
    (check-eq "escaped string in slab" (f (f e1 'lit-span) 'in-slab) SPAN_SLAB)
    ;; Item 2: X'4869' -> "Hi"
    (define it2 (vec-get-at (f arena 'sel-items) (+ (f sc 'items-off) 2)))
    (define e2 (vec-get-at (f arena 'exprs) (f it2 'expr)))
    (check-eq "hex blob kind" (f e2 'lit-type) SQLITE_BLOB)
    (check-eq "hex blob decoded" (span->string bstr arena (f e2 'lit-span)) "Hi")
    ;; Param names: ?1, :tag, NULL
    (check-eq "param 1 name" (span->string bstr arena (vec-get-at (f arena 'param-names) 0)) "?1")
    (check-eq "param 2 name" (span->string bstr arena (vec-get-at (f arena 'param-names) 1)) ":tag")
    (check-eq "param 3 anon" (span->string bstr arena (vec-get-at (f arena 'param-names) 2)) #f)
    (check-eq "next-off after semi" nxt (bytes-length bstr)))

  ;; --- Section 2: INT64_MIN, CURRENT_TIMESTAMP, CTE + Window + UPSERT ---
  (printf "\n[2] INT64_MIN, CURRENT_*, CTEs, Window Frames & UPSERT\n")
  (let ()
    (define bstr (string->bytes/utf-8 "-9223372036854775808"))
    (define-values (sl n) (bstr->slice bstr))
    (define r (sql-parse-expr! sl n arena))
    (check-eq "INT64_MIN err=0" (f arena 'err) 0)
    (define e (vec-get-at (f arena 'exprs) r))
    (check-eq "INT64_MIN folded to SQLITE_INTEGER" (f e 'lit-type) SQLITE_INTEGER)
    (check-eq "INT64_MIN exact value" (f e 'ival) -9223372036854775808))

  (let ()
    (define bstr (string->bytes/utf-8 "CURRENT_TIMESTAMP"))
    (define-values (sl n) (bstr->slice bstr))
    (define r (sql-parse-expr! sl n arena))
    (check-eq "CURRENT_TIMESTAMP err=0" (f arena 'err) 0)
    (define e (vec-get-at (f arena 'exprs) r))
    (check-eq "CURRENT_TIMESTAMP lowered to EXPR_FUNC" (f e 'kind) EXPR_FUNC)
    (check-eq "CURRENT_TIMESTAMP fn=datetime" (span->string bstr arena (f e 'col)) "datetime"))

  (let-values ([(bstr root eof s0 e0 nxt)
                (parse-stmt-helper arena
                  "WITH RECURSIVE c(x) AS NOT MATERIALIZED (SELECT 1 UNION ALL SELECT x+1 FROM c WHERE x<5) SELECT SUM(x) OVER (PARTITION BY x ORDER BY x DESC ROWS BETWEEN 1 PRECEDING AND CURRENT ROW) FROM c ORDER BY 1 NULLS LAST LIMIT 10 OFFSET 2")])
    (check-eq "CTE+window err=0" (f arena 'err) 0)
    (define st (vec-get-at (f arena 'stmts) root))
    (define ss (vec-get-at (f arena 'selects) (f st 'select)))
    (check-eq "CTE recursive=1" (f ss 'recursive) 1)
    (check-eq "CTE count=1" (f ss 'n-ctes) 1)
    (define cd (vec-get-at (f arena 'ctes) (f ss 'ctes-off)))
    (check-eq "CTE NOT MATERIALIZED hint=2" (f cd 'materialized-hint) 2)
    (check-eq "window spec count=1" (vec-len (f arena 'windows)) 1))

  (let-values ([(bstr root eof s0 e0 nxt)
                (parse-stmt-helper arena
                  "INSERT INTO t1(a, b) VALUES (1, 'x') ON CONFLICT(a) DO UPDATE SET b = excluded.b WHERE a > 0 RETURNING a, b AS lbl")])
    (check-eq "UPSERT+RETURNING err=0" (f arena 'err) 0)
    (define st (vec-get-at (f arena 'stmts) root))
    (check-eq "UPSERT count=1" (f st 'n-upserts) 1)
    (check-eq "RETURNING count=2" (f st 'n-ret) 2))

  ;; --- Section 3: DDL Schema Parsers (STRICT, WITHOUT ROWID, GENERATED cycles, FKs, Trigger, View) ---
  (printf "\n[3] DDL Schema Parsers & Validation\n")
  (let ()
    (define sql "CREATE TABLE items(id INT PRIMARY KEY, price REAL NOT NULL DEFAULT 1.5, qty INT DEFAULT 2, total REAL GENERATED ALWAYS AS (price * qty) STORED, CHECK(qty >= 0)) STRICT, WITHOUT ROWID")
    (define bstr (string->bytes/utf-8 sql))
    (define-values (sl n) (bstr->slice bstr))
    (define rc (sql-parse-table-schema! sl n arena))
    (check-eq "table schema ok" rc 0)
    (define ts (f arena 'tbl-schema))
    (check-eq "table ncols=4" (f ts 'ncols) 4)
    (check-eq "table is-strict=1" (f ts 'is-strict) 1)
    (check-eq "table without-rowid=1" (f ts 'without-rowid) 1)
    (check-eq "table has-generated=1" (f ts 'has-generated) 1)
    (check-eq "table n-checks=1" (f ts 'n-checks) 1))

  (let ()
    (define sql "CREATE TABLE cyc(a INT, b INT GENERATED ALWAYS AS (c + 1), c INT GENERATED ALWAYS AS (b + 1))")
    (define bstr (string->bytes/utf-8 sql))
    (define-values (sl n) (bstr->slice bstr))
    (define rc (sql-parse-table-schema! sl n arena))
    (check-eq "generated column cycle rejected" rc 1)
    (check-true "cycle err mentions loop"
      (string-contains? (bedrock-bytes->string (f arena 'errmsg)) "generated column loop")))

  (let ()
    (define sql "CREATE UNIQUE INDEX idx_u ON t1(a COLLATE NOCASE DESC, b ASC)")
    (define bstr (string->bytes/utf-8 sql))
    (define-values (sl n) (bstr->slice bstr))
    (define rc (sql-parse-index-schema! sl n arena))
    (check-eq "index schema ok" rc 0)
    (define im (f arena 'idx-schema))
    (check-eq "index unique=1" (f im 'is-unique) 1)
    (check-eq "index ncols=2" (f im 'ncols) 2))

  (let ()
    (define sql "CREATE TRIGGER tr1 AFTER INSERT ON t1 WHEN NEW.a > 0 BEGIN INSERT INTO log VALUES (NEW.a); END")
    (define bstr (string->bytes/utf-8 sql))
    (define-values (sl n) (bstr->slice bstr))
    (define rc (sql-parse-trigger-schema! sl n arena))
    (check-eq "trigger schema ok" rc 0)
    (define tr (f arena 'trig-schema))
    (check-eq "trigger timing AFTER" (f tr 'timing) TRIG_AFTER)
    (check-eq "trigger event INSERT" (f tr 'event) TRIG_INSERT))

  (let ()
    (define sql "CREATE VIEW v_bad AS SELECT ?1")
    (define bstr (string->bytes/utf-8 sql))
    (define-values (sl n) (bstr->slice bstr))
    (define rc (sql-parse-view-schema! sl n arena))
    (check-eq "view with parameter rejected" rc 1))

  ;; --- Section 4: Adversarial Inputs (Depth Limit, Unterminated, Invalid Hex, Empty) ---
  (printf "\n[4] Adversarial Inputs & Bounds Safety\n")
  (let ()
    (define deep (string-append (make-string 1050 #\() "1" (make-string 1050 #\))))
    (define bstr (string->bytes/utf-8 deep))
    (define-values (sl n) (bstr->slice bstr))
    (sql-parse-expr! sl n arena)
    (check-eq "depth > 1000 rejected cleanly" (f arena 'err) 1)
    (check-true "depth error message"
      (string-contains? (bedrock-bytes->string (f arena 'errmsg)) "maximum depth 1000")))

  (let-values ([(bstr root eof s0 e0 nxt)
                (parse-stmt-helper arena "SELECT 'unterminated")])
    (check-eq "unterminated string rejected" (f arena 'err) 1))

  (let-values ([(bstr root eof s0 e0 nxt)
                (parse-stmt-helper arena "SELECT X'4G'")])
    (check-eq "invalid hex blob rejected" (f arena 'err) 1))

  (let-values ([(bstr root eof s0 e0 nxt)
                (parse-stmt-helper arena "   ;;;   -- comment only\n")])
    (check-eq "empty/comment-only SQL err=0" (f arena 'err) 0)
    (check-eq "empty/comment-only SQL eof=1" eof 1))))

  (printf "\nSQL Parser Verification: ~a passed, ~a failed\n" passed failed)
  (values passed failed))

(module+ main
  (define-values (p f) (run-sql-parser-tests))
  (unless (zero? f) (exit 1)))
