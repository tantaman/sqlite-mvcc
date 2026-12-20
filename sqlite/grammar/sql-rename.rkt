#lang bedrock

;; ALTER TABLE edits only the byte ranges of selected identifiers. The
;; token stream retains offsets into the original SQL. Decoded, possibly
;; escaped names are compared while the lexer's scratch buffer is live.
(require bedrock/std/vec "../common/bytes.rkt" "sql-lexer-safe.rkt" "sql-parser-ast.rkt")
(provide sql-rename! ON_NAME INDEX_COLUMN TRIGGER_COLUMN)

(define-const CREATE_NAME : i32 0)
(define-const ON_NAME : i32 1)
(define-const TABLE_COLUMN : i32 2)
(define-const INDEX_COLUMN : i32 3)
(define-const PARENT_COLUMN : i32 4)
(define-const PARENT_TABLE : i32 5)
(define-const TRIGGER_COLUMN : i32 6)

(define-struct RenameToken #:layout c
  [kind : i32] [off : u64] [len : u64] [depth : u64]
  [old : bool] [table : bool] [row : bool] [replace : bool])

(define-fn (rename-tokens [sql : (Ref (Slice u8 n))] [n : u64]
                          [table : (Ref Bytes)] [old : (Ref Bytes)]) -> (Vec RenameToken)
  (let ([tokens (vec-new #:types (RenameToken))] [scratch (bytes-empty)]
        [tok (safe-tok-empty)])
    (var [pos : u64 0])
    (var [depth : u64 0])
    (loop ()
      (bytes-clear! scratch)
      (let ([before pos])
        (sql-safe-lex-next! sql n pos scratch tok)
        (let ([k (field tok kind)] [text (span-from-tok tok)])
          (when (and (!= k TOK_EOF) (> pos before))
            (when (and (= k TOK_RPAREN) (> depth 0)) (set! depth (- depth 1)))
            (let ([id (tok-is-ident-like? k)])
              (vec-push! tokens
                (RenameToken k (field tok start-off) (field tok len) depth
                  (and id (span-ci-eq-bytes? sql n scratch text old))
                  (and id (span-ci-eq-bytes? sql n scratch text table))
                  (and id (or (span-ci-eq-lit? sql n scratch text "old")
                              (span-ci-eq-lit? sql n scratch text "new")))
                  #f)))
            (when (= k TOK_LPAREN) (set! depth (+ depth 1)))
            (recur)))))
    tokens))

;; Lookahead and lookbehind past either end see EOF, including i-1 at i=0.
(define-fn (token [ts : (Ref (Slice RenameToken n))] [n : u64] [i : u64]) -> RenameToken #:inline always
  (if (< i n) (slice-ref ts i) (RenameToken TOK_EOF 0 0 0 #f #f #f #f)))

(define-fn (kind [ts : (Ref (Slice RenameToken n))] [n : u64] [i : u64]) -> i32 #:inline always
  (field (token ts n i) kind))

(define-fn (mark! [ts : (Mut (Slice RenameToken n))] [n : u64] [i : u64]) -> Unit
  (when (< i n)
    (let ([t (slice-ref ts i)])
      (set-field! t replace #t)
      (slice-set! ts i t))))

(define-fn (find-kind [ts : (Ref (Slice RenameToken n))] [n : u64] [start : u64] [k : i32]) -> u64
  #:ensures (<= result n)
  (loop ([i : u64 (min start n)]) #:invariant (<= i n)
    (if (and (< i n) (!= (kind ts n i) k)) (recur (+! i 1)) i)))

(define-fn (skip-schema [ts : (Ref (Slice RenameToken n))] [n : u64] [i : u64]) -> u64
  (if (= (kind ts n (+ i 1)) TOK_DOT) (+ i 2) i))

(define-fn (ddl-name [ts : (Ref (Slice RenameToken n))] [n : u64] [after-on : bool]) -> u64
  (let* ([keyword (if after-on TOK_ON TOK_TABLE)]
         [start (+ (find-kind ts n 0 keyword) 1)]
         [i (if (and (not after-on) (= (kind ts n start) TOK_IF)) (+ start 3) start)])
    (skip-schema ts n i)))

;; In a column list only the first name of each term is a column.
;; A collation, sort direction, or type name can have the same spelling.
(define-fn (mark-list! [ts : (Mut (Slice RenameToken n))] [n : u64] [open : u64]) -> Unit
  (when (!= (kind ts n open) TOK_LPAREN) (return))
  (let ([level (field (token ts n open) depth)])
    (loop ([i : u64 (+ open 1)])
      (when (< i n)
        (let ([t (slice-ref ts i)])
          (when (> (field t depth) level)
            (when (and (= (field t depth) (+ level 1)) (field t old)
                       (or (= i (+ open 1)) (= (kind ts n (- i 1)) TOK_COMMA))
                       (!= (kind ts n (+ i 1)) TOK_LPAREN))
              (mark! ts n i))
            (recur (+! i 1))))))))

(define-fn (mark-expr! [ts : (Mut (Slice RenameToken n))] [n : u64] [start : u64]
                       [stop : u64] [unqualified : bool] [row-aliases : bool]) -> Unit
  (loop ([i : u64 start])
    (when (and (< i n) (< i stop))
      (let* ([t (slice-ref ts i)] [k (field t kind)]
             [prev (kind ts n (- i 1))] [next (kind ts n (+ i 1))])
        (cond
          ;; Skip the type portion of CAST(... AS type), including type parameters.
          [(and (= k TOK_AS) (> (field t depth) 0))
           (let ([end (end-of-group ts n (+! i 1) (field t depth))])
             (recur (min end stop)))]
          [else
           (when (and (field t old) (!= prev TOK_COLLATE) (!= prev TOK_AS)
                      (!= next TOK_DOT) (!= next TOK_LPAREN))
             (if (= prev TOK_DOT)
                 (let ([q (token ts n (- i 2))])
                   (when (or (field q table) (and row-aliases (field q row))) (mark! ts n i)))
                 (when (and unqualified (!= k TOK_END) (!= k TOK_LIKE) (!= k TOK_GLOB))
                   (mark! ts n i))))
           (recur (+! i 1))])))))

(define-fn (end-of-group [ts : (Ref (Slice RenameToken n))] [n : u64]
                         [start : u64] [level : u64]) -> u64
  #:ensures (<= result n)
  (loop ([i : u64 (min start n)]) #:invariant (<= i n)
    (if (and (< i n) (>= (field (slice-ref ts i) depth) level))
        (recur (+! i 1))
        i)))

(define-fn (mark-table! [ts : (Mut (Slice RenameToken n))] [n : u64] [mode : i32]) -> Unit
  (for-index ([i n])
    (let* ([t (slice-ref ts i)] [k (field t kind)] [prev (kind ts n (- i 1))])
      (when (and (= prev TOK_REFERENCES) (field t table))
        (if (= mode PARENT_TABLE)
            (mark! ts n i)
            (mark-list! ts n (+! i 1))))
      (when (and (= mode TABLE_COLUMN) (= (field t depth) 1))
        (when (and (field t old) (or (= prev TOK_LPAREN) (= prev TOK_COMMA)))
          (mark! ts n i))
        (when (= k TOK_LPAREN)
          (cond
            [(or (= prev TOK_CHECK) (= prev TOK_AS))
             (let ([end (end-of-group ts n (+! i 1) 2)])
               (mark-expr! ts n (+! i 1) end #t #f))]
            [(or (= prev TOK_KEY) (= prev TOK_UNIQUE)) (mark-list! ts n i)]
            [else (void)]))))))

(define-fn (mark-index! [ts : (Mut (Slice RenameToken n))] [n : u64]) -> Unit
  (let* ([name (ddl-name ts n #t)]
         [after (+ name 1)]
         [open (if (= (kind ts n after) TOK_USING) (+ after 2) after)]
         [where (find-kind ts n open TOK_WHERE)])
    (mark-list! ts n open)
    (when (< where n) (mark-expr! ts n (+! where 1) n #t #f))))

;; UPDATE and DELETE allow unqualified columns of their target. INSERT
;; has an explicit column list. NEW and OLD refer to the trigger's table,
;; even when the body is writing to a different table.
(define-fn (mark-statement! [ts : (Mut (Slice RenameToken n))] [n : u64]
                            [start : u64] [end : u64] [same : bool]) -> Unit
  (let* ([k (kind ts n start)] [ins (or (= k TOK_INSERT) (= k TOK_REPLACE))]
         [writes (or ins (= k TOK_UPDATE) (= k TOK_DELETE))]
         [p (+ start 1)]
         [q (if (= (kind ts n p) TOK_OR) (+ p 2) p)]
         [r (if (or (= (kind ts n q) TOK_INTO) (= (kind ts n q) TOK_FROM)) (+ q 1) q)]
         [target (skip-schema ts n r)]
         [matches (and writes (< target end) (field (token ts n target) table))]
         [body (if writes (+ target 1) start)])
    (when (and ins matches) (mark-list! ts n body))
    (mark-expr! ts n body end (and matches (not ins)) same)))

(define-fn (mark-trigger! [ts : (Mut (Slice RenameToken n))] [n : u64] [same : bool]) -> Unit
  (let* ([body (find-kind ts n 0 TOK_BEGIN)] [on (find-kind ts n 0 TOK_ON)]
         [of (find-kind ts n 0 TOK_OF)] [guard (find-kind ts n 0 TOK_WHEN)])
    (when (and same (< of on) (< on body))
      (loop ([i : u64 (+! of 1)])
        (when (< i on)
          (when (field (token ts n i) old) (mark! ts n i))
          (recur (+ i 1)))))
    (when (< guard body) (mark-expr! ts n (+ guard 1) body #f same))
    (loop ([i : u64 (+ body 1)])
      (when (and (< i n) (!= (kind ts n i) TOK_END))
        (let ([end (find-kind ts n i TOK_SEMI)])
          (when (> end i) (mark-statement! ts n i end same))
          (when (< end n) (recur (+! end 1))))))))

(define-fn (quote-name? [s : (Ref (Slice u8 n))] [n : u64]) -> bool
  (when (= n 0) (return #t))
  (for-index ([i n])
    (let ([c (slice-ref s i)])
      (unless (or (ascii-alpha? c) (= c 95) (and (> i 0) (ascii-digit? c)))
        (return #t))))
  (!= (sql-lookup-keyword s n) TOK_IDENT))

(define-fn (append-name! [out : (Mut Bytes)] [s : (Ref (Slice u8 n))] [n : u64]) -> Unit
  (if (quote-name? s n)
      (begin
        (bytes-push! out 34)
        (for-index ([i n])
          (let ([c (slice-ref s i)])
            (when (= c 34) (bytes-push! out 34))
            (bytes-push! out c)))
        (bytes-push! out 34))
      (bytes-append-slice! out s n)))

(define-fn (sql-rename! [sql : (Ref (Slice u8 len))] [len : u64] [mode : i32] [same : bool]
                        [table : (Ref (Slice u8 tn))] [tn : u64]
                        [old : (Ref (Slice u8 on))] [on : u64]
                        [name : (Ref (Slice u8 nn))] [nn : u64] [out : (Mut Bytes)]) -> bool
  (let ([tokens (rename-tokens sql len (bytes-from-slice table tn) (bytes-from-slice old on))])
    (vec-with-mut-slice #:types (RenameToken bool) tokens
      (lambda ([ts : (Mut (Slice RenameToken n))] [n : u64])
        (cond
          [(or (= mode CREATE_NAME) (= mode ON_NAME))
           (let ([target (ddl-name ts n (= mode ON_NAME))]) (mark! ts n target))]
          [(= mode INDEX_COLUMN) (mark-index! ts n)]
          [(= mode TRIGGER_COLUMN) (mark-trigger! ts n same)]
          [(or (= mode TABLE_COLUMN) (= mode PARENT_COLUMN) (= mode PARENT_TABLE))
           (mark-table! ts n mode)]
          [else (void)])
        (var [cursor : u64 0])
        (for-index ([i n])
          (let* ([t (slice-ref ts i)] [off (field t off)] [size (field t len)] [pos cursor])
            (when (and (field t replace) (<= pos off) (<= off len) (<= size (- len off)))
              (let-view ([prefix (sub-slice sql pos (- off pos))])
                (bytes-append-slice! out prefix (- off pos)))
              (append-name! out name nn)
              (set! cursor (+! off size)))))
        (let ([last (min cursor len)])
          (let-view ([rest (sub-slice sql last (- len last))])
            (bytes-append-slice! out rest (- len last)))
          (bytes-push! out 0)
          (> last 0))))))
