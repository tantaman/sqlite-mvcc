#lang bedrock

;; 0-Unsafe, Z3-Verified Recursive-Descent SQL Expression, Query & Statement Parser
;; (`sqlite/sql-parser.rkt`).
;;
;; Parses untrusted SQL text directly from `(Ref (Slice u8 slen))` into a flat,
;; bounds-proven `SqlAstArena` with ZERO unsafe code, ZERO raw pointers,
;; ZERO per-token heap allocations, and strict `MVCC_MAX_EXPR_DEPTH` enforcement.

(require bedrock/std/vec
         bedrock/std/bytes-sugar
         "../common/bytes.rkt"
         "sql-lexer-safe.rkt"
         "sql-parser-ast.rkt"
         "sql-syntax.rkt")

(provide
  sp-cur-kind
  sp-cur-ci-eq?
  sp-tok-ci-eq?
  sp-parse-collation-name!
  sp-parse-index-collation-name!
  parse-expr!
  parse-expr-prec!
  parse-primary!
  parse-select-stmt!
  parse-table-options!
  parse-one-stmt!
  sql-parse-stmt!
  sql-parse-select!
  sql-parse-expr!)

;; ============================================================================
;; Small Token & Predicate Helpers
;; ============================================================================

(define-fn (sp-cur-kind [ps : (Ref SafeParserState)]) -> i32 #:inline always
  (with-view ([cur (field ps cur)]) (field cur kind)))

(define-fn (sp-cur-start [ps : (Ref SafeParserState)]) -> u64 #:inline always
  (with-view ([cur (field ps cur)]) (field cur start-off)))

(define-fn (sp-cur-end [ps : (Ref SafeParserState)]) -> u64 #:inline always
  (with-view ([cur (field ps cur)]) (+ (field cur start-off) (field cur len))))

(define-fn (sp-tok-ci-eq? [sql : (Ref (Slice u8 slen))] [slen : u64]
                          [a : (Ref SqlAstArena)] [tok : (Ref SafeTok)]
                          [lit : (Ref Bytes)]) -> bool
  (let ([sp (span-from-tok tok)])
    (with-view ([sl (field a slab)])
      (span-ci-eq-bytes? sql slen sl sp lit))))

(define-fn (sp-cur-ci-eq? [sql : (Ref (Slice u8 slen))] [slen : u64]
                          [ps : (Ref SafeParserState)] [a : (Ref SqlAstArena)]
                          [lit : (Ref Bytes)]) -> bool
  (with-view ([cur (field ps cur)])
    (sp-tok-ci-eq? sql slen a cur lit)))

(define-fn (sp-cur-is-ident-ci? [sql : (Ref (Slice u8 slen))] [slen : u64]
                                [ps : (Ref SafeParserState)] [a : (Ref SqlAstArena)]
                                [lit : (Ref Bytes)]) -> bool
  (and (= (sp-cur-kind ps) TOK_IDENT)
       (sp-cur-ci-eq? sql slen ps a lit)))

;; Check exact unsigned spelling of `2^63` (`[0]*9223372036854775808`) on a TOK_FLOAT.
(define-fn (is-int64-min-magnitude-tok [sql : (Ref (Slice u8 slen))] [slen : u64]
                                       [tok : (Ref SafeTok)]) -> bool
  (let ([fv (field tok fval)]
        [tlen (field tok len)]
        [soff (field tok start-off)])
    (when (or (not (f= fv 9223372036854775808.0)) (< tlen 19) (> soff slen) (> tlen (- slen soff)))
      (return #f))
    (let ([prefix (- tlen 19)])
      (let-view ([sub (sub-slice sql soff tlen)])
        (loop ([i : u64 0]) #:invariant (<= i prefix)
          (when (< i prefix)
            (when (!= (slice-ref sub i) 48) (return #f))
            (recur (+! i 1))))
        (let ([target (bytes-lit "9223372036854775808")])
          (loop ([j : u64 0]) #:invariant (<= j 19)
            (cond
              [(= j 19) #t]
              [(!= (slice-ref sub (+! prefix j)) (bytes-get target j)) #f]
              [else (recur (+! j 1))])))))))

;; ============================================================================
;; Collation Parsers
;; ============================================================================

;; Parses collation name in expressions / column defs.
;; Returns COLL_BINARY/NOCASE/RTRIM, or COLL_CUSTOM_UNRESOLVED (writing name to `out-custom`).
(define-fn (sp-parse-collation-name! [sql : (Ref (Slice u8 slen))] [slen : u64]
                                     [ps : (Mut SafeParserState)] [a : (Mut SqlAstArena)]
                                     [out-custom : (Mut AstSpan)]) -> u8
  (mut-set! out-custom (span-null))
  (let ([cn (sp-parse-ident-lit! sql slen ps a "collation name")])
    (with-view ([sl (field a slab)])
      (cond
        [(span-ci-eq-lit? sql slen sl cn "NOCASE") COLL_NOCASE]
        [(span-ci-eq-lit? sql slen sl cn "RTRIM")  COLL_RTRIM]
        [(span-ci-eq-lit? sql slen sl cn "BINARY") COLL_BINARY]
        [else
         (mut-set! out-custom cn)
         COLL_CUSTOM_UNRESOLVED]))))

;; Built-in collations encodable in sorted index keys (rejects unknown collations).
(define-fn (sp-parse-index-collation-name! [sql : (Ref (Slice u8 slen))] [slen : u64]
                                           [ps : (Mut SafeParserState)] [a : (Mut SqlAstArena)]) -> u8
  (let ([cn (sp-parse-ident-lit! sql slen ps a "collation name")])
    (let ([res : u8
            (with-view ([sl (field a slab)])
              (cond
                [(span-ci-eq-lit? sql slen sl cn "NOCASE") COLL_NOCASE]
                [(span-ci-eq-lit? sql slen sl cn "RTRIM")  COLL_RTRIM]
                [(span-ci-eq-lit? sql slen sl cn "BINARY") COLL_BINARY]
                [else COLL_CUSTOM_UNRESOLVED]))])
      (if (= res COLL_CUSTOM_UNRESOLVED)
          (begin
            (let ([pfx (bytes-lit "no such collation sequence: ")])
              (sp-error-prefix-span! sql slen ps a pfx cn))
            COLL_BINARY)
          res))))

;; ============================================================================
;; Window Frame & Specification Parser
;; ============================================================================

(define-fn (parse-win-bound! [sql : (Ref (Slice u8 slen))] [slen : u64]
                             [ps : (Mut SafeParserState)] [a : (Mut SqlAstArena)]
                             [out-kind : (Mut i32)] [out-expr : (Mut i32)]) -> Unit
  (mut-set! out-expr -1)
  (when (sp-match! sql slen ps a TOK_UNBOUNDED)
    (when (sp-match! sql slen ps a TOK_PRECEDING)
      (mut-set! out-kind WIN_BOUND_UNBOUNDED_PRECEDING)
      (return))
    (when (sp-match! sql slen ps a TOK_FOLLOWING)
      (mut-set! out-kind WIN_BOUND_UNBOUNDED_FOLLOWING)
      (return))
    (let ([msg (bytes-lit "expected PRECEDING or FOLLOWING after UNBOUNDED")])
      (sp-error-msg! ps a msg))
    (mut-set! out-kind WIN_BOUND_UNBOUNDED_PRECEDING)
    (return))
  (when (sp-match! sql slen ps a TOK_CURRENT)
    (sp-expect-lit! sql slen ps a TOK_ROW "ROW after CURRENT")
    (mut-set! out-kind WIN_BOUND_CURRENT_ROW)
    (return))
  (mut-set! out-expr (parse-expr! sql slen ps a))
  (cond
    [(sp-match! sql slen ps a TOK_PRECEDING)
     (mut-set! out-kind WIN_BOUND_PRECEDING)]
    [(sp-match! sql slen ps a TOK_FOLLOWING)
     (mut-set! out-kind WIN_BOUND_FOLLOWING)]
    [else
     (let ([msg (bytes-lit "expected PRECEDING or FOLLOWING in window frame")])
       (sp-error-msg! ps a msg))
     (mut-set! out-kind WIN_BOUND_CURRENT_ROW)]))

(define-fn (parse-window-spec! [sql : (Ref (Slice u8 slen))] [slen : u64]
                               [ps : (Mut SafeParserState)] [a : (Mut SqlAstArena)]) -> i32
  (var [ws : AstWindowSpec (ast-window-empty)])
  (sp-expect-lit! sql slen ps a TOK_LPAREN "'(' after OVER")
  (when (sp-match! sql slen ps a TOK_PARTITION)
    (sp-expect-lit! sql slen ps a TOK_BY "BY after PARTITION")
    (let ([mark (with-view ([sc (field a scr-i32)]) (vec-len sc))])
      (while (= (field a err) 0)
        (let ([pe (parse-expr! sql slen ps a)])
          (with-view #:mut ([sc (field a scr-i32)]) (vec-push! sc pe)))
        (when (not (sp-match! sql slen ps a TOK_COMMA)) (break)))
      (var [poff : i32 0])
      (var [plen : i32 0])
      (ast-commit-i32-scratch! a mark poff plen)
      (set-field! ws part-off poff)
      (set-field! ws n-part plen)))
  (when (sp-match! sql slen ps a TOK_ORDER)
    (sp-expect-lit! sql slen ps a TOK_BY "BY after ORDER")
    (let ([mark (with-view ([sc (field a scr-order-items)]) (vec-len sc))])
      (while (= (field a err) 0)
        (var [oi : AstOrderItem (ast-order-item-empty)])
        (set-field! oi expr (parse-expr! sql slen ps a))
        (if (sp-match! sql slen ps a TOK_DESC)
            (set-field! oi desc 1)
            (let ([_a (sp-match! sql slen ps a TOK_ASC)]) (void)))
        (when (sp-match! sql slen ps a TOK_NULLS)
          (cond
            [(sp-match! sql slen ps a TOK_FIRST) (set-field! oi nulls-order 1)]
            [(sp-match! sql slen ps a TOK_LAST)  (set-field! oi nulls-order 2)]
            [else
             (let ([msg (bytes-lit "expected FIRST or LAST after NULLS")])
               (sp-error-msg! ps a msg))]))
        (with-view #:mut ([sc (field a scr-order-items)]) (vec-push! sc oi))
        (when (not (sp-match! sql slen ps a TOK_COMMA)) (break)))
      (var [ooff : i32 0])
      (var [olen : i32 0])
      (ast-commit-order-items-scratch! a mark ooff olen)
      (set-field! ws order-off ooff)
      (set-field! ws n-order olen)))
  (let ([ck (sp-cur-kind ps)])
    (when (or (= ck TOK_ROWS) (= ck TOK_RANGE) (= ck TOK_GROUPS))
      (set-field! ws frame-mode
        (cond
          [(= ck TOK_ROWS) WIN_FRAME_ROWS]
          [(= ck TOK_RANGE) WIN_FRAME_RANGE]
          [else WIN_FRAME_GROUPS]))
      (sp-advance! sql slen ps a)
      (var [sk : i32 0])
      (var [se : i32 -1])
      (var [ek : i32 WIN_BOUND_CURRENT_ROW])
      (var [ee : i32 -1])
      (if (sp-match! sql slen ps a TOK_BETWEEN)
          (begin
            (parse-win-bound! sql slen ps a sk se)
            (sp-expect-lit! sql slen ps a TOK_AND "AND in window frame")
            (parse-win-bound! sql slen ps a ek ee))
          (parse-win-bound! sql slen ps a sk se))
      (set-field! ws start-kind sk)
      (set-field! ws start-expr se)
      (set-field! ws end-kind ek)
      (set-field! ws end-expr ee)))
  (sp-expect-lit! sql slen ps a TOK_RPAREN "')'")
  (ast-push-window! a ws))

;; ============================================================================
;; Primary & Precedence-Climbing Expression Parser
;; ============================================================================

(define-fn (make-bin-expr! [sql : (Ref (Slice u8 slen))] [slen : u64]
                           [ps : (Mut SafeParserState)] [a : (Mut SqlAstArena)]
                           [op : i32] [lhs : i32] [rhs : i32]) -> i32
  (var [e : AstExpr (ast-expr-empty EXPR_BIN)])
  (set-field! e op op)
  (set-field! e a lhs)
  (set-field! e b rhs)
  (let ([idx (ast-push-expr! sql slen a e)])
    (ast-expr-update-height! ps a idx)
    idx))

(define-fn (parse-primary-inner! [sql : (Ref (Slice u8 slen))] [slen : u64]
                                 [ps : (Mut SafeParserState)] [a : (Mut SqlAstArena)]) -> i32
  (when (!= (field a err) 0)
    (return (ast-push-expr! sql slen a (ast-expr-empty EXPR_LIT))))
  (let ([ck (sp-cur-kind ps)])
    ;; Literals: NULL, TRUE, FALSE, INT, FLOAT, STRING, BLOB
    (when (or (= ck TOK_NULL) (= ck TOK_TRUE) (= ck TOK_FALSE)
              (= ck TOK_INT) (= ck TOK_FLOAT) (= ck TOK_STRING) (= ck TOK_BLOB))
      (var [e : AstExpr (ast-expr-empty EXPR_LIT)])
      (cond
        [(= ck TOK_NULL)
         (set-field! e lit-type SQLITE_NULL)]
        [(or (= ck TOK_TRUE) (= ck TOK_FALSE))
         (set-field! e lit-type SQLITE_INTEGER)
         (set-field! e ival (if (= ck TOK_TRUE) 1 0))
         (set-field! e flags (bitor (field e flags) EXPR_FLAG_BOOL))]
        [(= ck TOK_INT)
         (set-field! e lit-type SQLITE_INTEGER)
         (set-field! e ival (with-view ([cur (field ps cur)]) (field cur ival)))]
        [(= ck TOK_FLOAT)
         (set-field! e lit-type SQLITE_FLOAT)
         (set-field! e fval (with-view ([cur (field ps cur)]) (field cur fval)))
         (when (with-view ([cur (field ps cur)]) (is-int64-min-magnitude-tok sql slen cur))
           (set-field! e flags (bitor (field e flags) EXPR_FLAG_INT64_MIN)))]
        [(= ck TOK_STRING)
         (set-field! e lit-type SQLITE_TEXT)
         (set-field! e lit-span (with-view ([cur (field ps cur)]) (span-from-tok cur)))]
        [else
         (set-field! e lit-type SQLITE_BLOB)
         (set-field! e lit-span (with-view ([cur (field ps cur)]) (span-from-tok cur)))])
      (sp-advance! sql slen ps a)
      (return (ast-push-expr! sql slen a e)))

    ;; Parameter: ?, ?NNN, :name, @name, $name
    (when (= ck TOK_PARAM)
      (let* ([psp  (with-view ([cur (field ps cur)]) (span-from-tok cur))]
             [pidx (sp-register-param! sql slen a psp)])
        (var [e : AstExpr (ast-expr-empty EXPR_PARAM)])
        (set-field! e param-idx pidx)
        (sp-advance! sql slen ps a)
        (return (ast-push-expr! sql slen a e))))

    ;; Unary -, +, ~
    (when (or (= ck TOK_MINUS) (= ck TOK_PLUS) (= ck TOK_BITNOT))
      (sp-advance! sql slen ps a)
      (let ([arg (parse-expr-prec! sql slen ps a 11)])
        (when (>= arg 0)
          (let ([is-min-mag
                 (with-view ([ev (field a exprs)])
                   (vec-with-ref #:types (AstExpr bool) ev (zext u64 arg)
                     (lambda ([ae : (Ref AstExpr)])
                       (!= (bitand (field ae flags) EXPR_FLAG_INT64_MIN) 0))
                     #f))])
            (when is-min-mag
              (when (= ck TOK_PLUS) (return arg))
              (when (= ck TOK_MINUS)
                (with-view #:mut ([ev (field a exprs)])
                  (vec-with-mut #:types (AstExpr Unit) ev (zext u64 arg)
                    (lambda ([ae : (Mut AstExpr)])
                      (set-field! ae flags (bitand (field ae flags) (bitnot EXPR_FLAG_INT64_MIN)))
                      (set-field! ae lit-type SQLITE_INTEGER)
                      (set-field! ae ival -9223372036854775808))
                    (void)))
                (return arg)))))
        (var [e : AstExpr (ast-expr-empty EXPR_UNARY)])
        (set-field! e op ck)
        (set-field! e a arg)
        (return (ast-push-expr-h! sql slen ps a e))))

    ;; Prefix NOT (including NOT EXISTS)
    (when (= ck TOK_NOT)
      (sp-advance! sql slen ps a)
      (when (= (sp-cur-kind ps) TOK_EXISTS)
        (sp-advance! sql slen ps a)
        (sp-expect-lit! sql slen ps a TOK_LPAREN "'(' after EXISTS")
        (let ([sq (parse-select-stmt! sql slen ps a)])
          (sp-expect-lit! sql slen ps a TOK_RPAREN "')'")
          (var [e : AstExpr (ast-expr-empty EXPR_EXISTS)])
          (set-field! e flags EXPR_FLAG_NEGATED)
          (set-field! e subq sq)
          (return (ast-push-expr! sql slen a e))))
      (let ([arg (parse-expr-prec! sql slen ps a 3)])
        (var [e : AstExpr (ast-expr-empty EXPR_UNARY)])
        (set-field! e op TOK_NOT)
        (set-field! e a arg)
        (return (ast-push-expr-h! sql slen ps a e))))

    ;; EXISTS (SELECT ...)
    (when (= ck TOK_EXISTS)
      (sp-advance! sql slen ps a)
      (sp-expect-lit! sql slen ps a TOK_LPAREN "'(' after EXISTS")
      (let ([sq (parse-select-stmt! sql slen ps a)])
        (sp-expect-lit! sql slen ps a TOK_RPAREN "')'")
        (var [e : AstExpr (ast-expr-empty EXPR_EXISTS)])
        (set-field! e subq sq)
        (return (ast-push-expr! sql slen a e))))

    ;; CASE [base] WHEN w THEN t ... [ELSE e] END
    (when (= ck TOK_CASE)
      (sp-advance! sql slen ps a)
      (var [e : AstExpr (ast-expr-empty EXPR_CASE)])
      (when (!= (sp-cur-kind ps) TOK_WHEN)
        (set-field! e a (parse-expr! sql slen ps a)))
      (let ([mark (with-view ([sc (field a scr-i32)]) (vec-len sc))])
        (var [nw : u64 0])
        (while (sp-match! sql slen ps a TOK_WHEN)
          (let ([w (parse-expr! sql slen ps a)])
            (sp-expect-lit! sql slen ps a TOK_THEN "THEN")
            (let ([t (parse-expr! sql slen ps a)])
              (with-view #:mut ([sc (field a scr-i32)])
                (vec-push! sc w)
                (vec-push! sc t))
              (set! nw (+ nw 1)))))
        (when (sp-match! sql slen ps a TOK_ELSE)
          (set-field! e b (parse-expr! sql slen ps a)))
        (sp-expect-lit! sql slen ps a TOK_END "END")
        ;; Commit interleaved [w0, t0, w1, t1, ...] into contiguous whens + thens slices in expr-pool
        (let ([n nw])
          (when (> n 0)
            (let ([woff (trunc i32 (with-view ([ep (field a expr-pool)]) (vec-len ep)))])
              (with-view #:mut ([ep (field a expr-pool)]) (vec-reserve! ep (* n 2)))
              (loop ([i : u64 0]) #:invariant (<= i n)
                (when (< i n)
                  (let ([wv (with-view ([sc (field a scr-i32)])
                              (vec-with-ref #:types (i32 i32) sc (+ mark (* i 2))
                                (lambda ([r : (Ref i32)]) (deref r)) -1))])
                    (with-view #:mut ([ep (field a expr-pool)]) (vec-push! ep wv)))
                  (recur (+ i 1))))
              (let ([toff (trunc i32 (with-view ([ep (field a expr-pool)]) (vec-len ep)))])
                (loop ([i : u64 0]) #:invariant (<= i n)
                  (when (< i n)
                    (let ([tv (with-view ([sc (field a scr-i32)])
                                (vec-with-ref #:types (i32 i32) sc (+ (+ mark (* i 2)) 1)
                                  (lambda ([r : (Ref i32)]) (deref r)) -1))])
                      (with-view #:mut ([ep (field a expr-pool)]) (vec-push! ep tv)))
                    (recur (+ i 1))))
                (set-field! e whens-off woff)
                (set-field! e thens-off toff)
                (set-field! e n-whens (trunc i32 n)))))
          (with-view #:mut ([sc (field a scr-i32)]) (vec-truncate! sc mark))))
      (return (ast-push-expr-h! sql slen ps a e)))

    ;; CAST (expr AS type)
    (when (= ck TOK_CAST)
      (sp-advance! sql slen ps a)
      (sp-expect-lit! sql slen ps a TOK_LPAREN "'(' after CAST")
      (var [e : AstExpr (ast-expr-empty EXPR_CAST)])
      (set-field! e a (parse-expr! sql slen ps a))
      (sp-expect-lit! sql slen ps a TOK_AS "AS")
      (let ([slab0 (with-view ([sl (field a slab)]) (bytes-len sl))])
        (var [first : bool #t])
        (while (and (!= (sp-cur-kind ps) TOK_RPAREN)
                    (!= (sp-cur-kind ps) TOK_EOF)
                    (= (field a err) 0))
          (let ([is-ab (= (sp-cur-kind ps) TOK_ARRAY_BRACKETS)]
                [rsp   (with-view ([cur (field ps cur)]) (span-from-tok-raw cur))])
            (with-view #:mut ([sl (field a slab)])
              (when (and (not first) (not is-ab)) (bytes-push! sl 32))
              (let ([roff (field rsp off)]
                    [rlen (field rsp len)])
                (when (and (> rlen 0) (<= roff slen) (<= rlen (- slen roff)))
                  (let-view ([sub (sub-slice sql roff rlen)])
                    (bytes-append-slice! sl sub rlen))))))
          (set! first #f)
          (sp-advance! sql slen ps a))
        (let* ([slab1 (with-view ([sl (field a slab)]) (bytes-len sl))]
               [tlen  (if (>= slab1 slab0) (- slab1 slab0) 0)])
          (set-field! e col (span-slab slab0 tlen))))
      (sp-expect-lit! sql slen ps a TOK_RPAREN "')'")
      (return (ast-push-expr-h! sql slen ps a e)))

    ;; Parenthesized expression, row-value comparison, or scalar subquery
    (when (= ck TOK_LPAREN)
      (sp-advance! sql slen ps a)
      (let ([nk (sp-cur-kind ps)])
        (when (or (= nk TOK_SELECT) (= nk TOK_WITH) (= nk TOK_VALUES))
          (let ([sq (parse-select-stmt! sql slen ps a)])
            (sp-expect-lit! sql slen ps a TOK_RPAREN "')'")
            (var [e : AstExpr (ast-expr-empty EXPR_SUBQ)])
            (set-field! e subq sq)
            (return (ast-push-expr! sql slen a e)))))
      (let ([inner (parse-expr! sql slen ps a)])
        (if (not (sp-match! sql slen ps a TOK_COMMA))
            (begin
              (sp-expect-lit! sql slen ps a TOK_RPAREN "')'")
              (return inner))
            (let ([lhs-v (vec-new #:types (i32))]
                  [rhs-v (vec-new #:types (i32))])
              (vec-push! lhs-v inner)
              (while (= (field a err) 0)
                (vec-push! lhs-v (parse-expr! sql slen ps a))
                (when (not (sp-match! sql slen ps a TOK_COMMA)) (break)))
              (sp-expect-lit! sql slen ps a TOK_RPAREN "')'")
              (let ([op (sp-cur-kind ps)])
                (if (not (or (= op TOK_EQ) (= op TOK_NE) (= op TOK_LT)
                             (= op TOK_LE) (= op TOK_GT) (= op TOK_GE)))
                    (let ([msg (bytes-lit "row value misused")])
                      (sp-error-msg! ps a msg)
                      (return -1))
                    (begin
                      (sp-advance! sql slen ps a)
                      (sp-expect-lit! sql slen ps a TOK_LPAREN "'(' after row-value comparison operator")
                      (while (= (field a err) 0)
                        (vec-push! rhs-v (parse-expr! sql slen ps a))
                        (when (not (sp-match! sql slen ps a TOK_COMMA)) (break)))
                      (sp-expect-lit! sql slen ps a TOK_RPAREN "')'")
                      (let ([ln (vec-len lhs-v)]
                            [rn (vec-len rhs-v)])
                        (when (or (!= ln rn) (= ln 0) (!= (field a err) 0))
                          (when (= (field a err) 0)
                            (let ([msg (bytes-lit "row value misused")])
                              (sp-error-msg! ps a msg)))
                          (return -1))
                        (let* ([last-i (- ln 1)]
                               [li (vec-with-ref #:types (i32 i32) lhs-v last-i
                                     (lambda ([x : (Ref i32)]) (deref x)) -1)]
                               [ri (vec-with-ref #:types (i32 i32) rhs-v last-i
                                     (lambda ([x : (Ref i32)]) (deref x)) -1)])
                          (var [acc : i32 (make-bin-expr! sql slen ps a op li ri)])
                          (let ([step-op (cond
                                           [(or (= op TOK_LT) (= op TOK_LE)) TOK_LT]
                                           [(or (= op TOK_GT) (= op TOK_GE)) TOK_GT]
                                           [else op])])
                            (loop ([k : u64 last-i]) #:invariant (<= k last-i)
                              (when (> k 0)
                                (let* ([i (- k 1)]
                                       [lx (vec-with-ref #:types (i32 i32) lhs-v i
                                             (lambda ([x : (Ref i32)]) (deref x)) -1)]
                                       [rx (vec-with-ref #:types (i32 i32) rhs-v i
                                             (lambda ([x : (Ref i32)]) (deref x)) -1)])
                                  (cond
                                    [(= op TOK_EQ)
                                     (let ([eq (make-bin-expr! sql slen ps a TOK_EQ lx rx)])
                                       (set! acc (make-bin-expr! sql slen ps a TOK_AND eq acc)))]
                                    [(= op TOK_NE)
                                     (let ([ne (make-bin-expr! sql slen ps a TOK_NE lx rx)])
                                       (set! acc (make-bin-expr! sql slen ps a TOK_OR ne acc)))]
                                    [else
                                     (let* ([cmp (make-bin-expr! sql slen ps a step-op lx rx)]
                                            [eq  (make-bin-expr! sql slen ps a TOK_EQ lx rx)]
                                            [tie (make-bin-expr! sql slen ps a TOK_AND eq acc)])
                                       (set! acc (make-bin-expr! sql slen ps a TOK_OR cmp tie)))])
                                  (recur i)))))
                          (return acc))))))))))

    ;; RAISE(IGNORE | ABORT|ROLLBACK|FAIL, msg)
    (when (and (= ck TOK_RAISE) (= (sp-peek-kind! sql slen ps a) TOK_LPAREN))
      (sp-advance! sql slen ps a)
      (sp-advance! sql slen ps a)
      (var [e : AstExpr (ast-expr-empty EXPR_RAISE)])
      (cond
        [(sp-match! sql slen ps a TOK_IGNORE)
         (set-field! e op TOK_IGNORE)]
        [(or (= (sp-cur-kind ps) TOK_ABORT)
             (= (sp-cur-kind ps) TOK_ROLLBACK)
             (= (sp-cur-kind ps) TOK_FAIL))
         (set-field! e op (sp-cur-kind ps))
         (sp-advance! sql slen ps a)
         (sp-expect-lit! sql slen ps a TOK_COMMA "','")
         (set-field! e a (parse-expr! sql slen ps a))]
        [else
         (let ([msg (bytes-lit "expected IGNORE, ROLLBACK, ABORT, or FAIL in RAISE()")])
           (sp-error-msg! ps a msg))])
      (sp-expect-lit! sql slen ps a TOK_RPAREN "')'")
      (return (ast-push-expr-h! sql slen ps a e)))

    ;; Function call or column reference (`col`, `tbl.col`, `fn(...)`)
    (when (or (tok-is-ident-like? ck) (= ck TOK_IF))
      (let* ([is-unquoted-ident (and (= ck TOK_IDENT)
                                     (= (with-view ([cur (field ps cur)]) (field cur quoted)) 0))]
             [name (with-view ([cur (field ps cur)]) (span-from-tok cur))])
        (sp-advance! sql slen ps a)
        ;; ARRAY[] or ARRAY[e1, e2, ...] literal constructor
        (when (and is-unquoted-ident
                   (= (field name len) 5)
                   (with-view ([sl (field a slab)])
                     (span-ci-eq-lit? sql slen sl name "ARRAY")))
          (when (sp-match! sql slen ps a TOK_ARRAY_BRACKETS)
            (var [ae : AstExpr (ast-expr-empty EXPR_FUNC)])
            (set-field! ae col (span-push-const-to-slab! a "__mvcc_array"))
            (return (ast-push-expr! sql slen a ae)))
          (let ([pe (field ps prev-end)])
            (let ([is-lbrack
                   (with-view ([cur (field ps cur)])
                     (let ([so (field cur start-off)])
                       (and (= (field cur kind) TOK_IDENT)
                            (= (field cur quoted) 1)
                            (= so pe)
                            (< so slen)
                            (= (slice-ref sql so) 91))))])
              (when is-lbrack
                (let ([bstart (with-view ([cur (field ps cur)]) (field cur start-off))])
                  (sp-rewind! sql slen ps a (+ bstart 1))
                  (var [ae : AstExpr (ast-expr-empty EXPR_FUNC)])
                  (set-field! ae col (span-push-const-to-slab! a "__mvcc_array"))
                  (when (not (sp-match! sql slen ps a TOK_RBRACKET))
                    (let ([mark (with-view ([sc (field a scr-i32)]) (vec-len sc))])
                      (while (= (field a err) 0)
                        (let ([elem (parse-expr! sql slen ps a)])
                          (with-view #:mut ([sc (field a scr-i32)]) (vec-push! sc elem)))
                        (when (not (sp-match! sql slen ps a TOK_COMMA)) (break)))
                      (var [loff : i32 0])
                      (var [llen : i32 0])
                      (ast-commit-i32-scratch! a mark loff llen)
                      (set-field! ae list-off loff)
                      (set-field! ae list-len llen))
                    (sp-expect-lit! sql slen ps a TOK_RBRACKET "']'"))
                  (return (ast-push-expr-h! sql slen ps a ae)))))))
        (when (= (sp-cur-kind ps) TOK_LPAREN)
          (sp-advance! sql slen ps a)
          (var [e : AstExpr (ast-expr-empty EXPR_FUNC)])
          (set-field! e col name)
          (when (sp-match! sql slen ps a TOK_RPAREN)
            (return (parse-call-end! sql slen ps a e)))
          (when (= (sp-cur-kind ps) TOK_STAR)
            (set-field! e flags (bitor (field e flags) EXPR_FLAG_STAR))
            (sp-advance! sql slen ps a)
            (sp-expect-lit! sql slen ps a TOK_RPAREN "')'")
            (return (parse-call-end! sql slen ps a e)))
          (if (sp-match! sql slen ps a TOK_DISTINCT)
              (set-field! e flags (bitor (field e flags) EXPR_FLAG_DISTINCT))
              (let ([_a (sp-match! sql slen ps a TOK_ALL)]) (void)))
          (let ([mark (with-view ([sc (field a scr-i32)]) (vec-len sc))])
            (while (= (field a err) 0)
              (let ([arg (parse-expr! sql slen ps a)])
                (with-view #:mut ([sc (field a scr-i32)]) (vec-push! sc arg)))
              (when (not (sp-match! sql slen ps a TOK_COMMA)) (break)))
            (var [loff : i32 0])
            (var [llen : i32 0])
            (ast-commit-i32-scratch! a mark loff llen)
            (set-field! e list-off loff)
            (set-field! e list-len llen))
          (sp-expect-lit! sql slen ps a TOK_RPAREN "')'")
          (when (and (!= (bitand (field e flags) EXPR_FLAG_DISTINCT) 0)
                     (!= (field e list-len) 1))
            (let ([msg (bytes-lit "DISTINCT aggregates must have exactly one argument")])
              (sp-error-msg! ps a msg)))
          (return (parse-call-end! sql slen ps a e)))
        (when (sp-match! sql slen ps a TOK_DOT)
          (let ([col (sp-parse-ident-lit! sql slen ps a "column name")])
            (var [e : AstExpr (ast-expr-empty EXPR_COL)])
            (set-field! e tbl name)
            (set-field! e col col)
            (return (ast-push-expr! sql slen a e))))
        (when is-unquoted-ident
          (let ([nlen (field name len)])
            (when (or (= nlen 12) (= nlen 17))
              (let ([which : i32
                      (with-view ([sl (field a slab)])
                        (cond
                          [(span-ci-eq-lit? sql slen sl name "CURRENT_TIMESTAMP") 1]
                          [(span-ci-eq-lit? sql slen sl name "CURRENT_DATE")      2]
                          [(span-ci-eq-lit? sql slen sl name "CURRENT_TIME")      3]
                          [else 0]))])
                (when (> which 0)
                  (let ([fn-sp  (cond [(= which 1) (span-push-const-to-slab! a "datetime")]
                                      [(= which 2) (span-push-const-to-slab! a "date")]
                                      [else        (span-push-const-to-slab! a "time")])]
                        [now-sp (span-push-const-to-slab! a "now")])
                    (var [arg : AstExpr (ast-expr-empty EXPR_LIT)])
                    (set-field! arg lit-type SQLITE_TEXT)
                    (set-field! arg lit-span now-sp)
                    (let* ([arg-idx (ast-push-expr! sql slen a arg)]
                           [loff    (trunc i32 (with-view ([ep (field a expr-pool)]) (vec-len ep)))])
                      (with-view #:mut ([ep (field a expr-pool)]) (vec-push! ep arg-idx))
                      (var [fe : AstExpr (ast-expr-empty EXPR_FUNC)])
                      (set-field! fe col fn-sp)
                      (set-field! fe list-off loff)
                      (set-field! fe list-len 1)
                      (return (ast-push-expr-h! sql slen ps a fe)))))))))
        (var [ce : AstExpr (ast-expr-empty EXPR_COL)])
        (set-field! ce col name)
        (return (ast-push-expr! sql slen a ce))))

    (let ([pfx (bytes-lit "syntax error")])
      (sp-error-near! sql slen ps a pfx))
    (ast-push-expr! sql slen a (ast-expr-empty EXPR_LIT))))

;; What may follow the closing parenthesis of a call: FILTER, then OVER.
;; FILTER is a keyword only here, so it stays usable as a name. Its
;; condition is the call's operand `a`.
(define-fn (parse-call-end! [sql : (Ref (Slice u8 slen))] [slen : u64]
                            [ps : (Mut SafeParserState)] [a : (Mut SqlAstArena)]
                            [e : AstExpr]) -> i32
  (when (and (sp-cur-is-ident-ci-lit? sql slen ps a "FILTER")
             (= (sp-peek-kind! sql slen ps a) TOK_LPAREN))
    (sp-advance! sql slen ps a)
    (sp-advance! sql slen ps a)
    (sp-expect-lit! sql slen ps a TOK_WHERE "WHERE")
    (set-field! e a (parse-expr! sql slen ps a))
    (sp-expect-lit! sql slen ps a TOK_RPAREN "')'"))
  (let ([window (sp-match! sql slen ps a TOK_OVER)])
    (unless (or (< (field e a) 0) (ast-filterable? sql slen a e window))
      (if window
          (let ([msg (bytes-lit "FILTER clause may only be used with aggregate window functions")])
            (sp-error-msg! ps a msg))
          (let ([prefix (bytes-lit "FILTER may not be used with non-aggregate ")] [suffix (bytes-lit "()")])
            (sp-error-prefix-span-suffix! sql slen ps a prefix (field e col) suffix))))
    (when window
      (set-field! e kind EXPR_WINDOW)
      (set-field! e win (parse-window-spec! sql slen ps a))))
  (ast-push-expr-h! sql slen ps a e))

(define-fn (parse-primary! [sql : (Ref (Slice u8 slen))] [slen : u64]
                           [ps : (Mut SafeParserState)] [a : (Mut SqlAstArena)]) -> i32
  (when (!= (field a err) 0)
    (return (ast-push-expr! sql slen a (ast-expr-empty EXPR_LIT))))
  (when (>= (field a expr-depth) MVCC_MAX_EXPR_DEPTH)
    (let ([msg (bytes-lit "Expression tree is too large (maximum depth 1000)")])
      (sp-error-msg! ps a msg))
    (return (ast-push-expr! sql slen a (ast-expr-empty EXPR_LIT))))
  (set-field! a expr-depth (+ (field a expr-depth) 1))
  (var [res : i32 (parse-primary-inner! sql slen ps a)])
  ;; Postfix 1-based array subscript `expr[idx]` (zero whitespace between expr and `[`,
  ;; preserving SQLite's `SELECT expr [implicit alias]` syntax).
  (while (= (field a err) 0)
    (let ([pe (field ps prev-end)])
      (let ([is-sub
             (with-view ([cur (field ps cur)])
               (let ([so (field cur start-off)])
                 (and (= (field cur kind) TOK_IDENT)
                      (= (field cur quoted) 1)
                      (= so pe)
                      (< so slen)
                      (= (slice-ref sql so) 91))))])
        (when (not is-sub) (break))
        (let ([bstart (with-view ([cur (field ps cur)]) (field cur start-off))])
          (sp-rewind! sql slen ps a (+ bstart 1))
          (let ([idx-e (parse-expr! sql slen ps a)])
            (sp-expect-lit! sql slen ps a TOK_RBRACKET "']'")
            (let ([loff (trunc i32 (with-view ([ep (field a expr-pool)]) (vec-len ep)))])
              (with-view #:mut ([ep (field a expr-pool)])
                (vec-push! ep res)
                (vec-push! ep idx-e))
              (var [ge : AstExpr (ast-expr-empty EXPR_FUNC)])
              (set-field! ge col (span-push-const-to-slab! a "__mvcc_array_get"))
              (set-field! ge list-off loff)
              (set-field! ge list-len 2)
              (set! res (ast-push-expr-h! sql slen ps a ge))))))))
  (set-field! a expr-depth (- (field a expr-depth) 1))
  res)

(define-fn (binop-prec [k : i32]) -> i32 #:inline always
  (cond
    [(= k TOK_OR) 1]
    [(= k TOK_AND) 2]
    [(or (= k TOK_EQ) (= k TOK_NE) (= k TOK_IS) (= k TOK_IN)
         (= k TOK_LIKE) (= k TOK_GLOB) (= k TOK_BETWEEN)) 4]
    [(or (= k TOK_LT) (= k TOK_LE) (= k TOK_GT) (= k TOK_GE)
         (= k TOK_AT_GT) (= k TOK_AMP2)) 5]
    [(or (= k TOK_BITAND) (= k TOK_BITOR) (= k TOK_LSHIFT) (= k TOK_RSHIFT)) 6]
    [(or (= k TOK_PLUS) (= k TOK_MINUS)) 7]
    [(or (= k TOK_STAR) (= k TOK_SLASH) (= k TOK_PERCENT)) 8]
    [(or (= k TOK_CONCAT) (= k TOK_ARROW) (= k TOK_ARROW2)) 9]
    [(= k TOK_COLLATE) 10]
    [else 0]))

(define-fn (parse-in-rhs! [sql : (Ref (Slice u8 slen))] [slen : u64]
                          [ps : (Mut SafeParserState)] [a : (Mut SqlAstArena)]
                          [lhs : i32] [negated : bool]) -> i32
  (let ([nflag : u8 (if negated EXPR_FLAG_NEGATED 0)])
    (when (sp-match! sql slen ps a TOK_LPAREN)
      (let ([nk (sp-cur-kind ps)])
        (when (or (= nk TOK_SELECT) (= nk TOK_WITH) (= nk TOK_VALUES))
          (let ([sq (parse-select-stmt! sql slen ps a)])
            (sp-expect-lit! sql slen ps a TOK_RPAREN "')'")
            (var [e : AstExpr (ast-expr-empty EXPR_IN_SUBQ)])
            (set-field! e flags nflag)
            (set-field! e a lhs)
            (set-field! e subq sq)
            (return (ast-push-expr! sql slen a e)))))
      (var [e : AstExpr (ast-expr-empty EXPR_IN_LIST)])
      (set-field! e flags nflag)
      (set-field! e a lhs)
      (when (not (sp-match! sql slen ps a TOK_RPAREN))
        (let ([mark (with-view ([sc (field a scr-i32)]) (vec-len sc))])
          (while (= (field a err) 0)
            (let ([item (parse-expr! sql slen ps a)])
              (with-view #:mut ([sc (field a scr-i32)]) (vec-push! sc item)))
            (when (not (sp-match! sql slen ps a TOK_COMMA)) (break)))
          (var [loff : i32 0])
          (var [llen : i32 0])
          (ast-commit-i32-scratch! a mark loff llen)
          (set-field! e list-off loff)
          (set-field! e list-len llen))
        (sp-expect-lit! sql slen ps a TOK_RPAREN "')'"))
      (return (ast-push-expr! sql slen a e)))

    ;; SQLite shorthand: expr [NOT] IN [schema.]table_name -> expr [NOT] IN (SELECT * FROM tbl)
    (when (tok-is-ident-like? (sp-cur-kind ps))
      (var [sname : AstSpan (span-null)])
      (let ([tname (sp-parse-schema-ident-lit! sql slen ps a "table name" sname)])
        (let ([ioff (trunc i32 (with-view ([si (field a sel-items)]) (vec-len si)))]
              [foff (trunc i32 (with-view ([fi (field a from-items)]) (vec-len fi)))])
          (var [si : AstSelectItem (ast-select-item-empty)])
          (set-field! si is-star 1)
          (with-view #:mut ([v (field a sel-items)]) (vec-push! v si))
          (var [fi : AstFromItem (ast-from-item-empty)])
          (set-field! fi schema-name sname)
          (set-field! fi table-name tname)
          (set-field! fi join-kind JOIN_NONE)
          (with-view #:mut ([v (field a from-items)]) (vec-push! v fi))
          (var [sc : AstSelectCore (ast-select-core-empty)])
          (set-field! sc items-off ioff)
          (set-field! sc n-items 1)
          (set-field! sc from-off foff)
          (set-field! sc n-from 1)
          (let ([sc-idx (ast-push-select-core! sql slen a sc)])
            (var [ss : AstSelectStmt (ast-select-stmt-empty)])
            (set-field! ss core sc-idx)
            (let ([ss-idx (ast-push-select-stmt! sql slen a ss)])
              (var [e : AstExpr (ast-expr-empty EXPR_IN_SUBQ)])
              (set-field! e flags nflag)
              (set-field! e a lhs)
              (set-field! e subq ss-idx)
              (return (ast-push-expr! sql slen a e)))))))

    (let ([pfx (bytes-lit "syntax error: expected '(' after IN")])
      (sp-error-near! sql slen ps a pfx))
    lhs))

;; Helper: build `fts_match('<lhs-ident>', rhs)` (optionally wrapped in `NOT`) when
;; parsing soft-keyword infix `idx MATCH rhs` or `idx NOT MATCH rhs`.
(define-fn (make-fts-match-expr! [sql : (Ref (Slice u8 slen))] [slen : u64]
                                 [a : (Mut SqlAstArena)] [lhs : i32] [rhs : i32] [neg : bool]) -> i32
  (var [idx-span : AstSpan (span-null)])
  (var [is-bare-col : bool #f])
  (when (>= lhs 0)
    (with-view ([ev (field a exprs)])
      (vec-with-ref #:types (AstExpr Unit) ev (zext u64 lhs)
        (lambda ([le : (Ref AstExpr)])
          (when (and (= (field le kind) EXPR_COL) (span-is-null? (field le tbl)))
            (set! idx-span (field le col))
            (set! is-bare-col #t)))
        (void))))
  (let ([arg0 (if is-bare-col
                  (begin
                    (var [lit : AstExpr (ast-expr-empty EXPR_LIT)])
                    (set-field! lit lit-type SQLITE_TEXT)
                    (set-field! lit lit-span idx-span)
                    (ast-push-expr! sql slen a lit))
                  lhs)]
        [mark (with-view ([sc (field a scr-i32)]) (vec-len sc))])
    (with-view #:mut ([sc (field a scr-i32)])
      (vec-push! sc arg0)
      (vec-push! sc rhs))
    (var [loff : i32 0])
    (var [llen : i32 0])
    (ast-commit-i32-scratch! a mark loff llen)
    (var [fn-e : AstExpr (ast-expr-empty EXPR_FUNC)])
    (let ([fname (bytes-lit "fts_match")])
      (set-field! fn-e col (span-push-lit-to-slab! a fname)))
    (set-field! fn-e list-off loff)
    (set-field! fn-e list-len llen)
    (let ([fidx (ast-push-expr! sql slen a fn-e)])
      (if neg
          (begin
            (var [ue : AstExpr (ast-expr-empty EXPR_UNARY)])
            (set-field! ue op TOK_NOT)
            (set-field! ue a fidx)
            (ast-push-expr! sql slen a ue))
          fidx))))

(define-fn (tok-starts-match-rhs? [k : i32]) -> bool #:inline always
  (or (= k TOK_STRING) (= k TOK_PARAM) (= k TOK_LPAREN) (= k TOK_IDENT)))

(define-fn (parse-expr-prec! [sql : (Ref (Slice u8 slen))] [slen : u64]
                             [ps : (Mut SafeParserState)] [a : (Mut SqlAstArena)]
                             [min-prec : i32]) -> i32
  (when (!= (field a err) 0)
    (return (ast-push-expr! sql slen a (ast-expr-empty EXPR_LIT))))
  (when (>= (field a expr-depth) MVCC_MAX_EXPR_DEPTH)
    (let ([msg (bytes-lit "Expression tree is too large (maximum depth 1000)")])
      (sp-error-msg! ps a msg))
    (return (ast-push-expr! sql slen a (ast-expr-empty EXPR_LIT))))
  (set-field! a expr-depth (+ (field a expr-depth) 1))
  (var [lhs : i32 (parse-primary! sql slen ps a)])
  (while (= (field a err) 0)
    (let ([ck (sp-cur-kind ps)])
      ;; Postfix ISNULL / NOTNULL
      (when (and (<= min-prec 4) (or (= ck TOK_ISNULL) (= ck TOK_NOTNULL)))
        (let ([neg (= ck TOK_NOTNULL)])
          (sp-advance! sql slen ps a)
          (var [e : AstExpr (ast-expr-empty EXPR_IS_NULL)])
          (set-field! e a lhs)
          (when neg (set-field! e flags EXPR_FLAG_NEGATED))
          (let ([idx (ast-push-expr! sql slen a e)])
            (ast-expr-update-height! ps a idx)
            (set! lhs idx))
          (continue)))
      ;; Postfix NOT NULL / NOT IN / NOT BETWEEN / NOT LIKE / NOT GLOB / NOT MATCH
      (when (and (= ck TOK_NOT) (<= min-prec 4))
        (let ([pk (sp-peek-kind! sql slen ps a)])
          (when (= pk TOK_NULL)
            (sp-advance! sql slen ps a)
            (sp-advance! sql slen ps a)
            (var [e : AstExpr (ast-expr-empty EXPR_IS_NULL)])
            (set-field! e a lhs)
            (set-field! e flags EXPR_FLAG_NEGATED)
            (let ([idx (ast-push-expr! sql slen a e)])
              (ast-expr-update-height! ps a idx)
              (set! lhs idx))
            (continue))
          (when (= pk TOK_IDENT)
            (let* ([ptok (sp-peek-tok! sql slen ps a)]
                   [psp  (span-from-tok ptok)]
                   [kmat (bytes-lit "MATCH")]
                   [is-m (with-view ([sl (field a slab)])
                           (span-ci-eq-bytes? sql slen sl psp kmat))])
              (when is-m
                (sp-advance! sql slen ps a)
                (sp-advance! sql slen ps a)
                (let* ([rhs (parse-expr-prec! sql slen ps a 5)]
                       [idx (make-fts-match-expr! sql slen a lhs rhs #t)])
                  (ast-expr-update-height! ps a idx)
                  (set! lhs idx))
                (continue))))
          (when (or (= pk TOK_IN) (= pk TOK_BETWEEN) (= pk TOK_LIKE) (= pk TOK_GLOB))
            (sp-advance! sql slen ps a)
            (sp-advance! sql slen ps a)
            (cond
              [(= pk TOK_BETWEEN)
               (let ([lo (parse-expr-prec! sql slen ps a 5)])
                 (sp-expect-lit! sql slen ps a TOK_AND "AND in BETWEEN")
                 (let ([hi (parse-expr-prec! sql slen ps a 5)])
                   (var [e : AstExpr (ast-expr-empty EXPR_BETWEEN)])
                   (set-field! e flags EXPR_FLAG_NEGATED)
                   (set-field! e a lhs)
                   (set-field! e b lo)
                   (set-field! e c hi)
                   (let ([idx (ast-push-expr! sql slen a e)])
                     (ast-expr-update-height! ps a idx)
                     (set! lhs idx))))]
              [(= pk TOK_LIKE)
               (let ([pat (parse-expr-prec! sql slen ps a 5)]
                     [esc (if (sp-match! sql slen ps a TOK_ESCAPE)
                              (parse-expr-prec! sql slen ps a 5)
                              -1)])
                 (var [e : AstExpr (ast-expr-empty EXPR_LIKE)])
                 (set-field! e flags EXPR_FLAG_NEGATED)
                 (set-field! e a lhs)
                 (set-field! e b pat)
                 (set-field! e c esc)
                 (let ([idx (ast-push-expr! sql slen a e)])
                   (ast-expr-update-height! ps a idx)
                   (set! lhs idx)))]
              [(= pk TOK_GLOB)
               (let ([pat (parse-expr-prec! sql slen ps a 5)])
                 (var [e : AstExpr (ast-expr-empty EXPR_GLOB)])
                 (set-field! e flags EXPR_FLAG_NEGATED)
                 (set-field! e a lhs)
                 (set-field! e b pat)
                 (let ([idx (ast-push-expr! sql slen a e)])
                   (ast-expr-update-height! ps a idx)
                   (set! lhs idx)))]
              [else
               (let ([idx (parse-in-rhs! sql slen ps a lhs #t)])
                 (ast-expr-update-height! ps a idx)
                 (set! lhs idx))])
            (continue))))
      ;; Soft-keyword infix `idx MATCH rhs` (only when followed by an expression-starting token
      ;; so `SELECT a match FROM t` continues to parse `match` as a column alias!)
      (when (and (= ck TOK_IDENT) (<= min-prec 4)
                 (sp-cur-is-ident-ci-lit? sql slen ps a "MATCH")
                 (tok-starts-match-rhs? (sp-peek-kind! sql slen ps a)))
        (sp-advance! sql slen ps a)
        (let* ([rhs (parse-expr-prec! sql slen ps a 5)]
               [idx (make-fts-match-expr! sql slen a lhs rhs #f)])
          (ast-expr-update-height! ps a idx)
          (set! lhs idx))
        (continue))
      (let ([prec (binop-prec ck)])
        (when (or (= prec 0) (< prec min-prec)) (break))
        (sp-advance! sql slen ps a)
        (cond
          [(= ck TOK_COLLATE)
           (var [custom : AstSpan (span-null)])
           (let ([coll (sp-parse-collation-name! sql slen ps a custom)])
             (var [e : AstExpr (ast-expr-empty EXPR_COLLATE)])
             (set-field! e a lhs)
             (set-field! e collation coll)
             (set-field! e col custom)
             (let ([idx (ast-push-expr! sql slen a e)])
               (ast-expr-update-height! ps a idx)
               (set! lhs idx)))]
          [(= ck TOK_IS)
           (let ([neg (sp-match! sql slen ps a TOK_NOT)])
             (if (sp-match! sql slen ps a TOK_NULL)
                 (begin
                   (var [e : AstExpr (ast-expr-empty EXPR_IS_NULL)])
                   (set-field! e a lhs)
                   (when neg (set-field! e flags EXPR_FLAG_NEGATED))
                   (let ([idx (ast-push-expr! sql slen a e)])
                     (ast-expr-update-height! ps a idx)
                     (set! lhs idx)))
                 (let ([rhs (parse-expr-prec! sql slen ps a (+ prec 1))])
                   (var [e : AstExpr (ast-expr-empty EXPR_IS)])
                   (set-field! e a lhs)
                   (set-field! e b rhs)
                   (when neg (set-field! e flags EXPR_FLAG_NEGATED))
                   (let ([idx (ast-push-expr! sql slen a e)])
                     (ast-expr-update-height! ps a idx)
                     (set! lhs idx)))))]
          [(= ck TOK_BETWEEN)
           (let ([lo (parse-expr-prec! sql slen ps a 5)])
             (sp-expect-lit! sql slen ps a TOK_AND "AND in BETWEEN")
             (let ([hi (parse-expr-prec! sql slen ps a 5)])
               (var [e : AstExpr (ast-expr-empty EXPR_BETWEEN)])
               (set-field! e a lhs)
               (set-field! e b lo)
               (set-field! e c hi)
               (let ([idx (ast-push-expr! sql slen a e)])
                 (ast-expr-update-height! ps a idx)
                 (set! lhs idx))))]
          [(= ck TOK_LIKE)
           (let ([pat (parse-expr-prec! sql slen ps a 5)]
                 [esc (if (sp-match! sql slen ps a TOK_ESCAPE)
                          (parse-expr-prec! sql slen ps a 5)
                          -1)])
             (var [e : AstExpr (ast-expr-empty EXPR_LIKE)])
             (set-field! e a lhs)
             (set-field! e b pat)
             (set-field! e c esc)
             (let ([idx (ast-push-expr! sql slen a e)])
               (ast-expr-update-height! ps a idx)
               (set! lhs idx)))]
          [(= ck TOK_GLOB)
           (let ([pat (parse-expr-prec! sql slen ps a 5)])
             (var [e : AstExpr (ast-expr-empty EXPR_GLOB)])
             (set-field! e a lhs)
             (set-field! e b pat)
             (let ([idx (ast-push-expr! sql slen a e)])
               (ast-expr-update-height! ps a idx)
               (set! lhs idx)))]
          [(= ck TOK_IN)
           (let ([idx (parse-in-rhs! sql slen ps a lhs #f)])
             (ast-expr-update-height! ps a idx)
             (set! lhs idx))]
          [(and (or (= ck TOK_EQ) (= ck TOK_NE) (= ck TOK_LT)
                    (= ck TOK_LE) (= ck TOK_GT) (= ck TOK_GE))
                (or (sp-cur-is-ident-ci-lit? sql slen ps a "ANY")
                    (sp-cur-is-ident-ci-lit? sql slen ps a "SOME")
                    (= (sp-cur-kind ps) TOK_ALL))
                (= (sp-peek-kind! sql slen ps a) TOK_LPAREN))
           (let ([is-all (= (sp-cur-kind ps) TOK_ALL)])
             (sp-advance! sql slen ps a)
             (sp-advance! sql slen ps a)
             (let ([rhs (parse-expr! sql slen ps a)])
               (sp-expect-lit! sql slen ps a TOK_RPAREN "')'")
               (var [op-lit : AstExpr (ast-expr-empty EXPR_LIT)])
               (set-field! op-lit lit-type SQLITE_INTEGER)
               (set-field! op-lit ival (sext i64 ck))
               (let* ([op-idx (ast-push-expr! sql slen a op-lit)]
                      [fn-sp  (if is-all
                                  (span-push-const-to-slab! a "__mvcc_array_all")
                                  (span-push-const-to-slab! a "__mvcc_array_any"))]
                      [loff   (trunc i32 (with-view ([ep (field a expr-pool)]) (vec-len ep)))])
                 (with-view #:mut ([ep (field a expr-pool)])
                   (vec-push! ep lhs)
                   (vec-push! ep rhs)
                   (vec-push! ep op-idx))
                 (var [fe : AstExpr (ast-expr-empty EXPR_FUNC)])
                 (set-field! fe col fn-sp)
                 (set-field! fe list-off loff)
                 (set-field! fe list-len 3)
                 (let ([idx (ast-push-expr! sql slen a fe)])
                   (ast-expr-update-height! ps a idx)
                   (set! lhs idx)))))]
          [else
           (let ([rhs (parse-expr-prec! sql slen ps a (+ prec 1))])
             (var [bin : AstExpr (ast-expr-empty EXPR_BIN)])
             (set-field! bin op ck)
             (set-field! bin a lhs)
             (set-field! bin b rhs)
             (let ([idx (ast-push-expr! sql slen a bin)])
               (ast-expr-update-height! ps a idx)
               (set! lhs idx)))]))))
  (set-field! a expr-depth (- (field a expr-depth) 1))
  lhs)

(define-fn (parse-expr! [sql : (Ref (Slice u8 slen))] [slen : u64]
                        [ps : (Mut SafeParserState)] [a : (Mut SqlAstArena)]) -> i32
  (parse-expr-prec! sql slen ps a 1))

;; ============================================================================
;; SELECT / VALUES / WITH / FROM / ORDER BY / LIMIT Parser
;; ============================================================================

(define-fn (sp-parse-ref-name! [sql : (Ref (Slice u8 slen))] [slen : u64]
                               [ps : (Mut SafeParserState)] [a : (Mut SqlAstArena)]
                               [what : (Ref Bytes)]) -> AstSpan
  (if (= (sp-cur-kind ps) TOK_STRING)
      (let ([sp (with-view ([cur (field ps cur)]) (span-from-tok cur))])
        (sp-advance! sql slen ps a)
        sp)
      (sp-parse-ident! sql slen ps a what)))

(define-fn (parse-single-from! [sql : (Ref (Slice u8 slen))] [slen : u64]
                               [ps : (Mut SafeParserState)] [a : (Mut SqlAstArena)]
                               [jk : i32] [natural : bool]) -> AstFromItem
  (var [fi : AstFromItem (ast-from-item-empty)])
  (set-field! fi join-kind jk)
  (set-field! fi natural (if natural 1 0))
  (cond
    [(sp-match! sql slen ps a TOK_LPAREN)
     (set-field! fi subq (parse-select-stmt! sql slen ps a))
     (sp-expect-lit! sql slen ps a TOK_RPAREN "')'")]
    [(and (sp-cur-is-ident-ci-lit? sql slen ps a "UNNEST")
          (= (sp-peek-kind! sql slen ps a) TOK_LPAREN))
     (sp-advance! sql slen ps a)
     (sp-advance! sql slen ps a)
     (set-field! fi tvf-expr (parse-expr! sql slen ps a))
     (sp-expect-lit! sql slen ps a TOK_RPAREN "')'")]
    [else
     (var [sn : AstSpan (span-null)])
     ;; A pragma without arguments may be read as a table, with or without `()`.
     (let* ([pragma (sp-cur-is-ident-ci-lit? sql slen ps a "pragma_encoding")]
            [tn (sp-parse-schema-ident-lit! sql slen ps a "table name" sn)])
       (set-field! fi schema-name sn)
       (set-field! fi table-name tn)
       (when (and pragma (span-is-null? sn)) (set-field! fi is-tvf 1)))
     ;; Table-valued function call: `func(arg1, arg2, ...)`
     (when (and (span-is-null? sn) (sp-match! sql slen ps a TOK_LPAREN))
       (set-field! fi is-tvf 1)
       (let ([amark (with-view ([sc (field a scr-i32)]) (vec-len sc))])
         (when (!= (sp-cur-kind ps) TOK_RPAREN)
           (while (= (field a err) 0)
             (let ([ex (parse-expr! sql slen ps a)])
               (with-view #:mut ([sc (field a scr-i32)]) (vec-push! sc ex)))
             (when (not (sp-match! sql slen ps a TOK_COMMA)) (break))))
         (sp-expect-lit! sql slen ps a TOK_RPAREN "')'")
         (var [aoff : i32 0])
         (var [alen : i32 0])
         (ast-commit-i32-scratch! a amark aoff alen)
         (set-field! fi tvf-args-off aoff)
         (set-field! fi n-tvf-args alen)))
     ;; Optional time-travel qualifier: `AS OF BRANCH <ref>` / `AS OF SNAPSHOT <ref>`
     (when (and (= (field fi is-tvf) 0)
                (= (sp-cur-kind ps) TOK_AS)
                (= (sp-peek-kind! sql slen ps a) TOK_OF))
       (let ([as-start (sp-cur-start ps)])
         (sp-advance! sql slen ps a) ;; consume AS
         (sp-advance! sql slen ps a) ;; consume OF
         (cond
           [(sp-cur-is-ident-ci-lit? sql slen ps a "BRANCH")
            (sp-advance! sql slen ps a)
            (set-field! fi as-of-kind AS_OF_BRANCH)
            (let ([w (bytes-lit "branch name")])
              (set-field! fi as-of-name (sp-parse-ref-name! sql slen ps a w)))]
           [(sp-cur-is-ident-ci-lit? sql slen ps a "SNAPSHOT")
            (sp-advance! sql slen ps a)
            (set-field! fi as-of-kind AS_OF_SNAPSHOT)
            (let ([w (bytes-lit "snapshot name")])
              (set-field! fi as-of-name (sp-parse-ref-name! sql slen ps a w)))]
           [else
            ;; Not `AS OF BRANCH/SNAPSHOT`: rewind cleanly so `FROM t AS of` alias still works!
            (sp-rewind! sql slen ps a as-start)])))])
  (if (sp-match! sql slen ps a TOK_AS)
      (set-field! fi alias (sp-parse-ident-lit! sql slen ps a "table alias"))
      (when (tok-is-implicit-alias? (sp-cur-kind ps))
        (set-field! fi alias (with-view ([cur (field ps cur)]) (span-from-tok cur)))
        (sp-advance! sql slen ps a)))
  (when (and (>= (field fi tvf-expr) 0) (sp-match! sql slen ps a TOK_LPAREN))
    (set-field! fi tvf-col (sp-parse-ident-lit! sql slen ps a "column alias"))
    (sp-expect-lit! sql slen ps a TOK_RPAREN "')'"))
  (when (and (< (field fi subq) 0) (< (field fi tvf-expr) 0) (= (field fi is-tvf) 0))
    (if (sp-match! sql slen ps a TOK_INDEXED)
        (begin
          (sp-expect-lit! sql slen ps a TOK_BY "BY after INDEXED")
          (set-field! fi indexed-by (sp-parse-ident-lit! sql slen ps a "index name")))
        (when (and (= (sp-cur-kind ps) TOK_NOT)
                   (= (sp-peek-kind! sql slen ps a) TOK_INDEXED))
          (sp-advance! sql slen ps a)
          (sp-advance! sql slen ps a)
          (set-field! fi not-indexed 1))))
  fi)

(define-fn (parse-from-unit! [sql : (Ref (Slice u8 slen))] [slen : u64]
                             [ps : (Mut SafeParserState)] [a : (Mut SqlAstArena)]
                             [jk : i32] [natural : bool] [depth : i32]) -> Unit
  (when (>= depth 64)
    (let ([msg (bytes-lit "FROM clause nested too deeply")])
      (sp-error-msg! ps a msg))
    (return))
  (if (sp-match! sql slen ps a TOK_LPAREN)
      (let ([k (sp-cur-kind ps)])
        (if (or (= k TOK_SELECT) (= k TOK_VALUES) (= k TOK_WITH))
            (begin
              (var [fi : AstFromItem (ast-from-item-empty)])
              (set-field! fi join-kind jk)
              (set-field! fi natural (if natural 1 0))
              (set-field! fi subq (parse-select-stmt! sql slen ps a))
              (sp-expect-lit! sql slen ps a TOK_RPAREN "')'")
              (if (sp-match! sql slen ps a TOK_AS)
                  (set-field! fi alias (sp-parse-ident-lit! sql slen ps a "table alias"))
                  (when (tok-is-implicit-alias? (sp-cur-kind ps))
                    (set-field! fi alias (with-view ([cur (field ps cur)]) (span-from-tok cur)))
                    (sp-advance! sql slen ps a)))
              (with-view #:mut ([sc (field a scr-from-items)]) (vec-push! sc fi)))
            (let ([start-len (with-view ([sc (field a scr-from-items)]) (vec-len sc))])
              (parse-from-list! sql slen ps a jk natural (+ depth 1))
              (sp-expect-lit! sql slen ps a TOK_RPAREN "')'")
              ;; Allow `((SELECT ...)) AS alias` when parenthesized unit wraps a single unaliased subquery
              (let ([end-len (with-view ([sc (field a scr-from-items)]) (vec-len sc))])
                (when (and (= (field a err) 0) (= end-len (+ start-len 1)))
                  (let ([is-unaliased-subq
                         (with-view ([sc (field a scr-from-items)])
                           (vec-with-ref sc start-len
                             (lambda (it)
                               (and (>= (field it subq) 0) (span-is-null? (field it alias))))
                             #f))])
                    (when is-unaliased-subq
                      (var [al : AstSpan (span-null)])
                      (if (sp-match! sql slen ps a TOK_AS)
                          (set! al (sp-parse-ident-lit! sql slen ps a "table alias"))
                          (when (tok-is-implicit-alias? (sp-cur-kind ps))
                            (set! al (with-view ([cur (field ps cur)]) (span-from-tok cur)))
                            (sp-advance! sql slen ps a)))
                      (unless (span-is-null? al)
                        (with-view #:mut ([sc (field a scr-from-items)])
                          (vec-with-mut #:types (AstFromItem Unit) sc start-len
                            (lambda ([it : (Mut AstFromItem)]) (set-field! it alias al))
                            (void)))))))))))
      (let ([fi (parse-single-from! sql slen ps a jk natural)])
        (with-view #:mut ([sc (field a scr-from-items)]) (vec-push! sc fi)))))

(define-fn (parse-from-list! [sql : (Ref (Slice u8 slen))] [slen : u64]
                             [ps : (Mut SafeParserState)] [a : (Mut SqlAstArena)]
                             [first-jk : i32] [first-nat : bool] [depth : i32]) -> Unit
  (parse-from-unit! sql slen ps a first-jk first-nat depth)
  (while (= (field a err) 0)
    (var [jk   : i32  JOIN_NONE])
    (var [nat  : bool #f])
    (var [stop : bool #f])
    (if (sp-match! sql slen ps a TOK_COMMA)
        (set! jk JOIN_CROSS)
        (begin
          (when (sp-match! sql slen ps a TOK_NATURAL) (set! nat #t))
          (cond
            [(sp-match! sql slen ps a TOK_INNER)
             (sp-expect-lit! sql slen ps a TOK_JOIN "JOIN")
             (set! jk JOIN_INNER)]
            [(sp-match! sql slen ps a TOK_LEFT)
             (let ([_o (sp-match! sql slen ps a TOK_OUTER)]) (void))
             (sp-expect-lit! sql slen ps a TOK_JOIN "JOIN")
             (set! jk JOIN_LEFT)]
            [(sp-match! sql slen ps a TOK_CROSS)
             (sp-expect-lit! sql slen ps a TOK_JOIN "JOIN")
             (set! jk JOIN_CROSS)]
            [(sp-match! sql slen ps a TOK_JOIN)
             (set! jk JOIN_INNER)]
            [else
             (when nat
               (let ([msg (bytes-lit "expected JOIN after NATURAL")])
                 (sp-error-msg! ps a msg)))
             (set! stop #t)])))
    (when stop (break))
    (parse-from-unit! sql slen ps a jk nat depth)
    (let ([n-items (with-view ([sc (field a scr-from-items)]) (vec-len sc))])
      (when (and (= (field a err) 0) (> n-items 0))
        (let ([last-i (-! n-items 1)])
          (if (sp-match! sql slen ps a TOK_ON)
              (let* ([new-on (parse-expr! sql slen ps a)]
                     [prev-on (with-view ([sc (field a scr-from-items)])
                                (vec-with-ref sc last-i (lambda (it) (field it on-expr)) -1))])
                (var [final-on : i32 new-on])
                (when (and (>= prev-on 0) (>= new-on 0))
                  (var [bin : AstExpr (ast-expr-empty EXPR_BIN)])
                  (set-field! bin op TOK_AND)
                  (set-field! bin a prev-on)
                  (set-field! bin b new-on)
                  (let ([idx (ast-push-expr! sql slen a bin)])
                    (ast-expr-update-height! ps a idx)
                    (set! final-on idx)))
                (with-view #:mut ([sc (field a scr-from-items)])
                  (vec-with-mut #:types (AstFromItem Unit) sc last-i
                    (lambda ([it : (Mut AstFromItem)]) (set-field! it on-expr final-on))
                    (void))))
              (when (sp-match! sql slen ps a TOK_USING)
                (sp-expect-lit! sql slen ps a TOK_LPAREN "'(' after USING")
                (let ([umark (with-view ([sc (field a scr-spans)]) (vec-len sc))])
                  (while (= (field a err) 0)
                    (let ([cn (sp-parse-ident-lit! sql slen ps a "column name")])
                      (with-view #:mut ([sc (field a scr-spans)]) (vec-push! sc cn)))
                    (when (not (sp-match! sql slen ps a TOK_COMMA)) (break)))
                  (var [uoff : i32 0])
                  (var [ulen : i32 0])
                  (ast-commit-span-scratch! a umark uoff ulen)
                  (with-view #:mut ([sc (field a scr-from-items)])
                    (vec-with-mut #:types (AstFromItem Unit) sc last-i
                      (lambda ([it : (Mut AstFromItem)])
                        (set-field! it using-off uoff)
                        (set-field! it n-using ulen))
                      (void))))
                (sp-expect-lit! sql slen ps a TOK_RPAREN "')'"))))))))

(define-fn (parse-select-item-alias! [sql : (Ref (Slice u8 slen))] [slen : u64]
                                     [ps : (Mut SafeParserState)] [a : (Mut SqlAstArena)]
                                     [allow-string : bool]) -> AstSpan
  (if (sp-match! sql slen ps a TOK_AS)
      (if (and allow-string (= (sp-cur-kind ps) TOK_STRING))
          (let ([sp (with-view ([cur (field ps cur)]) (span-from-tok cur))])
            (sp-advance! sql slen ps a)
            sp)
          (sp-parse-ident-lit! sql slen ps a "column alias"))
      (if (tok-is-implicit-alias? (sp-cur-kind ps))
          (let ([sp (with-view ([cur (field ps cur)]) (span-from-tok cur))])
            (sp-advance! sql slen ps a)
            sp)
          (span-null))))

(define-fn (parse-select-core! [sql : (Ref (Slice u8 slen))] [slen : u64]
                               [ps : (Mut SafeParserState)] [a : (Mut SqlAstArena)]) -> i32
  (var [c : AstSelectCore (ast-select-core-empty)])
  ;; VALUES (...), (...)
  (when (sp-match! sql slen ps a TOK_VALUES)
    (set-field! c is-values 1)
    (let ([rmark (with-view ([sc (field a scr-row-spans)]) (vec-len sc))])
      (while (= (field a err) 0)
        (sp-expect-lit! sql slen ps a TOK_LPAREN "'(' in VALUES")
        (let ([emark (with-view ([sc (field a scr-i32)]) (vec-len sc))])
          (while (= (field a err) 0)
            (let ([ex (parse-expr! sql slen ps a)])
              (with-view #:mut ([sc (field a scr-i32)]) (vec-push! sc ex)))
            (when (not (sp-match! sql slen ps a TOK_COMMA)) (break)))
          (sp-expect-lit! sql slen ps a TOK_RPAREN "')'")
          (var [eoff : i32 0])
          (var [elen : i32 0])
          (ast-commit-i32-scratch! a emark eoff elen)
          (with-view #:mut ([sc (field a scr-row-spans)])
            (vec-push! sc (AstRowSpan eoff elen))))
        (when (not (sp-match! sql slen ps a TOK_COMMA)) (break)))
      (var [roff : i32 0])
      (var [rlen : i32 0])
      (ast-commit-row-spans-scratch! a rmark roff rlen)
      (set-field! c val-rows-off roff)
      (set-field! c n-val-rows rlen))
    (return (ast-push-select-core! sql slen a c)))

  (sp-expect-lit! sql slen ps a TOK_SELECT "SELECT")
  (if (sp-match! sql slen ps a TOK_DISTINCT)
      (set-field! c distinct 1)
      (let ([_a (sp-match! sql slen ps a TOK_ALL)]) (void)))

  ;; Result columns
  (let ([imark (with-view ([sc (field a scr-sel-items)]) (vec-len sc))])
    (while (= (field a err) 0)
      (var [it : AstSelectItem (ast-select-item-empty)])
      (cond
        [(sp-match! sql slen ps a TOK_STAR)
         (set-field! it is-star 1)]
        [(and (tok-is-ident-like? (sp-cur-kind ps))
              (= (sp-peek-kind! sql slen ps a) TOK_DOT))
         (let ([s0    (sp-cur-start ps)]
               [tname (with-view ([cur (field ps cur)]) (span-from-tok cur))])
           (sp-advance! sql slen ps a)
           (sp-advance! sql slen ps a)
           (if (sp-match! sql slen ps a TOK_STAR)
               (begin
                 (set-field! it is-star 1)
                 (set-field! it star-tbl tname))
               (begin
                 ;; Rewind cleanly in O(1) without allocating and parse full expression
                 (sp-rewind! sql slen ps a s0)
                 (let* ([ex (parse-expr! sql slen ps a)]
                        [e0 (sp-cur-start ps)]
                        [raw (span-trim-sql sql slen s0 e0)])
                   (when (>= ex 0)
                     (with-view #:mut ([ev (field a exprs)])
                       (vec-with-mut #:types (AstExpr Unit) ev (zext u64 ex)
                         (lambda ([ae : (Mut AstExpr)]) (set-field! ae raw-sql raw))
                         (void))))
                   (set-field! it expr ex)
                   (set-field! it alias (parse-select-item-alias! sql slen ps a #t))))))]
        [else
         (let* ([s0  (sp-cur-start ps)]
                [ex  (parse-expr! sql slen ps a)]
                [e0  (sp-cur-start ps)]
                [raw (span-trim-sql sql slen s0 e0)])
           (when (>= ex 0)
             (with-view #:mut ([ev (field a exprs)])
               (vec-with-mut #:types (AstExpr Unit) ev (zext u64 ex)
                 (lambda ([ae : (Mut AstExpr)]) (set-field! ae raw-sql raw))
                 (void))))
           (set-field! it expr ex)
           (set-field! it alias (parse-select-item-alias! sql slen ps a #t)))])
      (with-view #:mut ([sc (field a scr-sel-items)]) (vec-push! sc it))
      (when (not (sp-match! sql slen ps a TOK_COMMA)) (break)))
    (var [ioff : i32 0])
    (var [ilen : i32 0])
    (ast-commit-sel-items-scratch! a imark ioff ilen)
    (set-field! c items-off ioff)
    (set-field! c n-items ilen))

  ;; FROM clause
  (when (sp-match! sql slen ps a TOK_FROM)
    (let ([fmark (with-view ([sc (field a scr-from-items)]) (vec-len sc))])
      (parse-from-list! sql slen ps a JOIN_NONE #f 0)
      (var [foff : i32 0])
      (var [flen : i32 0])
      (ast-commit-from-items-scratch! a fmark foff flen)
      (set-field! c from-off foff)
      (set-field! c n-from flen)))

  ;; WHERE
  (when (sp-match! sql slen ps a TOK_WHERE)
    (set-field! c where-expr (parse-expr! sql slen ps a)))

  ;; GROUP BY ... [HAVING ...]
  (if (sp-match! sql slen ps a TOK_GROUP)
      (begin
        (sp-expect-lit! sql slen ps a TOK_BY "BY after GROUP")
        (let ([gmark (with-view ([sc (field a scr-i32)]) (vec-len sc))])
          (while (= (field a err) 0)
            (let ([ge (parse-expr! sql slen ps a)])
              (with-view #:mut ([sc (field a scr-i32)]) (vec-push! sc ge)))
            (when (not (sp-match! sql slen ps a TOK_COMMA)) (break)))
          (var [goff : i32 0])
          (var [glen : i32 0])
          (ast-commit-i32-scratch! a gmark goff glen)
          (set-field! c group-off goff)
          (set-field! c n-group glen))
        (when (sp-match! sql slen ps a TOK_HAVING)
          (set-field! c having-expr (parse-expr! sql slen ps a))))
      (when (sp-match! sql slen ps a TOK_HAVING)
        (set-field! c having-expr (parse-expr! sql slen ps a))))

  (ast-push-select-core! sql slen a c))

;; Parse `[RECURSIVE] cte, ...` after WITH into `ss`.
(define-fn (parse-with-clause! [sql : (Ref (Slice u8 slen))] [slen : u64]
                               [ps : (Mut SafeParserState)] [a : (Mut SqlAstArena)]
                               [ss : (Mut AstSelectStmt)]) -> Unit
  (when (sp-match! sql slen ps a TOK_RECURSIVE)
    (set-field! ss recursive 1))
  (let ([cmark (with-view ([sc (field a scr-ctes)]) (vec-len sc))])
    (while (= (field a err) 0)
      (var [cd : AstCteDef (ast-cte-empty)])
      (set-field! cd name (sp-parse-ident-lit! sql slen ps a "CTE name"))
      (when (sp-match! sql slen ps a TOK_LPAREN)
        (let ([colmark (with-view ([sc (field a scr-spans)]) (vec-len sc))])
          (while (= (field a err) 0)
            (let ([cn (sp-parse-ident-lit! sql slen ps a "CTE column")])
              (with-view #:mut ([sc (field a scr-spans)]) (vec-push! sc cn)))
            (when (not (sp-match! sql slen ps a TOK_COMMA)) (break)))
          (var [coff : i32 0])
          (var [clen : i32 0])
          (ast-commit-span-scratch! a colmark coff clen)
          (set-field! cd cols-off coff)
          (set-field! cd n-cols clen))
        (sp-expect-lit! sql slen ps a TOK_RPAREN "')'"))
      (sp-expect-lit! sql slen ps a TOK_AS "AS")
      (if (sp-match! sql slen ps a TOK_NOT)
          (if (sp-cur-is-ident-ci-lit? sql slen ps a "MATERIALIZED")
              (begin
                (sp-advance! sql slen ps a)
                (set-field! cd materialized-hint 2))
              (let ([pfx (bytes-lit "syntax error: expected MATERIALIZED after NOT")])
                (sp-error-near! sql slen ps a pfx)))
          (when (sp-cur-is-ident-ci-lit? sql slen ps a "MATERIALIZED")
            (sp-advance! sql slen ps a)
            (set-field! cd materialized-hint 1)))
      (sp-expect-lit! sql slen ps a TOK_LPAREN "'('")
      (set-field! cd query (parse-select-stmt! sql slen ps a))
      (sp-expect-lit! sql slen ps a TOK_RPAREN "')'")
      (with-view #:mut ([sc (field a scr-ctes)]) (vec-push! sc cd))
      (when (not (sp-match! sql slen ps a TOK_COMMA)) (break)))
    (var [coff : i32 0])
    (var [clen : i32 0])
    (ast-commit-ctes-scratch! a cmark coff clen)
    (set-field! ss ctes-off coff)
    (set-field! ss n-ctes clen)))

;; Parse compound SELECT cores, ORDER BY, LIMIT/OFFSET into `ss`.
(define-fn (parse-select-rest! [sql : (Ref (Slice u8 slen))] [slen : u64]
                               [ps : (Mut SafeParserState)] [a : (Mut SqlAstArena)]
                               [ss : (Mut AstSelectStmt)]) -> Unit
  (let ([first-core (parse-select-core! sql slen ps a)])
    (set-field! ss core first-core)
    (var [tail : i32 first-core])
    (while (= (field a err) 0)
      (let ([cop : i32
              (cond
                [(sp-match! sql slen ps a TOK_UNION)
                 (if (sp-match! sql slen ps a TOK_ALL) COMP_UNION_ALL COMP_UNION)]
                [(sp-match! sql slen ps a TOK_INTERSECT) COMP_INTERSECT]
                [(sp-match! sql slen ps a TOK_EXCEPT)    COMP_EXCEPT]
                [else COMP_NONE])])
        (when (= cop COMP_NONE) (break))
        (let ([nxt (parse-select-core! sql slen ps a)])
          (when (>= tail 0)
            (with-view #:mut ([cv (field a select-cores)])
              (vec-with-mut #:types (AstSelectCore Unit) cv (zext u64 tail)
                (lambda ([tc : (Mut AstSelectCore)])
                  (set-field! tc next-op cop)
                  (set-field! tc next nxt))
                (void))))
          (set! tail nxt)))))

  ;; ORDER BY
  (when (sp-match! sql slen ps a TOK_ORDER)
    (sp-expect-lit! sql slen ps a TOK_BY "BY after ORDER")
    (let ([omark (with-view ([sc (field a scr-order-items)]) (vec-len sc))])
      (while (= (field a err) 0)
        (var [oi : AstOrderItem (ast-order-item-empty)])
        (set-field! oi expr (parse-expr! sql slen ps a))
        (if (sp-match! sql slen ps a TOK_DESC)
            (set-field! oi desc 1)
            (let ([_a (sp-match! sql slen ps a TOK_ASC)]) (void)))
        (when (sp-match! sql slen ps a TOK_NULLS)
          (cond
            [(sp-match! sql slen ps a TOK_FIRST) (set-field! oi nulls-order 1)]
            [(sp-match! sql slen ps a TOK_LAST)  (set-field! oi nulls-order 2)]
            [else (void)]))
        (with-view #:mut ([sc (field a scr-order-items)]) (vec-push! sc oi))
        (when (not (sp-match! sql slen ps a TOK_COMMA)) (break)))
      (var [ooff : i32 0])
      (var [olen : i32 0])
      (ast-commit-order-items-scratch! a omark ooff olen)
      (set-field! ss order-off ooff)
      (set-field! ss n-order olen)))

  ;; LIMIT [OFFSET | ,]
  (when (sp-match! sql slen ps a TOK_LIMIT)
    (let ([e1 (parse-expr! sql slen ps a)])
      (cond
        [(sp-match! sql slen ps a TOK_OFFSET)
         (set-field! ss limit-expr e1)
         (set-field! ss offset-expr (parse-expr! sql slen ps a))]
        [(sp-match! sql slen ps a TOK_COMMA)
         (set-field! ss offset-expr e1)
         (set-field! ss limit-expr (parse-expr! sql slen ps a))]
        [else
         (set-field! ss limit-expr e1)]))))

(define-fn (parse-select-stmt! [sql : (Ref (Slice u8 slen))] [slen : u64]
                               [ps : (Mut SafeParserState)] [a : (Mut SqlAstArena)]) -> i32
  (var [ss : AstSelectStmt (ast-select-stmt-empty)])
  (when (!= (field a err) 0)
    (return (ast-push-select-stmt! sql slen a ss)))
  (when (>= (field a expr-depth) MVCC_MAX_EXPR_DEPTH)
    (let ([msg (bytes-lit "Expression tree is too large (maximum depth 1000)")])
      (sp-error-msg! ps a msg))
    (return (ast-push-select-stmt! sql slen a ss)))
  (set-field! a expr-depth (+ (field a expr-depth) 1))
  (when (sp-match! sql slen ps a TOK_WITH)
    (parse-with-clause! sql slen ps a ss))
  (parse-select-rest! sql slen ps a ss)
  (set-field! a expr-depth (- (field a expr-depth) 1))
  (ast-push-select-stmt! sql slen a ss))

;; ============================================================================
;; Table Options (`WITHOUT ROWID`, `STRICT`) & RETURNING Clause
;; ============================================================================

(define-fn (parse-table-options! [sql : (Ref (Slice u8 slen))] [slen : u64]
                                 [ps : (Mut SafeParserState)] [a : (Mut SqlAstArena)]
                                 [out-without-rowid : (Mut u8)] [out-is-strict : (Mut u8)]) -> Unit
  (let ([ck (sp-cur-kind ps)])
    (when (or (= ck TOK_SEMI) (= ck TOK_EOF)) (return)))
  (while (= (field a err) 0)
    (cond
      [(sp-cur-is-ident-ci-lit? sql slen ps a "WITHOUT")
       (sp-advance! sql slen ps a)
       (if (sp-cur-is-ident-ci-lit? sql slen ps a "ROWID")
           (begin
             (sp-advance! sql slen ps a)
             (mut-set! out-without-rowid 1))
           (begin
             (let ([epfx (bytes-lit "unknown table option: ")]
                   [rsp (with-view ([cur (field ps cur)]) (span-from-tok-raw cur))])
               (sp-error-prefix-span! sql slen ps a epfx rsp))
             (return)))]
      [(sp-cur-is-ident-ci-lit? sql slen ps a "STRICT")
       (sp-advance! sql slen ps a)
       (mut-set! out-is-strict 1)]
      [else
       (let ([epfx (bytes-lit "unknown table option: ")]
             [rsp (with-view ([cur (field ps cur)]) (span-from-tok-raw cur))])
         (sp-error-prefix-span! sql slen ps a epfx rsp))
       (return)])
    (when (not (sp-match! sql slen ps a TOK_COMMA)) (return))))

(define-fn (parse-returning-clause! [sql : (Ref (Slice u8 slen))] [slen : u64]
                                    [ps : (Mut SafeParserState)] [a : (Mut SqlAstArena)]
                                    [st : (Mut AstStmt)]) -> Unit
  (when (not (sp-match! sql slen ps a TOK_RETURNING)) (return))
  (let ([rmark (with-view ([sc (field a scr-sel-items)]) (vec-len sc))])
    (while (= (field a err) 0)
      (var [it : AstSelectItem (ast-select-item-empty)])
      (cond
        [(sp-match! sql slen ps a TOK_STAR)
         (set-field! it is-star 1)]
        [(and (tok-is-ident-like? (sp-cur-kind ps))
              (= (sp-peek-kind! sql slen ps a) TOK_DOT))
         (let* ([es  (sp-cur-start ps)]
                [tbl (sp-parse-ident-lit! sql slen ps a "table name")])
           (sp-expect-lit! sql slen ps a TOK_DOT "'.'")
           (if (sp-match! sql slen ps a TOK_STAR)
               (begin
                 (set-field! it is-star 1)
                 (set-field! it star-tbl tbl))
               (begin
                 (sp-rewind! sql slen ps a es)
                 (let* ([ex  (parse-expr! sql slen ps a)]
                        [raw (span-trim-sql sql slen es (sp-cur-start ps))])
                   (when (>= ex 0)
                     (with-view #:mut ([ev (field a exprs)])
                       (vec-with-mut #:types (AstExpr Unit) ev (zext u64 ex)
                         (lambda ([ae : (Mut AstExpr)])
                           (when (span-is-null? (field ae raw-sql))
                             (set-field! ae raw-sql raw)))
                         (void))))
                   (set-field! it expr ex)))))]
        [else
         (let* ([es  (sp-cur-start ps)]
                [ex  (parse-expr! sql slen ps a)]
                [raw (span-trim-sql sql slen es (sp-cur-start ps))])
           (when (>= ex 0)
             (with-view #:mut ([ev (field a exprs)])
               (vec-with-mut #:types (AstExpr Unit) ev (zext u64 ex)
                 (lambda ([ae : (Mut AstExpr)])
                   (when (span-is-null? (field ae raw-sql))
                     (set-field! ae raw-sql raw)))
                 (void))))
           (set-field! it expr ex))])
      (when (= (field it is-star) 0)
        (set-field! it alias (parse-select-item-alias! sql slen ps a #f)))
      (with-view #:mut ([sc (field a scr-sel-items)]) (vec-push! sc it))
      (when (not (sp-match! sql slen ps a TOK_COMMA)) (break)))
    (var [roff : i32 0])
    (var [rlen : i32 0])
    (ast-commit-sel-items-scratch! a rmark roff rlen)
    (set-field! st ret-off roff)
    (set-field! st n-ret rlen)))

;; ============================================================================
;; Statement Parser (`parse-one-stmt!`) — All 28 SQLite Statement Kinds
;; ============================================================================

(define-fn (parse-pragma-arg! [sql : (Ref (Slice u8 slen))] [slen : u64]
                              [ps : (Mut SafeParserState)] [a : (Mut SqlAstArena)]
                              [default-on : bool]) -> AstSpan
  (let ([ck (sp-cur-kind ps)])
    (cond
      [(or (= ck TOK_MINUS) (= ck TOK_PLUS))
       (let ([neg (= ck TOK_MINUS)])
         (sp-advance! sql slen ps a)
         (if (= (sp-cur-kind ps) TOK_INT)
             (let* ([iv0 (with-view ([cur (field ps cur)]) (field cur ival))]
                    [iv  (if neg (- 0 iv0) iv0)])
               (sp-advance! sql slen ps a)
               (span-fmt-i64-to-slab! a iv))
             (span-null)))]
      [(= ck TOK_INT)
       (let ([iv (with-view ([cur (field ps cur)]) (field cur ival))])
         (sp-advance! sql slen ps a)
         (span-fmt-i64-to-slab! a iv))]
      [(or (= ck TOK_STRING) (tok-is-ident-like? ck)
           (= ck TOK_ON) (= ck TOK_TRUE) (= ck TOK_FALSE))
       (let ([sp (with-view ([cur (field ps cur)]) (span-from-tok cur))])
         (sp-advance! sql slen ps a)
         (if (and default-on (= (field sp len) 0) (= ck TOK_ON))
             (span-push-const-to-slab! a "on")
             sp))]
      [else (span-null)])))

(define-fn (parse-one-stmt! [sql : (Ref (Slice u8 slen))] [slen : u64]
                            [ps : (Mut SafeParserState)] [a : (Mut SqlAstArena)]
                            [stmt-start : u64]) -> i32
  (when (or (!= (field a err) 0) (= (sp-cur-kind ps) TOK_EOF))
    (return -1))
  (when (>= (field a stmt-depth) 64)
    (let ([msg (bytes-lit "Expression tree is too large (maximum depth 1000)")])
      (sp-error-msg! ps a msg))
    (return -1))
  (var [st : AstStmt (ast-stmt-empty)])

  ;; EXPLAIN [QUERY PLAN] <stmt>
  (when (sp-match! sql slen ps a TOK_EXPLAIN)
    (if (sp-match! sql slen ps a TOK_QUERY)
        (begin
          (sp-expect-lit! sql slen ps a TOK_PLAN "PLAN")
          (set-field! st kind STMT_EXPLAIN_QP))
        (set-field! st kind STMT_EXPLAIN))
    (set-field! a stmt-depth (+ (field a stmt-depth) 1))
    (let ([inner (parse-one-stmt! sql slen ps a (sp-cur-start ps))])
      (set-field! a stmt-depth (- (field a stmt-depth) 1))
      (set-field! st inner-stmt inner))
    (set-field! st raw-sql (span-trim-sql sql slen stmt-start (sp-cur-start ps)))
    (return (ast-push-stmt! a st)))

  ;; WITH [RECURSIVE] ctes {SELECT | INSERT | REPLACE | UPDATE | DELETE}
  (when (sp-match! sql slen ps a TOK_WITH)
    (var [w : AstSelectStmt (ast-select-stmt-empty)])
    (when (>= (field a expr-depth) MVCC_MAX_EXPR_DEPTH)
      (let ([msg (bytes-lit "Expression tree is too large (maximum depth 1000)")])
        (sp-error-msg! ps a msg))
      (set-field! st kind STMT_SELECT)
      (set-field! st select (ast-push-select-stmt! sql slen a w))
      (return (ast-push-stmt! a st)))
    (set-field! a expr-depth (+ (field a expr-depth) 1))
    (parse-with-clause! sql slen ps a w)
    (let ([nk (sp-cur-kind ps)])
      (when (and (= (field a err) 0)
                 (or (= nk TOK_INSERT) (= nk TOK_REPLACE)
                     (= nk TOK_UPDATE) (= nk TOK_DELETE)))
        (set-field! a expr-depth (- (field a expr-depth) 1))
        (let ([w-idx (ast-push-select-stmt! sql slen a w)])
          (set-field! a stmt-depth (+ (field a stmt-depth) 1))
          (let ([dml-idx (parse-one-stmt! sql slen ps a stmt-start)])
            (set-field! a stmt-depth (- (field a stmt-depth) 1))
            (when (>= dml-idx 0)
              (with-view #:mut ([sv (field a stmts)])
                (vec-with-mut #:types (AstStmt Unit) sv (zext u64 dml-idx)
                  (lambda ([ds : (Mut AstStmt)]) (set-field! ds with-ctes w-idx))
                  (void))))
            (return dml-idx)))))
    (parse-select-rest! sql slen ps a w)
    (set-field! a expr-depth (- (field a expr-depth) 1))
    (set-field! st kind STMT_SELECT)
    (set-field! st select (ast-push-select-stmt! sql slen a w))
    (set-field! st raw-sql (span-trim-sql sql slen stmt-start (sp-cur-start ps)))
    (return (ast-push-stmt! a st)))

  ;; SELECT / VALUES
  (when (or (= (sp-cur-kind ps) TOK_SELECT) (= (sp-cur-kind ps) TOK_VALUES))
    (set-field! st kind STMT_SELECT)
    (set-field! st select (parse-select-stmt! sql slen ps a))
    (set-field! st raw-sql (span-trim-sql sql slen stmt-start (sp-cur-start ps)))
    (return (ast-push-stmt! a st)))

  ;; PRAGMA [schema.]name [(arg) | = val]
  (when (sp-match! sql slen ps a TOK_PRAGMA)
    (set-field! st kind STMT_PRAGMA)
    (var [sn : AstSpan (span-null)])
    (set-field! st pragma-name (sp-parse-schema-ident-lit! sql slen ps a "pragma name" sn))
    (set-field! st schema-name sn)
    (cond
      [(sp-match! sql slen ps a TOK_LPAREN)
       (set-field! st pragma-arg (parse-pragma-arg! sql slen ps a #f))
       (sp-expect-lit! sql slen ps a TOK_RPAREN "')'")]
      [(sp-match! sql slen ps a TOK_EQ)
       (set-field! st pragma-arg (parse-pragma-arg! sql slen ps a #t))]
      [else (void)])
    (set-field! st raw-sql (span-trim-sql sql slen stmt-start (sp-cur-start ps)))
    (return (ast-push-stmt! a st)))

  ;; ANALYZE [schema.][tbl]
  (when (sp-cur-is-ident-ci-lit? sql slen ps a "ANALYZE")
    (sp-advance! sql slen ps a)
    (set-field! st kind STMT_ANALYZE)
    (when (tok-is-ident-like? (sp-cur-kind ps))
      (var [sn : AstSpan (span-null)])
      (set-field! st table-name (sp-parse-schema-ident-lit! sql slen ps a "table name" sn))
      (set-field! st schema-name sn))
    (set-field! st raw-sql (span-trim-sql sql slen stmt-start (sp-cur-start ps)))
    (return (ast-push-stmt! a st)))

  ;; REINDEX [schema.][name]
  (when (sp-cur-is-ident-ci-lit? sql slen ps a "REINDEX")
    (sp-advance! sql slen ps a)
    (set-field! st kind STMT_REINDEX)
    (when (tok-is-ident-like? (sp-cur-kind ps))
      (var [sn : AstSpan (span-null)])
      (set-field! st table-name (sp-parse-schema-ident-lit! sql slen ps a "table or index name" sn))
      (set-field! st schema-name sn))
    (set-field! st raw-sql (span-trim-sql sql slen stmt-start (sp-cur-start ps)))
    (return (ast-push-stmt! a st)))

  ;; VACUUM [schema]
  (when (sp-match! sql slen ps a TOK_VACUUM)
    (set-field! st kind STMT_VACUUM)
    (when (tok-is-ident-like? (sp-cur-kind ps))
      (set-field! st table-name (sp-parse-ident-lit! sql slen ps a "schema name")))
    (set-field! st raw-sql (span-trim-sql sql slen stmt-start (sp-cur-start ps)))
    (return (ast-push-stmt! a st)))

  ;; Transactions: BEGIN / COMMIT / END / ROLLBACK / SAVEPOINT / RELEASE
  (when (sp-match! sql slen ps a TOK_BEGIN)
    (set-field! st kind STMT_BEGIN)
    (if (or (sp-match! sql slen ps a TOK_DEFERRED)
            (sp-match! sql slen ps a TOK_IMMEDIATE)
            (sp-match! sql slen ps a TOK_EXCLUSIVE)
            (sp-match! sql slen ps a TOK_CONCURRENT))
        (void)
        (when (sp-match! sql slen ps a TOK_READONLY)
          (set-field! st flags (bitor (field st flags) STMT_FLAG_READ_ONLY_TX))))
    (let ([_t (sp-match! sql slen ps a TOK_TRANSACTION)]) (void))
    (set-field! st raw-sql (span-trim-sql sql slen stmt-start (sp-cur-start ps)))
    (return (ast-push-stmt! a st)))

  (when (or (sp-match! sql slen ps a TOK_COMMIT) (sp-match! sql slen ps a TOK_END))
    (set-field! st kind STMT_COMMIT)
    (let ([_t (sp-match! sql slen ps a TOK_TRANSACTION)]) (void))
    (set-field! st raw-sql (span-trim-sql sql slen stmt-start (sp-cur-start ps)))
    (return (ast-push-stmt! a st)))

  (when (sp-match! sql slen ps a TOK_ROLLBACK)
    (let ([_t (sp-match! sql slen ps a TOK_TRANSACTION)]) (void))
    (if (sp-match! sql slen ps a TOK_TO)
        (begin
          (let ([_s (sp-match! sql slen ps a TOK_SAVEPOINT)]) (void))
          (set-field! st kind STMT_ROLLBACK_TO)
          (set-field! st savepoint-name (sp-parse-ident-lit! sql slen ps a "savepoint name")))
        (set-field! st kind STMT_ROLLBACK))
    (set-field! st raw-sql (span-trim-sql sql slen stmt-start (sp-cur-start ps)))
    (return (ast-push-stmt! a st)))

  (when (sp-match! sql slen ps a TOK_SAVEPOINT)
    (set-field! st kind STMT_SAVEPOINT)
    (set-field! st savepoint-name (sp-parse-ident-lit! sql slen ps a "savepoint name"))
    (set-field! st raw-sql (span-trim-sql sql slen stmt-start (sp-cur-start ps)))
    (return (ast-push-stmt! a st)))

  (when (sp-match! sql slen ps a TOK_RELEASE)
    (let ([_s (sp-match! sql slen ps a TOK_SAVEPOINT)]) (void))
    (set-field! st kind STMT_RELEASE)
    (set-field! st savepoint-name (sp-parse-ident-lit! sql slen ps a "savepoint name"))
    (set-field! st raw-sql (span-trim-sql sql slen stmt-start (sp-cur-start ps)))
    (return (ast-push-stmt! a st)))

  ;; ATTACH [DATABASE] expr AS alias
  (when (sp-match! sql slen ps a TOK_ATTACH)
    (let ([_d (sp-match! sql slen ps a TOK_DATABASE)]) (void))
    (set-field! st kind STMT_ATTACH)
    (set-field! st attach-file-expr (parse-expr! sql slen ps a))
    (sp-expect-lit! sql slen ps a TOK_AS "AS")
    (set-field! st attach-alias (sp-parse-ident-lit! sql slen ps a "schema name"))
    (set-field! st raw-sql (span-trim-sql sql slen stmt-start (sp-cur-start ps)))
    (return (ast-push-stmt! a st)))

  ;; DETACH [DATABASE] alias
  (when (sp-match! sql slen ps a TOK_DETACH)
    (let ([_d (sp-match! sql slen ps a TOK_DATABASE)]) (void))
    (set-field! st kind STMT_DETACH)
    (set-field! st attach-alias (sp-parse-ident-lit! sql slen ps a "schema name"))
    (set-field! st raw-sql (span-trim-sql sql slen stmt-start (sp-cur-start ps)))
    (return (ast-push-stmt! a st)))

  ;; CREATE [TEMP|TEMPORARY] TABLE/VIEW/TRIGGER | CREATE [UNIQUE] INDEX
  (when (sp-match! sql slen ps a TOK_CREATE)
    (let* ([is-temp (sp-match! sql slen ps a TOK_TEMP)]
           [uniq    (and (not is-temp) (sp-match! sql slen ps a TOK_UNIQUE))])
      ;; CREATE TABLE
      (when (and (not uniq) (sp-match! sql slen ps a TOK_TABLE))
        (set-field! st kind STMT_CREATE_TABLE)
        (when is-temp (set-field! st flags (bitor (field st flags) STMT_FLAG_IS_TEMP)))
        (when (sp-match! sql slen ps a TOK_IF)
          (sp-expect-lit! sql slen ps a TOK_NOT "NOT")
          (sp-expect-lit! sql slen ps a TOK_EXISTS "EXISTS")
          (set-field! st flags (bitor (field st flags) STMT_FLAG_IF_NOT_EXISTS)))
        (var [sn : AstSpan (span-null)])
        (set-field! st table-name (sp-parse-schema-ident-lit! sql slen ps a "table name" sn))
        (set-field! st schema-name sn)
        (sp-expect-lit! sql slen ps a TOK_LPAREN "'('")
        (var [depth : i32 1])
        (while (and (> depth 0) (!= (sp-cur-kind ps) TOK_EOF) (= (field a err) 0))
          (cond
            [(= (sp-cur-kind ps) TOK_LPAREN) (set! depth (+ depth 1))]
            [(= (sp-cur-kind ps) TOK_RPAREN) (set! depth (- depth 1))]
            [else (void)])
          (sp-advance! sql slen ps a))
        (when (= (field a err) 0)
          (var [wr : u8 0])
          (var [sr : u8 0])
          (parse-table-options! sql slen ps a wr sr))
        (set-field! st raw-sql (span-trim-sql sql slen stmt-start (sp-cur-start ps)))
        (return (ast-push-stmt! a st)))

      ;; CREATE VIEW
      (when (and (not uniq) (sp-match! sql slen ps a TOK_VIEW))
        (set-field! st kind STMT_CREATE_VIEW)
        (when is-temp (set-field! st flags (bitor (field st flags) STMT_FLAG_IS_TEMP)))
        (when (sp-match! sql slen ps a TOK_IF)
          (sp-expect-lit! sql slen ps a TOK_NOT "NOT")
          (sp-expect-lit! sql slen ps a TOK_EXISTS "EXISTS")
          (set-field! st flags (bitor (field st flags) STMT_FLAG_IF_NOT_EXISTS)))
        (var [sn : AstSpan (span-null)])
        (set-field! st table-name (sp-parse-schema-ident-lit! sql slen ps a "view name" sn))
        (set-field! st schema-name sn)
        (when (and (= (field a err) 0) is-temp (not (span-is-null? sn)))
          (let ([ok (with-view ([sl (field a slab)])
                      (or (span-ci-eq-lit? sql slen sl sn "temp")
                          (span-ci-eq-lit? sql slen sl sn "temporary")))])
            (when (not ok)
              (let ([msg (bytes-lit "temporary table name must be unqualified")])
                (sp-error-msg! ps a msg)))))
        (when (and (= (field a err) 0) (sp-match! sql slen ps a TOK_LPAREN))
          (let ([cmark (with-view ([sc (field a scr-spans)]) (vec-len sc))])
            (while (= (field a err) 0)
              (let ([cn (sp-parse-ident-lit! sql slen ps a "column name")])
                (with-view #:mut ([sc (field a scr-spans)]) (vec-push! sc cn)))
              (when (not (sp-match! sql slen ps a TOK_COMMA)) (break)))
            (var [coff : i32 0])
            (var [clen : i32 0])
            (ast-commit-span-scratch! a cmark coff clen)
            (set-field! st col-names-off coff)
            (set-field! st n-col-names clen))
          (sp-expect-lit! sql slen ps a TOK_RPAREN "')'"))
        (when (= (field a err) 0)
          (sp-expect-lit! sql slen ps a TOK_AS "AS"))
        (let ([params-before (with-view ([pn (field a param-names)]) (vec-len pn))])
          (when (= (field a err) 0)
            (let ([_vs (parse-select-stmt! sql slen ps a)]) (void)))
          (let ([params-after (with-view ([pn (field a param-names)]) (vec-len pn))])
            (when (and (= (field a err) 0) (> params-after params-before))
              (let ([msg (bytes-lit "parameters are not allowed in views")])
                (sp-error-msg! ps a msg)))))
        (set-field! st raw-sql (span-trim-sql sql slen stmt-start (sp-cur-start ps)))
        (return (ast-push-stmt! a st)))

      ;; CREATE TRIGGER
      (when (and (not uniq) (sp-match! sql slen ps a TOK_TRIGGER))
        (set-field! st kind STMT_CREATE_TRIGGER)
        (when is-temp (set-field! st flags (bitor (field st flags) STMT_FLAG_IS_TEMP)))
        (when (sp-match! sql slen ps a TOK_IF)
          (sp-expect-lit! sql slen ps a TOK_NOT "NOT")
          (sp-expect-lit! sql slen ps a TOK_EXISTS "EXISTS")
          (set-field! st flags (bitor (field st flags) STMT_FLAG_IF_NOT_EXISTS)))
        (var [sn : AstSpan (span-null)])
        (set-field! st index-name (sp-parse-schema-ident-lit! sql slen ps a "trigger name" sn))
        (set-field! st schema-name sn)
        (when (or (sp-match! sql slen ps a TOK_BEFORE) (sp-match! sql slen ps a TOK_AFTER)) (void))
        (cond
          [(or (sp-match! sql slen ps a TOK_INSERT) (sp-match! sql slen ps a TOK_DELETE)) (void)]
          [(sp-match! sql slen ps a TOK_UPDATE)
           (when (sp-match! sql slen ps a TOK_OF)
             (while (= (field a err) 0)
               (let ([_c (sp-parse-ident-lit! sql slen ps a "column name")]) (void))
               (when (not (sp-match! sql slen ps a TOK_COMMA)) (break))))]
          [else
           (let ([msg (bytes-lit "expected INSERT, UPDATE, or DELETE in CREATE TRIGGER")])
             (sp-error-msg! ps a msg))])
        (sp-expect-lit! sql slen ps a TOK_ON "ON")
        (set-field! st table-name (sp-parse-ident-lit! sql slen ps a "table name"))
        (when (sp-match! sql slen ps a TOK_FOR)
          (sp-expect-lit! sql slen ps a TOK_EACH "EACH")
          (sp-expect-lit! sql slen ps a TOK_ROW "ROW"))
        (when (sp-match! sql slen ps a TOK_WHEN)
          (let ([_we (parse-expr! sql slen ps a)]) (void)))
        (sp-expect-lit! sql slen ps a TOK_BEGIN "BEGIN")
        (var [case-depth : i32 0])
        (var [found-end  : bool #f])
        (while (and (= (field a err) 0) (!= (sp-cur-kind ps) TOK_EOF))
          (cond
            [(= (sp-cur-kind ps) TOK_CASE)
             (set! case-depth (+ case-depth 1))
             (sp-advance! sql slen ps a)]
            [(= (sp-cur-kind ps) TOK_END)
             (if (> case-depth 0)
                 (begin
                   (set! case-depth (- case-depth 1))
                   (sp-advance! sql slen ps a))
                 (begin
                   (sp-advance! sql slen ps a)
                   (set! found-end #t)
                   (break)))]
            [else (sp-advance! sql slen ps a)]))
        (when (and (not found-end) (= (field a err) 0))
          (let ([msg (bytes-lit "expected END at end of trigger")])
            (sp-error-msg! ps a msg)))
        (set-field! st raw-sql (span-trim-sql sql slen stmt-start (sp-cur-start ps)))
        (return (ast-push-stmt! a st)))

      ;; CREATE [UNIQUE] INDEX
      (when (and (not is-temp) (sp-match! sql slen ps a TOK_INDEX))
        (set-field! st kind STMT_CREATE_INDEX)
        (when uniq (set-field! st flags (bitor (field st flags) STMT_FLAG_IS_UNIQUE)))
        (when (sp-match! sql slen ps a TOK_IF)
          (sp-expect-lit! sql slen ps a TOK_NOT "NOT")
          (sp-expect-lit! sql slen ps a TOK_EXISTS "EXISTS")
          (set-field! st flags (bitor (field st flags) STMT_FLAG_IF_NOT_EXISTS)))
        (var [sn : AstSpan (span-null)])
        (set-field! st index-name (sp-parse-schema-ident-lit! sql slen ps a "index name" sn))
        (set-field! st schema-name sn)
        (sp-expect-lit! sql slen ps a TOK_ON "ON")
        (set-field! st table-name (sp-parse-ident-lit! sql slen ps a "table name"))
        (when (sp-match! sql slen ps a TOK_USING)
          (let ([_meth (sp-parse-ident-lit! sql slen ps a "index method")]) (void)))
        (sp-expect-lit! sql slen ps a TOK_LPAREN "'('")
        (var [depth : i32 1])
        (while (and (> depth 0) (!= (sp-cur-kind ps) TOK_EOF) (= (field a err) 0))
          (cond
            [(= (sp-cur-kind ps) TOK_LPAREN) (set! depth (+ depth 1))]
            [(= (sp-cur-kind ps) TOK_RPAREN) (set! depth (- depth 1))]
            [else (void)])
          (sp-advance! sql slen ps a))
        (when (and (= (field a err) 0) (sp-match! sql slen ps a TOK_WITH))
          (sp-expect-lit! sql slen ps a TOK_LPAREN "'(' after WITH")
          (var [wdepth : i32 1])
          (while (and (> wdepth 0) (!= (sp-cur-kind ps) TOK_EOF) (= (field a err) 0))
            (cond
              [(= (sp-cur-kind ps) TOK_LPAREN) (set! wdepth (+ wdepth 1))]
              [(= (sp-cur-kind ps) TOK_RPAREN) (set! wdepth (- wdepth 1))]
              [else (void)])
            (sp-advance! sql slen ps a)))
        (when (and (= (field a err) 0) (sp-match! sql slen ps a TOK_WHERE))
          (let ([_we (parse-expr! sql slen ps a)]) (void)))
        (set-field! st raw-sql (span-trim-sql sql slen stmt-start (sp-cur-start ps)))
        (return (ast-push-stmt! a st)))

      ;; CREATE BRANCH [IF NOT EXISTS] <name> [FROM [SNAPSHOT|BRANCH] <src>] [EXPIRES IN <n> [SECONDS|MINUTES|HOURS|DAYS]]
      (when (and (not is-temp) (not uniq) (sp-cur-is-ident-ci-lit? sql slen ps a "BRANCH"))
        (sp-advance! sql slen ps a)
        (set-field! st kind STMT_CREATE_BRANCH)
        (when (sp-match! sql slen ps a TOK_IF)
          (sp-expect-lit! sql slen ps a TOK_NOT "NOT")
          (sp-expect-lit! sql slen ps a TOK_EXISTS "EXISTS")
          (set-field! st flags (bitor (field st flags) STMT_FLAG_IF_NOT_EXISTS)))
        (let ([wb (bytes-lit "branch name")])
          (set-field! st table-name (sp-parse-ref-name! sql slen ps a wb)))
        (when (and (= (field a err) 0) (sp-match! sql slen ps a TOK_FROM))
          (cond
            [(sp-cur-is-ident-ci-lit? sql slen ps a "SNAPSHOT")
             (sp-advance! sql slen ps a)
             (set-field! st flags (bitor (field st flags) STMT_FLAG_SRC_SNAPSHOT))]
            [(sp-cur-is-ident-ci-lit? sql slen ps a "BRANCH")
             (sp-advance! sql slen ps a)]
            [else (void)])
          (let ([ws (bytes-lit "source branch or snapshot name")])
            (set-field! st rename-to (sp-parse-ref-name! sql slen ps a ws))))
        (when (and (= (field a err) 0) (sp-cur-is-ident-ci-lit? sql slen ps a "EXPIRES"))
          (sp-advance! sql slen ps a)
          (sp-expect-lit! sql slen ps a TOK_IN "IN after EXPIRES")
          (if (= (sp-cur-kind ps) TOK_INT)
              (let ([iv (with-view ([cur (field ps cur)]) (field cur ival))])
                (sp-advance! sql slen ps a)
                (var [mult : i64 1])
                (cond
                  [(or (sp-cur-is-ident-ci-lit? sql slen ps a "SECONDS")
                       (sp-cur-is-ident-ci-lit? sql slen ps a "SECOND"))
                   (sp-advance! sql slen ps a) (set! mult 1)]
                  [(or (sp-cur-is-ident-ci-lit? sql slen ps a "MINUTES")
                       (sp-cur-is-ident-ci-lit? sql slen ps a "MINUTE"))
                   (sp-advance! sql slen ps a) (set! mult 60)]
                  [(or (sp-cur-is-ident-ci-lit? sql slen ps a "HOURS")
                       (sp-cur-is-ident-ci-lit? sql slen ps a "HOUR"))
                   (sp-advance! sql slen ps a) (set! mult 3600)]
                  [(or (sp-cur-is-ident-ci-lit? sql slen ps a "DAYS")
                       (sp-cur-is-ident-ci-lit? sql slen ps a "DAY"))
                   (sp-advance! sql slen ps a) (set! mult 86400)]
                  [else (void)])
                (set-field! st branch-expires-sec (if (> iv 0) (* iv mult) 1)))
              (let ([msg (bytes-lit "expected integer TTL after EXPIRES IN")])
                (sp-error-msg! ps a msg))))
        (set-field! st raw-sql (span-trim-sql sql slen stmt-start (sp-cur-start ps)))
        (return (ast-push-stmt! a st)))

      ;; CREATE SNAPSHOT [IF NOT EXISTS] <name> [FROM [BRANCH] <src>]
      (when (and (not is-temp) (not uniq) (sp-cur-is-ident-ci-lit? sql slen ps a "SNAPSHOT"))
        (sp-advance! sql slen ps a)
        (set-field! st kind STMT_CREATE_SNAPSHOT)
        (when (sp-match! sql slen ps a TOK_IF)
          (sp-expect-lit! sql slen ps a TOK_NOT "NOT")
          (sp-expect-lit! sql slen ps a TOK_EXISTS "EXISTS")
          (set-field! st flags (bitor (field st flags) STMT_FLAG_IF_NOT_EXISTS)))
        (let ([ws (bytes-lit "snapshot name")])
          (set-field! st table-name (sp-parse-ref-name! sql slen ps a ws)))
        (when (and (= (field a err) 0) (sp-match! sql slen ps a TOK_FROM))
          (when (sp-cur-is-ident-ci-lit? sql slen ps a "BRANCH")
            (sp-advance! sql slen ps a))
          (let ([wb (bytes-lit "source branch name")])
            (set-field! st rename-to (sp-parse-ref-name! sql slen ps a wb))))
        (set-field! st raw-sql (span-trim-sql sql slen stmt-start (sp-cur-start ps)))
        (return (ast-push-stmt! a st)))

      ;; CREATE TYPE [IF NOT EXISTS] name AS ENUM ('lbl1', 'lbl2', ...)
      (when (and (not uniq) (not is-temp) (sp-cur-is-ident-ci-lit? sql slen ps a "TYPE"))
        (sp-advance! sql slen ps a)
        (set-field! st kind STMT_CREATE_TYPE)
        (when (sp-match! sql slen ps a TOK_IF)
          (sp-expect-lit! sql slen ps a TOK_NOT "NOT")
          (sp-expect-lit! sql slen ps a TOK_EXISTS "EXISTS")
          (set-field! st flags (bitor (field st flags) STMT_FLAG_IF_NOT_EXISTS)))
        (var [sn : AstSpan (span-null)])
        (set-field! st table-name (sp-parse-schema-ident-lit! sql slen ps a "type name" sn))
        (set-field! st schema-name sn)
        (sp-expect-lit! sql slen ps a TOK_AS "AS")
        (if (sp-cur-is-ident-ci-lit? sql slen ps a "ENUM")
            (sp-advance! sql slen ps a)
            (let ([msg (bytes-lit "expected ENUM after AS in CREATE TYPE")])
              (sp-error-msg! ps a msg)))
        (sp-expect-lit! sql slen ps a TOK_LPAREN "'('")
        (let ([lmark (with-view ([sc (field a scr-spans)]) (vec-len sc))])
          (while (and (= (field a err) 0) (!= (sp-cur-kind ps) TOK_RPAREN))
            (if (= (sp-cur-kind ps) TOK_STRING)
                (let ([lbl (with-view ([cur (field ps cur)]) (span-from-tok cur))])
                  (with-view #:mut ([sc (field a scr-spans)]) (vec-push! sc lbl))
                  (sp-advance! sql slen ps a))
                (let ([msg (bytes-lit "expected string literal enum label")])
                  (sp-error-msg! ps a msg)))
            (when (not (sp-match! sql slen ps a TOK_COMMA)) (break)))
          (var [loff : i32 0])
          (var [llen : i32 0])
          (ast-commit-span-scratch! a lmark loff llen)
          (set-field! st col-names-off loff)
          (set-field! st n-col-names llen))
        (sp-expect-lit! sql slen ps a TOK_RPAREN "')'")
        (set-field! st raw-sql (span-trim-sql sql slen stmt-start (sp-cur-start ps)))
        (return (ast-push-stmt! a st)))

      (let ([msg (bytes-lit "unsupported CREATE statement")])
        (sp-error-msg! ps a msg))
      (return (ast-push-stmt! a st))))

  ;; DROP TABLE / INDEX / TRIGGER / VIEW
  (when (sp-match! sql slen ps a TOK_DROP)
    (cond
      [(sp-match! sql slen ps a TOK_TABLE)
       (set-field! st kind STMT_DROP_TABLE)
       (when (sp-match! sql slen ps a TOK_IF)
         (sp-expect-lit! sql slen ps a TOK_EXISTS "EXISTS")
         (set-field! st flags (bitor (field st flags) STMT_FLAG_IF_EXISTS)))
       (var [sn : AstSpan (span-null)])
       (set-field! st table-name (sp-parse-schema-ident-lit! sql slen ps a "table name" sn))
       (set-field! st schema-name sn)
       (set-field! st raw-sql (span-trim-sql sql slen stmt-start (sp-cur-start ps)))
       (return (ast-push-stmt! a st))]
      [(sp-match! sql slen ps a TOK_INDEX)
       (set-field! st kind STMT_DROP_INDEX)
       (when (sp-match! sql slen ps a TOK_IF)
         (sp-expect-lit! sql slen ps a TOK_EXISTS "EXISTS")
         (set-field! st flags (bitor (field st flags) STMT_FLAG_IF_EXISTS)))
       (var [sn : AstSpan (span-null)])
       (set-field! st index-name (sp-parse-schema-ident-lit! sql slen ps a "index name" sn))
       (set-field! st schema-name sn)
       (set-field! st raw-sql (span-trim-sql sql slen stmt-start (sp-cur-start ps)))
       (return (ast-push-stmt! a st))]
      [(sp-match! sql slen ps a TOK_TRIGGER)
       (set-field! st kind STMT_DROP_TRIGGER)
       (when (sp-match! sql slen ps a TOK_IF)
         (sp-expect-lit! sql slen ps a TOK_EXISTS "EXISTS")
         (set-field! st flags (bitor (field st flags) STMT_FLAG_IF_EXISTS)))
       (var [sn : AstSpan (span-null)])
       (set-field! st index-name (sp-parse-schema-ident-lit! sql slen ps a "trigger name" sn))
       (set-field! st schema-name sn)
       (set-field! st raw-sql (span-trim-sql sql slen stmt-start (sp-cur-start ps)))
       (return (ast-push-stmt! a st))]
      [(sp-match! sql slen ps a TOK_VIEW)
       (set-field! st kind STMT_DROP_VIEW)
       (when (sp-match! sql slen ps a TOK_IF)
         (sp-expect-lit! sql slen ps a TOK_EXISTS "EXISTS")
         (set-field! st flags (bitor (field st flags) STMT_FLAG_IF_EXISTS)))
       (var [sn : AstSpan (span-null)])
       (set-field! st table-name (sp-parse-schema-ident-lit! sql slen ps a "view name" sn))
       (set-field! st schema-name sn)
       (set-field! st raw-sql (span-trim-sql sql slen stmt-start (sp-cur-start ps)))
       (return (ast-push-stmt! a st))]
      [(sp-cur-is-ident-ci-lit? sql slen ps a "BRANCH")
       (sp-advance! sql slen ps a)
       (set-field! st kind STMT_DROP_BRANCH)
       (when (sp-match! sql slen ps a TOK_IF)
         (sp-expect-lit! sql slen ps a TOK_EXISTS "EXISTS")
         (set-field! st flags (bitor (field st flags) STMT_FLAG_IF_EXISTS)))
       (let ([wb (bytes-lit "branch name")])
         (set-field! st table-name (sp-parse-ref-name! sql slen ps a wb)))
       (set-field! st raw-sql (span-trim-sql sql slen stmt-start (sp-cur-start ps)))
       (return (ast-push-stmt! a st))]
      [(sp-cur-is-ident-ci-lit? sql slen ps a "SNAPSHOT")
       (sp-advance! sql slen ps a)
       (set-field! st kind STMT_DROP_SNAPSHOT)
       (when (sp-match! sql slen ps a TOK_IF)
         (sp-expect-lit! sql slen ps a TOK_EXISTS "EXISTS")
         (set-field! st flags (bitor (field st flags) STMT_FLAG_IF_EXISTS)))
       (let ([ws (bytes-lit "snapshot name")])
         (set-field! st table-name (sp-parse-ref-name! sql slen ps a ws)))
       (set-field! st raw-sql (span-trim-sql sql slen stmt-start (sp-cur-start ps)))
       (return (ast-push-stmt! a st))]
      [(sp-cur-is-ident-ci-lit? sql slen ps a "TYPE")
       (sp-advance! sql slen ps a)
       (set-field! st kind STMT_DROP_TYPE)
       (when (sp-match! sql slen ps a TOK_IF)
         (sp-expect-lit! sql slen ps a TOK_EXISTS "EXISTS")
         (set-field! st flags (bitor (field st flags) STMT_FLAG_IF_EXISTS)))
       (var [sn : AstSpan (span-null)])
       (set-field! st table-name (sp-parse-schema-ident-lit! sql slen ps a "type name" sn))
       (set-field! st schema-name sn)
       (cond
         [(sp-cur-is-ident-ci-lit? sql slen ps a "CASCADE")
          (set-field! st flags (bitor (field st flags) STMT_FLAG_CASCADE))
          (sp-advance! sql slen ps a)]
         [(sp-cur-is-ident-ci-lit? sql slen ps a "RESTRICT")
          (sp-advance! sql slen ps a)]
         [else (void)])
       (set-field! st raw-sql (span-trim-sql sql slen stmt-start (sp-cur-start ps)))
       (return (ast-push-stmt! a st))]
      [else
       (let ([msg (bytes-lit "unsupported DROP statement")])
         (sp-error-msg! ps a msg))
       (return (ast-push-stmt! a st))]))

  ;; ALTER TABLE [schema.]tbl (ADD [COLUMN] col_def | ADD [CONSTRAINT ...] ... |
  ;;   DROP [COLUMN] [IF EXISTS] col [RESTRICT|CASCADE] | DROP CONSTRAINT [IF EXISTS] c [RESTRICT|CASCADE] |
  ;;   DROP PRIMARY KEY | ALTER [COLUMN] col (SET DATA TYPE|TYPE|SET DEFAULT|DROP DEFAULT|SET NOT NULL|DROP NOT NULL) |
  ;;   SET STRICT | DROP STRICT | RENAME TO new | RENAME [COLUMN] old TO new)
  (when (sp-match! sql slen ps a TOK_ALTER)
    (when (sp-cur-is-ident-ci-lit? sql slen ps a "TYPE")
      (sp-advance! sql slen ps a)
      (set-field! st kind STMT_ALTER_TYPE)
      (var [sn : AstSpan (span-null)])
      (set-field! st table-name (sp-parse-schema-ident-lit! sql slen ps a "type name" sn))
      (set-field! st schema-name sn)
      (cond
        [(sp-match! sql slen ps a TOK_ADD)
         (if (sp-cur-is-ident-ci-lit? sql slen ps a "VALUE")
             (sp-advance! sql slen ps a)
             (let ([msg (bytes-lit "expected VALUE after ADD in ALTER TYPE")])
               (sp-error-msg! ps a msg)))
         (set-field! st alter-subkind ALTER_TYPE_ADD_VALUE)
         (when (sp-match! sql slen ps a TOK_IF)
           (sp-expect-lit! sql slen ps a TOK_NOT "NOT")
           (sp-expect-lit! sql slen ps a TOK_EXISTS "EXISTS")
           (set-field! st flags (bitor (field st flags) STMT_FLAG_IF_NOT_EXISTS)))
         (if (= (sp-cur-kind ps) TOK_STRING)
             (begin
               (set-field! st alter-old-col (with-view ([cur (field ps cur)]) (span-from-tok cur)))
               (sp-advance! sql slen ps a))
             (let ([msg (bytes-lit "expected string literal enum label")])
               (sp-error-msg! ps a msg)))
         (cond
           [(sp-match! sql slen ps a TOK_BEFORE)
            (set-field! st flags (bitor (field st flags) STMT_FLAG_ENUM_BEFORE))
            (if (= (sp-cur-kind ps) TOK_STRING)
                (begin
                  (set-field! st alter-new-col (with-view ([cur (field ps cur)]) (span-from-tok cur)))
                  (sp-advance! sql slen ps a))
                (let ([msg (bytes-lit "expected string literal after BEFORE")])
                  (sp-error-msg! ps a msg)))]
           [(sp-match! sql slen ps a TOK_AFTER)
            (set-field! st flags (bitor (field st flags) STMT_FLAG_ENUM_AFTER))
            (if (= (sp-cur-kind ps) TOK_STRING)
                (begin
                  (set-field! st alter-new-col (with-view ([cur (field ps cur)]) (span-from-tok cur)))
                  (sp-advance! sql slen ps a))
                (let ([msg (bytes-lit "expected string literal after AFTER")])
                  (sp-error-msg! ps a msg)))]
           [else (void)])]
        [(sp-match! sql slen ps a TOK_RENAME)
         (if (sp-cur-is-ident-ci-lit? sql slen ps a "VALUE")
             (sp-advance! sql slen ps a)
             (let ([msg (bytes-lit "expected VALUE after RENAME in ALTER TYPE")])
               (sp-error-msg! ps a msg)))
         (set-field! st alter-subkind ALTER_TYPE_RENAME_VALUE)
         (if (= (sp-cur-kind ps) TOK_STRING)
             (begin
               (set-field! st alter-old-col (with-view ([cur (field ps cur)]) (span-from-tok cur)))
               (sp-advance! sql slen ps a))
             (let ([msg (bytes-lit "expected string literal enum label")])
               (sp-error-msg! ps a msg)))
         (sp-expect-lit! sql slen ps a TOK_TO "TO")
         (if (= (sp-cur-kind ps) TOK_STRING)
             (begin
               (set-field! st alter-new-col (with-view ([cur (field ps cur)]) (span-from-tok cur)))
               (sp-advance! sql slen ps a))
             (let ([msg (bytes-lit "expected string literal enum label after TO")])
               (sp-error-msg! ps a msg)))]
        [else
         (let ([msg (bytes-lit "expected ADD VALUE or RENAME VALUE in ALTER TYPE")])
           (sp-error-msg! ps a msg))])
      (set-field! st raw-sql (span-trim-sql sql slen stmt-start (sp-cur-start ps)))
      (return (ast-push-stmt! a st)))
    (sp-expect-lit! sql slen ps a TOK_TABLE "TABLE")
    (var [sn : AstSpan (span-null)])
    (set-field! st table-name (sp-parse-schema-ident-lit! sql slen ps a "table name" sn))
    (set-field! st schema-name sn)
    (when (sp-match! sql slen ps a TOK_ADD)
      (if (and (!= (sp-cur-kind ps) TOK_COLUMN)
               (or (= (sp-cur-kind ps) TOK_CONSTRAINT)
                   (= (sp-cur-kind ps) TOK_CHECK)
                   (= (sp-cur-kind ps) TOK_UNIQUE)
                   (= (sp-cur-kind ps) TOK_FOREIGN)
                   (= (sp-cur-kind ps) TOK_PRIMARY)))
          (begin
            (set-field! st kind STMT_ALTER_ADD_CONSTRAINT)
            (let ([cs (sp-cur-start ps)])
              (var [end : u64 cs])
              (while (and (!= (sp-cur-kind ps) TOK_SEMI)
                          (!= (sp-cur-kind ps) TOK_EOF)
                          (= (field a err) 0))
                (set! end (sp-cur-end ps))
                (sp-advance! sql slen ps a))
              (set-field! st alter-col-sql (span-trim-sql sql slen cs end)))
            (set-field! st raw-sql (span-trim-sql sql slen stmt-start (sp-cur-start ps)))
            (return (ast-push-stmt! a st)))
          (begin
            (set-field! st kind STMT_ALTER_ADD_COL)
            (let ([_c (sp-match! sql slen ps a TOK_COLUMN)]) (void))
            (let ([cs (sp-cur-start ps)])
              (var [end : u64 cs])
              (while (and (!= (sp-cur-kind ps) TOK_SEMI)
                          (!= (sp-cur-kind ps) TOK_EOF)
                          (= (field a err) 0))
                (set! end (sp-cur-end ps))
                (sp-advance! sql slen ps a))
              (set-field! st alter-col-sql (span-trim-sql sql slen cs end)))
            (set-field! st raw-sql (span-trim-sql sql slen stmt-start (sp-cur-start ps)))
            (return (ast-push-stmt! a st)))))
    (when (sp-match! sql slen ps a TOK_DROP)
      (cond
        [(sp-match! sql slen ps a TOK_CONSTRAINT)
         (set-field! st kind STMT_ALTER_DROP_CONSTRAINT)
         (when (sp-match! sql slen ps a TOK_IF)
           (sp-expect-lit! sql slen ps a TOK_EXISTS "EXISTS")
           (set-field! st flags (bitor (field st flags) STMT_FLAG_IF_EXISTS)))
         (set-field! st alter-old-col (sp-parse-ident-lit! sql slen ps a "constraint name"))
         (cond
           [(sp-cur-is-ident-ci-lit? sql slen ps a "CASCADE")
            (set-field! st flags (bitor (field st flags) STMT_FLAG_CASCADE))
            (sp-advance! sql slen ps a)]
           [(sp-cur-is-ident-ci-lit? sql slen ps a "RESTRICT")
            (sp-advance! sql slen ps a)]
           [else (void)])
         (set-field! st raw-sql (span-trim-sql sql slen stmt-start (sp-cur-start ps)))
         (return (ast-push-stmt! a st))]
        [(sp-match! sql slen ps a TOK_PRIMARY)
         (sp-expect-lit! sql slen ps a TOK_KEY "KEY")
         (set-field! st kind STMT_ALTER_DROP_CONSTRAINT)
         (set-field! st alter-subkind ALTER_DROP_PRIMARY_KEY)
         (cond
           [(sp-cur-is-ident-ci-lit? sql slen ps a "CASCADE")
            (set-field! st flags (bitor (field st flags) STMT_FLAG_CASCADE))
            (sp-advance! sql slen ps a)]
           [(sp-cur-is-ident-ci-lit? sql slen ps a "RESTRICT")
            (sp-advance! sql slen ps a)]
           [else (void)])
         (set-field! st raw-sql (span-trim-sql sql slen stmt-start (sp-cur-start ps)))
         (return (ast-push-stmt! a st))]
        [(and (sp-cur-is-ident-ci-lit? sql slen ps a "STRICT")
              (let ([pk (sp-peek-kind! sql slen ps a)])
                (or (= pk TOK_SEMI) (= pk TOK_EOF))))
         (sp-advance! sql slen ps a)
         (set-field! st kind STMT_ALTER_TABLE_OPT)
         (set-field! st alter-subkind ALTER_OPT_DROP_STRICT)
         (set-field! st raw-sql (span-trim-sql sql slen stmt-start (sp-cur-start ps)))
         (return (ast-push-stmt! a st))]
        [else
         (when (and (= (sp-cur-kind ps) TOK_COLUMN)
                    (!= (sp-peek-kind! sql slen ps a) TOK_SEMI)
                    (!= (sp-peek-kind! sql slen ps a) TOK_EOF))
           (sp-advance! sql slen ps a))
         (set-field! st kind STMT_ALTER_DROP_COL)
         (when (sp-match! sql slen ps a TOK_IF)
           (sp-expect-lit! sql slen ps a TOK_EXISTS "EXISTS")
           (set-field! st flags (bitor (field st flags) STMT_FLAG_IF_EXISTS)))
         (set-field! st alter-old-col (sp-parse-ident-lit! sql slen ps a "column name"))
         (cond
           [(sp-cur-is-ident-ci-lit? sql slen ps a "CASCADE")
            (set-field! st flags (bitor (field st flags) STMT_FLAG_CASCADE))
            (sp-advance! sql slen ps a)]
           [(sp-cur-is-ident-ci-lit? sql slen ps a "RESTRICT")
            (sp-advance! sql slen ps a)]
           [else (void)])
         (set-field! st raw-sql (span-trim-sql sql slen stmt-start (sp-cur-start ps)))
         (return (ast-push-stmt! a st))]))
    (when (sp-match! sql slen ps a TOK_ALTER)
      (let ([_c (sp-match! sql slen ps a TOK_COLUMN)]) (void))
      (set-field! st kind STMT_ALTER_COL)
      (set-field! st alter-old-col (sp-parse-ident-lit! sql slen ps a "column name"))
      (cond
        [(sp-match! sql slen ps a TOK_SET)
         (cond
           [(sp-match! sql slen ps a TOK_NOT)
            (sp-expect-lit! sql slen ps a TOK_NULL "NULL")
            (set-field! st alter-subkind ALTER_COL_SET_NOT_NULL)]
           [(sp-match! sql slen ps a TOK_DEFAULT)
            (set-field! st alter-subkind ALTER_COL_SET_DEFAULT)
            (let ([ds (sp-cur-start ps)])
              (set-field! st alter-expr (parse-expr! sql slen ps a))
              (set-field! st alter-col-sql (span-trim-sql sql slen ds (sp-cur-start ps))))]
           [(sp-cur-is-ident-ci-lit? sql slen ps a "DATA")
            (sp-advance! sql slen ps a)
            (if (sp-cur-is-ident-ci-lit? sql slen ps a "TYPE")
                (begin
                  (sp-advance! sql slen ps a)
                  (set-field! st alter-subkind ALTER_COL_SET_TYPE)
                  (let ([ts (sp-cur-start ps)])
                    (var [end : u64 ts])
                    (while (and (!= (sp-cur-kind ps) TOK_USING)
                                (!= (sp-cur-kind ps) TOK_SEMI)
                                (!= (sp-cur-kind ps) TOK_EOF)
                                (= (field a err) 0))
                      (set! end (sp-cur-end ps))
                      (sp-advance! sql slen ps a))
                    (set-field! st alter-col-sql (span-trim-sql sql slen ts end)))
                  (when (sp-match! sql slen ps a TOK_USING)
                    (set-field! st alter-expr (parse-expr! sql slen ps a))))
                (let ([msg (bytes-lit "expected TYPE after SET DATA")])
                  (sp-error-msg! ps a msg)))]
           [else
            (let ([msg (bytes-lit "expected DATA TYPE, DEFAULT, or NOT NULL after SET")])
              (sp-error-msg! ps a msg))])]
        [(sp-match! sql slen ps a TOK_DROP)
         (cond
           [(sp-match! sql slen ps a TOK_NOT)
            (sp-expect-lit! sql slen ps a TOK_NULL "NULL")
            (set-field! st alter-subkind ALTER_COL_DROP_NOT_NULL)]
           [(sp-match! sql slen ps a TOK_DEFAULT)
            (set-field! st alter-subkind ALTER_COL_DROP_DEFAULT)]
           [else
            (let ([msg (bytes-lit "expected DEFAULT or NOT NULL after DROP")])
              (sp-error-msg! ps a msg))])]
        [(sp-cur-is-ident-ci-lit? sql slen ps a "TYPE")
         (sp-advance! sql slen ps a)
         (set-field! st alter-subkind ALTER_COL_SET_TYPE)
         (let ([ts (sp-cur-start ps)])
           (var [end : u64 ts])
           (while (and (!= (sp-cur-kind ps) TOK_USING)
                       (!= (sp-cur-kind ps) TOK_SEMI)
                       (!= (sp-cur-kind ps) TOK_EOF)
                       (= (field a err) 0))
             (set! end (sp-cur-end ps))
             (sp-advance! sql slen ps a))
           (set-field! st alter-col-sql (span-trim-sql sql slen ts end)))
         (when (sp-match! sql slen ps a TOK_USING)
           (set-field! st alter-expr (parse-expr! sql slen ps a)))]
        [else
         (let ([msg (bytes-lit "expected TYPE, SET, or DROP after ALTER COLUMN")])
           (sp-error-msg! ps a msg))])
      (set-field! st raw-sql (span-trim-sql sql slen stmt-start (sp-cur-start ps)))
      (return (ast-push-stmt! a st)))
    (when (sp-match! sql slen ps a TOK_SET)
      (if (sp-cur-is-ident-ci-lit? sql slen ps a "STRICT")
          (begin
            (sp-advance! sql slen ps a)
            (set-field! st kind STMT_ALTER_TABLE_OPT)
            (set-field! st alter-subkind ALTER_OPT_SET_STRICT)
            (set-field! st raw-sql (span-trim-sql sql slen stmt-start (sp-cur-start ps)))
            (return (ast-push-stmt! a st)))
          (let ([msg (bytes-lit "expected STRICT after ALTER TABLE ... SET")])
            (sp-error-msg! ps a msg)
            (return (ast-push-stmt! a st)))))
    (when (sp-match! sql slen ps a TOK_RENAME)
      (if (sp-match! sql slen ps a TOK_TO)
          (begin
            (set-field! st kind STMT_ALTER_RENAME_TABLE)
            (set-field! st rename-to (sp-parse-ident-lit! sql slen ps a "new table name"))
            (set-field! st raw-sql (span-trim-sql sql slen stmt-start (sp-cur-start ps)))
            (return (ast-push-stmt! a st)))
          (begin
            (when (and (= (sp-cur-kind ps) TOK_COLUMN)
                       (!= (sp-peek-kind! sql slen ps a) TOK_TO))
              (sp-advance! sql slen ps a))
            (set-field! st kind STMT_ALTER_RENAME_COL)
            (set-field! st alter-old-col (sp-parse-ident-lit! sql slen ps a "column name"))
            (sp-expect-lit! sql slen ps a TOK_TO "TO")
            (set-field! st alter-new-col (sp-parse-ident-lit! sql slen ps a "new column name"))
            (set-field! st raw-sql (span-trim-sql sql slen stmt-start (sp-cur-start ps)))
            (return (ast-push-stmt! a st)))))
    (let ([msg (bytes-lit "expected ADD, DROP, ALTER, SET, or RENAME after ALTER TABLE")])
      (sp-error-msg! ps a msg))
    (return (ast-push-stmt! a st)))

  ;; INSERT [OR REPLACE|IGNORE|ABORT] / REPLACE INTO ...
  (when (or (sp-match! sql slen ps a TOK_INSERT) (= (sp-cur-kind ps) TOK_REPLACE))
    (set-field! st kind STMT_INSERT)
    (if (= (sp-cur-kind ps) TOK_REPLACE)
        (begin
          (set-field! st conflict CONFLICT_REPLACE)
          (sp-advance! sql slen ps a))
        (when (sp-match! sql slen ps a TOK_OR)
          (cond
            [(sp-match! sql slen ps a TOK_REPLACE) (set-field! st conflict CONFLICT_REPLACE)]
            [(sp-match! sql slen ps a TOK_IGNORE)  (set-field! st conflict CONFLICT_IGNORE)]
            [(sp-match! sql slen ps a TOK_ABORT)   (set-field! st conflict CONFLICT_ABORT)]
            [else
             (let ([msg (bytes-lit "expected REPLACE, IGNORE, or ABORT after OR")])
               (sp-error-msg! ps a msg))])))
    (sp-expect-lit! sql slen ps a TOK_INTO "INTO")
    (var [sn : AstSpan (span-null)])
    (set-field! st table-name (sp-parse-schema-ident-lit! sql slen ps a "table name" sn))
    (set-field! st schema-name sn)
    (when (sp-match! sql slen ps a TOK_LPAREN)
      (let ([cmark (with-view ([sc (field a scr-spans)]) (vec-len sc))])
        (while (= (field a err) 0)
          (let ([cn (sp-parse-ident-lit! sql slen ps a "column name")])
            (with-view #:mut ([sc (field a scr-spans)]) (vec-push! sc cn)))
          (when (not (sp-match! sql slen ps a TOK_COMMA)) (break)))
        (var [coff : i32 0])
        (var [clen : i32 0])
        (ast-commit-span-scratch! a cmark coff clen)
        (set-field! st col-names-off coff)
        (set-field! st n-col-names clen))
      (sp-expect-lit! sql slen ps a TOK_RPAREN "')'"))
    (cond
      [(sp-match! sql slen ps a TOK_DEFAULT)
       (sp-expect-lit! sql slen ps a TOK_VALUES "VALUES")
       (set-field! st flags (bitor (field st flags) STMT_FLAG_DEFAULT_VALUES))]
      [(sp-match! sql slen ps a TOK_VALUES)
       (let ([rmark (with-view ([sc (field a scr-row-spans)]) (vec-len sc))])
         (while (= (field a err) 0)
           (sp-expect-lit! sql slen ps a TOK_LPAREN "'(' in VALUES")
           (let ([emark (with-view ([sc (field a scr-i32)]) (vec-len sc))])
             (while (= (field a err) 0)
               (let ([ex (parse-expr! sql slen ps a)])
                 (with-view #:mut ([sc (field a scr-i32)]) (vec-push! sc ex)))
               (when (not (sp-match! sql slen ps a TOK_COMMA)) (break)))
             (sp-expect-lit! sql slen ps a TOK_RPAREN "')'")
             (var [eoff : i32 0])
             (var [elen : i32 0])
             (ast-commit-i32-scratch! a emark eoff elen)
             (with-view #:mut ([sc (field a scr-row-spans)])
               (vec-push! sc (AstRowSpan eoff elen))))
           (when (not (sp-match! sql slen ps a TOK_COMMA)) (break)))
         (var [roff : i32 0])
         (var [rlen : i32 0])
         (ast-commit-row-spans-scratch! a rmark roff rlen)
         (set-field! st ins-rows-off roff)
         (set-field! st n-ins-rows rlen))]
      [(or (= (sp-cur-kind ps) TOK_SELECT) (= (sp-cur-kind ps) TOK_WITH))
       (set-field! st insert-select (parse-select-stmt! sql slen ps a))]
      [else
       (let ([msg (bytes-lit "expected VALUES or SELECT in INSERT")])
         (sp-error-msg! ps a msg))])

    ;; Optional UPSERT clause(s)
    (let ([umark (with-view ([sc (field a scr-upserts)]) (vec-len sc))])
      (while (and (= (field a err) 0)
                  (= (sp-cur-kind ps) TOK_ON)
                  (= (sp-peek-kind! sql slen ps a) TOK_CONFLICT))
        (sp-advance! sql slen ps a)
        (sp-advance! sql slen ps a)
        (var [uc : AstUpsert (ast-upsert-empty)])
        (when (sp-match! sql slen ps a TOK_LPAREN)
          (let ([tmark (with-view ([sc (field a scr-spans)]) (vec-len sc))])
            (while (and (= (field a err) 0)
                        (!= (sp-cur-kind ps) TOK_RPAREN)
                        (!= (sp-cur-kind ps) TOK_EOF))
              (let ([cn (sp-parse-ident-lit! sql slen ps a "conflict column")])
                (with-view #:mut ([sc (field a scr-spans)]) (vec-push! sc cn)))
              (when (sp-match! sql slen ps a TOK_COLLATE)
                (var [dummy : AstSpan (span-null)])
                (let ([_c (sp-parse-collation-name! sql slen ps a dummy)]) (void)))
              (if (sp-match! sql slen ps a TOK_ASC)
                  (void)
                  (let ([_d (sp-match! sql slen ps a TOK_DESC)]) (void)))
              (when (not (sp-match! sql slen ps a TOK_COMMA)) (break)))
            (var [toff : i32 0])
            (var [tlen : i32 0])
            (ast-commit-span-scratch! a tmark toff tlen)
            (set-field! uc target-off toff)
            (set-field! uc n-target tlen))
          (sp-expect-lit! sql slen ps a TOK_RPAREN "')'")
          (when (sp-match! sql slen ps a TOK_WHERE)
            (set-field! uc target-where (parse-expr! sql slen ps a))))
        (sp-expect-lit! sql slen ps a TOK_DO "DO")
        (cond
          [(sp-match! sql slen ps a TOK_NOTHING)
           (set-field! uc do-nothing 1)]
          [(sp-match! sql slen ps a TOK_UPDATE)
           (set-field! uc do-nothing 0)
           (sp-expect-lit! sql slen ps a TOK_SET "SET")
           (let ([smark (with-view ([sc (field a scr-spans)]) (vec-len sc))]
                 [emark (with-view ([sc (field a scr-i32)])   (vec-len sc))])
             (while (= (field a err) 0)
               (let ([cn (sp-parse-ident-lit! sql slen ps a "column name")])
                 (sp-expect-lit! sql slen ps a TOK_EQ "'='")
                 (let ([ex (parse-expr! sql slen ps a)])
                   (with-view #:mut ([sc (field a scr-spans)]) (vec-push! sc cn))
                   (with-view #:mut ([sc (field a scr-i32)])   (vec-push! sc ex))))
               (when (not (sp-match! sql slen ps a TOK_COMMA)) (break)))
             (var [scoff : i32 0]) (var [sclen : i32 0])
             (var [seoff : i32 0]) (var [selen : i32 0])
             (ast-commit-span-scratch! a smark scoff sclen)
             (ast-commit-i32-scratch!  a emark seoff selen)
             (set-field! uc set-cols-off scoff)
             (set-field! uc set-exprs-off seoff)
             (set-field! uc n-sets sclen))
           (when (sp-match! sql slen ps a TOK_WHERE)
             (set-field! uc update-where (parse-expr! sql slen ps a)))]
          [else
           (let ([msg (bytes-lit "expected NOTHING or UPDATE after DO")])
             (sp-error-msg! ps a msg))])
        (with-view #:mut ([sc (field a scr-upserts)]) (vec-push! sc uc)))
      (var [uoff : i32 0])
      (var [ulen : i32 0])
      (ast-commit-upserts-scratch! a umark uoff ulen)
      (set-field! st upserts-off uoff)
      (set-field! st n-upserts ulen))
    (parse-returning-clause! sql slen ps a st)
    (set-field! st raw-sql (span-trim-sql sql slen stmt-start (sp-cur-start ps)))
    (return (ast-push-stmt! a st)))

  ;; UPDATE [OR IGNORE|REPLACE|ABORT] tbl SET ... [WHERE ...] [RETURNING ...]
  (when (sp-match! sql slen ps a TOK_UPDATE)
    (set-field! st kind STMT_UPDATE)
    (when (sp-match! sql slen ps a TOK_OR)
      (cond
        [(sp-match! sql slen ps a TOK_IGNORE)  (set-field! st conflict CONFLICT_IGNORE)]
        [(sp-match! sql slen ps a TOK_REPLACE) (set-field! st conflict CONFLICT_REPLACE)]
        [(sp-match! sql slen ps a TOK_ABORT)   (set-field! st conflict CONFLICT_ABORT)]
        [else
         (let ([msg (bytes-lit "expected IGNORE, REPLACE, or ABORT")])
           (sp-error-msg! ps a msg))]))
    (var [sn : AstSpan (span-null)])
    (set-field! st table-name (sp-parse-schema-ident-lit! sql slen ps a "table name" sn))
    (set-field! st schema-name sn)
    (if (sp-match! sql slen ps a TOK_INDEXED)
        (begin
          (sp-expect-lit! sql slen ps a TOK_BY "BY after INDEXED")
          (let ([_in (sp-parse-ident-lit! sql slen ps a "index name")]) (void)))
        (when (and (= (sp-cur-kind ps) TOK_NOT)
                   (= (sp-peek-kind! sql slen ps a) TOK_INDEXED))
          (sp-advance! sql slen ps a)
          (sp-advance! sql slen ps a)))
    (sp-expect-lit! sql slen ps a TOK_SET "SET")
    (let ([smark (with-view ([sc (field a scr-spans)]) (vec-len sc))]
          [emark (with-view ([sc (field a scr-i32)])   (vec-len sc))])
      (while (= (field a err) 0)
        (let ([cn (sp-parse-ident-lit! sql slen ps a "column name")])
          (sp-expect-lit! sql slen ps a TOK_EQ "'='")
          (let ([ex (parse-expr! sql slen ps a)])
            (with-view #:mut ([sc (field a scr-spans)]) (vec-push! sc cn))
            (with-view #:mut ([sc (field a scr-i32)])   (vec-push! sc ex))))
        (when (not (sp-match! sql slen ps a TOK_COMMA)) (break)))
      (var [scoff : i32 0]) (var [sclen : i32 0])
      (var [seoff : i32 0]) (var [selen : i32 0])
      (ast-commit-span-scratch! a smark scoff sclen)
      (ast-commit-i32-scratch!  a emark seoff selen)
      (set-field! st set-cols-off scoff)
      (set-field! st set-exprs-off seoff)
      (set-field! st n-sets sclen))
    (when (sp-match! sql slen ps a TOK_WHERE)
      (set-field! st where-expr (parse-expr! sql slen ps a)))
    (parse-returning-clause! sql slen ps a st)
    (set-field! st raw-sql (span-trim-sql sql slen stmt-start (sp-cur-start ps)))
    (return (ast-push-stmt! a st)))

  ;; DELETE FROM [schema.]tbl [WHERE ...] [RETURNING ...]
  (when (sp-match! sql slen ps a TOK_DELETE)
    (set-field! st kind STMT_DELETE)
    (sp-expect-lit! sql slen ps a TOK_FROM "FROM")
    (var [sn : AstSpan (span-null)])
    (set-field! st table-name (sp-parse-schema-ident-lit! sql slen ps a "table name" sn))
    (set-field! st schema-name sn)
    (if (sp-match! sql slen ps a TOK_INDEXED)
        (begin
          (sp-expect-lit! sql slen ps a TOK_BY "BY after INDEXED")
          (let ([_in (sp-parse-ident-lit! sql slen ps a "index name")]) (void)))
        (when (and (= (sp-cur-kind ps) TOK_NOT)
                   (= (sp-peek-kind! sql slen ps a) TOK_INDEXED))
          (sp-advance! sql slen ps a)
          (sp-advance! sql slen ps a)))
    (when (sp-match! sql slen ps a TOK_WHERE)
      (set-field! st where-expr (parse-expr! sql slen ps a)))
    (parse-returning-clause! sql slen ps a st)
    (set-field! st raw-sql (span-trim-sql sql slen stmt-start (sp-cur-start ps)))
    (return (ast-push-stmt! a st)))

  ;; USE BRANCH <name>
  (when (sp-cur-is-ident-ci-lit? sql slen ps a "USE")
    (sp-advance! sql slen ps a)
    (if (sp-cur-is-ident-ci-lit? sql slen ps a "BRANCH")
        (begin
          (sp-advance! sql slen ps a)
          (set-field! st kind STMT_USE_BRANCH)
          (let ([wb (bytes-lit "branch name")])
            (set-field! st table-name (sp-parse-ref-name! sql slen ps a wb)))
          (set-field! st raw-sql (span-trim-sql sql slen stmt-start (sp-cur-start ps)))
          (return (ast-push-stmt! a st)))
        (let ([msg (bytes-lit "expected BRANCH after USE")])
          (sp-error-msg! ps a msg)
          (return (ast-push-stmt! a st)))))

  ;; RESET BRANCH [<target>] TO [SNAPSHOT|BRANCH] <src>
  (when (sp-cur-is-ident-ci-lit? sql slen ps a "RESET")
    (sp-advance! sql slen ps a)
    (if (sp-cur-is-ident-ci-lit? sql slen ps a "BRANCH")
        (begin
          (sp-advance! sql slen ps a)
          (set-field! st kind STMT_RESET_BRANCH)
          (when (!= (sp-cur-kind ps) TOK_TO)
            (let ([wt (bytes-lit "target branch name")])
              (set-field! st table-name (sp-parse-ref-name! sql slen ps a wt))))
          (sp-expect-lit! sql slen ps a TOK_TO "TO")
          (when (= (field a err) 0)
            (cond
              [(sp-cur-is-ident-ci-lit? sql slen ps a "SNAPSHOT")
               (sp-advance! sql slen ps a)
               (set-field! st flags (bitor (field st flags) STMT_FLAG_SRC_SNAPSHOT))]
              [(sp-cur-is-ident-ci-lit? sql slen ps a "BRANCH")
               (sp-advance! sql slen ps a)]
              [else (void)])
            (let ([ws (bytes-lit "source branch or snapshot name")])
              (set-field! st rename-to (sp-parse-ref-name! sql slen ps a ws))))
          (set-field! st raw-sql (span-trim-sql sql slen stmt-start (sp-cur-start ps)))
          (return (ast-push-stmt! a st)))
        (let ([msg (bytes-lit "expected BRANCH after RESET")])
          (sp-error-msg! ps a msg)
          (return (ast-push-stmt! a st)))))

  ;; PROMOTE BRANCH <src> [TO <target>] [FORCE]
  (when (sp-cur-is-ident-ci-lit? sql slen ps a "PROMOTE")
    (sp-advance! sql slen ps a)
    (if (sp-cur-is-ident-ci-lit? sql slen ps a "BRANCH")
        (begin
          (sp-advance! sql slen ps a)
          (set-field! st kind STMT_PROMOTE_BRANCH)
          (let ([ws (bytes-lit "source branch name")])
            (set-field! st table-name (sp-parse-ref-name! sql slen ps a ws)))
          (when (and (= (field a err) 0) (sp-match! sql slen ps a TOK_TO))
            (let ([wt (bytes-lit "target branch name")])
              (set-field! st rename-to (sp-parse-ref-name! sql slen ps a wt))))
          (when (and (= (field a err) 0) (sp-cur-is-ident-ci-lit? sql slen ps a "FORCE"))
            (sp-advance! sql slen ps a)
            (set-field! st flags (bitor (field st flags) STMT_FLAG_FORCE)))
          (set-field! st raw-sql (span-trim-sql sql slen stmt-start (sp-cur-start ps)))
          (return (ast-push-stmt! a st)))
        (let ([msg (bytes-lit "expected BRANCH after PROMOTE")])
          (sp-error-msg! ps a msg)
          (return (ast-push-stmt! a st)))))

  ;; MERGE BRANCH <src> [INTO <target>] [ON CONFLICT ABORT|OURS|THEIRS]
  (when (sp-cur-is-ident-ci-lit? sql slen ps a "MERGE")
    (sp-advance! sql slen ps a)
    (if (sp-cur-is-ident-ci-lit? sql slen ps a "BRANCH")
        (begin
          (sp-advance! sql slen ps a)
          (set-field! st kind STMT_MERGE_BRANCH)
          (set-field! st conflict MERGE_CONFLICT_ABORT)
          (let ([ws (bytes-lit "source branch name")])
            (set-field! st table-name (sp-parse-ref-name! sql slen ps a ws)))
          (when (and (= (field a err) 0) (sp-match! sql slen ps a TOK_INTO))
            (let ([wt (bytes-lit "target branch name")])
              (set-field! st rename-to (sp-parse-ref-name! sql slen ps a wt))))
          (when (and (= (field a err) 0) (sp-match! sql slen ps a TOK_ON))
            (sp-expect-lit! sql slen ps a TOK_CONFLICT "CONFLICT after ON")
            (when (= (field a err) 0)
              (cond
                [(sp-match! sql slen ps a TOK_ABORT)
                 (set-field! st conflict MERGE_CONFLICT_ABORT)]
                [(sp-cur-is-ident-ci-lit? sql slen ps a "OURS")
                 (sp-advance! sql slen ps a)
                 (set-field! st conflict MERGE_CONFLICT_OURS)]
                [(sp-cur-is-ident-ci-lit? sql slen ps a "THEIRS")
                 (sp-advance! sql slen ps a)
                 (set-field! st conflict MERGE_CONFLICT_THEIRS)]
                [else
                 (let ([msg (bytes-lit "expected ABORT, OURS, or THEIRS after ON CONFLICT")])
                   (sp-error-msg! ps a msg))])))
          (set-field! st raw-sql (span-trim-sql sql slen stmt-start (sp-cur-start ps)))
          (return (ast-push-stmt! a st)))
        (let ([msg (bytes-lit "expected BRANCH after MERGE")])
          (sp-error-msg! ps a msg)
          (return (ast-push-stmt! a st)))))

  (let ([pfx (bytes-lit "syntax error")])
    (sp-error-near! sql slen ps a pfx))
  (ast-push-stmt! a st))

;; ============================================================================
;; Top-Level Statement, Select & Expression Parse Drivers
;; ============================================================================

;; Parse one SQL statement starting at `start-off`, skipping leading semicolons.
;; Returns root stmt index (>= 0), or -1 if empty/EOF (sets `out-eof = 1`).
(define-fn (sql-parse-stmt! [sql : (Ref (Slice u8 slen))] [slen : u64]
                            [start-off : u64] [a : (Mut SqlAstArena)]
                            [out-eof : (Mut i32)]
                            [out-stmt-start : (Mut u64)]
                            [out-stmt-end : (Mut u64)]
                            [out-next-off : (Mut u64)]) -> i32
  (sql-ast-arena-reset! a)
  (mut-set! out-eof 0)
  (mut-set! out-stmt-start (min start-off slen))
  (mut-set! out-stmt-end (min start-off slen))
  (mut-set! out-next-off slen)
  (var [ps : SafeParserState (sp-new start-off)])
  (sp-init! sql slen start-off ps a)
  (while (= (sp-cur-kind ps) TOK_SEMI)
    (sp-advance! sql slen ps a))
  (when (= (sp-cur-kind ps) TOK_EOF)
    (mut-set! out-eof 1)
    (mut-set! out-next-off slen)
    (return -1))
  (let* ([s0   (sp-cur-start ps)]
         [root (parse-one-stmt! sql slen ps a s0)])
    (when (and (= (field a err) 0)
               (!= (sp-cur-kind ps) TOK_SEMI)
               (!= (sp-cur-kind ps) TOK_EOF))
      (let ([pfx (bytes-lit "syntax error")])
        (sp-error-near! sql slen ps a pfx)))
    (let ([e0 (sp-cur-start ps)])
      (mut-set! out-stmt-start s0)
      (mut-set! out-stmt-end e0)
      (if (= (sp-cur-kind ps) TOK_SEMI)
          (mut-set! out-next-off (min (sp-cur-end ps) slen))
          (mut-set! out-next-off (min e0 slen))))
    root))

;; Parse a standalone SELECT statement (used for views).
(define-fn (sql-parse-select! [sql : (Ref (Slice u8 slen))] [slen : u64]
                              [a : (Mut SqlAstArena)]) -> i32
  (sql-ast-arena-reset! a)
  (var [ps : SafeParserState (sp-new 0)])
  (sp-init! sql slen 0 ps a)
  (parse-select-stmt! sql slen ps a))

;; Parse a standalone expression (used for CHECK constraints & trigger WHEN).
(define-fn (sql-parse-expr! [sql : (Ref (Slice u8 slen))] [slen : u64]
                            [a : (Mut SqlAstArena)]) -> i32
  (sql-ast-arena-reset! a)
  (var [ps : SafeParserState (sp-new 0)])
  (sp-init! sql slen 0 ps a)
  (parse-expr! sql slen ps a))
