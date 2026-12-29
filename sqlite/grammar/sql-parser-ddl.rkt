#lang bedrock

;; 0-Unsafe, Z3-Verified SQL DDL Schema Parsers & Semantic Validators
;; (`sqlite/sql-parser-ddl.rkt`).
;;
;; Implements all 4 schema parsers previously in `sqlite/engine/parser.brk`:
;;   - `sql-parse-table-schema!`   (CREATE TABLE + columns + FKs + CHECK + GENERATED + STRICT + WITHOUT ROWID)
;;   - `sql-parse-index-schema!`   (CREATE [UNIQUE] INDEX)
;;   - `sql-parse-trigger-schema!` (CREATE [TEMP] TRIGGER + body validation)
;;   - `sql-parse-view-schema!`    (CREATE [TEMP] VIEW + parameter rejection)
;;
;; ZERO unsafe code, ZERO raw pointers, 100% freestanding & WASM-compatible.

(require bedrock/std/vec
         bedrock/std/bytes-sugar
         "../common/bytes.rkt"
         "sql-lexer-safe.rkt"
         "sql-parser-ast.rkt"
         "sql-parser.rkt")

(provide
  compute-affinity-span
  sql-parse-table-schema!
  sql-parse-index-schema!
  sql-parse-trigger-schema!
  sql-parse-view-schema!)

;; ============================================================================
;; SQLite Type Affinity & Constant Default / Generated Column Validators
;; ============================================================================

(define-fn (compute-rich-type-span [sql : (Ref (Slice u8 slen))] [slen : u64]
                                   [slab : (Ref Bytes)] [tname : AstSpan]) -> u8
  (when (or (span-is-null? tname) (= (field tname len) 0))
    (return RICH_NONE))
  (let ([k-bool  (bytes-lit "BOOL")]
        [k-boole (bytes-lit "BOOLEAN")]
        [k-uuid  (bytes-lit "UUID")]
        [k-json  (bytes-lit "JSON")]
        [k-jsonb (bytes-lit "JSONB")]
        [k-array (bytes-lit "ARRAY")])
    (cond
      [(or (span-ci-eq-bytes? sql slen slab tname k-bool)
           (span-ci-eq-bytes? sql slen slab tname k-boole)) RICH_BOOL]
      [(span-ci-eq-bytes? sql slen slab tname k-uuid)  RICH_UUID]
      [(span-ci-eq-bytes? sql slen slab tname k-json)  RICH_JSON]
      [(span-ci-eq-bytes? sql slen slab tname k-jsonb) RICH_JSONB]
      [(span-ci-eq-bytes? sql slen slab tname k-array) RICH_ARRAY]
      [else RICH_NONE])))

(define-fn (compute-elem-rich-type-span [sql : (Ref (Slice u8 slen))] [slen : u64]
                                        [slab : (Ref Bytes)] [base : AstSpan]) -> u8
  (when (or (span-is-null? base) (= (field base len) 0))
    (return ELEM_ANY))
  (let ([rt (compute-rich-type-span sql slen slab base)])
    (when (!= rt RICH_NONE) (return rt)))
  (let ([k-any  (bytes-lit "ANY")]
        [k-int  (bytes-lit "INT")]
        [k-char (bytes-lit "CHAR")]
        [k-clob (bytes-lit "CLOB")]
        [k-text (bytes-lit "TEXT")]
        [k-blob (bytes-lit "BLOB")]
        [k-real (bytes-lit "REAL")]
        [k-floa (bytes-lit "FLOA")]
        [k-doub (bytes-lit "DOUB")])
    (cond
      [(span-ci-eq-bytes? sql slen slab base k-any) ELEM_ANY]
      [(span-contains-ci-bytes? sql slen slab base k-int) ELEM_INT]
      [(or (span-contains-ci-bytes? sql slen slab base k-char)
           (span-contains-ci-bytes? sql slen slab base k-clob)
           (span-contains-ci-bytes? sql slen slab base k-text)) ELEM_TEXT]
      [(span-contains-ci-bytes? sql slen slab base k-blob) ELEM_BLOB]
      [(or (span-contains-ci-bytes? sql slen slab base k-real)
           (span-contains-ci-bytes? sql slen slab base k-floa)
           (span-contains-ci-bytes? sql slen slab base k-doub)) ELEM_REAL]
      [else ELEM_CUSTOM])))

(define-fn (compute-affinity-span [sql : (Ref (Slice u8 slen))] [slen : u64]
                                  [slab : (Ref Bytes)] [tname : AstSpan]) -> u8
  (when (or (span-is-null? tname) (= (field tname len) 0))
    (return AFF_BLOB))
  (let ([n (field tname len)])
    ;; A rolling four-byte window recognizes all the type substrings in
    ;; one pass. INT takes precedence even when it occurs after CHAR etc.
    (loop ([i : u64 0] [word : u32 0] [aff : u8 AFF_NUMERIC])
          #:invariant (<= i n)
      (if (= i n)
          aff
          (let* ([c (ascii-lower-u8 (span-get-byte sql slen slab tname i))]
                 [w (bitor (shl word 8) (zext u32 c))])
            (cond
              [(= (bitand w #xffffff) #x696e74) AFF_INTEGER] ; int
              [(or (= w #x63686172) (= w #x636c6f62) (= w #x74657874)) ; char, clob, text
               (recur (+! i 1) w AFF_TEXT)]
              [(= aff AFF_TEXT) (recur (+! i 1) w aff)]
              [(= w #x626c6f62) (recur (+! i 1) w AFF_BLOB)] ; blob
              [(and (!= aff AFF_BLOB) (or (= w #x7265616c) (= w #x666c6f61) (= w #x646f7562)))
               (recur (+! i 1) w AFF_REAL)] ; real, floa, doub
              [else (recur (+! i 1) w aff)]))))))

(define-fn (gen-fn-is-agg? [sql : (Ref (Slice u8 slen))] [slen : u64]
                           [slab : (Ref Bytes)] [name : AstSpan] [argc : i32]) -> bool
  (when (span-is-null? name) (return #f))
  (let ([c1 (bytes-lit "count")]
        [c2 (bytes-lit "sum")]
        [c3 (bytes-lit "total")]
        [c4 (bytes-lit "avg")]
        [c5 (bytes-lit "group_concat")]
        [c6 (bytes-lit "string_agg")]
        [c7 (bytes-lit "min")]
        [c8 (bytes-lit "max")]
        [c9 (bytes-lit "array_agg")])
    (or (span-ci-eq-bytes? sql slen slab name c1)
        (span-ci-eq-bytes? sql slen slab name c2)
        (span-ci-eq-bytes? sql slen slab name c3)
        (span-ci-eq-bytes? sql slen slab name c4)
        (span-ci-eq-bytes? sql slen slab name c5)
        (span-ci-eq-bytes? sql slen slab name c6)
        (span-ci-eq-bytes? sql slen slab name c9)
        (and (<= argc 1)
             (or (span-ci-eq-bytes? sql slen slab name c7)
                 (span-ci-eq-bytes? sql slen slab name c8))))))

(define-fn (gen-fn-is-nondet? [sql : (Ref (Slice u8 slen))] [slen : u64]
                              [slab : (Ref Bytes)] [name : AstSpan]) -> bool
  (when (span-is-null? name) (return #f))
  (let ([n1  (bytes-lit "random")]
        [n2  (bytes-lit "randomblob")]
        [n3  (bytes-lit "changes")]
        [n4  (bytes-lit "total_changes")]
        [n5  (bytes-lit "last_insert_rowid")]
        [n6  (bytes-lit "sqlite_version")]
        [n7  (bytes-lit "sqlite_source_id")]
        [n8  (bytes-lit "sqlite_offset")]
        [n9  (bytes-lit "sqlite_compileoption_used")]
        [n10 (bytes-lit "sqlite_compileoption_get")])
    (or (span-ci-eq-bytes? sql slen slab name n1)
        (span-ci-eq-bytes? sql slen slab name n2)
        (span-ci-eq-bytes? sql slen slab name n3)
        (span-ci-eq-bytes? sql slen slab name n4)
        (span-ci-eq-bytes? sql slen slab name n5)
        (span-ci-eq-bytes? sql slen slab name n6)
        (span-ci-eq-bytes? sql slen slab name n7)
        (span-ci-eq-bytes? sql slen slab name n8)
        (span-ci-eq-bytes? sql slen slab name n9)
        (span-ci-eq-bytes? sql slen slab name n10))))

(define-fn (gen-fn-is-datetime? [sql : (Ref (Slice u8 slen))] [slen : u64]
                                [slab : (Ref Bytes)] [name : AstSpan]) -> bool
  (when (span-is-null? name) (return #f))
  (let ([d1 (bytes-lit "date")]
        [d2 (bytes-lit "time")]
        [d3 (bytes-lit "datetime")]
        [d4 (bytes-lit "julianday")]
        [d5 (bytes-lit "unixepoch")]
        [d6 (bytes-lit "strftime")])
    (or (span-ci-eq-bytes? sql slen slab name d1)
        (span-ci-eq-bytes? sql slen slab name d2)
        (span-ci-eq-bytes? sql slen slab name d3)
        (span-ci-eq-bytes? sql slen slab name d4)
        (span-ci-eq-bytes? sql slen slab name d5)
        (span-ci-eq-bytes? sql slen slab name d6))))

(define-fn (gen-expr-is-nondet-time-arg? [sql : (Ref (Slice u8 slen))] [slen : u64]
                                         [a : (Ref SqlAstArena)] [eidx : i32]) -> bool
  (when (< eidx 0) (return #f))
  (var [ok : bool #f])
  (var [sp : AstSpan (span-null)])
  (with-view ([ev (field a exprs)])
    (vec-with-ref #:types (AstExpr Unit) ev (zext u64 eidx)
      (lambda ([e : (Ref AstExpr)])
        (when (and (= (field e kind) EXPR_LIT)
                   (= (field e lit-type) SQLITE_TEXT)
                   (not (span-is-null? (field e lit-span))))
          (set! ok #t)
          (set! sp (field e lit-span))))
      (void)))
  (if (not ok)
      #f
      (let ([t1 (bytes-lit "now")]
            [t2 (bytes-lit "localtime")]
            [t3 (bytes-lit "utc")])
        (with-view ([sl (field a slab)])
          (or (span-ci-eq-bytes? sql slen sl sp t1)
              (span-ci-eq-bytes? sql slen sl sp t2)
              (span-ci-eq-bytes? sql slen sl sp t3))))))

(define-fn (eval-const-default-opt! [a : (Ref SqlAstArena)] [eidx : i32]
                                    [out-type : (Mut i32)] [out-ival : (Mut i64)]
                                    [out-fval : (Mut f64)] [out-span : (Mut AstSpan)]) -> bool
  (when (< eidx 0) (return #f))
  (var [ek : i32 -1])
  (var [eop : i32 0])
  (var [ea : i32 -1])
  (var [lt : i32 SQLITE_NULL])
  (var [iv : i64 0])
  (var [fv : f64 0.0])
  (var [ls : AstSpan (span-null)])
  (with-view ([ev (field a exprs)])
    (vec-with-ref #:types (AstExpr Unit) ev (zext u64 eidx)
      (lambda ([e : (Ref AstExpr)])
        (set! ek  (field e kind))
        (set! eop (field e op))
        (set! ea  (field e a))
        (set! lt  (field e lit-type))
        (set! iv  (field e ival))
        (set! fv  (field e fval))
        (set! ls  (field e lit-span)))
      (void)))
  (when (= ek EXPR_LIT)
    (mut-set! out-type lt)
    (mut-set! out-ival iv)
    (mut-set! out-fval fv)
    (mut-set! out-span ls)
    (return #t))
  (when (and (= ek EXPR_UNARY) (or (= eop TOK_MINUS) (= eop TOK_PLUS)) (>= ea 0))
    (var [ak : i32 -1])
    (var [alt : i32 SQLITE_NULL])
    (var [aiv : i64 0])
    (var [afv : f64 0.0])
    (with-view ([ev (field a exprs)])
      (vec-with-ref #:types (AstExpr Unit) ev (zext u64 ea)
        (lambda ([ae : (Ref AstExpr)])
          (set! ak  (field ae kind))
          (set! alt (field ae lit-type))
          (set! aiv (field ae ival))
          (set! afv (field ae fval)))
        (void)))
    (when (= ak EXPR_LIT)
      (when (= eop TOK_MINUS)
        (when (= alt SQLITE_INTEGER)
          (if (= aiv -9223372036854775808)
              (begin
                (mut-set! out-type SQLITE_FLOAT)
                (mut-set! out-fval 9223372036854775808.0))
              (begin
                (mut-set! out-type SQLITE_INTEGER)
                (mut-set! out-ival (- 0 aiv))))
          (return #t))
        (when (= alt SQLITE_FLOAT)
          (mut-set! out-type SQLITE_FLOAT)
          (mut-set! out-fval (f- 0.0 afv))
          (return #t)))
      (when (and (= eop TOK_PLUS) (or (= alt SQLITE_INTEGER) (= alt SQLITE_FLOAT)))
        (mut-set! out-type alt)
        (mut-set! out-ival aiv)
        (mut-set! out-fval afv)
        (return #t))))
  #f)

(define-fn (default-expr-validate! [sql : (Ref (Slice u8 slen))] [slen : u64]
                                   [ps : (Mut SafeParserState)] [a : (Mut SqlAstArena)]
                                   [col-name : AstSpan] [eidx : i32]) -> Unit
  (when (or (< eidx 0) (!= (field a err) 0)) (return))
  (var [ek : i32 -1]) (var [esubq : i32 -1]) (var [ewin : i32 -1])
  (var [eflags : u8 0]) (var [ecol : AstSpan (span-null)])
  (var [ea : i32 -1]) (var [eb : i32 -1]) (var [ec : i32 -1])
  (var [loff : i32 0]) (var [llen : i32 0])
  (var [woff : i32 0]) (var [toff : i32 0]) (var [nw : i32 0])
  (with-view ([ev (field a exprs)])
    (vec-with-ref #:types (AstExpr Unit) ev (zext u64 eidx)
      (lambda ([e : (Ref AstExpr)])
        (set! ek (field e kind))
        (set! esubq (field e subq))
        (set! ewin (field e win))
        (set! eflags (field e flags))
        (set! ecol (field e col))
        (set! ea (field e a))
        (set! eb (field e b))
        (set! ec (field e c))
        (set! loff (field e list-off))
        (set! llen (field e list-len))
        (set! woff (field e whens-off))
        (set! toff (field e thens-off))
        (set! nw   (field e n-whens)))
      (void)))
  (when (or (= ek EXPR_SUBQ) (= ek EXPR_EXISTS) (= ek EXPR_IN_SUBQ) (>= esubq 0)
            (= ek EXPR_PARAM) (= ek EXPR_COL) (= ek EXPR_WINDOW) (>= ewin 0)
            (= ek EXPR_RAISE))
    (let ([pfx (bytes-lit "default value of column [")]
          [sfx (bytes-lit "] is not constant")])
      (sp-error-prefix-span-suffix! sql slen ps a pfx col-name sfx))
    (return))
  (when (= ek EXPR_FUNC)
    (let ([bad-agg (or (!= (bitand eflags EXPR_FLAG_DISTINCT) 0)
                       (!= (bitand eflags EXPR_FLAG_STAR) 0)
                       (with-view ([sl (field a slab)])
                         (gen-fn-is-agg? sql slen sl ecol llen)))])
      (when bad-agg
        (let ([pfx (bytes-lit "default value of column [")]
              [sfx (bytes-lit "] is not constant")])
          (sp-error-prefix-span-suffix! sql slen ps a pfx col-name sfx))
        (return))))
  (default-expr-validate! sql slen ps a col-name ea)
  (default-expr-validate! sql slen ps a col-name eb)
  (default-expr-validate! sql slen ps a col-name ec)
  (when (> llen 0)
    (let ([ul (zext u64 llen)] [uo (zext u64 (if (< loff 0) 0 loff))])
      (loop ([i : u64 0]) #:invariant (<= i ul)
        (when (< i ul)
          (let ([ci (with-view ([ep (field a expr-pool)])
                      (vec-with-ref #:types (i32 i32) ep (+ uo i)
                        (lambda ([r : (Ref i32)]) (deref r)) -1))])
            (default-expr-validate! sql slen ps a col-name ci))
          (recur (+ i 1))))))
  (when (> nw 0)
    (let ([un (zext u64 nw)]
          [uw (zext u64 (if (< woff 0) 0 woff))]
          [ut (zext u64 (if (< toff 0) 0 toff))])
      (loop ([i : u64 0]) #:invariant (<= i un)
        (when (< i un)
          (let ([wi (with-view ([ep (field a expr-pool)])
                      (vec-with-ref #:types (i32 i32) ep (+ uw i)
                        (lambda ([r : (Ref i32)]) (deref r)) -1))]
                [ti (with-view ([ep (field a expr-pool)])
                      (vec-with-ref #:types (i32 i32) ep (+ ut i)
                        (lambda ([r : (Ref i32)]) (deref r)) -1))])
            (default-expr-validate! sql slen ps a col-name wi)
            (default-expr-validate! sql slen ps a col-name ti))
          (recur (+ i 1)))))))

(define-fn (find-col-def-idx [sql : (Ref (Slice u8 slen))] [slen : u64]
                             [a : (Ref SqlAstArena)] [name : AstSpan]) -> i32
  (let ([n (with-view ([cv (field a col-defs)]) (vec-len cv))])
    (with-view ([cv (field a col-defs)]
                [sl (field a slab)])
      (loop ([i : u64 0]) #:invariant (<= i n)
        (if (>= i n)
            -1
            (let ([hit (vec-with-ref #:types (AstColDef bool) cv i
                         (lambda ([cm : (Ref AstColDef)])
                           (span-ci-eq? sql slen sl (field cm name) name))
                         #f)])
              (if hit (trunc i32 i) (recur (+ i 1)))))))))

(define-fn (gen-expr-validate! [sql : (Ref (Slice u8 slen))] [slen : u64]
                               [ps : (Mut SafeParserState)] [a : (Mut SqlAstArena)]
                               [eidx : i32] [deps-out : (Mut u64)]) -> Unit
  (when (or (< eidx 0) (!= (field a err) 0)) (return))
  (var [ek : i32 -1]) (var [esubq : i32 -1]) (var [ewin : i32 -1])
  (var [eflags : u8 0]) (var [etbl : AstSpan (span-null)]) (var [ecol : AstSpan (span-null)])
  (var [ea : i32 -1]) (var [eb : i32 -1]) (var [ec : i32 -1])
  (var [loff : i32 0]) (var [llen : i32 0])
  (var [woff : i32 0]) (var [toff : i32 0]) (var [nw : i32 0])
  (with-view ([ev (field a exprs)])
    (vec-with-ref #:types (AstExpr Unit) ev (zext u64 eidx)
      (lambda ([e : (Ref AstExpr)])
        (set! ek (field e kind))
        (set! esubq (field e subq))
        (set! ewin (field e win))
        (set! eflags (field e flags))
        (set! etbl (field e tbl))
        (set! ecol (field e col))
        (set! ea (field e a))
        (set! eb (field e b))
        (set! ec (field e c))
        (set! loff (field e list-off))
        (set! llen (field e list-len))
        (set! woff (field e whens-off))
        (set! toff (field e thens-off))
        (set! nw   (field e n-whens)))
      (void)))
  (when (or (= ek EXPR_SUBQ) (= ek EXPR_EXISTS) (= ek EXPR_IN_SUBQ) (>= esubq 0))
    (let ([msg (bytes-lit "subqueries prohibited in generated columns")])
      (sp-error-msg! ps a msg))
    (return))
  (when (= ek EXPR_PARAM)
    (let ([msg (bytes-lit "parameters prohibited in generated columns")])
      (sp-error-msg! ps a msg))
    (return))
  (when (or (= ek EXPR_WINDOW) (>= ewin 0))
    (let ([pfx (bytes-lit "misuse of window function ")]
          [sfx (bytes-lit "()")])
      (sp-error-prefix-span-suffix! sql slen ps a pfx ecol sfx))
    (return))
  (when (= ek EXPR_RAISE)
    (let ([msg (bytes-lit "RAISE() may only be used within a trigger-program")])
      (sp-error-msg! ps a msg))
    (return))
  (when (= ek EXPR_COL)
    (when (not (span-is-null? etbl))
      (let ([msg (bytes-lit "the \".\" operator prohibited in generated columns")])
        (sp-error-msg! ps a msg))
      (return))
    (let ([ci (find-col-def-idx sql slen a ecol)])
      (when (< ci 0)
        (let* ([ct1 (bytes-lit "CURRENT_TIME")]
               [ct2 (bytes-lit "CURRENT_DATE")]
               [ct3 (bytes-lit "CURRENT_TIMESTAMP")]
               [is-ct (with-view ([sl (field a slab)])
                        (or (span-ci-eq-bytes? sql slen sl ecol ct1)
                            (span-ci-eq-bytes? sql slen sl ecol ct2)
                            (span-ci-eq-bytes? sql slen sl ecol ct3)))])
          (if is-ct
              (let ([msg (bytes-lit "non-deterministic functions prohibited in generated columns")])
                (sp-error-msg! ps a msg))
              (let ([pfx (bytes-lit "no such column: ")])
                (sp-error-prefix-span! sql slen ps a pfx ecol))))
        (return))
      (when (< ci 64)
        (mut-set! deps-out (bitor (deref deps-out) (shl 1 (zext u64 ci)))))
      (return)))
  (when (= ek EXPR_FUNC)
    (let ([is-agg (or (!= (bitand eflags EXPR_FLAG_DISTINCT) 0)
                      (!= (bitand eflags EXPR_FLAG_STAR) 0)
                      (with-view ([sl (field a slab)])
                        (gen-fn-is-agg? sql slen sl ecol llen)))])
      (when is-agg
        (let ([pfx (bytes-lit "misuse of aggregate function ")]
              [sfx (bytes-lit "()")])
          (sp-error-prefix-span-suffix! sql slen ps a pfx ecol sfx))
        (return)))
    (let ([is-nd (with-view ([sl (field a slab)]) (gen-fn-is-nondet? sql slen sl ecol))])
      (when is-nd
        (let ([msg (bytes-lit "non-deterministic functions prohibited in generated columns")])
          (sp-error-msg! ps a msg))
        (return)))
    (let ([is-dt (with-view ([sl (field a slab)]) (gen-fn-is-datetime? sql slen sl ecol))])
      (when is-dt
        (let* ([st-lit (bytes-lit "strftime")]
               [ll llen]
               [start-arg : i32
                 (if (with-view ([sl (field a slab)]) (span-ci-eq-bytes? sql slen sl ecol st-lit))
                     1 0)])
          (when (<= ll start-arg)
            (let ([pfx (bytes-lit "non-deterministic use of ")]
                  [sfx (bytes-lit "() in a generated column")])
              (sp-error-prefix-span-suffix! sql slen ps a pfx ecol sfx))
            (return))
          (let ([ul (zext u64 ll)]
                [uo (zext u64 (if (< loff 0) 0 loff))]
                [sa (zext u64 start-arg)])
            (when (<= sa ul)
              (loop ([i : u64 sa]) #:invariant (<= i ul)
                (when (< i ul)
                  (let ([ci (with-view ([ep (field a expr-pool)])
                              (vec-with-ref #:types (i32 i32) ep (+ uo i)
                                (lambda ([r : (Ref i32)]) (deref r)) -1))])
                    (when (gen-expr-is-nondet-time-arg? sql slen a ci)
                      (let ([pfx (bytes-lit "non-deterministic use of ")]
                            [sfx (bytes-lit "() in a generated column")])
                        (sp-error-prefix-span-suffix! sql slen ps a pfx ecol sfx))
                      (return)))
                  (recur (+ i 1))))))))))
  (gen-expr-validate! sql slen ps a ea deps-out)
  (gen-expr-validate! sql slen ps a eb deps-out)
  (gen-expr-validate! sql slen ps a ec deps-out)
  (when (> llen 0)
    (let ([ul (zext u64 llen)] [uo (zext u64 (if (< loff 0) 0 loff))])
      (loop ([i : u64 0]) #:invariant (<= i ul)
        (when (< i ul)
          (let ([ci (with-view ([ep (field a expr-pool)])
                      (vec-with-ref #:types (i32 i32) ep (+ uo i)
                        (lambda ([r : (Ref i32)]) (deref r)) -1))])
            (gen-expr-validate! sql slen ps a ci deps-out))
          (recur (+ i 1))))))
  (when (> nw 0)
    (let ([un (zext u64 nw)]
          [uw (zext u64 (if (< woff 0) 0 woff))]
          [ut (zext u64 (if (< toff 0) 0 toff))])
      (loop ([i : u64 0]) #:invariant (<= i un)
        (when (< i un)
          (let ([wi (with-view ([ep (field a expr-pool)])
                      (vec-with-ref #:types (i32 i32) ep (+ uw i)
                        (lambda ([r : (Ref i32)]) (deref r)) -1))]
                [ti (with-view ([ep (field a expr-pool)])
                      (vec-with-ref #:types (i32 i32) ep (+ ut i)
                        (lambda ([r : (Ref i32)]) (deref r)) -1))])
            (gen-expr-validate! sql slen ps a wi deps-out)
            (gen-expr-validate! sql slen ps a ti deps-out))
          (recur (+ i 1)))))))

;; ============================================================================
;; Foreign Key & Column Definition Parsers
;; ============================================================================

(define-fn (parse-fk-action! [sql : (Ref (Slice u8 slen))] [slen : u64]
                             [ps : (Mut SafeParserState)] [a : (Mut SqlAstArena)]) -> i32
  (when (sp-match! sql slen ps a TOK_SET)
    (when (sp-match! sql slen ps a TOK_NULL) (return FK_SET_NULL))
    (when (sp-match! sql slen ps a TOK_DEFAULT) (return FK_SET_DEFAULT))
    (sp-advance! sql slen ps a)
    (return FK_NO_ACTION))
  (when (= (sp-cur-kind ps) TOK_IDENT)
    (let ([k-cas (bytes-lit "CASCADE")]
          [k-res (bytes-lit "RESTRICT")]
          [k-no  (bytes-lit "NO")]
          [k-act (bytes-lit "ACTION")])
      (when (sp-cur-ci-eq? sql slen ps a k-cas)
        (sp-advance! sql slen ps a)
        (return FK_CASCADE))
      (when (sp-cur-ci-eq? sql slen ps a k-res)
        (sp-advance! sql slen ps a)
        (return FK_RESTRICT))
      (when (sp-cur-ci-eq? sql slen ps a k-no)
        (sp-advance! sql slen ps a)
        (when (and (= (sp-cur-kind ps) TOK_IDENT) (sp-cur-ci-eq? sql slen ps a k-act))
          (sp-advance! sql slen ps a))
        (return FK_NO_ACTION))))
  (sp-advance! sql slen ps a)
  FK_NO_ACTION)

(define-fn (parse-fk-references! [sql : (Ref (Slice u8 slen))] [slen : u64]
                                 [ps : (Mut SafeParserState)] [a : (Mut SqlAstArena)]
                                 [fk : (Mut AstFkDef)]) -> Unit
  (let ([wt (bytes-lit "referenced table")])
    (set-field! fk parent-table (sp-parse-ident! sql slen ps a wt)))
  (set-field! fk parent-cols-off 0)
  (set-field! fk n-parent-cols 0)
  (set-field! fk on-delete FK_NO_ACTION)
  (set-field! fk on-update FK_NO_ACTION)
  (when (sp-match! sql slen ps a TOK_LPAREN)
    (let ([pmark (with-view ([sc (field a scr-spans)]) (vec-len sc))])
      (var [cnt : i32 0])
      (while (and (= (field a err) 0)
                  (!= (sp-cur-kind ps) TOK_RPAREN)
                  (!= (sp-cur-kind ps) TOK_EOF))
        (let* ([wc (bytes-lit "referenced column")]
               [pc (sp-parse-ident! sql slen ps a wc)])
          (when (< cnt 16)
            (with-view #:mut ([sc (field a scr-spans)]) (vec-push! sc pc))
            (set! cnt (+ cnt 1))))
        (when (not (sp-match! sql slen ps a TOK_COMMA)) (break)))
      (var [poff : i32 0])
      (var [plen : i32 0])
      (ast-commit-span-scratch! a pmark poff plen)
      (set-field! fk parent-cols-off poff)
      (set-field! fk n-parent-cols plen))
    (let ([wrp (bytes-lit "')'")]) (sp-expect! sql slen ps a TOK_RPAREN wrp)))
  (let ([k-mat (bytes-lit "MATCH")]
        [k-def (bytes-lit "DEFERRABLE")]
        [k-ini (bytes-lit "INITIALLY")])
    (while #t
      (cond
        [(sp-match! sql slen ps a TOK_ON)
         (cond
           [(sp-match! sql slen ps a TOK_DELETE)
            (set-field! fk on-delete (parse-fk-action! sql slen ps a))]
           [(sp-match! sql slen ps a TOK_UPDATE)
            (set-field! fk on-update (parse-fk-action! sql slen ps a))]
           [else
            (let ([_a (parse-fk-action! sql slen ps a)]) (void))])]
        [(and (= (sp-cur-kind ps) TOK_IDENT) (sp-cur-ci-eq? sql slen ps a k-mat))
         (sp-advance! sql slen ps a)
         (when (!= (sp-cur-kind ps) TOK_EOF) (sp-advance! sql slen ps a))]
        [(and (= (sp-cur-kind ps) TOK_NOT)
              (= (sp-peek-kind! sql slen ps a) TOK_IDENT)
              (let ([pk (sp-peek-tok! sql slen ps a)])
                (sp-tok-ci-eq? sql slen a pk k-def)))
         (sp-advance! sql slen ps a)
         (sp-advance! sql slen ps a)
         (set-field! fk defer-flags 0)
         (when (and (= (sp-cur-kind ps) TOK_IDENT) (sp-cur-ci-eq? sql slen ps a k-ini))
           (sp-advance! sql slen ps a)
           (when (or (= (sp-cur-kind ps) TOK_DEFERRED) (= (sp-cur-kind ps) TOK_IMMEDIATE))
             (sp-advance! sql slen ps a)))]
        [(and (= (sp-cur-kind ps) TOK_IDENT) (sp-cur-ci-eq? sql slen ps a k-def))
         (sp-advance! sql slen ps a)
         (set-field! fk defer-flags 1)
         (when (and (= (sp-cur-kind ps) TOK_IDENT) (sp-cur-ci-eq? sql slen ps a k-ini))
           (sp-advance! sql slen ps a)
           (cond
             [(= (sp-cur-kind ps) TOK_DEFERRED)
              (set-field! fk defer-flags 3)
              (sp-advance! sql slen ps a)]
             [(= (sp-cur-kind ps) TOK_IMMEDIATE)
              (set-field! fk defer-flags 1)
              (sp-advance! sql slen ps a)]))]
        [else (break)]))))

;; Keep the root index for both column and table CHECKs. The source span
;; also supports expressions which need a private execution tree.
(define-fn (parse-table-check! [sql : (Ref (Slice u8 slen))] [slen : u64]
                                [ps : (Mut SafeParserState)] [a : (Mut SqlAstArena)]) -> Unit
  (let ([wl (bytes-lit "'('")]) (sp-expect! sql slen ps a TOK_LPAREN wl))
  (let* ([start (field (field ps cur) start-off)]
         [id (parse-expr! sql slen ps a)]
         [end (field (field ps cur) start-off)])
    (let ([wr (bytes-lit "')'")]) (sp-expect! sql slen ps a TOK_RPAREN wr))
    (when (and (= (field a err) 0) (>= id 0) (>= end start))
      (let ([span (span-trim-sql sql slen start end)])
        (with-view #:mut ([exprs a -> exprs])
          (vec-with-mut #:types (AstExpr Unit) exprs (zext u64 id)
            (lambda ([e : (Mut AstExpr)]) (set-field! e raw-sql span)) (void))))
      (with-view #:mut ([ids a -> scr-i32]) (vec-push! ids id)))))

(define-fn (parse-one-col-def! [sql : (Ref (Slice u8 slen))] [slen : u64]
                               [ps : (Mut SafeParserState)] [a : (Mut SqlAstArena)]
                               [col-idx : i32]
                               [out-pk-desc : (Mut u8)]) -> AstColDef
  (mut-set! out-pk-desc 0)
  (var [cm : AstColDef (ast-col-def-empty)])
  (let ([wc (bytes-lit "column name")])
    (set-field! cm name (sp-parse-ident! sql slen ps a wc)))
  ;; Optional type name (e.g. INTEGER, VARCHAR(255), DOUBLE PRECISION)
  (let ([k-gen (bytes-lit "GENERATED")]
        [k-alw (bytes-lit "ALWAYS")]
        [slab0 (with-view ([sl (field a slab)]) (bytes-len sl))])
    (var [has-type : bool #f])
    (while (and (= (sp-cur-kind ps) TOK_IDENT) (= (field a err) 0))
      ;; Stop before contextual `GENERATED ALWAYS`
      (when (and (sp-cur-ci-eq? sql slen ps a k-gen)
                 (= (sp-peek-kind! sql slen ps a) TOK_IDENT)
                 (let ([pk (sp-peek-tok! sql slen ps a)])
                   (sp-tok-ci-eq? sql slen a pk k-alw)))
        (break))
      (let ([tsp (with-view ([cur (field ps cur)]) (span-from-tok cur))])
        (with-view #:mut ([sl (field a slab)])
          (when has-type (bytes-push! sl 32))
          (let ([toff (field tsp off)] [tlen (field tsp len)])
            (when (and (> tlen 0) (= (field tsp in-slab) SPAN_SQL)
                       (<= toff slen) (<= tlen (- slen toff)))
              (let-view ([sub (sub-slice sql toff tlen)])
                (bytes-append-slice! sl sub tlen)))
            (when (and (> tlen 0) (= (field tsp in-slab) SPAN_SLAB))
              ;; Quoted type token already in slab: copy byte-by-byte safely
              (let ([cur-len (bytes-len sl)])
                (when (and (<= toff cur-len) (<= tlen (- cur-len toff)))
                  (loop ([k : u64 0]) #:invariant (<= k tlen)
                    (when (< k tlen)
                      (let ([b (bytes-get sl (+ toff k))])
                        (bytes-push! sl b))
                      (recur (+ k 1))))))))))
      (set! has-type #t)
      (sp-advance! sql slen ps a)
      (when (= (sp-cur-kind ps) TOK_LPAREN)
        (let ([lp-start (with-view ([cur (field ps cur)]) (field cur start-off))])
          (sp-advance! sql slen ps a)
          (var [depth : i32 1])
          (var [rp-end : u64 (+ lp-start 1)])
          (while (and (> depth 0) (!= (sp-cur-kind ps) TOK_EOF))
            (cond
              [(= (sp-cur-kind ps) TOK_LPAREN) (set! depth (+ depth 1))]
              [(= (sp-cur-kind ps) TOK_RPAREN)
               (set! depth (- depth 1))
               (when (= depth 0)
                 (set! rp-end (with-view ([cur (field ps cur)])
                                (+ (field cur start-off) (field cur len)))))]
              [else (void)])
            (sp-advance! sql slen ps a))
          (let ([e-clamped (min rp-end slen)])
            (when (> e-clamped lp-start)
              (let ([plen (- e-clamped lp-start)])
                (with-view #:mut ([sl (field a slab)])
                  (let-view ([sub (sub-slice sql lp-start plen)])
                    (bytes-append-slice! sl sub plen)))))))
        (break)))
    (let* ([base-end (with-view ([sl (field a slab)]) (bytes-len sl))]
           [base-len (if (>= base-end slab0) (- base-end slab0) 0)]
           [base-sp  (span-slab slab0 base-len)])
      (var [arr-dims : i32 0])
      (when has-type
        (while (and (= (field a err) 0) (sp-match! sql slen ps a TOK_ARRAY_BRACKETS))
          (with-view #:mut ([sl (field a slab)])
            (bytes-push! sl 91)
            (bytes-push! sl 93))
          (set! arr-dims (+ arr-dims 1))))
      (let* ([slab1 (with-view ([sl (field a slab)]) (bytes-len sl))]
             [tlen  (if (>= slab1 slab0) (- slab1 slab0) 0)])
        (set-field! cm type-name (span-slab slab0 tlen))
        (if (> arr-dims 0)
            (begin
              (set-field! cm rich-type RICH_ARRAY)
              (set-field! cm elem-rich-type
                (if (> arr-dims 1)
                    RICH_ARRAY
                    (with-view ([sl (field a slab)])
                      (compute-elem-rich-type-span sql slen sl base-sp))))
              (set-field! cm affinity AFF_BLOB))
            (let ([rt (with-view ([sl (field a slab)])
                        (compute-rich-type-span sql slen sl (field cm type-name)))])
              (set-field! cm rich-type rt)
              (set-field! cm affinity
                (cond
                  [(= rt RICH_BOOL)  AFF_INTEGER]
                  [(= rt RICH_UUID)  AFF_BLOB]
                  [(= rt RICH_JSON)  AFF_TEXT]
                  [(= rt RICH_JSONB) AFF_BLOB]
                  [(= rt RICH_ARRAY) AFF_BLOB]
                  [else
                   (with-view ([sl (field a slab)])
                     (compute-affinity-span sql slen sl (field cm type-name)))])))))))
  (set-field! cm collation COLL_BINARY)

  ;; Column constraints
  (let ([k-gen (bytes-lit "GENERATED")]
        [k-alw (bytes-lit "ALWAYS")]
        [k-sto (bytes-lit "STORED")]
        [k-vir (bytes-lit "VIRTUAL")])
    (while (and (!= (sp-cur-kind ps) TOK_COMMA)
                (!= (sp-cur-kind ps) TOK_RPAREN)
                (!= (sp-cur-kind ps) TOK_SEMI)
                (!= (sp-cur-kind ps) TOK_EOF)
                (= (field a err) 0))
      (cond
        [(sp-match! sql slen ps a TOK_CONSTRAINT)
         (let ([wn (bytes-lit "constraint name")])
           (let ([_cn (sp-parse-ident! sql slen ps a wn)]) (void)))]
        [(sp-match! sql slen ps a TOK_PRIMARY)
         (let ([wk (bytes-lit "KEY")]) (sp-expect! sql slen ps a TOK_KEY wk))
         (set-field! cm flags (bitor (field cm flags) COL_FLAG_IS_PK))
         (if (sp-match! sql slen ps a TOK_ASC)
             (void)
             (when (sp-match! sql slen ps a TOK_DESC)
               (mut-set! out-pk-desc 1)))
         (when (sp-match! sql slen ps a TOK_AUTOINCREMENT)
           (set-field! cm flags (bitor (field cm flags) COL_FLAG_AUTOINCREMENT)))]
        [(sp-match! sql slen ps a TOK_NOT)
         (let ([wn (bytes-lit "NULL")]) (sp-expect! sql slen ps a TOK_NULL wn))
         (set-field! cm flags (bitor (field cm flags) COL_FLAG_NOT_NULL))]
        [(sp-match! sql slen ps a TOK_NULL) (void)]
        [(sp-match! sql slen ps a TOK_UNIQUE)
         (set-field! cm flags (bitor (field cm flags) COL_FLAG_IS_UNIQUE))]
        [(sp-match! sql slen ps a TOK_COLLATE)
         (var [custom : AstSpan (span-null)])
         (let ([coll (sp-parse-collation-name! sql slen ps a custom)])
           (set-field! cm collation coll)
           (set-field! cm custom-name custom))]
        [(sp-match! sql slen ps a TOK_DEFAULT)
         (when (!= (field cm gen-kind) GEN_NONE)
           (let ([msg (bytes-lit "cannot use DEFAULT on a generated column")])
             (sp-error-msg! ps a msg))
           (break))
         (set-field! cm flags (bitor (field cm flags) COL_FLAG_HAS_DEFAULT))
         (set-field! cm flags (bitand (field cm flags) (bitnot COL_FLAG_HAS_CONST_DEFAULT)))
         (set-field! cm default-expr -1)
         (set-field! cm const-lit-type SQLITE_NULL)
         (let ([is-paren (= (sp-cur-kind ps) TOK_LPAREN)])
           (var [ds : u64 (with-view ([cur (field ps cur)]) (field cur start-off))])
           (var [de-end : u64 ds])
           (var [de : i32 -1])
           (cond
             [is-paren
              (sp-advance! sql slen ps a)
              (set! ds (with-view ([cur (field ps cur)]) (field cur start-off)))
              (set! de (parse-expr! sql slen ps a))
              (set! de-end (with-view ([cur (field ps cur)]) (field cur start-off)))
              (let ([wrp (bytes-lit "')'")]) (sp-expect! sql slen ps a TOK_RPAREN wrp))]
             [(or (= (sp-cur-kind ps) TOK_MINUS) (= (sp-cur-kind ps) TOK_PLUS))
              (set! de (parse-expr-prec! sql slen ps a 11))
              (set! de-end (with-view ([cur (field ps cur)]) (field cur start-off)))]
             [else
              (set! de (parse-primary! sql slen ps a))
              (set! de-end (with-view ([cur (field ps cur)]) (field cur start-off)))])
           (set-field! cm default-sql (span-trim-sql sql slen ds de-end))
           (when (= (field a err) 0)
             ;; Bare identifier `DEFAULT foo` (other than CURRENT_*) is a string literal in SQLite.
             (when (and (not is-paren) (>= de 0))
               (with-view #:mut ([ev (field a exprs)])
                 (vec-with-mut #:types (AstExpr Unit) ev (zext u64 de)
                   (lambda ([e : (Mut AstExpr)])
                     (when (and (= (field e kind) EXPR_COL)
                                (span-is-null? (field e tbl))
                                (not (span-is-null? (field e col))))
                       (let ([s (field e col)])
                         (set-field! e col (span-null))
                         (set-field! e kind EXPR_LIT)
                         (set-field! e lit-type SQLITE_TEXT)
                         (set-field! e lit-span s))))
                   (void))))
             (var [ct : i32 SQLITE_NULL])
             (var [ci : i64 0])
             (var [cf : f64 0.0])
             (var [cs : AstSpan (span-null)])
             (if (eval-const-default-opt! a de ct ci cf cs)
                 (begin
                   (set-field! cm flags (bitor (field cm flags) COL_FLAG_HAS_CONST_DEFAULT))
                   (when (>= de 0)
                     (var [ef : u8 0])
                     (with-view ([ev (field a exprs)])
                       (vec-with-ref #:types (AstExpr Unit) ev (zext u64 de)
                         (lambda ([e : (Ref AstExpr)]) (set! ef (field e flags))) (void)))
                     (when (!= (bitand ef EXPR_FLAG_BOOL) 0)
                       (set-field! cm flags (bitor (field cm flags) COL_FLAG_CONST_BOOL))))
                   (set-field! cm const-lit-type ct)
                   (set-field! cm const-ival ci)
                   (set-field! cm const-fval cf)
                   (set-field! cm const-span cs))
                 (begin
                   (default-expr-validate! sql slen ps a (field cm name) de)
                   (when (= (field a err) 0)
                     (set-field! cm default-expr de))))))]
        [(or (= (sp-cur-kind ps) TOK_AS)
             (and (= (sp-cur-kind ps) TOK_IDENT)
                  (sp-cur-ci-eq? sql slen ps a k-gen)
                  (= (sp-peek-kind! sql slen ps a) TOK_IDENT)
                  (let ([pk (sp-peek-tok! sql slen ps a)])
                    (sp-tok-ci-eq? sql slen a pk k-alw))))
         (when (!= (field cm gen-kind) GEN_NONE)
           (let ([pfx (bytes-lit "error in generated column \"")]
                 [sfx (bytes-lit "\"")])
             (sp-error-prefix-span-suffix! sql slen ps a pfx (field cm name) sfx))
           (break))
         (when (!= (bitand (field cm flags) COL_FLAG_HAS_DEFAULT) 0)
           (let ([msg (bytes-lit "cannot use DEFAULT on a generated column")])
             (sp-error-msg! ps a msg))
           (break))
         (if (= (sp-cur-kind ps) TOK_AS)
             (sp-advance! sql slen ps a)
             (begin
               (sp-advance! sql slen ps a)
               (sp-advance! sql slen ps a)
               (let ([was (bytes-lit "AS")]) (sp-expect! sql slen ps a TOK_AS was))))
         (when (!= (field a err) 0) (break))
         (let ([wlp (bytes-lit "'('")]) (sp-expect! sql slen ps a TOK_LPAREN wlp))
         (let* ([gs     (with-view ([cur (field ps cur)]) (field cur start-off))]
                [ge     (parse-expr! sql slen ps a)]
                [ge-end (with-view ([cur (field ps cur)]) (field cur start-off))])
           (let ([wrp (bytes-lit "')'")]) (sp-expect! sql slen ps a TOK_RPAREN wrp))
           (var [gkind : u8 GEN_VIRTUAL])
           (when (and (= (field a err) 0) (= (sp-cur-kind ps) TOK_IDENT))
             (cond
               [(sp-cur-ci-eq? sql slen ps a k-sto)
                (set! gkind GEN_STORED)
                (sp-advance! sql slen ps a)]
               [(sp-cur-ci-eq? sql slen ps a k-vir)
                (set! gkind GEN_VIRTUAL)
                (sp-advance! sql slen ps a)]
               [else (void)]))
           (when (= (field a err) 0)
             (set-field! cm gen-kind gkind)
             (set-field! cm gen-expr ge)
             (when (>= ge-end gs)
               (set-field! cm gen-sql (span-trim-sql sql slen gs ge-end)))))]
        [(sp-match! sql slen ps a TOK_CHECK) (parse-table-check! sql slen ps a)]
        [(sp-match! sql slen ps a TOK_REFERENCES)
         (var [fk : AstFkDef (ast-fk-def-empty)])
         (set-field! fk n-cols 1)
         (with-view #:mut ([cc (field fk child-cols)])
           (array-set! cc 0 col-idx))
         (parse-fk-references! sql slen ps a fk)
         (when (and (= (field a err) 0) (>= col-idx 0))
           (with-view #:mut ([fv (field a fk-defs)]) (vec-push! fv fk)))]
        [(and (!= (field cm gen-kind) GEN_NONE)
              (or (= (sp-cur-kind ps) TOK_AUTOINCREMENT)
                  (and (= (sp-cur-kind ps) TOK_IDENT)
                       (or (sp-cur-ci-eq? sql slen ps a k-vir)
                           (sp-cur-ci-eq? sql slen ps a k-sto)))))
         (let ([pfx (bytes-lit "syntax error")])
           (sp-error-near! sql slen ps a pfx))
         (break)]
        [else
         (sp-advance! sql slen ps a)])))
  cm)

;; ============================================================================
;; 1. CREATE TABLE Schema Parser (`sql-parse-table-schema!`)
;; ============================================================================

(define-fn (sql-parse-table-schema! [sql : (Ref (Slice u8 slen))] [slen : u64]
                                    [a : (Mut SqlAstArena)]) -> i32
  (sql-ast-arena-reset! a)
  (set-field! a tbl-schema (ast-table-schema-empty))
  (var [ps : SafeParserState (sp-new 0)])
  (sp-init! sql slen 0 ps a)
  (let ([w1 (bytes-lit "CREATE")] [w2 (bytes-lit "TABLE")])
    (sp-expect! sql slen ps a TOK_CREATE w1)
    (let ([_t (sp-match! sql slen ps a TOK_TEMP)]) (void))
    (sp-expect! sql slen ps a TOK_TABLE w2))
  (when (sp-match! sql slen ps a TOK_IF)
    (let ([wn (bytes-lit "NOT")] [we (bytes-lit "EXISTS")])
      (sp-expect! sql slen ps a TOK_NOT wn)
      (sp-expect! sql slen ps a TOK_EXISTS we)))

  (var [tm : AstTableSchema (ast-table-schema-empty)])
  (var [dummy-schema : AstSpan (span-null)])
  (let ([wt (bytes-lit "table name")])
    (set-field! tm name (sp-parse-schema-ident! sql slen ps a wt dummy-schema)))
  (let ([wlp (bytes-lit "'('")]) (sp-expect! sql slen ps a TOK_LPAREN wlp))

  ;; Nested expression lists share the scratch stack above this mark.
  (let ([chk-mark (with-view ([sc a -> scr-i32]) (vec-len sc))])
    (while (and (!= (sp-cur-kind ps) TOK_RPAREN)
                (!= (sp-cur-kind ps) TOK_EOF)
                (= (field a err) 0))
      (let* ([ck (sp-cur-kind ps)]
             [is-tbl-c (or (= ck TOK_CONSTRAINT) (= ck TOK_PRIMARY)
                           (= ck TOK_UNIQUE) (= ck TOK_CHECK) (= ck TOK_FOREIGN))])
        (if is-tbl-c
            (begin
              (when (sp-match! sql slen ps a TOK_CONSTRAINT)
                (let ([wn (bytes-lit "constraint name")])
                  (let ([_cn (sp-parse-ident! sql slen ps a wn)]) (void))))
              (cond
                [(sp-match! sql slen ps a TOK_PRIMARY)
                 (let ([wk (bytes-lit "KEY")] [wl (bytes-lit "'('")])
                   (sp-expect! sql slen ps a TOK_KEY wk)
                   (sp-expect! sql slen ps a TOK_LPAREN wl))
                 (when (and (= (field a err) 0) (> (field tm n-pk-cols) 0))
                   (let ([pfx (bytes-lit "table \"")]
                         [sfx (bytes-lit "\" has more than one primary key")])
                     (sp-error-prefix-span-suffix! sql slen ps a pfx (field tm name) sfx)))
                 (set-field! tm n-pk-cols 0)
                 (while (and (= (field a err) 0)
                             (!= (sp-cur-kind ps) TOK_RPAREN)
                             (!= (sp-cur-kind ps) TOK_EOF))
                   (let* ([wc (bytes-lit "column name")]
                          [cn (sp-parse-ident! sql slen ps a wc)]
                          [ci (find-col-def-idx sql slen a cn)]
                          [npk (field tm n-pk-cols)]
                          [pk-slot (and (>= ci 0) (< npk 16))])
                     (var [slot-idx : u64 0])
                     (when (and (>= ci 0) (>= npk 0) (< npk 16))
                       (let ([u (zext u64 npk)])
                         (set! slot-idx u)
                         (with-view #:mut ([pd (field tm pk-desc)]) (array-set! pd u 0))
                         (with-view #:mut ([ph (field tm pk-has-explicit-coll)]) (array-set! ph u 0))
                         (with-view #:mut ([pc (field tm pk-colls)]) (array-set! pc u COLL_BINARY))
                         (with-view #:mut ([pk (field tm pk-cols)]) (array-set! pk u ci))
                         (set-field! tm n-pk-cols (+ npk 1))
                         (with-view #:mut ([cv (field a col-defs)])
                           (vec-with-mut #:types (AstColDef Unit) cv (zext u64 ci)
                             (lambda ([cm : (Mut AstColDef)])
                               (set-field! cm flags (bitor (field cm flags) COL_FLAG_IS_PK)))
                             (void)))))
                     (when (sp-match! sql slen ps a TOK_COLLATE)
                       (let ([pcoll (sp-parse-index-collation-name! sql slen ps a)])
                         (when pk-slot
                           (let ([u (min slot-idx 15)])
                             (with-view #:mut ([pc (field tm pk-colls)]) (array-set! pc u pcoll))
                             (with-view #:mut ([ph (field tm pk-has-explicit-coll)]) (array-set! ph u 1))))))
                     (if (sp-match! sql slen ps a TOK_ASC)
                         (void)
                         (when (sp-match! sql slen ps a TOK_DESC)
                           (when pk-slot
                             (let ([u (min slot-idx 15)])
                               (with-view #:mut ([pd (field tm pk-desc)]) (array-set! pd u 1)))))))
                   (when (not (sp-match! sql slen ps a TOK_COMMA)) (break)))
                 (let ([wrp (bytes-lit "')'")]) (sp-expect! sql slen ps a TOK_RPAREN wrp))]
                [(sp-match! sql slen ps a TOK_UNIQUE)
                 (let ([wl (bytes-lit "'('")]) (sp-expect! sql slen ps a TOK_LPAREN wl))
                 (let ([g (field tm n-unique-groups)])
                   (var [gl : i32 0])
                   (while (and (= (field a err) 0)
                               (!= (sp-cur-kind ps) TOK_RPAREN)
                               (!= (sp-cur-kind ps) TOK_EOF))
                     (let* ([wc (bytes-lit "column name")]
                            [cn (sp-parse-ident! sql slen ps a wc)]
                            [ci (find-col-def-idx sql slen a cn)]
                            [u-slot (and (>= ci 0) (>= g 0) (< g 16) (>= gl 0) (< gl 16))])
                       (var [flat : u64 0])
                       (let ([gl0 gl])
                         (when (and (>= ci 0) (>= g 0) (< g 16) (>= gl0 0) (< gl0 16))
                           (let ([f (+ (* (zext u64 g) 16) (zext u64 gl0))])
                             (when (< f 256)
                               (set! flat f)
                               (with-view #:mut ([uh (field tm unique-group-has-coll)]) (array-set! uh f 0))
                               (with-view #:mut ([uc (field tm unique-group-colls)])    (array-set! uc f COLL_BINARY))
                               (with-view #:mut ([ug (field tm unique-groups)])         (array-set! ug f ci))
                               (set! gl (+ gl0 1))))))
                       (when (sp-match! sql slen ps a TOK_COLLATE)
                         (let ([ucoll (sp-parse-index-collation-name! sql slen ps a)])
                           (when u-slot
                             (let ([f (min flat 255)])
                               (with-view #:mut ([uc (field tm unique-group-colls)])    (array-set! uc f ucoll))
                               (with-view #:mut ([uh (field tm unique-group-has-coll)]) (array-set! uh f 1))))))
                       (if (sp-match! sql slen ps a TOK_ASC)
                           (void)
                           (let ([_d (sp-match! sql slen ps a TOK_DESC)]) (void))))
                     (when (not (sp-match! sql slen ps a TOK_COMMA)) (break)))
                   (when (and (>= g 0) (< g 16) (> gl 0))
                     (with-view #:mut ([ul (field tm unique-group-len)])
                       (array-set! ul (zext u64 g) gl))
                     (set-field! tm n-unique-groups (+ g 1))))
                 (let ([wrp (bytes-lit "')'")]) (sp-expect! sql slen ps a TOK_RPAREN wrp))]
                [(sp-match! sql slen ps a TOK_CHECK) (parse-table-check! sql slen ps a)]
                [(sp-match! sql slen ps a TOK_FOREIGN)
                 (let ([wk (bytes-lit "KEY")] [wl (bytes-lit "'('")])
                   (sp-expect! sql slen ps a TOK_KEY wk)
                   (sp-expect! sql slen ps a TOK_LPAREN wl))
                 (var [fk : AstFkDef (ast-fk-def-empty)])
                 (while (and (= (field a err) 0)
                             (!= (sp-cur-kind ps) TOK_RPAREN)
                             (!= (sp-cur-kind ps) TOK_EOF))
                   (let* ([wc (bytes-lit "column name")]
                          [cn (sp-parse-ident! sql slen ps a wc)]
                          [ci (find-col-def-idx sql slen a cn)])
                     (if (< ci 0)
                         (let ([msg (bytes-lit "unknown column in FOREIGN KEY")])
                           (sp-error-msg! ps a msg))
                         (let ([nc (field fk n-cols)])
                           (when (and (>= nc 0) (< nc 16))
                             (with-view #:mut ([cc (field fk child-cols)])
                               (array-set! cc (zext u64 nc) ci))
                             (set-field! fk n-cols (+ nc 1))))))
                   (when (not (sp-match! sql slen ps a TOK_COMMA)) (break)))
                 (let ([wrp (bytes-lit "')'")] [wrf (bytes-lit "REFERENCES")])
                   (sp-expect! sql slen ps a TOK_RPAREN wrp)
                   (sp-expect! sql slen ps a TOK_REFERENCES wrf))
                 (parse-fk-references! sql slen ps a fk)
                 (when (and (= (field a err) 0) (> (field fk n-cols) 0))
                   (with-view #:mut ([fv (field a fk-defs)]) (vec-push! fv fk)))]
                [else
                 ;; Skip unrecognized table constraint to comma or matching ')'
                 (var [depth : i32 0])
                 (while (and (!= (sp-cur-kind ps) TOK_EOF) (= (field a err) 0))
                   (cond
                     [(= (sp-cur-kind ps) TOK_LPAREN) (set! depth (+ depth 1))]
                     [(= (sp-cur-kind ps) TOK_RPAREN)
                      (when (= depth 0) (break))
                      (set! depth (- depth 1))]
                     [(and (= (sp-cur-kind ps) TOK_COMMA) (= depth 0)) (break)]
                     [else (void)])
                   (sp-advance! sql slen ps a))]))
            ;; Column definition
            (begin
              (let ([nc (field tm ncols)])
                (when (>= nc 64)
                  (let ([msg (bytes-lit "too many columns (max 64)")])
                    (sp-error-msg! ps a msg))
                  (break))
                (var [pk-d : u8 0])
                (let ([cm (parse-one-col-def! sql slen ps a nc pk-d)])
                  (when (!= (field cm gen-kind) GEN_NONE)
                    (set-field! tm has-generated 1))
                  (when (>= (field cm default-expr) 0)
                    (set-field! tm has-default-expr 1))
                  (let ([npk (field tm n-pk-cols)])
                    (when (!= (bitand (field cm flags) COL_FLAG_IS_PK) 0)
                      (if (> npk 0)
                          (when (= (field a err) 0)
                            (let ([pfx (bytes-lit "table \"")]
                                  [sfx (bytes-lit "\" has more than one primary key")])
                              (sp-error-prefix-span-suffix! sql slen ps a pfx (field tm name) sfx)))
                          (when (and (>= npk 0) (< npk 16))
                            (let ([u (zext u64 npk)])
                              (with-view #:mut ([pc (field tm pk-cols)]) (array-set! pc u nc))
                              (with-view #:mut ([pd (field tm pk-desc)]) (array-set! pd u pk-d))
                              (set-field! tm n-pk-cols (+ npk 1)))))))
                  (with-view #:mut ([cv (field a col-defs)]) (vec-push! cv cm))
                  ;; Insert future columns before trailing table constraints.
                  ;; The parser has skipped comments and nested expressions.
                  (set-field! tm column-end (field (field ps cur) start-off))
                  (set-field! tm ncols (+ nc 1)))))))
      (when (not (sp-match! sql slen ps a TOK_COMMA)) (break)))
    ;; Commit CHECK roots in schema order.
    (var [choff : i32 0])
    (var [chlen : i32 0])
    (ast-commit-i32-scratch! a chk-mark choff chlen)
    (set-field! tm checks-off choff)
    (set-field! tm n-checks chlen))

  (let ([wrp (bytes-lit "')'")]) (sp-expect! sql slen ps a TOK_RPAREN wrp))
  (when (= (field a err) 0)
    (var [wr : u8 0])
    (var [sr : u8 0])
    (parse-table-options! sql slen ps a wr sr)
    (set-field! tm without-rowid wr)
    (set-field! tm is-strict sr))

  (let ([ncols (field tm ncols)]
        [uncols (zext u64 (if (< (field tm ncols) 0) 0 (field tm ncols)))])
    ;; Reject duplicate column names
    (when (= (field a err) 0)
      (loop outer ([i : u64 0]) #:invariant (<= i uncols)
        (when (and (< i uncols) (= (field a err) 0))
          (let ([ni (with-view ([cv (field a col-defs)])
                      (vec-with-ref #:types (AstColDef AstSpan) cv i
                        (lambda ([cm : (Ref AstColDef)]) (field cm name)) (span-null)))])
            (loop inner ([j : u64 0]) #:invariant (<= j i)
              (when (< j i)
                (let ([nj (with-view ([cv (field a col-defs)])
                            (vec-with-ref #:types (AstColDef AstSpan) cv j
                              (lambda ([cm : (Ref AstColDef)]) (field cm name)) (span-null)))])
                  (if (with-view ([sl (field a slab)]) (span-ci-eq? sql slen sl ni nj))
                      (let ([pfx (bytes-lit "duplicate column name: ")])
                        (sp-error-prefix-span! sql slen ps a pfx ni))
                      (recur (+ j 1)))))))
          (continue outer (+ i 1)))))

    ;; Validate generated columns, compute topological order & reject cycles
    (when (= (field a err) 0)
      (var [n-plain : i32 0])
      (var [n-gen   : i32 0])
      (loop ([i : u64 0]) #:invariant (<= i uncols)
        (when (< i uncols)
          (let ([gk (with-view ([cv (field a col-defs)])
                      (vec-with-ref #:types (AstColDef u8) cv i
                        (lambda ([cm : (Ref AstColDef)]) (field cm gen-kind)) GEN_NONE))])
            (if (= gk GEN_NONE) (set! n-plain (+ n-plain 1)) (set! n-gen (+ n-gen 1))))
          (recur (+ i 1))))
      (set-field! tm n-stored-or-plain n-plain)
      (when (> n-gen 0)
        (set-field! tm has-generated 1)
        (when (= n-plain 0)
          (let ([msg (bytes-lit "must have at least one non-generated column")])
            (sp-error-msg! ps a msg)))
        (loop ([i : u64 0]) #:invariant (<= i uncols)
          (when (and (< i uncols) (= (field a err) 0))
            (var [gk : u8 GEN_NONE])
            (var [fl : u32 0])
            (with-view ([cv (field a col-defs)])
              (vec-with-ref #:types (AstColDef Unit) cv i
                (lambda ([cm : (Ref AstColDef)])
                  (set! gk (field cm gen-kind))
                  (set! fl (field cm flags)))
                (void)))
            (when (!= gk GEN_NONE)
              (cond
                [(or (!= (bitand fl COL_FLAG_IS_PK) 0)
                     (!= (bitand fl COL_FLAG_AUTOINCREMENT) 0))
                 (let ([msg (bytes-lit "generated columns cannot be part of the PRIMARY KEY")])
                   (sp-error-msg! ps a msg))]
                [(!= (bitand fl COL_FLAG_HAS_DEFAULT) 0)
                 (let ([msg (bytes-lit "cannot use DEFAULT on a generated column")])
                   (sp-error-msg! ps a msg))]
                [else (void)]))
            (recur (+ i 1))))
        (when (= (field a err) 0)
          (var [deps : (Array u64 64) (array-repeat 0 64)])
          (var [done-mask : u64 0])
          (loop ([i : u64 0]) #:invariant (<= i uncols)
            (when (and (< i uncols) (< i 64) (= (field a err) 0))
              (var [gk : u8 GEN_NONE])
              (var [ge : i32 -1])
              (with-view ([cv (field a col-defs)])
                (vec-with-ref #:types (AstColDef Unit) cv i
                  (lambda ([cm : (Ref AstColDef)])
                    (set! gk (field cm gen-kind))
                    (set! ge (field cm gen-expr)))
                  (void)))
              (if (= gk GEN_NONE)
                  (set! done-mask (bitor done-mask (shl 1 i)))
                  (begin
                    (var [d : u64 0])
                    (gen-expr-validate! sql slen ps a ge d)
                    (array-set! deps i d)))
              (recur (+ i 1))))
          (when (= (field a err) 0)
            (set-field! tm n-gen-cols 0)
            (while (< (field tm n-gen-cols) n-gen)
              (var [prog : bool #f])
              (loop ([i : u64 0]) #:invariant (<= i uncols)
                (when (and (< i uncols) (< i 64))
                  (let* ([gk (with-view ([cv (field a col-defs)])
                               (vec-with-ref #:types (AstColDef u8) cv i
                                 (lambda ([cm : (Ref AstColDef)]) (field cm gen-kind)) GEN_NONE))]
                         [bit (shl 1 i)]
                         [di  (array-ref deps i)])
                    (when (and (!= gk GEN_NONE)
                               (= (bitand done-mask bit) 0)
                               (= (bitand di (bitnot done-mask)) 0))
                      (let ([ng (field tm n-gen-cols)])
                        (when (and (>= ng 0) (< ng 64))
                          (with-view #:mut ([go (field tm gen-order)])
                            (array-set! go (zext u64 ng) (trunc i32 i)))
                          (set-field! tm n-gen-cols (+ ng 1))))
                      (set! done-mask (bitor done-mask bit))
                      (set! prog #t)))
                  (recur (+ i 1))))
              (when (not prog)
                (loop ([i : u64 0]) #:invariant (<= i uncols)
                  (when (and (< i uncols) (< i 64))
                    (let ([gk (with-view ([cv (field a col-defs)])
                                (vec-with-ref #:types (AstColDef u8) cv i
                                  (lambda ([cm : (Ref AstColDef)]) (field cm gen-kind)) GEN_NONE))])
                      (if (and (!= gk GEN_NONE) (= (bitand done-mask (shl 1 i)) 0))
                          (let ([nm (with-view ([cv (field a col-defs)])
                                      (vec-with-ref #:types (AstColDef AstSpan) cv i
                                        (lambda ([cm : (Ref AstColDef)]) (field cm name)) (span-null)))]
                                [pfx (bytes-lit "generated column loop on \"")]
                                [sfx (bytes-lit "\"")])
                            (sp-error-prefix-span-suffix! sql slen ps a pfx nm sfx))
                          (recur (+ i 1))))))
                (break)))))))

    ;; WITHOUT ROWID validation
    (when (and (= (field a err) 0) (!= (field tm without-rowid) 0))
      (when (= (field tm n-pk-cols) 0)
        (let ([pfx (bytes-lit "PRIMARY KEY missing on table ")])
          (sp-error-prefix-span! sql slen ps a pfx (field tm name))))
      (loop ([i : u64 0]) #:invariant (<= i uncols)
        (when (and (< i uncols) (= (field a err) 0))
          (let ([ai (with-view ([cv (field a col-defs)])
                      (vec-with-ref #:types (AstColDef bool) cv i
                        (lambda ([cm : (Ref AstColDef)])
                          (!= (bitand (field cm flags) COL_FLAG_AUTOINCREMENT) 0))
                        #f))])
            (when ai
              (let ([msg (bytes-lit "AUTOINCREMENT not allowed on WITHOUT ROWID tables")])
                (sp-error-msg! ps a msg))))
          (recur (+ i 1))))
      (let* ([raw (field tm n-pk-cols)]
             [clamped (if (< raw 0) 0 (if (> raw 16) 16 raw))]
             [npk (zext u64 clamped)])
        (loop ([k : u64 0]) #:invariant (<= k npk)
          (when (and (< k npk) (< k 16))
            (let ([pi (with-view ([pc (field tm pk-cols)]) (array-ref pc k))]
                  [expl (with-view ([ph (field tm pk-has-explicit-coll)]) (array-ref ph k))])
              (when (>= pi 0)
                (when (and (= (field a err) 0) (= expl 0))
                  (let ([cc (with-view ([cv (field a col-defs)])
                              (vec-with-ref #:types (AstColDef u8) cv (zext u64 pi)
                                (lambda ([cm : (Ref AstColDef)]) (field cm collation))
                                COLL_BINARY))])
                    (when (= cc COLL_CUSTOM_UNRESOLVED)
                      (let ([msg (bytes-lit "custom collation not supported on WITHOUT ROWID PRIMARY KEY")])
                        (sp-error-msg! ps a msg)))))
                (with-view #:mut ([cv (field a col-defs)])
                  (vec-with-mut #:types (AstColDef Unit) cv (zext u64 pi)
                    (lambda ([cm : (Mut AstColDef)])
                      (set-field! cm flags (bitor (field cm flags) COL_FLAG_NOT_NULL)))
                    (void)))))
            (recur (+ k 1))))))

    ;; Detect SQLite INTEGER PRIMARY KEY rowid alias
    (when (and (= (field tm n-pk-cols) 1) (= (field tm without-rowid) 0))
      (let ([pi (with-view ([pc (field tm pk-cols)]) (array-ref pc 0))])
        (when (>= pi 0)
          (let ([tn (with-view ([cv (field a col-defs)])
                      (vec-with-ref #:types (AstColDef AstSpan) cv (zext u64 pi)
                        (lambda ([cm : (Ref AstColDef)]) (field cm type-name)) (span-null)))]
                [k-integer (bytes-lit "INTEGER")])
            (when (with-view ([sl (field a slab)]) (span-ci-eq-bytes? sql slen sl tn k-integer))
              (with-view #:mut ([cv (field a col-defs)])
                (vec-with-mut #:types (AstColDef Unit) cv (zext u64 pi)
                  (lambda ([cm : (Mut AstColDef)])
                    (set-field! cm flags (bitor (field cm flags) COL_FLAG_IS_INT_PK)))
                  (void)))
              (set-field! tm int-pk-col pi))))))

    ;; STRICT table validation
    (when (and (= (field a err) 0) (!= (field tm is-strict) 0))
      (let ([k-int   (bytes-lit "INT")]
            [k-intg  (bytes-lit "INTEGER")]
            [k-real  (bytes-lit "REAL")]
            [k-text  (bytes-lit "TEXT")]
            [k-blob  (bytes-lit "BLOB")]
            [k-any   (bytes-lit "ANY")]
            [k-bool  (bytes-lit "BOOL")]
            [k-boole (bytes-lit "BOOLEAN")]
            [k-uuid  (bytes-lit "UUID")]
            [k-json  (bytes-lit "JSON")]
            [k-jsonb (bytes-lit "JSONB")]
            [k-array (bytes-lit "ARRAY")])
        (loop ([i : u64 0]) #:invariant (<= i uncols)
          (when (and (< i uncols) (= (field a err) 0))
            (var [cn : AstSpan (span-null)])
            (var [tn : AstSpan (span-null)])
            (with-view ([cv (field a col-defs)])
              (vec-with-ref #:types (AstColDef Unit) cv i
                (lambda ([cm : (Ref AstColDef)])
                  (set! cn (field cm name))
                  (set! tn (field cm type-name)))
                (void)))
            (if (or (span-is-null? tn) (= (field tn len) 0))
                (when (sp-record-err-head-direct! ps a)
                  (with-view #:mut ([em (field a errmsg)])
                    (with-view ([sl (field a slab)])
                      (append-lit! em "missing datatype for ")
                      (span-append-to-bytes! em sql slen sl (field tm name))
                      (bytes-push! em 46)
                      (span-append-to-bytes! em sql slen sl cn))))
                (let ([st-code : u8
                        (with-view ([sl (field a slab)])
                          (cond
                            [(span-ci-eq-bytes? sql slen sl tn k-int)   STRICT_INT]
                            [(span-ci-eq-bytes? sql slen sl tn k-intg)  STRICT_INTEGER]
                            [(span-ci-eq-bytes? sql slen sl tn k-real)  STRICT_REAL]
                            [(span-ci-eq-bytes? sql slen sl tn k-text)  STRICT_TEXT]
                            [(span-ci-eq-bytes? sql slen sl tn k-blob)  STRICT_BLOB]
                            [(span-ci-eq-bytes? sql slen sl tn k-any)   STRICT_ANY]
                            [(or (span-ci-eq-bytes? sql slen sl tn k-bool)
                                 (span-ci-eq-bytes? sql slen sl tn k-boole)) STRICT_BOOL]
                            [(span-ci-eq-bytes? sql slen sl tn k-uuid)  STRICT_UUID]
                            [(span-ci-eq-bytes? sql slen sl tn k-json)  STRICT_JSON]
                            [(span-ci-eq-bytes? sql slen sl tn k-jsonb) STRICT_JSONB]
                            [(span-ci-eq-bytes? sql slen sl tn k-array) STRICT_ARRAY]
                            [else STRICT_CUSTOM]))])
                  (let ([aff : u8
                          (cond
                            [(or (= st-code STRICT_INT) (= st-code STRICT_INTEGER) (= st-code STRICT_BOOL)) AFF_INTEGER]
                            [(= st-code STRICT_REAL) AFF_REAL]
                            [(or (= st-code STRICT_TEXT) (= st-code STRICT_JSON) (= st-code STRICT_CUSTOM)) AFF_TEXT]
                            [else AFF_BLOB])])
                    (with-view #:mut ([cv (field a col-defs)])
                      (vec-with-mut #:types (AstColDef Unit) cv i
                        (lambda ([cm : (Mut AstColDef)])
                          (let ([eff-st (if (= (field cm rich-type) RICH_ARRAY) STRICT_ARRAY st-code)])
                            (set-field! cm strict-type eff-st)
                            (set-field! cm affinity (if (= eff-st STRICT_ARRAY) AFF_BLOB aff))))
                        (void))))))
            (recur (+ i 1)))))
      (let* ([raw (field tm n-pk-cols)]
             [clamped (if (< raw 0) 0 (if (> raw 16) 16 raw))]
             [npk (zext u64 clamped)])
        (loop ([k : u64 0]) #:invariant (<= k npk)
          (when (and (< k npk) (< k 16))
            (let ([pi (with-view ([pc (field tm pk-cols)]) (array-ref pc k))])
              (when (and (>= pi 0) (!= pi (field tm int-pk-col)))
                (with-view #:mut ([cv (field a col-defs)])
                  (vec-with-mut #:types (AstColDef Unit) cv (zext u64 pi)
                    (lambda ([cm : (Mut AstColDef)])
                      (set-field! cm flags (bitor (field cm flags) COL_FLAG_NOT_NULL)))
                    (void)))))
            (recur (+ k 1))))))

    ;; Final has-default-expr summary
    (when (= (field a err) 0)
      (set-field! tm has-default-expr 0)
      (loop ([i : u64 0]) #:invariant (<= i uncols)
        (when (< i uncols)
          (let ([has-de (with-view ([cv (field a col-defs)])
                          (vec-with-ref #:types (AstColDef bool) cv i
                            (lambda ([cm : (Ref AstColDef)])
                              (and (!= (bitand (field cm flags) COL_FLAG_HAS_DEFAULT) 0)
                                   (>= (field cm default-expr) 0)))
                            #f))])
            (when has-de (set-field! tm has-default-expr 1)))
          (recur (+ i 1))))))

  (set-field! tm n-fks (trunc i32 (with-view ([fv (field a fk-defs)]) (vec-len fv))))
  (set-field! a tbl-schema tm)
  (if (= (field a err) 0) 0 1))

(define-fn (sp-record-err-head-direct! [ps : (Mut SafeParserState)] [a : (Mut SqlAstArena)]) -> bool
  (if (!= (field a err) 0)
      #f
      (begin
        (set-field! a err 1)
        (let ([off (with-view ([cur (field ps cur)]) (field cur start-off))])
          (set-field! a err-offset (trunc i32 off)))
        (with-view #:mut ([em (field a errmsg)]) (bytes-clear! em))
        #t)))

;; ============================================================================
;; 2. CREATE [UNIQUE] INDEX Schema Parser (`sql-parse-index-schema!`)
;; ============================================================================

;; Parse comma-separated positive decimal weights (e.g. "2.0,1.0") into `im.fts-weights`.
(define-fn (parse-fts-weights-bytes! [wb : (Ref Bytes)] [im : (Mut AstIndexSchema)]) -> bool
  (let ([n (bytes-len wb)])
    (when (= n 0) (return #f))
    (var [count : u64 0])
    (var [ok    : bool #t])
    (bytes-with-slice #:types (Unit) wb
      (lambda ([s : (Ref (Slice u8 sn))] [sn : u64])
        (loop ([pos : u64 0]) #:invariant (<= pos sn)
          (when (and (< pos sn) ok)
            ;; Skip leading spaces
            (let ([p0 (min (loop ([i : u64 pos]) #:invariant (<= i sn)
                             (if (and (< i sn) (= (slice-ref s i) 32)) (recur (+! i 1)) i))
                           sn)])
              (when (< p0 sn)
                (var [int-part : f64 0.0])
                (var [frac     : f64 0.0])
                (var [div      : f64 1.0])
                (var [in-frac  : bool #f])
                (var [digits   : u64 0])
                (let ([p1 (min (loop ([i : u64 p0]) #:invariant (<= i sn)
                                 (if (< i sn)
                                     (let ([c (slice-ref s i)])
                                       (cond
                                         [(and (>= c 48) (<= c 57))
                                          (let ([d (u64->f64 (zext u64 (- c 48)))])
                                            (if in-frac
                                                (begin (set! div (f* div 10.0))
                                                       (set! frac (f+ frac (f/ d div))))
                                                (set! int-part (f+ (f* int-part 10.0) d)))
                                            (set! digits (+ digits 1)))
                                          (recur (+! i 1))]
                                         [(and (= c 46) (not in-frac))
                                          (set! in-frac #t)
                                          (recur (+! i 1))]
                                         [else i]))
                                     i))
                               sn)])
                  (let ([p2 (min (loop ([i : u64 p1]) #:invariant (<= i sn)
                                   (if (and (< i sn) (= (slice-ref s i) 32)) (recur (+! i 1)) i))
                                 sn)])
                    (let ([ci count])
                      (if (or (= digits 0) (>= ci 16))
                          (set! ok #f)
                          (let ([v (f+ int-part frac)])
                            (if (f<= v 0.0)
                                (set! ok #f)
                                (begin
                                  (with-view #:mut ([ws (field im fts-weights)])
                                    (array-set! ws ci v))
                                  (set! count (+ ci 1))
                                  (cond
                                    [(>= p2 sn) (void)]
                                    [(= (slice-ref s p2) 44) (recur (+! p2 1))]
                                    [else (set! ok #f)]))))))))))))))
    (when (and ok (> count 0) (<= count 16))
      (set-field! im fts-n-weights (trunc u8 count)))
    (and ok (> count 0))))

;; Parse a strictly positive integer dimension in [1..65536] from ASCII bytes.
;; Returns 0 on invalid input.
(define-fn (parse-vec-dims-bytes [bs : (Ref Bytes)]) -> u32
  (bytes-with-slice #:types (u32) bs
    (lambda ([s : (Ref (Slice u8 sn))] [sn : u64])
      (if (= sn 0)
          0
          (loop ([i : u64 0] [acc : u64 0] [ok : bool #t]) #:invariant (<= i sn)
            (if (< i sn)
                (let ([c (slice-ref s i)])
                  (if (and (>= c 48) (<= c 57))
                      (let ([next (+ (* acc 10) (zext u64 (- c 48)))])
                        (if (> next 65536)
                            (recur (+ i 1) 0 #f)
                            (recur (+ i 1) next ok)))
                      (recur (+ i 1) 0 #f)))
                (if (and ok (> acc 0) (<= acc 65536))
                    (trunc u32 acc)
                    0)))))))

(define-fn (sql-parse-index-schema! [sql : (Ref (Slice u8 slen))] [slen : u64]
                                    [a : (Mut SqlAstArena)]) -> i32
  (sql-ast-arena-reset! a)
  (var [im : AstIndexSchema (ast-index-schema-empty)])
  (var [ps : SafeParserState (sp-new 0)])
  (sp-init! sql slen 0 ps a)
  (let ([w1 (bytes-lit "CREATE")] [w2 (bytes-lit "INDEX")]
        [w3 (bytes-lit "ON")]     [w4 (bytes-lit "'('")])
    (sp-expect! sql slen ps a TOK_CREATE w1)
    (when (sp-match! sql slen ps a TOK_UNIQUE) (set-field! im is-unique 1))
    (sp-expect! sql slen ps a TOK_INDEX w2)
    (when (sp-match! sql slen ps a TOK_IF)
      (let ([wn (bytes-lit "NOT")] [we (bytes-lit "EXISTS")])
        (sp-expect! sql slen ps a TOK_NOT wn)
        (sp-expect! sql slen ps a TOK_EXISTS we)))
    (var [dummy-s : AstSpan (span-null)])
    (let ([wi (bytes-lit "index name")] [wt (bytes-lit "table name")])
      (set-field! im name (sp-parse-schema-ident! sql slen ps a wi dummy-s))
      (sp-expect! sql slen ps a TOK_ON w3)
      (set-field! im tbl-name (sp-parse-ident! sql slen ps a wt)))
    ;; Optional `USING <method>` (`fts`, `fts5`, `vec_flat`, `vec_ivf`, or `btree`)
    (when (sp-match! sql slen ps a TOK_USING)
      (let* ([wm (bytes-lit "index method")]
             [ms (sp-parse-ident! sql slen ps a wm)]
             [k-fts   (bytes-lit "fts")]
             [k-fts5  (bytes-lit "fts5")]
             [k-vflat (bytes-lit "vec_flat")]
             [k-vivf  (bytes-lit "vec_ivf")]
             [k-btree (bytes-lit "btree")])
        (let ([is-fts   (with-view ([sl (field a slab)])
                          (or (span-ci-eq-bytes? sql slen sl ms k-fts)
                              (span-ci-eq-bytes? sql slen sl ms k-fts5)))]
              [is-vflat (with-view ([sl (field a slab)])
                          (span-ci-eq-bytes? sql slen sl ms k-vflat))]
              [is-vivf  (with-view ([sl (field a slab)])
                          (span-ci-eq-bytes? sql slen sl ms k-vivf))]
              [is-bt    (with-view ([sl (field a slab)])
                          (span-ci-eq-bytes? sql slen sl ms k-btree))])
          (cond
            [is-fts
             (when (!= (field im is-unique) 0)
               (let ([msg (bytes-lit "UNIQUE is not supported on FTS indexes")])
                 (sp-error-msg! ps a msg)))
             (set-field! im index-kind IDX_KIND_FTS)
             (set-field! im fts-stemmer FTS_OPT_STEM_PORTER)]
            [is-vflat
             (when (!= (field im is-unique) 0)
               (let ([msg (bytes-lit "UNIQUE is not supported on vector indexes")])
                 (sp-error-msg! ps a msg)))
             (set-field! im index-kind IDX_KIND_VEC_FLAT)
             (set-field! im vec-dims 0)
             (set-field! im vec-lists 0)
             (set-field! im vec-nprobe 0)
             (set-field! im vec-metric VEC_OPT_METRIC_COSINE)
             (set-field! im vec-quant VEC_OPT_QUANT_F32)]
            [is-vivf
             (when (!= (field im is-unique) 0)
               (let ([msg (bytes-lit "UNIQUE is not supported on vector indexes")])
                 (sp-error-msg! ps a msg)))
             (set-field! im index-kind IDX_KIND_VEC_IVF)
             (set-field! im vec-dims 0)
             (set-field! im vec-lists 0)
             (set-field! im vec-nprobe 0)
             (set-field! im vec-metric VEC_OPT_METRIC_COSINE)
             (set-field! im vec-quant VEC_OPT_QUANT_SQ8)]
            [is-bt
             (set-field! im index-kind IDX_KIND_BTREE)]
            [else
             (let ([msg (bytes-lit "unsupported index method (expected btree, fts, vec_flat, or vec_ivf)")])
               (sp-error-msg! ps a msg))]))))
    (sp-expect! sql slen ps a TOK_LPAREN w4))
  (let ([cmark (with-view ([sc (field a scr-spans)]) (vec-len sc))])
    (while (and (= (field a err) 0)
                (!= (sp-cur-kind ps) TOK_RPAREN)
                (!= (sp-cur-kind ps) TOK_EOF))
      (let* ([wc (bytes-lit "column name")]
             [cn (sp-parse-ident! sql slen ps a wc)])
        (var [has-coll : u8 0])
        (var [coll     : u8 COLL_BINARY])
        (when (sp-match! sql slen ps a TOK_COLLATE)
          (set! coll (sp-parse-index-collation-name! sql slen ps a))
          (set! has-coll 1))
        (var [desc : u8 0])
        (if (sp-match! sql slen ps a TOK_DESC)
            (set! desc 1)
            (let ([_a (sp-match! sql slen ps a TOK_ASC)]) (void)))
        (let ([nc (field im ncols)])
          (when (and (>= nc 0) (< nc 16))
            (let ([u (zext u64 nc)])
              (with-view #:mut ([sc (field a scr-spans)]) (vec-push! sc cn))
              (with-view #:mut ([co (field im colls)])             (array-set! co u coll))
              (with-view #:mut ([hc (field im has-explicit-coll)]) (array-set! hc u has-coll))
              (with-view #:mut ([ds (field im desc)])              (array-set! ds u desc))
              (set-field! im ncols (+ nc 1))))))
      (when (not (sp-match! sql slen ps a TOK_COMMA)) (break)))
    (var [coff : i32 0])
    (var [clen : i32 0])
    (ast-commit-span-scratch! a cmark coff clen)
    (set-field! im cols-off coff))
  (let ([wrp (bytes-lit "')'")]) (sp-expect! sql slen ps a TOK_RPAREN wrp))
  ;; Optional `WITH (tokenizer='unicode61'|'porter', stemmer='porter'|'none', weights='2.0,1.0')`
  (when (and (= (field a err) 0) (= (field im index-kind) IDX_KIND_FTS)
             (sp-match! sql slen ps a TOK_WITH))
    (let ([wlp (bytes-lit "'('")] [weq (bytes-lit "'='")] [wrp (bytes-lit "')'")])
      (sp-expect! sql slen ps a TOK_LPAREN wlp)
      (var [explicit-stem : bool #f])
      (while (and (= (field a err) 0)
                  (!= (sp-cur-kind ps) TOK_RPAREN)
                  (!= (sp-cur-kind ps) TOK_EOF))
        (let* ([wk (bytes-lit "option name")]
               [ks (sp-parse-ident! sql slen ps a wk)])
          (sp-expect! sql slen ps a TOK_EQ weq)
          (var [vs : AstSpan (span-null)])
          (if (= (sp-cur-kind ps) TOK_STRING)
              (begin
                (set! vs (with-view ([cur (field ps cur)]) (span-from-tok cur)))
                (sp-advance! sql slen ps a))
              (let ([wv (bytes-lit "option value")])
                (set! vs (sp-parse-ident! sql slen ps a wv))))
          (when (= (field a err) 0)
            (let ([k-tok  (bytes-lit "tokenizer")]
                  [k-stem (bytes-lit "stemmer")]
                  [k-wts  (bytes-lit "weights")]
                  [v-port (bytes-lit "porter")]
                  [v-uni  (bytes-lit "unicode61")]
                  [v-asc  (bytes-lit "ascii")]
                  [v-code (bytes-lit "code")]
                  [v-none (bytes-lit "none")])
              (let ([is-tok  (with-view ([sl (field a slab)]) (span-ci-eq-bytes? sql slen sl ks k-tok))]
                    [is-stem (with-view ([sl (field a slab)]) (span-ci-eq-bytes? sql slen sl ks k-stem))]
                    [is-wts  (with-view ([sl (field a slab)]) (span-ci-eq-bytes? sql slen sl ks k-wts))])
                (cond
                  [is-tok
                   (let ([vp (with-view ([sl (field a slab)]) (span-ci-eq-bytes? sql slen sl vs v-port))]
                         [vc (with-view ([sl (field a slab)]) (span-ci-eq-bytes? sql slen sl vs v-code))]
                         [vu (with-view ([sl (field a slab)])
                               (or (span-ci-eq-bytes? sql slen sl vs v-uni)
                                   (span-ci-eq-bytes? sql slen sl vs v-asc)))])
                     (cond
                       [vp (unless explicit-stem (set-field! im fts-stemmer FTS_OPT_STEM_PORTER))]
                       [vc (unless explicit-stem (set-field! im fts-stemmer FTS_OPT_STEM_CODE))]
                       [vu (unless explicit-stem (set-field! im fts-stemmer FTS_OPT_STEM_NONE))]
                       [else
                        (let ([msg (bytes-lit "unsupported FTS tokenizer (expected porter, code, unicode61, or ascii)")])
                          (sp-error-msg! ps a msg))]))]
                  [is-stem
                   (let ([vp (with-view ([sl (field a slab)]) (span-ci-eq-bytes? sql slen sl vs v-port))]
                         [vc (with-view ([sl (field a slab)]) (span-ci-eq-bytes? sql slen sl vs v-code))]
                         [vn (with-view ([sl (field a slab)]) (span-ci-eq-bytes? sql slen sl vs v-none))])
                     (cond
                       [vp (set-field! im fts-stemmer FTS_OPT_STEM_PORTER) (set! explicit-stem #t)]
                       [vc (set-field! im fts-stemmer FTS_OPT_STEM_CODE)   (set! explicit-stem #t)]
                       [vn (set-field! im fts-stemmer FTS_OPT_STEM_NONE)   (set! explicit-stem #t)]
                       [else
                        (let ([msg (bytes-lit "unsupported FTS stemmer (expected porter, code, or none)")])
                          (sp-error-msg! ps a msg))]))]
                  [is-wts
                   (let ([wb (bytes-empty)])
                     (with-view ([sl (field a slab)])
                       (span-append-to-bytes! wb sql slen sl vs))
                     (unless (parse-fts-weights-bytes! wb im)
                       (let ([msg (bytes-lit "invalid FTS weights option (expected comma-separated positive numbers)")])
                         (sp-error-msg! ps a msg))))]
                  [else
                   (let ([msg (bytes-lit "unknown FTS index option")])
                     (sp-error-msg! ps a msg))])))))
        (when (not (sp-match! sql slen ps a TOK_COMMA)) (break)))
      (sp-expect! sql slen ps a TOK_RPAREN wrp)))
  ;; Vector index validation & `WITH (dims=..., metric=..., quant=..., [lists=..., nprobe=...])`
  (when (and (= (field a err) 0)
             (or (= (field im index-kind) IDX_KIND_VEC_FLAT)
                 (= (field im index-kind) IDX_KIND_VEC_IVF)))
    (when (!= (field im ncols) 1)
      (let ([msg (bytes-lit "vector index must index exactly one column")])
        (sp-error-msg! ps a msg)))
    (when (and (= (field a err) 0) (sp-match! sql slen ps a TOK_WITH))
      (let ([wlp (bytes-lit "'('")] [weq (bytes-lit "'='")] [wrp (bytes-lit "')'")])
        (sp-expect! sql slen ps a TOK_LPAREN wlp)
        (while (and (= (field a err) 0)
                    (!= (sp-cur-kind ps) TOK_RPAREN)
                    (!= (sp-cur-kind ps) TOK_EOF))
          (let* ([wk (bytes-lit "option name")]
                 [ks (sp-parse-ident! sql slen ps a wk)])
            (sp-expect! sql slen ps a TOK_EQ weq)
            (var [vs : AstSpan (span-null)])
            (let ([ck (sp-cur-kind ps)])
              (if (or (= ck TOK_STRING) (= ck TOK_INT))
                  (begin
                    (set! vs (with-view ([cur (field ps cur)]) (span-from-tok cur)))
                    (sp-advance! sql slen ps a))
                  (let ([wv (bytes-lit "option value")])
                    (set! vs (sp-parse-ident! sql slen ps a wv)))))
            (when (= (field a err) 0)
              (let ([k-dims   (bytes-lit "dims")]
                    [k-metric (bytes-lit "metric")]
                    [k-quant  (bytes-lit "quant")]
                    [k-lists  (bytes-lit "lists")]
                    [k-nprobe (bytes-lit "nprobe")])
                (let ([is-dims   (with-view ([sl (field a slab)]) (span-ci-eq-bytes? sql slen sl ks k-dims))]
                      [is-metric (with-view ([sl (field a slab)]) (span-ci-eq-bytes? sql slen sl ks k-metric))]
                      [is-quant  (with-view ([sl (field a slab)]) (span-ci-eq-bytes? sql slen sl ks k-quant))]
                      [is-lists  (with-view ([sl (field a slab)]) (span-ci-eq-bytes? sql slen sl ks k-lists))]
                      [is-nprobe (with-view ([sl (field a slab)]) (span-ci-eq-bytes? sql slen sl ks k-nprobe))])
                  (cond
                    [is-dims
                     (let ([db (bytes-empty)])
                       (with-view ([sl (field a slab)])
                         (span-append-to-bytes! db sql slen sl vs))
                       (let ([d (parse-vec-dims-bytes db)])
                         (if (= d 0)
                             (let ([msg (bytes-lit "invalid vector dims (expected integer in 1..65536)")])
                               (sp-error-msg! ps a msg))
                             (set-field! im vec-dims d))))]
                    [is-metric
                     (let ([m-cos  (bytes-lit "cosine")]
                           [m-l2   (bytes-lit "l2")]
                           [m-euc  (bytes-lit "euclidean")]
                           [m-dot  (bytes-lit "dot")]
                           [m-ip   (bytes-lit "ip")])
                       (let ([ic (with-view ([sl (field a slab)]) (span-ci-eq-bytes? sql slen sl vs m-cos))]
                             [il (with-view ([sl (field a slab)])
                                   (or (span-ci-eq-bytes? sql slen sl vs m-l2)
                                       (span-ci-eq-bytes? sql slen sl vs m-euc)))]
                             [id (with-view ([sl (field a slab)])
                                   (or (span-ci-eq-bytes? sql slen sl vs m-dot)
                                       (span-ci-eq-bytes? sql slen sl vs m-ip)))])
                         (cond
                           [ic (set-field! im vec-metric VEC_OPT_METRIC_COSINE)]
                           [il (set-field! im vec-metric VEC_OPT_METRIC_L2)]
                           [id (set-field! im vec-metric VEC_OPT_METRIC_DOT)]
                           [else
                            (let ([msg (bytes-lit "unsupported vector metric (expected cosine, l2, or dot)")])
                              (sp-error-msg! ps a msg))])))]
                    [is-quant
                     (let ([q-f32 (bytes-lit "f32")]
                           [q-f16 (bytes-lit "f16")]
                           [q-sq8 (bytes-lit "sq8")]
                           [q-bit (bytes-lit "bit")]
                           [q-bin (bytes-lit "binary")]
                           [q-rab (bytes-lit "rabitq")])
                       (let ([i32 (with-view ([sl (field a slab)]) (span-ci-eq-bytes? sql slen sl vs q-f32))]
                             [i16 (with-view ([sl (field a slab)]) (span-ci-eq-bytes? sql slen sl vs q-f16))]
                             [is8 (with-view ([sl (field a slab)]) (span-ci-eq-bytes? sql slen sl vs q-sq8))]
                             [ibt (with-view ([sl (field a slab)])
                                    (or (span-ci-eq-bytes? sql slen sl vs q-bit)
                                        (span-ci-eq-bytes? sql slen sl vs q-bin)
                                        (span-ci-eq-bytes? sql slen sl vs q-rab)))])
                         (cond
                           [i32 (set-field! im vec-quant VEC_OPT_QUANT_F32)]
                           [i16 (set-field! im vec-quant VEC_OPT_QUANT_F16)]
                           [is8 (set-field! im vec-quant VEC_OPT_QUANT_SQ8)]
                           [ibt (set-field! im vec-quant VEC_OPT_QUANT_BIT)]
                           [else
                            (let ([msg (bytes-lit "unsupported vector quant (expected f32, f16, sq8, or bit)")])
                              (sp-error-msg! ps a msg))])))]
                    [is-lists
                     (if (!= (field im index-kind) IDX_KIND_VEC_IVF)
                         (let ([msg (bytes-lit "lists option is only supported on vec_ivf indexes")])
                           (sp-error-msg! ps a msg))
                         (let ([db (bytes-empty)])
                           (with-view ([sl (field a slab)])
                             (span-append-to-bytes! db sql slen sl vs))
                           (let ([v (parse-vec-dims-bytes db)])
                             (if (or (= v 0) (> v 4096))
                                 (let ([msg (bytes-lit "invalid IVF lists (expected integer in 1..4096)")])
                                   (sp-error-msg! ps a msg))
                                 (set-field! im vec-lists v)))))]
                    [is-nprobe
                     (if (!= (field im index-kind) IDX_KIND_VEC_IVF)
                         (let ([msg (bytes-lit "nprobe option is only supported on vec_ivf indexes")])
                           (sp-error-msg! ps a msg))
                         (let ([db (bytes-empty)])
                           (with-view ([sl (field a slab)])
                             (span-append-to-bytes! db sql slen sl vs))
                           (let ([v (parse-vec-dims-bytes db)])
                             (if (or (= v 0) (> v 4096))
                                 (let ([msg (bytes-lit "invalid IVF nprobe (expected integer in 1..4096)")])
                                   (sp-error-msg! ps a msg))
                                 (set-field! im vec-nprobe v)))))]
                    [else
                     (let ([msg (bytes-lit "unknown vector index option")])
                       (sp-error-msg! ps a msg))])))))
          (when (not (sp-match! sql slen ps a TOK_COMMA)) (break)))
        (sp-expect! sql slen ps a TOK_RPAREN wrp)))
    (when (and (= (field a err) 0) (= (field im vec-dims) 0))
      (let ([msg (bytes-lit "vector index requires WITH (dims=<positive integer>)")])
        (sp-error-msg! ps a msg))))
  (when (and (= (field a err) 0) (sp-match! sql slen ps a TOK_WHERE))
    (if (!= (field im index-kind) IDX_KIND_BTREE)
        (let ([msg (bytes-lit "partial indexes are only supported on B-tree indexes")])
          (sp-error-msg! ps a msg))
        (set-field! im where-expr (parse-expr! sql slen ps a))))
  (set-field! a idx-schema im)
  (if (= (field a err) 0) 0 1))

;; ============================================================================
;; 3. CREATE [TEMP] TRIGGER Schema Parser (`sql-parse-trigger-schema!`)
;; ============================================================================

(define-fn (validate-trigger-body! [sql : (Ref (Slice u8 slen))] [slen : u64]
                                   [body-off : u64] [body-len : u64]
                                   [ps : (Mut SafeParserState)] [a : (Mut SqlAstArena)]) -> Unit
  (when (or (> body-off slen) (> body-len (- slen body-off))) (return))
  (let-view ([bsl (sub-slice sql body-off body-len)])
    (var [ba : SqlAstArena (sql-ast-arena-new)])
    (var [bp : SafeParserState (sp-new 0)])
    (sp-init! bsl body-len 0 bp ba)
    (var [nstmts : i32 0])
    (while (= (field ba err) 0)
      (while (= (sp-cur-kind bp) TOK_SEMI)
        (sp-advance! bsl body-len bp ba))
      (when (= (sp-cur-kind bp) TOK_EOF) (break))
      (let ([s0 (with-view ([cur (field bp cur)]) (field cur start-off))])
        (let ([_st (parse-one-stmt! bsl body-len bp ba s0)]) (void)))
      (set! nstmts (+ nstmts 1))
      (when (and (= (field ba err) 0)
                 (!= (sp-cur-kind bp) TOK_SEMI)
                 (!= (sp-cur-kind bp) TOK_EOF))
        (let ([pfx (bytes-lit "syntax error in trigger body")])
          (sp-error-near! bsl body-len bp ba pfx))))
    (if (!= (field ba err) 0)
        (with-view ([bem (field ba errmsg)])
          (sp-error-msg! ps a bem))
        (when (= nstmts 0)
          (let ([msg (bytes-lit "trigger body cannot be empty")])
            (sp-error-msg! ps a msg))))))

(define-fn (sql-parse-trigger-schema! [sql : (Ref (Slice u8 slen))] [slen : u64]
                                      [a : (Mut SqlAstArena)]) -> i32
  (sql-ast-arena-reset! a)
  (var [tr : AstTriggerSchema (ast-trigger-schema-empty)])
  (var [ps : SafeParserState (sp-new 0)])
  (sp-init! sql slen 0 ps a)
  (let ([w1 (bytes-lit "CREATE")] [w2 (bytes-lit "TRIGGER")])
    (sp-expect! sql slen ps a TOK_CREATE w1)
    (let ([_t (sp-match! sql slen ps a TOK_TEMP)]) (void))
    (sp-expect! sql slen ps a TOK_TRIGGER w2))
  (when (sp-match! sql slen ps a TOK_IF)
    (let ([wn (bytes-lit "NOT")] [we (bytes-lit "EXISTS")])
      (sp-expect! sql slen ps a TOK_NOT wn)
      (sp-expect! sql slen ps a TOK_EXISTS we)))
  (var [dummy-s : AstSpan (span-null)])
  (let ([wn (bytes-lit "trigger name")])
    (set-field! tr name (sp-parse-schema-ident! sql slen ps a wn dummy-s)))
  (set-field! tr timing TRIG_BEFORE)
  (if (sp-match! sql slen ps a TOK_BEFORE)
      (set-field! tr timing TRIG_BEFORE)
      (when (sp-match! sql slen ps a TOK_AFTER)
        (set-field! tr timing TRIG_AFTER)))
  (cond
    [(sp-match! sql slen ps a TOK_INSERT) (set-field! tr event TRIG_INSERT)]
    [(sp-match! sql slen ps a TOK_DELETE) (set-field! tr event TRIG_DELETE)]
    [(sp-match! sql slen ps a TOK_UPDATE)
     (set-field! tr event TRIG_UPDATE)
     (when (sp-match! sql slen ps a TOK_OF)
       (let ([umark (with-view ([sc (field a scr-spans)]) (vec-len sc))])
         (while (= (field a err) 0)
           (let* ([wc (bytes-lit "column name")]
                  [cn (sp-parse-ident! sql slen ps a wc)])
             (with-view #:mut ([sc (field a scr-spans)]) (vec-push! sc cn)))
           (when (not (sp-match! sql slen ps a TOK_COMMA)) (break)))
         (var [uoff : i32 0])
         (var [ulen : i32 0])
         (ast-commit-span-scratch! a umark uoff ulen)
         (set-field! tr update-cols-off uoff)
         (set-field! tr n-update-cols ulen)))]
    [else
     (let ([msg (bytes-lit "expected INSERT, UPDATE, or DELETE in CREATE TRIGGER")])
       (sp-error-msg! ps a msg))])
  (let ([won (bytes-lit "ON")] [wt (bytes-lit "table name")])
    (sp-expect! sql slen ps a TOK_ON won)
    (set-field! tr tbl-name (sp-parse-ident! sql slen ps a wt)))
  (when (sp-match! sql slen ps a TOK_FOR)
    (let ([we (bytes-lit "EACH")] [wr (bytes-lit "ROW")])
      (sp-expect! sql slen ps a TOK_EACH we)
      (sp-expect! sql slen ps a TOK_ROW wr)))
  (when (sp-match! sql slen ps a TOK_WHEN)
    (let* ([ws     (with-view ([cur (field ps cur)]) (field cur start-off))]
           [_we    (parse-expr! sql slen ps a)]
           [we-end (with-view ([cur (field ps cur)]) (field cur start-off))])
      (when (and (= (field a err) 0) (>= we-end ws))
        (set-field! tr when-sql (span-trim-sql sql slen ws we-end)))))
  (let ([wb (bytes-lit "BEGIN")]) (sp-expect! sql slen ps a TOK_BEGIN wb))
  (let ([bs (with-view ([cur (field ps cur)]) (field cur start-off))])
    (var [case-depth : i32 0])
    (var [has-end    : bool #f])
    (var [be         : u64 0])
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
               (set! be (with-view ([cur (field ps cur)]) (field cur start-off)))
               (set! has-end #t)
               (sp-advance! sql slen ps a)
               (break)))]
        [else (sp-advance! sql slen ps a)]))
    (when (and (= (field a err) 0) (not has-end))
      (let ([msg (bytes-lit "expected END at end of trigger body")])
        (sp-error-msg! ps a msg)))
    (when (and (= (field a err) 0) has-end (>= be bs))
      (let ([bsp (span-trim-sql sql slen bs be)])
        (set-field! tr body-sql bsp)
        (validate-trigger-body! sql slen (field bsp off) (field bsp len) ps a))))
  (set-field! a trig-schema tr)
  (if (= (field a err) 0) 0 1))

;; ============================================================================
;; 4. CREATE [TEMP] VIEW Schema Parser (`sql-parse-view-schema!`)
;; ============================================================================

(define-fn (sql-parse-view-schema! [sql : (Ref (Slice u8 slen))] [slen : u64]
                                   [a : (Mut SqlAstArena)]) -> i32
  (sql-ast-arena-reset! a)
  (var [vm : AstViewSchema (ast-view-schema-empty)])
  (var [ps : SafeParserState (sp-new 0)])
  (sp-init! sql slen 0 ps a)
  (let ([w1 (bytes-lit "CREATE")] [w2 (bytes-lit "VIEW")])
    (sp-expect! sql slen ps a TOK_CREATE w1)
    (let ([_t (sp-match! sql slen ps a TOK_TEMP)]) (void))
    (sp-expect! sql slen ps a TOK_VIEW w2))
  (when (sp-match! sql slen ps a TOK_IF)
    (let ([wn (bytes-lit "NOT")] [we (bytes-lit "EXISTS")])
      (sp-expect! sql slen ps a TOK_NOT wn)
      (sp-expect! sql slen ps a TOK_EXISTS we)))
  (var [name-start : u64 (with-view ([cur (field ps cur)]) (field cur start-off))])
  (let* ([wv (bytes-lit "view name")]
         [first (sp-parse-ident! sql slen ps a wv)])
    (if (sp-match! sql slen ps a TOK_DOT)
        (begin
          (set! name-start (with-view ([cur (field ps cur)]) (field cur start-off)))
          (set-field! vm name (sp-parse-ident! sql slen ps a wv)))
        (set-field! vm name first)))
  (when (sp-match! sql slen ps a TOK_LPAREN)
    (let ([cmark (with-view ([sc (field a scr-spans)]) (vec-len sc))])
      (while (= (field a err) 0)
        (let* ([wc (bytes-lit "column name")]
               [cn (sp-parse-ident! sql slen ps a wc)])
          (with-view #:mut ([sc (field a scr-spans)]) (vec-push! sc cn)))
        (when (not (sp-match! sql slen ps a TOK_COMMA)) (break)))
      (var [coff : i32 0])
      (var [clen : i32 0])
      (ast-commit-span-scratch! a cmark coff clen)
      (set-field! vm col-names-off coff)
      (set-field! vm n-cols clen))
    (let ([wrp (bytes-lit "')'")]) (sp-expect! sql slen ps a TOK_RPAREN wrp)))
  (let ([was (bytes-lit "AS")]) (sp-expect! sql slen ps a TOK_AS was))
  (let* ([sel-start (with-view ([cur (field ps cur)]) (field cur start-off))]
         [_vs       (parse-select-stmt! sql slen ps a)]
         [sel-end   (with-view ([cur (field ps cur)]) (field cur start-off))])
    (when (and (= (field a err) 0)
               (!= (sp-cur-kind ps) TOK_SEMI)
               (!= (sp-cur-kind ps) TOK_EOF))
      (let ([pfx (bytes-lit "syntax error")])
        (sp-error-near! sql slen ps a pfx)))
    (when (and (= (field a err) 0)
               (> (with-view ([pn (field a param-names)]) (vec-len pn)) 0))
      (let ([msg (bytes-lit "parameters are not allowed in views")])
        (sp-error-msg! ps a msg)))
    (when (and (= (field a err) 0) (>= sel-end sel-start) (>= sel-end name-start))
      (set-field! vm select-sql (span-trim-sql sql slen sel-start sel-end))
      (set-field! vm rest-sql   (span-trim-sql sql slen name-start sel-end))))
  (set-field! a view-schema vm)
  (if (= (field a err) 0) 0 1))
