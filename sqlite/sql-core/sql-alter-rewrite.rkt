#lang bedrock

;; 0-Unsafe, Z3-Verified Extended ALTER TABLE DDL Rewriters & Identifier Scanner
;; (`sqlite/sql-alter-rewrite.rkt`).
;;
;; Migrated from `sqlite/engine/schema.brk` (lines 317-750, 1164-1172) and
;; `sqlite/engine/parser.brk` (lines 17-93) into safe `#lang bedrock` over
;; `sql-lexer-safe.rkt`.
;;
;; ZERO unsafe code, ZERO raw pointers, ZERO manual parser peek/cleanup state.

(require (for-syntax racket/base)
         bedrock/std/vec
         "../common/bytes.rkt"
         "../grammar/sql-lexer-safe.rkt"
         "../grammar/sql-parser-ast.rkt")

(provide sql-alter-rewrite-drop-col!
         sql-alter-rewrite-col!
         sql-alter-rewrite-add-constraint!
         sql-alter-rewrite-drop-constraint!
         sql-alter-rewrite-table-opt!
         sql-contains-ident?
         sql-enum-type-id-hash
         sql-enum-append-quoted!)

(define-struct AlterTok #:layout c
  [kind : i32]
  [off  : u64]
  [len  : u64]
  [span : AstSpan])

(define-fn (tokenize-sql [sql : (Ref (Slice u8 slen))] [slen : u64]
                         [slab : (Mut Bytes)]) -> (Vec AlterTok)
  (let ([tokens (vec-new #:types (AlterTok))]
        [tok    (safe-tok-empty)])
    (var [pos : u64 0])
    (loop ()
      (let ([before pos])
        (sql-safe-lex-next! sql slen pos slab tok)
        (let ([k (field tok kind)])
          (when (and (!= k TOK_EOF) (> pos before))
            (let* ([off  (min (field tok start-off) slen)]
                   [tlen (min (field tok len) (- slen off))])
              (vec-push! tokens (AlterTok k off tlen (span-from-tok tok))))
            (recur)))))
    tokens))

(define-fn (atok-kind [ts : (Ref (Slice AlterTok nt))] [nt : u64] [i : u64]) -> i32 #:inline always
  (if (< i nt) (field (slice-ref ts i) kind) TOK_EOF))

(define-fn (atok-off [ts : (Ref (Slice AlterTok nt))] [nt : u64] [i : u64] [slen : u64]) -> u64
  #:inline always
  #:ensures (<= result slen)
  (if (< i nt) (min (field (slice-ref ts i) off) slen) slen))

(define-fn (atok-end [ts : (Ref (Slice AlterTok nt))] [nt : u64] [i : u64] [slen : u64]) -> u64
  #:inline always
  #:ensures (<= result slen)
  (if (< i nt)
      (let* ([t (slice-ref ts i)]
             [o (min (field t off) slen)]
             [l (min (field t len) (- slen o))])
        (+ o l))
      slen))

(define-fn (atok-span [ts : (Ref (Slice AlterTok nt))] [nt : u64] [i : u64]) -> AstSpan #:inline always
  (if (< i nt) (field (slice-ref ts i) span) (span-null)))

(define-syntax (atok-is-ident-lit? stx)
  (syntax-case stx ()
    [(_ sql slen slab ts nt i str)
     #'(and (< i nt)
            (= (atok-kind ts nt i) TOK_IDENT)
            (span-ci-eq-lit? sql slen slab (atok-span ts nt i) str))]))

(define-fn (atok-ci-eq-bytes? [sql : (Ref (Slice u8 slen))] [slen : u64] [slab : (Ref Bytes)]
                              [ts : (Ref (Slice AlterTok nt))] [nt : u64] [i : u64]
                              [target : (Ref Bytes)]) -> bool
  (and (< i nt) (span-ci-eq-bytes? sql slen slab (atok-span ts nt i) target)))

(define-fn (adv [i : u64] [nt : u64]) -> u64 #:inline always
  #:requires (<= i nt)
  #:ensures (and (>= result i) (<= result nt))
  (if (< i nt) (+! i 1) nt))

(define-fn (match-tok [ts : (Ref (Slice AlterTok nt))] [nt : u64] [i : u64] [k : i32]) -> u64
  #:inline always
  #:requires (<= i nt)
  #:ensures (and (>= result i) (<= result nt))
  (if (and (< i nt) (= (atok-kind ts nt i) k)) (+! i 1) i))

(define-fn (append-sql-slice! [out : (Mut Bytes)] [sql : (Ref (Slice u8 slen))] [slen : u64]
                              [lo : u64] [hi : u64]) -> Unit
  (when (and (<= lo hi) (<= hi slen))
    (let ([d (- hi lo)])
      (when (> d 0)
        (let-view ([sub (sub-slice sql lo d)])
          (bytes-append-slice! out sub d))))))

(define-fn (trim-back-ws [sql : (Ref (Slice u8 slen))] [slen : u64]
                         [lo : u64] [hi : u64]) -> u64
  #:requires (and (<= lo hi) (<= hi slen))
  #:ensures (and (>= result lo) (<= result hi))
  (loop ([p : u64 hi]) #:invariant (and (>= p lo) (<= p hi) (<= hi slen))
    (if (and (> p lo) (or (= (slice-ref sql (- p 1)) 32) (= (slice-ref sql (- p 1)) 9)))
        (recur (- p 1))
        p)))

(define-fn (skip-fwd-ws [sql : (Ref (Slice u8 slen))] [slen : u64] [pos : u64]) -> u64
  #:requires (<= pos slen)
  #:ensures (and (>= result pos) (<= result slen))
  (loop ([p : u64 pos]) #:invariant (and (>= p pos) (<= p slen))
    (if (and (< p slen) (or (= (slice-ref sql p) 32) (= (slice-ref sql p) 9)))
        (recur (+! p 1))
        p)))

(define-fn (find-first-lparen [ts : (Ref (Slice AlterTok nt))] [nt : u64]) -> u64
  #:ensures (<= result nt)
  (loop ([i : u64 0]) #:invariant (<= i nt)
    (if (and (< i nt) (!= (atok-kind ts nt i) TOK_LPAREN))
        (recur (+! i 1))
        i)))

(define-fn (find-matching-rparen [ts : (Ref (Slice AlterTok nt))] [nt : u64] [open-i : u64]) -> u64
  #:requires (< open-i nt)
  #:ensures (<= result nt)
  (loop ([i : u64 (+! open-i 1)] [depth : u64 1]) #:invariant (<= i nt)
    (if (< i nt)
        (let ([k (atok-kind ts nt i)])
          (cond
            [(= k TOK_LPAREN) (recur (+! i 1) (+ depth 1))]
            [(= k TOK_RPAREN)
             (if (<= depth 1) i (recur (+! i 1) (- depth 1)))]
            [else (recur (+! i 1) depth)]))
        nt)))

(define-fn (skip-balanced-parens [ts : (Ref (Slice AlterTok nt))] [nt : u64] [i : u64]) -> u64
  #:requires (<= i nt)
  #:ensures (and (>= result i) (<= result nt))
  (if (or (>= i nt) (!= (atok-kind ts nt i) TOK_LPAREN))
      i
      (loop ([j : u64 i] [depth : u64 0]) #:invariant (and (>= j i) (<= j nt))
        (if (< j nt)
            (let ([k (atok-kind ts nt j)])
              (cond
                [(= k TOK_LPAREN) (recur (+! j 1) (+ depth 1))]
                [(= k TOK_RPAREN)
                 (if (<= depth 1) (+! j 1) (recur (+! j 1) (- depth 1)))]
                [else (recur (+! j 1) depth)]))
            nt))))

(define-fn (tok-is-table-constraint-start? [k : i32]) -> bool #:inline always
  (or (= k TOK_CONSTRAINT)
      (= k TOK_PRIMARY)
      (= k TOK_UNIQUE)
      (= k TOK_CHECK)
      (= k TOK_FOREIGN)))

(define-fn (at-col-constraint? [sql : (Ref (Slice u8 slen))] [slen : u64] [slab : (Ref Bytes)]
                               [ts : (Ref (Slice AlterTok nt))] [nt : u64] [i : u64]) -> bool
  (let ([k (atok-kind ts nt i)])
    (or (= k TOK_COMMA) (= k TOK_RPAREN) (= k TOK_SEMI) (= k TOK_EOF)
        (= k TOK_CONSTRAINT) (= k TOK_PRIMARY) (= k TOK_NOT) (= k TOK_NULL)
        (= k TOK_UNIQUE) (= k TOK_CHECK) (= k TOK_DEFAULT) (= k TOK_COLLATE)
        (= k TOK_REFERENCES) (= k TOK_AS)
        (and (atok-is-ident-lit? sql slen slab ts nt i "GENERATED")
             (< (+ i 1) nt)
             (atok-is-ident-lit? sql slen slab ts nt (+ i 1) "ALWAYS")))))

(define-fn (skip-on-conflict [ts : (Ref (Slice AlterTok nt))] [nt : u64] [i : u64]) -> u64
  #:requires (<= i nt)
  #:ensures (and (>= result i) (<= result nt))
  (if (and (< i nt) (< (+! i 1) nt)
           (= (atok-kind ts nt i) TOK_ON)
           (= (atok-kind ts nt (+! i 1)) TOK_CONFLICT))
      (let ([j (+! i 2)])
        (if (and (< j nt)
                 (!= (atok-kind ts nt j) TOK_COMMA)
                 (!= (atok-kind ts nt j) TOK_RPAREN))
            (+! j 1)
            j))
      i))

(define-fn (skip-initially [sql : (Ref (Slice u8 slen))] [slen : u64] [slab : (Ref Bytes)]
                           [ts : (Ref (Slice AlterTok nt))] [nt : u64] [p : u64]) -> u64
  #:requires (<= p nt)
  #:ensures (and (>= result p) (<= result nt))
  (if (atok-is-ident-lit? sql slen slab ts nt p "INITIALLY")
      (let* ([q (adv p nt)]
             [qk (atok-kind ts nt q)])
        (if (or (= qk TOK_DEFERRED) (= qk TOK_IMMEDIATE)) (adv q nt) q))
      p))

(define-fn (skip-references-clauses [sql : (Ref (Slice u8 slen))] [slen : u64] [slab : (Ref Bytes)]
                                    [ts : (Ref (Slice AlterTok nt))] [nt : u64] [start : u64]) -> u64
  #:requires (<= start nt)
  #:ensures (and (>= result start) (<= result nt))
  (loop ([p : u64 start]) #:invariant (and (>= p start) (<= p nt))
    (if (or (>= p nt) (= (atok-kind ts nt p) TOK_COMMA) (= (atok-kind ts nt p) TOK_RPAREN))
        p
        (let ([k (atok-kind ts nt p)])
          (cond
            [(= k TOK_ON)
             (let* ([p1 (+! p 1)]
                    [k1 (atok-kind ts nt p1)]
                    [p2 (if (or (= k1 TOK_DELETE) (= k1 TOK_UPDATE)) (adv p1 nt) p1)]
                    [k2 (atok-kind ts nt p2)])
               (cond
                 [(= k2 TOK_SET)
                  (let* ([p3 (adv p2 nt)]
                         [k3 (atok-kind ts nt p3)]
                         [p4 (if (or (= k3 TOK_NULL) (= k3 TOK_DEFAULT)) (adv p3 nt) p3)])
                    (recur p4))]
                 [(atok-is-ident-lit? sql slen slab ts nt p2 "NO")
                  (let* ([p3 (adv p2 nt)]
                         [p4 (if (atok-is-ident-lit? sql slen slab ts nt p3 "ACTION") (adv p3 nt) p3)])
                    (recur p4))]
                 [(or (atok-is-ident-lit? sql slen slab ts nt p2 "CASCADE")
                      (atok-is-ident-lit? sql slen slab ts nt p2 "RESTRICT"))
                  (recur (adv p2 nt))]
                 [else (recur p2)]))]
            [(atok-is-ident-lit? sql slen slab ts nt p "MATCH")
             (recur (adv (adv p nt) nt))]
            [(and (= k TOK_NOT)
                  (< (+! p 1) nt)
                  (atok-is-ident-lit? sql slen slab ts nt (+! p 1) "DEFERRABLE"))
             (recur (skip-initially sql slen slab ts nt (+! p 2)))]
            [(atok-is-ident-lit? sql slen slab ts nt p "DEFERRABLE")
             (recur (skip-initially sql slen slab ts nt (+! p 1)))]
            [else p])))))

(define-fn (skip-generated-or-other-constraint [sql : (Ref (Slice u8 slen))] [slen : u64] [slab : (Ref Bytes)]
                                               [ts : (Ref (Slice AlterTok nt))] [nt : u64] [i : u64]) -> u64
  #:requires (< i nt)
  #:ensures (and (>= result i) (<= result nt))
  (let ([p0 (if (atok-is-ident-lit? sql slen slab ts nt i "GENERATED")
                (let ([g1 (+! i 1)])
                  (if (atok-is-ident-lit? sql slen slab ts nt g1 "ALWAYS") (adv g1 nt) g1))
                i)])
    (assert (and (>= p0 i) (<= p0 nt)))
    (if (= (atok-kind ts nt p0) TOK_AS)
        (let* ([p1 (adv p0 nt)]
               [p2 (if (= (atok-kind ts nt p1) TOK_LPAREN) (skip-balanced-parens ts nt p1) p1)])
          (assert (and (>= p2 i) (<= p2 nt)))
          (if (or (atok-is-ident-lit? sql slen slab ts nt p2 "STORED")
                  (atok-is-ident-lit? sql slen slab ts nt p2 "VIRTUAL"))
              (adv p2 nt)
              p2))
        (let ([pk (atok-kind ts nt p0)])
          (if (and (< p0 nt) (!= pk TOK_COMMA) (!= pk TOK_RPAREN))
              (if (= pk TOK_LPAREN) (skip-balanced-parens ts nt p0) (+! p0 1))
              p0)))))

(define-fn (skip-one-col-constraint [sql : (Ref (Slice u8 slen))] [slen : u64] [slab : (Ref Bytes)]
                                    [ts : (Ref (Slice AlterTok nt))] [nt : u64] [i : u64]) -> u64
  #:requires (<= i nt)
  #:ensures (and (>= result i) (<= result nt))
  (when (>= i nt) (return nt))
  (let ([k (atok-kind ts nt i)])
    (cond
      [(= k TOK_NOT)
       (let ([p (match-tok ts nt (+! i 1) TOK_NULL)])
         (skip-on-conflict ts nt p))]
      [(= k TOK_NULL) (+! i 1)]
      [(= k TOK_PRIMARY)
       (let* ([p1 (match-tok ts nt (+! i 1) TOK_KEY)]
              [k1 (atok-kind ts nt p1)]
              [p2 (if (or (= k1 TOK_ASC) (= k1 TOK_DESC)) (adv p1 nt) p1)]
              [p3 (skip-on-conflict ts nt p2)])
         (match-tok ts nt p3 TOK_AUTOINCREMENT))]
      [(= k TOK_UNIQUE)
       (skip-on-conflict ts nt (+! i 1))]
      [(= k TOK_CHECK)
       (let ([p1 (+! i 1)])
         (if (= (atok-kind ts nt p1) TOK_LPAREN)
             (skip-balanced-parens ts nt p1)
             p1))]
      [(= k TOK_DEFAULT)
       (let ([p1 (+! i 1)])
         (if (= (atok-kind ts nt p1) TOK_LPAREN)
             (skip-balanced-parens ts nt p1)
             (let* ([k1 (atok-kind ts nt p1)]
                    [p2 (if (or (= k1 TOK_PLUS) (= k1 TOK_MINUS)) (adv p1 nt) p1)]
                    [k2 (atok-kind ts nt p2)])
               (if (and (< p2 nt) (!= k2 TOK_COMMA) (!= k2 TOK_RPAREN))
                   (+! p2 1)
                   p2))))]
      [(= k TOK_COLLATE)
       (adv (+! i 1) nt)]
      [(= k TOK_REFERENCES)
       (let* ([p1 (adv (+! i 1) nt)]
              [p2 (if (= (atok-kind ts nt p1) TOK_LPAREN) (skip-balanced-parens ts nt p1) p1)])
         (skip-references-clauses sql slen slab ts nt p2))]
      [else
       (skip-generated-or-other-constraint sql slen slab ts nt i)])))

(define-fn (skip-to-table-item-end [ts : (Ref (Slice AlterTok nt))] [nt : u64] [i : u64]) -> u64
  #:requires (<= i nt)
  #:ensures (and (>= result i) (<= result nt))
  (loop ([j : u64 i] [depth : u64 0]) #:invariant (and (>= j i) (<= j nt))
    (if (< j nt)
        (let ([k (atok-kind ts nt j)])
          (cond
            [(and (= depth 0) (or (= k TOK_COMMA) (= k TOK_RPAREN))) j]
            [(= k TOK_LPAREN) (recur (+! j 1) (+ depth 1))]
            [(and (= k TOK_RPAREN) (> depth 0)) (recur (+! j 1) (- depth 1))]
            [else (recur (+! j 1) depth)]))
        nt)))

(define-fn (skip-col-type-tokens [sql : (Ref (Slice u8 slen))] [slen : u64] [slab : (Ref Bytes)]
                                 [ts : (Ref (Slice AlterTok nt))] [nt : u64] [start : u64]) -> u64
  #:requires (<= start nt)
  #:ensures (and (>= result start) (<= result nt))
  (loop ([p : u64 start]) #:invariant (and (>= p start) (<= p nt))
    (if (or (>= p nt) (at-col-constraint? sql slen slab ts nt p))
        p
        (if (= (atok-kind ts nt p) TOK_LPAREN)
            (let ([nxt (skip-balanced-parens ts nt p)])
              (recur (if (> nxt p) nxt (+! p 1))))
            (recur (+! p 1))))))

;; ============================================================================
;; 1. DROP COLUMN SQL Rewriter
;; ============================================================================

(define-fn (sql-alter-rewrite-drop-col! [sql : (Ref (Slice u8 slen))] [slen : u64]
                                        [col-name : (Ref (Slice u8 clen))] [clen : u64]
                                        [out : (Mut Bytes)]) -> bool
  (let* ([slab   (bytes-empty)]
         [target (bytes-from-slice col-name clen)]
         [tokens (tokenize-sql sql slen slab)])
    (let-view ([(ts nt) (vec-slice tokens)])
      (let ([open-i (find-first-lparen ts nt)])
        (when (>= open-i nt)
          (append-sql-slice! out sql slen 0 slen)
          (bytes-push! out 0)
          (return #f))
        (let ([open-end (atok-end ts nt open-i slen)])
          (var [idx : u64 (+! open-i 1)])
          (var [item-idx : u64 0])
          (var [has-prev : bool #f])
          (var [prev-comma : u64 0])
          (var [found : bool #f])
          (var [del-start : u64 0])
          (var [del-end : u64 0])
          (loop ()
            (let ([p idx])
              (when (and (< p nt) (!= (atok-kind ts nt p) TOK_RPAREN))
                (let* ([k (atok-kind ts nt p)]
                       [is-match (and (not (tok-is-table-constraint-start? k))
                                      (tok-is-ident-like? k)
                                      (atok-ci-eq-bytes? sql slen slab ts nt p target))]
                       [end-i (skip-to-table-item-end ts nt p)]
                       [iend  (atok-off ts nt end-i slen)]
                       [has-comma (and (< end-i nt) (= (atok-kind ts nt end-i) TOK_COMMA))]
                       [cur-comma (if has-comma iend 0)]
                       [after-comma (if has-comma (atok-end ts nt end-i slen) iend)]
                       [next-i (if has-comma (adv end-i nt) end-i)])
                  (if is-match
                      (begin
                        (set! found #t)
                        (if (and (> item-idx 0) has-prev)
                            (begin
                              (set! del-start prev-comma)
                              (set! del-end iend))
                            (begin
                              (set! del-start open-end)
                              (set! del-end (if has-comma after-comma iend)))))
                      (begin
                        (set! has-prev has-comma)
                        (set! prev-comma cur-comma)
                        (set! item-idx (+ item-idx 1))
                        (set! idx (if (> next-i p) next-i (+! p 1)))
                        (recur)))))))
          (if (not found)
              (begin
                (append-sql-slice! out sql slen 0 slen)
                (bytes-push! out 0)
                #f)
              (let ([ds (min del-start slen)]
                    [de0 (min del-end slen)])
                (let ([de (if (= ds open-end) (skip-fwd-ws sql slen de0) de0)])
                  (append-sql-slice! out sql slen 0 ds)
                  (append-sql-slice! out sql slen de slen)
                  (bytes-push! out 0)
                  #t))))))))

;; ============================================================================
;; 2. ALTER COLUMN SQL Rewriter (TYPE / SET DEFAULT / DROP DEFAULT / NOT NULL)
;; ============================================================================

(define-fn (sql-alter-rewrite-col! [sql : (Ref (Slice u8 slen))] [slen : u64]
                                   [col-name : (Ref (Slice u8 clen))] [clen : u64]
                                   [subkind : i32]
                                   [payload : (Ref (Slice u8 plen))] [plen : u64]
                                   [has-payload : bool]
                                   [wrap-default-parens : bool]
                                   [out : (Mut Bytes)]) -> bool
  (let* ([slab   (bytes-empty)]
         [target (bytes-from-slice col-name clen)]
         [tokens (tokenize-sql sql slen slab)])
    (let-view ([(ts nt) (vec-slice tokens)])
      (let ([open-i (find-first-lparen ts nt)])
        (when (>= open-i nt)
          (append-sql-slice! out sql slen 0 slen)
          (bytes-push! out 0)
          (return #f))
        (var [idx : u64 (+! open-i 1)])
        (var [cursor : u64 0])
        (var [found : bool #f])
        (loop ()
          (let ([p idx])
            (when (and (< p nt) (!= (atok-kind ts nt p) TOK_RPAREN))
              (let ([k (atok-kind ts nt p)])
                (if (or (tok-is-table-constraint-start? k)
                        (not (tok-is-ident-like? k))
                        (not (atok-ci-eq-bytes? sql slen slab ts nt p target)))
                    (let* ([end-i (skip-to-table-item-end ts nt p)]
                           [nxt   (match-tok ts nt end-i TOK_COMMA)])
                      (set! idx (if (> nxt p) nxt (+! p 1)))
                      (recur))
                    (begin
                      (set! found #t)
                      (let* ([after-name (atok-end ts nt p slen)]
                             [p-type (skip-col-type-tokens sql slen slab ts nt (+! p 1))]
                             [type-end (atok-off ts nt p-type slen)])
                        (if (= subkind ALTER_COL_SET_TYPE)
                            (begin
                              (append-sql-slice! out sql slen cursor after-name)
                              (when (and has-payload (> plen 0))
                                (bytes-push! out 32)
                                (bytes-append-slice! out payload plen))
                              (let ([tk (atok-kind ts nt p-type)])
                                (when (and (!= tk TOK_COMMA) (!= tk TOK_RPAREN) (!= tk TOK_EOF))
                                  (bytes-push! out 32)))
                              (set! cursor type-end))
                            (begin
                              (var [cp : u64 p-type])
                              (var [has-nn : bool #f])
                              (loop ()
                                (let ([c0 cp])
                                  (let ([ck0 (atok-kind ts nt c0)])
                                    (when (and (< c0 nt)
                                               (!= ck0 TOK_COMMA) (!= ck0 TOK_RPAREN)
                                               (!= ck0 TOK_SEMI) (!= ck0 TOK_EOF))
                                      (let* ([cstart (atok-off ts nt c0 slen)]
                                             [c1 (if (= ck0 TOK_CONSTRAINT)
                                                     (adv (+! c0 1) nt)
                                                     c0)]
                                             [ck (atok-kind ts nt c1)]
                                             [is-nn (and (= ck TOK_NOT)
                                                         (< c1 nt)
                                                         (= (atok-kind ts nt (+! c1 1)) TOK_NULL))]
                                             [remove-this
                                              (or (and (or (= subkind ALTER_COL_SET_DEFAULT)
                                                           (= subkind ALTER_COL_DROP_DEFAULT))
                                                       (= ck TOK_DEFAULT))
                                                  (and (= subkind ALTER_COL_DROP_NOT_NULL) is-nn))]
                                             [c2 (skip-one-col-constraint sql slen slab ts nt c1)]
                                             [cend (atok-off ts nt c2 slen)])
                                        (when is-nn (set! has-nn #t))
                                        (when remove-this
                                          (let ([cur0 cursor])
                                            (when (<= cur0 cstart)
                                              (let ([cut-lo (trim-back-ws sql slen cur0 cstart)])
                                                (append-sql-slice! out sql slen cur0 cut-lo)
                                                (when (< cend slen)
                                                  (let ([ch (slice-ref sql cend)])
                                                    (when (and (!= ch 0) (!= ch 44) (!= ch 41)
                                                               (!= ch 59) (!= ch 32) (!= ch 9))
                                                      (bytes-push! out 32))))
                                                (set! cursor cend)))))
                                        (set! cp (if (> c2 c0) c2 (+! c0 1)))
                                        (recur))))))
                              (let ([item-end (atok-off ts nt cp slen)])
                                (when (or (= subkind ALTER_COL_SET_DEFAULT)
                                          (and (= subkind ALTER_COL_SET_NOT_NULL) (not has-nn)))
                                  (let ([cur0 cursor])
                                    (when (<= cur0 item-end)
                                      (let ([ins-at (trim-back-ws sql slen cur0 item-end)])
                                        (append-sql-slice! out sql slen cur0 ins-at)
                                        (if (= subkind ALTER_COL_SET_NOT_NULL)
                                            (append-lit! out " NOT NULL")
                                            (begin
                                              (append-lit! out " DEFAULT ")
                                              (if wrap-default-parens
                                                  (begin
                                                    (bytes-push! out 40)
                                                    (if has-payload
                                                        (bytes-append-slice! out payload plen)
                                                        (append-lit! out "NULL"))
                                                    (bytes-push! out 41))
                                                  (if has-payload
                                                      (bytes-append-slice! out payload plen)
                                                      (append-lit! out "NULL")))))
                                        (set! cursor ins-at)))))))))))))))
        (append-sql-slice! out sql slen cursor slen)
        (bytes-push! out 0)
        found))))

;; ============================================================================
;; 3. ADD CONSTRAINT SQL Rewriter
;; ============================================================================

(define-fn (sql-alter-rewrite-add-constraint! [sql : (Ref (Slice u8 slen))] [slen : u64]
                                              [con : (Ref (Slice u8 clen))] [clen : u64]
                                              [has-con : bool]
                                              [out : (Mut Bytes)]) -> bool
  (when (not has-con)
    (append-sql-slice! out sql slen 0 slen)
    (bytes-push! out 0)
    (return #f))
  (let* ([slab   (bytes-empty)]
         [tokens (tokenize-sql sql slen slab)])
    (let-view ([(ts nt) (vec-slice tokens)])
      (let ([open-i (find-first-lparen ts nt)])
        (when (>= open-i nt)
          (append-sql-slice! out sql slen 0 slen)
          (bytes-push! out 0)
          (return #f))
        (let ([close-i (find-matching-rparen ts nt open-i)])
          (when (>= close-i nt)
            (append-sql-slice! out sql slen 0 slen)
            (bytes-push! out 0)
            (return #f))
          (let ([cl-off (atok-off ts nt close-i slen)])
            (append-sql-slice! out sql slen 0 cl-off)
            (append-lit! out ", ")
            (when (> clen 0) (bytes-append-slice! out con clen))
            (append-sql-slice! out sql slen cl-off slen)
            (bytes-push! out 0)
            #t))))))

;; ============================================================================
;; 4. DROP CONSTRAINT / DROP PRIMARY KEY SQL Rewriter
;; ============================================================================

(define-fn (sql-alter-rewrite-drop-constraint! [sql : (Ref (Slice u8 slen))] [slen : u64]
                                               [cname : (Ref (Slice u8 clen))] [clen : u64]
                                               [has-cname : bool]
                                               [is-drop-pk : bool]
                                               [out : (Mut Bytes)]) -> bool
  (let* ([slab   (bytes-empty)]
         [target (bytes-from-slice cname clen)]
         [tokens (tokenize-sql sql slen slab)])
    (let-view ([(ts nt) (vec-slice tokens)])
      (let ([open-i (find-first-lparen ts nt)])
        (when (>= open-i nt)
          (append-sql-slice! out sql slen 0 slen)
          (bytes-push! out 0)
          (return #f))
        (let ([open-end (atok-end ts nt open-i slen)])
          (var [idx : u64 (+! open-i 1)])
          (var [cursor : u64 0])
          (var [item-idx : u64 0])
          (var [has-prev : bool #f])
          (var [prev-comma : u64 0])
          (var [found : bool #f])
          (loop ()
            (let ([p idx])
              (when (and (< p nt) (!= (atok-kind ts nt p) TOK_RPAREN))
                (if (tok-is-table-constraint-start? (atok-kind ts nt p))
                    (let* ([is-con (= (atok-kind ts nt p) TOK_CONSTRAINT)]
                           [p1 (if is-con (+! p 1) p)]
                           [m1 (and is-con (not is-drop-pk) has-cname
                                    (atok-ci-eq-bytes? sql slen slab ts nt p1 target))]
                           [p2 (if is-con (adv p1 nt) p1)]
                           [matched (or m1 (and is-drop-pk (= (atok-kind ts nt p2) TOK_PRIMARY)))]
                           [end-i (skip-to-table-item-end ts nt p2)]
                           [iend  (atok-off ts nt end-i slen)]
                           [has-comma (and (< end-i nt) (= (atok-kind ts nt end-i) TOK_COMMA))]
                           [cur-comma (if has-comma iend 0)]
                           [after-comma (if has-comma (atok-end ts nt end-i slen) iend)]
                           [next-i (if has-comma (adv end-i nt) end-i)])
                      (if matched
                          (let ([cut-lo (if (and (> item-idx 0) has-prev) prev-comma open-end)]
                                [cut-hi (if (and (> item-idx 0) has-prev)
                                            iend
                                            (if has-comma after-comma iend))])
                            (set! found #t)
                            (append-sql-slice! out sql slen cursor cut-lo)
                            (set! cursor cut-hi))
                          (begin
                            (set! has-prev has-comma)
                            (set! prev-comma cur-comma)
                            (set! item-idx (+ item-idx 1))
                            (set! idx (if (> next-i p) next-i (+! p 1)))
                            (recur))))
                    ;; Column definition: skip col name & type, inspect column constraints
                    (let ([p-con (skip-col-type-tokens sql slen slab ts nt (+! p 1))])
                      (var [cp : u64 p-con])
                      (var [found-here : bool #f])
                      (loop ()
                        (let ([c0 cp])
                          (let ([ck0 (atok-kind ts nt c0)])
                            (when (and (< c0 nt)
                                       (!= ck0 TOK_COMMA) (!= ck0 TOK_RPAREN)
                                       (!= ck0 TOK_SEMI) (!= ck0 TOK_EOF))
                              (let* ([cstart (atok-off ts nt c0 slen)]
                                     [is-con (= ck0 TOK_CONSTRAINT)]
                                     [c1 (if is-con (+! c0 1) c0)]
                                     [m1 (and is-con (not is-drop-pk) has-cname
                                              (atok-ci-eq-bytes? sql slen slab ts nt c1 target))]
                                     [c2 (if is-con (adv c1 nt) c1)]
                                     [cmatched (or m1 (and is-drop-pk (= (atok-kind ts nt c2) TOK_PRIMARY)))]
                                     [c3 (skip-one-col-constraint sql slen slab ts nt c2)]
                                     [cend (atok-off ts nt c3 slen)])
                                (if cmatched
                                    (begin
                                      (set! found #t)
                                      (set! found-here #t)
                                      (let ([cur0 cursor])
                                        (when (<= cur0 cstart)
                                          (let ([cut-lo (trim-back-ws sql slen cur0 cstart)])
                                            (append-sql-slice! out sql slen cur0 cut-lo)
                                            (when (< cend slen)
                                              (let ([ch (slice-ref sql cend)])
                                                (when (and (!= ch 0) (!= ch 44) (!= ch 41)
                                                           (!= ch 59) (!= ch 32) (!= ch 9))
                                                  (bytes-push! out 32))))
                                            (set! cursor cend)))))
                                    (begin
                                      (set! cp (if (> c3 c0) c3 (+! c0 1)))
                                      (recur))))))))
                      (unless found-here
                        (let* ([cfin (min cp nt)]
                               [has-comma (and (< cfin nt) (= (atok-kind ts nt cfin) TOK_COMMA))]
                               [cur-comma (if has-comma (atok-off ts nt cfin slen) 0)]
                               [next-i (if has-comma (adv cfin nt) cfin)])
                          (set! has-prev has-comma)
                          (set! prev-comma cur-comma)
                          (set! item-idx (+ item-idx 1))
                          (set! idx (if (> next-i p) next-i (+! p 1)))
                          (recur))))))))
          (append-sql-slice! out sql slen cursor slen)
          (bytes-push! out 0)
          found)))))

;; ============================================================================
;; 5. TABLE OPTION (SET STRICT / DROP STRICT) SQL Rewriter
;; ============================================================================

(define-fn (sql-alter-rewrite-table-opt! [sql : (Ref (Slice u8 slen))] [slen : u64]
                                         [set-strict : bool] [has-without-rowid : bool]
                                         [out : (Mut Bytes)]) -> bool
  (let* ([slab   (bytes-empty)]
         [tokens (tokenize-sql sql slen slab)])
    (let-view ([(ts nt) (vec-slice tokens)])
      (let ([open-i (find-first-lparen ts nt)])
        (when (>= open-i nt)
          (append-sql-slice! out sql slen 0 slen)
          (bytes-push! out 0)
          (return #f))
        (let ([close-i (find-matching-rparen ts nt open-i)])
          (when (>= close-i nt)
            (append-sql-slice! out sql slen 0 slen)
            (bytes-push! out 0)
            (return #f))
          (let ([cl-end (atok-end ts nt close-i slen)])
            (append-sql-slice! out sql slen 0 cl-end)
            (when has-without-rowid (append-lit! out " WITHOUT ROWID"))
            (when set-strict
              (if has-without-rowid
                  (append-lit! out ", STRICT")
                  (append-lit! out " STRICT")))
            (bytes-push! out 0)
            #t))))))

;; ============================================================================
;; 6. Identifier Containment Scanner (for CHECK constraint DROP COLUMN checks)
;; ============================================================================

(define-fn (sql-contains-ident? [sql : (Ref (Slice u8 slen))] [slen : u64]
                                [ident : (Ref (Slice u8 ilen))] [ilen : u64]) -> bool
  (let ([slab   (bytes-empty)]
        [target (bytes-from-slice ident ilen)]
        [tok    (safe-tok-empty)])
    (var [pos : u64 0])
    (loop ()
      (bytes-clear! slab)
      (let ([before pos])
        (sql-safe-lex-next! sql slen pos slab tok)
        (let ([k (field tok kind)])
          (cond
            [(or (= k TOK_EOF) (<= pos before)) #f]
            [(and (tok-is-ident-like? k)
                  (span-ci-eq-bytes? sql slen slab (span-from-tok tok) target))
             #t]
            [else (recur)]))))))

;; ============================================================================
;; 7. ENUM Type ID FNV-1a Hash & SQL Label Escaper
;; ============================================================================

(define-fn (sql-enum-type-id-hash [s : (Ref (Slice u8 n))] [n : u64]) -> u32
  (var [h : u32 2166136261])
  (for-index ([i n])
    (let ([c (ascii-lower-u8 (slice-ref s i))])
      (set! h (* (bitxor h (zext u32 c)) 16777619))))
  (if (= h 0) 1 h))

(define-fn (sql-enum-append-quoted! [out : (Mut Bytes)] [s : (Ref (Slice u8 n))] [n : u64]) -> Unit
  (bytes-push! out 39)
  (for-index ([i n])
    (let ([c (slice-ref s i)])
      (when (= c 39) (bytes-push! out 39))
      (bytes-push! out c)))
  (bytes-push! out 39))
