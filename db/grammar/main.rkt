#lang racket/base

;; #lang db/grammar — Compile-Time Lexer & Parser Generator DSL built on #lang bedrock.
;;
;; Replaces external parser/lexer/keyword-hash generators (e.g. Lemon + mkkeywordhash)
;; with Racket phase-1 macro compilation into pure checked #lang bedrock code:
;;   - Length-bucketed prefix-trie keyword matcher (zero runtime hash table!)
;;   - Maximal-munch punctuation/operator lexer (1-char and 2-char operators)
;;   - Compile-time precedence table & Pratt expression parser
;;   - Declarative production rules with backtracking
;;   - Per-statement arena-allocated ASTs using `with-arena` / `(In a <Name>-Ast)`
;;   - Exported Racket compile-time tables for inspection and testing

(require bedrock
         (prefix-in rkt: racket/base)
         (for-syntax racket/base
                     (prefix-in rkt1: racket/base)
                     racket/list
                     racket/string
                     racket/syntax))

(provide (all-from-out bedrock)
         define-grammar)

;; ============================================================================
;; Phase-1 Compilation Helpers (Keyword Trie, Lexer Table, Precedence, Rules)
;; ============================================================================

(begin-for-syntax
  (define (kw=? stx kw)
    (and (syntax? stx) (eq? (syntax-e stx) kw)))

  (define (sym=? stx sym)
    (and (identifier? stx) (eq? (syntax-e stx) sym)))

  (define (with-ctx-note stx note)
    (syntax-property stx 'bedrock-context note))

  (define default-token-lexemes
    (hasheq 'PLUS     "+"
            'MINUS    "-"
            'STAR     "*"
            'SLASH    "/"
            'PERCENT  "%"
            'EQ       "="
            'EQEQ     "=="
            'NEQ      "!="
            'LT       "<"
            'LE       "<="
            'GT       ">"
            'GE       ">="
            'LPAREN   "("
            'RPAREN   ")"
            'LBRACKET "["
            'RBRACKET "]"
            'LBRACE   "{"
            'RBRACE   "}"
            'COMMA    ","
            'SEMI     ";"
            'DOT      "."
            'COLON    ":"
            'BANG     "!"
            'QMARK    "?"))

  (define builtin-token-classes '(EOF IDENT INT))

  ;; Structs describing compile-time grammar tables
  (struct kw-entry (sym-stx sym code) #:transparent)
  (struct tok-entry (sym-stx sym code lexeme) #:transparent) ; lexeme: string? or #f for EOF/IDENT/INT
  (struct prec-entry (sym code assoc lbp rbp) #:transparent)
  (struct rule-alt (pat-items action-kind variant-stx action-args loc-stx) #:transparent)
  ;; action-kind: 'variant | 'passthrough
  ;; action-args for 'variant: (listof (list field-sym-or-#f arg-kind arg-val))
  ;;   arg-kind: 'ref (1-based index into pat-items) | 'int | 'bool
  ;; action-args for 'passthrough: 1-based index
  (struct rule-def (name-stx name alts) #:transparent)

  ;; Parse #:keywords ([SELECT 1] ...)
  (define (parse-keywords kw-list-stx who parent-stx)
    (define items (syntax->list kw-list-stx))
    (unless items
      (raise-syntax-error who "#:keywords expects a list of `[NAME code]` entries" parent-stx kw-list-stx))
    (for/list ([it (in-list items)])
      (define ls (syntax->list it))
      (unless (and ls (= (length ls) 2) (identifier? (car ls)))
        (raise-syntax-error who "expected keyword entry `[NAME code]`" parent-stx it))
      (define code (syntax-e (cadr ls)))
      (unless (and (exact-integer? code) (>= code 1) (<= code 255))
        (raise-syntax-error who "keyword code must be a u8 in 1..255" parent-stx (cadr ls)))
      (define s (symbol->string (syntax-e (car ls))))
      (when (string=? s "")
        (raise-syntax-error who "keyword name must be non-empty" parent-stx (car ls)))
      (kw-entry (car ls) (syntax-e (car ls)) code)))

  ;; Parse #:tokens ([IDENT 10] [PLUS 12] [NEQ 17 "!="] ...)
  (define (parse-tokens tok-list-stx who parent-stx)
    (define items (syntax->list tok-list-stx))
    (unless items
      (raise-syntax-error who "#:tokens expects a list of `[NAME code]` or `[NAME code \"lexeme\"]` entries"
                          parent-stx tok-list-stx))
    (for/list ([it (in-list items)])
      (define ls (syntax->list it))
      (unless (and ls (or (= (length ls) 2) (= (length ls) 3)) (identifier? (car ls)))
        (raise-syntax-error who "expected token entry `[NAME code]` or `[NAME code \"lexeme\"]`"
                            parent-stx it))
      (define sym (syntax-e (car ls)))
      (define code (syntax-e (cadr ls)))
      (unless (and (exact-integer? code) (>= code 0) (<= code 255))
        (raise-syntax-error who "token code must be a u8 in 0..255" parent-stx (cadr ls)))
      (define lex
        (cond
          [(= (length ls) 3)
           (define d (syntax-e (caddr ls)))
           (unless (and (string? d) (or (= (string-length d) 1) (= (string-length d) 2)))
             (raise-syntax-error who "token lexeme must be a 1- or 2-character ASCII string"
                                 parent-stx (caddr ls)))
           d]
          [(memq sym builtin-token-classes) #f]
          [(hash-ref default-token-lexemes sym #f) => values]
          [else
           (raise-syntax-error who
                               (format "unknown token `~a`: provide an explicit 1- or 2-char lexeme string `[~a ~a \"...\"]`"
                                       sym sym code)
                               parent-stx it)]))
      (tok-entry (car ls) sym code lex)))

  ;; Parse #:precedence ((left OR) (left AND) (nonassoc EQ LT GT) (left PLUS MINUS) (left STAR SLASH))
  (define (parse-precedence prec-stx code-map who parent-stx)
    (define levels (syntax->list prec-stx))
    (unless levels
      (raise-syntax-error who "#:precedence expects a list of `(assoc op ...)` levels" parent-stx prec-stx))
    (apply append
           (for/list ([lvl (in-list levels)] [idx (in-naturals 1)])
             (define ls (syntax->list lvl))
             (unless (and ls (>= (length ls) 2) (identifier? (car ls)))
               (raise-syntax-error who "expected precedence level `(left|right|nonassoc op ...)`" parent-stx lvl))
             (define assoc (syntax-e (car ls)))
             (unless (memq assoc '(left right nonassoc))
               (raise-syntax-error who "associativity must be `left`, `right`, or `nonassoc`" parent-stx (car ls)))
             (define lbp (* idx 2))
             (define rbp (if (eq? assoc 'right) lbp (+ lbp 1)))
             (for/list ([op-id (in-list (cdr ls))])
               (unless (identifier? op-id)
                 (raise-syntax-error who "expected operator token/keyword identifier" parent-stx op-id))
               (define osym (syntax-e op-id))
               (define code (hash-ref code-map osym #f))
               (unless code
                 (raise-syntax-error who
                                     (format "precedence operator `~a` is not declared in #:keywords or #:tokens" osym)
                                     parent-stx op-id))
               (prec-entry osym code assoc lbp rbp)))))

  ;; Default SQL operator precedence filtered to declared tokens/keywords
  (define (default-precedence code-map)
    (define spec
      '((left     OR)
        (left     AND)
        (nonassoc EQ EQEQ NEQ LT LE GT GE)
        (left     PLUS MINUS)
        (left     STAR SLASH PERCENT)))
    (define-values (rev-entries _lvl)
      (for/fold ([acc '()] [lvl 1]) ([row (in-list spec)])
        (define assoc (car row))
        (define ops (filter (lambda (s) (hash-has-key? code-map s)) (cdr row)))
        (if (null? ops)
            (values acc lvl)
            (let* ([lbp (* lvl 2)]
                   [rbp (if (eq? assoc 'right) lbp (+ lbp 1))]
                   [es (for/list ([s (in-list ops)])
                         (prec-entry s (hash-ref code-map s) assoc lbp rbp))])
              (values (append (reverse es) acc) (+ lvl 1))))))
    (reverse rev-entries))

  ;; Parse a dollar reference `$1`, `$2`, ... -> exact positive integer or #f
  (define (parse-dollar-ref stx)
    (and (identifier? stx)
         (let ([s (symbol->string (syntax-e stx))])
           (and (> (string-length s) 1)
                (char=? (string-ref s 0) #\$)
                (let ([n (string->number (substring s 1))])
                  (and (exact-positive-integer? n) n))))))

  ;; Parse #:rules ((start rule-name)? (rule-name [(pat ...) -> action] ...) ...)
  ;; Returns (values start-rule-sym-or-#f (listof rule-def?))
  (define (parse-rules rules-stx who parent-stx)
    (define items (syntax->list rules-stx))
    (unless items
      (raise-syntax-error who "#:rules expects a list of rule definitions" parent-stx rules-stx))
    (define start-sym #f)
    (define rdefs
      (for/fold ([acc '()]) ([item (in-list items)])
        (define ls (syntax->list item))
        (unless (and ls (>= (length ls) 2) (identifier? (car ls)))
          (raise-syntax-error who "malformed rule entry in #:rules" parent-stx item))
        (cond
          [(and (sym=? (car ls) 'start) (= (length ls) 2) (identifier? (cadr ls)))
           (set! start-sym (syntax-e (cadr ls)))
           acc]
          [else
           (define rname-stx (car ls))
           (define alts
             (for/list ([alt-stx (in-list (cdr ls))])
               (define al (syntax->list alt-stx))
               (unless (and al (= (length al) 3) (sym=? (cadr al) '->))
                 (raise-syntax-error who "expected rule alternative `[(item ...) -> action]`" parent-stx alt-stx))
               (define pat-stxs (syntax->list (car al)))
               (unless (and pat-stxs (pair? pat-stxs))
                 (raise-syntax-error who "rule pattern must be a non-empty list of symbols" parent-stx (car al)))
               (for ([ps (in-list pat-stxs)])
                 (unless (identifier? ps)
                   (raise-syntax-error who "rule pattern item must be an identifier" parent-stx ps)))
               (define pat-syms (map syntax-e pat-stxs))
               (define pat-len (length pat-syms))
               (define act-stx (caddr al))
               (cond
                 [(parse-dollar-ref act-stx)
                  => (lambda (idx)
                       (when (> idx pat-len)
                         (raise-syntax-error who (format "$~a out of range for pattern of length ~a" idx pat-len)
                                             parent-stx act-stx))
                       (rule-alt pat-stxs 'passthrough #f idx alt-stx))]
                 [else
                  (define act-ls (syntax->list act-stx))
                  (unless (and act-ls (pair? act-ls) (identifier? (car act-ls)))
                    (raise-syntax-error who "rule action must be `$k` or `(VariantName arg ...)`"
                                        parent-stx act-stx))
                  (define v-stx (car act-ls))
                  (define parsed-args
                    (for/list ([a (in-list (cdr act-ls))])
                      (cond
                        [(parse-dollar-ref a)
                         => (lambda (idx)
                              (when (> idx pat-len)
                                (raise-syntax-error who (format "$~a out of range for pattern of length ~a" idx pat-len)
                                                    parent-stx a))
                              (list #f 'ref idx a))]
                        [(and (syntax->list a)
                              (= (length (syntax->list a)) 3)
                              (identifier? (car (syntax->list a)))
                              (sym=? (cadr (syntax->list a)) ':))
                         (define fl (syntax->list a))
                         (define fn (syntax-e (car fl)))
                         (define rhs (caddr fl))
                         (cond
                           [(parse-dollar-ref rhs)
                            => (lambda (idx)
                                 (when (> idx pat-len)
                                   (raise-syntax-error who (format "$~a out of range for pattern of length ~a" idx pat-len)
                                                       parent-stx rhs))
                                 (list fn 'ref idx rhs))]
                           [(exact-integer? (syntax-e rhs)) (list fn 'int (syntax-e rhs) rhs)]
                           [(boolean? (syntax-e rhs))       (list fn 'bool (syntax-e rhs) rhs)]
                           [else (raise-syntax-error who "expected `$k`, integer, or boolean in action field"
                                                     parent-stx rhs)])]
                        [(exact-integer? (syntax-e a)) (list #f 'int (syntax-e a) a)]
                        [(boolean? (syntax-e a))       (list #f 'bool (syntax-e a) a)]
                        [else (raise-syntax-error who "action argument must be `$k`, `[field : $k]`, integer, or boolean"
                                                  parent-stx a)])))
                  (rule-alt pat-stxs 'variant v-stx parsed-args alt-stx)])))
           (cons (rule-def rname-stx (syntax-e rname-stx) alts) acc)])))
    (define ordered (reverse rdefs))
    (values (or start-sym (and (pair? ordered) (rule-def-name (car ordered)))) ordered))

  ;; Compile-time prefix trie generator for keywords of fixed length L!
  (define (build-keyword-trie-for-len entries L idx gname src-id start-id ascii-up-id ident-code ci?)
    (cond
      [(null? entries) #`#,ident-code]
      [(= idx L) (datum->syntax #f (cdar entries))]
      [else
       (define groups
         (let ([tbl (make-hasheq)] [order '()])
           (for ([e (in-list entries)])
             (define ch (list-ref (car e) idx))
             (unless (hash-has-key? tbl ch)
               (set! order (cons ch order)))
             (hash-set! tbl ch (cons e (hash-ref tbl ch '()))))
           (for/list ([ch (in-list (reverse order))])
             (cons ch (reverse (hash-ref tbl ch))))))
       (define raw-read
         (with-ctx-note
          #`(slice-ref #,src-id #,idx)
          (format "define-grammar ~a: keyword trie byte ~a/~a" gname idx L)))
       (define byte-expr (if ci? #`(#,ascii-up-id #,raw-read) raw-read))
       (define b-id (generate-temporary (string->symbol (format "kb~a" idx))))
       (define arms
         (for/list ([g (in-list groups)])
           (define ch (car g))
           (define sub (build-keyword-trie-for-len (cdr g) L (+ idx 1) gname src-id start-id ascii-up-id ident-code ci?))
           #`[(= #,b-id #,ch) #,sub]))
       #`(let ([#,b-id #,byte-expr])
           (cond
             #,@arms
             [else #,ident-code]))]))

  ;; Compile-time maximal-munch punctuation lexer dispatch generator!
  (define (build-punct-dispatch punct-toks gname src-id n-id pos-id p-id c0-id tok-ctor-id eff-id)
    (cond
      [(null? punct-toks)
       #`(perform #,eff-id)]
      [else
       ;; Group punctuation tokens by first byte
       (define by-b0 (make-hasheq))
       (define b0-order '())
       (for ([te (in-list punct-toks)])
         (define lex (tok-entry-lexeme te))
         (define b0 (char->integer (string-ref lex 0)))
         (unless (hash-has-key? by-b0 b0)
           (set! b0-order (cons b0 b0-order)))
         (hash-set! by-b0 b0 (cons te (hash-ref by-b0 b0 '()))))
       (define arms
         (for/list ([b0 (in-list (reverse b0-order))])
           (define group (reverse (hash-ref by-b0 b0)))
           (define two-char (filter (lambda (te) (= (string-length (tok-entry-lexeme te)) 2)) group))
           (define one-char (findf  (lambda (te) (= (string-length (tok-entry-lexeme te)) 1)) group))
           (define fallback-1
             (if one-char
                 #`(begin
                     (mut-set! #,pos-id (+ #,p-id 1))
                     (#,tok-ctor-id #,(tok-entry-code one-char) #,p-id 1 0 0))
                 #`(perform #,eff-id)))
           (define branch-body
             (if (null? two-char)
                 fallback-1
                 (let* ([p1-id (generate-temporary 'p1)]
                        [c1-id (generate-temporary 'c1)]
                        [c1-read (with-ctx-note
                                  #`(slice-ref #,src-id #,p1-id)
                                  (format "define-grammar ~a: 2-char operator lookahead" gname))]
                        [c1-arms
                         (for/list ([te (in-list two-char)])
                           (define b1 (char->integer (string-ref (tok-entry-lexeme te) 1)))
                           #`[(= #,c1-id #,b1)
                              (begin
                                (mut-set! #,pos-id (+ #,p-id 2))
                                (#,tok-ctor-id #,(tok-entry-code te) #,p-id 2 0 0))])])
                   #`(let ([#,p1-id (+ #,p-id 1)])
                       (if (< #,p1-id #,n-id)
                           (let ([#,c1-id #,c1-read])
                             (cond
                               #,@c1-arms
                               [else #,fallback-1]))
                           #,fallback-1)))))
           #`[(= #,c0-id #,b0) #,branch-body]))
       #`(cond
           #,@arms
           [else (perform #,eff-id)])]))

  ;; Helper: determine Bedrock type syntax for a grammar pattern item
  (define (pat-item-type-stx item-sym ident-struct-id code-map rule-names)
    (cond
      [(eq? item-sym 'expr) #'u64]
      [(memq item-sym rule-names) #'u64]
      [(eq? item-sym 'IDENT) ident-struct-id]
      [(eq? item-sym 'INT) #'i64]
      [(hash-has-key? code-map item-sym) #'u8]
      [else #f])))

;; ============================================================================
;; define-grammar macro
;; ============================================================================

(define-syntax (define-grammar stx)
  (syntax-case stx ()
    [(_ name-stx clause ...)
     (begin
       (unless (identifier? #'name-stx)
         (raise-syntax-error 'define-grammar "expected grammar name identifier" stx #'name-stx))
       (define gname (syntax-e #'name-stx))

       ;; Parse keyword options
       (define-values (abort-stx max-nodes max-depth ci? kw-stx tok-stx prec-stx rules-stx node-pfx)
         (let loop ([xs (syntax->list #'(clause ...))]
                    [ab #f] [mn 64] [md 64] [ci #t]
                    [kws #f] [toks #f] [prec #f] [rls #f] [npfx ""])
           (cond
             [(null? xs) (values ab mn md ci kws toks prec rls npfx)]
             [(kw=? (car xs) '#:abort)
              (when (null? (cdr xs)) (raise-syntax-error 'define-grammar "#:abort requires effect name" stx (car xs)))
              (unless (identifier? (cadr xs)) (raise-syntax-error 'define-grammar "#:abort expects identifier" stx (cadr xs)))
              (loop (cddr xs) (cadr xs) mn md ci kws toks prec rls npfx)]
             [(kw=? (car xs) '#:max-nodes)
              (when (null? (cdr xs)) (raise-syntax-error 'define-grammar "#:max-nodes requires positive integer" stx (car xs)))
              (define v (syntax-e (cadr xs)))
              (unless (exact-positive-integer? v)
                (raise-syntax-error 'define-grammar "#:max-nodes must be a positive integer" stx (cadr xs)))
              (loop (cddr xs) ab v md ci kws toks prec rls npfx)]
             [(kw=? (car xs) '#:max-depth)
              (when (null? (cdr xs)) (raise-syntax-error 'define-grammar "#:max-depth requires positive integer" stx (car xs)))
              (define v (syntax-e (cadr xs)))
              (unless (exact-positive-integer? v)
                (raise-syntax-error 'define-grammar "#:max-depth must be a positive integer" stx (cadr xs)))
              (loop (cddr xs) ab mn v ci kws toks prec rls npfx)]
             [(kw=? (car xs) '#:case-insensitive)
              (when (null? (cdr xs)) (raise-syntax-error 'define-grammar "#:case-insensitive requires boolean" stx (car xs)))
              (define v (syntax-e (cadr xs)))
              (unless (boolean? v)
                (raise-syntax-error 'define-grammar "#:case-insensitive expects #t or #f" stx (cadr xs)))
              (loop (cddr xs) ab mn md v kws toks prec rls npfx)]
             [(kw=? (car xs) '#:keywords)
              (when (null? (cdr xs)) (raise-syntax-error 'define-grammar "#:keywords requires list" stx (car xs)))
              (loop (cddr xs) ab mn md ci (cadr xs) toks prec rls npfx)]
             [(kw=? (car xs) '#:tokens)
              (when (null? (cdr xs)) (raise-syntax-error 'define-grammar "#:tokens requires list" stx (car xs)))
              (loop (cddr xs) ab mn md ci kws (cadr xs) prec rls npfx)]
             [(kw=? (car xs) '#:precedence)
              (when (null? (cdr xs)) (raise-syntax-error 'define-grammar "#:precedence requires list" stx (car xs)))
              (loop (cddr xs) ab mn md ci kws toks (cadr xs) rls npfx)]
             [(kw=? (car xs) '#:rules)
              (when (null? (cdr xs)) (raise-syntax-error 'define-grammar "#:rules requires list" stx (car xs)))
              (loop (cddr xs) ab mn md ci kws toks prec (cadr xs) npfx)]
             [(kw=? (car xs) '#:node-prefix)
              (when (null? (cdr xs)) (raise-syntax-error 'define-grammar "#:node-prefix requires identifier or string" stx (car xs)))
              (define d (syntax-e (cadr xs)))
              (define pstr (cond [(symbol? d) (symbol->string d)]
                                 [(string? d) d]
                                 [else (raise-syntax-error 'define-grammar "#:node-prefix expects identifier or string" stx (cadr xs))]))
              (loop (cddr xs) ab mn md ci kws toks prec rls pstr)]
             [else
              (raise-syntax-error 'define-grammar
                                  (format "unexpected clause `~a`" (syntax->datum (car xs)))
                                  stx (car xs))])))

       (define eff-id (or abort-stx (datum->syntax #'name-stx 'ParseErr #'name-stx)))

       ;; Build keyword & token tables
       (define kw-entries (if kw-stx (parse-keywords kw-stx 'define-grammar stx) '()))
       (define raw-tok-entries (if tok-stx (parse-tokens tok-stx 'define-grammar stx) '()))

       ;; Ensure EOF, IDENT, INT exist (add defaults if omitted)
       (define used-codes (make-hasheq))
       (define code-map (make-hasheq))
       (for ([ke (in-list kw-entries)])
         (when (hash-has-key? code-map (kw-entry-sym ke))
           (raise-syntax-error 'define-grammar (format "duplicate keyword `~a`" (kw-entry-sym ke)) stx (kw-entry-sym-stx ke)))
         (when (hash-has-key? used-codes (kw-entry-code ke))
           (raise-syntax-error 'define-grammar (format "duplicate token/keyword code ~a" (kw-entry-code ke)) stx (kw-entry-sym-stx ke)))
         (hash-set! code-map (kw-entry-sym ke) (kw-entry-code ke))
         (hash-set! used-codes (kw-entry-code ke) (kw-entry-sym ke)))
       (for ([te (in-list raw-tok-entries)])
         (when (hash-has-key? code-map (tok-entry-sym te))
           (raise-syntax-error 'define-grammar (format "duplicate token/keyword `~a`" (tok-entry-sym te)) stx (tok-entry-sym-stx te)))
         (when (hash-has-key? used-codes (tok-entry-code te))
           (raise-syntax-error 'define-grammar (format "duplicate token/keyword code ~a" (tok-entry-code te)) stx (tok-entry-sym-stx te)))
         (hash-set! code-map (tok-entry-sym te) (tok-entry-code te))
         (hash-set! used-codes (tok-entry-code te) (tok-entry-sym te)))

       (define (alloc-free-code! pref)
         (if (not (hash-has-key? used-codes pref))
             pref
             (let loop ([c 1])
               (if (hash-has-key? used-codes c) (loop (+ c 1)) c))))

       (define tok-entries
         (let* ([t0 raw-tok-entries]
                [t1 (if (hash-has-key? code-map 'EOF)
                        t0
                        (let ([c (alloc-free-code! 0)])
                          (hash-set! code-map 'EOF c)
                          (hash-set! used-codes c 'EOF)
                          (cons (tok-entry (datum->syntax #'name-stx 'EOF) 'EOF c #f) t0)))]
                [t2 (if (hash-has-key? code-map 'IDENT)
                        t1
                        (let ([c (alloc-free-code! 254)])
                          (hash-set! code-map 'IDENT c)
                          (hash-set! used-codes c 'IDENT)
                          (append t1 (list (tok-entry (datum->syntax #'name-stx 'IDENT) 'IDENT c #f)))))]
                [t3 (if (hash-has-key? code-map 'INT)
                        t2
                        (let ([c (alloc-free-code! 253)])
                          (hash-set! code-map 'INT c)
                          (hash-set! used-codes c 'INT)
                          (append t2 (list (tok-entry (datum->syntax #'name-stx 'INT) 'INT c #f)))))])
           t3))

       (define eof-code   (hash-ref code-map 'EOF))
       (define ident-code (hash-ref code-map 'IDENT))
       (define int-code   (hash-ref code-map 'INT))
       (define semi-code  (hash-ref code-map 'SEMI #f))
       (define lparen-code (hash-ref code-map 'LPAREN #f))
       (define rparen-code (hash-ref code-map 'RPAREN #f))
       (define minus-code  (hash-ref code-map 'MINUS #f))
       (define not-code    (hash-ref code-map 'NOT #f))

       (define punct-toks (filter (lambda (te) (string? (tok-entry-lexeme te))) tok-entries))

       ;; Build precedence table at phase 1
       (define prec-entries
         (if prec-stx
             (parse-precedence prec-stx code-map 'define-grammar stx)
             (default-precedence code-map)))
       (define max-bp
         (for/fold ([m 2]) ([pe (in-list prec-entries)])
           (max m (prec-entry-rbp pe))))
       (define unary-bp (+ max-bp 2))

       ;; Parse optional #:rules
       (define-values (start-rule-sym rule-defs)
         (if rules-stx
             (parse-rules rules-stx 'define-grammar stx)
             (values #f '())))
       (define rule-names (map rule-def-name rule-defs))
       (when (and start-rule-sym (not (memq start-rule-sym rule-names)))
         (raise-syntax-error 'define-grammar
                             (format "start rule `~a` is not defined in #:rules" start-rule-sym)
                             stx rules-stx))

       ;; Generated top-level identifiers in caller's lexical scope
       (define ident-struct-id (format-id #'name-stx "~a-Ident" #'name-stx #:source #'name-stx))
       (define token-struct-id (format-id #'name-stx "~a-Token" #'name-stx #:source #'name-stx))
       (define node-union-id   (format-id #'name-stx "~a-Node" #'name-stx #:source #'name-stx))
       (define ast-struct-id   (format-id #'name-stx "~a-Ast" #'name-stx #:source #'name-stx))
       (define try-fail-id     (format-id #'name-stx "~a-TryFail" #'name-stx #:source #'name-stx))

       (define n-int-id   (format-id #'name-stx "~aNInt"   node-pfx #:source #'name-stx))
       (define n-ident-id (format-id #'name-stx "~aNIdent" node-pfx #:source #'name-stx))
       (define n-unary-id (format-id #'name-stx "~aNUnary" node-pfx #:source #'name-stx))
       (define n-bin-id   (format-id #'name-stx "~aNBin"   node-pfx #:source #'name-stx))

       (define ascii-up-id     (format-id #'name-stx "~a-ascii-upper" #'name-stx #:source #'name-stx))
       (define is-ws-id        (format-id #'name-stx "~a-is-ws" #'name-stx #:source #'name-stx))
       (define is-digit-id     (format-id #'name-stx "~a-is-digit" #'name-stx #:source #'name-stx))
       (define is-id-start-id  (format-id #'name-stx "~a-is-ident-start" #'name-stx #:source #'name-stx))
       (define is-id-cont-id   (format-id #'name-stx "~a-is-ident-cont" #'name-stx #:source #'name-stx))
       (define ident-hash-id   (format-id #'name-stx "~a-ident-hash" #'name-stx #:source #'name-stx))
       (define match-kw-id     (format-id #'name-stx "~a-match-keyword" #'name-stx #:source #'name-stx))
       (define next-tok-id     (format-id #'name-stx "~a-next-token" #'name-stx #:source #'name-stx))
       (define tokenize-id     (format-id #'name-stx "~a-tokenize" #'name-stx #:source #'name-stx))
       (define alloc-node-id   (format-id #'name-stx "~a-alloc-node!" #'name-stx #:source #'name-stx))
       (define node-at-id      (format-id #'name-stx "~a-node-at" #'name-stx #:source #'name-stx))
       (define infix-lbp-id    (format-id #'name-stx "~a-infix-lbp" #'name-stx #:source #'name-stx))
       (define infix-rbp-id    (format-id #'name-stx "~a-infix-rbp" #'name-stx #:source #'name-stx))
       (define infix-nonassoc-id (format-id #'name-stx "~a-infix-nonassoc?" #'name-stx #:source #'name-stx))
       (define parse-prim-id   (format-id #'name-stx "~a-parse-primary" #'name-stx #:source #'name-stx))
       (define parse-expr-id   (format-id #'name-stx "~a-parse-expr-bp" #'name-stx #:source #'name-stx))
       (define parse-entry-id  (format-id #'name-stx "parse-~a" #'name-stx #:source #'name-stx))
       (define with-parsed-id  (format-id #'name-stx "with-parsed-~a" #'name-stx #:source #'name-stx))

       (define kw-meta-id      (format-id #'name-stx "~a-keyword-table" #'name-stx #:source #'name-stx))
       (define tok-meta-id     (format-id #'name-stx "~a-token-table" #'name-stx #:source #'name-stx))
       (define prec-meta-id    (format-id #'name-stx "~a-precedence-table" #'name-stx #:source #'name-stx))
       (define rule-meta-id    (format-id #'name-stx "~a-rule-table" #'name-stx #:source #'name-stx))

       (define (rule-fn-id rsym)
         (format-id #'name-stx "~a-parse-rule-~a" #'name-stx rsym #:source #'name-stx))

       ;; Validate rules and collect custom union variants!
       (define custom-variants (make-hasheq)) ; variant-sym -> (list variant-stx (listof (list field-sym ty-stx)))
       (define custom-variant-order '())
       (for ([rd (in-list rule-defs)])
         (for ([alt (in-list (rule-def-alts rd))])
           (define pat-stxs (rule-alt-pat-items alt))
           (define pat-syms (map syntax-e pat-stxs))
           (for ([ps (in-list pat-stxs)] [sym (in-list pat-syms)])
             (unless (pat-item-type-stx sym ident-struct-id code-map rule-names)
               (raise-syntax-error 'define-grammar
                                   (format "unknown grammar symbol `~a` in rule `~a`" sym (rule-def-name rd))
                                   stx ps)))
           (case (rule-alt-action-kind alt)
             [(passthrough)
              (define idx (rule-alt-action-args alt))
              (define sym (list-ref pat-syms (- idx 1)))
              (unless (or (eq? sym 'expr) (memq sym rule-names))
                (raise-syntax-error 'define-grammar
                                    (format "pass-through action $~a must refer to `expr` or a rule nonterminal (got `~a`)"
                                            idx sym)
                                    stx (rule-alt-loc-stx alt)))]
             [(variant)
              (define vstx (rule-alt-variant-stx alt))
              (define vsym (syntax-e vstx))
              (define fspecs
                (for/list ([arg (in-list (rule-alt-action-args alt))] [fi (in-naturals)])
                  (define fname (or (car arg) (string->symbol (format "f~a" fi))))
                  (define fty
                    (case (cadr arg)
                      [(ref)
                       (define sym (list-ref pat-syms (- (caddr arg) 1)))
                       (pat-item-type-stx sym ident-struct-id code-map rule-names)]
                      [(int)  #'u64]
                      [(bool) #'bool]))
                  (list fname fty)))
              (cond
                [(hash-has-key? custom-variants vsym)
                 (define prev (cadr (hash-ref custom-variants vsym)))
                 (unless (and (= (length prev) (length fspecs))
                              (andmap (lambda (a b) (equal? (syntax->datum (cadr a)) (syntax->datum (cadr b))))
                                      prev fspecs))
                   (raise-syntax-error 'define-grammar
                                       (format "conflicting field types for variant `~a` across rule alternatives" vsym)
                                       stx vstx))]
                [else
                 (set! custom-variant-order (cons vsym custom-variant-order))
                 (hash-set! custom-variants vsym (list vstx fspecs))])])))

       (define custom-variant-decls
         (for/list ([vsym (in-list (reverse custom-variant-order))])
           (define entry (hash-ref custom-variants vsym))
           (define vstx (car entry))
           (define fspecs (cadr entry))
           (define fdecls
             (for/list ([fs (in-list fspecs)])
               #`[#,(datum->syntax #'name-stx (car fs)) : #,(cadr fs)]))
           #`(#,vstx #,@fdecls)))

       ;; Build token/keyword constant identifier macros: `<Name>-tok-<SYM>` (both bare and 0-arg!)
       (define tok-const-defs
         (append
          (for/list ([ke (in-list kw-entries)])
            (define cid (format-id #'name-stx "~a-tok-~a" #'name-stx (kw-entry-sym ke) #:source (kw-entry-sym-stx ke)))
            (define code (kw-entry-code ke))
            #`(define-syntax #,cid
                (rkt1:make-set!-transformer
                 (rkt1:lambda (s)
                   (rkt1:syntax-case s ()
                     [id (rkt1:identifier? (rkt1:syntax id)) (rkt1:syntax #,code)]
                     [(id) (rkt1:syntax #,code)])))))
          (for/list ([te (in-list tok-entries)])
            (define cid (format-id #'name-stx "~a-tok-~a" #'name-stx (tok-entry-sym te) #:source (tok-entry-sym-stx te)))
            (define code (tok-entry-code te))
            #`(define-syntax #,cid
                (rkt1:make-set!-transformer
                 (rkt1:lambda (s)
                   (rkt1:syntax-case s ()
                     [id (rkt1:identifier? (rkt1:syntax id)) (rkt1:syntax #,code)]
                     [(id) (rkt1:syntax #,code)])))))))

       ;; Build compile-time keyword matcher body (grouped by length, then prefix trie!)
       (define kw-len-buckets
         (let ([tbl (make-hasheq)])
           (for ([ke (in-list kw-entries)])
             (define raw-s (symbol->string (kw-entry-sym ke)))
             (define norm-s (if ci? (string-upcase raw-s) raw-s))
             (define bs (bytes->list (string->bytes/utf-8 norm-s)))
             (define L (length bs))
             (hash-set! tbl L (cons (cons bs (kw-entry-code ke)) (hash-ref tbl L '()))))
           (for/list ([L (in-list (sort (hash-keys tbl) <))])
             (cons L (reverse (hash-ref tbl L))))))

       (define match-kw-body
         (if (null? kw-len-buckets)
             #`#,ident-code
             (let ([arms
                    (for/list ([b (in-list kw-len-buckets)])
                      (define L (car b))
                      (define entries (cdr b))
                      #`[(= len #,L)
                         #,(build-keyword-trie-for-len
                            entries L 0 gname #'sub #'start ascii-up-id ident-code ci?)])])
               #`(let-view ([sub (sub-slice src start len)])
                   (cond
                     #,@arms
                     [else #,ident-code])))))

       ;; Build punctuation dispatch for next-token
       (define punct-body
         (build-punct-dispatch punct-toks gname #'src #'n #'pos #'p #'c0 token-struct-id eff-id))

       ;; Build precedence lookup bodies
       (define lbp-arms
         (for/list ([pe (in-list prec-entries)])
           #`[(= kind #,(prec-entry-code pe)) #,(prec-entry-lbp pe)]))
       (define rbp-arms
         (for/list ([pe (in-list prec-entries)])
           #`[(= kind #,(prec-entry-code pe)) #,(prec-entry-rbp pe)]))
       (define nonassoc-arms
         (for/list ([pe (in-list prec-entries)] #:when (eq? (prec-entry-assoc pe) 'nonassoc))
           #`[(= kind #,(prec-entry-code pe)) #t]))

       ;; Build parse-primary arms
       (define prim-arms
         (append
          (list
           #`[(= kind #,int-code)
              (#,alloc-node-id ast (#,n-int-id (field tok int-val)))]
           #`[(= kind #,ident-code)
              (#,alloc-node-id ast (#,n-ident-id (field tok start) (field tok len) (field tok hash)))])
          (if (and lparen-code rparen-code)
              (list
               #`[(= kind #,lparen-code)
                  (let ([inner (#,parse-expr-id ast src n pos 1 (+ depth 1))])
                    (let ([close (#,next-tok-id src n pos)])
                      (unless (= (field close kind) #,rparen-code)
                        (perform #,eff-id))
                      inner))])
              '())
          (if minus-code
              (list
               #`[(= kind #,minus-code)
                  (let ([sub (#,parse-expr-id ast src n pos #,unary-bp (+ depth 1))])
                    (#,alloc-node-id ast (#,n-unary-id #,minus-code sub)))])
              '())
          (if not-code
              (list
               #`[(= kind #,not-code)
                  (let ([sub (#,parse-expr-id ast src n pos #,unary-bp (+ depth 1))])
                    (#,alloc-node-id ast (#,n-unary-id #,not-code sub)))])
              '())))

       ;; Helper: wrap start-rule alternative result with EOF (and optional SEMI) check
       (define (wrap-eof-check result-expr fail-eff-id)
         (if semi-code
             #`(let ([__res #,result-expr])
                 (let ([__end (#,next-tok-id src n pos)])
                   (if (= (field __end kind) #,eof-code)
                       __res
                       (if (= (field __end kind) #,semi-code)
                           (let ([__after (#,next-tok-id src n pos)])
                             (if (= (field __after kind) #,eof-code)
                                 __res
                                 (perform #,fail-eff-id)))
                           (perform #,fail-eff-id)))))
             #`(let ([__res #,result-expr])
                 (let ([__end (#,next-tok-id src n pos)])
                   (if (= (field __end kind) #,eof-code)
                       __res
                       (perform #,fail-eff-id))))))

       ;; Compile each rule alternative into a Bedrock expression (aborting with try-fail-id on mismatch)
       (define (compile-rule-alt alt is-start?)
         (define pat-stxs (rule-alt-pat-items alt))
         (define pat-syms (map syntax-e pat-stxs))
         (define val-ids (for/list ([i (in-range (length pat-syms))])
                           (generate-temporary (string->symbol (format "p~a" (+ i 1))))))
         ;; Build action expression using val-ids
         (define action-expr
           (case (rule-alt-action-kind alt)
             [(passthrough)
              (list-ref val-ids (- (rule-alt-action-args alt) 1))]
             [(variant)
              (define vstx (rule-alt-variant-stx alt))
              (define arg-exprs
                (for/list ([arg (in-list (rule-alt-action-args alt))])
                  (case (cadr arg)
                    [(ref)  (list-ref val-ids (- (caddr arg) 1))]
                    [(int)  (datum->syntax #f (caddr arg))]
                    [(bool) (datum->syntax #f (caddr arg))])))
              #`(#,alloc-node-id ast (#,vstx #,@arg-exprs))]))
         (define final-expr
           (if is-start?
               (wrap-eof-check action-expr try-fail-id)
               action-expr))
         ;; Nest matching of each pattern item from right to left
         (for/fold ([body final-expr])
                   ([sym (in-list (reverse pat-syms))]
                    [vid (in-list (reverse val-ids))])
           (cond
             [(eq? sym 'expr)
              #`(let ([#,vid (handle (#,parse-expr-id ast src n pos 1 (+ depth 1))
                               [(#,eff-id) (perform #,try-fail-id)])])
                  #,body)]
             [(memq sym rule-names)
              #`(let ([#,vid (#,(rule-fn-id sym) ast src n pos (+ depth 1))])
                  #,body)]
             [(eq? sym 'IDENT)
              #`(let ([__t (#,next-tok-id src n pos)])
                  (unless (= (field __t kind) #,ident-code)
                    (perform #,try-fail-id))
                  (let ([#,vid (#,ident-struct-id (field __t start) (field __t len) (field __t hash))])
                    #,body))]
             [(eq? sym 'INT)
              #`(let ([__t (#,next-tok-id src n pos)])
                  (unless (= (field __t kind) #,int-code)
                    (perform #,try-fail-id))
                  (let ([#,vid (field __t int-val)])
                    #,body))]
             [else
              (define expected-code (hash-ref code-map sym))
              #`(let ([__t (#,next-tok-id src n pos)])
                  (unless (= (field __t kind) #,expected-code)
                    (perform #,try-fail-id))
                  (let ([#,vid (field __t kind)])
                    #,body))])))

       ;; Build rule parser define-fns
       (define rule-fn-defs
         (for/list ([rd (in-list rule-defs)])
           (define rsym (rule-def-name rd))
           (define is-start? (eq? rsym start-rule-sym))
           (define alt-exprs (map (lambda (a) (compile-rule-alt a is-start?)) (rule-def-alts rd)))
           (define chain
             (let loop ([as alt-exprs])
               (cond
                 [(null? as) #`(perform #,try-fail-id)]
                 [(null? (cdr as)) (car as)]
                 [else
                  #`(handle #,(car as)
                      [(#,try-fail-id)
                       (begin
                         (mut-set! pos saved-pos)
                         (set-field! ast count saved-cnt)
                         #,(loop (cdr as)))])])))
           #`(define-fn (#,(rule-fn-id rsym) [ast : (Mut #,ast-struct-id)]
                                             [src : (Ref (Slice u8 n))]
                                             [n : u64]
                                             [pos : (Mut u64)]
                                             [depth : u64]) -> u64
               #:effects (#,eff-id #,try-fail-id)
               (when (>= depth #,max-depth)
                 (perform #,eff-id))
               (let ([saved-pos (deref pos)]
                     [saved-cnt (field ast count)])
                 #,chain))))

       ;; Top-level parse entry body (either start rule or standalone expression)
       (define parse-root-expr
         (if start-rule-sym
             #`(handle (#,(rule-fn-id start-rule-sym) ast src n pos 0)
                 [(#,try-fail-id) (perform #,eff-id)])
             (wrap-eof-check #`(#,parse-expr-id ast src n pos 1 0) eff-id)))

       ;; Phase-0 metadata tables for Racket tests / introspection
       (define kw-meta-datum
         (for/list ([ke (in-list kw-entries)]) (cons (kw-entry-sym ke) (kw-entry-code ke))))
       (define tok-meta-datum
         (for/list ([te (in-list tok-entries)]) (list (tok-entry-sym te) (tok-entry-code te) (tok-entry-lexeme te))))
       (define prec-meta-datum
         (for/list ([pe (in-list prec-entries)])
           (list (prec-entry-sym pe) (prec-entry-code pe) (prec-entry-assoc pe)
                 (prec-entry-lbp pe) (prec-entry-rbp pe))))
       (define rule-meta-datum
         (for/list ([rd (in-list rule-defs)])
           (list (rule-def-name rd)
                 (for/list ([a (in-list (rule-def-alts rd))])
                   (list (map syntax-e (rule-alt-pat-items a))
                         (if (eq? (rule-alt-action-kind a) 'variant)
                             (syntax-e (rule-alt-variant-stx a))
                             'passthrough))))))

       (define ws-read   (with-ctx-note #'(slice-ref src cur) (format "define-grammar ~a: whitespace scan" gname)))
       (define c0-read   (with-ctx-note #'(slice-ref src p)   (format "define-grammar ~a: next-token lead byte" gname)))
       (define id-read1  (with-ctx-note #'(slice-ref src end) (format "define-grammar ~a: ident scan test" gname)))
       (define id-read2  (with-ctx-note #'(slice-ref src end) (format "define-grammar ~a: ident hash byte" gname)))
       (define dig-read1 (with-ctx-note #'(slice-ref src end) (format "define-grammar ~a: int scan test" gname)))
       (define dig-read2 (with-ctx-note #'(slice-ref src end) (format "define-grammar ~a: int digit byte" gname)))
       (define hash-read (with-ctx-note #'(slice-ref sub i) (format "define-grammar ~a: ident-hash byte" gname)))
       (define node-set  (with-ctx-note #'(array-set! nodes idx node) (format "define-grammar ~a: arena AST node write" gname)))
       (define node-get  (with-ctx-note #'(array-ref nodes idx)       (format "define-grammar ~a: arena AST node read" gname)))
       (define tok-set   (with-ctx-note #'(slice-set! out cnt tok)    (format "define-grammar ~a: tokenize output write" gname)))

       #`(begin
           ;; Token / keyword constant macros
           #,@tok-const-defs

           ;; Internal backtracking effect (never escapes parse-<Name>)
           (define-effect #,try-fail-id #:abort)

           ;; Lexer & Arena AST data types
           (define-struct #,ident-struct-id #:layout c
             [start : u64]
             [len   : u64]
             [hash  : u64])

           (define-struct #,token-struct-id #:layout c
             [kind    : u8]
             [start   : u64]
             [len     : u64]
             [int-val : i64]
             [hash    : u64])

           (define-union #,node-union-id
             (#,n-int-id   [val : i64])
             (#,n-ident-id [start : u64] [len : u64] [hash : u64])
             (#,n-unary-id [op : u8] [arg : u64])
             (#,n-bin-id   [op : u8] [lhs : u64] [rhs : u64])
             #,@custom-variant-decls)

           (define-struct #,ast-struct-id #:layout c
             [root  : u64]
             [count : u64]
             [nodes : (Array #,node-union-id #,max-nodes)])

           ;; Character classification helpers
           (define-fn (#,ascii-up-id [b : u8]) -> u8
             (if (and (>= b 97) (<= b 122))
                 (- b 32)
                 b))

           (define-fn (#,is-ws-id [b : u8]) -> bool
             (or (= b 32) (= b 9) (= b 10) (= b 13)))

           (define-fn (#,is-digit-id [b : u8]) -> bool
             (and (>= b 48) (<= b 57)))

           (define-fn (#,is-id-start-id [b : u8]) -> bool
             (or (and (>= b 65) (<= b 90))
                 (and (>= b 97) (<= b 122))
                 (= b 95)))

           (define-fn (#,is-id-cont-id [b : u8]) -> bool
             (or (#,is-id-start-id b)
                 (#,is-digit-id b)))

           ;; Deterministic FNV-1a 64-bit identifier hash (bounds-proven!)
           (define-fn (#,ident-hash-id [src : (Ref (Slice u8 n))]
                                       [n : u64]
                                       [start : u64]
                                       [len : u64]) -> u64
             #:requires (and (<= start n) (<= len (- n start)))
             (let-view ([sub (sub-slice src start len)])
               (loop ([i : u64 0] [h : u64 14695981039346656037])
                 #:invariant (<= i len)
                 (if (< i len)
                     (let* ([raw #,hash-read]
                            [ch #,(if ci? #`(#,ascii-up-id raw) #'raw)]
                            [h2 (* (bitxor h (zext u64 ch)) 1099511628211)])
                       (recur (+ i 1) h2))
                     h))))

           ;; Compile-time generated prefix-trie keyword matcher (bounds-proven!)
           (define-fn (#,match-kw-id [src : (Ref (Slice u8 n))]
                                     [n : u64]
                                     [start : u64]
                                     [len : u64]) -> u8
             #:requires (and (<= start n) (<= len (- n start)))
             #,match-kw-body)

           ;; Compile-time generated lexer: next-token (bounds-proven!)
           (define-fn (#,next-tok-id [src : (Ref (Slice u8 n))]
                                     [n : u64]
                                     [pos : (Mut u64)]) -> #,token-struct-id
             #:effects (#,eff-id)
             (let ([p0 (deref pos)])
               (when (> p0 n)
                 (perform #,eff-id))
               (let ([p (loop ([cur : u64 p0])
                          #:invariant (<= cur n)
                          (if (and (< cur n) (#,is-ws-id #,ws-read))
                              (recur (+ cur 1))
                              cur))])
                 (if (>= p n)
                     (begin
                       (mut-set! pos n)
                       (#,token-struct-id #,eof-code n 0 0 0))
                     (let ([c0 #,c0-read])
                       (cond
                         [(#,is-id-start-id c0)
                          (loop ([end : u64 p] [h : u64 14695981039346656037])
                            #:invariant (and (<= p end) (<= end n))
                            (if (and (< end n) (#,is-id-cont-id #,id-read1))
                                (let* ([raw #,id-read2]
                                       [ch #,(if ci? #`(#,ascii-up-id raw) #'raw)]
                                       [h2 (* (bitxor h (zext u64 ch)) 1099511628211)])
                                  (recur (+ end 1) h2))
                                (let* ([tlen (- end p)]
                                       [kw (#,match-kw-id src n p tlen)])
                                  (mut-set! pos end)
                                  (#,token-struct-id kw p tlen 0 h))))]
                         [(#,is-digit-id c0)
                          (loop ([end : u64 p] [val : i64 0])
                            #:invariant (and (<= p end) (<= end n))
                            (if (and (< end n) (#,is-digit-id #,dig-read1))
                                (let ([d (zext i64 (- #,dig-read2 48))])
                                  (recur (+ end 1) (+ (* val 10) d)))
                                (begin
                                  (mut-set! pos end)
                                  (#,token-struct-id #,int-code p (- end p) val 0))))]
                         [else #,punct-body]))))))

           ;; Full slice tokenizer (bounds-proven!)
           (define-fn (#,tokenize-id [src : (Ref (Slice u8 n))]
                                     [n : u64]
                                     [out : (Mut (Slice #,token-struct-id cap))]
                                     [cap : u64]) -> u64
             #:effects (#,eff-id)
             (var ([pos : u64 0])
               (loop ([cnt : u64 0])
                 #:invariant (<= cnt cap)
                 (when (>= cnt cap)
                   (perform #,eff-id))
                 (let ([tok (#,next-tok-id src n pos)])
                   #,tok-set
                   (if (= (field tok kind) #,eof-code)
                       (+ cnt 1)
                       (recur (+ cnt 1)))))))

           ;; Arena AST node allocator & bounds-checked accessor
           (define-fn (#,alloc-node-id [ast : (Mut #,ast-struct-id)]
                                       [node : #,node-union-id]) -> u64
             #:effects (#,eff-id)
             (let ([idx (field ast count)])
               (when (>= idx #,max-nodes)
                 (perform #,eff-id))
               (let-view #:mut ([nodes (field ast nodes)])
                 #,node-set)
               (set-field! ast count (+ idx 1))
               idx))

           (define-fn (#,node-at-id [ast : (Ref #,ast-struct-id)]
                                    [idx : u64]) -> #,node-union-id
             #:effects (#,eff-id)
             (let ([cnt (field ast count)])
               (when (or (>= idx cnt) (>= idx #,max-nodes))
                 (perform #,eff-id))
               (let-view ([nodes (field ast nodes)])
                 #,node-get)))

           ;; Compile-time operator precedence tables
           (define-fn (#,infix-lbp-id [kind : u8]) -> u64
             (cond
               #,@lbp-arms
               [else 0]))

           (define-fn (#,infix-rbp-id [kind : u8]) -> u64
             (cond
               #,@rbp-arms
               [else 0]))

           (define-fn (#,infix-nonassoc-id [kind : u8]) -> bool
             (cond
               #,@nonassoc-arms
               [else #f]))

           ;; Pratt expression parser (building nodes directly inside the arena AST!)
           (define-fn (#,parse-prim-id [ast : (Mut #,ast-struct-id)]
                                       [src : (Ref (Slice u8 n))]
                                       [n : u64]
                                       [pos : (Mut u64)]
                                       [depth : u64]) -> u64
             #:effects (#,eff-id)
             (when (>= depth #,max-depth)
               (perform #,eff-id))
             (let* ([tok (#,next-tok-id src n pos)]
                    [kind (field tok kind)])
               (cond
                 #,@prim-arms
                 [else (perform #,eff-id)])))

           (define-fn (#,parse-expr-id [ast : (Mut #,ast-struct-id)]
                                       [src : (Ref (Slice u8 n))]
                                       [n : u64]
                                       [pos : (Mut u64)]
                                       [min-bp : u64]
                                       [depth : u64]) -> u64
             #:effects (#,eff-id)
             (when (>= depth #,max-depth)
               (perform #,eff-id))
             (let ([lhs0 (#,parse-prim-id ast src n pos (+ depth 1))])
               (loop ([lhs : u64 lhs0])
                 (let* ([saved (deref pos)]
                        [tok (#,next-tok-id src n pos)]
                        [kind (field tok kind)]
                        [lbp (#,infix-lbp-id kind)])
                   (if (or (= lbp 0) (< lbp min-bp))
                       (begin
                         (mut-set! pos saved)
                         lhs)
                       (let* ([rbp (#,infix-rbp-id kind)]
                              [rhs (#,parse-expr-id ast src n pos rbp (+ depth 1))]
                              [node-idx (#,alloc-node-id ast (#,n-bin-id kind lhs rhs))])
                         (when (#,infix-nonassoc-id kind)
                           (let* ([p2 (deref pos)]
                                  [peek (#,next-tok-id src n pos)])
                             (mut-set! pos p2)
                             (when (= (#,infix-lbp-id (field peek kind)) lbp)
                               (perform #,eff-id))))
                         (recur node-idx)))))))

           ;; Declarative rule parsers
           #,@rule-fn-defs

           ;; Main arena-backed entry parser: returns `(In a <Name>-Ast)`!
           (define-fn (#,parse-entry-id #:region (a)
                                        [ar : (Mut (Arena a))]
                                        [src : (Ref (Slice u8 n))]
                                        [n : u64]) -> (In a #,ast-struct-id)
             #:effects (#,eff-id)
             (let ([ast-ptr (arena-alloc ar (#,ast-struct-id 0 0 (array-repeat (#,n-int-id 0) #,max-nodes)))])
               (var ([pos : u64 0])
                 (let-view #:mut ([ast (in-deref ast-ptr)])
                   (let ([root-idx #,parse-root-expr])
                     (set-field! ast root root-idx))))
               ast-ptr))

           ;; Scoped arena wrapper macro: `(with-parsed-<Name> ([ast src n]) body ...)`
           (define-syntax (#,with-parsed-id stx2)
             (rkt1:syntax-case stx2 ()
               [(_ ([ast-var src-expr n-expr] #:region reg-id) body (... ...))
                (rkt1:syntax
                 (with-arena (reg-id)
                   (let ([__ast-ptr (#,parse-entry-id reg-id src-expr n-expr)])
                     (let-view ([ast-var (in-deref __ast-ptr)])
                       body (... ...)))))]
               [(_ ([ast-var src-expr n-expr]) body (... ...))
                (rkt1:syntax
                 (with-arena (__stmt-arena)
                   (let ([__ast-ptr (#,parse-entry-id __stmt-arena src-expr n-expr)])
                     (let-view ([ast-var (in-deref __ast-ptr)])
                       body (... ...)))))]))

           ;; Exported compile-time metadata tables (phase 0 + grammar-meta submodule)
           (rkt:define #,kw-meta-id   '#,kw-meta-datum)
           (rkt:define #,tok-meta-id  '#,tok-meta-datum)
           (rkt:define #,prec-meta-id '#,prec-meta-datum)
           (rkt:define #,rule-meta-id '#,rule-meta-datum)
           (module+ grammar-meta
             (provide #,kw-meta-id #,tok-meta-id #,prec-meta-id #,rule-meta-id))))]))
