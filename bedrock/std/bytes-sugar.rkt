#lang racket/base

;; Hygienic Compile-Time Byte-String Literal & ASCII Matching Macros for Bedrock.
;;
;; Pure phase-1 Racket macros usable inside any `#lang bedrock` or `#lang db/func`
;; module that provides or imports `bytes-empty`, `bytes-from-slice`, `bytes-len`,
;; and `bytes-get` (such as `sqlite/bytes`). Slice matching needs only the
;; borrowed u8 slice and its length. Each access remains checked by Bedrock.
;;
;; Exported forms:
;;   (bytes-lit "hello")
;;   (bytes-lit #"hello")
;;   (bytes-eq-lit? b-expr "exact")
;;   (bytes-eq-ci-lit? b-expr "coalesce")
;;   (bytes-match b-expr ["lit" body ...] ... [else default ...])
;;   (bytes-match-ci b-expr ["lit" body ...] ... [else default ...])
;;   (slice-match s n ["lit" body ...] ... [else default ...])
;;   (slice-match-ci s n ["lit" body ...] ... [else default ...])

(require (for-syntax racket/base
                     racket/list
                     racket/syntax))

(provide bytes-lit
         bytes-append-lit!
         bytebuf-append-lit!
         bytes-eq-lit?
         bytes-eq-ci-lit?
         bytes-match
         bytes-match-ci
         slice-eq-lit?
         slice-eq-ci-lit?
         slice-match
         slice-match-ci)

(begin-for-syntax
  ;; Convert a compile-time string? or bytes? syntax literal to raw bytes?.
  (define (literal->bytes who stx lit-stx)
    (define d (syntax-e lit-stx))
    (cond
      [(string? d) (string->bytes/utf-8 d)]
      [(bytes? d)  d]
      [else
       (raise-syntax-error who
                           "expected a string or byte-string literal"
                           stx lit-stx)]))

  ;; Build a single-byte equality test expression for `b-id` at index `idx`.
  ;; When `ci?` is #t and `byte-val` is an ASCII letter (A-Z / a-z), uses the
  ;; branchless bit-5 OR trick `(= (bitor (bytes-get b i) 32) lower)` which
  ;; matches ONLY the exact uppercase and lowercase ASCII letters.
  ;; Non-letters (digits, '_', punctuation, non-ASCII bytes) use exact equality.
  (define (make-byte-check-stx b-id bytes-get-id idx byte-val ci? loc-stx)
    (define idx-stx (datum->syntax #f idx loc-stx))
    (if (and ci?
             (or (and (>= byte-val 65) (<= byte-val 90))
                 (and (>= byte-val 97) (<= byte-val 122))))
        (let ([lo-stx (datum->syntax #f (bitwise-ior byte-val 32) loc-stx)])
          (quasisyntax/loc loc-stx
            (= (bitor (#,bytes-get-id #,b-id #,idx-stx) 32) #,lo-stx)))
        (let ([bv-stx (datum->syntax #f byte-val loc-stx)])
          (quasisyntax/loc loc-stx
            (= (#,bytes-get-id #,b-id #,idx-stx) #,bv-stx)))))

  ;; Build a conjunction checking every byte of `bs` against `b-id` (assuming length already checked).
  ;; Returns #f when `bs` is empty (length == 0 is already sufficient).
  (define (make-bytes-body-check-stx b-id bytes-get-id bs ci? loc-stx)
    (define n (bytes-length bs))
    (cond
      [(= n 0) #f]
      [(= n 1) (make-byte-check-stx b-id bytes-get-id 0 (bytes-ref bs 0) ci? loc-stx)]
      [else
       (define checks
         (for/list ([i (in-range n)])
           (make-byte-check-stx b-id bytes-get-id i (bytes-ref bs i) ci? loc-stx)))
       (quasisyntax/loc loc-stx
         (and #,@checks))]))

  ;; Evaluate `b-expr` once while remaining borrow-safe in Bedrock's ownership model:
  ;; - If `b-expr` is already a variable identifier (which may be `Ref Bytes`, `Mut Bytes`,
  ;;   or owned `Bytes`), pass it directly without binding into a `let` (which would try
  ;;   to move a resource out of a `Ref` borrow or consume an owned local!).
  ;; - Otherwise, bind it once in a fresh hygienic `let` so side-effecting / allocating
  ;;   expressions execute exactly once and are dropped cleanly at scope exit.
  (define (with-bytes-target b-expr-stx loc-stx build-body)
    (if (identifier? b-expr-stx)
        (build-body b-expr-stx)
        (let ([tmp-id (generate-temporary 'bytes_val)])
          (quasisyntax/loc loc-stx
            (let ([#,tmp-id #,b-expr-stx])
              #,(build-body tmp-id))))))

  ;; Expand `(bytes-eq-lit? ...)` / `(bytes-eq-ci-lit? ...)`.
  (define (expand-bytes-eq who stx ci?)
    (define lst (syntax->list stx))
    (unless (and lst (= (length lst) 3))
      (raise-syntax-error who
                          (format "expected `(~a bytes-expr \"literal\")`" who)
                          stx))
    (define b-expr (cadr lst))
    (define lit-stx (caddr lst))
    (define bs (literal->bytes who stx lit-stx))
    (define n (bytes-length bs))
    (define n-stx (datum->syntax #f n lit-stx))
    (define bytes-len-id (datum->syntax stx 'bytes-len stx))
    (define bytes-get-id (datum->syntax stx 'bytes-get stx))
    (with-bytes-target
     b-expr stx
     (lambda (b-id)
       (define len-check
         (quasisyntax/loc stx (= (#,bytes-len-id #,b-id) #,n-stx)))
       (cond
         [(= n 0) len-check]
         [else
          (define byte-checks
            (for/list ([i (in-range n)])
              (make-byte-check-stx b-id bytes-get-id i (bytes-ref bs i) ci? lit-stx)))
          (quasisyntax/loc stx
            (and #,len-check #,@byte-checks))]))))

  ;; Expand `(slice-eq-lit? s n "exact")` / `(slice-eq-ci-lit? s n "exact")`.
  (define (expand-slice-eq who stx ci?)
    (define lst (syntax->list stx))
    (unless (and lst (= (length lst) 4))
      (raise-syntax-error who
                          (format "expected `(~a slice-expr len-expr \"literal\")`" who)
                          stx))
    (define s-expr (cadr lst))
    (define len-expr (caddr lst))
    (define lit-stx (cadddr lst))
    (define bs (literal->bytes who stx lit-stx))
    (define n (bytes-length bs))
    (define n-stx (datum->syntax #f n lit-stx))
    (define slice-ref-id (datum->syntax stx 'slice-ref stx))
    (with-bytes-target
     s-expr stx
     (lambda (s-id)
       (define len-check
         (quasisyntax/loc stx (= #,len-expr #,n-stx)))
       (cond
         [(= n 0) len-check]
         [else
          (define byte-checks
            (for/list ([i (in-range n)])
              (make-byte-check-stx s-id slice-ref-id i (bytes-ref bs i) ci? lit-stx)))
          (quasisyntax/loc stx
            (and #,len-check #,@byte-checks))]))))

  ;; Parse a pattern in `bytes-match` / `bytes-match-ci`:
  ;; accepts either a single string/bytes literal `"abs"` or a non-empty list
  ;; of literals `("substr" "substring")`.
  ;; Returns (listof (cons bytes? syntax?)).
  (define (parse-match-pattern who stx pat-stx)
    (define d (syntax-e pat-stx))
    (cond
      [(or (string? d) (bytes? d))
       (list (cons (literal->bytes who stx pat-stx) pat-stx))]
      [else
       (define pl (syntax->list pat-stx))
       (unless (and pl (pair? pl))
         (raise-syntax-error who
                             "expected string/bytes literal or non-empty list of literals in match clause"
                             stx pat-stx))
       (for/list ([p (in-list pl)])
         (cons (literal->bytes who stx p) p))]))

  (define (wrap-clause-body body-stxs loc-stx)
    (if (null? (cdr body-stxs))
        (car body-stxs)
        (quasisyntax/loc loc-stx (begin #,@body-stxs))))

  ;; Group literals by byte length. For slices the length guard is also
  ;; the proof for every slice-ref in the corresponding branch.
  (define (expand-bytes-match who stx ci? [slice? #f])
    (define lst (syntax->list stx))
    (unless (and lst (>= (length lst) (if slice? 4 3)))
      (raise-syntax-error who
                          (format "expected (~a ~a [\"lit\" body ...] ... [else default ...])"
                                  who (if slice? "slice length" "bytes-expr"))
                          stx))
    (define b-expr (cadr lst))
    (define slice-len (and slice? (caddr lst)))
    (define clause-stxs (if slice? (cdddr lst) (cddr lst)))

    ;; Parse clauses: every non-final clause is a literal clause; final clause must be `else` or `_`.
    (define-values (lit-entries default-stx)
      (let loop ([cs clause-stxs] [acc '()])
        (cond
          [(null? cs)
           (raise-syntax-error who
                               "missing required `[else default-expr]` clause"
                               stx)]
          [else
           (define cl-stx (car cs))
           (define cl (syntax->list cl-stx))
           (unless (and cl (>= (length cl) 2))
             (raise-syntax-error who
                                 "expected clause `[pattern body ...]` or `[else body ...]`"
                                 stx cl-stx))
           (define pat (car cl))
           (define body-stxs (cdr cl))
           (define is-else?
             (and (identifier? pat)
                  (memq (syntax-e pat) '(else _))))
           (cond
             [is-else?
              (unless (null? (cdr cs))
                (raise-syntax-error who
                                    "`else` clause must be the final clause"
                                    stx cl-stx))
              (values (reverse acc) (wrap-clause-body body-stxs cl-stx))]
             [else
              (define pats (parse-match-pattern who stx pat))
              (define body-e (wrap-clause-body body-stxs cl-stx))
              (define next-acc
                (for/fold ([a acc]) ([p (in-list pats)])
                  (cons (list (car p) (cdr p) body-e cl-stx) a)))
              (loop (cdr cs) next-acc)])])))

    (define bytes-len-id (datum->syntax stx 'bytes-len stx))
    (define bytes-get-id (datum->syntax stx (if slice? 'slice-ref 'bytes-get) stx))

    (with-bytes-target
     b-expr stx
     (lambda (b-id)
       (cond
         [(null? lit-entries)
          (if slice?
              (quasisyntax/loc stx (begin #,slice-len #,default-stx))
              default-stx)]
         [else
          ;; Group entries by literal byte length, preserving first-seen bucket order
          ;; and original clause order within each bucket.
          (define bucket-order '())
          (define buckets (make-hasheqv))
          (for ([entry (in-list lit-entries)])
            (define len (bytes-length (car entry)))
            (unless (hash-has-key? buckets len)
              (set! bucket-order (cons len bucket-order))
              (hash-set! buckets len '()))
            (hash-set! buckets len (cons entry (hash-ref buckets len))))
          (define ordered-lens (reverse bucket-order))

          (define len-id (generate-temporary 'bytes_len))
          (define outer-clauses
            (for/list ([L (in-list ordered-lens)])
              (define entries (reverse (hash-ref buckets L)))
              (define L-stx (datum->syntax #f L stx))
              (define rhs-stx
                (cond
                  [(= L 0)
                   ;; Length 0 uniquely identifies the empty byte string; first clause wins.
                   (caddr (car entries))]
                  [else
                   (define inner-clauses
                     (for/list ([e (in-list entries)])
                       (define bs (car e))
                       (define pat-stx (cadr e))
                       (define body-e (caddr e))
                       (define cl-stx (cadddr e))
                       (define check-stx
                         (make-bytes-body-check-stx b-id bytes-get-id bs ci? pat-stx))
                       (quasisyntax/loc cl-stx
                         [#,check-stx #,body-e])))
                   (quasisyntax/loc stx
                     (cond
                       #,@inner-clauses
                       [else #,default-stx]))]))
              (quasisyntax/loc stx
                [(= #,len-id #,L-stx) #,rhs-stx])))

          (quasisyntax/loc stx
            (let ([#,len-id #,(or slice-len (quasisyntax/loc stx (#,bytes-len-id #,b-id)))])
              (cond
                #,@outer-clauses
                [else #,default-stx])))])))))

;; (bytes-lit "hello") or (bytes-lit #"hello")
;; Compile-time owned `Bytes` literal copied directly from `.rodata` via `slice-lit`.
(define-syntax (bytes-lit stx)
  (define lst (syntax->list stx))
  (unless (and lst (= (length lst) 2))
    (raise-syntax-error 'bytes-lit
                        "expected `(bytes-lit \"string\")` or `(bytes-lit #\"bytes\")`"
                        stx))
  (define lit-stx (cadr lst))
  (define bs (literal->bytes 'bytes-lit stx lit-stx))
  (define n (bytes-length bs))
  (cond
    [(= n 0)
     (define bytes-empty-id (datum->syntax stx 'bytes-empty stx))
     (quasisyntax/loc stx (#,bytes-empty-id))]
    [else
     (define bytes-from-slice-id (datum->syntax stx 'bytes-from-slice stx))
     (define sl-id (generate-temporary 'bytes_sl))
     (define n-stx (datum->syntax #f n lit-stx))
     (quasisyntax/loc stx
       (let-view ([#,sl-id (slice-lit #,lit-stx)])
         (#,bytes-from-slice-id #,sl-id #,n-stx)))]))

;; (bytes-append-lit! buf "hello") / (bytebuf-append-lit! buf "hello")
;; Zero-allocation append from `.rodata` via `slice-lit`.
(define-syntax (bytes-append-lit! stx)
  (define lst (syntax->list stx))
  (unless (and lst (= (length lst) 3))
    (raise-syntax-error 'bytes-append-lit!
                        "expected `(bytes-append-lit! buf-expr \"literal\")`"
                        stx))
  (define buf-stx (cadr lst))
  (define lit-stx (caddr lst))
  (define bs (literal->bytes 'bytes-append-lit! stx lit-stx))
  (define n (bytes-length bs))
  (define append-id (datum->syntax stx 'bytes-append-slice! stx))
  (define sl-id (generate-temporary 'lit_sl))
  (define n-stx (datum->syntax #f n lit-stx))
  (quasisyntax/loc stx
    (let-view ([#,sl-id (slice-lit #,lit-stx)])
      (#,append-id #,buf-stx #,sl-id #,n-stx))))

(define-syntax (bytebuf-append-lit! stx)
  (define lst (syntax->list stx))
  (unless (and lst (= (length lst) 3))
    (raise-syntax-error 'bytebuf-append-lit!
                        "expected `(bytebuf-append-lit! buf-expr \"literal\")`"
                        stx))
  (define buf-stx (cadr lst))
  (define lit-stx (caddr lst))
  (define bs (literal->bytes 'bytebuf-append-lit! stx lit-stx))
  (define n (bytes-length bs))
  (define append-id (datum->syntax stx 'bytebuf-append-slice! stx))
  (define sl-id (generate-temporary 'lit_sl))
  (define n-stx (datum->syntax #f n lit-stx))
  (quasisyntax/loc stx
    (let-view ([#,sl-id (slice-lit #,lit-stx)])
      (#,append-id #,buf-stx #,sl-id #,n-stx))))

;; (bytes-eq-lit? b-expr "exact")
(define-syntax (bytes-eq-lit? stx)
  (expand-bytes-eq 'bytes-eq-lit? stx #f))

;; (bytes-eq-ci-lit? b-expr "coalesce")
(define-syntax (bytes-eq-ci-lit? stx)
  (expand-bytes-eq 'bytes-eq-ci-lit? stx #t))

;; (bytes-match b-expr ["lit" body ...] ... [else default ...])
(define-syntax (bytes-match stx)
  (expand-bytes-match 'bytes-match stx #f))

;; (bytes-match-ci b-expr ["lit" body ...] ... [else default ...])
(define-syntax (bytes-match-ci stx)
  (expand-bytes-match 'bytes-match-ci stx #t))

(define-syntax (slice-eq-lit? stx)
  (expand-slice-eq 'slice-eq-lit? stx #f))

(define-syntax (slice-eq-ci-lit? stx)
  (expand-slice-eq 'slice-eq-ci-lit? stx #t))

(define-syntax (slice-match stx)
  (expand-bytes-match 'slice-match stx #f #t))

(define-syntax (slice-match-ci stx)
  (expand-bytes-match 'slice-match-ci stx #t #t))
