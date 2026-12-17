#lang racket/base

;; Byte literals in extension parsers are ASCII. Expand them without constructing
;; temporary heap strings. Character tests evaluate their input once.
(require (for-syntax racket/base racket/syntax))
(provide byte-in? put-lit! ext-id ext-lookup-code)

(begin-for-syntax
  (define (ascii lit)
    (define s (syntax-e lit))
    (unless (and (string? s) (for/and ([c (in-string s)]) (< (char->integer c) 128)))
      (raise-syntax-error #f "expected an ASCII literal" lit))
    (bytes->list (string->bytes/utf-8 s)))
  (define functions
    '(date time datetime julianday unixepoch strftime
      json json_valid json_type json_extract json_arrow json_arrow2
      json_object json_array json_array_length json_set json_insert json_replace
      json_remove json_quote json_patch
      jsonb jsonb_array jsonb_object jsonb_extract jsonb_set jsonb_insert jsonb_replace
      jsonb_remove jsonb_patch jsonb_contains jsonb_has_key
      printf format))
  (define (function-id name)
    (for/first ([f (in-list functions)] [i (in-naturals 1)] #:when (eq? name f)) i)))

(define-syntax (byte-in? stx)
  (syntax-case stx ()
    [(_ x lit)
     (let ([codes (ascii #'lit)] [v (generate-temporary 'ch)])
       (when (null? codes) (raise-syntax-error #f "empty set" stx #'lit))
       (if (null? (cdr codes))
           #`(= x #,(car codes))
           #`(let ([#,v x])
               (or #,@(for/list ([code (in-list codes)]) #`(= #,v #,code))))))]))

(define-syntax (put-lit! stx)
  (syntax-case stx ()
    [(_ dst lit)
     (with-syntax ([push (datum->syntax stx 'bytes-push!)])
       #`(begin #,@(for/list ([code (in-list (ascii #'lit))]) #`(push dst #,code))))]))

(define-syntax (ext-id stx)
  (syntax-case stx ()
    [(_ name)
     (datum->syntax stx (or (function-id (syntax-e #'name))
                            (raise-syntax-error #f "unknown extension" stx #'name)) stx)]))

;; Length before content both proves the slice reads and skips the comparisons
;; for most names. Fold only ASCII letters. Underscores and digits must match.
(define-syntax (ext-lookup-code stx)
  (syntax-case stx ()
    [(_ s n)
     (with-syntax ([get (datum->syntax stx 'slice-ref)])
       #`(cond
           #,@(for/list ([f (in-list functions)])
                (define codes (bytes->list (string->bytes/utf-8 (symbol->string f))))
                #`[(and (= n #,(length codes))
                        #,@(for/list ([code (in-list codes)] [i (in-naturals)])
                             (if (<= 97 code 122)
                                 #`(= (#,(datum->syntax stx 'bitor) (get s #,i) 32) #,code)
                                 #`(= (get s #,i) #,code))))
                   #,(function-id f)])
           [else 0]))]))

;; Match a fixed lowercase prefix at a byte offset. A nonmatching or
;; out-of-range byte contributes false (literal strings have no NULs).
(provide ci-at?)
(define-syntax (ci-at? stx)
  (syntax-case stx ()
    [(_ buf n off lit)
     (with-syntax ([get (datum->syntax stx 'ext-at)]
                   [lower (datum->syntax stx 'ext-lower)])
       #`(and #,@(for/list ([code (in-list (ascii #'lit))] [i (in-naturals)])
                   #`(= (lower (get buf n (+ off #,i))) #,code))))]))

(provide lit-at?)
(define-syntax (lit-at? stx)
  (syntax-case stx ()
    [(_ buf n off lit)
     (with-syntax ([get (datum->syntax stx 'ext-at)])
       #`(and #,@(for/list ([code (in-list (ascii #'lit))] [i (in-naturals)])
                   #`(= (get buf n (+ off #,i)) #,code))))]))

;; Derive diagnostic names from the same registry as the lookup operation.
(provide ext-name)
(define-syntax (ext-name stx)
  (syntax-case stx ()
    [(_ id)
     (with-syntax ([lit (datum->syntax stx 'bytes-lit)])
       #`(cond
           #,@(for/list ([f (in-list functions)])
                #`[(= id #,(function-id f)) (lit #,(symbol->string f))])
           [else (lit "(null)")]))]))
