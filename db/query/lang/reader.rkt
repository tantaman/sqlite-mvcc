#lang s-exp syntax/module-reader
db/query/main
#:wrapper1 call-with-query-readtable

(define read-pipe-or-bar
  (case-lambda
    [(ch in)
     (if (eqv? (peek-char in) #\>)
         (begin (read-char in) '\|>)
         (read/recursive in ch #f))]
    [(ch in src line col pos)
     (if (eqv? (peek-char in) #\>)
         (begin
           (read-char in)
           (datum->syntax #f '\|> (list src line col pos 2)))
         (read-syntax/recursive src in ch #f))]))

(define query-readtable
  (make-readtable (current-readtable)
                  #\| 'non-terminating-macro read-pipe-or-bar))

(define (call-with-query-readtable thunk)
  (parameterize ([current-readtable query-readtable])
    (thunk)))
