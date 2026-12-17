#lang bedrock
(provide Row)
(define-struct Row #:layout c [id : i64] [val : i64])
