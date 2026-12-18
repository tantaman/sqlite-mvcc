#lang racket/base

;; Explicit unsafe capability module for #lang bedrock.
;;
;; Importing this module (`(require bedrock/unsafe)`) enables the `(unsafe ...)`
;; block form and raw pointer primitives, and automatically records an
;; `'unsafe-module` entry in the module's audit report.

(require (for-syntax racket/base))

(provide unsafe
         null-ptr
         ptr-null?
         ptr-add
         ptr-read
         ptr-atomic-load
         ptr-write!
         ptr-cast
         ptr-to-int
         int-to-ptr
         slice-from-raw-parts
         slice-as-ptr
         ref-as-ptr
         mut-as-ptr
         mut-from-ref
         ptr-alloc
         ptr-try-alloc
         ptr-alloc-uninit
         ptr-copy!
         ptr-realloc!
         ptr-free!
         ptr-drop!
         maybe-uninit-deref
         maybe-uninit-take!
         maybe-uninit-drop-in-place!
         cfn-call)

(define-syntax (define-unsafe-form stx)
  (syntax-case stx ()
    [(_ name ...)
     #'(begin
         (define-syntax (name s)
           (raise-syntax-error 'name
                               "bedrock unsafe form may only be used inside a #lang bedrock module"
                               s))
         ...)]))

(define-unsafe-form
  unsafe
  null-ptr
  ptr-null?
  ptr-add
  ptr-read
  ptr-atomic-load
  ptr-write!
  ptr-cast
  ptr-to-int
  int-to-ptr
  slice-from-raw-parts
  slice-as-ptr
  ref-as-ptr
  mut-as-ptr
  mut-from-ref
  ptr-alloc
  ptr-try-alloc
  ptr-alloc-uninit
  ptr-copy!
  ptr-realloc!
  ptr-free!
  ptr-drop!
  maybe-uninit-deref
  maybe-uninit-take!
  maybe-uninit-drop-in-place!
  cfn-call)
