#lang racket/base

;; Keeps the modules that an expansion imports compiled between runs of `expand-to-core.rkt`.
;;
;; To expand one module, Racket must first compile every module it imports, transitively. In
;; expand-only mode a Bedrock module compiles to a stub: its requires, its macros, and
;; `(define name #f)` for each declaration. Racket kept none of these, so expanding one module
;; of the SQLite core took 11 seconds. Loading the stubs takes well under a second.
;;
;; Stubs live in `.bedrock-expand-cache/stubs/` next to each module. They must not go into
;; `compiled/`, where Racket would run them in place of the real modules.
;;
;; A stub is reused if the module's source and the signatures of its imports are unchanged. See
;; `signature` for what an import contributes.

(require file/sha1
         racket/file
         racket/list
         racket/path
         syntax/modread
         syntax/modresolve)

(provide make-stub-cache
         call-with-stub-cache)

(define format-tag (list 'bedrock-stub/v1 (version) (system-type 'vm)))

(struct stub (code signature))

;; roots: directories whose modules are cached. Racket's own libraries are left to Racket.
(struct stub-cache (roots stubs pending))

(define (make-stub-cache)
  (define here (resolved-module-path-name (variable-reference->resolved-module-path (#%variable-reference))))
  (stub-cache (list (simplify-path (build-path here 'up 'up))) (make-hash) (make-hash)))

(define (under-dir? path dir)
  (define p (path->bytes path))
  (define d (path->bytes (path->directory-path dir)))
  (and (> (bytes-length p) (bytes-length d))
       (bytes=? d (subbytes p 0 (bytes-length d)))))

(define (cache-root cache path)
  (for/first ([dir (in-list (stub-cache-roots cache))] #:when (under-dir? path dir)) dir))

(define (cached-module? cache path)
  (and (cache-root cache path) (file-exists? path)))

(define (hash-datum d)
  (define out (open-output-bytes))
  (write d out)
  (bytes->hex-string (sha256-bytes (get-output-bytes out))))

;; Run `thunk` with imports of `target` (and of the repository) loaded through the cache.
(define (call-with-stub-cache cache target thunk)
  (define with-target
    (struct-copy stub-cache cache [roots (cons (path-only target) (stub-cache-roots cache))]))
  (define load-default (current-load/use-compiled))
  (define (load-cached path name)
    (define p (simplify-path (path->complete-path path)))
    (if (and (symbol? name) (cached-module? with-target p))
        (let ([s (get-stub with-target p)])
          (parameterize ([current-module-declare-name
                          (or (current-module-declare-name) (make-resolved-module-path p))])
            (eval (stub-code s))))
        (load-default path name)))
  (parameterize ([current-load/use-compiled load-cached])
    (thunk)))

(define (get-stub cache path)
  (define stubs (stub-cache-stubs cache))
  (define pending (stub-cache-pending cache))
  (or (hash-ref stubs path #f)
      (dynamic-wind
       (lambda ()
         (when (hash-ref pending path #f)
           (error 'expand-stub-cache "cycle in imports at ~a" path))
         (hash-set! pending path #t))
       (lambda ()
         (define source (file->bytes path))
         (define s (or (read-stub cache path source) (compile-stub cache path source)))
         (hash-set! stubs path s)
         s)
       (lambda () (hash-remove! pending path)))))

(define (stub-file path)
  (define-values (dir name _dir?) (split-path path))
  (build-path dir ".bedrock-expand-cache" "stubs" (path-add-extension name #"_stub.zo" #"_")))

;; File format: a header datum, then the compiled module.
;; Header: (tag path source-hash ((import-path . signature) ...) signature)
(define (read-stub cache path source)
  (define file (stub-file path))
  (with-handlers ([exn:fail? (lambda (_) #f)])
    (and (file-exists? file)
         (call-with-input-file* file
           (lambda (in)
             (define header (read in))
             (and (list? header)
                  (= (length header) 5)
                  (equal? (first header) format-tag)
                  (equal? (second header) (path->bytes path))
                  (equal? (third header) (sha256-bytes source))
                  (for/and ([import (in-list (fourth header))])
                    (define p (bytes->path (car import)))
                    (and (file-exists? p)
                         (equal? (cdr import) (stub-signature (get-stub cache p)))))
                  (stub (parameterize ([read-accept-compiled #t]
                                       [current-load-relative-directory (path-only path)])
                          (read in))
                        (fifth header))))))))

(define (compile-stub cache path source)
  (define-values (dir name _dir?) (split-path path))
  (define code
    (parameterize ([current-load-relative-directory dir]
                   [current-module-declare-name (make-resolved-module-path path)])
      (define in (open-input-bytes source))
      (port-count-lines! in)
      (define stx (with-module-reading-parameterization (lambda () (read-syntax path in))))
      (define expected (string->symbol (path->string (path-replace-extension name #""))))
      (compile (check-module-form stx expected path))))
  (define imports
    (for/list ([p (in-list (imported-files cache path source code))])
      (cons (path->bytes p) (stub-signature (get-stub cache p)))))
  (define sig (signature source code imports))
  (define header (list format-tag (path->bytes path) (sha256-bytes source) imports sig))
  (define file (stub-file path))
  ;; Caching is an optimization: a read-only checkout still expands.
  (with-handlers ([exn:fail? void])
    (make-directory* (path-only file))
    (call-with-atomic-output-file
     file
     (lambda (out _tmp)
       (write header out)
       ;; Racket shortens source locations to `.../dir/file` unless it can make them relative.
       (parameterize ([current-write-relative-directory (cons dir (cache-root cache path))])
         (write code out)))))
  (stub code sig))

;; What a dependent's expansion can observe of a module.
;;
;; A Bedrock module that exports no syntax contributes only its names, so editing a function
;; body leaves its dependents' stubs valid. Anything else can run code during the dependent's
;; expansion, so its signature covers its source and all of its imports.
(define (signature source code imports)
  (define-values (variables syntaxes) (module-exports code))
  (define names-only?
    (and (member (source-lang source) '("bedrock" "bedrock/abi" "bedrock/package"))
         (null? syntaxes)
         (andmap (lambda (phase) (eqv? (car phase) 0)) variables)))
  (hash-datum
   (if names-only?
       (list 'names (map export-datum variables))
       (list 'source (sha256-bytes source) (map cdr imports)))))

(define (module-exports code)
  ;; `'defined-names` also gives the name each export is defined under, which compiled
  ;; dependents refer to. Older Racket versions do not have it.
  (with-handlers ([exn:fail:contract? (lambda (_) (module-compiled-exports code))])
    (module-compiled-exports code 'defined-names)))

(define (export-datum v)
  (cond
    [(module-path-index? v)
     (define-values (name base) (module-path-index-split v))
     (list 'mpi (export-datum name) (export-datum base))]
    [(resolved-module-path? v) (export-datum (resolved-module-path-name v))]
    [(path? v) (path->bytes v)]
    [(pair? v) (cons (export-datum (car v)) (export-datum (cdr v)))]
    [else v]))

(define (source-lang source)
  (define m (regexp-match #px#"^(?:\\s|;[^\n]*\n)*#lang[ \t]+([^\\s]+)" source))
  (and m (bytes->string/utf-8 (cadr m) #\?)))

;; Cached modules that `path` imports, including its reader and the imports of its submodules.
(define (imported-files cache path source code)
  (define (file-of module-path)
    (define resolved
      (with-handlers ([exn:fail? (lambda (_) #f)])
        (if (module-path-index? module-path)
            (resolve-module-path-index module-path path)
            (resolve-module-path module-path path))))
    (define file (if (pair? resolved) (cadr resolved) resolved))
    (and (path? file)
         (let ([p (simplify-path file)])
           (and (not (equal? p path)) (cached-module? cache p) p))))
  (define lang (source-lang source))
  (define readers
    (if (and lang (regexp-match? #px"^[a-zA-Z0-9_/-]+$" lang))
        (list (string->symbol lang) (string->symbol (string-append lang "/lang/reader")))
        null))
  (define imports
    (let loop ([code code])
      (append (append-map cdr (filter car (module-compiled-imports code)))
              (append-map loop (module-compiled-submodules code #t))
              (append-map loop (module-compiled-submodules code #f)))))
  (sort (remove-duplicates (filter-map file-of (append readers imports))) path<?))
