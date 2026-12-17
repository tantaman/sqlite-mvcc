#lang racket/base

;; Thin Racket <-> `bedrockc` bridge.
;;
;; Delegates ALL checking, SMT verification, specialization, Core IR lowering,
;; Core IR interpretation, and LLVM/native codegen to the single trusted Rust
;; compiler (`bedrockc`), keeping Racket solely for macro expansion and the
;; phase-0 reference model (`bedrock/model/emit-model.rkt`).

(require racket/port
         racket/path
         racket/string
         racket/system
         "ast.rkt")

(provide find-bedrockc-bin
         canonicalize-mod-path
         current-unknown-mode
         current-rlimit
         (struct-out exn:fail:bedrock)
         bedrockc-run
         bedrockc-emit-artifact-from-core
         bedrockc-emit-artifact-from-file)

(struct exn:fail:bedrock exn:fail (stage loc) #:transparent)

(define (canonicalize-mod-path p)
  (cond
    [(path? p) (path->string (simplify-path (path->complete-path p)))]
    [(string? p) (path->string (simplify-path (path->complete-path (string->path p))))]
    [(symbol? p) (symbol->string p)]
    [else #f]))

(define current-unknown-mode
  (make-parameter
   (if (equal? (getenv "BEDROCK_UNKNOWN_MODE") "trap") 'trap 'error)))

(define rlimit-default-sentinel (gensym 'default-rlimit))

(define (parse-rlimit-env)
  (define v (getenv "BEDROCK_RLIMIT"))
  (define n (and v (string->number (string-trim v))))
  (if (and (exact-integer? n) (> n 0)) n 5000000))

(define current-rlimit
  (make-derived-parameter
   (make-parameter rlimit-default-sentinel)
   (lambda (v)
     (cond
       [(eq? v rlimit-default-sentinel) v]
       [(and (exact-integer? v) (> v 0)) v]
       [else (error 'current-rlimit "expected positive exact integer, got ~v" v)]))
   (lambda (v)
     (if (eq? v rlimit-default-sentinel)
         (parse-rlimit-env)
         v))))

(define repo-root
  (simplify-path (build-path (collection-file-path "ast.rkt" "bedrock") 'up 'up)))

(define (find-bedrockc-bin)
  (define env-bin (getenv "BEDROCKC_BIN"))
  (cond
    [(and env-bin (not (string=? env-bin "")) (file-exists? env-bin))
     env-bin]
    [(file-exists? (build-path repo-root "compiler" "target" "release" "bedrockc"))
     (path->string (build-path repo-root "compiler" "target" "release" "bedrockc"))]
    [(file-exists? (build-path repo-root "compiler" "target" "debug" "bedrockc"))
     (path->string (build-path repo-root "compiler" "target" "debug" "bedrockc"))]
    [else
     (error 'find-bedrockc-bin
            "bedrockc binary not found (run `cargo build --release --manifest-path compiler/Cargo.toml`)")]))

;; Run `bedrockc` with `args` (list of strings) and optional `stdin-str`.
;; Returns `(values exit-code stdout-str stderr-str)` with deadlock-free concurrent pipe draining.
(define (bedrockc-run args #:stdin [stdin-str #f] #:env-extra [env-extra #f])
  (define bin (find-bedrockc-bin))
  (define-values (proc out-port in-port err-port)
    (if env-extra
        (let ([env (environment-variables-copy (current-environment-variables))])
          (for ([(k v) (in-hash env-extra)])
            (environment-variables-set! env
                                        (string->bytes/utf-8 k)
                                        (and v (string->bytes/utf-8 v))))
          (parameterize ([current-environment-variables env])
            (apply subprocess #f #f #f bin args)))
        (apply subprocess #f #f #f bin args)))
  (define out-box (box ""))
  (define err-box (box ""))
  (define t-out (thread (lambda () (set-box! out-box (port->string out-port)) (close-input-port out-port))))
  (define t-err (thread (lambda () (set-box! err-box (port->string err-port)) (close-input-port err-port))))
  (define t-in
    (thread (lambda ()
              (when stdin-str
                (display stdin-str in-port))
              (close-output-port in-port))))
  (thread-wait t-in)
  (thread-wait t-out)
  (thread-wait t-err)
  (subprocess-wait proc)
  (values (subprocess-status proc) (unbox out-box) (unbox err-box)))

(define (infer-stage-from-error msg)
  (define m (regexp-match #px"bedrock \\[([a-z0-9_-]+)\\]:" msg))
  (if m (string->symbol (cadr m)) 'checker))

(define (raise-bedrockc-failure stderr-str stdout-str)
  (define raw (string-trim (if (non-empty-string? (string-trim stderr-str)) stderr-str stdout-str)))
  (define msg (regexp-replace #rx"^bedrockc: " raw ""))
  (raise (exn:fail:bedrock msg (current-continuation-marks) (infer-stage-from-error msg) no-loc)))

(define (bedrockc-emit-artifact-from-core core-str mod-path
                                          #:unknown-mode [unknown-mode (current-unknown-mode)]
                                          #:rlimit [rlimit (current-rlimit)])
  (define effective-path
    (cond
      [(and (string? mod-path) (not (string=? mod-path ""))) mod-path]
      [(path? mod-path) (canonicalize-mod-path mod-path)]
      [else (path->string (build-path (current-directory) "__anon_bedrock_mod.rkt"))]))
  (define args
    (append (list "emit-artifact" "--stdin" "--mod-path" effective-path)
            (if (eq? unknown-mode 'trap) (list "--unknown=trap") '())
            (if (and rlimit (exact-integer? rlimit) (> rlimit 0))
                (list "--rlimit" (number->string rlimit))
                '())))
  (define-values (rc out err) (bedrockc-run args #:stdin core-str))
  (unless (zero? rc)
    (raise-bedrockc-failure err out))
  (define art (read (open-input-string out)))
  (unless (k-module-artifact? art)
    (error 'bedrockc-emit-artifact-from-core
           "bedrockc did not return a valid k-module-artifact (got ~a)"
           (substring out 0 (min 200 (string-length out)))))
  art)

(define (bedrockc-emit-artifact-from-file mod-path
                                          #:unknown-mode [unknown-mode (current-unknown-mode)]
                                          #:rlimit [rlimit (current-rlimit)])
  (define cpath (canonicalize-mod-path mod-path))
  (define args
    (append (list "emit-artifact" cpath)
            (if (eq? unknown-mode 'trap) (list "--unknown=trap") '())
            (if (and rlimit (exact-integer? rlimit) (> rlimit 0))
                (list "--rlimit" (number->string rlimit))
                '())))
  (define-values (rc out err) (bedrockc-run args))
  (unless (zero? rc)
    (raise-bedrockc-failure err out))
  (define art (read (open-input-string out)))
  (unless (k-module-artifact? art)
    (error 'bedrockc-emit-artifact-from-file
           "bedrockc did not return a valid k-module-artifact for ~a" cpath))
  art)
