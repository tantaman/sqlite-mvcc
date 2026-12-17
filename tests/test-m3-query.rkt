#lang racket/base

;; Regression test suite for Milestone M3: Worked Example 2 across 3 surface languages!
;; Compiles UNMODIFIED experiments/query/{schema,packet,storage,query,server}.rkt:
;;   - Native ARM64 -O3 linked with experiments/query/pool_test.c == expected/pool_test.out
;;   - Native --checked build linked with pool_test.c == expected/pool_test.out
;;   - Assembly check: ONLY _pool_pin and _pool_unpin called (0 calls in fused scan loop!)
;;   - Zero runtime symbols linked
;;   - Pure Racket reference model parity across all 5 cases
;;   - Audit report verifies unsafe isolation in db/storage/runtime.rkt

(require racket/file
         racket/list
         racket/path
         racket/port
         racket/string
         racket/system
         bedrock/compiler/driver
         bedrock/model/runtime)

(provide run-m3-query-tests)

(define repo-root
  (simplify-path (build-path (collection-file-path "ast.rkt" "bedrock") 'up 'up)))

(define pass-count 0)
(define fail-count 0)

(define (check-true label cond-val [detail ""])
  (if cond-val
      (begin (set! pass-count (+ pass-count 1))
             (printf "  [PASS] ~a\n" label))
      (begin (set! fail-count (+ fail-count 1))
             (printf "  [FAIL] ~a ~a\n" label detail))))

(define (check-equal label actual expected)
  (if (equal? actual expected)
      (check-true label #t)
      (check-true label #f (format "(got ~v, expected ~v)" actual expected))))

(define (run-cmd-out . args)
  (define out (open-output-string))
  (define err (open-output-string))
  (define ok?
    (parameterize ([current-output-port out]
                   [current-error-port err])
      (apply system* args)))
  (values ok? (get-output-string out) (get-output-string err)))

(define (run-m3-query-tests)
  (set! pass-count 0)
  (set! fail-count 0)
  (define tmp (make-temporary-directory "lm-m3-query-~a"))
  (dynamic-wind
    void
    (lambda ()
      (printf "=== M3: Worked Example 2 (experiments/query/*.rkt) ===\n")
      (define server-rkt (build-path repo-root "experiments" "query" "server.rkt"))
      (define pool-c     (build-path repo-root "experiments" "query" "pool_test.c"))
      (define expected   (file->string (build-path repo-root "experiments" "query" "expected" "pool_test.out")))

      (define q-o   (build-path tmp "query.o"))
      (define q-ll  (build-path tmp "query.ll"))
      (define q-h   (build-path tmp "query.h"))
      (define q-aud (build-path tmp "query.audit"))

      (build-bedrock-program server-rkt
                             #:output q-o
                             #:emit-ll q-ll
                             #:emit-h q-h
                             #:audit q-aud)
      (check-true "M3 query.o built from unmodified 5-module experiments/query" (file-exists? q-o))

      ;; Link with unmodified pool_test.c
      (define bin (build-path tmp "pool_test"))
      (define-values (cc-ok _1 cc-err)
        (run-cmd-out (find-executable-path "clang") "-O2"
                     (path->string pool-c) (path->string q-o)
                     "-o" (path->string bin)))
      (check-true "M3 pool_test.c links with query.o (zero runtime)" cc-ok cc-err)
      (define-values (run-ok run-out run-err) (run-cmd-out (path->string bin)))
      (check-true "M3 pool_test executes cleanly" run-ok run-err)
      (check-equal "M3 pool_test matches expected/pool_test.out byte-for-byte" run-out expected)

      ;; --checked build
      (define q-chk-o (build-path tmp "query_chk.o"))
      (build-bedrock-program server-rkt #:output q-chk-o #:checked? #t)
      (define bin-chk (build-path tmp "pool_test_chk"))
      (define-values (cc2 _2 _e2)
        (run-cmd-out (find-executable-path "clang") "-O2"
                     (path->string pool-c) (path->string q-chk-o)
                     "-o" (path->string bin-chk)))
      (define-values (r2 o2 _re2) (run-cmd-out (path->string bin-chk)))
      (check-true "M3 --checked build matches pool_test.out with zero traps"
                  (and cc2 r2 (equal? o2 expected)))

      ;; Symbol check & native assembly loop-fusion check (Mach-O _sym & ELF sym; ARM64 & x86_64)
      (define-values (_nm-ok nm-out _nm-err)
        (run-cmd-out (find-executable-path "nm") (path->string q-o)))
      (check-true "M3 exports handle_query" (regexp-match? #rx"T _?handle_query" nm-out))
      (define undefs
        (sort
         (for/list ([line (in-list (string-split nm-out "\n"))]
                    #:when (regexp-match? #rx" U " line))
           (regexp-replace #rx"^_" (last (string-split line)) ""))
         string<?))
      (check-equal "M3 imports ONLY pool_pin and pool_unpin (0 runtime symbols)"
                   undefs '("pool_pin" "pool_unpin"))

      (define-values (asm-ok asm-out _aerr)
        (run-cmd-out (find-executable-path "clang") "-O3" "-S" (path->string q-ll) "-o" "-"))
      (check-true "M3 native assembly compiles" asm-ok)
      (define asm-lines (string-split asm-out "\n"))
      (define raw-calls
        (for/list ([line (in-list asm-lines)]
                   #:do [(define m (regexp-match #px"^\\s+(?:bl|b|callq?|jmpq?)\\s+_?(pool_[a-z]+)(?:@PLT)?(?:\\s|$)" line))]
                   #:when m)
          (cadr m)))
      (define calls
        (sort
         ;; Compilers may tail-duplicate exit paths (emitting pool_unpin per exit);
         ;; compare the callee set (zero calls in the scan loop is checked below).
         (remove-duplicates raw-calls)
         string<?))
      (check-equal "M3 native handle_query calls ONLY pool_pin and pool_unpin"
                   calls '("pool_pin" "pool_unpin"))
      ;; Clang's verbose asm tags every block inside a loop with a "Loop Header:"
      ;; or "in Loop:" comment (# on x86-64, ; on ARM64), so walk block by block
      ;; and collect any call made from loop code.
      (define-values (loop-calls _in-loop?)
        (for/fold ([acc '()] [in-loop? #f]) ([line (in-list asm-lines)])
          (cond
            [(regexp-match? #px"^[^\\s#;.][^\\s]*:|^\\.L[^\\s]*:|^\\s*[#;] %bb\\.\\d+:" line)
             (values acc #f)]
            [(regexp-match? #px"Loop Header:|in Loop:" line)
             (values acc #t)]
            [(and in-loop? (regexp-match #px"^\\s+(?:callq?|blr?)\\s+(\\S+)" line))
             => (lambda (m) (values (cons (cadr m) acc) #t))]
            [else (values acc in-loop?)])))
      (check-equal "M3 native handle_query makes zero calls in the scan loop"
                   (reverse loop-calls) '())

      ;; Audit report check
      (define aud-txt (file->string q-aud))
      (check-true "M3 audit isolates unsafe to db/storage/runtime.rkt"
                  (and (regexp-match? #rx"db/storage/runtime\\.rkt" aud-txt)
                       (not (regexp-match? #rx"unsafe-module.*server\\.rkt" aud-txt))
                       (regexp-match? #rx"pool_pin" aud-txt)
                       (regexp-match? #rx"pool_unpin" aud-txt)))

      ;; Pure Racket reference model parity across all 5 cases
      (define schema-rkt (build-path repo-root "experiments" "query" "schema.rkt"))
      (define Row (dynamic-require schema-rkt 'Row))
      (define server-ns (begin (dynamic-require server-rkt #f) (module->namespace server-rkt)))
      (define model-handle-query (eval 'handle_query server-ns))

      (define page-rows (for/vector ([i (in-range 8)]) (Row i (* i 10))))
      (define pins 0)
      (define unpins 0)
      (define (mk-req magic page minv)
        (define b (make-bytes 18 0))
        (integer->integer-bytes magic 2 #f #f b 0)
        (integer->integer-bytes page 8 #f #f b 2)
        (integer->integer-bytes minv 8 #t #f b 10)
        b)
      (define model-out
        (with-output-to-string
          (lambda ()
            (with-c-imports
             (hasheq
              'pool_pin
              (lambda (pool-ptr pid out-latch)
                (if (= pid 7)
                    (let ([l (br:read-val out-latch)])
                      (set! pins (+ pins 1))
                      (br:field-set! l 'rows (br:ptr page-rows 0))
                      (br:field-set! l 'n 8)
                      (br:field-set! l 'frame 0)
                      0)
                    1))
              'pool_unpin
              (lambda (pool-ptr latch-ptr)
                (set! unpins (+ unpins 1))
                (void)))
             (lambda ()
               (define dummy-pool (br:make-struct 'BufferPool '() (vector) #f))
               (define rx (mk-req #xDB01 7 35))
               (define tx (make-bytes 256 0))
               (define out (box 0))
               (define r (model-handle-query dummy-pool (br:bytes->slice rx) 18 (br:bytes->slice tx) 256 out))
               (define id0 (integer-bytes->integer tx #t #f 0 8))
               (define v0  (integer-bytes->integer tx #t #f 8 16))
               (printf "ok: ret=~a bytes=~a first=(~a,~a) pins=~a unpins=~a\n" r (unbox out) id0 v0 pins unpins)

               (set-box! out 0)
               (set! r (model-handle-query dummy-pool (br:bytes->slice rx) 18 (br:bytes->slice tx) 40 out))
               (printf "tx too small: ret=~a bytes=~a pins=~a unpins=~a\n" r (unbox out) pins unpins)

               (set-box! out 0)
               (set! r (model-handle-query dummy-pool (br:bytes->slice rx) 17 (br:bytes->slice tx) 256 out))
               (printf "short request: ret=~a pins=~a unpins=~a\n" r pins unpins)

               (define rx-bad (mk-req #xBEEF 7 35))
               (set-box! out 0)
               (set! r (model-handle-query dummy-pool (br:bytes->slice rx-bad) 18 (br:bytes->slice tx) 256 out))
               (printf "bad magic: ret=~a pins=~a unpins=~a\n" r pins unpins)

               (define rx-fail (mk-req #xDB01 9 35))
               (set-box! out 0)
               (set! r (model-handle-query dummy-pool (br:bytes->slice rx-fail) 18 (br:bytes->slice tx) 256 out))
               (printf "pin fails: ret=~a pins=~a unpins=~a\n" r pins unpins))))))
      (check-equal "M3 Racket reference model matches expected/pool_test.out byte-for-byte"
                   model-out expected)

      (printf "\nM3 Summary: ~a passed, ~a failed\n" pass-count fail-count)
      (values pass-count fail-count))
    (lambda ()
      (delete-directory/files tmp #:must-exist? #f))))

(module+ main
  (define-values (p f) (run-m3-query-tests))
  (unless (zero? f) (exit 1)))
