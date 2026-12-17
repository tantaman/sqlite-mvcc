#lang racket/base

;; Generates the edit-check-test benchmark used in the DevSpeed follow-ups:
;; a chain of `#lang bedrock` modules, each requiring the one below it.
;; Every function does three bounds-checked slice reads and calls the
;; matching function in the module below, so each function carries several
;; SMT obligations and every module depends on the whole chain under it.
;;
;;   racket benchmarks/devspeed/gen-chain.rkt <out-dir> <modules> <functions-per-module> [--varied]
;;
;; m0.rkt is the root (everything depends on it); m<modules-1>.rkt is the
;; leaf (nothing depends on it). Each module also exports one C function so
;; the chain can be built natively with `bin/lang-maker build`.

(require racket/file racket/format racket/list racket/string)

(provide generate-chain! module-source)

(define (fn-name m j) (format "f~a_~a" m j))

(define (fn-source m j fns varied?)
  ;; Default: obligations repeat across functions, so most are cache hits.
  ;; varied?: every function gets its own bound K, so every function's
  ;; obligations are distinct and need their own Z3 calls.
  (define K (if varied? (+ 8 (* m fns) j) 8))
  (define k (if varied? (sub1 K) (+ 2 (modulo (+ m j) 7))))   ; third read offset
  (define below
    (if (zero? m)
        "0"
        (format "(~a s i)" (fn-name (sub1 m) j))))
  (string-append
   (format "(define-fn (~a #:ghost ([n : u64]) [s : (Ref (Slice u8 n))] [i : u64]) -> u64\n" (fn-name m j))
   (if varied?
       (format "  #:requires (and (>= n ~a) (< i (- n ~a)))\n" (+ K 8) K)
       "  #:requires (and (>= n 16) (< i (- n 8)))\n")
   "  (let* ([a (zext u64 (slice-ref s i))]\n"
   "         [b (zext u64 (slice-ref s (+ i 1)))]\n"
   (format "         [c (zext u64 (slice-ref s (+ i ~a)))])\n" k)
   (format "    (bitxor (bitxor a b) (bitxor c ~a))))\n" below)))

(define (module-source m fns [varied? #f])
  (string-append
   "#lang bedrock\n"
   (if (zero? m) "" (format "(require \"m~a.rkt\")\n" (sub1 m)))
   (format "(provide ~a)\n\n" (string-join (for/list ([j (in-range fns)]) (fn-name m j)) " "))
   (string-join (for/list ([j (in-range fns)]) (fn-source m j fns varied?)) "\n")
   (format "\n(export-c (chain_~a [s : (Ref (Slice u8 len))] [len : u64] [i : u64]) -> u64\n" m)
   (let ([K (if varied? (+ 8 (* m fns) (sub1 fns)) 8)])
     (format "  (if (and (>= len ~a) (< i (- len ~a)))\n" (+ K 8) K))
   (format "      ~a\n" (for/fold ([acc (format "(~a s i)" (fn-name m 0))])
                                 ([j (in-range 1 fns)])
                         (format "(bitxor ~a (~a s i))" acc (fn-name m j))))
   "      0))\n"))

(define (generate-chain! dir modules fns #:varied? [varied? #f])
  (make-directory* dir)
  (for ([m (in-range modules)])
    (call-with-output-file (build-path dir (format "m~a.rkt" m))
      (lambda (out) (write-string (module-source m fns varied?) out))
      #:exists 'truncate))
  (build-path dir (format "m~a.rkt" (sub1 modules))))

(module+ main
  (define args (current-command-line-arguments))
  (unless (memv (vector-length args) '(3 4))
    (eprintf "usage: racket gen-chain.rkt <out-dir> <modules> <functions-per-module> [--varied]\n")
    (exit 2))
  (define top (generate-chain! (vector-ref args 0)
                               (string->number (vector-ref args 1))
                               (string->number (vector-ref args 2))
                               #:varied? (and (= (vector-length args) 4)
                                              (equal? (vector-ref args 3) "--varied"))))
  (printf "~a\n" top))
