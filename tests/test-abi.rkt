#lang racket/base

;; Parity of Core and native execution for the Bedrock ABI surface.
(require ffi/unsafe racket/file racket/list racket/string
         bedrock/compiler/driver)
(provide run-abi-tests)

(define program #<<BR
#lang bedrock/abi
(require bedrock/unsafe)
(include "record.brk")
(global [counter : i32] 0)
(thread-local [ticks : i64] 1)
(static [names : (Array (Ptr u8) 2)] (init "hello" "world"))

(define-callback (increment [x : i64]) -> i64
  (return (+ x 1)))

(define-fn (pair [x : i64]) -> Pair
  (return (make Pair (with v x) (with callback increment))))

(export-c (run [n : i64]) -> i64
  (var [p : Pair] (pair n))
  (var [out : i64] 0)
  (for ((var [i : i64] 0) (< i n) (inc! i))
    (switch (rem i 5)
      (arm (1) (continue))
      (arm (2 3) (add! out 10))
      (arm (else) (add! out (invoke p.callback i)) (break))))
  (when (= n 11) (goto done))
  (do (< out 0) (add! out 7))
  (label done (return out)))

(export-c (layout [n : i64]) -> i64
  (var [row : Pair] (init 0))
  (var [i : i32] 0)
  (var [base : (Ptr u16)] row.cells)
  (set! (at row.cells (post-inc! i)) 4)
  (add! (at row.cells (post-inc! i)) 6)
  (when (and (< i 0) (inc! i)) (return -1))
  (var [w : i64] 0)
  (when (mul-overflow! n 2 (addr w)) (return -2))
  (when (!= w (+ n n)) (return -3))
  (var [old : i32] (atomic-fetch-add! (addr counter) 1 relaxed))
  (atomic-store! (addr counter) old release)
  (add! ticks 2)
  (var [delta : i64] (- (addr (at row.cells 2)) base))
  (sub! ticks 2)
  (var [v : i64] (at (at names 1) 0))
  (return (+ (+ (+ (at base 0) (at base 1)) i)
             (+ (+ (sizeof Pair) delta) (+ v ticks)))))

(export-c (pick [i : u64]) -> i32
  (var [buf : (Array u8 5)] "abcd")
  (return (at buf i)))

(export-c (divide [i : i64] [j : i64]) -> i64
  (return (/ i j)))

(export-c (hinted [n : i64]) -> i64 #:inline always
  (var [i : i64] n)
  (when (unlikely (not (post-inc! i))) (return i))
  (return (if (likely (> i 1)) (+ i 10) (- i 10))))

(export-c (separate [n : i64]) -> i64 #:inline never
  (return (hinted n)))

(import-c snprintf ((Ptr u8) u64 (Ptr u8) ...) -> i32)
(export-c (varargs [v : i32]) -> i32
  (var [buf : (Array u8 32)] (init 0))
  (var [n : i32] (snprintf buf (size-of buf) "%d:%.1f" v 2.5))
  (return (+ (* 100 n) (at buf 1))))
BR
)

(define record #<<BR
(define-struct Pair #:layout c
  [v : i64]
  [cells : (Array u16 3)]
  [callback : (Callback (i64) i64)])
BR
)

(define (run-abi-tests)
  (define dir (make-temporary-directory "bedrock-abi-~a"))
  (define count 0)
  (define (check label got wanted)
    (unless (equal? got wanted)
      (error 'abi "~a: got ~v, expected ~v" label got wanted))
    (set! count (add1 count)))
  (define (negative n fragment expected)
    (define file (build-path dir (format "invalid-~a.rkt" n)))
    (display-to-file (string-append "#lang bedrock/abi\n" fragment) file)
    (define message
      (with-handlers ([exn:fail? exn-message]) (check-bedrock-program file) "accepted"))
    (unless (string-contains? message expected)
      (error 'abi "expected ~a, got ~a" expected message))
    (set! count (add1 count)))
  (dynamic-wind
    void
    (lambda ()
      (define entry (build-path dir "suite.rkt"))
      (define lib (build-path dir "abi.dylib"))
      (display-to-file program entry)
      (display-to-file record (build-path dir "record.brk"))
      (define result (build-bedrock-program entry #:output lib #:shared-lib? #t))
      (define ir (hash-ref result 'llvm-ir))
      (for ([snippet '("thread_local global" "atomicrmw add" "i32 (ptr, i64, ptr, ...)"
                       "llvm.smul.with.overflow.i64" "switch i64" "getelementptr inbounds")])
        (check snippet (string-contains? ir snippet) #t))
      (check 'likely (regexp-match? #rx"call i1 @llvm[.]expect[.]i1[(][^\n]*, i1 true[)]" ir) #t)
      (check 'unlikely (regexp-match? #rx"call i1 @llvm[.]expect[.]i1[(][^\n]*, i1 false[)]" ir) #t)
      (check 'hinted-branch (regexp-match? #rx"br i1 %expect-false[.]" ir) #t)
      (check 'public-inline (regexp-match? #rx"define i64 @hinted[(][^\n]* alwaysinline" ir) #t)
      (check 'public-noinline (regexp-match? #rx"define i64 @separate[(][^\n]* noinline" ir) #t)
      (define native (ffi-lib lib))
      (define (parity name ty xs expected)
        (define fn (get-ffi-obj name native ty))
        (for ([x (in-list xs)])
          (define target (expected x))
          (check (list 'native name x) (fn x) target)))
      (parity 'run (_fun _int64 -> _int64) (range 0 100)
              (lambda (n)
                (+ (if (= n 11) 0 7)
                   (for/sum ([i (in-range n)])
                     (case (modulo i 5) [(1) 0] [(2 3) (+ i 11)] [else (+ i 1)])))))
      (parity 'layout (_fun _int64 -> _int64) '(0 41 4611686018427387904)
              (lambda (n) (if (< n (expt 2 62)) (+ 12 24 2 119 1) -2)))
      (parity 'pick (_fun _uint64 -> _int32) (range 5) (lambda (i) (bytes-ref #"abcd\0" i)))
      (parity 'separate (_fun _int64 -> _int64) '(-5 -1 0 1 16)
              (lambda (n) (+ n 1 (cond [(zero? n) 0] [(positive? n) 10] [else -10]))))
      (define format-fn (get-ffi-obj "varargs" native (_fun _int32 -> _int32)))
      (check 'varargs (format-fn 12) (+ 600 (char->integer #\2)))
      (check 'trap-in-ir (string-contains? ir "call void @llvm.trap()") #t)
      (negative 0 "(export-c (unused) -> Unit (return))" "require bedrock/unsafe")
      (for ([case (in-list
                   '(("(return (field a typo))" "no field")
                     ("(return (at a 2))" "outside fixed array")
                     ("(return (deref 1))" "dereferencing")
                     ("(return (invoke 1 2))" "expected callback")
                     ("(return (atomic-load (addr n) release))" "invalid atomic-load")
                     ("(when n (return 1))" "missing return")
                     ("(goto missing)" "unknown label")
                     ("(continue)" "continue outside")
                     ("(switch n (arm (1 1) (break))) (return 1)" "duplicate definition")))]
            [n (in-naturals 1)])
        (negative n
          (string-append "(require bedrock/unsafe)\n(export-c (f [n : i32]) -> i32\n"
                         "  (var [a : (Array i32 2)] (init 0))\n" (car case) ")")
          (cadr case)))
      (printf "Bedrock ABI tests passed (~a checks)\n" count)
      (values count 0))
    (lambda () (delete-directory/files dir))))

(module+ main
  (define-values (passed failed) (run-abi-tests))
  (exit (if (zero? failed) 0 1)))
