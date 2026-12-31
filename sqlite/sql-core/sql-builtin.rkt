#lang bedrock

;; SQL functions consume a borrowed argument list. Move the result buffer
;; directly into one owned cell, including results larger than a stack buffer.
(require bedrock/std/vec bedrock/std/cstring bedrock/std/bytes-sugar
         (only-in "../common/decimal.rkt" decimal-round)
         (only-in "sql-scalar.rkt" sql-substr-span!)
         (only-in "sql-buffer.rkt" sql-append-value!)
         (only-in "../runtime/funcs.rkt" FN_LOWER FN_UPPER FN_SUBSTR FN_TRIM FN_INSTR FN_LTRIM FN_RTRIM
                  FN_LENGTH FN_ABS FN_ROUND FN_REPLACE FN_COALESCE FN_NULLIF FN_MIN FN_MAX FN_CHAR FN_IIF
                  FN_TYPEOF FN_RANDOM sql-append-codepoint!)
         "../common/bytes.rkt" "sql-results.rkt" "sql-eval.rkt"
         (only-in "../format/value.rkt" SqlVal SqlInt SqlReal SqlText SqlBlob SqlNull sql-cmp-fields)
         (only-in "../runtime/volcano-expr.rkt" bv-cell-int bv-cell-real)
         (only-in "../grammar/sql-parser-ast.rkt" SQLITE_INTEGER SQLITE_FLOAT SQLITE_TEXT SQLITE_BLOB SQLITE_NULL)
         (only-in "../runtime/os-runtime.rkt" call-sql-fn-0-os call-sql-fn-1-os call-sql-fn-2-os call-sql-fn-3-os))

(provide sql-builtin! sql-builtin-0! sql-builtin-1! sql-builtin-2! sql-builtin-3!
         sql-concat-2! ScalarCompare sql-rounded)

(define-fn (integer [x : i64]) -> SqlResultCell #:inline always
  (sql-number-cell (bv-cell-int x)))

(define-fn (real [x : f64]) -> SqlResultCell #:inline always
  (sql-number-cell (bv-cell-real x)))

(define-fn (take-bytes [tag : i32] [b : Bytes]) -> SqlResultCell
  (sql-result-buffer tag 0 (replace-field! b data (vec-new #:types (u8)))))

(define-fn (take-value [v : SqlVal]) -> SqlResultCell
  (match v
    [(SqlInt x) (integer x)]
    [(SqlReal x) (real x)]
    [(SqlText s) (take-bytes SQLITE_TEXT s)]
    [(SqlBlob s) (take-bytes SQLITE_BLOB s)]
    [(SqlNull) (sql-null-cell)]))

;; String positions use SQL's numeric rendering. A blob must retain its
;; storage class because INSTR and SUBSTR use byte offsets for blobs.
(define-fn (argument [v : (Ref SqlResultCell)] [as-text : bool]) -> SqlVal
  (let ([tag (field v tag)])
    (cond
      [(= tag SQLITE_INTEGER) (SqlInt (field v i))]
      [(= tag SQLITE_FLOAT)
       (if as-text
           (sql-with-text #:types (SqlVal) v
             (lambda ([s : (Ref (Slice u8 n))] [n : u64]) (SqlText (bytes-from-slice s n))))
           (SqlReal (field v f)))]
      [(= tag SQLITE_TEXT) (let-view ([(p n) (sql-cell-bytes v)]) (SqlText (bytes-from-slice p n)))]
      [(= tag SQLITE_BLOB) (let-view ([(p n) (sql-cell-bytes v)]) (SqlBlob (bytes-from-slice p n)))]
      [else (SqlNull)])))

(define-fn (sql-standard [id : u32] [args : (Ref (Slice SqlResultCell n))] [n : u64])
  -> SqlResultCell
  (when (= n 0) (return (take-value (call-sql-fn-0-os id))))
  (when (> n 3) (return (sql-null-cell)))
  (let* ([two (or (= id (FN_TRIM)) (= id (FN_INSTR)) (= id (FN_LTRIM)) (= id (FN_RTRIM)))]
         [one (or two (= id (FN_LOWER)) (= id (FN_UPPER)) (= id (FN_SUBSTR)))]
         [x (let-view ([a (slice-at args 0)]) (argument a one))])
    (if (= n 1)
        (take-value (call-sql-fn-1-os id x))
        (let ([y (let-view ([b (slice-at args 1)]) (argument b two))])
          (if (= n 2)
              (take-value (call-sql-fn-2-os id x y))
              (let ([z (let-view ([c (slice-at args 2)]) (argument c #f))])
                (take-value (call-sql-fn-3-os id x y z))))))))

;; Results that already live in the evaluated arguments are selected by
;; one-based slot. The caller transfers that slot without cloning a blob.
;; Zero means an owned output, negative values are diagnostics.
(define-const OVERFLOW : i32 -1)
(define-const TOO_BIG : i32 -2)
(define-const WRONG_GLOB : i32 -3)
(define-const UNKNOWN : i32 -4)
(define-const FALLBACK : i32 -5)

(define-fn (give! [out : (Mut SqlResultCell)] [value : SqlResultCell]) -> i32 #:inline always
  (mut-set! out value)
  0)

(define-fn (instr-cells [haystack : (Ref SqlResultCell)] [needle : (Ref SqlResultCell)])
  -> SqlResultCell
  (when (or (= (field haystack tag) SQLITE_NULL) (= (field needle tag) SQLITE_NULL))
    (return (sql-null-cell)))
  (let ([both-blob (and (= (field haystack tag) SQLITE_BLOB) (= (field needle tag) SQLITE_BLOB))])
    (sql-with-text #:types (SqlResultCell) haystack
      (lambda ([hs : (Ref (Slice u8 hn))] [hn : u64])
        (sql-with-text #:types (SqlResultCell) needle
          (lambda ([ns : (Ref (Slice u8 nn))] [nn : u64])
            (let ([p (slice-instr hs hn ns nn)])
              (if (or both-blob (<= p 1))
                  (integer p)
                  (let ([q (zext u64 (- p 1))])
                    (integer (if (< q hn) (zext i64 (slice-utf8-pos hs hn q)) p)))))))))))

(define-fn (typeof-cell [v : (Ref SqlResultCell)]) -> SqlResultCell
  (switch (field v tag)
    [SQLITE_INTEGER (take-bytes SQLITE_TEXT (bytes-lit "integer"))]
    [SQLITE_FLOAT   (take-bytes SQLITE_TEXT (bytes-lit "real"))]
    [SQLITE_TEXT    (take-bytes SQLITE_TEXT (bytes-lit "text"))]
    [SQLITE_BLOB    (take-bytes SQLITE_TEXT (bytes-lit "blob"))]
    [else           (take-bytes SQLITE_TEXT (bytes-lit "null"))]))

(define-fn (absolute! [x : (Ref SqlResultCell)] [out : (Mut SqlResultCell)]) -> i32
  (cond
    [(= (field x tag) SQLITE_NULL) (give! out (sql-null-cell))]
    [(= (field x tag) SQLITE_INTEGER)
     (let ([i (field x i)])
       (if (= i -9223372036854775808) OVERFLOW
           (give! out (integer (if (< i 0) (- 0 i) i)))))]
    [else (let ([f (sql-cell-real x)])
            (give! out (real (if (f< f 0.0) (fneg f) f))))]))

(define-fn (sql-rounded [x : (Ref SqlResultCell)] [digits : (Ref SqlResultCell)] [has : bool])
  -> SqlResultCell
  (if (or (= (field x tag) SQLITE_NULL) (and has (= (field digits tag) SQLITE_NULL)))
      (sql-null-cell)
      (real (decimal-round (sql-cell-real x) (if has (sql-cell-integer digits) 0)))))

(define-fn (substring [v : (Ref SqlResultCell)] [start : i64] [size : i64] [has : bool])
  -> SqlResultCell
  (let ([text (!= (field v tag) SQLITE_BLOB)])
    (sql-with-text #:types (SqlResultCell) v
      (lambda ([s : (Ref (Slice u8 n))] [n : u64])
        (var [len : u64 0])
        (let* ([off (sql-substr-span! s n text start size has len)]
               [count (min len (- n off))])
          (let-view ([part (sub-slice s off count)])
            (sql-result-copy (if text SQLITE_TEXT SQLITE_BLOB) 0 part count)))))))

(define-fn (replace-text! [x : (Ref SqlResultCell)] [y : (Ref SqlResultCell)] [z : (Ref SqlResultCell)]
                          [limit : u64] [out : (Mut SqlResultCell)]) -> i32
  (when (or (= (field x tag) SQLITE_NULL) (= (field y tag) SQLITE_NULL) (= (field z tag) SQLITE_NULL))
    (return (give! out (sql-null-cell))))
  (let ([buf (bytes-empty)])
    (let ([ok
           (sql-with-text #:types (bool) x
             (lambda ([s : (Ref (Slice u8 n))] [n : u64])
               (sql-with-text #:types (bool) y
                 (lambda ([p : (Ref (Slice u8 m))] [m : u64])
                   (sql-with-text #:types (bool) z
                     (lambda ([r : (Ref (Slice u8 k))] [k : u64])
                       (slice-replace! buf limit s n p m r k)))))))])
      (if ok (give! out (take-bytes SQLITE_TEXT buf)) TOO_BIG))))

(define-fn (append-text! [buf : (Mut Bytes)] [v : (Ref SqlResultCell)] [limit : u64]) -> bool
  (sql-with-text #:types (bool) v
    (lambda ([s : (Ref (Slice u8 n))] [n : u64])
      (and (<= n limit) (<= (bytes-len buf) (- limit n))
           (begin (bytes-append-slice! buf s n) #t)))))

(define-fn (concat! [args : (Ref (Slice SqlResultCell n))] [n : u64] [separate : bool]
                    [limit : u64] [out : (Mut SqlResultCell)]) -> i32
  (when (and separate (or (= n 0) (let-view ([v (slice-at args 0)]) (= (field v tag) SQLITE_NULL))))
    (return (give! out (sql-null-cell))))
  (let ([buf (bytes-empty)])
    (var [first : bool #t])
    (for-index ([i n])
      (unless (or (and separate (= i 0)) (let-view ([v (slice-at args i)]) (= (field v tag) SQLITE_NULL)))
        (when (and separate (not first) (> n 0)
                   (not (let-view ([sep (slice-at args 0)]) (append-text! buf sep limit))))
          (return TOO_BIG))
        (unless (let-view ([v (slice-at args i)]) (append-text! buf v limit))
          (return TOO_BIG))
        (set! first #f)))
    (give! out (take-bytes SQLITE_TEXT buf))))

;; Unlike a parameter in expanded SQL, a REAL here keeps the digits it needs.
(define-fn (quote-cell [v : (Ref SqlResultCell)]) -> SqlResultCell
  (when (= (field v tag) SQLITE_FLOAT)
    (return (take-bytes SQLITE_TEXT (bytes-from-f64-quoted-text (field v f)))))
  (let ([buf (bytes-empty)])
    (let-view ([(s n) (sql-cell-bytes v)])
      (sql-append-value! buf #t (field v tag) (field v i) (field v f) s n))
    (take-bytes SQLITE_TEXT buf)))

(define-fn (characters [args : (Ref (Slice SqlResultCell n))] [n : u64]) -> SqlResultCell
  (let ([buf (bytes-with-cap (+ (* n 4) 1))])
    (for-index ([i n])
      (let-view ([v (slice-at args i)])
        (sql-append-codepoint! buf (sql-cell-integer v))))
    (take-bytes SQLITE_TEXT buf)))

(define-effect (ScalarCompare [x : (Ref SqlResultCell)] [y : (Ref SqlResultCell)] [coll : u8])
  -> i32 #:call)

(define-fn (compare-cells [a : (Ref SqlResultCell)] [b : (Ref SqlResultCell)] [coll : u8]) -> i32
  #:effects (ScalarCompare)
  (if (and (> coll 2) (= (field a tag) SQLITE_TEXT) (= (field b tag) SQLITE_TEXT))
      (perform ScalarCompare a b coll)
      (let-view ([(x n) (sql-cell-bytes a)] [(y m) (sql-cell-bytes b)])
        (sql-cmp-fields (field a tag) (field a i) (field a f) x n
                        (field b tag) (field b i) (field b f) y m coll))))

;; SQLite picks the last minimum and the first maximum for equal keys.
;; The result retains its original storage class, even for INT/REAL ties.
(define-fn (extremum! [args : (Ref (Slice SqlResultCell n))] [n : u64] [coll : u8]
                      [maximum : bool] [out : (Mut SqlResultCell)]) -> i32
  #:requires (> n 0)
  #:effects (ScalarCompare)
  (loop ([i : u64 0] [best : u64 0]) #:invariant (< best n)
    (cond
      [(>= i n) (trunc i32 (+ best 1))]
      [(let-view ([v (slice-at args i)]) (= (field v tag) SQLITE_NULL)) (give! out (sql-null-cell))]
      [else
       (let ([replace (and (> i 0)
                           (let-view ([x (slice-at args best)] [y (slice-at args i)])
                             (= maximum (< (compare-cells x y coll) 0))))])
         (recur (+! i 1) (if replace i best)))])))

(define-fn (named! [name : (Ref CString)] [args : (Ref (Slice SqlResultCell n))] [n : u64]
                   [limit : u64] [out : (Mut SqlResultCell)]) -> i32
  (let-view ([(p size) (cstring-view name)])
    (slice-match-ci p size
      ["concat" (concat! args n #f limit out)]
      ["concat_ws" (if (> n 0) (concat! args n #t limit out) UNKNOWN)]
      ["quote" (if (= n 1) (let-view ([x (slice-at args 0)]) (give! out (quote-cell x))) UNKNOWN)]
      ["zeroblob"
       (if (= n 1)
           (let* ([m (let-view ([x (slice-at args 0)]) (sql-cell-integer x))]
                  [len : u64 (if (> m 0) (zext u64 m) 0)])
             (if (> len limit) TOO_BIG (give! out (sql-result-zeros len))))
           UNKNOWN)]
      ["glob"
       (if (= n 2)
           (let-view ([pat (slice-at args 0)] [v (slice-at args 1)])
             (let ([r (sql-match v pat pat #f #t #f)])
               (give! out (if (< r 0) (sql-null-cell) (integer (sext i64 r))))))
           WRONG_GLOB)]
      ["if" (if (= n 3) (give! out (sql-standard (FN_IIF) args n)) UNKNOWN)]
      [else UNKNOWN])))

;; Zero-copy fast paths for 0/1/2/3-arg hot scalar builtins on borrowed operands.
;; Returns 0 on owned output, -1/-2 on overflow/toobig, or -5 (`FALLBACK`) to use `sql-builtin!`.
(define-fn (sql-builtin-0! [id : u32] [out : (Mut SqlResultCell)]) -> i32
  (if (= id (FN_RANDOM))
      (give! out (take-value (call-sql-fn-0-os id)))
      FALLBACK))

(define-fn (sql-concat-2! [a0 : (Ref SqlResultCell)] [a1 : (Ref SqlResultCell)]
                          [limit : u64] [out : (Mut SqlResultCell)]) -> i32
  (let ([buf (bytes-empty)])
    (when (!= (field a0 tag) SQLITE_NULL)
      (unless (append-text! buf a0 limit) (return TOO_BIG)))
    (when (!= (field a1 tag) SQLITE_NULL)
      (unless (append-text! buf a1 limit) (return TOO_BIG)))
    (give! out (take-bytes SQLITE_TEXT buf))))

(define-fn (sql-builtin-1! [id : u32] [a0 : (Ref SqlResultCell)]
                           [out : (Mut SqlResultCell)]) -> i32
  (cond
    [(= id (FN_LENGTH))
     (give! out (if (= (field a0 tag) SQLITE_NULL) (sql-null-cell) (integer (sql-cell-length a0))))]
    [(= id (FN_ABS)) (absolute! a0 out)]
    [(= id (FN_ROUND)) (give! out (sql-rounded a0 a0 #f))]
    [(= id (FN_TYPEOF)) (give! out (typeof-cell a0))]
    [else FALLBACK]))

(define-fn (sql-builtin-2! [id : u32] [a0 : (Ref SqlResultCell)] [a1 : (Ref SqlResultCell)]
                           [out : (Mut SqlResultCell)]) -> i32
  (cond
    [(= id (FN_ROUND)) (give! out (sql-rounded a0 a1 #t))]
    [(= id (FN_INSTR)) (give! out (instr-cells a0 a1))]
    [(= id (FN_SUBSTR))
     (give! out
       (if (or (= (field a0 tag) SQLITE_NULL) (= (field a1 tag) SQLITE_NULL))
           (sql-null-cell)
           (substring a0 (sql-cell-integer a1) 0 #f)))]
    [else FALLBACK]))

(define-fn (sql-builtin-3! [id : u32] [a0 : (Ref SqlResultCell)] [a1 : (Ref SqlResultCell)]
                           [a2 : (Ref SqlResultCell)] [limit : u64]
                           [out : (Mut SqlResultCell)]) -> i32
  (cond
    [(= id (FN_SUBSTR))
     (give! out
       (if (or (= (field a0 tag) SQLITE_NULL) (= (field a1 tag) SQLITE_NULL) (= (field a2 tag) SQLITE_NULL))
           (sql-null-cell)
           (substring a0 (sql-cell-integer a1) (sql-cell-integer a2) #t)))]
    [(= id (FN_REPLACE)) (replace-text! a0 a1 a2 limit out)]
    [else FALLBACK]))

(define-fn (sql-builtin! [id : u32] [name : (Ref CString)] [args : (Ref (Slice SqlResultCell n))]
                         [n : u64] [coll : u8] [limit : u64] [out : (Mut SqlResultCell)]) -> i32
  #:effects (ScalarCompare)
  (cond
    [(= id 0) (named! name args n limit out)]
    [(and (= id (FN_LENGTH)) (= n 1))
     (let-view ([v (slice-at args 0)])
       (give! out (if (= (field v tag) SQLITE_NULL) (sql-null-cell) (integer (sql-cell-length v)))))]
    [(and (= id (FN_ABS)) (= n 1)) (let-view ([v (slice-at args 0)]) (absolute! v out))]
    [(and (= id (FN_TYPEOF)) (= n 1)) (let-view ([v (slice-at args 0)]) (give! out (typeof-cell v)))]
    [(and (= id (FN_INSTR)) (= n 2))
     (let-view ([x (slice-at args 0)] [y (slice-at args 1)])
       (give! out (instr-cells x y)))]
    [(and (= id (FN_ROUND)) (or (= n 1) (= n 2)))
     (let-view ([x (slice-at args 0)] [digits (slice-at args (- n 1))])
       (give! out (sql-rounded x digits (= n 2))))]
    [(and (= id (FN_SUBSTR)) (or (= n 2) (= n 3)))
     (let-view ([x (slice-at args 0)] [y (slice-at args 1)] [z (slice-at args (- n 1))])
       (give! out
         (if (or (= (field x tag) SQLITE_NULL) (= (field y tag) SQLITE_NULL) (= (field z tag) SQLITE_NULL))
             (sql-null-cell)
             (substring x (sql-cell-integer y) (sql-cell-integer z) (= n 3)))))]
    [(and (= id (FN_REPLACE)) (= n 3))
     (let-view ([x (slice-at args 0)] [y (slice-at args 1)] [z (slice-at args 2)])
       (replace-text! x y z limit out))]
    [(and (= id (FN_COALESCE)) (>= n 2))
     (loop ([i : u64 0])
       (cond [(>= i n) (give! out (sql-null-cell))]
             [(let-view ([v (slice-at args i)]) (!= (field v tag) SQLITE_NULL)) (trunc i32 (+ i 1))]
             [else (recur (+! i 1))]))]
    [(and (= id (FN_NULLIF)) (= n 2))
     (let-view ([x (slice-at args 0)] [y (slice-at args 1)])
       (if (or (= (field x tag) SQLITE_NULL) (= (compare-cells x y coll) 0))
           (give! out (sql-null-cell)) 1))]
    [(and (or (= id (FN_MIN)) (= id (FN_MAX))) (>= n 2))
     (extremum! args n coll (= id (FN_MAX)) out)]
    [(and (= id (FN_CHAR)) (> n 0)) (give! out (characters args n))]
    [(<= n 3) (give! out (sql-standard id args n))]
    [else UNKNOWN]))
