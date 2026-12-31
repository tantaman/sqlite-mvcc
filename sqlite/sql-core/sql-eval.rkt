#lang bedrock

;; The scalar interpreter borrows input cells for one operation. Numeric
;; results contain no borrowed bytes, even for a text or blob operand.
(require bedrock/std/vec "../common/decimal.rkt" "../grammar/sql-parser-ast.rkt" "../grammar/sql-lexer-safe.rkt"
         "../runtime/volcano-expr.rkt" (only-in "sql-compile.rkt" sql-binary-op)
         (only-in "sql-results.rkt" SqlResultCell sql-null-cell sql-result-buffer sql-result-copy
                  sql-cell-bytes sql-number-cell)
         (only-in "../common/sql-text.rkt" sql-like? slice-utf8-count)
         (only-in "sql-scalar.rkt" sql-glob-nul?))

(provide sql-cell-integer sql-cell-real sql-truthy?
         sql-unary sql-arithmetic sql-cast sql-with-text sql-cell-length
         sql-match sql-concat! sql-logical)

(define-fn (sql-cell-integer [v : (Ref SqlResultCell)]) -> i64
  (let ([t (field v tag)])
    (cond [(= t SQLITE_INTEGER) (field v i)]
          [(= t SQLITE_FLOAT) (decimal-f64-to-i64 (field v f))]
          [(or (= t SQLITE_TEXT) (= t SQLITE_BLOB))
           (let-view ([(s n) (sql-cell-bytes v)]) (decimal-parse-int s n))]
          [else 0])))

(define-fn (sql-cell-real [v : (Ref SqlResultCell)]) -> f64
  (let ([t (field v tag)])
    (cond [(= t SQLITE_INTEGER) (i64->f64 (field v i))]
          [(= t SQLITE_FLOAT) (field v f)]
          [(or (= t SQLITE_TEXT) (= t SQLITE_BLOB))
           (let-view ([(s n) (sql-cell-bytes v)]) (decimal-parse-real s n))]
          [else 0.0])))

(define-fn (sql-truthy? [v : (Ref SqlResultCell)]) -> bool
  (if (= (field v tag) SQLITE_INTEGER) (!= (field v i) 0) (f!= (sql-cell-real v) 0.0)))

(define-fn (real-arithmetic? [v : (Ref SqlResultCell)]) -> bool
  (let ([t (field v tag)])
    (or (= t SQLITE_FLOAT)
        (and (or (= t SQLITE_TEXT) (= t SQLITE_BLOB))
             (let-view ([(s n) (sql-cell-bytes v)]) (decimal-float-arith? s n))))))

;; Existing numeric values retain their type for NUMERIC. A text or blob
;; prefix uses all 64 bits for integers, including when followed by a suffix.
(define-fn (sql-cast-number [aff : u8] [v : (Ref SqlResultCell)]) -> SqlResultCell
  (sql-number-cell
    (cond [(= (field v tag) SQLITE_NULL) (bv-cell-null)]
          [(= aff AFF_INTEGER) (bv-cell-int (sql-cell-integer v))]
          [(or (= aff AFF_REAL) (= (field v tag) SQLITE_FLOAT)) (bv-cell-real (sql-cell-real v))]
          [(real-arithmetic? v) (bv-cast-real-prefix (sql-cell-real v))]
          [else (bv-cell-int (sql-cell-integer v))])))

;; Unary plus is the identity, including subtype and storage, so the
;; interpreter simply keeps its argument for that case.
(define-fn (sql-unary [op : i32] [v : (Ref SqlResultCell)]) -> SqlResultCell
  (sql-number-cell
    (cond [(= (field v tag) SQLITE_NULL) (bv-cell-null)]
          [(= op TOK_NOT) (bv-cell-int (if (sql-truthy? v) 0 1))]
          [(= op TOK_BITNOT) (bv-cell-int (bitnot (sql-cell-integer v)))]
          [(= op TOK_MINUS)
           (if (real-arithmetic? v) (bv-cell-real (f- 0.0 (sql-cell-real v)))
               (bv-negate-int (sql-cell-integer v)))]
          [else (bv-cell-null)])))

(define-fn (sql-arithmetic [token : i32] [a : (Ref SqlResultCell)] [b : (Ref SqlResultCell)])
  -> SqlResultCell
  (let ([op (sql-binary-op token)])
    (sql-number-cell
      (cond
        [(or (= (field a tag) SQLITE_NULL) (= (field b tag) SQLITE_NULL)) (bv-cell-null)]
        [(and (>= op (BVOP_BITAND)) (<= op (BVOP_RSHIFT)))
         (bv-bitwise op (sql-cell-integer a) (sql-cell-integer b))]
        [(or (< op (BVOP_ADD)) (> op (BVOP_REM))) (bv-cell-null)]
        [(or (real-arithmetic? a) (real-arithmetic? b))
         ;; Remainder truncates each operand before the operation. Going
         ;; through binary64 first would round large integer operands.
         (if (= op (BVOP_REM))
             (bv-real-remainder (sql-cell-integer a) (sql-cell-integer b))
             (bv-real-arithmetic op (sql-cell-real a) (sql-cell-real b)))]
        [else (bv-int-arithmetic op (sql-cell-integer a) (sql-cell-integer b))]))))

;; Text and blobs already have bytes. Format numbers in a fixed local
;; buffer. The continuation may use either view only during the call.
(define-fn (sql-with-text #:forall (R) [v : (Ref SqlResultCell)]
                          [use : (Fn ([s : (Ref (Slice u8 n))] [n : u64]) -> R)]) -> R
  (let ([t (field v tag)])
    (if (or (= t SQLITE_INTEGER) (= t SQLITE_FLOAT))
        (let* ([buf (array-repeat (trunc u8 0) 64)]
               [size (let-view #:mut ([dst (array-slice buf)])
                       (if (= t SQLITE_INTEGER) (decimal-format-int! (field v i) dst 64)
                           (decimal-format-real! (field v f) dst 64 #t)))]
               [n (min size 64)])
          (let-view ([all (array-slice buf)] [s (sub-slice all 0 n)]) (use s n)))
        (let-view ([(s n) (sql-cell-bytes v)]) (use s n)))))

(define-fn (sql-cast [aff : u8] [v : (Ref SqlResultCell)]) -> SqlResultCell
  (cond [(= (field v tag) SQLITE_NULL) (sql-null-cell)]
        [(or (= aff AFF_TEXT) (= aff AFF_BLOB))
         (sql-with-text #:types (SqlResultCell) v
           (lambda ([s : (Ref (Slice u8 n))] [n : u64])
             (sql-result-copy (if (= aff AFF_TEXT) SQLITE_TEXT SQLITE_BLOB) 0 s n)))]
        [else (sql-cast-number aff v)]))

(define-fn (sql-cell-length [v : (Ref SqlResultCell)]) -> i64
  (sql-with-text #:types (i64) v
    (lambda ([s : (Ref (Slice u8 n))] [n : u64])
      (sext i64 (if (= (field v tag) SQLITE_TEXT) (slice-utf8-count s n 0 n) n)))))

(define-fn (sql-concat! [a : (Ref SqlResultCell)] [b : (Ref SqlResultCell)]
                        [limit : u64] [out : (Mut SqlResultCell)]) -> bool
  (when (or (= (field a tag) SQLITE_NULL) (= (field b tag) SQLITE_NULL))
    (mut-set! out (sql-null-cell))
    (return #t))
  (sql-with-text #:types (bool) a
    (lambda ([x : (Ref (Slice u8 n))] [n : u64])
      (sql-with-text #:types (bool) b
        (lambda ([y : (Ref (Slice u8 m))] [m : u64])
          (and (<= n limit) (<= m (- limit n))
               (let ([buf (vec-with-cap #:types (u8) (+ (+ n m) 1))])
                 (vec-append-slice-u8! buf x n)
                 (vec-append-slice-u8! buf y m)
                 (mut-set! out (sql-result-buffer SQLITE_TEXT 0 buf))
                 #t)))))))

;; An optional escape has to be checked even for a NULL subject.
;; -2 signals a malformed escape, -1 is SQL NULL.
(define-fn (sql-match [s : (Ref SqlResultCell)] [p : (Ref SqlResultCell)]
                      [escape : (Ref SqlResultCell)] [has-escape : bool]
                      [glob : bool] [negated : bool]) -> i32
  (when (and has-escape (= (field escape tag) SQLITE_NULL)) (return -1))
  (let ([esc : i32
         (if has-escape
             (sql-with-text #:types (i32) escape
               (lambda ([z : (Ref (Slice u8 size))] [size : u64])
                 (if (= size 1) (zext i32 (slice-ref z 0)) -2)))
             -1)])
    (when (= esc -2) (return -2))
    (when (or (= (field s tag) SQLITE_NULL) (= (field p tag) SQLITE_NULL)) (return -1))
    (sql-with-text #:types (i32) s
      (lambda ([x : (Ref (Slice u8 n))] [n : u64])
        (sql-with-text #:types (i32) p
          (lambda ([y : (Ref (Slice u8 m))] [m : u64])
            (let ([ok (if glob (sql-glob-nul? x n y m) (sql-like? x n y m esc))])
              (if (!= ok negated) 1 0))))))))

;; Evaluate AND/OR left to right. A decisive operand settles the result
;; even if the other operand is NULL. -1 is SQL NULL, -2 asks for the RHS.
(define-fn (sql-logical [disjunction : bool] [last : bool] [left-null : bool]
                        [v : (Ref SqlResultCell)]) -> i32
  (let ([null? (= (field v tag) SQLITE_NULL)])
    (cond [(and (not null?) (= (sql-truthy? v) disjunction)) (if disjunction 1 0)]
          [(not last) -2]
          [(or left-null null?) -1]
          [else (if disjunction 0 1)])))
