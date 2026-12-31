#lang bedrock

;; Owned buffers for SQL formatting and expansion.
;; The C text convention keeps a trailing NUL outside the logical length.
(require bedrock/std/vec "../common/sql-cell.rkt"
         "../common/bytes.rkt" "../grammar/sql-lexer-safe.rkt" "../grammar/sql-parser-ast.rkt" "../runtime/volcano-expr.rkt")
(provide sql-terminate! sql-append-text! sql-append-escaped! sql-append-value!
         sql-expand!)

(define-fn (sql-terminate! [b : (Mut Bytes)]) -> Unit
  (let ([n (bytes-len b)])
    (bytes-push! b 0)
    (bytes-truncate! b n)))

(define-fn (sql-append-text! [b : (Mut Bytes)] [s : (Ref (Slice u8 n))] [n : u64]) -> Unit
  (let ([off (bytes-append-slice-nul! b s n)])
    (bytes-truncate! b (+ off n))))

(define-fn (sql-append-escaped! [b : (Mut Bytes)] [s : (Ref (Slice u8 n))] [n : u64]
                               [q : u8] [wrap : bool]) -> Unit
  (when wrap (bytes-push! b q))
  (for-index ([i n])
    (let ([c (slice-ref s i)])
      (when (= q c) (bytes-push! b q))
      (bytes-push! b c)))
  (when wrap (bytes-push! b q))
  (sql-terminate! b))

(define-fn (append-null! [b : (Mut Bytes)]) -> Unit
  (bytes-push! b 78) (bytes-push! b 85) (bytes-push! b 76) (bytes-push! b 76)
  (sql-terminate! b))

;; Both quote() and expanded SQL emit literals; quote() handles REALs itself.
;; GROUP_CONCAT appends unquoted text with exactly the same numeric conversions.
(define-fn (sql-append-value! [b : (Mut Bytes)] [literal : bool] [tag : i32]
                             [i : i64] [f : f64] [s : (Ref (Slice u8 n))] [n : u64]) -> Unit
  (cond
    [(or (= tag (BV_TAG_INT)) (= tag (BV_TAG_FLOAT)))
     (let* ([off (bytes-len b)]
            [len (if (= tag (BV_TAG_INT))
                     (bytes-append-i64-text-nul! b i)
                     (bytes-append-real-text-nul! b f #t))])
       (bytes-truncate! b (+ off len)))]
    [(and (= tag (BV_TAG_TEXT)) literal) (sql-append-escaped! b s n 39 #t)]
    [(and (= tag (BV_TAG_BLOB)) literal)
     (bytes-push! b 88) (bytes-push! b 39)
     (for-index ([j n])
       (let ([c (slice-ref s j)])
         (bytes-push! b (hex-digit (shr c 4)))
         (bytes-push! b (hex-digit (bitand c 15)))))
     (bytes-push! b 39)
     (sql-terminate! b)]
    [(or (= tag (BV_TAG_TEXT)) (= tag (BV_TAG_BLOB))) (sql-append-text! b s n)]
    [literal (append-null! b)]
    [else (void)]))

(define-fn (append-param! [out : (Mut Bytes)] [xs : (Ref (Slice SqlResultCell count))] [count : u64]
                          [idx : i32] [limit : u64]) -> bool
  (let ([slot (- (zext u64 idx) 1)])
    (if (or (<= idx 0) (>= slot count))
        (begin (append-null! out) (<= (bytes-len out) limit))
        (let-view ([v (slice-at xs slot)])
          (let-view ([(s n) (sql-cell-bytes v)])
            ;; SQL text literals stop at the first NUL. Blobs use
            ;; every byte, including embedded zeros.
            (let* ([tag (field v tag)]
                   [len (if (= tag SQLITE_TEXT) (slice-find-byte s n 0 0) n)]
                   [left (- limit (min limit (bytes-len out)))])
              (and (if (= tag SQLITE_BLOB) (<= len (/ left 2)) (<= len left))
                   (let-view ([part (sub-slice s 0 len)])
                     (sql-append-value! out #t tag (field v i) (field v f) part len)
                     (<= (bytes-len out) limit)))))))))

;; Reuse the lexer's parameter numbering, including gaps, repeated names
;; and quoted literals. No parser state or slot pointer escapes this call.
(define-fn (sql-expand! [sql : (Ref (Slice u8 n))] [n : u64]
                        [args : (Ref (Slice SqlResultCell count))] [count : u64]
                        [limit : u64] [out : (Mut Bytes)]) -> bool
  (let ([params (sql-ast-arena-new)] [tok (safe-tok-empty)] [scratch (bytes-empty)])
    (var [pos : u64 0])
    (loop ([start : u64 0]) #:invariant (<= start n)
      (let ([before pos])
        (bytes-clear! scratch)
        (sql-safe-lex-next! sql n pos scratch tok)
        (let ([k (field tok kind)] [off (field tok start-off)] [next pos]
              [left (- limit (min limit (bytes-len out)))])
          (cond
            [(or (= k TOK_EOF) (<= pos before))
             (and (<= (- n start) left)
                  (let-view ([rest (sub-slice sql start (- n start))])
                    (sql-append-text! out rest (- n start))
                    #t))]
            [(and (= k TOK_PARAM) (<= start off) (<= off n) (<= next n))
             (if (> (- off start) left) #f
                 (begin
                   (let-view ([prefix (sub-slice sql start (- off start))])
                     (bytes-append-slice! out prefix (- off start)))
                   (let ([idx (sp-register-param! sql n params (span-from-tok tok))])
                     (if (append-param! out args count idx limit) (recur next) #f))))]
            [else (recur start)]))))))
