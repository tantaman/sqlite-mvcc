#lang bedrock

;; Small integer-only programs for prepared UPDATE and INSERT SELECT.
;; Instructions contain column numbers, literals or 1-based binding slots.
;; No address from a prepared statement survives in the program.
(require "../grammar/sql-lexer-safe.rkt" "../sql-core/sql-scalar.rkt" "../common/bytes.rkt" "../storage/mvcc.rkt"
         (only-in "../format/repl-format.rkt" REPL_OP_UPDATE)
         "../runtime/volcano-expr.rkt" "../sql-rows/sql-write-record.rkt")

(provide SqlWriteExpr sql-write-expr-empty sql-write-op! sql-write-test sql-write-test-buf
         sql-write-update! sql-write-update-buf!)

(define-struct WriteStep #:layout c
  [op : i32] [source : i32] [value : i64])

(define-struct SqlWriteExpr #:layout c
  [count : u64] [depth : u64] [steps : (Array WriteStep 11)])

(define-fn (sql-write-expr-empty) -> SqlWriteExpr
  (SqlWriteExpr 0 0 (array-repeat (WriteStep 0 0 0) 11)))

;; The AST walker emits operands before operators. An unsupported term or
;; a program longer than eleven instructions selects the general evaluator.
(define-fn (sql-write-op! [p : (Mut SqlWriteExpr)] [op : i32]
                          [source : i32] [value : i64]) -> bool
  (let ([i (field p count)] [d (field p depth)])
    (when (or (>= i 11) (> d i)) (return #f))
    (cond
      [(= op TOK_IDENT)
       (when (or (< source 0) (>= source 64)) (return #f))
       (set-field! p depth (+! d 1))]
      [(or (= op TOK_INT) (and (= op TOK_PARAM) (> source 0)))
       (set-field! p depth (+! d 1))]
      [(and (>= d 2)
            (or (= op TOK_PLUS) (= op TOK_MINUS) (= op TOK_STAR)
                (= op TOK_SLASH) (= op TOK_PERCENT) (= op TOK_BITAND)
                (= op TOK_BITOR) (= op TOK_EQ) (= op TOK_NE)
                (= op TOK_LT) (= op TOK_LE) (= op TOK_GT) (= op TOK_GE)))
       (set-field! p depth (-! d 1))]
      [else (return #f)])
    (array-set! (field p steps) i (WriteStep op source value))
    (set-field! p count (+! i 1))
    #t))

;; Integer overflow and a zero divisor need SQL's REAL or NULL fallback.
;; A physically missing column may have an ALTER default which the ordinary
;; row decoder applies, so leave that case to the same fallback.
(define-fn (eval! [p : (Ref SqlWriteExpr)] [cells : (Ref (Slice BvCell cols))]
                  [cols : u64] [out : (Mut i64)]) -> bool
  (let ([n (field p count)] [stack (array-repeat (zext i64 0) 11)])
    (when (or (> n 11) (!= (field p depth) 1)) (return #f))
    (loop ([i : u64 0] [d : u64 0]) #:invariant (and (<= d i) (<= i n))
      (cond
        [(= i n)
         (when (!= d 1) (return #f))
         (mut-set! out (array-ref stack 0))
         #t]
        [else
         (let* ([step (array-ref (field p steps) i)] [op (field step op)])
           (cond
             [(= op TOK_IDENT)
              (let ([c (zext u64 (field step source))])
                (when (>= c cols) (return #f))
                (let ([v (slice-ref cells c)])
                  (when (!= (field v tag) (BV_TAG_INT)) (return #f))
                  (array-set! stack d (field v ival))
                  (recur (+! i 1) (+! d 1))))]
             [(or (= op TOK_INT) (= op TOK_PARAM))
              (array-set! stack d (field step value))
              (recur (+! i 1) (+! d 1))]
             [else
              (when (< d 2) (return #f))
              (let ([a (array-ref stack (-! d 2))] [b (array-ref stack (-! d 1))])
                (var [v : i64 0])
                (unless (sql-integer-op! op a b v) (return #f))
                (array-set! stack (-! d 2) v)
                (recur (+! i 1) (-! d 1)))]))]))))

;; Read the complete physical prefix, including fields the expression
;; does not mention. This keeps malformed records observable during a
;; filtering scan and validates the offset of every possible field edit.
(define-fn (decode! [rec : (Ref (Slice u8 n))] [n : u64] [rowid : i64]
                    [pk : i32] [cols : u64] [info : (Mut RecordInfo)]
                    [cells : (Mut (Array BvCell 64))]) -> bool
  #:inline always
  (when (> cols 64) (return #f))
  (let ([scratch (bytes-empty)])
    (let-view #:mut ([all (array-slice cells)])
      (let-view #:mut ([row (sub-slice all 0 cols)])
        (<= (bv-decode-record! rec n rowid pk #xffffffffffffffff 0 #f scratch row cols info)
            cols)))))

;; 0 delegates evaluation, 1 accepts the row and 2 skips it.
(define-fn (sql-write-test-buf [p : (Ref SqlWriteExpr)] [rec : (Ref (Slice u8 n))] [n : u64]
                               [rowid : i64] [pk : i32] [cols : u64]
                               [cells : (Mut (Slice BvCell cap))] [cap : u64]) -> i32
  (when (or (> cols 64) (> cols cap)) (return 0))
  (let* ([info (RecordInfo -1 -1 0 0 0)] [scratch (bytes-empty)]
         [end (let-view #:mut ([row (sub-slice cells 0 cols)])
                (bv-decode-record! rec n rowid pk #xffffffffffffffff 0 #f scratch row cols info))])
    (when (> end cols) (return 0))
    (when (< end cols)
      (let ([pk-col (if (>= pk 0) (zext u64 pk) cols)])
        (loop ([i : u64 end]) #:invariant (<= i cols)
          (when (< i cols)
            (unless (= i pk-col) (slice-set! cells i (bv-cell-null)))
            (recur (+! i 1))))))
    (var [v : i64 0])
    (let-view ([row (sub-slice cells 0 cols)])
      (if (eval! p row cols v) (if (= v 0) 2 1) 0))))

(define-fn (sql-write-test [p : (Ref SqlWriteExpr)] [rec : (Ref (Slice u8 n))] [n : u64]
                          [rowid : i64] [pk : i32] [cols : u64]) -> i32
  (let ([cells (array-repeat (bv-cell-null) 64)])
    (let-view #:mut ([all (array-slice cells)])
      (sql-write-test-buf p rec n rowid pk cols all 64))))

;; 1 delegates the entire update before any mutation. The remaining
;; results have the same meaning as write-int-field! (0, -1 or -2).
(define-fn (sql-write-update-buf! [tx : (Mut TxState)] [tid : u32] [rowid : i64]
                                  [rec : (Ref (Slice u8 n))] [n : u64]
                                  [pk : i32] [cols : u64] [c : u64]
                                  [p : (Ref SqlWriteExpr)] [private? : bool]
                                  [cells : (Mut (Slice BvCell cap))] [cap : u64]) -> i32
  (when (or (= n 0) (> n #xffffffff) (> cols 64) (> cols cap) (>= c cols) (= c (zext u64 pk)))
    (return 1))
  (let* ([info (RecordInfo (trunc i32 c) -1 0 0 0)]
         [scratch (bytes-empty)]
         [end (let-view #:mut ([row (sub-slice cells 0 cols)])
                (bv-decode-record! rec n rowid pk #xffffffffffffffff 0 #f scratch row cols info))])
    (when (> end cols) (return 1))
    (when (< end cols)
      (let ([pk-col (if (>= pk 0) (zext u64 pk) cols)])
        (loop ([i : u64 end]) #:invariant (<= i cols)
          (when (< i cols)
            (unless (= i pk-col) (slice-set! cells i (bv-cell-null)))
            (recur (+! i 1))))))
    (var [v : i64 0])
    (unless (let-view ([row (sub-slice cells 0 cols)]) (eval! p row cols v)) (return 1))
    (let ([old (slice-ref cells c)] [header (zext u64 (slice-ref rec 0))]
          [stored (field info stored)] [pos (field info type-pos)])
      (cond
        ;; The first write to a snapshot record still has to register a
        ;; conflict. Only a repeated identical write to our own log can skip.
        [(and private? (not (field tx read-only)) (= (field old tag) (BV_TAG_INT))
              (= (field old ival) v)) 0]
        [(and (= stored (trunc i32 cols)) (< header 128)
              (< pos n) (< (slice-ref rec pos) 128))
         (let ([rc (write-int-field! tx tid rowid rec n pos (field info body-pos) (field info prior) v)])
           (when (= rc 0)
             (let ([empty (bytes-empty)])
               (tx-tag-last-write! tx (REPL_OP_UPDATE) empty)))
           rc)]
        [(and (= stored (trunc i32 c)) (= (+ c 1) cols) (< header 127))
         (let ([rc (write-int-field! tx tid rowid rec n header n 0 v)])
           (when (= rc 0)
             (let ([empty (bytes-empty)])
               (tx-tag-last-write! tx (REPL_OP_UPDATE) empty)))
           rc)]
        [else 1]))))

(define-fn (sql-write-update! [tx : (Mut TxState)] [tid : u32] [rowid : i64]
                              [rec : (Ref (Slice u8 n))] [n : u64]
                              [pk : i32] [cols : u64] [c : u64]
                              [p : (Ref SqlWriteExpr)] [private? : bool]) -> i32
  (let ([cells (array-repeat (bv-cell-null) 64)])
    (let-view #:mut ([all (array-slice cells)])
      (sql-write-update-buf! tx tid rowid rec n pk cols c p private? all 64))))
