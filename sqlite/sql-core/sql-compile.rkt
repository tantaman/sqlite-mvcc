#lang bedrock

;; Compile resolved expressions for the streaming VM. The adapter walks
;; the connection's AST in prefix order. It resolves parameter values,
;; functions and column bindings while the catalog and statement are live.
;; No statement, value, or catalog pointer is retained by this compiler.
(require bedrock/std/vec "../common/bytes.rkt" "../grammar/sql-lexer-safe.rkt"
         "../grammar/sql-parser-ast.rkt" "../runtime/volcano-expr.rkt"
         (only-in "../runtime/sql-rows.rkt" SqlKeys) (only-in "sql-in.rkt" SqlMembers))

(provide SqlExprTerm SqlCompiler sql-compiler-new sql-term! sql-literal! sql-set!
         sql-compile! sql-take-program! sql-direct-column! sql-binary-op)

;; op is a token, scalar function id, column source (0 or 1), or literal
;; tag. arg is an argument count, column index (-1 for rowid), or literal
;; index. CASE has an optional base, comparison descriptors for simple
;; WHENs, and an optional ELSE. BETWEEN carries two comparisons. A set
;; keeps its flags in `rhs`, and arg is the literal that counts its members.
(define-struct SqlExprTerm #:layout c
  [kind : i32] [op : i32] [arg : i32]
  [negated : bool] [has-base : bool] [has-else : bool] [direct : bool]
  [lhs : u8] [rhs : u8] [coll : u8] [high : u8] [high-coll : u8]
  [ival : i64])

(define-struct SqlCompiler #:layout c
  [terms : (Vec SqlExprTerm)] [pos : u64]
  [program : BvExprProg]
  [columns : u64] [rowid : bool] [second : bool])

(define-fn (sql-compiler-new) -> SqlCompiler
  (SqlCompiler (vec-new #:types (SqlExprTerm)) 0
               (bv-expr-prog-empty) 0 #f #f))

(define-fn (sql-term! [c : (Mut SqlCompiler)] [term : SqlExprTerm]) -> bool
  ;; Only the literal writer can supply an index into the literal pool.
  (when (= (field term kind) EXPR_LIT) (return #f))
  (with-view #:mut ([ts c -> terms]) (vec-push! ts term))
  #t)

(define-fn (literal-count [c : (Ref SqlCompiler)]) -> u64 #:inline always
  (with-view ([ls c -> program lits]) (vec-len ls)))

;; Literals live in the program's own slab (slot 1 during evaluation).
;; In particular a borrowed binding can change as soon as this call ends.
(define-fn (sql-literal! [c : (Mut SqlCompiler)] [tag : i32] [i : i64] [f : f64]
                         [s : (Ref (Slice u8 n))] [n : u64]) -> bool
  (let ([idx (literal-count c)])
    (when (or (>= idx 2147483647) (> n #xffffffff)) (return #f))
    (with-view #:mut ([pr c -> program])
      (with-view #:mut ([ls pr -> lits] [slab pr -> lit-slab])
        (vec-push! ls
          (cond [(= tag (BV_TAG_INT)) (bv-cell-int i)]
                [(= tag (BV_TAG_FLOAT)) (bv-cell-real f)]
                [(= tag (BV_TAG_TEXT)) (bv-cell-text 1 (bytes-append-slice-nul! slab s n) n)]
                [(= tag (BV_TAG_BLOB)) (bv-cell-blob 1 (bytes-append-slice-nul! slab s n) n)]
                [else (bv-cell-null)]))))
    (with-view #:mut ([ts c -> terms])
      (vec-push! ts (SqlExprTerm EXPR_LIT tag (trunc i32 idx) #f #f #f #f 0 0 0 0 0 i)))
    #t))

;; Write a set to the literal pool. The terms of the operand to look up
;; come next.
(define-fn (sql-set! [c : (Mut SqlCompiler)] [m : (Ref SqlMembers)] [negated : bool]
                     [exact : bool]) -> bool
  (let ([at (literal-count c)] [n (with-view ([ks m -> keys cells]) (vec-len ks))]
        [flags (bitor (if negated BV_SET_NEGATED 0)
                      (bitor (if (field m has-null) BV_SET_NULL 0) (if exact BV_SET_EXACT 0)))])
    (when (or (>= (field m coll) 3) (>= at #x40000000) (>= n #x30000000)) (return #f))
    (with-view #:mut ([pr c -> program])
      (with-view #:mut ([ls pr -> lits] [slab pr -> lit-slab])
        (let ([base (bytes-len slab)])
          (vec-push! ls (bv-cell-int (sext i64 n)))
          (with-view ([ks m -> keys cells] [src m -> keys slab])
            (bytes-append! slab src)
            (let-view ([(xs k) (vec-slice ks)])
              (for-index ([i k])
                (let ([x (slice-ref xs i)])
                  (vec-push! ls (BvCell (field x tag) 1 (field x subtype) 0 (field x num)
                                        (+ (field x off) base) (field x len))))))))))
    (with-view #:mut ([ts c -> terms])
      (vec-push! ts (SqlExprTerm EXPR_IN_SUBQ 0 (trunc i32 at) negated #f #f #f
                                 (field m left) flags (field m coll) 0 0 0)))
    #t))

(define-fn (peek [c : (Ref SqlCompiler)] [offset : u64]) -> SqlExprTerm #:inline always
  (let ([i (+ (field c pos) offset)])
    (with-view ([ts c -> terms])
      (vec-with-ref #:types (SqlExprTerm SqlExprTerm) ts i
        (lambda ([x : (Ref SqlExprTerm)]) (deref x))
        (SqlExprTerm -1 0 0 #f #f #f #f 0 0 0 0 0 0)))))

(define-fn (skip! [c : (Mut SqlCompiler)] [n : u64]) -> Unit #:inline always
  (set-field! c pos (+ (field c pos) n)))

(define-fn (pc [c : (Ref SqlCompiler)]) -> i32 #:inline always
  (with-view ([ops c -> program ops]) (trunc i32 (vec-len ops))))

(define-fn (emit! [c : (Mut SqlCompiler)] [op : u8] [a : u8] [b : u8] [d : u8] [imm : i32]) -> Unit
  #:inline always
  (with-view #:mut ([ops c -> program ops])
    (vec-push! ops (BvInstr op a b d imm))))

(define-fn (simple! [c : (Mut SqlCompiler)] [op : u8]) -> Unit #:inline always
  (emit! c op 0 0 0 0))

(define-fn (jump! [c : (Mut SqlCompiler)] [op : u8]) -> i32
  (let ([pos (pc c)]) (simple! c op) pos))

(define-fn (patch! [c : (Mut SqlCompiler)] [at : i32] [to : i32]) -> bool
  (with-view #:mut ([ops c -> program ops])
    (vec-with-mut #:types (BvInstr bool) ops (zext u64 at)
      (lambda ([op : (Mut BvInstr)]) (set-field! op imm to) #t) #f)))

(define-fn (patch-all! [c : (Mut SqlCompiler)] [sites : (Ref (Vec i32))] [to : i32]) -> bool
  (vec-with-slice #:types (i32 bool) sites
    (lambda ([s : (Ref (Slice i32 n))] [n : u64])
      (loop ([i : u64 0]) #:invariant (<= i n)
        (if (>= i n) #t
            (if (patch! c (slice-ref s i) to) (recur (+! i 1)) #f))))))

(define-fn (constant! [c : (Mut SqlCompiler)] [null? : bool] [v : bool]) -> Unit
  (let ([idx (trunc i32 (literal-count c))])
    (with-view #:mut ([ls c -> program lits])
      (vec-push! ls (if null? (bv-cell-null) (bv-cell-int (if v 1 0)))))
    (emit! c (BVOP_LIT) 0 0 0 idx)))

(define-fn (note-column! [c : (Mut SqlCompiler)] [i : i32]) -> Unit
  (cond [(= i -1) (set-field! c rowid #t)]
        [(and (>= i 0) (< i 64))
         (let ([one : u64 1])
           (set-field! c columns (bitor (field c columns) (shl one (zext u64 i)))))]
        [else (set-field! c columns #xffffffffffffffff)]))

(define-fn (emit-column! [c : (Mut SqlCompiler)] [source : i32] [col : i32]) -> bool
  (when (or (< col -1) (< source 0) (> source 1)) (return #f))
  (if (= source 0) (note-column! c col) (set-field! c second #t))
  (if (= col -1)
      (simple! c (if (= source 0) (BVOP_ROWID1) (BVOP_ROWID2)))
      (emit! c (if (= source 0) (BVOP_COL1) (BVOP_COL2)) 0 0 0 col))
  #t)

(define-fn (supported-fn? [id : i32] [argc : i32]) -> bool
  (and (>= argc 0) (<= argc 255)
       (cond
         [(or (and (>= id 1) (<= id 4)) (= id 9) (and (>= id 14) (<= id 17))) (= argc 1)]
         [(or (= id 5) (= id 19)) (or (= argc 2) (= argc 3))]
         [(or (= id 6) (= id 13) (= id 22) (= id 23)) (or (= argc 1) (= argc 2))]
         [(or (= id 8) (= id 11)) (= argc 2)]
         [(or (= id 10) (= id 18) (= id 24)) (>= argc 2)]
         [(= id 12) (= argc 3)]
         [(or (= id 20) (= id 21)) (= argc 0)]
         [else #f])))

(define-fn (sql-binary-op [token : i32]) -> u8
  (cond [(= token TOK_PLUS) (BVOP_ADD)] [(= token TOK_MINUS) (BVOP_SUB)]
        [(= token TOK_STAR) (BVOP_MUL)] [(= token TOK_SLASH) (BVOP_DIV)]
        [(= token TOK_PERCENT) (BVOP_REM)] [(= token TOK_BITAND) (BVOP_BITAND)]
        [(= token TOK_BITOR) (BVOP_BITOR)] [(= token TOK_LSHIFT) (BVOP_LSHIFT)]
        [(= token TOK_RSHIFT) (BVOP_RSHIFT)] [(= token TOK_CONCAT) (BVOP_CONCAT)]
        [(= token TOK_EQ) (BVOP_EQ)] [(= token TOK_NE) (BVOP_NE)]
        [(= token TOK_LT) (BVOP_LT)] [(= token TOK_LE) (BVOP_LE)]
        [(= token TOK_GT) (BVOP_GT)] [(= token TOK_GE) (BVOP_GE)]
        [else 0]))

(define-fn (direct? [t : SqlExprTerm]) -> bool #:inline always
  (and (= (field t kind) EXPR_COL) (= (field t op) 0) (field t direct)
       (>= (field t arg) 0) (< (field t arg) 64)))

(define-fn (int-lit? [t : SqlExprTerm]) -> bool #:inline always
  (and (= (field t kind) EXPR_LIT) (= (field t op) (BV_TAG_INT))))

;; Fold (col % divisor) = expected in either operand order. The compact
;; instruction has only eight bits for each literal index.
(define-fn (fold-mod-eq! [c : (Mut SqlCompiler)]) -> bool
  (let* ([reversed (int-lit? (peek c 0))]
         [start : u64 (if reversed 1 0)] [mod (peek c start)]
         [col (peek c (+ start 1))] [div (peek c (+ start 2))]
         [val (peek c (if reversed 0 3))])
    (unless (and (= (field mod kind) EXPR_BIN) (= (field mod op) TOK_PERCENT)
                 (direct? col) (int-lit? div) (!= (field div ival) 0) (int-lit? val)
                 (< (field div arg) 256) (< (field val arg) 256))
      (return #f))
    (note-column! c (field col arg))
    (emit! c (BVOP_COL1_MOD_EQ_LIT) (trunc u8 (field col arg))
           (trunc u8 (field div arg)) (trunc u8 (field val arg)) 0)
    (skip! c 4)
    #t))

(define-fn (fold-pair! [c : (Mut SqlCompiler)] [t : SqlExprTerm] [op : u8]) -> bool
  (let* ([x (peek c 0)] [y (peek c 1)] [rev (= (field x kind) EXPR_LIT)]
         [col (if rev y x)] [lit (if rev x y)]
         [idx (field col arg)] [ci (trunc u8 idx)] [v (field lit ival)])
    (unless (and (direct? col) (= (field lit kind) EXPR_LIT)) (return #f))
    (cond
      [(and (= op (BVOP_REM)) (not rev) (int-lit? lit) (!= v 0)
            (>= v -2147483648) (<= v 2147483647))
       (emit! c (BVOP_COL1_MOD_LIT) ci 0 0 (trunc i32 v))]
      [(and (= op (BVOP_LIKE)) (not rev) (= (field t arg) 0))
       (emit! c (BVOP_COL1_LIKE_LIT) (if (field t negated) 1 0) 0 ci (field lit arg))]
      [(and (>= op (BVOP_EQ)) (<= op (BVOP_GE)))
       (let* ([cmp (- op (BVOP_EQ))]
              [test (if (and rev (>= cmp 2)) (if (< cmp 4) (+ cmp 2) (- cmp 2)) cmp)]
              [ca (if rev (field t rhs) (field t lhs))]
              [la (if rev (field t lhs) (field t rhs))])
         (emit! c (BVOP_COL1_CMP_LIT) (bitor test (shl (bitand ca 7) 3))
                (bitor (bitand la 7) (shl (field t coll) 3)) ci (field lit arg)))]
      [else (return #f)])
    (note-column! c idx)
    (skip! c 2)
    #t))

(define-fn (compile-in! [c : (Mut SqlCompiler)] [t : SqlExprTerm] [base : i32] [d : i32]) -> bool
  (let ([n (field t arg)] [neg (field t negated)])
    (when (or (< n 0) (not (compile-one! c base d))) (return #f))
    (when (= n 0)
      (simple! c (BVOP_POP))
      (constant! c #f neg)
      (return #t))
    (when (or (>= (field t coll) 3) (>= base 31)) (return #f))
    (let ([start (jump! c (BVOP_IN_START))] [checks (vec-new #:types (i32))])
      (for-index ([_i (zext u64 n)])
        (unless (compile-one! c (+ base 2) d) (return #f))
        (vec-push! checks (pc c))
        (emit! c (BVOP_IN_CHECK) (field t lhs) AFF_NONE (field t coll) 0))
      (emit! c (BVOP_IN_END) (if neg 1 0) 0 0 0)
      (let* ([end (jump! c (BVOP_JMP))] [matched (pc c)])
        (constant! c #f (not neg))
        (let ([to (pc c)])
          (and (patch! c start to) (patch! c end to) (patch-all! c checks matched)))))))

(define-fn (compile-case! [c : (Mut SqlCompiler)] [t : SqlExprTerm] [base : i32] [d : i32]) -> bool
  (let ([n (field t arg)] [test (field t has-base)] [ends (vec-new #:types (i32))])
    (when (or (<= n 0) (and test (not (compile-one! c base d)))) (return #f))
    (for-index ([_i (zext u64 n)])
      (if test
          (let ([cmp (peek c 0)])
            (unless (and (= (field cmp kind) EXPR_BIN) (= (field cmp op) TOK_EQ)
                         (< (field cmp coll) 3)) (return #f))
            (skip! c 1)
            (simple! c (BVOP_DUP))
            (unless (compile-one! c (+ base 2) d) (return #f))
            (emit! c (BVOP_EQ) (field cmp lhs) (field cmp rhs) (field cmp coll) 0))
          (unless (compile-one! c base d) (return #f)))
      (let ([jf (jump! c (BVOP_JMP_IF_FALSE))])
        (when test (simple! c (BVOP_POP)))
        (unless (compile-one! c base d) (return #f))
        (let ([site (jump! c (BVOP_JMP))])
          (vec-push! ends site))
        (let ([next (pc c)]) (unless (patch! c jf next) (return #f)))))
    (when test (simple! c (BVOP_POP)))
    (if (field t has-else)
        (unless (compile-one! c base d) (return #f))
        (constant! c #t #f))
    (let ([end (pc c)]) (patch-all! c ends end))))

(define-fn (compile-binary! [c : (Mut SqlCompiler)] [t : SqlExprTerm] [base : i32] [d : i32]) -> bool
  (let* ([token (field t op)] [op (sql-binary-op token)] [co (field t coll)])
    (when (or (= token TOK_AND) (= token TOK_OR))
      (unless (compile-one! c base d) (return #f))
      (let* ([conj (= token TOK_AND)]
             [sc (jump! c (if conj (BVOP_AND_SC) (BVOP_OR_SC)))])
        (unless (compile-one! c (+ base 1) d) (return #f))
        (simple! c (if conj (BVOP_AND_FIN) (BVOP_OR_FIN)))
        (let ([end (pc c)]) (return (patch! c sc end)))))
    (when (or (= op 0) (>= co 3)) (return #f))
    (when (and (= op (BVOP_EQ)) (= co 0) (fold-mod-eq! c)) (return #t))
    (when (and (or (= op (BVOP_REM)) (>= op (BVOP_EQ))) (fold-pair! c t op)) (return #t))
    (unless (and (compile-one! c base d) (compile-one! c (+ base 1) d)) (return #f))
    (emit! c op (field t lhs) (field t rhs) co 0)
    #t))

;; base counts live stack slots before this subtree. A failed compilation
;; leaves the plan buffer untouched so the caller can use the general engine.
(define-fn (compile-one! [c : (Mut SqlCompiler)] [base : i32] [depth : i32]) -> bool
  (when (or (>= base 32) (> depth 96)) (return #f))
  (let* ([t (peek c 0)] [k (field t kind)] [op (field t op)] [n (field t arg)]
         [neg : u8 (if (field t negated) 1 0)] [d (+ depth 1)])
    (skip! c 1)
    (cond
      [(= k EXPR_LIT) (emit! c (BVOP_LIT) 0 0 0 n)]
      [(= k EXPR_COL) (return (emit-column! c op n))]
      [(= k EXPR_COLLATE)
       (return (and (< (field t coll) 3) (compile-one! c base d)))]
      [(= k EXPR_UNARY)
       (unless (compile-one! c base d) (return #f))
       (cond [(= op TOK_PLUS) (void)]
             [(= op TOK_MINUS) (simple! c (BVOP_NEG))]
             [(= op TOK_BITNOT) (simple! c (BVOP_BITNOT))]
             [(= op TOK_NOT) (simple! c (BVOP_NOT))]
             [else (return #f)])]
      [(= k EXPR_BIN) (return (compile-binary! c t base d))]
      [(= k EXPR_IS_NULL)
       (unless (compile-one! c base d) (return #f))
       (emit! c (BVOP_IS_NULL) neg 0 0 0)]
      [(= k EXPR_IS)
       (unless (and (< (field t coll) 3) (compile-one! c base d) (compile-one! c (+ base 1) d))
         (return #f))
       (emit! c (BVOP_IS) (field t lhs) (field t rhs) (field t coll) (zext i32 neg))]
      [(= k EXPR_BETWEEN)
       (unless (and (< (field t coll) 3) (< (field t high-coll) 3)
                    (compile-one! c base d) (compile-one! c (+ base 1) d)
                    (compile-one! c (+ base 2) d))
         (return #f))
       (let ([imm (bitor (shl (zext i32 (field t high-coll)) 8)
                         (bitor (shl (zext i32 (bitand (field t high) 7)) 1) (zext i32 neg)))])
         (emit! c (BVOP_BETWEEN) (field t lhs) (field t rhs) (field t coll) imm))]
      [(= k EXPR_LIKE)
       (when (fold-pair! c t (BVOP_LIKE)) (return #t))
       (unless (and (or (= n 0) (= n 1)) (compile-one! c base d)
                    (compile-one! c (+ base 1) d) (or (= n 0) (compile-one! c (+ base 2) d)))
         (return #f))
       (emit! c (BVOP_LIKE) neg 0 (trunc u8 n) 0)]
      [(= k EXPR_IN_LIST) (return (compile-in! c t base d))]
      [(= k EXPR_IN_SUBQ)
       (unless (compile-one! c base d) (return #f))
       (emit! c (BVOP_IN_SET) (field t lhs) (field t rhs) (field t coll) n)]
      [(= k EXPR_CASE) (return (compile-case! c t base d))]
      [(= k EXPR_CAST)
       (unless (compile-one! c base d) (return #f))
       (emit! c (BVOP_CAST) (field t lhs) 0 0 0)]
      [(= k EXPR_FUNC)
       (unless (and (supported-fn? op n) (<= n (- 32 base)) (< (field t coll) 3)) (return #f))
       (for-index ([i (zext u64 n)])
         (unless (compile-one! c (+ base (trunc i32 i)) d) (return #f)))
       (emit! c (BVOP_FUNC) (trunc u8 n) (trunc u8 op) (field t coll) 0)]
      [else (return #f)])
    #t))

(define-fn (sql-direct-column! [c : (Mut SqlCompiler)] [i : i32]) -> bool
  (and (= (field c pos) 0) (= (pc c) 0)
       (with-view ([ts c -> terms]) (vec-is-empty ts)) (emit-column! c 0 i)))

(define-fn (sql-compile! [c : (Mut SqlCompiler)]) -> bool
  (let ([count (with-view ([ts c -> terms]) (vec-len ts))])
    ;; Even a CASE arm needs fewer than eight instructions per term.
    (and (= (field c pos) 0) (< count #x10000000)
         (compile-one! c 0 0) (= (field c pos) count))))

;; Move the complete program into an operator, reusing just the input
;; scratch vector. The plan owns partial output until success or fallback.
(define-fn (sql-take-program! [c : (Mut SqlCompiler)]) -> BvExprProg
  (with-view #:mut ([ts c -> terms]) (vec-clear! ts))
  (set-field! c pos 0)
  (set-field! c columns 0)
  (set-field! c rowid #f)
  (set-field! c second #f)
  (replace-field! c program (bv-expr-prog-empty)))
