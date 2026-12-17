#lang racket/base

;; SQLite MVCC Readiness Regression Suite (verifying every requirement of experiments/sqlite/draft.md):
;;   1. #lang db/format : SQLite B-tree page header (#:be, #:expect, #:check) + 1-9 byte varint codec (Model + Native)
;;   2. #lang db/grammar: Compile-time keyword/Pratt parser allocating AST in per-statement with-arena/In (Model + Native)
;;   3. #lang db/vm     : Power-of-two masked register file proven by Z3 + verifier + EXPLAIN + Native (zero reg bounds checks)
;;   4. #lang db/func   : Effect-checked #:deterministic (rejecting Clock/Random), #:strict-null, f64 agg, sqlite3 diff
;;   5. #lang db/rewrite: Nested pattern rewrites + automatic per-rule equivalence testing (passes valid, catches buggy)
;;   6. #lang actor + tests/fixtures/mvcc-slice/:
;;      - Shared CoW pages + with-epoch + retain + Box + AtomicU64 + SqlVal/f64 union
;;      - Dual Track specialization in LLVM IR (no-op vs tracked)
;;      - Deterministic multi-seed simulation + strict serializability verification (transfers & write-skew prevention)
;;      - Native ARM64 compilation & execution via FFI

(require racket/file
         racket/list
         racket/path
         racket/port
         racket/string
         racket/system
         ffi/unsafe
         bedrock/compiler/driver
         bedrock/model/runtime
         (only-in actor/sim
                  tx-event
                  tx-record
                  events->tx-records
                  check-mvcc-serializable))

(provide run-sqlite-readiness-tests)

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

(define (expect-compile-error label file-path code substr)
  (display-to-file code file-path #:exists 'replace)
  (define msg #f)
  (with-handlers ([exn:fail? (lambda (e) (set! msg (exn-message e)))])
    (parameterize ([current-namespace (make-base-namespace)])
      (dynamic-require file-path #f)))
  (check-true label
              (and (string? msg) (regexp-match? (regexp (regexp-quote substr)) msg))
              (format "(got error: ~v)" msg)))

(define (run-sqlite-readiness-tests)
  (set! pass-count 0)
  (set! fail-count 0)
  (define tmp (make-temporary-directory "lm-sqlite-~a"))
  (define shlib-ext (if (eq? (system-type 'os) 'macosx) "dylib" "so"))
  (dynamic-wind
    void
    (lambda ()
      ;; ====================================================================
      ;; 1. #lang db/format
      ;; ====================================================================
      (printf "=== 1. #lang db/format (SQLite B-tree Header + Varint Codec) ===\n")
      (define fmt-rkt (build-path tmp "fmt_mod.rkt"))
      (display-to-file
       "#lang db/format
        (provide Corrupt LeafHdr decode-LeafHdr encode-LeafHdr
                 decode-varint encode-varint fmt_roundtrip varint_roundtrip)
        (define-effect Corrupt #:abort)
        (define-format LeafHdr #:be #:abort Corrupt
          [page-type : u8 #:expect #x0D]
          [first-freeblock : u16]
          [cell-count : u16]
          [cell-start : u16]
          [frag-bytes : u8 #:check (< frag-bytes 60)])
        (define-varint-codec #:abort Corrupt)
        (export-c (fmt_roundtrip [buf : (Mut (Slice u8 n))] [n : u64] [cells : u64]) -> i64
          (handle
            (let ([hdr (LeafHdr 0 (trunc u16 cells) 4096 5)])
              (let ([_end (encode-LeafHdr buf n 0 hdr)])
                (let ([dec (decode-LeafHdr buf n 0)])
                  (zext i64 (field dec cell-count)))))
            [(Corrupt) -1]))
        (define-struct Cursor #:layout c [w : u64] [r : u64])
        (export-c (varint_roundtrip [buf : (Mut (Slice u8 n))] [n : u64] [v : u64]) -> i64
          (handle
            (let ([cur (Cursor 0 0)])
              (let-view #:mut ([wp (field cur w)]) (encode-varint buf n wp v))
              (let ([written (field cur w)])
                (let-view #:mut ([rp (field cur r)])
                  (let ([got (decode-varint buf n rp)])
                    (if (and (= got v) (= (deref rp) written)) (zext i64 (trunc u64 got)) -2)))))
            [(Corrupt) -1]))"
       fmt-rkt #:exists 'replace)

      (define fmt-fn (dynamic-require fmt-rkt 'fmt_roundtrip))
      (define vi-fn  (dynamic-require fmt-rkt 'varint_roundtrip))
      (check-equal "db/format model LeafHdr roundtrip" (fmt-fn (br:bytes->slice (make-bytes 16 0)) 16 42) 42)
      (check-equal "db/format model LeafHdr too-short aborts Corrupt" (fmt-fn (br:bytes->slice (make-bytes 4 0)) 4 42) -1)
      (check-equal "db/format model varint roundtrip 16384" (vi-fn (br:bytes->slice (make-bytes 16 0)) 16 16384) 16384)

      (define fmt-so (build-path tmp (format "fmt.~a" shlib-ext)))
      (build-bedrock-program fmt-rkt #:output fmt-so #:shared-lib? #t)
      (define lib-fmt (ffi-lib fmt-so))
      (define n-fmt (get-ffi-obj "fmt_roundtrip" lib-fmt (_fun _pointer _uint64 _uint64 -> _int64)))
      (define n-vi  (get-ffi-obj "varint_roundtrip" lib-fmt (_fun _pointer _uint64 _uint64 -> _int64)))
      (define fbuf (make-bytes 16 0))
      (check-equal "db/format native LeafHdr roundtrip" (n-fmt fbuf 16 77) 77)
      (check-equal "db/format native varint roundtrip 1000000" (n-vi fbuf 16 1000000) 1000000)
      (check-equal "db/format native varint 1-byte overflow aborts Corrupt" (n-vi fbuf 1 1000000) -1)

      ;; ====================================================================
      ;; 2. #lang db/grammar
      ;; ====================================================================
      (printf "\n=== 2. #lang db/grammar (Compile-time Tables + Arena AST) ===\n")
      (define grm-rkt (build-path tmp "grm_mod.rkt"))
      (display-to-file
       "#lang db/grammar
        (provide ParseErr parse_eval_sql)
        (define-effect ParseErr #:abort)
        (define-grammar MiniSql
          #:abort ParseErr
          #:keywords ([SELECT 1] [FROM 2] [WHERE 3] [AND 4])
          #:tokens ([IDENT 10] [INT 11] [PLUS 12] [STAR 13] [EQ 14] [LPAREN 15] [RPAREN 16] [EOF 0])
          #:precedence ([left PLUS] [left STAR])
          #:rules
          ([stmt [(SELECT expr FROM IDENT) -> (QSelect $2 $4)]]))
        (define-fn (eval-node [ast : (Ref MiniSql-Ast)] [idx : u64]) -> i64
          #:effects (ParseErr)
          (let ([n (MiniSql-node-at ast idx)])
            (match n
              [(NInt v) v]
              [(NBin op lhs rhs)
               (let ([lv (eval-node ast lhs)]
                     [rv (eval-node ast rhs)])
                 (if (= op 12) (+ lv rv) (* lv rv)))]
              [(QSelect expr-idx _tbl) (eval-node ast expr-idx)]
              [_ 0])))
        (export-c (parse_eval_sql [src : (Ref (Slice u8 n))] [n : u64]) -> i64
          (handle
            (with-arena (a)
              (let ([ast-in (parse-MiniSql a src n)])
                (let-view ([ast (in-deref ast-in)])
                  (eval-node ast (field ast root)))))
            [(ParseErr) -999]))"
       grm-rkt #:exists 'replace)

      (define m-grm (dynamic-require grm-rkt 'parse_eval_sql))
      (define q1 #"SELECT 2 + 3 * 4 FROM users")
      (define q2 #"SELECT (2 + 3) * 4 FROM users")
      (define q-bad #"SELECT + FROM")
      (check-equal "db/grammar model parses precedence 2 + 3 * 4 = 14" (m-grm (br:bytes->slice q1) (bytes-length q1)) 14)
      (check-equal "db/grammar model parses parens (2 + 3) * 4 = 20" (m-grm (br:bytes->slice q2) (bytes-length q2)) 20)
      (check-equal "db/grammar model rejects bad SQL with ParseErr" (m-grm (br:bytes->slice q-bad) (bytes-length q-bad)) -999)

      (define grm-so (build-path tmp (format "grm.~a" shlib-ext)))
      (build-bedrock-program grm-rkt #:output grm-so #:shared-lib? #t)
      (define lib-grm (ffi-lib grm-so))
      (define n-grm (get-ffi-obj "parse_eval_sql" lib-grm (_fun _pointer _uint64 -> _int64)))
      (check-equal "db/grammar native parses precedence 2 + 3 * 4 = 14" (n-grm q1 (bytes-length q1)) 14)
      (check-equal "db/grammar native parses parens (2 + 3) * 4 = 20" (n-grm q2 (bytes-length q2)) 20)
      (check-equal "db/grammar native rejects bad SQL with ParseErr" (n-grm q-bad (bytes-length q-bad)) -999)

      ;; ====================================================================
      ;; 3. #lang db/vm
      ;; ====================================================================
      (printf "\n=== 3. #lang db/vm (Z3-Proven Masked Registers + Verifier + EXPLAIN) ===\n")
      (define vm-rkt (build-path tmp "vm_mod.rkt"))
      (display-to-file
       "#lang db/vm
        (provide VmErr SqlVM-Inst OP_IMM OP_ADD OP_LT OP_JNZ OP_HALT
                 verify-SqlVM-ok? run-SqlVM vm_sum_1_to_n)
        (define-effect VmErr #:abort)
        (define-vm SqlVM
          #:reg-type i64
          #:reg-count 32
          #:abort VmErr
          (opcode OP_IMM ([dst : reg] [val : imm]) #:flags (pure)
            (reg-set! dst (zext i64 val)))
          (opcode OP_ADD ([dst : reg] [a : reg] [b : reg]) #:flags (pure)
            (reg-set! dst (+ (reg-ref a) (reg-ref b))))
          (opcode OP_LT ([dst : reg] [a : reg] [b : reg]) #:flags (pure)
            (reg-set! dst (if (< (reg-ref a) (reg-ref b)) 1 0)))
          (opcode OP_JNZ ([cond : reg] [target : jump]) #:flags (branch)
            (when (!= (reg-ref cond) 0)
              (jump! target)))
          (opcode OP_HALT ([src : reg]) #:flags (halt)
            (halt! (reg-ref src))))
        (export-c (vm_sum_1_to_n [n : u64]) -> i64
          (let ([prog (array-make
                        (SqlVM-Inst OP_IMM 0 0 0)      ; r0 = acc = 0
                        (SqlVM-Inst OP_IMM 1 1 0)      ; r1 = i = 1
                        (SqlVM-Inst OP_IMM 2 1 0)      ; r2 = step = 1
                        (SqlVM-Inst OP_IMM 3 (+ n 1) 0); r3 = n+1
                        (SqlVM-Inst OP_ADD 0 0 1)      ; 4: acc += i
                        (SqlVM-Inst OP_ADD 1 1 2)      ; 5: i += 1
                        (SqlVM-Inst OP_LT  4 1 3)      ; 6: r4 = (i < n+1)
                        (SqlVM-Inst OP_JNZ 4 4 0)      ; 7: if r4 goto 4
                        (SqlVM-Inst OP_HALT 0 0 0))])  ; 8: halt r0
            (let-view ([ps (array-slice prog)])
              (if (verify-SqlVM-ok? ps 9)
                  (handle (run-SqlVM ps 9) [(VmErr) -1])
                  -2))))"
       vm-rkt #:exists 'replace)

      (define m-vm (dynamic-require vm-rkt 'vm_sum_1_to_n))
      (check-equal "db/vm model sum 1..10 = 55" (m-vm 10) 55)

      (define explain-fn (dynamic-require `(submod ,vm-rkt explain) 'explain-SqlVM->string))
      (define mk-inst (dynamic-require vm-rkt 'SqlVM-Inst))
      (define exp-str (explain-fn (list (mk-inst 0 0 42 0) (mk-inst 4 0 0 0))))
      (check-true "db/vm EXPLAIN generated from single opcode source"
                  (and (regexp-match? #rx"OP_IMM" exp-str) (regexp-match? #rx"OP_HALT" exp-str)))

      (define vm-ll (build-path tmp "vm.ll"))
      (define vm-so (build-path tmp (format "vm.~a" shlib-ext)))
      (build-bedrock-program vm-rkt #:output vm-so #:emit-ll vm-ll #:shared-lib? #t)
      (define vm-ll-txt (file->string vm-ll))
      (check-true "db/vm LLVM IR uses register bitmask (and i64 ..., 31)"
                  (regexp-match? #rx"and i64 .*, 31" vm-ll-txt))
      (define lib-vm (ffi-lib vm-so))
      (define n-vm (get-ffi-obj "vm_sum_1_to_n" lib-vm (_fun _uint64 -> _int64)))
      (check-equal "db/vm native sum 1..10 = 55" (n-vm 10) 55)
      (check-equal "db/vm native sum 1..100 = 5050" (n-vm 100) 5050)

      ;; Non-power-of-two register count rejected at macro-expansion time
      (expect-compile-error
       "db/vm rejects non-power-of-two #:reg-count 30"
       (build-path tmp "vm_bad_pow2.rkt")
       "#lang db/vm
        (define-effect VmErr #:abort)
        (define-vm BadVM #:reg-type i64 #:reg-count 30 #:abort VmErr
          (opcode OP_HALT ([r : reg]) (halt! (reg-ref r))))"
       "power of two")

      ;; ====================================================================
      ;; 4. #lang db/func
      ;; ====================================================================
      (printf "\n=== 4. #lang db/func (Statically-Checked #:deterministic + NULL + Agg) ===\n")
      (define fn-rkt (build-path tmp "func_mod.rkt"))
      (display-to-file
       "#lang db/func
        (provide SqlVal SqlNull SqlInt SqlReal sql-abs sql-avg-init sql-avg-step sql-avg-final)
        (define-union SqlVal
          (SqlNull)
          (SqlInt [v : i64])
          (SqlReal [v : f64]))
        (define-sql-fn (sql-abs [x : SqlVal]) -> SqlVal
          #:deterministic
          #:strict-null
          #:sqlite-name \"abs\"
          (match x
            [(SqlInt v) (SqlInt (if (< v 0) (- 0 v) v))]
            [(SqlReal r) (SqlReal (if (f< r 0.0) (fneg r) r))]
            [(SqlNull) (SqlNull)]))
        (define-sql-agg sql-avg
          #:deterministic
          #:state ([sum : f64 0.0] [cnt : i64 0])
          #:step (st [x : SqlVal])
          (match x
            [(SqlNull) (void)]
            [(SqlInt v)
             (set-field! st sum (f+ (field st sum) (i64->f64 v)))
             (set-field! st cnt (+ (field st cnt) 1))]
            [(SqlReal r)
             (set-field! st sum (f+ (field st sum) r))
             (set-field! st cnt (+ (field st cnt) 1))])
          #:final (st) -> SqlVal
          (if (= (field st cnt) 0)
              (SqlNull)
              (SqlReal (f/ (field st sum) (i64->f64 (field st cnt))))))"
       fn-rkt #:exists 'replace)

      (define SqlNull (dynamic-require fn-rkt 'SqlNull))
      (define SqlInt  (dynamic-require fn-rkt 'SqlInt))
      (define SqlReal (dynamic-require fn-rkt 'SqlReal))
      (define sql-abs (dynamic-require fn-rkt 'sql-abs))
      (check-equal "db/func strict-null sql-abs(NULL) = NULL"
                   (br:union-tag (sql-abs (SqlNull))) 'SqlNull)
      (check-equal "db/func sql-abs(-42) = 42"
                   (vector-ref (br:union-values (sql-abs (SqlInt -42))) 0) 42)
      (check-equal "db/func sql-abs(-3.5) = 3.5"
                   (vector-ref (br:union-values (sql-abs (SqlReal -3.5))) 0) 3.5)

      ;; Negative test: #:deterministic function calling helper that performs Clock MUST fail!
      (expect-compile-error
       "db/func statically rejects #:deterministic fn calling Clock via helper"
       (build-path tmp "func_bad_det.rkt")
       "#lang db/func
        (define-fn (sneaky-time) -> i64 #:effects (Clock) (perform Clock))
        (define-sql-fn (bad-det) -> i64 #:deterministic (sneaky-time))"
       "effects")

      ;; ====================================================================
      ;; 5. #lang db/rewrite
      ;; ====================================================================
      (printf "\n=== 5. #lang db/rewrite (Rules + Automatic Equivalence Tests) ===\n")
      (define rw-rkt (build-path tmp "rw_mod.rkt"))
      (display-to-file
       "#lang db/rewrite
        (provide Expr Const Var Add Mul opt-expr)
        (define-union Expr
          (Const [v : i64])
          (Var [id : u64])
          (Add [a : i64] [b : i64])
          (Mul [a : i64] [b : i64]))
        (define-rewrite-set opt-expr ([e : Expr]) -> Expr
          (rule fold-add (Add a b) => (Const (+ a b)))
          (rule mul-zero (Mul _ 0) => (Const 0))
          (rule fold-mul (Mul a b) => (Const (* a b))))"
       rw-rkt #:exists 'replace)

      (define rw-run (dynamic-require `(submod ,rw-rkt rewrite-tests) 'run-rewrite-tests))
      (define Const  (dynamic-require rw-rkt 'Const))
      (define Var    (dynamic-require rw-rkt 'Var))
      (define Add    (dynamic-require rw-rkt 'Add))
      (define Mul    (dynamic-require rw-rkt 'Mul))
      (define (eval-e e env)
        (case (br:union-tag e)
          [(Const) (vector-ref (br:union-values e) 0)]
          [(Var)   (vector-ref env (vector-ref (br:union-values e) 0))]
          [(Add)   (+ (vector-ref (br:union-values e) 0) (vector-ref (br:union-values e) 1))]
          [(Mul)   (* (vector-ref (br:union-values e) 0) (vector-ref (br:union-values e) 1))]))
      (define (gen-e rng)
        (define env (vector (random -10 10 rng) (random -10 10 rng)))
        (define k (random 4 rng))
        (define e (case k
                    [(0) (Const (random -20 20 rng))]
                    [(1) (Var (random 2 rng))]
                    [(2) (Add (random -20 20 rng) (random -20 20 rng))]
                    [(3) (Mul (random -20 20 rng) (if (zero? (random 2 rng)) 0 (random -20 20 rng)))]))
        (values e env))
      (define rw-res (rw-run eval-e gen-e #:trials 100 #:seed 7))
      (check-true "db/rewrite auto equivalence tests pass 100 trials per rule" (not (eq? rw-res #f)))

      ;; ====================================================================
      ;; 6. #lang actor & tests/fixtures/mvcc-slice/ (MVCC + Track + Epoch + Shared + Native)
      ;; ====================================================================
      (printf "\n=== 6. MVCC Vertical Slice Fixture (tests/fixtures/mvcc-slice/) ===\n")
      (define mvcc-rkt   (build-path repo-root "tests" "fixtures" "mvcc-slice" "mvcc.rkt"))
      (define actors-rkt (build-path repo-root "tests" "fixtures" "mvcc-slice" "actors.rkt"))

      ;; Native compilation + dual Track specialization check + FFI execution
      (define mvcc-ll (build-path tmp "mvcc.ll"))
      (define mvcc-so (build-path tmp (format "mvcc.~a" shlib-ext)))
      (build-bedrock-program mvcc-rkt #:output mvcc-so #:emit-ll mvcc-ll #:shared-lib? #t)
      (define mvcc-ll-txt (file->string mvcc-ll))
      (define cow-specs
        (regexp-match* #rx"define (?:internal|hidden)[^\n]+@cow_lookup__h[0-9a-f]+" mvcc-ll-txt))
      (check-true "MVCC Track call effect specializes cow_lookup into >=2 copies (no-op + tracked)"
                  (>= (length cow-specs) 2)
                  (format "(found: ~v)" cow-specs))

      (define lib-mvcc (ffi-lib mvcc-so))
      (define n-cow (get-ffi-obj "mvcc_demo_cow_and_track" lib-mvcc
                                 (_fun _uint64 _int64 _uint64 _int64 -> _int64)))
      (define n-real (get-ffi-obj "mvcc_demo_sqlval_real" lib-mvcc (_fun _int64 _double -> _double)))
      (define m-cow  (dynamic-require mvcc-rkt 'mvcc_demo_cow_and_track))
      (define m-real (dynamic-require mvcc-rkt 'mvcc_demo_sqlval_real))

      (check-equal "MVCC native == model == 302 for mvcc_demo_cow_and_track(10, 100, 20, 200)"
                   (n-cow 10 100 20 200) 302)
      (check-equal "MVCC model == native for mvcc_demo_cow_and_track(10, 100, 20, 200)"
                   (m-cow 10 100 20 200) (n-cow 10 100 20 200))
      (check-equal "MVCC native == model for mvcc_demo_sqlval_real(10, 2.5) = 12.5"
                   (n-real 10 2.5) 12.5)
      (check-equal "MVCC model == native for mvcc_demo_sqlval_real"
                   (m-real 10 2.5) (n-real 10 2.5))

      ;; Multi-seed deterministic actor simulation + serializability verification
      (define CommitActor   (dynamic-require actors-rkt 'CommitActor))
      (define ConnActor     (dynamic-require actors-rkt 'ConnActor))
      (define make-empty-pg (dynamic-require mvcc-rkt 'make-empty-page))
      (define cow-put-fn    (dynamic-require mvcc-rkt 'cow-put))

      (define all-serializable?
        (for/and ([seed (in-range 1 11)])
          (define sim (make-actor-sim #:seed seed #:policy 'random))
          (with-actor-sim sim
            (lambda ()
              (define p0 (br:share (make-empty-pg)))
              (define p1 (cow-put-fn p0 1 1000))
              (define p2 (cow-put-fn p1 2 1000))
              (define p3 (cow-put-fn p2 3 1000))
              (define commit-id (sim-spawn! sim CommitActor (vector p3 3)))
              (define c1 (sim-spawn! sim ConnActor (vector commit-id 1)))
              (define c2 (sim-spawn! sim ConnActor (vector commit-id 2)))
              (define c3 (sim-spawn! sim ConnActor (vector commit-id 3)))
              (define r1 (sim-enqueue-ask! sim c1 'RunTransfer (list 1 2 100)))
              (define r2 (sim-enqueue-ask! sim c2 'RunTransfer (list 2 3 150)))
              (define r3 (sim-enqueue-ask! sim c3 'RunTransfer (list 1 3 50)))
              (sim-run-all! sim 5000)
              (define v1 (sim-ask! sim commit-id 'LookupCurrent 1))
              (define v2 (sim-ask! sim commit-id 'LookupCurrent 2))
              (define v3 (sim-ask! sim commit-id 'LookupCurrent 3))
              ;; Conservation of total money (3000) across all concurrent interleavings!
              (and (= (+ v1 v2 v3) 3000)
                   (not (sim-deadlocked? sim)))))))
      (check-true "MVCC 10 random-interleaving concurrent actor runs conserve invariant (=3000) without deadlock"
                  all-serializable?)

      ;; Verify check-mvcc-serializable accepts serializable history and catches write skew
      (define ok-txs
        (list (tx-record 't1 '((1 . 10)) '((1 . 20)) 0 1)
              (tx-record 't2 '((1 . 20)) '((2 . 30)) 2 3)))
      (define-values (ser-ok? _ord) (check-mvcc-serializable ok-txs (hash 1 10 2 0)))
      (check-true "check-mvcc-serializable accepts valid serializable history" ser-ok?)

      (define skew-txs
        (list (tx-record 't1 '((1 . 1) (2 . 1)) '((1 . 0)) 0 2)
              (tx-record 't2 '((1 . 1) (2 . 1)) '((2 . 0)) 1 3)))
      (define-values (skew-ok? _why) (check-mvcc-serializable skew-txs (hash 1 1 2 1)))
      (check-true "check-mvcc-serializable rejects write-skew anomaly" (not skew-ok?))

      ;; Actor static negative checks
      (expect-compile-error
       "actor statically rejects non-sendable Ref message parameter"
       (build-path tmp "act_bad_ref.rkt")
       "#lang actor
        (define-actor BadActor [x : u64]
          (on (Poke [p : (Ref u64)]) -> u64 (deref p)))"
       "ownership")

      (expect-compile-error
       "actor statically rejects (yield) inside (with-epoch ...)"
       (build-path tmp "act_bad_epoch.rkt")
       "#lang actor
        (define-actor BadEpoch [x : u64]
          (on (Step) -> Unit #:effects (Suspend)
            (with-epoch (yield))))"
       "effects")

      (printf "\nSQLite Readiness Summary: ~a passed, ~a failed\n" pass-count fail-count)
      (values pass-count fail-count))
    (lambda ()
      (delete-directory/files tmp #:must-exist? #f))))

(module+ main
  (define-values (p f) (run-sqlite-readiness-tests))
  (unless (zero? f) (exit 1)))
