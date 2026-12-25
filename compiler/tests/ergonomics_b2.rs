//! Integration & soundness tests for compiler/database ergonomics wave B2:
//!   1. Rich `match` patterns (nested unions/structs/boxes, literals, `define-const`,
//!      `(or ...)`, `#:when` guards, rich `if-let`/`when-let`/`let-else`, macros, exhaustiveness).
//!   2. `#:derive (clone eq hash)` on structs & unions (primitives, nested containers,
//!      generics, recursive `Box`ed ASTs, `HashMap` integration, cross-module, negative checks).
//!   3. `bedrock/std/fmt` (`fmt!`, `fmt-new`, hex/escaped/padded) & `bedrock/std/intern`
//!      (`SymId`, `Interner`, `IdPool`, `IdSpan`, `SpanPool`) with zero Racket.
//!   4. `os-spawn` in `bedrock/std/os` (`OsProc` taint capability, piped stdin/stdout/stderr,
//!      `os-cmd-output` concurrent draining, `cwd`, exit status, `kill`/drop reaping, DST gate).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("compiler crate under repo root")
        .to_path_buf()
}

struct TempWs {
    dir: PathBuf,
}

impl TempWs {
    fn new(label: &str) -> Self {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "bedrock-ergonomics-b2-{}-{}-{}",
            label,
            std::process::id(),
            seq
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp workspace");
        let dir = fs::canonicalize(dir).expect("canonical temp workspace");
        let bedrock = repo_root().join("bedrock");
        std::os::unix::fs::symlink(&bedrock, dir.join("bedrock")).expect("symlink bedrock");
        Self { dir }
    }

    fn write(&self, rel: &str, content: &str) -> PathBuf {
        let p = self.dir.join(rel);
        if let Some(par) = p.parent() {
            fs::create_dir_all(par).expect("mkdir parent");
        }
        fs::write(&p, content).expect("write test file");
        p
    }

    fn bedrockc_no_racket(&self, args: &[&str]) -> Output {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_bedrockc"));
        cmd.args(args)
            .current_dir(&self.dir)
            .env("RACKET", "/nonexistent/racket-must-not-be-invoked");
        for var in [
            "BEDROCK_PROOF_CACHE_DIR",
            "BEDROCK_BUILD_CACHE_DIR",
            "BEDROCK_PROOF_DB",
        ] {
            cmd.env_remove(var);
        }
        cmd.output().expect("run bedrockc")
    }
}

impl Drop for TempWs {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }
}

fn assert_ok(out: &Output, label: &str) {
    if !out.status.success() {
        panic!(
            "{} failed (status {:?}):\n--- stdout ---\n{}\n--- stderr ---\n{}",
            label,
            out.status.code(),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
    }
}

fn assert_err_contains(out: &Output, expected: &str, label: &str) {
    if out.status.success() {
        panic!(
            "{} unexpectedly succeeded (expected error containing {:?})\nstdout:\n{}",
            label,
            expected,
            String::from_utf8_lossy(&out.stdout),
        );
    }
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    assert!(
        combined.contains(expected),
        "{} output did not contain {:?}:\n{}",
        label,
        expected,
        combined,
    );
}

fn run_test_both(ws: &TempWs, file: &Path, label: &str) {
    let out = ws.bedrockc_no_racket(&[
        "test",
        "--mode",
        "both",
        "--no-cache",
        file.to_str().unwrap(),
    ]);
    assert_ok(&out, label);
    let out_asan = ws.bedrockc_no_racket(&[
        "test",
        "--mode",
        "native",
        "--sanitize",
        "address",
        "--no-cache",
        file.to_str().unwrap(),
    ]);
    assert_ok(&out_asan, &format!("{} (ASan)", label));
}

// ============================================================================
// 1. Rich `match` patterns (positive + negative)
// ============================================================================

#[test]
fn rich_match_positive_native_and_interp() {
    let ws = TempWs::new("rich-match-pos");
    let p = ws.write(
        "rich_match.rkt",
        r#"#lang bedrock
(require bedrock/std/option
         bedrock/std/result
         bedrock/std/vec)

(define-const OP_ADD : u8 1)
(define-const OP_SUB : u8 2)
(define-const OP_MUL : u8 3)

(define-struct Point #:layout c
  [x : i64]
  [y : i64])

(define-struct OwnedPair #:layout c
  [tag : u64]
  [buf : (Vec u8)])

(define-union Expr
  (Lit [n : i64])
  (Neg [e : (Box Expr)])
  (Add [l : (Box Expr)] [r : (Box Expr)])
  (Sub [l : (Box Expr)] [r : (Box Expr)]))

;; Nested union + literal + or-patterns + const patterns
(define-fn (classify-nested [o : (Option (Result i64 u8))]) -> i64
  (match o
    [(Some (Ok 0)) 100]
    [(Some (Ok (or 1 2 3))) 200]
    [(Some (Ok v)) #:when (> v 10) (+ v 1000)]
    [(Some (Ok v)) v]
    [(Some (Err (or OP_ADD OP_SUB))) -1]
    [(Some (Err OP_MUL)) -2]
    [(Some (Err _)) -3]
    [None 0]))

;; Integer, negative literal, char, bool, and catch-all variable binding
(define-fn (classify-int [x : i64]) -> i64
  (match x
    [-1 99]
    [(or 0 1) 1]
    [n #:when (> n 50) (+ n 10)]
    [k (* k 2)]))

(define-fn (classify-char [c : u8]) -> u64
  (match c
    [(or #\a #\e #\i #\o #\u) 1]
    [#\0 2]
    [_ 0]))

(define-fn (classify-bool [b : bool]) -> i64
  (match b
    [#t 7]
    [#f 3]))

;; Struct destructuring (Owned Copy, Ref, and Mut in-place mutation)
(define-fn (point-score [p : Point]) -> i64
  (match p
    [(Point 0 0) 0]
    [(Point 0 y) (* y 10)]
    [(Point x 0) (* x 100)]
    [(Point x y) #:when (= x y) (+ x y 1)]
    [(Point x y) (+ x y)]))

(define-fn (point-bump-zero-x! [p : (Mut Point)]) -> bool
  (match #:mut p
    [(Point 0 y)
     (mut-set! y (+ (deref y) 5))
     #t]
    [_ #f]))

;; Owned resource struct destructuring + guarded resource arm (drops cleanly on guard fail!)
(define-fn (owned-pair-take [p : OwnedPair]) -> u64
  (match p
    [(OwnedPair 0 v) #:when (> (vec-len v) 2) (+ 100 (vec-len v))]
    [(OwnedPair t v) (+ t (vec-len v))]))

(define-fn (guarded-opt-vec [o : (Option (Vec u8))]) -> u64
  (match o
    [(Some v) #:when (> (vec-len v) 1) (+ 50 (vec-len v))]
    [_ 7]))

;; Recursive `(box ...)` + `(or ...)` AST simplification in Owned, Ref, and Mut modes
(define-fn (eval-expr [e : (Ref Expr)]) -> i64
  (match #:ref e
    [(Lit n) (deref n)]
    [(Neg (box (Neg (box inner)))) (eval-expr inner)]
    [(Neg (box inner)) (- 0 (eval-expr inner))]
    [(Add (box (Lit 0)) (box r)) (eval-expr r)]
    [(Add (box l) (box (Lit 0))) (eval-expr l)]
    [(Add (box l) (box r)) (+ (eval-expr l) (eval-expr r))]
    [(Sub (box l) (box r)) (- (eval-expr l) (eval-expr r))]))

(define-fn (bin-is-zero-lhs? [e : (Ref Expr)]) -> bool
  (match #:ref e
    [(or (Add (box (Lit 0)) _) (Sub (box (Lit 0)) _)) #t]
    [_ #f]))

(define-fn (negate-lit-in-place! [e : (Mut Expr)]) -> bool
  (match #:mut e
    [(Neg (box (Lit n)))
     (mut-set! n (- 0 (deref n)))
     #t]
    [_ #f]))

(define-fn (unbox-add-zero-owned [e : Expr]) -> i64
  (match e
    [(Add (box (Lit 0)) (box (Lit r))) r]
    [(Lit n) n]
    [_ -1]))

;; Rich patterns in `if-let`, `when-let`, and `let-else`
(define-fn (rich-let-forms [o : (Option Point)]) -> i64
  (let-else ([(Some (Point x 0)) o]) (return -9)
    (let ([a (if-let ([(Some (Point 1 y)) (Some (Point 1 42))]) y 0)])
      (var [acc : i64 (+ x a)])
      (when-let ([(Some (or 10 20)) (Some 20)])
        (set! acc (+ acc 5)))
      acc)))

;; Native `syntax-rules` macro emitting rich `match`
(define-syntax-rule (is-small-some? opt-expr)
  (match opt-expr
    [(Some (or 1 2 3)) #t]
    [(Some x) #:when (< x 0) #t]
    [_ #f]))

(define-test t-rich-match-all
  (and (= (classify-nested (Some (Ok 0))) 100)
       (= (classify-nested (Some (Ok 2))) 200)
       (= (classify-nested (Some (Ok 15))) 1015)
       (= (classify-nested (Some (Ok 7))) 7)
       (= (classify-nested (Some (Err OP_ADD))) -1)
       (= (classify-nested (Some (Err OP_SUB))) -1)
       (= (classify-nested (Some (Err OP_MUL))) -2)
       (= (classify-nested (Some (Err 9))) -3)
       (= (classify-nested (None)) 0)
       (= (classify-int -1) 99)
       (= (classify-int 0) 1)
       (= (classify-int 1) 1)
       (= (classify-int 60) 70)
       (= (classify-int 7) 14)
       (= (classify-char 101) 1)
       (= (classify-char 48) 2)
       (= (classify-char 122) 0)
       (= (classify-bool #t) 7)
       (= (classify-bool #f) 3)
       (= (point-score (Point 0 0)) 0)
       (= (point-score (Point 0 4)) 40)
       (= (point-score (Point 3 0)) 300)
       (= (point-score (Point 5 5)) 11)
       (= (point-score (Point 3 4)) 7)
       (var ([pt : Point (Point 0 10)])
         (and (point-bump-zero-x! pt) (= (field pt y) 15)))
       (let ([v1 : (Vec u8) (vec-repeat-u8 3 1)]
             [v2 : (Vec u8) (vec-repeat-u8 1 2)])
         (and (= (owned-pair-take (OwnedPair 0 v1)) 103)
              (= (owned-pair-take (OwnedPair 4 v2)) 5)))
       (let ([v1 : (Vec u8) (vec-repeat-u8 4 9)]
             [v2 : (Vec u8) (vec-repeat-u8 1 9)])
         (and (= (guarded-opt-vec (Some v1)) 54)
              (= (guarded-opt-vec (Some v2)) 7)
              (= (guarded-opt-vec (None)) 7)))
       (let ([e1 (Add (box-new (Lit 0)) (box-new (Neg (box-new (Neg (box-new (Lit 42)))))))]
             [e2 (Sub (box-new (Lit 0)) (box-new (Lit 9)))])
         (and (= (eval-expr e1) 42)
              (= (eval-expr e2) -9)
              (bin-is-zero-lhs? e1)
              (bin-is-zero-lhs? e2)))
       (var ([e3 : Expr (Neg (box-new (Lit 11)))])
         (and (negate-lit-in-place! e3) (= (eval-expr e3) 11)))
       (= (unbox-add-zero-owned (Add (box-new (Lit 0)) (box-new (Lit 77)))) 77)
       (= (rich-let-forms (Some (Point 3 0))) 50)
       (= (rich-let-forms (Some (Point 3 1))) -9)
       (is-small-some? (Some 2))
       (is-small-some? (Some -5))
       (not (is-small-some? (Some 9)))))
"#,
    );
    run_test_both(&ws, &p, "rich match native+interp");
}

#[test]
fn rich_match_negative_checks() {
    let ws = TempWs::new("rich-match-neg");

    let cases: &[(&str, &str, &str)] = &[
        (
            "nonexh_nested.rkt",
            r#"#lang bedrock
(require bedrock/std/option)
(define-fn (f [o : (Option (Option i64))]) -> i64
  (match o
    [(Some (Some x)) x]
    [None 0]))
"#,
            "missing variant `None`",
        ),
        (
            "nonexh_bool.rkt",
            r#"#lang bedrock
(define-fn (f [b : bool]) -> i64
  (match b [#t 1]))
"#,
            "missing `#f`",
        ),
        (
            "nonexh_int.rkt",
            r#"#lang bedrock
(define-fn (f [x : u64]) -> i64
  (match x [0 1] [1 2]))
"#,
            "non-exhaustive match on integer type",
        ),
        (
            "nonexh_guard.rkt",
            r#"#lang bedrock
(require bedrock/std/option)
(define-fn (f [o : (Option i64)]) -> i64
  (match o
    [(Some x) #:when (> x 0) x]
    [None 0]))
"#,
            "non-exhaustive match",
        ),
        (
            "or_mismatch.rkt",
            r#"#lang bedrock
(require bedrock/std/option)
(define-fn (f [o : (Option i64)]) -> i64
  (match o
    [(or (Some x) None) 1]))
"#,
            "all alternatives in `or` pattern must bind the same variables",
        ),
        (
            "dup_var.rkt",
            r#"#lang bedrock
(define-struct Pair [a : i64] [b : i64])
(define-fn (f [p : Pair]) -> i64
  (match p [(Pair x x) x]))
"#,
            "duplicate pattern variable `x`",
        ),
        (
            "guard_move_rejected.rkt",
            r#"#lang bedrock
(require bedrock/std/option bedrock/std/vec)
(define-fn (eat [v : (Vec u8)]) -> bool (> (vec-len v) 0))
(define-fn (f [o : (Option (Vec u8))]) -> u64
  (match o
    [(Some v) #:when (eat v) 1]
    [_ 0]))
"#,
            "cannot move owned pattern binding inside `#:when` guard",
        ),
        (
            "lit_range.rkt",
            r#"#lang bedrock
(define-fn (f [b : u8]) -> i64
  (match b [300 1] [_ 0]))
"#,
            "does not fit in type `u8`",
        ),
        (
            "typo_variant.rkt",
            r#"#lang bedrock
(define-union Color (Red) (Green) (Blue))
(define-fn (f [c : Color]) -> i64
  (match c [Red 1] [Gren 2] [Blue 3]))
"#,
            "unknown variant `Gren`",
        ),
    ];

    for (name, src, expect) in cases {
        let p = ws.write(name, src);
        let out = ws.bedrockc_no_racket(&["check", "--no-cache", p.to_str().unwrap()]);
        assert_err_contains(&out, expect, name);
    }
}

// ============================================================================
// 2. `#:derive (clone eq hash)` (positive + cross-module + negative)
// ============================================================================

#[test]
fn derive_clone_eq_hash_positive_native_and_interp() {
    let ws = TempWs::new("derive-pos");

    ws.write(
        "types_a.rkt",
        r#"#lang bedrock
(provide Point point-clone point-eq? point-hash)
(define-struct Point #:layout c #:derive (clone eq hash)
  [x : i64]
  [y : i64])
"#,
    );

    let p = ws.write(
        "derive_test.rkt",
        r#"#lang bedrock
(require "types_a.rkt"
         bedrock/std/vec
         bedrock/std/hashmap
         bedrock/std/option
         bedrock/std/result
         bedrock/std/bytes
         bedrock/std/str
         bedrock/std/cstring)

;; Derived struct containing cross-module struct + std containers + arrays + scalars
(define-struct Record #:layout c #:derive (clone eq hash)
  [pos   : Point]
  [name  : StrBuf]
  [raw   : ByteBuf]
  [tags  : (Vec u64)]
  [opt   : (Option i64)]
  [res   : (Result u32 bool)]
  [cstr  : CString]
  [fixed : (Array u64 3)]
  [score : f64]
  [flag  : bool])

;; Generic struct & generic union with `#:derive (clone eq hash)`
(define-struct Wrap #:forall (T) #:layout c #:derive (clone eq hash)
  [id  : u64]
  [val : T])

(define-union Tree #:derive (clone eq hash)
  (Leaf [v : i64])
  (Node [l : (Box Tree)] [r : (Box Tree)]))

;; Linear struct deriving `(eq hash)` (allowed; only borrows `Ref`!)
(define-struct LinearKey #:layout c #:linear #:derive (eq hash)
  [id : u64])

(define-fn (consume-linear-key [k : LinearKey]) -> u64
  (destruct-struct (LinearKey id) k id))

(define-fn (make-record [x : i64] [flag : bool]) -> Record
  (var [sb : StrBuf (strbuf-new)]
       [bb : ByteBuf (bytebuf-new)]
       [vs : (Vec u64) (vec-new #:types (u64))])
  (strbuf-push-lit! sb "hello")
  (bytebuf-push! bb 7)
  (bytebuf-push! bb 9)
  (vec-push! vs 10)
  (vec-push! vs 20)
  (let ([cs (let-view ([(s n) (slice-lit "abc")]) (cstring-copy s n))])
    (Record (Point x 2) sb bb vs (Some 99) (Ok (trunc u32 5)) cs
            (array-make (trunc u64 1) (trunc u64 2) (trunc u64 3))
            1.5 flag)))

(define-test t-derive-all
  (let* ([r1 (make-record 10 #t)]
         [r2 (record-clone r1)]
         [r3 (make-record 11 #t)]
         [r4 (make-record 10 #f)]
         [t1 (Node (box-new (Leaf 1)) (box-new (Node (box-new (Leaf 2)) (box-new (Leaf 3)))))]
         [t2 (tree-clone t1)]
         [t3 (Node (box-new (Leaf 1)) (box-new (Leaf 2)))]
         [w1 (Wrap 7 (Some (Point 3 4)))]
         [w2 (wrap-clone w1 (lambda (o) (option-clone o point-clone)))]
         [lk1 (LinearKey 42)]
         [lk2 (LinearKey 42)]
         [lk-ok (and (linear-key-eq? lk1 lk2) (= (linear-key-hash lk1) (linear-key-hash lk2)))])
    (ignore (consume-linear-key lk1))
    (ignore (consume-linear-key lk2))
    ;; Use derived `point-hash` and `point-eq?` directly with `HashMap`!
    (var [m : (HashMap Point u64) (hashmap-new #:types (Point u64))])
    (ignore (hashmap-insert! m (Point 1 2) 100 point-hash point-eq?))
    (ignore (hashmap-insert! m (Point 3 4) 200 point-hash point-eq?))
    (let ([hit (match (hashmap-get m (Point 1 2) point-hash point-eq?)
                 [(Some v) (deref v)]
                 [None 0])]
          [miss (match (hashmap-get m (Point 9 9) point-hash point-eq?)
                  [(Some v) (deref v)]
                  [None 0])])
      (and (record-eq? r1 r2)
           (= (record-hash r1) (record-hash r2))
           (not (record-eq? r1 r3))
           (not (record-eq? r1 r4))
           (tree-eq? t1 t2)
           (= (tree-hash t1) (tree-hash t2))
           (not (tree-eq? t1 t3))
           (wrap-eq? w1 w2 (lambda (a b) (option-eq? a b point-eq?)))
           (= (wrap-hash w1 (lambda (o) (option-hash o point-hash)))
              (wrap-hash w2 (lambda (o) (option-hash o point-hash))))
           lk-ok
           (= hit 100)
           (= miss 0)))))
"#,
    );
    run_test_both(&ws, &p, "derive clone/eq/hash native+interp");
}

#[test]
fn derive_negative_checks() {
    let ws = TempWs::new("derive-neg");

    let cases: &[(&str, &str, &str)] = &[
        (
            "linear_clone.rkt",
            r#"#lang bedrock
(define-struct Tx #:layout c #:linear #:derive (clone eq) [id : u64])
"#,
            "cannot #:derive `clone` on #:linear struct",
        ),
        (
            "opaque_layout.rkt",
            r#"#lang bedrock
(define-struct O #:layout opaque #:derive (eq))
"#,
            "#:derive is not allowed on #:layout opaque",
        ),
        (
            "unknown_derive.rkt",
            r#"#lang bedrock
(define-struct P #:derive (debug) [x : i64])
"#,
            "unknown #:derive `debug`",
        ),
        (
            "atomic_field.rkt",
            r#"#lang bedrock
(define-struct S #:derive (clone) [a : AtomicU64])
"#,
            "cannot #:derive `clone`",
        ),
        (
            "conflict_fn.rkt",
            r#"#lang bedrock
(define-struct Foo #:derive (clone) [x : i64])
(define-fn (foo-clone [f : (Ref Foo)]) -> Foo (Foo (field f x)))
"#,
            "conflicts with an existing definition",
        ),
    ];

    for (name, src, expect) in cases {
        let p = ws.write(name, src);
        let out = ws.bedrockc_no_racket(&["check", "--no-cache", p.to_str().unwrap()]);
        assert_err_contains(&out, expect, name);
    }
}

// ============================================================================
// 3. `bedrock/std/fmt` & `bedrock/std/intern` (Carbon-style pool + interner)
// ============================================================================

#[test]
fn std_fmt_and_intern_positive_native_and_interp() {
    let ws = TempWs::new("fmt-intern-pos");
    let p = ws.write(
        "fmt_intern_test.rkt",
        r#"#lang bedrock
(require bedrock/std/str
         bedrock/std/fmt
         bedrock/std/intern
         bedrock/std/hashmap
         bedrock/std/option)

;; Carbon-style flat copyable IR node using `SymId` + `IdSpan`!
(define-union IrNode #:derive (clone eq hash)
  (IrLit [v : i64])
  (IrSym [sym : SymId])
  (IrCall [callee : SymId] [args : IdSpan]))

(define-fn (fmt-sym-helper [out : (Mut StrBuf)] [it : (Ref Interner)]) -> Unit
  (let ([id (sym-id-from-raw 0)])
    (intern-fmt! out it id)))

(define-test t-fmt-all
  (let* ([s1 (fmt-new "  %t" (u64 7) " = add i64 " (i64 -42) ", " (hex0x #xdeadbeef)
                      " (" (bool #t) "/" (bool #f) ")")]
         [exp1 (let-view ([(s n) (slice-lit "  %t7 = add i64 -42, 0xdeadbeef (true/false)")])
                 (let-view ([(bs bn) (strbuf-slice s1)])
                   (str-eq? bs bn s n)))]
         [s2 (fmt-new (pad-u64 42 5 48) ":" (hex 0) ":" (char 65))]
         [exp2 (let-view ([(s n) (slice-lit "00042:0:A")])
                 (let-view ([(bs bn) (strbuf-slice s2)])
                   (str-eq? bs bn s n)))]
         [s3 (let-view ([(raw rlen) (slice-lit "a\"b\\c\nd\te")])
               (fmt-new "\"" (esc raw rlen) "\""))]
         [exp3 (let-view ([(s n) (slice-lit "\"a\\\"b\\\\c\\nd\\te\"")])
                 (let-view ([(bs bn) (strbuf-slice s3)])
                   (str-eq? bs bn s n)))]
         [s4 (fmt-new "[" (buf s2) "]")]
         [exp4 (let-view ([(s n) (slice-lit "[00042:0:A]")])
                 (let-view ([(bs bn) (strbuf-slice s4)])
                   (str-eq? bs bn s n)))])
    (and exp1 exp2 exp3 exp4)))

(define-test t-intern-and-pools
  (var [it : Interner (interner-new)]
       [nodes : (IdPool IrNode) (id-pool-new #:types (IrNode))]
       [args : (SpanPool u32) (span-pool-new #:types (u32))]
       [sym-vals : (HashMap SymId u64) (hashmap-new #:types (SymId u64))])
  (let* ([s-add (intern-lit! it "add")]
         [s-foo (intern-lit! it "foo")]
         [s-add2 (intern-lit! it "add")])
    ;; Stress bucket resizing with 80 distinct interned names
    (for-index ([i 80])
      (let ([nm (fmt-new "ident_" (u64 i))])
        (let-view ([(bs bn) (strbuf-slice nm)])
          (ignore (intern! it bs bn)))))
    (let ([s-foo2 (intern-lit! it "foo")]
          [found-add (let-view ([(s n) (slice-lit "add")]) (intern-lookup it s n))]
          [missing   (let-view ([(s n) (slice-lit "does_not_exist")]) (intern-lookup it s n))])
      ;; Use `SymId` directly as a `HashMap` key via derived `sym-id-hash` / `sym-id-eq?`
      (ignore (hashmap-insert! sym-vals s-add 111 sym-id-hash sym-id-eq?))
      (ignore (hashmap-insert! sym-vals s-foo 222 sym-id-hash sym-id-eq?))
      ;; Build Carbon-style flat IR: (add 10 20 30)
      (let* ([n0 (id-pool-push! nodes (IrLit 10))]
             [n1 (id-pool-push! nodes (IrLit 20))]
             [n2 (id-pool-push! nodes (IrLit 30))]
             [sp-start (span-pool-begin args)])
        (span-pool-push! args n0)
        (span-pool-push! args n1)
        (span-pool-push! args n2)
        (let* ([sp (span-pool-finish args sp-start)]
               [call-id (id-pool-push! nodes (IrCall s-add sp))]
               [sum (match (id-pool-get nodes call-id)
                      [(Some (IrCall _cid arg-span))
                       (let-view ([(xs xn) (span-pool-slice args (deref arg-span))])
                         (loop ([k : u64 0] [tot : i64 0]) #:invariant (<= k xn)
                           (if (< k xn)
                               (let ([nid (slice-ref xs k)])
                                 (let ([v (match (id-pool-get nodes nid)
                                            [(Some (IrLit n)) (deref n)]
                                            [_ 0])])
                                   (recur (+! k 1) (+ tot v))))
                               tot)))]
                      [_ -1])]
               [formatted (fmt-new "fn=" (custom fmt-sym-helper it))]
               [fmt-ok (let-view ([(s n) (slice-lit "fn=add")]
                                  [(fs fn) (strbuf-slice formatted)])
                         (str-eq? fs fn s n))])
          (and (sym-id-eq? s-add s-add2)
               (sym-id-eq? s-foo s-foo2)
               (not (sym-id-eq? s-add s-foo))
               (sym-id-valid? s-add)
               (not (sym-id-valid? SYM_INVALID))
               (= (interner-len it) 82)
               (match found-add [(Some id) (sym-id-eq? id s-add)] [None #f])
               (match missing [None #t] [_ #f])
               (let-view ([(s n) (slice-lit "ident_79")])
                 (match (intern-lookup it s n)
                   [(Some id) (intern-str-eq? it id s n)]
                   [None #f]))
               (= (match (hashmap-get sym-vals s-foo sym-id-hash sym-id-eq?)
                    [(Some v) (deref v)]
                    [None 0])
                  222)
               (= sum 60)
               fmt-ok))))))
"#,
    );
    run_test_both(&ws, &p, "std/fmt + std/intern native+interp");
}

// ============================================================================
// 4. `os-spawn` in `bedrock/std/os` (native execution + pipe stress + taint gate)
// ============================================================================

#[test]
fn os_spawn_native_and_taint_gate() {
    let ws = TempWs::new("os-spawn");
    let sub_dir = ws.dir.join("sub_cwd");
    fs::create_dir_all(&sub_dir).expect("mkdir sub_cwd");
    let sub_dir_str = sub_dir.to_str().unwrap().to_string();

    let p = ws.write(
        "spawn_test.rkt",
        &format!(
            r#"#lang bedrock
(require bedrock/std/os
         bedrock/std/vec
         bedrock/std/bytes
         bedrock/std/result
         bedrock/std/option)

;; 1. Capture stdout + stderr + exit status (0 and non-zero)
(define-fn (test-output) -> bool
  #:effects (OsProc)
  (var [cmd : OsCmd (os-cmd-lit "/bin/sh")])
  (os-cmd-arg-lit! cmd "-c")
  (os-cmd-arg-lit! cmd "printf 'hello-out'; printf 'hello-err' >&2")
  (let-else ([(Ok out) (os-cmd-output cmd)]) (return #f)
    (let ([ok-st (let-view ([st (field out status)]) (os-exit-success? st))]
          [ok-out (let-view ([v (field out stdout)]
                             [(s n) (vec-slice v)]
                             [(es en) (slice-lit "hello-out")])
                    (bytes-eq? s n es en))]
          [ok-err (let-view ([v (field out stderr)]
                             [(s n) (vec-slice v)]
                             [(es en) (slice-lit "hello-err")])
                    (bytes-eq? s n es en))])
      (and ok-st ok-out ok-err))))

;; 2. Non-zero exit code via `os-cmd-status`
(define-fn (test-exit-code) -> bool
  #:effects (OsProc)
  (var [cmd : OsCmd (os-cmd-lit "/bin/sh")])
  (os-cmd-arg-lit! cmd "-c")
  (os-cmd-arg-lit! cmd "exit 42")
  (let-else ([(Ok st) (os-cmd-status cmd)]) (return #f)
    (and (not (os-exit-success? st))
         (= (os-exit-code st) 42)
         (= (os-exit-signal st) 0))))

;; 3. Piped stdin -> stdout roundtrip (`cat`) + `os-child-close-stdin!`
(define-fn (test-pipe-roundtrip) -> bool
  #:effects (OsProc)
  (var [cmd : OsCmd (os-cmd-lit "/bin/cat")])
  (os-cmd-stdin! cmd OS_STDIO_PIPE)
  (os-cmd-stdout! cmd OS_STDIO_PIPE)
  (let-else ([(Ok child) (os-spawn cmd)]) (return #f)
    (var [ch : OsChild child]
         [got : (Vec u8) (vec-new #:types (u8))]
         [buf : (Array u8 64) (array-repeat (trunc u8 0) 64)])
    (let-view ([(msg mlen) (slice-lit "piped-payload-123")])
      (let-else ([(Ok _w) (os-child-write-stdin! ch msg mlen)]) (return #f)))
    (os-child-close-stdin! ch)
    (loop ()
      (let ([rd (let-view #:mut ([sl (array-slice buf)])
                  (os-child-read-stdout! ch sl 64))])
        (match rd
          [(Ok 0) (void)]
          [(Ok k)
           (let ([take (min k 64)])
             (let-view ([sl (array-slice buf)]
                        [sub (sub-slice sl 0 take)])
               (vec-append-slice-u8! got sub take)))
           (recur)]
          [(Err _) (return #f)])))
    (let-else ([(Ok st) (os-child-wait! ch)]) (return #f)
      (and (os-exit-success? st)
           (let-view ([(gs gn) (vec-slice got)]
                      [(es en) (slice-lit "piped-payload-123")])
             (bytes-eq? gs gn es en))))))

;; 4. Working directory `os-cmd-cwd!`
(define-fn (test-cwd) -> bool
  #:effects (OsProc)
  (var [cmd : OsCmd (os-cmd-lit "/bin/sh")])
  (os-cmd-arg-lit! cmd "-c")
  (os-cmd-arg-lit! cmd "pwd -P")
  (let-view ([(d dlen) (slice-lit "{sub_dir}")])
    (os-cmd-cwd! cmd d dlen))
  (let-else ([(Ok out) (os-cmd-output cmd)]) (return #f)
    (let-view ([v (field out stdout)]
               [(s n) (vec-slice v)]
               [(es en) (slice-lit "{sub_dir}\n")])
      (bytes-eq? s n es en))))

;; 5. Large concurrent stdout + stderr (>128KB each) — verifies poll2 drain never deadlocks
(define-fn (test-large-concurrent-pipes) -> bool
  #:effects (OsProc)
  (var [cmd : OsCmd (os-cmd-lit "/bin/sh")])
  (os-cmd-arg-lit! cmd "-c")
  (os-cmd-arg-lit! cmd "i=0; s='0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef'; s=\"$s$s$s$s$s$s$s$s$s$s$s$s$s$s$s$s\"; while [ $i -lt 130 ]; do printf '%s' \"$s\"; printf '%s' \"$s\" >&2; i=$((i+1)); done")
  (let-else ([(Ok out) (os-cmd-output cmd)]) (return #f)
    (let ([st-ok (let-view ([st (field out status)]) (os-exit-success? st))]
          [olen (let-view ([v (field out stdout)]) (vec-len v))]
          [elen (let-view ([v (field out stderr)]) (vec-len v))])
      (and st-ok (= olen 133120) (= elen 133120)))))

;; 6. Kill + drop reaping
(define-fn (test-kill-and-drop) -> bool
  #:effects (OsProc)
  (var [cmd : OsCmd (os-cmd-lit "/bin/sleep")])
  (os-cmd-arg-lit! cmd "30")
  (let-else ([(Ok ch) (os-spawn cmd)]) (return #f)
    (var [child : OsChild ch])
    (let-else ([(Ok running) (os-child-try-wait! child)]) (return #f)
      (let ([was-none (match running [None #t] [_ #f])])
        (let-else ([(Ok _u) (os-child-kill! child 9)]) (return #f)
          (let-else ([(Ok st) (os-child-wait! child)]) (return #f)
            (and was-none (= (os-exit-signal st) 9))))))))

(define-test t-os-spawn-all
  (and (test-output)
       (test-exit-code)
       (test-pipe-roundtrip)
       (test-cwd)
       (test-large-concurrent-pipes)
       (test-kill-and-drop)))
"#,
            sub_dir = sub_dir_str,
        ),
    );

    let out = ws.bedrockc_no_racket(&[
        "test",
        "--mode",
        "native",
        "--sanitize",
        "address",
        "--no-cache",
        p.to_str().unwrap(),
    ]);
    assert_ok(&out, "os-spawn native tests (ASan)");

    // Verify `define-dst` rejects `OsProc` taint statically!
    let dst_bad = ws.write(
        "dst_bad_proc.rkt",
        r#"#lang bedrock
(require bedrock/std/os bedrock/std/prop bedrock/std/result)
(define-dst (t-no-proc [_t : (Mut Tape)])
  (let ([cmd (os-cmd-lit "/bin/true")])
    (match (os-cmd-status cmd)
      [(Ok _) #t]
      [(Err _) #f])))
"#,
    );
    let out_dst = ws.bedrockc_no_racket(&["check", "--no-cache", dst_bad.to_str().unwrap()]);
    assert_err_contains(&out_dst, "OsProc", "define-dst rejects OsProc taint");

    // Verify zero `bedrock_os_proc_*` symbols emitted when `os-spawn` is unused!
    let no_proc = ws.write(
        "no_proc_syms.rkt",
        r#"#lang bedrock
(require bedrock/std/os)
(export-c (get_time) -> i64
  (os-clock-realtime-s))
"#,
    );
    let ll_path = ws.dir.join("no_proc.ll");
    let obj_path = ws.dir.join("no_proc.o");
    let out_ll = ws.bedrockc_no_racket(&[
        "build",
        "--no-cache",
        no_proc.to_str().unwrap(),
        "-o",
        obj_path.to_str().unwrap(),
        "--emit-ll",
        ll_path.to_str().unwrap(),
    ]);
    assert_ok(&out_ll, "build without os-spawn");
    let ll_text = fs::read_to_string(&ll_path).expect("read .ll");
    assert!(
        !ll_text.contains("bedrock_os_proc_"),
        "expected zero bedrock_os_proc_* symbols when os-spawn is unused"
    );
}
