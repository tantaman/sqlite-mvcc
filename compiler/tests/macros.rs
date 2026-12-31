//! Integration tests for native hygienic `syntax-rules` / `define-syntax-rule` / `let-syntax`
//! macro expansion inside `bedrockc`.
//!
//! Zero-Racket tests set `RACKET=/nonexistent/racket-must-not-be-invoked` AND pass `--no-cache`
//! so any accidental fallback to Racket immediately fails the test.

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

fn make_tmp_workspace(label: &str) -> PathBuf {
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "bedrock-macros-test-{}-{}-{}",
        label,
        std::process::id(),
        seq
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp workspace");
    let dir = fs::canonicalize(dir).expect("canonical temp workspace");
    let bedrock = repo_root().join("bedrock");
    std::os::unix::fs::symlink(&bedrock, dir.join("bedrock")).expect("symlink bedrock");
    dir
}

fn write_file(root: &Path, rel: &str, content: &str) -> PathBuf {
    let p = root.join(rel);
    if let Some(par) = p.parent() {
        fs::create_dir_all(par).expect("mkdir parent");
    }
    fs::write(&p, content).expect("write test file");
    p
}

fn run_bedrockc_no_racket(cwd: &Path, args: &[&str]) -> Output {
    let bin = env!("CARGO_BIN_EXE_bedrockc");
    Command::new(bin)
        .args(args)
        .current_dir(cwd)
        .env("RACKET", "/nonexistent/racket-must-not-be-invoked")
        .output()
        .expect("run bedrockc")
}

fn run_bedrockc_with_racket(cwd: &Path, args: &[&str]) -> Output {
    let bin = env!("CARGO_BIN_EXE_bedrockc");
    Command::new(bin)
        .args(args)
        .current_dir(cwd)
        .output()
        .expect("run bedrockc")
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
            "{} unexpectedly succeeded (expected error containing {:?})\nstdout: {}",
            label,
            expected,
            String::from_utf8_lossy(&out.stdout)
        );
    }
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        combined.contains(expected),
        "{} output did not contain {:?}:\n{}",
        label,
        expected,
        combined
    );
}

fn assert_interp_eq(cwd: &Path, file: &Path, fn_name: &str, args: &[&str], expected: &str) {
    let mut cmd_args = vec!["interp", "--no-cache", file.to_str().unwrap(), "--fn", fn_name];
    for a in args {
        cmd_args.push("--arg");
        cmd_args.push(a);
    }
    let out = run_bedrockc_no_racket(cwd, &cmd_args);
    assert_ok(&out, &format!("interp {} {}", file.display(), fn_name));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.trim().ends_with(expected) || stdout.contains(expected),
        "interp {} expected {:?}, got:\n{}",
        fn_name,
        expected,
        stdout
    );
}

/// (a) `define-syntax` / `syntax-rules` and `define-syntax-rule` (multi-clause, literals,
///     nested `...`, trailing fixed pattern, `(... ...)` escape, `let-syntax`, and
///     `(require (for-syntax racket/base))` boilerplate with ZERO Racket).
#[test]
fn syntax_rules_define_syntax_rule_literals_nested_ellipsis_and_let_syntax() {
    let ws = make_tmp_workspace("syntax-rules");

    let mod_p = write_file(
        &ws,
        "features.rkt",
        r#"#lang bedrock
(require (for-syntax racket/base))

;; Multi-clause syntax-rules with literals (`else`, `=>`)
(define-syntax my-cond
  (syntax-rules (else =>)
    [(_ [else body ...]) (begin body ...)]
    [(_ [test => f] rest ...)
     (let ([v test])
       (if (!= v 0) (f v) (my-cond rest ...)))]
    [(_ [test body ...] rest ...)
     (if test (begin body ...) (my-cond rest ...))]
    [(_) 0]))

;; Trailing fixed pattern after `...`
(define-syntax last-arg
  (syntax-rules ()
    [(_ a ... z) z]))

;; Parallel ellipsis zipping + define-syntax-rule
(define-syntax-rule (sum-pairs ([a b] ...))
  (+ 0 (+ a b) ...))

;; Nested ellipsis `((v ...) ...)`
(define-syntax sum-groups
  (syntax-rules ()
    [(_ (v ...) ...)
     (+ 0 0 (+ 0 0 v ...) ...)]))

;; Macro-defining macro using `(... ...)` ellipsis escape
(define-syntax-rule (define-op-wrapper wname op)
  (define-syntax-rule (wname args (... ...))
    (op args (... ...))))

(define-op-wrapper add-many +)

(define-fn (inc10 [v : i64]) -> i64 (+ v 10))

(export-c (test_cond [x : i64]) -> i64
  (my-cond
    [(= x 1) 100]
    [(if (= x 2) 7 0) => inc10]
    [else 999]))

(export-c (test_ellipsis) -> i64
  (let ([a (last-arg 10 20 30 42)]
        [b (sum-pairs ([1 2] [3 4] [5 6]))]
        [c (sum-groups (1 2 3) () (4 5))]
        [d (add-many 100 200 300)])
    (+ (+ a b) (+ c d))))

(export-c (test_let_syntax [x : i64]) -> i64
  (let ([outer : i64 10])
    (let-syntax ([add-outer (syntax-rules () [(_ y) (+ outer y)])]
                 [triple    (syntax-rules () [(_ y) (+ (+ y y) y)])])
      ;; Inner `outer` must NOT capture `add-outer`'s definition-site local `outer`!
      (let ([outer : i64 9999])
        (+ (add-outer x) (triple 2))))))
"#,
    );

    assert_ok(
        &run_bedrockc_no_racket(&ws, &["check", "--no-cache", mod_p.to_str().unwrap()]),
        "check features.rkt (zero Racket)",
    );
    assert_interp_eq(&ws, &mod_p, "test_cond", &["1"], "100");
    assert_interp_eq(&ws, &mod_p, "test_cond", &["2"], "17");
    assert_interp_eq(&ws, &mod_p, "test_cond", &["9"], "999");
    // 42 + (1+2+3+4+5+6=21) + (1+2+3+4+5=15) + 600 = 678
    assert_interp_eq(&ws, &mod_p, "test_ellipsis", &[], "678");
    // (10 + 5) + (2*3) = 21
    assert_interp_eq(&ws, &mod_p, "test_let_syntax", &["5"], "21");

    // Verify check cache works seamlessly with native syntax-rules modules too!
    assert_ok(
        &run_bedrockc_no_racket(&ws, &["check", mod_p.to_str().unwrap()]),
        "cached check #1 features.rkt",
    );
    let cached2 = run_bedrockc_no_racket(&ws, &["check", mod_p.to_str().unwrap()]);
    assert_ok(&cached2, "cached check #2 features.rkt");
    assert!(
        String::from_utf8_lossy(&cached2.stdout).contains("unchanged"),
        "expected cached check reuse: {}",
        String::from_utf8_lossy(&cached2.stdout)
    );

    let _ = fs::remove_dir_all(&ws);
}

/// (b) Call-site hygiene: template-introduced binders in `let`, `handle`, `loop`, `match`,
///     `for-index`, `lambda` do NOT capture caller variables, while user-provided binder
///     names from pattern variables remain unrenamed.
#[test]
fn call_site_hygiene_let_handle_loop_match_and_user_binders() {
    let ws = make_tmp_workspace("call-hygiene");

    let mod_p = write_file(
        &ws,
        "hygiene.rkt",
        r#"#lang bedrock

(define-effect (Add [v : i64]) -> i64 #:call)
(define-union Opt (None) (Some [v : i64]))

(define-syntax-rule (swap-add a b)
  (let ([tmp a])
    (+ tmp b)))

(define-syntax-rule (with-offset off body ...)
  (handle (begin body ...)
    [(Add v) (+ off v)]))

(define-syntax-rule (sum-up-to n bonus)
  (loop ([i : u64 0] [acc : u64 0])
    #:invariant (<= i n)
    #:decreases (- n i)
    (if (< i n)
        (recur (+ i 1) (+ acc (+ i bonus)))
        acc)))

(define-syntax-rule (unwrap-plus opt fallback)
  (match opt
    [(Some v) (+ v fallback)]
    [(None) fallback]))

(define-syntax-rule (bind-user var-name init body)
  (let ([var-name init])
    body))

(export-c (test_let_hygiene) -> i64
  (let ([tmp : i64 100])
    ;; Must expand to `(let ([tmp#__m 5]) (+ tmp#__m tmp))` == 105, NOT 10!
    (swap-add 5 tmp)))

(export-c (test_handle_hygiene) -> i64
  ;; Caller variable has the exact same name `v` as the handle clause binder in `with-offset`!
  (let ([v : i64 50])
    (with-offset v
      (perform Add 7))))

(export-c (test_loop_hygiene) -> u64
  ;; Caller variables have the exact same names `i` and `acc` as the macro's loop vars!
  (let ([i : u64 10]
        [acc : u64 20])
    ;; Sum_{k=0..3} (k + (i + acc)) = (0+30) + (1+30) + (2+30) = 93
    (sum-up-to 3 (+ i acc))))

(export-c (test_match_hygiene) -> i64
  ;; Caller variable `v` has same name as match arm binder `v` in `unwrap-plus`!
  (let ([v : i64 40])
    (unwrap-plus (Some 2) v)))

(export-c (test_user_binder) -> i64
  (bind-user my-x 30 (+ my-x 12)))
"#,
    );

    assert_ok(
        &run_bedrockc_no_racket(&ws, &["check", "--no-cache", mod_p.to_str().unwrap()]),
        "check hygiene.rkt",
    );
    assert_interp_eq(&ws, &mod_p, "test_let_hygiene", &[], "105");
    assert_interp_eq(&ws, &mod_p, "test_handle_hygiene", &[], "57");
    assert_interp_eq(&ws, &mod_p, "test_loop_hygiene", &[], "93");
    assert_interp_eq(&ws, &mod_p, "test_match_hygiene", &[], "42");
    assert_interp_eq(&ws, &mod_p, "test_user_binder", &[], "42");

    let _ = fs::remove_dir_all(&ws);
}

/// (c) Definition-site hygiene: imported macro referencing unimported helper, struct, effect,
///     and private helper macro from defining module works under `only-in` and under local
///     shadowing at the call site, including `bedrock/std/sys` via `only-in`.
#[test]
fn definition_site_hygiene_only_in_unimported_helper_and_effect() {
    let ws = make_tmp_workspace("def-hygiene");

    write_file(
        &ws,
        "defmod.rkt",
        r#"#lang bedrock
(provide with-secret-tick
         run-secret-tick
         make-scaled
         bump-twice
         sum-all)

(define-effect (SecretTick) -> u64 #:call)
(define-const FACTOR : u64 10)
(define-struct HiddenPair [a : u64] [b : u64])

;; Private helper NOT provided by defmod.rkt!
(define-fn (private-scale [x : u64]) -> u64
  (* x FACTOR))

;; Public helper that performs the private effect `SecretTick`
(define-fn (run-secret-tick) -> u64
  #:effects (SecretTick)
  (+ (perform SecretTick) (perform SecretTick)))

;; Private helper macro NOT provided by defmod.rkt!
(define-syntax-rule (priv-bump x)
  (+ x 1))

;; Exported macros referencing private helper, effect, struct, const, and helper macro
(define-syntax-rule (with-secret-tick base body0 body ...)
  (handle (begin body0 body ...)
    [(SecretTick) (private-scale base)]))

(define-syntax-rule (make-scaled x y)
  (let ([p (HiddenPair (private-scale x) (private-scale y))])
    (+ (field p a) (field p b))))

(define-syntax-rule (bump-twice x)
  (priv-bump (priv-bump x)))

;; Self-recursive macro (tested under `rename-in`!)
(define-syntax sum-all
  (syntax-rules ()
    [(_ a) a]
    [(_ a b ...) (+ a (sum-all b ...))]))
"#,
    );

    let caller = write_file(
        &ws,
        "caller.rkt",
        r#"#lang bedrock
;; Caller ONLY imports the macros + `run-secret-tick` (NOT `SecretTick`, `private-scale`,
;; `HiddenPair`, `FACTOR`, or `priv-bump`), and even renames `sum-all` -> `my-sum`!
(require (only-in "defmod.rkt"
                  with-secret-tick
                  run-secret-tick
                  make-scaled
                  bump-twice
                  [sum-all my-sum])
         (only-in bedrock/std/sys
                  with-step-clock
                  step-clock-new
                  Clock))

(define-fn (test_def_hygiene_inner) -> u64
  ;; Shadow `private-scale` and `FACTOR` locally at the call site: must NOT capture macro refs!
  (let ([private-scale : u64 999]
        [FACTOR : u64 888])
    (let ([a : u64 (with-secret-tick 3 (run-secret-tick))] ; (3*10) + (3*10) = 60
          [b : u64 (make-scaled 2 5)]                      ; (2*10) + (5*10) = 70
          [c : u64 (bump-twice 40)]                        ; 42
          [d : u64 (my-sum 1 2 3 4)])                      ; 10
      (+ (+ (+ a b) c) (+ d (- private-scale private-scale))))))

(export-c (test_def_hygiene) -> u64
  (test_def_hygiene_inner))

(export-c (test_sys_only_in) -> i64
  ;; Notice `step-clock-next!` was NOT imported, yet `with-step-clock` works hygienically!
  (let ([clk (step-clock-new 100 5)])
    (with-step-clock clk
      (let ([t1 (perform Clock)]
            [t2 (perform Clock)]
            [t3 (perform Clock)])
        (+ (+ t1 t2) t3)))))
"#,
    );

    // Check uncached AND cached (testing Interface serialization of `MacroDef` + private dep retention!)
    assert_ok(
        &run_bedrockc_no_racket(&ws, &["check", "--no-cache", caller.to_str().unwrap()]),
        "check caller.rkt --no-cache",
    );
    assert_ok(
        &run_bedrockc_no_racket(&ws, &["check", caller.to_str().unwrap()]),
        "check caller.rkt cached #1",
    );
    assert_ok(
        &run_bedrockc_no_racket(&ws, &["check", caller.to_str().unwrap()]),
        "check caller.rkt cached #2",
    );

    // 60 + 70 + 42 + 10 = 182
    assert_interp_eq(&ws, &caller, "test_def_hygiene", &[], "182");
    // 100 + 105 + 110 = 315
    assert_interp_eq(&ws, &caller, "test_sys_only_in", &[], "315");

    // Also test modifying a macro in defmod.rkt invalidates cached check of caller.rkt!
    let def_src = fs::read_to_string(ws.join("defmod.rkt")).unwrap();
    write_file(&ws, "defmod.rkt", &def_src.replace("(+ x 1)", "(+ x 2)"));
    let recheck = run_bedrockc_no_racket(&ws, &["check", ws.join("defmod.rkt").to_str().unwrap()]);
    assert_ok(&recheck, "recheck edited defmod.rkt");
    assert!(
        String::from_utf8_lossy(&recheck.stdout).contains("Interface changed"),
        "editing exported native macro should mark interface changed: {}",
        String::from_utf8_lossy(&recheck.stdout)
    );
    // Now bump-twice adds 4 instead of 2: 60 + 70 + 44 + 10 = 184
    assert_interp_eq(&ws, &caller, "test_def_hygiene", &[], "184");

    let _ = fs::remove_dir_all(&ws);
}

/// (d) Top-level declaration macros (`define-struct #:invariant`, `(begin decl ...)`, `define-fn`).
#[test]
fn top_level_declaration_macros_invariant_and_begin() {
    let ws = make_tmp_workspace("top-decls");

    let defs = write_file(
        &ws,
        "defs.rkt",
        r#"#lang bedrock
(require (for-syntax racket/base))

(provide MAX_LEAF BoundedLeaf mk-const-fn get_magic get_double)

(define-const MAX_LEAF : u32 64)

;; Top-level macro expanding to `define-struct #:invariant`
(define-syntax def-bounded-leaf
  (syntax-rules ()
    [(_ name limit)
     (define-struct name #:layout c
       #:invariant (<= count limit)
       [count : u32]
       [keys  : (Array u64 64)])]))

(def-bounded-leaf BoundedLeaf MAX_LEAF)

;; Top-level macro expanding to `(begin ...)` with multiple declarations + param hygiene
(define-syntax-rule (mk-const-fn cname fname dbl-name val)
  (begin
    (define-const cname : u64 val)
    (define-fn (fname) -> u64 cname)
    (define-fn (dbl-name [x : u64]) -> u64
      (+ x cname))))

(mk-const-fn MAGIC_VAL get_magic get_double 21)
"#,
    );

    let ok_user = write_file(
        &ws,
        "ok_user.rkt",
        r#"#lang bedrock
(require "defs.rkt")

(define-fn (last_key [leaf : (Ref BoundedLeaf)]) -> u64
  (if (> (field leaf count) 0)
      (let ([c (field leaf count)])
        ;; Proved solely via macro-generated `BoundedLeaf` #:invariant!
        (array-ref (field leaf keys) (zext u64 (- c 1))))
      0))

(export-c (run_ok) -> u64
  (let ([leaf (BoundedLeaf 3 (array-repeat 42 64))])
    (+ (last_key leaf) (+ (get_magic) (get_double 10)))))
"#,
    );

    let bad_user = write_file(
        &ws,
        "bad_user.rkt",
        r#"#lang bedrock
(require "defs.rkt")

(define-fn (bad_ctor) -> BoundedLeaf
  (BoundedLeaf 65 (array-repeat 0 64)))
"#,
    );

    assert_ok(
        &run_bedrockc_no_racket(&ws, &["check", "--no-cache", defs.to_str().unwrap()]),
        "check defs.rkt",
    );
    assert_ok(
        &run_bedrockc_no_racket(&ws, &["check", "--no-cache", ok_user.to_str().unwrap()]),
        "check ok_user.rkt",
    );
    // 42 + 21 + (10 + 21) = 94
    assert_interp_eq(&ws, &ok_user, "run_ok", &[], "94");

    assert_err_contains(
        &run_bedrockc_no_racket(&ws, &["check", "--no-cache", bad_user.to_str().unwrap()]),
        "struct invariant (#:invariant)",
        "refute invalid macro-generated struct invariant",
    );

    let _ = fs::remove_dir_all(&ws);
}

/// (e) `#lang bedrock/package` export enforcement on native macros.
#[test]
fn package_export_enforcement_on_macros() {
    let ws = make_tmp_workspace("pkg-macros");

    write_file(
        &ws,
        "pkg_a/api.rkt",
        r#"#lang bedrock
(provide pub-double priv-triple)

(define-fn (secret-two) -> u64 2)

(define-syntax-rule (pub-double x)
  (* x (secret-two)))

(define-syntax-rule (priv-triple x)
  (* x 3))
"#,
    );

    write_file(
        &ws,
        "pkg_a/sub.rkt",
        r#"#lang bedrock
(provide entry-inc entry-hidden-mac)

(define-syntax-rule (entry-inc x) (+ x 1))
(define-syntax-rule (entry-hidden-mac x) (+ x 99))
"#,
    );

    write_file(
        &ws,
        "pkg_a/main.rkt",
        r#"#lang bedrock/package
(package pkg_a
  (deps)
  (unsafe none)
  (exports
    (from "api.rkt" pub-double))
  (entry "sub.rkt"
    entry-inc))
"#,
    );

    write_file(
        &ws,
        "pkg_b/main.rkt",
        r#"#lang bedrock/package
(package pkg_b
  (deps pkg_a)
  (unsafe none)
  (exports
    (from "ok.rkt" run_ok)))
"#,
    );

    let ok_b = write_file(
        &ws,
        "pkg_b/ok.rkt",
        r#"#lang bedrock
(require "../pkg_a/main.rkt"
         "../pkg_a/sub.rkt")
(provide run_ok)

(export-c (run_ok [x : u64]) -> u64
  (entry-inc (pub-double x)))
"#,
    );

    let bad_root_b = write_file(
        &ws,
        "pkg_b/bad_root.rkt",
        r#"#lang bedrock
(require "../pkg_a/main.rkt")
(define-fn (f [x : u64]) -> u64 (priv-triple x))
"#,
    );

    let bad_entry_b = write_file(
        &ws,
        "pkg_b/bad_entry.rkt",
        r#"#lang bedrock
(require "../pkg_a/sub.rkt")
(define-fn (f [x : u64]) -> u64 (entry-hidden-mac x))
"#,
    );

    assert_ok(
        &run_bedrockc_no_racket(&ws, &["check", "--no-cache", ok_b.to_str().unwrap()]),
        "pkg_b/ok.rkt using exported macros",
    );
    // (10 * 2) + 1 = 21
    assert_interp_eq(&ws, &ok_b, "run_ok", &["10"], "21");

    assert_err_contains(
        &run_bedrockc_no_racket(&ws, &["check", "--no-cache", bad_root_b.to_str().unwrap()]),
        "unknown function `priv-triple`",
        "unexported root macro rejected",
    );
    assert_err_contains(
        &run_bedrockc_no_racket(&ws, &["check", "--no-cache", bad_entry_b.to_str().unwrap()]),
        "unknown function `entry-hidden-mac`",
        "unexported entry macro rejected",
    );

    let _ = fs::remove_dir_all(&ws);
}

/// (f) Expansion recursion depth guard (max 256) and clear diagnostics on macro errors.
#[test]
fn recursion_depth_guard_and_macro_errors() {
    let ws = make_tmp_workspace("depth-guard");

    let direct_inf = write_file(
        &ws,
        "direct_inf.rkt",
        r#"#lang bedrock
(define-syntax-rule (boom x) (boom x))
(define-fn (f [x : u64]) -> u64 (boom x))
"#,
    );

    let indirect_inf = write_file(
        &ws,
        "indirect_inf.rkt",
        r#"#lang bedrock
(define-syntax-rule (grow x) (+ 1 (grow x)))
(define-fn (f [x : u64]) -> u64 (grow x))
"#,
    );

    let top_inf = write_file(
        &ws,
        "top_inf.rkt",
        r#"#lang bedrock
(define-syntax-rule (decl-inf x) (decl-inf x))
(decl-inf 1)
"#,
    );

    let bad_ellipsis = write_file(
        &ws,
        "bad_ellipsis.rkt",
        r#"#lang bedrock
(define-syntax-rule (zip (a ...) (b ...)) (+ 0 (+ a b) ...))
(define-fn (f) -> u64 (zip (1 2) (3 4 5)))
"#,
    );

    assert_err_contains(
        &run_bedrockc_no_racket(&ws, &["check", "--no-cache", direct_inf.to_str().unwrap()]),
        "macro expansion depth limit (256) exceeded",
        "direct self-recursive expr macro",
    );
    assert_err_contains(
        &run_bedrockc_no_racket(&ws, &["check", "--no-cache", indirect_inf.to_str().unwrap()]),
        "macro expansion depth limit (256) exceeded",
        "indirect self-recursive expr macro",
    );
    assert_err_contains(
        &run_bedrockc_no_racket(&ws, &["check", "--no-cache", top_inf.to_str().unwrap()]),
        "macro expansion depth limit (256) exceeded",
        "self-recursive top-level decl macro",
    );
    assert_err_contains(
        &run_bedrockc_no_racket(&ws, &["check", "--no-cache", bad_ellipsis.to_str().unwrap()]),
        "mismatched ellipsis lengths",
        "mismatched parallel ellipsis lengths",
    );

    let _ = fs::remove_dir_all(&ws);
}

/// (g) `bedrock/std/sys.rkt` (and all of `bedrock/std/`) compiles with ZERO Racket
///     (`was_expanded == false`) and `test-sys` exercises all 9 handler macros!
#[test]
fn std_sys_zero_racket_and_test_sys() {
    let root = repo_root();

    // 1. Check bedrock/std/sys.rkt directly with RACKET disabled and --no-cache!
    let sys_path = root.join("bedrock/std/sys.rkt");
    assert_ok(
        &run_bedrockc_no_racket(&root, &["check", "--no-cache", sys_path.to_str().unwrap()]),
        "check bedrock/std/sys.rkt (zero Racket)",
    );

    // 2. Run a full `test-sys` suite exercising ALL 9 `bedrock/std/sys` handler macros
    //    via `bedrockc test --mode interp --no-cache` with ZERO Racket!
    let ws = make_tmp_workspace("test-sys");
    let test_sys = write_file(
        &ws,
        "test_sys.rkt",
        r#"#lang bedrock
(require bedrock/std/sys)

(define-test test-fixed-clock-and-nanos
  (and (with-fixed-clock 1700000000 (= (perform Clock) 1700000000))
       (with-fixed-clock-nanos 99999 (= (perform ClockNanos) 99999))))

(define-test test-step-clock
  (let ([clk (step-clock-new 100 5)])
    (with-step-clock clk
      (let ([a (perform Clock)]
            [b (perform Clock)]
            [c (perform Clock)])
        (and (= a 100) (and (= b 105) (= c 110)))))))

(define-test test-fixed-and-seeded-random
  (let ([r1 (seeded-rng-new 777)]
        [r2 (seeded-rng-new 777)])
    (let ([f (with-fixed-random 12345 (perform Random))]
          [a (with-seeded-random r1 (perform Random))]
          [b (with-seeded-random r2 (perform Random))])
      (and (= f 12345) (and (= a b) (!= a 0))))))

(define-test test-empty-and-mem-env-with-binder-hygiene
  ;; Deliberately name our MemEnv variable `k` to verify `with-mem-env`'s handler binder `k`
  ;; does NOT capture the caller's `env-var`!
  (let ([k (mem-env-new)]
        [key (array-make (trunc u8 72) (trunc u8 73))]
        [val (array-make (trunc u8 65) (trunc u8 66) (trunc u8 67))]
        [out (array-repeat (trunc u8 0) 8)])
    (let-view ([ks (array-slice key)]
               [vs (array-slice val)])
      (mem-env-set! k ks 2 vs 3)
      (let-view #:mut ([os (array-slice out)])
        (let ([missing (with-empty-env (perform EnvGet ks 2 os 8))]
              [got     (with-mem-env k (perform EnvGet ks 2 os 8))])
          (and (= missing -1)
               (and (= got 3)
                    (= (slice-ref os 0) (trunc u8 65)))))))))

(define-test test-mem-file-roundtrip
  (let ([mf (mem-file-new)]
        [path (array-make (trunc u8 102))]
        [wbuf (array-make (trunc u8 11) (trunc u8 22) (trunc u8 33) (trunc u8 44))]
        [rbuf (array-repeat (trunc u8 0) 4)])
    (with-mem-file mf
      (let-view ([ps (array-slice path)]
                 [ws (array-slice wbuf)])
        (let-view #:mut ([rs (array-slice rbuf)])
          (let ([fd (perform FsOpen ps 1)])
            (let ([wn (perform FsPwrite fd ws 4 0)]
                  [fs (perform FsFsync fd)]
                  [sz (perform FsSize fd)]
                  [rn (perform FsPread fd rs 4 0)]
                  [tr (perform FsTruncate fd 2)]
                  [sz2 (perform FsSize fd)]
                  [cl (perform FsClose fd)])
              (and (= wn 4)
                   (and (= fs 0)
                        (and (= sz 4)
                             (and (= rn 4)
                                  (and (= tr 0)
                                       (and (= sz2 2)
                                            (and (= cl 0)
                                                 (= (slice-ref rs 2) (trunc u8 33))))))))))))))))

(define-test test-mem-object-store-roundtrip
  (let ([os (mem-obj-store-new)]
        [key (array-make (trunc u8 107) (trunc u8 49))]
        [dat (array-make (trunc u8 10) (trunc u8 20) (trunc u8 30))]
        [out (array-repeat (trunc u8 0) 8)])
    (with-mem-object-store os
      (let-view ([ks (array-slice key)]
                 [ds (array-slice dat)])
        (let-view #:mut ([outs (array-slice out)])
          (let ([p (perform ObjPut ks 2 ds 3)]
                [g (perform ObjGetRange ks 2 1 2 outs 8)]
                [d (perform ObjDelete ks 2)])
            (and (>= p 0)
                 (and (= g 2)
                      (and (= d 0)
                           (and (= (slice-ref outs 0) (trunc u8 20))
                                (= (slice-ref outs 1) (trunc u8 30))))))))))))

(define-test test-with-sys-and-fs-write-atomic
  (let ([fs (mem-file-new)])
    (let-view ([(p plen) (slice-lit "/a.txt")]
               [(b1 b1len) (slice-lit "hi")]
               [(b2 b2len) (slice-lit "ignored")])
      (let ([ok-anon
             (with-sys ([#:mem-file] [#:clock-nanos 0])
               (handle (begin (fs-write-atomic! p plen b1 b1len)
                              (= (perform ClockNanos) 0))
                 [(IoError) #f]))]
            [ok-named
             (with-sys ([#:mem-file fs] [#:clock-nanos 42])
               (handle (begin (fs-write-atomic! p plen b1 b1len)
                              (= (perform ClockNanos) 42))
                 [(IoError) #f]))])
        (mem-file-set-fail-on-fsync! fs #t)
        (let ([ok-fault
               (with-sys ([#:mem-file fs] [#:clock-nanos 99])
                 (handle (begin (fs-write-atomic! p plen b2 b2len) #f)
                   [(IoError) #t]))])
          (and ok-anon
               ok-named
               ok-fault
               (= (mem-file-size fs) 2)
               (= (mem-file-byte-at fs 0) 104)
               (= (mem-file-byte-at fs 1) 105)
               (= (mem-file-fsync-count fs) 1)))))))
"#,
    );

    let out = run_bedrockc_no_racket(
        &ws,
        &[
            "test",
            "--mode",
            "interp",
            "--no-cache",
            test_sys.to_str().unwrap(),
        ],
    );
    assert_ok(&out, "bedrockc test --mode interp test_sys.rkt (zero Racket)");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("7 passed, 0 failed"),
        "expected all 7 test-sys tests to pass, got:\n{}",
        stdout
    );

    let _ = fs::remove_dir_all(&ws);
}

/// (h) Fallback to Racket still works cleanly for procedural `syntax-case` macros and `#lang db/*`.
#[test]
fn racket_fallback_for_procedural_macros_and_dsl() {
    let ws = make_tmp_workspace("racket-fallback");

    // 1. Procedural macro (`define-syntax (id stx)` + `syntax-case`) falls back to Racket!
    write_file(
        &ws,
        "proc_mac.rkt",
        r#"#lang bedrock
(require (for-syntax racket/base))
(provide add-const)
(define-syntax (add-const stx)
  (syntax-case stx ()
    [(_ x) #'(+ x 7)]))
"#,
    );
    let proc_user = write_file(
        &ws,
        "proc_user.rkt",
        r#"#lang bedrock
(require "proc_mac.rkt")
(export-c (f [x : u64]) -> u64 (add-const x))
"#,
    );
    let out = run_bedrockc_with_racket(
        &ws,
        &[
            "interp",
            "--no-cache",
            proc_user.to_str().unwrap(),
            "--fn",
            "f",
            "--arg",
            "35",
        ],
    );
    assert_ok(&out, "procedural syntax-case macro via Racket fallback");
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("42"),
        "expected 42, got: {}",
        String::from_utf8_lossy(&out.stdout)
    );

    // 2. `#lang db/*` DSL file still falls back to Racket and checks cleanly!
    #[cfg(unix)]
    {
        let db_link = ws.join("db");
        let _ = std::os::unix::fs::symlink(repo_root().join("db"), &db_link);
    }
    let dsl_file = write_file(
        &ws,
        "mini_fmt.rkt",
        r#"#lang db/format
(define-effect Corrupt #:abort)
(define-varint-codec #:abort Corrupt)
"#,
    );
    let out = run_bedrockc_with_racket(&ws, &["check", "--no-cache", dsl_file.to_str().unwrap()]);
    assert_ok(&out, "#lang db/format fallback via Racket");

    let _ = fs::remove_dir_all(&ws);
}

/// (i) Macro-generated `define-fn` / `export-c` headers rename dependent slice length
///     parameters (`[s : (Ref (Slice u8 n))] [n : u64]`) consistently across sibling params,
///     and hygienic `bytes-sugar` forms (`slice-eq-ci-lit?`, `bytes-lit`, `bytes-eq-lit?`)
///     expand cleanly across modules even when the caller imports neither `bytes-sugar` nor
///     the helper bytes module.
#[test]
fn macro_dependent_slice_param_and_bytes_sugar_hygiene() {
    let ws = make_tmp_workspace("dep-slice-hygiene");

    write_file(
        &ws,
        "mini_bytes.rkt",
        r#"#lang bedrock
(provide MiniBytes bytes-empty bytes-from-slice bytes-len bytes-get)

(define-struct MiniBytes #:layout c
  [len : u64]
  [b0  : u8]
  [b1  : u8])

(define-fn (bytes-empty) -> MiniBytes
  (MiniBytes 0 0 0))

(define-fn (bytes-from-slice [s : (Ref (Slice u8 n))] [n : u64]) -> MiniBytes
  (MiniBytes n
             (if (> n 0) (slice-ref s 0) 0)
             (if (> n 1) (slice-ref s 1) 0)))

(define-fn (bytes-len [b : (Ref MiniBytes)]) -> u64
  (field b len))

(define-fn (bytes-get [b : (Ref MiniBytes)] [i : u64]) -> u8
  (if (= i 0) (field b b0) (field b b1)))
"#,
    );
    write_file(
        &ws,
        "helpers.rkt",
        r#"#lang bedrock
(require bedrock/std/bytes-sugar "mini_bytes.rkt")
(provide export-slice-check check-ci check-bytes-ok)

(define-syntax-rule (check-ci s n lit)
  (slice-eq-ci-lit? s n lit))

(define-syntax-rule (check-bytes-ok)
  (let ([b (bytes-lit "ok")])
    (if (bytes-eq-lit? b "ok") 1 0)))

(define-syntax-rule (export-slice-check)
  (begin
    (define-fn (helper [s : (Ref (Slice u8 n))] [n : u64]) -> i32
      (if (check-ci s n "ok") (check-bytes-ok) 0))
    (export-c (c_check [s : (Ref (Slice u8 n))] [n : u64]) -> i32
      (helper s n))))
"#,
    );
    let user = write_file(
        &ws,
        "user.rkt",
        r#"#lang bedrock
(require "helpers.rkt")
(export-slice-check)
"#,
    );

    assert_ok(
        &run_bedrockc_no_racket(&ws, &["check", "--no-cache", user.to_str().unwrap()]),
        "macro-generated export-c with dependent slice length & cross-module bytes-sugar (zero Racket)",
    );

    let _ = fs::remove_dir_all(&ws);
}
