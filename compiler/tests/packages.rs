use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn make_tmp_workspace(label: &str) -> PathBuf {
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "bedrock-pkg-test-{}-{}-{}",
        label,
        std::process::id(),
        seq
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp workspace");
    dir
}

fn write_file(root: &Path, rel: &str, content: &str) {
    let p = root.join(rel);
    if let Some(par) = p.parent() {
        fs::create_dir_all(par).expect("mkdir parent");
    }
    fs::write(&p, content).expect("write test file");
}

fn run_bedrockc(args: &[&str]) -> Output {
    let bin = env!("CARGO_BIN_EXE_bedrockc");
    Command::new(bin)
        .args(args)
        .output()
        .expect("run bedrockc")
}

fn check_file(path: &Path) -> Output {
    run_bedrockc(&["check", "--no-cache", path.to_str().unwrap()])
}

fn assert_ok(out: &Output, label: &str) {
    if !out.status.success() {
        panic!(
            "{} unexpectedly failed (status {:?}):\n--- stdout ---\n{}\n--- stderr ---\n{}",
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
            "{} unexpectedly succeeded (expected error containing {:?})",
            label, expected
        );
    }
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains(expected),
        "{} stderr did not contain {:?}:\n{}",
        label,
        expected,
        stderr
    );
}

#[test]
fn package_exports_entries_opaque_and_boundaries() {
    let ws = make_tmp_workspace("core");

    // Package `alpha`: internal helper + public root export + public sub-entry + opaque struct & union
    write_file(
        &ws,
        "alpha/internal.rkt",
        r#"#lang bedrock
(provide secret-const secret-add SecretBox secret-box-new)
(define-const secret-const : u64 41)
(define-struct SecretBox [v : u64])
(define-fn (secret-add [x : u64]) -> u64 (+ x secret-const))
(define-fn (secret-box-new [v : u64]) -> SecretBox (SecretBox v))
"#,
    );

    write_file(
        &ws,
        "alpha/api.rkt",
        r#"#lang bedrock
(require "internal.rkt")
(provide Token TokenState token-new token-val token-peek-sibling
         state-ready state-is-ready? TransparentPt pt-new)

(define-struct Token [raw : u64])
(define-struct TransparentPt [x : u64] [y : u64])
(define-union TokenState
  (Idle)
  (Ready [val : u64]))

(define-fn (token-new [v : u64]) -> Token (Token (secret-add v)))
(define-fn (token-val [t : (Ref Token)]) -> u64 (field t raw))
(define-fn (token-peek-sibling [v : u64]) -> u64
  (let ([b (secret-box-new v)])
    (field b v)))
(define-fn (state-ready [v : u64]) -> TokenState (Ready v))
(define-fn (state-is-ready? [s : (Ref TokenState)]) -> bool
  (match s
    [(Idle) #f]
    [(Ready _v) #t]))
(define-fn (pt-new [x : u64] [y : u64]) -> TransparentPt (TransparentPt x y))
"#,
    );

    // Sibling inside `alpha` CAN construct and access fields of `Token` even though `Token` is exported `(opaque Token)`!
    write_file(
        &ws,
        "alpha/sub.rkt",
        r#"#lang bedrock
(require "api.rkt")
(provide sub-bump sub-hidden)

(define-fn (sub-bump [t : (Ref Token)]) -> Token
  (Token (+ (field t raw) 1)))

(define-fn (sub-hidden [x : u64]) -> u64 (+ x 99))
"#,
    );

    write_file(
        &ws,
        "alpha/main.rkt",
        r#"#lang bedrock/package

(package alpha
  (description "Foundation test package")
  (deps)
  (unsafe none)
  (exports
    (from "api.rkt"
      (opaque Token)
      (opaque TokenState)
      token-new
      token-val
      token-peek-sibling
      state-ready
      state-is-ready?
      TransparentPt
      pt-new))
  (entry "sub.rkt"
    sub-bump))
"#,
    );

    // Package `beta` declares `(deps alpha)` and uses root + sub-entry + opaque types legitimately.
    write_file(
        &ws,
        "beta/main.rkt",
        r#"#lang bedrock/package

(package beta
  (deps alpha)
  (unsafe none)
  (exports
    (from "ok.rkt" run-ok)))
"#,
    );

    write_file(
        &ws,
        "beta/ok.rkt",
        r#"#lang bedrock
(require "../alpha/main.rkt"
         "../alpha/sub.rkt")
(provide run-ok)

(define-fn (run-ok [x : u64]) -> u64
  (let* ([t (token-new x)]
         [t2 (sub-bump t)]
         [s (state-ready (token-val t2))]
         [p (TransparentPt x 2)])
    (if (state-is-ready? s)
        (+ (token-val t2) (+ (field p x) (field p y)))
        0)))
"#,
    );

    // 1. Valid cross-package usage (root + sub-entry + opaque handle passing + transparent struct field) succeeds!
    assert_ok(&check_file(&ws.join("beta/ok.rkt")), "beta/ok.rkt");
    // Checking the package manifest directly also works!
    assert_ok(&check_file(&ws.join("alpha/main.rkt")), "alpha/main.rkt");
    assert_ok(&check_file(&ws.join("beta/main.rkt")), "beta/main.rkt");

    // 2. Requiring a private internal module of `alpha` fails!
    write_file(
        &ws,
        "beta/bad_private_mod.rkt",
        r#"#lang bedrock
(require "../alpha/internal.rkt")
(define-fn (f [x : u64]) -> u64 (secret-add x))
"#,
    );
    assert_err_contains(
        &check_file(&ws.join("beta/bad_private_mod.rkt")),
        "cannot require private module `internal.rkt` of package `alpha`",
        "private module require",
    );

    // 3. Using an unexported symbol from a public sub-entry (`sub-hidden` in `alpha/sub.rkt`) fails!
    write_file(
        &ws,
        "beta/bad_unexported_entry_sym.rkt",
        r#"#lang bedrock
(require "../alpha/sub.rkt")
(define-fn (f [x : u64]) -> u64 (sub-hidden x))
"#,
    );
    assert_err_contains(
        &check_file(&ws.join("beta/bad_unexported_entry_sym.rkt")),
        "unknown function `sub-hidden`",
        "unexported sub-entry symbol",
    );

    // 4. Reading a field of `(opaque Token)` outside `alpha` fails!
    write_file(
        &ws,
        "beta/bad_opaque_field.rkt",
        r#"#lang bedrock
(require "../alpha/main.rkt")
(define-fn (f [t : (Ref Token)]) -> u64 (field t raw))
"#,
    );
    assert_err_contains(
        &check_file(&ws.join("beta/bad_opaque_field.rkt")),
        "cannot access field `raw` of opaque struct `Token` outside its defining package `alpha`",
        "opaque struct field read",
    );

    // 5. Constructing `(opaque Token)` outside `alpha` fails!
    write_file(
        &ws,
        "beta/bad_opaque_make.rkt",
        r#"#lang bedrock
(require "../alpha/main.rkt")
(define-fn (f [x : u64]) -> Token (Token x))
"#,
    );
    assert_err_contains(
        &check_file(&ws.join("beta/bad_opaque_make.rkt")),
        "cannot directly construct opaque struct `Token` outside its defining package `alpha`",
        "opaque struct construction",
    );

    // 6. Mutating a field of `(opaque Token)` outside `alpha` fails!
    write_file(
        &ws,
        "beta/bad_opaque_set.rkt",
        r#"#lang bedrock
(require "../alpha/main.rkt")
(define-fn (f [t : (Mut Token)]) -> Unit (set-field! t raw 0))
"#,
    );
    assert_err_contains(
        &check_file(&ws.join("beta/bad_opaque_set.rkt")),
        "cannot mutate field `raw` of opaque struct `Token` outside its defining package `alpha`",
        "opaque struct field mutation",
    );

    // 7. Taking a `let-view` of a field of `(opaque Token)` outside `alpha` fails!
    write_file(
        &ws,
        "beta/bad_opaque_view.rkt",
        r#"#lang bedrock
(require "../alpha/main.rkt")
(define-fn (f [t : (Ref Token)]) -> u64
  (let-view ([r (field t raw)]) (deref r)))
"#,
    );
    assert_err_contains(
        &check_file(&ws.join("beta/bad_opaque_view.rkt")),
        "cannot take view of field `raw` of opaque struct `Token` outside its defining package `alpha`",
        "opaque struct let-view",
    );

    // 8. Pattern-matching `(opaque TokenState)` union outside `alpha` fails!
    write_file(
        &ws,
        "beta/bad_opaque_union_match.rkt",
        r#"#lang bedrock
(require "../alpha/main.rkt")
(define-fn (f [s : (Ref TokenState)]) -> u64
  (match s
    [(Idle) 0]
    [(Ready v) v]))
"#,
    );
    assert_err_contains(
        &check_file(&ws.join("beta/bad_opaque_union_match.rkt")),
        "cannot pattern-match opaque union `TokenState` outside its defining package `alpha`",
        "opaque union match",
    );

    // 9. Undeclared cross-package dependency fails!
    write_file(
        &ws,
        "gamma/main.rkt",
        r#"#lang bedrock/package
(package gamma (deps))
"#,
    );
    write_file(
        &ws,
        "gamma/bad_dep.rkt",
        r#"#lang bedrock
(require "../alpha/main.rkt")
(define-fn (f [x : u64]) -> u64 (token-val (token-new x)))
"#,
    );
    assert_err_contains(
        &check_file(&ws.join("gamma/bad_dep.rkt")),
        "package `gamma` requires from package `alpha`, which is not declared in `(deps ...)`",
        "undeclared package dependency",
    );

    // 10. `(unsafe none)` rejects `(require bedrock/unsafe)`!
    write_file(
        &ws,
        "beta/bad_unsafe.rkt",
        r#"#lang bedrock
(require bedrock/unsafe)
(define-fn (f [x : u64]) -> u64 x)
"#,
    );
    assert_err_contains(
        &check_file(&ws.join("beta/bad_unsafe.rkt")),
        "`(require bedrock/unsafe)` is disallowed in `bad_unsafe.rkt` by package `beta`'s `(unsafe ...)` policy",
        "unsafe policy violation",
    );

    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn package_cycles_cone_excludes_and_metadata_cli() {
    let ws = make_tmp_workspace("graph");

    // 1. Package-level cycle even when individual files are acyclic!
    write_file(
        &ws,
        "cyc_a/main.rkt",
        r#"#lang bedrock/package
(package cyc_a
  (deps cyc_b)
  (exports (from "a1.rkt" a1)))
"#,
    );
    write_file(
        &ws,
        "cyc_a/a1.rkt",
        r#"#lang bedrock
(provide a1)
(define-fn (a1 [x : u64]) -> u64 (+ x 1))
"#,
    );
    write_file(
        &ws,
        "cyc_a/a2.rkt",
        r#"#lang bedrock
(require "../cyc_b/main.rkt")
(define-fn (a2 [x : u64]) -> u64 (b1 x))
"#,
    );
    write_file(
        &ws,
        "cyc_b/main.rkt",
        r#"#lang bedrock/package
(package cyc_b
  (deps cyc_a)
  (exports (from "b1.rkt" b1)))
"#,
    );
    write_file(
        &ws,
        "cyc_b/b1.rkt",
        r#"#lang bedrock
(require "../cyc_a/main.rkt")
(provide b1)
(define-fn (b1 [x : u64]) -> u64 (a1 x))
"#,
    );

    assert_err_contains(
        &check_file(&ws.join("cyc_a/a2.rkt")),
        "cyclic package dependency: cyc_a -> cyc_b -> cyc_a",
        "package-level cycle",
    );

    // 2. Transitive `cone-excludes` violation caught both on compile and `metadata --check`!
    let ws2 = make_tmp_workspace("cone");
    write_file(
        &ws2,
        "leaf/main.rkt",
        r#"#lang bedrock/package
(package leaf (deps) (exports (from "l.rkt" leaf-fn)))
"#,
    );
    write_file(
        &ws2,
        "leaf/l.rkt",
        r#"#lang bedrock
(provide leaf-fn)
(define-fn (leaf-fn [x : u64]) -> u64 x)
"#,
    );
    write_file(
        &ws2,
        "mid/main.rkt",
        r#"#lang bedrock/package
(package mid (deps leaf) (exports (from "m.rkt" mid-fn)))
"#,
    );
    write_file(
        &ws2,
        "mid/m.rkt",
        r#"#lang bedrock
(require "../leaf/main.rkt")
(provide mid-fn)
(define-fn (mid-fn [x : u64]) -> u64 (leaf-fn x))
"#,
    );
    write_file(
        &ws2,
        "top/main.rkt",
        r#"#lang bedrock/package
(package top
  (deps mid)
  (cone-excludes leaf)
  (exports (from "t.rkt" top-fn)))
"#,
    );
    write_file(
        &ws2,
        "top/t.rkt",
        r#"#lang bedrock
(require "../mid/main.rkt")
(provide top-fn)
(define-fn (top-fn [x : u64]) -> u64 (mid-fn x))
"#,
    );

    assert_err_contains(
        &check_file(&ws2.join("top/t.rkt")),
        "package `top` declares `(cone-excludes ... leaf ...)`, but `leaf` is in its dependency cone: top -> mid -> leaf",
        "transitive cone-excludes on check",
    );
    assert_err_contains(
        &run_bedrockc(&["metadata", "--check", "--root", ws2.to_str().unwrap()]),
        "top -> mid -> leaf",
        "transitive cone-excludes on metadata --check",
    );

    // Fix top's cone-excludes -> metadata --json and --check both succeed!
    write_file(
        &ws2,
        "top/main.rkt",
        r#"#lang bedrock/package
(package top
  (deps mid)
  (exports (from "t.rkt" top-fn)))
"#,
    );
    let check_out = run_bedrockc(&["metadata", "--check", "--root", ws2.to_str().unwrap()]);
    assert_ok(&check_out, "metadata --check");
    let json_out = run_bedrockc(&["metadata", "--json", "--root", ws2.to_str().unwrap()]);
    assert_ok(&json_out, "metadata --json");
    let json_str = String::from_utf8_lossy(&json_out.stdout);
    assert!(json_str.contains("\"name\": \"leaf\""));
    assert!(json_str.contains("\"name\": \"mid\""));
    assert!(json_str.contains("\"name\": \"top\""));

    let _ = fs::remove_dir_all(&ws);
    let _ = fs::remove_dir_all(&ws2);
}
