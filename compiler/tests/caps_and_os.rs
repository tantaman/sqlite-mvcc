use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("repo root")
        .to_path_buf()
}

fn make_tmp_workspace(label: &str) -> PathBuf {
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "bedrock-caps-os-{}-{}-{}",
        label,
        std::process::id(),
        seq
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp workspace");
    // Symlink `bedrock` collection so `(require bedrock/std/...)` works from temp workspaces.
    #[cfg(unix)]
    std::os::unix::fs::symlink(repo_root().join("bedrock"), dir.join("bedrock"))
        .expect("symlink bedrock");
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

fn run_bedrockc_no_racket(args: &[&str]) -> Output {
    let bin = env!("CARGO_BIN_EXE_bedrockc");
    Command::new(bin)
        .args(args)
        .env("RACKET", "/nonexistent/racket-must-not-be-invoked")
        .output()
        .expect("run bedrockc")
}

fn check_no_cache(path: &Path) -> Output {
    run_bedrockc_no_racket(&["check", "--no-cache", path.to_str().unwrap()])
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
            "{} unexpectedly succeeded (expected error containing {:?})\nstdout: {}",
            label,
            expected,
            String::from_utf8_lossy(&out.stdout)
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

// ============================================================================
// 1. Package `(effects none)` / `(effects (allow ...))` Ceilings + Metadata
// ============================================================================

#[test]
fn package_effects_policy_and_metadata_json() {
    let ws = make_tmp_workspace("eff-policy");

    write_file(
        &ws,
        "effdefs/main.rkt",
        r#"#lang bedrock/package
(package effdefs
  (deps)
  (exports
    (from "defs.rkt" ExtCall ExtTaint do-ext-call do-ext-taint)))
"#,
    );
    write_file(
        &ws,
        "effdefs/defs.rkt",
        r#"#lang bedrock
(provide ExtCall ExtTaint do-ext-call do-ext-taint)
(define-effect (ExtCall) -> i64 #:call)
(define-effect ExtTaint #:taint)
(define-fn (do-ext-call) -> i64
  #:effects (ExtCall)
  (perform ExtCall))
(define-fn (do-ext-taint) -> i64
  #:effects (ExtTaint)
  (perform ExtTaint)
  7)
"#,
    );

    // `pure_pkg`: `(effects none)` allows local effects, rejects external effects.
    write_file(
        &ws,
        "pure_pkg/main.rkt",
        r#"#lang bedrock/package
(package pure_pkg
  (deps effdefs)
  (effects none)
  (exports (from "ok.rkt" use-local)))
"#,
    );
    let pure_ok = write_file(
        &ws,
        "pure_pkg/ok.rkt",
        r#"#lang bedrock
(provide use-local)
(define-effect LocalFail #:abort)
(define-fn (may-fail [x : i64]) -> i64
  #:effects (LocalFail)
  (if (= x 0) (perform LocalFail) (+ x 1)))
(define-fn (use-local [x : i64]) -> i64
  (handle (may-fail x) [(LocalFail) -1]))
"#,
    );
    assert_ok(&check_no_cache(&pure_ok), "local effect under (effects none)");

    let pure_bad_ext = write_file(
        &ws,
        "pure_pkg/bad_ext.rkt",
        r#"#lang bedrock
(require "../effdefs/main.rkt")
(define-fn (f) -> i64
  #:effects (ExtCall)
  (do-ext-call))
"#,
    );
    assert_err_contains(
        &check_no_cache(&pure_bad_ext),
        "external effect `ExtCall`",
        "external effect disallowed by (effects none)",
    );

    let pure_bad_export_taint = write_file(
        &ws,
        "pure_pkg/bad_taint.rkt",
        r#"#lang bedrock
(require "../effdefs/main.rkt")
(export-c (entry) -> i64
  (do-ext-taint))
"#,
    );
    assert_err_contains(
        &check_no_cache(&pure_bad_export_taint),
        "external effect `ExtTaint`",
        "external #:taint effect in export-c disallowed by (effects none)",
    );

    // `allow_pkg`: `(effects (allow ExtCall))` permits `ExtCall`, rejects `ExtTaint`.
    write_file(
        &ws,
        "allow_pkg/main.rkt",
        r#"#lang bedrock/package
(package allow_pkg
  (deps effdefs)
  (effects (allow ExtCall))
  (exports (from "ok.rkt" run-allowed)))
"#,
    );
    let allow_ok = write_file(
        &ws,
        "allow_pkg/ok.rkt",
        r#"#lang bedrock
(require "../effdefs/main.rkt")
(provide run-allowed)
(define-fn (run-allowed) -> i64
  (handle (do-ext-call) [(ExtCall) 42]))
"#,
    );
    assert_ok(&check_no_cache(&allow_ok), "allowed external effect");

    let allow_bad = write_file(
        &ws,
        "allow_pkg/bad.rkt",
        r#"#lang bedrock
(require "../effdefs/main.rkt")
(define-fn (f) -> i64
  #:effects (ExtTaint)
  (do-ext-taint))
"#,
    );
    assert_err_contains(
        &check_no_cache(&allow_bad),
        "external effect `ExtTaint`",
        "non-allowlisted external effect rejected",
    );

    // Verify metadata --json emits effectPolicy, importCPolicy, grants, importCModules.
    let meta_ws = std::env::temp_dir().join(format!(
        "bedrock-caps-meta-json-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&meta_ws);
    fs::create_dir_all(&meta_ws).expect("create meta_ws");
    write_file(
        &meta_ws,
        "p1/main.rkt",
        r#"#lang bedrock/package
(package p1
  (deps)
  (effects (allow OsClock))
  (import-c (allow ("ffi.rkt" "c_ok_*")))
  (exports (from "ffi.rkt" call-ok)))
"#,
    );
    write_file(
        &meta_ws,
        "p1/ffi.rkt",
        r#"#lang bedrock
(provide call-ok)
(import-c (c_ok_add [x : i32]) -> i32)
(define-fn (call-ok [x : i32]) -> i32 (c_ok_add x))
"#,
    );
    let meta = run_bedrockc_no_racket(&["metadata", "--json", "--root", meta_ws.to_str().unwrap()]);
    assert_ok(&meta, "metadata --json");
    let json = String::from_utf8_lossy(&meta.stdout);
    assert!(json.contains("\"effectPolicy\": [\"OsClock\"]"), "json: {json}");
    assert!(json.contains("\"importCPolicy\": [{\"file\": \"ffi.rkt\", \"symbols\": [\"c_ok_*\"]}]"), "json: {json}");
    assert!(json.contains("\"grants\": []"), "json: {json}");
    assert!(json.contains("\"importCModules\": [\"ffi.rkt\"]"), "json: {json}");

    let _ = fs::remove_dir_all(&ws);
    let _ = fs::remove_dir_all(&meta_ws);
}

// ============================================================================
// 2. Package `(import-c none)` / `(import-c (allow ("f.rkt" "foo_*")))`
// ============================================================================

#[test]
fn package_import_c_policy_ceilings() {
    let ws = make_tmp_workspace("import-c-policy");

    // Package with `(import-c none)` rejects any `import-c`.
    write_file(
        &ws,
        "no_ffi/main.rkt",
        r#"#lang bedrock/package
(package no_ffi
  (deps)
  (import-c none))
"#,
    );
    let no_ffi_bad = write_file(
        &ws,
        "no_ffi/bad.rkt",
        r#"#lang bedrock
(import-c (abs [x : i32]) -> i32)
(define-fn (f [x : i32]) -> i32 (abs x))
"#,
    );
    assert_err_contains(
        &check_no_cache(&no_ffi_bad),
        "disallowed in `bad.rkt` by package `no_ffi`'s `(import-c ...)` policy",
        "(import-c none) rejects import-c",
    );

    // Package with `(import-c (allow ("f.rkt" "foo_*" "exact_fn")))`
    write_file(
        &ws,
        "scoped/f.rkt",
        r#"#lang bedrock
(import-c (foo_one [x : i32]) -> i32)
(import-c (exact_fn [x : i32]) -> i32)
(define-fn (ok [x : i32]) -> i32 (+ (foo_one x) (exact_fn x)))
"#,
    );
    write_file(
        &ws,
        "scoped/main.rkt",
        r#"#lang bedrock/package
(package scoped
  (deps)
  (import-c (allow ("f.rkt" "foo_*" "exact_fn"))))
"#,
    );
    assert_ok(&check_no_cache(&ws.join("scoped/f.rkt")), "allowlisted import-c file & symbols");

    // Disallowed symbol in allowlisted file
    write_file(
        &ws,
        "scoped/f.rkt",
        r#"#lang bedrock
(import-c (bar_bad [x : i32]) -> i32)
(define-fn (f [x : i32]) -> i32 (bar_bad x))
"#,
    );
    assert_err_contains(
        &check_no_cache(&ws.join("scoped/f.rkt")),
        "C symbol `bar_bad` is disallowed in `f.rkt`",
        "disallowed import-c symbol",
    );

    // Alias spoofing via `#:c-name "system"` must also be caught!
    write_file(
        &ws,
        "scoped/f.rkt",
        r#"#lang bedrock
(import-c (foo_alias [x : i32]) -> i32 #:c-name "system")
(define-fn (f [x : i32]) -> i32 (foo_alias x))
"#,
    );
    assert_err_contains(
        &check_no_cache(&ws.join("scoped/f.rkt")),
        "C symbol `system` is disallowed in `f.rkt`",
        "#:c-name spoofing rejected",
    );

    // Disallowed file in same package even with matching symbol prefix
    let other_bad = write_file(
        &ws,
        "scoped/other.rkt",
        r#"#lang bedrock
(import-c (foo_one [x : i32]) -> i32)
(define-fn (f [x : i32]) -> i32 (foo_one x))
"#,
    );
    assert_err_contains(
        &check_no_cache(&other_bad),
        "C symbol `foo_one` is disallowed in `other.rkt`",
        "disallowed import-c file",
    );

    let _ = fs::remove_dir_all(&ws);
}

// ============================================================================
// 3. Transitive `(grant (via dep) (effects ...) (import-c ...))`
// ============================================================================

#[test]
fn package_transitive_grants_and_cache_invalidation() {
    let ws = make_tmp_workspace("grants");

    write_file(
        &ws,
        "caps/main.rkt",
        r#"#lang bedrock/package
(package caps
  (deps)
  (exports (from "caps.rkt" CapA CapB)))
"#,
    );
    write_file(
        &ws,
        "caps/caps.rkt",
        r#"#lang bedrock
(provide CapA CapB)
(define-effect CapA #:taint)
(define-effect CapB #:taint)
"#,
    );

    // `leaf` omits explicit `(effects ...)` and `(import-c ...)` (defaulting to Any),
    // but its actual code uses `CapA` and `import-c foo_leaf`.
    write_file(
        &ws,
        "leaf/main.rkt",
        r#"#lang bedrock/package
(package leaf
  (deps caps)
  (exports (from "leaf.rkt" leaf-op)))
"#,
    );
    write_file(
        &ws,
        "leaf/leaf.rkt",
        r#"#lang bedrock
(require "../caps/main.rkt")
(provide leaf-op)
(import-c (foo_leaf [x : i32]) -> i32 #:effects (CapA))
(define-fn (leaf-op [x : i32]) -> i32
  #:effects (CapA)
  (foo_leaf x))
"#,
    );

    // `mid` wraps `leaf`
    write_file(
        &ws,
        "mid/main.rkt",
        r#"#lang bedrock/package
(package mid
  (deps caps leaf)
  (exports (from "mid.rkt" mid-op)))
"#,
    );
    write_file(
        &ws,
        "mid/mid.rkt",
        r#"#lang bedrock
(require "../caps/main.rkt" "../leaf/main.rkt")
(provide mid-op)
(define-fn (mid-op [x : i32]) -> i32
  #:effects (CapA)
  (leaf-op x))
"#,
    );

    // `app` depends on `mid` and grants ONLY `(effects (allow CapB))` -> rejects `leaf`'s `CapA`!
    write_file(
        &ws,
        "app/main.rkt",
        r#"#lang bedrock/package
(package app
  (deps caps mid)
  (grant (via mid) (effects (allow CapB)) (import-c (allow "foo_*")))
  (exports (from "app.rkt" run-app)))
"#,
    );
    let app_rkt = write_file(
        &ws,
        "app/app.rkt",
        r#"#lang bedrock
(require "../caps/main.rkt" "../mid/main.rkt")
(provide run-app)
(define-fn (run-app [x : i32]) -> i32
  #:effects (CapA)
  (mid-op x))
"#,
    );
    assert_err_contains(
        &check_no_cache(&app_rkt),
        "grants `(via mid)` effects",
        "over-privileged transitive effect rejected",
    );

    // Grant allows `CapA`, but `(import-c none)` -> rejects `leaf`'s `foo_leaf`!
    write_file(
        &ws,
        "app/main.rkt",
        r#"#lang bedrock/package
(package app
  (deps caps mid)
  (grant (via mid) (effects (allow CapA)) (import-c none))
  (exports (from "app.rkt" run-app)))
"#,
    );
    assert_err_contains(
        &check_no_cache(&app_rkt),
        "grants `(via mid)` import-c",
        "over-privileged transitive import-c rejected",
    );

    // Properly bounded grant -> SUCCEEDS (test both cold AND cached!).
    write_file(
        &ws,
        "app/main.rkt",
        r#"#lang bedrock/package
(package app
  (deps caps mid)
  (grant (via mid) (effects (allow CapA)) (import-c (allow "foo_*")))
  (exports (from "app.rkt" run-app)))
"#,
    );
    assert_ok(&check_no_cache(&app_rkt), "properly bounded grant (no-cache)");

    let cache_dir = ws.join(".cache");
    let run_cached = |p: &Path| {
        Command::new(env!("CARGO_BIN_EXE_bedrockc"))
            .args(["check", "--no-importers", p.to_str().unwrap()])
            .env("RACKET", "/nonexistent/racket-must-not-be-invoked")
            .env("BEDROCK_CACHE_DIR", &cache_dir)
            .output()
            .expect("run bedrockc cached")
    };
    assert_ok(&run_cached(&app_rkt), "properly bounded grant (cold cache)");
    assert_ok(&run_cached(&app_rkt), "properly bounded grant (warm cache)");

    // Tighten grant after warm cache -> MUST immediately fail!
    write_file(
        &ws,
        "app/main.rkt",
        r#"#lang bedrock/package
(package app
  (deps caps mid)
  (grant (via mid) (effects none) (import-c (allow "foo_*")))
  (exports (from "app.rkt" run-app)))
"#,
    );
    assert_err_contains(
        &run_cached(&app_rkt),
        "grants `(via mid)` effects",
        "tightened grant invalidates warm check cache",
    );

    let _ = fs::remove_dir_all(&ws);
}

// ============================================================================
// 4. `#:taint` Capability Effect CANNOT Be Silenced by `(handle ...)`
// ============================================================================

#[test]
fn taint_effect_cannot_be_handled_or_silenced() {
    let ws = make_tmp_workspace("taint");

    let bad_handle = write_file(
        &ws,
        "bad_handle.rkt",
        r#"#lang bedrock
(define-effect SecretCap #:taint)
(import-c (do_secret) -> i64 #:effects (SecretCap))
(define-fn (try-silence) -> i64
  (handle (do_secret)
    [(SecretCap) (void)]))
"#,
    );
    assert_err_contains(
        &check_no_cache(&bad_handle),
        "cannot handle `#:taint` capability effect `SecretCap`",
        "handle rejects #:taint effect",
    );

    let bad_handle_os = write_file(
        &ws,
        "bad_handle_os.rkt",
        r#"#lang bedrock
(require bedrock/std/os)
(define-fn (try-silence-os) -> u64
  (handle (os-clock-monotonic-ns)
    [(OsClock) (void)]))
"#,
    );
    assert_err_contains(
        &check_no_cache(&bad_handle_os),
        "cannot handle `#:taint` capability effect `OsClock`",
        "handle rejects OsClock #:taint effect",
    );

    let bad_missing = write_file(
        &ws,
        "bad_missing.rkt",
        r#"#lang bedrock
(require bedrock/std/os)
(define-fn (sneaky-clock) -> u64
  (os-clock-monotonic-ns))
"#,
    );
    assert_err_contains(
        &check_no_cache(&bad_missing),
        "unhandled effect `OsClock`",
        "define-fn must declare OsClock",
    );

    let ok_prop = write_file(
        &ws,
        "ok_prop.rkt",
        r#"#lang bedrock
(require bedrock/std/os)
(define-fn (declared-clock) -> u64
  #:effects (OsClock)
  (os-clock-monotonic-ns))
(export-c (main) -> i32
  (if (> (declared-clock) 0) 0 1))
"#,
    );
    assert_ok(&check_no_cache(&ok_prop), "declared #:taint propagates to export-c root");

    let _ = fs::remove_dir_all(&ws);
}

// ============================================================================
// 5. Opt-in `bedrock/std/str.rkt`: 0 unsafe, 0 Racket, interp + native tests
// ============================================================================

#[test]
fn std_str_zero_unsafe_zero_racket_interp_and_native() {
    let repo = repo_root();
    let str_path = repo.join("bedrock/std/str.rkt");

    // 1. Check & audit str.rkt with Racket completely disabled
    assert_ok(&check_no_cache(&str_path), "check bedrock/std/str.rkt zero-Racket");
    let audit = run_bedrockc_no_racket(&["audit", str_path.to_str().unwrap()]);
    assert_ok(&audit, "audit bedrock/std/str.rkt");
    let audit_txt = String::from_utf8_lossy(&audit.stdout);
    assert!(
        !audit_txt.contains("str.rkt") || !audit_txt.contains("Unsafe Blocks"),
        "str.rkt must have 0 unsafe: {audit_txt}"
    );
    // Double-check non-comment code itself has zero unsafe / import-c
    let str_src = fs::read_to_string(&str_path).unwrap();
    let code_only: String = str_src
        .lines()
        .filter(|l| !l.trim_start().starts_with(';'))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(!code_only.contains("bedrock/unsafe"), "str.rkt must not require bedrock/unsafe");
    assert!(!code_only.contains("(import-c"), "str.rkt must not use import-c");

    // 2. Comprehensive test suite run in BOTH interp AND native!
    let ws = make_tmp_workspace("str-tests");
    let test_file = write_file(
        &ws,
        "str_tests.rkt",
        r#"#lang bedrock
(require bedrock/std/str
         bedrock/std/vec
         bedrock/std/option
         bedrock/std/result)

(define-test utf8-valid-ascii-and-multibyte
  (let ([ok1 (let-view ([s (slice-lit "hello, bedrock world! 0123456789")])
               (and (str-utf8-valid? s 32)
                    (= (str-char-count s 32) 32)
                    (str-is-char-boundary? s 32 0)
                    (str-is-char-boundary? s 32 16)
                    (str-is-char-boundary? s 32 32)))]
        ;; "é€😀" = [C3 A9] [E2 82 AC] [F0 9F 98 80] = 9 bytes, 3 chars
        [ok2 (var ([buf : (Array u8 9) (array-make #xC3 #xA9 #xE2 #x82 #xAC #xF0 #x9F #x98 #x80)])
               (let-view ([s (array-slice buf)])
                 (and (str-utf8-valid? s 9)
                      (= (str-char-count s 9) 3)
                      (str-is-char-boundary? s 9 0)
                      (not (str-is-char-boundary? s 9 1))
                      (str-is-char-boundary? s 9 2)
                      (not (str-is-char-boundary? s 9 3))
                      (str-is-char-boundary? s 9 5)
                      (str-is-char-boundary? s 9 9))))])
    (and ok1 ok2)))

(define-test utf8-rejects-surrogates-overlong-truncated-stray
  ;; Overlong '/': 0xC0 0xAF
  (let ([bad-overlong2 (var ([b : (Array u8 2) (array-make #xC0 #xAF)])
                         (let-view ([s (array-slice b)])
                           (match (str-utf8-validate s 2)
                             [(Err e) (and (= (field e offset) 0) (= (field e kind) UTF8_ERR_OVERLONG))]
                             [(Ok _u) #f])))]
        ;; Overlong 3-byte: 0xE0 0x80 0xAF
        [bad-overlong3 (var ([b : (Array u8 3) (array-make #xE0 #x80 #xAF)])
                         (let-view ([s (array-slice b)])
                           (match (str-utf8-validate s 3)
                             [(Err e) (= (field e kind) UTF8_ERR_OVERLONG)]
                             [(Ok _u) #f])))]
        ;; UTF-16 surrogate U+D800: 0xED 0xA0 0x80
        [bad-surrogate (var ([b : (Array u8 3) (array-make #xED #xA0 #x80)])
                         (let-view ([s (array-slice b)])
                           (match (str-utf8-validate s 3)
                             [(Err e) (= (field e kind) UTF8_ERR_SURROGATE)]
                             [(Ok _u) #f])))]
        ;; Out-of-range U+110000: 0xF4 0x90 0x80 0x80
        [bad-oor (var ([b : (Array u8 4) (array-make #xF4 #x90 #x80 #x80)])
                   (let-view ([s (array-slice b)])
                     (match (str-utf8-validate s 4)
                       [(Err e) (= (field e kind) UTF8_ERR_OUT_OF_RANGE)]
                       [(Ok _u) #f])))]
        ;; Truncated 3-byte sequence
        [bad-trunc (var ([b : (Array u8 2) (array-make #xE2 #x82)])
                     (let-view ([s (array-slice b)])
                       (match (str-utf8-validate s 2)
                         [(Err e) (= (field e kind) UTF8_ERR_TRUNCATED)]
                         [(Ok _u) #f])))]
        ;; Unexpected continuation byte
        [bad-cont (var ([b : (Array u8 1) (array-make #x80)])
                    (let-view ([s (array-slice b)])
                      (match (str-utf8-validate s 1)
                        [(Err e) (= (field e kind) UTF8_ERR_UNEXPECTED_CONT)]
                        [(Ok _u) #f])))])
    (and bad-overlong2 bad-overlong3 bad-surrogate bad-oor bad-trunc bad-cont)))

(define-test utf8-encode-decode-roundtrip
  (var ([buf : (Array u8 4) (array-repeat (trunc u8 0) 4)])
    (let* ([check-cp
            (lambda ([cp : u32] [exp-len : u64])
              (let ([n (let-view #:mut ([ms (array-slice buf)])
                         (str-encode-char! cp ms 4))])
                (and (= n exp-len)
                     (<= n 4)
                     (let-view ([rs (array-slice buf)]
                                [sub (sub-slice rs 0 n)])
                       (match (str-decode-char sub n 0)
                         [(Some step) (and (= (field step cp) cp) (= (field step next) exp-len))]
                         [(None) #f])))))]
           [ok1 (check-cp 65 1)]        ;; 'A'
           [ok2 (check-cp #x00E9 2)]    ;; 'é'
           [ok3 (check-cp #x20AC 3)]    ;; '€'
           [ok4 (check-cp #x1F600 4)]   ;; '😀'
           [bad1 (= (let-view #:mut ([ms (array-slice buf)]) (str-encode-char! #xD800 ms 4)) 0)]
           [bad2 (= (let-view #:mut ([ms (array-slice buf)]) (str-encode-char! #x110000 ms 4)) 0)])
      (and ok1 ok2 ok3 ok4 bad1 bad2))))

(define-test strbuf-operations
  (let ([sb (strbuf-with-cap 32)])
    (let ([_ (strbuf-push-char! sb 72)]    ;; 'H'
          [_ (strbuf-push-char! sb #x00E9)] ;; 'é'
          [_ (strbuf-push-char! sb #x1F600)] ;; '😀'
          [_ (strbuf-push-char! sb 58)]    ;; ':'
          [_ (strbuf-push-i64! sb -9223372036854775808)]
          [_ (strbuf-push-char! sb 44)]    ;; ','
          [_ (strbuf-push-u64! sb 42)])
      ;; 'H'(1) + 'é'(2) + '😀'(4) + ':'(1) + "-9223372036854775808"(20) + ','(1) + "42"(2) = 31 bytes, 27 chars
      (let* ([ok-len (= (strbuf-len sb) 31)]
             [ok-chars (= (strbuf-char-count sb) 27)]
             [ok-valid (let-view ([(s n) (strbuf-slice sb)])
                         (and (str-utf8-valid? s n)
                              (let-view ([needle (slice-lit "-9223372036854775808,42")])
                                (str-ends-with? s n needle 23))))]
             [bad-surr (not (strbuf-push-char! sb #xD800))]
             [_ (strbuf-clear! sb)]
             [ok-clr (= (strbuf-len sb) 0)]
             [_ (let-view ([hi (slice-lit "ok")])
                  (let ([_r (strbuf-push-str! sb hi 2)]) (void)))]
             [raw (strbuf-into-bytes sb)]
             [ok-raw (= (vec-len raw) 2)])
        (and ok-len ok-chars ok-valid bad-surr ok-clr ok-raw)))))

(define-test str-search-trim-case-and-cmp
  (let* ([ok-eq (let-view ([a (slice-lit "Hello")] [b (slice-lit "hELLO")])
                  (and (not (str-eq? a 5 b 5))
                       (str-eq-ascii-ci? a 5 b 5)
                       (< (str-cmp a 5 b 5) 0)))]
         [ok-find (let-view ([hay (slice-lit "alpha-beta-gamma")]
                             [pfx (slice-lit "alpha")]
                             [sfx (slice-lit "gamma")]
                             [mid (slice-lit "beta")]
                             [miss (slice-lit "delta")])
                    (and (str-starts-with? hay 16 pfx 5)
                         (str-ends-with? hay 16 sfx 5)
                         (str-contains? hay 16 mid 4)
                         (not (str-contains? hay 16 miss 5))
                         (match (str-find hay 16 mid 4)
                           [(Some idx) (= idx 6)]
                           [(None) #f])))]
         [ok-trim (let-view ([raw (slice-lit "  \t\nhello world\r\n  ")]
                             [exp (slice-lit "hello world")])
                    (let-view ([(tr tlen) (str-trim-view raw 19)])
                      (str-eq? tr tlen exp 11)))]
         [ok-case (var ([buf : (Array u8 4) (array-make 65 98 67 49)]) ;; "AbC1"
                    (let-view #:mut ([ms (array-slice buf)])
                      (str-ascii-lower! ms 4))
                    (let ([is-low (let-view ([rs (array-slice buf)] [e (slice-lit "abc1")])
                                    (str-eq? rs 4 e 4))])
                      (let-view #:mut ([ms (array-slice buf)])
                        (str-ascii-upper! ms 4))
                      (let ([is-up (let-view ([rs (array-slice buf)] [e (slice-lit "ABC1")])
                                     (str-eq? rs 4 e 4))])
                        (and is-low is-up))))])
    (and ok-eq ok-find ok-trim ok-case)))

(define-test str-parse-checked-u64-and-i64
  (let ([ok-u0 (let-view ([s (slice-lit "0")])
                 (match (str-parse-u64 s 1) [(Ok v) (= v 0)] [(Err _e) #f]))]
        [ok-umax (let-view ([s (slice-lit "18446744073709551615")])
                   (match (str-parse-u64 s 20) [(Ok v) (= v 18446744073709551615)] [(Err _e) #f]))]
        [bad-uovf (let-view ([s (slice-lit "18446744073709551616")])
                    (match (str-parse-u64 s 20) [(Err e) (= (field e kind) PARSE_INT_OVERFLOW)] [(Ok _v) #f]))]
        [ok-imin (let-view ([s (slice-lit "-9223372036854775808")])
                   (match (str-parse-i64 s 20) [(Ok v) (= v -9223372036854775808)] [(Err _e) #f]))]
        [ok-imax (let-view ([s (slice-lit "9223372036854775807")])
                   (match (str-parse-i64 s 19) [(Ok v) (= v 9223372036854775807)] [(Err _e) #f]))]
        [bad-iovf1 (let-view ([s (slice-lit "9223372036854775808")])
                     (match (str-parse-i64 s 19) [(Err e) (= (field e kind) PARSE_INT_OVERFLOW)] [(Ok _v) #f]))]
        [bad-iovf2 (let-view ([s (slice-lit "-9223372036854775809")])
                     (match (str-parse-i64 s 20) [(Err e) (= (field e kind) PARSE_INT_OVERFLOW)] [(Ok _v) #f]))]
        [bad-dash (let-view ([s (slice-lit "-")])
                    (match (str-parse-i64 s 1) [(Err e) (= (field e kind) PARSE_INT_EMPTY)] [(Ok _v) #f]))]
        [bad-dig (let-view ([s (slice-lit "12x")])
                   (match (str-parse-i64 s 3) [(Err e) (= (field e kind) PARSE_INT_INVALID_DIGIT)] [(Ok _v) #f]))])
    (and ok-u0 ok-umax bad-uovf ok-imin ok-imax bad-iovf1 bad-iovf2 bad-dash bad-dig)))
"#,
    );

    let out = run_bedrockc_no_racket(&[
        "test",
        "--mode",
        "both",
        "--no-cache",
        test_file.to_str().unwrap(),
    ]);
    assert_ok(&out, "bedrock/std/str tests in both interp and native");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("12 passed, 0 failed"), "unexpected test output:\n{stdout}");

    let _ = fs::remove_dir_all(&ws);
}

// ============================================================================
// 6. Opt-in `bedrock/std/os.rkt`: Zero Racket, FS, TCP Echo, Threads, Scope,
//    Non-Send Rejection, `--exe` Binary, and Zero-Cost Runtime Check
// ============================================================================

#[test]
fn std_os_fs_tcp_threads_scope_send_bounds_exe_and_zero_cost() {
    let repo = repo_root();
    let os_path = repo.join("bedrock/std/os.rkt");

    // 1. Check bedrock/std/os.rkt with Racket completely disabled
    assert_ok(&check_no_cache(&os_path), "check bedrock/std/os.rkt zero-Racket");

    let ws = make_tmp_workspace("os-tests");
    let tmp_file = ws.join("hello_tmp.txt");
    let tmp_file_str = tmp_file.to_str().unwrap();
    let tmp_file_len = tmp_file_str.len();

    // 2. Real OS execution tests (FS, bridge macros, TCP loopback echo, Pipe+Poller, OsThread, OsScope)
    let os_test_src = format!(
        r#"#lang bedrock
(require bedrock/std/os
         bedrock/std/sys
         bedrock/std/sync
         bedrock/std/str
         bedrock/std/vec
         bedrock/std/option
         bedrock/std/result)

(define-test os-clock-random-and-sys-bridges
  (let* ([t0 (with-os-clock (perform Clock))]
         [ns1 (with-os-clock (perform ClockNanos))]
         [ns2 (with-os-clock (perform ClockNanos))]
         [r1 (with-os-random (perform Random))]
         [r2 (with-os-random (perform Random))]
         [env-ok (var ([ebuf : (Array u8 128) (array-repeat (trunc u8 0) 128)])
                   (let-view ([k (slice-lit "BEDROCK_NONEXISTENT_ENV_XYZ")])
                     (let-view #:mut ([es (array-slice ebuf)])
                       (= (with-os-env (perform EnvGet k 27 es 128)) -1))))]
         [cpus (os-cpu-count)])
    (and (> t0 1500000000)
         (>= ns2 ns1)
         (or (!= r1 0) (!= r2 0))
         env-ok
         (>= cpus 1))))

(define-test os-temp-file-write-read-unlink
  (let-view ([path (slice-lit "{tmp_file_str}")]
             [payload (slice-lit "bedrock-os-file-ok!")])
    (match (os-write-file! path {tmp_file_len} payload 19)
      [(Err _e) #f]
      [(Ok _u)
       (let ([ex1 (os-file-exists? path {tmp_file_len})])
         (match (os-read-file path {tmp_file_len})
           [(Err _e) #f]
           [(Ok bytes)
            (let ([eq? (let-view ([(s n) (vec-slice bytes)])
                         (str-eq? s n payload 19))])
              (match (os-unlink path {tmp_file_len})
                [(Err _e) #f]
                [(Ok _u2)
                 (and ex1 eq? (not (os-file-exists? path {tmp_file_len})))]))]))])))

(define-test os-pipe-and-poller
  (match (os-pipe)
    [(Err _e) #f]
    [(Ok pipe)
     (match (os-poller-new)
       [(Err _e) #f]
       [(Ok poller)
        (let ([rfd (os-pipe-read-fd pipe)])
          (match (os-poller-add! poller rfd OS_POLL_READ 99)
            [(Err _e) #f]
            [(Ok _u)
             (let-view ([msg (slice-lit "ping")])
               (match (os-pipe-write! pipe msg 4)
                 [(Err _e) #f]
                 [(Ok nw)
                  (var ([toks : (Array u64 4) (array-repeat (trunc u64 0) 4)]
                        [evs  : (Array u32 4) (array-repeat (trunc u32 0) 4)]
                        [rbuf : (Array u8 8)  (array-repeat (trunc u8 0) 8)])
                    (let ([got-ev
                           (let-view #:mut ([ts (array-slice toks)]
                                            [es (array-slice evs)])
                             (match (os-poller-wait! poller ts es 4 1000)
                               [(Err _e) #f]
                               [(Ok cnt) (and (>= cnt 1)
                                              (= (slice-ref ts 0) 99)
                                              (!= (bitand (slice-ref es 0) OS_POLL_READ) 0))]))])
                      (let ([got-data
                             (let-view #:mut ([rb (array-slice rbuf)])
                               (match (os-pipe-read! pipe rb 8)
                                 [(Err _e) #f]
                                 [(Ok nr) (and (= nr 4)
                                               (let-view ([sub (sub-slice rb 0 4)])
                                                 (str-eq? sub 4 msg 4)))]))])
                        (and (= nw 4) got-ev got-data))))]))]))])]))

(define-test os-thread-spawn-join-and-tcp-echo
  ;; 1. Simple OsThread spawn + join returning computed i64
  (let ([t-ok
         (match (os-thread-spawn 21 (lambda ([x : i64]) (* x 2)))
           [(Err _e) #f]
           [(Ok th)
            (match (os-thread-join th)
              [(Ok v) (= v 42)]
              [(Err _e) #f])])])
    ;; 2. Real TCP loopback echo using ephemeral port 0 + OsThread server
    (let ([tcp-ok
           (let-view ([host (slice-lit "127.0.0.1")])
             (match (tcp-listen host 9 0 16)
               [(Err _e) #f]
               [(Ok listener)
                (match (tcp-local-port listener)
                  [(Err _e) #f]
                  [(Ok port)
                   (match (os-thread-spawn
                            listener
                            (lambda ([l : TcpListener])
                              ;; Wait up to 5s via OsPoller before accept so a failed connect never deadlocks join!
                              (match (os-poller-new)
                                [(Err _e) (trunc i64 -10)]
                                [(Ok pol)
                                 (match (os-poller-add! pol (tcp-listener-fd l) OS_POLL_READ 1)
                                   [(Err _e) (trunc i64 -11)]
                                   [(Ok _u)
                                    (var ([toks : (Array u64 2) (array-repeat (trunc u64 0) 2)]
                                          [evs  : (Array u32 2) (array-repeat (trunc u32 0) 2)])
                                      (let ([ready
                                             (let-view #:mut ([ts (array-slice toks)]
                                                              [es (array-slice evs)])
                                               (match (os-poller-wait! pol ts es 2 5000)
                                                 [(Ok cnt) (> cnt 0)]
                                                 [(Err _e) #f]))])
                                        (if (not ready)
                                            (trunc i64 -12)
                                            (match (tcp-accept l)
                                              [(Err _e) (trunc i64 -1)]
                                              [(Ok conn)
                                               (var ([buf : (Array u8 64) (array-repeat (trunc u8 0) 64)])
                                                 (let-view #:mut ([bs (array-slice buf)])
                                                   (match (tcp-read! conn bs 64)
                                                     [(Err _e) (trunc i64 -2)]
                                                     [(Ok nr)
                                                      (if (<= nr 64)
                                                          (let-view ([sub (sub-slice bs 0 nr)])
                                                            (match (tcp-write-all! conn sub nr)
                                                              [(Ok _u) (zext i64 nr)]
                                                              [(Err _e) (trunc i64 -3)]))
                                                          (trunc i64 -4))])))]))))])])))
                     [(Err _e) #f]
                     [(Ok srv-th)
                      (match (tcp-connect host 9 port)
                        [(Err _e) #f]
                        [(Ok cli)
                         (let-view ([msg (slice-lit "echo-bedrock-tcp!")])
                           (match (tcp-write-all! cli msg 17)
                             [(Err _e) #f]
                             [(Ok _u)
                              (var ([resp : (Array u8 64) (array-repeat (trunc u8 0) 64)])
                                (let ([read-ok
                                       (let-view #:mut ([rs (array-slice resp)])
                                         (match (tcp-read! cli rs 64)
                                           [(Err _e) #f]
                                           [(Ok nr)
                                            (and (= nr 17)
                                                 (let-view ([sub (sub-slice rs 0 17)])
                                                   (str-eq? sub 17 msg 17)))]))])
                                  (match (os-thread-join srv-th)
                                    [(Ok srv-n) (and read-ok (= srv-n 17))]
                                    [(Err _e) #f])))]))])])])]))])
      (and t-ok tcp-ok))))

(define-test os-scope-borrows-stack-data
  ;; Spawn 4 scoped threads borrowing stack `arr` by Ref and stack `total` Mutex by Ref!
  (let ([arr : (Array i64 4) (array-make 10 20 30 40)]
        [total (mutex-new (trunc i64 0))])
    (let ([spawn-ok
           (os-thread-scope
             (lambda ([sc : (Mut OsScope)])
               (let* ([r0 (os-scope-spawn! sc (lambda ()
                            (mutex-with-lock total (lambda ([v : (Mut i64)])
                              (mut-set! v (+ (deref v) (array-ref arr 0)))))))]
                      [r1 (os-scope-spawn! sc (lambda ()
                            (mutex-with-lock total (lambda ([v : (Mut i64)])
                              (mut-set! v (+ (deref v) (array-ref arr 1)))))))]
                      [r2 (os-scope-spawn! sc (lambda ()
                            (mutex-with-lock total (lambda ([v : (Mut i64)])
                              (mut-set! v (+ (deref v) (array-ref arr 2)))))))]
                      [r3 (os-scope-spawn! sc (lambda ()
                            (mutex-with-lock total (lambda ([v : (Mut i64)])
                              (mut-set! v (+ (deref v) (array-ref arr 3)))))))])
                 (and (result-is-ok? r0) (result-is-ok? r1) (result-is-ok? r2) (result-is-ok? r3)))))])
      (let ([sum (mutex-with-lock total (lambda ([v : (Mut i64)]) (deref v)))])
        (and spawn-ok (= sum 100))))))
"#
    );
    let os_test_file = write_file(&ws, "os_tests.rkt", &os_test_src);
    let os_out = run_bedrockc_no_racket(&[
        "test",
        "--mode",
        "native",
        "--no-cache",
        os_test_file.to_str().unwrap(),
    ]);
    assert_ok(&os_out, "bedrock/std/os real native tests");
    let os_stdout = String::from_utf8_lossy(&os_out.stdout);
    assert!(os_stdout.contains("5 passed, 0 failed"), "unexpected os test output:\n{os_stdout}");

    // 3. Reject spawning thread with non-`#:send` `(Ptr u8)`!
    let bad_ptr_arg = write_file(
        &ws,
        "bad_ptr_arg.rkt",
        r#"#lang bedrock
(require bedrock/unsafe bedrock/std/os)
(define-fn (bad-spawn-ptr) -> i64
  #:effects (OsThread)
  (unsafe
    (let ([p (null-ptr u8)])
      (match (os-thread-spawn p (lambda ([_q : (Ptr u8)]) (trunc i64 1)))
        [(Ok _t) 1]
        [(Err _e) 0]))))
"#,
    );
    assert_err_contains(
        &check_no_cache(&bad_ptr_arg),
        "does not satisfy `#:send` bound",
        "reject os-thread-spawn with non-Send (Ptr u8)",
    );

    // 4. Reject spawning scoped thread capturing non-`#:send` `MutexLockToken`!
    let bad_tok_cap = write_file(
        &ws,
        "bad_tok_cap.rkt",
        r#"#lang bedrock
(require bedrock/std/os bedrock/std/sync)
(define-fn (bad-capture-token [mu : (Ref (Mutex i64))]) -> Unit
  #:effects (OsThread)
  (mutex-with-lock-cond mu
    (lambda ([_v : (Mut i64)] [tok : (Mut MutexLockToken)])
      (os-thread-scope
        (lambda ([sc : (Mut OsScope)])
          (let ([_r (os-scope-spawn! sc (lambda ()
                      (let ([_raw (field tok raw)]) (void))))])
            (void)))))))
"#,
    );
    assert_err_contains(
        &check_no_cache(&bad_tok_cap),
        "cannot capture non-sendable variable `tok` of type `MutexLockToken`",
        "reject os-scope-spawn! capturing MutexLockToken",
    );

    // 5. Reject spawning scoped thread capturing non-`#:send` `(Ptr u8)`!
    let bad_ptr_cap = write_file(
        &ws,
        "bad_ptr_cap.rkt",
        r#"#lang bedrock
(require bedrock/unsafe bedrock/std/os)
(define-fn (bad-capture-ptr) -> Unit
  #:effects (OsThread)
  (unsafe
    (let ([p (null-ptr u8)])
      (os-thread-scope
        (lambda ([sc : (Mut OsScope)])
          (let ([_r (os-scope-spawn! sc (lambda ()
                      (if (ptr-null? p) (void) (void))))])
            (void)))))))
"#,
    );
    assert_err_contains(
        &check_no_cache(&bad_ptr_cap),
        "cannot capture non-sendable variable `p` of type `(Ptr u8)`",
        "reject os-scope-spawn! capturing (Ptr u8)",
    );

    // 5b. Reject spawning scoped thread mutably capturing a local `var`!
    let bad_mut_cap = write_file(
        &ws,
        "bad_mut_cap.rkt",
        r#"#lang bedrock
(require bedrock/std/os)
(define-fn (bad-capture-mut) -> Unit
  #:effects (OsThread)
  (var ([x : i64 0])
    (os-thread-scope
      (lambda ([sc : (Mut OsScope)])
        (let ([_r (os-scope-spawn! sc (lambda ()
                    (set! x 1)))])
          (void))))))
"#,
    );
    assert_err_contains(
        &check_no_cache(&bad_mut_cap),
        "cannot mutably capture `x`",
        "reject os-scope-spawn! mutably capturing var",
    );

    // 6. Standalone `--exe` executable linking & execution (zero C wrapper!)
    let exe_src = write_file(
        &ws,
        "hello_exe.rkt",
        r#"#lang bedrock
(require bedrock/std/os)
(export-c (main) -> i32
  (let-view ([msg (slice-lit "hello-bedrock-exe\n")])
    (match (os-stdout-write! msg 18)
      [(Ok n) (if (= n 18) 0 1)]
      [(Err _e) 2])))
"#,
    );
    let exe_bin = ws.join("hello_exe");
    let build_exe = run_bedrockc_no_racket(&[
        "build",
        "--exe",
        "--no-cache",
        exe_src.to_str().unwrap(),
        "-o",
        exe_bin.to_str().unwrap(),
    ]);
    assert_ok(&build_exe, "build standalone --exe binary");
    let run_exe = Command::new(&exe_bin).output().expect("run standalone exe");
    assert_ok(&run_exe, "run standalone --exe binary");
    assert_eq!(String::from_utf8_lossy(&run_exe.stdout), "hello-bedrock-exe\n");

    // 7. Zero-cost guarantee: a non-OS program (using bedrock/std/str) emits 0 `bedrock_os_*` symbols!
    let non_os_src = write_file(
        &ws,
        "pure_str.rkt",
        r#"#lang bedrock
(require bedrock/std/str)
(export-c (check_utf8) -> i32
  (let ([sb (strbuf-new)])
    (let ([_ (strbuf-push-i64! sb 12345)])
      (trunc i32 (strbuf-len sb)))))
"#,
    );
    let non_os_obj = ws.join("pure_str.o");
    let rt_syms_file = ws.join("pure_str.rtsym");
    let build_pure = run_bedrockc_no_racket(&[
        "build",
        "--no-cache",
        "--emit-rt-syms",
        rt_syms_file.to_str().unwrap(),
        non_os_src.to_str().unwrap(),
        "-o",
        non_os_obj.to_str().unwrap(),
    ]);
    assert_ok(&build_pure, "build non-OS program with --emit-rt-syms");
    let syms_txt = fs::read_to_string(&rt_syms_file).expect("read rt syms");
    assert!(
        !syms_txt.contains("bedrock_os_"),
        "non-OS program must emit 0 bedrock_os_* symbols, got:\n{syms_txt}"
    );
    // Also verify emit-runtime for those symbols has 0 bedrock_os_* and 0 OS headers!
    let sym_csv: Vec<&str> = syms_txt.lines().map(str::trim).filter(|s| !s.is_empty()).collect();
    if !sym_csv.is_empty() {
        let rt_c_file = ws.join("pure_rt.c");
        let csv = sym_csv.join(",");
        let emit_rt = run_bedrockc_no_racket(&[
            "emit-runtime",
            "--syms",
            &csv,
            "-o",
            rt_c_file.to_str().unwrap(),
        ]);
        assert_ok(&emit_rt, "emit-runtime for non-OS program");
        let rt_c = fs::read_to_string(&rt_c_file).expect("read pure_rt.c");
        assert!(!rt_c.contains("bedrock_os_"), "pure runtime must not emit bedrock_os_*");
        assert!(!rt_c.contains("<sys/socket.h>"), "pure runtime must not include <sys/socket.h>");
        assert!(!rt_c.contains("<sys/event.h>"), "pure runtime must not include <sys/event.h>");
        assert!(!rt_c.contains("<unistd.h>"), "pure runtime must not include <unistd.h>");
    }

    let _ = fs::remove_dir_all(&ws);
}

// ============================================================================
// 7. Pillar 1 Concurrency Soundness: `#:static`, `#:scoped-to`, and Linear
//    `ScopedTask<R>` (Negative Compile-Time Rejections + Positive Native/ASan/TSan)
// ============================================================================

#[test]
fn thread_static_and_scoped_to_negative_soundness() {
    let ws = make_tmp_workspace("thread-soundness-neg");

    // 1a. `os-thread-spawn` capturing stack scalar `u64` -> rejected by `#:static`
    let bad_static_u64 = write_file(
        &ws,
        "bad_static_u64.rkt",
        r#"#lang bedrock
(require bedrock/std/os)
(define-fn (bad) -> i64
  #:effects (OsThread)
  (let ([x : u64 42])
    (match (os-thread-spawn (trunc u64 1) (lambda ([a : u64]) (+ a x)))
      [(Ok _t) 1]
      [(Err _e) 0])))
"#,
    );
    assert_err_contains(
        &check_no_cache(&bad_static_u64),
        "`#:static` closure cannot capture local variable `x`",
        "os-thread-spawn rejects capturing local u64",
    );

    // 1b. `os-thread-spawn` capturing stack `Mutex` -> rejected by `#:static`
    let bad_static_mutex = write_file(
        &ws,
        "bad_static_mutex.rkt",
        r#"#lang bedrock
(require bedrock/std/os bedrock/std/sync)
(define-fn (bad) -> i64
  #:effects (OsThread)
  (let ([mu (mutex-new (trunc i64 7))])
    (match (os-thread-spawn (trunc i64 1)
             (lambda ([a : i64])
               (+ a (mutex-with-lock mu (lambda ([v : (Mut i64)]) (deref v))))))
      [(Ok _t) 1]
      [(Err _e) 0])))
"#,
    );
    assert_err_contains(
        &check_no_cache(&bad_static_mutex),
        "`#:static` closure cannot capture local variable `mu`",
        "os-thread-spawn rejects capturing stack Mutex",
    );

    // 1c. `os-thread-spawn` capturing stack `Array` -> rejected by `#:static`
    let bad_static_arr = write_file(
        &ws,
        "bad_static_arr.rkt",
        r#"#lang bedrock
(require bedrock/std/os)
(define-fn (bad) -> i64
  #:effects (OsThread)
  (let ([arr : (Array i64 4) (array-make 1 2 3 4)])
    (match (os-thread-spawn (trunc i64 0) (lambda ([_a : i64]) (array-ref arr 0)))
      [(Ok _t) 1]
      [(Err _e) 0])))
"#,
    );
    assert_err_contains(
        &check_no_cache(&bad_static_arr),
        "`#:static` closure cannot capture local variable `arr`",
        "os-thread-spawn rejects capturing stack Array",
    );

    // 1d. `os-thread-spawn` capturing non-`#:static` closure param -> rejected by `#:static`
    let bad_static_fn_param = write_file(
        &ws,
        "bad_static_fn_param.rkt",
        r#"#lang bedrock
(require bedrock/std/os)
(define-fn (bad [g : (Fn #:send () -> i64)]) -> i64
  #:effects (OsThread)
  (match (os-thread-spawn (trunc i64 0) (lambda ([_a : i64]) (g)))
    [(Ok _t) 1]
    [(Err _e) 0]))
"#,
    );
    assert_err_contains(
        &check_no_cache(&bad_static_fn_param),
        "`#:static` closure cannot capture non-`#:static` closure `g`",
        "os-thread-spawn rejects capturing non-static fn param",
    );

    // 1e. Duplicate `#:static` qualifier -> parse error
    let bad_dup_static = write_file(
        &ws,
        "bad_dup_static.rkt",
        r#"#lang bedrock
(define-fn (bad [f : (Fn #:static #:static () -> i64)]) -> i64 (f))
"#,
    );
    assert_err_contains(
        &check_no_cache(&bad_dup_static),
        "duplicate `#:static`",
        "duplicate #:static rejected",
    );

    // 2a. `os-scope-spawn!` capturing a local declared *inside* `os-thread-scope` -> rejected
    let bad_inner_local = write_file(
        &ws,
        "bad_inner_local.rkt",
        r#"#lang bedrock
(require bedrock/std/os bedrock/std/vec)
(define-fn (bad) -> Unit
  #:effects (OsThread)
  (os-thread-scope
    (lambda ([sc : (Mut OsScope)])
      (let ([inner : (Vec u64) (vec-new)])
        (let ([_r (os-scope-spawn! sc (lambda ()
                    (let ([_n (vec-len inner)]) (void))))])
          (void))))))
"#,
    );
    assert_err_contains(
        &check_no_cache(&bad_inner_local),
        "does not outlive scope `sc`",
        "os-scope-spawn! rejects capturing local declared inside os-thread-scope",
    );

    // 2b. `os-scope-fork!` capturing a local declared *inside* `os-thread-scope` -> rejected
    let bad_fork_inner = write_file(
        &ws,
        "bad_fork_inner.rkt",
        r#"#lang bedrock
(require bedrock/std/os bedrock/std/result)
(define-fn (bad) -> i64
  #:effects (OsThread)
  (os-thread-scope
    (lambda ([sc : (Mut OsScope)])
      (let ([inner : i64 99])
        (match (os-scope-fork! sc (lambda () (+ inner 1)))
          [(Ok t) (match (os-task-join t) [(Ok v) v] [(Err _e) 0])]
          [(Err _e) 0])))))
"#,
    );
    assert_err_contains(
        &check_no_cache(&bad_fork_inner),
        "does not outlive scope `sc`",
        "os-scope-fork! rejects capturing inner local",
    );

    // 2c. Helper smuggling sibling borrowed param into `#:scoped-to` -> rejected
    let bad_helper_sibling = write_file(
        &ws,
        "bad_helper_sibling.rkt",
        r#"#lang bedrock
(require bedrock/std/os bedrock/std/vec)
(define-fn (bad-helper [sc : (Mut OsScope)] [v : (Ref (Vec u64))]) -> Unit
  #:effects (OsThread)
  (let ([_r (os-scope-spawn! sc (lambda ()
              (let ([_n (vec-len v)]) (void))))])
    (void)))
"#,
    );
    assert_err_contains(
        &check_no_cache(&bad_helper_sibling),
        "does not outlive scope `sc`",
        "helper rejects smuggling sibling Ref param into OsScope param",
    );

    // 2d. Helper smuggling non-`#:scoped-to` closure param into `os-scope-spawn!` -> rejected
    let bad_helper_fn = write_file(
        &ws,
        "bad_helper_fn.rkt",
        r#"#lang bedrock
(require bedrock/std/os)
(define-fn (bad-helper [sc : (Mut OsScope)] [g : (Fn #:send () -> Unit)]) -> Unit
  #:effects (OsThread)
  (let ([_r (os-scope-spawn! sc g)])
    (void)))
"#,
    );
    assert_err_contains(
        &check_no_cache(&bad_helper_fn),
        "does not outlive scope `sc`",
        "helper rejects forwarding un-scoped closure param to os-scope-spawn!",
    );

    // 2e. Validation of `#:scoped-to` declarations (non-Fn param, owned target, eta-expansion)
    let bad_scoped_non_fn = write_file(
        &ws,
        "bad_scoped_non_fn.rkt",
        r#"#lang bedrock
(define-fn (bad [sc : (Mut i64)] [x : i64 #:scoped-to sc]) -> i64 x)
"#,
    );
    assert_err_contains(
        &check_no_cache(&bad_scoped_non_fn),
        "only allowed on closure",
        "#:scoped-to on non-Fn param rejected",
    );

    let bad_scoped_owned = write_file(
        &ws,
        "bad_scoped_owned.rkt",
        r#"#lang bedrock
(define-fn (bad [sc : i64] [f : (Fn () -> i64) #:scoped-to sc]) -> i64 (f))
"#,
    );
    assert_err_contains(
        &check_no_cache(&bad_scoped_owned),
        "must be borrowed (`Ref` or `Mut`), not `Owned`",
        "#:scoped-to owned target rejected",
    );

    let bad_eta_scoped = write_file(
        &ws,
        "bad_eta_scoped.rkt",
        r#"#lang bedrock
(require bedrock/std/os bedrock/std/result)
(define-fn (take-fn [g : (Fn ([s : (Mut OsScope)] [f : (Fn #:send () -> Unit)]) -> (Result Unit OsError))]) -> Unit
  (void))
(define-fn (bad) -> Unit
  (take-fn os-scope-spawn!))
"#,
    );
    assert_err_contains(
        &check_no_cache(&bad_eta_scoped),
        "cannot be eta-expanded",
        "eta-expanding #:scoped-to fn rejected",
    );

    // 3a. Mutating outer `var` *later inside* `os-thread-scope` after `os-scope-spawn!` -> rejected
    let bad_mut_var_in_scope = write_file(
        &ws,
        "bad_mut_var_in_scope.rkt",
        r#"#lang bedrock
(require bedrock/std/os)
(define-fn (bad) -> i64
  #:effects (OsThread)
  (var ([x : i64 10])
    (os-thread-scope
      (lambda ([sc : (Mut OsScope)])
        (let ([_r (os-scope-spawn! sc (lambda ()
                    (let ([_y (+ x 1)]) (void))))])
          (set! x 20))))
    x))
"#,
    );
    assert_err_contains(
        &check_no_cache(&bad_mut_var_in_scope),
        "borrowed",
        "mutating captured outer var inside os-thread-scope rejected",
    );

    // 3b. Mutating outer `Vec` (`vec-push!`) *later inside* `os-thread-scope` -> rejected
    let bad_mut_vec_in_scope = write_file(
        &ws,
        "bad_mut_vec_in_scope.rkt",
        r#"#lang bedrock
(require bedrock/std/os bedrock/std/vec)
(define-fn (bad) -> u64
  #:effects (OsThread)
  (let ([v : (Vec u64) (vec-new)])
    (os-thread-scope
      (lambda ([sc : (Mut OsScope)])
        (let ([_r (os-scope-spawn! sc (lambda ()
                    (let ([_n (vec-len v)]) (void))))])
          (vec-push! v 99))))
    (vec-len v)))
"#,
    );
    assert_err_contains(
        &check_no_cache(&bad_mut_vec_in_scope),
        "borrowed",
        "mutating captured outer Vec inside os-thread-scope rejected",
    );

    // 3c. Moving outer `Vec` *later inside* `os-thread-scope` -> rejected
    let bad_move_vec_in_scope = write_file(
        &ws,
        "bad_move_vec_in_scope.rkt",
        r#"#lang bedrock
(require bedrock/std/os bedrock/std/vec)
(define-fn (consume-vec [v : (Vec u64)]) -> u64 (vec-len v))
(define-fn (bad) -> u64
  #:effects (OsThread)
  (let ([v : (Vec u64) (vec-new)])
    (os-thread-scope
      (lambda ([sc : (Mut OsScope)])
        (let ([_r (os-scope-spawn! sc (lambda ()
                    (let ([_n (vec-len v)]) (void))))])
          (consume-vec v))))))
"#,
    );
    assert_err_contains(
        &check_no_cache(&bad_move_vec_in_scope),
        "cannot move",
        "moving captured outer Vec inside os-thread-scope rejected",
    );

    // 3d. Loop-carried mutation race: mutating `x` BEFORE `os-scope-spawn!` inside a `for-index` loop -> rejected!
    let bad_loop_mut = write_file(
        &ws,
        "bad_loop_mut.rkt",
        r#"#lang bedrock
(require bedrock/std/os)
(define-fn (bad) -> i64
  #:effects (OsThread)
  (var ([x : i64 0])
    (os-thread-scope
      (lambda ([sc : (Mut OsScope)])
        (for-index ([_i (trunc u64 4)])
          (set! x (+ x 1))
          (let ([_r (os-scope-spawn! sc (lambda ()
                      (let ([_y (+ x 1)]) (void))))])
            (void)))))
    x))
"#,
    );
    assert_err_contains(
        &check_no_cache(&bad_loop_mut),
        "borrowed",
        "loop-carried mutation race on scoped capture rejected",
    );

    // 6a. Dropping linear `ScopedTask<R>` without `os-task-join` or `os-task-detach!` -> rejected!
    let bad_drop_task = write_file(
        &ws,
        "bad_drop_task.rkt",
        r#"#lang bedrock
(require bedrock/std/os bedrock/std/result)
(define-fn (bad) -> i64
  #:effects (OsThread)
  (os-thread-scope
    (lambda ([sc : (Mut OsScope)])
      (match (os-scope-fork! sc (lambda () (trunc i64 42)))
        [(Ok t) 1]
        [(Err _e) 0]))))
"#,
    );
    assert_err_contains(
        &check_no_cache(&bad_drop_task),
        "linear pattern binding `t` of type `(ScopedTask i64)` must be consumed",
        "unconsumed linear ScopedTask rejected",
    );

    // 6b. Ignoring linear `ScopedTask<R>` in a `let` binding -> rejected!
    let bad_let_task = write_file(
        &ws,
        "bad_let_task.rkt",
        r#"#lang bedrock
(require bedrock/std/os bedrock/std/result)
(define-fn (bad [t : (ScopedTask i64)]) -> i64
  (let ([x t]) 0))
"#,
    );
    assert_err_contains(
        &check_no_cache(&bad_let_task),
        "linear variable `x` of type `(ScopedTask i64)` must be consumed",
        "unconsumed linear ScopedTask let binding rejected",
    );

    // 6c. `defer` inside `os-thread-scope` mutating captured outer var -> rejected!
    let bad_defer_mut = write_file(
        &ws,
        "bad_defer_mut.rkt",
        r#"#lang bedrock
(require bedrock/std/os)
(define-fn (bad) -> i64
  #:effects (OsThread)
  (var ([x : i64 10])
    (os-thread-scope
      (lambda ([sc : (Mut OsScope)])
        (defer (set! x 20)
          (let ([_r (os-scope-spawn! sc (lambda ()
                      (let ([_y (+ x 1)]) (void))))])
            (void)))))
    x))
"#,
    );
    assert_err_contains(
        &check_no_cache(&bad_defer_mut),
        "borrowed",
        "defer inside os-thread-scope mutating captured var rejected",
    );

    // 6d. Local `let`-bound `#:send` closure passed to `os-scope-spawn!` pins loan & enforces outlives
    let bad_let_closure_mut = write_file(
        &ws,
        "bad_let_closure_mut.rkt",
        r#"#lang bedrock
(require bedrock/std/os)
(define-fn (bad) -> i64
  #:effects (OsThread)
  (var ([x : i64 10])
    (let ([g : (Fn #:send () -> Unit) (lambda () (let ([_y (+ x 1)]) (void)))])
      (os-thread-scope
        (lambda ([sc : (Mut OsScope)])
          (let ([_r (os-scope-spawn! sc g)])
            (set! x 20)))))
    x))
"#,
    );
    assert_err_contains(
        &check_no_cache(&bad_let_closure_mut),
        "borrowed",
        "let-bound closure passed to os-scope-spawn! pins loan",
    );

    let bad_let_closure_inner = write_file(
        &ws,
        "bad_let_closure_inner.rkt",
        r#"#lang bedrock
(require bedrock/std/os)
(define-fn (bad) -> Unit
  #:effects (OsThread)
  (os-thread-scope
    (lambda ([sc : (Mut OsScope)])
      (let ([inner : i64 10])
        (let ([g : (Fn #:send () -> Unit) (lambda () (let ([_y (+ inner 1)]) (void)))])
          (let ([_r (os-scope-spawn! sc g)])
            (void)))))))
"#,
    );
    assert_err_contains(
        &check_no_cache(&bad_let_closure_inner),
        "does not outlive scope `sc`",
        "let-bound closure capturing inner local rejected by #:scoped-to",
    );

    // 6e. `[T #:linear]` generic body MUST treat `T` linearly (cannot drop/store in Shared/pass to non-linear generic)
    let bad_linear_tyvar_drop = write_file(
        &ws,
        "bad_linear_tyvar_drop.rkt",
        r#"#lang bedrock
(define-fn (bad-drop #:forall ([T #:linear]) [x : T]) -> u64 0)
"#,
    );
    assert_err_contains(
        &check_no_cache(&bad_linear_tyvar_drop),
        "linear parameter `x` of `bad-drop` (type `T`) must be consumed",
        "#:linear type param cannot be dropped inside generic fn",
    );

    let bad_linear_tyvar_share = write_file(
        &ws,
        "bad_linear_tyvar_share.rkt",
        r#"#lang bedrock
(define-fn (bad-share #:forall ([T #:linear]) [x : T]) -> (Shared T) (share x))
"#,
    );
    assert_err_contains(
        &check_no_cache(&bad_linear_tyvar_share),
        "cannot contain linear type `T`",
        "#:linear type param cannot be placed into Shared",
    );

    let bad_linear_tyvar_fwd = write_file(
        &ws,
        "bad_linear_tyvar_fwd.rkt",
        r#"#lang bedrock
(define-fn (drop-any #:forall (U) [u : U]) -> u64 0)
(define-fn (bad-fwd #:forall ([T #:linear]) [x : T]) -> u64 (drop-any x))
"#,
    );
    assert_err_contains(
        &check_no_cache(&bad_linear_tyvar_fwd),
        "cannot contain linear type `T`",
        "#:linear type param cannot be passed to unconstrained generic fn",
    );

    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn scoped_threads_and_linear_scoped_task_native_asan_and_tsan() {
    let ws = make_tmp_workspace("scoped-task-exec");

    let src = r#"#lang bedrock
(require bedrock/std/os
         bedrock/std/sync
         bedrock/std/vec
         bedrock/std/result)

;; Composable helper using `#:scoped-to` forwarding!
(define-fn (spawn-helper [sc : (Mut OsScope)]
                         [f : (Fn #:send () -> Unit) #:scoped-to sc]) -> (Result Unit OsError)
  #:effects (OsThread)
  (os-scope-spawn! sc f))

;; Test 4: Borrow outer `var` and `Vec` across 4 scoped threads, then mutate BOTH *after* `os-thread-scope` returns!
(define-test scope-borrow-then-mutate-after-exit
  (var ([base : u64 100])
    (let ([v : (Vec u64) (vec-new)]
          [total (mutex-new (trunc u64 0))])
      (vec-push! v 10)
      (vec-push! v 20)
      (vec-push! v 30)
      (vec-push! v 40)
      (let ([ok
             (os-thread-scope
               (lambda ([sc : (Mut OsScope)])
                 (let* ([r0 (spawn-helper sc (lambda ()
                              (let ([x (+ base (vec-with-ref v 0 (lambda ([p : (Ref u64)]) (deref p)) 0))])
                                (mutex-with-lock total (lambda ([t : (Mut u64)]) (mut-set! t (+ (deref t) x)))))))]
                        [r1 (os-scope-spawn! sc (lambda ()
                              (let ([x (+ base (vec-with-ref v 1 (lambda ([p : (Ref u64)]) (deref p)) 0))])
                                (mutex-with-lock total (lambda ([t : (Mut u64)]) (mut-set! t (+ (deref t) x)))))))]
                        [r2 (os-scope-spawn! sc (lambda ()
                              (let ([x (+ base (vec-with-ref v 2 (lambda ([p : (Ref u64)]) (deref p)) 0))])
                                (mutex-with-lock total (lambda ([t : (Mut u64)]) (mut-set! t (+ (deref t) x)))))))]
                        [r3 (os-scope-spawn! sc (lambda ()
                              (let ([x (+ base (vec-with-ref v 3 (lambda ([p : (Ref u64)]) (deref p)) 0))])
                                (mutex-with-lock total (lambda ([t : (Mut u64)]) (mut-set! t (+ (deref t) x)))))))])
                   (and (result-is-ok? r0) (result-is-ok? r1) (result-is-ok? r2) (result-is-ok? r3)))))])
        ;; Mutate BOTH `base` and `v` AFTER `os-thread-scope` has returned & joined all 4 threads!
        (set! base 999)
        (vec-push! v 50)
        (let ([sum (mutex-with-lock total (lambda ([t : (Mut u64)]) (deref t)))])
          (and ok (= sum 500) (= base 999) (= (vec-len v) 5)))))))

;; Test 5a: `os-scope-fork!` returning `ScopedTask<i64>` and `ScopedTask<(Vec u64)>`,
;; joined via `os-task-join` AND detached via `os-task-detach!` (zero leaks!).
(define-test scoped-task-join-and-detach-i64-and-vec
  (let ([seed : (Vec u64) (vec-new)])
    (vec-push! seed 3)
    (vec-push! seed 5)
    (vec-push! seed 7)
    (os-thread-scope
      (lambda ([sc : (Mut OsScope)])
        ;; 1. Fork scalar i64 and join inside scope
        (let ([ok-i64
               (match (os-scope-fork! sc (lambda ()
                        (let ([n (zext i64 (vec-len seed))])
                          (* n 14))))
                 [(Err _e) #f]
                 [(Ok t)
                  (match (os-task-join t)
                    [(Ok val) (= val 42)]
                    [(Err _e) #f])])])
          ;; 2. Fork heap-owned (Vec u64) and join inside scope
          (let ([ok-vec
                 (match (os-scope-fork! sc (lambda ()
                          (let ([out : (Vec u64) (vec-new)])
                            (vec-push! out (+ 1 (vec-with-ref seed 0 (lambda ([p : (Ref u64)]) (deref p)) 0)))
                            (vec-push! out (+ 1 (vec-with-ref seed 1 (lambda ([p : (Ref u64)]) (deref p)) 0)))
                            (vec-push! out (+ 1 (vec-with-ref seed 2 (lambda ([p : (Ref u64)]) (deref p)) 0)))
                            out)))
                   [(Err _e) #f]
                   [(Ok t)
                    (match (os-task-join t)
                      [(Err _e) #f]
                      [(Ok v)
                       (and (= (vec-len v) 3)
                            (= (vec-with-ref v 0 (lambda ([p : (Ref u64)]) (deref p)) 0) 4)
                            (= (vec-with-ref v 1 (lambda ([p : (Ref u64)]) (deref p)) 0) 6)
                            (= (vec-with-ref v 2 (lambda ([p : (Ref u64)]) (deref p)) 0) 8))])])])
            ;; 3. Fork heap-owned (Vec u64) and DETACH inside scope -> `os-scope-drop` must join AND drop the Vec (zero ASan leak!)
            (let ([ok-det
                   (match (os-scope-fork! sc (lambda ()
                            (let ([tmp : (Vec u64) (vec-new)])
                              (vec-push! tmp 111)
                              (vec-push! tmp 222)
                              (vec-push! tmp (vec-len seed))
                              tmp)))
                     [(Err _e) #f]
                     [(Ok t)
                      (os-task-detach! t)
                      #t])])
              (and ok-i64 ok-vec ok-det))))))))

;; Test 5b: Returning `ScopedTask<R>` OUT of `os-thread-scope` and joining/detaching AFTER
;; `os-thread-scope` exits AND after mutating the borrowed outer `var`!
;; Sound because `os-scope-drop` joins the OS thread BEFORE `os-thread-scope` returns.
(define-test scoped-task-returned-out-of-scope-join-and-detach
  (var ([x : u64 25])
    (let ([res-join
           (os-thread-scope
             (lambda ([sc : (Mut OsScope)])
               (os-scope-fork! sc (lambda ()
                 (let ([out : (Vec u64) (vec-new)])
                   (vec-push! out x)
                   (vec-push! out (+ x 17))
                   out)))))])
      ;; Mutate `x` immediately after `os-thread-scope` returns (worker ALREADY joined!)
      (set! x 9999)
      (let ([ok-join
             (match res-join
               [(Err _e) #f]
               [(Ok t)
                (match (os-task-join t)
                  [(Err _e) #f]
                  [(Ok v)
                   (and (= (vec-len v) 2)
                        (= (vec-with-ref v 0 (lambda ([p : (Ref u64)]) (deref p)) 0) 25)
                        (= (vec-with-ref v 1 (lambda ([p : (Ref u64)]) (deref p)) 0) 42))])])])
        ;; Also return a `ScopedTask<(Vec u64)>` out of scope and DETACH it afterwards (zero ASan leak!)
        (let ([res-det
               (os-thread-scope
                 (lambda ([sc : (Mut OsScope)])
                   (os-scope-fork! sc (lambda ()
                     (let ([out : (Vec u64) (vec-new)])
                       (vec-push! out x)
                       out)))))])
          (let ([ok-det
                 (match res-det
                   [(Err _e) #f]
                   [(Ok t)
                    (os-task-detach! t)
                    #t])])
            (and ok-join ok-det (= x 9999))))))))

;; Test 5c: `os-thread-spawn` with `#:static` closure + owned argument under ASan & TSan!
(define-test static-os-thread-spawn-under-sanitizers
  (let ([v : (Vec u64) (vec-new)])
    (vec-push! v 10)
    (vec-push! v 32)
    (match (os-thread-spawn v
             (lambda ([in : (Vec u64)])
               (let ([a (vec-with-ref in 0 (lambda ([p : (Ref u64)]) (deref p)) 0)]
                     [b (vec-with-ref in 1 (lambda ([p : (Ref u64)]) (deref p)) 0)])
                 (+ a b))))
      [(Err _e) #f]
      [(Ok th)
       (match (os-thread-join th)
         [(Ok sum) (= sum 42)]
         [(Err _e) #f])])))

;; Test 5d: Sibling `if` branch may mutate `x` when only the other branch spawns a scoped thread borrowing `x`,
;; plus 4 concurrent `os-scope-fork!` tasks (2 joined, 2 detached) sharing an outer `Vec`.
(define-test scoped-if-branch-and-concurrent-forks
  (var ([x : u64 7])
    (let ([v : (Vec u64) (vec-new)])
      (vec-push! v 10)
      (vec-push! v 20)
      (let ([ok1
             (os-thread-scope
               (lambda ([sc : (Mut OsScope)])
                 (if (= x 7)
                     (match (os-scope-fork! sc (lambda () (+ x (vec-len v))))
                       [(Err _e) #f]
                       [(Ok t1)
                        (match (os-scope-fork! sc (lambda ()
                                 (let ([w : (Vec u64) (vec-new)])
                                   (vec-push! w x)
                                   (vec-push! w (vec-len v))
                                   w)))
                          [(Err _e)
                           (os-task-detach! t1)
                           #f]
                          [(Ok t2)
                           (match (os-scope-fork! sc (lambda ()
                                    (let ([d : (Vec u64) (vec-new)])
                                      (vec-push! d 123)
                                      d)))
                             [(Err _e)
                              (os-task-detach! t1)
                              (os-task-detach! t2)
                              #f]
                             [(Ok t3)
                              (os-task-detach! t3)
                              (let ([a (match (os-task-join t1) [(Ok n) n] [(Err _e) 0])]
                                    [b (match (os-task-join t2) [(Ok w) (vec-len w)] [(Err _e) 0])])
                                (and (= a 9) (= b 2)))])])])
                     (begin
                       ;; Sibling branch did NOT spawn any thread borrowing `x` -> mutation is allowed!
                       (set! x 99)
                       #f))))])
        (set! x 88)
        (and ok1 (= x 88))))))
"#;

    let test_file = write_file(&ws, "scoped_task_tests.rkt", src);

    // 1. Native execution
    let out_native = run_bedrockc_no_racket(&[
        "test",
        "--mode",
        "native",
        "--no-cache",
        test_file.to_str().unwrap(),
    ]);
    assert_ok(&out_native, "scoped_task tests (native)");
    let s_nat = String::from_utf8_lossy(&out_native.stdout);
    assert!(s_nat.contains("5 passed, 0 failed"), "unexpected native output:\n{s_nat}");

    // 2. AddressSanitizer (`--sanitize=address`, verifies zero UAF and zero leaks)
    let out_asan = run_bedrockc_no_racket(&[
        "test",
        "--mode",
        "native",
        "--sanitize=address",
        "--no-cache",
        test_file.to_str().unwrap(),
    ]);
    assert_ok(&out_asan, "scoped_task tests (--sanitize=address)");
    let s_asan = String::from_utf8_lossy(&out_asan.stdout);
    assert!(s_asan.contains("5 passed, 0 failed"), "unexpected ASan output:\n{s_asan}");

    // 3. ThreadSanitizer (`--sanitize=thread`, verifies zero data races)
    let out_tsan = run_bedrockc_no_racket(&[
        "test",
        "--mode",
        "native",
        "--sanitize=thread",
        "--no-cache",
        test_file.to_str().unwrap(),
    ]);
    assert_ok(&out_tsan, "scoped_task tests (--sanitize=thread)");
    let s_tsan = String::from_utf8_lossy(&out_tsan.stdout);
    assert!(s_tsan.contains("5 passed, 0 failed"), "unexpected TSan output:\n{s_tsan}");

    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn std_os_extensions_poller_replace_vec_zeroed_and_abort_reg_ret() {
    let ws = make_tmp_workspace("os-ext-vec-zeroed");
    let data_dir = ws.join("sample_dir");
    fs::create_dir_all(data_dir.join("sub")).expect("mkdir sub");
    fs::write(data_dir.join("hello.txt"), b"hello world!").expect("write hello.txt");

    let dir_s = data_dir.to_str().unwrap().replace('\\', "\\\\").replace('"', "\\\"");
    let dir_len = data_dir.to_str().unwrap().len();
    let file_path = data_dir.join("hello.txt");
    let file_s = file_path
        .to_str()
        .unwrap()
        .replace('\\', "\\\\")
        .replace('"', "\\\"");
    let file_len = file_path.to_str().unwrap().len();
    let miss_path = data_dir.join("does_not_exist.txt");
    let missing_s = miss_path
        .to_str()
        .unwrap()
        .replace('\\', "\\\\")
        .replace('"', "\\\"");
    let miss_len = miss_path.to_str().unwrap().len();

    let os_src = format!(
        r#"#lang bedrock
(require bedrock/std/os
         bedrock/std/vec
         bedrock/std/option
         bedrock/std/result)

(define-test os-stat-and-file-stat
  (let-view ([p-file (slice-lit "{file_s}")]
             [p-dir  (slice-lit "{dir_s}")]
             [p-miss (slice-lit "{missing_s}")])
    (let ([ok-file
           (match (os-stat p-file {file_len})
             [(Err _e) #f]
             [(Ok st)
              (and (= (field st kind) OS_FILE_REG)
                   (= (field st size) 12)
                   (> (field st mtime) 0))])]
          [ok-fstat
           (match (os-file-open p-file {file_len} (bitor OS_O_READ OS_O_NONBLOCK) 0)
             [(Err _e) #f]
             [(Ok f)
              (match (os-file-stat f)
                [(Err _e) #f]
                [(Ok st) (and (= (field st kind) OS_FILE_REG) (= (field st size) 12))])])]
          [ok-dir
           (match (os-lstat p-dir {dir_len})
             [(Err _e) #f]
             [(Ok st) (= (field st kind) OS_FILE_DIR)])]
          [ok-miss
           (match (os-stat p-miss {miss_len})
             [(Ok _st) #f]
             [(Err e)
              (let ([is-nf (and (os-error-not-found? e)
                                (= (os-error-kind e) OS_ERR_NOT_FOUND))])
                (var ([buf : (Array u8 128) (array-repeat (trunc u8 0) 128)])
                  (let ([mlen (let-view #:mut ([sl (array-slice buf)])
                                (os-error-message! (os-error-code e) sl 128))])
                    (and is-nf (> mlen 0)))))])])
      (and ok-file ok-fstat ok-dir ok-miss))))

(define-test os-dir-next-and-typed
  (let-view ([p-dir (slice-lit "{dir_s}")])
    (match (os-dir-open p-dir {dir_len})
      [(Err _e) #f]
      [(Ok d)
       (var ([buf : (Array u8 256) (array-repeat (trunc u8 0) 256)]
             [kind : i32 OS_FILE_UNKNOWN]
             [regs : u64 0]
             [dirs : u64 0]
             [total : u64 0])
         (loop ()
           (let ([got (let-view #:mut ([sl (array-slice buf)])
                        (os-dir-next-typed! d sl 256 kind))])
             (match got
               [(None) (void)]
               [(Some nlen)
                (when (> nlen 0)
                  (set! total (+ total 1))
                  (when (= kind OS_FILE_REG) (set! regs (+ regs 1)))
                  (when (= kind OS_FILE_DIR) (set! dirs (+ dirs 1))))
                (recur)])))
         (and (= total 2)
              (or (= regs 1) (= regs 0))
              (or (= dirs 1) (= dirs 0))
              ;; On macOS/Linux tmpfs/APFS/ext4 d_type reports both reg and dir.
              (= (+ regs dirs) 2)))])))

(define-test os-time-utc-and-local
  (let ([ok0
         (match (os-time-utc 0)
           [(None) #f]
           [(Some dt)
            (and (= (field dt year) 1970)
                 (= (field dt month) 1)
                 (= (field dt day) 1)
                 (= (field dt hour) 0)
                 (= (field dt minute) 0)
                 (= (field dt second) 0)
                 (= (field dt weekday) 4))])]
        [ok1
         (match (os-time-utc 1700000000)
           [(None) #f]
           [(Some dt)
            (and (= (field dt year) 2023)
                 (= (field dt month) 11)
                 (= (field dt day) 14)
                 (= (field dt hour) 22)
                 (= (field dt minute) 13)
                 (= (field dt second) 20)
                 (= (field dt weekday) 2))])]
        [ok-local
         (match (os-time-local 1700000000)
           [(None) #f]
           [(Some dt) (>= (field dt year) 2023)])])
    (and ok0 ok1 ok-local)))

;; Verifies `os-poller-add!` replaces interest mask (fixes macOS kqueue stale EVFILT_WRITE).
(define-test os-poller-replaces-interests
  (os-ignore-sigpipe!)
  (match (os-pipe)
    [(Err _e) #f]
    [(Ok pipe)
     (match (os-poller-new)
       [(Err _e) #f]
       [(Ok poller)
        (let ([wfd (os-pipe-write-fd pipe)])
          (var ([toks : (Array u64 4) (array-repeat (trunc u64 0) 4)]
                [evs  : (Array u32 4) (array-repeat (trunc u32 0) 4)])
            ;; 1. Arm WRITE on empty pipe write end -> immediately writable.
            (let ([ok1
                   (match (os-poller-add! poller wfd OS_POLL_WRITE 10)
                     [(Err _e) #f]
                     [(Ok _u)
                      (let-view #:mut ([ts (array-slice toks)] [es (array-slice evs)])
                        (match (os-poller-wait! poller ts es 4 100)
                          [(Err _e) #f]
                          [(Ok cnt)
                           (and (= cnt 1)
                                (= (slice-ref ts 0) 10)
                                (!= (bitand (slice-ref es 0) OS_POLL_WRITE) 0))]))])])
              ;; 2. Replace with READ ONLY on write end -> WRITE must be cleared (0 events!).
              (let ([ok2
                     (match (os-poller-add! poller wfd OS_POLL_READ 20)
                       [(Err _e) #f]
                       [(Ok _u)
                        (let-view #:mut ([ts (array-slice toks)] [es (array-slice evs)])
                          (match (os-poller-wait! poller ts es 4 20)
                            [(Err _e) #f]
                            [(Ok cnt) (= cnt 0)]))])])
                ;; 3. Replace back to WRITE -> immediately writable with new token 30.
                (let ([ok3
                       (match (os-poller-add! poller wfd OS_POLL_WRITE 30)
                         [(Err _e) #f]
                         [(Ok _u)
                          (let-view #:mut ([ts (array-slice toks)] [es (array-slice evs)])
                            (match (os-poller-wait! poller ts es 4 100)
                              [(Err _e) #f]
                              [(Ok cnt)
                               (and (= cnt 1)
                                    (= (slice-ref ts 0) 30)
                                    (!= (bitand (slice-ref es 0) OS_POLL_WRITE) 0))]))])])
                  (and ok1 ok2 ok3))))))])]))
"#
    );

    let os_file = write_file(&ws, "os_ext_tests.rkt", &os_src);
    let out_nat = run_bedrockc_no_racket(&[
        "test",
        "--mode",
        "native",
        "--no-cache",
        os_file.to_str().unwrap(),
    ]);
    assert_ok(&out_nat, "os extensions (native)");
    let s_nat = String::from_utf8_lossy(&out_nat.stdout);
    assert!(s_nat.contains("4 passed, 0 failed"), "unexpected output:\n{s_nat}");

    let out_asan = run_bedrockc_no_racket(&[
        "test",
        "--mode",
        "native",
        "--sanitize=address",
        "--no-cache",
        os_file.to_str().unwrap(),
    ]);
    assert_ok(&out_asan, "os extensions (--sanitize=address)");
    let s_asan = String::from_utf8_lossy(&out_asan.stdout);
    assert!(s_asan.contains("4 passed, 0 failed"), "unexpected ASan output:\n{s_asan}");

    // Pure vec-zeroed / vec-init + aborting <=16B struct reg_ret parity (native + interp + ASan!)
    let pure_src = r#"#lang bedrock
(require bedrock/std/vec)

(define-struct Pair16 #:layout c [a : u64] [b : u64])
(define-effect (Fail [code : i32]) #:abort)

;; Internal aborting function returning a 16-byte struct (hits `reg_ret` optimization!).
(define-fn (make-pair-checked [x : u64]) -> Pair16
  #:effects (Fail)
  #:inline never
  (if (= x 0)
      (perform Fail -7)
      (Pair16 (+ x 10) (* x 3))))

(define-test abort-reg-ret-struct-parity
  (let ([ok1
         (handle
           (let ([p (make-pair-checked 5)])
             (and (= (field p a) 15) (= (field p b) 15)))
           [(Fail _c) #f])]
        [ok2
         (= (handle
              (let ([p (make-pair-checked 0)])
                (trunc i32 (field p a)))
              [(Fail c) c])
            -7)])
    (and ok1 ok2)))

(define-test vec-zeroed-and-vec-init
  (let ([vu8  (vec-zeroed-u8 8)]
        [vi32 (vec-zeroed-i32 6)]
        [vu32 (vec-zeroed-u32 5)]
        [vi64 (vec-zeroed-i64 4)]
        [vu64 (vec-zeroed-u64 3)]
        [v0   (vec-zeroed-i32 0)]
        [vi   (vec-init 5 (lambda ([i : u64]) (trunc i32 (* i 7))))]
        [vp   (vec-init 3 (lambda ([i : u64]) (Pair16 i (+ i 100))))])
    (let ([ok-zero
           (and (= (vec-len vu8) 8)
                (= (vec-len vi32) 6)
                (= (vec-len vu32) 5)
                (= (vec-len vi64) 4)
                (= (vec-len vu64) 3)
                (= (vec-len v0) 0)
                (let-view ([(s n) (vec-slice vi32)])
                  (and (= n 6) (= (slice-ref s 0) 0) (= (slice-ref s 5) 0)))
                (let-view ([(s n) (vec-slice vu32)])
                  (and (= n 5) (= (slice-ref s 0) 0) (= (slice-ref s 4) 0)))
                (let-view ([(s n) (vec-slice vu64)])
                  (and (= n 3) (= (slice-ref s 0) 0) (= (slice-ref s 2) 0))))]
          [ok-try
           (and (match (vec-try-zeroed-i32 4)
                  [(VecNone) #f]
                  [(VecSome v) (= (vec-len v) 4)])
                (match (vec-try-zeroed-u32 4)
                  [(VecNone) #f]
                  [(VecSome v) (= (vec-len v) 4)])
                (match (vec-try-zeroed-u64 4)
                  [(VecNone) #f]
                  [(VecSome v) (= (vec-len v) 4)]))]
          [ok-init
           (and (= (vec-len vi) 5)
                (let-view ([(s n) (vec-slice vi)])
                  (and (= n 5) (= (slice-ref s 0) 0) (= (slice-ref s 4) 28)))
                (= (vec-len vp) 3)
                (let-view ([(s n) (vec-slice vp)])
                  (let ([p2 (slice-ref s 2)])
                    (and (= n 3) (= (field p2 a) 2) (= (field p2 b) 102)))))])
      (and ok-zero ok-try ok-init))))
"#;
    let pure_file = write_file(&ws, "pure_vec_regret.rkt", pure_src);
    for mode in ["native", "interp"] {
        let out = run_bedrockc_no_racket(&[
            "test",
            "--mode",
            mode,
            "--no-cache",
            pure_file.to_str().unwrap(),
        ]);
        assert_ok(&out, &format!("pure vec & abort reg_ret ({mode})"));
        let s = String::from_utf8_lossy(&out.stdout);
        assert!(s.contains("2 passed, 0 failed"), "unexpected {mode} output:\n{s}");
    }
    let out_pure_asan = run_bedrockc_no_racket(&[
        "test",
        "--mode",
        "native",
        "--sanitize=address",
        "--no-cache",
        pure_file.to_str().unwrap(),
    ]);
    assert_ok(&out_pure_asan, "pure vec & abort reg_ret (--sanitize=address)");

    let _ = fs::remove_dir_all(&ws);
}
