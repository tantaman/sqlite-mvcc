//! End-to-end integration tests for:
//!   (a) Full checked `ModuleArtifact` caching across `build`, `test`, `interp`, and `emit-artifact`
//!       (including interface-preserving body edits);
//!   (b) Cache invalidation on body, interface, and package manifest edits, plus never caching
//!       trapped/failed checks and recovering from corrupt `.art` files;
//!   (c) `bedrockc test` affected-test selection & location-stripped pure verdict caching;
//!   (d) `--dry-run`, `--all`, `--verbose`, and `--no-cache` behavior and reason reporting;
//!   (e) Impure tests (`import-c`, actors, `Suspend`, `--extra-c`) and failing tests never falsely
//!       cached;
//!   (f) Multi-file `bedrockc test`, `--mode native|interp|both`, and zero-Racket routing in
//!       `bin/lang-maker`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

struct TestRepo {
    dir: PathBuf,
}

impl TestRepo {
    fn new(label: &str, files: &[(&str, &str)]) -> Self {
        let name = format!("bedrock-test-cache-{label}-{}", std::process::id());
        let dir = std::env::temp_dir().join(name);
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp repo");
        let dir = fs::canonicalize(dir).expect("canonical temp repo");
        let bedrock = Path::new(env!("CARGO_MANIFEST_DIR")).join("../bedrock");
        std::os::unix::fs::symlink(bedrock, dir.join("bedrock")).expect("symlink bedrock");
        let repo = Self { dir };
        for (rel, content) in files {
            repo.write(rel, content);
        }
        repo
    }

    fn write(&self, rel: &str, content: &str) {
        let path = self.dir.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create parent dir");
        }
        fs::write(path, content).expect("write file");
    }

    fn read(&self, rel: &str) -> String {
        fs::read_to_string(self.dir.join(rel)).expect("read file")
    }

    fn bedrockc(&self, args: &[&str]) -> Output {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_bedrockc"));
        cmd.args(args).current_dir(&self.dir);
        for var in [
            "BEDROCK_PROOF_CACHE_DIR",
            "BEDROCK_BUILD_CACHE_DIR",
            "BEDROCK_PROOF_DB",
            "BEDROCK_RLIMIT",
            "BEDROCK_UNKNOWN_MODE",
        ] {
            cmd.env_remove(var);
        }
        cmd.output().expect("run bedrockc")
    }
}

impl Drop for TestRepo {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }
}

fn out_str(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).to_string()
}

fn err_str(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).to_string()
}

fn assert_ok(out: &Output, ctx: &str) -> String {
    assert!(
        out.status.success(),
        "{ctx} failed:\nstdout:\n{}\nstderr:\n{}",
        out_str(out),
        err_str(out)
    );
    out_str(out)
}

#[test]
fn module_artifact_cache_hits_on_build_test_interp_and_emit_artifact() {
    let repo = TestRepo::new(
        "modart-reuse",
        &[
            (
                "base.rkt",
                r#"#lang bedrock
(provide bump)
(define-fn (bump [x : u64]) -> u64 (+ x 1))
"#,
            ),
            (
                "mid.rkt",
                r#"#lang bedrock
(require "base.rkt")
(provide bump2)
(define-fn (bump2 [x : u64]) -> u64 (bump (bump x)))
"#,
            ),
            (
                "top.rkt",
                r#"#lang bedrock
(require "mid.rkt")
(export-c (run_top [x : u64]) -> u64 (bump2 x))
(define-test t-top (= (bump2 10) 12))
"#,
            ),
        ],
    );

    // 1. Cold build checks all 3 modules.
    let s1 = assert_ok(
        &repo.bedrockc(&["build", "top.rkt", "-o", "top.o", "--profile"]),
        "cold build",
    );
    assert!(
        s1.contains("modules:     3 checked, 0 cached"),
        "expected 3 checked, 0 cached on cold build:\n{s1}"
    );

    // 2. Warm repeat build reuses all 3 full ModuleArtifacts.
    let s2 = assert_ok(
        &repo.bedrockc(&["build", "top.rkt", "-o", "top.o", "--profile"]),
        "warm build",
    );
    assert!(
        s2.contains("modules:     0 checked, 3 cached"),
        "expected 0 checked, 3 cached on warm build:\n{s2}"
    );

    // 3. `bedrockc test` right after build also gets 100% ModuleArtifact cache hits.
    let st = assert_ok(
        &repo.bedrockc(&["test", "top.rkt", "--verbose"]),
        "warm test after build",
    );
    assert!(
        st.contains("(modules: 0 checked, 3 cached)"),
        "expected test to reuse cached ModuleArtifacts:\n{st}"
    );

    // 4. `bedrockc emit-artifact` and `bedrockc interp` work against cached ModuleArtifacts.
    let interp1 = assert_ok(
        &repo.bedrockc(&["interp", "top.rkt", "--fn", "run_top", "--arg", "10"]),
        "interp before edit",
    );
    assert_eq!(interp1.trim(), "12");
    let art_out = assert_ok(&repo.bedrockc(&["emit-artifact", "top.rkt"]), "emit-artifact");
    assert!(art_out.contains("k-module-artifact"), "unexpected artifact: {art_out}");

    // 5. Interface-preserving body edit in base.rkt: only base.rkt re-checks; mid.rkt & top.rkt
    //    remain 100% cache hits on `build` AND `interp` observes the updated body!
    repo.write(
        "base.rkt",
        r#"#lang bedrock
(provide bump)
(define-fn (bump [x : u64]) -> u64 (+ x 5))
"#,
    );
    let s3 = assert_ok(
        &repo.bedrockc(&["build", "top.rkt", "-o", "top.o", "--profile"]),
        "build after body edit",
    );
    assert!(
        s3.contains("modules:     1 checked, 2 cached"),
        "expected 1 checked, 2 cached after body-only edit in base.rkt:\n{s3}"
    );
    let interp2 = assert_ok(
        &repo.bedrockc(&["interp", "top.rkt", "--fn", "run_top", "--arg", "10"]),
        "interp after body edit",
    );
    assert_eq!(
        interp2.trim(),
        "20",
        "interp must execute the updated base.rkt body"
    );
}

#[test]
fn module_artifact_cache_invalidation_manifest_trapped_and_corrupt_art() {
    let manifest = r#"#lang bedrock/package
(package alpha
  (deps)
  (unsafe none)
  (exports (from "api.rkt" Token token-new)))
"#;
    let repo = TestRepo::new(
        "modart-inval",
        &[
            (
                "alpha/api.rkt",
                r#"#lang bedrock
(provide Token token-new)
(define-struct Token [raw : u64])
(define-fn (token-new [v : u64]) -> Token (Token (+ v 1)))
"#,
            ),
            ("alpha/main.rkt", manifest),
            (
                "beta/main.rkt",
                r#"#lang bedrock/package
(package beta
  (deps alpha)
  (unsafe none)
  (exports (from "use.rkt" get-raw)))
"#,
            ),
            (
                "beta/use.rkt",
                r#"#lang bedrock
(require "../alpha/main.rkt")
(provide get-raw)
(define-fn (get-raw [v : u64]) -> u64
  (let ([t (token-new v)]) (field t raw)))
(export-c (api_get_raw [v : u64]) -> u64 (get-raw v))
"#,
            ),
            (
                "unproven.rkt",
                r#"#lang bedrock
(provide risky)
(define-fn (risky [x : u64]) -> u64 (+! x 1))
"#,
            ),
        ],
    );

    // Cold build -> warm build.
    let s1 = assert_ok(
        &repo.bedrockc(&["build", "beta/use.rkt", "-o", "use.o", "--profile"]),
        "cold package build",
    );
    assert!(s1.contains("modules:     3 checked, 0 cached"), "{s1}");
    let s2 = assert_ok(
        &repo.bedrockc(&["build", "beta/use.rkt", "-o", "use.o", "--profile"]),
        "warm package build",
    );
    assert!(s2.contains("modules:     0 checked, 3 cached"), "{s2}");

    // Body-only edit inside alpha/api.rkt: only alpha/api.rkt re-checks (1 checked, 2 cached).
    repo.write(
        "alpha/api.rkt",
        &repo.read("alpha/api.rkt").replace("(+ v 1)", "(+ v 2)"),
    );
    let s3 = assert_ok(
        &repo.bedrockc(&["build", "beta/use.rkt", "-o", "use.o", "--profile"]),
        "body edit behind package",
    );
    assert!(s3.contains("modules:     1 checked, 2 cached"), "{s3}");

    // Manifest edit: mark Token opaque -> beta/use.rkt must fail (field access forbidden)!
    repo.write(
        "alpha/main.rkt",
        &manifest.replace("Token token-new", "(opaque Token) token-new"),
    );
    let bad = repo.bedrockc(&["build", "beta/use.rkt", "-o", "use.o"]);
    assert!(
        !bad.status.success(),
        "making Token opaque must invalidate cache and fail build"
    );

    // Revert manifest -> builds cleanly again.
    repo.write("alpha/main.rkt", manifest);
    assert_ok(
        &repo.bedrockc(&["build", "beta/use.rkt", "-o", "use.o"]),
        "build after reverting manifest",
    );

    // Interface edit in alpha/api.rkt (rename field `raw` -> `val`) -> fails build!
    repo.write(
        "alpha/api.rkt",
        &repo.read("alpha/api.rkt").replace("[raw : u64]", "[val : u64]"),
    );
    let bad_iface = repo.bedrockc(&["build", "beta/use.rkt", "-o", "use.o"]);
    assert!(
        !bad_iface.status.success(),
        "changing exported struct field must invalidate cache and fail build"
    );
    repo.write(
        "alpha/api.rkt",
        &repo.read("alpha/api.rkt").replace("[val : u64]", "[raw : u64]"),
    );
    assert_ok(
        &repo.bedrockc(&["build", "beta/use.rkt", "-o", "use.o"]),
        "build after restoring field",
    );

    // Corrupt stored files -> every command still succeeds by re-checking and repairing them.
    let check_dir = repo.dir.join(".bedrock-proof-cache/check");
    let stored = |kind: &str| -> Vec<PathBuf> {
        let dirs = fs::read_dir(&check_dir).unwrap();
        let files = dirs.flat_map(|dir| fs::read_dir(dir.unwrap().path()).unwrap());
        let files = files.map(|file| file.unwrap().path());
        files.filter(|p| p.extension().is_some_and(|e| e == kind)).collect()
    };
    let corrupt = |kind: &str| {
        let files = stored(kind);
        assert!(files.len() >= 3, "expected at least 3 .{kind} files, found {}", files.len());
        for p in files {
            fs::write(&p, b"not-a-valid-artifact").unwrap();
        }
    };
    let is_corrupt = |p: &PathBuf| fs::read(p).unwrap() == b"not-a-valid-artifact";
    // Only commands that need all of every module read `.art`.
    let report = assert_ok(&repo.bedrockc(&["audit", "beta/use.rkt"]), "audit");
    let arts = stored("art").len();
    corrupt("art");
    let again = assert_ok(&repo.bedrockc(&["audit", "beta/use.rkt"]), "audit with corrupt .art");
    assert_eq!(again, report);
    let repaired = arts - stored("art").iter().filter(|p| is_corrupt(p)).count();
    assert_eq!(repaired, 3, "the 3 modules should have been checked again");
    corrupt("whole");
    let s_rec = assert_ok(
        &repo.bedrockc(&["build", "beta/use.rkt", "-o", "use.o", "--profile"]),
        "recover from corrupt .whole",
    );
    assert!(s_rec.contains("modules:     3 checked, 0 cached"), "{s_rec}");
    let s_repaired = assert_ok(
        &repo.bedrockc(&["build", "beta/use.rkt", "-o", "use.o", "--profile"]),
        "repaired cache hit",
    );
    assert!(s_repaired.contains("modules:     0 checked, 3 cached"), "{s_repaired}");

    // Trapped obligations must NEVER be cached!
    for run in 0..2 {
        let trap_out = assert_ok(
            &repo.bedrockc(&[
                "profile",
                "unproven.rkt",
                "--rlimit",
                "1",
                "--unknown=trap",
            ]),
            &format!("trapped profile run {run}"),
        );
        assert!(
            trap_out.contains("modules:     1 checked, 0 cached"),
            "trapped artifact must never be cached (run {run}):\n{trap_out}"
        );
        let strict_fail = repo.bedrockc(&["profile", "unproven.rkt", "--rlimit", "1"]);
        assert!(
            !strict_fail.status.success(),
            "strict check must still fail after trapped run"
        );
    }
}

#[test]
fn affected_test_selection_skips_unaffected_and_tracks_transitive_deps() {
    let lib_src = r#"#lang bedrock
(provide fn-a fn-b Res make-res res-drop LIMIT run-op)

(define-const LIMIT : u64 100)

(define-struct Res #:layout c #:drop res-drop
  [val : u64])

(define-fn (make-res [v : u64]) -> Res (Res v))
(define-fn (res-drop [r : (Mut Res)]) -> Unit (void))

(define-fn (fn-a [x : u64]) -> u64 (+ x 1))
(define-fn (fn-b [x : u64]) -> u64 (+ x 2))

(define-fn (op-zero [x : u64]) -> u64 (+ x 10))
(define-fn (op-one [x : u64]) -> u64 (+ x 20))

(define-dispatch-table Ops (op-zero op-one))

(define-fn (run-op [idx : u8] [x : u64]) -> u64
  (if (< idx 2)
      (dispatch Ops idx x)
      0))
"#;
    let tests_src = r#"#lang bedrock
(require "lib.rkt")

(define-test t-a (= (fn-a 5) 6))
(define-test t-b (= (fn-b 5) 7))
(define-test t-drop
  (let ([r (make-res 42)])
    (= (field r val) 42)))
(define-test t-const (= LIMIT 100))
(define-test t-dispatch (= (run-op 1 5) 25))
"#;
    let repo = TestRepo::new("affected", &[("lib.rkt", lib_src), ("tests.rkt", tests_src)]);

    // 1. Initial dry-run: all 5 are new tests.
    let d0 = assert_ok(&repo.bedrockc(&["test", "tests.rkt", "--dry-run"]), "dry-run 0");
    assert!(d0.contains("5 to run, 0 cached (5 defined)"), "{d0}");
    assert!(d0.contains("t-a (new test)"), "{d0}");
    assert!(d0.contains("t-b (new test)"), "{d0}");

    // 2. First real run executes all 5 and caches their pure verdicts.
    let r1 = assert_ok(&repo.bedrockc(&["test", "tests.rkt"]), "first run");
    assert!(r1.contains("Tests: 5 passed, 0 failed (5 defined)"), "{r1}");
    assert!(!r1.contains("cached"), "first run should not report cached: {r1}");

    // 3. Repeat run skips all 5 (100% cached, zero specialization/compile!).
    let r2 = assert_ok(&repo.bedrockc(&["test", "tests.rkt", "--verbose"]), "repeat run");
    assert!(
        r2.contains("Tests: 5 passed, 0 failed (5 defined) (5 cached)"),
        "{r2}"
    );
    assert!(r2.contains("  [PASS] (native) t-a"), "{r2}");
    assert!(r2.contains("(modules: 0 checked, 2 cached)"), "{r2}");

    // 4. Adding comments & shifting line numbers leaves ALL 5 tests cached!
    repo.write("lib.rkt", &format!(";; moved lines\n\n\n{lib_src}"));
    repo.write("tests.rkt", &format!(";; comment\n\n{tests_src}"));
    let d_shift = assert_ok(
        &repo.bedrockc(&["test", "tests.rkt", "--dry-run"]),
        "dry-run after line shifts",
    );
    assert!(
        d_shift.contains("0 to run, 5 cached (5 defined)"),
        "comments/line shifts must not invalidate tests:\n{d_shift}"
    );

    // 5. Edit `fn-a` body -> ONLY `t-a` is affected!
    repo.write("lib.rkt", &lib_src.replace("(+ x 1)", "(+ x 10)"));
    let d_a = assert_ok(
        &repo.bedrockc(&["test", "tests.rkt", "--dry-run"]),
        "dry-run after editing fn-a",
    );
    assert!(d_a.contains("1 to run, 4 cached (5 defined)"), "{d_a}");
    assert!(d_a.contains("[RUN]    t-a (fn fn-a (lib.rkt) changed)"), "{d_a}");
    assert!(!d_a.contains("t-b"), "{d_a}");

    // Run after editing fn-a: t-a now fails (5+10 != 6) while the 4 unaffected stay cached!
    let r_a_fail = repo.bedrockc(&["test", "tests.rkt"]);
    assert!(!r_a_fail.status.success(), "t-a must fail after breaking fn-a");
    let s_fail = out_str(&r_a_fail);
    assert!(s_fail.contains("  [FAIL] (native) t-a"), "{s_fail}");
    assert!(s_fail.contains("Tests: 4 passed, 1 failed (5 defined) (4 cached)"), "{s_fail}");

    // Restore lib.rkt -> t-a returns to its previously cached passing verdict!
    repo.write("lib.rkt", lib_src);
    let r_restored = assert_ok(&repo.bedrockc(&["test", "tests.rkt"]), "run after restore");
    assert!(
        r_restored.contains("Tests: 5 passed, 0 failed (5 defined) (5 cached)"),
        "restoring fn-a should hit cached verdict:\n{r_restored}"
    );

    // 6. Edit `res-drop` (reachable ONLY via `Res`'s `#:drop` fn!) -> ONLY `t-drop` reruns!
    repo.write(
        "lib.rkt",
        &lib_src.replace("(void)", "(begin (let ([_ (field r val)]) (void)))"),
    );
    let d_drop = assert_ok(
        &repo.bedrockc(&["test", "tests.rkt", "--dry-run"]),
        "dry-run after editing res-drop",
    );
    assert!(d_drop.contains("1 to run, 4 cached (5 defined)"), "{d_drop}");
    assert!(d_drop.contains("t-drop"), "{d_drop}");
    assert!(d_drop.contains("res-drop"), "{d_drop}");
    repo.write("lib.rkt", lib_src);

    // 7. Edit `LIMIT` const -> ONLY `t-const` reruns!
    repo.write("lib.rkt", &lib_src.replace("LIMIT : u64 100", "LIMIT : u64 200"));
    let d_const = assert_ok(
        &repo.bedrockc(&["test", "tests.rkt", "--dry-run"]),
        "dry-run after editing LIMIT",
    );
    assert!(d_const.contains("1 to run, 4 cached (5 defined)"), "{d_const}");
    assert!(d_const.contains("t-const"), "{d_const}");
    repo.write("lib.rkt", lib_src);

    // 8. Edit `op-one` inside `Ops` dispatch table -> ONLY `t-dispatch` reruns!
    repo.write("lib.rkt", &lib_src.replace("(+ x 20)", "(+ x 30)"));
    let d_disp = assert_ok(
        &repo.bedrockc(&["test", "tests.rkt", "--dry-run"]),
        "dry-run after editing op-one",
    );
    assert!(d_disp.contains("1 to run, 4 cached (5 defined)"), "{d_disp}");
    assert!(d_disp.contains("t-dispatch"), "{d_disp}");
}

#[test]
fn dry_run_all_no_cache_and_failures_never_cached() {
    let repo = TestRepo::new(
        "flags-and-fail",
        &[(
            "suite.rkt",
            r#"#lang bedrock
(define-test t-ok (= (+ 2 2) 4))
(define-test t-fail (= (+ 2 2) 5))
"#,
        )],
    );

    // 1. Run with 1 pass + 1 fail -> exit non-zero; t-ok cached, t-fail NOT cached.
    let first = repo.bedrockc(&["test", "suite.rkt"]);
    assert!(!first.status.success(), "suite must fail");
    assert!(out_str(&first).contains("Tests: 1 passed, 1 failed (2 defined)"));

    // 2. Dry-run explains `t-fail (failed last time)` while `t-ok` is cached.
    let dry = assert_ok(
        &repo.bedrockc(&["test", "suite.rkt", "--dry-run", "--verbose"]),
        "dry-run after fail",
    );
    assert!(dry.contains("1 to run, 1 cached (2 defined)"), "{dry}");
    assert!(dry.contains("[RUN]    t-fail (failed last time)"), "{dry}");
    assert!(dry.contains("[CACHED] t-ok"), "{dry}");

    // 3. Re-running STILL fails (failed verdict never cached).
    let second = repo.bedrockc(&["test", "suite.rkt"]);
    assert!(!second.status.success(), "failed test must keep failing");
    assert!(out_str(&second).contains("Tests: 1 passed, 1 failed (2 defined) (1 cached)"));

    // 4. Fix t-fail -> passes -> now both cached!
    repo.write(
        "suite.rkt",
        r#"#lang bedrock
(define-test t-ok (= (+ 2 2) 4))
(define-test t-fail (= (+ 2 2) 4))
"#,
    );
    let fixed = assert_ok(&repo.bedrockc(&["test", "suite.rkt"]), "run after fix");
    assert!(fixed.contains("Tests: 2 passed, 0 failed (2 defined) (1 cached)"), "{fixed}");

    let dry_clean = assert_ok(
        &repo.bedrockc(&["test", "suite.rkt", "--dry-run"]),
        "dry-run clean",
    );
    assert!(dry_clean.contains("0 to run, 2 cached (2 defined)"), "{dry_clean}");

    // 5. `--all` forces re-running all tests even when cached.
    let dry_all = assert_ok(
        &repo.bedrockc(&["test", "suite.rkt", "--all", "--dry-run"]),
        "dry-run --all",
    );
    assert!(dry_all.contains("2 to run, 0 cached (2 defined)"), "{dry_all}");
    assert!(dry_all.contains("t-ok (--all)"), "{dry_all}");
    assert!(dry_all.contains("t-fail (--all)"), "{dry_all}");
    let run_all = assert_ok(&repo.bedrockc(&["test", "suite.rkt", "--all"]), "run --all");
    assert!(run_all.contains("Tests: 2 passed, 0 failed (2 defined)"), "{run_all}");
    assert!(!run_all.contains("cached"), "--all must not skip tests: {run_all}");

    // 6. `--no-cache` forces re-running all tests without reading cache.
    let dry_nc = assert_ok(
        &repo.bedrockc(&["test", "suite.rkt", "--no-cache", "--dry-run"]),
        "dry-run --no-cache",
    );
    assert!(dry_nc.contains("2 to run, 0 cached (2 defined)"), "{dry_nc}");
    assert!(dry_nc.contains("(--no-cache)"), "{dry_nc}");
    let run_nc = assert_ok(&repo.bedrockc(&["test", "suite.rkt", "--no-cache"]), "run --no-cache");
    assert!(!run_nc.contains("cached"), "--no-cache must not use cache: {run_nc}");
}

#[test]
fn impure_tests_always_rerun_import_c_actors_suspend_and_extra_c() {
    let repo = TestRepo::new(
        "impure",
        &[
            (
                "impure.rkt",
                r#"#lang bedrock
(import-c abs ([x : i32]) -> i32)

(define-actor BoxedVal
  [n : i64]
  (on (Get) -> i64 (field self n)))

(define-fn (pure-add [x : i32]) -> i32 (+ x 1))

(define-fn (yield-once) -> i32
  #:effects (Suspend)
  (begin
    (perform Suspend)
    7))

(define-test t-pure (= (pure-add 41) 42))
(define-test t-import-c (= (abs -7) 7))
(define-test t-suspend
  (= (handle (yield-once) [(Suspend) (void)]) 7))
(define-test t-actor
  (let ([a (actor-spawn BoxedVal 10)])
    (begin
      (actor-send! a Get)
      #t)))
"#,
            ),
            (
                "extra.c",
                "int bedrock_dummy_extra_c_helper(void) { return 1; }\n",
            ),
        ],
    );

    // 1. Dry-run classifies pure vs impure accurately.
    let d1 = assert_ok(
        &repo.bedrockc(&["test", "impure.rkt", "--dry-run"]),
        "dry-run impure 1",
    );
    assert!(d1.contains("4 to run, 0 cached (4 defined)"), "{d1}");
    assert!(d1.contains("[RUN]    t-pure (new test)"), "{d1}");
    assert!(d1.contains("[RUN]    t-import-c (impure: calls C import `abs`)"), "{d1}");
    assert!(d1.contains("[RUN]    t-suspend (impure: uses Suspend)"), "{d1}");
    assert!(d1.contains("[RUN]    t-actor (impure: uses actor `BoxedVal`)"), "{d1}");

    // 2. Run pure + import-c + suspend tests (skip actor execution in native single-thread
    //    if actor runtime needs worker setup — test t-pure & t-import-c execution directly!).
    let r1 = assert_ok(
        &repo.bedrockc(&["test", "impure.rkt", "--filter", "t-pure"]),
        "run t-pure",
    );
    assert!(r1.contains("Tests: 1 passed, 0 failed (1 defined)"), "{r1}");

    let r2 = assert_ok(
        &repo.bedrockc(&["test", "impure.rkt", "--filter", "t-import-c"]),
        "run t-import-c 1",
    );
    assert!(r2.contains("Tests: 1 passed, 0 failed (1 defined)"), "{r2}");
    assert!(!r2.contains("cached"), "{r2}");

    // 3. Second run of t-import-c STILL re-runs (never cached), while t-pure IS cached!
    let r2_again = assert_ok(
        &repo.bedrockc(&["test", "impure.rkt", "--filter", "t-import-c", "--verbose"]),
        "run t-import-c 2",
    );
    assert!(
        !r2_again.contains("(1 cached)") && !r2_again.contains("(cached)"),
        "impure import-c must never be cached: {r2_again}"
    );
    assert!(r2_again.contains("impure: calls C import `abs`"), "{r2_again}");

    let d2 = assert_ok(
        &repo.bedrockc(&["test", "impure.rkt", "--dry-run"]),
        "dry-run after running pure + import-c",
    );
    assert!(
        d2.contains("3 to run, 1 cached (4 defined)"),
        "only t-pure should be cached, all 3 impure tests must remain to-run:\n{d2}"
    );
    assert!(!d2.contains("[RUN]    t-pure"), "{d2}");

    // 4. Passing `--extra-c` marks even `t-pure` impure so it ALWAYS re-runs!
    let d_extra = assert_ok(
        &repo.bedrockc(&[
            "test",
            "impure.rkt",
            "--filter",
            "t-pure",
            "--extra-c",
            "extra.c",
            "--dry-run",
        ]),
        "dry-run with --extra-c",
    );
    assert!(d_extra.contains("1 to run, 0 cached (1 defined)"), "{d_extra}");
    assert!(d_extra.contains("impure: uses --extra-c"), "{d_extra}");
}

#[test]
fn multi_file_and_modes_native_interp_both() {
    let repo = TestRepo::new(
        "multi-and-modes",
        &[
            (
                "a.rkt",
                "#lang bedrock\n(define-test t-a (= (+ 1 2) 3))\n",
            ),
            (
                "b.rkt",
                "#lang bedrock\n(define-test t-b (= (* 3 4) 12))\n",
            ),
        ],
    );

    // Multi-file native test: cold then warm.
    let m1 = assert_ok(&repo.bedrockc(&["test", "a.rkt", "b.rkt"]), "multi cold");
    assert!(m1.contains("[PASS] (native) t-a"), "{m1}");
    assert!(m1.contains("[PASS] (native) t-b"), "{m1}");
    let m2 = assert_ok(&repo.bedrockc(&["test", "a.rkt", "b.rkt"]), "multi warm");
    assert_eq!(m2.matches("(1 cached)").count(), 2, "both files must hit cache:\n{m2}");

    // Switching to `--mode interp` must NOT reuse native verdict; second interp run hits cache.
    let i1 = assert_ok(
        &repo.bedrockc(&["test", "--mode", "interp", "a.rkt"]),
        "interp cold",
    );
    assert!(i1.contains("[PASS] (interp) t-a"), "{i1}");
    assert!(!i1.contains("cached"), "interp must not reuse native cache:\n{i1}");
    let i2 = assert_ok(
        &repo.bedrockc(&["test", "--mode", "interp", "a.rkt"]),
        "interp warm",
    );
    assert!(i2.contains("Tests: 1 passed, 0 failed (1 defined) (1 cached)"), "{i2}");

    // `--mode both` runs both native and interp, then caches both together.
    let b1 = assert_ok(
        &repo.bedrockc(&["test", "--mode=both", "a.rkt"]),
        "both cold",
    );
    assert!(b1.contains("Tests: 2 passed, 0 failed (1 defined)"), "{b1}");
    assert!(!b1.contains("cached"), "{b1}");
    let b2 = assert_ok(
        &repo.bedrockc(&["test", "--mode=both", "a.rkt"]),
        "both warm",
    );
    assert!(b2.contains("Tests: 2 passed, 0 failed (1 defined) (1 cached)"), "{b2}");
}

#[test]
fn lang_maker_test_zero_racket_routing() {
    let repo = TestRepo::new(
        "routing",
        &[
            (
                "pure.rkt",
                "#lang bedrock\n(define-test t-routed (= (+ 20 22) 42))\n",
            ),
            (
                "rkt_suite.rkt",
                "#lang racket/base\n(displayln \"racket\")\n",
            ),
        ],
    );

    // Create a stub RACKET executable that prints a marker and exits 42 if invoked.
    let stub = repo.dir.join("fake-racket.sh");
    fs::write(&stub, "#!/bin/sh\necho FAKE_RACKET_INVOKED \"$@\"\nexit 42\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&stub, fs::Permissions::from_mode(0o755)).unwrap();
    }

    let lang_maker = Path::new(env!("CARGO_MANIFEST_DIR")).join("../bin/lang-maker");
    let run_lm = |args: &[&str]| -> Output {
        Command::new(&lang_maker)
            .args(args)
            .current_dir(&repo.dir)
            .env("BEDROCKC", env!("CARGO_BIN_EXE_bedrockc"))
            .env("RACKET", &stub)
            .output()
            .expect("run bin/lang-maker")
    };

    // 1. Pure `#lang bedrock` file routes directly to `bedrockc test` — ZERO Racket!
    let direct = assert_ok(&run_lm(&["test", "pure.rkt"]), "direct bedrock route");
    assert!(direct.contains("[PASS] (native) t-routed"), "{direct}");
    assert!(!direct.contains("FAKE_RACKET_INVOKED"), "{direct}");

    // Second call hits cache too, still ZERO Racket!
    let direct2 = assert_ok(&run_lm(&["test", "pure.rkt"]), "direct cached route");
    assert!(direct2.contains("(1 cached)"), "{direct2}");

    // 2. `--mode model` and `--mode=model` fall back to Racket.
    let model1 = run_lm(&["test", "pure.rkt", "--mode", "model"]);
    assert_eq!(model1.status.code(), Some(42));
    assert!(out_str(&model1).contains("FAKE_RACKET_INVOKED"), "{}", out_str(&model1));

    let model2 = run_lm(&["test", "pure.rkt", "--mode=model"]);
    assert_eq!(model2.status.code(), Some(42));
    assert!(out_str(&model2).contains("FAKE_RACKET_INVOKED"), "{}", out_str(&model2));

    // 3. `#lang racket/base` file falls back to Racket.
    let rkt = run_lm(&["test", "rkt_suite.rkt"]);
    assert_eq!(rkt.status.code(), Some(42));
    assert!(out_str(&rkt).contains("FAKE_RACKET_INVOKED"), "{}", out_str(&rkt));

    // 4. No positional files falls back to Racket.
    let no_files = run_lm(&["test", "--dry-run"]);
    assert_eq!(no_files.status.code(), Some(42));
    assert!(out_str(&no_files).contains("FAKE_RACKET_INVOKED"), "{}", out_str(&no_files));
}
