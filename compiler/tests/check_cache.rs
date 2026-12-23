//! `bedrockc check` must say what `bedrockc check --no-cache` says, whatever changed since the
//! results it reuses were stored, and must recheck no more than the change calls for.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

struct Repo {
    dir: PathBuf,
    modules: Vec<&'static str>,
}

/// Whether a check passed, and its errors.
type Outcome = (bool, String);

fn outcome(out: &Output) -> Outcome {
    (out.status.success(), String::from_utf8_lossy(&out.stderr).to_string())
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).to_string()
}

impl Repo {
    /// A repository of these modules, which come after the ones they import.
    fn new(label: &str, modules: &[(&'static str, &str)]) -> Self {
        let name = format!("bedrock-check-cache-{label}-{}", std::process::id());
        let dir = std::env::temp_dir().join(name);
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp repository");
        let dir = fs::canonicalize(dir).expect("temp repository path");
        let bedrock = Path::new(env!("CARGO_MANIFEST_DIR")).join("../bedrock");
        std::os::unix::fs::symlink(bedrock, dir.join("bedrock")).expect("link the language in");
        let repo = Repo { dir, modules: modules.iter().map(|(name, _)| *name).collect() };
        for (name, source) in modules {
            repo.write(name, source);
        }
        repo
    }

    fn write(&self, name: &str, source: &str) {
        let path = self.dir.join(name);
        fs::create_dir_all(path.parent().unwrap()).expect("create directory");
        fs::write(path, source).expect("write module");
    }

    fn read(&self, name: &str) -> String {
        fs::read_to_string(self.dir.join(name)).expect("read module")
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_bedrockc"));
        c.arg("check").args(args).current_dir(&self.dir);
        for var in ["PROOF_CACHE_DIR", "PROOF_DB", "RLIMIT", "UNKNOWN_MODE"] {
            c.env_remove(format!("BEDROCK_{var}"));
        }
        c
    }

    fn check(&self, args: &[&str]) -> Output {
        self.command(args).output().expect("run bedrockc")
    }

    fn uncached(&self) -> BTreeMap<&'static str, Outcome> {
        let children: Vec<_> = self
            .modules
            .iter()
            .map(|&m| {
                let mut c = self.command(&["--no-cache", m]);
                c.stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped());
                (m, c.spawn().expect("run bedrockc"))
            })
            .collect();
        children.into_iter().map(|(m, c)| (m, outcome(&c.wait_with_output().unwrap()))).collect()
    }

    /// Check every module, so that each has a stored result, and expect all to pass.
    fn settle(&self) {
        for m in &self.modules {
            let out = self.check(&[m]);
            assert!(out.status.success(), "{m} should pass: {:?}", outcome(&out));
        }
    }

    /// The modules a check of `name` does not reuse.
    fn rechecked(&self, out: &Output) -> usize {
        let text = stdout(out);
        let number_before = |mark: &str| -> usize {
            let before = text.split(mark).next().filter(|b| b.len() < text.len());
            before.and_then(|b| b.rsplit([' ', '(']).next()?.parse().ok()).unwrap_or(0)
        };
        number_before(" modules") - number_before(" unchanged)")
    }

    /// Make an edit when every module has passed. Checking the edited module must then report
    /// just the errors that uncached checks of all modules find, and so must checking each.
    /// Returns the output of the first check, after undoing the edit.
    fn edit(&self, what: &str, name: &str, from: &str, to: &str) -> Output {
        self.settle();
        let before = self.read(name);
        assert!(before.contains(from), "{from:?} is not in {name}");
        self.write(name, &before.replacen(from, to, 1));
        let truth = self.uncached();
        let first = self.check(&[name]);
        let (passed, errors) = outcome(&first);
        if truth[name].0 {
            for (m, (_, error)) in truth.iter().filter(|(_, (passed, _))| !passed) {
                let error = error.trim_start_matches("bedrockc: ").trim_end();
                assert!(errors.contains(error), "{what}: {m} fails with {error}, got: {errors}");
            }
            let all_pass = truth.values().all(|(passed, _)| *passed);
            assert_eq!(passed, all_pass, "{what}: checking {name} gave {errors}, truth {truth:?}");
        } else {
            assert_eq!((passed, errors), truth[name], "{what}: {name}");
        }
        for _ in 0..2 {
            for m in &self.modules {
                let out = outcome(&self.check(&["--no-importers", m]));
                assert_eq!(out, truth[m], "{what}: {m}");
            }
        }
        self.write(name, &before);
        first
    }

    /// An edit that only its own module can notice.
    fn local_edit(&self, what: &str, name: &str, from: &str, to: &str) {
        let out = self.edit(what, name, from, to);
        assert!(out.status.success(), "{what}: {:?}", outcome(&out));
        assert_eq!(self.rechecked(&out), 1, "{what}: {}", stdout(&out));
        assert!(!stdout(&out).contains("Interface changed"), "{what}: {}", stdout(&out));
    }

    /// An edit that breaks these importers and no others.
    fn breaking_edit(&self, what: &str, name: &str, from: &str, to: &str, broken: &[&str]) {
        let (passed, errors) = outcome(&self.edit(what, name, from, to));
        assert!(!passed, "{what}: should fail");
        let summary = format!("{} of the modules that use it", broken.len());
        assert!(errors.contains(&summary), "{what}: expected {broken:?} to fail: {errors}");
        assert!(errors.contains(&broken.join(", ")), "{what}: expected {broken:?}: {errors}");
    }

    /// An edit that importers can see but that breaks none of them.
    fn harmless_edit(&self, what: &str, name: &str, from: &str, to: &str, importers: usize) {
        let out = self.edit(what, name, from, to);
        let text = stdout(&out);
        assert!(out.status.success(), "{what}: {:?}", outcome(&out));
        assert!(text.contains("Interface changed"), "{what}: {text}");
        assert!(text.contains(&format!("{importers} modules that use it pass too")), "{what}: {text}");
    }
}

impl Drop for Repo {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }
}

const BASE: &str = r#"#lang bedrock
(provide Pair Shape LIMIT Tick bump cap-at tick! pair-sum)
(define-const LIMIT : u64 100)
(define-const HIDDEN : u64 7)
(define-struct Pair [a : u64] [b : u64])
(define-union Shape (Dot) (Box [side : u64]))
(define-effect (Tick [n : u64]) -> Unit #:call)
(define-fn (helper [x : u64]) -> u64 (/ x 2))
(define-fn (bump [x : u64]) -> u64
  #:requires (< x 100)
  (+! x 1))
(define-fn (cap-at [x : u64]) -> u64
  #:ensures (<= result 50)
  (if (< x 50) x 50))
(define-fn (tick! [n : u64]) -> Unit
  #:effects (Tick)
  (perform Tick (helper n)))
(define-fn (pair-sum [p : (Ref Pair)]) -> u64
  (+ (field p a) (field p b)))
"#;

const MODULES: &[(&str, &str)] = &[
    ("base.rkt", BASE),
    (
        "calls.rkt",
        r#"#lang bedrock
(require "base.rkt")
(provide call-bump)
(define-fn (call-bump) -> u64 (bump 60))
"#,
    ),
    (
        "bounds.rkt",
        r#"#lang bedrock
(require "base.rkt")
(provide twice)
(define-fn (small [x : u64]) -> u64
  #:requires (<= x 50)
  (+! x x))
(define-fn (twice [x : u64]) -> u64 (small (cap-at x)))
"#,
    ),
    (
        "data.rkt",
        r#"#lang bedrock
(require "base.rkt")
(provide make-pair side)
(define-fn (make-pair [x : u64]) -> Pair (Pair x 1))
(define-fn (side [s : (Ref Shape)]) -> u64
  (match s
    [(Dot) 0]
    [(Box n) n]))
"#,
    ),
    (
        "ticks.rkt",
        r#"#lang bedrock
(require "base.rkt")
(provide tick-twice!)
(define-fn (tick-twice! [n : u64]) -> Unit
  #:effects (Tick)
  (begin (tick! n) (tick! n)))
"#,
    ),
    (
        "top.rkt",
        r#"#lang bedrock
(require "calls.rkt" "data.rkt")
(provide top)
(define-fn (top) -> u64
  (let ([p (make-pair (call-bump))])
    (field p a)))
"#,
    ),
    ("alone.rkt", "#lang bedrock\n(provide one)\n(define-fn (one) -> u64 1)\n"),
];

#[test]
fn edits_only_their_module_can_notice() {
    let repo = Repo::new("local", MODULES);
    repo.local_edit("comment", "base.rkt", "(define-struct", ";; a comment\n\n(define-struct");
    repo.local_edit("body", "base.rkt", "(/ x 2)", "(/ x 3)");
    repo.local_edit("private constant", "base.rkt", "HIDDEN : u64 7", "HIDDEN : u64 8");
    let private = "(define-fn (extra [x : u64]) -> u64 x)\n(define-fn (helper";
    repo.local_edit("new private function", "base.rkt", "(define-fn (helper", private);
    let signature = "[y : u64]) -> u64\n  #:requires (<= y y)\n  (/ y 2)";
    repo.local_edit("private signature", "base.rkt", "[x : u64]) -> u64 (/ x 2)", signature);
    repo.local_edit("importer's body", "calls.rkt", "(bump 60)", "(bump 61)");
}

#[test]
fn interface_edits_reach_importers() {
    let repo = Repo::new("interface", MODULES);
    repo.breaking_edit("stricter contract", "base.rkt", "(< x 100)", "(< x 10)", &["calls.rkt"]);
    repo.breaking_edit("weaker promise", "base.rkt", "(<= result 50)", "(<= result 500000)", &["bounds.rkt"]);
    let more = "(bump [x : u64] [y : u64])";
    repo.breaking_edit("parameter", "base.rkt", "(bump [x : u64])", more, &["calls.rkt"]);
    let ticking = "(bump [x : u64]) -> u64\n  #:effects (Tick)";
    repo.breaking_edit("effect", "base.rkt", "(bump [x : u64]) -> u64", ticking, &["calls.rkt"]);
    repo.breaking_edit("field", "base.rkt", "[b : u64])", "[b : u64] [c : u64])", &["data.rkt"]);
    repo.breaking_edit("variant", "base.rkt", "(Dot)", "(Dot) (Line [n : u64])", &["data.rkt"]);
    repo.breaking_edit("removed export", "base.rkt", " cap-at tick!", " tick!", &["bounds.rkt"]);
    let two = &["bounds.rkt", "calls.rkt"];
    repo.breaking_edit("two at once", "base.rkt", "LIMIT Tick bump cap-at", "LIMIT Tick", two);
    repo.harmless_edit("looser contract", "base.rkt", "(< x 100)", "(< x 200)", 5);
    repo.harmless_edit("constant", "base.rkt", "LIMIT : u64 100", "LIMIT : u64 90", 5);
    repo.harmless_edit("new export", "base.rkt", "(provide Pair", "(provide HIDDEN Pair", 5);
    // It is not the edited module that has to change: this breaks an import of an import.
    repo.breaking_edit("result", "data.rkt", "u64]) -> Pair (Pair x 1)", "u64]) -> u64 x", &["top.rkt"]);
}

#[test]
fn a_broken_importer_is_reported_until_it_is_fixed() {
    let repo = Repo::new("repeat", MODULES);
    repo.settle();
    repo.write("base.rkt", &BASE.replace("(< x 100)", "(< x 10)"));
    let first = outcome(&repo.check(&["base.rkt"]));
    assert!(!first.0 && first.1.contains("calls.rkt"), "{first:?}");
    assert!(first.1.contains("not checked because"), "top.rkt imports calls.rkt: {first:?}");
    let again = outcome(&repo.check(&["base.rkt"]));
    let errors = |(_, text): &Outcome| text.split("  Interface changed").next().unwrap().to_string();
    assert_eq!((again.0, errors(&again)), (first.0, errors(&first)));
    assert!(first.1.contains("3 others pass"), "{first:?}");
    assert!(!again.1.contains("others pass"), "they passed already: {again:?}");
    assert!(repo.check(&["--no-importers", "base.rkt"]).status.success());
    repo.write("calls.rkt", &repo.read("calls.rkt").replace("60", "6"));
    let fixed = repo.check(&["base.rkt"]);
    assert!(fixed.status.success(), "{:?}", outcome(&fixed));
    assert!(!stdout(&repo.check(&["base.rkt"])).contains("Interface"), "nothing is left to check");
}

#[test]
fn importers_that_never_passed_are_counted() {
    let repo = Repo::new("unknown", MODULES);
    assert!(repo.check(&["base.rkt"]).status.success());
    repo.write("base.rkt", &BASE.replace("(< x 100)", "(< x 10)"));
    let out = repo.check(&["base.rkt"]);
    let text = stdout(&out);
    assert!(out.status.success() && text.contains("5 modules that use it have never passed"), "{text}");
    let (passed, errors) = outcome(&repo.check(&["--importers", "base.rkt"]));
    assert!(!passed && errors.contains("calls.rkt"), "{errors}");
}

#[test]
fn files_that_come_and_go() {
    let repo = Repo::new("files", MODULES);
    repo.settle();
    let calls = repo.read("calls.rkt");
    fs::remove_file(repo.dir.join("calls.rkt")).unwrap();
    for m in ["top.rkt", "data.rkt", "base.rkt"] {
        let expected = outcome(&repo.check(&["--no-cache", m]));
        assert_eq!(outcome(&repo.check(&[m])), expected, "{m} without calls.rkt");
    }
    repo.write("calls.rkt", &calls);
    let out = repo.check(&["top.rkt"]);
    assert!(out.status.success() && repo.rechecked(&out) <= 1, "{}", stdout(&out));
}

#[test]
fn a_damaged_or_unusable_cache_changes_nothing() {
    let repo = Repo::new("damage", MODULES);
    let damage: [fn(&mut Vec<u8>); 4] = [
        |bytes| bytes.clear(),
        |bytes| bytes.truncate(bytes.len() / 2),
        |bytes| bytes.iter_mut().skip(40).step_by(7).for_each(|b| *b ^= 1),
        |bytes| bytes.iter_mut().for_each(|b| *b = 0xff),
    ];
    for (i, damage) in damage.iter().enumerate() {
        for kind in ["pass", "decls", "latest"] {
            repo.settle();
            for dir in fs::read_dir(repo.dir.join(".bedrock-proof-cache/check")).unwrap() {
                for file in fs::read_dir(dir.unwrap().path()).unwrap() {
                    let file = file.unwrap().path();
                    if file.to_string_lossy().ends_with(kind) {
                        let mut bytes = fs::read(&file).unwrap();
                        damage(&mut bytes);
                        fs::write(&file, bytes).unwrap();
                    }
                }
            }
            for (from, to) in [("60", "6"), ("6)", "600)"), ("600)", "60)")] {
                repo.write("calls.rkt", &repo.read("calls.rkt").replace(from, to));
                for m in ["top.rkt", "calls.rkt", "top.rkt"] {
                    let expected = outcome(&repo.check(&["--no-cache", m]));
                    let got = outcome(&repo.check(&["--no-importers", m]));
                    assert_eq!(got, expected, "damage {i} to {kind}, {to}: {m}");
                }
            }
        }
    }
    fs::write(repo.dir.join("a-file"), "").unwrap();
    for m in &repo.modules {
        let out = repo.command(&[m]).env("BEDROCK_PROOF_CACHE_DIR", "a-file/cache").output().unwrap();
        assert!(out.status.success(), "{:?}", outcome(&out));
    }
}

#[test]
fn a_stored_interface_must_be_the_one_that_was_checked() {
    let repo = Repo::new("swapped", MODULES);
    let stored = || -> Vec<PathBuf> {
        let dirs = fs::read_dir(repo.dir.join(".bedrock-proof-cache/check")).unwrap();
        let files = dirs.flat_map(|dir| fs::read_dir(dir.unwrap().path()).unwrap());
        let files = files.map(|file| file.unwrap().path());
        files.filter(|file| file.extension().is_some_and(|x| x == "decls")).collect()
    };
    assert!(repo.check(&["base.rkt"]).status.success());
    let loose = stored();
    repo.write("base.rkt", &BASE.replace("(< x 100)", "(< x 10)"));
    assert!(repo.check(&["base.rkt"]).status.success());
    let strict: Vec<_> = stored().into_iter().filter(|file| !loose.contains(file)).collect();
    assert_eq!((loose.len(), strict.len()), (1, 1));
    fs::copy(&loose[0], &strict[0]).unwrap();
    let expected = outcome(&repo.check(&["--no-cache", "calls.rkt"]));
    assert!(!expected.0);
    assert_eq!(outcome(&repo.check(&["calls.rkt"])), expected);
}

#[test]
fn concurrent_checks_agree() {
    let repo = Repo::new("concurrent", MODULES);
    for value in ["60", "61", "600", "62"] {
        repo.write("calls.rkt", &MODULES[1].1.replace("60", value));
        let expected = outcome(&repo.check(&["--no-cache", "top.rkt"]));
        std::thread::scope(|s| {
            for _ in 0..6 {
                s.spawn(|| assert_eq!(outcome(&repo.check(&["top.rkt"])), expected));
            }
        });
    }
}

#[test]
fn options_are_part_of_the_key() {
    let unproven = "#lang bedrock\n(provide f)\n(define-fn (f [x : u64]) -> u64 (+! x 1))\n";
    let repo = Repo::new("options", &[("f.rkt", unproven)]);
    for _ in 0..2 {
        // With so little effort allowed, the solver can neither prove nor refute it.
        let trap = repo.check(&["--rlimit", "1", "--unknown=trap", "f.rkt"]);
        assert!(trap.status.success() && stdout(&trap).contains("trapped: 1"), "{:?}", outcome(&trap));
        assert!(!repo.check(&["--rlimit", "1", "f.rkt"]).status.success());
        assert!(!repo.check(&["--unknown=trap", "f.rkt"]).status.success());
    }
    repo.write("f.rkt", &unproven.replace("(+! x 1)", "(+ x 1)"));
    assert_eq!(repo.rechecked(&repo.check(&["f.rkt"])), 1);
    assert_eq!(repo.rechecked(&repo.check(&["--rlimit", "1000", "f.rkt"])), 1);
    assert_eq!(repo.rechecked(&repo.check(&["--unknown=trap", "f.rkt"])), 1);
    assert_eq!(repo.rechecked(&repo.check(&["f.rkt"])), 0);
}

#[test]
fn whole_program_results_follow_every_body() {
    let repo = Repo::new(
        "program",
        &[
            ("lib.rkt", "#lang bedrock\n(provide twice)\n(define-fn (same #:forall (T) [x : T]) -> T x)\n(define-fn (twice [x : u64]) -> u64 (+ x (same x)))\n"),
            ("main.rkt", "#lang bedrock\n(require \"lib.rkt\")\n(export-c (run [x : u64]) -> u64 (twice x))\n"),
        ],
    );
    let spec_fns = |out: Output| -> String {
        let text = stdout(&out);
        assert!(out.status.success(), "{:?}", outcome(&out));
        text.split(" spec fns").next().unwrap().rsplit(' ').next().unwrap().to_string()
    };
    let fresh = |repo: &Repo| spec_fns(repo.check(&["--no-cache", "main.rkt"]));
    let before = fresh(&repo);
    for _ in 0..2 {
        assert_eq!(spec_fns(repo.check(&["main.rkt"])), before);
    }
    assert_eq!(repo.rechecked(&repo.check(&["main.rkt"])), 0);
    repo.write("lib.rkt", &repo.read("lib.rkt").replace("(same x)", "x"));
    let after = fresh(&repo);
    assert_ne!(before, after, "the edit should change what is specialized");
    for _ in 0..2 {
        assert_eq!(spec_fns(repo.check(&["main.rkt"])), after);
    }
    let limited = |repo: &Repo, args: &[&str]| {
        outcome(&repo.command(args).env("BEDROCK_MAX_TOTAL_SPECIALIZATIONS", "1").output().unwrap())
    };
    let expected = limited(&repo, &["--no-cache", "main.rkt"]);
    assert_eq!(limited(&repo, &["main.rkt"]), expected);
}

#[test]
fn packages_and_their_manifests() {
    let manifest = "#lang bedrock/package\n(package alpha\n  (deps)\n  (unsafe none)\n  (exports (from \"api.rkt\" Token token-new))\n  (entry \"sub.rkt\" Pin pin-new))\n";
    let repo = Repo::new(
        "packages",
        &[
            ("alpha/hidden.rkt", "#lang bedrock\n(provide offset)\n(define-fn (offset) -> u64 5)\n"),
            ("alpha/api.rkt", "#lang bedrock\n(require \"hidden.rkt\")\n(provide Token token-new)\n(define-struct Token [raw : u64])\n(define-fn (token-new [v : u64]) -> Token (Token (+ v (offset))))\n"),
            ("alpha/sub.rkt", "#lang bedrock\n(provide Pin pin-new)\n(define-struct Pin [at : u64])\n(define-fn (pin-new [v : u64]) -> Pin (Pin v))\n"),
            ("alpha/main.rkt", manifest),
            ("beta/main.rkt", "#lang bedrock/package\n(package beta\n  (deps alpha)\n  (unsafe none)\n  (exports (from \"use.rkt\" raw-of)))\n"),
            ("beta/use.rkt", "#lang bedrock\n(require \"../alpha/main.rkt\")\n(provide raw-of)\n(define-fn (raw-of [v : u64]) -> u64\n  (let ([t (token-new v)]) (field t raw)))\n"),
            ("beta/pins.rkt", "#lang bedrock\n(require \"../alpha/sub.rkt\")\n(provide at-of)\n(define-fn (at-of [v : u64]) -> u64\n  (let ([p (pin-new v)]) (field p at)))\n"),
        ],
    );
    repo.edit("opaque type", "alpha/main.rkt", "\" Token", "\" (opaque Token)");
    repo.edit("opaque type of an entry", "alpha/main.rkt", " Pin", " (opaque Pin)");
    repo.edit("unexported function of an entry", "alpha/main.rkt", " pin-new", "");
    repo.edit("unexported function", "alpha/main.rkt", " token-new", "");
    repo.edit("undeclared dependency", "beta/main.rkt", "(deps alpha)", "(deps)");
    repo.edit("private module", "beta/use.rkt", "alpha/main.rkt", "alpha/hidden.rkt");
    repo.edit("unknown export", "alpha/main.rkt", "token-new", "token-old");
    repo.edit("missing file", "alpha/main.rkt", "api.rkt", "gone.rkt");
    repo.edit("type behind a package", "alpha/api.rkt", "[raw : u64]", "[raw : u64] [x : u64]");
    repo.local_edit("body behind a package", "alpha/hidden.rkt", "u64 5", "u64 6");
}

#[test]
fn macros_and_what_they_expand_to() {
    let repo = Repo::new(
        "macros",
        &[
            ("macros.rkt", "#lang bedrock\n(require (for-syntax racket/base))\n(provide plus)\n(define-syntax (plus stx)\n  (syntax-case stx () [(_ x) #'(+ x 1)]))\n"),
            ("user.rkt", "#lang bedrock\n(require \"macros.rkt\")\n(provide next)\n(define-fn (next [x : u64]) -> u64 (plus x))\n"),
            ("top.rkt", "#lang bedrock\n(require \"user.rkt\")\n(provide top)\n(define-fn (top) -> u64 (next 1))\n"),
        ],
    );
    repo.local_edit("body with a macro", "user.rkt", "(plus x)", "(plus (plus x))");
    repo.edit("macro", "macros.rkt", "(+ x 1)", "(+ x 2)");
    // A macro is not part of its module's interface, so only `--importers` checks its users.
    repo.settle();
    repo.write("macros.rkt", &repo.read("macros.rkt").replace("(+ x 1)", "(+! x 1)"));
    let expected = outcome(&repo.check(&["--no-cache", "top.rkt"]));
    assert!(!expected.0, "the new expansion can overflow");
    assert_eq!(outcome(&repo.check(&["--no-importers", "top.rkt"])), expected);
    assert!(repo.check(&["macros.rkt"]).status.success());
    let (passed, errors) = outcome(&repo.check(&["--importers", "macros.rkt"]));
    assert!(!passed && errors.contains("user.rkt"), "{errors}");
}
