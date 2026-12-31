//! `bedrockc check` must say what `bedrockc check --no-cache` says, whatever changed since the
//! results it reuses were stored, and must recheck no more than the change calls for.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

static REPO_SEQ: AtomicUsize = AtomicUsize::new(0);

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
        let seq = REPO_SEQ.fetch_add(1, Ordering::Relaxed);
        let name = format!("bedrock-check-cache-{label}-{}-{seq}", std::process::id());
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
        self.bedrockc(&[&["check"], args].concat())
    }

    fn bedrockc(&self, args: &[&str]) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_bedrockc"));
        c.args(args).current_dir(&self.dir);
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
fn contracts_of_views_and_effects_reach_importers() {
    let repo = Repo::new(
        "contracts",
        &[
            (
                "base.rkt",
                r#"#lang bedrock
(provide Buf Inner Note len-of)
(define-struct Inner [len : u64])
(define-struct Buf [inner : Inner])
(define-effect (Note [n : u64]) -> Unit #:call #:requires (< n 100))
(define-view (len-of [i : (Ref Inner)]) -> ([n : u64])
  #:ensures (= n (field i len))
  (let ([n (field i len)]) (yield n)))
"#,
            ),
            (
                "notes.rkt",
                r#"#lang bedrock
(require "base.rkt")
(provide note!)
(define-fn (note!) -> Unit
  #:effects (Note)
  (perform Note 50))
"#,
            ),
            (
                "views.rkt",
                r#"#lang bedrock
(require "base.rkt")
(provide inner-len)
(define-fn (inner-len [b : (Ref Buf)]) -> u64
  #:ensures (= result (field (field b inner) len))
  (let-view ([i (field b inner)])
    (let-view ([n (len-of i)]) n)))
"#,
            ),
        ],
    );
    repo.breaking_edit("effect needs more", "base.rkt", "(< n 100)", "(< n 10)", &["notes.rkt"]);
    repo.breaking_edit("view promises less", "base.rkt", "(= n (field i len))", "(<= n (field i len))", &["views.rkt"]);
    repo.harmless_edit("effect needs less", "base.rkt", "(< n 100)", "(< n 200)", 2);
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

const DAMAGE: [fn(&mut Vec<u8>); 5] = [
    |bytes| bytes.clear(),
    |bytes| bytes.truncate(bytes.len() / 2),
    |bytes| bytes.iter_mut().skip(40).step_by(7).for_each(|b| *b ^= 1),
    |bytes| bytes.fill(0xff),
    |bytes| bytes.fill(0),
];

#[test]
fn a_damaged_or_unusable_cache_changes_nothing() {
    let repo = Repo::new("damage", MODULES);
    for (i, damage) in DAMAGE.iter().enumerate() {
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
    let stored = || repo.stored(".decls");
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

/// Two modules that use everything specialization treats in a way of its own.
const PROGRAM: &[(&str, &str)] = &[
    (
        "lib.rkt",
        r#"#lang bedrock
(require bedrock/std/vec)
(provide Meter lib_add word-size Tick Boom Held apply1 apply2 same fits tick! risky count-down SCALE step-a step-b with-held first-item make-held epoch-tick)
(define-const SCALE : u64 3)
(define-effect (Tick [n : u64]) -> Unit #:call)
(define-effect (Boom [n : u64]) #:abort)
(define-struct Held #:layout c #:drop held-drop [size : u64] [items : (Vec u64)])
(define-fn (held-drop [h : (Mut Held)]) -> Unit
  (set-field! h items (vec-new #:types (u64))))
(define-fn (same #:forall (T) [x : T]) -> T x)
(define-fn (small [n : u64]) -> u64
  #:requires (<= n 16)
  n)
(define-fn (fits #:forall (T) [x : T]) -> u64 (small (sizeof T)))
(define-fn (eight [n : u64]) -> u64
  #:requires (= n 8)
  n)
(define-fn (word-size #:forall (T) [x : T]) -> u64 (eight (sizeof T)))
(define-fn (apply1 [x : u64] [f : (Fn ([a : u64]) -> u64)]) -> u64 (f x))
(define-fn (apply2 [x : u64] [f : (Fn ([a : u64]) -> u64)]) -> u64 (apply1 (f x) f))
(define-fn (tick! [n : u64]) -> Unit
  #:effects (Tick)
  (perform Tick (* n SCALE)))
(define-fn (epoch-tick [n : u64]) -> Unit
  #:effects (Tick)
  (begin (perform Tick n) (with-epoch (count-down n)) (count-down 1) (void)))
(define-fn (risky [n : u64]) -> u64
  #:effects (Boom)
  (if (> n 10) (perform Boom n) n))
(define-fn (count-down [n : u64]) -> u64
  (if (= n 0) 0 (count-down (- n 1))))
(define-fn (step-a [x : u64]) -> u64 (+ x 1))
(define-fn (step-b [x : u64]) -> u64 (same (+ x 2)))
(define-fn (with-held [x : u64]) -> u64
  (let ([h (Held x (vec-new #:types (u64)))])
    (field h size)))
(define-fn (make-held [x : u64]) -> Held (Held x (vec-new #:types (u64))))
(define-view (first-item [h : (Ref Held)]) -> [n : u64]
  (yield (apply1 (field h size) (lambda ([a : u64]) (+ a 9)))))
(define-actor Meter [n : u64]
  (on (Read) -> u64 (apply1 (field self n) (lambda ([a : u64]) (* a 11)))))
(export-c (lib_add [x : u64]) -> u64 (apply1 x (lambda ([a : u64]) (+ a 13))))
"#,
    ),
    (
        "main.rkt",
        r#"#lang bedrock
(require "lib.rkt" bedrock/unsafe)
(define-dispatch-table Steps (step-a step-b))
(define-struct Inner [a : u64])
(define-struct Outer [inner : Inner] [b : u64])
(define-struct Handle [p : (Ptr u8)])
(define-struct Acc [total : u64])
(import-c (c_pause) -> Unit #:effects (Suspend))
(define-fn (helper [x : u64]) -> u64 (apply1 x (lambda ([a : u64]) (+ a SCALE))))
(export-c (closures [x : u64] [y : u64]) -> u64
  (+ (apply1 x (lambda ([a : u64]) (+ a y)))
     (apply2 (helper x) (lambda ([b : u64]) (+ (same b) 1)))))
(export-c (handlers [x : u64]) -> u64
  (var ([acc : Acc (Acc #:total 0 #:..)])
    (let-view #:mut ([m (field acc total)])
      (handle (begin (tick! x) (tick! 2))
        [(Tick n) (mut-set! m (+ (deref m) n))]))
    (field acc total)))
(export-c (aborts [x : u64]) -> u64
  (handle
    (begin
      (handle (tick! (risky x))
        [(Tick n) (begin (risky n) (void))])
      (count-down x))
    [(Boom n) (+ n 1)]))
(export-c (steps [x : u64]) -> u64
  (dispatch Steps (bitand x 1) x))
(export-c (steps-too [x : u64]) -> u64
  (dispatch Steps 0 x))
(export-c (nested [x : u64]) -> u64
  (handle
    (begin
      (handle (begin (tick! x) (handle (tick! 2) [(Tick n) (begin (risky (+ n 1)) (void))]))
        [(Tick n) (begin (risky (+ n 1)) (void))])
      x)
    [(Boom n) n]))
(export-c (sizes) -> u64 (+ (word-size (unsafe (Handle #:..))) (lib_add 1) (fits (Acc #:total 1 #:..)) (fits (Outer #:b 1 #:..)) (with-held 5)))
(export-c (viewed) -> u64
  (let ([h (make-held 4)])
    (let-view ([n (first-item h)]) (+ n 1))))
(define-actor Counter [n : u64]
  (on (Add [d : u64]) -> Unit (set-field! self n (apply1 d (lambda ([a : u64]) (* a 5)))))
  (on (Wait) -> u64
    #:effects (Suspend)
    (let ([other (actor-spawn Meter 0)])
      (handle (epoch-tick 3) [(Tick n) (c_pause)])
      (field self n))))
"#,
    ),
];

/// Two modules that share data and closures, and start threads.
const SHARED: &[(&str, &str)] = &[
    (
        "lib.rkt",
        r#"#lang bedrock
(require bedrock/std/atomic)
(provide digit hit! recent apply1 lib_twin)
(define-const DIGITS : (Array u64 4) (array-make 3 1 4 1))
(define-static HITS : AtomicU64 1)
(define-thread-local RECENT : u64 0)
(define-fn (digit [i : u64]) -> u64
  #:requires (< i 4)
  (array-ref DIGITS i))
(define-fn (hit! [n : u64]) -> u64
  (begin
    (tls-set! RECENT n)
    (let-view ([a (static-ref HITS)])
      (atomic-fetch-add! a n #:order relaxed))))
(define-fn (recent) -> u64 (tls-get RECENT))
(define-fn (apply1 [x : u64] [f : (Fn ([a : u64]) -> u64)]) -> u64 (f x))
(export-c (lib_twin [x : u64] [k : u64]) -> u64
  (+ (apply1 x (lambda ([a : u64]) (+ a 3))) (apply1 x (lambda ([a : u64]) (* a k)))))
"#,
    ),
    (
        "main.rkt",
        r#"#lang bedrock
(require "lib.rkt" bedrock/std/os)
(export-c (first_twin [x : u64] [y : u64]) -> u64
  (+ (apply1 x (lambda ([a : u64]) (+ a 1))) (apply1 x (lambda ([a : u64]) (- a y)))))
(export-c (second_twin [x : u64] [z : u64]) -> u64
  (+ (apply1 x (lambda ([a : u64]) (+ a 1))) (apply1 x (lambda ([a : u64]) (- a z)))))
(export-c (third_twin [x : u64] [w : u64]) -> u64
  (+ (lib_twin x w) (+ (apply1 x (lambda ([a : u64]) (+ a 3))) (apply1 x (lambda ([a : u64]) (* a w))))))
(export-c (data [x : u64]) -> u64 (+ (digit 2) (hit! x)))
(export-c (last) -> u64 (recent))
(export-c (in_background [x : u64]) -> u64
  (match (os-thread-spawn #:types (u64 u64) x (lambda ([a : u64]) (+ a 40)))
    [(Ok t) (match (os-thread-join t) [(Ok n) n] [(Err _) 0])]
    [(Err _) 1]))
"#,
    ),
];

/// Two modules whose functions are compiled differently depending on what others do.
const CALLEES: &[(&str, &str)] = &[
    (
        "lib.rkt",
        r#"#lang bedrock
(require bedrock/unsafe bedrock/std/atomic bedrock/std/box)
(provide LIMIT Pair Big Node Far Near Tally Pad Crate plain bump! peek pair_of far-or node-of twice through pick crate-n widest cool still look grip quiet middling seen-with heard-with inside)
(define-const LIMIT : u64 5)
(define-struct Pair [a : u64] [b : u64])
(define-struct Big [a : u64] [b : u64] [c : u64] [d : u64])
(define-struct Node [next : (Box u64)] [n : u64])
(define-fn (node-of [x : u64]) -> Node (Node (box-new x) x))
(define-effect (Near) #:abort)
(define-effect (Far [n : u64]) #:abort)
(define-fn (far-or [x : u64]) -> u64
  #:effects (Far Near)
  (if (> x 100) (perform Far x) (if (= x 50) (perform Near) x)))
(import-c (c_rate [x : u64]) -> u64 #:readonly)
(import-c (c_hook [f : (CFn (u64) -> u64)]) -> Unit)
(define-fn (plain [x : u64]) -> u64 (if (> x LIMIT) (- x LIMIT) x))
(define-fn (bump! [m : (Mut u64)] [r : (Ref u64)]) -> Unit (mut-set! m (+ (deref m) (deref r))))
(define-fn (peek [p : (Ref Pair)]) -> u64 (field p a))
(define-fn (pair_of [x : u64]) -> Pair (Pair x (bitxor x 1)))
(define-fn (twice [x : u64]) -> u64 #:inline always (bitxor x (shl x 1)))
(define-fn (through [x : u64]) -> u64 (c_rate x))
(define-fn (pick [x : u64]) -> u64 (bitand x 7))
(define-struct Pad [a : u64])
(define-struct Crate [pad : Pad] [n : u64])
(define-static SEEN : AtomicU64 0)
(define-static HEARD : AtomicU64 0)
(define-fn (crate-n [c : (Ref Crate)]) -> u64 (field c n))
(define-fn (widest [w : Big]) -> u64 #:inline never (field w d))
(define-fn (cool [x : u8]) -> u8 #:inline never (bitxor x 3))
(define-fn (still [x : u64]) -> u64 #:inline never (bitxor x 5))
(define-fn (look [p : (Ref Pair)]) -> u64 (unsafe (begin (void) (field p b))))
(define-fn (grip [p : (Ref Pair)]) -> u64 (unsafe (begin (ptr-to-int (ref-as-ptr p)) (field p b))))
(define-fn (quiet [x : u64]) -> u64 (bitxor x 9))
(define-fn (middling [x : u64]) -> u64 (if (= x 1) 2 (if (= x 2) 3 (if (= x 3) 5 7))))
(define-fn (count-in! [n : (Ref AtomicU64)]) -> Unit (begin (atomic-fetch-add! n 1 #:order relaxed) (void)))
(define-fn (seen-with [x : u64] [f : (Fn ([a : u64]) -> u64)]) -> u64
  (begin (let-view ([n (static-ref SEEN)]) (count-in! n)) (f x)))
(define-fn (heard-with [x : u64] [f : (Fn ([a : u64]) -> u64)]) -> u64
  (begin (let-view ([n (static-ref HEARD)]) (count-in! n)) (f x)))
(define-fn (inside [x : u64]) -> u64 #:inline never
  (begin (let-view ([n (static-ref HEARD)]) (count-in! n)) (unsafe (void)) (quiet x)))
(define-actor Tally [n : u64]
  (on (Add [b : (Box u64)]) -> Unit (set-field! self n (+ (field self n) (box-unbox b))))
  (on (Boxed) -> (Box u64) (box-new (field self n)))
  (on (Get) -> u64 (field self n)))
"#,
    ),
    (
        "main.rkt",
        r#"#lang bedrock
(require "lib.rkt" "other.rkt" bedrock/unsafe bedrock/std/box bedrock/std/os)
(define-dispatch-table Picks (plain pick))
(define-dispatch-table Looks (peek look))
(define-fn (glance [p : (Ref Pair)]) -> u64 (dispatch Looks (bitand (peek p) 1) p))
(define-fn (local_twin [x : u64]) -> u64 (+ (plain x) 1))
(define-fn (local-twin [x : u64]) -> u64 (+ (plain x) 2))
(define-fn (recover [x : u64]) -> u64
  (handle (far-or x) [(Far n) 1] [(Near) 2]))
(define-fn (freed [b : (Box Node)]) -> u64 (let-view ([n (box-deref b)]) (field n n)))
(export-c (sum [x : u64]) -> u64 (+ (local_twin x) (local-twin x)))
(define-struct Sum [total : u64])
(export-c (borrows [x : u64]) -> u64
  (let ([p (pair_of x)])
    (var ([s : Sum (Sum 0)])
      (let-view #:mut ([t (field s total)])
        (let-view ([a (field p a)]) (bump! t a)))
      (+ (field s total) (relay p)))))
(define-fn (relay [p : (Ref Pair)]) -> u64 (+ (glance p) (+ (look p) (peek p))))
(export-c (aborts [x : u64]) -> u64 (recover x))
(export-c (drops [x : u64]) -> u64 (freed (box-new (node-of x))))
(export-c (picks [x : u64]) -> u64 (dispatch Picks (bitand x 1) x))
(export-c (calls [x : u64]) -> u64 (+ (twice x) (through x)))
(export-c (crates [x : u64]) -> u64 (let ([c (Crate #:n x #:..)]) (crate-n c)))
(export-c (copies [x : u64]) -> u64 (let ([w (Big x 1 2 3)]) (+ (widest w) (widest w))))
(export-c (cools [x : u64]) -> u64 (+ (inside (still x)) (zext u64 (cool (trunc u8 x)))))
(export-c (middle [x : u64]) -> u64 (middling x))
(export-c (sees [x : u64]) -> u64 (seen-with (sees-too x) (lambda ([a : u64]) (+ a 21))))
(export-c (tells [x : u64]) -> u64
  (let ([t (actor-spawn Tally 0)])
    (begin (actor-send! t Add (box-new x)) (actor-ask! t Get))))
(export-c (threads [x : u64]) -> u64
  (match (os-thread-spawn #:types (u64 u64) x (lambda ([a : u64]) (plain a)))
    [(Ok t) (match (os-thread-join t) [(Ok n) n] [(Err _) 0])]
    [(Err _) 1]))
"#,
    ),
    (
        "other.rkt",
        r#"#lang bedrock
(require "lib.rkt")
(provide sees-too)
(define-fn (sees-too [x : u64]) -> u64 (seen-with x (lambda ([a : u64]) (+ a 31))))
"#,
    ),
];

/// What `main.rkt` is compiled to, or why it is not.
#[derive(PartialEq)]
struct Code {
    outcome: Outcome,
    files: BTreeMap<String, String>,
}

impl std::fmt::Debug for Code {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "{:?}, {} files", self.outcome, self.files.len())
    }
}

/// What a check of `main.rkt` says about the program as a whole, and what a build makes of it.
#[derive(Debug, PartialEq)]
struct ProgramOutcome {
    outcome: Outcome,
    code: Code,
    spec_fns: String,
    /// Functions, obligations, those proven without and with a solver, and trapped ones.
    counts: Vec<usize>,
}

impl Repo {
    fn program(&self, args: &[&str]) -> ProgramOutcome {
        let list = self.check(&[args, &["--list-spec-fns", "main.rkt"]].concat());
        let check = self.check(&[args, &["main.rkt"]].concat());
        assert_eq!(outcome(&list), outcome(&check));
        // "39 spec fns, 64 obls: 61 T1 / 1 cache / 2 Z3 / trapped: 0, 9.5 ms)", after the modules.
        let summary = stdout(&check);
        let program = summary.split_once(" modules").map_or("", |(_, rest)| rest);
        let program = program.split_once("unchanged), ").map_or(program, |(_, rest)| rest);
        let words = program.split([' ', ',', '(', ')']);
        let mut counts: Vec<usize> = words.filter_map(|word| word.parse().ok()).take(6).collect();
        if check.status.success() {
            // Which of the two it is depends on earlier runs.
            let solved = counts.remove(4);
            counts[3] += solved;
        }
        let code = self.code(args);
        // Tests are not part of what is built, so only a check may fail because of them.
        assert!(code.outcome.0 || code.outcome == outcome(&check), "{code:?}");
        ProgramOutcome { outcome: outcome(&check), code, spec_fns: stdout(&list), counts }
    }

    /// Compile `main.rkt`, with debug info, which says where all code comes from.
    fn code(&self, args: &[&str]) -> Code {
        let dir = self.dir.join("code");
        let _ = fs::remove_dir_all(&dir);
        let to = ["profile", "main.rkt", "-g", "--emit-cgus-dir", dir.to_str().unwrap()];
        let out = self.bedrockc(&[&to, args].concat()).output().expect("run bedrockc");
        let files = fs::read_dir(&dir).into_iter().flatten().map(|file| file.unwrap().path());
        let read = |file: PathBuf| {
            let name = file.file_name().unwrap().to_string_lossy().to_string();
            (name, fs::read_to_string(file).unwrap())
        };
        Code { outcome: outcome(&out), files: files.map(read).collect() }
    }

    /// What an incremental check and build say. If the program is right, the build must not have
    /// had to start over.
    fn incremental(&self) -> ProgramOutcome {
        let written = |file: PathBuf| fs::metadata(file).unwrap().modified().unwrap();
        let last_record = || self.stored("fns").into_iter().map(written).max();
        let before = last_record();
        let got = self.program(&[]);
        if got.code.outcome.0 {
            assert_ne!(last_record(), before, "an incremental build should have succeeded");
        }
        got
    }

    /// Fails with the first lines that differ if two builds did not make the same.
    fn same_code(&self, what: &str, got: &Code, expected: &Code) {
        assert_eq!(got.outcome, expected.outcome, "{what}");
        assert!(got.files.keys().eq(expected.files.keys()), "{what}: other files");
        for (file, text) in &got.files {
            let lines = text.lines().zip(expected.files[file].lines());
            if let Some((got, expected)) = lines.clone().find(|(a, b)| a != b) {
                panic!("{what}: in {file}\n{got}\nshould be\n{expected}");
            }
        }
    }

    /// Make each edit, first to the original program and then on top of the earlier ones that
    /// went well. A check must say what one from scratch says, after undoing the edit too.
    /// The word after the edit's name says what it does to the program.
    fn program_edits(&self, edits: &[(&str, &str, &str, &str, &str)]) {
        let original = self.program(&["--no-cache"]);
        assert!(original.outcome.0, "{original:?}");
        assert_eq!(self.program(&[]), original);
        for &(what, effect, name, from, to) in edits {
            let before = self.read(name);
            assert!(before.contains(from), "{what}: {from:?} is not in {name}");
            self.write(name, &before.replacen(from, to, 1));
            let expected = self.program(&["--no-cache"]);
            let got = self.incremental();
            self.same_code(what, &got.code, &expected.code);
            assert_eq!(got, expected, "{what}");
            let found = match &expected {
                e if !e.outcome.0 => "fails",
                e if e.spec_fns != original.spec_fns => "renames",
                e if e.counts != original.counts => "proves",
                _ => "nothing",
            };
            assert_eq!(found, effect, "{what}: {expected:?}");
            self.write(name, &before);
            let undone = self.incremental();
            self.same_code(what, &undone.code, &original.code);
            assert_eq!(undone, original, "{what}, undone");
        }
        let mut kept = 0;
        for &(what, effect, name, from, to) in edits {
            let before = self.read(name);
            if effect == "fails" || !before.contains(from) {
                continue;
            }
            self.write(name, &before.replacen(from, to, 1));
            let expected = self.program(&["--no-cache"]);
            let got = self.incremental();
            self.same_code(what, &got.code, &expected.code);
            assert_eq!(got, expected, "{what}, on top of the others");
            if expected.outcome.0 {
                kept += 1;
            } else {
                self.write(name, &before);
            }
        }
        assert!(kept > 1, "edits should go together");
    }

    fn stored(&self, kind: &str) -> Vec<PathBuf> {
        let dirs = fs::read_dir(self.dir.join(".bedrock-proof-cache/check"));
        let files = dirs.into_iter().flatten().flat_map(|dir| fs::read_dir(dir.unwrap().path()).unwrap());
        let files = files.map(|file| file.unwrap().path());
        files.filter(|file| file.to_string_lossy().ends_with(kind)).collect()
    }
}

#[test]
fn whole_program_results_follow_every_body() {
    Repo::new("bodies", PROGRAM).program_edits(&[
        ("comment", "nothing", "lib.rkt", "(define-struct Held", ";; more\n\n(define-struct Held"),
        ("closure", "renames", "main.rkt", "(+ a y)", "(+ (* a 2) y)"),
        ("captured name", "nothing", "main.rkt", "[y : u64]) -> u64\n  (+ (apply1 x (lambda ([a : u64]) (+ a y)))", "[z : u64]) -> u64\n  (+ (apply1 x (lambda ([a : u64]) (+ a z)))"),
        ("plain body", "nothing", "lib.rkt", "(+ x 1)", "(+ x 5)"),
        ("another instance", "renames", "lib.rkt", "-> u64 (+ x 1))", "-> u64 (zext u64 (same (trunc u8 x))))"),
        ("view", "renames", "lib.rkt", "(+ a 9)", "(+ a 8)"),
        ("view without a closure", "renames", "lib.rkt", "(yield (apply1 (field h size) (lambda ([a : u64]) (+ a 9))))", "(yield (field h size))"),
        ("handler", "renames", "main.rkt", "(begin (risky n) (void))", "(void)"),
        ("actor handler", "renames", "main.rkt", "(* a 5)", "(* a 6)"),
        ("imported actor", "renames", "lib.rkt", "(* a 11)", "(* a 12)"),
        ("imported C export", "renames", "lib.rkt", "(+ a 13)", "(+ a 14)"),
        ("nested handler", "renames", "main.rkt", "(+ n 1)) (void))]))", "(+ n 2)) (void))]))"),
        ("one use of a table less", "proves", "main.rkt", "(dispatch Steps (bitand x 1) x)", "x"),
        ("drop function", "renames", "lib.rkt", "-> Unit\n  (set-field! h items (vec-new #:types (u64))))", "-> Unit\n  (begin (same 1) (set-field! h items (vec-new #:types (u64)))))"),
        ("new export", "renames", "main.rkt", "(define-actor", "(export-c (more) -> u64 (apply1 2 (lambda ([a : u64]) (+ a 7))))\n(define-actor"),
    ]);
}

#[test]
fn whole_program_results_follow_every_declaration() {
    Repo::new("declarations", PROGRAM).program_edits(&[
        ("constant", "nothing", "lib.rkt", "SCALE : u64 3", "SCALE : u64 4"),
        ("larger struct", "nothing", "main.rkt", "[total : u64])", "[total : u64] [more : u64])"),
        ("actor field", "nothing", "main.rkt", "Counter [n : u64]", "Counter [n : u64] [m : u64]"),
        ("table order", "nothing", "main.rkt", "(step-a step-b)", "(step-b step-a)"),
        ("same name twice", "renames", "main.rkt", "(define-struct Acc", "(define-fn (small [x : u64]) -> u64 (same x))\n(define-struct Acc"),
        ("nothing to drop", "renames", "lib.rkt", " #:drop held-drop", ""),
        ("no such effect", "nothing", "lib.rkt", "(perform Tick (* n SCALE))", "(void)"),
        ("no abort", "renames", "lib.rkt", "(perform Boom n) n)", "n n)"),
        ("more to prove", "proves", "lib.rkt", "(small (sizeof T))", "(+ (small (sizeof T)) (small (sizeof T)))"),
    ]);
}

#[test]
fn builds_follow_shared_data_and_closures() {
    Repo::new("shared", SHARED).program_edits(&[
        ("lines moved", "nothing", "lib.rkt", "(define-fn (hit!", "\n\n(define-fn (hit!"),
        ("columns moved", "nothing", "main.rkt", "(+ (digit 2) (hit! x))", "(+  (digit 2) (hit! x))"),
        ("the first of two makers of a closure is gone", "renames", "main.rkt", "(+ (apply1 x (lambda ([a : u64]) (+ a 1)))", "(+ (apply1 x (lambda ([a : u64]) (+ a 2)))"),
        ("and in another module", "renames", "lib.rkt", "(+ a 3)", "(+ a 4)"),
        ("a new first maker", "renames", "main.rkt", "(export-c (first_twin", "(export-c (a_twin [x : u64] [v : u64]) -> u64 (apply1 x (lambda ([a : u64]) (- a v))))\n(export-c (first_twin"),
        ("no first maker", "nothing", "main.rkt", "(+ (apply1 x (lambda ([a : u64]) (+ a 1))) (apply1 x (lambda ([a : u64]) (- a y))))", "(+ x y)"),
        ("captured name", "nothing", "main.rkt", "[y : u64]) -> u64\n  (+ (apply1 x (lambda ([a : u64]) (+ a 1))) (apply1 x (lambda ([a : u64]) (- a y)))", "[yy : u64]) -> u64\n  (+ (apply1 x (lambda ([a : u64]) (+ a 1))) (apply1 x (lambda ([a : u64]) (- a yy)))"),
        ("constant", "nothing", "lib.rkt", "(array-make 3 1 4 1)", "(array-make 3 1 4 2)"),
        ("unused constant", "renames", "main.rkt", "(+ (digit 2) (hit! x))", "(hit! x)"),
        ("static", "nothing", "lib.rkt", "HITS : AtomicU64 1", "HITS : AtomicU64 2"),
        ("unused static", "nothing", "lib.rkt", "(let-view ([a (static-ref HITS)])\n      (atomic-fetch-add! a n #:order relaxed))", "n"),
        ("thread-local", "nothing", "lib.rkt", "RECENT : u64 0", "RECENT : u64 9"),
        ("not set", "nothing", "lib.rkt", "(tls-set! RECENT n)", "(void)"),
        ("thread", "renames", "main.rkt", "(+ a 40)", "(+ a 41)"),
        ("another thread", "renames", "main.rkt", "(export-c (last)", "(export-c (more) -> u64 (match (os-thread-spawn #:types (u64 u8) 1 (lambda ([a : u64]) (trunc u8 a))) [(Ok t) 2] [(Err _) 3]))\n(export-c (last)"),
    ]);
}

#[test]
fn builds_follow_what_a_caller_depends_on() {
    Repo::new("callees", CALLEES).program_edits(&[
        ("runs C now", "nothing", "lib.rkt", "(define-fn (peek [p : (Ref Pair)]) -> u64 (field p a))", "(define-fn (peek [p : (Ref Pair)]) -> u64 (c_rate (field p a)))"),
        ("runs unsafe code now", "nothing", "lib.rkt", "(define-fn (peek [p : (Ref Pair)]) -> u64 (field p a))", "(define-fn (peek [p : (Ref Pair)]) -> u64 (unsafe (field p a)))"),
        ("callee of a copy runs unsafe code now", "nothing", "lib.rkt", "#:inline never (field w d))", "#:inline never (unsafe (field w d)))"),
        ("callee may write through a reference", "nothing", "lib.rkt", "(begin (void) (field p b))", "(begin (ref-as-ptr p) (field p b))"),
        ("callee captures a reference", "nothing", "lib.rkt", "(begin (void) (field p b))", "(begin (ptr-to-int (ref-as-ptr p)) (field p b))"),
        ("parameter renamed", "nothing", "lib.rkt", "(peek [p : (Ref Pair)]) -> u64 (field p a)", "(peek [q : (Ref Pair)]) -> u64 (field q a)"),
        ("table entry that captures", "renames", "main.rkt", "(peek look)", "(peek grip)"),
        ("struct inside a struct", "nothing", "lib.rkt", "Pad [a : u64]", "Pad [a : u64] [b : u64]"),
        ("effects of a declared function", "nothing", "lib.rkt", "(bitxor x 3)", "(begin (let-view ([n (static-ref HEARD)]) (count-in! n)) (bitxor x 3))"),
        ("used in another unit now", "renames", "main.rkt", "(export-c (sum", "(export-c (loud [x : u64]) -> u64 (quiet x))\n(export-c (sum"),
        ("not the only caller any more", "nothing", "lib.rkt", "(quiet x)))", "(quiet (middling x))))"),
        ("address taken", "renames", "main.rkt", "(export-c (sum", "(import-c (c_hooks [f : (CFn (u8) -> u8)]) -> Unit)\n(export-c (hooks) -> Unit (unsafe (c_hooks (cfn-ref cool))))\n(export-c (sum"),
        ("address taken in another unit", "nothing", "lib.rkt", "(unsafe (void))", "(unsafe (c_hook (cfn-ref still)))"),
        ("static used in an earlier unit", "nothing", "lib.rkt", "-> u64 (bitxor x 9))", "-> u64 (begin (let-view ([n (static-ref SEEN)]) (count-in! n)) (bitxor x 9)))"),
        ("static used in another unit", "renames", "main.rkt", "(export-c (sum", "(export-c (hears [x : u64]) -> u64 (heard-with x (lambda ([a : u64]) (+ a 22))))\n(export-c (sum"),
        ("runs no C any more", "nothing", "lib.rkt", "(c_rate x)", "x"),
        ("no longer writes", "nothing", "lib.rkt", "(mut-set! m (+ (deref m) (deref r)))", "(void)"),
        ("field order", "nothing", "lib.rkt", "Pair [a : u64] [b : u64]", "Pair [b : u64] [a : u64]"),
        ("returned in memory", "nothing", "lib.rkt", "-> Pair (Pair x (bitxor x 1))", "-> Pair (let ([b (Big x 1 2 3)]) (Pair (field b a) (field b d)))"),
        ("too large for registers", "nothing", "lib.rkt", "(define-struct Node [next : (Box u64)] [n : u64])\n(define-fn (node-of [x : u64]) -> Node (Node (box-new x) x))", "(define-struct Node [next : (Box u64)] [n : u64] [m : u64])\n(define-fn (node-of [x : u64]) -> Node (Node (box-new x) x x))"),
        ("more to drop", "nothing", "lib.rkt", "(define-struct Node [next : (Box u64)] [n : u64])\n(define-fn (node-of [x : u64]) -> Node (Node (box-new x) x))", "(define-struct Node [next : (Box u64)] [n : u64] [m : (Box Pair)])\n(define-fn (node-of [x : u64]) -> Node (Node (box-new x) x (box-new (Pair x x))))"),
        ("nothing to drop", "nothing", "lib.rkt", "(define-struct Node [next : (Box u64)] [n : u64])\n(define-fn (node-of [x : u64]) -> Node (Node (box-new x) x))", "(define-struct Node [next : u64] [n : u64])\n(define-fn (node-of [x : u64]) -> Node (Node x x))"),
        ("other message", "nothing", "lib.rkt", "(on (Add [b : (Box u64)]) -> Unit (set-field! self n (+ (field self n) (box-unbox b))))", "(on (Add [b : (Box u64)]) -> Unit (void))"),
        ("another reply", "nothing", "main.rkt", "(actor-ask! t Get)", "(box-unbox (actor-ask! t Boxed))"),
        ("abort without a value", "nothing", "main.rkt", "[(Near) 2]", "[(Near) (peek (pair_of x))]"),
        ("one more abort", "nothing", "lib.rkt", "(define-effect (Near) #:abort)", "(define-effect (Near) #:abort)\n(define-effect (Nearer) #:abort)"),
        ("another abort", "nothing", "main.rkt", "[(Near) 2]", "[(Near) 3]"),
        ("aborts less", "nothing", "lib.rkt", "(perform Near)", "7"),
        ("pure C function", "nothing", "lib.rkt", "#:readonly)", "#:pure)"),
        ("C function with more effects", "nothing", "lib.rkt", " #:readonly)", ")"),
        ("not always inlined", "nothing", "lib.rkt", "#:inline always (bitxor", "(bitxor"),
        ("never inlined", "nothing", "lib.rkt", "#:inline always (bitxor", "#:inline never (bitxor"),
        ("larger", "nothing", "lib.rkt", "(define-fn (pick [x : u64]) -> u64 (bitand x 7))", "(define-fn (pick [x : u64]) -> u64 (if (= x 1) 2 (if (= x 2) 3 (if (= x 3) 5 (if (= x 4) 7 (bitand x 7))))))"),
        ("another table entry", "nothing", "main.rkt", "(plain pick)", "(plain pick local_twin twice)"),
        ("abort with less", "nothing", "lib.rkt", "(define-effect (Far [n : u64]) #:abort)\n(define-fn (far-or [x : u64]) -> u64\n  #:effects (Far Near)\n  (if (> x 100) (perform Far x)", "(define-effect (Far [n : u8]) #:abort)\n(define-fn (far-or [x : u64]) -> u64\n  #:effects (Far Near)\n  (if (> x 100) (perform Far 7)"),
        ("same name in C", "renames", "main.rkt", "(export-c (sum", "(export-c (far_or [x : u64]) -> u64 x)\n(export-c (sum"),
        ("caller moved", "nothing", "main.rkt", "(export-c (sum", "\n(export-c (sum"),
        ("one more caller", "renames", "main.rkt", "(export-c (sum", "(export-c (more [x : u64]) -> u64 (peek (pair_of x)))\n(export-c (sum"),
        ("constant", "nothing", "lib.rkt", "LIMIT : u64 5", "LIMIT : u64 6"),
        ("thread", "renames", "main.rkt", "(plain a)))", "(twice a)))"),
    ]);
}

#[test]
fn builds_repeat_only_what_an_edit_affects() {
    let repo = Repo::new("build-repeat", CALLEES);
    let object = |args: &[&str], out: &str| {
        let built = repo.bedrockc(&[&["build", "main.rkt", "-o", out], args].concat()).output().unwrap();
        assert!(built.status.success(), "{:?}", outcome(&built));
        (stdout(&built), fs::read(repo.dir.join(out)).unwrap())
    };
    // How many functions were lowered, how many units written and how many compiled.
    let build = || {
        let (report, got) = object(&["--profile"], "main.o");
        assert!(got == object(&["--no-cache"], "expected.o").1, "it should build the same");
        let count = |before: &str, after: &str| {
            let (rest, _) = report.split_once(after).unwrap();
            rest.rsplit_once(before).unwrap().1.split(' ').next().unwrap().parse::<usize>().unwrap()
        };
        [count("(", " functions)"), count("(", " units)"), count("/ ", " compiled")]
    };
    let [all, 4, 5] = build() else { panic!("everything is new, and the runtime too") };
    assert_eq!(build(), [0, 0, 0]);
    let edit = |name: &str, from: &str, to: &str| {
        let source = repo.read(name);
        assert!(source.contains(from), "{from:?} is not in {name}");
        repo.write(name, &source.replacen(from, to, 1));
        build()
    };
    assert_eq!(edit("main.rkt", "(peek p))", "(peek p) 1)"), [1, 1, 1], "one function");
    assert_eq!(edit("lib.rkt", "(bitxor x 3)", "(bitxor x 4)"), [1, 1, 1], "one in the library");
    let [moved, _, compiled] = edit("lib.rkt", "(define-actor", "\n(define-actor");
    assert!(0 < moved && moved < all / 2, "{moved} of {all} functions moved");
    assert_eq!(compiled, 0, "without debug info, only positions differ");
    let [callers, ..] = edit("lib.rkt", "Pad [a : u64]", "Pad [a : u64] [b : u64]");
    assert!(1 < callers && callers < all / 4, "{callers} of {all} functions use the struct");
    // Objects may go at any time.
    fs::remove_dir_all(repo.dir.join(".bedrock-build-cache")).unwrap();
    assert_eq!(build(), [0, 4, 5]);
}

#[test]
fn audit_reports_follow_edits() {
    let repo = Repo::new("audit", PROGRAM);
    let report = |args: &[&str]| {
        let file = repo.dir.join("report");
        let _ = fs::remove_file(&file);
        let to = ["build", "main.rkt", "-o", "main.o", "--audit", file.to_str().unwrap()];
        let out = repo.bedrockc(&[&to, args].concat()).output().unwrap();
        assert!(out.status.success(), "{:?}", outcome(&out));
        fs::read_to_string(file).expect("an audit report")
    };
    let mut before = String::new();
    for (name, from, to) in [
        ("main.rkt", "", ""),
        ("main.rkt", "(define-dispatch-table", "\n(define-dispatch-table"),
        ("main.rkt", "(c_pause)])", "(void)])"),
        ("main.rkt", "(import-c (c_pause) -> Unit #:effects (Suspend))", ""),
        ("lib.rkt", "(require bedrock/std/vec)", "(require bedrock/std/vec bedrock/unsafe)"),
        ("lib.rkt", "(count-down 1) (void)", "(count-down 1) (unsafe (void))"),
    ] {
        let source = repo.read(name);
        assert!(source.contains(from), "{from:?} is not in {name}");
        repo.write(name, &source.replacen(from, to, 1));
        let now = report(&[]);
        assert_eq!(now, report(&["--no-cache"]), "{from:?} to {to:?}");
        assert_eq!(repo.stored("fns").len(), 1, "the build should have been incremental");
        assert!(now != before || to == "(void)])", "{from:?} to {to:?} should change {now}");
        before = now;
    }
}

#[test]
fn whole_program_errors_are_found_again() {
    let repo = Repo::new("errors", PROGRAM);
    repo.program_edits(&[
        ("too large", "fails", "main.rkt", "[total : u64])", "[total : u64] [b : u64] [c : u64])"),
        ("struct inside a too large one", "fails", "main.rkt", "Inner [a : u64]", "Inner [a : u64] [c : u64]"),
        ("stricter requirement", "fails", "lib.rkt", "(<= n 16)", "(<= n 4)"),
        ("suspends in an epoch", "fails", "lib.rkt", "(with-epoch (count-down n))", "(with-epoch (perform Tick n))"),
        ("no end of instances", "fails", "lib.rkt", "(apply1 (f x) f)", "(if (= x 0) 0 (apply2 (- x 1) (lambda ([a : u64]) (+ 1 (f a)))))"),
        ("looser requirement", "nothing", "lib.rkt", "(<= n 16)", "(<= n 17)"),
        ("plain body", "nothing", "lib.rkt", "(+ x 1)", "(+ x 5)"),
    ]);
    let limited = |args: &[&str]| {
        let mut c = repo.command(args);
        outcome(&c.env("BEDROCK_MAX_TOTAL_SPECIALIZATIONS", "10").output().unwrap())
    };
    let expected = limited(&["--no-cache", "main.rkt"]);
    assert!(!expected.0 && expected.1.contains("limit"), "{expected:?}");
    assert_eq!(limited(&["main.rkt"]), expected);
}

/// Two modules have a private struct `Item`, and use the same view and `#:drop` function on it.
#[test]
fn types_with_the_same_name_are_told_apart() {
    let lib = r#"#lang bedrock
(provide Bag make-bag size-of)
(define-struct Bag #:forall (T) #:drop bag-drop [n : u64])
(define-fn (view-limit [n : u64]) -> u64 #:requires (<= n VIEW) n)
(define-fn (drop-limit [n : u64]) -> u64 #:requires (<= n DROP) n)
(define-view (size-of #:forall (T) [x : (Ref T)]) -> [n : u64]
  (yield (view-limit (sizeof T))))
(define-fn (bag-drop #:forall (T) [b : (Mut (Bag T))]) -> Unit
  (let ([k (drop-limit (sizeof T))]) (set-field! b n k)))
(define-fn (make-bag #:forall (T)) -> (Bag T) (Bag #:types (T) 1))
"#;
    let user = r#"#lang bedrock
(require "lib.rkt")
(provide use-NAME)
(define-struct Item [x : u64]) (define-fn (item) -> Item (Item 1))
(define-fn (use-NAME) -> u64
  (let ([i (item)] [b (make-bag #:types (Item))])
    (let-view ([n (size-of i)]) n)))
"#;
    let main = r#"#lang bedrock
(require "a.rkt" "b.rkt")
(export-c (both) -> u64 (+ (use-a) (use-b)))
"#;
    let one = "[x : u64]) (define-fn (item) -> Item (Item 1))";
    let two = "[x : u64] [y : u64]) (define-fn (item) -> Item (Item 1 2))";
    let three = "[x : u64] [y : u64] [z : u64]) (define-fn (item) -> Item (Item 1 2 3))";
    let (a, b) = (user.replace("NAME", "a"), user.replace("NAME", "b"));
    for (view_limit, drop_limit) in [("16", "99"), ("99", "16")] {
        let lib = lib.replace("VIEW", view_limit).replace("DROP", drop_limit);
        let modules = [("lib.rkt", lib.as_str()), ("a.rkt", &a), ("b.rkt", &b), ("main.rkt", main)];
        let repo = Repo::new(&format!("same-name-{view_limit}"), &modules);
        repo.program_edits(&[
            ("a is too large", "fails", "a.rkt", one, three),
            ("b is too large", "fails", "b.rkt", one, three),
            ("a is larger", "nothing", "a.rkt", one, two),
            ("b is larger", "nothing", "b.rkt", one, two),
        ]);
    }
}

#[test]
fn tests_of_the_checked_module_are_specialized() {
    let lib = r#"#lang bedrock
(provide fits)
(define-fn (fits #:forall (T) [x : (Ref T)]) -> u64 (assert (<= (sizeof T) 16)) (sizeof T))
(define-struct Pair [a : u64] [b : u64])
(define-test pair-fits (let ([p (Pair 1 2)]) (= (fits p) 16)))
"#;
    let main = r#"#lang bedrock
(require "lib.rkt")
(define-struct Item [x : u64])
(define-struct Large [x : u64] [y : u64] [z : u64])
(define-struct Other [x : u64] [y : u64])
(define-fn (size-of-item) -> u64 (let ([i (Item 1)]) (fits i)))
(define-test item-fits (= (size-of-item) 8))
(define-test size-of-item (let ([o (Other 3 4)]) (= (fits o) (+ (size-of-item) 8))))
"#;
    let repo = Repo::new("define-test", &[("lib.rkt", lib), ("main.rkt", main)]);
    repo.program_edits(&[
        ("a test uses a struct that is too large", "fails", "main.rkt", "(Other 3 4)", "(Large 3 4 5)"),
        ("a function only tests call uses one", "fails", "main.rkt", "(Item 1)", "(Large 1 2 3)"),
        ("the limit is too low", "fails", "lib.rkt", "T) 16)", "T) 8)"),
        ("the limit is higher", "nothing", "lib.rkt", "T) 16)", "T) 17)"),
        ("a test expects something else", "nothing", "main.rkt", "item) 8))\n", "item) 9))\n"),
        ("a test has another name", "renames", "main.rkt", "item-fits", "fits-item"),
        ("a test calls less", "renames", "main.rkt", "(fits o)", "16"),
    ]);
}

#[test]
fn tests_are_not_part_of_the_program() {
    let lib = r#"#lang bedrock
(provide fits)
(define-fn (fits #:forall (T) [x : (Ref T)]) -> u64 (assert (<= (sizeof T) 8)) (sizeof T))
(define-struct Pair [a : u64] [b : u64])
(define-test pair-fits (let ([p (Pair 1 2)]) (= (fits p) 16)))
"#;
    let main = r#"#lang bedrock
(require "lib.rkt")
(define-struct Item [x : u64])
(export-c (go) -> u64 (let ([i (Item 1)]) (fits i)))
"#;
    let repo = Repo::new("other-tests", &[("lib.rkt", lib), ("main.rkt", main)]);
    for args in [&["--no-cache"][..], &[]] {
        assert_eq!(outcome(&repo.check(&[args, &["main.rkt"]].concat())), (true, String::new()));
        let (passed, error) = outcome(&repo.check(&[args, &["lib.rkt"]].concat()));
        assert!(!passed && error.contains("(with T = Pair)"), "{error}");
    }
    let mut build = repo.bedrockc(&["build", "lib.rkt", "-o", "lib.o"]);
    assert_eq!(outcome(&build.output().expect("run bedrockc")), (true, String::new()));
}

#[test]
fn functions_that_nothing_calls_are_specialized() {
    let lib = r#"#lang bedrock
(provide Tick fits other)
(define-effect (Tick [n : u64]) -> Unit #:call)
(define-fn (fits #:forall (T) [x : (Ref T)]) -> u64 (assert (<= (sizeof T) 16)) (sizeof T))
(define-fn (other #:forall (T) [x : (Ref T)]) -> u64 1)
"#;
    let main = r#"#lang bedrock
(require "lib.rkt")
(provide use quiet)
(define-struct Item [x : u64])
(define-struct Large [x : u64] [y : u64] [z : u64])
(define-fn (use [f : (Fn ([a : u64]) -> u64)]) -> u64
  #:effects (Tick)
  (let ([i (Item 1)]) (begin (perform Tick 1) (f (fits i)))))
(define-fn (quiet) -> u64 (let ([l (Large 1 2 3)]) (other l)))
(define-fn (generic #:forall (T) [x : (Ref T)]) -> u64 (fits x))
"#;
    let repo = Repo::new("uncalled", &[("lib.rkt", lib), ("main.rkt", main)]);
    let listed = repo.program(&[]).spec_fns;
    let listed: Vec<&str> = listed.lines().map(|name| name.split("__h").next().unwrap()).collect();
    assert_eq!(listed, ["fits", "use"], "only what can reach an obligation");
    repo.program_edits(&[
        ("a type is too large", "fails", "main.rkt", "(Item 1)", "(Large 1 2 3)"),
        ("another function uses one", "fails", "main.rkt", "(other l)", "(fits l)"),
        ("a generic function has an obligation now", "fails", "lib.rkt", "-> u64 1)", "-> u64 (fits x))"),
        ("the limit is too low", "fails", "lib.rkt", "T) 16)", "T) 4)"),
        ("the limit is higher", "nothing", "lib.rkt", "T) 16)", "T) 17)"),
        ("a call goes", "renames", "main.rkt", "(f (fits i))", "(f 1)"),
        ("an effect goes", "nothing", "main.rkt", "(perform Tick 1)", "(void)"),
        ("its declaration goes", "renames", "main.rkt", "#:effects (Tick)\n  (let ([i (Item 1)]) (begin (perform Tick 1) (f (fits i)))))", "(let ([i (Item 1)]) (f (fits i))))"),
    ]);
    repo.write("lib.rkt", &lib.replace("(assert (<= (sizeof T) 16)) ", ""));
    assert_eq!(repo.program(&[]).spec_fns, "", "nothing to prove");
}

#[test]
fn edits_that_suspend_reach_what_must_not() {
    let lib = r#"#lang bedrock
(provide called listed handling dropped)
(define-fn (called [n : u64]) -> u64 n)
(define-fn (listed [n : u64]) -> u64 (+ n 1))
(define-fn (handling [n : u64]) -> u64 (+ n 2))
(define-fn (dropped [n : u64]) -> u64 (+ n 3))
"#;
    let main = r#"#lang bedrock
(require "lib.rkt")
(define-effect (Ask) -> u64 #:call)
(define-struct Item #:layout c #:drop drop-item [n : u64])
(define-fn (drop-item [i : (Mut Item)]) -> Unit (set-field! i n (dropped 1)))
(define-dispatch-table Ops (listed))
(define-fn (in-epoch [n : u64]) -> u64 (with-epoch (called n)))
(define-fn (in-table [n : u64]) -> u64 #:no-suspend (dispatch Ops 0 n))
(define-fn (asks) -> u64 #:no-suspend #:effects (Ask) (perform Ask))
(define-actor Meter [n : u64] (on (Read) -> u64 #:no-suspend (handle (asks) [(Ask) (field self n)])))
(export-c (go) -> u64
  (let ([i (Item 1)])
    (bitxor (in-epoch 1) (bitxor (in-table 2) (handle (asks) [(Ask) (handling 3)])))))
"#;
    let repo = Repo::new("suspend", &[("lib.rkt", lib), ("main.rkt", main)]);
    let suspend = |body: &str| format!("(begin (perform Suspend) {body})");
    let suspends = |body: &'static str| (body, suspend(body));
    let [called, listed, handling, dropped] =
        ["-> u64 n)", "(+ n 1)", "(+ n 2)", "(+ n 3)"].map(suspends);
    let called = (called.0, "-> u64 (begin (perform Suspend) n))".to_string());
    repo.program_edits(&[
        ("a function called in an epoch", "fails", "lib.rkt", called.0, &called.1),
        ("a function in a dispatch table", "fails", "lib.rkt", listed.0, &listed.1),
        ("a function a handler calls", "fails", "lib.rkt", handling.0, &handling.1),
        ("a function a drop calls", "fails", "lib.rkt", dropped.0, &dropped.1),
        ("a handler", "fails", "main.rkt", "(handling 3)", "(begin (perform Suspend) 3)"),
        ("a handler in an actor", "fails", "main.rkt", "(field self n)", "(begin (perform Suspend) 3)"),
        ("a function may suspend, but does not", "nothing", "main.rkt", "#:no-suspend (dispatch", "(dispatch"),
        ("a handler does something else", "renames", "main.rkt", "(handling 3)", "(handling 4)"),
    ]);
    repo.write("main.rkt", &main.replace("#:no-suspend #:effects", "#:effects"));
    repo.write("lib.rkt", &lib.replace(handling.0, &handling.1));
    let (passed, error) = outcome(&repo.check(&["main.rkt"]));
    assert!(passed, "nothing forbids it now: {error}");
}

#[test]
fn whole_program_results_depend_on_the_target() {
    let repo = Repo::new("target", PROGRAM);
    let native = repo.program(&["--no-cache"]);
    let wasm = repo.program(&["--no-cache", "--target", "wasm32"]);
    assert!(native.outcome.0, "{native:?}");
    assert!(!wasm.outcome.0 && wasm.outcome.1.contains("eight"), "a pointer has 4 bytes: {wasm:?}");
    for _ in 0..2 {
        assert_eq!(repo.program(&[]), native);
        assert_eq!(repo.program(&["--target", "wasm32"]), wasm);
    }
}

#[test]
fn unchanged_functions_are_not_specialized_again() {
    let repo = Repo::new("replay", PROGRAM);
    let written = |file: &Path| fs::metadata(file).unwrap().modified().unwrap();
    assert!(repo.incremental().code.outcome.0);
    let graph = repo.stored("graph").pop().expect("a record of the program");
    let main = |file: &PathBuf| file.parent() == graph.parent();
    let bodies = repo.stored("bodies").into_iter().find(main).unwrap();
    let hidden = bodies.with_extension("hidden");
    fs::rename(&bodies, &hidden).unwrap();
    let before = written(&graph);
    // It is not `main.rkt` that changed, so its bodies are not needed.
    repo.write("lib.rkt", &repo.read("lib.rkt").replace("(+ x 1)", "(+ x 5)"));
    assert!(repo.check(&["main.rkt"]).status.success());
    assert_ne!(written(&graph), before, "an incremental run should have succeeded");
    assert_eq!(repo.incremental(), repo.program(&["--no-cache"]));
    // Now they are, and without them everything is done again.
    repo.write("lib.rkt", &repo.read("lib.rkt").replace("(+ a 9)", "(+ a 8)"));
    let before = written(&graph);
    assert_eq!(repo.program(&[]), repo.program(&["--no-cache"]));
    assert_eq!(repo.program(&[]), repo.program(&["--no-cache"]));
    assert_ne!(written(&graph), before, "it should have recovered");
}

#[test]
fn damaged_whole_program_results_change_nothing() {
    let repo = Repo::new("program-damage", PROGRAM);
    for kind in ["graph", "whole", "bodies", "program", "fns", "out"] {
        for (i, damage) in DAMAGE.iter().enumerate() {
            assert!(repo.check(&["main.rkt"]).status.success());
            for file in repo.stored(kind) {
                let mut bytes = fs::read(&file).unwrap();
                damage(&mut bytes);
                fs::write(&file, bytes).unwrap();
            }
            let (from, to) = if i % 2 == 0 { ("(+ a 9)", "(+ a 8)") } else { ("(+ a 8)", "(+ a 9)") };
            repo.write("lib.rkt", &repo.read("lib.rkt").replace(from, to));
            assert_eq!(repo.program(&[]), repo.program(&["--no-cache"]), "damage {i} to {kind}");
            // Only an incremental run writes `graph`, and without an old one it needs every file.
            // The first such run may find more damage, but then the next must work again.
            for graph in repo.stored("graph") {
                fs::remove_file(graph).unwrap();
            }
            for run in 0..2 {
                repo.write("lib.rkt", &format!("{};; {kind} {i} {run}\n", repo.read("lib.rkt")));
                assert!(repo.check(&["main.rkt"]).status.success());
            }
            assert_eq!(repo.stored("graph").len(), 1, "damage {i} to {kind} should be repaired");
        }
    }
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

#[test]
fn cli_unknown_error_overrides_env_unknown_trap() {
    let repo = Repo::new(
        "unknown-override",
        &[(
            "main.rkt",
            r#"#lang bedrock
(export-c (bad [x : u64] [y : u64]) -> u64
  (assert (= (* x y) 1234567))
  (+ x y))
"#,
        )],
    );
    // With BEDROCK_UNKNOWN_MODE=trap in env, explicit --unknown=error MUST reject the unproven obligation.
    let mut cmd = repo.bedrockc(&["build", "main.rkt", "-o", "main.o", "--unknown=error"]);
    cmd.env("BEDROCK_UNKNOWN_MODE", "trap");
    let out = cmd.output().expect("run bedrockc");
    assert!(
        !out.status.success(),
        "--unknown=error must override BEDROCK_UNKNOWN_MODE=trap: {:?}",
        outcome(&out)
    );
}

#[test]
fn define_prop_with_closure_capturing_tape_passes_check() {
    let repo = Repo::new(
        "prop-closure-tape",
        &[(
            "main.rkt",
            r#"#lang bedrock
(require bedrock/std/prop)
(define-fn (run-twice [f : (Fn () -> u64)]) -> u64
  (+ (f) (f)))
(define-test (prop-cap-tape [t : (Mut Tape)])
  (let ([s (run-twice (lambda () (prop-range-u64 t 0 10)))])
    (<= s 20)))
"#,
        )],
    );
    // Both cold and cached checks must succeed.
    let first = repo.check(&["main.rkt"]);
    assert!(first.status.success(), "cold check failed: {:?}", outcome(&first));
    let second = repo.check(&["main.rkt"]);
    assert!(second.status.success(), "warm check failed: {:?}", outcome(&second));
}

#[test]
fn dispatch_table_with_aborting_call_handler_is_rejected_cleanly() {
    let repo = Repo::new(
        "dispatch-abort-handler",
        &[(
            "main.rkt",
            r#"#lang bedrock
(define-effect (Fail [code : u64]) #:abort)
(define-effect (Hook [x : u64]) -> u64 #:call)
(define-fn (e0 [x : u64]) -> u64 #:effects (Hook) (perform Hook x))
(define-fn (e1 [x : u64]) -> u64 #:effects (Hook) (+ (perform Hook x) 1))
(define-dispatch-table Ops (e0 e1))
(export-c (run [i : u64] [x : u64]) -> u64
  (handle
    (handle
      (dispatch Ops (bitand i 1) x)
      [(Hook v) (begin (perform Fail v) 0)])
    [(Fail c) c]))
"#,
        )],
    );
    let out = repo
        .bedrockc(&["build", "main.rkt", "-o", "main.o", "--no-cache"])
        .output()
        .expect("run bedrockc");
    let (ok, err) = outcome(&out);
    assert!(!ok, "aborting dispatch table entry must be rejected");
    assert!(
        err.contains("dispatch table") && err.contains("abort"),
        "expected clear abort error for dispatch table, got: {err}"
    );
}

#[test]
fn tail_call_with_aborting_call_handler_builds_cleanly() {
    let repo = Repo::new(
        "tailcall-abort-handler",
        &[(
            "main.rkt",
            r#"#lang bedrock
(define-effect (Fail [code : u64]) #:abort)
(define-effect (Hook [x : u64]) -> u64 #:call)
(define-fn (step-b [x : u64]) -> u64
  #:effects (Hook)
  (perform Hook x))
(define-fn (step-a [x : u64]) -> u64
  #:effects (Hook)
  (tail-call step-b (+ x 1)))
(export-c (run [x : u64]) -> u64
  (handle
    (handle
      (step-a x)
      [(Hook v) (if (= v 0) (perform Fail 42) v)])
    [(Fail c) c]))
"#,
        )],
    );
    let out = repo
        .bedrockc(&["build", "main.rkt", "-o", "main.o", "--no-cache"])
        .output()
        .expect("run bedrockc");
    assert!(out.status.success(), "tail-call with matching abort ABI should build: {:?}", outcome(&out));
}

#[test]
fn distinct_assert_predicates_in_closures_do_not_dedup() {
    let repo = Repo::new(
        "assert-closure-nodedup",
        &[(
            "main.rkt",
            r#"#lang bedrock
(define-fn (apply2 [x : u64] [f : (Fn ([a : u64]) -> u64)]) -> u64
  (f x))
(export-c (run [x : u64]) -> u64
  (+ (apply2 x (lambda ([a : u64]) (if (< a 10) (begin (assert (< a 20)) (+ a 1)) 0)))
     (apply2 x (lambda ([a : u64]) (if (< a 10) (begin (assert (< a 30)) (+ a 1)) 0)))))
"#,
        )],
    );
    let out = repo
        .bedrockc(&["check", "--no-cache", "--list-spec-fns", "main.rkt"])
        .output()
        .expect("run bedrockc");
    assert!(out.status.success(), "{:?}", outcome(&out));
    let text = stdout(&out);
    let lifted_count = text.lines().filter(|l| l.contains("apply2_lambda")).count();
    assert_eq!(
        lifted_count, 2,
        "closures with distinct assert predicates must not deduplicate in unchecked mode:\n{text}"
    );
}

#[test]
fn two_modules_with_same_actor_name_build_cleanly() {
    let repo = Repo::new(
        "same-actor-name",
        &[
            (
                "a.rkt",
                r#"#lang bedrock
(provide make-a ask-a)
(define-actor Worker [v : u64]
  (on (Ping) -> u64 (+ (field self v) 10)))
(define-fn (make-a [v : u64]) -> (Actor Worker) (actor-spawn Worker v))
(define-fn (ask-a [w : (Ref (Actor Worker))]) -> u64 (actor-ask! w Ping))
"#,
            ),
            (
                "b.rkt",
                r#"#lang bedrock
(provide make-b ask-b)
(define-actor Worker [v : u64]
  (on (Ping) -> u64 (+ (field self v) 20)))
(define-fn (make-b [v : u64]) -> (Actor Worker) (actor-spawn Worker v))
(define-fn (ask-b [w : (Ref (Actor Worker))]) -> u64 (actor-ask! w Ping))
"#,
            ),
            (
                "main.rkt",
                r#"#lang bedrock
(require "a.rkt" "b.rkt")
(export-c (run [x : u64]) -> u64
  (let ([wa (make-a x)]
        [wb (make-b x)])
    (+ (ask-a wa) (ask-b wb))))
"#,
            ),
        ],
    );
    let out = repo
        .bedrockc(&["build", "main.rkt", "-o", "main.o", "--no-cache"])
        .output()
        .expect("run bedrockc");
    assert!(
        out.status.success(),
        "two modules with same actor name should build cleanly: {:?}",
        outcome(&out)
    );
}

#[test]
fn c_import_in_sibling_module_does_not_hijack_qualified_fn() {
    let repo = Repo::new(
        "no-import-c-hijack",
        &[
            (
                "a.rkt",
                r#"#lang bedrock
(provide helper)
(define-fn (helper [x : u64]) -> u64 (+ x 7))
"#,
            ),
            (
                "b.rkt",
                r#"#lang bedrock
(require bedrock/unsafe)
(provide call-c)
(import-c (helper [x : u64]) -> u64 #:c-name "nonexistent_c_helper_sym")
(define-fn (call-c [x : u64]) -> u64 (unsafe (helper x)))
"#,
            ),
            (
                "main.rkt",
                r#"#lang bedrock
(require "a.rkt" "b.rkt")
(export-c (run [x : u64]) -> u64 (helper x))
"#,
            ),
        ],
    );
    let ll = repo.dir.join("main.ll");
    let out = repo
        .bedrockc(&[
            "build",
            "main.rkt",
            "-o",
            "main.o",
            "--emit-ll",
            ll.to_str().unwrap(),
            "--no-cache",
        ])
        .output()
        .expect("run bedrockc");
    assert!(out.status.success(), "{:?}", outcome(&out));
    let ir = fs::read_to_string(&ll).unwrap();
    assert!(
        !ir.contains("nonexistent_c_helper_sym"),
        "qualified Bedrock fn call was hijacked by sibling import-c:\n{ir}"
    );
}
