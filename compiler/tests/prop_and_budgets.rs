//! End-to-end integration tests for Priority 4b:
//!   1. `#:max-allocs` & `#:max-bytes` allocation budgets in `define-test`
//!      (both `--mode interp` and `--mode native`, zero double-counting, stack slots excluded,
//!      pure zero-alloc tests with no runtime symbols);
//!   2. Pure-Bedrock `bedrock/std/prop.rkt` (zero `unsafe`, zero Racket);
//!   3. Property tests passing across `--seeds 50` in both `--mode interp` and `--mode native`,
//!      including `(with-prop-tape t ...)` effect wrapper and `prop-assume!`;
//!   4. Deterministic 3-stage shrinking of scalar (`x >= 17`) and structured vector
//!      (`vec.len >= 3` and `sum >= 10`) counterexamples + exact `--replay tape:<hex> --trace`;
//!   5. Shrinking `#:max-allocs 0` budget violations (`n > 5` -> `n = 6`);
//!   6. `--fuzz 200` finding a planted bug and emitting a replayable `tape:<hex>` token;
//!   7. Test verdict caching invalidation when `#:max-allocs` changes.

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

struct TestWorkspace {
    dir: PathBuf,
}

impl TestWorkspace {
    fn new(label: &str) -> Self {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "bedrock-prop-budget-{}-{}-{}",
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
            "BEDROCK_RLIMIT",
            "BEDROCK_UNKNOWN_MODE",
        ] {
            cmd.env_remove(var);
        }
        cmd.output().expect("run bedrockc")
    }
}

impl Drop for TestWorkspace {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }
}

fn combined_output(out: &Output) -> String {
    format!(
        "--- stdout ---\n{}\n--- stderr ---\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

fn assert_ok(out: &Output, label: &str) -> String {
    assert!(
        out.status.success(),
        "{} unexpectedly failed (status {:?}):\n{}",
        label,
        out.status.code(),
        combined_output(out)
    );
    String::from_utf8_lossy(&out.stdout).to_string()
}

fn assert_fail(out: &Output, label: &str) -> String {
    assert!(
        !out.status.success(),
        "{} unexpectedly succeeded:\n{}",
        label,
        combined_output(out)
    );
    format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

/// Extract the `tape:<hex>` token from a `Replay: bedrockc test ... --replay tape:<hex> --trace` line.
fn extract_replay_tape(output: &str) -> String {
    for line in output.lines() {
        if let Some(pos) = line.find("--replay tape:") {
            let after = &line[pos + "--replay ".len()..];
            let tok = after.split_whitespace().next().unwrap_or("");
            if tok.starts_with("tape:") {
                return tok.to_string();
            }
        }
    }
    panic!("no `--replay tape:<hex>` token found in output:\n{}", output);
}

#[test]
fn test_1_zero_alloc_pass_and_fail_both_modes() {
    let ws = TestWorkspace::new("zero-alloc");
    let f = ws.write(
        "zero_alloc.rkt",
        r#"#lang bedrock
(require bedrock/std/vec)

(define-fn (sum-stack [n : u64]) -> u64
  (var [acc : u64 0])
  (let ([arr : (Array u64 4) (array-make 10 20 30 40)])
    (let-view ([s (array-slice arr)])
      (for-index ([i 4])
        (set! acc (+ acc (slice-ref s i))))))
  (+ acc n))

(define-test zero-alloc-pure #:max-allocs 0 #:max-bytes 0
  (= (sum-stack 5) 105))

(define-test zero-alloc-violated #:max-allocs 0
  (let ([v : (Vec u64) (vec-new)])
    (vec-push! v 42)
    (= (vec-len v) 1)))
"#,
    );
    let fp = f.to_str().unwrap();

    // Pure zero-alloc test (also verify no-runtime-symbols file links cleanly in native!)
    let pure_file = ws.write(
        "pure_no_rt.rkt",
        r#"#lang bedrock
(define-fn (add3 [a : u64] [b : u64] [c : u64]) -> u64 (+ (+ a b) c))
(define-test no-rt-zero-alloc #:max-allocs 0 #:max-bytes 0
  (= (add3 1 2 3) 6))
"#,
    );
    let pure_out = assert_ok(
        &ws.bedrockc_no_racket(&["test", "--no-cache", "--mode", "both", pure_file.to_str().unwrap()]),
        "pure no-rt zero-alloc both modes",
    );
    assert!(pure_out.contains("[PASS] (interp) no-rt-zero-alloc"), "{}", pure_out);
    assert!(pure_out.contains("[PASS] (native) no-rt-zero-alloc"), "{}", pure_out);

    // Passing stack/array/slice test under #:max-allocs 0 in both modes
    let pass_out = assert_ok(
        &ws.bedrockc_no_racket(&[
            "test", "--no-cache", "--mode", "both", "--filter", "zero-alloc-pure", fp,
        ]),
        "zero-alloc-pure both modes",
    );
    assert!(pass_out.contains("[PASS] (interp) zero-alloc-pure"), "{}", pass_out);
    assert!(pass_out.contains("[PASS] (native) zero-alloc-pure"), "{}", pass_out);

    // Failing vec-push! test under #:max-allocs 0 in both modes
    for mode in ["interp", "native"] {
        let fail_out = assert_fail(
            &ws.bedrockc_no_racket(&[
                "test", "--no-cache", "--mode", mode, "--filter", "zero-alloc-violated", fp,
            ]),
            &format!("zero-alloc-violated ({})", mode),
        );
        assert!(
            fail_out.contains("ALLOC_FAIL (got 1 allocs, limit 0)"),
            "expected exact ALLOC_FAIL message in {} mode, got:\n{}",
            mode,
            fail_out
        );
    }
}

#[test]
fn test_2_exact_alloc_and_byte_counting_no_double_count() {
    let ws = TestWorkspace::new("exact-budget");
    let f = ws.write(
        "exact_budget.rkt",
        r#"#lang bedrock
(require bedrock/std/vec)

;; `vec-repeat-u8 32 0` calls `ptr-alloc u8 32` -> `bedrock_alloc(32, 1)` -> `bedrock_try_alloc`.
;; Must count as EXACTLY 1 alloc and 32 bytes (NOT 2 allocs / 64 bytes!).
(define-test exact-calloc-pass #:max-allocs 1 #:max-bytes 32
  (let ([arr : (Array u64 8) (array-make 1 2 3 4 5 6 7 8)]
        [v : (Vec u8) (vec-repeat-u8 32 0)])
    (and (= (vec-len v) 32)
         (= (array-ref arr 0) 1))))

;; Tight byte budget (31 < 32) must fail with exact byte count.
(define-test exact-calloc-bytes-fail #:max-allocs 1 #:max-bytes 31
  (let ([v : (Vec u8) (vec-repeat-u8 32 0)])
    (= (vec-len v) 32)))

;; Realloc: vec-with-cap 2 (1 alloc, 16 bytes) + push 3rd element triggers realloc to 4 (2nd alloc, 32 bytes)
;; Total = 2 allocs, 48 bytes (NEVER double-counted!).
(define-test exact-realloc-pass #:max-allocs 2 #:max-bytes 48
  (let ([v : (Vec u64) (vec-with-cap 2)])
    (vec-push! v 10)
    (vec-push! v 20)
    (vec-push! v 30)
    (= (vec-len v) 3)))

(define-test exact-realloc-allocs-fail #:max-allocs 1 #:max-bytes 100
  (let ([v : (Vec u64) (vec-with-cap 2)])
    (vec-push! v 10)
    (vec-push! v 20)
    (vec-push! v 30)
    (= (vec-len v) 3)))
"#,
    );
    let fp = f.to_str().unwrap();

    // Passing exact counts in BOTH modes
    let pass_out = assert_ok(
        &ws.bedrockc_no_racket(&["test", "--no-cache", "--mode", "both", "--filter", "-pass", fp]),
        "exact budget pass tests",
    );
    assert!(pass_out.contains("[PASS] (interp) exact-calloc-pass"), "{}", pass_out);
    assert!(pass_out.contains("[PASS] (native) exact-calloc-pass"), "{}", pass_out);
    assert!(pass_out.contains("[PASS] (interp) exact-realloc-pass"), "{}", pass_out);
    assert!(pass_out.contains("[PASS] (native) exact-realloc-pass"), "{}", pass_out);

    // Exact byte failure in BOTH modes
    for mode in ["interp", "native"] {
        let out = assert_fail(
            &ws.bedrockc_no_racket(&[
                "test", "--no-cache", "--mode", mode, "--filter", "exact-calloc-bytes-fail", fp,
            ]),
            &format!("exact-calloc-bytes-fail ({})", mode),
        );
        assert!(
            out.contains("ALLOC_FAIL (got 32 bytes, limit 31)"),
            "expected exact 32 bytes vs limit 31 in {} mode, got:\n{}",
            mode,
            out
        );
    }

    // Exact realloc count failure in BOTH modes
    for mode in ["interp", "native"] {
        let out = assert_fail(
            &ws.bedrockc_no_racket(&[
                "test", "--no-cache", "--mode", mode, "--filter", "exact-realloc-allocs-fail", fp,
            ]),
            &format!("exact-realloc-allocs-fail ({})", mode),
        );
        assert!(
            out.contains("ALLOC_FAIL (got 2 allocs, limit 1)"),
            "expected exact 2 allocs vs limit 1 in {} mode, got:\n{}",
            mode,
            out
        );
    }
}

#[test]
fn test_3_property_tests_passing_50_seeds_and_effects_both_modes() {
    let ws = TestWorkspace::new("prop-pass");
    let f = ws.write(
        "prop_pass.rkt",
        r#"#lang bedrock
(require bedrock/std/prop
         bedrock/std/vec)

(define-fn (effect-draw-sum) -> u64
  #:effects (PropDraw PropDiscard)
  (let ([a (perform PropDraw 100)]
        [b (perform PropDraw 100)])
    (when (= (+ a b) 999)
      (perform PropDiscard))
    (+ a b)))

(define-test (prop-all-generators [t : (Mut Tape)])
  (let* ([u  (prop-u64 t)]
         [i  (prop-i64 t)]
         [u3 (prop-u32 t)]
         [i3 (prop-i32 t)]
         [b8 (prop-u8 t)]
         [fl (prop-bool t)]
         [ru (prop-range-u64 t 10 50)]
         [ri (prop-range-i64 t -25 25)]
         [ch (prop-choice t 5)]
         [bs (prop-bytes t 8)]
         [vs (prop-vec-u64 t 8 100)])
    (let ([_u u] [_i i] [_u3 u3] [_i3 i3] [_b8 b8] [_fl fl])
      (and (>= ru 10)
           (<= ru 50)
           (>= ri -25)
           (<= ri 25)
           (< ch 5)
           (<= (vec-len bs) 8)
           (<= (vec-len vs) 8)))))

(define-test (prop-assume-and-effect [t : (Mut Tape)])
  (let ([x (prop-range-u64 t 0 20)])
    (prop-assume! t (even-ok x))
    (with-prop-tape t
      (let ([s (effect-draw-sum)])
        (and (<= s 200) (= (rem x 2) 0))))))

(define-fn (even-ok [x : u64]) -> bool
  (= (rem x 2) 0))
"#,
    );
    let fp = f.to_str().unwrap();

    let out = assert_ok(
        &ws.bedrockc_no_racket(&[
            "test", "--no-cache", "--mode", "both", "--seeds", "50", "--seed", "12345", fp,
        ]),
        "prop tests 50 seeds both modes",
    );
    assert!(out.contains("[PASS] (interp) prop-all-generators"), "{}", out);
    assert!(out.contains("[PASS] (native) prop-all-generators"), "{}", out);
    assert!(out.contains("[PASS] (interp) prop-assume-and-effect"), "{}", out);
    assert!(out.contains("[PASS] (native) prop-assume-and-effect"), "{}", out);

    // Also verify `--replay seed:<hex> --trace` works cleanly in both modes
    let rep_out = assert_ok(
        &ws.bedrockc_no_racket(&[
            "test", "--no-cache", "--mode", "both", "--replay", "seed:0x12345", "--trace",
            "--filter", "prop-all-generators", fp,
        ]),
        "prop replay seed with trace",
    );
    assert!(rep_out.contains("Trace ("), "expected trace lines:\n{}", rep_out);
}

#[test]
fn test_4_shrinking_scalar_and_vec_plus_replay_trace_both_modes() {
    let ws = TestWorkspace::new("prop-shrink");
    let f = ws.write(
        "prop_shrink.rkt",
        r#"#lang bedrock
(require bedrock/std/prop
         bedrock/std/vec)

(define-test (prop-bug-scalar [t : (Mut Tape)])
  (let ([x (prop-range-u64 t 0 10000)])
    (< x 17)))

(define-fn (vec-sum [v : (Ref (Vec u64))]) -> u64
  (vec-with-slice #:types (u64 u64) v
    (lambda ([s : (Ref (Slice u64 n))] [n : u64])
      (loop ([i : u64 0] [acc : u64 0]) #:invariant (<= i n)
        (if (< i n)
            (recur (+ i 1) (+ acc (slice-ref s i)))
            acc)))))

(define-test (prop-bug-vec [t : (Mut Tape)])
  (let ([v (prop-vec-u64 t 16 100)])
    (not (and (>= (vec-len v) 3)
              (>= (vec-sum v) 10)))))
"#,
    );
    let fp = f.to_str().unwrap();

    // 4a. Scalar shrinking (`x >= 17` -> shrinks to exact `[17]`) + replay with `--trace`
    for mode in ["interp", "native"] {
        let out = assert_fail(
            &ws.bedrockc_no_racket(&[
                "test", "--no-cache", "--mode", mode, "--seeds", "100", "--seed", "0x42",
                "--filter", "prop-bug-scalar", fp,
            ]),
            &format!("prop-bug-scalar ({})", mode),
        );
        assert!(
            out.contains("Shrunk choices (1): [17]"),
            "expected scalar to shrink to [17] in {} mode, got:\n{}",
            mode,
            out
        );
        let replay_tok = extract_replay_tape(&out);
        // 17 in little-endian u64 hex is `1100000000000000`
        assert_eq!(
            replay_tok, "tape:1100000000000000",
            "expected exact little-endian hex for [17] in {} mode",
            mode
        );

        let replay_out = assert_fail(
            &ws.bedrockc_no_racket(&[
                "test", "--no-cache", "--mode", mode, "--filter", "prop-bug-scalar",
                "--replay", &replay_tok, "--trace", fp,
            ]),
            &format!("prop-bug-scalar replay ({})", mode),
        );
        assert!(
            replay_out.contains("choice[0] = 17"),
            "expected --trace output to show choice[0] = 17 in {} mode, got:\n{}",
            mode,
            replay_out
        );
    }

    // 4b. Structured vector shrinking (`vec.len >= 3 && sum >= 10` -> shrinks to 3 elems [0, 0, 10])
    for mode in ["interp", "native"] {
        let out = assert_fail(
            &ws.bedrockc_no_racket(&[
                "test", "--no-cache", "--mode", mode, "--seeds", "100", "--seed", "0x999",
                "--filter", "prop-bug-vec", fp,
            ]),
            &format!("prop-bug-vec ({})", mode),
        );
        // Minimal tape for 3-element vec [0, 0, 10] with stop-sentinel 0:
        // [more=1, e0=0, more=1, e1=0, more=1, e2=10, stop=0] (7 choices)
        assert!(
            out.contains("Shrunk choices (7): [1, 0, 1, 0, 1, 10, 0]"),
            "expected vec to shrink to minimal 3-element [0, 0, 10] tape in {} mode, got:\n{}",
            mode,
            out
        );
        let replay_tok = extract_replay_tape(&out);
        let replay_out = assert_fail(
            &ws.bedrockc_no_racket(&[
                "test", "--no-cache", "--mode", mode, "--filter", "prop-bug-vec",
                "--replay", &replay_tok, "--trace", fp,
            ]),
            &format!("prop-bug-vec replay ({})", mode),
        );
        assert!(
            replay_out.contains("choice[5] = 10") && replay_out.contains("[span#0 0..2]"),
            "expected --trace output with span annotations in {} mode, got:\n{}",
            mode,
            replay_out
        );
    }
}

#[test]
fn test_5_shrinking_max_allocs_budget_violation_both_modes() {
    let ws = TestWorkspace::new("prop-alloc-shrink");
    let f = ws.write(
        "prop_alloc_shrink.rkt",
        r#"#lang bedrock
(require bedrock/std/prop
         bedrock/std/vec)

(define-test (prop-alloc-when-gt-5 [t : (Mut Tape)]) #:max-allocs 0
  (let ([n (prop-range-u64 t 0 100)])
    (when (> n 5)
      (let ([v : (Vec u64) (vec-with-cap 4)])
        (vec-push! v n)))
    #t))
"#,
    );
    let fp = f.to_str().unwrap();

    for mode in ["interp", "native"] {
        let out = assert_fail(
            &ws.bedrockc_no_racket(&[
                "test", "--no-cache", "--mode", mode, "--seeds", "100", "--seed", "77", fp,
            ]),
            &format!("prop-alloc-when-gt-5 ({})", mode),
        );
        assert!(
            out.contains("ALLOC_FAIL (got 1 allocs, limit 0)"),
            "expected ALLOC_FAIL in {} mode, got:\n{}",
            mode,
            out
        );
        assert!(
            out.contains("Shrunk choices (1): [6]"),
            "expected #:max-allocs 0 violation to shrink to n = 6 in {} mode, got:\n{}",
            mode,
            out
        );
        let replay_tok = extract_replay_tape(&out);
        let replay_out = assert_fail(
            &ws.bedrockc_no_racket(&[
                "test", "--no-cache", "--mode", mode, "--replay", &replay_tok, "--trace", fp,
            ]),
            &format!("prop-alloc-when-gt-5 replay ({})", mode),
        );
        assert!(
            replay_out.contains("ALLOC_FAIL (got 1 allocs, limit 0)")
                && replay_out.contains("choice[0] = 6"),
            "expected replay to reproduce ALLOC_FAIL at choice[0] = 6 in {} mode, got:\n{}",
            mode,
            replay_out
        );
    }
}

#[test]
fn test_6_fuzz_finds_planted_bug_and_produces_replayable_tape() {
    let ws = TestWorkspace::new("prop-fuzz");
    let f = ws.write(
        "prop_fuzz.rkt",
        r#"#lang bedrock
(require bedrock/std/prop)

(define-test (prop-planted-bug [t : (Mut Tape)])
  (let ([a (prop-range-u64 t 0 50)]
        [b (prop-range-u64 t 0 50)])
    (not (and (>= a 12) (>= b 13) (>= (+ a b) 25)))))
"#,
    );
    let fp = f.to_str().unwrap();

    for mode in ["interp", "native"] {
        let out = assert_fail(
            &ws.bedrockc_no_racket(&[
                "test", "--no-cache", "--mode", mode, "--fuzz", "200", "--seed", "1", fp,
            ]),
            &format!("prop-planted-bug fuzz 200 ({})", mode),
        );
        assert!(
            out.contains("Shrunk choices (2): [12, 13]"),
            "expected fuzz+shrink to find [12, 13] in {} mode, got:\n{}",
            mode,
            out
        );
        let replay_tok = extract_replay_tape(&out);
        let replay_out = assert_fail(
            &ws.bedrockc_no_racket(&[
                "test", "--no-cache", "--mode", mode, "--replay", &replay_tok, "--trace", fp,
            ]),
            &format!("prop-planted-bug replay ({})", mode),
        );
        assert!(
            replay_out.contains("choice[0] = 12") && replay_out.contains("choice[1] = 13"),
            "expected replay trace to show [12, 13] in {} mode, got:\n{}",
            mode,
            replay_out
        );
    }

    // Also verify passing time-bounded fuzz loop (`--fuzz 50ms`) works cleanly in native mode.
    let ok_f = ws.write(
        "prop_fuzz_ok.rkt",
        r#"#lang bedrock
(require bedrock/std/prop)
(define-test (prop-always-ok [t : (Mut Tape)])
  (let ([x (prop-range-u64 t 0 100)])
    (<= x 100)))
"#,
    );
    let ok_out = assert_ok(
        &ws.bedrockc_no_racket(&[
            "test", "--no-cache", "--mode", "native", "--fuzz", "50ms", ok_f.to_str().unwrap(),
        ]),
        "time-bounded fuzz 50ms pass",
    );
    assert!(ok_out.contains("[PASS] (native) prop-always-ok"), "{}", ok_out);
}

#[test]
fn test_7_prop_rkt_zero_racket_and_budget_cache_invalidation() {
    let ws = TestWorkspace::new("prop-zero-racket");

    // 7a. `bedrock/std/prop.rkt` checks with RACKET disabled and --no-cache.
    let prop_path = Path::new("bedrock/std/prop.rkt");
    let check_out = assert_ok(
        &ws.bedrockc_no_racket(&["check", "--no-cache", prop_path.to_str().unwrap()]),
        "check bedrock/std/prop.rkt without Racket",
    );
    assert!(check_out.contains("Checked bedrock/std/prop.rkt"), "{}", check_out);

    // 7b. Test verdict cache invalidates when `#:max-allocs` changes.
    let f = ws.write(
        "cache_budget.rkt",
        r#"#lang bedrock
(require bedrock/std/vec)
(define-test t-budget #:max-allocs 1
  (let ([v : (Vec u64) (vec-new)])
    (vec-push! v 1)
    (= (vec-len v) 1)))
"#,
    );
    let fp = f.to_str().unwrap();
    let s1 = assert_ok(
        &ws.bedrockc_no_racket(&["test", "--mode", "interp", fp]),
        "initial cached budget test",
    );
    assert!(s1.contains("[PASS] (interp) t-budget"), "{}", s1);

    let s2 = assert_ok(
        &ws.bedrockc_no_racket(&["test", "--mode", "interp", fp]),
        "second run should hit cache",
    );
    assert!(s2.contains("(1 cached)"), "expected cache hit:\n{}", s2);

    // Tighten budget from 1 -> 0: MUST invalidate cached verdict and FAIL!
    ws.write(
        "cache_budget.rkt",
        r#"#lang bedrock
(require bedrock/std/vec)
(define-test t-budget #:max-allocs 0
  (let ([v : (Vec u64) (vec-new)])
    (vec-push! v 1)
    (= (vec-len v) 1)))
"#,
    );
    let s3 = assert_fail(
        &ws.bedrockc_no_racket(&["test", "--mode", "interp", fp]),
        "tightened budget must invalidate cache and fail",
    );
    assert!(
        s3.contains("ALLOC_FAIL (got 1 allocs, limit 0)"),
        "expected ALLOC_FAIL after tightening #:max-allocs:\n{}",
        s3
    );
}
