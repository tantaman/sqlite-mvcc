//! Permanent end-to-end integration test suite for Bedrock's first-class,
//! coverage-guided Deterministic Simulation Testing (DST) toolkit:
//!   1. Static determinism gate (`define-dst` & `#:deterministic` rejecting
//!      `OsClock`, `OsRandom`, `OsFs`, `OsThread`, transitive taint, and impure
//!      `import-c`), zero-Racket `bedrockc check` on `bedrock/std/dst.rkt` &
//!      `bedrock/std/oracle.rkt`, and `bedrockc audit` proving 0 `unsafe`,
//!      0 `import-c`, 0 `#:send` in `oracle.rkt`.
//!   2. Multi-signal coverage-guided fuzzing cracking deep multi-stage protocol
//!      locks + 32-bit comparison guards in both `--mode native` and `--mode interp`,
//!      with shrinking, structured `[t=... node=...]` `dst-event!` timelines, and
//!      deterministic `--replay tape:<HEX> --trace`.
//!   3. Antithesis-style `dst-sometimes!` / `dst-expect-reachable!` campaign-wide
//!      vacuity enforcement (and verifying single-trial `--replay` skips vacuity).
//!   4. End-to-end simulation world (`SimNet`, `SimDisk` 512B sector-torn crashes
//!      + `with-sim-disk-fs`, `SimCluster` + `SwarmProfile`) and consistency oracles
//!      (`LinHistory` Wing-Gong linearizability, `SerHistory` strict serializability)
//!      across `--mode both` (native + interp) and `--sanitize=address`.
//!   5. Persistent `--corpus-dir` saving/loading and parallel `-j` / `--fuzz-jobs`
//!      multi-worker fuzzing, shrinking, regression saving, and merged vacuity/stats.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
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
            "bedrock-dst-{}-{}-{}",
            label,
            std::process::id(),
            seq
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp workspace");
        let dir = fs::canonicalize(dir).expect("canonical temp workspace");
        #[cfg(unix)]
        std::os::unix::fs::symlink(repo_root().join("bedrock"), dir.join("bedrock"))
            .expect("symlink bedrock");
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

fn run_bedrockc_no_racket(args: &[&str]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_bedrockc"));
    cmd.args(args)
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

fn assert_err_contains(out: &Output, needles: &[&str], label: &str) {
    let all = assert_fail(out, label);
    for needle in needles {
        assert!(
            all.contains(needle),
            "{} output did not contain {:?}:\n{}",
            label,
            needle,
            all
        );
    }
}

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

fn list_tape_files(dir: &Path) -> Vec<String> {
    if !dir.exists() {
        return Vec::new();
    }
    let mut names: Vec<String> = fs::read_dir(dir)
        .expect("read corpus dir")
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().to_string())
        .filter(|n| !n.starts_with('.') && n.ends_with(".tape"))
        .collect();
    names.sort();
    names
}

// ============================================================================
// 1. Static Determinism Gate, Stdlib Zero-Racket Checks & Oracle Audit
// ============================================================================

#[test]
fn dst_static_determinism_gate_and_package_checks() {
    let root = repo_root();
    let dst_rkt = root.join("bedrock/std/dst.rkt");
    let oracle_rkt = root.join("bedrock/std/oracle.rkt");

    // 1a. Check stdlib DST & Oracle modules directly with zero Racket
    assert_ok(
        &run_bedrockc_no_racket(&["check", "--no-cache", dst_rkt.to_str().unwrap()]),
        "check bedrock/std/dst.rkt",
    );
    assert_ok(
        &run_bedrockc_no_racket(&["check", "--no-cache", oracle_rkt.to_str().unwrap()]),
        "check bedrock/std/oracle.rkt",
    );

    // 1b. Audit `bedrock/std/oracle.rkt`: assert ZERO `unsafe`, ZERO `import-c`, ZERO `#:send`
    let audit_out = run_bedrockc_no_racket(&["audit", "--no-cache", oracle_rkt.to_str().unwrap()]);
    let audit_txt = assert_ok(&audit_out, "audit bedrock/std/oracle.rkt");
    assert!(
        audit_txt.contains("Lang-maker Safety Audit Report"),
        "unexpected audit header:\n{}",
        audit_txt
    );
    let oracle_hits: Vec<&str> = audit_txt
        .lines()
        .filter(|l| l.contains("oracle.rkt"))
        .collect();
    assert!(
        oracle_hits.is_empty(),
        "expected ZERO unsafe/import-c/#:send entries in oracle.rkt, got:\n{:#?}\nfull audit:\n{}",
        oracle_hits,
        audit_txt
    );

    // 1c. Negative compiler tests: static determinism gate MUST reject all non-deterministic ops
    let ws = TestWorkspace::new("det-gate");

    let bad_clock = ws.write(
        "bad_clock.rkt",
        r#"#lang bedrock
(require bedrock/std/prop bedrock/std/os)
(define-dst (bad-clock [t : (Mut Tape)])
  (let ([_x (prop-u64 t)]
        [ns (os-clock-monotonic-ns)])
    (> ns 0)))
"#,
    );
    assert_err_contains(
        &ws.bedrockc_no_racket(&["check", "--no-cache", bad_clock.to_str().unwrap()]),
        &["deterministic DST test", "OsClock"],
        "reject OsClock in define-dst",
    );

    let bad_rand = ws.write(
        "bad_rand.rkt",
        r#"#lang bedrock
(require bedrock/std/prop bedrock/std/os)
(define-dst (bad-rand [t : (Mut Tape)])
  (let ([_x (prop-u64 t)]
        [r (os-random-u64)])
    (= r r)))
"#,
    );
    assert_err_contains(
        &ws.bedrockc_no_racket(&["check", "--no-cache", bad_rand.to_str().unwrap()]),
        &["deterministic DST test", "OsRandom"],
        "reject OsRandom in define-dst",
    );

    let bad_fs = ws.write(
        "bad_fs.rkt",
        r#"#lang bedrock
(require bedrock/std/prop bedrock/std/os)
(define-dst (bad-fs [t : (Mut Tape)])
  (let ([_x (prop-u64 t)])
    (let-view ([(p pn) (slice-lit "/tmp/nonexistent-dst-probe")])
      (let ([_e (os-file-exists? p pn)])
        #t))))
"#,
    );
    assert_err_contains(
        &ws.bedrockc_no_racket(&["check", "--no-cache", bad_fs.to_str().unwrap()]),
        &["deterministic DST test", "OsFs"],
        "reject OsFs in define-dst",
    );

    let bad_thread = ws.write(
        "bad_thread.rkt",
        r#"#lang bedrock
(require bedrock/std/prop bedrock/std/os)
(define-dst (bad-thread [t : (Mut Tape)])
  (let ([_x (prop-u64 t)]
        [n (os-cpu-count)])
    (> n 0)))
"#,
    );
    assert_err_contains(
        &ws.bedrockc_no_racket(&["check", "--no-cache", bad_thread.to_str().unwrap()]),
        &["deterministic DST test", "OsThread"],
        "reject OsThread in define-dst",
    );

    let bad_transitive = ws.write(
        "bad_transitive.rkt",
        r#"#lang bedrock
(require bedrock/std/prop bedrock/std/os)
(define-fn (sneaky-clock-helper) -> u64
  #:effects (OsClock)
  (os-clock-monotonic-ns))
(define-dst (bad-transitive [t : (Mut Tape)])
  (let ([_x (prop-u64 t)]
        [ns (sneaky-clock-helper)])
    (> ns 0)))
"#,
    );
    assert_err_contains(
        &ws.bedrockc_no_racket(&["check", "--no-cache", bad_transitive.to_str().unwrap()]),
        &["deterministic DST test", "OsClock"],
        "reject transitive OsClock in define-dst",
    );

    let bad_impure_ffi = ws.write(
        "bad_impure_ffi.rkt",
        r#"#lang bedrock
(require bedrock/std/prop)
(import-c (c_time) -> i64)
(define-dst (bad-impure-ffi [t : (Mut Tape)])
  (let ([_x (prop-u64 t)]
        [ts (c_time)])
    (>= ts 0)))
"#,
    );
    assert_err_contains(
        &ws.bedrockc_no_racket(&["check", "--no-cache", bad_impure_ffi.to_str().unwrap()]),
        &["deterministic DST test", "impure", "c_time"],
        "reject unannotated impure import-c in define-dst",
    );

    let bad_det_attr = ws.write(
        "bad_det_attr.rkt",
        r#"#lang bedrock
(require bedrock/std/prop bedrock/std/os)
(define-test (bad-det-attr [t : (Mut Tape)]) #:deterministic
  (let ([_x (prop-u64 t)]
        [ns (os-clock-monotonic-ns)])
    (> ns 0)))
"#,
    );
    assert_err_contains(
        &ws.bedrockc_no_racket(&["check", "--no-cache", bad_det_attr.to_str().unwrap()]),
        &["deterministic DST test", "OsClock"],
        "reject OsClock in define-test #:deterministic",
    );

    // 1d. Positive compiler & native runtime test combining all simulated handlers
    let ok_sim = ws.write(
        "ok_sim.rkt",
        r#"#lang bedrock
(require bedrock/std/prop
         bedrock/std/dst
         bedrock/std/task
         bedrock/std/sys
         bedrock/std/oracle
         bedrock/std/vec)

(define-fn (sim-worker-step [acc : (Mut u64)]) -> Unit
  #:effects (TaskYield TaskNowNs TaskSleepNs)
  (let ([t0 (perform TaskNowNs)])
    (perform TaskYield)
    (perform TaskSleepNs 1000)
    (let ([t1 (perform TaskNowNs)])
      (mut-set! acc (+ acc (+ t0 t1))))))

(define-fn (write-and-read-fs [v : u8]) -> i64
  #:effects (FsOpen FsPwrite FsFsync FsPread FsClose)
  (let-view ([(pn plen) (slice-lit "wal.log")])
    (let ([fd (perform FsOpen pn plen)])
      (if (< fd 0)
          -1
          (let ([wbuf : (Vec u8) (vec-repeat-u8 4 v)]
                [rbuf : (Vec u8) (vec-repeat-u8 4 0)])
            (let ([wn (let-view ([(ws wlen) (vec-slice wbuf)])
                        (perform FsPwrite fd ws wlen 0))]
                  [fs (perform FsFsync fd)]
                  [rn (let-view ([(rs rlen) (vec-mut-slice rbuf)])
                        (perform FsPread fd rs rlen 0))]
                  [cl (perform FsClose fd)])
              (if (and (= wn 4) (= fs 0) (= rn 4) (= cl 0))
                  (let-view ([(rs rlen) (vec-slice rbuf)])
                    (if (and (> rlen 0) (= (slice-ref rs 0) v))
                        (zext i64 (slice-ref rs 0))
                        -2))
                  -3)))))))

(define-fn (sample-sys-clock-and-rng) -> i64
  #:effects (Clock Random)
  (+ (perform Clock) (bitand (perform Random) 255)))

(define-dst (ok-sim [t : (Mut Tape)])
  (let ([seed (prop-u64 t)]
        [b    (prop-u8 t)])
    ;; 1. Deterministic SimSched + with-sim-tasks
    (let ([sched (sim-sched-new)])
      (var ([done-a : u64 0]
            [done-b : u64 0])
        (let ([_t1 (sim-spawn! sched
                     (lambda ()
                       (with-sim-tasks sched
                         (sim-worker-step done-a))))]
              [_t2 (sim-spawn! sched
                     (lambda ()
                       (with-sim-tasks sched
                         (sim-worker-step done-b))))])
          (let ([st (sim-run-with-tape! sched t 1000)])
            ;; 2. Deterministic with-fixed-clock + with-seeded-random
            (var ([rng : SeededRng (seeded-rng-new seed)])
              (let ([sys-v (with-fixed-clock 1700000000
                             (with-seeded-random rng
                               (sample-sys-clock-and-rng)))])
                ;; 3. Deterministic SimDisk + with-sim-disk-fs
                (var ([disk : SimDisk (sim-disk-new (sim-disk-faults-clean))])
                  (let ([fs-v (with-sim-disk-fs disk t
                                (write-and-read-fs b))])
                    ;; 4. Pure-Bedrock LinHistory oracle
                    (var ([hist : LinHistory (lin-history-new)])
                      (lin-record-write! hist 0 1 (zext i64 b) 1 2)
                      (lin-record-read! hist 1 1 #t (zext i64 b) 3 4)
                      (let ([lres (lin-check-kv hist 10000)])
                        (dst-state! 1 (field st completed))
                        (let-view ([(nm nlen) (slice-lit "ok-sim-invariants")])
                          (dst-always!
                            (and (= (field st status) SIM_DONE)
                                 (= (field st completed) 2)
                                 (> done-a 0)
                                 (> done-b 0)
                                 (>= sys-v 1700000000)
                                 (= fs-v (zext i64 b))
                                 (= (field lres status) LIN_OK))
                            nm nlen))))))))))))))
"#,
    );

    assert_ok(
        &ws.bedrockc_no_racket(&["check", "--no-cache", ok_sim.to_str().unwrap()]),
        "check ok_sim.rkt",
    );
    let out_run = assert_ok(
        &ws.bedrockc_no_racket(&[
            "test",
            "--mode",
            "native",
            "--seeds",
            "4",
            "--no-cache",
            ok_sim.to_str().unwrap(),
        ]),
        "test ok_sim.rkt native",
    );
    assert!(
        out_run.contains("[PASS] (native) ok-sim"),
        "expected ok-sim native pass, got:\n{}",
        out_run
    );
}

// ============================================================================
// 2. Coverage-Guided Fuzzing Cracks Deep Multi-Stage Protocol Lock (Native & Interp)
// ============================================================================

#[test]
fn dst_coverage_guided_cracks_deep_protocol_lock_native_and_interp() {
    let ws = TestWorkspace::new("deep-lock");

    // 2a. Native: 4-stage protocol lock + 32-bit comparison guards
    // Blind random probability: (1/16 * 1/2^32)^4 = 2^-144 << 10^-9.
    let native_rkt = ws.write(
        "deep_lock_native.rkt",
        r#"#lang bedrock
(require bedrock/std/prop bedrock/std/dst)

(define-dst (deep-protocol-lock [t : (Mut Tape)])
  (loop ([step : u64 0] [stage : u64 0] [done : bool #f]) #:invariant (<= step 8)
    (if (and (< step 8) (not done))
        (let* ([sp  (prop-span-begin! t)]
               [cmd (prop-range-u64 t 0 15)]
               [arg (prop-u32 t)])
          (prop-span-end! t sp)
          (let ([ts (* (+ step 1) 1000000)])
            (cond
              [(and (= stage 0) (= cmd 3))
               (if (= arg (trunc u32 #x1337))
                   (begin
                     (dst-state! 1 1)
                     (dst-maximize! 10 1)
                     (let-view ([(k kn) (slice-lit "STAGE")])
                       (dst-event! ts 1 k kn 1 (zext i64 arg)))
                     (recur (+ step 1) 1 #f))
                   (recur (+ step 1) stage #f))]
              [(and (= stage 1) (= cmd 5))
               (if (= arg (trunc u32 #xBEEF))
                   (begin
                     (dst-state! 1 2)
                     (dst-maximize! 10 2)
                     (let-view ([(k kn) (slice-lit "STAGE")])
                       (dst-event! ts 1 k kn 2 (zext i64 arg)))
                     (recur (+ step 1) 2 #f))
                   (recur (+ step 1) stage #f))]
              [(and (= stage 2) (= cmd 7))
               (if (= arg (trunc u32 #xCAFE))
                   (begin
                     (dst-state! 1 3)
                     (dst-maximize! 10 3)
                     (let-view ([(k kn) (slice-lit "STAGE")])
                       (dst-event! ts 1 k kn 3 (zext i64 arg)))
                     (recur (+ step 1) 3 #f))
                   (recur (+ step 1) stage #f))]
              [(and (= stage 3) (= cmd 9))
               (if (= arg (trunc u32 #xDEADBEEF))
                   (begin
                     (let-view ([(k kn) (slice-lit "UNLOCK")]
                                [(nm nlen) (slice-lit "deep-protocol-bug")])
                       (dst-event! ts 1 k kn 4 (zext i64 arg))
                       (dst-always! #f nm nlen))
                     (recur (+ step 1) 4 #t))
                   (recur (+ step 1) stage #f))]
              [else
               (recur (+ step 1) stage #f)])))
        #t)))
"#,
    );

    let nat_fuzz_out = ws.bedrockc_no_racket(&[
        "test",
        "--mode",
        "native",
        "--fuzz",
        "5s",
        "--seed",
        "1",
        "--trace",
        "--verbose",
        "--no-cache",
        native_rkt.to_str().unwrap(),
    ]);
    let nat_txt = assert_fail(&nat_fuzz_out, "native coverage-guided deep lock fuzz");
    assert!(
        nat_txt.contains("deep-protocol-bug"),
        "expected deep-protocol-bug in native fuzz output:\n{}",
        nat_txt
    );
    assert!(
        nat_txt.contains("Shrunk choices"),
        "expected Shrunk choices in native fuzz output:\n{}",
        nat_txt
    );
    assert!(
        nat_txt.contains("DST Timeline")
            && nat_txt.contains("[t=")
            && nat_txt.contains("node=1 STAGE")
            && nat_txt.contains("node=1 UNLOCK"),
        "expected structured DST event timeline in native fuzz output:\n{}",
        nat_txt
    );
    let nat_tape = extract_replay_tape(&nat_txt);

    // Deterministic native replay of shrunk tape
    let nat_replay_out = ws.bedrockc_no_racket(&[
        "test",
        "--mode",
        "native",
        "--replay",
        &nat_tape,
        "--trace",
        "--no-cache",
        native_rkt.to_str().unwrap(),
    ]);
    let nat_replay_txt = assert_fail(&nat_replay_out, "native replay deep lock");
    assert!(
        nat_replay_txt.contains("deep-protocol-bug")
            && nat_replay_txt.contains("[t=")
            && nat_replay_txt.contains("node=1 STAGE")
            && nat_replay_txt.contains("node=1 UNLOCK"),
        "expected exact deterministic replay with event timeline:\n{}",
        nat_replay_txt
    );

    // 2b. Interp: 3-stage protocol state machine + 8-bit/16-bit/8-bit comparison guards
    // Blind random probability: (1 / 256) * (1 / 65536) * (1 / 256) = 2^-32 (~2.3e-10) < 10^-9.
    let interp_rkt = ws.write(
        "deep_lock_interp.rkt",
        r#"#lang bedrock
(require bedrock/std/prop bedrock/std/dst)

(define-fn (check-protocol [t0 : u64] [t1 : u64] [t2 : u64]) -> bool
  (if (= t0 #x37)
      (begin
        (dst-state! 1 1)
        (dst-maximize! 10 1)
        (let-view ([(k kn) (slice-lit "STAGE")])
          (dst-event! 1000000 1 k kn 1 (zext i64 t0)))
        (if (= t1 #x1337)
            (begin
              (dst-state! 1 2)
              (dst-maximize! 10 2)
              (let-view ([(k kn) (slice-lit "STAGE")])
                (dst-event! 2000000 1 k kn 2 (zext i64 t1)))
              (if (= t2 #xCA)
                  (begin
                    (let-view ([(k kn) (slice-lit "UNLOCK")]
                               [(nm nlen) (slice-lit "deep-protocol-bug")])
                      (dst-event! 3000000 1 k kn 3 (zext i64 t2))
                      (dst-unreachable! nm nlen))
                    #t)
                  #t))
            #t))
      #t))

(define-dst (deep-protocol-lock-interp [t : (Mut Tape)])
  (let ([t0 (prop-range-u64 t 0 255)]
        [t1 (prop-range-u64 t 0 65535)]
        [t2 (prop-range-u64 t 0 255)])
    (check-protocol t0 t1 t2)))
"#,
    );

    let interp_fuzz_out = ws.bedrockc_no_racket(&[
        "test",
        "--mode",
        "interp",
        "--fuzz",
        "5s",
        "--seed",
        "1",
        "--trace",
        "--no-cache",
        interp_rkt.to_str().unwrap(),
    ]);
    let interp_txt = assert_fail(&interp_fuzz_out, "interp coverage-guided deep lock fuzz");
    assert!(
        interp_txt.contains("deep-protocol-bug")
            && interp_txt.contains("Shrunk choices")
            && interp_txt.contains("[t=")
            && interp_txt.contains("node=1 STAGE")
            && interp_txt.contains("node=1 UNLOCK"),
        "expected deep-protocol-bug + shrunk choices + event timeline in interp fuzz:\n{}",
        interp_txt
    );
    let interp_tape = extract_replay_tape(&interp_txt);

    // Deterministic interp replay of shrunk tape
    let interp_replay_out = ws.bedrockc_no_racket(&[
        "test",
        "--mode",
        "interp",
        "--replay",
        &interp_tape,
        "--trace",
        "--no-cache",
        interp_rkt.to_str().unwrap(),
    ]);
    let interp_replay_txt = assert_fail(&interp_replay_out, "interp replay deep lock");
    assert!(
        interp_replay_txt.contains("deep-protocol-bug")
            && interp_replay_txt.contains("[t=")
            && interp_replay_txt.contains("node=1 STAGE")
            && interp_replay_txt.contains("node=1 UNLOCK"),
        "expected exact deterministic interp replay with event timeline:\n{}",
        interp_replay_txt
    );
}

// ============================================================================
// 3. Antithesis-Style `dst-sometimes!` & `dst-reachable!` Vacuity Enforcement
// ============================================================================

#[test]
fn dst_antithesis_sometimes_reachable_vacuity_enforcement() {
    let ws = TestWorkspace::new("vacuity");

    // Test A: vacuous `dst-sometimes!` MUST fail campaign across --seeds 16
    let vac_sometimes = ws.write(
        "vac_sometimes.rkt",
        r#"#lang bedrock
(require bedrock/std/prop bedrock/std/dst)
(define-dst (vacuous-sometimes [t : (Mut Tape)])
  (let ([x (prop-range-u64 t 0 100)])
    (let-view ([(nm nlen) (slice-lit "never-hit-sometimes")])
      (dst-sometimes! (= x 999999999) nm nlen))
    #t))
"#,
    );
    assert_err_contains(
        &ws.bedrockc_no_racket(&[
            "test",
            "--mode",
            "native",
            "--seeds",
            "16",
            "--no-cache",
            vac_sometimes.to_str().unwrap(),
        ]),
        &["dst vacuity failure", "never-hit-sometimes"],
        "vacuous dst-sometimes! fails --seeds 16",
    );

    // Test B: vacuous `dst-expect-reachable!` MUST fail campaign on --seeds 16 AND --fuzz 30
    let vac_reachable = ws.write(
        "vac_reachable.rkt",
        r#"#lang bedrock
(require bedrock/std/prop bedrock/std/dst)
(define-dst (vacuous-reachable [t : (Mut Tape)])
  (let ([x (prop-range-u64 t 0 100)])
    (let-view ([(nm nlen) (slice-lit "unreached-recovery-branch")])
      (dst-expect-reachable! nm nlen)
      (when (= x 999999999)
        (dst-reachable! nm nlen)))
    #t))
"#,
    );
    assert_err_contains(
        &ws.bedrockc_no_racket(&[
            "test",
            "--mode",
            "native",
            "--seeds",
            "16",
            "--no-cache",
            vac_reachable.to_str().unwrap(),
        ]),
        &["dst vacuity failure", "unreached-recovery-branch"],
        "vacuous dst-expect-reachable! fails --seeds 16",
    );
    assert_err_contains(
        &ws.bedrockc_no_racket(&[
            "test",
            "--mode",
            "native",
            "--fuzz",
            "30",
            "--no-cache",
            vac_reachable.to_str().unwrap(),
        ]),
        &["dst vacuity failure", "unreached-recovery-branch"],
        "vacuous dst-expect-reachable! fails --fuzz 30",
    );

    // Test C: satisfied `dst-sometimes!` & `dst-reachable!` (true on some trials, NOT all)
    // PASSES in BOTH --mode native and --mode interp!
    let satisfied = ws.write(
        "satisfied_antithesis.rkt",
        r#"#lang bedrock
(require bedrock/std/prop bedrock/std/dst)
(define-dst (satisfied-sometimes-and-reachable [t : (Mut Tape)])
  (let ([x (prop-range-u64 t 0 3)])
    (let-view ([(nm1 n1) (slice-lit "saw-branch-two")]
               [(nm2 n2) (slice-lit "reached-branch-three")])
      (dst-sometimes! (= x 2) nm1 n1)
      (dst-expect-reachable! nm2 n2)
      (when (= x 3)
        (dst-reachable! nm2 n2)))
    #t))
"#,
    );
    let sat_out = assert_ok(
        &ws.bedrockc_no_racket(&[
            "test",
            "--mode",
            "both",
            "--seeds",
            "32",
            "--no-cache",
            satisfied.to_str().unwrap(),
        ]),
        "satisfied dst-sometimes! & dst-reachable! in native + interp",
    );
    assert!(
        sat_out.contains("[PASS] (interp) satisfied-sometimes-and-reachable")
            && sat_out.contains("[PASS] (native) satisfied-sometimes-and-reachable"),
        "expected both interp and native PASS:\n{}",
        sat_out
    );

    // Test D: single-trial `--replay` MUST NOT spuriously fail vacuity on a passing seed
    let replay_a = assert_ok(
        &ws.bedrockc_no_racket(&[
            "test",
            "--mode",
            "both",
            "--replay",
            "seed:0x1",
            "--no-cache",
            vac_sometimes.to_str().unwrap(),
        ]),
        "single-trial --replay skips vacuity for dst-sometimes!",
    );
    assert!(
        replay_a.contains("[PASS] (native) vacuous-sometimes")
            && replay_a.contains("[PASS] (interp) vacuous-sometimes"),
        "expected replay pass without vacuity failure:\n{}",
        replay_a
    );
    let replay_b = assert_ok(
        &ws.bedrockc_no_racket(&[
            "test",
            "--mode",
            "native",
            "--replay",
            "seed:0x1",
            "--no-cache",
            vac_reachable.to_str().unwrap(),
        ]),
        "single-trial --replay skips vacuity for dst-expect-reachable!",
    );
    assert!(
        replay_b.contains("[PASS] (native) vacuous-reachable"),
        "expected replay pass for vacuous-reachable:\n{}",
        replay_b
    );
}

// ============================================================================
// 4. Sim World (`SimNet`, `SimDisk`, `SimCluster`, `SwarmProfile`) & Oracles
//    under `--mode both` (Native + Interp) AND `--sanitize=address`
// ============================================================================

#[test]
fn dst_sim_world_and_oracles_native_interp_and_asan() {
    let ws = TestWorkspace::new("sim-world-oracles");

    let suite = ws.write(
        "sim_world_and_oracles.rkt",
        r#"#lang bedrock
(require bedrock/std/prop
         bedrock/std/dst
         bedrock/std/oracle
         bedrock/std/sys
         bedrock/std/vec
         bedrock/std/option)

;; 4a. SimNet: asymmetric partition, drop/dup/reorder, deliver-due!/deliver-next!, heal & convergence
(define-dst (sim-net-faults-and-convergence [t : (Mut Tape)])
  (var ([net : SimNet (sim-net-new 3 (sim-net-faults-clean))])
    ;; Asymmetric partition: 0 -> 1 blocked, 1 -> 0 open
    (sim-net-partition! net 0 1)
    (let ([blk-01 (sim-net-is-blocked? net 0 1)]
          [blk-10 (sim-net-is-blocked? net 1 0)])
      (let ([ok-01 (let-view ([(s n) (slice-lit "blocked")])
                     (sim-net-send-slice! net t 1000000 0 1 s n))]
            [ok-10 (let-view ([(s n) (slice-lit "reverse-ok")])
                     (sim-net-send-slice! net t 1000000 1 0 s n))])
        (let ([pdrop-after (sim-net-partition-drop-count net)]
              [deliv-10    (sim-net-deliver-due! net 10000000)]
              [rev-match
               (match (sim-net-pop-inbox! net 0)
                 [(None) #f]
                 [(Some pkt)
                  (and (= (sim-packet-from pkt) 1)
                       (= (sim-packet-to pkt) 0)
                       (= (sim-packet-payload-len pkt) 10)
                       (let-view ([(ps pn) (sim-packet-payload-slice pkt)])
                         (and (= pn 10) (= (slice-ref ps 0) (trunc u8 114)))))])])
          ;; Switch to harsh faults (drop/dup/reorder) and exercise deliver-next! & deliver-due!
          (sim-net-set-faults! net (SimNetFaults 25 35 40 1000000 20000000))
          (for-index ([i 12])
            (let ([src (rem i 3)]
                  [dst (rem (+ i 1) 3)]
                  [now (+ 20000000 (* i 1000000))])
              (let ([_s (let-view ([(s n) (slice-lit "msg")])
                          (sim-net-send-slice! net t now src dst s n))])
                (void))))
          ;; Drain some packets with deliver-next! and the rest with deliver-due!
          (var ([drained-next : u64 0])
            (loop ([k : u64 0]) #:invariant (<= k 4)
              (when (< k 4)
                (match (sim-net-deliver-next! net t 200000000)
                  [(None) (void)]
                  [(Some _p)
                   (set! drained-next (+ drained-next 1))
                   (recur (+ k 1))])))
            (let ([_rest (sim-net-deliver-due! net 500000000)])
              ;; Clear inboxes, heal all partitions, switch to clean faults, verify convergence 0 -> 1
              (for-index ([nd 3])
                (sim-net-drop-node-packets! net nd))
              (sim-net-heal-all! net)
              (sim-net-set-faults! net (sim-net-faults-clean))
              (let ([sent-healed (let-view ([(s n) (slice-lit "healed!")])
                                   (sim-net-send-slice! net t 600000000 0 1 s n))]
                    [next-ts (match (sim-net-next-delivery-ns net)
                               [(Some ts) ts]
                               [(None) 0])])
                (let ([deliv-healed (sim-net-deliver-due! net next-ts)]
                      [in-flight-end (sim-net-in-flight net)]
                      [inbox1-len (sim-net-inbox-len net 1)]
                      [healed-ok
                       (match (sim-net-pop-inbox! net 1)
                         [(None) #f]
                         [(Some pkt)
                          (and (= (sim-packet-from pkt) 0)
                               (= (sim-packet-to pkt) 1)
                               (= (sim-packet-payload-len pkt) 7)
                               (let-view ([(ps pn) (sim-packet-payload-slice pkt)])
                                 (and (= pn 7)
                                      (= (slice-ref ps 0) (trunc u8 104))
                                      (= (slice-ref ps 6) (trunc u8 33)))))])])
                  (let-view ([(nm nlen) (slice-lit "sim-net-invariants")])
                    (dst-always!
                      (and blk-01
                           (not blk-10)
                           (not ok-01)
                           ok-10
                           (= pdrop-after 1)
                           (= deliv-10 1)
                           rev-match
                           (not (sim-net-is-blocked? net 0 1))
                           sent-healed
                           (> next-ts 600000000)
                           (= deliv-healed 1)
                           (= in-flight-end 0)
                           (= inbox1-len 1)
                           healed-ok
                           (> (sim-net-sent-count net) 10)
                           (> (sim-net-delivered-count net) 1))
                      nm nlen)))))))))))

;; Helper exercising bedrock/std/sys Fs* effects against with-sim-disk-fs
(define-fn (exercise-fs-effects [tag : u8]) -> bool
  #:effects (FsOpen FsPwrite FsFsync FsSize FsPread FsTruncate FsClose)
  (let-view ([(pn plen) (slice-lit "data.bin")])
    (let ([fd (perform FsOpen pn plen)])
      (if (!= fd 1)
          #f
          (let ([wbuf : (Vec u8) (vec-repeat-u8 16 tag)]
                [rbuf : (Vec u8) (vec-repeat-u8 16 0)])
            (let ([wn  (let-view ([(ws wlen) (vec-slice wbuf)])
                         (perform FsPwrite fd ws wlen 0))]
                  [fs  (perform FsFsync fd)]
                  [sz1 (perform FsSize fd)]
                  [rn  (let-view ([(rs rlen) (vec-mut-slice rbuf)])
                         (perform FsPread fd rs rlen 0))]
                  [tr  (perform FsTruncate fd 8)]
                  [sz2 (perform FsSize fd)]
                  [cl  (perform FsClose fd)]
                  [bad (perform FsSize fd)])
              (let ([byte-ok (let-view ([(rs rlen) (vec-slice rbuf)])
                               (and (= rlen 16)
                                    (= (slice-ref rs 0) tag)
                                    (= (slice-ref rs 15) tag)))])
                (and (= wn 16)
                     (= fs 0)
                     (= sz1 16)
                     (= rn 16)
                     byte-ok
                     (= tr 0)
                     (= sz2 8)
                     (= cl 0)
                     (= bad -9)))))))))

;; 4b. SimDisk: durable vs volatile, fsync, 512B sector-torn crash, and with-sim-disk-fs
(define-dst (sim-disk-torn-crash-and-fs [t : (Mut Tape)])
  (let ([tag (prop-u8 t)])
    ;; Part 1: Guaranteed 512B sector-torn crash on un-fsynced 1536B write after 1024B durable prefix
    (var ([d : SimDisk (sim-disk-new (SimDiskFaults 0 0 100 0))])
      (let ([dur-buf   : (Vec u8) (vec-repeat-u8 1024 (trunc u8 #xAA))]
            [dirty-buf : (Vec u8) (vec-repeat-u8 1536 (trunc u8 #xBB))])
        (let ([w1 (let-view ([(s n) (vec-slice dur-buf)])
                    (sim-disk-pwrite-nofail! d s n 0))]
              [fs (sim-disk-fsync-nofail! d)])
          (let ([dur-sz-before (sim-disk-durable-size d)]
                [w2 (let-view ([(s n) (vec-slice dirty-buf)])
                      (sim-disk-pwrite-nofail! d s n 1024))])
            (let ([vol-sz-before (sim-disk-size d)]
                  [dirty-before  (sim-disk-dirty-count d)]
                  [lost          (sim-disk-crash! d t)])
              (let ([post-sz    (sim-disk-size d)]
                    [post-dur   (sim-disk-durable-size d)]
                    [post-dirty (sim-disk-dirty-count d)]
                    [torn-cnt   (sim-disk-torn-writes d)]
                    [readback   : (Vec u8) (vec-repeat-u8 2560 0)])
                (let ([rn (let-view ([(rs rlen) (vec-mut-slice readback)])
                            (sim-disk-pread d rs rlen 0))])
                  ;; Verify durable prefix [0..1024) == 0xAA and torn tail [1024..post-sz) == 0xBB
                  (var ([bytes-ok : bool #t])
                    (let-view ([(rs rlen) (vec-slice readback)])
                      (for-index ([i (min post-sz rlen)])
                        (let ([want (if (< i 1024) (trunc u8 #xAA) (trunc u8 #xBB))])
                          (when (!= (slice-ref rs i) want)
                            (set! bytes-ok #f)))))
                    ;; Part 2: Randomized crash with sim-disk-faults-clean (durable prefix ALWAYS survives)
                    (sim-disk-set-faults! d (sim-disk-faults-clean))
                    (let ([_w3 (let-view ([(s n) (vec-slice dirty-buf)])
                                 (sim-disk-pwrite! d t s n 1024))]
                          [_c2 (sim-disk-crash! d t)])
                      (let ([post-sz2 (sim-disk-size d)]
                            [chk-buf  : (Vec u8) (vec-repeat-u8 1024 0)])
                        (let ([rn2 (let-view ([(rs rlen) (vec-mut-slice chk-buf)])
                                     (sim-disk-pread d rs rlen 0))])
                          (var ([dur-intact2 : bool #t])
                            (let-view ([(rs rlen) (vec-slice chk-buf)])
                              (for-index ([i rlen])
                                (when (!= (slice-ref rs i) (trunc u8 #xAA))
                                  (set! dur-intact2 #f))))
                            ;; Part 3: with-sim-disk-fs handling bedrock/std/sys Fs* effects
                            (var ([d2 : SimDisk (sim-disk-new (sim-disk-faults-clean))])
                              (let ([fs-ok (with-sim-disk-fs d2 t
                                             (exercise-fs-effects tag))])
                                (let-view ([(nm nlen) (slice-lit "sim-disk-crash-invariants")])
                                  (dst-always!
                                    (and (= w1 1024)
                                         (= fs 0)
                                         (= dur-sz-before 1024)
                                         (= w2 1536)
                                         (= vol-sz-before 2560)
                                         (= dirty-before 1)
                                         (= lost 1)
                                         (= torn-cnt 1)
                                         (= post-dirty 0)
                                         (= post-sz post-dur)
                                         (> post-sz 1024)
                                         (< post-sz 2560)
                                         (= (rem post-sz 512) 0)
                                         (= rn (zext i64 post-sz))
                                         bytes-ok
                                         (>= post-sz2 1024)
                                         (= rn2 1024)
                                         dur-intact2
                                         fs-ok
                                         (= (sim-disk-crashes d) 2))
                                    nm nlen))))))))))))))))))

;; 4c. SimCluster: 3-node crash/restart/generation + per-node clock skew + SwarmProfile
(define-dst (sim-cluster-and-swarm [t : (Mut Tape)])
  (let* ([sp   (swarm-from-tape t)]
         [all  (swarm-all-enabled)]
         [m0   (swarm-from-mask (shl (zext u64 1) SWARM_BIT_CRASH))]
         [_sm  (dst-swarm-mask)])
    (var ([c : SimCluster (sim-cluster-from-swarm 3 sp t)])
      ;; Explicit per-node clock skew check (positive, negative, zero)
      (sim-cluster-set-clock-skew! c 0 5000000)
      (sim-cluster-set-clock-skew! c 1 -3000000)
      (sim-cluster-set-clock-skew! c 2 0)
      (let ([clamped-1 (sim-cluster-node-now-ns c 1)]
            [t1        (sim-cluster-advance-ns! c 10000000)])
        (let ([n0-t (sim-cluster-node-now-ns c 0)]
              [n1-t (sim-cluster-node-now-ns c 1)]
              [n2-t (sim-cluster-node-now-ns c 2)])
          ;; Write durable bytes on node 1's disk, then crash & restart node 1
          (let ([w-ok (sim-cluster-with-disk-mut #:types (bool) c 1
                        (lambda ([d : (Mut SimDisk)])
                          (let ([b : (Vec u8) (vec-repeat-u8 64 (trunc u8 #x55))])
                            (let ([wn (let-view ([(s n) (vec-slice b)])
                                        (sim-disk-pwrite-nofail! d s n 0))]
                                  [fs (sim-disk-fsync-nofail! d)])
                              (and (= wn 64) (= fs 0)))))
                        #f)])
            (sim-cluster-crash-node! c t 1)
            (let ([alive-after-crash (sim-cluster-is-alive? c 1)]
                  [gen-before-restart (sim-cluster-generation c 1)]
                  [gen1 (sim-cluster-restart-node! c 1)])
              (let ([alive-after-restart (sim-cluster-is-alive? c 1)]
                    [dur-after-restart
                     (sim-cluster-with-disk #:types (u64) c 1
                       (lambda ([d : (Ref SimDisk)])
                         (sim-disk-durable-size d))
                       0)])
                ;; Isolate & crash node 2, then heal-all!
                (let-view #:mut ([net (sim-cluster-net-mut-view c)])
                  (sim-net-isolate! net 2))
                (sim-cluster-crash-node! c t 2)
                (sim-cluster-heal-all! c)
                (let ([n2-alive (sim-cluster-is-alive? c 2)]
                      [n2-gen   (sim-cluster-generation c 2)]
                      [n2-unblk (let-view ([net (sim-cluster-net-view c)])
                                  (not (sim-net-is-blocked? net 0 2)))])
                  (let-view ([(nm nlen) (slice-lit "sim-cluster-invariants")])
                    (dst-always!
                      (and (swarm-bit? all SWARM_BIT_DROP)
                           (swarm-bit? m0 SWARM_BIT_CRASH)
                           (not (swarm-bit? m0 SWARM_BIT_DROP))
                           (= (sim-cluster-node-count c) 3)
                           (= clamped-1 0)
                           (= t1 10000000)
                           (= n0-t 15000000)
                           (= n1-t 7000000)
                           (= n2-t 10000000)
                           w-ok
                           (not alive-after-crash)
                           (= gen-before-restart 0)
                           (= gen1 1)
                           (= (sim-cluster-generation c 1) 1)
                           alive-after-restart
                           (= dur-after-restart 64)
                           n2-alive
                           (= n2-gen 1)
                           n2-unblk
                           (= (sim-cluster-crash-count c) 2)
                           (= (sim-cluster-restart-count c) 2))
                      nm nlen)))))))))))

;; 4d. Oracle: LinHistory (linearizable, stale read, indeterminate crash op)
;;             & SerHistory (valid transfers, write skew, RYW mismatch)
(define-dst (oracle-lin-and-ser [t : (Mut Tape)])
  (let ([v1 (zext i64 (prop-range-u64 t 1 50))]
        [v2 (zext i64 (prop-range-u64 t 51 100))])
    ;; --- LinHistory 1: valid concurrent KV (write, overlapping read, CAS, delete) ---
    (var ([h-ok : LinHistory (lin-history-new)])
      (lin-record-write! h-ok 0 7 v1 1 5)
      (lin-record-read!  h-ok 1 7 #t v1 2 6)
      (lin-record-cas!   h-ok 2 7 v1 v2 #t 6 9)
      (lin-record-read!  h-ok 0 7 #t v2 10 12)
      (lin-record-delete! h-ok 1 7 13 15)
      (lin-record-read!  h-ok 2 7 #f 0 16 18)
      (let ([r-ok (lin-check-kv h-ok 10000)])

        ;; --- LinHistory 2: stale read violation ---
        (var ([h-bad : LinHistory (lin-history-new)])
          (lin-record-write! h-bad 0 9 10 1 2)
          (lin-record-write! h-bad 0 9 42 3 4)
          (lin-record-read!  h-bad 1 9 #t 10 5 6)
          (let ([r-bad (lin-check-kv h-bad 10000)])

            ;; --- LinHistory 3: indeterminate crash op (consistent vs stale-after-observation) ---
            (var ([h-indet-ok : LinHistory (lin-history-with-default 10)])
              (lin-record-indeterminate! h-indet-ok 0 LIN_OP_WRITE 5 99 0 1)
              (lin-record-read! h-indet-ok 1 5 #t 99 2 4)
              (let ([r-indet-ok (lin-check-kv h-indet-ok 10000)])
                (var ([h-indet-bad : LinHistory (lin-history-with-default 10)])
                  (lin-record-indeterminate! h-indet-bad 0 LIN_OP_WRITE 5 99 0 1)
                  (lin-record-read! h-indet-bad 1 5 #t 99 2 4)
                  ;; Once 99 was observed by return_t=4, a later read at invoke_t=5 seeing 10 is illegal!
                  (lin-record-read! h-indet-bad 2 5 #t 10 5 6)
                  (let ([r-indet-bad (lin-check-kv h-indet-bad 10000)])

                    ;; --- SerHistory 1: valid concurrent transfers + final-state verification ---
                    (var ([s-ok : SerHistory (ser-history-new 0)])
                      (ser-set-initial! s-ok 1 100)
                      (ser-set-initial! s-ok 2 100)
                      (let ([t0 (ser-tx-begin! s-ok 1)]
                            [t1 (ser-tx-begin! s-ok 2)])
                        ;; Serial order t0 then t1 (valid since intervals [1,5] and [2,6] overlap)
                        (ser-tx-read! s-ok t0 1 100)
                        (ser-tx-read! s-ok t0 2 100)
                        (ser-tx-write! s-ok t0 1 70)
                        (ser-tx-write! s-ok t0 2 130)
                        (ser-tx-commit! s-ok t0 5)
                        (ser-tx-read! s-ok t1 1 70)
                        (ser-tx-read! s-ok t1 2 130)
                        (ser-tx-write! s-ok t1 1 90)
                        (ser-tx-write! s-ok t1 2 110)
                        (ser-tx-commit! s-ok t1 6)
                        ;; Include an aborted tx to confirm aborts don't corrupt state
                        (let ([t2 (ser-tx-begin! s-ok 3)])
                          (ser-tx-write! s-ok t2 1 999)
                          (ser-tx-abort! s-ok t2)))
                      (var ([good-final : (Vec SerKv) (vec-new #:types (SerKv))]
                            [bad-final  : (Vec SerKv) (vec-new #:types (SerKv))])
                        (vec-push! good-final (SerKv 1 90))
                        (vec-push! good-final (SerKv 2 110))
                        (vec-push! bad-final  (SerKv 1 90))
                        (vec-push! bad-final  (SerKv 2 999))
                        (let ([sr-ok        (ser-check-strict s-ok 10000)]
                              [sr-final-ok  (ser-check-strict-final s-ok good-final 10000)]
                              [sr-final-bad (ser-check-strict-final s-ok bad-final 10000)])

                          ;; --- SerHistory 2: classic snapshot-isolation write skew -> SER_VIOLATION ---
                          (var ([s-skew : SerHistory (ser-history-new 0)])
                            (ser-set-initial! s-skew 1 100)
                            (ser-set-initial! s-skew 2 100)
                            (let ([ta (ser-tx-begin! s-skew 1)]
                                  [tb (ser-tx-begin! s-skew 1)])
                              (ser-tx-read! s-skew ta 1 100)
                              (ser-tx-read! s-skew ta 2 100)
                              (ser-tx-write! s-skew ta 1 0)
                              (ser-tx-commit! s-skew ta 4)
                              (ser-tx-read! s-skew tb 1 100)
                              (ser-tx-read! s-skew tb 2 100)
                              (ser-tx-write! s-skew tb 2 0)
                              (ser-tx-commit! s-skew tb 5))
                            (let ([sr-skew (ser-check-strict s-skew 10000)])

                              ;; --- SerHistory 3: RYW violation -> SER_RYW_VIOLATION ---
                              (var ([s-ryw : SerHistory (ser-history-new 0)])
                                (ser-set-initial! s-ryw 1 10)
                                (let ([tc (ser-tx-begin! s-ryw 1)])
                                  (ser-tx-write! s-ryw tc 1 50)
                                  (ser-tx-read! s-ryw tc 1 10)
                                  (ser-tx-commit! s-ryw tc 2))
                                (let ([sr-ryw (ser-check-strict s-ryw 10000)])
                                  (let-view ([(nm nlen) (slice-lit "oracle-invariants")])
                                    (dst-always!
                                      (and (= (field r-ok status) LIN_OK)
                                           (= (field r-bad status) LIN_VIOLATION)
                                           (= (field r-bad failed-key) 9)
                                           (= (field r-indet-ok status) LIN_OK)
                                           (= (field r-indet-bad status) LIN_VIOLATION)
                                           (= (field r-indet-bad failed-key) 5)
                                           (= (field sr-ok status) SER_OK)
                                           (= (field sr-ok committed-txns) 2)
                                           (= (field sr-ok aborted-txns) 1)
                                           (= (field sr-final-ok status) SER_OK)
                                           (= (field sr-final-bad status) SER_VIOLATION)
                                           (= (field sr-skew status) SER_VIOLATION)
                                           (= (field sr-ryw status) SER_RYW_VIOLATION))
                                      nm nlen)))))))))))))))))))
"#,
    );

    // Run under --mode both (native + interp) with --seeds 16
    let both_out = assert_ok(
        &ws.bedrockc_no_racket(&[
            "test",
            "--mode",
            "both",
            "--seeds",
            "16",
            "--no-cache",
            suite.to_str().unwrap(),
        ]),
        "sim world & oracles (--mode both --seeds 16)",
    );
    for tname in [
        "sim-net-faults-and-convergence",
        "sim-disk-torn-crash-and-fs",
        "sim-cluster-and-swarm",
        "oracle-lin-and-ser",
    ] {
        assert!(
            both_out.contains(&format!("[PASS] (interp) {}", tname)),
            "missing interp PASS for {}:\n{}",
            tname,
            both_out
        );
        assert!(
            both_out.contains(&format!("[PASS] (native) {}", tname)),
            "missing native PASS for {}:\n{}",
            tname,
            both_out
        );
    }

    // Run under --mode native --sanitize=address --seeds 16 (zero ASan errors / leaks)
    let asan_out = assert_ok(
        &ws.bedrockc_no_racket(&[
            "test",
            "--mode",
            "native",
            "--sanitize=address",
            "--seeds",
            "16",
            "--no-cache",
            suite.to_str().unwrap(),
        ]),
        "sim world & oracles (--mode native --sanitize=address --seeds 16)",
    );
    assert!(
        asan_out.contains("4 passed, 0 failed"),
        "expected 4 passed, 0 failed under ASan:\n{}",
        asan_out
    );
}

// ============================================================================
// 5. Persistent `--corpus-dir` & Parallel `-j` / `--fuzz-jobs` Workers
// ============================================================================

#[test]
fn dst_corpus_dir_persistence_and_parallel_fuzz_jobs() {
    let ws = TestWorkspace::new("corpus-parallel");
    let corpus_dir1 = ws.dir.join("corpus1");
    let corpus_dir2 = ws.dir.join("corpus2");

    // 5a. Coverage-rich passing test -> populates --corpus-dir with .tape files and prints stats
    let cov_rich = ws.write(
        "cov_rich.rkt",
        r#"#lang bedrock
(require bedrock/std/prop bedrock/std/dst)
(define-dst (cov-rich-fsm [t : (Mut Tape)])
  (let ([a (prop-range-u64 t 0 15)]
        [b (prop-range-u64 t 0 15)])
    (dst-state! 1 a)
    (dst-maximize! 1 (+ a b))
    (cond
      [(< a 4)  (dst-state! 2 b)]
      [(< a 8)  (dst-state! 3 (bitxor a b))]
      [(< a 12) (dst-state! 4 (+ a b))]
      [else     (dst-state! 5 (* a b))])
    #t))
"#,
    );

    let pass1 = assert_ok(
        &ws.bedrockc_no_racket(&[
            "test",
            "--mode",
            "native",
            "--fuzz",
            "200",
            "--corpus-dir",
            corpus_dir1.to_str().unwrap(),
            "--verbose",
            "--no-cache",
            cov_rich.to_str().unwrap(),
        ]),
        "cold --corpus-dir fuzz run",
    );
    assert!(
        pass1.contains("Coverage: edges="),
        "expected Coverage: edges= stats on cold fuzz run:\n{}",
        pass1
    );
    let saved1 = list_tape_files(&corpus_dir1);
    assert!(
        !saved1.is_empty(),
        "expected saved .tape corpus files in {}, found none",
        corpus_dir1.display()
    );

    // 5b. Warm re-run loads existing corpus cleanly and passes
    let pass2 = assert_ok(
        &ws.bedrockc_no_racket(&[
            "test",
            "--mode",
            "native",
            "--fuzz",
            "100",
            "--corpus-dir",
            corpus_dir1.to_str().unwrap(),
            "--verbose",
            "--no-cache",
            cov_rich.to_str().unwrap(),
        ]),
        "warm --corpus-dir fuzz re-run",
    );
    assert!(
        pass2.contains("[PASS] (native) cov-rich-fsm") && pass2.contains("Coverage: edges="),
        "expected clean warm corpus pass with coverage stats:\n{}",
        pass2
    );

    // 5c. Parallel 2-worker fuzzing (`-j 2`) finds multi-stage bug, shrinks, writes regression .tape,
    //     and `--replay tape:<HEX>` reproduces cleanly
    let parallel_bug = ws.write(
        "parallel_bug.rkt",
        r#"#lang bedrock
(require bedrock/std/prop bedrock/std/dst)
(define-dst (parallel-lock-bug [t : (Mut Tape)])
  (let ([a (prop-u32 t)]
        [b (prop-u32 t)])
    (if (= a (trunc u32 #x12345678))
        (begin
          (dst-state! 1 1)
          (if (= b (trunc u32 #xCAFEBABE))
              (let-view ([(nm nlen) (slice-lit "parallel-worker-bug")])
                (dst-always! #f nm nlen))
              #t))
        #t)))
"#,
    );

    let pfail_out = ws.bedrockc_no_racket(&[
        "test",
        "--mode",
        "native",
        "--fuzz",
        "5s",
        "-j",
        "2",
        "--corpus-dir",
        corpus_dir2.to_str().unwrap(),
        "--seed",
        "7",
        "--no-cache",
        parallel_bug.to_str().unwrap(),
    ]);
    let pfail_txt = assert_fail(&pfail_out, "parallel -j 2 bug finding");
    assert!(
        pfail_txt.contains("parallel-worker-bug") && pfail_txt.contains("Shrunk choices"),
        "expected parallel-worker-bug and Shrunk choices:\n{}",
        pfail_txt
    );
    let saved2 = list_tape_files(&corpus_dir2);
    assert!(
        saved2.iter().any(|n| n.contains("_fail_")),
        "expected regression _fail_*.tape in {}, got: {:?}",
        corpus_dir2.display(),
        saved2
    );
    let replay_tok = extract_replay_tape(&pfail_txt);
    let preplay_out = ws.bedrockc_no_racket(&[
        "test",
        "--mode",
        "native",
        "--replay",
        &replay_tok,
        "--no-cache",
        parallel_bug.to_str().unwrap(),
    ]);
    let preplay_txt = assert_fail(&preplay_out, "replay parallel shrunk tape");
    assert!(
        preplay_txt.contains("parallel-worker-bug"),
        "expected exact bug reproduction on replay:\n{}",
        preplay_txt
    );

    // 5d. Parallel 2-worker fuzzing (`--fuzz-jobs 2`) with `dst-sometimes!` merges vacuity & stats
    let parallel_pass = ws.write(
        "parallel_sometimes.rkt",
        r#"#lang bedrock
(require bedrock/std/prop bedrock/std/dst)
(define-dst (parallel-merged-vacuity [t : (Mut Tape)])
  (let ([x (prop-range-u64 t 0 7)])
    (let-view ([(nm1 n1) (slice-lit "hit-three")]
               [(nm2 n2) (slice-lit "reach-five")])
      (dst-sometimes! (= x 3) nm1 n1)
      (dst-expect-reachable! nm2 n2)
      (when (= x 5)
        (dst-reachable! nm2 n2)))
    #t))
"#,
    );
    let merged_out = assert_ok(
        &ws.bedrockc_no_racket(&[
            "test",
            "--mode",
            "native",
            "--fuzz",
            "100",
            "--fuzz-jobs",
            "2",
            "--no-cache",
            parallel_pass.to_str().unwrap(),
        ]),
        "parallel --fuzz-jobs 2 merged vacuity & stats",
    );
    assert!(
        merged_out.contains("[PASS] (native) parallel-merged-vacuity")
            && merged_out.contains("Coverage: edges=")
            && merged_out.contains("sometimes=2/2")
            && merged_out.contains("(workers=2)"),
        "expected merged multi-worker vacuity & stats:\n{}",
        merged_out
    );
}
