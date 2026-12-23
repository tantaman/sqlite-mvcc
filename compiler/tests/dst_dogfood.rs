//! Permanent integration tests for Layer 4b DST dogfooding on real core Bedrock systems:
//!   1. `tests/dst-raft.rkt`: Real 3-node & 5-node `raft/consensus.rkt` (`RaftNode`)
//!      clusters driven over `SimCluster` + `SimNet` + per-node crash-consistent
//!      `SimDisk` (dual-slot CRC32 `vote.meta` + crash-safe `raft.wal` recovery)
//!      under Groce `SwarmProfile` fault regimes.
//!   2. `tests/dst-mvcc.rkt`: Real production CoW B+Tree (`sqlite/storage/btree`) +
//!      secondary KB+Tree (`sqlite/storage/kbtree`) + `LogIndex` MVCC/SSI engine
//!      verified with `bedrock/std/oracle`'s `SerHistory` (`ser-check-strict-final`)
//!      AND real 4 KiB CRC32 Dual-Meta CoW (`sqlite/format/cow-format` +
//!      `btree-flush-dirty`) power-loss recovery over `with-sim-disk-fs` (`SimDisk`)
//!      verified with Wing-Gong `LinHistory` (`lin-check-kv`).

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static CACHE_SEQ: AtomicU64 = AtomicU64::new(0);

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("compiler crate lives directly under repo root")
        .to_path_buf()
}

struct IsolatedCacheDir {
    dir: PathBuf,
}

impl IsolatedCacheDir {
    fn new(label: &str) -> Self {
        let seq = CACHE_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "bedrock-dst-dogfood-{}-{}-{}",
            label,
            std::process::id(),
            seq
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create isolated build cache dir");
        Self { dir }
    }
}

impl Drop for IsolatedCacheDir {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }
}

fn run_bedrockc_no_racket(args: &[&str], cache_dir: &IsolatedCacheDir) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_bedrockc"));
    for var in [
        "BEDROCK_PROOF_CACHE_DIR",
        "BEDROCK_BUILD_CACHE_DIR",
        "BEDROCK_PROOF_DB",
        "BEDROCK_RLIMIT",
        "BEDROCK_UNKNOWN_MODE",
    ] {
        cmd.env_remove(var);
    }
    cmd.args(args)
        .current_dir(repo_root())
        .env("RACKET", "/nonexistent/racket-must-not-be-invoked")
        .env("BEDROCK_BUILD_CACHE_DIR", &cache_dir.dir)
        .output()
        .expect("run bedrockc")
}

fn combined_output(out: &Output) -> String {
    format!(
        "--- stdout ---\n{}\n--- stderr ---\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

fn parse_cov_metric(line: &str, key: &str) -> Option<u64> {
    let needle = format!("{}=", key);
    let idx = line.find(&needle)?;
    let rest = &line[idx + needle.len()..];
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse::<u64>().ok()
}

fn assert_nonzero_fuzz_coverage(stdout: &str, test_name: &str, expected_sometimes: &str) {
    let pass_marker = format!("[PASS] (native) {}", test_name);
    assert!(
        stdout.contains(&pass_marker),
        "missing `{}` in fuzz output:\n{}",
        pass_marker,
        stdout
    );

    let lines: Vec<&str> = stdout.lines().collect();
    let pos = lines
        .iter()
        .position(|l| l.contains(&pass_marker))
        .expect("pass marker line present");
    let cov_line = lines
        .get(pos + 1)
        .copied()
        .unwrap_or_default();
    assert!(
        cov_line.contains("Coverage:"),
        "expected Coverage line after `{}`:\n{}",
        test_name,
        stdout
    );

    let edges = parse_cov_metric(cov_line, "edges").unwrap_or(0);
    let states = parse_cov_metric(cov_line, "states").unwrap_or(0);
    let execs = parse_cov_metric(cov_line, "execs").unwrap_or(0);
    assert!(
        edges > 0 && states > 0 && execs > 0,
        "expected non-zero coverage for `{}` (got edges={}, states={}, execs={}):\n{}",
        test_name,
        edges,
        states,
        execs,
        stdout
    );
    let some_needle = format!("sometimes={}", expected_sometimes);
    assert!(
        cov_line.contains(&some_needle),
        "expected `{}` in coverage line for `{}`:\n{}",
        some_needle,
        test_name,
        cov_line
    );
}

#[test]
fn raft_dst_suite_native_seeds_and_coverage_fuzz() {
    let cache = IsolatedCacheDir::new("raft");

    // 1. Check with zero Racket
    let chk = run_bedrockc_no_racket(&["check", "tests/dst-raft.rkt"], &cache);
    assert!(
        chk.status.success(),
        "bedrockc check tests/dst-raft.rkt failed:\n{}",
        combined_output(&chk)
    );

    // 2. Audit: 0 `unsafe` in `tests/dst-raft.rkt` (and `raft/consensus.rkt` / `raft/codec.rkt`)
    let aud = run_bedrockc_no_racket(&["audit", "tests/dst-raft.rkt"], &cache);
    assert!(
        aud.status.success(),
        "bedrockc audit tests/dst-raft.rkt failed:\n{}",
        combined_output(&aud)
    );
    let aud_stdout = String::from_utf8_lossy(&aud.stdout);
    assert!(
        !aud_stdout.contains("dst-raft.rkt"),
        "tests/dst-raft.rkt must have 0 unsafe usage:\n{}",
        aud_stdout
    );

    // 3. Deterministic native seed run (24 seeds, all `sometimes` hit)
    let seeds_cache = IsolatedCacheDir::new("raft-seeds");
    let seeds_out = run_bedrockc_no_racket(
        &[
            "test",
            "--mode",
            "native",
            "--seeds",
            "24",
            "--verbose",
            "tests/dst-raft.rkt",
        ],
        &seeds_cache,
    );
    assert!(
        seeds_out.status.success(),
        "Raft DST 24-seed run failed:\n{}",
        combined_output(&seeds_out)
    );
    let seeds_stdout = String::from_utf8_lossy(&seeds_out.stdout);
    assert!(
        seeds_stdout.contains("[PASS] (native) dst-raft-3node-faults-and-recovery")
            && seeds_stdout.contains("[PASS] (native) dst-raft-5node-asymmetric-partitions")
            && seeds_stdout.contains("sometimes=4/4")
            && seeds_stdout.contains("Tests: 2 passed, 0 failed (2 defined)"),
        "unexpected Raft DST seed run output:\n{}",
        seeds_stdout
    );

    // 4. Coverage-guided native fuzzing (2s per DST test)
    let fuzz_out = run_bedrockc_no_racket(
        &[
            "test",
            "--mode",
            "native",
            "--fuzz",
            "2s",
            "--verbose",
            "tests/dst-raft.rkt",
        ],
        &cache,
    );
    assert!(
        fuzz_out.status.success(),
        "Raft DST 2s coverage fuzz failed:\n{}",
        combined_output(&fuzz_out)
    );
    let fuzz_stdout = String::from_utf8_lossy(&fuzz_out.stdout);
    assert_nonzero_fuzz_coverage(&fuzz_stdout, "dst-raft-3node-faults-and-recovery", "4/4");
    assert_nonzero_fuzz_coverage(&fuzz_stdout, "dst-raft-5node-asymmetric-partitions", "4/4");
}

#[test]
fn mvcc_and_simdisk_dst_suite_native_asan_and_coverage_fuzz() {
    let cache = IsolatedCacheDir::new("mvcc");

    // 1. Check with zero Racket
    let chk = run_bedrockc_no_racket(&["check", "tests/dst-mvcc.rkt"], &cache);
    assert!(
        chk.status.success(),
        "bedrockc check tests/dst-mvcc.rkt failed:\n{}",
        combined_output(&chk)
    );

    // 2. Audit: 0 `unsafe` in `tests/dst-mvcc.rkt`
    let aud = run_bedrockc_no_racket(&["audit", "tests/dst-mvcc.rkt"], &cache);
    assert!(
        aud.status.success(),
        "bedrockc audit tests/dst-mvcc.rkt failed:\n{}",
        combined_output(&aud)
    );
    let aud_stdout = String::from_utf8_lossy(&aud.stdout);
    assert!(
        !aud_stdout.contains("dst-mvcc.rkt"),
        "tests/dst-mvcc.rkt must have 0 unsafe usage:\n{}",
        aud_stdout
    );

    // 3. Deterministic native seed run (32 seeds, all `sometimes` hit)
    let seeds_cache = IsolatedCacheDir::new("mvcc-seeds");
    let seeds_out = run_bedrockc_no_racket(
        &[
            "test",
            "--mode",
            "native",
            "--seeds",
            "32",
            "--verbose",
            "tests/dst-mvcc.rkt",
        ],
        &seeds_cache,
    );
    assert!(
        seeds_out.status.success(),
        "MVCC & SimDisk DST 32-seed run failed:\n{}",
        combined_output(&seeds_out)
    );
    let seeds_stdout = String::from_utf8_lossy(&seeds_out.stdout);
    assert!(
        seeds_stdout.contains("[PASS] (native) dst-mvcc-ssi-strict-serializability")
            && seeds_stdout.contains("[PASS] (native) dst-cow-simdisk-power-loss-recovery")
            && seeds_stdout.contains("sometimes=5/5")
            && seeds_stdout.contains("sometimes=4/4")
            && seeds_stdout.contains("Tests: 2 passed, 0 failed (2 defined)"),
        "unexpected MVCC & SimDisk DST seed run output:\n{}",
        seeds_stdout
    );

    // 4. AddressSanitizer run (8 seeds, 0 ASan leaks/errors)
    let asan_cache = IsolatedCacheDir::new("mvcc-asan");
    let asan_out = run_bedrockc_no_racket(
        &[
            "test",
            "--mode",
            "native",
            "--sanitize=address",
            "--seeds",
            "8",
            "tests/dst-mvcc.rkt",
        ],
        &asan_cache,
    );
    assert!(
        asan_out.status.success(),
        "MVCC & SimDisk DST ASan run failed:\n{}",
        combined_output(&asan_out)
    );
    let asan_stdout = String::from_utf8_lossy(&asan_out.stdout);
    assert!(
        asan_stdout.contains("[PASS] (native) dst-mvcc-ssi-strict-serializability")
            && asan_stdout.contains("[PASS] (native) dst-cow-simdisk-power-loss-recovery")
            && asan_stdout.contains("Tests: 2 passed, 0 failed (2 defined)"),
        "unexpected ASan output:\n{}",
        asan_stdout
    );

    // 5. Coverage-guided native fuzzing (2s per DST test)
    let fuzz_out = run_bedrockc_no_racket(
        &[
            "test",
            "--mode",
            "native",
            "--fuzz",
            "2s",
            "--verbose",
            "tests/dst-mvcc.rkt",
        ],
        &cache,
    );
    assert!(
        fuzz_out.status.success(),
        "MVCC & SimDisk DST 2s coverage fuzz failed:\n{}",
        combined_output(&fuzz_out)
    );
    let fuzz_stdout = String::from_utf8_lossy(&fuzz_out.stdout);
    assert_nonzero_fuzz_coverage(&fuzz_stdout, "dst-mvcc-ssi-strict-serializability", "5/5");
    assert_nonzero_fuzz_coverage(&fuzz_stdout, "dst-cow-simdisk-power-loss-recovery", "4/4");
}
