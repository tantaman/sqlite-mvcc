//! Integration tests for SQLite allocation-budget (`#:max-allocs` / `#:max-bytes`)
//! regression tests and deterministic shrinking property tests (`bedrock/std/prop`).
//!
//! Covers:
//!   1. Full native run (`--mode native --seeds 30 --no-cache`) of `tests/sqlite-budgets-props.rkt`,
//!      exercising real SQLite varints, CRC32, binary records, order-preserving key codec,
//!      collations, SIMD text/UTF-8, RFC 8259 JSON validation, Kahan-Neumaier SUM,
//!      MVCC `LogIndex`, and Counted CoW B+Tree invariants.
//!   2. Active budget enforcement: deliberately violated `#:max-allocs 0` (`log-index-set!`) and
//!      `#:max-bytes 16` (`sql-result-zeros 32`) on real SQLite allocating functions are caught
//!      with exact `ALLOC_FAIL` diagnostics (running with ZERO Racket).
//!   3. Deterministic shrinking of a real SQLite allocation-budget breach: inserting `n` distinct
//!      keys into `sqlite/format/log-index` under `#:max-allocs 1` shrinks to the exact table-growth
//!      threshold `n = 12` (`11 * 3 >= 16 * 2`) with ZERO Racket.

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("compiler crate lives directly under repo root")
        .to_path_buf()
}

fn clean_bedrockc_cmd() -> Command {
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
    cmd
}

struct TempSqliteWorkspace {
    dir: PathBuf,
}

impl TempSqliteWorkspace {
    fn new(label: &str) -> Self {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "bedrock-sqlite-budgets-{}-{}-{}",
            label,
            std::process::id(),
            seq
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp workspace");
        let dir = fs::canonicalize(dir).expect("canonical temp workspace");
        let root = repo_root();
        std::os::unix::fs::symlink(root.join("bedrock"), dir.join("bedrock"))
            .expect("symlink bedrock");
        std::os::unix::fs::symlink(root.join("sqlite"), dir.join("sqlite"))
            .expect("symlink sqlite");
        Self { dir }
    }

    fn write(&self, rel: &str, content: &str) -> PathBuf {
        let p = self.dir.join(rel);
        if let Some(par) = p.parent() {
            fs::create_dir_all(par).expect("mkdir parent");
        }
        fs::write(&p, content).expect("write temp test file");
        p
    }

    fn bedrockc_no_racket(&self, args: &[&str]) -> Output {
        let mut cmd = clean_bedrockc_cmd();
        cmd.args(args)
            .current_dir(&self.dir)
            .env("RACKET", "/nonexistent/racket-must-not-be-invoked");
        cmd.output().expect("run bedrockc")
    }
}

impl Drop for TempSqliteWorkspace {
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

#[test]
fn sqlite_budgets_and_props_suite_passes_native() {
    let mut cmd = clean_bedrockc_cmd();
    let out = cmd
        .args([
            "test",
            "--mode",
            "native",
            "--seeds",
            "30",
            "--no-cache",
            "tests/sqlite-budgets-props.rkt",
        ])
        .current_dir(repo_root())
        .output()
        .expect("run bedrockc test on tests/sqlite-budgets-props.rkt");

    assert!(
        out.status.success(),
        "tests/sqlite-budgets-props.rkt failed (status {:?}):\n{}",
        out.status.code(),
        combined_output(&out)
    );

    let stdout = String::from_utf8_lossy(&out.stdout);
    let expected_tests = [
        "sqlite-zero-alloc-varint-and-crc32",
        "sqlite-zero-alloc-key-codec-and-cmp",
        "sqlite-zero-alloc-text-and-json-valid",
        "sqlite-zero-alloc-leaf-search-and-aggregate",
        "sqlite-bounded-record-encode-decode",
        "sqlite-bounded-log-index-single-table",
        "sqlite-bounded-btree-put-and-zero-copy-lookup",
        "prop-sqlite-varint-roundtrip-zero-alloc",
        "prop-sqlite-key-codec-num-order-zero-alloc",
        "prop-sqlite-collation-and-key-prefix",
        "prop-sqlite-record-roundtrip",
        "prop-sqlite-btree-model-equivalence",
        "prop-sqlite-log-index-undo-model",
    ];
    for name in expected_tests {
        let needle = format!("[PASS] (native) {}", name);
        assert!(
            stdout.contains(&needle),
            "missing `{}` in output:\n{}",
            needle,
            stdout
        );
    }
    assert!(
        stdout.contains("Tests: 13 passed, 0 failed (13 defined)"),
        "unexpected test summary:\n{}",
        stdout
    );
}

#[test]
fn sqlite_violated_budgets_are_actively_enforced_zero_racket() {
    let ws = TempSqliteWorkspace::new("violation");
    let f = ws.write(
        "sqlite_budget_fail.rkt",
        r#"#lang bedrock
(require sqlite/format/log-index
         sqlite/common/sql-cell)

;; `log-index-set!` grows the empty directory to 16 slots (1 alloc, 256 bytes).
(define-test sqlite-log-index-alloc-violation #:max-allocs 0 #:max-bytes 0
  (let ([idx (log-index-new)])
    (let ([prev (log-index-set! idx 7 0 #t (lambda ([_p : u64]) #f))])
      (= prev -1))))

;; `(sql-result-zeros 32)` allocates a 33-byte NUL-terminated buffer (1 alloc, 33 bytes).
(define-test sqlite-cell-bytes-violation #:max-allocs 1 #:max-bytes 16
  (let ([cell (sql-result-zeros 32)])
    (= (field cell tag) 4)))
"#,
    );
    let fp = f.to_str().unwrap();

    let alloc_out = ws.bedrockc_no_racket(&[
        "test",
        "--mode",
        "native",
        "--no-cache",
        "--filter",
        "sqlite-log-index-alloc-violation",
        fp,
    ]);
    assert!(
        !alloc_out.status.success(),
        "expected #:max-allocs 0 violation to fail:\n{}",
        combined_output(&alloc_out)
    );
    let alloc_text = combined_output(&alloc_out);
    assert!(
        alloc_text.contains("ALLOC_FAIL (got 1 allocs, limit 0)"),
        "expected exact alloc budget diagnostic, got:\n{}",
        alloc_text
    );

    let bytes_out = ws.bedrockc_no_racket(&[
        "test",
        "--mode",
        "native",
        "--no-cache",
        "--filter",
        "sqlite-cell-bytes-violation",
        fp,
    ]);
    assert!(
        !bytes_out.status.success(),
        "expected #:max-bytes 16 violation to fail:\n{}",
        combined_output(&bytes_out)
    );
    let bytes_text = combined_output(&bytes_out);
    assert!(
        bytes_text.contains("ALLOC_FAIL (got 33 bytes, limit 16)"),
        "expected exact byte budget diagnostic, got:\n{}",
        bytes_text
    );
}

#[test]
fn sqlite_prop_shrinks_log_index_growth_budget_breach_zero_racket() {
    let ws = TempSqliteWorkspace::new("shrink");
    let f = ws.write(
        "sqlite_log_index_shrink.rkt",
        r#"#lang bedrock
(require bedrock/std/prop
         sqlite/format/log-index)

;; Initial LogIndex capacity is 16; `grow!` triggers when `count * 3 >= cap * 2`,
;; i.e., on the 12th distinct insertion (when `count == 11`, 33 >= 32).
(define-test (prop-log-index-single-alloc-limit [t : (Mut Tape)]) #:max-allocs 1
  (let ([n   (prop-range-u64 t 0 20)]
        [idx (log-index-new)])
    (loop ([i : u64 0]) #:invariant (<= i n)
      (when (< i n)
        (let ([_prev (log-index-set! idx i i #t (lambda ([_p : u64]) #f))])
          (recur (+ i 1)))))
    #t))
"#,
    );
    let fp = f.to_str().unwrap();

    let out = ws.bedrockc_no_racket(&[
        "test",
        "--mode",
        "native",
        "--no-cache",
        "--seeds",
        "60",
        "--seed",
        "42",
        fp,
    ]);
    assert!(
        !out.status.success(),
        "expected LogIndex growth past 11 entries to breach #:max-allocs 1:\n{}",
        combined_output(&out)
    );
    let text = combined_output(&out);
    assert!(
        text.contains("ALLOC_FAIL (got 2 allocs, limit 1)"),
        "expected exact 2-alloc breach diagnostic, got:\n{}",
        text
    );
    assert!(
        text.contains("Shrunk choices (1): [12]"),
        "expected deterministic shrink to exact LogIndex growth threshold [12], got:\n{}",
        text
    );
}
