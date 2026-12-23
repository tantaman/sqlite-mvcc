use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn make_tmp_dir(label: &str) -> PathBuf {
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "bedrock-tooling-test-{}-{}-{}",
        label,
        std::process::id(),
        seq
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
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

fn run_bedrockc(args: &[&str]) -> Output {
    let bin = env!("CARGO_BIN_EXE_bedrockc");
    Command::new(bin)
        .args(args)
        .output()
        .expect("run bedrockc")
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .to_path_buf()
}

fn assert_ok(out: &Output, label: &str) {
    if !out.status.success() {
        panic!(
            "{} failed (status {:?}):\n--- stdout ---\n{}\n--- stderr ---\n{}",
            label,
            out.status.code(),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

fn frame_lsp(json_body: &str) -> Vec<u8> {
    format!("Content-Length: {}\r\n\r\n{}", json_body.len(), json_body).into_bytes()
}

fn read_lsp_frame<R: BufRead>(reader: &mut R) -> Option<String> {
    let mut content_len: Option<usize> = None;
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).expect("read header line");
        if n == 0 {
            return None;
        }
        let t = line.trim_end_matches(['\r', '\n']);
        if t.is_empty() {
            break;
        }
        if let Some((k, v)) = t.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_len = Some(v.trim().parse().expect("valid Content-Length"));
            }
        }
    }
    let len = content_len.expect("Content-Length header");
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).expect("read LSP body");
    Some(String::from_utf8(buf).expect("UTF-8 LSP body"))
}

fn path_to_uri(p: &Path) -> String {
    let canon = fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    format!("file://{}", canon.to_string_lossy().replace('\\', "/"))
}

// ============================================================================
// 1. Global `--json` diagnostics & check/test envelopes
// ============================================================================

#[test]
fn global_json_flag_on_check_and_test_and_errors() {
    let dir = make_tmp_dir("json-diag");

    // 1. Clean check --json
    let good = write_file(
        &dir,
        "good.rkt",
        r#"#lang bedrock
(provide inc)
(define-fn (inc [x : u64]) -> u64
  #:requires (< x 100)
  #:ensures (= result (+ x 1))
  (+ x 1))
(define-test inc-works (= (inc 41) 42))
"#,
    );
    let out = run_bedrockc(&["check", "--no-cache", "--json", good.to_str().unwrap()]);
    assert_ok(&out, "check --json good");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("\"ok\":true"), "stdout: {}", stdout);
    assert!(stdout.contains("\"modules\":1"), "stdout: {}", stdout);
    assert!(stdout.contains("\"obligations\":{"), "stdout: {}", stdout);
    assert!(stdout.contains("\"diagnostics\":[]"), "stdout: {}", stdout);

    // 2. Clean test --mode interp --json
    let out_t = run_bedrockc(&[
        "test",
        "--no-cache",
        "--mode",
        "interp",
        "--json",
        good.to_str().unwrap(),
    ]);
    assert_ok(&out_t, "test --json good");
    let stdout_t = String::from_utf8_lossy(&out_t.stdout);
    assert!(stdout_t.contains("\"ok\":true"), "stdout: {}", stdout_t);
    assert!(stdout_t.contains("\"passed\":1"), "stdout: {}", stdout_t);

    // 3. Elaborate type error with --json
    let bad_ty = write_file(
        &dir,
        "bad_ty.rkt",
        r#"#lang bedrock
(define-fn (f [x : u64]) -> u64 (+ x #t))
"#,
    );
    let out_e = run_bedrockc(&["check", "--no-cache", "--json", bad_ty.to_str().unwrap()]);
    assert!(!out_e.status.success(), "bad_ty should exit 1");
    let stdout_e = String::from_utf8_lossy(&out_e.stdout);
    assert!(stdout_e.contains("\"ok\":false"), "stdout: {}", stdout_e);
    assert!(stdout_e.contains("\"pass\":\"elaborate\""), "stdout: {}", stdout_e);
    assert!(stdout_e.contains("\"line\":2"), "stdout: {}", stdout_e);

    // 4. SMT refutation error with --json (goal + counterexample + facts)
    let bad_smt = write_file(
        &dir,
        "bad_smt.rkt",
        r#"#lang bedrock
(define-fn (bad-bounds [x : u64]) -> u64
  #:requires (< x 10)
  (assert (< x 5))
  x)
"#,
    );
    let out_s = run_bedrockc(&["check", "--no-cache", "--json", bad_smt.to_str().unwrap()]);
    assert!(!out_s.status.success(), "bad_smt should exit 1");
    let stdout_s = String::from_utf8_lossy(&out_s.stdout);
    assert!(stdout_s.contains("\"ok\":false"), "stdout: {}", stdout_s);
    assert!(stdout_s.contains("\"pass\":\"smt\""), "stdout: {}", stdout_s);
    assert!(stdout_s.contains("\"goal\":"), "stdout: {}", stdout_s);
    assert!(stdout_s.contains("\"counterexample\":"), "stdout: {}", stdout_s);

    // 5. Effect error with --json (hint from fix:)
    let bad_eff = write_file(
        &dir,
        "bad_eff.rkt",
        r#"#lang bedrock
(define-effect Boom #:abort)
(define-fn (oops) -> Unit (perform Boom))
"#,
    );
    let out_ef = run_bedrockc(&["check", "--no-cache", "--json", bad_eff.to_str().unwrap()]);
    assert!(!out_ef.status.success(), "bad_eff should exit 1");
    let stdout_ef = String::from_utf8_lossy(&out_ef.stdout);
    assert!(stdout_ef.contains("\"ok\":false"), "stdout: {}", stdout_ef);
    assert!(stdout_ef.contains("\"pass\":\"effects\""), "stdout: {}", stdout_ef);
    assert!(stdout_ef.contains("\"hint\":"), "stdout: {}", stdout_ef);

    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// 2. `bedrockc fmt` CLI tests
// ============================================================================

#[test]
fn fmt_check_in_place_stdout_width_and_dir() {
    let dir = make_tmp_dir("fmt");
    let messy = r#"#lang bedrock



;; Top comment
(define-const   MASK : u64   #xFF) ; hex mask

#| outer #| inner |# comment |#
(define-fn (compute [a : u64] [b : u64]) -> u64
#:requires (< a 100)
#:ensures (>= result a)
#;(dead-form 1 2)
(let ([ch #\newline] [x (+ a 1)])
(if (> b 0) (+ x b) x)))
"#;
    let file = write_file(&dir, "sub/messy.rkt", messy);

    // --check fails without mutating disk
    let chk1 = run_bedrockc(&["fmt", "--check", file.to_str().unwrap()]);
    assert!(!chk1.status.success(), "--check should exit 1 on messy file");
    assert_eq!(fs::read_to_string(&file).unwrap(), messy, "--check must not modify disk");

    // --stdout prints formatted output without mutating disk
    let stdo = run_bedrockc(&["fmt", "--stdout", "--width", "80", file.to_str().unwrap()]);
    assert_ok(&stdo, "fmt --stdout");
    let formatted_out = String::from_utf8_lossy(&stdo.stdout);
    assert!(formatted_out.contains("#xFF"));
    assert!(formatted_out.contains("#\\newline"));
    assert!(formatted_out.contains(";; Top comment"));
    assert!(formatted_out.contains("; hex mask"));
    assert!(formatted_out.contains("#| outer #| inner |# comment |#"));
    assert!(formatted_out.contains("#;(dead-form 1 2)"));
    assert!(!formatted_out.contains("\n\n\n"));
    assert_eq!(fs::read_to_string(&file).unwrap(), messy, "--stdout must not modify disk");

    // In-place directory format
    let fmt_dir = run_bedrockc(&["fmt", dir.to_str().unwrap()]);
    assert_ok(&fmt_dir, "fmt dir");

    // Now --check succeeds!
    let chk2 = run_bedrockc(&["fmt", "--check", dir.to_str().unwrap()]);
    assert_ok(&chk2, "fmt --check after format");

    // And formatting a second time produces identical bytes (idempotence)
    let pass1 = fs::read_to_string(&file).unwrap();
    let fmt_again = run_bedrockc(&["fmt", "--stdout", file.to_str().unwrap()]);
    assert_ok(&fmt_again, "fmt second pass");
    assert_eq!(String::from_utf8_lossy(&fmt_again.stdout), pass1);

    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// 3. `bedrockc show` CLI tests
// ============================================================================

#[test]
fn show_overview_fn_struct_union_layout_proofs_calls() {
    let dir = make_tmp_dir("show");
    let file = write_file(
        &dir,
        "demo.rkt",
        r#"#lang bedrock
(provide Header Msg check-hdr)

(define-effect BadHdr #:abort)

(define-struct Header #:layout c
  #:invariant (<= len 1024)
  [tag : u8]
  [len : u32]
  [seq : u64])

(define-union Msg
  (Empty)
  (Data [hdr : Header] [code : u32]))

(define-fn (helper [x : u32]) -> u32
  #:inline always
  #:requires (< x 1000)
  #:ensures (= result (+ x 1))
  (+ x 1))

(define-fn (check-hdr [h : (Ref Header)]) -> u32
  #:effects (BadHdr)
  (if (< (field h len) 500)
      (helper (field h len))
      (perform BadHdr)))
"#,
    );

    // 1. Overview (no symbol)
    let ov = run_bedrockc(&["show", "--no-cache", file.to_str().unwrap()]);
    assert_ok(&ov, "show overview");
    let ov_s = String::from_utf8_lossy(&ov.stdout);
    assert!(ov_s.contains("Header"), "overview: {}", ov_s);
    assert!(ov_s.contains("Msg"), "overview: {}", ov_s);
    assert!(ov_s.contains("check-hdr"), "overview: {}", ov_s);
    assert!(ov_s.contains("BadHdr"), "overview: {}", ov_s);

    // 2. Single function with --proofs --calls --json
    let fn_j = run_bedrockc(&[
        "show",
        "--no-cache",
        file.to_str().unwrap(),
        "check-hdr",
        "--proofs",
        "--calls",
        "--json",
    ]);
    assert_ok(&fn_j, "show check-hdr --json");
    let fn_s = String::from_utf8_lossy(&fn_j.stdout);
    assert!(fn_s.contains("\"ok\": true"), "fn json: {}", fn_s);
    assert!(fn_s.contains("\"BadHdr\""), "fn json: {}", fn_s);
    assert!(fn_s.contains("\"helper\""), "expected callee helper: {}", fn_s);
    assert!(fn_s.contains("\"proofs\""), "fn json: {}", fn_s);

    // 3. Struct with --layout --json (tag@0 u8, len@4 u32, seq@8 u64 => size 16, align 8!)
    let st_j = run_bedrockc(&[
        "show",
        "--no-cache",
        file.to_str().unwrap(),
        "Header",
        "--layout",
        "--json",
    ]);
    assert_ok(&st_j, "show Header --layout --json");
    let st_s = String::from_utf8_lossy(&st_j.stdout);
    assert!(st_s.contains("\"size\": 16"), "struct layout: {}", st_s);
    assert!(st_s.contains("\"align\": 8"), "struct layout: {}", st_s);
    assert!(st_s.contains("\"offset\": 4"), "len offset 4: {}", st_s);
    assert!(st_s.contains("\"offset\": 8"), "seq offset 8: {}", st_s);
    assert!(st_s.contains("(<= len 1024)"), "invariant: {}", st_s);

    // 4. Union with --layout --json
    let un_j = run_bedrockc(&[
        "show",
        "--no-cache",
        file.to_str().unwrap(),
        "Msg",
        "--layout",
        "--json",
    ]);
    assert_ok(&un_j, "show Msg --layout --json");
    let un_s = String::from_utf8_lossy(&un_j.stdout);
    assert!(un_s.contains("\"kind\": \"union\""), "union json: {}", un_s);
    assert!(un_s.contains("\"tag_size\": 1"), "union json: {}", un_s);
    assert!(un_s.contains("\"Empty\""), "union json: {}", un_s);
    assert!(un_s.contains("\"Data\""), "union json: {}", un_s);

    // 5. Missing symbol with --json exits 1 with clean error envelope
    let miss = run_bedrockc(&[
        "show",
        "--no-cache",
        file.to_str().unwrap(),
        "does-not-exist",
        "--json",
    ]);
    assert!(!miss.status.success());
    let miss_s = String::from_utf8_lossy(&miss.stdout);
    assert!(miss_s.contains("\"ok\":false"), "missing json: {}", miss_s);

    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// 4. `bedrockc map` CLI tests (workspace & file modes)
// ============================================================================

#[test]
fn map_workspace_and_file_modes() {
    // 1. Workspace directory mode on real repo
    let root = repo_root();
    let ws = run_bedrockc(&[
        "map",
        root.to_str().unwrap(),
        "--deps",
        "--unsafe",
        "--json",
    ]);
    assert_ok(&ws, "map repo --json");
    let ws_s = String::from_utf8_lossy(&ws.stdout);
    assert!(ws_s.contains("\"mode\": \"workspace\""), "ws json: {}", ws_s);
    assert!(ws_s.contains("\"bedrock/std\""), "ws json: {}", ws_s);

    // 2. File mode on multi-module program
    let dir = make_tmp_dir("map-file");
    write_file(
        &dir,
        "lib.rkt",
        r#"#lang bedrock
(provide lib-eff lib-fn)
(define-effect lib-eff #:abort)
(define-fn (lib-fn [x : u64]) -> u64
  #:effects (lib-eff)
  (if (= x 0) (perform lib-eff) x))
"#,
    );
    let entry = write_file(
        &dir,
        "app.rkt",
        r#"#lang bedrock
(require "lib.rkt")
(export-c (app_run [x : u64]) -> u64
  (handle (lib-fn x)
    [(lib-eff) 0]))
"#,
    );
    let fm = run_bedrockc(&[
        "map",
        entry.to_str().unwrap(),
        "--deps",
        "--symbols",
        "--json",
    ]);
    assert_ok(&fm, "map file --json");
    let fm_s = String::from_utf8_lossy(&fm.stdout);
    assert!(fm_s.contains("\"mode\": \"file\""), "file map: {}", fm_s);
    assert!(fm_s.contains("\"module_count\": 2"), "file map: {}", fm_s);
    assert!(fm_s.contains("\"lib-eff\""), "file map: {}", fm_s);
    assert!(fm_s.contains("\"app_run\""), "file map: {}", fm_s);

    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// 5. `bedrockc lint` CLI tests (all rules + --deny-warnings + --json + dir)
// ============================================================================

#[test]
fn lint_catches_all_rules_and_honors_deny_warnings() {
    let dir = make_tmp_dir("lint");
    write_file(
        &dir,
        "unused_dep.rkt",
        r#"#lang bedrock
(provide dep-fn)
(define-fn (dep-fn) -> u64 7)
"#,
    );

    // Build a function with >= 25 branches to trigger high-complexity
    let mut big_body = String::from("x");
    for i in 0..26 {
        big_body = format!("(if (= x {}) {} {})", i, i, big_body);
    }
    let src = format!(
        r#"#lang bedrock
(require "unused_dep.rkt")
(require bedrock/unsafe)
(provide entry-fn)

(define-effect UnusedEff #:abort)
(define-const DEAD_C : u64 42)
(define-const LIVE_C : u64 10)

(define-fn (dead-helper [a : u64]) -> u64 (+ a 1))

(define-fn (complex-fn [x : u64]) -> u64
  {})

(define-fn (entry-fn [used : u64] [unused_arg : u64] [_ok_ignored : u64]) -> u64
  #:effects (UnusedEff)
  (let ([unused_local 1]
        [_ignored_local 2])
    (unsafe
      (+ (+ (complex-fn used) LIVE_C) 0))))
"#,
        big_body
    );
    let file = write_file(&dir, "target.rkt", &src);

    // Default exit 0 even with warnings
    let out = run_bedrockc(&["lint", "--no-cache", "--json", file.to_str().unwrap()]);
    assert_ok(&out, "lint default exit 0");
    let s = String::from_utf8_lossy(&out.stdout);
    for rule in [
        "unused-binding",
        "dead-fn",
        "dead-const",
        "unnecessary-unsafe",
        "unused-require",
        "redundant-effect",
        "high-complexity",
    ] {
        assert!(
            s.contains(&format!("\"code\": \"{}\"", rule)),
            "expected lint rule `{}` in output:\n{}",
            rule,
            s
        );
    }
    assert!(!s.contains("LIVE_C"), "LIVE_C should not be flagged as dead: {}", s);
    assert!(!s.contains("_ok_ignored"), "should ignore _-prefixed param: {}", s);
    assert!(!s.contains("_ignored_local"), "should ignore _-prefixed local: {}", s);

    // --deny-warnings exits 1!
    let deny = run_bedrockc(&[
        "lint",
        "--no-cache",
        "--deny-warnings",
        "--json",
        file.to_str().unwrap(),
    ]);
    assert!(!deny.status.success(), "--deny-warnings must exit 1");
    let deny_s = String::from_utf8_lossy(&deny.stdout);
    assert!(deny_s.contains("\"ok\": false"), "deny json: {}", deny_s);

    // Trapped obligation lint via --unknown=trap + tiny --rlimit on nonlinear BV arithmetic
    let trap_file = write_file(
        &dir,
        "trap_mod.rkt",
        r#"#lang bedrock
(provide maybe-trap)
(define-fn (maybe-trap [x : u64] [y : u64]) -> u64
  #:requires (and (< x 1000000) (< y 1000000))
  (assert (= (* (+ x 1) (+ y 1)) (+ (+ (* x y) x) (+ y 1))))
  x)
"#,
    );
    let trap_out = run_bedrockc(&[
        "lint",
        "--no-cache",
        "--unknown=trap",
        "--rlimit",
        "1",
        "--json",
        trap_file.to_str().unwrap(),
    ]);
    assert_ok(&trap_out, "lint trapped default exit 0");
    let trap_s = String::from_utf8_lossy(&trap_out.stdout);
    assert!(
        trap_s.contains("\"code\": \"trapped-obligation\""),
        "expected trapped-obligation warning:\n{}",
        trap_s
    );

    // Directory mode lint on a clean subdir
    let clean_dir = dir.join("clean_sub");
    write_file(
        &clean_dir,
        "ok.rkt",
        r#"#lang bedrock
(provide ok-fn)
(define-fn (ok-fn [x : u64]) -> u64
  #:requires (< x 100)
  (+ x 1))
"#,
    );
    let dir_out = run_bedrockc(&[
        "lint",
        "--no-cache",
        "--deny-warnings",
        "--json",
        clean_dir.to_str().unwrap(),
    ]);
    assert_ok(&dir_out, "lint clean dir --deny-warnings");
    let dir_s = String::from_utf8_lossy(&dir_out.stdout);
    assert!(dir_s.contains("\"warnings\": 0"), "clean dir lint: {}", dir_s);

    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// 6. Real stdio `bedrockc lsp` JSON-RPC 2.0 integration test
// ============================================================================

#[test]
fn lsp_stdio_full_jsonrpc_session() {
    let dir = make_tmp_dir("lsp-stdio");
    let lib_path = write_file(
        &dir,
        "helper.rkt",
        r#"#lang bedrock
(provide Vec2 vec2-sum)

(define-struct Vec2 #:layout c
  [x : u64]
  [y : u64])

(define-fn (vec2-sum [v : (Ref Vec2)]) -> u64
  #:requires (< (field v x) 1000)
  #:requires (< (field v y) 1000)
  (+ (field v x) (field v y)))
"#,
    );
    let main_src = r#"#lang bedrock
(require "helper.rkt")
(provide compute)

(define-fn (compute [a : u64]) -> u64
  #:requires (< a 500)
  (let ([v (Vec2 a 10)])
    (vec2-sum v)))
"#;
    let main_path = write_file(&dir, "main.rkt", main_src);
    let main_uri = path_to_uri(&main_path);
    let lib_uri = path_to_uri(&lib_path);

    let bin = env!("CARGO_BIN_EXE_bedrockc");
    let mut child = Command::new(bin)
        .arg("lsp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn bedrockc lsp");

    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());

    // 1. initialize
    let init_req = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#;
    stdin.write_all(&frame_lsp(init_req)).unwrap();
    stdin.flush().unwrap();
    let init_resp = read_lsp_frame(&mut stdout).expect("initialize response");
    assert!(init_resp.contains("\"id\":1"), "init: {}", init_resp);
    assert!(init_resp.contains("\"hoverProvider\":true"), "init: {}", init_resp);
    assert!(init_resp.contains("\"definitionProvider\":true"), "init: {}", init_resp);
    assert!(init_resp.contains("\"documentSymbolProvider\":true"), "init: {}", init_resp);

    // 2. initialized + didOpen
    stdin
        .write_all(&frame_lsp(
            r#"{"jsonrpc":"2.0","method":"initialized","params":{}}"#,
        ))
        .unwrap();
    let escaped_main = main_src
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n");
    let open_msg = format!(
        r#"{{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{{"textDocument":{{"uri":"{}","languageId":"bedrock","version":1,"text":"{}"}}}}}}"#,
        main_uri, escaped_main
    );
    stdin.write_all(&frame_lsp(&open_msg)).unwrap();
    stdin.flush().unwrap();

    let pub1 = read_lsp_frame(&mut stdout).expect("publishDiagnostics 1");
    assert!(pub1.contains("textDocument/publishDiagnostics"), "pub1: {}", pub1);
    assert!(pub1.contains("\"diagnostics\":[]"), "clean file should publish []: {}", pub1);

    // 3. hover on `vec2-sum` at line 7 (0-based), col 6
    let hover_req = format!(
        r#"{{"jsonrpc":"2.0","id":2,"method":"textDocument/hover","params":{{"textDocument":{{"uri":"{}"}},"position":{{"line":7,"character":6}}}}}}"#,
        main_uri
    );
    stdin.write_all(&frame_lsp(&hover_req)).unwrap();
    stdin.flush().unwrap();
    let hover_resp = read_lsp_frame(&mut stdout).expect("hover response");
    assert!(hover_resp.contains("\"id\":2"), "hover: {}", hover_resp);
    assert!(hover_resp.contains("vec2-sum"), "hover: {}", hover_resp);
    assert!(hover_resp.contains("Requires"), "hover should include contracts: {}", hover_resp);

    // 4. go-to-definition on `vec2-sum` -> jumps across files to helper.rkt!
    let def_req = format!(
        r#"{{"jsonrpc":"2.0","id":3,"method":"textDocument/definition","params":{{"textDocument":{{"uri":"{}"}},"position":{{"line":7,"character":6}}}}}}"#,
        main_uri
    );
    stdin.write_all(&frame_lsp(&def_req)).unwrap();
    stdin.flush().unwrap();
    let def_resp = read_lsp_frame(&mut stdout).expect("definition response");
    assert!(def_resp.contains("\"id\":3"), "def: {}", def_resp);
    assert!(
        def_resp.contains(&lib_uri),
        "expected cross-file definition pointing to {}:\n{}",
        lib_uri,
        def_resp
    );

    // 5. documentSymbol on main.rkt
    let sym_req = format!(
        r#"{{"jsonrpc":"2.0","id":4,"method":"textDocument/documentSymbol","params":{{"textDocument":{{"uri":"{}"}}}}}}"#,
        main_uri
    );
    stdin.write_all(&frame_lsp(&sym_req)).unwrap();
    stdin.flush().unwrap();
    let sym_resp = read_lsp_frame(&mut stdout).expect("documentSymbol response");
    assert!(sym_resp.contains("\"id\":4"), "sym: {}", sym_resp);
    assert!(sym_resp.contains("\"name\":\"compute\""), "sym: {}", sym_resp);

    // 6. didChange introducing an error -> publishes error diagnostic, while hover STILL works from cache!
    let broken_src = "#lang bedrock\\n(require \\\"helper.rkt\\\")\\n(define-fn (compute [a : u64]) -> u64\\n  (+ a #t))\\n";
    let chg_msg = format!(
        r#"{{"jsonrpc":"2.0","method":"textDocument/didChange","params":{{"textDocument":{{"uri":"{}","version":2}},"contentChanges":[{{"text":"{}"}}]}}}}"#,
        main_uri, broken_src
    );
    stdin.write_all(&frame_lsp(&chg_msg)).unwrap();
    stdin.flush().unwrap();
    let pub2 = read_lsp_frame(&mut stdout).expect("publishDiagnostics 2");
    assert!(pub2.contains("textDocument/publishDiagnostics"), "pub2: {}", pub2);
    assert!(pub2.contains("\"severity\":1"), "expected severity 1 error: {}", pub2);

    // Verify cached hover on `compute` (line 2, col 14) STILL works even while buffer has error!
    let hover2_req = format!(
        r#"{{"jsonrpc":"2.0","id":5,"method":"textDocument/hover","params":{{"textDocument":{{"uri":"{}"}},"position":{{"line":2,"character":14}}}}}}"#,
        main_uri
    );
    stdin.write_all(&frame_lsp(&hover2_req)).unwrap();
    stdin.flush().unwrap();
    let hover2_resp = read_lsp_frame(&mut stdout).expect("hover2 response");
    assert!(hover2_resp.contains("compute"), "cached hover should still work: {}", hover2_resp);

    // 7. shutdown + exit
    stdin
        .write_all(&frame_lsp(
            r#"{"jsonrpc":"2.0","id":6,"method":"shutdown"}"#,
        ))
        .unwrap();
    stdin.flush().unwrap();
    let shut_resp = read_lsp_frame(&mut stdout).expect("shutdown response");
    assert!(shut_resp.contains("\"id\":6"), "shutdown: {}", shut_resp);
    assert!(shut_resp.contains("\"result\":null"), "shutdown: {}", shut_resp);

    stdin
        .write_all(&frame_lsp(r#"{"jsonrpc":"2.0","method":"exit"}"#))
        .unwrap();
    stdin.flush().unwrap();
    drop(stdin);

    let status = child.wait().expect("wait lsp exit");
    assert!(status.success(), "bedrockc lsp exited with {:?}", status);

    let _ = fs::remove_dir_all(&dir);
}
