//! Comprehensive end-to-end + soundness test suite for Wave B2:
//!   - Priority 3a: Signature-local borrow returns (`#:from`), `(Ref U)`, `(Mut U)`,
//!     `(Option (Ref/Mut U))` with 8-byte null-pointer niche optimization,
//!     `(Result (Ref U) E)`, `(Ref (Slice U k))`, and Racket reference model parity.
//!   - Priority 3c: `#:linear` structs & defining-module `(destruct-struct ...)`,
//!     strict linearity across exits, branches, overwrites, `#:abort`, and `defer`.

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

fn make_tmp_workspace(label: &str) -> PathBuf {
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "bedrock-borrows-linear-{}-{}-{}",
        label,
        std::process::id(),
        seq
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp workspace");
    let dir = fs::canonicalize(dir).expect("canonical temp workspace");
    let bedrock = repo_root().join("bedrock");
    std::os::unix::fs::symlink(&bedrock, dir.join("bedrock")).expect("symlink bedrock");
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

fn run_bedrockc(cwd: &Path, args: &[&str]) -> Output {
    let bin = env!("CARGO_BIN_EXE_bedrockc");
    Command::new(bin)
        .args(args)
        .current_dir(cwd)
        .env("RACKET", "/nonexistent/racket-must-not-be-invoked")
        .output()
        .expect("run bedrockc")
}

fn assert_ok(out: &Output, label: &str) {
    if !out.status.success() {
        panic!(
            "{} failed (status {:?}):\n--- stdout ---\n{}\n--- stderr ---\n{}",
            label,
            out.status.code(),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
    }
}

fn assert_check_fails(ws: &Path, fname: &str, src: &str, expected_substr: &str, label: &str) {
    let p = write_file(ws, fname, src);
    let out = run_bedrockc(ws, &["check", "--no-cache", p.to_str().unwrap()]);
    if out.status.success() {
        panic!(
            "[{}] unexpectedly succeeded (expected error containing {:?})\nstdout:\n{}\nstderr:\n{}",
            label,
            expected_substr,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
    }
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    assert!(
        !combined.contains("bedrock [parse]")
            && !combined.contains("unterminated")
            && !combined.contains("unknown function")
            && !combined.contains("unknown variable")
            && !combined.contains("unknown type"),
        "[{}] failed with a parse/name-resolution error instead of semantic check:\n{}",
        label,
        combined
    );
    assert!(
        combined.to_lowercase().contains(&expected_substr.to_lowercase()),
        "[{}] error did not contain {:?}:\n{}",
        label,
        expected_substr,
        combined
    );
}

fn assert_parse_fails(ws: &Path, fname: &str, src: &str, expected_substr: &str, label: &str) {
    let p = write_file(ws, fname, src);
    let out = run_bedrockc(ws, &["check", "--no-cache", p.to_str().unwrap()]);
    if out.status.success() {
        panic!(
            "[{}] unexpectedly succeeded (expected parse error containing {:?})",
            label, expected_substr
        );
    }
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    assert!(
        combined.to_lowercase().contains(&expected_substr.to_lowercase()),
        "[{}] parse error did not contain {:?}:\n{}",
        label,
        expected_substr,
        combined
    );
}

fn run_racket_model_fn(ws: &Path, file: &Path, fn_name: &str) -> Option<String> {
    let racket = ["racket", "/opt/homebrew/bin/racket", "/usr/local/bin/racket"]
        .into_iter()
        .find(|cand| {
            Command::new(cand)
                .arg("--version")
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false)
        })?;
    let expr = format!(
        "(displayln ((dynamic-require (string->path {:?}) '{})))",
        file.to_str().unwrap(),
        fn_name
    );
    let out = Command::new(racket)
        .args(["-S", repo_root().to_str().unwrap(), "-e", &expr])
        .current_dir(ws)
        .env("BEDROCKC_BIN", env!("CARGO_BIN_EXE_bedrockc"))
        .output()
        .expect("run racket model");
    assert_ok(&out, &format!("racket model {}", fn_name));
    Some(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

// ============================================================================
// Part 1: Borrow Returns (`#:from`) — Positive Tests (interp + native + LLVM + model)
// ============================================================================

#[test]
fn borrow_returns_positive_interp_native_llvm_and_model() {
    let ws = make_tmp_workspace("borrow-pos");

    let mod_p = write_file(
        &ws,
        "borrows_pos.rkt",
        r#"#lang bedrock
(require bedrock/unsafe)
(provide run-all-borrows)

(define-struct Point [x : u64] [y : u64])
(define-struct Holder [b : (Box Point)])

(define-union Option #:forall (T)
  (None)
  (Some [val : T]))

(define-union Result #:forall (T E)
  (Ok [val : T])
  (Err [err : E]))

(define-static GLOBAL_VAL : AtomicU64 777)

;; 1. Single-param elision: -> (Ref u64) & -> (Mut u64)
(define-fn (id-ref [x : (Ref u64)]) -> (Ref u64)
  x)

(define-fn (id-mut [x : (Mut u64)]) -> (Mut u64)
  x)

;; 2. Struct field borrow returns (Ref and Mut) + Mut->Ref reborrow
(define-fn (point-x-ref [p : (Ref Point)]) -> (Ref u64)
  (field p x))

(define-fn (point-y-mut [p : (Mut Point)]) -> (Mut u64)
  (field p y))

(define-fn (reborrow-x [p : (Mut Point)]) -> (Ref u64)
  (field p x))

;; 3. Explicit #:from with 2 borrowed params (and partial #:from)
(define-fn (pick-ref [first? : bool] [a : (Ref u64)] [b : (Ref u64)]) -> (Ref u64)
  #:from (a b)
  (if first? a b))

(define-fn (always-first-mut [a : (Mut Point)] [b : (Ref Point)]) -> (Mut u64)
  #:from (a)
  (let ([_unused : u64 (field b x)])
    (field a x)))

;; 4. Static-only borrow return (auto-elision with 0 borrowed params + explicit #:from ())
(define-fn (get-global-auto) -> (Ref AtomicU64)
  (static-ref GLOBAL_VAL))

(define-fn (get-global-explicit) -> (Ref AtomicU64)
  #:from ()
  (static-ref GLOBAL_VAL))

;; 5. Null-pointer niche optimized (Option (Ref u64)) and (Option (Mut Point))
(define-fn (find-nonzero [p : (Ref Point)]) -> (Option (Ref u64))
  (if (!= (field p x) 0)
      (Some (field p x))
      (if (!= (field p y) 0)
          (Some (field p y))
          (None))))

(define-fn (find-mut-point [flag : bool] [p : (Mut Point)]) -> (Option (Mut Point))
  (if flag (Some p) (None)))

;; 6. (Result (Ref u64) u64)
(define-fn (get-positive-x [p : (Ref Point)]) -> (Result (Ref u64) u64)
  (if (> (field p x) 0)
      (Ok (field p x))
      (Err 404)))

;; 7. Slice borrow returns: (Ref (Slice u8 k)) & (Mut (Slice u8 k)) + unsafe slice-from-raw-parts
(define-fn (slice-id [s : (Ref (Slice u8 n))] [n : u64]) -> (Ref (Slice u8 n))
  s)

(define-fn (slice-tail [s : (Ref (Slice u8 n))] [n : u64]) -> (Ref (Slice u8 (- n 1)))
  #:requires (>= n 1)
  (let-view ([tail (sub-slice s 1 (- n 1))])
    tail))

(define-fn (slice-mut-id [s : (Mut (Slice u8 n))] [n : u64]) -> (Mut (Slice u8 n))
  s)

(define-fn (unsafe-tail [s : (Ref (Slice u8 n))] [n : u64]) -> (Ref (Slice u8 (- n 1)))
  #:requires (>= n 1)
  (unsafe
    (let ([p : (Ptr u8) (ptr-add (slice-as-ptr s) 1)])
      (slice-from-raw-parts p (- n 1)))))

;; 8. Chaining borrow-returning functions
(define-fn (chain-x [p : (Ref Point)]) -> (Ref u64)
  (id-ref (point-x-ref p)))

;; 9. box-deref borrow return
(define-fn (holder-x-ref [h : (Ref Holder)]) -> (Ref u64)
  (field (box-deref (field h b)) x))

(define-fn (holder-y-mut [h : (Mut Holder)]) -> (Mut u64)
  (field (box-deref (field h b)) y))

;; 10. End-to-end driver returning deterministic checksum
(define-fn (run-all-borrows) -> u64
  ;; Verify 8-byte null-pointer niche layout on Option(Ref) and Option(Mut)
  (let ([sz-ref : u64 (sizeof (Option (Ref u64)))]
        [sz-mut : u64 (sizeof (Option (Mut Point)))])
    (var [p : Point (Point 10 20)])
    ;; Direct + let-bound Ref/Mut
    (let ([v1 : u64 (let ([rx (point-x-ref p)]) (deref rx))]
          [v2 : u64 (deref (chain-x p))])
      ;; Mutate through returned (Mut u64) via let and direct call
      (let ([ry (point-y-mut p)])
        (set! ry 25))
      (set! (point-y-mut p) (+ (deref (point-y-mut p)) 5))
      ;; p is now (Point 10 30)
      ;; 2-param explicit #:from
      (var [a : u64 100])
      (var [b : u64 200])
      (let ([v3 : u64 (let ([picked (pick-ref #f a b)]) (deref picked))])
        ;; Partial #:from (a)
        (let ([p2 : Point (Point 3 4)])
          (let ([mx (always-first-mut p p2)])
            (set! mx 15)))
        ;; p is now (Point 15 30)
        ;; Static-only
        (let ([g1 : u64 (atomic-load (get-global-auto) #:order relaxed)]
              [g2 : u64 (atomic-load (get-global-explicit) #:order relaxed)])
          ;; Option(Ref u64) match (Some and None)
          (let ([z : Point (Point 0 0)])
            (let ([o1 : u64 (match (find-nonzero p)
                              [(Some r) (deref r)]
                              [(None) 0])]
                  [o2 : u64 (match (find-nonzero z)
                              [(Some r) (deref r)]
                              [(None) 9])])
              ;; Option(Mut Point) match & mutate through returned Mut
              (match (find-mut-point #t p)
                [(Some mp) (set-field! mp x (+ (field mp x) 5))]
                [(None) (void)])
              ;; p is now (Point 20 30)
              ;; Result(Ref u64, u64)
              (let ([r1 : u64 (match (get-positive-x p)
                                [(Ok rx2) (deref rx2)]
                                [(Err e) e])]
                    [r2 : u64 (match (get-positive-x z)
                                [(Ok rx2) (deref rx2)]
                                [(Err e) e])])
                ;; Slices: Ref, Mut, sub-slice, unsafe slice-from-raw-parts
                (var [arr : (Array u8 4) (array-make 1 2 3 4)])
                (let-view #:mut ([ms (array-slice arr)])
                  (let ([ms2 (slice-mut-id ms 4)])
                    (slice-set! ms2 2 30)))
                (let ([sv : u64
                       (let-view ([rs (array-slice arr)])
                         (let ([s1 (slice-id rs 4)]
                               [s2 (slice-tail rs 4)]
                               [s3 (unsafe-tail rs 4)])
                           (+ (+ (zext u64 (slice-ref s1 0))
                                 (zext u64 (slice-ref s2 1)))
                              (zext u64 (slice-ref s3 2)))))])
                  ;; Box holder borrow returns
                  (var [h : Holder (Holder (box-new (Point 50 60)))])
                  (let ([hy (holder-y-mut h)])
                    (set! hy 66))
                  (let ([hv : u64 (+ (deref (holder-x-ref h))
                                     (field (box-deref (field h b)) y))])
                    ;; Local Option(Ref u64) on local scalar variable
                    (let ([loc-v : u64 11])
                      (let ([opt-loc : (Option (Ref u64)) (Some loc-v)])
                        (let ([lv : u64 (match opt-loc
                                          [(Some lr) (deref lr)]
                                          [(None) 0])])
                          ;; Expected sum:
                          ;; sz-ref(8) + sz-mut(8) + v1(10) + v2(10) + v3(200)
                          ;; + g1(777) + g2(777) + o1(15) + o2(9)
                          ;; + r1(20) + r2(404) + sv(1 + 30 + 4 = 35)
                          ;; + hv(50 + 66 = 116) + lv(11) + (field p y)(30)
                          ;; = 8+8+10+10+200+777+777+15+9+20+404+35+116+11+30 = 2430
                          (+ (+ (+ (+ sz-ref sz-mut) (+ v1 v2))
                                (+ (+ v3 g1) (+ g2 o1)))
                             (+ (+ (+ o2 r1) (+ r2 sv))
                                (+ (+ hv lv) (field p y)))))))))))))))))

(export-c (c-run-all-borrows) -> u64
  (run-all-borrows))

(define-test borrow-returns-all
  (and (= (sizeof (Option (Ref u64))) 8)
       (and (= (sizeof (Option (Mut Point))) 8)
            (= (run-all-borrows) 2430))))
"#,
    );

    // 1. Run both Core IR interp and Native LLVM execution via `bedrockc test --mode both`
    let test_out = run_bedrockc(
        &ws,
        &["test", "--mode", "both", "--no-cache", mod_p.to_str().unwrap()],
    );
    assert_ok(&test_out, "bedrockc test --mode both borrows_pos.rkt");

    // 2. Verify LLVM IR generation + clang compilation of object file
    let obj_p = ws.join("borrows_pos.o");
    let ll_p = ws.join("borrows_pos.ll");
    let build_out = run_bedrockc(
        &ws,
        &[
            "build",
            "--no-cache",
            mod_p.to_str().unwrap(),
            "-o",
            obj_p.to_str().unwrap(),
            "--emit-ll",
            ll_p.to_str().unwrap(),
        ],
    );
    assert_ok(&build_out, "bedrockc build --emit-ll borrows_pos.rkt");
    let ll_txt = fs::read_to_string(&ll_p).expect("read llvm ir");
    // Niche Option(Ref u64) and Option(Mut Point) return ptr directly in fastcc!
    assert!(
        ll_txt.contains("find") && ll_txt.contains("fastcc ptr @"),
        "expected niche-optimized fastcc ptr return in LLVM IR:\n{}",
        ll_txt.lines().filter(|l| l.starts_with("define ")).collect::<Vec<_>>().join("\n")
    );

    // 3. Verify artifact cache round-trip (codec.rs tags 22, 23 + DFn.borrow_from)
    let cache_first = run_bedrockc(&ws, &["test", "--mode", "both", mod_p.to_str().unwrap()]);
    assert_ok(&cache_first, "cached test (populate) borrows_pos.rkt");
    let cache_second = run_bedrockc(&ws, &["test", "--mode", "both", mod_p.to_str().unwrap()]);
    assert_ok(&cache_second, "cached test (hit) borrows_pos.rkt");

    // 4. Verify Racket reference model parity (if racket is installed)
    if let Some(model_res) = run_racket_model_fn(&ws, &mod_p, "run-all-borrows") {
        assert_eq!(
            model_res, "2430",
            "Racket reference model diverged from interp/native!"
        );
    }
}

// ============================================================================
// Part 1: Borrow Returns — Negative Soundness Tests
// ============================================================================

#[test]
fn borrow_returns_negative_soundness() {
    let ws = make_tmp_workspace("borrow-neg");

    // 1. Escaping local borrow directly
    assert_check_fails(
        &ws,
        "neg_escape_local.rkt",
        r#"#lang bedrock
(define-fn (bad) -> (Ref u64)
  (let ([x : u64 42])
    x))
"#,
        "escape",
        "escaping local borrow",
    );

    // 2. Escaping local borrow wrapped in Option
    assert_check_fails(
        &ws,
        "neg_escape_local_opt.rkt",
        r#"#lang bedrock
(define-union Option #:forall (T) (None) (Some [v : T]))
(define-fn (bad) -> (Option (Ref u64))
  (let ([x : u64 42])
    (Some x)))
"#,
        "escape",
        "escaping local borrow in Option",
    );

    // 3. Escaping with-arena borrow
    assert_check_fails(
        &ws,
        "neg_escape_arena.rkt",
        r#"#lang bedrock
(define-fn (bad) -> (Ref u64)
  (with-arena (r)
    (let ([p : (In r u64) (arena-alloc r 42)])
      (in-deref p))))
"#,
        "escape",
        "escaping with-arena borrow",
    );

    // 4. Escaping with-epoch / epoch-load borrow
    assert_check_fails(
        &ws,
        "neg_escape_epoch.rkt",
        r#"#lang bedrock
(define-fn (bad [ap : (Ref (AtomicPtr (Box u64)))]) -> (Ref u64)
  (with-epoch
    (let ([b (epoch-load ap)])
      (box-deref b))))
"#,
        "escape",
        "escaping with-epoch borrow",
    );

    // 5. CRITICAL SOUNDNESS RULE: escaping define-view (LetViewCall) borrow!
    assert_check_fails(
        &ws,
        "neg_escape_view.rkt",
        r#"#lang bedrock
(define-struct Guarded [x : u64])
(define-view (lock-and-get [g : (Ref Guarded)]) -> ([v : (Ref u64)])
  (let-view ([fx (field g x)])
    (yield fx)))
(define-fn (bad [g : (Ref Guarded)]) -> (Ref u64)
  #:from (g)
  (let-view ([v (lock-and-get g)])
    v))
"#,
        "escape",
        "escaping define-view LetViewCall borrow",
    );

    // 6. Returning (Mut u64) from (Ref u64) param
    assert_check_fails(
        &ws,
        "neg_mut_from_ref.rkt",
        r#"#lang bedrock
(define-fn (bad [x : (Ref u64)]) -> (Mut u64)
  x)
"#,
        "mut",
        "returning Mut from Ref param",
    );

    // 7. Explicit #:from with Ref param for Mut return
    assert_check_fails(
        &ws,
        "neg_mut_from_ref_explicit.rkt",
        r#"#lang bedrock
(define-fn (bad [a : (Mut u64)] [b : (Ref u64)]) -> (Mut u64)
  #:from (a b)
  a)
"#,
        "mut",
        "explicit #:from Ref param for Mut return",
    );

    // 8. Mutating source while returned Ref is live in let
    assert_check_fails(
        &ws,
        "neg_mutate_while_ref_live.rkt",
        r#"#lang bedrock
(define-fn (id-ref [x : (Ref u64)]) -> (Ref u64) x)
(define-fn (bad) -> u64
  (var [x : u64 10])
  (let ([r (id-ref x)])
    (set! x 20)
    (deref r)))
"#,
        "borrow",
        "mutating source while returned Ref is live",
    );

    // 9. Moving source while returned Ref is live (via Box)
    assert_check_fails(
        &ws,
        "neg_move_while_ref_live.rkt",
        r#"#lang bedrock
(define-fn (get-inner [b : (Ref (Box u64))]) -> (Ref u64)
  (box-deref b))
(define-fn (consume [b : (Box u64)]) -> u64
  (box-unbox b))
(define-fn (bad) -> u64
  (let ([b : (Box u64) (box-new 10)])
    (let ([r (get-inner b)])
      (let ([_c : u64 (consume b)])
        (deref r)))))
"#,
        "borrow",
        "moving source while returned Ref is live",
    );

    // 10. Mutating source while returned Option(Ref) is live in match
    assert_check_fails(
        &ws,
        "neg_mutate_while_opt_ref_live.rkt",
        r#"#lang bedrock
(define-union Option #:forall (T) (None) (Some [v : T]))
(define-fn (get-opt [x : (Ref u64)]) -> (Option (Ref u64)) (Some x))
(define-fn (bad) -> u64
  (var [x : u64 10])
  (match (get-opt x)
    [(Some r)
     (set! x 99)
     (deref r)]
    [(None) 0]))
"#,
        "borrow",
        "mutating source while returned Option(Ref) is live in match",
    );

    // 11. Aliasing source while returned Mut is live
    assert_check_fails(
        &ws,
        "neg_alias_while_mut_live.rkt",
        r#"#lang bedrock
(define-fn (id-mut [x : (Mut u64)]) -> (Mut u64) x)
(define-fn (bad) -> u64
  (var [x : u64 10])
  (let ([m (id-mut x)])
    (let ([v : u64 x])
      (set! m 20)
      v)))
"#,
        "borrow",
        "reading source while returned Mut is live",
    );

    // 12. Rvalue temporary argument to #:from parameter
    assert_check_fails(
        &ws,
        "neg_rvalue_from_arg.rkt",
        r#"#lang bedrock
(define-struct P [x : u64])
(define-fn (get-x [p : (Ref P)]) -> (Ref u64) (field p x))
(define-fn (bad) -> u64
  (let ([r (get-x (P 5))])
    (deref r)))
"#,
        "place",
        "rvalue temporary arg to #:from param",
    );

    // 13. Storing (Ref u64) in struct field
    assert_check_fails(
        &ws,
        "neg_ref_in_struct.rkt",
        r#"#lang bedrock
(define-struct Bad [r : (Ref u64)])
"#,
        "borrow",
        "Ref in struct field",
    );

    // 14. Storing (Option (Ref u64)) in struct field
    assert_check_fails(
        &ws,
        "neg_opt_ref_in_struct.rkt",
        r#"#lang bedrock
(define-union Option #:forall (T) (None) (Some [v : T]))
(define-struct Bad [r : (Option (Ref u64))])
"#,
        "borrow",
        "Option(Ref) in struct field",
    );

    // 15. Storing (Ref u64) in Box
    assert_check_fails(
        &ws,
        "neg_ref_in_box.rkt",
        r#"#lang bedrock
(define-fn (bad [x : (Ref u64)]) -> (Box (Ref u64))
  (box-new x))
"#,
        "borrow",
        "Ref in Box",
    );

    // 16. Nested borrow (Ref (Ref u64))
    assert_check_fails(
        &ws,
        "neg_nested_ref.rkt",
        r#"#lang bedrock
(define-fn (bad [x : (Ref u64)]) -> (Ref (Ref u64))
  x)
"#,
        "nested",
        "nested Ref(Ref)",
    );

    // 17. Ambiguous 2-borrowed-param return without #:from
    assert_check_fails(
        &ws,
        "neg_ambiguous_2param.rkt",
        r#"#lang bedrock
(define-fn (bad [a : (Ref u64)] [b : (Ref u64)]) -> (Ref u64)
  a)
"#,
        "#:from",
        "ambiguous 2-param borrow return without #:from",
    );

    // 18. #:from on non-borrow-returning function
    assert_check_fails(
        &ws,
        "neg_from_on_nonborrow.rkt",
        r#"#lang bedrock
(define-fn (bad [a : (Ref u64)]) -> u64
  #:from (a)
  (deref a))
"#,
        "#:from",
        "#:from on non-borrow return",
    );

    // 19. Returning borrow of param NOT listed in #:from
    assert_check_fails(
        &ws,
        "neg_unlisted_from_param.rkt",
        r#"#lang bedrock
(define-fn (bad [a : (Ref u64)] [b : (Ref u64)]) -> (Ref u64)
  #:from (a)
  b)
"#,
        "escape",
        "returning borrow of param not in #:from",
    );

    // 20. Storing borrow in `var` binding
    assert_check_fails(
        &ws,
        "neg_ref_in_var.rkt",
        r#"#lang bedrock
(define-fn (id-ref [x : (Ref u64)]) -> (Ref u64) x)
(define-fn (bad [x : (Ref u64)]) -> u64
  (var [r (id-ref x)])
  (deref r))
"#,
        "var",
        "borrow binding in var",
    );

    // 21. Mutating source while local let-bound Option(Ref) is live (both call & direct UnionMake)
    assert_check_fails(
        &ws,
        "neg_mutate_while_let_opt_ref.rkt",
        r#"#lang bedrock
(define-union Option #:forall (T) (None) (Some [v : T]))
(define-fn (get-opt [x : (Ref u64)]) -> (Option (Ref u64)) (Some x))
(define-fn (bad) -> u64
  (var [x : u64 10])
  (let ([opt (get-opt x)])
    (set! x 99)
    (match opt [(Some r) (deref r)] [(None) 0])))
"#,
        "borrow",
        "mutating source while let-bound Option(Ref) from call is live",
    );

    assert_check_fails(
        &ws,
        "neg_mutate_while_direct_opt_ref.rkt",
        r#"#lang bedrock
(define-union Option #:forall (T) (None) (Some [v : T]))
(define-fn (bad) -> u64
  (var [x : u64 10])
  (let ([opt : (Option (Ref u64)) (Some x)])
    (set! x 99)
    (match opt [(Some r) (deref r)] [(None) 0])))
"#,
        "borrow",
        "mutating source while direct Option(Ref) UnionMake is live",
    );

    // 22. Early return escaping local borrow
    assert_check_fails(
        &ws,
        "neg_early_return_local_ref.rkt",
        r#"#lang bedrock
(define-fn (bad [a : (Ref u64)]) -> (Ref u64)
  (let ([loc : u64 1])
    (when #t (return loc))
    a))
"#,
        "escape",
        "early return escaping local borrow",
    );

    // 23. Escaping define-view borrow wrapped in Option
    assert_check_fails(
        &ws,
        "neg_escape_view_opt.rkt",
        r#"#lang bedrock
(define-union Option #:forall (T) (None) (Some [v : T]))
(define-struct Guarded [x : u64])
(define-view (lock-and-get [g : (Ref Guarded)]) -> ([v : (Ref u64)])
  (let-view ([fx (field g x)])
    (yield fx)))
(define-fn (bad [g : (Ref Guarded)]) -> (Option (Ref u64))
  #:from (g)
  (let-view ([v (lock-and-get g)])
    (Some v)))
"#,
        "escape",
        "escaping define-view borrow wrapped in Option",
    );

    // 24. Double mutable aliasing in UnionMake
    assert_check_fails(
        &ws,
        "neg_union_double_mut_alias.rkt",
        r#"#lang bedrock
(define-union TwoMuts (Both [a : (Mut u64)] [b : (Mut u64)]))
(define-fn (bad [x : (Mut u64)]) -> TwoMuts
  #:from (x)
  (Both x x))
"#,
        "borrow",
        "double mutable aliasing in UnionMake",
    );

    // 25. Borrow return on export-c / define-effect / lambda rejected
    assert_check_fails(
        &ws,
        "neg_export_c_borrow_ret.rkt",
        r#"#lang bedrock
(export-c (bad [x : (Ref u64)]) -> (Ref u64) x)
"#,
        "borrow",
        "borrow return on export-c",
    );

    assert_check_fails(
        &ws,
        "neg_effect_borrow_ret.rkt",
        r#"#lang bedrock
(define-effect (Bad) -> (Ref u64) #:call)
"#,
        "borrow",
        "borrow return on define-effect",
    );

    assert_check_fails(
        &ws,
        "neg_lambda_borrow_ret.rkt",
        r#"#lang bedrock
(define-fn (run [f : (Fn ([x : (Ref u64)]) -> (Ref u64))]) -> u64
  (let ([v : u64 1]) (deref (f v))))
"#,
        "borrow",
        "borrow return in Fn type",
    );
}

// ============================================================================
// Part 2: `#:linear` Structs & `destruct-struct` — Positive Tests
// ============================================================================

#[test]
fn linear_structs_positive_interp_native_and_model() {
    let ws = make_tmp_workspace("linear-pos");

    // Defining module for linear Transaction token + Box-holding linear handle
    write_file(
        &ws,
        "tx_mod.rkt",
        r#"#lang bedrock
(provide Tx tx-begin tx-add! tx-commit tx-rollback
         BoxTok boxtok-new boxtok-finish
         Holder holder-new holder-swap-tx! holder-close)

(define-struct Tx #:linear
  [id : u64]
  [acc : u64])

(define-struct BoxTok #:linear
  [tag : u64]
  [payload : (Box u64)])

(define-struct Holder
  [tx : Tx])

(define-fn (tx-begin [id : u64]) -> Tx
  (Tx id 0))

(define-fn (tx-add! [tx : (Mut Tx)] [delta : u64]) -> Unit
  (set-field! tx acc (+ (field tx acc) delta)))

(define-fn (tx-commit [tx : Tx]) -> u64
  (destruct-struct (Tx id acc) tx
    (+ (* id 100) acc)))

(define-fn (tx-rollback [tx : Tx]) -> u64
  (destruct-struct (Tx id _acc) tx
    (+ (* id 1000) 999)))

(define-fn (boxtok-new [t : u64] [v : u64]) -> BoxTok
  (BoxTok t (box-new v)))

(define-fn (boxtok-finish [bt : BoxTok] [keep-box? : bool]) -> u64
  (destruct-struct (BoxTok t b) bt
    (if keep-box?
        (+ t (box-unbox b))
        ;; b is non-linear Box: automatically dropped at destruct-struct exit!
        t)))

(define-fn (holder-new [tx : Tx]) -> Holder
  (Holder tx))

(define-fn (holder-swap-tx! [h : (Mut Holder)] [new-tx : Tx]) -> Tx
  (replace-field! h tx new-tx))

(define-fn (holder-close [h : Holder]) -> u64
  (destruct-struct (Holder tx) h
    (tx-commit tx)))
"#,
    );

    // Consumer module exercising cross-module linear API, Option/Result, handle abort,
    // defer (normal, return, break, abort), replace-field!, swap!, loop/recur, and arrays.
    let main_p = write_file(
        &ws,
        "linear_main.rkt",
        r#"#lang bedrock
(require "tx_mod.rkt")
(provide run-all-linear)

(define-union Option #:forall (T)
  (None)
  (Some [val : T]))

(define-union Result #:forall (T E)
  (Ok [val : T])
  (Err [err : E]))

(define-effect (DbErr [code : u64]) #:abort)

(define-fn (maybe-fail! [fail? : bool]) -> Unit
  #:effects (DbErr)
  (if fail? (perform DbErr 7) (void)))

;; 1. Handle abort recovery consuming outer linear token
(define-fn (run-tx-handle [fail? : bool]) -> u64
  (let ([tx : Tx (tx-begin 2)])
    (handle
      (begin
        (tx-add! tx 15)
        (maybe-fail! fail?)
        (tx-add! tx 5)
        (tx-commit tx))
      [(DbErr code)
       (+ (tx-rollback tx) code)])))

;; 2. Defer consuming linear token across normal exit, early return, break, and abort
(define-fn (run-tx-defer-return [early? : bool]) -> u64
  (var [out : u64 0])
  (let ([tx : Tx (tx-begin 3)])
    (defer (set! out (tx-commit tx))
      (begin
        (tx-add! tx 10)
        (if early?
            (return (+ out 1))
            (tx-add! tx 7)))))
  out)

(define-fn (run-tx-defer-break) -> u64
  (var [acc : u64 0])
  (loop ([i : u64 0])
    (if (= i 3)
        acc
        (begin
          (let ([tx : Tx (tx-begin (+ i 1))])
            (defer (set! acc (+ acc (tx-commit tx)))
              (begin
                (tx-add! tx i)
                (if (= i 1)
                    (break acc)
                    (void)))))
          (recur (+ i 1)))))
  acc)

(define-fn (run-tx-defer-abort [fail? : bool]) -> u64
  (var [rolled : u64 0])
  (let ([r : u64
          (handle
            (let ([tx : Tx (tx-begin 4)])
              (defer (set! rolled (tx-rollback tx))
                (begin
                  (maybe-fail! fail?)
                  50)))
            [(DbErr code) code])])
    (+ r rolled)))

;; 3. Option<Tx> and Result<Tx, u64>
(define-fn (make-opt-tx [some? : bool]) -> (Option Tx)
  (if some? (Some (tx-begin 5)) (None)))

(define-fn (make-res-tx [ok? : bool]) -> (Result Tx u64)
  (if ok? (Ok (tx-begin 6)) (Err 88)))

;; 4. Loop threading linear token
(define-fn (run-tx-loop) -> u64
  (loop ([n : u64 0] [tx : Tx (tx-begin 7)])
    (if (= n 4)
        (tx-commit tx)
        (begin
          (tx-add! tx 10)
          (recur (+ n 1) tx)))))

;; 5. Branch-join agreement in if & replace-field! & swap!
(define-fn (run-branch-and-swap [commit? : bool]) -> u64
  (var [h : Holder (holder-new (tx-begin 8))])
  (let ([old-tx : Tx (holder-swap-tx! h (tx-begin 9))])
    (var [a : Tx old-tx])
    (var [b : Tx (tx-begin 1)])
    (swap! a b)
    ;; Now a has id=1, b has id=8, h has id=9
    (let ([v1 : u64 (if commit? (tx-commit a) (tx-rollback a))]
          [v2 : u64 (tx-commit b)]
          [v3 : u64 (holder-close h)])
      (+ (+ v1 v2) v3))))

(define-fn (run-all-linear) -> u64
  (let ([h-ok : u64 (run-tx-handle #f)]       ;; 2*100 + 20 = 220
        [h-err : u64 (run-tx-handle #t)]      ;; 2*1000 + 999 + 7 = 3006
        [d-norm : u64 (run-tx-defer-return #f)] ;; 3*100 + 17 = 317
        [d-ret : u64 (run-tx-defer-return #t)]  ;; early return 0+1 = 1 (defer still runs!)
        [d-brk : u64 (run-tx-defer-break)]      ;; i=0: 100, i=1: 201 -> 301
        [d-ab0 : u64 (run-tx-defer-abort #f)]   ;; 50 + 4999 = 5049
        [d-ab1 : u64 (run-tx-defer-abort #t)]   ;; 7 + 4999 = 5006
        [o1 : u64 (match (make-opt-tx #t) [(Some t) (tx-commit t)] [(None) 0])] ;; 500
        [o2 : u64 (match (make-opt-tx #f) [(Some t) (tx-commit t)] [(None) 12])] ;; 12
        [r1 : u64 (match (make-res-tx #t) [(Ok t) (tx-commit t)] [(Err e) e])] ;; 600
        [r2 : u64 (match (make-res-tx #f) [(Ok t) (tx-commit t)] [(Err e) e])] ;; 88
        [lp : u64 (run-tx-loop)]                ;; 7*100 + 40 = 740
        [sw : u64 (run-branch-and-swap #t)]     ;; 100 + 800 + 900 = 1800
        [bt1 : u64 (boxtok-finish (boxtok-new 10 32) #t)] ;; 42
        [bt2 : u64 (boxtok-finish (boxtok-new 10 99) #f)] ;; 10 (Box auto-dropped!)
        [bx : u64 (let ([b : (Box Tx) (box-new (tx-begin 2))])
                    (tx-commit (box-unbox b)))])          ;; 200 (linear Box unboxed & consumed!)
    ;; Sum: 220+3006+317+1+301+5049+5006+500+12+600+88+740+1800+42+10+200 = 17892
    (+ (+ (+ (+ h-ok h-err) (+ d-norm d-ret))
          (+ (+ d-brk d-ab0) (+ d-ab1 o1)))
       (+ (+ (+ o2 r1) (+ r2 lp))
          (+ (+ sw (+ bt1 bt2)) bx)))))

(export-c (c-run-all-linear) -> u64
  (run-all-linear))

(define-test linear-structs-all
  (= (run-all-linear) 17892))
"#,
    );

    // 1. Both interp and native execution
    let test_out = run_bedrockc(
        &ws,
        &["test", "--mode", "both", "--no-cache", main_p.to_str().unwrap()],
    );
    assert_ok(&test_out, "bedrockc test --mode both linear_main.rkt");

    // 2. Native LLVM build check
    let obj_p = ws.join("linear_main.o");
    let build_out = run_bedrockc(
        &ws,
        &[
            "build",
            "--no-cache",
            main_p.to_str().unwrap(),
            "-o",
            obj_p.to_str().unwrap(),
        ],
    );
    assert_ok(&build_out, "bedrockc build linear_main.rkt");

    // 3. Verify artifact cache round-trip (codec.rs DStruct.linear + DestructStruct tag 55)
    let cache_first = run_bedrockc(&ws, &["test", "--mode", "both", main_p.to_str().unwrap()]);
    assert_ok(&cache_first, "cached test (populate) linear_main.rkt");
    let cache_second = run_bedrockc(&ws, &["test", "--mode", "both", main_p.to_str().unwrap()]);
    assert_ok(&cache_second, "cached test (hit) linear_main.rkt");

    // 4. Racket reference model parity
    if let Some(model_res) = run_racket_model_fn(&ws, &main_p, "run-all-linear") {
        assert_eq!(
            model_res, "17892",
            "Racket reference model diverged from interp/native on linear structs!"
        );
    }
}

// ============================================================================
// Part 2: `#:linear` Structs — Negative Soundness Tests
// ============================================================================

#[test]
fn linear_structs_negative_soundness() {
    let ws = make_tmp_workspace("linear-neg");

    let tx_def = r#"
(define-struct Tx #:linear [id : u64])
(define-fn (tx-new) -> Tx (Tx 1))
(define-fn (tx-done [tx : Tx]) -> u64
  (destruct-struct (Tx id) tx id))
"#;

    // 1. Forgetting to consume linear var in let
    assert_check_fails(
        &ws,
        "neg_let_drop.rkt",
        &format!("#lang bedrock\n{}\n(define-fn (bad) -> u64 (let ([t : Tx (tx-new)]) 0))\n", tx_def),
        "linear",
        "unconsumed linear var in let",
    );

    // 2. Forgetting to consume linear owned fn parameter
    assert_check_fails(
        &ws,
        "neg_param_drop.rkt",
        &format!("#lang bedrock\n{}\n(define-fn (bad [t : Tx]) -> u64 0)\n", tx_def),
        "linear",
        "unconsumed linear fn param",
    );

    // 3. Forgetting to consume linear var in match arm
    assert_check_fails(
        &ws,
        "neg_match_arm.rkt",
        &format!(
            "#lang bedrock\n(define-union Option #:forall (T) (None) (Some [v : T]))\n{}\n(define-fn (bad [o : (Option Tx)]) -> u64 (match o [(Some t) 1] [(None) 0]))\n",
            tx_def
        ),
        "linear",
        "unconsumed linear var in match arm",
    );

    // 4. Wildcard `_` pattern on owned linear union
    assert_check_fails(
        &ws,
        "neg_match_wild.rkt",
        &format!(
            "#lang bedrock\n(define-union Option #:forall (T) (None) (Some [v : T]))\n{}\n(define-fn (bad [o : (Option Tx)]) -> u64 (match o [_ 0]))\n",
            tx_def
        ),
        "linear",
        "wildcard match on owned linear union",
    );

    // 5. Discarding linear value via ignore
    assert_check_fails(
        &ws,
        "neg_ignore.rkt",
        &format!("#lang bedrock\n{}\n(define-fn (bad) -> Unit (ignore (tx-new)))\n", tx_def),
        "linear",
        "ignore linear value",
    );

    // 6. Discarding linear value in begin
    assert_check_fails(
        &ws,
        "neg_begin_discard.rkt",
        &format!("#lang bedrock\n{}\n(define-fn (bad) -> u64 (begin (tx-new) 0))\n", tx_def),
        "linear",
        "discard linear value in begin",
    );

    // 7. Discarding linear value in when
    assert_check_fails(
        &ws,
        "neg_when_discard.rkt",
        &format!("#lang bedrock\n{}\n(define-fn (bad [c : bool]) -> Unit (when c (tx-new)))\n", tx_def),
        "linear",
        "discard linear value in when",
    );

    // 8. Branch-join disagreement in if (consumed in one branch only)
    assert_check_fails(
        &ws,
        "neg_if_branch_mismatch.rkt",
        &format!(
            "#lang bedrock\n{}\n(define-fn (bad [c : bool]) -> u64 (let ([t : Tx (tx-new)]) (if c (tx-done t) 0)))\n",
            tx_def
        ),
        "linear",
        "if branch-join linear mismatch",
    );

    // 9. Forgetting to consume on early return
    assert_check_fails(
        &ws,
        "neg_early_return.rkt",
        &format!(
            "#lang bedrock\n{}\n(define-fn (bad [c : bool]) -> u64 (let ([t : Tx (tx-new)]) (if c (return 0) (tx-done t))))\n",
            tx_def
        ),
        "linear",
        "unconsumed linear var on return",
    );

    // 10. Forgetting to consume on break
    assert_check_fails(
        &ws,
        "neg_break.rkt",
        &format!(
            "#lang bedrock\n{}\n(define-fn (bad) -> u64 (loop ([i : u64 0]) (let ([t : Tx (tx-new)]) (if (= i 0) (break 1) (begin (tx-done t) (recur (+ i 1)))))))\n",
            tx_def
        ),
        "linear",
        "unconsumed linear var on break",
    );

    // 11. Forgetting to consume on recur
    assert_check_fails(
        &ws,
        "neg_recur.rkt",
        &format!(
            "#lang bedrock\n{}\n(define-fn (bad) -> u64 (loop ([i : u64 0]) (let ([t : Tx (tx-new)]) (if (= i 1) (tx-done t) (recur (+ i 1))))))\n",
            tx_def
        ),
        "linear",
        "unconsumed linear var on recur",
    );

    // 12. Overwriting linear var via set!
    assert_check_fails(
        &ws,
        "neg_set_linear.rkt",
        &format!(
            "#lang bedrock\n{}\n(define-fn (bad) -> u64 (var [t : Tx (tx-new)]) (set! t (tx-new)) (tx-done t))\n",
            tx_def
        ),
        "linear",
        "set! overwrite on linear var",
    );

    // 13. Overwriting linear field via set-field! (must use replace-field!)
    assert_check_fails(
        &ws,
        "neg_set_field_linear.rkt",
        &format!(
            "#lang bedrock\n{}\n(define-struct Wrap [t : Tx])\n(define-fn (bad) -> u64 (var [w : Wrap (Wrap (tx-new))]) (set-field! w t (tx-new)) (destruct-struct (Wrap t) w (tx-done t)))\n",
            tx_def
        ),
        "linear",
        "set-field! overwrite on linear field",
    );

    // 14. Overwriting linear element via array-set!
    assert_check_fails(
        &ws,
        "neg_array_set_linear.rkt",
        &format!(
            "#lang bedrock\n{}\n(define-fn (bad) -> u64 (var [a : (Array Tx 1) (array-make (tx-new))]) (array-set! a 0 (tx-new)) 0)\n",
            tx_def
        ),
        "linear",
        "array-set! overwrite on linear element",
    );

    // 15. Unhandled #:abort with live linear var
    assert_check_fails(
        &ws,
        "neg_unhandled_abort.rkt",
        &format!(
            "#lang bedrock\n(define-effect Boom #:abort)\n{}\n(define-fn (bad [f : bool]) -> u64 #:effects (Boom) (let ([t : Tx (tx-new)]) (if f (perform Boom) (tx-done t))))\n",
            tx_def
        ),
        "linear",
        "unhandled #:abort with live linear var",
    );

    // 16. Inner linear var inside handle body left live across perform
    assert_check_fails(
        &ws,
        "neg_inner_abort.rkt",
        &format!(
            "#lang bedrock\n(define-effect Boom #:abort)\n{}\n(define-fn (bad [f : bool]) -> u64 (handle (let ([t : Tx (tx-new)]) (if f (perform Boom) (tx-done t))) [(Boom) 0]))\n",
            tx_def
        ),
        "linear",
        "inner linear var live across handled abort",
    );

    // 17. Outer linear var consumed on normal path, NOT consumed in abort handler
    assert_check_fails(
        &ws,
        "neg_handle_handler_mismatch.rkt",
        &format!(
            "#lang bedrock\n(define-effect Boom #:abort)\n{}\n(define-fn (bad [f : bool]) -> u64 (let ([t : Tx (tx-new)]) (handle (begin (when f (perform Boom)) (tx-done t)) [(Boom) 0])))\n",
            tx_def
        ),
        "linear",
        "handle abort clause does not consume outer linear var",
    );

    // 18. Inconsistent outer linear consumption across two abort edges to same handler
    assert_check_fails(
        &ws,
        "neg_two_abort_edges_mismatch.rkt",
        &format!(
            "#lang bedrock\n(define-effect Boom #:abort)\n{}\n(define-fn (bad [a : bool] [b : bool]) -> u64 (let ([t : Tx (tx-new)]) (handle (begin (when a (perform Boom)) (let ([v : u64 (tx-done t)]) (when b (perform Boom)) v)) [(Boom) (tx-done t)])))\n",
            tx_def
        ),
        "linear",
        "inconsistent linear state across two abort edges",
    );

    // 19. Storing linear struct in #:drop struct (e.g., Vec-like container)
    assert_check_fails(
        &ws,
        "neg_drop_struct_linear.rkt",
        &format!(
            "#lang bedrock\n{}\n(define-struct BadDrop #:drop bad-drop [t : Tx])\n(define-fn (bad-drop [x : (Mut BadDrop)]) -> Unit (void))\n",
            tx_def
        ),
        "linear",
        "linear field inside #:drop struct",
    );

    // 20. Storing linear struct in Shared
    assert_check_fails(
        &ws,
        "neg_shared_linear.rkt",
        &format!(
            "#lang bedrock\n{}\n(define-fn (bad [s : (Shared Tx)]) -> u64 0)\n",
            tx_def
        ),
        "linear",
        "linear type in Shared",
    );

    // 21. Passing linear struct to unconstrained generic define-fn
    assert_check_fails(
        &ws,
        "neg_generic_fn_linear.rkt",
        &format!(
            "#lang bedrock\n{}\n(define-fn (drop-any #:forall (T) [x : T]) -> u64 0)\n(define-fn (bad) -> u64 (drop-any (tx-new)))\n",
            tx_def
        ),
        "linear",
        "linear type arg to unconstrained generic define-fn",
    );

    // 22-24. Cross-module foreign destruct-struct, construction, and mutation rejected
    write_file(
        &ws,
        "def_lin.rkt",
        r#"#lang bedrock
(provide Secret make-secret consume-secret)
(define-struct Secret #:linear [x : u64])
(define-fn (make-secret) -> Secret (Secret 7))
(define-fn (consume-secret [s : Secret]) -> u64 (destruct-struct (Secret x) s x))
"#,
    );

    assert_check_fails(
        &ws,
        "neg_foreign_destruct.rkt",
        r#"#lang bedrock
(require "def_lin.rkt")
(define-fn (bad) -> u64
  (let ([s : Secret (make-secret)])
    (destruct-struct (Secret x) s x)))
"#,
        "defining module",
        "foreign destruct-struct on #:linear struct",
    );

    assert_check_fails(
        &ws,
        "neg_foreign_construct.rkt",
        r#"#lang bedrock
(require "def_lin.rkt")
(define-fn (bad) -> u64
  (consume-secret (Secret 99)))
"#,
        "linear",
        "foreign construction of #:linear struct",
    );

    assert_check_fails(
        &ws,
        "neg_foreign_mutate.rkt",
        r#"#lang bedrock
(require "def_lin.rkt")
(define-fn (bad) -> u64
  (var [s : Secret (make-secret)])
  (set-field! s x 99)
  (consume-secret s))
"#,
        "linear",
        "foreign mutation of #:linear struct",
    );

    // 25. Combining #:linear with #:drop or #:layout union or #:static-zero
    assert_parse_fails(
        &ws,
        "neg_linear_with_drop.rkt",
        r#"#lang bedrock
(define-struct Bad #:linear #:drop bad-d [x : u64])
(define-fn (bad-d [b : (Mut Bad)]) -> Unit (void))
"#,
        "linear",
        "#:linear combined with #:drop",
    );

    assert_parse_fails(
        &ws,
        "neg_linear_with_static_zero.rkt",
        r#"#lang bedrock
(define-struct Bad #:linear #:static-zero [x : u64])
"#,
        "linear",
        "#:linear combined with #:static-zero",
    );

    // 26. destruct-struct on a #:drop struct rejected
    assert_check_fails(
        &ws,
        "neg_destruct_drop.rkt",
        r#"#lang bedrock
(define-struct Guard #:drop g-drop [x : u64])
(define-fn (g-drop [g : (Mut Guard)]) -> Unit (void))
(define-fn (bad) -> u64
  (let ([g : Guard (Guard 5)])
    (destruct-struct (Guard x) g x)))
"#,
        "drop",
        "destruct-struct on #:drop struct",
    );

    // 27. Structural propagation: Box<Tx>, Array<Tx, 2>, and wrapper struct must be consumed
    assert_check_fails(
        &ws,
        "neg_box_linear_drop.rkt",
        &format!(
            "#lang bedrock\n{}\n(define-fn (bad) -> u64 (let ([b : (Box Tx) (box-new (tx-new))]) 0))\n",
            tx_def
        ),
        "linear",
        "unconsumed Box<Linear>",
    );

    assert_check_fails(
        &ws,
        "neg_array_linear_drop.rkt",
        &format!(
            "#lang bedrock\n{}\n(define-fn (bad) -> u64 (let ([a : (Array Tx 2) (array-make (tx-new) (tx-new))]) 0))\n",
            tx_def
        ),
        "linear",
        "unconsumed Array<Linear, 2>",
    );

    assert_check_fails(
        &ws,
        "neg_wrap_linear_drop.rkt",
        &format!(
            "#lang bedrock\n{}\n(define-struct Wrap [t : Tx])\n(define-fn (bad) -> u64 (let ([w : Wrap (Wrap (tx-new))]) 0))\n",
            tx_def
        ),
        "linear",
        "unconsumed wrapper struct containing linear field",
    );

    // 28. Unconsumed linear var in handle abort payload & lambda param
    assert_check_fails(
        &ws,
        "neg_handle_payload_linear.rkt",
        &format!(
            "#lang bedrock\n{}\n(define-effect (FailTx [t : Tx]) #:abort)\n(define-fn (bad) -> u64 (handle (perform FailTx (tx-new)) [(FailTx t) 0]))\n",
            tx_def
        ),
        "linear",
        "unconsumed linear var in handle abort payload",
    );

    assert_check_fails(
        &ws,
        "neg_lambda_param_linear.rkt",
        &format!(
            "#lang bedrock\n{}\n(define-fn (run [f : (Fn ([t : Tx]) -> u64)]) -> u64 (f (tx-new)))\n(define-fn (bad) -> u64 (run (lambda ([t : Tx]) 0)))\n",
            tx_def
        ),
        "linear",
        "unconsumed linear var in lambda param",
    );

    // 29. Defer cleanup / for loop discarding linear value
    assert_check_fails(
        &ws,
        "neg_defer_discard_linear.rkt",
        &format!(
            "#lang bedrock\n{}\n(define-fn (bad) -> u64 (defer (tx-new) 0))\n",
            tx_def
        ),
        "linear",
        "defer cleanup discarding linear value",
    );

    assert_check_fails(
        &ws,
        "neg_for_discard_linear.rkt",
        &format!(
            "#lang bedrock\n{}\n(define-fn (bad) -> Unit (for-index ([i 3]) (tx-new)))\n",
            tx_def
        ),
        "linear",
        "for loop discarding linear value",
    );

    // 30. Linear inside Vec (real stdlib #:drop struct) and MaybeUninit / In
    assert_check_fails(
        &ws,
        "neg_vec_linear.rkt",
        &format!(
            "#lang bedrock\n(require bedrock/std/vec)\n{}\n(define-fn (bad [v : (Ref (Vec Tx))]) -> u64 (vec-len v))\n",
            tx_def
        ),
        "linear",
        "linear type inside stdlib Vec",
    );

    assert_check_fails(
        &ws,
        "neg_maybe_uninit_linear.rkt",
        &format!(
            "#lang bedrock\n{}\n(define-fn (bad) -> u64 (let ([m : (MaybeUninit Tx) (maybe-uninit-uninit Tx)]) 0))\n",
            tx_def
        ),
        "linear",
        "linear type inside MaybeUninit",
    );

    assert_check_fails(
        &ws,
        "neg_in_arena_linear.rkt",
        &format!(
            "#lang bedrock\n{}\n(define-fn (bad) -> u64 (with-arena (r) (let ([p : (In r Tx) (arena-alloc r (tx-new))]) 0)))\n",
            tx_def
        ),
        "linear",
        "linear type inside arena In",
    );

    // 31. #:linear combined with #:layout union / opaque
    assert_parse_fails(
        &ws,
        "neg_linear_layout_union.rkt",
        r#"#lang bedrock
(define-struct Bad #:linear #:layout union [a : u64] [b : f64])
"#,
        "linear",
        "#:linear combined with #:layout union",
    );

    assert_parse_fails(
        &ws,
        "neg_linear_layout_opaque.rkt",
        r#"#lang bedrock
(define-struct Bad #:linear #:layout opaque [a : u64])
"#,
        "linear",
        "#:linear combined with #:layout opaque",
    );
}

#[test]
fn std_borrow_returns_interp_native_and_model() {
    let ws = make_tmp_workspace("std-borrow-apis");

    let mod_p = write_file(
        &ws,
        "std_borrows.rkt",
        r#"#lang bedrock
(require bedrock/std/option
         bedrock/std/optional-box
         bedrock/std/once
         bedrock/std/vec
         bedrock/std/hashmap)
(provide run-std-borrows)

(define-struct Pair [a : u64] [b : u64])

(define-fn (run-std-borrows) -> u64
  ;; 1. Vec: vec-get + vec-get-mut + let-else + contextual ints
  (var [v : (Vec Pair) (vec-new #:types (Pair))])
  (vec-push! v (Pair 10 20))
  (vec-push! v (Pair 30 40))
  (let-else ([(Some p1) (vec-get-mut v 1)]) (return 0)
    (set-field! p1 b 45))
  (let ([v-sum (begin
                 (let-else ([(Some r) (vec-get v 1)]) (return 0))
                 (+ (field r a) (field r b)))]
        [v-oob : u64 (match (vec-get v 9)
                       [(Some _r) 999]
                       [(None) 1])])
    ;; 2. BoxedSlice: boxed-slice-get + boxed-slice-get-mut
    (var [bs : (BoxedSlice Pair) (vec-into-boxed-slice v)])
    (let-else ([(Some bp) (boxed-slice-get-mut bs 0)]) (return 0)
      (set-field! bp a 12))
    (let ([bs-sum (match (boxed-slice-get bs 0)
                    [(Some r) (+ (field r a) (field r b))]
                    [(None) 0])])
      ;; 3. HashMap: hashmap-get + hashmap-get-mut (borrows only m, not key!)
      (var [m : (HashMap u64 Pair) (hashmap-new #:types (u64 Pair))])
      (hashmap-insert! m 7 (Pair 100 200) hash-u64 eq-u64)
      (let ([k : u64 7])
        (let-else ([(Some mv) (hashmap-get-mut m k hash-u64 eq-u64)]) (return 0)
          (set-field! mv a 111)))
      (let ([m-sum (let ([k2 : u64 7])
                     (match (hashmap-get m k2 hash-u64 eq-u64)
                       [(Some r) (+ (field r a) (field r b))]
                       [(None) 0]))]
            [m-miss : u64 (let ([k3 : u64 99])
                            (match (hashmap-get m k3 hash-u64 eq-u64)
                              [(Some _r) 999]
                              [(None) 2]))])
        ;; 4. OptionalBox: box-as-ref + box-as-mut
        (var [ob : (OptionalBox Pair) (box-present (Pair 5 6))])
        (let-else ([(Some op) (box-as-mut ob)]) (return 0)
          (set-field! op b 9))
        (let ([ob-sum (match (box-as-ref ob)
                        [(Some r) (+ (field r a) (field r b))]
                        [(None) 0])]
              [ob-empty : u64 (let ([e : (OptionalBox Pair) (box-empty #:types (Pair))])
                                (match (box-as-ref e)
                                  [(Some _r) 999]
                                  [(None) 3]))])
          ;; 5. Option: option-as-ref + option-as-mut
          (var [opt : (Option Pair) (Some (Pair 2 3))])
          (let-else ([(Some orp) (option-as-mut opt)]) (return 0)
            (set-field! orp a 4))
          (let ([opt-sum (match (option-as-ref opt)
                           [(Some r) (+ (field r a) (field r b))]
                           [(None) 0])])
            ;; 6. OnceBox: once-box-as-ref + once-box-as-mut
            (var [cell : (OnceBox Pair) (once-box-new #:types (Pair))])
            (let ([c-empty : u64 (match (once-box-as-ref cell)
                                   [(Some _r) 999]
                                   [(None) 4])])
              (once-box-set! cell (Pair 50 60))
              (let-else ([(Some cp) (once-box-as-mut cell)]) (return 0)
                (set-field! cp b 65))
              (let ([c-sum (match (once-box-as-ref cell)
                             [(Some r) (+ (field r a) (field r b))]
                             [(None) 0])])
                ;; v-sum(75) + v-oob(1) + bs-sum(32) + m-sum(311) + m-miss(2)
                ;; + ob-sum(14) + ob-empty(3) + opt-sum(7) + c-empty(4) + c-sum(115) = 564
                (+ (+ (+ (+ v-sum v-oob) (+ bs-sum m-sum))
                      (+ (+ m-miss ob-sum) (+ ob-empty opt-sum)))
                   (+ c-empty c-sum))))))))))

(define-test std-borrow-apis-all
  (and (= (sizeof (Option (Ref Pair))) 8)
       (= (sizeof (Option (Mut Pair))) 8)
       (= (run-std-borrows) 564)))
"#,
    );

    let out = run_bedrockc(
        &ws,
        &["test", "--mode", "both", "--no-cache", mod_p.to_str().unwrap()],
    );
    assert_ok(&out, "bedrockc test --mode both std_borrows.rkt");

    if let Some(mval) = run_racket_model_fn(&ws, &mod_p, "run-std-borrows") {
        assert_eq!(mval, "564", "Racket model mismatch for std_borrows");
    }

    // Negative: mutating Vec while holding a `vec-get` borrow must be rejected!
    assert_check_fails(
        &ws,
        "neg_vec_get_mutate_while_borrowed.rkt",
        r#"#lang bedrock
(require bedrock/std/option bedrock/std/vec)
(define-fn (bad) -> u64
  (var [v : (Vec u64) (vec-new #:types (u64))])
  (vec-push! v 1)
  (let ([opt (vec-get v 0)])
    (vec-push! v 2)
    (match opt
      [(Some r) (deref r)]
      [(None) 0])))
"#,
        "borrow",
        "mutate Vec while holding vec-get borrow",
    );

    // Negative: mutating HashMap while holding a `hashmap-get` borrow must be rejected!
    assert_check_fails(
        &ws,
        "neg_hashmap_get_mutate_while_borrowed.rkt",
        r#"#lang bedrock
(require bedrock/std/option bedrock/std/hashmap)
(define-fn (bad) -> u64
  (var [m : (HashMap u64 u64) (hashmap-new #:types (u64 u64))])
  (hashmap-insert! m 1 10 hash-u64 eq-u64)
  (let ([k : u64 1])
    (let ([opt (hashmap-get m k hash-u64 eq-u64)])
      (hashmap-insert! m 2 20 hash-u64 eq-u64)
      (match opt
        [(Some r) (deref r)]
        [(None) 0]))))
"#,
        "borrow",
        "mutate HashMap while holding hashmap-get borrow",
    );

    let _ = fs::remove_dir_all(&ws);
}
