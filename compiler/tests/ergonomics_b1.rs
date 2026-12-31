//! Wave B1 integration tests:
//!   1. Contextual / bidirectional integer literal typing (`let`, `let*`, `var`, `while`, `loop`,
//!      `if`, `match`, `switch`, `handle`, binary ops, generic structs/unions/calls, `array-make`,
//!      `arena-alloc-slice`, index positions, and strict backwards-compatibility guards).
//!   2. `let-else` (block + statement forms, `#:ref`/`#:mut`, strict `Never` divergence check,
//!      resource drops on divergence) and `if-let`/`when-let` `([pat expr])` syntax polish.
//!   3. Error & Option propagation `(try? expr)` and `(try-or expr AbortEff)` with native + interp
//!      execution parity.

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

struct TempWs {
    dir: PathBuf,
}

impl TempWs {
    fn new(label: &str) -> Self {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "bedrock-ergonomics-b1-{}-{}-{}",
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
        ] {
            cmd.env_remove(var);
        }
        cmd.output().expect("run bedrockc")
    }

    fn bedrockc_with_racket(&self, args: &[&str]) -> Output {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_bedrockc"));
        cmd.args(args).current_dir(&self.dir);
        for var in [
            "BEDROCK_PROOF_CACHE_DIR",
            "BEDROCK_BUILD_CACHE_DIR",
            "BEDROCK_PROOF_DB",
        ] {
            cmd.env_remove(var);
        }
        cmd.output().expect("run bedrockc")
    }
}

impl Drop for TempWs {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }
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

fn assert_err_contains(out: &Output, expected: &str, label: &str) {
    if out.status.success() {
        panic!(
            "{} unexpectedly succeeded (expected error containing {:?})\nstdout:\n{}",
            label,
            expected,
            String::from_utf8_lossy(&out.stdout),
        );
    }
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    assert!(
        combined.contains(expected),
        "{} output did not contain {:?}:\n{}",
        label,
        expected,
        combined,
    );
}

fn run_test_both(ws: &TempWs, file: &Path, label: &str) {
    let out = ws.bedrockc_no_racket(&[
        "test",
        "--mode",
        "both",
        "--no-cache",
        file.to_str().unwrap(),
    ]);
    assert_ok(&out, label);
}

// ============================================================================
// Part 1: Contextual / Bidirectional Integer Literal Typing
// ============================================================================

#[test]
fn contextual_int_typing_positive_native_and_interp() {
    let ws = TempWs::new("ctx-int-pos");
    let p = ws.write(
        "ctx_int.rkt",
        r#"#lang bedrock
(require "bedrock/std/option.rkt")

(define-const LIMIT : u32 100)

(define-struct Pair #:forall (T)
  [a : T]
  [b : T])

(define-struct Rec
  [count : u32]
  [tag : u8])

(define-union Two #:forall (T)
  (Both [x : T] [y : T])
  (Empty))

(define-effect Bail #:abort)

(define-fn (take-u32 [x : u32]) -> u32 (+ x 1))
(define-fn (take-u8 [x : u8]) -> u8 (+ x 1))
(define-fn (pick-first #:forall (T) [a : T] [b : T]) -> T a)
(define-fn (make-u16) -> u16 7)

;; 1. let, let*, var, while, loop without integer type annotations
(define-fn (sum-while [n : u64]) -> u64
  (var [i 0] [acc 0])
  (while (< i n)
    (set! acc (+ acc i))
    (set! i (+ i 1)))
  acc)

(define-fn (sum-loop [n : u32]) -> u32
  (loop ([i 0] [acc 0])
    (if (< i n)
        (recur (+ i 1) (+ acc i))
        acc)))

(define-fn (loop-recur-only [n : u32] [v : u64]) -> u64
  (loop ([i 0] [acc 0])
    (if (< i n)
        (recur (+ i 1) v)
        acc)))

(define-fn (let-hints [r : (Ref Rec)] [arr : (Ref (Array u32 4))]) -> u32
  (let ([a 0]
        [b (+ 1 2)]
        [c 10]
        [d 5]
        [e 3])
    (let* ([x 0]
           [y : u32 (+ x 1)]
           [z (+ y 2)])
      ;; shadowing inner `a` as i64 must NOT conflict with outer `a` as u32!
      (let ([a : i64 999])
        (ignore a))
      (+ (+ (+ a (field r count))
            (+ b (array-ref arr (+ 1 1))))
         (+ (+ (take-u32 c) (+ d LIMIT))
            (+ (+ e z) (if (= x 0) 1 2)))))))

(define-fn (let-from-return [flag : bool]) -> u16
  (let ([x (+ 3 4)])
    (if flag
        (return x)
        (make-u16))))

(define-fn (let-from-containers [r : (Mut Rec)] [arr : (Mut (Array u8 4))]) -> u8
  (let ([t 1]
        [e 2])
    (set-field! r tag t)
    (array-set! arr (+ 0 1) e)
    (array-ref arr (+ 0 1))))

(define-fn (let-negative-signed [x : i32]) -> i32
  (let ([neg-one -1])
    (+ x neg-one)))

(define-fn (let-cast-compatible [x : u32]) -> u8
  (let ([v 20])
    (let ([_sum (+ v x)])
      (trunc u8 v))))

;; 2. Compound untyped int expressions in if, match, switch, handle, binary ops, min/max/clamp
(define-fn (branches-untyped-first [c : bool] [opt : (Option u32)] [k : u8] [x : u32]) -> u32
  (let ([v-if (if c (+ 1 2) x)]
        [v-if2 (if c (begin (ignore 0) (+ 2 3)) x)]
        [v-match (match opt
                   [(None) (+ 10 20)]
                   [(Some v) v])]
        [v-switch (switch k
                    [0 (+ 1 1)]
                    [1 (if c 3 4)]
                    [_ x])]
        [v-handle (handle (begin (if c (perform Bail) (void)) (+ 5 6))
                    [(Bail) x])]
        [v-ops (+ (min (+ 1 2) x)
                  (clamp (+ 0 1) 0 x))])
    (if (= (+ 1 2) x)
        v-if
        (+ (+ v-if2 v-match) (+ (+ v-switch v-handle) v-ops)))))

;; 3. Generic StructMake, StructMakeNamed, UnionMake, Call with untyped int exprs
(define-fn (generic-defer [x : u64]) -> u64
  (let ([p1 (Pair 0 x)]
        [p2 (Pair (+ 1 2) x)]
        [p3 (Pair #:a (+ 3 4) #:b x)]
        [p4 (Pair #:b x #:a 5)]
        [u1 (Both (+ 1 1) x)]
        [c1 (pick-first (+ 2 3) x)])
    (let ([uv (match u1
                [(Both a b) (+ a b)]
                [(Empty) 0])])
      (+ (+ (+ (field p1 a) (field p2 a))
            (+ (field p3 a) (field p4 a)))
         (+ uv c1)))))

;; 4. ArrayMake, arena-alloc-slice, slice/array/for-index compound index expressions
(define-fn (arrays-and-arena [x : u8]) -> u8
  (let ([arr (array-make (+ 1 1) 3 x 5)])
    (with-arena (a)
      (let ([buf : (In a (Slice u8 4)) (arena-alloc-slice a 4 (+ 1 2))])
        (let-view ([s (in-deref buf)])
          (let-view ([e (slice-at s (+ 1 1))])
            (var [tot 0])
            (for-index ([i (+ 1 1)])
              (set! tot (+ tot (array-ref arr i))))
            (+ (+ (deref e) (array-ref arr (+ 1 1)))
               (+ tot (take-u8 0)))))))))

;; 5. i64 fallback preserved when no concrete hint exists
(define-fn (default-i64-fallback) -> i64
  (let ([a 10]
        [b (+ 20 30)])
    (let ([c (match (None #:types (i64))
               [(None) 1]
               [(Some v) v])])
      (+ a (+ b c)))))

(define-test ctx-int-all
  (var [r (Rec 10 0)])
  (let ([arr-u32 (array-make 1 2 (trunc u32 3) 4)]
        [arr-u8 (array-make 0 0 0 (trunc u8 0))])
    (var [marr arr-u8])
    (and (= (sum-while 5) 10)
         (= (sum-loop 5) 10)
         (= (loop-recur-only 3 42) 42)
         (= (let-hints r arr-u32) 139)
         (= (let-from-return #t) 7)
         (= (let-from-return #f) 7)
         (= (let-from-containers r marr) 2)
         (= (let-negative-signed 10) 9)
         (= (let-cast-compatible 100) 20)
         (= (branches-untyped-first #t (None) 0 50) 91)
         (= (branches-untyped-first #f (Some 7) 0 50) 74)
         (= (generic-defer 10) 32)
         (= (arrays-and-arena 4) 13)
         (= (default-i64-fallback) 61))))
"#,
    );

    run_test_both(&ws, &p, "contextual int typing positive tests");
}

#[test]
fn contextual_int_typing_backwards_compat_guards() {
    let ws = TempWs::new("ctx-int-guards");

    // 1. Negative literal in init MUST NOT infer unsigned type
    let neg_unsigned = ws.write(
        "neg_unsigned.rkt",
        r#"#lang bedrock
(define-fn (bad [x : u64]) -> u64
  (let ([a -1])
    (+ a x)))
"#,
    );
    let out = ws.bedrockc_no_racket(&["check", "--no-cache", neg_unsigned.to_str().unwrap()]);
    assert_err_contains(&out, "type mismatch", "negative literal rejected for u64");

    // 2. Conflicting hints MUST fall back to i64 and report normal type error
    let conflict = ws.write(
        "conflict.rkt",
        r#"#lang bedrock
(define-fn (take-u32 [x : u32]) -> u32 x)
(define-fn (take-u64 [x : u64]) -> u64 x)
(define-fn (bad) -> u64
  (let ([a 0])
    (ignore (take-u32 a))
    (take-u64 a)))
"#,
    );
    let out = ws.bedrockc_no_racket(&["check", "--no-cache", conflict.to_str().unwrap()]);
    assert_err_contains(&out, "type mismatch", "conflicting hints report type error");

    // 3. Direct trunc width incompatibility guard: hint u16 conflicts with (trunc u32 x)
    let bad_trunc = ws.write(
        "bad_trunc.rkt",
        r#"#lang bedrock
(define-fn (bad [y : u16]) -> u16
  (let ([x 0])
    (ignore (trunc u32 x))
    (+ x y)))
"#,
    );
    let out = ws.bedrockc_no_racket(&["check", "--no-cache", bad_trunc.to_str().unwrap()]);
    assert_err_contains(&out, "type mismatch", "trunc width guard preserves type error");

    // 4. Direct zext width incompatibility guard: hint u64 conflicts with (zext u32 x)
    let bad_zext = ws.write(
        "bad_zext.rkt",
        r#"#lang bedrock
(define-fn (bad [y : u64]) -> u64
  (let ([x 0])
    (ignore (zext u32 x))
    (+ x y)))
"#,
    );
    let out = ws.bedrockc_no_racket(&["check", "--no-cache", bad_zext.to_str().unwrap()]);
    assert_err_contains(&out, "zext", "zext width guard rejects incompatible widening");

    // 5. No concrete hint falls back to i64 (must not silently match bool)
    let i64_fallback_err = ws.write(
        "i64_fallback_err.rkt",
        r#"#lang bedrock
(define-fn (bad) -> bool
  (let ([x 0])
    x))
"#,
    );
    let out = ws.bedrockc_no_racket(&["check", "--no-cache", i64_fallback_err.to_str().unwrap()]);
    assert_err_contains(&out, "expected `bool`, got `i64`", "fallback remains i64");
}

// ============================================================================
// Part 2: `let-else` & `if-let`/`when-let` Polish
// ============================================================================

#[test]
fn let_else_and_if_when_let_positive_native_and_interp() {
    let ws = TempWs::new("let-else-pos");
    let p = ws.write(
        "let_else.rkt",
        r#"#lang bedrock
(require "bedrock/std/option.rkt"
         "bedrock/std/result.rkt")

(define-effect AbortEmpty #:abort)

;; Track drops with a static atomic counter to verify clean resource drops on divergence!
(define-static DROP_COUNT : AtomicU64)

(define-fn (drop-token [t : (Mut Token)]) -> Unit
  (ignore (atomic-fetch-add! (static-ref DROP_COUNT) 1))
  (void))

(define-struct Token #:drop drop-token
  [id : u64])

(define-struct Counter
  [val : u64])

;; 1. let-else statement form with ([pat expr]) and (pat expr), chained
(define-fn (stmt-let-else [a : (Option u64)] [b : (Option u64)]) -> u64
  (let-else ([(Some x) a]) (return 100))
  (let-else ((Some y) b) (return 200))
  (+ x y))

;; 2. let-else block form with ([pat expr]) and (pat expr)
(define-fn (block-let-else [a : (Option u64)] [b : (Option u64)]) -> u64
  (let ([v1 (let-else ([(Some x) a]) (return 10)
              (+ x 1))]
        [v2 (let-else ((Some y) b) (return 20)
              (+ y 2))])
    (+ v1 v2)))

;; 3. let-else with #:ref and #:mut
(define-fn (let-else-ref-mut [opt : (Mut (Option Counter))]) -> u64
  (let-else #:mut ([(Some c) opt]) (return 0))
  (set-field! c val (+ (field c val) 5))
  (field c val))

(define-fn (let-else-ref-read [opt : (Ref (Option Counter))]) -> u64
  (let-else #:ref ([(Some c) opt]) (return 99))
  (field c val))

;; 4. let-else diverging via break and abort effect
(define-fn (let-else-loop-break [a : (Option u64)]) -> u64
  (loop ([i : u64 0] [acc : u64 0])
    (if (= i 3)
        acc
        (begin
          (let-else ([(Some v) a]) (break 777))
          (recur (+ i 1) (+ acc v))))))

(define-fn (let-else-abort [a : (Option u64)]) -> u64 #:effects (AbortEmpty)
  (let-else ([(Some v) a]) (perform AbortEmpty))
  (+ v 1))

;; 5. Resource drop verification on let-else divergence (outer Token + Err(Token) payload!)
(define-fn (let-else-drops-on-diverge [res : (Result u64 Token)]) -> u64
  (let ([outer (Token 1)])
    (let-else ([(Ok v) res]) (return 0))
    (+ v (field outer id))))

;; 6. if-let and when-let accepting BOTH (pat expr) and ([pat expr]) + #:ref/#:mut
(define-fn (if-when-let-forms [a : (Option u64)] [b : (Mut (Option Counter))]) -> u64
  (let ([r1 (if-let ((Some x) a) (+ x 10) 0)]
        [r2 (if-let ([(Some x) a]) (+ x 20) 1)])
    (when-let #:mut ((Some c) b)
      (set-field! c val (+ (field c val) 1)))
    (when-let #:mut ([(Some c) b])
      (set-field! c val (+ (field c val) 2)))
    (let ([r3 (if-let #:ref ([(Some c) b]) (field c val) 0)])
      (+ (+ r1 r2) r3))))

(define-test let-else-and-if-when-let
  (var [c1 (Some (Counter 10))]
       [c2 (None #:types (Counter))]
       [c3 (Some (Counter 5))])
  (let ([before (atomic-load (static-ref DROP_COUNT))])
    (let ([d-err (let-else-drops-on-diverge (Err (Token 2)))]
          [after-err (atomic-load (static-ref DROP_COUNT))]
          [d-ok (let-else-drops-on-diverge (Ok 41))]
          [after-ok (atomic-load (static-ref DROP_COUNT))]
          [h-ok (handle (let-else-abort (Some 9)) [(AbortEmpty) 555])]
          [h-ab (handle (let-else-abort (None)) [(AbortEmpty) 555])])
      (and (= (stmt-let-else (Some 3) (Some 4)) 7)
           (= (stmt-let-else (None) (Some 4)) 100)
           (= (stmt-let-else (Some 3) (None)) 200)
           (= (block-let-else (Some 3) (Some 4)) 10)
           (= (block-let-else (None) (Some 4)) 10)
           (= (block-let-else (Some 3) (None)) 20)
           (= (let-else-ref-mut c1) 15)
           (= (let-else-ref-read c1) 15)
           (= (let-else-ref-mut c2) 0)
           (= (let-else-ref-read c2) 99)
           (= (let-else-loop-break (Some 5)) 15)
           (= (let-else-loop-break (None)) 777)
           (= h-ok 10)
           (= h-ab 555)
           ;; Err path drops BOTH outer Token and Err(Token) -> +2 drops
           (= d-err 0)
           (= (- after-err before) 2)
           ;; Ok path drops outer Token -> +1 drop
           (= d-ok 42)
           (= (- after-ok after-err) 1)
           ;; if-let / when-let both syntaxes
           (= (if-when-let-forms (Some 5) c3) 48)
           (= (if-when-let-forms (None) c2) 1)))))
"#,
    );

    run_test_both(&ws, &p, "let-else and if-let/when-let positive tests");
}

#[test]
fn let_else_rejects_non_diverging_else() {
    let ws = TempWs::new("let-else-neg");

    // 1. Plain integer literal else branch
    let p1 = ws.write(
        "non_div_int.rkt",
        r#"#lang bedrock
(require "bedrock/std/option.rkt")
(define-fn (bad [o : (Option u64)]) -> u64
  (let-else ([(Some x) o]) 0)
  x)
"#,
    );
    let out = ws.bedrockc_no_racket(&["check", "--no-cache", p1.to_str().unwrap()]);
    assert_err_contains(&out, "must diverge", "let-else rejects int literal else");

    // 2. Unit `(void)` else branch
    let p2 = ws.write(
        "non_div_unit.rkt",
        r#"#lang bedrock
(require "bedrock/std/option.rkt")
(define-fn (bad [o : (Option u64)]) -> Unit
  (let-else ([(Some _x) o]) (void))
  (void))
"#,
    );
    let out = ws.bedrockc_no_racket(&["check", "--no-cache", p2.to_str().unwrap()]);
    assert_err_contains(&out, "must diverge", "let-else rejects void else");

    // 3. Partially diverging `if` else branch (one branch returns, one does not)
    let p3 = ws.write(
        "non_div_if.rkt",
        r#"#lang bedrock
(require "bedrock/std/option.rkt")
(define-fn (bad [c : bool] [o : (Option u64)]) -> u64
  (let-else ([(Some x) o]) (if c (return 0) 1))
  x)
"#,
    );
    let out = ws.bedrockc_no_racket(&["check", "--no-cache", p3.to_str().unwrap()]);
    assert_err_contains(&out, "must diverge", "let-else rejects partially diverging if");

    // 4. Non-abort (`#:call`) effect in else branch
    let p4 = ws.write(
        "non_div_call_eff.rkt",
        r#"#lang bedrock
(require "bedrock/std/option.rkt")
(define-effect (Log [n : u64]) -> Unit #:call)
(define-fn (bad [o : (Option u64)]) -> u64 #:effects (Log)
  (let-else ([(Some x) o]) (perform Log 1))
  x)
"#,
    );
    let out = ws.bedrockc_no_racket(&["check", "--no-cache", p4.to_str().unwrap()]);
    assert_err_contains(&out, "must diverge", "let-else rejects #:call effect else");
}

// ============================================================================
// Part 3: `(try? expr)` and `(try-or expr AbortEff)`
// ============================================================================

#[test]
fn try_and_try_or_positive_native_and_interp() {
    let ws = TempWs::new("try-pos");
    let p = ws.write(
        "try_sugar.rkt",
        r#"#lang bedrock
(require "bedrock/std/option.rkt"
         "bedrock/std/result.rkt")

(define-effect Fail #:abort)
(define-effect (FailCode [code : u32]) #:abort)

;; Custom Option-like and Result-like unions
(define-union MaybeVal #:forall (T)
  (MNone)
  (MSome [v : T]))

(define-union ParseRes #:forall (T E)
  (ParseOk [v : T])
  (ParseErr [e : E]))

(define-static TRY_DROPS : AtomicU64)
(define-fn (drop-guard [g : (Mut Guard)]) -> Unit
  (ignore (atomic-fetch-add! (static-ref TRY_DROPS) 1))
  (void))
(define-struct Guard #:drop drop-guard
  [tag : u64])

;; 1. try? on std Result (chaining + contextual int typing!)
(define-fn (checked-div [a : u64] [b : u64]) -> (Result u64 u32)
  (if (= b 0)
      (Err 1)
      (Ok (/ a b))))

(define-fn (div-chain [a : u64] [b : u64] [c : u64]) -> (Result u64 u32)
  (let ([acc 0])
    (let ([x (try? (checked-div a b))]
          [y (try? (checked-div a c))])
      (Ok (+ acc (+ x y))))))

;; 2. try? inside a generic function
(define-fn (generic-try-add #:forall (E)
                            [a : (Result u64 E)]
                            [b : (Result u64 E)]) -> (Result u64 E)
  (let ([x (try? a)]
        [y (try? b)])
    (Ok (+ x y))))

;; 3. try? with resource cleanup on early return
(define-fn (try-drops-guard [r : (Result u64 u32)]) -> (Result u64 u32)
  (let ([g (Guard 10)])
    (let ([v (try? r)])
      (Ok (+ v (field g tag))))))

;; 4. try? on std Option
(define-fn (opt-half [x : u64]) -> (Option u64)
  (if (= (rem x 2) 0)
      (Some (/ x 2))
      (None)))

(define-fn (opt-quarter [x : u64]) -> (Option u64)
  (let ([h (try? (opt-half x))])
    (let ([q (try? (opt-half h))])
      (Some q))))

;; 5. try? on custom Option-like and Result-like unions
(define-fn (custom-maybe [m : (MaybeVal u32)]) -> (MaybeVal u32)
  (let ([v (try? m)])
    (MSome (+ v 1))))

(define-fn (custom-parse [r : (ParseRes u32 u32)]) -> (ParseRes u64 u32)
  (let ([v (try? r)])
    (ParseOk (zext u64 v))))

;; 6. try-or bridging Option -> 0-arg abort effect
(define-fn (opt-to-eff [o : (Option u64)]) -> u64 #:effects (Fail)
  (let ([v (try-or o Fail)])
    (+ v 10)))

;; 7. try-or bridging Result -> 1-arg payload-bearing abort effect
(define-fn (res-to-payload-eff [a : u64] [b : u64]) -> u64 #:effects (FailCode)
  (let ([q (try-or (checked-div a b) FailCode)])
    (+ q 1)))

;; 8. try-or bridging Result (with resource Err!) -> 0-arg abort effect (drops Err cleanly)
(define-fn (res-guard-to-unit-eff [r : (Result u64 Guard)]) -> u64 #:effects (Fail)
  (let ([v (try-or r Fail)])
    (+ v 2)))

(define-test try-and-try-or-all
  (let ([d0 (atomic-load (static-ref TRY_DROPS))])
    (let ([r-ok (div-chain 20 4 5)]
          [r-err1 (div-chain 20 0 5)]
          [r-err2 (div-chain 20 4 0)]
          [g-ok (generic-try-add #:types (u32) (Ok 3) (Ok 4))]
          [g-err (generic-try-add #:types (u32) (Ok 3) (Err 9))]
          [tr-err (try-drops-guard (Err 7))]
          [d1 (atomic-load (static-ref TRY_DROPS))]
          [tr-ok (try-drops-guard (Ok 5))]
          [d2 (atomic-load (static-ref TRY_DROPS))]
          [o-ok (opt-quarter 20)]
          [o-none (opt-quarter 18)]
          [cm-ok (custom-maybe (MSome 41))]
          [cm-none (custom-maybe (MNone))]
          [cp-ok (custom-parse (ParseOk 12))]
          [cp-err (custom-parse (ParseErr 99))]
          [eff-o1 (handle (opt-to-eff (Some 5)) [(Fail) 999])]
          [eff-o2 (handle (opt-to-eff (None)) [(Fail) 999])]
          [eff-r1 (handle (res-to-payload-eff 10 2) [(FailCode c) (zext u64 c)])]
          [eff-r2 (handle (res-to-payload-eff 10 0) [(FailCode c) (+ (zext u64 c) 100)])]
          [eff-g1 (handle (res-guard-to-unit-eff (Ok 8)) [(Fail) 50])]
          [eff-g2 (handle (res-guard-to-unit-eff (Err (Guard 77))) [(Fail) 50])]
          [d3 (atomic-load (static-ref TRY_DROPS))])
      (and (= (result-unwrap-or r-ok 0) 9)
           (result-is-err? r-err1)
           (result-is-err? r-err2)
           (= (result-unwrap-or g-ok 0) 7)
           (result-is-err? g-err)
           (result-is-err? tr-err)
           (= (- d1 d0) 1)
           (= (result-unwrap-or tr-ok 0) 15)
           (= (- d2 d1) 1)
           (= (option-unwrap-or o-ok 0) 5)
           (option-is-none? o-none)
           (match cm-ok [(MSome v) (= v 42)] [(MNone) #f])
           (match cm-none [(MSome _) #f] [(MNone) #t])
           (match cp-ok [(ParseOk v) (= v 12)] [(ParseErr _) #f])
           (match cp-err [(ParseOk _) #f] [(ParseErr e) (= e 99)])
           (= eff-o1 15)
           (= eff-o2 999)
           (= eff-r1 6)
           (= eff-r2 101)
           (= eff-g1 10)
           (= eff-g2 50)
           ;; Err(Guard) payload dropped cleanly on 0-arg try-or abort
           (= (- d3 d2) 1)))))
"#,
    );

    run_test_both(&ws, &p, "try? and try-or positive tests");
}

#[test]
fn try_and_try_or_negative_checks() {
    let ws = TempWs::new("try-neg");

    // 1. try? error type mismatch rejected
    let p1 = ws.write(
        "err_mismatch.rkt",
        r#"#lang bedrock
(require "bedrock/std/result.rkt")
(define-fn (bad [r : (Result u64 u8)]) -> (Result u64 u32)
  (Ok (try? r)))
"#,
    );
    let out = ws.bedrockc_no_racket(&["check", "--no-cache", p1.to_str().unwrap()]);
    assert_err_contains(&out, "error type mismatch", "try? rejects error type mismatch");

    // 2. try? Option inside Result-returning function rejected
    let p2 = ws.write(
        "opt_in_res.rkt",
        r#"#lang bedrock
(require "bedrock/std/option.rkt"
         "bedrock/std/result.rkt")
(define-fn (bad [o : (Option u64)]) -> (Result u64 u32)
  (Ok (try? o)))
"#,
    );
    let out = ws.bedrockc_no_racket(&["check", "--no-cache", p2.to_str().unwrap()]);
    assert_err_contains(&out, "cannot propagate", "try? rejects Option inside Result fn");

    // 3. try? inside non-union-returning fn rejected
    let p3 = ws.write(
        "try_in_i64.rkt",
        r#"#lang bedrock
(require "bedrock/std/option.rkt")
(define-fn (bad [o : (Option u64)]) -> u64
  (try? o))
"#,
    );
    let out = ws.bedrockc_no_racket(&["check", "--no-cache", p3.to_str().unwrap()]);
    assert_err_contains(&out, "Result- or Option-like union", "try? rejects non-union return fn");

    // 4. try? inside closure rejected
    let p4 = ws.write(
        "try_in_lambda.rkt",
        r#"#lang bedrock
(require "bedrock/std/option.rkt")
(define-fn (apply-f [f : (Fn ([o : (Option u64)]) -> u64)] [o : (Option u64)]) -> u64
  (f o))
(define-fn (bad [o : (Option u64)]) -> (Option u64)
  (Some (apply-f (lambda ([x : (Option u64)]) (try? x)) o)))
"#,
    );
    let out = ws.bedrockc_no_racket(&["check", "--no-cache", p4.to_str().unwrap()]);
    assert_err_contains(&out, "closure", "try? rejects inside closure");

    // 5. try? inside define-test rejected
    let p5 = ws.write(
        "try_in_test.rkt",
        r#"#lang bedrock
(require "bedrock/std/option.rkt")
(define-test bad-t
  (= (try? (Some 1)) 1))
"#,
    );
    let out = ws.bedrockc_no_racket(&["check", "--no-cache", p5.to_str().unwrap()]);
    assert_err_contains(&out, "define-test", "try? rejects inside define-test");

    // 6. try? inside #:call handler rejected
    let p6 = ws.write(
        "try_in_call_handler.rkt",
        r#"#lang bedrock
(require "bedrock/std/option.rkt")
(define-effect (Ask) -> u64 #:call)
(define-fn (do-ask) -> u64 #:effects (Ask) (perform Ask))
(define-fn (bad [o : (Option u64)]) -> (Option u64)
  (Some (handle (do-ask) [(Ask) (try? o)])))
"#,
    );
    let out = ws.bedrockc_no_racket(&["check", "--no-cache", p6.to_str().unwrap()]);
    assert_err_contains(&out, "handler", "try? rejects inside #:call handler");

    // 7. try-or with non-abort effect rejected
    let p7 = ws.write(
        "try_or_non_abort.rkt",
        r#"#lang bedrock
(require "bedrock/std/option.rkt")
(define-effect (Ping) -> Unit #:call)
(define-fn (bad [o : (Option u64)]) -> u64 #:effects (Ping)
  (try-or o Ping))
"#,
    );
    let out = ws.bedrockc_no_racket(&["check", "--no-cache", p7.to_str().unwrap()]);
    assert_err_contains(&out, "#:abort", "try-or rejects #:call effect");

    // 8. try-or on Option with 1-arg abort effect rejected
    let p8 = ws.write(
        "try_or_opt_payload.rkt",
        r#"#lang bedrock
(require "bedrock/std/option.rkt")
(define-effect (FailCode [c : u32]) #:abort)
(define-fn (bad [o : (Option u64)]) -> u64 #:effects (FailCode)
  (try-or o FailCode))
"#,
    );
    let out = ws.bedrockc_no_racket(&["check", "--no-cache", p8.to_str().unwrap()]);
    assert_err_contains(&out, "0-argument", "try-or rejects 1-arg effect on Option");

    // 9. try-or on Result with mismatched payload type rejected
    let p9 = ws.write(
        "try_or_res_mismatch.rkt",
        r#"#lang bedrock
(require "bedrock/std/result.rkt")
(define-effect (FailCode [c : u32]) #:abort)
(define-fn (bad [r : (Result u64 u8)]) -> u64 #:effects (FailCode)
  (try-or r FailCode))
"#,
    );
    let out = ws.bedrockc_no_racket(&["check", "--no-cache", p9.to_str().unwrap()]);
    assert_err_contains(&out, "type mismatch", "try-or rejects payload type mismatch");

    // 10. try-or enforces effect declaration via effects.rs
    let p10 = ws.write(
        "try_or_undeclared_eff.rkt",
        r#"#lang bedrock
(require "bedrock/std/option.rkt")
(define-effect Fail #:abort)
(define-fn (bad [o : (Option u64)]) -> u64
  (try-or o Fail))
"#,
    );
    let out = ws.bedrockc_no_racket(&["check", "--no-cache", p10.to_str().unwrap()]);
    assert_err_contains(&out, "effects", "try-or enforces effect declaration");

    // 11. try? inside define-view rejected
    let p11 = ws.write(
        "try_in_view.rkt",
        r#"#lang bedrock
(require "bedrock/std/option.rkt")
(define-view (bad-view [o : (Ref (Option u64))]) -> ([x : u64])
  (let ([v (try? o)])
    (yield v)))
"#,
    );
    let out = ws.bedrockc_no_racket(&["check", "--no-cache", p11.to_str().unwrap()]);
    assert_err_contains(&out, "define-view", "try? rejects inside define-view");
}

#[test]
fn macros_and_racket_expander_support_b1_forms() {
    let ws = TempWs::new("macros-and-racket-b1");

    // 1. Native zero-Racket `syntax-rules` macros expanding to `let-else`, `if-let ([pat expr])`, `try?`, `try-or`
    let p_native = ws.write(
        "macro_b1.rkt",
        r#"#lang bedrock
(require "bedrock/std/option.rkt"
         "bedrock/std/result.rkt")

(define-effect Fail #:abort)

(define-syntax-rule (unwrap-or-zero opt)
  (if-let ([(Some v) opt]) v 0))

(define-syntax-rule (require-some! x opt)
  (let-else ([(Some x) opt]) (return 999)))

(define-fn (use-macros [a : (Option u64)] [b : (Option u64)]) -> u64
  (require-some! x a)
  (+ x (unwrap-or-zero b)))

(define-syntax-rule (try-add r1 r2)
  (Ok (+ (try? r1) (try? r2))))

(define-fn (use-try-macro [r1 : (Result u64 u32)] [r2 : (Result u64 u32)]) -> (Result u64 u32)
  (try-add r1 r2))

(define-syntax-rule (or-fail opt)
  (try-or opt Fail))

(define-fn (use-try-or-macro [o : (Option u64)]) -> u64 #:effects (Fail)
  (+ (or-fail o) 1))

(define-test macro-b1-all
  (and (= (use-macros (Some 10) (Some 5)) 15)
       (= (use-macros (Some 10) (None)) 10)
       (= (use-macros (None) (Some 5)) 999)
       (= (result-unwrap-or (use-try-macro (Ok 3) (Ok 4)) 0) 7)
       (result-is-err? (use-try-macro (Ok 3) (Err 1)))
       (= (handle (use-try-or-macro (Some 8)) [(Fail) 77]) 9)
       (= (handle (use-try-or-macro (None)) [(Fail) 77]) 77)))
"#,
    );
    run_test_both(&ws, &p_native, "native syntax-rules macros with B1 forms");

    // 2. Racket expander (`bedrock/main.rkt` + `bedrock/expand-core-emit.rkt`) parity test
    //    triggered via a procedural `syntax-case` macro.
    let p_racket = ws.write(
        "racket_b1.rkt",
        r#"#lang bedrock
(require (for-syntax racket/base)
         "bedrock/std/option.rkt"
         "bedrock/std/result.rkt")

(define-syntax (id-macro stx)
  (syntax-case stx ()
    [(_ e) #'e]))

(define-effect Bail #:abort)
(define-effect (BailCode [c : u32]) #:abort)

(define-fn (rkt-forms [a : (Option u64)] [b : (Option u64)]) -> u64
  (let-else ([(Some x) a]) (return 100))
  (let ([y (let-else ((Some z) b) (return 200)
             (+ z 1))]
        [w (if-let ([(Some k) b]) k 0)])
    (id-macro (+ (+ x y) w))))

(define-fn (rkt-try-res [r : (Result u64 u32)]) -> (Result u64 u32)
  (let ([v (try? r)])
    (Ok (+ v 10))))

(define-fn (rkt-try-or [o : (Option u64)] [r : (Result u64 u32)]) -> u64 #:effects (Bail BailCode)
  (+ (try-or o Bail) (try-or r BailCode)))

(define-test racket-b1-all
  (and (= (rkt-forms (Some 5) (Some 3)) 12)
       (= (rkt-forms (None) (Some 3)) 100)
       (= (rkt-forms (Some 5) (None)) 200)
       (= (result-unwrap-or (rkt-try-res (Ok 7)) 0) 17)
       (result-is-err? (rkt-try-res (Err 2)))
       (= (handle (rkt-try-or (Some 4) (Ok 6)) [(Bail) 90] [(BailCode c) (zext u64 c)]) 10)
       (= (handle (rkt-try-or (None) (Ok 6)) [(Bail) 90] [(BailCode c) (zext u64 c)]) 90)
       (= (handle (rkt-try-or (Some 4) (Err 55)) [(Bail) 90] [(BailCode c) (zext u64 c)]) 55)))
"#,
    );
    let out = ws.bedrockc_with_racket(&[
        "test",
        "--mode",
        "both",
        "--no-cache",
        p_racket.to_str().unwrap(),
    ]);
    assert_ok(&out, "Racket expander parity with B1 forms");
}
