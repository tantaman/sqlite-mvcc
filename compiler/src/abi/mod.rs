pub mod parse;
pub mod codegen;

#[cfg(test)]
mod tests {
    use super::codegen::{emit_abi_llvm, EmitOptions};
    use super::parse::parse_abi_program;
    use std::path::PathBuf;

    fn temp_dir(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "bedrockc-test-{}-{}",
            tag,
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn test_abi_suite_positive_and_ir_checks() {
        let dir = temp_dir("abi-pos");
        std::fs::write(
            dir.join("record.brk"),
            r#"
(define-struct Pair #:layout c
  [v : i64]
  [cells : (Array u16 3)]
  [callback : (Callback (i64) i64)])
"#,
        )
        .unwrap();
        let entry = dir.join("suite.rkt");
        std::fs::write(
            &entry,
            r#"#lang bedrock/abi
(require bedrock/unsafe)
(include "record.brk")
(global [counter : i32] 0)
(thread-local [ticks : i64] 1)
(static [names : (Array (Ptr u8) 2)] (init "hello" "world"))

(define-callback (increment [x : i64]) -> i64
  (return (+ x 1)))

(define-fn (pair [x : i64]) -> Pair
  (return (make Pair (with v x) (with callback increment))))

(export-c (run [n : i64]) -> i64
  (var [p : Pair] (pair n))
  (var [out : i64] 0)
  (for ((var [i : i64] 0) (< i n) (inc! i))
    (switch (rem i 5)
      (arm (1) (continue))
      (arm (2 3) (add! out 10))
      (arm (else) (add! out (invoke p.callback i)) (break))))
  (when (= n 11) (goto done))
  (do (< out 0) (add! out 7))
  (label done (return out)))

(export-c (layout [n : i64]) -> i64
  (var [row : Pair] (init 0))
  (var [i : i32] 0)
  (var [base : (Ptr u16)] row.cells)
  (set! (at row.cells (post-inc! i)) 4)
  (add! (at row.cells (post-inc! i)) 6)
  (when (and (< i 0) (inc! i)) (return -1))
  (var [w : i64] 0)
  (when (mul-overflow! n 2 (addr w)) (return -2))
  (when (!= w (+ n n)) (return -3))
  (var [old : i32] (atomic-fetch-add! (addr counter) 1 relaxed))
  (atomic-store! (addr counter) old release)
  (add! ticks 2)
  (var [delta : i64] (- (addr (at row.cells 2)) base))
  (sub! ticks 2)
  (var [v : i64] (at (at names 1) 0))
  (return (+ (+ (+ (at base 0) (at base 1)) i)
             (+ (+ (sizeof Pair) delta) (+ v ticks)))))

(export-c (pick [i : u64]) -> i32
  (var [buf : (Array u8 5)] "abcd")
  (return (at buf i)))

(export-c (divide [i : i64] [j : i64]) -> i64
  (return (/ i j)))

(export-c (hinted [n : i64]) -> i64 #:inline always
  (var [i : i64] n)
  (when (unlikely (not (post-inc! i))) (return i))
  (return (if (likely (> i 1)) (+ i 10) (- i 10))))

(export-c (separate [n : i64]) -> i64 #:inline never
  (return (hinted n)))

(import-c snprintf ((Ptr u8) u64 (Ptr u8) ...) -> i32)
(export-c (varargs [v : i32]) -> i32
  (var [buf : (Array u8 32)] (init 0))
  (var [n : i32] (snprintf buf (size-of buf) "%d:%.1f" v 2.5))
  (return (+ (* 100 n) (at buf 1))))
"#,
        )
        .unwrap();

        let prog = parse_abi_program(&entry, 8).expect("parse suite");
        let opts = EmitOptions {
            triple: "arm64-apple-macosx".to_string(),
            datalayout: "e-m:o-i64:64-i128:128-n32:64-S128".to_string(),
            pointer_size: 8,
            ub_attrs: true,
            sanitize: None,
            frame_pointers: false,
            whole_program: true,
            opt_level: "-O2".to_string(),
            debug: false,
        };
        let cgus = emit_abi_llvm(&prog, &opts);
        let ir = &cgus[0].ir;
        for snippet in [
            "thread_local global",
            "atomicrmw add",
            "i32 (ptr, i64, ptr, ...)",
            "llvm.smul.with.overflow.i64",
            "switch i64",
            "getelementptr inbounds",
            "call i1 @llvm.expect.i1(",
            "br i1 %expect-false.",
            "define i64 @hinted(",
            "alwaysinline",
            "define i64 @separate(",
            "noinline",
        ] {
            assert!(ir.contains(snippet), "missing IR snippet: {}", snippet);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_abi_negative_cases() {
        let dir = temp_dir("abi-neg");
        let cases = [
            ("(export-c (unused) -> Unit (return))", "require bedrock/unsafe", false),
            ("(return (field a typo))", "no field", true),
            ("(return (at a 2))", "outside fixed array", true),
            ("(return (deref 1))", "dereferencing", true),
            ("(return (invoke 1 2))", "expected callback", true),
            ("(return (atomic-load (addr n) release))", "invalid atomic-load", true),
            ("(when n (return 1))", "missing return", true),
            ("(goto missing)", "unknown label", true),
            ("(continue)", "continue outside", true),
            ("(switch n (arm (1 1) (break))) (return 1)", "duplicate definition", true),
        ];
        for (i, (frag, expected, wrap)) in cases.iter().enumerate() {
            let f = dir.join(format!("neg_{}.rkt", i));
            let content = if *wrap {
                format!(
                    "#lang bedrock/abi\n(require bedrock/unsafe)\n(export-c (f [n : i32]) -> i32\n  (var [a : (Array i32 2)] (init 0))\n  {})",
                    frag
                )
            } else {
                format!("#lang bedrock/abi\n{}", frag)
            };
            std::fs::write(&f, content).unwrap();
            let err = parse_abi_program(&f, 8)
                .err()
                .unwrap_or_else(|| panic!("case {} unexpectedly succeeded", i));
            assert!(
                err.contains(expected),
                "case {}: expected {:?}, got {:?}",
                i,
                expected,
                err
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
