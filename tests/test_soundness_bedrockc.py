#!/usr/bin/env python3
import os
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BEDROCKC = os.environ.get("BEDROCKC_BIN", os.path.join(ROOT, "compiler/target/release/bedrockc"))

passed = 0
failed = 0
failures = []

def record(label, ok, detail=""):
    global passed, failed
    if ok:
        passed += 1
        print(f"  [PASS] {label}")
    else:
        failed += 1
        msg = f"  [FAIL] {label}" + (f" ({detail})" if detail else "")
        print(msg)
        failures.append((label, detail))

def run_cmd(cmd, env=None):
    p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env, cwd=ROOT)
    return p.returncode, p.stdout, p.stderr

def check_error(tmp, fname, src, label, build=False, extra_args=None, expect_substrings=None):
    p = os.path.join(tmp, fname)
    with open(p, "w") as f:
        f.write(src)
    args = [BEDROCKC, "build" if build else "check", p, "--no-cache"]
    if build:
        args += ["-o", os.path.join(tmp, fname + ".o")]
    if extra_args:
        args += extra_args
    rc, out, err = run_cmd(args)
    combined = (out + "\n" + err).strip()
    if rc == 0:
        record(label, False, "UNEXPECTEDLY SUCCEEDED!")
    else:
        # We check primarily that it rejected the program; also print error snippet if substrings didn't match
        if expect_substrings:
            missing = [s for s in expect_substrings if s.lower() not in combined.lower()]
            if missing:
                record(label, False, f"wrong error (missing {missing}): {combined.splitlines()[0][:180]}")
                return
        record(label, True)

def check_ok(tmp, fname, src, label, build=False, extra_args=None):
    p = os.path.join(tmp, fname)
    with open(p, "w") as f:
        f.write(src)
    out_o = os.path.join(tmp, fname + ".o")
    args = [BEDROCKC, "build" if build else "check", p, "--no-cache"]
    if build:
        args += ["-o", out_o]
    if extra_args:
        args += extra_args
    rc, out, err = run_cmd(args)
    combined = (out + "\n" + err).strip()
    record(label, rc == 0, combined[:300] if rc != 0 else "")
    return rc == 0, out_o, combined

tmp = tempfile.mkdtemp(prefix="bedrockc-soundness-")
try:
    print("\n=== 1. SMT & Obligation Soundness ===")

    check_error(tmp, "neg_immut_let_mut_param.rkt", """#lang bedrock
(define-fn (clobber! [x : (Mut u64)]) -> Unit (set! x 99))
(define-fn (bad [s : (Ref (Slice u8 n))] [n : u64]) -> u8
  #:requires (> n 1)
  (let ([i : u64 0])
    (clobber! i)
    (slice-ref s i)))
""", "1a.1 rejects passing immutable `let` integer as (Mut u64)", expect_substrings=["immutable"])

    check_error(tmp, "neg_immut_param_mut.rkt", """#lang bedrock
(define-fn (clobber! [x : (Mut u64)]) -> Unit (set! x 99))
(define-fn (bad [i : u64]) -> u64
  (clobber! i)
  i)
""", "1a.2 rejects passing immutable integer param as (Mut u64)", expect_substrings=["immutable"])

    check_error(tmp, "neg_immut_let_lam_mut.rkt", """#lang bedrock
(define-fn (run [f : (Fn () -> Unit)]) -> Unit (f))
(define-fn (clobber! [x : (Mut u64)]) -> Unit (set! x 99))
(define-fn (bad) -> u64
  (let ([i : u64 0])
    (run (lambda () (clobber! i)))
    i))
""", "1a.3 rejects mutably capturing immutable `let` integer in closure", expect_substrings=["immutable"])

    check_ok(tmp, "pos_var_mut_param.rkt", """#lang bedrock
(define-fn (inc! [x : (Mut u64)]) -> Unit (set! x (+ x 1)))
(define-fn (run [f : (Fn () -> Unit)]) -> Unit (f))
(define-fn (ok) -> u64
  (var [i : u64 0])
  (inc! i)
  (run (lambda () (inc! i)))
  i)
""", "1a.4 accepts Mut borrow & mutable capture of `(var [i : u64 0])`")

    check_error(tmp, "neg_signed_shr_lshr.rkt", """#lang bedrock
(define-fn (bad [x : i64]) -> i64
  #:requires (= x -2)
  #:ensures (= result 9223372036854775807)
  (shr x 1))
""", "1b.1 Z3 refutes logical-shift claim on signed `(shr -2 1)`", expect_substrings=["postcondition"])

    check_ok(tmp, "pos_signed_shr_ashr.rkt", """#lang bedrock
(define-fn (ok [x : i64]) -> i64
  #:requires (= x -2)
  #:ensures (= result -1)
  (shr x 1))
""", "1b.2 Z3 proves arithmetic shift `(= (shr -2 1) -1)` on i64")

    check_error(tmp, "neg_signed_slice_len.rkt", """#lang bedrock
(define-fn (bad [s : (Ref (Slice u8 n))] [n : i64]) -> u8
  #:requires (> n 0)
  (slice-ref s 0))
""", "1c.1 elaborate rejects signed slice length `(Slice u8 n)` with `n : i64`", expect_substrings=["unsigned"])

    check_error(tmp, "neg_neg_lit_slice_len.rkt", """#lang bedrock
(define-fn (bad [s : (Ref (Slice u8 -1))]) -> u64 0)
""", "1c.2 elaborate rejects negative literal slice length `(Slice u8 -1)`", expect_substrings=["negative"])

    check_error(tmp, "neg_u8_slice_len_256.rkt", """#lang bedrock
(define-fn (bad [s : (Ref (Slice u8 n))] [n : u8]) -> u8
  (let-view ([lo hi (split-at s 256)])
    0))
""", "1c.3 Z3 refutes `split-at` at 256 on narrow `(Slice u8 n)` (`n : u8`)", expect_substrings=["split-at"])

    check_error(tmp, "neg_i8_sub_slice_neg.rkt", """#lang bedrock
(define-fn (bad [s : (Ref (Slice u8 10))] [k : i8]) -> u8
  #:requires (< k 0)
  (let-view ([sub (sub-slice s k 1)])
    (slice-ref sub 0)))
""", "1c.4 Z3 refutes negative `i8` start offset in `sub-slice`", expect_substrings=["sub-slice"])

    check_error(tmp, "neg_i8_split_at_neg.rkt", """#lang bedrock
(define-fn (bad [s : (Ref (Slice u8 10))] [k : i8]) -> u8
  #:requires (< k 0)
  (let-view ([lo hi (split-at s k)])
    0))
""", "1c.5 Z3 refutes negative `i8` cut offset in `split-at`", expect_substrings=["split-at"])

    check_ok(tmp, "pos_u8_index_256.rkt", """#lang bedrock
(define-fn (ok [a : (Ref (Array u8 256))] [i : u8]) -> u8
  (array-ref a i))
""", "1c.6 proves narrow `u8` index into `(Array u8 256)` in bounds")

    check_error(tmp, "neg_break_ensures.rkt", """#lang bedrock
(define-fn (bad [n : u64]) -> u64
  #:ensures (= result 42)
  (loop ([i : u64 0])
    (if (< i n)
        (break 7)
        42)))
""", "1d.1 Z3 refutes `break` value violating function `#:ensures`", expect_substrings=["postcondition"])

    check_error(tmp, "neg_perform_ensures.rkt", """#lang bedrock
(define-effect (GetVal) -> u64 #:call)
(define-fn (bad) -> u64
  #:effects (GetVal)
  #:ensures (= result 42)
  (perform GetVal))
""", "1d.2 Z3 refutes tail `#:call` `perform` violating `#:ensures`", expect_substrings=["postcondition"])

    check_error(tmp, "neg_closure_slice_len.rkt", """#lang bedrock
(define-fn (bad [s : (Ref (Slice u8 2))]
                [f : (Fn ([xs : (Ref (Slice u8 10))]) -> u8)]) -> u8
  (f s))
""", "1e.1 Z3 refutes closure call with mismatched slice length (2 vs 10)", expect_substrings=["slice"])

    check_error(tmp, "neg_if_in_slice_len.rkt", """#lang bedrock
(define-fn (bad #:region (r) [a : (Arena r)] [c : bool]) -> (In r (Slice u8 10))
  (if c
      (arena-alloc-slice a 10 (trunc u8 0))
      (arena-alloc-slice a 2 (trunc u8 0))))
""", "1e.2 Z3 refutes `(In r (Slice u8 2))` returned where `(In r (Slice u8 10))` expected", expect_substrings=["slice"])

    check_error(tmp, "neg_let_view_shadow_len.rkt", """#lang bedrock
(define-fn (bad [s : (Ref (Slice u8 n))] [n : u64]) -> u8
  #:requires (> n 0)
  (let ([arr : (Array u64 2) (array-make 99 99)])
    (let-view ([n (slice-at arr 0)])
      (slice-ref s (deref n)))))
""", "1e.3 let-view shadowing length variable `n` does not leak stale equality", expect_substrings=["slice-ref"])

    check_error(tmp, "neg_slice_match_length.rkt", """#lang bedrock
(require bedrock/std/bytes-sugar)
(define-fn (bad [s : (Ref (Slice u8 n))] [n : u64] [m : u64]) -> i64
  (slice-match-ci s m ["abc" 1] [else 0]))
""", "slice-match-ci cannot authorize reads using an unrelated length", expect_substrings=["slice-ref"])

    check_ok(tmp, "pos_slice_match.rkt", """#lang bedrock
(require bedrock/std/bytes-sugar)
(define-fn (ok [s : (Ref (Slice u8 n))] [n : u64]) -> i64
  (slice-match-ci s n ["" 0] [("abc" "x") 1] [else (slice-match s n ["Y" 2] [else 3])]))
""", "slice match alternatives use the borrowed slice length")

    callback = """#lang bedrock
(define-fn (apply-it [s : (Ref (Slice u8 k))] [k : u64]
                     [f : (Fn ([t : (Ref (Slice u8 n))] [n : u64]) -> u64)]) -> u64
  (f s k))
(define-fn (readit [s : (Ref (Slice u8 len))] [len : u64]) -> u64
  (if (> len 0) (zext u64 (slice-ref s 0)) 0))
"""
    check_ok(tmp, "pos_eta_slice.rkt", callback + """
(export-c (call [s : (Ref (Slice u8 k))] [k : u64] [n : i32]) -> u64
  (apply-it s k readit))
""", "named callback length shadows a signed caller variable", build=True)

    check_ok(tmp, "pos_callback_shadow.rkt", callback + """
(define-fn (shadow [n : i32] [s : (Ref (Slice u8 k))] [k : u64]
                   [f : (Fn ([t : (Ref (Slice u8 n))] [n : u64]) -> u64)]) -> u64
  (f s k))
(export-c (call [s : (Ref (Slice u8 k))] [k : u64]) -> u64
  (shadow -1 s k readit))
""", "nested Fn length shadows a same-named formal", build=True)

    check_ok(tmp, "pos_callback_capture.rkt", callback + """
(define-fn (both [s : (Ref (Slice u8 k))] [k : u64]
                 [f : (Fn ([t : (Ref (Slice u8 k))] [n : u64]) -> u64)]) -> u64
  (f s 0))
(export-c (call [s : (Ref (Slice u8 n))] [n : u64]) -> u64
  (both s n (lambda (t m) (readit t n))))
""", "a callback binder cannot capture an outer length substituted at the call", build=True)

    check_error(tmp, "neg_eta_slice.rkt", callback + """
(define-fn (fixed [s : (Ref (Slice u8 10))] [len : u64]) -> u64
  (zext u64 (slice-ref s 9)))
(define-fn (call [s : (Ref (Slice u8 k))] [k : u64] [n : u64]) -> u64
  #:requires (= n 10)
  (apply-it s k fixed))
""", "caller facts cannot prove a named callback's fixed slice length", expect_substrings=["slice length"])

    check_error(tmp, "neg_callback_slice.rkt", callback + """
(define-fn (call [s : (Ref (Slice u8 k))] [k : u64] [n : u64]) -> u64
  #:requires (= n 10)
  (apply-it s k (lambda ([t : (Ref (Slice u8 10))] [n : u64]) (zext u64 (slice-ref t 9)))))
""", "caller facts cannot prove a shadowed lambda length", expect_substrings=["slice length"])

    check_error(tmp, "neg_callback_param.rkt", callback + """
(define-fn (call [s : (Ref (Slice u8 k))] [k : u64]) -> u64
  (apply-it s k (lambda ([t : (Ref (Slice u8 n))] [n : u32]) (zext u64 n))))
""", "callback length parameter must have the expected width", expect_substrings=["type mismatch"])

    check_error(tmp, "neg_return_lambda.rkt", """#lang bedrock
(define-fn (run [f : (Fn () -> bool)]) -> bool (f))
(define-fn (bad) -> bool (run (lambda () (return #t))))
""", "reject invalid control flow in explicit callback", expect_substrings=["closure"])

    check_ok(tmp, "pos_return_view.rkt", """#lang bedrock
(require bedrock/std/vec)
(define-struct State [xs : (Vec u64)])
(define-fn (found [s : (Ref State)]) -> bool
  (with-view ([xs s -> xs])
    (let-view ([(items n) (vec-slice xs)])
      (when (> n 0) (return #t))))
  #f)
""", "allow non-CPS early return inside define-view body")

    check_error(tmp, "neg_return_loaned_view.rkt", """#lang bedrock
(require bedrock/std/vec)
(define-fn (bad [xs : (Vec u64)]) -> (Vec u64)
  (let-view ([(items n) (vec-slice xs)])
    (when (> n 0) (return xs)))
  xs)
""", "reject returning loaned resource from inside define-view", expect_substrings=["borrowed"])

    check_error(tmp, "neg_return_local_view.rkt", """#lang bedrock
(define-struct State [x : u64])
(define-fn (bad [s : (Ref State)]
                [cb : (Fn ((Ref State) (Fn ((Ref u64)) -> bool)) -> bool)]) -> bool
  (let-view ([x (cb s)])
    (return #t)))
""", "reject invalid control flow in local closure view continuation", expect_substrings=["closure"])

    check_error(tmp, "neg_return_handler.rkt", """#lang bedrock
(define-effect (Ask) -> bool #:call)
(define-fn (bad) -> bool (handle (perform Ask) [(Ask) (return #f)]))
""", "reject invalid control flow in call effect handler", expect_substrings=["closure"])

    check_error(tmp, "neg_return_loop.rkt", """#lang bedrock
(define-effect (Ask) -> bool #:call)
(define-fn (bad) -> bool
  (loop ([i : u64 0])
    (handle (perform Ask) [(Ask) (recur (+ i 1))])))
""", "reject invalid control flow in call handler targeting an enclosing loop", expect_substrings=["recur outside loop"])

    check_error(tmp, "neg_return_test.rkt", """#lang bedrock
(define-test bad (return 123))
""", "reject invalid control flow in non-boolean, non-unit test return", expect_substrings=["in define-test"])

    check_ok(tmp, "pos_return_scope.rkt", """#lang bedrock
(define-effect (Cancel) #:abort)
(define-effect (Ask) -> bool #:call)
(define-fn (run [f : (Fn () -> bool)]) -> bool (f))
(define-fn (ok) -> bool
  (ignore (run (lambda () (loop ([i : u64 0]) (if (= i 0) (recur 1) #t)))))
  (when (handle (perform Ask) [(Ask) #f]) (return #f))
  (handle (perform Cancel) [(Cancel) (return #t)]))
(define-test early (return #t))
""", "callbacks have local loops and preserve outer and abort handler returns", build=True)

    check_ok(tmp, "pos_abort_callback.rkt", """#lang bedrock
(define-effect Missing #:abort)
(define-fn (visit [f : (Fn ([n : u64]) -> u64)]) -> u64 (f 0))
(define-fn (use) -> u64
  (handle (visit (lambda (n) (perform Missing))) [(Missing) 0]))
""", "an aborting callback still satisfies a concrete result type", build=True)

    check_error(tmp, "neg_extarg_copy.rkt", """#lang bedrock
(require sqlite/ext-abi/ext-abi)
(define-fn (copy [s : (Ref (Slice ExtArg n))] [n : u64]) -> ExtArg
  #:requires (> n 0)
  (slice-ref s 0))
""", "extension inputs cannot escape their borrowed slice", expect_substrings=["cannot copy resource"])

    check_error(tmp, "neg_extarg_resize.rkt", """#lang bedrock
(require sqlite/ext-abi/ext-abi)
(define-fn (bad [a : (Mut ExtArg)]) -> Unit
  (set-field! a len 100))
""", "extension inputs cannot be resized by their callers", expect_substrings=["foreign #:drop"])

    check_error(tmp, "neg_generic_sizeof_req.rkt", """#lang bedrock
(define-fn (only-small #:forall (T) [x : (Ref T)]) -> u64
  #:requires (< (sizeof T) 8)
  0)
(define-fn (bad [x : (Ref u64)]) -> u64
  (only-small x))
""", "1f.1 Z3 refutes generic callee `#:requires (< (sizeof T) 8)` when T = u64", expect_substrings=["precondition"])

    check_ok(tmp, "pos_generic_sizeof_req.rkt", """#lang bedrock
(define-fn (only-word #:forall (T) [x : (Ref T)]) -> u64
  #:requires (= (sizeof T) 8)
  #:ensures (= result 8)
  8)
(define-fn (ok [x : (Ref u64)]) -> u64
  #:ensures (= result 8)
  (only-word x))
""", "1f.2 Z3 proves generic callee `#:requires`/`#:ensures` with `(sizeof T)` when T = u64")

    print("\n=== 2. Deferred sizeof & --unknown=trap ===")

    wasm_args = ["--target", "wasm32-unknown-unknown"]

    check_error(tmp, "neg_sizeof_export_wasm.rkt", """#lang bedrock
(export-c (bad_ptr_sz) -> u64
  (assert (= (sizeof (Ptr u8)) 8))
  0)
""", "2.1 deferred sizeof in export-c refuted on wasm32 (ptr-size = 4)", build=True, extra_args=wasm_args, expect_substrings=["assert"])

    ptr_size = """#lang bedrock
(define-fn (read_5 [p : (Ref (Slice u8 n))] [n : u64]) -> u8
  #:requires (= n (sizeof (Ptr u8)))
  (slice-ref p 5))
"""
    check_error(tmp, "neg_sizeof_check_wasm.rkt", ptr_size,
                "2.1a check validates deferred slice loads on wasm32",
                extra_args=["--target", "wasm32"], expect_substrings=["slice-ref"])
    check_ok(tmp, "pos_sizeof_check_wasm.rkt", ptr_size,
             "2.1b check validates deferred slice loads on wasm64", extra_args=["--target", "wasm64"])

    check_error(tmp, "neg_sizeof_actor_wasm.rkt", """#lang bedrock
(define-actor BadActor
  [x : u64]
  (on (Check) -> u64
    (assert (= (sizeof (Ptr u8)) 8))
    x))
(export-c (trigger) -> u64
  (let ([a (actor-spawn BadActor 0)])
    (actor-send! a Check)
    0))
""", "2.2 deferred sizeof in actor handler refuted on wasm32 (ptr-size = 4)", build=True, extra_args=wasm_args, expect_substrings=["assert"])

    check_error(tmp, "neg_sizeof_unref_fn_wasm.rkt", """#lang bedrock
(define-fn (unreferenced_helper) -> u64
  (assert (= (sizeof (Ptr u8)) 8))
  0)
(export-c (ok_root) -> u64 1)
""", "2.3 deferred sizeof in unreferenced library define-fn refuted on wasm32", build=True, extra_args=wasm_args, expect_substrings=["assert"])

    check_ok(tmp, "pos_sizeof_export_64.rkt", """#lang bedrock
(export-c (ok_ptr_sz) -> u64
  (assert (= (sizeof (Ptr u8)) 8))
  8)
""", "2.4 deferred sizeof in export-c verified on 64-bit native", build=True)

    # --unknown=trap test with native execution!
    unk_src = """#lang bedrock
(define-fn (require_prod [x : u64] [y : u64]) -> u64
  #:requires (= (* x (+ y 1)) 97)
  x)

(export-c (trap_bounds [a : u64] [b : u64]) -> u64
  (let ([arr : (Array u64 4) (array-make 10 20 30 40)])
    (array-ref arr (rem (* a (+ b 3)) 7))))

(export-c (trap_subslice [a : u64] [b : u64]) -> u64
  (let ([arr : (Array u64 4) (array-make 10 20 30 40)])
    (let-view ([s (array-slice arr)])
      (let-view ([sub (sub-slice s (rem (* a (+ b 3)) 7) 1)])
        (slice-ref sub 0)))))

(export-c (trap_contract [x : u64] [y : u64]) -> u64
  (require_prod x y))
"""
    unk_p = os.path.join(tmp, "unk_trap_mod.rkt")
    unk_o = os.path.join(tmp, "unk_trap_mod.o")
    unk_ll = os.path.join(tmp, "unk_trap_mod.ll")
    with open(unk_p, "w") as f:
        f.write(unk_src)
    proof_cache_tmp = os.path.join(tmp, "proof-cache")
    env_pc = dict(os.environ)
    env_pc["BEDROCK_PROOF_CACHE_DIR"] = proof_cache_tmp
    rc, out, err = run_cmd([BEDROCKC, "build", unk_p, "-o", unk_o, "--emit-ll", unk_ll, "--unknown=trap", "--rlimit", "1"], env=env_pc)
    ll_txt = open(unk_ll).read() if os.path.exists(unk_ll) else ""
    no_ub = not re.search(r"getelementptr inbounds|\bnoalias\b|\breadonly\b", ll_txt)
    record("2.5 --unknown=trap builds with trapped obligations and disables ub-attrs",
           rc == 0 and os.path.exists(unk_o) and no_ub,
           f"rc={rc} no_ub={no_ub} err={(out+err)[:200]}")

    prc, prof, perr = run_cmd(
        [BEDROCKC, "profile", unk_p, "--unknown=trap", "--rlimit", "1"], env=env_pc)
    record("2.5 profile reports the actual solver budget and nonzero traps",
           prc == 0 and "rlimit: 1)" in prof and re.search(r"trapped: [1-9]", prof)
           and "Proof cache hit rate:" in prof, (prof + perr)[-300:])

    if rc == 0 and os.path.exists(unk_o):
        unk_drv_c = os.path.join(tmp, "unk_driver.c")
        unk_drv = os.path.join(tmp, "unk_driver")
        with open(unk_drv_c, "w") as f:
            f.write("""
#include <stdint.h>
#include <string.h>
#include <stdio.h>
extern uint64_t trap_bounds(uint64_t a, uint64_t b);
extern uint64_t trap_subslice(uint64_t a, uint64_t b);
extern uint64_t trap_contract(uint64_t x, uint64_t y);
int main(int argc, char **argv) {
    if (argc < 2) return 2;
    if (strcmp(argv[1], "ok") == 0) {
        return trap_bounds(1, 0) == 40 ? 0 : 10;
    }
    if (strcmp(argv[1], "oob_arr") == 0) { (void)trap_bounds(2, 0); return 0; }
    if (strcmp(argv[1], "oob_sub") == 0) { (void)trap_subslice(2, 0); return 0; }
    if (strcmp(argv[1], "contract") == 0) { (void)trap_contract(97, 0); return 0; }
    return 3;
}
""")
        crc, cout, cerr = run_cmd(["clang", "-O2", unk_drv_c, unk_o, "-o", unk_drv])
        if crc == 0:
            r_ok, _, _ = run_cmd([unk_drv, "ok"])
            record("2.6 --unknown=trap bounds check allows valid in-bounds index", r_ok == 0, f"rc={r_ok}")
            r_arr, _, _ = run_cmd([unk_drv, "oob_arr"])
            record("2.7 --unknown=trap traps at runtime on OOB array-ref", r_arr != 0, f"rc={r_arr}")
            r_sub, _, _ = run_cmd([unk_drv, "oob_sub"])
            record("2.8 --unknown=trap traps at runtime on OOB sub-slice", r_sub != 0, f"rc={r_sub}")
            r_con, _, _ = run_cmd([unk_drv, "contract"])
            record("2.9 --unknown=trap fails closed on uncheckable precondition", r_con != 0, f"rc={r_con}")
        else:
            record("2.6-2.9 --unknown=trap native driver compile", False, cerr[:200])

    # Cache-poisoning check: same file + same proof cache under --unknown=error MUST FAIL
    rc2, out2, err2 = run_cmd([BEDROCKC, "build", unk_p, "-o", os.path.join(tmp, "unk_strict.o"), "--unknown=error", "--rlimit", "1"], env=env_pc)
    record("2.10 strict --unknown=error rejects module after --unknown=trap build (no cache poison)",
           rc2 != 0, "UNEXPECTEDLY ACCEPTED!" if rc2 == 0 else "")

    print("\n=== 3. Ownership, Generics, Encapsulation & Effects ===")

    check_error(tmp, "neg_generic_dup.rkt", """#lang bedrock
(define-struct Pair #:forall (A B) #:layout c [a : A] [b : B])
(define-fn (dup #:forall (T) [x : T]) -> (Pair T T)
  (Pair x x))
""", "3a.1 ownership rejects duplicating generic `T`", expect_substrings=["use after move"])

    check_error(tmp, "neg_generic_copy_ref.rkt", """#lang bedrock
(define-fn (copy-ref #:forall (T) [x : (Ref T)]) -> T x)
""", "3a.2 ownership rejects copying generic `T` out of `(Ref T)`", expect_substrings=["cannot move resource"])

    check_error(tmp, "neg_option_fn.rkt", """#lang bedrock
(require bedrock/std/option)
(define-fn (bad [f : (Fn () -> u64)]) -> (Option (Fn () -> u64))
  (Some f))
""", "3b.1 elaborate rejects `(Option (Fn () -> u64))`", expect_substrings=["second-class"])

    check_error(tmp, "neg_box_simd_mask.rkt", """#lang bedrock
(define-fn (bad [m : (Simd bool 4)]) -> (Box (Simd bool 4))
  (box-new m))
""", "3b.2 elaborate rejects `(Box (Simd bool 4))`", expect_substrings=["SIMD mask"])

    check_error(tmp, "neg_atomic_ptr_in_escape.rkt", """#lang bedrock
(require bedrock/unsafe)
(define-fn (bad) -> u64
  (let ([ap (with-arena (a)
              (unsafe (atomic-ptr-new (null-ptr (In a u64)))))])
    0))
""", "3c.1 ownership rejects `(AtomicPtr (In a u64))` escaping `with-arena`", expect_substrings=["arena region `a` escapes"])

    check_error(tmp, "neg_let_lam_uaf.rkt", """#lang bedrock
(define-fn (drop-b [b : (Box u64)]) -> Unit (void))
(define-fn (bad) -> u64
  (let ([b (box-new (zext u64 42))])
    (let ([f (lambda () (let-view ([v (box-deref b)]) (deref v)))])
      (drop-b b)
      (f))))
""", "3d.1 ownership rejects calling `let`-bound closure after moving captured Box", expect_substrings=["use after move"])

    check_error(tmp, "neg_let_lam_uaf_shadow.rkt", """#lang bedrock
(define-fn (drop-b [b : (Box u64)]) -> Unit (void))
(define-fn (bad) -> u64
  (let ([b (box-new (zext u64 42))])
    (let ([f (lambda () (let-view ([v (box-deref b)]) (deref v)))])
      (drop-b b)
      (let ([b : u64 0])
        (f)))))
""", "3d.2 ownership rejects `let`-bound closure UAF even when outer var is shadowed", expect_substrings=["use after move"])

    check_error(tmp, "neg_let_lam_overlap_mut.rkt", """#lang bedrock
(define-fn (call2 [f : (Fn () -> Unit)] [g : (Fn () -> Unit)]) -> Unit (f) (g))
(define-fn (bad) -> u64
  (var [x : u64 0])
  (let ([f (lambda () (set! x (+ x 1)))])
    (call2 f f)
    x))
""", "3d.3 ownership rejects passing same mutably-capturing `let` closure twice", expect_substrings=["shared-borrowed"])

    check_error(tmp, "neg_arg_order_uaf.rkt", """#lang bedrock
(define-fn (consume [b : (Box u64)]) -> u64 (box-unbox b))
(define-fn (read2 [b : (Ref (Box u64))] [k : u64]) -> u64
  (let-view ([v (box-deref b)]) (+ (deref v) k)))
(define-fn (bad) -> u64
  (let ([b (box-new (zext u64 10))])
    (read2 b (consume b))))
""", "3e.1 ownership rejects `(read2 b (consume b))` argument evaluation-order UAF", expect_substrings=["shared-borrowed"])

    check_error(tmp, "neg_view_idx_uaf.rkt", """#lang bedrock
(define-fn (consume-arr [a : (Box (Array u64 4))]) -> u64
  (let-view ([v (box-deref a)]) (array-ref v 0)))
(define-fn (drop-box [a : (Box (Array u64 4))]) -> u64 0)
(define-fn (bad) -> u64
  (let ([arr : (Array (Box u64) 2) (array-make (box-new (zext u64 1)) (box-new (zext u64 2)))])
    (let ([dummy (box-new (zext u64 0))])
      (let-view ([e (slice-at arr (begin (let ([_ : (Array (Box u64) 2) arr]) 0)))])
        0))))
""", "3e.2 ownership rejects moving target array inside `slice-at` index expression", expect_substrings=["shared-borrowed"])

    check_error(tmp, "neg_simd_store_ref_capture.rkt", """#lang bedrock
(define-fn (run [f : (Fn () -> Unit)]) -> Unit (f))
(define-fn (bad [s : (Ref (Slice u8 16))]) -> Unit
  (let ([v (simd-splat (Simd u8 16) (trunc u8 7))])
    (run (lambda () (simd-store! s 0 v)))))
""", "3e.3 ownership rejects closure capturing Ref slice with `simd-store!`", expect_substrings=["shared Ref"])

    check_error(tmp, "neg_defer_early_return_uaf.rkt", """#lang bedrock
(define-fn (drop-b [b : (Box u64)]) -> Unit (void))
(define-fn (use-b [b : (Ref (Box u64))]) -> u64
  (let-view ([v (box-deref b)]) (deref v)))
(define-fn (bad [c : bool]) -> u64
  (let ([b (box-new (zext u64 5))])
    (defer (ignore (use-b b))
      (begin
        (when c
          (drop-b b)
          (return 0))
        1))))
""", "3f.1 ownership rejects `defer` cleanup reading resource moved before early `return`", expect_substrings=["use after move"])

    check_error(tmp, "neg_defer_cleanup_move_abort_uaf.rkt", """#lang bedrock
(define-effect (Boom) -> Never #:abort)
(define-fn (drop-b [b : (Box u64)]) -> Unit (void))
(define-fn (use-b [b : (Ref (Box u64))]) -> u64
  (let-view ([v (box-deref b)]) (deref v)))
(define-fn (bad) -> u64
  (let ([b (box-new (zext u64 5))])
    (handle
      (defer (drop-b b)
        (perform Boom))
      [(Boom) (use-b b)])))
""", "3f.2 ownership rejects `handle` abort clause reading resource moved by inner `defer` cleanup", expect_substrings=["use after move"])

    check_error(tmp, "neg_foreign_drop_mutate.rkt", """#lang bedrock
(require bedrock/std/vec)
(define-fn (bad) -> u64
  (let ([v (vec-new #:types (u64))])
    (set-field! v len 999)
    (vec-len v)))
""", "3g.1 elaborate rejects `set-field!` on foreign `#:drop` struct `Vec`", expect_substrings=["foreign #:drop struct"])

    check_error(tmp, "neg_boxed_forge.rkt", """#lang bedrock
(require bedrock/std/vec)
(define-fn (bad [s : (Ref (Vec u8))]) -> (BoxedSlice u8)
  (BoxedSlice (field s ptr) 99))
""", "reject construction of a boxed slice from borrowed storage", expect_substrings=["foreign #:drop struct"])

    check_error(tmp, "neg_boxed_resize.rkt", """#lang bedrock
(require bedrock/std/vec)
(define-fn (bad [s : (Mut (BoxedSlice u8))]) -> Unit
  (set-field! s len 99))
""", "reject length changes to a boxed slice", expect_substrings=["foreign #:drop struct"])

    check_error(tmp, "neg_boxed_moved_vec.rkt", """#lang bedrock
(require bedrock/std/vec)
(define-fn (bad) -> u64
  (let* ([v (vec-new #:types (u8))] [s (vec-into-boxed-slice v)])
    (vec-len v)))
""", "reject a borrow after conversion moves the vector", expect_substrings=["use after move"])

    check_error(tmp, "neg_boxed_moved_slice.rkt", """#lang bedrock
(require bedrock/std/vec)
(define-fn (discard [s : (BoxedSlice u8)]) -> Unit (void))
(define-fn (bad [s : (BoxedSlice u8)]) -> u64
  (discard s)
  (boxed-slice-len s))
""", "reject a borrow after transferring a boxed slice", expect_substrings=["use after move"])

    boxed = os.path.join(ROOT, "tests", "fixtures", "boxed-slice")
    with open(os.path.join(boxed, "drop.rkt")) as src:
        ok, obj, _ = check_ok(tmp, "boxed-slice.rkt", src.read(), "nested boxed slices compile", build=True)
    if ok:
        exe = os.path.join(tmp, "boxed-slice")
        rc, _, err = run_cmd(["clang", "-O2", os.path.join(boxed, "drop.c"), obj, "-o", exe])
        record("boxed slice drop driver links", rc == 0, err[:200])
        if rc == 0:
            rc, _, err = run_cmd([exe])
            record("boxed slices drop each initialized element once", rc == 0, err[:200])

    check_error(tmp, "neg_optional_forge.rkt", """#lang bedrock
(require bedrock/std/optional-box)
(define-fn (bad [s : (Ref (OptionalBox u8))]) -> (OptionalBox u8)
  (OptionalBox (field s ptr)))
""", "reject an optional box forged from a borrowed address", expect_substrings=["foreign #:drop struct"])

    check_error(tmp, "neg_optional_mutate.rkt", """#lang bedrock
(require bedrock/std/optional-box)
(define-fn (bad [a : (Mut (OptionalBox u8))] [b : (Ref (OptionalBox u8))]) -> Unit
  (set-field! a ptr (field b ptr)))
""", "reject replacing the address of an optional box", expect_substrings=["foreign #:drop struct"])

    check_error(tmp, "neg_optional_moved.rkt", """#lang bedrock
(require bedrock/std/optional-box)
(define-fn (discard [s : (OptionalBox u8)]) -> Unit (void))
(define-fn (bad [s : (OptionalBox u8)]) -> bool
  (discard s)
  (box-empty? s))
""", "reject using a transferred optional box", expect_substrings=["use after move"])

    optional = os.path.join(ROOT, "tests", "fixtures", "optional-box")
    with open(os.path.join(optional, "drop.rkt")) as src:
        ok, obj, _ = check_ok(tmp, "optional-box.rkt", src.read(), "recursive optional boxes compile", build=True)
    if ok:
        exe = os.path.join(tmp, "optional-box")
        rc, _, err = run_cmd(["clang", "-O2", os.path.join(optional, "drop.c"), obj, "-o", exe])
        record("optional box drop driver links", rc == 0, err[:200])
        if rc == 0:
            rc, _, err = run_cmd([exe])
            record("recursive chains drop every child once", rc == 0, err[:200])

    check_error(tmp, "neg_cstring_forge.rkt", """#lang bedrock
(require bedrock/std/cstring)
(define-fn (bad [s : (Ref CString)]) -> CString
  (CString (field s ptr)))
""", "reject a forged C string owner", expect_substrings=["foreign #:drop struct"])

    check_error(tmp, "neg_cstring_mutate.rkt", """#lang bedrock
(require bedrock/std/cstring)
(define-fn (bad [s : (Mut CString)]) -> Unit
  (let-view ([(xs n) (cstring-view s)])
    (when (> n 0) (slice-set! xs 0 1))))
""", "reject mutable access through a C string view", expect_substrings=["shared Ref"])

    check_error(tmp, "neg_cstring_moved.rkt", """#lang bedrock
(require bedrock/std/cstring)
(define-fn (discard [s : CString]) -> Unit (void))
(define-fn (bad [s : CString]) -> u64
  (discard s)
  (cstring-len s))
""", "reject a borrow after transferring a C string", expect_substrings=["use after move"])

    cstring = os.path.join(ROOT, "tests", "fixtures", "cstring")
    with open(os.path.join(cstring, "drop.rkt")) as src:
        ok, obj, _ = check_ok(tmp, "cstring.rkt", src.read(), "C string owners compile", build=True)
    if ok:
        exe = os.path.join(tmp, "cstring")
        rc, _, err = run_cmd(["clang", "-O2", os.path.join(cstring, "drop.c"), obj, "-o", exe])
        record("C string drop driver links", rc == 0, err[:200])
        if rc == 0:
            rc, _, err = run_cmd([exe])
            record("nullable C strings clone, replace and drop", rc == 0, err[:200])

    check_error(tmp, "neg_foreign_drop_construct.rkt", """#lang bedrock
(require bedrock/std/sync)
(define-fn (bad) -> Unit
  (let ([tok (MutexLockToken 0)])
    (void)))
""", "3g.2 elaborate rejects constructing foreign `#:drop` struct `MutexLockToken`", expect_substrings=["foreign #:drop struct"])

    check_error(tmp, "neg_raw_atomic_ptr_safe.rkt", """#lang bedrock
(define-fn (bad [ap : (Ref (AtomicPtr u64))]) -> (Ptr u64)
  (atomic-ptr-load ap))
""", "3g.3 elaborate rejects `atomic-ptr-load` on raw `(AtomicPtr u64)` outside `unsafe`", expect_substrings=["unsafe"])

    check_error(tmp, "neg_raw_epoch_retire_safe.rkt", """#lang bedrock
(define-fn (bad [p : (Ptr u64)]) -> Unit
  (epoch-retire p))
""", "3g.4 elaborate rejects `epoch-retire` on raw `(Ptr u64)` outside `unsafe`", expect_substrings=["unsafe"])

    with open(os.path.join(tmp, "priv_lib.rkt"), "w") as f:
        f.write("#lang bedrock\n(provide pub-fn)\n(define-fn (secret-fn) -> u64 7)\n(define-fn (pub-fn) -> u64 (secret-fn))\n")
    check_error(tmp, "neg_unprovided_import.rkt", """#lang bedrock
(require "priv_lib.rkt")
(define-fn (bad) -> u64 (secret-fn))
""", "3g.5 elaborate rejects calling non-provided function from required module", expect_substrings=["unknown function `secret-fn`"])

    check_error(tmp, "neg_epoch_begin_cb.rkt", """#lang bedrock
(define-fn (run [f : (Fn () -> u64)]) -> u64 (f))
(define-fn (bad [cb : (Fn () -> u64)]) -> u64
  (with-epoch
    (run (begin (void) cb))))
""", "3h.1 ownership rejects `(with-epoch (run (begin (void) cb)))` closure smuggling", expect_substrings=["second-class"])

    check_error(tmp, "neg_epoch_if_cb.rkt", """#lang bedrock
(define-fn (run [f : (Fn () -> u64)]) -> u64 (f))
(define-fn (bad [c : bool] [cb : (Fn () -> u64)]) -> u64
  (with-epoch
    (run (if c cb cb))))
""", "3h.2 ownership rejects `(with-epoch (run (if c cb cb)))` closure smuggling", expect_substrings=["second-class"])

    check_error(tmp, "neg_epoch_let_alias_cb.rkt", """#lang bedrock
(define-fn (bad [cb : (Fn () -> u64)]) -> u64
  (with-epoch
    (let ([g cb])
      (g))))
""", "3h.3 effects rejects `(with-epoch (let ([g cb]) (g)))` aliased outer closure", expect_substrings=["with-epoch"])

    # Resources borrowed as call arguments or view roots have no named
    # binding. Count actual drops on success, argument abort, callee abort
    # and early return, including a mix of moved and borrowed arguments.
    drop_ok, drop_o, _ = check_ok(tmp, "borrowed_temporaries.rkt", """#lang bedrock
(require bedrock/unsafe)
(define-effect Abort #:abort)
(define-struct Token #:layout c #:drop release [counter : (Ptr i64)])
(define-fn (release [t : (Mut Token)]) -> Unit
  (unsafe (let ([p (field t counter)]) (ptr-write! p (+ (ptr-read p) 1)))))
(define-struct Pair #:layout c [t : Token] [v : i64])
(define-fn (read [t : (Ref Token)] [x : i64]) -> i64
  #:effects (Abort)
  (if (> x 0) (perform Abort) x))
(export-c (temporary [p : (Ptr i64)] [x : i64]) -> i64
  (handle (read (Token p) (if (< x 0) (perform Abort) x))
          [(Abort) -1]))
(export-c (field_temp [p : (Ptr i64)] [x : i64]) -> i64
  (field (Pair (Token p) x) v))
(export-c (view_temp [p : (Ptr i64)] [x : i64]) -> i64
  (handle
    (let-view ([v (field (Pair (Token p) x) v)])
      (if (> (deref v) 0) (perform Abort) (deref v)))
    [(Abort) -1]))
(define-fn (borrow-box [b : (Ref (Box Token))]) -> Unit (void))
(export-c (boxed_temp [p : (Ptr i64)]) -> Unit
  (borrow-box (box-new (Token p))))
(define-struct Log #:layout c [tok : (Shared Token)])
(export-c (field_borrow [p : (Ptr i64)]) -> i64
  (let ([log (Log (share (Token p)))])
    (let-view ([t (shared-deref (field log tok))])
      (unsafe (ptr-read (field t counter))))))
(export-c (nested_temp [p : (Ptr i64)]) -> i64
  (let-view ([h (field (Log (share (Token p))) tok)])
    (let-view ([t (shared-deref h)])
      (unsafe (ptr-read (field t counter))))))
(define-fn (both [a : (Ref Token)] [b : Token] [c : (Ref Token)] [x : i64]) -> i64
  #:effects (Abort)
  (if (> x 0) (perform Abort) x))
(export-c (mixed_args [p : (Ptr i64)] [x : i64]) -> i64
  (handle
    (both (Token p) (Token p) (Token p) (if (< x 0) (perform Abort) x))
    [(Abort) -1]))
(export-c (view_return [p : (Ptr i64)]) -> i64
  (let-view ([v (field (Pair (Token p) 17) v)])
    (return (deref v))))
""", "3i.1 borrowed temporary examples compile", build=True)
    if drop_ok:
        driver = os.path.join(tmp, "check_drops.c")
        binary = os.path.join(tmp, "check_drops")
        with open(driver, "w") as f:
            f.write("""#include <stdint.h>
extern int64_t temporary(int64_t *, int64_t);
extern int64_t field_temp(int64_t *, int64_t);
extern int64_t view_temp(int64_t *, int64_t);
extern int64_t mixed_args(int64_t *, int64_t);
extern void boxed_temp(int64_t *);
extern int64_t field_borrow(int64_t *);
extern int64_t nested_temp(int64_t *);
extern int64_t view_return(int64_t *);

int main(void) {
    for (int i = -1; i <= 1; ++i) {
        int64_t n = 0;
        if (temporary(&n, i) != (i ? -1 : 0) || n != 1) return 1;
        if (field_temp(&n, i) != i || n != 2) return 2;
        if (view_temp(&n, i) != (i ? -1 : 0) || n != 3) return 3;
        if (mixed_args(&n, i) != (i ? -1 : 0) || n != 6) return 4;
    }
    int64_t n = 0;
    boxed_temp(&n);
    if (n != 1) return 5;
    if (field_borrow(&n) != 1 || n != 2) return 6;
    if (nested_temp(&n) != 2 || n != 3) return 7;
    if (view_return(&n) != 17 || n != 4) return 8;
    return 0;
}
""")
        rc, _, err = run_cmd(["clang", "-O2", driver, drop_o, "-o", binary])
        record("3i.2 borrowed temporary driver links", rc == 0, err[:200])
        if rc == 0:
            rc, _, err = run_cmd([binary])
            record("3i.3 borrowed temporaries drop once at scope exit", rc == 0, f"rc={rc} {err[:200]}")

    check_ok(tmp, "parameter_names.rkt", """#lang bedrock
(export-c (take_entry [entry : i32]) -> i32 entry)
(define-struct Pair #:layout c [a : i32] [b : i32])
(define-fn (pair [__sret : i32] [entry : i32]) -> Pair (Pair __sret entry))
(export-c (pair_field [n : i32]) -> i32 (field (pair n 1) a))
""", "3j.1 parameters cannot collide with LLVM block labels or hidden arguments", build=True)

    print("\n=== 4. Partial Ops, define-const & Backed LLVM UB Attributes ===")

    check_error(tmp, "neg_const_add_ovf.rkt", "#lang bedrock\n(define-const X : u8 (+! (trunc u8 255) (trunc u8 1)))\n",
                "4a.1 define-const rejects u8 `+!` overflow", expect_substrings=["overflowed"])
    check_error(tmp, "neg_const_sub_ovf.rkt", "#lang bedrock\n(define-const X : u8 (-! (trunc u8 0) (trunc u8 1)))\n",
                "4a.2 define-const rejects u8 `-!` underflow", expect_substrings=["overflowed"])
    check_error(tmp, "neg_const_div_min.rkt", "#lang bedrock\n(define-const X : i8 (/ (trunc i8 -128) (trunc i8 -1)))\n",
                "4a.3 define-const rejects i8 `MIN / -1`", expect_substrings=["MIN / -1"])
    check_error(tmp, "neg_arena_slice_resource.rkt", """#lang bedrock
(define-fn (bad) -> u64
  (with-arena (a)
    (let ([s (arena-alloc-slice a 4 (box-new (zext u64 1)))])
      0)))
""", "4a.4 ownership rejects `arena-alloc-slice` with non-copyable resource element", expect_substrings=["non-copyable resource"])

    check_error(tmp, "neg_try_alloc.rkt", """#lang bedrock
(require bedrock/unsafe)
(export-c (f [n : u64]) -> (Ptr u8) (ptr-try-alloc u8 n))
""", "4a.5 raw fallible allocation requires unsafe", expect_substrings=["unsafe"])

    fallible_vec_src = """(export-c (test_try_vec [n : u64]) -> u64
  (match (vec-try-zeroed-i64 n)
    [(VecNone) 1]
    [(VecSome v)
     (let-view ([(s len) (vec-slice v)])
       (if (or (!= len n) (and (> len 0) (!= (slice-ref s (- len 1)) 0)))
           2
           0))]))
(export-c (test_try_cap [n : u64]) -> u64
  (match (vec-try-with-cap #:types (u8) n)
    [(VecNone) 1]
    [(VecSome v) (if (and (= (vec-len v) 0) (= (vec-cap v) n)) 0 2)]))
"""

    # 4b. Native runtime traps
    rt_ok, rt_o, _ = check_ok(tmp, "rt_traps.rkt", """#lang bedrock
(require bedrock/std/vec)
""" + fallible_vec_src + """(export-c (vec_capacity [n : u64]) -> u64
  (let ([v (vec-with-cap #:types (u64) n)])
    (vec-cap v)))
(export-c (vec_grow [n : u64]) -> u64
  (let ([v (vec-with-cap #:types (u64) 1)])
    (vec-push! v 7)
    (vec-ensure-cap! v n)
    (vec-cap v)))
(export-c (vec_reserve [n : u64]) -> u64
  (let ([v (vec-with-cap #:types (u8) 1)])
    (vec-push! v 7)
    (vec-reserve! v n)
    (vec-cap v)))
(export-c (cast_i64 [x : f64]) -> i64 (f64->i64 x))
(export-c (cast_u64 [x : f64]) -> u64 (f64->u64 x))
(export-c (arena_init_sum [n : u64] [v : u64]) -> u64
  (with-arena (a)
    (let ([s (arena-alloc-slice a n v)])
      (let-view ([sl (in-deref s)])
        (if (> n 0)
            (+ (slice-ref sl 0) (slice-ref sl (- n 1)))
            0)))))
""", "4b.0 rt_traps.rkt builds natively", build=True)

    if rt_ok:
        drv_c = os.path.join(tmp, "rt_driver.c")
        drv_bin = os.path.join(tmp, "rt_driver")
        with open(drv_c, "w") as f:
            f.write("""#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
extern int64_t cast_i64(double x);
extern uint64_t cast_u64(double x);
extern uint64_t arena_init_sum(uint64_t n, uint64_t v);
extern uint64_t test_try_vec(uint64_t n);
extern uint64_t test_try_cap(uint64_t n);
extern uint64_t vec_capacity(uint64_t n);
extern uint64_t vec_grow(uint64_t n);
extern uint64_t vec_reserve(uint64_t n);
int main(int argc, char **argv) {
    if (argc < 2) return 2;
    if (strcmp(argv[1], "ok") == 0) {
        if (cast_i64(-9223372036854775808.0) != INT64_MIN) return 10;
        if (cast_u64(-0.5) != 0) return 11;
        if (cast_u64(42.9) != 42) return 12;
        if (arena_init_sum(5, 42) != 84) return 13;
        if (test_try_vec(0) || test_try_vec(17) || test_try_cap(0) || test_try_cap(5)) return 15;
        if (test_try_vec(INT64_MAX / 8 + 1) != 1 || test_try_vec(UINT64_MAX) != 1) return 16;
        if (test_try_cap(UINT64_MAX) != 1) return 17;
        if (vec_capacity(0) || vec_capacity(3) != 3 || vec_grow(5) != 5 || vec_reserve(5) != 6) return 14;
        return 0;
    }
    if (strcmp(argv[1], "i64_nan") == 0) { (void)cast_i64(NAN); return 0; }
    if (strcmp(argv[1], "i64_hi") == 0) { (void)cast_i64(9223372036854775808.0); return 0; }
    if (strcmp(argv[1], "u64_neg") == 0) { (void)cast_u64(-1.0); return 0; }
    if (strcmp(argv[1], "u64_hi") == 0) { (void)cast_u64(18446744073709551616.0); return 0; }
    if (strcmp(argv[1], "alloc_ovf") == 0) { (void)vec_capacity(UINT64_MAX/8 + 1); return 0; }
    if (strcmp(argv[1], "reserve_ovf") == 0) { (void)vec_reserve(UINT64_MAX); return 0; }
    if (strcmp(argv[1], "realloc_ovf") == 0) { (void)vec_grow(UINT64_MAX/8 + 1); return 0; }
    if (strcmp(argv[1], "arena_ovf") == 0) { (void)arena_init_sum(0x2000000000000000ULL, 0); return 0; }
    return 3;
}
""")
        crc, _, cerr = run_cmd(["clang", "-O2", drv_c, rt_o, "-o", drv_bin])
        record("4b.1 native trap driver compiles", crc == 0, cerr[:200])
        if crc == 0:
            r_ok, _, _ = run_cmd([drv_bin, "ok"])
            record("4b.2 native valid f64->i64/u64 + arena-alloc-slice init pass", r_ok == 0, f"rc={r_ok}")
            for mode in ["i64_nan", "i64_hi", "u64_neg", "u64_hi", "arena_ovf", "alloc_ovf", "realloc_ovf", "reserve_ovf"]:
                rm, _, _ = run_cmd([drv_bin, mode])
                record(f"4b.3 native {mode} traps cleanly (non-zero status)", rm != 0, f"rc={rm}")

    wasm_vec_ll = os.path.join(tmp, "wasm_vec.ll")
    wasm_vec_h = os.path.join(tmp, "wasm_vec.h")
    wasm_vec_ok, _, _ = check_ok(tmp, "wasm_vec.rkt", """#lang bedrock
(require bedrock/std/vec)
""" + fallible_vec_src + """(export-c (byte_count [v : (Ref (Vec u8))]) -> u64 (vec-len v))
(export-c (byte_capacity [n : u64]) -> u64
  (let ([v (vec-with-cap #:types (u8) n)]) (vec-cap v)))
(export-c (word_capacity [n : u64]) -> u64
  (let ([v (vec-with-cap #:types (u64) n)]) (vec-cap v)))
""", "4b.4 wasm32 vector capacities compile", build=True,
        extra_args=wasm_args + ["--external-runtime", "--whole-program", "--emit-ll", wasm_vec_ll, "--emit-h", wasm_vec_h])
    if wasm_vec_ok:
        with open(wasm_vec_h) as f:
            record("4b.5 generic Vec data erases to one pointer",
                   re.search(r"void\s*\*\s*ptr;", f.read()) is not None)
        with open(wasm_vec_ll) as f:
            wasm_ir = f.read()
        record("4b.5a fallible allocations remain nullable under optimization",
               re.search(r"declare (?:noalias )?ptr @bedrock_try_alloc\(i64, i64, i64\)", wasm_ir) is not None)
        for stride in (1, 8):
            limit = (2**31 - 1) // stride
            record(f"4b.6 wasm32 bounds {stride}-byte elements before allocation",
                   re.search(rf"icmp ule i64 [^,]+, {limit}\b", wasm_ir) is not None)

    # 4c. LLVM UB attributes
    ub_ll = os.path.join(tmp, "ub_mut_from_ref.ll")
    ub_ok, _, _ = check_ok(tmp, "ub_mut_from_ref.rkt", """#lang bedrock
(require bedrock/unsafe bedrock/std/sync)

(define-fn (inner_mut [x : (Ref u64)]) -> u64
  #:inline never
  (unsafe
    (let ([m (mut-from-ref x)])
      (ptr-write! m 99)
      (deref x))))

(define-fn (caller_mut [x : (Ref u64)]) -> u64
  #:inline never
  (inner_mut x))

(define-fn (mutex_touch [mu : (Ref (Mutex u64))]) -> u64
  #:inline never
  (mutex-with-lock mu (lambda ([v : (Mut u64)]) (set! v (+ v 1)) v)))

(export-c (run_ub [v : u64]) -> u64
  (let ([mu (mutex-new v)])
    (+ (caller_mut v) (mutex_touch mu))))
""", "4c.0 mut-from-ref & Mutex module compiles", build=True, extra_args=["--emit-ll", ub_ll])

    if ub_ok and os.path.exists(ub_ll):
        ll_str = open(ub_ll).read()
        def fn_hdr(pat):
            m = re.search(rf"^define [^\n]*@[^\s(]*{pat}[^\n]*", ll_str, re.M)
            return m.group(0) if m else None
        for name, desc in [
            ("inner_mut", "4c.1 inner_mut (uses mut-from-ref) omits readonly and noalias on Ref param"),
            ("caller_mut", "4c.2 caller_mut (transitively calls mut-from-ref) omits readonly and noalias on Ref param"),
            ("mutex_touch", "4c.3 mutex_touch (Ref (Mutex u64) contains raw Ptr) omits readonly and noalias"),
        ]:
            h = fn_hdr(name)
            ok = bool(h) and not re.search(r"\breadonly\b", h) and not re.search(r"\bnoalias\b", h)
            record(desc, ok, h or f"missing {name}")

    if shutil.which(os.environ.get("RACKET", "racket")):
        print("\n=== 5. Imported Bedrock macros ===")
        # The consumer has no local macros or Racket requires. Recompiling
        # after changing only the provider must invalidate the cached expansion.
        provider = os.path.join(tmp, "provider.rkt")
        macro_src = """#lang bedrock
(require (for-syntax racket/base))
(provide answer)
(define-syntax (answer stx) #'42)
"""
        consumer = """#lang bedrock
(require (only-in "provider.rkt" answer))
(export-c (value) -> i64 (answer))
"""
        with open(provider, "w") as f:
            f.write(macro_src)
        check_ok(tmp, "consumer.rkt", consumer, "5a.1 expand imported kernel syntax", build=True)
        with open(provider, "w") as f:
            f.write(macro_src.replace("42", "#t"))
        check_error(tmp, "consumer.rkt", consumer, "5a.2 invalidate expansion on provider change",
                    expect_substrings=["i64", "bool"])

    print("\n=== 6. Compiler Migration Soundness Regressions ===")

    # 6a. Generic transmute / Type::Var wildcard must be rejected
    check_error(tmp, "neg_generic_transmute.rkt", """#lang bedrock
(define-fn (bad #:forall (A B) [x : A]) -> B x)
(export-c (run [x : u64]) -> bool (bad #:types (u64 bool) x))
""", "6a.1 rejects generic transmute A -> B", expect_substrings=["type mismatch"])

    # 6b. Passing integer literal where bool expected must be rejected
    check_error(tmp, "neg_int_as_bool.rkt", """#lang bedrock
(define-fn (f [b : bool]) -> u64 (if b 1 0))
(export-c (run) -> u64 (f 1))
""", "6b.1 rejects integer literal passed as bool", expect_substrings=["bool"])

    # 6c. Non-exhaustive match must be rejected
    check_error(tmp, "neg_nonexhaustive_match.rkt", """#lang bedrock
(define-union Color (Red) (Green) (Blue))
(define-fn (bad [c : Color]) -> u64
  (match c
    [(Red) 1]
    [(Green) 2]))
""", "6c.1 rejects non-exhaustive match missing Blue", expect_substrings=["Blue"])

    # 6d. Nested Opt<Opt<Box<u64>>> resource move-twice must be rejected
    check_error(tmp, "neg_nested_box_copy.rkt", """#lang bedrock
(define-union Opt #:forall (T) (None) (Some [v : T]))
(define-fn (consume [x : (Opt (Opt (Box u64)))]) -> u64 0)
(define-fn (bad [x : (Opt (Opt (Box u64)))]) -> u64
  (let ([a (consume x)])
    (+ a (consume x))))
""", "6d.1 rejects use-after-move of nested Opt<Opt<Box<u64>>>", expect_substrings=["move"])

    # 6e. Out-of-range u8 literal 256 in #:requires must NOT wrap to 0 and create vacuous proof
    check_error(tmp, "neg_u8_lit_overflow.rkt", """#lang bedrock
(define-fn (bad [s : (Ref (Slice u8 n))] [n : u8] [i : u8]) -> u8
  #:requires (< n 256)
  (slice-ref s i))
""", "6e.1 rejects vacuous proof from out-of-range u8 literal 256 in #:requires", expect_substrings=["refuted"])

    # 6f. Safe atomic-ptr-load on (AtomicPtr (Shared T)) rejected outside unsafe
    check_error(tmp, "neg_safe_atomic_ptr_shared.rkt", """#lang bedrock
(define-fn (bad [p : (Ref (AtomicPtr (Shared u64)))]) -> u64
  (let ([raw (atomic-ptr-load p)])
    0))
""", "6f.1 rejects safe atomic-ptr-load on (AtomicPtr (Shared T))", expect_substrings=["unsafe"])

    # 6g. #:send without bedrock/unsafe rejected
    check_error(tmp, "neg_send_without_unsafe.rkt", """#lang bedrock
(define-struct Holder #:send [x : u64])
(export-c (run) -> u64 0)
""", "6g.1 rejects #:send without importing bedrock/unsafe", expect_substrings=["unsafe"])

    # 6h. #:no-suspend subtyping & violation rejected
    check_error(tmp, "neg_nosuspend_subtyping.rkt", """#lang bedrock
(define-fn (takes-ns [f : (Fn #:no-suspend ([x : u64]) -> u64)]) -> u64 (f 1))
(define-fn (forward [f : (Fn ([x : u64]) -> u64)]) -> u64 (takes-ns f))
""", "6h.1 rejects passing ordinary Fn where (Fn #:no-suspend ...) is required")

    check_error(tmp, "neg_nosuspend_body_suspend.rkt", """#lang bedrock
(define-fn (takes-ns [f : (Fn #:no-suspend ([x : u64]) -> u64)]) -> u64 (f 1))
(define-fn (bad) -> u64 #:effects (Suspend)
  (takes-ns (lambda ([x : u64]) (perform Suspend) x)))
""", "6h.2 rejects Suspend inside #:no-suspend lambda")

    # 6i. with-epoch closure smuggling & transitive Suspend rejected
    check_error(tmp, "neg_epoch_smuggle.rkt", """#lang bedrock
(define-fn (bad [f : (Fn () -> u64)]) -> u64
  (with-epoch (f)))
""", "6i.1 rejects opaque Fn call inside with-epoch")

    # 6j. COI proof cache poisoning guard
    cache_dir = os.path.join(tmp, "coi_cache")
    os.makedirs(cache_dir, exist_ok=True)
    coi_env = os.environ.copy()
    coi_env["BEDROCK_PROOF_CACHE_DIR"] = cache_dir
    coi_p1 = os.path.join(tmp, "coi_vacuous.rkt")
    with open(coi_p1, "w") as f:
        f.write("""#lang bedrock
(define-fn (vacuous [s : (Ref (Slice u8 n))] [n : u64] [i : u64] [k : u64]) -> u8
  #:requires (= k 0)
  #:requires (= k 1)
  (slice-ref s i))
""")
    rc1, _, _ = run_cmd([BEDROCKC, "check", coi_p1], env=coi_env)
    record("6j.1 vacuous contradictory-premise function checks under fresh proof cache", rc1 == 0)
    coi_p2 = os.path.join(tmp, "coi_sound.rkt")
    with open(coi_p2, "w") as f:
        f.write("""#lang bedrock
(define-fn (not_vacuous [s : (Ref (Slice u8 n))] [n : u64] [i : u64]) -> u8
  (slice-ref s i))
""")
    rc2, _, _ = run_cmd([BEDROCKC, "check", coi_p2], env=coi_env)
    record("6j.2 unprovable slice-ref is NOT falsely cached from contradictory premise", rc2 != 0)

    # 6k. Cross-module spec_key isolation (two modules with identical private fn name)
    mod_a = os.path.join(tmp, "spec_mod_a.rkt")
    mod_b = os.path.join(tmp, "spec_mod_b.rkt")
    with open(mod_a, "w") as f:
        f.write("""#lang bedrock
(provide call-a)
(define-fn (helper [x : u64]) -> u64 (+ x 10))
(define-fn (call-a [x : u64]) -> u64 (helper x))
""")
    with open(mod_b, "w") as f:
        f.write("""#lang bedrock
(provide call-b)
(define-fn (helper [x : u64]) -> u64 (+ x 200))
(define-fn (call-b [x : u64]) -> u64 (helper x))
""")
    spec_main = os.path.join(tmp, "spec_collision_main.rkt")
    with open(spec_main, "w") as f:
        f.write("""#lang bedrock
(require "spec_mod_a.rkt" "spec_mod_b.rkt")
(export-c (sum_ab [x : u64]) -> u64 (+ (call-a x) (call-b x)))
""")
    rc_sc, out_sc, err_sc = run_cmd([BEDROCKC, "interp", spec_main, "--fn", "sum_ab", "--arg", "5", "--no-cache"])
    record("6k.1 cross-module private fn names do not collide (15 + 205 = 220)",
           rc_sc == 0 and out_sc.strip() == "220", f"rc={rc_sc} out={out_sc!r} err={err_sc!r}")

    # 6l. Packed struct field #:align rejected
    check_error(tmp, "neg_packed_field_align.rkt", """#lang bedrock
(define-struct BadPacked #:layout packed [a : u8] [b : u64 #:align 16])
""", "6l.1 rejects #:align on field of packed struct", expect_substrings=["packed"])

    # 6m. Invalid atomic memory orderings rejected
    check_error(tmp, "neg_atomic_load_release.rkt", """#lang bedrock
(define-fn (bad [a : (Ref AtomicU64)]) -> u64 (atomic-load a #:order release))
""", "6m.1 rejects #:order release on atomic-load", expect_substrings=["release"])
    check_error(tmp, "neg_atomic_store_acquire.rkt", """#lang bedrock
(define-fn (bad [a : (Ref AtomicU64)]) -> Unit (atomic-store! a 1 #:order acquire))
""", "6m.2 rejects #:order acquire on atomic-store!", expect_substrings=["acquire"])
    check_error(tmp, "neg_atomic_unknown_order.rkt", """#lang bedrock
(define-fn (bad [a : (Ref AtomicU64)]) -> u64 (atomic-load a #:order bogus))
""", "6m.3 rejects unknown atomic #:order", expect_substrings=["bogus"])

    # 6n. Unknown CPU feature in #:target rejected
    check_error(tmp, "neg_unknown_target_feat.rkt", """#lang bedrock
(define-fn (bad [x : u64]) -> u64 #:target bogus_isa x)
""", "6n.1 rejects unknown CPU feature in #:target", expect_substrings=["unknown CPU feature"])

    # 6o. Abort-carrying for-index inside ScopedSlot (var + for-index + perform)
    fi_ok, _, _ = check_ok(tmp, "pos_for_index_abort_scoped.rkt", """#lang bedrock
(define-effect (Bail [v : i64]) #:abort)
(define-fn (inner [n : u64] [lim : i64]) -> i64
  #:effects (Bail)
  (var [sum : i64 0])
  (for-index ([i n])
    (set! sum (+ sum (zext i64 i)))
    (when (> sum lim) (perform Bail sum)))
  sum)
(export-c (run_fi [n : u64] [lim : i64]) -> i64
  (handle (inner n lim) [(Bail v) (+ v 1000)]))
""", "6o.1 abort-carrying for-index inside ScopedSlot builds cleanly", build=True)
    if fi_ok:
        rc_fi, out_fi, err_fi = run_cmd([BEDROCKC, "interp", os.path.join(tmp, "pos_for_index_abort_scoped.rkt"),
                                         "--fn", "run_fi", "--arg", "10", "--arg", "5", "--no-cache"])
        record("6o.2 abort-carrying for-index returns exact aborted value (0+1+2+3=6 -> 1006)",
               rc_fi == 0 and out_fi.strip() == "1006", f"rc={rc_fi} out={out_fi!r} err={err_fi!r}")

    # 6p. LocalStatic pointer identity in #lang bedrock/abi
    abi_ll = os.path.join(tmp, "abi_static.ll")
    abi_ok, _, _ = check_ok(tmp, "abi_local_static.rkt", """#lang bedrock/abi
(require bedrock/unsafe)
(export-c (same_static_ptr) -> i64
  (static [buf : (Array i64 2)] (init 10 20))
  (var [p1 : (Ptr i64)] (addr (at buf 0)))
  (var [p2 : (Ptr i64)] (addr (at buf 0)))
  (if (= p1 p2) (return 1) (return 0)))
""", "6p.1 #lang bedrock/abi function-local static pointer identity builds", build=True, extra_args=["--emit-ll", abi_ll])
    if abi_ok and os.path.exists(abi_ll):
        abi_ir = open(abi_ll).read()
        record("6p.2 #lang bedrock/abi function-local static emits single non-unnamed_addr global",
               "@.bedrock.lstat.same_static_ptr.0 = private constant [2 x i64]" in abi_ir
               and "@.bedrock.lstat.same_static_ptr.1" not in abi_ir,
               abi_ir[:400])

    # 6q. Owned resource loop bindings (Shared scalar, aggregate resource, swap, break, abort)
    loop_res_path = os.path.join(tmp, "pos_loop_owned_res.rkt")
    loop_res_ok, _, _ = check_ok(tmp, "pos_loop_owned_res.rkt", """#lang bedrock
(define-union OptS (NoneS) (SomeS [v : (Shared u64)]))
(define-effect (AbortLoop) #:abort)

(export-c (test_loop_res) -> u64
  (let ([root : (Shared u64) (share 10)]
        [other : (Shared u64) (share 20)])
    ;; 1. Shared scalar binding: recur with fresh clone drops old cur, normal exit drops final cur.
    (loop ([cur : (Shared u64) (shared-clone root)] [n : u64 0])
      (when (< n 4)
        (let ([nxt (shared-clone other)])
          (recur nxt (+ n 1)))))
    (let ([rc1 (+ (shared-ref-count root) (shared-ref-count other))])
      ;; 2. Shared scalar binding: moving cur on recur & returning cur on exit transfers without double-drop.
      (let ([ret : (Shared u64)
             (loop ([cur : (Shared u64) (shared-clone root)] [n : u64 0])
               (if (< n 3)
                   (recur cur (+ n 1))
                   cur))])
        (let ([rc2 (shared-ref-count root)]
              [vret (shared-deref ret)])
          ;; 3. Break drops still-live owned loop binding.
          (let ([brk : u64
                 (loop ([cur : (Shared u64) (shared-clone other)] [n : u64 0])
                   (if (= n 2)
                       (break (shared-deref cur))
                       (recur (shared-clone root) (+ n 1))))])
            ;; 4. Aggregate resource binding + parallel swap `(recur b a)`.
            (let ([sw : u64
                   (loop ([a : OptS (SomeS (shared-clone root))]
                          [b : OptS (SomeS (shared-clone other))]
                          [n : u64 0])
                     (if (< n 3)
                         (recur b a (+ n 1))
                         (match a
                           [(NoneS) 0]
                           [(SomeS s) (shared-deref s)])))])
              ;; 5. Abort effect inside loop drops owned loop bindings.
              (let ([ab : u64
                     (handle
                       (loop ([cur : (Shared u64) (shared-clone root)]
                              [agg : OptS (SomeS (shared-clone other))]
                              [n : u64 0])
                         (if (= n 2)
                             (perform AbortLoop)
                             (recur (shared-clone other) (SomeS (shared-clone root)) (+ n 1))))
                       [(AbortLoop) 7])])
                ;; rc1=2 (1+1), rc2=2 (root+ret), final counts: root=2 (root+ret), other=1
                (if (and (= rc1 2) (= rc2 2) (= vret 10) (= brk 10) (= sw 20) (= ab 7)
                         (= (shared-ref-count root) 2) (= (shared-ref-count other) 1))
                    1
                    0)))))))))
""", "6q.1 owned resource loop bindings compile cleanly", build=True)
    if loop_res_ok:
        rc_lr, out_lr, err_lr = run_cmd([BEDROCKC, "interp", loop_res_path,
                                         "--fn", "test_loop_res", "--no-cache"])
        record("6q.2 owned resource loop bindings drop accurately on recur/exit/break/swap/abort",
               rc_lr == 0 and out_lr.strip() == "1", f"rc={rc_lr} out={out_lr!r} err={err_lr!r}")

    # =========================================================================
    # Section 7: Soundness tests for new language features (switch, #:layout union,
    #            preserve-none + tail-call/tail-dispatch, MaybeUninit, rebindable loop borrows)
    # =========================================================================

    # 7a. switch rejects duplicate case key & non-integer target
    check_error(tmp, "s7a_dup.rkt", """
#lang bedrock
(define-const K1 : i64 5)
(define-fn (f [x : i64]) -> i64
  (switch x [5 1] [K1 2] [else 0]))
""", "7a.1 switch duplicate case key rejected", expect_substrings=["duplicate"])

    check_error(tmp, "s7a_nonint.rkt", """
#lang bedrock
(define-fn (f [x : f64]) -> i64
  (switch x [1 1] [else 0]))
""", "7a.2 switch non-integer target rejected", expect_substrings=["integer"])

    # 7b. #:layout union rejects resource fields
    check_error(tmp, "s7b_union_res.rkt", """
#lang bedrock
(define-struct BadU #:layout union
  [a : u64]
  [b : (Box u64)])
(define-fn (f) -> u64 0)
""", "7b.1 #:layout union with non-POD Box field rejected", expect_substrings=["POD"])

    # 7c. tail-call / tail-dispatch soundness rules
    check_error(tmp, "s7c_nontail.rkt", """
#lang bedrock
(define-fn (g [n : i64]) -> i64
  (if (<= n 0) 0 (+ 1 (tail-call g (- n 1)))))
""", "7c.1 tail-call outside tail position rejected", expect_substrings=["tail"])

    check_error(tmp, "s7c_defer.rkt", """
#lang bedrock
(define-fn (g [n : i64]) -> i64
  (defer (void)
    (if (<= n 0) 0 (tail-call g (- n 1)))))
""", "7c.2 tail-call inside defer barrier rejected", expect_substrings=["tail"])

    check_error(tmp, "s7c_dangle.rkt", """
#lang bedrock
(define-fn (g [p : (Ref u64)] [n : i64]) -> u64
  (if (<= n 0)
      (deref p)
      (let ([local : u64 99])
        (tail-call g local (- n 1)))))
""", "7c.3 tail-call with dangling local stack borrow rejected", expect_substrings=["tail"])

    check_error(tmp, "s7c_drop.rkt", """
#lang bedrock
(define-fn (g [n : i64]) -> i64
  (if (<= n 0)
      0
      (let ([b (box-new (zext u64 7))])
        (tail-call g (- n 1)))))
""", "7c.4 tail-call while unmoved owned Box still requires drop rejected", expect_substrings=["drop"])

    check_error(tmp, "s7c_cc.rkt", """
#lang bedrock
(define-fn (h0 [x : i64]) -> i64 #:cc preserve-none x)
(define-fn (h1 [x : i64]) -> i64 x)
(define-dispatch-table BadDT #:cc preserve-none (h0 h1))
(define-fn (main) -> i64 (dispatch BadDT 0 1))
""", "7c.5 define-dispatch-table CC mismatch rejected", expect_substrings=["calling convention"])

    # 7d. MaybeUninit safety rules
    check_error(tmp, "s7d_take_safe.rkt", """
#lang bedrock
(require bedrock/unsafe)
(define-fn (f) -> u64
  (var ([m : (MaybeUninit u64) (maybe-uninit-new (zext u64 1))])
    (maybe-uninit-take! m)))
""", "7d.1 maybe-uninit-take! outside unsafe rejected", expect_substrings=["unsafe"])

    check_error(tmp, "s7d_deref_safe.rkt", """
#lang bedrock
(require bedrock/unsafe)
(define-fn (f) -> u64
  (let ([m (maybe-uninit-new (zext u64 1))])
    (let-view ([r (maybe-uninit-deref m)])
      (deref r))))
""", "7d.2 maybe-uninit-deref outside unsafe rejected", expect_substrings=["unsafe"])

    check_error(tmp, "s7d_dup_res.rkt", """
#lang bedrock
(define-fn (f) -> u64
  (let ([m (maybe-uninit-new (box-new (zext u64 1)))])
    (let ([a m] [b m])
      0)))
""", "7d.3 duplicating non-copyable (MaybeUninit (Box u64)) rejected", expect_substrings=["use after move"])

    # 7e. Rebindable scoped loop borrow soundness rules
    check_error(tmp, "s7e_dangle.rkt", """
#lang bedrock
(define-struct Node #:layout c [v : u64])
(define-fn (f [root : (Ref Node)]) -> u64
  (loop ([cur : (Ref Node) root] [n : u64 0])
    (if (= n 2)
        (field cur v)
        (let ([tmp (Node 42)])
          (recur tmp (+ n 1))))))
""", "7e.1 recur borrowing loop-local value rejected (dangling borrow)", expect_substrings=["loop-local"])

    check_error(tmp, "s7e_outer_var.rkt", """
#lang bedrock
(define-struct Node #:layout c [v : u64])
(define-fn (f) -> u64
  (var ([a : Node (Node 1)] [b : Node (Node 2)])
    (loop ([cur : (Ref Node) a] [n : u64 0])
      (if (= n 2)
          (field cur v)
          (begin
            (set-field! b v 99)
            (recur b (+ n 1)))))))
""", "7e.2 recur borrowing unlocked outer var rejected", expect_substrings=["loop-local"])

    check_error(tmp, "s7e_alias_mut.rkt", """
#lang bedrock
(define-struct Node #:layout c [v : u64])
(define-fn (f [a : (Mut Node)] [b : (Mut Node)]) -> u64
  (loop ([x : (Mut Node) a] [y : (Mut Node) b] [n : u64 0])
    (if (= n 1)
        (+ (field x v) (field y v))
        (recur x x (+ n 1)))))
""", "7e.3 recur passing overlapping Mut borrows rejected", expect_substrings=["alias"])

    check_error(tmp, "s7e_mut_locked.rkt", """
#lang bedrock
(define-struct Node #:layout c [v : u64])
(define-fn (f) -> u64
  (var ([a : Node (Node 1)])
    (loop ([cur : (Ref Node) a] [n : u64 0])
      (if (= n 1)
          (field cur v)
          (begin
            (set-field! a v 99)
            (recur cur (+ n 1)))))))
""", "7e.4 mutating outer var locked by loop Ref borrow rejected", expect_substrings=["borrow"])

    # 7f. Named/zero-rest struct init & define-enum soundness
    check_error(tmp, "s7f_missing_field.rkt", """
#lang bedrock
(define-struct Pair #:layout c [a : i64] [b : i64])
(define-fn (f) -> Pair (Pair #:a 1))
""", "7f.1 named struct init missing required field without #:.. rejected", expect_substrings=["missing"])

    check_error(tmp, "s7f_dup_field.rkt", """
#lang bedrock
(define-struct Pair #:layout c [a : i64] [b : i64])
(define-fn (f) -> Pair (Pair #:a 1 #:a 2 #:b 3))
""", "7f.2 duplicate named field in struct init rejected", expect_substrings=["duplicate"])

    check_error(tmp, "s7f_unknown_field.rkt", """
#lang bedrock
(define-struct Pair #:layout c [a : i64] [b : i64])
(define-fn (f) -> Pair (Pair #:a 1 #:z 2))
""", "7f.3 unknown named field in struct init rejected", expect_substrings=["unknown"])

    check_error(tmp, "s7f_zero_box.rkt", """
#lang bedrock
(define-struct HasBox #:layout c [a : i64] [b : (Box i64)])
(define-fn (f) -> HasBox (HasBox #:a 1 #:..))
""", "7f.4 #:.. omitting owned Box resource rejected", expect_substrings=["zero"])

    check_error(tmp, "s7f_zero_drop.rkt", """
#lang bedrock
(define-struct Res #:layout c #:drop drop-res [x : i64])
(define-fn (drop-res [r : (Mut Res)]) -> Unit (void))
(define-struct Wrap #:layout c [a : i64] [r : Res])
(define-fn (f) -> Wrap (Wrap #:a 1 #:..))
""", "7f.5 #:.. omitting #:drop struct rejected", expect_substrings=["zero"])

    check_error(tmp, "s7f_zero_ptr.rkt", """
#lang bedrock
(define-struct HasPtr #:layout c [a : i64] [p : (Ptr u8)])
(define-fn (f) -> HasPtr (HasPtr #:a 1 #:..))
""", "7f.6 #:.. omitting raw Ptr outside unsafe rejected", expect_substrings=["unsafe"])

    check_error(tmp, "s7f_enum_dup.rkt", """
#lang bedrock
(define-enum E : i32 A B A)
(define-fn (f) -> i32 A)
""", "7f.7 define-enum duplicate member name rejected", expect_substrings=["duplicate"])

    check_error(tmp, "s7f_enum_ovf.rkt", """
#lang bedrock
(define-enum E : u8 [A 255] B)
(define-fn (f) -> u8 B)
""", "7f.8 define-enum counter overflow for u8 rejected", expect_substrings=["out of range"])

    # 7g. define-static / define-thread-local / #:static-zero soundness
    check_error(tmp, "s7g_static_plain.rkt", """
#lang bedrock
(define-static G : u64 0)
(define-fn (f) -> u64 0)
""", "7g.1 define-static rejecting non-atomic u64", expect_substrings=["static"])

    check_error(tmp, "s7g_static_nonsend.rkt", """
#lang bedrock
(define-static G : (AtomicPtr u8))
(define-fn (f) -> u64 0)
""", "7g.2 define-static rejecting non-Send AtomicPtr u8", expect_substrings=["Send"])

    check_error(tmp, "s7g_static_move.rkt", """
#lang bedrock
(define-static G : AtomicU64)
(define-fn (take [a : AtomicU64]) -> u64 (atomic-load a))
(define-fn (f) -> u64 (take (static-ref G)))
""", "7g.3 moving (static-ref G) by value rejected", expect_substrings=["moved", "static"])

    check_error(tmp, "s7g_static_mut.rkt", """
#lang bedrock
(define-static G : AtomicU64)
(define-fn (f) -> u64
  (let-view #:mut ([r (static-ref G)])
    (atomic-load r)))
""", "7g.4 let-view #:mut on static-ref rejected", expect_substrings=["mut"])

    check_error(tmp, "s7g_static_on_tls.rkt", """
#lang bedrock
(define-thread-local T : u64 0)
(define-fn (f) -> u64
  (let-view ([r (static-ref T)])
    (deref r)))
""", "7g.5 static-ref on thread-local rejected", expect_substrings=["thread-local"])

    check_error(tmp, "s7g_tls_on_static.rkt", """
#lang bedrock
(define-static G : AtomicU64)
(define-fn (f) -> u64 (atomic-load (tls-get G)))
""", "7g.6 tls-get on define-static rejected", expect_substrings=["static"])

    check_error(tmp, "s7g_tls_box.rkt", """
#lang bedrock
(define-thread-local T : (Box u64))
(define-fn (f) -> u64 0)
""", "7g.7 define-thread-local rejecting Box resource", expect_substrings=["thread-local"])

    check_error(tmp, "s7g_static_zero_bad.rkt", """
#lang bedrock
(define-struct BadSZ #:layout c #:static-zero [x : u64])
(define-fn (f) -> u64 0)
""", "7g.8 #:static-zero rejecting plain non-atomic field", expect_substrings=["static-zero"])

    # 7h. Nullable C function pointer (CFn) soundness
    check_error(tmp, "s7h_cfn_call_no_req.rkt", """
#lang bedrock
(define-fn (cb [x : i32]) -> i32 x)
(define-fn (f) -> i32 (cfn-call (cfn-ref cb) 1))
""", "7h.1 cfn-call without (require bedrock/unsafe) rejected", expect_substrings=["unsafe"])

    check_error(tmp, "s7h_cfn_call_no_block.rkt", """
#lang bedrock
(require bedrock/unsafe)
(define-fn (cb [x : i32]) -> i32 x)
(define-fn (f) -> i32 (cfn-call (cfn-ref cb) 1))
""", "7h.2 cfn-call outside (unsafe ...) block rejected", expect_substrings=["unsafe"])

    check_error(tmp, "s7h_cfn_preserve_none.rkt", """
#lang bedrock
(define-fn (cb [x : i32]) -> i32 #:cc preserve-none x)
(define-fn (f) -> (CFn (i32) -> i32) (cfn-ref cb))
""", "7h.3 cfn-ref rejecting #:cc preserve-none target", expect_substrings=["calling convention"])

    check_error(tmp, "s7h_cfn_ref_param.rkt", """
#lang bedrock
(define-fn (cb [x : (Ref i32)]) -> i32 (deref x))
(define-fn (f) -> (CFn (i32) -> i32) (cfn-ref cb))
""", "7h.4 cfn-ref rejecting Ref parameter target", expect_substrings=["owned"])

    check_error(tmp, "s7h_cfn_effect.rkt", """
#lang bedrock
(define-effect Boom #:abort)
(define-fn (cb [x : i32]) -> i32 #:effects (Boom) (perform Boom))
(define-fn (f) -> (CFn (i32) -> i32) (cfn-ref cb))
""", "7h.5 cfn-ref rejecting effectful target", expect_substrings=["effect"])

    check_error(tmp, "s7h_cfn_box_param.rkt", """
#lang bedrock
(define-fn (f [cb : (CFn ((Box u64)) -> Unit)]) -> Unit (void))
""", "7h.6 CFn rejecting non-C-ABI Box parameter type", expect_substrings=["C-ABI"])

    # 7i. Sibling #:call handler capture aliasing & deduplication (no unsound noalias/readonly)
    cap_ok, cap_o, _ = check_ok(tmp, "s7i_cap_alias.rkt", """#lang bedrock
(define-effect (SetFlag [v : i32]) -> Unit #:call)
(define-effect (GetFlag) -> i32 #:call)

(define-fn (helper [n : i32]) -> i32
  #:effects (SetFlag GetFlag)
  #:inline never
  (let ([a (perform GetFlag)])
    (perform SetFlag (+ a n))
    (perform GetFlag)))

(define-fn (rec_sum [n : i32]) -> i32
  #:effects (SetFlag GetFlag)
  #:inline never
  (if (<= n 0)
      (perform GetFlag)
      (begin
        (perform SetFlag (+ (perform GetFlag) n))
        (rec_sum (- n 1)))))

(export-c (test_cap_alias [n : i32]) -> i32
  (var [flag : i32 10])
  (handle
    (helper n)
    [(SetFlag v) (set! flag v)]
    [(GetFlag) flag]))

(export-c (test_cap_rec [n : i32]) -> i32
  (var [flag : i32 0])
  (handle
    (rec_sum n)
    [(SetFlag v) (set! flag v)]
    [(GetFlag) flag]))
""", "7i.1 sibling Mut+Ref #:call handler capture aliasing builds", build=True)
    if cap_ok:
        cap_drv = os.path.join(tmp, "s7i_drv.c")
        cap_bin = os.path.join(tmp, "s7i_bin")
        with open(cap_drv, "w") as f:
            f.write("""#include <stdint.h>
extern int32_t test_cap_alias(int32_t);
extern int32_t test_cap_rec(int32_t);
int main(void) {
    if (test_cap_alias(5) != 15) return 1;
    if (test_cap_rec(10) != 55) return 2;
    return 0;
}
""")
        rc, _, err = run_cmd(["clang", "-O2", cap_drv, cap_o, "-o", cap_bin])
        record("7i.2 sibling Mut+Ref #:call handler driver links", rc == 0, err[:200])
        if rc == 0:
            rc, _, err = run_cmd([cap_bin])
            record("7i.3 sibling Mut+Ref #:call handlers observe writes at -O2", rc == 0, f"rc={rc} {err[:200]}")

    # 7j. Early return in plain define-test & sound static abort upper bound on recursive ancestors
    s7j_ret = os.path.join(tmp, "s7j_ret.rkt")
    with open(s7j_ret, "w") as f:
        f.write("""#lang bedrock
(define-test early-ret-bool
  (when #t (return #t))
  #f)
(define-test early-ret-unit
  (when #t (return (void)))
  (void))
""")
    rc, _, err = run_cmd([BEDROCKC, "test", s7j_ret, "--mode", "native", "--checked"])
    record("7j.1 early return inside plain define-test (bool & Unit)", rc == 0, err[:200])

    s7j_rec = os.path.join(tmp, "s7j_rec.rkt")
    with open(s7j_rec, "w") as f:
        f.write("""#lang bedrock
(require bedrock/std/os bedrock/std/result)
(define-effect UnrelatedAbort #:abort)
(define-fn (rec-a [n : u64]) -> u64
  (if (= n 0) 0 (+ 1 (rec-b (- n 1)))))
(define-fn (rec-b [n : u64]) -> u64
  (if (= n 0) 0 (+ 1 (rec-a (- n 1)))))
(define-fn (unused-abort [x : u64]) -> u64
  #:effects (UnrelatedAbort)
  (when (= x 0) (perform UnrelatedAbort))
  x)
(define-test pure-mutrec-in-thread
  (match (os-thread-spawn #:types (u64 u64) 8 (lambda ([n : u64]) (rec-a n)))
    [(Ok th)
     (match (os-thread-join th)
       [(Ok v) (= v 8)]
       [(Err _e) #f])]
    [(Err _e) #f]))
""")
    rc, _, err = run_cmd([BEDROCKC, "test", s7j_rec, "--mode", "native", "--checked"])
    record("7j.2 pure mutually-recursive functions allowed inside closure-pack-cfn / os-thread-spawn", rc == 0, err[:200])

    check_error(tmp, "s7j_bad_rec.rkt", """#lang bedrock
(require bedrock/std/os bedrock/std/result)
(define-effect Boom #:abort)
(define-fn (bad-rec [n : u64]) -> u64
  #:effects (Boom)
  (if (= n 0) (perform Boom) (bad-rec (- n 1))))
(export-c (bad_spawn) -> i64
  (handle
    (match (os-thread-spawn #:types (u64 u64) 3 (lambda ([n : u64]) (bad-rec n)))
      [(Ok _th) 1]
      [(Err _e) 0])
    [(Boom) -1]))
""", "7j.3 aborting recursive function still rejected inside closure-pack-cfn",
        build=True, expect_substrings=["closure-pack-cfn", "abort"])

    # 7k. Multi-core refcounted actors, non-Send field rejection, Option niche, timeout ask, & DST
    check_error(tmp, "s7k_nonsend_field.rkt", """#lang actor
(define-struct NotSend #:layout c [p : (Ptr u8)])
(define-actor BadActor
  [raw : NotSend]
  (on (Ping) -> i64 1))
""", "7k.1 non-sendable actor field rejected by ownership checker",
        expect_substrings=["sendable"])

    check_error(tmp, "s7k_use_after_move.rkt", """#lang actor
(define-actor C
  [n : i64]
  (on (Get) -> i64 (field self n)))
(define-actor Relay
  [n : i64]
  (on (Take [c : (Actor C)]) -> i64 (ask! c Get)))
(export-c (bad_move) -> i64
  (let ([c (spawn C 7)]
        [r (spawn Relay 0)])
    (let ([_a (ask! r Take c)])
      (ask! c Get))))
""", "7k.2 actor handle is affine resource (use after move rejected)",
        expect_substrings=["use after move"])

    s7k_life = os.path.join(tmp, "s7k_life.rkt")
    with open(s7k_life, "w") as f:
        f.write("""#lang actor
(require bedrock/std/option bedrock/std/os)

(define-actor Worker
  [b : (Box i64)]
  (on (SlowAdd [v : i64]) -> Unit
    #:effects (OsClock)
    (os-sleep-ns 40000000)
    (let-view #:mut ([x (box-deref (field self b))])
      (mut-set! x (+ (deref x) v))))
  (on (GetBox [k : (Box i64)]) -> (Box i64)
    (let ([kv (box-unbox k)])
      (let-view ([x (box-deref (field self b))])
        (box-new (+ (deref x) kv))))))

(define-test actor-niche-and-timeout-and-drop
  (let ([sz (sizeof (Option (Actor Worker)))])
    (when (!= sz 8) (return #f)))
  (let ([w (spawn Worker (box-new 10))])
    ;; Kick off a 40ms background handler, then ask with a 2ms timeout & resource arg/reply.
    (send! w SlowAdd 5)
    (let ([res (ask-timeout-or! w GetBox (box-new 100)
                                #:timeout 2000000
                                #:or (box-new -7))])
      (let ([rv (box-unbox res)])
        (actor-drain!)
        ;; Wait for slow handler to finish and check real state!
        (let ([final (box-unbox (ask! w GetBox (box-new 1)))])
          (and (= rv -7) (= final 16)))))))
""")
    rc, _, err = run_cmd([BEDROCKC, "test", s7k_life, "--mode", "native", "--sanitize", "address"])
    record("7k.3 zero-Racket #lang actor Option niche (8B) + timed ask-timeout-or! + Box drop ASan",
           rc == 0, err[:240])
    rc, _, err = run_cmd([BEDROCKC, "test", s7k_life, "--mode", "native", "--sanitize", "thread"])
    record("7k.4 zero-Racket #lang actor timed ask-timeout-or! clean under TSan",
           rc == 0, err[:240])

    s7k_dst = os.path.join(tmp, "s7k_dst.rkt")
    with open(s7k_dst, "w") as f:
        f.write("""#lang actor
(require bedrock/std/prop bedrock/std/dst)

(define-actor Acc
  [bal : i64]
  (on (Debit [amt : i64] [dst : (Actor Acc)]) -> Unit
    (when (>= (field self bal) amt)
      (set-field! self bal (- (field self bal) amt))
      (send! dst Credit amt)))
  (on (Credit [amt : i64]) -> Unit
    (set-field! self bal (+ (field self bal) amt)))
  (on (Get) -> i64 (field self bal)))

(define-actor Driver
  [n : i64]
  (on (Go [a : (Actor Acc)] [b : (Actor Acc)] [x : i64] [y : i64]) -> Unit
    (send! a Debit x (clone-actor b))
    (send! b Debit y (clone-actor a))))

(define-dst (dst-actor-conservation [t : (Mut Tape)])
  (let* ([a (spawn Acc 100)]
         [b (spawn Acc 100)]
         [d (spawn Driver 0)]
         [x (zext i64 (prop-draw! t 80))]
         [y (zext i64 (prop-draw! t 80))])
    (send! d Go (clone-actor a) (clone-actor b) x y)
    (actor-drain!)
    (let ([tot (+ (ask! a Get) (ask! b Get))])
      (let-view ([(s n) (slice-lit "total-conserved")])
        (dst-always! (= tot 200) s n))
      (= tot 200))))
""")
    rc, _, err = run_cmd([BEDROCKC, "test", s7k_dst, "--mode", "native", "--seeds", "15", "--sanitize", "address"])
    record("7k.5 native define-dst deterministic actor simulation passes ASan",
           rc == 0, err[:240])
    rc, _, err = run_cmd([BEDROCKC, "test", s7k_dst, "--mode", "interp", "--seeds", "5"])
    record("7k.6 Core IR interp define-dst deterministic actor simulation passes",
           rc == 0, err[:240])

    print("\n=== 8. Types With the Same Name in Different Modules ===")

    def write_module(name, src):
        with open(os.path.join(tmp, name), "w") as f:
            f.write("#lang bedrock\n" + src)

    # A proof about `(sizeof T)` for one `Item` says nothing about another module's `Item`.
    write_module("same_view.rkt", """(provide size-of)
(define-fn (small [n : u64]) -> u64 #:requires (<= n 8) n)
(define-view (size-of #:forall (T) [x : (Ref T)]) -> [n : u64]
  (yield (small (sizeof T))))
""")
    write_module("same_drop.rkt", """(provide Bag make-bag)
(define-struct Bag #:forall (T) #:drop bag-drop [n : u64])
(define-fn (small [n : u64]) -> u64 #:requires (<= n 8) n)
(define-fn (bag-drop #:forall (T) [b : (Mut (Bag T))]) -> Unit
  (let ([k (small (sizeof T))]) (set-field! b n k)))
(define-fn (make-bag #:forall (T)) -> (Bag T) (Bag #:types (T) 1))
""")
    uses = {
        "view": "(let ([i (Item {})]) (let-view ([n (size-of i)]) n))",
        "drop": "(let ([b (make-bag #:types (Item))]) 1)",
    }
    for kind, use in uses.items():
        for size, fields, vals in [("a", "[x : u64]", "1"), ("b", "[x : u64] [y : u64] [z : u64]", "1 2 3"), ("c", "[y : u64]", "2")]:
            write_module(f"same_{kind}_{size}.rkt", f"""(require "same_{kind}.rkt")
(provide use-{size})
(define-struct Item {fields})
(define-fn (use-{size}) -> u64 {use.format(vals)})
""")
        for n, (first, second) in enumerate([("a", "b"), ("b", "a")], 1):
            check_error(tmp, f"neg_same_{kind}_{n}.rkt", f"""#lang bedrock
(require "same_{kind}_{first}.rkt" "same_{kind}_{second}.rkt")
(export-c (both) -> u64 (+ (use-{first}) (use-{second})))
""", f"8{'a' if kind == 'view' else 'b'}.{n} rejects a size-dependent {kind} that is only right for one of two `Item` structs", expect_substrings=["(<= 24 8)", "T = Item"])
        check_ok(tmp, f"pos_same_{kind}.rkt", f"""#lang bedrock
(require "same_{kind}_a.rkt" "same_{kind}_c.rkt")
(export-c (both) -> u64 (+ (use-a) (use-c)))
""", f"8{'a' if kind == 'view' else 'b'}.3 accepts it for two `Item` structs it is right for", build=True)

    # Each `Item` in a `Vec` is dropped by its own module's function.
    for mod, fields, vals in [("a", "[id : u64]", "7"), ("b", "[pad : u64] [id : u64]", "0 9")]:
        write_module(f"same_vec_{mod}.rkt", f"""(require bedrock/std/vec bedrock/unsafe)
(provide use-{mod})
(import-c dropped_{mod} ([id : u64]) -> Unit)
(define-struct Item #:drop item-drop {fields})
(define-fn (item-drop [i : (Mut Item)]) -> Unit (dropped_{mod} (field i id)))
(define-fn (use-{mod}) -> u64
  (let ([v (vec-new #:types (Item))])
    (vec-push! v (Item {vals}))
    (vec-len v)))
""")
    same_ok, same_o, _ = check_ok(tmp, "pos_same_vec.rkt", """#lang bedrock
(require "same_vec_a.rkt" "same_vec_b.rkt")
(export-c (test_same_name) -> u64 (+ (use-a) (use-b)))
""", "8c.1 `Vec`s of two `Item` structs with different destructors build", build=True)
    if same_ok:
        same_drv = os.path.join(tmp, "s8c_drv.c")
        same_bin = os.path.join(tmp, "s8c_bin")
        with open(same_drv, "w") as f:
            f.write("""#include <stdint.h>
static uint64_t a, b;
void dropped_a(uint64_t id) { a = a * 100 + id; }
void dropped_b(uint64_t id) { b = b * 100 + id; }
extern uint64_t test_same_name(void);
int main(void) {
    if (test_same_name() != 2) return 1;
    if (a != 7) return 2;
    if (b != 9) return 3;
    return 0;
}
""")
        rc, _, err = run_cmd(["clang", "-O2", same_drv, same_o, "-o", same_bin])
        record("8c.2 same-name destructor driver links", rc == 0, err[:200])
        if rc == 0:
            rc, _, err = run_cmd([same_bin])
            record("8c.3 each `Item` is dropped once, by its own destructor", rc == 0, f"rc={rc} {err[:200]}")

    # Nothing in the source calls a `#:drop` function, so its declaration has to rule out bad calls.
    drops = {
        "a larger struct than the dropped one": "(define-struct K [n : u64] [m : u64])\n(define-fn (h-drop [h : (Mut K)]) -> Unit (set-field! h m 5))",
        "a precondition nobody proves": "(define-fn (h-drop [h : (Mut H)]) -> Unit #:requires (< (field h n) 3) (set-field! h n 0))",
        "a second parameter": "(define-fn (h-drop [h : (Mut H)] [k : u64]) -> Unit (set-field! h n k))",
        "type parameters the struct does not have": "(define-fn (h-drop #:forall (T) [h : (Mut H)]) -> Unit (set-field! h n 0))",
        "an `export-c` body, which would never run": "(export-c (h-drop [h : (Mut H)]) -> Unit (set-field! h n 0))",
        "the value itself, which it could pass on to be dropped again": "(define-fn (h-drop [h : H]) -> Unit (void))",
        "a C function, which would never run": "(require bedrock/unsafe)\n(import-c h-drop ([h : (Mut H)]) -> Unit)",
    }
    for n, (what, drop_fn) in enumerate(drops.items(), 1):
        check_error(tmp, f"neg_drop_fn_{n}.rkt", f"""#lang bedrock
(define-struct H #:drop h-drop [n : u64])
{drop_fn}
(export-c (go) -> u64 (let ([h (H 9)]) 1))
""", f"8d.{n} rejects a `#:drop` function with {what}", expect_substrings=["#:drop function `h-drop` of struct `H` must be"])
    check_error(tmp, "neg_drop_fn_order.rkt", """#lang bedrock
(define-struct P #:forall (A B) #:drop p-drop [n : u64])
(define-fn (p-drop #:forall (A B) [p : (Mut (P B A))]) -> Unit (set-field! p n (sizeof A)))
""", "8d.8 rejects a `#:drop` function that swaps the struct's type parameters", expect_substrings=["(Mut (P A B))"])
    check_ok(tmp, "pos_drop_fn.rkt", """#lang bedrock
(define-struct P #:forall (A B) #:drop p-drop [n : u64])
(define-fn (p-drop #:forall (X Y) [p : (Mut (P X Y))]) -> Unit (set-field! p n (sizeof X)))
(export-c (go) -> u64 (let ([p (P #:types (u8 u64) 9)]) 1))
""", "8d.9 accepts one with type parameters of other names", build=True)

    print("\n=== 9. What Only Tests Reach ===")
    fits = "(define-fn (fits #:forall (T) [x : (Ref T)]) -> u64 (assert (<= (sizeof T) 8)) (sizeof T))"
    items = "(define-struct Item [x : u64])\n(define-struct Large [x : u64] [y : u64])"
    check_error(tmp, "neg_test_only_instance.rkt", f"""#lang bedrock
{fits}
{items}
(define-test large-fits (let ([l (Large 1 2)]) (= (fits l) 16)))
""", "9.1 rejects a size-dependent assertion that is false where only a `define-test` uses it", expect_substrings=["(<= 16 8)", "(with T = Large)"])
    check_error(tmp, "neg_test_same_name.rkt", f"""#lang bedrock
{fits}
{items}
(define-test fits (let ([l (Large 1 2)]) (= (fits l) 16)))
""", "9.2 rejects it if the test has the name of the function", expect_substrings=["(<= 16 8)", "(with T = Large)"])
    check_error(tmp, "neg_test_twice.rkt", """#lang bedrock
(define-test same (= 1 2))
(define-test same (= 1 1))
""", "9.3 rejects two tests with one name, whose results could not be told apart", expect_substrings=["already a define-test `same`"])
    same_name = os.path.join(tmp, "pos_test_same_name.rkt")
    with open(same_name, "w") as f:
        f.write(f"""#lang bedrock
{fits}
{items}
(define-test fits (let ([i (Item 1)]) (= (fits i) 8)))
""")
    rc, out, err = run_cmd([BEDROCKC, "test", same_name])
    record("9.4 `bedrockc test` runs a test with the name of a generic function", rc == 0 and "1 passed, 0 failed" in out, err or out)

    print("\n=== 10. What a Library Module Calls ===")
    # Nothing calls these functions, and a check has to look into them all the same.
    lib = """#lang bedrock
(provide Tick Bag Meter apply1 fits size-of make-bag small-pair)
(define-effect (Tick [n : u64]) -> Unit #:call)
(define-fn (apply1 [x : u64] [f : (Fn ([a : u64]) -> u64)]) -> u64 (f x))
(define-fn (fits #:forall (T) [x : (Ref T)]) -> u64 (assert (<= (sizeof T) 16)) (sizeof T))
(define-view (size-of #:forall (T) [x : (Ref T)]) -> [n : u64] (yield (fits x)))
(define-struct Bag #:forall (T) #:drop bag-drop [n : u64])
(define-fn (bag-drop #:forall (T) [b : (Mut (Bag T))]) -> Unit
  (begin (assert (<= (sizeof T) 16)) (set-field! b n 0)))
(define-fn (make-bag #:forall (T)) -> (Bag T) (Bag #:types (T) 1))
(define-struct Pair FIELDS)
(define-fn (small-pair [n : u64]) -> u64 (let ([p (Pair ARGS)]) (bitxor n (fits p))))
(define-actor Meter [n : u64]
  (on (Read) -> u64 (let ([p (Pair ARGS)]) (fits p))))
"""
    uses = {
        "a function": "(define-fn (use) -> u64 (let ([i (item)]) (fits i)))",
        "one that takes a closure": "(define-fn (use [f : (Fn ([a : u64]) -> u64)]) -> u64 (let ([i (item)]) (f (fits i))))",
        "one that makes a closure": "(define-fn (use) -> u64 (apply1 1 (lambda ([a : u64]) (let ([i (item)]) (bitxor a (fits i))))))",
        "one that performs an effect": "(define-fn (use) -> u64 #:effects (Tick) (let ([i (item)]) (begin (perform Tick 1) (fits i))))",
        "one that uses a view": "(define-fn (use) -> u64 (let ([i (item)]) (let-view ([n (size-of i)]) n)))",
        "a view": "(define-view (use) -> [n : u64] (let ([i (item)]) (let-view ([s (size-of i)]) (yield s))))",
        "one that drops a value": "(define-fn (use) -> u64 (let ([b (make-bag #:types (Item))]) 1))",
        # These reach a function of the other module, without a call that names it.
        "one that uses a dispatch table": "(define-dispatch-table Ops (small-pair))\n(define-fn (use) -> u64 (dispatch Ops 0 1))",
        "one that takes a function pointer": "(define-fn (use) -> (CFn (u64) -> u64) (cfn-ref small-pair))",
        "one that starts an actor": "(define-fn (use) -> (Actor Meter) (actor-spawn Meter 0))",
    }
    for n, (what, use) in enumerate(uses.items(), 1):
        for verdict, fields, args in [("accepts", "[x : u64] [y : u64]", "1 2"), ("rejects", "[x : u64] [y : u64] [z : u64]", "1 2 3")]:
            with open(os.path.join(tmp, f"sized_lib_{verdict}.rkt"), "w") as f:
                f.write(lib.replace("FIELDS", fields).replace("ARGS", args))
            source = f"""#lang bedrock
(require "sized_lib_{verdict}.rkt")
(provide use)
(define-struct Item {fields})
(define-fn (item) -> Item (Item {args}))
{use}
"""
            label = f"10.{n} {verdict} {what} for a type of {8 * len(args.split())} bytes"
            if verdict == "accepts":
                check_ok(tmp, f"pos_library_{n}.rkt", source, label)
            else:
                check_error(tmp, f"neg_library_{n}.rkt", source, label, expect_substrings=["(<= 24 16)", "(with T = "])

    # What the caller makes of a view has a type that only the caller knows.
    hidden_type = """#lang bedrock
(define-struct Item [x : u64])
(define-fn (check-sizes #:forall (T R) [t : (Ref T)] [r : (Ref R)]) -> u64
  (assert (<= (sizeof T) LIMIT))
  (assert (>= (sizeof R) 8))
  (+ (sizeof T) (sizeof R)))
(define-view (use [n : u64]) -> [m : u64]
  (let ([r (yield n)] [i (Item 1)]) (let ([s (check-sizes i r)]) r)))
"""
    check_ok(tmp, "pos_hidden_view_type.rkt", hidden_type.replace("LIMIT", "8"), "10.11 accepts a view that needs something of a type only its caller knows")
    check_error(tmp, "neg_hidden_view_type.rkt", hidden_type.replace("LIMIT", "4"), "10.11 rejects one that also needs something false of a known type", expect_substrings=["(<= 8 4)", "T = Item"])

finally:
    shutil.rmtree(tmp, ignore_errors=True)

print(f"\nSoundness Suite Summary (bedrockc): {passed} passed, {failed} failed")
if failures:
    print("\nFAILURES:")
    for lbl, det in failures:
        print(f"  - {lbl}: {det}")
sys.exit(0 if failed == 0 else 1)
